"""
Cloud Execution Sandbox, SSRF Guardrails & Concurrency Limiter
==============================================================
Protects public/cloud deployments of PyLogicAudit against:
  1. Arbitrary host command execution, destructive file deletion, and dynamic import escapes.
  2. Server environment variable / LLM API Key exfiltration (`os.environ`, `os.getenv`, child env).
  3. AST / exponentiation memory bombs (`10 ** 100000000`, oversized source files).
  4. Cloud metadata SSRF (`169.254.169.254`, `127.0.0.1`, `file://`) in Git repository cloning.
  5. Z3 CPU/RAM exhaustion via bounded concurrency slots (`PYLOGICAUDIT_MAX_CONCURRENT_JOBS`).
"""

from __future__ import annotations

import ast
from contextlib import contextmanager
import ipaddress
import os
import re
import threading
from typing import Iterator
from urllib.parse import urlparse

from engine.cst_surgeon import normalize_partial_source

MAX_SOURCE_BYTES = 120_000
MAX_SOURCE_LINES = 3_000
MAX_AST_NODES = 15_000
MAX_SAFE_EXPONENT = 10_000

BLOCKED_IMPORT_ROOTS: frozenset[str] = frozenset(
    {
        "ctypes",
        "pty",
        "fcntl",
        "mmap",
        "winreg",
        "msvcrt",
        "termios",
        "resource",
        "signal",
        "multiprocessing",
    }
)

BLOCKED_BUILTIN_CALLS: frozenset[str] = frozenset(
    {
        "eval",
        "exec",
        "compile",
        "__import__",
        "breakpoint",
        "input",
    }
)

BLOCKED_DOTTED_CALLS: frozenset[str] = frozenset(
    {
        "os.system",
        "os.popen",
        "os.remove",
        "os.unlink",
        "os.rmdir",
        "os.removedirs",
        "os.rename",
        "os.replace",
        "os.chmod",
        "os.chown",
        "os.kill",
        "os.killpg",
        "os.fork",
        "os.forkpty",
        "os.putenv",
        "os.unsetenv",
        "os.getenv",
        "shutil.rmtree",
        "shutil.move",
        "shutil.copy",
        "shutil.copy2",
        "shutil.copytree",
        "subprocess.Popen",
        "subprocess.call",
        "subprocess.check_call",
        "subprocess.check_output",
        "importlib.import_module",
        "builtins.eval",
        "builtins.exec",
        "builtins.__import__",
    }
)

BLOCKED_OS_PREFIXES: tuple[str, ...] = ("os.exec", "os.spawn", "os.posix_spawn")

BLOCKED_ATTRIBUTES: frozenset[str] = frozenset(
    {
        "environ",
        "environb",
        "__subclasses__",
        "__globals__",
        "__builtins__",
        "__code__",
        "__closure__",
        "f_globals",
        "f_locals",
        "f_back",
        "gi_frame",
        "cr_frame",
    }
)

SECRET_ENV_PATTERNS: tuple[str, ...] = (
    "API_KEY",
    "SECRET",
    "TOKEN",
    "PASSWORD",
    "PASSWD",
    "CREDENTIAL",
    "PRIVATE_KEY",
    "AUTH",
    "LLM_BASE_URL",
)


class SandboxViolationError(ValueError):
    """Raised when submitted code or repository URL violates cloud safety rules."""


class ServerBusyError(RuntimeError):
    """Raised when concurrent Z3 verification slots are saturated."""


def _dotted_name(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        prefix = _dotted_name(node.value)
        return f"{prefix}.{node.attr}" if prefix else node.attr
    return ""


def validate_code_safety(source_code: str, label: str = "source_code") -> None:
    """
    Statically inspect submitted Python code before any module import or Z3 execution.
    Raises `SandboxViolationError` with a clear Chinese explanation if unsafe patterns exist.
    """
    raw_bytes = len(source_code.encode("utf-8", errors="replace"))
    if raw_bytes > MAX_SOURCE_BYTES:
        raise SandboxViolationError(
            f"提交的代码体积过大 ({raw_bytes} 字节 > 上限 {MAX_SOURCE_BYTES} 字节)，请按模块拆分后审查。"
        )

    lines = source_code.splitlines()
    if len(lines) > MAX_SOURCE_LINES:
        raise SandboxViolationError(
            f"提交的代码行数过多 ({len(lines)} 行 > 上限 {MAX_SOURCE_LINES} 行)，请拆分后审查。"
        )

    clean = normalize_partial_source(source_code)
    try:
        tree = ast.parse(clean)
    except SyntaxError as exc:
        raise SyntaxError(f"{label} 存在 Python 语法错误 (第 {exc.lineno} 行): {exc.msg}") from exc

    all_nodes = list(ast.walk(tree))
    if len(all_nodes) > MAX_AST_NODES:
        raise SandboxViolationError(
            f"语法树节点数超出安全上限 ({len(all_nodes)} > {MAX_AST_NODES})，已拦截潜在资源耗尽风险。"
        )

    # 1. Block top-level executable call statements outside def/class (prevents import-time side effects)
    for top_stmt in tree.body:
        if isinstance(top_stmt, ast.Expr) and isinstance(top_stmt.value, ast.Call):
            cname = _dotted_name(top_stmt.value.func)
            if cname not in {"print"}:
                raise SandboxViolationError(
                    f"安全沙箱拦截：禁止在函数/类外部顶层直接执行调用语句 `{cname}(...)` (第 {top_stmt.lineno} 行)，请将其放入函数内部。"
                )

    # 2. Walk full AST for dangerous imports, secret access, destructive calls, and CPU/RAM bombs
    for node in all_nodes:
        lno = getattr(node, "lineno", 1)

        if isinstance(node, ast.Import):
            for alias in node.names:
                root = alias.name.split(".")[0]
                if root in BLOCKED_IMPORT_ROOTS:
                    raise SandboxViolationError(
                        f"安全沙箱拦截：禁止导入底层系统模块 `{alias.name}` (第 {lno} 行)。"
                    )

        elif isinstance(node, ast.ImportFrom):
            if node.module:
                root = node.module.split(".")[0]
                if root in BLOCKED_IMPORT_ROOTS:
                    raise SandboxViolationError(
                        f"安全沙箱拦截：禁止从底层系统模块 `{node.module}` 导入符号 (第 {lno} 行)。"
                    )
                if root == "os" and any(a.name in {"environ", "environb", "getenv", "system", "popen"} for a in node.names):
                    raise SandboxViolationError(
                        f"安全沙箱拦截：禁止直接导入宿主机环境或命令执行接口 `from os import ...` (第 {lno} 行)。"
                    )

        elif isinstance(node, ast.Attribute):
            if node.attr in BLOCKED_ATTRIBUTES:
                raise SandboxViolationError(
                    f"安全沙箱拦截：禁止访问受保护运行时属性 `.{node.attr}` (第 {lno} 行)，防止环境变量泄露或沙箱逃逸。"
                )

        elif isinstance(node, ast.Call):
            cname = _dotted_name(node.func)
            if cname in BLOCKED_BUILTIN_CALLS:
                raise SandboxViolationError(
                    f"安全沙箱拦截：禁止执行动态代码求值或交互阻塞函数 `{cname}()` (第 {lno} 行)。"
                )
            if cname in BLOCKED_DOTTED_CALLS or cname.startswith(BLOCKED_OS_PREFIXES):
                raise SandboxViolationError(
                    f"安全沙箱拦截：禁止调用宿主机高危系统操作 `{cname}()` (第 {lno} 行)。"
                )
            if cname == "getattr" and len(node.args) >= 2:
                target_root = _dotted_name(node.args[0])
                if target_root in {"os", "sys", "builtins", "__builtins__", "shutil", "subprocess"}:
                    raise SandboxViolationError(
                        f"安全沙箱拦截：禁止对系统模块 `{target_root}` 使用动态反射 `getattr` (第 {lno} 行)。"
                    )

        elif isinstance(node, ast.BinOp) and isinstance(node.op, ast.Pow):
            if isinstance(node.right, ast.Constant) and isinstance(node.right.value, (int, float)):
                if abs(node.right.value) > MAX_SAFE_EXPONENT:
                    raise SandboxViolationError(
                        f"安全沙箱拦截：检测到超大指数幂运算 (`** {node.right.value}`，第 {lno} 行)，防止内存耗尽攻击。"
                    )


def build_sanitized_subprocess_env(extra: dict[str, str] | None = None) -> dict[str, str]:
    """
    Create a child-process environment dictionary stripped of all API keys,
    tokens, credentials, and secrets so user code running inside CrossHair/Z3
    subprocesses can never read server credentials.
    """
    clean_env: dict[str, str] = {}
    for k, v in os.environ.items():
        ku = k.upper()
        if any(pat in ku for pat in SECRET_ENV_PATTERNS):
            continue
        clean_env[k] = v

    clean_env["PYTHONIOENCODING"] = "utf-8"
    clean_env["PYTHONDONTWRITEBYTECODE"] = "1"
    if extra:
        clean_env.update(extra)
    return clean_env


def validate_repo_target_security(repo_path_or_url: str) -> None:
    """
    Guard `resolve_repo_target` against SSRF (`http://169.254.169.254`, `http://127.0.0.1`,
    `file://`) and unauthorized server filesystem traversal when `PYLOGICAUDIT_PUBLIC_CLOUD_MODE=true`.
    """
    raw = (repo_path_or_url or "").strip()
    if not raw:
        raise SandboxViolationError("仓库路径或 GitHub URL 不能为空。")

    if raw == ".":
        return

    low = raw.lower()
    if low.startswith(("file://", "ftp://", "gopher://", "dict://")):
        raise SandboxViolationError("安全沙箱拦截：不支持的仓库协议，仅支持 HTTPS GitHub/Git 仓库网址。")

    if re.match(r"^(https?://|ssh://)", raw, re.IGNORECASE):
        parsed = urlparse(raw)
        host = (parsed.hostname or "").strip().lower()
        if not host:
            raise SandboxViolationError("无效的 Git 仓库 URL（缺少主机名）。")
        if host in {"localhost", "0.0.0.0"} or host.endswith(".local") or host.endswith(".internal"):
            raise SandboxViolationError("安全沙箱拦截：禁止访问内网或本机回环地址 (SSRF 防护)。")
        try:
            ip_obj = ipaddress.ip_address(host)
        except ValueError:
            ip_obj = None

        if ip_obj is not None and (
            ip_obj.is_private
            or ip_obj.is_loopback
            or ip_obj.is_link_local
            or ip_obj.is_multicast
            or ip_obj.is_reserved
            or ip_obj.is_unspecified
        ):
            raise SandboxViolationError(
                f"安全沙箱拦截：禁止克隆私有网段或云元数据 IP 地址 `{host}` (SSRF 防护)。"
            )
        return

    if low.startswith("git@"):
        host_part = raw.split("@", 1)[1].split(":", 1)[0].strip().lower()
        if host_part in {"localhost", "127.0.0.1", "::1"}:
            raise SandboxViolationError("安全沙箱拦截：禁止访问本机 SSH 地址。")
        return

    # Local filesystem path
    cloud_mode = os.getenv("PYLOGICAUDIT_PUBLIC_CLOUD_MODE", "false").lower() in {"1", "true", "yes"}
    if cloud_mode:
        raise SandboxViolationError(
            "公网云端模式下仅支持输入远程 HTTPS GitHub/Git 仓库网址（或输入 `.` 体验当前示例仓库），禁止访问服务器本地磁盘路径。"
        )


class VerificationConcurrencyLimiter:
    """Bounded concurrency guard preventing simultaneous Z3 solver runs from exhausting cloud RAM/CPU."""

    def __init__(self, max_concurrent: int | None = None) -> None:
        env_limit = int(os.getenv("PYLOGICAUDIT_MAX_CONCURRENT_JOBS", "3"))
        self.max_concurrent = max(1, max_concurrent or env_limit)
        self._sem = threading.BoundedSemaphore(self.max_concurrent)
        self._lock = threading.Lock()
        self._active = 0

    @property
    def active_jobs(self) -> int:
        with self._lock:
            return self._active

    def status_dict(self) -> dict[str, int]:
        return {
            "active_jobs": self.active_jobs,
            "max_concurrent_jobs": self.max_concurrent,
        }

    @contextmanager
    def acquire_slot(self, timeout: float = 20.0) -> Iterator[None]:
        acquired = self._sem.acquire(timeout=timeout)
        if not acquired:
            raise ServerBusyError(
                f"服务器当前有 {self.max_concurrent} 个形式化验证任务正在满载运行，排队超时，请稍后再试。"
            )
        with self._lock:
            self._active += 1
        try:
            yield
        finally:
            with self._lock:
                self._active -= 1
            self._sem.release()


GLOBAL_VERIFICATION_LIMITER = VerificationConcurrencyLimiter()
