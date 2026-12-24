"""
PyLogicAudit Standard Local MCP Server (`pylogicaudit_mcp`)
===========================================================
Bundles Python AST/LibCST transformation, `icontract`, `CrossHair` (`z3-solver`),
`PySnooper` fault microscopy, CEGIR patch verification, and `git cat-file -p`
hotspot mining into a local `stdio` Model Context Protocol (MCP) server for AI
coding agents (Cursor, Claude Code, Claude Desktop, Antigravity, Windsurf, Cline).

Key Neuro-Symbolic Advantage in MCP Mode:
  The host IDE agent IS the LLM ("Neuro"), while this local MCP package acts as
  its zero-API-cost Z3 mathematical verifier ("Symbolic"). The host agent can
  even pass custom `preconditions` and `postconditions` directly into Z3!
"""

from __future__ import annotations

import argparse
import ast
import asyncio
from contextlib import closing
import difflib
import json
import os
from pathlib import Path
import sys
import time
from typing import Annotated, Any, Literal

from pydantic import Field

try:
    # Official MCP Python SDK v2.x (`MCPServer`)
    from mcp.server.mcpserver import MCPServer
except ImportError:  # pragma: no cover - backward compatibility with mcp v1.x
    from mcp.server.fastmcp import FastMCP as MCPServer  # type: ignore[no-redef]

from mcp.types import ToolAnnotations

from engine import __version__
from engine.contract_synth import LLMConfig
from engine.cst_surgeon import (
    ContractSpec,
    _locate_target_ast_node,
    build_differential_harness,
    normalize_partial_source,
    replace_function_or_method_in_source,
)
from engine.git_miner import (
    GitPlumbingMiner,
    extract_functions_from_source,
    resolve_repo_target,
)
from engine.pep_crawler import PepKnowledgeBase, get_builtin_seed_peps
from engine.sandbox import (
    GLOBAL_VERIFICATION_LIMITER,
    SandboxViolationError,
    ServerBusyError,
    validate_code_safety,
)
from engine.symbolic_runner import SymbolicVerificationEngine
from engine.visualizer import (
    inspect_fault_with_microscope,
    is_graphviz_dot_available,
    synthesize_and_verify_patch,
)

SERVER_NAME = "pylogicaudit_mcp"
MAX_TRACE_PREVIEW_LINES = 25
ResponseFormatLiteral = Literal["markdown", "json"]

SERVER_INSTRUCTIONS = (
    "PyLogicAudit provides Z3-backed formal verification for Python functions, class methods, "
    "AI-refactored code diffs, whole-file modules, and Git repositories. "
    "After writing or refactoring non-trivial Python logic, call `pylogicaudit_audit_code` "
    "(or `pylogicaudit_verify_refactor` when modifying existing functions) to obtain "
    "zero-false-positive concrete counterexamples before finalizing edits."
)

mcp = MCPServer(
    SERVER_NAME,
    title="PyLogicAudit Formal Verification MCP",
    instructions=SERVER_INSTRUCTIONS,
    version=__version__,
)


# ==============================================================================
# Shared Utilities & Context-Efficient Formatters
# ==============================================================================


def is_public_cloud_mode() -> bool:
    return os.getenv("PYLOGICAUDIT_PUBLIC_CLOUD_MODE", "false").lower() in {
        "1",
        "true",
        "yes",
    }


def resolve_default_db_path() -> Path:
    """
    Resolve a safe, persistent SQLite path that never pollutes arbitrary user
    project directories when launched via `uvx` or an IDE MCP subprocess.
    """
    env_db = os.environ.get("PYLOGICAUDIT_DB_PATH", "").strip()
    if env_db:
        return Path(env_db).expanduser().resolve()

    local_cache = Path.cwd() / ".pylogicaudit_cache"
    if local_cache.is_dir():
        return (local_cache / "pylogicaudit.db").resolve()

    return (Path.home() / ".pylogicaudit" / "pylogicaudit.db").resolve()


def _ensure_pep_kb_seeded(db_path: Path | None = None) -> PepKnowledgeBase:
    kb = PepKnowledgeBase(db_path or resolve_default_db_path())
    if kb.summary_stats()["total_peps"] == 0:
        kb.save_records(get_builtin_seed_peps())
    return kb


def _load_python_source(
    source_code: str | None,
    file_path: str | None,
    *,
    param_hint: str = "source_code / file_path",
) -> tuple[str, str]:
    """Load Python source from inline text or a local disk path. Returns (code, display_label)."""
    if source_code and source_code.strip():
        return source_code, "<inline_code>"

    if file_path and file_path.strip():
        if is_public_cloud_mode():
            raise SandboxViolationError(
                "当前处于公网沙箱模式 (PYLOGICAUDIT_PUBLIC_CLOUD_MODE=true)，禁止直接读取服务器本地文件路径；请直接传入 `source_code` 代码文本。"
            )
        p = Path(file_path.strip()).expanduser().resolve()
        if not p.exists():
            raise FileNotFoundError(
                f"找不到目标 Python 文件: '{p}'。请确认路径是否正确，或直接将代码通过 `source_code` 参数传入。"
            )
        if not p.is_file():
            raise ValueError(
                f"路径 '{p}' 是目录而非 `.py` 文件。如需扫描整个 Git 仓库，请改用 `pylogicaudit_scan_repo_hotspots`。"
            )
        return p.read_text(encoding="utf-8", errors="replace"), str(p)

    raise ValueError(
        f"参数缺失：请提供 `{param_hint}` 中的任意一项（既可直接传 Python 源码字符串，也可传本地 `.py` 文件路径）。"
    )


def _get_function_line_span(source_code: str, qualname: str) -> tuple[int, int]:
    try:
        clean = normalize_partial_source(source_code)
        tree = ast.parse(clean)
        _, fn_node, _ = _locate_target_ast_node(tree, qualname or None)
        start = int(getattr(fn_node, "lineno", 1))
        end = int(getattr(fn_node, "end_lineno", start))
        return start, end
    except Exception:
        return 1, max(1, len(source_code.splitlines()))


def _build_agent_contracts(
    preconditions: list[str] | None,
    postconditions: list[str] | None,
) -> list[ContractSpec]:
    specs: list[ContractSpec] = []
    for expr in preconditions or []:
        cleaned = expr.strip()
        if cleaned:
            specs.append(
                ContractSpec(
                    kind="require",
                    expr=cleaned,
                    description=f"Agent precondition: {cleaned}",
                    source="host_agent_neuro",
                )
            )
    for expr in postconditions or []:
        cleaned = expr.strip()
        if cleaned:
            specs.append(
                ContractSpec(
                    kind="ensure",
                    expr=cleaned,
                    description=f"Agent postcondition: {cleaned}",
                    source="host_agent_neuro",
                )
            )
    return specs


def _compact_trace(trace_text: str, max_lines: int = MAX_TRACE_PREVIEW_LINES) -> str:
    lines = [ln for ln in (trace_text or "").splitlines() if ln.strip()]
    if len(lines) <= max_lines:
        return "\n".join(lines)
    kept = lines[:6] + [f"... ({len(lines) - max_lines} intermediate trace lines omitted) ..."] + lines[-(max_lines - 6) :]
    return "\n".join(kept)


def _format_actionable_error(exc: Exception) -> str:
    if isinstance(exc, SandboxViolationError):
        return (
            f"Error [SandboxBlocked]: {exc}\n"
            "Next Step: 移除被安全沙箱禁止的危险调用（如 `eval`/`exec`/`os.environ`/`shutil.rmtree`）或超大指数运算后重试。"
        )
    if isinstance(exc, ServerBusyError):
        return (
            f"Error [VerifierBusy]: {exc}\n"
            "Next Step: 当前 Z3 符号验证并发槽位已满，请等待几秒后重试，或调小 `per_condition_timeout`。"
        )
    if isinstance(exc, SyntaxError):
        return (
            f"Error [PythonSyntaxError]: 第 {exc.lineno or '?'} 行存在语法错误 — {exc.msg}。\n"
            "Next Step: 请先修复 Python 语法或缩进错误，再调用 PyLogicAudit 进行形式化验证。"
        )
    if isinstance(exc, FileNotFoundError):
        return f"Error [FileNotFound]: {exc}"
    if isinstance(exc, ValueError):
        return f"Error [InvalidInput]: {exc}"
    return (
        f"Error [{type(exc).__name__}]: {exc}\n"
        "Next Step: 请检查目标函数名称（类方法支持 `ClassName.method_name`）及输入参数是否有效。"
    )


# ==============================================================================
# Synchronous Verification Workers (Executed Off Event Loop via asyncio.to_thread)
# ==============================================================================


def _run_single_code_audit_sync(
    *,
    source_code: str,
    source_label: str,
    function_name: str | None,
    preconditions: list[str] | None,
    postconditions: list[str] | None,
    auto_repair: bool,
    use_llm: bool,
    per_condition_timeout: float,
) -> dict[str, Any]:
    with GLOBAL_VERIFICATION_LIMITER.acquire_slot(timeout=15.0):
        validate_code_safety(source_code, label="source_code")
        cfg = LLMConfig(db_path=str(resolve_default_db_path()))
        engine = SymbolicVerificationEngine(
            llm_config=cfg,
            per_condition_timeout=per_condition_timeout,
            per_path_timeout=min(1.5, per_condition_timeout / 3.0),
        )
        agent_contracts = _build_agent_contracts(preconditions, postconditions)
        fn_target = function_name.strip() if function_name else None

        report = engine.verify_function(
            source_code=source_code,
            target_fn_name=fn_target or None,
            extra_contracts=agent_contracts or None,
            use_llm=use_llm,
        )

        fn_start, fn_end = _get_function_line_span(source_code, report.function_name)
        result: dict[str, Any] = {
            "source": source_label,
            "function_name": report.function_name,
            "status": report.status,
            "elapsed_seconds": report.elapsed_seconds,
            "function_start_line": fn_start,
            "function_end_line": fn_end,
            "original_fault_line": 0,
            "agent_contracts_injected": [c.to_dict() for c in agent_contracts],
            "accepted_contracts": (
                [c.to_dict() for c in report.synthesis.accepted_contracts]
                if report.synthesis
                else []
            ),
            "stubbed_imports": report.stubbed_imports,
            "class_method_note": report.class_method_note,
            "degradation_note": report.degradation_note,
            "findings": [f.to_dict() for f in report.findings],
            "pysnooper_trace_preview": "",
            "verified_repair": None,
        }

        if report.findings:
            f0 = report.findings[0]
            micro = inspect_fault_with_microscope(
                report.transformed_code,
                f0,
                original_code=source_code,
            )
            fault_line = micro.original_fault_line or fn_start
            result["original_fault_line"] = fault_line
            if micro.function_start_line:
                result["function_start_line"] = micro.function_start_line
                result["function_end_line"] = micro.function_end_line
            result["pysnooper_trace_preview"] = _compact_trace(micro.pysnooper_trace)

            if auto_repair:
                repair = synthesize_and_verify_patch(
                    engine=engine,
                    original_code=source_code,
                    fn_name=report.function_name,
                    finding=f0,
                    pysnooper_trace=micro.pysnooper_trace,
                    use_llm=use_llm,
                    fault_line=fault_line,
                )
                result["verified_repair"] = repair.to_dict()

        return result


def _format_single_audit_markdown(data: dict[str, Any]) -> str:
    fn = data["function_name"]
    status = data["status"]
    lines = [
        f"## PyLogicAudit 形式化验证结果 — `{fn}`",
        f"- **来源**: `{data['source']}` (L{data['function_start_line']}–L{data['function_end_line']})",
        f"- **验证状态**: `{status}` | **耗时**: `{data['elapsed_seconds']}s`",
    ]
    if data.get("stubbed_imports"):
        lines.append(f"- **自动虚拟化缺失依赖**: `{', '.join(data['stubbed_imports'])}`")
    if data.get("class_method_note"):
        lines.append(f"- **类方法入口包装**: {data['class_method_note']}")
    if data.get("degradation_note"):
        lines.append(f"- **降级提示**: {data['degradation_note']}")

    findings = data.get("findings") or []
    if not findings:
        if status == "verified_safe":
            lines.append(
                "\n✅ **未检出边界崩溃或契约违反反例**（在当前 Z3 搜索时间预算与前置条件下验证通过）。"
            )
        return "\n".join(lines)

    lines.append(f"\n### ❌ 捕获 {len(findings)} 个真实可复现反例 (CPython 实机复核 0 误报)")
    if data.get("original_fault_line"):
        lines.append(f"- **精确故障代码行**: `L{data['original_fault_line']}`")

    for idx, f in enumerate(findings, 1):
        lines.extend(
            [
                f"\n#### 反例 #{idx}: `{f['exception_type']}` ({f['failure_kind']})",
                f"- **触发调用**: `{f['call_expression']}`",
                f"- **实际异常/结果**: `{f['actual_return_or_error']}`",
                f"- **检出引擎**: `{f['engine_source']}`",
            ]
        )

    if data.get("pysnooper_trace_preview"):
        lines.extend(
            [
                "\n### 🔬 PySnooper 故障变量轨迹摘要",
                "```text",
                data["pysnooper_trace_preview"],
                "```",
            ]
        )

    rep = data.get("verified_repair")
    if rep:
        verified_badge = (
            "✅ 已通过第 2 轮 Z3 形式化复核"
            if rep.get("counterexample_eliminated")
            else "⚠️ 候选补丁仍有残余边界风险"
        )
        lines.extend(
            [
                f"\n### 🛠️ 自动合成修复方案 ({verified_badge}, CEGIR 轮数: {rep.get('cegir_rounds_used', 1)})",
                f"- **根因诊断**: {rep.get('root_cause_cn', '')}",
                "\n#### Unified Diff",
                "```diff",
                (rep.get("unified_diff") or "").strip(),
                "```",
                "\n#### 完整可替换代码",
                "```python",
                (rep.get("patched_code") or "").strip(),
                "```",
            ]
        )
    else:
        lines.append(
            "\n> **Next Step**: 根据上方反例输入修复边界条件后，再次调用 `pylogicaudit_audit_code` 确认状态变为 `verified_safe`（或开启 `auto_repair=True` 获取参考补丁）。"
        )

    return "\n".join(lines)


def _run_refactor_verify_sync(
    *,
    old_code: str,
    new_code: str,
    old_label: str,
    new_label: str,
    function_name: str | None,
    check_self_bugs: bool,
    per_condition_timeout: float,
) -> dict[str, Any]:
    with GLOBAL_VERIFICATION_LIMITER.acquire_slot(timeout=15.0):
        validate_code_safety(old_code, label="old_code")
        validate_code_safety(new_code, label="new_code")
        t0 = time.perf_counter()

        cfg = LLMConfig(db_path=str(resolve_default_db_path()))
        engine = SymbolicVerificationEngine(
            llm_config=cfg,
            per_condition_timeout=per_condition_timeout,
            per_path_timeout=min(1.5, per_condition_timeout / 3.0),
        )
        fn_target = function_name.strip() if function_name else None

        self_audit: dict[str, Any] | None = None
        resolved_fn = fn_target
        if check_self_bugs:
            vuln_rep = engine.verify_function(
                source_code=new_code,
                target_fn_name=fn_target or None,
                use_llm=False,
            )
            resolved_fn = vuln_rep.function_name
            fn_start, fn_end = _get_function_line_span(new_code, resolved_fn)
            fault_line = 0
            if vuln_rep.findings:
                micro = inspect_fault_with_microscope(
                    vuln_rep.transformed_code,
                    vuln_rep.findings[0],
                    original_code=new_code,
                )
                fault_line = micro.original_fault_line or fn_start
            self_audit = {
                "function_name": resolved_fn,
                "status": vuln_rep.status,
                "original_fault_line": fault_line,
                "function_span": [fn_start, fn_end],
                "findings": [f.to_dict() for f in vuln_rep.findings],
            }

        harness = build_differential_harness(
            old_code, new_code, target_fn_name=resolved_fn or None
        )
        harness_fn = ""
        for line in harness.splitlines():
            if line.startswith("def verify_equivalence_"):
                harness_fn = line.split("def ", 1)[1].split("(", 1)[0].strip()
                break

        diff_rep = engine.verify_preinstrumented_harness(harness, harness_fn)
        diff_trace = ""
        if diff_rep.findings:
            diff_micro = inspect_fault_with_microscope(
                diff_rep.transformed_code, diff_rep.findings[0]
            )
            diff_trace = _compact_trace(diff_micro.pysnooper_trace, max_lines=20)

        target_display = resolved_fn or harness_fn.replace("verify_equivalence_", "")
        has_self_bugs = bool(self_audit and self_audit["findings"])
        has_drift = bool(diff_rep.findings)

        overall = "verified_equivalent_and_safe"
        if has_self_bugs and has_drift:
            overall = "new_bug_and_semantic_drift"
        elif has_self_bugs:
            overall = "new_bug_found"
        elif has_drift:
            overall = "semantic_drift_found"

        return {
            "function_name": target_display,
            "old_source": old_label,
            "new_source": new_label,
            "overall_verdict": overall,
            "elapsed_seconds": round(time.perf_counter() - t0, 3),
            "new_code_self_audit": self_audit,
            "equivalence_check": {
                "status": "divergence_found" if has_drift else "equivalent",
                "elapsed_seconds": diff_rep.elapsed_seconds,
                "findings": [f.to_dict() for f in diff_rep.findings],
                "pysnooper_trace_preview": diff_trace,
            },
        }


def _format_refactor_markdown(data: dict[str, Any]) -> str:
    verdict = data["overall_verdict"]
    lines = [
        f"## PyLogicAudit 重构 / AI 修改等价性双检 — `{data['function_name']}`",
        f"- **对比来源**: `{data['old_source']}` → `{data['new_source']}`",
        f"- **综合结论**: `{verdict}` | **总耗时**: `{data['elapsed_seconds']}s`",
    ]

    self_audit = data.get("new_code_self_audit")
    if self_audit is not None:
        s_findings = self_audit.get("findings") or []
        if s_findings:
            lines.append(
                f"\n### 1. 新版自身漏洞检查: ❌ 检出 {len(s_findings)} 个崩溃/契约风险 (L{self_audit.get('original_fault_line') or '?'})"
            )
            for f in s_findings:
                lines.append(
                    f"- `{f['call_expression']}` → `{f['actual_return_or_error']}`"
                )
        else:
            lines.append(f"\n### 1. 新版自身漏洞检查: ✅ 通过 (`{self_audit['status']}`)")

    eq = data["equivalence_check"]
    d_findings = eq.get("findings") or []
    if d_findings:
        lines.append(
            f"\n### 2. 修改前后全路径语义等价性: ⚠️ 发现隐式逻辑漂移 (`divergence_found`)"
        )
        for f in d_findings:
            lines.extend(
                [
                    f"- **触发不等价的输入反例**: `{f['call_expression']}`",
                    f"- **差异详情**: `{f['actual_return_or_error']}`",
                ]
            )
        if eq.get("pysnooper_trace_preview"):
            lines.extend(
                [
                    "\n```text",
                    eq["pysnooper_trace_preview"],
                    "```",
                ]
            )
        lines.append(
            "\n> **Next Step**: 请确认该边界输入下的行为变化是否为预期需求；若非预期，请对齐旧版在该边界下的返回值/异常处理逻辑。"
        )
    else:
        lines.append(
            "\n### 2. 修改前后全路径语义等价性: ✅ 未发现语义漂移反例 (`equivalent`)"
        )

    return "\n".join(lines)


def _run_batch_file_audit_sync(
    *,
    source_code: str,
    source_label: str,
    max_functions: int,
    auto_repair: bool,
    use_llm: bool,
    per_condition_timeout: float,
) -> dict[str, Any]:
    with GLOBAL_VERIFICATION_LIMITER.acquire_slot(timeout=20.0):
        t0 = time.perf_counter()
        validate_code_safety(source_code, label="source_code")
        clean_src = normalize_partial_source(source_code)
        profiles = extract_functions_from_source(clean_src, file_path=source_label)
        if not profiles:
            raise ValueError("未在目标代码中识别到可审查的 Python 函数或类方法。")

        selected = profiles[:max_functions]
        cfg = LLMConfig(db_path=str(resolve_default_db_path()))
        engine = SymbolicVerificationEngine(
            llm_config=cfg,
            per_condition_timeout=per_condition_timeout,
            per_path_timeout=min(1.2, per_condition_timeout / 3.0),
        )

        items: list[dict[str, Any]] = []
        passed_count = 0
        issue_count = 0
        degraded_count = 0
        merged_source = source_code

        for prof in selected:
            rep = engine.verify_function(
                source_code=source_code,
                target_fn_name=prof.qualname,
                use_llm=use_llm,
            )
            fault_line = 0
            repair_dict: dict[str, Any] | None = None
            if rep.findings:
                issue_count += 1
                f0 = rep.findings[0]
                micro = inspect_fault_with_microscope(
                    rep.transformed_code, f0, original_code=source_code
                )
                fault_line = micro.original_fault_line or prof.lineno
                if auto_repair:
                    repair = synthesize_and_verify_patch(
                        engine=engine,
                        original_code=source_code,
                        fn_name=rep.function_name,
                        finding=f0,
                        pysnooper_trace=micro.pysnooper_trace,
                        use_llm=use_llm,
                        fault_line=fault_line,
                    )
                    repair_dict = repair.to_dict()
                    if repair.patched_code and repair.counterexample_eliminated:
                        try:
                            merged_source = replace_function_or_method_in_source(
                                merged_source, prof.qualname, repair.patched_code
                            )
                        except Exception:
                            pass
            elif rep.status == "degraded_static_only":
                degraded_count += 1
            else:
                passed_count += 1

            items.append(
                {
                    "function_name": rep.function_name,
                    "lineno": prof.lineno,
                    "end_lineno": prof.end_lineno,
                    "status": rep.status,
                    "original_fault_line": fault_line,
                    "elapsed_seconds": rep.elapsed_seconds,
                    "findings": [f.to_dict() for f in rep.findings],
                    "repair_eliminated": (
                        bool(repair_dict.get("counterexample_eliminated"))
                        if repair_dict
                        else None
                    ),
                }
            )

        total_checked = len(selected)
        health_score = max(
            0, round(100 * (total_checked - issue_count) / max(1, total_checked))
        )
        merged_diff = ""
        if merged_source != source_code:
            merged_diff = "".join(
                difflib.unified_diff(
                    source_code.splitlines(keepends=True),
                    merged_source.splitlines(keepends=True),
                    fromfile="a/original.py",
                    tofile="b/hardened.py",
                )
            )

        return {
            "source": source_label,
            "health_score": health_score,
            "total_functions_in_file": len(profiles),
            "checked_functions": total_checked,
            "passed_count": passed_count,
            "issue_count": issue_count,
            "degraded_count": degraded_count,
            "elapsed_seconds": round(time.perf_counter() - t0, 3),
            "items": items,
            "merged_unified_diff": merged_diff,
            "merged_patched_code": merged_source if merged_source != source_code else "",
        }


def _format_batch_audit_markdown(data: dict[str, Any]) -> str:
    lines = [
        f"## PyLogicAudit 整文件多函数形式化体检 — `{data['source']}`",
        (
            f"- **健康度得分**: **{data['health_score']}/100** | "
            f"**已检函数**: `{data['checked_functions']}/{data['total_functions_in_file']}` | "
            f"**通过**: `{data['passed_count']}` | **检出问题**: `{data['issue_count']}` | "
            f"**静态降级**: `{data['degraded_count']}` | **耗时**: `{data['elapsed_seconds']}s`"
        ),
        "",
        "| 函数 / 类方法 | 行号 | 状态 | 反例摘要 |",
        "| :--- | :--- | :--- | :--- |",
    ]
    for it in data["items"]:
        findings = it["findings"]
        if findings:
            f0 = findings[0]
            summary = f"`L{it['original_fault_line']}` `{f0['call_expression']}` → `{f0['exception_type']}`"
        else:
            summary = "—"
        lines.append(
            f"| `{it['function_name']}` | L{it['lineno']}–L{it['end_lineno']} | `{it['status']}` | {summary} |"
        )

    if data.get("merged_unified_diff"):
        lines.extend(
            [
                "\n### 🛠️ 整文件合并修复补丁 (已通过 Z3 二次复核)",
                "```diff",
                data["merged_unified_diff"].strip(),
                "```",
            ]
        )
    return "\n".join(lines)


def _run_repo_hotspots_sync(
    *,
    repo_path: str,
    max_commits: int,
    limit: int,
    offset: int,
    verify_top: int,
) -> dict[str, Any]:
    resolved_dir, display_name = resolve_repo_target(repo_path)
    miner = GitPlumbingMiner(resolved_dir)
    fetch_k = min(100, offset + limit)
    evo = miner.analyze_repository_hotspots(max_commits=max_commits, top_k=fetch_k)

    all_ranked = evo.top_hotspots
    page_items = all_ranked[offset : offset + limit]
    has_more = len(all_ranked) > offset + len(page_items)

    verifications: list[dict[str, Any]] = []
    if verify_top > 0 and page_items:
        with GLOBAL_VERIFICATION_LIMITER.acquire_slot(timeout=20.0):
            cfg = LLMConfig(db_path=str(resolve_default_db_path()))
            engine = SymbolicVerificationEngine(
                llm_config=cfg, per_condition_timeout=4.5, per_path_timeout=1.2
            )
            for prof in page_items[:verify_top]:
                file_abs = Path(resolved_dir) / prof.file_path
                if not file_abs.exists():
                    continue
                src = file_abs.read_text(encoding="utf-8", errors="replace")
                try:
                    v_rep = engine.verify_function(
                        source_code=src,
                        target_fn_name=prof.qualname,
                        use_llm=False,
                    )
                    verifications.append(
                        {
                            "qualname": prof.qualname,
                            "file_path": prof.file_path,
                            "status": v_rep.status,
                            "findings": [f.to_dict() for f in v_rep.findings],
                        }
                    )
                except Exception as exc:
                    verifications.append(
                        {
                            "qualname": prof.qualname,
                            "file_path": prof.file_path,
                            "status": "verification_skipped",
                            "error": str(exc),
                        }
                    )

    return {
        "repository": display_name,
        "commits_scanned": evo.total_commits_scanned,
        "bugfix_commits": evo.bugfix_commits_count,
        "refactor_commits": evo.refactor_commits_count,
        "python_files_count": evo.python_files_count,
        "total": evo.total_functions_analyzed,
        "count": len(page_items),
        "offset": offset,
        "has_more": bool(len(all_ranked) > offset + len(page_items)),
        "next_offset": (offset + len(page_items)) if len(all_ranked) > offset + len(page_items) else None,
        "hotspots": [
            {
                k: v
                for k, v in p.to_dict().items()
                if k != "source_code"
            }
            for p in page_items
        ],
        "verified_hotspots": verifications,
    }


def _format_repo_hotspots_markdown(data: dict[str, Any]) -> str:
    lines = [
        f"## PyLogicAudit Git 仓库高危热点挖掘 — `{data['repository']}`",
        (
            f"- **扫描提交数**: `{data['commits_scanned']}` (Bug修复提交: `{data['bugfix_commits']}`, "
            f"重构提交: `{data['refactor_commits']}`) | **索引函数总数**: `{data['total']}`"
        ),
        f"- **当前分页**: offset=`{data['offset']}`, 返回 `{data['count']}` 条 (has_more=`{data['has_more']}`)",
        "",
        "| 排名 | 函数 / 类方法 | 文件路径 | 热点分 | 圈复杂度 | 历史修Bug次数 | 类型标注 |",
        "| :--- | :--- | :--- | :--- | :--- | :--- | :--- |",
    ]
    for idx, h in enumerate(data["hotspots"], data["offset"] + 1):
        lines.append(
            f"| #{idx} | `{h['qualname']}` | `{h['file_path']}:L{h['lineno']}` | "
            f"**{h['hotspot_score']}** | {h['cyclomatic_complexity']} | {h['bugfix_touches']} | "
            f"{'✅' if h['has_type_hints'] else '❌'} |"
        )

    if data.get("verified_hotspots"):
        lines.append("\n### 🔍 Top 热点 Z3 抽检结果")
        for v in data["verified_hotspots"]:
            findings = v.get("findings") or []
            if findings:
                f0 = findings[0]
                lines.append(
                    f"- ❌ **`{v['qualname']}`** (`{v['file_path']}`): `{f0['call_expression']}` → `{f0['actual_return_or_error']}`"
                )
            else:
                lines.append(
                    f"- ✅ **`{v['qualname']}`** (`{v['file_path']}`): `{v['status']}`"
                )

    return "\n".join(lines)


def _search_peps_sync(
    *,
    query: str,
    only_typing_and_contracts: bool,
    sync_live: bool,
    limit: int,
    offset: int,
) -> dict[str, Any]:
    kb = _ensure_pep_kb_seeded()
    sync_source = "local_sqlite_cache"
    if sync_live:
        _, sync_source = kb.sync_from_web()

    q = query.strip()
    clauses: list[str] = []
    params: list[Any] = []
    if only_typing_and_contracts:
        clauses.append("is_typing_or_contract = 1")
    if q:
        if q.isdigit():
            clauses.append("(number = ? OR title LIKE ?)")
            params.extend([int(q), f"%{q}%"])
        else:
            clauses.append("(title LIKE ? OR category LIKE ? OR contract_rule LIKE ?)")
            like = f"%{q}%"
            params.extend([like, like, like])

    where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    with closing(kb._connect()) as conn:
        total = int(
            conn.execute(f"SELECT COUNT(*) FROM pep_specs {where_sql}", params).fetchone()[0]
        )
        rows = conn.execute(
            f"""
            SELECT number, title, authors, status_code, url,
                   is_typing_or_contract, category, contract_rule
            FROM pep_specs
            {where_sql}
            ORDER BY is_typing_or_contract DESC, number ASC
            LIMIT ? OFFSET ?
            """,
            [*params, limit, offset],
        ).fetchall()

    items = [
        {
            "number": int(r["number"]),
            "title": r["title"],
            "status_code": r["status_code"],
            "url": r["url"],
            "category": r["category"],
            "is_typing_or_contract": bool(r["is_typing_or_contract"]),
            "contract_rule": r["contract_rule"] or "",
        }
        for r in rows
    ]
    has_more = total > offset + len(items)
    return {
        "source": sync_source,
        "query": q,
        "total": total,
        "count": len(items),
        "offset": offset,
        "has_more": has_more,
        "next_offset": (offset + len(items)) if has_more else None,
        "items": items,
    }


def _format_peps_markdown(data: dict[str, Any]) -> str:
    lines = [
        f"## Python PEP 类型与契约规范检索 (`{data['count']}/{data['total']}` 条, 来源: `{data['source']}`)",
    ]
    if not data["items"]:
        lines.append(
            "\n未找到匹配的 PEP 记录。提示：可将 `only_typing_and_contracts` 设为 `False` 或将 `sync_live` 设为 `True` 联网同步全部 ~748 条官方 PEP。"
        )
        return "\n".join(lines)

    for item in data["items"]:
        rule = f" — *契约映射规则*: `{item['contract_rule']}`" if item["contract_rule"] else ""
        lines.append(
            f"- **PEP {item['number']}** [{item['category']}] ({item['status_code']}): "
            f"[{item['title']}]({item['url']}){rule}"
        )
    if data["has_more"]:
        lines.append(f"\n> 还有更多结果，可传入 `offset={data['next_offset']}` 获取下一页。")
    return "\n".join(lines)


# ==============================================================================
# MCP Tools Registration
# ==============================================================================


@mcp.tool(
    name="pylogicaudit_audit_code",
    annotations=ToolAnnotations(
        title="Formal Z3 Audit & Auto-Repair for Python Function/Method",
        read_only_hint=True,
        destructive_hint=False,
        idempotent_hint=True,
        open_world_hint=False,
    ),
)
async def pylogicaudit_audit_code(
    source_code: Annotated[
        str | None,
        Field(
            default=None,
            description="Python source code string to verify (supports standalone functions, classes, and incomplete snippets with missing imports). Provide either `source_code` or `file_path`.",
        ),
    ] = None,
    file_path: Annotated[
        str | None,
        Field(
            default=None,
            description="Local path to a `.py` file on disk (e.g., 'src/utils.py'). Preferred when auditing an existing workspace file to save tokens.",
        ),
    ] = None,
    function_name: Annotated[
        str | None,
        Field(
            default=None,
            description="Target function or class method name (e.g., 'slugify_url' or 'ScoreService.calc_average'). Defaults to the first function in the source.",
        ),
    ] = None,
    preconditions: Annotated[
        list[str] | None,
        Field(
            default=None,
            description="Optional `@icontract.require` Python boolean predicates proposed by you (the calling AI Agent) constraining valid inputs (e.g., ['max_length > 0', 'len(items) <= 100']).",
        ),
    ] = None,
    postconditions: Annotated[
        list[str] | None,
        Field(
            default=None,
            description="Optional `@icontract.ensure` Python boolean predicates proposed by you (the calling AI Agent) referencing `result` and input args for Z3 to prove or refute (e.g., ['len(result) <= max_length', \"not result.endswith('-')\" ]).",
        ),
    ] = None,
    auto_repair: Annotated[
        bool,
        Field(
            default=False,
            description="If True and a bug counterexample is found, synthesizes a patch and re-verifies it with a second Z3 pass (CEGIR).",
        ),
    ] = False,
    use_llm: Annotated[
        bool,
        Field(
            default=False,
            description="If True, also calls the external DeepSeek/OpenAI API configured in `.env` for contract synthesis. Keep False (default) for fast, zero-API-cost local verification.",
        ),
    ] = False,
    per_condition_timeout: Annotated[
        float,
        Field(
            default=5.0,
            ge=1.0,
            le=20.0,
            description="Per-condition Z3 symbolic solver timeout in seconds (1.0 to 20.0).",
        ),
    ] = 5.0,
    response_format: Annotated[
        ResponseFormatLiteral,
        Field(
            default="markdown",
            description="Output format: 'markdown' for concise agent-friendly report or 'json' for full structured data.",
        ),
    ] = "markdown",
) -> str:
    """Formally verify a Python function or class method with LibCST + icontract + CrossHair (Z3).

    Automatically isolates HTTP/file/subprocess side effects, stubs missing imports in partial
    files, solves for concrete inputs that trigger unhandled exceptions (`ZeroDivisionError`,
    `IndexError`, `KeyError`, `ValueError`, etc.) or security/contract violations, and replays
    every candidate on real CPython to guarantee zero false positives.

    Returns either a concise Markdown report or a JSON object containing `status`,
    `original_fault_line`, `findings` (concrete `call_expression` & exception), compact
    `pysnooper_trace_preview`, and optional Z3-verified `verified_repair`.
    """
    try:
        code, label = _load_python_source(source_code, file_path)
        data = await asyncio.to_thread(
            _run_single_code_audit_sync,
            source_code=code,
            source_label=label,
            function_name=function_name,
            preconditions=preconditions,
            postconditions=postconditions,
            auto_repair=auto_repair,
            use_llm=use_llm,
            per_condition_timeout=per_condition_timeout,
        )
        if response_format == "json":
            return json.dumps(data, indent=2, ensure_ascii=False)
        return _format_single_audit_markdown(data)
    except Exception as exc:
        return _format_actionable_error(exc)


@mcp.tool(
    name="pylogicaudit_verify_refactor",
    annotations=ToolAnnotations(
        title="Verify Semantic Equivalence & Safety of Refactored Python Code",
        read_only_hint=True,
        destructive_hint=False,
        idempotent_hint=True,
        open_world_hint=False,
    ),
)
async def pylogicaudit_verify_refactor(
    old_code: Annotated[
        str | None,
        Field(
            default=None,
            description="Original Python code before refactoring / AI editing. Provide either `old_code` or `old_file_path`.",
        ),
    ] = None,
    new_code: Annotated[
        str | None,
        Field(
            default=None,
            description="Refactored or AI-upgraded Python code. Provide either `new_code` or `new_file_path`.",
        ),
    ] = None,
    old_file_path: Annotated[
        str | None,
        Field(default=None, description="Local file path to the original `.py` file."),
    ] = None,
    new_file_path: Annotated[
        str | None,
        Field(default=None, description="Local file path to the refactored `.py` file."),
    ] = None,
    function_name: Annotated[
        str | None,
        Field(
            default=None,
            description="Target function or `ClassName.method_name` to compare. Defaults to the first matching function.",
        ),
    ] = None,
    check_self_bugs: Annotated[
        bool,
        Field(
            default=True,
            description="If True (default), also checks the new version for standalone crashes/security bugs in addition to equivalence against `old_code`.",
        ),
    ] = True,
    per_condition_timeout: Annotated[
        float,
        Field(default=5.0, ge=1.0, le=20.0, description="Z3 solver timeout in seconds."),
    ] = 5.0,
    response_format: Annotated[
        ResponseFormatLiteral,
        Field(default="markdown", description="'markdown' or 'json'."),
    ] = "markdown",
) -> str:
    """Dual-check an AI-edited or refactored Python function against its pre-edit version using Z3.

    Performs two formal proofs in one call:
      1. Standalone vulnerability check on the new code (crashes, boundary errors, injection risks).
      2. Differential symbolic equivalence check proving whether ANY input causes the new code
         to return a different value or raise a different exception than the original code.
    """
    try:
        old_src, old_label = _load_python_source(
            old_code, old_file_path, param_hint="old_code / old_file_path"
        )
        new_src, new_label = _load_python_source(
            new_code, new_file_path, param_hint="new_code / new_file_path"
        )
        data = await asyncio.to_thread(
            _run_refactor_verify_sync,
            old_code=old_src,
            new_code=new_src,
            old_label=old_label,
            new_label=new_label,
            function_name=function_name,
            check_self_bugs=check_self_bugs,
            per_condition_timeout=per_condition_timeout,
        )
        if response_format == "json":
            return json.dumps(data, indent=2, ensure_ascii=False)
        return _format_refactor_markdown(data)
    except Exception as exc:
        return _format_actionable_error(exc)


@mcp.tool(
    name="pylogicaudit_audit_file",
    annotations=ToolAnnotations(
        title="Batch Formal Health Audit for Whole Python Module",
        read_only_hint=True,
        destructive_hint=False,
        idempotent_hint=True,
        open_world_hint=False,
    ),
)
async def pylogicaudit_audit_file(
    source_code: Annotated[
        str | None,
        Field(
            default=None,
            description="Full Python module source code. Provide either `source_code` or `file_path`.",
        ),
    ] = None,
    file_path: Annotated[
        str | None,
        Field(
            default=None,
            description="Local path to a `.py` module on disk (e.g., 'examples/order_wallet_module.py').",
        ),
    ] = None,
    max_functions: Annotated[
        int,
        Field(
            default=10,
            ge=1,
            le=25,
            description="Maximum number of functions/methods in the file to verify (1 to 25).",
        ),
    ] = 10,
    auto_repair: Annotated[
        bool,
        Field(
            default=False,
            description="If True, synthesizes Z3-verified fixes for buggy functions and returns a merged full-file unified diff.",
        ),
    ] = False,
    use_llm: Annotated[
        bool,
        Field(default=False, description="Use external LLM API if configured (default False)."),
    ] = False,
    per_condition_timeout: Annotated[
        float,
        Field(default=4.5, ge=1.0, le=15.0, description="Per-function Z3 timeout in seconds."),
    ] = 4.5,
    response_format: Annotated[
        ResponseFormatLiteral,
        Field(default="markdown", description="'markdown' or 'json'."),
    ] = "markdown",
) -> str:
    """Batch-verify multiple functions and class methods in a Python file and compute a 0-100 health score.

    Ideal as a pre-commit quality gate after finishing a Python module. Returns a per-function
    verification summary table, concrete counterexamples for any failing functions, and an
    optional merged unified diff across the entire file.
    """
    try:
        code, label = _load_python_source(source_code, file_path)
        data = await asyncio.to_thread(
            _run_batch_file_audit_sync,
            source_code=code,
            source_label=label,
            max_functions=max_functions,
            auto_repair=auto_repair,
            use_llm=use_llm,
            per_condition_timeout=per_condition_timeout,
        )
        if response_format == "json":
            return json.dumps(data, indent=2, ensure_ascii=False)
        return _format_batch_audit_markdown(data)
    except Exception as exc:
        return _format_actionable_error(exc)


@mcp.tool(
    name="pylogicaudit_scan_repo_hotspots",
    annotations=ToolAnnotations(
        title="Mine Bug-Prone Python Hotspots from Git History",
        read_only_hint=True,
        destructive_hint=False,
        idempotent_hint=True,
        open_world_hint=True,
    ),
)
async def pylogicaudit_scan_repo_hotspots(
    repo_path: Annotated[
        str,
        Field(
            default=".",
            description="Local Git repository directory path (e.g., '.') or remote GitHub HTTPS URL ('https://github.com/owner/repo').",
        ),
    ] = ".",
    max_commits: Annotated[
        int,
        Field(
            default=80,
            ge=1,
            le=500,
            description="Maximum Git commits to inspect in memory via `git cat-file -p` without checking out branches.",
        ),
    ] = 80,
    limit: Annotated[
        int,
        Field(default=10, ge=1, le=30, description="Number of ranked hotspot functions to return."),
    ] = 10,
    offset: Annotated[
        int,
        Field(default=0, ge=0, description="Pagination offset into ranked hotspots."),
    ] = 0,
    verify_top: Annotated[
        int,
        Field(
            default=0,
            ge=0,
            le=5,
            description="Optionally run Z3 formal verification immediately on the top N returned hotspots (0 to 5).",
        ),
    ] = 0,
    response_format: Annotated[
        ResponseFormatLiteral,
        Field(default="markdown", description="'markdown' or 'json'."),
    ] = "markdown",
) -> str:
    """Rank high-risk Python functions in a Git repository using checkout-free `git cat-file -p` DAG mining.

    Combines historical bug-fix commit frequency, cyclomatic complexity, risky arithmetic/indexing
    operations, missing type annotations, and I/O exposure to pinpoint functions most likely to
    harbor edge-case bugs, with optional immediate Z3 verification on the top candidates.
    """
    try:
        data = await asyncio.to_thread(
            _run_repo_hotspots_sync,
            repo_path=repo_path,
            max_commits=max_commits,
            limit=limit,
            offset=offset,
            verify_top=verify_top,
        )
        if response_format == "json":
            return json.dumps(data, indent=2, ensure_ascii=False)
        return _format_repo_hotspots_markdown(data)
    except Exception as exc:
        return _format_actionable_error(exc)


@mcp.tool(
    name="pylogicaudit_search_peps",
    annotations=ToolAnnotations(
        title="Search Python PEP Typing & Formal Contract Specifications",
        read_only_hint=True,
        destructive_hint=False,
        idempotent_hint=True,
        open_world_hint=False,
    ),
)
async def pylogicaudit_search_peps(
    query: Annotated[
        str,
        Field(
            default="",
            description="PEP number (e.g., '484', '593') or keyword (e.g., 'TypedDict', 'Annotated', 'Literal', 'contract'). Empty returns top typing/contract PEPs.",
        ),
    ] = "",
    only_typing_and_contracts: Annotated[
        bool,
        Field(
            default=True,
            description="If True (default), filters to PEPs relevant to Python type hints, contracts, and AI tool schemas.",
        ),
    ] = True,
    sync_live: Annotated[
        bool,
        Field(
            default=False,
            description="If True, scrapes https://peps.python.org/numerical/ to populate all ~748 PEPs into the local SQLite cache.",
        ),
    ] = False,
    limit: Annotated[
        int,
        Field(default=15, ge=1, le=50, description="Maximum PEP records to return (1 to 50)."),
    ] = 15,
    offset: Annotated[
        int,
        Field(default=0, ge=0, description="Pagination offset."),
    ] = 0,
    response_format: Annotated[
        ResponseFormatLiteral,
        Field(default="markdown", description="'markdown' or 'json'."),
    ] = "markdown",
) -> str:
    """Query Python Enhancement Proposals (PEPs) and their formal `icontract` synthesis rules."""
    try:
        data = await asyncio.to_thread(
            _search_peps_sync,
            query=query,
            only_typing_and_contracts=only_typing_and_contracts,
            sync_live=sync_live,
            limit=limit,
            offset=offset,
        )
        if response_format == "json":
            return json.dumps(data, indent=2, ensure_ascii=False)
        return _format_peps_markdown(data)
    except Exception as exc:
        return _format_actionable_error(exc)


# ==============================================================================
# MCP Resources & Workflow Prompts
# ==============================================================================


def collect_runtime_status() -> dict[str, Any]:
    db_path = resolve_default_db_path()
    kb = _ensure_pep_kb_seeded(db_path)
    cfg = LLMConfig(db_path=str(db_path))
    return {
        "server": SERVER_NAME,
        "version": __version__,
        "python_version": sys.version.split()[0],
        "default_transport": "stdio",
        "sqlite_db_path": str(db_path),
        "pep_stats": kb.summary_stats(),
        "graphviz_dot_available": is_graphviz_dot_available(),
        "public_cloud_sandbox_mode": is_public_cloud_mode(),
        "max_concurrent_z3_jobs": GLOBAL_VERIFICATION_LIMITER.max_concurrent,
        "external_llm_key_configured": cfg.has_valid_key,
    }


@mcp.resource(
    "pylogicaudit://status",
    name="pylogicaudit_status",
    title="PyLogicAudit Local Engine & Z3 Verifier Health",
    description="Runtime status of the local PyLogicAudit Z3 symbolic engine, SQLite PEP cache, and sandbox limits.",
    mime_type="application/json",
)
async def resource_engine_status() -> str:
    status = await asyncio.to_thread(collect_runtime_status)
    return json.dumps(status, indent=2, ensure_ascii=False)


@mcp.resource(
    "pylogicaudit://peps/{pep_number}",
    name="pylogicaudit_pep_detail",
    title="Python PEP Specification & Contract Rule by Number",
    description="Lookup a single Python PEP record and its formal `icontract` mapping rule by number (e.g., pylogicaudit://peps/484).",
    mime_type="application/json",
)
async def resource_pep_by_number(pep_number: str) -> str:
    clean_num = pep_number.strip()
    if not clean_num.isdigit():
        return json.dumps({"error": f"Invalid PEP number '{pep_number}' (digits expected)."})
    res = await asyncio.to_thread(
        _search_peps_sync,
        query=clean_num,
        only_typing_and_contracts=False,
        sync_live=False,
        limit=5,
        offset=0,
    )
    exact = next((it for it in res["items"] if it["number"] == int(clean_num)), None)
    if exact is None:
        return json.dumps(
            {
                "error": f"PEP {clean_num} not found in local SQLite cache.",
                "hint": "Call tool `pylogicaudit_search_peps` with `sync_live=True` to sync all official PEPs.",
            },
            ensure_ascii=False,
        )
    return json.dumps(exact, indent=2, ensure_ascii=False)


@mcp.prompt(
    name="pylogicaudit_verify_before_commit",
    title="Neuro-Symbolic Z3 Verification & Self-Healing Workflow",
    description="Guide the AI coding agent to formally verify newly written or refactored Python code with Z3 before presenting changes.",
)
async def prompt_verify_before_commit(
    file_path: str = "",
    is_refactor: str = "false",
) -> str:
    target_clause = f"目标文件 `{file_path}`" if file_path.strip() else "当前修改的 Python 代码"
    refactor_flag = is_refactor.strip().lower() in {"true", "1", "yes"}
    if refactor_flag:
        return (
            f"请对 {target_clause} 执行 PyLogicAudit 重构安全双检闭环：\n"
            "1. 调用 `pylogicaudit_verify_refactor` 传入修改前后的代码，同步检查新版自身崩溃风险与新旧版本语义漂移反例。\n"
            "2. 若发现 `divergence_found` 或自身反例，阅读返回的精确触发输入与变量轨迹，判断是否为非预期逻辑漂移并修正代码。\n"
            "3. 修正后再次调用工具复验，直到 `overall_verdict` 达到 `verified_equivalent_and_safe`。"
        )
    return (
        f"请对 {target_clause} 执行 PyLogicAudit 神经-符号形式化验证闭环：\n"
        "1. 根据函数业务意图，构思 1–3 条关键后置不变量（`postconditions`，例如长度上限、非负约束、返回值结构），"
        "连同代码一起调用 `pylogicaudit_audit_code`（整文件体检可调用 `pylogicaudit_audit_file`）。\n"
        "2. 若 Z3 检出 0 误报触发反例（`counterexample_found`），根据反例输入与故障行号修复边界条件。\n"
        "3. 修复后重新调用 `pylogicaudit_audit_code` 复核，确保所有反例清零后再提交最终结果。"
    )


# ==============================================================================
# CLI Entrypoint (`pylogicaudit-mcp` / `python -m mcp_server`)
# ==============================================================================


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="pylogicaudit-mcp",
        description="PyLogicAudit Standard Local MCP Server (bundles LibCST + icontract + CrossHair/Z3)",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )
    parser.add_argument(
        "--transport",
        choices=["stdio", "streamable-http"],
        default="stdio",
        help="MCP transport protocol (default: 'stdio' for local IDE integration).",
    )
    parser.add_argument(
        "--host",
        default="127.0.0.1",
        help="Bind host when using --transport streamable-http (default: 127.0.0.1).",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=8001,
        help="Bind port when using --transport streamable-http (default: 8001).",
    )
    parser.add_argument(
        "--check",
        action="store_true",
        help="Run a local self-check printing engine status and registered MCP tools, then exit.",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    if args.check:
        tools = asyncio.run(mcp.list_tools())
        resources = asyncio.run(mcp.list_resources())
        prompts = asyncio.run(mcp.list_prompts())
        info = collect_runtime_status()
        info["registered_tools"] = [t.name for t in tools]
        info["registered_resources"] = [str(r.uri) for r in resources]
        info["registered_prompts"] = [p.name for p in prompts]
        print(json.dumps(info, indent=2, ensure_ascii=False))
        return 0

    if args.transport == "stdio":
        mcp.run(transport="stdio")
    else:
        mcp.run(transport="streamable-http", host=args.host, port=args.port)
    return 0


if __name__ == "__main__":
    sys.exit(main())
