"""
Module 5: Fault Microscope (`PySnooper` + `Graphviz` + `lolviz`) & Verified Repair (CEGIR)
==========================================================================================
Provides post-counterexample diagnostic visualization and formal patch verification:
  1. `PySnooper` dynamic step-by-step execution trace capture on Z3 counterexamples.
  2. `Graphviz` AST / Control-Flow fault-path highlighting (marking executed vs crash nodes).
  3. `lolviz` memory object pointer graph generation for counterexample payloads, plus
     Git `Commit -> Tree -> Blob` internal object DAG rendering.
  4. Counterexample-Guided Inductive Repair (CEGIR): synthesizes a candidate fix (via
     DeepSeek Reasoner or offline AST guard templates), generates a unified Git diff,
     and re-verifies the patched code with `CrossHair (Z3)`!
"""

from __future__ import annotations

import ast
from dataclasses import asdict, dataclass
import difflib
import io
import os
from pathlib import Path
import re
import shutil
import tempfile
from typing import Any

import graphviz
import lolviz
import pysnooper

from engine.cst_surgeon import inspect_function_signature, write_and_load_module
from engine.symbolic_runner import CounterexampleFinding, SymbolicVerificationEngine, VerificationReport

# Auto-add common Windows Graphviz installation paths if `dot` isn't on PATH yet
for _gv_dir in (
    r"C:\Program Files\Graphviz\bin",
    r"C:\Program Files (x86)\Graphviz\bin",
):
    if os.path.isdir(_gv_dir) and _gv_dir not in os.environ.get("PATH", ""):
        os.environ["PATH"] = f"{_gv_dir};{os.environ.get('PATH', '')}"


def is_graphviz_dot_available() -> bool:
    """Return True if the system `dot` binary is installed and callable."""
    return shutil.which("dot") is not None


@dataclass
class FaultMicroscopeArtifact:
    """Complete visual & trace diagnostics for a single counterexample."""

    pysnooper_trace: str
    executed_lines: list[int]
    fault_line: int
    ast_fault_dot: str
    lolviz_memory_dot: str
    ast_svg_path: str = ""
    lolviz_svg_path: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class VerifiedRepairReport:
    """Three-in-one repair deliverable: plain diagnosis plan + diff + verified replacement code."""

    patch_source: str  # "deepseek_reasoner", "offline_guard_template", "advisory_only", or "user_supplied"
    root_cause_cn: str
    repair_strategies: list[dict[str, str]]
    patched_code: str
    unified_diff: str
    counterexample_eliminated: bool
    secondary_verification_status: str
    recheck_elapsed_seconds: float

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def build_repair_diagnosis_plan(
    finding: CounterexampleFinding, fault_line: int = 0
) -> tuple[str, list[dict[str, str]]]:
    """
    Generate human-readable Chinese root-cause explanation and multi-strategy
    business repair recommendations so developers understand WHY the bug happens
    and can pick the exact business semantics they want.
    """
    line_hint = f"第 {fault_line} 行" if fault_line > 0 else "函数内部"
    exc = finding.exception_type
    call = finding.call_expression

    if exc == "ZeroDivisionError":
        root = (
            f"当传入极端输入 `{call}` 时，参与除法运算的分母（或集合长度）在 {line_hint} 变为 0，"
            "导致 Python 抛出未捕获的 `ZeroDivisionError` 除零崩溃。"
        )
        strategies = [
            {
                "name": "策略 A：安全默认值兜底（下方替代代码已采用）",
                "detail": "在除法前判断集合是否为空（`if not seq: return 0.0`），适合监控统计、聚合打分等允许空数据时返回 0 的场景。",
            },
            {
                "name": "策略 B：显式业务异常拦截",
                "detail": "如果空数据在业务上属于非法状态（0 分与无数据含义不同），建议改为 `if not seq: raise ValueError('输入数据为空，无法计算均值')`，交由上层统一提示。",
            },
        ]
    elif exc in {"IndexError", "KeyError"}:
        root = (
            f"在输入 `{call}` 下，代码在 {line_hint} 直接按固定下标或键名取值，"
            f"但目标容器为空或缺少对应键，触发了 `{exc}` 越界/缺键崩溃。"
        )
        strategies = [
            {
                "name": "策略 A：使用安全访问接口",
                "detail": "字典改用 `dict.get(key, default)`，列表切片前增加 `if not items:` 长度判空守卫。",
            },
            {
                "name": "策略 B：入口契约校验",
                "detail": "在函数开头校验必需字段与最小长度，缺失时抛出带有明确字段提示的 `ValueError`。",
            },
        ]
    elif finding.failure_kind == "postcondition_violation" and ".." in call:
        root = (
            f"在输入 `{call}` 下，函数未对外部传入的路径参数做目录逃逸过滤，"
            "导致拼接后的输出路径包含 `../` 或空字节，存在 AI 工具路径穿越越权读写风险。"
        )
        strategies = [
            {
                "name": "策略 A：路径清洗与标准化（下方替代代码已采用）",
                "detail": "移除空字节 `\\x00` 与 `..` 相对跳转片段，阻断目录逃逸。",
            },
            {
                "name": "策略 B：沙箱根目录强约束（推荐生产环境）",
                "detail": "使用 `Path(base_dir, user_path).resolve().is_relative_to(base_dir)` 严格校验最终真实路径，越界直接拒绝并抛出 `PermissionError`。",
            },
        ]
    elif finding.failure_kind == "postcondition_violation":
        root = (
            f"在边界输入 `{call}` 下，函数虽未抛出异常，但返回结果违背了文档或契约承诺的后置不变量（{finding.message}）。"
        )
        strategies = [
            {
                "name": "策略 A：在返回前补做不变量归一化（下方替代代码已采用）",
                "detail": "在截断、格式化或变换逻辑完成后，再次执行边界清理（如 `.strip('-')`），确保返回值恒满足契约。",
            },
            {
                "name": "策略 B：调整前置参数约束",
                "detail": "若该极端组合在业务上不应被允许，应在函数入口显式校验并拒绝该输入。",
            },
        ]
    else:
        root = (
            f"在极端输入 `{call}` 下，函数在 {line_hint} 触发了 `{exc}`（{finding.actual_return_or_error}）。"
        )
        strategies = [
            {
                "name": "策略 A：针对反例补充边界前置校验",
                "detail": "根据上方 PySnooper 慢动作轨迹定位变量异常点，增加类型/范围判空分支。",
            },
            {
                "name": "策略 B：将反例固化为回归单元测试",
                "detail": "将自动生成的 `unittest` 复现脚本加入项目测试集，防止后续迭代再次引入同类缺陷。",
            },
        ]
    return root, strategies


def capture_pysnooper_trace(
    transformed_code: str,
    fn_name: str,
    args_repr: list[str],
    kwargs_repr: dict[str, str],
) -> tuple[str, list[int], int]:
    """
    Replay a counterexample under `@pysnooper.snoop()` into an in-memory buffer.
    Returns `(trace_text, sorted_executed_line_numbers, fault_line_number)`.
    """
    trace_buf = io.StringIO()

    with tempfile.TemporaryDirectory() as tmpdir:
        mod_file = Path(tmpdir) / "snoop_target.py"
        mod = write_and_load_module(transformed_code, mod_file, "snoop_target")
        raw_fn = getattr(mod, fn_name)

        # Unwrap icontract checkers if present so PySnooper traces every internal line of the body!
        inner_fn = getattr(raw_fn, "__wrapped__", raw_fn)
        snooped_fn = pysnooper.snoop(trace_buf, depth=1, color=False)(inner_fn)

        eval_ns = dict(mod.__dict__)
        pos_vals = [eval(a, eval_ns) for a in args_repr]  # noqa: S307
        kw_vals = {k: eval(v, eval_ns) for k, v in kwargs_repr.items()}  # noqa: S307

        try:
            # First run raw_fn if postcondition violation only triggers on @ensure wrapper
            snooped_fn(*pos_vals, **kw_vals)
        except Exception:
            pass

    trace_text = trace_buf.getvalue()
    executed: set[int] = set()
    fault_line = 0

    # PySnooper lines look like: `10:22:31.123456 line        14     return sum(scores) / len(scores)`
    # and exception lines look like: `10:22:31.123500 exception   14     return sum(scores) / len(scores)`
    for line in trace_text.splitlines():
        m_line = re.search(r"\b(call|line|return|exception)\s+(\d+)\b", line)
        if m_line:
            kind, lno_str = m_line.group(1), m_line.group(2)
            lno = int(lno_str)
            executed.add(lno)
            if kind == "exception":
                fault_line = lno

    if not fault_line and executed:
        fault_line = max(executed)

    return trace_text, sorted(executed), fault_line


def build_ast_fault_graphviz(
    source_code: str,
    fn_name: str,
    executed_lines: list[int] | None = None,
    fault_line: int = 0,
) -> graphviz.Digraph:
    """
    Construct a styled `graphviz.Digraph` visualizing the target function's AST
    statement & branch structure, coloring executed nodes and highlighting the
    exact crashing / contract-violating statement in crimson red.
    """
    exec_set = set(executed_lines or [])
    dot = graphviz.Digraph(
        name=f"AST_Fault_{fn_name}",
        comment=f"VeriPy-Shield Fault Path for {fn_name}",
    )
    dot.attr(rankdir="TB", fontname="Consolas", bgcolor="transparent")
    dot.attr(
        "node",
        shape="box",
        style="rounded,filled",
        fontname="Consolas",
        fontsize="10",
    )
    dot.attr("edge", color="#64748b", arrowsize="0.7")

    tree = ast.parse(source_code)
    target_fn: ast.FunctionDef | ast.AsyncFunctionDef | None = None
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name == fn_name:
            target_fn = node
            break

    if target_fn is None:
        dot.node("missing", f"Function {fn_name} not found", fillcolor="#fee2e2")
        return dot

    root_id = f"fn_{target_fn.lineno}"
    args_sig = ", ".join(a.arg for a in target_fn.args.args)
    dot.node(
        root_id,
        f"def {fn_name}({args_sig}) [L{target_fn.lineno}]",
        fillcolor="#dbeafe",
        color="#2563eb",
        penwidth="1.6",
    )

    counter = 0

    def add_stmt_block(stmts: list[ast.stmt], parent_id: str, edge_label: str = "") -> str:
        nonlocal counter
        prev_id = parent_id
        for stmt in stmts:
            # Skip pure docstring Expr node
            if (
                isinstance(stmt, ast.Expr)
                and isinstance(stmt.value, ast.Constant)
                and isinstance(stmt.value.value, str)
            ):
                continue

            counter += 1
            lno = getattr(stmt, "lineno", 0)
            nid = f"s_{counter}_L{lno}"
            snippet = ast.unparse(stmt).splitlines()[0]
            if len(snippet) > 48:
                snippet = snippet[:45] + "..."
            label = f"[L{lno}] {type(stmt).__name__}: {snippet}"

            if lno == fault_line and fault_line > 0:
                fill, border, pw = "#fecaca", "#dc2626", "2.2"
            elif lno in exec_set:
                fill, border, pw = "#fef3c7", "#d97706", "1.5"
            else:
                fill, border, pw = "#f8fafc", "#94a3b8", "1.0"

            dot.node(nid, label, fillcolor=fill, color=border, penwidth=pw)
            dot.edge(prev_id, nid, label=edge_label, fontsize="9")
            edge_label = ""

            if isinstance(stmt, ast.If):
                then_end = add_stmt_block(stmt.body, nid, edge_label="True")
                if stmt.orelse:
                    add_stmt_block(stmt.orelse, nid, edge_label="False")
                prev_id = then_end
            elif isinstance(stmt, (ast.For, ast.AsyncFor, ast.While)):
                prev_id = add_stmt_block(stmt.body, nid, edge_label="loop")
            else:
                prev_id = nid
        return prev_id

    add_stmt_block(target_fn.body, root_id)
    return dot


def build_lolviz_memory_dot(
    args_repr: list[str],
    kwargs_repr: dict[str, str],
) -> str:
    """
    Use classroom library `lolviz` (`lolviz.objviz`) to generate a memory-reference
    pointer graph DOT string for the exact counterexample input objects!
    """
    payload: dict[str, Any] = {}
    for idx, raw_a in enumerate(args_repr):
        try:
            payload[f"arg_{idx}"] = ast.literal_eval(raw_a)
        except Exception:
            payload[f"arg_{idx}"] = raw_a

    for k, raw_v in kwargs_repr.items():
        try:
            payload[k] = ast.literal_eval(raw_v)
        except Exception:
            payload[k] = raw_v

    gv = lolviz.objviz(payload)
    return gv.source


def build_git_dag_graphviz(dag_edges: list[dict[str, str]]) -> graphviz.Digraph:
    """
    Render Git's internal `Commit -> Tree -> Blob` object graph mined via `git cat-file -p`.
    """
    dot = graphviz.Digraph(name="Git_Internal_DAG", comment="Git Object Model (cat-file -p)")
    dot.attr(rankdir="LR", fontname="Consolas", bgcolor="transparent")
    dot.attr("node", style="rounded,filled", shape="box", fontname="Consolas", fontsize="10")

    def _style_for(label: str) -> tuple[str, str]:
        if label.startswith("commit:"):
            return "#fde68a", "#b45309"
        if label.startswith("tree:"):
            return "#bbf7d0", "#15803d"
        return "#e0e7ff", "#4338ca"

    seen_nodes: set[str] = set()
    for edge in dag_edges:
        src = edge["src"]
        dst = edge["dst"]
        rel = edge.get("relation", "")
        for n in (src, dst):
            if n not in seen_nodes:
                fill, border = _style_for(n)
                dot.node(n, n, fillcolor=fill, color=border)
                seen_nodes.add(n)
        dot.edge(src, dst, label=rel, fontsize="8", color="#64748b")

    return dot


def inspect_fault_with_microscope(
    transformed_code: str,
    finding: CounterexampleFinding,
    output_dir: str | Path | None = None,
) -> FaultMicroscopeArtifact:
    """
    Run all 3 diagnostic visualizers (`PySnooper` + `Graphviz AST` + `lolviz`) on a
    verified counterexample, optionally exporting `.svg` files if `dot` is installed.
    """
    trace_txt, exec_lines, fault_lno = capture_pysnooper_trace(
        transformed_code=transformed_code,
        fn_name=finding.function_name,
        args_repr=finding.args_repr,
        kwargs_repr=finding.kwargs_repr,
    )
    if not fault_lno:
        fault_lno = finding.line_number

    ast_gv = build_ast_fault_graphviz(
        source_code=transformed_code,
        fn_name=finding.function_name,
        executed_lines=exec_lines,
        fault_line=fault_lno,
    )
    lolviz_dot = build_lolviz_memory_dot(finding.args_repr, finding.kwargs_repr)

    ast_svg = ""
    lol_svg = ""
    if output_dir is not None and is_graphviz_dot_available():
        out_p = Path(output_dir)
        out_p.mkdir(parents=True, exist_ok=True)
        try:
            ast_rendered = ast_gv.render(
                filename=f"{finding.function_name}_ast_fault",
                directory=str(out_p),
                format="svg",
                cleanup=True,
            )
            ast_svg = str(ast_rendered)
            lol_src = graphviz.Source(lolviz_dot)
            lol_rendered = lol_src.render(
                filename=f"{finding.function_name}_lolviz_mem",
                directory=str(out_p),
                format="svg",
                cleanup=True,
            )
            lol_svg = str(lol_rendered)
        except Exception:
            pass

    return FaultMicroscopeArtifact(
        pysnooper_trace=trace_txt,
        executed_lines=exec_lines,
        fault_line=fault_lno,
        ast_fault_dot=ast_gv.source,
        lolviz_memory_dot=lolviz_dot,
        ast_svg_path=ast_svg,
        lolviz_svg_path=lol_svg,
    )


def _synthesize_offline_defensive_patch(
    original_code: str,
    fn_name: str,
    finding: CounterexampleFinding,
) -> str | None:
    """
    Deterministic AST/pattern repair synthesizer for common bug classes when no LLM key
    is configured (e.g., ZeroDivisionError on empty slice/list, trailing '-' after slice
    truncation, or '../' path traversal sanitization).
    """
    lines = original_code.splitlines()

    # Case 1: ZeroDivisionError on `sum(X) / len(X)` or `/ len(var)`
    if finding.exception_type == "ZeroDivisionError":
        new_lines: list[str] = []
        changed = False
        for line in lines:
            m_div = re.match(r"^(\s*)return\s+(.+?)\s*/\s*len\((\w+)\)\s*$", line)
            if m_div:
                indent, numer, seq_var = m_div.group(1), m_div.group(2), m_div.group(3)
                new_lines.append(f"{indent}if not {seq_var}:")
                new_lines.append(f"{indent}    return 0.0")
                new_lines.append(line)
                changed = True
            else:
                new_lines.append(line)
        if changed:
            return "\n".join(new_lines) + "\n"

    # Case 2: Slug truncation leaving trailing/leading '-' (`cleaned = cleaned[:max_length]`)
    if finding.failure_kind == "postcondition_violation" and "[:max_length]" in original_code:
        patched = re.sub(
            r"(\w+)\s*=\s*\1\[:max_length\]",
            r'\1 = \1[:max_length].strip("-")',
            original_code,
        )
        if patched != original_code:
            return patched

    # Case 3: Path traversal `'..'` or null byte in output path
    if finding.failure_kind == "postcondition_violation" and ".." in finding.call_expression:
        info = inspect_function_signature(original_code, fn_name)
        path_params = [
            p.name for p in info.parameters if any(k in p.name.lower() for k in ("path", "file"))
        ]
        if path_params:
            p0 = path_params[0]
            new_lines = []
            inserted = False
            for line in lines:
                new_lines.append(line)
                if not inserted and line.lstrip().startswith(("def ", "async def ")) and fn_name in line:
                    # Insert guard right after function header (or docstring handled safely below)
                    pass
            # Use AST to find exact first body line after docstring
            tree = ast.parse(original_code)
            for node in ast.walk(tree):
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name == fn_name:
                    first_stmt = node.body[0]
                    insert_idx = first_stmt.end_lineno if (
                        isinstance(first_stmt, ast.Expr)
                        and isinstance(first_stmt.value, ast.Constant)
                        and isinstance(first_stmt.value.value, str)
                    ) else (first_stmt.lineno - 1)
                    body_indent = " " * (first_stmt.col_offset)
                    guard = [
                        f'{body_indent}{p0} = {p0}.replace("\\x00", "").replace("..", "")',
                    ]
                    patched_lines = [*lines[:insert_idx], *guard, *lines[insert_idx:]]
                    return "\n".join(patched_lines) + "\n"

    return None


def synthesize_and_verify_patch(
    engine: SymbolicVerificationEngine,
    original_code: str,
    fn_name: str,
    finding: CounterexampleFinding,
    pysnooper_trace: str = "",
    use_llm: bool = True,
    candidate_patch_override: str | None = None,
    fault_line: int = 0,
) -> VerifiedRepairReport:
    """
    Counterexample-Guided Inductive Repair (CEGIR):
      1. Builds a plain-Chinese root-cause diagnosis & multi-strategy business plan.
      2. Generates a candidate replacement function via `deepseek-reasoner` (or offline
         AST guard template, or user-supplied candidate).
      3. Computes clean unified diff (`git diff` style).
      4. Re-runs `SymbolicVerificationEngine.verify_function` (`CrossHair / Z3`) on the
         replacement code to formally verify that the counterexample is eliminated!
    """
    root_cause_cn, strategies = build_repair_diagnosis_plan(
        finding, fault_line=fault_line or finding.line_number
    )
    patched_code: str | None = None
    patch_source = "offline_guard_template"

    if candidate_patch_override:
        patched_code = candidate_patch_override
        patch_source = "user_supplied"
    elif use_llm and engine.llm_config.has_valid_key:
        try:
            patched_code, _, _ = engine.synthesizer.generate_verified_patch_with_llm(
                original_code=original_code,
                fn_name=fn_name,
                counterexample_summary=f"{finding.call_expression} -> {finding.actual_return_or_error}",
                pysnooper_trace=pysnooper_trace,
            )
            if patched_code:
                patch_source = f"llm:{engine.llm_config.reasoning_model}"
        except Exception:
            patched_code = None

    if not patched_code:
        patched_code = _synthesize_offline_defensive_patch(original_code, fn_name, finding)
        patch_source = "offline_guard_template"

    if not patched_code:
        return VerifiedRepairReport(
            patch_source="advisory_only",
            root_cause_cn=root_cause_cn,
            repair_strategies=strategies,
            patched_code="",
            unified_diff="",
            counterexample_eliminated=False,
            secondary_verification_status="advisory_only",
            recheck_elapsed_seconds=0.0,
        )

    diff_lines = list(
        difflib.unified_diff(
            original_code.splitlines(keepends=True),
            patched_code.splitlines(keepends=True),
            fromfile=f"a/{fn_name}.py",
            tofile=f"b/{fn_name}.py",
        )
    )
    unified_diff = "".join(diff_lines)

    recheck: VerificationReport = engine.verify_function(
        source_code=patched_code,
        target_fn_name=fn_name,
        use_llm=False,  # Reuse deterministic/cached contracts during verification recheck
    )
    eliminated = len(recheck.findings) == 0

    return VerifiedRepairReport(
        patch_source=patch_source,
        root_cause_cn=root_cause_cn,
        repair_strategies=strategies,
        patched_code=patched_code,
        unified_diff=unified_diff,
        counterexample_eliminated=eliminated,
        secondary_verification_status=recheck.status,
        recheck_elapsed_seconds=recheck.elapsed_seconds,
    )
