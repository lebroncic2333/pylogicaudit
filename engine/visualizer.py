"""
Module 5: Fault Microscope (`PySnooper` + `Graphviz` + `lolviz`) & Multi-Round CEGIR (V3)
=========================================================================================
Provides post-counterexample diagnostic visualization and multi-round formal patch repair:
  1. `PySnooper` trace capture supporting both standalone functions and U1 class methods.
  2. `Graphviz` AST fault-path highlighting locating methods inside classes cleanly.
  3. `lolviz` memory object pointer graph & Git `Commit -> Tree -> Blob` DAG rendering.
  4. **U3 Multi-Round CEGIR Loop (up to 2 rounds)**: invokes structured DeepSeek Reasoner
     (with AST signature guard & surgical LibCST method splicing) or offline guard
     templates, re-verifies with Z3, and feeds any residual counterexample back into
     Round 2 if Round 1 did not eliminate all edge cases!
"""

from __future__ import annotations

import ast
from dataclasses import asdict, dataclass, field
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

from engine.cst_surgeon import (
    _locate_target_ast_node,
    inspect_function_signature,
    normalize_partial_source,
    write_and_load_module,
)
from engine.symbolic_runner import (
    CounterexampleFinding,
    SymbolicVerificationEngine,
    VerificationReport,
)

for _gv_dir in (
    r"C:\Program Files\Graphviz\bin",
    r"C:\Program Files (x86)\Graphviz\bin",
):
    if os.path.isdir(_gv_dir) and _gv_dir not in os.environ.get("PATH", ""):
        os.environ["PATH"] = f"{_gv_dir};{os.environ.get('PATH', '')}"


def is_graphviz_dot_available() -> bool:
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
    original_fault_line: int = 0
    original_executed_lines: list[int] = field(default_factory=list)
    function_start_line: int = 0
    function_end_line: int = 0

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class VerifiedRepairReport:
    """Three-in-one repair deliverable with multi-round CEGIR tracking."""

    patch_source: str
    root_cause_cn: str
    repair_strategies: list[dict[str, str]]
    patched_code: str
    unified_diff: str
    counterexample_eliminated: bool
    secondary_verification_status: str
    recheck_elapsed_seconds: float
    cegir_rounds_used: int = 1

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def build_repair_diagnosis_plan(
    finding: CounterexampleFinding, fault_line: int = 0
) -> tuple[str, list[dict[str, str]]]:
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
                "name": "策略 A：使用安全访问接口（下方替代代码已采用）",
                "detail": "字典改用 `dict.get(key, default)` 或先判键存在 `if key not in data:`，列表切片前增加长度判空守卫。",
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
    entry_fn_name: str = "",
) -> tuple[str, list[int], int]:
    """
    Replay a counterexample under `@pysnooper.snoop()`.
    For class methods (`Class.method`), attaches `pysnooper.snoop` directly onto the
    underlying method on the class before invoking the top-level entry wrapper!
    """
    trace_buf = io.StringIO()
    call_target_name = entry_fn_name or fn_name

    with tempfile.TemporaryDirectory() as tmpdir:
        mod_file = Path(tmpdir) / "snoop_target.py"
        mod = write_and_load_module(transformed_code, mod_file, "snoop_target")

        eval_ns = dict(mod.__dict__)
        pos_vals = [eval(a, eval_ns) for a in args_repr]  # noqa: S307
        kw_vals = {k: eval(v, eval_ns) for k, v in kwargs_repr.items()}  # noqa: S307

        if "." in fn_name and hasattr(mod, call_target_name):
            cls_name, meth_name = fn_name.split(".", 1)
            cls_obj = getattr(mod, cls_name, None)
            if cls_obj is not None and meth_name in cls_obj.__dict__:
                raw_attr = cls_obj.__dict__[meth_name]
                if isinstance(raw_attr, staticmethod):
                    setattr(
                        cls_obj,
                        meth_name,
                        staticmethod(pysnooper.snoop(trace_buf, depth=1, color=False)(raw_attr.__func__)),
                    )
                elif isinstance(raw_attr, classmethod):
                    setattr(
                        cls_obj,
                        meth_name,
                        classmethod(pysnooper.snoop(trace_buf, depth=1, color=False)(raw_attr.__func__)),
                    )
                else:
                    setattr(
                        cls_obj,
                        meth_name,
                        pysnooper.snoop(trace_buf, depth=1, color=False)(raw_attr),
                    )
            entry_callable = getattr(mod, call_target_name)
            inner_entry = getattr(entry_callable, "__wrapped__", entry_callable)
            try:
                inner_entry(*pos_vals, **kw_vals)
            except Exception:
                pass
        else:
            raw_fn = getattr(mod, call_target_name)
            inner_fn = getattr(raw_fn, "__wrapped__", raw_fn)
            snooped_fn = pysnooper.snoop(trace_buf, depth=1, color=False)(inner_fn)
            try:
                snooped_fn(*pos_vals, **kw_vals)
            except Exception:
                pass

    trace_text = trace_buf.getvalue()
    executed: set[int] = set()
    fault_line = 0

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
    exec_set = set(executed_lines or [])
    safe_graph_name = re.sub(r"[^a-zA-Z0-9_]", "_", fn_name)
    dot = graphviz.Digraph(
        name=f"AST_Fault_{safe_graph_name}",
        comment=f"PyLogicAudit Fault Path for {fn_name}",
    )
    dot.attr(rankdir="TB", fontname="Consolas", bgcolor="transparent")
    dot.attr("node", shape="box", style="rounded,filled", fontname="Consolas", fontsize="10")
    dot.attr("edge", color="#64748b", arrowsize="0.7")

    tree = ast.parse(normalize_partial_source(source_code))
    try:
        target_fn, _ = _locate_target_ast_node(tree, fn_name)
    except ValueError:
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
            elif isinstance(stmt, ast.With):
                prev_id = add_stmt_block(stmt.body, nid, edge_label="with")
            else:
                prev_id = nid
        return prev_id

    add_stmt_block(target_fn.body, root_id)
    return dot


def build_lolviz_memory_dot(
    args_repr: list[str],
    kwargs_repr: dict[str, str],
) -> str:
    payload: dict[str, Any] = {}
    for idx, raw_a in enumerate(args_repr):
        try:
            payload[f"arg_{idx}"] = ast.literal_eval(raw_a)
        except Exception:
            payload[f"arg_{idx}"] = raw_a

    for k, raw_v in kwargs_repr.items():
        clean_k = k[len("_ctor_") :] if k.startswith("_ctor_") else k
        try:
            payload[clean_k] = ast.literal_eval(raw_v)
        except Exception:
            payload[clean_k] = raw_v

    gv = lolviz.objviz(payload)
    return gv.source


def build_git_dag_graphviz(dag_edges: list[dict[str, str]]) -> graphviz.Digraph:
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


def map_transformed_lines_to_original(
    original_code: str,
    transformed_code: str,
    fn_name: str,
    tx_fault_line: int,
    tx_executed_lines: list[int],
) -> tuple[int, list[int], int, int]:
    """
    Accurately map statement line numbers from LibCST `transformed_code` back to the
    user's `original_code` editor lines (even when headers/contracts were injected above
    or multi-line I/O calls were collapsed).
    Returns `(original_fault_line, original_executed_lines, fn_start_line, fn_end_line)`.
    """
    try:
        orig_tree = ast.parse(normalize_partial_source(original_code))
        tx_tree = ast.parse(normalize_partial_source(transformed_code))
        orig_fn, _ = _locate_target_ast_node(orig_tree, fn_name)
        tx_fn, _ = _locate_target_ast_node(tx_tree, fn_name)
    except Exception:
        return tx_fault_line, list(tx_executed_lines), 0, 0

    fn_start = getattr(orig_fn, "lineno", 1)
    fn_end = getattr(orig_fn, "end_lineno", fn_start)
    line_map: dict[int, int] = {getattr(tx_fn, "lineno", 1): fn_start}
    return_lines_orig: list[int] = []

    def _align_blocks(o_stmts: list[ast.stmt], t_stmts: list[ast.stmt]) -> None:
        for o_s, t_s in zip(o_stmts, t_stmts):
            o_start = getattr(o_s, "lineno", fn_start)
            o_end = getattr(o_s, "end_lineno", o_start)
            t_start = getattr(t_s, "lineno", 1)
            t_end = getattr(t_s, "end_lineno", t_start)
            for tl in range(t_start, t_end + 1):
                offset = min(tl - t_start, max(0, o_end - o_start))
                line_map[tl] = o_start + offset
            if isinstance(o_s, ast.Return):
                return_lines_orig.append(o_start)

            for attr in ("body", "orelse", "finalbody"):
                o_sub = getattr(o_s, attr, None)
                t_sub = getattr(t_s, attr, None)
                if isinstance(o_sub, list) and isinstance(t_sub, list):
                    _align_blocks(o_sub, t_sub)
            if isinstance(o_s, ast.Try) and isinstance(t_s, ast.Try):
                for oh, th in zip(o_s.handlers, t_s.handlers):
                    _align_blocks(oh.body, th.body)

    _align_blocks(orig_fn.body, tx_fn.body)

    mapped_exec = sorted(
        {line_map[l] for l in tx_executed_lines if l in line_map}
    )

    if tx_fault_line in line_map:
        mapped_fault = line_map[tx_fault_line]
    elif mapped_exec:
        mapped_fault = mapped_exec[-1]
    elif return_lines_orig:
        mapped_fault = return_lines_orig[-1]
    else:
        mapped_fault = fn_start

    return mapped_fault, mapped_exec, fn_start, fn_end


def inspect_fault_with_microscope(
    transformed_code: str,
    finding: CounterexampleFinding,
    output_dir: str | Path | None = None,
    original_code: str | None = None,
) -> FaultMicroscopeArtifact:
    trace_txt, exec_lines, fault_lno = capture_pysnooper_trace(
        transformed_code=transformed_code,
        fn_name=finding.function_name,
        args_repr=finding.args_repr,
        kwargs_repr=finding.kwargs_repr,
        entry_fn_name=finding.entry_function_name,
    )
    if not fault_lno:
        fault_lno = finding.line_number

    if original_code:
        orig_fault, orig_exec, fn_start, fn_end = map_transformed_lines_to_original(
            original_code=original_code,
            transformed_code=transformed_code,
            fn_name=finding.function_name,
            tx_fault_line=fault_lno,
            tx_executed_lines=exec_lines,
        )
        ast_gv = build_ast_fault_graphviz(
            source_code=original_code,
            fn_name=finding.function_name,
            executed_lines=orig_exec,
            fault_line=orig_fault,
        )
    else:
        orig_fault, orig_exec, fn_start, fn_end = fault_lno, list(exec_lines), 0, 0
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
        safe_fn = re.sub(r"[^a-zA-Z0-9_]", "_", finding.function_name)
        try:
            ast_rendered = ast_gv.render(
                filename=f"{safe_fn}_ast_fault",
                directory=str(out_p),
                format="svg",
                cleanup=True,
            )
            ast_svg = str(ast_rendered)
            lol_src = graphviz.Source(lolviz_dot)
            lol_rendered = lol_src.render(
                filename=f"{safe_fn}_lolviz_mem",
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
        original_fault_line=orig_fault,
        original_executed_lines=orig_exec,
        function_start_line=fn_start,
        function_end_line=fn_end,
    )


def _synthesize_offline_defensive_patch(
    original_code: str,
    fn_name: str,
    finding: CounterexampleFinding,
) -> str | None:
    clean_orig = normalize_partial_source(original_code)
    lines = clean_orig.splitlines()

    # Case 1: ZeroDivisionError on `/ len(var)` or scalar `/ denom_var`
    if finding.exception_type == "ZeroDivisionError":
        new_lines: list[str] = []
        changed = False
        for line in lines:
            m_div = re.match(r"^(\s*)return\s+(.+?)\s*/\s*len\((\w+)\)\s*$", line)
            m_scalar_div = re.match(r"^(\s*)return\s+(.+?)\s*(/{1,2}|%)\s*([a-zA-Z_]\w*)\s*$", line)
            if m_div:
                indent, _, seq_var = m_div.group(1), m_div.group(2), m_div.group(3)
                new_lines.append(f"{indent}if not {seq_var}:")
                new_lines.append(f"{indent}    return 0.0")
                new_lines.append(line)
                changed = True
            elif m_scalar_div:
                indent, op, denom_var = (
                    m_scalar_div.group(1),
                    m_scalar_div.group(3),
                    m_scalar_div.group(4),
                )
                zero_val = "0.0" if op == "/" else "0"
                new_lines.append(f"{indent}if {denom_var} == 0:")
                new_lines.append(f"{indent}    return {zero_val}")
                new_lines.append(line)
                changed = True
            else:
                new_lines.append(line)
        if changed:
            return "\n".join(new_lines) + "\n"

    # Case 2: KeyError on direct dictionary subscript `var["key"]` (when not assignment LHS)
    if finding.exception_type == "KeyError":
        new_lines = []
        changed = False
        for line in lines:
            if "=" in line and re.match(r"^\s*\w+\[\s*[\"'][^\"']+[\"']\s*\]\s*=", line):
                new_lines.append(line)
                continue
            replaced_line = re.sub(
                r'\b(\w+)\[\s*(["\'][a-zA-Z0-9_]+["\'])\s*\](?!\s*\[)',
                r"\1.get(\2, 0)",
                line,
            )
            if replaced_line != line:
                changed = True
            new_lines.append(replaced_line)
        if changed:
            return "\n".join(new_lines) + "\n"

    # Case 3: Slug truncation leaving trailing/leading '-'
    if finding.failure_kind == "postcondition_violation" and "[:max_length]" in clean_orig:
        patched = re.sub(
            r"(\w+)\s*=\s*\1\[:max_length\]",
            r'\1 = \1[:max_length].strip("-")',
            clean_orig,
        )
        if patched != clean_orig:
            return patched

    # Case 4: Path traversal `'..'` or null byte in output path
    if finding.failure_kind == "postcondition_violation" and ".." in finding.call_expression:
        info = inspect_function_signature(clean_orig, fn_name)
        path_params = [
            p.name for p in info.parameters if any(k in p.name.lower() for k in ("path", "file"))
        ]
        if path_params:
            p0 = path_params[0]
            tree = ast.parse(clean_orig)
            target_fn, _ = _locate_target_ast_node(tree, fn_name)
            first_stmt = target_fn.body[0]
            insert_idx = (
                first_stmt.end_lineno
                if (
                    isinstance(first_stmt, ast.Expr)
                    and isinstance(first_stmt.value, ast.Constant)
                    and isinstance(first_stmt.value.value, str)
                )
                else (first_stmt.lineno - 1)
            )
            body_indent = " " * first_stmt.col_offset
            guard = [f'{body_indent}{p0} = {p0}.replace("\\x00", "").replace("..", "")']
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
    max_rounds: int = 2,
) -> VerifiedRepairReport:
    """
    U3 Multi-Round Counterexample-Guided Inductive Repair (CEGIR, up to `max_rounds=2`):
      1. Builds baseline Chinese root-cause diagnosis & multi-strategy business plan.
      2. When LLM is active, requests structured JSON patch with AST signature guard
         and LibCST surgical function/method splicing.
      3. Runs Z3 secondary verification. If a NEW counterexample emerges in Round 1,
         feeds Round 1's patch + new counterexample back to DeepSeek for Round 2!
    """
    clean_orig = normalize_partial_source(original_code)
    root_cause_cn, strategies = build_repair_diagnosis_plan(
        finding, fault_line=fault_line or finding.line_number
    )
    patched_code: str = ""
    patch_source = "offline_guard_template"
    rounds_used = 1
    total_recheck_sec = 0.0
    recheck_status = "advisory_only"
    eliminated = False

    if candidate_patch_override:
        patched_code = candidate_patch_override
        patch_source = "user_supplied"
        recheck = engine.verify_function(patched_code, target_fn_name=fn_name, use_llm=False)
        total_recheck_sec = recheck.elapsed_seconds
        recheck_status = recheck.status
        eliminated = len(recheck.findings) == 0
    elif use_llm and engine.llm_config.has_valid_key:
        prev_patch = ""
        new_cex = ""
        for round_idx in range(1, max_rounds + 1):
            rounds_used = round_idx
            try:
                llm_res = engine.synthesizer.generate_structured_patch_with_llm(
                    original_code=clean_orig,
                    target_qualname=fn_name,
                    counterexample_summary=f"{finding.call_expression} -> {finding.actual_return_or_error}",
                    pysnooper_trace=pysnooper_trace,
                    previous_failed_patch=prev_patch,
                    secondary_counterexample=new_cex,
                )
            except Exception:
                llm_res = None

            if llm_res is None:
                break
            if llm_res.root_cause:
                root_cause_cn = llm_res.root_cause
            if llm_res.strategies:
                strategies = llm_res.strategies

            if not llm_res.signature_valid or not llm_res.patched_module_code:
                # Signature violated or empty -> feed rejection error into next round if available
                prev_patch = prev_patch or "# [Rejected due to signature modification]"
                new_cex = f"Signature violation: {llm_res.rejection_reason}"
                continue

            patched_code = llm_res.patched_module_code
            patch_source = f"llm:{engine.llm_config.reasoning_model or engine.llm_config.fast_model}"

            recheck = engine.verify_function(
                source_code=patched_code,
                target_fn_name=fn_name,
                use_llm=False,
            )
            total_recheck_sec = round(total_recheck_sec + recheck.elapsed_seconds, 3)
            recheck_status = recheck.status
            if len(recheck.findings) == 0:
                eliminated = True
                break
            # Prepare Round 2 CEGIR feedback with the newly uncovered counterexample!
            f_next = recheck.findings[0]
            prev_patch = patched_code
            new_cex = f"{f_next.call_expression} -> {f_next.actual_return_or_error}"

    if not patched_code:
        offline_candidate = _synthesize_offline_defensive_patch(clean_orig, fn_name, finding)
        if offline_candidate:
            patched_code = offline_candidate
            patch_source = "offline_guard_template"
            rounds_used = 1
            recheck = engine.verify_function(
                source_code=patched_code,
                target_fn_name=fn_name,
                use_llm=False,
            )
            total_recheck_sec = recheck.elapsed_seconds
            recheck_status = recheck.status
            eliminated = len(recheck.findings) == 0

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
            cegir_rounds_used=rounds_used,
        )

    diff_lines = list(
        difflib.unified_diff(
            clean_orig.splitlines(keepends=True),
            patched_code.splitlines(keepends=True),
            fromfile=f"a/{fn_name}.py",
            tofile=f"b/{fn_name}.py",
        )
    )
    unified_diff = "".join(diff_lines)

    return VerifiedRepairReport(
        patch_source=patch_source,
        root_cause_cn=root_cause_cn,
        repair_strategies=strategies,
        patched_code=patched_code,
        unified_diff=unified_diff,
        counterexample_eliminated=eliminated,
        secondary_verification_status=recheck_status,
        recheck_elapsed_seconds=total_recheck_sec,
        cegir_rounds_used=rounds_used,
    )
