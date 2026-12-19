"""
Module 4: CrossHair (Z3) Symbolic Verification & Hybrid Counterexample Engine (V3)
==================================================================================
Supports top-level functions, U1 class methods (`Class.method` via synthesized entry
wrappers), U2 multi-line HTTP/file/subprocess symbolic mock objects, and graceful
degradation on unsupported database/socket calls.
"""

from __future__ import annotations

import ast
from dataclasses import asdict, dataclass, field
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import time
from typing import Any

from engine.contract_synth import LLMConfig, NeuroContractSynthesizer, SynthesisReport
from engine.sandbox import build_sanitized_subprocess_env, validate_code_safety
from engine.cst_surgeon import (
    ContractSpec,
    ParameterInfo,
    format_human_readable_call,
    inspect_function_signature,
    transform_for_symbolic_verification,
    write_and_load_module,
)


@dataclass
class CounterexampleFinding:
    """A concrete, replay-verified bug or contract violation counterexample."""

    function_name: str  # qualname, e.g. "ScoreService.calc_average" or "fetch_mean_score"
    failure_kind: str  # "unhandled_exception" or "postcondition_violation"
    exception_type: str
    message: str
    call_expression: str  # readable call, e.g. "ScoreService(bonus=0).calc_average(scores=[])"
    args_repr: list[str]
    kwargs_repr: dict[str, str]
    line_number: int
    engine_source: str  # "crosshair_z3" or "hybrid_boundary_fuzzer"
    replay_confirmed: bool
    actual_return_or_error: str
    reproduction_unittest: str
    entry_function_name: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class VerificationReport:
    """End-to-end verification report for a single target function or class method."""

    function_name: str
    status: str  # "verified_safe", "counterexample_found", "inconclusive", "degraded_static_only", "error"
    elapsed_seconds: float
    transformed_code: str
    synthesis: SynthesisReport | None
    findings: list[CounterexampleFinding] = field(default_factory=list)
    raw_crosshair_messages: list[dict[str, Any]] = field(default_factory=list)
    stubbed_imports: list[str] = field(default_factory=list)
    class_method_note: str = ""
    degradation_note: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "function_name": self.function_name,
            "status": self.status,
            "elapsed_seconds": self.elapsed_seconds,
            "transformed_code": self.transformed_code,
            "synthesis": self.synthesis.to_dict() if self.synthesis else None,
            "findings": [f.to_dict() for f in self.findings],
            "raw_crosshair_messages": self.raw_crosshair_messages,
            "stubbed_imports": self.stubbed_imports,
            "class_method_note": self.class_method_note,
            "degradation_note": self.degradation_note,
        }


_CROSSHAIR_WORKER_SCRIPT = r'''
import json
import pathlib
import sys
import importlib.util

from crosshair.core_and_libs import analyze_function, run_checkables
from crosshair.options import AnalysisKind, AnalysisOptionSet

target_file = pathlib.Path(sys.argv[1])
fn_name = sys.argv[2]
cond_timeout = float(sys.argv[3])
path_timeout = float(sys.argv[4])

sys.path.insert(0, str(target_file.parent))
mod_name = target_file.stem
spec = importlib.util.spec_from_file_location(mod_name, str(target_file))
mod = importlib.util.module_from_spec(spec)
sys.modules[mod_name] = mod
spec.loader.exec_module(mod)

fn = getattr(mod, fn_name)
opts = AnalysisOptionSet(
    analysis_kind=[AnalysisKind.icontract, AnalysisKind.asserts],
    per_condition_timeout=cond_timeout,
    per_path_timeout=path_timeout,
)

results = []
for msg in run_checkables(analyze_function(fn, opts)):
    results.append({
        "state": str(msg.state),
        "message": msg.message,
        "line": int(msg.line),
    })

print("__PYLOGICAUDIT_JSON_START__")
print(json.dumps(results, ensure_ascii=False))
print("__PYLOGICAUDIT_JSON_END__")
'''


def _parse_call_from_crosshair_msg(
    msg_text: str, entry_fn_name: str, param_names: list[str]
) -> tuple[str, list[str], dict[str, str]]:
    marker = f"when calling {entry_fn_name}("
    idx = msg_text.find(marker)
    if idx == -1:
        return "", [], {}

    call_expr = msg_text[idx + len("when calling ") :].strip()
    args_repr: list[str] = []
    kwargs_repr: dict[str, str] = {}

    try:
        tree = ast.parse(call_expr, mode="eval")
        if isinstance(tree.body, ast.Call):
            for pos_idx, arg_node in enumerate(tree.body.args):
                val_src = ast.unparse(arg_node)
                if pos_idx < len(param_names):
                    kwargs_repr[param_names[pos_idx]] = val_src
                else:
                    args_repr.append(val_src)
            for kw in tree.body.keywords:
                if kw.arg:
                    kwargs_repr[kw.arg] = ast.unparse(kw.value)
    except SyntaxError:
        pass

    return call_expr, args_repr, kwargs_repr


def _generate_unittest_reproducer(
    transformed_code: str,
    qualname: str,
    entry_call_expr: str,
    readable_call_expr: str,
    failure_kind: str,
    exception_type: str,
) -> str:
    safe_cls_suffix = re.sub(r"[^a-zA-Z0-9_]", "_", qualname)
    assertion_line = (
        f"        with self.assertRaises({exception_type}):\n            {entry_call_expr}\n"
        if exception_type and exception_type.isidentifier()
        else f"        with self.assertRaises(Exception):\n            {entry_call_expr}\n"
    )
    comment_line = (
        f"        # Equivalent object call: {readable_call_expr}\n"
        if readable_call_expr != entry_call_expr
        else ""
    )
    return (
        '"""Auto-generated minimal bug reproduction test by PyLogicAudit (CrossHair/Z3)."""\n'
        "import unittest\n"
        "import icontract\n\n"
        "# --- Target Instrumented Module ---\n"
        f"{transformed_code.strip()}\n\n\n"
        f"class TestReproduce_{safe_cls_suffix}(unittest.TestCase):\n"
        f"    def test_counterexample_{failure_kind}(self) -> None:\n"
        f"{comment_line}"
        f"{assertion_line}\n\n"
        'if __name__ == "__main__":\n'
        "    unittest.main()\n"
    )


def _format_exception_summary(exc: Exception) -> str:
    """
    Format exceptions cleanly for end users without leaking internal temp paths
    like `C:\\Users\\...\\AppData\\Local\\Temp\\...\\hybrid_target.py`.
    For `icontract.ViolationError`, extracts the actual violated contract predicate
    and concrete variable bindings instead of the header line.
    """
    exc_name = type(exc).__name__
    raw = str(exc).strip()
    if not raw:
        return exc_name

    lines = [ln.strip() for ln in raw.splitlines() if ln.strip()]
    if exc_name == "ViolationError":
        # icontract format:
        #   Line 0: "File <tmp>, line N in <module>:"
        #   Line 1: "<contract expr>:" (or description + expr)
        #   Line 2+: "<var> was <val>"
        meaningful = [
            ln for ln in lines
            if not re.match(r"^File\s+.+,\s*line\s+\d+\s+in\b", ln)
        ]
        # Strip any accidental absolute temp paths in custom strings
        meaningful = [
            re.sub(r"[A-Za-z]:\\[^:\s]*\\Temp\\[^:\s]+", "<sandbox>", ln)
            for ln in meaningful
        ]
        if meaningful:
            # Find contract expression line and concise bindings
            expr_lines: list[str] = []
            binding_lines: list[str] = []
            for ln in meaningful:
                if " was " in ln and not ln.startswith(("lambda ", "not ", "all(", "any(")):
                    binding_lines.append(ln.replace(" was ", "="))
                elif not ln.startswith(("The postcondition", "The precondition")):
                    expr_lines.append(ln.rstrip(":"))
            expr_part = " | ".join(expr_lines[:2]) if expr_lines else meaningful[0].rstrip(":")
            if binding_lines:
                shown_bindings = ", ".join(binding_lines[:3])
                return f"{expr_part} ({shown_bindings})"
            return expr_part

    first = re.sub(r"[A-Za-z]:\\[^:\s]*\\Temp\\[^:\s]+", "<sandbox>", lines[0])
    first = re.sub(r"/tmp/[^:\s]+", "<sandbox>", first)
    return first


def _is_precondition_violation(exc: Exception, transformed_code: str) -> bool:
    msg = str(exc)
    if type(exc).__name__ == "RuntimeError" and "Failed to recompute the values of the contract condition" in msg:
        return True
    if type(exc).__name__ != "ViolationError":
        return False
    m = re.search(r",\s*line\s+(\d+)\s+in\b", msg)
    if m:
        lno = int(m.group(1))
        lines = transformed_code.splitlines()
        if 1 <= lno <= len(lines) and "@icontract.require" in lines[lno - 1]:
            return True
    return "Precondition" in msg


def _replay_confirm_counterexample(
    transformed_code: str,
    entry_fn_name: str,
    args_repr: list[str],
    kwargs_repr: dict[str, str],
) -> tuple[bool, str, str]:
    with tempfile.TemporaryDirectory() as tmpdir:
        mod_file = Path(tmpdir) / "replay_target.py"
        mod = write_and_load_module(transformed_code, mod_file, "replay_target")
        fn = getattr(mod, entry_fn_name)

        eval_ns = dict(mod.__dict__)
        pos_vals = [eval(a, eval_ns) for a in args_repr]  # noqa: S307
        kw_vals = {k: eval(v, eval_ns) for k, v in kwargs_repr.items()}  # noqa: S307

        try:
            ret = fn(*pos_vals, **kw_vals)
            return False, "", f"Returned normally: {ret!r}"
        except Exception as exc:
            exc_name = type(exc).__name__
            summary = _format_exception_summary(exc)
            if _is_precondition_violation(exc, transformed_code):
                return False, exc_name, f"Input violated @require precondition: {summary}"
            return True, exc_name, f"{exc_name}: {summary}"


def _run_hybrid_boundary_explorer(
    transformed_code: str,
    entry_fn_name: str,
    qualname: str,
    class_name: str,
    method_kind: str,
    params: list[ParameterInfo],
) -> list[CounterexampleFinding]:
    pools: dict[str, list[Any]] = {}
    sub_keys = sorted(set(re.findall(r'\[\s*["\']([a-zA-Z0-9_]+)["\']\s*\]', transformed_code)))

    for p in params:
        ann = p.annotation.lower()
        plow = p.name.lower()

        if p.name == "_mock_http_status":
            pools[p.name] = [200, 500, 404]
        elif p.name == "_mock_proc_rc":
            pools[p.name] = [0, 1]
        elif p.name == "_mock_proc_stdout":
            pools[p.name] = ["", "error\n"]
        elif p.name == "_mock_http_json":
            keys = sub_keys or ["scores", "items", "data"]
            if "list" in ann:
                pools[p.name] = [{k: [] for k in keys}, {}, {k: [0] for k in keys}]
            elif ann.endswith(", str]"):
                pools[p.name] = [{}, {k: "" for k in keys}]
            else:
                pools[p.name] = [{}, {k: 0 for k in keys}]
        elif p.name == "_mock_file_text":
            pools[p.name] = ["", "{}", '{"incomplete": ', "\n", "a-b"]
        elif p.name == "_mock_http_text":
            pools[p.name] = ["", '{"incomplete": ', "a-b"]
        elif "literal[" in ann:
            m_lit = re.search(r"literal\[(.+)\]", p.annotation, re.I)
            vals = []
            if m_lit:
                for tok in m_lit.group(1).split(","):
                    try:
                        vals.append(ast.literal_eval(tok.strip()))
                    except Exception:
                        pass
            pools[p.name] = vals or ["text"]
        elif "int" in ann and "list" not in ann and "dict" not in ann:
            pools[p.name] = [0, 1, 2, -1]
        elif "float" in ann and "list" not in ann:
            pools[p.name] = [0.0, -0.0, 1.0, -1.0]
        elif "bool" in ann:
            pools[p.name] = [False, True]
        elif "list[str]" in ann:
            pools[p.name] = [[], [""], ["a", "b"]]
        elif "list" in ann:
            pools[p.name] = [[], [0], [0, -1]]
        elif "dict" in ann:
            keys = sub_keys or ["key"]
            pools[p.name] = [{}, {k: 0 for k in keys}]
        else:
            str_candidates = ["", "a-b", "--a--b--", " ", "../etc/passwd", "file\x00.txt", "test;ls"]
            if any(k in plow for k in ("path", "file")):
                str_candidates = ["../etc/passwd", "..\\secret.txt", "safe\x00.txt", ""]
            elif any(k in plow for k in ("cmd", "command", "arg")):
                str_candidates = ["echo hi; whoami", "test && dir", "$(id)", ""]
            pools[p.name] = str_candidates

    combos: list[dict[str, Any]] = [{}]
    for p in params:
        next_combos: list[dict[str, Any]] = []
        for base in combos:
            for val in pools.get(p.name, [""]):
                merged = dict(base)
                merged[p.name] = val
                next_combos.append(merged)
                if len(next_combos) >= 180:
                    break
            if len(next_combos) >= 180:
                break
        combos = next_combos

    findings: list[CounterexampleFinding] = []
    with tempfile.TemporaryDirectory() as tmpdir:
        mod_file = Path(tmpdir) / "hybrid_target.py"
        mod = write_and_load_module(transformed_code, mod_file, "hybrid_target")
        fn = getattr(mod, entry_fn_name)

        for kw in combos:
            try:
                fn(**kw)
            except Exception as exc:
                exc_name = type(exc).__name__
                full_msg = str(exc)
                if _is_precondition_violation(exc, transformed_code):
                    continue

                failure_kind = (
                    "postcondition_violation"
                    if exc_name == "ViolationError"
                    else "unhandled_exception"
                )
                kw_repr = {k: repr(v) for k, v in kw.items()}
                args_str = ", ".join(f"{k}={v}" for k, v in kw_repr.items())
                entry_call = f"{entry_fn_name}({args_str})"
                readable_call = format_human_readable_call(
                    entry_call, entry_fn_name, qualname, class_name, method_kind
                )
                summary = _format_exception_summary(exc)

                repro = _generate_unittest_reproducer(
                    transformed_code, qualname, entry_call, readable_call, failure_kind, exc_name
                )
                findings.append(
                    CounterexampleFinding(
                        function_name=qualname,
                        failure_kind=failure_kind,
                        exception_type=exc_name,
                        message=summary,
                        call_expression=readable_call,
                        args_repr=[],
                        kwargs_repr=kw_repr,
                        line_number=getattr(fn, "__code__", None).co_firstlineno if hasattr(fn, "__code__") else 1,
                        engine_source="hybrid_boundary_fuzzer",
                        replay_confirmed=True,
                        actual_return_or_error=f"{exc_name}: {summary}",
                        reproduction_unittest=repro,
                        entry_function_name=entry_fn_name,
                    )
                )
                break

    return findings


class SymbolicVerificationEngine:
    """
    End-to-end V3 Neuro-Symbolic Verification Runner:
      Source Code -> Unsupported I/O Degradation Check -> Contract Synthesis & Filtering
      -> LibCST Surgery (Class Entry + Multi-line I/O Taint Mock) -> CrossHair (Z3)
      + Hybrid Boundary Explorer -> Real-Python Zero-False-Positive Replay -> Unittest Output.
    """

    def __init__(
        self,
        llm_config: LLMConfig | None = None,
        per_condition_timeout: float = 6.0,
        per_path_timeout: float = 1.2,
        wall_timeout_seconds: float = 25.0,
    ) -> None:
        self.llm_config = llm_config or LLMConfig()
        self.synthesizer = NeuroContractSynthesizer(self.llm_config)
        self.per_condition_timeout = per_condition_timeout
        self.per_path_timeout = per_path_timeout
        self.wall_timeout_seconds = wall_timeout_seconds

    def verify_function(
        self,
        source_code: str,
        target_fn_name: str | None = None,
        extra_contracts: list[ContractSpec] | None = None,
        use_llm: bool = True,
    ) -> VerificationReport:
        t0 = time.perf_counter()
        validate_code_safety(source_code, label="source_code")
        info = inspect_function_signature(source_code, target_fn_name=target_fn_name)

        # U2 Graceful Degradation for heavy database / raw socket dependencies
        if info.unsupported_io_calls:
            elapsed = round(time.perf_counter() - t0, 3)
            joined = ", ".join(info.unsupported_io_calls)
            return VerificationReport(
                function_name=info.qualname,
                status="degraded_static_only",
                elapsed_seconds=elapsed,
                transformed_code=source_code,
                synthesis=None,
                degradation_note=(
                    f"检测到暂不支持符号化模拟的重度外部状态调用 ({joined})，"
                    "已优雅降级为静态 AST 风险提示，避免连接真实数据库或底层套接字。"
                ),
            )

        synth_report = self.synthesizer.synthesize_and_filter(
            source_code=source_code,
            target_fn_name=info.qualname,
            use_llm=use_llm,
        )
        merged_contracts = list(synth_report.accepted_contracts)
        if extra_contracts:
            merged_contracts.extend(extra_contracts)

        tx = transform_for_symbolic_verification(
            source_code=source_code,
            target_fn_name=info.qualname,
            extra_contracts=merged_contracts,
            include_baseline_contracts=False,
        )
        tx_info = inspect_function_signature(tx.transformed_code, target_fn_name=tx.entry_function_name)
        all_params = tx_info.parameters
        param_names = [p.name for p in all_params]

        return self._execute_symbolic_check(
            transformed_code=tx.transformed_code,
            entry_fn_name=tx.entry_function_name,
            qualname=tx.qualname,
            class_name=tx.class_name,
            method_kind=tx.method_kind,
            all_params=all_params,
            param_names=param_names,
            synth_report=synth_report,
            t0=t0,
            stubbed_imports=tx.stubbed_imports,
            class_method_note=tx.class_method_note,
        )

    def verify_preinstrumented_harness(
        self, harness_code: str, harness_fn_name: str
    ) -> VerificationReport:
        t0 = time.perf_counter()
        validate_code_safety(harness_code, label="differential_harness")
        info = inspect_function_signature(harness_code, target_fn_name=harness_fn_name)
        param_names = [p.name for p in info.parameters]
        return self._execute_symbolic_check(
            transformed_code=harness_code,
            entry_fn_name=info.name,
            qualname=info.name,
            class_name="",
            method_kind="function",
            all_params=info.parameters,
            param_names=param_names,
            synth_report=None,
            t0=t0,
        )

    def _execute_symbolic_check(
        self,
        transformed_code: str,
        entry_fn_name: str,
        qualname: str,
        class_name: str,
        method_kind: str,
        all_params: list[ParameterInfo],
        param_names: list[str],
        synth_report: SynthesisReport | None,
        t0: float,
        stubbed_imports: list[str] | None = None,
        class_method_note: str = "",
    ) -> VerificationReport:
        raw_msgs: list[dict[str, Any]] = []
        findings: list[CounterexampleFinding] = []
        saw_cannot_confirm = False

        with tempfile.TemporaryDirectory() as tmpdir:
            tmp_path = Path(tmpdir)
            target_py = tmp_path / "pylogicaudit_target.py"
            worker_py = tmp_path / "_ch_worker.py"
            target_py.write_text(transformed_code, encoding="utf-8")
            worker_py.write_text(_CROSSHAIR_WORKER_SCRIPT, encoding="utf-8")

            try:
                proc = subprocess.run(
                    [
                        sys.executable,
                        str(worker_py),
                        str(target_py),
                        entry_fn_name,
                        str(self.per_condition_timeout),
                        str(self.per_path_timeout),
                    ],
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    timeout=self.wall_timeout_seconds,
                    check=False,
                    env=build_sanitized_subprocess_env(),
                )
                out = proc.stdout
                m_json = re.search(
                    r"__PYLOGICAUDIT_JSON_START__\s*(\[.*?\])\s*__PYLOGICAUDIT_JSON_END__",
                    out,
                    re.DOTALL,
                )
                if m_json:
                    raw_msgs = json.loads(m_json.group(1))
                elif proc.returncode != 0:
                    raw_msgs = [
                        {
                            "state": "WORKER_ERROR",
                            "message": proc.stderr.strip()[-400:],
                            "line": 1,
                        }
                    ]
            except subprocess.TimeoutExpired:
                saw_cannot_confirm = True
                raw_msgs = [
                    {
                        "state": "MessageType.CANNOT_CONFIRM",
                        "message": "Symbolic execution wall-clock timeout reached",
                        "line": 1,
                    }
                ]

        for m in raw_msgs:
            state = m.get("state", "")
            msg_txt = m.get("message", "")
            lineno = int(m.get("line", 1))

            if "CANNOT_CONFIRM" in state:
                saw_cannot_confirm = True
                continue

            if "POST_FAIL" in state or "EXEC_ERR" in state:
                failure_kind = (
                    "postcondition_violation"
                    if "POST_FAIL" in state
                    else "unhandled_exception"
                )
                call_expr, args_repr, kwargs_repr = _parse_call_from_crosshair_msg(
                    msg_txt, entry_fn_name, param_names
                )
                exc_type = (
                    "ViolationError"
                    if failure_kind == "postcondition_violation"
                    else msg_txt.split(":", 1)[0].strip()
                )

                confirmed, actual_exc, replay_diag = _replay_confirm_counterexample(
                    transformed_code, entry_fn_name, args_repr, kwargs_repr
                )
                if not confirmed:
                    continue

                final_exc = actual_exc or exc_type
                kw_call = ", ".join(f"{k}={v}" for k, v in kwargs_repr.items())
                entry_call = (
                    f"{entry_fn_name}({kw_call})"
                    if kwargs_repr and not args_repr
                    else (call_expr or f"{entry_fn_name}()")
                )
                readable_call = format_human_readable_call(
                    entry_call, entry_fn_name, qualname, class_name, method_kind
                )

                repro = _generate_unittest_reproducer(
                    transformed_code, qualname, entry_call, readable_call, failure_kind, final_exc
                )
                findings.append(
                    CounterexampleFinding(
                        function_name=qualname,
                        failure_kind=failure_kind,
                        exception_type=final_exc,
                        message=msg_txt,
                        call_expression=readable_call,
                        args_repr=args_repr,
                        kwargs_repr=kwargs_repr,
                        line_number=lineno,
                        engine_source="crosshair_z3",
                        replay_confirmed=True,
                        actual_return_or_error=replay_diag,
                        reproduction_unittest=repro,
                        entry_function_name=entry_fn_name,
                    )
                )

        if not findings and (saw_cannot_confirm or not raw_msgs):
            hybrid_hits = _run_hybrid_boundary_explorer(
                transformed_code,
                entry_fn_name,
                qualname,
                class_name,
                method_kind,
                all_params,
            )
            findings.extend(hybrid_hits)

        elapsed = round(time.perf_counter() - t0, 3)
        if findings:
            status = "counterexample_found"
        elif saw_cannot_confirm:
            status = "inconclusive"
        elif any(m.get("state") == "WORKER_ERROR" for m in raw_msgs):
            status = "error"
        else:
            status = "verified_safe"

        return VerificationReport(
            function_name=qualname,
            status=status,
            elapsed_seconds=elapsed,
            transformed_code=transformed_code,
            synthesis=synth_report,
            findings=findings,
            raw_crosshair_messages=raw_msgs,
            stubbed_imports=list(stubbed_imports or []),
            class_method_note=class_method_note,
        )
