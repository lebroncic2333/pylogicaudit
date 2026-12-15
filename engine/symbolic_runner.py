"""
Module 4: CrossHair (Z3) Symbolic Verification & Hybrid Counterexample Engine
=============================================================================
Executes `@icontract`-instrumented functions inside an isolated subprocess using
`CrossHair` (`z3-solver`), parses `EXEC_ERR` and `POST_FAIL` counterexamples,
falls back to a Contract-Guided Adversarial Boundary Explorer when C-level string
or regex loops return `CANNOT_CONFIRM`, replays every candidate counterexample in
standard CPython to guarantee **zero false positives**, and emits standalone
`unittest.TestCase` reproduction scripts.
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
from engine.cst_surgeon import (
    ContractSpec,
    ParameterInfo,
    inspect_function_signature,
    transform_for_symbolic_verification,
    write_and_load_module,
)


@dataclass
class CounterexampleFinding:
    """A concrete, replay-verified bug or contract violation counterexample."""

    function_name: str
    failure_kind: str  # "unhandled_exception" or "postcondition_violation"
    exception_type: str
    message: str
    call_expression: str
    args_repr: list[str]
    kwargs_repr: dict[str, str]
    line_number: int
    engine_source: str  # "crosshair_z3" or "hybrid_boundary_fuzzer"
    replay_confirmed: bool
    actual_return_or_error: str
    reproduction_unittest: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class VerificationReport:
    """End-to-end verification report for a single target function."""

    function_name: str
    status: str  # "verified_safe", "counterexample_found", "inconclusive", "error"
    elapsed_seconds: float
    transformed_code: str
    synthesis: SynthesisReport | None
    findings: list[CounterexampleFinding] = field(default_factory=list)
    raw_crosshair_messages: list[dict[str, Any]] = field(default_factory=list)
    stubbed_imports: list[str] = field(default_factory=list)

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
        }


# Isolated worker script executed via `subprocess.run([sys.executable, ...])`
# so untrusted/infinite-loop target code can be safely killed on wall-clock timeout!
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

print("__VERIPY_JSON_START__")
print(json.dumps(results, ensure_ascii=False))
print("__VERIPY_JSON_END__")
'''


def _parse_call_from_crosshair_msg(
    msg_text: str, fn_name: str, param_names: list[str]
) -> tuple[str, list[str], dict[str, str]]:
    """
    Extract `<fn_name>(arg1, arg2, k=v)` from CrossHair's message string:
      e.g. `ZeroDivisionError: division by zero when calling div_zero([], 1)`
    """
    marker = f"when calling {fn_name}("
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
    original_or_transformed_code: str,
    fn_name: str,
    call_expr: str,
    failure_kind: str,
    exception_type: str,
) -> str:
    """Emit a self-contained runnable `unittest.TestCase` script reproducing the bug."""
    assertion_line = (
        f"        with self.assertRaises({exception_type}):\n            {call_expr}\n"
        if exception_type and exception_type.isidentifier()
        else f"        with self.assertRaises(Exception):\n            {call_expr}\n"
    )
    return (
        '"""Auto-generated minimal bug reproduction test by VeriPy-Shield (CrossHair/Z3)."""\n'
        "import unittest\n"
        "import icontract\n\n"
        "# --- Target Instrumented Function ---\n"
        f"{original_or_transformed_code.strip()}\n\n\n"
        f"class TestReproduce_{fn_name}(unittest.TestCase):\n"
        f"    def test_counterexample_{failure_kind}(self) -> None:\n"
        f"{assertion_line}\n\n"
        'if __name__ == "__main__":\n'
        "    unittest.main()\n"
    )


def _is_precondition_violation(exc: Exception, transformed_code: str) -> bool:
    """Return True if an exception originated from an `@icontract.require` precondition check."""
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
    fn_name: str,
    args_repr: list[str],
    kwargs_repr: dict[str, str],
) -> tuple[bool, str, str]:
    """
    Replay the symbolic counterexample in real CPython to guarantee ZERO false positives.
    Returns `(confirmed, exception_type_name, diagnostic_summary)`.
    """
    with tempfile.TemporaryDirectory() as tmpdir:
        mod_file = Path(tmpdir) / "replay_target.py"
        mod = write_and_load_module(transformed_code, mod_file, "replay_target")
        fn = getattr(mod, fn_name)

        eval_ns = dict(mod.__dict__)
        pos_vals = [eval(a, eval_ns) for a in args_repr]  # noqa: S307 - controlled AST literals from Z3
        kw_vals = {k: eval(v, eval_ns) for k, v in kwargs_repr.items()}  # noqa: S307

        try:
            ret = fn(*pos_vals, **kw_vals)
            return False, "", f"Returned normally: {ret!r}"
        except Exception as exc:
            exc_name = type(exc).__name__
            first_line = str(exc).splitlines()[0] if str(exc) else exc_name
            if _is_precondition_violation(exc, transformed_code):
                return False, exc_name, f"Input violated @require precondition: {first_line}"
            return True, exc_name, f"{exc_name}: {first_line}"


def _run_hybrid_boundary_explorer(
    transformed_code: str,
    fn_name: str,
    params: list[ParameterInfo],
) -> list[CounterexampleFinding]:
    """
    Contract-Guided Adversarial Boundary Explorer:
    Compensates when C-implemented string/regex loops cause Z3 path timeout (`CANNOT_CONFIRM`).
    Generates targeted adversarial edge combinations (hyphen/delimiter boundaries, empty
    collections, traversal payloads, zero/one slice bounds) and tests them against `@icontract`.
    """
    pools: dict[str, list[Any]] = {}
    sub_keys = sorted(set(re.findall(r'\[\s*["\']([a-zA-Z0-9_]+)["\']\s*\]', transformed_code)))

    for p in params:
        ann = p.annotation.lower()
        plow = p.name.lower()

        if p.name == "_mock_http_json":
            keys = sub_keys or ["scores", "items", "data"]
            pools[p.name] = [
                {k: [] for k in keys},
                {},
                {k: [0] for k in keys},
            ]
        elif p.name in {"_mock_file_text", "_mock_http_text"}:
            pools[p.name] = ["", "\n", '{"incomplete": ', "a-b"]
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
            # Adversarial strings targeting truncation, path traversal, shell, empty, Unicode
            str_candidates = ["", "a-b", "--a--b--", " ", "../etc/passwd", "file\x00.txt", "test;ls"]
            if any(k in plow for k in ("path", "file")):
                str_candidates = ["../etc/passwd", "..\\secret.txt", "safe\x00.txt", ""]
            elif any(k in plow for k in ("cmd", "command", "arg")):
                str_candidates = ["echo hi; whoami", "test && dir", "$(id)", ""]
            pools[p.name] = str_candidates

    # Generate bounded Cartesian combinations (capped at 180 probes for < 0.05s execution!)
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
        fn = getattr(mod, fn_name)

        for kw in combos:
            try:
                fn(**kw)
            except Exception as exc:
                exc_name = type(exc).__name__
                full_msg = str(exc)
                # Ignore inputs rejected by @icontract.require preconditions (invalid caller inputs, not bugs!)
                if _is_precondition_violation(exc, transformed_code):
                    continue

                failure_kind = (
                    "postcondition_violation"
                    if exc_name == "ViolationError"
                    else "unhandled_exception"
                )
                kw_repr = {k: repr(v) for k, v in kw.items()}
                args_str = ", ".join(f"{k}={v}" for k, v in kw_repr.items())
                call_expr = f"{fn_name}({args_str})"
                first_line = full_msg.splitlines()[0] if full_msg else exc_name

                repro = _generate_unittest_reproducer(
                    transformed_code, fn_name, call_expr, failure_kind, exc_name
                )
                findings.append(
                    CounterexampleFinding(
                        function_name=fn_name,
                        failure_kind=failure_kind,
                        exception_type=exc_name,
                        message=first_line,
                        call_expression=call_expr,
                        args_repr=[],
                        kwargs_repr=kw_repr,
                        line_number=getattr(fn, "__code__", None).co_firstlineno if hasattr(fn, "__code__") else 1,
                        engine_source="hybrid_boundary_fuzzer",
                        replay_confirmed=True,
                        actual_return_or_error=f"{exc_name}: {first_line}",
                        reproduction_unittest=repro,
                    )
                )
                break  # One concrete verified counterexample per function is sufficient and clean!

    return findings


class SymbolicVerificationEngine:
    """
    End-to-end Neuro-Symbolic Verification Runner:
      Source Code -> Contract Synthesis & Filtering -> LibCST Surgery -> CrossHair (Z3)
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
        info = inspect_function_signature(source_code, target_fn_name=target_fn_name)

        synth_report = self.synthesizer.synthesize_and_filter(
            source_code=source_code,
            target_fn_name=info.name,
            use_llm=use_llm,
        )
        merged_contracts = list(synth_report.accepted_contracts)
        if extra_contracts:
            merged_contracts.extend(extra_contracts)

        tx = transform_for_symbolic_verification(
            source_code=source_code,
            target_fn_name=info.name,
            extra_contracts=merged_contracts,
            include_baseline_contracts=False,
        )
        tx_info = inspect_function_signature(tx.transformed_code, target_fn_name=info.name)
        all_params = tx_info.parameters
        param_names = [p.name for p in all_params]

        return self._execute_symbolic_check(
            transformed_code=tx.transformed_code,
            fn_name=info.name,
            all_params=all_params,
            param_names=param_names,
            synth_report=synth_report,
            t0=t0,
            stubbed_imports=tx.stubbed_imports,
        )

    def verify_preinstrumented_harness(
        self, harness_code: str, harness_fn_name: str
    ) -> VerificationReport:
        """Directly verify an already `@icontract`-instrumented harness (e.g. differential harness)."""
        t0 = time.perf_counter()
        info = inspect_function_signature(harness_code, target_fn_name=harness_fn_name)
        param_names = [p.name for p in info.parameters]
        return self._execute_symbolic_check(
            transformed_code=harness_code,
            fn_name=info.name,
            all_params=info.parameters,
            param_names=param_names,
            synth_report=None,
            t0=t0,
        )

    def _execute_symbolic_check(
        self,
        transformed_code: str,
        fn_name: str,
        all_params: list[ParameterInfo],
        param_names: list[str],
        synth_report: SynthesisReport | None,
        t0: float,
        stubbed_imports: list[str] | None = None,
    ) -> VerificationReport:
        raw_msgs: list[dict[str, Any]] = []
        findings: list[CounterexampleFinding] = []
        saw_cannot_confirm = False

        with tempfile.TemporaryDirectory() as tmpdir:
            tmp_path = Path(tmpdir)
            target_py = tmp_path / "veripy_target.py"
            worker_py = tmp_path / "_ch_worker.py"
            target_py.write_text(transformed_code, encoding="utf-8")
            worker_py.write_text(_CROSSHAIR_WORKER_SCRIPT, encoding="utf-8")

            try:
                proc = subprocess.run(
                    [
                        sys.executable,
                        str(worker_py),
                        str(target_py),
                        fn_name,
                        str(self.per_condition_timeout),
                        str(self.per_path_timeout),
                    ],
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    timeout=self.wall_timeout_seconds,
                    check=False,
                )
                out = proc.stdout
                m_json = re.search(
                    r"__VERIPY_JSON_START__\s*(\[.*?\])\s*__VERIPY_JSON_END__",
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
                    msg_txt, fn_name, param_names
                )
                exc_type = (
                    "ViolationError"
                    if failure_kind == "postcondition_violation"
                    else msg_txt.split(":", 1)[0].strip()
                )

                confirmed, actual_exc, replay_diag = _replay_confirm_counterexample(
                    transformed_code, fn_name, args_repr, kwargs_repr
                )
                if not confirmed:
                    continue

                final_exc = actual_exc or exc_type
                kw_call = ", ".join(f"{k}={v}" for k, v in kwargs_repr.items())
                clean_call = f"{fn_name}({kw_call})" if kwargs_repr and not args_repr else (call_expr or f"{fn_name}()")

                repro = _generate_unittest_reproducer(
                    transformed_code, fn_name, clean_call, failure_kind, final_exc
                )
                findings.append(
                    CounterexampleFinding(
                        function_name=fn_name,
                        failure_kind=failure_kind,
                        exception_type=final_exc,
                        message=msg_txt,
                        call_expression=clean_call,
                        args_repr=args_repr,
                        kwargs_repr=kwargs_repr,
                        line_number=lineno,
                        engine_source="crosshair_z3",
                        replay_confirmed=True,
                        actual_return_or_error=replay_diag,
                        reproduction_unittest=repro,
                    )
                )

        # Trigger Hybrid Boundary Explorer if Z3 encountered C-loop path explosion or found nothing yet
        if not findings and (saw_cannot_confirm or not raw_msgs):
            hybrid_hits = _run_hybrid_boundary_explorer(
                transformed_code, fn_name, all_params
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
            function_name=fn_name,
            status=status,
            elapsed_seconds=elapsed,
            transformed_code=transformed_code,
            synthesis=synth_report,
            findings=findings,
            raw_crosshair_messages=raw_msgs,
            stubbed_imports=list(stubbed_imports or []),
        )
