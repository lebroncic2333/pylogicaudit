"""
Unit Tests for Step 3 (`engine/cst_surgeon.py`):
Verifies AST PEP 586/593/484 signature extraction, LibCST symbolic I/O isolation,
contract AST validation & auto-binding, lossless `@icontract` injection, and
runtime execution with the real `icontract` library!
"""

from __future__ import annotations

from pathlib import Path
import tempfile
from typing import Annotated, Literal
import unittest

import icontract

from engine.cst_surgeon import (
    ContractSpec,
    build_differential_harness,
    inspect_function_signature,
    transform_for_symbolic_verification,
    validate_and_bind_contract,
    write_and_load_module,
)


class TestCstSurgeon(unittest.TestCase):
    def test_pep_586_593_and_ai_security_baseline_extraction(self) -> None:
        code = (
            "from typing import Annotated, Literal\n\n"
            "@mcp.tool()\n"
            "def read_agent_file(mode: Literal['text', 'json'], limit: Annotated[int, 'gt=0, le=50'], filepath: str) -> str:\n"
            '    """Read agent resource safely."""\n'
            "    content = open(filepath).read()\n"
            "    return content[:limit]\n"
        )
        info = inspect_function_signature(code, "read_agent_file")
        self.assertTrue(info.is_ai_tool)
        self.assertTrue(info.uses_path_or_file)
        self.assertIn("open", info.detected_io_calls)

        exprs = [c.expr for c in info.baseline_contracts]
        self.assertTrue(any("mode in (" in e for e in exprs))
        self.assertTrue(any("limit > 0" in e for e in exprs))
        self.assertTrue(any("limit <= 50" in e for e in exprs))
        self.assertTrue(any('".." not in str(result)' in e for e in exprs))

    def test_contract_validation_auto_binds_and_rejects_hallucinations(self) -> None:
        # Valid ensure expression referencing subset of args + result + builtin len()
        valid_spec = ContractSpec(
            kind="ensure",
            expr="not result.endswith('-') and (max_length == 0 or len(result) <= max_length)",
            description="Slug format invariant",
            source="llm_neuro",
        )
        bound, err = validate_and_bind_contract(
            valid_spec, allowed_params=["text", "max_length"]
        )
        self.assertIsNotNone(bound)
        self.assertEqual(err, "")
        assert bound is not None
        self.assertEqual(bound.bound_args, ["max_length", "result"])

        # Hallucinated variable `non_existent_var` must be rejected safely!
        bad_spec = ContractSpec(
            kind="require",
            expr="non_existent_var > 0",
            source="llm_neuro",
        )
        rejected, reason = validate_and_bind_contract(
            bad_spec, allowed_params=["text", "max_length"]
        )
        self.assertIsNone(rejected)
        self.assertIn("non_existent_var", reason)

    def test_libcst_io_auto_mock_async_unwrap_and_live_icontract_execution(self) -> None:
        raw_ai_tool = (
            '"""Agent score service."""\n'
            "import requests\n\n"
            "@mcp.tool()\n"
            "async def fetch_mean_score(api_url: str, top_k=5) -> float:\n"
            "    # Important inline comment preserved by LibCST!\n"
            "    payload = await requests.get(api_url).json()\n"
            '    scores = payload["scores"][:top_k]\n'
            "    return sum(scores) / len(scores)\n"
        )
        extra = [
            ContractSpec(
                kind="require",
                expr="top_k > 0",
                description="top_k must be positive",
                source="llm_neuro",
            ),
            ContractSpec(
                kind="require",
                expr='"scores" in _mock_http_json',
                description="API payload contains scores key",
                source="llm_neuro",
            ),
            ContractSpec(
                kind="require",
                expr="hallucinated_param > 10",
                description="Should be filtered out",
                source="llm_neuro",
            ),
        ]

        res = transform_for_symbolic_verification(
            raw_ai_tool,
            target_fn_name="fetch_mean_score",
            extra_contracts=extra,
        )

        self.assertTrue(res.was_async_unwrapped)
        self.assertIn("mcp.tool", res.stripped_decorators)
        self.assertEqual(len(res.injected_mock_params), 1)
        self.assertEqual(res.injected_mock_params[0].name, "_mock_http_json")
        self.assertIn("# Important inline comment preserved by LibCST!", res.transformed_code)
        self.assertEqual(len(res.rejected_contracts), 1)

        # Load transformed file from disk so `icontract` inspect.findsource works cleanly!
        with tempfile.TemporaryDirectory() as tmpdir:
            mod_path = Path(tmpdir) / "mirror_tool.py"
            mod = write_and_load_module(res.transformed_code, mod_path, "mirror_tool")
            fn = mod.fetch_mean_score

            # Valid call succeeds without touching real network!
            val = fn("https://example.com", _mock_http_json={"scores": [10, 20, 30]}, top_k=2)
            self.assertEqual(val, 15.0)

            # Violating `@icontract.require(lambda top_k: top_k > 0)` raises ViolationError!
            with self.assertRaises(icontract.ViolationError):
                fn("https://example.com", _mock_http_json={"scores": [10]}, top_k=0)

    def test_differential_equivalence_harness_detects_semantic_drift(self) -> None:
        old_fn = (
            "def clamp_positive(x: int) -> int:\n"
            "    return x if x > 0 else 0\n"
        )
        buggy_new_fn = (
            "def clamp_positive(x: int) -> int:\n"
            "    return max(1, x) if x == 0 else max(0, x)\n"
        )
        harness_code = build_differential_harness(old_fn, buggy_new_fn, "clamp_positive")
        with tempfile.TemporaryDirectory() as tmpdir:
            mod_path = Path(tmpdir) / "diff_harness.py"
            mod = write_and_load_module(harness_code, mod_path, "diff_harness")
            verifier = mod.verify_equivalence_clamp_positive

            self.assertTrue(verifier(5))
            with self.assertRaises(icontract.ViolationError):
                verifier(0)


if __name__ == "__main__":
    unittest.main()
