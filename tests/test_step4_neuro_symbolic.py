"""
Unit Tests for Step 4 (`engine/contract_synth.py` & `engine/symbolic_runner.py`):
Tests offline & mocked-DeepSeek Neuro-Symbolic contract synthesis, SQLite AST caching,
dynamic `coverage` hallucination filtering, live `CrossHair (Z3)` symbolic execution
finding real bugs in I/O-mocked AI tools, hybrid boundary exploration on C-string loops,
and differential refactoring verification!
"""

from __future__ import annotations

from pathlib import Path
import tempfile
import unittest
from unittest.mock import MagicMock, patch

from engine.contract_synth import LLMConfig, NeuroContractSynthesizer
from engine.cst_surgeon import ContractSpec, build_differential_harness
from engine.symbolic_runner import SymbolicVerificationEngine


class TestStep4NeuroSymbolic(unittest.TestCase):
    def test_hallucination_filter_prunes_false_llm_contract_and_caches_in_sqlite(self) -> None:
        code = (
            "def compute_discount(price: int, rate: int = 10) -> int:\n"
            '    """Return discounted positive integer price."""\n'
            "    return price - (price * rate // 100)\n"
        )
        with tempfile.TemporaryDirectory() as tmpdir:
            cfg = LLMConfig(
                api_key="sk-test-mock-deepseek-key",
                db_path=str(Path(tmpdir) / "cache.db"),
            )
            synth = NeuroContractSynthesizer(cfg)

            # Mock OpenAI client returning 1 valid contract + 1 hallucinated contract (claiming result > price!)
            fake_resp = MagicMock()
            fake_resp.choices = [
                MagicMock(
                    message=MagicMock(
                        content='```json\n{"requires": [{"expr": "0 <= rate <= 100", "description": "percentage"}], '
                        '"ensures": [{"expr": "result <= price", "description": "discounted"}, '
                        '{"expr": "result > price + 100", "description": "HALLUCINATED WRONG RULE"}]}\n```'
                    )
                )
            ]
            fake_resp.usage = MagicMock(prompt_tokens=120, completion_tokens=45)

            with patch("engine.contract_synth.OpenAI") as mock_openai_cls:
                mock_openai_cls.return_value.chat.completions.create.return_value = fake_resp

                rep1 = synth.synthesize_and_filter(
                    code,
                    target_fn_name="compute_discount",
                    valid_sample_calls=[{"price": 200, "rate": 20}],
                    use_llm=True,
                )
                self.assertTrue(rep1.used_llm)
                self.assertFalse(rep1.cache_hit)
                self.assertGreater(rep1.baseline_coverage_percent, 50.0)

                accepted_exprs = [c.expr for c in rep1.accepted_contracts]
                filtered_exprs = [h["expr"] for h in rep1.hallucinated_filtered]
                self.assertIn("result <= price", accepted_exprs)
                # The hallucinated rule `result > price + 100` MUST be caught and discarded!
                self.assertIn("result > price + 100", filtered_exprs)

                # Second call on identical AST MUST hit local SQLite cache (0 extra API calls!)
                rep2 = synth.synthesize_and_filter(
                    code,
                    target_fn_name="compute_discount",
                    valid_sample_calls=[{"price": 200, "rate": 20}],
                    use_llm=True,
                )
                self.assertTrue(rep2.cache_hit)
                self.assertEqual(mock_openai_cls.return_value.chat.completions.create.call_count, 1)

    def test_crosshair_z3_cracks_io_mocked_ai_tool_zero_division(self) -> None:
        ai_tool_code = (
            "import requests\n\n"
            "@mcp.tool()\n"
            "async def fetch_mean_score(api_url: str, top_k: int = 3) -> float:\n"
            '    """Fetch remote scores and return average of top_k items."""\n'
            "    payload = await requests.get(api_url).json()\n"
            '    scores = payload["scores"][:top_k]\n'
            "    return sum(scores) / len(scores)\n"
        )
        with tempfile.TemporaryDirectory() as tmpdir:
            cfg = LLMConfig(api_key="", db_path=str(Path(tmpdir) / "v.db"))
            engine = SymbolicVerificationEngine(
                llm_config=cfg, per_condition_timeout=5.0, per_path_timeout=1.2
            )
            report = engine.verify_function(ai_tool_code, "fetch_mean_score", use_llm=False)

            self.assertEqual(report.status, "counterexample_found")
            self.assertGreaterEqual(len(report.findings), 1)
            finding = report.findings[0]
            self.assertTrue(finding.replay_confirmed)
            self.assertEqual(finding.exception_type, "ZeroDivisionError")
            self.assertIn("unittest.TestCase", finding.reproduction_unittest)

    def test_hybrid_verifier_cracks_slugify_truncation_postcondition_bug(self) -> None:
        slug_code = (
            "def slugify_url(text: str, max_length: int = 0) -> str:\n"
            '    """Convert string to slug. Output never starts or ends with \'-\'."""\n'
            '    cleaned = text.strip("-")\n'
            "    if max_length > 0:\n"
            "        cleaned = cleaned[:max_length]\n"
            "    return cleaned\n"
        )
        with tempfile.TemporaryDirectory() as tmpdir:
            cfg = LLMConfig(api_key="", db_path=str(Path(tmpdir) / "v2.db"))
            engine = SymbolicVerificationEngine(
                llm_config=cfg, per_condition_timeout=3.0, per_path_timeout=0.8
            )
            report = engine.verify_function(slug_code, "slugify_url", use_llm=False)

            self.assertEqual(report.status, "counterexample_found")
            finding = report.findings[0]
            self.assertEqual(finding.failure_kind, "postcondition_violation")
            self.assertTrue(finding.replay_confirmed)

    def test_crosshair_differential_verification_catches_refactor_regression(self) -> None:
        old_fn = (
            "def safe_clamp(x: int, lo: int, hi: int) -> int:\n"
            "    if lo > hi:\n"
            "        lo, hi = hi, lo\n"
            "    return max(lo, min(hi, x))\n"
        )
        # Buggy refactor forgot to swap when lo > hi!
        new_fn = (
            "def safe_clamp(x: int, lo: int, hi: int) -> int:\n"
            "    return min(hi, max(lo, x))\n"
        )
        harness = build_differential_harness(old_fn, new_fn, "safe_clamp")
        with tempfile.TemporaryDirectory() as tmpdir:
            cfg = LLMConfig(api_key="", db_path=str(Path(tmpdir) / "v3.db"))
            engine = SymbolicVerificationEngine(
                llm_config=cfg, per_condition_timeout=5.0, per_path_timeout=1.2
            )
            rep = engine.verify_preinstrumented_harness(harness, "verify_equivalence_safe_clamp")

            self.assertEqual(rep.status, "counterexample_found")
            self.assertEqual(rep.findings[0].engine_source, "crosshair_z3")
            self.assertTrue(rep.findings[0].replay_confirmed)


if __name__ == "__main__":
    unittest.main()
