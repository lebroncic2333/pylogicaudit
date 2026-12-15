"""
Unit Tests for Step 5 (`engine/visualizer.py`):
Verifies `PySnooper` counterexample trace capture, `Graphviz` AST fault-path coloring,
`lolviz` memory pointer DOT rendering, Git DAG DOT rendering, and CEGIR secondary
formal repair verification with `CrossHair (Z3)`.
"""

from __future__ import annotations

from pathlib import Path
import tempfile
import unittest

from engine.contract_synth import LLMConfig
from engine.symbolic_runner import SymbolicVerificationEngine
from engine.visualizer import (
    build_git_dag_graphviz,
    inspect_fault_with_microscope,
    synthesize_and_verify_patch,
)


class TestStep5VisualizerAndRepair(unittest.TestCase):
    def test_fault_microscope_and_cegir_verified_patch_on_io_ai_tool(self) -> None:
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
            cfg = LLMConfig(api_key="", db_path=str(Path(tmpdir) / "v5.db"))
            engine = SymbolicVerificationEngine(
                llm_config=cfg, per_condition_timeout=4.0, per_path_timeout=1.0
            )
            rep = engine.verify_function(ai_tool_code, "fetch_mean_score", use_llm=False)
            self.assertEqual(rep.status, "counterexample_found")
            finding = rep.findings[0]
            self.assertEqual(finding.exception_type, "ZeroDivisionError")

            # 1. Inspect with PySnooper + Graphviz AST + lolviz memory graph
            micro = inspect_fault_with_microscope(rep.transformed_code, finding)
            self.assertIn("ZeroDivisionError", micro.pysnooper_trace)
            self.assertGreater(len(micro.executed_lines), 0)
            self.assertIn("#fecaca", micro.ast_fault_dot)  # Crimson fault node highlighted!
            self.assertIn("digraph", micro.lolviz_memory_dot.lower())
            self.assertIn("_mock_http_json", micro.lolviz_memory_dot)

            # 2. Synthesize defensive fix and run secondary CrossHair (Z3) formal verification!
            repair = synthesize_and_verify_patch(
                engine=engine,
                original_code=ai_tool_code,
                fn_name="fetch_mean_score",
                finding=finding,
                pysnooper_trace=micro.pysnooper_trace,
                use_llm=False,
            )
            self.assertIsNotNone(repair)
            assert repair is not None
            self.assertTrue(repair.counterexample_eliminated)
            self.assertIn("+    if not scores:", repair.unified_diff)

    def test_git_dag_graphviz_generation(self) -> None:
        edges = [
            {"src": "commit:8f9b7f4c", "dst": "tree:1a2b3c4d", "relation": "root_tree"},
            {"src": "tree:1a2b3c4d", "dst": "blob:99887766 (README.md)", "relation": "blob"},
        ]
        gv = build_git_dag_graphviz(edges)
        self.assertIn("commit:8f9b7f4c", gv.source)
        self.assertIn("blob:99887766", gv.source)


if __name__ == "__main__":
    unittest.main()
