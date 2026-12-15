"""
Unit & Integration Tests for Step 6 (`app/main.py` FastAPI Web API & `cli.py`).
Uses FastAPI/Starlette TestClient to verify all REST endpoints end-to-end.
"""

from __future__ import annotations

import unittest
from fastapi.testclient import TestClient

from app.main import app
from benchmarks.showcase_cases import DIFFERENTIAL_SHOWCASE, SHOWCASE_CASES


class TestStep6WebPlatform(unittest.TestCase):
    def setUp(self) -> None:
        self.client = TestClient(app)

    def test_workbench_html_and_health_and_showcases(self) -> None:
        html_res = self.client.get("/")
        self.assertEqual(html_res.status_code, 200)
        self.assertIn("VeriPy-Shield", html_res.text)

        health = self.client.get("/api/health").json()
        self.assertEqual(health["status"], "ok")
        self.assertGreater(health["pep_kb"]["total_peps"], 0)

        sc = self.client.get("/api/showcases").json()
        self.assertGreaterEqual(len(sc["cases"]), 3)

        peps = self.client.get("/api/peps").json()
        self.assertGreater(len(peps["records"]), 5)

    def test_api_verify_code_and_auto_repair_end_to_end(self) -> None:
        case = SHOWCASE_CASES[0]  # mcp_http_aggregator
        resp = self.client.post(
            "/api/verify/code",
            json={
                "source_code": case["code"],
                "function_name": case["function_name"],
                "use_llm": False,
                "auto_repair": True,
                "per_condition_timeout": 4.0,
            },
        )
        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertEqual(data["status"], "counterexample_found")
        self.assertIsNotNone(data["fault_microscope"])
        self.assertIsNotNone(data["verified_repair"])
        self.assertTrue(data["verified_repair"]["counterexample_eliminated"])

    def test_api_verify_differential_and_mine_self_repo(self) -> None:
        diff_resp = self.client.post(
            "/api/verify/diff",
            json={
                "old_code": DIFFERENTIAL_SHOWCASE["old_code"],
                "new_code": DIFFERENTIAL_SHOWCASE["new_code"],
                "per_condition_timeout": 4.0,
            },
        )
        self.assertEqual(diff_resp.status_code, 200)
        self.assertEqual(diff_resp.json()["status"], "counterexample_found")

        mine_resp = self.client.post(
            "/api/mine/repo",
            json={"repo_path": ".", "max_commits": 20, "top_k": 5, "verify_top": 0},
        )
        self.assertEqual(mine_resp.status_code, 200)
        mine_data = mine_resp.json()
        self.assertGreaterEqual(mine_data["evolution"]["total_commits_scanned"], 3)
        self.assertIn("digraph", mine_data["git_dag_dot"].lower())
        self.assertIn("resolved_repo_path", mine_data)
        self.assertIn("recent_changes", mine_data)

    def test_v2_partial_file_missing_imports_auto_stub_and_three_in_one_repair(self) -> None:
        # Unfinished partial project file referencing nonexistent local & external modules!
        partial_code = (
            "from my_unfinished_project.db import UserSession\n"
            "import nonexistent_internal_sdk as sdk\n\n"
            "def average_order_amount(prices: list[int], limit: int = 5) -> float:\n"
            '    """Compute average of first limit prices. Requires limit > 0."""\n'
            "    selected = prices[:limit]\n"
            "    return sum(selected) / len(selected)\n"
        )
        # 1. Inspect functions endpoint
        insp = self.client.post("/api/inspect/functions", json={"source_code": partial_code})
        self.assertEqual(insp.status_code, 200)
        self.assertEqual(insp.json()["functions"][0]["name"], "average_order_amount")

        # 2. Verify partial code despite missing imports -> auto-stubbed & Z3 catches ZeroDivisionError!
        resp = self.client.post(
            "/api/verify/code",
            json={
                "source_code": partial_code,
                "function_name": "average_order_amount",
                "use_llm": False,
                "auto_repair": True,
                "per_condition_timeout": 4.0,
            },
        )
        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertIn("my_unfinished_project.db", data["stubbed_imports"])
        self.assertIn("nonexistent_internal_sdk", data["stubbed_imports"])
        self.assertEqual(data["status"], "counterexample_found")

        # 3. Verify three-in-one diagnosis plan + replacement code + secondary Z3 proof
        repair = data["verified_repair"]
        self.assertIsNotNone(repair)
        self.assertIn("ZeroDivisionError", repair["root_cause_cn"])
        self.assertGreaterEqual(len(repair["repair_strategies"]), 2)
        self.assertIn("if not selected:", repair["patched_code"])
        self.assertTrue(repair["counterexample_eliminated"])


if __name__ == "__main__":
    unittest.main()
