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


if __name__ == "__main__":
    unittest.main()
