"""
Unit & Integration Tests for V3 Upgrades (U1 Class Methods, U2 Multi-Line I/O Taint,
U3 Structured Multi-Round CEGIR Loop & Signature Guard).
"""

from __future__ import annotations

from pathlib import Path
import tempfile
import unittest
from unittest.mock import MagicMock, patch

from fastapi.testclient import TestClient

from app.main import app
from engine.contract_synth import LLMConfig
from engine.cst_surgeon import (
    build_differential_harness,
    replace_function_or_method_in_source,
    verify_signature_compatibility,
)
from engine.symbolic_runner import SymbolicVerificationEngine
from engine.visualizer import inspect_fault_with_microscope, synthesize_and_verify_patch


class TestV3Upgrades(unittest.TestCase):
    def test_u1_instance_static_classmethod_and_empty_shell_fallback(self) -> None:
        cls_code = (
            "class ScoreService:\n"
            "    def __init__(self, bonus: int = 0):\n"
            "        self.bonus = bonus\n\n"
            "    def calc_average(self, scores: list[int]) -> float:\n"
            '        """Compute bonus-adjusted average score."""\n'
            "        return (sum(scores) + self.bonus) / len(scores)\n\n"
            "    @staticmethod\n"
            "    def ratio(a: int, b: int) -> float:\n"
            "        return a / b\n\n"
            "    @classmethod\n"
            "    def from_first(cls, items: list[int]) -> int:\n"
            "        return items[0]\n"
        )
        with tempfile.TemporaryDirectory() as tmpdir:
            cfg = LLMConfig(api_key="", db_path=str(Path(tmpdir) / "u1.db"))
            engine = SymbolicVerificationEngine(
                llm_config=cfg, per_condition_timeout=4.0, per_path_timeout=1.0
            )

            # 1. Instance method with constructor parameter `bonus`
            rep_inst = engine.verify_function(cls_code, "ScoreService.calc_average", use_llm=False)
            self.assertEqual(rep_inst.status, "counterexample_found")
            f0 = rep_inst.findings[0]
            self.assertEqual(f0.exception_type, "ZeroDivisionError")
            self.assertIn("ScoreService(", f0.call_expression)
            self.assertIn(".calc_average(", f0.call_expression)

            micro = inspect_fault_with_microscope(rep_inst.transformed_code, f0)
            self.assertIn("ZeroDivisionError", micro.pysnooper_trace)

            repair = synthesize_and_verify_patch(
                engine, cls_code, "ScoreService.calc_average", f0, use_llm=False
            )
            self.assertTrue(repair.counterexample_eliminated)
            # Sibling methods `@staticmethod def ratio` must remain intact in patched class!
            self.assertIn("def ratio(", repair.patched_code)

            # 2. @staticmethod
            rep_static = engine.verify_function(cls_code, "ScoreService.ratio", use_llm=False)
            self.assertEqual(rep_static.status, "counterexample_found")
            self.assertEqual(rep_static.findings[0].exception_type, "ZeroDivisionError")

            # 3. @classmethod
            rep_clsm = engine.verify_function(cls_code, "ScoreService.from_first", use_llm=False)
            self.assertEqual(rep_clsm.status, "counterexample_found")
            self.assertEqual(rep_clsm.findings[0].exception_type, "IndexError")

            # 4. Complex constructor fallback (`__new__` empty shell)
            complex_cls = (
                "class OrderProcessor:\n"
                "    def __init__(self, db_pool: CustomConnectionPool):\n"
                "        self.db_pool = db_pool\n\n"
                "    def parse_discount(self, pct: int, items: list[int]) -> float:\n"
                "        return sum(items) * (pct / len(items))\n"
            )
            rep_shell = engine.verify_function(
                complex_cls, "OrderProcessor.parse_discount", use_llm=False
            )
            self.assertEqual(rep_shell.status, "counterexample_found")
            self.assertIn("__new__", rep_shell.class_method_note)

    def test_u1_class_method_differential_verification(self) -> None:
        old_cls = (
            "class MathBox:\n"
            "    def __init__(self, offset: int = 0):\n"
            "        self.offset = offset\n"
            "    def clamp(self, x: int, lo: int, hi: int) -> int:\n"
            "        if lo > hi:\n"
            "            lo, hi = hi, lo\n"
            "        return max(lo, min(hi, x)) + self.offset\n"
        )
        new_cls = (
            "class MathBox:\n"
            "    def __init__(self, offset: int = 0):\n"
            "        self.offset = offset\n"
            "    def clamp(self, x: int, lo: int, hi: int) -> int:\n"
            "        return min(hi, max(lo, x)) + self.offset\n"
        )
        harness = build_differential_harness(old_cls, new_cls, "MathBox.clamp")
        with tempfile.TemporaryDirectory() as tmpdir:
            engine = SymbolicVerificationEngine(
                llm_config=LLMConfig(api_key="", db_path=str(Path(tmpdir) / "d.db")),
                per_condition_timeout=4.0,
            )
            rep = engine.verify_preinstrumented_harness(
                harness, "verify_equivalence_MathBox_clamp"
            )
            self.assertEqual(rep.status, "counterexample_found")

    def test_u2_multiline_requests_file_subprocess_and_db_degradation(self) -> None:
        # 1. Multi-line requests with status_code & json() -> catches KeyError when status=200 & json={}
        http_code = (
            "import requests\n\n"
            "def fetch_user_age(url: str) -> int:\n"
            "    resp = requests.get(url, timeout=5)\n"
            "    if resp.status_code != 200:\n"
            "        return -1\n"
            "    data = resp.json()\n"
            '    return 2026 - data["birth_year"]\n'
        )
        # 2. Multi-line `with open(...) as f: json.load(f)` -> catches JSONDecodeError / KeyError
        file_code = (
            "import json\n\n"
            "def load_port_config(cfg_path: str) -> int:\n"
            '    with open(cfg_path, "r", encoding="utf-8") as f:\n'
            "        cfg = json.load(f)\n"
            '    return int(cfg["port"])\n'
        )
        # 3. Multi-line `subprocess.run` -> catches IndexError on empty stdout
        proc_code = (
            "import subprocess\n\n"
            "def parse_git_head(repo: str) -> str:\n"
            '    res = subprocess.run(["git", "rev-parse", "HEAD"], capture_output=True, text=True)\n'
            "    if res.returncode != 0:\n"
            '        return "err"\n'
            "    return res.stdout.splitlines()[0]\n"
        )
        # 4. Unsupported `sqlite3.connect` -> graceful static degradation!
        db_code = (
            "import sqlite3\n\n"
            "def query_users(db_path: str) -> list:\n"
            "    conn = sqlite3.connect(db_path)\n"
            '    return conn.execute("SELECT * FROM users").fetchall()\n'
        )

        with tempfile.TemporaryDirectory() as tmpdir:
            engine = SymbolicVerificationEngine(
                llm_config=LLMConfig(api_key="", db_path=str(Path(tmpdir) / "u2.db")),
                per_condition_timeout=4.0,
                per_path_timeout=1.0,
            )

            rep_http = engine.verify_function(http_code, "fetch_user_age", use_llm=False)
            self.assertEqual(rep_http.status, "counterexample_found")
            self.assertEqual(rep_http.findings[0].exception_type, "KeyError")

            repair_http = synthesize_and_verify_patch(
                engine, http_code, "fetch_user_age", rep_http.findings[0], use_llm=False
            )
            self.assertTrue(repair_http.counterexample_eliminated)

            rep_file = engine.verify_function(file_code, "load_port_config", use_llm=False)
            self.assertEqual(rep_file.status, "counterexample_found")
            self.assertIn(rep_file.findings[0].exception_type, {"JSONDecodeError", "KeyError"})

            rep_proc = engine.verify_function(proc_code, "parse_git_head", use_llm=False)
            self.assertEqual(rep_proc.status, "counterexample_found")
            self.assertEqual(rep_proc.findings[0].exception_type, "IndexError")

            rep_db = engine.verify_function(db_code, "query_users", use_llm=False)
            self.assertEqual(rep_db.status, "degraded_static_only")
            self.assertIn("sqlite3.connect", rep_db.degradation_note)

    def test_u3_signature_guard_and_two_round_cegir_repair_loop(self) -> None:
        orig_code = (
            "def head_ratio(nums: list[int]) -> float:\n"
            "    return nums[0] / nums[1]\n"
        )
        # Signature guard must reject altered function name or parameter names
        ok1, err1 = verify_signature_compatibility(
            orig_code, "def wrong_name(nums: list[int]) -> float:\n    return 0.0\n", "head_ratio"
        )
        self.assertFalse(ok1)
        self.assertIn("mismatch", err1)

        ok2, err2 = verify_signature_compatibility(
            orig_code, "def head_ratio(items: list[int]) -> float:\n    return 0.0\n", "head_ratio"
        )
        self.assertFalse(ok2)
        self.assertIn("Parameter signature altered", err2)

        # Surgical splicer keeps sibling functions intact
        multi_fn = "def helper():\n    return 1\n\n" + orig_code
        spliced = replace_function_or_method_in_source(
            multi_fn,
            "head_ratio",
            "def head_ratio(nums: list[int]) -> float:\n    return 0.0\n",
        )
        self.assertIn("def helper():", spliced)
        self.assertIn("return 0.0", spliced)

        # Two-round CEGIR: Round 1 fixes IndexError (`len < 2`), but still divides by `nums[1] == 0`!
        # Round 2 receives the new ZeroDivisionError counterexample and fixes BOTH!
        round1_json = (
            '{"root_cause": "未检查列表长度不足2", '
            '"strategies": [{"name": "策略A", "detail": "判长"}], '
            '"replacement_function": "def head_ratio(nums: list[int]) -> float:\\n    if len(nums) < 2:\\n        return 0.0\\n    return nums[0] / nums[1]\\n"}'
        )
        round2_json = (
            '{"root_cause": "列表长度不足2或第二个元素为0均会崩溃", '
            '"strategies": [{"name": "策略A：长度与零除双守卫", "detail": "完整防御"}], '
            '"replacement_function": "def head_ratio(nums: list[int]) -> float:\\n    if len(nums) < 2 or nums[1] == 0:\\n        return 0.0\\n    return nums[0] / nums[1]\\n"}'
        )

        resp1 = MagicMock()
        resp1.choices = [MagicMock(message=MagicMock(content=round1_json))]
        resp1.usage = MagicMock(prompt_tokens=100, completion_tokens=60)

        resp2 = MagicMock()
        resp2.choices = [MagicMock(message=MagicMock(content=round2_json))]
        resp2.usage = MagicMock(prompt_tokens=140, completion_tokens=70)

        with tempfile.TemporaryDirectory() as tmpdir:
            cfg = LLMConfig(
                api_key="sk-mock-deepseek-v3",
                db_path=str(Path(tmpdir) / "u3.db"),
            )
            engine = SymbolicVerificationEngine(
                llm_config=cfg, per_condition_timeout=4.0, per_path_timeout=1.0
            )
            initial_rep = engine.verify_function(orig_code, "head_ratio", use_llm=False)
            self.assertEqual(initial_rep.status, "counterexample_found")

            with patch("engine.contract_synth.OpenAI") as mock_openai_cls:
                mock_openai_cls.return_value.chat.completions.create.side_effect = [resp1, resp2]
                repair = synthesize_and_verify_patch(
                    engine=engine,
                    original_code=orig_code,
                    fn_name="head_ratio",
                    finding=initial_rep.findings[0],
                    use_llm=True,
                    max_rounds=2,
                )
                self.assertTrue(repair.counterexample_eliminated)
                self.assertEqual(repair.cegir_rounds_used, 2)
                self.assertIn("nums[1] == 0", repair.patched_code)

    def test_web_v3_ping_and_new_showcases(self) -> None:
        client = TestClient(app)
        health = client.get("/api/health").json()
        self.assertEqual(health["version"], "demo1.0")
        self.assertEqual(health["fast_model"], "DeepSeek-V4.1-Flash-1214")

        ping_res = client.post("/api/llm/ping", json={}).json()
        self.assertIn("ok", ping_res)

        sc = client.get("/api/showcases").json()
        self.assertGreaterEqual(len(sc["cases"]), 5)

        html_txt = client.get("/").text
        self.assertIn("提交审查对象", html_txt)
        self.assertIn("确认代码来源 —— 是否使用了 AI 进行代码修复、重构或升级？", html_txt)
        self.assertIn("是，经过了 AI 修复或升级（双检合一）", html_txt)
        self.assertIn("← 返回审查工作台", html_txt)

    def test_unified_audit_endpoint_regular_and_ai_upgrade_dual_check(self) -> None:
        from benchmarks.showcase_cases import DIFFERENTIAL_SHOWCASE

        client = TestClient(app)

        # Case A: Regular Python snippet without AI upgrade -> finds ZeroDivisionError & rewrites
        buggy_src = (
            "def calc_ratio(items: list[int]) -> float:\n"
            "    return sum(items) / len(items)\n"
        )
        res_reg = client.post(
            "/api/audit/unified",
            json={
                "source_code": buggy_src,
                "used_ai_upgrade": False,
                "use_llm": False,
                "auto_repair": True,
                "per_condition_timeout": 4.0,
            },
        )
        self.assertEqual(res_reg.status_code, 200)
        data_reg = res_reg.json()
        self.assertEqual(data_reg["status"], "counterexample_found")
        self.assertFalse(data_reg["ai_diff_report"]["checked"])
        self.assertIsNotNone(data_reg["verified_repair"])
        self.assertTrue(data_reg["verified_repair"]["counterexample_eliminated"])

        # Case B: AI-upgraded code that doesn't crash on its own, yet silently diverges from original_code
        res_ai = client.post(
            "/api/audit/unified",
            json={
                "source_code": DIFFERENTIAL_SHOWCASE["new_code"],
                "used_ai_upgrade": True,
                "original_code": DIFFERENTIAL_SHOWCASE["old_code"],
                "function_name": DIFFERENTIAL_SHOWCASE["function_name"],
                "use_llm": False,
                "auto_repair": True,
                "per_condition_timeout": 4.0,
            },
        )
        self.assertEqual(res_ai.status_code, 200)
        data_ai = res_ai.json()
        self.assertTrue(data_ai["used_ai_upgrade"])
        self.assertTrue(data_ai["ai_diff_report"]["checked"])
        self.assertEqual(data_ai["ai_diff_report"]["status"], "divergence_found")
        self.assertGreaterEqual(len(data_ai["ai_diff_report"]["findings"]), 1)
        self.assertIsNotNone(data_ai["verified_repair"])
        self.assertEqual(
            data_ai["verified_repair"]["patch_source"],
            "ai_drift_equivalence_rewrite",
        )
        self.assertTrue(data_ai["verified_repair"]["counterexample_eliminated"])


if __name__ == "__main__":
    unittest.main()
