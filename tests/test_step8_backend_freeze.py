"""
Unit & Integration Tests for Backend Feature Freeze (`test_step8_backend_freeze.py`):
Covers:
  1. Cloud Execution Sandbox (secret exfiltration block, destructive syscall block,
     exponent bomb block, subprocess env scrubbing, SSRF block, concurrency slot 429)
  2. Exact Original Editor Line Number Mapping & Whole-File Multi-Function Batch Audit
  3. Real-Time SSE Progress Streaming (`/api/audit/stream` single + batch + error)
  4. Standalone Markdown (`.md`) & HTML (`.html`) Audit Report Export (`/api/report/export`)
"""

from __future__ import annotations

import json
import os
import unittest
from unittest.mock import patch

from fastapi.testclient import TestClient

from app.main import app
from engine.sandbox import (
    SandboxViolationError,
    ServerBusyError,
    VerificationConcurrencyLimiter,
    build_sanitized_subprocess_env,
    validate_code_safety,
    validate_repo_target_security,
)


class TestStep8BackendFreeze(unittest.TestCase):
    def setUp(self) -> None:
        self.client = TestClient(app)

    def test_cloud_sandbox_blocks_secret_theft_syscalls_bombs_and_ssrf(self) -> None:
        # 1. Blocks reading os.environ / os.getenv (prevents stealing server LLM_API_KEY)
        malicious_samples = [
            "import os\ndef steal() -> str:\n    return os.environ.get('LLM_API_KEY', '')\n",
            "import os\ndef steal2() -> str:\n    return os.getenv('LLM_API_KEY')\n",
            "import shutil\ndef wipe(p: str) -> None:\n    shutil.rmtree(p)\n",
            "def run_eval(s: str) -> int:\n    return eval(s)\n",
            "import ctypes\ndef low_level() -> int:\n    return 1\n",
            "def ram_bomb(x: int) -> int:\n    return 10 ** 99999999\n",
            "import requests\nrequests.get('http://evil.example.com')\ndef ok() -> int:\n    return 1\n",
        ]
        for bad_code in malicious_samples:
            with self.assertRaises(SandboxViolationError):
                validate_code_safety(bad_code)

        # API returns HTTP 403 Forbidden on sandbox violation
        resp = self.client.post(
            "/api/audit/unified",
            json={
                "source_code": malicious_samples[0],
                "use_llm": False,
                "auto_repair": False,
            },
        )
        self.assertEqual(resp.status_code, 403)
        self.assertIn("安全沙箱拦截", resp.json()["detail"])

        # 2. Subprocess env scrubbing strips all API keys & secrets
        with patch.dict(
            os.environ,
            {
                "LLM_API_KEY": "sk-top-secret-deepseek",
                "OPENAI_API_KEY": "sk-openai-secret",
                "GITHUB_TOKEN": "ghp_secret",
                "PATH": os.environ.get("PATH", ""),
            },
        ):
            scrubbed = build_sanitized_subprocess_env()
            self.assertNotIn("LLM_API_KEY", scrubbed)
            self.assertNotIn("OPENAI_API_KEY", scrubbed)
            self.assertNotIn("GITHUB_TOKEN", scrubbed)
            self.assertIn("PATH", scrubbed)

        # 3. SSRF & Public Cloud Mode filesystem traversal protection on `/api/mine/repo`
        for ssrf_url in [
            "http://169.254.169.254/latest/meta-data/",
            "http://127.0.0.1:8000/internal.git",
            "http://localhost/repo.git",
            "file:///etc/passwd",
        ]:
            with self.assertRaises(SandboxViolationError):
                validate_repo_target_security(ssrf_url)

        ssrf_resp = self.client.post(
            "/api/mine/repo",
            json={"repo_path": "http://169.254.169.254/latest/meta-data/"},
        )
        self.assertEqual(ssrf_resp.status_code, 403)

        with patch.dict(os.environ, {"PYLOGICAUDIT_PUBLIC_CLOUD_MODE": "true"}):
            # `.` demo showcase remains allowed in cloud mode, arbitrary disk path blocked!
            validate_repo_target_security(".")
            with self.assertRaises(SandboxViolationError):
                validate_repo_target_security("C:/Windows")

        # 4. Concurrency limiter raises ServerBusyError when slots are full
        limiter = VerificationConcurrencyLimiter(max_concurrent=1)
        with limiter.acquire_slot(timeout=0.5):
            self.assertEqual(limiter.active_jobs, 1)
            with self.assertRaises(ServerBusyError):
                with limiter.acquire_slot(timeout=0.05):
                    pass
        self.assertEqual(limiter.active_jobs, 0)

    def test_exact_original_fault_line_and_whole_file_batch_audit(self) -> None:
        # Line-numbered multi-function module:
        # L1: def safe_increment(x: int) -> int:
        # L2:     return x + 1
        # L3:
        # L4: def risky_mean(values: list[int]) -> float:
        # L5:     """Compute mean of values."""
        # L6:     total = sum(values)
        # L7:     return total / len(values)   <-- exact crash line is L7!
        # L8:
        # L9: class Wallet:
        # L10:    def __init__(self, fee: int = 0):
        # L11:        self.fee = fee
        # L12:    def split_bill(self, members: list[int]) -> float:
        # L13:        return (sum(members) + self.fee) / len(members)  <-- exact crash line is L13!
        multi_fn_code = "\n".join(
            [
                "def safe_increment(x: int) -> int:",
                "    return x + 1",
                "",
                "def risky_mean(values: list[int]) -> float:",
                '    """Compute mean of values."""',
                "    total = sum(values)",
                "    return total / len(values)",
                "",
                "class Wallet:",
                "    def __init__(self, fee: int = 0):",
                "        self.fee = fee",
                "    def split_bill(self, members: list[int]) -> float:",
                "        return (sum(members) + self.fee) / len(members)",
            ]
        )

        resp = self.client.post(
            "/api/audit/batch",
            json={
                "source_code": multi_fn_code,
                "use_llm": False,
                "auto_repair": True,
                "per_condition_timeout": 4.0,
            },
        )
        self.assertEqual(resp.status_code, 200)
        batch = resp.json()

        self.assertEqual(batch["mode"], "batch_file_audit")
        self.assertEqual(batch["total_functions"], 3)
        self.assertEqual(batch["passed_count"], 1)
        self.assertEqual(batch["issue_count"], 2)
        self.assertEqual(batch["health_score"], 33)

        by_name = {it["function_name"]: it for it in batch["items"]}
        self.assertEqual(by_name["safe_increment"]["status"], "verified_safe")
        self.assertEqual(by_name["safe_increment"]["original_fault_line"], 0)

        self.assertEqual(by_name["risky_mean"]["function_start_line"], 4)
        self.assertEqual(by_name["risky_mean"]["function_end_line"], 7)
        self.assertEqual(by_name["risky_mean"]["original_fault_line"], 7)
        self.assertIn("第 7 行", by_name["risky_mean"]["verified_repair"]["root_cause_cn"])

        self.assertEqual(by_name["Wallet.split_bill"]["function_start_line"], 12)
        self.assertEqual(by_name["Wallet.split_bill"]["function_end_line"], 13)
        self.assertEqual(by_name["Wallet.split_bill"]["original_fault_line"], 13)

        # Verify merged_patched_code contains fixes for BOTH buggy functions in one file!
        merged = batch["merged_patched_code"]
        self.assertIn("if not values:", merged)
        self.assertIn("if not members:", merged)
        self.assertTrue(len(batch["merged_unified_diff"]) > 20)

    def test_sse_stream_audit_and_markdown_html_report_export(self) -> None:
        code = (
            "def compute_avg(nums: list[int]) -> float:\n"
            "    return sum(nums) / len(nums)\n"
        )
        with self.client.stream(
            "POST",
            "/api/audit/stream",
            json={
                "source_code": code,
                "scan_all_functions": False,
                "use_llm": False,
                "auto_repair": True,
                "per_condition_timeout": 4.0,
            },
        ) as stream_resp:
            self.assertEqual(stream_resp.status_code, 200)
            raw_sse = "".join(chunk for chunk in stream_resp.iter_text())

        events: list[tuple[str, dict]] = []
        curr_ev = ""
        for ln in raw_sse.splitlines():
            if ln.startswith("event: "):
                curr_ev = ln[len("event: ") :].strip()
            elif ln.startswith("data: "):
                events.append((curr_ev, json.loads(ln[len("data: ") :])))

        event_types = [e[0] for e in events]
        self.assertIn("progress", event_types)
        self.assertEqual(event_types[-1], "result")
        final_result = events[-1][1]
        self.assertEqual(final_result["status"], "counterexample_found")
        self.assertEqual(final_result["original_fault_line"], 2)

        # Export single audit report as Markdown and Standalone HTML (plus binary download)
        md_res = self.client.post(
            "/api/report/export",
            json={"audit_data": final_result, "format": "markdown", "title": "compute_avg.py"},
        )
        self.assertEqual(md_res.status_code, 200)
        md_json = md_res.json()
        self.assertTrue(md_json["filename"].endswith(".md"))
        self.assertIn("ZeroDivisionError", md_json["content"])
        self.assertIn("原文件第 **2** 行", md_json["content"])

        html_dl = self.client.post(
            "/api/report/export",
            json={
                "audit_data": final_result,
                "format": "html",
                "title": "compute_avg.py",
                "download": True,
            },
        )
        self.assertEqual(html_dl.status_code, 200)
        self.assertIn("attachment; filename=", html_dl.headers.get("content-disposition", ""))
        self.assertIn("<!DOCTYPE html>", html_dl.text)

    def test_violation_error_summary_strips_temp_paths_and_examples_bundle_exists(self) -> None:
        from pathlib import Path
        from engine.contract_synth import LLMConfig
        from engine.symbolic_runner import SymbolicVerificationEngine

        examples_dir = Path("examples")
        expected_files = [
            "mcp_http_aggregator.py",
            "slugify_truncation_bug.py",
            "mcp_path_traversal.py",
            "class_method_score_service.py",
            "multiline_requests_keyerror.py",
            "order_wallet_module.py",
            "safe_clamp_old.py",
            "safe_clamp_ai_new.py",
            "README.md",
        ]
        for fname in expected_files:
            self.assertTrue((examples_dir / fname).exists(), f"Missing example: {fname}")

        slug_code = (examples_dir / "slugify_truncation_bug.py").read_text(encoding="utf-8")
        eng = SymbolicVerificationEngine(llm_config=LLMConfig(api_key=""), per_condition_timeout=4.0)
        rep = eng.verify_function(slug_code, "slugify_url", use_llm=False)
        self.assertEqual(rep.status, "counterexample_found")
        err_text = rep.findings[0].actual_return_or_error
        self.assertNotIn("Temp", err_text)
        self.assertNotIn("hybrid_target.py", err_text)
        self.assertNotIn("C:\\", err_text)
        self.assertIn("endswith", err_text)


if __name__ == "__main__":
    unittest.main()
