"""
Unit & End-to-End `stdio` Integration Tests for Standard Local MCP Package (`test_step9_mcp_server.py`).
Covers:
  1. Console script & `--check` self-diagnostic (`pylogicaudit_mcp` registration, flat schemas, annotations)
  2. `pylogicaudit_audit_code`: ZeroDivisionError counterexample + CEGIR Z3-verified auto-repair,
     Host-Agent custom `postconditions` injection (`examples/slugify_truncation_bug.py`), and sandbox blocking
  3. `pylogicaudit_verify_refactor`: Z3 differential semantic drift detection (`safe_clamp_old` vs `safe_clamp_ai_new`)
  4. `pylogicaudit_audit_file`: Whole-file multi-function health score & merged diff
  5. `pylogicaudit_scan_repo_hotspots`, `pylogicaudit_search_peps`, MCP Resources, Workflow Prompt,
     and a live `stdio_client` subprocess JSON-RPC session over stdin/stdout pipes.
"""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
import sys
import unittest

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

from mcp_server.server import main as mcp_cli_main
from mcp_server.server import mcp

REPO_ROOT = Path(__file__).resolve().parent.parent
EXAMPLES_DIR = REPO_ROOT / "examples"


def _extract_tool_text(call_result: object) -> str:
    content = getattr(call_result, "content", [])
    return "\n".join(getattr(block, "text", "") for block in content)


class TestStep9MCPServerPackage(unittest.TestCase):
    def test_01_tool_resource_prompt_schemas_and_cli_check(self) -> None:
        async def _inspect() -> None:
            tools = await mcp.list_tools()
            tool_names = {t.name for t in tools}
            expected = {
                "pylogicaudit_audit_code",
                "pylogicaudit_verify_refactor",
                "pylogicaudit_audit_file",
                "pylogicaudit_scan_repo_hotspots",
                "pylogicaudit_search_peps",
            }
            self.assertEqual(tool_names, expected)

            for t in tools:
                # Ensure flat top-level JSON schema (no outer `params` wrapper) for wide IDE compatibility
                self.assertNotIn("params", t.input_schema.get("properties", {}))
                self.assertIsNotNone(t.annotations)
                self.assertTrue(t.annotations.read_only_hint)
                self.assertFalse(t.annotations.destructive_hint)

            resources = await mcp.list_resources()
            self.assertIn("pylogicaudit://status", {str(r.uri) for r in resources})

            status_res = list(await mcp.read_resource("pylogicaudit://status"))
            status_json = json.loads(status_res[0].content)
            self.assertEqual(status_json["server"], "pylogicaudit_mcp")
            self.assertEqual(status_json["version"], "V1.1")

            pep_res = list(await mcp.read_resource("pylogicaudit://peps/484"))
            pep_484 = json.loads(pep_res[0].content)
            self.assertEqual(pep_484["number"], 484)

            prompt_res = await mcp.get_prompt(
                "pylogicaudit_verify_before_commit",
                {"file_path": "app.py", "is_refactor": "true"},
            )
            self.assertIn("pylogicaudit_verify_refactor", prompt_res.messages[0].content.text)

        asyncio.run(_inspect())
        self.assertEqual(mcp_cli_main(["--check"]), 0)

    def test_02_audit_code_auto_repair_agent_contracts_and_sandbox(self) -> None:
        buggy_src = (
            "def average_score(scores: list[int]) -> float:\n"
            "    total = sum(scores)\n"
            "    return total / len(scores)\n"
        )

        async def _run_cases() -> None:
            # 1. Catch ZeroDivisionError + verify 2-pass CEGIR auto_repair
            res = await mcp.call_tool(
                "pylogicaudit_audit_code",
                {
                    "source_code": buggy_src,
                    "auto_repair": True,
                    "use_llm": False,
                    "response_format": "json",
                },
            )
            data = json.loads(_extract_tool_text(res))
            self.assertEqual(data["status"], "counterexample_found")
            self.assertEqual(data["original_fault_line"], 3)
            self.assertEqual(data["findings"][0]["exception_type"], "ZeroDivisionError")
            self.assertIsNotNone(data["verified_repair"])
            self.assertTrue(data["verified_repair"]["counterexample_eliminated"])

            # 2. Host-Agent custom postcondition injection on local file_path (0 LLM API cost!)
            slug_file = str(EXAMPLES_DIR / "slugify_truncation_bug.py")
            res_contract = await mcp.call_tool(
                "pylogicaudit_audit_code",
                {
                    "file_path": slug_file,
                    "preconditions": ["max_length > 0"],
                    "postconditions": ["not result.endswith('-')"],
                    "use_llm": False,
                    "response_format": "markdown",
                },
            )
            md_text = _extract_tool_text(res_contract)
            self.assertIn("ViolationError", md_text)
            self.assertIn("slugify_url", md_text)

            # 3. Sandbox blocks dangerous code cleanly with actionable guidance
            res_blocked = await mcp.call_tool(
                "pylogicaudit_audit_code",
                {
                    "source_code": "import os\ndef leak() -> str:\n    return os.getenv('SECRET', '')\n",
                },
            )
            err_txt = _extract_tool_text(res_blocked)
            self.assertIn("Error [SandboxBlocked]", err_txt)

        asyncio.run(_run_cases())

    def test_03_verify_refactor_and_batch_file_audit(self) -> None:
        async def _run() -> None:
            old_p = str(EXAMPLES_DIR / "safe_clamp_old.py")
            new_p = str(EXAMPLES_DIR / "safe_clamp_ai_new.py")
            diff_res = await mcp.call_tool(
                "pylogicaudit_verify_refactor",
                {
                    "old_file_path": old_p,
                    "new_file_path": new_p,
                    "function_name": "safe_clamp",
                    "response_format": "json",
                },
            )
            diff_data = json.loads(_extract_tool_text(diff_res))
            self.assertIn("drift", diff_data["overall_verdict"])
            self.assertEqual(diff_data["equivalence_check"]["status"], "divergence_found")
            self.assertGreaterEqual(len(diff_data["equivalence_check"]["findings"]), 1)

            module_src = (
                "def safe_add(a: int, b: int) -> int:\n"
                "    return a + b\n\n"
                "def risky_quotient(a: int, b: int) -> int:\n"
                "    return a // b\n"
            )
            batch_res = await mcp.call_tool(
                "pylogicaudit_audit_file",
                {
                    "source_code": module_src,
                    "auto_repair": True,
                    "response_format": "json",
                },
            )
            batch_data = json.loads(_extract_tool_text(batch_res))
            self.assertEqual(batch_data["checked_functions"], 2)
            self.assertEqual(batch_data["issue_count"], 1)
            self.assertEqual(batch_data["health_score"], 50)
            self.assertIn("if b == 0:", batch_data["merged_patched_code"])

        asyncio.run(_run())

    def test_04_repo_hotspots_search_peps_and_real_stdio_transport(self) -> None:
        async def _run_stdio_session() -> None:
            server_params = StdioServerParameters(
                command=sys.executable,
                args=["-m", "mcp_server"],
                cwd=str(REPO_ROOT),
            )
            async with stdio_client(server_params) as (read_stream, write_stream):
                async with ClientSession(read_stream, write_stream) as session:
                    init_res = await session.initialize()
                    self.assertEqual(init_res.server_info.name, "pylogicaudit_mcp")

                    tools_res = await session.list_tools()
                    self.assertEqual(len(tools_res.tools), 5)

                    pep_call = await session.call_tool(
                        "pylogicaudit_search_peps",
                        {"query": "593", "response_format": "json"},
                    )
                    pep_payload = json.loads(_extract_tool_text(pep_call))
                    self.assertGreaterEqual(pep_payload["total"], 1)
                    self.assertEqual(pep_payload["items"][0]["number"], 593)

                    repo_call = await session.call_tool(
                        "pylogicaudit_scan_repo_hotspots",
                        {
                            "repo_path": str(REPO_ROOT),
                            "max_commits": 15,
                            "limit": 3,
                            "verify_top": 0,
                            "response_format": "json",
                        },
                    )
                    repo_payload = json.loads(_extract_tool_text(repo_call))
                    self.assertGreaterEqual(repo_payload["commits_scanned"], 1)
                    self.assertLessEqual(len(repo_payload["hotspots"]), 3)

        asyncio.run(_run_stdio_session())


if __name__ == "__main__":
    unittest.main()
