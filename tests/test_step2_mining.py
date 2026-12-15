"""
Unit Tests for Step 2 (Module 1A `pep_crawler` & Module 1B `git_miner`).
Run with:
    coverage run -m unittest discover -s tests
    coverage report -m
"""

from __future__ import annotations

from pathlib import Path
import subprocess
import tempfile
import unittest

from engine.git_miner import GitPlumbingMiner, extract_functions_from_source
from engine.pep_crawler import (
    PepKnowledgeBase,
    get_builtin_seed_peps,
    parse_pep_numerical_html,
)

SAMPLE_PEP_HTML = """
<html>
<body>
  <table class="pep-zero-table">
    <thead>
      <tr><th></th><th>PEP</th><th>Title</th><th>Authors</th></tr>
    </thead>
    <tbody>
      <tr>
        <td><abbr title="Standards Track, Final">SF</abbr></td>
        <td><a href="../pep-0008/">8</a></td>
        <td><a href="../pep-0008/">Style Guide for Python Code</a></td>
        <td>Guido van Rossum, Barry Warsaw</td>
      </tr>
      <tr>
        <td><abbr title="Standards Track, Final">SF</abbr></td>
        <td><a href="../pep-0484/">484</a></td>
        <td><a href="../pep-0484/">Type Hints</a></td>
        <td>Guido van Rossum, Jukka Lehtosalo</td>
      </tr>
      <tr>
        <td><abbr title="Standards Track, Final">SF</abbr></td>
        <td><a href="../pep-0593/">593</a></td>
        <td><a href="../pep-0593/">Flexible function and variable annotations</a></td>
        <td>Till Varoquaux, Konstantin Kashin</td>
      </tr>
    </tbody>
  </table>
</body>
</html>
"""


class TestPepCrawler(unittest.TestCase):
    def test_parse_pep_numerical_html(self) -> None:
        records = parse_pep_numerical_html(SAMPLE_PEP_HTML)
        self.assertEqual(len(records), 3)

        by_num = {r.number: r for r in records}
        self.assertFalse(by_num[8].is_typing_or_contract)
        self.assertTrue(by_num[484].is_typing_or_contract)
        self.assertEqual(by_num[484].category, "typing")
        self.assertTrue(by_num[593].is_typing_or_contract)
        self.assertEqual(by_num[593].category, "ai_schema")
        self.assertIn("Z3-checkable", by_num[593].contract_rule)

    def test_sqlite_persistence_and_query(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            db_file = Path(tmpdir) / "test_peps.db"
            kb = PepKnowledgeBase(db_file)
            saved = kb.save_records(parse_pep_numerical_html(SAMPLE_PEP_HTML))
            self.assertEqual(saved, 3)

            seeds_saved = kb.save_records(get_builtin_seed_peps())
            self.assertGreaterEqual(seeds_saved, 10)

            typing_peps = kb.get_typing_contract_peps()
            numbers = {p.number for p in typing_peps}
            self.assertIn(316, numbers)
            self.assertIn(484, numbers)
            self.assertIn(586, numbers)
            self.assertIn(593, numbers)

            stats = kb.summary_stats()
            self.assertGreaterEqual(stats["total_peps"], 11)
            self.assertGreaterEqual(stats["ai_schema_peps"], 2)


class TestGitPlumbingMiner(unittest.TestCase):
    def _git(self, repo_dir: Path, *args: str) -> None:
        subprocess.run(
            ["git", "-C", str(repo_dir), *args],
            check=True,
            capture_output=True,
            text=True,
            encoding="utf-8",
        )

    def _create_sample_git_repo(self, repo_dir: Path) -> None:
        self._git(repo_dir, "init", "-b", "main")
        self._git(repo_dir, "config", "user.name", "TestDev")
        self._git(repo_dir, "config", "user.email", "dev@example.com")

        pkg_dir = repo_dir / "agent_tools"
        pkg_dir.mkdir(parents=True, exist_ok=True)
        tool_py = pkg_dir / "calculator.py"

        # Commit 1: Initial implementation
        tool_py.write_text(
            'import requests\n\n'
            'def safe_add(a: int, b: int) -> int:\n'
            '    """Add two integers."""\n'
            '    return a + b\n\n'
            '@mcp.tool()\n'
            'def normalize_scores(url: str, limit: int) -> float:\n'
            '    """Fetch remote scores and return normalized mean."""\n'
            '    data = requests.get(url).json()\n'
            '    items = data["scores"][:limit]\n'
            '    return sum(items) / len(items)\n',
            encoding="utf-8",
        )
        self._git(repo_dir, "add", ".")
        self._git(repo_dir, "commit", "-m", "feat: add initial agent score tool")

        # Commit 2: Bug-fix commit modifying normalize_scores
        tool_py.write_text(
            'import requests\n\n'
            'def safe_add(a: int, b: int) -> int:\n'
            '    """Add two integers."""\n'
            '    return a + b\n\n'
            '@mcp.tool()\n'
            'def normalize_scores(url: str, limit: int) -> float:\n'
            '    """Fetch remote scores and return normalized mean."""\n'
            '    if limit < 0:\n'
            '        limit = 0\n'
            '    data = requests.get(url).json()\n'
            '    items = data["scores"][:limit]\n'
            '    return sum(items) / len(items)\n',
            encoding="utf-8",
        )
        self._git(repo_dir, "add", ".")
        self._git(repo_dir, "commit", "-m", "fix: clamp negative limit in normalize_scores")

        # Commit 3: Refactor commit modifying normalize_scores again
        tool_py.write_text(
            'import requests\n\n'
            'def safe_add(a: int, b: int) -> int:\n'
            '    """Add two integers."""\n'
            '    return a + b\n\n'
            '@mcp.tool()\n'
            'def normalize_scores(url: str, limit: int) -> float:\n'
            '    """Fetch remote scores and return normalized mean."""\n'
            '    limit = max(0, limit)\n'
            '    data = requests.get(url).json()\n'
            '    items = data.get("scores", [])[:limit]\n'
            '    return sum(items) / len(items)\n',
            encoding="utf-8",
        )
        self._git(repo_dir, "add", ".")
        self._git(repo_dir, "commit", "-m", "refactor: simplify clamping and use dict.get")

    def test_git_cat_file_and_hotspot_ranking(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            repo_dir = Path(tmpdir)
            self._create_sample_git_repo(repo_dir)

            miner = GitPlumbingMiner(repo_dir)
            commits = miner.list_commit_hashes()
            self.assertEqual(len(commits), 3)
            # Verify full 40-char SHA-1 from --no-abbrev-commit
            head_sha = commits[0][0]
            self.assertEqual(len(head_sha), 40)
            self.assertEqual(miner.get_object_type(head_sha), "commit")

            commit_obj = miner.parse_commit_object(head_sha)
            self.assertTrue(commit_obj.is_refactor)
            self.assertEqual(len(commit_obj.tree_sha), 40)

            report = miner.analyze_repository_hotspots()
            self.assertEqual(report.total_commits_scanned, 3)
            self.assertEqual(report.bugfix_commits_count, 1)
            self.assertEqual(report.refactor_commits_count, 1)
            self.assertEqual(report.total_functions_analyzed, 2)

            # `normalize_scores` must rank #1 above `safe_add`
            top_fn = report.top_hotspots[0]
            self.assertEqual(top_fn.qualname, "normalize_scores")
            self.assertTrue(top_fn.is_ai_tool)
            self.assertIn("requests.get", top_fn.io_calls)
            self.assertEqual(top_fn.commit_touches, 3)
            self.assertEqual(top_fn.bugfix_touches, 1)
            self.assertGreater(top_fn.hotspot_score, report.top_hotspots[1].hotspot_score)

            # Verify historical refactor/fix pair extraction
            pairs = miner.extract_historical_function_pairs()
            self.assertEqual(len(pairs), 2)
            self.assertEqual(pairs[0].qualname, "normalize_scores")
            self.assertIn("dict.get", pairs[0].commit_message)

    def test_extract_functions_handles_classes_and_syntax_error(self) -> None:
        bad = extract_functions_from_source("def broken(:\n    pass")
        self.assertEqual(bad, [])

        cls_src = (
            "class Parser:\n"
            "    def __init__(self):\n"
            "        pass\n"
            "    def parse_item(self, raw: str) -> str:\n"
            "        return raw[0]\n"
        )
        profs = extract_functions_from_source(cls_src, "parser.py")
        self.assertEqual(len(profs), 1)
        self.assertEqual(profs[0].qualname, "Parser.parse_item")
        self.assertEqual(profs[0].arg_names, ["raw"])
        self.assertEqual(profs[0].risky_ops_count, 1)


if __name__ == "__main__":
    unittest.main()
