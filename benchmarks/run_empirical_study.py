"""
Empirical Study & Chart Generator for Chapter 4 of the Final Thesis Report
==========================================================================
Clones (if not cached) and analyzes real open-source Python / AI libraries:
  1. `mangiucugna/json_repair` (LLM malformed JSON repair library)
  2. `rr-/docstring_parser` (AI Agent & FastAPI docstring schema parser)
  3. `parrt/lolviz` (Classroom data-structure Graphviz library)

Produces:
  - Repository evolution & hotspot metrics via `git cat-file -p` (`pandas` CSV + JSON)
  - Publication-quality `matplotlib` charts in `docs/assets/`
  - Real symbolic verification (`CrossHair / Z3`) vulnerability scan results!
"""

from __future__ import annotations

import json
from pathlib import Path
import subprocess
import sys
from typing import Any

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import pandas as pd

from engine.contract_synth import LLMConfig
from engine.git_miner import GitPlumbingMiner
from engine.symbolic_runner import SymbolicVerificationEngine

TARGET_OPEN_SOURCE_REPOS: list[dict[str, str]] = [
    {
        "name": "json_repair",
        "url": "https://github.com/mangiucugna/json_repair.git",
        "domain": "LLM Broken-JSON Repair Engine",
    },
    {
        "name": "docstring_parser",
        "url": "https://github.com/rr-/docstring_parser.git",
        "domain": "AI Agent Tool Docstring Schema Parser",
    },
    {
        "name": "lolviz",
        "url": "https://github.com/parrt/lolviz.git",
        "domain": "Classroom Memory Graphviz Library",
    },
]


def ensure_repo_cloned(name: str, url: str, cache_root: Path) -> Path | None:
    target_dir = cache_root / name
    if (target_dir / ".git").exists():
        return target_dir
    cache_root.mkdir(parents=True, exist_ok=True)
    proc = subprocess.run(
        ["git", "clone", "--depth", "100", url, str(target_dir)],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=90,
        check=False,
    )
    if proc.returncode == 0 and (target_dir / ".git").exists():
        return target_dir
    return None


def generate_empirical_charts(
    repo_rows: list[dict[str, Any]],
    all_hotspots: list[dict[str, Any]],
    assets_dir: Path,
) -> list[str]:
    assets_dir.mkdir(parents=True, exist_ok=True)
    saved_charts: list[str] = []

    if repo_rows:
        df_repos = pd.DataFrame(repo_rows)
        fig, ax = plt.subplots(figsize=(8.5, 4.6), dpi=180)
        x = range(len(df_repos))
        w = 0.26
        ax.bar([i - w for i in x], df_repos["commits_scanned"], width=w, label="Commits Scanned", color="#0284c7")
        ax.bar(list(x), df_repos["bugfix_commits"], width=w, label="Bug-Fix Commits", color="#ef4444")
        ax.bar([i + w for i in x], df_repos["refactor_commits"], width=w, label="Refactor Commits", color="#f59e0b")
        ax.set_xticks(list(x))
        ax.set_xticklabels(df_repos["repo_name"], fontsize=10, fontweight="bold")
        ax.set_ylabel("Commit Count")
        ax.set_title("Open-Source Python/AI Repository Commit Evolution (via git cat-file -p)")
        ax.legend()
        ax.grid(axis="y", linestyle="--", alpha=0.35)
        fig.tight_layout()
        p1 = assets_dir / "repo_evolution_comparison.png"
        fig.savefig(p1)
        plt.close(fig)
        saved_charts.append(str(p1))

    if all_hotspots:
        df_hs = pd.DataFrame(all_hotspots)
        fig, ax = plt.subplots(figsize=(8.5, 4.8), dpi=180)
        for repo_name, grp in df_hs.groupby("repo_name"):
            ax.scatter(
                grp["cyclomatic_complexity"],
                grp["hotspot_score"],
                s=45 + grp["bugfix_touches"] * 28,
                alpha=0.8,
                label=repo_name,
            )
        ax.set_xlabel("AST Cyclomatic Complexity")
        ax.set_ylabel("Composite Hotspot Risk Score")
        ax.set_title("Hotspot Risk Distribution Across Open-Source Functions (Bubble Size = Bug-Fix Touches)")
        ax.legend()
        ax.grid(True, linestyle="--", alpha=0.35)
        fig.tight_layout()
        p2 = assets_dir / "hotspot_complexity_scatter.png"
        fig.savefig(p2)
        plt.close(fig)
        saved_charts.append(str(p2))

    return saved_charts


def run_study(use_llm: bool = False, verify_per_repo: int = 4) -> dict[str, Any]:
    root = Path(__file__).resolve().parent.parent
    repos_cache = root / ".pylogicaudit_cache" / "repos"
    assets_dir = root / "docs" / "assets"

    cfg = LLMConfig()
    engine = SymbolicVerificationEngine(
        llm_config=cfg, per_condition_timeout=5.0, per_path_timeout=1.2
    )

    repo_rows: list[dict[str, Any]] = []
    all_hotspots: list[dict[str, Any]] = []
    real_findings: list[dict[str, Any]] = []

    # Include self repo + cloned open-source targets
    targets_to_scan: list[tuple[str, str, Path]] = [("pylogicaudit", "Self Dogfooding", root)]
    for item in TARGET_OPEN_SOURCE_REPOS:
        cloned = ensure_repo_cloned(item["name"], item["url"], repos_cache)
        if cloned is not None:
            targets_to_scan.append((item["name"], item["domain"], cloned))

    for r_name, r_domain, r_path in targets_to_scan:
        miner = GitPlumbingMiner(r_path)
        evo = miner.analyze_repository_hotspots(max_commits=100, top_k=12)
        repo_rows.append(
            {
                "repo_name": r_name,
                "domain": r_domain,
                "commits_scanned": evo.total_commits_scanned,
                "bugfix_commits": evo.bugfix_commits_count,
                "refactor_commits": evo.refactor_commits_count,
                "python_files": evo.python_files_count,
                "functions_analyzed": evo.total_functions_analyzed,
            }
        )

        for hs in evo.top_hotspots:
            row = hs.to_dict()
            row["repo_name"] = r_name
            all_hotspots.append(row)

        if r_name == "pylogicaudit":
            continue

        probed = 0
        for hs in evo.top_hotspots:
            if probed >= verify_per_repo:
                break
            # Prefer standalone top-level pure functions with >=1 parameter for symbolic execution
            if "." in hs.qualname or not hs.arg_names:
                continue
            f_abs = r_path / hs.file_path
            if not f_abs.exists():
                continue
            src = f_abs.read_text(encoding="utf-8", errors="replace")
            try:
                v_rep = engine.verify_function(src, target_fn_name=hs.qualname, use_llm=use_llm)
                probed += 1
                for fd in v_rep.findings:
                    real_findings.append(
                        {
                            "repo": r_name,
                            "file": hs.file_path,
                            "function": hs.qualname,
                            "finding": fd.to_dict(),
                        }
                    )
            except Exception:
                continue

    charts = generate_empirical_charts(repo_rows, all_hotspots, assets_dir)
    summary = {
        "repositories": repo_rows,
        "charts_generated": charts,
        "real_open_source_findings": real_findings,
    }
    out_json = root / "docs" / "empirical_results.json"
    out_json.parent.mkdir(parents=True, exist_ok=True)
    out_json.write_text(json.dumps(summary, indent=2, ensure_ascii=False), encoding="utf-8")
    return summary


if __name__ == "__main__":
    res = run_study(use_llm=False, verify_per_repo=4)
    print(json.dumps(res, indent=2, ensure_ascii=False))
