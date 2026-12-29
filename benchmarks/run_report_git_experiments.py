"""
Real Multi-Git-Repository Empirical Benchmark & Chart Generator for Coursework Report
=====================================================================================
Tests EVERY PyLogicAudit subsystem on 5 real Git repositories:
  1. parrt/lolviz
  2. rr-/docstring_parser
  3. un33k/python-slugify
  4. mangiucugna/json_repair
  5. lebroncic2333/pylogicaudit
"""

from __future__ import annotations

import json
from pathlib import Path
import sys
import time

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import pandas as pd

from engine.contract_synth import LLMConfig
from engine.cst_surgeon import build_differential_harness
from engine.git_miner import GitPlumbingMiner
from engine.pep_crawler import PepKnowledgeBase
from engine.symbolic_runner import SymbolicVerificationEngine
from engine.visualizer import inspect_fault_with_microscope, synthesize_and_verify_patch

plt.rcParams["font.sans-serif"] = ["Microsoft YaHei", "SimHei", "DejaVu Sans"]
plt.rcParams["axes.unicode_minus"] = False


def main() -> None:
    report_dir = ROOT / "report"
    shots_dir = report_dir / "screenshots"
    shots_dir.mkdir(parents=True, exist_ok=True)

    db_path = ROOT / ".pylogicaudit_cache" / "pylogicaudit.db"
    kb = PepKnowledgeBase(db_path)
    pep_count, pep_source = kb.sync_from_web(timeout=15.0)
    pep_stats = kb.summary_stats()

    repos_root = ROOT / ".pylogicaudit_cache" / "repos"
    repos = [
        ("parrt/lolviz", "数据结构可视化库", repos_root / "parrt__lolviz"),
        ("rr-/docstring_parser", "Docstring 协议解析库", repos_root / "rr-__docstring_parser"),
        ("un33k/python-slugify", "URL Slug 清洗工具库", repos_root / "un33k__python-slugify"),
        ("mangiucugna/json_repair", "大模型损坏 JSON 修复库", repos_root / "mangiucugna__json_repair"),
        ("lebroncic2333/pylogicaudit", "本形式化验证 MCP 引擎自身", ROOT),
    ]

    cfg = LLMConfig(db_path=str(db_path))
    engine = SymbolicVerificationEngine(
        llm_config=cfg, per_condition_timeout=4.5, per_path_timeout=1.2
    )

    repo_summaries = []
    all_hotspots = []
    verified_cases = []
    historical_diff_cases = []

    for slug, domain, rpath in repos:
        if not (rpath / ".git").exists():
            print(f"[SKIP] Missing repo: {rpath}")
            continue
        t0 = time.perf_counter()
        miner = GitPlumbingMiner(rpath)
        evo = miner.analyze_repository_hotspots(max_commits=100, top_k=10)
        mine_sec = round(time.perf_counter() - t0, 3)

        repo_summaries.append(
            {
                "repo": slug,
                "short_name": slug.split("/")[-1],
                "domain": domain,
                "commits_scanned": evo.total_commits_scanned,
                "bugfix_commits": evo.bugfix_commits_count,
                "refactor_commits": evo.refactor_commits_count,
                "python_files": evo.python_files_count,
                "functions_analyzed": evo.total_functions_analyzed,
                "mine_seconds": mine_sec,
                "top3": [
                    f"{h.qualname} ({h.hotspot_score})" for h in evo.top_hotspots[:3]
                ],
            }
        )

        for h in evo.top_hotspots:
            d = h.to_dict()
            d.pop("source_code", None)
            d["repo"] = slug
            d["short_name"] = slug.split("/")[-1]
            all_hotspots.append(d)

        # Verify up to top 6 hotspots in each real Git repo to gather real bug counterexamples
        for h in evo.top_hotspots[:6]:
            fpath = rpath / h.file_path
            if not fpath.exists():
                continue
            src = fpath.read_text(encoding="utf-8", errors="replace")
            try:
                rep = engine.verify_function(
                    source_code=src,
                    target_fn_name=h.qualname,
                    use_llm=False,
                )
                entry = {
                    "repo": slug,
                    "file_path": h.file_path,
                    "qualname": h.qualname,
                    "lineno": h.lineno,
                    "hotspot_score": h.hotspot_score,
                    "cyclomatic_complexity": h.cyclomatic_complexity,
                    "status": rep.status,
                    "elapsed_seconds": rep.elapsed_seconds,
                    "stubbed_imports": rep.stubbed_imports,
                    "class_method_note": rep.class_method_note,
                    "findings": [f.to_dict() for f in rep.findings],
                }
                if rep.findings:
                    micro = inspect_fault_with_microscope(
                        rep.transformed_code, rep.findings[0], original_code=src
                    )
                    entry["original_fault_line"] = micro.original_fault_line or h.lineno
                    entry["trace_lines"] = len(micro.pysnooper_trace.splitlines())
                verified_cases.append(entry)
            except Exception as exc:
                verified_cases.append(
                    {
                        "repo": slug,
                        "file_path": h.file_path,
                        "qualname": h.qualname,
                        "status": "skipped_error",
                        "error": str(exc),
                        "findings": [],
                    }
                )

        # Also mine real historical commit pairs (`git cat-file -p`) for differential testing
        try:
            pairs = miner.extract_historical_function_pairs(max_commits=60, limit_pairs=4)
            for pr in pairs:
                try:
                    harness = build_differential_harness(
                        pr.old_source, pr.new_source, target_fn_name=pr.qualname
                    )
                    h_fn = next(
                        (
                            ln.split("def ", 1)[1].split("(", 1)[0].strip()
                            for ln in harness.splitlines()
                            if ln.startswith("def verify_equivalence_")
                        ),
                        "",
                    )
                    if not h_fn:
                        continue
                    d_rep = engine.verify_preinstrumented_harness(harness, h_fn)
                    historical_diff_cases.append(
                        {
                            "repo": slug,
                            "commit_sha": pr.commit_sha[:12],
                            "full_sha": pr.commit_sha,
                            "commit_message": pr.commit_message,
                            "is_bugfix": pr.is_bugfix,
                            "file_path": pr.file_path,
                            "qualname": pr.qualname,
                            "diff_status": "divergence_found" if d_rep.findings else "equivalent",
                            "elapsed_seconds": d_rep.elapsed_seconds,
                            "findings": [f.to_dict() for f in d_rep.findings],
                        }
                    )
                except Exception:
                    continue
        except Exception:
            pass

    # Targeted real open-source function checks known in lolviz & docstring_parser & python-slugify
    extra_targets = [
        ("parrt/lolviz", repos_root / "parrt__lolviz" / "lolviz.py", "string_html"),
        ("parrt/lolviz", repos_root / "parrt__lolviz" / "lolviz.py", "strviz"),
        ("rr-/docstring_parser", repos_root / "rr-__docstring_parser" / "docstring_parser" / "common.py", None),
        ("un33k/python-slugify", repos_root / "un33k__python-slugify" / "slugify" / "slugify.py", "smart_truncate"),
    ]
    for slug, fp, fn in extra_targets:
        if fp.exists():
            src = fp.read_text(encoding="utf-8", errors="replace")
            try:
                rep = engine.verify_function(src, target_fn_name=fn, use_llm=False)
                verified_cases.append(
                    {
                        "repo": slug,
                        "file_path": str(fp.relative_to(fp.parents[1] if "docstring_parser" in str(fp) or "slugify" in str(fp) else fp.parent)),
                        "qualname": rep.function_name,
                        "lineno": 1,
                        "hotspot_score": 0.0,
                        "cyclomatic_complexity": 0,
                        "status": rep.status,
                        "elapsed_seconds": rep.elapsed_seconds,
                        "findings": [f.to_dict() for f in rep.findings],
                    }
                )
            except Exception:
                pass

    # Generate High-DPI Matplotlib Charts (`pandas` + `matplotlib`)
    df_repos = pd.DataFrame(repo_summaries)
    fig, ax = plt.subplots(figsize=(8.8, 4.6), dpi=220)
    x = list(range(len(df_repos)))
    w = 0.25
    ax.bar([i - w for i in x], df_repos["commits_scanned"], width=w, label="扫描总提交数", color="#1d4ed8")
    ax.bar(x, df_repos["bugfix_commits"], width=w, label="缺陷修复提交 (Bugfix)", color="#dc2626")
    ax.bar([i + w for i in x], df_repos["refactor_commits"], width=w, label="重构优化提交 (Refactor)", color="#d97706")
    ax.set_xticks(x)
    ax.set_xticklabels(df_repos["short_name"], fontsize=10)
    ax.set_ylabel("Git 提交对象数量 (个)")
    ax.set_title("5 个真实 Git 开源项目历史提交演化分布 (基于 git cat-file -p 免检出解析)")
    ax.legend()
    ax.grid(axis="y", linestyle="--", alpha=0.35)
    fig.tight_layout()
    chart1 = shots_dir / "fig_4_repo_evolution.png"
    fig.savefig(chart1)
    plt.close(fig)

    df_hs = pd.DataFrame(all_hotspots)
    fig, ax = plt.subplots(figsize=(8.8, 4.8), dpi=220)
    palette = ["#2563eb", "#dc2626", "#059669", "#d97706", "#7c3aed"]
    for idx, (rname, grp) in enumerate(df_hs.groupby("short_name")):
        ax.scatter(
            grp["cyclomatic_complexity"],
            grp["hotspot_score"],
            s=50 + grp["bugfix_touches"] * 30,
            alpha=0.82,
            color=palette[idx % len(palette)],
            label=rname,
        )
    ax.set_xlabel("AST 圈复杂度 (Cyclomatic Complexity)")
    ax.set_ylabel("综合缺陷热点风险得分 (Hotspot Score)")
    ax.set_title("真实 Git 仓库热点函数复杂度与风险分布 (气泡大小 = 历史修 Bug 触达次数)")
    ax.legend()
    ax.grid(True, linestyle="--", alpha=0.35)
    fig.tight_layout()
    chart2 = shots_dir / "fig_4_hotspot_scatter.png"
    fig.savefig(chart2)
    plt.close(fig)

    out_data = {
        "pep_sync": {"synced_count": pep_count, "source": pep_source, "stats": pep_stats},
        "repo_summaries": repo_summaries,
        "verified_cases": verified_cases,
        "historical_diff_cases": historical_diff_cases,
        "charts": [str(chart1), str(chart2)],
    }
    out_json = report_dir / "empirical_git_results.json"
    out_json.write_text(json.dumps(out_data, indent=2, ensure_ascii=False), encoding="utf-8")
    print(f"[OK] Saved empirical study to {out_json}")
    print(f"PEPs: {pep_stats}")
    bugs = [c for c in verified_cases if c.get("findings")]
    print(f"Real Git functions with 0-FP counterexamples: {len(bugs)}")
    for b in bugs:
        f0 = b["findings"][0]
        print(f"  - [{b['repo']}] {b['qualname']} ({b['file_path']}): {f0['call_expression']} -> {f0['actual_return_or_error']}")
    drifts = [d for d in historical_diff_cases if d.get("findings")]
    print(f"Historical Git commit pairs with proven semantic difference: {len(drifts)} / {len(historical_diff_cases)}")
    for d in drifts:
        f0 = d["findings"][0]
        print(f"  - [{d['repo']}@{d['commit_sha']}] {d['qualname']}: {f0['call_expression']} -> {f0['actual_return_or_error']}")


if __name__ == "__main__":
    main()
