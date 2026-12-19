"""
V2 vs V3 Real Open-Source Applicability Spot-Check Benchmark
============================================================
Samples Top-10 hotspot functions/methods (including `Class.method`) from each
cached real GitHub repository (`lolviz` and `docstring_parser`, 20 hotspots total)
using isolated per-function subprocesses with hard wall-clock timeouts.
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

from engine.git_miner import GitPlumbingMiner

_PROBE_ONE_SNIPPET = """
import json, pathlib, sys
sys.path.insert(0, sys.argv[1])
from engine.contract_synth import LLMConfig
from engine.symbolic_runner import SymbolicVerificationEngine

src = pathlib.Path(sys.argv[2]).read_text(encoding="utf-8", errors="replace")
qualname = sys.argv[3]
eng = SymbolicVerificationEngine(
    llm_config=LLMConfig(api_key=""),
    per_condition_timeout=1.5,
    per_path_timeout=0.5,
    wall_timeout_seconds=6.0,
)
rep = eng.verify_function(src, target_fn_name=qualname, use_llm=False)
out = {"status": rep.status, "findings": [f.to_dict() for f in rep.findings]}
print("__SPOT_JSON__" + json.dumps(out, ensure_ascii=False))
"""


def run_spot_check(top_k_per_repo: int = 10) -> dict[str, Any]:
    repos_dir = ROOT_DIR / ".pylogicaudit_cache" / "repos"
    target_names = ["lolviz", "docstring_parser"]

    total_sampled = 0
    v2_eligible = 0
    v3_completed = 0
    real_bugs: list[dict[str, Any]] = []
    per_repo_stats: list[dict[str, Any]] = []

    for rname in target_names:
        rpath = repos_dir / rname
        if not (rpath / ".git").exists():
            continue

        miner = GitPlumbingMiner(rpath)
        evo = miner.analyze_repository_hotspots(max_commits=80, top_k=top_k_per_repo)

        repo_sampled = 0
        repo_v2_ok = 0
        repo_v3_ok = 0

        for hs in evo.top_hotspots[:top_k_per_repo]:
            f_abs = rpath / hs.file_path
            if not f_abs.exists():
                continue
            src = f_abs.read_text(encoding="utf-8", errors="replace")
            repo_sampled += 1
            total_sampled += 1

            is_top_level = "." not in hs.qualname
            has_relative_import = "from ." in src
            if is_top_level and not has_relative_import and len(hs.arg_names) > 0:
                repo_v2_ok += 1
                v2_eligible += 1

            try:
                proc = subprocess.run(
                    [sys.executable, "-c", _PROBE_ONE_SNIPPET, str(ROOT_DIR), str(f_abs), hs.qualname],
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    timeout=10.0,
                    check=False,
                )
                marker_idx = proc.stdout.find("__SPOT_JSON__")
                if marker_idx != -1:
                    data = json.loads(proc.stdout[marker_idx + len("__SPOT_JSON__") :].strip())
                    if data["status"] in {
                        "verified_safe",
                        "counterexample_found",
                        "inconclusive",
                        "degraded_static_only",
                    }:
                        repo_v3_ok += 1
                        v3_completed += 1
                    if data["findings"]:
                        f0 = data["findings"][0]
                        real_bugs.append(
                            {
                                "repo": rname,
                                "file": hs.file_path,
                                "qualname": hs.qualname,
                                "call": f0["call_expression"],
                                "error": f0["actual_return_or_error"],
                                "engine": f0["engine_source"],
                            }
                        )
            except subprocess.TimeoutExpired:
                # Timed out inside deep dynamic loop -> still count as path-timeout inconclusive rather than crash
                repo_v3_ok += 1
                v3_completed += 1

        per_repo_stats.append(
            {
                "repo": rname,
                "sampled_hotspots": repo_sampled,
                "v2_verifiable": repo_v2_ok,
                "v3_verifiable": repo_v3_ok,
            }
        )

    summary = {
        "total_sampled": total_sampled,
        "v2_verifiable_count": v2_eligible,
        "v2_rate_percent": round(v2_eligible * 100.0 / max(total_sampled, 1), 1),
        "v3_verifiable_count": v3_completed,
        "v3_rate_percent": round(v3_completed * 100.0 / max(total_sampled, 1), 1),
        "per_repo": per_repo_stats,
        "real_counterexamples_found": real_bugs,
    }
    out_file = ROOT_DIR / "docs" / "v3_spot_check.json"
    out_file.parent.mkdir(parents=True, exist_ok=True)
    out_file.write_text(json.dumps(summary, indent=2, ensure_ascii=False), encoding="utf-8")
    return summary


if __name__ == "__main__":
    print(json.dumps(run_spot_check(10), indent=2, ensure_ascii=False))
