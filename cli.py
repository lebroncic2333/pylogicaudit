"""
PyLogicAudit Command-Line Interface (CLI) & GitHub Actions Runner
==================================================================
Usage examples:
  python cli.py sync-peps
  python cli.py scan-repo . --top-k 5
  python cli.py scan-code target.py --function my_func --repair
  python cli.py diff-check old.py new.py --function safe_clamp
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys

from engine import __version__
from engine.contract_synth import LLMConfig
from engine.cst_surgeon import build_differential_harness
from engine.git_miner import GitPlumbingMiner
from engine.pep_crawler import PepKnowledgeBase
from engine.symbolic_runner import SymbolicVerificationEngine
from engine.visualizer import inspect_fault_with_microscope, synthesize_and_verify_patch


def cmd_sync_peps(args: argparse.Namespace) -> int:
    kb = PepKnowledgeBase(args.db)
    count, source = kb.sync_from_web()
    stats = kb.summary_stats()
    print(f"[PyLogicAudit] Synced {count} PEPs from {source}")
    print(json.dumps(stats, indent=2, ensure_ascii=False))
    return 0


def cmd_scan_code(args: argparse.Namespace) -> int:
    code = Path(args.file).read_text(encoding="utf-8")
    cfg = LLMConfig(db_path=args.db)
    engine = SymbolicVerificationEngine(llm_config=cfg)
    report = engine.verify_function(
        source_code=code,
        target_fn_name=args.function,
        use_llm=not args.offline,
    )

    output_payload = report.to_dict()
    if report.findings:
        f0 = report.findings[0]
        micro = inspect_fault_with_microscope(
            report.transformed_code, f0, output_dir=args.out_dir
        )
        output_payload["fault_microscope"] = micro.to_dict()

        if args.repair:
            repair = synthesize_and_verify_patch(
                engine=engine,
                original_code=code,
                fn_name=report.function_name,
                finding=f0,
                pysnooper_trace=micro.pysnooper_trace,
                use_llm=not args.offline,
            )
            output_payload["verified_repair"] = repair.to_dict() if repair else None

    print(json.dumps(output_payload, indent=2, ensure_ascii=False))
    if args.fail_on_bug and report.findings:
        return 1
    return 0


def cmd_scan_repo(args: argparse.Namespace) -> int:
    miner = GitPlumbingMiner(args.repo)
    evo = miner.analyze_repository_hotspots(
        max_commits=args.max_commits, top_k=args.top_k
    )
    cfg = LLMConfig(db_path=args.db)
    engine = SymbolicVerificationEngine(llm_config=cfg)

    verifications = []
    bugs_found = 0
    for prof in evo.top_hotspots[: args.verify_top]:
        file_abs = Path(args.repo) / prof.file_path
        if not file_abs.exists():
            continue
        full_src = file_abs.read_text(encoding="utf-8", errors="replace")
        fn_short = prof.qualname.split(".")[-1]
        try:
            v_rep = engine.verify_function(
                source_code=full_src,
                target_fn_name=fn_short,
                use_llm=not args.offline,
            )
            if v_rep.findings:
                bugs_found += len(v_rep.findings)
            verifications.append(
                {
                    "hotspot": prof.to_dict(),
                    "verification": v_rep.to_dict(),
                }
            )
        except Exception as exc:
            verifications.append(
                {
                    "hotspot": prof.to_dict(),
                    "error": f"Graceful fallback (static audit only): {exc}",
                }
            )

    summary = {
        "evolution": evo.to_dict(),
        "verified_hotspots": verifications,
        "total_bugs_found": bugs_found,
    }
    print(json.dumps(summary, indent=2, ensure_ascii=False))
    if args.fail_on_bug and bugs_found > 0:
        return 1
    return 0


def cmd_diff_check(args: argparse.Namespace) -> int:
    old_src = Path(args.old_file).read_text(encoding="utf-8")
    new_src = Path(args.new_file).read_text(encoding="utf-8")
    harness = build_differential_harness(old_src, new_src, target_fn_name=args.function)
    fn_label = args.function or ""
    # Find synthesized `verify_equivalence_<name>`
    for line in harness.splitlines():
        if line.startswith("def verify_equivalence_"):
            fn_label = line.split("def ", 1)[1].split("(", 1)[0].strip()
            break

    engine = SymbolicVerificationEngine(llm_config=LLMConfig(db_path=args.db))
    rep = engine.verify_preinstrumented_harness(harness, fn_label)
    print(json.dumps(rep.to_dict(), indent=2, ensure_ascii=False))
    if args.fail_on_bug and rep.findings:
        return 1
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="pylogicaudit",
        description="Neuro-Symbolic Automated Bug Hunter & Formal Hardening CLI",
    )
    p.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )
    p.add_argument(
        "--db",
        default=".pylogicaudit_cache/pylogicaudit.db",
        help="Path to local SQLite knowledge base & LLM cache",
    )
    sub = p.add_subparsers(dest="command", required=True)

    sub_pep = sub.add_parser("sync-peps", help="Scrape PEP index into SQLite knowledge base")
    sub_pep.set_defaults(func=cmd_sync_peps)

    sub_code = sub.add_parser("scan-code", help="Verify a Python file/function with Z3")
    sub_code.add_argument("file", help="Path to target Python file")
    sub_code.add_argument("--function", default=None, help="Target function name")
    sub_code.add_argument("--repair", action="store_true", help="Synthesize & verify repair patch")
    sub_code.add_argument("--offline", action="store_true", help="Disable external LLM calls")
    sub_code.add_argument("--out-dir", default="outputs", help="Directory for SVG artifacts")
    sub_code.add_argument("--fail-on-bug", action="store_true", help="Exit 1 if counterexample found")
    sub_code.set_defaults(func=cmd_scan_code)

    sub_repo = sub.add_parser("scan-repo", help="Mine Git hotspots via cat-file and verify top functions")
    sub_repo.add_argument("repo", help="Path to local Git repository")
    sub_repo.add_argument("--max-commits", type=int, default=120)
    sub_repo.add_argument("--top-k", type=int, default=10)
    sub_repo.add_argument("--verify-top", type=int, default=3)
    sub_repo.add_argument("--offline", action="store_true")
    sub_repo.add_argument("--fail-on-bug", action="store_true")
    sub_repo.set_defaults(func=cmd_scan_repo)

    sub_diff = sub.add_parser("diff-check", help="Formally verify semantic equivalence of old vs new code")
    sub_diff.add_argument("old_file", help="Path to original Python file")
    sub_diff.add_argument("new_file", help="Path to refactored Python file")
    sub_diff.add_argument("--function", default=None)
    sub_diff.add_argument("--fail-on-bug", action="store_true")
    sub_diff.set_defaults(func=cmd_diff_check)

    return p


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    sys.exit(main())
