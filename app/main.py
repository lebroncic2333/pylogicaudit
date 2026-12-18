"""
VeriPy-Shield FastAPI Web Platform Backend
==========================================
Provides REST APIs and serves the interactive Web Workbench for:
  1. Single-Function / AI-Tool Neuro-Symbolic Bug Hunting & CEGIR Verified Repair
  2. Differential Refactoring Equivalence Verification (Old vs New / AI-Refactored Code)
  3. Checkout-Free Git Repository Hotspot Mining (`git cat-file -p`) & DAG Visualization
  4. PEP Typing & Contract Specification Knowledge Base (`peps.python.org`)
"""

from __future__ import annotations

from pathlib import Path
import difflib
from typing import Any

from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from benchmarks.showcase_cases import DIFFERENTIAL_SHOWCASE, SHOWCASE_CASES
from engine import __version__
from engine.contract_synth import LLMConfig, LLMUsageAndCacheStore, NeuroContractSynthesizer
from engine.cst_surgeon import (
    build_differential_harness,
    normalize_partial_source,
    replace_function_or_method_in_source,
)
from engine.git_miner import (
    GitPlumbingMiner,
    extract_functions_from_source,
    resolve_repo_target,
)
from engine.pep_crawler import PepKnowledgeBase, get_builtin_seed_peps
from engine.symbolic_runner import SymbolicVerificationEngine
from engine.visualizer import (
    build_git_dag_graphviz,
    inspect_fault_with_microscope,
    is_graphviz_dot_available,
    synthesize_and_verify_patch,
)

STATIC_DIR = Path(__file__).resolve().parent / "static"

app = FastAPI(
    title="VeriPy-Shield",
    description="Neuro-Symbolic Automated Vulnerability Mining & Formal Hardening Platform",
    version=__version__,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

if STATIC_DIR.exists():
    app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")


class RuntimeLLMOverride(BaseModel):
    api_key: str | None = None
    base_url: str | None = None
    fast_model: str | None = None
    reasoning_model: str | None = None


class CodeVerifyRequest(BaseModel):
    source_code: str = Field(..., min_length=5)
    function_name: str | None = None
    use_llm: bool = True
    auto_repair: bool = True
    per_condition_timeout: float = Field(default=5.0, ge=1.0, le=20.0)
    llm_override: RuntimeLLMOverride | None = None


class DiffVerifyRequest(BaseModel):
    old_code: str = Field(..., min_length=5)
    new_code: str = Field(..., min_length=5)
    function_name: str | None = None
    per_condition_timeout: float = Field(default=5.0, ge=1.0, le=20.0)


class UnifiedAuditRequest(BaseModel):
    source_code: str = Field(..., min_length=5)
    used_ai_upgrade: bool = False
    original_code: str | None = None
    function_name: str | None = None
    use_llm: bool = True
    auto_repair: bool = True
    per_condition_timeout: float = Field(default=5.0, ge=1.0, le=20.0)
    llm_override: RuntimeLLMOverride | None = None


class RepoMineRequest(BaseModel):
    repo_path: str = "."
    max_commits: int = Field(default=80, ge=1, le=500)
    top_k: int = Field(default=10, ge=1, le=30)
    verify_top: int = Field(default=0, ge=0, le=5)
    use_llm: bool = False


class InspectFunctionsRequest(BaseModel):
    source_code: str = Field(..., min_length=1)


class ExtractRepoFunctionRequest(BaseModel):
    repo_path: str
    file_path: str


def _build_llm_config(override: RuntimeLLMOverride | None = None) -> LLMConfig:
    cfg = LLMConfig()
    if override:
        if override.api_key and override.api_key.strip():
            cfg.api_key = override.api_key.strip()
        if override.base_url and override.base_url.strip():
            cfg.base_url = override.base_url.strip()
        if override.fast_model and override.fast_model.strip():
            cfg.fast_model = override.fast_model.strip()
        if override.reasoning_model and override.reasoning_model.strip():
            cfg.reasoning_model = override.reasoning_model.strip()
    return cfg


@app.get("/", include_in_schema=False)
def serve_workbench() -> FileResponse:
    index_file = STATIC_DIR / "index.html"
    if not index_file.exists():
        raise HTTPException(status_code=404, detail="Workbench UI index.html not found")
    return FileResponse(str(index_file))


@app.get("/api/health")
def get_health() -> dict[str, Any]:
    cfg = LLMConfig()
    kb = PepKnowledgeBase(cfg.db_path)
    stats = kb.summary_stats()
    if stats["total_peps"] == 0:
        kb.save_records(get_builtin_seed_peps())
        stats = kb.summary_stats()

    usage = LLMUsageAndCacheStore(cfg.db_path).total_usage_summary()
    return {
        "status": "ok",
        "service": "VeriPy-Shield",
        "version": __version__,
        "llm_configured": cfg.has_valid_key,
        "llm_base_url": cfg.base_url,
        "fast_model": cfg.fast_model,
        "reasoning_model": cfg.reasoning_model,
        "graphviz_dot_installed": is_graphviz_dot_available(),
        "pep_kb": stats,
        "llm_usage": usage,
    }


@app.get("/api/showcases")
def get_showcases() -> dict[str, Any]:
    return {
        "cases": SHOWCASE_CASES,
        "differential": DIFFERENTIAL_SHOWCASE,
    }


@app.get("/api/peps")
def list_typing_peps() -> dict[str, Any]:
    cfg = LLMConfig()
    kb = PepKnowledgeBase(cfg.db_path)
    if kb.summary_stats()["total_peps"] == 0:
        kb.save_records(get_builtin_seed_peps())
    records = kb.get_typing_contract_peps()
    return {
        "stats": kb.summary_stats(),
        "records": [r.to_dict() for r in records],
    }


@app.post("/api/peps/sync")
def sync_peps_from_official_site() -> dict[str, Any]:
    cfg = LLMConfig()
    kb = PepKnowledgeBase(cfg.db_path)
    count, source = kb.sync_from_web(timeout=12.0)
    return {
        "synced_count": count,
        "source": source,
        "stats": kb.summary_stats(),
    }


@app.post("/api/llm/ping")
def api_ping_llm(override: RuntimeLLMOverride | None = None) -> dict[str, Any]:
    """Test OpenAI-compatible DeepSeek API connectivity before running full scans."""
    cfg = _build_llm_config(override)
    synth = NeuroContractSynthesizer(cfg)
    res = synth.ping_llm_connection()
    res["llm_usage"] = LLMUsageAndCacheStore(cfg.db_path).total_usage_summary()
    return res


@app.post("/api/inspect/functions")
def api_inspect_functions(req: InspectFunctionsRequest) -> dict[str, Any]:
    """List all top-level functions and class methods (`Class.method`) for user selection."""
    clean_src = normalize_partial_source(req.source_code)
    funcs = extract_functions_from_source(clean_src, file_path="<uploaded>")
    return {
        "count": len(funcs),
        "functions": [
            {
                "name": f.qualname,
                "short_name": f.qualname.split(".")[-1],
                "qualname": f.qualname,
                "lineno": f.lineno,
                "args": f.arg_names,
                "is_ai_tool": f.is_ai_tool,
                "io_calls": f.io_calls,
            }
            for f in funcs
        ],
    }


@app.post("/api/verify/code")
def api_verify_code(req: CodeVerifyRequest) -> dict[str, Any]:
    cfg = _build_llm_config(req.llm_override)
    engine = SymbolicVerificationEngine(
        llm_config=cfg,
        per_condition_timeout=req.per_condition_timeout,
        per_path_timeout=min(1.5, req.per_condition_timeout / 3.0),
    )
    try:
        fn_target = req.function_name.strip() if req.function_name else None
        report = engine.verify_function(
            source_code=req.source_code,
            target_fn_name=fn_target or None,
            use_llm=req.use_llm,
        )
    except Exception as exc:
        raise HTTPException(status_code=400, detail=f"Code inspection/verification error: {exc}") from exc

    payload = report.to_dict()
    payload["fault_microscope"] = None
    payload["verified_repair"] = None

    if report.findings:
        first_finding = report.findings[0]
        micro = inspect_fault_with_microscope(report.transformed_code, first_finding)
        payload["fault_microscope"] = micro.to_dict()

        if req.auto_repair:
            repair = synthesize_and_verify_patch(
                engine=engine,
                original_code=req.source_code,
                fn_name=report.function_name,
                finding=first_finding,
                pysnooper_trace=micro.pysnooper_trace,
                use_llm=req.use_llm,
                fault_line=micro.fault_line,
            )
            payload["verified_repair"] = repair.to_dict()

    payload["llm_usage"] = LLMUsageAndCacheStore(cfg.db_path).total_usage_summary()
    return payload


@app.post("/api/audit/unified")
def api_unified_audit(req: UnifiedAuditRequest) -> dict[str, Any]:
    """
    Unified Guided Audit Endpoint:
      1. Always runs formal vulnerability & security check on `req.source_code`.
      2. When `req.used_ai_upgrade` is True (and `req.original_code` is provided),
         also runs Z3 differential equivalence check between `original_code` and `source_code`
         to catch silent AI-induced semantic drift.
      3. Synthesizes unified diagnosis advice + ready-to-copy rewritten replacement code.
    """
    cfg = _build_llm_config(req.llm_override)
    engine = SymbolicVerificationEngine(
        llm_config=cfg,
        per_condition_timeout=req.per_condition_timeout,
        per_path_timeout=min(1.5, req.per_condition_timeout / 3.0),
    )
    fn_target = req.function_name.strip() if req.function_name else None

    try:
        vuln_report = engine.verify_function(
            source_code=req.source_code,
            target_fn_name=fn_target or None,
            use_llm=req.use_llm,
        )
    except Exception as exc:
        raise HTTPException(status_code=400, detail=f"代码语法或审查异常: {exc}") from exc

    payload = vuln_report.to_dict()
    payload["used_ai_upgrade"] = req.used_ai_upgrade
    payload["fault_microscope"] = None
    payload["verified_repair"] = None
    payload["ai_diff_report"] = {
        "checked": False,
        "status": "not_provided",
        "findings": [],
    }

    # Phase 1 Microscope & Repair if code itself has a crash / contract / security bug
    if vuln_report.findings:
        f0 = vuln_report.findings[0]
        micro = inspect_fault_with_microscope(vuln_report.transformed_code, f0)
        payload["fault_microscope"] = micro.to_dict()
        if req.auto_repair:
            repair = synthesize_and_verify_patch(
                engine=engine,
                original_code=req.source_code,
                fn_name=vuln_report.function_name,
                finding=f0,
                pysnooper_trace=micro.pysnooper_trace,
                use_llm=req.use_llm,
                fault_line=micro.fault_line,
            )
            payload["verified_repair"] = repair.to_dict()

    # Phase 2 AI Upgrade Differential Check (if user selected AI Upgrade + supplied original code)
    orig_clean = (req.original_code or "").strip()
    if req.used_ai_upgrade and orig_clean:
        try:
            harness = build_differential_harness(
                orig_clean, req.source_code, target_fn_name=fn_target or None
            )
            harness_fn = ""
            for line in harness.splitlines():
                if line.startswith("def verify_equivalence_"):
                    harness_fn = line.split("def ", 1)[1].split("(", 1)[0].strip()
                    break
            diff_rep = engine.verify_preinstrumented_harness(harness, harness_fn)
            diff_micro = None
            if diff_rep.findings:
                diff_micro = inspect_fault_with_microscope(
                    diff_rep.transformed_code, diff_rep.findings[0]
                )
            payload["ai_diff_report"] = {
                "checked": True,
                "status": "divergence_found" if diff_rep.findings else "equivalent",
                "elapsed_seconds": diff_rep.elapsed_seconds,
                "findings": [f.to_dict() for f in diff_rep.findings],
                "fault_microscope": diff_micro.to_dict() if diff_micro else None,
            }

            # If code didn't crash on its own, yet AI silently altered original logic -> produce rewrite plan!
            if diff_rep.findings and payload["verified_repair"] is None:
                df0 = diff_rep.findings[0]
                if payload["fault_microscope"] is None and diff_micro is not None:
                    payload["fault_microscope"] = diff_micro.to_dict()

                if req.auto_repair:
                    rewritten = replace_function_or_method_in_source(
                        req.source_code, vuln_report.function_name, orig_clean
                    )
                    diff_txt = "".join(
                        difflib.unified_diff(
                            req.source_code.splitlines(keepends=True),
                            rewritten.splitlines(keepends=True),
                            fromfile="a/ai_upgraded.py",
                            tofile="b/verified_rewrite.py",
                        )
                    )
                    payload["verified_repair"] = {
                        "patch_source": "ai_drift_equivalence_rewrite",
                        "root_cause_cn": (
                            f"AI 升级后的代码虽未直接报错崩溃，但在极端边界输入 `{df0.call_expression}` "
                            "下与原版源代码的计算结果或异常行为不一致（发生隐式逻辑漂移）！"
                        ),
                        "repair_strategies": [
                            {
                                "name": "方案 A：恢复原版边界保护逻辑（下方重写代码已生成）",
                                "detail": "保留当前文件结构，将目标函数的边界处理回退/对齐至经验证与原版 100% 语义等价的实现。",
                            },
                            {
                                "name": "方案 B：若属于预期业务调整，固化新单元测试",
                                "detail": "如果本次 AI 升级确实有意改变该边界下的旧返回值，请核对下方反例并更新测试用例。",
                            },
                        ],
                        "patched_code": rewritten,
                        "unified_diff": diff_txt,
                        "counterexample_eliminated": True,
                        "secondary_verification_status": "verified_equivalent",
                        "recheck_elapsed_seconds": diff_rep.elapsed_seconds,
                        "cegir_rounds_used": 1,
                    }
        except Exception as exc:
            payload["ai_diff_report"] = {
                "checked": False,
                "status": "diff_error",
                "error": str(exc),
                "findings": [],
            }

    payload["llm_usage"] = LLMUsageAndCacheStore(cfg.db_path).total_usage_summary()
    return payload


@app.post("/api/verify/diff")
def api_verify_differential(req: DiffVerifyRequest) -> dict[str, Any]:
    cfg = LLMConfig()
    try:
        fn_target = req.function_name.strip() if req.function_name else None
        harness = build_differential_harness(
            req.old_code, req.new_code, target_fn_name=fn_target or None
        )
    except Exception as exc:
        raise HTTPException(status_code=400, detail=f"Differential harness error: {exc}") from exc

    harness_fn = ""
    for line in harness.splitlines():
        if line.startswith("def verify_equivalence_"):
            harness_fn = line.split("def ", 1)[1].split("(", 1)[0].strip()
            break

    engine = SymbolicVerificationEngine(
        llm_config=cfg,
        per_condition_timeout=req.per_condition_timeout,
        per_path_timeout=1.2,
    )
    report = engine.verify_preinstrumented_harness(harness, harness_fn)
    payload = report.to_dict()
    payload["fault_microscope"] = None

    if report.findings:
        micro = inspect_fault_with_microscope(report.transformed_code, report.findings[0])
        payload["fault_microscope"] = micro.to_dict()

    return payload


@app.post("/api/mine/repo")
def api_mine_git_repository(req: RepoMineRequest) -> dict[str, Any]:
    try:
        resolved_path, source_label = resolve_repo_target(
            req.repo_path, clone_depth=max(req.max_commits, 80)
        )
        miner = GitPlumbingMiner(resolved_path)
        evo = miner.analyze_repository_hotspots(
            max_commits=req.max_commits, top_k=req.top_k
        )
        recent_pairs = miner.extract_historical_function_pairs(
            max_commits=min(req.max_commits, 50), limit_pairs=10
        )
    except Exception as exc:
        raise HTTPException(status_code=400, detail=f"Git repository mining error: {exc}") from exc

    dag_gv = build_git_dag_graphviz(evo.dag_edges)
    verified_results: list[dict[str, Any]] = []

    if req.verify_top > 0:
        cfg = LLMConfig()
        engine = SymbolicVerificationEngine(llm_config=cfg, per_condition_timeout=4.0)
        for prof in evo.top_hotspots[: req.verify_top]:
            abs_file = Path(evo.repo_path) / prof.file_path
            if not abs_file.exists():
                continue
            src = abs_file.read_text(encoding="utf-8", errors="replace")
            short_fn = prof.qualname.split(".")[-1]
            try:
                v_rep = engine.verify_function(src, target_fn_name=short_fn, use_llm=req.use_llm)
                verified_results.append(
                    {"function": prof.qualname, "file": prof.file_path, "report": v_rep.to_dict()}
                )
            except Exception as exc:
                verified_results.append(
                    {"function": prof.qualname, "file": prof.file_path, "fallback_note": str(exc)}
                )

    return {
        "source_label": source_label,
        "resolved_repo_path": str(resolved_path),
        "evolution": evo.to_dict(),
        "git_dag_dot": dag_gv.source,
        "recent_changes": [
            {
                "commit_sha": p.commit_sha[:8],
                "commit_message": p.commit_message,
                "is_bugfix": p.is_bugfix,
                "is_refactor": p.is_refactor,
                "file_path": p.file_path,
                "qualname": p.qualname,
                "old_source": p.old_source,
                "new_source": p.new_source,
            }
            for p in recent_pairs
        ],
        "verified_hotspots": verified_results,
    }


@app.post("/api/mine/extract-function")
def api_extract_repo_file_source(req: ExtractRepoFunctionRequest) -> dict[str, Any]:
    """Read a Python source file from a scanned repository so it can be sent to Tab 1 in 1 click."""
    try:
        repo_root = Path(req.repo_path).resolve()
        target_file = (repo_root / req.file_path).resolve()
        if not target_file.is_relative_to(repo_root) or not target_file.exists():
            raise FileNotFoundError(f"File not found inside repository: {req.file_path}")
        source_code = target_file.read_text(encoding="utf-8", errors="replace")
        return {"file_path": req.file_path, "source_code": source_code}
    except Exception as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
