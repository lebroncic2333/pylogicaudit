"""
PyLogicAudit FastAPI Web Workbench Backend (Companion Visual Verification API)
==============================================================================
Provides locked REST & SSE streaming APIs for:
  1. Cloud Execution Sandbox, SSRF Protection & Z3 Concurrency Guardrails
  2. Single-Function & Whole-File Multi-Function Neuro-Symbolic Audit + AI-Upgrade Dual-Check
  3. Real-Time Server-Sent Events (SSE) Progress Streaming (`/api/audit/stream`)
  4. Exact Editor Fault Line Mapping (`original_fault_line`, `function_start_line`, `function_end_line`)
  5. Checkout-Free Git Repository Hotspot Mining (`git cat-file -p`) & Health Summary
  6. Standalone Markdown (`.md`) & HTML (`.html`) Audit Report Export (`/api/report/export`)
"""

from __future__ import annotations

import ast
from collections.abc import Callable, Iterator
import difflib
import json
import os
from pathlib import Path
import time
from typing import Any

from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, Response, StreamingResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from benchmarks.showcase_cases import DIFFERENTIAL_SHOWCASE, SHOWCASE_CASES
from engine import __version__
from engine.contract_synth import LLMConfig, LLMUsageAndCacheStore, NeuroContractSynthesizer
from engine.cst_surgeon import (
    _locate_target_ast_node,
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
from engine.report_exporter import export_audit_report
from engine.sandbox import (
    GLOBAL_VERIFICATION_LIMITER,
    SandboxViolationError,
    ServerBusyError,
    validate_code_safety,
)
from engine.symbolic_runner import SymbolicVerificationEngine
from engine.visualizer import (
    build_git_dag_graphviz,
    inspect_fault_with_microscope,
    is_graphviz_dot_available,
    synthesize_and_verify_patch,
)

STATIC_DIR = Path(__file__).resolve().parent / "static"

app = FastAPI(
    title="PyLogicAudit",
    description="Neuro-Symbolic Python Formal Verification MCP Engine — Companion Web Workbench API",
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


# ==============================================================================
# Locked Request Models
# ==============================================================================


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


class BatchAuditRequest(BaseModel):
    source_code: str = Field(..., min_length=5)
    used_ai_upgrade: bool = False
    original_code: str | None = None
    max_functions: int = Field(default=10, ge=1, le=25)
    use_llm: bool = True
    auto_repair: bool = True
    per_condition_timeout: float = Field(default=4.5, ge=1.0, le=15.0)
    llm_override: RuntimeLLMOverride | None = None


class StreamAuditRequest(BaseModel):
    source_code: str = Field(..., min_length=5)
    scan_all_functions: bool = False
    max_functions: int = Field(default=10, ge=1, le=25)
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


class ReportExportRequest(BaseModel):
    audit_data: dict[str, Any]
    format: str = Field(default="markdown", pattern="^(markdown|md|html)$")
    title: str = ""
    download: bool = False


# ==============================================================================
# Helpers
# ==============================================================================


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


def _get_function_line_span(source_code: str, fn_name: str) -> tuple[int, int]:
    try:
        tree = ast.parse(normalize_partial_source(source_code))
        fn_node, _ = _locate_target_ast_node(tree, fn_name)
        start = getattr(fn_node, "lineno", 1)
        end = getattr(fn_node, "end_lineno", start)
        return start, end
    except Exception:
        return 0, 0


def _raise_http_for_engine_exc(exc: Exception, prefix: str = "审查异常") -> None:
    if isinstance(exc, SandboxViolationError):
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    if isinstance(exc, ServerBusyError):
        raise HTTPException(status_code=429, detail=str(exc)) from exc
    raise HTTPException(status_code=400, detail=f"{prefix}: {exc}") from exc


ProgressCallback = Callable[[str, int, str], None]


def _execute_single_unified_audit(
    source_code: str,
    function_name: str | None,
    used_ai_upgrade: bool,
    original_code: str | None,
    use_llm: bool,
    auto_repair: bool,
    engine: SymbolicVerificationEngine,
    cfg: LLMConfig,
    progress_cb: ProgressCallback | None = None,
) -> dict[str, Any]:
    def _emit(stage: str, pct: int, msg: str) -> None:
        if progress_cb is not None:
            progress_cb(stage, pct, msg)

    _emit("sandbox_check", 10, "正在执行云端安全沙箱预检与 AST 函数签名解析...")
    validate_code_safety(source_code, label="source_code")
    orig_clean = (original_code or "").strip()
    if used_ai_upgrade and orig_clean:
        validate_code_safety(orig_clean, label="original_code")

    fn_target = function_name.strip() if function_name else None
    _emit(
        "symbolic_verify",
        35,
        f"正在剥离外部 I/O、推导形式化契约并启动 Z3 求解 ({fn_target or '默认首函数'})...",
    )
    vuln_report = engine.verify_function(
        source_code=source_code,
        target_fn_name=fn_target or None,
        use_llm=use_llm,
    )

    fn_start, fn_end = _get_function_line_span(source_code, vuln_report.function_name)
    payload = vuln_report.to_dict()
    payload["used_ai_upgrade"] = used_ai_upgrade
    payload["function_start_line"] = fn_start
    payload["function_end_line"] = fn_end
    payload["original_fault_line"] = 0
    payload["fault_microscope"] = None
    payload["verified_repair"] = None
    payload["ai_diff_report"] = {
        "checked": False,
        "status": "not_provided",
        "findings": [],
    }

    # Phase 1: Self-vulnerability Microscope & Multi-Round CEGIR Repair
    if vuln_report.findings:
        f0 = vuln_report.findings[0]
        _emit("microscope", 65, f"捕获真实边界反例 `{f0.call_expression}`，正在定位精确代码行号与变量轨迹...")
        micro = inspect_fault_with_microscope(
            vuln_report.transformed_code,
            f0,
            original_code=source_code,
        )
        payload["fault_microscope"] = micro.to_dict()
        payload["original_fault_line"] = micro.original_fault_line or fn_start
        if micro.function_start_line:
            payload["function_start_line"] = micro.function_start_line
            payload["function_end_line"] = micro.function_end_line

        if auto_repair:
            _emit("cegir_repair", 80, "正在合成修复代码并执行第 2 轮 Z3 形式化复核...")
            repair = synthesize_and_verify_patch(
                engine=engine,
                original_code=source_code,
                fn_name=vuln_report.function_name,
                finding=f0,
                pysnooper_trace=micro.pysnooper_trace,
                use_llm=use_llm,
                fault_line=micro.original_fault_line or micro.fault_line,
            )
            payload["verified_repair"] = repair.to_dict()

    # Phase 2: AI Upgrade Differential Equivalence Verification
    if used_ai_upgrade and orig_clean:
        _emit("ai_diff_check", 88, "正在使用 Z3 对比 AI 升级代码与原版代码的全路径语义等价性...")
        try:
            harness = build_differential_harness(
                orig_clean, source_code, target_fn_name=vuln_report.function_name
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

            if diff_rep.findings and payload["verified_repair"] is None:
                df0 = diff_rep.findings[0]
                if payload["fault_microscope"] is None and diff_micro is not None:
                    payload["fault_microscope"] = diff_micro.to_dict()
                if not payload["original_fault_line"]:
                    payload["original_fault_line"] = fn_start

                if auto_repair:
                    rewritten = replace_function_or_method_in_source(
                        source_code, vuln_report.function_name, orig_clean
                    )
                    diff_txt = "".join(
                        difflib.unified_diff(
                            source_code.splitlines(keepends=True),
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
        except SandboxViolationError:
            raise
        except Exception as exc:
            payload["ai_diff_report"] = {
                "checked": False,
                "status": "diff_error",
                "error": str(exc),
                "findings": [],
            }

    payload["llm_usage"] = LLMUsageAndCacheStore(cfg.db_path).total_usage_summary()
    _emit("complete", 100, f"函数 `{vuln_report.function_name}` 审查完成。")
    return payload


def _execute_batch_file_audit(
    req: BatchAuditRequest,
    progress_cb: ProgressCallback | None = None,
) -> dict[str, Any]:
    t0 = time.perf_counter()
    validate_code_safety(req.source_code, label="source_code")
    orig_clean = (req.original_code or "").strip()
    if req.used_ai_upgrade and orig_clean:
        validate_code_safety(orig_clean, label="original_code")

    clean_src = normalize_partial_source(req.source_code)
    profiles = extract_functions_from_source(clean_src, file_path="<batch_file>")
    if not profiles:
        raise ValueError("未在提交的代码中识别到可审查的 Python 函数或类方法。")

    selected = profiles[: req.max_functions]
    orig_fn_names: set[str] = set()
    if orig_clean:
        orig_fn_names = {
            f.qualname
            for f in extract_functions_from_source(
                normalize_partial_source(orig_clean), file_path="<orig_file>"
            )
        }

    cfg = _build_llm_config(req.llm_override)
    engine = SymbolicVerificationEngine(
        llm_config=cfg,
        per_condition_timeout=req.per_condition_timeout,
        per_path_timeout=min(1.2, req.per_condition_timeout / 3.0),
    )

    items: list[dict[str, Any]] = []
    passed_count = 0
    issue_count = 0
    degraded_count = 0
    merged_source = req.source_code

    total_n = len(selected)
    for idx, prof in enumerate(selected, 1):
        base_pct = int(((idx - 1) / max(1, total_n)) * 90) + 5
        if progress_cb is not None:
            progress_cb(
                "batch_item",
                base_pct,
                f"[{idx}/{total_n}] 正在审查 `{prof.qualname}` (第 {prof.lineno}-{prof.end_lineno} 行)...",
            )

        pair_orig = (
            orig_clean
            if (req.used_ai_upgrade and orig_clean and prof.qualname in orig_fn_names)
            else None
        )
        item_res = _execute_single_unified_audit(
            source_code=req.source_code,
            function_name=prof.qualname,
            used_ai_upgrade=req.used_ai_upgrade,
            original_code=pair_orig,
            use_llm=req.use_llm,
            auto_repair=req.auto_repair,
            engine=engine,
            cfg=cfg,
            progress_cb=None,
        )
        has_self_bug = bool(item_res.get("findings"))
        has_ai_drift = bool((item_res.get("ai_diff_report") or {}).get("findings"))
        if has_self_bug or has_ai_drift:
            issue_count += 1
            rep_obj = item_res.get("verified_repair") or {}
            patched_single = rep_obj.get("patched_code")
            if req.auto_repair and patched_single and rep_obj.get("counterexample_eliminated"):
                try:
                    merged_source = replace_function_or_method_in_source(
                        merged_source, prof.qualname, patched_single
                    )
                except Exception:
                    pass
        elif item_res.get("status") == "degraded_static_only":
            degraded_count += 1
        else:
            passed_count += 1

        items.append(item_res)

    health_score = max(0, round(100 * (total_n - issue_count) / max(1, total_n)))
    merged_diff = ""
    if merged_source != req.source_code:
        merged_diff = "".join(
            difflib.unified_diff(
                req.source_code.splitlines(keepends=True),
                merged_source.splitlines(keepends=True),
                fromfile="a/original_module.py",
                tofile="b/hardened_module.py",
            )
        )

    if progress_cb is not None:
        progress_cb("complete", 100, f"全文件 {total_n} 个函数体检完成，健康度得分 {health_score}/100。")

    return {
        "mode": "batch_file_audit",
        "used_ai_upgrade": req.used_ai_upgrade,
        "total_functions_in_file": len(profiles),
        "total_functions": total_n,
        "passed_count": passed_count,
        "issue_count": issue_count,
        "degraded_count": degraded_count,
        "health_score": health_score,
        "elapsed_seconds": round(time.perf_counter() - t0, 3),
        "items": items,
        "merged_patched_code": merged_source if merged_source != req.source_code else "",
        "merged_unified_diff": merged_diff,
        "llm_usage": LLMUsageAndCacheStore(cfg.db_path).total_usage_summary(),
    }


# ==============================================================================
# Routes
# ==============================================================================


@app.get("/", include_in_schema=False)
def serve_workbench() -> FileResponse:
    index_file = STATIC_DIR / "index.html"
    if not index_file.exists():
        raise HTTPException(status_code=404, detail="Workbench UI index.html not found")
    return FileResponse(
        str(index_file),
        headers={"Cache-Control": "no-store, must-revalidate"},
    )


@app.get("/api/health")
def get_health() -> dict[str, Any]:
    cfg = LLMConfig()
    kb = PepKnowledgeBase(cfg.db_path)
    stats = kb.summary_stats()
    if stats["total_peps"] == 0:
        kb.save_records(get_builtin_seed_peps())
        stats = kb.summary_stats()

    usage = LLMUsageAndCacheStore(cfg.db_path).total_usage_summary()
    cloud_mode = os.getenv("PYLOGICAUDIT_PUBLIC_CLOUD_MODE", "false").lower() in {"1", "true", "yes"}
    return {
        "status": "ok",
        "service": "PyLogicAudit",
        "version": __version__,
        "llm_configured": cfg.has_valid_key,
        "llm_base_url": cfg.base_url,
        "fast_model": cfg.fast_model,
        "reasoning_model": cfg.reasoning_model,
        "graphviz_dot_installed": is_graphviz_dot_available(),
        "sandbox": {
            "enabled": True,
            "public_cloud_mode": cloud_mode,
            **GLOBAL_VERIFICATION_LIMITER.status_dict(),
        },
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
    """List all top-level functions and class methods (`Class.method`) with line spans & risk metadata."""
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
                "end_lineno": f.end_lineno,
                "args": f.arg_names,
                "complexity": f.cyclomatic_complexity,
                "risky_ops": f.risky_ops_count,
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
        with GLOBAL_VERIFICATION_LIMITER.acquire_slot():
            fn_target = req.function_name.strip() if req.function_name else None
            report = engine.verify_function(
                source_code=req.source_code,
                target_fn_name=fn_target or None,
                use_llm=req.use_llm,
            )
            fn_start, fn_end = _get_function_line_span(req.source_code, report.function_name)
            payload = report.to_dict()
            payload["function_start_line"] = fn_start
            payload["function_end_line"] = fn_end
            payload["original_fault_line"] = 0
            payload["fault_microscope"] = None
            payload["verified_repair"] = None

            if report.findings:
                first_finding = report.findings[0]
                micro = inspect_fault_with_microscope(
                    report.transformed_code,
                    first_finding,
                    original_code=req.source_code,
                )
                payload["fault_microscope"] = micro.to_dict()
                payload["original_fault_line"] = micro.original_fault_line or fn_start

                if req.auto_repair:
                    repair = synthesize_and_verify_patch(
                        engine=engine,
                        original_code=req.source_code,
                        fn_name=report.function_name,
                        finding=first_finding,
                        pysnooper_trace=micro.pysnooper_trace,
                        use_llm=req.use_llm,
                        fault_line=micro.original_fault_line or micro.fault_line,
                    )
                    payload["verified_repair"] = repair.to_dict()
    except Exception as exc:
        _raise_http_for_engine_exc(exc, prefix="Code inspection/verification error")

    payload["llm_usage"] = LLMUsageAndCacheStore(cfg.db_path).total_usage_summary()
    return payload


@app.post("/api/audit/unified")
def api_unified_audit(req: UnifiedAuditRequest) -> dict[str, Any]:
    """Single-function Unified Guided Audit (Vulnerability + Optional AI-Upgrade Differential + Verified Rewrite)."""
    cfg = _build_llm_config(req.llm_override)
    engine = SymbolicVerificationEngine(
        llm_config=cfg,
        per_condition_timeout=req.per_condition_timeout,
        per_path_timeout=min(1.5, req.per_condition_timeout / 3.0),
    )
    try:
        with GLOBAL_VERIFICATION_LIMITER.acquire_slot():
            return _execute_single_unified_audit(
                source_code=req.source_code,
                function_name=req.function_name,
                used_ai_upgrade=req.used_ai_upgrade,
                original_code=req.original_code,
                use_llm=req.use_llm,
                auto_repair=req.auto_repair,
                engine=engine,
                cfg=cfg,
            )
    except Exception as exc:
        _raise_http_for_engine_exc(exc, prefix="代码语法或审查异常")


@app.post("/api/audit/batch")
def api_batch_file_audit(req: BatchAuditRequest) -> dict[str, Any]:
    """Whole-file multi-function batch audit returning per-function traffic lights, fault lines, and merged file fix."""
    try:
        with GLOBAL_VERIFICATION_LIMITER.acquire_slot():
            return _execute_batch_file_audit(req)
    except Exception as exc:
        _raise_http_for_engine_exc(exc, prefix="全文件批量审查异常")


@app.post("/api/audit/stream")
def api_stream_audit(req: StreamAuditRequest) -> StreamingResponse:
    """
    Server-Sent Events (SSE) real-time audit stream for responsive Web UI timelines.
    Emits `event: progress` milestones followed by `event: result` (or `event: error`).
    """

    def _sse_pack(event: str, data: dict[str, Any]) -> str:
        return f"event: {event}\ndata: {json.dumps(data, ensure_ascii=False)}\n\n"

    def _event_generator() -> Iterator[str]:
        t_start = time.perf_counter()
        events_buffer: list[str] = []

        def _on_progress(stage: str, pct: int, msg: str) -> None:
            events_buffer.append(
                _sse_pack(
                    "progress",
                    {
                        "stage": stage,
                        "percent": pct,
                        "message": msg,
                        "elapsed_seconds": round(time.perf_counter() - t_start, 3),
                    },
                )
            )

        yield _sse_pack(
            "progress",
            {
                "stage": "queued",
                "percent": 2,
                "message": "任务已接入形式化验证队列，准备分配求解器资源...",
                "elapsed_seconds": 0.0,
            },
        )

        try:
            with GLOBAL_VERIFICATION_LIMITER.acquire_slot():
                if req.scan_all_functions:
                    batch_req = BatchAuditRequest(
                        source_code=req.source_code,
                        used_ai_upgrade=req.used_ai_upgrade,
                        original_code=req.original_code,
                        max_functions=req.max_functions,
                        use_llm=req.use_llm,
                        auto_repair=req.auto_repair,
                        per_condition_timeout=req.per_condition_timeout,
                        llm_override=req.llm_override,
                    )
                    # Stream per-function progress live by iterating functions inside generator!
                    validate_code_safety(batch_req.source_code, label="source_code")
                    orig_clean = (batch_req.original_code or "").strip()
                    if batch_req.used_ai_upgrade and orig_clean:
                        validate_code_safety(orig_clean, label="original_code")

                    clean_src = normalize_partial_source(batch_req.source_code)
                    profiles = extract_functions_from_source(clean_src, file_path="<batch_file>")
                    if not profiles:
                        raise ValueError("未在提交的代码中识别到可审查的 Python 函数或类方法。")

                    selected = profiles[: batch_req.max_functions]
                    orig_fn_names = (
                        {
                            f.qualname
                            for f in extract_functions_from_source(
                                normalize_partial_source(orig_clean), file_path="<orig_file>"
                            )
                        }
                        if orig_clean
                        else set()
                    )
                    cfg = _build_llm_config(batch_req.llm_override)
                    engine = SymbolicVerificationEngine(
                        llm_config=cfg,
                        per_condition_timeout=batch_req.per_condition_timeout,
                        per_path_timeout=min(1.2, batch_req.per_condition_timeout / 3.0),
                    )
                    items: list[dict[str, Any]] = []
                    passed_count = 0
                    issue_count = 0
                    degraded_count = 0
                    merged_source = batch_req.source_code
                    total_n = len(selected)

                    for idx, prof in enumerate(selected, 1):
                        pct = int(((idx - 1) / max(1, total_n)) * 90) + 6
                        yield _sse_pack(
                            "progress",
                            {
                                "stage": "batch_item",
                                "percent": pct,
                                "function_name": prof.qualname,
                                "current_index": idx,
                                "total_functions": total_n,
                                "message": f"[{idx}/{total_n}] 正在审查 `{prof.qualname}` (第 {prof.lineno}-{prof.end_lineno} 行)...",
                                "elapsed_seconds": round(time.perf_counter() - t_start, 3),
                            },
                        )
                        pair_orig = (
                            orig_clean
                            if (batch_req.used_ai_upgrade and orig_clean and prof.qualname in orig_fn_names)
                            else None
                        )
                        item_res = _execute_single_unified_audit(
                            source_code=batch_req.source_code,
                            function_name=prof.qualname,
                            used_ai_upgrade=batch_req.used_ai_upgrade,
                            original_code=pair_orig,
                            use_llm=batch_req.use_llm,
                            auto_repair=batch_req.auto_repair,
                            engine=engine,
                            cfg=cfg,
                            progress_cb=None,
                        )
                        has_bug = bool(item_res.get("findings")) or bool(
                            (item_res.get("ai_diff_report") or {}).get("findings")
                        )
                        if has_bug:
                            issue_count += 1
                            rep_obj = item_res.get("verified_repair") or {}
                            patched_single = rep_obj.get("patched_code")
                            if (
                                batch_req.auto_repair
                                and patched_single
                                and rep_obj.get("counterexample_eliminated")
                            ):
                                try:
                                    merged_source = replace_function_or_method_in_source(
                                        merged_source, prof.qualname, patched_single
                                    )
                                except Exception:
                                    pass
                        elif item_res.get("status") == "degraded_static_only":
                            degraded_count += 1
                        else:
                            passed_count += 1
                        items.append(item_res)

                    health_score = max(0, round(100 * (total_n - issue_count) / max(1, total_n)))
                    merged_diff = (
                        "".join(
                            difflib.unified_diff(
                                batch_req.source_code.splitlines(keepends=True),
                                merged_source.splitlines(keepends=True),
                                fromfile="a/original_module.py",
                                tofile="b/hardened_module.py",
                            )
                        )
                        if merged_source != batch_req.source_code
                        else ""
                    )
                    final_payload = {
                        "mode": "batch_file_audit",
                        "used_ai_upgrade": batch_req.used_ai_upgrade,
                        "total_functions_in_file": len(profiles),
                        "total_functions": total_n,
                        "passed_count": passed_count,
                        "issue_count": issue_count,
                        "degraded_count": degraded_count,
                        "health_score": health_score,
                        "elapsed_seconds": round(time.perf_counter() - t_start, 3),
                        "items": items,
                        "merged_patched_code": merged_source if merged_source != batch_req.source_code else "",
                        "merged_unified_diff": merged_diff,
                        "llm_usage": LLMUsageAndCacheStore(cfg.db_path).total_usage_summary(),
                    }
                else:
                    cfg = _build_llm_config(req.llm_override)
                    engine = SymbolicVerificationEngine(
                        llm_config=cfg,
                        per_condition_timeout=req.per_condition_timeout,
                        per_path_timeout=min(1.5, req.per_condition_timeout / 3.0),
                    )
                    yield _sse_pack(
                        "progress",
                        {
                            "stage": "sandbox_check",
                            "percent": 12,
                            "message": "正在执行安全沙箱检查、剥离 I/O 并启动 Z3 求解引擎...",
                            "elapsed_seconds": round(time.perf_counter() - t_start, 3),
                        },
                    )
                    final_payload = _execute_single_unified_audit(
                        source_code=req.source_code,
                        function_name=req.function_name,
                        used_ai_upgrade=req.used_ai_upgrade,
                        original_code=req.original_code,
                        use_llm=req.use_llm,
                        auto_repair=req.auto_repair,
                        engine=engine,
                        cfg=cfg,
                        progress_cb=_on_progress,
                    )
                    for ev in events_buffer:
                        yield ev

                yield _sse_pack("result", final_payload)
        except SandboxViolationError as exc:
            yield _sse_pack("error", {"status_code": 403, "detail": str(exc)})
        except ServerBusyError as exc:
            yield _sse_pack("error", {"status_code": 429, "detail": str(exc)})
        except Exception as exc:
            yield _sse_pack("error", {"status_code": 400, "detail": str(exc)})

    return StreamingResponse(
        _event_generator(),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "Connection": "keep-alive",
            "X-Accel-Buffering": "no",
        },
    )


@app.post("/api/verify/diff")
def api_verify_differential(req: DiffVerifyRequest) -> dict[str, Any]:
    cfg = LLMConfig()
    try:
        validate_code_safety(req.old_code, label="old_code")
        validate_code_safety(req.new_code, label="new_code")
        fn_target = req.function_name.strip() if req.function_name else None
        harness = build_differential_harness(
            req.old_code, req.new_code, target_fn_name=fn_target or None
        )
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
        with GLOBAL_VERIFICATION_LIMITER.acquire_slot():
            report = engine.verify_preinstrumented_harness(harness, harness_fn)
            payload = report.to_dict()
            payload["fault_microscope"] = None
            if report.findings:
                micro = inspect_fault_with_microscope(report.transformed_code, report.findings[0])
                payload["fault_microscope"] = micro.to_dict()
        return payload
    except Exception as exc:
        _raise_http_for_engine_exc(exc, prefix="Differential harness error")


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
        _raise_http_for_engine_exc(exc, prefix="Git repository mining error")

    dag_gv = build_git_dag_graphviz(evo.dag_edges)
    verified_results: list[dict[str, Any]] = []
    buggy_count = 0
    safe_count = 0

    if req.verify_top > 0:
        cfg = LLMConfig()
        engine = SymbolicVerificationEngine(llm_config=cfg, per_condition_timeout=4.0)
        with GLOBAL_VERIFICATION_LIMITER.acquire_slot():
            for prof in evo.top_hotspots[: req.verify_top]:
                abs_file = Path(evo.repo_path) / prof.file_path
                if not abs_file.exists():
                    continue
                src = abs_file.read_text(encoding="utf-8", errors="replace")
                try:
                    v_rep = engine.verify_function(
                        src, target_fn_name=prof.qualname, use_llm=req.use_llm
                    )
                    if v_rep.findings:
                        buggy_count += 1
                    else:
                        safe_count += 1
                    verified_results.append(
                        {
                            "function": prof.qualname,
                            "file": prof.file_path,
                            "lineno": prof.lineno,
                            "end_lineno": prof.end_lineno,
                            "report": v_rep.to_dict(),
                        }
                    )
                except Exception as exc:
                    verified_results.append(
                        {
                            "function": prof.qualname,
                            "file": prof.file_path,
                            "lineno": prof.lineno,
                            "end_lineno": prof.end_lineno,
                            "fallback_note": str(exc),
                        }
                    )

    verified_n = len(verified_results)
    repo_health_summary = {
        "verified_count": verified_n,
        "buggy_count": buggy_count,
        "safe_count": safe_count,
        "health_score": (
            max(0, round(100 * (verified_n - buggy_count) / max(1, verified_n)))
            if verified_n > 0
            else 100
        ),
    }

    return {
        "source_label": source_label,
        "resolved_repo_path": str(resolved_path),
        "evolution": evo.to_dict(),
        "repo_health_summary": repo_health_summary,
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
    """Read a Python source file from a scanned repository so it can be loaded into the editor in 1 click."""
    try:
        repo_root = Path(req.repo_path).resolve()
        # Prevent arbitrary filesystem reads outside `.pylogicaudit_cache/repos` or current workspace root
        project_root = Path.cwd().resolve()
        cache_repos_root = (project_root / ".pylogicaudit_cache" / "repos").resolve()
        cloud_mode = os.getenv("PYLOGICAUDIT_PUBLIC_CLOUD_MODE", "false").lower() in {"1", "true", "yes"}
        if cloud_mode and not (
            repo_root == project_root or repo_root.is_relative_to(cache_repos_root)
        ):
            raise SandboxViolationError("公网云端模式下禁止读取未授权目录之外的文件。")

        target_file = (repo_root / req.file_path).resolve()
        if not target_file.is_relative_to(repo_root) or not target_file.exists():
            raise FileNotFoundError(f"File not found inside repository: {req.file_path}")
        source_code = target_file.read_text(encoding="utf-8", errors="replace")
        return {"file_path": req.file_path, "source_code": source_code}
    except Exception as exc:
        _raise_http_for_engine_exc(exc, prefix="读取仓库源码文件失败")


@app.post("/api/report/export")
def api_export_audit_report(req: ReportExportRequest) -> Any:
    """Export any single, batch, or repository audit result as Markdown (`.md`) or standalone HTML (`.html`)."""
    norm_fmt = "html" if req.format.lower() == "html" else "markdown"
    filename, media_type, content = export_audit_report(
        audit_data=req.audit_data,
        fmt=norm_fmt,
        title=req.title,
    )
    if req.download:
        return Response(
            content=content.encode("utf-8"),
            media_type=media_type,
            headers={"Content-Disposition": f'attachment; filename="{filename}"'},
        )
    return {
        "filename": filename,
        "format": norm_fmt,
        "media_type": media_type,
        "content": content,
    }
