"""
Module 3: Neuro-Symbolic Contract Synthesizer & Dynamic Hallucination Filter (V3)
=================================================================================
Combines:
  1. **OpenAI-compatible DeepSeek LLM Client** (`deepseek-chat` for fast contract
     synthesis, `deepseek-reasoner` for structured JSON multi-round CEGIR repair
     with AST signature protection & surgical method splicing, plus `/api/llm/ping`).
  2. **Offline Semantic & Docstring Heuristic Engine** supporting top-level functions,
     class methods (`_ctor_*`), and multi-line I/O mock parameters (`_mock_http_status`, etc.).
  3. **Dynamic Hallucination Filter (`coverage` + valid input replay)** eliminating
     false/hallucinated contracts against valid smoke inputs.
"""

from __future__ import annotations

import ast
from contextlib import closing
from dataclasses import dataclass, field
import hashlib
import json
import os
from pathlib import Path
import re
import sqlite3
import tempfile
import time
from typing import Any, Callable

import coverage
from dotenv import load_dotenv
import icontract
from openai import OpenAI

from engine.cst_surgeon import (
    ContractSpec,
    ParameterInfo,
    inspect_function_signature,
    replace_function_or_method_in_source,
    transform_for_symbolic_verification,
    validate_and_bind_contract,
    verify_signature_compatibility,
    write_and_load_module,
)

load_dotenv()


@dataclass
class LLMConfig:
    """Configuration for OpenAI-compatible LLM provider (defaults to DeepSeek)."""

    base_url: str = field(
        default_factory=lambda: os.getenv("LLM_BASE_URL", "https://api.deepseek.com/v1")
    )
    api_key: str = field(default_factory=lambda: os.getenv("LLM_API_KEY", ""))
    fast_model: str = field(
        default_factory=lambda: os.getenv("LLM_FAST_MODEL", "DeepSeek-V4.1-Flash-1214")
    )
    reasoning_model: str = field(
        default_factory=lambda: os.getenv("LLM_REASONING_MODEL", "DeepSeek-V4.1-Flash-1214")
    )
    max_calls_per_run: int = field(
        default_factory=lambda: int(os.getenv("LLM_MAX_CALLS_PER_RUN", "30"))
    )
    timeout_seconds: float = field(
        default_factory=lambda: float(os.getenv("LLM_TIMEOUT_SECONDS", "45"))
    )
    db_path: str = field(
        default_factory=lambda: os.getenv("PYLOGICAUDIT_DB_PATH", ".pylogicaudit_cache/pylogicaudit.db")
    )

    @property
    def has_valid_key(self) -> bool:
        k = (self.api_key or "").strip()
        return bool(k) and k not in {"your_deepseek_api_key_here", "EMPTY", "none"}


@dataclass
class StructuredLLMPatch:
    """Structured repair output from DeepSeek Reasoner guarded by AST signature validation."""

    root_cause: str
    strategies: list[dict[str, str]]
    patched_module_code: str
    signature_valid: bool
    rejection_reason: str = ""
    prompt_tokens: int = 0
    completion_tokens: int = 0


@dataclass
class SynthesisReport:
    """Complete result of neuro-symbolic contract synthesis & hallucination filtering."""

    function_name: str
    used_llm: bool
    cache_hit: bool
    model_name: str
    accepted_contracts: list[ContractSpec]
    hallucinated_filtered: list[dict[str, str]]
    syntax_rejected: list[dict[str, str]]
    baseline_coverage_percent: float
    prompt_tokens: int = 0
    completion_tokens: int = 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "function_name": self.function_name,
            "used_llm": self.used_llm,
            "cache_hit": self.cache_hit,
            "model_name": self.model_name,
            "accepted_contracts": [c.to_dict() for c in self.accepted_contracts],
            "hallucinated_filtered": self.hallucinated_filtered,
            "syntax_rejected": self.syntax_rejected,
            "baseline_coverage_percent": self.baseline_coverage_percent,
            "prompt_tokens": self.prompt_tokens,
            "completion_tokens": self.completion_tokens,
        }


class LLMUsageAndCacheStore:
    """SQLite AST-hash cache and token usage ledger to prevent redundant API spend."""

    def __init__(self, db_path: str | Path = ".pylogicaudit_cache/pylogicaudit.db") -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_tables()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path))
        conn.row_factory = sqlite3.Row
        return conn

    def _init_tables(self) -> None:
        with closing(self._connect()) as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS llm_contract_cache (
                    cache_key TEXT PRIMARY KEY,
                    model_name TEXT NOT NULL,
                    response_json TEXT NOT NULL,
                    created_at REAL NOT NULL
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS llm_usage_ledger (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    task_type TEXT NOT NULL,
                    model_name TEXT NOT NULL,
                    prompt_tokens INTEGER NOT NULL,
                    completion_tokens INTEGER NOT NULL,
                    created_at REAL NOT NULL
                )
                """
            )
            conn.commit()

    def get_cached(self, cache_key: str) -> dict[str, Any] | None:
        with closing(self._connect()) as conn:
            row = conn.execute(
                "SELECT response_json FROM llm_contract_cache WHERE cache_key = ?",
                (cache_key,),
            ).fetchone()
            if row:
                try:
                    return json.loads(row["response_json"])
                except json.JSONDecodeError:
                    return None
        return None

    def set_cached(self, cache_key: str, model_name: str, payload: dict[str, Any]) -> None:
        with closing(self._connect()) as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO llm_contract_cache
                (cache_key, model_name, response_json, created_at)
                VALUES (?, ?, ?, ?)
                """,
                (cache_key, model_name, json.dumps(payload, ensure_ascii=False), time.time()),
            )
            conn.commit()

    def record_usage(
        self, task_type: str, model_name: str, prompt_tokens: int, completion_tokens: int
    ) -> None:
        with closing(self._connect()) as conn:
            conn.execute(
                """
                INSERT INTO llm_usage_ledger
                (task_type, model_name, prompt_tokens, completion_tokens, created_at)
                VALUES (?, ?, ?, ?, ?)
                """,
                (task_type, model_name, prompt_tokens, completion_tokens, time.time()),
            )
            conn.commit()

    def total_usage_summary(self) -> dict[str, Any]:
        with closing(self._connect()) as conn:
            row = conn.execute(
                """
                SELECT COUNT(*) AS calls,
                       COALESCE(SUM(prompt_tokens), 0) AS p_tok,
                       COALESCE(SUM(completion_tokens), 0) AS c_tok
                FROM llm_usage_ledger
                """
            ).fetchone()
            calls = int(row["calls"])
            p_tok = int(row["p_tok"])
            c_tok = int(row["c_tok"])
            est_usd = round((p_tok * 0.27 + c_tok * 1.10) / 1_000_000, 5)
            return {
                "total_api_calls": calls,
                "prompt_tokens": p_tok,
                "completion_tokens": c_tok,
                "estimated_usd": est_usd,
            }


def synthesize_offline_heuristics(
    source_code: str, target_fn_name: str | None = None
) -> list[ContractSpec]:
    """
    Deterministic semantic & docstring heuristic contract synthesizer supporting
    top-level functions, class methods (`_ctor_*`), and single/multi-line I/O mocks.
    """
    info = inspect_function_signature(source_code, target_fn_name=target_fn_name)
    dry_tx = transform_for_symbolic_verification(
        source_code, target_fn_name=info.qualname, include_baseline_contracts=False
    )
    entry_info = inspect_function_signature(dry_tx.transformed_code, dry_tx.entry_function_name)
    all_params = entry_info.parameters
    param_names = [p.name for p in all_params]
    has_multi_http = "_mock_http_status" in param_names

    specs: list[ContractSpec] = list(info.baseline_contracts)
    doc_low = info.docstring.lower()
    fn_low = info.name.lower()

    for p in all_params:
        pname = p.name
        plow = pname.lower()
        ann_low = p.annotation.lower()

        if pname == "_mock_http_status":
            specs.append(
                ContractSpec(
                    kind="require",
                    expr="100 <= _mock_http_status <= 599",
                    description="Valid HTTP status code range [100, 599]",
                    source="offline_heuristic",
                )
            )
            continue

        if pname == "_mock_proc_rc":
            specs.append(
                ContractSpec(
                    kind="require",
                    expr="0 <= _mock_proc_rc <= 255",
                    description="Valid POSIX/Windows subprocess exit code range",
                    source="offline_heuristic",
                )
            )
            continue

        if pname.startswith("_ctor_") and ann_low in {"int", "float"}:
            specs.append(
                ContractSpec(
                    kind="require",
                    expr=f"-1000000 <= {pname} <= 1000000",
                    description=f"Realistic magnitude bound on constructor state '{pname}'",
                    source="offline_heuristic",
                )
            )
            continue

        if ann_low in {"int", "float"} or any(
            k in plow for k in ("limit", "top_k", "max_len", "max_length", "size", "count", "port")
        ):
            if f"{plow} > 0" in doc_low or "positive" in doc_low or plow in {"top_k", "port"}:
                specs.append(
                    ContractSpec(
                        kind="require",
                        expr=f"{pname} > 0",
                        description=f"Semantic bound: '{pname}' must be strictly positive",
                        source="offline_heuristic",
                    )
                )
            elif any(k in plow for k in ("limit", "max_len", "max_length", "size", "count")):
                specs.append(
                    ContractSpec(
                        kind="require",
                        expr=f"{pname} >= 0",
                        description=f"Semantic bound: '{pname}' must be non-negative",
                        source="offline_heuristic",
                    )
                )

        has_float_div = info.return_annotation == "float" or any(
            k in fn_low for k in ("mean", "average", "avg", "score", "calc", "ratio", "rate")
        )
        if ann_low.startswith("list[int") and has_float_div:
            specs.append(
                ContractSpec(
                    kind="require",
                    expr=f"all(-1000000 <= x <= 1000000 for x in {pname})",
                    description=f"Domain bound on numeric elements of '{pname}'",
                    source="offline_heuristic",
                )
            )

        if pname == "_mock_http_json" and "list[int]" in ann_low and not has_multi_http:
            sub_keys = set(re.findall(r'\[\s*["\']([a-zA-Z0-9_]+)["\']\s*\]', source_code))
            for sk in sorted(sub_keys):
                specs.append(
                    ContractSpec(
                        kind="require",
                        expr=f'"{sk}" in _mock_http_json and all(-1000000 <= v <= 1000000 for v in _mock_http_json.get("{sk}", []))',
                        description=f"Mocked JSON response schema contains key '{sk}'",
                        source="offline_heuristic",
                    )
                )

    if info.return_annotation == "str" or any(k in fn_low for k in ("slug", "clean", "strip", "sanitize", "format")):
        m_end = re.search(r"never\s+(?:starts?\s+or\s+)?ends?\s+with\s+['\"]([^'\"]+)['\"]", info.docstring, re.I)
        if m_end:
            ch = m_end.group(1)
            specs.append(
                ContractSpec(
                    kind="ensure",
                    expr=f'not result.startswith("{ch}") and not result.endswith("{ch}")',
                    description=f"Docstring invariant: output never starts or ends with '{ch}'",
                    source="offline_heuristic",
                )
            )
        elif "slug" in fn_low:
            specs.append(
                ContractSpec(
                    kind="ensure",
                    expr='not result.startswith("-") and not result.endswith("-")',
                    description="Slug invariant: output must not start or end with hyphen '-'",
                    source="offline_heuristic",
                )
            )

        for len_p in ("max_length", "max_len"):
            if len_p in param_names:
                specs.append(
                    ContractSpec(
                        kind="ensure",
                        expr=f"({len_p} == 0) or (len(result) <= {len_p})",
                        description=f"Length cap invariant: len(result) <= {len_p}",
                        source="offline_heuristic",
                    )
                )

    return specs


def _extract_json_object(raw_text: str) -> dict[str, Any]:
    """Robustly parse JSON object from LLM output (stripping markdown fences if any)."""
    cleaned = raw_text.strip()
    fence = re.search(r"```(?:json)?\s*(\{.*?\})\s*```", cleaned, re.DOTALL)
    if fence:
        cleaned = fence.group(1)
    else:
        start = cleaned.find("{")
        end = cleaned.rfind("}")
        if start != -1 and end != -1 and end > start:
            cleaned = cleaned[start : end + 1]
    return json.loads(cleaned)


class NeuroContractSynthesizer:
    """
    Orchestrates Offline Heuristics + OpenAI-compatible DeepSeek API + Dynamic
    `coverage` Hallucination Filtering + Structured Multi-Round CEGIR Patching.
    """

    def __init__(self, config: LLMConfig | None = None) -> None:
        self.config = config or LLMConfig()
        self.store = LLMUsageAndCacheStore(self.config.db_path)
        self._calls_this_run = 0

    def _chat_completion_with_alias_fallback(
        self,
        client: OpenAI,
        model_name: str,
        messages: list[dict[str, str]],
        **kwargs: Any,
    ) -> tuple[Any, str]:
        """
        Invoke OpenAI-compatible chat completion.
        If `model_name` is `DeepSeek-V4.1-Flash-1214` against official `api.deepseek.com`
        (which maps the release under API alias `deepseek-flash`), automatically retries
        with `deepseek-flash` on model-not-found errors so both official DeepSeek API
        and third-party gateways work seamlessly out of the box!
        """
        try:
            return (
                client.chat.completions.create(model=model_name, messages=messages, **kwargs),
                model_name,
            )
        except Exception as exc:
            err_low = str(exc).lower()
            if (
                "deepseek-v4.1-flash" in model_name.lower()
                and ("model" in err_low or "not exist" in err_low or "not found" in err_low or "400" in err_low or "404" in err_low)
            ):
                for alias in ("deepseek-flash", "deepseek-chat"):
                    try:
                        resp = client.chat.completions.create(
                            model=alias, messages=messages, **kwargs
                        )
                        return resp, f"{alias} ({model_name})"
                    except Exception:
                        continue
            raise

    def ping_llm_connection(self) -> dict[str, Any]:
        """Verify API key and base URL connectivity with a minimal 5-token ping."""
        if not self.config.has_valid_key:
            return {"ok": False, "error": "API Key 未配置或仍为默认占位符"}
        t0 = time.perf_counter()
        try:
            client = OpenAI(
                api_key=self.config.api_key,
                base_url=self.config.base_url,
                timeout=15.0,
            )
            resp, resolved_model = self._chat_completion_with_alias_fallback(
                client,
                self.config.fast_model,
                messages=[{"role": "user", "content": "Reply with OK"}],
                max_tokens=6,
                temperature=0.0,
            )
            latency_ms = round((time.perf_counter() - t0) * 1000, 1)
            reply = (resp.choices[0].message.content or "").strip()
            p_tok = getattr(resp.usage, "prompt_tokens", 0) or 0
            c_tok = getattr(resp.usage, "completion_tokens", 0) or 0
            self.store.record_usage("ping", resolved_model, p_tok, c_tok)
            return {
                "ok": True,
                "model": resolved_model,
                "latency_ms": latency_ms,
                "reply": reply,
            }
        except Exception as exc:
            return {"ok": False, "error": str(exc)}

    def _compute_cache_key(self, transformed_skeleton: str, fn_name: str, model: str) -> str:
        try:
            norm = ast.dump(ast.parse(transformed_skeleton), include_attributes=False)
        except SyntaxError:
            norm = transformed_skeleton
        raw = f"{model}::{fn_name}::{norm}"
        return hashlib.sha256(raw.encode("utf-8")).hexdigest()

    def query_llm_contracts(
        self, source_code: str, target_fn_name: str, allowed_params: list[str]
    ) -> tuple[list[ContractSpec], bool, int, int]:
        if not self.config.has_valid_key or self._calls_this_run >= self.config.max_calls_per_run:
            return [], False, 0, 0

        cache_key = self._compute_cache_key(source_code, target_fn_name, self.config.fast_model)
        cached = self.store.get_cached(cache_key)
        if cached is not None:
            return self._json_to_specs(cached), True, 0, 0

        system_prompt = (
            "You are a Formal Verification Expert specializing in Python `icontract` and `CrossHair` (Z3). "
            "Given a Python function, output ONLY a JSON object with keys 'requires' and 'ensures'. "
            "Each item must be {\"expr\": \"<pure Python boolean expression>\", \"description\": \"<short reason>\"}. "
            "Rules:\n"
            "1. Do NOT write `lambda ...:`—write ONLY the boolean expression body.\n"
            f"2. `requires` expressions may ONLY use parameter names from {allowed_params} and safe builtins (len, all, any, isinstance, abs, min, max, sum).\n"
            f"3. `ensures` expressions may ONLY use {allowed_params}, `result`, and safe builtins.\n"
            "4. Keep preconditions realistic so real edge-case bugs inside the body are NOT masked!\n"
            "5. Focus `ensures` on business invariants promised by docstring/name, idempotency, bounds, and AI-tool safety."
        )
        user_prompt = f"Target function `{target_fn_name}`:\n```python\n{source_code}\n```"

        client = OpenAI(
            api_key=self.config.api_key,
            base_url=self.config.base_url,
            timeout=self.config.timeout_seconds,
        )
        resp, resolved_model = self._chat_completion_with_alias_fallback(
            client,
            self.config.fast_model,
            messages=[
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
            temperature=0.1,
        )
        self._calls_this_run += 1

        content = resp.choices[0].message.content or "{}"
        p_tok = getattr(resp.usage, "prompt_tokens", 0) or 0
        c_tok = getattr(resp.usage, "completion_tokens", 0) or 0
        self.store.record_usage("contract_synthesis", resolved_model, p_tok, c_tok)

        parsed = _extract_json_object(content)
        self.store.set_cached(cache_key, self.config.fast_model, parsed)
        return self._json_to_specs(parsed), False, p_tok, c_tok

    def generate_structured_patch_with_llm(
        self,
        original_code: str,
        target_qualname: str,
        counterexample_summary: str,
        pysnooper_trace: str = "",
        previous_failed_patch: str = "",
        secondary_counterexample: str = "",
    ) -> StructuredLLMPatch | None:
        """
        U3 Structured Repair with Signature Guard & Surgical Function/Method Splicing:
        Asks DeepSeek (`deepseek-reasoner` or `fast_model`) for JSON `{root_cause, strategies, replacement_function}`,
        validates that function name & parameter list were NOT altered, and splices ONLY
        the target function/method back into `original_code`.
        """
        if not self.config.has_valid_key or self._calls_this_run >= self.config.max_calls_per_run:
            return None

        orig_info = inspect_function_signature(original_code, target_qualname)
        retry_context = ""
        if previous_failed_patch and secondary_counterexample:
            retry_context = (
                "\n[ROUND 2 FEEDBACK - YOUR PREVIOUS PATCH FAILED Z3 RE-VERIFICATION!]\n"
                f"Previous patch:\n```python\n{previous_failed_patch}\n```\n"
                f"New Z3 counterexample triggered on previous patch: {secondary_counterexample}\n"
                "Fix BOTH the original bug and this new edge case!\n"
            )

        prompt = (
            f"You are a Formal Python Program Repair engine. Fix the bug in `{target_qualname}` "
            f"(parameters: {orig_info.param_names}) proven by this Z3 counterexample.\n"
            f"Counterexample: {counterexample_summary}\n"
            f"Execution trace:\n{pysnooper_trace[:1400]}\n"
            f"{retry_context}\n"
            f"Original source code:\n```python\n{original_code}\n```\n\n"
            "Output ONLY a valid JSON object with these exact 3 keys:\n"
            "{\n"
            '  "root_cause": "<concise Chinese explanation of why the bug happens>",\n'
            '  "strategies": [\n'
            '    {"name": "策略 A：...", "detail": "..."},\n'
            '    {"name": "策略 B：...", "detail": "..."}\n'
            "  ],\n"
            f'  "replacement_function": "<complete corrected Python `def {orig_info.name}(...)` code ONLY. MUST preserve exact function name `{orig_info.name}` and exact parameter names {orig_info.param_names}>"\n'
            "}"
        )

        client = OpenAI(
            api_key=self.config.api_key,
            base_url=self.config.base_url,
            timeout=max(self.config.timeout_seconds, 60.0),
        )
        model_to_use = self.config.reasoning_model or self.config.fast_model
        resp, resolved_model = self._chat_completion_with_alias_fallback(
            client,
            model_to_use,
            messages=[{"role": "user", "content": prompt}],
        )
        self._calls_this_run += 1

        raw = resp.choices[0].message.content or ""
        p_tok = getattr(resp.usage, "prompt_tokens", 0) or 0
        c_tok = getattr(resp.usage, "completion_tokens", 0) or 0
        self.store.record_usage("patch_repair", resolved_model, p_tok, c_tok)

        try:
            payload = _extract_json_object(raw)
            root_cause = str(payload.get("root_cause", "")).strip()
            raw_strats = payload.get("strategies", [])
            strategies = [
                {"name": str(s.get("name", "修复策略")), "detail": str(s.get("detail", ""))}
                for s in raw_strats
                if isinstance(s, dict)
            ]
            rep_fn = str(payload.get("replacement_function", "")).strip()
        except Exception:
            # Fallback if model returned raw ```python ... ``` block instead of JSON
            m = re.search(r"```(?:python)?\s*(.*?)\s*```", raw, re.DOTALL)
            rep_fn = m.group(1).strip() if m else raw.strip()
            root_cause = ""
            strategies = []

        if not rep_fn:
            return StructuredLLMPatch(
                root_cause=root_cause,
                strategies=strategies,
                patched_module_code="",
                signature_valid=False,
                rejection_reason="LLM returned empty replacement_function",
                prompt_tokens=p_tok,
                completion_tokens=c_tok,
            )

        sig_ok, sig_err = verify_signature_compatibility(original_code, rep_fn, target_qualname)
        if not sig_ok:
            return StructuredLLMPatch(
                root_cause=root_cause,
                strategies=strategies,
                patched_module_code="",
                signature_valid=False,
                rejection_reason=sig_err,
                prompt_tokens=p_tok,
                completion_tokens=c_tok,
            )

        spliced_code = replace_function_or_method_in_source(original_code, target_qualname, rep_fn)
        return StructuredLLMPatch(
            root_cause=root_cause,
            strategies=strategies,
            patched_module_code=spliced_code,
            signature_valid=True,
            prompt_tokens=p_tok,
            completion_tokens=c_tok,
        )

    def generate_verified_patch_with_llm(
        self,
        original_code: str,
        fn_name: str,
        counterexample_summary: str,
        pysnooper_trace: str = "",
    ) -> tuple[str | None, int, int]:
        """Backward-compatible wrapper around `generate_structured_patch_with_llm`."""
        res = self.generate_structured_patch_with_llm(
            original_code=original_code,
            target_qualname=fn_name,
            counterexample_summary=counterexample_summary,
            pysnooper_trace=pysnooper_trace,
        )
        if res is None or not res.signature_valid:
            return None, (res.prompt_tokens if res else 0), (res.completion_tokens if res else 0)
        return res.patched_module_code, res.prompt_tokens, res.completion_tokens

    @staticmethod
    def _json_to_specs(payload: dict[str, Any]) -> list[ContractSpec]:
        specs: list[ContractSpec] = []
        for kind_key, kind_val in (("requires", "require"), ("ensures", "ensure")):
            items = payload.get(kind_key, [])
            if not isinstance(items, list):
                continue
            for item in items:
                if isinstance(item, str):
                    specs.append(ContractSpec(kind=kind_val, expr=item, source="llm_neuro"))
                elif isinstance(item, dict) and item.get("expr"):
                    specs.append(
                        ContractSpec(
                            kind=kind_val,
                            expr=str(item["expr"]),
                            description=str(item.get("description", "")),
                            source="llm_neuro",
                        )
                    )
        return specs

    def synthesize_and_filter(
        self,
        source_code: str,
        target_fn_name: str | None = None,
        valid_sample_calls: list[dict[str, Any]] | None = None,
        use_llm: bool = True,
    ) -> SynthesisReport:
        info = inspect_function_signature(source_code, target_fn_name=target_fn_name)
        dry_tx = transform_for_symbolic_verification(
            source_code,
            target_fn_name=info.qualname,
            include_baseline_contracts=False,
        )
        entry_info = inspect_function_signature(dry_tx.transformed_code, dry_tx.entry_function_name)
        all_params = entry_info.parameters
        allowed_param_names = [p.name for p in all_params]

        raw_candidates: list[ContractSpec] = synthesize_offline_heuristics(
            source_code, target_fn_name=info.qualname
        )

        used_llm = False
        cache_hit = False
        p_tok = 0
        c_tok = 0
        model_label = "offline-ast-heuristic"

        if use_llm and self.config.has_valid_key:
            try:
                llm_specs, cache_hit, p_tok, c_tok = self.query_llm_contracts(
                    dry_tx.transformed_code, dry_tx.entry_function_name, allowed_param_names
                )
                raw_candidates.extend(llm_specs)
                used_llm = True
                model_label = self.config.fast_model
            except Exception:
                used_llm = False

        syntax_valid: list[ContractSpec] = []
        syntax_rejected: list[dict[str, str]] = []
        seen: set[tuple[str, str]] = set()
        extra_callables = {info.name, dry_tx.entry_function_name}
        if info.class_name:
            extra_callables.add(info.class_name)

        for cand in raw_candidates:
            bound, err = validate_and_bind_contract(
                cand,
                allowed_params=allowed_param_names,
                extra_callable_names=extra_callables,
            )
            if bound is None:
                syntax_rejected.append({"expr": cand.expr, "reason": err})
                continue
            key = (bound.kind, bound.expr)
            if key not in seen:
                seen.add(key)
                syntax_valid.append(bound)

        samples = (
            valid_sample_calls
            if valid_sample_calls is not None
            else _generate_benign_smoke_samples(all_params, source_code)
        )
        accepted, hallucinated, cov_pct = _dynamic_filter_with_coverage(
            base_transformed_code=dry_tx.transformed_code,
            entry_fn_name=dry_tx.entry_function_name,
            candidates=syntax_valid,
            sample_kwargs_list=samples,
        )

        return SynthesisReport(
            function_name=info.qualname,
            used_llm=used_llm,
            cache_hit=cache_hit,
            model_name=model_label,
            accepted_contracts=accepted,
            hallucinated_filtered=hallucinated,
            syntax_rejected=syntax_rejected,
            baseline_coverage_percent=cov_pct,
            prompt_tokens=p_tok,
            completion_tokens=c_tok,
        )


def _generate_benign_smoke_samples(
    params: list[ParameterInfo], source_code: str
) -> list[dict[str, Any]]:
    """Construct benign non-edge smoke inputs to check if a contract is blatantly false."""
    kwargs: dict[str, Any] = {}
    sub_keys = sorted(set(re.findall(r'\[\s*["\']([a-zA-Z0-9_]+)["\']\s*\]', source_code)))

    for p in params:
        if p.has_default and p.default_repr:
            try:
                val = ast.literal_eval(p.default_repr)
                if val not in (0, "", None, [], {}):
                    kwargs[p.name] = val
                    continue
            except Exception:
                pass

        ann = p.annotation.strip()
        m_lit = re.search(r"\bLiteral\[(.+)\]", ann)
        if m_lit:
            first_raw = m_lit.group(1).split(",")[0].strip()
            try:
                kwargs[p.name] = ast.literal_eval(first_raw)
                continue
            except Exception:
                pass

        if p.name == "_mock_http_status":
            kwargs[p.name] = 200
        elif p.name == "_mock_proc_rc":
            kwargs[p.name] = 0
        elif p.name == "_mock_proc_stdout":
            kwargs[p.name] = "ok\n"
        elif p.name == "_mock_http_json":
            keys = sub_keys or ["items", "scores", "data"]
            if "list" in ann:
                kwargs[p.name] = {k: [10, 20] for k in keys}
            elif ann.endswith(", str]"):
                kwargs[p.name] = {k: "valid" for k in keys}
            else:
                kwargs[p.name] = {k: 1995 for k in keys}
        elif p.name == "_mock_file_text":
            if "json.load" in source_code:
                keys = sub_keys or ["port"]
                kwargs[p.name] = json.dumps({k: 8080 for k in keys})
            else:
                kwargs[p.name] = "hello world\nsecond line"
        elif p.name == "_mock_http_text":
            kwargs[p.name] = "hello world"
        elif "int" in ann and "list" not in ann and "dict" not in ann:
            kwargs[p.name] = 5
        elif "float" in ann and "list" not in ann:
            kwargs[p.name] = 2.5
        elif "bool" in ann:
            kwargs[p.name] = True
        elif "list[str]" in ann:
            kwargs[p.name] = ["alpha", "beta"]
        elif "list" in ann:
            kwargs[p.name] = [10, 20]
        elif "dict" in ann:
            keys = sub_keys or ["key"]
            kwargs[p.name] = {k: 10 for k in keys}
        else:
            kwargs[p.name] = "hello_world"

    return [kwargs] if kwargs else [{}]


def _dynamic_filter_with_coverage(
    base_transformed_code: str,
    entry_fn_name: str,
    candidates: list[ContractSpec],
    sample_kwargs_list: list[dict[str, Any]],
) -> tuple[list[ContractSpec], list[dict[str, str]], float]:
    with tempfile.TemporaryDirectory() as tmpdir:
        tmp_path = Path(tmpdir)
        plain_file = tmp_path / "plain_target.py"
        cov = coverage.Coverage(branch=True, source=[str(tmp_path)])
        cov.start()
        usable_samples: list[dict[str, Any]] = []
        try:
            plain_mod = write_and_load_module(base_transformed_code, plain_file, "plain_target")
            plain_fn: Callable = getattr(plain_mod, entry_fn_name)
            for sample in sample_kwargs_list:
                try:
                    plain_fn(**sample)
                    usable_samples.append(sample)
                except Exception:
                    pass
        finally:
            cov.stop()

        cov_pct = 0.0
        try:
            with open(os.devnull, "w", encoding="utf-8") as devnull:
                cov_pct = round(float(cov.report(file=devnull)), 1)
        except Exception:
            cov_pct = 0.0

        if not usable_samples:
            return candidates, [], cov_pct

        accepted: list[ContractSpec] = []
        hallucinated: list[dict[str, str]] = []

        for idx, spec in enumerate(candidates):
            single_tx = transform_for_symbolic_verification(
                base_transformed_code,
                target_fn_name=entry_fn_name,
                extra_contracts=[spec],
                include_baseline_contracts=False,
                enable_io_mock=False,
                unwrap_async=False,
                strip_framework_decorators=False,
                auto_stub_missing_imports=False,
            )
            probe_file = tmp_path / f"probe_{idx}.py"
            probe_mod = write_and_load_module(
                single_tx.transformed_code, probe_file, f"probe_{idx}"
            )
            probe_fn: Callable = getattr(probe_mod, entry_fn_name)

            failed_reason = ""
            for sample in usable_samples:
                try:
                    probe_fn(**sample)
                except icontract.ViolationError as verr:
                    failed_reason = f"Violated on valid input {sample}: {str(verr).splitlines()[0]}"
                    break
                except Exception as exc:
                    failed_reason = f"Contract evaluation crashed ({type(exc).__name__}): {exc}"
                    break

            if failed_reason:
                hallucinated.append({"expr": spec.expr, "reason": failed_reason})
            else:
                accepted.append(spec)

        return accepted, hallucinated, cov_pct
