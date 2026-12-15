"""
Module 3: Neuro-Symbolic Contract Synthesizer & Dynamic Hallucination Filter
============================================================================
Combines:
  1. **OpenAI-compatible DeepSeek LLM Client** (`deepseek-chat` for fast contract
     synthesis, `deepseek-reasoner` for verified patch repair) with SQLite AST-hash
     caching and per-run API call fuse (`LLM_MAX_CALLS_PER_RUN`).
  2. **Offline Semantic & Docstring Heuristic Engine** so `VeriPy-Shield` works out
     of the box even without an API key or network connection.
  3. **Dynamic Hallucination Filter (`coverage` + valid input replay)**: executes
     candidate `@icontract` predicates against valid baseline inputs under `coverage`
     measurement, automatically pruning hallucinated contracts that reject valid calls.
"""

from __future__ import annotations

import ast
from contextlib import closing
from dataclasses import asdict, dataclass, field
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
    transform_for_symbolic_verification,
    validate_and_bind_contract,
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
        default_factory=lambda: os.getenv("LLM_FAST_MODEL", "deepseek-chat")
    )
    reasoning_model: str = field(
        default_factory=lambda: os.getenv("LLM_REASONING_MODEL", "deepseek-reasoner")
    )
    max_calls_per_run: int = field(
        default_factory=lambda: int(os.getenv("LLM_MAX_CALLS_PER_RUN", "30"))
    )
    timeout_seconds: float = field(
        default_factory=lambda: float(os.getenv("LLM_TIMEOUT_SECONDS", "45"))
    )
    db_path: str = field(
        default_factory=lambda: os.getenv("VERIPY_DB_PATH", ".veripy_cache/veripy_shield.db")
    )

    @property
    def has_valid_key(self) -> bool:
        k = (self.api_key or "").strip()
        return bool(k) and k not in {"your_deepseek_api_key_here", "EMPTY", "none"}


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

    def __init__(self, db_path: str | Path = ".veripy_cache/veripy_shield.db") -> None:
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
            # DeepSeek approximate USD cost estimate (~$0.27/1M input, ~$1.10/1M output)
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
    Deterministic semantic & docstring heuristic contract synthesizer.
    Extracts rich domain preconditions and postconditions from docstrings,
    parameter names, and AST idioms even when offline (no LLM key required).
    """
    info = inspect_function_signature(source_code, target_fn_name=target_fn_name)
    # Run mock dry-transform to inspect any injected `_mock_*` parameters too
    dry_tx = transform_for_symbolic_verification(
        source_code, target_fn_name=info.name, include_baseline_contracts=False
    )
    all_params = [*info.parameters, *dry_tx.injected_mock_params]
    param_names = [p.name for p in all_params]

    specs: list[ContractSpec] = list(info.baseline_contracts)
    doc_low = info.docstring.lower()
    fn_low = info.name.lower()

    for p in all_params:
        pname = p.name
        plow = pname.lower()
        ann_low = p.annotation.lower()

        # Positive / non-negative bounds inferred from parameter semantics or docstring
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

        # Realistic numeric magnitude bound if division/averaging is used (avoids 300-digit float overflow noise)
        if ann_low.startswith("list[int") and ("mean" in fn_low or "average" in fn_low or "avg" in fn_low or "score" in fn_low):
            specs.append(
                ContractSpec(
                    kind="require",
                    expr=f"all(-1000000 <= x <= 1000000 for x in {pname})",
                    description=f"Domain bound on numeric elements of '{pname}'",
                    source="offline_heuristic",
                )
            )
        if pname == "_mock_http_json":
            # Look for dictionary keys subscripted inside function body, e.g., payload["scores"]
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

    # Docstring postcondition patterns (e.g., slugify / strip / max_length / lowercase)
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
    `coverage` Hallucination Filtering to produce verified `@icontract` specifications.
    """

    def __init__(self, config: LLMConfig | None = None) -> None:
        self.config = config or LLMConfig()
        self.store = LLMUsageAndCacheStore(self.config.db_path)
        self._calls_this_run = 0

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
        """
        Query DeepSeek (`deepseek-chat`) for semantic `@icontract` predicates.
        Returns `(contracts, cache_hit, prompt_tokens, completion_tokens)`.
        """
        if not self.config.has_valid_key:
            return [], False, 0, 0

        if self._calls_this_run >= self.config.max_calls_per_run:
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
            "4. Keep preconditions realistic (reflecting explicit docstring/domain assumptions) so real edge-case bugs inside the body are NOT masked!\n"
            "5. Focus `ensures` on business invariants promised by docstring/name, idempotency, bounds, and AI-tool safety (no '../' path traversal, no null bytes)."
        )
        user_prompt = f"Target function `{target_fn_name}`:\n```python\n{source_code}\n```"

        client = OpenAI(
            api_key=self.config.api_key,
            base_url=self.config.base_url,
            timeout=self.config.timeout_seconds,
        )
        resp = client.chat.completions.create(
            model=self.config.fast_model,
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
        self.store.record_usage("contract_synthesis", self.config.fast_model, p_tok, c_tok)

        parsed = _extract_json_object(content)
        self.store.set_cached(cache_key, self.config.fast_model, parsed)
        return self._json_to_specs(parsed), False, p_tok, c_tok

    def generate_verified_patch_with_llm(
        self,
        original_code: str,
        fn_name: str,
        counterexample_summary: str,
        pysnooper_trace: str = "",
    ) -> tuple[str | None, int, int]:
        """
        Invoke `deepseek-reasoner` (or fallback fast_model) to synthesize a minimal
        bug-fix patch given the exact Z3 counterexample and PySnooper trace.
        """
        if not self.config.has_valid_key or self._calls_this_run >= self.config.max_calls_per_run:
            return None, 0, 0

        client = OpenAI(
            api_key=self.config.api_key,
            base_url=self.config.base_url,
            timeout=max(self.config.timeout_seconds, 60.0),
        )
        prompt = (
            f"Fix the bug in Python function `{fn_name}` demonstrated by this formal Z3 counterexample.\n"
            f"Counterexample: {counterexample_summary}\n"
            f"Execution trace:\n{pysnooper_trace[:1500]}\n\n"
            f"Original code:\n```python\n{original_code}\n```\n\n"
            "Return ONLY the complete corrected Python module code inside a ```python ... ``` block, "
            "preserving function name and parameter signatures."
        )
        model_to_use = self.config.reasoning_model or self.config.fast_model
        resp = client.chat.completions.create(
            model=model_to_use,
            messages=[{"role": "user", "content": prompt}],
        )
        self._calls_this_run += 1
        raw = resp.choices[0].message.content or ""
        p_tok = getattr(resp.usage, "prompt_tokens", 0) or 0
        c_tok = getattr(resp.usage, "completion_tokens", 0) or 0
        self.store.record_usage("patch_repair", model_to_use, p_tok, c_tok)

        m = re.search(r"```(?:python)?\s*(.*?)\s*```", raw, re.DOTALL)
        patched = m.group(1).strip() if m else raw.strip()
        return (patched if patched else None), p_tok, c_tok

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
        """
        Full Stage 2-3 Neuro-Symbolic Synthesis Pipeline:
          1. Dry-run LibCST surgery to obtain final parameter list (including `_mock_*` params).
          2. Gather offline PEP/docstring heuristics + (optional) DeepSeek LLM contracts.
          3. Filter out syntax/unknown-identifier errors via `validate_and_bind_contract`.
          4. Dynamically test each candidate contract against `valid_sample_calls` (or
             auto-generated benign smoke inputs) under `coverage.Coverage` to eliminate
             hallucinated contracts!
        """
        info = inspect_function_signature(source_code, target_fn_name=target_fn_name)
        dry_tx = transform_for_symbolic_verification(
            source_code,
            target_fn_name=info.name,
            include_baseline_contracts=False,
        )
        all_params = [*info.parameters, *dry_tx.injected_mock_params]
        allowed_param_names = [p.name for p in all_params]

        raw_candidates: list[ContractSpec] = synthesize_offline_heuristics(
            source_code, target_fn_name=info.name
        )

        used_llm = False
        cache_hit = False
        p_tok = 0
        c_tok = 0
        model_label = "offline-ast-heuristic"

        if use_llm and self.config.has_valid_key:
            try:
                llm_specs, cache_hit, p_tok, c_tok = self.query_llm_contracts(
                    dry_tx.transformed_code, info.name, allowed_param_names
                )
                raw_candidates.extend(llm_specs)
                used_llm = True
                model_label = self.config.fast_model
            except Exception:
                # Graceful fallback to offline engine if network/API errors occur
                used_llm = False

        syntax_valid: list[ContractSpec] = []
        syntax_rejected: list[dict[str, str]] = []
        seen: set[tuple[str, str]] = set()

        for cand in raw_candidates:
            bound, err = validate_and_bind_contract(
                cand,
                allowed_params=allowed_param_names,
                extra_callable_names={info.name},
            )
            if bound is None:
                syntax_rejected.append({"expr": cand.expr, "reason": err})
                continue
            key = (bound.kind, bound.expr)
            if key not in seen:
                seen.add(key)
                syntax_valid.append(bound)

        # Dynamic Hallucination Filtering + Coverage measurement
        samples = (
            valid_sample_calls
            if valid_sample_calls is not None
            else _generate_benign_smoke_samples(all_params, source_code)
        )
        accepted, hallucinated, cov_pct = _dynamic_filter_with_coverage(
            base_transformed_code=dry_tx.transformed_code,
            fn_name=info.name,
            candidates=syntax_valid,
            sample_kwargs_list=samples,
        )

        return SynthesisReport(
            function_name=info.name,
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

        if p.name == "_mock_http_json":
            keys = sub_keys or ["items", "scores", "data"]
            kwargs[p.name] = {k: [10, 20] for k in keys}
        elif p.name in {"_mock_file_text", "_mock_http_text"}:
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
    fn_name: str,
    candidates: list[ContractSpec],
    sample_kwargs_list: list[dict[str, Any]],
) -> tuple[list[ContractSpec], list[dict[str, str]], float]:
    """
    Measure baseline line/branch coverage on `base_transformed_code` using `coverage`,
    and prune any candidate contract that triggers `icontract.ViolationError` on
    benign inputs for which the underlying function itself succeeds cleanly!
    """
    with tempfile.TemporaryDirectory() as tmpdir:
        tmp_path = Path(tmpdir)
        plain_file = tmp_path / "plain_target.py"
        cov = coverage.Coverage(branch=True, source=[str(tmp_path)])
        cov.start()
        usable_samples: list[dict[str, Any]] = []
        try:
            plain_mod = write_and_load_module(base_transformed_code, plain_file, "plain_target")
            plain_fn: Callable = getattr(plain_mod, fn_name)
            for sample in sample_kwargs_list:
                try:
                    plain_fn(**sample)
                    usable_samples.append(sample)
                except Exception:
                    # Sample itself didn't fit plain function; don't judge contracts with it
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
                target_fn_name=fn_name,
                extra_contracts=[spec],
                include_baseline_contracts=False,
                enable_io_mock=False,
                unwrap_async=False,
                strip_framework_decorators=False,
            )
            probe_file = tmp_path / f"probe_{idx}.py"
            probe_mod = write_and_load_module(
                single_tx.transformed_code, probe_file, f"probe_{idx}"
            )
            probe_fn: Callable = getattr(probe_mod, fn_name)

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
