# Changelog

All notable changes to **PyLogicAudit** are documented in this file.

## [V1.1] - 2026-12-24

### Highlights
Packages **PyLogicAudit** as a standard local **`stdio` Model Context Protocol (MCP) server (`pylogicaudit-mcp`)** bundling `LibCST`, `icontract`, `CrossHair` (`z3-solver`), `PySnooper`, and `git cat-file` directly inside an installable Python package (`uvx` / `pip install -e .`), plus Alibaba Cloud Ubuntu one-click deployment support.

### Added
- **Standard Local MCP Package (`mcp_server/`, `pyproject.toml`)**
  - Registered console entrypoints `pylogicaudit-mcp` and `pylogicaudit` in `pyproject.toml` (compatible with `uvx --from git+https://github.com/lebroncic2333/pylogicaudit.git pylogicaudit-mcp` and `python -m mcp_server`).
  - 5 agent-optimized MCP tools with `ToolAnnotations`, flat JSON Schemas, and `markdown` / `json` output formats:
    - `pylogicaudit_audit_code` (supports host-agent custom `preconditions` / `postconditions` injection directly into Z3, zero external API key required)
    - `pylogicaudit_verify_refactor` (dual-check for new crashes + Z3 old-vs-new semantic drift counterexamples)
    - `pylogicaudit_audit_file` (whole-file 0–100 health score & merged verified patch)
    - `pylogicaudit_scan_repo_hotspots` (checkout-free `git cat-file -p` hotspot ranking with pagination)
    - `pylogicaudit_search_peps` (SQLite PEP typing & contract specification lookup)
  - 2 MCP resources (`pylogicaudit://status`, `pylogicaudit://peps/{pep_number}`) and 1 workflow prompt (`pylogicaudit_verify_before_commit`).
  - Safe user-home SQLite cache resolution (`~/.pylogicaudit/pylogicaudit.db`) when launched outside the repository workspace, plus `pylogicaudit-mcp --check` self-diagnostic flag.
  - Ready-to-use client configs under `examples/mcp_configs/` for Cursor, Claude Code, Claude Desktop, Windsurf, and Antigravity.
- **Alibaba Cloud Ubuntu One-Click Deployment (`deploy_aliyun.sh`, `Dockerfile`, `docker-compose.yml`)**
  - Automated 2 GB Swap setup, Docker installation, mainland-China registry/PyPI/Debian mirror configuration, and public-cloud sandbox `.env` generation.

## [V1.0] - 2026-12-19

### Highlights
First official **V1.0** release of **PyLogicAudit** — featuring a cloud-hardened backend, an interactive light/dark web workbench with Monaco Editor & Split Diff, real-time SSE progress streaming, whole-file multi-function batch audits, report exports, and bundled test cases.

### Added
- **Interactive Web Workbench (`app/static/index.html`, `app/main.py`)**
  - Redesigned full-bleed workbench with custom geometric shield SVG emblem, light/dark theme toggle, sticky control rail with session run history, drag-and-drop `.py` upload, grouped `测试案例` dropdown, toast notifications, and `Ctrl+Enter` shortcut.
  - Tabbed results studio (`总览` / `修复对比` / `可视化图` / `追踪日志` / `契约镜像`) with side-by-side Monaco Split Diff, exact fault-line highlighting, and one-click patch application.
  - Clean state reset lifecycle (`resetAuditView`) canceling in-flight requests via `AbortController` and preventing stale results across target/mode switches.
- **Cloud Security Sandbox & Concurrency Guardrails (`engine/sandbox.py`)**
  - Static AST blocking of secret exfiltration (`os.environ`, `os.getenv`), destructive syscalls (`eval`, `exec`, `shutil.rmtree`, `ctypes`), and exponent bombs.
  - Subprocess environment scrubbing stripping API keys/tokens, SSRF protection for Git URL cloning, and bounded concurrency limiter (`PYLOGICAUDIT_MAX_CONCURRENT_JOBS`).
- **Whole-File Batch Audit, Exact Line Mapping & SSE Streaming (`app/main.py`, `engine/visualizer.py`)**
  - `POST /api/audit/batch` whole-file health scoring (`0–100`), traffic-light function navigation, and merged full-file patch synthesis.
  - `POST /api/audit/stream` real-time Server-Sent Events progress pipeline.
  - AST-aligned line mapping from LibCST mirror back to original editor lines (`original_fault_line`).
- **Report Export & Bundled Examples (`engine/report_exporter.py`, `examples/`)**
  - `POST /api/report/export` generating downloadable Markdown (`.md`) and standalone print-ready HTML (`.html`) audit reports.
  - Bundled runnable sample cases under `examples/` covering async MCP HTTP tools, `slugify_url` postcondition violations, path traversal, class methods, multi-line I/O taint isolation, multi-function batch audit, and `safe_clamp` AI drift comparison.
- **Sanitized Error Output (`engine/symbolic_runner.py`)**
  - Strips internal temp file paths from `icontract.ViolationError` summaries and displays the exact violated contract predicate and variable bindings.

### Verification
- **28 unit & integration tests passing** (covering sandbox enforcement, batch scanning, SSE streaming, report export, path sanitization, and bundled examples).

## [demo1.0] - 2026-12-18

### Highlights
First complete public milestone (`demo1.0`) of **PyLogicAudit** — a Neuro-Symbolic Automated Vulnerability Mining & Formal Hardening Platform for Python and AI-Upgraded Codebases.

### Added
- **Guided 3-Step Web Workbench (`app/main.py`, `app/static/index.html`)**
  - **Step 1**: Unified input auto-detecting single/partial Python source files vs. local/remote GitHub repositories (`https://github.com/...`).
  - **Step 2**: Source provenance selector asking whether AI repair/refactoring was used — automatically enabling **Dual-Check Mode** (new-code crash/security verification + Z3 differential equivalence verification against pre-AI original code).
  - **Step 3**: Zero-false-positive concrete counterexample replay, root-cause diagnosis, multi-strategy fix advice, Z3-reverified copyable rewritten code, client-side Graphviz AST & `lolviz` memory SVG rendering, and collapsible `PySnooper` / `unittest` logs.
- **Specification & Checkout-Free Git Repository Mining (`engine/pep_crawler.py`, `engine/git_miner.py`)**
  - Automated `BeautifulSoup4` scraper for official Python PEPs (`https://peps.python.org/numerical/`) backed by SQLite (`748` PEPs synced, `73` typing/contract specifications indexed).
  - Checkout-free Git DAG object parser built on `subprocess.run` + `git log --all --oneline --no-abbrev-commit` + `git cat-file -p` to rank high-churn, bug-prone hotspot functions and extract historical `(old_source, new_source)` commit pairs.
- **LibCST Program Surgeon (`engine/cst_surgeon.py`)**
  - Lossless concrete syntax tree transformation supporting top-level functions and `Class` methods (instance methods, `@staticmethod`, `@classmethod`).
  - Multi-line external I/O taint isolation (`requests`, `httpx`, `open`, `subprocess.run`) into symbolic parameters.
  - Missing-import & undefined-annotation auto-stubbing (`_PyLogicAutoStub`) enabling verification of incomplete/partial engineering files.
- **Neuro-Symbolic Contract Synthesis & Formal Z3 Verification (`engine/contract_synth.py`, `engine/symbolic_runner.py`)**
  - OpenAI-compatible DeepSeek integration defaulting to `DeepSeek-V4.1-Flash-1214` (with automatic `deepseek-flash` official endpoint compatibility, SQLite AST-hash caching, and zero-key offline rule fallback).
  - Dynamic `coverage`-driven contract hallucination filtering.
  - Subprocess-isolated `CrossHair` (`z3-solver`) + Hybrid Boundary Explorer + CPython concrete execution replay (0 false positives) + minimal `unittest` script generation.
- **Fault Microscope & 2-Round CEGIR Auto-Repair (`engine/visualizer.py`)**
  - `PySnooper` line-by-line state tracing, `Graphviz` AST fault-path highlighting, `lolviz` memory structure rendering, and up to 2 rounds of Counterexample-Guided Inductive Repair (CEGIR) with signature compatibility guards.
- **CLI, Deployment & Testing (`cli.py`, `tests/`, `Dockerfile`)**
  - Full CLI (`sync-peps`, `scan-code`, `scan-repo`, `diff-check`), Windows one-click scripts (`run_local.bat`, `stop_local.bat`), Docker / Compose / Render / Railway configs, and GitHub Actions CI workflow.
  - 24 unit & integration tests passing with **83% statement coverage** across `2,612` statements, plus real-world edge-case bug discoveries in open-source packages (`parrt/lolviz`, `rr-/docstring_parser`).
