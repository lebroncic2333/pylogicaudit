# PyLogicAudit (`V1.1`)

[简体中文](./README.md) | **English**

[![Release](https://img.shields.io/badge/release-V1.1-0ea5e9)](./CHANGELOG.md)
[![MCP](https://img.shields.io/badge/primary%20product-MCP%20Server-0f766e)](./examples/mcp_configs/README.md)
[![Web Demo](https://img.shields.io/badge/web%20demo-online-2563eb)](http://123.56.205.14:8000/)
[![Python](https://img.shields.io/badge/python-3.11%2B-3776ab)](https://www.python.org/)
[![Tests](https://img.shields.io/badge/tests-32%20passed-22c55e)](./tests/)
[![Coverage](https://img.shields.io/badge/coverage-78%25-16a34a)](./tests/)
[![License](https://img.shields.io/badge/license-MIT-a78bfa)](./LICENSE)

> **A local Neuro-Symbolic Formal Verification MCP Server for Python AI Coding Agents (with companion Web Workbench & CLI).**  
> *Stop trusting LLM guesses on edge cases—let your coding agent prove correctness and catch refactor drift with Z3 locally.*

**PyLogicAudit's primary product is its standard local `stdio` MCP Server (`pylogicaudit-mcp`)**, which bundles `LibCST`, `icontract`, `CrossHair` (`z3-solver`), `PySnooper`, and checkout-free `git cat-file -p` repository mining inside a single installable Python package. Inside IDEs like **Antigravity, Cursor, Claude Code, Claude Desktop, or Windsurf**, the host LLM acts as the **Neural** proposer while `pylogicaudit-mcp` acts as the **Symbolic** Z3 verifier—100% locally, with **zero extra LLM API cost** and your code never leaving your machine.

For visual inspection, demos, and CI/CD pipelines, PyLogicAudit also ships a **FastAPI Web Workbench** (live demo: [http://123.56.205.14:8000/](http://123.56.205.14:8000/)) and a **CLI**. The Web Workbench supports one-click presets for **DeepSeek, OpenAI, Claude (Anthropic OpenAI-compatible), Gemini (OpenAI-compatible), Qwen (DashScope), local Ollama, and any custom OpenAI-compatible endpoint**.

---

## 1. Primary Product: Local MCP Server (`pylogicaudit-mcp`)

### Quick Setup via `uvx` (No Manual Z3 Install)

Add this snippet to **Cursor** (`.cursor/mcp.json`), **Claude Desktop** (`claude_desktop_config.json`), **Antigravity**, or **Windsurf** (see more templates in [`examples/mcp_configs/`](./examples/mcp_configs/README.md)):

```json
{
  "mcpServers": {
    "pylogicaudit": {
      "command": "uvx",
      "args": [
        "--from",
        "git+https://github.com/lebroncic2333/pylogicaudit.git",
        "pylogicaudit-mcp"
      ]
    }
  }
}
```

**Claude Code CLI:**
```bash
claude mcp add pylogicaudit -- uvx --from git+https://github.com/lebroncic2333/pylogicaudit.git pylogicaudit-mcp
```

**From a local clone:**
```powershell
pip install -e .
pylogicaudit-mcp --check
```

### Included MCP Capabilities

| Tool | When Your Agent Calls It | What It Does |
| :--- | :--- | :--- |
| **`pylogicaudit_audit_code`** | After writing a Python function or class method | Accepts agent-proposed `preconditions`/`postconditions`, isolates I/O via LibCST, runs CrossHair (Z3) + CPython zero-false-positive replay, with optional 2-round CEGIR patch synthesis |
| **`pylogicaudit_verify_refactor`** | After refactoring or AI-editing existing code | Dual-checks both new standalone bugs and full-path Z3 semantic equivalence against the original implementation |
| **`pylogicaudit_audit_file`** | Before committing a module | Batch-verifies multiple functions/methods, producing a `0–100` health score and merged full-file unified diff |
| **`pylogicaudit_scan_repo_hotspots`** | When onboarding to a Python repository | Walks Git `Commit -> Tree -> Blob` DAGs purely in memory (`git cat-file -p`, no checkout) to rank bug-prone hotspots |
| **`pylogicaudit_search_peps`** | When looking up typing/contract semantics | Fast SQLite lookup across 749 official PEPs and 73 typing/contract mapping rules |

- **Resources:** `pylogicaudit://status`, `pylogicaudit://peps/{pep_number}`
- **Prompt:** `pylogicaudit_verify_before_commit` (guides agents through contract proposal → Z3 verification → counterexample repair → re-verification)

---

## 2. Architecture Pipeline

```mermaid
flowchart LR
    A["AI Coding Agent / Developer<br/>(Antigravity / Cursor / Claude / Web / CLI)"] --> B["MCP stdio Server / FastAPI<br/>(Multi-Provider LLM + Sandbox)"]
    B --> C["PEP & Git Mining<br/>(BS4 PEP Scraper + git cat-file -p)"]
    C --> D["LibCST Source Surgery<br/>(Class Wrappers + I/O Mocking + Auto-Stubs)"]
    D --> E["Contract Synthesis<br/>(Agent / Multi-LLM / Offline + coverage Filter)"]
    E --> F["Z3 Formal Dual-Check<br/>(Bug Hunting + Equivalence Proof)"]
    F --> G["Fault Microscope & Repair<br/>(PySnooper + Graphviz/lolviz + 2-Round CEGIR)"]
```

---

## 3. Alternative Access: Web Workbench & CLI

### Option A: Live Public Web Demo
- **Alibaba Cloud ECS Demo (sandboxed):** [http://123.56.205.14:8000/](http://123.56.205.14:8000/)
- Features Monaco Editor, exact fault-line highlights, side-by-side Split Diff, client-side Viz.js graphs, SSE streaming progress, and Markdown/HTML report export.
- **Multi-Provider LLM Settings:** Switch between **DeepSeek** (default), **OpenAI**, **Claude (Anthropic compatible)**, **Gemini (OpenAI compatible)**, **Qwen (DashScope)**, **Ollama**, or any **custom OpenAI-compatible base URL** right inside the UI modal. Leaving the API key empty uses the zero-cost offline rule engine.

### Option B: Run Locally
- **Windows:** Double-click `run_local.bat` (auto-creates `pyenv`, installs deps, opens `http://127.0.0.1:8000`; stop with `stop_local.bat`).
- **macOS / Linux:** `chmod +x run_local.sh && ./run_local.sh`

### Option C: Docker / Alibaba Cloud Ubuntu ECS
```bash
# Local Docker
docker compose up --build -d

# One-click Alibaba Cloud Ubuntu deploy (2GB Swap + Docker + China mirrors)
bash deploy_aliyun.sh
```

### Option D: CLI & CI/CD
```powershell
python cli.py --version
python cli.py sync-peps
python cli.py scan-code examples/slugify_truncation_bug.py --repair --offline
python cli.py scan-repo . --max-commits 50 --top-k 5 --verify-top 2 --offline
python cli.py diff-check examples/safe_clamp_old.py examples/safe_clamp_ai_new.py --function safe_clamp
```

---

## 4. Real-World Open-Source Evaluation & Tests

Evaluated across **8 real GitHub Python repositories** (`parrt/lolviz`, `rr-/docstring_parser`, `un33k/python-slugify`, `mangiucugna/json_repair`, `hukkin/tomli`, `jmespath/jmespath.py`, `python-humanize/humanize`, and `pylogicaudit` itself):
- **`parrt/lolviz`**: Discovered `string_html("")` raising `IndexError: list index out of range`; live `DeepSeek-V4.1-Flash` mode synthesized 11 validated contracts and produced a round-1 Z3-verified early-return patch.
- **`un33k/python-slugify`**: Caught `ValueError: empty separator` in `smart_truncate` and linked historical fix commits (Issues `#217` / `#194`).
- **`rr-/docstring_parser`**: Identified historical contract divergence on `Parser.try_parse(None)` at commit `b81ef97`.

Run the test suite:
```powershell
coverage run --source=engine,app,mcp_server -m unittest discover -s tests -v
coverage report -m
```
**32 unit & end-to-end integration tests pass (`OK`)**, including live `stdio` MCP subprocess JSON-RPC verification, with **78%** overall statement coverage (`git_miner.py` 93%, `symbolic_runner.py` 88%, `cst_surgeon.py` & `sandbox.py` 87%).

---

## 5. Project Structure

```text
pylogicaudit/
├── mcp_server/                   # [Primary Product] Standard local stdio MCP package
│   ├── __init__.py
│   ├── __main__.py               # `python -m mcp_server` entrypoint
│   └── server.py                 # 5 formal verification tools + 2 resources + 1 prompt
├── engine/                       # Core neuro-symbolic verification engine
│   ├── pep_crawler.py            # BeautifulSoup4 PEP scraper & SQLite KB
│   ├── git_miner.py              # Checkout-free `git cat-file -p` hotspot miner
│   ├── cst_surgeon.py            # LibCST class wrappers, I/O mocking & auto-stubs
│   ├── contract_synth.py         # Multi-provider OpenAI-compat LLM + coverage filter
│   ├── symbolic_runner.py        # CrossHair (Z3) runner & zero-FP CPython replay
│   ├── visualizer.py             # PySnooper, Graphviz/lolviz & 2-round CEGIR repair
│   ├── report_exporter.py        # Standalone Markdown / HTML report exporter
│   └── sandbox.py                # AST sandbox, env scrubbing, SSRF & concurrency guards
├── app/                          # [Alternative Access] FastAPI Web Workbench
│   ├── main.py
│   └── static/index.html         # Multi-provider LLM presets, Monaco + Split Diff
├── examples/                     # 8 runnable bug samples + `mcp_configs/` IDE templates
├── benchmarks/                   # Empirical study & Matplotlib chart scripts
├── tests/                        # 32 unit & integration tests
├── cli.py                        # Command-line runner
├── pyproject.toml                # Registers `pylogicaudit-mcp` & `pylogicaudit`
├── Dockerfile / docker-compose.yml / deploy_aliyun.sh
├── run_local.bat / run_local.sh / stop_local.bat
├── README.md / README_EN.md / CHANGELOG.md / SECURITY.md / LICENSE
```

---

## 6. License

Released under the [MIT License](./LICENSE).
