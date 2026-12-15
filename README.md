# VeriPy-Shield

> **Neuro-Symbolic Automated Vulnerability Mining & Formal Hardening Platform for Python and AI Tool Ecosystems**  
> 面向 Python 与 AI 工具生态的神经-符号自动化漏洞挖掘与形式化加固平台

`VeriPy-Shield` bridges **LLM-assisted semantic contract synthesis (Neuro)** with **formal symbolic execution via `CrossHair / Z3` & `LibCST` program transformation (Symbolic)** to automatically uncover edge-case crashes, logic violations, and AI-tool security flaws in open-source Python repositories.

## Core Pipeline

1. **Repository & Specification Mining (`engine/pep_crawler.py`, `engine/git_miner.py`)**  
   Scrapes Python Typing PEPs (`peps.python.org/numerical/`) via `BeautifulSoup4` and streams Git object histories (`git log --no-abbrev-commit` + `git cat-file -p`) without checkout to rank bug-prone hotspot functions.
2. **AST Analysis & LibCST Symbolic I/O Isolation (`engine/cst_surgeon.py`)**  
   Uses `AST` and lossless `LibCST` transformations to strip blocking I/O calls (`requests`/`httpx`/`open`) into symbolic mock parameters and inject `@icontract` decorators cleanly.
3. **Neuro-Symbolic Contract Synthesis & Hallucination Filtering (`engine/contract_synth.py`)**  
   Uses OpenAI-compatible LLM APIs (defaulting to DeepSeek `deepseek-chat` / `deepseek-reasoner` with SQLite AST-hash caching + offline AST/AI-security rule fallback) to synthesize `@icontract.require` / `@ensure` predicates and filters hallucinated contracts dynamically via `coverage` and existing unit tests.
4. **Formal Symbolic Verification (`engine/symbolic_runner.py`)**  
   Invokes `CrossHair` (`z3-solver`) to mathematically solve counterexamples that crash the function or violate contracts, then replays them in real Python to guarantee **zero false positives** and emits minimal `unittest` reproducers.
5. **Fault Microscope & Verified Hardening (`engine/visualizer.py`)**  
   Captures step-by-step execution traces with `PySnooper`, renders AST fault paths (`Graphviz`) and object memory graphs (`lolviz`), and verifies candidate repair patches with a second round of symbolic execution.

## Quick Start

```bash
# 1. Create & activate virtual environment
python -m venv pyenv
# Windows PowerShell:
.\pyenv\Scripts\Activate.ps1

# 2. Install dependencies (Tsinghua mirror)
pip install -r requirements.txt -i https://mirrors.tuna.tsinghua.edu.cn/pypi/web/simple

# 3. Configure DeepSeek API key (optional; offline rule engine works out of the box)
copy .env.example .env

# 4. Run unit tests with coverage
coverage run -m unittest discover -s tests
coverage report -m

# 5. Launch Web Dashboard
uvicorn app.main:app --reload
```
