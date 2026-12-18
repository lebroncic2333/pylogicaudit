# Contributing to VeriPy-Shield

Thank you for your interest in contributing to **VeriPy-Shield**!

## Local Development Setup

1. **Clone the repository & create a Python 3.11+ virtual environment**
   ```powershell
   git clone https://github.com/lebroncic2333/veripy-shield.git
   cd veripy-shield
   python -m venv pyenv
   .\pyenv\Scripts\Activate.ps1
   ```

2. **Install dependencies (Tsinghua PyPI mirror recommended in mainland China)**
   ```powershell
   pip install -r requirements.txt -i https://mirrors.tuna.tsinghua.edu.cn/pypi/web/simple
   ```

3. **Run the full test suite & check statement coverage**
   ```powershell
   coverage run --source=engine,app -m unittest discover -s tests -v
   coverage report -m
   ```

4. **Launch the Web Workbench locally**
   - Windows one-click startup: `.\run_local.bat` (opens `http://127.0.0.1:8000`)
   - Windows one-click shutdown: `.\stop_local.bat`

## Commit Message Convention

We follow Conventional Commits (`feat:`, `fix:`, `test:`, `docs:`, `chore:`, `refactor:`) with atomic, self-contained changes and passing `unittest` coverage (`>= 75%`).
