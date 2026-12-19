@echo off
setlocal
cd /d "%~dp0"

echo ============================================================
echo   VeriPy-Shield V1.0 - Zero-Config Local Launcher (Windows)
echo ============================================================

REM 1. Check Python availability if virtualenv does not exist yet
if not exist "pyenv\Scripts\python.exe" (
    echo [1/4] Virtual environment not found. Checking Python...
    where python >nul 2>nul
    if errorlevel 1 (
        echo [ERROR] Python 3.11+ not found in PATH.
        echo         Please install Python 3.11+ from https://www.python.org/downloads/
        echo         and check "Add Python to PATH".
        pause
        exit /b 1
    )
    echo [1/4] Creating virtual environment in .\pyenv ...
    python -m venv pyenv
    if errorlevel 1 (
        echo [ERROR] Failed to create virtual environment.
        pause
        exit /b 1
    )
    echo [2/4] Installing dependencies via Tsinghua PyPI mirror...
    pyenv\Scripts\python.exe -m pip install --upgrade pip
    pyenv\Scripts\pip.exe install -r requirements.txt -i https://mirrors.tuna.tsinghua.edu.cn/pypi/web/simple
    if errorlevel 1 (
        echo [WARN] Mirror failed. Retrying with official PyPI...
        pyenv\Scripts\pip.exe install -r requirements.txt
        if errorlevel 1 (
            echo [ERROR] Dependency installation failed.
            pause
            exit /b 1
        )
    )
) else (
    echo [1/4] Found existing virtual environment: .\pyenv
    pyenv\Scripts\python.exe -c "import fastapi, uvicorn, crosshair, icontract, libcst" >nul 2>nul
    if errorlevel 1 (
        echo [2/4] Missing packages detected. Syncing requirements.txt...
        pyenv\Scripts\pip.exe install -r requirements.txt -i https://mirrors.tuna.tsinghua.edu.cn/pypi/web/simple
        if errorlevel 1 (
            pyenv\Scripts\pip.exe install -r requirements.txt
        )
    ) else (
        echo [2/4] Core dependencies verified.
    )
)

REM 2. Ensure .env template exists (optional; offline engine works without API key)
if not exist ".env" (
    if exist ".env.example" (
        copy /Y ".env.example" ".env" >nul
        echo [3/4] Created local .env from .env.example (offline mode ready).
    )
) else (
    echo [3/4] Existing .env configuration detected.
)

REM 3. Warn if port 8000 is already occupied
netstat -aon | findstr ":8000 " | findstr "LISTENING" >nul 2>nul
if not errorlevel 1 (
    echo [WARN] Port 8000 is already in use. Opening browser to http://127.0.0.1:8000 ...
    echo        (Run stop_local.bat first if you want a clean restart.)
    start "" "http://127.0.0.1:8000"
    exit /b 0
)

REM 4. Open browser shortly after server starts and launch Uvicorn
echo [4/4] Starting VeriPy-Shield Web Workbench at http://127.0.0.1:8000 ...
echo       Press Ctrl+C in this window or run stop_local.bat to stop.
start "" cmd /c "timeout /t 2 /nobreak >nul & start http://127.0.0.1:8000"
pyenv\Scripts\uvicorn.exe app.main:app --host 127.0.0.1 --port 8000
pause
