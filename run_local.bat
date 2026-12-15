@echo off
chcp 65001 >nul
cd /d "%~dp0"
echo ========================================================
echo   Starting VeriPy-Shield Web Workbench on port 8000...
echo   Open browser at: http://127.0.0.1:8000
echo ========================================================
.\pyenv\Scripts\uvicorn.exe app.main:app --host 127.0.0.1 --port 8000 --reload
pause
