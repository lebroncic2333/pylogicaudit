@echo off
cd /d "%~dp0"
echo ========================================================
echo   Stopping VeriPy-Shield local server on port 8000...
echo ========================================================

set FOUND=0
for /f "tokens=5" %%p in ('netstat -aon ^| findstr ":8000 " ^| findstr "LISTENING"') do (
    if not "%%p"=="0" (
        echo [STOP] Terminating process PID: %%p
        taskkill /F /T /PID %%p >nul 2>&1
        set FOUND=1
    )
)

if "%FOUND%"=="1" (
    echo [OK] VeriPy-Shield server stopped. Port 8000 is now free.
) else (
    echo [INFO] No running server detected on port 8000.
)
echo ========================================================
if "%1"=="--no-pause" goto :eof
timeout /t 3
