@echo off
chcp 65001 >nul
cd /d "%~dp0"
echo ========================================================
echo   正在关闭 VeriPy-Shield 本地服务并释放 8000 端口...
echo ========================================================

set FOUND=0
for /f "tokens=5" %%p in ('netstat -aon ^| findstr ":8000 " ^| findstr "LISTENING"') do (
    if not "%%p"=="0" (
        echo [正在终止] 端口 8000 服务进程 PID: %%p
        taskkill /F /T /PID %%p >nul 2>&1
        set FOUND=1
    )
)

if "%FOUND%"=="1" (
    echo [成功] VeriPy-Shield 本地服务已安全关闭，端口 8000 已释放！
) else (
    echo [提示] 当前未检测到正在运行的 VeriPy-Shield 服务 ^(8000 端口空闲^)。
)
echo ========================================================
if "%1"=="--no-pause" goto :eof
timeout /t 3
