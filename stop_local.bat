@echo off
chcp 65001 >nul
cd /d "%~dp0"
echo ========================================================
echo   正在关闭 VeriPy-Shield 本地服务并释放 8000 端口...
echo ========================================================

powershell -NoProfile -ExecutionPolicy Bypass -Command ^
  "$killed = @(); " ^
  "Get-NetTCPConnection -LocalPort 8000 -ErrorAction SilentlyContinue | Select-Object -ExpandProperty OwningProcess -Unique | ForEach-Object { " ^
  "  if ($_ -and $_ -gt 4) { Stop-Process -Id $_ -Force -ErrorAction SilentlyContinue; $killed += $_ } " ^
  "}; " ^
  "Get-CimInstance Win32_Process -Filter \"Name='python.exe' OR Name='uvicorn.exe'\" -ErrorAction SilentlyContinue | Where-Object { $_.CommandLine -match 'app\.main:app' } | ForEach-Object { " ^
  "  if ($killed -notcontains $_.ProcessId) { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue; $killed += $_.ProcessId } " ^
  "}; " ^
  "if ($killed.Count -gt 0) { Write-Host ('[成功] 已终止服务进程 PID: ' + ($killed -join ', ')) -ForegroundColor Green } " ^
  "else { Write-Host '[提示] 当前未检测到正在运行的 VeriPy-Shield 服务 (8000 端口空闲)。' -ForegroundColor Yellow }"

echo ========================================================
timeout /t 3
