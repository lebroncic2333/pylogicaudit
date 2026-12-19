#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")"

echo "============================================================"
echo "  VeriPy-Shield V1.0 - Zero-Config Launcher (macOS / Linux)"
echo "============================================================"

if [ ! -x "pyenv/bin/python" ]; then
  if ! command -v python3 >/dev/null 2>&1; then
    echo "[ERROR] python3 (3.11+) is required but not found in PATH."
    exit 1
  fi
  echo "[1/3] Creating virtual environment in ./pyenv ..."
  python3 -m venv pyenv
  echo "[2/3] Installing dependencies from requirements.txt ..."
  ./pyenv/bin/python -m pip install --upgrade pip
  ./pyenv/bin/pip install -r requirements.txt
else
  echo "[1/3] Found existing virtual environment: ./pyenv"
  if ! ./pyenv/bin/python -c "import fastapi, uvicorn, crosshair, icontract, libcst" >/dev/null 2>&1; then
    echo "[2/3] Installing missing packages from requirements.txt ..."
    ./pyenv/bin/pip install -r requirements.txt
  fi
fi

if [ ! -f ".env" ] && [ -f ".env.example" ]; then
  cp .env.example .env
  echo "[3/3] Created .env from .env.example (offline mode ready)."
fi

echo "Starting VeriPy-Shield Web Workbench at http://127.0.0.1:8000 ..."
if command -v open >/dev/null 2>&1; then
  (sleep 2 && open "http://127.0.0.1:8000") &
elif command -v xdg-open >/dev/null 2>&1; then
  (sleep 2 && xdg-open "http://127.0.0.1:8000") &
fi

exec ./pyenv/bin/uvicorn app.main:app --host 127.0.0.1 --port 8000
