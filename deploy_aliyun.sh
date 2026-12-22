#!/usr/bin/env bash
set -euo pipefail

# PyLogicAudit V1.0 - One-Click Alibaba Cloud (Ubuntu 22.04/24.04/26.04) Deploy Script
# Features:
#   1. Auto-creates 2 GB Swap on 2 GB RAM instances to prevent OOM during Z3 / Docker builds
#   2. Installs Git, Docker & Docker Compose v2
#   3. Writes mainland-China-friendly Docker Hub mirrors if none are configured yet
#   4. Enables public cloud sandbox (.env) with empty LLM_API_KEY (safe default)
#   5. Builds and launches container using Tsinghua PyPI mirror

echo "============================================================"
echo "  PyLogicAudit V1.0 - Alibaba Cloud Ubuntu Deployer"
echo "============================================================"

# 1. Create 2GB Swap if no active swap exists (recommended for 2 vCPU / 2 GiB ECS)
if [ "$(swapon --show | wc -l)" -eq 0 ]; then
  echo "[1/5] Creating 2 GB Swap virtual memory for Z3 stability..."
  sudo fallocate -l 2G /swapfile || sudo dd if=/dev/zero of=/swapfile bs=1M count=2048
  sudo chmod 600 /swapfile
  sudo mkswap /swapfile
  sudo swapon /swapfile
  if ! grep -q '/swapfile' /etc/fstab; then
    echo '/swapfile none swap sw 0 0' | sudo tee -a /etc/fstab >/dev/null
  fi
else
  echo "[1/5] Swap already configured, skipping."
fi

# 2. Install Git & Docker
echo "[2/5] Installing Git and Docker..."
sudo apt-get update -y
sudo apt-get install -y ca-certificates curl git docker.io docker-compose-v2

# 3. Configure Docker mirror fallbacks for mainland China if daemon.json does not exist
if [ ! -f /etc/docker/daemon.json ]; then
  echo "[3/5] Configuring Docker registry mirrors for mainland China..."
  sudo mkdir -p /etc/docker
  sudo tee /etc/docker/daemon.json >/dev/null <<'EOF'
{
  "registry-mirrors": [
    "https://docker.m.daocloud.io",
    "https://docker.1ms.run",
    "https://hub.rat.dev"
  ]
}
EOF
  sudo systemctl enable --now docker
  sudo systemctl restart docker
else
  echo "[3/5] Existing /etc/docker/daemon.json detected, keeping it."
  sudo systemctl enable --now docker
fi

# 4. Create safe public-cloud .env if missing
if [ ! -f .env ]; then
  echo "[4/5] Creating safe public-cloud .env (API key left empty by default)..."
  cat > .env <<'EOF'
PYLOGICAUDIT_PUBLIC_CLOUD_MODE=true
PYLOGICAUDIT_MAX_CONCURRENT_JOBS=2
PIP_INDEX_URL=https://pypi.tuna.tsinghua.edu.cn/simple
DEBIAN_MIRROR=http://mirrors.tuna.tsinghua.edu.cn
LLM_BASE_URL=https://api.deepseek.com/v1
LLM_FAST_MODEL=DeepSeek-V4.1-Flash-1214
LLM_REASONING_MODEL=DeepSeek-V4.1-Flash-1214
LLM_API_KEY=
EOF
else
  echo "[4/5] Existing .env found, keeping it."
fi

# 5. Build and launch via Docker Compose
echo "[5/5] Building and starting PyLogicAudit container on port 8000..."
sudo docker compose up --build -d

PUB_IP=$(curl -fsS --max-time 2 http://100.100.100.200/latest/meta-data/eipv4 2>/dev/null || curl -fsS --max-time 5 https://ifconfig.me 2>/dev/null || echo "<YOUR_PUBLIC_IP>")
echo ""
echo "============================================================"
echo "  PyLogicAudit is UP!"
echo "  Open: http://${PUB_IP}:8000"
echo "  Logs: sudo docker compose logs -f"
echo "  Health: curl http://127.0.0.1:8000/api/health"
echo "============================================================"
