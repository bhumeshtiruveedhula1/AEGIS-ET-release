#!/usr/bin/env bash
# AEGIS-ET — Development Startup Script (Linux/macOS)
# Run from repo root: bash run-dev.sh

set -e
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

echo "=== AEGIS-ET Dev Startup ==="
echo "Repo: $REPO_ROOT"

# ─── Backend ──────────────────────────────────────────────────────────────────
echo ""
echo "[1/2] Starting backend (FastAPI on :8000)..."
cd "$REPO_ROOT/backend"

if [ ! -f .env ]; then
    echo "  .env not found — copying from .env.example"
    cp .env.example .env
fi

pip install -r requirements.txt -q
uvicorn backend.api.app:create_app --factory --host 0.0.0.0 --port 8000 --reload &
BACKEND_PID=$!
echo "  Backend PID $BACKEND_PID — http://localhost:8000"
sleep 3

# ─── Frontend ─────────────────────────────────────────────────────────────────
echo ""
echo "[2/2] Starting frontend (Vite on :3000)..."
cd "$REPO_ROOT/frontend"
npm install --silent
npm run dev &
FRONTEND_PID=$!

echo ""
echo "=== Both services running. Open http://localhost:3000 ==="
echo "  Backend  PID: $BACKEND_PID"
echo "  Frontend PID: $FRONTEND_PID"
echo "  Press Ctrl+C to stop both."

# Wait for both
wait $BACKEND_PID $FRONTEND_PID

