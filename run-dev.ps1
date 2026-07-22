# AEGIS-ET — Development Startup Script (Windows PowerShell)
# Run from the repo root: .\run-dev.ps1

$repoRoot = $PSScriptRoot

Write-Host "=== AEGIS-ET Dev Startup ===" -ForegroundColor Cyan
Write-Host "Repo: $repoRoot"

# ─── Backend ──────────────────────────────────────────────────────────────────
Write-Host ""
Write-Host "[1/2] Starting backend (FastAPI on :8000)..." -ForegroundColor Yellow

$backendDir = Join-Path $repoRoot "backend"

if (-not (Test-Path (Join-Path $backendDir ".env"))) {
    Write-Host "  .env not found — copying from .env.example" -ForegroundColor Yellow
    Copy-Item (Join-Path $backendDir ".env.example") (Join-Path $backendDir ".env")
}

Start-Process powershell -ArgumentList @(
    "-NoExit",
    "-Command",
    "Set-Location '$backendDir'; pip install -r requirements.txt -q; python -m uvicorn backend.api.app:create_app --factory --host 0.0.0.0 --port 8000 --reload"
) -WindowStyle Normal

Write-Host "  Backend starting at http://localhost:8000" -ForegroundColor Green
Start-Sleep -Seconds 3

# ─── Frontend ─────────────────────────────────────────────────────────────────
Write-Host ""
Write-Host "[2/2] Starting frontend (Vite on :3000)..." -ForegroundColor Yellow

$frontendDir = Join-Path $repoRoot "frontend"

Start-Process powershell -ArgumentList @(
    "-NoExit",
    "-Command",
    "Set-Location '$frontendDir'; npm install; npm run dev"
) -WindowStyle Normal

Write-Host "  Dashboard at http://localhost:3000" -ForegroundColor Green
Write-Host ""
Write-Host "=== Both services starting. Open http://localhost:3000 in your browser. ===" -ForegroundColor Cyan

