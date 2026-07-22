# AEGIS-ET — AI-Powered Cybersecurity Threat Detection Platform

> Economic Times Hackathon Submission

AEGIS-ET is a real-time, behavioural anomaly detection system for hybrid IT/OT environments. It combines Isolation Forest anomaly scoring, MITRE ATT&CK kill-chain correlation, and an interactive SOC dashboard to detect lateral movement, privilege escalation, and data exfiltration in hospital/industrial networks.

---

## Architecture

```
frontend/          Vite + Vanilla JS dashboard — polls backend for live alerts
backend/           FastAPI detection engine (8 modules: ingest, features, detection, MITRE, context, graph, orchestrator, dashboard)
ml-lab/            Isolation Forest training, isotonic calibration, SHAP explainability, threshold evaluation
```

## Quick Start (5 minutes)

### Prerequisites
- Python 3.11+
- Node.js 18+

### 1 — Backend

```bash
cd backend
cp .env.example .env          # Windows: Copy-Item .env.example .env
pip install -r requirements.txt
python -m uvicorn backend.api.app:create_app --factory --host 0.0.0.0 --port 8000 --reload
```

### 2 — Frontend

```bash
cd frontend
npm install
npm run dev                   # Opens http://localhost:3000
```

### 3 — Fire a test attack (demo)

```bash
# From the backend directory:
python scripts/attack.py http://127.0.0.1:8000
```

### 4 — ML Lab (evaluation only — model already bundled in backend/models/)

```bash
cd ml-lab
pip install -r requirements.txt   # or: uv pip install -r requirements.txt
python e2e_pipeline_verification.py
```

---

## Key Features

| Feature | Description |
|---|---|
| Behavioural baseline | Per-entity statistical profiles (IT + OT) |
| Anomaly detection | Isolation Forest with isotonic probability calibration |
| Kill-chain correlation | MITRE ATT&CK technique mapping + chain detection |
| SHAP explainability | Per-alert feature attribution |
| Live dashboard | ALERT_TELEMETRY_FEED + SHAP panel + MITRE graph |
| Synthetic attack replay | Configurable attack scripts for demo |

---

## Repository Structure

```
AEGIS-ET/
├── backend/       FastAPI + detection engine + models/
├── frontend/      Vite dashboard (HTML/CSS/JS)
├── ml-lab/        Training, evaluation, calibration
├── docs/          Architecture docs, ML lab guide
├── assets/        Logo and branding
└── run-dev.ps1    Windows one-shot startup script
```

---

## Team

Built for the Economic Times Hackathon 2026.

