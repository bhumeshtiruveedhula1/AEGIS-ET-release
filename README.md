# AEGIS-ET â€” AI-Powered Cyber Threat Detection Platform

> **Economic Times Hackathon 2026 Submission**

AEGIS-ET is a real-time behavioural anomaly detection system for hybrid IT/OT environments.  
It combines Isolation Forest anomaly scoring, MITRE ATT&CK kill-chain correlation, and an interactive SOC dashboard to detect lateral movement, privilege escalation, and data exfiltration in hospital/industrial networks.

---

## âš¡ Quickest Way to Run (Docker â€” recommended)

> **Prerequisites:** Docker Desktop installed and running. That's it.

```bash
git clone https://github.com/bhumeshtiruveedhula1/AEGIS-ET-release.git
cd AEGIS-ET-release/backend

# Copy env config (one time only)
cp .env.example .env          # Mac/Linux
# Windows: Copy-Item .env.example .env

# Start everything â€” backend + all digital twin nodes
docker compose -f docker/docker-compose.yml up --build
```

Backend API is live at **http://localhost:8000**  
Health check: `curl http://localhost:8000/health` â†’ `{"status":"healthy"}`

Then open a second terminal and start the dashboard:

```bash
cd AEGIS-ET-release/frontend
npm install
npm run dev
```

Dashboard: **http://localhost:3000**

---

## ðŸš€ Fire a Live Attack (Demo)

```bash
# From the repo root â€” after backend is running:
python backend/scripts/attack.py http://127.0.0.1:8000 hospital   # Lateral movement + exfil
python backend/scripts/attack.py http://127.0.0.1:8000 insider    # Insider threat (bytes_out)
python backend/scripts/attack.py http://127.0.0.1:8000 dc         # Brute force + priv escalation
```

Watch alerts appear on the dashboard in real time (~2 seconds). Click any alert row to see the SHAP explanation panel.

---

## ðŸ› ï¸ Alternative: Run Without Docker (manual)

> **Prerequisites:** Python 3.11+, Node.js 18+

**Terminal 1 â€” Backend:**
```bash
cd backend
cp .env.example .env          # Mac/Linux
# Windows: Copy-Item .env.example .env

pip install -r requirements.txt
python -m uvicorn backend.api.app:create_app --factory --host 0.0.0.0 --port 8000 --reload
```

**Terminal 2 â€” Frontend:**
```bash
cd frontend
npm install
npm run dev
```

**Terminal 3 â€” Attack:**
```bash
python backend/scripts/attack.py http://127.0.0.1:8000 hospital
```

---

## ðŸ“ Repository Structure

```
AEGIS-ET/
â”œâ”€â”€ backend/              FastAPI detection engine
â”‚   â”œâ”€â”€ backend/          Source â€” ingest, features, detection, MITRE, context, graph, orchestrator
â”‚   â”œâ”€â”€ data/baseline/    Warm entity profiles (56 entities, pre-trained)
â”‚   â”œâ”€â”€ models/           Trained Isolation Forest model + calibrator (.pkl)
â”‚   â”œâ”€â”€ scripts/attack.py Demo attack replay script (3 scenarios)
â”‚   â””â”€â”€ docker/           docker-compose.yml + Dockerfiles for all services
â”œâ”€â”€ frontend/             Vite + Vanilla JS SOC dashboard
â”‚   â”œâ”€â”€ dashboard.html    Main dashboard (ALERT_TELEMETRY_FEED + SHAP + MITRE graph)
â”‚   â””â”€â”€ src/              CSS + JS modules
â”œâ”€â”€ ml-lab/               Training, calibration, evaluation (model already bundled â€” optional)
â”œâ”€â”€ docs/                 Demo script, architecture notes
â”œâ”€â”€ run-dev.ps1           Windows one-shot startup
â””â”€â”€ run-dev.sh            Mac/Linux one-shot startup
```

---

## ðŸ” What Judges Will See

| Step | What Happens |
|---|---|
| `docker compose up` | 5 containers start: API + 4 Digital Twin nodes (hospital, DC, OT, attacker) |
| `npm run dev` | SOC dashboard opens at localhost:3000 â€” empty alert feed, green status |
| `attack.py hospital` | 9 events fired â†’ 9 alerts detected (T1078 â†’ T1021.002 â†’ T1041) |
| Dashboard click | SHAP panel shows feature attribution for that specific alert |
| `attack.py dc` | 10 events â†’ 10 alerts (T1110 brute force â†’ T1078 priv esc) |

---

## ðŸ“Š Key Metrics (from evaluation run `run-20260720T055156-335b1d`)

| Metric | Value |
|---|---|
| Mean Time to Detect (MTTD) | **~150â€“320 ms** |
| False Positive Rate | **0.0%** (12 scenarios, 2400 normal events) |
| Detection Rate | **9/9 hospital**, **10/10 DC** |
| Model | Isolation Forest (100 trees, isotonic calibration) |

---

## ðŸ§  Architecture

```
â”Œâ”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”
â”‚  Digital Twin (Docker)                                   â”‚
â”‚  hospital-server Â· domain-controller Â· ot-node Â· attackerâ”‚
â””â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”¬â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”˜
                       â”‚ events â†’ POST /api/v1/ingest/
â”Œâ”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â–¼â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”
â”‚  Backend (FastAPI)                                       â”‚
â”‚  Ingest â†’ Features (8 extractors) â†’ Isolation Forest    â”‚
â”‚  â†’ MITRE ATT&CK Mapper â†’ Attack Graph â†’ Orchestrator    â”‚
â””â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”¬â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”˜
                       â”‚ polling /api/v1/dashboard/
â”Œâ”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â–¼â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”
â”‚  Frontend (Vite)                                         â”‚
â”‚  ALERT_TELEMETRY_FEED Â· SHAP Panel Â· MITRE Graph        â”‚
â””â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”˜
```

---

## ðŸ”§ Troubleshooting

| Problem | Fix |
|---|---|
| `exec /app/entrypoint.sh: no such file` | Ensure `.gitattributes` is present â€” it enforces LF line endings. Re-clone if needed. |
| Dashboard shows "API Error" | Backend not running or wrong port â€” confirm `http://localhost:8000/health` returns 200 |
| `No alerts after attack` | Entity might be cold-start â€” use `svc-db`, `svc-iis`, or `system` (all warm, obs>100) |
| `pip install` fails | Use Python 3.11 exactly â€” some ML packages (shap, scikit-learn) have 3.12 issues |
| `npm run dev` fails | Run `npm install` first from the `frontend/` directory |
| Docker `port already in use` | Stop other services on ports 8000, 3000, 9001â€“9003 |

---

## ðŸ“– Detailed Demo Walkthrough

See [docs/demo_script.md](docs/demo_script.md) for a step-by-step judge walkthrough with expected outputs.

---

Built for the **Economic Times Hackathon 2026**.
