# AEGIS-ET Demo Script
### Judge Walkthrough — End-to-End Detection Demo

**Estimated time:** 5-8 minutes  
**What you will see:** A live lateral-movement + exfiltration attack detected in real time, with MITRE ATT&CK attribution and SHAP explanation.

---

## Prerequisites

```bash
git clone https://github.com/bhumeshtiruveedhula1/AEGIS-ET-release.git
cd AEGIS-ET-release
```

---

## Step 1 — Start the Backend (Terminal 1)

```bash
cd backend
cp .env.example .env        # Mac/Linux
# Windows: Copy-Item .env.example .env

pip install -r requirements.txt
python -m uvicorn backend.api.app:create_app --factory --host 0.0.0.0 --port 8000 --reload
```

**Expected:** `Application startup complete` logged. API live at `http://localhost:8000`  
**Health check:** `curl http://localhost:8000/health` → `{"status":"healthy"}`

---

## Step 2 — Start the Frontend (Terminal 2)

```bash
cd frontend
npm install
npm run dev
```

**Expected:** Vite prints `Local: http://localhost:3000`  
Open `http://localhost:3000` in browser.

**What you see:** AEGIS-ET SOC dashboard — empty alert feed, green platform status.

---

## Step 3 — Fire the Attack Replay (Terminal 3)

```bash
cd backend
python scripts/attack.py
```

**What the script fires:**
| Phase | Events | MITRE Technique |
|-------|--------|-----------------|
| 1 | `logon_success` on `svc-db@hospital-server-01` | T1078 — Valid Accounts |
| 2 | 4× `smb_connect` to domain controller | T1021.002 — SMB/Windows Admin Shares |
| 3 | 3× `file_copy` with 95 MB bytes_out | T1041 — Exfiltration Over C2 Channel |

**Expected terminal output:**
```
Phase 1: Credential Access (T1078)
  [ALERT] logon_success (initial access)   tech=T1078   mttd=342ms
Phase 2: Lateral Movement via SMB (T1021.002)
  [ALERT] smb_connect #1                   tech=T1021.002  mttd=325ms
  [ALERT] smb_connect #2                   tech=T1021.002  mttd=319ms
...
Phase 3: Data Exfiltration (T1041)
  [ALERT] file_copy #1 (95MB)              tech=T1041   mttd=354ms
```

---

## Step 4 — Watch the Dashboard

### ALERT_TELEMETRY_FEED (left panel)
- Alerts appear within **~2 seconds** of firing (auto-refresh interval)
- Each row shows: entity, host, severity badge (CRITICAL/HIGH), MITRE technique, timestamp

**Click any alert row** to populate the right-side panels.

### SHAP_EXPLAINABILITY_MODEL (right panel, on click)
Shows the top features that drove this specific alert:
- `anomaly_score_bar` — overall anomaly magnitude
- `mitre_confidence_bar` — how strongly it matched the MITRE technique
- Entity ID, host, technique ID, confidence score

### MITRE ATT&CK Graph (right panel)
- Nodes: tactics/techniques triggered
- Edges: kill-chain correlation
- Expected nodes for full replay: `Initial Access → Lateral Movement → Exfiltration`

---

## Step 5 — Key Metrics (from evaluation run `run-20260720T055156-335b1d`)

| Metric | Value |
|--------|-------|
| Mean MTTD (Detection-to-Alert) | **~330ms** |
| False Positive Rate | **0.0%** (12 scenarios, 0/2400 FPs) |
| Kill-chain detection accuracy | **PASS** (all criteria) |
| Model | Isolation Forest (100 trees, isotonic calibration) |
| Threshold evaluation | **PASS** — all per-entity and cold-start criteria met |

---

## Troubleshooting

| Problem | Fix |
|---------|-----|
| `ModuleNotFoundError: backend` | Run uvicorn from `backend/` directory |
| Dashboard shows "API error" | Confirm backend is on port 8000; check CORS in `.env` |
| No alerts after attack | Entity may be cold-start (<30 obs) — use `svc-db` user only |
| `npm run dev` fails | Run `npm install` first from `frontend/` directory |

---

## Clean Reset (before re-demo)

To clear old alerts without losing entity baselines:

```bash
# From backend/ directory:
Remove-Item -Recurse -Force data\context\*       # Windows
Remove-Item -Recurse -Force data\orchestrator\*
# rm -rf data/context/* data/orchestrator/*      # Linux/Mac
```
