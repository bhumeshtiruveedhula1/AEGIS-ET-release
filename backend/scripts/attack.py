#!/usr/bin/env python3
"""
AEGIS-ET Attack Replay Script
==============================
Fires a realistic lateral-movement + data-exfiltration kill chain against
the backend for demo/evaluation purposes. Run AFTER starting the backend.

Usage:
    python scripts/attack.py                    # targets http://127.0.0.1:8000
    python scripts/attack.py http://host:8000   # custom host
"""
import sys, uuid, time, requests
from datetime import datetime, timezone

BASE = sys.argv[1].rstrip("/") if len(sys.argv) > 1 else "http://127.0.0.1:8000"
INGEST = BASE + "/api/v1/ingest/"

HOST = "hospital-server-01"
USER = "svc-db"   # warm entity (obs=128+)
NOW  = datetime.now(timezone.utc).isoformat()
RUN_ID = str(uuid.uuid4())[:8]

print(f"AEGIS-ET Attack Replay  (run-id={RUN_ID})")
print(f"Target: {INGEST}")
print()

def send(ev: dict, label: str) -> dict:
    ev.setdefault("timestamp", datetime.now(timezone.utc).isoformat())
    ev.setdefault("event_id", str(uuid.uuid4()))
    ev.setdefault("synthetic", True)
    r = requests.post(INGEST, json=ev, timeout=15)
    d = r.json()
    fired  = d.get("alert_fired", False)
    tech   = d.get("mitre_technique") or "—"
    mttd   = d.get("total_latency_ms") or "—"
    status = "ALERT" if fired else "miss "
    print(f"  [{status}] {label:<45}  tech={tech}  mttd={mttd}ms")
    return d

print("Phase 1: Credential Access (T1078)")
send(dict(event_type="authentication", host=HOST, user=USER, source="windows",
          action="logon_success", result="success"), "logon_success (initial access)")

print()
print("Phase 2: Lateral Movement via SMB (T1021.002)")
for i in range(4):
    send(dict(event_type="network", host=HOST, user=USER, source="windows",
              action="smb_connect", result="success", dst_ip="172.20.1.20",
              port=445, protocol="smb"), f"smb_connect #{i+1}")
    time.sleep(0.3)

print()
print("Phase 3: Data Exfiltration (T1041)")
for i in range(3):
    send(dict(event_type="file", host=HOST, user=USER, source="windows",
              action="file_copy", result="success",
              resource=f"\\\\hospital-server-01\\ADMIN$\\file_{i}.dat",
              bytes_out=95_000_000), f"file_copy #{i+1} (95MB)")
    time.sleep(0.3)

print()
print("Done. Check http://localhost:3000 dashboard for alerts.")
