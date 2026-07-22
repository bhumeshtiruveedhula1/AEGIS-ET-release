import sys
import uuid
import requests
from datetime import datetime, timezone

# Usage: python attack.py <BASE_URL> <SCENARIO>
# SCENARIO options: hospital | insider | dc   (default: hospital)

BASE = sys.argv[1].rstrip("/") if len(sys.argv) > 1 else "http://192.168.0.106:8000"
SCENARIO = sys.argv[2] if len(sys.argv) > 2 else "hospital"
INGEST_URL = BASE + "/api/v1/ingest/"

print("Target API :", INGEST_URL)
print("Scenario   :", SCENARIO)

# -- Confirmed WARM entities (obs >= 50, rule-scan eligible) -----------------
# hospital -> svc-db::hospital-server-01   (obs=128, IT, Lateral Movement/Exfil)
# insider  -> svc-iis::hospital-server-01  (obs=143, IT, bytes_out exfil signal)
# dc       -> system::dc-01                (obs=300, IT, Credential Access/Priv Esc)

def build_hospital_events(host, user):
    return [
        {
            "event_type": "authentication", "source": "windows",
            "host": host, "user": user,
            "action": "logon_success", "result": "success",
            "resource": host, "synthetic": True,
        },
        *[
            {
                "event_type": "network", "source": "windows",
                "host": host, "user": user,
                "action": "smb_connect", "result": "success",
                "src_ip": "10.0.0.99", "dst_ip": "172.20.1.10",
                "port": 445, "protocol": "smb", "synthetic": True,
            }
            for _ in range(5)
        ],
        *[
            {
                "event_type": "file", "source": "windows",
                "host": host, "user": user,
                "action": "file_copy", "result": "success",
                "resource": f"\\\\{host}\\ADMIN$", "synthetic": True,
            }
            for _ in range(3)
        ],
    ]


def build_insider_events(host, user):
    return [
        {
            "event_type": "authentication", "source": "windows",
            "host": host, "user": user,
            "action": "logon_success", "result": "success",
            "resource": host, "synthetic": True,
        },
        *[
            {
                "event_type": "network", "source": "windows",
                "host": host, "user": user,
                "action": "smb_connect", "result": "success",
                "src_ip": "172.20.1.10", "dst_ip": "198.51.100.5",
                "port": 445, "protocol": "smb", "bytes_out": 95000000,
                "synthetic": True,
            }
            for _ in range(4)
        ],
    ]


def build_dc_events(host, user):
    return [
        {
            "event_type": "authentication", "source": "windows",
            "host": host, "user": user,
            "action": "logon_failure", "result": "failure",
            "resource": host, "synthetic": True,
        }
        for _ in range(8)
    ] + [
        {
            "event_type": "authentication", "source": "windows",
            "host": host, "user": user,
            "action": "privilege_escalation", "result": "success",
            "resource": "HKLM\\System\\CurrentControlSet",
            "synthetic": True,
        }
        for _ in range(2)
    ]


SCENARIOS = {
    "hospital": ("hospital-server-01", "svc-db", build_hospital_events),
    "insider":  ("hospital-server-01", "svc-iis", build_insider_events),
    "dc":       ("dc-01", "system", build_dc_events),
}

if SCENARIO not in SCENARIOS:
    print(f"Unknown scenario '{SCENARIO}'. Choose from: {list(SCENARIOS.keys())}")
    sys.exit(1)

TARGET_HOST, ATTACKER_USER, builder = SCENARIOS[SCENARIO]
print(f"Entity     : {ATTACKER_USER}::{TARGET_HOST}")

events = builder(TARGET_HOST, ATTACKER_USER)

fired = 0
for i, ev in enumerate(events, 1):
    ev["timestamp"] = datetime.now(timezone.utc).isoformat()
    ev["event_id"] = str(uuid.uuid4())

    try:
        r = requests.post(INGEST_URL, json=ev, timeout=15)
        d = r.json()
    except requests.exceptions.RequestException as e:
        print(f"ev{i:02d} {ev['action']:<20} FAILED: {e}")
        continue

    ok = d.get("alert_fired", False)
    if ok:
        fired += 1

    print(
        f"ev{i:02d} "
        f"{ev['action']:<20} "
        f"fired={ok} "
        f"technique={d.get('mitre_technique')} "
        f"latency={d.get('total_latency_ms')}ms"
    )

print(f"\nTotal fired: {fired}/{len(events)}")
