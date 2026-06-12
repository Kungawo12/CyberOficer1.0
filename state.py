"""
Shared application state — thread-safe store used by tray, server, and agents.
"""

import threading
import datetime
import json
from pathlib import Path
from tools.paths import data_path

_lock = threading.Lock()

app_state = {
    "status":       "Initialising...",
    "threat_count": 0,
    "last_scan":    "Not yet run",
    "vpn_active":   False,
    "shield_active": False,
    "scanning":     False,
    "threats":      [],       # list of active threat dicts (live machine threats)
    "resolved":     [],       # list of resolved threat dicts
    "code_review":  None,     # latest code review (kept SEPARATE from threats)
    "osi":          None,     # latest OSI 7-layer self-assessment (kept SEPARATE from threats)
    "synthesis":    None,     # Reasoning Lead — correlated cross-layer story of the last full sweep
    "cloud_metrics": None,    # Grafana Cloud push status {enabled, status, endpoint}
    "siem":         None,     # SIEM forwarding status {events, file, last} (Wazuh audit log)
    "scan_log":     [],       # chronological log of agent actions
    "footprint": {
        "brokers_found":    0,
        "opt_outs_sent":    0,
        "confirmed_removed": 0,
        "last_scan":        None,
    },
    "stats": {
        "emails_scanned":   0,
        "files_scanned":    0,
        "sites_blocked":    0,
        "threats_found":    0,
        "threats_resolved": 0,
    }
}

# WebSocket clients (managed by server.py)
ws_clients = []


def update(key: str, value):
    with _lock:
        app_state[key] = value


def add_threat(threat: dict):
    """Add a new threat to the active list."""
    added = False
    with _lock:
        # Avoid duplicate IDs
        existing_ids = {t.get("id") for t in app_state["threats"]}
        if threat.get("id") not in existing_ids:
            app_state["threats"].insert(0, threat)
            app_state["threat_count"] = len([t for t in app_state["threats"] if t.get("status") == "open"])
            app_state["stats"]["threats_found"] += 1
            added = True
    # Forward to the central SIEM event log (outside the lock to avoid holding it on I/O).
    if added:
        try:
            from tools.siem_tools import forward_threat
            forward_threat(threat)
        except Exception:
            pass
        _persist_threats()   # durable: survive a restart with the pending approval intact


def resolve_threat(threat_id: str, action: str):
    """Mark a threat as resolved and move to history."""
    with _lock:
        for t in app_state["threats"]:
            if t.get("id") == threat_id:
                t["status"]      = action   # "quarantined" | "dismissed"
                t["resolved_at"] = datetime.datetime.now().isoformat()
                app_state["resolved"].insert(0, t)
                app_state["threats"] = [x for x in app_state["threats"] if x.get("id") != threat_id]
                app_state["threat_count"] = len([t for t in app_state["threats"] if t.get("status") == "open"])
                app_state["stats"]["threats_resolved"] += 1
                break
    _persist_threats()   # persist the new resolved/open state (outside the lock)


def log(message: str, level: str = "info", agent: str = "system"):
    """Add a line to the scan log."""
    with _lock:
        entry = {
            "time":    datetime.datetime.now().strftime("%H:%M:%S"),
            "level":   level,    # info | warn | error | action | ok
            "message": message,
            "agent":   agent,
        }
        app_state["scan_log"].insert(0, entry)
        if len(app_state["scan_log"]) > 200:
            app_state["scan_log"] = app_state["scan_log"][:200]


def get_state_snapshot() -> dict:
    """Return a JSON-safe snapshot of current state for the dashboard."""
    with _lock:
        return {
            "status":       app_state["status"],
            "threat_count": app_state["threat_count"],
            "last_scan":    app_state["last_scan"],
            "vpn_active":   app_state["vpn_active"],
            "shield_active": app_state["shield_active"],
            "scanning":     app_state["scanning"],
            "threats":      app_state["threats"][:20],
            "resolved":     app_state["resolved"][:10],
            "code_review":  app_state["code_review"],
            "osi":          app_state["osi"],
            "synthesis":    app_state["synthesis"],
            "cloud_metrics": app_state["cloud_metrics"],
            "siem":         app_state["siem"],
            "scan_log":     app_state["scan_log"][:50],
            "footprint":    app_state["footprint"],
            "stats":        app_state["stats"],
        }


# ── Metrics history (your self-built "Datadog") ─────────────────────────────────
METRICS_FILE = data_path("metrics.json")

def record_metric(record: dict):
    """Append one scan's outcome to the on-disk history, for the trends page."""
    try:
        hist = json.loads(METRICS_FILE.read_text()) if METRICS_FILE.exists() else []
    except Exception:
        hist = []
    hist.append(record)
    hist = hist[-200:]                 # keep the last 200 scans
    try:
        METRICS_FILE.parent.mkdir(parents=True, exist_ok=True)
        METRICS_FILE.write_text(json.dumps(hist))
    except Exception:
        pass

def get_metrics() -> list:
    try:
        return json.loads(METRICS_FILE.read_text()) if METRICS_FILE.exists() else []
    except Exception:
        return []


# ── Durable threats — pending Tier-3 approvals survive a crash/restart ───────────
# This is the "checkpointer" idea borrowed from LangGraph: a paused human-in-the-loop
# decision (a quarantine/delete/fix waiting for your click) must not be lost if the app
# restarts. We persist threats to disk, ENCRYPTED at rest (privacy boundary #6), and
# reload them on startup. Best-effort: persistence must never break a scan.
THREATS_FILE = data_path("threats.enc")


def _persist_threats():
    """Snapshot open + recent resolved threats to encrypted disk (called after changes)."""
    try:
        from tools import vault
        payload = json.dumps({"threats":  app_state["threats"],
                              "resolved": app_state["resolved"][:50]}, default=str)
        vault.write_encrypted(THREATS_FILE, payload)
    except Exception:
        pass


def load_persisted_threats():
    """Reload persisted threats at startup so nothing pending is lost across restarts."""
    try:
        from tools import vault
        if not THREATS_FILE.exists():
            return
        data = json.loads(vault.read_encrypted(THREATS_FILE))
        with _lock:
            app_state["threats"]  = data.get("threats", [])
            app_state["resolved"] = data.get("resolved", [])
            app_state["threat_count"] = len([t for t in app_state["threats"] if t.get("status") == "open"])
    except Exception:
        pass
