"""
SIEM forwarding — write CyberOfficer's security events to a central, Wazuh-compatible
event log. This is the "somebody has to SEE it" piece: instead of one machine emailing
itself, every detection + every Tier-3 approval is written as a structured JSON event
that a Wazuh agent can tail and forward to a central SIEM.

HOW IT CONNECTS TO WAZUH (when you stand one up — cloud or local):
  Point the Wazuh agent at this file in its ossec.conf:
      <localfile>
        <log_format>json</log_format>
        <location>.../data/siem/cyberofficer_events.json</location>
      </localfile>
  Wazuh then reads each JSON line, runs its rules, and shows them centrally.

Until then, this file IS your audit trail / traceability log (a SOC 2 artifact) —
useful on its own, and the integration point for Wazuh later.

PRIVACY (boundary #6): only summaries/verdicts are written — title, severity, category,
recommended action. Never raw email bodies, file contents, or anything sensitive.
"""
import json
import socket
import getpass
import datetime
import threading
from pathlib import Path
from tools.paths import data_dir

SIEM_DIR = data_dir() / "siem"
SIEM_LOG = SIEM_DIR / "cyberofficer_events.json"   # JSONL: one JSON event per line
_lock = threading.Lock()

_HOST = socket.gethostname()
try:
    _USER = getpass.getuser()
except Exception:
    _USER = "user"


def _write(event: dict):
    """Append one event as a JSON line, and update the dashboard counter."""
    try:
        SIEM_DIR.mkdir(parents=True, exist_ok=True)
        line = json.dumps(event, default=str)
        with _lock:
            with open(SIEM_LOG, "a") as f:
                f.write(line + "\n")
        _bump_state()
    except Exception:
        pass   # SIEM logging must never break a scan


def _bump_state():
    """Reflect the running count in shared state (lazy import avoids a cycle)."""
    try:
        import state
        prev = (state.app_state.get("siem") or {}).get("events", 0)
        state.app_state["siem"] = {
            "events": prev + 1,
            "file": str(SIEM_LOG),
            "last": datetime.datetime.now().strftime("%H:%M:%S"),
        }
    except Exception:
        pass


def forward_threat(threat: dict):
    """Forward one detected threat to the SIEM event log (Wazuh-compatible JSON)."""
    _write({
        "timestamp":          datetime.datetime.now().isoformat(),
        "integration":        "cyberofficer",
        "event_type":         threat.get("category", "security"),
        "agent":              threat.get("agent", "unknown"),
        "severity":           threat.get("severity", "info"),
        "title":              str(threat.get("title", ""))[:200],
        "detail":             str(threat.get("detail", ""))[:500],
        "tier":               3 if threat.get("actionable") else 2,
        "approval_status":    threat.get("status", "open"),
        "recommended_action": threat.get("fix_action", "") or "",
        "host": _HOST, "user": _USER,
    })


def log_approval(threat: dict, action: str):
    """
    Forward a Tier-3 decision (the audit trail). When the user approves/dismisses an
    action, that human decision is recorded — the traceability an auditor asks for.
    """
    _write({
        "timestamp":       datetime.datetime.now().isoformat(),
        "integration":     "cyberofficer",
        "event_type":      "approval",
        "agent":           threat.get("agent", "user"),
        "severity":        "info",
        "title":           f"User {action}: {str(threat.get('title', ''))[:160]}",
        "tier":            3,
        "approval_status": action,
        "approver":        _USER,
        "host": _HOST, "user": _USER,
    })


def log_system(title: str, severity: str = "info"):
    """Forward a system/lifecycle event (e.g. startup) — also makes the audit log visibly active."""
    _write({
        "timestamp":   datetime.datetime.now().isoformat(),
        "integration": "cyberofficer",
        "event_type":  "system",
        "agent":       "system",
        "severity":    severity,
        "title":       str(title)[:200],
        "host": _HOST, "user": _USER,
    })


def siem_status() -> dict:
    """Read the audit log size (events forwarded so far)."""
    n = 0
    try:
        if SIEM_LOG.exists():
            with open(SIEM_LOG) as f:
                n = sum(1 for _ in f)
    except Exception:
        pass
    return {"events": n, "file": str(SIEM_LOG)}
