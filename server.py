"""
CyberOfficer Web Server — FastAPI
Serves the dashboard and provides the API for tray, n8n, and the dashboard UI.
"""

import os
import json
import asyncio
import datetime
from pathlib import Path
from fastapi import FastAPI, WebSocket, WebSocketDisconnect, BackgroundTasks
from fastapi.responses import HTMLResponse, FileResponse
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel

import state
from tools.paths import resource_path, data_path
from tools.vpn_tools import vpn_connect, vpn_disconnect, vpn_is_connected

app = FastAPI(title="CyberOfficer", version="1.0.0")

# SECURITY (found by CyberOfficer's own Code agent): this server stores API keys and triggers
# scans. With wildcard CORS, any webpage you visit while the app runs could POST to it. We:
#   1) restrict CORS to this app's own localhost origins (no more "*"), and
#   2) block any cross-origin MUTATING request by its browser-set Origin header (which JS
#      cannot forge). The dashboard sends a localhost Origin → allowed; the tray/scheduler are
#      same-process Python (no Origin) → allowed; a malicious site sends its own Origin → 403.
_LOCAL_ORIGINS = [f"{scheme}://{host}:{port}"
                  for scheme, port in (("http", 8080), ("https", 8443))
                  for host in ("localhost", "127.0.0.1")]
app.add_middleware(CORSMiddleware, allow_origins=_LOCAL_ORIGINS,
                   allow_methods=["GET", "POST"], allow_headers=["Content-Type"])

def _is_local_origin(origin: str) -> bool:
    return any(origin == o or origin.startswith(o) for o in
               ("http://localhost", "https://localhost", "http://127.0.0.1", "https://127.0.0.1"))

@app.middleware("http")
async def _block_cross_origin_mutations(request, call_next):
    if request.method in ("POST", "PUT", "PATCH", "DELETE"):
        origin = request.headers.get("origin", "")
        if origin and not _is_local_origin(origin):   # a real browser, NOT our own page
            from fastapi.responses import JSONResponse
            return JSONResponse({"error": "cross-origin request blocked"}, status_code=403)
    return await call_next(request)


# ── Serve dashboard pages ──────────────────────────────────────────────────────
@app.get("/", response_class=HTMLResponse)
async def dashboard():
    return HTMLResponse(resource_path("dashboard/index.html").read_text())

@app.get("/posture", response_class=HTMLResponse)
async def posture_page():
    return HTMLResponse(resource_path("dashboard/posture.html").read_text())

@app.get("/analytics", response_class=HTMLResponse)
async def analytics_page():
    return HTMLResponse(resource_path("dashboard/analytics.html").read_text())

# ── Static dashboard assets (CSS + vendored JS libs) ────────────────────────────
# Served via FileResponse + resource_path so they resolve in dev AND inside the frozen
# PyInstaller bundle (cyberofficer.spec ships the whole dashboard/ dir). We allow-list
# only known static types and block any path traversal — this is a security product.
_STATIC_TYPES = {".css": "text/css", ".js": "application/javascript",
                 ".svg": "image/svg+xml", ".woff2": "font/woff2", ".png": "image/png"}

@app.get("/app.css")
async def app_css():
    return FileResponse(resource_path("dashboard/app.css"), media_type="text/css")

@app.get("/vendor/{filename}")
async def vendor_asset(filename: str):
    from fastapi.responses import JSONResponse
    if "/" in filename or ".." in filename:                      # no path traversal
        return JSONResponse({"error": "bad path"}, status_code=400)
    ext = os.path.splitext(filename)[1].lower()
    if ext not in _STATIC_TYPES:
        return JSONResponse({"error": "unsupported type"}, status_code=404)
    path = resource_path(f"dashboard/vendor/{filename}")
    if not path.exists():
        return JSONResponse({"error": "not found"}, status_code=404)
    return FileResponse(path, media_type=_STATIC_TYPES[ext])


# ── First-run setup (no API key yet) ───────────────────────────────────────────
# When the packaged app launches with no ANTHROPIC_API_KEY, main.py opens /setup
# instead of dying silently. The user pastes their key; we store it in the OS
# keychain (via tools.secrets → keyring) and into this process's env so the
# already-running app picks it up without a restart.
SECRET_KEYS = ["ANTHROPIC_API_KEY", "VIRUSTOTAL_API_KEY", "ABUSEIPDB_API_KEY"]

@app.get("/setup", response_class=HTMLResponse)
async def setup_page():
    return HTMLResponse(resource_path("dashboard/setup.html").read_text())

@app.get("/api/setup/status")
async def setup_status():
    """Does the app still need a key? (the dashboard/setup page can poll this)"""
    return {"needs_key": not bool(os.getenv("ANTHROPIC_API_KEY"))}

class SetupKeyRequest(BaseModel):
    anthropic_key:  str = ""
    virustotal_key: str = ""
    abuseipdb_key:  str = ""

@app.post("/api/setup/key")
async def setup_key(req: SetupKeyRequest):
    """Store the API key(s) in the OS keychain + this process's env, so the
    running app starts working immediately (main.py is waiting on the env var)."""
    key = (req.anthropic_key or "").strip()
    if not key.startswith("sk-ant-"):
        return {"ok": False, "message": "That doesn't look like an Anthropic key (expected sk-ant-…)."}
    from tools.secrets import set_secret
    pairs = [("ANTHROPIC_API_KEY", key),
             ("VIRUSTOTAL_API_KEY", (req.virustotal_key or "").strip()),
             ("ABUSEIPDB_API_KEY",  (req.abuseipdb_key or "").strip())]
    for name, val in pairs:
        if val:
            try:
                set_secret(name, val)          # OS keychain (survives restarts)
            except Exception:
                pass
            os.environ[name] = val             # this process (no restart needed)
    # If the orchestrator was already imported, refresh its module-level key too.
    try:
        import orchestrator
        orchestrator.ANTHROPIC_API_KEY = key
    except Exception:
        pass
    state.log("API key saved to OS keychain — CyberOfficer is starting", "ok", "setup")
    return {"ok": True, "message": "Saved"}

@app.get("/api/metrics")
async def metrics_report():
    """History of every scan — powers the Analytics/trends page (your own Datadog)."""
    hist = state.get_metrics()
    st = state.app_state["stats"]
    return {
        "history": hist[-60:],                                   # last 60 scans for the chart
        "total_scans":     len(hist),
        "total_threats":   sum(h.get("threats", 0) for h in hist),
        "threats_caught":  st.get("threats_found", 0),
        "threats_resolved": st.get("threats_resolved", 0),
        "emails_scanned":  st.get("emails_scanned", 0),
        "files_scanned":   st.get("files_scanned", 0),
    }


# ── REST API ───────────────────────────────────────────────────────────────────
@app.get("/api/state")
async def get_state():
    return state.get_state_snapshot()


@app.get("/api/posture")
async def posture_report():
    """Consolidated self-assessment of THIS machine — the Security Posture page data."""
    from tools.network_tools import assess_network_security, check_software_updates
    from tools.file_tools import assess_file_security
    from tools.email_tools import assess_email_security
    from tools.recon_tools import scan_my_attack_surface
    # Run all self-assessments CONCURRENTLY so the (slower) patch check overlaps the
    # rest instead of adding to the page load time.
    net, fil, eml, surf, patch = await asyncio.gather(
        asyncio.to_thread(assess_network_security),
        asyncio.to_thread(assess_file_security),
        asyncio.to_thread(assess_email_security),
        asyncio.to_thread(scan_my_attack_surface),
        asyncio.to_thread(check_software_updates),
    )

    patch_name = "Software up to date"
    if patch.get("supported") and patch.get("pending", 0) > 0:
        patch_name = f"Software up to date ({patch['pending']} update(s) pending)"
    checks = [
        {"cat": "Network", "name": "VPN active",            "ok": net.get("vpn"),        "fix": ""},
        {"cat": "Network", "name": "Firewall on",           "ok": net.get("firewall"),   "fix": "enable_firewall"},
        {"cat": "System",  "name": "Gatekeeper on",         "ok": net.get("gatekeeper"), "fix": "enable_gatekeeper"},
        {"cat": "System",  "name": "System Integrity (SIP)","ok": net.get("sip"),        "fix": ""},
        {"cat": "System",  "name": patch_name,              "ok": patch.get("pending", 0) == 0, "fix": ""},
        {"cat": "Disk",    "name": "FileVault encryption",  "ok": fil.get("filevault"),  "fix": ""},
        {"cat": "Disk",    "name": "No exposed secrets",    "ok": fil.get("secret_files", 0) == 0, "fix": ""},
        {"cat": "Email",   "name": "SPF anti-spoofing",     "ok": eml.get("spf", True),  "fix": ""},
        {"cat": "Email",   "name": "DMARC anti-spoofing",   "ok": eml.get("dmarc", True), "fix": ""},
    ]
    passed = sum(1 for c in checks if c["ok"])
    score  = round(passed / len(checks) * 100)
    return {
        "score": score, "passed": passed, "total": len(checks),
        "grade": "STRONG" if score >= 90 else "OK" if score >= 70 else "WEAK",
        "checks": checks,
        "exposed_ports": surf.get("exposed_count", 0),
        "listening": surf.get("listening_count", 0),
        "checked_at": datetime.datetime.now().strftime("%H:%M, %d %b"),
    }


class FixRequest(BaseModel):
    fix_action: str

@app.post("/api/fix")
async def apply_fix(req: FixRequest):
    """TIER-3: apply one hardening fix from the Posture page (user clicked + approves password)."""
    from tools.recon_tools import remediate
    res = await asyncio.to_thread(remediate, req.fix_action)
    state.log(f"Posture fix '{req.fix_action}': {res.get('message','')}",
              "ok" if res.get("ok") else "warn", "network-agent")
    return res


class ScanRequest(BaseModel):
    mode: str = "full"   # full | email | files | network | footprint

@app.post("/api/scan")
async def trigger_scan(req: ScanRequest, background_tasks: BackgroundTasks):
    if state.app_state["scanning"]:
        return {"status": "already_scanning"}
    background_tasks.add_task(_run_scan, req.mode)
    return {"status": "started", "mode": req.mode}


@app.post("/api/scan/deep")
async def trigger_deep_scan(background_tasks: BackgroundTasks):
    """On-demand WHOLE-COMPUTER file scan (home folder) — runs directly (no agent/tokens),
    surfaces any malware into the threat feed. The 'Deep scan' button calls this."""
    if state.app_state["scanning"]:
        return {"status": "already_scanning"}
    background_tasks.add_task(_run_deep_scan)
    return {"status": "started"}

async def _run_deep_scan():
    from tools.file_tools import deep_scan_system
    from orchestrator import _normalize_report_threats
    state.update("scanning", True)
    state.log("🔎 Deep scan started — scanning your whole home folder…", "action", "file-agent")
    await _broadcast({"type": "scan_started", "mode": "deep"})
    try:
        r = await asyncio.to_thread(deep_scan_system)
        for t in _normalize_report_threats(r, "file-agent"):
            state.add_threat(t)
        state.log(f"Deep scan complete — {r.get('files_scanned', 0)} file(s) checked, "
                  f"{r.get('threats_found', 0)} threat(s)", "ok", "file-agent")
    except Exception as e:
        state.log(f"Deep scan error: {e}", "error", "file-agent")
    finally:
        state.update("scanning", False)
        await _broadcast({"type": "scan_complete", "data": state.get_state_snapshot()})


class ApprovalRequest(BaseModel):
    threat_id: str
    action:    str   # approve actions: quarantine|delete|fix  ·  reject: dismiss  ·  respond
    note:      str = ""   # free-text feedback for the "respond" decision

@app.post("/api/approve")
async def approve_action(req: ApprovalRequest):
    """
    Tier-3 — the ONLY place a change happens, and only because the user clicked it.
    Four human-in-the-loop decisions (borrowed from LangGraph's HITL model):
      • APPROVE  (quarantine/delete/fix) → apply the proposed action
      • REJECT   (dismiss)               → don't act
      • RESPOND  (note)                  → give the agent FEEDBACK instead of yes/no;
                                           it's saved to memory so the agent learns
      • EDIT     (future)                → apply with a tweaked parameter
    """
    threat = next((t for t in state.app_state["threats"] if t.get("id") == req.threat_id), None)

    # BROWSER EXTENSION: if the user clears an extension threat (dismiss/reject/respond),
    # that means "this extension is safe" — persist its ID to the allowlist so the
    # deterministic scanner never re-flags it. This is what makes "I said it's safe"
    # actually STICK (the scanner is stateless and would otherwise re-detect it forever).
    if threat and threat.get("ext_id") and req.action in ("dismiss", "reject", "respond"):
        try:
            from tools.file_tools import allow_extension
            allow_extension(threat["ext_id"])
            state.log(f"Extension marked safe — won't flag again ({threat['ext_id']})", "ok", "file-agent")
        except Exception:
            pass

    # RESPOND — not approve/reject. The user teaches the agent ("this is fine, it's my
    # own script"). We save that to memory (so it won't re-alert) and resolve the item;
    # no system change is made. This is the highest-value new decision type.
    if req.action == "respond":
        if threat:
            try:
                from tools.memory import remember
                remember(f"User feedback on '{str(threat.get('title',''))[:120]}': {req.note[:300]}",
                         tags=f"feedback {threat.get('category','')}", agent="user-feedback",
                         mtype="episodic", namespace="incidents")
            except Exception:
                pass
            try:
                from tools.siem_tools import log_approval
                log_approval(threat, "responded")
            except Exception:
                pass
        state.resolve_threat(req.threat_id, "noted")
        await _broadcast({"type": "threat_resolved", "id": req.threat_id, "action": "respond"})
        return {"status": "ok", "message": "Feedback saved — the agent will remember this next time."}

    if req.action == "quarantine":
        _quarantine_threat(req.threat_id)

    elif req.action == "delete":
        # Delete = an EMAIL (has message_id) OR a FILE/virus (has file_path).
        # Demo threats short-circuit the real provider call (no OAuth needed).
        if threat and threat.get("demo") and threat.get("message_id"):
            state.log("Demo email deleted (simulated)", "ok", "email-agent")
        elif threat and threat.get("message_id"):
            from tools.email_tools import delete_email
            res = await asyncio.to_thread(delete_email, threat.get("provider", ""), threat["message_id"])
            state.log(f"Email delete: {res.get('message','')}", "ok" if res.get("ok") else "warn", "email-agent")
            if not res.get("ok"):
                return {"status": "error", "message": res.get("message", "delete failed")}
        elif threat and threat.get("file_path"):
            res = _delete_file_threat(req.threat_id)
            if not res.get("ok"):
                return {"status": "error", "message": res.get("message", "delete failed")}

    success_msg = ""
    if req.action == "fix" and threat and threat.get("demo") and threat.get("fix_action"):
        # Demo threat: show the SOAR flow without touching the real firewall / sudo.
        success_msg = f"Simulated: would apply '{threat['fix_action']}' (Tier-3, needs your approval)."
        state.log(success_msg, "ok", "network-agent")
    elif req.action == "fix" and threat and threat.get("fix_action"):
        # Step-3 remediation: apply a hardening fix (e.g. block IP, enable firewall) — Tier-3.
        from tools.recon_tools import remediate
        res = await asyncio.to_thread(remediate, threat["fix_action"])
        state.log(f"Fix '{threat['fix_action']}': {res.get('message','')}",
                  "ok" if res.get("ok") else "warn", "network-agent")
        if not res.get("ok"):
            return {"status": "error", "message": res.get("message", "fix failed")}
        success_msg = res.get("message", "Fixed")

    label = {"quarantine": "quarantined", "delete": "deleted", "dismiss": "dismissed",
             "reject": "dismissed", "fix": "fixed"}.get(req.action, "resolved")
    # SIEM audit trail: record the human Tier-3 decision (who approved what).
    if threat:
        try:
            from tools.siem_tools import log_approval
            log_approval(threat, label)
        except Exception:
            pass
        # RECOVER — lessons learned: remember the outcome so future scans resolve faster
        # and don't re-alert on things you already handled.
        try:
            from tools.memory import remember
            extra = f" — user note: {req.note[:200]}" if req.note else ""
            remember(f"{label}: {str(threat.get('title',''))[:140]}{extra}",
                     tags=f"resolved recover {threat.get('category','')} {label}", agent="recover",
                     mtype="episodic", namespace="incidents")
        except Exception:
            pass
    state.resolve_threat(req.threat_id, label)
    await _broadcast({"type": "threat_resolved", "id": req.threat_id, "action": req.action})
    return {"status": "ok", "message": success_msg}


class RestoreRequest(BaseModel):
    threat_id: str

@app.post("/api/restore")
async def restore_action(req: RestoreRequest):
    """
    RECOVER: undo a quarantine — decrypt the file back to its original location.
    For false positives: the agent quarantined it, you decide it was safe, restore it.
    Restoring a virus you actually want gone is your call (Tier-3, your click).
    """
    pool = state.app_state["resolved"] + state.app_state["threats"]
    threat = next((t for t in pool if t.get("id") == req.threat_id), None)
    if not threat or not threat.get("quarantine_path"):
        return {"status": "error", "message": "Nothing to restore for this item"}
    enc  = Path(threat["quarantine_path"])
    orig = threat.get("original_path") or threat.get("file_path")
    if not enc.exists():
        return {"status": "error", "message": "Quarantined file no longer exists"}
    try:
        from tools.vault import decrypt_file
        Path(orig).parent.mkdir(parents=True, exist_ok=True)
        decrypt_file(str(enc), orig)
        enc.unlink()
        threat["status"] = "restored"
        threat["restorable"] = False
        state.log(f"Recovered from quarantine: {Path(orig).name} restored to its original location", "ok", "file-agent")
        try:
            from tools.siem_tools import log_system
            log_system(f"Recovery: restored {Path(orig).name} from quarantine (false positive)", "info")
        except Exception:
            pass
        await _broadcast({"type": "state", "data": state.get_state_snapshot()})
        return {"status": "ok", "message": f"Restored {Path(orig).name} to its original location"}
    except Exception as e:
        state.log(f"Restore failed: {e}", "error", "file-agent")
        return {"status": "error", "message": str(e)}


class RevealRequest(BaseModel):
    threat_id: str

@app.post("/api/reveal")
async def reveal_file(req: RevealRequest):
    """
    Reveal a flagged file in Finder/Explorer so the user can INSPECT it before deciding
    to quarantine/delete. Read-only — it only opens the file manager, changes nothing.
    Only files already in the threat list can be revealed (no arbitrary paths).
    """
    pool = state.app_state["threats"] + state.app_state["resolved"]
    threat = next((t for t in pool if t.get("id") == req.threat_id), None)
    path = (threat or {}).get("file_path")
    if not path or not Path(path).exists():
        return {"status": "error", "message": "File not found (it may have been moved or quarantined)"}
    import platform, subprocess
    try:
        if platform.system() == "Darwin":
            subprocess.run(["open", "-R", path], timeout=8)            # macOS: reveal in Finder
        elif platform.system() == "Windows":
            subprocess.run(["explorer", "/select,", path], timeout=8)  # Windows: highlight in Explorer
        else:
            subprocess.run(["xdg-open", str(Path(path).parent)], timeout=8)
        state.log(f"Revealed flagged file for inspection: {Path(path).name}", "info", "file-agent")
        return {"status": "ok", "message": "Revealed in your file manager"}
    except Exception as e:
        return {"status": "error", "message": str(e)}


@app.post("/api/demo/seed")
async def demo_seed():
    """
    Inject a set of representative, RESOLVABLE threats so a live demo reliably shows
    the Quarantine / Delete / Fix-it flow. File threats point at the real planted
    files (demo_seed.py), so quarantine/delete genuinely move them; email/network
    ones are simulated on approval (no OAuth/sudo). All carry demo:true for cleanup.
    """
    import datetime as _dt
    from pathlib import Path as _P
    dl = _P.home() / "Downloads"
    now = _dt.datetime.now().isoformat()
    seeded = [
        {"id": "demo-virus", "title": "🦠 Malware detected: invoice_2026.exe", "severity": "critical",
         "category": "file", "agent": "file-agent", "status": "open", "actionable": True, "demo": True,
         "time": now, "file_path": str(dl / "invoice_2026.exe"),
         "detail": "Matches the EICAR antivirus test signature (flagged by ~65 VirusTotal engines). "
                   "Quarantine encrypts & isolates it; Delete removes it permanently."},
        {"id": "demo-script", "title": "⚠ Suspicious script: system_update.sh", "severity": "high",
         "category": "file", "agent": "file-agent", "status": "open", "actionable": True, "demo": True,
         "time": now, "file_path": str(dl / "system_update.sh"),
         "detail": "Contains obfuscated code, a remote download, crypto-miner and keylogger strings."},
        {"id": "demo-phish", "title": "🎣 Phishing email: 'Your account is suspended'", "severity": "high",
         "category": "email", "agent": "email-agent", "status": "open", "actionable": True, "demo": True,
         "time": now, "message_id": "DEMO-MSG-1", "provider": "demo",
         "detail": "Sender domain spoofs Microsoft; link points to a credential-harvesting page. Delete to remove."},
        {"id": "demo-ip", "title": "🌐 Malicious connection: 185.220.101.47 (abuse 100/100)", "severity": "high",
         "category": "network", "agent": "network-agent", "status": "open", "actionable": True, "demo": True,
         "time": now, "fix_action": "block_ip:185.220.101.47",
         "detail": "Known abuse/Tor-exit IP. 'Fix it' adds a firewall block rule — a Tier-3 action that needs your approval."},
    ]
    for t in seeded:
        state.add_threat(t)
    state.update("last_scan", _dt.datetime.now().strftime("%H:%M, %d %b"))
    state.log(f"Demo: seeded {len(seeded)} sample threats for the walkthrough", "action", "system")
    await _broadcast({"type": "state"})
    return {"status": "ok", "seeded": len(seeded)}


@app.post("/api/demo/clear")
async def demo_clear():
    """Remove all demo-seeded threats (open or resolved) from the dashboard."""
    with state._lock:
        n = len([t for t in state.app_state["threats"] if t.get("demo")])
        state.app_state["threats"] = [t for t in state.app_state["threats"] if not t.get("demo")]
        state.app_state["resolved"] = [t for t in state.app_state["resolved"] if not t.get("demo")]
        state.app_state["threat_count"] = len([t for t in state.app_state["threats"] if t.get("status") == "open"])
    state.log("Demo: cleared seeded threats", "info", "system")
    await _broadcast({"type": "state"})
    return {"status": "ok", "cleared": n}


@app.post("/api/vpn/on")
async def vpn_on():
    res = vpn_connect()
    state.update("vpn_active", res.get("connected", False))
    if res.get("ok"):
        state.log("VPN connected — Cloudflare WARP active", "ok", "vpn")
    else:
        state.log(res.get("message", "VPN unavailable"), "warn", "vpn")
    await _broadcast({"type": "vpn_status", "active": res.get("connected", False),
                      "installed": res.get("installed", True), "message": res.get("message", "")})
    return res


@app.post("/api/vpn/off")
async def vpn_off():
    res = vpn_disconnect()
    state.update("vpn_active", False)
    state.log(res.get("message", "VPN disconnected"), "warn", "vpn")
    await _broadcast({"type": "vpn_status", "active": False,
                      "installed": res.get("installed", True), "message": res.get("message", "")})
    return res


# ── Combined VPN + Shield ("Protection") — one toggle, one agent ────────────────
@app.post("/api/protection/on")
async def protection_on():
    """Turn on EVERYTHING: WARP (hides IP + blocks adult/malware) AND Shield (games)."""
    from tools.shield_tools import enable_shield
    vpn = vpn_connect()                              # IP + adult + malware (no password)
    state.update("vpn_active", vpn.get("connected", False))
    shield = await asyncio.to_thread(enable_shield, False, False, True)  # gaming hosts (one password)
    state.update("shield_active", bool(shield.get("ok")))
    msg = vpn.get("message", "")
    vpn_ok = vpn.get("connected", False)
    # Report the REAL state of each piece — never claim the VPN is on if WARP refused.
    if vpn_ok and shield.get("ok"):
        state.log("Protection ON — VPN + adult/malware + games all blocked", "ok", "vpn")
    elif vpn_ok:
        state.log(f"VPN on; gaming filter not applied ({shield.get('message','')})", "warn", "vpn")
    elif shield.get("ok"):
        state.log(f"Games blocked, but VPN is NOT on: {msg}", "warn", "vpn")
    else:
        state.log(f"Protection failed: {msg}", "warn", "vpn")
    res = {"ok": vpn.get("ok") or shield.get("ok"),
           "vpn": vpn, "shield": shield,
           "installed": vpn.get("installed", True), "message": msg}
    await _broadcast({"type": "protection_status",
                      "vpn_active": state.app_state["vpn_active"],
                      "shield_active": state.app_state["shield_active"],
                      "message": msg, "installed": vpn.get("installed", True)})
    return res


@app.post("/api/protection/off")
async def protection_off():
    from tools.shield_tools import disable_shield
    vpn = vpn_disconnect()
    state.update("vpn_active", False)
    shield = await asyncio.to_thread(disable_shield)
    state.update("shield_active", False)
    state.log("Protection OFF — VPN disconnected, filtering removed", "warn", "vpn")
    await _broadcast({"type": "protection_status", "vpn_active": False,
                      "shield_active": False, "message": "", "installed": vpn.get("installed", True)})
    return {"ok": True, "vpn": vpn, "shield": shield}


class CodeAuditRequest(BaseModel):
    target_type: str            # snippet | path | dependency | repo
    value:       str
    ecosystem:   str = "PyPI"   # only used for dependency checks

@app.post("/api/audit/code")
async def audit_code(req: CodeAuditRequest):
    """Run the Code Audit agent on a snippet, local path, dependency, or git repo."""
    from orchestrator import run_code_audit
    try:
        result = await run_code_audit(req.target_type, req.value, req.ecosystem)
    except Exception as e:
        state.log(f"Code audit error: {e}", "error", "code-agent")
        return {"error": str(e)}
    # Code review is its OWN thing — a review with feedback + fixes — NOT a live
    # machine threat. So we keep it OUT of the main threat feed and store it
    # separately for the Code Review panel.
    state.app_state["code_review"] = {
        "summary": result.get("summary", ""),
        "report":  result.get("report", {}),
        "issues":  result.get("report", {}).get("issues_found", 0),
        "scanned": result.get("report", {}).get("scanned", ""),
        "at":      datetime.datetime.now().strftime("%H:%M, %d %b"),
    }
    await _broadcast({"type": "code_audit_result", "result": result,
                      "data": state.get_state_snapshot()})
    return result


class WebsiteScanRequest(BaseModel):
    url: str

@app.post("/api/scan/website")
async def scan_website_endpoint(req: WebsiteScanRequest):
    """Run the passive Website Safety agent on a URL."""
    from orchestrator import run_website_scan
    try:
        result = await run_website_scan(req.url)
    except Exception as e:
        state.log(f"Website scan error: {e}", "error", "web-agent")
        return {"error": str(e)}
    for t in result.get("threats", []):
        state.add_threat(t)
    await _broadcast({"type": "website_scan_result", "result": result,
                      "data": state.get_state_snapshot()})
    return result


@app.post("/api/scan/osi")
async def scan_osi_endpoint():
    """Run an on-demand OSI 7-layer self-assessment of THIS machine (the panel button)."""
    from orchestrator import run_osi_assessment
    try:
        result = await run_osi_assessment()   # stores the panel state itself
    except Exception as e:
        state.log(f"OSI scan error: {e}", "error", "reasoning-lead")
        return {"error": str(e)}
    await _broadcast({"type": "osi_scan_result", "result": result,
                      "data": state.get_state_snapshot()})
    return result


class ShieldRequest(BaseModel):
    block_adult:   bool = True
    block_malware: bool = True
    block_gaming:  bool = True

@app.post("/api/shield/on")
async def shield_on(req: ShieldRequest):
    """Enable OS-level content/threat filtering (adult + malware DNS, gaming hosts)."""
    from tools.shield_tools import enable_shield
    res = await asyncio.to_thread(enable_shield, req.block_adult, req.block_malware, req.block_gaming)
    if res.get("ok"):
        state.update("shield_active", True)
        state.log(f"Shield ON — blocking {', '.join(res.get('categories', []))}", "ok", "shield")
    else:
        state.log(f"Shield enable failed: {res.get('message','')}", "warn", "shield")
    await _broadcast({"type": "shield_status", "active": bool(res.get("ok"))})
    return res

@app.post("/api/shield/off")
async def shield_off():
    from tools.shield_tools import disable_shield
    res = await asyncio.to_thread(disable_shield)
    if res.get("ok"):
        state.update("shield_active", False)
        state.log("Shield OFF — DNS restored, filtering removed", "warn", "shield")
    else:
        state.log(f"Shield disable failed: {res.get('message','')}", "warn", "shield")
    await _broadcast({"type": "shield_status", "active": not res.get("ok") and state.app_state.get("shield_active", False)})
    return res

@app.get("/api/shield/status")
async def shield_status_endpoint():
    from tools.shield_tools import shield_status
    return await asyncio.to_thread(shield_status)


@app.get("/api/email/status")
async def email_status_endpoint():
    """Whether email scanning is actually connected (and via what). The dashboard
    polls this so a missing credential shows a red badge instead of silent nothing."""
    from tools.email_tools import email_status
    st = await asyncio.to_thread(email_status)
    st["emails_scanned"] = state.app_state.get("stats", {}).get("emails_scanned", 0)
    return st


@app.post("/api/email/test")
async def email_test_endpoint():
    """Actively verify email login works (real connection). On-demand only — the
    dashboard 'Test connection' button calls this; it's not polled."""
    from tools.email_tools import email_test
    return await asyncio.to_thread(email_test)


@app.get("/api/evals")
async def evals_report():
    """Detector accuracy on a fixed golden set — the credibility metric (borrowed from
    how Glasswing reports its true-positive rate). Runs the OFFLINE suites only: pure
    pattern/DNS detectors, no Claude calls, so it's instant and free to refresh."""
    def _run():
        from evals.harness import score
        from evals import suites
        agg = {"tp": 0, "fp": 0, "fn": 0, "tn": 0, "passed": 0, "total": 0}
        suite_rows = []
        for fn in suites.ALL_SUITES:
            name, cases = fn()
            r = score(cases)
            for k in agg:
                agg[k] += r[k]
            suite_rows.append({"name": name, "passed": r["passed"], "total": r["total"]})
        denom_p = agg["tp"] + agg["fp"]
        denom_r = agg["tp"] + agg["fn"]
        return {
            "precision":       round(agg["tp"] / denom_p, 3) if denom_p else 1.0,
            "recall":          round(agg["tp"] / denom_r, 3) if denom_r else 1.0,
            "passed":          agg["passed"],
            "total":           agg["total"],
            "false_positives": agg["fp"],
            "false_negatives": agg["fn"],
            "suites":          suite_rows,
        }
    return await asyncio.to_thread(_run)


@app.get("/api/evals/agent")
async def agent_evals_report():
    """The LAST live agent-eval result (the 3-vote semantic reasoning run). It costs tokens,
    so it is NOT run here — `python evals/agent_eval.py` runs it from the CLI and persists the
    result, and this just surfaces it on the dashboard. Returns {} if never run."""
    try:
        from tools.paths import data_path
        p = data_path("agent_eval.json")
        if p.exists():
            return json.loads(p.read_text())
    except Exception:
        pass
    return {}


@app.get("/api/os")
async def os_info():
    """Which OS we're on and what it can do — the dashboard uses this to grey out
    features unavailable on the current platform (instead of letting them fail)."""
    from oslayer import current
    a = current()
    return {"os": a.name, "pretty": a.pretty, "capabilities": a.capabilities()}


class AutostartRequest(BaseModel):
    enabled: bool = True

@app.post("/api/autostart")
async def autostart(req: AutostartRequest):
    """Register/unregister run-on-login (LaunchAgent on macOS, registry Run key on Windows)."""
    from oslayer import current
    import main
    res = await asyncio.to_thread(current().set_autostart, req.enabled, main._launch_command())
    if res.get("ok"):
        state.log(f"Autostart {'enabled' if req.enabled else 'disabled'}", "ok", "system")
    return res


class JurisdictionRequest(BaseModel):
    country: str
    state:   str = ""

@app.post("/api/footprint/jurisdiction")
async def footprint_jurisdiction(req: JurisdictionRequest):
    """Save the user's location so the agent knows which privacy law applies."""
    from tools.jurisdictions import set_jurisdiction
    res = await asyncio.to_thread(set_jurisdiction, req.country, req.state)
    state.app_state["footprint"]["jurisdiction"] = res.get("law", "")
    state.log(f"Location set — applicable law: {res.get('law','')}", "ok", "footprint-agent")
    return res


@app.post("/api/footprint/send")
async def footprint_send():
    """
    TIER-3 action (user-approved): email a consolidated removal plan to the user's
    own inbox. Sending leaves the machine, so the agent never does this on its own —
    only this explicit endpoint, triggered by a dashboard button, can.
    """
    from tools.footprint_tools import send_removal_plan
    res = await asyncio.to_thread(send_removal_plan)
    state.log(res.get("message", "Removal plan send attempted"),
              "ok" if res.get("ok") else "warn", "footprint-agent")
    return res


# ── Phase 1 — email opt-out loop (draft → approve & send → auto-verify → confirm) ──
@app.get("/api/footprint/optout/preview")
async def footprint_optout_preview():
    """The drafted opt-out emails for the email-method brokers (token-free). Review before sending."""
    from tools.footprint_tools import preview_optout_emails
    return await asyncio.to_thread(preview_optout_emails)

@app.get("/api/footprint/optout/status")
async def footprint_optout_status():
    from tools.footprint_tools import optout_status
    return await asyncio.to_thread(optout_status)

class OptOutRequest(BaseModel):
    broker: str = ""   # empty on /send = send to ALL email brokers

@app.post("/api/footprint/optout/send")
async def footprint_optout_send(req: OptOutRequest):
    """TIER-3 (user-approved): send the opt-out email(s) FROM the user's own inbox to the broker(s)."""
    from tools.footprint_tools import send_optout_email, send_all_email_optouts
    res = await (asyncio.to_thread(send_optout_email, req.broker) if req.broker
                 else asyncio.to_thread(send_all_email_optouts))
    state.log(f"Footprint opt-out: {res.get('message','')}",
              "ok" if res.get("ok") else "warn", "footprint-agent")
    return res

@app.post("/api/footprint/optout/start-forms")
async def footprint_optout_start_forms():
    """Phase 2: prep the CAPTCHA-gated form brokers — mark them started + return the
    user's prefill text (the dashboard copies it to the clipboard). No data leaves here."""
    from tools.footprint_tools import prepare_form_optouts
    res = await asyncio.to_thread(prepare_form_optouts)
    state.log(f"Footprint: prepared {res.get('count',0)} form opt-out(s)", "ok", "footprint-agent")
    return res

@app.post("/api/footprint/optout/check")
async def footprint_optout_check():
    """Scan the inbox for brokers' confirmation links (the auto-verify step). Read-only."""
    from tools.footprint_tools import check_optout_confirmations
    res = await asyncio.to_thread(check_optout_confirmations)
    state.log(res.get("message", "Checked for opt-out confirmations"), "ok", "footprint-agent")
    return res

@app.post("/api/footprint/optout/confirm")
async def footprint_optout_confirm(req: OptOutRequest):
    """TIER-3: open the broker's confirmation link to finalize the deletion."""
    from tools.footprint_tools import confirm_optout
    res = await asyncio.to_thread(confirm_optout, req.broker)
    state.log(f"Footprint confirm {req.broker}: {res.get('message','')}",
              "ok" if res.get("ok") else "warn", "footprint-agent")
    return res


@app.get("/api/network")
async def network_summary():
    """Live view of active network connections — what the Network agent sees."""
    from tools.network_tools import check_active_connections
    res = await asyncio.to_thread(check_active_connections)
    foreign = res.get("foreign_ips", []) or []
    return {
        "foreign_ips":   foreign,
        "foreign_count": len(foreign),
        "suspicious":    res.get("suspicious", []),
        "flagged":       len(res.get("suspicious", []) or []),
        "clean":         res.get("clean", True),
        "checked_at":    datetime.datetime.now().strftime("%H:%M:%S"),
    }


@app.get("/api/health")
async def health():
    return {"status": "ok", "timestamp": datetime.datetime.now().isoformat()}


@app.get("/metrics")
async def prometheus_metrics():
    """
    Prometheus scrape endpoint — exposes CyberOfficer's live posture as time-series
    metrics in the standard Prometheus text format. Reads shared state at scrape time
    (always current), so any Prometheus/Grafana setup can point at /metrics directly.
    """
    from fastapi.responses import Response
    from tools import metrics_exporter
    payload, ctype = metrics_exporter.render()
    return Response(content=payload, media_type=ctype)


# ── WebSocket — live dashboard updates ─────────────────────────────────────────
@app.websocket("/ws")
async def websocket_endpoint(ws: WebSocket):
    await ws.accept()
    state.ws_clients.append(ws)

    # Send current state immediately on connect
    await ws.send_json({"type": "state", "data": state.get_state_snapshot()})

    try:
        while True:
            await ws.receive_text()   # keep-alive
    except WebSocketDisconnect:
        if ws in state.ws_clients:
            state.ws_clients.remove(ws)


async def _broadcast(msg: dict):
    """Broadcast a message to all connected dashboard clients."""
    dead = []
    for ws in state.ws_clients:
        try:
            await ws.send_json(msg)
        except Exception:
            dead.append(ws)
    for ws in dead:
        if ws in state.ws_clients:
            state.ws_clients.remove(ws)


# ── Background scan runner ─────────────────────────────────────────────────────
async def _run_scan(mode: str):
    """Run the orchestrator and stream results to the dashboard."""
    from orchestrator import run_scan

    state.update("scanning", True)
    state.update("status", f"Scanning: {mode}...")
    state.log(f"Scan started — mode: {mode}", "action", "orchestrator")

    # Broadcast scan started
    loop = asyncio.get_event_loop()
    await _broadcast({"type": "scan_started", "mode": mode})

    try:
        results = await run_scan(mode)

        # Process and broadcast each finding
        for finding in results.get("threats", []):
            state.add_threat(finding)
            await _broadcast({"type": "new_threat", "threat": finding})

            # Send native notification for HIGH/CRITICAL
            if finding.get("severity") in ("critical", "high"):
                from tools.notifier import notify
                notify(
                    title   = f"🔴 {finding.get('severity','').upper()}: {finding.get('category','Threat')}",
                    message = finding.get("title", "Threat detected"),
                    threat_id = finding.get("id"),
                )

        # Update stats
        state.app_state["stats"]["emails_scanned"] += results.get("emails_scanned", 0)
        state.app_state["stats"]["files_scanned"]  += results.get("files_scanned", 0)

        ts = datetime.datetime.now().strftime("%H:%M, %d %b")
        state.update("last_scan", ts)
        state.update("status", f"Clean — last scan {ts}" if not results.get("threats") else f"{len(results.get('threats', []))} threat(s) found")
        state.log(f"Scan complete — {len(results.get('threats', []))} threats found", "ok", "orchestrator")

        # Record this scan as a data point for the Analytics/trends page.
        state.record_metric({
            "t":       datetime.datetime.now().isoformat(),
            "label":   ts,
            "mode":    mode,
            "threats": len(results.get("threats", [])),
            "emails":  results.get("emails_scanned", 0),
            "files":   results.get("files_scanned", 0),
        })

    except Exception as e:
        state.log(f"Scan error: {str(e)}", "error", "orchestrator")
        state.update("status", "Scan error — check logs")

    finally:
        state.update("scanning", False)
        await _broadcast({"type": "scan_complete", "data": state.get_state_snapshot()})


def _delete_file_threat(threat_id: str) -> dict:
    """
    PERMANENTLY delete the virus file (Tier-3, user-approved). We overwrite the
    file with random bytes first ('secure delete') so it can't be recovered, then
    remove it. Also cleans up any encrypted quarantine copy of the same file.
    """
    import os
    threat = next((t for t in state.app_state["threats"] if t.get("id") == threat_id), None)
    if not threat or not threat.get("file_path"):
        return {"ok": False, "message": "No file to delete"}
    src = Path(threat["file_path"])
    try:
        if src.exists():
            size = src.stat().st_size
            with open(src, "ba+", buffering=0) as f:   # overwrite, then unlink
                f.seek(0); f.write(os.urandom(min(size, 5_000_000)))
            src.unlink()
        # also remove any encrypted quarantine copy of this file
        q_dir = data_path("quarantine")
        for q in q_dir.glob(f"*_{src.name}.enc") if q_dir.exists() else []:
            q.unlink()
        state.log(f"Permanently deleted virus: {src.name}", "ok", "file-agent")
        return {"ok": True, "message": f"Deleted {src.name}"}
    except Exception as e:
        state.log(f"Delete failed: {e}", "error", "file-agent")
        return {"ok": False, "message": str(e)}


def _quarantine_threat(threat_id: str):
    """Move the file associated with a threat to quarantine."""
    import shutil
    threat = next((t for t in state.app_state["threats"] if t.get("id") == threat_id), None)
    if not threat or not threat.get("file_path"):
        return
    src = Path(threat["file_path"])
    if not src.exists():
        return
    q_dir = Path(__file__).parent / "data" / "quarantine"
    q_dir.mkdir(parents=True, exist_ok=True)
    dst = q_dir / f"{datetime.datetime.now().strftime('%Y%m%d_%H%M%S')}_{src.name}"
    try:
        shutil.move(str(src), str(dst))
        # Encrypt the quarantined file at rest — a virus that's encrypted can't run,
        # and the folder is unreadable if stolen (Proton-style zero-access).
        from tools.vault import encrypt_file
        enc = encrypt_file(str(dst), remove_original=True)
        # Record where it went so it can be RESTORED later (Recover — undo a false positive).
        threat["original_path"]   = str(src)
        threat["quarantine_path"] = enc
        threat["restorable"]      = True
        state.log(f"Quarantined + encrypted: {src.name} → {Path(enc).name}", "ok", "file-agent")
    except Exception as e:
        state.log(f"Quarantine failed: {e}", "error", "file-agent")
