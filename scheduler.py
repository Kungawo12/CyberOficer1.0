"""
Autonomous Scheduler — this is what makes CyberOfficer *agentic*.

The user never has to press "Scan". Once the app launches, this background
loop runs security sweeps on its own:
  - a startup sweep ~10s after launch (so it's working the moment you open it),
  - a full sweep every SCAN_INTERVAL_HOURS (default 6h),
  - a digital-footprint check at startup, then monthly.

Detection and analysis are fully autonomous (Tier 1/2). Anything that would
CHANGE the system (quarantine a file, etc.) is still held as a Tier-3 threat
that waits for the user's explicit approval in the dashboard. The agent acts on
its own, but only asks the human when something needs to be changed.
"""
import threading, time, os, datetime
import state

# The local server uses a self-signed/mkcert cert; we POST with verify=False.
# Silence the repeated urllib3 warning so the terminal stays clean.
try:
    
    import urllib3
    urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
except Exception:
    pass

# Times of day (24-hour) for the scheduled scan. Default: ONCE daily at 9am (cost-conscious —
# each full sweep costs API tokens). Set SCAN_TIMES=9,18 for twice daily if you want more coverage.
SCAN_TIMES        = [int(h) for h in os.getenv("SCAN_TIMES", "9").split(",") if h.strip().isdigit()]
FOOTPRINT_EVERY_S = 30 * 24 * 3600   # monthly
# Don't re-run the (token-costing) full startup sweep if one ran within this many hours — so a
# restart (esp. during development) doesn't trigger a fresh sweep every time. Override with env.
STARTUP_SWEEP_GAP_H = float(os.getenv("STARTUP_SWEEP_GAP_HOURS", "6"))


def _last_sweep_path():
    from tools.paths import data_path
    return data_path("last_sweep.txt")

def _hours_since_last_sweep() -> float:
    try:
        import time as _t
        return (_t.time() - float(_last_sweep_path().read_text().strip())) / 3600.0
    except Exception:
        return 1e9   # never swept

def _mark_sweep():
    try:
        import time as _t
        _last_sweep_path().write_text(str(_t.time()))
    except Exception:
        pass


def start_scheduler(base_url: str):
    """Launch the autonomous loop in a daemon thread."""
    threading.Thread(target=_loop, args=(base_url,), daemon=True).start()


# ─────────────────────────────────────────────────────────────────────────────
# AUTONOMOUS VPN AGENT — keeps you protected without ever pressing a button.
# Auto-connects WARP on untrusted networks; disconnects on your trusted ones.
# Trusted Wi-Fi names come from TRUSTED_NETWORKS in .env (comma-separated).
# If none are listed, every network is treated as untrusted → VPN stays on.
# ─────────────────────────────────────────────────────────────────────────────
def start_vpn_agent():
    threading.Thread(target=_vpn_loop, daemon=True).start()


def _current_ssid() -> str:
    # Cross-platform: macOS networksetup, Windows netsh wlan, Linux nmcli — all behind
    # the OS adapter. The VPN trust-check no longer cares which OS it's on.
    from oslayer import current
    return current().current_ssid()


def _vpn_loop():
    from tools.vpn_tools import warp_installed, vpn_connect, vpn_disconnect, vpn_is_connected
    # Idle quietly if WARP isn't installed — no spam, no retries.
    if not warp_installed():
        state.log("VPN agent idle — install Cloudflare WARP to enable auto-VPN", "info", "vpn-agent")
        return

    trusted = [s.strip() for s in os.getenv("TRUSTED_NETWORKS", "").split(",") if s.strip()]
    state.log("🛡️ VPN agent active — auto-connecting on untrusted networks", "ok", "vpn-agent")
    while True:
        try:
            ssid = _current_ssid()
            on_trusted = ssid in trusted if trusted else False
            connected  = vpn_is_connected()
            if not on_trusted and not connected:
                res = vpn_connect()
                connected = bool(res.get("connected"))
                if connected:
                    state.log(f"VPN auto-connected (network: {ssid or 'unknown'})", "ok", "vpn-agent")
            elif on_trusted and connected:
                vpn_disconnect()
                connected = False
                state.log(f"VPN auto-off on trusted network: {ssid}", "info", "vpn-agent")
            # Always keep dashboard state in sync with the real WARP status,
            # even when the agent didn't need to act this cycle.
            state.update("vpn_active", connected)
        except Exception:
            pass
        time.sleep(30)


def _trigger(base_url: str, mode: str):
    import requests
    try:
        # verify=False: local server uses a self-signed/mkcert cert.
        requests.post(f"{base_url}/api/scan", json={"mode": mode}, timeout=15, verify=False)
    except Exception as e:
        state.log(f"Scheduled {mode} scan could not start: {e}", "warn", "scheduler")


def _code_watch(base_url: str):
    """
    Autonomous static code audit of CODE_SCAN_PATH (a folder you choose in .env).
    Reads and analyses your code for vulnerabilities — it NEVER executes it.
    Skips silently if CODE_SCAN_PATH isn't set.
    """
    import os, requests
    path = os.getenv("CODE_SCAN_PATH", "").strip()
    if not path:
        return
    try:
        state.log(f"Auto-auditing your code at {path} (read-only, never executed)…", "action", "code-agent")
        requests.post(f"{base_url}/api/audit/code",
                      json={"target_type": "path", "value": path},
                      timeout=120, verify=False)
    except Exception as e:
        state.log(f"Code watch could not run: {e}", "warn", "code-agent")


def _loop(base_url: str):
    # Give the server a moment to come up (kept short so the first scan starts fast).
    time.sleep(3)
    state.update("status", "Monitoring — autonomous mode active")
    state.log("🤖 Autonomous mode active — CyberOfficer is now guarding in the background", "ok", "scheduler")

    # Seed the agents' shared memory with the OSI model + core defensive principles
    # (idempotent). After this, every agent can recall() this knowledge and build on it.
    try:
        from tools.memory import seed_knowledge
        r = seed_knowledge()
        if r.get("seeded"):
            state.log(f"Seeded {r['seeded']} OSI/security knowledge facts into shared memory", "ok", "memory")
    except Exception as e:
        state.log(f"Knowledge seed skipped: {e}", "warn", "memory")

    # Write a startup event to the SIEM audit log so it's visibly active (lights up
    # the NIST "Govern" card immediately, even before any threat is detected).
    try:
        from tools.siem_tools import log_system
        log_system("CyberOfficer started — SIEM audit logging active")
        state.log("SIEM audit log active → data/siem/cyberofficer_events.json", "ok", "siem")
    except Exception:
        pass

    # Auto-enable Shield on startup, like the VPN agent — no manual toggle needed.
    # Defaults to adult + malware filtering (pure security). Set SHIELD_BLOCK_GAMING=true
    # to also block gaming sites (note: that list includes Discord/Twitch). Disable the
    # whole thing with SHIELD_AUTOSTART=false. Shield persists, so the macOS password is
    # only asked the FIRST time — later starts detect it's already on and skip the prompt.
    if os.getenv("SHIELD_AUTOSTART", "true").lower() in ("1", "true", "yes"):
        try:
            from tools.shield_tools import enable_shield, shield_status
            if shield_status().get("active"):
                state.update("shield_active", True)
                state.log("Shield already active — content/threat filter on", "ok", "shield")
            else:
                block_gaming = os.getenv("SHIELD_BLOCK_GAMING", "false").lower() in ("1", "true", "yes")
                state.log("Auto-enabling Shield (one macOS password prompt the first time)…", "action", "shield")
                res = enable_shield(block_adult=True, block_malware=True, block_gaming=block_gaming)
                if res.get("ok"):
                    state.update("shield_active", True)
                    state.log(f"Shield ON — blocking {', '.join(res.get('categories', []))}", "ok", "shield")
                else:
                    state.log(f"Shield auto-enable skipped: {res.get('message', '')}", "warn", "shield")
        except Exception as e:
            state.log(f"Shield auto-enable error: {e}", "warn", "shield")

    # Startup sweep — but ONLY if one hasn't run recently, so frequent restarts don't each
    # burn a full sweep's worth of API tokens. The deterministic file-watcher is already live
    # regardless; this gate only throttles the (paid) LLM sweep.
    age = _hours_since_last_sweep()
    if age >= STARTUP_SWEEP_GAP_H:
        state.log("Running startup security sweep…", "action", "scheduler")
        _trigger(base_url, "full")
        _code_watch(base_url)          # static-audit your code folder (never runs it)
        _mark_sweep()
    else:
        state.log(f"Startup sweep skipped — last full sweep {age:.1f}h ago "
                  f"(saving tokens; next scheduled at {SCAN_TIMES[0]:02d}:00). "
                  f"Override with STARTUP_SWEEP_GAP_HOURS or press Scan Now.", "info", "scheduler")

    # Footprint check shortly after the first sweep, then monthly.
    time.sleep(20)
    _trigger(base_url, "footprint")
    last_footprint = time.time()

    state.log(f"Scheduled scans set for {', '.join(f'{h:02d}:00' for h in SCAN_TIMES)} daily", "info", "scheduler")
    last_slot = None
    while True:
        time.sleep(60)
        now  = datetime.datetime.now()
        slot = (now.date(), now.hour)
        # Run once when the clock first hits a scheduled hour (within its first 5 min).
        if now.hour in SCAN_TIMES and now.minute < 5 and slot != last_slot:
            state.log(f"Scheduled {now.hour:02d}:00 scan starting", "action", "scheduler")
            _trigger(base_url, "full")
            _code_watch(base_url)
            _mark_sweep()
            last_slot = slot
        if time.time() - last_footprint >= FOOTPRINT_EVERY_S:
            state.log("Monthly digital-footprint check starting", "action", "scheduler")
            _trigger(base_url, "footprint")
            last_footprint = time.time()
