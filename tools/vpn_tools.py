"""VPN Tools — Cloudflare WARP, cross-platform.

Degrades gracefully when WARP isn't installed: availability is detected once
(cached), so we never repeatedly spawn processes or spam the console. Every
function returns a small status dict the server/tray/dashboard can act on.
"""
import subprocess, shutil

_warp_available = None   # None = not yet checked; True/False once known


def warp_installed() -> bool:
    """True if the warp-cli binary exists. Result is cached after first check."""
    global _warp_available
    if _warp_available is None:
        _warp_available = shutil.which("warp-cli") is not None
    return _warp_available


def _enable_families_filter():
    """
    Turn on Cloudflare WARP 'Families' mode so the VPN ALSO blocks adult +
    malware domains — i.e. VPN and content-shield in one. Best-effort: the
    warp-cli sub-command name has changed across versions, so we try the known
    variants and ignore failures (the VPN still works without it).
    """
    for args in (["dns", "families", "full"],          # newer warp-cli
                 ["set-families-mode", "full"]):        # older warp-cli
        try:
            r = subprocess.run(["warp-cli", *args], capture_output=True, text=True, timeout=8)
            if r.returncode == 0:
                return True
        except Exception:
            pass
    return False


def vpn_status() -> dict:
    """
    The single source of truth for the REAL WARP state. Parses `warp-cli status`,
    which prints lines like:
        Status update: Connected
        Status update: Disconnected
        Reason: Disabled for WiFi
    Returns {"connected": bool, "state": str, "reason": str}. Everything else
    (the dashboard toggle, the buttons, the scheduler) is derived from THIS, so
    the UI can never again show "Protected" while WARP is actually paused.
    """
    if not warp_installed():
        return {"connected": False, "state": "not installed", "reason": "WARP not installed"}
    try:
        r = subprocess.run(["warp-cli", "status"], capture_output=True, text=True, timeout=5)
        out = r.stdout or ""
        state_line = ""
        reason = ""
        for line in out.splitlines():
            low = line.lower()
            if "status update:" in low or "status:" in low:
                state_line = line.split(":", 1)[1].strip()
            elif "reason:" in low:
                reason = line.split(":", 1)[1].strip()
        # "Connected" is the only state that means traffic is actually protected.
        # Guard against "Connecting"/"Disconnected" partial matches by matching the word.
        connected = state_line.strip().lower() == "connected"
        return {"connected": connected, "state": state_line or "unknown", "reason": reason}
    except Exception as e:
        return {"connected": False, "state": "error", "reason": str(e)}


def vpn_connect() -> dict:
    if not warp_installed():
        return {"ok": False, "installed": False, "connected": False,
                "message": "Cloudflare WARP not installed — install from cloudflare.com/warp"}
    try:
        subprocess.run(["warp-cli", "connect"], capture_output=True, timeout=10)
        families = _enable_families_filter()
        # VERIFY: do not trust that `connect` worked — ask WARP for the real state.
        # WARP can silently refuse (e.g. "Disabled for WiFi"), so the command
        # returning 0 does NOT mean we are protected.
        st = vpn_status()
        if st["connected"]:
            msg = "Connected — IP protected" + (" + adult/malware blocked" if families else "")
            return {"ok": True, "installed": True, "connected": True,
                    "families": families, "message": msg, "state": st["state"]}
        # Connect was issued but WARP is not actually protecting — tell the user WHY.
        reason = st.get("reason") or st.get("state") or "unknown"
        hint = ""
        if "wifi" in reason.lower() or "wi-fi" in reason.lower():
            hint = " — turn off 'Disable WARP on Wi-Fi' in the Cloudflare WARP app (Settings)"
        return {"ok": False, "installed": True, "connected": False, "families": families,
                "message": f"WARP did not connect ({reason}){hint}", "state": st["state"]}
    except Exception as e:
        return {"ok": False, "installed": True, "connected": False, "message": f"VPN connect error: {e}"}


def vpn_disconnect() -> dict:
    if not warp_installed():
        return {"ok": False, "installed": False, "connected": False,
                "message": "Cloudflare WARP not installed"}
    try:
        subprocess.run(["warp-cli", "disconnect"], capture_output=True, timeout=10)
        return {"ok": True, "installed": True, "connected": False, "message": "Disconnected"}
    except Exception as e:
        return {"ok": False, "installed": True, "connected": False, "message": f"VPN disconnect error: {e}"}


def vpn_is_connected() -> bool:
    """True only when WARP is REALLY protecting traffic (single source of truth)."""
    return vpn_status()["connected"]


def set_nextdns(dns_id: str = ""):
    """Configure NextDNS for site blocking — cross-platform via the OS adapter
    (macOS networksetup, Windows netsh, all under one permission prompt)."""
    from oslayer import current
    primary = f"45.90.28.{dns_id}" if dns_id else "45.90.28.0"
    res = current().set_dns([primary, "45.90.30.0"])
    print(f"NextDNS configured: {primary}" if res.get("ok") else f"DNS setup: {res.get('message')}")
    return res
