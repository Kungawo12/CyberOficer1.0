"""
Recon Tools — the Self-Pentest agent's hands. An attacker's-eye view of YOUR OWN
machine, to find weaknesses before a real attacker does.

SCOPE LOCK (hard rule, never change): every tool here targets ONLY this local
machine (your own system). No external hosts, ever. This is authorized
self-assessment — legal because the target is yours — not an attack on anyone.
"""
import subprocess, platform


# Normal macOS system services that legitimately listen — NOT threats.
BENIGN_SYSTEM = {"rapportd", "sharingd", "ControlCe", "ControlCenter", "AirPlayXP",
                 "remoted", "launchd", "rapportd-", "identitys", "nsurlsess"}


def scan_my_attack_surface() -> dict:
    """
    List the ports/services LISTENING on THIS machine — what an attacker scanning you
    would see. Ignores normal Apple system services, deduplicates, and only raises a
    finding for services genuinely reachable from the network while stealth mode is off.
    """
    def run(cmd):
        try:
            return subprocess.run(cmd, capture_output=True, text=True, timeout=10).stdout
        except Exception:
            return ""

    try:
        out = run(["lsof", "-nP", "-iTCP", "-sTCP:LISTEN"])
        seen, listening, exposed = set(), [], []
        for line in out.splitlines()[1:]:
            parts = line.split()
            if len(parts) < 9:
                continue
            proc, name = parts[0], parts[8]
            host, _, port = name.rpartition(":")
            key = (proc, port, host)
            if key in seen:                      # deduplicate (IPv4/IPv6 repeats)
                continue
            seen.add(key)
            entry = {"process": proc, "port": port, "bind": host}
            listening.append(entry)
            # exposed = reachable from the network AND not a normal Apple service
            if host in ("*", "0.0.0.0", "[::]") and proc not in BENIGN_SYSTEM:
                exposed.append(entry)

        stealth_on = "enabled" in run(
            ["/usr/libexec/ApplicationFirewall/socketfilterfw", "--getstealthmode"]).lower()

        threats = []
        if exposed and not stealth_on:
            sample = ", ".join(f"{e['process']}:{e['port']}" for e in exposed[:4])
            threats.append({
                "title": f"[MEDIUM] {len(exposed)} service(s) reachable from the network",
                "severity": "medium",
                "findings": [f"Your Mac answers network scans on {len(exposed)} port(s) "
                             f"(e.g. {sample}) and stealth mode is OFF — scanners can see you."],
                "recommendation": "Enable firewall stealth mode so your Mac stays invisible to port scanners",
                "fix_action": "enable_stealth_mode",
            })
        return {
            "listening_count": len(listening), "exposed_count": len(exposed),
            "stealth_mode": stealth_on, "listening": listening[:30], "threats": threats,
            "clean": len(threats) == 0,
            "summary": (f"{len(listening)} services listening; {len(exposed)} non-system service(s) "
                        f"exposed; stealth mode {'on' if stealth_on else 'OFF'}."),
        }
    except Exception as e:
        return {"error": str(e), "threats": [], "clean": True}


import json
from pathlib import Path
from tools.paths import data_path

BLOCKLIST = data_path("blocked_ips.json")


def blocked_ips() -> set:
    try:
        return set(json.loads(BLOCKLIST.read_text()))
    except Exception:
        return set()


def _remember_blocked(ip: str):
    ips = blocked_ips(); ips.add(ip)
    BLOCKLIST.parent.mkdir(parents=True, exist_ok=True)
    BLOCKLIST.write_text(json.dumps(sorted(ips)))


def _valid_ip(ip: str) -> bool:
    parts = ip.split(".")
    return len(parts) == 4 and all(p.isdigit() and 0 <= int(p) <= 255 for p in parts)


def _block_ip(ip: str) -> dict:
    """Block one IP via the pf firewall, reliably (temp script, no escaping hell)."""
    if not _valid_ip(ip):
        return {"ok": False, "message": f"Invalid IP: {ip}"}
    script = f"""#!/bin/bash
set -e
ANCHOR=/etc/pf.anchors/com.cyberofficer
touch "$ANCHOR"
grep -qx "block drop quick to {ip}" "$ANCHOR" || echo "block drop quick to {ip}" >> "$ANCHOR"
if ! grep -q 'com.cyberofficer' /etc/pf.conf; then
  echo 'anchor "com.cyberofficer"' >> /etc/pf.conf
  echo 'load anchor "com.cyberofficer" from "/etc/pf.anchors/com.cyberofficer"' >> /etc/pf.conf
fi
pfctl -f /etc/pf.conf
pfctl -E 2>/dev/null || true
"""
    try:
        sh = Path("/tmp/cyberofficer_block.sh")
        sh.write_text(script)
        sh.chmod(0o755)
        osa = 'do shell script "/bin/bash /tmp/cyberofficer_block.sh" with administrator privileges'
        r = subprocess.run(["osascript", "-e", osa], capture_output=True, text=True, timeout=60)
        if r.returncode == 0:
            _remember_blocked(ip)        # so we never re-alert on it
            return {"ok": True, "message": f"Blocked {ip} at the firewall — it can no longer reach your Mac."}
        return {"ok": False, "message": (r.stderr.strip()[:160] or "Cancelled or failed")}
    except Exception as e:
        return {"ok": False, "message": str(e)}


def remediate(fix_action: str) -> dict:
    """
    Apply a hardening FIX — runs ONLY when the user approved it (Tier-3). Uses one
    macOS password prompt (admin privileges). Never runs on its own.
    """
    # Parameterised fix: block a specific malicious IP via the pf firewall (reversible).
    if fix_action.startswith("block_ip:"):
        return _block_ip(fix_action.split(":", 1)[1].strip())

    cmds = {
        "enable_firewall":     "/usr/libexec/ApplicationFirewall/socketfilterfw --setglobalstate on",
        "enable_gatekeeper":   "spctl --master-enable",
        "enable_stealth_mode": "/usr/libexec/ApplicationFirewall/socketfilterfw --setstealthmode on",
    }
    cmd = cmds.get(fix_action)
    if not cmd:
        return {"ok": False, "message": f"No automatic fix for '{fix_action}'"}
    try:
        osa = f'do shell script "{cmd}" with administrator privileges'
        r = subprocess.run(["osascript", "-e", osa], capture_output=True, text=True, timeout=60)
        ok = r.returncode == 0
        return {"ok": ok, "message": "Applied" if ok else (r.stderr.strip()[:150] or "Cancelled/failed")}
    except Exception as e:
        return {"ok": False, "message": str(e)}


def check_my_hardening() -> dict:
    """
    Check THIS Mac's core security posture — the defenses a hardened machine has on.
    All read-only; no changes. (Turning these ON is a Tier-3, approval-gated fix.)
    """
    if platform.system() != "Darwin":
        return {"error": "macOS only", "threats": [], "clean": True}

    def run(cmd):
        try:
            return subprocess.run(cmd, capture_output=True, text=True, timeout=8).stdout.strip()
        except Exception:
            return ""

    # (name, is_on, advice, fix_action)  — fix_action set only when we can auto-fix it
    checks = [
        ("FileVault disk encryption", "on" in run(["fdesetup", "status"]).lower(),
         "Enable FileVault (System Settings → Privacy & Security) to encrypt your disk", ""),
        ("System Integrity Protection", "enabled" in run(["csrutil", "status"]).lower(),
         "Re-enable SIP from Recovery mode: csrutil enable", ""),
        ("Gatekeeper (blocks unsigned apps)", "enabled" in run(["spctl", "--status"]).lower(),
         "Enable Gatekeeper", "enable_gatekeeper"),
        ("Application Firewall", "enabled" in run(
            ["/usr/libexec/ApplicationFirewall/socketfilterfw", "--getglobalstate"]).lower(),
         "Turn on the firewall", "enable_firewall"),
    ]

    threats = [{
        "title": f"[HIGH] {name} is OFF",
        "severity": "high",
        "findings": [f"{name} is disabled — a real weakness an attacker would use"],
        "recommendation": fix,
        "fix_action": fa,            # CyberOfficer can fix this one on your approval
    } for name, ok, fix, fa in checks if not ok]
    passed = [name for name, ok, _, _ in checks if ok]
    return {
        "checks_run": len(checks), "passed": len(passed), "passed_names": passed,
        "threats": threats, "clean": len(threats) == 0,
        "summary": f"Hardening: {len(passed)}/{len(checks)} core protections are ON.",
    }
