"""Network Tools"""
import subprocess, platform, re, json, time, datetime
from pathlib import Path
from tools.paths import data_path

# ── DLP (Data Loss Prevention) — outbound-exfiltration anomaly detection ─────────
# Cross-platform via psutil (also the Windows-port path: psutil replaces lsof/netstat).
# Local only: learns this machine's normal outbound traffic, flags anomalies, and
# surfaces only VERDICTS (rates/destination counts) — never traffic content (privacy #6).
_DLP_STATE = data_path("dlp/state.json")

# Ports strongly associated with malware C2 / backdoors (Metasploit default 4444,
# elite 1337/31337, IRC botnets 6667, Tor 9001/9050). Module-level so the eval harness
# can test the classifier against real code, not a copy.
SUSPICIOUS_PORTS = {4444, 1337, 31337, 6667, 9001, 9050}


def _is_private_ip(ip: str) -> bool:
    if ip in ("0.0.0.0", "::", "::1"):
        return True
    if ip.startswith(("127.", "10.", "192.168.", "169.254.", "fe80", "fd", "fc")):
        return True
    return any(ip.startswith(f"172.{i}.") for i in range(16, 32))


def _load_dlp() -> dict:
    try:
        return json.loads(_DLP_STATE.read_text())
    except Exception:
        return {"rates": [], "dests": []}


def _save_dlp(s: dict):
    try:
        _DLP_STATE.parent.mkdir(parents=True, exist_ok=True)
        _DLP_STATE.write_text(json.dumps(s))
    except Exception:
        pass


def check_data_exfiltration() -> dict:
    """
    DLP: detect possible data exfiltration by spotting OUTBOUND-traffic anomalies —
    an upload rate far above this machine's normal peak, or new/off-hours external
    destinations. Baselines normal behaviour locally (UEBA-lite). Read-only; only the
    anomaly verdict is surfaced, never the traffic itself.
    """
    try:
        import psutil
    except Exception:
        return {"note": "Install psutil to enable DLP: pip install psutil", "threats": [], "clean": True}

    # 1) Instantaneous outbound rate over a short window (catches active exfiltration).
    try:
        b1 = psutil.net_io_counters().bytes_sent
        time.sleep(2)
        b2 = psutil.net_io_counters().bytes_sent
        rate = max(0, b2 - b1) / 2.0          # bytes/sec
    except Exception as e:
        return {"error": str(e), "threats": [], "clean": True}

    s = _load_dlp()
    rates = s.get("rates", [])
    learning = len(rates) < 6                  # need a few samples before we judge
    threats = []
    FLOOR = 3_000_000                          # 3 MB/s — a notable sustained upload for a desk worker

    if not learning:
        base_max = max(rates) if rates else 0
        if rate > FLOOR and rate > base_max * 3:
            threats.append({
                "title": f"[HIGH] Unusual outbound transfer — {rate/1_000_000:.1f} MB/s",
                "severity": "high",
                "findings": [f"This machine is uploading at {rate/1_000_000:.1f} MB/s, far above its "
                             f"normal peak of {base_max/1_000_000:.1f} MB/s — a possible data-exfiltration sign."],
                "recommendation": "Find which app is uploading. If you don't recognise it, disconnect from the "
                                  "network and run a full scan — it may be malware or a misbehaving app.",
            })
    rates.append(round(rate))
    rates = rates[-50:]

    # 2) External destinations + novelty (new / off-hours = exfil or C2 signal).
    foreign = {}
    try:
        for c in psutil.net_connections(kind="inet"):
            if c.status == "ESTABLISHED" and c.raddr:
                ip = getattr(c.raddr, "ip", None)
                if ip and not _is_private_ip(ip):
                    name = ""
                    try:
                        if c.pid:
                            name = psutil.Process(c.pid).name()
                    except Exception:
                        pass
                    foreign[ip] = name
    except Exception:
        pass

    seen = set(s.get("dests", []))
    new_dests = [ip for ip in foreign if ip not in seen]
    hour = datetime.datetime.now().hour
    off_hours = hour < 7 or hour >= 21

    if new_dests and (off_hours or len(new_dests) >= 8):
        sample = ", ".join(f"{foreign[ip] or '?'}→{ip}" for ip in new_dests[:4])
        when = "off-hours " if off_hours else ""
        threats.append({
            "title": f"[MEDIUM] {len(new_dests)} new {when}outbound destination(s)",
            "severity": "medium",
            "findings": [f"New external destinations this machine hasn't contacted before ({sample}). "
                         f"{'Off-hours activity is unusual. ' if off_hours else ''}"
                         f"May be normal, or a new exfiltration/command-and-control channel."],
            "recommendation": "If you don't recognise these apps or destinations, investigate the process "
                              "and run a full scan.",
        })

    s["rates"] = rates
    s["dests"] = list(seen | set(foreign.keys()))[-1000:]
    _save_dlp(s)

    return {
        "threats": threats, "clean": len(threats) == 0, "learning": learning,
        "outbound_mbps": round(rate / 1_000_000, 2),
        "foreign_destinations": len(foreign), "new_destinations": len(new_dests),
        "summary": (f"DLP learning normal traffic ({len(rates)}/6 samples)…" if learning else
                    f"Outbound {rate/1_000_000:.2f} MB/s; {len(foreign)} external dest(s), "
                    f"{len(new_dests)} new; {len(threats)} anomaly(ies)."),
    }

def check_active_connections() -> dict:
    try:
        cmd = ["netstat","-an","-p","tcp"] if platform.system()=="Darwin" else ["netstat","-an","--tcp"]
        r   = subprocess.run(cmd, capture_output=True, text=True, timeout=10)
        suspicious, foreign_ips = [], set()
        for line in r.stdout.splitlines():
            if "ESTABLISHED" not in line: continue
            parts = line.split()
            if len(parts) < 5: continue
            remote = parts[4] if platform.system()=="Darwin" else parts[4]
            m = re.search(r"(\d+\.\d+\.\d+\.\d+)\.(\d+)$", remote)
            if not m: continue
            ip, port = m.group(1), int(m.group(2))
            private = any(ip.startswith(p) for p in ["127.","192.168.","10.","172.","0.0.0.0"])
            if not private:
                foreign_ips.add(ip)
                if port in SUSPICIOUS_PORTS:
                    suspicious.append({"ip": ip, "port": port, "warning": f"Suspicious port {port}"})
        return {
            "foreign_ips": list(foreign_ips)[:10],
            "suspicious":  suspicious,
            "threats":     [f"Suspicious connection: {s['ip']}:{s['port']} — {s['warning']}" for s in suspicious],
            "clean":       len(suspicious) == 0,
        }
    except Exception as e:
        return {"error": str(e), "threats": [], "foreign_ips": []}

def assess_network_security() -> dict:
    """SELF-ASSESS this machine's network defenses: VPN on? firewall on? (read-only)."""
    threats = []
    try:
        from tools.vpn_tools import vpn_is_connected
        vpn = vpn_is_connected()
    except Exception:
        vpn = False
    if not vpn:
        threats.append({"title": "[LOW] VPN is off", "severity": "low",
                        "findings": ["Traffic is unencrypted on untrusted/public Wi-Fi"],
                        "recommendation": "Turn on the VPN, especially on public networks"})
    def run(cmd):
        try:
            return subprocess.run(cmd, capture_output=True, text=True, timeout=8).stdout.lower()
        except Exception:
            return ""

    fw_on = sip_on = gk_on = True
    if platform.system() == "Darwin":
        fw_on  = "enabled" in run(["/usr/libexec/ApplicationFirewall/socketfilterfw", "--getglobalstate"])
        sip_on = "enabled" in run(["csrutil", "status"])
        gk_on  = "enabled" in run(["spctl", "--status"])
    if not fw_on:
        threats.append({"title": "[HIGH] Firewall is off", "severity": "high",
                        "findings": ["Your machine accepts unsolicited inbound connections"],
                        "recommendation": "Turn on the firewall", "fix_action": "enable_firewall"})
    if not gk_on:
        threats.append({"title": "[HIGH] Gatekeeper is off", "severity": "high",
                        "findings": ["Unsigned/untrusted apps can run freely"],
                        "recommendation": "Enable Gatekeeper", "fix_action": "enable_gatekeeper"})
    if not sip_on:
        threats.append({"title": "[MEDIUM] System Integrity Protection is off", "severity": "medium",
                        "findings": ["Core system files are unprotected"],
                        "recommendation": "Re-enable SIP from Recovery: csrutil enable"})
    return {"vpn": vpn, "firewall": fw_on, "sip": sip_on, "gatekeeper": gk_on,
            "threats": threats, "clean": len(threats) == 0,
            "summary": f"VPN {'on' if vpn else 'off'}, firewall {'on' if fw_on else 'OFF'}, "
                       f"SIP {'on' if sip_on else 'OFF'}, Gatekeeper {'on' if gk_on else 'OFF'}."}


def check_software_updates() -> dict:
    """Are OS/app SECURITY PATCHES pending? Outdated software is the #1 real-world
    entry point, so this is a core hygiene check. Read-only listing via the OS adapter
    (softwareupdate / Windows Update Agent / apt|dnf) — it NEVER installs; applying an
    update is a Tier-3 action the user does themselves."""
    from oslayer import current
    if not current().capabilities().get("patch_check"):
        return {"supported": False, "pending": 0, "threats": [], "clean": True,
                "summary": "Patch check not supported on this OS"}
    u = current().pending_updates()
    count = u.get("count", 0)
    sec   = u.get("security_count", 0)
    threats = []
    if count > 0:
        sev = "high" if sec > 0 else "medium"
        threats.append({
            "title": f"[{sev.upper()}] {count} pending software update(s)"
                     + (f" ({sec} security)" if sec else ""),
            "severity": sev,
            "findings": (u.get("updates") or [u.get("detail", "")])[:8],
            "recommendation": "Install pending updates — unpatched software is the most common way "
                              "machines get compromised. macOS: System Settings → General → Software "
                              "Update. Windows: Settings → Windows Update.",
        })
    return {"supported": True, "pending": count, "security_pending": sec,
            "updates": u.get("updates", []), "threats": threats, "clean": count == 0,
            "summary": u.get("detail", "")}


def check_ip_reputation(ip: str) -> dict:
    api_key = __import__("os").getenv("ABUSEIPDB_API_KEY","")
    private = any(ip.startswith(p) for p in ["127.","192.168.","10.","172."])
    if private: return {"ip": ip, "is_private": True, "clean": True}
    # Already blocked by the user? Don't re-alert on it.
    try:
        from tools.recon_tools import blocked_ips
        if ip in blocked_ips():
            return {"ip": ip, "blocked": True, "clean": True, "threats": []}
    except Exception:
        pass
    if not api_key: return {"ip": ip, "note": "Set ABUSEIPDB_API_KEY for reputation checks", "clean": True}
    try:
        import requests
        r = requests.get("https://api.abuseipdb.com/api/v2/check",
            headers={"Key": api_key, "Accept": "application/json"},
            params={"ipAddress": ip, "maxAgeInDays": 90}, timeout=8)
        if r.status_code == 200:
            d = r.json().get("data",{})
            score = d.get("abuseConfidenceScore",0)
            # Thresholds tuned to cut noise: scores under 50 are mostly random
            # reports on shared cloud/CDN IPs and are NOT treated as threats.
            return {
                "ip": ip, "abuse_score": score,
                "country": d.get("countryCode",""), "isp": d.get("isp",""),
                "verdict": "MALICIOUS" if score>=75 else "SUSPICIOUS" if score>=50 else "CLEAN",
                "clean":   score < 50,
                "threats": [{
                    "title": f"Malicious IP {ip} — abuse score {score}/100, {d.get('totalReports',0)} reports",
                    "severity": "high" if score >= 75 else "medium",
                    "findings": [f"Your Mac connected to {ip} ({d.get('countryCode','')}, {d.get('isp','')}), "
                                 f"reported by {d.get('totalReports',0)} users (abuse score {score}/100)."],
                    "recommendation": "This is a known-bad address. Block it (below), then find which app is "
                                      "contacting it — it may be malware, adware, or a tracker. If you don't "
                                      "recognise it, quit that app and run a full scan.",
                    "fix_action": f"block_ip:{ip}",
                }] if score >= 50 else [],
            }
    except Exception as e:
        return {"error": str(e)}
    return {"ip": ip, "verdict": "UNKNOWN"}
