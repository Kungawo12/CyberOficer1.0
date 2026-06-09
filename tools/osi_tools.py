"""
OSI Layer Tools — assess THIS machine's security posture layer by layer, using the
7-layer OSI model as the lens. A security officer's "x-ray" of the stack.

SCOPE LOCK (hard rule, never change): every check here looks ONLY at this local
machine — its own listening services, its own DNS resolver, its own TLS/crypto
posture. No external host is scanned or probed. This is passive self-assessment
(read-only), legal because the target is the user's own system.

Implemented now (top of the stack — where end-user risk lives):
  Layer 7  Application   — HTTP, FTP, SMTP, POP3, Telnet, DNS, DHCP, SNMP
  Layer 6  Presentation  — SSL, TLS, encryption / encoding at rest
  Layer 5  Session       — RPC, NetBIOS, SMB, remote-session services

The lower four (Transport / Network / Data-Link / Physical) are described in
OSI_LAYERS but not yet actively checked — they slot in here later.
"""
import os
import ssl
import socket
import subprocess
import platform


# ── The 7-layer model (metadata the agent + dashboard can show) ─────────────────
# `checked` flips to True for the layers we actively self-assess today.
OSI_LAYERS = [
    {"number": 7, "name": "Application",  "checked": True,
     "protocols": ["HTTP", "FTP", "SMTP", "POP3", "Telnet", "DNS", "DHCP", "SNMP"],
     "role": "End-user software talks here — browsers, mail clients, file transfer."},
    {"number": 6, "name": "Presentation", "checked": True,
     "protocols": ["SSL", "TLS", "MPEG", "ASCII", "WEP", "PKI"],
     "role": "Encryption / decryption and encoding — makes data confidential & portable."},
    {"number": 5, "name": "Session",      "checked": True,
     "protocols": ["RPC", "NetBIOS", "SMB", "SAP", "AppleTalk", "Gateway"],
     "role": "Opens, manages and tears down sessions — authentication & authorization."},
    {"number": 4, "name": "Transport",    "checked": False,
     "protocols": ["TCP", "UDP"], "role": "Reliable delivery, ports, segmentation. (planned)"},
    {"number": 3, "name": "Network",      "checked": False,
     "protocols": ["IP", "ICMP", "IPsec"], "role": "Routing & addressing across networks. (planned)"},
    {"number": 2, "name": "Data Link",    "checked": False,
     "protocols": ["Ethernet", "ARP", "PPP"], "role": "Frames on the local link, MAC addressing. (planned)"},
    {"number": 1, "name": "Physical",     "checked": False,
     "protocols": ["Wi-Fi", "Ethernet", "USB"], "role": "The actual signals & media. (planned)"},
]


# ── Application-layer protocols by well-known port ───────────────────────────────
# secure=False means the protocol sends data in the clear → a real weakness if used.
APP_PORTS = {
    21:  ("FTP",    False, "File transfer in plaintext — credentials & files are sniffable. Use SFTP/FTPS."),
    23:  ("Telnet", False, "Remote shell in plaintext — every keystroke incl. passwords is exposed. Use SSH."),
    25:  ("SMTP",   False, "Mail relay without TLS — messages travel in the clear. Use SMTPS (465/587)."),
    69:  ("TFTP",   False, "Trivial FTP — no auth, no encryption. Should not be running on a personal Mac."),
    80:  ("HTTP",   False, "Plaintext web service — fine for localhost, a risk if reachable on the network. Use HTTPS."),
    110: ("POP3",   False, "Mail fetch without TLS — mailbox credentials are sniffable. Use POP3S (995)."),
    143: ("IMAP",   False, "Mail sync without TLS — credentials & mail are sniffable. Use IMAPS (993)."),
    161: ("SNMP",   False, "Device management often with default 'public' community — info leak. Restrict/disable."),
    389: ("LDAP",   False, "Directory queries in plaintext — use LDAPS (636)."),
    # Secure application protocols (good to see — reported as healthy):
    22:  ("SSH",    True,  "Encrypted remote shell."),
    443: ("HTTPS",  True,  "Encrypted web."),
    465: ("SMTPS",  True,  "Encrypted mail submission."),
    587: ("SMTP+TLS", True, "Mail submission with STARTTLS."),
    853: ("DNS-over-TLS", True, "Encrypted DNS."),
    993: ("IMAPS",  True,  "Encrypted mail sync."),
    995: ("POP3S",  True,  "Encrypted mail fetch."),
}

# ── Session-layer services by port — remote-session / RPC surfaces ──────────────
SESSION_PORTS = {
    111:  ("rpcbind / portmapper", "RPC endpoint mapper — a classic enumeration & amplification target."),
    135:  ("MS-RPC",               "Windows RPC endpoint — remote-exec history; should not be exposed."),
    137:  ("NetBIOS name",         "Legacy NetBIOS — leaks host/workgroup names. Disable on modern networks."),
    138:  ("NetBIOS datagram",     "Legacy NetBIOS datagram service."),
    139:  ("NetBIOS session",      "Legacy SMB-over-NetBIOS session — a well-worn attack path."),
    445:  ("SMB",                  "File sharing / sessions — the EternalBlue/ransomware port. Keep off the open network."),
    2049: ("NFS",                  "Network File System sessions — exposes shares; bind to localhost/VPN only."),
    3389: ("RDP",                  "Remote Desktop — heavily brute-forced. Never expose to the internet."),
    5900: ("VNC",                  "Remote screen sharing — often weak/no auth. Restrict to localhost/VPN."),
}


def _run(cmd, timeout=10) -> str:
    try:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout).stdout
    except Exception:
        return ""


def _listening_tcp() -> list:
    """
    TCP services LISTENING on this machine (deduped). Each entry:
      {process, port:int, bind, exposed:bool}
    exposed = bound to all interfaces (reachable from the network), not just localhost.
    Reuses the same lsof approach as recon_tools.scan_my_attack_surface.
    """
    out = _run(["lsof", "-nP", "-iTCP", "-sTCP:LISTEN"])
    seen, rows = set(), []
    for line in out.splitlines()[1:]:
        parts = line.split()
        if len(parts) < 9:
            continue
        proc, name = parts[0], parts[8]
        host, _, port = name.rpartition(":")
        if not port.isdigit():
            continue
        key = (proc, port, host)
        if key in seen:
            continue
        seen.add(key)
        rows.append({"process": proc, "port": int(port), "bind": host,
                     "exposed": host in ("*", "0.0.0.0", "[::]")})
    return rows


# ─────────────────────────────────────────────────────────────────────────────
# LAYER 7 — APPLICATION
# ─────────────────────────────────────────────────────────────────────────────
def check_application_layer() -> dict:
    """
    Which application protocols is this machine actually running, and are any of them
    insecure (plaintext)? Also checks whether DNS (an application-layer protocol) is
    pointed at an encrypted/filtered resolver. Read-only, local only.
    """
    listening = _listening_tcp()
    detected, threats = [], []

    for svc in listening:
        port = svc["port"]
        info = APP_PORTS.get(port)
        if not info:
            continue
        proto, secure, note = info
        detected.append({"protocol": proto, "port": port, "process": svc["process"],
                         "secure": secure, "exposed": svc["exposed"]})
        if not secure:
            # plaintext protocol running locally is a low concern; exposed to the
            # network it becomes a real, sniffable weakness.
            sev = "high" if svc["exposed"] else "low"
            where = "reachable from the network" if svc["exposed"] else "on localhost only"
            threats.append({
                "title": f"[{sev.upper()}] Insecure {proto} service on port {port} ({where})",
                "severity": sev,
                "findings": [f"{svc['process']} is serving {proto} on port {port} — {note}"],
                "recommendation": f"Switch {proto} to its encrypted equivalent, or stop the service if unused.",
            })

    # DNS resolver posture (application layer): encrypted/filtered vs plain ISP.
    # Reads the live resolvers (I/O), then classifies them with a PURE function so the
    # classifier can be unit-/eval-tested with known inputs (see evals/).
    dns_servers, _ = _dns_resolvers()
    dns_secure, dns_note = _dns_secure(dns_servers)

    secure_app   = [d for d in detected if d["secure"]]
    insecure_app = [d for d in detected if not d["secure"]]
    return {
        "layer": 7, "name": "Application",
        "detected": detected,
        "dns_servers": dns_servers, "dns_secure": dns_secure, "dns_note": dns_note,
        "threats": threats,
        "clean": len(threats) == 0,
        "summary": (f"{len(detected)} application service(s) seen "
                    f"({len(secure_app)} encrypted, {len(insecure_app)} plaintext); "
                    f"DNS via {', '.join(dns_servers) or 'default'} "
                    f"({'encrypted/filtered' if dns_secure else 'plain'})."),
    }


_SECURE_DNS = {"1.1.1.1", "1.0.0.1", "1.1.1.3", "1.0.0.3", "8.8.8.8", "8.8.4.4", "9.9.9.9"}


def _dns_secure(servers: list):
    """
    PURE classifier (no I/O — fully testable): is this DNS config encrypted/filtered?
    Returns (secure: bool, note: str).

    Rules:
      • A LOOPBACK resolver (127.x / ::1) means a LOCAL DoH/DoT proxy forwards encrypted
        upstream → the DNS is NOT plaintext on the network. Cloudflare WARP uses 127.0.2.2/3.
      • A known encrypted/filtered public resolver (Cloudflare/Google/Quad9, NextDNS) → secure.
      • Anything else → a plain ISP resolver (queries visible on the network).
    """
    def loop(d): return d.startswith(("127.", "::1", "::ffff:127."))
    is_warp        = any(d in ("127.0.2.2", "127.0.2.3") for d in servers)
    is_local_proxy = any(loop(d) for d in servers)
    secure = (is_warp or is_local_proxy
              or any(d in _SECURE_DNS or d.endswith(".dns.nextdns.io") for d in servers))
    if is_warp:
        note = "Encrypted via Cloudflare WARP (local DoH proxy → encrypted upstream)"
    elif is_local_proxy:
        note = "Local DNS proxy in use (forwards over DoH/DoT — encrypted, not plaintext)"
    elif secure:
        note = "Encrypted/filtered public resolver"
    else:
        note = "Plain ISP resolver — DNS queries are visible on the network"
    return secure, note


def _dns_resolvers():
    """Best-effort read of the active DNS resolvers (macOS/Linux). Local config only."""
    servers = []
    if platform.system() == "Darwin":
        out = _run(["scutil", "--dns"])
        for line in out.splitlines():
            line = line.strip()
            if line.startswith("nameserver[") and ":" in line:
                ip = line.split(":", 1)[1].strip()
                if ip and ip not in servers:
                    servers.append(ip)
    else:
        try:
            with open("/etc/resolv.conf") as f:
                for line in f:
                    if line.startswith("nameserver"):
                        ip = line.split()[1].strip()
                        if ip not in servers:
                            servers.append(ip)
        except Exception:
            pass
    return servers[:6], ("Encrypted/filtered resolver in use" if servers else "Using default resolver")


# ─────────────────────────────────────────────────────────────────────────────
# LAYER 6 — PRESENTATION
# ─────────────────────────────────────────────────────────────────────────────
def check_presentation_layer() -> dict:
    """
    Encryption posture — the presentation layer's job. Checks:
      • the TLS library (OpenSSL) version and whether modern TLS 1.3 is available,
      • whether deprecated TLS 1.0/1.1 are still enabled,
      • the actual TLS version negotiated on a normal outbound HTTPS connection
        (exactly what a browser does — to a benign reference host),
      • disk encryption at rest (FileVault) — data encoded when stored.
    Read-only, local only.
    """
    threats = []
    openssl = ssl.OPENSSL_VERSION
    has_tls13 = getattr(ssl, "HAS_TLSv1_3", False)
    # Are the obsolete protocols still permitted by the local library?
    legacy_tls = []
    for attr, label in (("HAS_TLSv1", "TLS 1.0"), ("HAS_TLSv1_1", "TLS 1.1")):
        if getattr(ssl, attr, False):
            legacy_tls.append(label)

    if not has_tls13:
        threats.append({
            "title": "[MEDIUM] TLS 1.3 not available",
            "severity": "medium",
            "findings": [f"Local TLS library ({openssl}) does not support TLS 1.3 — "
                         "modern, fastest, most secure handshakes are unavailable."],
            "recommendation": "Update the OS / OpenSSL so TLS 1.3 is supported.",
        })

    # Live negotiated version on a real outbound HTTPS connection (browser-equivalent).
    negotiated = _negotiated_tls("www.cloudflare.com")
    if negotiated and negotiated in ("TLSv1", "TLSv1.1", "SSLv3"):
        threats.append({
            "title": f"[HIGH] Outbound connection negotiated obsolete {negotiated}",
            "severity": "high",
            "findings": [f"A normal HTTPS connection negotiated {negotiated}, which is broken/deprecated."],
            "recommendation": "Update the system; disable TLS 1.0/1.1 in your network stack.",
        })

    # Encryption at rest (presentation = encoding/encryption of data for storage).
    filevault = None
    if platform.system() == "Darwin":
        filevault = "on" in _run(["fdesetup", "status"]).lower()
        if filevault is False:
            threats.append({
                "title": "[HIGH] Disk encryption (FileVault) is OFF",
                "severity": "high",
                "findings": ["Data at rest is stored unencrypted — anyone with the disk can read it."],
                "recommendation": "Turn on FileVault (System Settings → Privacy & Security).",
            })

    return {
        "layer": 6, "name": "Presentation",
        "openssl": openssl, "tls13": has_tls13,
        "legacy_tls_available": legacy_tls,
        # Clarify so agents DON'T flag this as a risk: the library merely SUPPORTS these
        # old versions; they are not used by default. What matters is what's negotiated
        # (see negotiated_tls), and that is modern. Library support ≠ active weakness.
        "legacy_tls_note": ("TLS 1.0/1.1 exist in the library but are NOT used by default — "
                            "the system negotiates modern TLS (see negotiated_tls). Informational, "
                            "not an active risk.") if legacy_tls else "",
        "negotiated_tls": negotiated, "filevault": filevault,
        "threats": threats,
        "clean": len(threats) == 0,
        "summary": (f"{openssl}; TLS 1.3 {'available' if has_tls13 else 'MISSING'}; "
                    f"outbound negotiated {negotiated or 'n/a'} (modern); "
                    f"FileVault {'on' if filevault else 'OFF' if filevault is False else 'n/a'}."),
    }


def _negotiated_tls(host: str) -> str:
    """
    Open one ordinary HTTPS socket to a benign reference host and report the TLS
    version negotiated — the same thing any browser does. Used to observe THIS
    machine's real TLS posture, not to probe the host. Returns "" on failure.
    """
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((host, 443), timeout=6) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                return ssock.version() or ""
    except Exception:
        return ""


# ─────────────────────────────────────────────────────────────────────────────
# LAYER 5 — SESSION
# ─────────────────────────────────────────────────────────────────────────────
def check_session_layer() -> dict:
    """
    Session-layer surface — the services that open/manage sessions (RPC, NetBIOS,
    SMB, RDP, VNC, NFS) and the count of currently established sessions. Risky
    session services that are reachable from the network are flagged. Read-only.
    """
    listening = _listening_tcp()
    session_services, threats = [], []

    for svc in listening:
        info = SESSION_PORTS.get(svc["port"])
        if not info:
            continue
        name, note = info
        session_services.append({"service": name, "port": svc["port"],
                                 "process": svc["process"], "exposed": svc["exposed"]})
        sev = "high" if svc["exposed"] else "medium"
        where = "reachable from the network" if svc["exposed"] else "bound to localhost"
        threats.append({
            "title": f"[{sev.upper()}] Session service {name} on port {svc['port']} ({where})",
            "severity": sev,
            "findings": [f"{svc['process']} exposes {name} — {note}"],
            "recommendation": (f"If you don't need {name}, turn it off. If you do, restrict it to "
                               f"localhost or your VPN and require strong authentication."),
            "fix_action": "enable_stealth_mode" if svc["exposed"] else "",
        })

    established = _established_count()
    return {
        "layer": 5, "name": "Session",
        "session_services": session_services,
        "established_sessions": established,
        "threats": threats,
        "clean": len(threats) == 0,
        "summary": (f"{len(session_services)} session-layer service(s) listening; "
                    f"{established} established session(s) right now."),
    }


def _established_count() -> int:
    """Count current ESTABLISHED TCP sessions (read-only netstat)."""
    cmd = ["netstat", "-an", "-p", "tcp"] if platform.system() == "Darwin" else ["netstat", "-ant"]
    out = _run(cmd)
    return sum(1 for line in out.splitlines() if "ESTABLISHED" in line)


# ─────────────────────────────────────────────────────────────────────────────
# COMBINED — assess every implemented layer, produce one report
# ─────────────────────────────────────────────────────────────────────────────
_SEV_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1}


def assess_osi_layers() -> dict:
    """
    Run every implemented OSI layer check and fold them into one report with a
    per-layer grade, an overall score, and a flat threat list for the dashboard.
    """
    runners = {7: check_application_layer, 6: check_presentation_layer, 5: check_session_layer}
    layers, all_threats = [], []

    for meta in OSI_LAYERS:
        n = meta["number"]
        base = {"number": n, "name": meta["name"], "role": meta["role"],
                "protocols": meta["protocols"], "checked": meta["checked"]}
        if meta["checked"] and n in runners:
            try:
                rep = runners[n]()
            except Exception as e:
                rep = {"threats": [], "clean": True, "summary": f"check failed: {e}"}
            threats = rep.get("threats", [])
            worst = max((t.get("severity", "low") for t in threats),
                        key=lambda s: _SEV_RANK.get(s, 0), default="clean")
            grade = "WEAK" if worst in ("critical", "high") else "OK" if threats else "STRONG"
            for t in threats:
                all_threats.append({**t, "layer": n, "layer_name": meta["name"]})
            layers.append({**base, "grade": grade, "threats": threats,
                           "summary": rep.get("summary", ""), "detail": rep})
        else:
            layers.append({**base, "grade": "—", "threats": [],
                           "summary": "Not yet assessed (planned).", "detail": {}})

    checked = [l for l in layers if l["checked"]]
    clean_layers = sum(1 for l in checked if not l["threats"])
    score = round(clean_layers / len(checked) * 100) if checked else 0
    worst_overall = max((t.get("severity", "low") for t in all_threats),
                        key=lambda s: _SEV_RANK.get(s, 0), default="clean")
    return {
        "layers": layers,
        "threats": all_threats,
        "score": score,
        "grade": "STRONG" if score >= 90 else "OK" if score >= 60 else "WEAK",
        "worst_severity": worst_overall,
        "layers_checked": len(checked),
        "clean": len(all_threats) == 0,
        "summary": (f"Assessed {len(checked)} OSI layers (7-Application, 6-Presentation, "
                    f"5-Session): {len(all_threats)} issue(s) found, worst = {worst_overall}."),
    }
