"""
Website Safety Tools — PASSIVE assessment only.

Answers one question: "Is this website safe for ME to interact with?"

STRICT BOUNDARY (do not change — this is what keeps CyberOfficer defensive/legal):
  This module ONLY does what an ordinary browser + public reputation services do:
    - one normal HTTPS GET request (like loading the page)
    - a TLS handshake to read the public certificate
    - a DNS lookup
    - third-party reputation lookups (VirusTotal URL, AbuseIPDB on the resolved IP)
  It performs NO vulnerability probing, NO port scanning, NO payload injection,
  NO fuzzing, and NO attempt to find or exploit weaknesses in the target.
  Active scanning of systems you do not own is explicitly excluded by design.
"""
import re, ssl, socket, datetime
from urllib.parse import urlparse

# Brand names commonly impersonated by phishing/typosquat domains.
LOOKALIKE_BRANDS = ["paypal","apple","microsoft","google","amazon","netflix",
                    "facebook","instagram","bankofamerica","wellsfargo","chase",
                    "coinbase","binance","outlook","office365","dropbox"]
SUSPICIOUS_TLDS  = {".zip",".mov",".xyz",".top",".tk",".gq",".ml",".cf",".click",".country",".kim"}

SECURITY_HEADERS = {
    "content-security-policy":   "Content-Security-Policy (XSS/clickjacking defense)",
    "strict-transport-security": "HSTS (forces HTTPS)",
    "x-frame-options":           "X-Frame-Options (clickjacking defense)",
    "x-content-type-options":    "X-Content-Type-Options (MIME-sniffing defense)",
    "referrer-policy":           "Referrer-Policy (referrer leak defense)",
    "permissions-policy":        "Permissions-Policy (camera/mic/location control)",
}


def _normalize(url: str) -> str:
    if not re.match(r"^https?://", url, re.I):
        url = "https://" + url
    return url


def _check_tls(host: str, port: int = 443) -> dict:
    """
    Read the public TLS certificate AND the negotiated encryption (handshake only).
    We capture three things: is the cert valid, how long until it expires, and —
    new — WHICH TLS version + cipher strength the server actually uses.
    """
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((host, port), timeout=8) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                cert    = ssock.getpeercert()
                version = ssock.version()        # e.g. "TLSv1.3" / "TLSv1.0"
                cipher  = ssock.cipher()         # (cipher_name, proto, secret_bits)
        not_after = cert.get("notAfter")
        days_left = None
        if not_after:
            expires = datetime.datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z")
            days_left = (expires - datetime.datetime.utcnow()).days
        issuer = dict(x[0] for x in cert.get("issuer", [])).get("organizationName", "")
        return {"valid": True, "issuer": issuer, "days_left": days_left, "expires": not_after,
                "version": version,
                "cipher_name": cipher[0] if cipher else "",
                "cipher_bits": cipher[2] if cipher else None,
                "hostname_matched": True}
    except ssl.SSLCertVerificationError as e:
        return {"valid": False, "error": f"Certificate verification failed: {e.reason if hasattr(e,'reason') else e}"}
    except Exception as e:
        return {"valid": False, "error": str(e)}


def _check_headers(url: str) -> dict:
    """
    One ordinary GET request. We read: the security headers present/missing, whether
    cookies are protected (Secure/HttpOnly flags), and whether the server leaks its
    software version (an info-disclosure weakness attackers use to pick exploits).
    """
    try:
        import requests
        r = requests.get(url, timeout=10, allow_redirects=True,
                         headers={"User-Agent": "Mozilla/5.0 (CyberOfficer SafetyCheck)"})
        present = {h for h in r.headers.keys() if h.lower() in SECURITY_HEADERS}
        missing = [SECURITY_HEADERS[h] for h in SECURITY_HEADERS if h not in {p.lower() for p in present}]

        # Cookies: a session cookie WITHOUT 'Secure' can be stolen over the network.
        insecure_cookies = []
        for c in r.cookies:
            flags = []
            if not c.secure:
                flags.append("not Secure")
            if not (c.has_nonstandard_attr("HttpOnly") or c.has_nonstandard_attr("httponly")):
                flags.append("not HttpOnly")
            if flags:
                insecure_cookies.append(f"{c.name} ({', '.join(flags)})")

        return {
            "status_code":    r.status_code,
            "final_url_https": r.url.lower().startswith("https://"),
            "redirected":     r.url.rstrip("/") != url.rstrip("/"),
            "present_headers": sorted(p for p in present),
            "missing_headers": missing,
            "insecure_cookies": insecure_cookies,
            "server_banner":  r.headers.get("Server", ""),      # e.g. "Apache/2.4.49" = version leak
        }
    except Exception as e:
        return {"error": str(e)}


def _check_google_safebrowsing(url: str) -> dict:
    """
    Ask Google Safe Browsing whether this exact URL is on Google's malware/phishing
    blocklist — the SAME list Chrome uses for its red 'Deceptive site ahead' screen.
    Passive: it's a reputation lookup, not a probe of the target. Free, but needs a
    free API key (GOOGLE_SAFEBROWSING_API_KEY); skips cleanly if not set.
    """
    import os
    key = os.getenv("GOOGLE_SAFEBROWSING_API_KEY", "").strip()
    if not key:
        return {"checked": False}
    try:
        import requests
        body = {
            "client": {"clientId": "cyberofficer", "clientVersion": "1.0"},
            "threatInfo": {
                "threatTypes": ["MALWARE", "SOCIAL_ENGINEERING",
                                "UNWANTED_SOFTWARE", "POTENTIALLY_HARMFUL_APPLICATION"],
                "platformTypes": ["ANY_PLATFORM"],
                "threatEntryTypes": ["URL"],
                "threatEntries": [{"url": url}],
            },
        }
        r = requests.post(
            "https://safebrowsing.googleapis.com/v4/threatMatches:find",
            params={"key": key}, json=body, timeout=8)
        data = r.json() if r.ok else {}
        matches = data.get("matches", [])
        if matches:
            kinds = sorted({m.get("threatType", "THREAT") for m in matches})
            return {"checked": True, "flagged": True, "threat_types": kinds}
        return {"checked": True, "flagged": False}
    except Exception:
        return {"checked": False}


def _phishing_signals(host: str) -> list:
    """Lightweight typosquat / phishing heuristics on the hostname (passive)."""
    findings = []
    h = host.lower()
    if h.startswith("xn--") or ".xn--" in h:
        findings.append("Punycode/IDN domain — possible homograph spoofing")
    for brand in LOOKALIKE_BRANDS:
        if brand in h and not h.endswith(f"{brand}.com") and f"{brand}." not in h:
            findings.append(f"Hostname contains '{brand}' but is not the official {brand}.com domain")
            break
    for tld in SUSPICIOUS_TLDS:
        if h.endswith(tld):
            findings.append(f"Suspicious/abused TLD ({tld})")
            break
    if h.count("-") >= 4:
        findings.append("Many hyphens in hostname — common in phishing domains")
    if re.match(r"^\d{1,3}(\.\d{1,3}){3}$", host):
        findings.append("Raw IP address instead of a domain name")
    return findings


def scan_website(url: str) -> dict:
    """
    Passive safety assessment of a URL. Aggregates TLS, security headers,
    domain/IP reputation, and phishing signals into one scored verdict.
    Returns a privacy-safe summary (no raw page content).
    """
    url  = _normalize(url)
    host = urlparse(url).hostname or ""
    if not host:
        return {"error": "Could not parse a hostname from the URL", "clean": True}

    findings, score = [], 100   # start at 100, deduct for problems

    # 1) DNS resolution
    resolved_ip = None
    try:
        resolved_ip = socket.gethostbyname(host)
    except Exception:
        findings.append({"severity": "medium", "msg": "Domain does not resolve (dead or invalid)"})
        score -= 20

    # 2) TLS certificate
    tls = _check_tls(host)
    if not tls.get("valid"):
        findings.append({"severity": "high", "msg": f"TLS problem: {tls.get('error','invalid certificate')}"})
        score -= 30
    elif tls.get("days_left") is not None and tls["days_left"] < 0:
        findings.append({"severity": "high", "msg": "TLS certificate has EXPIRED"})
        score -= 30
    elif tls.get("days_left") is not None and tls["days_left"] < 14:
        findings.append({"severity": "low", "msg": f"TLS certificate expires in {tls['days_left']} days"})
        score -= 5

    # TLS version + cipher strength (modern encryption?)
    ver = tls.get("version", "") or ""
    if ver in ("TLSv1", "TLSv1.0", "TLSv1.1"):
        findings.append({"severity": "high", "msg": f"Outdated encryption ({ver}) — should be TLS 1.2 or 1.3"})
        score -= 20
    bits = tls.get("cipher_bits")
    if bits and bits < 128:
        findings.append({"severity": "high", "msg": f"Weak cipher strength ({bits}-bit) — easier to break"})
        score -= 15

    # 3) Security headers
    hdr = _check_headers(url)
    if hdr.get("error"):
        findings.append({"severity": "medium", "msg": f"Could not load page: {hdr['error']}"})
        score -= 15
    else:
        if not hdr.get("final_url_https"):
            findings.append({"severity": "high", "msg": "Site does not use HTTPS"})
            score -= 25
        for missing in hdr.get("missing_headers", []):
            findings.append({"severity": "low", "msg": f"Missing security header: {missing}"})
            score -= 4
        # Cookies without Secure/HttpOnly can be stolen / read by scripts.
        for ck in hdr.get("insecure_cookies", []):
            findings.append({"severity": "medium", "msg": f"Cookie not fully protected: {ck}"})
            score -= 6
        # A server that broadcasts its exact version helps attackers pick exploits.
        banner = hdr.get("server_banner", "")
        if re.search(r"\d+\.\d+", banner):
            findings.append({"severity": "low", "msg": f"Server reveals its software version ({banner})"})
            score -= 3

    # 4) Reputation — reuse existing tools (VirusTotal URL + AbuseIPDB IP)
    try:
        from tools.email_tools import check_url_safety
        vt = check_url_safety(url)
        if vt.get("verdict") == "MALICIOUS":
            findings.append({"severity": "critical", "msg": f"VirusTotal: flagged malicious by {vt.get('malicious_engines','?')} engines"})
            score -= 50
        elif vt.get("verdict") == "SUSPICIOUS":
            findings.append({"severity": "medium", "msg": "URL matched suspicious heuristics"})
            score -= 15
    except Exception:
        pass

    # Google Safe Browsing — Google/Chrome's own malware + phishing blocklist.
    gsb = _check_google_safebrowsing(url)
    if gsb.get("flagged"):
        kinds = ", ".join(t.replace("_", " ").title() for t in gsb.get("threat_types", []))
        findings.append({"severity": "critical",
                         "msg": f"Google Safe Browsing: listed as {kinds}"})
        score -= 50

    if resolved_ip:
        try:
            from tools.network_tools import check_ip_reputation
            rep = check_ip_reputation(resolved_ip)
            if rep.get("verdict") == "MALICIOUS":
                findings.append({"severity": "critical", "msg": f"Host IP abuse score {rep.get('abuse_score')}/100 ({rep.get('country','')})"})
                score -= 40
            elif rep.get("verdict") == "SUSPICIOUS":
                findings.append({"severity": "medium", "msg": f"Host IP abuse score {rep.get('abuse_score')}/100"})
                score -= 15
        except Exception:
            pass

    # 5) Phishing / typosquat signals
    for sig in _phishing_signals(host):
        findings.append({"severity": "high", "msg": sig})
        score -= 15

    score = max(0, min(100, score))
    grade = ("SAFE" if score >= 80 else "CAUTION" if score >= 50 else "DANGEROUS")

    # Threats in the dict shape the orchestrator normalises.
    threats = [
        {"title": f"[{f['severity'].upper()}] {f['msg']}", "severity": f["severity"],
         "findings": [f["msg"]], "recommendation": "Be cautious interacting with this site"}
        for f in findings if f["severity"] in ("critical", "high")
    ]

    return {
        "scanned":     host,
        "safety_score": score,
        "grade":       grade,
        "tls":         tls,
        "headers":     {k: hdr.get(k) for k in ("present_headers", "missing_headers", "final_url_https")} if not hdr.get("error") else {"error": hdr["error"]},
        "all_findings": [f"[{f['severity']}] {f['msg']}" for f in findings],
        "threats":     threats,
        "clean":       grade == "SAFE",
        "summary":     f"{host}: safety {score}/100 ({grade}), {len(findings)} finding(s).",
    }
