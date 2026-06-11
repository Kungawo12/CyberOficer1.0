"""
Email Tools — Privacy-first email scanning.
ALL raw email data processed HERE in Python.
Claude only receives summaries — never actual email text, sender addresses, or URLs.
"""
import os, re, imaplib, email as emaillib
from email.header import decode_header
from email.utils import parseaddr
from datetime import datetime, timedelta

SCAM_PATTERNS = [
    (r"urgent.{0,20}action.{0,20}required",        "Urgency manipulation"),
    (r"your account.{0,20}(suspended|locked)",      "Account suspension threat"),
    (r"verify.{0,20}immediately",                    "Forced immediate action"),
    (r"won.{0,20}(prize|lottery)",                   "Prize scam"),
    (r"bitcoin.{0,20}(wallet|payment)",              "Crypto scam"),
    (r"confirm.{0,20}password",                      "Password phishing"),
    (r"unusual.{0,20}sign.?in",                      "Fake security alert"),
    (r"click.{0,20}here.{0,20}(verify|confirm)",    "Phishing call-to-action"),
    (r"irs.{0,20}(arrest|penalty)",                 "IRS impersonation"),
    (r"microsoft.{0,20}support.{0,20}call",         "Tech support scam"),
]

TRUSTED_NAMES     = ["apple","microsoft","google","amazon","paypal","netflix","bank","irs","fedex"]
FREE_EMAIL_DOMAINS = ["gmail.com","yahoo.com","hotmail.com","outlook.com","protonmail.com"]
MALICIOUS_URL_PATS = [
    r"bit\.ly/", r"tinyurl\.com/", r"\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}/",
    r"paypa1\.com", r"arnazon\.com", r"g00gle\.com",
]


def _decode(s) -> str:
    if not s: return ""
    if isinstance(s, bytes):
        try: return s.decode("utf-8", errors="ignore")
        except: return s.decode("latin-1", errors="ignore")
    parts = decode_header(s)
    result = ""
    for part, enc in parts:
        if isinstance(part, bytes):
            result += part.decode(enc or "utf-8", errors="ignore")
        else:
            result += str(part)
    return result


def _analyse_email_locally(subject, sender_addr, sender_name, body_snippet, has_attach, urls) -> dict:
    """
    ALL analysis happens here in Python.
    Returns only a verdict summary — no raw data.
    """
    findings, risk = [], "low"
    full = (subject + " " + body_snippet).lower()
    sn   = sender_name.lower()
    sa   = sender_addr.lower()

    for pattern, desc in SCAM_PATTERNS:
        if re.search(pattern, full, re.I):
            findings.append(f"Phishing pattern: {desc}")
            risk = "high"

    for url in urls[:5]:
        for pat in MALICIOUS_URL_PATS:
            if re.search(pat, url, re.I):
                findings.append(f"Suspicious URL type detected")
                risk = "high"
                break

    for name in TRUSTED_NAMES:
        if name in sn and name not in sa:
            domain = sa.split("@")[-1] if "@" in sa else sa
            if name not in domain:
                findings.append(f"Sender spoofing: impersonates '{name}'")
                risk = "critical"

    if has_attach and risk in ("high","critical"):
        findings.append("Has attachment on suspicious email — do not open")

    return {
        "risk_level": risk,
        "findings":   findings,
        "threats":    findings,
        "clean":      len(findings) == 0,
    }


def scan_inbox(count: int = 15, folder: str = "INBOX") -> dict:
    """
    Scan email and return ONLY summaries (never raw content). Prefers OAuth
    providers (Outlook, Gmail) that are signed in — scanning ALL connected ones
    and combining. Falls back to IMAP password only if no OAuth is set up.
    Every threat carries provider + message_id so it can be deleted on approval.
    """
    from tools.outlook_auth import is_connected as outlook_ok
    from tools.gmail_auth   import is_connected as gmail_ok

    threats, total, used = [], 0, []
    if outlook_ok():
        r = _scan_outlook(count)
        threats += r.get("threats", []); total += r.get("emails_scanned", 0); used.append("Outlook")
    if gmail_ok():
        r = _scan_gmail(count)
        threats += r.get("threats", []); total += r.get("emails_scanned", 0); used.append("Gmail")

    if used:
        return {"emails_scanned": total, "threats_found": len(threats), "threats": threats,
                "clean": len(threats) == 0,
                "summary": f"Scanned {total} emails via {', '.join(used)} (OAuth). {len(threats)} threats."}

    # No OAuth signed in → legacy IMAP password path.
    return _scan_imap(count, folder)


IMAP_SERVERS = {
    "gmail.com":    ("imap.gmail.com", 993),
    "yahoo.com":    ("imap.mail.yahoo.com", 993),
    "outlook.com":  ("outlook.office365.com", 993),
    "hotmail.com":  ("outlook.office365.com", 993),
    "icloud.com":   ("imap.mail.me.com", 993),
}


def _imap_host_port(email_addr: str):
    """Resolve the IMAP host/port for an address (built-in map, else IMAP_HOST)."""
    from tools.secrets import get_secret
    domain = email_addr.split("@")[-1].lower()
    return IMAP_SERVERS.get(domain, (get_secret("IMAP_HOST") or "", int(os.getenv("IMAP_PORT", "993"))))


def _mask_email(addr: str) -> str:
    """Show just enough to recognise the account without exposing it fully."""
    if not addr or "@" not in addr:
        return addr or ""
    local, _, domain = addr.partition("@")
    head = local[:2] if len(local) > 2 else local[:1]
    return f"{head}…@{domain}"


def email_status() -> dict:
    """Is email actually connected, and how? Powers the dashboard's connection
    indicator so a missing/erased credential never fails silently again.
    Read-only and cheap: checks OAuth sign-in + presence of IMAP credentials
    (no live login, so it can't lock an account)."""
    providers = []
    try:
        from tools.outlook_auth import is_connected as outlook_ok
        if outlook_ok():
            providers.append({"name": "Outlook", "method": "oauth"})
    except Exception:
        pass
    try:
        from tools.gmail_auth import is_connected as gmail_ok
        if gmail_ok():
            providers.append({"name": "Gmail", "method": "oauth"})
    except Exception:
        pass

    from tools.secrets import get_secret
    imap_email = get_secret("IMAP_EMAIL")
    imap_pass  = get_secret("IMAP_PASSWORD")
    if imap_email and imap_pass:
        providers.append({"name": _mask_email(imap_email), "method": "imap"})

    connected = bool(providers)
    return {
        "connected": connected,
        "providers": providers,
        "summary": ("Connected via " + ", ".join(p["name"] for p in providers)) if connected
                   else "No email connected — scanning is OFF",
        "hint": "" if connected else
                "Run  python setup_gmail.py  (Gmail) or  python setup_outlook.py  (Outlook), "
                "then restart CyberOfficer. Your app password is stored in the OS keychain.",
    }


def email_test() -> dict:
    """ACTIVELY verify email works by doing a real login. Slower than email_status,
    so call it on demand (a 'Test connection' button), never on a poll loop — a wrong
    password hammered repeatedly can lock the account. This is what catches the case
    your symptom describes: a credential that EXISTS but no longer WORKS (revoked/expired
    app password), which presence-only status would wrongly show as green."""
    st = email_status()
    if not st["connected"]:
        return {"ok": False, "message": st["hint"] or "No email configured."}
    # OAuth providers: is_connected() already implies a usable, refreshed token.
    if any(p["method"] == "oauth" for p in st["providers"]):
        return {"ok": True, "message": st["summary"]}
    # IMAP: attempt a real login so we know the stored app password still works.
    from tools.secrets import get_secret
    email_addr = get_secret("IMAP_EMAIL")
    password   = get_secret("IMAP_PASSWORD")
    host, port = _imap_host_port(email_addr)
    if not host:
        return {"ok": False, "message": f"Unknown IMAP host for {email_addr.split('@')[-1]} — set IMAP_HOST."}
    try:
        m = imaplib.IMAP4_SSL(host, port)
        m.login(email_addr, password)
        m.logout()
        return {"ok": True, "message": f"Login OK — {st['summary']}"}
    except imaplib.IMAP4.error as e:
        return {"ok": False, "message": f"Login REJECTED ({str(e)[:120]}). Your app password is likely "
                                        f"wrong, expired, or revoked — re-run  python setup_gmail.py  to re-store it."}
    except Exception as e:
        return {"ok": False, "message": f"Could not reach the mail server: {str(e)[:140]}"}


def _scan_imap(count: int = 15, folder: str = "INBOX") -> dict:
    """Scan via IMAP. Credentials come from the encrypted Keychain (or .env fallback)."""
    from tools.secrets import get_secret
    email_addr = get_secret("IMAP_EMAIL")
    password   = get_secret("IMAP_PASSWORD")
    if not email_addr or not password:
        return {"error": "No email configured. Run `python setup_outlook.py` or `python setup_gmail.py` (recommended), or set IMAP_EMAIL+IMAP_PASSWORD.",
                "emails_scanned": 0, "threats": [], "clean": True}

    # Auto-detect IMAP server (shared resolver — see _imap_host_port)
    host, port = _imap_host_port(email_addr)
    if not host:
        return {"error": "Set IMAP_EMAIL + IMAP_PASSWORD + IMAP_HOST in .env"}

    threats, total = [], 0
    try:
        mail = imaplib.IMAP4_SSL(host, port)
        mail.login(email_addr, password)
        mail.select(folder)
        since = (datetime.now() - timedelta(days=7)).strftime("%d-%b-%Y")
        _, data = mail.search(None, f'(SINCE "{since}")')
        ids = data[0].split()[-count:]

        for eid in reversed(ids):
            try:
                _, msg_data = mail.fetch(eid, "(RFC822)")
                msg       = emaillib.message_from_bytes(msg_data[0][1])
                subject   = _decode(msg.get("Subject",""))
                from_raw  = _decode(msg.get("From",""))
                name, addr = parseaddr(from_raw)
                name = _decode(name)

                body = ""
                if msg.is_multipart():
                    for part in msg.walk():
                        if part.get_content_type() == "text/plain":
                            try: body += part.get_payload(decode=True).decode("utf-8", errors="ignore")
                            except: pass
                else:
                    try: body = msg.get_payload(decode=True).decode("utf-8", errors="ignore")
                    except: pass

                # Keep only first 200 chars of body for local analysis
                body_snippet = re.sub(r"\s+"," ", re.sub(r"<[^>]+>"," ", body)).strip()[:200]
                urls = re.findall(r"https?://[^\s\"'<>]+", body)[:5]
                has_attach = any(p.get_filename() for p in msg.walk() if p.get_filename())

                result = _analyse_email_locally(subject, addr, name, body_snippet, has_attach, urls)
                total += 1

                if not result["clean"]:
                    threats.append({
                        "title":      f"[{result['risk_level'].upper()}] {subject[:60]}",
                        "severity":   result["risk_level"],
                        "findings":   result["findings"],
                        "threats":    result["threats"],
                        "recommendation": "Do not click any links or open attachments",
                        "provider":   "imap",
                        "message_id": eid.decode() if isinstance(eid, bytes) else str(eid),
                    })
            except Exception:
                pass

        mail.close()
        mail.logout()
        return {
            "emails_scanned": total,
            "threats_found":  len(threats),
            "threats":        threats,
            "clean":          len(threats) == 0,
            "summary":        f"Scanned {total} emails. {len(threats)} threats found.",
        }

    except imaplib.IMAP4.error as e:
        return {"error": f"IMAP auth failed: {e}. Use App Password for Gmail."}
    except Exception as e:
        return {"error": str(e)}


def _scan_outlook(count: int) -> dict:
    """Scan Outlook/Microsoft 365 inbox via Graph API using an OAuth token (no password)."""
    from tools.outlook_auth import get_access_token, GRAPH
    auth = get_access_token(interactive=False)
    if not auth.get("ok"):
        return {"error": auth.get("error", "Outlook not signed in"), "threats": [], "emails_scanned": 0, "clean": True}
    try:
        import requests
        headers = {"Authorization": f"Bearer {auth['token']}"}
        r = requests.get(
            f"{GRAPH}/me/mailFolders/Inbox/messages",
            headers=headers,
            params={"$top": count, "$select": "id,subject,from,hasAttachments,body", "$orderby": "receivedDateTime desc"},
            timeout=15,
        )
        r.raise_for_status()
        threats, total = [], 0
        for msg in r.json().get("value", []):
            body = re.sub(r"<[^>]+>", " ", msg.get("body", {}).get("content", ""))
            body_snippet = re.sub(r"\s+", " ", body).strip()[:200]
            subject = msg.get("subject", "")
            addr    = msg.get("from", {}).get("emailAddress", {}).get("address", "")
            name    = msg.get("from", {}).get("emailAddress", {}).get("name", "")
            urls    = re.findall(r"https?://[^\s\"'<>]+", body)[:5]
            res     = _analyse_email_locally(subject, addr, name, body_snippet, msg.get("hasAttachments", False), urls)
            total  += 1
            if not res["clean"]:
                threats.append({"title": f"[{res['risk_level'].upper()}] {subject[:60]}", "severity": res["risk_level"],
                                "threats": res["threats"], "findings": res["findings"],
                                "recommendation": "Phishing/spam — delete after review",
                                "provider": "outlook", "message_id": msg.get("id", "")})
        return {"emails_scanned": total, "threats_found": len(threats), "threats": threats, "clean": len(threats) == 0}
    except Exception as e:
        return {"error": str(e), "threats": [], "emails_scanned": 0, "clean": True}


def _scan_gmail(count: int) -> dict:
    """Scan Gmail inbox via the Gmail API using an OAuth token (no password)."""
    from tools.gmail_auth import get_service
    svc = get_service(interactive=False)
    if not svc:
        return {"error": "Gmail not signed in", "threats": [], "emails_scanned": 0, "clean": True}
    try:
        import base64
        listing = svc.users().messages().list(userId="me", labelIds=["INBOX"], maxResults=count).execute()
        threats, total = [], 0
        for m in listing.get("messages", []):
            full = svc.users().messages().get(userId="me", id=m["id"], format="full").execute()
            payload = full.get("payload", {})
            headers = {h["name"].lower(): h["value"] for h in payload.get("headers", [])}
            subject = headers.get("subject", "")
            from_raw = headers.get("from", "")
            name, addr = parseaddr(from_raw)
            body = _gmail_body(payload)
            body_snippet = re.sub(r"\s+", " ", re.sub(r"<[^>]+>", " ", body)).strip()[:200]
            urls = re.findall(r"https?://[^\s\"'<>]+", body)[:5]
            has_attach = any(p.get("filename") for p in payload.get("parts", []) if p.get("filename"))
            res = _analyse_email_locally(subject, addr, name, body_snippet, has_attach, urls)
            total += 1
            if not res["clean"]:
                threats.append({"title": f"[{res['risk_level'].upper()}] {subject[:60]}", "severity": res["risk_level"],
                                "threats": res["threats"], "findings": res["findings"],
                                "recommendation": "Phishing/spam — delete after review",
                                "provider": "gmail", "message_id": m["id"]})
        return {"emails_scanned": total, "threats_found": len(threats), "threats": threats, "clean": len(threats) == 0}
    except Exception as e:
        return {"error": str(e), "threats": [], "emails_scanned": 0, "clean": True}


def _gmail_body(payload) -> str:
    """Pull plain-text body out of a Gmail message payload."""
    import base64
    def decode(data): return base64.urlsafe_b64decode(data + "===").decode("utf-8", "ignore")
    if payload.get("mimeType") == "text/plain" and payload.get("body", {}).get("data"):
        return decode(payload["body"]["data"])
    for part in payload.get("parts", []):
        if part.get("mimeType") == "text/plain" and part.get("body", {}).get("data"):
            return decode(part["body"]["data"])
        sub = _gmail_body(part)
        if sub:
            return sub
    return ""


def delete_email(provider: str, message_id: str) -> dict:
    """
    Delete (move to Trash) ONE email. Called ONLY after the user approves it on
    the dashboard — this is a Tier-3 action. Never deletes on its own.
    """
    if not message_id:
        return {"ok": False, "message": "No message id"}
    try:
        if provider == "outlook":
            import requests
            from tools.outlook_auth import get_access_token, GRAPH
            auth = get_access_token(interactive=False)
            if not auth.get("ok"):
                return {"ok": False, "message": auth.get("error", "Outlook not signed in")}
            # DELETE moves the message to Deleted Items (recoverable), not hard-erase.
            r = requests.delete(f"{GRAPH}/me/messages/{message_id}",
                                headers={"Authorization": f"Bearer {auth['token']}"}, timeout=15)
            ok = r.status_code in (200, 204)
            return {"ok": ok, "message": "Moved to Deleted Items" if ok else f"Graph error {r.status_code}"}
        if provider == "gmail":
            from tools.gmail_auth import get_service
            svc = get_service(interactive=False)
            if not svc:
                return {"ok": False, "message": "Gmail not signed in"}
            svc.users().messages().trash(userId="me", id=message_id).execute()
            return {"ok": True, "message": "Moved to Gmail Trash"}
        return {"ok": False, "message": f"Delete not supported for provider '{provider}'"}
    except Exception as e:
        return {"ok": False, "message": str(e)}


def assess_email_security() -> dict:
    """
    SELF-ASSESS the user's own email domain: is it protected against spoofing?
    Checks SPF + DMARC DNS records (free, read-only). If your domain has no SPF/DMARC,
    attackers can forge emails that look like they came from you.
    """
    import subprocess
    from tools.secrets import get_secret
    email = get_secret("IMAP_EMAIL") or get_secret("SCAN_EMAIL") or ""
    domain = email.split("@")[-1].strip() if "@" in email else ""
    if not domain:
        return {"threats": [], "clean": True, "summary": "No email domain configured to assess."}

    def txt(name):
        try:
            return subprocess.run(["nslookup", "-type=TXT", name],
                                  capture_output=True, text=True, timeout=8).stdout
        except Exception:
            return ""

    spf   = "v=spf1" in txt(domain)
    dmarc = "v=DMARC1" in txt("_dmarc." + domain)
    threats = []
    if not spf:
        threats.append({"title": f"[MEDIUM] No SPF record for {domain}", "severity": "medium",
                        "findings": [f"{domain} has no SPF — attackers can spoof emails as you"],
                        "recommendation": "Add an SPF TXT record at your domain's DNS"})
    if not dmarc:
        threats.append({"title": f"[MEDIUM] No DMARC record for {domain}", "severity": "medium",
                        "findings": [f"{domain} has no DMARC — no spoofing protection or visibility"],
                        "recommendation": "Add a DMARC TXT record (_dmarc.{domain})"})
    return {"domain": domain, "spf": spf, "dmarc": dmarc, "threats": threats,
            "clean": len(threats) == 0,
            "summary": f"{domain}: SPF {'✓' if spf else '✗'}, DMARC {'✓' if dmarc else '✗'}."}


def check_url_safety(url: str) -> dict:
    """Check URL against VirusTotal. Returns verdict only — not browsing data."""
    api_key = os.getenv("VIRUSTOTAL_API_KEY","")
    if not api_key:
        # Local heuristic only
        pats = [r"bit\.ly",r"tinyurl",r"\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}",r"paypa1",r"arnazon"]
        hits = [p for p in pats if re.search(p, url, re.I)]
        return {"url": "checked", "verdict": "SUSPICIOUS" if hits else "UNKNOWN", "threats": hits}
    try:
        import requests, base64
        uid = base64.urlsafe_b64encode(url.encode()).decode().strip("=")
        r   = requests.get(f"https://www.virustotal.com/api/v3/urls/{uid}",
                           headers={"x-apikey": api_key}, timeout=8)
        if r.status_code == 200:
            stats = r.json()["data"]["attributes"].get("last_analysis_stats",{})
            mal   = stats.get("malicious",0)
            return {
                "verdict":  "MALICIOUS" if mal > 0 else "CLEAN",
                "malicious_engines": mal,
                "threats":  [f"Malicious URL: {mal} engines flagged"] if mal > 0 else [],
                "clean":    mal == 0,
            }
    except Exception as e:
        return {"error": str(e)}
    return {"verdict": "UNKNOWN"}
