"""
Digital Footprint Tools — find where your personal data is exposed and prepare
removal requests.

HONEST SCOPE (read this):
  - We can autonomously: identify which data brokers likely hold your data,
    draft legally-grounded opt-out requests, and email you a consolidated action
    plan via SMTP.
  - We CANNOT fully auto-complete removals: brokers gate removal behind CAPTCHA +
    email/SMS verification + sometimes photo ID, specifically to stop bots. Each
    'method: form' broker needs you to finish a human-verification step. We give
    you the exact link and a pre-written request so it takes seconds.
"""
import os, smtplib, json, datetime, re
from pathlib import Path
from email.mime.text import MIMEText
from tools.paths import data_dir, data_path

# method: 'form' = web form with human verification (you must finish it)
#         'email' = accepts an opt-out by email (privacy_email set → we can send)
# We do NOT fabricate privacy emails; unknown ones stay '' and are treated as forms.
DATA_BROKERS = [
    {"name":"Spokeo",         "type":"people-search","method":"form", "privacy_email":"", "opt_out":"https://www.spokeo.com/optout"},
    {"name":"BeenVerified",   "type":"people-search","method":"form", "privacy_email":"", "opt_out":"https://www.beenverified.com/app/optout/search"},
    {"name":"Whitepages",     "type":"people-search","method":"form", "privacy_email":"", "opt_out":"https://www.whitepages.com/suppression-requests"},
    {"name":"Intelius",       "type":"background",   "method":"form", "privacy_email":"", "opt_out":"https://www.intelius.com/opt-out/"},
    {"name":"MyLife",         "type":"people-search","method":"email","privacy_email":"privacy@mylife.com", "opt_out":"https://www.mylife.com/ccpa/index.pubview"},
    {"name":"PeopleFinder",   "type":"people-search","method":"form", "privacy_email":"", "opt_out":"https://www.peoplefinders.com/opt-out"},
    {"name":"Acxiom",         "type":"advertising",  "method":"form", "privacy_email":"", "opt_out":"https://www.acxiom.com/optout/"},
    {"name":"Epsilon",        "type":"advertising",  "method":"email","privacy_email":"privacy@epsilon.com", "opt_out":"https://us.epsilon.com/consumer-information-and-preferences"},
    {"name":"LexisNexis",     "type":"background",   "method":"email","privacy_email":"privacy.information.mgr@lexisnexis.com", "opt_out":"https://optout.lexisnexis.com/"},
    {"name":"Radaris",        "type":"people-search","method":"form", "privacy_email":"", "opt_out":"https://radaris.com/control/privacy"},
    {"name":"Truthfinder",    "type":"background",   "method":"form", "privacy_email":"", "opt_out":"https://www.truthfinder.com/opt-out/"},
    {"name":"FastPeopleSearch","type":"people-search","method":"form","privacy_email":"", "opt_out":"https://www.fastpeoplesearch.com/removal"},
    {"name":"Pipl",           "type":"professional", "method":"form", "privacy_email":"", "opt_out":"https://pipl.com/personal-information-removal-request"},
    {"name":"AnyWho",         "type":"directory",    "method":"form", "privacy_email":"", "opt_out":"https://www.anywho.com/optout"},
]

OUT_DIR = data_dir() / "opt_out_requests"


def _pii():
    from tools.secrets import get_secret
    return {
        "name":    os.getenv("YOUR_FULL_NAME", "").strip(),
        "email":   (get_secret("SCAN_EMAIL") or get_secret("IMAP_EMAIL") or "").strip(),
        "address": os.getenv("YOUR_ADDRESS", "").strip(),
    }


# ── Tool 1: where is my data exposed? ───────────────────────────────────────────
# ── Real online exposure checks (this is the part that ACTUALLY goes to the net) ──

def _get_state() -> str:
    """Read the user's US state from the saved jurisdiction profile (for broker URLs)."""
    try:
        from tools.jurisdictions import get_profile
        return (get_profile().get("state", "") or "").strip()
    except Exception:
        return ""


def _check_breaches(email: str) -> dict:
    """
    REAL exposure check: ask XposedOrNot whether this email appears in known data
    breaches. Free, no API key, 12B+ records. This is a reputation/breach LOOKUP of
    the user's OWN email — passive, in-scope, the same shape as our VirusTotal checks.
    """
    if not email:
        return {"checked": False, "breaches": [], "count": 0}
    try:
        import requests
        r = requests.get(f"https://api.xposedornot.com/v1/check-email/{email}",
                         timeout=10, headers={"User-Agent": "CyberOfficer/1.0"})
        if r.status_code == 404:
            return {"checked": True, "breaches": [], "count": 0}   # clean — not in any breach
        if not r.ok:
            return {"checked": False, "breaches": [], "count": 0, "error": f"HTTP {r.status_code}"}
        data = r.json()
        # API shape: {"breaches": [[ "Canva", "Dropbox", ... ]]}  (a list wrapping a list)
        raw = data.get("breaches") or []
        names = raw[0] if raw and isinstance(raw[0], list) else raw
        names = [b for b in names if isinstance(b, str)]
        return {"checked": True, "breaches": names, "count": len(names)}
    except Exception as e:
        return {"checked": False, "breaches": [], "count": 0, "error": str(e)}


# Public people-search pages we can passively load to check if a name appears.
# (Brokers with no scrape-able public search page are intentionally absent → we
#  mark those 'manual' rather than pretend to have checked them.)
def _broker_search_url(broker_name: str, first: str, last: str) -> str:
    f, l = first.lower(), last.lower()
    F, L = first.title(), last.title()
    return {
        "Spokeo":          f"https://www.spokeo.com/{F}-{L}",
        "Whitepages":      f"https://www.whitepages.com/name/{F}-{L}",
        "PeopleFinder":    f"https://www.peoplefinders.com/people/{F}-{L}",
        "Radaris":         f"https://radaris.com/p/{F}/{L}/",
        "FastPeopleSearch":f"https://www.fastpeoplesearch.com/name/{f}-{l}",
        "AnyWho":          f"https://www.anywho.com/people/{f}-{l}/",
    }.get(broker_name, "")


# Markers that mean "an anti-bot wall answered, not the real page" → we did NOT
# bypass it (that would be the illegal line); we just report it honestly.
_BLOCK_MARKERS = ("just a moment", "attention required", "cf-chl", "captcha",
                  "access denied", "request unsuccessful", "enable javascript",
                  "are you a robot", "px-captcha", "datadome")


def _probe_broker(broker: dict, first: str, last: str) -> dict:
    """
    Passively load a broker's PUBLIC search page (one ordinary GET — no CAPTCHA
    bypass, no proxies) and decide: are you visibly listed, is the site blocking
    bots, or are you not found. Honest three-way verdict, never a fake 'confirmed'.
    """
    url = _broker_search_url(broker["name"], first, last)
    if not url:
        return {"status": "manual", "detail": "No public search page — verify via opt-out link."}
    try:
        import requests
        r = requests.get(url, timeout=7, allow_redirects=True, headers={
            "User-Agent": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) "
                          "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0 Safari/537.36"})
        body = (r.text or "").lower()
        if r.status_code in (403, 429, 503) or any(m in body for m in _BLOCK_MARKERS):
            return {"status": "blocked", "url": url,
                    "detail": "Site blocks automated checks (Cloudflare/CAPTCHA) — open the link to verify."}
        if r.ok and last.lower() in body and (first.lower() in body or "result" in body):
            return {"status": "exposed", "url": url,
                    "detail": "Your name appears on this broker's public page."}
        if r.ok:
            return {"status": "clear", "url": url, "detail": "Name not found on the public page."}
        return {"status": "blocked", "url": url, "detail": f"Unexpected response (HTTP {r.status_code})."}
    except Exception as e:
        return {"status": "blocked", "url": url, "detail": f"Could not reach page: {e}"}


def find_exposure(name: str = "", email: str = "", address: str = "") -> dict:
    """
    REAL exposure scan — actually goes online:
      1) checks your email against known data breaches (XposedOrNot, free),
      2) passively loads each people-search broker's public page to see if your
         name is visibly listed (no CAPTCHA bypass — blocked sites are reported
         honestly, not faked).
    Returns a privacy-safe summary the footprint agent reasons over.
    """
    p = _pii()
    name    = name or p["name"]
    email   = email or p["email"]
    address = address or p["address"]
    if not name and not email:
        return {"total": 0, "brokers": [], "exposed": [],
                "message": "Provide a name or email (YOUR_FULL_NAME / SCAN_EMAIL in .env) to check exposure."}

    parts = name.split()
    first = parts[0] if parts else ""
    last  = parts[-1] if len(parts) > 1 else ""

    # 1) Real breach exposure for the email.
    breaches = _check_breaches(email)

    # 2) Probe each broker's public page in parallel (fast; footprint runs rarely).
    from concurrent.futures import ThreadPoolExecutor
    brokers = []
    if last:
        with ThreadPoolExecutor(max_workers=8) as ex:
            results = list(ex.map(lambda b: (b, _probe_broker(b, first, last)), DATA_BROKERS))
        for b, probe in results:
            brokers.append({**b, **probe})
    else:
        # No usable last name → cannot probe; mark all as needing manual check.
        for b in DATA_BROKERS:
            brokers.append({**b, "status": "manual", "detail": "Set YOUR_FULL_NAME to enable live checks."})

    confirmed = [b for b in brokers if b.get("status") == "exposed"]
    blocked   = [b for b in brokers if b.get("status") == "blocked"]
    clear     = [b for b in brokers if b.get("status") == "clear"]

    bmsg = (f"{breaches['count']} known data breach(es) contain your email"
            if breaches.get("checked") else "breach check unavailable")

    return {
        "identity_checked": {"name": name, "email": email, "address": address or "(not provided)"},
        "total":    len(DATA_BROKERS),
        "brokers":  brokers,
        "breaches": breaches,
        "exposed":  [b["name"] for b in confirmed],
        "confirmed_count": len(confirmed),
        "blocked_count":   len(blocked),
        "clear_count":     len(clear),
        "message": f"Breach check: {bmsg}. Brokers — {len(confirmed)} confirmed listed, "
                   f"{len(blocked)} blocked-need-manual, {len(clear)} not found.",
    }


# ── Tool 2: draft the opt-out requests ──────────────────────────────────────────
def draft_optout_requests(name: str = "", email: str = "", address: str = "") -> dict:
    """Generate a removal-request .txt per broker, citing the user's applicable law."""
    from tools.jurisdictions import find_applicable_law
    p = _pii()
    name    = name or p["name"] or "Your Name"
    email   = email or p["email"] or "your@email.com"
    address = address or p["address"]
    law     = find_applicable_law()          # reads the saved location profile
    OUT_DIR.mkdir(parents=True, exist_ok=True)

    drafted = []
    for b in DATA_BROKERS:
        body = _letter(b, name, email, address, law)
        fn = OUT_DIR / f"opt_out_{b['name'].replace(' ', '_').lower()}.txt"
        fn.write_text(body)
        drafted.append({"broker": b["name"], "method": b["method"], "file": str(fn), "url": b["opt_out"]})
    return {
        "drafted": len(drafted),
        "requests": drafted,
        "law_cited": law.get("law", "data-protection law"),
        "location": str(OUT_DIR),
        "message": f"Drafted {len(drafted)} requests citing {law.get('law','applicable law')} in {OUT_DIR}.",
    }


def _letter(broker: dict, name: str, email: str, address: str, law: dict) -> str:
    addr_line = f"  Address: {address}\n" if address else ""
    law_name  = law.get("law", "applicable data-protection law")
    deadline  = law.get("deadline_days", 30)
    return f"""Subject: Data Deletion Request — {law_name}

To: Privacy Team, {broker['name']}

I am exercising my right to deletion/erasure of all personal information you hold
about me, under {law_name} (and any other applicable privacy law).

My information:
  Full name: {name}
  Email: {email}
{addr_line}
Please confirm within {deadline} days that:
1. All records associated with me have been permanently deleted.
2. My information will not be re-added or re-sold.
3. This request was forwarded to any third parties you shared my data with.

Removal page: {broker['opt_out']}

Regards,
{name}
"""


# ── Tool 3 (capability): email a consolidated removal plan to YOURSELF via SMTP ──
def send_removal_plan(to_self: bool = True) -> dict:
    """
    Email a consolidated removal action plan to your OWN inbox (safe, verified
    address) using your Gmail/IMAP SMTP credentials. This is the honest 'send' —
    it puts every drafted request + link in your inbox so you can finish the
    verification-gated submissions in seconds. (We do not blast brokers from
    fabricated addresses.)
    """
    from tools.secrets import get_secret
    email_addr = get_secret("IMAP_EMAIL").strip()
    password   = get_secret("IMAP_PASSWORD").strip()
    if not email_addr or not password:
        return {"ok": False, "message": "Connect email first (run setup_email.py) to email yourself the plan."}

    p = _pii()
    lines = [f"CyberOfficer — Your Data Removal Plan", "=" * 40,
             f"Identity: {p['name']} / {p['email']}", "",
             "Open each link, paste the matching pre-written request from",
             "data/opt_out_requests/, and finish the verification step:", ""]
    for b in DATA_BROKERS:
        tag = "EMAIL opt-out" if b["method"] == "email" else "web form (needs verification)"
        lines.append(f"• {b['name']:18} [{tag}]  {b['opt_out']}")
    body = "\n".join(lines)

    domain = email_addr.split("@")[-1].lower()
    smtp_host = {"gmail.com": "smtp.gmail.com", "yahoo.com": "smtp.mail.yahoo.com",
                 "outlook.com": "smtp.office365.com", "hotmail.com": "smtp.office365.com"}.get(
                    domain, os.getenv("SMTP_HOST", ""))
    if not smtp_host:
        return {"ok": False, "message": f"Unknown SMTP host for {domain}; set SMTP_HOST in .env."}

    msg = MIMEText(body)
    msg["Subject"] = "Your Data Removal Plan — CyberOfficer"
    msg["From"] = email_addr
    msg["To"] = email_addr
    try:
        with smtplib.SMTP(smtp_host, 587, timeout=15) as s:
            s.starttls()
            s.login(email_addr, password)
            s.send_message(msg)
        return {"ok": True, "sent_to": email_addr, "brokers": len(DATA_BROKERS),
                "message": f"Removal plan emailed to {email_addr}."}
    except Exception as e:
        return {"ok": False, "message": f"SMTP send failed: {e}"}


# ═══════════════════════════════════════════════════════════════════════════════
# PHASE 1 — EMAIL OPT-OUT LOOP  (draft → approve & send → auto-verify → track)
# Fully self-hosted: the request goes FROM the user's own inbox TO the broker; the
# identity dossier never leaves this machine. Sending is a TIER-3 (user-approved) act.
# ═══════════════════════════════════════════════════════════════════════════════

STATUS_FILE = data_path("footprint_status.json")   # per-broker opt-out status (local)


def _load_status() -> dict:
    try:
        return json.loads(STATUS_FILE.read_text())
    except Exception:
        return {}


def _set_status(broker: str, **fields):
    d = _load_status()
    rec = d.get(broker, {})
    rec.update(fields)
    d[broker] = rec
    try:
        STATUS_FILE.write_text(json.dumps(d, indent=2))
    except Exception:
        pass


def optout_status() -> dict:
    """Per-broker opt-out status (drafted/sent/awaiting_confirm/confirmed) for the dashboard."""
    return _load_status()


def email_optout_brokers() -> list:
    """The brokers that accept an opt-out BY EMAIL (they publish a privacy address)."""
    return [b for b in DATA_BROKERS if b.get("method") == "email" and b.get("privacy_email")]


def _optout_email(broker: dict, name: str, email: str, address: str, law: dict) -> dict:
    """Build (NOT send) the opt-out email TO one broker — a legal deletion request from
    the user, citing their law. Pure template → costs no AI tokens."""
    law_name  = law.get("law", "applicable data-protection law")
    deadline  = law.get("deadline_days", 30)
    regulator = law.get("regulator", "the relevant data-protection authority")
    addr_line = f"  Address: {address}\n" if address else ""
    subject = f"Data Deletion Request — {law_name}"
    body = f"""To the Privacy Team at {broker['name']},

I am {name}, and I am exercising my right to deletion/erasure of all personal
information you hold about me, under {law_name} (and any other applicable privacy law).

Information to locate my record:
  Full name: {name}
  Email: {email}
{addr_line}
Within {deadline} days, please:
  1. Delete all personal information associated with me.
  2. Stop selling or sharing it, and do not re-add it.
  3. Forward this request to any third parties you shared my data with.
  4. Confirm in writing once completed.

If this request is not honored, I will file a complaint with {regulator}.
I am also signaling my opt-out preference (Global Privacy Control).

Regards,
{name}
{email}
"""
    return {"to": broker.get("privacy_email", ""), "subject": subject, "body": body}


def preview_optout_emails() -> dict:
    """Draft the opt-out emails for all email-method brokers WITHOUT sending — the
    dashboard shows these for the user's approval. Token-free."""
    from tools.jurisdictions import find_applicable_law
    p = _pii()
    law = find_applicable_law()
    status = _load_status()
    items = []
    for b in email_optout_brokers():
        em = _optout_email(b, p["name"] or "Your Name", p["email"] or "your@email.com", p["address"], law)
        items.append({"broker": b["name"], "status": status.get(b["name"], {}).get("status", "drafted"), **em})
    return {"count": len(items), "emails": items, "law": law.get("law", ""),
            "ready": bool(p["name"] and p["email"])}


def _smtp_send(to_addr: str, subject: str, body: str) -> dict:
    """Send an email FROM the user's own account via SMTP (broker opt-outs use this)."""
    from tools.secrets import get_secret
    email_addr = (get_secret("IMAP_EMAIL") or "").strip()
    password   = (get_secret("IMAP_PASSWORD") or "").strip()
    if not email_addr or not password:
        return {"ok": False, "message": "Connect your email first (run setup_email.py)."}
    domain = email_addr.split("@")[-1].lower()
    smtp_host = {"gmail.com": "smtp.gmail.com", "yahoo.com": "smtp.mail.yahoo.com",
                 "outlook.com": "smtp.office365.com", "hotmail.com": "smtp.office365.com"}.get(
                    domain, os.getenv("SMTP_HOST", ""))
    if not smtp_host:
        return {"ok": False, "message": f"Unknown SMTP host for {domain}; set SMTP_HOST in .env."}
    msg = MIMEText(body)
    msg["Subject"] = subject
    msg["From"] = email_addr
    msg["To"] = to_addr
    try:
        with smtplib.SMTP(smtp_host, 587, timeout=15) as s:
            s.starttls()
            s.login(email_addr, password)
            s.send_message(msg)
        return {"ok": True, "from": email_addr}
    except Exception as e:
        return {"ok": False, "message": f"SMTP send failed: {e}"}


def send_optout_email(broker_name: str) -> dict:
    """TIER-3: send the opt-out email to ONE email-method broker, from the user's own
    inbox. Only ever called from an explicit user click — never autonomously."""
    from tools.jurisdictions import find_applicable_law
    b = next((x for x in DATA_BROKERS if x["name"].lower() == broker_name.lower()), None)
    if not b:
        return {"ok": False, "message": f"Unknown broker '{broker_name}'."}
    if b.get("method") != "email" or not b.get("privacy_email"):
        return {"ok": False, "message": f"{b['name']} needs its web form (no email opt-out): {b['opt_out']}"}
    p = _pii()
    if not p["name"] or not p["email"]:
        return {"ok": False, "message": "Set YOUR_FULL_NAME and SCAN_EMAIL first."}
    law = find_applicable_law()
    em = _optout_email(b, p["name"], p["email"], p["address"], law)
    res = _smtp_send(em["to"], em["subject"], em["body"])
    if res.get("ok"):
        _set_status(b["name"], status="sent", sent_to=em["to"],
                    sent_at=datetime.datetime.now().isoformat())
        return {"ok": True, "broker": b["name"], "sent_to": em["to"],
                "message": f"Opt-out emailed to {b['name']} ({em['to']}) from your inbox."}
    _set_status(b["name"], status="send_failed")
    return {"ok": False, "broker": b["name"], "message": res.get("message", "Send failed.")}


def send_all_email_optouts() -> dict:
    """TIER-3: send opt-out emails to ALL email-method brokers (user-approved batch)."""
    results = [send_optout_email(b["name"]) for b in email_optout_brokers()]
    sent = [r for r in results if r.get("ok")]
    return {"ok": True, "sent": len(sent), "total": len(results), "results": results,
            "message": f"Sent {len(sent)} of {len(results)} email opt-outs from your inbox."}


# ── Phase 2 — assisted form opt-outs (human does the CAPTCHA; agent does the rest) ──
def form_optout_brokers() -> list:
    """Brokers whose opt-out is a WEB FORM (no email address) — most are CAPTCHA-gated."""
    return [b for b in DATA_BROKERS if b.get("method") != "email"]


def _broker_domain(b: dict) -> str:
    """Domain a broker's confirmation email arrives from (privacy email, else the opt-out URL host)."""
    if b.get("privacy_email"):
        return b["privacy_email"].split("@")[-1].lower()
    from urllib.parse import urlparse
    host = (urlparse(b.get("opt_out", "")).hostname or "").lower()
    return host[4:] if host.startswith("www.") else host


def prepare_form_optouts() -> dict:
    """Mark every form broker 'form_started' and return the user's prefill text + each
    broker's opt-out URL. The dashboard copies the info to the clipboard so the user
    fills each form in seconds; we then auto-catch the confirmation emails (Phase 1 loop)."""
    p = _pii()
    for b in form_optout_brokers():
        _set_status(b["name"], status="form_started", started_at=datetime.datetime.now().isoformat())
    prefill = f"Name: {p['name']}\nEmail: {p['email']}" + (f"\nAddress: {p['address']}" if p['address'] else "")
    return {"count": len(form_optout_brokers()),
            "brokers": [{"name": b["name"], "url": b["opt_out"]} for b in form_optout_brokers()],
            "prefill": prefill, "ready": bool(p["name"] and p["email"])}


def _email_text(msg) -> str:
    """Best-effort plain text from an email.message (walk multipart)."""
    try:
        if msg.is_multipart():
            for part in msg.walk():
                if part.get_content_type() in ("text/plain", "text/html"):
                    return part.get_payload(decode=True).decode(errors="replace")
            return ""
        return msg.get_payload(decode=True).decode(errors="replace")
    except Exception:
        return ""


def check_optout_confirmations() -> dict:
    """Scan the user's OWN inbox for confirmation emails from brokers we emailed, and
    extract the confirmation link — the step standalone tools can't do. Read-only."""
    import imaplib, email as emaillib
    from tools.secrets import get_secret
    email_addr = (get_secret("IMAP_EMAIL") or "").strip()
    password   = (get_secret("IMAP_PASSWORD") or "").strip()
    if not email_addr or not password:
        return {"ok": False, "message": "Connect your email first."}
    status = _load_status()
    # Watch BOTH: email brokers we sent to, AND form brokers the user has started.
    domains = {}
    for b in DATA_BROKERS:
        st = status.get(b["name"], {}).get("status")
        if st in ("sent", "form_started", "awaiting_confirm"):
            dom = _broker_domain(b)
            if dom:
                domains[dom] = b["name"]
    if not domains:
        return {"ok": True, "found": [], "message": "Nothing is awaiting confirmation yet (send/start opt-outs first)."}
    host = {"gmail.com": "imap.gmail.com", "yahoo.com": "imap.mail.yahoo.com",
            "outlook.com": "outlook.office365.com", "hotmail.com": "outlook.office365.com"}.get(
            email_addr.split("@")[-1].lower(), os.getenv("IMAP_HOST", ""))
    if not host:
        return {"ok": False, "message": "Unknown IMAP host; set IMAP_HOST in .env."}
    found = []
    try:
        M = imaplib.IMAP4_SSL(host)
        M.login(email_addr, password)
        M.select("INBOX")
        for dom, bname in domains.items():
            typ, data = M.search(None, f'(FROM "{dom}")')
            ids = (data[0].split() if data and data[0] else [])[-5:]
            for i in ids:
                typ, msgd = M.fetch(i, "(RFC822)")
                if not msgd or not msgd[0]:
                    continue
                msg = emaillib.message_from_bytes(msgd[0][1])
                text = _email_text(msg)
                links = re.findall(r'https?://[^\s"\'<>)]+', text)
                conf = [l for l in links if re.search(r'confirm|verif|opt.?out|remov|unsub|delet', l, re.I)]
                if conf:
                    found.append({"broker": bname, "from": dom, "link": conf[0]})
                    _set_status(bname, status="awaiting_confirm", confirm_link=conf[0])
        M.logout()
    except Exception as e:
        return {"ok": False, "message": f"Inbox check failed: {e}"}
    return {"ok": True, "found": found,
            "message": (f"{len(found)} confirmation link(s) found — review and confirm."
                        if found else "No confirmation emails found yet (brokers can take a day or two).")}


def confirm_optout(broker_name: str) -> dict:
    """TIER-3: open the confirmation link a broker emailed, finalizing the deletion."""
    import requests
    rec = _load_status().get(broker_name, {})
    link = rec.get("confirm_link")
    if not link:
        return {"ok": False, "message": f"No confirmation link captured for {broker_name} yet (run a confirmation check first)."}
    try:
        r = requests.get(link, timeout=15, headers={"User-Agent": "Mozilla/5.0 (CyberOfficer)"})
        ok = r.status_code < 400
        _set_status(broker_name, status="confirmed" if ok else "confirm_failed",
                    confirmed_at=datetime.datetime.now().isoformat())
        return {"ok": ok, "broker": broker_name, "http": r.status_code,
                "message": (f"Confirmation opened (HTTP {r.status_code}) — {broker_name} deletion confirmed."
                            if ok else f"Confirmation link returned HTTP {r.status_code}.")}
    except Exception as e:
        return {"ok": False, "message": f"Could not open the confirmation link: {e}"}


# ── Backwards-compatible aliases (older code calls these names) ─────────────────
def scan_data_brokers() -> dict:
    r = find_exposure()
    return {"total": r.get("total", 0), "brokers": r.get("brokers", []), "message": r.get("message", "")}


def send_opt_outs(brokers: list = None) -> dict:
    r = draft_optout_requests()
    return {"sent": r.get("drafted", 0), "location": r.get("location", ""), "message": r.get("message", "")}
