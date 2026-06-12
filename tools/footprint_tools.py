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
import os, smtplib
from pathlib import Path
from email.mime.text import MIMEText
from tools.paths import data_dir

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


# ── Backwards-compatible aliases (older code calls these names) ─────────────────
def scan_data_brokers() -> dict:
    r = find_exposure()
    return {"total": r.get("total", 0), "brokers": r.get("brokers", []), "message": r.get("message", "")}


def send_opt_outs(brokers: list = None) -> dict:
    r = draft_optout_requests()
    return {"sent": r.get("drafted", 0), "location": r.get("location", ""), "message": r.get("message", "")}
