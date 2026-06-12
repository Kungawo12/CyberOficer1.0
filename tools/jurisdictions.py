"""
Jurisdictions — the privacy LAW for each place, stored as plain data.

The big idea: the footprint agent is ONE generic engine. It does not know about
any specific country. Instead it looks up a 'law pack' here based on where the
user says they live. Adding a new country = adding one entry below — you never
touch the agent. (This is the data-driven / strategy pattern.)

We also store the user's chosen location in data/profile.json so it survives
restarts. The user TELLS us their location (we never guess from IP — VPNs make
that wrong, and it's their call to make).
"""
import json
from pathlib import Path
from tools.paths import data_path

PROFILE = data_path("profile.json")

# Each pack: the law, how fast they must respond, who you complain to, and an
# honest note. 'gpc' = does this place legally honor the browser opt-out signal.
JURISDICTIONS = {
    "US-CA": {
        "label": "United States — California",
        "law": "CCPA + California DELETE Act",
        "rights": ["delete", "opt-out"],
        "deadline_days": 45,
        "regulator": "California Privacy Protection Agency (CPPA)",
        "complaint_url": "https://cppa.ca.gov/",
        "special": "DROP platform: one request at privacy.ca.gov/drop deletes you from 500+ brokers.",
        "gpc": True,
        "enforceable": True,
        "note": "Strongest in the US. Use DROP first — it covers all registered brokers at once.",
    },
    "US-MN": {
        "label": "United States — Minnesota",
        "law": "Minnesota Consumer Data Privacy Act (Minn. Stat. 325M)",
        "rights": ["delete", "opt-out"],
        "deadline_days": 45,
        "regulator": "Minnesota Attorney General",
        "complaint_url": "https://www.privacymn.com",
        "special": "Turn on Global Privacy Control (GPC) in your browser — MN law makes businesses honor it.",
        "gpc": True,
        "enforceable": True,
        "note": "In force since 2025-07-31. No one-stop platform; use per-broker deletion + GPC + AG complaints.",
    },
    "US-OTHER": {
        "label": "United States — other state",
        "law": "Your state privacy law (VA/CO/CT/TX/OR and more) or broker opt-out policy",
        "rights": ["delete", "opt-out"],
        "deadline_days": 45,
        "regulator": "Your State Attorney General",
        "complaint_url": "https://www.usa.gov/state-attorney-general",
        "special": "Global Privacy Control works in most US states.",
        "gpc": True,
        "enforceable": True,
        "note": "Many US states now have deletion rights; brokers also offer opt-out to all US residents.",
    },
    "EU": {
        "label": "European Union",
        "law": "GDPR Article 17 (right to erasure)",
        "rights": ["erasure", "opt-out"],
        "deadline_days": 30,
        "regulator": "your national Data Protection Authority",
        "complaint_url": "https://edpb.europa.eu/about-edpb/about-edpb/members_en",
        "special": "Strongest, immediately enforceable. Complain under Art. 77 if ignored (DPA replies in 3 months).",
        "gpc": "voluntary",
        "enforceable": True,
        "note": "1-month response deadline, extendable to 3 months for complex requests.",
    },
    "GB": {
        "label": "United Kingdom",
        "law": "UK GDPR + Data Protection Act 2018",
        "rights": ["erasure", "opt-out"],
        "deadline_days": 30,
        "regulator": "Information Commissioner's Office (ICO)",
        "complaint_url": "https://ico.org.uk/make-a-complaint/",
        "special": "Same erasure right as EU; complain to the ICO if ignored.",
        "gpc": "voluntary",
        "enforceable": True,
        "note": "1-month response deadline.",
    },
    "IN": {
        "label": "India",
        "law": "Digital Personal Data Protection (DPDP) Act 2023",
        "rights": ["erasure"],
        "deadline_days": 30,
        "regulator": "Data Protection Board of India",
        "complaint_url": "https://www.meity.gov.in/",
        "special": "DPDP gives you the right to erasure; many global firms already honor it.",
        "gpc": "voluntary",
        "enforceable": False,
        "note": "Data-principal rights phase in fully by ~2027-05-13. Until then requests rely on company "
                "goodwill / their global GDPR policies — but broker opt-out pages still work for you today.",
    },
    "DEFAULT": {
        "label": "Rest of world",
        "law": "No specific local statute on file — using broker opt-out policies",
        "rights": ["opt-out"],
        "deadline_days": 45,
        "regulator": "your local data-protection authority (if any)",
        "complaint_url": "",
        "special": "Global Privacy Control works in any browser worldwide.",
        "gpc": "voluntary",
        "enforceable": False,
        "note": "Even with no local law, major brokers let ANYONE opt out — the removal flow still works.",
    },
}

# Rough EU membership for routing (extend as needed).
_EU = {"AT","BE","BG","HR","CY","CZ","DK","EE","FI","FR","DE","GR","HU","IE","IT",
       "LV","LT","LU","MT","NL","PL","PT","RO","SK","SI","ES","SE"}

# Full US state names → 2-letter codes. Lets the user type "Minnesota" OR "MN":
# we always normalise to the 2-letter form the JURISDICTIONS keys use.
_US_STATES = {
    "ALABAMA":"AL","ALASKA":"AK","ARIZONA":"AZ","ARKANSAS":"AR","CALIFORNIA":"CA",
    "COLORADO":"CO","CONNECTICUT":"CT","DELAWARE":"DE","FLORIDA":"FL","GEORGIA":"GA",
    "HAWAII":"HI","IDAHO":"ID","ILLINOIS":"IL","INDIANA":"IN","IOWA":"IA","KANSAS":"KS",
    "KENTUCKY":"KY","LOUISIANA":"LA","MAINE":"ME","MARYLAND":"MD","MASSACHUSETTS":"MA",
    "MICHIGAN":"MI","MINNESOTA":"MN","MISSISSIPPI":"MS","MISSOURI":"MO","MONTANA":"MT",
    "NEBRASKA":"NE","NEVADA":"NV","NEW HAMPSHIRE":"NH","NEW JERSEY":"NJ","NEW MEXICO":"NM",
    "NEW YORK":"NY","NORTH CAROLINA":"NC","NORTH DAKOTA":"ND","OHIO":"OH","OKLAHOMA":"OK",
    "OREGON":"OR","PENNSYLVANIA":"PA","RHODE ISLAND":"RI","SOUTH CAROLINA":"SC",
    "SOUTH DAKOTA":"SD","TENNESSEE":"TN","TEXAS":"TX","UTAH":"UT","VERMONT":"VT",
    "VIRGINIA":"VA","WASHINGTON":"WA","WEST VIRGINIA":"WV","WISCONSIN":"WI","WYOMING":"WY",
}


def _state_code(state: str) -> str:
    """Accept either 'MN' or 'Minnesota' and always return the 2-letter code."""
    s = (state or "").strip().upper()
    if len(s) == 2:
        return s
    return _US_STATES.get(s, s)


def resolve(country: str, state: str = "") -> str:
    """Turn a (country, state) into a jurisdiction code that has a law pack."""
    c = (country or "").strip().upper()
    s = _state_code(state)
    if c in ("US", "USA", "UNITED STATES"):
        code = f"US-{s}"
        return code if code in JURISDICTIONS else "US-OTHER"
    if c in ("GB", "UK", "UNITED KINGDOM"):
        return "GB"
    if c in ("IN", "INDIA"):
        return "IN"
    if c in _EU or c == "EU":
        return "EU"
    return "DEFAULT"


def find_applicable_law(jurisdiction: str = "") -> dict:
    """
    Look up the law pack for a jurisdiction code (or the saved profile if blank).
    This is the tool the footprint agent calls after asking where you live.
    """
    code = jurisdiction or get_profile().get("jurisdiction", "")
    if not code:
        return {"set": False, "message": "Location not set yet — ask the user for their country (and US state)."}
    pack = JURISDICTIONS.get(code, JURISDICTIONS["DEFAULT"])
    return {"set": True, "jurisdiction": code, **pack}


# ── Profile persistence (survives restarts) ─────────────────────────────────────
def get_profile() -> dict:
    try:
        return json.loads(PROFILE.read_text())
    except Exception:
        return {}


def set_jurisdiction(country: str, state: str = "") -> dict:
    code = resolve(country, state)
    prof = {"country": country, "state": state, "jurisdiction": code}
    PROFILE.parent.mkdir(parents=True, exist_ok=True)
    PROFILE.write_text(json.dumps(prof, indent=2))
    return {"jurisdiction": code, "law": JURISDICTIONS[code]["label"], **find_applicable_law(code)}
