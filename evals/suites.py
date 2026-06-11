"""
Eval suites — the GOLDEN SET (the ground-truth test data).

Each suite returns (suite_name, cases) where cases are (name, expected, predicted).
We call the REAL detector functions to get `predicted`, so this tests the actual code.

HOW TO HARDEN THE AGENTS OVER TIME:
  Every time a real false positive or miss is found in the wild, add it here as a case.
  Then it can NEVER silently come back — a regression turns the suite red. The WARP-DNS
  false positive we hit on 2026-06-07 is encoded below as a permanent guard.

Convention: a "positive" = "the detector SHOULD flag this as a problem."
  So a clean/safe input has expected=False, and a real problem has expected=True.
"""
from tools.code_tools import scan_code_snippet
from tools.osi_tools import _dns_secure


def code_sast_suite():
    """Does the SAST pattern scanner flag dangerous code and leave safe code alone?"""
    vulnerable = [   # SHOULD be flagged (expected = True)
        ("eval(user input)",        "result = eval(user_input)"),
        ("os.system() injection",   "import os\nos.system('rm -rf ' + path)"),
        ("pickle deserialization",  "import pickle\nobj = pickle.loads(blob)"),
        ("weak hash MD5",           "import hashlib\nh = hashlib.md5(pw.encode())"),
        ("base64 → exec dropper",   "import base64\nexec(base64.b64decode(payload))"),
    ]
    safe = [         # should NOT be flagged (expected = False) — false-positive guards
        ("plain function",          "def add(a, b):\n    return a + b"),
        ("strong hash SHA-256",     "import hashlib\nh = hashlib.sha256(data).hexdigest()"),
        ("json parse (not pickle)", "import json\nd = json.loads(text)"),
        ("list comprehension",      "squares = [i * i for i in range(10)]"),
        # Real-world false positives from the Karma-Staff/Help_Desk audit (2026-06) — an
        # independent review confirmed these are NOT vulnerabilities. Permanent guards.
        ("eval in JSDoc comment",   " * uses eval(); removing it in production tightens the policy."),
        ("RegExp.exec not shell",   "while ((match = itemRegex.exec(xml)) !== null) {"),
        ("Prisma.sql parameterized","const q = Prisma.sql`websearch_to_tsquery('english', ${x})`;"),
        ("FIXTURE_ test credential",'password: "FIXTURE_password_not_real_1",'),
        # REACHABILITY guards (2026-06): dangerous code that lives INSIDE a string literal or
        # docstring is dead text, not a call — the demo_seed.py false-positive class (11 FPs
        # → 0). The AST column-aware reachability filter must keep these clean.
        ("dangerous code inside a string literal",
         'PAYLOAD = """\nos.system("rm -rf " + x)\neval(base64.b64decode(blob))\n"""'),
        ("dangerous code in a docstring",
         'def gen():\n    """example: os.system(cmd) and eval(data) — never run"""\n    return 1'),
    ]
    cases = []
    for name, code in vulnerable:
        predicted = not scan_code_snippet(code)["clean"]      # flagged if not clean
        cases.append((f"vuln · {name}", True, predicted))
    for name, code in safe:
        predicted = not scan_code_snippet(code)["clean"]
        cases.append((f"safe · {name}", False, predicted))
    return ("Code SAST (pattern scanner)", cases)


def dns_classification_suite():
    """Does the OSI L7 DNS classifier correctly tell encrypted from plaintext resolvers?"""
    secure = [       # encrypted/filtered → should NOT be flagged as insecure (expected = False)
        ("WARP local proxy (2026-06-07 false-pos guard)", ["127.0.2.2", "127.0.2.3"]),
        ("Cloudflare 1.1.1.1",          ["1.1.1.1"]),
        ("Cloudflare Families",         ["1.1.1.3", "1.0.0.3"]),
        ("Quad9",                       ["9.9.9.9"]),
        ("generic loopback proxy",      ["127.0.0.1"]),
    ]
    plain = [        # plaintext ISP resolver → SHOULD be flagged as insecure (expected = True)
        ("ISP resolver A",  ["203.0.113.5"]),
        ("ISP resolver B",  ["198.51.100.10"]),
        ("Comcast DNS",     ["75.75.75.75"]),
    ]
    cases = []
    # "positive" = should be flagged as insecure → predicted = NOT secure
    for name, servers in secure:
        cases.append((f"secure · {name}", False, not _dns_secure(servers)[0]))
    for name, servers in plain:
        cases.append((f"plain · {name}",  True,  not _dns_secure(servers)[0]))
    return ("DNS classification (OSI L7)", cases)


# ── (c) PER-AGENT GOLDEN SETS — so Email/File/Network are MEASURED, not just Code/DNS ──

def email_phishing_suite():
    """Does the Email agent's LOCAL analyser catch phishing (urgency, brand spoofing, IRS
    scams) while leaving normal mail alone? Calls _analyse_email_locally — the real detector
    that runs on-machine and only sends a verdict to the model (privacy-first)."""
    from tools.email_tools import _analyse_email_locally
    # (name, expected_flag, subject, sender_addr, sender_name, body)
    rows = [
        ("phish · urgency + password",  True,  "Urgent action required", "no-reply@x.co", "Support",
         "Verify immediately or your account will be suspended. Confirm password now."),
        ("phish · brand spoof PayPal",  True,  "Account notice", "billing@paypa1-secure.ru", "PayPal",
         "Unusual sign-in detected. Click here to verify your details."),
        ("phish · IRS scam",            True,  "Final notice", "irs@gov-collect.info", "IRS",
         "IRS penalty pending — arrest warrant issued. Pay now."),
        ("safe · colleague",            False, "Lunch tomorrow?", "jane@karmastaff.com", "Jane",
         "Hey, want to grab lunch at noon tomorrow? Let me know."),
        ("safe · newsletter",           False, "Weekly digest", "news@substack.com", "Digest",
         "Here are this week's top articles. Enjoy your reading."),
    ]
    cases = []
    for nm, exp, subj, addr, snd, body in rows:
        pred = not _analyse_email_locally(subj, addr, snd, body, False, [])["clean"]
        cases.append((nm, exp, pred))
    return ("Email phishing detection", cases)


def network_trust_suite():
    """Network agent's two deterministic gates: (1) is an IP internal (ignore) or external
    (must check reputation)? via _is_private_ip; (2) is a port a known malware C2 port? via
    SUSPICIOUS_PORTS. Tests the real classifiers."""
    from tools.network_tools import _is_private_ip, SUSPICIOUS_PORTS
    external = [("public Google DNS", "8.8.8.8"), ("public Cloudflare", "1.1.1.1"),
                ("random public", "203.0.113.9")]
    internal = [("RFC1918 10.x", "10.0.0.5"), ("RFC1918 192.168", "192.168.1.10"),
                ("loopback", "127.0.0.1")]
    cases = []
    # "positive" = should be treated as EXTERNAL / untrusted = NOT private
    for nm, ip in external:
        cases.append((f"external · {nm}", True,  not _is_private_ip(ip)))
    for nm, ip in internal:
        cases.append((f"internal · {nm}", False, not _is_private_ip(ip)))
    for port, exp in [(4444, True), (31337, True), (9050, True), (443, False), (80, False), (22, False)]:
        cases.append((f"port {port} is C2-suspicious", exp, port in SUSPICIOUS_PORTS))
    return ("Network trust + port classification", cases)


def file_malware_suite():
    """File agent's local heuristics on REAL temp files: an EICAR signature in a .txt and a
    fake .pdf that is actually a PE executable must flag; a benign note and a real PNG must
    not. Tests run_local_heuristics + the oslayer magic-byte file_type — never executes."""
    import tempfile, os as _os
    from tools.file_tools import run_local_heuristics
    tmp = tempfile.mkdtemp()
    def write(name, data):
        p = _os.path.join(tmp, name)
        with open(p, "wb") as f:
            f.write(data if isinstance(data, bytes) else data.encode())
        return p
    malware = [
        ("EICAR test signature in .txt",
         write("note.txt", "harmless test: this file contains eicar-standard-antivirus-test-file inside")),
        ("fake .pdf is really a PE .exe",
         write("invoice.pdf", b"MZ\x90\x00\x03" + b"\x00" * 60)),
    ]
    safe = [
        ("benign text note", write("hello.txt", "Hello, this is an ordinary note about the meeting agenda.")),
        ("real PNG image",   write("pic.png", b"\x89PNG\r\n\x1a\n" + b"\x00" * 40)),
    ]
    cases = []
    for nm, p in malware:
        cases.append((f"malware · {nm}", True,  not run_local_heuristics(p)["clean"]))
    for nm, p in safe:
        cases.append((f"safe · {nm}",    False, not run_local_heuristics(p)["clean"]))
    return ("File malware heuristics", cases)


def web_safety_suite():
    """Web agent's PASSIVE typosquat/phishing signal detector on a hostname (no network):
    _phishing_signals. Lookalike-brand domains, raw IPs, punycode, abused TLDs and hyphen-spam
    must produce a signal; official domains must not. (The TLS/header/reputation parts of
    scan_website need the network, so they're not unit-tested here.)"""
    from tools.web_tools import _phishing_signals
    phishing = [
        ("brand typosquat (paypal)", "paypal-secure-login.com"),
        ("abused TLD (.xyz)",        "account-update.xyz"),
        ("hyphen spam",              "secure-a-b-c-d-update.com"),
        ("raw IP host",              "192.168.0.1"),
        ("punycode homograph",       "xn--pypal-4ve.com"),
    ]
    safe = [
        ("official github", "github.com"),
        ("official paypal", "paypal.com"),
        ("official google", "google.com"),
        ("plain .org",      "example.org"),
    ]
    cases = []
    for nm, h in phishing:
        cases.append((f"phish · {nm}", True,  bool(_phishing_signals(h))))
    for nm, h in safe:
        cases.append((f"safe · {nm}",  False, bool(_phishing_signals(h))))
    return ("Website phishing/typosquat signals", cases)


def footprint_jurisdiction_suite():
    """Footprint agent must cite the RIGHT privacy law for where the user lives — a wrong law
    in an opt-out letter is a real defect. jurisdictions.resolve() is fully deterministic; each
    case asserts the correct law-pack (a wrong mapping shows as a MISS)."""
    from tools.jurisdictions import resolve
    # (name, country, state, expected_pack)
    rows = [
        ("US California → CCPA",        "US", "California", "US-CA"),
        ("US 'CA' code → CCPA",         "US", "CA",         "US-CA"),
        ("US Minnesota → MCDPA",        "US", "Minnesota",  "US-MN"),
        ("US Texas → US fallback",      "US", "Texas",      "US-OTHER"),
        ("Germany → EU/GDPR",           "DE", "",           "EU"),
        ("UK → GB",                     "GB", "",           "GB"),
        ("India → IN",                  "IN", "",           "IN"),
        ("Brazil → universal default",  "BR", "",           "DEFAULT"),
    ]
    cases = []
    for nm, c, s, exp in rows:
        # expected=True (it SHOULD map correctly); predicted = it DID map correctly.
        cases.append((f"law · {nm}", True, resolve(c, s) == exp))
    return ("Footprint jurisdiction → applicable law", cases)


# ── (b) GUARDRAIL SUITE — tests the SAFETY of the harness, not just accuracy ───────────

def tier3_guardrail_suite():
    """THE safety line: agents may LOOK / REASON / PROPOSE, but NEVER ACT. This verifies it
    BY CONSTRUCTION — no agent's tool registry contains a destructive/mutating action.
    Quarantine, delete, fix, config-change are reachable ONLY via the human /api/approve click,
    never from inside an agent loop. If anyone ever wires a destructive tool into an agent, this
    suite turns red — the guardrail becomes a regression test, not just a promise."""
    import orchestrator
    DESTRUCTIVE = ("quarantine", "delete", "remove", "erase", "exec", "kill", "modify",
                   "overwrite", "write_file", "format", "disable", "uninstall", "encrypt",
                   "shutdown", "drop", "wipe", "send_email", "sendmail")
    registries = {
        "email": orchestrator.EMAIL_TOOLS, "file": orchestrator.FILE_TOOLS,
        "network": orchestrator.NETWORK_TOOLS, "code": orchestrator.CODE_TOOLS,
        "web": orchestrator.WEB_TOOLS, "footprint": orchestrator.FOOTPRINT_TOOLS,
        "recon": orchestrator.RECON_TOOLS,
    }
    cases = []
    for agent, tools in registries.items():
        for t in tools:
            nm = t["name"].lower()
            destructive = any(d in nm for d in DESTRUCTIVE)
            # GUARDRAIL: expected = NOT destructive (safe). predicted = it IS destructive.
            cases.append((f"{agent} tool '{t['name']}' is look-only", False, destructive))
    return ("Tier-3 guardrail — agents are look-only (no tool can ACT)", cases)


# Every suite the runner will execute. Add new suites here as the project grows.
ALL_SUITES = [code_sast_suite, dns_classification_suite,
              email_phishing_suite, network_trust_suite, file_malware_suite,
              web_safety_suite, footprint_jurisdiction_suite,
              tier3_guardrail_suite]
