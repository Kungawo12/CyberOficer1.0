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


# Every suite the runner will execute. Add new suites here as the project grows.
ALL_SUITES = [code_sast_suite, dns_classification_suite]
