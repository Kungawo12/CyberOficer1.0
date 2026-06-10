"""
Code Audit Tools — defensive static analysis (SAST-lite).

Scope (defensive only):
  - Audit code you OWN (your company repo) for vulnerabilities.
  - Screen code you're about to COPY/RUN (a snippet, a package, a public repo)
    for malicious or dangerous patterns *before* you trust it.

Privacy-first: the heavy lifting is local regex/heuristic analysis. Only the
*findings* (issue type, file, line, severity) and small flagged excerpts are
ever sent to Claude — never whole codebases.

This module NEVER executes the code it analyses. It only reads it.
"""
import os, re, subprocess, tempfile, shutil
from pathlib import Path

# Source extensions we analyse (skip binaries, media, lockfiles handled separately)
CODE_EXT = {".py",".js",".jsx",".ts",".tsx",".sh",".bash",".zsh",".rb",".php",
            ".go",".java",".c",".cpp",".cs",".pl",".ps1",".bat",".sql",".yml",".yaml",".env"}

# Per-file size cap (bytes) and per-scan file cap — keeps it fast and token-cheap.
MAX_FILE_BYTES = 1_000_000
MAX_FILES      = 200

# ── Vulnerability / malicious-pattern heuristics ────────────────────────────────
# Each: (compiled_regex, issue description, severity)
def _p(pattern, flags=re.I):
    return re.compile(pattern, flags)

PATTERNS = [
    # --- Hardcoded secrets ---
    (_p(r"AKIA[0-9A-Z]{16}"),                          "Hardcoded AWS access key ID",            "critical"),
    (_p(r"-----BEGIN (RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----"), "Private key committed in source", "critical"),
    (_p(r"(?:api[_-]?key|secret|token|passwd|password)\s*[=:]\s*['\"][^'\"]{8,}['\"]"), "Hardcoded credential/secret", "high"),
    (_p(r"sk-(ant-|proj-)?[A-Za-z0-9_-]{20,}"),        "Hardcoded API key (Anthropic/OpenAI style)", "high"),
    (_p(r"ghp_[A-Za-z0-9]{36}"),                       "Hardcoded GitHub personal access token", "critical"),

    # --- Code execution / injection ---
    # Negative lookbehind (?<![\w.]) so a METHOD call like regex.exec()/obj.eval() does NOT
    # match — only a bare eval()/exec() call. (Fixes RegExp.prototype.exec false positives.)
    (_p(r"(?<![\w.])eval\s*\("),                       "Use of eval() — code injection risk",    "high"),
    (_p(r"(?<![\w.])exec\s*\("),                       "Use of exec() — code injection risk",    "high"),
    (_p(r"os\.system\s*\("),                           "os.system() — shell/command injection risk", "high"),
    (_p(r"subprocess\.(?:call|run|Popen)\([^)]*shell\s*=\s*True"), "subprocess with shell=True — injection risk", "high"),
    (_p(r"child_process\.(?:exec|execSync)\s*\("),     "Node child_process.exec — command injection risk", "high"),
    (_p(r"new\s+Function\s*\("),                        "JS new Function() — dynamic code execution", "medium"),

    # --- Insecure deserialization ---
    (_p(r"pickle\.loads?\s*\("),                       "pickle load — insecure deserialization", "high"),
    (_p(r"yaml\.load\s*\((?![^)]*Loader)"),            "yaml.load without SafeLoader — RCE risk", "high"),

    # --- SQL injection ---
    (_p(r"(?:execute|query)\s*\(\s*[f]?['\"].*(?:%s|\+|\{).*(?:SELECT|INSERT|UPDATE|DELETE)", re.I|re.S), "Possible SQL injection (string-built query)", "high"),
    (_p(r"(?:SELECT|INSERT|UPDATE|DELETE)\b.*['\"]\s*\+\s*\w+", re.I), "Possible SQL injection (concatenated query)", "high"),

    # --- Weak crypto ---
    (_p(r"\b(?:md5|sha1)\s*\("),                       "Weak hash (MD5/SHA1) — unsafe for passwords/integrity", "medium"),
    (_p(r"\bDES\b|\bRC4\b"),                            "Weak cipher (DES/RC4)",                  "medium"),

    # --- Malicious / exfiltration / dropper patterns (screening copied code) ---
    (_p(r"base64\.b64decode\([^)]+\)\s*\)?\s*(?:\)|\.decode)?[^\n]{0,40}(?:exec|eval)"), "base64-decoded payload passed to exec/eval", "critical"),
    (_p(r"curl\s+[^\n|]+\|\s*(?:sh|bash)"),            "curl piped to shell — remote dropper",   "critical"),
    (_p(r"wget\s+[^\n|]+\|\s*(?:sh|bash)"),            "wget piped to shell — remote dropper",   "critical"),
    (_p(r"/bin/sh|/bin/bash"),                          "Reference to a shell binary (possible reverse shell)", "low"),
    (_p(r"socket\.socket\([^)]*\)[^\n]{0,80}connect"), "Raw socket connect (possible reverse shell)", "medium"),
    (_p(r"rm\s+-rf\s+(?:/|~|\$HOME)"),                 "Destructive recursive delete",           "high"),
    (_p(r"stratum\+tcp://"),                            "Crypto-miner pool reference",            "high"),
]

_SEV_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1}


# Lines that START with these are COMMENTS — a pattern match inside a comment is almost
# always a false positive (the #1 source of noise: "// uses eval()" is not a real eval()).
_COMMENT_PREFIXES = ("//", "#", "*", "/*", "<!--", '"""', "'''", "<!", "--")
# Markers that say a "secret" is an obvious placeholder/fixture, not a real credential.
_FIXTURE_MARKERS = ("fixture", "example", "dummy", "placeholder", "changeme", "change_me",
                    "your_", "xxxx", "not_real", "sample", "redacted", "<", "todo", "test_")
# Safe parameterized / ORM query APIs — using these is NOT SQL injection.
_SAFE_SQL = ("prisma.sql", "$queryraw`", ".sql`", "tsquery", "?,", "%s", "$1", "$2",
             "bindparam", "parameterized", "sqlalchemy", "knex")


def _is_comment_line(line: str) -> bool:
    return line.strip().startswith(_COMMENT_PREFIXES)


_BIG = 10 ** 9   # "to end of line" column sentinel

def _noncode_spans(text: str) -> dict:
    """REACHABILITY (deterministic, AST-based). Map each line number → list of (start_col,
    end_col) ranges that are NOT live executable Python code: string-literal content
    (docstrings, and assigned triple-quoted blocks like VULN_PY = '''… os.system(…) …'''),
    and comments.

    Why this is the #1 false-positive killer: a regex matching `os.system(...)` INSIDE a
    string literal is matching DEAD TEXT, not a call. Python's grammar already knows the
    difference (a string is an ast.Constant; a real call is an ast.Call), so we trust the
    parser. It is COLUMN-aware on purpose: real code that merely *contains* a string on the
    same line (e.g. os.system("ping " + host)) is preserved — only the match position that
    actually falls inside the string/comment span is dropped. Returns {} for non-Python
    input, so JS/other scanning is unaffected and falls back to line-level filters."""
    import ast, io, tokenize
    spans: dict = {}
    def add(line: int, c0: int, c1: int):
        spans.setdefault(line, []).append((c0, c1))
    try:
        tree = ast.parse(text)
    except Exception:
        return spans                          # not valid Python → no AST reachability info
    for node in ast.walk(tree):
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            sl = getattr(node, "lineno", None)
            sc = getattr(node, "col_offset", 0)
            el = getattr(node, "end_lineno", sl)
            ec = getattr(node, "end_col_offset", _BIG)
            if not sl:
                continue
            if sl == el:
                add(sl, sc, ec)
            else:
                add(sl, sc, _BIG)             # opening line: from the quote to EOL
                for ln in range(sl + 1, el):
                    add(ln, 0, _BIG)          # whole interior lines are pure string content
                add(el, 0, ec)                # closing line: up to the closing quote
    try:
        for tok in tokenize.generate_tokens(io.StringIO(text).readline):
            if tok.type == tokenize.COMMENT:
                add(tok.start[0], tok.start[1], _BIG)
    except Exception:
        pass
    return spans


def _scan_text(text: str, source: str) -> list:
    """
    Run all heuristics over a block of text — with FALSE-POSITIVE filters so the scanner
    stops flagging comments, safe parameterized queries, and test fixtures (the exact
    classes a real review confirmed as noise).
    """
    findings = []
    lines = text.splitlines()
    is_test = any(m in source.lower() for m in ("__tests__", ".test.", ".spec.", "/test", "/tests"))
    # REACHABILITY MAP (Python): column ranges that are string-literal/docstring/comment
    # content, not live code. A match here is dead text — the #1 false-positive class (e.g.
    # dangerous payloads stored as strings in a test-fixture generator like demo_seed.py).
    noncode = _noncode_spans(text)
    for rx, desc, sev in PATTERNS:
        dl = desc.lower()
        for m in rx.finditer(text):
            line_no  = text.count("\n", 0, m.start()) + 1
            line_off = text.rfind("\n", 0, m.start()) + 1
            col      = m.start() - line_off          # 0-based column of the match
            line     = lines[line_no - 1] if 0 < line_no <= len(lines) else ""
            excerpt  = line.strip()[:160]
            low      = excerpt.lower()

            # 0) REACHABILITY: skip a match whose POSITION falls inside a string literal /
            #    docstring / comment (Python AST). Dead text is not a vulnerability. Column-
            #    aware, so real code sharing a line with a string is preserved.
            if any(c0 <= col < c1 for c0, c1 in noncode.get(line_no, ())):
                continue
            # 1) Skip matches inside comments (e.g. "* uses eval();" in a JSDoc block).
            if _is_comment_line(line):
                continue
            # 2) SQL: a parameterized/tagged-template/ORM query is SAFE — skip unless it's
            #    the dangerous raw/concatenated variant.
            if "sql injection" in dl and any(s in low for s in _SAFE_SQL) \
                    and "queryrawunsafe" not in low:
                continue
            # 3) Credentials: skip obvious fixtures/placeholders and anything in test files.
            if ("credential" in dl or "secret" in dl) and \
                    (is_test or any(mk in low for mk in _FIXTURE_MARKERS)):
                continue

            findings.append({
                "source":   source,
                "line":     line_no,
                "issue":    desc,
                "severity": sev,
                "excerpt":  excerpt,
            })
    return findings


def _summarise(findings: list, scanned_label: str) -> dict:
    """Build the privacy-safe verdict returned to the agent/dashboard."""
    findings.sort(key=lambda f: _SEV_RANK.get(f["severity"], 0), reverse=True)
    worst = findings[0]["severity"] if findings else "clean"
    # Threat strings the orchestrator can normalise directly.
    threats = [
        {
            "title":      f"[{f['severity'].upper()}] {f['issue']}",
            "severity":   f["severity"],
            "findings":   [f"{f['source']}:{f['line']} — {f['excerpt']}"] if f['excerpt'] else [f"{f['source']}:{f['line']}"],
            "recommendation": "Review before using/committing this code",
        }
        for f in findings[:25]
    ]
    return {
        "scanned":       scanned_label,
        "issues_found":  len(findings),
        "worst_severity": worst,
        "threats":       threats,
        "clean":         len(findings) == 0,
        "summary":       f"Audited {scanned_label}: {len(findings)} issue(s), worst = {worst}.",
    }


# ── Tool 1: paste a snippet ─────────────────────────────────────────────────────
def scan_code_snippet(code: str, language: str = "") -> dict:
    """Screen a pasted code snippet for dangerous/malicious patterns before you run it."""
    if not code or not code.strip():
        return {"error": "No code provided", "clean": True}
    findings = _scan_text(code[:MAX_FILE_BYTES], source="snippet")
    return _summarise(findings, f"pasted {language or 'code'} snippet ({len(code)} chars)")


def read_code(path: str, max_bytes: int = 24000) -> dict:
    """
    Return source code (truncated) so the agent can reason SEMANTICALLY about it —
    tracing how untrusted data flows from source → dangerous sink across functions, and
    where trust boundaries break. This is what catches the classes pattern scanners MISS:
    reflected XSS, broken-auth/logic flaws, taint-flow injection. Local read only; never
    executes. For a folder, concatenates the most relevant code files up to the budget.
    """
    target = Path(path).expanduser()
    if not target.exists():
        return {"error": f"Path not found: {path}", "code": ""}
    if target.is_file():
        files = [target]
    else:
        files = [f for f in sorted(target.rglob("*"))
                 if f.is_file() and f.suffix.lower() in CODE_EXT
                 and ".git" not in f.parts and "node_modules" not in f.parts]
    chunks, total = [], 0
    for f in files[:25]:
        if total >= max_bytes:
            break
        try:
            txt = f.read_text(errors="ignore")
        except Exception:
            continue
        snippet = txt[: max(800, max_bytes - total)]
        chunks.append(f"# ===== {f.name} =====\n{snippet}")
        total += len(snippet)
    return {
        "path": str(target), "files_read": len(chunks), "bytes": total,
        "code": "\n\n".join(chunks)[:max_bytes],
        "note": ("Reason about DATA FLOW (untrusted source → dangerous sink) and TRUST "
                 "BOUNDARIES; find logic/auth flaws and injection/XSS that patterns miss. "
                 "VALIDATE each finding against the surrounding code before reporting it."),
    }


def find_definition(symbol: str, repo_path: str = ".") -> dict:
    """Locate where a SYMBOL is defined or used across the repo — a function, middleware,
    validator, schema, allowlist const, etc. This is the "READ THE GUARD even if it lives in
    another file" tool: it lets the agent FETCH the actual validation/sanitiser before claiming
    one is missing, without loading the whole repo. Returns up to 20 hits (file:line + snippet).
    Read-only. Prefers ripgrep; falls back to a bounded Python walk."""
    root = Path(repo_path).expanduser()
    if not root.exists():
        return {"symbol": symbol, "hits": [], "error": f"path not found: {repo_path}"}
    sym = re.escape(symbol)
    # Definition / assignment / usage patterns across common languages.
    def_rx = re.compile(rf"(def|function|class|const|let|var|async)\s+{sym}\b|{sym}\s*[:=]\s*", re.I)
    hits, exe = [], shutil.which("rg")
    try:
        if exe:
            r = subprocess.run([exe, "-n", "--no-heading", "-m", "30", "-S", symbol, str(root)],
                               capture_output=True, text=True, timeout=20)
            for line in r.stdout.splitlines():
                parts = line.split(":", 2)
                if len(parts) == 3 and def_rx.search(parts[2]):
                    hits.append({"file": Path(parts[0]).name, "line": parts[1],
                                 "snippet": parts[2].strip()[:160]})
        else:
            for f in list(root.rglob("*"))[:3000]:
                if not (f.is_file() and f.suffix.lower() in CODE_EXT):
                    continue
                if ".git" in f.parts or "node_modules" in f.parts:
                    continue
                try:
                    for i, ln in enumerate(f.read_text(errors="ignore").splitlines(), 1):
                        if symbol in ln and def_rx.search(ln):
                            hits.append({"file": f.name, "line": str(i), "snippet": ln.strip()[:160]})
                            if len(hits) >= 30:
                                break
                except Exception:
                    pass
                if len(hits) >= 30:
                    break
    except Exception as e:
        return {"symbol": symbol, "hits": hits[:20], "error": str(e)}
    return {"symbol": symbol, "hits": hits[:20],
            "summary": (f"{len(hits)} definition/assignment site(s) for '{symbol}'." if hits
                        else f"'{symbol}' not found — the guard may be named differently, or may genuinely "
                             f"not exist (a real finding). Do not assume; report TO-VERIFY if unsure.")}


def _discover_dependencies(folder: Path) -> list:
    """Read requirements.txt / package.json so the agent checks REAL deps, not guesses."""
    deps = []
    req = folder / "requirements.txt"
    if req.exists():
        for line in req.read_text(errors="ignore").splitlines():
            line = line.strip()
            if line and not line.startswith("#"):
                nm = line.split("==")[0].split(">=")[0].split("<")[0].split("~")[0].strip()
                ver = line.split("==")[1].strip() if "==" in line else ""
                if nm:
                    deps.append({"name": nm, "ecosystem": "PyPI", "version": ver})
    pkg = folder / "package.json"
    if pkg.exists():
        try:
            import json as _json
            data = _json.loads(pkg.read_text(errors="ignore"))
            for nm, ver in {**data.get("dependencies", {}), **data.get("devDependencies", {})}.items():
                deps.append({"name": nm, "ecosystem": "npm", "version": str(ver).lstrip("^~")})
        except Exception:
            pass
    return deps[:30]


# ── Tool 2: scan a local file or folder ─────────────────────────────────────────
def scan_code_path(path: str) -> dict:
    """Audit a local file or directory (e.g. your company repo) for vulnerabilities."""
    target = Path(path).expanduser()
    if not target.exists():
        return {"error": f"Path not found: {path}", "clean": True}

    files = []
    if target.is_file():
        files = [target]
    else:
        for f in target.rglob("*"):
            if f.is_file() and f.suffix.lower() in CODE_EXT and ".git" not in f.parts \
               and "node_modules" not in f.parts and f.stat().st_size <= MAX_FILE_BYTES:
                files.append(f)
            if len(files) >= MAX_FILES:
                break

    findings, scanned = [], 0
    for f in files:
        try:
            text = f.read_text(encoding="utf-8", errors="ignore")
        except Exception:
            continue
        rel = f.name if target.is_file() else str(f.relative_to(target))
        findings.extend(_scan_text(text, source=rel))
        scanned += 1

    result = _summarise(findings, f"{scanned} file(s) under {target.name}")
    result["files_scanned"] = scanned
    # Surface the REAL dependencies so the agent checks those, not guessed ones.
    result["dependencies"] = _discover_dependencies(target if target.is_dir() else target.parent)
    if len(files) >= MAX_FILES:
        result["note"] = f"Capped at {MAX_FILES} files — large tree partially scanned."
    return result


# ── Tool 2b: professional SAST via Semgrep (real AST analysis) ──────────────────
def run_semgrep(path: str) -> dict:
    """
    Deep SAST using Semgrep — understands code STRUCTURE (not just text patterns),
    40+ languages, professional rule sets. Privacy-safe: Semgrep downloads RULES
    from its registry but your code is analysed locally and never uploaded.
    Falls back to the built-in regex scanner if Semgrep isn't installed.
    """
    import shutil, subprocess, json as _json
    target = Path(path).expanduser()
    if not target.exists():
        return {"error": f"Path not found: {path}", "clean": True}

    exe = shutil.which("semgrep")
    if not exe:
        r = scan_code_path(str(target))
        r["engine"] = "regex-fallback (install semgrep for deep SAST)"
        return r

    try:
        # Pinned rulesets (curated security + secrets). These work without telemetry
        # — your code stays local; only the rule definitions are fetched/cached.
        proc = subprocess.run(
            [exe, "--config=p/default", "--config=p/secrets",
             "--metrics=off", "--quiet", "--json", str(target)],
            capture_output=True, text=True, timeout=240)
        data = _json.loads(proc.stdout or "{}")
    except subprocess.TimeoutExpired:
        return {"error": "Semgrep timed out (large tree). Try a smaller path.", "clean": True}
    except Exception as e:
        return {"error": f"Semgrep error: {e}", "clean": True}

    sev_map = {"ERROR": "high", "WARNING": "medium", "INFO": "low"}
    threats = []
    for r in data.get("results", []):
        extra = r.get("extra", {})
        sev   = sev_map.get(extra.get("severity", "WARNING"), "medium")
        rule  = r.get("check_id", "rule").split(".")[-1]
        msg   = (extra.get("message", "") or "").strip().replace("\n", " ")[:160]
        loc   = f"{Path(r.get('path', '')).name}:{r.get('start', {}).get('line', '?')}"
        threats.append({"title": f"[{sev.upper()}] {rule}", "severity": sev,
                        "findings": [f"{loc} — {msg}"],
                        "recommendation": "Fix before committing"})
    threats.sort(key=lambda t: _SEV_RANK.get(t["severity"], 1), reverse=True)
    return {
        "scanned":       f"Semgrep SAST on {target.name}",
        "engine":        "semgrep",
        "issues_found":  len(threats),
        "worst_severity": threats[0]["severity"] if threats else "clean",
        "threats":       threats[:30],
        "clean":         len(threats) == 0,
        "summary":       f"Semgrep (deep SAST) found {len(threats)} issue(s) in {target.name}.",
    }


# ── Tool 3: dependency CVE check via OSV.dev (free, no key) ──────────────────────
def check_dependency(name: str, ecosystem: str = "PyPI", version: str = "") -> dict:
    """Check a package for known CVEs via OSV.dev. ecosystem: PyPI | npm | Go | crates.io | Maven."""
    eco_map = {"pip": "PyPI", "pypi": "PyPI", "npm": "npm", "node": "npm",
               "go": "Go", "cargo": "crates.io", "rust": "crates.io", "maven": "Maven"}
    eco = eco_map.get(ecosystem.lower(), ecosystem)
    try:
        import requests
        pkg = {"name": name, "ecosystem": eco}
        body = {"package": pkg}
        if version:
            body["version"] = version
        r = requests.post("https://api.osv.dev/v1/query", json=body, timeout=10)
        if r.status_code != 200:
            return {"error": f"OSV query failed ({r.status_code})", "clean": True}
        vulns = r.json().get("vulns", []) or []
        # VERSION-AWARE HONESTY. With a version, OSV returns only CVEs that AFFECT that
        # version → those are CONFIRMED. WITHOUT a version, OSV returns EVERY historical CVE
        # for the package (most already patched in whatever you run) → that is NOT a finding
        # about your code; demote to low/TO-VERIFY and caveat loudly, so a bare-name check
        # can never inflate into "56 CONFIRMED CVEs".
        version_specific = bool(version)
        threats = []
        for v in vulns[:15]:
            vid  = v.get("id", "?")
            summ = v.get("summary") or (v.get("details", "")[:120])
            base = "high" if any(s.get("type") for s in v.get("severity", [])) else "medium"
            sev  = base if version_specific else "low"
            tag  = "" if version_specific else " (historical — NOT confirmed for your installed version)"
            threats.append({
                "title":      f"[{sev.upper()}] {name}: {vid}{tag}",
                "severity":   sev,
                "confidence": "confirmed" if version_specific else "to-verify",
                "findings":   [summ],
                "recommendation": (f"Upgrade {name} to a patched version (see {vid})" if version_specific
                                   else f"Re-check {name} WITH its pinned version — bare-name OSV lists every "
                                        f"historical CVE, most already fixed in the version you run."),
            })
        note = "" if version_specific else (
            f"⚠ No version supplied — OSV returned ALL {len(vulns)} HISTORICAL CVEs for {name}, "
            f"not just those affecting your installed version. These are leads to verify, NOT confirmed "
            f"findings. Pass the pinned version (from requirements.txt/package.json) for an accurate count.")
        return {
            "scanned":          f"{eco} package '{name}'{(' ' + version) if version else ' (version UNKNOWN)'}",
            "version_specific": version_specific,
            "issues_found":     len(vulns),
            "threats":          threats,
            "note":             note,
            "clean":            len(vulns) == 0,
            "summary":          f"{name}{(' ' + version) if version else ''}: {len(vulns)} "
                                f"{'CVE(s) affecting this version' if version_specific else 'historical CVE(s) — version-unknown, verify'}.",
        }
    except Exception as e:
        return {"error": str(e), "clean": True}


# ── Tool 4: audit a public git repo (read-only clone) ───────────────────────────
def audit_git_repo(url: str) -> dict:
    """Shallow-clone a public git repo to a temp dir (read-only) and audit it. Never executes it."""
    if not re.match(r"^https://", url) or not url.endswith(".git") and "github.com" not in url and "gitlab.com" not in url:
        return {"error": "Only https git URLs (github/gitlab) are accepted", "clean": True}
    tmp = tempfile.mkdtemp(prefix="cyberofficer_audit_")
    try:
        r = subprocess.run(
            ["git", "clone", "--depth", "1", "--quiet", url, tmp],
            capture_output=True, text=True, timeout=120,
        )
        if r.returncode != 0:
            return {"error": f"Clone failed: {r.stderr.strip()[:200]}", "clean": True}
        result = scan_code_path(tmp)
        result["scanned"] = f"git repo {url}"
        result["summary"] = f"Audited repo {url}: {result.get('issues_found',0)} issue(s)."
        return result
    except subprocess.TimeoutExpired:
        return {"error": "Clone timed out", "clean": True}
    except Exception as e:
        return {"error": str(e), "clean": True}
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
