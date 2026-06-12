"""
File Tools — scans files for malware. Privacy-first: hashes only to VirusTotal.
"""
import os, hashlib, datetime
from pathlib import Path
from oslayer import current

RISKY_EXT = {".exe",".dmg",".pkg",".app",".sh",".bash",".zsh",".ps1",".bat",
             ".cmd",".jar",".zip",".rar",".7z",".docm",".xlsm",".pptm",".iso"}

SUSPICIOUS_STRINGS = [
    ("eval(base64_decode","obfuscated code"),("powershell -enc","encoded PowerShell"),
    ("wget http","downloads from internet"),("rm -rf /","destructive command"),
    ("keylogger","keylogging"),("stratum+tcp","crypto miner"),
    # EICAR — the industry-standard ANTIVIRUS TEST signature (harmless). Lets you PROVE
    # file detection works by dropping a test file, the way every real AV does.
    ("eicar-standard-antivirus-test-file","EICAR antivirus test file (malware test signature)"),
]

_watched_files = set()  # files already scanned this session

# Directories we don't want to crawl (noise + huge + permission-protected).
_SKIP_DIRS = {"node_modules", ".git", "Library", ".Trash", ".cache", "venv", ".venv",
              "site-packages", "__pycache__", "Caches", ".npm", ".cargo"}
# Content files worth a malware-string scan (beyond RISKY_EXT executables). DELIBERATELY
# EXCLUDES source-code extensions (.py/.js/.html/…): real code legitimately contains words
# like "eval" or "keylogger" (a security tool's OWN code is full of them), so scanning it
# produces only false positives. We scan real scripts/text where those words ARE suspicious.
_TEXTY_EXT = {".txt", ".com", ".scr", ".vbs", ".command"}
_MAX_FILES = 400   # safety cap so a whole-disk scan stays fast and token-light
_ALL_TIME_HOURS = 24 * 365 * 100   # ~100y = "no recency filter" → scan ALL files, not just recent

# CyberOfficer's own project root — NEVER scan ourselves (an AV must exclude its own
# signature database, or it flags its own detection keywords as malware).
_APP_DIR = Path(__file__).resolve().parent.parent


def _scan_folders() -> list:
    """
    Folders the file agent scans. Default now covers the WHOLE home folder — but the
    download hotspots come FIRST so the _MAX_FILES cap is always spent on the most
    likely threat locations before the rest of home. Override with FILE_SCAN_PATHS.
    """
    extra = [p.strip() for p in os.getenv("FILE_SCAN_PATHS", "").split(",") if p.strip()]
    chosen = extra or ["~/Downloads", "~/Desktop", "~/Documents", "~"]   # hotspots first, then everything
    return [Path(p).expanduser() for p in chosen]


def scan_recent_files(hours_back: int = _ALL_TIME_HOURS, folder: str = "") -> dict:
    """
    Scan files across the WHOLE home folder by default (hotspots first — see
    _scan_folders), all ages (no recency filter). Runs local heuristics on risky-type
    files AND on small content files (so a malware signature like EICAR in a .txt is
    caught). Recursive, but skips noise/system dirs, de-dupes, and caps total files for
    speed. The same engine powers both the routine scan and the (now-merged) deep scan.
    """
    folders = [Path(folder).expanduser()] if folder else _scan_folders()
    cutoff  = datetime.datetime.now() - datetime.timedelta(hours=hours_back)
    candidates, threats, looked = [], [], 0
    seen = set()   # so the whole-home walk doesn't re-process the hotspot folders

    for target in folders:
        if not target.exists():
            continue
        for f in target.rglob("*"):
            if looked >= _MAX_FILES:
                break
            if not f.is_file():
                continue
            if any(part in _SKIP_DIRS for part in f.parts) or f.name.startswith("."):
                continue
            if f in seen:                # already scanned via an earlier (hotspot) folder
                continue
            seen.add(f)
            if _APP_DIR in f.parents:          # never scan CyberOfficer's own source
                continue
            try:
                if datetime.datetime.fromtimestamp(f.stat().st_mtime) < cutoff:
                    continue
                ext = f.suffix.lower()
                # Worth inspecting if it's a risky executable type OR a small content file
                # (where a malware string could hide).
                if ext in RISKY_EXT or (ext in _TEXTY_EXT and f.stat().st_size < 2_000_000):
                    candidates.append(f)
                    looked += 1
            except Exception:
                pass

    vt_checks = 0
    for f in candidates[:40]:   # cap heavy per-file work to stay fast/cheap
        r = run_local_heuristics(str(f))
        if r.get("clean"):
            continue
        # A local heuristic match is only a WEAK signal ("this file contains a suspicious
        # word"). Get VirusTotal's AUTHORITATIVE opinion (70+ AV engines) so we report an
        # honest CONFIDENCE, not just "suspicious". Capped + only if a VT key is set.
        vt = {"status": "skipped"}
        if vt_checks < 12:
            vt = check_file_virustotal(str(f))
            if vt.get("status") != "skipped":
                vt_checks += 1
        verdict = vt.get("verdict", "")
        mal = vt.get("malicious_engines", 0)
        if verdict == "MALICIOUS":
            sev, conf = "critical", "confirmed"
            source = f"✅ CONFIRMED by VirusTotal — {mal}/72 antivirus engines flagged this as malware."
            rec = "Real malware confirmed by 70+ engines. Quarantine or delete."
        elif vt.get("status") == "skipped":
            sev, conf = r.get("risk_level", "low"), "unconfirmed"
            source = "⚠ Local heuristic only — NOT verified by VirusTotal (set VIRUSTOTAL_API_KEY for a definitive check)."
            rec = "Unconfirmed — a weak local signal. Inspect the file before acting."
        else:   # CLEAN / NOT_IN_VT
            sev, conf = "low", "heuristic-only"
            source = "ℹ️ Local heuristic match, but VirusTotal did NOT flag it — most likely a FALSE POSITIVE."
            rec = "Probably safe (heuristic only; VirusTotal is clean). Review to be sure."
        threats.append({
            "file":       f.name,
            "file_path":  str(f),
            "threats":    r.get("findings", []) + [source],
            "risk_level": sev,
            "confidence": conf,
            "recommendation": rec,
        })

    where = folder or ", ".join(str(p) for p in folders)
    return {
        "files_scanned": len(candidates),
        "threats_found": len(threats),
        "threats":       threats,
        "clean":         len(threats) == 0,
        "summary":       f"Scanned {len(candidates)} file(s) across {where}. {len(threats)} threat(s).",
    }


def deep_scan_system() -> dict:
    """ON-DEMAND whole-computer scan (your home folder, all of it) — not just the
    real-time-watched Downloads/Desktop/Documents. Same engine + VirusTotal confidence,
    no recency filter, capped for speed. The user triggers this explicitly ('Deep scan')."""
    r = scan_recent_files(hours_back=_ALL_TIME_HOURS, folder="~")
    r["summary"] = "🔎 Deep scan (whole home folder) — " + r.get("summary", "")
    return r


def scan_external_drives() -> dict:
    """Scan files on currently-mounted USB / external drives. A USB is just files to
    check, so it reuses the file engine on each external mount the OS adapter reports."""
    from oslayer import current
    mounts = current().external_mounts()
    if not mounts:
        return {"drives": 0, "files_scanned": 0, "threats_found": 0, "threats": [],
                "clean": True, "summary": "No external/USB drives mounted."}
    threats, scanned, names = [], 0, []
    for m in mounts:
        names.append(str(m))
        r = scan_recent_files(hours_back=_ALL_TIME_HOURS, folder=str(m))
        threats += r.get("threats", [])
        scanned += r.get("files_scanned", 0)
    return {"drives": len(mounts), "files_scanned": scanned, "threats_found": len(threats),
            "threats": threats, "clean": len(threats) == 0,
            "summary": f"Scanned {len(mounts)} external drive(s) ({', '.join(names)}): "
                       f"{scanned} file(s), {len(threats)} threat(s)."}


def assess_file_security() -> dict:
    """
    SELF-ASSESS file/disk security: is the disk encrypted (FileVault), and are there
    secrets sitting in plaintext in Downloads? (read-only)
    """
    threats = []
    # Cross-platform disk-encryption check (FileVault on macOS, BitLocker on Windows,
    # LUKS on Linux) via the OS adapter. Unknown/unsupported → assume on (don't false-alarm).
    enc = current().disk_encrypted()
    fv_on = enc.get("encrypted") if enc.get("encrypted") is not None else True
    enc_name = enc.get("name") or "Disk encryption"
    if not fv_on:
        threats.append({"title": f"[HIGH] Disk not encrypted ({enc_name} OFF)", "severity": "high",
                        "findings": ["Your files are readable to anyone who steals the laptop"],
                        "recommendation": f"Enable {enc_name} in your system security settings"})

    import re
    dl = Path("~/Downloads").expanduser()
    secret_files = 0
    if dl.exists():
        for f in list(dl.glob("*"))[:60]:
            if (f.is_file() and f.suffix.lower() in {".env",".txt",".json",".sh",".py",".js",".yml",".yaml",".pem",".key"}
                    and f.stat().st_size < 200_000):
                try:
                    t = f.read_text(errors="ignore")
                    if "PRIVATE KEY" in t or re.search(r"(api[_-]?key|secret|password|token)\s*[=:]\s*['\"]?[A-Za-z0-9_\-]{12,}", t, re.I):
                        secret_files += 1
                except Exception:
                    pass
    if secret_files:
        threats.append({"title": f"[MEDIUM] {secret_files} file(s) with exposed secrets in Downloads", "severity": "medium",
                        "findings": [f"{secret_files} files appear to contain passwords/keys in plaintext"],
                        "recommendation": "Move secrets into a password manager or the Keychain, and delete the files"})
    return {"filevault": fv_on, "secret_files": secret_files, "threats": threats,
            "clean": len(threats) == 0,
            "summary": f"Disk encrypted: {'yes' if fv_on else 'NO'}; {secret_files} files with exposed secrets."}


# Markers that make a login/boot command look like malware persistence: running from a
# temp/user-writable folder, or executing freshly-downloaded/encoded code at startup.
_PERSIST_SUSPICIOUS = (
    "/tmp/", "/var/tmp/", "/private/tmp/", "/downloads/", "\\temp\\", "\\appdata\\local\\temp",
    "%temp%", "curl ", "wget ", "base64", "-enc", "powershell -e", "python -c", "bash -c",
    "|sh", "|bash", "invoke-expression", "iex ",
)

def check_persistence() -> dict:
    """List everything that runs at login/boot and flag likely malware persistence —
    items launching from temp/hidden folders or executing live-downloaded code. Read-only:
    it never removes anything (removing a login item is a Tier-3 action the user approves)."""
    from oslayer import current
    if not current().capabilities().get("persistence_list"):
        return {"supported": False, "threats": [], "clean": True,
                "summary": "Persistence listing not supported on this OS"}
    data    = current().list_autostart_entries()
    entries = data.get("entries", [])
    threats = []
    for e in entries:
        cmd = (e.get("command") or "").lower()
        hit = next((p for p in _PERSIST_SUSPICIOUS if p in cmd), None)
        if hit:
            threats.append({
                "title": f"[HIGH] Suspicious auto-start item: {str(e.get('name',''))[:50]}",
                "severity": "high",
                "findings": [f"Runs at login from {e.get('location','')}: {str(e.get('command',''))[:140]}",
                             f"Flagged: contains '{hit.strip()}' (temp/hidden path or live code at startup)"],
                "recommendation": "If you didn't install this, it may be malware persistence — "
                                  "remove the login item and quarantine its target.",
            })
    return {"supported": True, "entries_count": len(entries), "entries": entries[:30],
            "threats": threats, "clean": len(threats) == 0,
            "summary": f"{len(entries)} login/boot item(s); {len(threats)} suspicious."}


# Judge browser extensions by CAPABILITY (the manifest), never by reading cookies/history —
# that respects the privacy boundary and is how an infostealer extension is actually spotted.
# LESSON from the code agent (and Glasswing): cookies+<all_urls> is too common among LEGIT
# extensions (Grammarly, password managers) to flag as a threat — that's pure noise. Only the
# rare, genuinely dangerous capability is a CONFIRMED threat; broader perms are a TO-REVIEW list.
_EXT_DANGEROUS = {
    "debugger": "can inspect & control everything in the browser — virtually no legitimate "
                "consumer extension needs this; classic spyware capability",
}
_EXT_REVIEW = {
    "nativeMessaging": "can talk to a local native app (legit for password managers, but also "
                       "an exfiltration channel)",
    "proxy":           "can reroute your web traffic",
}

# KNOWN-GOOD high-privilege extensions: these legitimately need powerful permissions
# (e.g. `debugger`). Flagging them HIGH every scan is pure noise and embarrassing
# (Claude's own extension was tripping this tool). Keyed by the official extension ID.
_TRUSTED_EXT_IDS = {
    "fcoeoabgfenejglbffodgkkbkcdhcgfn": "Claude (Anthropic)",
    "aeblfdkhhhdcdjpifhhbdiojplfjncoa": "1Password",
    "nngceckbapebfimnlniiiahkandclblb": "Bitwarden",
}

# USER allowlist — IDs the user has explicitly marked safe (dismiss/respond in the
# dashboard). Persisted so the SAME extension is never re-flagged after the user clears
# it — fixes the "I said it's safe but it keeps nagging" loop. This is the memory-aware
# suppression: the deterministic scanner now respects the user's past decision.
def _ext_allowlist_path():
    from pathlib import Path
    return Path(__file__).resolve().parent.parent / "data" / "ext_allowlist.json"

def _user_allowed_ext_ids() -> set:
    import json as _json
    try:
        return set(_json.loads(_ext_allowlist_path().read_text()))
    except Exception:
        return set()

def allow_extension(ext_id: str) -> bool:
    """Add an extension ID to the user's trusted allowlist so it is never re-flagged."""
    import json as _json
    if not ext_id:
        return False
    ids = _user_allowed_ext_ids()
    ids.add(ext_id)
    try:
        p = _ext_allowlist_path()
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(_json.dumps(sorted(ids)))
        return True
    except Exception:
        return False

def _ext_trust_reason(ext_id: str):
    """Return WHY an extension is trusted (publisher name or 'user-approved'), or None."""
    if ext_id in _TRUSTED_EXT_IDS:
        return f"trusted publisher: {_TRUSTED_EXT_IDS[ext_id]}"
    if ext_id in _user_allowed_ext_ids():
        return "you marked this extension safe"
    return None


def check_browser_extensions() -> dict:
    """AUDIT installed browser extensions by their declared permissions (manifest only —
    NEVER your cookies, history, or browsing data). The value is the reviewable INVENTORY;
    we only raise a real threat for the rare genuinely-dangerous capability (debugger), and
    list broader-permission ones separately for the user to eyeball. Read-only."""
    import json as _json
    from oslayer import current
    if not current().capabilities().get("browser_scan"):
        return {"supported": False, "threats": [], "review": [], "clean": True,
                "summary": "Browser extension scan not supported on this OS"}
    exts, threats, review = [], [], []
    seen = set()   # an extension installed in several profiles must be reported ONCE
    for root in current().browser_data_roots():
        if not root.exists():
            continue
        browser = root.name
        for prof in root.iterdir():
            extdir = prof / "Extensions"
            if not extdir.is_dir():
                continue
            for ext_id in extdir.iterdir():
                if not ext_id.is_dir():
                    continue
                if (browser, ext_id.name) in seen:
                    continue
                seen.add((browser, ext_id.name))
                manifest = None
                for ver in sorted(ext_id.iterdir(), reverse=True):
                    m = ver / "manifest.json"
                    if m.exists():
                        manifest = m
                        break
                if not manifest:
                    continue
                try:
                    data = _json.loads(manifest.read_text(errors="ignore"))
                except Exception:
                    continue
                name = data.get("name", "") or ext_id.name
                if isinstance(name, str) and name.startswith("__MSG_"):
                    name = ext_id.name           # localized name — fall back to the id
                perms = [str(p) for p in (data.get("permissions") or [])]
                exts.append({"name": name, "id": ext_id.name, "browser": browser,
                             "permissions": perms[:20]})
                danger = [f"{p}: {_EXT_DANGEROUS[p]}" for p in perms if p in _EXT_DANGEROUS]
                if danger:
                    trust = _ext_trust_reason(ext_id.name)
                    if trust:
                        # High-privilege BUT trusted/approved → informational, NOT a threat.
                        # This is why Claude/1Password (and anything you marked safe) no
                        # longer get re-flagged HIGH on every scan.
                        review.append({"name": name, "browser": browser,
                                       "capabilities": danger + [trust], "trusted": True})
                    else:
                        threats.append({
                            "title": f"[HIGH] High-privilege browser extension: {name[:48]} ({browser})",
                            "severity": "high",
                            "category": "extension",
                            "ext_id": ext_id.name,   # lets the dashboard remember "safe" by ID
                            "findings": danger + [f"id: {ext_id.name}"],
                            "recommendation": "This extension can control your whole browser. CONFIRM you "
                                              "installed it and trust the publisher (e.g. Claude/1Password do "
                                              "this legitimately). If you don't recognise it, remove it. "
                                              "Dismissing it here marks it safe so it won't be flagged again.",
                        })
                else:
                    notable = [f"{p}: {_EXT_REVIEW[p]}" for p in perms if p in _EXT_REVIEW]
                    if notable:
                        review.append({"name": name, "browser": browser, "capabilities": notable})
    return {"supported": True, "extensions_count": len(exts), "extensions": exts[:40],
            "threats": threats, "review": review[:20], "clean": len(threats) == 0,
            "summary": f"{len(exts)} browser extension(s); {len(threats)} high-privilege; "
                       f"{len(review)} worth a review."}


def check_file_virustotal(file_path: str) -> dict:
    api_key = os.getenv("VIRUSTOTAL_API_KEY","")
    if not api_key:
        return {"status":"skipped","reason":"No VT API key","file":Path(file_path).name}
    try:
        import requests
        sha256 = hashlib.sha256()
        with open(file_path,"rb") as f:
            for chunk in iter(lambda: f.read(8192), b""): sha256.update(chunk)
        h = sha256.hexdigest()
        r = requests.get(f"https://www.virustotal.com/api/v3/files/{h}",
                         headers={"x-apikey": api_key}, timeout=10)
        if r.status_code == 404:
            return {"file": Path(file_path).name, "verdict":"NOT_IN_VT","clean":True}
        if r.status_code == 200:
            stats = r.json()["data"]["attributes"].get("last_analysis_stats",{})
            mal = stats.get("malicious",0)
            sus = stats.get("suspicious",0)
            return {
                "file":             Path(file_path).name,
                "malicious_engines": mal,
                "verdict":          "MALICIOUS" if mal > 0 else "SUSPICIOUS" if sus > 2 else "CLEAN",
                "clean":            mal == 0 and sus <= 2,
                "threats":          [f"{mal}/72 engines flagged as malicious"] if mal > 0 else [],
            }
    except Exception as e:
        return {"error": str(e)}
    return {"verdict":"UNKNOWN"}


def run_local_heuristics(file_path: str) -> dict:
    path     = Path(file_path)
    findings, risk = [], "low"
    try:
        # 1. Extension vs ACTUAL file type — cross-platform via the OS adapter's
        # magic-byte sniffing (no `file` command, no python-magic; works on every OS).
        ft = current().file_type(path)
        kind = ft.get("kind", "")
        if path.suffix.lower() == ".pdf" and kind != "pdf":
            findings.append("Extension mismatch: named .pdf but is not a PDF")
            risk = "high"
        if path.suffix.lower() in (".jpg",".jpeg",".png",".gif") and ft.get("executable"):
            findings.append("Image file is actually executable")
            risk = "critical"
        # Fake document that is really an executable (e.g. invoice.pdf.exe content)
        if path.suffix.lower() in (".pdf",".doc",".docx",".txt") and ft.get("executable"):
            findings.append(f"Document extension but content is an executable ({kind})")
            risk = "critical"
        # 2. Unsigned app/installer — codesign (macOS) or Authenticode (Windows)
        signable = path.suffix.lower() in (".app",".pkg",".dmg",".exe",".dll",".msi")
        if signable and current().capabilities().get("code_sign_check"):
            sig = current().is_signed(path)
            if sig.get("signed") is False:
                findings.append(f"Not code-signed / invalid signature ({sig.get('detail','')})")
                if risk == "low": risk = "medium"
        # 3. Suspicious strings (files < 5MB)
        if path.stat().st_size < 5_000_000:
            content = path.read_bytes()
            text    = content.decode("utf-8", errors="ignore").lower()
            for pattern, desc in SUSPICIOUS_STRINGS:
                if pattern.lower() in text:
                    findings.append(f"Suspicious code: {desc}")
                    if risk in ("low","medium"): risk = "high"
    except Exception as e:
        return {"error": str(e), "clean": True}
    return {
        "file":       path.name,
        "risk_level": risk,
        "findings":   findings,
        "threats":    findings,
        "clean":      len(findings) == 0,
    }


def start_watching():
    """Watch Downloads folder for new files using watchdog library."""
    try:
        from watchdog.observers import Observer
        from watchdog.events import FileSystemEventHandler
        import time

        class Handler(FileSystemEventHandler):
            def on_created(self, event):
                if event.is_directory: return
                path = Path(event.src_path)
                if _APP_DIR in path.resolve().parents: return   # don't flag our own source
                ext = path.suffix.lower()
                # React to risky executables AND small content files (catch hidden
                # malware signatures like EICAR in a .txt, scripts, etc.).
                if not (ext in RISKY_EXT or (ext in _TEXTY_EXT)):
                    return
                import time as t; t.sleep(2)  # wait for file to finish writing
                result = run_local_heuristics(str(path))
                if not result.get("clean"):
                    # Confirm with VirusTotal (authoritative) so the alert states real confidence.
                    vt = check_file_virustotal(str(path))
                    verdict = vt.get("verdict", "")
                    if verdict == "MALICIOUS":
                        sev = "critical"
                        src = f"✅ CONFIRMED by VirusTotal — {vt.get('malicious_engines',0)}/72 engines flagged it."
                    elif vt.get("status") == "skipped":
                        sev = result.get("risk_level", "low")
                        src = "⚠ Local heuristic only — not verified by VirusTotal (set VIRUSTOTAL_API_KEY)."
                    else:
                        sev = "low"
                        src = "ℹ️ Heuristic match, but VirusTotal did NOT flag it — likely a FALSE POSITIVE."
                    import state, uuid
                    threat = {
                        "id":        str(uuid.uuid4())[:8],
                        "title":     f"Suspicious file detected: {path.name}",
                        "severity":  sev,
                        "category":  "file",
                        "agent":     "file-watcher",
                        "file_path": str(path),
                        "time":      datetime.datetime.now().isoformat(),
                        "status":    "open",
                        "detail":    " | ".join(result.get("findings", []) + [src]),
                    }
                    state.add_threat(threat)
                    from tools.notifier import notify
                    notify(
                        title     = f"🔴 Suspicious file: {path.name}",
                        message   = result.get("findings",["Unknown threat"])[0],
                        threat_id = threat["id"],
                    )

        observer = Observer()
        watched = 0
        for d in _scan_folders():
            if d.exists():
                observer.schedule(Handler(), str(d), recursive=True)
                watched += 1
        if watched:
            observer.start()
            while True: time.sleep(1)
    except ImportError:
        print("[file-watcher] Install watchdog: pip install watchdog")
    except Exception as e:
        print(f"[file-watcher] Error: {e}")
