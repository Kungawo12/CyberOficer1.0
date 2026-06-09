#!/usr/bin/env python3
"""
CyberOfficer pre-push vulnerability checker.

Runs right before you `git push`: statically scans your repo's code AND its
imported dependencies for vulnerabilities. It only READS files — it never runs
your code and never touches the remote. If it finds high/critical issues it
blocks the push (you can override with `git push --no-verify`).

USAGE
  python precheck.py [path]            # scan a folder (default: current dir)
  python precheck.py --install [repo]  # install as a git pre-push hook in a repo

Config (env):
  PRECHECK_FAIL_ON=high   # block push on this severity or worse (critical|high|medium)
"""
import os, sys, json
from pathlib import Path

# Make the project's tools importable no matter where we're invoked from.
ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))

from tools.code_tools import scan_code_path, check_dependency
from tools.paths import force_utf8_output

force_utf8_output()   # Windows cp1252 console safety for any emoji/symbols printed below.

SEV_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "clean": 0}


def _scan_dependencies(repo: Path) -> list:
    """Check imported dependencies (requirements.txt / package.json) for known CVEs."""
    findings = []

    req = repo / "requirements.txt"
    if req.exists():
        for line in req.read_text(errors="ignore").splitlines():
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            name = line.split("==")[0].split(">=")[0].split("<")[0].split("~")[0].strip()
            ver  = line.split("==")[1].strip() if "==" in line else ""
            if not name:
                continue
            r = check_dependency(name, "PyPI", ver)
            for t in r.get("threats", []):
                findings.append(t)

    pkg = repo / "package.json"
    if pkg.exists():
        try:
            data = json.loads(pkg.read_text(errors="ignore"))
            deps = {**data.get("dependencies", {}), **data.get("devDependencies", {})}
            for name, ver in list(deps.items())[:40]:
                r = check_dependency(name, "npm", str(ver).lstrip("^~"))
                for t in r.get("threats", []):
                    findings.append(t)
        except Exception:
            pass
    return findings


def run_check(path: str) -> int:
    repo = Path(path).expanduser().resolve()
    fail_on = os.getenv("PRECHECK_FAIL_ON", "high").lower()
    fail_rank = SEV_RANK.get(fail_on, 3)

    print(f"\n🛡️  CyberOfficer pre-push check — {repo}")
    print("    (read-only static scan of your code + imported dependencies)\n")

    code = scan_code_path(str(repo))
    code_threats = code.get("threats", []) if not code.get("error") else []
    dep_threats  = _scan_dependencies(repo)
    all_threats  = code_threats + dep_threats

    if not all_threats:
        print(f"✅  Clean — scanned {code.get('files_scanned', 0)} file(s), no vulnerabilities found.\n")
        return 0

    # Group + print
    blocking = [t for t in all_threats if SEV_RANK.get(t.get("severity", "low"), 1) >= fail_rank]
    for t in sorted(all_threats, key=lambda x: SEV_RANK.get(x.get("severity", "low"), 1), reverse=True)[:30]:
        where = (t.get("findings") or [""])[0]
        print(f"  {t.get('title','')}")          # title already carries [SEVERITY]
        if where:
            print(f"       {where[:110]}")

    print()
    if blocking:
        print(f"❌  PUSH BLOCKED — {len(blocking)} issue(s) at '{fail_on}' or worse.")
        print(f"    Fix them, or override with:  git push --no-verify\n")
        return 1
    print(f"⚠️  {len(all_threats)} low/medium issue(s) found — not blocking. Review when you can.\n")
    return 0


def install_hook(repo: str) -> int:
    repo = Path(repo).expanduser().resolve()
    git_dir = repo / ".git"
    if not git_dir.is_dir():
        print(f"❌  Not a git repo: {repo}")
        return 1
    hooks = git_dir / "hooks"
    hooks.mkdir(exist_ok=True)
    hook = hooks / "pre-push"
    py = sys.executable or "python3"
    hook.write_text(
        "#!/bin/sh\n"
        "# CyberOfficer pre-push vulnerability check\n"
        f'exec "{py}" "{ROOT / "precheck.py"}" "$(git rev-parse --show-toplevel)"\n'
    )
    hook.chmod(0o755)
    print(f"✅  Installed pre-push hook in {repo}")
    print(f"    Every `git push` now runs a vulnerability scan first.")
    print(f"    Override a single push with:  git push --no-verify\n")
    return 0


if __name__ == "__main__":
    args = sys.argv[1:]
    if args and args[0] == "--install":
        sys.exit(install_hook(args[1] if len(args) > 1 else "."))
    sys.exit(run_check(args[0] if args else "."))
