# -*- mode: python ; coding: utf-8 -*-
#
# PyInstaller spec for CyberOfficer — builds a windowed (no-console) app that bundles
# the FastAPI server, the tray icon, and the dashboard, for BOTH macOS and Windows.
#
# Build (run from the PROJECT ROOT, not this folder):
#     pyinstaller packaging/cyberofficer.spec
#
# Output: dist/CyberOfficer/  (a --onedir folder; we wrap it in an installer/.dmg).
# We deliberately use --onedir (not --onefile): onefile breaks uvicorn's signal
# handling AND its extract-at-launch behaviour trips antivirus. onedir avoids both.

import sys
from pathlib import Path
from PyInstaller.utils.hooks import collect_submodules, collect_all

ROOT = Path(SPECPATH).resolve().parent       # project root (SPECPATH = packaging/)

# ── Hidden imports ───────────────────────────────────────────────────────────────
# These libraries load submodules/back-ends dynamically, so PyInstaller's static
# analysis misses them. We collect them explicitly or the frozen app crashes at start.
hidden = []
for pkg in ("uvicorn", "fastapi", "starlette", "anthropic", "pydantic",
            "watchdog", "plyer", "pystray", "msal"):
    hidden += collect_submodules(pkg)

# keyring finds its OS back-end (Windows Credential Manager / macOS Keychain) via
# entry points — collect_all pulls the back-ends AND their metadata.
ks_datas, ks_bins, ks_hidden = collect_all("keyring")
hidden += ks_hidden

# Platform-specific notification + tray back-ends (loaded by name at runtime).
if sys.platform == "darwin":
    hidden += ["plyer.platforms.macosx.notification", "pystray._darwin"]
elif sys.platform == "win32":
    hidden += ["plyer.platforms.win.notification", "pystray._win32"]

# ── Bundled read-only assets ─────────────────────────────────────────────────────
# The dashboard HTML must travel with the app. (Certs are NOT bundled — we generate a
# fresh self-signed cert per machine at first run, into the user data dir.)
datas = [(str(ROOT / "dashboard"), "dashboard")] + ks_datas

# ── What to leave OUT ────────────────────────────────────────────────────────────
# semgrep is a heavyweight CLI with its own binaries/rules and does not bundle cleanly.
# The code agent already degrades gracefully without it (regex heuristics + OSV CVEs),
# so we exclude it from the package and treat it as an optional dev-only enhancement.
excludes = ["semgrep", "tkinter", "matplotlib", "PyQt5", "PySide6", "IPython", "pytest"]

a = Analysis(
    [str(ROOT / "main.py")],
    pathex=[str(ROOT)],
    binaries=ks_bins,
    datas=datas,
    hiddenimports=hidden,
    excludes=excludes,
    noarchive=False,
)

pyz = PYZ(a.pure)

exe = EXE(
    pyz, a.scripts, [],
    exclude_binaries=True,
    name="CyberOfficer",
    console=False,                 # windowed — no terminal window pops up
    icon=str(ROOT / "packaging" / "icon.icns") if sys.platform == "darwin"
         else str(ROOT / "packaging" / "icon.ico"),
)

coll = COLLECT(exe, a.binaries, a.datas, name="CyberOfficer")

# macOS: wrap the onedir into a proper .app bundle. LSUIElement=1 makes it a
# menu-bar agent (no Dock icon), which is what a background security app should be.
if sys.platform == "darwin":
    app = BUNDLE(
        coll,
        name="CyberOfficer.app",
        icon=str(ROOT / "packaging" / "icon.icns"),
        bundle_identifier="com.karmastaff.cyberofficer",
        info_plist={
            "LSUIElement": True,                 # agent app — menu bar only
            "NSHighResolutionCapable": True,
            "CFBundleShortVersionString": "1.0.0",
            "LSMinimumSystemVersion": "11.0",
        },
    )
