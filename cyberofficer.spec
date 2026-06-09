# -*- mode: python ; coding: utf-8 -*-
"""
PyInstaller build recipe — turns the whole Python project into ONE app:
    macOS    → dist/CyberOfficer.app   (and a CLI binary)
    Windows  → dist/CyberOfficer.exe

Build locally:   pyinstaller cyberofficer.spec
In CI:           GitHub Actions runs exactly this on macOS + Windows runners.

The two tricky parts PyInstaller needs help with, and why:
  1) DATA FILES — the dashboard HTML isn't Python, so PyInstaller won't grab it
     automatically. We list it in `datas` so paths.resource_path() finds it at runtime.
  2) HIDDEN IMPORTS — keyring, pystray, plyer and uvicorn load their OS-specific
     backends DYNAMICALLY (by string name), so static analysis misses them. We collect
     their submodules explicitly or the frozen app crashes with "no backend found".
"""
import sys
from PyInstaller.utils.hooks import collect_submodules, copy_metadata

# 1) Non-Python assets that must ship inside the bundle (read-only).
datas = [("dashboard", "dashboard")]
# Some libraries read their own package metadata at runtime; include it.
for pkg in ("anthropic",):
    try:
        datas += copy_metadata(pkg)
    except Exception:
        pass

# 2) Dynamically-loaded backends PyInstaller can't see by static analysis.
hiddenimports = []
for pkg in ("keyring", "keyring.backends", "plyer", "pystray", "uvicorn"):
    try:
        hiddenimports += collect_submodules(pkg)
    except Exception:
        pass
hiddenimports += ["anthropic"]

# Big/irrelevant things we deliberately DON'T bundle (smaller, faster build).
# semgrep is invoked as an external CLI (shutil.which), never imported — safe to drop.
excludes = ["semgrep", "tkinter", "matplotlib", "PyQt5", "PySide2", "pytest"]

block_cipher = None

a = Analysis(
    ["main.py"],
    pathex=[],
    binaries=[],
    datas=datas,
    hiddenimports=hiddenimports,
    hookspath=[],
    runtime_hooks=[],
    excludes=excludes,
    cipher=block_cipher,
    noarchive=False,
)

pyz = PYZ(a.pure, a.zipped_data, cipher=block_cipher)

exe = EXE(
    pyz, a.scripts, [],
    exclude_binaries=True,
    name="CyberOfficer",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    console=False,            # no terminal window — it's a tray/background app
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
    icon=None,                # PIL draws the tray icon at runtime; no .ico needed
)

coll = COLLECT(
    exe, a.binaries, a.zipfiles, a.datas,
    strip=False, upx=False, name="CyberOfficer",
)

# On macOS, wrap the collected app into a proper .app bundle.
if sys.platform == "darwin":
    app = BUNDLE(
        coll,
        name="CyberOfficer.app",
        icon=None,
        bundle_identifier="com.karmastaff.cyberofficer",
        info_plist={
            "LSUIElement": True,          # menu-bar app, no Dock icon
            "CFBundleName": "CyberOfficer",
            "NSHighResolutionCapable": True,
        },
    )
