"""
paths.py — the ONE place that knows where files live, dev or packaged.

The problem this solves:
  Today the app uses Path(__file__).parent to find dashboard/*.html and to write
  data/ (quarantine, memory, metrics, certs). That works when you run from source,
  but BREAKS the moment the app is frozen into a .app / .exe, because:
    - bundled assets live in a read-only temp/_internal folder (sys._MEIPASS), and
    - the install directory (Program Files / Applications) is NOT user-writable.

The fix — separate the two kinds of files:
  • resource_path(rel)  → BUNDLED, READ-ONLY assets (dashboard HTML, icons).
  • data_dir()          → PER-USER, WRITABLE data (db, certs, quarantine, secrets).

Every file that reads an asset or writes state should route through here. In dev
(not frozen) both resolve to the project tree, so nothing changes while developing.
"""
import os
import sys
from pathlib import Path

APP_NAME = "CyberOfficer"


def is_frozen() -> bool:
    """True when running inside a PyInstaller bundle."""
    return bool(getattr(sys, "frozen", False))


def force_utf8_output() -> None:
    """Make stdout/stderr UTF-8 so emoji/box-drawing chars don't crash on Windows.

    WHY: Windows consoles default to the legacy cp1252 codepage, which CANNOT encode
    characters like ✅ → ─ —. Any print() of them raises UnicodeEncodeError and kills
    the process. macOS/Linux are UTF-8 already, so this is a no-op there. Call this once
    at the very start of every entry point (main.py, evals/run.py, precheck.py)."""
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")  # Python 3.7+
        except Exception:
            pass


def resource_path(rel: str = "") -> Path:
    """
    Absolute path to a BUNDLED read-only asset, e.g. resource_path('dashboard/index.html').
    Frozen: resolves inside the PyInstaller bundle (sys._MEIPASS).
    Dev:    resolves against the project root.
    """
    if is_frozen():
        base = Path(getattr(sys, "_MEIPASS", Path(sys.executable).resolve().parent))
    else:
        base = Path(__file__).resolve().parent.parent      # project root
    return base / rel if rel else base


def data_dir() -> Path:
    """
    Per-user WRITABLE directory for all mutable state (created if missing).
      Dev (not frozen): <project>/data   — unchanged behaviour while developing.
      macOS  (frozen):  ~/Library/Application Support/CyberOfficer
      Windows(frozen):  %LOCALAPPDATA%\\CyberOfficer
      Linux  (frozen):  ~/.local/share/CyberOfficer
    Override anywhere with the CYBEROFFICER_DATA_DIR env var.
    """
    override = os.getenv("CYBEROFFICER_DATA_DIR")
    if override:
        base = Path(override)
    elif not is_frozen():
        base = Path(__file__).resolve().parent.parent / "data"
    elif sys.platform == "darwin":
        base = Path.home() / "Library" / "Application Support" / APP_NAME
    elif os.name == "nt":
        base = Path(os.getenv("LOCALAPPDATA", Path.home())) / APP_NAME
    else:
        base = Path(os.getenv("XDG_DATA_HOME", Path.home() / ".local" / "share")) / APP_NAME
    base.mkdir(parents=True, exist_ok=True)
    return base


def data_path(rel: str) -> Path:
    """Path inside the per-user data dir, e.g. data_path('quarantine'). Parent created."""
    p = data_dir() / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    return p
