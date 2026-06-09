"""
oslayer — the cross-platform "extractor".

ONE entry point: oslayer.current() returns the right OS adapter (macOS / Windows /
Linux), detected once and cached. The rest of CyberOfficer calls methods on it and
never thinks about which OS it's running on:

    from oslayer import current
    current().set_dns(["1.1.1.3", "1.0.0.3"])
    if current().capabilities()["code_sign_check"]:
        current().is_signed(some_app)

Why a single factory: detect the OS in ONE place, so there is never a scattered
`if Windows … elif macOS …` that someone forgets to update. Add a new OS = add one
adapter file + one line here. Nothing else in the codebase changes.
"""
from __future__ import annotations
import platform                      # the STANDARD-LIBRARY platform module (not this package)
from .base import OSAdapter

_adapter: OSAdapter | None = None


def current() -> OSAdapter:
    """Return the cached adapter for the OS we're running on."""
    global _adapter
    if _adapter is None:
        system = platform.system()       # "Darwin" | "Windows" | "Linux"
        if system == "Darwin":
            from .macos import MacAdapter
            _adapter = MacAdapter()
        elif system == "Windows":
            from .windows import WindowsAdapter
            _adapter = WindowsAdapter()
        elif system == "Linux":
            from .linux import LinuxAdapter
            _adapter = LinuxAdapter()
        else:
            _adapter = OSAdapter()       # unknown OS → safe "unsupported" defaults
    return _adapter


def capabilities() -> dict:
    """Convenience: what can we do on this machine?"""
    return current().capabilities()
