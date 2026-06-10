"""
oslayer/base.py — THE CONTRACT every operating system must fulfil.

This is the heart of the cross-platform design (the "extractor"). The rest of
CyberOfficer never says `if macOS … elif Windows …`. It just calls, e.g.,
    oslayer.current().set_dns(["1.1.1.3"])
and the right OS implementation runs underneath. All the per-OS divergence lives
in macos.py / windows.py / linux.py — concentrated in ONE place, not scattered.

Two ideas make this robust:
  1. A COMMON INTERFACE (this class). Every method has a safe default here, so a
     half-finished OS port degrades gracefully instead of crashing.
  2. A CAPABILITY MAP (`capabilities()`). Callers ask "can you do X on this OS?"
     and the dashboard greys out what isn't supported — "unavailable on this OS"
     instead of an exception.

Return convention: methods that perform an action return a small dict
    {"ok": bool, "message": str, ...}
matching the style used across the codebase (easy to send to the dashboard as JSON).
"""
from __future__ import annotations

# The single source of truth for the hosts-file block markers, shared by every
# adapter AND by shield_tools (which builds the block). They MUST match or the
# "remove our block" logic can't find what to remove.
SHIELD_TAG_START = "# === CYBEROFFICER SHIELD START (do not edit this block) ==="
SHIELD_TAG_END   = "# === CYBEROFFICER SHIELD END ==="


# Magic-byte signatures → a human label + whether the file is an executable.
# We sniff the first bytes of a file IN PURE PYTHON. This replaces the macOS `file`
# command and the python-magic library (which needs a C dependency that is painful
# on Windows). Pure-Python means it works identically on every OS, no install.
_MAGIC = [
    (b"%PDF-",            "pdf",           False),
    (b"MZ",               "pe-executable", True),   # Windows .exe/.dll
    (b"\x7fELF",          "elf-executable",True),   # Linux binary
    (b"\xfe\xed\xfa\xce",  "mach-o",        True),   # macOS binary (32-bit BE)
    (b"\xfe\xed\xfa\xcf",  "mach-o",        True),   # macOS binary (64-bit)
    (b"\xcf\xfa\xed\xfe",  "mach-o",        True),   # macOS binary (64-bit LE)
    (b"\xca\xfe\xba\xbe",  "mach-o-fat",    True),   # macOS universal binary
    (b"\x89PNG\r\n\x1a\n", "image-png",     False),
    (b"\xff\xd8\xff",      "image-jpeg",    False),
    (b"GIF87a",           "image-gif",     False),
    (b"GIF89a",           "image-gif",     False),
    (b"PK\x03\x04",       "zip",           False),  # also .docx/.xlsx/.jar/.apk
    (b"\x1f\x8b",          "gzip",          False),
    (b"Rar!",             "rar",           False),
    (b"#!",               "script",        True),   # shebang: shell/python/etc.
]


class OSAdapter:
    """Base adapter. Subclasses override only what differs; everything else is a
    safe, capability-aware default so the app never crashes on an unported OS."""

    name = "generic"          # "macos" | "windows" | "linux"
    pretty = "Generic OS"

    # ── capability advertising ───────────────────────────────────────────────
    def capabilities(self) -> dict:
        """What this OS can actually do. Callers/dashboard check these before
        offering a feature. Subclasses flip the relevant flags to True."""
        return {
            "dns_filter":            False,   # set/reset system DNS (Shield, NextDNS)
            "hosts_block":           False,   # edit the hosts file (Shield gaming block)
            "privileged":            False,   # run an admin/elevated action
            "ssid":                  False,   # read the current Wi-Fi network name
            "code_sign_check":       False,   # verify an app/exe signature
            "disk_encryption_check": False,   # FileVault / BitLocker status
            "autostart":             False,   # register run-on-login
            "patch_check":           False,   # list pending OS/software security updates
            "persistence_list":      False,   # enumerate run-at-login entries (malware persistence)
            "browser_scan":          False,   # locate browser profile dirs (extension audit)
        }

    # ── file inspection (shared, OS-agnostic via magic bytes) ────────────────
    def file_type(self, path) -> dict:
        """Identify a file by its CONTENT, not its name. Returns
        {"kind": str, "executable": bool, "desc": str}. Works on every OS."""
        try:
            with open(path, "rb") as f:
                head = f.read(16)
        except Exception as e:
            return {"kind": "unknown", "executable": False, "desc": f"unreadable: {e}"}
        for sig, kind, is_exe in _MAGIC:
            if head.startswith(sig):
                return {"kind": kind, "executable": is_exe, "desc": kind}
        return {"kind": "data", "executable": False, "desc": "unrecognised/binary data"}

    def is_signed(self, path) -> dict:
        """Is this app/executable validly code-signed? Override per-OS
        (codesign on macOS, Authenticode on Windows)."""
        return {"supported": False, "signed": None, "detail": "signature check not supported on this OS"}

    def disk_encrypted(self) -> dict:
        """Whole-disk encryption status (FileVault / BitLocker). Override per-OS."""
        return {"supported": False, "encrypted": None, "name": "", "detail": "not supported on this OS"}

    def pending_updates(self) -> dict:
        """List pending OS/software security updates — outdated software is the #1
        real-world entry point, so 'are you patched?' is a core hygiene check.
        Returns {"supported": bool, "count": int, "security_count": int,
        "updates": [titles], "detail": str}. Override per-OS (softwareupdate / Windows
        Update Agent / apt|dnf). Read-only: it LISTS, it never installs (that's Tier-3)."""
        return {"supported": False, "count": 0, "security_count": 0, "updates": [],
                "detail": "update check not supported on this OS"}

    def list_autostart_entries(self) -> dict:
        """Enumerate everything configured to RUN AT LOGIN/BOOT — the place malware hides
        to survive a reboot (LaunchAgents on macOS, registry Run keys + Startup on Windows,
        .desktop/cron on Linux). Returns {"supported": bool, "entries":[{name, command,
        location}], "detail": str}. Read-only listing (mechanism); the File agent decides
        which look malicious (policy). Override per-OS."""
        return {"supported": False, "entries": [], "detail": "persistence listing not supported on this OS"}

    def browser_data_roots(self) -> list:
        """Chromium-family browser data directories on this OS (Chrome/Edge/Brave), where
        installed-extension manifests live. Used to AUDIT extensions (names + permissions),
        never to read browsing data. Returns a list of Path. Override per-OS."""
        return []

    def external_mounts(self) -> list:
        """Currently-mounted USB / external drives (so their files can be scanned).
        Returns a list of Path mount points. Override per-OS (/Volumes, removable drive
        letters, /media). Excludes the boot disk."""
        return []

    # ── network / DNS (Shield + VPN NextDNS) ─────────────────────────────────
    def current_ssid(self) -> str:
        """Name of the Wi-Fi network we're on (for the auto-VPN trust check)."""
        return ""

    def set_dns(self, servers: list[str]) -> dict:
        return {"ok": False, "message": f"DNS control not supported on {self.pretty}"}

    def reset_dns(self) -> dict:
        return {"ok": False, "message": f"DNS control not supported on {self.pretty}"}

    def apply_filter(self, dns_servers: list[str] | None, hosts_block: str) -> dict:
        """Shield's one-shot 'turn on filtering': set DNS AND write the hosts block
        under a SINGLE privilege prompt. dns_servers=None means leave DNS alone."""
        return {"ok": False, "message": f"Content filtering not supported on {self.pretty}"}

    def clear_filter(self) -> dict:
        """Undo apply_filter: restore automatic DNS and remove our hosts block."""
        return {"ok": False, "message": f"Content filtering not supported on {self.pretty}"}

    def filter_status(self, dns_markers: list[str], hosts_tag: str) -> dict:
        """Is the filter currently active? (no privilege needed)"""
        return {"active": False, "dns_filter": False, "hosts_block": False}

    # ── lifecycle ────────────────────────────────────────────────────────────
    def set_autostart(self, enabled: bool, exec_cmd: str | None = None) -> dict:
        """Register/unregister the app to launch on login. Override per-OS."""
        return {"ok": False, "message": f"Autostart not supported on {self.pretty}"}


# ── shared helper used by the hosts-file logic on Unix-likes ──────────────────
def strip_tagged_block(text: str, tag_start: str, tag_end: str) -> str:
    """Remove a previously-written tagged block, leaving the rest of the file intact.
    Shared by macOS and Linux (both use a Unix hosts file)."""
    if tag_start not in text:
        return text.rstrip() + "\n"
    out, skip = [], False
    for line in text.splitlines():
        if line.strip() == tag_start:
            skip = True; continue
        if line.strip() == tag_end:
            skip = False; continue
        if not skip:
            out.append(line)
    return "\n".join(out).rstrip() + "\n"
