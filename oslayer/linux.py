"""
oslayer/linux.py — best-effort Linux adapter.

Linux DNS/hosts management varies wildly (systemd-resolved, NetworkManager,
resolv.conf), so we keep this conservative: file inspection + SSID + autostart
work; DNS filtering is left to the base "not supported" default until a specific
distro target is chosen. Better to honestly say "unsupported" than to corrupt
someone's network config.
"""
from __future__ import annotations
import subprocess
from pathlib import Path
from .base import OSAdapter


def _run(cmd, timeout=8) -> str:
    try:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout).stdout or ""
    except Exception:
        return ""


class LinuxAdapter(OSAdapter):
    name = "linux"
    pretty = "Linux"

    def capabilities(self) -> dict:
        caps = super().capabilities()
        caps.update({"ssid": True, "disk_encryption_check": True, "autostart": True})
        return caps

    def current_ssid(self) -> str:
        out = _run(["nmcli", "-t", "-f", "active,ssid", "dev", "wifi"])
        for line in out.splitlines():
            if line.startswith("yes:"):
                return line.split(":", 1)[1].strip()
        return ""

    def disk_encrypted(self) -> dict:
        # LUKS: if any block device is a crypt type, the disk is encrypted.
        out = _run(["lsblk", "-o", "TYPE"])
        on = "crypt" in out
        return {"supported": True, "encrypted": on, "name": "LUKS",
                "detail": "LUKS " + ("present" if on else "not detected")}

    def set_autostart(self, enabled: bool, exec_cmd=None) -> dict:
        import sys
        d = Path.home() / ".config" / "autostart"
        desktop = d / "cyberofficer.desktop"
        if not enabled:
            try:
                desktop.unlink(missing_ok=True)
            except Exception:
                pass
            return {"ok": True, "message": "Autostart disabled"}
        try:
            d.mkdir(parents=True, exist_ok=True)
            cmd = exec_cmd or sys.executable
            desktop.write_text(
                "[Desktop Entry]\nType=Application\nName=CyberOfficer\n"
                f"Exec={cmd}\nX-GNOME-Autostart-enabled=true\n")
            return {"ok": True, "message": "Autostart enabled (.desktop)"}
        except Exception as e:
            return {"ok": False, "message": str(e)}
