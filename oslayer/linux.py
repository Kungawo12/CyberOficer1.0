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
        caps.update({"ssid": True, "disk_encryption_check": True, "autostart": True,
                     "patch_check": True, "persistence_list": True, "browser_scan": True})
        return caps

    def browser_data_roots(self) -> list:
        cfg = Path.home() / ".config"
        return [cfg / "google-chrome", cfg / "BraveSoftware" / "Brave-Browser",
                cfg / "microsoft-edge", cfg / "chromium"]

    def external_mounts(self) -> list:
        roots, out = [Path("/media"), Path("/run/media"), Path("/mnt")], []
        for r in roots:
            if r.exists():
                for p in r.rglob("*"):
                    if p.is_dir() and p.is_mount():
                        out.append(p)
        return out

    def list_autostart_entries(self) -> dict:
        entries = []
        d = Path.home() / ".config" / "autostart"
        if d.exists():
            for f in d.glob("*.desktop"):
                cmd = ""
                for line in f.read_text(errors="ignore").splitlines():
                    if line.startswith("Exec="):
                        cmd = line.split("=", 1)[1].strip()
                        break
                entries.append({"name": f.stem, "command": cmd, "location": "~/.config/autostart"})
        cron = _run(["crontab", "-l"], timeout=5)
        for line in cron.splitlines():
            s = line.strip()
            if s and not s.startswith("#"):
                entries.append({"name": "cron", "command": s, "location": "crontab"})
        return {"supported": True, "entries": entries,
                "detail": f"{len(entries)} login/boot item(s) (.desktop + cron)"}

    def pending_updates(self) -> dict:
        # Best-effort: apt then dnf. Read-only listing.
        out = _run(["apt", "list", "--upgradable"], timeout=30)
        if "Listing" in out or "/" in out:
            lines = [l for l in out.splitlines() if "/" in l and "upgradable" in l.lower()]
            sec = sum(1 for l in lines if "security" in l.lower())
            return {"supported": True, "count": len(lines), "security_count": sec,
                    "updates": [l.split("/")[0] for l in lines][:20],
                    "detail": f"{len(lines)} apt package(s) upgradable"}
        out = _run(["dnf", "-q", "check-update"], timeout=30)
        pkgs = [l.split()[0] for l in out.splitlines()
                if l and len(l.split()) >= 3 and not l[0].isspace()]
        return {"supported": True, "count": len(pkgs), "security_count": 0,
                "updates": pkgs[:20],
                "detail": (f"{len(pkgs)} package(s) upgradable" if pkgs else "up to date or unknown")}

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
