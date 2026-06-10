"""
oslayer/windows.py — the Windows implementation of the OSAdapter contract.

Everything here uses tools BUILT INTO Windows — no extra install, no paid tool:
  - netsh                  → read/set DNS, read the current Wi-Fi SSID
  - PowerShell Start-Process -Verb RunAs → ONE UAC prompt to run elevated steps
  - Get-AuthenticodeSignature → verify an .exe/.dll signature
  - Get-BitLockerVolume / manage-bde → disk-encryption status
  - winreg (Python stdlib) → per-user autostart via the Run key (no admin needed)

Design mirror of macos.py so the two stay easy to compare and maintain.
"""
from __future__ import annotations
import os
import subprocess
import tempfile
from pathlib import Path
from .base import OSAdapter, strip_tagged_block, SHIELD_TAG_START as TAG_START, SHIELD_TAG_END as TAG_END

# The Windows hosts file. %SystemRoot% is normally C:\Windows.
HOSTS_PATH = Path(os.getenv("SystemRoot", r"C:\Windows")) / "System32" / "drivers" / "etc" / "hosts"

# Don't pop a console window for each helper call (pythonw/frozen apps).
_NO_WINDOW = 0x08000000   # CREATE_NO_WINDOW


def _run(cmd, timeout=8) -> str:
    try:
        return subprocess.run(cmd, capture_output=True, text=True,
                              timeout=timeout, creationflags=_NO_WINDOW).stdout or ""
    except Exception:
        return ""


def _ps(script: str, timeout=20) -> str:
    """Run a PowerShell one-liner, return stdout."""
    return _run(["powershell", "-NoProfile", "-NonInteractive", "-Command", script], timeout)


class WindowsAdapter(OSAdapter):
    name = "windows"
    pretty = "Windows"

    def capabilities(self) -> dict:
        return {
            "dns_filter": True, "hosts_block": True, "privileged": True,
            "ssid": True, "code_sign_check": True, "disk_encryption_check": True,
            "autostart": True, "patch_check": True, "persistence_list": True,
            "browser_scan": True,
        }

    def browser_data_roots(self) -> list:
        local = Path(os.getenv("LOCALAPPDATA", str(Path.home() / "AppData" / "Local")))
        return [local / "Google" / "Chrome" / "User Data",
                local / "BraveSoftware" / "Brave-Browser" / "User Data",
                local / "Microsoft" / "Edge" / "User Data",
                local / "Chromium" / "User Data"]

    def external_mounts(self) -> list:
        # psutil marks removable partitions with 'removable' in opts on Windows.
        try:
            import psutil
            return [Path(p.mountpoint) for p in psutil.disk_partitions(all=False)
                    if "removable" in (p.opts or "").lower()]
        except Exception:
            return []

    def pending_updates(self) -> dict:
        # Built-in Windows Update Agent API (Microsoft.Update.Session) — no extra module.
        # Queries Windows Update, so it can be slow; read-only (search, never install).
        ps = ("$ErrorActionPreference='SilentlyContinue';"
              "$s=New-Object -ComObject Microsoft.Update.Session;"
              "$r=$s.CreateUpdateSearcher().Search(\"IsInstalled=0 and Type='Software'\");"
              "$r.Updates | ForEach-Object { $_.Title }")
        out = _ps(ps, timeout=90)
        titles = [l.strip() for l in out.splitlines() if l.strip()]
        sec = sum(1 for t in titles if "security" in t.lower())
        return {"supported": True, "count": len(titles), "security_count": sec,
                "updates": titles[:20],
                "detail": (f"{len(titles)} Windows update(s) pending" if titles else "Windows up to date")}

    def list_autostart_entries(self) -> dict:
        entries = []
        try:
            import winreg
            run_keys = [
                (winreg.HKEY_CURRENT_USER,  r"Software\Microsoft\Windows\CurrentVersion\Run", "HKCU\\Run"),
                (winreg.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows\CurrentVersion\Run", "HKLM\\Run"),
                (winreg.HKEY_CURRENT_USER,  r"Software\Microsoft\Windows\CurrentVersion\RunOnce", "HKCU\\RunOnce"),
            ]
            for hive, path, label in run_keys:
                try:
                    with winreg.OpenKey(hive, path) as k:
                        i = 0
                        while True:
                            try:
                                name, val, _ = winreg.EnumValue(k, i)
                            except OSError:
                                break
                            entries.append({"name": name, "command": str(val), "location": label})
                            i += 1
                except FileNotFoundError:
                    pass
        except Exception:
            pass
        # Startup folder (files that launch at login)
        startup = (Path(os.getenv("APPDATA", "")) / "Microsoft" / "Windows" /
                   "Start Menu" / "Programs" / "Startup")
        if startup.exists():
            for f in startup.iterdir():
                if f.name.lower() != "desktop.ini":
                    entries.append({"name": f.name, "command": str(f), "location": "Startup folder"})
        return {"supported": True, "entries": entries,
                "detail": f"{len(entries)} login/boot item(s) (Run keys + Startup)"}

    # ── network interfaces / DNS ─────────────────────────────────────────────
    def _connected_interfaces(self) -> list[str]:
        """Names of network interfaces currently 'Connected' (Wi-Fi, Ethernet, …)."""
        out = _run(["netsh", "interface", "show", "interface"])
        names = []
        for line in out.splitlines():
            parts = line.split(None, 3)
            if len(parts) == 4 and parts[1].lower() == "connected" and parts[0].lower() != "admin":
                names.append(parts[3].strip())
        return names or ["Wi-Fi"]

    def current_ssid(self) -> str:
        out = _run(["netsh", "wlan", "show", "interfaces"], timeout=6)
        for line in out.splitlines():
            s = line.strip()
            # match "SSID : Name" but NOT "BSSID : ..."
            if s.lower().startswith("ssid") and not s.lower().startswith("bssid") and ":" in s:
                return s.split(":", 1)[1].strip()
        return ""

    def _run_elevated(self, lines: list[str]) -> dict:
        """Write the steps to a temp .bat and run it once via UAC (Start-Process RunAs).
        We can't capture an elevated process's stdout, so success = it ran without the
        user cancelling UAC; callers re-check state afterwards if they need certainty."""
        bat = Path(tempfile.gettempdir()) / "cyberofficer_apply.bat"
        try:
            bat.write_text("@echo off\r\n" + "\r\n".join(lines) + "\r\n", encoding="utf-8")
        except Exception as e:
            return {"ok": False, "message": f"Could not stage script: {e}"}
        ps = (f'$p = Start-Process -FilePath "{bat}" -Verb RunAs -WindowStyle Hidden '
              f'-Wait -PassThru; exit $p.ExitCode')
        try:
            r = subprocess.run(["powershell", "-NoProfile", "-Command", ps],
                               capture_output=True, text=True, timeout=120, creationflags=_NO_WINDOW)
            if r.returncode != 0:
                return {"ok": False, "message": "Cancelled at the Windows permission (UAC) prompt"}
            return {"ok": True, "message": "Applied"}
        except Exception as e:
            return {"ok": False, "message": str(e)}

    def _dns_lines(self, servers: list[str]) -> list[str]:
        lines = []
        for iface in self._connected_interfaces():
            lines.append(f'netsh interface ip set dns name="{iface}" static {servers[0]}')
            for i, s in enumerate(servers[1:], start=2):
                lines.append(f'netsh interface ip add dns name="{iface}" {s} index={i}')
        return lines

    def _reset_dns_lines(self) -> list[str]:
        return [f'netsh interface ip set dns name="{i}" dhcp' for i in self._connected_interfaces()]

    def set_dns(self, servers: list[str]) -> dict:
        return self._run_elevated(self._dns_lines(servers) + ["ipconfig /flushdns"])

    def reset_dns(self) -> dict:
        return self._run_elevated(self._reset_dns_lines() + ["ipconfig /flushdns"])

    def _read_hosts(self) -> str:
        try:
            return HOSTS_PATH.read_text(encoding="utf-8", errors="ignore")
        except Exception:
            return ""

    def apply_filter(self, dns_servers, hosts_block: str) -> dict:
        # Stage the new hosts content to a temp file (unprivileged), copy it in elevated.
        new_hosts = strip_tagged_block(self._read_hosts(), TAG_START, TAG_END) + "\r\n" + (hosts_block or "")
        staged = Path(tempfile.gettempdir()) / "cyberofficer_hosts.staged"
        try:
            staged.write_text(new_hosts, encoding="utf-8")
        except Exception as e:
            return {"ok": False, "message": f"Could not stage hosts file: {e}"}
        lines = [f'copy /Y "{staged}" "{HOSTS_PATH}"']
        if dns_servers:
            lines += self._dns_lines(dns_servers)
        lines.append("ipconfig /flushdns")
        return self._run_elevated(lines)

    def clear_filter(self) -> dict:
        new_hosts = strip_tagged_block(self._read_hosts(), TAG_START, TAG_END)
        staged = Path(tempfile.gettempdir()) / "cyberofficer_hosts.staged"
        try:
            staged.write_text(new_hosts, encoding="utf-8")
        except Exception as e:
            return {"ok": False, "message": f"Could not stage hosts file: {e}"}
        lines = [f'copy /Y "{staged}" "{HOSTS_PATH}"'] + self._reset_dns_lines() + ["ipconfig /flushdns"]
        return self._run_elevated(lines)

    def filter_status(self, dns_markers, hosts_tag: str) -> dict:
        hosts_active = (hosts_tag or TAG_START) in self._read_hosts()
        dns_active = False
        out = _ps("Get-DnsClientServerAddress -AddressFamily IPv4 | "
                  "Select-Object -ExpandProperty ServerAddresses")
        if any(ip in out for ip in (dns_markers or [])):
            dns_active = True
        return {"active": hosts_active or dns_active,
                "hosts_block": hosts_active, "dns_filter": dns_active}

    # ── file inspection ──────────────────────────────────────────────────────
    def is_signed(self, path) -> dict:
        status = _ps(f"(Get-AuthenticodeSignature '{path}').Status").strip()
        if not status:
            return {"supported": True, "signed": None, "detail": "could not read signature"}
        ok = status.lower() == "valid"
        return {"supported": True, "signed": ok, "detail": f"Authenticode: {status}"}

    def disk_encrypted(self) -> dict:
        # ProtectionStatus 1 = BitLocker protection ON. Needs admin to read on some
        # systems; degrade gracefully rather than crash.
        out = _ps("(Get-BitLockerVolume -MountPoint $env:SystemDrive).ProtectionStatus").strip()
        if out in ("1", "On"):
            return {"supported": True, "encrypted": True, "name": "BitLocker", "detail": "BitLocker ON"}
        if out in ("0", "Off"):
            return {"supported": True, "encrypted": False, "name": "BitLocker", "detail": "BitLocker OFF"}
        return {"supported": True, "encrypted": None, "name": "BitLocker",
                "detail": "BitLocker status needs administrator to read"}

    # ── autostart (registry Run key, per-user, no admin) ─────────────────────
    def set_autostart(self, enabled: bool, exec_cmd=None) -> dict:
        import sys
        try:
            import winreg
        except Exception as e:
            return {"ok": False, "message": f"winreg unavailable: {e}"}
        KEY = r"Software\Microsoft\Windows\CurrentVersion\Run"
        NAME = "CyberOfficer"
        try:
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, KEY, 0, winreg.KEY_SET_VALUE) as k:
                if enabled:
                    cmd = exec_cmd or f'"{sys.executable}"'
                    winreg.SetValueEx(k, NAME, 0, winreg.REG_SZ, cmd)
                    return {"ok": True, "message": "Autostart enabled (registry Run key)"}
                try:
                    winreg.DeleteValue(k, NAME)
                except FileNotFoundError:
                    pass
                return {"ok": True, "message": "Autostart disabled"}
        except Exception as e:
            return {"ok": False, "message": str(e)}
