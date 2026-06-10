"""
oslayer/macos.py — the macOS implementation of the OSAdapter contract.

This is just the Mac-specific code that used to live in shield_tools / file_tools /
scheduler, gathered into one adapter. Mechanisms used (all built into macOS, no install):
  - networksetup  → read/set DNS per network service
  - osascript     → one native admin-password prompt to run privileged steps as root
  - codesign      → verify an app's signature
  - fdesetup      → FileVault (disk encryption) status
  - LaunchAgents  → run-on-login plist
"""
from __future__ import annotations
import subprocess
from pathlib import Path
from .base import OSAdapter, strip_tagged_block, SHIELD_TAG_START as TAG_START, SHIELD_TAG_END as TAG_END

HOSTS_PATH = "/etc/hosts"
_STAGED    = "/tmp/cyberofficer_hosts.staged"


def _run(cmd, timeout=8) -> str:
    try:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout).stdout
    except Exception:
        return ""


class MacAdapter(OSAdapter):
    name = "macos"
    pretty = "macOS"

    def capabilities(self) -> dict:
        return {
            "dns_filter": True, "hosts_block": True, "privileged": True,
            "ssid": True, "code_sign_check": True, "disk_encryption_check": True,
            "autostart": True, "patch_check": True, "persistence_list": True,
            "browser_scan": True,
        }

    def browser_data_roots(self) -> list:
        appsup = Path.home() / "Library" / "Application Support"
        return [appsup / "Google" / "Chrome",
                appsup / "BraveSoftware" / "Brave-Browser",
                appsup / "Microsoft Edge",
                appsup / "Chromium"]

    def external_mounts(self) -> list:
        # External/USB volumes mount under /Volumes; the boot disk is "/", not here.
        vols = Path("/Volumes")
        if not vols.exists():
            return []
        out = []
        for p in vols.iterdir():
            try:
                # Skip the boot volume (its /Volumes entry is a symlink to "/").
                if p.is_symlink() and p.resolve() == Path("/"):
                    continue
                if p.is_dir():
                    out.append(p)
            except Exception:
                pass
        return out

    def pending_updates(self) -> dict:
        # `softwareupdate -l` contacts Apple, so give it room. Read-only — lists only.
        out = _run(["softwareupdate", "-l"], timeout=60)
        low = out.lower()
        if "no new software" in low or not out.strip():
            return {"supported": True, "count": 0, "security_count": 0, "updates": [],
                    "detail": "macOS and App Store software up to date"}
        titles = []
        for line in out.splitlines():
            s = line.strip()
            if s.lower().startswith("title:"):
                titles.append(s.split(":", 1)[1].split(",")[0].strip())
        if not titles:   # older softwareupdate format
            for line in out.splitlines():
                s = line.strip()
                if s.startswith("* Label:"):
                    titles.append(s.split(":", 1)[1].strip())
        sec = sum(1 for t in titles if "security" in t.lower())
        return {"supported": True, "count": len(titles), "security_count": sec,
                "updates": titles[:20], "detail": f"{len(titles)} update(s) available"}

    def list_autostart_entries(self) -> dict:
        import plistlib
        dirs = [Path.home() / "Library" / "LaunchAgents",
                Path("/Library/LaunchAgents"), Path("/Library/LaunchDaemons")]
        entries = []
        for d in dirs:
            if not d.exists():
                continue
            for plist in sorted(d.glob("*.plist")):
                try:
                    data = plistlib.loads(plist.read_bytes())
                except Exception:
                    continue
                prog = data.get("Program") or ""
                if not prog and isinstance(data.get("ProgramArguments"), list) and data["ProgramArguments"]:
                    prog = " ".join(str(a) for a in data["ProgramArguments"])
                entries.append({"name": data.get("Label") or plist.stem,
                                "command": prog, "location": str(d)})
        return {"supported": True, "entries": entries,
                "detail": f"{len(entries)} login/boot item(s) (LaunchAgents/Daemons)"}

    # ── network services / DNS ───────────────────────────────────────────────
    def _services(self) -> list[str]:
        """Real network service names (Wi-Fi, Ethernet, …)."""
        out = _run(["networksetup", "-listallnetworkservices"])
        svcs = [ln.strip() for ln in out.splitlines()[1:]
                if ln.strip() and not ln.startswith("*")]
        return svcs or ["Wi-Fi"]

    def current_ssid(self) -> str:
        out = _run(["networksetup", "-getairportnetwork", "en0"], timeout=5)
        if ":" in out:                      # "Current Wi-Fi Network: MySSID"
            return out.split(":", 1)[1].strip()
        return ""

    def _privileged(self, script: str) -> dict:
        """Run a shell script with ONE native admin-password dialog (osascript)."""
        try:
            osa = f'do shell script "{script}" with administrator privileges'
            r = subprocess.run(["osascript", "-e", osa], capture_output=True, text=True, timeout=120)
            if r.returncode != 0:
                return {"ok": False, "message": (r.stderr.strip() or "Cancelled / failed")[:200]}
            return {"ok": True, "message": "Applied"}
        except Exception as e:
            return {"ok": False, "message": str(e)}

    def set_dns(self, servers: list[str]) -> dict:
        dns = " ".join(servers)
        cmds = [f"networksetup -setdnsservers '{s}' {dns}" for s in self._services()]
        cmds += ["dscacheutil -flushcache", "killall -HUP mDNSResponder"]
        return self._privileged("; ".join(cmds))

    def reset_dns(self) -> dict:
        cmds = [f"networksetup -setdnsservers '{s}' Empty" for s in self._services()]
        cmds += ["dscacheutil -flushcache", "killall -HUP mDNSResponder"]
        return self._privileged("; ".join(cmds))

    def apply_filter(self, dns_servers, hosts_block: str) -> dict:
        # Stage the new hosts file unprivileged, then do everything in one prompt.
        try:
            current = Path(HOSTS_PATH).read_text() if Path(HOSTS_PATH).exists() else ""
        except Exception:
            current = ""
        new_hosts = strip_tagged_block(current, TAG_START, TAG_END) + "\n" + (hosts_block or "")
        try:
            Path(_STAGED).write_text(new_hosts)
        except Exception as e:
            return {"ok": False, "message": f"Could not stage hosts file: {e}"}
        cmds = [f"cp {_STAGED} {HOSTS_PATH}"]
        if dns_servers:
            dns = " ".join(dns_servers)
            cmds += [f"networksetup -setdnsservers '{s}' {dns}" for s in self._services()]
        cmds += ["dscacheutil -flushcache", "killall -HUP mDNSResponder"]
        return self._privileged("; ".join(cmds))

    def clear_filter(self) -> dict:
        try:
            current = Path(HOSTS_PATH).read_text() if Path(HOSTS_PATH).exists() else ""
        except Exception:
            current = ""
        try:
            Path(_STAGED).write_text(strip_tagged_block(current, TAG_START, TAG_END))
        except Exception as e:
            return {"ok": False, "message": f"Could not stage hosts file: {e}"}
        cmds = [f"cp {_STAGED} {HOSTS_PATH}"]
        cmds += [f"networksetup -setdnsservers '{s}' Empty" for s in self._services()]
        cmds += ["dscacheutil -flushcache", "killall -HUP mDNSResponder"]
        return self._privileged("; ".join(cmds))

    def filter_status(self, dns_markers, hosts_tag: str) -> dict:
        try:
            hosts_active = (hosts_tag or TAG_START) in Path(HOSTS_PATH).read_text()
        except Exception:
            hosts_active = False
        dns_active = False
        for svc in self._services():
            out = _run(["networksetup", "-getdnsservers", svc], timeout=6)
            if any(ip in out for ip in (dns_markers or [])):
                dns_active = True
                break
        return {"active": hosts_active or dns_active,
                "hosts_block": hosts_active, "dns_filter": dns_active}

    # ── file inspection ──────────────────────────────────────────────────────
    def is_signed(self, path) -> dict:
        try:
            r = subprocess.run(["codesign", "-v", str(path)],
                               capture_output=True, text=True, timeout=8)
            ok = r.returncode == 0
            return {"supported": True, "signed": ok,
                    "detail": "valid signature" if ok else "unsigned or invalid signature"}
        except Exception as e:
            return {"supported": True, "signed": None, "detail": str(e)}

    def disk_encrypted(self) -> dict:
        out = _run(["fdesetup", "status"]).lower()
        on = "on" in out
        return {"supported": True, "encrypted": on, "name": "FileVault",
                "detail": "FileVault " + ("ON" if on else "OFF")}

    # ── autostart (LaunchAgent) ──────────────────────────────────────────────
    def set_autostart(self, enabled: bool, exec_cmd=None) -> dict:
        import sys
        plist_dir = Path.home() / "Library" / "LaunchAgents"
        plist = plist_dir / "com.karmastaff.cyberofficer.plist"
        if not enabled:
            try:
                if plist.exists():
                    subprocess.run(["launchctl", "unload", str(plist)], capture_output=True, timeout=8)
                    plist.unlink()
                return {"ok": True, "message": "Autostart disabled"}
            except Exception as e:
                return {"ok": False, "message": str(e)}
        cmd = exec_cmd or sys.executable
        prog_args = "".join(f"    <string>{a}</string>\n" for a in cmd.split())
        try:
            plist_dir.mkdir(parents=True, exist_ok=True)
            plist.write_text(
                '<?xml version="1.0" encoding="UTF-8"?>\n'
                '<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" '
                '"http://www.apple.com/DTDs/PropertyList-1.0.dtd">\n'
                '<plist version="1.0"><dict>\n'
                '  <key>Label</key><string>com.karmastaff.cyberofficer</string>\n'
                f'  <key>ProgramArguments</key><array>\n{prog_args}  </array>\n'
                '  <key>RunAtLoad</key><true/>\n'
                '</dict></plist>\n')
            subprocess.run(["launchctl", "load", str(plist)], capture_output=True, timeout=8)
            return {"ok": True, "message": "Autostart enabled (LaunchAgent)"}
        except Exception as e:
            return {"ok": False, "message": str(e)}
