"""
OS-layer smoke test — exercises the REAL OS adapter methods on whatever OS we run on.

The point: CI runs this on a real WINDOWS runner, so the Windows-specific code (winreg
registry reads, netsh, PowerShell, the Windows Update Agent COM API, BitLocker, psutil
removable drives) is actually EXECUTED — not just imported. A Mac cannot test that code;
this is how we catch a winreg typo or a netsh parse bug before a user does.

It asserts each method runs WITHOUT crashing and returns the documented SHAPE (not a
specific value — a CI box has no Wi-Fi SSID, no browsers, maybe no pending updates, and
that's fine). Any uncaught exception → non-zero exit → red CI.

    python evals/oslayer_smoke.py
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from oslayer import current   # noqa: E402


def main() -> int:
    a = current()
    print(f"OS adapter: {a.name} ({a.pretty})")
    caps = a.capabilities()
    assert isinstance(caps, dict) and caps, "capabilities() must return a non-empty dict"
    print("capabilities (enabled):", [k for k, v in caps.items() if v])

    checks = []

    def run(label, fn, shape_ok):
        try:
            r = fn()
            assert shape_ok(r), f"unexpected shape: {str(r)[:120]}"
            checks.append((label, True))
            print(f"  OK   {label}: {str(r)[:90]}")
        except Exception as e:
            checks.append((label, False))
            print(f"  FAIL {label}: {type(e).__name__}: {e}")

    if caps.get("patch_check"):
        run("pending_updates", a.pending_updates, lambda r: isinstance(r, dict) and "count" in r)
    if caps.get("persistence_list"):
        run("list_autostart_entries", a.list_autostart_entries, lambda r: isinstance(r, dict) and "entries" in r)
    if caps.get("browser_scan"):
        run("browser_data_roots", a.browser_data_roots, lambda r: isinstance(r, list))
    run("external_mounts", a.external_mounts, lambda r: isinstance(r, list))
    if caps.get("ssid"):
        run("current_ssid", a.current_ssid, lambda r: isinstance(r, str))
    if caps.get("disk_encryption_check"):
        run("disk_encrypted", a.disk_encrypted, lambda r: isinstance(r, dict) and "supported" in r)

    # magic-byte file_type on a native binary present on each OS
    exe = (r"C:\Windows\System32\notepad.exe" if a.name == "windows"
           else "/bin/ls" if os.path.exists("/bin/ls") else __file__)
    run("file_type", lambda: a.file_type(exe), lambda r: isinstance(r, dict) and "kind" in r)

    ok = sum(1 for _, p in checks if p)
    print(f"\n{ok}/{len(checks)} oslayer methods ran cleanly on {a.pretty}")
    return 0 if ok == len(checks) else 1


if __name__ == "__main__":
    sys.exit(main())
