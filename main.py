"""
CyberOfficer — Personal AI Security Officer
============================================
Run this file to start everything:
  - System tray icon (Mac menu bar / Windows taskbar)
  - Web dashboard at http://localhost:8080
  - Background file watcher (Downloads folder)
  - Scheduled email + footprint scans

USAGE:
  python main.py

SETUP:
  pip install -r requirements.txt
  cp .env.example .env   # fill in your API keys
"""

import sys
import threading
import webbrowser
import time
import os
from pathlib import Path
from dotenv import load_dotenv

load_dotenv()

SECRET_KEYS = ["ANTHROPIC_API_KEY", "VIRUSTOTAL_API_KEY", "ABUSEIPDB_API_KEY"]

def hydrate_secrets_from_keyring():
    """Load any saved keys from the OS keychain into this process's env, so a key
    entered on a previous run is picked up automatically (the .env is optional)."""
    try:
        from tools.secrets import get_secret
    except Exception:
        return
    for k in SECRET_KEYS:
        if not os.getenv(k):
            try:
                v = get_secret(k, env_fallback=False)
                if v:
                    os.environ[k] = v
            except Exception:
                pass

def have_api_key() -> bool:
    return bool(os.getenv("ANTHROPIC_API_KEY"))

def wait_for_setup(url: str):
    """No API key yet → open the first-run setup page and BLOCK until the user
    pastes a key (the /api/setup/key handler sets ANTHROPIC_API_KEY in our env).
    This replaces the old 'exit silently if no key' behaviour that made the
    packaged app look broken when double-clicked."""
    setup_url = url + "/setup"
    print("\n🔑  First-run setup needed — no API key found.")
    print(f"    Opening {setup_url} — paste your Anthropic API key there to begin.\n")
    try:
        webbrowser.open(setup_url)
    except Exception:
        pass
    while not have_api_key():
        time.sleep(0.5)
    print("✅  API key received — starting CyberOfficer\n")

ROOT      = Path(__file__).parent
CERT_FILE = ROOT / "localhost+1.pem"
KEY_FILE  = ROOT / "localhost+1-key.pem"

def resolve_server_url() -> str:
    """HTTPS:8443 when certs exist, otherwise HTTP:8080 (matches CLAUDE.md)."""
    if CERT_FILE.exists() and KEY_FILE.exists():
        return "https://localhost:8443"
    return "http://localhost:8080"

def start_server():
    """Start the FastAPI web server in a background thread."""
    import uvicorn
    from server import app
    if CERT_FILE.exists() and KEY_FILE.exists():
        uvicorn.run(app, host="127.0.0.1", port=8443, log_level="error",
                    ssl_certfile=str(CERT_FILE), ssl_keyfile=str(KEY_FILE))
    else:
        uvicorn.run(app, host="127.0.0.1", port=8080, log_level="error")

def start_file_watcher():
    """Watch Downloads folder for new files."""
    from tools.file_tools import start_watching
    start_watching()

def _launch_command() -> str:
    """The command the OS should run to start CyberOfficer on login.
    Frozen (.exe/.app): the bundled executable itself. From source: python + main.py."""
    if getattr(sys, "frozen", False):
        return f'"{sys.executable}"'
    return f'"{sys.executable}" "{Path(__file__).resolve()}"'

def apply_autostart_preference():
    """If CYBEROFFICER_AUTOSTART is set (1/true/on), register run-on-login via the
    OS adapter (LaunchAgent on macOS, registry Run key on Windows). Off by default."""
    pref = os.getenv("CYBEROFFICER_AUTOSTART", "").strip().lower()
    if pref not in ("1", "true", "on", "yes"):
        return
    try:
        from oslayer import current
        if current().capabilities().get("autostart"):
            res = current().set_autostart(True, _launch_command())
            print(f"✅  {res.get('message', 'Autostart configured')}")
    except Exception as e:
        print(f"⚠️   Autostart not configured: {e}")

def main():
    # Unbuffered output so the terminal shows progress live (not a blank screen),
    # and UTF-8 so the ✅/🛡️/⚠️ status prints don't crash on a Windows cp1252 console.
    from tools.paths import force_utf8_output
    force_utf8_output()
    try:
        sys.stdout.reconfigure(line_buffering=True)
    except Exception:
        pass
    print("\n🛡️  CyberOfficer starting...\n")

    # Pick up any key saved on a previous run (OS keychain) — .env is optional.
    hydrate_secrets_from_keyring()

    # Reload any threats that were still pending approval when we last shut down,
    # so a Tier-3 decision is never lost across a restart (durable human-in-the-loop).
    try:
        import state
        state.load_persisted_threats()
    except Exception:
        pass

    # Start web server FIRST — it serves the dashboard AND the first-run setup page.
    url = resolve_server_url()
    server_thread = threading.Thread(target=start_server, daemon=True)
    server_thread.start()
    print(f"✅  Dashboard server started at {url}")

    # No API key yet? Open the setup page and wait for it, instead of exiting
    # silently (which made the double-clicked .exe look broken).
    if have_api_key():
        print("✅  API key found")
    else:
        time.sleep(1.0)          # let the server bind before we open the browser
        wait_for_setup(url)

    # Start file watcher in background
    watcher_thread = threading.Thread(target=start_file_watcher, daemon=True)
    watcher_thread.start()
    print("✅  File watcher active (monitoring Downloads)")

    # Start the autonomous scheduler — runs scans on its own, no clicking needed
    from scheduler import start_scheduler, start_vpn_agent
    start_scheduler(url)
    start_vpn_agent()   # auto-manages VPN on untrusted networks (if WARP installed)
    print("✅  Autonomous mode ON — scans + VPN + footprint all self-managing")

    # Optionally register run-on-login (opt-in via CYBEROFFICER_AUTOSTART=1)
    apply_autostart_preference()

    # Push metrics to Grafana Cloud if configured (no Docker / no local Prometheus).
    # Does nothing unless OTEL_EXPORTER_OTLP_ENDPOINT is set in .env.
    try:
        from tools.cloud_metrics import start_cloud_metrics
        print("✅  " + start_cloud_metrics())
    except Exception as e:
        print(f"⚠️   Cloud metrics not started: {e}")

    # Brief pause for server to be ready
    time.sleep(1.5)

    # Launch tray icon (blocks main thread — this is correct)
    print("✅  Starting system tray icon...\n")
    from tray import run_tray
    run_tray(url)

if __name__ == "__main__":
    main()
