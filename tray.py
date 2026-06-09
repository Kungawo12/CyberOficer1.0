"""
System Tray Icon — works on Mac (menu bar) and Windows (taskbar)
Uses pystray — same code, native look on each OS.
"""

import platform
import webbrowser
import threading
import sys
from pathlib import Path

try:
    import pystray
    from PIL import Image, ImageDraw, ImageFont
except ImportError:
    print("Run: pip install pystray pillow")
    sys.exit(1)

from state import app_state
from tools.vpn_tools import vpn_connect, vpn_disconnect, vpn_is_connected

# Base URL of the local server — set by run_tray(). Dashboard uses relative URLs,
# so this only governs what the tray opens / posts to.
BASE_URL = "http://localhost:8080"

# ── Icon image generator ──────────────────────────────────────────────────────
def make_icon(status: str = "ok") -> Image.Image:
    """
    Create a shield icon image for the tray.
    status: 'ok' (green), 'warn' (amber), 'alert' (red), 'scanning' (blue)
    """
    size = 64
    img  = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    draw = ImageDraw.Draw(img)

    colors = {
        "ok":       "#10b981",
        "warn":     "#f59e0b",
        "alert":    "#ef4444",
        "scanning": "#3b82f6",
    }
    color = colors.get(status, "#10b981")

    # Shield shape (simplified polygon)
    shield = [
        (32, 4), (56, 16), (56, 36),
        (32, 60), (8, 36), (8, 16)
    ]
    draw.polygon(shield, fill=color)

    # White S-lock symbol in center
    draw.ellipse([22, 20, 42, 40], outline="white", width=3)
    draw.rectangle([30, 32, 34, 44], fill="white")
    draw.ellipse([28, 40, 36, 48], fill="white")

    return img


# ── Menu builder ──────────────────────────────────────────────────────────────
def build_menu(icon):
    """Build the right-click tray menu."""

    threats = app_state.get("threat_count", 0)
    vpn_on  = vpn_is_connected()
    status  = app_state.get("status", "All systems active")
    last    = app_state.get("last_scan", "Not yet run")

    def open_dashboard(icon, item):
        webbrowser.open(BASE_URL)

    def scan_now(icon, item):
        threading.Thread(target=_run_scan, daemon=True).start()

    def toggle_vpn(icon, item):
        if vpn_is_connected():
            vpn_disconnect()
            _update_icon(icon, "warn")
        else:
            res = vpn_connect()
            # Only show "protected" if WARP actually connected.
            _update_icon(icon, "ok" if res.get("connected") else "warn")
        icon.menu = build_menu(icon)

    def quit_app(icon, item):
        icon.stop()
        sys.exit(0)

    return pystray.Menu(
        pystray.MenuItem(f"🛡️  {status}", None, enabled=False),
        pystray.MenuItem(f"Threats found: {threats}", None, enabled=False),
        pystray.MenuItem(f"Last scan: {last}",       None, enabled=False),
        pystray.Menu.SEPARATOR,
        pystray.MenuItem("Open Dashboard",           open_dashboard),
        pystray.MenuItem("Scan Now",                 scan_now),
        pystray.Menu.SEPARATOR,
        pystray.MenuItem(
            "VPN: ON  (click to disconnect)" if vpn_on else "VPN: OFF (click to connect)",
            toggle_vpn
        ),
        pystray.Menu.SEPARATOR,
        pystray.MenuItem("Quit CyberOfficer",        quit_app),
    )


def _update_icon(icon, status: str):
    """Update the tray icon colour based on threat status."""
    icon.icon = make_icon(status)


def _run_scan():
    """Trigger a full scan from the tray menu."""
    import requests
    try:
        # verify=False: local server uses a self-signed/mkcert cert over HTTPS.
        requests.post(f"{BASE_URL}/api/scan", json={"mode": "full"}, timeout=5, verify=False)
    except Exception:
        pass


# ── Main tray runner ──────────────────────────────────────────────────────────
def run_tray(base_url: str = "http://localhost:8080"):
    """Start the system tray icon. Blocks until quit."""
    global BASE_URL
    BASE_URL = base_url

    icon_image = make_icon("ok")

    icon = pystray.Icon(
        name  = "CyberOfficer",
        icon  = icon_image,
        title = "CyberOfficer — Active",
    )
    icon.menu = build_menu(icon)

    # Auto-update icon when state changes
    def watch_state():
        last_count = 0
        while True:
            import time
            time.sleep(5)
            count = app_state.get("threat_count", 0)
            if count != last_count:
                status = "alert" if count > 0 else "ok"
                _update_icon(icon, status)
                icon.menu = build_menu(icon)
                icon.title = f"CyberOfficer — {count} threat{'s' if count != 1 else ''} found" if count else "CyberOfficer — Active"
                last_count = count

    threading.Thread(target=watch_state, daemon=True).start()

    # Open dashboard on first launch
    threading.Timer(2, lambda: webbrowser.open(BASE_URL)).start()

    icon.run()
