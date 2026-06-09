"""Cross-platform notifications — Mac + Windows."""
import platform, subprocess, os

def notify(title: str, message: str, threat_id: str = ""):
    sys = platform.system()
    try:
        if sys == "Darwin":
            script = f'display notification "{message[:120].replace(chr(34),chr(39))}" with title "{title[:60]}" subtitle "CyberOfficer"'
            subprocess.run(["osascript","-e",script], timeout=3, capture_output=True)
        elif sys == "Windows":
            try:
                from plyer import notification
                notification.notify(title=title[:60], message=message[:120], app_name="CyberOfficer", timeout=8)
            except ImportError:
                pass  # plyer not installed
        else:
            try:
                subprocess.run(["notify-send", title[:60], message[:120]], timeout=3, capture_output=True)
            except Exception:
                pass
    except Exception:
        pass
