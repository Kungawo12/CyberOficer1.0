# CyberOfficer — Personal AI Security Officer

Multi-agent AI security platform. One orchestrator spawns parallel specialist agents
(Email · File · Network) simultaneously. Runs silently in your Mac menu bar / Windows taskbar.
Dashboard at localhost:8080.

---

## Quick Start

```bash
# 1. Install
pip install -r requirements.txt

# 2. Set your API keys
cp .env.example .env
# Edit .env — minimum: add ANTHROPIC_API_KEY

# 3. Run
python main.py
```

Dashboard opens automatically (https://localhost:8443 with certs, else http://localhost:8080).

**On Windows?** See **[WINDOWS.md](WINDOWS.md)** — download the prebuilt `.exe` from the
Releases page, or build from source. The app is one codebase for macOS + Windows; all the
OS-specific bits live in [`oslayer/`](oslayer/).

> **Safety line:** CyberOfficer can look, analyse and reason on its own, but it can **never
> change anything without your explicit approval** — quarantine, delete, or config changes
> always wait for a human click. A security brain, with no autonomy to act.

---

## What it does

| Feature | How |
|---------|-----|
| Email security | Scans inbox for phishing, spam, spoofing — locally, summaries to Claude |
| File shield | Watches Downloads, checks VirusTotal by hash (not contents) |
| Network monitor | Checks active connections against AbuseIPDB threat intel |
| VPN toggle | Cloudflare WARP — button in tray + dashboard |
| Site blocker | NextDNS DNS filtering — set up via vpn_tools.py |
| Digital footprint | Finds data brokers, generates GDPR/CCPA opt-out requests |

---

## Privacy design

- Raw email text processed locally by Python — Claude only sees summaries
- File contents never leave your machine — only SHA-256 hash sent to VirusTotal
- Network IPs checked by AbuseIPDB — only scores returned to Claude
- Claude API: data deleted after 7 days, never used for training (API policy)
- All scan results stored encrypted locally, auto-deleted after 7 days

---

## Showcase notes (Phase 1)

This is Phase 1 — personal Mac use. Next phases:
- Phase 2: Windows support + PyInstaller installer
- Phase 3: Deploy to Render, GitHub release, whole Karma Staff team

---

## Files

```
cyberofficer/
├── main.py          ← start here
├── tray.py          ← system tray icon (Mac + Windows)
├── server.py        ← FastAPI dashboard server
├── orchestrator.py  ← master agent + parallel specialists
├── state.py         ← shared app state
├── tools/
│   ├── email_tools.py
│   ├── file_tools.py
│   ├── network_tools.py
│   ├── vpn_tools.py
│   ├── notifier.py
│   └── footprint_tools.py
└── dashboard/
    └── index.html   ← web dashboard UI
```
