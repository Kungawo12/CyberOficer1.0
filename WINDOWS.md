# Running CyberOfficer on Windows

CyberOfficer is **one codebase that runs on both macOS and Windows.** The OS-specific
work (DNS, hosts file, signatures, disk-encryption, autostart) lives in one folder —
`oslayer/` — so the rest of the app never has to care which OS it's on.

This document is for the Karma Staff team (all on Windows) and for the mentor showcase.

---

## How the cross-platform design works (the 30-second version)

```
your agents / tools  ──►  oslayer.current()  ──►  macos.py   (networksetup, codesign, FileVault…)
(never OS-specific)        (picks the right             └──►  windows.py (netsh, Authenticode, BitLocker…)
                            adapter, once)               └──►  linux.py  (best-effort)
```

- `oslayer/base.py` — the **contract**: every method has a safe default, so an
  unsupported feature returns *"not supported on this OS"* instead of crashing.
- `oslayer/macos.py`, `windows.py`, `linux.py` — the per-OS implementations.
- `oslayer.current().capabilities()` — what THIS machine can do. The dashboard uses
  `GET /api/os` to grey out features the OS can't do.

Add a new OS later = add one file + one line in `oslayer/__init__.py`. Nothing else changes.

---

## Option A — Download the ready-made app (for the team)

1. Go to the repo's **Releases** page on GitHub.
2. Download **`CyberOfficer-windows.zip`** and unzip it.
3. Run **`CyberOfficer.exe`** inside the folder.
4. First launch shows **"Windows protected your PC"** (because the app isn't code-signed —
   that's normal for an internal tool). Click **More info → Run anyway**. One time only.
5. **First-run setup:** the app opens a setup page in your browser. Paste your **Anthropic
   API key** (from [console.anthropic.com](https://console.anthropic.com/settings/keys)) and
   click *Save & start*. The key is stored securely in **Windows Credential Manager** (never a
   plain file), so you only do this once on this machine. VirusTotal/AbuseIPDB keys are optional.
6. The shield icon appears in the taskbar tray; the dashboard opens automatically.

> No certificate, no cost. The warning is about *stranger* trust — your team got the app
> from your own GitHub, so the one-time click is expected. (If you later sell it externally,
> Azure Trusted Signing is ~$10/month and removes the warning — not needed now.)

---

## Option B — Build it yourself from source

```powershell
# 1) Install Python 3.12 from python.org (tick "Add to PATH")
# 2) In the project folder:
python -m pip install -r requirements.txt

# 3) Run from source (no build needed):
python main.py

# …or build a standalone .exe:
pip install pyinstaller
pyinstaller --noconfirm cyberofficer.spec
#   → dist\CyberOfficer\CyberOfficer.exe
```

Building it yourself also avoids the SmartScreen warning, because Windows doesn't tag a
locally-built file as "downloaded from the internet."

---

## What needs Administrator rights on Windows (and why)

Most of CyberOfficer runs as a normal user. Two actions touch protected system settings
and trigger ONE Windows permission (UAC) prompt:

| Action | Why it needs admin | Mac equivalent |
|---|---|---|
| **Shield ON/OFF** (DNS + hosts file) | Changing system DNS / editing the hosts file | osascript password prompt |
| **VPN NextDNS** | Same — system DNS change | same |

Reading status (is Shield on? is the disk encrypted?) needs **no** prompt.

> **BitLocker note:** reading BitLocker status sometimes needs admin; if it can't read it,
> CyberOfficer reports *"status needs administrator"* rather than falsely claiming the disk
> is unencrypted.

---

## Run on startup (optional)

Set the environment variable `CYBEROFFICER_AUTOSTART=1` before launching, or call
`POST /api/autostart {"enabled": true}` from the dashboard. On Windows this writes a
per-user **registry Run key** (no admin needed); on macOS it installs a LaunchAgent.

---

## How we know it doesn't crash on Windows (without owning a Windows PC)

Every push runs `.github/workflows/build.yml`, which:
1. Installs the app on **real Windows + macOS + Linux** runners,
2. Runs an **import smoke test** (does it load without crashing?),
3. Runs the **offline eval suite** (`evals/run.py`) on each OS,
4. Builds the `.exe` / `.app` and uploads them.

A red check on GitHub = a problem caught *before* the team ever sees it.

---

## Antivirus / Defender

A brand-new unsigned tool that changes DNS may be heuristically flagged by Windows
Defender. For an internal team, add a one-time **Defender folder exclusion** for the
CyberOfficer folder (Windows Security → Virus & threat protection → Manage settings →
Exclusions). This disappears once the app is code-signed (Phase 3).
