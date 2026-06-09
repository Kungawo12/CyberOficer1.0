# CLAUDE.md — CyberOfficer Project Briefing

> This file is the complete context for this project.
> Read it fully before making any changes.
> Every architectural decision here was made deliberately — do not change patterns without understanding why.

---

## Who is building this and why

**Developer:** Kunga (kunga@karmastaff.com)
**Company:** Karma Staff — B2B remote staffing company, Fairfax Virginia, placing India-based professionals with US restoration businesses.
**Mentor task:** Build a real AI cybersecurity officer agent to showcase advanced agentic AI architecture.

**Three-phase goal:**
1. **Phase 1 (NOW):** Personal Mac use + showcase to mentor — this is the current phase
2. **Phase 2 (after showcase):** Cross-platform Windows + GitHub release, whole Karma Staff team
3. **Phase 3 (future):** Deploy to Render, multi-tenant, n8n integration, sell as managed security service to restoration clients

---

## What CyberOfficer IS and is NOT

### What it IS
An **autonomous AI security officer** that runs silently in the background 24/7 on your Mac/Windows machine. It monitors, detects, investigates, and reports security threats without being asked. It only interrupts the user when it needs an approval decision.

Think: a security guard who works while you sleep, only knocking on your door when they find something.

### What it is NOT
- **Not Odysseus** — Odysseus (PewDiePie's project) is a chat workspace where the user types and the AI responds. CyberOfficer has no chat interface. The user never types commands to it.
- **Not a terminal tool** — it runs as a Mac menu bar app / Windows taskbar app with a web dashboard
- **Not a single agent** — it is a multi-agent system with parallel specialists


 
### The Mythos connection — implement the brain, gate every action

The goal: give a **common developer** a Mythos-class security **brain** — Mythos's
defensive principles (deep autonomous reasoning, parallel specialist agents,
**memory across sessions**, proactive monitoring) — **without** Mythos's offensive
capabilities (writing exploits, attacking external systems, escaping sandboxes).
Those weapons are illegal, out of scope, and deliberately excluded.

**The hard rule that makes this safe:** Mythos here can LOOK, ANALYSE, and REASON on
its own (Tier 1/2), but it can **never OVERRIDE or CHANGE anything on its own.** Any
action that quarantines a file, deletes an email, sends a request, or modifies config
STOPS and waits for an explicit **user-approval click** (Tier 3). **Without the user's
approval, no override can be done.** That single rule is the line between an
intelligent assistant and an autonomous weapon.

**What "Mythos in every agent" means (the planned upgrade):** we are NOT adding a 7th
agent — we are putting the Mythos brain *inside all six existing agents* via two shared
layers:
- **Memory across sessions** — a shared store all agents read/write, so they learn over
  time (e.g. "this IP was cleared yesterday"; "the user dismissed this alert before").
  Storage path: start simple locally for Phase 1, move to **PostgreSQL + `pgvector`** for
  the company phase (Karma Staff already runs Postgres) to get semantic "have I seen
  anything *similar*?" recall.
- **A reasoning lead** — the orchestrator upgraded from a passive collector into a brain
  that **correlates** all six agents' findings ("phishing email + malicious download +
  strange connection = ONE coordinated attack"), instead of listing them separately.

Mythos's limit is deliberate and is the whole product: **brilliant at finding and
reasoning, powerless to act without a human.**

---

## Architecture — the most important section

### Multi-agent parallel design

```
Autonomous trigger (scheduler.py — startup + every SCAN_INTERVAL_HOURS)
    ↓                also: file event (watchdog) · user "Scan now" button
Orchestrator Agent (master coordinator)
    ↓ spawns simultaneously via asyncio.gather()
    ├── Email Security Agent     ← has own Claude connection
    ├── File Forensics Agent     ← has own Claude connection
    └── Network Intelligence Agent ← has own Claude connection
    ↓ all three run in parallel, results collected
Orchestrator synthesises findings
    ↓
Dashboard update + Mac notification (if threat found)

On-demand single-target agents (user pastes input → own entry point):
    ├── Code Audit Agent      (run_code_audit)   ← SAST + OSV CVE
    └── Website Safety Agent  (run_website_scan) ← passive, PASSIVE-only

Always-on background agents (scheduler.py daemon threads, no clicks):
    ├── VPN Agent        ← auto-connect WARP on untrusted networks
    └── Footprint Agent  ← data-broker check at startup, then monthly
```

**Why parallel, not sequential:**
Sequential (email → file → network) takes 18+ minutes.
Parallel takes the time of the slowest agent (~10 minutes).
Each specialist has a focused system prompt and only the tools it needs — more expert, faster, cheaper tokens.

**Autonomy (this is what makes it agentic — see `scheduler.py`):**
The user never has to press "Scan". On launch, `scheduler.py` runs a startup sweep
(~10s in), then a full sweep every `SCAN_INTERVAL_HOURS` (default 6h), a footprint
check at startup then monthly, and a VPN agent that auto-connects on untrusted Wi-Fi.
Detection/analysis happen on their own; only Tier-3 changes wait for approval.

**Model:** all Claude calls use `claude-sonnet-4-6` (override via `CLAUDE_MODEL`).
The old `claude-sonnet-4-20250514` was retired — do not reintroduce it.

### Three-tier action model (NEVER break this)
- **Tier 1 — Autonomous:** Scanning, reading, analysing, checking VirusTotal, checking IPs → agent does these without asking
- **Tier 2 — Autonomous with notification:** Alert user, log event, update dashboard → done automatically, user informed
- **Tier 3 — Requires user approval:** Quarantine file, delete email, modify system config → agent PAUSES and waits for user to click a button. **The agent physically cannot perform Tier 3 actions without a human approval event.**

### Privacy-first data flow (CRITICAL — never break this)

```
Raw email text       → Python analyses locally → sends SUMMARY to Claude API
File contents        → Python heuristics locally → sends VERDICT to Claude API
Network IPs          → Python checks AbuseIPDB → sends SCORE to Claude API
File hash (SHA-256)  → sent to VirusTotal directly (no Claude involved)
```

**Claude API receives:** "1 phishing email detected, sender spoofing pattern, high confidence"
**Claude API does NOT receive:** actual email text, sender email address, file contents, actual IP addresses

**Why:** Anthropic API data is deleted after 7 days and never used for training (API policy). But even 7 days is too long for sensitive personal data. The local-first architecture means zero personal data ever reaches Claude's servers.

---

## Feature set

### Feature 1 — Email Security (combined)
Originally designed as two separate features (spam filter + phishing detector). Merged into one. A single analysis pass per email gives both spam score AND phishing verdict. Tools: `scan_inbox()`, `check_url_safety()`.

**What it catches:** Phishing, spam, BEC, sender spoofing, malicious links, dangerous attachments.

**Email providers supported:**
- Outlook / Microsoft 365 via Microsoft Graph API (AZURE_CLIENT_ID + AZURE_TENANT_ID)
- Gmail, Yahoo, iCloud, any IMAP server (IMAP_EMAIL + IMAP_PASSWORD + App Password)

**Schedule:** Twice daily by default (9am + 6pm). Triggered immediately if user presses Scan Now.

### Feature 2 — File Shield
Watches the Downloads folder in real time using `watchdog` library. When a new file is detected, runs heuristics locally, then checks SHA-256 hash against VirusTotal. **File contents never leave the machine.**

**What it checks:** Extension mismatch (.pdf that is actually .exe), unsigned Mac apps, embedded scripts, obfuscation patterns, VirusTotal 70+ AV engine verdict.

**On threat found:** Mac notification appears with Quarantine / Dismiss buttons. Quarantine moves file to `data/quarantine/` — never deletes.

### Feature 3 — Site Blocker
Uses NextDNS DNS filtering. **Zero Claude tokens.** Set once, runs forever. Changes Mac DNS to NextDNS servers. Blocks malicious domains, adult content, gaming sites (configurable categories). Works at OS level — affects all browsers and all apps, not just browser.

**Mac command:** `networksetup -setdnsservers Wi-Fi 45.90.28.0`
**Windows command:** `netsh interface ip set dns "Wi-Fi" static 45.90.28.0`

### Feature 4 — VPN Manager
Uses **Cloudflare WARP** (free, no data limit, WireGuard-based). **Zero Claude tokens.**

**Auto-connect logic:** Background thread polls every 30 seconds. If current WiFi is not in the trusted network whitelist → automatically runs `warp-cli connect`. When back on trusted network → `warp-cli disconnect`.

**Dashboard button:** The VPN toggle in the dashboard calls `POST /api/vpn/on` or `/api/vpn/off` on the local server, which runs the warp-cli command.

**Why WARP not ProtonVPN:** WARP has a CLI (`warp-cli connect/disconnect`) that the dashboard button can call programmatically. ProtonVPN free has no CLI — it requires opening the app manually.

### Feature 5 — Digital Footprint Cleaner
Identifies data brokers that likely have the user's personal information. Generates GDPR/CCPA opt-out request letters and saves them to `data/opt_out_requests/`. Monitors for re-listing monthly (data brokers re-add your data every 30-90 days).

**The 14 known brokers in the system:** Spokeo, BeenVerified, Whitepages, Intelius, MyLife, PeopleFinder, AnyWho, Acxiom, Epsilon, LexisNexis, Radaris, Truthfinder, FastPeopleSearch, Pipl.

**Important:** Opt-out requests are generated as `.txt` files. The user must review and send them — the agent does NOT automatically email data brokers (that would require email sending capability which wasn't implemented to avoid spam classification).

**Autonomous:** runs by itself via `scheduler.py` (at startup, then monthly). The
dashboard "Run footprint scan" button is just a manual trigger; you don't need it.

### Feature 6 — Code Vulnerability Checker  (`tools/code_tools.py`, `precheck.py`)
Static vulnerability scanner for your own machine's code and the dependencies it
imports. It reads and analyses code (it does not run it — same as any SAST scanner).

**Primary workflow — pre-push gate (`precheck.py`):** the main way to use this.
Install a git hook so that every time you finish writing and run `git push`, the
checker scans the repo first and **blocks the push if it finds high/critical issues**
(override a single push with `git push --no-verify`):
```
python precheck.py --install /path/to/your/repo   # one-time, per repo
python precheck.py /path/to/your/repo             # run a scan manually anytime
```
It scans your code AND imported dependencies (reads requirements.txt / package.json,
checks each against OSV.dev for known CVEs). `PRECHECK_FAIL_ON` (default `high`) sets
the blocking threshold.

**Also available on the dashboard** (`run_code_audit`): paste a snippet · scan a local
file/folder · check a dependency · audit a public git repo URL. And the **code-watch
agent** (`scheduler.py`, env `CODE_SCAN_PATH`) auto-scans a folder you choose on every
sweep — autonomous, no clicks.

**What it catches:** hardcoded secrets/keys, `eval`/`exec`, `os.system`/`shell=True`,
insecure deserialization (pickle/unsafe yaml), SQL injection, weak crypto (MD5/SHA1/DES),
malicious/dropper patterns (`curl|bash`, base64→exec, reverse shells), and dependency CVEs.
**Privacy:** analysis is local; only findings (issue/file/line) + small excerpts reach Claude.

### Feature 7 — Website Safety Agent  (`tools/web_tools.py`, `run_website_scan`)
Passive safety assessment of any pasted URL → a 0–100 safety grade. **PASSIVE ONLY**
(this is a hard boundary): one ordinary HTTPS GET, a TLS handshake, a DNS lookup, and
reputation lookups (VirusTotal + AbuseIPDB). Checks TLS validity, security headers,
domain/IP reputation, and phishing/typosquat signals.

**Explicitly NOT built:** active vulnerability scanning of arbitrary sites. That breaks
boundaries #2 (no external probing) and #5 (no scope creep) and is illegal without
authorization. Do not add it. "Is this site safe for me?" is answered passively.

### Feature 8 — Shield (web content & threat filtering)  (`tools/shield_tools.py`)
OS-level filtering with **no application install** — uses built-in macOS `networksetup`
+ `/etc/hosts`. One dashboard toggle (one macOS password prompt) blocks, for every
browser and app:
- **Adult (+18) + malware** → Cloudflare for Families DNS `1.1.1.3` / `1.0.0.3` (free, no account, dynamic).
- **Gaming** → curated domain blocklist written to a tagged `/etc/hosts` block.
Fully reversible (disable restores DHCP DNS + removes only the tagged block).

**Shield is NOT a VPN.** It filters WHAT you can reach; it does NOT hide your IP.
Hiding your IP needs a remote exit server — that's the VPN agent below (Cloudflare WARP).

### Feature 4 (updated) — VPN: now combined VPN + filter, and autonomous
The VPN agent (`scheduler.py`) auto-connects Cloudflare WARP on untrusted networks and
disconnects on `TRUSTED_NETWORKS`. On connect it also runs `warp-cli dns families full`,
so WARP acts as **VPN (hides IP) AND adult/malware filter in one**. Combined with Shield's
gaming block, that covers IP-hiding + adult + malware + games. WARP installs from the
terminal headlessly: `sudo installer -pkg ~/Downloads/Cloudflare_WARP.pkg -target /`.

### Feature removed — Daily Briefing
Was removed at user's request. The real-time dashboard replaces it. No morning summary email needed.

---

## Interface architecture

### Three layers (all required)

**Layer 1 — System tray icon (pystray)**
- Mac: appears in menu bar top-right
- Windows: appears in taskbar bottom-right
- Same Python code using `pystray` library (cross-platform)
- Shows: shield icon (green=clean, amber=warning, red=threat)
- Menu items: status, open dashboard, scan now, VPN toggle, quit
- Auto-opens dashboard on first launch

**Layer 2 — Mac/Windows notifications (plyer)**
- Fires when threat detected, even when browser closed
- Shows threat title + description
- NOT interactive (approval must happen in dashboard due to OS limitations)

**Layer 3 — Web dashboard (FastAPI + HTML)**
- Serves at `https://localhost:8443` (HTTPS with mkcert certificate)
- Single HTML file at `dashboard/index.html`
- Connects via WebSocket (`wss://`) for live updates
- Also polls `/api/state` every 8 seconds as fallback
- VPN toggle button calls `POST /api/vpn/on` or `/api/vpn/off`
- Quarantine/dismiss buttons call `POST /api/approve`

### HTTPS setup
Requires SSL certificate files in the project root:
- `localhost+1.pem` (certificate)
- `localhost+1-key.pem` (private key)

**Generate with mkcert (preferred — browser-trusted):**
```bash
brew install mkcert && mkcert -install
mkcert localhost 127.0.0.1
```

**Generate with openssl (built-in Mac — works but shows browser warning first time):**
```bash
openssl req -x509 -newkey rsa:4096 -nodes \
  -keyout localhost+1-key.pem -out localhost+1.pem -days 365 \
  -subj "/CN=localhost" -addext "subjectAltName=IP:127.0.0.1,DNS:localhost"
sudo security add-trusted-cert -d -r trustRoot \
  -k /Library/Keychains/System.keychain localhost+1.pem
```

If cert files are NOT found, server falls back to HTTP on port 8080 automatically.

---

## Complete file structure

```
cyberofficer/
│
├── oslayer/                   ← THE CROSS-PLATFORM "EXTRACTOR" (macOS + Windows + Linux).
│   │                            Every OS-specific action goes through ONE adapter, chosen once
│   │                            at startup. No scattered `if Windows … elif macOS …` anywhere else.
│   ├── __init__.py            ← current() factory: detect OS once (cached), return the adapter.
│   ├── base.py                ← The CONTRACT every OS fulfils + capabilities() map + magic-byte
│   │                            file_type() (pure-Python, replaces `file`/python-magic everywhere).
│   ├── macos.py               ← networksetup · osascript(admin) · codesign · FileVault · LaunchAgent.
│   ├── windows.py             ← netsh · PowerShell RunAs(UAC) · Authenticode · BitLocker · registry Run.
│   └── linux.py               ← best-effort (nmcli · LUKS · .desktop autostart).
│                                NAMED oslayer NOT platform — a folder named "platform" would shadow
│                                Python's stdlib platform module and break `platform.system()`.
│
├── cyberofficer.spec          ← PyInstaller recipe → dist/CyberOfficer.app (mac) / .exe (Windows).
│                                Bundles dashboard/ (datas) + dynamic backends (keyring/pystray/
│                                plyer/uvicorn hiddenimports). Excludes semgrep (external CLI).
│
├── .github/workflows/build.yml← CI: on every push runs import-smoke + offline evals on
│                                ubuntu/windows/macos; builds .app + .exe; on a v* tag attaches
│                                them to a GitHub Release. Free Windows build without a Windows PC.
│
├── WINDOWS.md                 ← Windows run/build guide for the team (download .exe or build).
│
├── main.py                    ← Entry point. Starts server + file watcher + scheduler + VPN agent + tray.
│                                The tray.run() call blocks main thread (this is correct behaviour).
│                                Output is line-buffered so the terminal shows live progress.
│
├── scheduler.py               ← THE AGENTIC CORE. Daemon threads, no user clicks:
│                                start_scheduler() → startup sweep + full sweep every SCAN_INTERVAL_HOURS
│                                                    + footprint at startup then monthly + code-watch.
│                                start_vpn_agent() → auto-connect WARP on untrusted Wi-Fi (TRUSTED_NETWORKS).
│
├── precheck.py                ← Pre-push vulnerability checker (Feature 6).
│                                `python precheck.py --install <repo>` adds a git pre-push hook
│                                that scans code + deps and blocks pushes with high/critical issues.
│
├── tray.py                    ← pystray system tray icon. Cross-platform (Mac + Windows).
│                                Polls state every 5s to update icon colour.
│                                Opens dashboard at https://localhost:8443 on click.
│
├── server.py                  ← FastAPI web server. Handles:
│                                GET / → serves dashboard HTML
│                                GET /api/state → current app state
│                                POST /api/scan → triggers background scan
│                                POST /api/approve → quarantine or dismiss threat
│                                POST /api/vpn/on → connect WARP (+ families filter)
│                                POST /api/vpn/off → disconnect WARP
│                                POST /api/audit/code → Code Audit Agent
│                                POST /api/scan/website → Website Safety Agent
│                                POST /api/shield/on|off, GET /api/shield/status → Shield
│                                WS /ws → live dashboard updates
│
├── orchestrator.py            ← Master agent + parallel specialist agents.
│                                run_scan(mode) → parallel email/file/network sweep.
│                                run_code_audit(type, value) → Code Audit Agent.
│                                run_website_scan(url) → passive Website Safety Agent.
│                                Uses asyncio.gather() for parallel execution.
│                                Each specialist: run_specialist(name, system, task, tools, runner)
│                                _normalize_threat() → clean {title,severity,detail,actionable}.
│                                MODEL = claude-sonnet-4-6 (env: CLAUDE_MODEL).
│
├── state.py                   ← Thread-safe shared state store.
│                                All components read/write here.
│                                app_state dict is the single source of truth.
│                                Key functions: add_threat(), resolve_threat(), log()
│
├── tools/
│   ├── __init__.py
│   ├── email_tools.py         ← IMAP + Microsoft Graph API email scanning.
│   │                            scan_inbox() → analyses locally, returns summaries only.
│   │                            check_url_safety() → VirusTotal URL check.
│   │
│   ├── file_tools.py          ← File scanning + watchdog file watcher.
│   │                            scan_recent_files() → checks Downloads for new files.
│   │                            check_file_virustotal() → hash only, no contents.
│   │                            run_local_heuristics() → extension mismatch, unsigned apps, scripts.
│   │                            start_watching() → watchdog observer on Downloads folder.
│   │
│   ├── network_tools.py       ← Network connection monitoring.
│   │                            check_active_connections() → netstat + suspicious port check.
│   │                            check_ip_reputation() → AbuseIPDB score lookup.
│   │
│   ├── vpn_tools.py           ← Cloudflare WARP CLI wrapper. Cross-platform.
│   │                            warp_installed() → cached shutil.which check (no spam if absent).
│   │                            vpn_connect() → connect + `dns families full` (VPN + filter in one).
│   │                            vpn_disconnect() / vpn_is_connected() / set_nextdns().
│   │
│   ├── shield_tools.py        ← Web content/threat filter (Feature 8). NO app install.
│   │                            enable_shield() → Cloudflare 1.1.1.3 DNS + gaming /etc/hosts block.
│   │                            disable_shield() → restores DHCP DNS, removes tagged block.
│   │                            Applied via one osascript admin password prompt.
│   │
│   ├── code_tools.py          ← Code Audit Agent tools (Feature 6).
│   │                            scan_code_snippet / scan_code_path / check_dependency (OSV) / audit_git_repo.
│   │
│   ├── web_tools.py           ← Website Safety Agent (Feature 7). PASSIVE ONLY.
│   │                            scan_website() → TLS + headers + reputation + phishing → 0-100 grade.
│   │
│   ├── notifier.py            ← Cross-platform notifications.
│   │                            Mac: osascript. Windows: plyer. Linux: notify-send.
│   │
│   └── footprint_tools.py     ← Data broker removal tools.
│                                scan_data_brokers() → returns list of 14 known brokers.
│                                send_opt_outs() → generates .txt request files.
│
├── dashboard/
│   └── index.html             ← Complete single-file dashboard UI.
│                                Dark theme, JetBrains Mono + Space Grotesk fonts.
│                                Features: KPI row, agent status cards, threat feed,
│                                activity log, VPN toggle, broker list with names+status.
│                                Scanning overlay with per-agent progress animation.
│
├── data/
│   ├── quarantine/            ← Quarantined files stored here. Never auto-deleted.
│   │                            Restore: mv quarantine/filename original/path
│   └── opt_out_requests/      ← Generated GDPR/CCPA opt-out letters (one per broker).
│
├── .env                       ← API keys (copy from .env.example, never commit to git)
├── .env.example               ← Template showing all keys needed
├── requirements.txt           ← Python dependencies
└── CLAUDE.md                  ← This file
```

---

## Environment variables

```bash
# .env file — exact format, no quotes, no spaces around =

# REQUIRED
ANTHROPIC_API_KEY=sk-ant-api03-xxxx

# STRONGLY RECOMMENDED (free)
VIRUSTOTAL_API_KEY=               # virustotal.com — 500 file + URL checks/day
ABUSEIPDB_API_KEY=                # abuseipdb.com — 1000 IP checks/day

# EMAIL — choose one method
IMAP_EMAIL=your@email.com         # Gmail / Yahoo / iCloud
IMAP_PASSWORD=your_app_password   # Gmail: myaccount.google.com/apppasswords

AZURE_CLIENT_ID=                  # Outlook / Microsoft 365
AZURE_TENANT_ID=                  # From Azure App Registration

# DIGITAL FOOTPRINT
YOUR_FULL_NAME=Pema Wangdi
SCAN_EMAIL=your@email.com

# OPTIONAL NOTIFICATIONS
SLACK_WEBHOOK_URL=                # Slack DM to yourself for critical alerts
```

**Common `.env` mistakes that cause 401 errors:**
```bash
ANTHROPIC_API_KEY = "sk-ant..."   ← WRONG (spaces + quotes)
ANTHROPIC_API_KEY='sk-ant...'     ← WRONG (single quotes)
ANTHROPIC_API_KEY=sk-ant...       ← CORRECT
```

---

## How to run

```bash
# First time setup
pip install -r requirements.txt

# Generate HTTPS certificate (do once)
openssl req -x509 -newkey rsa:4096 -nodes \
  -keyout localhost+1-key.pem -out localhost+1.pem -days 365 \
  -subj "/CN=localhost" -addext "subjectAltName=IP:127.0.0.1,DNS:localhost"
sudo security add-trusted-cert -d -r trustRoot \
  -k /Library/Keychains/System.keychain localhost+1.pem

# Run
python main.py

# Dashboard
open https://localhost:8443
```

---

## Token cost (personal use)

Claude Sonnet 4 pricing: $3/M input tokens, $15/M output tokens.

| Feature | Tokens/run | Cost/day |
|---------|-----------|---------|
| Email security (2×/day, 30 emails) | ~18,000 | ~$0.13 |
| File scanner (on download, ~3×/day) | ~4,000 | ~$0.04 |
| Network check (with scan) | ~3,000 | ~$0.02 |
| Digital footprint (monthly) | ~5,000 | <$0.01 |
| **Total** | ~57,000/day | **~$0.19/day** |
| **Monthly** | | **~$5.70** |

**Why so cheap:**
- VPN and site blocker use zero tokens (system commands)
- Each feature runs as a SHORT separate session, not one giant loop
- Only summaries sent to Claude, never raw data
- 8-10 tools per scan (not 20), reducing fixed schema overhead

**Key optimization built in:**
- Email bodies stripped to 200 chars before local analysis
- File contents never sent at all
- Each specialist has only 3-4 tools, not the full 20-tool schema

---

## Known issues and solutions

### "ModuleNotFoundError: No module named 'uvicorn'"
```bash
pip install uvicorn fastapi pystray pillow watchdog anthropic python-dotenv requests
```

### "Error code: 401 — authentication_error invalid x-api-key"
Check `.env` file — no quotes, no spaces around `=`.
Restart `python main.py` after fixing.

### "Run: pip install pystray pillow" message at startup
pystray or pillow not installed. Run:
```bash
pip install pystray pillow
```

### "zsh: command not found: brew"
Homebrew not installed. Use openssl instead (commands above) or install Homebrew:
```bash
/bin/bash -c "$(curl -fsSL https://raw.githubusercontent.com/Homebrew/install/HEAD/install.sh)"
```

### Dashboard shows "Connection refused" at localhost:8443
Server not started yet (takes ~2 seconds) or certificate files missing.
Check: `ls localhost+1.pem localhost+1-key.pem` — both must exist.

### VPN toggle does nothing
Cloudflare WARP not installed. Install from: cloudflare.com/warp
Then: `brew install cloudflare/cloudflare/warp` or download the Mac app.

### Footprint scan shows "Not run"
Press "RUN FOOTPRINT SCAN" button in the dashboard.
Requires `YOUR_FULL_NAME` in `.env`.

---

## Agent system prompts (the expert knowledge)

### Email Security Agent
Specialist in phishing, BEC, spam, social engineering.
Key patterns: urgency manipulation, sender spoofing (display name vs domain mismatch), shortened URLs, password confirmation requests.
Privacy rule: NEVER asks for raw email content. Only receives analysis summaries from Python tools.

### File Forensics Agent
Specialist in malware, extension mismatches, unsigned apps, obfuscated scripts.
Key checks: SHA-256 vs VirusTotal, `file` command output vs extension, codesign verification for .app/.pkg/.dmg files.
Privacy rule: Receives file NAME and VERDICT only. Never sees file contents.

### Network Intelligence Agent
Specialist in traffic analysis, suspicious connections, threat intelligence.
Key checks: Foreign IPs on non-standard ports, connections to known malicious ranges, AbuseIPDB scores.
Privacy rule: Receives IP SCORES and verdicts only. Never sees traffic content.

---

## Security boundaries — NEVER cross these

The following capabilities are **architecturally excluded** from this project by design. Do not add them under any circumstances:

1. **No exploit writing** — the agent can identify vulnerabilities but cannot write code that exploits them
2. **No external probing** — all scans operate on the user's own registered systems only
3. **No autonomous file deletion** — quarantine only, always with user confirmation (Tier 3 action)
4. **No sandbox escape** — agent runs in a strict FastAPI process with no elevated privileges
5. **No scope creep** — agent tools should reject any request to scan systems not registered/owned by the user
6. **No raw personal data to Claude** — always process locally first, send summaries only

These boundaries are what make CyberOfficer legal and safe: it has Mythos's **brain**
(deep reasoning + memory across sessions) but **none of Mythos's weapons**, and it can
**never change anything without the user's explicit approval**.

---

## Phase 2 — Cross-platform Windows plan

When Phase 2 begins, these are the exact changes needed:

| Component | Mac (current) | Windows (add) |
|-----------|--------------|---------------|
| System tray | pystray (already cross-platform) | Same code |
| Notifications | osascript | plyer (already in notifier.py) |
| DNS change | networksetup command | netsh command |
| File type check | `file` command | python-magic library |
| Background startup | launchd plist | Task Scheduler or registry key |
| Packaging | `pyinstaller main.py --onefile` → .app | Same command → .exe |

The `platform.system()` switch is already in `tools/vpn_tools.py` as a pattern. Extend to other tools.

---

## Phase 3 — Render + GitHub plan

When Phase 3 begins:
- Move the FastAPI server to a Render web service
- Each user registers their own API key via a setup page
- n8n (at karmastaff.app.n8n.cloud) schedules scans and sends Slack alerts
- The tray icon pings the cloud server instead of localhost
- Multi-tenant: each Karma Staff member or restoration client isolated
- Potential B2B product: sell managed security as a service to restoration clients (~$25-50/month/client)

---

## The business case for Karma Staff

Karma Staff places remote workers in US restoration companies. Each worker is an attack surface — phishing emails, malware in downloads, unprotected public WiFi. CyberOfficer monitors all of it from one system.

For the restoration clients (PuroClean, SoloDry, etc.):
- They have no IT department
- They face the same threats as anyone else — phishing, ransomware, data theft
- CyberOfficer replaces a $150,000/year CISO with a $5/month AI agent
- Phase 3 makes this a sellable managed security service

---

## Commands reference

```bash
# Run the app
python main.py

# Run specific scan modes
curl -X POST https://localhost:8443/api/scan \
  -H "Content-Type: application/json" \
  -d '{"mode": "email"}' -k

# Available modes: full | email | files | network | footprint

# Check app state
curl https://localhost:8443/api/state -k | python3 -m json.tool

# VPN control
curl -X POST https://localhost:8443/api/vpn/on -k
curl -X POST https://localhost:8443/api/vpn/off -k

# Health check
curl https://localhost:8443/api/health -k
```

---

## Conversation history

This project was built across an extended Claude conversation starting June 2026. Key decisions made in that conversation:

- Switched from `rumps` (Mac-only) to `pystray` (cross-platform) for tray icon
- Removed daily briefing feature (replaced by real-time dashboard)
- Merged spam filter and email guardian into one combined Email Security feature
- Chose Cloudflare WARP over ProtonVPN because WARP has a CLI for button control
- Adopted ChromaDB for threat memory (from Odysseus's memory architecture)
- Added IMAP scanner alongside Outlook Graph API (from Odysseus's email triage approach)
- Privacy-first redesign: all raw data stays local, Claude only sees summaries
- Chose pystray + FastAPI + PyInstaller over Electron (same Python codebase, no JS rewrite)
- Token cost optimised to ~$5.70/month by keeping each feature scan as a short separate session
- HTTPS implemented via openssl self-signed cert + macOS system keychain trust

### June 2026 — "make it actually agentic" pass
- **Made it autonomous** (`scheduler.py`): startup sweep + periodic full scans + monthly footprint
  + auto-VPN. The app now works the moment it launches; no buttons required.
- **Added Code Audit Agent (Feat 6)** and **passive Website Safety Agent (Feat 7)**.
- **Added Shield (Feat 8)** — no-install OS content/threat filter (Cloudflare 1.1.1.3 + /etc/hosts).
- **VPN now combines** IP-hiding + adult/malware filter via `warp-cli dns families full`.
- **Migrated model** off retired `claude-sonnet-4-20250514` → `claude-sonnet-4-6`.
- **Fixed real bugs:** dashboard pointed at wrong port (now derives from origin); threat titles
  were stringified dicts (now normalized); scan counters were stuck at 0; VPN spammed the console
  when WARP absent; network alerts flagged harmless IPs (threshold raised to abuse score ≥50).
- **Honest boundary kept:** declined to build active vuln-scanning of arbitrary URLs (illegal /
  out of scope). Website scanning is passive only. Shield ≠ VPN (filters reach, doesn't hide IP).

---

*Last updated: June 2026 (agentic pass)*
*Phase: 1 — Personal use + showcase*
*Status: Autonomous — running at https://localhost:8443, self-scanning on launch*
