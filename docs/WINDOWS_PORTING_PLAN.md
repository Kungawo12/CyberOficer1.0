# CyberOfficer — Windows Port & Packaging Plan (Phase 2)

> Goal: run on Windows (the ~70% majority desktop OS) and ship as a **double-click
> installer** a non-technical user can run with no Python, no terminal, no setup.
> Then publish on GitHub.
>
> Status: planning. No code written yet.
> Last updated: June 2026.

---

## 0. The one principle that keeps this sane

**One codebase. A thin platform layer. Never fork the project.**

We do NOT write a separate "Windows version." We keep the *same* Python code and push
every OS-specific command behind a single abstraction module. The agents, orchestrator,
server, and dashboard never learn what OS they're on — they call
`platform_tools.set_dns(...)` and the layer picks `networksetup` (Mac) or `netsh`
(Windows) underneath. This is the difference between maintaining one product and
maintaining two diverging ones.

---

## 1. The good news — ~80% already runs on Windows unchanged

Python is cross-platform, and we deliberately chose cross-platform libraries. These
work on Windows **as-is, today**:

| Component | Why it already works |
|---|---|
| FastAPI + uvicorn server | Pure Python, OS-agnostic |
| `pystray` system tray | Cross-platform by design (taskbar on Windows) |
| `tools/secrets.py` (keyring) | `keyring` auto-uses **Windows Credential Manager** instead of macOS Keychain — same code, encrypted store, zero changes |
| `tools/notifier.py` | Already branches Mac/Windows/Linux (`plyer` on Windows) |
| `tools/vpn_tools.py` | Already has a `platform.system()` switch; `warp-cli` exists on Windows |
| `watchdog` file watcher | Cross-platform (watches `Downloads` on any OS) |
| `requests`, `anthropic`, all the agents' logic, the dashboard HTML | No OS dependency at all |

So this is **not a rewrite.** It's a focused effort on the ~20% that touches the
operating system directly, plus packaging.

---

## 2. The architectural move — a single `tools/platform_tools.py`

Today, OS-specific commands are scattered (some in `vpn_tools`, `shield_tools`,
`recon_tools`, `file_tools`). Phase 2 consolidates them behind one module with a clean
interface. Each function detects the OS once and dispatches:

```
set_dns(servers)            restore_dns()
enable_firewall()           firewall_status()
run_as_admin(command)       # UAC on Windows, osascript-admin on Mac
add_to_startup()            remove_from_startup()
file_real_type(path)        # `file` on Mac, signature/magic on Windows
disk_encryption_status()    # FileVault on Mac, BitLocker on Windows
verify_signature(path)      # codesign on Mac, Authenticode on Windows
hosts_file_path()           # /etc/hosts vs C:\Windows\System32\drivers\etc\hosts
```

Everything else in the app calls these and stays OS-blind.

---

## 3. Per-feature Mac → Windows shim table

The actual work. Each row is a small, well-scoped translation.

| Feature | Mac (current) | Windows (add) | Notes |
|---|---|---|---|
| **DNS change** (Shield, VPN filter) | `networksetup -setdnsservers` | `netsh interface ip set dns` | Needs admin both sides |
| **Firewall** (recon remediation) | `pfctl` / `socketfilterfw` | `netsh advfirewall` / `Set-NetFirewallProfile` | |
| **Admin elevation** | `osascript … with administrator privileges` | `ctypes ShellExecuteW(…, "runas", …)` (UAC) | One prompt, same UX |
| **Autostart on login** | `launchd` plist | Registry `Run` key or Startup folder | So it guards from boot |
| **Real file type** | `file` command | `python-magic-bin` or header-signature check | Extension-mismatch detection |
| **Disk encryption** (L6 check) | FileVault | BitLocker (`manage-bde -status`) | Posture check |
| **Signature verify** (file agent) | `codesign` | `Get-AuthenticodeSignature` (PowerShell) | Unsigned-binary detection |
| **Hosts blocklist** (Shield gaming) | `/etc/hosts` | `C:\Windows\System32\drivers\etc\hosts` | Same logic, different path |
| **Defender status** (posture) | Gatekeeper / SIP | Windows Defender / Tamper Protection | Equivalent posture signals |

**Estimated effort for the whole shim layer: ~1–2 weeks**, because each item is a
one-command translation and the structure (`platform.system()` switch) already exists.

---

## 4. Packaging — the RIGHT way (research-backed)

Two non-obvious traps the research surfaced. Getting these wrong = the app won't start
or gets deleted by antivirus on the user's machine.

### Trap 1 — `--onefile` is the wrong choice for us (two reasons)
1. **It breaks uvicorn.** PyInstaller `--onefile` mangles signal handling; uvicorn
   apps fail to start/stop cleanly. This is a known, long-standing bug.
2. **It triggers antivirus.** `--onefile` unpacks everything to a temp folder at launch
   — exactly the behaviour AV heuristics flag as malware-like.

✅ **Decision: use `--onedir`** (a folder with the `.exe` + dependencies). Nothing
unpacks at runtime, uvicorn behaves, and AV is far calmer. We then wrap that folder in
a friendly installer (below) so the user still just double-clicks one thing.

Also required for Windows: `multiprocessing.freeze_support()` at the top of `main.py`.

### Trap 2 — bundle the data files
PyInstaller doesn't auto-include non-Python files. We must explicitly bundle
`dashboard/*.html`, the TLS certs, and any data templates via `--add-data`, and resolve
paths through `sys._MEIPASS` when frozen. (A `.spec` file makes this repeatable.)

### The deliverable per OS
- **Windows:** `pyinstaller --onedir` → wrap with **Inno Setup** or **NSIS** → a single
  `CyberOfficerSetup.exe`. User double-clicks → it installs, adds the autostart entry,
  and launches. No Python, no terminal.
- **Mac:** `pyinstaller` → `.app` bundle → **notarize** with Apple → ship a `.dmg`.

> Optional later: **Nuitka** instead of PyInstaller compiles to real C, which starts
> faster and trips fewer AV engines. More setup; revisit if AV friction is bad.

---

## 5. The HARD part — trust & distribution (be honest about this)

For a tool that changes DNS, watches files, and edits the firewall, **the technical
packaging is the easy 30%. Getting it to run on a stranger's machine without being
blocked is the other 70%.** Three walls, in order of pain:

1. **Antivirus false positives.** Security tools that touch DNS/firewall/file-system
   get flagged constantly. Mitigations: `--onedir` (done above), **code signing**, and
   submitting the binary to major AV vendors as a known-good "false positive" report.
2. **Windows SmartScreen.** Unknown apps show a scary "Windows protected your PC"
   prompt. Research finding: **signing helps but does not instantly remove it** —
   SmartScreen reputation builds with download volume over time, and **EV certificates
   no longer bypass it** (don't overpay for EV). The warning fades as more users install.
3. **macOS Gatekeeper.** Blocks unsigned/un-notarized apps outright. Requires an Apple
   Developer account ($99/yr) + notarization.

**Cost reality (decide before GitHub launch):**
- Windows OV code-signing certificate: ~**$200–400/year**.
- Apple Developer Program: **$99/year**.
- These are the price of "double-click and it just runs for a stranger." Until then,
  early users need a one-time "More info → Run anyway" click, which we document.

**Honest recommendation for Phase 2 start:** ship **unsigned** to your own Karma Staff
team first (they trust the source; document the "Run anyway" step). Buy certificates
**only when** going public on GitHub for strangers — that's when reputation/signing
actually matters.

---

## 6. GitHub release plan (the public phase)

1. **Public repo** with the README leading on the security-boundaries doc — *that* is
   the differentiator (privacy-first, no surveillance, approval-gated).
2. **GitHub Releases** host the built installers (`CyberOfficerSetup.exe`, `.dmg`) as
   downloadable assets per version tag.
3. **GitHub Actions** builds both installers automatically on a version tag — Windows
   runner builds the `.exe`, macOS runner builds + notarizes the `.dmg`. Reproducible,
   no manual builds.
4. **A setup wizard on first launch** (replaces hand-edited `.env`): the user pastes
   their Anthropic key and connects email through the dashboard; we store it via
   `keyring`. Non-negotiable for non-technical users.
5. **Auto-update** (later): the tray checks GitHub Releases for a newer version and
   offers a one-click update.

---

## 7. Phased milestones

| Milestone | Deliverable | Effort |
|---|---|---|
| **W1 — Platform layer** | `tools/platform_tools.py`; move all OS commands behind it; app runs on Windows from source | 1–2 wks |
| **W2 — Windows shims** | DNS/firewall/elevation/autostart/file-type all working on Windows | 1 wk |
| **W3 — Packaging** | `--onedir` build + Inno Setup installer (Win) + notarized `.dmg` (Mac); data files bundled | 1 wk |
| **W4 — First-run wizard** | In-dashboard setup (API key + email) replacing `.env`; `keyring` storage | ~3 days |
| **W5 — GitHub launch** | Public repo + Releases + GitHub Actions CI building both installers | ~1 wk |
| **(when public)** | Code signing certs (Win OV + Apple Dev) + AV false-positive submissions | $ + ongoing |

**Order: W1 → W2 → W3 → W4 → W5.** W1 makes it *run* on Windows; W3 makes it
*installable*; W4 makes it *usable by non-technical people*; W5 makes it *public*.

---

## 8. Non-goals (Phase 2 keeps the boundaries)

- ❌ No separate Windows codebase — one repo, one platform layer.
- ❌ No bundling of the user's API key in the installer — each user supplies their own
  via the wizard (keeps cost per-user and avoids shipping a secret).
- ❌ No kernel driver / system-level agent on Windows — we stay a user-space app
  (boundary #4: no elevated persistence beyond what the user approves).
- ❌ No silent install of DNS/firewall changes — every system change stays a Tier-3
  action the user approves, on Windows exactly as on Mac.

---

*Companion to `ENTERPRISE_ROADMAP.md`. That doc raises the detection standard; this one
takes it to where the users are. Sequence them as the business needs: depth vs. reach.*
