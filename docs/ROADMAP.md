# CyberOfficer — Roadmap (Phases 2 & 3)

> Forward-looking plan: where the product is going and how it gets there. This is the
> **future** half of the documentation; `ARCHITECTURE.md` is the **current-state**
> reference (what exists today). The two are kept deliberately separate — never mix
> "what is built" with "what is planned."
>
> Three tracks, sequenced by business need:
> - **Part I — Depth:** raise the detection/engineering standard toward enterprise tools.
> - **Part II — Reach:** run on Windows as well as macOS (one codebase).
> - **Part III — Distribution:** ship a double-click installer to the Karma Staff team, then GitHub.
>
> Status: planning. Last updated: June 2026.

---

# Part I — Depth: enterprise-grade detection standard

## The thesis

"Enterprise standard" is two separable things:

| | What it is | Feasible solo? |
|---|---|---|
| **Their scale** | Kernel agents on millions of hosts, petabytes of telemetry, global infra, a 24/7 threat-intel team | **No — and unnecessary.** The target market is the individual/SMB those vendors won't serve. |
| **Their standard** | Detection *methodology*, engineering *quality*, response *discipline*, audit *rigour* | **Yes — at personal/SMB scope.** |

The goal is therefore: **meet the engineering and detection standard of the tools each
agent mirrors (Proofpoint, CrowdStrike/SentinelOne, Darktrace, Snyk, Zscaler), at
personal/SMB scope — and keep the privacy they structurally can't offer.**

## The 8 pillars — and where CyberOfficer stands

| # | Pillar | Enterprise standard | Today | Reachable solo? |
|---|--------|--------------------|-------|-----------------|
| 1 | Detection method | Behavioural + ML | Signatures + reputation feeds | ✅ |
| 2 | Accuracy / trust | Confidence scores, FP suppression, measured FP/FN | Some benign-filtering; **no tests** | ✅ |
| 3 | Response & proof | Auto-containment, rollback, audit trail, compliance | Approval-gated fixes; tamper-evident `audit_log.py` exists | ✅ (partly built) |
| 4 | Reliability | Test suite, CI, graceful degradation | Good try/except; **no test suite** | ✅ — biggest gap |
| 5 | Reporting | Dashboards, exportable reports, SBOM | Dashboard + analytics + posture | ✅ |
| 6 | Threat intel | Dedicated team, paid feeds | Free feeds (VT, OSV, AbuseIPDB, GSB, XposedOrNot) | ⚠️ partial |
| 7 | Telemetry depth | Kernel agents, packet capture | netstat, watchdog, codesign | ⚠️ partial |
| 8 | Scale / multi-tenant | Global cloud, HA | Single machine | ❌ Phase 3 / needs a team |

**Plan: nail pillars 1–5; deepen 6–7 opportunistically; defer 8 to Phase 3.**

## The non-obvious truth

What makes a tool enterprise-*grade* is not more features — it is **pillars 2 and 4
(accuracy + reliability)**. CyberOfficer already *finds* things; enterprise tools are
*trusted* because they find them with low false positives, never crash, degrade
gracefully when a feed is down, and can prove what they did. That unglamorous
engineering is the differentiator.

## Milestones (recommended order M1 → M2 → M3)

| Milestone | Pillars | Deliverable |
|---|---|---|
| **M1 — The Brain** | 1 | Behavioural baselining in `tools/memory.py` (learn "normal" per agent: senders, files, connections) + a `correlate()` step in `run_scan` that connects findings into one attack story → an "Incidents" view. The Darktrace/CrowdStrike/Proofpoint philosophy, local + free. |
| **M2 — Trust** | 2, 4 | `confidence` (0–100) + `evidence` on every finding (combine signals; drop low-confidence noise) · false-positive suppression memory · a `tests/` pytest suite with a golden malicious/clean corpus that **measures** FP/FN · feed-health panel. |
| **M3 — Proof** | 3, 5 | MITRE ATT&CK technique tag on every finding · route Tier-3 approvals through the existing `audit_log.py` chain + a dashboard "Audit" view with a `verify_chain()` integrity badge · CycloneDX **SBOM** from the code agent · exportable PDF report. |
| **M4 — Depth** | 6, 7 | A `threatintel.py` feed aggregator (abuse.ch URLhaus/Feodo, OpenPhish, CISA KEV) + a local cache · deeper telemetry (owning-process per connection, download provenance). |

## Success metrics — measure the standard, don't claim it

| Metric | Target |
|---|---|
| False-positive rate (golden corpus) | < 5% |
| False-negative rate (golden corpus) | < 5% |
| Automated test coverage of tool logic | > 70% |
| % findings with a MITRE technique | 100% |
| % findings with a confidence score | 100% |
| Audit-chain integrity (`verify_chain`) | always valid |
| Dashboard p95 latency during a scan | < 100 ms (already met) |

## Non-goals (enterprise-grade ≠ enterprise surveillance)

No TLS man-in-the-middle (Zscaler-style) · no CAPTCHA/anti-bot bypass · no offensive
tooling · no raw personal data to Claude. These limits are the product, not a compromise.

---

# Part II — Reach: cross-platform (macOS + Windows)

## The governing principle

**One codebase. A thin platform layer. Never fork the project.** OS-specific commands
go behind a single abstraction (the existing `oslayer/` package) so the agents,
orchestrator, server, and dashboard stay OS-blind.

## The good news — ~80% already runs on Windows

Python + the chosen libraries are cross-platform. These work on Windows as-is: FastAPI +
uvicorn, `pystray` (becomes a taskbar icon), `keyring` (auto-uses **Windows Credential
Manager**), `tools/notifier.py` (already branches to `plyer`), `tools/vpn_tools.py`
(already has a `platform.system()` switch), `watchdog`, `requests`, `anthropic`, all the
agent logic, the dashboard. The real work is the ~20% that touches the OS.

## Per-feature Mac → Windows shim table

| Feature | macOS (current) | Windows (add) |
|---|---|---|
| DNS change (Shield/VPN filter) | `networksetup` | `netsh interface ip set dns` |
| Firewall (recon remediation) | `pfctl` / `socketfilterfw` | `netsh advfirewall` / `Set-NetFirewallProfile` |
| Admin elevation | `osascript … administrator privileges` | `ctypes ShellExecuteW(…, "runas", …)` (UAC) |
| Autostart on login | `launchd` plist | Registry `Run` key / Startup folder |
| Real file type | `file` command | header-signature check / `python-magic-bin` |
| Disk encryption (posture) | FileVault | BitLocker (`manage-bde -status`) |
| Signature verify (file agent) | `codesign` | `Get-AuthenticodeSignature` |
| Hosts blocklist (Shield) | `/etc/hosts` | `C:\Windows\System32\drivers\etc\hosts` |

These live (or will live) behind `oslayer/` — each is a one-command translation. Est. ~1–2 weeks.

---

# Part III — Distribution: a double-click installer

## Audience changes everything

Distribution is to **Karma Staff employees** (internal, trusted source) — which removes
the code-signing wall: employees can click "Run anyway" once, and certificates are not
needed until a public release.

## The packaging decision

**PyInstaller `--onedir` → Inno Setup installer (Windows) + `.dmg` (macOS).** Chosen over
Briefcase (pre-1.0, GUI-toolkit oriented) and cx_Freeze (weaker hidden-import detection)
because PyInstaller's hook ecosystem handles the hard dynamic-import dependencies
(uvicorn, keyring, pystray, plyer). Two firm rules:

1. **Never `--onefile`** — it breaks uvicorn's signal handling *and* its extract-at-launch
   behaviour trips antivirus. `--onedir` avoids both.
2. **Generate the TLS cert per machine at first run** (via the `cryptography` lib, into the
   user data dir) — never ship one private key to everyone.

## The antivirus reality — and the clean internal answer

Even `--onedir` PyInstaller apps get quarantined (Defender/Norton/McAfee), and
CyberOfficer changes DNS + edits the firewall, so it looks extra suspicious. For a
**company fleet you control**, the correct answer is: **IT adds a Defender exclusion for
the install folder** (`Add-MpPreference -ExclusionPath "%LOCALAPPDATA%\Programs\CyberOfficer"`)
via Group Policy. Standard practice, zero cost. Buy code-signing certs only at public release.

## What already exists vs. what was added

- **Existing:** the root `cyberofficer.spec` + `.github/workflows/build.yml` already build
  the `.exe`/`.app` on Windows + macOS runners and attach them to a GitHub Release on a
  version tag. **That is the build pipeline** — it does not need replacing.
- **Added this planning round (`packaging/`):** `installer.iss` (Inno Setup — turns the raw
  `.exe` into a polished per-user installer with autostart), `build_mac.sh` / `build_windows.bat`
  (local builds that also produce the `.dmg` / installer). `tools/paths.py` (the frozen-path
  helper the root spec depends on) is already in place.

## Code-change checklist to make the app frozen-ready (~1–2 days)

- **A. Route file access through `tools/paths.py`** — `resource_path()` for bundled assets
  (dashboard HTML), `data_dir()`/`data_path()` for writable state (db, certs, quarantine).
  Touches `server.py`, `state.py`, `tools/memory.py`, `tools/footprint_tools.py`,
  `tools/file_tools.py`, `tools/jurisdictions.py`, `tools/vault.py`. In dev these still
  resolve to the project tree, so nothing breaks today. *(The critical one.)*
- **B. Generate the TLS cert at first run** into `data_dir()` (replaces the manual openssl/mkcert step).
- **C. `multiprocessing.freeze_support()`** as the first line of `main.py`'s entry block.
- **D. Make `semgrep` optional** — `try` to use it, else fall back to the existing regex +
  OSV checks; drop it from the *packaged* requirements (it doesn't bundle cleanly).
- **E. First-run setup wizard** — when `ANTHROPIC_API_KEY` is unset, the dashboard shows a
  setup page (paste key, connect email via the existing OAuth flows, stored via `keyring`),
  replacing hand-edited `.env`. Mandatory for non-technical users.

## Build commands (once A–E are done)

```bash
bash packaging/build_mac.sh        # → dist/CyberOfficer.dmg   (run on a Mac)
packaging\build_windows.bat        # → dist\CyberOfficerSetup.exe (run on Windows)
```
PyInstaller can't cross-compile: the `.exe` must be built on Windows, the `.dmg` on a Mac.
Phase 3 automates both via the existing GitHub Actions runners.

## Rollout to Karma Staff

1. Finish checklist A–E. 2. Build `.dmg` (Mac) + `.exe` (Windows). 3. IT pushes the Defender
exclusion. 4. Share both installers internally with a one-page "double-click + paste key"
guide. 5. Pilot with 2–3 employees, then fleet-wide. 6. (Phase 3) GitHub Actions auto-builds
both; code-signing certs for public release.

---

## Phase 3 — Managed service (the business, when a team exists)

Render-hosted control plane (thin agent on each machine reports up) · multi-tenant, each
client isolated · n8n schedules scans + weekly client reports · sell to restoration SMBs at
~$25–50/mo. Two things to settle *before* Phase 3: (1) the privacy boundary in a cloud model
(summaries only cross the wire, as today), and (2) professional liability (ToS + insurance
before selling security).
