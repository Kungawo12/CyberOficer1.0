# CyberOfficer — Full Cross-Platform Packaging Solution (Mac + Windows)

> Goal: one double-click app that installs and runs on **macOS** (you) and **Windows**
> (the Karma Staff team), with **no Python, no terminal, no setup file editing**.
> Audience: internal employees who trust the source — which removes the code-signing
> wall for now and makes this very achievable.
>
> Status: build files written (`packaging/`), code-change checklist below not yet done.
> Last updated: June 2026.

---

## 1. The decision (and why)

We compared the three real options for a Python tray+server app:

| Tool | Output | Verdict for us |
|---|---|---|
| **PyInstaller + Inno Setup / .dmg** ✅ | onedir → installer | **Chosen.** Best hook ecosystem (handles our hard deps: uvicorn, keyring, cryptography, pystray, plyer). Flexible enough for a non-GUI tray+server app. |
| Briefcase (BeeWare) | native MSI / .app | Pre-1.0 (v0.4.x), built for GUI-toolkit apps (Toga). Our app is a tray + local web server — awkward fit. |
| cx_Freeze | native MSI / DMG | Strong installer story, but weaker auto-detection of hidden imports — more manual config for our dependency tree. |

**Two non-negotiable build rules** (both research-backed):

1. **`--onedir`, never `--onefile`.** Onefile (a) breaks uvicorn's signal handling so
   the server won't start/stop cleanly, and (b) extracts to a temp folder at launch —
   the exact behaviour antivirus flags as a malware dropper. Onedir avoids both.
2. **Generate the TLS cert per machine at first run, don't bundle it.** Shipping one
   private key to every employee is wrong; we already have the `cryptography` library,
   so we mint a fresh self-signed localhost cert into the user's data dir on first launch.

---

## 2. The antivirus problem — and the clean internal answer

Even with `--onedir`, AV engines (Defender, Norton, McAfee, Kaspersky, Avast) sometimes
quarantine PyInstaller apps, and **ours changes DNS and edits the firewall** — exactly
what AV is suspicious of. For *public* distribution this needs a code-signing cert
(~$200–400/yr) and reputation built over time.

**But you're deploying to a company fleet you control.** The correct, standard answer is:

> **IT adds a Microsoft Defender exclusion for the install folder** —
> `%LOCALAPPDATA%\Programs\CyberOfficer` — via Group Policy or a one-line PowerShell
> push (`Add-MpPreference -ExclusionPath "...")`.

This is normal practice for known internal tools and sidesteps the entire AV-flagging
problem for Phase 2. Buy certificates only when you go public (Phase 3 / GitHub).

---

## 3. What we built (ready to use, in `packaging/`)

| File | Purpose |
|---|---|
| `cyberofficer.spec` | PyInstaller recipe — onedir, windowed (no console), bundles `dashboard/`, collects the dynamic hidden imports (uvicorn/keyring/pystray/plyer back-ends), excludes semgrep, and on macOS wraps a proper menu-bar `.app` (LSUIElement). |
| `build_mac.sh` | One command → `CyberOfficer.app` + `CyberOfficer.dmg` (ad-hoc signed; no Apple account). |
| `build_windows.bat` | One command → onedir build → `CyberOfficerSetup.exe` via Inno Setup. |
| `installer.iss` | Inno Setup script: **per-user install (no admin)**, **HKCU autostart on login**, launches after install, clean uninstall. |

`tools/paths.py` (also written) is the code helper the app needs to run when frozen.

---

## 4. Code-change checklist (the part still to do)

The build files are ready, but the app needs four changes to actually run once frozen.
None are large; together ~1–2 days.

### ☐ A. Route file access through `tools/paths.py`  *(the critical one)*
Today files are found with `Path(__file__).parent`, which points *inside the read-only
bundle* when frozen. Replace:
- **Reading assets** (dashboard HTML in `server.py`, the tray icon) →
  `resource_path("dashboard/index.html")`.
- **Writing state** (`data/quarantine`, `memory.db`, `metrics.json`, `profile.json`,
  `opt_out_requests/`, the generated cert) → `data_dir()` / `data_path(...)`.
  Touches: `state.py`, `tools/memory.py`, `tools/footprint_tools.py`,
  `tools/file_tools.py`, `tools/jurisdictions.py`, `tools/vault.py` (cert/db paths).
- In dev (not frozen) these still resolve to the project tree, so **nothing breaks today**.

### ☐ B. Generate the TLS cert at first run
In `main.py`, if the cert isn't in `data_dir()`, mint a self-signed localhost cert with
`cryptography` and write it there (replaces the manual `openssl`/`mkcert` step the README
documents). Falls back to HTTP:8080 if generation fails, exactly as now.

### ☐ C. `multiprocessing.freeze_support()`
First line of `main.py`'s `__main__` block — required so uvicorn's workers don't
re-spawn the whole app on Windows.

### ☐ D. Make `semgrep` optional
`tools/code_tools.py` should `try: import/run semgrep` and, if absent, fall back to the
existing regex heuristics + OSV CVE checks. Remove `semgrep` from the *packaged*
requirements (keep it as a dev extra). The code agent keeps working; the app stays small.

### ☐ E. First-run setup wizard *(UX requirement)*
When `ANTHROPIC_API_KEY` isn't configured, the dashboard shows a **setup page** instead
of the main view: paste the Anthropic key, connect email (the OAuth flows already exist),
saved via `keyring`. This replaces hand-editing `.env` — mandatory for non-technical users.
Add a `/setup` route + a `configured()` check in `server.py`.

---

## 5. How a build is produced (once 4A–E are done)

**On a Mac (you):**
```bash
bash packaging/build_mac.sh          # → dist/CyberOfficer.dmg
```
**On a Windows machine (a build box or any staff PC with Python + Inno Setup):**
```bat
packaging\build_windows.bat          :: → dist\CyberOfficerSetup.exe
```
> PyInstaller can't cross-compile — the Windows `.exe` must be built on Windows and the
> Mac `.dmg` on a Mac. Phase 3 automates both with GitHub Actions (a Windows runner + a
> macOS runner build on every version tag).

---

## 6. What the employee experiences

**Windows:** download `CyberOfficerSetup.exe` → double-click → (one-time "More info →
Run anyway" if unsigned) → it installs to their user folder, sets autostart, and opens
the dashboard → they paste the API key once → done. It now guards silently from every login.

**Mac (you):** open `CyberOfficer.dmg` → drag to Applications → right-click → Open (once)
→ menu-bar shield appears → dashboard opens for first-run setup.

No Python. No terminal. No `.env`. No certs to generate.

---

## 7. Rollout plan for Karma Staff

| Step | Action |
|---|---|
| 1 | Finish checklist §4 (A–E) — ~1–2 days |
| 2 | Build `.dmg` on your Mac; build `.exe` on one Windows PC |
| 3 | IT pushes a Defender exclusion for the install folder (Group Policy / PowerShell) |
| 4 | Share the two installers on an internal drive/Teams; one-page "double-click + paste key" guide |
| 5 | Pilot with 2–3 employees, fix rough edges, then fleet-wide |
| 6 | (Phase 3) GitHub Actions auto-builds both; code-signing certs for public release |

---

## 8. Non-goals (Phase 2 keeps the boundaries)

- ❌ No `--onefile`. ❌ No bundled private key. ❌ No bundled API key (each user supplies
  their own via the wizard). ❌ No admin-required install (per-user only). ❌ No kernel
  driver / elevated persistence — still a user-space app, system changes still Tier-3.

---

*Companion to `WINDOWS_PORTING_PLAN.md` (the OS shim layer) and `ENTERPRISE_ROADMAP.md`
(detection depth). This doc is the packaging-and-distribution half: getting the product
onto every employee's machine, on both platforms, with one double-click.*
