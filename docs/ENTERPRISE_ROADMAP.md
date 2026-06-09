# CyberOfficer — Enterprise-Grade Design Doc & Roadmap

> Goal: bring CyberOfficer to the **engineering and detection standard** of the
> enterprise security tools its agents mirror — Proofpoint (email), CrowdStrike /
> SentinelOne (endpoint), Darktrace / Vectra (network), Snyk / Black Duck (code),
> Zscaler (web) — **at personal/SMB scope**, without their cost, their team, or
> their surveillance.
>
> Status: planning. No code written yet. This document is the plan.
> Last updated: June 2026.

---

## 0. The thesis (read this first)

"Enterprise standard" is **two different things**, and they have opposite feasibility
for a solo builder:

| | What it is | Can we reach it solo? |
|---|---|---|
| **Their scale** | Kernel agents on millions of hosts, petabytes of telemetry, 150+ data centres, a 24/7 threat-intel team | **No — and we never need to.** Our market is the individual and the SMB those vendors won't sell to. |
| **Their standard** | Detection *methodology*, engineering *quality*, response *discipline*, audit *rigour* | **Yes — within our scope (one endpoint + its email/web/code).** |

So the target is **not** "be CrowdStrike." It is:

> **Meet CrowdStrike's engineering and detection standard, at personal/SMB scope —
> and keep the one thing they can't offer: privacy.**

That is credible, defensible, and genuinely impressive. Everything below serves it.

---

## 1. What "enterprise standard" decomposes into

Eight pillars separate a hobby script from an enterprise product. Five are reachable
by a disciplined solo builder; three are scale problems for a funded Phase 3.

| # | Pillar | Enterprise standard | CyberOfficer today | Reachable solo? |
|---|--------|--------------------|--------------------|-----------------|
| 1 | **Detection method** | Behavioural + ML, not signatures | Signatures + reputation feeds | ✅ Yes |
| 2 | **Accuracy / trust** | Confidence scores, FP suppression, measured FP/FN | Some benign-filtering; no confidence model; **no tests** | ✅ Yes |
| 3 | **Response & proof** | Auto-containment, rollback, audit trail, compliance mapping | Quarantine + approval; **`audit_log.py` exists & wired**; no MITRE/SBOM | ✅ Yes (partly built) |
| 4 | **Reliability** | Test suite, CI, graceful degradation, never crashes | Manual testing; good try/except hygiene; **no test suite** | ✅ Yes — biggest gap |
| 5 | **Reporting** | Dashboards, exportable reports, SBOM | Dashboard + analytics + posture | ✅ Yes |
| 6 | **Threat intel** | Dedicated team, paid feeds | Free feeds (VT, OSV, AbuseIPDB, GSB, XposedOrNot) | ⚠️ Partly — aggregate more free feeds |
| 7 | **Telemetry depth** | Kernel agents, full packet capture | netstat, watchdog, codesign, hosts | ⚠️ Partly — deeper, not kernel |
| 8 | **Scale / multi-tenant** | Global cloud, HA | Single machine | ❌ Phase 3 / needs a team |

**The plan = nail pillars 1–5. Deepen 6–7 opportunistically. Defer 8 to Phase 3.**

---

## 2. The non-obvious truth: what actually makes it "enterprise-grade"

It is **not more features.** It is **pillars 2 and 4 — accuracy and reliability.**

CyberOfficer today *finds* things. Enterprise tools are *trusted* because they find
things **with low false positives, never crash, degrade gracefully when a feed is
down, and can prove what they did.** A tool that cries wolf or freezes is a toy no
matter how clever its detection. This is unglamorous engineering — confidence
scoring, a real test suite, error handling, an audit trail — and it is exactly the
difference a mentor or a buyer recognises. We treat it as a first-class pillar, not
an afterthought.

---

## 3. Reachable pillars — concrete design (grounded in our files)

### Pillar 1 — The Brain: behavioural baselining + cross-agent correlation

**Enterprise technique.** Every leader made the same evolution: *signatures →
behaviour → AI correlation.* Darktrace learns each device's normal "pattern of life"
with unsupervised ML and flags deviations. CrowdStrike detects *indicators of attack*
(behaviour) over *indicators of compromise* (hashes). SentinelOne models process
behaviour on-device. Proofpoint now correlates across layers to see **one** attack
instead of three alerts. Vectra rolls many behaviours into a single entity risk score.

**Our gap.** We are signature/reputation-based: a hash hits VirusTotal, an IP hits
AbuseIPDB, a heuristic fires. We have no concept of "normal for *this* user," and the
orchestrator lists findings instead of connecting them.

**Design — two parts, both built on `tools/memory.py`:**

1. **Baselining.** Extend `memory.py` with a `baseline` table (encrypted via
   `vault.py`, same as facts). Each agent records observations every run:
   - **Email** → sender domains, known contacts, typical daily volume/timing.
   - **File** → normal extensions in Downloads, signing identities of installed apps,
     typical download origin (quarantine xattr).
   - **Network** → remote IP/port/owning-process tuples, typical data volume.
   - **Code** → the known dependency set (flag newly *added* deps), known secret shapes.
   - **Web** → domains the user routinely asks us to scan.

   A baseline entry carries a **count** and **first/last seen**. Confidence grows with
   observations: a connection seen 50× = trusted; first-time = noteworthy. Detection
   becomes *"is this observation in the baseline?"* — the Darktrace pattern, local and
   free. New API: `observe(kind, key)` and `is_known(kind, key) -> {known, count}`.

2. **Correlation.** A new orchestrator step `correlate(findings, window)` — after the
   six agents finish in `run_scan()`, one Claude call receives **all** agent summaries
   + the deviations and looks for a single narrative across them (e.g. *phishing email
   at 09:02 + matching domain download at 09:05 + new outbound connection to that
   domain's IP at 09:06 = one attack chain*). Output: an **Incident** object with an
   attack-chain story, contributing signals, and a combined severity — stored in
   `state.app_state["incidents"]` separate from raw `threats`, shown as a top-level
   "Incidents" card on the dashboard.

**Files.** `tools/memory.py` (+baseline store/API), `orchestrator.py` (each
`*_tool_runner` calls `observe`; `run_scan` adds the `correlate` step), `state.py`
(+`incidents`), `dashboard/index.html` (+Incidents card).

**Effort.** ~1–2 weeks. **This is the differentiator and demos best.**

---

### Pillar 2 — Trust: confidence scoring, FP suppression, and a test suite

**Enterprise technique.** Mature tools attach a **confidence/risk score** and
**evidence** to every detection, suppress known-benign and previously-dismissed
items, and are validated against labelled malicious/clean corpora to keep
false-positive and false-negative rates measurably low.

**Our gap.** Threats are binary (present/absent) with no confidence and no evidence
trail. We suppress some benign items ad hoc (e.g. blocked IPs, `BENIGN_SYSTEM` in
recon). **We have no automated tests at all** — the single biggest credibility gap.

**Design:**

1. **Confidence model.** `_normalize_threat()` gains `confidence` (0–100) and
   `evidence` (list). Confidence is a weighted combination of signals: reputation hit,
   behavioural anomaly (from Pillar 1), heuristic match, multiple agents agreeing. One
   weak signal → low confidence → **log, don't alert**. Several aligned signals → high.
   This directly fixes the "harmless IP flagged" class of bug, generally.
2. **FP suppression memory.** When the user dismisses a threat, `remember` it as
   known-good; never re-alert (we already do this for IPs — generalise to all agents
   via a `suppressed` baseline kind).
3. **Test suite (`tests/`, pytest).** Unit tests per tool with **mocked** external
   APIs (no live calls in CI); tests for `_normalize_threat`, `find_exposure`, the
   confidence math, jurisdiction resolution, scheduler slot logic. **Golden-corpus
   tests:** a folder of known-malicious and known-clean samples → assert detection →
   **measure and print FP/FN rate** each run. A `make test` / CI script.
4. **Graceful degradation.** Formalise the feed-status we already collect into a
   `state` "feed health" map (VT / OSV / AbuseIPDB / GSB up-or-down) shown on the
   dashboard, so a down feed degrades a check instead of failing a scan.

**Files.** `tests/` (new), `orchestrator.py` (`_normalize_threat` + scoring),
`tools/memory.py` (suppression), `state.py` (feed health), a CI workflow.

**Effort.** ~1–2 weeks. **This is what makes it enterprise-*grade* vs. clever.**

---

### Pillar 3 — Proof: MITRE ATT&CK mapping, audit trail, SBOM, exportable report

**Enterprise technique.** SOC analysts speak **MITRE ATT&CK** (every detection tagged
with a technique ID). Compliance demands a **tamper-evident audit trail** of every
action (who, what, when). Software buyers expect an **SBOM** (CycloneDX). Leadership
wants an **exportable report.**

**Our gap & foundation.** `tools/audit_log.py` **already exists** — a SHA-256
hash-chained, tamper-*evident* log with `record()`, `read()`, `verify_chain()`, and
it's already wired into `state.log()` (mirroring security lines, ISO A.8.15). That's a
real head start. Missing: MITRE tags, SBOM, exportable reports, and routing **Tier-3
approval actions** (quarantine/delete/block/fix) through the audit chain with full
actor/before/after detail.

**Design:**

1. **MITRE mapping.** A static `tools/mitre.py` map: detection-type → technique
   (phishing → T1566, malicious download → T1204, suspicious C2 connection → T1071,
   weak-crypto code → T1552, etc.). `_normalize_threat()` adds `mitre`. Dashboard shows
   the tag; report aggregates an ATT&CK coverage view.
2. **Action audit.** Route every Tier-3 approval in `server.py` `/api/approve` and
   `/api/fix` through `audit_log.record(event, actor="user", tier=3, before=…, after=…)`.
   Add a dashboard "Audit" view with a **`verify_chain()` integrity badge** — visually
   proves the log is untampered. (Huge credibility, ~½ day, infra already exists.)
3. **SBOM.** The code agent (`tools/code_tools.py`) emits a **CycloneDX** JSON SBOM of
   any scanned project (components + versions + the CVEs we already pull from OSV).
   Standard format, importable into enterprise tools — instant legitimacy.
4. **Exportable report.** On-demand "Security Report" (HTML → PDF) from the analytics +
   posture + incident data: posture score, threats found/resolved, footprint exposure,
   MITRE coverage, feed health. The artefact a buyer or mentor keeps.

**Files.** `tools/mitre.py` (new), `orchestrator.py` (`_normalize_threat` +mitre),
`server.py` (route approvals to audit; report endpoint), `tools/code_tools.py` (SBOM),
`dashboard/` (Audit view + report button).

**Effort.** ~1 week. **This is what makes it credible and sellable.**

---

### Pillar 4 — Reliability (folded into Pillar 2's test suite + degradation)

Reliability is not a separate build; it is the **outcome** of Pillar 2's test suite,
the feed-health degradation, and our existing `asyncio.to_thread` non-blocking design
(already proven: dashboard stays responsive during scans). The reliability deliverable
is: **a green test suite in CI, a feed-health panel, and a documented "what happens
when X is down" for every external dependency.**

---

### Pillar 5 — Reporting (delivered by Pillars 1 & 3)

The Incidents card (Pillar 1), the Audit view, the ATT&CK coverage view, and the
exportable PDF (Pillar 3) together constitute enterprise-grade reporting. No separate
workstream — it falls out of the above.

---

## 4. Deepening pillars 6–7 (opportunistic, not blocking)

- **More free threat-intel feeds** → a `tools/threatintel.py` aggregator + local cache,
  refreshed on schedule: abuse.ch **URLhaus** (malware URLs) and **Feodo Tracker**
  (botnet C2 IPs), **OpenPhish**, **CISA KEV** (known-exploited CVEs), Tor exit list.
  Free, legal, real — a poor-man's threat-intel team that feeds Pillars 1–2.
- **Deeper telemetry** → owning-process for each connection (which app holds the
  socket), download provenance via macOS quarantine xattr, basic auth/login events.
  Deeper than netstat, still no kernel module, still privacy-preserving.

---

## 5. Non-goals — what "enterprise-grade" does **not** mean here

Reaffirming the security boundaries. Enterprise-grade is **not** a licence to adopt
enterprise *surveillance* or *offensive* capability:

- ❌ **No TLS man-in-the-middle.** Zscaler decrypts 100% of your traffic; we stay at
  the DNS layer. ~80% of the protective value, 0% of the privacy invasion. Deliberate.
- ❌ **No CAPTCHA/anti-bot bypass** in footprint scanning. Blocked sites are reported
  honestly (this is already how `find_exposure` works).
- ❌ **No offensive tooling** — no exploit writing, no external probing, no sandbox
  escape. Detection and reasoning only; action only behind a human approval click.
- ❌ **No raw personal data to Claude** — local analysis, summaries only. Unchanged.

These limits are the product, not a compromise of it.

---

## 6. Success metrics — how we *measure* "enterprise-grade"

We don't claim the standard; we measure it. Targets to track in the analytics page:

| Metric | Target | Why |
|---|---|---|
| False-positive rate (golden corpus) | < 5% | Trust — the cry-wolf killer |
| False-negative rate (golden corpus) | < 5% | Detection efficacy |
| Automated test coverage | > 70% of tool logic | Reliability |
| % findings with a MITRE technique | 100% | Analyst-grade reporting |
| % findings with a confidence score | 100% | Triage quality |
| Audit-chain integrity (`verify_chain`) | always valid | Tamper-evidence |
| Dashboard p95 latency during scan | < 100 ms | Reliability (already met) |
| Mean time to detect (download → alert) | < 60 s | Endpoint responsiveness |

---

## 7. What we build *on* (don't rebuild)

Credit the foundation that already exists — these are assets, not gaps:

- `tools/audit_log.py` — tamper-evident hash chain, already wired into logging.
- `tools/memory.py` + `tools/vault.py` — encrypted store to extend for baselining.
- `state.record_metric` + analytics page — the reporting substrate.
- `orchestrator.run_specialist` — agent loop with prompt caching + memory tools.
- `_normalize_threat()` — the single chokepoint where confidence + MITRE slot in cleanly.
- Non-blocking `asyncio.to_thread` design — reliability groundwork already proven.

---

## 8. Milestone roadmap

| Milestone | Pillars | Deliverable | Effort |
|---|---|---|---|
| **M1 — The Brain** | 1 | Baselining in memory + `correlate()` step + Incidents card | 1–2 wks |
| **M2 — Trust** | 2, 4 | Confidence scoring + FP suppression + `tests/` + feed-health | 1–2 wks |
| **M3 — Proof** | 3, 5 | MITRE map + action audit view + SBOM + PDF report | ~1 wk |
| **M4 — Depth** | 6, 7 | `threatintel.py` feed aggregator + deeper telemetry | ongoing |
| **(Phase 3)** | 8 | Multi-tenant cloud, HA | needs a team |

**Recommended order: M1 → M2 → M3.** M1 is the differentiator (best demo). M2 is what
earns the word "enterprise-grade." M3 is what makes it sellable. M4 deepens forever.

---

*This document is the contract for "enterprise standard, our scope." When all
success metrics in §6 are green and M1–M3 ship, CyberOfficer credibly meets the
engineering and detection standard of the tools it mirrors — for the people those
tools were never built to serve.*
