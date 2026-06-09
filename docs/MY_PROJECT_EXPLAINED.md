# CyberOfficer — Everything I've Learned (My Study Guide)

> A simple, no-jargon explanation of my whole project — written so I never forget
> what we built, why we built it, and where it's going.
> If a word sounds scary, there's a plain-English meaning right next to it.
>
> _Last updated: June 2026 · Phase 1 (personal use + mentor showcase)_

---

## 0. The 10-second version

**CyberOfficer is a robot security guard that lives on your computer.**
It watches your email, your downloads, your internet connections, and your computer's
settings — 24/7, by itself. When it finds something dangerous, it tells you. But it can
**never** delete or change anything until **you click "OK."** That last rule is the
whole heart of the project.

Think: a guard dog that barks at burglars but is on a leash and won't bite without your say-so.

---

## 1. The big idea (and the safety line)

There's a powerful secret AI hacking tool out in the world called **Mythos**. It can break
into things by itself. That's dangerous and illegal for normal people to have.

So we asked: *Can we give a normal person the smart **brain** of Mythos — deep thinking,
many specialist helpers, memory — but **none of its weapons** (it can't attack anyone, can't
break into other computers, can't delete things on its own)?*

That's CyberOfficer. The rule that keeps it safe is called the **Three-Tier Action Model**:

| Tier | What it means | Example | Needs your click? |
|------|---------------|---------|-------------------|
| **Tier 1** | Look & think | Scan a file, read an email summary, check an IP | ❌ No — does it freely |
| **Tier 2** | Look, think & tell you | Show an alert, update the dashboard, write a log | ❌ No — but you're informed |
| **Tier 3** | **Change something** | Quarantine a file, delete an email, block an IP | ✅ **YES — always waits for you** |

> 🔑 **The golden rule:** The AI is *brilliant at finding problems* but *powerless to act
> without a human.* This is the line that makes it an assistant and not a weapon.

**Bonus fact that proves we're right:** A big AI company (Anthropic) released a checklist in
Dec 2025 called the **OWASP Agentic Top 10** — the top 10 dangers of AI agents. The **#1
danger** is *"Excessive Agency"* (an AI that has too much power and acts without human
approval). CyberOfficer already does the exact opposite — small powers per agent + the Tier-3
human gate. **We accidentally built the textbook-correct safe design.** 🎉

---

## 2. The team of agents (the guards)

CyberOfficer isn't one AI — it's a **team** working at the same time (in parallel), like
several guards each watching a different door. One **boss** organizes them.

### The 7 specialist guards

| # | Agent | What it watches | Plain-English job |
|---|-------|-----------------|-------------------|
| 1 | **Email Security** | Your inbox | Catches phishing, spam, scams, fake senders |
| 2 | **File Forensics** | Your Downloads | Catches viruses, fake files (.pdf that's really a virus) |
| 3 | **Network Intelligence** | Internet connections | Catches sketchy connections + **data leaking out** (DLP) |
| 4 | **Code Security** | Code you write/import | Finds bugs & security holes in code (more in §4) |
| 5 | **Website Safety** | Any link you paste | Gives a website a 0–100 safety score (look-only, never attacks it) |
| 6 | **Digital Footprint** | The internet about *you* | Finds data brokers selling your info, writes opt-out letters |
| 7 | **Self-Pentest** | Your own computer | Checks what an attacker would see (open ports, weak settings) |

### The boss: the **Reasoning Lead** 🧠
The boss isn't just a list-maker. It **connects the dots**. If the email guard sees a phishing
email, the file guard sees a bad download, AND the network guard sees a weird connection — the
Reasoning Lead says:

> *"These aren't 3 separate problems — this is ONE coordinated attack."*

That's the difference between a security guard who reads you 3 boring reports and a detective
who says "these are all the same criminal."

### The design rule: **each guard is a DEEP SPECIALIST, not a jack-of-all-trades**
_(Updated June 9, 2026 — this replaces the old "every guard shares the same knowledge" idea.)_

Think of a hospital: you don't want one doctor who knows a little of everything. You want a
**heart surgeon** who knows *everything* about hearts and a **brain surgeon** who knows
*everything* about brains. Each is the best in the world at their **one** job.

So each CyberOfficer guard is now a true expert in **its own field only** — and carries **none**
of the other guards' irrelevant knowledge (no "garbage knowledge"):
- **Email guard** → deep expert in phishing, spear-phishing, BEC scams, sender spoofing, SPF/DKIM/DMARC.
- **File guard** → deep expert in malware families, disguise tricks, macOS app-signing, VirusTotal.
- **Network guard** → deep expert in connections, ports, threat-intel, data leaks (DLP) — *and* the only one that carries the **full OSI 7-layer map** (because the network is its whole world).
- **Code guard** → deep expert in OWASP/CWE bugs, injection, data-flow analysis.
- **Web guard** → deep expert in TLS certificates, security headers, typosquatting.
- **Footprint guard** → deep expert in data brokers and privacy law (GDPR/CCPA).
- **Self-Pentest guard** → deep expert in attack surface and computer hardening.

**What ALL guards still share (a tiny core):** just *behavior*, not knowledge — the **Tier-3
safety rule** (never change anything without your click), **memory**, a "think like a researcher"
habit, and defense against being tricked. That's it.

**Why we changed it:** research shows specialists beat generalists, and **giving an agent too
many tools actually makes it *worse*** (it gets confused and picks the wrong one) — worst of all
on the model size we use. We still kept Kunga's real rule: **no separate "OSI agent"** — the OSI
knowledge just lives inside the guards that actually use it. _(In the code: each agent's own
`*_SYSTEM` prompt is now a deep expert; `OSI_NETWORK_KNOWLEDGE` + all vision tools go to the
Network guard, a small TLS slice to the Web guard, and the universal core is `SAFETY_NOTE` +
memory + researcher-mindset + injection-defense.)_

---

## 3. How the guards LEARN — memory across sessions

Old version: every time the app restarted, the guards forgot everything. Now they **remember**,
using a memory store (a small database, `tools/memory.py`). We sort memories into **3 types**
(this makes remembering smarter):

| Memory type | Means | Example |
|-------------|-------|---------|
| **Semantic** | A *fact* | "IP address 1.2.3.4 is safe." |
| **Episodic** | An *event that happened* | "I quarantined a virus on June 7." |
| **Procedural** | A *rule to follow* | "Always block anything with an abuse score over 50." |

We also **namespace** memories (give each guard its own labeled drawer) so they don't dig
through everyone's notes.

**Why it matters:** the guards get smarter over time. If you cleared an alert yesterday, the
guard remembers and won't keep bugging you. (Future upgrade: move this to a bigger database
called **PostgreSQL + pgvector** so it can find *similar* past events, not just exact ones.)

---

## 4. Code scanning — the deepest guard

This guard (the **Code Security Agent**, `tools/code_tools.py` + `precheck.py`) checks code for
security holes. It works at three levels:

1. **Pattern scan (regex + Semgrep):** looks for obvious bad patterns — hardcoded passwords,
   `eval`, `os.system`, weak crypto (MD5), "download-and-run" malware tricks.
2. **Dependency scan (OSV.dev):** reads your `requirements.txt` / `package.json` and checks each
   library against a giant list of known security holes (CVEs).
3. **Semantic reasoning (the smart part):** instead of just matching words, it **traces how data
   flows** through the code and reasons about *trust boundaries* — like a human security
   researcher. This catches bugs that word-matching totally misses.

### How we use it
- **Pre-push gate (`precheck.py`):** install it once, and every time you `git push`, it scans
  first and **blocks the push** if it finds high/critical holes. A bouncer at the door.
- **Dashboard:** paste a snippet, scan a folder, or audit a public GitHub repo.

### The proof it actually works (the Help Desk story) 📈
We tested the Code agent on a **real** project (Karma-Staff/Help_Desk) twice:
- **Audit 1:** 15 "HIGH" alarms → an independent check found **all 15 were FALSE ALARMS** (it
  panicked at comments, test fixtures, and safe database calls). 😬
- We fixed it. **Audit 2:** it found **1 REAL bug** + 4 false alarms. The real bug was sneaky —
  a function let anyone send *any* value straight into a database update (mass-assignment) with
  **no bad keyword anywhere** — only data-flow reasoning could catch it. We patched it.

**The lesson we taught the agent (now a permanent rule):** *"Just because I didn't see a security
check in the one function I read does NOT mean it's missing — go find the guard first."* It must
read the actual protection before crying wolf. This is the showcase's hard proof: the agent moved
from **noise (15 fake) → signal (1 real)**.

---

## 5. Code evaluation — giving the guards a pop quiz

This is one of the most important ideas. It's the **eval harness** (`evals/` folder).

**The problem:** AI is a little different every time. How do we *know* a change made the guards
better and not worse?

**The answer:** a **pop quiz with an answer key** (we call it the "golden set"):
- A list of **known-bad** code/inputs (the guard *should* flag these).
- A list of **known-safe** code/inputs (the guard should *not* flag these).

Every time we change something, we re-run the quiz and get a **report card**:

| Score | Smoke-detector meaning | What it tells us |
|-------|------------------------|------------------|
| **Recall** | Did it catch every real fire? | High = never misses a real threat ✅ (most important) |
| **Precision** | Did it avoid barking at burnt toast? | High = few false alarms |
| **F1** | The combined grade | Balance of the two |
| **Accuracy** | How many it got right overall | Simple % correct |

**The golden rule of the quiz:** every time we find a real false alarm "in the wild" (like the
famous **WARP-DNS false positive**), we add it to the quiz forever. That way the same mistake
**can never silently come back** — if it does, the quiz turns red. 🚦

_(That eval you ran showing precision 0.75 / recall 1.00 was this exact system at work. The
recurring "parametrized query" false alarm is a known quick fix.)_

---

## 6. Cloud security & "Defender" learnings (why our timing is perfect)

This is the big-picture stuff we learned by studying what the giant AI/security companies are
doing in 2026.

- **Claude Security** (Anthropic, public beta Apr 2026): a pro AI vulnerability scanner that
  reasons about code like a researcher (data flow + trust boundaries), **validates** each finding
  to cut false alarms, and even writes the patch. It found **500+ real bugs** in open-source
  software. → *This is exactly the semantic + validation approach we borrowed for our Code agent.*
- **Project Glasswing** (Apr 2026): Anthropic **locked away** the dangerous Mythos model and only
  gave it to a handful of giants (Apple, Google, Microsoft, AWS, NVIDIA, CrowdStrike…).
- **GTG-1002:** the first real AI-run cyber-spying campaign — an AI did ~90% of the hacking steps
  by itself. Scary. Anthropic's verdict: *"2026 is the turning point. Whoever builds agentic
  **defense** will thrive."*

### Why this is GREAT news for CyberOfficer (the mentor soundbite)
The powerful weapon got locked to a few giants. So everyone else's safety has to come from
**building smart defense on the normal, available AI**. That is *literally* what CyberOfficer is.
And the people left out — small businesses who can't afford CrowdStrike or Proofpoint — are
**exactly our market**. The gap is the opportunity. 💡

**"Defender" = also your own computer's built-in defenses.** Our **Security Posture** page checks
your Mac's core shields and offers one-click hardening (Tier-3):
- **FileVault** (disk encryption) · **Firewall** · **SIP** (System Integrity Protection) ·
  **Gatekeeper** (blocks unsigned apps).

---

## 7. The "six steps" = NIST CSF 2.0 (the security report card)

When the mentor (Karma Lama) talked about the **six steps**, that's the world-standard security
framework called **NIST Cybersecurity Framework 2.0** — six big jobs every good security system
must do. Here's our project graded against all six:

| # | Step | What it means (kid version) | CyberOfficer status |
|---|------|------------------------------|---------------------|
| 1 | **GOVERN** *(new in 2024)* | Keep records & accountability (who approved what) | 🟡 **Partial** — SIEM audit log ✅, ticketing parked |
| 2 | **IDENTIFY** | Know what you're protecting | ✅ **Built** — scans, OSI, footprint |
| 3 | **PROTECT** | Put up the shields | ✅ **Built** — Shield, VPN, **DLP** |
| 4 | **DETECT** | Spot the bad guys | ✅ **Built** — 7 agents + OSI |
| 5 | **RESPOND** | Do something about it | ✅ **Built** — Tier-3 approved fixes (our special sauce) |
| 6 | **RECOVER** | Undo damage / bounce back | ✅ **Built** — `/api/restore` un-quarantines false alarms |

**Score: 5 of 6 fully built, 1 partial.** That's genuinely strong — and for the showcase, the
goal isn't to finish everything, it's to **show we mapped it all** (proves we understand the
framework like pros).

### A few of the harder pieces explained
- **SIEM (`tools/siem_tools.py`):** "somebody has to SEE the alerts." Instead of the computer
  emailing itself, every detection + every Tier-3 approval is written as a structured event to a
  central log that a tool called **Wazuh** can read. (The log/forwarder is built; running a full
  Wazuh *server* is a later step.)
- **DLP (Data Loss Prevention):** watches if data is **leaking out** of your computer (big upload
  to a stranger at 3am). Learns your normal pattern first, then flags weird stuff. Perfect for a
  staffing company where workers rarely move big files — so a leak stands out.
- **Observability (Prometheus + Grafana):** pretty live charts of what the guards are doing
  (this is the cloud-charts thing that sometimes throws that harmless "can't reach Grafana" error
  at startup).

---

## 8. The full toolbox (what's actually in `tools/`)

| Tool file | What it does |
|-----------|--------------|
| `email_tools.py` | Scan inbox (IMAP + Outlook), check link safety — sends only summaries to AI |
| `file_tools.py` | Watch Downloads, run virus heuristics, check file hash on VirusTotal |
| `network_tools.py` | Watch connections, check IPs (AbuseIPDB), **DLP** leak detection |
| `code_tools.py` | Code scanning: regex SAST + Semgrep + OSV dependency CVEs |
| `web_tools.py` | Passive website safety score (look-only, never attacks) |
| `footprint_tools.py` | Find data brokers, generate opt-out letters |
| `recon_tools.py` | Self-pentest: see your own open ports; apply hardening fixes (Tier-3) |
| `osi_tools.py` | Check your computer layer-by-layer (the OSI 7-layer model) |
| `shield_tools.py` | OS-level web/content filter (Cloudflare DNS + /etc/hosts), no app install |
| `vpn_tools.py` | Cloudflare WARP VPN — hides IP + filters adult/malware |
| `memory.py` | The learning brain (semantic/episodic/procedural memories) |
| `siem_tools.py` | Write events to a Wazuh-compatible central security log |
| `cloud_metrics.py` / `metrics_exporter.py` | Push live stats to Grafana/Prometheus |
| `vault.py` | Encrypt sensitive files at rest (quarantine, saved threats) |
| `notifier.py` | Pop up Mac/Windows notifications |
| `secrets.py` / `paths.py` / `jurisdictions.py` | Helpers (keys, file paths, privacy law regions) |

---

## 9. The 5 smart ideas we borrowed from LangChain (all built ✅)

We studied a famous AI-agent toolkit (**LangChain/LangGraph**) but decided **not** to use it
(too bulky and hidden — bad for a security app). Instead we **stole its 5 best ideas** and built
them ourselves, simply and transparently:

| # | Idea | What it does | Done? |
|---|------|--------------|-------|
| 1 | **Eval harness** | The pop quiz for the guards (§5) | ✅ |
| 2 | **Better Tier-3 buttons + durable** | Approve / Edit / **Reject** / **Respond**, and pending approvals survive a restart (saved encrypted) | ✅ |
| 3 | **Memory typing + namespacing** | The 3 memory types + per-guard drawers (§3) | ✅ |
| 4 | **Structured output + retries** | The boss fills out a strict form (not messy text) + retries if a tool hiccups | ✅ |
| 5 | **Reducer (merge, don't overwrite)** | If two guards report the same thing, merge them (keep the scariest) instead of erasing | ✅ |

**Meta-lesson:** *The toolkit's IDEAS are gold; the toolkit ITSELF is a liability.* Borrow the
patterns, skip the framework. A security product must be simple and see-through.

---

## 10. Where I am, and where this is going

### The 3 phases
| Phase | What | Status |
|-------|------|--------|
| **Phase 1** | Personal Mac use + **mentor showcase** | 👈 **I am here** |
| **Phase 2** | Windows version + GitHub release for the Karma Staff team | Planned (PyInstaller packaging, `psutil` for cross-platform) |
| **Phase 3** | Cloud (Render) + multi-tenant + sell as a managed service to restoration clients (~$25–50/client/month) | Future |

### Two tracks running right now
- **Track A — Showcase/Distribution:** observability done → next is Windows port & packaging.
- **Track B — Product completion:** Wazuh server, security ticketing (into Karma Staff's own
  Help Desk app), and **"secure the AI itself"** (the 2026 differentiator).

### The remaining gaps (honest list)
1. A running **Wazuh server** (the forwarder/log is done; the server is heavy — deferred).
2. **Security ticketing** — auto-create a ticket for each incident (links to SOC 2 / Govern).
3. **Secure-the-AI** — protect the agents from being tricked (prompt injection), map to OWASP
   Agentic Top 10.

### The trust/credential path (for selling later)
- For **US customers** (our restoration clients), the credential they ask for is **SOC 2** — get
  that first (Type I fast, then Type II).
- **ISO 27001** is more for international/EU clients — add it later.
- For the showcase we don't pay for either yet; we show we're **"SOC 2 / ISO-ready by design."**

---

## 11. If I forget everything else, remember THIS

1. **CyberOfficer = a smart security guard team that finds threats but can't change anything
   without my click (Tier-3).** That safety line is the whole product.
2. **It's a brain without weapons** — Mythos-class thinking, zero attacking. The world locking
   away the real weapon (Glasswing) is *why* my approach is the right one.
3. **The eval harness (pop quiz)** is how I *prove* the guards are good and stop old bugs coming
   back.
4. **It scores 5/6 on the NIST "six steps"** — strong, and fully mapped.
5. **My market is small businesses priced out of the big security tools.** The gap is the
   opportunity.

---

_That's the whole project in plain words. Come back to this page anytime I feel lost._
