# CyberOfficer — Everything I've Learned (My Study Guide)

> A simple, no-jargon explanation of my whole project — written so I never forget
> what we built, why we built it, and where it's going.
> If a word sounds scary, there's a plain-English meaning right next to it.
> Every short form (like "KEV") is spelled out the first time.
>
> _Last updated: June 2026 · Phase 1 (personal use + mentor showcase)_
>
> **Legend:** ✅ Built and working · 📐 Designed/planned (researched, not coded yet)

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

That's CyberOfficer. The rule that keeps it safe is the **Three-Tier Action Model**:

| Tier | What it means | Example | Needs your click? |
|------|---------------|---------|-------------------|
| **Tier 1** | Look & think | Scan a file, read an email summary, check an IP | ❌ No — does it freely |
| **Tier 2** | Look, think & tell you | Show an alert, update the dashboard, write a log | ❌ No — but you're informed |
| **Tier 3** | **Change something** | Quarantine a file, delete an email, block an IP | ✅ **YES — always waits for you** |

> 🔑 **The golden rule:** The AI is *brilliant at finding problems* but *powerless to act
> without a human.* This is the line that makes it an assistant and not a weapon.

---

## 2. The team of agents (the guards)

CyberOfficer isn't one AI — it's a **team** working at the same time (in parallel), like
several guards each watching a different door. One **boss** organizes them.

| # | Agent (guard) | What it watches | Plain-English job |
|---|-------|-----------------|-------------------|
| 1 | **Email Security** | Your inbox | Catches phishing, spam, scams, fake senders |
| 2 | **File Forensics** | Your Downloads | Catches viruses, fake files (.pdf that's really a virus) |
| 3 | **Network Intelligence** | Internet connections | Catches sketchy connections + **data leaking out** (DLP) |
| 4 | **Code Security** | Code you write/import | Finds bugs & security holes in code (more in §4) |
| 5 | **Website Safety** | Any link you paste | Safety score + (planned) a full quality grade (§10) |
| 6 | **Digital Footprint** | The internet about *you* | Finds data brokers with your info, **sends deletion requests & auto-confirms them** (§11) |
| + | **Self-Pentest** | Your own computer | What an attacker would see (open ports, weak settings). Folded into the Network guard's toolkit |

### The boss: the **Reasoning Lead** 🧠
The boss **connects the dots**. If the email guard sees a phishing email, the file guard sees
a bad download, AND the network guard sees a weird connection — the Reasoning Lead says:

> *"These aren't 3 separate problems — this is ONE coordinated attack."*

That's the difference between a guard who reads you 3 boring reports and a detective who says
"these are all the same criminal." **(This is the "Mythos brain" idea — see §9.)**

### The design rule: each guard is a DEEP SPECIALIST
Like a hospital: you want a **heart surgeon** for hearts and a **brain surgeon** for brains —
not one doctor who knows a little of everything. So each guard is an expert in **its own field
only**, and carries **none** of the others' irrelevant knowledge. Research shows specialists
beat generalists, and giving an agent *too many tools* makes it pick the wrong one. What ALL
guards share is just **behavior**, not knowledge: the Tier-3 safety rule, memory, a
"think-like-a-researcher" habit, and defense against being tricked.

---

## 3. How the guards LEARN — memory across sessions

The guards **remember** across restarts using a small encrypted database (`tools/memory.py`).
Three memory types make remembering smarter:

| Memory type | Means | Example |
|-------------|-------|---------|
| **Semantic** | A *fact* | "IP address 1.2.3.4 is safe." |
| **Episodic** | An *event that happened* | "I quarantined a virus on June 7." |
| **Procedural** | A *rule to follow* | "Always block anything with an abuse score over 50." |

Each guard gets its own labeled drawer (**namespacing**) so it doesn't dig through everyone's
notes. **Why it matters:** the guards get smarter over time — if you cleared an alert yesterday,
they won't keep bugging you. _(Future: move to **PostgreSQL + pgvector** so it can find
*similar* past events, not just exact ones.)_

---

## 4. Code scanning — the deepest guard

The **Code Security Agent** (`tools/code_tools.py` + `precheck.py`) checks code for holes at
three levels:

1. **Pattern scan (regex + optional Semgrep):** obvious bad patterns — hardcoded passwords,
   `eval`, `os.system`, weak crypto (MD5), "download-and-run" tricks.
2. **Dependency scan (OSV.dev):** reads your `requirements.txt` / `package.json` and checks each
   library against a giant list of known holes (**CVE** = Common Vulnerabilities and Exposures,
   the world's ID-number system for known weaknesses).
3. **Semantic reasoning (the smart part):** instead of matching words, it **traces how data
   flows** through the code and reasons about *trust boundaries*, like a human researcher. Catches
   bugs that word-matching misses.

**How we use it:** a **pre-push gate** (`precheck.py`) blocks a `git push` if it finds
high/critical holes; plus a dashboard mode to paste a snippet, scan a folder, or audit a GitHub repo.

**The proof (the Help Desk story):** we tested it on a real project twice. Audit 1: 15 "HIGH"
alarms → all 15 were **false alarms**. We fixed it. Audit 2: **1 real bug** (a sneaky one with no
bad keyword — only data-flow reasoning caught it) + 4 false alarms. The lesson became a permanent
rule: *"read the actual protection before crying wolf."* It moved from **noise → signal**.

---

## 5. Code evaluation — the pop quiz (eval harness)

**The problem:** AI is a little different every time — how do we *know* a change made the guards
better, not worse? **The answer:** a **pop quiz with an answer key** (`evals/`, the "golden set"):
a list of **known-bad** inputs (should flag) and **known-safe** inputs (should not). Every change,
we re-run the quiz and get a report card: **Recall** (did it catch every real fire — most
important), **Precision** (did it avoid barking at burnt toast), **F1** (combined), **Accuracy**.

**The golden rule:** every real false alarm we find "in the wild" gets added to the quiz forever,
so the same mistake **can never silently come back**.

---

## 6. Why our timing is perfect (the 2026 picture)

- **Claude Security** (Anthropic): a pro AI bug-scanner that reasons about code like a researcher
  and validates each finding to cut false alarms. Found 500+ real bugs. → *We borrowed this
  semantic + validation approach for our Code agent.*
- **Project Glasswing:** Anthropic locked the dangerous Mythos model to a few giants (Apple,
  Google, Microsoft…). So everyone else's safety must come from **smart defense on normal AI** —
  which is *exactly* what CyberOfficer is.
- **The market:** small businesses priced out of CrowdStrike/Proofpoint are **exactly our
  customer.** The gap is the opportunity. 💡

---

## 7. The "six steps" = NIST CSF 2.0 (the report card)

The mentor's **six steps** = the **NIST Cybersecurity Framework 2.0** (NIST = National Institute
of Standards and Technology, the US standards body). Our project graded against all six:

| # | Step | Kid version | Status |
|---|------|-------------|--------|
| 1 | **GOVERN** | Records & accountability (who approved what) | 🟡 Partial — audit log ✅, ticketing parked |
| 2 | **IDENTIFY** | Know what you're protecting | ✅ scans, OSI, footprint |
| 3 | **PROTECT** | Put up shields | ✅ Shield, VPN, DLP |
| 4 | **DETECT** | Spot the bad guys | ✅ the agents + OSI |
| 5 | **RESPOND** | Do something about it | ✅ Tier-3 approved fixes |
| 6 | **RECOVER** | Undo damage | ✅ `/api/restore` un-quarantines false alarms |

**5 of 6 fully built.** The goal for the showcase isn't to finish everything — it's to show we
**mapped it all** like pros.

---

## 8. The full toolbox (what's in `tools/`)

| Tool file | What it does |
|-----------|--------------|
| `email_tools.py` | Scan inbox (IMAP + Outlook), check link safety — sends only summaries to AI |
| `file_tools.py` | Watch Downloads, virus heuristics, check file hash on VirusTotal |
| `network_tools.py` | Watch connections, check IPs (AbuseIPDB), **DLP** leak detection |
| `recon_tools.py` | Self-pentest: see your own open ports; apply hardening fixes (Tier-3) |
| `code_tools.py` | Code scanning: regex + optional Semgrep + OSV dependency CVEs |
| `web_tools.py` | Website safety score (look-only) + Google Safe Browsing |
| `footprint_tools.py` | Find brokers + breach check (XposedOrNot) + **send opt-outs from your inbox & auto-confirm** (§11) |
| `osi_tools.py` | Check your computer layer-by-layer (the OSI 7-layer model) |
| `shield_tools.py` | OS-level content filter (Cloudflare DNS + hosts file), no app install |
| `vpn_tools.py` | Cloudflare WARP VPN — hides IP + filters adult/malware |
| `memory.py` / `vault.py` | The learning brain (encrypted memories) / encrypt files at rest |
| `siem_tools.py` / `metrics_exporter.py` / `cloud_metrics.py` | Central security log / Prometheus / Grafana push |
| `audit_log.py` | Tamper-evident log (each entry seals the one before with a fingerprint) |
| `secrets.py` / `paths.py` / `jurisdictions.py` | Keys in the keychain / file locations / privacy-law regions |
| `notifier.py` | Pop up Mac/Windows notifications |

---

## 9. Everything we BORROWED (and exactly why) 🧩

A huge part of this project is **standing on giants' shoulders**: we study what the best
security tools and frameworks do, take the *idea*, and build a small honest version ourselves —
**usually without depending on their app at all.** Here's the full list, grouped, with what each
is *for* and *why* we took it.

### 9a. The brain & the safe behavior

| Borrowed from | What it is | Why we borrowed it / use case | Status |
|---|---|---|---|
| **Mythos** | Deep autonomous reasoning + parallel specialist agents + memory + a "reasoning lead" that correlates findings | The whole *brain* of the product — but we left the *weapons* behind. Use case: the Reasoning Lead connecting one attack across email+file+network (§2) | ✅ |
| **LangChain / LangGraph** (a famous AI-agent toolkit) | 5 patterns: eval harness, durable + 4-button human approvals (Approve/Reject/Respond/Edit), memory typing+namespacing, structured-output+retries, "reducer" merge | We took the *ideas* but **not the bulky framework** — a security app must be simple and see-through. Use case: all 5 are wired in today | ✅ |
| **Anthropic Claude Security / Glasswing** | Reason about code like a researcher (trace data flow), then **validate** each finding before reporting | Cuts false alarms — the exact fix that took our Code agent from 15 fake → 1 real (§4) | ✅ |
| **OWASP Agentic Top 10** (a checklist of the 10 dangers of AI agents; OWASP = Open Worldwide Application Security Project) | #1 danger is "Excessive Agency" (an AI with too much power) | Proves our Tier-3 gate is textbook-correct. Use case: the injection-defense + small-powers-per-agent design | ✅ |
| **SOAR** (Security Orchestration, Automation and Response) | The flow: detect → recommend → **get approval** → fix | Our whole Tier-3 fix loop is a tiny SOAR | ✅ |
| **OSI 7-layer model** (how networks are built, Layer 1 cables → Layer 7 apps) | A professional map of where each network threat lives | The Network guard reasons layer-by-layer and can inspect each layer live | ✅ |

### 9b. Threat data (free feeds we look things up in)

These are **reputation services** — giant shared databases of "is this known-bad?" We use the
free tiers, and where we can we **download the data and keep our own local copy** (so we're not
calling someone's app every time).

| Borrowed | What it is | Use case | Status |
|---|---|---|---|
| **VirusTotal** | Checks a file/URL against ~70 antivirus engines at once | File guard checks a download's fingerprint; Web guard checks a link | ✅ |
| **AbuseIPDB** | Crowd-reported "is this internet address a known attacker?" score | Network guard rates connections | ✅ |
| **Google Safe Browsing** | Google/Chrome's own malware + phishing blocklist | Web guard's blocklist check | ✅ |
| **XposedOrNot** | Free check of "is my email in a known data breach?" (12 billion records) | Footprint guard's real breach detection | ✅ |
| **OSV.dev** | Open database of known security holes in software libraries | Code guard's dependency scan | ✅ |
| **OpenPhish / PhishTank** | Free lists of active phishing websites | Self-hosted: download the list, check our own copy | 📐 |

### 9c. Vulnerability prioritization (the CISA "traffic-light" system) — see §11

| Borrowed | Full name | Use case | Status |
|---|---|---|---|
| **CISA SSVC** | Stakeholder-Specific Vulnerability Categorization (a 4-question decision tree → a fix deadline) | Tells the user *how fast* to fix, not just "high/medium/low" | 📐 |
| **KEV** | Known Exploited Vulnerabilities (a free US-government list of bugs hackers are using *right now*) | "Drop everything, fix this" flag | 📐 |
| **EPSS** | Exploit Prediction Scoring System (a % forecast a bug gets attacked in 30 days) | Orders the rest by real likelihood | 📐 |
| **CVSS** | Common Vulnerability Scoring System (0–10 "how bad if used") | Severity (we already get it from OSV) | ✅ |
| **Reachability (Snyk)** | Is the vulnerable function *actually called* by your code? | Kills noise — ignore holes you never touch (we started AST reachability) | 🟡 started |
| **VEX** | Vulnerability Exploitability eXchange (a note: "this affects us / doesn't, here's why") | Audit-ready verdict output | 📐 |
| **SBOM** | Software Bill of Materials (a list of every library you use) | The base for the whole vuln pipeline | 📐 |

### 9d. Website quality (the new "is it a *good* website?" scan) — see §10

| Borrowed | What it is | Use case | Status |
|---|---|---|---|
| **Google Lighthouse** | Open-source tool that scores a page on Performance, Accessibility, Best-Practices, SEO (runs locally) | The measurable half of the quality score | 📐 |
| **Core Web Vitals** | Google's speed metrics: LCP (load), INP (responsiveness), CLS (visual stability) | "Is the site fast?" | 📐 |
| **Website-grader model (HubSpot)** | Weighted categories → one /100 + a breakdown | How we combine 9 categories into one rating | 📐 |
| **DV / OV / EV certificates** | Certificate levels: DV = anyone, OV/EV = a *verified real business* | "Is a real company behind this site?" | 📐 |
| **WHOIS domain age** | Public record of when a domain was registered | A brand-new domain = #1 scam red flag | 📐 |
| **WCAG / European Accessibility Act** | Web accessibility rules (now legally required in the EU since 2025) | The "legal compliance" category | 📐 |

### 9e. Enterprise patterns (we copy the *method*, not the product)

Each of our guards mirrors a multi-billion-dollar product. We can't match their scale, but we
copy their *technique* for free:

| Their product (category) | The technique we borrow | Status |
|---|---|---|
| **Proofpoint** (email) | Learn your *normal* senders, flag the odd one out | 📐 |
| **CrowdStrike / SentinelOne** (endpoint) | Detect *behavior* not just signatures (IOA over IOC); rollback | 📐 |
| **Darktrace / Vectra** (network) | Learn the machine's normal "pattern of life", flag deviations | 🟡 DLP baselining started |
| **Zscaler** (web filter) | DNS-level filtering — *deliberately* not full traffic spying (privacy) | ✅ (our Shield) |
| **Sonatype / Black Duck / Snyk** (code) | SBOM + dependency CVEs + reachability | 🟡 partly |
| **MITRE ATT&CK / D3FEND** | Catalogs of attacker techniques / defender techniques — tag each finding | 📐 |

**Meta-lesson for all of §9:** *Borrow the IDEA, build it small and see-through yourself.* A
security product must be simple and trustworthy — so we take the wisdom, not the heavy black box.

---

## 10. The website scan — safety + quality in ONE

We noticed our scanner gave our company site **100/100** — but that was only the *safety* score.
A site can be safe yet **slow, ugly, and convert nobody.** So the upgraded scan answers **two**
questions in one pass:

**① SAFETY — "is it safe to trust?"** (self-reliant — we do it ourselves, not by outsourcing)
- We *researched* paid tools (VirusTotal, urlscan.io, hybrid-analysis) but **chose to build our
  own**, because modern phishing is **zero-day** (brand-new, so reputation lists haven't seen it)
  — and the frontier is an AI reasoning about the site's *own* signals, which our agent already is.
- Signals it computes itself: the URL's shape, **domain age** (WHOIS), **certificate type**
  (DV/OV/EV), the page's HTML (fake login forms, brand impersonation), and **JavaScript
  obfuscation** (scrambled code = suspicious). Plus our self-hosted phishing list (§9b).

**② QUALITY — "is it a *good* website?"** (Lighthouse + our LLM as a reviewer)
- Measurable parts (Lighthouse): speed, accessibility, SEO, best practices.
- Human parts (the AI reads the page + a screenshot): value proposition, copywriting, navigation,
  trust signals (reviews/About/contact).
- → an **overall score + a per-category breakdown** (Performance 62 · SEO 88 · Content 45 …).

**The clever safety trick:** safety runs **first** (without fully loading the page). If it's
DANGEROUS, we **stop and warn — we never fully open a malicious site.** Only if it's safe do we
render it for the quality grade. One visit, two answers, and the machine stays protected.

---

## 11. Digital Footprint removal — how it actually works now ✅

Your info (name, address, phone) is sold by ~14 **data broker** companies. This guard
**finds** where you're exposed and **gets you removed** — and unlike DeleteMe/Incogni,
**your details never leave your machine.**

### The one truth to remember
**You can't *directly* delete your data** — it lives in the broker's own database, and
nobody (not us, not Incogni) can reach in. Removal is **always a *request*.** But the law
(your **Minnesota Consumer Data Privacy Act**) forces the broker to delete within ~45 days
or face fines — so it's a request *with legal teeth.*

### The two paths (all 14 brokers, you approve everything)

**📨 Email brokers (3: MyLife, Epsilon, LexisNexis) — fully automatic:**
1. The agent **writes** a legal deletion email (a template + your law → **no AI tokens**).
2. You click **Approve & Send** → it sends **from your own inbox** to the broker.
3. The broker emails back a confirmation link → the agent **reads your inbox, finds the
   link, and clicks it** to finalize. 🔑 *This is the trick standalone tools can't do —
   only we already have your inbox connected.*

**📋 Form brokers (11: Spokeo, Whitepages… mostly CAPTCHA-gated) — assisted:**
1. The agent **copies your info to your clipboard** and lists every broker's opt-out page.
2. You open each, paste your info, finish the **CAPTCHA** (~10 seconds — the one thing a
   robot can't legally beat).
3. The same inbox trick auto-catches their confirmation emails.

### Why ours is different (the privacy edge)
To remove your data, **DeleteMe/Optery/Incogni first make you upload your whole dossier to
*their* servers** (DeleteMe keeps it 6+ months even after you cancel). **CyberOfficer keeps
your dossier on your machine** — the request goes *directly* to the broker (who already has
your data anyway). Same removal, no middleman holding your identity.

### Honest limits
- Brokers **re-add you every 30–90 days** → the scheduler re-checks **monthly** and you re-do it.
- A few brokers demand a **driver's-license photo** — even the paid services can't auto that.
- The **fully-automatic form-filler** (an AI that beats CAPTCHAs itself) exists but bundles a
  ~300MB browser and burns tokens — we **skipped it on purpose.** A 10-second CAPTCHA is cheaper.

---

## 12. Vulnerability prioritization — the CISA traffic-light 🚦

(Full simple walkthrough lives in our chat, but here's the keeper.) When a scan finds 50 holes,
the real question isn't "what's broken" — it's **"which do I fix FIRST, and how fast?"** (Like a
house with 50 fixes: the **broken front-door lock** beats the squeaky door.)

CISA (the US Cybersecurity and Infrastructure Security Agency) made a 4-question checklist that
turns this into a **deadline**:

1. **Publicly Exposed?** — can a stranger on the internet reach it?
2. **On the KEV list?** — are hackers using it *right now*?
3. **Automatable?** — can they attack everyone at once with a script?
4. **Total or Partial impact?** — full control, or just a peek?

The worst answers → **fix in 3 days + check if you're already hacked**; the mildest → **fix
whenever.** Our agent can compute all four **for free** (KEV/EPSS feeds + the CVSS vector + —
our secret edge — our Self-Pentest guard already knows what's *exposed* on your machine, which
normal scanners can't see). Result: instead of "30 scary highs," the user gets *"fix these 2 in
72 hours, these 5 in two weeks, the rest later."* 📐

---

## 13. The token & cost story (IMPORTANT — read this) 💸

This is the one cost to watch, so here's the honest, detailed picture.

### What actually costs money
Only **one** thing: the **Anthropic API** (the AI "brain"). Every time a guard *thinks*, it sends
a request to Claude, and that costs a tiny amount of money (you pay per word in and out, called
"tokens"). The guards that use tokens:

| Uses tokens 🧠 (the thinking guards) | Free / zero tokens 🆓 (just commands or look-ups) |
|---|---|
| Email, File, Network, Code, Website, Footprint agents | VPN (WARP), Shield (DNS), the OSI checks |
| The **Reasoning Lead** (the correlation step) | KEV / EPSS / OpenPhish / VirusTotal / AbuseIPDB / Safe Browsing / XposedOrNot / OSV look-ups |
| Website **quality** review (reads content + screenshot) | Lighthouse (runs locally), the SSVC decision tree (pure logic) |
| Code audit on a big repo (more files = more thinking) | Memory, the audit log, observability, file hashing |

### Roughly how much
- **One full scan ≈ $0.10.** Twice a day ≈ **$5–6 a month.** That's the design target.
- Things that cost **more**: a "full" scan (all guards at once), an inbox with lots of emails, a
  big code repo, and the website *quality* scan (it reads the whole page).

### The things that **keep it cheap** (built in on purpose)
1. **Twice-daily scans** (9am + 6pm) instead of every few hours.
2. **Prompt caching** — the unchanging part of each guard's instructions is remembered by Claude
   and re-read at ~10% price. (We proved this works.)
3. **The privacy seam doubles as a money-saver** — guards do the heavy reading *locally* and send
   Claude only short *summaries*, never raw emails/files. Fewer words = less cost.
4. **Few tools per guard + short separate sessions** instead of one giant always-on loop.

### ⚠️ The "high token" situations to know about
- **Running the app triggers a scan.** ~10 seconds after launch it does a **startup scan**, and
  it scans again on the schedule. So *the app being open = it will think = it costs a little.*
- If you **don't** want it scanning, **don't leave it running.** A scan only happens while
  `main.py` is alive. When it's closed, cost is **zero**.
- **Each boot = one startup scan.** Repeatedly starting/stopping it for testing adds up in small
  bites (each ~$0.10). *(For example: my own testing today booted it twice ≈ $0.20–0.30 — a real,
  if small, cost. Going forward, test changes with the no-token checks — parsing/imports — and
  only do a live run when you actually want one.)*
- The future **company backend** (Phase 3) fixes this for a team by metering and capping spend in
  one place, so no one runs up a surprise bill.

**Bottom line:** it's a *few dollars a month* in normal use, only the AI brain costs anything, and
you control it by controlling when the app runs.

---

## 14. Where I am, and where this is going

### The 3 phases
| Phase | What | Status |
|-------|------|--------|
| **Phase 1** | Personal Mac use + **mentor showcase** | 👈 **I am here** |
| **Phase 2** | Windows version + GitHub release for the team / friends | In progress (see below) |
| **Phase 3** | Cloud (Render) + the company key-backend + sell as a managed service (~$25–50/client/month) | Future |

### What we just finished (the "ready to package" work) — June 2026
The app went from *"a program I run in my own folder"* to *"an app ready to be packaged and handed
to someone else."* Concretely:
- ✅ **Generates its own HTTPS certificate** on first run (no more manual openssl step).
- ✅ **All file paths fixed** so a packaged app writes to the right per-user folder (not the
  read-only install folder).
- ✅ **Windows-safe startup** (the one-line fix that stops a frozen app from re-launching itself).
- ✅ **Removed Linux** (the team doesn't use it — keeps the build lean) → now **Mac + Windows only**.
- ✅ **Lighter build** (the heavy Semgrep is optional; it falls back to regex).
- ✅ **First-run setup page** — a friend just opens the app and pastes their own key; no terminal.

### How a friend gets it (Mac + Windows)
Push a version tag → **GitHub builds both versions for free** (a Windows machine builds the `.exe`,
a Mac builds the `.app`) → attaches them to a **Release** page → the friend downloads the one for
their computer, double-clicks, clicks "Run anyway" once (it's unsigned), and pastes **their own**
Anthropic key. No Python, no terminal. (Friends each use their own key, so it costs *you* nothing.)

### The honest remaining gaps
1. A running **Wazuh server** (the log/forwarder is done; the server is heavy — deferred).
2. **Security ticketing** — auto-create a ticket per incident (links to GOVERN / SOC 2).
3. Building the **website quality scan** and the **CISA vulnerability prioritization** (both
   designed in §10 and §12, not coded yet). *(The footprint removal loop in §11 IS now built.)*
4. **Code-signing certificates** — only needed for a *public* launch to remove the "Run anyway"
   warning; not needed for friends/team yet.

---


