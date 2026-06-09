# CyberOfficer — Architecture & Maintenance Guide

> This is the honest, ground-truth technical document for the CyberOfficer codebase.
> It is written for **you, Pema**, to maintain this project long-term — even months
> from now when you've forgotten how it works. Everything below is pulled from the
> real code (real file paths, real function names, real behaviour). Where the
> engineering is weaker than the marketing, this document says so plainly. That
> honesty is what will keep you from making bad changes later.

Read `CLAUDE.md` first for the *product vision*. Read **this** file for *how the code
actually runs*.

---

## Table of contents

1. [Process & thread model](#1-process--thread-model)
2. [The layers and dependency direction](#2-the-layers-and-dependency-direction)
3. [End-to-end request trace: a "Scan Now" click](#3-end-to-end-request-trace-a-scan-now-click)
4. [What an "agent" actually IS (`run_specialist`)](#4-what-an-agent-actually-is-run_specialist)
5. [The privacy seam](#5-the-privacy-seam)
6. [The autonomous layer (`scheduler.py`)](#6-the-autonomous-layer-schedulerpy)
7. [The jurisdiction system (`tools/jurisdictions.py`)](#7-the-jurisdiction-system-toolsjurisdictionspy)
8. [Module-by-module reference](#8-module-by-module-reference)
9. [The API surface (`server.py`)](#9-the-api-surface-serverpy)
10. [Honest engineering caveats](#10-honest-engineering-caveats)
11. [Maintenance & troubleshooting](#11-maintenance--troubleshooting)

---

## 1. Process & thread model

CyberOfficer is **one single Python process**. When you run `python main.py`, that one
process spins up several **daemon threads** in the background, and then the **main
thread** is taken over by the system-tray icon, which blocks forever (until you quit).

```
              python main.py   (ONE OS process)
              │
   main()  ───┤
              │
              ├─ Thread #1 (daemon)  start_server()      → uvicorn + FastAPI  (the web server)
              │                                            HTTPS :8443  or  HTTP :8080
              │
              ├─ Thread #2 (daemon)  start_file_watcher()→ watchdog observer on ~/Downloads
              │
              ├─ Thread #3 (daemon)  _loop()             → the autonomous scan scheduler
              │
              ├─ Thread #4 (daemon)  _vpn_loop()         → auto-VPN on untrusted Wi-Fi
              │
              └─ MAIN THREAD          run_tray()          → pystray icon — BLOCKS here forever
                                                            (this is correct, not a bug)
```

The exact bootstrap order is in `main.py` → `main()`:

1. `check_setup()` — verifies `ANTHROPIC_API_KEY` exists in `.env`, exits if not.
2. `resolve_server_url()` — returns `https://localhost:8443` if the cert files
   (`localhost+1.pem` + `localhost+1-key.pem`) exist, else `http://localhost:8080`.
3. Starts `start_server` on a daemon thread.
4. Starts `start_file_watcher` on a daemon thread.
5. Calls `start_scheduler(url)` and `start_vpn_agent()` (each starts its own daemon thread).
6. `time.sleep(1.5)` to let the server bind its port.
7. `run_tray(url)` — **blocks the main thread**.

### Why the tray MUST be on the main thread

macOS GUI frameworks (which `pystray` uses under the hood — Cocoa/AppKit) require all
GUI event-loop code to run on the process's **main thread**. If you tried to start the
tray icon from a background thread, macOS would either crash or silently fail to draw
the menu bar icon. So `main.py` does the opposite of what feels natural: it pushes
*everything else* (server, watcher, scheduler) onto background threads, and saves the
main thread for `run_tray()`. The blocking call `icon.run()` at the bottom of `tray.py`
is the process's "keep alive" — when it returns (you click Quit), the process exits.

### Why everything is a *daemon* thread

A daemon thread does not keep the process alive on its own. Because the tray icon owns
the main thread and that's what keeps the process running, every other thread is marked
`daemon=True`. That means: **when you quit the tray, the whole process dies cleanly** —
the server, watcher, and scheduler threads are all killed automatically. You never have
to shut them down manually.

### Why `state.py` needs a `threading.Lock`

All of those threads read and write **the same in-memory Python dictionary**:
`state.app_state`. For example:

- The **scheduler thread** triggers a scan → which writes threats into `app_state["threats"]`.
- The **server thread** (handling a dashboard poll) reads `app_state["threats"]` to send to the browser.
- The **file-watcher thread** can call `state.add_threat()` the instant a file lands in Downloads.
- The **VPN thread** writes `app_state["vpn_active"]` every 30 seconds.

If two threads mutate the same list/dict at the same moment, you can corrupt it or read
half-updated data (a "race condition"). `state.py` guards **every** read and write with
a single module-level lock:

```python
_lock = threading.Lock()

def add_threat(threat: dict):
    with _lock:           # only one thread inside this block at a time
        ...
```

This is why you should **never** poke `state.app_state[...]` directly from new code —
always go through the functions in `state.py` (`update`, `add_threat`, `resolve_threat`,
`log`, `get_state_snapshot`). They hold the lock for you.

---

## 2. The layers and dependency direction

Each file has one job. The golden rule: **dependencies point inward / downward**. A
"lower" layer (a tool that does real work) never imports or knows about a "higher" layer
(the UI or server). The UI calls down into the server; the server calls down into the
orchestrator; the orchestrator calls down into tools; everyone reads/writes the shared
`state`.

| Layer | File | Responsibility | Knows about |
|-------|------|----------------|-------------|
| Bootstrap | `main.py` | Start threads, launch tray, env check | server, tray, watcher, scheduler |
| Menu icon | `tray.py` | macOS/Windows tray icon + menu; opens dashboard; "Scan Now" | server (via HTTP POST), state (read), vpn_tools |
| Autonomy | `scheduler.py` | Background loops that trigger scans + auto-VPN | server (via HTTP POST), state, vpn_tools |
| API / web | `server.py` | FastAPI endpoints, WebSocket, background scan runner | orchestrator, state, tools |
| UI | `dashboard/index.html` | The visual dashboard in the browser | server (via fetch + WebSocket) only |
| Coordination | `orchestrator.py` | Spawn specialist agents, run the LLM loop, normalise threats | tools, state, anthropic SDK |
| Real work | `tools/*.py` | Actually scan email/files/network/code/web; VPN; notify | **nothing inward** — only stdlib + APIs |
| Shared memory | `state.py` | The single source of truth (`app_state`), thread-safe | nothing — pure data + lock |

**The critical rule, restated:** a tool in `tools/` must **never** import `server.py`,
`tray.py`, or `orchestrator.py`. Tools may import `state` (to log or add a threat) and
each other (e.g. `web_tools.py` reuses `email_tools.check_url_safety` and
`network_tools.check_ip_reputation`). But a tool has **no idea the dashboard exists**.

### Why this matters for finding bugs

When something breaks, the dependency direction tells you exactly where to look:

- **"The scan finds nothing / wrong results"** → the bug is in a **tool** (`tools/*.py`).
  These are plain, testable Python functions you can call directly in a REPL.
- **"The scan runs but the dashboard doesn't update"** → the bug is in the **delivery
  path**: `server.py` `_broadcast()` / WebSocket, or the dashboard JS.
- **"The agent loops forever / costs too much"** → the bug is in `orchestrator.py`
  `run_specialist` (the LLM loop).
- **"Two values fight each other / flicker"** → a **state** concurrency issue.

Because tools don't depend on anything above them, you can test a tool in total
isolation without starting the server or the tray. That is the whole point of the layering.

---

## 3. End-to-end request trace: a "Scan Now" click

This is the single most important flow to understand. Follow it once and the whole app
makes sense.

```
[Browser: dashboard/index.html]
   user clicks "Scan Now"
   └─ JS:  fetch(API + '/scan', { method:'POST', body:{mode:'full'} })
            │
            ▼
[server.py]  @app.post("/api/scan")  →  trigger_scan(req, background_tasks)
   1. if state.app_state["scanning"]:  return {"status":"already_scanning"}   ← guard
   2. background_tasks.add_task(_run_scan, req.mode)
   3. return {"status":"started"}  IMMEDIATELY  (HTTP response goes back now)
            │
            │  ... the HTTP request is already DONE here. The scan runs AFTER.
            ▼
[server.py]  _run_scan(mode)   (FastAPI background task, async)
   - state.update("scanning", True)
   - await _broadcast({"type":"scan_started"})   → dashboard shows the scanning overlay
   - results = await run_scan(mode)               ← hands off to the orchestrator
            │
            ▼
[orchestrator.py]  run_scan(mode="full")
   - builds a task list: email-agent, file-agent, network-agent
   - results = await asyncio.gather(*tasks)        ← ALL THREE RUN IN PARALLEL
            │
            ▼  (for each agent, in parallel)
[orchestrator.py]  run_specialist(name, system, task, tools_schema, tool_runner)
   - the LLM tool-calling loop (see section 4)
   - returns {agent, threats, raw_outputs, counts, summary}
            │
            ▼  (back in run_scan)
   - for each finding: _normalize_threat(...)      ← turns messy tool output into a
                                                      clean {id,title,severity,...} dict
   - returns {threats:[...], emails_scanned, files_scanned, agent_count}
            │
            ▼  (back in _run_scan)
   - for each threat:
        state.add_threat(threat)                   ← writes to shared state (locked)
        await _broadcast({"type":"new_threat", ...})
        if severity in (critical, high): notify(...)  ← native macOS notification
   - update stats, last_scan, status
   - finally: state.update("scanning", False)
              await _broadcast({"type":"scan_complete", "data": snapshot})
            │
            ▼
[Browser]  receives WebSocket messages → render(state)  → UI updates live
```

### The background-task pattern (return now, deliver later)

A scan can take minutes. If the `/api/scan` endpoint did the work *before* returning,
the browser's `fetch` would hang for minutes and probably time out. So the endpoint uses
FastAPI's `BackgroundTasks`: it **schedules** `_run_scan` to run after the response is
sent, and immediately returns `{"status":"started"}`. The browser gets an instant reply;
the actual results arrive later through a *different* channel.

### The dual delivery channel (push + poll fallback)

How do results reach the dashboard if the original `fetch` already returned? Two ways,
and you want **both** for reliability:

1. **WebSocket push (`/ws`)** — the primary, real-time channel. When the scan produces a
   threat or completes, `server.py` `_broadcast(...)` pushes a JSON message to every
   connected browser. The dashboard's `ws.onmessage` handler (`index.html` ~line 1401)
   calls `render()` immediately. This is how the UI feels "live."

2. **Polling `/api/state` every 8 seconds** — the safety net. At the bottom of
   `index.html`: `setInterval(poll, 8000)`. Even if the WebSocket silently drops (Wi-Fi
   hiccup, laptop sleep), the dashboard re-fetches the full state every 8 seconds and
   re-renders. The WebSocket also auto-reconnects (`ws.onclose = () => setTimeout(wsConnect, 3000)`).

So: the WebSocket makes it *fast*, the poll makes it *reliable*. If you ever see the
dashboard "catch up" a few seconds after an event, that was the poll doing its job
because the WebSocket message was missed.

> Note: the same `/api/scan` endpoint is what the **tray** "Scan Now" and the
> **scheduler** call (both POST to it over HTTP). The browser button, the menu item, and
> the autonomous loop all funnel through this one tested entry point.

---

## 4. What an "agent" actually IS (`run_specialist`)

An "agent" here is not magic. It is a **loop around the Claude API** where the model is
allowed to call your Python functions ("tools") and you feed the results back until it
says it's done. The whole thing is `run_specialist()` in `orchestrator.py`. Here is the
loop, faithfully:

> **There are now SIX real LLM tool-calling agents, all genuine `run_specialist` loops:**
> `email-agent`, `file-agent`, `network-agent`, `code-agent`, `web-agent`, and
> `footprint-agent`. Honest history: `email`/`file`/`network` were always real loops, but
> `code`/`website`/`footprint` used to be **"deterministic tool + one synthesis call"**.
> They have since been **upgraded into real multi-step loops** — `run_code_audit`,
> `run_website_scan`, and `_run_footprint_scan` now each call `run_specialist` and let the
> model choose which tools to run, in what order, and when to stop. This was
> **verify-tested by counting tool calls** (`result["steps"]` / the length of
> `raw_outputs`): a real loop makes more than one tool call (e.g. the code agent runs
> `scan_code_path` then multiple `check_dependency` calls), whereas the old one-shot path
> made exactly one. Their deterministic tools still run locally and remain the source of
> truth — the LLM now *drives* them instead of being bolted on at the end (see §10 for the
> exact merge/fallback mechanics).

```python
async def run_specialist(agent_name, system_prompt, task, tools_schema, tool_runner):
    client   = anthropic.Anthropic(api_key=ANTHROPIC_API_KEY)
    messages = [{"role": "user", "content": task}]   # the kickoff instruction
    step, max_steps = 0, 15                           # hard safety limit

    while step < max_steps:
        step += 1
        response = client.messages.create(
            model    = MODEL,            # claude-sonnet-4-6 by default
            system   = system_prompt,    # the specialist's focused expertise
            tools    = tools_schema,     # ONLY this agent's 2-4 tools
            messages = messages,         # the running conversation
        )

        if response.stop_reason == "tool_use":
            # The model WANTS to run a tool. We run it; the model never runs anything.
            for block in response.content:
                if block.type == "tool_use":
                    result = tool_runner(block.name, block.input)   # ← real Python work
                    # feed the result back into the conversation:
                    tool_results.append({"type":"tool_result",
                                         "tool_use_id": block.id,
                                         "content": json.dumps(result)[:4000]})
            messages.append({"role":"assistant", "content": response.content})
            messages.append({"role":"user",      "content": tool_results})
            # loop again — the model now sees the tool output and decides what's next
        else:
            # No tool requested → the model is finished. Return its text summary.
            summary = next((b.text for b in response.content if hasattr(b,"text")), "")
            return {"agent": agent_name, "threats": findings, "summary": summary, ...}
```

The mental model in one sentence:

> **The model decides *what* to check and *when* to stop. The Python tools do the actual
> checking. Results flow back into the conversation so the model can reason over them.**

A concrete walkthrough of the **email-agent**:

1. `task` = "Scan the inbox for phishing, spam, and malicious content."
2. Claude reads the `EMAIL_SYSTEM` prompt + the two tool schemas (`scan_inbox`,
   `check_url_safety`) and responds with `stop_reason == "tool_use"`, asking to call
   `scan_inbox`.
3. `email_tool_runner("scan_inbox", {...})` runs the **real** `tools/email_tools.scan_inbox`
   locally — connecting to IMAP, analysing email text in Python, returning **only
   summaries**.
4. That summary is fed back as a `tool_result`. The loop repeats.
5. Eventually Claude has enough and responds with plain text (no tool call) ending in
   "DONE". `stop_reason` is no longer `"tool_use"`, so the loop returns the summary.

The `max_steps = 15` cap is the brake: if the model somehow keeps requesting tools
forever (a bug, or a confused model), the loop bails out after 15 iterations instead of
running up an infinite API bill.

### The three efficiency choices baked into this design

1. **Focused system prompt** — each specialist has a tight, single-job prompt
   (`EMAIL_SYSTEM`, `FILE_SYSTEM`, `NETWORK_SYSTEM`, `CODE_SYSTEM`, `WEB_SYSTEM`,
   `FOOTPRINT_SYSTEM`). A narrow expert reasons better and shorter than one giant
   generalist prompt. The `FILE_SYSTEM` and `CODE_SYSTEM` prompts were deliberately
   **strengthened to push multi-step investigation** — they explicitly tell the model to
   scan first, *then reason* about what's suspicious and escalate (e.g. `check_file_virustotal`
   on a risky file, or `check_dependency` on the **real** packages from the `dependencies`
   list — see §8 `code_tools`). That instruction is what turns a single tool call into a
   genuine investigative loop.
2. **Only 2–4 tools per agent** — the email agent literally cannot see file or network
   tools. Fewer tools = smaller schema sent on every API call = cheaper tokens and less
   chance of the model picking the wrong tool.
3. **`asyncio.gather` parallelism** — the work is **I/O-bound** (waiting on IMAP, on
   VirusTotal, on the Anthropic API). While the email agent waits on the network, the
   file and network agents run too. Running them sequentially would take the *sum* of
   their times; running them in parallel takes the time of the *slowest* one. This is the
   "parallel, not sequential" claim from `CLAUDE.md`, and it's real — `run_scan` does
   `await asyncio.gather(*tasks, return_exceptions=True)`. (`return_exceptions=True` means
   one agent crashing does not kill the others; the crash comes back as a result you
   handle, logged via `state.log`.)

---

## 5. The privacy seam

The "privacy seam" is the line in the code where **raw sensitive data stops** and only a
**summary** continues on to Claude. The seam lives *inside each tool*. The tools do all
the heavy reading locally and return only verdicts.

Concrete example — `tools/email_tools.py` → `scan_inbox()`:

```python
# Inside scan_inbox(): the raw email is read and analysed HERE, locally.
body = ...                                      # full raw email body (sensitive!)
body_snippet = ...strip HTML...[:200]           # cut to 200 chars, local only
result = _analyse_email_locally(subject, addr, name, body_snippet, has_attach, urls)
#        ^ pure Python regex/heuristics — NO network call to Claude

# What leaves this function (and is later shown to Claude) is ONLY this:
threats.append({
    "title":    f"[{result['risk_level'].upper()}] {subject[:60]}",
    "severity": result["risk_level"],
    "findings": result["findings"],            # e.g. ["Sender spoofing: impersonates 'paypal'"]
    "recommendation": "Do not click any links or open attachments",
})
```

`_analyse_email_locally()` runs regex against scam patterns (`SCAM_PATTERNS`), checks for
display-name-vs-domain spoofing (`TRUSTED_NAMES`), and flags suspicious URL shapes
(`MALICIOUS_URL_PATS`) — **all in Python, on your machine**. The raw email body, sender
address, and actual URLs **never** become part of the `messages` array sent to the
Anthropic API. Claude only ever sees strings like *"[HIGH] Your account suspended"* and
*"Phishing pattern: Urgency manipulation"*.

The same seam exists in every tool:

| Tool | Raw data processed locally | What Claude actually sees |
|------|---------------------------|---------------------------|
| `email_tools.scan_inbox` | Full email bodies, sender addresses, URLs | Risk level + finding labels + truncated subject |
| `file_tools.run_local_heuristics` | File bytes, `file`/`codesign` output | "Extension mismatch", "Unsigned Mac app", risk level |
| `file_tools.check_file_virustotal` | The file's **SHA-256 hash** (sent to VirusTotal, not Claude) | Engine count + verdict (CLEAN / MALICIOUS) |
| `network_tools.check_ip_reputation` | The IP (sent to AbuseIPDB, not Claude) | Abuse score + verdict |
| `code_tools.scan_code_path` | Full source files | `file:line — short excerpt` + issue label + severity |

This is enforced by **convention and code review**, not by a hard sandbox. There is
nothing in the LLM loop that physically strips raw data — the tools simply choose to
return summaries. **If you add a tool, you are responsible for keeping the seam.** Never
return raw email bodies, file contents, or full traffic in a tool result, because that
result gets `json.dumps`'d straight into the `messages` sent to Claude.

---

## 6. The autonomous layer (`scheduler.py`)

This is what makes CyberOfficer "agentic" rather than a button you press. It is two
daemon threads, both started from `main.py`.

### `start_scheduler(base_url)` → `_loop()`

A background loop that triggers scans on its own:

1. `time.sleep(10)` — let the server finish binding.
2. **Startup sweep**: `_trigger(base_url, "full")` — a full scan ~10s after launch, so
   the dashboard shows activity the moment you open it.
3. `_code_watch(base_url)` — if `CODE_SCAN_PATH` is set in `.env`, POST to
   `/api/audit/code` to statically audit your own code folder (read-only, never executed).
4. After 45s, `_trigger(base_url, "footprint")` — the first digital-footprint check.
5. Then an infinite `while True` that wakes every 60s and checks two timers:
   - every `SCAN_INTERVAL_HOURS` (default **6h**, env `FULL_EVERY_S`) → another full sweep + code watch.
   - every **30 days** (`FOOTPRINT_EVERY_S`) → another footprint check.

### `start_vpn_agent()` → `_vpn_loop()`

A background loop that manages Cloudflare WARP automatically:

1. If `warp_installed()` is false, it logs once and **returns** (idles quietly — no spam,
   no retries). This is intentional graceful degradation.
2. Reads `TRUSTED_NETWORKS` from `.env` (comma-separated Wi-Fi SSIDs).
3. Every **30 seconds**: gets the current Wi-Fi SSID (`_current_ssid()` via
   `networksetup -getairportnetwork en0`). If you're on an **untrusted** network and not
   already connected → `vpn_connect()`. If you're back on a **trusted** network → 
   `vpn_disconnect()`. Either way it syncs `app_state["vpn_active"]` to the real WARP status.
   - If `TRUSTED_NETWORKS` is empty, **every** network is treated as untrusted → VPN stays on.

### The key design choice: the scheduler calls its own HTTP API

Notice `_trigger()` does **not** call `orchestrator.run_scan()` directly:

```python
def _trigger(base_url: str, mode: str):
    requests.post(f"{base_url}/api/scan", json={"mode": mode}, timeout=15, verify=False)
```

It POSTs to **its own** `/api/scan` endpoint, the exact same one the dashboard button
hits. Why route a local request through HTTP instead of calling the function directly?

- **One tested entry point.** The browser, the tray, and the scheduler all go through
  `trigger_scan` → `_run_scan`. That path includes the `scanning` guard, the WebSocket
  broadcasts, the notifications, and the stats updates. Calling `run_scan` directly from
  the scheduler thread would bypass all of that and you'd have to duplicate it.
- **Thread/event-loop safety.** `_run_scan` is async and must run on the server's asyncio
  event loop. The scheduler runs on its own plain thread. POSTing lets FastAPI schedule
  the work correctly on its own loop instead of you juggling event loops across threads.

`verify=False` is used because the local server presents a self-signed / mkcert cert;
the urllib3 warning is silenced at the top of `scheduler.py`.

---

## 7. The jurisdiction system (`tools/jurisdictions.py`)

The Digital Footprint agent has to cite a **real privacy law** when it drafts a removal
letter — and the right law depends on **where the user lives**. Rather than hard-coding
"CCPA" or "GDPR" into the agent, this is solved with a small **data-driven "law pack"**
module. The agent stays generic; the law lives in plain data.

### The law-pack pattern

`JURISDICTIONS` is a dict mapping a jurisdiction **code** → a pack of facts about that
place's privacy law:

```python
JURISDICTIONS = {
    "US-CA":  {label, law:"CCPA + California DELETE Act", deadline_days:45,
               regulator:"CPPA", gpc:True, special:"DROP platform…", note:…},
    "US-MN":  {…"Minnesota Consumer Data Privacy Act"…},
    "US-OTHER": {…},
    "EU":     {…"GDPR Article 17"…, deadline_days:30},
    "GB":     {…"UK GDPR + DPA 2018"…},
    "IN":     {…"DPDP Act 2023"…, enforceable:False},
    "DEFAULT":{…"broker opt-out policies"…},   # universal fallback
}
```

Each pack carries the law name, the **response deadline** (`deadline_days`), the
**regulator** to complain to, whether Global Privacy Control is honored (`gpc`), whether
the law is `enforceable` yet, and an honest `note`.

### How `resolve()` maps a person to a pack

The user **tells** us their location (we never guess from IP — a VPN would make that
wrong, and it's their legal call). `set_jurisdiction(country, state)` calls `resolve()`:

```python
resolve("US", "CA")  → "US-CA"          # known US state pack
resolve("US", "XX")  → "US-OTHER"       # unknown state → US fallback
resolve("DE", "")    → "EU"             # _EU membership set
resolve("UK", "")    → "GB"
resolve("BR", "")    → "DEFAULT"        # no specific pack → universal
```

The choice is persisted to `data/profile.json` via `set_jurisdiction()` so it survives
restarts. `get_profile()` reads it back.

### How the footprint agent uses it

`find_applicable_law(jurisdiction="")` is exposed to the `footprint-agent` as a **tool**.
With no argument it reads the saved profile. It returns either:

- `{"set": False, "message": "Location not set yet…"}` — the agent is instructed to
  **STOP and ask the user** to pick their country/state in the dashboard, or
- `{"set": True, "jurisdiction": code, **pack}` — the full law pack, which
  `draft_optout_requests` then **cites by name** in every letter (`_letter()` puts the law
  name and `deadline_days` into the request body).

### The universal fallback (this is the important part)

The `DEFAULT` pack means the removal flow **works for anyone, anywhere, even with no local
privacy law**. Major data brokers let *any* person opt out regardless of statute, so the
agent can still draft and queue requests — it just frames them as broker-policy opt-outs
instead of a legal demand, and notes that Global Privacy Control works in any browser
worldwide. No user is ever a dead end.

### How to add a new country

**One dict entry.** Add a pack to `JURISDICTIONS` (e.g. `"AU": {label, law, deadline_days,
regulator, complaint_url, gpc, enforceable, note}`) and, if needed, one line in `resolve()`
to map the country name/code to it (or add the country to the `_EU` set). **You never touch
the agent, the tools, or the prompt** — that's the whole point of the data-driven design.

---

## 8. Module-by-module reference

### `main.py` — entry point / bootstrap
- `check_setup()` — exits if `ANTHROPIC_API_KEY` is missing.
- `resolve_server_url()` — HTTPS:8443 if cert files exist, else HTTP:8080.
- `start_server()` — runs uvicorn with the FastAPI `app` (with SSL if certs exist).
- `start_file_watcher()` — calls `tools.file_tools.start_watching()`.
- `main()` — orchestrates startup, then `run_tray(url)` blocks the main thread.

### `server.py` — FastAPI web server + API
- `dashboard()` — serves `dashboard/index.html`.
- `get_state()` — returns `state.get_state_snapshot()` for the 8s poll.
- `trigger_scan()` — schedules `_run_scan` as a background task; guards against
  concurrent scans.
- `_run_scan(mode)` — the background runner: flips `scanning`, calls
  `orchestrator.run_scan`, adds threats to state, broadcasts, fires notifications.
- `approve_action()` — handles Tier-3 approvals: `quarantine` (moves file) or `dismiss`.
- `_quarantine_threat()` — `shutil.move`s the threat's file into
  `data/quarantine/<timestamp>_<name>` (never deletes).
- `vpn_on()/vpn_off()` — WARP connect/disconnect via `vpn_tools`.
- `protection_on()/protection_off()` — combined VPN + Shield (DNS/hosts content filter).
- `shield_on()/shield_off()/shield_status_endpoint()` — OS-level content filter via
  `shield_tools` (runs in a thread via `asyncio.to_thread` because it shells out / prompts
  for a password).
- `audit_code()` — runs `orchestrator.run_code_audit`.
- `scan_website_endpoint()` — runs `orchestrator.run_website_scan`.
- `footprint_jurisdiction()` — `POST /api/footprint/jurisdiction`: saves the user's
  location via `jurisdictions.set_jurisdiction` so the agent knows which law applies.
- `footprint_send()` — `POST /api/footprint/send`: **Tier-3** action — emails the
  consolidated removal plan to the user's own inbox via `footprint_tools.send_removal_plan`
  (runs in a thread). Sending leaves the machine, so the agent never does it on its own;
  only this explicit endpoint can.
- `network_summary()` — live view of `network_tools.check_active_connections`.
- `health()` — simple liveness check.
- `websocket_endpoint()` — accepts a `/ws` client, registers it in `state.ws_clients`,
  sends current state, keeps the socket alive.
- `_broadcast(msg)` — pushes a JSON message to every connected WebSocket; prunes dead ones.

### `orchestrator.py` — agent coordination
- `run_specialist(...)` — the LLM tool-calling loop (section 4). The reusable heart of
  every specialist.
- Agent definitions (six): `EMAIL_SYSTEM`/`EMAIL_TOOLS`, `FILE_SYSTEM`/`FILE_TOOLS`,
  `NETWORK_SYSTEM`/`NETWORK_TOOLS`, `CODE_SYSTEM`/`CODE_TOOLS`, `WEB_SYSTEM`/`WEB_TOOLS`,
  `FOOTPRINT_SYSTEM`/`FOOTPRINT_TOOLS`.
- Tool runners: `email_tool_runner`, `file_tool_runner`, `network_tool_runner`,
  `code_tool_runner`, `web_tool_runner`, `footprint_tool_runner` — dispatch a tool name to
  the real function. `footprint_tool_runner` maps `find_exposure` /
  `draft_optout_requests` (from `footprint_tools`) and `find_applicable_law` (from
  `jurisdictions`).
- `run_scan(mode)` — builds the agent task list for the mode, runs them with
  `asyncio.gather`, collects + normalises threats.
- `_normalize_threat(entry, agent, raw)` — turns either a dict or a plain string from a
  tool into the canonical dashboard threat shape `{id, title, severity, category, agent,
  file_path, actionable, time, status, detail}`. **Tier-3 logic lives here**:
  `"actionable": bool(file_path)` — a threat is approval-gated only when there's a file to
  quarantine; everything else is Tier-2 (logged, no action needed).
- `_run_footprint_scan()` — the **Digital Footprint agent**, now a **real `run_specialist`
  loop** (`footprint-agent`). The model chains `find_exposure` → (`find_applicable_law`) →
  `draft_optout_requests` and reports honestly. After the loop, this function reads the
  tool outputs out of `result["raw_outputs"]` to update the dashboard footprint counters.
- `run_code_audit(...)` / `run_website_scan(...)` — single-target, **user-triggered agent
  loops** (no longer one-shot — see caveats §10). Each calls `run_specialist`; the model
  drives the tools itself. Results are assembled by `_merge_reports` / `_primary_report`.
- `_merge_reports(result, fallback)` — for **multi-tool** agents (code:
  `scan_code_path` + several `check_dependency`): merges all `raw_outputs` threats into one
  report, picks the worst severity, falls back to a direct tool call if the agent ran no
  tools.
- `_primary_report(result, fallback)` — for **single-tool** agents (website): returns the
  one tool output, else the fallback.
- `_run_code_tool(...)` — the deterministic fallback dispatcher used by `_merge_reports`.
- `_synthesise(...)` — legacy best-effort single Claude call (returns `""` if the API is
  unavailable). Still present, but the primary code/website/footprint paths are now real
  loops rather than `_synthesise` one-shots.

### `state.py` — thread-safe shared memory
- `app_state` — the one dict everything reads/writes (status, threats, resolved, scan_log,
  footprint, stats, vpn/shield flags).
- `_lock` — the `threading.Lock` guarding every access.
- `update(key, value)`, `add_threat(threat)` (dedupes by id; bumps counts),
  `resolve_threat(id, action)` (moves threat to `resolved`), `log(message, level, agent)`
  (capped at 200 entries), `get_state_snapshot()` (JSON-safe trimmed copy for the UI).
- `ws_clients` — the list of connected WebSocket clients (managed by `server.py`).

### `scheduler.py` — autonomy (see §6)
- `start_scheduler` / `_loop`, `start_vpn_agent` / `_vpn_loop`, `_current_ssid`,
  `_trigger`, `_code_watch`.

### `tray.py` — system tray icon
- `make_icon(status)` — draws a coloured shield (green/amber/red/blue) with PIL.
- `build_menu(icon)` — status lines, Open Dashboard, Scan Now, VPN toggle, Quit.
- `_run_scan()` — the menu "Scan Now": POSTs `{"mode":"full"}` to `/api/scan`.
- `watch_state()` — a thread inside the tray that polls `app_state["threat_count"]` every
  5s and recolours the icon (red on threats).
- `run_tray(base_url)` — builds the icon and calls `icon.run()` (blocks).

### `precheck.py` — git pre-push vulnerability gate
A standalone CLI (not part of the running app). Installable as a `pre-push` git hook.
- `run_check(path)` — `scan_code_path` + `_scan_dependencies`; blocks the push if any
  finding is at `PRECHECK_FAIL_ON` severity or worse (default `high`). Override with
  `git push --no-verify`.
- `_scan_dependencies(repo)` — reads `requirements.txt` / `package.json`, checks each via
  `code_tools.check_dependency` (OSV.dev).
- `install_hook(repo)` — writes `.git/hooks/pre-push` pointing at this script.

### `tools/email_tools.py` — email scanning (privacy seam)
- `scan_inbox(count, folder)` — IMAP fetch (auto-detects Gmail/Yahoo/Outlook hosts),
  local analysis, returns summaries only. Falls back to `_scan_outlook` (Microsoft Graph)
  if no IMAP creds.
- `_analyse_email_locally(...)` — the local regex/heuristic brain (scam patterns,
  spoofing, bad URL shapes).
- `check_url_safety(url)` — VirusTotal URL verdict (or local heuristic if no key).

### `tools/file_tools.py` — file scanning + watcher
- `scan_recent_files(hours_back, folder)` — finds risky-extension files modified recently
  (capped at 15), runs heuristics on each.
- `run_local_heuristics(file_path)` — extension-vs-`file`-type mismatch, unsigned-app
  check (`codesign`), suspicious-string scan (files < 5 MB).
- `check_file_virustotal(file_path)` — hashes the file (SHA-256) and queries VirusTotal;
  sends the **hash**, never contents.
- `start_watching()` — `watchdog` observer on `~/Downloads`; on a new risky file it runs
  heuristics, adds a threat to state, and fires a native notification.

### `tools/network_tools.py` — connection monitoring
- `check_active_connections()` — parses `netstat` for ESTABLISHED foreign IPs on
  suspicious ports (`4444, 1337, 31337, 6667, 9001, 9050`).
- `check_ip_reputation(ip)` — AbuseIPDB score; verdict thresholds:
  `>=75 MALICIOUS`, `>=50 SUSPICIOUS`, `<50 CLEAN` (the 50 floor cuts noise — see §10).

### `tools/vpn_tools.py` — Cloudflare WARP wrapper
- `warp_installed()` — cached check for the `warp-cli` binary.
- `vpn_connect()` / `vpn_disconnect()` / `vpn_is_connected()` — shell out to `warp-cli`.
  `vpn_connect` also best-effort enables WARP "Families" mode (`_enable_families_filter`)
  to block adult/malware domains.
- `set_nextdns(dns_id)` — configures NextDNS via `networksetup` (Mac) / `netsh` (Windows).

### `tools/shield_tools.py` — OS-level content filter (NOT a VPN)
- `enable_shield(adult, malware, gaming)` — points DNS at Cloudflare for Families
  (`1.1.1.3 / 1.0.0.3`) and writes a tagged gaming blocklist into `/etc/hosts`. One macOS
  admin password prompt via `osascript ... with administrator privileges`.
- `disable_shield()` — restores DHCP DNS and strips only the tagged block.
- `shield_status()` — reports whether the hosts block / Families DNS are active.

### `tools/footprint_tools.py` — data-broker opt-outs (footprint agent tools)
- `find_exposure(name, email, address)` — identifies which of the 14 known brokers
  (`DATA_BROKERS`) likely hold the identity, **tagging each with its removal `method`**
  (`email` = accepts an emailed opt-out / `form` = web form with human verification). Reads
  the user's PII from `.env` (`YOUR_FULL_NAME` / `SCAN_EMAIL` / `YOUR_ADDRESS`) if not
  passed. Honest note: it does **not** query each broker; it reports the full known list as
  "likely exposed" and lets the agent prioritise.
- `draft_optout_requests(name, email, address)` — generates one removal-request `.txt` per
  broker into `data/opt_out_requests/`, **citing the user's applicable law** (it calls
  `jurisdictions.find_applicable_law()` and `_letter()` writes the law name + deadline into
  each letter).
- `send_removal_plan(to_self=True)` — **Tier-3 capability**: emails a consolidated removal
  plan (every broker link + method tag) to the **user's own inbox** over SMTP using their
  `IMAP_EMAIL` / `IMAP_PASSWORD` (App Password). Auto-derives the SMTP host from the email
  domain (or `SMTP_HOST`). It does **not** blast brokers from fabricated addresses.
- `scan_data_brokers()` / `send_opt_outs(brokers)` — backwards-compatible aliases wrapping
  `find_exposure` / `draft_optout_requests`.
- **Honest boundary:** the agent prepares everything but **does NOT and will not bypass
  CAPTCHA / photo-ID / SMS verification** on `form` brokers — that is illegal and is the
  security boundary. The human finishes the quick verification step using the pre-written
  request and exact link.

### `tools/jurisdictions.py` — privacy "law packs" (see §7)
- `JURISDICTIONS` — the data dict of law packs (`US-CA`, `US-MN`, `US-OTHER`, `EU`, `GB`,
  `IN`, `DEFAULT`).
- `resolve(country, state)` — maps a (country, state) to a jurisdiction code (US states,
  `_EU` membership, GB/IN, else `DEFAULT`).
- `find_applicable_law(jurisdiction="")` — the **footprint agent tool**: returns the law
  pack for a code (or the saved profile), or `{"set": False, …}` if location isn't chosen.
- `get_profile()` / `set_jurisdiction(country, state)` — read/persist the chosen location
  to `data/profile.json` (survives restarts; user-told, never IP-guessed).

### `tools/code_tools.py` — static code audit (SAST-lite)
- `scan_code_snippet(code)` / `scan_code_path(path)` — regex `PATTERNS` over source
  (secrets, `eval`/`exec`, injection, weak crypto, dropper patterns). Returns
  `file:line — excerpt` findings, never whole files. `scan_code_path` now also returns a
  **`dependencies` list** (via `_discover_dependencies`) — the REAL packages parsed from
  `requirements.txt` / `package.json` (name + ecosystem + version), so the code agent calls
  `check_dependency` on actual deps instead of guessing package names.
- `_discover_dependencies(folder)` — reads `requirements.txt` / `package.json`, returns up
  to 30 `{name, ecosystem, version}` entries.
- `check_dependency(name, ecosystem, version)` — queries **OSV.dev** for known CVEs.
- `audit_git_repo(url)` — shallow read-only clone of a public https repo, then
  `scan_code_path`, then deletes the temp dir. **Never executes** the code.

### `tools/web_tools.py` — passive website safety
- `scan_website(url)` — DNS resolve + TLS cert read + one GET for security headers +
  reputation reuse (`check_url_safety`, `check_ip_reputation`) + typosquat heuristics.
  Produces a 0–100 score and a grade (SAFE / CAUTION / DANGEROUS). **Passive only** — no
  probing, port scanning, or payloads (enforced by the module's design).

### `tools/notifier.py` — native notifications
- `notify(title, message, threat_id)` — macOS `osascript`, Windows `plyer`, Linux
  `notify-send`. Best-effort; swallows errors.

### `dashboard/index.html` — the UI
- `API = location.origin + '/api'`, `WS_URL = (wss|ws)://host/ws` — derived from the
  page origin so it works on both HTTP:8080 and HTTPS:8443.
- `poll()` — `fetch('/api/state')` → `render()`, on `setInterval(poll, 8000)`.
- `wsConnect()` — opens `/ws`, re-renders on messages, auto-reconnects after 3s on close.
- Buttons POST to `/api/scan`, `/api/approve`, `/api/protection/{on,off}`,
  `/api/audit/code`, `/api/scan/website`, and read `/api/network`.

---

## 9. The API surface (`server.py`)

| Method | Path | Purpose |
|--------|------|---------|
| GET | `/` | Serve the dashboard HTML |
| GET | `/api/state` | Current app state snapshot (the 8s poll target) |
| POST | `/api/scan` | Start a background scan. Body `{mode}`: `full`/`email`/`files`/`network`/`footprint` |
| POST | `/api/approve` | Tier-3 action. Body `{threat_id, action}`: `quarantine`/`dismiss` |
| POST | `/api/vpn/on` | Connect Cloudflare WARP |
| POST | `/api/vpn/off` | Disconnect WARP |
| POST | `/api/protection/on` | Combined: WARP + Shield (adult/malware/gaming) on |
| POST | `/api/protection/off` | Combined: WARP + Shield off |
| POST | `/api/shield/on` | OS content filter on. Body `{block_adult, block_malware, block_gaming}` |
| POST | `/api/shield/off` | OS content filter off (restore DHCP DNS, strip hosts block) |
| GET | `/api/shield/status` | Whether Shield is active |
| POST | `/api/audit/code` | Code audit. Body `{target_type, value, ecosystem}` — `snippet`/`path`/`dependency`/`repo` |
| POST | `/api/scan/website` | Passive website safety scan. Body `{url}` |
| POST | `/api/footprint/jurisdiction` | Save the user's location → applicable privacy law. Body `{country, state}` |
| POST | `/api/footprint/send` | **Tier-3:** email the consolidated removal plan to the user's own inbox (SMTP) |
| GET | `/api/network` | Live active-connections summary |
| GET | `/api/health` | Liveness check |
| WS | `/ws` | Live dashboard updates (push channel) |

---

## 10. Honest engineering caveats

This section is deliberately blunt. None of it means the project is bad — it means you
should understand what is genuinely doing work versus what is mostly framing, so you make
good decisions and can answer hard questions honestly.

### The File agent: the LLM adds little; the real work is deterministic Python
For files, the value is **not** the LLM. Hashing (`check_file_virustotal`), the VirusTotal
lookup, and the extension/codesign/string heuristics (`run_local_heuristics`) are 100%
deterministic Python. They produce the same verdict with or without Claude. The
`file-agent` wraps them in the `run_specialist` loop, but Claude is essentially just
choosing which tool to call and writing a sentence about the result — it is not detecting
malware itself.

Also be honest about the bar: **macOS already ships XProtect, Gatekeeper, and MRT**, which
silently block known malware at the OS level. CyberOfficer's File agent does **not** beat
Apple at malware detection. Its real, defensible value is (a) **aggregating ~70 AV engines
via VirusTotal** on a file's hash, and (b) **visibility** — surfacing what was downloaded
and what the verdicts were in one dashboard, with a human-approved quarantine. Frame it as
*visibility + multi-engine aggregation*, not *better-than-Apple detection*.

### VirusTotal — credible, but only catches KNOWN malware
VirusTotal is Google-owned and genuinely authoritative. But the way this app uses it is
**hash reputation**: it asks "has this exact file (this exact SHA-256) been seen and
flagged before?" That means:
- A brand-new (zero-day) or freshly-mutated malware file will return `NOT_IN_VT` / `CLEAN`
  even though it is dangerous — VirusTotal has simply never seen that hash.
- It is excellent at catching *known* threats, useless against *unknown* ones.
Treat a CLEAN VirusTotal result as "not known-bad," **not** "proven safe."

### AbuseIPDB — crowd-sourced, noisy: signal not verdict
AbuseIPDB scores come from user reports. Shared cloud/CDN IPs get random low-score reports
all the time. That is exactly why `check_ip_reputation` uses a **`score >= 50` floor**
before calling anything a threat (and `>= 75` for MALICIOUS). Below 50 is treated as clean
on purpose. Read an AbuseIPDB score as *one input*, not a conviction.

### Cloudflare WARP VPN — legitimate, but hygiene not anonymity
WARP is real and good: it's WireGuard-based, run by Cloudflare, free with no data cap, and
genuinely useful on untrusted Wi-Fi (it encrypts your traffic so the coffee-shop network
can't snoop). But be precise about what it is:
- It is **network hygiene**, not anonymity. **Cloudflare itself can see your traffic
  metadata** (it's your exit point). It is not Tor and does not make you anonymous.
- It is a **supporting feature**, not the core of the product. Don't oversell it.
Also note `shield_tools.py` is explicit that Shield is **not** a VPN — Shield filters
*what* you can reach (DNS + hosts), a VPN changes *where you appear to come from*.

### Code Audit, Website Safety, and Footprint are now REAL agent loops (history)
This used to be a caveat that Code Audit and Website Safety were *not* real loops — just a
deterministic scan plus one `_synthesise` Claude call. **That is no longer true, and the
honesty point is now the opposite.** `run_code_audit`, `run_website_scan`, and
`_run_footprint_scan` all call `run_specialist` and let the model drive the tools. So all
**six** agents (email, file, network, code, website, footprint) are genuine multi-step
loops. This was **verify-tested by counting tool calls** — a real loop produces more than
one entry in `raw_outputs` (e.g. the code agent: `scan_code_path` then several
`check_dependency` calls; the footprint agent: `find_exposure` → `find_applicable_law` →
`draft_optout_requests`), whereas the old one-shot path made exactly one call.

Two honest nuances remain, so don't over-claim:
1. **The deterministic tools still do the real detection.** The LLM chooses *which* tool to
   run and writes the verdict; the regex/heuristics/OSV/VirusTotal/TLS checks are what
   actually find issues. The loop also keeps a **deterministic fallback**: `_merge_reports`
   / `_primary_report` fall back to a direct tool call (`_run_code_tool` / `scan_website`)
   if the agent somehow ran no tools, so the report is **always** computed locally and
   never depends on the model behaving.
2. **`_synthesise` still exists** as a legacy single-shot helper, but it is no longer the
   primary path for these three.

### The Footprint agent prepares, but the human finishes verification (by design)
The footprint agent autonomously: finds exposure, looks up the applicable law, and drafts
law-citing removal letters; and on **Tier-3 approval** it emails the plan to the user's own
inbox (`send_removal_plan`). It deliberately **does NOT and will not bypass CAPTCHA, photo
ID, or SMS verification** on `form` brokers. That is not a missing feature — it is illegal
to defeat those checks and it is exactly the **security boundary** that keeps CyberOfficer
defensive. The agent prepares everything (exact link + pre-written request) so the human
completes the quick verification step in seconds; it never pretends to fully auto-remove.

---

## 11. Maintenance & troubleshooting

### How to run

```bash
/opt/anaconda3/bin/python3 main.py
```

Use the **Anaconda** Python (`/opt/anaconda3/bin/python3`) — that is the interpreter that
has the dependencies installed (fastapi, uvicorn, anthropic, pystray, pillow, watchdog,
requests). If you run plain `python3` and get `ModuleNotFoundError`, you're on the wrong
interpreter. Either use the full Anaconda path or `pip install -r requirements.txt` into
whatever Python you intend to use.

### The stale-process-on-8443 gotcha

If the server won't start, or the dashboard shows old data / "address already in use," an
**old CyberOfficer process is still holding the port**. uvicorn binds 8443 (or 8080), and
a second instance can't reuse it. Find and kill the stale process:

```bash
lsof -i :8443        # (or :8080)  → note the PID
kill <PID>           # or:  pkill -f "main.py"
```

Then start again. This is the single most common "why won't it run" issue.

### The model

```python
MODEL = os.getenv("CLAUDE_MODEL", "claude-sonnet-4-6")
```

The default model is **`claude-sonnet-4-6`** (the old `claude-sonnet-4-20250514` is EOL
2026-06-15). To switch models without touching code, set `CLAUDE_MODEL` in `.env`.

### Environment variables that matter

| Variable | Used by | Effect |
|----------|---------|--------|
| `ANTHROPIC_API_KEY` | orchestrator | **Required.** No key → agents skip, `_synthesise` returns "". |
| `CLAUDE_MODEL` | orchestrator | Override the model (default `claude-sonnet-4-6`). |
| `VIRUSTOTAL_API_KEY` | file/email tools | File-hash + URL reputation. Without it, those checks are skipped/heuristic-only. |
| `ABUSEIPDB_API_KEY` | network tools | IP reputation scores. Without it, IPs are reported as clean. |
| `IMAP_EMAIL` / `IMAP_PASSWORD` (+ `IMAP_HOST`/`IMAP_PORT`) | email tools | IMAP inbox scanning. Gmail needs an App Password. |
| `AZURE_CLIENT_ID` / `AZURE_TENANT_ID` | email tools | Outlook/Graph fallback if no IMAP creds. |
| `SCAN_INTERVAL_HOURS` | scheduler | Hours between autonomous full sweeps (default 6). |
| `TRUSTED_NETWORKS` | vpn agent | Comma-separated Wi-Fi SSIDs where VPN auto-disconnects. Empty → VPN always on. |
| `CODE_SCAN_PATH` | scheduler | Folder to auto-audit on each sweep. Unset → code watch skipped. |
| `PRECHECK_FAIL_ON` | precheck.py | Severity that blocks a `git push` (default `high`). |
| `YOUR_FULL_NAME` / `SCAN_EMAIL` / `YOUR_ADDRESS` | footprint tools | Identity used in `find_exposure` + generated opt-out letters; footprint scan needs at least name or email. |
| `IMAP_EMAIL` / `IMAP_PASSWORD` (+ `SMTP_HOST`) | footprint `send_removal_plan` | SMTP creds to email the removal plan to your own inbox. Host auto-derived for Gmail/Yahoo/Outlook; set `SMTP_HOST` otherwise. |
| `data/profile.json` (set via dashboard, not `.env`) | jurisdictions | Persists the chosen country/state → applicable privacy law. Written by `POST /api/footprint/jurisdiction`. |

**`.env` formatting:** no quotes, no spaces around `=`. `ANTHROPIC_API_KEY=sk-ant-...`
(correct), not `ANTHROPIC_API_KEY = "sk-ant-..."` (causes 401s).

### How to add a new TOOL (to an existing agent)

1. Write a plain function in the right `tools/*.py`. It must process raw data **locally**
   and return a **summary dict** (keep the privacy seam). Include `threats` or `findings`
   keys if it can find something, so `_normalize_threat` can pick them up.
2. Add its JSON schema to that agent's `*_TOOLS` list in `orchestrator.py` (name,
   description, `input_schema`).
3. Add a dispatch line in that agent's `*_tool_runner` mapping the tool name to your
   function.
4. That's it — the `run_specialist` loop will offer the tool to Claude automatically.

### How to add a new AGENT (a new specialist)

1. In `orchestrator.py`, define `NEWAGENT_SYSTEM` (a focused system prompt) and
   `NEWAGENT_TOOLS` (2–4 tool schemas — keep it small).
2. Write a `newagent_tool_runner(name, inputs)` that dispatches to real tool functions.
3. In `run_scan`, append a `run_specialist(...)` call for your agent under the right
   `mode` condition so it joins the `asyncio.gather` parallel batch.
4. Add the agent's name to the `category_map` in `_normalize_threat` so its threats get a
   sensible category.
5. (Optional) If it's user-triggered like Code/Website/Footprint, add a `run_*` entry
   point that calls `run_specialist` (a **real loop**, not a one-shot), then assemble its
   tool outputs with `_merge_reports` (multi-tool) or `_primary_report` (single-tool) and
   wire a `server.py` endpoint — instead of putting it in the parallel `run_scan` batch.

Keep the rules: **focused prompt, few tools, summaries only to Claude, never let a tool
import the server/tray/orchestrator.** And if your agent cites external facts that vary by
context (like the footprint agent cites privacy law), prefer the **data-driven pattern**
from §7: keep the facts in a plain data module and give the agent a lookup tool, so adding
cases never means editing the agent.
