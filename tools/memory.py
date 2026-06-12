"""
Memory — shared long-term memory for ALL agents (the "learns over time" brain).

Each fact is ENCRYPTED at rest (via vault) — only a short plaintext keyword line is
kept so we can search. Backed by SQLite now (zero setup); the interface is small on
purpose so it can be swapped to PostgreSQL + pgvector for the company phase without
touching any agent.

Every agent gets two tools automatically (injected in run_specialist):
  remember(fact, tags) — save something for next time
  recall(query)        — look up what we learned before
"""
import sqlite3, datetime
from pathlib import Path
from tools import vault
from tools.paths import data_path

DB = data_path("memory.db")


def _conn():
    DB.parent.mkdir(parents=True, exist_ok=True)
    c = sqlite3.connect(str(DB))
    c.execute("""CREATE TABLE IF NOT EXISTS memory (
                   id INTEGER PRIMARY KEY AUTOINCREMENT,
                   ts TEXT, agent TEXT, keywords TEXT, fact_enc BLOB)""")
    # Migration (safe on every start): add memory TYPE + NAMESPACE columns if missing.
    #   mtype     — semantic (facts) | episodic (events) | procedural (rules)
    #   namespace — scope for recall (e.g. an agent, a category) so memory can be partitioned
    for col, default in (("mtype", "semantic"), ("namespace", "global")):
        try:
            c.execute(f"ALTER TABLE memory ADD COLUMN {col} TEXT DEFAULT '{default}'")
        except Exception:
            pass   # column already exists
    return c


def remember(fact: str, tags: str = "", agent: str = "agent",
             mtype: str = "semantic", namespace: str = "global") -> dict:
    """
    Save a fact to encrypted long-term memory.
      mtype     — semantic (a fact) | episodic (something that happened) | procedural (a rule)
      namespace — a scope for later filtered recall (e.g. an agent name or a category)
    """
    if not fact or not fact.strip():
        return {"ok": False, "message": "nothing to remember"}
    keywords = (tags + " " + fact).lower()[:300]          # plaintext, for search
    enc = vault.encrypt_bytes(fact.encode())              # the fact itself, encrypted
    c = _conn()
    c.execute("INSERT INTO memory (ts, agent, keywords, fact_enc, mtype, namespace) "
              "VALUES (?,?,?,?,?,?)",
              (datetime.datetime.now().isoformat(), agent, keywords, enc, mtype, namespace))
    c.commit(); c.close()
    return {"ok": True, "message": f"remembered ({mtype})"}


def recall(query: str = "", limit: int = 5, mtype: str = "", namespace: str = "") -> dict:
    """
    Recall facts from past runs relevant to a topic (or the most recent ones), optionally
    filtered by memory TYPE (semantic/episodic/procedural) or NAMESPACE.
    """
    where, params = [], []
    if query:
        where.append("keywords LIKE ?"); params.append("%" + query.lower() + "%")
    if mtype:
        where.append("mtype = ?"); params.append(mtype)
    if namespace:
        where.append("namespace = ?"); params.append(namespace)
    sql = "SELECT ts, agent, fact_enc, mtype FROM memory"
    if where:
        sql += " WHERE " + " AND ".join(where)
    sql += " ORDER BY id DESC LIMIT ?"; params.append(limit)

    c = _conn()
    rows = c.execute(sql, params).fetchall()
    c.close()
    facts = []
    for ts, agent, enc, mt in rows:
        try:
            facts.append({"when": ts[:10], "agent": agent, "type": mt,
                          "fact": vault.decrypt_bytes(enc).decode()})
        except Exception:
            pass
    return {"count": len(facts), "memories": facts,
            "summary": (f"Recalled {len(facts)} memory item(s)." if facts else "No relevant memory yet.")}


def stats() -> dict:
    c = _conn()
    n = c.execute("SELECT COUNT(*) FROM memory").fetchone()[0]
    c.close()
    return {"total_memories": n}


# ── Foundational knowledge seeded into memory at startup ────────────────────────
# The OSI model + core defensive principles are written into the SAME store the
# agents recall() from — so the knowledge isn't only in the prompt, it's a
# persistent foundation every agent can look up, and BUILD ON. As agents call
# remember() with new lessons, those stack on top of this baseline over time.
SEED_VERSION = "osi-knowledge-seed-v1"

KNOWLEDGE_SEED = [
    ("OSI L7 Application layer — protocols HTTP, FTP, SMTP, POP3, IMAP, Telnet, DNS, DHCP, SNMP. "
     "Where end-user software lives. Threats: phishing, malicious downloads, malicious URLs, and "
     "PLAINTEXT protocols (FTP/Telnet/HTTP/POP3/IMAP without TLS) whose credentials are sniffable. "
     "Also check DNS points at a secure/encrypted resolver.", "osi layer7 application dns phishing"),
    ("OSI L6 Presentation layer — SSL, TLS, encryption, encoding, PKI/certificates. Threats: weak or "
     "expired TLS, obsolete TLS 1.0/1.1 (BEAST/POODLE), downgrade attacks, unencrypted data at rest. "
     "Verify TLS 1.3 available, FileVault/disk encryption ON.", "osi layer6 presentation tls ssl encryption"),
    ("OSI L5 Session layer — RPC, NetBIOS, SMB, RDP, VNC, NFS; authentication & authorization. Threats: "
     "exposed remote-session services (SMB=EternalBlue/ransomware, RDP brute-force, VNC weak auth), "
     "session hijacking. These must be off the open network or restricted to localhost/VPN.",
     "osi layer5 session smb rdp netbios rpc"),
    ("OSI L4 Transport layer — TCP, UDP, ports. Threats: open/exposed ports, port scanning, SYN/UDP "
     "floods. Defense: firewall + stealth mode so the machine is invisible to scanners.",
     "osi layer4 transport tcp udp ports"),
    ("OSI L3 Network layer — IP, ICMP, IPsec, routing. Threats: connections to malicious IPs, IP "
     "spoofing, C2 beaconing. The VPN boundary lives here (hides your IP). Check IP reputation.",
     "osi layer3 network ip vpn routing"),
    ("OSI L2 Data Link layer — Ethernet, ARP, MAC. Threats: ARP spoofing (attacker becomes your "
     "gateway → MITM), rogue devices on the LAN.", "osi layer2 datalink arp mac"),
    ("OSI L1 Physical layer — Wi-Fi, cabling, USB. Threats: untrusted/public Wi-Fi eavesdropping, "
     "rogue access points, physical access/theft (mitigated by disk encryption).",
     "osi layer1 physical wifi usb"),
    ("Cross-layer reasoning: real attacks chain across layers. Example kill-chain — untrusted L1 Wi-Fi "
     "→ L2 ARP spoof → L3 DNS hijack → L6 TLS downgrade → L5 session decrypted. Always locate a finding "
     "at its layer and ask what it enables one layer up or down.", "osi cross-layer attack chain kill-chain"),
    ("Hard safety rule (Tier-3): every agent may LOOK, REASON and PROPOSE a fix, but NEVER apply a "
     "system change on its own. Quarantine, delete, config change, IP block all wait for the user's "
     "explicit approval click. This is the line between an assistant and an autonomous weapon.",
     "tier3 approval safety boundary remediation"),
]


def seed_knowledge() -> dict:
    """
    Write the OSI model + core defensive principles into memory ONCE (idempotent).
    Safe to call on every startup — it checks a version marker first and skips if
    already seeded. Agents recall() these like any other learned fact.
    """
    c = _conn()
    already = c.execute("SELECT 1 FROM memory WHERE keywords LIKE ? LIMIT 1",
                        ("%" + SEED_VERSION + "%",)).fetchone()
    c.close()
    if already:
        return {"ok": True, "seeded": 0, "message": "knowledge already in memory"}
    n = 0
    for fact, tags in KNOWLEDGE_SEED:
        # The Tier-3 safety rule is a RULE (procedural); the OSI facts are facts (semantic).
        mt = "procedural" if "tier3" in tags else "semantic"
        remember(fact, tags=f"{tags} {SEED_VERSION}", agent="knowledge-seed",
                 mtype=mt, namespace="knowledge")
        n += 1
    return {"ok": True, "seeded": n, "message": f"seeded {n} foundational knowledge facts"}
