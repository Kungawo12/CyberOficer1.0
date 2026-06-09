"""
Shield Tools — OS-level content & threat filtering. NO application install.

What this IS:
  A DNS + hosts-file content filter that blocks adult sites, malware/phishing
  domains, and gaming sites for EVERY browser and app on the machine. CROSS-PLATFORM:
  the per-OS mechanism (networksetup vs netsh, /etc/hosts vs Windows hosts, osascript
  vs UAC) lives in oslayer; this file only decides the POLICY (what to block). One
  permission prompt to apply (changing DNS / hosts is a protected action).

What this is NOT:
  A VPN. It does NOT hide or change your IP address — that requires a remote
  exit server (Cloudflare WARP or a VPS). Shield filters WHAT you can reach;
  a VPN changes WHERE you appear to come from. They are different jobs.

Mechanism (handled by oslayer.current()):
  - Adult (+18) + malware  -> Cloudflare for Families DNS 1.1.1.3 / 1.0.0.3
                              (free, no account, encrypted upstream, dynamic).
  - Gaming                 -> curated domain blocklist written to the hosts file.
  All changes are tagged and fully reversible (disable_shield restores DHCP DNS
  and removes only our tagged block).
"""
from oslayer import current
from oslayer.base import SHIELD_TAG_START as TAG_START, SHIELD_TAG_END as TAG_END

CLOUDFLARE_FAMILIES = ["1.1.1.3", "1.0.0.3"]   # malware + adult content

# Curated gaming / game-portal domains (base domains; www. variants added too).
GAMING_DOMAINS = [
    "roblox.com","epicgames.com","store.epicgames.com","fortnite.com",
    "steampowered.com","store.steampowered.com","steamcommunity.com",
    "minecraft.net","mojang.com","ea.com","origin.com","riotgames.com",
    "leagueoflegends.com","valorant.com","battle.net","blizzard.com",
    "activision.com","callofduty.com","playstation.com","store.playstation.com",
    "xbox.com","nintendo.com","twitch.tv","gog.com","ubisoft.com",
    "ubisoftconnect.com","rockstargames.com","supercell.com","king.com",
    "pubg.com","garena.com","hoyoverse.com","mihoyo.com","genshin.hoyoverse.com",
    "miniclip.com","poki.com","crazygames.com","addictinggames.com",
    "kongregate.com","y8.com","friv.com","coolmathgames.com","armorgames.com",
    "newgrounds.com","agar.io","slither.io","roblox.cdn.com","epicgames.dev",
    "nexusmods.com","curseforge.com","itch.io","gamejolt.com","ign.com",
    "gamespot.com","twitchcdn.net","discord.gg",
]


def _build_block(block_gaming: bool, extra_domains: list = None) -> str:
    """POLICY: build the tagged hosts block (which domains to null-route). OS-agnostic
    string work — the adapter writes it to the right hosts file for the platform."""
    domains = []
    if block_gaming:
        domains += GAMING_DOMAINS
    if extra_domains:
        domains += extra_domains
    if not domains:
        return ""
    lines = [TAG_START]
    seen = set()
    for d in domains:
        d = d.strip().lower().lstrip(".")
        if not d or d in seen:
            continue
        seen.add(d)
        lines.append(f"0.0.0.0 {d}")
        if not d.startswith("www."):
            lines.append(f"0.0.0.0 www.{d}")
    lines.append(TAG_END)
    return "\n".join(lines) + "\n"


def enable_shield(block_adult: bool = True, block_malware: bool = True,
                  block_gaming: bool = True) -> dict:
    """Turn Shield ON. One OS permission prompt applies DNS + hosts changes.
    Works on any OS whose adapter reports hosts_block capability (macOS, Windows)."""
    os_ = current()
    if not os_.capabilities().get("hosts_block"):
        return {"ok": False, "message": f"Shield not supported on {os_.pretty} yet"}

    dns = CLOUDFLARE_FAMILIES if (block_adult or block_malware) else None
    res = os_.apply_filter(dns, _build_block(block_gaming))
    if res.get("ok"):
        res["categories"] = [c for c, on in [("adult", block_adult), ("malware", block_malware),
                                              ("gaming", block_gaming)] if on]
        res["dns"] = CLOUDFLARE_FAMILIES if dns else "unchanged"
    return res


def disable_shield() -> dict:
    """Turn Shield OFF. Restores automatic (DHCP) DNS and removes our hosts block."""
    os_ = current()
    if not os_.capabilities().get("hosts_block"):
        return {"ok": False, "message": f"Shield not supported on {os_.pretty} yet"}
    return os_.clear_filter()


def shield_status() -> dict:
    """Report whether Shield is currently active (no permission prompt needed)."""
    st = current().filter_status(CLOUDFLARE_FAMILIES, TAG_START)
    return {
        "active":         st.get("active", False),
        "gaming_block":   st.get("hosts_block", False),
        "dns_filter":     st.get("dns_filter", False),
        "gaming_domains": len(GAMING_DOMAINS),
    }
