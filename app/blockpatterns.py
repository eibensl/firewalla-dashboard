# BLOCKED INTERNAL TRAFFIC PATTERNS (owner, 27 Nov 2026, D-1104; to-do #19).
# Blocked tries between your clients that say nothing about your rules: a
# client trying an address no client has, or software sweeping a network
# (two PCs' printer search software), each made a new row in
# New Connections. They are collected here as patterns instead:
#   search    one source tries BP_SEARCH_ADDRESSES or more addresses on one port
#   portscan  one source tries BP_PORTSCAN_PORTS or more ports on one address
#   stale     clients keep trying one address no client has, on one port
#             (something remembers a device at an old address)
# A search or stale address then covers its sources' Firewalla groups on
# its port (D-1106): another client of the group searching on the port, or
# trying any other address no client has on it, joins the same pattern.
# Only a try that can't hide a real need is collected (policy.py,
# bp_candidate): the router blocked it, nothing was sent, and either no
# client has the address, it is Firewalla's own gear, or your rules block
# the pair too. Anything the router allowed, anything your rules allow but
# the router blocked, anything that sent data, and the same source on a new
# port still go to New Connections.
# Each pattern has one status:
#   new         found, waiting for you (menu *, Needs You)
#   watching    you acknowledged it: collected quietly
#   monitoring  Resolved - Monitor: you think you stopped it; watched for new tries
#   failed      a try came while monitoring (or after it was resolved): red,
#               Needs You, the menu * and an email (Blocked Pattern Fix Failed)
#   watching    shown on the page as Acknowledged
#   resolved    BP_RESOLVE_SECONDS of monitoring with no try; kept BP_RESOLVED_KEEP
#   dismissed   never alerts again; its tries are still collected and counted.
#               Delete takes it off the page: the tries seen so far are
#               dropped quietly, and a later try makes it a new pattern.
# Back to Needs You (owner, 27 Nov 2026) makes any of them New again.
# Claude is asked what it believes each new pattern is, by itself, with the
# hourly check (at most BP_CLAUDE_PER_HOUR an hour); Ask Claude on a pattern
# carries on that conversation.
# Kept in blocked_patterns.json; state["blocked_patterns"] is the summary the
# menu, Needs You and the alert emails read.

import json
import os
import threading
import time

import requests
from fastapi import Body

from core import DATA_DIR, natural_key, Fields, app, policy_read_json, state
from access import access_is_gear
from policy import LOCAL_PORT_SERVICES, local_no_client, policy_data

BP_FILE = os.environ.get("FIREWALLA_BLOCKED_PATTERNS_FILE", os.path.join(DATA_DIR, "blocked_patterns.json"))
BP_SEARCH_ADDRESSES = 5
BP_PORTSCAN_PORTS = 5
BP_STALE_TRIES = 3
BP_RESOLVE_SECONDS = 7 * 86400
BP_RESOLVED_KEEP = 30 * 86400
BP_CLAUDE_PER_HOUR = 6
BP_HISTORY_KEPT = 30
BP_DELETED_KEEP = 8 * 86400   # longer than the 7 days of tries New Connections reads
BP_KIND_WORDS = {"search": "Search", "portscan": "Port Scan", "stale": "Stale Address"}
BP_IDENTIFY = ("What do you believe is making these blocked tries: which software or device on the source, and why? "
               "Then what can I do about it, if anything?")
bp_lock = threading.Lock()


def bp_load():
    st = policy_read_json(BP_FILE) or {}
    st.setdefault("patterns", {})
    st.setdefault("asked", [])
    st.setdefault("deleted", {})   # card key -> when its pattern was deleted (see bp_absorb)
    return st


def bp_save(st):
    temporary = BP_FILE + ".tmp"
    with open(temporary, "w", encoding="utf-8") as handle:
        json.dump(st, handle)
    os.replace(temporary, BP_FILE)


def bp_note(p, now, text):
    p["history"] = (p.get("history") or []) + [{"at": now, "text": text}]
    p["history"] = p["history"][-BP_HISTORY_KEPT:]


def bp_groups():
    """Each client's Firewalla group: {MAC: (group id, group name)}."""
    out = {}
    for g in (state.get("groups") or {}).get("groups") or []:
        for m in g.get("members") or []:
            out[str(m).upper()] = (str(g.get("id")), g.get("name") or "")
    return out


def bp_takes(p, c, groups, wide):
    """Does pattern p collect card c (one source → one address on one port)?
    wide: also by the pattern's scope (owner, 27 Nov 2026, D-1106): a
    Search or Stale Address pattern covers the Firewalla groups of its
    sources on its port, so another client of the group searching on the
    port, or trying another address no client has on it, is the same
    pattern. A source in no group is covered on its own."""
    src, dst = c["src"]["mac"], c["dst"]["mac"]
    in_scope = wide and (groups.get(str(src).upper()) or (None,))[0] in (p.get("groups") or [])
    if p["kind"] == "search":
        return p["port_key"] == c["port_key"] and (p["src"] == src or in_scope)
    if p["kind"] == "portscan":
        return p["src"] == src and p["dst"] == dst
    return p["port_key"] == c["port_key"] and (p["dst"] == dst or (in_scope and local_no_client(dst)))


def bp_scope(p, groups):
    """The Firewalla groups a Search or Stale Address pattern covers: its sources' groups."""
    if p["kind"] == "portscan":
        p["groups"], p["group_names"] = [], []
        return
    found = {groups[str(r["src"]).upper()] for r in p["cards"].values() if str(r["src"]).upper() in groups}
    if found or not p.get("groups"):   # (kept when its connections have all left it)
        p["groups"], p["group_names"] = sorted((g for g, _ in found), key=natural_key), sorted((n for _, n in found), key=natural_key)


def bp_add_card(p, c, now):
    """Count a card's tries on its pattern. The 7-day window the cards come
    from slides, so a card's count can drop: only rises are added to its
    total (tries ever collected)."""
    rec = p["cards"].setdefault(c["key"], {"src": c["src"]["mac"], "src_name": c["src"]["name"], "dst": c["dst"]["mac"],
                                           "dst_name": c["dst"]["name"], "port": c["port"], "cur": 0, "total": 0,
                                           "first": c["first_seen"], "last": 0, "added": now})
    cur = c["blocked_flows"] or 0
    if rec["last"] and (c["first_seen"] or 0) > rec["last"]:
        # Every try now on record is newer than the last one counted: the old
        # ones have left the 7 days, so all of these are new (28 Nov 2026: only
        # a rise over the last count was added, so the same tries coming back
        # after a week added nothing and a failed fix went unnoticed).
        rec["total"] += cur
    elif cur > rec["cur"]:
        rec["total"] += cur - rec["cur"]
    rec["cur"] = cur
    rec["last"] = max(rec["last"] or 0, c["last_seen"] or 0)
    rec["src_name"], rec["dst_name"] = c["src"]["name"], c["dst"]["name"]
    rec["gear"] = access_is_gear({"mac": str(c["dst"]["mac"]).upper()})
    rec["nobody"] = local_no_client(c["dst"]["mac"])


def bp_tries(p):
    return sum(r["total"] for r in p["cards"].values())


def bp_new(st, kind, cards, now):
    c0 = cards[0]
    pid = {"search": f"search|{c0['src']['mac']}|{c0['port_key']}", "portscan": f"portscan|{c0['src']['mac']}|{c0['dst']['mac']}",
           "stale": f"stale|{c0['dst']['mac']}|{c0['port_key']}"}[kind]
    p = st["patterns"][pid] = {"id": pid, "kind": kind, "src": c0["src"]["mac"] if kind != "stale" else None,
                               "dst": c0["dst"]["mac"] if kind != "search" else None, "port_key": c0["port_key"] if kind != "portscan" else None,
                               "port": c0["port"], "status": "new", "created": now, "status_at": now, "cards": {}, "history": [],
                               "claude_asked": None}
    for c in cards:
        bp_add_card(p, c, now)
    bp_scope(p, bp_groups())
    bp_note(p, now, f"Found: {bp_title(p)}.")
    return p


def bp_title(p):
    cards = list(p["cards"].values())
    if not cards:   # every connection left it (bp_absorb): the name it last had
        return p.get("last_title") or BP_KIND_WORDS[p["kind"]]
    who = sorted({r["src_name"] for r in cards}, key=natural_key)
    names = f"{', '.join(who[:3])}{' …' if len(who) > 3 else ''}"
    if p["kind"] == "search":
        n = len({r["dst"] for r in cards})
        return f"{names} tried {n} addresses · {p['port']}"
    if p["kind"] == "portscan":
        n = len({r["port"] for r in cards})
        return f"{cards[0]['src_name']} tried {n} ports on {cards[0]['dst_name']}"
    n = len({r["dst"] for r in cards})
    return f"{names} → {p['dst'] if n == 1 else str(n) + ' addresses'} (no client) · {p['port']}"


def bp_absorb(cards, now=None, elsewhere=()):
    """From policy_build: the blocked tries that could be a pattern (cards
    with no decision, bp_candidate). Collects the ones a pattern takes or
    that form a new one; returns the keys of the others, which go on to New
    Connections as before. elsewhere: the keys of every other connection
    with traffic (shown in New Connections, Violations or Decided): a
    pattern lets go of any of them it held, so no connection is on both
    pages (one that has since been allowed, sent data, or that your rules
    now allow). Updates every pattern's status and the summary."""
    now = now or time.time()
    left = {c["key"]: c for c in cards}
    elsewhere = set(elsewhere)
    with bp_lock:
        st = bp_load()
        pats = st["patterns"]
        for p in pats.values():
            gone = [k for k in p["cards"] if k in elsewhere]
            for k in gone:
                del p["cards"][k]
            if gone:
                bp_note(p, now, f"{len(gone)} connection{'s' if len(gone) != 1 else ''} left it for New Connections: no longer only blocked tries.")
        # A deleted pattern's tries (Dismissed › Delete, owner 27 Nov 2026):
        # the ones already seen are dropped quietly, so the pattern doesn't
        # come straight back from them; a try after the delete makes it a
        # new pattern again.
        st["deleted"] = {k: at for k, at in st["deleted"].items() if now - at < BP_DELETED_KEEP}
        for k, at in list(st["deleted"].items()):
            c = left.get(k)
            if c and (c["last_seen"] or 0) <= at:
                del left[k]
            elif c:
                del st["deleted"][k]
        # What a pattern already collects: its own sources and addresses
        # first, then by its scope (the rest of its sources' groups).
        groups = bp_groups()
        taken = {}   # connection -> the pattern that took it in this build
        for p in pats.values():
            bp_scope(p, groups)
        for c in list(left.values()):
            p = next((p for wide in (False, True) for kind in ("search", "portscan", "stale") for p in pats.values()
                      if p["kind"] == kind and bp_takes(p, c, groups, wide)), None)
            if p:
                bp_add_card(p, c, now)
                taken[c["key"]] = p["id"]
                del left[c["key"]]
        # New patterns: a search first (a sweep of empty addresses is one
        # search, not a stale address each), then a port scan, then a stale address.
        found = []

        def group(key, only=lambda c: True):
            g = {}
            for c in left.values():
                if only(c):
                    g.setdefault(key(c), []).append(c)
            return g
        for cs in group(lambda c: (c["src"]["mac"], c["port_key"])).values():
            if len({c["dst"]["mac"] for c in cs}) >= BP_SEARCH_ADDRESSES:
                found.append(bp_new(st, "search", cs, now))
                for c in cs:
                    left.pop(c["key"], None)
        for cs in group(lambda c: (c["src"]["mac"], c["dst"]["mac"])).values():
            if len({c["port_key"] for c in cs}) >= BP_PORTSCAN_PORTS:
                found.append(bp_new(st, "portscan", cs, now))
                for c in cs:
                    left.pop(c["key"], None)
        for cs in group(lambda c: (c["dst"]["mac"], c["port_key"]), lambda c: local_no_client(c["dst"]["mac"])).values():
            if sum(c["blocked_flows"] or 0 for c in cs) >= BP_STALE_TRIES:
                found.append(bp_new(st, "stale", cs, now))
                for c in cs:
                    left.pop(c["key"], None)
        # One place per connection (D-1107; 28 Nov 2026: a pattern kept a
        # connection it no longer takes, say after its client changed group,
        # while New Connections showed it too, and a Stale Address connection
        # a Search later took sat in both patterns, counted twice).
        for p in found:
            taken.update({k: p["id"] for k in p["cards"]})
        for p in pats.values():
            out = [k for k in p["cards"] if k in left or taken.get(k, p["id"]) != p["id"]]
            for k in out:
                del p["cards"][k]
            if out:
                bp_note(p, now, f"{len(out)} connection{'s' if len(out) != 1 else ''} left it: shown on New Connections or under another pattern.")
        bp_statuses(st, now)
        ask = bp_claude_due(st, now)
        bp_save(st)
        bp_summary(st, now)
    for pid in ask:
        bp_ask_claude(pid)
    return list(left)


def bp_statuses(st, now):
    """Monitoring: a new try is a failed fix; a week without one is
    resolved. A resolved pattern that comes back is a failed fix too."""
    for pid, p in list(st["patterns"].items()):
        p["last_title"] = bp_title(p)
        p["tries"] = bp_tries(p)
        p["last_seen"] = max((r["last"] or 0 for r in p["cards"].values()), default=0)
        p["first_seen"] = min((r["first"] or now for r in p["cards"].values()), default=now)
        mon = p.get("monitor")
        if p["status"] in ("monitoring", "resolved") and mon:
            p["since_fix"] = max(0, p["tries"] - mon["base"])
            if p["since_fix"] and p["last_seen"] > mon["since"]:
                came_back = p["status"] == "resolved"
                p.update(status="failed", status_at=now, failed_at=now)
                bp_note(p, now, "It came back after it was resolved." if came_back
                        else f"Fix failed: {p['since_fix']} new tr{'y' if p['since_fix'] == 1 else 'ies'} since your fix.")
            elif p["status"] == "monitoring" and now - mon["since"] >= BP_RESOLVE_SECONDS:
                p.update(status="resolved", status_at=now, resolved_at=now)
                bp_note(p, now, "Resolved: no tries in 7 days of monitoring.")
        elif p["status"] == "failed" and mon:
            p["since_fix"] = max(0, p["tries"] - mon["base"])
        if p["status"] == "resolved" and now - (p.get("resolved_at") or now) > BP_RESOLVED_KEEP:
            del st["patterns"][pid]


def bp_claude_due(st, now):
    """New patterns Claude hasn't been asked about yet, within the hourly cap."""
    st["asked"] = [t for t in st["asked"] if now - t < 3600]
    due = []
    for p in sorted(st["patterns"].values(), key=lambda p: p["created"]):
        if p.get("claude_asked") or p["status"] == "dismissed":
            continue
        if len(st["asked"]) >= BP_CLAUDE_PER_HOUR:
            break
        p["claude_asked"] = now
        st["asked"].append(now)
        due.append(p["id"])
    return due


def bp_claude_again(pid):
    """The ask didn't go (no key, the daily limit, an error): the pattern
    counts as not asked, so it is tried again, within the hourly cap (28 Nov
    2026: it was marked as asked before the ask, and never tried again)."""
    with bp_lock:
        st = bp_load()
        p = st["patterns"].get(pid)
        if p and p.pop("claude_asked", None):
            bp_save(st)


def bp_ask_claude(pid):
    """Queue the pattern's own question for the hourly check (D-1104: the
    owner wants Claude to say by itself what each pattern is)."""
    try:
        from assistant import api_questions_ask   # (assistant.py is further down the import order)
        r = api_questions_ask({"kind": "blockpattern", "ref": pid, "text": BP_IDENTIFY})
        if not r.get("ok"):
            print("Blocked patterns: Claude not asked about", pid, r.get("error"))
            bp_claude_again(pid)
    except Exception as exc:
        print("Blocked patterns: Claude not asked about", pid, exc)
        bp_claude_again(pid)


def bp_summary(st, now):
    ps = list(st["patterns"].values())
    by = lambda s: [p for p in ps if p["status"] == s]
    failed = by("failed")
    state["blocked_patterns"] = {
        "open": len(by("new")) + len(failed), "new": len(by("new")), "failed": len(failed),
        "monitoring": len(by("monitoring")), "watching": len(by("watching")), "total": len(ps),
        "newest_at": max([p["created"] for p in by("new")] + [p.get("failed_at") or 0 for p in failed] or [0]),
        "failed_list": [{"id": p["id"], "title": bp_title(p), "failed_at": p.get("failed_at"), "since_fix": p.get("since_fix") or 0,
                         "fix_at": (p.get("monitor") or {}).get("since"), "last_seen": p["last_seen"]} for p in failed],
        "updated_at": now,
    }


def bp_hint(p):
    """What the owner can do, by kind (D-1104)."""
    if p["kind"] == "stale":
        return ("Something on the source remembers a device at this address. Remove or rediscover the old device in the app that "
                "remembers it (for example Alexa or Kasa), or give the device its old address back with a reservation.")
    if p["kind"] == "portscan":
        return ("One client trying many ports on one address is a port scan. Unless you know the software doing it, find out what on the "
                "source is scanning: it may be unwanted.")
    return ("Software on the source is searching the network for devices, such as a printer finder. If you know the software, tell it the "
            "device's address so it stops searching, or uninstall it if unused. If you don't recognise it, find out what it is.")


def bp_covers(p):
    """What the pattern collects, in one line (D-1106)."""
    who = ", ".join(p.get("group_names") or []) or ", ".join(sorted({r["src_name"] for r in p["cards"].values()})) + " only"
    if p["kind"] == "portscan":
        return f"{who} · any port on {p['dst']}"
    return f"{who} · {p['port']} · {'any address no client has' if p['kind'] == 'stale' else 'any address'}"


def bp_view(p):
    cards = sorted(p["cards"].values(), key=lambda r: -(r["last"] or 0))
    shown = [r for r in cards if not r.get("gear")]
    gear = [r for r in cards if r.get("gear")]
    sources = sorted({(r["src"], r["src_name"]) for r in cards}, key=lambda x: natural_key(x[1]))
    devices = {str(d.get("mac") or "").upper(): d for d in state.get("devices") or []}
    service = LOCAL_PORT_SERVICES.get(p["port_key"]) if p.get("port_key") else None
    return {"id": p["id"], "kind": p["kind"], "kind_word": BP_KIND_WORDS[p["kind"]], "status": p["status"], "title": bp_title(p),
            "port": p["port"] if p["kind"] != "portscan" else ", ".join(sorted({r["port"] for r in cards})[:12]),
            "service": service, "created": p["created"], "status_at": p["status_at"],
            "first_seen": p.get("first_seen"), "last_seen": p.get("last_seen"), "tries": p.get("tries") or 0,
            "sources": [{"mac": m, "name": n, "vendor": (devices.get(str(m).upper()) or {}).get("vendor") or ""} for m, n in sources],
            "addresses": [{"address": r["dst"], "name": r["dst_name"], "nobody": bool(r.get("nobody")), "tries": r["total"], "last": r["last"],
                           "port": r["port"]} for r in shown[:60]],
            "address_count": len({r["dst"] for r in shown}), "gear_tries": sum(r["total"] for r in gear), "gear_count": len(gear),
            "monitor": p.get("monitor"), "since_fix": p.get("since_fix") or 0, "failed_at": p.get("failed_at"),
            "resolved_at": p.get("resolved_at"), "dismissed_at": p.get("dismissed_at"),
            "history": (p.get("history") or [])[-8:], "hint": bp_hint(p), "covers": bp_covers(p),
            # Every connection in it, newest first: source → destination, port, last try.
            "connections": [{"src": r["src_name"], "dst": r["dst"] if r.get("nobody") else r["dst_name"], "nobody": bool(r.get("nobody")),
                             "gear": bool(r.get("gear")), "port": r["port"], "tries": r["total"], "last": r["last"]} for r in cards[:200]],
            "connection_count": len(cards), "destinations": sorted({r["dst"] if r.get("nobody") else r["dst_name"] for r in cards}, key=natural_key)[:12]}


@app.get("/api/blocked-patterns-page")
def api_blocked_patterns_page():
    # The patterns are worked out with New Connections (every policy build);
    # read it so a page opened right after a start has them.
    policy_data()
    with bp_lock:
        st = bp_load()
    order = {"failed": 0, "new": 1, "monitoring": 2, "watching": 3, "resolved": 4, "dismissed": 5}
    pats = sorted((bp_view(p) for p in st["patterns"].values()), key=lambda v: (order[v["status"]], -(v["last_seen"] or 0)))
    return {"patterns": pats, "summary": state.get("blocked_patterns") or {}, "resolve_days": BP_RESOLVE_SECONDS // 86400,
            "keep_days": BP_RESOLVED_KEEP // 86400, "at": time.time()}


BP_ACTIONS = {
    # action: (statuses it applies to, new status)
    "ack": (("new",), "watching"),
    "monitor": (("new", "watching", "failed"), "monitoring"),
    "dismiss": (("new", "watching", "monitoring", "failed", "resolved"), "dismissed"),
    # Back to Needs You (owner, 27 Nov 2026): from any other section.
    "needs": (("watching", "monitoring", "resolved", "dismissed"), "new"),
    # Delete from Dismissed: gone; it comes back as a new pattern if it happens again.
    "delete": (("dismissed",), None),
}


@app.post("/api/blocked-patterns/act")
def api_blocked_patterns_act(payload: dict = Body(default={})):
    """{id, action, note}: Acknowledge, Resolved - Monitor (note: what you
    did, optional), Dismiss, Back to Needs You, Delete (a dismissed one
    only)."""
    f = Fields(payload)
    pid, action, note = f.text("id", 300, strip=False), f.choice("action", tuple(BP_ACTIONS)), f.text("note", 500)
    if not action:
        return {"ok": False, "error": "Unknown action."}
    now = time.time()
    with bp_lock:
        st = bp_load()
        p = st["patterns"].get(pid)
        if not p:
            return {"ok": False, "error": "That pattern is gone."}
        allowed, to = BP_ACTIONS[action]
        if p["status"] not in allowed:
            return {"ok": False, "error": "That can't be done to a pattern in this status."}
        p["tries"] = bp_tries(p)
        if action == "delete":
            for k in p["cards"]:
                st["deleted"][k] = now
            del st["patterns"][pid]
            bp_save(st)
            bp_summary(st, now)
            return {"ok": True}
        if action == "monitor":
            p["monitor"] = {"since": now, "base": p["tries"], "note": note}
            p["since_fix"] = 0
            bp_note(p, now, "Resolved - Monitor" + (f": {note}" if note else "") + ".")
        elif action == "dismiss":
            p["dismissed_at"] = now
            bp_note(p, now, "Dismissed: no more alerts; its tries are still collected.")
        else:
            bp_note(p, now, {"ack": "Acknowledged.", "needs": "Moved back to Needs You."}[action])
            if action == "needs":
                p.pop("monitor", None)
                p["since_fix"] = 0
        p.update(status=to, status_at=now)
        bp_save(st)
        bp_summary(st, now)
    return {"ok": True}


def bp_item(ref):
    """(synopsis, link) for Ask Claude on a pattern, or None when it is gone."""
    with bp_lock:
        p = bp_load()["patterns"].get(ref)
    if not p:
        return None
    # The page with it picked (shown in its Patterns section); a dismissed one
    # is listed on Decisions & Silences (D-1272), so Go to Item goes there (D-1304).
    page = "decided" if p.get("status") == "dismissed" else "blockedpatterns"
    return f"{BP_KIND_WORDS[p['kind']]}: {bp_title(p)}", page + "?focus=" + requests.utils.quote(p.get("id") or ref, safe="")


def bp_cleared(ref):
    """Its status in words ("Acknowledged") once a pattern no longer needs
    you: acknowledged, monitoring, resolved or dismissed (D-1261: its
    question leaves Asked on Other Pages for Archived, D-1277); else None."""
    with bp_lock:
        p = bp_load()["patterns"].get(ref)
    return str(p["status"]).replace("_", " ").title() if p and p["status"] not in ("new", "failed") else None


def bp_facts(ref):
    """What Claude gets about a pattern: what it is, the source(s) and their
    makers, the port, the addresses tried, the timeline and its history."""
    with bp_lock:
        p = bp_load()["patterns"].get(ref)
    if not p:
        return None
    v = bp_view(p)
    when = lambda t: time.strftime("%Y-%m-%d %H:%M", time.localtime(t)) if t else None
    return {"pattern_kind": {"search": "one source trying many addresses on one port (a search or sweep)",
                             "portscan": "one source trying many ports on one address (a port scan)",
                             "stale": "clients repeatedly trying one address no client has"}[p["kind"]],
            "all_blocked_by_the_router": True, "nothing_was_sent": True,
            "sources": v["sources"], "port": v["port"], "port_usually": v["service"],
            "addresses_tried": [{"address": a["address"], "client": None if a["nobody"] else a["name"], "tries": a["tries"],
                                 "last": when(a["last"])} for a in v["addresses"][:40]],
            "address_count": v["address_count"], "tries_at_firewalla_gear": v["gear_tries"],
            "tries": v["tries"], "first_seen": when(v["first_seen"]), "last_seen": when(v["last_seen"]),
            "covers": v["covers"], "status": v["status"], "your_fix": (p.get("monitor") or {}).get("note") or None,
            "tries_since_your_fix": v["since_fix"] if p.get("monitor") else None,
            "history": [{"at": when(h["at"]), "what": h["text"]} for h in v["history"]]}
