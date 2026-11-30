# ROUTES (owner, 27 Nov 2026, D-1110; to-do #18). How traffic leaves your
# network, read from the router (router.py routes_read):
#   How Traffic Leaves  the dual-WAN default: Primary / Standby or Load
#                       Balance, which WAN is primary, Failback, and which
#                       WAN is in use now
#   Route Rules         rules that send a client, group or network out a
#                       chosen WAN or VPN
#   VPN Client          the router's own VPN client connections and the
#                       clients, groups or the whole box sent through one
#   Other Routes        any other routing entry, multicast routes, WAN groups
#   Changes             any of these added, removed or changed: Needs You and
#                       the menu * until acknowledged, and an email (Route
#                       Changed). A change counts once two looks a minute
#                       apart agree; the first look of a new install only
#                       records what is there.
# Kept in routes.json; state["routes"] is the summary the menu, Needs You and
# the alert emails read.

import json
import os
import threading
import time

from fastapi import Body

from core import DATA_DIR, Fields, INTERFACE_METADATA, app, policy_read_json, router_ready, state
from router import feature_settings, wan_load_shares
from access import access_rule_text, access_sides

ROUTES_FILE = os.environ.get("FIREWALLA_ROUTES_FILE", os.path.join(DATA_DIR, "routes.json"))
ROUTES_EVERY = 60
ROUTES_CHANGES_KEPT = 90 * 86400
routes_lock = threading.Lock()
ROUTE_MODES = {"primary_standby": "Primary / Standby (failover)", "load_balance": "Load Balance"}


def routes_load():
    st = policy_read_json(ROUTES_FILE) or {}
    st.setdefault("snapshot", None)
    st.setdefault("changes", [])
    return st


def routes_save(st):
    temporary = ROUTES_FILE + ".tmp"
    with open(temporary, "w", encoding="utf-8") as handle:
        json.dump(st, handle)
    os.replace(temporary, ROUTES_FILE)


def route_wan(intf):
    """A WAN's name: its provider, else its interface."""
    w = ((state.get("internet") or {}).get("wans") or {}).get(intf) or {}
    return w.get("provider") or w.get("name") or intf or "?"


def route_default_words(d):
    if not d:
        return "not set"
    mode = ROUTE_MODES.get(d.get("type"), d.get("type") or "?")
    if d.get("type") == "primary_standby":
        return (f"{mode}: {route_wan(d.get('viaIntf'))} first, {route_wan(d.get('viaIntf2'))} standby, "
                f"Failback {'on' if d.get('failback') else 'off'}")
    # Load Balance: each connection with its share of the load (D-1190: the words had ended at "Load Balance: ",
    # as the connections are in nextHops, not viaIntf).
    shares = wan_load_shares(d)
    if shares:
        return f"{mode}: {', '.join(f'{route_wan(i)} {p}%' for i, p in shares.items())}"
    vias = [d.get(k) for k in sorted(d) if k.startswith("viaIntf") and d.get(k)]
    weights = [d.get(k) for k in sorted(d) if k.startswith("weight")]
    return f"{mode}: {', '.join(route_wan(v) for v in vias)}" + (f" (weights {', '.join(str(w) for w in weights)})" if weights else "")


def route_rule_words(r):
    """A route rule in a sentence: whose traffic, which traffic, which way
    out, and what happens when that way is down (D-1192:
    the router's own fields said nothing to a reader).
    Who it is on comes from the rule as the dashboard reads every rule (its
    group, client or network by name); the router's own fields are the
    fallback."""
    via = r.get("wanUUID") or r.get("wan") or r.get("vpnProfile") or r.get("profileId") or r.get("routeIntf") or r.get("intf") or "?"
    strict = r.get("routeType")
    read = next((x for x in (state.get("policy_rules") or {}).get("rules") or [] if str(x.get("pid")) == str(r.get("pid"))), None) or {}
    on = read.get("applies_on") or {}
    who = (on.get("name") and f"{ {'group': 'the group', 'device': 'the client', 'network': 'the network'}.get(on.get('kind'), '') } {on['name']}".strip()) or (
        "every client" if on.get("kind") in ("all", "global") else on.get("label")) or (
        ", ".join(f"{k}: {r.get(k)}" for k in ("scope", "tag", "intfs", "guids") if r.get(k)) or "every client")
    target = str(r.get("target") or "")
    what = "all traffic" if not target or target == "TAG" or r.get("type") == "mac" else f"traffic to {target}"
    # The way out by its name: a connection's interface ("eth1") or its network id (28 Nov 2026: an id was shown as it is).
    known = next((meta for uuid, meta in INTERFACE_METADATA.items() if str(via) in (uuid, meta.get("interface"))), None)
    via_name = route_wan(via) if str(via).startswith("eth") else (known.get("display_name") or via) if known else via
    return (f"rule #{r.get('pid')}: {what} from {who} goes out through {via_name}"
            + (f"; if {via_name} is down it is blocked" if strict == "hard" else f"; if {via_name} is down it uses another way out" if strict == "soft"
               else f" ({strict})" if strict else ""))


def routes_now():
    """What the router has now, or None before its settings are read."""
    r = feature_settings.get("routes")
    if not r or not r.get("read") or not router_ready():
        return None
    rules = {str(x.get("pid")): {k: x.get(k) for k in sorted(x) if k not in ("hitCount", "lastHitTs", "lastHitFlow", "statsResetTs", "updateTime", "updatedTime", "timestamp", "hit_count", "last_hit_ts")}
             for x in r["rules"]}
    return {"default": r["default"], "other": {**r["other"], **({"global": r["global_other"]} if r["global_other"] else {})}, "mroute": r["mroute"],
            "wan_groups": r["wan_groups"], "rules": rules,
            "vpn_profiles": sorted(f"{p.get('kind')}: {p.get('displayName') or p.get('name') or p.get('profileId')}" for p in r["vpn_profiles"]),
            "vpn_on": sorted(f"{x['kind']}|{x['id']}|{x.get('profile') or ''}" for x in r["vpn_on"])}


def route_vpn_who(entry, sides, groups):
    kind, ident, profile = entry.split("|", 2)
    name = ("the whole box" if kind == "box" else (groups.get(ident) or {}).get("name") or f"group {ident}" if kind == "group"
            else (sides.get(ident) or {}).get("name") or ident)
    return f"{name} through VPN profile {profile or '?'}"


def routes_check(now=None):
    now = now or time.time()
    snap = routes_now()
    if snap is None:
        with routes_lock:   # as Port Forwards: the changes waiting still count
            routes_summary(routes_load(), now)
        return
    sides, groups = access_sides()
    with routes_lock:
        st = routes_load()
        old = st["snapshot"]
        if old is not None and snap != old and snap != st.get("seen"):
            st["seen"], st["checked_at"] = snap, now
            routes_save(st)
            routes_summary(st, now)
            return
        st.pop("seen", None)
        if old is not None:
            fresh = []
            if snap["default"] != old["default"]:
                fresh.append(("default", f"How traffic leaves changed: was {route_default_words(old['default'])}; now {route_default_words(snap['default'])}."))
            for pid in sorted(set(old["rules"]) | set(snap["rules"])):
                a, b = old["rules"].get(pid), snap["rules"].get(pid)
                if a != b:
                    fresh.append(("rule", f"Route rule {'added' if not a else 'removed' if not b else 'changed'}: {route_rule_words(b or a)}."))
            for label, key in (("VPN client profile", "vpn_profiles"),):
                for x in sorted(set(snap[key]) - set(old[key])):
                    fresh.append(("vpn", f"{label} added: {x}."))
                for x in sorted(set(old[key]) - set(snap[key])):
                    fresh.append(("vpn", f"{label} removed: {x}."))
            for x in sorted(set(snap["vpn_on"]) - set(old["vpn_on"])):
                fresh.append(("vpn", f"Sent through the VPN client now: {route_vpn_who(x, sides, groups)}."))
            for x in sorted(set(old["vpn_on"]) - set(snap["vpn_on"])):
                fresh.append(("vpn", f"No longer sent through the VPN client: {route_vpn_who(x, sides, groups)}."))
            for label, key in (("Other routing entries", "other"), ("Multicast routes", "mroute"), ("WAN groups", "wan_groups")):
                if snap[key] != old[key]:
                    fresh.append(("other", f"{label} changed: now {json.dumps(snap[key])[:300] or 'none'}."))
            for kind, text in fresh:
                st["changes"].append({"id": f"{int(now * 1000)}-{len(st['changes'])}", "at": now, "kind": kind, "text": text, "acked": None})
        st["snapshot"] = snap
        st["checked_at"] = now
        st["changes"] = [c for c in st["changes"] if not c["acked"] or now - c["at"] < ROUTES_CHANGES_KEPT]
        routes_save(st)
        routes_summary(st, now)


def routes_summary(st, now):
    open_ = [c for c in st["changes"] if not c["acked"]]
    snap = st["snapshot"] or {}
    state["routes"] = {"open": len(open_), "newest_at": max([c["at"] for c in open_] or [0]),
                       "open_list": [{"id": c["id"], "at": c["at"], "kind": c["kind"], "text": c["text"]} for c in open_],
                       "rules": len(snap.get("rules") or {}), "updated_at": now}


def routes_worker():
    while True:
        try:
            routes_check()
        except Exception as exc:
            print("Routes check failed:", exc)
        time.sleep(ROUTES_EVERY)


@app.get("/api/routes-page")
def api_routes_page():
    with routes_lock:
        st = routes_load()
    # What the page shows is what the router says now (read every few seconds),
    # so a change you make shows at once (D-1193: it took 1 to 3 minutes). Only
    # the change notices and the email wait for two looks a minute apart to
    # agree. Before the first read: the last record.
    snap = routes_now() or st["snapshot"]
    sides, groups = access_sides()
    wans = (state.get("internet") or {}).get("wans") or {}
    d = (snap or {}).get("default") or {}
    rules_now = {str(r.get("pid")): r for r in (state.get("policy_rules") or {}).get("rules") or []}
    return {"ready": snap is not None, "checked_at": st.get("checked_at"),
            "default": {"words": route_default_words(d) if snap else None, "mode": ROUTE_MODES.get(d.get("type"), d.get("type")),
                        "failback": d.get("failback"), "raw": d},
            "wans": [{"interface": k, "provider": w.get("provider") or k, "role": w.get("role"), "in_use": bool(w.get("in_use")), "ready": w.get("ready")}
                     for k, w in sorted(wans.items())],
            "rules": [{"pid": pid, "words": route_rule_words(r), "text": (rules_now.get(pid) or {}).get("display_name") or (rules_now.get(pid) or {}).get("name") or None}   # its name, when you gave it one
                      for pid, r in sorted(((snap or {}).get("rules") or {}).items())],
            "vpn_profiles": (snap or {}).get("vpn_profiles") or [],
            "vpn_on": [route_vpn_who(x, sides, groups) for x in (snap or {}).get("vpn_on") or []],
            "other": {k: v for k, v in (("Other routing entries", (snap or {}).get("other")), ("Multicast routes", (snap or {}).get("mroute")),
                                        ("WAN groups", (snap or {}).get("wan_groups"))) if v},
            "changes": sorted(st["changes"], key=lambda c: -c["at"]), "at": time.time()}


@app.post("/api/routes/ack")
def api_routes_ack(payload: dict = Body(default={})):
    """{id}: Acknowledge a change; {all: true}: every open one."""
    f = Fields(payload)
    cid, every = f.text("id", 60, strip=False), f.flag("all")
    now = time.time()
    with routes_lock:
        st = routes_load()
        hit = [c for c in st["changes"] if not c["acked"] and (every or c["id"] == cid)]
        if not hit:
            return {"ok": False, "error": "That change is gone or already acknowledged."}
        for c in hit:
            c["acked"] = now
        routes_save(st)
        routes_summary(st, now)
    return {"ok": True}


def route_item(ref):
    """(synopsis, link) for Ask Claude: ref "c|<change id>" or "setup"."""
    with routes_lock:
        st = routes_load()
    if ref == "setup":
        return ("How traffic leaves your network (Routes)", "routes") if st["snapshot"] else None
    c = next((x for x in st["changes"] if x["id"] == str(ref).partition("|")[2]), None)
    return (c["text"], "routes") if c else None


def route_facts(ref):
    page = api_routes_page()
    if not page["ready"]:
        return None
    base = {"how_traffic_leaves": page["default"]["words"], "wans": page["wans"], "route_rules": [r["words"] for r in page["rules"]],
            "vpn_client_profiles": page["vpn_profiles"], "sent_through_vpn_client": page["vpn_on"], "other_routes": page["other"]}
    if ref == "setup":
        return base
    c = next((x for x in page["changes"] if x["id"] == str(ref).partition("|")[2]), None)
    if not c:
        return None
    return {**base, "change": c["text"], "when": time.strftime("%Y-%m-%d %H:%M", time.localtime(c["at"]))}
