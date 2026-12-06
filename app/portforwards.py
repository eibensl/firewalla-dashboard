# PORT FORWARDS (owner, 27 Nov 2026, D-1108; to-do #17). Watching the ways
# in from the internet that you open yourself:
#   Changes     a port forward added, removed or changed, or UPnP / NAT-PMP
#               switched on or off for a network: Needs You and the menu *
#               until acknowledged, and an email (Port Forward Changed).
#               The first look after a start of a new install only records
#               what is there (no change is reported for it).
#   Forwards    each forward: internet port → client and port, on or off,
#               when it was last used (Unused Openings keeps that), and the
#               inbound traffic to it in PF_DAYS days: connections, data,
#               countries and sources, allowed and blocked.
#   UPnP        per network, whether UPnP or NAT-PMP is on: apps can then
#               open ports by themselves, and the router doesn't say which.
#   Let In      inbound connections allowed in PF_DAYS days that match no
#               forward and name no allow rule.
# Looked at every PF_EVERY seconds once the router's settings are read; a
# change counts once two looks in a row agree on it. Kept
# in port_forwards.json; state["port_forwards"] is the summary the menu,
# Needs You and the alert emails read.

import json
import os
import threading
import time

from fastapi import Body

from core import DATA_DIR, natural_key, own_list_id, Fields, INTERFACE_METADATA, app, policy_read_json, router_ready, state
from router import feature_settings
from flows import flush_internet_traffic, internet_traffic_connection, recent_flow_device_name
from access import access_covers, access_rule_text, access_sides, open_unused_load
from traffic import inbound_service

PF_FILE = os.environ.get("FIREWALLA_PORT_FORWARDS_FILE", os.path.join(DATA_DIR, "port_forwards.json"))
PF_EVERY = 60
PF_DAYS = 7
PF_CHANGES_KEPT = 90 * 86400
pf_lock = threading.Lock()


def pf_load():
    st = policy_read_json(PF_FILE) or {}
    st.setdefault("snapshot", None)
    st.setdefault("changes", [])
    return st


def pf_save(st):
    temporary = PF_FILE + ".tmp"
    with open(temporary, "w", encoding="utf-8") as handle:
        json.dump(st, handle)
    os.replace(temporary, PF_FILE)


def pf_key(m):
    """A forward is known by its internet side: protocol and port."""
    return f"{m['proto']}|{m['port']}"


def pf_network_name(intf):
    """A network's name from the router's interface name or its id."""
    for uuid, meta in INTERFACE_METADATA.items():
        if intf in (uuid, meta.get("interface")):
            return meta.get("display_name") or intf
    return intf


def pf_lans():
    """Your local networks (not the VPN servers, which UPnP doesn't apply to)."""
    vpns = set(state.get("vpn_interfaces") or {})
    return sorted(((m.get("display_name") or uuid, uuid, m.get("interface"))
                  for uuid, m in INTERFACE_METADATA.items() if m.get("network_type") == "lan" and uuid not in vpns), key=lambda x: natural_key(x[0]))


def pf_target(m, sides=None):
    sides = sides if sides is not None else access_sides()[0]
    name = (sides.get(m["to_mac"]) or {}).get("name") if m.get("to_mac") else None
    return name or m.get("to_ip") or "unknown client"


# Blocked Ahead of Time (to-do item 20, owner, 27 Nov 2026, D-1147): on
# Firewalla an inbound Block beats a port forward (help center: inbound block
# rules such as a region block win over port forwarding), except its own
# default inbound firewall (Ingress Firewall, purpose "firewall": forwards get
# through it by design). So a Block rule of yours that covers a forward's
# client, protocol and port stops it for the internet it names: a country,
# a list, an address, or "All traffic" (then nobody can reach it).
PF_LOCAL_KINDS = {"device", "group", "network", "local_networks", "peer", "all_devices"}


def pf_port_in(spec, port):
    """Is the port inside a rule's port text ("22", "80,443", "1000-2000")? No text = every port."""
    if not spec:
        return True
    try:
        first, _, last = str(port).partition("-")
        first, last = int(first), int(last or first)
    except ValueError:
        return True
    # Any port of the forward (a forward of 8000-8010 was tried on 8000 only, 28 Nov 2026).
    for part in str(spec).replace(" ", "").split(","):
        low, _, high = part.partition("-")
        if low.isdigit() and (not high or high.isdigit()) and int(low) <= last and first <= int(high or low):
            return True
    return False


def pf_blocked_by(m, sides, rules=None):
    """The Block rules that stop a forward (m: a port_forward_maps entry):
    [{pid, text, from, full}]; full = for all of the internet."""
    side = sides.get(m.get("to_mac") or "") or next((s for s in sides.values() if m.get("to_ip") and s.get("ip") == m["to_ip"]), None)
    if not side:
        return []
    out = []
    for r in rules if rules is not None else (state.get("policy_rules") or {}).get("rules") or []:
        if r.get("action") != "block" or r.get("disabled") or r.get("purpose") == "firewall":
            continue
        if (r.get("direction") or "bidirection") not in ("inbound", "bidirection"):
            continue
        match = r.get("matching") or {}
        # All of the internet: "All traffic", or a Block of Internet (the rule
        # From Scratch has you make for "No internet"; 28 Nov 2026: it was
        # listed as a part block and raised no FORWARD BLOCKED).
        full = match.get("kind") in ("device_control", "internet") or r.get("type") == "internet"
        if not full and match.get("kind") in PF_LOCAL_KINDS:
            continue   # a rule between your own clients, not the internet
        if not full and match.get("kind") == "target_list" and own_list_id(match.get("id")):
            continue   # one of your own target lists: your own clients' addresses, not the internet (28 Nov 2026)
        # "All traffic for" one client names it twice; for a group it says TAG (the group itself).
        if not access_covers(r.get("applies_on"), side) or (match.get("kind") == "device_control" and match.get("id") != "TAG"
                                                             and not access_covers(match.get("object"), side)):
            continue
        proto = str(r.get("protocol") or "").lower()
        if proto and m["proto"] not in proto.replace(" ", "").split(","):
            continue
        if not pf_port_in(r.get("local_port"), m.get("to_port") or m["port"]):
            continue
        out.append({"pid": str(r.get("pid")), "text": access_rule_text(r), "from": "all of the internet" if full else match.get("label") or "part of the internet",
                    "full": full,
                    # A block list or category (ads, trackers, threat lists): the page folds
                    # these into one line, so the country blocks stand out (owner, 28 Nov 2026, D-1155).
                    "list": not full and match.get("kind") in ("target_list", "category")})
    return sorted(out, key=lambda x: (not x["full"], x["list"], x["pid"]))


def pf_words(m, sides=None):
    return (f"\"{m['name'] or 'unnamed'}\": internet {m['proto'].upper()} {m['port']} → {pf_target(m, sides)}"
            f"{' (' + m['to_ip'] + ')' if m.get('to_ip') else ''} port {m['to_port'] or m['port']}{'' if m.get('enabled') else ', off'}")


def pf_now():
    """What the router has now: {"forwards": {key: forward}, "upnp": [network]},
    or None before its settings are read."""
    box = feature_settings.get("box") or {}
    if "port_forward_maps" not in box or not router_ready():
        return None
    return {"forwards": {pf_key(m): m for m in box["port_forward_maps"] or []}, "upnp": sorted(box.get("upnp_on") or [])}


def pf_check(now=None):
    """Compare what the router has with the last look; record each change."""
    now = now or time.time()
    snap = pf_now()
    if snap is None:
        # The changes waiting for Acknowledge still count (28 Nov 2026: after a
        # restart they dropped out of Needs You until the router answered).
        with pf_lock:
            pf_summary(pf_load(), now)
        return
    sides = access_sides()[0]
    with pf_lock:
        st = pf_load()
        old = st["snapshot"]
        # A change counts once two looks in a row agree on it (a minute
        # apart), so one read that came back without the forwards isn't
        # reported as every forward removed.
        if old is not None and snap != old and snap != st.get("seen"):
            st["seen"], st["checked_at"] = snap, now
            pf_save(st)
            pf_summary(st, now)
            return
        st.pop("seen", None)
        if old is not None:
            fresh = []
            for key in sorted(set(old["forwards"]) | set(snap["forwards"])):
                a, b = old["forwards"].get(key), snap["forwards"].get(key)
                if a == b:
                    continue
                if not a:
                    fresh.append(("added", f"Port forward added: {pf_words(b, sides)}.", key))
                elif not b:
                    fresh.append(("removed", f"Port forward removed: {pf_words(a, sides)}.", key))
                else:
                    fresh.append(("changed", f"Port forward changed: was {pf_words(a, sides)}; now {pf_words(b, sides)}.", key))
            for intf in sorted(set(snap["upnp"]) - set(old["upnp"])):
                fresh.append(("upnp_on", f"UPnP / NAT-PMP switched on for {pf_network_name(intf)}: apps on it can now open ports by themselves.", intf))
            for intf in sorted(set(old["upnp"]) - set(snap["upnp"])):
                fresh.append(("upnp_off", f"UPnP / NAT-PMP switched off for {pf_network_name(intf)}.", intf))
            for kind, text, ref in fresh:
                st["changes"].append({"id": f"{int(now * 1000)}-{len(st['changes'])}", "at": now, "kind": kind, "text": text, "ref": ref,
                                      "acked": None})
        st["snapshot"] = snap
        st["checked_at"] = now
        st["changes"] = [c for c in st["changes"] if not c["acked"] or now - c["at"] < PF_CHANGES_KEPT]
        pf_save(st)
        pf_summary(st, now)


def pf_summary(st, now):
    open_ = [c for c in st["changes"] if not c["acked"]]
    snap = st["snapshot"] or {"forwards": {}, "upnp": []}
    state["port_forwards"] = {"open": len(open_), "newest_at": max([c["at"] for c in open_] or [0]),
                              "open_list": [{"id": c["id"], "at": c["at"], "kind": c["kind"], "text": c["text"]} for c in open_],
                              "forwards": len(snap["forwards"]), "upnp_on": len(snap["upnp"]), "updated_at": now}


def pf_worker():
    while True:
        try:
            pf_check()
        except Exception as exc:
            print("Port forwards check failed:", exc)
        time.sleep(PF_EVERY)


def pf_inbound(now):
    """Inbound internet traffic of the last PF_DAYS days, one row per client,
    source, country, port and outcome."""
    flush_internet_traffic()
    with internet_traffic_connection() as connection:
        return connection.execute("""
            SELECT device_mac, MAX(device_ip), destination, country, protocol, port, outcome, rule,
                   SUM(COALESCE(starts, flows)), SUM(bytes_up) + SUM(bytes_down), MAX(last_ts), MAX(remote_ip)
            FROM internet_traffic_hourly WHERE hour >= ? AND direction = 'in'
            GROUP BY device_mac, destination, country, protocol, port, outcome, rule""",
            (int((now - PF_DAYS * 86400) // 3600 * 3600),)).fetchall()


def pf_hits(m, row):
    """Is an inbound row traffic to forward m (its client, on its inside port)?"""
    mac, ip, port = str(row[0] or "").upper(), str(row[1] or ""), str(row[5] or "")
    # Any port of a forward of a range of ports ("5000-5010"; 5 Dec 2026: such
    # a forward showed no traffic, and its traffic was listed as let in without a forward).
    on_port = port.isdigit() and (pf_port_in(m.get("to_port") or m["port"], port) or pf_port_in(m["port"], port))
    # Its own protocol (28 Nov 2026: TCP 443 and UDP 443 to one client each showed the other's traffic).
    proto = str(row[4] or "").lower()
    return (((m.get("to_mac") and mac == m["to_mac"]) or (m.get("to_ip") and ip == m["to_ip"])) and on_port
            and (not proto or proto == m["proto"]))


def pf_row(r):
    mac, ip, src, country, proto, port, outcome, rule, n, nbytes, last, remote = r
    return {"client": recent_flow_device_name(mac, ip), "mac": mac, "from": src or remote or "", "remote_ip": remote, "country": country or "",
            "port": f"{str(proto).upper()} {port}", "service": inbound_service(f"{str(proto).lower()} {port}"), "outcome": outcome,
            "rule": rule or "", "connections": n or 0, "bytes": nbytes or 0, "last": last}


@app.get("/api/port-forwards-page")
def api_port_forwards_page():
    now = time.time()
    with pf_lock:
        st = pf_load()
    snap = st["snapshot"]
    sides = access_sides()[0]
    used = open_unused_load()["forwards"]
    rows = pf_inbound(now)
    forwards = []
    for key, m in sorted((snap or {}).get("forwards", {}).items()):
        mine = [pf_row(r) for r in rows if pf_hits(m, r)]
        allowed = [x for x in mine if x["outcome"] == "allowed"]
        last = (used.get(f"{m['proto']}|{m['port']}|{m['to_mac'] or m['to_ip']}") or {}).get("last") or None
        forwards.append({"key": key, "name": m["name"], "proto": m["proto"].upper(), "port": m["port"], "to": pf_target(m, sides), "to_ip": m.get("to_ip"),
                         "to_port": m.get("to_port") or m["port"], "enabled": bool(m.get("enabled")), "last_used": last,
                         "connections": sum(x["connections"] for x in allowed), "blocked": sum(x["connections"] for x in mine if x["outcome"] != "allowed"),
                         "bytes": sum(x["bytes"] for x in allowed), "countries": sorted({x["country"] for x in allowed if x["country"]}),
                         "blocked_by": pf_blocked_by(m, sides),
                         "traffic": sorted(mine, key=lambda x: -(x["last"] or 0))[:200]})
    upnp_on = set((snap or {}).get("upnp") or [])
    upnp = [{"network": name, "on": bool({uuid, intf} & upnp_on)} for name, uuid, intf in pf_lans()]
    upnp += [{"network": pf_network_name(i), "on": True} for i in sorted(upnp_on) if not any(i in (u, f) for _, u, f in pf_lans())]
    forwarded = list((snap or {}).get("forwards", {}).values())
    let_in = [pf_row(r) for r in rows if r[6] == "allowed" and not r[7] and not any(pf_hits(m, r) for m in forwarded)]
    return {"ready": snap is not None, "checked_at": st.get("checked_at"), "days": PF_DAYS,
            "changes": sorted(st["changes"], key=lambda c: -c["at"]), "forwards": forwards, "upnp": upnp,
            "let_in": sorted(let_in, key=lambda x: -(x["last"] or 0))[:200], "at": now}


@app.post("/api/port-forwards/ack")
def api_port_forwards_ack(payload: dict = Body(default={})):
    """{id}: Acknowledge a change; {all: true}: every open one."""
    f = Fields(payload)
    cid, every = f.text("id", 60, strip=False), f.flag("all")
    now = time.time()
    with pf_lock:
        st = pf_load()
        hit = [c for c in st["changes"] if not c["acked"] and (every or c["id"] == cid)]
        if not hit:
            return {"ok": False, "error": "That change is gone or already acknowledged."}
        for c in hit:
            c["acked"] = now
        pf_save(st)
        pf_summary(st, now)
    return {"ok": True}


def pf_item(ref):
    """(synopsis, link) for Ask Claude: ref "f|<forward key>" or "c|<change id>"."""
    kind, _, key = str(ref).partition("|")
    with pf_lock:
        st = pf_load()
    if kind == "c":
        c = next((x for x in st["changes"] if x["id"] == key), None)
        return (c["text"], "portforwards") if c else None
    m = ((st["snapshot"] or {}).get("forwards") or {}).get(key)
    return (f"Port forward {pf_words(m)}", "portforwards?pick=" + key) if m else None


def pf_facts(ref):
    """What Claude gets about a forward or a change."""
    kind, _, key = str(ref).partition("|")
    with pf_lock:
        st = pf_load()
    when = lambda t: time.strftime("%Y-%m-%d %H:%M", time.localtime(t)) if t else None
    snap = st["snapshot"] or {"forwards": {}, "upnp": []}
    base = {"forwards_now": [pf_words(m) for m in snap["forwards"].values()],
            "upnp_on_for": [pf_network_name(i) for i in snap["upnp"]]}
    if kind == "c":
        c = next((x for x in st["changes"] if x["id"] == key), None)
        return {**base, "change": c["text"], "when": when(c["at"]), "acknowledged": when(c["acked"])} if c else None
    m = snap["forwards"].get(key)
    if not m:
        return None
    page = api_port_forwards_page()
    f = next((x for x in page["forwards"] if x["key"] == key), {})
    return {**base, "forward": pf_words(m), "last_used": when(f.get("last_used")), f"connections_{PF_DAYS}_days": f.get("connections"),
            "blocked_tries": f.get("blocked"), "countries": f.get("countries"),
            "your_block_rules_stopping_it": [f"#{b['pid']} {b['text']}: blocks it from {b['from']}" for b in f.get("blocked_by") or []],
            "traffic": [{**x, "last": when(x["last"])} for x in (f.get("traffic") or [])[:40]]}
