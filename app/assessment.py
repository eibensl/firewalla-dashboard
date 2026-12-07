# NETWORK ASSESSMENT, part 1: LEARN (owner, 25 Nov 2026, D-1072). Read only:
# where every client connects and how far Firewalla can enforce rules for it.
#   Full     on Firewalla gear end to end: a Firewalla AP, or alone on a
#            Firewalla switch port (or a VPN client: its traffic always goes
#            through the router). Between clients on the same network the
#            Firewalla switches and APs enforce VqLAN, Isolation and Allowed
#            Devices; rules work between networks and to the internet.
#   Partial  on a non-Firewalla switch or AP inside a Firewalla network:
#            VqLAN, Isolation and Allowed Devices can't work between it and
#            clients on the same gear and network (that traffic never reaches
#            Firewalla). Rules between networks and to the internet still do.
#   (No router rule ever sees two clients on the same network talking, on
#   Firewalla gear or not: tested 16 Nov 2026, manual 4.15. So a rule that
#   can't work within one network is a finding about the rule, for the rules
#   assessment, not about the gear.)
#   Hidden   behind a non-Firewalla router: Firewalla sees one address for
#            all of them, so no rule can be made per client.
# What can't be seen is asked, never guessed (as Client Onboarding does): a
# switch port with several clients, a port with a link and nobody on it, an
# online client no Firewalla AP or switch reports, a router port with a link
# to something that isn't Firewalla, two or more Firewalla units behind one
# port (a powerline or unmanaged switch between them). The owner's answers
# set the level and are kept. A router behind the Firewalla can't be found
# from the maker (TP-Link makes routers and smart plugs) or the router's
# device type (blank for most clients), so Hidden comes only from an answer.
# Also learned: how many days of local traffic history the router holds
# (a window 1, 3, 7, 14 and 30 days back), which decides how soon the
# assessment's 7-day findings can come on a new install.
# Worked out every minute once the router is read (router_ready); the last
# place of each client is kept, so an offline client keeps its level.
# The findings that need no traffic history (D-1072 "at once", 25 Nov 2026):
# see assessment_findings. List Check's open findings are listed too, one
# line each (they are done on Target Lists).
# Kept in assessment_full (the page), state["assessment"] (a summary for
# Needs You) and /data/assessment.json (places, answers, history, declines).
# The offer (D-1072, owner 25 Nov 2026; built 26 Nov 2026): Learn always runs,
# but the findings wait for a Yes. A new install is asked once Learn has a
# first result, in a pop-up each time the dashboard is opened: Yes (the
# findings start), No (never asked again) or Ask Me Later (asked again 3
# days later, at the next open). Run Assessment on the page says Yes at any
# time. An install that had the assessment before the pop-up counts as Yes.

import base64
import hashlib
import json
import os
import re
import threading
import time

from fastapi import Body
from fastapi.responses import FileResponse, Response

from core import DATA_DIR, natural_key, Fields, INTERFACE_METADATA, app, policy_read_json, router_macs, router_ready, router_stale, state, wan_ports
from flows import local_history_fetch
from router import access_device_protect, feature_settings

ASSESSMENT_FILE = os.environ.get("FIREWALLA_ASSESSMENT_FILE", os.path.join(DATA_DIR, "assessment.json"))
ASSESSMENT_EVERY = 60                  # seconds between looks
ASSESSMENT_HISTORY_EVERY = 24 * 3600   # how often the router's history length is checked
ASSESSMENT_TRAFFIC_EVERY = 600         # how often the 7-day traffic findings are worked out again (D-1088)
assessment_traffic = {"at": 0, "found": None, "days": 0}
ASSESSMENT_OWN_DECISIONS = ("keep", "accept", "chose")   # Policy decision kinds you made yourself
ASSESSMENT_HISTORY_DAYS = (1, 3, 7, 14, 30)
ASSESSMENT_LATER = 3 * 86400            # Ask Me Later: asked again after this long
ASSESSMENT_UNPLACED_WAIT = 600         # an online client no AP or switch reports is asked about after this long
ASSESSMENT_FIRST_SEEN_KEEP = 86400     # a finding that goes keeps its first-seen time this long
assessment_lock = threading.Lock()

# Equipment pictures (D-1075 part 1, owner 26 Nov 2026): a picture for each
# unit in Your Equipment, shown on Topology. Our own drawings (no maker
# photos: copyright) by kind for non-Firewalla gear, or your own photo of
# any unit, kept only in /data/gear-photos and never shared. The drawings
# themselves are in cards.js (GEAR_ART), with live port lights.
GEAR_PICTURES_FILE = os.environ.get("FIREWALLA_GEAR_PICTURES_FILE", os.path.join(DATA_DIR, "gear-pictures.json"))
GEAR_PHOTO_DIR = os.environ.get("FIREWALLA_GEAR_PHOTO_DIR", os.path.join(DATA_DIR, "gear-photos"))
GEAR_ART = ("modem", "router", "switch5", "switch8", "switch16", "ap-ceiling", "ap-wall", "mesh", "powerline",
            "switch24", "switch48", "ap-outdoor", "cellular",
            # Firewalla's current models (part 2): for Firewalla units of that kind
            "fw-gold-pro", "fw-gold-plus-sfp", "fw-gold-plus", "fw-gold-se", "fw-orange", "fw-purple-se",
            "fw-switch-x", "fw-switch-se", "fw-ap7-desktop", "fw-ap7-ceiling")
GEAR_PHOTO_MAX = 4 * 1024 * 1024
GEAR_PHOTO_TYPES = {b"\xff\xd8\xff": "jpg", b"\x89PNG": "png", b"RIFF": "webp"}
GEAR_PHOTO_NAME = r"[0-9a-f]{16}-\d+\.(jpg|png|webp)"
gear_lock = threading.Lock()

# The answers each kind of question offers: value -> (label, level it sets).
# "same" leaves the level as worked out; None means it says nothing about a client.
ASSESSMENT_CHOICES = {
    "shared_port": [("switch", "A Non-Firewalla Switch or AP", "Partial"),
                    ("router", "Another Router", "Hidden")],
    "empty_port": [("client", "A Client That Is Off or Asleep", None),
                   ("switch", "A Non-Firewalla Switch or AP", None),
                   ("router", "Another Router", None)],
    "unplaced": [("fw_switch", "Plugged Into a Firewalla Switch", "Full"),
                 ("fw_wifi", "On Firewalla Wi-Fi", "Full"),
                 ("router_port", "Plugged Straight Into the Router", "Full"),
                 ("switch", "Through a Non-Firewalla Switch", "Partial"),
                 ("ap", "On a Non-Firewalla Wi-Fi Access Point", "Partial"),
                 ("router", "Behind Another Router", "Hidden")],
    "gear_link": [("bridge", "A Powerline or Unmanaged Switch, Only Firewalla Gear On It", None),
                  ("switch", "A Non-Firewalla Switch or AP That Has Clients Too", None)],
    "router_port": [("switch", "A Non-Firewalla Switch or AP", None),
                    ("router", "Another Router", None),
                    ("client", "One Client", None)],
}


# A client no Firewalla switch or AP reports, placed by your answer: Wired
# Clients (its Switch column) or WiFi Clients (its Access Point column) list
# it with the answer, named as the owner asked ("Non-Firewalla Switch",
# "Non-Firewalla AP"; its hover says it is your answer) (owner, 28 Nov 2026: a client answered "Through a
# Non-Firewalla Switch or AP" was on no client table; the same for one on
# another maker's access point). state["answered_places"] = {mac: {answer,
# connection, label}}. Before 28 Nov "switch" was "Switch or AP": an AP
# answered then reads as a switch until it is answered again.
ASSESSMENT_PLACE_WORDS = {"router_port": ("wired", "Router port (your answer)"), "switch": ("wired", "Non-Firewalla Switch"),
                          "router": ("wired", "Behind another router (your answer)"),
                          "fw_switch": ("wired", "Firewalla switch, port not reported (your answer)"),
                          "ap": ("wifi", "Non-Firewalla AP"),
                          "fw_wifi": ("wifi", "Firewalla Wi-Fi, access point not reported (your answer)")}


def assessment_places_publish(st):
    """Every client placed by your answer, from the saved answers alone, so
    the Clients pages have them from the start (owner, 28 Nov 2026: after a
    restart BirdBuddy left WiFi Clients until the assessment's first run).
    A client a Firewalla switch or AP reports keeps that place: the page
    uses an answer only for a client nothing reports."""
    places = {}
    for qid, a in (st.get("answers") or {}).items():
        if qid.startswith("client|") and (a or {}).get("answer") in ASSESSMENT_PLACE_WORDS:
            connection, label = ASSESSMENT_PLACE_WORDS[a["answer"]]
            places[qid.split("|", 1)[1].upper()] = {"answer": a["answer"], "connection": connection, "label": label}
    state["answered_places"] = places   # a finished copy, for the Clients pages


def assessment_load():
    had = os.path.exists(ASSESSMENT_FILE)
    st = policy_read_json(ASSESSMENT_FILE) or {}
    for key in ("places", "answers", "history", "unplaced"):
        st.setdefault(key, {})
    # Before the pop-up (26 Nov 2026) the findings ran on every install: such an install counts as Yes.
    st.setdefault("offer", {"state": "yes", "at": time.time(), "by": "before the pop-up"} if had else {"state": "new"})
    return st


def assessment_offer_view(offer, now):
    """The offer as the page sees it: its state, whether to ask now, and
    when Ask Me Later asks again."""
    s = offer.get("state")
    return {"state": s, "ask": s == "new" or (s == "later" and now >= (offer.get("ask_after") or 0)),
            "ask_after": offer.get("ask_after"), "at": offer.get("at")}


def assessment_save(st):
    temporary = ASSESSMENT_FILE + ".tmp"
    with open(temporary, "w", encoding="utf-8") as handle:
        json.dump(st, handle)
    os.replace(temporary, ASSESSMENT_FILE)


def gold_pro_port(name):
    """The router's port by its label: Port 1 = eth3 ... Port 4 = eth0
    (owner-confirmed 20 Nov 2026 for the Gold Pro)."""
    try:
        return f"Port {4 - int(str(name).replace('eth', ''))} ({name})"
    except ValueError:
        return str(name)


def assessment_network(uuid):
    meta = INTERFACE_METADATA.get(str(uuid)) or {}
    return meta.get("display_name") or "", meta.get("vlan_id")


def assessment_build(st):
    """Every client's place and level, the gear, and the questions to ask."""
    up = lambda m: str(m or "").upper()
    switches = state.get("switches") or {}
    aps = state.get("access_points") or {}
    rmacs = {up(m) for m in router_macs()}
    gear_macs = {up(m) for m in list(switches) + list(aps)} | rmacs
    switch_macs = {up(m) for m in switches}
    # Each switch's way up: its port that lists a router MAC; the nearest unit
    # is the last name there (Switch #2's port lists the router, then Switch #1).
    uplink = {}
    for smac, sw in switches.items():
        for p in (sw.get("ports") or {}).values():
            if p.get("link_up") and {up(m) for m in p.get("connected_macs") or []} & rmacs and p.get("connected_names"):
                uplink[up(smac)] = p["connected_names"][-1]
    # The router as the switches name it (Firewalla Gold Pro), else as the host list does.
    router_name = next((p["connected_names"][0] for sw in switches.values() for p in (sw.get("ports") or {}).values()
                        if p.get("link_up") and p.get("connected_names") and {up(m) for m in p.get("connected_macs") or []} & rmacs), None) \
        or next((d.get("name") for d in state.get("devices") or [] if up(d.get("mac")) in rmacs), None) or "Router"
    stations = {up(k): v for k, v in (state.get("wifi_stations") or {}).items()}
    wired = {up(k): v for k, v in (state.get("wired_clients") or {}).items()}
    ambiguous = {up(k) for k in (state.get("ambiguous_wired_clients") or {})}
    answers = st["answers"]
    asks, links = {}, []
    others = []   # non-Firewalla gear the questions found or you named, for its picture and Topology

    def ask(qid, kind, title, text, facts=None):
        # facts: [[label, value], ...] that tell this question from another with
        # the same title (a client with two network cards has one question per card).
        a = answers.get(qid) or {}
        choice = next((c for c in ASSESSMENT_CHOICES[kind] if c[0] == a.get("answer")), None)
        asks[qid] = {"id": qid, "kind": kind, "title": title, "text": text, "facts": [f for f in facts or [] if f[1]], "seen": st.setdefault("ask_seen", {}).setdefault(qid, time.time()),
                     "choices": [[c[0], c[1]] for c in ASSESSMENT_CHOICES[kind]],
                     "answer": choice[0] if choice else None, "answer_label": choice[1] if choice else None,
                     "answered_at": a.get("at") if choice else None}
        return choice

    # Switch ports: shared by several clients, a link with nobody on it, or
    # two or more Firewalla units behind one port.
    port_of = {}
    for smac, sw in switches.items():
        for pn, p in (sw.get("ports") or {}).items():
            if not p.get("link_up"):
                continue
            where = f"{sw.get('name')} port {pn}"
            names = [n for n in p.get("connected_names") or [] if n]
            kind = p.get("connection_type")
            if kind == "client" and int(p.get("direct_client_count") or 0) > 1:
                qid = f"port|{up(smac)}|{pn}"
                port_of[(up(smac), str(pn))] = choice = ask(qid, "shared_port", f"What Is Plugged Into {where}?",
                    f"{int(p['direct_client_count'])} clients share this one port ({', '.join(names[:6])}), so something that isn't Firewalla is between them and the switch. Rules between those clients can't be enforced there.")
                others.append({"id": qid, "where": where, "on": "sw:" + smac, "port": str(pn), "guess": "router" if choice and choice[0] == "router" else "switch8",
                               "label": choice[1] if choice else "Something Non-Firewalla", "clients": int(p["direct_client_count"])})
            elif not kind and not names:
                choice = ask(f"port|{up(smac)}|{pn}", "empty_port", f"What Is Plugged Into {where}?",
                    f"The link is up ({p.get('link_speed') or '?'} Mbps{', VLAN ' + str(p['pvid']) if p.get('pvid') else ''}) but no client is seen on it.")
                if choice and choice[0] in ("switch", "router"):
                    others.append({"id": f"port|{up(smac)}|{pn}", "where": where, "on": "sw:" + smac, "port": str(pn),
                                   "guess": "router" if choice[0] == "router" else "switch8", "label": choice[1], "clients": 0})
            elif kind == "infrastructure" and len(names) >= 2 and len(p.get("connected_macs") or []) == len(names) \
                    and not {up(m) for m in p.get("connected_macs") or []} & (rmacs | switch_macs):
                qid = f"link|{up(smac)}|{pn}"
                choice = ask(qid, "gear_link", f"What Links {', '.join(names)} to {where}?",
                             f"{len(names)} Firewalla units are behind one switch port, so something that isn't Firewalla joins them: a powerline adapter or an unmanaged switch.")
                links.append({"id": qid, "where": where, "carries": names, "answer": choice[1] if choice else None})
                # Drawn where Topology already shows the link (its junction on that switch port).
                others.append({"id": qid, "where": where, "on": "sw:" + smac, "port": str(pn), "junction": True,
                               "guess": "switch8" if choice and choice[0] == "switch" else "powerline",
                               "label": choice[1] if choice else "A Powerline or Unmanaged Switch", "carries": names})

    # Router LAN ports with a link: each should lead to a Firewalla switch or AP.
    # (a switch port facing the router lists a router MAC and no other
    # Firewalla unit (the router shows more MACs there than it lists as its
    # own); one further down the chain lists the switches between too.)
    other_gear = gear_macs - rmacs
    to_router = sum(1 for sw in switches.values() for p in (sw.get("ports") or {}).values()
                    if p.get("link_up") and {up(m) for m in p.get("connected_macs") or []} & rmacs
                    and not {up(m) for m in p.get("connected_macs") or []} & other_gear)
    to_router += sum(1 for a in aps.values() if a.get("uplink_type") == "router")
    # (not a port an internet connection runs over: the router calls the port under PPPoE a LAN port, D-1242)
    lan_up = [p["name"] for p in state.get("ports") or [] if p.get("role") == "lan" and p.get("carrier") and p["name"] not in wan_ports()]
    for name in lan_up[to_router:] if len(lan_up) > to_router else []:
        choice = ask(f"router-port|{name}", "router_port", f"What Is Plugged Into Router {gold_pro_port(name)}?",
            "This router port has a link, but no Firewalla switch or AP is found on it.")
        if choice and choice[0] in ("switch", "router"):
            others.append({"id": f"router-port|{name}", "where": f"Router {gold_pro_port(name)}", "on": "router", "port": name,
                           "guess": "router" if choice[0] == "router" else "switch8", "label": choice[1], "clients": 0})

    # Every client. While the router's data is stale (D-1448) no new "How Is
    # X Connected?" question is asked and the wait before one starts over:
    # a client missing from an old AP list says nothing about where it is.
    now = time.time()
    stale = router_stale(now)
    clients = []
    for d in state.get("devices") or []:
        mac = up(d.get("mac"))
        if not mac or mac in gear_macs or "FIREWALLA" in up(d.get("vendor")):
            continue
        network, vlan = assessment_network(d.get("interface_uuid"))
        place = None
        if mac in stations:
            s = stations[mac]
            place = {"kind": "wifi", "gear": s.get("ap_name"), "ssid": s.get("ssid"), "band": s.get("band")}
        elif mac in wired and mac not in ambiguous:
            w = wired[mac]
            place = {"kind": "wired", "gear": w.get("switch_name"), "port": str(w.get("port")), "switch": up(w.get("switch_id")), "vlan": w.get("vlan_id")}
        if place:
            st["places"][mac] = {"place": place, "at": now}
            st["unplaced"].pop(mac, None)
        seen = st["places"].get(mac)
        if not place and seen and not d.get("online"):
            place = seen["place"]
        row = {"mac": mac, "name": d.get("name") or mac, "ip": d.get("ip"), "network": network, "vlan": vlan,
               "online": bool(d.get("online")), "place": place, "place_at": (seen or {}).get("at") if place else None}
        if place and place["kind"] == "wifi":
            row.update(level="Full", why=f"On {place['gear']}, a Firewalla access point")
        elif place and place["kind"] == "wired":
            shared = port_of.get((place.get("switch"), place.get("port")), False)
            if (place.get("switch"), place.get("port")) in port_of:
                row.update(level=shared[2] if shared else "Partial",
                           why=f"Shares {place['gear']} port {place['port']} with other clients" + (f": {shared[1]}" if shared else ": something non-Firewalla is between them"),
                           ask=f"port|{place['switch']}|{place['port']}")
            else:
                row.update(level="Full", why=f"Alone on {place['gear']} port {place['port']}, a Firewalla switch")
        elif stale and f"client|{mac}" not in st["answers"] and f"client|{mac}" not in st.get("ask_seen", {}):
            st["unplaced"][mac] = now
            row.update(level="Not Seen Yet", why="Waiting: the dashboard is not reading the router just now")
        elif d.get("online") and now - st["unplaced"].setdefault(mac, now) < ASSESSMENT_UNPLACED_WAIT and f"client|{mac}" not in st["answers"]:
            row.update(level="Not Seen Yet", why="Online, waiting to be reported by a Firewalla access point or switch")
        elif d.get("online") or f"client|{mac}" in st["answers"]:
            # Asked while online; once answered, the answer holds (and stays
            # under Answered) while the client is offline too.
            qid = f"client|{mac}"
            choice = ask(qid, "unplaced", f"How Is {row['name']} Connected?",
                         "It is online, but no Firewalla access point or switch reports it." + (" The switches see it on more than one port." if mac in ambiguous else ""),
                         [["Network", f"{network} (VLAN {vlan})" if network and vlan else network], ["IP Address", d.get("ip")], ["MAC Address", mac]])
            row.update(level=choice[2] if choice else "Ask", why=(f"{choice[1]} (your answer)" if choice else "Not reported by any Firewalla access point or switch"), ask=qid)
        else:
            row.update(level="Not Seen Yet", why="Offline, and not seen on Firewalla gear since this check started")
        if place and not row["online"]:
            row["why"] += " (where it was last seen)"
        clients.append(row)

    assessment_places_publish(st)

    # VPN clients: their traffic always goes through the router.
    for peers in (state.get("vpn_peers") or {}).values():
        for p in peers or []:
            clients.append({"mac": None, "name": p.get("name") or p.get("ip"), "ip": p.get("ip"), "network": p.get("interface"),
                            "vlan": None, "online": bool(p.get("online")), "place": {"kind": "vpn", "gear": p.get("interface")},
                            "place_at": None, "level": "Full", "why": "A VPN client: its traffic always goes through the router"})

    clients.sort(key=lambda c: ({"Hidden": 0, "Ask": 1, "Partial": 2, "Not Seen Yet": 3, "Full": 4}.get(c["level"], 5), natural_key(c["name"])))
    counts = {}
    for c in clients:
        counts[c["level"]] = counts.get(c["level"], 0) + 1
    gear = [{"kind": "router", "name": router_name, "unit": "router"}] \
        + [{"kind": "switch", "name": s.get("name"), "mac": up(m), "unit": "sw:" + m, "uplink": uplink.get(up(m))} for m, s in switches.items()] \
        + [{"kind": "ap", "name": a.get("name"), "mac": up(m), "unit": "ap:" + m, "uplink": a.get("uplink_name"), "uplink_type": a.get("uplink_type")} for m, a in aps.items()]
    st["ask_seen"] = {k: v for k, v in st.get("ask_seen", {}).items() if k in asks}
    findings = assessment_findings(st, clients, now)
    # List Check's open findings, one line each: they are done on Target Lists (owner, 25 Nov 2026).
    lc = [{"list": x.get("list"), "kind": x.get("kind"), "title": x.get("title") or x.get("text")}
          for x in (state.get("list_check") or {}).get("items") or [] if not x.get("declined")]
    # Unused Openings's Partly Used rules, one line each: narrowed there (D-1088).
    ou = assessment_partly_used(now)
    return {"at": now, "clients": clients, "counts": counts, "gear": gear, "links": links,
            "asks": sorted(asks.values(), key=lambda q: (q["answer"] is not None, q["title"])),
            "open_asks": sum(1 for q in asks.values() if q["answer"] is None),
            "past_answers": assessment_past_answers(st, asks, clients, switches),
            "findings": findings, "open_findings": sum(1 for x in findings if not x["declined"]), "list_check": lc, "open_unused": ou, "others": others}


def assessment_past_answers(st, asks, clients, switches):
    """Answers kept for questions that no longer apply (owner, 30 Nov 2026: the
    Questions box showed 1 of 13 answers, which read as answers lost). Each
    with the question as it was asked, the answer, and why it isn't asked now;
    newest first. A kept answer is used again if its question comes back."""
    by_mac = {c["mac"]: c for c in clients if c.get("mac")}
    kinds = {"client": ["unplaced"], "port": ["shared_port", "empty_port"], "link": ["gear_link"], "router-port": ["router_port"]}
    out = []
    for qid, a in st["answers"].items():
        if qid in asks:
            continue
        kind, _, rest = qid.partition("|")
        label = next((c[1] for k in kinds.get(kind, []) for c in ASSESSMENT_CHOICES[k] if c[0] == a.get("answer")), None)
        if not label:
            continue
        facts = []
        if kind == "client":
            c = by_mac.get(rest)
            title = f"How Is {c['name'] if c else rest} Connected?"
            place = (c or {}).get("place") or {}
            why = "The client is no longer in Firewalla's list" if not c \
                else f"Now reported by {place.get('gear')}" + (f" port {place['port']}" if place.get("port") else "") if place.get("gear") \
                else "Not asked right now"
            if c:
                facts = [f for f in [["Network", f"{c['network']} (VLAN {c['vlan']})" if c.get("network") and c.get("vlan") else c.get("network")], ["IP Address", c.get("ip")], ["MAC Address", rest]] if f[1]]
        elif kind in ("port", "link"):
            smac, _, pn = rest.partition("|")
            name = next((s.get("name") for m, s in switches.items() if str(m).upper() == smac), None) or smac
            title = f"What Is Plugged Into {name} port {pn}?" if kind == "port" else f"What Links the Firewalla Units on {name} port {pn}?"
            why = "The port no longer shows what was asked about"
        else:
            title = f"What Is Plugged Into Router {gold_pro_port(rest)}?"
            why = "A Firewalla switch or access point is found on the port now, or its link is down"
        out.append({"id": qid, "title": title, "facts": facts, "answer_label": label, "answered_at": a.get("at"), "why": why})
    return sorted(out, key=lambda x: -(x["answered_at"] or 0))


def assessment_rules_say(rows, sides, groups):
    """What your rules say for one device pair on one port, worked out as
    Policy works it out (its rules, the router's credits for the pair on any
    port, VqLAN and Isolation): "allowed", "blocked", "unclear" or "unknown"."""
    from access import access_address_rules, access_isolated, access_local_rules, check_local_access
    from policy import policy_verdict
    rules, iso, credits = access_local_rules() + access_address_rules(), access_isolated(), {}
    for src, dst, outcome, *_x, allowed_by, _bb in rows:
        credits.setdefault((src, dst), set()).update(x for x in str(allowed_by or "").split(",") if x)

    def say(src, dst, protocol, port):
        x, y = sides.get(src), sides.get(dst)
        if not (x and y):
            return "unknown"
        return policy_verdict(check_local_access(x, y, groups, rules, credits.get((src, dst), ()), port=(protocol, int(port)), isolated=iso))
    return say


def assessment_partly_used(now):
    """Unused Openings's Partly Used rows (a rule or port forward opening more
    ports than were used in 30 days, Keep Open ones left out), each as one
    line for the Findings box; read with the 7-day tier, every 10 minutes."""
    from access import open_unused_page
    if now - assessment_traffic.get("ou_at", 0) >= ASSESSMENT_TRAFFIC_EVERY:
        assessment_traffic["ou_at"] = now
        try:
            rows = (open_unused_page() or {}).get("ports") or []
            assessment_traffic["ou"] = [{"pid": x.get("pid"), "rule": x.get("rule"), "allowed": x.get("allowed"),
                                         "used": ", ".join(x.get("used") or []), "grants": x.get("grants")}
                                        for x in rows if x.get("state") == "Partly Used"]
        except Exception as exc:
            print("Assessment Unused Openings error:", exc)
    return assessment_traffic.get("ou") or []


def assessment_findings(st, clients, now):
    """The findings that need no traffic history (D-1072, "at once"):
      gear_partial  clients on non-Firewalla gear: VqLAN, Isolation and
                    Allowed Devices can't work between those of them on the
                    same network; the fix is the gear.
      gear_hidden   clients behind another router: no rule per client.
      unenforceable a rule of yours that names a client behind another
                    router: Firewalla can't tell that client's traffic apart.
      protect_lost  a client Firewalla stopped protecting with Device Active
                    Protect, on a network it is on for (D-1157).
    Then the rules analysis (rulecheck.py, 26 Nov 2026): rules that never
    work between clients on one network, Allowed Devices / VqLAN / Isolation
    on shared non-Firewalla gear, overridden rules, Allow against Block,
    duplicates (also a rule that repeats a wider one), group to group, and
    Allow rules nothing has used for 30 days. Then, once a full week of
    traffic is recorded, the 7-day tier (trafficcheck.py, D-1088): tries
    blocked day after day.
    Each with facts (Clients, Why It Matters, What To Do), numbered steps
    and Decline (not offered again while it stays the same finding, as List
    Check's Decline, D-1063). Clients the owner placed one by one count as
    their own gear: two of them may not share it."""
    from access import access_local_rows, access_rule_text, access_sides
    from policy import policy_state_load
    from rulecheck import rule_findings
    from trafficcheck import TRAFFIC_DAYS, TRAFFIC_ORDER, traffic_covered, traffic_findings
    sets = {}
    for c in clients:
        if c["level"] in ("Partial", "Hidden") and c.get("mac"):
            key = (c["level"], c.get("ask") or c["mac"])
            sets.setdefault(key, []).append(c)
    sides, groups = access_sides()
    # Behind another router every rule that names the client fails, internet
    # ones (Device Active Protect, a list On it) too: Firewalla can't tell it apart.
    rules = (state.get("policy_rules") or {}).get("rules") or []
    every = [r for r in rules if r.get("disabled") is not True]
    rule_names_client = lambda r, m: any(str(o.get("kind")) == "device" and str(o.get("id") or "").upper() == m
                             for s in ("applies_on", "matching") for o in ((r.get(s) or {}), (r.get(s) or {}).get("object") or {}))
    out = []

    def add(fid, kind, tone, title, facts, steps, sig):
        no = st.setdefault("declined", {}).get(fid)
        first = st.setdefault("first_seen", {}).setdefault(fid, now)
        st.setdefault("last_seen", {})[fid] = now
        out.append({"id": fid, "kind": kind, "tone": tone, "title": title, "facts": facts, "steps": steps,
                    "text": title + ". " + " ".join(f"{k}: {v}" for k, v in facts),
                    "sig": sig, "first_seen": first, "declined": no["at"] if no and no.get("sig") == sig else None})

    for (level, key), group in sorted(sets.items(), key=lambda t: t[0]):
        names = sorted((c["name"] for c in group), key=natural_key)
        where = next((f"{c['place']['gear']} port {c['place']['port']}" for c in group if (c.get("place") or {}).get("kind") == "wired"), None)
        listed = ", ".join(names[:8]) + (f" and {len(names) - 8} more" if len(names) > 8 else "")
        if level == "Partial":
            add(f"gear|{key}", "gear_partial", "warn",
                f"{len(names)} client{'' if len(names) == 1 else 's'} on non-Firewalla gear{' at ' + where if where else ''}",
                [["Clients", listed],
                 ["Why It Matters", "Firewalla's switches and access points enforce VqLAN, Isolation and Allowed Devices between clients on the same network; this gear doesn't, so between those of them on the same network none of these work. Rules between networks and to the internet still do."],
                 ["What To Do", "Put them on Firewalla gear, or give that gear a network of its own so traffic to and from it passes the router."]],
                ["Connect these clients to a Firewalla access point or to Firewalla switch ports of their own (one client per port)",
                 "Or: give the non-Firewalla switch or access point its own network or VLAN on the router, so their traffic to your other clients passes Firewalla",
                 "Check this page again: they show as Full once a Firewalla access point or switch reports each of them"],
                ",".join(names))
        else:
            add(f"gear|{key}", "gear_hidden", "bad",
                f"{len(names)} client{'' if len(names) == 1 else 's'} behind another router{' at ' + where if where else ''}",
                [["Clients", listed],
                 ["Why It Matters", "Firewalla sees the other router's one address for everything behind it, so no rule, group or alarm can be about one of these clients."],
                 ["What To Do", "Turn the other router into an access point (bridge mode), or connect its clients to Firewalla gear."]],
                ["In the other router's settings, switch it to access point or bridge mode (its clients then get their addresses from Firewalla), or move them to Firewalla gear",
                 "Check this page again: each shows on its own once Firewalla can see it"],
                ",".join(names))
        # Rules of yours that name a client behind another router.
        if level != "Hidden":
            continue
        macs = [c["mac"] for c in group if c["mac"] in sides]
        for r in every:
            hit = sorted((sides[m]["name"] for m in macs if rule_names_client(r, m)), key=natural_key)
            if not hit:
                continue
            why = f"It names {', '.join(hit[:6])}, behind another router: Firewalla can't tell that client's traffic apart."
            text = access_rule_text(r)
            add(f"rule|{r.get('pid')}|{key}", "unenforceable", "warn", f"Rule #{r.get('pid')} can't work as written",
                [["Rule", f"#{r.get('pid')} {r.get('action')} · {text}"], ["Why It Matters", why],
                 ["What To Do", "Fix the gear first (the box above); until then this rule does nothing for these clients."]],
                ["Do the steps in the box about this gear above", "Then check this page again: this goes once the clients are Full"],
                f"{r.get('pid')}:{','.join(hit)}")
    for f in rule_findings(rules, groups, sides, clients, now):
        add(f["id"], f["kind"], f["tone"], f["title"], f["facts"], f["steps"], f["sig"])
    # A port forward one of your Block rules stops for all of the internet
    # (D-1147): nobody can reach it, so the forward is an open door to nothing
    # or the Block is wider than meant. Part blocks (a country, a list) are
    # only listed on Port Forwards: they are usually meant.
    from portforwards import pf_blocked_by, pf_words
    for m in (feature_settings.get("box") or {}).get("port_forward_maps") or []:
        if not m.get("enabled"):
            continue
        full = [b for b in pf_blocked_by(m, sides, rules) if b["full"]]
        if full:
            add(f"forward|{m['proto']}|{m['port']}", "forward_blocked", "warn", f"Port forward {m['proto'].upper()} {m['port']} can't be reached",
                [["Forward", pf_words(m, sides)],
                 ["Blocked By", "; ".join(f"#{b['pid']} {b['text']}" for b in full)],
                 ["Why It Matters", "On Firewalla a Block rule on traffic coming in wins over a port forward: this rule blocks all internet traffic to that client, so nobody can use the forward."],
                 ["What To Do", "If the forward is still needed, narrow the Block (outbound only, or only some countries); if not, delete the forward."]],
                ["Decide whether the forward is still needed: Port Forwards shows when it was last used",
                 "If it is: in the Firewalla app, open the Block rule and set its direction to outbound only, or limit it to the countries or lists you mean to block",
                 "If it isn't: in the Firewalla app, delete the port forward (Network Manager › Port Forwarding)",
                 "Check this page again: this goes once the forward can be reached or is gone"],
                f"{m['to_mac'] or m['to_ip']}:{m.get('to_port') or m['port']}:{','.join(b['pid'] for b in full)}")
    # A client that lost Device Active Protect (owner, 28 Nov 2026, D-1157:
    # a test port forward to a smart speaker was followed by Firewalla calling it
    # "an ineligible device" and removing its two protection rules; nothing
    # said so). Only on a network Device Active Protect is on for (the owner's
    # condition): one where another client is protected now. "Lost" = it was
    # seen protected before (kept in st["protect"]), or the change history
    # shows its protection rule removed. Not the clients Firewalla never
    # protected (phones, PCs, its own equipment, ones that always did too
    # much), and not one you turned it off for yourself.
    from access import msp_changes_load
    from onboarding import OB_DAP_PROTECTED
    protect_state = lambda m: str((access_device_protect.get(m) or {}).get("state") or "").lower()
    covered = {s.get("network") for m, s in sides.items() if s.get("network") and protect_state(m) in OB_DAP_PROTECTED}
    removed = [e for e in msp_changes_load() if " removed: " in str(e.get("text")) and "dap_" in str(e.get("text"))]
    kept = st.setdefault("protect", {})
    for mac, s in sides.items():
        now_ = protect_state(mac)
        if now_ in OB_DAP_PROTECTED:
            kept[mac] = {"at": now}
            continue
        if now_ != "not_applicable":
            kept.pop(mac, None)
            continue
        rec = kept.get(mac)
        if rec is None:
            at = max((e.get("at") or 0 for e in removed if mac in (e.get("macs") or [])), default=0)
            if not at:
                continue
            rec = kept[mac] = {"at": at, "lost_at": at}
        rec.setdefault("lost_at", now)
        if s.get("network") not in covered:
            continue
        reason = str((access_device_protect.get(mac) or {}).get("reason") or "").strip()
        since = time.strftime("%d %b %H:%M", time.localtime(rec["lost_at"]))
        add(f"protect|{mac}", "protect_lost", "warn", f"{s['name']} lost Device Active Protect",
            [["Client", f"{s['name']} on {s.get('network_name') or 'its network'}"],
             ["Since", since],
             ["Firewalla's Reason", reason or "none given"],
             ["Why It Matters", "Device Active Protect held this client to the destinations it had learned and blocked the rest. "
                                "Without it only your own rules limit it. Firewalla took it away by itself; the other clients on this network keep theirs."],
             ["What To Do", "Look at what changed for this client just before, undo it if it isn't needed, and see whether Firewalla protects it again."]],
            [f"In the Firewalla app, open {s['name']} and look at Device Active Protect: it shows whether the client is eligible",
             "Think back to what changed for it just before: a port forward to it, a new rule on it, or new things it started to reach. Undo it if it isn't needed",
             "Firewalla decides by itself whether a client qualifies; if it stays ineligible, your own rules for its group are what protect it",
             "This goes once Firewalla protects it again; Decline if you accept it as it is"],
            f"{mac}:{int(rec['lost_at'])}")
    for mac in [m for m in kept if m not in sides]:
        del kept[mac]
    # The 7-day tier (trafficcheck.py, D-1088): only once a full week of traffic is recorded.
    # A week of rows is read every 10 minutes, not at every look.
    # A failed read keeps the last result and waits the same 10 minutes: the
    # rest of the assessment still goes out (code review 27 Nov 2026).
    if now - assessment_traffic["at"] >= ASSESSMENT_TRAFFIC_EVERY:
        assessment_traffic["at"] = now
        try:
            rows = access_local_rows(TRAFFIC_DAYS * 24)
            # Only blocks you chose leave it out (Keep, Kept Router Rule, your own
            # pick): not Policy's own 7-day settle ("default") or its automatic kinds.
            keep_blocked = {k for k, d in (policy_state_load().get("decisions") or {}).items()
                            if d.get("intent") == "block" and d.get("kind") in ASSESSMENT_OWN_DECISIONS}
            # Once a full week has been seen it stays seen: a recording gap a week
            # back (the NAS off overnight) doesn't take the tier away again.
            week_seen = bool(st.get("traffic_week_at"))
            found = traffic_findings(rows, sides, keep_blocked, assessment_rules_say(rows, sides, groups), now, week_seen=week_seen)
            if found is not None and not week_seen:
                st["traffic_week_at"] = now
            assessment_traffic.update(found=found, days=TRAFFIC_DAYS if found is not None else min(traffic_covered(rows, now), TRAFFIC_DAYS))
        except Exception as exc:
            print("Assessment 7-day findings error:", exc)
    found = assessment_traffic["found"]
    st["traffic"] = {"ready": found is not None, "days": assessment_traffic["days"], "at": assessment_traffic["at"]}
    for f in found or []:
        add(f["id"], f["kind"], f["tone"], f["title"], f["facts"], f["steps"], f["sig"])
    kinds = ("gear_hidden", "gear_partial", "unenforceable", "forward_blocked", "protect_lost", "contradiction", "overridden", "never_same_network",
             "group_to_group", "never_partial", "duplicate", *TRAFFIC_ORDER, "unused")
    out.sort(key=lambda x: (x["declined"] is not None, kinds.index(x["kind"]), x["title"]))
    # A finding that goes keeps its first-seen time for a day: one that comes
    # back (a laptop asleep, a failed read) isn't new again (code review 27 Nov 2026).
    last = st.setdefault("last_seen", {})
    st["first_seen"] = {k: v for k, v in st.get("first_seen", {}).items() if now - last.get(k, 0) < ASSESSMENT_FIRST_SEEN_KEEP}
    st["last_seen"] = {k: v for k, v in last.items() if k in st["first_seen"]}
    return out


def assessment_history(st):
    """How many days back the router still holds local traffic: a ten-minute
    window 1, 3, 7, 14 and 30 days ago, read once a day."""
    h = st["history"]
    if time.time() - (h.get("checked_at") or 0) < ASSESSMENT_HISTORY_EVERY:
        return
    now, probes, error = time.time(), {}, None
    for days in ASSESSMENT_HISTORY_DAYS:
        begin = now - days * 86400
        try:
            probes[str(days)] = len(local_history_fetch(begin, begin + 600))
        except Exception as exc:
            error = f"{days} days back: {exc}"
            break
    held = max((int(k) for k, n in probes.items() if n), default=0)
    st["history"] = {"checked_at": now, "probes": probes, "days_held": held, "error": error,
                     "text": (f"The router holds at least {held} day{'' if held == 1 else 's'} of local traffic" if held else "The router holds less than a day of local traffic")
                     + (f" (checked back to {max(int(k) for k in probes)} days)" if probes else "")}


def assessment_run(history=False):
    """Work everything out and publish it. history: also the once-a-day
    look at the router's history, after the rest (its reads take a minute
    or two, so they never hold up the clients or an answer). The whole of it
    is kept here for its own page; state["assessment"] holds only what every
    page needs (counts, what waits for you), as the status data goes to
    every page every few seconds."""
    # Published inside the lock: a look still running can't publish its older
    # result over a Decline or an answer pressed meanwhile (code review 27 Nov 2026).
    with assessment_lock:
        st = assessment_load()
        out = assessment_build(st)
        assessment_save(st)
        assessment_publish({**out, "history": st["history"], "traffic": st.get("traffic"), "offer": assessment_offer_view(st["offer"], out["at"])})
    if history:
        h = {"history": dict(st["history"])}
        try:
            assessment_history(h)
        except Exception as exc:
            h["history"] = {**h["history"], "error": str(exc), "checked_at": time.time()}
        if h["history"] != st["history"]:
            with assessment_lock:
                st = assessment_load()
                st["history"] = h["history"]
                assessment_save(st)
                assessment_publish({**assessment_full, "history": h["history"]})
    return assessment_full


assessment_full = None


def assessment_publish(full):
    global assessment_full
    open_asks = [q for q in full["asks"] if not q["answer"]]
    full = {**full, "pictures": gear_pictures_load()}
    assessment_full = full
    # Topology draws from the status data: the picks and the non-Firewalla gear (small).
    state["gear_pictures"] = {"picks": full["pictures"], "others": full.get("others") or []}
    if full["offer"]["state"] != "yes":
        # Not started (no Yes yet): the findings are worked out but not shown or counted.
        full = {**full, "findings": [], "open_findings": 0}
        assessment_full = full
    open_finds = [x for x in full["findings"] if not x["declined"]]
    state["assessment"] = {"at": full["at"], "counts": full["counts"], "open_asks": len(open_asks), "open_findings": len(open_finds),
                           "open": len(open_asks) + len(open_finds), "offer": full["offer"],
                           "newest_at": max([q["seen"] for q in open_asks] + [x["first_seen"] for x in open_finds], default=0)}


def assessment_worker():
    try:
        assessment_places_publish(assessment_load())   # at once: the Clients pages need only the answers
    except Exception as exc:
        print("Network Assessment answers not read:", exc)
    time.sleep(120)   # the router's devices, switches and APs are read first
    while True:
        try:
            if router_ready():
                assessment_run(history=True)
        except Exception as exc:
            print("Network Assessment error:", exc)
        time.sleep(ASSESSMENT_EVERY)


@app.get("/api/assessment")
def api_assessment():
    if not assessment_full:
        return {"ready": False, "text": "Learning your network: about two minutes after a start."}
    return {"ready": True, **assessment_full}


@app.post("/api/assessment/answer")
def api_assessment_answer(payload: dict = Body(default={})):
    """The owner's answer to one question ({id, answer}); answer "" takes it back."""
    f_ = Fields(payload)
    qid, answer = f_.text("id", 200), f_.text("answer", 40)
    current = next((q for q in (assessment_full or {}).get("asks") or [] if q["id"] == qid), None)
    if not current and not answer:
        # Forget a kept answer whose question no longer applies (No Longer Asked).
        with assessment_lock:
            st = assessment_load()
            had = st["answers"].pop(qid, None)
            assessment_save(st)
        if had:
            assessment_run()
        return {"ok": True} if had else {"ok": False, "error": "That answer is already gone."}
    if not current:
        return {"ok": False, "error": "That question is gone: what it asked about has changed."}
    if answer and answer not in {c[0] for c in ASSESSMENT_CHOICES[current["kind"]]}:
        return {"ok": False, "error": "Unknown answer"}
    with assessment_lock:
        st = assessment_load()
        if answer:
            st["answers"][qid] = {"answer": answer, "at": time.time()}
        else:
            st["answers"].pop(qid, None)
        assessment_save(st)
    assessment_run()
    return {"ok": True}


@app.post("/api/assessment/offer")
def api_assessment_offer(payload: dict = Body(default={})):
    """The pop-up's answer, or Run Assessment: {choice: yes | no | later}."""
    choice = Fields(payload).text("choice", 10)
    if choice not in ("yes", "no", "later"):
        return {"ok": False, "error": "Unknown choice"}
    now = time.time()
    with assessment_lock:
        st = assessment_load()
        st["offer"] = {"state": choice, "at": now, **({"ask_after": now + ASSESSMENT_LATER} if choice == "later" else {})}
        assessment_save(st)
    if assessment_full:
        assessment_run()
    return {"ok": True}


def gear_pictures_load():
    return policy_read_json(GEAR_PICTURES_FILE) or {}


def gear_pictures_save(picks):
    temporary = GEAR_PICTURES_FILE + ".tmp"
    with open(temporary, "w", encoding="utf-8") as handle:
        json.dump(picks, handle)
    os.replace(temporary, GEAR_PICTURES_FILE)


def gear_unit_known(unit):
    a = assessment_full or {}
    return unit in {g.get("unit") for g in a.get("gear") or []} | {o["id"] for o in a.get("others") or []}


def gear_photo_drop(pick):
    """Delete a unit's old photo file (its pick is being replaced)."""
    name = (pick or {}).get("photo")
    if name and re.fullmatch(GEAR_PHOTO_NAME, name):
        try:
            os.remove(os.path.join(GEAR_PHOTO_DIR, name))
        except OSError:
            pass


@app.post("/api/gear-pictures/pick")
def api_gear_pictures_pick(payload: dict = Body(default={})):
    """A unit's picture: {unit, art}: one of our drawings, or "standard"
    (the unit's usual picture: its drawing, or the guess for non-Firewalla gear)."""
    f_ = Fields(payload)
    unit, art = f_.text("unit", 200, strip=False), f_.text("art", 40)
    if not gear_unit_known(unit):
        return {"ok": False, "error": "That unit isn't in Your Equipment now."}
    # Maker drawings (TP-Link Omada, Ubiquiti UniFi: D-1075 part 3) are known by their id.
    if art != "standard" and art not in GEAR_ART and not re.fullmatch(r"(omada|unifi)-[a-z0-9-]{2,40}", art):
        return {"ok": False, "error": "Unknown picture"}
    with gear_lock:
        picks = gear_pictures_load()
        gear_photo_drop(picks.get(unit))
        if art == "standard":
            picks.pop(unit, None)
        else:
            picks[unit] = {"art": art, "at": time.time()}
        gear_pictures_save(picks)
    assessment_run()
    return {"ok": True}


@app.post("/api/gear-pictures/photo")
def api_gear_pictures_photo(payload: dict = Body(default={})):
    """Your own photo of a unit: {unit, data} (data: a JPEG, PNG or WebP,
    as a data: address or plain base64, up to 4 MB). Kept only in
    /data/gear-photos, never shared."""
    unit = Fields(payload).text("unit", 200, strip=False)
    if not gear_unit_known(unit):
        return {"ok": False, "error": "That unit isn't in Your Equipment now."}
    raw = str(payload.get("data") or "")
    if len(raw) > GEAR_PHOTO_MAX * 4 // 3 + 200:
        return {"ok": False, "error": "That photo is over 4 MB: use a smaller one."}
    try:
        body = base64.b64decode(raw.split(",", 1)[1] if raw.startswith("data:") else raw, validate=True)
    except ValueError:
        return {"ok": False, "error": "That isn't a picture file."}
    ext = next((e for magic, e in GEAR_PHOTO_TYPES.items() if body.startswith(magic)), None)
    if ext == "webp" and body[8:12] != b"WEBP":
        ext = None
    if not ext:
        return {"ok": False, "error": "Use a JPEG, PNG or WebP photo."}
    if len(body) > GEAR_PHOTO_MAX:
        return {"ok": False, "error": "That photo is over 4 MB: use a smaller one."}
    now = time.time()
    name = f"{hashlib.sha1(unit.encode()).hexdigest()[:16]}-{int(now)}.{ext}"
    os.makedirs(GEAR_PHOTO_DIR, exist_ok=True)
    with open(os.path.join(GEAR_PHOTO_DIR, name), "wb") as handle:
        handle.write(body)
    with gear_lock:
        picks = gear_pictures_load()
        gear_photo_drop(picks.get(unit))
        picks[unit] = {"photo": name, "at": now}
        gear_pictures_save(picks)
    assessment_run()
    return {"ok": True, "photo": name}


@app.get("/api/gear-pictures/photo/{name}")
def api_gear_pictures_photo_file(name: str):
    if not re.fullmatch(GEAR_PHOTO_NAME, name or ""):
        return Response(status_code=404)
    path = os.path.join(GEAR_PHOTO_DIR, name)
    if not os.path.isfile(path):
        return Response(status_code=404)
    # The name changes with every new photo, so it can be kept a long time.
    return FileResponse(path, headers={"Cache-Control": "max-age=31536000, immutable"})


@app.post("/api/assessment/decline")
def api_assessment_decline(payload: dict = Body(default={})):
    """Decline a finding ({id}): not offered again while it stays the same
    finding; {id, offer: true} offers it again."""
    f_ = Fields(payload)
    fid = f_.text("id", 300)
    found = next((x for x in (assessment_full or {}).get("findings") or [] if x["id"] == fid), None)
    if not found:
        return {"ok": False, "error": "That finding is gone: it was put right."}
    with assessment_lock:
        st = assessment_load()
        st.setdefault("declined", {})
        if payload.get("offer") is True:
            st["declined"].pop(fid, None)
        else:
            st["declined"][fid] = {"at": time.time(), "sig": found["sig"]}
        assessment_save(st)
    assessment_run()
    return {"ok": True}
