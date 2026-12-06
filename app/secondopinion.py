# SECOND OPINION (owner, 3 Dec 2026, D-1246..D-1249). A second look at the
# internet traffic Firewalla ALLOWED, from sources Firewalla doesn't use, at
# no cost: no Claude question, no paid service, and nothing about your
# traffic leaves the dashboard.
#   Sources  public threat lists (hostile addresses, phishing sites),
#            downloaded once a day into /data/lists and matched here. Security
#            only: ads are left to Firewalla's own lists. You can add a list
#            of your own by its https address (owner, 3 Dec 2026, D-1252): it
#            is checked against the last 7 days at once, so its hits show
#            what it would block before you block anything with it; it is
#            downloaded again with the rest. A list you added never feeds
#            the Hostile lists.
#   Hits     an allowed connection, in or out, to something a source names:
#            kept in second_opinion.json. Only traffic Firewalla ALLOWED is
#            ever looked at, so nothing Firewalla blocked reaches To Decide.
#            Flagged on the Second Opinion page and its menu heading only,
#            never on Status or Needs You (owner, 3 Dec 2026).
#            A hit's states (owner, 3 Dec 2026, D-1250):
#              new        To Decide: Add to MSP List, or Dismiss.
#              queued     waiting to be sent to the Seen list.
#              blocked    sent: a line on the Seen list.
#              dismissed  not offered again, its connections still counted.
#            A dismissed hit comes back to To Decide only when a source that
#            didn't name it at the dismissal names it now (a source dropping
#            and naming it again doesn't count). A hit on the Seen list that
#            Firewalla allows again (its list or rule gone or off) comes back
#            as an ordinary hit, noted "was on your MSP list"; nothing else is
#            done when a list is removed or switched off.
#   Lists    what goes to Firewalla. A list of your own holds 2,000 lines
#            and you get 100 of them, so not everything fits:
#            Hostile Addresses = Spamhaus DROP whole + every address that
#            enough address sources agree on (2 or 3, a setting); Seen = the
#            hits you chose to Block. You make one Block rule per list, once;
#            after that an update of the list is the block.
#   Upload   the ONE place the dashboard writes to anything of Firewalla's:
#            your MSP's target lists, through its API with a Full Access
#            token. The Upload Method, picked on the page (owner, 3 Dec 2026,
#            D-1252): "manual" (nothing is sent: you copy the lines into MSP
#            yourself), "ask" (Assisted: the token is pasted for each upload
#            and never saved) or "keep" (Automatic: the token kept on Settings
#            is used and the lists upload by themselves). A Seen list that is
#            full needs a new target list: that one is only made when you
#            say so (Upload Now after the notice). Only lists
#            the dashboard made are ever written: found by the id MSP gave
#            when it made them and by a marker in their Notes, never by name
#            (your own lists may be called anything). Rules are never touched.

import ipaddress
import json
import math
import os
import re
import socket
import threading
import time
from urllib.parse import urljoin, urlparse

import requests
from fastapi import Body
from fastapi.responses import PlainTextResponse

from core import CONFIG_DIR, DATA_DIR, Fields, app, msp, policy_read_json, state
from flows import internet_traffic_connection, internet_traffic_stats
from access import access_target_list_side
from traffic import DEST_LIST_DIR, msp_settings

SO_FILE = os.environ.get("FIREWALLA_SECOND_OPINION_FILE", os.path.join(DATA_DIR, "second_opinion.json"))
SO_TOKEN_FILE = os.environ.get("FIREWALLA_MSP_WRITE_TOKEN_FILE") or os.path.join(
    CONFIG_DIR if os.access(CONFIG_DIR, os.W_OK) else DATA_DIR, "msp_write_token")
SO_EVERY = 300                    # seconds between looks at the traffic
SO_REFRESH_SECONDS = 86400        # a source is downloaded again after a day
SO_FIRST_DAYS = 7                 # the first look goes this far back
SO_LIST_LINES = 2000              # lines in one target list of your own (MSP Professional)
SO_SENT_GRACE = 1800              # seconds after a hit was sent before traffic to it counts as "allowed again" (the rule takes a moment to apply)
SO_KEEP_DAYS = 30                 # a blocked hit leaves the Seen list once no source has named it for this long
SO_FETCH_BYTES = 80 * 1024 * 1024  # the most that is read of a list you added
SO_OWN_SOURCES = 10               # sources you can add
SO_MARK = "fwd-so"                # the marker in a list's Notes: [fwd-so:hostile:1]
SO_EMPTY_LINE = "192.0.2.1"       # the one line of an emptied Seen list: an address set aside for examples (RFC 5737), used by nobody
SO_NAME = re.compile(r"^(?=.{4,253}$)([a-z0-9_]([a-z0-9_\-]{0,61}[a-z0-9_])?\.)+[a-z][a-z0-9\-]{1,62}$")

# key: (file, address, name, kind, what it lists, fewest entries a real download has)
SO_SOURCES = {
    "drop": ("so-spamhaus-drop.txt", "https://www.spamhaus.org/drop/drop.txt", "Spamhaus DROP", "ip",
             "networks run by criminals or hijacked", 300),
    "et": ("so-et-compromised.txt", "https://rules.emergingthreats.net/blockrules/compromised-ips.txt", "Emerging Threats", "ip",
           "compromised machines", 50),
    "cins": ("so-cins-army.txt", "https://cinsscore.com/list/ci-badguys.txt", "CINS Army", "ip", "addresses seen attacking", 1000),
    "blde": ("so-blocklist-de.txt", "https://lists.blocklist.de/lists/all.txt", "blocklist.de", "ip",
             "attackers reported in the last 48 hours", 1000),
    "ipsum": ("so-ipsum-3.txt", "https://raw.githubusercontent.com/stamparm/ipsum/master/levels/3.txt", "IPsum", "ip",
              "addresses on three or more public lists", 1000),
    "parmy": ("so-phishing-army.txt", "https://phishing.army/download/phishing_army_blocklist.txt", "Phishing Army", "name",
              "phishing sites", 5000),
    "ophish": ("so-openphish.txt", "https://openphish.com/feed.txt", "OpenPhish", "name", "live phishing pages", 20),
}
SO_BIT = {key: 1 << i for i, key in enumerate(SO_SOURCES)}


def so_sources(settings):
    """The built-in sources and the ones you added, in SO_SOURCES' layout. One
    you added ("own3") lists whatever it lists (addresses and sites: "any")."""
    out = dict(SO_SOURCES)
    for own in settings.get("own_sources") or []:
        out[own["key"]] = (f"so-{own['key']}.txt", own["url"], own["name"], "any", "added by you", 1)
    return out


def so_bit(key):
    """A source's bit in a hit's "which sources" number. An added source's
    key is never used twice, so neither is its bit."""
    if key in SO_BIT:
        return SO_BIT[key]
    return 1 << (len(SO_SOURCES) + int(key[3:])) if re.fullmatch(r"own\d+", key) else 1


# The lists' names in MSP unless you change them on the page (owner, 3 Dec
# 2026, D-1251: a name is yours to choose; a list is found by its id and its
# Notes marker, never by its name). Hostile lists get " 1", " 2" after theirs;
# a second Seen list (the first one full) gets " 2".
SO_LIST_NAMES = {"hostile": "Second Opinion Hostile", "seen": "Second Opinion Seen"}
SO_LIST_NAME_RULE = re.compile(r"[A-Za-z0-9][A-Za-z0-9 ._&()\-]{0,27}")


def so_list_name(st, role, index=1):
    base = (st["settings"].get("names") or {}).get(role) or SO_LIST_NAMES[role]
    return f"{base} {index}" if role == "hostile" or index > 1 else base

so_lock = threading.Lock()
so_sets = {"match": None, "loaded_at": 0, "counts": {}, "hostile": [], "hostile_match": None}
so_files = {}                     # key -> {error, tried_at}
so_push_state = {"running": False, "tried_at": 0}


# ------------------------------------------------------------------
# What is kept
# ------------------------------------------------------------------

def so_load():
    st = policy_read_json(SO_FILE) or {}
    st.setdefault("hits", {})
    st.setdefault("lists", [])        # [{id, role, index, name, count, pushed_at}]
    st.setdefault("scan_hour", None)
    settings = st.setdefault("settings", {})
    # The Upload Method: "manual", "ask" (Assisted) or "keep" (Automatic); None until you pick one on
    # the page (owner, 3 Dec 2026, D-1253: nothing is offered for upload before that).
    if not settings.get("mode_picked"):
        settings["mode"] = None
    settings.setdefault("auto", False)     # every hit is put on the Seen list without asking
    settings.setdefault("agree", 3)        # address sources that must name an address before it is blocked up front
    settings.setdefault("off", [])         # sources switched off
    return st


def so_save(st):
    temporary = SO_FILE + ".tmp"
    with open(temporary, "w", encoding="utf-8") as handle:
        json.dump(st, handle)
    os.replace(temporary, SO_FILE)


def so_token_read():
    try:
        with open(SO_TOKEN_FILE, encoding="utf-8") as handle:
            return handle.read().strip()
    except OSError:
        return ""


def so_token_write(token):
    temporary = SO_TOKEN_FILE + ".tmp"
    with open(temporary, "w", encoding="utf-8") as handle:
        handle.write(token)
    try:
        os.chmod(temporary, 0o600)
    except OSError:
        pass
    os.replace(temporary, SO_TOKEN_FILE)


def so_token_forget():
    try:
        os.remove(SO_TOKEN_FILE)
    except OSError:
        pass


# ------------------------------------------------------------------
# Reading a block list, and matching against it
# ------------------------------------------------------------------

# A PAGE ADDRESS IS NOT A SITE (5 Dec 2026). OpenPhish lists pages
# ("https://host/path"). Only the host can be matched against traffic, so a
# page on docs.google.com made every visit to Google Docs a hit, and Block
# sent docs.google.com and *.docs.google.com to All Devices. Now: the host of
# a page address is kept as that one name ("=host": names under it don't
# match, and the Seen list gets no "*.host" line), and a page on one of these
# shared hosts, or on a name under them, is left out. A short list, not a
# complete one: a hit on any other shared host still asks you first.
SO_SHARED_HOSTS = frozenset("""
google.com googleapis.com googleusercontent.com withgoogle.com youtube.com microsoft.com office.com live.com
microsoftonline.com onedrive.com 1drv.ms dropbox.com dropboxusercontent.com box.com wetransfer.com mediafire.com
github.com githubusercontent.com gitlab.com bitbucket.org apple.com icloud.com amazon.com facebook.com fb.com
instagram.com whatsapp.com twitter.com x.com t.co linkedin.com reddit.com discord.com discordapp.com t.me telegram.org
canva.com notion.so adobe.com archive.org ipfs.io bit.ly tinyurl.com is.gd cutt.ly rebrand.ly linktr.ee qrco.de
""".split())


def so_shared_host(name):
    parts = str(name).split(".")
    return any(".".join(parts[i:]) in SO_SHARED_HOSTS for i in range(len(parts) - 1))


def so_parse(lines):
    """Any common block-list layout -> (networks, names). Understood: one
    address, range or name a line; a hosts file ("0.0.0.0 name"); an ad-block
    filter ("||name^"); a wildcard ("*.name"); a page address (its site);
    "address<tab>count". Comment lines and your own networks' kind of
    addresses (private, loopback) are left out. The host of a page address
    comes back as "=host" (see SO_SHARED_HOSTS)."""
    nets, names = set(), set()
    for line in lines:
        text = line.strip()
        if not text or text[0] in "#;!":
            continue
        if text.startswith("||"):
            text = re.split(r"[\^/$]", text[2:], maxsplit=1)[0]
        fields = re.split(r"[\s,;#]+", text)
        token = fields[0]
        if token in ("0.0.0.0", "127.0.0.1", "::", "::1") and len(fields) > 1 and fields[1]:
            token = fields[1]
        page = False
        if "://" in token:
            address = urlparse(token)
            token, page = address.hostname or "", bool((address.path or "").strip("/") or address.query)
        token = token.lower().lstrip("*").strip(".")
        if not token:
            continue
        try:
            net = ipaddress.ip_network(token, strict=False)
        except ValueError:
            if SO_NAME.match(token) and not (page and so_shared_host(token)):
                names.add("=" + token if page else token)
            continue
        # A line wider than a /8 (IPv6: a /16) is left out (5 Dec 2026, D-1340):
        # "1.2.3.4/0", a slip in a source, would name every address and turn
        # the Hostile lines into "block everything".
        if net.prefixlen < (8 if net.version == 4 else 16):
            continue
        if not (net.is_private or net.is_loopback or net.is_multicast or net.is_unspecified or net.is_link_local or net.is_reserved):
            nets.add(net)
    return nets, names


def so_build(parsed):
    """{key: (networks, names)} -> what a destination is matched against:
    networks by version and prefix length ({whole network as a number: which
    sources}), names ({name: which sources}: a site and everything under
    it), exact (the same for the host of a page address: that name only)."""
    table = {"nets": {4: {}, 6: {}}, "names": {}, "exact": {}}
    for key, (nets, names) in parsed.items():
        bit = so_bit(key)
        for net in nets:
            by_prefix = table["nets"][net.version].setdefault(net.prefixlen, {})
            number = int(net.network_address)
            by_prefix[number] = by_prefix.get(number, 0) | bit
        for name in names:
            where, name = (table["exact"], name[1:]) if name.startswith("=") else (table["names"], name)
            where[name] = where.get(name, 0) | bit
    return table


def so_match_ip(table, text):
    """-> (which sources, the widest list line that holds it) or (0, None)."""
    try:
        ip = ipaddress.ip_address(str(text))
    except ValueError:
        return 0, None
    bits, value, mask, widest = (32 if ip.version == 4 else 128), int(ip), 0, None
    for prefix, by_prefix in table["nets"][ip.version].items():
        number = value >> (bits - prefix) << (bits - prefix)
        found = by_prefix.get(number)
        if found:
            mask |= found
            if widest is None or prefix < widest[1]:
                widest = (number, prefix)
    if not mask:
        return 0, None
    line = str(ip) if widest[1] == bits else str(ipaddress.ip_network(widest))
    return mask, line


def so_match_name(table, text):
    """A site name, or a site it is under ("a.b.evil.com" under "evil.com"),
    or the host of a listed page -> (which sources, the name listed) or
    (0, None)."""
    whole = str(text or "").lower().strip(".")
    parts = whole.split(".")
    for i in range(len(parts) - 1):
        name = ".".join(parts[i:])
        found = table["names"].get(name)
        if found:
            return found | (table["exact"].get(whole, 0) if i == 0 else 0), name
    found = table["exact"].get(whole) if len(parts) > 1 else None
    return (found, whole) if found else (0, None)


def so_keys(mask):
    keys = [key for key, bit in SO_BIT.items() if mask & bit]
    rest, n = mask >> len(SO_SOURCES), 0
    while rest:
        if rest & 1:
            keys.append(f"own{n}")
        rest, n = rest >> 1, n + 1
    return keys


# ------------------------------------------------------------------
# The sources: download, load
# ------------------------------------------------------------------

def so_source_file(source):
    return os.path.join(DEST_LIST_DIR, source[0])


def so_read_file(path):
    with open(path, encoding="utf-8", errors="replace") as handle:
        return handle.read().splitlines()


def so_download(key, source):
    """One source to a temporary file, then in place of the old one: only
    when it reads as a list of the size a real one has (an error page or a
    changed layout never replaces a good copy). One you added is fetched
    from a public https address only, 80 MB at most."""
    _, url, _, kind, _, fewest = source
    os.makedirs(DEST_LIST_DIR, exist_ok=True)
    # Its own temporary file (5 Dec 2026, D-1343): two downloads of one source
    # at once (Download Now pressed twice) wrote the same one.
    temporary = f"{so_source_file(source)}.{threading.get_ident()}.download"
    info = so_files.setdefault(key, {})
    try:
        if kind == "any":
            with open(temporary, "w", encoding="utf-8") as handle:
                handle.write("\n".join(so_fetch(url)))
        else:
            with requests.get(url, timeout=120, stream=True, headers={"User-Agent": "firewalla-dashboard"}) as r:
                r.raise_for_status()
                with open(temporary, "wb") as handle:
                    for chunk in r.iter_content(1 << 16):
                        handle.write(chunk)
        nets, names = so_parse(so_read_file(temporary))
        entries = len(nets) if kind == "ip" else len(names) if kind == "name" else len(nets) + len(names)
        if entries < fewest:
            raise RuntimeError("no addresses or site names were found in it" if kind == "any" else f"the download has only {entries} entries")
        os.replace(temporary, so_source_file(source))
        info.update(error=None, tried_at=time.time())
        return True
    except Exception as exc:
        try:
            os.remove(temporary)
        except OSError:
            pass
        info.update(error=f"couldn't download: {str(exc)[:160]}", tried_at=time.time())
        print("Second Opinion download error:", key, exc)
        return False


def so_hostile_lines(parsed, settings):
    """What is blocked up front, as target-list lines: Spamhaus DROP whole,
    and each address that at least settings["agree"] of the other address
    sources name. Neighbouring addresses are joined into ranges; IPv6 is left
    out (watched here, not sent)."""
    agree = max(2, int(settings.get("agree") or 3))
    keep = set(n for n in (parsed.get("drop") or (set(), set()))[0] if n.version == 4)
    count = {}
    for key, (nets, _) in parsed.items():
        if key == "drop":
            continue
        for net in nets:
            if net.version == 4:
                count[net] = count.get(net, 0) + 1
    keep.update(net for net, n in count.items() if n >= agree)
    out = sorted(ipaddress.collapse_addresses(keep), key=lambda n: int(n.network_address))
    return [str(n.network_address) if n.prefixlen == 32 else str(n) for n in out]


def so_load_sets(settings):
    parsed, counts = {}, {}
    for key, source in so_sources(settings).items():
        if key in settings.get("off", []):
            continue
        try:
            nets, names = so_parse(so_read_file(so_source_file(source)))
        except OSError:
            continue
        parsed[key] = (nets, set()) if source[3] == "ip" else (set(), names) if source[3] == "name" else (nets, names)
        counts[key] = len(parsed[key][0]) + len(parsed[key][1])
    # The Hostile lists come from the built-in address sources only: a list you added is watched, never sent up front.
    hostile = so_hostile_lines({k: v for k, v in parsed.items() if k in SO_SOURCES and SO_SOURCES[k][3] == "ip"}, settings)
    table = so_build(parsed)
    so_sets.update(match=table, counts=counts, loaded_at=time.time(), hostile=hostile,
                   hostile_match=so_build({"hostile": so_parse(hostile)}), names_n=len(table["names"].keys() | table["exact"].keys()),
                   addresses=sum(len(d) for version in (4, 6) for d in table["nets"][version].values()))


def so_refresh(settings, force=False):
    """Download what is a day old (or everything: force), then load. -> whether anything new came in."""
    changed = False
    for key, source in so_sources(settings).items():
        if key in settings.get("off", []):
            continue
        try:
            age = time.time() - os.path.getmtime(so_source_file(source))
        except OSError:
            age = None
        tried = (so_files.get(key) or {}).get("tried_at") or 0
        if force or age is None or (age > SO_REFRESH_SECONDS and time.time() - tried > 3600):
            changed = so_download(key, source) or changed
    if changed or so_sets["match"] is None:
        so_load_sets(settings)
    return changed


# ------------------------------------------------------------------
# The look at the allowed traffic
# ------------------------------------------------------------------

def so_traffic(since_hour):
    """Allowed internet traffic from since_hour on, an hour and a connection
    kind a row: (hour, client, destination, remote address, direction,
    protocol, port, connections, last seen)."""
    with internet_traffic_connection() as connection:
        return connection.execute(
            "SELECT hour, device_mac, destination, remote_ip, direction, protocol, port, SUM(COALESCE(starts, flows)), MAX(last_ts)"
            " FROM internet_traffic_hourly WHERE hour >= ? AND outcome = 'allowed'"
            " GROUP BY hour, device_mac, destination, remote_ip, direction, protocol, port", (int(since_hour),)).fetchall()


def so_matches(rows, table):
    """Each traffic row that a list names -> (row, kind, target, list line, which sources)."""
    known = {}
    for row in rows:
        destination, remote = str(row[2] or ""), str(row[3] or "")
        found = known.get((destination, remote))
        if found is None:
            found = []
            mask, line = so_match_ip(table, remote or destination)
            if mask:
                found.append(("ip", remote or destination, line, mask))
            if destination and destination != remote:
                mask, line = so_match_name(table, destination)
                if mask:
                    found.append(("name", line, line, mask))
            known[(destination, remote)] = found
        for kind, target, line, mask in found:
            yield row, kind, target, line, mask


def so_scan(full=False):
    """Look at the traffic since the last look; add to the hits; publish.
    full: the last 7 days again, for a source just added or a download that
    brought new lines (5 Dec 2026: a threat list names an address after it
    misbehaved, so a connection that morning to an address listed that
    afternoon was never matched: only the last hour or two were read). Hits
    it finds are new ones, and a hit already kept only learns who names it
    (its hours were counted before)."""
    if not internet_traffic_stats.get("ready") or so_sets["match"] is None:
        return
    now = time.time()
    this_hour = int(now // 3600 * 3600)
    with so_lock:
        st = so_load()
        counted = (st["scan_hour"] - 3600) if st.get("scan_hour") else None   # hours before this are in the kept hits already
        since = counted if counted and not full else this_hour - SO_FIRST_DAYS * 86400
        rows = so_traffic(since)
        found_now = set()
        totals = {}   # (hit id, client, hour) -> connections
        for row, kind, target, line, mask in so_matches(rows, so_sets["match"]):
            hour, mac, destination, remote, direction, protocol, port, n, last = row
            hid = f"{kind}:{target}"
            hit = st["hits"].get(hid)
            if hit is None:
                hit = st["hits"][hid] = {"id": hid, "kind": kind, "target": target, "found_at": now, "first_seen": last or hour,
                                         "last_seen": 0, "state": "queued" if st["settings"].get("auto") else "new", "state_at": now,
                                         "clients": {}, "names": [], "ports": [], "directions": []}
                found_now.add(hid)
            hit["entry"], hit["sources"] = line, so_keys(mask)
            # Named only by a page on it: this name alone is blocked, not what is under it.
            hit["page_only"] = kind == "name" and line not in so_sets["match"]["names"]
            # Dismissed, and a source that didn't name it then names it now: back to To Decide.
            fresh = [k for k in hit["sources"] if k not in (hit.get("dismissed_sources") or [])]
            if hit["state"] == "dismissed" and fresh:
                hit.update(state="new", found_at=now, back={"dismissed_at": hit["state_at"], "sources": fresh}, state_at=now)
            if counted and hour < counted and hid not in found_now:
                continue
            # On the Seen list, and allowed again well after it was sent: back to To Decide
            # (it stays on the list while you decide: so_seen_lines).
            if hit["state"] == "blocked" and (last or 0) > hit["state_at"] + SO_SENT_GRACE:
                hit.update(state="new", found_at=now, was_listed=hit["state_at"], state_at=now)
            hit["first_seen"] = min(hit["first_seen"], last or hour)
            hit["last_seen"] = max(hit["last_seen"], last or hour)
            for field, value in (("names", destination), ("ports", f"{str(protocol or '').upper()} {port}".strip()), ("directions", direction)):
                if value and value != target and value not in hit[field] and len(hit[field]) < 8:
                    hit[field].append(value)
            totals[(hid, mac, hour)] = totals.get((hid, mac, hour), 0) + int(n or 0)
            client = hit["clients"].setdefault(mac, {"n": 0, "hours": {}, "last": 0})
            client["last"] = max(client["last"], last or hour)
        for (hid, mac, hour), n in totals.items():
            st["hits"][hid]["clients"][mac]["hours"][str(hour)] = n
        # Hours that won't be read again are added up; the last two stay apart (their rows still grow).
        for hit in st["hits"].values():
            for client in hit["clients"].values():
                for hour in [h for h in client["hours"] if int(h) < this_hour - 3600]:
                    client["n"] += client["hours"].pop(hour)
            # Still named by a source today? (A blocked hit no source has named for SO_KEEP_DAYS leaves the Seen list.)
            mask = (so_match_ip if hit["kind"] == "ip" else so_match_name)(so_sets["match"], hit["target"])[0]
            if mask:
                hit["listed_at"] = now
        so_seen_in_msp(st, now)
        for hit in st["hits"].values():
            if hit["state"] == "queued" and so_ip6(hit):
                hit.update(state="new", state_at=now)
        st["scan_hour"] = this_hour
        st["scanned_at"] = now
        so_save(st)
    so_publish(st)


def so_seen_in_msp(st, now):
    """A hit waiting to be sent that one of your MSP target lists already
    holds, however it got there (Update Lists, pasted in by hand, or a list
    of your own): it leaves Pending Upload (owner, 3 Dec 2026, D-1251). On a
    list the dashboard didn't make, it is also left off the Seen list
    ("elsewhere": that list's name). Your MSP's lists are read every 5
    minutes; imported and Firewalla-managed lists aren't read."""
    ours = {l["id"] for l in st["lists"]}
    held = {}   # line -> (list id, list name)
    for lid, tl in msp["lists"].items():
        for t in tl.get("targets") or []:
            held.setdefault(str(t).strip().lower().partition(",")[0], (lid, tl.get("name") or lid))
    for hit in st["hits"].values():
        found = held.get(hit["target"].lower())
        if hit["state"] == "queued" and found:
            hit.update(state="blocked", state_at=now)
            if found[0] not in ours:
                hit["elsewhere"] = found[1]
        elif hit.get("elsewhere") and not (found and found[0] not in ours):
            hit.pop("elsewhere")   # gone from that list: the Seen list takes it at the next update


def so_ip6(hit):
    """An IPv6 address: the Seen list never carries one (so_seen_lines), so it
    can't be put on Pending Upload, and one put there before 5 Dec 2026 goes
    back to To Decide (D-1342: it waited for ever and made the automatic
    upload run every 5 minutes)."""
    return hit["kind"] == "ip" and ":" in hit["target"]


def so_publish(st):
    hits = list(st["hits"].values())
    new = [h for h in hits if h["state"] == "new"]
    queued = [h for h in hits if h["state"] == "queued"]
    # Counted for the page's own menu mark only (owner, 3 Dec 2026: not on
    # Status or Needs You): hits to decide, and blocks waiting to be sent.
    state["second_opinion"] = {"at": st.get("scanned_at") or 0, "new": len(new), "queued": len(queued), "open": len(new) + len(queued),
                               "newest_at": max([h["found_at"] for h in new] + [h["state_at"] for h in queued], default=0)}


# ------------------------------------------------------------------
# The lists for Firewalla, and the update
# ------------------------------------------------------------------

def so_seen_lines(st):
    """The Seen list: every hit you chose to Block that a source still names
    (or named in the last SO_KEEP_DAYS), unless Hostile Addresses holds it
    already. A site gets two lines: itself and everything under it."""
    out, now = [], time.time()
    for hit in sorted(st["hits"].values(), key=lambda h: h["found_at"]):
        if hit.get("elsewhere") or not (hit["state"] in ("queued", "blocked") or (hit["state"] == "new" and hit.get("was_listed"))) or now - (hit.get("listed_at") or hit["found_at"]) > SO_KEEP_DAYS * 86400:
            continue
        if hit["kind"] == "name":
            out += [hit["target"]] if hit.get("page_only") else [hit["target"], "*." + hit["target"]]
        elif ":" not in hit["target"] and not (so_sets["hostile_match"] and so_match_ip(so_sets["hostile_match"], hit["target"])[0]):
            out.append(hit["target"])
    return out


def so_hostile_split(hostile, count, held):
    """The Hostile lines over `count` lists. A line a list already holds in
    MSP stays in that list (owner, 3 Dec 2026, D-1255: the daily change then
    shows only what really came and went, never a line moving from one list
    to another); new lines go, in order, to the lists furthest below an even
    share. held: each list's lines in MSP now ([] for one not there yet)."""
    order = {line: i for i, line in enumerate(hostile)}
    lists, taken = [], set()
    for i in range(count):
        keep = [line for line in dict.fromkeys(held[i] if i < len(held) else []) if line in order and line not in taken]
        taken.update(keep)
        lists.append(keep)
    new = [line for line in hostile if line not in taken]
    share = math.ceil(len(hostile) / count) if count else 0
    for keep in lists:
        room = max(0, share - len(keep))
        keep += new[:room]
        new = new[room:]
    for keep in lists:   # what is left when some lists hold more than their share
        room = max(0, SO_LIST_LINES - len(keep))
        keep += new[:room]
        new = new[room:]
    return [sorted(keep, key=order.get) for keep in lists]


def so_plan(st, remote=None):
    """The lists as they should be now: [{role, index, name, lines, id}].
    The Hostile lines are spread over as many lists as they need, and never
    over fewer than were made (a list a rule points at is never left empty
    or deleted); see so_hostile_split. remote: your MSP's lists as just read
    ({id: list}); without it, as last read with the read-only token."""
    made = lambda role: sorted((l for l in st["lists"] if l["role"] == role), key=lambda l: l["index"])
    lists_now = msp["lists"] if remote is None else remote
    plan = []
    hostile = so_sets["hostile"] or []
    # A list already made stays in the plan while the sources are still loading (its lines empty: nothing is sent).
    count = max(len(made("hostile")), math.ceil(len(hostile) / SO_LIST_LINES))
    held = [[str(t).strip() for t in (lists_now.get(l["id"]) or {}).get("targets") or []] for l in made("hostile")]
    for i, chunk in enumerate(so_hostile_split(hostile, count, held)):
        plan.append({"role": "hostile", "index": i + 1, "name": so_list_name(st, "hostile", i + 1), "lines": chunk})
    # The Seen list is always in the plan, so its name shows before anything is on it (it is created with its first line).
    # A full one goes on into a second list, and never back to fewer lists than were made.
    seen = so_seen_lines(st)
    # MSP takes no empty list, so a Seen list already made whose last line
    # was taken off carries one line that names nothing real (5 Dec 2026,
    # D-1344: the last address stayed blocked in the MSP and the page said
    # "0 to remove").
    if not seen and made("seen"):
        seen = [SO_EMPTY_LINE]
    for i in range(max(1, len(made("seen")), math.ceil(len(seen) / SO_LIST_LINES))):
        plan.append({"role": "seen", "index": i + 1, "name": so_list_name(st, "seen", i + 1), "lines": seen[i * SO_LIST_LINES:(i + 1) * SO_LIST_LINES]})
    for p in plan:
        p["id"] = next((l["id"] for l in st["lists"] if l["role"] == p["role"] and l["index"] == p["index"]), None)
        # The list before it is full: a new target list, made only when you say so (D-1252).
        p["new_list"] = bool(p["role"] == "seen" and p["index"] > 1 and not p["id"] and p["lines"])
    return plan


def so_notes(role, index):
    what = ("Addresses several threat lists agree on, and Spamhaus DROP." if role == "hostile"
            else "Addresses and sites a threat list names that contacted this network, blocked from the dashboard.")
    return f"Made by the dashboard (Second Opinion). {what} Rewritten at each update: don't edit. [{SO_MARK}:{role}:{index}]"


def so_block_rules():
    """{target list id: [(rule number, Domain-only?)]} for the active Block
    rules that use a list. A rule in Block Mode Domain-only blocks by site
    name only, so it doesn't count as the list's Block rule (owner, 3 Dec
    2026, D-1256: the lists hold addresses)."""
    out = {}
    for r in (state.get("policy_rules") or {}).get("rules") or []:
        side = access_target_list_side(r)
        if side and r.get("disabled") is not True and str(r.get("action") or "") == "block":
            out.setdefault(str((r.get(side) or {}).get("id")), []).append((str(r.get("pid")), r.get("dnsmasq_only") is True))
    return out


def so_plan_public(st):
    """The plan beside what your MSP has (as last read with the read-only token)."""
    rules, out = so_block_rules(), []
    for p in so_plan(st):
        there = msp["lists"].get(p["id"]) if p["id"] else None
        have, want = set(str(t).strip() for t in (there or {}).get("targets") or []), set(p["lines"])
        out.append({"role": p["role"], "index": p["index"], "name": p["name"], "id": p["id"], "lines": len([l for l in p["lines"] if l != SO_EMPTY_LINE]),
                    "in_msp": bool(there), "add": len(want - have) if p["lines"] or not there else 0, "remove": len(have - want) if p["lines"] else 0,
                    "msp_name": (there or {}).get("name"), "rename": bool(there and there.get("name") != p["name"]), "new_list": p["new_list"],
                    "rules": [pid for pid, _ in rules.get(str(p["id"])) or []], "domain_only": [pid for pid, only in rules.get(str(p["id"])) or [] if only], "pushed_at": next((l.get("pushed_at") for l in st["lists"] if l["id"] == p["id"]), None)})
    return out


def so_msp_call(method, path, token, body=None):
    url = msp_settings()[0]
    response = requests.request(method, f"{url}{path}", headers={"Authorization": f"Token {token}"}, json=body, timeout=90)
    try:
        answer = response.json()
    except ValueError:
        answer = None
    return response.status_code, answer


so_push_lock = threading.Lock()


def so_push(token, new_list="ask"):
    """One upload at a time (5 Dec 2026, D-1375): Upload Now pressed while the
    automatic upload ran could make the same new list twice in your MSP."""
    if not so_push_lock.acquire(blocking=False):
        return {"ok": False, "error": "An upload is running."}
    try:
        return so_push_run(token, new_list)
    finally:
        so_push_lock.release()


def so_push_run(token, new_list="ask"):
    """Send the lists to your MSP. new_list: what to do when the Seen list is
    full and a new target list is needed: "ask" (send nothing, say so),
    "skip" (send the rest: the upload that runs by itself) or "make" (you
    said so). Only lists the dashboard made are written:
    a list is one of ours when MSP gave us its id AND its Notes still carry
    our marker (a list whose marker is gone was changed by hand: left alone,
    reported). A list that isn't there yet is created. Nothing is deleted,
    and no rule is read or written here."""
    if not msp_settings()[0]:
        return {"ok": False, "error": "Firewalla MSP isn't set up on Settings."}
    if not re.fullmatch(r"[A-Za-z0-9._\-]{16,200}", token or ""):
        return {"ok": False, "error": "Paste the whole Full Access token."}
    try:
        status, remote = so_msp_call("GET", "/v2/target-lists", token)
    except requests.RequestException:
        return {"ok": False, "error": "Your MSP didn't answer. Check that the dashboard reaches the internet."}
    if status in (401, 403):
        return {"ok": False, "error": "MSP refused the token."}
    if status != 200 or not isinstance(remote, list):
        return {"ok": False, "error": f"MSP answered with an error ({status})."}
    remote = {str(t.get("id")): t for t in remote if str(t.get("id") or "").startswith("TL-")}
    marked = lambda t, role, index: f"[{SO_MARK}:{role}:{index}]" in str(t.get("notes") or "")
    created = updated = same = 0
    errors = []
    with so_lock:
        st = so_load()
        plan = so_plan(st, remote)
        needed = next((p["name"] for p in plan if p["new_list"]), None)
        if needed and new_list == "ask":
            return {"ok": False, "new_list": needed, "error": "New Target List required; verify name and then click Upload Now"}
        for p in plan:
            role, index, lines = p["role"], p["index"], p["lines"]
            if not lines or (p["new_list"] and new_list == "skip"):
                continue   # MSP takes no empty list; an emptied Seen list keeps its last lines until there is a new one
            lid = p["id"] if p["id"] in remote else next((i for i, t in remote.items() if marked(t, role, index)), None)   # found again by its marker
            body = {"targets": lines, "notes": so_notes(role, index)}
            try:
                if lid:
                    if not marked(remote[lid], role, index):
                        errors.append(f"\"{remote[lid].get('name')}\" no longer carries the dashboard's note: left alone.")
                        continue
                    if [str(t).strip() for t in remote[lid].get("targets") or []] == lines and remote[lid].get("name") == p["name"]:
                        same += 1
                    else:
                        status, answer = so_msp_call("PATCH", f"/v2/target-lists/{lid}", token, {"name": p["name"], **body})
                        if status == 403:
                            errors.append("MSP refused the change: the token is Read Only. Paste a Full Access token.")
                            break
                        if status != 200:
                            errors.append(f"\"{remote[lid].get('name')}\": MSP answered {status} {str(answer)[:160]}")
                            continue
                        updated += 1
                else:
                    status, answer = so_msp_call("POST", "/v2/target-lists", token, {"name": p["name"], "owner": "global", **body})
                    if status == 403:
                        errors.append("MSP refused the change: the token is Read Only. Paste a Full Access token.")
                        break
                    if status != 200 or not isinstance(answer, dict) or not str(answer.get("id") or "").startswith("TL-"):
                        errors.append(f"\"{p['name']}\" wasn't created: MSP answered {status} {str(answer)[:160]}")
                        continue
                    lid, created = str(answer["id"]), created + 1
            except requests.RequestException as exc:
                errors.append(f"\"{p['name']}\": {str(exc)[:120]}")
                continue
            st["lists"] = [l for l in st["lists"] if not (l["role"] == role and l["index"] == index)] + [
                {"id": lid, "role": role, "index": index, "name": p["name"], "count": len(lines), "pushed_at": time.time()}]
            if role == "seen":
                sent = set(lines)
                for hit in st["hits"].values():
                    if hit["state"] == "queued" and hit["target"] in sent:
                        hit.update(state="blocked", state_at=time.time())
        # A queued address Hostile Addresses already holds is blocked by that list.
        for hit in st["hits"].values():
            if hit["state"] == "queued" and hit["kind"] == "ip" and so_sets["hostile_match"] and so_match_ip(so_sets["hostile_match"], hit["target"])[0] \
                    and any(l["role"] == "hostile" for l in st["lists"]):
                hit.update(state="blocked", state_at=time.time())
        st["pushed_at"] = time.time()
        st["push_note"] = {"at": time.time(), "created": created, "updated": updated, "same": same, "errors": errors}
        so_save(st)
    so_publish(st)
    try:
        from traffic import msp_lists_now
        msp["lists_at"] = 0
        msp_lists_now()
    except Exception:
        pass
    return {"ok": not errors, "created": created, "updated": updated, "same": same, "errors": errors,
            "error": " ".join(errors) if errors else None}


# ------------------------------------------------------------------
# Fetching a list you added
# ------------------------------------------------------------------

def so_public_host(url):
    """Only a public https address is fetched (never one on your own networks)."""
    parts = urlparse(url)
    if parts.scheme != "https" or not parts.hostname:
        raise RuntimeError("the address must start with https://")
    for info in socket.getaddrinfo(parts.hostname, 443, type=socket.SOCK_STREAM):
        ip = ipaddress.ip_address(info[4][0])
        if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_multicast:
            raise RuntimeError("that address is on a private network")


def so_fetch(url):
    for _ in range(4):
        so_public_host(url)
        with requests.get(url, timeout=120, stream=True, allow_redirects=False, headers={"User-Agent": "firewalla-dashboard"}) as r:
            if r.status_code in (301, 302, 303, 307, 308) and r.headers.get("Location"):
                url = urljoin(url, r.headers["Location"])
                continue
            r.raise_for_status()
            chunks, size = [], 0
            for chunk in r.iter_content(1 << 16):
                chunks.append(chunk)
                size += len(chunk)
                if size > SO_FETCH_BYTES:
                    raise RuntimeError("the list is larger than 80 MB")
            return b"".join(chunks).decode("utf-8", "replace").splitlines()
    raise RuntimeError("too many redirects")


# ------------------------------------------------------------------
# The worker and the page
# ------------------------------------------------------------------

def second_opinion_worker():
    # The sources already downloaded are loaded at once, so the page has its lists right after a restart.
    try:
        with so_lock:
            st = so_load()
        so_load_sets(st["settings"])
    except Exception as exc:
        print("Second Opinion error:", exc)
    time.sleep(150)   # the router, MSP and traffic tables come in first
    while True:
        try:
            with so_lock:
                st = so_load()
            changed = so_refresh(st["settings"])
            so_scan(full=changed)
            # Automatic, with the token kept on Settings: the lists upload by
            # themselves, once a day after the sources came in, and within
            # minutes of an Add to Pending Upload. A new target list is never
            # made this way.
            if st["settings"]["mode"] == "keep" and so_token_read() and time.time() - so_push_state["tried_at"] > 240:
                with so_lock:
                    st = so_load()
                waiting = any(h["state"] == "queued" and not so_ip6(h) for h in st["hits"].values())
                if waiting or changed or time.time() - (st.get("pushed_at") or 0) > SO_REFRESH_SECONDS:
                    so_push_state["tried_at"] = time.time()
                    result = so_push(so_token_read(), "skip")
                    if not result.get("ok") and "created" not in result and result.get("error") and result["error"] != "An upload is running.":
                        # It never got as far as the lists (the MSP didn't answer or
                        # refused the token): said on the page like any upload's
                        # errors (5 Dec 2026, D-1341: nothing was said).
                        with so_lock:
                            st = so_load()
                            st["push_note"] = {"at": time.time(), "created": 0, "updated": 0, "same": 0,
                                               "errors": ["The automatic upload didn't run: " + result["error"]]}
                            so_save(st)
        except Exception as exc:
            print("Second Opinion error:", exc)
        time.sleep(SO_EVERY)


def so_settings_public(st=None):
    if st is None:
        with so_lock:
            st = so_load()
    return {**st["settings"], "names": {role: (st["settings"].get("names") or {}).get(role) or SO_LIST_NAMES[role] for role in SO_LIST_NAMES},
            "token_kept": bool(so_token_read()), "msp": bool(msp_settings()[0]), "pushed_at": st.get("pushed_at"),
            "push_note": st.get("push_note"),
            "sources": [{"key": key, "name": name, "kind": kind, "what": what, "on": key not in st["settings"]["off"]}
                        for key, (_, _, name, kind, what, _) in so_sources(st["settings"]).items()]}


@app.get("/api/second-opinion-page")
def api_second_opinion_page():
    with so_lock:
        st = so_load()
    devices = {str(d.get("mac") or "").upper(): d.get("name") for d in state.get("devices") or []}
    all_sources = so_sources(st["settings"])
    names = {key: v[2] for key, v in all_sources.items()}
    hits = []
    for h in st["hits"].values():
        clients = sorted(({"mac": mac, "name": devices.get(str(mac).upper()) or mac, "n": c["n"] + sum(c["hours"].values()), "last": c["last"]}
                          for mac, c in h["clients"].items()), key=lambda c: -c["n"])
        hits.append({"id": h["id"], "kind": h["kind"], "target": h["target"], "entry": h.get("entry"), "sources": [names.get(k, k) for k in h.get("sources") or []],
                     "clients": clients, "n": sum(c["n"] for c in clients), "first_seen": h["first_seen"], "last_seen": h["last_seen"], "found_at": h["found_at"],
                     "state": "dismissed" if h["state"] == "acked" else h["state"], "state_at": h["state_at"], "names": h["names"], "ports": h["ports"], "directions": h["directions"],
                     "back": ({"dismissed_at": h["back"]["dismissed_at"], "sources": [names.get(k, k) for k in h["back"]["sources"]]} if h.get("back") else None),
                     "was_listed": h.get("was_listed"), "elsewhere": h.get("elsewhere"), "page_only": bool(h.get("page_only")),
                     "up_front": bool(h["kind"] == "ip" and so_sets["hostile_match"] and so_match_ip(so_sets["hostile_match"], h["target"])[0])})
    sources = []
    for key, source in all_sources.items():
        _, url, name, kind, what, _ = source
        try:
            fetched = os.path.getmtime(so_source_file(source))
        except OSError:
            fetched = None
        sources.append({"key": key, "name": name, "kind": kind, "what": what, "url": url, "on": key not in st["settings"]["off"], "own": key not in SO_SOURCES,
                        "entries": so_sets["counts"].get(key), "fetched_at": fetched, "error": (so_files.get(key) or {}).get("error")})
    own = sum(1 for _ in msp["lists"])
    # What waits under Pending Upload, as target-list lines: to copy into MSP by hand (the Manual method).
    additions = []
    for h in sorted((h for h in st["hits"].values() if h["state"] == "queued"), key=lambda h: h["found_at"]):
        additions += [h["target"], "*." + h["target"]] if h["kind"] == "name" else [h["target"]]
    return {"now": time.time(), "scanned_at": st.get("scanned_at"), "hits": hits, "sources": sources, "own_sources_most": SO_OWN_SOURCES,
            "watched": {"addresses": so_sets.get("addresses") or 0, "names": so_sets.get("names_n") or 0},
            "plan": so_plan_public(st), "hostile_lines": len(so_sets["hostile"] or []), "list_lines": SO_LIST_LINES, "own_lists": own,
            "settings": so_settings_public(st), "pushing": so_push_state["running"], "additions": additions}


@app.post("/api/second-opinion/hit")
def api_second_opinion_hit(payload: dict = Body(default={})):
    """Add to MSP List (onto the Seen list at the next update), Dismiss (not
    offered again unless a new source names it) or back to To Decide (Undo,
    Offer Again, Take Off the List) for one hit."""
    fields = Fields(payload)
    hid, to = fields.text("id", 300), fields.choice("to", ("queued", "dismissed", "new"))
    with so_lock:
        st = so_load()
        hit = st["hits"].get(hid)
        if not hit or not to:
            return {"ok": False, "error": "That hit is no longer listed."}
        if to == "queued" and so_ip6(hit):
            return {"ok": False, "error": "The Seen list takes IPv4 addresses and site names only, so an IPv6 address can't be uploaded. Block it in the Firewalla app, then Dismiss it here."}
        if to == "dismissed":
            # The sources that name it now: only one outside these brings it back.
            hit["dismissed_sources"] = sorted(set(hit.get("dismissed_sources") or []) | set(hit.get("sources") or []))
        if to != "queued":
            hit.pop("was_listed", None)   # dismissed, or taken off the list: it leaves the Seen list at the next update
        hit.pop("back", None)
        hit.update(state=to, state_at=time.time())
        so_save(st)
    so_publish(st)
    return {"ok": True}


@app.post("/api/second-opinion/settings")
def api_second_opinion_settings(payload: dict = Body(default={})):
    """The page's and Settings' choices. mode: the Upload Method ("manual",
    "ask" = Assisted, "keep" = Automatic). token: the Full Access token to
    keep, for Automatic (checked with your MSP first); forget: delete the
    kept one. The token is never sent back to a page."""
    fields = Fields(payload)
    note = None
    with so_lock:
        st = so_load()
        settings = st["settings"]
        mode = fields.choice("mode", ("manual", "ask", "keep"))
        token = fields.text("token", 200)
        if mode:
            settings["mode"], settings["mode_picked"] = mode, True
        if payload.get("forget") is True:
            so_token_forget()
            note = "The kept Full Access token was deleted."
        elif token:
            if not re.fullmatch(r"[A-Za-z0-9._\-]{16,200}", token):
                return {"ok": False, "error": "Paste the whole Full Access token to keep."}
            try:
                status, _ = so_msp_call("GET", "/v2/target-lists", token)
            except requests.RequestException:
                return {"ok": False, "error": "Your MSP didn't answer, so the token wasn't checked or kept."}
            if status != 200:
                return {"ok": False, "error": "MSP refused the token." if status in (401, 403) else f"MSP answered with an error ({status})."}
            so_token_write(token)
            note = "MSP answered with the token. It is kept on this dashboard" + (
                "; the lists now upload by themselves." if settings["mode"] == "keep" else ". Pick Automatic on Second Opinion for the lists to upload by themselves.")
        role = fields.choice("list", ("hostile", "seen"))
        if role:
            name = " ".join(fields.text("name", 60).split())
            if not SO_LIST_NAME_RULE.fullmatch(name):
                return {"ok": False, "error": "A list's name is 1 to 28 letters, numbers and spaces (Hostile lists get a number after it)."}
            others = {str(tl.get("name") or "").lower() for lid, tl in msp["lists"].items() if lid not in {l["id"] for l in st["lists"]}}
            if any(n.lower() in others for n in ([name] if role == "seen" else []) + [f"{name} {i}" for i in range(1, 6)]):
                return {"ok": False, "error": "One of your own target lists already has that name."}
            settings.setdefault("names", {})[role] = name
            note = "The name is kept. A list already in your MSP is renamed at the next upload."
        if "auto" in payload:
            settings["auto"] = payload.get("auto") is True
        if payload.get("agree") in (2, 3):
            settings["agree"] = payload["agree"]
        source = fields.choice("source", tuple(so_sources(settings)))
        if source:
            settings["off"] = sorted((set(settings["off"]) - {source}) | ({source} if payload.get("on") is False else set()))
        so_save(st)
        if source or payload.get("agree") in (2, 3):
            so_load_sets(settings)
    return {"ok": True, "note": note, "settings": so_settings_public(st)}


@app.post("/api/second-opinion/update")
def api_second_opinion_update(payload: dict = Body(default={})):
    """Upload Now: send the lists to your MSP now, with the token pasted
    (never saved) or, when none is pasted, the kept one. new_list: you saw
    the notice that a new target list is needed, and said go."""
    token = Fields(payload).text("token", 200) or so_token_read()
    if not token:
        return {"ok": False, "error": "Paste your Full Access token (MSP Settings › MSP API › Create New Token › Full Access)."}
    if so_push_state["running"]:
        return {"ok": False, "error": "An upload is running."}
    so_push_state.update(running=True, tried_at=time.time())
    try:
        return so_push(token, "make" if payload.get("new_list") is True else "ask")
    finally:
        so_push_state["running"] = False


@app.post("/api/second-opinion/refresh")
def api_second_opinion_refresh():
    """Download every source again now, then look at the traffic (in the background)."""
    def run():
        with so_lock:
            st = so_load()
        so_scan(full=so_refresh(st["settings"], force=True))
    threading.Thread(target=run, daemon=True).start()
    return {"ok": True}


@app.post("/api/second-opinion/source")
def api_second_opinion_source(payload: dict = Body(default={})):
    """Add a source of your own by its https address (downloaded and checked
    against the last 7 days in the background; downloaded again with the
    rest), or remove one you added."""
    fields = Fields(payload)
    url, name, remove = fields.text("url", 500), " ".join(fields.text("name", 40).split()), fields.text("remove", 20)
    with so_lock:
        st = so_load()
        settings = st["settings"]
        own = settings.setdefault("own_sources", [])
        if remove:
            found = next((o for o in own if o["key"] == remove), None)
            if not found:
                return {"ok": False, "error": "That source is no longer listed."}
            own.remove(found)
            settings["off"] = [k for k in settings["off"] if k != remove]
            # What only it named and you hadn't decided leaves To Decide.
            for hid, hit in list(st["hits"].items()):
                hit["sources"] = [k for k in hit.get("sources") or [] if k != remove]
                if not hit["sources"] and hit["state"] == "new":
                    del st["hits"][hid]
            so_save(st)
            try:
                os.remove(so_source_file((f"so-{remove}.txt",)))
            except OSError:
                pass
            so_files.pop(remove, None)
            so_load_sets(settings)
            so_publish(st)
            return {"ok": True}
        if not re.fullmatch(r"https://[^\s/]+\.[^\s/]+(/\S*)?", url):
            return {"ok": False, "error": "Paste the list's address, starting with https://"}
        if any(source[1] == url for source in so_sources(settings).values()):
            return {"ok": False, "error": "That address is a source already."}
        if len(own) >= SO_OWN_SOURCES:
            return {"ok": False, "error": f"{SO_OWN_SOURCES} sources of your own at most. Remove one first."}
        number = settings["own_next"] = int(settings.get("own_next") or 0) + 1
        key = f"own{number}"
        parts = urlparse(url)
        own.append({"key": key, "url": url, "name": name or (parts.hostname + " " + parts.path.rstrip("/").rsplit("/", 1)[-1]).strip()[:40], "added_at": time.time()})
        so_save(st)
        source = so_sources(settings)[key]

    def run():
        if so_download(key, source):
            # The sources as they are now (5 Dec 2026, D-1376): with the ones
            # as they were at the click, a second source added meanwhile went
            # unwatched until the next day's download.
            with so_lock:
                now_settings = so_load()["settings"]
            so_load_sets(now_settings)
            so_scan(full=True)
    threading.Thread(target=run, daemon=True).start()
    return {"ok": True, "key": key}


@app.get("/api/second-opinion/lines")
def api_second_opinion_lines(role: str = "hostile", index: int = 1):
    """One planned list's lines as plain text, to paste into MSP by hand."""
    with so_lock:
        st = so_load()
    found = next((p for p in so_plan(st) if p["role"] == role and p["index"] == index), None)
    return PlainTextResponse("\n".join(found["lines"]) + "\n" if found else "", headers={"Content-Disposition": f"attachment; filename=second-opinion-{role}-{index}.txt"})
