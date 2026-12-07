# Access points and switches: their collectors and the year-long equipment
# health record.

import base64
import json
import math
import os
import re
import sqlite3
import struct
import threading
import time
from datetime import datetime
from collections import Counter
import requests
from fastapi import Body
from fastapi.responses import FileResponse, Response

from core import (
    DATA_DIR, natural_key,
    claude_reply_format,
    APS_URL, BASE_URL, CLAUDE_KINDS, FWAPC_BASE_URL, FWAPC_CONFIG_URL, Fields,
    ROUTER_MODEL, STATIONS_URL, SWITCHES_URL, SWITCH_FAST_STALE_SECONDS, app, router_read_hook, router_system,
    claude_load, claude_public, log_safe, normalize_identifier, normalize_link_speed, router_macs, wan_ports,
    safe_number, state, switch_port_rate_state,
)


# ============================================================
# AP7C / WI-FI COLLECTOR
# ============================================================


log_repeats = {}   # collector -> [last error text, when it was last printed, times since]


def log_repeat(key, text):
    """A collector's error in the log: printed when it is new, then the same
    error once every 10 minutes with how often it came (owner, 21 Nov 2026:
    a router without the AP and switch controller would otherwise write the
    same line every 2 seconds)."""
    last = log_repeats.get(key)
    now = time.time()
    if last and last[0] == text and now - last[1] < 600:
        last[2] += 1
        return
    repeats = f" (again {last[2]} times in the last 10 minutes)" if last and last[0] == text and last[2] else ""
    print(log_safe(text, 500) + repeats)
    log_repeats[key] = [text, now, 0]


def whole_records(records, what):
    """The controller's records that are whole. A null or odd one is left
    out and logged (27 Nov 2026: one such record stopped the pass for every
    access point, switch and Wi-Fi client)."""
    odd = [str(key) for key, record in records.items() if not isinstance(record, dict)]
    if odd:
        log_repeat("odd-" + what, f"Controller sent an odd {what} record, left out: {', '.join(odd[:5])}")
    return {key: record for key, record in records.items() if isinstance(record, dict)}


def wifi_status_worker():

    while True:

        try:
            # ------------------------------------------------
            # Retrieve current Wi-Fi station status
            # ------------------------------------------------

            station_response = requests.get(
                STATIONS_URL,
                timeout=15,
                hooks=router_read_hook("fwapc station"),
            )

            station_response.raise_for_status()

            station_data = whole_records(station_response.json().get("info") or {}, "Wi-Fi client")
            # One client's raw record for the hourly sample (5 Dec 2026): which fields exist.
            eh["station_raw"] = next((v for v in station_data.values() if isinstance(v, dict)), None)

            # ------------------------------------------------
            # Retrieve current AP runtime status
            # ------------------------------------------------

            ap_response = requests.get(
                APS_URL,
                timeout=15,
                hooks=router_read_hook("fwapc ap"),
            )

            ap_response.raise_for_status()

            ap_data = whole_records(ap_response.json().get("info") or {}, "access point")

            # ------------------------------------------------
            # Retrieve configured asset metadata
            # ------------------------------------------------

            config_response = requests.get(
                FWAPC_CONFIG_URL,
                timeout=15,
                hooks=router_read_hook("fwapc config"),
            )

            config_response.raise_for_status()

            config_data = config_response.json()

            configured_assets = config_data.get("assets") or {}
            # House-wide Wi-Fi settings. 5 GHz DFS (owner's flip in MSP, 6 Dec 2026,
            # D-1402): useDfsChannels, sent only once the switch has been turned off
            # (absent = on). autoDisableDfsChannels (read as the switch from D-996,
            # by its name, never flipped) stayed false through the flip: it is not
            # the switch. The switch governs Automatic channels; raw keeps every
            # house-wide on/off as sent, for the next field to identify.
            global_wifi = config_data.get("globalSysConfig") or {}
            if global_wifi:
                state["wifi_settings"] = {"dfs_on": global_wifi.get("useDfsChannels") is not False,
                                          "auto_steer": global_wifi.get("autoSteer"), "read_at": time.time(),
                                          "raw": {k: v for k, v in global_wifi.items() if isinstance(v, (bool, int, float, str))}}
            # Each Wi-Fi network's name by its id (to-do item 20, D-1150), so a
            # group tied to one can say which; the name only, never its password.
            if isinstance(config_data.get("profile"), dict):
                state["wifi_profiles"] = {str(uid): str(p.get("ssid") or "") for uid, p in config_data["profile"].items() if isinstance(p, dict)}

            configured_assets_upper = {
                str(asset_uid).upper(): asset
                for asset_uid, asset in configured_assets.items()
            }

            # ------------------------------------------------
            # Retrieve Switch X runtime status
            #
            # AP LLDP records can identify an upstream
            # Switch X by its chassis ID.
            # ------------------------------------------------

            switch_response = requests.get(
                SWITCHES_URL,
                timeout=15,
                hooks=router_read_hook("fwapc switch"),
            )

            switch_response.raise_for_status()

            switch_data = whole_records(switch_response.json().get("info") or {}, "switch")

            ap_ids_by_normalized_id = {
                normalize_identifier(asset_uid): asset_uid
                for asset_uid in ap_data.keys()
            }

            switch_ids_by_normalized_id = {
                normalize_identifier(asset_uid): str(asset_uid).upper()
                for asset_uid in switch_data.keys()
            }

            switch_names = {}

            for switch_uid, switch_status in switch_data.items():

                normalized_switch_uid = str(switch_uid).upper()

                configured_switch = configured_assets_upper.get(
                    normalized_switch_uid,
                    {},
                )

                switch_sys_config = configured_switch.get("sysConfig") or {}

                switch_names[normalized_switch_uid] = (
                    switch_sys_config.get("name")
                    or switch_status.get("model")
                    or "Unnamed Switch"
                )

            # ------------------------------------------------
            # Helpers used only inside this worker
            # ------------------------------------------------

            def format_channel_width(value):

                if value is None:
                    return None

                text = str(value).strip().upper()

                if text.startswith("HT"):
                    text = text[2:]

                try:
                    width = int(text)
                    return width

                except ValueError:
                    return value

            def first_list_value(value):

                if isinstance(value, list) and value:
                    return value[0]

                return None

            def mesh_upstream_name(value):

                if value is None:
                    return None

                if isinstance(value, dict):
                    return (
                        value.get("name")
                        or value.get("apName")
                        or value.get("sys_name")
                        or value.get("assetUID")
                        or value.get("mac")
                    )

                return str(value)

            # ------------------------------------------------
            # Normalize AP topology and radio configuration
            # ------------------------------------------------

            access_points = {}

            for asset_uid, ap in ap_data.items():

                normalized_uid = str(asset_uid).upper()

                configured_ap = configured_assets_upper.get(
                    normalized_uid,
                    {},
                )

                sys_config = configured_ap.get("sysConfig") or {}

                channel_config = sys_config.get("channel") or {}

                power_config = sys_config.get("txPower") or {}

                width_config = sys_config.get("htmode") or {}

                ap_name = (
                    ap.get("name")
                    or sys_config.get("name")
                    or ap.get("model")
                    or "Unnamed AP"
                )

                backhaul_state = ap.get("backhaulState") or "Unknown"

                backhaul_type = str(backhaul_state).lower()

                active_uplink = ap.get("activeUplink")

                ethernet_interfaces = {name: eth for name, eth in (ap.get("eths") or {}).items() if isinstance(eth, dict)}

                primary_ethernet_name = None
                primary_ethernet = None

                for (
                    interface_name,
                    interface_status,
                ) in ethernet_interfaces.items():

                    if interface_status.get("primary") is True:
                        primary_ethernet_name = interface_name

                        primary_ethernet = interface_status

                        break

                if primary_ethernet is None:

                    for (
                        interface_name,
                        interface_status,
                    ) in ethernet_interfaces.items():

                        if interface_status.get("connected") is True:
                            primary_ethernet_name = interface_name

                            primary_ethernet = interface_status

                            break

                link_speed = None

                if primary_ethernet:
                    link_speed = safe_number(primary_ethernet.get("linkSpeed"))

                # --------------------------------------------
                # Resolve Ethernet uplink using LLDP
                # --------------------------------------------

                uplink_type = None
                uplink_name = None
                uplink_port = None

                lldp_entries = [entry for entry in (ap.get("lldp") or {}).get("entries") or [] if isinstance(entry, dict)]

                active_local_interface = str(active_uplink or "").split(".")[0]

                # --------------------------------------------
                # Identify APs connected through this AP's
                # non-uplink Ethernet interface.
                #
                # Example:
                # Den eth1 -> Switch X uplink
                # Den eth0 -> downstream AP7 Bedroom
                # --------------------------------------------

                downstream_aps = []

                for lldp_entry in lldp_entries:

                    local_interface = lldp_entry.get("port")

                    # A downstream device must be attached to a
                    # different physical interface from the active
                    # Ethernet uplink.
                    if (
                        not active_local_interface
                        or not local_interface
                        or local_interface == active_local_interface
                    ):
                        continue

                    remote_chassis_id = normalize_identifier(
                        lldp_entry.get("chassis_id")
                    )

                    remote_ap_uid = ap_ids_by_normalized_id.get(remote_chassis_id)

                    if not remote_ap_uid:
                        continue

                    remote_ap = ap_data.get(remote_ap_uid) or {}

                    remote_ap_name = (
                        remote_ap.get("name")
                        or lldp_entry.get("sys_name")
                        or str(remote_ap_uid)
                    )

                    local_interface_status = (
                        ethernet_interfaces.get(local_interface) or {}
                    )

                    downstream_link_speed = safe_number(
                        local_interface_status.get("linkSpeed")
                    )

                    downstream_aps.append(
                        {
                            "asset_id": str(remote_ap_uid).upper(),
                            "name": remote_ap_name,
                            "local_interface": (local_interface),
                            "remote_interface": (lldp_entry.get("remote_id")),
                            "link_speed": (downstream_link_speed),
                            "link_speed_source": ("fwapc"),
                            "link_state": (local_interface_status.get("linkState")),
                            "connected": (
                                local_interface_status.get("connected") is True
                            ),
                        }
                    )

                matching_lldp_entries = [
                    entry
                    for entry in lldp_entries
                    if (
                        not active_local_interface
                        or entry.get("port") == active_local_interface
                    )
                ]

                if not matching_lldp_entries:
                    matching_lldp_entries = lldp_entries

                # A switch heard on the uplink port wins over an AP heard
                # there too: on a shared segment (a powerline network or an
                # unmanaged switch) the AP hears both, in no fixed order
                # (19 Nov 2026: AP7 Sm Shop flipped between Switch X #3
                # and Lg Shop).
                for entry in sorted(matching_lldp_entries,
                                    key=lambda e: normalize_identifier(e.get("chassis_id")) not in switch_ids_by_normalized_id):

                    chassis_id = normalize_identifier(entry.get("chassis_id"))

                    matching_switch_uid = switch_ids_by_normalized_id.get(chassis_id)

                    if matching_switch_uid:

                        uplink_type = "switch"

                        uplink_name = (
                            switch_names.get(matching_switch_uid) or "Unnamed Switch"
                        )

                        uplink_port = entry.get("remote_id")

                        break

                    remote_description = str(entry.get("sys_description") or "").lower()

                    remote_name = entry.get("sys_name")

                    if remote_name and (
                        "firewalla ap" in remote_description
                        or str(entry.get("remote_type")).lower() == "mac"
                    ):

                        uplink_type = "ap"
                        uplink_name = remote_name
                        uplink_port = None

                        break

                # --------------------------------------------
                # Normalize mesh upstream telemetry
                #
                # These arrays are empty for the current
                # Ethernet-backhauled APs. The first array
                # entry is retained if an AP later uses mesh.
                # --------------------------------------------

                upstream_ap_value = first_list_value(ap.get("upstreamAPs"))

                mesh_upstream_ap = mesh_upstream_name(upstream_ap_value)

                mesh_rssi = safe_number(first_list_value(ap.get("upstreamRSSIs")))

                mesh_rx_rate = safe_number(first_list_value(ap.get("upstreamRxRates")))

                mesh_tx_rate = safe_number(first_list_value(ap.get("upstreamTxRates")))

                if backhaul_type != "ethernet" and mesh_upstream_ap:
                    uplink_type = "ap"
                    uplink_name = mesh_upstream_ap
                    uplink_port = None

                # --------------------------------------------
                # Derive actual operating radio values
                #
                # The AP runtime "aps" structure contains
                # interfaces for normal SSIDs and mesh.
                # Prefer a non-mesh AP-mode interface for each
                # band so the card reports the client-serving
                # radio rather than a mesh backhaul interface.
                # --------------------------------------------

                runtime_radios = {}

                for radio_status in (ap.get("aps") or {}).values():

                    if not isinstance(
                        radio_status,
                        dict,
                    ):
                        continue

                    band = radio_status.get("band")

                    if band not in (
                        "2g",
                        "5g",
                        "6g",
                    ):
                        continue

                    is_client_radio = (
                        radio_status.get("mode") == "ap"
                        and radio_status.get("mesh") is not True
                    )

                    existing_radio = runtime_radios.get(band)

                    if existing_radio is None or is_client_radio:
                        runtime_radios[band] = {
                            "channel": safe_number(radio_status.get("channel")),
                            "width_mhz": safe_number(radio_status.get("width")),
                            "tx_power": safe_number(radio_status.get("txPower")),
                            "interface": (radio_status.get("intf")),
                            "mesh": (radio_status.get("mesh")),
                        }

                    if is_client_radio:
                        runtime_radios[band]["_preferred"] = True

                # --------------------------------------------
                # Per-band configured radio settings
                # --------------------------------------------

                radio_settings = {
                    "2g": {
                        "label": "2.4 GHz",
                        "channel": (
                            runtime_radios.get("2g", {}).get("channel")
                            or safe_number(channel_config.get("2g"))
                        ),
                        "width_mhz": (
                            runtime_radios.get("2g", {}).get("width_mhz")
                            or format_channel_width(width_config.get("2g"))
                        ),
                        "tx_power": (
                            runtime_radios.get("2g", {}).get("tx_power")
                            or safe_number(power_config.get("2g"))
                        ),
                    },
                    "5g": {
                        "label": "5 GHz",
                        "channel": (
                            runtime_radios.get("5g", {}).get("channel")
                            or safe_number(channel_config.get("5g"))
                        ),
                        "width_mhz": (
                            runtime_radios.get("5g", {}).get("width_mhz")
                            or format_channel_width(width_config.get("5g"))
                        ),
                        "tx_power": (
                            runtime_radios.get("5g", {}).get("tx_power")
                            or safe_number(power_config.get("5g"))
                        ),
                    },
                    "6g": {
                        "label": "6 GHz",
                        "channel": (
                            runtime_radios.get("6g", {}).get("channel")
                            or safe_number(channel_config.get("6g"))
                        ),
                        "width_mhz": (
                            runtime_radios.get("6g", {}).get("width_mhz")
                            or format_channel_width(width_config.get("6g"))
                        ),
                        "tx_power": (
                            runtime_radios.get("6g", {}).get("tx_power")
                            or safe_number(power_config.get("6g"))
                        ),
                    },
                }

                # --------------------------------------------
                # Save normalized AP record
                # --------------------------------------------

                access_points[normalized_uid] = {
                    "name": ap_name,
                    "model": ap.get("model"),
                    "healthy": ap.get("healthy"),
                    "checked_in": ap.get("checkedIn"),
                    "backhaul_type": (backhaul_type),
                    "backhaul_state": (backhaul_state),
                    "active_uplink": (active_uplink),
                    "primary_interface": (primary_ethernet_name),
                    "link_speed": link_speed,
                    "uplink_type": uplink_type,
                    "uplink_name": uplink_name,
                    "uplink_port": uplink_port,
                    "downstream_aps": (downstream_aps),
                    "mesh_upstream_ap": (mesh_upstream_ap),
                    "mesh_band": None,
                    "mesh_channel": None,
                    "mesh_rssi": mesh_rssi,
                    "mesh_rx_rate": (mesh_rx_rate),
                    "mesh_tx_rate": (mesh_tx_rate),
                    "radio_settings": (radio_settings),
                    # What the Firewalla app has set for each band (owner, 23 Nov
                    # 2026: the app showed Lg Shop on 37 while it broadcast on
                    # 165): channel, power and width as configured, unchanged
                    # (automatic: the band is left out, see channel_auto below).
                    # Backhaul Mode (D-996, the owner's flip test on AP7
                    # Study 24 Nov 2026): meshMode "auto" = Automatic,
                    # "legacy_controller" = Wired Only.
                    "backhaul_mode": {"auto": "automatic", "legacy_controller": "wired_only"}.get(sys_config.get("meshMode"), sys_config.get("meshMode")),
                    # Automatic (owner's flip test on AP7 Study 5 GHz, 6 Dec
                    # 2026, D-1394): the router leaves the band out of the
                    # saved channel / txPower; known only when the AP's saved
                    # settings were read at all. The width (htmode) likewise
                    # (D-1404): no saved width = Firewalla's own choice.
                    "radio_config": {b: {"channel": channel_config.get(b), "power": power_config.get(b), "width": width_config.get(b),
                                         "channel_auto": bool(sys_config) and channel_config.get(b) in (None, ""),
                                         "power_auto": bool(sys_config) and power_config.get(b) in (None, ""),
                                         "width_auto": bool(sys_config) and width_config.get(b) in (None, "")}
                                     for b in ("2g", "5g", "6g")},
                    # How busy each band's channel is, % (D-989): the Wi-Fi
                    # Radios page's radio table.
                    "channel_use": ap_air_busy(ap),
                    # The radios the AP itself reports now (radio_settings falls
                    # back to the configured values, so it can't show one off).
                    "radios_live": {band: {k: r.get(k) for k in ("channel", "width_mhz", "tx_power")}
                                    for band, r in runtime_radios.items() if not r.get("mesh") and r.get("channel")},
                    # Each Ethernet port's cable (connected, speed): the
                    # second port says whether another AP can hang off it.
                    "eth_ports": {name: {"connected": e.get("connected") is True, "speed": safe_number(e.get("linkSpeed"))}
                                  for name, e in ethernet_interfaces.items() if isinstance(e, dict)},
                }

            # ------------------------------------------------
            # AP behind AP only when the cable is real (owner, 19 Nov 2026):
            # an AP named as upstream must have a live cable on a port other
            # than its own uplink (Den eth0 -> Bedroom). Without one (Sm
            # Shop "on" Lg Shop, whose eth0 is unplugged: each is on its
            # own powerline adapter to Switch X #3) the two share the other's
            # switch port instead, and the map draws a shared link. The name
            # Firewalla gave stays in uplink_claimed.
            # ------------------------------------------------

            by_name = {}
            for uid, rec in access_points.items():
                by_name[rec["name"]] = uid
                by_name.setdefault(str(rec["name"]).split(" ", 1)[-1], uid)   # LLDP names drop the "AP7 " prefix
            for uid, rec in access_points.items():
                if rec.get("uplink_type") != "ap" or rec.get("backhaul_type") != "ethernet":
                    continue
                parent = access_points.get(by_name.get(rec.get("uplink_name")) or "")
                if parent and not ap_has_second_cable(parent) and parent.get("uplink_type") == "switch":
                    rec.update(uplink_claimed=rec["uplink_name"], uplink_type="switch",
                               uplink_name=parent.get("uplink_name"), uplink_port=parent.get("uplink_port"))

            # ------------------------------------------------
            # Normalize connected Wi-Fi stations
            # ------------------------------------------------

            wifi_stations = {}

            for mac, station in station_data.items():

                normalized_mac = str(mac).upper()

                asset_uid = station.get("assetUID")

                if asset_uid:
                    asset_uid = str(asset_uid).upper()

                ap_info = (
                    access_points.get(
                        asset_uid,
                        {},
                    )
                    if asset_uid
                    else {}
                )

                wifi_stations[normalized_mac] = {
                    "connection_type": "wifi",
                    "ap_id": asset_uid,
                    "ap_name": ap_info.get("name"),
                    "ssid": station.get("ssid"),
                    "band": station.get("band"),
                    "channel": safe_number(station.get("channel")),
                    "rssi": safe_number(station.get("rssi")),
                    "snr": safe_number(station.get("snr")),
                    "phy_mode": station.get("phymode"),
                    # Current station rates are reported by FWAPC in
                    # bits/second. Publish Mbps consistently so frontend
                    # consumers never have to reinterpret the raw unit.
                    "current_rx_rate": round(
                        float(
                            safe_number(
                                station.get("curRxRate")
                            )
                            or 0
                        )
                        / 1_000_000,
                        3,
                    ),
                    "current_tx_rate": round(
                        float(
                            safe_number(
                                station.get("curTxRate")
                            )
                            or 0
                        )
                        / 1_000_000,
                        3,
                    ),
                    # FWAPC/AP perspective: curRxRate is received by the AP
                    # from the station (device TX); curTxRate is sent by the
                    # AP to the station (device RX). Raw values are bits/second.
                    "traffic_rx_mbps": round(float(safe_number(station.get("curTxRate")) or 0) / 1_000_000, 3),
                    "traffic_tx_mbps": round(float(safe_number(station.get("curRxRate")) or 0) / 1_000_000, 3),
                    "rx_rate": safe_number(station.get("rxRate")),
                    "tx_rate": safe_number(station.get("txRate")),
                    "rx_nss": safe_number(station.get("rxnss")),
                    "tx_nss": safe_number(station.get("txnss")),
                    "state": station.get("state"),
                    "updated_at": station.get("ts"),
                    # Roaming help the client supports (owner, 5 Dec 2026,
                    # D-1299): 802.11k (an AP can ask it which APs it hears;
                    # beacon reports active / passive / table) and 802.11v
                    # (an AP can suggest a better AP). None = not reported.
                    "roam_k": station.get("capRM") if isinstance(station.get("capRM"), bool) else None,
                    "roam_k_reports": [n for n, f in (("active", "capRMA"), ("passive", "capRMP"), ("table", "capRMT")) if station.get(f) is True],
                    "roam_v": station.get("capBT") if isinstance(station.get("capBT"), bool) else None,
                }

            # ------------------------------------------------
            # Publish the completed snapshot
            # ------------------------------------------------

            state["wifi_stations"] = wifi_stations
            try:
                wifi_roams_note(wifi_stations, time.time())
            except Exception as exc:
                print("Wi-Fi roam learning error:", exc)
            try:
                wifi_signal_note(wifi_stations, time.time())
            except Exception as exc:
                print("Wi-Fi signal learning error:", exc)
            try:
                client_homes_note(wifi_stations, time.time())
            except Exception as exc:
                print("Client homes error:", exc)
            try:
                wifi_clients_note(wifi_stations, time.time())
            except Exception as exc:
                print("Wi-Fi client signal error:", exc)
            try:
                radio_air_note(ap_data, wifi_stations, time.time())
            except Exception as exc:
                print("Radio air error:", exc)

            # Equipment Health logs every label change; a unit shows red
            # only after 60 s bad (health_shown).
            equipment_health_observe(ap_data, switch_data, access_points, configured_assets_upper)
            for asset_uid, record in access_points.items():
                record["health_shown"] = equipment_health_shown(asset_uid)
                record["health_verdict"] = equipment_health_verdict(asset_uid)

            state["access_points"] = access_points
            # Site walks right after a restart (owner, 5 Dec 2026): as soon as
            # the access points are first read, not at the next client sample.
            # Under the site-walk lock (5 Dec 2026, D-1346), like every change
            # to the walks: without it a walk deleted while this ran was
            # published again and stayed up to 5 minutes.
            if not wifi_clients["walks_published"]:
                wifi_clients["walks_published"] = time.time()
                try:
                    with site_walks_lock:
                        site_walks_publish()
                except Exception as exc:
                    print("Site walk summary error:", exc)

            state["wifi_last_update"] = time.time()

        except Exception as exc:

            log_repeat("wifi", f"Wi-Fi status refresh error: {exc}")
            # A read that failed is the controller's; anything else is a fault
            # in working through its answer, shown in Dashboard Health.
            equipment_health_no_controller(None if isinstance(exc, requests.RequestException) else exc)

        # AP7 station traffic is used as the primary source for Wi-Fi
        # client RX/TX. Poll frequently enough for the dashboard to feel live.
        time.sleep(2)


# ============================================================
# SWITCH X COLLECTOR
# ============================================================


switch_live_lock = threading.Lock()


def switch_live_publish(uid, entry):
    """One switch's live rates go out as a new copy of the whole list. The
    list in state is never changed in place (20 Nov 2026), so a page answer
    being written out while a stream reports isn't disturbed."""
    with switch_live_lock:
        state["switch_live_rates"] = {**state["switch_live_rates"], uid: entry}


def switch_fast_metrics_worker(switch_uid):
    """Consume FWAPC fast NDJSON metrics for one Switch X."""
    url = f"{FWAPC_BASE_URL}/switch/metrics/{switch_uid}"
    previous = {}
    uid = str(switch_uid).upper()
    reconnects = 0
    while True:
        try:
            switch_live_publish(uid, {
                **(state["switch_live_rates"].get(uid) or {}),
                "connected": False,
                "stale": True,
                "status": "connecting",
                "reconnects": reconnects,
            })
            with requests.get(
                url,
                params={"mode": "fast", "timeout_secs": 60},
                headers={"Accept": "application/x-ndjson"},
                stream=True,
                timeout=(10, 75),
            ) as response:
                response.raise_for_status()
                for line in response.iter_lines(decode_unicode=True):
                    if not line:
                        continue
                    try:
                        sample = json.loads(line)
                    except json.JSONDecodeError:
                        continue
                    ts_ms = safe_number(sample.get("ts"))
                    if ts_ms is None:
                        continue
                    live_ports = {}
                    for port in sample.get("port_statistics") or []:
                        port_key = str(port.get("port"))
                        if not port_key or port_key == "None":
                            continue
                        tx_bytes = safe_number(port.get("txBytes"))
                        rx_bytes = safe_number(port.get("rxBytes"))
                        prev = previous.get(port_key)
                        device_rx = 0.0
                        device_tx = 0.0
                        if prev:
                            elapsed = (float(ts_ms) - float(prev["ts_ms"])) / 1000.0
                            if elapsed > 0:
                                if tx_bytes is not None and prev["tx_bytes"] is not None and tx_bytes >= prev["tx_bytes"]:
                                    device_rx = round(((tx_bytes - prev["tx_bytes"]) * 8) / elapsed / 1_000_000, 3)
                                if rx_bytes is not None and prev["rx_bytes"] is not None and rx_bytes >= prev["rx_bytes"]:
                                    device_tx = round(((rx_bytes - prev["rx_bytes"]) * 8) / elapsed / 1_000_000, 3)
                        previous[port_key] = {"ts_ms": ts_ms, "tx_bytes": tx_bytes, "rx_bytes": rx_bytes}
                        live_ports[port_key] = {
                            "rx_mbps": device_rx,
                            "tx_mbps": device_tx,
                            "updated_at": time.time(),
                            "source_ts_ms": ts_ms,
                        }
                    switch_live_publish(uid, {
                        "ports": live_ports,
                        "updated_at": time.time(),
                        "source_ts_ms": ts_ms,
                        "connected": True,
                        "stale": False,
                        "status": "live",
                        "reconnects": reconnects,
                        "error": None,
                    })
            # A stream that ends by itself (every 60 s, or at once when the
            # controller has nothing to send) waits too before asking again
            # (27 Nov 2026: it asked again with no pause).
            time.sleep(1)
        except Exception as exc:
            reconnects += 1
            switch_live_publish(uid, {
                **(state["switch_live_rates"].get(uid) or {}),
                "connected": False,
                "stale": True,
                "status": "reconnecting",
                "error": str(exc),
                "reconnects": reconnects,
            })
            time.sleep(2)


switch_fast_workers = {}   # switch id -> its stream's thread (kept here, so the manager started again finds them)


def switch_fast_metrics_manager():
    """Start one fast metrics stream per discovered Switch X."""
    workers = switch_fast_workers
    while True:
        switch_ids = set((state.get("switches") or {}).keys())
        for uid in switch_ids:
            if uid in workers and workers[uid].is_alive():
                continue
            thread = threading.Thread(
                target=switch_fast_metrics_worker,
                args=(uid,),
                daemon=True,
                name=f"switch-fast-{uid}",
            )
            workers[uid] = thread
            thread.start()
        time.sleep(5)


def switch_status_worker():

    while True:

        try:
            # ------------------------------------------------
            # Retrieve current Switch X runtime status.
            # ------------------------------------------------

            switch_response = requests.get(
                SWITCHES_URL,
                timeout=15,
                hooks=router_read_hook("fwapc switch"),
            )

            switch_response.raise_for_status()

            switch_data = whole_records(switch_response.json().get("info") or {}, "switch")

            # ------------------------------------------------
            # Retrieve configured asset names.
            # ------------------------------------------------

            config_response = requests.get(
                FWAPC_CONFIG_URL,
                timeout=15,
                hooks=router_read_hook("fwapc config"),
            )

            config_response.raise_for_status()

            config_data = config_response.json() or {}

            configured_assets = config_data.get("assets") or {}

            configured_assets_upper = {
                str(asset_uid).upper(): asset
                for asset_uid, asset in configured_assets.items()
            }

            known_asset_ids = {
                normalize_identifier(asset_uid)
                for asset_uid in configured_assets.keys()
            }

            # ------------------------------------------------
            # Build a friendly-name lookup from the main
            # Firewalla device inventory.
            # ------------------------------------------------

            device_names_by_mac = {}

            device_records = state.get("devices") or []

            if isinstance(
                device_records,
                dict,
            ):
                device_records = device_records.values()

            for device in device_records:

                if not isinstance(
                    device,
                    dict,
                ):
                    continue

                device_mac = device.get("mac")

                if not device_mac:
                    continue

                normalized_device_mac = str(device_mac).upper()

                device_name = (
                    device.get("name")
                    or device.get("hostname")
                    or device.get("vendor")
                    or normalized_device_mac
                )

                device_names_by_mac[normalized_device_mac] = device_name

            # ------------------------------------------------
            # Build switch records and collect possible
            # wired-client locations.
            # ------------------------------------------------

            sample_time = time.time()

            switches = {}
            wired_candidates = {}

            for asset_uid, switch in switch_data.items():

                normalized_uid = str(asset_uid).upper()

                configured_asset = configured_assets_upper.get(
                    normalized_uid,
                    {},
                )

                sys_config = configured_asset.get("sysConfig") or {}

                switch_sys_config = configured_asset.get("switchSysConfig") or {}

                configured_port_settings = switch_sys_config.get("portSettings") or {}

                switch_name = (
                    sys_config.get("name")
                    or switch.get("name")
                    or switch.get("model")
                    or "Unnamed Switch"
                )

                # --------------------------------------------
                # Switch-level PoE telemetry.
                #
                # budgetUtil is already expressed in watts.
                #
                # powerDraw and per-port poePower are
                # expressed in tenths of a watt.
                # --------------------------------------------

                system_status = switch.get("systemStatus") or {}

                poe_budget_raw = safe_number(system_status.get("budgetUtil"))

                poe_draw_raw = safe_number(system_status.get("powerDraw"))

                poe_budget_watts = (
                    float(poe_budget_raw) if poe_budget_raw is not None else None
                )

                poe_used_watts = (
                    round(
                        float(poe_draw_raw) / 10,
                        1,
                    )
                    if poe_draw_raw is not None
                    else 0.0
                )

                if poe_budget_watts and poe_budget_watts > 0:
                    poe_percent = round(
                        (poe_used_watts / poe_budget_watts) * 100,
                        1,
                    )
                else:
                    poe_percent = 0.0

                # --------------------------------------------
                # Normalize all 12 Switch X ports.
                #
                # Ports 1-8 are copper PoE++ ports.
                # Ports 9-12 are SFP+ ports.
                # --------------------------------------------

                ports = [port for port in switch.get("ports") or [] if isinstance(port, dict)]

                port_map = {}

                for port in ports:

                    port_id = port.get("port")

                    if port_id is None:
                        continue

                    port_key = str(port_id)

                    tx_bytes = safe_number(port.get("txBytes"))

                    rx_bytes = safe_number(port.get("rxBytes"))

                    rate_key = (
                        normalized_uid,
                        port_key,
                    )

                    previous_sample = switch_port_rate_state.get(rate_key)

                    # Use the source status timestamp when available.
                    # Repeated local polls can return the same FWAPC sample.
                    source_sample_time = safe_number(switch.get("ts"))

                    if source_sample_time is None:
                        source_sample_time = sample_time

                    # Preserve the last calculated rates while FWAPC is
                    # returning the same cumulative counter sample.
                    rx_mbps = (
                        previous_sample.get(
                            "rx_mbps",
                            0.0,
                        )
                        if previous_sample
                        else 0.0
                    )

                    tx_mbps = (
                        previous_sample.get(
                            "tx_mbps",
                            0.0,
                        )
                        if previous_sample
                        else 0.0
                    )

                    if previous_sample:

                        previous_time = previous_sample.get("source_time")

                        previous_rx = previous_sample.get("rx_bytes")

                        previous_tx = previous_sample.get("tx_bytes")

                        counters_changed = (
                            rx_bytes != previous_rx or tx_bytes != previous_tx
                        )

                        source_time_changed = (
                            previous_time is None or source_sample_time != previous_time
                        )

                        # Calculate a new rate only when FWAPC actually
                        # delivers a new counter sample.
                        if counters_changed and source_time_changed:

                            elapsed = source_sample_time - previous_time

                            if elapsed > 0:

                                # rx_mbps / tx_mbps are the DEVICE's download
                                # and upload, as the fast stream publishes
                                # them: what the port sends (txBytes) the
                                # device receives (24 Nov 2026: here they
                                # were the port's own, so a port's Download
                                # and Upload swapped whenever the fast
                                # stream paused and this took over).
                                if (
                                    tx_bytes is not None
                                    and previous_tx is not None
                                    and tx_bytes >= previous_tx
                                ):
                                    rx_mbps = round(
                                        ((tx_bytes - previous_tx) * 8)
                                        / elapsed
                                        / 1_000_000,
                                        2,
                                    )

                                else:
                                    rx_mbps = 0.0

                                if (
                                    rx_bytes is not None
                                    and previous_rx is not None
                                    and rx_bytes >= previous_rx
                                ):
                                    tx_mbps = round(
                                        ((rx_bytes - previous_rx) * 8)
                                        / elapsed
                                        / 1_000_000,
                                        2,
                                    )

                                else:
                                    tx_mbps = 0.0

                            switch_port_rate_state[rate_key] = {
                                "source_time": (source_sample_time),
                                "rx_bytes": rx_bytes,
                                "tx_bytes": tx_bytes,
                                "rx_mbps": rx_mbps,
                                "tx_mbps": tx_mbps,
                            }

                    else:

                        # The first sample establishes the baseline.
                        # A rate requires at least two source samples.
                        switch_port_rate_state[rate_key] = {
                            "source_time": (source_sample_time),
                            "rx_bytes": rx_bytes,
                            "tx_bytes": tx_bytes,
                            "rx_mbps": 0.0,
                            "tx_mbps": 0.0,
                        }

                    fast_switch = (state.get("switch_live_rates") or {}).get(normalized_uid) or {}
                    fast_port_rate = (fast_switch.get("ports") or {}).get(port_key) or {}
                    fast_updated = safe_number(fast_port_rate.get("updated_at"))
                    fast_age = (
                        max(0.0, time.time() - float(fast_updated))
                        if fast_updated is not None
                        else None
                    )
                    fast_fresh = (
                        fast_switch.get("connected") is True
                        and fast_age is not None
                        and fast_age <= SWITCH_FAST_STALE_SECONDS
                    )
                    rate_source = "switch_status"
                    if fast_fresh:
                        rx_mbps = float(fast_port_rate.get("rx_mbps") or 0)
                        tx_mbps = float(fast_port_rate.get("tx_mbps") or 0)
                        rate_source = "switch_fast_metrics"
                    port_config = configured_port_settings.get(port_key) or {}

                    has_vlan_override = any(
                        key in port_config
                        for key in (
                            "tagged",
                            "untagged",
                            "pvid",
                        )
                    )

                    tagged_vlans = list(port_config.get("tagged") or [])

                    untagged_vlans = list(port_config.get("untagged") or [])

                    pvid = safe_number(port_config.get("pvid"))

                    if not has_vlan_override:

                        switchport_mode = "trunk_default"

                    elif (
                        len(tagged_vlans) == 0
                        and len(untagged_vlans) == 1
                        and pvid == safe_number(untagged_vlans[0])
                    ):

                        switchport_mode = "access"

                    else:

                        switchport_mode = "trunk"

                    try:

                        port_number = int(port_id)

                    except (
                        TypeError,
                        ValueError,
                    ):

                        port_number = None

                    if port_number is not None and 1 <= port_number <= 8:

                        port_type = "copper"
                        poe_capable = True

                    elif port_number is not None and 9 <= port_number <= 12:

                        port_type = "sfp+"
                        poe_capable = False

                    else:

                        port_type = "unknown"
                        poe_capable = False

                    poe_power_raw = safe_number(port.get("poePower"))

                    poe_power_watts = (
                        round(
                            float(poe_power_raw) / 10,
                            1,
                        )
                        if poe_power_raw is not None
                        else 0.0
                    )

                    port_map[port_key] = {
                        "port": port_id,
                        "port_type": port_type,
                        "switchport_mode": (switchport_mode),
                        "pvid": pvid,
                        "tagged_vlans": (tagged_vlans),
                        "untagged_vlans": (untagged_vlans),
                        "vlan_config_inherited": (not has_vlan_override),
                        "poe_capable": (poe_capable),
                        "link_up": port.get("linkUp"),
                        "link_speed": (normalize_link_speed(port.get("linkSpeed"))),
                        "rx_mbps": rx_mbps,
                        "tx_mbps": tx_mbps,
                        "rate_source": rate_source,
                        "fast_sample_age_seconds": (round(fast_age, 2) if fast_age is not None else None),
                        "rx_bytes": rx_bytes,
                        "tx_bytes": tx_bytes,
                        "poe_enabled": (port.get("poe") is True),
                        "poe_status": port.get("poeStatus"),
                        "poe_mode": port.get("poeMode"),
                        "poe_power_watts": (poe_power_watts),
                        "stp_role": ((port.get("stp") or {}).get("portRole")),
                        "stp_state": ((port.get("stp") or {}).get("portState")),
                        "direct_client_count": 0,
                        "connection_type": None,
                        "connected_names": [],
                        "connected_macs": [],
                        "downstream_infrastructure": [],
                        "friendly_name": None,
                    }
                # --------------------------------------------
                # Identify switch/AP infrastructure ports.
                #
                # Devices learned behind these ports should
                # not be reported as direct connections to
                # this switch.
                # --------------------------------------------

                infrastructure_ports = set()


                # Normalize the Gold Pro multiple MAC addresses into one physical infrastructure connection.

                gateway_macs = router_macs()

                learned_macs_by_port = {}

                for learned in switch.get("mac_addresses") or []:

                    if not isinstance(learned, dict):
                        continue

                    learned_port = learned.get("portId")

                    learned_mac = str(learned.get("mac") or "").upper()

                    if learned_port is None or not learned_mac:

                        continue

                    learned_macs_by_port.setdefault(str(learned_port), set()).add(learned_mac)


                gold_pro_ports = {

                    port_key

                    for port_key, learned_macs in learned_macs_by_port.items()

                    if learned_macs.intersection(gateway_macs)

                }

                infrastructure_ports.update(gold_pro_ports)


                for gold_port_key in gold_pro_ports:

                    port_record = port_map.get(gold_port_key)

                    if not port_record:

                        continue

                    port_record["connection_type"] = "infrastructure"

                    port_record["friendly_name"] = ROUTER_MODEL

                    port_record["connected_names"] = [ROUTER_MODEL]

                    port_record["connected_macs"] = sorted(learned_macs_by_port.get(gold_port_key) or [])

                    port_record["direct_client_count"] = 0
                for neighbor in switch.get("lldps") or []:

                    if not isinstance(neighbor, dict):
                        continue   # an odd record never stops the collector (28 Nov 2026)

                    chassis_id = normalize_identifier(neighbor.get("chassis_id"))

                    lldp_port = neighbor.get("port")

                    if chassis_id in known_asset_ids and lldp_port is not None:

                        port_key = str(lldp_port)

                        infrastructure_ports.add(port_key)

                        # ----------------------------------------
                        # Resolve the neighbor's configured name.
                        # ----------------------------------------

                        neighbor_asset = None

                        for (
                            configured_uid,
                            configured_value,
                        ) in configured_assets.items():

                            if normalize_identifier(configured_uid) == chassis_id:
                                neighbor_asset = configured_value
                                break

                        neighbor_sys_config = (neighbor_asset or {}).get(
                            "sysConfig"
                        ) or {}

                        # ----------------------------------------
                        # Resolve the best friendly infrastructure
                        # name.
                        #
                        # Prefer our normalized AP runtime name,
                        # then the configured asset name, and use
                        # raw LLDP names only as fallbacks.
                        # ----------------------------------------

                        neighbor_name = None

                        access_points = state.get("access_points") or {}

                        for (
                            ap_uid,
                            ap_record,
                        ) in access_points.items():

                            if normalize_identifier(ap_uid) == chassis_id:
                                neighbor_name = ap_record.get("name")
                                break

                        if not neighbor_name:

                            neighbor_name = (
                                neighbor_sys_config.get("name")
                                or neighbor.get("sys_name")
                                or neighbor.get("sys_description")
                                or neighbor.get("chassis_id")
                            )

                        port_record = port_map.get(port_key)

                        if port_record:

                            port_record["connection_type"] = "infrastructure"

                            port_record["friendly_name"] = neighbor_name

                            if (
                                neighbor_name
                                and neighbor_name not in port_record["connected_names"]
                            ):
                                port_record["connected_names"].append(neighbor_name)

                            chassis_value = neighbor.get("chassis_id")

                            if (
                                chassis_value
                                and chassis_value not in port_record["connected_macs"]
                            ):
                                port_record["connected_macs"].append(chassis_value)

                switches[normalized_uid] = {
                    "name": switch_name,
                    "model": switch.get("model"),
                    "healthy": switch.get("healthy"),
                    "ports": port_map,
                    "infrastructure_ports": (sorted(infrastructure_ports)),
                    "direct_client_count": 0,
                    "poe_used_watts": (poe_used_watts),
                    "poe_budget_watts": (poe_budget_watts),
                    "poe_percent": (poe_percent),
                    "temperature": safe_number(system_status.get("temperature")),
                    "fan_status": (system_status.get("fanStatus")),
                    "fan_speed_percent": (
                        safe_number(system_status.get("fanSpeedPercentage"))
                    ),
                }

                # --------------------------------------------
                # Collect possible direct wired-client
                # locations from the switch MAC table.
                # --------------------------------------------

                learned_macs = switch.get("mac_addresses") or []

                for learned in learned_macs:

                    if not isinstance(learned, dict):
                        continue

                    mac = learned.get("mac")

                    port_id = learned.get("portId")

                    if not mac or port_id is None:
                        continue

                    port_key = str(port_id)

                    if port_key in infrastructure_ports:
                        continue

                    normalized_mac = str(mac).upper()

                    port_info = port_map.get(port_key) or {}

                    candidate = {
                        "connection_type": ("wired"),
                        "switch_id": (normalized_uid),
                        "switch_name": (switch_name),
                        "port": port_id,
                        "link_up": (port_info.get("link_up")),
                        "link_speed": (port_info.get("link_speed")),
                        "vlan_id": (learned.get("vlanId")),
                    }

                    wired_candidates.setdefault(
                        normalized_mac,
                        [],
                    ).append(candidate)

            # ------------------------------------------------
            # Enrich switch ports using normalized AP topology.
            #
            # Multiple APs may reside behind the same physical
            # switch port, such as APs reached through a
            # transparent powerline Ethernet segment.
            # ------------------------------------------------

            access_points = state.get("access_points") or {}

            for ap_record in access_points.values():

                if not isinstance(
                    ap_record,
                    dict,
                ):
                    continue

                if ap_record.get("uplink_type") != "switch":
                    continue

                ap_name = ap_record.get("name")

                uplink_switch_name = ap_record.get("uplink_name")

                uplink_port = ap_record.get("uplink_port")

                if not ap_name or not uplink_switch_name or not uplink_port:
                    continue

                # Convert Firewalla's LLDP port notation,
                # such as Gi0/5, to our normalized port key 5.
                uplink_port_text = str(uplink_port)

                if "/" in uplink_port_text:
                    port_key = uplink_port_text.rsplit("/", 1)[-1]
                else:
                    port_key = uplink_port_text

                # Locate the normalized Switch X record by
                # its friendly/configured name.
                target_switch = next(
                    (
                        switch_record
                        for switch_record in switches.values()
                        if switch_record.get("name") == uplink_switch_name
                    ),
                    None,
                )

                if not target_switch:
                    continue

                port_record = target_switch.get("ports", {}).get(port_key)

                if not port_record:
                    continue

                downstream_infrastructure = port_record.setdefault(
                    "downstream_infrastructure",
                    [],
                )

                for downstream_ap in ap_record.get("downstream_aps") or []:

                    downstream_name = downstream_ap.get("name")

                    if not downstream_name:
                        continue

                    downstream_entry = {
                        "name": downstream_name,
                        "via": ap_name,
                        "via_interface": (downstream_ap.get("local_interface")),
                        "remote_interface": (downstream_ap.get("remote_interface")),
                        "link_speed": (downstream_ap.get("link_speed")),
                        "link_speed_source": (downstream_ap.get("link_speed_source")),
                        "link_state": (downstream_ap.get("link_state")),
                        "connected": (downstream_ap.get("connected")),
                    }

                    if not any(
                        existing.get("name") == downstream_name
                        for existing in downstream_infrastructure
                    ):
                        downstream_infrastructure.append(downstream_entry)

                port_record["connection_type"] = "infrastructure"

                connected_names = port_record.setdefault(
                    "connected_names",
                    [],
                )

                if ap_name not in connected_names:
                    connected_names.append(ap_name)

                # One infrastructure device can use its
                # friendly name directly. If more than one
                # device exists behind the port, preserve the
                # full list and use a concise summary.
                if len(connected_names) == 1:

                    port_record["friendly_name"] = connected_names[0]

                else:

                    port_record["friendly_name"] = (
                        str(len(connected_names)) + " infrastructure devices"
                    )

            # ------------------------------------------------
            # Resolve direct wired-client locations.
            #
            # A client is accepted only when its learned MAC
            # resolves to exactly one unique switch/port.
            # ------------------------------------------------

            wired_clients = {}
            ambiguous_wired_clients = {}

            for mac, candidates in wired_candidates.items():

                unique_locations = {}

                for candidate in candidates:

                    location_key = (
                        candidate["switch_id"],
                        str(candidate["port"]),
                    )

                    if location_key not in unique_locations:
                        unique_locations[location_key] = candidate

                resolved_candidates = list(unique_locations.values())

                if len(resolved_candidates) == 1:

                    resolved = resolved_candidates[0]

                    wired_clients[mac] = resolved

                    switch_id = resolved.get("switch_id")

                    port_key = str(resolved.get("port"))

                    switch_record = switches.get(switch_id)

                    if switch_record:

                        switch_record["direct_client_count"] += 1

                        port_record = switch_record.get(
                            "ports",
                            {},
                        ).get(port_key)

                        if port_record:

                            port_record["direct_client_count"] += 1

                            port_record["connection_type"] = "client"

                            friendly_name = device_names_by_mac.get(mac) or mac

                            if friendly_name not in port_record["connected_names"]:
                                port_record["connected_names"].append(friendly_name)

                            if mac not in port_record["connected_macs"]:
                                port_record["connected_macs"].append(mac)

                            if port_record["direct_client_count"] == 1:
                                port_record["friendly_name"] = friendly_name

                            else:
                                port_record["friendly_name"] = (
                                    str(port_record["direct_client_count"]) + " clients"
                                )

                elif len(resolved_candidates) > 1:

                    ambiguous_wired_clients[mac] = {
                        "candidate_count": len(resolved_candidates)
                    }

            # ------------------------------------------------
            # Publish completed switch snapshot.
            # ------------------------------------------------

            for asset_uid, record in switches.items():
                record["health_shown"] = equipment_health_shown(asset_uid)
                record["health_verdict"] = equipment_health_verdict(asset_uid)

            state["switches"] = switches

            state["wired_clients"] = wired_clients

            state["ambiguous_wired_clients"] = ambiguous_wired_clients

            state["switch_last_update"] = time.time()

        except Exception as exc:

            log_repeat("switch", f"Switch status refresh error: {exc}")

        time.sleep(5)

# ============================================================
# SWITCH FAST METRICS WATCHDOG
# ============================================================
def switch_fast_metrics_watchdog():
    while True:
        now = time.time()
        healthy = 0
        stale_count = 0
        with switch_live_lock:   # each entry's age and stale mark go out in a new copy, like the streams' own reports
            live = {}
            for uid, entry in state["switch_live_rates"].items():
                updated = safe_number(entry.get("updated_at"))
                age = max(0.0, now - float(updated)) if updated is not None else None
                stale = (
                    entry.get("connected") is not True
                    or age is None
                    or age > SWITCH_FAST_STALE_SECONDS
                )
                live[uid] = {**entry, "age_seconds": round(age, 2) if age is not None else None, "stale": stale}
                if stale:
                    stale_count += 1
                else:
                    healthy += 1
            state["switch_live_rates"] = live
        switch_count = len(state.get("switches") or {})
        state["switch_fast_metrics_health"] = {
            "switches_discovered": switch_count,
            "streams_known": len(live),
            "streams_live": healthy,
            "streams_stale": stale_count,
            "stale_after_seconds": SWITCH_FAST_STALE_SECONDS,
            # A router with no Firewalla switch (owner, 21 Nov 2026: the cabin's
            # Gold Plus): once the controller has answered with none, there is
            # nothing to be healthy or not (None). Never answered: not working.
            "healthy": (healthy == switch_count) if switch_count else (None if state.get("switch_last_update") else False),
            "updated_at": now,
        }
        time.sleep(1)


# ============================================================
# EQUIPMENT HEALTH: a year of what Firewalla says about each AP and switch
#
# Agreed 15 Nov 2026. Firewalla's controller gives each AP7 and Switch X a
# one-word health label ("Healthy", "Checking", "Unhealthy"...), never a
# reason. The dashboard reads it every 2 s (switches' labels come with the
# AP poll) and keeps two logs in /data/equipment_health.db, one year each:
#   Firewalla Reported (the quiet log): every label change, with a snapshot
#     of Firewalla's own details at that moment (last check-in, cable links,
#     uplink, the switch port's power, mesh signal, firmware, uptime);
#     "Checking" (a routine check-in) is only counted per unit per day,
#     unless it lasts over 60 s; firmware changes.
#   Assessment: one entry per incident (bad and back; flaps within 2 min
#     are one incident) with a Likely Cause from a fixed set, Why, How Sure
#     and whether it was raised; and patterns across incidents (repeats,
#     timing, chains, getting worse, after a firmware update).
# A unit only shows red after its label has been bad for 60 s
# ("health_shown"); shorter blips are logged, not shown. Rules, not Claude,
# do the assessing; Ask Claude on an incident gives a second opinion.
# Firmware = the controller's "version" (plus "imageVersion" on an AP7,
# its operating system image); uptime = "sysUptime" (a switch also has
# systemStatus.uptime). Seen 15 Nov 2026: AP7 1.18.26 / image 0.2.10,
# Switch X 0.6.35.
# ============================================================
EQUIPMENT_HEALTH_DATABASE = os.environ.get("FIREWALLA_EQUIPMENT_HEALTH_DB", os.path.join(DATA_DIR, "equipment_health.db"))
EH_KEEP_SECONDS = 365 * 86400
EH_RED_AFTER = 60          # seconds a bad label must last before the unit shows red
# A blip up to 90 s with cable, power and the controller's link normal is
# routine (16 Nov 2026: AP7 Bedroom and Hallway went Unhealthy for 49-62 s
# about once an hour, at their hourly check-in, with 1 ms latency to the
# controller, cable and PoE up and uptime counting throughout).
EH_ROUTINE_MAX = 90
# Looser since 20 Nov 2026 (owner): check-ins come in waves across the units,
# and one in a wave (another unit's incident started within 3 minutes of it)
# may run to two back to back (AP7 Sm Shop, 97 s on 18 Nov, lost nothing,
# two other access points checked in two minutes before). And a couple of
# Wi-Fi clients leaving a lightly used access point during a check-in is no
# drop (AP7 Study, 6 to 4 on 18 Nov): a drop is 3 or more clients and at
# least half of them.
EH_ROUTINE_MAX_SHARED = 120
EH_WAVE_WINDOW = 180
EH_DROP_MIN = 3
EH_DROP_SHARE = 0.5
EH_FLAP_MERGE = 120        # back to bad within 2 minutes = the same incident
EH_RELATED_WINDOW = 30     # incidents starting within 30 s of each other are related
EH_GOOD = "Healthy"
EH_CHECKING = "Checking"
EH_CAUSES = ("Routine Check-In", "Not Confirmed", "Firmware Update", "Lost Contact", "Cable or Port", "Power or Reboot", "Wireless Link", "Upstream Unit", "Can't Tell")
EH_NOT_REPORTED = "Not Reported"
EH_ASSESS_VERSION = 7      # raise when eh_assess's rules change: every incident is assessed again once
eh_lock = threading.Lock()
eh = {"units": {}, "summary": {"needs": [], "units": {}}}


def eh_db():
    connection = sqlite3.connect(EQUIPMENT_HEALTH_DATABASE, timeout=15)
    connection.execute("PRAGMA journal_mode=WAL")
    connection.execute("PRAGMA busy_timeout=15000")
    connection.row_factory = sqlite3.Row
    return connection


def initialize_equipment_health():
    with eh_db() as c:
        c.executescript("""
            CREATE TABLE IF NOT EXISTS changes (id INTEGER PRIMARY KEY, at REAL NOT NULL, unit_id TEXT NOT NULL,
                unit_name TEXT, unit_type TEXT, label_before TEXT, label_after TEXT, seconds_before REAL,
                details TEXT, incident_id INTEGER);
            CREATE INDEX IF NOT EXISTS changes_by_time ON changes (at);
            CREATE INDEX IF NOT EXISTS changes_by_incident ON changes (incident_id);
            CREATE TABLE IF NOT EXISTS checking (day TEXT NOT NULL, unit_id TEXT NOT NULL, unit_name TEXT,
                times INTEGER NOT NULL DEFAULT 0, longest REAL NOT NULL DEFAULT 0, PRIMARY KEY (day, unit_id));
            CREATE TABLE IF NOT EXISTS firmware (id INTEGER PRIMARY KEY, at REAL NOT NULL, unit_id TEXT NOT NULL,
                unit_name TEXT, before TEXT, after TEXT);
            CREATE TABLE IF NOT EXISTS incidents (id INTEGER PRIMARY KEY, unit_id TEXT NOT NULL, unit_name TEXT,
                unit_type TEXT, started REAL NOT NULL, ended REAL, labels TEXT, flaps INTEGER NOT NULL DEFAULT 1,
                cause TEXT, why TEXT, sure TEXT, related TEXT, raised TEXT, routine INTEGER, firmware TEXT,
                seen_at REAL);
            CREATE INDEX IF NOT EXISTS incidents_by_time ON incidents (started);
            CREATE TABLE IF NOT EXISTS patterns (id INTEGER PRIMARY KEY, key TEXT UNIQUE, found REAL NOT NULL,
                kind TEXT, units TEXT, period_from REAL, period_to REAL, incidents TEXT, summary TEXT, sure TEXT,
                raised TEXT, seen_at REAL);
            CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT);
            CREATE TABLE IF NOT EXISTS unit_events (id INTEGER PRIMARY KEY, at REAL NOT NULL, unit_id TEXT NOT NULL,
                unit_name TEXT, unit_type TEXT, kind TEXT NOT NULL, band TEXT, before TEXT, after TEXT, detail TEXT);
            CREATE INDEX IF NOT EXISTS unit_events_by_unit ON unit_events (unit_id, at);
            CREATE INDEX IF NOT EXISTS unit_events_by_time ON unit_events (at);
        """)
        if eh_meta(c, "unit_events_since") is None:
            eh_meta(c, "unit_events_since", time.time())   # when the history began recording


def eh_meta(c, key, value=None):
    if value is None:
        row = c.execute("SELECT value FROM meta WHERE key=?", (key,)).fetchone()
        return json.loads(row[0]) if row else None
    c.execute("INSERT OR REPLACE INTO meta (key, value) VALUES (?, ?)", (key, json.dumps(value)))


def ap_has_second_cable(ap=None, ports=None, primary=None):
    """True when an AP has a live cable on a port other than its uplink, so
    another AP can be plugged into it (19 Nov 2026). Takes a normalized AP
    record (eth_ports, primary_interface) or a health snapshot's
    cable_links and primary."""
    if ap is not None:
        ports, primary = ap.get("eth_ports") or {}, ap.get("primary_interface")
    return any(name != primary and (p.get("connected") or p.get("up")) for name, p in (ports or {}).items())


def eh_bad(label):
    return label not in (EH_GOOD, EH_CHECKING)


def eh_version_uptime(raw):
    """A unit's firmware and uptime (seconds) as the controller reports them."""
    version = str(raw.get("version") or "").strip() or None
    if version and raw.get("imageVersion"):
        version += f" · image {raw['imageVersion']}"
    uptime = safe_number(raw.get("sysUptime"))
    if uptime is None:
        uptime = safe_number((raw.get("systemStatus") or {}).get("uptime"))
    if uptime is not None and uptime > 1e9:   # a boot time, not an uptime
        uptime = time.time() - (uptime / 1000 if uptime > 1e12 else uptime)
    return version, uptime


def eh_port_number(port):
    match = re.search(r"(\d+)$", str(port or ""))
    return match.group(1) if match else None


def eh_snapshot(kind, uid, raw, norm, now):
    """Firewalla's own details about one unit at this moment."""
    unit = eh["units"].get(uid) or {}
    snap = {"firmware": unit.get("firmware"), "uptime": unit.get("uptime")}
    if kind == "ap":
        # Wi-Fi clients on it now, and about 10-40 s before (did any drop?).
        hist = unit.get("clients_hist") or []
        snap["clients"] = (eh.get("ap_clients") or {}).get(uid)
        old = [n for t, n in hist if t <= now - 10]
        snap["clients_before"] = old[0] if old else (hist[0][1] if hist else None)
        checked = safe_number(raw.get("checkedIn"))
        checked = checked / 1000 if checked and checked > 1e12 else checked
        snap["last_check_in_seconds"] = round(now - checked) if checked else None
        latency = safe_number(raw.get("latencyToController"))
        snap["latency_to_controller"] = latency
        for key, label in (("healthySince", "healthy_since"), ("lastActiveUplinkTs", "uplink_changed_at")):
            stamp = safe_number(raw.get(key))
            snap[label] = (stamp / 1000 if stamp and stamp > 1e12 else stamp) or None
        snap["primary"] = norm.get("primary_interface")
        snap["uplink_type"] = "Cable" if str(raw.get("backhaulState") or "").lower() == "ethernet" else "Mesh"
        snap["upstream"] = norm.get("uplink_name")
        snap["upstream_port"] = norm.get("uplink_port")
        snap["cable_links"] = {name: {"up": e.get("connected") is True, "speed": safe_number(e.get("linkSpeed"))}
                               for name, e in (raw.get("eths") or {}).items() if isinstance(e, dict)}
        if snap["uplink_type"] == "Mesh":
            snap["mesh_signal"] = norm.get("mesh_rssi")
        switch = next((s for s in (state.get("switches") or {}).values() if s.get("name") == norm.get("uplink_name")), None)
        port = (switch or {}).get("ports", {}).get(eh_port_number(norm.get("uplink_port")) or "")
        if port:
            snap["port_power"] = {"watts": port.get("poe_power_watts"), "status": port.get("poe_status"),
                                  "link_up": port.get("link_up"), "speed": port.get("link_speed")}
    else:
        snap.update({"temperature": norm.get("temperature"), "fan": norm.get("fan_status"),
                     "uplinks": {p: {"up": norm["ports"][p].get("link_up"), "speed": norm["ports"][p].get("link_speed")}
                                 for p in norm.get("infrastructure_ports") or [] if p in (norm.get("ports") or {})}})
    upstream = next((u for u in eh["units"].values() if u.get("name") and u.get("name") == snap.get("upstream")), None)
    if upstream:
        snap["upstream_label"] = upstream.get("label")
    return snap


def eh_change(c, uid, unit, before, after, seconds, snap, now):
    c.execute("INSERT INTO changes (at, unit_id, unit_name, unit_type, label_before, label_after, seconds_before, details, incident_id)"
              " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
              (now, uid, unit["name"], unit["type"], before, after, round(seconds or 0, 1), json.dumps(snap, default=str),
               unit.get("incident") or unit.get("pending_id")))


def eh_open_incident(c, uid, unit, started):
    """Start an incident, or continue the one that ended under 2 minutes ago."""
    if unit.get("pending_id") and started - (unit.get("pending_at") or 0) <= EH_FLAP_MERGE:
        unit["incident"] = unit.pop("pending_id")
        unit.pop("pending_at", None)
        c.execute("UPDATE incidents SET ended=NULL, flaps=flaps+1 WHERE id=?", (unit["incident"],))
        return
    cursor = c.execute("INSERT INTO incidents (unit_id, unit_name, unit_type, started, labels, firmware) VALUES (?, ?, ?, ?, ?, ?)",
                       (uid, unit["name"], unit["type"], started, json.dumps([unit["label"]]), unit.get("firmware")))
    unit["incident"] = cursor.lastrowid


def eh_label(c, kind, uid, name, label, raw, norm, now):
    unit = eh["units"].get(uid)
    if unit is None:
        unit = eh["units"][uid] = {"type": kind, "name": name, "label": label, "since": now, "seen": now}
        if label != EH_GOOD:
            unit["off_since"] = now
        if eh_bad(label):
            eh_open_incident(c, uid, unit, now)
            eh_change(c, uid, unit, "(first seen)", label, 0, eh_snapshot(kind, uid, raw, norm, now), now)
        if label == EH_CHECKING:
            eh_checking(c, uid, unit, now, start=True)
        return
    unit.update({"name": name, "seen": now, "type": kind})
    if label == unit["label"]:
        # A check-in that goes on for over 60 s is no longer routine.
        if label == EH_CHECKING and not unit.get("incident") and now - unit["since"] > EH_RED_AFTER:
            eh_open_incident(c, uid, unit, unit["since"])
            eh_change(c, uid, unit, EH_CHECKING, EH_CHECKING + " for over 60 s", now - unit["since"],
                      eh_snapshot(kind, uid, raw, norm, now), now)
        return
    before, seconds = unit["label"], now - unit["since"]
    if before == EH_CHECKING:
        eh_checking(c, uid, unit, now, seconds=seconds)
    if label == EH_CHECKING:
        eh_checking(c, uid, unit, now, start=True)
    in_incident = bool(unit.get("incident"))
    # off_since: when it stopped being Healthy. A bad label changing to
    # another (Unhealthy -> Disconnected) keeps it, so a red unit stays red.
    if label == EH_GOOD:
        unit.pop("off_since", None)
    elif before == EH_GOOD:
        unit["off_since"] = now
    else:
        unit.setdefault("off_since", unit["since"])
    unit["label"], unit["since"] = label, now
    if eh_bad(label) and not in_incident:
        eh_open_incident(c, uid, unit, now)
    if unit.get("incident"):
        row = c.execute("SELECT labels FROM incidents WHERE id=?", (unit["incident"],)).fetchone()
        labels = json.loads(row[0] or "[]") if row else []
        if eh_bad(label) and label not in labels:
            c.execute("UPDATE incidents SET labels=? WHERE id=?", (json.dumps(labels + [label]), unit["incident"]))
    # Healthy <-> Checking is routine: counted, not logged.
    if unit.get("incident") or eh_bad(before) or eh_bad(label):
        eh_change(c, uid, unit, before, label, seconds, eh_snapshot(kind, uid, raw, norm, now), now)
    if label == EH_GOOD and unit.get("incident"):
        c.execute("UPDATE incidents SET ended=? WHERE id=?", (now, unit["incident"]))
        unit["pending_id"], unit["pending_at"] = unit.pop("incident"), now


def eh_checking(c, uid, unit, now, start=False, seconds=None):
    day = datetime.fromtimestamp(now).strftime("%Y-%m-%d")
    c.execute("INSERT OR IGNORE INTO checking (day, unit_id, unit_name) VALUES (?, ?, ?)", (day, uid, unit["name"]))
    if start:
        c.execute("UPDATE checking SET times=times+1, unit_name=? WHERE day=? AND unit_id=?", (unit["name"], day, uid))
    elif seconds is not None:
        c.execute("UPDATE checking SET longest=MAX(longest, ?) WHERE day=? AND unit_id=?", (round(seconds, 1), day, uid))


def equipment_health_observe(ap_raw, switch_raw, ap_norm, assets):
    """Called by the AP collector every 2 s with the controller's records."""
    now = time.time()
    switch_norm = state.get("switches") or {}
    # Wi-Fi clients per AP (by its id, or by name when a station only names it).
    by_id, by_name = Counter(), Counter()
    for st in (state.get("wifi_stations") or {}).values():
        if st.get("ap_id"):
            by_id[str(st["ap_id"]).upper()] += 1
        elif st.get("ap_name"):
            by_name[st["ap_name"]] += 1
    try:
        failed = []   # the units whose check raised in this pass
        with eh_lock, eh_db() as c:
            seen, raw_by_uid = set(), {}
            removed = eh_meta(c, EH_REMOVED_KEY) or {}
            for kind, raw_all, norm_all in (("ap", ap_raw, ap_norm), ("switch", switch_raw, switch_norm)):
                for raw_uid, raw in (raw_all or {}).items():
                    uid = str(raw_uid).upper()
                    seen.add(uid)
                    raw_by_uid[uid] = raw
                    try:   # one unit's odd record never stops the pass for the others (27 Nov 2026)
                        norm = norm_all.get(uid) or {}
                        name = norm.get("name") or raw.get("name") or ((assets.get(uid) or {}).get("sysConfig") or {}).get("name") or uid
                        version, uptime = eh_version_uptime(raw)
                        if kind == "ap":
                            eh.setdefault("ap_clients", {})[uid] = by_id.get(uid, 0) + by_name.get(name, 0)
                        if uid in removed:   # seen again: it's back on the network
                            removed.pop(uid)
                            eh_meta(c, EH_REMOVED_KEY, removed)
                        unit = eh["units"].get(uid)
                        if unit is not None:
                            if version and unit.get("firmware") and version != unit["firmware"]:
                                c.execute("INSERT INTO firmware (at, unit_id, unit_name, before, after) VALUES (?, ?, ?, ?, ?)",
                                          (now, uid, name, unit["firmware"], version))
                                eh_event(c, uid, unit, "firmware", None, unit["firmware"], version, {}, now)
                                unit["firmware_changed"] = version
                                unit.setdefault("restarted_at", now)
                            # Uptime starting again from zero = a restart.
                            if uptime is not None and unit.get("uptime") is not None and uptime < unit["uptime"] - 60:
                                unit["restarted_at"] = now
                                eh_event(c, uid, unit, "restart", None, round(unit["uptime"]), round(uptime), {}, now)
                            if unit.get("restarted_at") and now - unit["restarted_at"] >= 600:
                                unit.pop("restarted_at", None)
                                unit.pop("firmware_changed", None)
                            if version:
                                unit["firmware"] = version
                            if uptime is not None:
                                unit["uptime"] = uptime
                        eh_label(c, kind, uid, name, str(raw.get("healthy") or "Unknown"), raw, norm, now)
                        if unit is None and version:
                            eh["units"][uid]["firmware"] = version
                            eh["units"][uid]["uptime"] = uptime
                        if kind == "ap":
                            hist = eh["units"][uid].setdefault("clients_hist", [])
                            hist.append((now, eh["ap_clients"][uid]))
                            del hist[:-20]   # 20 readings, 2 s apart
                    except Exception as exc:
                        failed.append(f"{uid}: {exc}")
                        log_repeat("observe-" + uid, f"Equipment health error ({uid}): {exc}")
            # A unit the controller stops listing (while it lists the others).
            if seen:
                for uid, unit in eh["units"].items():
                    if unit["type"] != "router" and uid not in seen and now - unit.get("seen", now) > 10 and unit["label"] != EH_NOT_REPORTED:
                        eh_label(c, unit["type"], uid, unit["name"], EH_NOT_REPORTED, {}, {}, now)
            # The one verdict per unit, from our own checks (listed or not).
            eh_own_since(c)
            eh_planned_publish(c, now)   # Planned Work that ran out ends first (D-912)
            devices = {str(d.get("mac") or "").upper(): d for d in state.get("devices") or []}
            for uid, unit in list(eh["units"].items()):
                kind = unit["type"]
                if kind == "router":
                    continue
                norm = ((ap_norm if kind == "ap" else switch_norm) or {}).get(uid) or {}
                try:   # one unit's fault never freezes the others (22 Nov 2026)
                    eh_verdict(c, kind, uid, raw_by_uid.get(uid) or {}, norm, now, devices)
                except Exception as exc:
                    failed.append(f"{unit.get('name') or uid}: {exc}")
                    log_repeat("verdict-" + uid, f"Equipment verdict error ({unit.get('name')}): {exc}")
            eh_router_pass(c, now)
            eh_raw_sample(ap_raw, switch_raw, now)
        # For Settings › Dashboard Health (27 Nov 2026: a pass that failed was
        # only a line in the log, while every unit kept its last verdict).
        # A unit whose own check raised keeps its last verdict: said here too
        # (28 Nov 2026: the line stayed green when every unit's check failed).
        state["equipment_health_observe"] = {"at": now, "error": (f"{len(failed)} unit{'s' if len(failed) != 1 else ''} could not be checked "
                                                                  f"({failed[0]})"[:200] if failed else None)}
    except Exception as exc:
        print("Equipment health error:", exc)
        state["equipment_health_observe"] = {"at": (state.get("equipment_health_observe") or {}).get("at"), "error": str(exc)[:200]}


def eh_router_pass(c, now):
    """The part of a health pass that needs nothing from the controller: the
    router's own verdict, the internet connections' history, and every
    unit's verdict published."""
    try:
        eh_router_verdict(c, now)
    except Exception as exc:
        log_repeat("verdict-router", f"Router verdict error: {exc}")
    try:
        eh_radar_read(c, now)
    except Exception as exc:
        log_repeat("radar-read", f"Radar records read error: {exc}")
    try:
        eh_wan_spells(c, now)
    except Exception as exc:
        log_repeat("wan-spells", f"Internet connection history error: {exc}")
    eh_look_save(c)
    state["equipment_verdicts"] = equipment_verdicts()


def equipment_health_no_controller(fault=None):
    """Called by the AP collector when the controller can't be read (fault =
    the error when its answer came but couldn't be worked through): the
    router is off or restarting, its controller is silent, or the router has
    no access points or switches. The router's own verdict is still judged
    (24 Nov 2026: nothing was, so its Outage rule never ran in the one case
    it is for, and no Outage email went out), Planned Work still runs out
    and the internet connections' history goes on. The access points and
    switches keep their last verdict: without the controller nothing new is
    known about them."""
    now = time.time()
    state["equipment_health_observe"] = {"at": (state.get("equipment_health_observe") or {}).get("at"), "waiting_at": now,
                                         "error": str(fault)[:200] if fault else None}
    try:
        with eh_lock, eh_db() as c:
            eh_own_since(c)
            eh_planned_publish(c, now)
            eh_router_pass(c, now)
    except Exception as exc:
        print("Equipment health error:", exc)


def equipment_health_verdict(uid):
    """The unit's verdict (state, word, sentence, since, checks), or None."""
    unit = eh["units"].get(str(uid).upper())
    return (unit or {}).get("verdict")


def equipment_health_shown(uid):
    """good / checking / bad for every page, from the unit's one verdict."""
    unit = eh["units"].get(str(uid).upper())
    if not unit:
        return None
    # "look" (Needs a Look) shows amber like "checking" did; it counts as up.
    # "acked" (a Needs a Look you acknowledged) and "planned" (Planned Work) are grey, and up.
    return {"healthy": "good", "look": "checking", "acked": "acked", "planned": "acked", "outage": "bad"}.get((unit.get("verdict") or {}).get("state"), "good")


# ------------------------------------------------------------
# OUR OWN CHECKS AND THE ONE VERDICT (22 Nov 2026, owner)
#
# Firewalla's label alone turned units red 35 times in a year for routine
# check-ins (327 of 328 changes were routine; median 51 s, longest 97 s).
# So while the label is bad the dashboard checks the unit itself, every
# 2 s, from signs that don't come from the label:
#   the controller still measures its latency (AP7),
#   the router still hears it (its last-active time),
#   its cable: the switch port it's plugged into is still up,
#   its Wi-Fi clients are still passing traffic (the router hears them),
#   its uptime keeps counting (no restart), its port's power holds,
#   a switch's own live data keeps arriving.
# One verdict per unit, made here and nowhere else: Healthy, Checking
# (Firewalla says bad, our checks pass) or Outage (a check fails for 6 s,
# the label stays bad over 2 minutes, or two checks fail for 30 s while
# Firewalla says Healthy). Every page, the Status alerts, the emails and
# the digest read this verdict, so no page can say Healthy while another
# says Outage. The sentence says why; the checklist shows each check.
# ------------------------------------------------------------
EH_OUTAGE_AFTER = 120          # a bad label longer than any routine check-in seen (97 s)
EH_FAIL_HOLD = 6               # a check must fail this long (3 readings) to count
EH_OWN_ONLY_HOLD = 30          # two checks failing while Firewalla says Healthy
# The router's last-active times come in batches every 2-4 minutes (22 Nov
# 2026: every device's age climbed to 218 s between batches), so this is a
# slow backstop, not a quick sign.
EH_HEARD_LIMIT = {"ap": 420, "switch": 600}
EH_LIST_FRESH = 300            # no device at all heard this long (batches are 218 s apart at most): the list is old
EH_ROUTER_SETTLE = 600         # a router up less than this hasn't heard every unit again yet
EH_CLIENT_HEARD = 60           # a Wi-Fi client in the router's live flow rates within a minute is passing traffic
EH_STREAM_LIMIT = 30           # a switch's live data missing this long = stopped
EH_CLIENTS_TO_JUDGE = 2        # fewer active clients than this before: too few to judge by
EH_REMOVED_KEY = "removed_units"
EH_OWNER_CAUSES_KEY = "owner_causes"  # {incident id: {cause, at}}: the owner's own call (Mark Not Confirmed)
EH_OWN_SINCE_KEY = "own_checks_since"   # when our own checks started: incidents from then need them to count


def eh_ago(seconds):
    return fmt_duration_short(seconds) + " ago"


def eh_port_seeing(uid):
    """(switch id, switch, port) whose own client list has this unit, when
    Firewalla names no uplink port (22 Nov 2026: AP7 Hallway, Den and
    Bedroom). Ports between switches see everything behind them, so a port
    that also sees another switch is left out; of the rest, the one that
    sees the fewest (Bedroom is seen on Den's port: it hangs off it)."""
    switches = state.get("switches") or {}
    others = {str(k).upper() for k in switches}
    best = None
    for sid, sw in switches.items():
        for p in (sw.get("ports") or {}).values():
            macs = {str(m).upper() for m in p.get("connected_macs") or []}
            if uid in macs and not (macs & (others - {str(sid).upper()})):
                if best is None or len(macs) < best[2]:
                    best = ((sid, sw), p, len(macs))
    return (best[0], best[1]) if best else (None, None)


def eh_checks(kind, uid, unit, raw, norm, now, devices):
    """Each check: key, name, ok (True, False, or None = can't tell), value."""
    checks = []
    add = lambda key, name, ok, value, hard=True: checks.append({"key": key, "name": name, "ok": ok, "value": value, "hard": hard})
    listed = bool(raw)
    label, held = unit["label"], now - unit.get("off_since", unit["since"])
    add("label", "What Firewalla Says", unit["label"] == EH_GOOD,
        "Healthy" if label == EH_GOOD else f"{label} for {fmt_duration_short(held)}", hard=False)
    if kind == "ap":
        latency = safe_number(raw.get("latencyToController")) if listed else None
        add("controller", "Controller Reaches It", None if not listed else latency is not None,
            "the controller no longer lists it" if not listed else f"{latency:g} ms" if latency is not None else "no answer")
    else:
        live = (state.get("switch_live_rates") or {}).get(uid) or {}
        age = now - live["updated_at"] if safe_number(live.get("updated_at")) else None
        # Stopped only after 30 s without any (22 Nov 2026: the stream pauses
        # a few seconds now and then; the watchdog's 5 s "stale" flickered).
        ok_ = None if not live or age is None else age <= EH_STREAM_LIMIT
        add("stream", "Its Live Data Arrives", ok_,
            "not started yet" if ok_ is None else f"{age:.0f} s old" if ok_ else f"stopped {fmt_duration_short(age)} ago")
    dev = devices.get(uid) or {}
    last = safe_number(dev.get("last_active"))
    if last:
        # Can't tell while the router's device list is itself old, or the
        # router has only just started (27 Nov 2026: after a router restart or
        # a stalled read every unit failed this at once, and with a bad label
        # that is an Outage). The list is old when nothing in it was heard
        # within EH_LIST_FRESH.
        newest = max((safe_number(d.get("last_active")) or 0 for d in devices.values()), default=0)
        router_up = safe_number((state.get("router_metrics") or {}).get("uptime_seconds"))
        ok_ = now - last <= EH_HEARD_LIMIT[kind]
        if not ok_ and now - newest > EH_LIST_FRESH:
            add("heard", "Router Hears It", None, f"last heard {eh_ago(now - last)}; the router's device list is {fmt_duration_short(now - newest)} old")
        elif not ok_ and router_up is not None and router_up < EH_ROUTER_SETTLE:
            add("heard", "Router Hears It", None, f"last heard {eh_ago(now - last)}; the router started {eh_ago(router_up)}")
        else:
            add("heard", "Router Hears It", ok_, "last heard " + eh_ago(now - last))
    else:
        add("heard", "Router Hears It", None, "not in the router's device list")
    if kind == "ap":
        uplink_type = "Cable" if str(raw.get("backhaulState") or "").lower() == "ethernet" else "Mesh" if listed else None
        switch = next(((sid, s) for sid, s in (state.get("switches") or {}).items() if s.get("name") == norm.get("uplink_name")), None)
        port = (switch[1].get("ports") or {}).get(eh_port_number(norm.get("uplink_port")) or "") if switch else None
        behind = None
        if not port and listed:
            switch, port = eh_port_seeing(uid)
            # A port that also sees another AP with a cable on its second port:
            # this AP hangs off that one (AP7 Bedroom off Den's eth0, 22
            # Nov 2026), so the switch port and its power are the other AP's.
            if port:
                aps = state.get("access_points") or {}
                macs = {str(m).upper() for m in port.get("connected_macs") or []}
                behind = next((a for o, a in aps.items() if o != uid and o in macs and ap_has_second_cable(a)), None)
        if behind:
            own = (raw.get("eths") or {}).get(norm.get("primary_interface")) or {}
            sp = safe_number(own.get("linkSpeed"))
            add("cable", "Its Cable", own.get("connected") is not False,
                f"{behind['name']} port {next((n for n, e in (behind.get('eth_ports') or {}).items() if n != behind.get('primary_interface') and e.get('connected')), 'eth0')} "
                + ("down" if own.get("connected") is False else
                f"up{', ' + eh_speed(sp) if sp else ''}, through {behind['name']}"))
            if raw.get("powerType"):
                add("power", "Its Power", True, f"{raw['powerType']} (not from the switch port)", hard=False)
        elif port:
            rate = ((((state.get("switch_live_rates") or {}).get(switch[0]) or {}).get("ports") or {}).get(str(port.get("port"))) or {})
            moving = (rate.get("rx_mbps") or 0) + (rate.get("tx_mbps") or 0)
            speed = port.get("link_speed")
            add("cable", "Its Cable", port.get("link_up") is not False,
                f"{switch[1]['name']} port {port.get('port')} " + ("down" if port.get("link_up") is False else
                f"up{', ' + (str(speed // 1000) + ' Gb/s' if speed and speed >= 1000 else str(speed) + ' Mb/s') if speed else ''}, "
                + (f"{moving:.1f} Mb/s moving" if moving >= 0.05 else "little data moving")))
            # Power counts only on a port that has delivered it (a powerline
            # adapter's port never does: AP7 Sm Shop, 19 Nov 2026).
            if port.get("poe_status") == "delivering":
                unit["power_ok_at"] = now
            # An AP on its own adapter (powerType "DC") isn't powered by the port.
            on_poe = "poe" in str(raw.get("powerType") or "poe").lower()
            if unit.get("power_ok_at") and port.get("poe_status") and on_poe:
                add("power", "Its Port's Power", port.get("poe_status") == "delivering",
                    f"{port.get('poe_status')}" + (f", {port['poe_power_watts']} W" if port.get("poe_power_watts") else "")
                    + (f" ({raw['powerType']})" if raw.get("powerType") else ""))
            if not any(ch["key"] == "power" for ch in checks) and raw.get("powerType"):
                # It's running, so its own power source works.
                add("power", "Its Power", True, f"{raw['powerType']} (not from the switch port)", hard=False)
        elif uplink_type == "Mesh":
            rssi = norm.get("mesh_rssi")
            add("cable", "Its Wireless Link", None if rssi is None else rssi >= -80, f"mesh, signal {rssi} dBm" if rssi is not None else "mesh", hard=False)
        else:
            add("cable", "Its Cable", None, "its switch port isn't known (Firewalla names no uplink port)" if listed else "not reported")
        # Wi-Fi clients the router still hears. "Before" = the most heard in
        # the 2 minutes before this went bad (or now, while healthy).
        stations = [m for m, s in (state.get("wifi_stations") or {}).items() if str(s.get("ap_id") or "").upper() == uid]
        unit.setdefault("client_macs", {}).update({m: now for m in stations})
        unit["client_macs"] = {m: t for m, t in unit["client_macs"].items() if now - t <= 300}
        # The router's live per-device flow rates (about every 10 s) list the
        # clients that had traffic: the router saw it, not the controller.
        rates = state.get("device_flow_rates") or {}
        heard = sum(1 for m in unit["client_macs"] if now - (safe_number((rates.get(m) or {}).get("updated_at")) or 0) <= EH_CLIENT_HEARD)
        hist = unit.setdefault("heard_hist", [])
        hist.append((now, heard))
        del hist[:-60]   # 2 minutes
        start = unit.get("off_since", now)
        before = max([n for t, n in hist if t < start] or [heard])
        if before < EH_CLIENTS_TO_JUDGE:
            add("clients", "Wi-Fi Clients Passing Traffic", None, f"{heard} active: too few to judge by")
        else:
            # Supporting only (22 Nov 2026, owner): clients come and go, stick to
            # an AP on a weak signal or leave it empty; what they do isn't the
            # AP's health. Shown, and named in the reason, never deciding.
            add("clients", "Wi-Fi Clients Passing Traffic", heard > 0, f"{heard} of {len(unit['client_macs'])} sent data in the last minute"
                + (f", {before} before" if heard < before else ""), hard=False)
    up = unit.get("uptime")
    restarted = unit.get("restarted_at")
    if restarted and now - restarted < 600:
        fw = unit.get("firmware_changed")
        # A restart is a sign only while Firewalla says it's bad: once it is
        # back and the rest passes, it is history (shown, not deciding).
        add("restart", "No Restart", False, f"restarted {eh_ago(now - restarted)}" + (f", firmware now {fw}" if fw else ""), hard=label != EH_GOOD)
    else:
        add("restart", "No Restart", None if up is None else True, f"up {fmt_duration_short(up)}" if up is not None else "uptime not reported")
    # The unit above it, and others at the same moment (not checks of this unit).
    upstream = norm.get("uplink_name")
    above = next((u for u in eh["units"].values() if u.get("name") and upstream and (u["name"] == upstream or u["name"].endswith(" " + upstream))), None)
    if above:
        st = (above.get("verdict") or {}).get("state", "healthy")
        add("upstream", "The Unit Above It", st != "outage", f"{above['name']}: {st.title()}", hard=False)
    others = [u["name"] for o, u in eh["units"].items() if o != uid and eh_bad(u["label"])]
    add("others", "Other Units Right Now", len(others) < 3, ("all fine" if not others else f"{len(others)} not healthy too: {', '.join(sorted(others)[:4])}"), hard=False)
    return checks


# ------------------------------------------------------------
# NEEDS A LOOK (22 Nov 2026, owner: to-do item 10, AP7C / AP7D full health)
#
# Beyond up or down: an access point can be working but not at its best.
# Judged from the AP's own signs only (never from what clients do, D-848):
#   its cable runs slower than the best this AP has had (a drop to 100 Mb/s),
#   its cable link went down and up 3 or more times in the last hour,
#   on mesh, its signal is weaker than -70 dBm,
#   a radio it had (2.4, 5 or 6 GHz) is off,
#   (a radio's width or transmit power changing is only recorded in its
#   Radio History, 23 Nov 2026: most are Firewalla's own nightly tuning),
#   a radio changed channel 4 or more times in 24 hours (interference, radar),
#   its firmware differs from most of the other access points.
# Amber "Needs a Look" with the reason; never red, never an incident, no email.
# What the AP has had (best speed, radios, channel changes) is kept in the
# health database's meta, so a restart doesn't forget it.
# ------------------------------------------------------------
EH_BUCKETS = {   # (name, check keys), in table order; "radio" covers radio_2g/5g/6g
    "ap": [("Reachable", ("controller", "heard", "restart")), ("Connection", ("cable", "speed", "flaps", "mesh", "backhaul")),
           ("Power", ("power",)), ("Radios", ("radio", "ssids", "airtime")),
           ("System", ("firmware", "cpu", "memory", "storage", "temperature"))],
    # Same columns as the access points where they mean the same (22 Nov 2026,
    # owner: keep the two tables aligned): Ports sits where Radios does.
    "switch": [("Reachable", ("stream", "heard", "restart")), ("Connection", ("uplink", "speed", "flaps")),
               ("Power", ("poe",)), ("Ports", ("gear_ports", "port_errors")), ("System", ("fan", "temperature", "fault", "firmware"))],
    "router": [("Reachable", ("tunnel", "cloud", "routing", "restart")), ("Connection", ("wan",)), ("Power", ("power",)),
               ("Ports", ("lan_ports",)), ("System", ("cpu", "memory", "firmware", "dfs"))],   # backhaul, dfs: D-996
}
EH_LOOK_KEY = "ap_history"
EH_LOOK_HOLD = 30              # a Needs a Look item must last this long to show
EH_CPU_BUSY = 80               # % CPU held for 5 minutes
EH_FREE_LOW = 0.10             # memory or storage free below 10%
EH_FLAP_LIMIT = 3              # cable link changes in an hour
EH_CHANNEL_LIMIT = 4           # channel changes in 24 hours, per radio
EH_MESH_WEAK = -70
EH_BANDS = {"2g": "2.4 GHz", "5g": "5 GHz", "6g": "6 GHz"}


def ap_air_busy(raw):
    """How busy each band's channel is, % (owner's test, 24 Nov 2026, D-989):
    Firewalla's channelUtilization is the share of air that is FREE (AP7
    Study's 6 GHz read 98 idle and fell to 5-76 during back-to-back speed
    tests on it), so busy = 100 minus it."""
    out = {}
    for band, v in (raw.get("channelUtilization") or {}).items():
        free = safe_number(v)
        if free is not None:
            out[band] = round(max(0, min(100, 100 - free)))
    return out


EH_BUCKET_WORD = {"good": "Healthy", "warn": "Degraded", "bad": "Down", "none": "Can't tell"}


def eh_days(value):
    """'up 411.5 h' -> 'Up 17 days'."""
    m = re.match(r"up ([\d.]+) h", value or "")
    if m and float(m.group(1)) >= 48:
        return f"Up {float(m.group(1)) / 24:.0f} days"
    return (value or "").capitalize()


def eh_power_type(text):
    return re.sub(r"\bPOE\b", "PoE", str(text or ""))


def eh_short(ch):
    """A check as one or two short lines for the bucket table's hover
    (22 Nov 2026, owner: formatted, abbreviated, easy to read)."""
    k, ok, v = ch["key"], ch["ok"], str(ch.get("value") or "")
    if k == "controller":
        if ok:
            return ["Communicating with the router", f"Low latency {v}"]
        return ["Not listed by the router" if "no longer lists" in v else "Router gets no answer"] if ok is False else []
    if k == "heard":
        return [v.replace("last heard", "Heard" if ok else "Last heard", 1)] if v.startswith("last heard") else []
    if k == "restart":
        if ok is False:
            return [v.replace("restarted", "Restarted", 1).replace(", firmware now", " (firmware") + (")" if "firmware" in v else "")]
        return [eh_days(v)] if ok else []
    if k == "stream":
        return ["Live data arriving" if ok else "Live data stopped"] if ok is not None else []
    if k == "cable":
        m = re.match(r"(.+? port \S+) (up|down)(.*)", v)
        if not m:
            return ["Uplink port not known"] if ok is None else []
        where, rest = m.group(1), m.group(3)
        if m.group(2) == "down":
            return [f"Uplink port down ({where})"]
        if ", through " in rest:   # behind another AP: its speed is the Link line
            return [f"Uplink port active ({where})"]
        return [f"Uplink port active ({where})", "Little data moving" if "little data" in rest else "Passing data"]
    if k == "speed":
        m = re.match(r"(\S+ \S+), it has run at (.+)", v)
        return [f"Link slowed to {m.group(1)} (was {m.group(2)})"] if ok is False and m else [f"Link {v.replace(' (its best)', '')}"]
    if k == "flaps":
        return ["No cable drops in the last hour"] if ok else [v.replace("went down or up", "Cable dropped", 1)]
    if k == "mesh":
        return [("Mesh signal " if ok else "Weak mesh signal ") + v.split(",")[0]]
    if k == "power":
        if "not from the switch port" in v:
            kind_ = eh_power_type(v.replace(' (not from the switch port)', ''))
            return ["Powered by its own DC adapter" if kind_.upper() == "DC" else f"Powered ({kind_}, not from the switch)"]
        m = re.match(r"delivering, ([\d.]+ W)(?: \((.+)\))?", v)
        if m:
            return [f"Delivering {m.group(1)}" + (f" ({eh_power_type(m.group(2))})" if m.group(2) else "")]
        return [f"Port power {v.split(',')[0]}"]
    if k == "ssids":
        if ok:
            names = [n.strip() for n in v.split(",")]
            return ["Broadcasting: " + (" and ".join(names) if len(names) <= 2 else ", ".join(names[:-1]) + " and " + names[-1])]
        return ["Not broadcasting: " + v.split(" not broadcasting")[0]]
    if k == "cpu":
        return [f"CPU: {v.split(',')[0]}" + (" for 5 min" if ok is False else "")]
    if k == "memory":
        return [f"Memory: {v}"]
    if k == "storage":
        return [f"Storage: {v}"]
    if k == "temperature":
        if v[:1].isdigit():   # a switch: its own reading
            return [f"Temperature: {v.split(',')[0]}" + ("" if ok else " (too warm)")]
        return ["Temperature: acceptable" if ok else "Temperature: too warm"]
    if k == "uplink":
        return [f"Uplink {v.replace(' up', ' active').replace(' down', ' down')}".replace("Uplink port", "Uplink port")]
    if k == "gear_ports":
        return [f"Ports to other units: {v}"] if ok else [p_.strip().capitalize() for p_ in v.split(";")]
    if k == "port_errors":
        return ["No port errors in the last hour"] if ok else [f"Port errors: {v}"]
    if k == "poe":
        return [f"PoE: {v}" + ("" if ok else " (nearly full)")]
    if k == "fan":
        return [f"Fan: {v}"]
    if k == "fault":
        return ["Fault light off"] if ok else [f"Fault light {v}"]
    if k == "firmware":
        m = re.match(r"(\S+).*most [a-z ]+ have (\S+)", v)
        return [f"Firmware {m.group(1)} (others {m.group(2)})"] if ok is False and m else [f"Firmware: {v.split(' ')[0]}"]
    # The two checks of D-996 (24 Nov 2026: they had no short line, so with
    # DFS off the router's sentence read "Needs a Look: ." and neither showed
    # in its bucket's hover).
    if k == "backhaul":
        return ["Backhaul Mode: Wired Only" if ok else "Backhaul Mode: Automatic (set Wired Only)"]
    if k == "dfs":
        return [f"5 GHz DFS Channels: {v}"]
    return []


def eh_radio_lines(checks):
    """The radios in a line or two: which are on, then any that aren't right."""
    radios = [ch for ch in checks if ch["key"].startswith("radio_")]
    on = [EH_BANDS[ch["key"][6:]].replace(" GHz", "") for ch in radios if "off:" not in str(ch["value"])]
    lines = []
    if on:
        lines.append("Radios on: " + (" and ".join(on) if len(on) <= 2 else ", ".join(on[:-1]) + " and " + on[-1]) + " GHz")
    for ch in radios:
        band = EH_BANDS[ch["key"][6:]]
        v = str(ch["value"])
        if "off:" in v:
            lines.append(f"{band} radio off")
        elif ch["ok"] is False and ": " in v:
            for note in v.split(": ", 1)[1].split("; "):
                lines.append(f"{band} " + note)
    return lines


def eh_look_history(c):
    if eh.get("look_hist") is None:
        eh["look_hist"] = eh_meta(c, EH_LOOK_KEY) or {}
        eh["look_dirty"] = False
    return eh["look_hist"]


# ------------------------------------------------------------
# UNIT HISTORY (owner, 23 Nov 2026): every change or blip of a unit is
# recorded quietly in unit_events, never announced one by one; the unit's
# popup shows a summary and its latest events, and a unit raises at most one
# item (its Needs a Look) when the summary crosses a limit. First user: the
# access points' radios (channel, width, power, 6 GHz puncturing), each with
# what the radio had, whether the router had just pushed settings to the AP
# (lastConfigTs: Firewalla moved it) and how busy the channel was. Kept 30
# days; the popup shows 7.
# ------------------------------------------------------------
EH_EVENTS_KEEP = 30 * 86400
EH_TEMP_STEP = 5               # a switch's temperature is recorded when it moves this many °C
EH_EVENTS_SHOWN = 7 * 86400
EH_PUSH_WINDOW = 300           # the router pushed settings this soon before a change (it may have caused it, not proof)
# Why a radio keeps changing channel, by band: radar rules (DFS) don't apply to 6 GHz.
EH_CHANNEL_WHY = {"6g": "likely your own access points on the same channel", "5g": "interference or radar", "2g": "interference"}


# Radar (owner, 5 Dec 2026, D-1393): an AP on a radar-watched 5 GHz channel
# (52-144) must leave it when it hears radar. Known two ways:
#   worked out   the AP left the channel the Firewalla app has set for it
#                (a fixed one, radar-watched) with no settings push: only
#                radar forces that. Marked on the channel change at once.
#   the router   its own record of the hit (the AP, the channel it was on,
#                the radar's channel and frequency, the channel it went to),
#                saved as a 'radar' event. The router's system data carries
#                only the latest one, and only once it is a day old; a
#                router whose filter passes the AP events hands over every
#                hit at once (eh_radar_read).
EH_DFS_CHANNELS = (52, 144)
EH_RADAR_NEAR = 300            # a channel change this close to a radar record is that hit
EH_RADAR_READ = 60             # seconds between looks for radar records
EH_FILTER_WANTED = 3           # the router filter this dashboard ships (router/dashboard-filter.py FILTER_VERSION)
EH_FILTER_RETRY = 600          # an older filter is asked again this often


def eh_radar_worked_out(band, before, set_channel, pushed):
    was, fixed = safe_number(before), safe_number(set_channel)
    return bool(band == "5g" and not pushed and was is not None and was == fixed
                and EH_DFS_CHANNELS[0] <= was <= EH_DFS_CHANNELS[1])


def eh_radar_note(c, events, source):
    """Saves the router's radar records not saved yet: [{action_type, ts (ms),
    labels: {ap_mac, ap_name, pb_chan, radar_chan, radar_freq, dfs_chan}}].
    A hit comes as up to three records (ap_dfsradar: the radar; ap_dfsaction:
    where it went; ap_dfs_chan: both), put together by AP and time."""
    hits = {}
    for e in events or []:
        labels = e.get("labels") if isinstance(e, dict) else None
        at = safe_number(e.get("ts")) if isinstance(e, dict) else None
        if not isinstance(labels, dict) or at is None or str(e.get("action_type")) not in ("ap_dfsradar", "ap_dfsaction", "ap_dfs_chan"):
            continue
        uid = str(labels.get("ap_mac") or "").strip().upper()
        if re.fullmatch(r"[0-9A-F]{2}(:[0-9A-F]{2}){5}", uid):
            hits.setdefault((uid, round(at / 1000)), {}).update({k: v for k, v in labels.items() if v not in (None, "")})
    saved = 0
    for (uid, at), h in sorted(hits.items(), key=lambda kv: kv[0][1]):
        if h.get("radar_chan") is None and h.get("pb_chan") is None:
            continue   # where it went alone says nothing about a radar
        if c.execute("SELECT 1 FROM unit_events WHERE unit_id=? AND kind='radar' AND at BETWEEN ? AND ?", (uid, at - 5, at + 5)).fetchone():
            continue
        unit = (eh.get("units") or {}).get(uid) or {"name": str(h.get("ap_name") or uid)[:64], "type": "ap"}
        eh_event(c, uid, unit, "radar", "5g", h.get("pb_chan"), h.get("dfs_chan"),
                 {"radar_chan": safe_number(h.get("radar_chan")), "radar_freq": safe_number(h.get("radar_freq")), "source": source}, at)
        saved += 1
    return saved


def eh_filter_events(now):
    """The radar records of 7 days from a router whose filter hands them over
    (version 2 on): the list, or None from an older filter, which refuses
    the question (asked again every EH_FILTER_RETRY, so a router whose filter
    was just updated is noticed without a restart). What the router has is
    published as state["router_filter"] for Settings."""
    info = eh.setdefault("filter", {"version": None, "asked": 0})
    if info["version"] == 1 and now - info["asked"] < EH_FILTER_RETRY:
        return None
    info["asked"] = now
    response = requests.get(f"{BASE_URL}/v1/dashboard/ap-events?since={int((now - EH_EVENTS_SHOWN) * 1000)}", timeout=10,
                            hooks=router_read_hook("filter ap-events"))
    if response.status_code == 403:
        info["version"], events = 1, None
    else:
        response.raise_for_status()
        data = response.json()
        info["version"], events = int(safe_number(data.get("version")) or 2), data.get("events") or []
    state["router_filter"] = {"version": info["version"], "wanted": EH_FILTER_WANTED, "checked_at": now}
    return events


def eh_radar_read(c, now):
    """Looks for radar records once a minute: every hit from a router whose
    filter hands them over, otherwise what the router's system data carries
    (the latest of each kind once a day old)."""
    if now - (eh.get("radar_read") or 0) < EH_RADAR_READ:
        return
    eh["radar_read"] = now
    try:
        events = eh_filter_events(now)
    except Exception as exc:   # the router's event log not answering: the day-later record still counts
        log_repeat("radar-filter", f"Radar records from the router filter: {exc}")
        events = None
    if events is not None:
        eh_radar_note(c, events, "router")
        return
    system_data, _ = router_system()
    eh_radar_note(c, (system_data or {}).get("previousEventsByType"), "router, a day later")


# Radar handling (owner, 5 Dec 2026 design, D-1396). Each radar event (the
# hits within EH_RADAR_EVENT_GAP of each other: one radar can hit several
# APs) asks the owner once, on any page: Continue DFS Channels, Avoid This
# Block or Stop Using DFS Channels. The answer is kept here (all browsers),
# listed on Decisions & Silences and undone there. A hit blocks nothing by
# itself.
# The owner's plan settings (6 Dec 2026, D-1403) are one state with those
# answers: Use DFS Channels (for the APs whose 5 GHz channel is set by hand),
# the DFS channels not allowed, and the Planned Channel Width of 5 GHz. Avoid This Block closes that block's channels (opening them again
# releases it); Stop Using DFS Channels turns Use DFS Channels off. The
# router's own DFS switch is shown as a fact and steers nothing here, but it
# must be on for any DFS channel to hold, hand-set too (owner's test, 6 Dec
# 2026, D-1407): the page says so when Use DFS Channels is on and it is off. Radar on an AP whose channel
# is Automatic is Firewalla's to handle: an information pop-up with OK.
# While a hand-set AP is on a channel that isn't allowed, a reminder comes
# once a day. The dashboard never changes the router.
EH_RADAR_EVENT_GAP = 600       # hits this close together are one event
EH_RADAR_DAYS = 30             # the counts the popup and its advice go by
EH_DFS_BLOCKS = (52, 100, 116, 132)   # the radar-watched 80 MHz blocks: 52-64, 100-112, 116-128, 132-144
EH_DFS_20 = tuple(b + 4 * i for b in EH_DFS_BLOCKS for i in range(4))   # each radar-watched 20 MHz channel
EH_RADAR_CHOICES = {"continue": "Continue DFS Channels", "avoid": "Avoid This Block", "stop": "Stop Using DFS Channels",
                    "noted": "OK (Automatic Channel)"}
EH_5G_STARTS = {160: (36, 100), 80: (36, 52, 100, 116, 132, 149), 40: (36, 44, 52, 60, 100, 108, 116, 124, 132, 140, 149, 157)}
EH_PLAN_WIDTHS = {"5g": (80, 160, 40, 20)}   # the Planned Channel Width choices, the first the default (2.4 and 6 GHz widths are Firewalla's)


def eh_5g_channels(channel, width):
    """The 20 MHz channels a 5 GHz radio covers at its width."""
    n, w = safe_number(channel), int(safe_number(width) or 20)
    if n is None:
        return []
    start = max((s for s in EH_5G_STARTS.get(w, ()) if s <= n), default=None)
    return [int(n)] if start is None else [start + 4 * i for i in range(w // 20)]


def eh_wifi_plan(c):
    """The owner's plan settings as kept: dfs_use (None = never set), the
    DFS channels not allowed, each band's Planned Channel Width."""
    p = eh_meta(c, "wifi_plan") or {}
    return {"dfs_use": p.get("dfs_use"), "closed": sorted(set(p.get("closed") or [])),
            "width": {b: (p.get("width") or {}).get(b) or w[0] for b, w in EH_PLAN_WIDTHS.items()}}


def eh_manual_5g():
    """{AP: its saved 5 GHz channel} for the APs whose 5 GHz channel is set by
    hand, and whether any AP's settings were read at all."""
    manual, read = {}, False
    for uid, a in (state.get("access_points") or {}).items():
        cfg = ((a or {}).get("radio_config") or {}).get("5g") or {}
        if "channel_auto" in cfg:
            read = True
            if not cfg["channel_auto"] and cfg.get("channel") not in (None, ""):
                manual[uid] = safe_number(cfg["channel"])
    return manual, read


def eh_dfs_use(plan, manual, read):
    """Use DFS Channels: the owner's setting; never set, on only when a
    hand-set AP is already on a DFS channel (on until the settings are read)."""
    if plan["dfs_use"] is not None:
        return bool(plan["dfs_use"])
    return not read or any(eh_dfs_block(ch) for ch in manual.values())


def eh_dfs_block(channel):
    """The radar-watched 80 MHz block a 5 GHz channel is in (its first channel), or None."""
    n = safe_number(channel)
    if n is None or not (EH_DFS_CHANNELS[0] <= n <= EH_DFS_CHANNELS[1]):
        return None
    return max(b for b in EH_DFS_BLOCKS if b <= n)


def eh_block_words(block):
    return f"channels {block}-{block + 12}"


def eh_radar_hits(c, since):
    """Every radar hit since then, oldest first: the router's records, and
    the channel changes worked out as radar that no record of that AP covers."""
    rows = c.execute("SELECT * FROM unit_events WHERE at>=? AND band='5g' AND kind IN ('radar','channel') ORDER BY at", (since,)).fetchall()
    told = [r for r in rows if r["kind"] == "radar"]
    hits = []
    for r in told:
        d = json.loads(r["detail"] or "{}")
        hits.append({"at": r["at"], "uid": r["unit_id"], "name": r["unit_name"], "from": safe_number(r["before"]), "to": safe_number(r["after"]),
                     "radar_chan": d.get("radar_chan"), "radar_freq": d.get("radar_freq"), "sure": True})
    for r in rows:
        if r["kind"] == "channel" and json.loads(r["detail"] or "{}").get("radar") \
                and not any(t["unit_id"] == r["unit_id"] and abs(t["at"] - r["at"]) <= EH_RADAR_NEAR for t in told):
            hits.append({"at": r["at"], "uid": r["unit_id"], "name": r["unit_name"], "from": safe_number(r["before"]), "to": safe_number(r["after"]), "sure": False})
    for h in hits:
        h["block"] = eh_dfs_block(h.get("radar_chan") or h.get("from"))
    return sorted((h for h in hits if h["block"]), key=lambda h: h["at"])


def eh_radar_events(hits):
    """The hits put together: one event per radar, its APs, blocks and channels."""
    events = []
    for h in hits:
        if events and h["at"] - events[-1]["last"] <= EH_RADAR_EVENT_GAP:
            e = events[-1]
        else:
            e = {"at": h["at"], "last": h["at"], "hits": []}
            events.append(e)
        e["last"] = h["at"]
        e["hits"].append(h)
    for e in events:
        e["blocks"] = sorted({h["block"] for h in e["hits"]})
        e["aps"] = sorted({h["name"] or h["uid"] for h in e["hits"]}, key=natural_key)
    return events


def eh_radar_choices(c):
    return eh_meta(c, "radar_choices") or {"choices": [], "reminded": None}


def eh_radar_answered(store, event):
    """An answer the owner undid no longer counts (6 Dec 2026, D-1413: after
    Undo the popup never came back, so the hit couldn't be answered again).
    Undone: marked by Undo / Release, or an ended Continue or OK (only Undo
    ends those). An Avoid or Stop ended by the plan settings still counts."""
    undone = lambda x: x.get("undone") or (x.get("ended_at") and x["kind"] in ("continue", "noted"))
    return any(abs(x["event_at"] - event["at"]) <= EH_RADAR_EVENT_GAP and not undone(x) for x in store["choices"])


def eh_radar_advice(events, event):
    """The popup's advice (owner, 5 Dec 2026): hits on 2+ blocks, or 5 in
    all, in 30 days: Stop Using DFS Channels; 2+ on this event's block:
    Avoid This Block; otherwise Continue. Each event is one hit."""
    per_block = Counter(b for e in events for b in e["blocks"])
    if len(per_block) >= 2 or len(events) >= 5:
        return "stop", (f"radar on {len(per_block)} different blocks" if len(per_block) >= 2 else f"{len(events)} radar hits") + " in 30 days: radar isn't in one place, so DFS channels as a whole are unreliable here"
    if any(per_block[b] >= 2 for b in event["blocks"]):
        return "avoid", f"{max(per_block[b] for b in event['blocks'])} hits on {eh_block_words(event['blocks'][0])} in 30 days: that block is hit again and again"
    return "continue", "one hit in 30 days: radar now and then is normal on DFS channels, and the AP moves back by itself"


def eh_radar_state(c, now):
    """What the pages need: the popup to show (the oldest unanswered event),
    the daily reminder, the plan settings, and each block's hits."""
    store = eh_radar_choices(c)
    plan = eh_wifi_plan(c)
    manual, read = eh_manual_5g()
    dfs_use = eh_dfs_use(plan, manual, read)
    closed = set(plan["closed"])
    events = eh_radar_events(eh_radar_hits(c, now - EH_RADAR_DAYS * 86400))
    active = [x for x in store["choices"] if not x.get("ended_at")]
    avoided = [x for x in active if x["kind"] == "avoid"]
    stop = next((x for x in reversed(active) if x["kind"] == "stop"), None)
    radios_now = eh.get("radios_now") or {}
    # An event is the owner's to answer when a hand-set AP was hit or sits on
    # its block; otherwise (Automatic channels only) it is information.
    def by_hand(e):
        return any(h["uid"] in manual for h in e["hits"]) or any(
            eh_dfs_block(ch) in e["blocks"] or eh_dfs_block(((radios_now.get(uid) or {}).get("5g") or {}).get("channel")) in e["blocks"]
            for uid, ch in manual.items())
    prompt = None
    waiting = [e for e in events if not eh_radar_answered(store, e)]
    for e in waiting:
        info = not by_hand(e)
        if not info and not dfs_use:
            continue   # DFS channels aren't used for hand-set APs: nothing to choose
        advice, why = ("noted", "") if info else eh_radar_advice(events, e)
        prompt = {"event_at": e["at"], "aps": e["aps"], "blocks": e["blocks"], "waiting": len(waiting), "count_30d": len(events),
                  "hits": [{k: h.get(k) for k in ("at", "name", "from", "to", "radar_chan", "radar_freq", "sure")} for h in e["hits"]],
                  "advice": advice, "why": why, "info": info}
        break
    # Hand-set APs on a channel that isn't allowed now, for the reminder.
    off_plan = []
    for uid, r in radios_now.items():
        live = (r or {}).get("5g") or {}
        mine = [ch for ch in eh_5g_channels(live.get("channel"), live.get("width")) if ch in EH_DFS_20]
        if uid in manual and mine and (not dfs_use or closed.intersection(mine)):
            off_plan.append({"name": r.get("name") or uid, "channel": live["channel"], "why": "closed" if dfs_use else "off"})
    reminder = None
    if off_plan and store.get("reminded") != datetime.fromtimestamp(now).strftime("%Y-%m-%d"):
        reminder = {"aps": sorted(off_plan, key=lambda x: natural_key(x["name"]))}
    blocks = {}
    for e in events:
        for b in e["blocks"]:
            x = blocks.setdefault(str(b), {"count": 0, "last": None})
            x["count"] += 1
            x["last"] = {"at": e["at"], "aps": e["aps"]}
    return {"prompt": prompt, "reminder": reminder, "dfs_on": (state.get("wifi_settings") or {}).get("dfs_on"), "blocks": blocks,
            "plan": {"dfs_use": dfs_use, "dfs_set": plan["dfs_use"] is not None, "closed": plan["closed"], "width": plan["width"]},
            "avoided": [{"id": x["id"], "blocks": x["blocks"], "at": x["at"], "aps": x.get("aps") or []} for x in avoided],
            "stop": {"id": stop["id"], "at": stop["at"]} if stop else None}


def eh_wifi_plan_tidy(c, store, plan, now):
    """Keeps the radar choices in step with the plan settings and saves both:
    an Avoid whose block is open again has ended, as has a Stop once Use DFS
    Channels is on."""
    closed = set(plan["closed"])
    for x in store["choices"]:
        if x.get("ended_at"):
            continue
        if x["kind"] == "stop" and plan["dfs_use"] is not False:
            x["ended_at"] = now
        if x["kind"] == "avoid" and not any(b + 4 * i in closed for b in x.get("blocks") or [] for i in range(4)):
            x["ended_at"] = now
    eh_meta(c, "wifi_plan", plan)
    eh_meta(c, "radar_choices", store)
    eh_radar_publish(c, now)


def eh_radar_publish(c, now):
    summary = eh.get("summary")
    if isinstance(summary, dict):
        summary["radar"] = eh_radar_state(c, now)
        state["equipment_health"] = summary


@app.post("/api/radar/choose")
def api_radar_choose(payload: dict = Body(default={})):
    """The owner's answer to a radar popup: {event_at, choice}."""
    fields = Fields(payload)
    choice = fields.choice("choice", tuple(EH_RADAR_CHOICES))
    event_at = safe_number(payload.get("event_at"))
    if not choice or event_at is None:
        return {"ok": False, "error": "Pick one of the buttons"}
    now = time.time()
    with eh_lock, eh_db() as c:
        events = eh_radar_events(eh_radar_hits(c, now - EH_RADAR_DAYS * 86400))
        event = next((e for e in events if abs(e["at"] - event_at) <= EH_RADAR_EVENT_GAP), None)
        if not event:
            return {"ok": False, "error": "That radar hit is no longer in the last 30 days"}
        store = eh_radar_choices(c)
        if eh_radar_answered(store, event):
            return {"ok": True, "already": True}
        advice, why = eh_radar_advice(events, event)
        hit = event["hits"][0]
        store["choices"].append({"id": f"radar-{int(now)}", "kind": choice, "at": now, "event_at": event["at"], "blocks": event["blocks"],
                                 "aps": event["aps"], "from": hit.get("from"), "to": hit.get("to"), "radar_chan": hit.get("radar_chan"),
                                 "advice": advice, "count_30d": len(events)})
        # One state with the plan settings (D-1403): Avoid closes the block's
        # channels, Stop turns Use DFS Channels off.
        plan = eh_wifi_plan(c)
        if choice == "avoid":
            plan["closed"] = sorted(set(plan["closed"]) | {b + 4 * i for b in event["blocks"] for i in range(4)})
        if choice == "stop":
            plan["dfs_use"] = False
        eh_wifi_plan_tidy(c, store, plan, now)
    return {"ok": True}


@app.post("/api/radar/undo")
def api_radar_undo(payload: dict = Body(default={})):
    """Undo a radar choice from Decisions & Silences (Release for Avoid)."""
    rid = Fields(payload).text("id", 40)
    now = time.time()
    with eh_lock, eh_db() as c:
        store = eh_radar_choices(c)
        x = next((x for x in store["choices"] if x["id"] == rid and not x.get("ended_at")), None)
        if not x:
            return {"ok": False, "error": "Already undone"}
        x["ended_at"], x["undone"] = now, True
        plan = eh_wifi_plan(c)
        if x["kind"] == "avoid":   # released: its channels are allowed again, unless another Avoid holds them
            held = {b + 4 * i for o in store["choices"] if o["kind"] == "avoid" and not o.get("ended_at") for b in o.get("blocks") or [] for i in range(4)}
            plan["closed"] = sorted(ch for ch in plan["closed"] if ch in held or eh_dfs_block(ch) not in (x.get("blocks") or []))
        if x["kind"] == "stop":
            plan["dfs_use"] = True
        eh_wifi_plan_tidy(c, store, plan, now)
    return {"ok": True}


@app.post("/api/wifi-plan")
def api_wifi_plan(payload: dict = Body(default={})):
    """The owner's plan settings from Wi-Fi Radios, Recommendations: one of
    {dfs_use: bool}, {channels: [...], allowed: bool} (DFS channels) or
    {band, width} (the Planned Channel Width)."""
    now = time.time()
    with eh_lock, eh_db() as c:
        plan, store = eh_wifi_plan(c), eh_radar_choices(c)
        if isinstance(payload.get("dfs_use"), bool):
            plan["dfs_use"] = payload["dfs_use"]
        elif isinstance(payload.get("allowed"), bool) and isinstance(payload.get("channels"), list):
            channels = {int(n) for n in map(safe_number, payload["channels"]) if n in EH_DFS_20}
            if not channels:
                return {"ok": False, "error": "Those aren't DFS channels"}
            plan["closed"] = sorted(set(plan["closed"]) - channels if payload["allowed"] else set(plan["closed"]) | channels)
        elif payload.get("band") in EH_PLAN_WIDTHS and safe_number(payload.get("width")) in EH_PLAN_WIDTHS[payload["band"]]:
            plan["width"][payload["band"]] = int(safe_number(payload["width"]))
        else:
            return {"ok": False, "error": "Nothing to change"}
        eh_wifi_plan_tidy(c, store, plan, now)
    return {"ok": True}


@app.post("/api/radar/reminded")
def api_radar_reminded():
    """The daily reminder was seen: the next comes tomorrow, if still needed."""
    now = time.time()
    with eh_lock, eh_db() as c:
        store = eh_radar_choices(c)
        store["reminded"] = datetime.fromtimestamp(now).strftime("%Y-%m-%d")
        eh_meta(c, "radar_choices", store)
        eh_radar_publish(c, now)
    return {"ok": True}


def radar_choice_rows():
    """The radar choices as Decisions & Silences rows (kind radar)."""
    with eh_db() as c:
        store = eh_radar_choices(c)
    rows = []
    for x in store["choices"]:
        where = ", ".join(eh_block_words(b) for b in x.get("blocks") or []) or "5 GHz DFS"
        rows.append({"key": x["id"], "kind": "radar", "at": x["at"], "dir": "to", "intent": "radar",
                     "src": {"mac": "", "name": ", ".join(x.get("aps") or []) or "Access points"},
                     "dst": {"mac": "", "name": "All DFS channels" if x["kind"] == "stop" else where}, "port": "5 GHz",
                     "decision": EH_RADAR_CHOICES[x["kind"]] + (" (ended)" if x.get("ended_at") else ""), "choice": x["kind"],
                     "ended_at": x.get("ended_at"), "event_at": x["event_at"], "radar_chan": x.get("radar_chan"),
                     "from_chan": x.get("from"), "to_chan": x.get("to"), "advice": EH_RADAR_CHOICES.get(x.get("advice"), ""),
                     "count_30d": x.get("count_30d"), "covers": [], "flows": 0, "last_seen": x["event_at"]})
    return rows


def radar_digest(now):
    """For the daily digest: radar hits and choices of the last 24 hours, and what stands."""
    with eh_db() as c:
        hits = eh_radar_hits(c, now - 86400)
        store = eh_radar_choices(c)
    st = (state.get("equipment_health") or {}).get("radar") or {}
    return {"hits_24h": [{"ap": h["name"], "left_channel": h["from"], "went_to": h["to"], "radar_channel": h.get("radar_chan")} for h in hits],
            "owner_choices_24h": [{"choice": EH_RADAR_CHOICES[x["kind"]], "aps": x.get("aps"), "blocks": [eh_block_words(b) for b in x.get("blocks") or []]}
                                  for x in store["choices"] if x["at"] >= now - 86400],
            "owner_uses_dfs_channels_for_hand_set_aps": (st.get("plan") or {}).get("dfs_use"),
            "dfs_channels_the_owner_does_not_allow": (st.get("plan") or {}).get("closed") or [],
            "hand_set_aps_on_a_channel_not_allowed": [f"{x['name']} (channel {x['channel']})" for x in (st.get("reminder") or {}).get("aps") or []],
            "router_lets_automatic_channels_use_dfs": st.get("dfs_on"),
            "waiting_for_an_answer": bool(st.get("prompt"))}


def eh_event(c, uid, unit, kind, band, before, after, detail, now):
    c.execute("INSERT INTO unit_events (at, unit_id, unit_name, unit_type, kind, band, before, after, detail) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
              (now, uid, unit.get("name"), unit.get("type"), kind, band,
               None if before is None else str(before), None if after is None else str(after), json.dumps(detail or {})))


def eh_channel_pair(c, uid, band, since):
    """The two channels a radio moved between most since then ("37 ↔ 101"),
    when one pair makes up at least half of its moves."""
    pairs = Counter()
    for before, after in c.execute("SELECT before, after FROM unit_events WHERE unit_id=? AND band=? AND kind='channel' AND at>=?", (uid, band, since)):
        if before and after:
            pairs[tuple(sorted((before, after), key=lambda x: float(x)))] += 1
    if not pairs:
        return None
    (a, b), n = pairs.most_common(1)[0]
    return f"{a} ↔ {b}" if n >= 2 and n * 2 >= sum(pairs.values()) else None


def eh_air(band, channel, width):
    """The stretch of air a radio uses, in MHz (low, high), from its channel
    and width: 20 MHz channels 5 MHz apart; wider ones in fixed blocks (6 GHz
    from 5945 MHz; 5 GHz from 5170, and from 5735 for 149 and up)."""
    try:
        n, w = float(channel), float(width or 20)
    except (TypeError, ValueError):
        return None
    if band == "2g":
        f = 2407 + 5 * n
        return (f - w / 2, f + w / 2)
    f = (5950 if band == "6g" else 5000) + 5 * n
    base = 5945 if band == "6g" else (5735 if n >= 149 else 5170)
    low = base + (f - base) // w * w
    return (low, low + w)


def eh_share_air(band, a, b):
    x, y = eh_air(band, *a), eh_air(band, *b)
    return bool(x and y and x[0] < y[1] and y[0] < x[1])


def eh_radio_history(c, now):
    """Each access point's radio history for its popup: per band a summary
    and the latest events (7 days)."""
    since = now - EH_EVENTS_SHOWN
    began = eh_meta(c, "unit_events_since") or 0
    quiet = f"no changes since recording began {datetime.fromtimestamp(began).strftime('%d %b %H:%M')}" if began > since else "no changes in 7 days"
    radios_now = eh.get("radios_now") or {}
    out = {}
    rows = c.execute("SELECT * FROM unit_events WHERE at>=? AND kind IN ('channel','width','power','puncture','radar') ORDER BY at DESC", (since,)).fetchall()
    by_unit = {}
    for r in rows:
        by_unit.setdefault(r["unit_id"], []).append(r)
    for uid, now_radios in radios_now.items():
        events = by_unit.get(uid, [])
        bands = []
        # Radar hits, 7 days (D-1393): the router's records, and the channel
        # changes worked out as radar that no record covers.
        told = [r for r in events if r["kind"] == "radar"]
        radar = [{"at": r["at"], "from": safe_number(r["before"]), "to": safe_number(r["after"]), "sure": True,
                  **{k: v for k, v in json.loads(r["detail"] or "{}").items() if k in ("radar_chan", "radar_freq")}} for r in told]
        radar += [{"at": r["at"], "from": safe_number(r["before"]), "to": safe_number(r["after"]), "sure": False}
                  for r in events if r["kind"] == "channel" and json.loads(r["detail"] or "{}").get("radar")
                  and not any(abs(t["at"] - r["at"]) <= EH_RADAR_NEAR for t in told)]
        for band, label in EH_BANDS.items():
            live = now_radios.get(band)
            if not live:
                continue
            mine = [r for r in events if r["band"] == band and r["kind"] != "radar"]
            moves = [r for r in mine if r["kind"] == "channel"]
            day = [r for r in moves if r["at"] >= now - 86400]
            lines = []
            if not mine:
                lines.append(quiet)
            else:
                lines.append(f"{len(day)} channel change{'s' if len(day) != 1 else ''} in 24 h, {len(moves)} in 7 days")
                pair = eh_channel_pair(c, uid, band, since)
                if pair:
                    lines.append(f"mostly {pair}")
                if len(moves) >= 3:
                    hours = Counter(datetime.fromtimestamp(r["at"]).hour // 2 * 2 for r in moves)
                    h, n = hours.most_common(1)[0]
                    if n >= 2 and n * 3 >= len(moves):
                        lines.append(f"busiest {h:02d}:00-{h + 2:02d}:00 ({n} of {len(moves)})")
                pushed = sum(bool(json.loads(r["detail"] or "{}").get("pushed")) for r in moves)
                if moves:
                    # Only that a push came just before, not who moved it (owner, 23 Nov
                    # 2026: his own change in the app pushed settings to every AP).
                    lines.append("all right after a settings push" if pushed == len(moves)
                                 else "none after a settings push" if not pushed
                                 else f"{pushed} of {len(moves)} right after a settings push")
                if band == "5g" and radar:
                    last = max(radar, key=lambda h: h["at"])
                    where = f", last on channel {last['radar_chan']:g}" + (f" ({last['radar_freq']:g} MHz)" if last.get("radar_freq") else "") if last.get("radar_chan") else ""
                    lines.append(f"radar {len(radar)} time{'s' if len(radar) != 1 else ''} in 7 days{where}" if last["sure"]
                                 else f"radar, worked out, {len(radar)} time{'s' if len(radar) != 1 else ''} in 7 days")
            shares = sorted((radios_now[o]["name"] for o in radios_now if o != uid and radios_now[o].get(band)
                            and eh_share_air(band, (live["channel"], live["width"]), (radios_now[o][band]["channel"], radios_now[o][band]["width"]))), key=natural_key)
            bands.append({"band": band, "label": label, "channel": live["channel"], "width": live["width"], "power": live["power"],
                          "lines": lines, "shares": shares, "why": "radar" if band == "5g" and radar else EH_CHANNEL_WHY.get(band)})
        out[uid] = {"bands": bands, "radar": radar, "events": [{"at": r["at"], "band": r["band"], "kind": r["kind"], "before": r["before"], "after": r["after"],
                                                **eh_radio_event_detail(r)} for r in events[:10]], "total": len(events)}
    return out


EH_USE_BUSY_SINCE = 1795518753   # 24 Nov 2026 05:12 (D-989): a radio event saved from here holds the busy share; before, Firewalla's free share


def eh_radio_event_detail(r):
    """A saved radio event's details, its Channel Use as the busy share
    whenever it was saved (24 Nov 2026: events from before the turn-round
    showed the free share in the same column, 95% beside 5%)."""
    detail = json.loads(r["detail"] or "{}")
    use = safe_number(detail.get("use"))
    if use is not None and r["at"] < EH_USE_BUSY_SINCE:
        detail["use"] = round(max(0, min(100, 100 - use)))
    return detail


# ------------------------------------------------------------
# AP NEIGHBOURS (owner, 23 Nov 2026, Wi-Fi Radios page): which access points
# cover the same area, learned from clients roaming. A client seen on one AP
# and, within WIFI_ROAM_GAP, on another means the two overlap. Kept 7 days
# in the health database's meta ("wifi_roams": [[time, from AP, to AP]]),
# saved every 10 minutes; published as state["wifi_neighbours"].
# Since 5 Dec 2026 (D-1280) each roam also keeps the client's last signal on
# the AP it left and its first on the AP it joined, and both bands: [time,
# from, to, client, left at, joined at, from band, to band]. Per pair and
# band, where their coverage meets: roams at -60 dBm or stronger on both
# sides = heavy overlap; leaving and joining under -72 = a gap; leaving
# under -75 = hanging on. The signal is how each AP hears the client.
# ------------------------------------------------------------
WIFI_ROAM_HEAVY = -60
WIFI_ROAM_GAP_DBM = -72
WIFI_ROAM_HUNG = -75
WIFI_ROAM_SIGNAL_MIN = 5   # roams with signal on one pair and band before it is judged
WIFI_ROAM_GAP = 120
WIFI_ROAM_KEEP = 7 * 86400
WIFI_ROAM_MAX = 50000
wifi_roam = {"last": {}, "log": None, "since": None, "saved": 0}


def wifi_roams_note(stations, now):
    if wifi_roam["log"] is None:
        with eh_lock, eh_db() as c:
            wifi_roam["log"] = eh_meta(c, "wifi_roams") or []
            wifi_roam["since"] = eh_meta(c, "wifi_roams_since")
            if wifi_roam["since"] is None:
                wifi_roam["since"] = now
                eh_meta(c, "wifi_roams_since", now)
    last, log = wifi_roam["last"], wifi_roam["log"]
    for mac, st in stations.items():
        ap = st.get("ap_id")
        if not ap:
            continue
        was, rssi, band = last.get(mac), safe_number(st.get("rssi")), st.get("band")
        if was and was[0] != ap and now - was[1] <= WIFI_ROAM_GAP:
            # The client since 24 Nov 2026 (D-992); its signal on both sides since 5 Dec (D-1280).
            log.append([round(now), was[0], ap, str(mac).upper(), was[2] if len(was) > 2 else None, rssi,
                        was[3] if len(was) > 3 else None, band])
        last[mac] = [ap, now, rssi, band]
    if log and (log[0][0] < now - WIFI_ROAM_KEEP or len(log) > WIFI_ROAM_MAX):
        log[:] = [x for x in log if x[0] >= now - WIFI_ROAM_KEEP][-WIFI_ROAM_MAX:]
    if now - wifi_roam["saved"] >= 600:
        with eh_lock, eh_db() as c:
            eh_meta(c, "wifi_roams", log)
        wifi_roam["saved"] = now
    # Moving and fixed clients (owner, 24 Nov 2026, D-992): a phone, tablet
    # or laptop carried about shows which APs meet along the way; a fixed
    # client (camera, plug, Echo, TV) that flips between two APs sits where
    # both reach it about equally, the stronger sign of overlap, so its roams
    # weigh double in the plan. Roams logged before 24 Nov have no client:
    # in the total only, weight 1.
    moving = wifi_moving_macs()
    names = {str(d.get("mac") or "").upper(): d.get("name") for d in state.get("devices") or []}
    pairs = {}
    for x in log:
        k = "|".join(sorted((x[1], x[2])))
        p = pairs.setdefault(k, {"roams": 0, "moving": 0, "fixed": 0, "last": 0, "clients": Counter()})
        p["roams"] += 1
        p["last"] = max(p["last"], x[0])
        if len(x) > 3:
            p["moving" if x[3] in moving else "fixed"] += 1
            if x[3] not in moving:
                p["clients"][x[3]] += 1
    # Where each pair's coverage meets, per band (D-1280): same-band roams with signal on both sides.
    def median(v):
        v = sorted(v)
        return v[len(v) // 2] if len(v) % 2 else (v[len(v) // 2 - 1] + v[len(v) // 2]) / 2
    # Only the roams since the later of the two radios' last power change
    # (5 Dec 2026: seven days of roams from before a change said "overlap"
    # again after it, so the same radio was lowered 3 dB a day down to the
    # floor: the fault of D-1005, by another road).
    signal = {}
    for x in log:
        if len(x) > 7 and x[4] is not None and x[5] is not None and x[6] and x[6] == x[7]:
            k = "|".join(sorted((x[1], x[2])))
            changed = max(wifi_power_changed(f"{x[1]}|{x[6]}") or 0, wifi_power_changed(f"{x[2]}|{x[6]}") or 0)
            if x[0] < changed:
                continue
            b = signal.setdefault(k, {}).setdefault(x[6], {"left": [], "joined": [], "from": Counter(), "since": changed or None})
            b["left"].append(x[4])
            b["joined"].append(x[5])
            b["from"][x[1]] += 1
    for k, bands in signal.items():
        p = pairs.get(k)
        if not p:
            continue
        p["bands"] = {}
        for band, b in bands.items():
            n, left, joined = len(b["left"]), median(b["left"]), median(b["joined"])
            hung = sum(1 for v in b["left"] if v < WIFI_ROAM_HUNG)
            verdict = ("few" if n < WIFI_ROAM_SIGNAL_MIN else "overlap" if left >= WIFI_ROAM_HEAVY and joined >= WIFI_ROAM_HEAVY
                       else "gap" if left < WIFI_ROAM_GAP_DBM and joined < WIFI_ROAM_GAP_DBM else "normal")
            p["bands"][band] = {"roams": n, "left": round(left, 1), "joined": round(joined, 1), "hung": hung, "verdict": verdict,
                                "from": dict(b["from"]), "since": b["since"]}
    for p in pairs.values():
        p["weight"] = p["roams"] + p["fixed"]
        p["flippers"] = [{"mac": m, "name": names.get(m) or m, "roams": n} for m, n in p.pop("clients").most_common(3) if n >= WIFI_FLIP_MIN]
    state["wifi_neighbours"] = {"since": wifi_roam["since"], "split_since": wifi_roam_split_since(log), "roams": len(log), "pairs": pairs}


# ------------------------------------------------------------
# A DAY OF SIGNAL PER RADIO (owner, 24 Nov 2026, D-1005): the Wi-Fi Radios
# power advice judged on the last 24 hours, not one moment (it proposed 3 dB
# less on every look: AP7 Sm Shop 18, 15, then 12). Per AP and band, each
# hour's weakest client signal and the clients seen; and when the radio's TX
# power last changed (the advice waits 24 h after). Kept 48 hours in the
# health database's meta ("wifi_signal"), saved every 10 minutes; published
# as state["wifi_power"]: "ap|band" -> {weakest, clients, hours, changed_at,
# weakest_fixed, clients_fixed}. The fixed clients' weakest is kept apart
# (24 Nov 2026): a phone carried out of range is the day's weakest signal on
# almost every radio, and it held the power up everywhere.
# ------------------------------------------------------------
WIFI_SIGNAL_KEEP = 48 * 3600
WIFI_POWER_HOLD = 60   # seconds a new TX power must hold before it counts as a change (D-1345)
wifi_signal = {"data": None, "saved": 0, "moving": set(), "moving_at": 0}


def wifi_power_changed(key):
    """When this radio's ("ap|band") TX power last changed; None when it
    hasn't since the dashboard first saw it."""
    return (((wifi_signal["data"] or {}).get("power") or {}).get(key) or {}).get("changed_at")


def wifi_power_held(ap, band):
    """The TX power this radio runs at: the last one that held a minute
    (5 Dec 2026, D-1345: a radio can report another power for one reading
    and be back within seconds; that is no change of setting). The live
    reading until the radio's power is first recorded."""
    held = (((wifi_signal["data"] or {}).get("power") or {}).get(f"{ap}|{band}") or {}).get("power")
    if held is None:
        held = ((((state.get("access_points") or {}).get(ap) or {}).get("radios_live") or {}).get(band) or {}).get("tx_power")
    return safe_number(held)


def wifi_signal_note(stations, now):
    if wifi_signal["data"] is None:
        with eh_lock, eh_db() as c:
            wifi_signal["data"] = eh_meta(c, "wifi_signal") or {"hours": {}, "power": {}, "since": now}
    d = wifi_signal["data"]
    if now - wifi_signal["moving_at"] >= 60:   # who counts as moving: read once a minute
        wifi_signal["moving"], wifi_signal["moving_at"] = wifi_moving_macs(), now
    moving = wifi_signal["moving"]
    hour = str(int(now // 3600 * 3600))
    bucket = d["hours"].setdefault(hour, {})
    for mac, st in stations.items():
        ap, band, rssi = st.get("ap_id"), st.get("band"), safe_number(st.get("rssi"))
        if not ap or not band or rssi is None:
            continue
        slot = bucket.setdefault(f"{ap}|{band}", {"min": rssi, "macs": []})
        slot["min"] = min(slot["min"], rssi)
        if str(mac).upper() not in moving:
            slot["min_fixed"] = min(slot.get("min_fixed", rssi), rssi)
        if mac not in slot["macs"]:
            slot["macs"].append(mac)
    for h in [h for h in d["hours"] if int(h) < now - WIFI_SIGNAL_KEEP]:
        del d["hours"][h]
    # Power changes: each radio's live TX power against the last one seen.
    # A new power counts once it has held WIFI_POWER_HOLD seconds (5 Dec 2026,
    # D-1345: a one-reading blip started 24 hours of settling for nothing);
    # the change is then dated from when the new power was first seen.
    for uid, a in (state.get("access_points") or {}).items():
        for band, r in (a.get("radios_live") or {}).items():
            p = (r or {}).get("tx_power")
            if p is None:
                continue
            key, was = f"{uid}|{band}", d["power"].get(f"{uid}|{band}")
            if not was:
                d["power"][key] = {"power": p, "changed_at": None}
            elif was.get("power") == p:
                was.pop("trying", None)
            elif (was.get("trying") or {}).get("power") != p:
                was["trying"] = {"power": p, "since": now}
            elif now - was["trying"]["since"] >= WIFI_POWER_HOLD:
                d["power"][key] = {"power": p, "changed_at": was["trying"]["since"]}
    if now - wifi_signal["saved"] >= 600:
        with eh_lock, eh_db() as c:
            eh_meta(c, "wifi_signal", d)
        wifi_signal["saved"] = now
    out = {}
    for h, slots in d["hours"].items():
        if int(h) < now - 86400:
            continue
        for key, slot in slots.items():
            o = out.setdefault(key, {"weakest": slot["min"], "macs": set(), "hours": 0, "fixed": None})
            o["weakest"] = min(o["weakest"], slot["min"])
            o["macs"].update(slot["macs"])
            o["hours"] += 1
            if slot.get("min_fixed") is not None:   # hours saved before 24 Nov 2026 have none
                o["fixed"] = slot["min_fixed"] if o["fixed"] is None else min(o["fixed"], slot["min_fixed"])
    # The hours of the last 24 that hold readings (5 Dec 2026, D-1377), not
    # the time since the first reading ever: after a long stop that said
    # "24 hours" at once.
    covered = sum(1 for h in d["hours"] if int(h) >= now - 86400)
    state["wifi_power"] = {"covered_hours": covered, "radios": {
        key: {"weakest": o["weakest"], "clients": len(o["macs"]), "hours": o["hours"],
              "weakest_fixed": o["fixed"], "clients_fixed": sum(1 for m in o["macs"] if str(m).upper() not in moving),
              "changed_at": (d["power"].get(key) or {}).get("changed_at")} for key, o in out.items()},
        "changed": {key: v.get("changed_at") for key, v in d["power"].items() if v.get("changed_at")}}


# ------------------------------------------------------------
# OWN AIR AND OUTSIDE AIR (owner, 6 Dec 2026, D-1416): how much of a radio's
# busy air is its own traffic. The APs report one busy figure per band
# (channelUtilization, the free share) and, per radio interface, running
# totals of bytes sent and received (txBytes / rxBytes); the AP's own split
# of its busy time is behind a debug switch on the AP (router searched 6 Dec
# 2026). Own air = each minute's bytes over the rate they moved at: the
# radio's clients' link rates (the AP's rate to a client for bytes sent,
# the client's rate to the AP for bytes received), weighted by the traffic
# each moved, at RADIO_AIR_EFFICIENCY of the link rate (headers,
# acknowledgements, waits). Outside = busy minus own, never under 0.
# Beacons and resends aren't in the bytes, so own reads a little low and
# outside a little high. The APs send a fresh report every few minutes,
# so a reading is taken at each new report and timed by the AP's own
# report clock (ts). Figures over the last hour; each hour's
# totals kept 7 days (meta "radio_air") for the quiet-hours check: in an
# hour your own traffic took under RADIO_AIR_QUIET % of the air, busy was
# outside air alone. No extra reads: the bytes come in the AP status the
# dashboard already reads.
# ------------------------------------------------------------
RADIO_AIR_EFFICIENCY = 0.6
RADIO_AIR_WINDOW = 3600
RADIO_AIR_QUIET = 2.0
RADIO_AIR_KEEP = 7 * 86400
RADIO_AIR_RATE = {"2g": 50.0, "5g": 300.0, "6g": 600.0}   # Mbps, for a radio with no clients to read a rate from
radio_air = {"last": {}, "window": {}, "data": None, "saved": 0, "reports": 0}
radio_air_lock = threading.Lock()


def radio_air_note(ap_data, stations, now):
    try:
        radio_air_take(ap_data, stations, now)
        state["radio_air_status"] = {"ok": True, "reports": radio_air["reports"], "at": round(now)}
    except Exception as exc:
        # Shown in the status answer (the container log is out of reach).
        state["radio_air_status"] = {"ok": False, "error": f"{type(exc).__name__}: {exc}"[:300], "at": round(now)}
        raise


def radio_air_take(ap_data, stations, now):
    with radio_air_lock:
        if radio_air["data"] is None:
            with eh_lock, eh_db() as c:
                radio_air["data"] = eh_meta(c, "radio_air") or {"hours": {}}
        d = radio_air["data"]
        # Each radio's clients' link rates, weighted by the traffic each moved
        # (a harmonic mean: airtime is bytes over rate, client by client).
        rates = {}
        for st in (stations or {}).values():
            r = rates.setdefault(f"{st.get('ap_id')}|{st.get('band')}", {"tx": [0.0, 0.0], "rx": [0.0, 0.0]})
            for way, rate, moved in (("tx", st.get("tx_rate"), st.get("traffic_rx_mbps")), ("rx", st.get("rx_rate"), st.get("traffic_tx_mbps"))):
                rate = safe_number(rate)
                if rate and rate > 0:
                    w = (safe_number(moved) or 0) + 0.01
                    r[way][0] += w
                    r[way][1] += w / rate
        hour = str(int(now // 3600 * 3600))
        out = {}
        for uid, ap in (ap_data or {}).items():
            if not isinstance(ap, dict):
                continue
            free = ap.get("channelUtilization") or {}
            report = safe_number(ap.get("ts")) or safe_number(ap.get("checkedIn"))
            sums = {}
            for radio in (ap.get("aps") or {}).values():
                if isinstance(radio, dict) and radio.get("band") in ("2g", "5g", "6g"):
                    s = sums.setdefault(radio["band"], [0.0, 0.0])
                    s[0] += safe_number(radio.get("txBytes")) or 0
                    s[1] += safe_number(radio.get("rxBytes")) or 0
            for band, (tx, rx) in sums.items():
                key = f"{uid}|{band}"
                f = safe_number(free.get(band))
                prev = radio_air["last"].get(key)
                if report is None or (prev is not None and prev[0] == report):
                    continue   # no new report from this AP yet
                radio_air["last"][key] = (report, tx, rx)
                radio_air["reports"] += 1
                if f is None or prev is None:
                    continue
                secs = report - prev[0]
                # A restarted AP (counters back to 0) or a gap starts afresh.
                if tx < prev[1] or rx < prev[2] or secs <= 0 or secs > 3600:
                    continue
                busy = max(0.0, min(100.0, 100.0 - f))
                rt = rates.get(key) or {}
                rate = lambda way: (rt[way][0] / rt[way][1]) if rt.get(way) and rt[way][1] > 0 else RADIO_AIR_RATE[band]
                air = ((tx - prev[1]) * 8 / (rate("tx") * 1e6) + (rx - prev[2]) * 8 / (rate("rx") * 1e6)) / RADIO_AIR_EFFICIENCY
                air = min(air, secs * busy / 100.0)
                win = radio_air["window"].setdefault(key, [])
                win.append((now, secs, air, busy * secs))
                while win and win[0][0] < now - RADIO_AIR_WINDOW:
                    win.pop(0)
                h = d["hours"].setdefault(hour, {}).setdefault(key, [0.0, 0.0, 0.0])
                h[0] += secs
                h[1] += air
                h[2] += busy * secs
        for h in [h for h in d["hours"] if int(h) < now - RADIO_AIR_KEEP]:
            del d["hours"][h]
        for key, win in radio_air["window"].items():
            secs = sum(x[1] for x in win)
            if secs < 300:
                continue
            busy, own = sum(x[3] for x in win) / secs, 100.0 * sum(x[2] for x in win) / secs
            # Quiet hours (at least half an hour read, own traffic under 2%):
            # the middle busy of those hours is outside air measured directly.
            quiet = sorted(v[2] / v[0] for hr, by in d["hours"].items() for k, v in by.items()
                           if k == key and v[0] >= 1800 and 100.0 * v[1] / v[0] < RADIO_AIR_QUIET)
            # The last 24 hours (the plan reads this: steadier than 15 minutes).
            day = [v for hr, by in d["hours"].items() if int(hr) >= now - 86400 for k, v in by.items() if k == key]
            day_s = sum(v[0] for v in day)
            day_out = round(max(0.0, (sum(v[2] for v in day) - 100.0 * sum(v[1] for v in day)) / day_s), 1) if day_s >= 3600 else None
            out[key] = {"busy": round(busy, 1), "own": round(own, 1), "outside": round(max(0.0, busy - own), 1),
                        "outside_24h": day_out, "hours_24h": round(day_s / 3600, 1),
                        "quiet_outside": round(quiet[len(quiet) // 2], 1) if quiet else None, "quiet_hours": len(quiet)}
        state["radio_air"] = out
        if now - radio_air["saved"] >= 600:
            with eh_lock, eh_db() as c:
                eh_meta(c, "radio_air", d)
            radio_air["saved"] = now


# ------------------------------------------------------------
# WI-FI CLIENTS BY RADIO (owner, 5 Dec 2026, D-1279): every Wi-Fi client,
# fixed and moving, on the radio ("ap|band") it is on, once a minute: an
# hour's minutes, RSSI (sum and weakest) and SNR (sum), and the link rates
# while data moves that way (a held rate of an idle client says nothing):
# down = the AP's rate to the client (txRate, the client's download), up =
# the client's rate to the AP. 7 days, in the health database's meta
# ("wifi_clients"), saved every 10 minutes.
# The signal the APs report is how the AP hears the client (uplink: SNR is
# RSSI over the AP's own noise floor); how well the client hears the AP
# shows only in the AP's rate to it. The power advice reads both
# (state["wifi_clients"]: each radio's clients over the last 24 hours, with
# each client's best down rate in the 7 days on that radio).
# ------------------------------------------------------------
WIFI_CLIENTS_KEEP = 7 * 86400
WIFI_CLIENTS_EVERY = 60
WIFI_CLIENTS_ACTIVE_MBPS = 0.05   # data moving that way: its link rate is current
WIFI_SETTING_KEEP = 90 * 86400   # a power setting's readings kept this long after its last use (D-1300)
wifi_clients = {"data": None, "sampled": 0, "saved": 0, "published": 0, "walks_published": 0}
wifi_clients_lock = threading.Lock()


def wifi_clients_note(stations, now):
    last = wifi_clients["sampled"]
    if now - last < WIFI_CLIENTS_EVERY:
        return
    # One sample per minute of real time (5 Dec 2026, D-1380): the next minute
    # is counted from when this one was due, not from the pass that took it
    # (a pass comes some seconds late, the clock restarted there, and the
    # "minutes" and "hours" ran 5 to 25% short: "24 hours" took about 26).
    # After a gap the clock starts afresh, so a stop counts as nothing.
    wifi_clients["sampled"] = last + WIFI_CLIENTS_EVERY if now - last < 2 * WIFI_CLIENTS_EVERY else now
    with wifi_clients_lock:
        if wifi_clients["data"] is None:
            with eh_lock, eh_db() as c:
                wifi_clients["data"] = eh_meta(c, "wifi_clients") or {"hours": {}, "since": now}
        d = wifi_clients["data"]
        gear = {str(m).upper() for m in state.get("access_points") or {}}
        hour = str(int(now // 3600 * 3600))
        bucket = d["hours"].setdefault(hour, {})
        # Every radio's power period (owner, 5 Dec 2026, D-1300), clients or
        # not: when each power started and ended, and its minutes.
        for ap_id, a in (state.get("access_points") or {}).items():
            for band_ in (a.get("radios_live") or {}):
                pw = wifi_power_held(ap_id, band_)
                if pw is None:
                    continue
                powers = d.setdefault("by_power", {}).setdefault(f"{ap_id}|{band_}", {})
                latest = max(powers, key=lambda p_: powers[p_].get("last", 0), default=None)
                at = powers.setdefault(f"{pw:g}", {"since": round(now), "last": round(now), "samples": 0, "clients": {}})
                # Each period on its own (5 Dec 2026, D-1379): [start, end,
                # minutes]. A power used again after another starts a new
                # period; "since" to "last" alone read as one long period over
                # the days between. A setting recorded before this was kept
                # starts with its one period so far. The newest 50 are kept.
                periods = at.setdefault("periods", [[at["since"], at["last"], at["samples"]]])
                if latest != f"{pw:g}" and periods[-1][2]:
                    periods.append([round(now), round(now), 0])
                    del periods[:-50]
                at["samples"] += 1
                at["last"] = periods[-1][1] = round(now)
                periods[-1][2] += 1
        for mac, st in stations.items():
            mac = str(mac).upper()
            ap, band, rssi, snr = st.get("ap_id"), st.get("band"), safe_number(st.get("rssi")), safe_number(st.get("snr"))
            if mac in gear or not ap or not band or rssi is None:
                continue
            # [minutes, rssi sum, weakest rssi, snr sum, snr minutes, down minutes, down sum, up minutes, up sum]
            slot = bucket.setdefault(mac, {}).setdefault(f"{ap}|{band}", [0, 0.0, rssi, 0.0, 0, 0, 0.0, 0, 0.0])
            slot[0] += 1
            slot[1] += rssi
            slot[2] = min(slot[2], rssi)
            if snr is not None:
                slot[3] += snr
                slot[4] += 1
            down, up = safe_number(st.get("tx_rate")), safe_number(st.get("rx_rate"))
            if down and (safe_number(st.get("traffic_rx_mbps")) or 0) >= WIFI_CLIENTS_ACTIVE_MBPS:
                slot[5] += 1
                slot[6] += down
            if up and (safe_number(st.get("traffic_tx_mbps")) or 0) >= WIFI_CLIENTS_ACTIVE_MBPS:
                slot[7] += 1
                slot[8] += up
            # By power setting (owner, 5 Dec 2026, D-1300): the same readings
            # per radio and TX power, from 5 Dec 2026 on, so a setting tried
            # before is remembered and the advice doesn't swing back to one
            # that did no better. [minutes, rssi sum, snr sum, snr minutes,
            # down minutes, down sum]
            pw = wifi_power_held(ap, band)
            if pw is not None:
                rk = f"{ap}|{band}"
                at = d.setdefault("by_power", {}).setdefault(rk, {}).setdefault(f"{pw:g}", {"since": round(now), "last": round(now), "samples": 0, "clients": {}})
                cl = at["clients"].setdefault(mac, [0, 0.0, 0.0, 0, 0, 0.0])
                cl[0] += 1
                cl[1] += rssi
                if snr is not None:
                    cl[2] += snr
                    cl[3] += 1
                if down and (safe_number(st.get("traffic_rx_mbps")) or 0) >= WIFI_CLIENTS_ACTIVE_MBPS:
                    cl[4] += 1
                    cl[5] += down
            # Its roaming help (D-1299), kept with when it was last seen.
            if st.get("roam_k") is not None or st.get("roam_v") is not None:
                d.setdefault("roaming", {})[mac] = {"k": st.get("roam_k"), "k_reports": st.get("roam_k_reports") or [], "v": st.get("roam_v"), "seen": round(now)}
        for h in [h for h in d["hours"] if int(h) < now - WIFI_CLIENTS_KEEP]:
            del d["hours"][h]
        for m in [m for m, r in (d.get("roaming") or {}).items() if r.get("seen", 0) < now - WIFI_CLIENTS_KEEP]:
            del d["roaming"][m]
        for rk, powers in (d.get("by_power") or {}).items():
            for p_ in [p_ for p_, at in powers.items() if at.get("last", 0) < now - WIFI_SETTING_KEEP]:
                del powers[p_]
        if now - wifi_clients["saved"] >= 600:
            with eh_lock, eh_db() as c:
                eh_meta(c, "wifi_clients", d)
            wifi_clients["saved"] = now
        if now - wifi_clients["published"] >= 300:
            wifi_clients["published"] = now
            state["wifi_clients"] = wifi_clients_summary(d, now)
        # Site walks follow channel and power changes (D-1283); never before
        # the access points are read, or no reading would match an AP.
        if now - wifi_clients["walks_published"] >= 300 and state.get("access_points"):
            wifi_clients["walks_published"] = now
            try:
                with site_walks_lock:   # as the upload and delete do (D-1346)
                    site_walks_publish()
            except Exception as exc:
                print("Site walk summary error:", exc)


def wifi_clients_summary(d, now):
    """Each radio's clients over the last 24 hours: minutes seen, typical
    and weakest signal, typical SNR, typical down and up rate while data
    moved (with how many minutes that was), and the client's best hourly
    down rate on that radio in the 7 days. "moving": a phone, tablet or
    laptop (wifi_moving_macs)."""
    moving = wifi_moving_macs()
    day, best, radios = now - 86400, {}, {}
    for h, macs in d["hours"].items():
        recent = int(h) >= day
        for mac, keys in macs.items():
            for key, v in keys.items():
                if v[5] >= 3:   # an hour's typical down rate, from 3 minutes or more of data
                    b = best.setdefault((key, mac), 0)
                    best[(key, mac)] = max(b, v[6] / v[5])
                if not recent:
                    continue
                o = radios.setdefault(key, {}).setdefault(mac, [0, 0.0, v[2], 0.0, 0, 0, 0.0, 0, 0.0])
                for i in (0, 1, 3, 4, 5, 6, 7, 8):
                    o[i] += v[i]
                o[2] = min(o[2], v[2])
    # Pulled clients (D-1280): a fixed client that spent most of the 7 days
    # on one radio while another radio on the same band, which it also used
    # for an hour or more, heard it 6 dB or more better. Same client, same
    # transmitter: the better AP is nearer, so the one it stays on draws it
    # by being louder (a "client magnet").
    week = {}
    for h, macs in d["hours"].items():
        for mac, keys in macs.items():
            for key, v in keys.items():
                o = week.setdefault(mac, {}).setdefault(key, [0, 0.0])
                o[0] += v[0]
                o[1] += v[1]
    def pulled_by(mine):
        """{radio: [minutes, signal sum]} of one client on one band -> (the
        radio that holds it, the figures), or None when no radio pulls it."""
        if len(mine) < 2:
            return None
        on = max(mine, key=lambda k: mine[k][0])
        here = mine[on][1] / mine[on][0]
        k2, v2 = max(((k, v) for k, v in mine.items() if k != on), key=lambda kv: kv[1][1] / kv[1][0])
        better = v2[1] / v2[0]
        if better - here >= 6 and mine[on][0] >= 2 * v2[0]:
            return on, {"rssi": round(here, 1), "minutes": mine[on][0], "better": k2.split("|")[0], "better_rssi": round(better, 1), "better_minutes": v2[0]}
        return None

    pulled, border = {}, {}
    for mac, keys in week.items():
        if mac in moving:
            continue
        for band in {k.split("|")[1] for k in keys}:
            mine = {k: v for k, v in keys.items() if k.endswith("|" + band) and v[0] >= 60}
            if len(mine) < 2:
                continue
            # Border clients (owner, 5 Dec 2026, D-1290): an hour or more on
            # two APs in 7 days, heard within SITE_WALK_BORDER dB on both. It
            # sits between them; no AP's power is set for it.
            avg = {k: v[1] / v[0] for k, v in mine.items()}
            for k in mine:
                if any(abs(avg[k] - avg[o]) < SITE_WALK_BORDER for o in mine if o != k):
                    border.setdefault(k, []).append(mac)
            found = pulled_by(mine)
            # The radio holding it changed power since: judged on the whole
            # hours after that only (5 Dec 2026). How the AP hears a client
            # doesn't move with the AP's power, so the days before the change
            # said "pulled" again after it and the radio went down 3 dB a day.
            changed = wifi_power_changed(found[0]) if found else None
            if changed:
                start = (int(changed // 3600) + 1) * 3600
                after = {}
                for h, macs in d["hours"].items():
                    for key, v in (macs.get(mac) or {}).items() if int(h) >= start else ():
                        if key.endswith("|" + band):
                            o = after.setdefault(key, [0, 0.0])
                            o[0] += v[0]
                            o[1] += v[1]
                again = pulled_by({k: v for k, v in after.items() if v[0] >= 60})
                found = (again[0], {**again[1], "since": start}) if again and again[0] == found[0] else None
            if found:
                pulled.setdefault(found[0], []).append({"mac": mac, **found[1]})
    out = {}
    for key, macs in radios.items():
        out[key] = [{"mac": mac, "minutes": o[0], "rssi": round(o[1] / o[0], 1), "weakest": o[2],
                     "snr": round(o[3] / o[4], 1) if o[4] else None,
                     "down": round(o[6] / o[5], 1) if o[5] else None, "down_minutes": o[5],
                     "up": round(o[8] / o[7], 1) if o[7] else None, "up_minutes": o[7],
                     "down_best": round(best[(key, mac)], 1) if best.get((key, mac)) else None,
                     "moving": mac in moving}
                    for mac, o in macs.items() if o[0]]
    # "covered_hours": the hours of the last 24 that hold a sample (5 Dec 2026,
    # D-1377). It was the time since the first sample ever, so after a long
    # stop of the dashboard the power advice came through on a few hours.
    return {"since": d.get("since"), "covered_hours": sum(1 for h in d["hours"] if int(h) >= day), "radios": out, "pulled": pulled, "border": border,
            "roaming": {m: {"k": r.get("k"), "v": r.get("v")} for m, r in (d.get("roaming") or {}).items()},
            "settings": wifi_settings_summary(d)}


def wifi_settings_summary(d):
    """Each radio's power settings so far (D-1300): when, how many hours of
    readings, how many clients, and against the power it runs at now the
    same clients' download rate (median of each client's ratio; clients with
    30 or more minutes of data moving at both) and SNR. "periods" (D-1379):
    each time the power was in use, with its own start, end and hours;
    "since", "last" and "hours" stay the first start, the last end and the
    hours of all its periods together."""
    aps = state.get("access_points") or {}
    out = {}
    for rk, powers in (d.get("by_power") or {}).items():
        ap, band = rk.split("|", 1)
        now_p = wifi_power_held(ap, band)
        now_k = None if now_p is None else f"{now_p:g}"
        cur = (powers.get(now_k) or {}).get("clients") or {}
        o = {"now": now_k, "powers": {}}
        for p_, at in powers.items():
            cl = at.get("clients") or {}
            e = {"since": at.get("since"), "last": at.get("last"), "hours": round(at.get("samples", 0) * WIFI_CLIENTS_EVERY / 3600, 1), "clients": len(cl),
                 "periods": [{"since": s, "last": l, "hours": round(n * WIFI_CLIENTS_EVERY / 3600, 1)}
                             for s, l, n in at.get("periods") or [[at.get("since"), at.get("last"), at.get("samples", 0)]]]}
            if p_ != now_k and cur:
                ratios, snrs = [], []
                for mac, v in cl.items():
                    w = cur.get(mac)
                    if not w:
                        continue
                    if v[4] >= 30 and w[4] >= 30:
                        ratios.append((v[5] / v[4]) / max(w[5] / w[4], 0.1))
                    if v[3] >= 30 and w[3] >= 30:
                        snrs.append(v[2] / v[3] - w[2] / w[3])
                if ratios:
                    ratios.sort()
                    e["down_vs_now"] = round(ratios[len(ratios) // 2], 2)
                    e["down_clients"] = len(ratios)
                if snrs:
                    snrs.sort()
                    e["snr_vs_now"] = round(snrs[len(snrs) // 2], 1)
            o["powers"][p_] = e
        out[rk] = o
    return out


# ------------------------------------------------------------
# SITE WALKS (owner, 5 Dec 2026, D-1283): readings from a phone's Wi-Fi
# scanner (NetLens, exported as interactive HTML: the one export that says
# where each reading was taken, D-1411) walked through the house. The access
# points only say how they hear their own clients; a walk adds the other
# two views: how a client hears each of your APs (downlink), how many of
# them it hears at once, and your neighbours' networks per channel.
# Each scan of the phone is one spot (a moment, SITE_WALK_MOMENT seconds);
# overlap is counted over the whole walk, coverage is drawn where it was
# read (the Coverage Map).
# Kept in the health database's meta ("site_walks"), at most
# SITE_WALK_MAX_WALKS walks of SITE_WALK_MAX_ROWS readings each; published
# as state["site_walk"]. A band's results from a walk go stale once any of
# your APs on it changes channel, or its power changes after the walk.
# Since D-1286 an older walk keeps counting (power changes allowed for).
# ------------------------------------------------------------
SITE_WALK_MAX_ROWS = 20000
SITE_WALK_MAX_WALKS = 12
SITE_WALK_MOMENT = 5
SITE_WALK_STRONG = -67
SITE_WALK_APART = 20   # dB: two of your APs on one channel should be this far apart where either serves (D-1291)
SITE_WALK_BESIDE = 10   # dB: two of your APs on 5 GHz blocks side by side should be this far apart (D-1294)
SITE_WALK_UNHEARD = -92   # dBm: an AP the phone didn't hear at a spot (D-1291)
SITE_WALK_FILL = 180   # seconds: an AP heard this close both before and after a moment was there in between (D-1391; a phone can go two minutes between scans of a channel)
SITE_WALK_BORDER = 3   # dB: closer than this, a spot or client sits between two APs (D-1290)
SITE_WALK_WEAK = -75
SITE_WALK_GAP_LOG = 200   # band-gap entries kept (D-1297)
SITE_WALK_DATA = re.compile(r'<script id="nl-d" type="application/json">(.*?)</script>', re.S)
site_walks = {"walks": None}
site_walks_lock = threading.Lock()


def site_walks_load():
    if site_walks["walks"] is None:
        with eh_lock, eh_db() as c:
            site_walks["walks"] = eh_meta(c, "site_walks") or []
    return site_walks["walks"]


def site_walk_parse(text):
    """NetLens interactive HTML -> (readings, plan, picture): readings
    [[time, bssid, band, channel, width, rssi, network, vendor, floor, x, y]]
    (owner, 6 Dec 2026, D-1411); plan and picture only for a floor-plan
    scan (D-1427, below), else None. The page
    carries its data as JSON: "rad" lists the radios heard (b = BSSID,
    s = network, f = frequency in MHz) and "sm" the readings, 16 bytes each:
    x and y in metres from where the walk began (the phone's own estimate),
    signal in dBm, band, radio. The export has no time per reading: the
    readings come scan by scan (a new scan starts when a radio comes round
    again), and each scan is one moment after the walk's start. It names
    no channel width, vendor or floor either (None, "", "")."""
    bad = ValueError("This isn't a NetLens interactive HTML export (Heatmap >> Report >> Interactive HTML).")
    m = SITE_WALK_DATA.search(text)
    if not m:
        raise bad
    try:
        d = json.loads(m.group(1))
        radios = {int(r["i"]): r for r in d["rad"]}
        # A walk carries its readings in "sm" (base64); in a floor-plan scan
        # "sm" is a display switch (true/false) and the readings are "rs".
        raw = base64.b64decode(d["sm"]) if isinstance(d.get("sm"), str) else None
        if raw is None and not isinstance(d.get("rs"), list):
            raise bad
    except (ValueError, KeyError, TypeError):
        raise bad
    try:
        start = datetime.strptime(str((d.get("mt") or {}).get("d")), "%Y-%m-%d %H:%M").timestamp()
    except ValueError:
        start = time.time()
    start = int(start // SITE_WALK_MOMENT * SITE_WALK_MOMENT)
    out = []

    def add(t, ri, rssi, x, y):
        r = radios.get(ri) or {}
        bssid, f = str(r.get("b") or "").upper(), safe_number(r.get("f"))
        if not f or not re.fullmatch(r"[0-9A-F]{2}(:[0-9A-F]{2}){5}", bssid) or not (math.isfinite(x) and math.isfinite(y)):
            return
        band = "2g" if f < 3000 else "5g" if f < 5925 else "6g"
        ch = 14 if f == 2484 else int(f - {"2g": 2407, "5g": 5000, "6g": 5950}[band]) // 5
        out.append([t, bssid, band, ch, None, int(rssi), str(r.get("s") or "").strip()[:64], "", "", round(x, 2), round(y, 2)])

    if raw is None:
        plan, picture = site_walk_parse_plan(d, start, add)
    else:
        plan = picture = None
        scan, seen = 0, set()
        for k in range(min(len(raw) // 16, SITE_WALK_MAX_ROWS)):
            x, y, rssi, _, ri = struct.unpack_from("<ffhHI", raw, k * 16)
            if ri in seen:
                scan, seen = scan + 1, set()
            seen.add(ri)
            add(start + scan * SITE_WALK_MOMENT, ri, rssi, x, y)
    if not out:
        raise ValueError("No Wi-Fi readings found in the file.")
    return out, plan, picture


SITE_WALK_PLAN_DIR = os.path.join(DATA_DIR, "site-walk-plans")
SITE_WALK_PLAN_MAX = 8 * 1024 * 1024   # bytes of plan picture


def site_walk_parse_plan(d, start, add):
    """A NetLens floor-plan scan (owner, 6 Dec 2026, D-1426/D-1427): "rs"
    lists the spots tapped on the plan, each {x, y in the picture's pixels,
    s: [[radio, dBm], ...]}, one full scan each; "img" the plan picture
    (w, h, a data: URL); "ol" the line measured in NetLens (p: its ends as
    [index, x, y], pm: its length in metres, mpp: metres per pixel). Each
    spot is one moment, SITE_WALK_MOMENT apart (no time per spot). A spot
    whose readings equal the spot before it exactly is a scan the phone
    hadn't renewed (Android allows an app 4 scans in 2 minutes): left out
    and counted. x, y stay in pixels; the walk's scale turns them into
    metres (site_walk_mpp), so a corrected length needs no re-reading.
    -> (plan, picture bytes)."""
    bad = ValueError("This floor-plan export has no plan picture or spots.")
    try:
        img = d["img"]
        m = re.match(r"data:image/(jpeg|png);base64,(.+)$", str(img["s"]), re.S)
        picture = base64.b64decode(m.group(2)) if m else b""
        w, h = int(img["w"]), int(img["h"])
        spots = list(d["rs"])
    except (KeyError, TypeError, ValueError, AttributeError):
        raise bad
    if not picture or len(picture) > SITE_WALK_PLAN_MAX or not (picture[:2] == b"\xff\xd8" or picture[:8] == b"\x89PNG\r\n\x1a\n"):
        raise bad
    ol, line = d.get("ol") or {}, None
    try:
        ends = {int(q[0]): (float(q[1]), float(q[2])) for q in ol.get("p") or []}
        a, z = (ol.get("l") or [[None, None]])[0][:2]
        if a in ends and z in ends:
            line = [round(v, 2) for v in ends[a] + ends[z]]
    except (TypeError, ValueError, IndexError):
        line = None
    length, mpp = safe_number(ol.get("pm")), safe_number(ol.get("mpp"))
    prev, n, dropped = None, 0, 0
    for spot in spots:
        try:
            s = {int(i): int(v) for i, v in spot.get("s") or []}
            x, y = float(spot["x"]), float(spot["y"])
        except (TypeError, ValueError, KeyError, AttributeError):
            continue
        if not s:
            continue
        if s == prev:
            dropped += 1
            continue
        prev = s
        for ri, v in s.items():
            add(start + n * SITE_WALK_MOMENT, ri, v, x, y)
        n += 1
    plan = {"w": w, "h": h, "type": "png" if picture[:4] == b"\x89PNG" else "jpeg", "line": line,
            "nl_length": round(length, 3) if length else None, "length": round(length, 3) if length else None,
            "nl_mpp": mpp, "spots": n, "dropped": dropped}
    return plan, picture


def site_walk_mpp(plan):
    """Metres per picture pixel: the measured line's length (as set on the
    page, else NetLens's) over its length in pixels; NetLens's own figure
    when the file has no line."""
    line, length = plan.get("line"), safe_number(plan.get("length"))
    if line and length:
        px = math.hypot(line[2] - line[0], line[3] - line[1])
        if px > 0:
            return length / px
    return safe_number(plan.get("nl_mpp")) or 0.05


def site_walk_plan_file(wid, plan):
    return os.path.join(SITE_WALK_PLAN_DIR, f"{int(wid)}.{'png' if (plan or {}).get('type') == 'png' else 'jpg'}")


def site_walk_plan_drop(walks):
    """Removes the plan pictures of walks that are gone."""
    for w in walks:
        if w.get("plan"):
            try:
                os.remove(site_walk_plan_file(w["id"], w["plan"]))
            except OSError:
                pass


# The locally administered bits of a MAC's first byte (0x02) and the next
# one up (0x04): an AP7 sends its 6 GHz network from its own address with
# them set (20:6d:31:... becomes 26:6d:31:..., found on the owner's walks,
# 5 Dec 2026), so they are ignored when matching.
SITE_WALK_MAC_MASK = ~(0x06 << 40)


def site_walk_ap(bssid, macs):
    """Which of your APs broadcasts this BSSID: an AP7's networks use
    addresses just above its own (its MAC + 1 to + 8), on 6 GHz also with
    the locally administered bits set."""
    n = int(bssid.replace(":", ""), 16) & SITE_WALK_MAC_MASK
    best = None
    for a, ap in macs.items():
        d = n - (a & SITE_WALK_MAC_MASK)
        if 0 <= d <= 8 and (best is None or d < best[0]):
            best = (d, ap)
    return best[1] if best else None


# Floors (owner, 5 Dec 2026, D-1284): one walk per floor, up to three:
# "B" basement, "1" the 1st (ground) floor, "2" the 2nd floor. A walk's
# floor is read from NetLens's Floor field or the file name, and can be
# set on the page; a new walk on a floor replaces that floor's older walk.
# Each AP's floor is set on the page, or read from the walks (the floor
# where it is heard strongest, once two floors are walked).
SITE_WALK_LEVELS = ("B", "1", "2")


def site_walk_level(text):
    t = re.sub(r"2\.4\s*(ghz|g)?|\b[56]\s*(ghz|g)\b", " ", str(text or "").lower())
    if re.search(r"basement|cellar|lower level|\bbsmt\b|\bll\b|\bb\b", t):
        return "B"
    if re.search(r"\b(first|1st|ground|main)\b|\b1\b", t):
        return "1"
    if re.search(r"\b(second|2nd|upper|upstairs)\b|\b2\b", t):
        return "2"
    return None


def site_walk_power_then(end, seen):
    """A walk's TX power per "ap|band" when it was made (its last reading
    at `end`): the power before the first power change logged after the
    walk, else the power the radio runs at now (also when the change
    history doesn't reach back to the walk: nothing is guessed). A power
    that lasted under WIFI_POWER_HOLD seconds is a one-reading blip, no
    setting (D-1345): it is passed over, the change dated from when the
    power after it came (5 Dec 2026, D-1378)."""
    out = {}
    with eh_lock, eh_db() as c:
        for ap, band in seen:
            held = []   # the changes that held: [when, power before, power after]
            for at, before, after in c.execute("SELECT at, before, after FROM unit_events WHERE unit_id=? AND band=? AND kind='power' ORDER BY at", (ap, band)).fetchall():
                if held and at - held[-1][0] < WIFI_POWER_HOLD:
                    before = held.pop()[1]
                    if before == after:
                        continue
                held.append((at, before, after))
            v = next((safe_number(before) for at, before, _ in held if at > end), None)
            if v is None:
                v = wifi_power_held(ap, band)
            if v is not None:
                out[f"{ap}|{band}"] = v
    return out


def site_walk_fill(moments):
    """Fills the scans a phone skipped (5 Dec 2026, D-1391). A phone doesn't
    scan every channel each time: on one walk the 2.4 GHz channel the phone
    sat on was reported every moment and the other two every 40 seconds
    to 2 minutes, so one AP stood alone in three moments of four, read as far
    from every other AP and as serving most of the house. An AP missing at
    a moment but heard on that band within SITE_WALK_FILL seconds both
    before and after can't have gone: it gets the reading between those
    two, by time. moments: {(moment, band): {ap: dBm}}, changed in place."""
    series = {}
    for (t, band), m in moments.items():
        for ap, v in m.items():
            series.setdefault((ap, band), []).append((t, v))
    reach = SITE_WALK_FILL // SITE_WALK_MOMENT
    for (ap, band), s in series.items():
        s.sort()
        for (t0, v0), (t1, v1) in zip(s, s[1:]):
            if 1 < t1 - t0 <= reach:
                for t in range(t0 + 1, t1):
                    m = moments.get((t, band))
                    if m is not None:
                        m[ap] = round(v0 + (v1 - v0) * (t - t0) / (t1 - t0))


def site_walks_publish():
    aps = state.get("access_points") or {}
    if not aps:
        return   # not read yet: keep the last results (no reading would match an AP)
    walks = site_walks_load()
    macs = {int(k.replace(":", ""), 16): k for k in aps if re.fullmatch(r"[0-9A-Fa-f]{2}(:[0-9A-Fa-f]{2}){5}", k)}
    changed = (state.get("wifi_power") or {}).get("changed") or {}
    name = lambda ap: (aps.get(ap) or {}).get("name") or ap
    out_walks, bands, neighbours, heard_at, gaps_all = [], {}, {}, {}, {}
    backfilled = False
    for w in walks:
        rd = w["readings"]
        start, end = min(x[0] for x in rd), max(x[0] for x in rd)
        level = w.get("level") or "?"
        tagged = [(x, site_walk_ap(x[1], macs)) for x in rd]
        # Older bands (owner, 5 Dec 2026, D-1286): an AP's channel then and now
        # differ, or its power changed since. The walk keeps counting; a power
        # change is allowed for: the AP's readings move by the change, from
        # its power when the walk was made (kept with the walk) to now.
        seen, stale, shift = {}, {}, {}
        for x, ap in tagged:
            if ap:
                seen[(ap, x[2])] = x[3]
        # A walk added before its power was kept (D-1300): the power then,
        # from the change history, kept with the walk from now on.
        if not w.get("power") and seen:
            w["power"] = site_walk_power_then(end, seen)
            backfilled = True
        then = w.get("power") or {}
        for (ap, band), ch in seen.items():
            live = ((aps.get(ap) or {}).get("radios_live") or {}).get(band) or {}
            if live.get("channel") is not None and int(live["channel"]) != ch:
                stale.setdefault(band, []).append(f"{name(ap)} channel {ch} then, {live['channel']} now")
            was, now_p = safe_number(then.get(f"{ap}|{band}")), wifi_power_held(ap, band)
            if was is not None and now_p is not None and was != now_p:
                shift[(ap, band)] = now_p - was
                stale.setdefault(band, []).append(f"{name(ap)} power {was:g} then, {now_p:g} now (readings moved {now_p - was:+g} dB)")
            elif was is None and changed.get(f"{ap}|{band}") and changed[f"{ap}|{band}"] > end:
                stale.setdefault(band, []).append(f"{name(ap)} power changed since")
        out_walks.append({"id": w["id"], "file": w["file"], "uploaded_at": w["uploaded_at"], "start": start, "end": end,
                          "readings": len(rd), "level": w.get("level"), "stale": stale,
                          "bands": sorted({b for (_, b) in seen})})
        # Moments: per band, the strongest reading of each of your APs.
        moments = {}
        for x, ap in tagged:
            if not ap:
                continue
            sig = x[5] + shift.get((ap, x[2]), 0)
            heard_at.setdefault(ap, {}).setdefault(level, []).append(sig)   # for the AP's floor
            m = moments.setdefault((x[0] // SITE_WALK_MOMENT, x[2]), {})
            m[ap] = max(sig, m.get(ap, -200))
        if not w.get("plan"):   # a floor-plan spot is a full scan of its own (D-1427)
            site_walk_fill(moments)
        # Coverage Map (owner, 6 Dec 2026, D-1411): per band, each spot's
        # place (the middle of where the phone read your APs in that scan)
        # and each AP's signal there: [x, y, [dBm or None, in the order of
        # "aps"]], so the page can draw any choice of APs (D-1412).
        # A walk from a CSV (before D-1411) has no places: no map.
        # A floor-plan scan's places are picture pixels: metres by its scale,
        # y downwards as on the picture (D-1427).
        plan = w.get("plan")
        mpp = site_walk_mpp(plan) if plan else 1
        places = {}
        for x, ap in tagged:
            if ap and len(x) > 10:
                places.setdefault((x[0] // SITE_WALK_MOMENT, x[2]), []).append([x[9] * mpp, x[10] * mpp])
        ids, cover = sorted({ap for m in moments.values() for ap in m}), {}
        for (t, band), m in sorted(moments.items()):
            p = places.get((t, band))
            if p and m:
                cover.setdefault(band, []).append([round(sum(q[0] for q in p) / len(p), 1), round(sum(q[1] for q in p) / len(p), 1),
                                                   [round(m[ap]) if ap in m else None for ap in ids]])
        out_walks[-1]["map"] = {"aps": ids, "bands": cover} if cover else None
        if plan:
            out_walks[-1]["plan"] = {**{k: plan.get(k) for k in ("w", "h", "line", "length", "nl_length", "spots", "dropped")}, "mpp": mpp, "id": w["id"]}
            if cover:
                out_walks[-1]["map"]["plan"] = out_walks[-1]["plan"]
        # Band gaps at one AP (owner, 5 Dec 2026, D-1297): at each spot an AP
        # serves on 5 GHz (-75 dBm or better, border spots left out), its
        # 5 GHz minus its own 2.4 GHz ("5-2") and its 6 GHz minus its own
        # 5 GHz ("6-5") at that moment. Not shown: the 2.4 and 6 GHz power
        # advice aims at 0 to +5 and -3 to +2 dB.
        wgaps = {}
        for (t, band), m in moments.items():
            if band != "5g" or not m:
                continue
            heard = sorted(m.items(), key=lambda kv: -kv[1])
            ap, s5 = heard[0]
            if s5 < SITE_WALK_WEAK or (len(heard) > 1 and s5 - heard[1][1] < SITE_WALK_BORDER):
                continue
            for other, kind, sign in (("2g", "5-2", 1), ("6g", "6-5", -1)):
                so = (moments.get((t, other)) or {}).get(ap)
                if so is not None:
                    wgaps.setdefault(ap, {}).setdefault(kind, []).append(sign * (s5 - so))
        for ap, kinds in wgaps.items():
            for kind, v in kinds.items():
                gaps_all.setdefault(ap, {}).setdefault(kind, []).extend(v)
        out_walks[-1]["band_gaps"] = wgaps
        # Each AP's results at the power it had on this walk (D-1300): where
        # it served (border spots left out), its signal and lead, unshifted.
        at_power = {}
        for (t, band), m in moments.items():
            heard = sorted(((a, v - shift.get((a, band), 0)) for a, v in m.items()), key=lambda kv: -kv[1])
            if not heard or (len(heard) > 1 and heard[0][1] - heard[1][1] < SITE_WALK_BORDER):
                continue
            pw_then = safe_number(then.get(f"{heard[0][0]}|{band}"))
            if pw_then is None:
                continue
            e = at_power.setdefault(f"{heard[0][0]}|{band}|{pw_then:g}", {"served": [], "leads": []})
            e["served"].append(heard[0][1])
            if len(heard) > 1:
                e["leads"].append(heard[0][1] - heard[1][1])
        out_walks[-1]["at_power"] = at_power
        # How far apart each pair of your APs is (owner, 5 Dec 2026, D-1291,
        # after ibWave: two APs on the same channel should be 20 dB or more
        # apart wherever either serves). At every spot where the stronger of
        # the two is -75 dBm or better, the gap between them; an AP the phone
        # didn't hear on that band counts as SITE_WALK_UNHEARD.
        on_band = {}
        for (_, band), m in moments.items():
            on_band.setdefault(band, set()).update(m)
        for (_, band), m in moments.items():
            ids = sorted(on_band[band])
            pairs = bands.setdefault(band, {"moments": 0, "best": Counter(), "overlap": Counter(), "aps": {}}).setdefault("pairs", {})
            for ia, x in enumerate(ids):
                for y in ids[ia + 1:]:
                    sx, sy = m.get(x, SITE_WALK_UNHEARD), m.get(y, SITE_WALK_UNHEARD)
                    if max(sx, sy) < SITE_WALK_WEAK:
                        continue
                    pairs.setdefault(f"{x}|{y}", []).append(abs(sx - sy))
            b = bands.setdefault(band, {"moments": 0, "best": Counter(), "overlap": Counter(), "aps": {}})
            heard = sorted(m.items(), key=lambda kv: -kv[1])
            top = heard[0][1]
            strong = sum(1 for _, v in heard if v >= SITE_WALK_STRONG)
            grade = "strong" if top >= SITE_WALK_STRONG else "fair" if top >= SITE_WALK_WEAK else "weak"
            b["moments"] += 1
            b["best"][grade] += 1
            b["overlap"][str(min(strong, 3))] += 1
            # A border spot (D-1290): the strongest leads the next by under
            # SITE_WALK_BORDER dB. A client there sits between two APs; it is
            # counted (border) but drives no verdict.
            edge = len(heard) > 1 and top - heard[1][1] < SITE_WALK_BORDER
            for i, (ap, v) in enumerate(heard):
                a = b["aps"].setdefault(ap, {"levels": {}})
                for slot in (a, a["levels"].setdefault(level, {})):
                    for k in ("heard", "best", "strong", "crowd", "weak_best", "strong_not_best", "border"):
                        slot.setdefault(k, 0)
                    slot.setdefault("signals", []).append(v)
                    slot["heard"] += 1
                    if i == 0:
                        # Where it serves (D-1289), border spots too: its
                        # signal, and its lead over the next of your APs
                        # (none heard: alone).
                        slot.setdefault("served", []).append(v)
                        if len(heard) > 1:
                            slot.setdefault("leads", []).append(v - heard[1][1])
                        else:
                            slot["alone"] = slot.get("alone", 0) + 1
                    if edge and i < 2:
                        slot["border"] += 1
                    if edge:
                        continue
                    if i == 0:
                        slot["best"] += 1
                        slot["weak_best"] += v < SITE_WALK_STRONG
                    if v >= SITE_WALK_STRONG:
                        slot["strong"] += 1
                        slot["crowd"] += strong >= 3
                        slot["strong_not_best"] += i > 0
        # Neighbours: every network that isn't one of your APs (they steer
        # the channel plan; your own settings don't change them).
        for x, ap in tagged:
            if ap:
                continue
            k = (x[2], x[6], x[7], x[3], x[4])
            n = neighbours.setdefault(k, {"band": x[2], "network": x[6], "vendor": x[7], "channel": x[3], "width": x[4], "signals": [], "bssids": set(), "levels": set()})
            n["signals"].append(x[5])
            n["bssids"].add(x[1])
            n["levels"].add(level)
    def median(v):
        v = sorted(v)
        return v[len(v) // 2] if len(v) % 2 else (v[len(v) // 2 - 1] + v[len(v) // 2]) / 2
    for b in bands.values():
        b["best"], b["overlap"] = dict(b["best"]), dict(b["overlap"])
        b["pairs"] = {k: {"spots": len(g), "close": sum(1 for x in g if x < SITE_WALK_APART), "near": sum(1 for x in g if x < SITE_WALK_BESIDE),
                          "median": round(median(g), 1), "least": round(min(g), 1)}
                      for k, g in (b.get("pairs") or {}).items()}
        for a in b["aps"].values():
            for slot in [a] + list(a["levels"].values()):
                slot["median"] = round(median(slot.pop("signals")), 1)
                served, leads = slot.pop("served", []), slot.pop("leads", [])
                slot["served_median"] = round(median(served), 1) if served else None
                slot["lead_median"] = round(median(leads), 1) if leads else None
                slot.setdefault("alone", 0)
    gap_sum = lambda g: {ap: {k: {"spots": len(v), "median": round(median(v), 1)} for k, v in kinds.items()} for ap, kinds in g.items()}
    for w in out_walks:
        w["band_gaps"] = gap_sum(w["band_gaps"])
        w["at_power"] = {k: {"spots": len(e["served"]), "served_median": round(median(e["served"]), 1),
                             "lead_median": round(median(e["leads"]), 1) if e["leads"] else None} for k, e in w["at_power"].items()}
    band_gaps = gap_sum(gaps_all)
    nb = {}
    for n in neighbours.values():
        s = n.pop("signals")
        n.update(strongest=max(s), median=round(median(s), 1), readings=len(s), bssids=len(n.pop("bssids")), levels=sorted(n.pop("levels")))
        nb.setdefault(n["band"], []).append(n)
    for band in nb:
        nb[band] = sorted(nb[band], key=lambda n: -n["strongest"])[:60]
    # Each AP's floor: set on the page, else where the walks hear it strongest
    # (its typical signal over every band), once two floors are walked.
    with eh_lock, eh_db() as c:
        set_floors = eh_meta(c, "site_walk_ap_floors") or {}
        if backfilled:
            eh_meta(c, "site_walks", walks)
        # Walk results by power setting (D-1300), one entry per walk, kept
        # after the walk itself is replaced.
        slog = eh_meta(c, "site_walk_settings_log") or {}
        grew = False
        for w in out_walks:
            for k, e in w["at_power"].items():
                lst = slog.setdefault(k, [])
                if not any(x.get("file") == w["file"] and x.get("start") == w["start"] for x in lst):
                    lst.append({"file": w["file"], "start": w["start"], "level": w.get("level"), **e})
                    grew = True
        if grew:
            eh_meta(c, "site_walk_settings_log", slog)
        # Tracked (D-1297): a dated entry whenever the medians change.
        log = eh_meta(c, "site_walk_band_gap_log") or []
        medians = {ap: {k: g["median"] for k, g in kinds.items()} for ap, kinds in band_gaps.items()}
        if medians and (not log or log[-1].get("gaps") != medians):
            log.append({"at": round(time.time()), "gaps": medians})
            eh_meta(c, "site_walk_band_gap_log", log[-SITE_WALK_GAP_LOG:])
    ap_floors = {}
    for ap in aps:
        if set_floors.get(ap) in SITE_WALK_LEVELS:
            ap_floors[ap] = {"level": set_floors[ap], "how": "set"}
            continue
        lv = {k: median(v) for k, v in (heard_at.get(ap) or {}).items() if k in SITE_WALK_LEVELS and len(v) >= 3}
        if len(lv) >= 2:
            ap_floors[ap] = {"level": max(lv, key=lv.get), "how": "walks"}
    with eh_lock, eh_db() as c:
        places = eh_meta(c, "site_walk_places") or {}
        movable = eh_meta(c, "site_walk_ap_movable") or {}
    state["site_walk"] = {"walks": out_walks, "bands": bands, "neighbours": nb, "ap_floors": ap_floors, "band_gaps": band_gaps, "settings_log": slog,
                          "ap_movable": movable,
                          "places": {"aps": places.get("aps") or {}, "devices": places.get("devices") or {}, "points": places.get("points") or {}}, "published": time.time()}


@app.post("/api/site-walk/upload")
def api_site_walk_upload(payload: dict = Body(default={})):
    """Add a NetLens interactive HTML export as a site walk (all bands the
    phone hears, D-1411). A walk on a floor replaces that floor's older
    walk (D-1284)."""
    text, file = payload.get("html"), str(payload.get("file") or "walk.html")[:120]
    if not isinstance(text, str) or not text.strip():
        return {"ok": False, "error": "The file was empty."}
    try:
        readings, plan, picture = site_walk_parse(text)
    except ValueError as exc:
        return {"ok": False, "error": str(exc)}
    # The floor comes from the floor's own Add Walk button (owner, 5 Dec 2026,
    # D-1285), so file names never decide it; without one, from the file name.
    level = str(payload.get("level") or "")
    if level not in SITE_WALK_LEVELS:
        level = site_walk_level(re.sub(r"[_\-.]", " ", file))
    with site_walks_lock:
        walks = site_walks_load()
        # The HTML export names no channel width or vendor: a network an
        # earlier walk (a CSV, before D-1411) heard keeps the ones it had
        # there, so a neighbour's wide channel still counts in the plan.
        known = {x[1]: (x[4], x[7]) for w in walks for x in w["readings"] if x[4] or x[7]}
        for x in readings:
            if x[1] in known:
                x[4], x[7] = known[x[1]]
        replaced = [w for w in walks if level and w.get("level") == level]
        walks[:] = [w for w in walks if w not in replaced]
        # Each radio's power when the walk was made, so power changes since
        # can be allowed for (D-1286). At the walk's last reading, not at the
        # upload (5 Dec 2026, D-1378): a walk uploaded after a power change
        # was kept at the new power, and its readings were then not moved.
        power = site_walk_power_then(max(x[0] for x in readings),
                                     [(ap, band) for ap, a in (state.get("access_points") or {}).items()
                                      for band, r in (a.get("radios_live") or {}).items() if r and r.get("tx_power") is not None])
        wid = max([w["id"] for w in walks + replaced] + [0]) + 1
        if plan:
            try:
                os.makedirs(SITE_WALK_PLAN_DIR, exist_ok=True)
                with open(site_walk_plan_file(wid, plan), "wb") as f:
                    f.write(picture)
            except OSError as exc:
                return {"ok": False, "error": f"The plan picture couldn't be saved: {exc}"}
        walks.append({"id": wid, "file": file, "uploaded_at": time.time(),
                      "level": level, "readings": readings, "power": power, **({"plan": plan} if plan else {})})
        dropped = replaced + walks[:-SITE_WALK_MAX_WALKS]
        del walks[:-SITE_WALK_MAX_WALKS]
        with eh_lock, eh_db() as c:
            eh_meta(c, "site_walks", walks)
        site_walk_plan_drop(dropped)
        site_walks_publish()
    return {"ok": True, "readings": len(readings), "level": level, "replaced": [w["file"] for w in replaced],
            "spots": plan["spots"] if plan else None, "repeats": plan["dropped"] if plan else None}


@app.post("/api/site-walk/floor")
def api_site_walk_floor(payload: dict = Body(default={})):
    """Set a walk's floor ("B", "1", "2", or "" for not set); another walk
    already on that floor is replaced (D-1284)."""
    level = str(payload.get("level") or "") or None
    if level is not None and level not in SITE_WALK_LEVELS:
        return {"ok": False, "error": "Unknown floor."}
    try:
        wid = int(payload.get("id"))
    except (TypeError, ValueError):
        return {"ok": False, "error": "Which walk?"}
    with site_walks_lock:
        walks = site_walks_load()
        w = next((w for w in walks if w["id"] == wid), None)
        if not w:
            return {"ok": False, "error": "That walk is gone."}
        replaced = [o for o in walks if level and o is not w and o.get("level") == level]
        walks[:] = [o for o in walks if o not in replaced]
        w["level"] = level
        with eh_lock, eh_db() as c:
            eh_meta(c, "site_walks", walks)
        site_walk_plan_drop(replaced)
        site_walks_publish()
    return {"ok": True, "replaced": [o["file"] for o in replaced]}


@app.post("/api/site-walk/ap-movable")
def api_site_walk_ap_movable(payload: dict = Body(default={})):
    """Tag an AP Movable or Fixed (owner, 6 Dec 2026, D-1437): advice to
    move an AP is given only for Movable ones. Not tagged = Fixed."""
    ap = str(payload.get("ap") or "").upper()
    if ap not in (state.get("access_points") or {}):
        return {"ok": False, "error": "Unknown access point."}
    with site_walks_lock:
        with eh_lock, eh_db() as c:
            movable = eh_meta(c, "site_walk_ap_movable") or {}
            if payload.get("movable"):
                movable[ap] = True
            else:
                movable.pop(ap, None)
            eh_meta(c, "site_walk_ap_movable", movable)
        site_walks_publish()
    return {"ok": True, "movable": bool(payload.get("movable"))}


@app.post("/api/site-walk/ap-floor")
def api_site_walk_ap_floor(payload: dict = Body(default={})):
    """Set which floor an AP is on ("" = read it from the walks) (D-1284)."""
    ap, level = str(payload.get("ap") or "").upper(), str(payload.get("level") or "")
    if ap not in (state.get("access_points") or {}):
        return {"ok": False, "error": "Unknown access point."}
    if level and level not in SITE_WALK_LEVELS:
        return {"ok": False, "error": "Unknown floor."}
    with site_walks_lock:
        with eh_lock, eh_db() as c:
            floors = eh_meta(c, "site_walk_ap_floors") or {}
            if level:
                floors[ap] = level
            else:
                floors.pop(ap, None)
            eh_meta(c, "site_walk_ap_floors", floors)
            # An AP placed on another floor (D-1428) is unplaced: it starts again at the suggested spot.
            places = eh_meta(c, "site_walk_places") or {}
            if (places.get("aps") or {}).get(ap, {}).get("level") not in (None, level):
                places["aps"].pop(ap)
                eh_meta(c, "site_walk_places", places)
        site_walks_publish()
    return {"ok": True}


@app.post("/api/site-walk/delete")
def api_site_walk_delete(payload: dict = Body(default={})):
    try:
        wid = int(payload.get("id"))
    except (TypeError, ValueError):
        return {"ok": False, "error": "Which walk?"}
    with site_walks_lock:
        walks = site_walks_load()
        keep = [w for w in walks if w["id"] != wid]
        if len(keep) == len(walks):
            return {"ok": False, "error": "That walk is already gone."}
        gone = [w for w in walks if w["id"] == wid]
        walks[:] = keep
        with eh_lock, eh_db() as c:
            eh_meta(c, "site_walks", walks)
        site_walk_plan_drop(gone)
        site_walks_publish()
    return {"ok": True}


@app.post("/api/site-walk/scale")
def api_site_walk_scale(payload: dict = Body(default={})):
    """The real length, in metres, of the line measured on a floor-plan
    scan (owner, 6 Dec 2026, D-1427): every distance on that floor follows
    it. 0 or empty = NetLens's length again."""
    try:
        wid = int(payload.get("id"))
    except (TypeError, ValueError):
        return {"ok": False, "error": "Which scan?"}
    length = safe_number(payload.get("length"))
    if length is not None and not (0.1 <= length <= 200):
        return {"ok": False, "error": "Give the length in metres, 0.1 to 200."}
    with site_walks_lock:
        walks = site_walks_load()
        w = next((w for w in walks if w["id"] == wid), None)
        if not w or not w.get("plan"):
            return {"ok": False, "error": "That floor-plan scan is gone."}
        if not w["plan"].get("line"):
            return {"ok": False, "error": "This scan has no measured line to set."}
        w["plan"]["length"] = round(length, 3) if length else w["plan"].get("nl_length")
        with eh_lock, eh_db() as c:
            eh_meta(c, "site_walks", walks)
        site_walks_publish()
    return {"ok": True, "length": w["plan"]["length"]}


SITE_WALK_MOUNTS = ("ceiling", "desk", "wall")


@app.post("/api/site-walk/place")
def api_site_walk_place(payload: dict = Body(default={})):
    """Where an AP, a fixed Wi-Fi device or a lining-up point is (owner,
    6 Dec 2026, D-1426, D-1428): {kind: "ap", "device" or "point", key (a
    MAC; a point "ap:<MAC>" or "p<n>"), level, x, y in that floor's plan
    picture pixels; an AP also mount (ceiling, desk, wall) and facing
    (degrees on the picture, 0 = up; a wall mount's front); a new point its
    name}, or {kind, key, level, remove: true} (a point: its mark on that
    floor). Placing an AP sets its floor (D-1284)."""
    kind, key = str(payload.get("kind") or ""), str(payload.get("key") or "")
    key = key if kind == "point" else key.upper()
    mac = r"[0-9A-F]{2}(:[0-9A-F]{2}){5}"
    if kind == "point":
        # A lining-up point (D-1428): "ap:<MAC>" (where that AP sits above
        # or below on this floor) or "p<n>" (a point of the owner's own).
        if not (re.fullmatch(r"p\d{1,4}", key) or (key.startswith("ap:") and re.fullmatch(mac, key[3:].upper()))):
            return {"ok": False, "error": "Which point?"}
        key = key if key.startswith("p") else "ap:" + key[3:].upper()
    elif kind not in ("ap", "device") or not re.fullmatch(mac, key):
        return {"ok": False, "error": "Which access point or device?"}
    if kind == "ap" and key not in (state.get("access_points") or {}):
        return {"ok": False, "error": "Unknown access point."}
    with site_walks_lock:
        with eh_lock, eh_db() as c:
            places = eh_meta(c, "site_walk_places") or {}
            if kind == "point":
                pts = places.setdefault("points", {})
                level = str(payload.get("level") or "")
                if level not in SITE_WALK_LEVELS:
                    return {"ok": False, "error": "Which floor?"}
                pt = pts.setdefault(key, {"at": {}})
                if payload.get("remove"):
                    pt["at"].pop(level, None)
                    if not pt["at"]:
                        pts.pop(key)
                else:
                    x, y = safe_number(payload.get("x")), safe_number(payload.get("y"))
                    if x is None or y is None or not (-5000 <= x <= 20000 and -5000 <= y <= 20000):
                        return {"ok": False, "error": "Where on the plan?"}
                    if payload.get("name"):
                        pt["name"] = str(payload["name"]).strip()[:40]
                    pt["at"][level] = {"x": round(x, 1), "y": round(y, 1)}
            elif payload.get("remove"):
                places.setdefault("aps" if kind == "ap" else "devices", {}).pop(key, None)
            else:
                group = places.setdefault("aps" if kind == "ap" else "devices", {})
                old = group.get(key) or {}
                level = str(payload.get("level") or old.get("level") or "")
                x, y = safe_number(payload.get("x", old.get("x"))), safe_number(payload.get("y", old.get("y")))
                if level not in SITE_WALK_LEVELS or x is None or y is None or not (-5000 <= x <= 20000 and -5000 <= y <= 20000):
                    return {"ok": False, "error": "Where on which floor?"}
                spot = {"level": level, "x": round(x, 1), "y": round(y, 1), "at": round(time.time())}
                if kind == "ap":
                    mount = str(payload.get("mount") or old.get("mount") or "ceiling")
                    facing = safe_number(payload.get("facing", old.get("facing")))
                    if mount not in SITE_WALK_MOUNTS:
                        return {"ok": False, "error": "Mounting: ceiling, desk or wall."}
                    spot.update(mount=mount, facing=round(facing % 360) if facing is not None else 0)
                    floors = eh_meta(c, "site_walk_ap_floors") or {}
                    if floors.get(key) != level:
                        floors[key] = level
                        eh_meta(c, "site_walk_ap_floors", floors)
                group[key] = spot
            eh_meta(c, "site_walk_places", places)
        site_walks_publish()
    return {"ok": True}


@app.get("/api/site-walk/plan/{wid}")
def api_site_walk_plan(wid: int):
    """A floor-plan scan's picture (D-1427)."""
    w = next((w for w in site_walks_load() if w["id"] == wid and w.get("plan")), None)
    path = site_walk_plan_file(wid, w["plan"]) if w else None
    if not path or not os.path.exists(path):
        return Response(status_code=404)
    return FileResponse(path, media_type=f"image/{w['plan'].get('type') or 'jpeg'}", headers={"Cache-Control": "private, max-age=86400"})


# ------------------------------------------------------------
# CLIENT HOMES (owner, 24 Nov 2026, D-1010): which AP should serve each
# fixed Wi-Fi client (not phones, tablets or laptops: wifi_moving_macs).
# Each minute, per client and radio ("ap|band") it is on: an hour's
# minutes, RSSI and SNR (sums), and the hour's AP switches. 7 days, in the
# health database's meta ("client_homes"), saved every 10 minutes.
#   home       the radio with the best typical RSSI among those it spent an
#              hour or more on (a tie: the one it spent longest on)
#   bouncing   4 or more switches in the last 24 hours between 2 or more APs
#              it spent 30 minutes or more on: a Client Fixes row (block the
#              other AP when home is 6 dB or more better; else it sits
#              between them)
#   moved      a lasting change, not back and forth (client_home_changed):
#              it now lives on an AP it has spent under an hour on in the 7
#              days kept, or on its home radio with a typical signal 10 dB
#              or more from before (counted from that radio's last TX power
#              change). Judged over the last 6 hours (on one AP 80% of the
#              time, 2 switches or fewer), and over the first 30 minutes
#              back after 30 minutes off (on one AP 80% of that time): never
#              on one reading, and not when the dashboard itself wasn't
#              looking (24 Nov 2026). Or the owner's Moved button. Its
#              history starts again from the move (earlier hours are
#              ignored) and it is Reassessing for 3 days: no fix, not
#              counted for power.
#   learned    a client with 3 days of data since it started or moved.
# Published as state["client_homes"]: fixes, reassessing, per radio its
# intended clients (home there, learned) with their weakest typical
# signal since that radio's last TX power change, and per AP its fixed
# clients and how many were steady (no switch in 24 h).
# The collector's minute pass and the Moved button change the same data:
# both hold client_homes_lock.
# ------------------------------------------------------------
HOME_KEEP = 7 * 86400
HOME_LEARN = 3 * 86400
HOME_EVERY = 60
HOME_MOVE_WINDOW = 6 * 3600
HOME_BACK_OFF = 30 * 60      # off this long, then back: a move is looked for
HOME_BACK_JUDGE = 30 * 60    # ...over its first minutes back
HOME_HOLE = 5 * 60           # no pass at all for this long: the dashboard wasn't looking (a restart, the controller silent)
client_homes = {"data": None, "saved": 0, "sampled": 0}
client_homes_lock = threading.Lock()


def client_homes_load():
    if client_homes["data"] is None:
        with eh_lock, eh_db() as c:
            client_homes["data"] = eh_meta(c, "client_homes") or {"since": time.time(), "clients": {}}
    return client_homes["data"]


def client_home_profile(rec, start, end=None):
    """Per radio over the hours from start (to end): minutes, mean RSSI and SNR."""
    out = {}
    for h, radios in rec["hours"].items():
        if int(h) < start or (end is not None and int(h) >= end):
            continue
        for key, (n, rs, ss) in radios.items():
            o = out.setdefault(key, [0, 0.0, 0.0])
            o[0] += n
            o[1] += rs
            o[2] += ss
    return {k: {"minutes": n, "rssi": round(rs / n, 1), "snr": round(ss / n, 1)} for k, (n, rs, ss) in out.items() if n}


def client_home_of(profile, least=60):
    able = [(k, v) for k, v in profile.items() if v["minutes"] >= least]
    if not able:
        return None
    return max(able, key=lambda kv: (kv[1]["rssi"], kv[1]["minutes"]))[0]


def client_home_moved(rec, mac, now, how):
    rec["moved_at"], rec["moved_how"] = now, how
    rec.pop("back", None)


def client_home_changed(rec, key, rssi, start, before, now):
    """Has a fixed client that now lives on this radio (key), at this typical
    signal, changed places? Its history is read up to the hour `before`.
    - An access point it hasn't lived on: under an hour on it in everything
      kept (7 days), what an earlier move set aside included. An AP it has
      lived on is back and forth, not a move (a client that is off each
      night and comes back on either of two APs was Reassessing every
      morning, so it never got a home).
    - Its home radio, its typical signal 10 dB or more from before. Before
      = since that radio's TX power last changed (a power change shifts
      every client's signal: those aren't moves); with nothing since, there
      is nothing to compare.
    False while it has lived nowhere for an hour yet."""
    lived = {}
    for k, v in client_home_profile(rec, now - HOME_KEEP, before).items():
        lived[k.split("|")[0]] = lived.get(k.split("|")[0], 0) + v["minutes"]
    if not any(minutes >= 60 for minutes in lived.values()):
        return False
    if lived.get(key.split("|")[0], 0) < 60:
        return True
    if key != client_home_of(client_home_profile(rec, start, before)):
        return False
    changed = wifi_power_changed(key)
    since = max(start, int(-(-changed // 3600) * 3600) if changed else 0)   # the whole hours after a power change
    was = client_home_profile(rec, since, before).get(key)
    return bool(was and was["minutes"] >= 60 and abs(was["rssi"] - rssi) >= 10)


def client_homes_note(stations, now):
    last = client_homes["sampled"]
    if now - last < HOME_EVERY:
        return
    # One sample per minute of real time, as the Wi-Fi clients record
    # (5 Dec 2026, D-1380): counted from when it was due; afresh after a gap.
    client_homes["sampled"] = last + HOME_EVERY if now - last < 2 * HOME_EVERY else now
    with client_homes_lock:
        d = client_homes_load()
        # The last pass was long ago: the dashboard wasn't looking (a restart,
        # the controller silent), so a client's gap says nothing about it.
        hole = now - (d.get("sampled_at") or 0) > HOME_HOLE
        d["sampled_at"] = now
        moving = wifi_moving_macs()
        gear = {str(m).upper() for m in state.get("access_points") or {}}
        hour = str(int(now // 3600 * 3600))
        for mac, st in stations.items():
            mac = str(mac).upper()
            if mac in moving or mac in gear:
                continue
            ap, band, rssi, snr = st.get("ap_id"), st.get("band"), safe_number(st.get("rssi")), safe_number(st.get("snr"))
            if not ap or not band or rssi is None:
                continue
            key = f"{ap}|{band}"
            rec = d["clients"].setdefault(mac, {"hours": {}, "switches": {}, "last_ap": None, "last_seen": None, "moved_at": None, "moved_how": None, "since": now})
            gap = now - (rec["last_seen"] or now)
            if rec["last_ap"] and rec["last_ap"] != ap and (gap < HOME_BACK_OFF or hole):
                rec["switches"][hour] = rec["switches"].get(hour, 0) + 1
            # Back after 30 minutes off: whether it moved is judged on its
            # first 30 minutes back (below), not on this one reading.
            if gap >= HOME_BACK_OFF and not hole:
                rec["back"] = {"at": now, "radios": {}}
            if rec.get("back"):
                tally = rec["back"]["radios"].setdefault(key, [0, 0.0])
                tally[0] += 1
                tally[1] += rssi
            slot = rec["hours"].setdefault(hour, {}).setdefault(key, [0, 0.0, 0.0])
            slot[0] += 1
            slot[1] += rssi
            slot[2] += snr if snr is not None else 0
            rec["last_ap"], rec["last_seen"] = ap, now
        # Back for 30 minutes: on one AP 80% of that time, and somewhere new?
        for mac, rec in d["clients"].items():
            back = rec.get("back")
            if not back or now - back["at"] < HOME_BACK_JUDGE:
                continue
            rec.pop("back")
            total = sum(n for n, _ in back["radios"].values())
            if total < 0.5 * HOME_BACK_JUDGE / HOME_EVERY:
                continue   # seen under half of that time: off again, nothing to judge
            key, (n, signal) = max(back["radios"].items(), key=lambda kv: kv[1][0])
            start = max(rec.get("moved_at") or 0, rec.get("since") or 0, now - HOME_KEEP)
            if n >= 0.8 * total and client_home_changed(rec, key, signal / n, start, int(back["at"] // 3600 * 3600), now):
                client_home_moved(rec, mac, back["at"], "auto")
        # Lasting changes seen over the last 6 hours (once an hour per client
        # is enough). The window is whole hours, as the readings are kept by
        # the hour: 6 to 7 hours back (it was cut mid-hour, which left 5
        # hours of readings against a need for 80% of 6: it could hardly fire).
        if hour != d.get("checked_hour"):
            d["checked_hour"] = hour
            cut = int((now - HOME_MOVE_WINDOW) // 3600 * 3600)
            for mac, rec in d["clients"].items():
                start = max(rec.get("moved_at") or 0, rec.get("since") or 0, now - HOME_KEEP)
                if cut - start < 24 * 3600:
                    continue   # too little history before the window to compare with
                recent = client_home_profile(rec, cut)
                total = sum(v["minutes"] for v in recent.values())
                if total < 0.8 * (now - cut) / HOME_EVERY:
                    continue
                top = max(recent.items(), key=lambda kv: kv[1]["minutes"])
                sw = sum(n for h, n in rec["switches"].items() if int(h) >= cut)
                if top[1]["minutes"] >= 0.8 * total and sw <= 2 and client_home_changed(rec, top[0], top[1]["rssi"], start, cut, now):
                    client_home_moved(rec, mac, cut, "auto")
        for mac in list(d["clients"]):
            rec = d["clients"][mac]
            for part in ("hours", "switches"):
                for h in [h for h in rec[part] if int(h) < now - HOME_KEEP]:
                    del rec[part][h]
            if not rec["hours"] and (rec["last_seen"] or 0) < now - HOME_KEEP:
                del d["clients"][mac]
        if now - client_homes["saved"] >= 600:
            with eh_lock, eh_db() as c:
                eh_meta(c, "client_homes", d)
            client_homes["saved"] = now
        client_homes_publish(d, now)


def client_homes_publish(d, now):
    names = {str(x.get("mac") or "").upper(): x.get("name") for x in state.get("devices") or []}
    ap_names = {uid: a.get("name") for uid, a in (state.get("access_points") or {}).items()}
    apn = lambda key: ap_names.get(key.split("|")[0], key.split("|")[0])
    fixes, reassessing, intended, steady = [], [], {}, {}
    day = now - 86400
    for mac, rec in d["clients"].items():
        name = names.get(mac) or mac
        moved = rec.get("moved_at")
        start = max(moved or 0, rec.get("since") or 0, now - HOME_KEEP)
        if moved and now - moved < HOME_LEARN:
            reassessing.append({"mac": mac, "name": name, "moved_at": moved, "how": rec.get("moved_how"), "days": round((now - moved) / 86400, 1)})
            continue
        prof = client_home_profile(rec, start)
        home = client_home_of(prof)
        if not home:
            continue
        learned = now - start >= HOME_LEARN
        sw = sum(n for h, n in rec["switches"].items() if int(h) >= day)
        ap_home = home.split("|")[0]
        s = steady.setdefault(ap_home, {"fixed": 0, "steady": 0})
        s["fixed"] += 1
        s["steady"] += sw == 0
        if not learned:
            continue
        # Its typical signal on its home radio counts from the whole hours
        # after that radio's TX power last changed (24 Nov 2026: readings
        # from before the change stayed in, so the advice went on proposing
        # lower power). Under an hour since: not counted for power yet.
        changed = wifi_power_changed(home)
        typical = prof[home] if not changed or changed <= start else client_home_profile(rec, int(-(-changed // 3600) * 3600)).get(home)
        if typical and typical["minutes"] >= 60:
            i = intended.setdefault(home, {"clients": [], "weakest": None})
            i["clients"].append(name)
            i["weakest"] = typical["rssi"] if i["weakest"] is None else min(i["weakest"], typical["rssi"])
        today = client_home_profile(rec, int(day // 3600 * 3600))
        others = {k: v for k, v in today.items() if k.split("|")[0] != ap_home and v["minutes"] >= 30}
        if sw >= 4 and others:
            other = max(others.items(), key=lambda kv: kv[1]["minutes"])
            margin = prof[home]["rssi"] - prof.get(other[0], other[1])["rssi"]
            evidence = " · ".join(f"{apn(k)} {v['rssi']:.0f} dBm, SNR {v['snr']:.0f}, {v['minutes'] // 60} h {v['minutes'] % 60:02d} min"
                                  for k, v in sorted(prof.items(), key=lambda kv: -kv[1]["minutes"]))
            fixes.append({"mac": mac, "name": name, "home": apn(home), "home_id": ap_home, "also": [apn(k) for k in others],
                          "switches": sw, "fix": "block" if margin >= 6 else "between", "block": apn(other[0]),
                          # Every other AP it used in the 7 days (owner, 5 Dec 2026, D-1303): block them all.
                          "block_all": sorted({apn(k) for k in prof if k.split("|")[0] != ap_home}),
                          "margin": round(margin, 1), "evidence": f"{evidence} · {sw} switches in 24 h"})
    state["client_homes"] = {"since": d["since"], "learned_days": round(max(0, min(3, (now - d["since"]) / 86400)), 1),
                             "fixes": sorted(fixes, key=lambda x: -x["switches"]), "reassessing": sorted(reassessing, key=lambda x: -x["moved_at"]),
                             "intended": intended, "steady": steady}


@app.post("/api/client-moved")
def api_client_moved(payload: dict = Body(default={})):
    """The owner's Moved button (D-1010): {mac}: reassess it from now."""
    mac = Fields(payload).mac("mac")
    if not mac:
        return {"ok": False, "error": "Unknown client"}
    if mac in wifi_moving_macs():
        return {"ok": False, "error": "Not followed: it counts as a moving client (phone, tablet or laptop in its name or group), so it has no home AP"}
    now = time.time()
    with client_homes_lock:
        d = client_homes_load()
        # One not seen on Wi-Fi yet is kept as seen now (it was made, answered
        # as saved, and removed again by the next minute's clean-up).
        rec = d["clients"].setdefault(mac, {"hours": {}, "switches": {}, "last_ap": None, "last_seen": now, "moved_at": None, "moved_how": None, "since": now})
        client_home_moved(rec, mac, now, "owner")
        with eh_lock, eh_db() as c:
            eh_meta(c, "client_homes", d)
        client_homes_publish(d, now)
    return {"ok": True}


WIFI_FLIP_MIN = 5   # a fixed client this many times between one pair: named
WIFI_MOVING = re.compile(r"phone|tablet|ipad|\btab\b|tab s\d|laptop|macbook", re.I)


def wifi_moving_macs():
    """Clients carried about: a name, or a group name, with phone, tablet,
    iPad, Tab or laptop in it (D-992)."""
    out = set()
    for g in (state.get("groups") or {}).get("groups") or []:
        if WIFI_MOVING.search(str(g.get("name") or "")):
            out |= {str(m).upper() for m in g.get("members") or []}
    for d in state.get("devices") or []:
        if WIFI_MOVING.search(str(d.get("name") or "")):
            out.add(str(d.get("mac") or "").upper())
    return out


def wifi_roam_split_since(log):
    return next((x[0] for x in log if len(x) > 3), None)


# ------------------------------------------------------------
# ACKNOWLEDGE A NEEDS A LOOK (owner, 23 Nov 2026): the unit turns grey on
# every page ("Acknowledged"), leaves the banner, Needs You and the counts,
# and turns yellow again only when another check fails. Once the condition
# clears by itself the acknowledgement goes, so the next time is fresh.
# Kept in the health database's meta ("look_acks": {unit: {at, keys}}).
# Each failing check also says how it clears.
# ------------------------------------------------------------
EH_CLEARS = {
    "radio": f"clears by itself once each radio changes channel fewer than {EH_CHANNEL_LIMIT} times in 24 h",
    "speed": "clears when its cable runs at its best speed again",
    "flaps": "clears after an hour with fewer drops",
    "mesh": "clears when the mesh signal is -70 dBm or better",
    "ssids": "clears when every network is broadcasting again",
    "firmware": "clears when its firmware matches the others",
    "cpu": "clears when the CPU is less busy", "memory": "clears when more memory is free",
    "storage": "clears when more storage is free", "temperature": "clears when it cools down",
    "backhaul": "clears when its Backhaul Mode is Wired Only again",
}


def eh_acks(c=None):
    if eh.get("look_acks") is None:
        if c is None:
            with eh_db() as c2:
                eh["look_acks"] = eh_meta(c2, "look_acks") or {}
        else:
            eh["look_acks"] = eh_meta(c, "look_acks") or {}
    return eh["look_acks"]


# ------------------------------------------------------------
# PLANNED WORK (owner, 23 Nov 2026, to-do item 2; D-912): before working on
# the network you say so, for one unit or for the whole network, for 30
# minutes, 1 hour or 2 hours. Meanwhile the unit (every unit, for the whole
# network) is grey "Planned Work" on every page and raises nothing (no alert,
# email, Needs You or menu *); for the whole network the internet alerts
# pause too (assistant.py). Our checks still run and are recorded: the
# verdict keeps its checklist, Planned Work's start and end go in the unit's
# History (the router's for the whole network) and an incident that starts
# meanwhile gets the cause Planned Work and stays Quiet. It ends by itself
# (or with End Now); a unit still down afterwards is judged as usual.
# Kept in the health database's meta "planned_work": {"network": {at, until}
# or None, "units": {uid: {at, until}}, "past": [{scope, at, until}] 30 days}.
# ------------------------------------------------------------
EH_PLANNED_MINUTES = (30, 60, 120)
EH_PLANNED_KEEP = 30 * 86400


def eh_planned(c=None):
    if eh.get("planned") is None:
        if c is None:
            with eh_db() as c2:
                eh["planned"] = eh_meta(c2, "planned_work") or {}
        else:
            eh["planned"] = eh_meta(c, "planned_work") or {}
        for key, empty in (("network", None), ("units", {}), ("past", [])):
            eh["planned"].setdefault(key, empty)
    return eh["planned"]


def eh_planned_for(uid, now):
    """The Planned Work covering this unit now (its own or the whole network's), or None."""
    p = eh_planned()
    for scope, rec in (("unit", p["units"].get(uid)), ("network", p["network"])):
        if rec and rec["until"] > now:
            return {**rec, "scope": scope}
    return None


def eh_planned_during(uid, at):
    """Planned Work (now or in the last 30 days) that covered this unit at that time."""
    p = eh_planned()
    # No whole-network Planned Work is the usual case: p["network"] is None
    # then, and must not be unpacked (24 Nov 2026: it was, so every
    # assessment failed and the health worker stopped at each start).
    spans = p["past"] + ([{"scope": "network", **p["network"]}] if p["network"] else []) \
        + ([{"scope": uid, **p["units"][uid]}] if uid in p["units"] else [])
    return next((s for s in spans if s["scope"] in ("network", uid) and s["at"] <= at < s["until"]), None)


def eh_planned_end(c, scope, rec, end, how):
    """Planned Work over: into the 30-day list, and an end event in the History."""
    p = eh_planned(c)
    p["past"] = [s for s in p["past"] if s["until"] >= end - EH_PLANNED_KEEP] + [{"scope": scope, "at": rec["at"], "until": end}]
    uid = ROUTER_UID if scope == "network" else scope
    eh_event(c, uid, eh["units"].get(uid) or {"name": uid}, "planned", None, "on", "off",
             {"scope": "network" if scope == "network" else "unit", "ended": how}, end)


def eh_planned_publish(c, now):
    """Ends what ran out; state["planned_work"] for the pages and the alerts."""
    p = eh_planned(c)
    changed = False
    for uid, rec in list(p["units"].items()):
        if rec["until"] <= now:
            p["units"].pop(uid)
            eh_planned_end(c, uid, rec, rec["until"], "by itself")
            changed = True
    if p["network"] and p["network"]["until"] <= now:
        rec, p["network"] = p["network"], None
        eh_planned_end(c, "network", rec, rec["until"], "by itself")
        changed = True
    if changed:
        eh_meta(c, "planned_work", p)
    state["planned_work"] = {"network": p["network"], "minutes": list(EH_PLANNED_MINUTES),
                             "units": {u: {**r, "name": (eh["units"].get(u) or {}).get("name") or u} for u, r in p["units"].items()}}


def eh_planned_apply(c, uid, unit, now):
    """After a verdict is made (and any acknowledgement): grey Planned Work
    while it covers the unit; the checks underneath stay as they are."""
    rec = eh_planned_for(uid, now)
    if not rec:
        return
    v = unit["verdict"]
    under = v.get("raw") or v["state"]
    until = datetime.fromtimestamp(rec["until"]).strftime("%H:%M")
    v.update(raw=under, state="planned", word="Planned Work", planned_until=rec["until"], planned_scope=rec["scope"],
             sentence=f"Planned Work until {until}" + (" (whole network)" if rec["scope"] == "network" else "")
             + ("." if under == "healthy" else f"; meanwhile our checks say: {v['sentence']}"))
    for b in v.get("buckets") or []:
        if b["state"] in ("warn", "bad", "acked"):
            b["state"], b["word"] = "acked", "Planned Work"


def eh_ack_apply(c, uid, unit, now):
    """After a verdict is made: its failing checks, how they clear, and an
    acknowledgement that still covers them (state "acked")."""
    v = unit["verdict"]
    # The checks that make a unit Needs a Look (the router's are all of its
    # checks). Not the others (24 Nov 2026: Firewalla's own label failing
    # during a routine check-in counted as "another check", so an
    # acknowledged unit turned yellow again each time).
    looked = v["checks"] if unit.get("type") == "router" else [ch for ch in v["checks"] if ch.get("look")]
    keys = sorted({ch["key"] for ch in looked if ch["ok"] is False})
    unit["look_keys"] = keys
    hints = [EH_CLEARS.get(k.split("_")[0]) for k in keys]
    v["clears"] = "; ".join(dict.fromkeys(h for h in hints if h)) if v["state"] == "look" else ""
    acks = eh_acks(c)
    a = acks.get(uid)
    if not a:
        return
    if not a.get("keys") and keys and v["state"] == "look":
        # An acknowledgement saved from 24 to 28 Nov 2026 covers no check (see
        # eh_verdict's "look"): it takes the checks failing now, which are the
        # ones it was pressed for unless something else has gone wrong since.
        a["keys"] = keys
        eh_meta(c, "look_acks", acks)
    if v["state"] != "look":
        # Cleared by itself only when none of the checks it covered still fail:
        # after a restart every unit reads Healthy for its first 30 s (the
        # Needs a Look hold) while those checks already fail again (23 Nov
        # 2026: a rebuild dropped the owner's three acknowledgements). Nor
        # when nothing was checked this time: the controller stopped listing
        # the unit for a moment, which says nothing about what it covered.
        # (One that covers no check, saved from 24 to 28 Nov 2026, counts as
        # covering whatever fails now, so the hold doesn't drop it either.)
        if looked and not set(keys) & set(a.get("keys") or keys):
            acks.pop(uid, None)      # the next time is fresh
            eh_meta(c, "look_acks", acks)
        return
    if set(keys) <= set(a.get("keys") or []):
        at = datetime.fromtimestamp(a["at"]).strftime("%d %b %H:%M")
        v.update(raw="look", state="acked", word="Acknowledged", acked=a["at"],
                 sentence=v["sentence"].replace("Needs a Look: ", f"Needs a Look, acknowledged {at}: ", 1))
        for b in v["buckets"]:
            if b["state"] == "warn":
                b["state"], b["word"] = "acked", "Acknowledged"


def eh_unit_history(c, now):
    """Each unit's other history for its popup (23 Nov 2026): cable drops,
    speed changes, mesh signal going weak, restarts and firmware updates in
    the last 7 days, as summary lines, and the latest 10 events."""
    since = now - EH_EVENTS_SHOWN
    out = {}
    rows = c.execute("SELECT * FROM unit_events WHERE at>=? AND kind IN ('cable','speed','mesh','restart','firmware','port','poe','errors','fan','temperature',"
                     "'link','cloud','wan','failover','cpu','memory','planned') ORDER BY at DESC", (since,)).fetchall()
    by_unit = {}
    for r in rows:
        by_unit.setdefault(r["unit_id"], []).append(r)
    when = lambda t: datetime.fromtimestamp(t).strftime("%d %b %H:%M")
    for uid, events in by_unit.items():
        lines = []
        drops = [r for r in events if r["kind"] == "cable" and r["after"] == "down"]
        if drops:
            day = sum(r["at"] >= now - 86400 for r in drops)
            line = f"cable dropped {len(drops)} time{'s' if len(drops) != 1 else ''} in 7 days ({day} in 24 h), last {when(drops[0]['at'])}"
            if len(drops) >= 3:
                hours = Counter(datetime.fromtimestamp(r["at"]).hour // 2 * 2 for r in drops)
                h, n = hours.most_common(1)[0]
                if n >= 2 and n * 3 >= len(drops):
                    line += f", mostly {h:02d}:00-{h + 2:02d}:00"
            lines.append(line)
        speeds = [r for r in events if r["kind"] == "speed"]
        if speeds:
            low = min(float(r["after"]) for r in speeds)
            lines.append(f"cable speed changed {len(speeds)} time{'s' if len(speeds) != 1 else ''}, lowest {eh_speed(low)}")
        weak = [r for r in events if r["kind"] == "mesh" and json.loads(r["detail"] or "{}").get("weak")]
        if weak:
            lines.append(f"mesh signal went weaker than {EH_MESH_WEAK} dBm {len(weak)} time{'s' if len(weak) != 1 else ''}")
        # A switch's ports: each unit's port by name, the rest counted.
        downs = [r for r in events if r["kind"] == "port" and r["after"] == "down"]
        if downs:
            info = lambda r: json.loads(r["detail"] or "{}")
            named = Counter(info(r)["port"] + (f" ({info(r)['unit']})" if info(r).get("unit") else "") for r in downs if info(r).get("unit") or info(r).get("lan"))
            for label, n in named.most_common(4):
                lines.append(f"{label} went down {n} time{'s' if n != 1 else ''}")
            rest = [r for r in downs if not info(r).get("unit") and not info(r).get("lan")]
            if rest:
                lines.append(f"{len({info(r)['port'] for r in rest})} other port{'s' if len({info(r)['port'] for r in rest}) != 1 else ''} went down {len(rest)} time{'s' if len(rest) != 1 else ''} (clients switching off or asleep)")
        errs = [r for r in events if r["kind"] == "errors"]
        if errs:
            lines.append("errors started on " + ", ".join(sorted({json.loads(r["detail"] or "{}").get("port", "?") for r in errs})))
        poes = [r for r in events if r["kind"] == "poe"]
        if poes:
            lines.append(f"PoE changed {len(poes)} time{'s' if len(poes) != 1 else ''} on {len({json.loads(r['detail'] or '{}').get('port') for r in poes})} port{'s' if len({json.loads(r['detail'] or '{}').get('port') for r in poes}) != 1 else ''}")
        temps = [r for r in events if r["kind"] == "temperature"]
        if temps:
            lines.append(f"temperature between {min(min(float(r['before']), float(r['after'])) for r in temps):.0f} and {max(max(float(r['before']), float(r['after'])) for r in temps):.0f} °C")
        for r in [r for r in events if r["kind"] == "fan"][:1]:
            lines.append(f"fan {r['before']} → {r['after']} on {when(r['at'])}")
        # The router: its internet connections, traffic moving, its links, its load.
        moves = [r for r in events if r["kind"] == "failover"]
        if moves:
            lines.append(f"traffic moved {len(moves)} time{'s' if len(moves) != 1 else ''}, last {moves[0]['before']} → {moves[0]['after']} {when(moves[0]['at'])}")
        fails = Counter(json.loads(r["detail"] or "{}").get("wan", "?") for r in events if r["kind"] == "wan" and r["after"] != "working")
        for wan, n in fails.most_common():
            lines.append(f"{wan} stopped working {n} time{'s' if n != 1 else ''}")
        for kind, what in (("link", "the dashboard lost touch with it"), ("cloud", "Firewalla's cloud lost it")):
            n = sum(r["kind"] == kind and r["after"] in ("down", "offline") for r in events)
            if n:
                lines.append(f"{what} {n} time{'s' if n != 1 else ''}")
        for kind, what in (("cpu", f"CPU busy over {EH_ROUTER_BUSY}% for 5 minutes"), ("memory", "memory low")):
            n = sum(r["kind"] == kind and r["after"] in ("busy", "high") for r in events)
            if n:
                lines.append(f"{what} {n} time{'s' if n != 1 else ''}")
        plans = [r for r in events if r["kind"] == "planned" and r["after"] == "on"]
        if plans:
            lines.append(f"Planned Work {len(plans)} time{'s' if len(plans) != 1 else ''}, last {when(plans[0]['at'])}")
        boots = [r for r in events if r["kind"] == "restart"]
        if boots:
            lines.append(f"restarted {len(boots)} time{'s' if len(boots) != 1 else ''}, last {when(boots[0]['at'])}")
        for r in [r for r in events if r["kind"] == "firmware"][:1]:
            lines.append(f"firmware {r['before']} → {r['after']} on {when(r['at'])}")
        out[uid] = {"lines": lines, "total": len(events),
                    "events": [{"at": r["at"], "kind": r["kind"], "before": r["before"], "after": r["after"], **json.loads(r["detail"] or "{}")} for r in events[:10]]}
    return out


# ------------------------------------------------------------
# INTERNET CONNECTION HISTORY (owner, 23 Nov 2026, the unit history's last
# step): per connection, spells of packet loss and of slow answers, recorded
# quietly in unit_events as "WAN:<interface>" (one event when a spell ends:
# its start, minutes and worst value), from the Status history's minutes.
# Loss: the router's own ping test, on both connections. Latency: the
# dashboard's timed connections, so only the connection carrying traffic.
# Outages, failovers and speed tests have their own records (the WAN uptime
# recorder, the speed-test history); the Internet page joins them up.
# ------------------------------------------------------------
EH_WAN_LOSS = 0.10       # a minute losing 10% of the router's pings or more (its own alert limit; 1 of 10)
EH_WAN_SLOW_MS = 100     # a minute answering in 100 ms or more (usually under 20 ms)
EH_WAN_KEY = "wan_spells"


def eh_wan_spells(c, now):
    """Every 2 s with the verdicts; acts once per finished minute. The first
    run goes back over the 24 hours of minutes the Status history keeps."""
    import status as _status
    wans = (state.get("internet") or {}).get("wans") or {}
    if not wans or not _status.status_history.get("loaded"):
        return
    hist = eh_look_history(c).setdefault(EH_WAN_KEY, {})
    done = hist.get("done") or now - 86400
    if "since" not in hist:
        hist["since"] = done
    upto = (now - 5) // 60 * 60 - 60          # the last finished minute
    if upto <= done:
        return
    with _status.status_lock:
        minutes = sorted((int(k), dict(b)) for k, b in _status.status_history["minutes"].items() if done < int(k) <= upto)
    open_ = hist.setdefault("open", {})
    for at, b in minutes:
        in_use = b.get("in_use") or []
        for key, w in wans.items():
            unit = {"name": w.get("provider") or key, "type": "wan"}
            loss = (b.get("loss") or {}).get(key) or 0
            ms = b.get("ms") if in_use == [key] else None
            for kind, value, bad in (("loss", round(loss * 100), loss >= EH_WAN_LOSS), ("latency", ms, ms is not None and ms >= EH_WAN_SLOW_MS)):
                spell = open_.get(f"{kind}|{key}")
                if bad and spell and at - spell["last"] <= 60:
                    spell.update(last=at, worst=max(spell["worst"], value))
                    continue
                if spell:
                    eh_event(c, "WAN:" + key, unit, kind, None, None, spell["worst"],
                             {"start": spell["start"], "minutes": round((spell["last"] + 60 - spell["start"]) / 60), "wan": unit["name"]}, spell["last"] + 60)
                    open_.pop(f"{kind}|{key}")
                if bad:
                    open_[f"{kind}|{key}"] = {"start": at, "last": at, "worst": value}
    hist["done"] = upto
    eh["look_dirty"] = True


def eh_wan_events(key, since):
    """One connection's recorded spells since then, newest first, and since
    when they are recorded."""
    with eh_lock, eh_db() as c:
        rows = c.execute("SELECT * FROM unit_events WHERE unit_id=? AND at>=? ORDER BY at DESC", ("WAN:" + key, since)).fetchall()
        began = (eh_look_history(c).get(EH_WAN_KEY) or {}).get("since")
    return [{"at": r["at"], "kind": r["kind"], "worst": float(r["after"]), **json.loads(r["detail"] or "{}")} for r in rows], began


def eh_speed(mbps):
    return "--" if not mbps else f"{mbps / 1000:g} Gb/s" if mbps >= 1000 else f"{mbps:g} Mb/s"


def eh_look_checks(c, uid, unit, raw, norm, now):
    """Needs a Look checks for one access point, as checklist rows."""
    out = []
    add = lambda key, name, ok, value: out.append({"key": key, "name": name, "ok": ok, "value": value, "hard": False, "look": True})
    if not raw:
        return out   # the controller doesn't list it: nothing to judge
    hist = eh_look_history(c).setdefault(uid, {})
    def mark():
        eh["look_dirty"] = True
    # Its cable's speed, against the best this AP has had (its own port).
    primary = norm.get("primary_interface")
    eth = (raw.get("eths") or {}).get(primary) or {}
    speed = safe_number(eth.get("linkSpeed"))
    if str(raw.get("backhaul_state") or raw.get("backhaulState") or "").lower() == "ethernet" or eth.get("connected"):
        if speed and speed > (hist.get("best_speed") or 0):
            hist["best_speed"] = speed
            mark()
        # Unit history (23 Nov 2026): every change of its cable's speed.
        if speed and hist.get("last_speed") and speed != hist["last_speed"]:
            eh_event(c, uid, unit, "speed", None, f"{hist['last_speed']:g}", f"{speed:g}", {"port": primary}, now)
        if speed and speed != hist.get("last_speed"):
            hist["last_speed"] = speed
            mark()
        best = hist.get("best_speed")
        if speed:
            add("speed", "Cable Speed", not (best and speed < best),
                f"{eh_speed(speed)}" + (f", it has run at {eh_speed(best)}" if best and speed < best else " (its best)"))
        # Link flapping: its cable going down and up.
        up = eth.get("connected") is True
        if "link_up" in hist and hist["link_up"] != up:
            hist.setdefault("flaps", []).append(now)
            eh_event(c, uid, unit, "cable", None, "up" if hist["link_up"] else "down", "up" if up else "down", {"port": primary, "speed": speed}, now)
            mark()
        if hist.get("link_up") != up:
            hist["link_up"] = up
            mark()
        flaps = [t for t in hist.get("flaps") or [] if now - t <= 3600]
        if len(flaps) != len(hist.get("flaps") or []):
            hist["flaps"] = flaps
            mark()
        add("flaps", "Cable Steady", len(flaps) < EH_FLAP_LIMIT,
            "no drops in the last hour" if not flaps else f"went down or up {len(flaps)} time{'s' if len(flaps) != 1 else ''} in the last hour")
    elif norm.get("mesh_rssi") is not None:
        rssi = norm["mesh_rssi"]
        weak = rssi < EH_MESH_WEAK
        if "mesh_weak" in hist and hist["mesh_weak"] != weak:
            eh_event(c, uid, unit, "mesh", None, hist.get("mesh_rssi"), rssi, {"weak": weak}, now)
        if hist.get("mesh_weak") != weak:
            hist["mesh_weak"], hist["mesh_rssi"] = weak, rssi
            mark()
        add("mesh", "Mesh Signal", rssi >= EH_MESH_WEAK, f"{rssi} dBm" + ("" if rssi >= EH_MESH_WEAK else f", weaker than {EH_MESH_WEAK} dBm"))
    # Its radios: on, settings unchanged, channel settled.
    live = norm.get("radios_live") or {}
    radios = hist.setdefault("radios", {})
    # For the history: whether the router just pushed settings to it, how
    # busy each band is, and 6 GHz puncturing (parts of a wide channel
    # switched off because of interference; 0 = none).
    pushed_at = safe_number(raw.get("lastConfigTs"))
    pushed = bool(pushed_at and 0 <= now - pushed_at <= EH_PUSH_WINDOW)
    util = ap_air_busy(raw)
    pbits = {w.get("band"): w.get("pBitmap") for w in (raw.get("wifis") or {}).values() if isinstance(w, dict) and "pBitmap" in w}
    eh.setdefault("radios_now", {})[uid] = {"name": unit.get("name"), **{b: {"channel": r.get("channel"), "width": r.get("width_mhz"), "power": r.get("tx_power")}
                                                                    for b, r in live.items()}}
    for band, label in EH_BANDS.items():
        r, was = live.get(band), radios.get(band)
        if r is None:
            if was:
                add("radio_" + band, f"{label} Radio", False, "off: it isn't broadcasting")
            continue
        if not was:
            radios[band] = {"width": r.get("width_mhz"), "power": r.get("tx_power"), "channel": r.get("channel"), "changes": []}
            mark()
            was = radios[band]
        notes = []
        detail = {"channel": r.get("channel"), "width": r.get("width_mhz"), "power": r.get("tx_power"), "use": util.get(band), "pushed": pushed}
        for key, field, unit_ in (("width", "width_mhz", " MHz"), ("power", "tx_power", "")):
            if r.get(field) is not None and was.get(key) is not None and r.get(field) != was.get(key):
                eh_event(c, uid, unit, key, band, f"{was[key]:g}", f"{r[field]:g}", detail, now)
                was[key] = r.get(field)
                mark()
            elif was.get(key) is None and r.get(field) is not None:
                was[key] = r.get(field)
                mark()
        if r.get("channel") != was.get("channel"):
            was.setdefault("changes", []).append(now)
            if was.get("channel") is not None and r.get("channel") is not None:
                if eh_radar_worked_out(band, was["channel"], ((norm.get("radio_config") or {}).get(band) or {}).get("channel"), pushed):
                    detail = {**detail, "radar": "worked out"}
                eh_event(c, uid, unit, "channel", band, f"{was['channel']:g}", f"{r['channel']:g}", detail, now)
            was["channel"] = r.get("channel")
            mark()
        if band in pbits and pbits[band] != was.get("pbitmap", pbits[band]):
            eh_event(c, uid, unit, "puncture", band, was.get("pbitmap"), pbits[band], detail, now)
        if band in pbits and pbits[band] != was.get("pbitmap"):
            was["pbitmap"] = pbits[band]
            mark()
        changes = [t for t in was.get("changes") or [] if now - t <= 86400]
        if len(changes) != len(was.get("changes") or []):
            was["changes"] = changes
            mark()
        if len(changes) >= EH_CHANNEL_LIMIT:
            pair = eh_channel_pair(c, uid, band, now - 86400)
            notes.append(f"changed channel {len(changes)} times in 24 h{', mostly ' + pair if pair else ''} ({EH_CHANNEL_WHY[band]})")
        add("radio_" + band, f"{label} Radio", not notes,
            f"channel {r.get('channel'):g}, {r.get('width_mhz') or '--'} MHz, power {r.get('tx_power') if r.get('tx_power') is not None else '--'}"
            + (": " + "; ".join(notes) if notes else ""))
    # Networks broadcasting (its own radios, not mesh): every network name it
    # has had is still on. "forwarding" = the radio is passing traffic.
    ssids_now = sorted({a.get("ssid") for a in (raw.get("aps") or {}).values()
                        if isinstance(a, dict) and a.get("mode") == "ap" and not a.get("mesh") and a.get("ssid")
                        and a.get("linkState") in (None, "forwarding")})
    known = hist.setdefault("ssids", [])
    for name in ssids_now:
        if name not in known:
            known.append(name)
            mark()
    # A name gone for a day was most likely taken off on purpose: forgotten.
    gone = hist.setdefault("ssid_gone", {})
    for name in list(known):
        if name in ssids_now:
            if gone.pop(name, None) is not None:
                mark()
        else:
            gone.setdefault(name, now)
            if now - gone[name] > 86400:
                known.remove(name)
                gone.pop(name, None)
                mark()
    # Backhaul Mode (D-996): Wired Only, or it keeps a standby 6 GHz link and
    # follows a neighbouring AP's channel (Firewalla support, 24 Nov 2026).
    mode = norm.get("backhaul_mode")
    if mode in ("automatic", "wired_only"):
        add("backhaul", "Backhaul Mode", mode == "wired_only",
            "Wired Only" if mode == "wired_only" else "Automatic: it follows a neighbouring AP's 6 GHz channel (set Wired Only)")
    if known:
        missing = [n for n in known if n not in ssids_now]
        add("ssids", "Networks Broadcasting", not missing,
            ", ".join(ssids_now) if not missing else f"{', '.join(missing)} not broadcasting" + (f" (on: {', '.join(ssids_now)})" if ssids_now else ""))
    # How busy its radio channels are (D-989: Firewalla's number is the free
    # share, turned round): shown, not judged yet. The 85-100% "on every AP"
    # of 22 Nov 2026 was the free share; no norm chosen since.
    util = ap_air_busy(raw)
    if util:
        add("airtime", "Channel Use", None, " · ".join(f"{EH_BANDS.get(b, b)} {util[b]}%" for b in ("2g", "5g", "6g") if b in util))
    # The unit itself: CPU (5 minutes over 80%), memory and storage left,
    # radio temperature (Firewalla's temperature level above 0).
    cpu = safe_number(raw.get("cpu"))
    if cpu is not None:
        ch = unit.setdefault("cpu_hist", [])
        ch.append((now, cpu))
        del ch[:-150]   # 5 minutes, 2 s apart
        busy = len(ch) >= 120 and min(x for _, x in ch) > EH_CPU_BUSY
        add("cpu", "CPU", not busy, f"{cpu:.0f}%" + (f", over {EH_CPU_BUSY}% for 5 minutes" if busy else ""))
    mem = safe_number(raw.get("freeMem"))
    if mem is not None:
        add("memory", "Memory Free", mem >= EH_FREE_LOW, f"{mem * 100:.0f}% free")
    disk = safe_number(raw.get("freeOverlayfs"))
    if disk is not None:
        add("storage", "Storage Free", disk >= EH_FREE_LOW, f"{disk * 100:.0f}% free")
    wifis = [w for w in (raw.get("wifis") or {}).values() if isinstance(w, dict) and w.get("temp") is not None]
    if wifis:
        hot = [w for w in wifis if (safe_number(w.get("tempLevel")) or 0) > 0]
        add("temperature", "Radio Temperature", not hot,
            " · ".join(f"{EH_BANDS.get(w.get('band'), w.get('band'))} {w['temp']} °C" for w in sorted(wifis, key=lambda w: str(w.get("band"))))
            + (": Firewalla says too warm" if hot else ""))
    # Firmware: the same as most of the other access points.
    versions = Counter(u.get("firmware") for o, u in eh["units"].items() if u.get("type") == "ap" and u.get("firmware") and u["label"] != EH_NOT_REPORTED)
    mine = unit.get("firmware")
    if mine and len(versions) > 1:
        common, n = versions.most_common(1)[0]
        add("firmware", "Firmware Like the Others", mine == common or versions[mine] >= n,
            f"{mine}" + ("" if mine == common or versions[mine] >= n else f"; most access points have {common}"))
    elif mine:
        add("firmware", "Firmware Like the Others", True, f"{mine} (all the same)")
    return out


EH_SW_HOT = 60                 # °C: a Switch X over this needs a look
EH_POE_FULL = 0.9              # share of the PoE budget in use
EH_PORT_ERRORS = 100           # error or discard frames on one port in an hour


def eh_switch_look_checks(c, uid, unit, raw, norm, now):
    """Needs a Look checks for one Switch X (22 Nov 2026, owner: the Switch X
    table): its uplink, its ports to other units and their errors, its PoE
    budget, fan, temperature, fault light and firmware."""
    out = []
    add = lambda key, name, ok, value: out.append({"key": key, "name": name, "ok": ok, "value": value, "hard": False, "look": True})
    if not raw:
        return out
    hist = eh_look_history(c).setdefault(uid, {})
    ports = {str(p.get("port")): p for p in raw.get("ports") or [] if isinstance(p, dict)}
    # Its uplink: the port STP calls root (the way to the router).
    root = next((p for p in ports.values() if ((p.get("stp") or {}).get("portRole") or "").lower() == "root"), None)
    if root:
        name, up, speed = root.get("port"), root.get("linkUp") is True, safe_number(root.get("linkSpeed"))
        if speed and speed > (hist.get("best_speed") or 0):
            hist["best_speed"] = speed
            eh["look_dirty"] = True
        # Unit history (23 Nov 2026): its uplink's speed changes.
        if speed and hist.get("last_speed") and speed != hist["last_speed"]:
            eh_event(c, uid, unit, "speed", None, f"{hist['last_speed']:g}", f"{speed:g}", {"port": f"port {name}"}, now)
        if speed and speed != hist.get("last_speed"):
            hist["last_speed"] = speed
            eh["look_dirty"] = True
        best = hist.get("best_speed")
        add("uplink", "Uplink Port", up, f"port {name} " + ("up" if up else "down"))
        if speed:
            add("speed", "Uplink Speed", not (best and speed < best),
                f"{eh_speed(speed)}" + (f", it has run at {eh_speed(best)}" if best and speed < best else " (its best)"))
        if "link_up" in hist and hist["link_up"] != up:
            hist.setdefault("flaps", []).append(now)
            eh_event(c, uid, unit, "cable", None, "up" if hist["link_up"] else "down", "up" if up else "down", {"port": f"port {name} (uplink)", "speed": speed}, now)
        hist["link_up"] = up
        flaps = [t for t in hist.get("flaps") or [] if now - t <= 3600]
        hist["flaps"] = flaps
        add("flaps", "Uplink Steady", len(flaps) < EH_FLAP_LIMIT,
            "no drops in the last hour" if not flaps else f"went down or up {len(flaps)} time{'s' if len(flaps) != 1 else ''} in the last hour")
    # Ports to other units (its other switches and APs): up. A port is one when
    # its own client list has an AP or another switch (Firewalla's own list
    # of equipment ports leaves some out: Switch X #2's APs on ports 3 and 4,
    # 22 Nov 2026). A port between switches sees the units behind it too, so
    # it is named by the switch; the uplink isn't one of these.
    aps = state.get("access_points") or {}
    sws = state.get("switches") or {}
    known_units = {**{str(k).upper(): a.get("name") for k, a in aps.items()}, **{str(k).upper(): w.get("name") for k, w in sws.items()}}
    gear, names = [], {}
    for p, info in ((norm.get("ports") or {}).items()):
        if root is not None and str(p) == str(root.get("port")):
            continue
        macs = {str(m).upper() for m in info.get("connected_macs") or []}
        on = [known_units[m] for m in macs if m in known_units and m != uid]
        if on:
            gear.append(str(p))
            switches_on = [known_units[m] for m in macs if m in sws and m != uid]
            names[str(p)] = ", ".join(sorted(switches_on or on, key=natural_key))
    gear.sort(key=lambda x: int(x) if x.isdigit() else 0)
    # Remember them: a port to a unit that went down no longer lists it.
    # Forgotten after a day without it (the unit moved, or was taken away).
    was = hist.setdefault("gear_ports", {})
    for p in gear:
        if not isinstance(was.get(p), dict) or was[p].get("name") != names[p] or now - was[p].get("seen", 0) > 600:
            was[p] = {"name": names[p], "seen": now}
            eh["look_dirty"] = True
    for p, rec in list(was.items()):
        if not isinstance(rec, dict) or now - rec.get("seen", 0) > 86400:
            was.pop(p, None)
            eh["look_dirty"] = True
        elif p not in gear and p in ports:
            gear.append(p)
            names[p] = rec["name"]
    down = [p for p in gear if p in ports and ports[p].get("linkUp") is False]
    # Unit history (23 Nov 2026): each port going down and up (a unit's port
    # named by the unit), and each port's PoE starting or stopping.
    rec_up, rec_poe = hist.setdefault("ports_up", {}), hist.setdefault("ports_poe", {})
    for p, info in ports.items():
        if root is not None and p == str(root.get("port")):
            continue   # the uplink is recorded above
        up_now = info.get("linkUp") is True
        if p in rec_up and rec_up[p] != up_now:
            eh_event(c, uid, unit, "port", None, "up" if rec_up[p] else "down", "up" if up_now else "down",
                     {"port": f"port {p}", "unit": names.get(p) or (was.get(p) or {}).get("name"), "speed": safe_number(info.get("linkSpeed"))}, now)
        if rec_up.get(p) != up_now:
            rec_up[p] = up_now
            eh["look_dirty"] = True
        poe_now = info.get("poeStatus")
        if poe_now is not None:
            if p in rec_poe and rec_poe[p] != poe_now:
                eh_event(c, uid, unit, "poe", None, rec_poe[p], poe_now, {"port": f"port {p}", "unit": names.get(p) or (was.get(p) or {}).get("name")}, now)
            if rec_poe.get(p) != poe_now:
                rec_poe[p] = poe_now
                eh["look_dirty"] = True
    if gear:
        add("gear_ports", "Ports to Other Units", not down,
            f"{len(gear) - len(down)} of {len(gear)} up" if not down else "; ".join(f"port {p}" + (f" ({names[p]})" if names.get(p) else "") + " down" for p in down))
    # Errors and discards per port, over the last hour.
    errs = unit.setdefault("port_errors", {})
    noisy = []
    for p, info in ports.items():
        total = sum(safe_number(info.get(k)) or 0 for k in ("rxErrorFrames", "txErrorFrames", "rxDiscardFrames", "txDiscardFrames"))
        hist_p = errs.setdefault(p, [])
        if hist_p and total < hist_p[-1][1]:
            hist_p.clear()   # counters reset (a restart)
        if not hist_p or now - hist_p[-1][0] >= 60:
            hist_p.append((now, total))
        while hist_p and now - hist_p[0][0] > 3600:
            hist_p.pop(0)
        if len(hist_p) >= 2 and hist_p[-1][1] - hist_p[0][1] >= EH_PORT_ERRORS:
            noisy.append(f"port {p} {hist_p[-1][1] - hist_p[0][1]:.0f}")
    # Unit history: a port starting to have errors (and stopping).
    was_noisy, now_noisy = set(hist.get("noisy_ports") or []), {x.split()[1] for x in noisy}
    for p in now_noisy - was_noisy:
        n = next(x.split()[2] for x in noisy if x.split()[1] == p)
        eh_event(c, uid, unit, "errors", None, "0", n, {"port": f"port {p}"}, now)
    if now_noisy != was_noisy:
        hist["noisy_ports"] = sorted(now_noisy)
        eh["look_dirty"] = True
    add("port_errors", "Port Errors", not noisy, "none in the last hour" if not noisy else ", ".join(noisy) + " in the last hour")
    # PoE budget.
    used, budget = safe_number(norm.get("poe_used_watts")), safe_number(norm.get("poe_budget_watts"))
    if budget:
        delivering = sum(1 for p in ports.values() if p.get("poeStatus") == "delivering")
        add("poe", "PoE Budget", (used or 0) < budget * EH_POE_FULL,
            f"{used or 0:.1f} W of {budget:.0f} W" + (f" to {delivering} port{'s' if delivering != 1 else ''}" if delivering else ""))
    # The unit: fan, temperature, fault light, firmware like the other switches.
    st = raw.get("systemStatus") or {}
    fan = str(st.get("fanStatus") or norm.get("fan_status") or "")
    if fan:
        if hist.get("fan") and hist["fan"] != fan:
            eh_event(c, uid, unit, "fan", None, hist["fan"], fan, {}, now)
        if hist.get("fan") != fan:
            hist["fan"] = fan
            eh["look_dirty"] = True
        speed = st.get("fanSpeedPercentage")
        add("fan", "Fan", fan.lower() == "ok", f"{fan}" + (f", {speed}%" if speed is not None else ""))
    temp = safe_number(st.get("temperature") if st.get("temperature") is not None else norm.get("temperature"))
    if temp is not None:
        # Unit history: a step of 5 °C or more from the last one recorded.
        last_t = hist.get("temp_rec")
        if last_t is not None and abs(temp - last_t) >= EH_TEMP_STEP:
            eh_event(c, uid, unit, "temperature", None, f"{last_t:.0f}", f"{temp:.0f}", {"hot": temp > EH_SW_HOT}, now)
        if last_t is None or abs(temp - last_t) >= EH_TEMP_STEP:
            hist["temp_rec"] = temp
            eh["look_dirty"] = True
        add("temperature", "Temperature", temp <= EH_SW_HOT, f"{temp:.0f} °C" + (f", over {EH_SW_HOT} °C" if temp > EH_SW_HOT else ""))
    fault = str((raw.get("ledStatus") or {}).get("faultLED") or "")
    if fault:
        add("fault", "Fault Light", fault.lower() == "dark", "off" if fault.lower() == "dark" else f"on ({fault})")
    versions = Counter(u.get("firmware") for o, u in eh["units"].items() if u.get("type") == "switch" and u.get("firmware") and u["label"] != EH_NOT_REPORTED)
    mine = unit.get("firmware")
    if mine:
        common, n = versions.most_common(1)[0] if versions else (mine, 1)
        same = mine == common or versions[mine] >= n
        add("firmware", "Firmware Like the Others", same,
            f"{mine}" + (" (all the same)" if len(versions) <= 1 else "" if same else f"; most switches have {common}"))
    return out


# ------------------------------------------------------------
# THE ROUTER'S VERDICT (22 Nov 2026, owner: the Router table)
#
# Firewalla gives the router no health word, so its verdict is our checks
# alone. The dashboard's tunnel is OUR link to it, not the router: on its own
# a broken tunnel is Needs a Look ("can't reach it, but..."). Outage only when
# the tunnel is down AND a second, independent sign agrees: Firewalla's cloud
# says it's offline, or traffic no longer flows through it (the NAS's own
# internet pings). Buckets line up with the other tables: Reachable,
# Connection (its internet connections), Power (not reported), Ports (its LAN
# ports in use), System (CPU, memory, firmware).
# ------------------------------------------------------------
ROUTER_UID = "ROUTER"
EH_ROUTER_TUNNEL = 30          # s without live stats from the router
EH_ROUTER_PINGS = 120          # s without a good ping through it
EH_ROUTER_CLOUD = 900          # s Firewalla's cloud may go without hearing it
EH_ROUTER_BUSY = 90            # % CPU for 5 minutes, or memory used


def eh_wan_failures(failures):
    """The router's failed tests as words: [{type: ping, target: 1.1.1.1}, ...]
    -> "ping to 1.1.1.1, 9.9.9.9 and 8.8.8.8"."""
    by = {}
    for f in failures or []:
        if isinstance(f, dict):
            by.setdefault(str(f.get("type") or "test"), []).append(str(f.get("target") or "")) 
        else:
            by.setdefault(str(f), [])
    join = lambda xs: xs[0] if len(xs) == 1 else ", ".join(xs[:-1]) + " and " + xs[-1]
    return "; ".join(f"{t} to {join([x for x in ts if x])}" if any(ts) else t for t, ts in by.items())


def eh_router_checks(c, unit, now):
    out = []
    add = lambda key, name, ok, value, hard=False: out.append({"key": key, "name": name, "ok": ok, "value": value, "hard": hard})
    hist = eh_look_history(c).setdefault(ROUTER_UID, {})
    age = now - float(state.get("last_update") or 0)
    tunnel_ok = bool(state.get("connected")) and age <= EH_ROUTER_TUNNEL
    add("tunnel", "Dashboard Reaches It", tunnel_ok, f"live stats {fmt_duration_short(age)} old" if age < 86400 else "no live stats", hard=True)
    # Unit history (23 Nov 2026): what changed since the last look, recorded
    # quietly (rec = the last state of each).
    rec = hist.setdefault("rec", {})
    def note(key, value, kind, before, after, detail=None):
        if key in rec and rec[key] != value:
            eh_event(c, ROUTER_UID, unit, kind, None, before(rec[key]) if callable(before) else before, after, detail or {}, now)
        if rec.get(key) != value:
            rec[key] = value
            eh["look_dirty"] = True
    # Down only once it has been down for the 6 s the verdict waits too (28 Nov
    # 2026: every two-second reconnect of the live stream was recorded, and the
    # History read "the dashboard lost touch with it 147 times").
    if tunnel_ok:
        rec.pop("tunnel_down_at", None)
    else:
        rec.setdefault("tunnel_down_at", now)
    tunnel_steady = tunnel_ok or now - rec["tunnel_down_at"] < EH_FAIL_HOLD
    note("tunnel", tunnel_steady, "link", lambda was: "up" if was else "down", "up" if tunnel_steady else "down")
    # The router's 5 GHz DFS switch (D-1402, D-1403): a fact here, never a
    # Needs a Look (Wi-Fi Radios says when hand-set DFS channels need it on,
    # D-1407).
    wifi = state.get("wifi_settings") or {}
    if "dfs_on" in wifi:
        add("dfs", "5 GHz DFS Channels", True, "On" if wifi["dfs_on"] else "Off")
    box = state.get("msp_box") or {}
    if box:
        seen = safe_number(box.get("last_seen"))
        online = box.get("online") is not False and (not seen or now - seen <= EH_ROUTER_CLOUD)
        add("cloud", "Firewalla's Cloud Sees It", online,
            ("online" if box.get("online") is not False else "offline") + (f", last heard {eh_ago(now - seen)}" if seen else ""), hard=True)
        note("cloud", online, "cloud", lambda was: "online" if was else "offline", "online" if online else "offline")
    else:
        add("cloud", "Firewalla's Cloud Sees It", None, "not read yet", hard=True)
    try:
        import status as _status   # here: status imports from this module's neighbours
        ok_at = _status.ping_status.get("ok_at")
    except Exception:
        ok_at = None
    add("routing", "Traffic Flows Through It", None if ok_at is None else now - ok_at <= EH_ROUTER_PINGS,
        "not measured yet" if ok_at is None else f"last good ping {eh_ago(now - ok_at)}", hard=True)
    m = state.get("router_metrics") or {}
    up = safe_number(m.get("uptime_seconds"))
    if up is not None:
        if unit.get("uptime") is not None and up < unit["uptime"] - 60:
            unit["restarted_at"] = now
            eh_event(c, ROUTER_UID, unit, "restart", None, round(unit["uptime"]), round(up), {}, now)
        unit["uptime"] = up
    if unit.get("restarted_at") and now - unit["restarted_at"] < 600:
        add("restart", "No Restart", False, f"restarted {eh_ago(now - unit['restarted_at'])}")
    elif up is not None:
        add("restart", "No Restart", True, f"up {fmt_duration_short(up)}")
    # Its internet connections.
    wans = (state.get("internet") or {}).get("wans") or {}
    for key, w in sorted(wans.items()):
        name = w.get("provider") or key
        role = "in use" if w.get("in_use") else (w.get("role") or "standby")
        ok = bool(w.get("carrier")) and w.get("ready") is not False
        add("wan_" + key, name, ok, (f"{role}, working" if ok else f"{role}, " + ("link down" if not w.get("carrier") else "failing the router's tests"
                                     + (f" ({eh_wan_failures(w.get('failures'))})" if w.get("failures") else ""))))
        said = "working" if ok else ("link down" if not w.get("carrier") else "failing tests")
        note("wan_" + key, said, "wan", lambda was: was, said, {"wan": name, "role": role,
             "tests": eh_wan_failures(w.get("failures")) if w.get("failures") else ""})
    # Traffic moving from one connection to the other (a failover, or back).
    in_use = next((w.get("provider") or k for k, w in sorted(wans.items()) if w.get("in_use")), None)
    if in_use:
        note("in_use", in_use, "failover", lambda was: was, in_use)
    # Its LAN ports in use (remembered a day, so one that goes down still counts).
    wan_names = set(wans) | wan_ports()
    # The Gold Pro's own numbering: Port 1 = eth3 ... Port 4 = eth0 (owner, 20 Nov 2026).
    gold = bool((state.get("site") or {}).get("gold_pro"))
    label = lambda n: f"Port {4 - int(n[3:])} ({n})" if gold and re.fullmatch(r"eth[0-3]", n) else n
    used = hist.setdefault("ports", {})
    ports = [p for p in state.get("ports") or [] if p.get("name") and p["name"] not in wan_names]
    for p in ports:
        speed = safe_number(p.get("speed")) or 0
        if p.get("carrier"):
            # Not "rec": note() above keeps its states in rec (27 Nov 2026: the
            # notes after this loop were saved inside the last port's record).
            port_rec = used.get(p["name"]) or {}
            if not port_rec or now - port_rec.get("seen", 0) > 600 or speed > port_rec.get("best", 0):
                used[p["name"]] = {"seen": now, "best": max(speed, port_rec.get("best", 0))}
                eh["look_dirty"] = True
    for name, port_rec in list(used.items()):
        if now - port_rec.get("seen", 0) > 86400:
            used.pop(name)
            eh["look_dirty"] = True
    down = [label(p["name"]) for p in ports if p["name"] in used and not p.get("carrier")]
    slow = [f"{label(p['name'])} at {eh_speed(p.get('speed'))} (was {eh_speed(used[p['name']]['best'])})" for p in ports
            if p.get("carrier") and p["name"] in used and (safe_number(p.get("speed")) or 0) < used[p["name"]].get("best", 0)]
    for p in ports:
        if p["name"] in used:
            note("lan_" + p["name"], bool(p.get("carrier")), "port", lambda was: "up" if was else "down", "up" if p.get("carrier") else "down",
                 {"port": label(p["name"]), "lan": True, "speed": safe_number(p.get("speed"))})
    in_use = [p for p in ports if p["name"] in used]
    if in_use:
        add("lan_ports", "LAN Ports in Use", not down and not slow,
            (f"{len(in_use) - len(down)} of {len(in_use)} up" + (", " + ", ".join(f"{label(p['name'])} {eh_speed(p.get('speed'))}" for p in in_use if p.get("carrier")) if not down else ""))
            if not down and not slow else "; ".join([f"{n} down" for n in down] + slow))
    # The unit: CPU (5 minutes), memory, firmware.
    cpu = safe_number(m.get("cpu_usage_percent"))
    if cpu is not None:
        ch = unit.setdefault("cpu_hist", [])
        ch.append((now, cpu))
        del ch[:-150]
        busy = len(ch) >= 120 and min(x for _, x in ch) > EH_ROUTER_BUSY
        add("cpu", "CPU", not busy, f"{cpu:.0f}%" + (f", over {EH_ROUTER_BUSY}% for 5 minutes" if busy else ""))
        note("cpu_busy", busy, "cpu", lambda was: "busy" if was else "normal", "busy" if busy else "normal", {"pct": round(cpu)})
    mem = safe_number(m.get("memory_usage_percent"))
    if mem is not None:
        add("memory", "Memory Free", mem < EH_ROUTER_BUSY, f"{100 - mem:.0f}% free")
        note("mem_high", mem >= EH_ROUTER_BUSY, "memory", lambda was: "high" if was else "normal", "high" if mem >= EH_ROUTER_BUSY else "normal", {"free": round(100 - mem)})
    if box.get("version"):
        note("firmware", str(box["version"]), "firmware", lambda was: was, str(box["version"]))
        unit["firmware"] = str(box["version"])   # By Unit's Firmware column
        add("firmware", "Firmware", True, str(box["version"]))
    return out


def eh_router_verdict(c, now):
    """The router's one verdict, every 2 s with the other units."""
    unit = eh["units"].get(ROUTER_UID)
    if unit is None:
        unit = eh["units"][ROUTER_UID] = {"type": "router", "name": (state.get("site") or {}).get("router_model") or "Router",
                                          "label": EH_GOOD, "since": now, "seen": now}
    unit["seen"] = now
    checks = eh_router_checks(c, unit, now)
    fails = unit.setdefault("fail_since", {})
    for ch in checks:
        if ch["ok"] is False:
            fails.setdefault(ch["key"], now)
        else:
            fails.pop(ch["key"], None)
    held = lambda key, t: key in fails and now - fails[key] >= t
    tunnel_down = held("tunnel", EH_FAIL_HOLD)
    second = held("cloud", EH_FAIL_HOLD) or held("routing", EH_FAIL_HOLD)
    bad = [ch for ch in checks if ch["ok"] is False and held(ch["key"], EH_LOOK_HOLD if ch["key"] not in ("tunnel", "cloud", "routing") else EH_FAIL_HOLD)]
    if tunnel_down and second and held("tunnel", EH_OWN_ONLY_HOLD):
        state_ = "outage"
        sentence = "The dashboard can't reach it and " + ("Firewalla's cloud says it's offline" if held("cloud", EH_FAIL_HOLD) else "no traffic flows through it") + "."
    elif bad:
        state_ = "look"
        said = []
        for ch in bad:
            if ch["key"] == "tunnel":
                # Each said only when its check really holds (28 Nov 2026: one not
                # measured yet, or never, read as "still").
                holds = lambda key: any(c_["key"] == key and c_["ok"] is True for c_ in checks)
                signs = [x for x in ("Firewalla's cloud still sees it" if holds("cloud") else "", "traffic still flows" if holds("routing") else "") if x]
                said.append("the dashboard can't reach it" + (" (" + ", ".join(signs) + ")" if signs else ""))
            else:
                said += eh_short_router(ch)
        wan_checks = [ch for ch in checks if ch["key"].startswith("wan_")]
        if wan_checks and all(ch in bad for ch in wan_checks):
            # Internet out: the router still works (owner, 22 Nov 2026: yellow,
            # not red; Status shows the internet outage itself in red).
            said = [x for x in said if not any(x.startswith(ch["name"] + ":") for ch in wan_checks)]
            said.insert(0, "No internet connection works (" + "; ".join(f"{ch['name']}: {ch['value']}" for ch in wan_checks) + ")")
        sentence = "Needs a Look: " + "; ".join(said) + "."
    else:
        state_, sentence = "healthy", "Healthy."
    before = (unit.get("verdict") or {}).get("raw") or (unit.get("verdict") or {}).get("state")
    since = unit["verdict"]["since"] if before == state_ and unit.get("verdict") else now
    word = {"healthy": "Healthy", "look": "Needs a Look", "outage": "Outage"}[state_]
    buckets = []
    for name, keys in EH_BUCKETS["router"]:
        mine = [ch for ch in checks if ch["key"] in keys or any(ch["key"].startswith(k + "_") for k in keys)]
        if not mine:
            continue
        badm = [ch for ch in mine if ch["ok"] is False and held(ch["key"], EH_FAIL_HOLD)]
        tone = ("bad" if state_ == "outage" and any(ch["key"] in ("tunnel", "cloud", "routing") for ch in badm) and name == "Reachable"
                else "bad" if name == "Connection" and mine and all(ch["ok"] is False for ch in mine)
                else "warn" if badm else "good" if any(ch["ok"] is True for ch in mine) else "none")
        buckets.append({"name": name, "state": tone, "word": EH_BUCKET_WORD[tone], "lines": [l for ch in mine for l in eh_short_router(ch)],
                        "text": "; ".join(f"{ch['name']}: {ch['value']}" for ch in (badm or mine))})
    unit["verdict"] = {"state": state_, "word": word, "sentence": sentence, "since": since, "buckets": buckets,
                       "checks": [{k: ch[k] for k in ("key", "name", "ok", "value")} for ch in checks]}
    eh_ack_apply(c, ROUTER_UID, unit, now)
    eh_planned_apply(c, ROUTER_UID, unit, now)
    # An outage is an incident, like a switch's or an AP's.
    if state_ == "outage" and not unit.get("incident"):
        eh_open_incident(c, ROUTER_UID, unit, now)
        c.execute("UPDATE incidents SET labels=? WHERE id=?", (json.dumps(["Our Checks Failed"]), unit["incident"]))
    if before != state_ and (unit.get("incident") or unit.get("pending_id")):
        eh_change(c, ROUTER_UID, unit, f"Verdict: {(before or 'healthy').title()}", f"Verdict: {word}", 0,
                  {"checks": unit["verdict"]["checks"], "sentence": sentence, "uptime": unit.get("uptime")}, now)
    if state_ != "outage" and unit.get("incident"):
        c.execute("UPDATE incidents SET ended=? WHERE id=?", (now, unit["incident"]))
        unit["pending_id"], unit["pending_at"] = unit.pop("incident"), now


def eh_short_router(ch):
    """The router's checks as short lines (the bucket hover)."""
    k, ok, v = ch["key"], ch["ok"], str(ch.get("value") or "")
    if k == "tunnel":
        return ["Dashboard connected" if ok else "Dashboard can't reach it"]
    if k == "cloud":
        return ([f"Firewalla's cloud: {v.split(',')[0]}"] if ok is not None else [])
    if k == "routing":
        return (["Traffic flowing"] if ok else ["No traffic getting through"]) if ok is not None else []
    if k.startswith("wan_"):
        return [f"{ch['name']}: {v}"]
    if k == "lan_ports":
        return [f"LAN ports: {v}"] if ok else [(f"LAN {x.strip()}" if x.strip().startswith("Port") else f"LAN port {x.strip()}") for x in v.split(";")]
    if k == "memory":
        return [f"Memory: {v}"]
    return eh_short(ch)


def eh_look_save(c):
    if eh.get("look_dirty"):
        eh_meta(c, EH_LOOK_KEY, eh["look_hist"])
        eh["look_dirty"] = False


def eh_raw_sample(ap_raw, switch_raw, now):
    """Hourly: what the controller sends for one AP and one switch, as a file
    (/data/equipment_raw_sample.json), to see which fields exist (22 Nov 2026:
    CPU, memory, temperature, SSIDs for Needs a Look; 5 Dec 2026: one Wi-Fi
    client, to see whether it lists other APs it hears). Read-only data."""
    if now - (eh.get("sample_at") or 0) < 3600 or not ap_raw:
        return
    eh["sample_at"] = now
    try:
        sample = {"at": now, "ap": next(iter(ap_raw.values())), "switch": next(iter((switch_raw or {}).values()), None), "station": eh.get("station_raw")}
        path = os.path.join(os.path.dirname(EQUIPMENT_HEALTH_DATABASE), "equipment_raw_sample.json")
        with open(path + ".tmp", "w", encoding="utf-8") as handle:
            json.dump(sample, handle, indent=1, default=str)
        os.replace(path + ".tmp", path)
    except Exception as exc:
        print("Equipment sample error:", exc)


def eh_own_since(c):
    """When our own checks started (kept in meta): the first verdict change
    logged, else now. Incidents from then count only when they confirmed them."""
    if not eh.get("own_since"):
        since = eh_meta(c, EH_OWN_SINCE_KEY)
        if not since:
            first = c.execute("SELECT MIN(at) FROM changes WHERE label_after LIKE 'Verdict:%'").fetchone()[0]
            since = min(first or time.time(), time.time())
            eh_meta(c, EH_OWN_SINCE_KEY, since)
        eh["own_since"] = since
    return eh["own_since"]


def eh_verdict(c, kind, uid, raw, norm, now, devices):
    """Make the unit's one verdict and keep its incident in step with it."""
    unit = eh["units"][uid]
    checks = eh_checks(kind, uid, unit, raw, norm, now, devices)
    look = eh_look_checks(c, uid, unit, raw, norm, now) if kind == "ap" else eh_switch_look_checks(c, uid, unit, raw, norm, now)
    fails = unit.setdefault("fail_since", {})
    for ch in checks:
        if ch["hard"] and ch["ok"] is False:
            fails.setdefault(ch["key"], now)
        else:
            fails.pop(ch["key"], None)
    held = [ch for ch in checks if ch["key"] in fails and now - fails[ch["key"]] >= EH_FAIL_HOLD]
    bad_for = now - unit.get("off_since", unit["since"])
    label_good = unit["label"] == EH_GOOD
    # How a failed check reads in the reason.
    said = {"controller": "the controller gets no answer from it", "stream": "its live data stopped arriving",
            "heard": "the router {v}", "cable": "its cable: {v}",
            "power": "its port's power is {v}", "clients": "its Wi-Fi clients stopped passing traffic ({v})", "restart": "it {v}"}
    what = lambda: "; ".join(said.get(ch["key"], ch["name"].lower() + ": {v}").format(v=ch["value"]).replace("router last heard", "router last heard it") for ch in held)
    upstream = next((ch for ch in checks if ch["key"] == "upstream" and ch["ok"] is False), None)
    many = next((ch for ch in checks if ch["key"] == "others" and ch["ok"] is False), None)
    clients = next((ch for ch in checks if ch["key"] == "clients" and ch["ok"] is False), None)
    # Amber or red only when our own checks confirm a problem (22 Nov 2026,
    # owner: "I don't want it going amber or red unless we can confirm that
    # there's an issue"). Firewalla's label alone, however long, stays green
    # with a note: 327 of its 328 bad labels in a year were routine.
    if label_good and len([ch for ch in held if now - fails[ch["key"]] >= EH_OWN_ONLY_HOLD]) >= 2:
        state_, sentence = "outage", f"Firewalla says Healthy, but our checks fail: {what()}."
    elif not label_good and held:
        state_ = "outage"
        sentence = f"Firewalla says {unit['label']} ({fmt_duration_short(bad_for)}) and our checks confirm it: {what()}."
    elif label_good:
        state_ = "healthy"
        sentence = "Healthy." + (f" One check is off, not enough to call it a problem: {what()}." if held else "")
    else:
        state_ = "healthy"
        start = (f"Firewalla's controller stopped listing it {fmt_duration_short(bad_for)} ago" if unit["label"] == EH_NOT_REPORTED
                 else f"Firewalla says {unit['label']} ({fmt_duration_short(bad_for)})")
        sentence = f"Healthy. {start}, but our checks pass, so nothing is confirmed."
    # Needs a Look: working, but not at its best (to-do item 10). Amber, with
    # the reason; never red, never an incident.
    # Each must hold 30 s, so one odd reading never flashes a unit amber.
    look_since = unit.setdefault("look_since", {})
    for ch in look:
        if ch["ok"] is False:
            look_since.setdefault(ch["key"], now)
        else:
            look_since.pop(ch["key"], None)
    looks = [ch for ch in look if ch["ok"] is False and now - look_since[ch["key"]] >= EH_LOOK_HOLD]
    if state_ == "healthy" and looks:
        state_ = "look"
        sentence = "Needs a Look: " + "; ".join(f"{ch['name'].lower().replace('ghz', 'GHz')}: {ch['value']}" for ch in looks) + "."             + (f" {sentence[len('Healthy. '):]}" if sentence.startswith("Healthy. ") else "")
    checks = checks + look
    if state_ == "outage" and upstream:
        sentence += f" Most likely because {upstream['value'].split(':')[0]} above it is down."
    if state_ == "outage" and clients:
        sentence += f" Its Wi-Fi clients stopped passing traffic at the same time ({clients['value']})."
    if state_ == "outage" and many:
        sentence += " Several units at once: most likely the router or its controller, not this unit."
    before = (unit.get("verdict") or {}).get("raw") or (unit.get("verdict") or {}).get("state")
    since = unit["verdict"]["since"] if before == state_ and unit.get("verdict") else now
    word = {"healthy": "Healthy", "look": "Needs a Look", "outage": "Outage"}[state_]
    # Buckets (22 Nov 2026, owner): each check belongs to one; a bucket is
    # red when one of its checks confirmed the outage, yellow when one is off
    # (degraded, still working), green otherwise, grey when none can tell.
    held_keys = {ch["key"] for ch in held}
    buckets = []
    for name, keys in EH_BUCKETS[kind]:
        mine = [ch for ch in checks if ch["key"] in keys or any(ch["key"].startswith(k + "_") for k in keys)]
        if not mine:
            continue
        # A dot turns yellow only once its check has failed as long as the
        # verdict waits (6 s; 30 s for Needs a Look items): no flash on a blip.
        bad = [ch for ch in mine if ch["ok"] is False and (
            now - (look_since.get(ch["key"]) or now) >= EH_LOOK_HOLD if ch.get("look") else now - (fails.get(ch["key"]) or now) >= EH_FAIL_HOLD
            if ch.get("hard") else now - (look_since.get(ch["key"]) or fails.get(ch["key"]) or now) >= EH_FAIL_HOLD)]
        tone = ("bad" if state_ == "outage" and any(ch["key"] in held_keys for ch in bad) else "warn" if bad
                else "good" if any(ch["ok"] is True for ch in mine) else "none")
        lines = []
        for ch in mine:
            if not ch["key"].startswith("radio_"):
                lines += eh_short(ch)
        if name == "Radios":
            lines = eh_radio_lines(mine) + lines
        off = [l for ch in bad if not ch["key"].startswith("radio_") for l in eh_short(ch)]
        if any(ch["key"].startswith("radio_") for ch in bad):
            off = [l for l in eh_radio_lines(bad) if not l.startswith("Radios on")] + off
        buckets.append({"name": name, "state": tone, "word": EH_BUCKET_WORD[tone], "lines": lines, "off": off,
                        "text": "; ".join(f"{ch['name']}: {ch['value']}" for ch in (bad or mine))})
    # A yellow bucket makes the whole unit yellow (22 Nov 2026, owner): the
    # row never says Healthy next to a degraded bucket.
    if state_ == "healthy" and any(b["state"] == "warn" for b in buckets):
        state_ = "look"
        off = [l for b in buckets if b["state"] == "warn" for l in b.get("off") or []]
        sentence = "Needs a Look: " + ("; ".join(off) if off else ", ".join(b["name"] for b in buckets if b["state"] == "warn") + " degraded") + "."
        since = unit["verdict"]["since"] if before == state_ and unit.get("verdict") else now
        word = "Needs a Look"
    unit["verdict"] = {"state": state_, "word": word, "sentence": sentence, "since": since, "buckets": buckets,
                       # "look" marks the checks that make it Needs a Look: eh_ack_apply reads it
                       # (28 Nov 2026: it wasn't kept, so an acknowledgement covered no check at all).
                       "checks": [{**{k: ch[k] for k in ("key", "name", "ok", "value")}, "look": bool(ch.get("look"))} for ch in checks]}
    eh_ack_apply(c, uid, unit, now)
    eh_planned_apply(c, uid, unit, now)
    # An outage our checks found while Firewalla says Healthy is an incident too.
    if state_ == "outage" and not unit.get("incident"):
        eh_open_incident(c, uid, unit, now)
        unit["own_incident"] = True
        row = c.execute("SELECT labels FROM incidents WHERE id=?", (unit["incident"],)).fetchone()
        labels = json.loads(row[0] or "[]") if row else []
        if "Our Checks Failed" not in labels:
            c.execute("UPDATE incidents SET labels=? WHERE id=?", (json.dumps(labels + ["Our Checks Failed"]), unit["incident"]))
    # Each verdict change is logged with its checks: the incident's record.
    if before != state_ and (unit.get("incident") or unit.get("pending_id")):
        eh_change(c, uid, unit, f"Verdict: {(before or 'healthy').title()}", f"Verdict: {word}", 0,
                  {**eh_snapshot(kind, uid, raw, norm, now), "checks": unit["verdict"]["checks"], "sentence": sentence}, now)
    # Ends once it is no longer an outage: a unit back up with a Needs a Look
    # item is "look", not "healthy", and its incident never ended (27 Nov 2026).
    if unit.get("own_incident") and label_good and state_ != "outage" and unit.get("incident"):
        c.execute("UPDATE incidents SET ended=? WHERE id=?", (now, unit["incident"]))
        unit["pending_id"], unit["pending_at"] = unit.pop("incident"), now
        unit.pop("own_incident", None)


def equipment_verdicts():
    """Every watched unit's verdict, for the pages, alerts and digest."""
    return {uid: {"name": u["name"], "type": u["type"], "label": u["label"], **(u.get("verdict") or {"state": "healthy", "word": "Healthy", "sentence": "Healthy.", "checks": []}),
                  "listed": u["label"] != EH_NOT_REPORTED}
            for uid, u in list(eh["units"].items())}


def eh_assess(c, incident_id):
    """Likely Cause, Why, How Sure and Raised for a finished incident."""
    inc = c.execute("SELECT * FROM incidents WHERE id=?", (incident_id,)).fetchone()
    rows = c.execute("SELECT * FROM changes WHERE incident_id=? ORDER BY at", (incident_id,)).fetchall()
    snaps = [json.loads(r["details"] or "{}") for r in rows]
    duration = (inc["ended"] or time.time()) - inc["started"]
    labels = json.loads(inc["labels"] or "[]")
    related = c.execute("SELECT id, unit_name, started FROM incidents WHERE id != ? AND started BETWEEN ? AND ?",
                        (incident_id, inc["started"] - EH_RELATED_WINDOW, inc["started"] + EH_RELATED_WINDOW)).fetchall()
    names = [r["unit_name"] for r in related]
    wave = c.execute("SELECT 1 FROM incidents WHERE id != ? AND unit_id != ? AND started BETWEEN ? AND ?",
                     (incident_id, inc["unit_id"], inc["started"] - EH_WAVE_WINDOW, inc["started"] + EH_WAVE_WINDOW)).fetchone()
    first = snaps[0] if snaps else {}
    upstream = first.get("upstream")
    # Upstream Unit only when the chain is real (19 Nov 2026, owner): an AP
    # named as upstream must have had a live cable on its second port (its
    # own snapshot nearest the time, else its ports now). Two APs side by
    # side on one powerline network or unmanaged switch checking in at the
    # same moment are two check-ins.
    if upstream and not any(s.get("name") == upstream for s in (state.get("switches") or {}).values()):
        # (Firewalla's LLDP names drop the "AP7 " prefix: "Lg Shop".)
        near = c.execute("SELECT details FROM changes WHERE (unit_name=? OR unit_name LIKE ?) AND at BETWEEN ? AND ? ORDER BY ABS(at - ?) LIMIT 1",
                         (upstream, "% " + upstream, inc["started"] - 300, inc["started"] + 300, inc["started"])).fetchone()
        snap_up = json.loads(near["details"] or "{}") if near else {}
        now_up = next((a for a in (state.get("access_points") or {}).values()
                       if a.get("name") == upstream or str(a.get("name") or "").endswith(" " + upstream)), None)
        real = (ap_has_second_cable(ports=snap_up.get("cable_links"), primary=snap_up.get("primary")) if snap_up.get("cable_links")
                else ap_has_second_cable(now_up) if now_up else True)
        if not real:
            upstream = None
    upstream_first = bool(upstream) and any(r["unit_name"] == upstream and r["started"] <= inc["started"] + 5 for r in related)
    links = {json.dumps(s.get("cable_links") or s.get("uplinks") or {}, sort_keys=True) for s in snaps}
    # An AP's unused port is always down: only its uplink port counts.
    cable_down = any(((s.get("cable_links") or {}).get(s.get("primary") or "") or {}).get("up") is False for s in snaps)
    uptimes = [s.get("uptime") for s in snaps if isinstance(s.get("uptime"), (int, float))]
    rebooted = len(uptimes) > 1 and min(uptimes[1:]) < uptimes[0]
    # The switch port's power counts only where it was reported: a reading
    # that goes missing is no change (19 Nov 2026, owner: AP7 Sm Shop at
    # 12:00 on 18 Nov lost it when Firewalla named another uplink; it is on
    # a powerline adapter, its port never delivers power).
    power_seen = [s["port_power"].get("status") for s in snaps if s.get("port_power")]
    power_drop = len(set(power_seen)) > 1 and any(p != "delivering" for p in power_seen)
    weak_mesh = any(isinstance(s.get("mesh_signal"), (int, float)) and s["mesh_signal"] < -75 for s in snaps)
    # Lost contact: the controller says so, or stops reporting latency to
    # the unit. The time since its last check-in is no sign: it counts up
    # to the hourly check-in (54 min on 16 Nov while latency stayed 1 ms).
    no_latency = any(s.get("latency_to_controller") is None for s in snaps) if snaps and "latency_to_controller" in first else False
    lost = no_latency or any(l in (EH_NOT_REPORTED,) or re.search(r"disconnect|offline|lost|unreach", l, re.I) for l in labels)
    # A firmware update: its version changed during it or just after it came
    # back (22 Nov 2026, owner). Quiet unless it took over 10 minutes.
    firmware = c.execute("SELECT before, after FROM firmware WHERE unit_id=? AND at BETWEEN ? AND ? ORDER BY at DESC LIMIT 1",
                         (inc["unit_id"], inc["started"] - 60, (inc["ended"] or time.time()) + 300)).fetchone()
    # What our own checks said during it (from 22 Nov 2026).
    own_outage = any(str(r["label_after"] or "") == "Verdict: Outage" for r in rows)
    if firmware:
        cause, sure, why = "Firmware Update", "Clear", f"its firmware went from {firmware['before']} to {firmware['after']}"
    elif len(links) > 1 or cable_down:
        cause, sure, why = "Cable or Port", "Clear", "a cable link went down or changed speed during it"
    elif rebooted or power_drop:
        cause, sure, why = "Power or Reboot", "Clear" if rebooted else "Likely", \
            "its uptime started again from zero" if rebooted else "the switch port's power changed during it"
    # Several units at once is the router or its controller only when this
    # one really lost contact; otherwise it is a shared check-in (19 Nov
    # 2026, owner: four AP7s at 04:58 on 18 Nov all kept their latency,
    # cable and clients through their hourly check-in).
    elif len(names) >= 3 and lost:
        cause, sure, why = "Lost Contact", "Likely", f"{len(names) + 1} units at once, so most likely the router or its controller, not the units"
    elif upstream_first:
        cause, sure, why = "Upstream Unit", "Likely", f"{upstream} went bad at the same moment; this unit's own cable stayed up"
    elif weak_mesh:
        cause, sure, why = "Wireless Link", "Likely", "it was on mesh with a weak signal"
    elif duration < (EH_ROUTINE_MAX_SHARED if wave else EH_ROUTINE_MAX) and inc["flaps"] <= 1 and not lost:
        cause, sure, why = "Routine Check-In", "Likely", "short, and its cable, power and link to the controller stayed normal"
    elif lost:
        cause, sure, why = "Lost Contact", "Likely", ("the controller stopped reporting its latency to it" if no_latency
                                                      else "the controller stopped listing it" if EH_NOT_REPORTED in labels
                                                      else "Firewalla reported it " + ", ".join(labels))
    else:
        cause, sure, why = "Can't Tell", "Guess", "Firewalla gave no detail that points to a cause"
    if names and cause not in ("Upstream Unit", "Lost Contact"):
        why += f"; at the same time: {', '.join(sorted(set(names), key=natural_key))}"
    # Did its Wi-Fi clients drop? A real drop (3 or more, and half or more
    # of them) means it wasn't routine, whatever else looked normal.
    before = next((s.get("clients_before") for s in snaps if s.get("clients_before") is not None), None)
    during = [s.get("clients") for s in snaps if s.get("clients") is not None]
    dropped = False
    if before is not None and during:
        low = min(during)
        dropped = before - low >= max(EH_DROP_MIN, before * EH_DROP_SHARE)
        if dropped and cause == "Routine Check-In":
            cause, sure, why = "Can't Tell", "Guess", ("its Wi-Fi clients dropped though its cable, power and link "
                                                      "to the controller stayed normal")
        why += (f"; Wi-Fi clients {before} before, {low} at the lowest during it" if low < before
                else f"; its {before} Wi-Fi clients stayed connected")
    if own_outage and cause == "Routine Check-In":
        cause, sure, why = "Can't Tell", "Guess", "our own checks found it down, though nothing Firewalla reported points to a cause"
    if own_outage:
        last = next((json.loads(r["details"] or "{}").get("sentence") for r in reversed(rows) if r["label_after"] == "Verdict: Outage"), None)
        if last:
            why += f"; our checks: {last}"
    routine = cause == "Routine Check-In" and not dropped
    # Started during Planned Work you set (D-912): recorded, raised nowhere.
    planned = eh_planned_during(inc["unit_id"], inc["started"])
    if planned:
        span = f"{datetime.fromtimestamp(planned['at']).strftime('%d %b %H:%M')}-{datetime.fromtimestamp(planned['until']).strftime('%H:%M')}"
        c.execute("UPDATE incidents SET cause=?, why=?, sure=?, related=?, raised=?, routine=? WHERE id=?",
                  ("Planned Work", f"During the Planned Work you set ({span}" + (", whole network" if planned["scope"] == "network" else "") + "); " + why,
                   "Clear", json.dumps(sorted(set(names))), "Quiet", 1, incident_id))
        return inc["unit_id"]
    # The owner's own call wins over every rule, and survives re-assessing
    # (22 Nov 2026: the 13:57 AP7 Study incident, before our checks ran).
    owner = (eh_meta(c, EH_OWNER_CAUSES_KEY) or {}).get(str(incident_id))
    if owner:
        c.execute("UPDATE incidents SET cause=?, why=?, sure=?, related=?, raised=?, routine=? WHERE id=?",
                  (owner["cause"], f"Marked {owner['cause']} by you on {datetime.fromtimestamp(owner['at']).strftime('%d %b %H:%M')}; " + why,
                   "Clear", json.dumps(sorted(set(names))), "Quiet", 1, incident_id))
        return inc["unit_id"]
    # From when our own checks run (22 Nov 2026, owner): an incident is an
    # issue only when they confirmed it. Firewalla's label alone is logged
    # (Firewalla Reported) but counts nowhere and raises nothing.
    own_since = eh_own_since(c)
    if own_since and inc["started"] >= own_since and not own_outage:
        if cause not in ("Routine Check-In", "Firmware Update"):
            cause, sure, why = "Not Confirmed", "Clear", f"Firewalla reported it {', '.join(labels) or 'bad'}, but our own checks passed throughout"
        routine, raised = True, "Quiet"
    elif cause == "Firmware Update":
        raised = "Needs Attention" if duration > 600 else "Quiet"
    else:
        raised = "Needs Attention" if not routine and (own_outage or duration > EH_RED_AFTER or dropped) else "Quiet"
    c.execute("UPDATE incidents SET cause=?, why=?, sure=?, related=?, raised=?, routine=? WHERE id=?",
              (cause, why[0].upper() + why[1:], sure, json.dumps(sorted(set(names))), raised, int(routine), incident_id))
    return inc["unit_id"]


def eh_pattern(c, key, kind, units, start, end, incidents, summary, sure, raised):
    old = c.execute("SELECT id FROM patterns WHERE key=?", (key,)).fetchone()
    if old:
        c.execute("UPDATE patterns SET units=?, period_to=?, incidents=?, summary=?, sure=? WHERE id=?",
                  (json.dumps(units), end, json.dumps(incidents), summary, sure, old[0]))
    else:
        c.execute("INSERT INTO patterns (key, found, kind, units, period_from, period_to, incidents, summary, sure, raised)"
                  " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                  (key, time.time(), kind, json.dumps(units), start, end, json.dumps(incidents), summary, sure, raised))


def eh_patterns(c, uid, now=None):
    """Patterns for one unit: repeats, timing, chain, getting worse, after a firmware update."""
    now = now or time.time()
    rows = c.execute("SELECT * FROM incidents WHERE unit_id=? AND ended IS NOT NULL AND cause IS NOT NULL AND started > ? ORDER BY started",
                     (uid, now - 60 * 86400)).fetchall()
    if not rows:
        return
    name = rows[-1]["unit_name"]
    week = datetime.fromtimestamp(now).strftime("%G-W%V")
    issues = [r for r in rows if not r["routine"]]
    last7 = [r for r in issues if r["started"] > now - 7 * 86400]
    prev7 = [r for r in issues if now - 14 * 86400 < r["started"] <= now - 7 * 86400]
    if len(last7) >= 3:
        causes = Counter(r["cause"] for r in last7).most_common(1)[0][0]
        eh_pattern(c, f"repeats:{uid}:{week}", "Repeats", [name], last7[0]["started"], last7[-1]["started"], [r["id"] for r in last7],
                   f"{name}: {len(last7)} issues in 7 days, mostly {causes}", "Clear", "Needs Attention")
    if len(last7) >= 3 and len(last7) >= 2 * max(1, len(prev7)):
        eh_pattern(c, f"worse:{uid}:{week}", "Getting Worse", [name], last7[0]["started"], last7[-1]["started"], [r["id"] for r in last7],
                   f"{name}: {len(last7)} issues this week against {len(prev7)} the week before", "Likely", "Needs Attention")
    chain = [r for r in rows[-6:] if r["cause"] == "Upstream Unit"]
    if len(chain) >= 3:
        upstream = Counter(r["why"].split(" went bad")[0] for r in chain).most_common(1)[0][0]
        eh_pattern(c, f"chain:{uid}:{week}", "Chain", [name, upstream], chain[0]["started"], chain[-1]["started"], [r["id"] for r in chain],
                   f"{name}: {len(chain)} issues, each just after {upstream}. Likely {upstream} or the cable between them",
                   "Likely", "Needs Attention" if any(not r["routine"] for r in chain) else "Quiet")
    recent = [r for r in rows if r["started"] > now - 14 * 86400]
    for r in recent:
        minute = lambda t: (datetime.fromtimestamp(t).hour * 60 + datetime.fromtimestamp(t).minute)
        alike = [x for x in recent if abs(minute(x["started"]) - minute(r["started"])) <= 15]
        days = {datetime.fromtimestamp(x["started"]).date() for x in alike}
        if len(days) >= 3:
            at = datetime.fromtimestamp(r["started"]).strftime("%H:%M")
            eh_pattern(c, f"timing:{uid}:{week}", "Timing", [name], alike[0]["started"], alike[-1]["started"], [x["id"] for x in alike],
                       f"{name}: blips around {at} on {len(days)} different days. A schedule (a nightly check, a client asleep) is the usual cause",
                       "Likely", "Quiet")
            break
    for fw in c.execute("SELECT * FROM firmware WHERE unit_id=? AND at > ?", (uid, now - 45 * 86400)).fetchall():
        after = [r for r in issues if fw["at"] <= r["started"] <= fw["at"] + 14 * 86400]
        before = [r for r in issues if fw["at"] - 14 * 86400 <= r["started"] < fw["at"]]
        if len(after) >= 3 and len(after) > len(before):
            eh_pattern(c, f"firmware:{uid}:{fw['after']}", "After Firmware Update", [name], fw["at"], after[-1]["started"], [r["id"] for r in after],
                       f"{name}: {len(before)} issues in the 14 days before the update to {fw['after']}, {len(after)} in the 14 days after",
                       "Likely", "Needs Attention")
    # Several units with issues after the same update.
    for fw in c.execute("SELECT after, MIN(at) AS at, COUNT(DISTINCT unit_id) AS n FROM firmware WHERE at > ? GROUP BY after HAVING n >= 2",
                        (now - 45 * 86400,)).fetchall():
        hit = c.execute("SELECT unit_name, COUNT(*) AS n FROM incidents WHERE routine=0 AND started BETWEEN ? AND ? GROUP BY unit_id HAVING n >= 2",
                        (fw["at"], fw["at"] + 14 * 86400)).fetchall()
        if len(hit) >= 2:
            eh_pattern(c, f"firmware-many:{fw['after']}", "After Firmware Update", [h["unit_name"] for h in hit], fw["at"], now, [],
                       f"{len(hit)} units started having issues after the update to {fw['after']}: the firmware is the likely cause, not each unit",
                       "Likely", "Needs Attention")


def eh_summary(c, now):
    """What /api/status carries: open Needs Attention items and each unit's
    Health History line."""
    needs = []
    for r in c.execute("SELECT * FROM incidents WHERE raised='Needs Attention' AND seen_at IS NULL AND started > ? ORDER BY started DESC",
                       (now - 7 * 86400,)):
        needs.append({"kind": "incident", "id": r["id"], "at": r["started"], "text": f"{r['unit_name']}: {r['cause']} for {fmt_duration_short((r['ended'] or now) - r['started'])}"})
    for r in c.execute("SELECT * FROM patterns WHERE raised='Needs Attention' AND seen_at IS NULL AND found > ? ORDER BY found DESC",
                       (now - 14 * 86400,)):
        needs.append({"kind": "pattern", "id": r["id"], "at": r["found"], "text": r["summary"]})
    units = {}
    for r in c.execute("SELECT unit_id, SUM(routine=0) AS issues, SUM(routine=1) AS routine, MAX(started) AS last FROM incidents"
                       " WHERE started > ? AND cause IS NOT NULL GROUP BY unit_id", (now - 30 * 86400,)):
        units[r["unit_id"]] = {"issues_30d": r["issues"] or 0, "routine_30d": r["routine"] or 0, "last": r["last"]}
    for r in c.execute("SELECT unit_id, COUNT(*) AS n FROM incidents WHERE started > ? AND cause IS NOT NULL GROUP BY unit_id", (now - EH_KEEP_SECONDS,)):
        units.setdefault(r["unit_id"], {"issues_30d": 0, "routine_30d": 0, "last": None})["year"] = r["n"]
    return {"needs": needs, "units": units, "radio_history": eh_radio_history(c, now), "unit_history": eh_unit_history(c, now),
            "radar": eh_radar_state(c, now)}   # D-1396


def fmt_duration_short(seconds):
    seconds = int(seconds or 0)
    if seconds < 90:
        return f"{seconds} s"
    if seconds < 5400:
        return f"{round(seconds / 60)} min"
    return f"{seconds / 3600:.1f} h"


def equipment_health_worker():
    """Every 15 s: close incidents (2 minutes after the last flap), assess
    them, look for patterns, and keep a heartbeat (so incidents a restart
    left open end where the dashboard stopped)."""
    with eh_lock, eh_db() as c:
        now = time.time()
        beat = eh_meta(c, "heartbeat")
        # Not Watched was removed (22 Nov 2026, owner): its gap log goes too.
        c.execute("DROP TABLE IF EXISTS watching")
        # Incidents left open by the last run end where the watching stopped.
        # Never before it began (one opened after the last heartbeat got an end
        # hours before its start), and one incident that can't be assessed
        # doesn't stop the worker at every start (27 Nov 2026).
        c.execute("UPDATE incidents SET ended=started WHERE ended < started")
        for r in c.execute("SELECT id FROM incidents WHERE ended IS NULL OR cause IS NULL").fetchall():
            c.execute("UPDATE incidents SET ended=COALESCE(ended, MAX(started, ?)) WHERE id=?", (beat or now, r["id"]))
            try:
                eh_assess(c, r["id"])
            except Exception as exc:
                print(f"Equipment Health: incident {r['id']} could not be assessed:", exc)
        # When the rules change (16 Nov 2026: Lost Contact only when the
        # controller can't reach the unit, routine up to 90 s; 19 Nov 2026:
        # several units at once needs a real loss of contact, a missing power
        # reading is no power change): assess every incident again, withdraw
        # patterns whose incidents are now all routine, and look for patterns
        # afresh. Done once per EH_ASSESS_VERSION.
        if (eh_meta(c, "assess_version") or 1) < EH_ASSESS_VERSION:
            for r in c.execute("SELECT id FROM incidents WHERE ended IS NOT NULL").fetchall():
                try:   # one incident that can't be assessed must not stop the worker at every start (24 Nov 2026's fault)
                    eh_assess(c, r["id"])
                except Exception as exc:
                    print("Equipment health: incident", r["id"], "could not be assessed again:", exc)
            for p in c.execute("SELECT id, incidents FROM patterns").fetchall():
                ids = json.loads(p["incidents"] or "[]")
                if ids and not c.execute(f"SELECT 1 FROM incidents WHERE routine=0 AND id IN ({','.join('?' * len(ids))})", ids).fetchone():
                    c.execute("DELETE FROM patterns WHERE id=?", (p["id"],))
            for (uid,) in c.execute("SELECT DISTINCT unit_id FROM incidents").fetchall():
                eh_patterns(c, uid, now)
            eh_meta(c, "assess_version", EH_ASSESS_VERSION)
        eh_meta(c, "heartbeat", now)
    last_daily = None
    while True:
        time.sleep(15)
        try:
            now = time.time()
            with eh_lock, eh_db() as c:
                eh_meta(c, "heartbeat", now)
                done = set()
                for uid, unit in eh["units"].items():
                    if unit.get("pending_id") and now - unit["pending_at"] > EH_FLAP_MERGE:
                        pending = unit.pop("pending_id")
                        unit.pop("pending_at", None)
                        try:
                            eh_assess(c, pending)
                        except Exception as exc:   # tried again at the next start (its cause stays empty)
                            print(f"Equipment Health: incident {pending} could not be assessed:", exc)
                        done.add(uid)
                for uid in done:
                    eh_patterns(c, uid, now)
                day = datetime.fromtimestamp(now).strftime("%Y-%m-%d")
                if day != last_daily:
                    last_daily = day
                    for uid in list(eh["units"]):
                        eh_patterns(c, uid, now)
                    cut = now - EH_KEEP_SECONDS
                    for table, column in (("changes", "at"), ("firmware", "at"), ("incidents", "started"), ("patterns", "found")):
                        c.execute(f"DELETE FROM {table} WHERE {column} < ?", (cut,))
                    c.execute("DELETE FROM checking WHERE day < ?", (datetime.fromtimestamp(cut).strftime("%Y-%m-%d"),))
                    c.execute("DELETE FROM unit_events WHERE at < ?", (now - EH_EVENTS_KEEP,))
                eh["summary"] = eh_summary(c, now)
            state["equipment_health"] = eh["summary"]
            # Its last good pass, for Settings › Dashboard Health (24 Nov 2026:
            # it had stopped at every start for a day and nothing said so).
            state["equipment_health_worker"] = {"at": now, "error": None}
        except Exception as exc:
            print("Equipment health worker error:", exc)
            state["equipment_health_worker"] = {"at": (state.get("equipment_health_worker") or {}).get("at"), "error": str(exc)[:200]}


def eh_row(r):
    out = dict(r)
    for k in ("labels", "related", "units", "incidents", "details"):
        if k in out and isinstance(out[k], str):
            try:
                out[k] = json.loads(out[k])
            except ValueError:
                pass
    return out


EH_ROUTINE_LISTED_SECONDS = 30 * 86400


@app.get("/api/equipment-health/history")
def api_equipment_health_history(unit: str = "", days: int = 7):
    """One unit's history (Show All in its popup): every event of the last
    days (1-30), newest first."""
    days = max(1, min(30, days))
    with eh_lock, eh_db() as c:
        rows = c.execute("SELECT * FROM unit_events WHERE unit_id=? AND at>=? ORDER BY at DESC LIMIT 2000",
                         (str(unit)[:64], time.time() - days * 86400)).fetchall()
    return {"unit": unit, "days": days, "events": [{"at": r["at"], "band": r["band"], "kind": r["kind"], "before": r["before"], "after": r["after"],
                                                    **json.loads(r["detail"] or "{}")} for r in rows]}


@app.get("/api/equipment-health")
def api_equipment_health(incident: int = None):
    """The Equipment Health page: units, a year of incidents and patterns,
    gaps and firmware changes; with ?incident=<id>, that incident's
    Firewalla Reported entries too."""
    incident = incident if incident and 0 < incident < 2 ** 62 else None   # a row number, or none
    now = time.time()
    with eh_lock, eh_db() as c:
        changes = [eh_row(r) for r in c.execute("SELECT * FROM changes WHERE incident_id=? ORDER BY at", (incident,))] if incident else []
        # A year of issues, but routine check-ins only for the last 30 days
        # (the page lists the newest 300 anyway; every AP makes one or more a
        # day, so a year of them would be tens of thousands of rows in each
        # answer). The one being looked at is always sent; how many older
        # ones were left out is said.
        recent = now - EH_ROUTINE_LISTED_SECONDS
        incidents = [eh_row(r) for r in c.execute(
            "SELECT * FROM incidents WHERE started > ? AND (routine IS NOT 1 OR started > ? OR id = ?) ORDER BY started DESC",
            (now - EH_KEEP_SECONDS, recent, incident if incident else -1))]
        routine_older = c.execute("SELECT COUNT(*) FROM incidents WHERE started > ? AND started <= ? AND routine = 1",
                                  (now - EH_KEEP_SECONDS, recent)).fetchone()[0]
        patterns = [eh_row(r) for r in c.execute("SELECT * FROM patterns ORDER BY found DESC")]
        firmware = [eh_row(r) for r in c.execute("SELECT * FROM firmware ORDER BY at DESC")]
        checking = [eh_row(r) for r in c.execute("SELECT unit_id, SUM(times) AS times, MAX(longest) AS longest FROM checking WHERE day >= ? GROUP BY unit_id",
                                                 (datetime.fromtimestamp(now - 30 * 86400).strftime("%Y-%m-%d"),))]
        removed = eh_meta(c, EH_REMOVED_KEY) or {}
        owner_causes = eh_meta(c, EH_OWNER_CAUSES_KEY) or {}
    units = []
    verdicts = equipment_verdicts()
    for uid, u in sorted(eh["units"].items(), key=lambda x: (x[1]["type"], natural_key(x[1]["name"]))):
        mine = [i for i in incidents if i["unit_id"] == uid and i.get("cause")]
        issues = [i for i in mine if not i.get("routine")]
        units.append({"id": uid, "name": u["name"], "type": u["type"], "label": u["label"], "shown": equipment_health_shown(uid),
                      "verdict": verdicts.get(uid), "listed": u["label"] != EH_NOT_REPORTED,
                      "firmware": u.get("firmware"), "uptime": u.get("uptime"),
                      "issues_30d": sum(1 for i in issues if i["started"] > now - 30 * 86400), "issues_year": len(issues),
                      "routine_30d": sum(1 for i in mine if i.get("routine") and i["started"] > now - 30 * 86400),
                      "common_cause": Counter(i["cause"] for i in issues).most_common(1)[0][0] if issues else None,
                      "last_issue": issues[0]["started"] if issues else None})
    return {"now": now, "units": units, "removed": removed, "owner_causes": owner_causes, "incidents": incidents, "routine_older": routine_older, "patterns": patterns,
            "firmware": firmware, "checking": checking, "causes": EH_CAUSES, "incident_changes": changes,
            "claude": claude_public(claude_load(), "equipment") if "equipment" in CLAUDE_KINDS else None}


@app.post("/api/equipment-health/look-ack")
def api_equipment_health_look_ack(payload: dict = Body(default={})):
    """Acknowledge a unit's Needs a Look (undo: true takes it back)."""
    fields = Fields(payload)
    uid = (fields.text("id", 64) or "").upper()
    with eh_lock, eh_db() as c:
        unit = eh["units"].get(uid)
        if not unit:
            return {"ok": False, "error": "Unknown unit"}
        acks = eh_acks(c)
        v = unit.get("verdict") or {}
        if payload.get("undo") is True:
            acks.pop(uid, None)
            eh_meta(c, "look_acks", acks)
            # Yellow again at once (owner, 1 Dec 2026, D-1229): before, the unit
            # kept its grey verdict until its next reading, up to a minute or
            # more, so Undo seemed to need several presses.
            if v.get("state") == "acked":
                v.update(state="look", word="Needs a Look",
                         sentence=re.sub(r"^Needs a Look, acknowledged [^:]*: ", "Needs a Look: ", v.get("sentence") or ""))
                v.pop("acked", None)
                for b in v.get("buckets") or []:
                    if b.get("state") == "acked" and b.get("word") == "Acknowledged":
                        b["state"], b["word"] = "warn", EH_BUCKET_WORD["warn"]
        else:
            if (v.get("raw") or v.get("state")) != "look":
                return {"ok": False, "error": "It doesn't need a look now"}
            acks[uid] = {"at": time.time(), "keys": unit.get("look_keys") or []}
            eh_meta(c, "look_acks", acks)
            # Grey at once (D-1229), the same way the next reading would make it.
            if v.get("state") == "look":
                eh_ack_apply(c, uid, unit, time.time())
    return {"ok": True}


@app.post("/api/planned-work")
def api_planned_work(payload: dict = Body(default={})):
    """Planned Work (D-912): {scope: a unit's id or "network", minutes: 30,
    60 or 120}, or minutes 0 to end it now. Starting it again replaces the time."""
    fields = Fields(payload)
    scope = (fields.text("scope", 64) or "").upper()
    scope = "network" if scope == "NETWORK" else scope
    minutes = payload.get("minutes")
    if minutes not in (0, *EH_PLANNED_MINUTES):
        return {"ok": False, "error": "Choose 30 minutes, 1 hour or 2 hours"}
    now = time.time()
    with eh_lock, eh_db() as c:
        p = eh_planned(c)
        if scope != "network" and scope not in eh["units"]:
            return {"ok": False, "error": "Unknown unit"}
        rec = p["network"] if scope == "network" else p["units"].get(scope)
        if minutes == 0:
            if not rec:
                return {"ok": False, "error": "No Planned Work is on"}
            if scope == "network":
                p["network"] = None
            else:
                p["units"].pop(scope)
            eh_planned_end(c, scope, rec, now, "ended by you")
        else:
            new = {"at": (rec or {}).get("at") or now, "until": now + minutes * 60}
            if scope == "network":
                p["network"] = new
            else:
                p["units"][scope] = new
            if not rec:
                uid = ROUTER_UID if scope == "network" else scope
                eh_event(c, uid, eh["units"].get(uid) or {"name": uid}, "planned", None, "off", "on",
                         {"scope": "network" if scope == "network" else "unit", "minutes": minutes, "until": new["until"]}, now)
        eh_meta(c, "planned_work", p)
        eh_planned_publish(c, now)
        eh["summary"] = eh_summary(c, now)   # its start or end in the History at once
    state["equipment_health"] = eh["summary"]
    return {"ok": True, "planned_work": state["planned_work"]}


@app.post("/api/equipment-health/seen")
def api_equipment_health_seen(payload: dict = Body(default={})):
    """Mark Seen: an incident or pattern leaves Needs Attention."""
    fields = Fields(payload)
    table, item = {"incident": "incidents", "pattern": "patterns"}.get(fields.text("kind", 20)), fields.row("id")
    if not table or item is None:
        return {"ok": False, "error": "Unknown item"}
    with eh_lock, eh_db() as c:
        c.execute(f"UPDATE {table} SET seen_at=? WHERE id=?", (time.time(), item))
        eh["summary"] = eh_summary(c, time.time())
    state["equipment_health"] = eh["summary"]
    return {"ok": True}


@app.post("/api/equipment-health/not-confirmed")
def api_equipment_health_not_confirmed(payload: dict = Body(default={})):
    """Mark Not Confirmed (22 Nov 2026, owner): an issue the owner judges was
    no real problem. It stops counting anywhere and raises nothing; Undo
    (undo=true) gives it back to the rules."""
    fields = Fields(payload)
    item = fields.row("id")
    if item is None:
        return {"ok": False, "error": "Unknown incident"}
    with eh_lock, eh_db() as c:
        row = c.execute("SELECT unit_id, ended FROM incidents WHERE id=?", (item,)).fetchone()
        if not row or not row["ended"]:
            return {"ok": False, "error": "Only an incident that has ended can be marked"}
        owner = eh_meta(c, EH_OWNER_CAUSES_KEY) or {}
        if payload.get("undo") is True:
            owner.pop(str(item), None)
        else:
            owner[str(item)] = {"cause": "Not Confirmed", "at": time.time()}
        eh_meta(c, EH_OWNER_CAUSES_KEY, owner)
        eh_assess(c, item)
        eh_patterns(c, row["unit_id"])
        eh["summary"] = eh_summary(c, time.time())
    state["equipment_health"] = eh["summary"]
    return {"ok": True}


@app.post("/api/equipment-health/removed")
def api_equipment_health_removed(payload: dict = Body(default={})):
    """Removed From Network (22 Nov 2026, owner): a unit the controller no
    longer lists leaves every page; its history stays; it comes back by
    itself if the controller lists it again."""
    uid = str(Fields(payload).text("id", 40) or "").upper()
    with eh_lock, eh_db() as c:
        unit = eh["units"].get(uid)
        if not unit:
            return {"ok": False, "error": "Unknown unit"}
        if unit["label"] != EH_NOT_REPORTED:
            return {"ok": False, "error": "Firewalla still lists this unit: remove it in the Firewalla app first"}
        now = time.time()
        for key in ("incident", "pending_id"):
            if unit.get(key):
                c.execute("UPDATE incidents SET ended=COALESCE(ended, ?) WHERE id=?", (now, unit[key]))
                eh_assess(c, unit[key])
        removed = eh_meta(c, EH_REMOVED_KEY) or {}
        removed[uid] = {"name": unit["name"], "type": unit["type"], "at": now}
        eh_meta(c, EH_REMOVED_KEY, removed)
        eh["units"].pop(uid, None)
        eh["summary"] = eh_summary(c, now)
    state["equipment_health"] = eh["summary"]
    state["equipment_verdicts"] = equipment_verdicts()
    return {"ok": True}


def claude_equipment_facts(ref):
    try:
        incident_id = int(ref)
    except ValueError:
        return None
    with eh_lock, eh_db() as c:
        r = c.execute("SELECT * FROM incidents WHERE id=?", (incident_id,)).fetchone()
        if not r:
            return None
        inc = eh_row(r)
        changes = [eh_row(x) for x in c.execute("SELECT at, label_before, label_after, seconds_before, details FROM changes WHERE incident_id=? ORDER BY at", (incident_id,))]
        earlier = [eh_row(x) for x in c.execute("SELECT started, ended, labels, cause, routine FROM incidents WHERE unit_id=? AND id != ? AND started > ? ORDER BY started DESC LIMIT 20",
                                               (inc["unit_id"], incident_id, inc["started"] - 90 * 86400))]
        firmware = [eh_row(x) for x in c.execute("SELECT at, before, after FROM firmware WHERE unit_id=? ORDER BY at DESC LIMIT 5", (inc["unit_id"],))]
    when = lambda t: datetime.fromtimestamp(t).strftime("%Y-%m-%d %H:%M:%S") if t else None
    for x in changes:
        x["at"] = when(x["at"])
    for x in earlier:
        x["started"], x["ended"] = when(x["started"]), when(x["ended"])
    for x in firmware:
        x["at"] = when(x["at"])
    return {"unit": inc["unit_name"], "unit_type": "access point (AP7)" if inc["unit_type"] == "ap" else "switch (Switch X)",
            "started": when(inc["started"]), "ended": when(inc["ended"]),
            "seconds": round((inc["ended"] or time.time()) - inc["started"]), "labels_reported": inc["labels"], "flaps": inc["flaps"],
            "dashboard_assessment": {"likely_cause": inc["cause"], "why": inc["why"], "how_sure": inc["sure"]},
            "related_units_same_moment": inc["related"], "label_changes_with_firewalla_details": changes,
            "earlier_incidents_90_days": earlier, "firmware_changes": firmware}



def equipment_health_router_version(version):
    """The router's own Firewalla version (from the MSP): a change is logged
    like a unit's firmware change, since it can affect every unit."""
    version = str(version or "").strip()
    if not version:
        return
    with eh_lock, eh_db() as c:
        old = eh_meta(c, "router_version")
        if old and old != version:
            c.execute("INSERT INTO firmware (at, unit_id, unit_name, before, after) VALUES (?, 'router', ?, ?, ?)",
                      (time.time(), ROUTER_MODEL, old, version))
        if old != version:
            eh_meta(c, "router_version", version)
