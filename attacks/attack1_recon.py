#!/usr/bin/env python3
"""Attack 1 - Passive recon / sniffing.

Threat: confidentiality. MAVLink telemetry is unencrypted, so anyone on the
radio link learns everything without transmitting a single byte. This script is
a pure listener: it NEVER sends. From traffic alone it rebuilds

  * the vehicle's home position,
  * the full uploaded mission (every waypoint the operator sent),
  * the live flight path,
  * the arm/mode timeline,
  * every parameter the autopilot reported,
  * who is on the link (sysid:compid @ IP) and whether anything was signed.

Two sources of traffic are supported:
  * a pcap on disk (default captures/baseline.pcap) - reproducible, offline;
  * the live link (--live SECONDS) - run inside the attacker container, which
    sits on linknet and can hear the multicast "radio channel" directly.

This is Phase 1's passive listening packaged as attack #1: it is the baseline
that every active attack (2-5) builds on, because to spoof the operator you
first learn the vehicle id, home and mission by listening.

Outputs (prefix from --out, default results/attack1):
  <out>_recon.json   machine-readable intelligence report
  <out>_path.png     reconstructed top-down path + altitude, from the link alone
"""
import argparse
import json
import math
import socket
import sys
from collections import Counter, defaultdict

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402

# MAV_CMD numbers we care about when printing a human-readable mission.
CMD_NAMES = {16: "WAYPOINT", 17: "LOITER_UNLIM", 18: "LOITER_TURNS", 19: "LOITER_TIME",
             20: "RTL", 21: "LAND", 22: "TAKEOFF", 82: "SPLINE_WAYPOINT"}
COPTER_MODES = {0: "STABILIZE", 3: "AUTO", 4: "GUIDED", 5: "LOITER", 6: "RTL", 9: "LAND"}
MAV_MODE_FLAG_SAFETY_ARMED = 128
R = 6378137.0


# --------------------------------------------------------------------------- #
# Message sources: a pcap on disk, or the live link.
# --------------------------------------------------------------------------- #
def messages_from_pcap(path, port=14550):
    """Yield (t_rel, src_ip, mavlink_msg) for every MAVLink message in a pcap."""
    import dpkt
    from pymavlink.dialects.v20 import ardupilotmega as mav

    parsers = {}
    t0 = None
    with open(path, "rb") as f:
        try:
            reader = dpkt.pcap.Reader(f)
        except ValueError:
            f.seek(0)
            reader = dpkt.pcapng.Reader(f)
        link = reader.datalink()
        for ts, buf in reader:
            try:
                if link == dpkt.pcap.DLT_LINUX_SLL:
                    ip = dpkt.sll.SLL(buf).data
                elif link == 276:  # DLT_LINUX_SLL2
                    ip = dpkt.sll2.SLL2(buf).data
                else:
                    ip = dpkt.ethernet.Ethernet(buf).data
            except (dpkt.dpkt.UnpackError, AttributeError):
                continue
            if not isinstance(ip, dpkt.ip.IP) or not isinstance(ip.data, dpkt.udp.UDP):
                continue
            udp = ip.data
            if port not in (udp.sport, udp.dport):
                continue
            t0 = ts if t0 is None else t0
            sip = socket.inet_ntoa(ip.src)
            p = parsers.setdefault((sip, udp.sport), mav.MAVLink(None))
            p.robust_parsing = True
            try:
                for m in (p.parse_buffer(bytes(udp.data)) or []):
                    if m.get_type() != "BAD_DATA":
                        yield round(ts - t0, 3), sip, m
            except mav.MAVError:
                continue


def messages_from_live(seconds):
    """Yield (t_rel, src_ip, mavlink_msg) by passively joining the live link."""
    import time
    from pymavlink import mavutil
    # No source_system is set and we never transmit: a silent eavesdropper.
    link = mavutil.mavlink_connection("mcast:", dialect="ardupilotmega")
    t0 = time.time()
    end = t0 + seconds
    while time.time() < end:
        m = link.recv_match(blocking=True, timeout=1)
        if m is None or m.get_type() == "BAD_DATA":
            continue
        # The multicast socket does not expose the sender IP; label by id instead.
        yield round(time.time() - t0, 3), f"sys{m.get_srcSystem()}", m


# --------------------------------------------------------------------------- #
# Recon
# --------------------------------------------------------------------------- #
def to_en(lat, lon, lat0, lon0):
    e = [math.radians(x - lon0) * R * math.cos(math.radians(lat0)) for x in lon]
    n = [math.radians(y - lat0) * R for y in lat]
    return e, n


def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--pcap", default="captures/baseline.pcap",
                    help="pcap to analyse (ignored if --live is given)")
    ap.add_argument("--live", type=int, metavar="SECONDS",
                    help="instead of a pcap, sniff the live link for N seconds")
    ap.add_argument("--out", default="results/attack1")
    ap.add_argument("--vehicle", type=int, default=1, help="target vehicle sysid")
    a = ap.parse_args()

    src = (messages_from_live(a.live) if a.live
           else messages_from_pcap(a.pcap))
    label = f"live link ({a.live}s)" if a.live else a.pcap

    sources = defaultdict(lambda: {"count": 0, "msgs": Counter()})
    signed = total = 0
    home = None
    mission = {}            # seq -> item
    params = {}             # param_id -> value
    track = []              # (t, lat, lon, rel_alt)
    events = []             # (t, "mode=AUTO" / "ARMED" / status text ...)
    last_mode = last_armed = None

    for t, sip, m in src:
        typ = m.get_type()
        total += 1
        signed += bool(getattr(m, "_signed", False))
        key = f"{m.get_srcSystem()}:{m.get_srcComponent()}@{sip}"
        sources[key]["count"] += 1
        sources[key]["msgs"][typ] += 1

        if typ == "HOME_POSITION":
            home = {"lat": m.latitude / 1e7, "lon": m.longitude / 1e7,
                    "alt_m": m.altitude / 1000}
        elif typ == "GPS_GLOBAL_ORIGIN" and home is None:
            home = {"lat": m.latitude / 1e7, "lon": m.longitude / 1e7,
                    "alt_m": m.altitude / 1000}
        elif typ == "MISSION_COUNT":
            mission = {}                           # a fresh upload: drop the old plan
        elif typ == "MISSION_ITEM_INT":
            mission[m.seq] = {"seq": m.seq, "cmd": m.command,
                              "cmd_name": CMD_NAMES.get(m.command, str(m.command)),
                              "lat": m.x / 1e7, "lon": m.y / 1e7, "alt_m": m.z}
        elif typ == "PARAM_VALUE":
            params[m.param_id] = round(m.param_value, 6)
        elif typ == "GLOBAL_POSITION_INT" and m.get_srcSystem() == a.vehicle and m.lat:
            track.append((t, m.lat / 1e7, m.lon / 1e7, m.relative_alt / 1000))
        elif typ == "HEARTBEAT" and m.get_srcSystem() == a.vehicle and m.get_srcComponent() == 1:
            mode = COPTER_MODES.get(m.custom_mode, str(m.custom_mode))
            armed = bool(m.base_mode & MAV_MODE_FLAG_SAFETY_ARMED)
            if mode != last_mode:
                events.append((t, f"mode -> {mode}"))
                last_mode = mode
            if armed != last_armed:
                events.append((t, "ARMED" if armed else "DISARMED"))
                last_armed = armed
        elif typ == "STATUSTEXT":
            events.append((t, f"vehicle says: {m.text}"))

    if total == 0:
        sys.exit(f"no MAVLink messages found in {label}")

    mission_list = [mission[k] for k in sorted(mission)]
    report = {
        "source": label,
        "messages_seen": total,
        "signed_pct": round(100 * signed / total, 2),
        "link_participants": {k: {"count": v["count"],
                                  "top_msgs": dict(v["msgs"].most_common(5))}
                              for k, v in sources.items()},
        "home": home,
        "mission_waypoints": mission_list,
        "arm_mode_timeline": [{"t": t, "event": e} for t, e in events],
        "parameters_recovered": len(params),
        "parameters": params,
        "flight_points": len(track),
    }
    json.dump(report, open(a.out + "_recon.json", "w"), indent=1, default=str)

    # ---- human-readable intel summary ------------------------------------- #
    print(f"== Attack 1: passive recon of {label}")
    print(f"   messages intercepted : {total}  (signed: {report['signed_pct']} %)")
    print(f"   link participants    :")
    for k, v in report["link_participants"].items():
        print(f"      {k:<26} {v['count']:>6} msgs  {list(v['top_msgs'])[:3]}")
    if home:
        print(f"   HOME recovered       : {home['lat']:.6f}, {home['lon']:.6f}  ({home['alt_m']:.0f} m MSL)")
    print(f"   MISSION recovered    : {len(mission_list)} items")
    for it in mission_list:
        print(f"      seq {it['seq']:>2}  {it['cmd_name']:<13} {it['lat']:.6f}, {it['lon']:.6f}  {it['alt_m']:.0f} m")
    print(f"   PARAMETERS recovered : {len(params)} (e.g. "
          f"{', '.join(list(params)[:6])})")
    print(f"   FLIGHT PATH          : {len(track)} fixes "
          + (f"from t={track[0][0]}s to t={track[-1][0]}s" if track else "(none)"))

    # ---- rebuild the path from the link alone ----------------------------- #
    if track:
        lat = [p[1] for p in track]
        lon = [p[2] for p in track]
        tt = [p[0] for p in track]
        alt = [p[3] for p in track]
        lat0, lon0 = lat[0], lon[0]
        e, n = to_en(lat, lon, lat0, lon0)
        we = wn = []
        if mission_list:
            we, wn = to_en([it["lat"] for it in mission_list if it["lat"]],
                           [it["lon"] for it in mission_list if it["lon"]],
                           lat0, lon0)

        fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(12, 5))
        ax1.plot(e, n, lw=1.5, color="tab:blue", label="reconstructed path")
        ax1.plot(e[0], n[0], "go", ms=9, label="start")
        ax1.plot(e[-1], n[-1], "rs", ms=8, label="end")
        for i, (x, y) in enumerate(zip(we, wn), 1):
            ax1.plot(x, y, "kx", ms=9)
            ax1.annotate(f"WP{i}", (x, y), textcoords="offset points", xytext=(5, 5))
        ax1.set(xlabel="East (m)", ylabel="North (m)",
                title="Path rebuilt from sniffed telemetry")
        ax1.set_aspect("equal", adjustable="datalim")
        ax1.grid(alpha=.3)
        ax1.legend(loc="best", fontsize=8)
        ax2.plot(tt, alt, color="tab:blue")
        ax2.set(xlabel="time (s)", ylabel="altitude above home (m)", title="Altitude")
        ax2.grid(alpha=.3)
        fig.suptitle("Attack 1 - confidentiality: full flight recovered by listening only")
        fig.tight_layout()
        fig.savefig(a.out + "_path.png", dpi=120)
        print(f"   wrote {a.out}_path.png and {a.out}_recon.json")
    else:
        print(f"   wrote {a.out}_recon.json (no position fixes to plot)")


if __name__ == "__main__":
    main()
