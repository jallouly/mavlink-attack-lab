"""Decode MAVLink traffic from a pcap.

Usage: python analysis/decode_pcap.py captures/baseline.pcap --out results/baseline
Writes <out>_messages.csv (one row per MAVLink message) and <out>_summary.json.
"""
import argparse
import csv
import json
import socket
import sys
from collections import Counter, defaultdict

import dpkt
from pymavlink.dialects.v20 import ardupilotmega as mav


def udp_packets(path, port):
    """Yield (ts, src_ip, src_port, dst_ip, dst_port, payload) for UDP packets on `port`."""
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
            yield (ts, socket.inet_ntoa(ip.src), udp.sport,
                   socket.inet_ntoa(ip.dst), udp.dport, bytes(udp.data))


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("pcap")
    ap.add_argument("--out", required=True, help="output prefix")
    ap.add_argument("--port", type=int, default=14550)
    a = ap.parse_args()

    parsers = {}
    rows = []
    n_pkts = bad = 0
    t0 = None
    for ts, sip, sport, dip, dport, payload in udp_packets(a.pcap, a.port):
        n_pkts += 1
        t0 = ts if t0 is None else t0
        p = parsers.setdefault((sip, sport), mav.MAVLink(None))
        p.robust_parsing = True
        try:
            msgs = p.parse_buffer(payload) or []
        except mav.MAVError:
            bad += 1
            continue
        for m in msgs:
            if m.get_type() == "BAD_DATA":
                bad += 1
                continue
            fields = m.to_dict()
            fields.pop("mavpackettype", None)
            rows.append({
                "t_rel": round(ts - t0, 3), "src_ip": sip, "src_port": sport,
                "dst_ip": dip, "dst_port": dport, "sysid": m.get_srcSystem(),
                "compid": m.get_srcComponent(), "msg_type": m.get_type(),
                "seq": m.get_seq(), "mavlink_version": 2 if m.get_msgbuf()[:1] == b"\xfd" else 1,
                "signed": bool(getattr(m, "_signed", False)),
                "fields": json.dumps(fields, default=str),
            })

    if not rows:
        sys.exit(f"no MAVLink messages found on UDP port {a.port} in {a.pcap}")

    with open(a.out + "_messages.csv", "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)

    by_type = Counter(r["msg_type"] for r in rows)
    by_src = defaultdict(lambda: {"count": 0, "first_t": None, "last_t": None})
    for r in rows:
        s = by_src[f'{r["sysid"]}:{r["compid"]}@{r["src_ip"]}']
        s["count"] += 1
        s["first_t"] = r["t_rel"] if s["first_t"] is None else s["first_t"]
        s["last_t"] = r["t_rel"]
    signed_pct = round(100 * sum(r["signed"] for r in rows) / len(rows), 2)
    summary = {
        "pcap": a.pcap, "total_packets": n_pkts, "total_messages": len(rows),
        "bad_data": bad, "duration_s": rows[-1]["t_rel"], "signed_pct": signed_pct,
        "by_msg_type": dict(by_type.most_common()), "by_source": dict(by_src),
    }
    json.dump(summary, open(a.out + "_summary.json", "w"), indent=1)

    print(f"{a.pcap}: {n_pkts} packets, {len(rows)} MAVLink messages, "
          f"{bad} bad, {summary['duration_s']} s, {signed_pct}% signed")
    print("\nTop message types:")
    for t, c in by_type.most_common(10):
        print(f"  {t:<28}{c:>7}")
    print("\nSources (sysid:compid@ip):")
    for k, v in by_src.items():
        print(f"  {k:<26}{v['count']:>7}  t={v['first_t']}..{v['last_t']}")


if __name__ == "__main__":
    main()
