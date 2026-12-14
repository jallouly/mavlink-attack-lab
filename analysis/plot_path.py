"""Plot the vehicle's flight path from a decoded messages CSV.

Usage: python analysis/plot_path.py results/baseline_messages.csv --out results/baseline \
           [--mission results/baseline_mission.json] [--gif]
"""
import argparse
import csv
import json
import math
import os
import sys

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
from matplotlib.animation import FuncAnimation, PillowWriter  # noqa: E402

R = 6378137.0


def load_track(path, sysid):
    t, lat, lon, alt, seen = [], [], [], [], set()
    with open(path) as f:
        for r in csv.DictReader(f):
            if r["msg_type"] != "GLOBAL_POSITION_INT" or int(r["sysid"]) != sysid:
                continue
            if r["t_rel"] in seen:
                continue
            seen.add(r["t_rel"])
            d = json.loads(r["fields"])
            if d["lat"] == 0:
                continue
            t.append(float(r["t_rel"]))
            lat.append(d["lat"] / 1e7)
            lon.append(d["lon"] / 1e7)
            alt.append(d["relative_alt"] / 1000)
    return t, lat, lon, alt


def to_en(lat, lon, lat0, lon0):
    e = [math.radians(x - lon0) * R * math.cos(math.radians(lat0)) for x in lon]
    n = [math.radians(y - lat0) * R for y in lat]
    return e, n


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("csv")
    ap.add_argument("--out", required=True)
    ap.add_argument("--mission", help="authorised mission json (drawn as black WPs)")
    ap.add_argument("--inject", help="attacker waypoints json (drawn red) - for Phase 2 attacks")
    ap.add_argument("--title", help="override the figure title")
    ap.add_argument("--sysid", type=int, default=1)
    ap.add_argument("--gif", action="store_true")
    a = ap.parse_args()

    t, lat, lon, alt = load_track(a.csv, a.sysid)
    if len(t) < 2:
        sys.exit(f"no GLOBAL_POSITION_INT data for sysid {a.sysid} in {a.csv}")
    e, n = to_en(lat, lon, lat[0], lon[0])
    wps = json.load(open(a.mission)) if a.mission else []
    we, wn = to_en([w["lat"] for w in wps], [w["lon"] for w in wps], lat[0], lon[0])
    inj = json.load(open(a.inject)) if a.inject else []
    ie, in_ = to_en([w["lat"] for w in inj], [w["lon"] for w in inj], lat[0], lon[0])

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(12, 5))
    ax1.plot(e, n, lw=1.5, label="flight path")
    ax1.plot(e[0], n[0], "go", ms=9, label="start")
    ax1.plot(e[-1], n[-1], "rs", ms=8, label="end")
    for i, (x, y) in enumerate(zip(we, wn), 1):
        ax1.plot(x, y, "kx", ms=9, label="authorised WP" if i == 1 else None)
        ax1.annotate(f"WP{i}", (x, y), textcoords="offset points", xytext=(5, 5))
    for i, (x, y) in enumerate(zip(ie, in_), 1):
        ax1.plot(x, y, "rX", ms=11, label="injected WP" if i == 1 else None)
        ax1.annotate(f"INJ{i}", (x, y), textcoords="offset points", xytext=(5, 5), color="red")
    ax1.set(xlabel="East (m)", ylabel="North (m)", title="Top-down path")
    ax1.set_aspect("equal", adjustable="datalim")
    ax1.grid(alpha=.3)
    ax1.legend(loc="best", fontsize=8)
    ax2.plot(t, alt)
    ax2.set(xlabel="time (s)", ylabel="altitude above home (m)", title="Altitude")
    ax2.grid(alpha=.3)
    fig.suptitle(a.title or f"MAVLink lab - {os.path.basename(a.csv)}")
    fig.tight_layout()
    fig.savefig(a.out + "_path.png", dpi=120)
    print(f"wrote {a.out}_path.png ({len(t)} points, {t[-1] - t[0]:.0f} s)")

    if a.gif:
        fig2, ax = plt.subplots(figsize=(6, 6))
        pad = 10
        ax.set_xlim(min(e + we) - pad, max(e + we) + pad)
        ax.set_ylim(min(n + wn) - pad, max(n + wn) + pad)
        ax.set_aspect("equal")
        ax.grid(alpha=.3)
        ax.set(xlabel="East (m)", ylabel="North (m)")
        ax.plot(we, wn, "kx", ms=9)
        line, = ax.plot([], [], lw=2)
        dot, = ax.plot([], [], "ro")
        title = ax.set_title("")
        frames = list(range(1, len(t), max(1, len(t) // 80))) + [len(t) - 1]

        def draw(i):
            line.set_data(e[:i + 1], n[:i + 1])
            dot.set_data([e[i]], [n[i]])
            title.set_text(f"t = {t[i] - t[0]:.0f} s   alt = {alt[i]:.0f} m")
            return line, dot, title

        FuncAnimation(fig2, draw, frames=frames, blit=False).save(
            a.out + "_path.gif", writer=PillowWriter(fps=10))
        print(f"wrote {a.out}_path.gif ({len(frames)} frames)")


if __name__ == "__main__":
    main()
