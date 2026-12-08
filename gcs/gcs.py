"""Scripted ground control station: the legitimate operator in the lab.

Connects to the shared link, uploads a mission, takes off in GUIDED, switches to
AUTO, then logs telemetry until the vehicle has landed and disarmed.
"""
import argparse
import csv
import json
import math
import sys
import threading
import time

from pymavlink import mavutil

COPTER_MODES = {0: "STABILIZE", 3: "AUTO", 4: "GUIDED", 5: "LOITER", 6: "RTL", 9: "LAND"}
VEHICLE = 1  # target sysid
M = mavutil.mavlink


def log(msg):
    print(f"[gcs {time.strftime('%H:%M:%S')}] {msg}", flush=True)


class GCS:
    def __init__(self, conn_str, sysid, compid):
        self.m = mavutil.mavlink_connection(conn_str, source_system=sysid,
                                            source_component=compid, dialect="ardupilotmega")
        self.lock = threading.Lock()
        self.alive = True
        self.armed = False
        self.mode = None
        self.pos = None  # (lat, lon, rel_alt_m)
        self.rows = []
        self.t0 = time.time()
        threading.Thread(target=self._heartbeat, daemon=True).start()

    # --- link -------------------------------------------------------------
    def send(self, fn, *args):
        with self.lock:
            fn(*args)

    def _heartbeat(self):
        while self.alive:
            self.send(self.m.mav.heartbeat_send, M.MAV_TYPE_GCS, M.MAV_AUTOPILOT_INVALID, 0, 0, 0)
            time.sleep(1)

    def recv(self, types=None, timeout=1.0):
        """Receive one message from the vehicle (ignores our own multicast echo)."""
        end = time.time() + timeout
        while time.time() < end:
            msg = self.m.recv_match(type=types, blocking=True, timeout=max(0.05, end - time.time()))
            if msg is None:
                return None
            if msg.get_srcSystem() != VEHICLE or msg.get_type() == "BAD_DATA":
                continue
            self._track(msg)
            return msg
        return None

    def _track(self, msg):
        t = round(time.time() - self.t0, 3)
        typ = msg.get_type()
        if typ == "HEARTBEAT" and msg.get_srcComponent() == 1:
            self.armed = bool(msg.base_mode & M.MAV_MODE_FLAG_SAFETY_ARMED)
            self.mode = COPTER_MODES.get(msg.custom_mode, str(msg.custom_mode))
            self.rows.append([t, typ, self.mode, int(self.armed), "", "", "", ""])
        elif typ == "GLOBAL_POSITION_INT":
            self.pos = (msg.lat / 1e7, msg.lon / 1e7, msg.relative_alt / 1000)
            self.rows.append([t, typ, self.mode, int(self.armed), *self.pos, ""])
        elif typ == "STATUSTEXT":
            log(f"vehicle: {msg.text}")
            self.rows.append([t, typ, self.mode, int(self.armed), "", "", "", msg.text])

    def pump(self, seconds):
        end = time.time() + seconds
        while time.time() < end:
            self.recv(timeout=end - time.time())

    # --- commands ---------------------------------------------------------
    def command(self, cmd, *params, timeout=3):
        p = list(params) + [0] * (7 - len(params))
        self.send(self.m.mav.command_long_send, VEHICLE, 1, cmd, 0, *p)
        end = time.time() + timeout
        while time.time() < end:
            ack = self.recv("COMMAND_ACK", timeout=end - time.time())
            if ack and ack.command == cmd:
                return ack.result
        return None

    def set_mode(self, name):
        num = {v: k for k, v in COPTER_MODES.items()}[name]
        return self.command(M.MAV_CMD_DO_SET_MODE, M.MAV_MODE_FLAG_CUSTOM_MODE_ENABLED, num)

    def stream_rates(self, hz=5):
        for msg_id in (M.MAVLINK_MSG_ID_GLOBAL_POSITION_INT, M.MAVLINK_MSG_ID_GPS_RAW_INT,
                       M.MAVLINK_MSG_ID_EKF_STATUS_REPORT, M.MAVLINK_MSG_ID_MISSION_CURRENT):
            self.command(M.MAV_CMD_SET_MESSAGE_INTERVAL, msg_id, int(1e6 / hz), timeout=1)

    def upload_mission(self, items):
        """items: list of (cmd, lat, lon, alt). Index 0 is the home slot."""
        self.send(self.m.mav.mission_count_send, VEHICLE, 1, len(items), M.MAV_MISSION_TYPE_MISSION)
        end = time.time() + 20
        while time.time() < end:
            msg = self.recv(["MISSION_REQUEST_INT", "MISSION_REQUEST", "MISSION_ACK"], timeout=2)
            if msg is None:
                continue
            if msg.get_type() == "MISSION_ACK":
                return msg.type == M.MAV_MISSION_ACCEPTED
            cmd, lat, lon, alt = items[msg.seq]
            self.send(self.m.mav.mission_item_int_send, VEHICLE, 1, msg.seq,
                      M.MAV_FRAME_GLOBAL_RELATIVE_ALT_INT, cmd, 0, 1, 0, 0, 0, 0,
                      int(lat * 1e7), int(lon * 1e7), alt, M.MAV_MISSION_TYPE_MISSION)
        return False


def offset(lat, lon, north_m, east_m):
    dlat = north_m / 6378137.0
    dlon = east_m / (6378137.0 * math.cos(math.radians(lat)))
    return lat + math.degrees(dlat), lon + math.degrees(dlon)


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--conn", default="mcast:")
    ap.add_argument("--mission", default="/lab/gcs/missions/square.json")
    ap.add_argument("--out", default="/lab/results/baseline")
    ap.add_argument("--sysid", type=int, default=255)
    ap.add_argument("--compid", type=int, default=190)
    ap.add_argument("--timeout", type=int, default=400, help="max seconds for the whole flight")
    a = ap.parse_args()

    spec = json.load(open(a.mission))
    g = GCS(a.conn, a.sysid, a.compid)

    log("waiting for vehicle heartbeat")
    if not g.recv("HEARTBEAT", timeout=60):
        sys.exit("no heartbeat from vehicle")
    log("vehicle found, requesting telemetry")
    g.stream_rates()

    log("waiting for position fix")
    end = time.time() + 120
    while g.pos is None or abs(g.pos[0]) < 1:
        if time.time() > end:
            sys.exit("no position")
        g.recv(timeout=1)
    home_lat, home_lon, _ = g.pos

    # mission: home slot, takeoff, waypoints (north/east offsets in metres), RTL
    items = [(M.MAV_CMD_NAV_WAYPOINT, home_lat, home_lon, 0),
             (M.MAV_CMD_NAV_TAKEOFF, home_lat, home_lon, spec["takeoff_alt"])]
    wps = []
    for wp in spec["waypoints"]:
        lat, lon = offset(home_lat, home_lon, wp["north"], wp["east"])
        items.append((M.MAV_CMD_NAV_WAYPOINT, lat, lon, wp["alt"]))
        wps.append({"lat": lat, "lon": lon, "alt": wp["alt"]})
    items.append((M.MAV_CMD_NAV_RETURN_TO_LAUNCH, 0, 0, 0))
    json.dump(wps, open(a.out + "_mission.json", "w"), indent=1)

    log(f"uploading mission ({len(items) - 1} items)")
    if not g.upload_mission(items):
        sys.exit("mission upload rejected")
    log("mission accepted")

    log("GUIDED + arm (retrying until pre-arm checks pass)")
    g.set_mode("GUIDED")
    end = time.time() + 120
    while not g.armed:
        if time.time() > end:
            sys.exit("could not arm")
        g.command(M.MAV_CMD_COMPONENT_ARM_DISARM, 1)
        g.pump(2)
    log("armed, taking off")
    g.command(M.MAV_CMD_NAV_TAKEOFF, 0, 0, 0, 0, 0, 0, spec["takeoff_alt"])
    while g.pos[2] < spec["takeoff_alt"] * 0.9:
        g.recv(timeout=1)
    log("at altitude, switching to AUTO")
    g.set_mode("AUTO")

    end = time.time() + a.timeout
    while g.armed and time.time() < end:
        g.recv(timeout=1)
    log("landed and disarmed" if not g.armed else "timeout while still armed")
    g.alive = False

    with open(a.out + "_gcs.csv", "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["t", "msg", "mode", "armed", "lat", "lon", "rel_alt_m", "text"])
        w.writerows(g.rows)
    log(f"wrote {a.out}_gcs.csv ({len(g.rows)} rows)")
    sys.exit(0 if not g.armed else 1)


if __name__ == "__main__":
    main()
