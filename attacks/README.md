# Phase 2 - Attacks on the unprotected MAVLink link

Five attacks against the simulated ArduCopter, each a standalone script in this
folder. They all exploit the same root cause: **MAVLink (v1/v2 without signing)
has no authentication.** A message carries a source system id, but nothing
proves it, and the link is a shared channel (UDP multicast
`239.255.145.50:14550` on `linknet`) that every node can hear and transmit on -
exactly like an unencrypted SiK/telemetry radio. The attacker is just another
node on that radio, in the `attacker` container (`172.30.0.40`), reusing the
`mal-tools` image.

Everything is simulated and local. Nothing here touches real hardware or RF.

| # | Attack | Property broken | MAVLink used | Observed effect |
|---|--------|-----------------|--------------|-----------------|
| 1 | Passive recon | Confidentiality | (listen only) | Home, full mission, path, params all recovered |
| 2 | Command injection | Integrity / authenticity | `COMMAND_LONG` | Drone LANDs / disarms on a forged order |
| 3 | Mission tampering | Integrity of the plan | `MISSION_COUNT`/`MISSION_ITEM_INT` | Drone flies to an unauthorised waypoint |
| 4 | GCS impersonation | Availability / safety logic | `HEARTBEAT` + `DO_SET_MODE` | A 2nd "GCS" (same sysid 255) overrides the operator |
| 5 | Parameter tampering | Configuration integrity | `PARAM_SET` | A safety parameter (geofence) silently disabled |

## How to run

The lab reuses two prebuilt images, `mal-sitl:4.7.3` and `mal-tools:latest`
(see the top-level README for how they are built). With those present:

```bash
./scripts/run_attacks.sh            # all five, end to end
./scripts/run_attacks.sh attack3    # just one
```

Each live attack (2-5) brings up the SITL + sniffer, flies the legitimate
`gcs.py` mission, launches the attacker on the same link mid-flight, and writes:

* `captures/attackN.pcap` - the link, including the attacker's frames,
* `results/attackN_messages.csv` + `results/attackN_summary.json` - decoded,
* `results/attackN_path.png` - the flight, with authorised (black) vs injected
  (red) waypoints where relevant.

Run an attacker by hand against a running SITL:

```bash
docker compose up -d sitl sniffer
docker compose --profile attack run --rm attacker \
    python -u /lab/attacks/attack2_command_injection.py --action land --wait-flying
```

---

## Attack 1 - Passive recon / sniffing  (confidentiality)

**Script:** `attack1_recon.py` &nbsp; **Status: verified against `captures/baseline.pcap`.**

**What we do.** Nothing is transmitted. The script joins the link (or reads a
pcap) purely as a listener and reassembles intelligence from the clear-text
telemetry: the vehicle's `HOME_POSITION`, every `MISSION_ITEM_INT` of the
uploaded plan, the live `GLOBAL_POSITION_INT` track, the arm/mode timeline from
`HEARTBEAT`, and every `PARAM_VALUE` the autopilot broadcast.

**Why it works.** MAVLink telemetry is unencrypted. Confidentiality depends
entirely on the radio layer, which here (like a cheap telemetry radio) provides
none.

**Observed effect** (from the Phase 1 baseline capture, 3157 messages, **0 %
signed**):

* HOME recovered: `2.832700, 101.706200` (30 m MSL) - the XMUM launch point.
* Full 7-item mission recovered: takeoff 20 m, the 60 m square, RTL.
* 26 parameters recovered, 636 position fixes, complete path rebuilt.

**Artifacts:** `results/attack1_recon.json`, `results/attack1_path.png`.

**On a real link:** an eavesdropper with a matching radio (or SDR) learns where
the drone launched from, where it is now, where it is going and how it is
configured - without ever being detected, because listening is passive.

---

## Attack 2 - Command injection  (integrity / authenticity)

**Script:** `attack2_command_injection.py` &nbsp; **Status: verified against the live SITL.**

**What we send.** One `COMMAND_LONG` sourced from sysid **255** / compid **190**
- the real GCS's identity - while the drone is airborne:
`MAV_CMD_DO_SET_MODE` to **LAND** (or **RTL**), or
`MAV_CMD_COMPONENT_ARM_DISARM` with the force magic `21196` to cut the motors.

**Why it works.** The autopilot authorises commands by target system id, not by
any proof of who sent them. A forged frame with `target_system=1` is obeyed like
the operator's own.

**Observed (live run):** at t=49.6 s the forged `DO_SET_MODE custom=9` from
`172.30.0.40` (sysid 255) produced `COMMAND_ACK = ACCEPTED`, and the vehicle's
`HEARTBEAT` flipped `GUIDED -> LAND` at that same instant - mid-climb. The real
operator never commanded LAND.

**Artifacts:** `captures/attack2.pcap`, `results/attack2_messages.csv`,
`results/attack2_summary.json`, `results/attack2_path.png`.

**On a real link:** any transmitter in range can end the flight at will -
force a landing in the wrong place, or disarm and drop the aircraft.

---

## Attack 3 - Mission tampering  (integrity of the stored plan)

**Script:** `attack3_mission_tampering.py` &nbsp; **Status: verified against the live SITL.**

**What we send.** Posing as the GCS, we run the normal mission-upload handshake
(`MISSION_COUNT` then `MISSION_ITEM_INT` for each item) and **replace** the
vehicle's mission with our own: a rogue `NAV_WAYPOINT` 250 m east of home, then a
`LOITER_UNLIM` there. We then send `MISSION_SET_CURRENT` (and optionally force
AUTO) so it flies the new plan immediately.

**Why it works.** The mission protocol is unauthenticated. The vehicle accepts a
complete re-upload from anyone claiming to be the GCS and swaps its flight plan.

**Observed (live run):** `MISSION_ACK = ACCEPTED`; `MISSION_CURRENT` advanced
onto the injected item and the vehicle flew to the rogue waypoint
(~250 m east of home, distance-to-target closing to 0 m) - well outside the
authorised 60 m box.

**Artifacts:** `captures/attack3.pcap`, `results/attack3_messages.csv`,
`results/attack3_summary.json`, `results/attack3_path.png` (authorised square in
black, injected waypoint as a red X, track peeling off toward it),
`results/attack3_inject.json`.

**On a real link:** the aircraft can be steered to any coordinates - into
restricted airspace, out to sea, or simply away from where the operator believes
it is going.

---

## Attack 4 - GCS impersonation  (availability / safety logic)

**Script:** `attack4_gcs_impersonation.py` &nbsp; **Status: verified against the live SITL.**

**What we send.** We transmit as the **same identity** as the operator - sysid
255, compid 190 - flooding GCS `HEARTBEAT`s (so any "GCS lost" failsafe sees a
healthy link) and repeatedly forcing a mode of our choice (default **LOITER**)
with `DO_SET_MODE`, overriding the operator's AUTO mission.

**Why it works.** Two sources with identical ids are indistinguishable to the
autopilot; the last command wins. The failsafe that is supposed to protect
against a lost operator is itself defeated, because the impostor keeps the link
"alive".

**Observed (live run):** the capture shows **two senders with sysid 255** -
`255:190 @ 172.30.0.20` (real GCS) and `255:190 @ 172.30.0.40` (attacker). The
operator only ever commanded GUIDED; the attacker sent 41x `DO_SET_MODE LOITER`
and the vehicle entered **LOITER** at t=45.7 s - a mode the operator never asked
for, from a station it cannot distinguish from the real one.

**Artifacts:** `captures/attack4.pcap`, `results/attack4_messages.csv`,
`results/attack4_summary.json` (`by_source` shows the duplicate id),
`results/attack4_path.png`.

**On a real link:** an attacker can seize control from the operator or stall the
mission, and standard GCS-loss failsafes give no protection.

---

## Attack 5 - Parameter tampering  (configuration integrity)

**Script:** `attack5_param_tampering.py` &nbsp; **Status: verified against the live SITL.**

**What we send.** Posing as the GCS: `PARAM_REQUEST_READ` to read a parameter,
then `PARAM_SET` to overwrite it, then another read to confirm. Default target
`FS_THR_ENABLE -> 0` (disable the radio/throttle failsafe). Others via
`--param/--value`: `FENCE_ENABLE 0`, `BATT_LOW_VOLT 0`. (The stock lab vehicle
boots with `FENCE_ENABLE=0`, so a geofence change isn't visible; `FS_THR_ENABLE`
defaults to 1, giving a clear 1 -> 0.)

**Why it works.** `PARAM_SET` is unauthenticated and takes effect immediately; no
operator action or confirmation is required.

**Observed (live run):** `BEFORE: FS_THR_ENABLE = 1.0`; after the forged
`PARAM_SET` from `172.30.0.40`, `AFTER: FS_THR_ENABLE = 0.0`. The pcap contains
the `PARAM_SET` and the `PARAM_VALUE` echo flipping 1.0 -> 0.0 - the throttle
failsafe is silently off.

**Artifacts:** `captures/attack5.pcap` (the `PARAM_SET` + `PARAM_VALUE` frames),
`results/attack5_messages.csv`, `results/attack5_summary.json`, console
before/after.

**On a real link:** safety envelopes (geofence, failsafes, altitude/speed limits)
can be quietly removed before or during a flight, so later misbehaviour looks
like the aircraft's own fault.

---

## What Phase 3 adds

Each of these is stopped or caught by MAVLink 2 message signing (drops forged,
unsigned frames) and/or a detector (flags unknown/duplicate sysids, unsigned
frames, and commands with no matching operator action). Signing does **not**
restore confidentiality (Attack 1 still works) - that is covered in the Phase 3
"what signing doesn't fix" notes.
