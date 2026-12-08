# MAVLink Attack & Defence Lab

Autonomous drones (ArduPilot, PX4) talk to their ground station over **MAVLink**. By default MAVLink has
no authentication. A vehicle accepts any well-formed message, whoever sent it. This lab shows what that
means in practice: it attacks an unprotected link, adds defences (MAVLink 2 message signing plus a
detector), and measures the difference.

**Everything is simulated:** ArduCopter SITL on an isolated Docker network. No real aircraft and no
radio transmission.

## Status
| Phase | Content | State |
|---|---|---|
| 1 | Baseline: simulated copter flies a mission; link captured, decoded and plotted | ✅ done |
| 2 | Attacks: sniffing, command injection, mission tampering, GCS impersonation, param tampering | planned |
| 3 | Defences: MAVLink 2 signing, intrusion detector, results matrix | planned |

Full plan: [PLAN.md](PLAN.md)

## Architecture
```
            Docker network "linknet" = the radio link (UDP multicast 239.255.145.50:14550)
 ┌───────────────┐                                              ┌───────────────┐
 │ sitl          │ ◄──────────────── MAVLink ─────────────────► │ gcs           │
 │ ArduCopter    │                                              │ scripted      │
 │ 4.7.3 SITL    │                                              │ operator      │
 │ sysid 1       │                                              │ sysid 255     │
 └──────┬────────┘                                              └───────────────┘
        │ same network namespace
 ┌──────┴────────┐
 │ sniffer       │ tcpdump → captures/*.pcap
 └───────────────┘
```
Multicast models a shared radio channel. Every node on the network hears every packet and can transmit,
the same as anyone in range of an unencrypted telemetry radio.

## Run it
Requires Docker and Python 3.

```bash
docker build -t mal-sitl:4.7.3 docker/sitl     # official ArduCopter 4.7.3 SITL binary, SHA-256 pinned
docker build -t mal-tools:latest docker/tools  # python + pymavlink + tcpdump
./scripts/run_baseline.sh                      # fly → capture → decode → plot (about 3 min)
```

## Phase 1 results: baseline

The scripted ground station uploads a 60 m square mission, arms, takes off to 20 m, flies it in AUTO
and returns to land. The sniffer records the whole link.

![baseline flight](results/baseline_path.png)

| Metric | Value |
|---|---|
| Duration | 136 s |
| MAVLink messages captured | 3,157 (vehicle 2,991 / GCS 166) |
| **Signed messages** | **0 %** |
| Decoded from the pcap alone | live position, GPS, mission progress, parameters, every command and ACK |

**Takeaway:** someone who only listens to the link already learns where the drone is, where it's going
and every command the operator sends. Nothing on the link proves who sent a message. Phase 2 exploits
exactly that.

## Repo layout
```
docker/sitl/     ArduCopter SITL image      gcs/          scripted ground station + missions
docker/tools/    python/pymavlink/tcpdump   analysis/     pcap decoder, path plotter
captures/        pcaps (evidence)           results/      CSV, JSON summaries, plots
scripts/         one-command runs           attacks/ defences/   Phases 2 and 3
```

## Ethics
For education and defensive research only. Every attack runs against a simulated vehicle on an isolated
network. Don't run these against aircraft or radios you don't own or have permission to test.
