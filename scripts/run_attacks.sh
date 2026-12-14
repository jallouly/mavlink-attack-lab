#!/usr/bin/env bash
# Phase 2 attacks, one command: for each active attack, bring up the link, fly the
# legitimate mission, launch the attacker on the same "radio", capture, decode, plot.
#
#   attack1  passive recon      - offline, from captures/baseline.pcap (no flight needed)
#   attack2  command injection  - force LAND mid-flight as the spoofed GCS
#   attack3  mission tampering  - overwrite the mission with a rogue waypoint
#   attack4  GCS impersonation  - a 2nd station (same sysid 255) fights the operator
#   attack5  parameter tampering- disable the geofence via PARAM_SET
#
# Artifacts per attack: captures/attackN.pcap, results/attackN_messages.csv,
# results/attackN_summary.json, results/attackN_path.png (+ recon.json for #1).
set -euo pipefail
cd "$(dirname "$0")/.."
PY=.venv/bin/python
[ -x "$PY" ] || { python3 -m venv .venv && .venv/bin/pip install -q pymavlink dpkt matplotlib pillow; }

# The attacker and the whole lab reuse the existing images. They are NOT built here.
if ! docker image inspect mal-sitl:4.7.3 >/dev/null 2>&1 || ! docker image inspect mal-tools:latest >/dev/null 2>&1; then
  echo "ERROR: images mal-sitl:4.7.3 and/or mal-tools:latest are missing." >&2
  echo "Build them once (needs you - image builds are gated here):" >&2
  echo "    docker build -t mal-sitl:4.7.3 docker/sitl" >&2
  echo "    docker build -t mal-tools:latest docker/tools" >&2
  exit 1
fi

export HOST_UID="$(id -u)" HOST_GID="$(id -g)"
WARMUP="${WARMUP:-45}"   # seconds to let the GCS arm, take off and enter AUTO before striking

down() { docker compose --profile fly --profile attack down --remove-orphans >/dev/null 2>&1 || true; }
trap down EXIT

decode_plot() {   # $1 = run name; $2.. = extra plot_path args
  local name=$1; shift
  $PY analysis/decode_pcap.py "captures/$name.pcap" --out "results/$name"
  $PY analysis/plot_path.py "results/${name}_messages.csv" --out "results/$name" "$@" || \
    echo "   (no vehicle track to plot for $name)"
}

# One live attack: fly the mission, strike mid-flight, capture the lot.
# $1 = run name, $2 = warmup secs, $3.. = attacker argv
fly_and_attack() {
  local name=$1 warm=$2; shift 2
  echo "== [$name] starting SITL + sniffer (capture -> captures/$name.pcap)"
  export RUN="$name"
  rm -f "captures/$name.pcap"
  down
  docker compose up -d sitl sniffer
  echo "== [$name] launching legitimate GCS flight (background)"
  docker compose --profile fly run --rm gcs >"results/${name}_gcs.log" 2>&1 &
  local gcs_cli=$!
  echo "== [$name] warming up ${warm}s (GCS arming / takeoff / AUTO) ..."
  sleep "$warm"
  echo "== [$name] launching attacker: $*"
  docker compose --profile attack run --rm attacker "$@" || echo "   (attacker exited non-zero; see output above)"
  sleep 8                               # let tcpdump flush
  kill "$gcs_cli" 2>/dev/null || true
  docker compose --profile fly stop gcs >/dev/null 2>&1 || true
  docker compose stop sniffer >/dev/null 2>&1 || true
}

ONLY="${1:-all}"   # run one attack (e.g. ./run_attacks.sh attack3) or all

# ---- Attack 1: passive recon (offline, reproducible) ---------------------- #
if [ "$ONLY" = all ] || [ "$ONLY" = attack1 ]; then
  echo "== [attack1] passive recon of captures/baseline.pcap"
  $PY attacks/attack1_recon.py --pcap captures/baseline.pcap --out results/attack1
fi

# ---- Attack 2: command injection (force LAND) ----------------------------- #
if [ "$ONLY" = all ] || [ "$ONLY" = attack2 ]; then
  fly_and_attack attack2 "$WARMUP" \
    python -u /lab/attacks/attack2_command_injection.py --action land --wait-flying --settle 20
  decode_plot attack2 --mission "results/baseline_mission.json" \
    --title "Attack 2 - command injection: GCS-spoofed LAND cuts the mission short"
fi

# ---- Attack 3: mission tampering (rogue waypoint 250 m east) -------------- #
if [ "$ONLY" = all ] || [ "$ONLY" = attack3 ]; then
  fly_and_attack attack3 "$WARMUP" \
    python -u /lab/attacks/attack3_mission_tampering.py --east 250 --alt 30 --force-auto --settle 35
  # draw the authorised square (black) vs the injected waypoint (red):
  # 250 m east of the XMUM home, matching the attack script's offset.
  $PY <<'PYEOF' || true
import json, math
R = 6378137.0
lat0, lon0 = 2.8327, 101.7062            # XMUM home (from the SITL --home)
dlon = 250 / (R * math.cos(math.radians(lat0)))
json.dump([{"lat": lat0, "lon": lon0 + math.degrees(dlon), "alt": 30}],
          open("results/attack3_inject.json", "w"))
PYEOF
  decode_plot attack3 --mission "results/baseline_mission.json" \
    --inject "results/attack3_inject.json" \
    --title "Attack 3 - mission tampering: drone peels off to the attacker's waypoint"
fi

# ---- Attack 4: GCS impersonation (two stations, same sysid 255) ----------- #
if [ "$ONLY" = all ] || [ "$ONLY" = attack4 ]; then
  fly_and_attack attack4 "$WARMUP" \
    python -u /lab/attacks/attack4_gcs_impersonation.py --mode LOITER --duration 40
  decode_plot attack4 --mission "results/baseline_mission.json" \
    --title "Attack 4 - GCS impersonation: impostor (sysid 255) overrides the operator"
  echo "== [attack4] sources on the link (look for sysid 255 from two IPs):"
  $PY -c "import json;s=json.load(open('results/attack4_summary.json'));print(json.dumps(s['by_source'],indent=1))" || true
fi

# ---- Attack 5: parameter tampering (disable the geofence) ----------------- #
if [ "$ONLY" = all ] || [ "$ONLY" = attack5 ]; then
  fly_and_attack attack5 10 \
    python -u /lab/attacks/attack5_param_tampering.py --param FS_THR_ENABLE --value 0
  decode_plot attack5 \
    --title "Attack 5 - parameter tampering: throttle failsafe disabled via PARAM_SET"
fi

echo "== done. Artifacts in captures/attack*.pcap and results/attack*_*"
