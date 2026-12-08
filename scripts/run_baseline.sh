#!/usr/bin/env bash
# Phase 1 baseline, one command: start the link -> fly the mission -> capture -> decode -> plot -> stop.
set -euo pipefail
cd "$(dirname "$0")/.."
export RUN="${RUN:-baseline}"
PY=.venv/bin/python
[ -x "$PY" ] || { python3 -m venv .venv && .venv/bin/pip install -q pymavlink dpkt matplotlib pillow; }

cleanup() { docker compose --profile fly down --remove-orphans >/dev/null 2>&1 || true; }
trap cleanup EXIT

rm -f "captures/$RUN.pcap"
echo "== starting SITL + sniffer"
docker compose up -d sitl sniffer
echo "== flying mission (GCS)"
docker compose --profile fly run --rm gcs
sleep 2   # let tcpdump flush the last packets
docker compose stop sniffer >/dev/null

echo "== decoding capture"
$PY analysis/decode_pcap.py "captures/$RUN.pcap" --out "results/$RUN"
echo "== plotting"
$PY analysis/plot_path.py "results/${RUN}_messages.csv" --out "results/$RUN" \
    --mission "results/${RUN}_mission.json" --gif
echo "== done: captures/$RUN.pcap, results/${RUN}_*"
