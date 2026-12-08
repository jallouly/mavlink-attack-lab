#!/usr/bin/env bash
# Live demo: start the simulator + passive map viewer, open http://localhost:8000, then fly the mission.
# Leaves everything running afterwards; stop with:  docker compose --profile view --profile fly down
set -euo pipefail
cd "$(dirname "$0")/.."
export RUN="${RUN:-live}"
docker compose --profile view up -d sitl viewer
echo "map: http://localhost:8000   (flying in 10 s)"
sleep 10
docker compose --profile fly run --rm gcs
