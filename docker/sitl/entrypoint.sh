#!/bin/sh
# SERIAL0 = UDP multicast (239.255.145.50:14550): a shared "radio channel" every node on linknet can hear and transmit on.
set -e
HOME_LOC="${HOME_LOC:-2.8327,101.7062,30,0}"   # XMUM campus, Sepang
LINK="${LINK:-mcast:}"
exec arducopter -w --model + --speedup "${SPEEDUP:-1}" \
  --defaults /sitl/copter.parm,/sitl/lab.parm \
  --home "$HOME_LOC" -I0 --serial0 "$LINK" "$@"
