#!/bin/sh
# restart-gw.sh — safe gateway Xray restart.
# Fixes the duplicate-Xray root cause (2026-11-28: two gateway Xrays sharing
# port 12346, one killed manually, whole house went offline once before):
#   The old script used `pkill -f "config-gw.json"`. That bare pattern
#   matched the `su -c` process itself, so the kill could abort the restart
#   before the old Xray died; a new Xray was then started while the old one
#   still lived, leaving two Xrays on 12346 (SO_REUSEPORT lets both bind).
# This version:
#   1. Kills by exact PID from pgrep with a pattern that includes "xray",
#      so it can never match su/sh/pgrep itself.
#   2. Waits until the old Xray is fully gone (SIGKILL stragglers).
#   3. Lets the gateway.sh keep-alive loop start the replacement — the loop
#      is the single starter, so no race. If the loop is not running, it
#      starts Xray directly as a fallback.
#   4. Verifies exactly one gateway Xray is running (when it starts one
#      directly); when the loop restarts it, the panel/ps check after ~15s
#      should also show exactly one.
# Run as root: su -c 'sh /data/data/com.termux/files/home/restart-gw.sh'

XRAY=/data/data/com.termux/files/home/xray/xray
CFG=/data/data/com.termux/files/home/xray/config-gw.json
LOG=/data/data/com.termux/files/home/xray/gw.log
PATTERN="xray.*config-gw\.json"
LOOP_PATTERN="service.d/gateway.sh"

# 1. Kill old gateway Xray by exact PID.
for p in $(pgrep -f "$PATTERN" 2>/dev/null); do
  kill "$p" 2>/dev/null
done

# 2. Wait up to 8s for exit; SIGKILL stragglers.
i=0
while [ $i -lt 8 ]; do
  [ -z "$(pgrep -f "$PATTERN" 2>/dev/null)" ] && break
  sleep 1
  i=$((i+1))
done
for p in $(pgrep -f "$PATTERN" 2>/dev/null); do
  kill -9 "$p" 2>/dev/null
done
sleep 1

# 3. Restart: prefer the keep-alive loop (single starter, no race).
if [ -n "$(pgrep -f "$LOOP_PATTERN" 2>/dev/null)" ]; then
  echo "keep-alive loop running, it will restart the gateway"
  exit 0
fi

echo "keep-alive loop not running, starting gateway Xray directly"
cd /data/data/com.termux/files/home/xray || exit 1
nohup "$XRAY" -config "$CFG" >> "$LOG" 2>&1 &
sleep 2

# 4. Verify exactly one instance (direct-start path only).
N=$(pgrep -f "$PATTERN" 2>/dev/null | wc -l)
echo "gateway xray instances: $N"
if [ "$N" != "1" ]; then
  echo "ERROR: expected 1 gateway xray, found $N"
  exit 1
fi
echo "gateway restarted OK"
exit 0
