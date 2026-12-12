# [CVE-TBD] Pollen Robotics Reachy Mini 1.15.1 Unauthenticated WebRTC Camera and Microphone Exposure

## VulDB Submission Fields

- Vendor: Pollen Robotics
- Product: Reachy Mini
- Version or Commit: 1.15.1 (Reachy Mini OS v1.1.1)
- Vulnerability: Missing Authentication for Critical Function (CWE-306)
- Advisory / Exploit URL: https://github.com/Zimo-666/cves/tree/main/pollen-reachy-mini/01-webrtc-signalling-missing-authentication
- Description:

```
A missing authentication vulnerability was discovered in Pollen Robotics Reachy Mini 1.15.1 (Reachy Mini OS v1.1.1). The daemon instantiates the GStreamer webrtcsink element with run-signalling-server=true but never sets signalling-server-host, so the embedded WebRTC signalling server binds to all interfaces on TCP port 8443 (the plugin default is 0.0.0.0). The signalling protocol performs no authentication and the server ignores the WebSocket Origin header; any peer that can reach port 8443 can register with the consumer role, enumerate the "reachymini" producer, start a session and complete SDP/ICE/DTLS negotiation without credentials. In a verified test an unauthenticated network client received a 320x240 VP8 video frame from the camera pipeline; the daemon also creates a reliable data channel for every consumer and dispatches its messages to the same robot command handler used by the desktop and mobile applications, so the same peer can issue motion, audio, app-management and update commands. On the wireless robot the port is reachable from every Wi-Fi/LAN host, including clients of the default "reachy-mini-ap" hotspot whose PSK is documented, and the HTTP API's Host/Origin guard does not cover this port. Reproduction: python3 poc.py ws://<robot-ip>:8443 out.jpg returns an SDP offer and saves a camera frame without any credential. Proposed CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H (8.8).
```

---

## Technical Disclosure

### Summary

The Reachy Mini daemon (`reachy_mini` 1.15.1, shipped in Reachy Mini OS v1.1.1) runs a GStreamer `webrtcsink` media server that owns the robot camera and microphone. `media_server.py` enables the element's built-in signalling server with `run-signalling-server=true`, but does not set `signalling-server-host` or `signalling-server-port`. The gst-plugins-rs default host is `0.0.0.0` and the default port is `8443`, and the element's `spawn_signalling_server()` binds a plain TCP listener on `signalling_server_host:signalling_server_port` (see `net/webrtc/src/webrtcsink/imp.rs` in gst-plugins-rs, tag `gstreamer-1.29.2`).

The signalling server has no authentication and no authorization for the consumer role: `Handler::start_session()` only checks that one of the two peers has the producer role and the other the consumer role. Any WebSocket client that reaches TCP/8443 can therefore register itself as a consumer, list the producer named `reachymini`, and request a session. The daemon's `consumer-added` handler (`GstMediaServer._consumer_added`) sets up media and a reliable data channel for that consumer without checking that the session came from the trusted central relay. Inbound data-channel messages are handed to `Backend._handle_webrtc_message()`, which parses them with the normal command adapter and forwards JSON-RPC frames to the app relay. The attacker thus obtains both the live A/V feed and the robot control channel.

The daemon already contains a browser-drive-by guard for its HTTP API (`LocalNetworkGuardMiddleware`, added for the DNS-rebinding/CSRF issue tracked as GHSA-p4cp-8gwf-3fgv). That guard validates `Host` and `Origin` on port 8000 only. The WebRTC signalling server on port 8443 is a separate socket with no `Origin` check, so a web page can open a cross-origin WebSocket to the robot and start a media session; the same class of browser-origin attack the HTTP guard was written to stop is left open on the media port.

### Affected Product and Firmware

- Product: Reachy Mini (Wireless and Lite; the daemon starts the same media server on both variants).
- Package: `reachy_mini` version 1.15.1 (PyPI sdist SHA-256 `af740be61daf2d7e2b8d7f2e2878255c4127c5361f254742184bb535a066bb63`).
- OS image: Reachy Mini OS v1.1.1, image build date 2026-11-24 (image ZIP SHA-256 `3e0e6a5247ab5e39131b96265e8fdc70eca37c90a5c2fb7692c52c8c30f11534`). In the image the daemon is installed at `/venvs/mini_daemon`, and the systemd unit starts `reachy_mini.daemon.app.main --wireless-version --no-wake-up-on-start` without `--no-media`.
- Media stack: gst-plugins-rs `libgstrswebrtc.so` version `0.16.0-alpha-2859bf0` from tag `gstreamer-1.29.2`, installed under `/opt/gst-plugins-rs/`.

### Vulnerability Details and Root Cause

`src/reachy_mini/media/media_server.py`, `GstMediaServer._configure_webrtc()`:

```python
webrtcsink = Gst.ElementFactory.make("webrtcsink")
...
webrtcsink.set_property("meta", meta_structure)
webrtcsink.set_property("run-signalling-server", True)
```

Only `run-signalling-server` is set. No `signalling-server-host`, `signalling-server-port`, certificate or authentication is configured. In gst-plugins-rs:

```rust
const DEFAULT_SIGNALLING_SERVER_HOST: &str = "0.0.0.0";
const DEFAULT_SIGNALLING_SERVER_PORT: u16 = 8443;
...
let addr = format!("{}:{}", settings.signalling_server_host, settings.signalling_server_port);
let listener = TcpListener::bind(&addr).await?;
```

The listener therefore binds `0.0.0.0:8443` without TLS.

`net/webrtc/signalling/src/handlers/mod.rs`, `start_session()`:

```rust
let (producer_id, consumer_id) = if to.status.producing() {
    (to_id, from_id)
} else if to.status.consuming() {
    (from_id, to_id)
} else { bail!(...) };
...
self.items.push_back((consumer_id.to_string(), SessionStarted { ... }));
self.items.push_back((producer_id.to_string(), StartSession { ... }));
```

There is no token, session secret, peer allow-list or `Origin` validation. A consumer is any peer that sent `{"type":"setPeerStatus","roles":["consumer"]}`.

The daemon side (`GstMediaServer._consumer_added`) immediately configures TURN, creates the data channel and starts the session:

```python
self._setup_data_channel(peer_id, webrtcbin, session_id)
...
self._enable_audio_receive(webrtcbin)
```

`_setup_data_channel()` emits `create-data-channel("data", ...)` and connects `on-message-string` to `_on_data_channel_message`, which calls `_on_data_message(peer_id, message)`. `Backend.setup_media_server()` wires that callback to `_handle_webrtc_message()`:

```python
def _threadsafe_handler(peer_id: str, message: str) -> None:
    _loop.call_soon_threadsafe(self._handle_webrtc_message, peer_id, message)
media_server.set_message_handler(_threadsafe_handler)
```

`_handle_webrtc_message()` parses the message with `command_adapter` (motion, sound, volume, recording, motor mode, update, restart) and forwards JSON-RPC frames to the app relay (app install/remove/start, NFC, and the running app). There is no check that the peer is the central relay or an authorised client.

### Vulnerable Component / Function / Call Chain

```
GstMediaServer.__init__ -> _configure_webrtc() -> webrtcsink "run-signalling-server"=True
    -> gst-plugins-rs spawn_signalling_server() -> TcpListener::bind("0.0.0.0:8443")
Attacker WebSocket -> signalling Handler::set_peer_status(consumer)
    -> Handler::start_session(attacker, reachymini producer)
    -> webrtcsink consumer-added -> GstMediaServer._consumer_added()
    -> _setup_data_channel() + camera/microphone encoding to the attacker
DataChannel message -> _on_data_channel_message -> Backend._handle_webrtc_message()
    -> command_adapter / JsonRpcRelay (robot control)
```

### Authentication Requirements and Attack Conditions

- No credentials, pairing, token or user interaction are required.
- The attacker must be able to open a TCP connection to port 8443 on the robot. On the wireless build the daemon is designed to be on the LAN, and the default hotspot is `reachy-mini-ap` with the publicly documented PSK `reachy-mini`, so any host within Wi-Fi range can join the robot network. On a robot joined to a home or office WLAN, any LAN host can reach the port.
- The signalling server is started whenever the media server is started. The wireless unit boots with media enabled; the Lite daemon also enables it unless `--no-media` is passed.
- The image ships no effective packet filter: `/etc/nftables.conf` contains empty chains and the nftables service is not enabled.

### Proof of Concept and Reproduction

Prerequisites: Python 3.10+, `pip install aiortc websockets pillow`, network access to TCP/8443 of the robot.

```bash
python3 poc.py ws://<robot-ip>:8443 frame.jpg
```

The script:

1. Opens `ws://<robot-ip>:8443` with `Origin: http://evil.example` and receives the `welcome` message.
2. Sends `{"type":"setPeerStatus","roles":["consumer"],"meta":{"name":"rogue"}}`.
3. Sends `{"type":"list"}` and selects the producer whose `meta.name` is `reachymini`.
4. Sends `{"type":"startSession","peerId":"<producer>"}` and receives `sessionStarted` followed by an SDP `offer`.
5. Answers with SDP/ICE via aiortc and writes the first decoded video frame to `frame.jpg`.
6. If the robot opens the data channel, sends the read-only command `{"type":"get_version"}` and prints the response, demonstrating that control commands are accepted from the same unauthenticated peer.

Expected result (verified against the image's own gst-plugins-rs build):

```
WELCOME: {"type":"welcome","peerId":"..."}
MSG: list
PRODUCER: <uuid> (meta.name=reachymini)
MSG: sessionStarted
MSG: peer offer
FRAME: 320 x 240 yuv420p
saved frame.jpg
```

Normal-input comparison: a legitimate local client uses the same signalling protocol but is expected to be the robot owner's own desktop/mobile app. There is no authentication step in either case, so the server cannot distinguish the two.

### Observed Results and Evidence

- The embedded signalling server, taken from the affected image and run with the same properties (`run-signalling-server=true`, no host), listened on all interfaces (`0.0.0.0`); the daemon's default port is 8443.
- An unauthenticated Python WebSocket client with `Origin: http://evil.example` received `welcome`, registered as a consumer, listed the `reachymini` producer, received `sessionStarted` and a valid SDP offer, completed ICE/DTLS and received a 320x240 VP8 video frame (saved as JPEG).
- A direct call of the daemon's data-channel handler with peer id `rogue-peer` and `{"type":"get_version"}` returned `{"version":"1.15.1","client_hello":false}`, confirming that data-channel frames from an arbitrary peer are dispatched to the command handler.

### Security Impact

- Confidentiality: live camera video and microphone audio of the robot's environment are disclosed to any host on the robot's network without authentication. On a Lite/desktop installation the same media server captures the host webcam and microphone.
- Integrity/availability: the per-consumer data channel reaches the daemon command handler, which accepts motion, sound, volume, recording, motor-mode, update and app-management commands. An unauthenticated peer can therefore move the robot, play audio, install or remove apps, and restart or update the daemon.
- The exposure is reachable from the default hotspot, whose PSK is published in the vendor documentation, so physical proximity plus the known PSK is sufficient; a web page loaded on the LAN can also open the cross-origin WebSocket because the server ignores `Origin`.

### CWE and CVSS Vector

- CWE-306: Missing Authentication for Critical Function.
- CWE-200: Exposure of Sensitive Information to an Unauthorized Actor (camera/microphone).
- CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H (8.8). The camera/microphone disclosure was directly verified; the control path is provided by the same session's data channel and was verified at the handler level.

### Related CVEs / Novelty Analysis

Published issues for this product at the time of research: CVE-2026-55419 (unrestricted sound upload), CVE-2026-96455 (unauthenticated `/apps/install`), CVE-2026-96456 / GHSA-993g-hgjh-whmf (BLE PIN session bypass), CVE-2026-62661 (BLE command directory traversal), GHSA-q5c4-34xp-mvw9 (`/ws/sdk` audio upload path traversal), GHSA-gc5w-x8p5-cx27 (OAuth callback XSS), GHSA-m9v6-6rpp-w3vc (central signalling token cache), CVE-2026-53605 (broad sudoers systemctl rule).

None of these cover the WebRTC signalling server, the camera/microphone media endpoint, or the absence of an authentication/origin check on TCP/8443. This is a separate component with an independent root cause (the webrtcsink signalling server is exposed on all interfaces and accepts any consumer), not a variant of the HTTP API authentication issues. No public advisory, CVE or exploit for this endpoint was found.

### Suggested Remediation

- Bind the signalling server to loopback (`signalling-server-host=127.0.0.1`) and keep remote access through the authenticated central relay; or require a per-robot pairing token/session secret before accepting a consumer and before creating the data channel.
- Validate the WebSocket `Origin` header and reject browser origins that are not the robot's own UI; apply the same local-network guard used by the HTTP API.
- Do not create the JSON-RPC data channel for consumers that have not completed the pairing/authentication step.
- Ship a default-deny packet filter that blocks TCP/8443 from untrusted interfaces while preserving the intended LAN client flow.
- Document that the media port must not be exposed beyond the robot's trusted network.

### Disclosure Status

Reported to the vendor through the coordinated disclosure process; CVE ID requested
(`CVE-TBD`). This directory is the public advisory.
