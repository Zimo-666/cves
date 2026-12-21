# [CVE-TBD] TRENDnet TV-IP121W 1.1.1.36 LANDAP SetIPAddress Default-Credential Network Reconfiguration

## VulDB Submission Fields

- Vendor: TRENDnet
- Product: TV-IP121W
- Version or Commit: 1.1.1 Build 36 (FW_TV-IP121W_1.1.1-36_20130325_r1252.pck)
- Vulnerability: Use of Default Password (CWE-1393)
- Advisory / Exploit URL: https://github.com/Zimo-666/cves/tree/main/trendnet-tv-ip121w/02-landap-default-credential-network-reconfig
- Description:

```
A default-credential vulnerability was discovered in TRENDnet TV-IP121W firmware v1.1.1 Build 36. The LANDAP discovery/configuration daemon ipfind (UDP port 62720, "FIVI" identifier 0x0A) implements two opcodes: opcode 1 returns a 541-byte device-information record with no authentication at all, and opcode 2 (SetIPAddress) rewrites the [WAN] section of /tmp/config/net.conf and reboots the camera. Opcode 2 is gated only by a comparison against the web administrator credential stored in /tmp/config/usr.ini, which the datagram carries as two reversible Base64 fields at offsets 0x1D and 0x5D; the shipped factory configuration contains the universal credential admin:admin (usr.ini entry "admin=Basic YWRtaW46YWRtaW4="), and the device's user interface does not require it to be changed. Because the credential travels in cleartext Base64 inside an unauthenticated UDP datagram and is identical on every unit, an attacker on the local network can obtain the device MAC from the unauthenticated opcode 1 reply and then send opcode 2 with the factory credential and arbitrary IP address, netmask and gateway. The running network is not changed by ipfind itself: the new configuration is only applied at the next boot by a different program, /etc/init.d/network.sh, which reads net.conf and calls ifconfig/route (S2 startup snapshot); ipfind therefore performs the state write, runs /etc/rc.d/init.d/savecfg.sh and calls /sbin/reboot, and the effect appears only after the reboot. Reproduction: python3 poc.py <host> -> the opcode 1 reply leaks MAC, IP, netmask, gateway, model, firmware version, camera name, location and HTTP/RTSP ports without any credential, and the non-destructive opcode 2 datagram carrying the factory credential plus the device's current network parameters is answered with authentication byte 0, while a wrong password returns byte 1 and changes nothing; in a lab run with a new address the [WAN] section became Policy=static, IP Addr=192.168.99.99, Netmask=255.255.255.0, Gateway=192.168.99.1 and /sbin/reboot was invoked. Impact: an unauthenticated LAN attacker can redirect the camera's default gateway (traffic manipulation), take the camera offline and force repeated reboots; the credential is also recoverable from any captured IP-Finder session, so changing the administrator password does not protect the protocol. Proposed CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:U/C:L/I:H/A:H (8.3).
```

---

## Technical Disclosure

### Summary

The TRENDnet TV-IP121W network camera runs an embedded "IP finder" service,
`/sbin/ipfind`, that speaks a proprietary LANDAP-style UDP protocol on port 62720
(packet magic `FIVI`, identifier byte `0x0A`, little-endian opcode at offsets
0x09-0x0A). The service is started on every boot by `/etc/rc.d/init.d/daemon.sh`
and is reachable from the local network without any session.

Two opcodes are implemented:

* opcode 1 (`QueryDeviceInfo`) builds a 541-byte reply from the device state and
  sends it to the broadcast address;
* opcode 2 (`SetIPAddress`) rewrites the `[WAN]` section of the configuration
  file `/tmp/config/net.conf`, persists it with
  `/etc/rc.d/init.d/savecfg.sh` and reboots the camera.

Opcode 1 requires no authentication. Opcode 2 requires the MAC address of the
device (which opcode 1 discloses) and the administrator credential, supplied as
two Base64 strings inside the datagram. The firmware ships the universal
factory credential `admin:admin`, and the credential is compared after a
reversible Base64 decoding, so neither a session nor any secret is required.

### Affected Product and Firmware

* Vendor: TRENDnet
* Product: TV-IP121W (SecurView Wireless Day/Night Internet Camera)
* Firmware: V1.1.1 build 36, release date 2013/04/25
* Update package: `FW_TV-IP121W_A1_1.1.1.36.zip`
  (SHA-256 `24898c6fb60db19d4414b54f74094d3634532a761c9b7390b183b243e2fca75f`)
  containing `FW_TV-IP121W_1.1.1-36_20130325_r1252.pck`
  (SHA-256 `9488aae3a562b5a7bd52670d6a3f5cf351343701e1478a4c3e8274355f32768e`)
* Root filesystem (Minix v1, extracted from the gzip stream at file offset 0xA6480):
  SHA-256 of the 5550080-byte image `d5cbbc77cda235d3daf61f94e328a6bdb13c3c98c276b55623bb1030635c043a`
* Vulnerable binary: `/sbin/ipfind`
  (SHA-256 `1386144b2599b36c94aa881188fa2ef9d19ace045d6a311be41272b670ad5654`)

The product is end-of-life; V1.1.1 build 36 is the final firmware release listed
in the vendor's release notes. No later firmware exists for this hardware
revision.

### Vulnerability Details and Root Cause

`ipfind` receives datagrams in `sub_9028` and dispatches on the opcode:

```
recvfrom(fd, pkt, 0x400, ...)
if (strncmp(pkt, "FIVI", 4)) return;
if (pkt[8] != 0x0A) return;
sub_9320();                      /* refresh device-state globals */
opcode = pkt[9] | (pkt[10] << 8);
if (opcode == 1) sub_95DC(pkt, out, &len);        /* QueryDeviceInfo */
if (opcode == 2) sub_9830(pkt, out, &len);        /* SetIPAddress    */
sendto(fd, out, len, ..., 255.255.255.255);
```

`sub_9830` (SetIPAddress) performs:

```
memcpy(local, pkt, 0xAB);
if (memcmp(byte_12344, local + 0x11, 6)) return " mac address not same...";   /* device MAC */
v7 = sub_91EC(local + 0x1D, local + 0x5D);        /* credential check */
...
if (!v7) {                                        /* authenticated */
    policy = field(local, 156..158);              /* 0 = static, 1 = dhcpc */
    if (!policy) { inet_aton(field(local,159), ...); inet_ntoa ...; }
    set_WAN(policy_string, ip, netmask, gateway); /* rewrites net.conf [WAN] */
    system("/etc/rc.d/init.d/savecfg.sh");
    sleep(1);
    system("/sbin/reboot -d 2&");                 /* state applied at next boot */
}
```

`sub_91EC` is the authentication routine:

```
b64decs(attacker_user_b64, decoded_user);         /* packet offset 0x1D */
b64decs(attacker_pass_b64, decoded_pass);         /* packet offset 0x5D */
CfgReadAll("/server/usr.ini", &list);
for each entry whose name begins with "admin":
    usrDec(entry + 6, stored_user, stored_pass);   /* decode "Basic <base64>" */
    if (!strcmp(stored_user, decoded_user) && !strcmp(stored_pass, decoded_pass))
        return 0;                                 /* success */
return -1;
```

Root cause: the only gate for a network-configuration change and a forced reboot
is the web administrator password, which (a) is the shipped factory default
`admin` for this product, (b) is accepted in cleartext Base64 inside an
unauthenticated UDP datagram (replayable from any capture), and (c) is compared
against the value extracted from the boot-time configuration store. The
configuration change itself is not applied by the receiver: `ipfind` only
writes `net.conf` and reboots; `/etc/init.d/network.sh` applies the stored
values at the next startup.

The same packet also leaks device state before any credential is supplied: the
opcode 1 reply contains the MAC address, current IP address, netmask, gateway,
model name, firmware version, camera name, camera location and the HTTP/RTSP
ports (offsets 0x11, 0x0D, 0x11B, 0x11F, 0x7D, 0x8D, 0x9B, 0xDB, 0x12B).

### Vulnerable Component / Function / Call Chain

```
UDP/62720 -> main() -> sub_9028()  (packet dispatch)
                     -> sub_9320()  (device-state snapshot)
                     -> sub_9830()  (SetIPAddress)
                          -> sub_91EC()   (credential check, b64decs + usrDec)
                          -> set_WAN()    (libFVnet: writes net.conf)
                          -> system("/etc/rc.d/init.d/savecfg.sh")
                          -> system("/sbin/reboot -d 2&")
boot: /etc/rc.d/init.d/ethernet -> network.sh -> ifconfig/route with the
      values written by the datagram (state is applied only here)
```

### State Dependency Analysis

* State variable `s`: the `[WAN]` network configuration (`Policy`, `IP Addr`,
  `Netmask`, `Gateway`) stored in `/tmp/config/net.conf` and persisted to flash
  by `bkcfg`.
* Writer `W(s)`: `/sbin/ipfind` (`sub_9830` -> `set_WAN`). No HTTP request
  parameter reaches this writer; the datagram fields are the only input.
* Reader `R(s)`: `/etc/init.d/network.sh`, executed at boot from
  `/etc/rc.d/rcS.d/S20ethernet`; it reads `net.conf` with
  `cfg -a r net.conf WAN ...` and calls `ifconfig`/`route`.
* Read time: startup (S2 startup snapshot). The running interface configuration
  is untouched by the write; only the next boot applies `s`.
* Effective operation: the reboot that `ipfind` performs itself
  (`/sbin/reboot -d 2&`).
* Credential state: the administrator credential compared by `sub_91EC` is
  stored in `/tmp/config/usr.ini`, which is populated at boot from the saved
  configuration (and from `/etc/factory_default.tgz` on a factory reset). The
  shipped value is the universal `admin:admin`; the datagram can never create
  it, and the protocol offers no way to change it.

### Why Parameter Constraints Are Insufficient

A datagram that merely satisfies the protocol syntax (magic, identifier,
opcode) does not change the device. Two additional device-state conditions must
hold: the six MAC bytes must equal the value cached in the global
`byte_12344` (obtained from a separate, unauthenticated opcode 1 exchange), and
the embedded credential must equal the administrator entry of the boot-time
configuration store. Even when both hold, the attacker cannot reconfigure the
running device directly: `ipfind` writes the configuration, and a *different*
program (`network.sh`) applies it at the next boot, so the ordered sequence
"state write -> reboot -> boot-time read" is mandatory.

### Required Operation Sequence

1. Boot: `/etc/rc.d/rcS.d/S06initcfg` extracts the configuration archive and
   populates `/tmp/config/usr.ini` (contains `admin=Basic YWRtaW46YWRtaW4=`),
   `/etc/rc.d/rcS.d/S90daemon` starts `/sbin/ipfind`.
2. Attacker sends opcode 1 to UDP/62720 and reads the 541-byte reply (MAC, IP,
   netmask, gateway, model, version, camera name, ports).
3. Attacker sends opcode 2 carrying the MAC, the factory credential encoded as
   Base64 at offsets 0x1D/0x5D, and the desired policy/IP/netmask/gateway.
4. `ipfind` authenticates the datagram against the boot-time credential store,
   rewrites `net.conf`, runs `savecfg.sh` and calls `/sbin/reboot`.
5. On the next boot `network.sh` reads the new `[WAN]` values and reconfigures
   the interface (the effect of the attack appears here).

### Counterfactual Validation

Performed on an emulated device (the vendor firmware's `ipfind` running in an
isolated root filesystem, reboot replaced by a logging stub, all tests repeated
three times with identical results):

* **A** - opcode 1 only (valid parameters, no credential):
  reply is 541 bytes; `net.conf [WAN]` remains `Policy=dhcpc`,
  `IP Addr=192.168.10.30`; reboot stub not called.
* **B** - opcode 1 to obtain the MAC, then opcode 2 with `admin:admin` and
  IP `192.168.99.99`: authentication byte at reply offset 23 = `0`;
  `net.conf` becomes `Policy=static`, `IP Addr=192.168.99.99`,
  `Netmask=255.255.255.0`, `Gateway=192.168.99.1`; the boot-time reader
  (`cfg -a r net.conf WAN "IP Addr"`) returns `192.168.99.99`;
  `/sbin/reboot` is invoked.
* **C1** - opcode 2 with the same MAC but password `wrongpass`:
  authentication byte = `1`; `net.conf` unchanged; no reboot.
* **C2** - opcode 2 with a wrong MAC and valid credential:
  authentication byte = `1`; `net.conf` unchanged; no reboot.
* **D** - state already written by B, no further datagram:
  no reboot, no further state change (the state alone does not trigger the
  reboot; the protocol event is required).

### Deduplication Record

* Team vulnerability database (internal, commit hash recorded in the private
  research notes): no entry for `/sbin/ipfind`, LANDAP, `FIVI`, UDP/62720 or
  `set_WAN`; the existing entries for this model cover the maker account,
  snwrite.cgi, sound.cgi, testserv.cgi, wireless.cgi ESSID, unittest.cgi and
  the httpd Host header, i.e. other components and root causes.
* NVD/CVE List: the only CVE for this product/version is CVE-2025-5870
  (VulDB 311629), which covers improper authentication of the web interface
  (`/admin/setup.cgi`), a different component and root cause.
* Public advisories: the 2011 Emaze Networks advisory "Multiple vulnerabilities
  in several IP camera products" documents the `productmaker` account, the
  unittest.cgi/sn.asp command injections and the weak configuration encoding of
  this firmware family; it does not mention the LANDAP/IP-finder service, its
  opcodes, `ipfind` or `net.conf`.
* Firmware fingerprint: no matching entry for the package or root filesystem
  SHA-256 in the internal fingerprint table before this analysis.

### Authentication Requirements and Attack Conditions

* Network position: local network access to UDP port 62720 (the daemon binds
  0.0.0.0; the reply is sent to the broadcast address, the request may be
  unicast).
* Credentials: the shipped factory administrator credential `admin:admin`. No
  session, cookie, token or prior authentication is required; the MAC needed by
  the datagram is disclosed by the unauthenticated opcode 1.
* If the administrator password was changed, the protocol can still be attacked
  by replaying a captured IP-Finder datagram, because the credential is
  transmitted as reversible Base64 inside the UDP payload (no TLS, no nonce, no
  signature).

### Proof of Concept and Reproduction

`poc.py` (non-destructive by default; the destructive write is gated behind
`--lab`):

```
python3 poc.py <camera-ip>
```

1. Sends the unauthenticated opcode 1 and prints the leaked device state.
2. Sends opcode 2 with the factory credential and the device's *current*
   network parameters. The firmware compares the requested values with the
   current ones and returns through the "no change" branch, so the credential is
   accepted (reply byte 23 = 0) without modifying the device or rebooting it.
3. Sends the same datagram with a wrong password and shows reply byte 23 = 1 as
   a control.

`python3 poc.py <camera-ip> --lab` performs the destructive variant used for the
impact evidence (new address, configuration write and reboot); it must only be
run against a device that may be reconfigured.

### Observed Results and Evidence

```
$ python3 poc.py <camera-ip>
[1] QueryDeviceInfo reply: 541 bytes
    MAC : 00:11:22:33:44:55   IP : 192.0.2.10   netmask : 255.255.255.0
    gateway : 192.0.2.1   model : TV-IP121   fw version : 1.1.1
    camera name : TV-IP121W   location : (empty)   http/rtsp : 80/554
[2] SetIPAddress with factory credential (admin:admin), no-op: current address
    SetIPAddress reply: 29 bytes, auth result byte[23]=0 (0=accepted, 1=rejected)
    control (wrong password): auth result byte[23]=1
```

Lab run of the destructive variant (same firmware, isolated environment):

```
SetIPAddress reply=29 bytes auth_byte[23]=0
[WAN]
   Policy=static
   IP Addr=192.168.99.99
   Netmask=255.255.255.0
   Gateway=192.168.99.1
boot-time reader (cfg) IP Addr = 192.168.99.99
reboot: REBOOT_CALLED
```

### Security Impact

An attacker without any prior access to the camera can:

* read the camera's network identity and configuration (MAC, IP, netmask,
  gateway, model, firmware version, camera name, camera location, service ports)
  with a single unauthenticated datagram;
* rewrite the boot-time network configuration of the device and force a reboot,
  for example setting the default gateway to an attacker-controlled host
  (traffic interception / man-in-the-middle) or an unreachable address and IP
  address (persistent denial of service of the camera);
* recover the administrator credential from any captured IP-Finder exchange,
  because it is only Base64-encoded, and reuse it against the HTTP interface
  (which uses the same Basic credential).

The camera is a physical security device; taking it offline or isolating it
from its network silently disables video surveillance.

### CWE and CVSS Vector

* CWE-1393: Use of Default Password (primary)
* CWE-319: Cleartext Transmission of Sensitive Information (credential inside the
  Base64 payload)
* CWE-306: Missing Authentication for Critical Function (device information and
  the reboot trigger are reachable before any credential is presented)

Proposed CVSS:3.1: `AV:A/AC:L/PR:N/UI:N/S:U/C:L/I:H/A:H` (8.3).

### Related CVEs / Novelty Analysis

* CVE-2025-5870 (VulDB 311629): improper authentication of `/admin/setup.cgi`
  (web interface). Different component (UDP LANDAP daemon) and different root
  cause (default credential accepted by the configuration protocol and applied
  at boot).
* The 2011 Emaze advisory for this firmware family: hidden `productmaker`
  account, unittest.cgi/sn.asp command injection, weak configuration encoding.
  The LANDAP service and the `SetIPAddress` state transition are not covered.
* No public report of the `ipfind` protocol, its opcode 2 authentication or the
  boot-time application of its configuration was found.

### Suggested Remediation

* Require the administrator to set a non-default password before enabling the
  network services, and reject factory credentials in `sub_91EC`.
* Do not transmit credentials inside the LANDAP datagram: use a challenge/response
  (HMAC over a nonce) or disable `SetIPAddress` unless the device is in an
  explicit installation state.
* Restrict the service to the installation window and to the local segment
  (reject datagrams from non-link-local sources), and rate-limit it.
* Apply the network configuration only after re-authentication and log an audit
  event; do not allow an unauthenticated datagram to trigger a reboot.

### Disclosure Status

Reported to the vendor through the coordinated disclosure process; CVE ID requested (`CVE-TBD`). This directory is the public advisory.
