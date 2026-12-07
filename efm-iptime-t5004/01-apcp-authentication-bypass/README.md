# [CVE-TBD] EFM Networks ipTIME T5004 14.16.6 Authentication Bypass

## VulDB Submission Fields

- Vendor: EFM Networks (ipTIME)
- Product: T5004
- Version or Commit: 14.16.6 (2022-09-19)
- Vulnerability: Authentication Bypass (CWE-288)
- Advisory / Exploit URL: https://github.com/Zimo-666/cves/tree/main/efm-iptime-t5004/01-apcp-authentication-bypass
- Description:

```
An authentication bypass vulnerability was discovered in the APCP daemon (/sbin/apcpd) of EFM Networks ipTIME T5004 firmware v14.16.6. apcpd listens on a raw layer-2 socket for the proprietary APCP protocol (EtherType 0x887e) and is started unconditionally by the service manager in the default standalone configuration. The daemon implements an authentication exchange (PDU type 2, id/passwd verified with check_password) and gates configuration command PDUs (type 3) with the condition (flags & 8) == 0 && !primary_controller; however the flags byte is an attacker-controlled field of the received frame, so any LAN attacker who sets flag 0x08 bypasses the gate without any credentials. Additionally, frames from unknown source MACs with flag bit 0x40 clear are dispatched to any PDU type without passing the type whitelist, and the payload "encryption" is a static stream cipher with hardcoded keys (!efmnetworks! / topofworld, key id 10) that was fully reimplemented to forge valid PDUs. Reproduction: send a single raw Ethernet frame (see poc.py) with type=3, flags=0x08 and the encrypted payload tmenu=linkstatus&smenu=wan to the device MAC; the daemon replies within milliseconds with tmenu=linkstatus&smenu=wan&status=On, and the same unauthenticated channel invoking tmenu=netconf&smenu=save causes the daemon to execute /bin/sh -c startsig saveconf (execve confirmed by syscall tracing). The same channel reaches the router configuration handlers used by the web management (sysconf_internet, sysconf_lan, netconf_*), i.e. unauthenticated full configuration control; a type 42 PDU additionally crashes the daemon with SIGBUS (unauthenticated denial of service). The issue requires LAN adjacency and was verified on firmware 14.16.6; the APCP receive path was rewritten with explicit rejection of legacy flag bits in the 16.00.x firmware series. Proposed CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H (8.8).
```

---

## Technical Disclosure

### Summary

The APCP daemon accepts layer-2 management frames and enforces authentication only through an attacker-controlled header flag, allowing an unauthenticated LAN attacker to invoke the router's configuration command handlers.

### Affected Product and Firmware

- Vendor: EFM Networks (ipTIME)
- Product: ipTIME T5004
- Firmware: 14.16.6 (build 2022-09-19, image `t5004_kr_14_166.bin`, SHA-256 `b30b2fbc88a0ad91decfb56cc7e4949bc452614f187f7d14ffde7d3824050ced`)
- Verified on 14.16.6. The APCP receive path was rewritten in the 16.00.x firmware series (legacy flag bits including 0x08 are explicitly rejected there); the vulnerable implementation is present in the 14.x/15.x legacy stack.

### Vulnerability Details and Root Cause

1. Daemon exposure. `/sbin/apcpd` opens `socket(PF_PACKET, SOCK_RAW, htons(0x887e))` and is started by the service manager with `apcpd &` whenever it is not already running and the mesh controller feature is off — i.e. in the default standalone configuration. Only frames arriving on the WAN interface (eth3) and br-hole are discarded.

2. Unauthenticated dispatch. In the main receive loop, a frame from a source MAC with no connection state (`conninfo[4] == 0`) whose flag bit 0x40 is clear jumps directly to the handler-table dispatch, bypassing the PDU-type whitelist that otherwise limits processing.

3. Bypassable command gate. The type-3 command handler gates execution with:

```c
if ( (flags & 8) == 0 && !*(_DWORD *)(a4 + 1128) )   // a4+1128 = registered primary controller
    { /* reject */ }
```

`flags` is a byte of the received PDU header and `a4+1128` only marks a previously registered primary controller. Setting flag 0x08 in the forged frame satisfies the gate without authentication. The intended authentication exchange (PDU type 2, `id`/`passwd` checked with `check_password`) is therefore never required.

4. Forgery-enabling crypto. PDU payloads are obfuscated with a stream cipher whose keys are hardcoded in libesysapi (`encode_crypt` → `chameleon_dh_stream_raw`, key material `!efmnetworks!` and `topofworld`, key id 10). The cipher was reimplemented in about 60 lines of Python, producing byte-identical output to the firmware (confirmed by comparing the daemon's response ciphertext to the local implementation for the same plaintext prefix).

5. Command surface. The type-3 payload decrypts to `key=value` pairs (`create_argv`, `&`-separated) and dispatches on `tmenu`/`smenu` to the same configuration handlers used by the web management: `sysinfo_internet`, `sysconf_internet` (incl. static/dynamic/auto-pppoe variants), `sysconf_fakeon/off`, `sysconf_lan`, `linkstatus_wan`, `netconf_internal`, `netconf_save`, and more.

6. Secondary crash. PDU type 42 reaches `natrouterconf_portforward`, whose decompiled prologue consumes the raw source-MAC bytes as its first parse argument; dispatching a type-42 frame crashes the daemon with SIGBUS (a single ~74-byte frame, repeatable).

### Authentication Requirements and Attack Conditions

- No authentication of any kind (no APCP credentials, no web session, no management password).
- Adjacent network (LAN) access sufficient to send one raw Ethernet frame with EtherType 0x887e to the device's MAC address.

### Proof of Concept and Reproduction

Run `poc.py` (Python 3, no dependencies) on a host attached to the router LAN, replacing `<iface>` with the interface toward the router and `<device-mac>` with the router's MAC:

```
python3 poc.py <iface> <device-mac> "tmenu=linkstatus&smenu=wan"
```

The script arms a listener, injects the forged frame, and prints the daemon's decrypted response.

Observed results (full-system emulation of the firmware, daemon under syscall trace):

1. Read / information disclosure — reply received ~2 ms after injection:

```
sent plain='tmenu=linkstatus&smenu=wan'
REPLY type=3 flags=88 datalen=46
DECODED: b'tmenu=linkstatus&smenu=wan&status=On'
```

2. Unauthenticated write path — `tmenu=netconf&smenu=save` triggers the configuration commit pipeline:

```
execve("/bin/sh",{"sh","-c","startsig saveconf",NULL}) = 0
sendto(3, ..., 64, ...) = 64          <- APCP response frame sent to the attacker
```

3. Denial of service — a type 42 PDU from a fresh source MAC:

```
--- SIGBUS {si_signo=SIGBUS, si_code=1, si_addr=0x2b2ab776} ---   (daemon terminated)
```

A normal, intended APCP exchange first performs the type-2 authentication; the PoC performs none of it.

### Security Impact

An unauthenticated LAN attacker obtains the router's configuration command interface: information disclosure (e.g. WAN link status), arbitrary configuration manipulation through the sysconf_*/netconf_* handlers (equivalent to administrative access, including committing changes to persistent storage), and remote crash of the management daemon. Static analysis additionally indicates that the unvalidated `ip`/`netmask` strings accepted by `sysconf_internet_static` flow into unquoted `system2("/sbin/ifconfig %s %s netmask %s")` command construction, a likely OS-command-injection path to root code execution; this end-to-end consequence was not executed in the verified PoC and is not included in the score.

- CVSS 3.1: `CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H` (8.8)
- CWE-288 (Authentication Bypass Using an Alternate Path or Channel)

### Related CVEs / Novelty Analysis

- CVE-2026-24498 (ipTIME family, through 15.26.8) is an unauthenticated Wi-Fi password exposure; different component and mechanism.
- KVE-2023-0133 concerns web session validation (`httpcon_check_session_url`); different component.
- No public report of an APCP (EtherType 0x887e / apcpd) authentication bypass was found (NVD/CVE, VulDB, vendor advisories and Korean security sources searched).
- Reported to the vendor: yes

### Suggested Remediation

Bind command authorization to server-verified session state instead of client-supplied flag bits; require the authenticated primary-controller registration before dispatching configuration PDUs; replace the static-key payload obfuscation with per-session keys or authenticated encryption; validate the PDU type against the session state for every dispatch path.

### Disclosure Status

Reported to the vendor through the coordinated disclosure process; CVE ID requested (`CVE-TBD`).
