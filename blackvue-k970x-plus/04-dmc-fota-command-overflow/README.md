# [CVE-TBD] BlackVue K970X Plus 1.003 Stack-based Buffer Overflow (CWE-121)

## VulDB Submission Fields

- Vendor: BlackVue (Pittasoft)
- Product: K970X Plus
- Version or Commit: 1.003 (English build, 2026-01-26)
- Vulnerability: Stack-based Buffer Overflow (CWE-121)
- Advisory / Exploit URL: https://github.com/Zimo-666/cves/tree/main/blackvue-k970x-plus/04-dmc-fota-command-overflow
- Description:

```
A stack-based buffer overflow vulnerability was discovered in BlackVue K970X Plus firmware v1.003 (English build). The main application /customer/bin/main_app (started as root by /customer/bootapp) starts an unauthenticated firmware-update service for the DMC200/DMC300 rear camera: FotaServerInitForDMC -> DMC_FotaServerStart binds INADDR_ANY on TCP port 9772 and dmc_listen_thread accepts TLS connections, after which dmc_command_proc (0x2b762c, source module modules/pittabb/dmc_fota/dmc_fota_client.c) parses a 12-byte header. For a packet whose 16-bit type field at offset 6 equals 4, the handler executes memcpy(stack_buffer_at_r7+0xf6, packet+24, size) where "size" is the 32-bit big-endian field at offset 8 of the same packet and is neither checked against the 0x2b4-byte stack frame nor against the number of bytes received. The destination buffer leaves only 422 bytes before the saved r4-r7/lr slots of the frame, the application is built without stack canaries (no __stack_chk_fail import), and a size of 512 or more corrupts the saved state; the copy also overwrites the local heap pointer at r7+0x214, which is used as the destination of the next memcpy and makes the process fault inside the copy. Reproduction: connect to TCP port 9772, complete the TLS handshake with verification disabled, send the 12-byte header 00 00 00 00 00 00 00 04 00 00 08 00 followed by 12 zero bytes and 2048 "A" bytes whose bytes 422-425 are 0x42; under qemu-arm with the firmware's own rootfs the process dies with SIGSEGV, gdb reports the fault inside memcpy with LR returning into dmc_command_proc and r0 holding 0x41414141, and the marker 0x42424242 is found exactly 422 bytes after the destination buffer, i.e. at the saved return-address slot, while an otherwise identical packet with size 16 does not crash. The service runs as root and performs no authentication on the connection, so a host on the dashcam Wi-Fi access point (10.99.77.0/24) or on the same LAN can trigger memory corruption pre-authentication; a complete RCE chain was not demonstrated. Proposed CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H (8.8).
```

---

## Technical Disclosure

### Summary

The BlackVue K970X Plus runs its main application as `root` and starts a
firmware-update server for the DMC200/DMC300 rear camera on TCP port 9772
(`DMC_FotaServerStart`, `dmc_fota_init.c`). Accepted connections are handled by
`dmc_listen_thread` (TLS) and the command processor `dmc_command_proc`. That
function copies the packet payload into a sizeable stack buffer using the
attacker-supplied 32-bit length from the packet header without any bounds check.
A packet type of 4 with a length of 512 bytes or more corrupts the stack frame,
including the saved return address; the application is compiled without stack
protection.

### Affected Product and Firmware

- Vendor: BlackVue / Pittasoft (Korea)
- Product: K970X Plus (2-channel cloud dashcam, SigmaStar MStar ARM32 platform)
- Firmware: v1.003, English build, build date 2026-01-26 (vendor page lists
  Version 1.003, 2026-01-28, as the current release)
- Firmware archive SHA-256: `9de2efb60206d49e683f29882033e5cc98faf824ec442e8bc8288478827911aa`
- Component: `/customer/bin/main_app` (5,614,888 bytes, ARM32 EABI5 PIE,
  stripped, dynamically linked)
- Component SHA-256: `6478000ddce97ac46e5a655f04c731f239a3468b1757ec40bbc6f072d165f33c`
- Start-up script: `/customer/bootapp` (runs `main_app &` as root)
- Service: TCP port 9772, bind address `INADDR_ANY`, TLS server
  (`DMC_FotaServerStart` at `0x2b4938`, called by `FotaServerInitForDMC` at
  `0x237ab4`)
- Vendor firmware page:
  `https://media.blackvue.com/download/k970x-plus-firmware-english/`

### Vulnerability Details and Root Cause

`dmc_command_proc` starts with a `0x2b4`-byte stack frame:

```
0x2b762c  push {r4, r5, r6, r7, lr}     ; 20 bytes
0x2b762e  sub.w sp, sp, #0x2b4
0x2b7632  add r7, sp, #0x28
```

It copies 12 bytes of the received packet into a local header copy and decodes:

```
0x2b768c  memcpy(&hdr, packet, 12)
0x2b7698  type = htons(*(uint16_t *)(hdr + 6))
0x2b76aa  size = htonl(*(uint32_t *)(hdr + 8))
0x2b76b8  cmp type, #4 ; beq 0x2b8984
```

For `type == 4` the handler reaches:

```
0x2b8a70  ldr.w r3, [r7, #0x210]      ; 12
0x2b8a74  lsls  r3, r3, #1            ; 24
0x2b8a7c  adds  r1, r2, r3            ; src = packet + 24
0x2b8a7e  ldr.w r2, [r7, #0x208]      ; size (attacker controlled)
0x2b8a82  add.w r3, r7, #0xf6         ; dst = stack buffer
0x2b8a88  blx   memcpy                ; memcpy(dst, packet + 24, size)
```

With `r7 = sp0 - 0x2a0`, the destination is `sp0 - 0x1aa` and the saved `lr`
slot is at `sp0 - 4`, i.e. only 422 bytes after the destination. There is no
comparison of `size` with the frame size, the receive buffer, or the number of
bytes actually received. The copy also overwrites the local heap pointer stored
at `r7 + 0x214` (286 bytes after the destination); the following
`memcpy(heap + len, &hdr, 12)` at `0x2b8ba8` then uses the corrupted pointer and
faults.

The application imports no `__stack_chk_fail`, so no canary sits between the
buffer and the saved state.

### Vulnerable Component / Function / Call Chain

- Component: `/customer/bin/main_app`
- Listener: `DMC_FotaServerStart` (`0x2b4938`) -> `dmc_listen_thread`
  (`0x2b38ea`, TLS) -> client handler -> `dmc_command_proc` (`0x2b762c`)
- Sink: `memcpy(stack + 0xf6, packet + 24, *(uint32_t *)(packet + 8))` at
  `0x2b8a88`
- Source module string embedded in the binary:
  `.../pittabb/dmc_fota/../dmc_fota/dmc_fota_client.c`

### Authentication Requirements and Attack Conditions

- Authentication: none on the connection itself; the service only performs a TLS
  server handshake and does not require a client certificate or credentials
  before parsing the packet.
- Network position: the dashcam Wi-Fi access point (`10.99.77.1`) or the same LAN
  when the device is associated as a station; TCP port 9772 is bound to
  `INADDR_ANY`.
- Input: one TLS connection carrying a 12-byte header plus payload. No file on
  the SD card and no user interaction are required.

### Proof of Concept and Reproduction

`poc.py` connects to `<dashcam-ip>:9772`, wraps the socket in TLS with
certificate verification disabled and sends:

```
00 00 00 00 00 00 00 04 00 00 08 00   ; code/version/type=4/size=2048
00 00 00 00 00 00 00 00 00 00 00 00   ; reserved (12 bytes)
41 41 ... 41                          ; 2048-byte payload, bytes 422..425 = 42 42 42 42
```

Run:

```bash
python3 poc.py <dashcam-ip> 9772
```

The same packet can be produced by hand; the only variable that matters is the
32-bit size at offset 8 of the 12-byte header.

### Observed Results and Evidence

Verified in an isolated rehost using the firmware's own rootfs and
`qemu-arm-static`, with the hardware SDK functions stubbed so the application
reaches `FotaServerInitForDMC`:

- Type 4, size 16 (same payload pattern): `dmc_command_proc` runs, no SIGSEGV,
  and the marker `0x42424242` is not present in memory.
- Type 4, size 512: the process receives `SIGSEGV` (2/2 runs).
- Type 4, size 2048: the process receives `SIGSEGV` (3/3 runs). With `gdb`
  attached, the faulting instruction is inside the C library `memcpy`
  (`pc = 0x3eb9f1b0`), the return address is inside `dmc_command_proc`
  (`lr = 0x402b8bad`, the instruction after the `memcpy` at `0x2b8ba8`), `r0`
  contains `0x41414141` (the payload pattern), and a search of the stack finds
  `0x42424242` at `dst + 0x1a6` (422), exactly the saved return-address slot.
- Type 1, size 2048: no crash and no marker (the vulnerable branch is specific
  to the type-4 handler chain).

### Security Impact

An unauthenticated attacker on the dashcam Wi-Fi access point or the same LAN
can corrupt the stack of the root-owned `main_app` process through a
network-supplied length field and overwrite the saved return address. The
demonstrated outcome is a process crash (device reboot via the hardware
watchdog) with attacker data at the saved return-address slot; this is a
code-execution primitive, although a complete ASLR-bypassing RCE chain was not
demonstrated in this report.

### CWE and CVSS Vector

- CWE-121: Stack-based Buffer Overflow
- CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H (8.8)

### Related CVEs / Novelty Analysis

- NVD keyword search for "BlackVue" lists CVE-2023-27746 (weak WPA2
  passphrase), CVE-2023-27747 (no web authentication), CVE-2023-27748 (firmware
  authenticity check missing in the legacy TCO/9771 update service),
  CVE-2025-2355, CVE-2025-2356, CVE-2025-7075 (unauthenticated `/upload.cgi`),
  CVE-2025-7076 (unauthenticated configuration change via `/upload.cgi`).
- None of them covers the DMC rear-camera firmware update service on TCP 9772,
  the `dmc_command_proc` parser or a stack overflow in `main_app`. The public
  CVE-2023-27748 write-up describes the legacy 9771 service of the DR750-2CH LTE
  (authentication bypass / unsigned firmware), a different service, protocol
  and component.
- The stack overflows in the K970X Plus CGIs (`blackvue_gps.cgi`,
  `blackvue_log.cgi`, `blackvue_vod.cgi`) are in separate binaries and do not
  cover this handler.
- Public exact-string searches for `dmc_command_proc`, `DMC_FotaServerStart` and
  `blackvue 9772` returned no vulnerability reports.
- Assessment: high-confidence new vulnerability for K970X Plus v1.003.

### Suggested Remediation

- Validate the header `size` against the number of received bytes and against the
  destination object size; reject packets whose size exceeds the payload that was
  actually received.
- Replace the fixed stack destination with a bounded buffer and use a
  length-limited copy (`memcpy_s`/`snprintf` or an explicit check).
- Require authentication (or a device-specific pairing secret) on the DMC update
  channel, and build `main_app` with stack canaries and PIE/ASLR hardening.

### Disclosure Status

Reported to the vendor through the coordinated disclosure process; CVE ID requested
(`CVE-TBD`). This directory is the public advisory.
