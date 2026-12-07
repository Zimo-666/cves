# [CVE-TBD] Tenda AC15 V15.03.05.20 Stack-based Buffer Overflow (CWE-787)

## VulDB Submission Fields

- Vendor: Tenda
- Product: AC15
- Version or Commit: V15.03.05.20 (also reproduced on V15.03.05.19, the newest release offered by the vendor)
- Vulnerability: Stack-based Buffer Overflow (CWE-787)
- Advisory / Exploit URL: https://github.com/Zimo-666/cves/tree/main/tenda-ac15/01-samba-filecode-netctrl-stack-overflow
- Description:

```
A stack-based buffer overflow vulnerability was discovered in Tenda AC15 firmware v15.03.05.20, and the same code and crash were reproduced in the vendor's newest release v15.03.05.19. The web form /goform/SetSambaCfg in bin/httpd (formSetSambaConf) stores its fileCode parameter without any length or character validation as the configuration value usb.ftp.charset (only libCfm's generic 1500-byte limit applies), and the network control daemon bin/netctrl copies that value into a 128-byte stack buffer when the Samba/FTP service starts: write_ftpd_conf() calls GetValue("usb.ftp.charset", acStack_234) with acStack_234[128], and libCfm's GetValue() copies the stored string with strcpy without knowing the caller's buffer size; the same function reads usb.ftp.pwd, usb.samba.guest.user, usb.samba.guest.pwd and usb.samba.guest.acess into 128-byte buffers and usb.ftp.anonymous and sys.targets into 16-byte buffers. The request alone does not reach the copy: httpd only writes the configuration store, and the value stays inert until netctrl reads it when the service starts, which the same form requests by running "cfm post netctrl 51?op=5" after committing the values. Required order: administrator login and a mounted USB volume (state establishment: POST /goform/SetSambaCfg with fileCode of 600 bytes) -> effective operation: netctrl starts the FTP service and reads usb.ftp.charset -> the overflowing strcpy corrupts the stack and the daemon terminates. Reproduction: with an 8-byte fileCode netctrl writes /etc/vsftpd.conf (493 bytes) and keeps running, whereas with a 600-byte fileCode the same call terminates netctrl with SIGSEGV and the configuration file is not written; a 600-byte value that is never read, and a device where the value is stored but no netctrl process runs, both leave the daemon unaffected, so the crash requires the cross-process read. An authenticated administrator (or any LAN client while the factory configuration still has an empty administrator password) thus stops a root daemon that owns the device's network configuration; the same unbounded copy is a memory-corruption primitive whose control-flow impact was not demonstrated. Proposed CVSS:3.1/AV:A/AC:L/PR:H/UI:N/S:U/C:N/I:N/A:H (4.5).
```

---

## Technical Disclosure

# CVE-TBD: Stack buffer overflow in netctrl through the USB/FTP character-set value stored by /goform/SetSambaCfg

## Summary

`/goform/SetSambaCfg` saves the submitted character set of the USB FTP service as the configuration
value `usb.ftp.charset` without checking its length. `netctrl` copies that value into a 128-byte
stack buffer when it writes the FTP service configuration, using `strcpy` inside `libCfm`'s
`GetValue()`. A value longer than 128 bytes overruns the buffer and terminates the daemon.

## Affected Product and Firmware

- Vendor: Tenda
- Product: AC15
- Firmware: **V15.03.05.20** (`US_AC15V1.0BR_V15.03.05.20_multi_TDE01`), image SHA-256
  `4e4e6d4b0ba36515aa57198950f6550d350aeff2bc0d0d94f8e78e1a3f6bdf01`
- Also verified on the vendor's newest release **V15.03.05.19**
  (`US_AC15V1.0BR_V15.03.05.19_multi_TD01`, image SHA-256
  `16be9bba2e6296fc031c6bea9337b3b075aeb6f7957e5c43e011707931e51b90`, dated 2017-05-27), where
  the same reader is at `0x3d4b8` with the same 128-byte buffers.
- `bin/httpd` SHA-256 `5435f03b466419222e60bb3a6388b3411b3e7da5ce9884c9df8f03c0b3ae36c3`
- `bin/netctrl` SHA-256 `74c8eb253e5909eca36084b2647a2bb2358b39ff5f557143b9e4a7bc5560f11f`
- `lib/libCfm.so` SHA-256 `004a7c663b85032a9503fe7a5c44d930ca79e05cfa29f388d302b20435b2f431`

The AC15 is end-of-life; V15.03.05.19 is the newest image the vendor's download centre still
offers for this model, and V15.03.05.20 is the version under test here.

## Vulnerability Details and Root Cause

Writer, `httpd` (`formSetSambaConf`, function at `0x000a6340`):

```c
/* /goform/SetSambaCfg */
local_34 = websGetVar(wp, "fileCode", "");          /* no length or content check */
...
SetValue("usb.samba.pwd",           local_14);
SetValue("usb.samba.guest.user",    local_2c);
SetValue("usb.samba.guest.pwd",     local_28);
SetValue("usb.samba.guest.acess",   local_30);
SetValue("usb.ftp.pwd",             local_14);
SetValue("usb.ftp.guest.user",      local_2c);
SetValue("usb.ftp.guest.pwd",       local_28);
SetValue("usb.ftp.guest.acess",     local_30);
SetValue("usb.ftp.remote.acess",    local_18);
SetValue("usb.ftp.remote.port",     local_1c);
SetValue("usb.ftp.charset",         local_34);      /* <-- attacker-controlled length */
...
doSystemCmd("cfm post netctrl %d?op=%d", 0x33, 5);  /* asks netctrl to restart the FTP service */
CommitCfm();
```

The only limit on the value is generic: `libCfm`'s `SetValue()` accepts values shorter than
1500 bytes (`if (strlen(value) < 0x5dc)`), so values of several hundred bytes reach the store.

Reader, `netctrl` (`write_ftpd_conf`, function at `0x0003d450`; `0x0003d4b8` in V15.03.05.19):

```c
char acStack_234[128];      /* usb.ftp.charset */
char acStack_1b4[128];      /* usb.samba.guest.acess */
char acStack_134[128];      /* usb.ftp.pwd, usb.samba.guest.pwd */
char local_b4[128];         /* usb.samba.guest.user */
char acStack_34[16];        /* sys.targets */
char acStack_24[16];        /* usb.ftp.anonymous */
...
GetValue("usb.ftp.anonymous", acStack_24);
GetValue("sys.targets",       acStack_34);
GetValue("usb.ftp.charset",   acStack_234);      /* unbounded copy into 128 bytes */
iVar1 = strcmp(acStack_234, "UTF-8");
...
GetValue("usb.ftp.pwd",          acStack_134);
fprintf(local_14, "admin_user=admin;%s;1\n", acStack_134);
GetValue("usb.samba.guest.user", local_b4);
GetValue("usb.samba.guest.pwd",  acStack_134);
GetValue("usb.samba.guest.acess", acStack_1b4);
fprintf(local_14, "guest_user=%s;%s;1\n", local_b4, acStack_134);
```

`libCfm`'s client side (`GetValue`, function at `0x00013a38`) copies the value returned by the
configuration daemon with `strcpy()` and has no knowledge of the caller's buffer:

```c
if ((local_9f4.cmd == 3) && (strcmp(local_9f4.name, acStack_214) == 0)) {
    local_14 = 1;
    strcpy(value, local_9f4.value);      /* value points at the caller's 128-byte buffer */
}
```

Why this is a cross-program state dependency, and not a plain string bug in one request:

1. The value is written by `httpd` and stored by the configuration daemon; `httpd` itself never
   copies it into the 128-byte buffer.
2. `netctrl` reads it only when it (re)starts the FTP service: from the `netctrl` message that the
   form posts (`op=5` is the USB start-FTP operation whose handler calls `start_ftp()` →
   `write_ftpd_conf()`), or from a USB event / boot with a mounted volume.
3. Therefore the request that establishes the state and the operation that consumes it are
   separated by a process boundary and by time; the value is inert until the reader runs.

FTP service start path in `netctrl`: module `0x33` (`usb`) operation `5` → `usb_msg_handle`
(`0x0004726c`) → `FUN_0004363c()` → `start_ftp()` (`0x0003d2cc`) → `write_ftpd_conf()`
(`0x0003d450`). `start_ftp` only runs `write_ftpd_conf` when a USB volume is mounted at
`/var/etc/upan`, so the state has to be established while a USB storage device is attached.

## Reproduction

Lab setup: the unmodified firmware binaries run under user-mode emulation (qemu-arm) inside a
chroot with a shim for the device's NVRAM and flash-type probes; no firmware file is modified.
Because the emulation cannot deliver `cfmd`'s System V messages to `netctrl`'s message thread,
the reader function itself (`write_ftpd_conf`) is invoked inside a real `netctrl` process with the
value taken from the real configuration store — the same call that `op=5` performs.

| Case | `usb.ftp.charset` | reader called | result |
|---|---|---|---|
| A | 8 bytes (`UTF-8`) | yes | `/etc/vsftpd.conf` written (493 bytes), no crash |
| B | 600 bytes | yes | **SIGSEGV**, `/etc/vsftpd.conf` not written |
| C | 600 bytes | no | no crash, value stays stored |
| D | 600 bytes | no process | no crash |

Each case was run three times with identical results. An in-process measurement with the same
call pattern shows the 128-byte destination overwritten by 384 bytes (the excess of a 600-byte
value), confirming the out-of-bounds write rather than a later failure. The same A/B result was
obtained with the `netctrl` and `libCfm.so` of V15.03.05.19.

On a device the same sequence is:

1. Log in to the web interface.
2. Insert a USB storage device (the FTP service is only started when a volume is mounted).
3. Submit the Samba/FTP settings page with a `fileCode` longer than 128 bytes (600 bytes used
   here). The handler stores it and posts `netctrl 51?op=5`.
4. `netctrl` starts the FTP service, copies the value into its 128-byte buffer and terminates.
   `cfmd` restarts `netctrl`, so the effect is a restart loop whenever the settings are submitted
   again; while it lasts the device's network configuration service is unavailable.

`poc.sh` performs steps 1 and 3 against a device and reports whether the value was stored.

## Impact

`netctrl` runs as root and owns the device's network configuration (interfaces, firewall, DHCP,
DNS, VPN, USB services). A value of a few hundred bytes, stored through an ordinary settings
form, corrupts its stack and terminates it. The demonstrated consequence is a denial of service
of that daemon; the same unbounded copy is a memory-corruption primitive, but control-flow
control was not demonstrated and is not claimed.

The writer requires an authenticated administrator, so the direct impact is "administrator stops
a root daemon". Two situations widen it: factory units have an empty administrator password until
the owner completes the first-use wizard (any LAN client can then reach the form), and a value
stored earlier is consumed later by an unrelated event (a USB volume being mounted or the device
booting), so the crash can be prepared by one party and triggered by another.

## Affected Versions

- V15.03.05.20 — reproduced (A/B/C/D, three runs each).
- V15.03.05.19 — the vendor's newest release; the same writer form and the same 128-byte reader
  buffers are present, and the same A/B crash was reproduced with its `netctrl` and `libCfm.so`.

## Suggested Fix

Bound the copy: `GetValue` has no length contract, so `netctrl` must either read these values
through a bounded API or reject values that do not fit the destination. On the writer side,
`formSetSambaConf` should validate `fileCode` against the fixed set of character sets it accepts
(`UTF-8`, `GBK`, `Big5`) and reject anything else before storing it.

## Notes

- The 16-byte buffers (`sys.targets`, `usb.ftp.anonymous`) in the same function are additional
  overflow targets if a writer for those keys is reachable; they were not exercised here.
- The advisory was produced from static analysis of the unmodified firmware and dynamic
  verification in an emulated environment. A physical device was not available.
