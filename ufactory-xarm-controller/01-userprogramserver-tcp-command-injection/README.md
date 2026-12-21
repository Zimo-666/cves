# [CVE-TBD] UFACTORY xArm Controller 2.8.2 OS Command Injection

## VulDB Submission Fields

- Vendor: UFACTORY
- Product: xArm Controller (xarmcontroller-x86_64 runtime)
- Version or Commit: 2.8.2
- Vulnerability: OS Command Injection (CWE-78)
- Advisory / Exploit URL: https://github.com/Zimo-666/cves/tree/main/ufactory-xarm-controller/01-userprogramserver-tcp-command-injection
- Description:

```
An unauthenticated OS command injection vulnerability was discovered in UFACTORY xArm controller runtime v2.8.2. The runtime package ships UserProgramServer, the helper process that implements the user-program and recorded-trajectory services for the controller. Its user_prog_thd thread binds TCP port 6666 on the controller's Ethernet interface and, after accepting a connection, reads up to 256 bytes from the socket into a stack buffer and passes that buffer directly to system(); the play_rec_p1_thd thread does the same on TCP port 4444. Neither path authenticates the peer or filters the received bytes. Reproduction: with UserProgramServer running, send the string "id > /tmp/poc_out\n" to TCP port 6666 (or 4444) of the controller; the string is executed through /bin/sh by the process, and /tmp/poc_out then contains "uid=0(root) gid=0(root) groups=0(root)" because the controller runtime runs as root. An attacker with network access to the controller can therefore execute arbitrary operating-system commands as root, for example to read the controller's configuration and credentials, modify the deployed programs, or survive reboots; the same host runs the robot control stack. Proposed CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H (8.8).
```

---

## Technical Disclosure

### Summary

The UFACTORY xArm controller runtime starts a helper process named
`UserProgramServer` that implements program-execution and recorded-trajectory
services for the controller. The helper opens four TCP listeners on the
controller's Ethernet address (not on the loopback interface). Two of them treat
the bytes received from the client as a shell command:

- `user_prog_thd` TCP port 6666: `recv(fd, buf, 0x100, 0)` followed by
  `system(buf)` (UserProgramServer, 0x40245A and 0x402535).
- `play_rec_p1_thd` TCP port 4444: `recv(fd, buf, 0x100, 0)` followed by
  `system(buf)` (UserProgramServer, 0x402847 and 0x402922).

There is no authentication, no allow-list of commands and no shell
metacharacter filtering, so any host that can reach the controller on those
ports can run arbitrary commands with the privileges of the helper process.
The controller runtime is deployed as root (it changes `/dev` permissions,
runs `chown` and `shutdown`), therefore the commands run as root.

### Affected Product and Firmware

- Vendor: UFACTORY Inc.
- Product: xArm controller software package `xarmcontroller-x86_64`, used by
  the xArm 5, xArm 6, xArm 7 and Lite 6 robot controllers (separate controller
  binaries `xarm5-type5-controller`, `xarm6-type6-controller`,
  `xarm6-type12-controller`, `xarm7-type7-controller` are shipped in the same
  directory as the vulnerable helper)
- Version: v2.8.2 (`version.txt` contains `v2.8.2`; package
  `xarmcontroller-x86_64-2.8.2.tar.gz`)
- Package SHA-256:
  `f9071d308f8a649dc6df689fff391e25ddf2fef873666bb7261643fb78adf2f2`
- Vulnerable component: `UserProgramServer`, x86-64 ELF executable,
  31232 bytes, SHA-256
  `6d8a8658474185cf8fa2feb00cb2531c6bb92410ecf062c964c4072170093ccd`
- Architecture: x86-64, dynamically linked against glibc and libstdc++

### Vulnerability Details and Root Cause

`UserProgramServer` is a small multi-threaded daemon. `main()` at 0x40350B
obtains the controller's interface address with `get_local_ip("enp1s0", buf)`
(0x403565) and each service thread binds to that address through
`bind_local_server(port)` (0x4022DF). The four listeners are 6666
(`user_prog_thd`, 0x1A0A), 4444 (`play_rec_p1_thd`, 0x115C), 8888
(`timer_srv_thd`, 0x22B8) and 8889 (`timer_cancel_thd`, 0x22B9).

`user_prog_thd` accepts one connection at a time. In the forked child it reads
at most 256 bytes:

```
0x40245A  recv(fd, &buf, 0x100, 0)
0x402506  fprintf(stderr, "Calling default program ...\n%s\n", buf)
0x402535  system(buf)
```

`play_rec_p1_thd` follows the same pattern with the log string
`"Execute cmd:\n%s\n"` and calls `system(buf)` at 0x402922. The buffers are
256-byte stack arrays; the received bytes are used verbatim as a shell command
line, so a client controls everything the shell parses, including command
separators, redirections, pipes and substitutions.

The helper is part of the controller runtime: the model controller binary
connects to the helper's timer service on ports 8888 and 8889
(`connect_local_server()` call sites in `xarm7-type7-controller` at 0x4C8B31
and 0x4C8C88 with the immediates 0x22B8 and 0x22B9), which means the helper
runs alongside the robot control service on the controller.

### Vulnerable Component / Function / Call Chain

```
TCP 6666  -> user_prog_thd (0x40236D)
          -> accept (0x402415) -> fork (0x402429)
          -> recv (0x40245A) -> system (0x402535)

TCP 4444  -> play_rec_p1_thd (0x402777)
          -> accept (0x40281A)
          -> recv (0x402847) -> system (0x402922)
```

### Authentication Requirements and Attack Conditions

- No authentication: the helper accepts the first TCP connection on the port and
  immediately treats the payload as a command.
- No user interaction: no confirmation, pairing, session or PIN is involved.
- Network position: any host that can reach the controller's Ethernet address on
  TCP 6666 or 4444. The listener is bound to the controller's interface address
  (`enp1s0`), not to 127.0.0.1, so an adjacent-network attacker is sufficient.

### Proof of Concept and Reproduction

`poc.py` connects to the controller and sends a single command that writes the
current identity to a temporary file. It uses only the Python standard library.

```
python3 poc.py <controller-ip>
```

The script sends `id > /tmp/poc_out` to TCP 6666 and to TCP 4444. With the
service running as root, reading `/tmp/poc_out` on the controller afterwards
prints:

```
uid=0(root) gid=0(root) groups=0(root)
```

A raw one-line equivalent (POSIX shell with /dev/tcp) is:

```
exec 3<>/dev/tcp/<controller-ip>/6666; printf 'id > /tmp/poc_out\n' >&3
```

Normal behavior of the same port, for comparison: the controller itself sends a
program invocation string (for example `cd <program-dir> && python3 <program>`)
and receives the PID of the started child in the reply, which is why the
received bytes are passed to the shell.

### Observed Results and Evidence

On an x86-64 Linux host running the vendor `UserProgramServer` binary with a
dummy interface that reproduces the controller address, the listeners appear as:

```
LISTEN 0 5 192.168.1.111:6666 users:(("UserProgramServ",pid,...))
LISTEN 0 1 192.168.1.111:4444 users:(("UserProgramServ",pid,...))
LISTEN 0 5 192.168.1.111:8888 users:(("UserProgramServ",pid,...))
LISTEN 0 1 192.168.1.111:8889 users:(("UserProgramServ",pid,...))
```

Sending `id > /tmp/xarmctrlf1_proof\n` to port 6666 produced the proof file
containing `uid=0(root) gid=0(root) groups=0(root)`, and the helper's log
recorded `recv 27 characters!`, `Calling default program ...` and
`default program finished !!`. The identical request to port 4444 produced the
same proof file through the `Execute cmd:` path.

### Security Impact

An unauthenticated attacker on the controller network obtains arbitrary command
execution as root on the controller computer. Because the controller computer
runs the robot control service and stores the deployed programs and
configuration, the attacker can read or modify robot programs, alter
configuration, disable safety-related monitoring, install persistence, or use
the controller as a foothold into the robot cell network. The robot arm itself
is controlled from this host.

### CWE and CVSS Vector

- CWE-78: Improper Neutralization of Special Elements used in an OS Command
  ("OS Command Injection")
- CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H (8.8)

### Related CVEs / Novelty Analysis

- CVE-2020-10284 and CVE-2020-10285 cover the absence of authentication and the
  low-entropy password of the xArm controller web/API authentication for
  firmware v1.5.0 and earlier. They describe a missing/weak authentication
  design; they do not describe memory-safe or command-safe handling of the
  user-program service, and the `UserProgramServer` component and TCP ports
  6666/4444 are not mentioned.
- A search of the NVD for `xArm`, `UFACTORY`, `UserProgramServer` and
  `LoadIdenServer` (December 2026) returns only the two 2020 xArm entries above
  and no entry for this service or for these ports.
- No GitHub Security Advisory mentions the `UserProgramServer` component.

This issue has an independent root cause (unfiltered data passed to `system()`)
and an independent fix (do not use a shell, or authenticate and validate the
command), so it is not a variant of the 2020 authentication findings.

### Suggested Remediation

- Replace `system()` with a fixed, non-shell invocation (`execve` of the
  interpreter with an argument vector) and derive the command from a validated
  program identifier instead of raw client text.
- Require authentication or a local privileged channel for the program and
  trajectory services, and bind them to the loopback interface when only local
  clients need them.
- Drop privileges for the helper process if it does not need root.
- Restrict TCP 6666/4444 with the controller firewall to the management
  interfaces that actually need the service.

### Disclosure Status

Reported to the vendor through the coordinated disclosure process; CVE ID requested (`CVE-TBD`). This directory is the public advisory.
