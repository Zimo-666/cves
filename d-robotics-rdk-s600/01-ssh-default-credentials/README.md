# [CVE-TBD] D-Robotics RDK S600 V5.1.1 Use of Default Credentials in the SSH Service

## VulDB Submission Fields

- Vendor: D-Robotics
- Product: RDK S600
- Version or Commit: V5.1.1
- Vulnerability: Use of Default Credentials (CWE-1392)
- Advisory / Exploit URL: https://github.com/Zimo-666/cves/tree/main/d-robotics-rdk-s600/01-ssh-default-credentials
- Description:

```
A use of default credentials vulnerability was discovered in D-Robotics RDK S600 firmware v5.1.1. The image enables the OpenSSH server by default - ssh.socket listens on 0.0.0.0:22 and [::]:22 and /etc/ssh/sshd_config sets PermitRootLogin yes - and /etc/shadow contains fixed passwords for the two shipped accounts, root:root and sunrise:sunrise (yescrypt hashes $y$j9T$lQkEp2lLu5ENX... and $y$j9T$hxDYf5YCc0YmH...), with no forced credential change on first boot: no boot script calls passwd/chpasswd, no cloud-init is present and hobot-firstrun does not rotate passwords. The standard account sunrise is in the sudo group with NOPASSWD:ALL (etc/sudoers.d/010_sunrise-nopasswd), so a single password login with either account yields full root control of the board. Any host that can reach TCP/22 of the device - a LAN peer, a compromised host on the same network, or a PC connected through the USB RNDIS network interface - can log in with the publicly documented root/root or sunrise/sunrise pair and obtain a root shell without any prior knowledge of the device. Reproduction: ssh root@<host> and supply the password root; the session returns uid=0(root) and reveals /etc/version 5.1.1. Proposed CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H (8.8).
```

---

## Technical Disclosure

## Summary

The RDK S600 V5.1.1 image exposes an SSH server on all interfaces and ships fixed passwords for
both local accounts, including the superuser. No first-boot step forces a password change, and
the standard account can become root through passwordless sudo. An attacker with network access
to port 22 therefore obtains full control of the device with publicly known credentials.

## Affected Product and Firmware

- Vendor: D-Robotics
- Product: RDK S600
- Firmware: V5.1.1 product image, published 2026-10-22
  - Archive: `product.zip`, SHA-256
    `318ea7df05ae3e2763499dcf8c373a4c389f416a3caed4512ef1ba46a6ae546c`
  - Root filesystem: `system.img` (ext4, 9,933,418,496 bytes, SHA-256
    `bbd53a2da2f7277acec39193d0f2ce674161ff080f298081e35191e78d2121fd`)
  - OpenSSH 9.6p1 Ubuntu-3ubuntu13.16 on Ubuntu 24.04
- Default accounts: `root` / `root` and `sunrise` / `sunrise`

## Vulnerability Details and Root Cause

SSH is enabled at boot through a systemd socket unit:

```
# /usr/lib/systemd/system/ssh.socket
[Socket]
ListenStream=0.0.0.0:22
ListenStream=[::]:22
Accept=no
```

`/etc/ssh/sshd_config` contains:

```
PermitRootLogin yes
PubkeyAuthentication yes
KbdInteractiveAuthentication no
UsePAM yes
```

`PasswordAuthentication` is not set, so OpenSSH defaults to `yes`. The password database holds
fixed hashes:

```
root:$y$j9T$lQkEp2lLu5ENXEnQ8BDIL$8VJj...:19089:0:99999:7:::
sunrise:$y$j9T$hxDYf5YCc0YmHvFiurBEL1$sc3p...:19089:0:99999:7:::
```

Both hashes validate against the publicly documented passwords (`root` and `sunrise`) with the
system's yescrypt implementation. `/etc/sudoers.d/010_sunrise-nopasswd` grants the standard user
full root rights without a password:

```
sunrise ALL=(ALL) NOPASSWD: ALL
```

No boot component changes the passwords or disables password authentication:

- `/etc/cloud` is absent, so no cloud-init `chpasswd`/`ssh_pwauth` handling exists.
- `hobot-firstrun` only adjusts file ownership/permissions and reconfigures packages.
- `hobot-rc` adjusts groups and the sudo setuid bit, not credentials.
- The serial console additionally runs `agetty --autologin root` (separate submission).

The vendor manual documents the two accounts and states that SSH is enabled by default. The
security defect is that the production image enforces neither a first-boot credential change nor
key-only authentication, so every unit is remotely reachable with credentials that are public
before the device is even unboxed.

## Vulnerable Component / Function / Call Chain

- Components: `ssh.socket` → `ssh.service` → `/usr/sbin/sshd`, PAM `pam_unix`, `/etc/shadow`,
  `/etc/sudoers.d/010_sunrise-nopasswd`.
- Runtime chain: TCP/22 → systemd socket activation → sshd fork → `pam_authenticate`
  (`pam_unix.so`) → successful password check → `root` shell, or `sunrise` shell followed by
  `sudo -n` → root.

## Authentication Requirements and Attack Conditions

The attacker needs no credential a priori. Conditions:

1. Network reachability to TCP/22 of the device (same LAN, routed network, or the USB RNDIS
   interface presented when the board is attached to a host).
2. Nothing else: no user interaction, no device-side configuration, no physical access.

## Proof of Concept and Reproduction

`poc.sh` (see this directory) performs a login and prints the remote identity:

```
HOST=<device-ip> ./poc.sh
```

It uses the shipped passwords `root`/`root` and `sunrise`/`sunrise` (via `sshpass` when present,
otherwise through an `SSH_ASKPASS` helper so no extra package is required) and runs `id` and
`cat /etc/version` on the device.

Expected result:

```
uid=0(root) gid=0(root) groups=0(root)
5.1.1
```

and for the standard account:

```
uid=1000(sunrise) gid=1000(sunrise) groups=1000(sunrise),27(sudo),989(misc),990(gpio),...
```

A wrong password is rejected (`Permission denied (publickey,password)`), confirming that the
success is due to the default credentials and not to an authentication bypass.

## Observed Results and Evidence

The vendor `sshd` binary was executed from the extracted `system.img` with the image's own
`sshd_config` and `/etc/shadow`, and the login was performed from a separate host:

```
$ ssh root@<emulated-device> -p 2222        # password: root
uid=0(root) gid=0(root) groups=0(root)
5.1.1
$ ssh sunrise@<emulated-device> -p 2222     # password: sunrise
uid=1000(sunrise) gid=1000(sunrise) groups=1000(sunrise),...,27(sudo),989(misc),990(gpio),...
$ ssh root@<emulated-device> -p 2222        # password: wrongpass (control)
Permission denied (publickey,password).
```

The hashes were independently validated against the candidate passwords with glibc `crypt()`,
excluding the possibility of a modified or partially extracted `/etc/shadow`.

## Security Impact

- Pre-authentication remote root shell on every device that keeps the shipped configuration.
- Full confidentiality/integrity/loss of availability impact: access to camera streams, robot
  control services, stored Wi-Fi credentials, SSH keys, user data, and the ability to modify the
  root filesystem or flash the device.
- The device can be recruited into a botnet or used as a pivot into the robot's network.

## CWE and CVSS Vector

- CWE-1392: Use of Default Credentials
- CVSS 3.1: `AV:A/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H` = 8.8

## Related CVEs / Novelty Analysis

- NVD keyword searches for `D-Robotics`, `RDK S600`, `RDK X5` and `Horizon Robotics` return no
  records (control search `Tenda` returns 2,192 results).
- The weakness class (CWE-1392) is common in embedded devices; the affected product and its
  default credential set are new.
- Distinct from the hard-coded SSH host key submission (different root cause and different fix).
- The vendor documents the accounts; the submission therefore claims the *absence of forced
  rotation on a network-exposed service*.

## Suggested Remediation

- Force a unique credential or SSH key enrolment on first boot; never ship a valid root password
  in a production image.
- Disable `PermitRootLogin` and password authentication for the superuser.
- Ship SSH disabled by default, or restrict `ssh.socket` to a management interface.
- Replace `NOPASSWD: ALL` with a narrow sudo policy.

## Disclosure Status

Reported to the vendor through the coordinated disclosure process; CVE ID requested (`CVE-TBD`). This directory is the public advisory.
