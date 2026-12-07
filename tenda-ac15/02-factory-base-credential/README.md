# [CVE-TBD] Tenda AC15 V15.03.05.20 Weak Hard-coded Credentials (CWE-1393)

## VulDB Submission Fields

- Vendor: Tenda
- Product: AC15
- Version or Commit: V15.03.05.20 (the factory credential is also present in V15.03.05.19)
- Vulnerability: Use of Default Password / Weak Hard-coded Credentials (CWE-1393, CWE-798)
- Advisory / Exploit URL: https://github.com/Zimo-666/cves/tree/main/tenda-ac15/02-factory-base-credential
- Description:

```
A default credential vulnerability was discovered in Tenda AC15 firmware v15.03.05.20. The factory configuration ships a second administrator credential, sys.baseusername=user with sys.baseuserpass=user, and bin/httpd accepts that pair at /login/Auth (R7WebsSecurityHandler) in addition to the administrator account the owner configures, in every firmware state: the owner setting an administrator password through the first-use wizard or the password page does not disable or change the pair. A single POST /login/Auth with username=user&password=user from a LAN client that has never contacted the device returns a valid session and full administrative access (the reply carries the firmware's password cookie and an administrator form returns its JSON body), so any client on the LAN reaches the device's configuration, including the telnet service form and the USB/Samba settings that store values a root daemon later consumes. The credential is not exposed by the web interface: no page displays or changes it (the handler fromSysToolBaseUser is registered for /goform/SysToolBaseUser but the page it redirects to, system_baseuser.asp, is not part of the firmware, and no script refers to the form), and the owner has no way to notice or disable it. The login with this pair also rewrites the stored administrator password sys.userpass with a value derived from the administrator password that the device already holds (measured: md5 of the stored digest), so a successful factory-pair login silently changes the password the owner configured. The pair is static across devices and is not derived from any per-device value. Proposed CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H (8.8).
```

---

## Technical Disclosure

# CVE-TBD: Undocumented factory credential user/user grants administrative access to the web interface

## Summary

Every AC15 image carries a second administrator account in its factory configuration:
`sys.baseusername=user` and `sys.baseuserpass=user`. `httpd` accepts this pair at `/login/Auth`
even after the owner has configured an administrator password, and no web page displays or
changes it. The credential is identical on every device of this model.

## Affected Product and Firmware

- Vendor: Tenda
- Product: AC15
- Firmware: **V15.03.05.20** (`US_AC15V1.0BR_V15.03.05.20_multi_TDE01`), image SHA-256
  `4e4e6d4b0ba36515aa57198950f6550d350aeff2bc0d0d94f8e78e1a3f6bdf01`
- The factory configuration of the vendor's newest release **V15.03.05.19** contains the same
  pair (`webroot_ro/default.cfg`: `sys.baseusername=user`, `sys.baseuserpass=user`).
- `bin/httpd` SHA-256 `5435f03b466419222e60bb3a6388b3411b3e7da5ce9884c9df8f03c0b3ae36c3`

## Vulnerability Details and Root Cause

Factory configuration (`webroot_ro/default.cfg`):

```
sys.baseusername=user
sys.baseuserpass=user
sys.username=admin
sys.userpass=
```

The login handler (`R7WebsSecurityHandler`, function at `0x0002f4d8`) accepts three credential
pairs; the second one is the factory pair, read from the configuration store at start-up:

```c
/* main(): snapshot once per process */
GetValue("sys.username",    g_User);
GetValue("sys.userpass",    g_Pass);
GetValue("sys.baseusername", &g_BaseUser);
GetValue("sys.baseuserpass", &g_BasePass);

/* /login/Auth */
iVar1 = strcmp(local_3c, g_User);
if ((iVar1 == 0) && (iVar1 = strcmp(local_38, g_Pass), iVar1 == 0)) {
    ...                                        /* normal administrator login */
} else {
    FUN_0002f23c(local_478);                   /* MD5 hex of the stored password */
    iVar1 = strcmp(local_3c, g_User);
    if (((iVar1 != 0) || (iVar1 = strcmp(local_38, local_478), iVar1 != 0)) &&
       ((iVar1 = strcmp(local_3c, &g_BaseUser), iVar1 != 0 ||
        (iVar1 = strcmp(local_38, &g_BasePass), iVar1 != 0)))) goto LAB_00030284;
    strncpy(g_Pass, local_478, 0x40);          /* accepted through the base pair */
}
SetValue("sys.userpass", g_Pass);              /* writes the snapshot back to the store */
```

Three properties make this a vulnerability rather than a documented maintenance account:

1. **It is accepted in every state.** The owner's password lives in `sys.userpass`; the pair lives
   in `sys.baseusername`/`sys.baseuserpass` and is compared independently, so setting an
   administrator password does not affect it.
2. **It is not reachable from the interface.** `default.cfg` holds the pair, but no page reads
   or writes it: the reference to `/goform/SysToolBaseUser` exists in `httpd` while the page the
   handler redirects to (`system_baseuser.asp`) is absent from the firmware, and no script in
   `webroot_ro` refers to the form. An owner therefore cannot see that the account exists, let
   alone disable it.
3. **It is static.** The value is a compile-time default, identical on every unit, and is not
   derived from the MAC address, serial number, or any other per-device value.

The same handler writes `sys.userpass` on every successful login (with the MD5 of the password
that was used), so a base-pair login also changes the stored administrator password.

## Reproduction

Lab setup: the unmodified firmware binaries run under user-mode emulation (qemu-arm) inside a
chroot with a shim for the device's NVRAM and flash-type probes; no firmware file is modified.

| Case | Action | Result |
|---|---|---|
| A | Owner sets the administrator password through `/goform/SysToolChangePwd`; a fresh client requests an administrator form | refused, login page |
| B | A client that has never contacted the device sends one `POST /login/Auth` with `username=user&password=user` | **accepted**, session cookie issued, administrator form returns its JSON body |
| C | The same client keeps using the session | administrator content |
| D | The stored `sys.userpass` after case B | changed from the owner's digest to `md5(the owner's digest)` — the login rewrites it |
| E | The owner's own credential after case B | still accepted (`POST /login/Auth` returns `1`), so the rewrite does not lock the owner out |

On a device the whole sequence is one request from any LAN client:

```
POST /login/Auth HTTP/1.1
Host: <router>
Content-Type: application/x-www-form-urlencoded
Content-Length: 30

username=user&password=user
```

The reply sets the firmware's `password=` cookie; the client is then logged in as an
administrator and can use every `/goform/` handler, including `/goform/telnet` (starts a telnet
daemon) and `/goform/SetSambaCfg`.

## Impact

Any client on the LAN obtains full administrative control of the device without knowing the
owner's password, on every unit of this model, for as long as the factory configuration is in
place — which includes the state in which the owner believes the device is protected by a
password they set. Because the pair is invisible in the interface, the owner has no way to
notice or remove it; a system reset restores it.

The same login rewrites the stored administrator password (to the MD5 of the digest the device
already held). The owner's original password still logs in, so this is not a lockout; the effect
is that the value the owner configured no longer matches what the device stores, which is
observable in the configuration store and matters to any component that compares the stored
value directly rather than through the login handler.

## Suggested Fix

Remove the pair from the factory configuration and from the login comparison. If a recovery
account is required, derive a unique secret per device (for example from the device's own
identity), show it to the owner, and require it to be changed or disabled once the administrator
password is set.

## Notes

- The pair is compared as plain text against the configuration values; the login password field
  is normally sent as the MD5 hex digest of the password, and both forms are accepted for the
  pair as well.
- The advisory was produced from static analysis of the unmodified firmware and dynamic
  verification in an emulated environment. A physical device was not available.
