# Security Advisories

Coordinated security advisories for IoT and embedded devices. Each advisory
directory contains the full technical disclosure (`README.md`) and a runnable,
non-destructive proof of concept.

All findings were verified against the latest publicly available firmware at
the time of research, in isolated lab environments. Vendors were notified
before publication.

## Advisories

| Advisory | Product | Type | CVSS 3.1 | Auth | CVE |
|---|---|---|---|---|---|
| [websocket-diagnostic-command-injection](fanvil-v64/01-websocket-diagnostic-command-injection) | Fanvil V64 v2.12.17.7 | OS Command Injection (CWE-78) | 8.8 | none | [CVE-2026-151105](https://vuldb.com/vuln/457252) |
| [websocket-diagnostic-command-injection](fanvil-i16s/01-websocket-diagnostic-command-injection) | Fanvil i16S V0.2.2-2.12.19 | OS Command Injection (CWE-78) | 8.8 | none | [CVE-2026-151104](https://vuldb.com/vuln/457251) |
| [gps-cgi-query-string-overflow](blackvue-k970x-plus/01-gps-cgi-query-string-overflow) | BlackVue K970X Plus v1.003 | Stack Buffer Overflow (CWE-121) | 8.8 | none | [CVE-2026-150458](https://vuldb.com/vuln/456781) |
| [log-cgi-query-string-overflow](blackvue-k970x-plus/02-log-cgi-query-string-overflow) | BlackVue K970X Plus v1.003 | Stack Buffer Overflow (CWE-121) | 8.8 | none | [CVE-2026-151106](https://vuldb.com/vuln/457253) |
| [upload-cgi-config-command-injection](blackvue-dr590x/01-upload-cgi-config-command-injection) | BlackVue DR590X-2CH v1.010 | OS Command Injection (CWE-78) | 8.8 | none | [CVE-2026-150457](https://vuldb.com/vuln/456780) |
| [shell-cgi-eval-command-injection](d-link-dcs-1100/01-shell-cgi-eval-command-injection) | D-Link DCS-1100 1.08.8707 | OS Command Injection (CWE-78) | 8.8 | low-priv account (empty default password) | [CVE-2026-156591](https://vuldb.com/vuln/462553) |
| [dhcpv6-aftr-name-command-injection](d-link-dir-868l/01-dhcpv6-aftr-name-command-injection) | D-Link DIR-868L RevB 2.05B02 | OS Command Injection (CWE-78) | 8.8 | none (DHCPv6 path) | [CVE-2026-156590](https://vuldb.com/vuln/462552) |
| [apcp-authentication-bypass](efm-iptime-t5004/01-apcp-authentication-bypass) | EFM ipTIME T5004 14.16.6 | Authentication Bypass (CWE-288) | 8.8 | none | pending |
| [upnp-gena-cgi-command-injection](trendnet-tew-751dr/01-upnp-gena-cgi-command-injection) | TRENDnet TEW-751DR 1.03B03 | OS Command Injection (CWE-78) | 8.8 | none | [CVE-2026-156588](https://vuldb.com/vuln/462550) |
| [landap-auth-base64-stack-overflow](trendnet-tv-ip751wic/01-landap-auth-base64-stack-overflow) | TRENDnet TV-IP751WIC 1.03.03 | Stack Buffer Overflow (CWE-121) | 8.8 | none | [CVE-2026-156589](https://vuldb.com/vuln/462551) |
| [landap-change-idpassword-command-injection](d-link-dcs-933l/01-landap-change-idpassword-command-injection) | D-Link DCS-933L v1.14.11 | OS Command Injection (CWE-78) | 8.8 | none (factory default) | [CVE-2026-156354](https://vuldb.com/vuln/462212) |
| [samba-filecode-netctrl-stack-overflow](tenda-ac15/01-samba-filecode-netctrl-stack-overflow) | Tenda AC15 V15.03.05.20 | Stack Buffer Overflow (CWE-787) | 4.5 | admin (empty factory default) | pending |
| [factory-base-credential](tenda-ac15/02-factory-base-credential) | Tenda AC15 V15.03.05.20 | Default Credentials (CWE-1393) | 8.8 | none (factory pair) | pending |
| [mqtt-updatefirmwareurl-command-injection](echarge-salia-plcc/01-mqtt-updatefirmwareurl-command-injection) | eCharge Hardy Barth Salia PLCC 2.3.12 | OS Command Injection (CWE-78) | 9.8 | none | pending |
| [getweballlink-command-injection](icpdas-ua-5200/01-getweballlink-command-injection) | ICP DAS UA-5200 1.4.6.0 | OS Command Injection (CWE-78) | 8.8 | none | pending |
| [lan-ipv4-static-command-injection](icpdas-ua-2200/01-lan-ipv4-static-command-injection) | ICP DAS UA-2200 1.5.6.5 | OS Command Injection (CWE-78) | 8.8 | none | pending |
| [hardcoded-maker-account](trendnet-tv-ip121w/01-hardcoded-maker-account) | TRENDnet TV-IP121W 1.1.1 Build 36 | Hardcoded Credentials (CWE-798) | 9.8 | none | [CVE-2026-156587](https://vuldb.com/vuln/462549) |
| [downloadconfigurationset-configname-command-injection](omron-setnetgo/02-downloadconfigurationset-configname-command-injection) | OMRON SetNetGo 8.6.5 | OS Command Injection (CWE-78) | 8.8 | none on the maintenance interface (credentials on the management interface) | pending |
| [updateserialports-tcpport-command-injection](omron-setnetgo/04-updateserialports-tcpport-command-injection) | OMRON SetNetGo 8.6.5 | OS Command Injection (CWE-78) | 8.8 | web admin credentials (none on the maintenance interface) | pending |
| [firmware-update-signature-bypass](irobot-create3/01-firmware-update-signature-bypass) | iRobot Create 3 H.1.1 / I.0.0.FastDDS | Firmware Signature Verification Bypass (CWE-347) | 8.8 | none | pending |
| [webserver-missing-authentication](irobot-create3/02-webserver-missing-authentication) | iRobot Create 3 H.1.1 / I.0.0.FastDDS | Missing Authentication for Critical Function (CWE-306) | 8.8 | none | pending |
| [webrtc-signalling-missing-authentication](pollen-reachy-mini/01-webrtc-signalling-missing-authentication) | Pollen Robotics Reachy Mini 1.15.1 | Missing Authentication for Critical Function (CWE-306) | 8.8 | none | pending |
| [static-root-credential-telnet](blackvue-dr590x/02-static-root-credential-telnet) | BlackVue DR590X-2CH v1.010 | Hard-coded Credentials (CWE-798) | 8.8 | none (static root password) | pending |
| [vod-cgi-path-overflow](blackvue-k970x-plus/03-vod-cgi-path-overflow) | BlackVue K970X Plus v1.003 | Stack Buffer Overflow (CWE-121) | 8.8 | none | pending |
| [dmc-fota-command-overflow](blackvue-k970x-plus/04-dmc-fota-command-overflow) | BlackVue K970X Plus v1.003 | Stack Buffer Overflow (CWE-121) | 8.8 | none | pending |
| [session-exception-path-auth-bypass](linksys-e5600/01-session-exception-path-auth-bypass) | Linksys E5600 v1.1.0.26 | Improper Authentication (CWE-287) | 8.8 | none | [CVE-2026-160180](https://vuldb.com/vuln/465495) |
| [remoteini-import-command-injection](echarge-salia-plcc/02-remoteini-import-command-injection) | eCharge Hardy Barth Salia PLCC 2.3.12 | OS Command Injection (CWE-78) | 9.8 | none | pending |
| [showsdfilepath-command-injection](icpdas-ua-5200/02-showsdfilepath-command-injection) | ICP DAS UA-5200 1.4.6.0 | OS Command Injection (CWE-78) | 8.8 | none | pending |
| [mqttconnectiontest-command-injection](icpdas-ua-5200/03-mqttconnectiontest-command-injection) | ICP DAS UA-5200 1.4.6.0 | OS Command Injection (CWE-78) | 8.8 | none | pending |
| [downloadprojectfile-command-injection](icpdas-ua-5200/04-downloadprojectfile-command-injection) | ICP DAS UA-5200 1.4.6.0 | OS Command Injection (CWE-78) | 8.8 | none | pending |
| [setipv6setting-command-injection](icpdas-ua-5200/05-setipv6setting-command-injection) | ICP DAS UA-5200 1.4.6.0 | OS Command Injection (CWE-78) | 8.8 | none | pending |
| [mqtt-broker-certificate-command-injection](icpdas-ua-5200/06-mqtt-broker-certificate-command-injection) | ICP DAS UA-5200 1.4.6.0 | OS Command Injection (CWE-78) | 8.8 | none | pending |
| [xgo-blockly-missing-authentication](luwudynamics-luwuos/01-xgo-blockly-missing-authentication) | LuwuDynamics XGO LuwuOS 2.1.3 | Missing Authentication for Critical Function (CWE-306) | 8.8 | none | pending |
| [hardcoded-root-credentials](luwudynamics-luwuos/02-hardcoded-root-credentials) | LuwuDynamics XGO LuwuOS 2.1.3 | Hard-coded Credentials (CWE-798) | 8.8 | none | pending |
| [motions-upload-filename-command-injection](ubtech-yanshee/01-motions-upload-filename-command-injection) | UBTECH Yanshee v2.9.0.53 | OS Command Injection (CWE-78) | 8.8 | none | pending |
| [userprogramserver-tcp-command-injection](ufactory-xarm-controller/01-userprogramserver-tcp-command-injection) | UFACTORY xArm Controller 2.8.2 | OS Command Injection (CWE-78) | 8.8 | none | pending |
| [bootloader-tftp-data-overflow](clearpath-core-mcu/01-bootloader-tftp-data-overflow) | Clearpath Robotics Core MCU 3.0.5 | Out-of-bounds Write (CWE-787) | 8.1 | none | pending |
| [websocket-diagnostic-command-injection](fanvil-w610w/01-websocket-diagnostic-command-injection) | Fanvil LINKVIL W610W 2.14.0.22 | OS Command Injection (CWE-78) | 8.8 | none | pending |
| [mqtt-changeuserpass-missing-authentication](echarge-salia-plcc/03-mqtt-changeuserpass-missing-authentication) | eCharge Hardy Barth Salia PLCC 2.3.12 | Missing Authentication for Critical Function (CWE-306) | 9.1 | none | pending |
| [landap-default-credential-network-reconfig](trendnet-tv-ip121w/02-landap-default-credential-network-reconfig) | TRENDnet TV-IP121W 1.1.1 Build 36 | Use of Default Password (CWE-1393) | 8.3 | none (factory default) | pending |
| [project-import-code-injection](icpdas-ua-2200/02-project-import-code-injection) | ICP DAS UA-2200 1.5.6.5 | Code Injection (CWE-94) | 8.8 | none | pending |
| [default-telnet-credentials](flyingvoice-fwr7302/01-default-telnet-credentials) | Flyingvoice FWR7302 V3.20 | Insecure Default Configuration (CWE-1188) | 8.8 | none (factory default admin/admin) | pending |
| [vision-photo-delete-path-traversal](ubtech-yanshee/02-vision-photo-delete-path-traversal) | UBTECH Yanshee v2.9.0.53 | Path Traversal (CWE-22) | 8.1 | none | pending |
| [media-upload-arbitrary-file-write](ubtech-yanshee/03-media-upload-arbitrary-file-write) | UBTECH Yanshee v2.9.0.53 | Path Traversal (CWE-22) | 6.5 | none | pending |
| [music-playback-command-injection](ubtech-yanshee/04-music-playback-command-injection) | UBTECH Yanshee v2.9.0.53 | OS Command Injection (CWE-78) | 8.8 | none | pending |
| [loadidenserver-stack-buffer-overflow](ufactory-xarm-controller/02-loadidenserver-stack-buffer-overflow) | UFACTORY xArm Controller 2.8.2 | Stack-based Buffer Overflow (CWE-121) | 7.5 | none | pending |
| [ssh-default-credentials](d-robotics-rdk-s600/01-ssh-default-credentials) | D-Robotics RDK S600 V5.1.1 | Use of Default Credentials (CWE-1392) | 8.8 | none (factory default root/root) | pending |

Some advisories already assigned a CVE live in dedicated repositories:
- [D-Link-DCS-6501LH-cves](https://github.com/Zimo-666/D-Link-DCS-6501LH-cves) - DCS-6501LH camera (5 advisories)
- [E5350-cves](https://github.com/Zimo-666/E5350-cves) - Linksys E5350 (CVE-2026-121932 / CVE-2026-121933 and related)

## Notes

- The PoCs are crash-only / marker-only demonstrations; no weaponized
  exploits are published.
- CVE identifiers will be added to the titles and this index once assigned.
