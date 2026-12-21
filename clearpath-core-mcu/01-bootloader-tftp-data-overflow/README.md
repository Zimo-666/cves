# [CVE-TBD] Clearpath Core MCU 3.0.5 Unauthenticated Out-of-Bounds Write in the Ethernet Bootloader TFTP Handler

## VulDB Submission Fields

- Vendor: Clearpath Robotics
- Product: Core MCU (core_firmware)
- Version or Commit: 3.0.5 (ros-jazzy-clearpath-firmware_3.0.5-0noble_amd64.deb, core_firmware.bin / core_revA_firmware.bin)
- Vulnerability: Out-of-bounds Write (CWE-787)
- Advisory / Exploit URL: https://github.com/Zimo-666/cves/tree/main/clearpath-core-mcu/01-bootloader-tftp-data-overflow
- Description:

```
A pre-authentication out-of-bounds write vulnerability was discovered in the Clearpath Robotics Core MCU firmware version 3.0.5, in the Ethernet bootloader region (0x08000000-0x0800FFFF) of core_firmware.bin and core_revA_firmware.bin. The bootloader runs a TFTP server on UDP port 69 and installs a DATA callback (sub_80016E0) that copies pbuf->len - 4 bytes from the received datagram into the fixed 512-byte .bss buffer at 0x20000478 without comparing the received length with the buffer size; the only precondition is pbuf->tot_len == pbuf->len, which holds for any datagram that fits in one 1024-byte PBUF_POOL element, i.e. up to 982 bytes of UDP payload. The buffer is immediately followed in .bss by the flash write pointer at 0x20000680 and by struct netif at 0x2000069C, so a 608-byte DATA frame overwrites both: the same function then programs flash at the attacker-chosen address taken from the corrupted pointer, and the DATA acknowledgement is transmitted through ethernet_output() (sub_8003BC4), whose tail call ldr r3,[netif+0x18]; bx r3 jumps to an attacker-supplied address inside the overflow bytes, executing Thumb code at 0x20000578 in SRAM. The TFTP path performs no authentication, no filename validation and no source-address filtering, and the bootloader verifies uploaded images with a CRC only, not a signature. Reproduction: send a TFTP WRQ for "firmware" to UDP port 69 of a Core MCU that is in its Ethernet bootloader, then send DATA block 1 with a 608-byte payload in which copy offset 520 (0x208) holds the desired flash destination and copy offset 548 (0x224) holds struct netif with linkoutput pointing at the Thumb stub placed at copy offset 256; the bootloader programs flash at that destination instead of 0x08010000 and stops answering after the hijacked ACK (the application image is erased by the WRQ, as in a normal firmware update). Proposed CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:H (8.1).
```

## Technical Disclosure

### Summary

The Clearpath Core MCU is the Ethernet-connected STM32 microcontroller that implements the
robot's power, stop, lighting, display and Proton protocol services. Its firmware image
contains a resident Ethernet bootloader at `0x08000000-0x0800FFFF` that is used by the
vendor's own flashing tool (`clearpath_firmware/ethernet_flash.py`): the tool sends the
4-byte command `BOOT` to UDP port 11414, the running application resets into the
bootloader, and the bootloader then accepts a firmware image over TFTP (UDP port 69,
filename `firmware`).

The TFTP DATA callback of that bootloader copies the received datagram payload into a
fixed 512-byte static buffer and uses the *received* length as the copy size. A datagram
larger than 516 bytes therefore overflows the buffer into the adjacent bootloader globals,
including the flash write pointer and the lwIP `struct netif`. Both consequences are
directly exploitable and were demonstrated by executing the shipped bootloader code under
emulation.

### Affected Product and Firmware

| Item | Value |
|---|---|
| Vendor | Clearpath Robotics (Rockwell Automation) |
| Product | Core MCU firmware (`core_firmware.bin`, `core_revA_firmware.bin`) |
| Firmware version | 3.0.5 |
| Distribution | `ros-jazzy-clearpath-firmware_3.0.5-0noble_amd64.deb`, members `./opt/ros/jazzy/share/clearpath_firmware/bin/core_firmware.bin` and `core_revA_firmware.bin` |
| Download | https://packages.clearpathrobotics.com/stable/ubuntu/pool/main/r/ros-jazzy-clearpath-firmware/ros-jazzy-clearpath-firmware_3.0.5-0noble_amd64.deb |
| SHA-256 (core_firmware.bin) | `06ee3785679b7132e39a8c2cdef10ca046be0fbe99a827ed442ad4f8962408d7` |
| SHA-256 (core_revA_firmware.bin) | `fb163ea8a71e895d22d7c59557828537111dd1eca05ab7ec91a521c00eb038d9` |
| Image layout | bootloader `0x08000000-0x0800FFFF` (identical in both files); application header at `0x08010000`; application vectors at `0x08010200`, initial SP `0x20030000` |
| CPU | ARM Cortex-M4-class (Thumb-2), 1 MB flash at `0x08000000`, 128 KB SRAM at `0x20000000` |
| Network | lwIP 2.x over the on-chip Ethernet MAC |
| Addresses | MCU `192.168.131.2`, robot computer `192.168.131.1`, mask `255.255.255.0` (hard-coded in the bootloader) |
| Services in bootloader | TFTP server, UDP/69 |

The bootloader is a separate binary region with its own lwIP copy
(`/builds/research/clearpath_firmware/ethernet_bootloader/...` build paths) and its own
network configuration; it is shared by the `core` and `core_revA` images (the first 64 KB of
both files are byte-identical).

### Vulnerability Details and Root Cause

The bootloader creates a UDP PCB on port 69 and installs `sub_80015E8` as its receive
callback (`0x08001854`):

```c
/* 0x08001854 */
pcb = udp_new();
udp_bind(pcb, IP_ADDR_ANY, 69);
udp_recv(pcb, sub_80015E8, NULL);
```

`sub_80015E8` implements the TFTP request handler. It checks only the opcode byte at
`payload[1]`; for opcode 2 (WRQ) it allocates a 552-byte session state, erases flash sectors
4-11 (`0x08010000-0x080FFFFF`), sets the global flash write pointer `0x20000680` to
`0x08010000`, installs `sub_80016E0` as the DATA callback on a new ephemeral-port PCB and
sends ACK block 0. The WRQ filename is never inspected.

The DATA callback `sub_80016E0` contains the defect:

```c
/* 0x080016E0 */
memset((void *)0x20000478, 0, 512);                 /* 512-byte static buffer     */
if (pbuf->tot_len != pbuf->len)                     /* only single-pbuf frames    */
    return;
if (pbuf->len > 4 &&
    ntohs(*(u16 *)(pbuf->payload + 2)) == state->block + 1) {
        /* (A) unbounded copy: length comes from the received datagram */
        pbuf_copy_partial(pbuf, (void *)0x20000478, pbuf->len - 4, 4);
        state->bytes += pbuf->len - 4;
        /* (B) program flash at the pointer that (A) may have overwritten */
        sub_8000D54(*(u32 *)0x20000680, (void *)0x20000478,
                    (pbuf->len - 4 + 3) / 4);
        *(u32 *)0x20000680 += 512;
        state->block = ntohs(*(u16 *)(pbuf->payload + 2));
}
/* (C) send ACK through the netif that (A) may have overwritten */
```

The buffer is followed in `.bss` by fixed globals of the same bootloader:

| Address | Content |
|---|---|
| `0x20000478-0x20000677` | 512-byte TFTP DATA buffer (copy destination) |
| `0x20000678` | total received bytes |
| `0x2000067C` | TFTP server PCB pointer |
| `0x20000680` | **flash write pointer** (copy offset `0x208`) |
| `0x20000684/688/68C` | gateway / netmask / local IP |
| `0x20000690/694/698` | copies of those addresses passed to `netif_add` |
| `0x2000069C` | **`struct netif`** (copy offset `0x224`) |

`struct netif` is populated by the bootloader's `ethernetif_init` (`0x08001C94`), which
stores `input` at `+0x10`, `output` (`etharp_output`, `0x08006A75`) at `+0x14`,
`linkoutput` (`low_level_output`, `0x080019B1`) at `+0x18`, the MTU at `+0x24`, the MAC
address at `+0x26` and `hwaddr_len` at `+0x2C`.

Two attacker effects follow from a single DATA frame:

1. **Arbitrary flash write.** `sub_8000D54` (`0x08000D54`) programs
   `ceil((len-4)/4)` words to the address in `0x20000680` and verifies each word. It
   validates only `addr <= 0x080FFFFB`, so the overflowed pointer redirects the write to
   any flash address in the 1 MB part, including sectors read by the bootloader itself,
   and advances by 512 bytes per block for as long as the attacker keeps sending DATA.
2. **Control-flow hijack.** The ACK is sent with
   `udp_sendto -> ip4_output_if -> netif->output -> ethernet_output`. `ethernet_output`
   (`0x08003BC4`) ends with a tail call through the function pointer that the overflow
   overwrote:

```
08003c12  ldr  r3, [r5, #0x18]     ; netif->linkoutput
08003c14  mov  r1, r4              ; pbuf
08003c16  mov  r0, r5              ; netif
08003c1c  bx   r3                  ; attacker-controlled branch
```

   The destination can be any address, including the overflow bytes themselves: SRAM is
   executable on this Cortex-M part and the 604 attacker bytes are at
   `0x20000478-0x200006D3`, so `linkoutput = 0x20000579` executes a Thumb stub placed at
   copy offset `0x100`.

A datagram stays in a single pbuf for `pbuf->len <= 982` bytes: this build's
`pbuf_alloc` (`0x08004338`) creates PBUF_POOL elements with a 1024-byte payload, and a
UDP datagram of `n` bytes occupies `n + 42` bytes of the Ethernet frame. 608 bytes
(650-byte frame) satisfies the handler's `tot_len == len` test and is large enough to
reach both overwrite targets.

### Vulnerable Component / Function / Call Chain

```
ethernetif_input
  -> udp_input
  -> udp_recv callback                      sub_80015E8   0x080015E8  (WRQ)
       -> flash erase sectors 4-11 (0x08010000-0x080FFFFF)
       -> udp_new/udp_bind(0)/udp_recv(sub_80016E0)
  -> udp_recv callback                      sub_80016E0   0x080016E0  (DATA, ephemeral port)
       -> pbuf_copy_partial                 sub_8004808   0x08004808
            destination 0x20000478, length pbuf->len - 4        <-- overflow
       -> flash program loop                sub_8000D54   0x08000D54
            destination *(u32 *)0x20000680                       <-- overwritten pointer
            HAL_FLASH_Program               sub_8002544   0x08002544
       -> udp_sendto (ACK)                  sub_8004E8C   0x08004E8C
            -> ip4_output_if -> netif->output = 0x08006A75 (etharp_output)
                 -> ethernet_output         sub_8003BC4   0x08003BC4
                      -> bx netif->linkoutput                    <-- hijacked branch
```

### Authentication Requirements and Attack Conditions

None. The bootloader has no authentication, no session token and no source-address filter
on UDP port 69; the only state required is the `state->block + 1` DATA block number, which
the WRQ acknowledgement returns. An attacker needs to be able to deliver two UDP datagrams
to the MCU: a WRQ to port 69 and a DATA frame to the ephemeral port used by the
bootloader for that transfer (both observable in the acknowledgement). This is the
position of any host on the robot's internal `192.168.131.0/24` control network, a
compromised or malicious ROS 2 node or container on the onboard computer, or any host
bridged or routed to that subnet when the MCU is in its bootloader.

The MCU is in the bootloader after a power-on without a valid application, after a `BOOT`
command on UDP port 11414, or after any firmware update begins; the attack itself can be
started with the same `BOOT` command, so the only precondition is network reachability plus
the ability to send a command that the vendor's own tool sends unauthenticated.

### Proof of Concept and Reproduction

`poc.py` builds and (with `--arm`) transmits the two datagrams. `poc-emulate.py` is a
self-contained Unicorn rehosting harness that executes the shipped bootloader code
(`sub_80016E0`, `sub_8004808`, `sub_8000D54`, `sub_8003BC4`) and reproduces the overflow,
the flash write redirection and the branch to the injected code without hardware.

```
# dry run: print the frames
python3 poc.py

# against a laboratory MCU in its Ethernet bootloader (erases the application image!)
python3 poc.py --arm --target 192.168.131.2 --flash-target 0x080E0000
```

Normal-input control: the same script with a 516-byte DATA payload writes 128 words to
`0x08010000-0x080101FC`, leaves `struct netif` intact and returns normally. The malicious
frame differs only in its length and in the bytes at copy offsets 520 and 548.

### Observed Results and Evidence

Rehosting the shipped bootloader (all numbers produced by `poc-emulate.py`):

| Case | Observed |
|---|---|
| control, 516-byte DATA | 128 words programmed at `0x08010000-0x080101FC`; `netif->linkoutput` unchanged (`0x080019B1`) |
| malicious, 608-byte DATA | 151 words programmed at **`0x080E0000`** (the address written into the overflow), not at `0x08010000`; `netif->linkoutput = 0x2001FF01` |
| malicious, 982-byte DATA (largest single-pbuf payload) | 245 words programmed at `0x080E0000` |
| ACK path | `ethernet_output` branches to `0x2001FF00` (attacker-chosen) |
| injected Thumb stub | executes at `0x20000578` and writes `0x00000042` to `0x2000F000` |

On a live device the same two datagrams make the bootloader program flash at the chosen
address and then branch into the overflow buffer while sending the DATA acknowledgement;
the observable effect without instrumentation is that the device stops answering and must
be recovered by re-flashing the vendor image through the same TFTP interface.

### Security Impact

* Arbitrary flash write inside the 1 MB part from an unauthenticated network peer,
  including the bootloader's own sectors (the write loop only rejects addresses above
  `0x080FFFFB`), i.e. persistent denial of service / bricking of the MCU.
* Control-flow hijack and execution of attacker-supplied Thumb code in the bootloader
  context, demonstrated end-to-end in rehosting.
* Because the bootloader validates images with a CRC only (hardware CRC unit at
  `0x40023000`, checked in `sub_8000C3C`), the flash-write primitive extends the normal
  update capability: the attacker can place code outside the application range and run it
  in the bootloader, and can overwrite any application offset while the update is in
  progress.
* The affected MCU controls the robot's stop circuit, power sequencing, lighting and the
  Proton link to the onboard computer; code execution on it removes those safety and
  control functions.

### CWE and CVSS Vector

* CWE-787: Out-of-bounds Write.
* `CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:H` (8.1) — adjacent network, no
  privileges, no user interaction, high integrity and availability impact. Confidentiality
  is not scored: the out-of-bounds read of RAM into flash is not directly observable by the
  attacker.

### Related CVEs / Novelty Analysis

* No CVE or public advisory exists for Clearpath Robotics firmware. NVD
  `keywordSearch=clearpath` returns five entries, all Unisys ClearPath MCP
  (CVE-2002-2179, CVE-2017-5872, CVE-2018-5762, CVE-2019-18386, CVE-2021-45445);
  `keywordSearch=clearpath robotics` and `keywordSearch=proton protocol` return zero.
* The vendor changelog for `ros-jazzy-clearpath-firmware` 3.0.5 contains no security fix
  for the TFTP server; the vendor documentation describes the Ethernet bootloader as a
  convenience feature ("does not need any preparation for flashing firmware").
* Within this product family, the previously reported issues cover different components:
  an application-level protobuf length check in the Dingo MCU application and
  unauthenticated SLCAN/BOOT command sockets of the R100 application. This is the first
  issue in the bootloader, a different binary region, transport and root cause.

### Suggested Remediation

* Bound the copy: `n = min(pbuf->len - 4, 512)` and reject any DATA frame whose TFTP
  payload is not a multiple of 512 or larger than 516 bytes.
* Keep the flash destination in the per-transfer session state instead of a global that a
  copy can reach, and validate it against the application range on every block.
* Add authentication and integrity protection to the firmware update path (signed image,
  authenticated TFTP session) instead of a CRC.

### Disclosure Status

Reported to the vendor through the coordinated disclosure process; CVE ID requested (`CVE-TBD`). This directory is the public advisory.
