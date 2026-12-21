# [CVE-TBD] UFACTORY xArm Controller 2.8.2 Stack Buffer Overflow

## VulDB Submission Fields

- Vendor: UFACTORY
- Product: xArm Controller (xarmcontroller-x86_64 runtime)
- Version or Commit: 2.8.2
- Vulnerability: Stack-based Buffer Overflow (CWE-121)
- Advisory / Exploit URL: https://github.com/Zimo-666/cves/tree/main/ufactory-xarm-controller/02-loadidenserver-stack-buffer-overflow
- Description:

```
An unauthenticated stack-based buffer overflow vulnerability was discovered in UFACTORY xArm controller runtime v2.8.2. The runtime package ships LoadIdenServer, the helper that the controller starts when a load-identification request is issued; the helper binds TCP port 9736 on all interfaces and accepts a CSV training data set from any client without authentication. After the client closes the connection, friction_identify() parses every line with std::getline and splits it on commas, storing each parsed double in four 840000-byte stack arrays with the index record_index*7 + (field_index-1) and no upper bound on the record count. A record only needs 23 comma-separated fields to reach the array closest to the frame metadata, so a client that sends 15002 lines of 29 fields overwrites the stack canary and the saved return address; the helper aborts with "stack smashing detected" (SIGABRT), and with slightly more data the saved return address becomes 0x0 and the process dies with SIGSEGV inside the regression code. Reproduction: start the identification service, connect to TCP 9736, send 15002 lines of 29 comma-separated values terminated by CR/LF, close the connection, and observe the abort. Every overflow value is parsed by strtod from attacker-supplied text, so the attacker chooses the 64-bit values that overwrite the saved state. No credentials or user interaction are needed beyond the identification service being started. Proposed CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H (7.5).
```

---

## Technical Disclosure

### Summary

The xArm controller runtime contains `LoadIdenServer`, a helper that performs the
numerical load identification (mass and centre-of-mass estimation) for the robot
arm. The controller starts it when a load-identification request is received and
the helper listens on TCP port 9736 on every interface. It accepts one client,
stores the received bytes verbatim in a CSV file, and then parses the file in
`friction_identify()`. The parser keeps the record counter unbounded and uses it
to index four fixed-size stack arrays, so a data set with enough records writes
past the arrays into the stack canary and the saved return address.

### Affected Product and Firmware

- Vendor: UFACTORY Inc.
- Product: xArm controller software package `xarmcontroller-x86_64`, used by the
  xArm 5, xArm 6, xArm 7 and Lite 6 robot controllers
- Version: v2.8.2 (`version.txt` contains `v2.8.2`; package
  `xarmcontroller-x86_64-2.8.2.tar.gz`)
- Package SHA-256:
  `f9071d308f8a649dc6df689fff391e25ddf2fef873666bb7261643fb78adf2f2`
- Vulnerable component: `LoadIdenServer`, x86-64 ELF executable, 1129640 bytes,
  SHA-256
  `fa0181a18cc9d8740cb89a6b9bdb05944f448fc2236425716971abcc7c6e7c8b`
- The sibling helper `LoadIdenServer_ftsensor` (SHA-256
  `9e7fde742090cce5861dd35f42231efbac329003cd1cc460954fc6f2cfbe1f7a`,
  shipped in the same package) has the same unbounded-record defect in
  `sensor_load_identify()`: the record index is used without a bound for the
  global `sensor_observe` array (25000 records x 7 doubles), and 25050 records
  produce a SIGSEGV. It is the same root cause and the same fix, so it is
  covered by this advisory rather than reported separately.
- Architecture: x86-64, dynamically linked against glibc, libstdc++ and
  libgfortran.so.3

### Vulnerability Details and Root Cause

`main()` at 0x405310 binds `INADDR_ANY:9736` (the sockaddr is filled at
0x4059D6: `sin_addr = 0`, `sin_port = htons(0x2608)`), accepts one connection,
writes the received bytes to `my_data.csv`, and calls
`friction_identify("my_data.csv", dof, tilt, ...)` at 0x405BF3. The helper then
returns a 40-byte result, writes it to the client and exits.

`friction_identify()` at 0x4076E0 reserves a 0x334F58-byte frame and contains
four stack arrays of 840000 bytes (105000 doubles):

```
rbp-0x334540   840000 bytes   written by field group 1 (fields 8-14 of a record)
rbp-0x267400   840000 bytes   written by field group 2 (fields 15-21)
rbp-0x19a2c0   840000 bytes   written by field group 3 (fields 22-28)
rbp-0xcd180    840000 bytes   written by field group 4 (fields 29-35)
```

The four arrays are contiguous: the array at `rbp-0xcd180` ends at `rbp-0x40`,
which is 8 bytes below the stack canary slot at `rbp-0x38`.

For every line returned by `std::getline`, the code resets a field counter and
splits the line on commas with `std::getline(..., ',')`. For each field it calls
`strtod()` and stores the result at

```
index = record_count * 7 + (field_index - 1)
```

without comparing `record_count` against the 105000-element capacity. The write
sites are, for example, `movsd [rbp + 8*rcx - 0x334540]` at 0x407EEF,
`[rbp + 8*rcx - 0x267400]` at 0x407ECF, `[rbp + 8*rcx - 0xcd180]` at 0x407EA8
and `[rbp + 8*rcx - 0x19a2c0]` at 0x407F1F. Record 15000 with field index 22
produces index 105000, which is the first slot past the array at `rbp-0xcd180`
(`rbp-0x40`), and field index 23 produces index 105001, the stack canary slot at
`rbp-0x38`; record 15001 reaches the saved frame pointer at index 105008
(`rbp`) and the saved return address at index 105009 (`rbp+0x8`).

Each overflowing element is produced by `strtod()` from the attacker's decimal
text, so an attacker can encode arbitrary 64-bit values (including NUL bytes)
into the overwritten slots.

### Vulnerable Component / Function / Call Chain

```
TCP 9736 -> main (0x405310)
         -> accept (0x405A97)
         -> recv loop (0x405B43) -> fwrite to my_data.csv (0x405B0E)
         -> friction_identify (0x4076E0)
            -> std::getline per record
            -> strtod per field
            -> movsd [rbp + 8*index - 0xcd180]  /  [rbp + 8*index - 0x19a2c0]
         -> __stack_chk_fail / corrupted return address
```

### Authentication Requirements and Attack Conditions

- The helper performs no authentication on the accepted connection; the first
  client that connects is served.
- The listener is bound to `INADDR_ANY`, so any host that can reach TCP 9736 can
  send the training data set.
- The helper is started by the controller when a load-identification request is
  issued (the controller builds `./LoadIdenServer <dof> <tilt> <mass>` and
  executes it). It exits after serving one client, so the attacker either
  triggers the identification request or connects while it is running.

### Proof of Concept and Reproduction

`poc.py` connects to port 9736, sends a data set of 15002 records with 29
comma-separated fields each (`1,1,...,1\r\n`), and closes the connection. The
parser fills the four arrays with 15001*7+28 > 105000 entries, overwrites the
canary and aborts.

```
python3 poc.py <controller-ip>
```

Expected result on the controller: the identification helper is killed by
SIGABRT and its log/console shows

```
Number of records read: 15001
*** stack smashing detected ***: <path>/LoadIdenServer terminated
```

Sending 15010 records instead of 15002 corrupts the saved return address: GDB
shows

```
Program received signal SIGSEGV, Segmentation fault.
#0  0x0000000000407047 in tau6_func(...)
#1  0x000000000046dbf4 in dlevmar_dif()
#2  0x0000000000408270 in friction_identify(...)
#3  0x0000000000000000 in ?? ()
```

Frame #3 is `0x0`, i.e. the return address of `friction_identify()` was replaced
by data from the CSV file.

Normal input for comparison: a short data set (for example one line with
35 values) is parsed and the identification result is returned without any
abort.

### Observed Results and Evidence

On an x86-64 Linux host running the vendor `LoadIdenServer` binary with the
vendor's data files (`version.txt` with `v2.8.2`, a
`loaded_dyn_params.yaml` model file and a `dynconfig_*.yaml`), the listener
appears as:

```
LISTEN 0 5 *:9736 users:(("LoadIdenServer",pid,...))
```

and the crash matrix is:

| records | fields | result |
|---|---|---|
| 15002 | 29 | SIGABRT, `*** stack smashing detected ***` |
| 15010 | 29 | SIGSEGV, backtrace frame #3 = 0x0 |
| 15050 | 29 | SIGSEGV |
| 15001 | 23 | SIGABRT, `*** stack smashing detected ***` |

### Security Impact

An unauthenticated network attacker can corrupt the stack of the load
identification helper with attacker-chosen 64-bit values and reliably crash it
(denial of service of the identification service), and can overwrite the saved
return address. The overflow is a stack write of arbitrary 64-bit values, so
with knowledge of the stack canary and of the process layout it can be used to
redirect control flow; the demonstrated impact is the deterministic abort and
the corrupted return address.

### CWE and CVSS Vector

- CWE-121: Stack-based Buffer Overflow
- CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H (7.5)

### Related CVEs / Novelty Analysis

- CVE-2020-10284 and CVE-2020-10285 are authentication-design issues in the
  xArm controller and xArm Studio for firmware v1.5.0 and earlier; they do not
  describe this helper, this parser or a memory-safety defect.
- A search of the NVD for `xArm`, `UFACTORY`, `LoadIdenServer` and
  `UserProgramServer` (December 2026) returns no entry that describes the load
  identification helper or TCP port 9736.
- No GitHub Security Advisory mentions `LoadIdenServer`.

The defect has an independent root cause (missing bound on the record count in
the CSV parser) and an independent fix (validate the number of records before
indexing the arrays), so it is not a variant of the known authentication
findings.

### Suggested Remediation

- Bound the record count to the capacity of the arrays (105000 elements) and
  reject larger data sets before storing anything.
- Validate that each record has exactly the expected number of fields and reject
  malformed lines.
- Read the training data with a length-limited parser instead of accumulating an
  unbounded number of records.
- Require a local privileged channel or authentication for the identification
  service and bind it to loopback, because the controller is the only legitimate
  client.

### Disclosure Status

Reported to the vendor through the coordinated disclosure process; CVE ID requested (`CVE-TBD`). This directory is the public advisory.
