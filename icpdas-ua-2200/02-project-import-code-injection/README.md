# [CVE-TBD] ICP DAS UA-2200 1.5.6.5 Unauthenticated Project Import Executes Attacker JavaScript in the Runtime (CWE-94)

## VulDB Submission Fields

- Vendor: ICP DAS
- Product: UA-2200
- Version or Commit: 1.5.6.5
- Vulnerability: Code Injection (CWE-94)
- Advisory / Exploit URL: https://github.com/Zimo-666/cves/tree/main/icpdas-ua-2200/02-project-import-code-injection
- Description:

```
An unauthenticated code injection vulnerability was discovered in ICP DAS UA-2200 firmware v1.5.6.5, and the same defect is present in v1.5.8.7 Beta. Two unauthenticated endpoints compose the chain: the Socket.IO stream handler UploadFile writes any uploaded archive to /app/Web/Temporary/<basename> without validating its type, size or origin, and the CGI handler UpdateProjectFile then runs "tar -x -f *.tar" in that directory as root, deletes /app/runtime/project/* and copies the attacker-supplied project/ tree into /app/runtime and File/* into /app/Web/public/File/. Because the industrial runtime loads ./project/rule.js and executes it in its embedded JavaScript engine at start-up, the attacker's rule.js then runs inside the root runtime process. Reproduction: connect to Socket.IO without any credentials, emit UploadFile with a tar containing project/rule.js and File/ComPortInterfaceSetting.json, then GET /CGI?RestApi=UpdateProjectFile&ParameterArray= which returns true and places the file at /app/runtime/project/rule.js, and start the runtime; its log then contains the string printed by the attacker script. The import also wipes and replaces the entire runtime project, including driver configuration, OPC UA configuration and the OPC UA credentials file, which is a destructive side effect. Proposed CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H (8.8).
```

---

## Technical Disclosure

### Summary

The UA-2200 web application exposes a Socket.IO file upload that writes into a staging directory, and a
CGI handler that imports whatever is in that staging directory into the running industrial runtime.
Neither of them requires authentication, and the import path ends in `rule.js`, a file that the runtime
executes with its embedded JavaScript engine.

Upload sink (`/app/Web/app.js:126`):

```js
ss(socket).on('UploadFile', function (stream, data) {
  const filename = path.basename(data.name);
  const filepath = path.join('/app/Web/Temporary/', filename);
  const ws = fs.createWriteStream(filepath, { flags: 'w', highWaterMark: 512 * 1024 });
  ...
});
```

Import sink (`/app/Web/Server/ArmAngstromInstructionSet.js:2959`):

```js
ArmAngstromInstructionSet.prototype._UpdateProjectFile_ = function (Parameter) {
  var Return = false;
  try {
    execSync("cd /app/Web/Temporary; tar -x -f *.tar");
    ArmAngstromInstructionSet.prototype._ComPortUpdate_();
    execSync("rm -rf /app/runtime/project/*");
    execSync("cp -rf /app/Web/Temporary/project /app/runtime");
    ...
    execSync("cp -rf /app/Web/Temporary/File/* /app/Web/public/File/.");
    ...
```

Runtime side: `librule.so` opens `./project/rule.js` at start-up (relative to the runtime working
directory `/app/runtime`) and hands it to the embedded Duktape engine. The engine exposes
`getVariableValue`, `getVariableValueEx`, `writeVariableValue`, `log`, `console`, `httpRequest`,
`sendEmail` and `sleep` to the script.

### Affected Product and Firmware

- Vendor: ICP DAS
- Product: UA-2200 (UA Series IIoT Communication Server; the same application package is published for UA-5200 / UA-7200)
- Firmware: **1.5.6.5**, released 2026-06-30, SHA-256 `6dd62463e43994a9f83a224f5949239c16615465fe7de302c14c4cefc04cca35`
- Also present in **1.5.8.7 Beta**, SHA-256 `2eca8490b74b55c5de0de0d81a3d2d1c8dc085ac1640f09e3fe38f811131ed4e`
- Components:
  - `/app/Web/app.js` (55,435 bytes, SHA-256 `7ff1fdfcb81dab6bdc7d674825f4e30b9a185171aa692742871727c736d6e28b`)
  - `/app/Web/Server/ArmAngstromInstructionSet.js` (186,485 bytes, SHA-256 `16b0b2e94328ca2e8c7d3805df30513042b3b364c2ca588234a46669a363fe6e`)
  - `/app/runtime/MainProgram` + `/app/runtime/lib/librule.so`
- Service units: `Nodejs.service` (web, runs as root) and `OPC-5231-Runtime.service` (`/app/runtime/MainProgram`)
- Status: 1.5.6.5 is the current official firmware on the vendor download page at the time of research; 1.5.8.7 is published as Beta

### Vulnerability Details and Root Cause

- Type: Code Injection (**CWE-94**), reached through a missing authentication check (**CWE-306**) and an
  unrestricted file upload (**CWE-434**)
- Root causes:
  1. The Socket.IO channel has no handshake authentication, so any client can bind and emit `UploadFile`.
  2. `UploadFile` applies only `path.basename()` to the client-supplied name and writes the stream to a
     fixed staging directory; there is no extension whitelist, size limit or content check.
  3. `UpdateProjectFile` requires no authentication and no parameter, and it treats the staging directory
     as trusted input: it extracts every `*.tar` found there, then `rm -rf`s the live runtime project and
     copies the archive contents over it.
  4. The runtime executes `./project/rule.js` from that same directory, so writing a file there is
     equivalent to injecting code into the runtime process.

### Vulnerable Component / Function / Call Chain

```
Socket.IO connection (no auth)
  -> 'UploadFile' stream handler in /app/Web/app.js:126
  -> fs.createWriteStream('/app/Web/Temporary/' + basename(name))

HTTP GET /CGI?RestApi=UpdateProjectFile&ParameterArray=   (no auth)
  -> ArmAngstromInstructionSet._UpdateProjectFile_
  -> execSync("cd /app/Web/Temporary; tar -x -f *.tar")
  -> execSync("rm -rf /app/runtime/project/*")
  -> execSync("cp -rf /app/Web/Temporary/project /app/runtime")
  -> /app/runtime/project/rule.js is now attacker controlled

runtime start
  -> librule.so opens ./project/rule.js
  -> Duktape executes the attacker script inside the root runtime process
```

### Authentication Requirements and Attack Conditions

- Authentication: **none** for either step
- Position: any host that can reach TCP 80 (or 8443 when HTTPS is enabled)
- Preconditions: the uploaded archive must also contain `File/ComPortInterfaceSetting.json`, because
  `_UpdateProjectFile_` calls `_ComPortUpdate_()`, which `JSON.parse`s that file and aborts the import
  when it is missing. The proof of concept includes it.
- The attacker script runs at the next runtime start (reboot, or the unauthenticated
  `StopMainSystem` / `StartMainSystem` handlers).

### Proof of Concept and Reproduction

`poc.sh` runs with the firmware's own Node.js from `/app/Web` so that the vendored
`socket.io-client` / `socket.io-stream` are used. It first downloads the current project through the
vendor's own backup route (`DownloadProjectFile` + `/DownloadFile/Project__.tar`), then builds an
archive that contains that same project **plus** `project/rule.js`, so the import replaces the live
project with an equivalent copy rather than destroying it.

```
[Step 0] Back up the live project (vendor route, unauthenticated).
GET /CGI?RestApi=DownloadProjectFile&ParameterArray=
GET /DownloadFile/Project__.tar

[Step 1] Upload the archive through the unauthenticated Socket.IO stream.
socket.emit('UploadFile', stream, { name: 'poc.tar' })
  -> UploadFile -> true

[Step 2] Trigger the import.
GET /CGI?RestApi=UpdateProjectFile&ParameterArray=
  -> true, and /app/runtime/project/rule.js now exists

[Step 3] Start the runtime and observe the marker written by the attacker script.

Expected on-device evidence:
  /app/runtime/project/rule.js                      (attacker file, root:root)
  runtime log contains "UA2200-RULE-EXEC-PROOF"
```

### Observed Results and Evidence

| Step | Result |
|---|---|
| unauthenticated `UploadFile` | `UploadFile -> true`, `/app/Web/Temporary/rule.tar` 4096 bytes |
| unauthenticated `UpdateProjectFile` | `true`, `/app/runtime/project/rule.js` 217 bytes owned by root |
| runtime start | OPC UA endpoints open normally and the log contains `UA2200-RULE-EXEC-PROOF` written by the planted script |
| poc.sh run end to end | backup 696,320 B, poc.tar 696,320 B, `UploadFile -> true`, `UpdateProjectFile -> true`, runtime log `UA2200-RULE-EXEC-PROOF` |
| archive without `File/ComPortInterfaceSetting.json` | import returns `false` (the JSON parse aborts it) |
| archive with `../` members or a symlink to `/etc` | GNU tar 1.34 refuses them (rc=2); no file is written outside the staging directory |

### Security Impact

An unauthenticated attacker obtains code execution inside the industrial runtime process, which runs as
root. The injected script has the runtime's own API at its disposal: it can read and write process
variables, issue outbound HTTP requests, send e-mail and write log entries. On a device with a
configured project that means control over the process values the gateway publishes to SCADA and cloud
platforms. Independently of the code execution, the import deletes and replaces the entire runtime
project - driver configuration, OPC UA configuration and `/app/runtime/project/plugin/server/opcua_credentials` -
so the same request is also a destructive integrity attack.

### CWE and CVSS Vector

- CWE-94: Improper Control of Generation of Code ('Code Injection')
- CWE-306: Missing Authentication for Critical Function
- CWE-434: Unrestricted Upload of File with Dangerous Type
- CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H - **8.8** (High)

### Related CVEs / Novelty Analysis

CVE-2026-84059 is an OS command injection in `/CGI?RestApi=SetHostname`. This issue is unrelated: it
uses the Socket.IO upload channel and the project import handler, and the executed artefact is a
JavaScript rule file evaluated by the runtime's own engine rather than a shell command. Compared with
the firmware-update upload path (`/UploadFirmwareFile` + `UpdateFirmwareFile`, which runs an installer
shell script in the web process), this chain uses a different upload event, a different import handler,
a different executed artefact and a different target process, so it is an independent vulnerability.

Searches performed on 2026-11-18: NVD API 2.0 for `ICP DAS`, `UA-2200`, `UA-5200`, `UA-7200`; GitHub
code search for `ArmAngstromInstructionSet` and `ICP DAS`; web searches for the model name combined with
project import, rule.js and unrestricted upload. No public report was found.

### Suggested Remediation

1. Authenticate the Socket.IO channel before binding any event, and authenticate `UpdateProjectFile`.
2. Validate uploads: extension whitelist, maximum size, and a signature or hash over the archive that is
   verified before extraction.
3. Do not let the import replace the whole runtime project; merge into a fresh directory and keep a
   roll-back copy.
4. Do not load `rule.js` from a writable directory, or verify its signature before the engine evaluates it.

### Disclosure Status

Reported to the vendor through the coordinated disclosure process; CVE ID requested (`CVE-TBD`). This directory is the public advisory.
