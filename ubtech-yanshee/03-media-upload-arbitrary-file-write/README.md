# [CVE-TBD] UBTECH Yanshee v2.9.0.53 Arbitrary File Write as Root

## VulDB Submission Fields

- Vendor: UBTECH
- Product: Yanshee
- Version or Commit: v2.9.0.53 (yanshee_ota_v2.9.0.53_e5b4983f24d1efab22a20a4493afdcbd.tar.gz)
- Vulnerability: Path Traversal (CWE-22)
- Advisory / Exploit URL: https://github.com/Zimo-666/cves/tree/main/ubtech-yanshee/03-media-upload-arbitrary-file-write
- Description:

```
An arbitrary file write vulnerability was discovered in UBTECH Yanshee firmware v2.9.0.53. The unauthenticated apollo REST service on TCP port 9090 accepts music uploads through POST /v1/media/music. post_media_music() in /opt/yanshee/lib/python2.7/dist-packages/apollo/controllers/media_controller.py contains a commented-out call to werkzeug secure_filename() and saves the upload with full_name = os.path.join(rospy.get_param('/apollo/path_music'), file.filename) followed by file.save(full_name). Because os.path.join() returns the second argument unchanged when it is absolute, and because ../ sequences are not filtered, a filename such as /tmp/yanshee_f3_proof.mp3 or ../../../../tmp/yanshee_f3_proof.mp3 writes attacker-controlled bytes to any path on the filesystem; only the extension is validated, against the set {mp3, wav}. The apollo node runs as root, so the file is created with root ownership and mode 0644. The identical defect exists in post_visions_photo_samples() (POST /v1/visions/photosamples, extensions jpg and png), which also joins the raw filename onto /tmp/photo. Reproduction: create a seed.jpg on the target, send the raw multipart request in poc-request.txt with filename /tmp/yanshee_f3_proof.mp3 and body YANSHEE-F3-ARBITRARY-WRITE, and the service answers HTTP 200 {"code":0,"msg":"success"} while /tmp/yanshee_f3_proof.mp3 appears with the supplied content outside the music directory. An unauthenticated attacker on the same LAN can create or overwrite any file the robot can write, as root. Proposed CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:N (6.5).
```

---

## Technical Disclosure

### Summary

The music-upload handler writes a client-supplied filename into a target
directory without sanitising it. `werkzeug.utils.secure_filename()` is imported
and its call is commented out, and the raw multipart filename is passed to
`os.path.join()` and then to `file.save()`. An absolute filename discards the
base directory, and `../` sequences escape it, so the request writes
attacker-controlled content to arbitrary paths with the privileges of the
apollo service (root). The extension filter accepts only `.mp3` and `.wav`.

### Affected Product and Firmware

- Vendor: UBTECH Robotics
- Product: Yanshee humanoid educational robot (Raspberry Pi Compute Module 3)
- Firmware: v2.9.0.53, published as the NOOBS-style recovery/OTA package
  `yanshee_ota_v2.9.0.53_e5b4983f24d1efab22a20a4493afdcbd.tar.gz`
- Package SHA-256: `16c5cce6c3f10abf8bcd9c045f57b6dfdb1d930a63d264b59a8d8001738298c6`
- Root filesystem: Raspbian Stretch (kernel 4.14), 32-bit ARM (armv7l)
- Vulnerable component: `/opt/yanshee/lib/python2.7/dist-packages/apollo/controllers/media_controller.py`,
  function `post_media_music()`; the same pattern is present in
  `visions_controller.post_visions_photo_samples()`
- Service: apollo REST service on TCP 9090, basePath `/v1`, no authentication

### Vulnerability Details and Root Cause

```python
from werkzeug.utils import secure_filename
...
def post_media_music(file):
    file_dir = rospy.get_param("/apollo/path_music")      # /home/pi/Documents/music/
    ...
    if file:
        if file_check(file.filename, set(['mp3'])) or file_check(file.filename, set(['wav'])):
            #name = secure_filename(file.filename)
            full_name = os.path.join(file_dir, file.filename)
            file.save(full_name)
```

`/apollo/path_music` is `/home/pi/Documents/music/`, set by
`/opt/yanshee/share/apollo/launch/apollo.launch`.

Three properties combine into the defect:

1. `secure_filename()` is imported but its use is commented out, so the raw
   `Content-Disposition` filename is kept.
2. `os.path.join(base, name)` returns `name` unchanged when `name` is absolute,
   so `filename="/tmp/yanshee_f3_proof.mp3"` writes outside the music directory.
3. Relative traversal (`../../../../tmp/...`) is equally accepted; there is no
   `realpath` prefix check.

`file_check()` only tests the text after the last dot, so the write is limited
to names ending in `.mp3`, `.wav`, `.jpg` or `.png` depending on the endpoint.
The apollo node is started as root by `/etc/init.d/ubtedu-ros`, and
`/etc/sudoers.d/010_pi-nopasswd` additionally grants passwordless sudo, so the
created file is owned by root. A NUL byte cannot be used to drop the suffix:
CPython 2.7 raises `TypeError: file() argument 1 must be encoded string without
null bytes` for such a name, which was confirmed on the target.

### Vulnerable Component / Function / Call Chain

```
POST /v1/media/music   (multipart/form-data, field "file")
  -> apollo.controllers.media_controller.post_media_music(file)
     -> file_check(file.filename, set(['mp3'])/set(['wav']))   # extension only
     -> full_name = os.path.join("/home/pi/Documents/music/", file.filename)
     -> file.save(full_name)                                   # sink

POST /v1/visions/photosamples   (same root cause, extensions jpg/png)
  -> post_visions_photo_samples(file)
     -> full_name = os.path.join("/tmp/photo", file.filename)
     -> file.save(full_name)
```

### Authentication Requirements and Attack Conditions

- Authentication: none.
- Access: any host that can reach TCP 9090 on the robot.
- User interaction: none.
- The request must carry a multipart body with a non-empty file part whose
  filename ends in the extension accepted by the endpoint.

### Proof of Concept and Reproduction

`poc-request.txt` contains the raw HTTP request (multipart body, 176 bytes).
Send it to the target (replace `<host>`), for example with `nc`:

```
nc <host> 9090 < poc-request.txt
```

The request writes `/tmp/yanshee_f3_proof.mp3` with the body
`YANSHEE-F3-ARBITRARY-WRITE`.

Normal-input control: sending the same body with `filename="song.mp3"` answers
identically and creates `/home/pi/Documents/music/song.mp3`, i.e. inside the
intended directory, confirming that the filename alone decides the destination.

### Observed Results and Evidence

```
HTTP/1.1 200 OK
Content-Type: application/json

{
  "code": 0,
  "data": "{}",
  "msg": "success"
}
```

`/tmp/yanshee_f3_proof.mp3` then exists outside the music directory with the
exact uploaded bytes:

```
-rw-r--r-- 1 root root 25 /tmp/yanshee_f3_proof.mp3
YANSHEE-F3-ARBITRARY-WRITE
```

The same request with `filename="song.mp3"` created
`/home/pi/Documents/music/song.mp3` instead.

### Security Impact

An unauthenticated attacker on the same LAN creates or overwrites arbitrary
files writable by root, with attacker-controlled content. The suffix restriction
to audio and image extensions limits direct code execution, but the primitive
allows overwriting existing audio/image assets used by the robot, planting files
in root-owned directories, and destroying data through truncation of any file
whose name ends in an accepted extension. The same defect on the photo-sample
endpoint additionally removes the written file immediately after the call, so
the persistent primitive is the music endpoint.

### CWE and CVSS Vector

- CWE-22: Improper Limitation of a Pathname to a Restricted Directory
  ('Path Traversal')
- CVSS 3.1: `AV:A/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:N` (6.5)

### Related CVEs / Novelty Analysis

NVD CVE API searches for `Yanshee`, `UBTECH`, `Ubtech Robotics` and
`yanshee robot` returned no entries; no advisory or public report describing the
Yanshee upload handlers was found through GitHub or general web search. The
defect is a distinct root cause from the command injection in `post_motions()`
and from the deletion traversal in `delete_vision_photo()` (different endpoint,
different sink, different fix); it is reported once here and the identical
photo-sample sink is documented in the same submission rather than counted
separately.

### Suggested Remediation

- Restore the `secure_filename()` call and reject any name that changes under
  it, as the sibling handlers intended.
- After joining, resolve with `os.path.realpath()` and reject the request unless
  the result is inside the target directory.
- Reject absolute paths and any `/`, `..` or NUL byte in the filename.
- Run the apollo service as an unprivileged user.

### Disclosure Status

Reported to the vendor through the coordinated disclosure process; CVE ID requested (`CVE-TBD`). This directory is the public advisory.
