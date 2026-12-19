# Normal USB SSH helper transfer

The normal XR26 system volume is read-only after boot. `make-custom` now builds
`xr26_receive` from `device/xr26_receive.c` as an ad hoc signed arm64e program,
adds its CDHash to the disk TrustCache, and stages it at
`/usr/local/bin/xr26_receive` while the system volume is writable in the
maintenance environment. The repository contains source, not a receiver binary.

The receiver writes only `xr26_` basenames in the Data-backed directory
`/private/var/root/xr26_tools`. It creates that directory with mode `0700`,
checks each parent without following symlinks, and refuses an unsafe target.
Files are streamed from stdin into an exclusive staging file, hashed, synced,
set to mode `0755`, renamed atomically, and hashed again from the final path.
When replacing an existing helper, the caller must supply its known old SHA-256;
the receiver keeps a verified hard-link backup named `NAME.xr26-prev`.

Host-side Python API, after the receiver and matching disk TrustCache have been
installed and the device has booted with that TrustCache:

```python
from pathlib import Path
from xr26_inspector.system_deploy import USBRemote

with USBRemote(Path("/path/to/control_ssh_rsa"), udid="TARGET-USB-UDID") as xr:
    result = xr.write_verified(Path("/path/to/signed/xr26_probe"), "xr26_probe")
    print(result)
```

For a replacement, pass `expected_old_sha256="..."`. The host streams the
file over USB SSH without `cat`, `scp`, or `chmod` on the device. It accepts
success only when the receiver reports a matching final readback hash.

This transfer method has been tested with a native filesystem fixture and the
macOS arm64e source build. Actual execution on an iPhone XR must be confirmed
on the target device. The receiver does not add a transferred helper to the
TrustCache; a signed helper's CDHash must already be present in the disk boot
TrustCache before iOS will execute it.
