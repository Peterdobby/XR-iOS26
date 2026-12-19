# Read-only unified-log export (source candidate)

`xr26_log_export` is a small arm64e executable built from
[`device/xr26_log_export.c`](../device/xr26_log_export.c). It reads regular files
only below `/private/var/db/diagnostics` and `/private/var/db/uuidtext`, skips
symbolic links, and writes a framed binary stream to stdout. It accepts no
path arguments and writes nothing on the device.

Build a local signed candidate:

```sh
PYTHONPATH=src python3 -c 'from pathlib import Path; from xr26_inspector.log_export_build import build; print(build(Path("/path/to/local-output")))'
```

The result includes the code-signing CDHash. Device installation and
TrustCache inclusion are separate reviewed steps; this candidate is not
automatically installed by the CLI.

After the executable is trusted and present at
`/usr/local/bin/xr26_log_export` on the intended device, a Python caller with
an existing USB SSH route can use:

```python
from pathlib import Path
from xr26_inspector.log_export_collect import collect_via_ssh

result = collect_via_ssh(
    ["ssh", "-F", "/dev/null", "-T", "-p", "2223", "root@127.0.0.1"],
    Path("/path/to/new-capture.logarchive"),
)
```

Supply the correct SSH identity and transport options for that route. The
receiver verifies every record length, path, file count, total byte count,
and clean EOF before it renames the temporary archive into place. It rejects
an existing destination. The resulting archive can be queried on macOS with
`log show --archive /path/to/new-capture.logarchive`.

The exporter has not yet been run on a device. A local build and synthetic
protocol tests do not establish that a particular boot TrustCache trusts it
or that the device has readable diagnostic files.
