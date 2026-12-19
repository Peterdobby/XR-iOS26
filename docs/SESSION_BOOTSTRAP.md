# First user-session bootstrap experiment

The normal CLI installation creates an unencrypted XR26-Data volume from the
selected official iPhone 11 OS image. That image contains a sparse
`/private/var` skeleton. It does not contain a device's `persona.kb` or
`usersession.kb`.

The December 19 live XR test showed that seeding only the skeleton left
`usermanagerd` repeatedly aborting because the persona manifest was absent.
The V49 historical device repair had created the generic `keybags`,
`PersonaVolumes`, `Users`, `db/UserManagement` and
`Logs/CrashReporter` directories. Repeating that directory repair on the
fresh XR, then booting, caused Apple user-session initialization to generate
`persona.kb` and `usersession.kb` with UID 501. No archived keybag or
device-specific account was copied.

`data_prepare.prepare` now creates these directories before marking a new
XR26-Data seed complete. It also reconciles them when a complete Data marker
is reused. `data_prepare.repair_existing_layout` applies the same targeted
repair to an already-created Data volume and accepts the two reviewed
temporary/final role layouts. Both paths check existing path components for
symlinks and use `mtree` to set directory metadata. They set
`mobile/tmp` to UID/GID 501 and mode 1777.

The repository also contains source-based tools for the reviewed one-time
bootstrapping experiment:

- `init_data_protection_build.py` rebuilds and signs the reviewed
  SEP-less helper from repository C source. Its deploy module retains and
  verifies the original `init_data_protection -> seputil` link and can
  restore it.
- `bootstrap_mount_build.py` rebuilds the temporary phase-2 mount wrapper
  from repository C source. Its deploy module backs up and restores the
  normal wrapper.
- `role_reverse.py` and the V2 `xr26_roleblock` helper can temporarily
  restore the native Data role to 0x40 and set XR26-Data to 0x20. Every raw
  block write requires a matching live hash, a local original-block backup,
  and a post-write readback.

Those low-level tools are experimental interfaces, not a new automatic
`flash` path. The live trial used an isolated boot candidate built from the
three selected IPSWs and local sources. It reached `UMD_INIT` and generated
the UID 501 session after the directory repair. The temporary executables
and migration marker were subsequently restored. The latest APFS checkpoint
showed native encrypted Data at role 0 and unencrypted XR26-Data at role
0x40, so the final role planner performed no additional write.

A fresh-ticket normal disk boot then enumerated as iPhone11,8 on USB.
`ideviceinfo -s` reported iOS 26.0.1 (`23A355`), and disk SSH worked.
SpringBoard still exited repeatedly with `SIGTRAP`, so this is not a
validated usable desktop. The historical V53/V58 desktop observations refer
to an earlier installed Data state and its additional userland repairs.

The Git repository contains only source and tests. Tickets, signed firmware,
the generated keybags, private device logs and local boot candidates remain
outside the checkout.
