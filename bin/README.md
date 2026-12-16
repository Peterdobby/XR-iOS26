# Bundled macOS host tools

The repository includes generic host tools for the local build. Run `./xr26.sh env` to see the paths selected by the CLI.

| Entry point | Contents | Platform |
| --- | --- | --- |
| `bin/ipsw` | Pinned blacktop/ipsw v3.1.761 release archive, unpacked to `~/Library/Caches/xr26-inspector` on first use | macOS x86_64 and arm64 |
| `bin/img4` | img4lib command from Legacy iOS Kit | macOS x86_64 and arm64 |
| `bin/tsschecker` | tsschecker from the surrealra1n toolchain | macOS x86_64 and arm64 |

`bin/ipsw` verifies the SHA-256 of both the archive and the extracted executable before running it. The other wrappers select the correct executable from `bin/host/macos`.

`usbliter8ctl` is supplied by the separately installed usbliter8 remote app. The CLI finds it in `/Applications`, `~/Applications`, or `~/Desktop`. `irecovery`, `iproxy`, `ldid`, Xcode, and standard macOS tools remain system dependencies.

These binaries are independent of any iPhone and contain no Apple IPSW data, device ticket, ECID, SSH private key, or hardware calibration data. Licenses and source links are in [THIRD_PARTY.md](../THIRD_PARTY.md) and `bin/licenses/`.
