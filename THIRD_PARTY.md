# Source and third-party notes

The `runtime/l8keychain.m` and `runtime/xra1n_coreauth.m` sources were copied from the user's local `XRa1n/xr-runtime-fixes` workspace. The camera and poster sources were copied from the user's local `XR-iOS26/work/tccd-debug` workspace. This repository does not include those workspaces or any firmware binary.
The `src/xr26_inspector/runtime/` files are byte-identical package-data copies of the top-level `runtime/` sources for wheel installation.

The local XRa1n documentation credits [Liter8](https://github.com/Xplo8E/Liter8) as the basis for several XR runtime fixes. Liter8 publishes an [MIT license](https://github.com/Xplo8E/Liter8/blob/main/LICENSE). Its upstream contributors retain their notices and rights. Before publishing copied code, the repository owner should verify attribution against the original source history.

`runtime/AppleKeyStore.tbd` is a hand-written text stub naming two imported symbols and an install name. It contains no Apple binary code.

The read-only `apfs_container.py` and `apfs_role.py` modules use published APFS structure fields described by [Apple's file-system documentation](https://developer.apple.com/documentation/Foundation/about-apple-file-system) and the [Apple File System Reference](https://developer.apple.com/support/apple-file-system/apple-file-system-reference.pdf). They are independently implemented in this repository and tested against a local official iPad OS image and saved XR superblocks. The separate Refract checkout used in old experiments is not bundled.

`device/xr26_roleblock.c` and its entitlement plist were migrated from the user's local XR research workspace and revised to add a per-block SHA-256 guard and remove a test-device-only address. The `src/xr26_inspector/device/` copies are byte-identical package data for wheel installs. No compiled helper is distributed in Git.
`src/xr26_inspector/device/xr26_maintenance_init.c` and its entitlement plist were migrated from the user's local XR diagnostic research source. They initialize the generic USB mux and launch Dropbear in the maintenance ramdisk. The service is compiled and signed locally; no device-bound binary is distributed.
`overlays/mount_single.c` was migrated from the user's local XR26 research workspace. `src/xr26_inspector/overlays/` contains an identical package-data copy. The `usermanagerd` compatibility change is a source-level, single-instruction patch applied to an original extracted from the user-selected official iPhone 11 IPSW. Neither compiled binary is distributed in Git.

`src/xr26_inspector/display_transplant.py` contains the source-level Mach-O fileset relocation algorithm migrated from the user's reviewed XR research source. It operates on kernels extracted from the selected IPSWs and does not contain Apple kernel bytes. The small `vendor/ssh-minimal.tar.gz` payload contains only arm64 Dropbear/Dropbearkey binaries and a generic host key, reduced from the MIT-licensed ICH/SSHRD payload. Its hash and provenance are recorded in `vendor/SSH_PAYLOAD_NOTICE.md`; it contains no Apple system utility, firmware, ticket, private key or device identifier.

The optional `fetch-ticket` command invokes the bundled or a user-provided `tsschecker` executable and Apple's TSS endpoint. No device IM4M, SHSH response, private key or local ticket cache is included in the repository. The ICH A12 Ramdisk checkout was consulted as a build and ticket-input reference; its bundled device-bound files were not copied.

## Bundled host executables

`bin/host/macos/ipsw_3.1.761_universal.tar.gz` is the unmodified [blacktop/ipsw v3.1.761 macOS universal release](https://github.com/blacktop/ipsw/releases/tag/v3.1.761), licensed under MIT. Its SHA-256 is `9ed8f1bd1325eb5f375a8912253db2eb650b91267482822713700979623168d7`, matching the release checksum. The extracted executable is checked against SHA-256 `c31090a5189967cbe2643410b23ea52b4f44343716fb582a15d535ad102a8940` before use.

`bin/host/macos/{x86_64,arm64}/img4` are generic img4lib binaries from the [Legacy iOS Kit](https://github.com/LukeZGD/Legacy-iOS-Kit) toolchain. They are kept as independent executables with the distributor's GPL-3.0 text in `bin/licenses/Legacy-iOS-Kit-GPL-3.0.txt`. The img4lib source is credited to [xerub](https://github.com/xerub/img4lib). The x86_64 and arm64 SHA-256 values are `d41163e119470518f3204d75ee941ee51148c55bf1e6ed222b7e68e0461d2378` and `140bb356f0dc03889e48fb8a1422de4e47d64484e2a78d0c6662ef6a19998512`.

`bin/host/macos/tsschecker` is a generic universal binary from the surrealra1n toolchain; upstream [1Conan/tsschecker](https://github.com/1Conan/tsschecker) is LGPL-3.0. The license text is in `bin/licenses/tsschecker-LGPL-3.0.txt`. The binary SHA-256 is `f521bd6dee66365806d8bf65603a3f613e40f26b9129bf72c0702d1960fa238e`.

The [usbliter8 remote app](https://github.com/marksvia/usbliter8Remote) uses PolyForm Noncommercial licensing. Its `usbliter8ctl` binary is not redistributed here; the CLI detects a separately installed app or accepts `--loader`. No device-bound files from that app are included.
