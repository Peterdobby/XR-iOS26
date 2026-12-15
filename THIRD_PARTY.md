# Source and third-party notes

The `runtime/l8keychain.m` and `runtime/xra1n_coreauth.m` sources were copied from the user's local `XRa1n/xr-runtime-fixes` workspace. The camera and poster sources were copied from the user's local `XR-iOS26/work/tccd-debug` workspace. This repository does not include those workspaces or any firmware binary.
The `src/xr26_inspector/runtime/` files are byte-identical package-data copies of the top-level `runtime/` sources for wheel installation.

The local XRa1n documentation credits [Liter8](https://github.com/Xplo8E/Liter8) as the basis for several XR runtime fixes. Liter8 publishes an [MIT license](https://github.com/Xplo8E/Liter8/blob/main/LICENSE). Its upstream contributors retain their notices and rights. Before publishing copied code, the repository owner should verify attribution against the original source history.

`runtime/AppleKeyStore.tbd` is a hand-written text stub naming two imported symbols and an install name. It contains no Apple binary code.

The read-only `apfs_container.py` and `apfs_role.py` modules use published APFS structure fields described by [Apple's file-system documentation](https://developer.apple.com/documentation/Foundation/about-apple-file-system) and the [Apple File System Reference](https://developer.apple.com/support/apple-file-system/apple-file-system-reference.pdf). They are independently implemented in this repository and tested against a local official iPad OS image and saved XR superblocks. The separate Refract checkout used in old experiments is not bundled.

`device/xr26_roleblock.c` and its entitlement plist were migrated from the user's local XR research workspace and revised to add a per-block SHA-256 guard and remove a test-device-only address. The `src/xr26_inspector/device/` copies are byte-identical package data for wheel installs. No compiled helper is distributed in Git.
`overlays/mount_single.c` was migrated from the user's local XR26 research workspace. `src/xr26_inspector/overlays/` contains an identical package-data copy. The `usermanagerd` compatibility change is a source-level, single-instruction patch applied to an original extracted from the user-selected official iPhone 11 IPSW. Neither compiled binary is distributed in Git.

`src/xr26_inspector/display_transplant.py` contains the source-level Mach-O fileset relocation algorithm migrated from the user's reviewed XR research source. It operates on kernels extracted from the selected IPSWs and does not contain Apple kernel bytes. The small `vendor/ssh-minimal.tar.gz` payload contains only arm64 Dropbear/Dropbearkey binaries and a generic host key, reduced from the MIT-licensed ICH/SSHRD payload. Its hash and provenance are recorded in `vendor/SSH_PAYLOAD_NOTICE.md`; it contains no Apple system utility, firmware, ticket, private key or device identifier.

The optional `fetch-ticket` command invokes a user-provided `tsschecker` executable and Apple's TSS endpoint. No `tsschecker` binary, device IM4M, SHSH response, private key or local ticket cache is included in the repository. The ICH A12 Ramdisk checkout was consulted as a build and ticket-input reference; its bundled device-bound files were not copied.
