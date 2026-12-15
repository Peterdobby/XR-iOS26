# Source and third-party notes

The `runtime/l8keychain.m` and `runtime/xra1n_coreauth.m` sources were copied from the user's local `XRa1n/xr-runtime-fixes` workspace. The camera and poster sources were copied from the user's local `XR-iOS26/work/tccd-debug` workspace. This repository does not include those workspaces or any firmware binary.
The `src/xr26_inspector/runtime/` files are byte-identical package-data copies of the top-level `runtime/` sources for wheel installation.

The local XRa1n documentation credits [Liter8](https://github.com/Xplo8E/Liter8) as the basis for several XR runtime fixes. Liter8 publishes an [MIT license](https://github.com/Xplo8E/Liter8/blob/main/LICENSE). Its upstream contributors retain their notices and rights. Before publishing copied code, the repository owner should verify attribution against the original source history.

`runtime/AppleKeyStore.tbd` is a hand-written text stub naming two imported symbols and an install name. It contains no Apple binary code.
