# Validation Status (iPhone XR / N841AP)

| Feature | Status | Notes |
|---|---|---|
| Tethered boot to SpringBoard | ⚠️ V58 unverified | Both V58 `observed-result.json` files record `boot_result: unknown` and `disk_userland: unknown`. Earlier experimental versions have separate userland observations. |
| Clean 18.7.12 baseline and experimental volumes | ⚠️ Partial evidence | V41–V42 handoff documents the stock baseline and separate XR26 volumes; later experiments changed native Preboot contents and Data volume role. No one-command installation test. |
| Source-built maintenance USB SSH | ⚠️ Rebuild required | A later live attempt confirmed USB mux and Dropbear reached public-key authentication, then rejected root and mobile keys. UART reported a mobile home ownership failure. The builder now places the root authorized key into root-owned APFS inodes before packaging and verifies its content and parent ownership after IM4P readback. No device volume writes occurred; live login needs a new attempt. |
| Display / Touch / GPU (Metal `g11p`) | ✅ Verified | A12 `H11`/`g11p` assets from iPad A12 26.0.1 |
| Wallpaper (`PosterBoard`) | ✅ Verified | `xra1n_poster.dylib` removes `NSURLFileProtectionKey` |
| Wi-Fi Password Persistence | ✅ Verified | `apfs_is_valid_class` + `l8keychain.dylib` |
| Flashlight & Camera Modes | ✅ Verified | DeviceTree `unique-model=D79AP` + `ISP.img4` + `CMCapture/D79` |
| Camera Viewfinder & Portrait Stability | 🧪 Ready (V59) | `xrcam.dylib` silent-audio fallback + `AppleDepth` `ARCylon-H11` |
| Built-in Speaker / Mic | ❌ Not supported | No CS42L75 codec driver in iPad A12 26.0.1 kernelcache; use Bluetooth/USB audio |
