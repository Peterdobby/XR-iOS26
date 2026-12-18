# Validation Status (iPhone XR / N841AP)

| Feature | Status | Notes |
|---|---|---|
| Tethered boot to SpringBoard | ⚠️ Fresh installation unverified | December 18 live test completed installation and disk-boot upload, but the owner observed backlight without UI. That attempt did not capture startup UART. |
| Clean 18.7.12 baseline and experimental volumes | ✅ Installation stages completed | The live CLI run completed all nine device stages, including Preboot, Data-role changes and 218 runtime/asset files. This is separate from proving successful UI startup. |
| Source-built maintenance USB SSH | ✅ Confirmed in live installation | RSA login, USB forwarding and device-volume operations succeeded during the completed installation stages. |
| Display / Touch / GPU (Metal `g11p`) | Prior experiments | Current kernel, DeviceTree and iBoot payloads match V58 byte-for-byte; the fresh installation still needs a successful display test. |
| Wallpaper (`PosterBoard`) | Prior experiments | `xra1n_poster.dylib` removes `NSURLFileProtectionKey`; not revalidated in the new installation. |
| Wi-Fi Password Persistence | Prior experiments | `apfs_is_valid_class` + `l8keychain.dylib`; not revalidated in the new installation. |
| Flashlight & Camera Modes | Prior experiments | DeviceTree `unique-model=D79AP` + `ISP.img4` + `CMCapture/D79`; not revalidated in the new installation. |
| Camera Viewfinder & Portrait Stability | 🧪 Ready (V59) | `xrcam.dylib` silent-audio fallback + `AppleDepth` `ARCylon-H11` |
| Built-in Speaker / Mic | ❌ Not supported | No CS42L75 codec driver in iPad A12 26.0.1 kernelcache; use Bluetooth/USB audio |

The Preboot installer mixed an older cache-exclusion layout with a later root shared-cache symlink, creating a circular path before the early mount wrapper. Layout v2 repairs that filesystem defect by copying the official SysOS cache into physical Preboot. Regression fixtures cover the cycle, migration and idempotence. The repair has not yet been applied to the current phone, and a fresh UART trace is needed to establish its effect on the reported black screen. TrustCache differences were audited separately; old jailbreak-cache signatures and optional Nano stubs are not being copied as an unverified fix.
