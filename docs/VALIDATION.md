# Validation Status (iPhone XR / N841AP)

| Feature | Status | Notes |
|---|---|---|
| Tethered boot to SpringBoard | ❌ Current fresh installation has no UI | December 18 live test completed installation and disk-boot upload, but the owner observed backlight without UI. Subsequent userland and asset repairs also reached early userland without normal USB or visible UI. |
| Clean 18.7.12 baseline and experimental volumes | ✅ Installation stages completed | The live CLI run completed all nine device stages, including Preboot, Data-role changes and 218 runtime/asset files. This is separate from proving successful UI startup. |
| Source-built maintenance USB SSH | ✅ Confirmed in live installation | RSA login, USB forwarding and device-volume operations succeeded during the completed installation stages. |
| Display / Touch / GPU (Metal `g11p`) | Prior experiments | Current kernel, DeviceTree and iBoot payloads match V58 byte-for-byte; the fresh installation still needs a successful display test. |
| Wallpaper (`PosterBoard`) | Prior experiments | `xra1n_poster.dylib` removes `NSURLFileProtectionKey`; not revalidated in the new installation. |
| Wi-Fi Password Persistence | Prior experiments | `apfs_is_valid_class` + `l8keychain.dylib`; not revalidated in the new installation. |
| Flashlight & Camera Modes | Prior experiments | DeviceTree `unique-model=D79AP` + `ISP.img4` + `CMCapture/D79`; not revalidated in the new installation. |
| Camera Viewfinder & Portrait Stability | 🧪 Ready (V59) | `xrcam.dylib` silent-audio fallback + `AppleDepth` `ARCylon-H11` |
| Built-in Speaker / Mic | ❌ Not supported | No CS42L75 codec driver in iPad A12 26.0.1 kernelcache; use Bluetooth/USB audio |

The Preboot installer mixed an older cache-exclusion layout with a later root shared-cache symlink, creating a circular path before the early mount wrapper. Layout v2 was applied to the phone: all 80 official SysOS cache filenames and sizes matched after copying into physical Preboot. A fresh disk UART then showed both mount phases, the trusted stock launchd cache and early boot completion, but the screen remained black. It did not show an explicit kernel panic or usermanagerd exit reason. Subsequent maintenance repairs installed the generic 178-byte Data migration marker, disk SSH tools with a device-generated host key, the V56 Pearl/passd disable choices while preserving the one existing unrelated launchd setting, 15 omitted AGX/UB data files and two N841 timing plists. A second recorded disk boot still had repeated `usermanagerd` launches, no normal USB enumeration and no visible UI. Old jailbreak-cache signatures and optional Nano stubs were not copied as an unverified fix. See [boot diagnosis](BOOT_DIAGNOSTICS.md).
