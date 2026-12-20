# S3nomi App (`s3nomi_app`) — Multi-Platform Release & Launch Runbook (`LAUNCH.md`)

Production build, signing, WebAssembly packaging, checksum publication, and pre-launch verification runbook for **`s3nomi_app`** across Linux, macOS, Windows, Android, iOS/iPadOS, and the WebAssembly Vault (`https://app.s3nomi.net`).

---

## 1. Pre-Release Verification Gate

Run the full 7-stage hermetic CI suite and real-artifact WASM integration tests before cutting any release:

```bash
./tool/dev.sh fmt --check
./tool/dev.sh ci
./tool/dev.sh wasm-it
```

Confirm:
- `0` Clippy warnings and `0` `cargo audit` advisories across both `rust/Cargo.lock` and `rust/s3nomi_oob_wasm/Cargo.lock`.
- `web/pkg/rust_lib_s3nomi_app_bg.wasm` is `< 3.5 MiB` (`maximum: 4096` WASM pages = `256 MiB` bounded shared memory) and `web/pkg-oob/s3nomi_oob_wasm_bg.wasm` is `< 1.2 MiB` (single-threaded WebRTC Direct sidecar).
- All `505` localization keys across `en`, `es`, `ar`, `zh`, `ru`, and `hi` and all `AppKeys` pass hygiene checks.

---

## 2. Platform Build & Code-Signing Matrix

### 2.1 WebAssembly Vault (`https://app.s3nomi.net`)
```bash
./tool/build_web_wasm.sh
./tool/build_oob_wasm.sh
flutter build web --release --no-web-resources-cdn
cmp -s web/flutter_service_worker.js build/web/flutter_service_worker.js
grep -Fq '"useLocalCanvasKit":true' build/web/flutter_bootstrap.js
grep -Fq 'fontFallbackBaseUrl' build/web/flutter_bootstrap.js
./tool/dev.sh web-manifest --dir build/web
./tool/dev.sh web-manifest --dir build/web --check
```
- **Offline Fonts & Zero CDN Requests:** Bundled `OFL-1.1` Noto Sans fonts live in `assets/fonts/` (`NotoSans`, `NotoSansArabic`, `NotoSansDevanagari`, `NotoSansMono`); `--no-web-resources-cdn` disables Flutter's CanvasKit/font CDN downloads.
- **Custom COI Service Worker:** Flutter `>=3.47.0` deprecated `--pwa-strategy` and no longer auto-generates `flutter_service_worker.js`. The `cmp -s` assertion guarantees `build/web/flutter_service_worker.js` is the exact custom COI + share-bypass worker from `web/flutter_service_worker.js` (if using an older Flutter version that still generates a service worker, pass `--pwa-strategy=none`).
- Stage `build/web/` onto `/var/www/s3nomi_app` behind Caddy (`deploy/caddy/Caddyfile`) or Nginx (`deploy/nginx/s3nomi.conf`).
- Verify `Cross-Origin-Opener-Policy: same-origin` and `Cross-Origin-Embedder-Policy: require-corp` are served on `https://app.s3nomi.net` (`window.crossOriginIsolated === true` on first load) and `Cache-Control: no-cache, must-revalidate` is active on `index.html`, `mini-coi.js`, `flutter_service_worker.js`, `/pkg/*`, and `/pkg-oob/*`.
- Run `./tool/dev.sh verify-web-pkg` after any `web/` change to ensure `web/web-assets-manifest.json` stays fresh before committing.

### 2.2 Linux Desktop (`x86_64`)
```bash
flutter build linux --release
tar -C build/linux/x64/release/bundle -czf "s3nomi-app-${VER}-linux-x86_64.tar.gz" .
```

### 2.3 macOS Universal (`.dmg` — Apple Silicon & Intel)
1. Inject your App Store Connect / BIS ECCN `5D002` `ITSEncryptionExportComplianceCode` in release archive settings (`ITSAppUsesNonExemptEncryption = true` is already set in `macos/Runner/Info.plist`).
2. Build, sign with Developer ID Application (`Hardened Runtime`), package `.dmg`, and notarize with `xcrun notarytool submit --wait` + `xcrun stapler staple`:
   ```bash
   flutter build macos --release
   ```

### 2.4 Windows Desktop (`x86_64`)
```bash
flutter build windows --release
```
Sign `s3nomi_app.exe` and `rust_lib_s3nomi_app.dll` with your EV/OV Authenticode certificate (`signtool sign /fd SHA256 /tr ...`) and package `s3nomi-app-${VER}-windows-x86_64.zip`.

### 2.5 Android (`APK` / `AAB`)
```bash
flutter build apk --release
```
Sign with your offline release upload keystore (`apksigner sign` -> `s3nomi-app-${VER}-android.apk`), verifying `TransferForegroundService` (`dataSync`) and `AndroidKeystoreHandler` permissions.

### 2.6 iOS & iPadOS (`IPA` / App Store Connect)
1. Inject your `ITSEncryptionExportComplianceCode` (`ITSAppUsesNonExemptEncryption = true` is declared in `ios/Runner/Info.plist`, and `PrivacyInfo.xcprivacy` declares `NSPrivacyTracking = false`, `NSPrivacyCollectedDataTypes = []`, and Required Reason APIs `C617.1`, `35F9.1`, `CA92.1`).
2. Archive and upload via Xcode / `flutter build ipa --release`.

---

## 3. Release Artifact Integrity (`releases.s3nomi.net`) & Site Pinning

1. Generate `SHA256SUMS` and detached PGP signature `SHA256SUMS.asc` across all platform archives:
   ```bash
   sha256sum s3nomi-app-${VER}-* > SHA256SUMS
   gpg --detach-sign --armor SHA256SUMS
   ```
2. Publish binaries + `SHA256SUMS` + `SHA256SUMS.asc` to `/var/www/s3nomi_releases/v${VER}/` (`https://releases.s3nomi.net/v${VER}/`).
3. Update `S3NOMI_APP_VERSION`, `S3NOMI_RELEASES_BASE_URL`, and `S3NOMI_SHA256_{LINUX,MACOS,WINDOWS,ANDROID}` in `s3nomi_site`'s `/etc/s3nomi/s3nomi_site.env`.
