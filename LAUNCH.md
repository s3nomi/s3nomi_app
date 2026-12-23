# S3nomi App (`s3nomi_app`) — Multi-Platform Release & Launch Runbook (`LAUNCH.md`)

Production build, signing, WebAssembly packaging, checksum publication, and pre-launch verification runbook for **`s3nomi_app`** across Linux (`AppImage` + `s3nomi-cli`), macOS (`.dmg` + `s3nomi-cli`), Windows (single-file portable `.exe` + `s3nomi-cli`), Android (`APK` / `AAB`), iOS/iPadOS (`IPA`), and the WebAssembly Vault (`https://app.s3nomi.net`).

---

## 1. Pre-Release Verification Gate

Run the full 7-stage hermetic CI suite, real-artifact WASM integration tests, and headless browser E2E harness before cutting any release:

```bash
./tool/dev.sh fmt --check
./tool/dev.sh ci
./tool/dev.sh wasm-it
./tool/dev.sh web-e2e
```

Confirm:
- `0` Clippy warnings and `0` `cargo audit` advisories across both `rust/Cargo.lock` and `rust/s3nomi_oob_wasm/Cargo.lock`.
- `web/pkg/rust_lib_s3nomi_app_bg.wasm` is `< 3.5 MiB` (`maximum: 4096` WASM pages = `256 MiB` bounded shared memory) and `web/pkg-oob/s3nomi_oob_wasm_bg.wasm` is `< 1.4 MiB` (`1,468,006` bytes ceiling, single-threaded WebRTC Direct sidecar).
- `web/index.html` contains **zero** inline `<script>` blocks or `on*=` attributes (`web/coi_bootstrap.js` externalized under strict hash-free CSP).
- All `771` localization keys across `en`, `es`, `ar`, `zh`, `ru`, and `hi` and all `406` static `AppKeys` (+ `31` helpers) pass hygiene checks.

---

## 2. Platform Build & Code-Signing Matrix

### 2.1 Web Deployment: WebAssembly Vault (`https://app.s3nomi.net`)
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
- **Custom COI Service Worker:** Flutter `>=3.47.0` deprecated `--pwa-strategy` and no longer auto-generates `flutter_service_worker.js`. The `cmp -s` assertion guarantees `build/web/flutter_service_worker.js` is the exact custom COI worker from `web/flutter_service_worker.js` (if using an older Flutter version that still generates a service worker, pass `--pwa-strategy=none`).
- Stage `build/web/` onto `/var/www/s3nomi_app` behind Caddy (`deploy/caddy/Caddyfile`) or Nginx (`deploy/nginx/s3nomi.conf`).
- Verify `Cross-Origin-Opener-Policy: same-origin` and `Cross-Origin-Embedder-Policy: require-corp` are served on `https://app.s3nomi.net` (`window.crossOriginIsolated === true` on first load) and `Cache-Control: no-cache, must-revalidate` is active on `index.html`, `coi_bootstrap.js`, `mini-coi.js`, `flutter_service_worker.js`, `/pkg/*`, and `/pkg-oob/*`.
- Run `./tool/dev.sh verify-web-pkg` after any `web/` change to ensure `web/web-assets-manifest.json` stays fresh before committing.

### 2.2 Linux Desktop (`x86_64` — Self-Contained Type-2 `.AppImage` + `s3nomi-cli`)
Build with Flutter first so the ephemeral Flutter CMake config required by `linux/flutter/CMakeLists.txt` exists, then reconfigure with `-DS3NOMI_OFFICIAL_SIGNED_RELEASE=ON` so startup fails closed if the detached hybrid-PQ `librust_lib_s3nomi_app.so.sig` is missing (independent of `S3NOMI_REQUIRE_SIGNED_LIBS`). Sign `librust_lib_s3nomi_app.so` **inside** the release bundle directory **before** packaging the self-contained Type-2 `.AppImage` ([`tool/package_linux_appimage.py`](tool/package_linux_appimage.py) + [`linux/appimage/appimage_runtime.cc`](linux/appimage/appimage_runtime.cc), requires `squashfs-tools`, `libzstd-dev`, `zlib1g-dev`):
```bash
flutter build linux --release
cmake -G Ninja -B build/linux/x64/release -DS3NOMI_OFFICIAL_SIGNED_RELEASE=ON
cmake --build build/linux/x64/release --target install
cargo build --manifest-path rust/Cargo.toml --release --locked -p s3nomi_cli
s3nomi-cli sign-release \
  --version "${VER}" \
  --monotonic-seq "${SEQ}" \
  --artifacts-dir "${ARTIFACTS_DIR}" \
  --shared-lib build/linux/x64/release/bundle/lib/librust_lib_s3nomi_app.so \
  --signing-key-file /path/to/release_signing_key.json \
  --out-dir build/linux/x64/release/bundle/lib
python3 ./tool/package_linux_appimage.py \
  --bundle-dir build/linux/x64/release/bundle \
  --output "s3nomi-app-${VER}-linux-x86_64.AppImage"
env -u DISPLAY -u WAYLAND_DISPLAY -u GDK_BACKEND "./s3nomi-app-${VER}-linux-x86_64.AppImage" --s3nomi-self-test
```
Package `s3nomi-cli` alongside the AppImage as `s3nomi-cli-${VER}-linux-x86_64.tar.gz` (`bin/s3nomi-cli`).

### 2.3 macOS Universal (`.dmg` + `s3nomi-cli` — Apple Silicon & Intel)
1. Inject your App Store Connect / BIS ECCN `5D002` `ITSEncryptionExportComplianceCode` in release archive settings (`ITSAppUsesNonExemptEncryption = true` is already set in `macos/Runner/Info.plist`).
2. Build, sign with Developer ID Application (`Hardened Runtime`), package `s3nomi-app-${VER}-macos-universal.dmg` (plus `s3nomi-cli-${VER}-macos-universal.tar.gz`), and notarize with `xcrun notarytool submit --wait` + `xcrun stapler staple`:
   ```bash
   flutter build macos --release
   ```

### 2.4 Windows Desktop (`x86_64` — Single-File Portable `.exe` + `s3nomi-cli`)
Pass `-DS3NOMI_OFFICIAL_SIGNED_RELEASE=ON` for official releases so startup fails closed if the detached hybrid-PQ `rust_lib_s3nomi_app.dll.sig` is missing (independent of `S3NOMI_REQUIRE_SIGNED_LIBS`). Sign `s3nomi_app.exe` and `rust_lib_s3nomi_app.dll` with your EV/OV Authenticode certificate (`signtool sign /fd SHA256 /tr ...`), place `rust_lib_s3nomi_app.dll.sig` **inside** `build/windows/x64/runner/Release/`, and pack the single-file portable `s3nomi-app-${VER}-windows-x86_64.exe` using `s3nomi_pack_portable_exe.exe` and `s3nomi_portable_stub.exe` ([`windows/portable_stub/CMakeLists.txt`](windows/portable_stub/CMakeLists.txt)):
```powershell
cmake -S windows -B build/windows/x64 -DS3NOMI_OFFICIAL_SIGNED_RELEASE=ON
flutter build windows --release
cargo build --manifest-path rust/Cargo.toml --release --locked -p s3nomi_cli
signtool sign /fd SHA256 /tr http://timestamp.digicert.com /td SHA256 build/windows/x64/runner/Release/s3nomi_app.exe build/windows/x64/runner/Release/rust_lib_s3nomi_app.dll
s3nomi-cli sign-release `
  --version "$VER" `
  --monotonic-seq "$SEQ" `
  --artifacts-dir "$ARTIFACTS_DIR" `
  --shared-lib build/windows/x64/runner/Release/rust_lib_s3nomi_app.dll `
  --signing-key-file C:\path\to\release_signing_key.json `
  --out-dir build/windows/x64/runner/Release
.\build\windows\x64\runner\Release\s3nomi_pack_portable_exe.exe `
  .\build\windows\x64\runner\Release `
  .\build\windows\x64\runner\Release\s3nomi_portable_stub.exe `
  "s3nomi-app-$VER-windows-x86_64.exe"
.\s3nomi-app-$VER-windows-x86_64.exe --s3nomi-self-test
```
Sign the packed `s3nomi-app-${VER}-windows-x86_64.exe` with Authenticode and package `rust/target/release/s3nomi-cli.exe` (`bin/s3nomi-cli.exe`) into `s3nomi-cli-${VER}-windows-x86_64.zip`.

### 2.5 Android (`APK` / `AAB`)
```bash
S3NOMI_REQUIRE_RELEASE_KEYSTORE=1 flutter build apk --release
```
For Google Play Store builds, also set `S3NOMI_STORE_BUILD=1` (`S3NOMI_REQUIRE_RELEASE_KEYSTORE=1 S3NOMI_STORE_BUILD=1 flutter build appbundle --release`). Sign with your offline release upload keystore (`apksigner sign` -> `s3nomi-app-${VER}-android-universal.apk`), verifying `TransferForegroundService` (`dataSync`) permissions.

### 2.6 iOS & iPadOS (`IPA` / App Store Connect)
1. Inject your `ITSEncryptionExportComplianceCode` (`ITSAppUsesNonExemptEncryption = true` is declared in `ios/Runner/Info.plist`, and `PrivacyInfo.xcprivacy` declares `NSPrivacyTracking = false`, `NSPrivacyCollectedDataTypes = []`, and Required Reason APIs `C617.1`, `35F9.1`, `CA92.1`).
2. For Apple App Store builds, set `S3NOMI_STORE_BUILD=1` and archive/upload via Xcode / `S3NOMI_STORE_BUILD=1 flutter build ipa --release`.

---

## 3. Hybrid-PQ Release Ceremony & Integrity (`releases.s3nomi.net`)

Official releases use 2-of-2 offline `Ed25519 + ML-DSA-65` signing (`s3nomi-cli sign-release`), detached native library signatures (`.so.sig` / `.dll.sig`), a signed `release-manifest.v1.json` + `web-assets-manifest.json`, and an Autonomi `ML-DSA-65` `Pointer` witness:

1. Verify the offline signing key matches the compiled `s3nomi_loader_verify::RELEASE_ROOT_PUBKEY` (on first ceremony, generate via `s3nomi-cli sign-release --keygen <OUT_KEY_JSON>` and embed the `--print-rust-pubkey` output before rebuilding):
   ```bash
   s3nomi-cli sign-release --verify-embedded-root --signing-key-file /path/to/release_signing_key.json
   ```
2. Sign all release archives, embed `web/web-assets-manifest.json`, and emit detached hybrid-PQ `.so.sig` / `.dll.sig` signatures, `release-manifest.v1.json`, `latest.json`, `SHA256SUMS`, and the Autonomi `Pointer` witness payload:
   ```bash
   s3nomi-cli sign-release \
     --version "${VER}" \
     --monotonic-seq "${SEQ}" \
     --artifacts-dir "${ARTIFACTS_DIR}" \
     --web-assets-manifest build/web/web-assets-manifest.json \
     --shared-lib build/linux/x64/release/bundle/lib/librust_lib_s3nomi_app.so \
     --shared-lib build/windows/x64/runner/Release/rust_lib_s3nomi_app.dll \
     --signing-key-file /path/to/release_signing_key.json \
     --out-dir "${ARTIFACTS_DIR}"
   ```
3. Publish binaries, detached `.so.sig` / `.dll.sig`, `release-manifest.v1.json`, `latest.json`, `SHA256SUMS`, optional `build/web/` assets, and the **Autonomi P2P `ML-DSA-65` `Pointer` witness** via `../s3nomi`'s `./deploy.sh publish-release` (keeping private signing keys strictly off the remote host; `publish-release` runs `stage_release_artifacts.sh` to atomically extract release entries under `/var/www/s3nomi_releases/` without clobbering differing immutable versioned artifacts, `stage_app_web_bundle.sh` to swap `/var/www/s3nomi_app` when `build/web/index.html` is present, `publish_release_witness_op.sh` to submit the wrapped `autonomi-pointer-witness.bin` JSON payload to `POST /_s3nomi/admin/release-witness/publish` — Arbitrum gas/ANT is only used by the node if creating/updating that Autonomi P2P `Pointer` — and `s3nomi-cli audit-web` on `app.s3nomi.net`; tagged `v*` GitHub pushes also publish the signed release assets + `SHA256SUMS` + `release-manifest.v1.json` via [`ci.yml`](.github/workflows/ci.yml) `publish-github-release`):
   ```bash
   cd ../s3nomi
   ./deploy.sh publish-release root@<host> \
     --version "v${VER}" \
     --monotonic-seq "${SEQ}" \
     --artifacts-dir "${ARTIFACTS_DIR}" \
     --signing-key-file /path/to/release_signing_key.json
   ```
4. Sync `S3NOMI_APP_VERSION`, `S3NOMI_RELEASES_BASE_URL`, `S3NOMI_SHA256_{LINUX,MACOS,WINDOWS,ANDROID}`, and optional `S3NOMI_SHA256_CLI` into `s3nomi_site`'s `/etc/s3nomi/s3nomi_site.env` separately via `../s3nomi/scripts/deploy/remote/sync_site_env.sh` / `./deploy.sh` (`publish-release` itself does not edit `/etc/s3nomi/s3nomi_site.env`).
5. Verify live artifacts out-of-band with `s3nomi-cli self-verify` and **`s3nomi-cli audit-web`** (which audits `https://app.s3nomi.net` against the 2-of-2 `Ed25519 + ML-DSA-65` signed `release-manifest.v1.json` + Autonomi `Pointer` witness).

---

## 4. Invitation-Only Alpha Release, Remote Devnet Mode & Pre-Beta Root Key Rotation

### 4.1 Quota-Gated Multi-Platform GitHub Releases (`v*` Tags Only)
To conserve GitHub Actions quota, routine pushes and pull requests to `main` execute only the fast Linux verification jobs in [`ci.yml`](.github/workflows/ci.yml) (`rust-checks`, `wasm-verification`, and `dart-analyze-and-test`). Cross-platform packaging (`release-smoke-builds` + `publish-github-release`) runs strictly on `v*` tag pushes or manual `workflow_dispatch` (push the tag ref by itself first so GitHub Actions triggers a single release workflow rather than parallel `main` + `v*` runs, and run the full local CI gate in §1 including live `cargo audit` before tagging):
```bash
git tag -a v1.0.0 -m "S3nomi v1.0.0 Alpha"
git push origin v1.0.0
```
A tagged push builds and publishes all predetermined platform download URLs (`https://github.com/s3nomi/s3nomi_app/releases/download/v<VER>/...`):
- `s3nomi-app-<VER>-linux-x86_64.AppImage` + `s3nomi-cli-<VER>-linux-x86_64.tar.gz`
- `s3nomi-app-<VER>-macos-universal.dmg` + `s3nomi-cli-<VER>-macos-universal.tar.gz` (universal `x86_64` + `arm64` with recursive ad-hoc `codesign --force --deep --sign -` so Apple Silicon Macs run cleanly prior to paid Apple Developer ID notarization)
- `s3nomi-app-<VER>-windows-x86_64.exe` + `s3nomi-cli-<VER>-windows-x86_64.zip`
- `s3nomi-app-<VER>-android-universal.apk` (signed with a non-debug release signing keystore so standard Android devices accept sideload installs)
- `SHA256SUMS`

### 4.2 Remote Devnet Alpha Gateway Compatibility (`x-s3nomi-devnet: 1`)
When connected to an invitation-only Alpha gateway running `S3NOMI_DEVNET=true` (either on `https://s3.s3nomi.net` or local Void Linux VM `http://127.0.0.1:18090`), `s3nomi` emits `x-s3nomi-devnet: 1`. Both Native ([`rust/src/transfer_engine/oob_router.rs`](rust/src/transfer_engine/oob_router.rs)) and Web ([`lib/src/utils/web_runtime_config.dart`](lib/src/utils/web_runtime_config.dart)) clients detect that header automatically and route committed object downloads via authenticated HTTPS `GetObject` (`Range` + `If-Match`) and `Verify-on-Commit` checks via `committedUnverifiedNoUdp` instead of dialing the public Mainnet Autonomi UDP swarm.

### 4.3 Rotating the Offline `Ed25519 + ML-DSA-65` Release Signing Root Before Paid Beta
Before transitioning from invitation-only Alpha to paid Mainnet Beta (for example, if the Alpha `.secrets/release/` keypair was stored on removable media during testing):
1. Move the Alpha `.secrets/release/` directory aside in `../s3nomi` and initialize a fresh `age1pq1...`-sealed hybrid-PQ release signing keypair onto air-gapped hardware tokens:
   ```bash
   cd ../s3nomi
   ./deploy.sh init-release-signing-key
   ```
2. Print the new Rust `RELEASE_ROOT_PUBKEY` constant and composite/witness fingerprints (unsealing into volatile RAM only), update [`rust/s3nomi_loader_verify/src/lib.rs`](rust/s3nomi_loader_verify/src/lib.rs) and `../s3nomi_site/src/download.rs`, and rebuild the CLI and WebAssembly bundles:
   ```bash
   ./tool/build_web_wasm.sh
   ./tool/dev.sh verify-web-pkg
   cargo build --manifest-path rust/Cargo.toml --release --locked -p s3nomi_cli
   ```
3. Confirm parity across all three repositories via `../s3nomi/deploy.sh prelaunch-check --local-only` before cutting the paid-beta `v*` tag.
