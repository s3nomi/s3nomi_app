# s3nomi App (`s3nomi_app`) — Multi-Path Release & Deployment Runbook

Copy-pasteable build, release, signing, and verification runbook for **`s3nomi_app`** (Linux, macOS, Windows, Android, iOS/iPadOS, `s3nomi-cli`, and the WebAssembly Vault at `https://app.s3nomi.net`).

---

## 1. Overview & Multi-Path Release Matrix

| Attribute | Path A: Local Void Linux VM | Path B: Alpha Multi-Platform GitHub Release | Path C: Paid Beta / Stable Official Signed Release |
| :--- | :--- | :--- | :--- |
| **Target environment** | Local sandbox (`http://127.0.0.1:18088` Web Vault, `http://127.0.0.1:18090` S3 gateway) | Invitation-only Hetzner Alpha (`https://app.s3nomi.net`, `https://s3.s3nomi.net`) + GitHub Releases | Production Mainnet (`https://app.s3nomi.net`, `https://s3.s3nomi.net`, `https://releases.s3nomi.net`) |
| **Gateway backend mode** | Local `--devnet` (`x-s3nomi-devnet: 1`) | Remote `--devnet` (`x-s3nomi-devnet: 1`; automatic HTTPS `Range` + `committedUnverifiedNoUdp` fallback) | Mainnet Autonomi P2P (direct Out-of-Band QUIC / WebRTC Direct) |
| **CI / Build trigger** | Local host builds only | Single `v*` tag push (quota-safe CI; routine `main` pushes skip multi-OS builds) | Single `v*` tag push + offline air-gapped release ceremony |
| **Signing & loader policy** | Unsigned local build | Ad-hoc universal macOS `codesign --force --deep --sign -`; persistent Android release keystore (required on `refs/tags/v*`; ephemeral non-debug RSA-3072 fallback on non-tag `workflow_dispatch` only); Alpha `Ed25519 + ML-DSA-65` manifest signing | Air-gapped 2-token `Ed25519 + ML-DSA-65` root; `-DS3NOMI_OFFICIAL_SIGNED_RELEASE=ON` (`S3NOMI_REQUIRE_SIGNED_LIBS=1`); optional Apple Developer ID notarization & Windows Authenticode |
| **Primary artifacts** | `web/pkg/`, `build/web/`, local Linux runner | `.AppImage`, universal `.dmg`, portable `.exe`, `.apk`, 3× `s3nomi-cli` archives, `SHA256SUMS` | All Path B artifacts + detached `.so.sig` / `.dll.sig`, `release-manifest.v1.json`, `latest.json`, `autonomi-pointer-witness.bin` |

---

## 2. Path A — Local Void Linux VM (`127.0.0.1:{18088,18090}`)

Rebuild the WebAssembly bundle, build the offline Web Vault (no external CDN/font requests), verify ABI parity and Linux runner health, then stage into the local Void Linux VM via `` `../s3nomi/deploy.sh` ``.

### 2.1 Rebuild WASM & Web Vault
```bash
./tool/build_web_wasm.sh
./tool/build_oob_wasm.sh
flutter build web --release --no-web-resources-cdn
cp -f web/flutter_service_worker.js build/web/flutter_service_worker.js
cmp -s web/flutter_service_worker.js build/web/flutter_service_worker.js
grep -Fq '"useLocalCanvasKit":true' build/web/flutter_bootstrap.js
grep -Fq 'fontFallbackBaseUrl' build/web/flutter_bootstrap.js
./tool/dev.sh web-manifest --dir build/web
./tool/dev.sh web-manifest --dir build/web --check
```

### 2.2 Verify Web Package Parity & Linux Runner Smoke
```bash
./tool/dev.sh verify-web-pkg
./tool/dev.sh linux-smoke
```

### 2.3 Stage Into Local Void VM
```bash
cd ../s3nomi
./deploy.sh update --fast --force
# When publishing the Web Vault & signed manifest against the VM/target:
# ./deploy.sh publish-release --version "v1.0.4" --monotonic-seq 1
```
Verify the local Web Vault loads at `http://127.0.0.1:18088` (automatically defaulting the S3 endpoint to `http://127.0.0.1:18090`, where `x-s3nomi-devnet: 1` routes committed reads over loopback HTTP without dialing public Mainnet P2P).

---

## 3. Path B — Alpha Multi-Platform GitHub Release (`v*` Tag, Quota-Safe CI)

Routine pushes and PRs to `main`, `master`, or `develop` run only fast Linux checks (`rust-checks`, `wasm-verification`, `dart-analyze-and-test`) and skip Markdown-only commits (`paths-ignore: ['**.md', 'LICENSE*']`). Cross-platform packaging (`release-smoke-builds`) and `publish-github-release` run **only** on `v*` tags (or manual `workflow_dispatch` with `run_release_builds=true`).

### 3.1 Local Pre-Tag Version-Bump Parity & `cargo sweep` Disk Hygiene
Before tagging `v<VER>` (`<VER>+<BUILD>`), bump all lockstep version declarations to the exact same version:
- `pubspec.yaml` (`version: <VER>+<BUILD>`)
- `lib/src/utils/diagnostic_logger.dart` (`AppDiagnosticLogger.appVersion = '<VER>+<BUILD>'`)
- `windows/runner/Runner.rc` (`VERSION_AS_NUMBER` and `VERSION_AS_STRING`)
- `rust/Cargo.toml`, `rust/s3nomi_cli/Cargo.toml`, `rust/s3nomi_frb_stub/Cargo.toml`, `rust/s3nomi_inspection/Cargo.toml`, `rust/s3nomi_loader_verify/Cargo.toml`, and `rust/s3nomi_oob_wasm/Cargo.toml`

Then rebuild WASM bundles (updating `web/pkg/package.json`, `web/pkg-oob/package.json`, and `web/web-assets-manifest.json`), rebuild `s3nomi-cli`, run formatting, CI, and browser E2E checks, and reclaim build artifacts with `cargo sweep`:
```bash
./tool/dev.sh wasm
cargo build --manifest-path rust/Cargo.toml --release --locked -p s3nomi_cli
./tool/dev.sh fmt --check --all
./tool/dev.sh ci
./tool/dev.sh wasm-it
./tool/dev.sh web-e2e

# Mandatory disk hygiene after local builds (remove sweep.timestamp markers):
cargo sweep --maxsize 12GB rust && (cd rust && rm -f sweep.timestamp)
cargo sweep --maxsize 2GB rust/s3nomi_oob_wasm && (cd rust/s3nomi_oob_wasm && rm -f sweep.timestamp)
```

### 3.2 Tag & Push Single Release Ref
Push the annotated `v*` tag **by itself** so GitHub Actions triggers one release run instead of parallel branch + tag workflows:
```bash
VER="1.0.0"
git tag -a "v${VER}" -m "s3nomi v${VER} Alpha"
git push origin "v${VER}"
```

### 3.3 Predetermined GitHub Release Assets
The `publish-github-release` job in [`.github/workflows/ci.yml`](.github/workflows/ci.yml) uploads these exact assets to `https://github.com/s3nomi/s3nomi_app/releases/download/v<VER>/`:
- `s3nomi-app-<VER>-linux-x86_64.AppImage` + `s3nomi-cli-<VER>-linux-x86_64.tar.gz`
- `s3nomi-app-<VER>-macos-universal.dmg` + `s3nomi-cli-<VER>-macos-universal.tar.gz` (universal `x86_64` + `arm64`, ad-hoc signed with `codesign --force --deep --sign -` for Apple Silicon)
- `s3nomi-app-<VER>-windows-x86_64.exe` + `s3nomi-cli-<VER>-windows-x86_64.zip`
- `s3nomi-app-<VER>-android-universal.apk` — On `refs/tags/v*` release tags, [`.github/workflows/ci.yml`](.github/workflows/ci.yml) **fails closed (`exit 1`)** unless all four persistent GitHub Secrets (`ANDROID_KEYSTORE_BASE64`, `ANDROID_KEY_ALIAS`, `ANDROID_KEYSTORE_PASSWORD`, and `ANDROID_KEY_PASSWORD`) are configured, guaranteeing V2/V3 signing-certificate continuity across releases so Android `PackageInstaller` ([`android/app/src/main/kotlin/com/s3nomi/app/ApkUpdateInstaller.kt`](android/app/src/main/kotlin/com/s3nomi/app/ApkUpdateInstaller.kt)) accepts in-app sideloaded universal APK self-updates (`v1.0.x -> v1.0.y`) without `INSTALL_FAILED_UPDATE_INCOMPATIBLE` rejection. (The ephemeral 10,000-day non-debug RSA-3072 keystore fallback runs **only** on non-tag `workflow_dispatch` builds; store builds compiled with `S3NOMI_STORE_BUILD=1` disable direct APK self-update.)
- `SHA256SUMS`

> **Partial-Matrix Fallback (Hosted macOS Runner Unavailable):** If GitHub Actions fails to acquire a hosted macOS runner (`not acquired by Runner`), download the completed platform artifacts manually into a flat directory (looping single `-n` downloads with `-D .` so `gh run download` does not nest subdirectories) and publish the GitHub Release without waiting on macOS:
> ```bash
> VER="1.0.4"
> RUN_ID="<WORKFLOW_RUN_ID>"
> mkdir -p "/tmp/s3nomi-release-${VER}" && cd "/tmp/s3nomi-release-${VER}"
> for a in release-dist-apk release-dist-linux release-dist-windows; do
>   gh run download "${RUN_ID}" -n "${a}" -D .
> done
> LC_ALL=C sha256sum s3nomi-* | sort -k2 > SHA256SUMS
> gh release create "v${VER}" s3nomi-* SHA256SUMS \
>   --title "s3nomi v${VER}" \
>   --notes "Partial-matrix Alpha release (macOS runner unavailable)"
> ```
> Companion download handler `` `../s3nomi_site/src/download.rs` `` probes asset URLs with `HEAD` live in Alpha mode and greys out unbuilt `.dmg` links automatically.

> **Remote Devnet Alpha Behavior:** When connected to `https://s3.s3nomi.net` running `S3NOMI_DEVNET=true`, the gateway sends `x-s3nomi-devnet: 1`. Both Native ([`rust/src/transfer_engine/oob_router.rs`](rust/src/transfer_engine/oob_router.rs)) and Web ([`lib/src/utils/web_runtime_config.dart`](lib/src/utils/web_runtime_config.dart)) clients detect it automatically and fall back to authenticated HTTPS `GetObject` (`Range` + `If-Match`) and `committedUnverifiedNoUdp` without dialing public Mainnet P2P.

### 3.4 Automated In-RAM Signing & In-Place `s3nomi_site.env` Sync
1. Run `` `./deploy.sh publish-release` `` from `` `../s3nomi` `` directly against the downloaded release artifacts directory (`--monotonic-seq` must strictly increment on every release):
   ```bash
   VER="1.0.4"
   SEQ="1"
   ARTIFACTS_DIR="/tmp/s3nomi-release-${VER}"

   cd ../s3nomi
   ./deploy.sh publish-release root@<host> \
     --version "v${VER}" \
     --monotonic-seq "${SEQ}" \
     --artifacts-dir "${ARTIFACTS_DIR}"
   ```
   `publish-release` automatically unseals `` `../s3nomi/.secrets/release/release_signing_key.age` `` into volatile `/dev/shm` RAM (`0600`), builds `build/web` with `--no-web-resources-cdn`, signs `release-manifest.v1.json` + `latest.json` + `autonomi-pointer-witness.bin` locally (private signing keys never touch the remote host), stages `releases.s3nomi.net` (including the `.apk` for in-app Android self-updates) and `app.s3nomi.net`, shreds the `/dev/shm` key, and runs `s3nomi-cli audit-web`. Pass `--signing-key-file "$TMPK"` only when unsealing from an external air-gapped hardware token.
2. Update `S3NOMI_APP_VERSION`, `S3NOMI_RELEASES_BASE_URL`, and `S3NOMI_SHA256_*` (from `SHA256SUMS`) in `/etc/s3nomi/s3nomi_site.env` and the matching local host secrets copy under `` `../s3nomi/.secrets/` ``, then restart `s3nomi_site` in place so `/run/s3nomi-secrets-site/alpha_invite_code.key` and `<ORDERS_FILE>.invites.used` single-use invites are never clobbered:
   ```bash
   S3NOMI_APP_VERSION="1.0.4"
   S3NOMI_RELEASES_BASE_URL="https://github.com/s3nomi/s3nomi_app/releases/download/v1.0.4"
   S3NOMI_SHA256_LINUX="<64-hex>"
   S3NOMI_SHA256_MACOS="<64-hex>"
   S3NOMI_SHA256_WINDOWS="<64-hex>"
   S3NOMI_SHA256_ANDROID="<64-hex>"
   S3NOMI_SHA256_CLI="<64-hex>"

   # On the remote host after updating /etc/s3nomi/s3nomi_site.env in place:
   sv restart /etc/runit/runsvdir/current/s3nomi_site
   ```

---

## 4. Path C — Paid Beta & Stable Official Signed Release

Before cutting Paid Beta on Mainnet, rotate the offline hybrid-PQ (`Ed25519 + ML-DSA-65`) root onto **two air-gapped hardware tokens** and build official desktop loaders with mandatory detached signature enforcement.

### 4.1 Rotate the Offline `Ed25519 + ML-DSA-65` Root Key
1. Archive the Alpha `` `../s3nomi/.secrets/release/` `` directory and generate a fresh `age1pq1...`-sealed hybrid-PQ root keypair onto air-gapped hardware tokens:
   ```bash
   cd ../s3nomi
   ./deploy.sh init-release-signing-key
   ```
2. Unseal into volatile RAM only and print the Rust public key constant:
   ```bash
   s3nomi-cli sign-release --print-rust-pubkey --signing-key-file "$TMPK"
   ```
3. Replace `pub const RELEASE_ROOT_PUBKEY` in [`rust/s3nomi_loader_verify/src/lib.rs`](rust/s3nomi_loader_verify/src/lib.rs) and sync `RELEASE_ROOT_COMPOSITE_FINGERPRINT` and `RELEASE_AUTONOMI_POINTER_WITNESS` in `` `../s3nomi_site/src/download.rs` ``.
4. Rebuild `s3nomi-cli`, WASM bundles, and verify cross-repo parity:
   ```bash
   ./tool/build_web_wasm.sh
   ./tool/dev.sh verify-web-pkg
   cargo build --manifest-path rust/Cargo.toml --release --locked -p s3nomi_cli
   s3nomi-cli sign-release --verify-embedded-root --signing-key-file "$TMPK"
   cd ../s3nomi && ./deploy.sh prelaunch-check --local-only
   ```

### 4.2 Official Signed Desktop Builds (`-DS3NOMI_OFFICIAL_SIGNED_RELEASE=ON`)
Compiling native desktop runners with `-DS3NOMI_OFFICIAL_SIGNED_RELEASE=ON` enforces detached hybrid-PQ `.so.sig` / `.dll.sig` verification unconditionally before `dlopen` / `LoadLibrary`, independent of `S3NOMI_REQUIRE_SIGNED_LIBS`.

**Linux (`x86_64` Type-2 `.AppImage` + `s3nomi-cli`):**
```bash
VER="1.0.0"
SEQ="2"
flutter build linux --release
cmake -G Ninja -B build/linux/x64/release -DS3NOMI_OFFICIAL_SIGNED_RELEASE=ON
cmake --build build/linux/x64/release --target install
cargo build --manifest-path rust/Cargo.toml --release --locked -p s3nomi_cli
s3nomi-cli sign-release \
  --version "${VER}" \
  --monotonic-seq "${SEQ}" \
  --artifacts-dir "${ARTIFACTS_DIR}" \
  --shared-lib build/linux/x64/release/bundle/lib/librust_lib_s3nomi_app.so \
  --signing-key-file "$TMPK" \
  --out-dir build/linux/x64/release/bundle/lib
python3 ./tool/package_linux_appimage.py \
  --bundle-dir build/linux/x64/release/bundle \
  --output "${ARTIFACTS_DIR}/s3nomi-app-${VER}-linux-x86_64.AppImage"
S3NOMI_REQUIRE_SIGNED_LIBS=1 env -u DISPLAY -u WAYLAND_DISPLAY -u GDK_BACKEND \
  "${ARTIFACTS_DIR}/s3nomi-app-${VER}-linux-x86_64.AppImage" --s3nomi-self-test
```

**Windows (`x86_64` Single-File Portable `.exe` + `s3nomi-cli`):**
```powershell
cmake -S windows -B build/windows/x64 -DS3NOMI_OFFICIAL_SIGNED_RELEASE=ON
flutter build windows --release
cargo build --manifest-path rust/Cargo.toml --release --locked -p s3nomi_cli
# Optional EV/OV Authenticode signing (when certificate secrets are configured):
signtool sign /fd SHA256 /tr http://timestamp.digicert.com /td SHA256 `
  build/windows/x64/runner/Release/s3nomi_app.exe `
  build/windows/x64/runner/Release/rust_lib_s3nomi_app.dll
s3nomi-cli sign-release `
  --version "$VER" `
  --monotonic-seq "$SEQ" `
  --artifacts-dir "$ARTIFACTS_DIR" `
  --shared-lib build/windows/x64/runner/Release/rust_lib_s3nomi_app.dll `
  --signing-key-file "$TMPK" `
  --out-dir build/windows/x64/runner/Release
.\build\windows\x64\runner\Release\s3nomi_pack_portable_exe.exe `
  .\build\windows\x64\runner\Release `
  .\build\windows\x64\runner\Release\s3nomi_portable_stub.exe `
  "$ARTIFACTS_DIR\s3nomi-app-$VER-windows-x86_64.exe"
signtool sign /fd SHA256 /tr http://timestamp.digicert.com /td SHA256 `
  "$ARTIFACTS_DIR\s3nomi-app-$VER-windows-x86_64.exe"
```

**macOS Universal (Optional Developer ID Notarization):**
- Provide `ITSEncryptionExportComplianceCode` (`ITSAppUsesNonExemptEncryption = true` is set in `macos/Runner/Info.plist`).
- Sign `s3nomi.app` and `s3nomi-cli` with your Developer ID Application certificate (`--options runtime`), create `s3nomi-app-${VER}-macos-universal.dmg`, submit via `xcrun notarytool submit --wait`, and staple with `xcrun stapler staple`.

**Android & iOS Store Builds:**
- Android: `S3NOMI_REQUIRE_RELEASE_KEYSTORE=1 S3NOMI_STORE_BUILD=1 flutter build appbundle --release` (or `apk --release` for direct sideloading with `S3NOMI_REQUIRE_RELEASE_KEYSTORE=1`).
- iOS/iPadOS: `S3NOMI_STORE_BUILD=1 flutter build ipa --release` (with `ITSEncryptionExportComplianceCode`; `ios/Runner/PrivacyInfo.xcprivacy` declares zero tracking and zero collected data types).

### 4.3 Sign Manifest, Detached Signatures & Autonomi `Pointer` Witness
Emit `release-manifest.v1.json`, `latest.json`, `SHA256SUMS`, `autonomi-pointer-witness.bin`, and detached `.so.sig` / `.dll.sig`:
```bash
s3nomi-cli sign-release \
  --version "${VER}" \
  --monotonic-seq "${SEQ}" \
  --artifacts-dir "${ARTIFACTS_DIR}" \
  --web-assets-manifest build/web/web-assets-manifest.json \
  --shared-lib build/linux/x64/release/bundle/lib/librust_lib_s3nomi_app.so \
  --shared-lib build/windows/x64/runner/Release/rust_lib_s3nomi_app.dll \
  --signing-key-file "$TMPK" \
  --out-dir "${ARTIFACTS_DIR}"
```
Publish to `app.s3nomi.net` and `releases.s3nomi.net` (including the Autonomi `ML-DSA-65` `Pointer` witness) via `` `../s3nomi/deploy.sh` ``:
```bash
cd ../s3nomi
./deploy.sh publish-release root@<host> \
  --version "v${VER}" \
  --monotonic-seq "${SEQ}" \
  --artifacts-dir "${ARTIFACTS_DIR}" \
  --signing-key-file "$TMPK"
```
Then update `S3NOMI_APP_VERSION`, `S3NOMI_RELEASES_BASE_URL`, `S3NOMI_SHA256_{LINUX,MACOS,WINDOWS,ANDROID}`, and `S3NOMI_SHA256_CLI` in `/etc/s3nomi/s3nomi_site.env` using `` `../s3nomi/scripts/deploy/remote/sync_site_env.sh` ``.

---

## 5. Post-Publish Verification (`self-verify` & `audit-web`)

Verify the signed manifest, archives, and detached shared-library signature offline, then verify the live Web Vault origin against the signed manifest and Autonomi `Pointer` witness:

```bash
# Offline 2-of-2 Ed25519 + ML-DSA-65 verification of manifest, archives, and .so.sig
s3nomi-cli self-verify \
  --manifest "${ARTIFACTS_DIR}/latest.json" \
  --artifacts-dir "${ARTIFACTS_DIR}" \
  --shared-lib build/linux/x64/release/bundle/lib/librust_lib_s3nomi_app.so \
  --shared-lib-sig "${ARTIFACTS_DIR}/librust_lib_s3nomi_app.so.sig" \
  --offline

# Live audit of https://app.s3nomi.net against signed release-manifest.v1.json + P2P witness
s3nomi-cli audit-web https://app.s3nomi.net \
  --manifest https://releases.s3nomi.net/latest.json
```

Confirm both commands exit `0` and display the expected compiled root fingerprint (`grape-dove-grouse` for Alpha, or your rotated hardware-token fingerprint for Paid Beta/Stable).
