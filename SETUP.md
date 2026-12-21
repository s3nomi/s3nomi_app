# Developer & Runtime Setup Guide

This guide documents system prerequisites, hermetic standalone vs sibling-repository (`../s3nomi`) setup, Web/CORS deployment, [`./tool/dev.sh`](tool/dev.sh) verification workflows, and troubleshooting for the **S3nomi Client Application (`s3nomi_app`)**.

---

## 1. System Requirements

### Host Operating Systems
- **Linux:** Ubuntu 22.04 LTS / 24.04 LTS, Debian 12+, Fedora 39+, Arch Linux (`x86_64`, `aarch64`)
- **macOS:** macOS 13 (Ventura)+ (Apple Silicon M-series or Intel `x86_64`; deployment target `12.0+`)
- **Windows:** Windows 10 / 11 (64-bit, `x86_64` or `arm64`)
- **Mobile:** Android API `24+` (Android 7.0+) and iOS `15.0+`
- **Web:** Modern Chromium-based browsers (Chrome, Edge, Brave), Firefox 120+, Safari 17+ (WebAssembly threads + `SharedArrayBuffer`)

### Software & SDK Versions
- **Flutter SDK:** `>=3.47.0` (`stable` channel providing Dart `^3.13.0` as declared in [`pubspec.yaml`](pubspec.yaml))
- **Rust Toolchain:** `1.85+` (`stable` for native builds/tests/clippy; `nightly` with `rust-src` and `wasm32-unknown-unknown` for `256 MiB` threaded WebAssembly builds and `cargo-llvm-cov`)
- **Clang, LLVM, CMake & Ninja:** Clang/LLVM `14+`, CMake `3.22+`, Ninja `1.10+` (for `flutter_rust_bridge_codegen` and native desktop runners)
- **Foundry (`anvil`, Optional):** Required only when launching live local `s3nomi --devnet` P2P/EVM sandboxes (`curl -L https://foundry.paradigm.xyz | bash && foundryup`)

---

## 2. Installing System Dependencies

### Linux (Debian / Ubuntu)
```bash
sudo apt-get update
sudo apt-get install -y \
  build-essential \
  clang \
  cmake \
  ninja-build \
  pkg-config \
  libgtk-3-dev \
  liblzma-dev \
  perl \
  make \
  curl \
  git \
  python3
```

### Linux (Fedora / RHEL)
```bash
sudo dnf install -y \
  gcc-c++ \
  clang \
  cmake \
  ninja-build \
  pkgconf-pkg-config \
  gtk3-devel \
  xz-devel \
  perl \
  perl-IPC-Cmd \
  perl-FindBin \
  make \
  curl \
  git \
  python3
```

### Linux (Arch Linux)
```bash
sudo pacman -S --needed \
  base-devel \
  clang \
  cmake \
  ninja \
  pkgconf \
  gtk3 \
  xz \
  perl \
  curl \
  git \
  python
```

> **Note:** Vendored `openssl-src` (via `ant-core`) requires `perl` (including `IPC::Cmd` and `FindBin` on Fedora/RHEL) and `make` during `cargo build`. When running Dart tests directly, use `flutter test --preset fast` to skip opt-in `@Tags(['build-smoke'])` / `@Tags(['live-daemon'])` targets.

### macOS
```bash
xcode-select --install
brew install cmake ninja
```

### Windows
1. Install [Visual Studio 2022](https://visualstudio.microsoft.com/) with the **"Desktop development with C++"** workload selected.
2. Ensure CMake, Ninja, Python 3, and **Perl** (Strawberry Perl or Git for Windows `usr/bin/perl.exe`, required by vendored `openssl-src` via `ant-core`) are available in `PATH`.
3. `s3nomi-cli.exe` embeds [`rust/s3nomi_cli/s3nomi-cli.exe.manifest`](rust/s3nomi_cli/s3nomi-cli.exe.manifest) (`<longPathAware>true</longPathAware>` + `<activeCodePage>UTF-8</activeCodePage>`) via [`rust/s3nomi_cli/build.rs`](rust/s3nomi_cli/build.rs), and [`windows/runner/main.cpp`](windows/runner/main.cpp) enforces `SetDefaultDllDirectories` + write-locked (`FILE_SHARE_READ`) detached `rust_lib_s3nomi_app.dll.sig` (`Ed25519 + ML-DSA-65`) verification via `s3nomi_verify_detached_lib_handle` (when `S3NOMI_REQUIRE_SIGNED_LIBS=1` or `.sig` is present).

---

## 3. Installing Rust & Toolchain Extensions

Install `rustup` if not already installed:
```bash
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
source "$HOME/.cargo/env"
```

Install the stable and nightly toolchains (plus the nightly WASM standard library component for `./tool/build_web_wasm.sh`):
```bash
rustup default stable
rustup toolchain install nightly --component rust-src
rustup target add wasm32-unknown-unknown --toolchain nightly
```

Install auditing, WASM packaging, coverage, and FRB codegen tools:
```bash
# RustSec vulnerability scanner (enforced in ./tool/dev.sh ci)
cargo install cargo-audit

# WebAssembly packager (required when rebuilding web/pkg/ via ./tool/dev.sh wasm)
cargo install wasm-pack

# Flutter Rust Bridge code generator (must match flutter_rust_bridge = 2.13.0)
cargo install flutter_rust_bridge_codegen --version 2.13.0

# Optional: Branch/line coverage via LLVM source-based instrumentation
cargo install cargo-llvm-cov
```

---

## 4. Hermetic Standalone Builds & Optional Sibling Repository (`../s3nomi`)

`s3nomi_app` supports two complementary development modes:

```text
parent_dir/
├── s3nomi/               # Optional Sibling: S3-to-Autonomi Gateway, Devnet & Admin CLI
│   ├── Cargo.toml
│   ├── src/              # Gateway, Fjall DbStore/DbWriter, spooler, and CLI binaries
│   └── target/release/   # Compiled 's3nomi' and 'onboard' binaries
└── s3nomi_app/           # Flutter + Rust Zero-Knowledge Client Application (this repo)
    ├── lib/              # Adaptive UI shells, views, transfer coordinators & bridges
    ├── rust/             # Pure-Rust workspace (150 .rs files: 1+111+23+12+2+1) + standalone s3nomi_oob_wasm (6 .rs)
    ├── test/             # 42 fast unit/widget/hygiene suites (43 total Dart suites + test/web/ WASM/browser E2E)
    ├── integration_test/ # 8 desktop & Chrome integration driver suites
    ├── tool/             # dev.sh, generate_frb.sh, build_web_wasm.sh, build_oob_wasm.sh, drive_chrome.sh
    └── scripts/          # Standalone s3nomi --devnet sandbox runner (test_server.sh)
```

### When `../s3nomi` Is Optional vs Needed

1. **Standalone Mode (`../s3nomi` Absent — 100% Hermetic):**
   - `cargo build`, `./tool/dev.sh rust`, `./tool/dev.sh quick`, `./tool/dev.sh ci`, `flutter build {linux,macos,windows,apk,ios,web}`, and all `MockS3Server`-backed driver suites work **out of the box** hermetically without `../s3nomi` or `anvil` (`rust/s3nomi_inspection/build.rs` compiles strictly from committed `fallback/`).
   - [`rust/s3nomi_inspection/build.rs`](rust/s3nomi_inspection/build.rs) compiles the byte-synced [`rust/s3nomi_inspection/fallback/`](rust/s3nomi_inspection/fallback/inspection/mod.rs) tree without requiring any environment flags, and client/WASM binaries never embed upstream server sources.
2. **Sibling Integration Mode (`../s3nomi` or `$S3NOMI_DIR` Present):**
   - **Shared Inspection Sync (`tool/sync_inspection_fallback.sh`):** Synchronizes `rust/s3nomi_inspection/fallback/` with upstream `../s3nomi/src/gateway/inspection/` and `../s3nomi/patches/mimetype/src` (opt-in drift tests run with `S3NOMI_VERIFY_UPSTREAM_SYNC=1`, and `./tool/sync_inspection_fallback.sh --check` checks parity).
   - **Live `--devnet` Daemons (`onboard` & `s3nomi`):** Used by [`scripts/test_server.sh`](scripts/test_server.sh), [`test/support/s3nomi_fixture.dart`](test/support/s3nomi_fixture.dart) (`@Tags(['live-daemon'])` [`test/s3nomi_backend_test.dart`](test/s3nomi_backend_test.dart)), [`integration_test/view_coverage_test.dart`](integration_test/view_coverage_test.dart), and the desktop Dev Sandbox launcher (`rust/src/local_daemon/` behind `rust/src/api/client/local_server.rs`).

---

## 5. Optional: Setting Up `../s3nomi` for Live `--devnet` Testing

`s3nomi --devnet` runs an embedded 25-node Autonomi `LocalDevnet` requiring Foundry's `anvil` binary in `PATH`, and stores metadata in an embedded pure-Rust **Fjall** LSM-tree directory (`--db s3nomi.db`) with zero external database servers:

```bash
# Install OpenSSL build headers (Linux) & Foundry ('anvil')
sudo apt-get update && sudo apt-get install -y libssl-dev pkg-config openssl curl python3
curl -L https://foundry.paradigm.xyz | bash && foundryup
anvil --version

# Place or clone your s3nomi gateway checkout alongside s3nomi_app (or export S3NOMI_DIR)
cd ..
git clone <your-s3nomi-repo-url> s3nomi
cd s3nomi && cargo build --release
ls -la target/release/onboard target/release/s3nomi
```

> [!TIP]
> If your `s3nomi` checkout lives outside `../s3nomi`, export `S3NOMI_DIR=/absolute/path/to/s3nomi` (and optionally `ONBOARD_BIN` / `S3NOMI_BIN`). After upstream changes to `s3nomi/src/gateway/inspection.rs`, run [`./tool/sync_inspection_fallback.sh`](tool/sync_inspection_fallback.sh) to keep standalone fallback sources byte-identical.

---

## 6. Setting Up `s3nomi_app`

```bash
cd s3nomi_app
flutter pub get
flutter doctor -v
```

If you modify `#[flutter_rust_bridge::frb]` signatures in `rust/src/api/*` or the `771`-key localization catalogs across `6` locales in `lib/src/l10n/app_{en,es,ar,zh,ru,hi}.arb`:
```bash
./tool/dev.sh codegen
./tool/dev.sh wasm   # Required whenever rust/src/api/* changes Web FFI exports/hash
```

---

## 7. Running & Deploying the Application

### Native Desktop
```bash
flutter run -d linux
flutter run -d macos
flutter run -d windows
```

### Darwin App Store Connect & TestFlight Export Compliance (iOS / macOS)
Because `s3nomi_app` compiles custom non-OS Rust payload cryptography (`ChaCha20-Poly1305`, `Argon2id`, and `BLAKE3` under `rust/src/crypto_v3/`), both [`ios/Runner/Info.plist`](ios/Runner/Info.plist) and [`macos/Runner/Info.plist`](macos/Runner/Info.plist) declare `ITSAppUsesNonExemptEncryption = true` (`<true/>`) and intentionally omit `ITSEncryptionExportComplianceCode` from source control. [`ios/Runner/Info.plist`](ios/Runner/Info.plist) also sets `UIFileSharingEnabled = false` and `LSSupportsOpeningDocumentsInPlace = false`, keeping private vault/profile/guardian files isolated under `Library/Application Support/s3nomi/` (`NSFileProtectionComplete` + `NSURLIsExcludedFromBackupKey = true` + `com.apple.metadata:com_apple_backup_excludeItem` backup exclusion).

Before submitting commercial or TestFlight builds to App Store Connect:
1. Complete your distribution entity's U.S. BIS encryption self-classification / Encryption Registration Number (ERN) / notification requirements under ECCN `5D002` (15 C.F.R. § 740.17(b) / § 742.15(b) / § 740.13(e); see [`COMPLIANCE.md`](COMPLIANCE.md)).
2. Obtain the `ITSEncryptionExportComplianceCode` UUID issued by App Store Connect for your app record.
3. Inject `<key>ITSEncryptionExportComplianceCode</key><string>...</string>` during your release packaging (for example, via an untracked Xcode `.xcconfig` build setting or CI archive step) rather than committing placeholder compliance codes to the repository.

### Web (`256 MiB` Shared-Memory WASM + Cross-Origin Isolation)
The Web build runs `64 MiB` Argon2id KDF and `8 MiB` streaming AEAD transfers on Web Workers backed by `SharedArrayBuffer` (`4096` pages / `256 MiB` bounded shared WebAssembly linear memory):
```bash
# Interactive Chrome run
flutter run -d chrome

# Production Web bundle (256 MiB threaded main WASM + < 1.4 MiB single-threaded OOB WebRTC Direct sidecar, 0 CDN requests)
./tool/build_web_wasm.sh
./tool/build_oob_wasm.sh
flutter build web --release --no-web-resources-cdn
cmp -s web/flutter_service_worker.js build/web/flutter_service_worker.js
./tool/dev.sh web-manifest --dir build/web
./tool/dev.sh web-manifest --dir build/web --check
```
*(Flutter `>=3.47.0` deprecated `--pwa-strategy` and no longer auto-generates `flutter_service_worker.js`; the `cmp -s` check ensures the shipped worker is always our custom `web/flutter_service_worker.js`. On older Flutter SDKs that still overwrite it, pass `--pwa-strategy=none`.)*

> [!IMPORTANT]
> **Mandatory Production Web & Reverse-Proxy Headers:**
> 1. **Web Host (`build/web/`):** Emit `Cross-Origin-Opener-Policy: same-origin`, `Cross-Origin-Embedder-Policy: require-corp`, and `Cross-Origin-Resource-Policy: same-origin` so `SharedArrayBuffer` activates on first load without a Service Worker reload. On static hosts lacking native headers, [`web/mini-coi.js`](web/mini-coi.js) captures `d.currentScript` synchronously, exposes `window.__s3nomiCoiRegistration`, and registers with `updateViaCache: 'none'` (also served as [`web/flutter_service_worker.js`](web/flutter_service_worker.js)), while [`web/index.html`](web/index.html) awaits `navigator.serviceWorker.ready` (plus a `150ms` post-ready reload window and `COI_SW_FALLBACK_TIMEOUT_MS = 8000`) and displays an accessible `#s3nomi-coi-diagnostic` `role="alert"` banner if `!window.crossOriginIsolated`.
> 2. **`s3nomi` Gateway Reverse Proxy & Isolated `https://s3nomi.link` Share Origin:** When connecting cross-origin from a browser to `s3nomi`, front the gateway with [`deploy/nginx/s3nomi.conf`](deploy/nginx/s3nomi.conf) or [`deploy/caddy/Caddyfile`](deploy/caddy/Caddyfile) to handle `OPTIONS` preflights, isolate `/s/*`, `/share.html`, `/share.js`, and read-only `GET`/`HEAD` `/_s3nomi/shares/*` onto **`https://s3nomi.link`** (`404` on `/index.html` on `s3nomi.link`; `404` on `/s/*`, `/share.{html,js}`, and `/_s3nomi/shares/*` on `app.s3nomi.net`), emit `Cross-Origin-Resource-Policy: cross-origin`, include `x-s3nomi-share-revoke-token` in `Access-Control-Allow-Headers`, and explicitly list all `26` exposed headers (`ETag`, `Date`, `Retry-After`, `Content-Range`, `Accept-Ranges`, `Content-Length`, `x-amz-request-id`, `x-amz-meta-datamap`, `x-amz-meta-batch-offset`, `x-amz-meta-file-length`, `x-amz-meta-standalone`, `x-amz-meta-s3n-bind`, `x-s3nomi-tenant-id`, `x-s3nomi-tenant-used-bytes`, `x-s3nomi-tenant-quota-bytes`, `x-s3nomi-tenant-monthly-used-bytes`, `x-s3nomi-tenant-monthly-quota-bytes`, `x-s3nomi-has-more`, `x-s3nomi-next-cursor`, `x-s3nomi-stream`, `x-s3nomi-pending-notices`, `x-s3nomi-deactivation-reason`, `x-s3nomi-versioning-mode`, `x-s3nomi-spooled`, `x-s3nomi-share-expires-at-ms`, and `x-s3nomi-share-remaining-opens`) in `Access-Control-Expose-Headers` (browsers do not expand `x-s3nomi-*` prefix wildcards).
> 3. **Web Redeploy Cache Coherency & Nginx Header Inheritance:** Serve `index.html`, `flutter_bootstrap.js`, `flutter.js`, `mini-coi.js`, `flutter_service_worker.js`, `manifest.json`, `version.json`, and un-hashed Dart/WASM entrypoints (`main.dart.js`, `main.dart.wasm`, `main.dart.mjs`, [`web/pkg/rust_lib_s3nomi_app.js`](web/pkg/rust_lib_s3nomi_app.js), [`web/pkg/rust_lib_s3nomi_app_bg.wasm`](web/pkg/rust_lib_s3nomi_app_bg.wasm), [`web/pkg-oob/s3nomi_oob_wasm.js`](web/pkg-oob/s3nomi_oob_wasm.js), and [`web/pkg-oob/s3nomi_oob_wasm_bg.wasm`](web/pkg-oob/s3nomi_oob_wasm_bg.wasm), served under `/pkg/` and `/pkg-oob/` in `build/web/`) with `Cache-Control: no-cache, must-revalidate` (retaining `ETag` / `Last-Modified` for `304 Not Modified` revalidation) so returning clients never mix stale JS/WASM ABI bundles after a redeploy. In Nginx ([`deploy/nginx/s3nomi.conf`](deploy/nginx/s3nomi.conf)), any `location` block containing `add_header` suppresses all `server`-level `add_header` directives, so the entrypoint `location` block explicitly re-declares `Strict-Transport-Security`, `Referrer-Policy`, `X-Content-Type-Options`, `Cross-Origin-Opener-Policy`, `Cross-Origin-Embedder-Policy`, and `Cross-Origin-Resource-Policy` with `always`.
> 4. **Reverse-Proxy Upstream Timeout Sizing (`32.4`):** The client scales S3 data-plane wall-clock timeouts with payload size (`S3HttpClient::upload_timeout_for` in [`rust/src/s3_client/retry.rs`](rust/src/s3_client/retry.rs): `300s` base + `payload_bytes / 512 KiB/s` + a `120s` extra window for `x-s3nomi-sync: true` decentralized Autonomi commits), so a multi-ten-GiB `CompleteMultipartUpload` assembly or a congested sync commit legitimately runs for **hours**. Both reference gateway configs therefore set the S3 data-plane upstream response ceiling to **`3600s`** (`proxy_read_timeout` / `proxy_send_timeout` in Nginx; `read_timeout` / `write_timeout` / `response_header_timeout` in Caddy) while keeping connection establishment fast-fail (`proxy_connect_timeout 10s` / `dial_timeout 10s`). Do **not** shrink these back toward the default `60s`/`600s` when copying the configs: the proxy would answer `504 Gateway Time-out` mid-assembly while the gateway is still committing parts, and a client-side `504` on `CompleteMultipartUpload` is an *indeterminate* outcome the client must reconcile via composite-ETag `HeadObject` probes instead of a clean failure. **Fixed-timeout CDN caveat:** managed CDN/edge proxies (e.g. Cloudflare's `100s` read timeout) cannot be raised to `3600s`; behind such a proxy, prefer the gateway's default **fast-mode spooling** (asynchronous Autonomi commit returns before the CDN window closes) plus the client's `60s` manifest polling to observe eventual materialization, or bypass the CDN for the `PUT`/`POST ?uploadId=` data plane, rather than relying on long synchronous upstream windows.

### Gateway Spool Retention & Orphaned Multipart Upload Lifecycle
- **Client-Side Best-Effort Unload & Post-Connect Cleanup:**
  - During normal runtime failures or user cancellations, Rust RAII guards (`StreamingUploadCore` and `MultipartAbortGuard`) immediately issue `AbortMultipartUpload` (`DELETE /{bucket}/{key}?uploadId=...`).
  - On Web browsers, [`registerWebUnloadCancelHook`](lib/src/utils/web/web_lifecycle.dart) listens for `pagehide` and `beforeunload`, cancels in-flight transfers, and fires best-effort `keepalive: true` CORS `DELETE` requests for active multipart uploads on the session's endpoint (pre-signed in memory without exposing `secret_key`; reverse proxies must allow `DELETE` and `Authorization, x-amz-date, x-amz-content-sha256` as configured in [`deploy/nginx/s3nomi.conf`](deploy/nginx/s3nomi.conf)).
  - After connecting to a bucket, [`ConnectionAuthController`](lib/src/views/connection/connection_auth_controller.dart) runs a non-blocking background sweep (`cleanupStaleMultipartUploads`) via `GET /{bucket}?uploads=` that aborts orphaned multipart uploads older than **`24 hours`** (`86,400s`) while preserving recent uploads, entries with missing/unparseable `<Initiated>` timestamps, and any active local `uploadId`. If a gateway returns `404 NoSuchBucket` or `501 NotImplemented` for `ListMultipartUploads`, the sweep exits gracefully without disrupting the session.
- **Server-Side Spool Bounds & Retention Guidance:**
  - Browser tab kills, mobile `SIGKILL`/Jetsam termination, or `> 20s` network outages can still leave orphaned `8 MiB` multipart segments in the gateway's `spool/` directory until the next client connect sweep—or indefinitely if a client never reconnects.
  - Size gateway disk capacity and `--max-spool-gb` (default `20` GiB in the local dev sandbox, see §8 below) to accommodate peak concurrent multi-part spools, and configure gateway-side multipart/spool retention policies with at least a **`>= 24h`** grace window so long-running multi-gigabyte uploads are not evicted prematurely before client sweeps or server-side GC reclaim true orphans.

---

## 8. Launching a Local S3nomi Devnet Server

### Method A: In-App Developer Sandbox Launcher (Desktop Debug / `--dart-define=S3NOMI_ENABLE_DEV_SERVER=true`)
1. Launch desktop debug mode (`flutter run -d linux` with `../s3nomi` built, or pass `--dart-define=S3NOMI_ENABLE_DEV_SERVER=true`; hidden on Web, Android, iOS, and end-user release builds).
2. On **Connection & Vault**, enter a loopback endpoint (e.g. `http://127.0.0.1:8080`) and click **"Start Local S3nomi Server (Dev Sandbox)"** (`AppKeys.btnStartLocalServer`).
3. `rust/src/local_daemon/` provisions or reuses `s3nomi_srv_<port>`, runs `onboard --db ... --quota-gb 20`, spawns `s3nomi --devnet ... --max-spool-gb 20`, polls `/metrics`, and auto-populates the credentials form. Closing the app calls `session.stopSpawnedServer()`, stopping the daemon gracefully while **preserving** `s3nomi.db` and `spool/` across restarts until you click **Reset Dev Sandbox DB** (`shutdownAndCleanupServer`).

### Method B: Standalone Script Runner
```bash
./scripts/test_server.sh 9120 dev-tenant dev-bucket 50
source /tmp/s3nomi_srv_9120/credentials.env
curl -s "http://127.0.0.1:9120/metrics" | grep "s3nomi_spool_max_bytes"
```

---

## 9. Verification & Test Suites (`./tool/dev.sh`)

```bash
# 1. Rust workspace + OOB WASM sidecar unit tests + clippy
./tool/dev.sh rust

# 2. Fast parallel Dart, widget & hygiene tests (all 42 fast suites in test/, building --profile dev-ffi once)
./tool/dev.sh quick

# 3. Single cone inner-loop check (<15s)
./tool/dev.sh quick test/repo_hygiene_test.dart

# 4. Full 7-stage pre-PR CI gate, headless browser E2E & Linux runner smoke
./tool/dev.sh ci
./tool/dev.sh web-e2e
./tool/dev.sh linux-smoke

# 5. Live s3nomi --devnet backend suite & differential S3 wire contract tests
flutter test --no-pub test/s3_wire_differential_mock_test.dart
flutter test --preset live-daemon
```

### External S3 CLI Path-Style Configuration (`aws-cli`, AWS SDKs, `rclone`)
Modern S3 CLIs and SDKs default to virtual-hosted `{bucket}.s3.s3nomi.net` URLs. Configure **explicit path-style addressing** when connecting directly to `https://s3.s3nomi.net`:
```ini
# ~/.aws/config (aws-cli v2)
[profile s3nomi]
endpoint_url = https://s3.s3nomi.net
s3 =
    addressing_style = path
```
- **AWS SDKs:** set `force_path_style = true` (Rust/JS/Go/Python S3 client config).
- **`rclone` / `restic`:** pass `-o s3.bucket-lookup=path` (or `bucket_lookup = path` in `rclone.conf`).
- **Dual-Origin Web Integrity Audit:** run `s3nomi-cli audit-web` (audits both `https://app.s3nomi.net` and `https://s3nomi.link` against the 2-of-2 `Ed25519 + ML-DSA-65` signed `release-manifest.v1.json` + Autonomi `Pointer` witness).

### Desktop & Chrome Integration Driver Suites (`integration_test/`)
```bash
# 1. FFI & session smoke driver
flutter test -d linux integration_test/simple_test.dart

# 2. Multi-shell rendering & navigation driver (Material 3, Cupertino, Fluent UI)
flutter test -d linux integration_test/platform_shells_driver_test.dart

# 3. Live end-to-end user journey against s3nomi --devnet (skips cleanly if ../s3nomi absent)
flutter test -d linux integration_test/view_coverage_test.dart

# 4. WCAG 2.1 AAA semantics, 48x48 dp tap targets & 2.0x text-scaling driver
flutter test -d linux integration_test/accessibility_driver_test.dart

# 5. Color presets, light/dark modes & responsive layout breakpoint driver
flutter test -d linux integration_test/theme_and_responsive_driver_test.dart

# 6. Error boundaries, SSRF/entropy rejection & diagnostic redaction driver
flutter test -d linux integration_test/error_handling_driver_test.dart

# 7. Folder upload timeout, cancellation & worker pool recovery driver
flutter test -d linux integration_test/folder_upload_timeout_driver_test.dart

# 8. Visual end-to-end walkthrough driver (Linux or './tool/drive_chrome.sh walkthrough')
flutter test -d linux integration_test/live_driver_walkthrough_test.dart
```

---

## 10. Troubleshooting Common Issues

### 1. `"Bad state: s3nomi failed health check on port X within 90s"`
- **Cause:** A lingering `anvil` or `s3nomi` process from an aborted run is holding ports or the Fjall lock (note: `S3nomiTestFixture` waits up to `90s`, `start_local_s3nomi_gateway` waits up to `35s`, and `scripts/test_server.sh` waits up to `30s`).
- **Remedy:** `killall -9 anvil s3nomi 2>/dev/null || true` and verify with `pgrep -a -f "anvil|s3nomi"`.

### 2. Port Contention During Live `--devnet` Tests
- **Cause:** Running multiple 25-node `s3nomi --devnet` clusters concurrently exhausts local UDP/TCP ports.
- **Remedy:** Always run `@Tags(['live-daemon'])` suites via `flutter test --preset live-daemon` (configured with `concurrency: 1` in [`dart_test.yaml`](dart_test.yaml)); fast unit/widget tests exclude `live-daemon` automatically via `./tool/dev.sh quick`.

### 3. `flutter_rust_bridge_codegen` or `web/pkg` Parity Mismatch
- **Cause:** `flutter_rust_bridge_codegen` CLI version differs from `2.13.0`, or `rust/src/api/*` changed without rebuilding `web/pkg/`.
- **Remedy:**
  ```bash
  cargo install flutter_rust_bridge_codegen --version 2.13.0 --force
  ./tool/dev.sh codegen
  ./tool/dev.sh wasm
  ```

### 4. Importing `package:flutter/material.dart` or Raw `Key('...')` Fails Hygiene Tests
- **Cause:** `s3nomi_app` enforces decoupled `package:material_ui/material_ui.dart` and `package:cupertino_ui/cupertino_ui.dart` imports ([`test/repo_hygiene_test.dart`](test/repo_hygiene_test.dart)) and centralized `AppKeys` constants ([`test/widget_keys_hygiene_test.dart`](test/widget_keys_hygiene_test.dart)).
- **Remedy:** Replace framework Material/Cupertino imports with `package:material_ui` / `package:cupertino_ui` and move widget keys into [`lib/src/constants/widget_keys.dart`](lib/src/constants/widget_keys.dart).

### 5. Linux Pure-Wayland Startup (`31.11`)
- **Pure-Wayland Sessions:** [`linux/runner/main.cc`](linux/runner/main.cc) honors any explicit non-empty `GDK_BACKEND` override without restricting `gdk_set_allowed_backends()`. When unset, it prefers `"x11,wayland"` if `DISPLAY` is non-empty (avoiding Mesa/XWayland EGL stalls) and falls back cleanly to `"wayland"` on pure-Wayland systems without XWayland.
- **No OS Keychain Storage (`45.1`):** [`lib/main.dart`](lib/main.dart) restores only non-sensitive `SharedPreferences` pre-`runApp()` via `restorePreferencesIntoSession`. The pre-`33.1` wipe-only OS Keychain / Keystore scrubber stack has been removed.

### 6. Enterprise Proxies & Private OS CA Roots (`31.9`)
- **Loopback Proxy Bypass:** `S3HttpClient` ([`rust/src/s3_client.rs`](rust/src/s3_client.rs)) configures `reqwest::Proxy::custom(resolve_proxy_for_url)` to unconditionally bypass `HTTP_PROXY` / `HTTPS_PROXY` / `ALL_PROXY` for loopback targets (`127.0.0.0/8`, `::1`, `::ffff:127.0.0.0/8`, `localhost`, `*.localhost`) while honoring `NO_PROXY` for remote endpoints, and initializes the shared client fallibly via `OnceLock<Result<ReqwestClient, String>>` (`Policy::none()` always enforced).
- **Private Enterprise Root CAs & Strict PQ-TLS Pinning:** Official endpoints (`s3nomi.net`, `*.s3nomi.net`, `s3nomi.link`, and `*.s3nomi.link`) pin strictly to WebPKI roots + TLS 1.3 `X25519MLKEM768` (`0x11ec`) by default (`0` OS enterprise roots unless `allow_enterprise_os_roots` is explicitly enabled, which displays *"TLS Inspection Active — Post-Quantum Transport Not End-to-End"*). Non-official self-hosted gateways trust host OS trust stores (`rustls-native-certs`) alongside Mozilla's bundled WebPKI roots (`webpki-roots`) via `reqwest` `rustls-tls-no-provider` (`rustls` `aws_lc_rs` `prefer-post-quantum`).

### 7. Ostree Linux (`/home -> /var/home`) & Android (`/sdcard`) Mount Symlinks (`31.10`)
- **Cause:** Immutable Linux distributions (Fedora Silverblue/Kinoite ostree `/home -> /var/home`) and Android external storage (`/sdcard -> /storage/self/primary -> /storage/emulated/0`) place valid user home/downloads directories behind OS-managed top-level symlinks.
- **Behavior:** `normalize_platform_system_root_path` ([`rust/src/fs_security.rs`](rust/src/fs_security.rs)) safely resolves allowlisted system/mount-point ancestor symlinks up to `4` hops only after verifying trusted ownership (`uid == 0`, or `0` / `1000` on Android) and non-world-writable directory permissions, while preserving strict leaf `O_NOFOLLOW` + `(dev, ino)` anti-TOCTOU checks on user files.

### 8. `chrono` Removal & `cargo audit --deny warnings` Cleanliness (`31.11`)
- **Background:** `chrono` (and transitive `iana-time-zone` / `num-traits`) were removed from `rust/Cargo.toml` and `rust/Cargo.lock` to remediate `RUSTSEC-2026-0543` and replaced with the zero-dependency Howard Hinnant UTC/RFC 3339 module [`rust/src/utc_time.rs`](rust/src/utc_time.rs).
- **Remedy:** Keep `chrono` absent from `rust/Cargo.toml` (enforced by [`test/repo_hygiene_test.dart`](test/repo_hygiene_test.dart)) and run `./tool/dev.sh ci --skip-wasm` (or `cargo audit --deny warnings` inside `rust/`).

### 9. Windows Local Daemon (`WSL2` / Docker), `FAT32`/`exFAT` Exports & Case/NFC Collisions
- **Windows `local_daemon` Guidance:** The `s3nomi` gateway/devnet server binary is Linux/Unix-only; on Windows, `rust/src/local_daemon/` surfaces `windows_local_daemon_guidance_message` directing local-sandbox operators to run `s3nomi` inside **WSL2** or **Docker** (bound to `127.0.0.1`) or connect to a remote `https://s3.s3nomi.net` endpoint.
- **`FAT32` / `exFAT` Removable Media Warning:** Exporting `.s3nomi-kit` or `.s3nomi-guardian` files to NTFS/ReFS applies Protected Owner-Only DACLs (`SE_DACL_PROTECTED`, stripping `Users` / `Authenticated Users` / `Everyone`) and `FILE_ATTRIBUTE_NOT_CONTENT_INDEXED`; exporting onto `FAT32` / `exFAT` USB drives (`FILE_PERSISTENT_ACLS == 0`) returns `PrivateAclDisposition::NonPersistentAclVolume` so the UI/CLI warns that the target volume lacks OS user ACLs.
- **Running-`.exe` Updates & Case/NFC Download Collisions:** Windows self-updates swap live binaries via `<filename>.s3nomi-old.<pid>` rename-aside (`rust/src/updater/extract.rs`), and multi-file downloads (`FolderDownloadCoordinator` across POSIX/Android SAF/Web and `s3nomi-cli sync`) fail closed pre-flight when two S3 keys collapse under Unicode NFC + case-folding on case-insensitive destinations (`Windows`, `macOS`, `iOS`, `Android`, `Web`, and probed case-insensitive mounts).
