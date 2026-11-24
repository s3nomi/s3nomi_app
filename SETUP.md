# Developer & Runtime Setup Guide

This guide documents the setup process, system dependencies, local development environment, testing procedures, and troubleshooting steps for the **S3nomi Client Application (`s3nomi_app`)**.

---

## 1. System Requirements

### Host Operating Systems
- **Linux:** Ubuntu 22.04 LTS / 24.04 LTS, Debian 12+, Fedora 39+, Arch Linux (x86_64, aarch64)
- **macOS:** macOS 13 (Ventura) or macOS 14 (Sonoma) (Apple Silicon M-series or Intel x86_64)
- **Windows:** Windows 10 / 11 (64-bit)
- **Web:** Modern Chromium-based browsers (Chrome, Edge, Brave), Firefox 120+, Safari 17+ (requires WebAssembly and `SharedArrayBuffer` support)

### Software & SDK Versions
- **Flutter SDK:** Version `3.47.0+` (`stable` channel providing Dart `^3.13.0` as specified in `pubspec.yaml`)
- **Dart SDK:** Version `^3.13.0` (bundled with Flutter)
- **Rust Toolchain:** Version `1.85+` (both `stable` and `nightly` channels required for development and coverage testing)
- **Foundry (`anvil`):** Required at runtime for local `s3nomi --devnet` P2P/EVM sandboxes (`curl -L https://foundry.paradigm.xyz | bash && foundryup`)
- **Clang & LLVM:** Clang `14+` / LLVM `14+` (required by `flutter_rust_bridge_codegen` and native C-ABI bindings)
- **CMake & Ninja:** CMake `3.22+`, Ninja `1.10+` (required for native desktop runners)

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
  libpulse-dev \
  curl \
  git
```

### macOS
Ensure Xcode and Command Line Tools are installed:
```bash
xcode-select --install
brew install cmake ninja
```

### Windows
1. Install [Visual Studio 2022](https://visualstudio.microsoft.com/) with the **"Desktop development with C++"** workload selected.
2. Ensure CMake and Ninja are installed and available in `PATH`.

---

## 3. Installing Rust & Toolchain Extensions

Install `rustup` if not already installed:
```bash
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
source "$HOME/.cargo/env"
```

Install both the stable and nightly toolchains:
```bash
rustup default stable
rustup toolchain install nightly
```

Install code coverage, auditing, and bridge generator tools:
```bash
# Cargo Tarpaulin for Linux code coverage analysis
cargo install cargo-tarpaulin

# Cargo LLVM-Cov for branch coverage analysis
cargo install cargo-llvm-cov

# Cargo Audit for vulnerability scanning against the RustSec Advisory Database
cargo install cargo-audit

# Flutter Rust Bridge code generator (must match flutter_rust_bridge = 2.13.0 in pubspec.yaml & rust/Cargo.toml)
cargo install flutter_rust_bridge_codegen --version 2.13.0
```

---

## 4. Sibling Repository Setup (`../s3nomi`)

`s3nomi_app` is engineered to work directly alongside the companion **`s3nomi`** gateway repository in a shared parent directory (`../s3nomi`, or overridden via the `S3NOMI_DIR` environment variable):

```text
parent_dir/
├── s3nomi/               # S3-to-Autonomi Gateway, Devnet & Admin CLI (Required Sibling)
│   ├── Cargo.toml
│   ├── src/              # Gateway, Fjall DbStore/DbWriter, spooler, and CLI binaries
│   └── target/release/   # Compiled 's3nomi' and 'onboard' binaries
└── s3nomi_app/           # Flutter + Rust Zero-Knowledge Client Application (this repo)
    ├── lib/              # Flutter UI presentation layer & platform shells
    ├── rust/             # Pure-Rust domain core, DRM vault & FFI bridge
    ├── test/             # Headless unit, widget, and live backend tests
    ├── integration_test/ # Native desktop driver end-to-end integration tests
    └── scripts/          # Automated test servers and development utilities
```

### Why `../s3nomi` Is Required at Compile Time and Test Time

1. **Compile-Time DRM Code Vault (`rust/build.rs`):**
   - During `cargo build` / `cargo test` / `flutter build`, `rust/build.rs` scans `../../s3nomi` (or `$S3NOMI_DIR`) for all 42 source, test, benchmark, and manifest files, encrypts them using ChaCha20-Poly1305 AEAD with per-file keyed BLAKE3 subkeys (`b"s3nomi-drm-vault-aead-v2:"`) and a 4-share XOR split master key, and embeds them into `VAULT_FILES` (`OUT_DIR/vault_data.rs`).
   - Unit tests in `rust/src/drm/vault.rs` (`test_vault_is_populated_with_s3nomi_files`) and widget tests in `test/secure_code_view_test.dart` verify that `VAULT_FILES` is non-empty and contains the encrypted `s3nomi` codebase.
2. **Runtime & End-to-End Integration Tests (`onboard` & `s3nomi` Binaries):**
   - `scripts/test_server.sh`, `test/test_helpers/s3nomi_fixture.dart`, and the in-app **Launch Local Gateway** orchestrator (`rust/src/api/client/local_server.rs`) execute `../s3nomi/target/release/onboard` and `../s3nomi/target/release/s3nomi` (or paths specified via `$ONBOARD_BIN`, `$S3NOMI_BIN`, or `$S3NOMI_DIR`).

---

## 5. Step-by-Step Instructions to Set Up `../s3nomi`

Before building or testing `s3nomi_app` on a fresh machine, set up `../s3nomi` first:

### Step 5.1: Install Backend System Prerequisites & Foundry (`anvil`)
`s3nomi --devnet` uses an embedded Autonomi `LocalDevnet` that requires Foundry's `anvil` local EVM node binary in `PATH`, plus OpenSSL headers (`s3nomi` uses the embedded pure-Rust **Fjall** LSM-tree storage engine for `--db s3nomi.db` and requires no external database packages):
```bash
sudo apt-get update
sudo apt-get install -y libssl-dev pkg-config openssl curl python3

# Install Foundry (provides 'anvil' required for s3nomi --devnet)
curl -L https://foundry.paradigm.xyz | bash
foundryup
anvil --version
```

### Step 5.2: Clone & Build `../s3nomi`
Ensure `s3nomi` and `s3nomi_app` sit side by side in the same parent directory (`onboard --db <dir>` and `s3nomi --db <dir>` automatically create and initialize the Fjall LSM-tree directory `s3nomi.db`):
```bash
cd ..
git clone https://github.com/autonomi/s3nomi.git
cd s3nomi

# Compile release binaries ('s3nomi' and 'onboard')
cargo build --release
```

Verify that both required executables exist:
```bash
ls -la ../s3nomi/target/release/onboard ../s3nomi/target/release/s3nomi
```

> [!TIP]
> If your `s3nomi` checkout is located somewhere other than `../s3nomi`, export `S3NOMI_DIR=/absolute/path/to/s3nomi` (and optionally `ONBOARD_BIN` / `S3NOMI_BIN`) before building or testing `s3nomi_app`.

---

## 6. Setting Up `s3nomi_app`

### Step 1: Clone and Enter Directory
```bash
cd s3nomi_app
```

### Step 2: Fetch Flutter Packages
```bash
flutter pub get
```

### Step 3: Verify Flutter Environment
```bash
flutter doctor -v
```
Ensure that the desktop toolchains for your platform (Linux, macOS, or Windows) are marked with checkmarks.

### Step 4: Re-generate Flutter Rust Bridge (Optional / After Rust API edits)
If you modify functions marked with `#[flutter_rust_bridge::frb]` in `rust/src/api/`:
```bash
./tool/generate_frb.sh
```
This runs `flutter_rust_bridge_codegen generate` and applies verified post-codegen bindings without mutating tracked files from `rust/build.rs`, updating:
- Dart bindings: `lib/src/rust/api/*.dart` and `lib/src/rust/frb_generated.dart`
- Rust C-ABI glue: `rust/src/frb_generated.rs`

---

## 7. Running the Application

### Running on Native Desktop

#### Linux Desktop
```bash
flutter run -d linux
```

#### macOS Desktop
```bash
flutter run -d macos
```

#### Windows Desktop
```bash
flutter run -d windows
```

### Running & Deploying on Web
The Web build relies on Web Workers and `SharedArrayBuffer` (`4096` pages / `256 MiB` bounded shared WebAssembly linear memory) for zero-knowledge 64 MiB Argon2id KDF and 8 MiB streaming AEAD transfers:
```bash
# Development run in Chrome
flutter run -d chrome

# Production Web build (compiles 256 MiB-capped WASM + Flutter Web bundle)
./tool/build_web_wasm.sh
flutter build web --release
```
> [!IMPORTANT]
> **Mandatory Production Web & Reverse-Proxy Headers:**
> 1. **Web Host (`build/web/`):** Configure your HTTP server to emit `Cross-Origin-Opener-Policy: same-origin`, `Cross-Origin-Embedder-Policy: require-corp`, and `Cross-Origin-Resource-Policy: same-origin` so `SharedArrayBuffer` activates on first load without requiring a Service Worker reload (`web/mini-coi.js` and `web/flutter_service_worker.js` provide unified fallback isolation and legacy Flutter cache cleanup on static hosts).
> 2. **`s3nomi` Gateway Reverse Proxy:** When the Web client connects cross-origin to an `s3nomi` gateway, front `s3nomi` with [`deploy/nginx/s3nomi.conf`](deploy/nginx/s3nomi.conf) or [`deploy/caddy/Caddyfile`](deploy/caddy/Caddyfile) to handle `OPTIONS` preflights, emit `Cross-Origin-Resource-Policy: cross-origin`, and explicitly expose `ETag`, `Content-Range`, `Accept-Ranges`, `Content-Length`, `x-amz-request-id`, `x-amz-meta-datamap`, `x-amz-meta-batch-offset`, `x-amz-meta-file-length`, `x-s3nomi-tenant-id`, `x-s3nomi-tenant-used-bytes`, `x-s3nomi-tenant-quota-bytes`, `x-s3nomi-tenant-monthly-used-bytes`, and `x-s3nomi-tenant-monthly-quota-bytes` in `Access-Control-Expose-Headers` (note: browsers do not treat `x-s3nomi-*` as a prefix wildcard).

---

## 8. Launching a Local S3nomi Devnet Server

There are two primary ways to run against a real local backend during interactive development:

### Method A: Automated In-App Developer Sandbox Launcher (Desktop Debug / `--dart-define=S3NOMI_ENABLE_DEV_SERVER=true`)
1. Launch the desktop app in debug mode (`flutter run -d linux` with `../s3nomi` built, or pass `--dart-define=S3NOMI_ENABLE_DEV_SERVER=true` on desktop builds; hidden on Web, Android, iOS, and production end-user releases).
2. On the **Connection & Vault** screen, specify your desired port (e.g. `http://127.0.0.1:8080`).
3. Under **Developer Sandbox (Local --devnet)**, click **"Start Local S3nomi Server (Dev Sandbox)"** (`btn_start_local_server`).
4. The pure-Rust orchestrator will:
   - Run `onboard` to create or reuse the local sandbox tenant database (`s3nomi_srv_<port>`).
   - Spawn `s3nomi --devnet` with 25 local P2P nodes and Anvil.
   - Poll `/metrics` until healthy.
   - Automatically pre-populate your Access Key, Secret Key, and Tenant into the form fields (closing the app stops the daemon gracefully while preserving `s3nomi.db` and `spool/` across restarts until OS temp cleanup or clicking **Reset Dev Sandbox DB**).
5. Click **"Connect to Gateway"** (`btn_connect`).

### Method B: Standalone Script Runner
Use the provided script [`scripts/test_server.sh`](scripts/test_server.sh):
```bash
# Usage: ./scripts/test_server.sh <port> <tenant> <bucket> <quota_gb>
./scripts/test_server.sh 9120 dev-tenant dev-bucket 50

# Source the generated environment variables:
source /tmp/s3nomi_srv_9120/credentials.env

# Verify server metrics:
curl -s "http://127.0.0.1:9120/metrics" | grep "s3nomi_spool_max_bytes"
```

---

## 9. Running Verification & Test Suites

The codebase is governed by strict test coverage:

### 1. Static Analysis
Verify that zero lint warnings or static analysis errors exist:
```bash
flutter analyze
```

### 2. Rust Unit Tests
Run all 73 unit tests in the Rust engine:
```bash
cd rust
cargo test
cd ..
```

### 3. Rust Code Coverage (Tarpaulin)
Measure statement and branch coverage across hand-written Rust domain code:
```bash
cd rust
cargo tarpaulin --out Stdout --skip-clean
cd ..
```
*Hand-written Rust line coverage exceeds 98.2% (excluding auto-generated `frb_generated.rs`).*

### 4. Flutter Unit & Widget Tests
Run the 47 unit and widget tests sequentially (using `--concurrency=1` to prevent socket collisions between live devnet test fixtures):
```bash
flutter test --concurrency=1 test/
```

### 5. Native Desktop Integration Driver Tests (`integration_test/`)
Run the 4 dedicated integration driver suites on a live desktop window target:

```bash
# 1. Platform Shells Driver: Tests Material, Cupertino, and Fluent UI shell transitions
flutter test -d linux integration_test/platform_shells_driver_test.dart

# 2. View Coverage Driver: Tests complete end-to-end user journeys against a live devnet
flutter test -d linux integration_test/view_coverage_test.dart

# 3. Accessibility Driver: Tests WCAG 2.1 AAA compliance, 48dp touch targets, and 2.0x font scaling
flutter test -d linux integration_test/accessibility_driver_test.dart

# 4. Folder Upload Timeout Driver: Tests S3 400 Bad Request / RequestTimeout non-blocking recovery
flutter test -d linux integration_test/folder_upload_timeout_driver_test.dart
```

---

## 10. Troubleshooting Common Issues

### 1. "Bad state: s3nomi failed health check on port X within 45s"
- **Cause:** A lingering `anvil` or `s3nomi` process from a previously aborted test run is still holding local sockets.
- **Remedy:** Kill orphan processes using:
  ```bash
  killall -9 anvil s3nomi 2>/dev/null || true
  ```
- **Verification:** Ensure no processes remain: `pgrep -a -f "anvil|s3nomi"`

### 2. "Transport error: Setup failed: Failed to create dual-stack network nodes"
- **Cause:** Running multiple live devnet tests concurrently causes local port contention across the 25 embedded Autonomi peer-to-peer nodes.
- **Remedy:** Always run tests that spin up live fixtures with `--concurrency=1`:
  ```bash
  flutter test --concurrency=1 test/
  ```

### 3. `flutter_rust_bridge_codegen` Version Mismatch
- **Cause:** The installed CLI version does not match the crate dependency version in `Cargo.toml` and `pubspec.yaml`.
- **Remedy:** Reinstall the exact version:
  ```bash
  cargo install flutter_rust_bridge_codegen --version 2.13.0 --force
  ```

### 4. "No ScaffoldMessenger widget found"
- **Cause:** When building native shells (`CupertinoShell` or `FluentShell`), displaying Material SnackBars without an ancestor `ScaffoldMessenger` will fail.
- **Remedy:** Both `CupertinoShell` and `FluentShell` wrap their root scaffolds in `ScaffoldMessenger`, ensuring cross-shell SnackBar support without errors.
