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
- **Flutter SDK:** Version `3.24.x` or higher (Channel: `stable`)
- **Dart SDK:** Version `3.5.x` or higher (bundled with Flutter)
- **Rust Toolchain:** Version `1.80.x` or higher (both `stable` and `nightly` channels required for development and coverage testing)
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

# Flutter Rust Bridge code generator (matching FRB v2.x)
cargo install flutter_rust_bridge_codegen --version 2.7.0
```

---

## 4. Repository Structure & Workspace Layout

`s3nomi_app` is typically developed alongside the companion **`s3nomi`** gateway repository in a sibling directory:

```
workspace/
├── s3nomi/              # Proprietary S3-to-Autonomi Gateway & Devnet Daemon
│   ├── Cargo.toml
│   ├── src/             # Gateway, coordinator, spooler, and devnet node harness
│   └── target/release/  # Compiled 's3nomi' and 'onboard' binaries
└── s3nomi_app/          # Flutter + Rust Zero-Knowledge Client Application (this repo)
    ├── lib/             # Flutter UI presentation layer & platform shells
    ├── rust/            # Pure-Rust domain core & FFI bridge implementation
    ├── test/            # Headless unit, widget, and live backend tests
    ├── integration_test/# Native desktop driver end-to-end integration tests
    └── scripts/         # Automated test servers and development utilities
```

---

## 5. Building & Setting Up the S3nomi Backend (Sibling Repo)

To run the full end-to-end integration tests or test against a live decentralized backend, build the release binaries in `../s3nomi`:

```bash
cd ../s3nomi
cargo build --release
```

This compiles two critical executables into `../s3nomi/target/release/`:
1. **`onboard`**: Command-line utility to provision SQLite tenant databases and issue AWS SigV4 HMAC credentials.
2. **`s3nomi`**: The S3 gateway daemon featuring embedded Autonomi P2P devnet nodes and a local Anvil blockchain cluster.

Verify the binaries exist:
```bash
ls -la ../s3nomi/target/release/onboard ../s3nomi/target/release/s3nomi
```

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
flutter_rust_bridge_codegen generate
```
This generates:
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

### Running on Web
The web build relies on Web Workers and `SharedArrayBuffer` for zero-knowledge cryptographic processing:
```bash
flutter run -d chrome --web-renderer canvaskit
```
> [!NOTE]
> `web/mini-coi.js` automatically handles ServiceWorker cross-origin isolation (`Cross-Origin-Opener-Policy: same-origin` and `Cross-Origin-Embedder-Policy: require-corp`) required for `SharedArrayBuffer`.

---

## 8. Launching a Local S3nomi Devnet Server

There are two primary ways to run against a real local backend during interactive development:

### Method A: Automated In-App Server Launcher (Recommended)
1. Launch the app (`flutter run -d linux`).
2. On the **Connection & Vault** screen, specify your desired port (e.g. `http://127.0.0.1:8080`).
3. Click **"Launch Local Gateway"** (`btn_start_local_server`).
4. The pure-Rust orchestrator will:
   - Run `onboard` to create the tenant database.
   - Spawn `s3nomi --devnet` with 25 local P2P nodes and Anvil.
   - Poll `/metrics` until healthy.
   - Automatically pre-populate your Access Key, Secret Key, and Tenant into the form fields.
5. Click **"Connect & Unlock Vault"** (`btn_connect`).

### Method B: Standalone Script Runner
Use the provided script [`scripts/test_server.sh`](scripts/test_server.sh):
```bash
# Usage: ./scripts/test_server.sh <port> <tenant> <bucket> <quota_gb>
./scripts/test_server.sh 9120 dev-tenant dev-bucket 50

# Source the generated environment variables:
source /tmp/s3nomi_test_9120/credentials.env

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
- **Cause:** The installed CLI version does not match the crate dependency version in `Cargo.toml`.
- **Remedy:** Reinstall the exact version:
  ```bash
  cargo install flutter_rust_bridge_codegen --version 2.7.0 --force
  ```

### 4. "No ScaffoldMessenger widget found"
- **Cause:** When building native shells (`CupertinoShell` or `FluentShell`), displaying Material SnackBars without an ancestor `ScaffoldMessenger` will fail.
- **Remedy:** Both `CupertinoShell` and `FluentShell` wrap their root scaffolds in `ScaffoldMessenger`, ensuring cross-shell SnackBar support without errors.
