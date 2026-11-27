# S3nomi Client Application (`s3nomi_app`)

[![Flutter](https://img.shields.io/badge/Flutter-3.47%2B-02569B?logo=flutter)](https://flutter.dev)
[![Rust](https://img.shields.io/badge/Rust-2021%20%2F%202024-000000?logo=rust)](https://rust-lang.org)
[![WCAG 2.1 AA/AAA](https://img.shields.io/badge/Accessibility-WCAG%202.1%20AA%2FAAA-success)](#3-universal-accessibility-wcag-21-aa--aaa-with-documented-drm-canvas-exception)
[![Security: Zero-Knowledge Payloads](https://img.shields.io/badge/Security-ZK%20Payloads%20%28v3%20STREAM%29-critical)](#1-zero-knowledge-cryptographic-vault--metadata-scope)
[![DRM: Pixel Streaming](https://img.shields.io/badge/DRM-Pixel%20Streaming%20Anti--Exfiltration-blueviolet)](#2-pixel-streaming-drm-code-viewer--anti-exfiltration-vault)
[![Rust Tests: 242 Passed](https://img.shields.io/badge/Rust%20Tests-242%20Passed-brightgreen)](#1-rust-workspace-unit-tests--clippy)
[![Flutter Tests: 228+ Passed](https://img.shields.io/badge/Flutter%20Tests-228%2B%20Passed-brightgreen)](#2-flutter-unit-widget--hygiene-tests)

**`s3nomi_app`** is a high-performance, cross-platform client application for **[S3nomi](https://s3nomi.net)**, an S3-compatible cloud storage gateway backed by the decentralized **Autonomi** peer-to-peer storage network.

Engineered with a **Pure-Rust domain core** and an **adaptive tri-shell Flutter presentation layer**, `s3nomi_app` enforces zero-knowledge cryptographic privacy, universal accessibility, and native platform integration across Linux, Windows, macOS, Web (`256 MiB` threaded WASM), Android, and iOS.

---

## Architecture Overview

```
┌─────────────────────────────────────────────────────────────────────────────┐
│ Flutter Presentation, Transfers & Platform Bridges (lib/)                   │
│  ├─ Adaptive Shells (shells/, widgets/adaptive/): Material 3, Cupertino,    │
│  │   and Fluent UI backed by ShellNavigationMixin & centralized AppKeys     │
│  ├─ Storage Explorer & Studio (views/explorer/, views/upload_studio/):      │
│  │   Virtual S3 folders, breadcrumbs, context menus, drag-and-drop, studio  │
│  ├─ Transfer Coordinators & Workers (transfers/, utils/folder_transfer_*):  │
│  │   4-slot TransferWorkerPoolLimiter across Native Isolates & Web slices   │
│  ├─ DRM Code Canvas (views/secure_code/): Zero text nodes, ExcludeSemantics,│
│  │   decoded ui.Image RGBA8888 streaming, 1..4 split panes & zoom controls  │
│  └─ Host Bridges & Services (utils/): NativeKeychainBridge, AndroidSafBridge,│
│      AppleStorageBridge, AppPersistenceService, AppDiagnosticLogger, ZIP    │
└──────────────────────────────────────┬──────────────────────────────────────┘
                                       │ flutter_rust_bridge 2.13 (RustAutoOpaque)
                                       ▼ (Opaque handles + structured S3nomiError)
┌─────────────────────────────────────────────────────────────────────────────┐
│ Pure-Rust Workspace Engine (rust/src/ + rust/s3nomi_inspection/)            │
│  ├─ v3 Crypto Engine (crypto_v3/): 64 MiB per-tenant Argon2id + BLAKE3 KDF, │
│  │   8 MiB STREAM ChaCha20-Poly1305 (S3N\x03), .s3nomi-vault-canary.v3      │
│  ├─ Pre-Flight Inspection (s3nomi_inspection/): Server-identical 256 KiB    │
│  │   size-scaled Shannon entropy & 60+ structural container/magic parsers   │
│  ├─ S3 SigV4 Transport (s3_client/, s3_utils.rs): Native reqwest + wasm32   │
│  │   sync XHR/Atomics.wait, Multipart Upload, Range/If-Match, SSRF guards   │
│  ├─ Session, Transfers & FS Security (session_core/, transfer_engine/,      │
│  │   fs_security.rs): Sub-stores, O_NOFOLLOW + (dev, ino), AtomicPartFile   │
│  ├─ DRM Anti-Exfiltration Engine (drm/, build.rs): 4-share XOR AEAD vault,  │
│  │   skrifa + ab_glyph_rasterizer TTF compositor, S3WM blue-LSB watermark   │
│  └─ Local Sandbox Orchestrator (local_daemon/): Spawns onboard & s3nomi,    │
│      stopping the daemon cleanly on exit while preserving s3nomi.db & spool │
└──────────────────────────────────────┬──────────────────────────────────────┘
                                       │ HTTPS / Loopback HTTP S3 API (AWS SigV4)
                                       │ Headers: x-s3nomi-sync, x-amz-meta-datamap
                                       ▼
┌─────────────────────────────────────────────────────────────────────────────┐
│ S3nomi Gateway & Autonomi Decentralized P2P Network                         │
│  ├─ Dual Upload Modes: Immediate Fjall Spooling (Fast) vs Sync Commit       │
│  └─ Autonomi Devnet / Mainnet: Chunk quoting, EVM settlement & DR ledger    │
└─────────────────────────────────────────────────────────────────────────────┘
```

---

## Key Capabilities

### 1. Zero-Knowledge Cryptographic Vault & Metadata Scope
- **Client-Side v3 STREAM AEAD (`S3N\x03`):** ChaCha20-Poly1305 authenticated encryption in bounded `8 MiB` (`1 << 23`) STREAM frames prefixed with an authenticated 32-byte `EnvelopeHeaderV3` (`b"S3N\x03" || kdf_profile (0x01) || chunk_shift (23) || [0,0] || 16B Salt || 8B Base Nonce`; `plaintext_len + 48` wire bytes for single-frame payloads) and 37-byte per-chunk AAD (`header_32B || chunk_index_BE_4B || [is_final]`).
- **Two-Stage Per-Tenant Key Derivation (KDF):** 256-bit master keys derived off the UI thread from `(passphrase, tenant_id)` using **Argon2id v0x13** (`m = 65,536 KiB` / `64 MiB`, `t = 3`, `p = 1` identically on Native and Web/WASM) salted with a domain-separated 16-byte tenant salt (`blake3::derive_key("s3nomi-v3-argon2id-tenant-salt", tenant_id.trim())[..16]`), paired with per-object 16-byte CSPRNG salts, keyed **BLAKE3** subkeys (`b"s3nomi-v3-envelope-subkey:"`), and per-bucket `.s3nomi-vault-canary.v3` verification.
- **Cleartext S3 Metadata Boundary:** Zero-knowledge encryption covers **object payload contents**; standard S3 routing/catalog metadata (`bucket`, `key`/filenames and virtual folder paths, `tenant_id`, timestamps, and framed ciphertext wire sizes) are visible in cleartext to the configured S3nomi gateway. Never place sensitive PII or ePHI inside filenames or bucket names.
- **Pre-Upload Shannon Entropy & MIME Inspection:** Computes size-scaled Shannon entropy $H = -\sum p_i \log_2(p_i)$ and server-identical structural magic-byte verification over the leading `256 KiB` window in Rust (`rust/s3nomi_inspection`).
- **Memory Zeroization & OS Keychain Persistence:** Cryptographic keys, streaming frame buffers, and `S3nomiPayload` handles are scrubbed immediately upon drop (`zeroize`) or via explicit **Lock Vault** / **Forget Credentials** controls (`NativeKeychainBridge` stores opt-in secrets exclusively in macOS/iOS Keychain, Android Keystore AES-256-GCM encrypted blobs, Linux `libsecret`, or Windows `CredWriteW` — never in plaintext `SharedPreferences` or browser storage).

### 2. Pixel-Streaming DRM Code Viewer & Anti-Exfiltration Vault
- **Zero Text Node Presentation (`ExcludeSemantics`):** Source and hex previews are rasterized in pure Rust (`skrifa` + `ab_glyph_rasterizer` + embedded `LiberationMono-Regular.ttf`) directly to a 2D RGBA pixel buffer. Flutter displays the rendered buffer strictly as a decoded `ui.Image` within `RawImage` wrapped in `ExcludeSemantics(excluding: true)`. No Dart `Text` widgets or accessibility text nodes contain source code, deterring DOM/accessibility-tree scrapers (surrounding viewport status semantics via `drm_viewport_semantics`, file selectors, and zoom/split controls remain screen-reader accessible; see [`ACCESSIBILITY.md`](ACCESSIBILITY.md) and [`COMPLIANCE.md`](COMPLIANCE.md) for client-side DRM boundaries).
- **Forensic Watermarking (`S3WM`):** Licensee `tenant_id` and Unix timestamps are steganographically encoded into blue-channel LSBs across viewport pixels with a 64-bit keyed BLAKE3-MAC (`< 0.4%` blue-channel step; `<= 0.065%` WCAG relative-luminance delta) to deter unattributed screenshot leaks.
- **Compile-Time ChaCha20-Poly1305 AEAD Vault:** Embedded codebase files are encrypted at compile time (`rust/build.rs` -> `$OUT_DIR/vault_ciphertexts.bin`) with per-file keyed BLAKE3 subkeys (`b"s3nomi-drm-vault-aead-v2:"`) and a 4-share XOR split key, guarded at runtime by `obfstr` anti-preload/anti-debug checks and `Zeroizing<String>` ephemeral decryption.
- **Native Shell Furniture:** Tailored navigation and toolbar controls (`lib/src/views/secure_code/`) for Cupertino, Fluent UI, and Material 3 supporting 1-to-4 horizontal split panes, dynamic font zoom (`7.0px..28.0px`), and persistent scroll/selection state.

### 3. Universal Accessibility (WCAG 2.1 AA & AAA, With Documented DRM Canvas Exception)
- **Certified High-Contrast Presets:** 6 built-in color presets (`OceanBlue`, `ForestEmerald`, `NordicSlate`, `SunsetAmber`, `RoyalPurple`, `HighContrastMono`) compliant with WCAG AAA text contrast ($\ge 7.0:1$, up to $21.0:1$).
- **Fluid Dynamic Type:** Verified across `375 dp` mobile and desktop viewports to reflow with **zero layout overflow exceptions** under $2.0\times$ (200%) text magnification in English (`en`) and Spanish (`es`).
- **Assistive Technology & Documented Exception:** Explicit `Semantics` headers, live regions (`liveRegion: true`), and `AppAccessibility.announce` vocalizations across standard views; `SecureCodeView` intentionally excludes verbatim code pixels via `ExcludeSemantics(excluding: true)` while exposing accessible viewport metadata (`drm_viewport_semantics`) and local file download accommodations.
- **Touch & Tap Standards:** Interactive controls meet or exceed the $48\times 48\text{ dp}$ minimum touch target size.

### 4. Adaptive Multi-Design System Shells
- **Platform-Native by Default (`AppDesignSystem.auto`, including host-OS detection on Web via `defaultTargetPlatform.name`):**
  - **Windows** $\rightarrow$ **Fluent UI** (`fluent_ui` `FluentApp`, Acrylic styling, `NavigationView`).
  - **macOS / iOS** $\rightarrow$ **Cupertino** (`CupertinoApp`, SF-style sidebar, `CupertinoTabBar`).
  - **Android / Linux / BSD** $\rightarrow$ **Material 3** (`MaterialApp`, `ThemeData(useMaterial3: true)`, `NavigationRail` / `NavigationBar`).
- **Instant Runtime Override:** Switch brightness modes, color presets, layout modes, and locales (`en`/`es`) in place without interrupting active transfers, or switch design systems (`MaterialShell` / `CupertinoShell` / `FluentShell`) from `SettingsView` while preserving `S3NomiSession` and DRM viewport state (`DrmSessionViewState`) and cleanly aborting in-flight explorer transfers on shell unmount (`ShellNavigationMixin`).

### 5. Streaming Multi-Gigabyte Transfers, Platform Storage Bridges & Zero-Copy FFI
- **Bounded `8 MiB` Streaming Up to `~80 GiB`:** Single `PutObject` ($\le 8\text{ MiB}$) and S3 Multipart Upload ($> 8\text{ MiB}$ up to `10,000` parts with RAII `AbortMultipartUpload` cleanup), paired with desktop streaming `GET` into `AtomicPartFile` (including macOS sandboxed `Downloads` symlink resolution via `AppleStorageBridge`) and chunked `Range` + `If-Match` streaming downloads (`StreamingDownloadCore`) across `AndroidSafBridge` SAF DocumentTree/CreateDocument on Android, `AppleStorageBridge` Save-to-Files on iOS, and `FileSystemWritableFileStream` / `Blob` / streaming ZIP `zip_stream_writer.dart` on Web.
- **4-Worker Isolate & Web Slice Pool:** Directory uploads and downloads are bounded by `TransferWorkerPoolLimiter` (`maxGlobalWorkers = 4`), warming the `64 MiB` Argon2id master key once off the UI thread and distributing files across `Isolate.spawn` workers (`lib/src/utils/folder_transfer_workers_io.dart`) or Web Worker slices (`lib/src/utils/folder_transfer_workers_web.dart`) over bounded shared WebAssembly memory (`maximum: 4096` WASM pages = `256 MiB`).
- **Dual Upload Modes:** Toggle between Fast Mode (immediate gateway spooling) and Synchronous Mode (`x-s3nomi-sync: true`, blocking until `autonomi://` datamap consensus) with background `/_s3nomi/manifest` and parallel `HEAD` datamap reconciliation.

---

## Quick Start & Optional Sibling Repository (`../s3nomi`)

For full platform prerequisites, toolchain installation, Web reverse-proxy setup, and troubleshooting across Linux, macOS, Windows, Android, iOS, and Web, see **[`SETUP.md`](SETUP.md)**.

### 1. Hermetic Standalone Builds vs Optional `../s3nomi` Sibling Repository
- **Standalone Out-of-the-Box Mode (Default):** `s3nomi_app` compiles, lints, and runs all `242` Rust workspace tests and `228+` fast Flutter unit/widget tests **100% hermetically** without `../s3nomi` checked out (`rust/s3nomi_inspection/build.rs` compiles its verified `fallback/` snapshot and `rust/build.rs` deterministically encrypts a standalone fallback vault).
- **Full Sibling Integration Mode (`../s3nomi` or `$S3NOMI_DIR`):** Placing the companion `s3nomi` repository alongside `s3nomi_app` (`parent_dir/{s3nomi,s3nomi_app}`) and installing Foundry's `anvil` additionally:
  1. Embeds the 159 upstream `s3nomi` server source/test/benchmark/manifest files into `VAULT_FILES` during `rust/build.rs` (verified by [`rust/src/drm/vault.rs`](rust/src/drm/vault.rs), [`test/drm_engine_ffi_test.dart`](test/drm_engine_ffi_test.dart), and [`test/secure_code_widget_test.dart`](test/secure_code_widget_test.dart)).
  2. Enables live `s3nomi --devnet` integration fixtures via [`scripts/test_server.sh`](scripts/test_server.sh), [`test/support/s3nomi_fixture.dart`](test/support/s3nomi_fixture.dart), [`integration_test/view_coverage_test.dart`](integration_test/view_coverage_test.dart), and the desktop **Start Local S3nomi Server (Dev Sandbox)** launcher (which gracefully stops the daemon on app exit via `stopSpawnedServer()` while preserving `s3nomi.db` and `spool/`).

### 2. Install `s3nomi_app` Dependencies
Requires Flutter `3.47+` (Dart `^3.13.0`) and Rust `1.85+`:
```bash
# Fetch Flutter workspace packages
flutter pub get

# Run fast cone verification (l10n + web/pkg ABI check + flutter analyze + cargo check + 228+ fast tests)
./tool/dev.sh quick
```

### 3. Optional: Build `../s3nomi` & Launch a Local `--devnet` Sandbox
`s3nomi` uses the embedded pure-Rust **Fjall** LSM-tree storage engine (`--db s3nomi.db`) and requires no external database daemon:
```bash
# Install Foundry ('anvil' is required at runtime for s3nomi --devnet) & build ../s3nomi
curl -L https://foundry.paradigm.xyz | bash && foundryup
(cd ../s3nomi && cargo build --release)

# Launch a local 25-node Autonomi devnet gateway on port 9120
./scripts/test_server.sh 9120 my-tenant my-bucket 50
source /tmp/s3nomi_srv_9120/credentials.env
```

### 4. Run & Build the App
```bash
# Run on native desktop
flutter run -d linux
flutter run -d macos
flutter run -d windows

# Run in Chrome (Web Workers + Cross-Origin Isolation)
flutter run -d chrome

# Build production Web release (256 MiB bounded shared WASM memory + COI Service Worker)
./tool/build_web_wasm.sh
flutter build web --release
```

For production Web deployments, serve `build/web/` with `Cross-Origin-Opener-Policy: same-origin` and `Cross-Origin-Embedder-Policy: require-corp`, and front cross-origin `s3nomi` gateways with the hardened Nginx ([`deploy/nginx/s3nomi.conf`](deploy/nginx/s3nomi.conf)) or Caddy ([`deploy/caddy/Caddyfile`](deploy/caddy/Caddyfile)) reverse-proxy configurations so `ETag`, `Content-Range`, `x-amz-meta-datamap`, and `x-s3nomi-tenant-*` headers are explicitly exposed via `Access-Control-Expose-Headers`.

---

## Testing Matrix & Verification

[`./tool/dev.sh`](tool/dev.sh) provides single-command verification mirroring `.github/workflows/ci.yml`:

### 1. Rust Workspace Unit Tests & Clippy
```bash
./tool/dev.sh rust
```
- **Workspace Unit Tests:** **242 passed; 0 failed** (`240` in `rust_lib_s3nomi_app` + `2` parity guards in `s3nomi_inspection`, plus `1` ignored HD/FHD DRM frame benchmark), enforced alongside `cargo clippy --workspace --all-targets --locked -- -D warnings` and `cargo audit`.

### 2. Flutter Unit, Widget & Hygiene Tests
```bash
# All 228+ fast parallel unit, widget, mock-S3, and repo/key/l10n hygiene tests
./tool/dev.sh quick

# Full 7-stage pre-PR CI gate (codegen --check, hermetic cargo check, rust, audit, wasm --check, analyze, test)
./tool/dev.sh ci

# Live s3nomi --devnet integration suite (requires ../s3nomi release binaries + anvil)
flutter test --preset live-daemon
```

### 3. Desktop & Chrome Integration Driver Suites (`integration_test/`)
All **8** integration driver suites run against compiled desktop binaries (`-d linux` / `-d macos` / `-d windows`) or headless/headed Chrome (`./tool/drive_chrome.sh`):
```bash
flutter test -d linux integration_test/simple_test.dart
flutter test -d linux integration_test/platform_shells_driver_test.dart
flutter test -d linux integration_test/view_coverage_test.dart
flutter test -d linux integration_test/accessibility_driver_test.dart
flutter test -d linux integration_test/theme_and_responsive_driver_test.dart
flutter test -d linux integration_test/error_handling_driver_test.dart
flutter test -d linux integration_test/folder_upload_timeout_driver_test.dart
flutter test -d linux integration_test/live_driver_walkthrough_test.dart
```

---

## Documentation Directory

| Document | Description |
| :--- | :--- |
| **[`AGENT.md`](AGENT.md)** | Human & AI agent engineering manual: authoritative module map, `./tool/dev.sh` workflows, step-by-step change playbooks, and non-negotiable invariants. |
| **[`SPECIFICATION.md`](SPECIFICATION.md)** | Formal mathematical, cryptographic, protocol, dependency, Verus SMT, and architectural specification of `s3nomi_app`. |
| **[`SETUP.md`](SETUP.md)** | Complete environment setup, hermetic vs sibling `../s3nomi` build guide, Web/CORS deployment, and troubleshooting. |
| **[`CONTRIBUTING.md`](CONTRIBUTING.md)** | Decoupled UI package rule, thin-FRB/pure-Rust architectural contract, test gates, and PR checklist. |
| **[`COMPLIANCE.md`](COMPLIANCE.md)** | Technical standards & regulatory alignment report: v3 STREAM AEAD/Argon2id specs, DRM scope, HIPAA/SOC 2 technical-safeguard qualifications, GDPR/CCPA, WCAG VPAT exception, and EAR ECCN 5D002. |
| **[`SECURITY.md`](SECURITY.md)** | Threat model, zero-knowledge cryptographic specification, memory isolation, and vulnerability disclosure policy. |
| **[`ACCESSIBILITY.md`](ACCESSIBILITY.md)** | VPAT / WCAG 2.1 AA & AAA Conformance Report and assistive technology testing guide. |
| **[`THREAT_MODEL.md`](THREAT_MODEL.md)** | STRIDE and DREAD threat matrix across trust zones 0–3. |
| **[`DISCLAIMER.md`](DISCLAIMER.md)** | Non-custodial zero-knowledge storage disclaimer and export compliance notice. |
| **[`PRIVACY.md`](PRIVACY.md)** | Zero-telemetry policy, local-only processing guarantee, and GDPR Article 17 cryptographic erasure. |
| **[`TODO.md`](TODO.md)** | Historical remediation ledger and active engineering roadmap (including deferred DRM/IP items `28.3` and `29.10`). |

---

## License

Dual-licensed under [`LICENSE-MIT`](LICENSE-MIT) and [`LICENSE-APACHE`](LICENSE-APACHE).
