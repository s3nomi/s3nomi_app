# S3nomi Client Application (`s3nomi_app`)

[![Flutter](https://img.shields.io/badge/Flutter-3.x-02569B?logo=flutter)](https://flutter.dev)
[![Rust](https://img.shields.io/badge/Rust-2021-000000?logo=rust)](https://rust-lang.org)
[![WCAG 2.1 AA/AAA](https://img.shields.io/badge/Accessibility-WCAG%202.1%20AA%2FAAA-success)](#3-universal-accessibility-wcag-21-aa--aaa-with-drm-canvas-exception)
[![Security: Zero-Knowledge Payloads](https://img.shields.io/badge/Security-ZK%20Payloads%20%28v3%20STREAM%29-critical)](#1-zero-knowledge-cryptographic-vault--metadata-scope)
[![DRM: Pixel Streaming](https://img.shields.io/badge/DRM-Pixel%20Streaming%20Anti--Exfiltration-blueviolet)](#2-pixel-streaming-drm-code-viewer--anti-exfiltration-vault)
[![Rust Coverage: 98.28%](https://img.shields.io/badge/Rust%20Coverage-98.28%25%20Line-brightgreen)](#1-rust-unit-tests--branch-coverage)
[![Rust Tests: 73 Passed](https://img.shields.io/badge/Rust%20Tests-73%20Passed-brightgreen)](#1-rust-unit-tests--branch-coverage)
[![Flutter Tests: 47 Passed](https://img.shields.io/badge/Flutter%20Tests-47%20Passed-brightgreen)](#2-flutter-unit--widget-tests)

**`s3nomi_app`** is a high-performance, cross-platform client application for **[S3nomi](https://s3nomi.net)**, an S3-compatible cloud storage gateway backed by the decentralized **Autonomi** peer-to-peer storage network.

Engineered with a **Pure-Rust domain core** and a **Pure-UI Flutter presentation layer**, `s3nomi_app` enforces zero-knowledge cryptographic privacy, universal accessibility, and native platform integration across Linux, Windows, macOS, Web, Android, and iOS.

---

## Architecture Overview

```
┌─────────────────────────────────────────────────────────────────────────────┐
│ Flutter Presentation Layer (lib/)                                           │
│  ├─ Multi-Design System Shells: Material 3, Cupertino, Fluent UI           │
│  ├─ Storage Explorer (explorer/): Virtual S3 directories, sticky nav bar,   │
│  │   file/folder context menus, deletion confirmations, drag-and-drop       │
│  ├─ DRM Code Canvas (secure_code_view.dart): Zero text nodes, ExcludeSemantics,│
│  │   decoded ui.Image GPU pixel streaming, native platform shell furniture │
│  ├─ Off-Thread Workers (utils/folder_transfer_workers.dart): compute() &    │
│  │   Isolate.spawn recursive scanning & non-blocking multi-file uploads    │
│  ├─ WCAG 2.1 AAA Accessibility: Live Regions, 48dp Targets, 2.0x Dynamic Type│
│  └─ Responsive Layout: Desktop/Tablet (Side Rail) vs Compact (Bottom Bar)   │
└──────────────────────────────────────┬──────────────────────────────────────┘
                                       │ flutter_rust_bridge (RustAutoOpaque)
                                       ▼ (Handles only - No raw bytes moved)
┌─────────────────────────────────────────────────────────────────────────────┐
│ Pure Rust Domain Engine & Live S3 Client (rust/src/)                        │
│  ├─ Pure-Rust S3 Client (s3_client.rs): AWS SigV4 HMAC-SHA256, PUT/GET/DEL, │
│  │   retry slowdown, path-style addressing, dual upload modes               │
│  ├─ Cryptographic Vault (payload.rs): ChaCha20-Poly1305 AEAD, Argon2id KDF  │
│  │   + BLAKE3 subkeys, CSPRNG Nonces (RFC 8937), FIPS 140-3 Zeroization     │
│  ├─ Pre-Flight Inspection (s3nomi_inspection): Size-scaled entropy & magic  │
│  ├─ DRM Anti-Exfiltration Engine (rust/src/drm/):                           │
│  │   ├─ Compile-Time Encrypted Vault (vault.rs): 4-Share XOR + AEAD vault   │
│  │   ├─ Skrifa Glyph Rasterizer (rasterizer.rs): Pure-Rust TTF rendering    │
│  │   ├─ Syntax Tokenizer (syntax.rs): Pure-Rust Rust language token stream  │
│  │   └─ Forensic Watermarking (watermark.rs): LSB blue-channel + BLAKE3-MAC │
│  ├─ Local Daemon Orchestrator: Launches S3nomi & Devnet, TCP healthcheck,   │
│  │   and registers POSIX / exit hooks for automatic database & process wipe │
│  └─ Session State: Quotas, design systems, theme presets, path guards       │
└──────────────────────────────────────┬──────────────────────────────────────┘
                                       │ HTTP/1.1 Live S3 API (AWS SigV4 Authenticated)
                                       │ Headers: x-s3nomi-sync, x-amz-meta-datamap
                                       ▼
┌─────────────────────────────────────────────────────────────────────────────┐
│ S3nomi Gateway (../s3nomi)                                                  │
│  ├─ Dual Upload Modes: Immediate Spooling (Fast) vs Autonomi Commit (Sync)  │
│  ├─ Zero-Knowledge Ingestion & Quota Enforcement                            │
│  └─ Background Batcher: Container packing & object_index Autonomi commitment│
└──────────────────────────────────────┬──────────────────────────────────────┘
                                       │ P2P Libp2p & Anvil EVM
                                       ▼
┌─────────────────────────────────────────────────────────────────────────────┐
│ Autonomi Decentralized P2P Network (Devnet: 25 Nodes)                       │
└─────────────────────────────────────────────────────────────────────────────┘
```

---

## Key Capabilities

### 1. Zero-Knowledge Cryptographic Vault & Metadata Scope
- **Client-Side v3 STREAM AEAD (`S3N\x03`):** ChaCha20-Poly1305 authenticated encryption in bounded `8 MiB` (`1 << 23`) STREAM frames prefixed with an authenticated 32-byte `EnvelopeHeaderV3` (`b"S3N\x03" || kdf_profile (0x01) || chunk_shift (23) || [0,0] || 16B Salt || 8B Base Nonce`; `48B` single-frame overhead) and 37-byte per-chunk AAD (`header_32B || chunk_index_BE_4B || [is_final]`).
- **Two-Stage Per-Tenant Key Derivation (KDF):** 256-bit master keys derived off the UI thread from `(passphrase, tenant_id)` using **Argon2id v0x13** (`m = 65,536 KiB` / `64 MiB`, `t = 3`, `p = 1` identically on Native and Web/WASM) salted with a domain-separated 16-byte tenant salt (`blake3::derive_key("s3nomi-v3-argon2id-tenant-salt", tenant_id.trim())[..16]`), paired with per-object 16-byte CSPRNG salts, keyed **BLAKE3** subkeys (`b"s3nomi-v3-envelope-subkey:"`), and per-bucket `.s3nomi-vault-canary.v3` verification.
- **Cleartext S3 Metadata Boundary:** Zero-knowledge encryption covers **object payload contents**; standard S3 routing/catalog metadata (`bucket`, `key`/filenames and virtual folder paths, `tenant_id`, timestamps, and framed ciphertext wire sizes) are visible in cleartext to the configured S3nomi gateway. Never place sensitive PII or ePHI inside filenames or bucket names.
- **Pre-Upload Shannon Entropy & MIME Inspection:** Computes size-scaled Shannon entropy $H = -\sum p_i \log_2(p_i)$ and server-identical structural magic-byte verification over the leading `256 KiB` window in Rust (`s3nomi_inspection`).
- **Memory Zeroization:** Cryptographic keys, streaming frame buffers, and `S3nomiPayload` handles are scrubbed immediately upon drop (`zeroize`) or via explicit **Lock Vault** / **Forget Credentials** controls.

### 2. Pixel-Streaming DRM Code Viewer & Anti-Exfiltration Vault
- **Zero Text Node Presentation (`ExcludeSemantics`):** Source and hex previews are rasterized in pure Rust (`skrifa` + `ab_glyph_rasterizer` + embedded `LiberationMono-Regular.ttf`) directly to a 2D RGBA pixel buffer. Flutter displays the rendered buffer strictly as a decoded `ui.Image` within `RawImage` wrapped in `ExcludeSemantics(excluding: true)`. No Dart `Text` widgets or accessibility text nodes contain source code, deterring DOM/accessibility-tree scrapers (surrounding viewport status semantics, file selectors, and zoom/split controls remain screen-reader accessible; see [`ACCESSIBILITY.md`](ACCESSIBILITY.md) and [`COMPLIANCE.md`](COMPLIANCE.md) for client-side DRM boundaries).
- **Forensic Watermarking (`S3WM`):** Licensee `tenant_id` and Unix timestamps are steganographically encoded into blue-channel LSBs across viewport pixels with a 64-bit keyed BLAKE3-MAC (`< 0.04%` luminance delta) to deter unattributed screenshot leaks.
- **Compile-Time ChaCha20-Poly1305 AEAD Vault:** Embedded codebase files are encrypted at compile time with per-file keyed BLAKE3 subkeys (`b"s3nomi-drm-vault-aead-v2:"`) and a 4-share XOR split key, guarded at runtime by `obfstr` anti-preload/anti-debug checks and `Zeroizing<String>` ephemeral decryption.
- **Native Shell Furniture:** Tailored navigation and toolbar controls for Cupertino, Fluent UI, and Material 3 supporting 1-to-4 horizontal split panes, dynamic font zoom (`7.0px..28.0px`), and persistent scroll/selection state.

### 3. Universal Accessibility (WCAG 2.1 AA & AAA, With Documented DRM Canvas Exception)
- **Certified High-Contrast Presets:** 6 built-in color presets (`OceanBlue`, `ForestEmerald`, `NordicSlate`, `SunsetAmber`, `RoyalPurple`, `HighContrastMono`) compliant with WCAG AAA text contrast ($\ge 7.0:1$, up to $21.0:1$).
- **Fluid Dynamic Type:** Verified across `375 dp` mobile and desktop viewports to reflow with **zero layout overflow exceptions** under $2.0\times$ (200%) text magnification in English and Spanish.
- **Assistive Technology & Documented Exception:** Explicit `Semantics` headers, live regions (`liveRegion: true`), and `AppAccessibility.announce` vocalizations across standard views; `SecureCodeView` intentionally excludes verbatim code pixels via `ExcludeSemantics(excluding: true)` while exposing accessible viewport metadata (`drm_viewport_semantics`) and local file download accommodations.
- **Touch & Tap Standards:** Interactive controls meet or exceed the $48\times 48\text{ dp}$ minimum touch target size.

### 4. Adaptive Multi-Design System Shells
- **Platform-Native by Default:**
  - **Windows** $\rightarrow$ **Fluent UI** (`fluent_ui` FluentApp, Acrylic styling, `NavigationView`).
  - **macOS / iOS** $\rightarrow$ **Cupertino** (`CupertinoApp`, SF-style sidebar, `CupertinoTabBar`).
  - **Android / Linux / BSD** $\rightarrow$ **Material 3** (`MaterialApp`, `ThemeData(useMaterial3: true)`, `NavigationRail`).
- **User Override:** Switch design systems at runtime from the Settings menu regardless of the host OS.
- **Responsive Layout Modes:** Automatic desktop/tablet multi-pane layouts ($\ge 800\text{ dp}$) vs compact single-column layouts ($< 800\text{ dp}$).

### 5. High-Performance Folder Transfers & Context Menus
- **Modular Storage Explorer:** Sticky top navigation bar, path-style breadcrumbs, and in-place drop targets.
- **Off-Thread Dart Isolates:** Folder traversal and multi-file preparation run in background isolates (`compute` and `Isolate.spawn`), preventing UI thread jank or hangs on large directory structures.
- **Recursive S3 Folder Downloads:** Downloads all prefixed keys from S3 and reassembles the original directory tree inside the host OS Downloads folder.
- **Safe Operations:** "Are you sure?" confirmation dialogs for both file and folder deletions, complete with affected item counts and prefix paths.
- **Context Menus:** Secondary tap / right-click context menus on files and folders for rapid actions.

### 6. Dual Upload Modes: Synchronous vs Fast Mode
- **Synchronous Mode (`x-s3nomi-sync: true`):** Blocks until the decentralized Autonomi network achieves consensus and returns genuine `autonomi://` datamap URIs.
- **Fast Mode (Spooled):** Returns immediate HTTP 200 upon local spool caching (`disk_info`), deferring background Autonomi network batching for high-throughput ingestion.
- **Client Fallbacks:** Automatic mode toggling and retry slowdown handling in the pure-Rust S3 client.

### 7. Zero-Copy FFI Memory Pipeline
- **Direct OS-to-S3 Uploads (`upload_file_from_path`):** File transfers bypass the Dart VM memory entirely. Rust reads directly from disk paths, computes in-place AEAD encryption, and streams to S3nomi over HTTP, eliminating multi-megabyte heap allocations and garbage collection pauses.
- **Opaque Handle Architecture (`upload_payload` & `from_file`):** In-memory buffers live exclusively on the Rust heap inside `S3nomiPayload` (`RustAutoOpaque`). Passing payloads across the bridge moves only 64-bit opaque pointers.
- **In-Memory Zero-Copy Downloads (`download_object_to_payload`):** S3 objects are downloaded and decrypted directly in Rust heap memory and handed to Dart as opaque pointers without copying byte buffers across FFI.

---

## Quick Start & Sibling Repository Setup (`../s3nomi`)

For comprehensive prerequisites, system packages, build instructions, and troubleshooting across Linux, macOS, Windows, and Web, see **[`SETUP.md`](SETUP.md)**.

### 1. Why the Sibling `../s3nomi` Repository Is Required
`s3nomi_app` integrates with the companion **`s3nomi`** gateway repository (`../s3nomi`, or `$S3NOMI_DIR`) at both compile time and test/runtime:
1. **Compile Time (`rust/build.rs`):** Reads `../../s3nomi` (or `$S3NOMI_DIR`) to encrypt and embed the 42 `s3nomi` source/test/benchmark/manifest files into the ChaCha20-Poly1305 AEAD DRM code-viewer vault (`VAULT_FILES`), which is verified by unit tests in `rust/src/drm/vault.rs` and widget tests in `test/secure_code_view_test.dart`.
2. **Runtime & Integration Tests:** `scripts/test_server.sh`, `test/test_helpers/s3nomi_fixture.dart`, and the desktop developer-sandbox **Start Local S3nomi Server** launcher (`S3NOMI_ENABLE_DEV_SERVER=true` or desktop debug mode when binaries are present) execute `../s3nomi/target/release/onboard` and `../s3nomi/target/release/s3nomi` (or `$ONBOARD_BIN` / `$S3NOMI_BIN`).

### 2. Set Up & Build `../s3nomi` First
Place `s3nomi` and `s3nomi_app` side by side in a shared parent directory (`parent_dir/{s3nomi,s3nomi_app}`), install Foundry's `anvil` (required by `s3nomi --devnet`), and build `s3nomi` in release mode (`s3nomi` uses the embedded pure-Rust **Fjall** LSM-tree storage engine at `--db s3nomi.db` and requires no external database daemon or schema migration step):

```bash
# Install Foundry ('anvil' is required at runtime for s3nomi --devnet)
curl -L https://foundry.paradigm.xyz | bash && foundryup

# Build ../s3nomi in release mode
cd ../s3nomi
cargo build --release
cd ../s3nomi_app
```

### 3. Clone & Install `s3nomi_app` Dependencies
Requires Flutter `3.47+` (Dart `^3.13.0`) and Rust `1.85+` (`rust/build.rs` builds hermetically out of the box even if `../s3nomi` is not checked out):
```bash
# Fetch Flutter dependencies
flutter pub get

# Optional: Install codegen (v2.13.0) and regenerate bridge glue if editing Rust API
cargo install flutter_rust_bridge_codegen --version 2.13.0
./tool/generate_frb.sh
```

### 4. Starting S3nomi with Local Devnet
To test against a real S3nomi backend backed by 25 embedded Autonomi nodes:
```bash
# Launch automated test sandbox on port 9120
./scripts/test_server.sh 9120 my-tenant my-bucket 50

# Source generated test credentials into shell:
source /tmp/s3nomi_srv_9120/credentials.env
```

### 5. Run the App
```bash
# Run on Linux desktop
flutter run -d linux

# Run on macOS desktop
flutter run -d macos

# Run on Windows desktop
flutter run -d windows

# Run in Chrome (with Web Workers & cross-origin isolation)
flutter run -d chrome

# Build production Web release (256 MiB bounded shared WASM memory + COI Service Worker)
./tool/build_web_wasm.sh
flutter build web --release
```

For production Web deployments, serve `build/web/` with `Cross-Origin-Opener-Policy: same-origin` and `Cross-Origin-Embedder-Policy: require-corp`, and front cross-origin `s3nomi` gateways with the hardened Nginx ([deploy/nginx/s3nomi.conf](deploy/nginx/s3nomi.conf)) or Caddy ([deploy/caddy/Caddyfile](deploy/caddy/Caddyfile)) reverse-proxy configurations so `ETag`, `Content-Range`, `x-amz-meta-datamap`, and `x-s3nomi-tenant-*` headers are exposed via `Access-Control-Expose-Headers`.

---

## Testing Matrix & Verification

`s3nomi_app` enforces strict quality gates across both the Rust domain core and the Flutter presentation layer:

### 1. Rust Unit Tests & Branch Coverage
```bash
cd rust
cargo test
cargo tarpaulin --ignore-tests --skip-clean
```
- **Unit Tests:** **73 passed; 0 failed** (`cargo test`).
- **Domain Coverage:** **98.28% line coverage** on hand-written domain code (1,369 / 1,393 lines excluding auto-generated bridge bindings).

### 2. Flutter Unit & Widget Tests
```bash
flutter test --concurrency=1 test/
```
- **Test Count:** **47 passed; 0 failed**.
- Covers zero-copy payload fromFile and upload, isolate message serialization, folder download pipelines, context menus, FFI memory isolation, theme colors, and live S3nomi backend onboarding.

### 3. Native Desktop Driver Tests (`integration_test/`)
Driver tests launch the compiled native binary in a real desktop window:
```bash
# 1. Multi-shell rendering & cross-platform navigation driver
flutter test -d linux integration_test/platform_shells_driver_test.dart

# 2. Full end-to-end interactive user flow, drag-and-drop, and S3 downloads
flutter test -d linux integration_test/view_coverage_test.dart

# 3. Live window WCAG AAA validation, 2.0x text scaling, and 48dp touch targets
flutter test -d linux integration_test/accessibility_driver_test.dart

# 4. Folder upload timeout, cancellation, and error recovery driver
flutter test -d linux integration_test/folder_upload_timeout_driver_test.dart
```

---

## Documentation Directory

| Document | Description |
| :--- | :--- |
| **[`SPECIFICATION.md`](SPECIFICATION.md)** | Formal mathematical, cryptographic, protocol, and architectural specification of `s3nomi_app`. |
| **[`SETUP.md`](SETUP.md)** | Complete environment setup, build steps, local devnet orchestration, and troubleshooting guide. |
| **[`COMPLIANCE.md`](COMPLIANCE.md)** | Technical standards & regulatory alignment report: v3 STREAM AEAD/Argon2id specs, DRM scope, HIPAA/SOC 2 technical-safeguard qualifications, GDPR/CCPA, WCAG VPAT exception, and EAR ECCN 5D002. |
| **[`SECURITY.md`](SECURITY.md)** | Threat model, zero-knowledge cryptographic specification, memory isolation, and vulnerability disclosure policy. |
| **[`ACCESSIBILITY.md`](ACCESSIBILITY.md)** | VPAT / WCAG 2.1 AA & AAA Conformance Report and assistive technology testing guide. |
| **[`THREAT_MODEL.md`](THREAT_MODEL.md)** | STRIDE and DREAD threat matrix across trust zones 0–3. |
| **[`DISCLAIMER.md`](DISCLAIMER.md)** | Non-custodial zero-knowledge storage disclaimer and export compliance notice. |
| **[`PRIVACY.md`](PRIVACY.md)** | Zero-telemetry policy, local-only processing guarantee, and GDPR Article 17 cryptographic erasure. |
| **[`CONTRIBUTING.md`](CONTRIBUTING.md)** | Pure-Rust architectural contract, test coverage mandates, and PR submission checklist. |
| **[`AGENT.md`](AGENT.md)** | Development trajectory, architectural decision logs, and full implementation phase chronicle (Phases 1–18). |

---

## License

Dual-licensed under MIT and Apache 2.0.
