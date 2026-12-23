# s3nomi Client Application (`s3nomi_app`)

[![Flutter](https://img.shields.io/badge/Flutter-3.47%2B-02569B?logo=flutter)](https://flutter.dev)
[![Rust](https://img.shields.io/badge/Rust-2021%20%2F%202024-000000?logo=rust)](https://rust-lang.org)
[![WCAG 2.1 AA/AAA](https://img.shields.io/badge/Accessibility-WCAG%202.1%20AA%2FAAA-success)](#2-universal-accessibility-wcag-21-aa--aaa)
[![Security: Zero-Knowledge Payloads](https://img.shields.io/badge/Security-ZK%20Payloads%20%28v3%20STREAM%29-critical)](#1-zero-knowledge-cryptographic-vault--metadata-scope)
[![Rust Tests: Passing](https://img.shields.io/badge/Rust%20Tests-Passing-brightgreen)](#1-rust-workspace-unit-tests--clippy)
[![Flutter Tests: 42 Fast Suites](https://img.shields.io/badge/Flutter%20Tests-42%20Fast%20Suites-brightgreen)](#2-flutter-unit-widget--hygiene-tests)

**`s3nomi_app`** is a high-performance, cross-platform client application for **[s3nomi](https://s3nomi.net)**, an S3-compatible cloud storage gateway backed by the decentralized **[Autonomi](https://autonomi.com)** peer-to-peer storage network.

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
│  │   4-slot TransferWorkerPoolLimiter, BackgroundTransferKeepalive,         │
│  │   PathCollisionGuard (NFC/case-folding), Native Isolates & Web slices    │
│  └─ Host Bridges & Services (utils/): .s3nomi-profile.v3 / local_profile    │
│      posture (zero OS Keychain escrow), AndroidSafBridge,                   │
│      AppleStorageBridge, SecretScreenProtection, ZIP                        │
└──────────────────────────────────────┬──────────────────────────────────────┘
                                       │ flutter_rust_bridge 2.13 (RustAutoOpaque)
                                       ▼ (Opaque handles + structured S3nomiError)
┌─────────────────────────────────────────────────────────────────────────────┐
│ Pure-Rust Workspace Engine (rust/src/ + rust/s3nomi_inspection/ + pkg-oob)  │
│  ├─ v3 Crypto & Guardian Recovery (crypto_v3/, guardian_recovery/,          │
│  │   utc_time.rs): 64 MiB Argon2id + BLAKE3 KDF, 8 MiB STREAM (S3N\x03),    │
│  │   default "pm": "siv" path encryption, S3G\x01 Shamir, MlockedSecret32   │
│  ├─ Pre-Flight Inspection (s3nomi_inspection/): Server-identical 256 KiB    │
│  │   size-scaled Shannon entropy & 60+ structural container/magic parsers   │
│  ├─ OOB P2P & S3 SigV4 Transport (oob_read/, s3nomi_oob_wasm/, s3_client/): │
│  │   Multi-peer QUIC & < 1.4 MiB WebRTC Direct WASM, Multipart, Range, SSRF │
│  ├─ Session, Transfers & FS Security (session_core/, transfer_engine/,      │
│  │   fs_security/): O_NOFOLLOW + (dev,ino), Windows NTFS DACL/FileIdInfo,   │
│  │   collision_guard.rs, Apple AppSupport/backup exclusion, AtomicPartFile  │
│  └─ Local Sandbox & Self-Update (local_daemon/, updater/, s3nomi_cli/):     │
│      WSL2/Docker guidance on Windows, .s3nomi-old.<pid> swap, .dll.sig check│
└──────────────────────────────────────┬──────────────────────────────────────┘
                                       │ HTTPS / Loopback HTTP S3 API (AWS SigV4)
                                       │ Headers: x-s3nomi-sync, x-amz-meta-datamap
                                       ▼
┌─────────────────────────────────────────────────────────────────────────────┐
│ s3nomi Gateway & Autonomi Decentralized P2P Network                         │
│  ├─ Dual Upload Modes: Immediate Fjall Spooling (Fast) vs Sync Commit       │
│  └─ Autonomi Devnet / Mainnet: Chunk quoting, EVM settlement & DR ledger    │
└─────────────────────────────────────────────────────────────────────────────┘
```

---

## Key Capabilities

### 1. Zero-Knowledge Cryptographic Vault & Metadata Scope
- **Client-Side v3 STREAM AEAD (`S3N\x03`):** ChaCha20-Poly1305 authenticated encryption in bounded `8 MiB` (`1 << 23`) STREAM frames prefixed with an authenticated 32-byte `EnvelopeHeaderV3` (`b"S3N\x03" || kdf_profile (0x01) || chunk_shift (23) || [0,0] || 16B Salt || 8B Base Nonce`; `plaintext_len + 48` wire bytes for single-frame payloads) and 37-byte per-chunk AAD (`header_32B || chunk_index_BE_4B || [is_final]`).
- **Two-Stage Per-Tenant Key Derivation (KDF):** 256-bit master keys derived off the UI thread from `(passphrase, tenant_id)` using **Argon2id v0x13** (`m = 65,536 KiB` / `64 MiB`, `t = 3`, `p = 1` identically on Native and Web/WASM) salted with a domain-separated 16-byte tenant salt (`blake3::derive_key("s3nomi-v3-argon2id-tenant-salt", tenant_id.trim())[..16]`), paired with per-object 16-byte CSPRNG salts, keyed **BLAKE3** subkeys (`b"s3nomi-v3-envelope-subkey:"`), and per-bucket `.s3nomi-vault-canary.v3` verification.
- **Default `"pm": "siv"` Path Encryption & Cleartext S3 Metadata Boundary:** Zero-knowledge `S3N\x03` encryption covers **object payload contents**, and deterministic prefix-preserving SIV path encryption (`"pm": "siv"`) is **enabled by default** across `s3nomi_app` and `s3nomi-cli` so object path segments (filenames and virtual folder hierarchies) are encrypted on-device before transmission (`--path-mode cleartext` / `"pm": "cleartext"` is an explicit opt-in for external S3 tool interoperability). Standard S3 routing/catalog metadata (`bucket`, `tenant_id`, timestamps, framed ciphertext wire sizes, and cleartext object keys/filenames when opt-in `"pm": "cleartext"` or external S3 tools are used) are visible in cleartext to the configured s3nomi gateway. Never place sensitive PII or ePHI inside bucket names or cleartext filenames.
- **Pre-Upload Shannon Entropy & MIME Inspection:** Computes size-scaled Shannon entropy $H = -\sum p_i \log_2(p_i)$ and server-identical structural magic-byte verification over the leading `256 KiB` window in Rust (`rust/s3nomi_inspection`).
- **Zero OS Keychain Escrow, 3 Local Postures, `S3G\x01` Family Guardian & Non-Unix Isolation:** Cryptographic keys, streaming frame buffers, and `S3nomiPayload` handles are scrubbed immediately upon drop (`zeroize`) or via explicit **Lock Vault** / **Forget Credentials** controls (`MlockedSecret32` locks 256-bit key pages via `mlock`/`MADV_DONTDUMP` on Unix and `VirtualAlloc`+`VirtualLock` with volatile wipe before `VirtualUnlock`/`VirtualFree` on Windows). `s3nomi_app` writes **zero** secrets to cloud-synced OS Keychains (`3` explicit local postures: `ColdKit`, sealed `0600` `.s3nomi-profile.v3` with `COMPILED_SECURITY_EPOCH` anti-rollback, and `EphemeralAmnesic`). Optional `2-of-3` $\text{GF}(2^8)$ Shamir **Family Guardian Recovery (`S3G\x01`)** stores zero server custody or social-graph rows on `s3nomi` / `s3nomi_site` (Workflow A phone-call rescue over `SLOT4-SAS4-PIN4` `X-Wing` relay + 1-click stolen-device `POST /account/rotate-key`, and Workflow B 100% offline 2-card rescue). On Windows, private vault/profile/guardian/key/staging files use Protected Owner-Only NTFS DACLs (`SE_DACL_PROTECTED`, current token User SID + `NT AUTHORITY\SYSTEM` + `BUILTIN\Administrators`), `FILE_ATTRIBUTE_NOT_CONTENT_INDEXED`, `FAT32`/`exFAT` `NonPersistentAclVolume` export warnings, exclusive `share_mode(0)` staging, and handle-based 128-bit `FileIdInfo` + `FILE_ATTRIBUTE_REPARSE_POINT == 0` TOCTOU/junction checks; on Apple (`iOS`/`macOS`), `UIFileSharingEnabled = false` and `LSSupportsOpeningDocumentsInPlace = false` keep private files strictly under `Library/Application Support/s3nomi/` (`NSFileProtectionComplete` + `NSURLIsExcludedFromBackupKey = true` + `com.apple.metadata:com_apple_backup_excludeItem`); and secret-bearing UI screens engage reference-counted `SecretScreenProtection` (`FLAG_SECURE` on Android, resign-active `UIBlurEffect` on iOS, `NSWindow.SharingType.none` on macOS).

### 2. Universal Accessibility (WCAG 2.1 AA & AAA)
- **Certified High-Contrast Presets:** 6 built-in color presets (`OceanBlue`, `ForestEmerald`, `NordicSlate`, `SunsetAmber`, `RoyalPurple`, `HighContrastMono`) compliant with WCAG AAA text contrast ($\ge 7.0:1$, up to $21.0:1$).
- **Fluid Dynamic Type:** Verified across `375 dp` mobile and desktop viewports to reflow with **zero layout overflow exceptions** under $2.0\times$ (200%) text magnification across **6 locales** (`en`, `es`, `ar` RTL, `zh`, `ru`, `hi`).
- **Assistive Technology & Screen Reader Parity:** Explicit `Semantics` headers, live regions (`liveRegion: true`), deterministic focus restoration (`AppAccessibility`), and `AppAccessibility.announce` vocalizations across every view and dialog with **zero semantic exclusions** (see [`ACCESSIBILITY.md`](ACCESSIBILITY.md) and [`COMPLIANCE.md`](COMPLIANCE.md)).
- **Touch & Tap Standards:** Interactive controls meet or exceed the $48\times 48\text{ dp}$ minimum touch target size.

### 3. Adaptive Multi-Design System Shells
- **Platform-Native by Default (`AppDesignSystem.auto`, including host-OS detection on Web via `defaultTargetPlatform.name`):**
  - **Windows** $\rightarrow$ **Fluent UI** (`fluent_ui` `FluentApp`, Acrylic styling, `NavigationView`).
  - **macOS / iOS** $\rightarrow$ **Cupertino** (`CupertinoApp`, SF-style sidebar, `CupertinoTabBar`).
  - **Android / Linux / BSD** $\rightarrow$ **Material 3** (`MaterialApp`, `ThemeData(useMaterial3: true)`, `NavigationRail` / `NavigationBar`).
- **Instant Runtime Override:** Switch brightness modes, color presets, layout modes, and locales (`en`/`es`/`ar`/`zh`/`ru`/`hi`, with `AppLanguagePreference.system` first-start resolution) in place without interrupting active transfers, or switch design systems (`MaterialShell` / `CupertinoShell` / `FluentShell`) from `SettingsView` while preserving `S3NomiSession` and cleanly aborting in-flight explorer transfers on shell unmount (`ShellNavigationMixin`).

### 4. Default Out-of-Band Autonomi P2P Reads, Streaming Multi-Gigabyte Transfers & Sovereign Offline Recovery
- **Out-of-Band First Across All 6 Platforms (`0` Gateway Payload Egress):** Committed downloads across Linux, macOS, Windows, iOS, Android, and Web stream directly from the decentralized Autonomi P2P swarm by default (`rust/src/oob_read/` multi-peer QUIC on Native; standalone `< 1.4 MiB` single-threaded `web/pkg-oob/` WebRTC Direct sidecar on Web), falling back to `S3HttpClient` HTTP `Range` + `If-Match` `GetObject` strictly when an object is still `"spooled"` on gateway NVMe or when 100% of outbound UDP handshakes are blocked (`OutOfBandUdpBlocked`), with live routing counters surfaced in `SettingsDiagnosticsCard`.
- **Strict `S3N\x03` Verification, Vault Integrity & Offline Recovery:** Default downloads enforce strict `S3N\x03` STREAM AEAD (`NonV3BespokeCiphertext` on non-v3 objects) while offering an explicit **`Download Raw Ciphertext`** menu action and confirmation prompt (verifying single-part 64-hex BLAKE3 `ETag` when available) for bespoke pre-encrypted objects (`.age`, `.gpg`, `rclone`, `restic`). Vault integrity also enforces `x-amz-meta-s3n-bind` Verify-on-Commit, `.s3nomi-vault-epoch.v3` vector-clock rollback checks (`EconomicCoalesced` vs `StrictS3` versioning), default `"pm": "siv"` deterministic path-segment encryption, zero-email `/_s3nomi/notices` (`x-s3nomi-pending-notices` / `x-s3nomi-deactivation-reason`), localized `https://s3nomi.net/{es,ar,zh,ru,hi}/...` portal deep links, strict WebPKI + TLS 1.3 `X25519MLKEM768` (`0x11ec`) pinning on `s3nomi.net` and `*.s3nomi.net`, and `s3nomi-cli audit-web` Web Vault integrity auditing against the 2-of-2 `Ed25519 + ML-DSA-65` signed `release-manifest.v1.json` + Autonomi `Pointer` witness. Users can export sealed `.s3nomi-manifest.v3` or plain `.ndjson` coordinate archives from `SettingsView` and mount a **Read-Only Out-of-Band Autonomi Recovery** catalog from `ConnectionView` even when the S3 gateway is completely offline. *(Direct P2P QUIC/WebRTC reads expose transport IP to swarm peers unless using a VPN, proxy, Tor, or opt-in Privacy Proxy Read.)*
- **Bounded `8 MiB` Streaming Up to `~80 GiB` & Cross-Platform Download Parity:** Single `PutObject` ($\le 8\text{ MiB}$) and S3 Multipart Upload ($> 8\text{ MiB}$ up to `10,000` parts with RAII `AbortMultipartUpload`, `active_uploads.rs` `24h` post-connect orphan sweeps, and Web `pagehide`/`beforeunload` `keepalive: true` CORS `DELETE` aborts via `web_lifecycle.dart`), paired with desktop streaming into `AtomicPartFile` (including trusted-UID ostree/Android mount-symlink normalization, `24h` `.s3nomi.part*` startup sweeps, and macOS sandboxed `Downloads` symlink resolution via `AppleStorageBridge`), pre-flight Unicode NFC + case-folding batch download collision detection (`FolderDownloadCoordinator` across POSIX/Android SAF/Web and `s3nomi-cli sync`, failing closed before clobbering sibling files on case-insensitive targets), Windows running-`.exe` `<filename>.s3nomi-old.<pid>` self-update swaps + write-locked detached `rust_lib_s3nomi_app.dll.sig` (`Ed25519 + ML-DSA-65`) verification (`s3nomi-cli.exe` `<longPathAware>` + WSL2/Docker `local_daemon` guidance), and chunked streaming downloads (`StreamingDownloadCore` / `WebOobPreparedDownload`) across `AndroidSafBridge` (`15m` idle stream reaper + `TransferForegroundService` `dataSync` keepalive), `AppleStorageBridge` (`beginBackgroundTransferTask` + `s3nomi_export/` zero-scrub), `BackgroundTransferKeepalive`, and Web `FileSystemWritableFileStream` / `Blob` / streaming ZIP `zip_stream_writer.dart`.
- **4-Worker Isolate & Web Slice Pool:** Directory uploads and downloads are bounded by `TransferWorkerPoolLimiter` (`maxGlobalWorkers = 4`), warming the `64 MiB` Argon2id master key once off the UI thread and distributing files across `Isolate.spawn` workers (`lib/src/utils/folder_transfer_workers_io.dart`) or Web Worker slices (`lib/src/utils/folder_transfer_workers_web.dart`) over bounded shared WebAssembly memory (`maximum: 4096` WASM pages = `256 MiB`).
- **Dual Upload Modes & Hierarchical Cancellation:** Toggle between Fast Mode (immediate gateway spooling) and Synchronous Mode (`x-s3nomi-sync: true`, blocking until `autonomi://` datamap consensus) with stream-filtered `/_s3nomi/manifest` reconciliation, bounded round-robin `HEAD` polling (`128` probes/sweep), and bucket/group-scoped `CancelRegistry` cancellation.

---

## Quick Start & Optional Sibling Repository (`../s3nomi`)

For full platform prerequisites, toolchain installation, Web reverse-proxy setup, and troubleshooting across Linux, macOS, Windows, Android, iOS, and Web, see **[`SETUP.md`](SETUP.md)**.

### 1. Hermetic Standalone Builds vs Optional `../s3nomi` Sibling Repository
- **Standalone Out-of-the-Box Mode (Default):** `s3nomi_app` compiles, lints, and runs all Rust workspace & OOB WASM sidecar tests (`521` `rust_lib_s3nomi_app` unit tests plus `s3nomi_inspection`, `s3nomi_cli`, `s3nomi_loader_verify`, `s3nomi_frb_stub`, and `rust/s3nomi_oob_wasm/`) and all `42` fast Flutter unit/widget/hygiene suites (`43` total `test/` suites) **100% hermetically** without `../s3nomi` checked out (`rust/s3nomi_inspection/build.rs` compiles strictly from its committed `fallback/` snapshot, and client binaries / `web/pkg/*.wasm` never embed upstream server sources).
- **Full Sibling Integration Mode (`../s3nomi` or `$S3NOMI_DIR`):** Placing the companion `s3nomi` repository alongside `s3nomi_app` (`parent_dir/{s3nomi,s3nomi_app}`) and installing Foundry's `anvil` additionally:
  1. Synchronizes `rust/s3nomi_inspection/fallback/` with upstream `s3nomi/src/gateway/inspection.rs` via [`tool/sync_inspection_fallback.sh`](tool/sync_inspection_fallback.sh).
  2. Enables live `s3nomi --devnet` integration fixtures via [`scripts/test_server.sh`](scripts/test_server.sh), [`test/support/s3nomi_fixture.dart`](test/support/s3nomi_fixture.dart), [`integration_test/view_coverage_test.dart`](integration_test/view_coverage_test.dart), and the desktop **Start Local s3nomi Server (Dev Sandbox)** launcher (which gracefully stops the daemon on app exit via `stopSpawnedServer()` while preserving `s3nomi.db` and `spool/`).

- **Guardian Recovery Key-Domain Separation (`guardian_claim`):** `S3G\x01` Guardian shares seal post-KDF `master_key` (`"m":"guardian_claim"`, `"mk"`) and optionally pre-KDF keyless `vk` (`"kvk"`) so Recovery Kit import rejects Guardian claims instead of double-deriving. Use `s3nomi-cli --guardian-claim <path>` (or the app's **Import Guardian Claim** button) to import recovered claims, and split mint flags `--master-key-file` / `--master-key-hex` (post-KDF) vs `--keyless-vault-key-file` / `--keyless-vault-key-hex` (pre-KDF).

### 2. Install `s3nomi_app` Dependencies
Requires Flutter `3.47+` (Dart `^3.13.0`) and Rust `1.85+`:
```bash
# Fetch Flutter workspace packages
flutter pub get

# Run fast cone verification (l10n + web/pkg ABI check + flutter analyze + cargo check + 225+ fast tests)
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

# Build production Web release (256 MiB bounded shared WASM memory + < 1.4 MiB OOB WebRTC sidecar + COI Service Worker)
./tool/build_web_wasm.sh
./tool/build_oob_wasm.sh
flutter build web --release
```

When connecting external S3 CLIs (`aws-cli`, `rclone`, `restic`, or AWS SDKs) to `https://s3.s3nomi.net`, **explicitly enable path-style addressing** (`addressing_style = path`, `force_path_style = true`, or `-o s3.bucket-lookup=path`). Note that `s3nomi_app` and `s3nomi-cli` use encrypted path mode (`"pm": "siv"`) by default; keep buckets dedicated per tool (standard S3 practice) or pass `--path-mode cleartext` (`"pm": "cleartext"`) if you explicitly want cleartext object keys interoperable with external S3 CLIs. For production Web deployments, serve `build/web/` with `Cross-Origin-Opener-Policy: same-origin` and `Cross-Origin-Embedder-Policy: require-corp` on `https://app.s3nomi.net`, and front cross-origin `s3nomi` gateways with the hardened Nginx ([`deploy/nginx/s3nomi.conf`](deploy/nginx/s3nomi.conf)) or Caddy ([`deploy/caddy/Caddyfile`](deploy/caddy/Caddyfile)) reverse-proxy configurations so all explicit exposed headers are configured.

---

## Testing Matrix & Verification

[`./tool/dev.sh`](tool/dev.sh) provides single-command verification mirroring `.github/workflows/ci.yml`:

### 1. Rust Workspace Unit Tests & Clippy
```bash
./tool/dev.sh rust
```
- **Workspace & Sidecar Unit Tests:** Runs unit tests across `rust_lib_s3nomi_app` (`521` tests), `s3nomi_inspection`, `s3nomi_cli`, `s3nomi_loader_verify`, `s3nomi_frb_stub`, and `rust/s3nomi_oob_wasm/`, enforced alongside `cargo clippy --workspace --all-targets --locked -- -D warnings` and `cargo audit`.

### 2. Flutter Unit, Widget, Hygiene & Adversarial Verification Gates
```bash
# All 42 fast unit, widget & hygiene suites in test/ (43 total, excluding opt-in @Tags(['build-smoke']) and @Tags(['live-daemon']) targets)
./tool/dev.sh quick

# Full 7-stage pre-PR CI gate (codegen --check, hermetic cargo check, rust, audit, wasm --check, analyze, test) + Node WASM integration tests + headless browser E2E + Linux smoke
./tool/dev.sh ci
./tool/dev.sh wasm-it
./tool/dev.sh web-e2e
./tool/dev.sh linux-smoke

# Dual-target S3 wire parity & live s3nomi --devnet integration suite (requires ../s3nomi release binaries + anvil)
flutter test --no-pub test/s3_wire_differential_mock_test.dart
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
| **[`LAUNCH.md`](LAUNCH.md)** | Multi-platform release build, code-signing, notarization, Web WASM deployment, and `SHA256SUMS` publication runbook. |
| **[`SCALING.md`](SCALING.md)** | Zero-state Web-Vault static scaling, P2P swarm fan-out, `~80 GiB` streaming memory envelopes, and multi-cell gateway routing. |
| **[`CONTRIBUTING.md`](CONTRIBUTING.md)** | Decoupled UI package rule, thin-FRB/pure-Rust architectural contract, test gates, and PR checklist. |
| **[`COMPLIANCE.md`](COMPLIANCE.md)** | Technical standards & regulatory alignment report: v3 STREAM AEAD/Argon2id specs, HIPAA/SOC 2 technical-safeguard qualifications, GDPR/CCPA, WCAG 2.1 AA/AAA VPAT conformance, and EAR ECCN 5D002. |
| **[`SECURITY.md`](SECURITY.md)** | Threat model, zero-knowledge cryptographic specification, memory isolation, and vulnerability disclosure policy. |
| **[`ACCESSIBILITY.md`](ACCESSIBILITY.md)** | VPAT / WCAG 2.1 AA & AAA Conformance Report and assistive technology testing guide. |
| **[`THREAT_MODEL.md`](THREAT_MODEL.md)** | STRIDE and DREAD threat matrix across trust zones 0–3. |
| **[`DISCLAIMER.md`](DISCLAIMER.md)** | Non-custodial zero-knowledge storage disclaimer and export compliance notice. |
| **[`PRIVACY.md`](PRIVACY.md)** | Zero-telemetry policy, local-only processing guarantee, Out-of-Band P2P network scope, and GDPR Article 17 cryptographic erasure. |
| **[`TERMS_OF_SERVICE.md`](TERMS_OF_SERVICE.md)** | Open-source software license scope and hosted s3nomi service terms (`s3nomi LLC`). |
| **[`LAW_ENFORCEMENT.md`](LAW_ENFORCEMENT.md)** | Zero-telemetry client architecture notice and hosted gateway statutory legal-process reference. |
| **[`TODO.md`](TODO.md)** | Historical remediation ledger and active engineering roadmap across cryptographic, platform, accessibility, and IP-hygiene milestones. |

---

## License

Dual-licensed under [`LICENSE-MIT`](LICENSE-MIT) and [`LICENSE-APACHE`](LICENSE-APACHE).
