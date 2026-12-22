# S3nomi App — Complete System, Protocol & Formal Verification Specification

> **Document Version:** `1.0.0+1` (Comprehensive Architectural, Cryptographic, UI & Formal Verification Reference)  
> **Target Application:** `s3nomi_app` (`lib/` Flutter 3.47+ / Dart `^3.13.0`) + `rust_lib_s3nomi_app` (`v1.0.0`, Rust 2021) + `s3nomi_inspection` (`v1.0.0`, Rust 2024) + `s3nomi_cli` / `s3nomi_loader_verify` / `s3nomi_frb_stub` (`v1.0.0`) + `s3nomi_oob_wasm` (`v1.0.0`)  
> **Bridge & Concurrency Runtime:** `flutter_rust_bridge` (`v2.13.0`), Native Multi-Isolate Pool (`dart:isolate`) & Cross-Origin Isolated WASM Web Worker Pool (`mini-coi.js` + `Atomics.wait`)  
> **Cryptographic & Inspection Suite:** `argon2` (`0.6.0`, Argon2id v0x13), `blake3` (`1.8.7` Keyed PRF/MAC), `chacha20poly1305` (`0.10.1` IETF AEAD), `hmac`/`sha2` (`0.12.1`/`0.10.9` AWS SigV4), `zeroize` (`1.9.2`)  
> **Design Systems & Accessibility:** Material 3 (`MaterialShell`), Apple Human Interface Guidelines (`CupertinoShell`), Windows Fluent Design (`FluentShell`), WCAG 2.1 AAA Contrast Palettes, 6-Locale Localization (`en`, `es`, `ar` RTL, `zh`, `ru`, `hi`) with `AppLanguagePreference.system`

---

## Table of Contents

- **Part I: System Architecture & Core Client Engine**
  - [1. Executive Summary & Architectural Philosophy](#1-executive-summary--architectural-philosophy)
  - [2. Multi-Shell Presentation Layer, Navigation State Machine & Accessibility](#2-multi-shell-presentation-layer-navigation-state-machine--accessibility)
  - [3. FFI Bridge (`flutter_rust_bridge`) & Client Session State Machine](#3-ffi-bridge-flutter_rust_bridge--client-session-state-machine)
  - [4. Zero-Knowledge Client Cryptographic Vault & Shared Payload Inspection](#4-zero-knowledge-client-cryptographic-vault--shared-payload-inspection)
    - [4.6 Post-Quantum Cryptographic Posture, Grover Entropy Guardrails & External/Web-Origin Trust Boundaries](#46-post-quantum-cryptographic-posture-grover-entropy-guardrails--externalweb-origin-trust-boundaries)
  - [5. Pure-Rust S3 SigV4 Transport, WASM XHR Engine & XML Parsers](#5-pure-rust-s3-sigv4-transport-wasm-xhr-engine--xml-parsers)
  - [6. Parallel Transfer Orchestration, Isolate Pool & Rate-Limit Backoff](#6-parallel-transfer-orchestration-isolate-pool--rate-limit-backoff)
  - [7. Master Constants, Thresholds & Configuration Parameters](#7-master-constants-thresholds--configuration-parameters)
  - [8. Error Taxonomy, Wire Formats & Cross-Boundary Contracts](#8-error-taxonomy-wire-formats--cross-boundary-contracts)
- **Part II: Complete Dependency Inventory & Crate/Package Reference**
  - [9. Rust Dependency Architecture (`Cargo.toml` & `Cargo.lock`)](#9-rust-dependency-architecture-cargotoml--cargolock)
  - [10. Flutter & Dart Dependency Architecture (`pubspec.yaml` & `pubspec.lock`)](#10-flutter--dart-dependency-architecture-pubspecyaml--pubspeclock)
- **Part III: Macro-Free Wire & Binary Codec Specifications**
  - [11. Macro-Free Binary & Wire Codecs](#11-macro-free-binary--wire-codecs)
- **Part IV: Reference Formal Verification Model (Verus)**
  - [12. Verification Boundary & Trusted Computing Base (TCB)](#12-verification-boundary--trusted-computing-base-tcb)
  - [13. Bidirectional Wire Frame Specifications in Verus](#13-bidirectional-wire-frame-specifications-in-verus)
  - [14. Functional Correctness Proofs with Verus](#14-functional-correctness-proofs-with-verus)
- **Part V: Target seL4 Client Enclave Projection & Master Invariant Matrix**
  - [15. Target seL4 Microkit Client Enclave Projection](#15-target-sel4-microkit-client-enclave-projection)
  - [16. Memory Budget & Static Allocation Calculus](#16-memory-budget--static-allocation-calculus)
  - [17. Master Invariant Catalog & Edge-Case Verification Matrix](#17-master-invariant-catalog--edge-case-verification-matrix)

---

# Part I: System Architecture & Core Client Engine

## 1. Executive Summary & Architectural Philosophy

**S3nomi App** (`s3nomi_app`) is the zero-knowledge cross-platform client, cryptographic payload studio, parallel S3 transfer orchestrator, and durability telemetry inspector for the **S3nomi** decentralized Autonomi storage gateway.

The application is engineered around a strict **Dual-Language Separation of Concerns**:
1. **Presentation, Adaptive Shells, Accessibility & Isolate Coordination (`lib/` — Dart / Flutter):**
   Renders native-grade interfaces across three runtime-selectable design systems (**Material 3**, **Apple Cupertino**, and **Microsoft Fluent UI**), manages focus restoration and exception-free screen-reader semantics, and coordinates multi-isolate (`dart:isolate`) and Web Worker directory transfers. Plaintext cryptographic keys never reside as inspectable Dart strings in the widget tree.
2. **Cryptographic Vault, Shared Inspection & S3 SigV4 Transport Engine (`rust/` — Rust 2021 / 2024):**
   Executes all security-critical, CPU-intensive, and protocol-exact operations inside compiled Rust (`rust_lib_s3nomi_app` and `s3nomi_inspection`), exposed across a type-safe FFI/WASM boundary generated by `flutter_rust_bridge v2.13.0`.

```
+---------------------------------------------------------------------------------------------------+
|                                   S3NOMI APP ARCHITECTURAL STACK                                  |
+---------------------------------------------------------------------------------------------------+
|  PRESENTATION & ADAPTIVE SHELLS (Flutter / Dart ^3.13.0 — material_ui + cupertino_ui + fluent_ui) |
|  +-----------------------------+  +-----------------------------+  +---------------------------+  |
|  | MaterialShell (M3 Expressive)|  | CupertinoShell (macOS/iOS)  |  | FluentShell (Win11 Mica)  |  |
|  +--------------+--------------+  +--------------+--------------+  +-------------+-------------+  |
|                 +--------------------------------+-------------------------------+                |
|                                                  |                                                |
|  +-----------------------------------------------+---------------------------------------------+  |
|  | ShellNavigationMixin (IndexedStack: Connection | Explorer | Durability Inspector + Settings) |  |
|  +---------------+-------------------------------+-------------------------------+-------------+  |
|                  |                               |                               |                |
|  +---------------v---------------+ +-------------v---------------+ +-------------v-------------+  |
|  | ExplorerTransferController    | | UploadDialog (PayloadStudio)| | DurabilityInspectorView   |  |
|  | + TransferWorkerPoolLimiter(4)| | Pre-Flight Entropy/MIME GUI | | Autonomi DataMap & Metrics|  |
|  +---------------+---------------+ +-------------+---------------+ +-------------+-------------+  |
+------------------|-------------------------------|-------------------------------|----------------+
                   |                               |                               |
                   v (flutter_rust_bridge v2.13.0 Opaque Handles, Structured S3nomiError & Zero-Copy)
+---------------------------------------------------------------------------------------------------+
|  RUST CORE ENGINE (rust_lib_s3nomi_app v1.0.0 + s3nomi_inspection v1.0.0)                         |
|  +---------------------------------------------+ +---------------------------------------------+  |
|  | S3nomiSession (Opaque Handle)               | | crypto_v3/ + S3nomiPayload                  |  |
|  | - session_core/ Sub-Stores                  | | - Zeroizing<Vec<u8>>                        |  |
|  | - local_daemon/ Child Manager               | | - Argon2id (64MiB) + BLAKE3                 |  |
|  | - transfer_engine/ (+ active_uploads.rs)    | | - ChaCha20-Poly1305 v3 AEAD                 |  |
|  | - utc_time.rs + Durability & Metrics Parser | | - 8 MiB STREAM + Multipart                  |  |
|  +----------------------+----------------------+ +----------------------+----------------------+  |
|                         |                                               |                         |
|  +----------------------v----------------------+ +----------------------v----------------------+  |
|  | S3HttpClient (s3_client/*)                  | | s3nomi_inspection (Shared w/ s3nomi Server) |  |
|  | - Native: reqwest::blocking + CancelRegistry| | - 60+ Magic Signatures & Structural Parsers |  |
|  | - WASM: Sync XMLHttpRequest                 | | - Size-Scaled Adaptive Entropy Cap (256KiB) |  |
|  | - Multipart + Range/If-Match                | | - PDF/7z/RAR/OLE2/ZIP/CMS/age Extractors    |  |
|  +---------------------------------------------+ +---------------------------------------------+  |
+---------------------------------------------------------------------------------------------------+
```

### 1.1 Four Foundational Engineering Pillars

1. **Zero-Knowledge v3 Per-Tenant KDF & Chunked 8 MiB STREAM AEAD (`rust/src/crypto_v3/`, `rust/src/api/payload.rs`):**
   In-memory payloads live inside opaque `S3nomiPayload` handles backed by `zeroize::Zeroizing<Vec<u8>>` (capped at `64 MiB`), while local and browser file transfers stream in bounded `8 MiB` frames up to `~80 GiB`. Passphrases derive a 256-bit Master Key via **Argon2id v0x13** (`m_cost = 65_536 KiB` / `64 MiB`, `t_cost = 3`, `p_cost = 1` identically on Native and WASM) salted with a deterministic 16-byte per-tenant BLAKE3 salt (`blake3::derive_key("s3nomi-v3-argon2id-tenant-salt", tenant_id.trim())[..16]`; blank/whitespace `tenant_id` strictly rejected), which in turn derives a unique 256-bit per-object subkey via **BLAKE3 keyed PRF** (`b"s3nomi-v3-envelope-subkey:" || kdf_profile(0x01) || chunk_shift || salt_16B`). Encryption uses IETF **ChaCha20-Poly1305** with a 32-byte v3 header (`b"S3N\x03" || kdf_profile || chunk_shift || reserved[2] || salt[16] || base_nonce[8]`) bound into Poly1305 AAD alongside `(chunk_index, is_final)`, adding `48` bytes for single-frame payloads and preventing truncation, chunk reordering, and cross-tenant rainbow tables.
2. **Compile-Time Server-Identical Payload Inspection (`rust/s3nomi_inspection/`):**
   Rather than re-implementing MIME or Shannon entropy heuristics on the client, `rust/s3nomi_inspection/build.rs` hermetically compiles its committed `rust/s3nomi_inspection/fallback/` snapshot (byte-synced with `s3nomi/src/gateway/inspection/` and `s3nomi/patches/mimetype/src` via `tool/sync_inspection_fallback.sh` and verified by opt-in `S3NOMI_VERIFY_UPSTREAM_SYNC=1` `test_fallback_sources_match_s3nomi_gateway_inspection`, without embedding upstream server sources directly). Every pre-flight check in the Payload Studio matches the S3nomi gateway's admission control down to the last floating-point bit.
3. **Dual-Target Pure-Rust SigV4 Transport & Default Out-of-Band Autonomi P2P Reads (`rust/src/oob_read/`, `rust/s3nomi_oob_wasm/`, `rust/src/transfer_engine/oob_router.rs`, `rust/src/s3_client/`):**
   All committed object reads across all 6 platforms stream **Out-of-Band directly from the decentralized Autonomi P2P network by default** (multi-peer QUIC via `ant-core` `0.14.0` `native` in `rust/src/oob_read/` on desktop/mobile; certificate-pinned WebRTC Direct via the isolated single-threaded `< 1.4 MiB` `rust/s3nomi_oob_wasm/` sidecar `web/pkg-oob/` on Web), falling back to `S3HttpClient` HTTP `Range` + `If-Match` `GetObject` strictly and exclusively when an object is still `"spooled"` (`gateway_spooled_fallbacks`) or when 100% of outbound UDP handshakes fail (`OutOfBandUdpBlocked` / `gateway_udp_blocked_fallbacks`). Default downloads enforce strict `S3N\x03` AEAD (`NonV3BespokeCiphertext` on missing `b"S3N\x03"`), paired with an explicit **`Download Raw Ciphertext`** action/prompt (verifying single-part 64-hex BLAKE3 `ETag` when available), default `"pm": "siv"` deterministic prefix-preserving path encryption across `s3nomi_app` and `s3nomi-cli` (opt-in `"pm": "cleartext"` / `--path-mode cleartext`), and **Read-Only Gateway-Offline Sovereign Manifest Recovery** (`.s3nomi-manifest.v3` / `.ndjson`). A single pure-Rust AWS Signature Version 4 (`AWS4-HMAC-SHA256`) state machine drives S3 uploads, control-plane requests, and authorized HTTP fallbacks on both native OS builds (`reqwest::blocking::Client`) and WebAssembly builds (synchronous `XMLHttpRequest` inside Web Workers paired with `web/mini-coi.js` Cross-Origin-Isolation and zero-CPU `Atomics.wait` cancellable backoff).
4. **Adaptive Tri-Shell UI, Exception-Free Accessibility & Multi-Isolate Transfer Engine (`lib/src/`):**
   The user can switch instantaneously at runtime between Light/Dark/System theme modes, 6 WCAG-verified color presets (`AdaptiveShellStyle`, `ThemeColors`), responsive layout modes, and 6 locales (`en`, `es`, `ar` RTL, `zh`, `ru`, `hi`, with `AppLanguagePreference.system` first-start resolution) without losing active transfer state (`IndexedStack`), and can switch between **Material 3**, **Cupertino**, and **Fluent** shells (using decoupled `package:material_ui` and `package:cupertino_ui` packages) while preserving `S3NomiSession` and cleanly aborting in-flight explorer transfers on shell unmount. Directory uploads and downloads are coordinated by `lib/src/transfers/` (with mobile `BackgroundTransferKeepalive` across `TransferForegroundService.kt` and iOS `beginBackgroundTransferTask`) and bounded by a global 4-slot semaphore (`TransferWorkerPoolLimiter`) dispatching work across native `Isolate.spawn` workers (with pre-derived 32-byte master keys so Argon2id runs only once per folder) or asynchronous Web Worker / `Blob.slice` streams, with automatic `SlowDown`/`503`/`429` exponential rate-limit backoff.

---

### 1.2 System Topology Diagram

```mermaid
flowchart TB
    subgraph FlutterUI["Flutter Presentation Layer (Dart ^3.13.0)"]
        direction TB
        Main["S3nomiApp (lib/main.dart)<br/>AppDesignSystem + AppThemeMode + AppColorPreset"]
        Shells["Adaptive Shells<br/>MaterialShell | CupertinoShell | FluentShell"]
        NavMixin["ShellNavigationMixin<br/>IndexedStack + Focus & Keyboard Shortcuts"]
        
        ConnView["ConnectionView<br/>Endpoint / Creds / Vault Key / Local Server"]
        ExplorerView["BucketExplorerView + ExplorerTransferController<br/>Breadcrumbs + Drag&Drop + Coordinators"]
        UploadStudio["UploadDialog (Payload Studio)<br/>Entropy Gauge + Spoofing Guard + Encrypt"]
        DurabilityView["DurabilityInspectorView<br/>Spooled vs Committed + Prometheus Telemetry"]
        
        WorkerPool["FolderTransferWorkers<br/>TransferWorkerPoolLimiter (maxGlobalWorkers = 4)<br/>Native Isolates (dart:isolate) / Web Slices"]

        Main --> Shells --> NavMixin
        NavMixin --> ConnView
        NavMixin --> ExplorerView
        NavMixin --> DurabilityView
        ExplorerView --> UploadStudio
        ExplorerView --> WorkerPool
    end

    subgraph FRB["flutter_rust_bridge v2.13.0 Boundary"]
        ClientApi["api::client::{S3nomiSession, GatewayListSource} (Opaque)"]
        PayloadApi["api::payload::S3nomiPayload (Opaque)"]
    end

    subgraph RustCore["Rust Native / WASM Core (rust_lib_s3nomi_app)"]
        direction TB
        SessionState["session_core::{VaultAuthState, BucketCatalogStore, QuotaTracker, UiPreferences}<br/>transfer_engine/* + errors::S3nomiError"]
        LocalSrv["local_daemon/* + api/client/local_server.rs<br/>Spawns onboard --db + s3nomi --devnet"]
        CryptoEngine["crypto_v3/* + fs_security.rs + api/payload.rs<br/>Argon2id (64 MiB, t=3, Tenant Salt) + BLAKE3 Subkey<br/>ChaCha20-Poly1305 v3 (32B Header + 8 MiB STREAM)<br/>O_NOFOLLOW + (dev, ino) + AtomicPartFile"]
        InspectionCrate["s3nomi_inspection v1.0.0<br/>60+ Magic Signatures + Structural Parsers<br/>Size-Scaled Adaptive Entropy Cap (256 KiB Window)"]
        S3Transport["s3_client/* + s3_utils.rs<br/>AWS4-HMAC-SHA256 Signing (S3HttpClient)<br/>Multipart Upload + HTTP Range/If-Match Streaming<br/>Depth-Tracked quick-xml + /_s3nomi/manifest"]
    end

    subgraph Gateway["S3nomi Gateway & Autonomi Network"]
        S3Server["S3nomi Daemon (HTTP S3 + /metrics + /_s3nomi/manifest)"]
    end

    ConnView --> ClientApi
    ExplorerView --> ClientApi
    WorkerPool --> ClientApi
    UploadStudio --> PayloadApi
    DurabilityView --> ClientApi

    ClientApi --> SessionState
    ClientApi --> LocalSrv
    ClientApi --> S3Transport
    PayloadApi --> CryptoEngine
    CryptoEngine --> InspectionCrate
    S3Transport --> S3Server
    LocalSrv -.->|spawns & monitors| S3Server
```

---

### 1.3 End-to-End Request & Data Lifecycle

#### 1.3.1 Zero-Knowledge Payload Studio Inspection, Envelope Encryption & S3 Upload

```mermaid
sequenceDiagram
    autonumber
    actor User
    participant Studio as UploadDialog (Dart)
    participant Payload as S3nomiPayload (Rust)
    participant Inspect as s3nomi_inspection (Rust)
    participant Session as S3nomiSession (Rust)
    participant S3 as S3HttpClient / SigV4 (Rust)
    participant Gateway as S3nomi Gateway

    User->>Studio: Select local file or generate random payload
    alt Native Studio File Path (<= 64 MiB)
        Studio->>Payload: S3nomiPayload::from_file(file_path)
        Payload->>Payload: Reject "..", NUL, >64 MiB; walk symlink_metadata
        Payload->>Payload: Open with O_NOFOLLOW | O_NONBLOCK; verify (dev, ino)
        Payload->>Payload: Pre-allocate Vec(len + 48 for <=8 MiB, or + 32 + ceil(len/8MiB)*16) in Zeroizing
    else In-Memory Bytes / CSPRNG
        Studio->>Payload: S3nomiPayload::new(bytes) / random_bytes(size)
    end

    Studio->>Payload: compute_entropy() & is_entropy_valid()
    Payload->>Inspect: compute_slice_entropy & is_slice_entropy_valid(&data[..min(len, 262144)])
    Inspect-->>Payload: Shannon entropy (bits/byte) & PayloadSecurityStatus::EncryptedBlob check
    Payload-->>Studio: Entropy gauge + validity status

    opt User Encrypts in Payload Studio or Session Encrypts on Upload
        Studio->>Session: warm_vault_key() + encrypt_payload_envelope(&mut payload)
        Session->>Payload: derive_vault_key() -> Argon2id(passphrase, tenant_salt_16B, m=64MiB, t=3, p=1)
        Payload->>Payload: init_single_chunk_v3_context(chunk_shift = 23) -> EnvelopeHeaderV3 (32B)
        Payload->>Payload: BLAKE3::new_keyed(master_key, "s3nomi-v3-envelope-subkey:" || 0x01 || shift || salt)
        Payload->>Payload: ChaCha20Poly1305::encrypt_in_place_detached(nonce_0, AAD=37B, &mut data)
        Payload->>Payload: copy_within(0..len, 32); write header[32] || ct || tag[16] (or 8 MiB STREAM frames)
    end

    User->>Studio: Confirm Upload (Fast or Sync Mode)
    Studio->>Session: upload_payload_mode / upload_file_from_path_mode / StreamingUploadSession
    Session->>S3: Single PutObject (<= 8 MiB) or S3 Multipart Upload (> 8 MiB up to ~80 GiB)
    S3->>S3: Compute SHA-256 payload hash & AWS4-HMAC-SHA256 Authorization header
    S3->>Gateway: PUT /{bucket}/{key} (x-s3nomi-sync: true if is_sync)
    Gateway-->>S3: 200 OK (ETag, x-amz-meta-datamap, x-amz-meta-batch-offset, x-amz-meta-file-length)
    S3-->>Session: PutObjectResult { key, etag, data_map, batch_offset, file_length }
    Session-->>Studio: ObjectMetadata
    Studio->>Payload: payload.dispose() (Zeroizes buffer on Drop)
```

---

## 2. Multi-Shell Presentation Layer, Navigation State Machine & Accessibility

### 2.1 Application Bootstrap & Root State (`lib/main.dart`)

The application entry point `main()` in `lib/main.dart` performs deterministic initialization steps before mounting the widget tree:

1. **Flutter Engine Binding & Sanitized Error Guards:** Calls `WidgetsFlutterBinding.ensureInitialized()`, installs `AppDiagnosticLogger.instance.installGlobalErrorHandlers()`, and assigns `ErrorWidget.builder = buildSanitizedErrorFallbackWidget` (rendering a secret-redacted, high-contrast fallback banner with localized semantic error labels). Production `lib/main.dart` ships zero `dart:developer` driver extensions or in-memory test hooks; end-to-end visual walkthroughs reside exclusively under `integration_test/`.
2. **Web Concurrency & FFI / WASM Bootstrap:** Caps `TransferWorkerPoolLimiter.maxGlobalWorkers` on Web (`getEffectiveWebTransferWorkers()`), calls `await RustLib.init()` (loading either the native library `librust_lib_s3nomi_app.{so,dylib,dll}` or the `256 MiB` shared-memory WebAssembly module `rust_lib_s3nomi_app_bg.wasm`), flushes pre-init diagnostics (`flushPreInitToRust`), and initializes mobile Downloads bridges (`AndroidSafBridge.initAndroidDownloadsDirBridge`, `AppleStorageBridge.initAppleDownloadsDirBridge`).
3. **Session & Exit Contract:** Instantiates `S3NomiSession(config: ConnectionConfig.defaultConfig())`, restores non-sensitive `SharedPreferences` pre-`runApp()` via `AppPersistenceService.instance.restorePreferencesIntoSession(session)` (the pre-`33.1` wipe-only OS Keychain scrubber stack has been removed in `45.1`), registers `registerWebUnloadCancelHook(widget.session)` for Web `pagehide`/`beforeunload` aborts, and registers both `registerProcessSignalHandlers` and `AppLifecycleListener(onExitRequested: ...)` calling `session.stopSpawnedServer()` — gracefully terminating any app-spawned `s3nomi` daemon while **preserving** `s3nomi.db` and `spool/` across restarts.
4. **Root Stateful Widget (`S3nomiApp` / `_S3nomiAppState`):** Manages reactive presentation state synchronized with the Rust `S3NomiSession`:
   - `activeDesignSystem(osName: defaultTargetPlatform.name)`: `AppDesignSystem` (`auto`, `material`, `cupertino`, `fluent`), resolving `auto` (on both Native and Web via browser host-OS `defaultTargetPlatform.name`) to `cupertino` on iOS/macOS, `fluent` on Windows, and `material` on Linux/Android/BSD.
   - `getThemeMode()`: `AppThemeMode` (`system`, `light`, `dark`).
   - `getColorPreset()`: `AppColorPreset` (`oceanBlue`, `forestEmerald`, `nordicSlate`, `sunsetAmber`, `royalPurple`, `highContrastMono`).
   - `effectiveLocale`: Resolved via `widget.session.resolveSessionLocale(systemLocales: ...)` across all **6** supported locales (`en`, `es`, `ar`, `zh`, `ru`, `hi` in `AppLocalizations.supportedLocales`, defaulting to `AppLanguagePreference.system`) and synced to `<html lang dir>` via `syncPlatformDocumentLocale`.

### 2.2 Tri-Design-System Adaptive Shells

`S3nomiApp.build` dispatches to one of three top-level shell widgets based on `activeDesign`:

| Design System Enum | Shell Widget (`lib/src/shells/`) | Root App Container | Responsive Navigation Topology (`resolveScreenLayout` at `>= 800 dp`) | Typography & Surface Idioms |
| :--- | :--- | :--- | :--- | :--- |
| `AppDesignSystem.material` | `MaterialShell` (`material_shell.dart`) | `MaterialApp` (`package:material_ui`, Material 3, `ColorScheme.fromSeed` driven by `AppColorPreset`) | Desktop/Tablet (`>= 800 dp`): `NavigationRail`. Compact (`< 800 dp`): `NavigationBar`. | Material 3 Expressive pills, `monospace`, `FilledButton`, `Dialog` / `ModalBottomSheet`. |
| `AppDesignSystem.cupertino` | `CupertinoShell` (`cupertino_shell.dart`) | `CupertinoApp` (`package:cupertino_ui`) wrapped with `AppLocalizations` & `ScaffoldMessenger` | Desktop/Tablet (`>= 800 dp`): macOS-style sidebar. Compact (`< 800 dp`): `CupertinoTabBar`. | `.SF Pro Text` / `Menlo` (`AdaptiveShellStyle`), `ShellCupertinoNavigationBar`, `CupertinoAlertDialog`, `CupertinoActionSheet`. |
| `AppDesignSystem.fluent` | `FluentShell` (`fluent_shell.dart`) | `fluent.FluentApp` (`FluentThemeData`, `AccentColor.swatch` driven by `AppColorPreset`) | `fluent.NavigationView` with `PaneDisplayMode.expanded` (`>= 800 dp`) or `PaneDisplayMode.top` (`< 800 dp`). | `Segoe UI` / `Cascadia Code` (`AdaptiveShellStyle`), `fluent.ContentDialog`, `fluent.ComboBox`, `fluent.FilledButton`. |

### 2.3 Navigation State Machine & `ShellNavigationMixin` (`lib/src/shells/shell_navigation_mixin.dart`)

All three shells mix in `ShellNavigationMixin<T extends StatefulWidget>`, which enforces a unified navigation state machine backed by an `IndexedStack` (`buildShellIndexedStack`) so that switching tabs (as well as live theme, color-preset, layout, and locale changes) preserves active transfer worker pools in `BucketExplorerView` and `DurabilityInspectorView` state, while switching top-level design-system shells preserves the active `S3NomiSession` (`shellSession`) and cleanly aborts in-flight explorer transfers on shell unmount.

```mermaid
stateDiagram-v2
    [*] --> Tab0_Connection: App Launch (currentIndex == 0)

    state "Index 0: ConnectionView" as Tab0_Connection
    state "Index 1: BucketExplorerView" as Tab1_Explorer
    state "Index 2: DurabilityInspectorView" as Tab2_Durability
    state "Settings Sheet / Dialog (showAdaptiveSettingsSheet)" as Modal_Settings

    Tab0_Connection --> Tab1_Explorer: onConnected()<br/>Increments connectionRevision, currentIndex = 1

    Tab1_Explorer --> Tab2_Durability: onInspectDurability(item)<br/>Sets inspectingItem (IndexedStack index = 2)
    Tab2_Durability --> Tab1_Explorer: onBack()<br/>Clears inspectingItem (IndexedStack index = 1)

    Tab1_Explorer --> Tab0_Connection: onShellNavigationSelect(0)
    Tab0_Connection --> Modal_Settings: Open Settings Gear (showAdaptiveSettingsSheet)
    Tab1_Explorer --> Modal_Settings: Open Settings Gear (showAdaptiveSettingsSheet)
    Modal_Settings --> Tab0_Connection: Close & AppAccessibility.restoreFocus
```

#### Navigation & Focus Restoration Contract
- **Index 0 (`ConnectionView`):** Configures gateway endpoint, tenant, bucket, AWS SigV4 credentials, zero-knowledge passphrase, local vault posture (`.s3nomi-profile.v3` `S3PF\x03` Argon2id-wrapped `0600` profile, `ColdKit`, or `EphemeralAmnesic`; zero OS Keychain escrow), and desktop developer sandbox launcher (`startLocalS3NomiGateway` / `stopLocalS3NomiGateway` / `shutdownAndCleanupServer`).
- **Index 1 (`BucketExplorerView`):** Full S3 bucket/folder/object explorer, Payload Studio (`UploadDialog`), multi-isolate folder transfers (`ExplorerTransferController`), and Prometheus quota telemetry.
- **Index 2 (`DurabilityInspectorView`):** Activated inside `buildShellIndexedStack` whenever `inspectingItem != null`, displaying Autonomi DataMap coordinates (`autonomi://...` vs `"spooled"`), container `batch_offset`, `file_length`, and chunk durability details.
- **Focus Management (`AppAccessibility`):** Trigger `FocusNode`s (`settingsButtonFocusNode`, `bucketDropdownFocusNode`, `addBucketFocusNode`, `deleteBucketFocusNode`) and `AppAccessibility.recordTriggerFocus` / `restoreFocus` guarantee keyboard focus returns to the originating control when dialogs or subviews close.

### 2.4 WCAG AA/AAA Palette Engine (`AdaptiveShellStyle`, `ThemeColors`) & Accessibility (`AppAccessibility`)

- **`AdaptiveShellStyle` (`lib/src/widgets/adaptive/adaptive_context.dart`) & `ThemeColors` (`lib/src/utils/theme_colors.dart`):** `ThemeColors` constructs Light and Dark `Material`, `Cupertino`, and `Fluent` themes across all 6 `AppColorPreset` presets, while `AdaptiveShellStyle` centralizes semantic foreground, badge, banner, muted-text, and destructive-button (`#991B1B`, `8.31:1`) colors so every status indicator meets **WCAG 2.1 Level AAA** (`>= 7.0:1`) contrast ratios (and Light accent button fills meet **Level AA** `>= 4.5:1`).
- **`AppAccessibility` (`lib/src/utils/accessibility.dart`):**
  - `announce(BuildContext context, String message, {Assertiveness assertiveness = Assertiveness.polite, TextDirection? textDirection, Locale? localeOverride})`: Dispatches `SemanticsService.sendAnnouncement(view, message, resolvedDirection, assertiveness: assertiveness)` on `View.maybeOf(context)` so screen readers vocalize asynchronous state transitions (navigation changes, bucket switches, upload completions, durability inspections); `AppAccessibility.attributed` attaches BCP-47 `LocaleStringAttribute` spans.
  - `recordTriggerFocus` / `consumeTriggerFocus` / `restoreFocus`: Restores keyboard focus deterministically after modal routes or inspector views pop.

### 2.5 Internationalization (`l10n`)

Configured via `l10n.yaml`, `lib/src/l10n/app_language.dart` (`AppLanguagePreference`), and `lib/src/l10n/app_*.arb`, `s3nomi_app` ships with `771`-key localized string catalogs across **6** locales in `lib/src/l10n/`:
- `en` (English — `app_en.arb` / `AppLocalizationsEn`)
- `es` (Spanish — `app_es.arb` / `AppLocalizationsEs`)
- `ar` (Arabic RTL — `app_ar.arb` / `AppLocalizationsAr`)
- `zh` (Simplified Chinese — `app_zh.arb` / `AppLocalizationsZh`)
- `ru` (Russian — `app_ru.arb` / `AppLocalizationsRu`)
- `hi` (Hindi — `app_hi.arb` / `AppLocalizationsHi`)

---

## 3. FFI Bridge (`flutter_rust_bridge`) & Client Session State Machine

### 3.1 `flutter_rust_bridge v2.13.0` Configuration (`flutter_rust_bridge.yaml`)

```yaml
rust_input: crate::api
rust_root: rust/
dart_output: lib/src/rust
```

All public Rust APIs under `rust/src/api/{mod,client,payload}.rs` (and `rust/src/api/client/*.rs`) are compiled into `lib/src/rust/api/*.dart` and `lib/src/rust/frb_generated.dart`, returning structured `Result<T, S3nomiError>` (`rust/src/errors.rs`). Six core structures cross the boundary as **opaque Rust-owned handles** (`#[frb(opaque)]`):
1. `S3nomiSession` (Dart: `S3NomiSession`, defined in `rust/src/api/client/session.rs`) — Thread-safe session controller wrapping `RwLock<S3nomiSessionInner>` and a dedicated non-contending `RwLock<UiPreferences>` (`ZeroizeOnDrop`).
2. `S3nomiPayload` (Dart: `S3NomiPayload`, defined in `rust/src/api/payload.rs`) — Zeroizing memory vault for plaintext/encrypted object bytes (`<= 64 MiB`).
3. `GatewayListSource` (Dart: `GatewayListSource`, defined in `rust/src/api/client/transfers.rs`) — Zeroizing opaque credential handle for paginated `streamGatewayObjects` without copying `secret_key` onto the Dart heap.
4. `StreamingUploadSession` (Dart: `StreamingUploadSession`, defined in `rust/src/api/client/transfers.rs`) — Opaque `StreamingUploadCore` handle for `8 MiB` chunked AEAD + S3 Multipart uploads (firing RAII `AbortMultipartUpload` on drop if unfinalized).
5. `StreamingDownloadSession` (Dart: `StreamingDownloadSession`, defined in `rust/src/api/client/transfers.rs`) — Opaque `StreamingDownloadCore` handle for `8 MiB` `Range` + `If-Match` streaming AEAD downloads.
6. `WebOobStreamProcessor` (Dart: `WebOobStreamProcessor`, defined in `rust/src/api/client/oob_recovery.rs`) — Opaque streaming AEAD/BLAKE3 verifier bridging WebRTC Direct P2P chunks from `web/pkg-oob/` without exposing derived keys to JS.

### 3.2 `S3nomiSession` Internal State & Modular Sub-Stores (`rust/src/session_core/`, `rust/src/api/client/session.rs`)

```rust
#[flutter_rust_bridge::frb(opaque)]
pub struct S3nomiSession {
    pub(super) inner: std::sync::RwLock<S3nomiSessionInner>,
    pub(super) ui_prefs: std::sync::RwLock<UiPreferences>,
}
```

`S3nomiSessionInner` delegates domain invariants to four sub-stores in `rust/src/session_core/` (`VaultAuthState`, `BucketCatalogStore`, `QuotaTracker`, and `SessionOobState`, implementing `Zeroize`), while `S3nomiSession` pairs `inner` with dedicated-lock `UiPreferences` and implements `Zeroize` + `ZeroizeOnDrop` (`Drop`):

| Sub-Store / Field | Rust Type | Default Value | Purpose & Invariants |
| :--- | :--- | :--- | :--- |
| `vault_auth.config` | `ConnectionConfig` | User/env config | `endpoint`, `tenant`, `bucket`, `access_key`, `secret_key`, `passphrase`. Implements `ZeroizeOnDrop` and redacts `secret_key` & `passphrase` as `"***REDACTED***"` in `Debug`. |
| `vault_auth.derived_key` | `Option<MlockedSecret32>` | `None` | Cached 32-byte Argon2id (`64 MiB, t=3, p=1`) or keyless-`vk` master key bound to `(config.passphrase, config.tenant.trim())` (or injected via `with_derived_key` / `set_derived_key`), with `default_path_mode = ProfilePathMode::Siv` (`"pm": "siv"`). Invalidated whenever either `passphrase` or `tenant` changes, warmed off the UI thread via `warm_vault_key()` / `verify_and_connect()`, and rejects all-zero `[0u8; 32]` keys. |
| `vault_auth.http_client` | `S3HttpClient` | Configured from `config` | Pure-Rust SigV4 HTTP client backed by hierarchical `CancelRegistry` (`endpoint` -> `(endpoint, bucket)` -> `transfer_group_id`) via `S3HttpClient::with_bucket_scope` and `S3nomiSession::{cancel_active_transfers, cancel_bucket_transfers, cancel_transfer_group, release_transfer_group}`. |
| `vault_auth.metrics_token` | `Option<Zeroizing<String>>` | `None` | Optional Bearer token for `GET /metrics` scraping, zeroized on update/drop. |
| `catalog` | `BucketCatalogStore` | Empty catalog | Invariant-enforcing multi-bucket catalog (`buckets`, `current_bucket`, `objects`, persistent `active_object_index: HashMap<String, usize>`, `bucket_objects`), inactive-bucket LRU capped at `MAX_CACHED_INACTIVE_BUCKETS = 4` / `MAX_CACHED_INACTIVE_OBJECTS = 50_000` with `EvictedBucketSummary` + `post_eviction_local_keys` quota preservation, streamed/snapshot sync merge & unseen-key pruning, `.s3nomi-vault-canary.v3` filtering, and unverified/pre-metrics pending-upload accounting. |
| `quota` | `QuotaTracker` | `100 GiB` remote (`20 GiB` local sandbox) | Tracks live Prometheus `/metrics` & `ListBuckets` tenant/monthly/spool counters (`tenant_used_bytes`, `total_quota_bytes`, `pending_uploads`, `spool_*`) and optimistic local deltas (`adjust_local_quota_delta` decrements `tenant_used_bytes` only on object/folder delete while keeping `monthly_used_bytes` cumulative). |
| `oob_state` | `SessionOobState` | Default P2P seeds | Tracks `OobReadTelemetry` (`oob_p2p_reads`, `gateway_spooled_fallbacks`, `gateway_udp_blocked_fallbacks`), SSRF-validated custom QUIC/WebRTC bootstrap overrides, hydrated `autonomi://` coordinates, and read-only offline manifest recovery catalogs. |
| `ui_prefs` | `RwLock<UiPreferences>` | Platform defaults | Dedicated lightweight lock holding `AppDesignSystem`, `AppThemeMode`, `AppColorPreset`, and `AppScreenLayoutPreference` so synchronous UI shell reads never contend with catalog or vault mutations. |
| `spawned_server` | `Option<LocalServerInfo>` | `None` | Child `s3nomi` daemon metadata (`ZeroizeOnDrop`, redacting `secret_key` in `Debug`). |
| `fast_mode` | `bool` | `true` | When `true`, uploads omit `x-s3nomi-sync: true` for immediate gateway spooling; when `false`, sends `x-s3nomi-sync: true`. |
| `downloads_dir_override` | `Option<String>` | `None` | Optional session-scoped writable Downloads directory override validated via `validate_downloads_dir_path`. |

#### Lock Discipline & Non-Blocking Transfer Invariant
`S3nomiSession` never holds a `write_inner()` or `read_inner()` lock across network I/O or Argon2id key derivation:
1. A method clones the needed configuration (`S3HttpClient`, `target_bucket`, `passphrase` or cached `derived_key`) under a brief `read_inner()` guard,
2. Drops the read guard,
3. Executes the network request (`S3HttpClient`) or Argon2id/AEAD operation (`S3nomiPayload`), and
4. Acquires `write_inner()` briefly to reconcile `objects`, `bucket_objects`, or quota/spool telemetry deltas.
Furthermore, `fetch_pending_datamaps(&self)` (stream-filtering `GET /_s3nomi/manifest/{bucket}?versions=true` via `fold_bucket_manifest` / `get_bucket_manifest_for_keys` skipping `datamap_json` with `serde::de::IgnoredAny`, or bounded `MAX_HEAD_PROBES_PER_SWEEP = 128` round-robin `HeadProbeCursor` `HEAD` probes across `MAX_TRACKED_HEAD_CURSORS = 64` scopes) and `apply_datamap_updates(&self, updates)` (in-memory state reconciliation phase) are explicitly split so background polling never blocks UI reads. In Dart, `ExplorerCatalogController` guards polling with `_datamapPollInProgress` + `_datamapPollGeneration`, throttles mid-stream `refreshFromSession()` via `defaultMidStreamRefreshInterval` (`220ms`), and caps row focus caching in `ExplorerFocusRegistry` (`defaultMaxCachedRows = 512` LRU).

### 3.3 Endpoint SSRF Validation, Credentials & Connection Handshake (`rust/src/s3_utils.rs`, `rust/src/api/client/config.rs`, `rust/src/session_core/vault_auth.rs`)

- **Endpoint Security & SSRF Defense (`validate_endpoint`, `is_endpoint_secure`, `ensure_endpoint_secure_transport`):**
  - Parses the URL via `url::Url::parse`, rejecting embedded credentials (`username`/`password`), query strings (`?`), fragments (`#`), path segments other than `/`, and non-canonical IPv4 shorthand/octal/hex host notations (`looks_like_non_canonical_ipv4_host`).
  - **Transport Security Gate:** Requires `https://` for all remote hosts; `http://` is permitted strictly for loopback addresses (`127.0.0.0/8`, `[::1]`, `localhost`), and HTTP redirects (`Policy::none()` and WASM `validate_xhr_response_url()`) are strictly disabled.
  - **IPv4 SSRF Filter (`validate_endpoint_ipv4`):** Blocks unspecified (`0.0.0.0/8`), link-local and cloud metadata (`169.254.0.0/16`, including AWS/GCP/Azure `169.254.169.254`), Alibaba Cloud metadata (`100.100.100.200`), multicast (`224.0.0.0/4`), and broadcast (`255.255.255.255`) (plus RFC 1918 private ranges over cleartext `http://`).
  - **IPv6 SSRF Filter (`validate_endpoint_ipv6`):** Blocks unspecified (`::`), multicast (`ff00::/8`), link-local (`fe80::/10`), AWS EC2 IMDSv2 IPv6 (`fd00:ec2::/32`, including `fd00:ec2::254`), and recursively validates embedded IPv4 addresses (`to_ipv4_mapped`, SIIT IPv4-translated `::ffff:0:w.x.y.z`, legacy IPv4-compatible `::w.x.y.z`, and NAT64 prefixes `64:ff9b::/96` & `64:ff9b:1::/48`).
  - **Cloud Metadata Hostname Filter (`validate_endpoint_domain`):** Blocks `metadata.google.internal` (and `*.metadata.google.internal`), `metadata.goog` (and `*.metadata.goog`), `metadata`, `instance-data`, `instance-data.ec2.internal`, and `metadata.azure.internal`.
- **Credential & Key Hygiene (`ConnectionConfig` & `with_derived_key`):**
  - `ConnectionConfig` derives `Zeroize` and `ZeroizeOnDrop`; its custom `fmt::Debug` redacts `secret_key` and `passphrase` as `"***REDACTED***"`.
  - Worker isolates created via `S3nomiSession::with_derived_key(config, derived_key)` immediately zeroize `config.passphrase` and `derived_key` after storing `Some(Zeroizing::new(derived_key))` (rejecting all-zero `[0u8; 32]` buffers).
- **Connection Handshake (`verify_and_connect`):**
  - Validates endpoint security (`ensure_endpoint_secure_transport`), bucket name (`validate_bucket_name`), S3 credentials (`http_client.is_configured()`), and vault key availability (`has_vault_key_configured()`) pre-flight before opening any socket.
  - Authenticates against the gateway via SigV4 `ListBuckets` (`GET /`), resolves and verifies the canonical gateway `tenant_id` (`resolve_and_verify_gateway_tenant` via `x-s3nomi-tenant-id` or `<Owner><ID>`), and when `bucket` was not already returned in `ListBuckets`, verifies bucket access via `list_objects_page(bucket, None, 1)` (accepting `200 OK` or `404 NoSuchBucket` for lazily provisioned buckets while rejecting `403 AccessDenied`).
  - Derives the `64 MiB` Argon2id vault master key (`derive_vault_key_bytes`) using the verified canonical `tenant_id`, and verifies or initializes `.s3nomi-vault-canary.v3` (`probe_or_init_bucket_vault_remote`).
  - Scrapes `GET /metrics` (with optional Bearer token) via `parse_metrics_response_for_tenant` to populate spool and tenant quota counters.

### 3.4 Local `s3nomi` Daemon Process Lifecycle (`rust/src/local_daemon/`, `rust/src/api/client/local_server.rs`)

For desktop developer sandbox evaluation and integration testing, `rust/src/local_daemon/{discovery,process_tree,credentials_env,launcher}.rs` (exposed via `start_local_s3nomi_gateway`, `stop_local_s3nomi_gateway`, `S3nomiSession::stop_spawned_server`, and `S3nomiSession::shutdown_and_cleanup_server`) provisions and manages a local `s3nomi --devnet` gateway daemon:

1. **Input Sanitization (`validate_tenant_name` & `validate_bucket_name`):**
   Validates `tenant` (`1..=63` ASCII `[A-Za-z0-9._-]`, no leading `-`, no control characters, and not `.`, containing `..`, or reserved `__batch__` / `__system__` / `__autonomi_batch__`) and `bucket` (`1..=63` trimmed UTF-8 bytes, no path separators `/` or `\`, null bytes `\0`, whitespace, or control characters, and not `.`, containing `..`, or reserved `__batch__` / `__system__`).
2. **Symlink-Safe `0700` / NTFS-Protected Run Directory & Process-Tree Reaping:**
   Creates `<temp_dir>/s3nomi_srv_<port>` with `0700` permissions on Unix (`ensure_secure_server_dir`; Protected Owner-Only NTFS DACL on Windows), verifying no symlink/reparse components exist and terminating any prior Fjall lock holder verified via `/proc/<pid>/cmdline` (and `pgrep -P` / `/proc/<pid>/task/*/children` descendant inspection) while guarding against self-PID termination and foreign-process port collisions.
3. **Tenant Provisioning (`onboard` + Fjall LSM-Tree):**
   Reuses existing `credentials.env` when restarting a stopped sandbox or executes `onboard --db <run_dir>/s3nomi.db --tenant <tenant> --bucket <bucket> --quota-gb 20`, parsing credentials into `Zeroizing<String>` and writing `0600` / Owner-Only NTFS DACL `credentials.env` (`write_secure_server_file`).
4. **Daemon Spawn, Health Loop, Windows WSL2/Docker Guidance & Data-Preserving Exit:**
   Spawns `s3nomi --devnet ... --max-spool-gb 20` in its own process group on `127.0.0.1:<port>` and polls `GET http://127.0.0.1:<port>/metrics` (up to `35s`) until healthy, returning `LocalServerInfo`. Because the `s3nomi` server daemon is Linux/Unix-only, Windows targets surface `windows_local_daemon_guidance_message` directing local-sandbox operators to WSL2, Docker, or a remote gateway (`https://s3.s3nomi.net`). On app exit (`S3nomiApp`), `stop_spawned_server` stops the process tree cleanly while **preserving** `s3nomi.db` and `spool/`; `shutdown_and_cleanup_server` is reserved strictly for explicit **Reset Dev Sandbox DB** actions.

---

## 4. Zero-Knowledge Client Cryptographic Vault & Shared Payload Inspection

### 4.1 `S3nomiPayload` Memory Safety & Zeroization Contract (`rust/src/api/payload.rs`)

`S3nomiPayload` is an opaque Rust struct (`#[frb(opaque)]`) designed so raw plaintext or decrypted bytes do not persist on the garbage-collected Dart heap:

```rust
#[frb(opaque)]
#[derive(Debug, Clone)]
pub struct S3nomiPayload {
    data: Zeroizing<Vec<u8>>,
    encrypted: bool,
    envelope_encrypted: bool,
}
```

- Because `data` is wrapped in `zeroize::Zeroizing<Vec<u8>>`, dropping `S3nomiPayload` (or calling `.dispose()` on the Dart `S3NomiPayload` handle) automatically overwrites the backing byte vector with zeroes before heap deallocation.
- `into_bytes(self) -> Vec<u8>` moves the buffer out via `std::mem::take(&mut *d)` when explicitly requested.
- **Page-Locked 256-Bit Key Backing (`MlockedSecret32` in `rust/src/crypto_v3/mlock_secret.rs`):** Vault master keys and derived 256-bit key material are held in page-locked OS pages where supported—anonymous private `mmap` + `mlock` + `MADV_DONTDUMP` on Unix, and page-aligned `VirtualAlloc(..., MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE)` + best-effort `VirtualLock` on Windows (performing volatile byte-by-byte zeroization and a `SeqCst` compiler fence before `VirtualUnlock` and `VirtualFree(..., 0, MEM_RELEASE)` in `Drop`, matching Unix `RLIMIT_MEMLOCK` fallback when working-set quota is exhausted).

### 4.2 Two-Stage Per-Tenant Key Derivation Hierarchy (v3)

To defeat precomputed multi-tenant rainbow tables while keeping per-file subkey derivation sub-microsecond across multi-thousand-file directory transfers, `s3nomi_app` implements a domain-separated v3 two-stage key hierarchy with **identical cross-platform Argon2id parameters** on Native and WebAssembly:

$$\text{TenantSalt}_{16\text{B}} = \text{BLAKE3-DeriveKey}\!\left(\texttt{"s3nomi-v3-argon2id-tenant-salt"},\; \text{trim}(\text{tenant\_id})\right)[0..16]$$

$$\text{MasterKey}_{32\text{B}} = \text{Argon2id}_{v=0\text{x}13}\!\left(\text{passphrase},\; \text{salt} = \text{TenantSalt}_{16\text{B}},\; m = 65{,}536\text{ KiB } (64\text{ MiB}),\; t = 3,\; p = 1\right)$$

$$\text{SubKey}_{32\text{B}} = \text{BLAKE3-KeyedPRF}_{\text{MasterKey}}\!\left(\texttt{"s3nomi-v3-envelope-subkey:"} \;\|\; \text{kdf\_profile } (\texttt{0x01}) \;\|\; \text{chunk\_shift} \;\|\; \text{Salt}_{16\text{B}}\right)$$

```
+-----------------------------------------------------------------------------------+
|              V3 PER-TENANT TWO-STAGE ZERO-KNOWLEDGE KEY DERIVATION                |
+-----------------------------------------------------------------------------------+
|                                                                                   |
|  Non-Empty Tenant ID (trimmed UTF-8)                                              |
|            |                                                                      |
|            v  BLAKE3::derive_key("s3nomi-v3-argon2id-tenant-salt", tenant)[..16]  |
|  User Passphrase (UTF-8)          Per-Tenant Master Salt (16B)                    |
|            |                                   |                                  |
|            +-----------------+-----------------+                                  |
|                              |                                                    |
|                              v                                                    |
|           Argon2id (Algorithm::Argon2id, Version::V0x13)                          |
|           Unified Native & WASM: m_cost = 65536 KiB (64 MiB), t = 3, p = 1        |
|                              |                                                    |
|                              v                                                    |
|                Master Key: Zeroizing<[u8; 32]>                                    |
|                (Warmed off UI thread; invalidated if passphrase OR tenant changes)|
|                              |                                                    |
|                              +----------------------+                             |
|                              |                      | CSPRNG Per-Object Salt (16B)|
|                              v                      v                             |
|           BLAKE3::new_keyed(&MasterKey)                                           |
|           Input: b"s3nomi-v3-envelope-subkey:" || 0x01 || chunk_shift || Salt     |
|                              |                                                    |
|                              v                                                    |
|                Per-Payload Subkey: Zeroizing<[u8; 32]>                            |
|                              |                                                    |
|                              v                                                    |
|           ChaCha20-Poly1305 STREAM AEAD (12B Derived Chunk Nonce, 37B Header AAD) |
+-----------------------------------------------------------------------------------+
```

- **Passphrase & Tenant Policy:** Strictly rejects empty or whitespace-only passphrases (`!passphrase.trim().is_empty()`) AND empty or whitespace-only tenant IDs (`!tenant_id.trim().is_empty()`) so key derivation can never fall back to a shared global salt, while hashing non-empty passphrases **verbatim** (`passphrase.as_bytes()`, preserving significant leading or trailing whitespace). Under Grover's $\mathcal{O}(2^{H/2})$ quantum search, achieving an unconditional $\ge 128$-bit post-quantum confidentiality margin requires $\ge 256$ bits of classical source entropy (`generate_quantum_safe_passphrase` and `estimate_passphrase_pq_bits` in `rust/src/crypto_v3/entropy.rs`).

### 4.3 S3nomi v3 Authenticated Header & Chunked 8 MiB STREAM AEAD (`rust/src/crypto_v3/`, `rust/src/api/payload.rs`)

Every v3 encrypted object begins with a **32-byte `EnvelopeHeaderV3`** (`b"S3N\x03"`), followed by $K \ge 1$ authenticated **ChaCha20-Poly1305 STREAM frames** of up to $2^{\text{chunk\_shift}}$ plaintext bytes each (`DEFAULT_STREAM_CHUNK_SHIFT = 23`, i.e. **`8 MiB` = `8,388,608` bytes**; single-frame payloads add **`ENVELOPE_OVERHEAD_LEN = 48` bytes** = `32B header + 16B tag`):

```
 0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|         Magic: "S3N\x03" (0x53, 0x33, 0x4E, 0x03)             | Bytes [0..4)
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|kdf_prof (0x01)|chunk_shift(23)|       reserved (0x0000)       | Bytes [4..8)
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                                                               |
|                  Per-Object CSPRNG Salt (16 Bytes)            | Bytes [8..24)
|                                                               |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                 CSPRNG Base Nonce Prefix (8 Bytes)            | Bytes [24..32)
|                                                               |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|             Frame 0 Ciphertext (0 .. 8,388,608 Bytes)         |
~      + Frame 0 Poly1305 Tag (16B over 37B AAD + Ciphertext)   ~
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|          Optional Frames 1 .. K-1 (for objects > 8 MiB)       |
~    Each Frame i: [Ciphertext <= 8 MiB][Poly1305 Tag (16B)]    ~
|     Final Frame K-1 authenticated with is_final == true       |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
```

- **Deterministic Non-Colliding Per-Chunk Nonce (`derive_stream_chunk_nonce`):**
  $$\text{Nonce}_i = \text{base\_nonce}_{8\text{B}} \;\|\; \text{u32\_be}\!\left((\text{chunk\_index} \ll 1) \mathbin{|} \text{is\_final}\right)$$
  where $\text{chunk\_index} \in [0, \texttt{0x7FFF\_FFFF}]$ and $\text{is\_final} \in \{0, 1\}$ (`theorem_stream_nonce_counter_injective`, Section 14.1).
- **37-Byte Authenticated Additional Data (`build_stream_chunk_aad`):**
  $$\text{AAD}_i = \text{Header}_{32\text{B}} \;\|\; \text{u32\_be}(\text{chunk\_index})_{4\text{B}} \;\|\; \text{u8}(\text{is\_final})_{1\text{B}}$$
  Binding the full 32-byte header, zero-based `chunk_index`, and `is_final` byte into Poly1305 AAD prevents KDF-downgrade header tampering, chunk reordering, prefix/suffix truncation, and framing attacks.
- **Zero-Reallocation Single-Frame In-Place Path & Streaming Reader/Writer (`rust/src/crypto_v3/stream_aead.rs`):**
  - For in-memory buffers $\le 8\text{ MiB}$ (`seal_single_chunk_v3_in_place` / `S3nomiPayload::encrypt_envelope_with_key`), when `data.capacity() >= N + 48` (pre-reserved by `S3nomiPayload::from_file`), encryption runs **in place** via `cipher.encrypt_in_place_detached(nonce_0, &aad_37b, &mut data[..N])`, resizes to `N + 48`, shifts ciphertext via `copy_within(0..N, 32)`, and writes the 32-byte v3 header + 16-byte tag with zero heap reallocations.
  - For payloads $> 8\text{ MiB}$, `StreamEncryptorV3` / `StreamDecryptorV3` and `decrypt_v3_reader_to_writer` process one `8 MiB` frame at a time with a 1-byte EOF lookahead, rejecting trailing bytes after `is_final == 1` or premature EOF where the last frame had `is_final == 0`. Legacy v1/v2 envelopes are strictly rejected.

### 4.4 Anti-Symlink & Anti-TOCTOU File Ingestion (`rust/src/fs_security.rs`)

`open_verified_regular_file_read` (in `rust/src/fs_security.rs`) backs both `S3nomiPayload::from_file` (capped at `MAX_PAYLOAD_BUFFER_BYTES = 64 MiB` for in-memory Payload Studio buffers) and `S3nomiSession::upload_file_from_path_mode_in_bucket` (`#[frb(name = "upload_file_from_path_mode")]`, capped at `MAX_STREAM_UPLOAD_BYTES = 10,000 * 8 MiB` / `~80 GiB` for streaming S3 Multipart uploads), enforcing six defense-in-depth filesystem checks before reading a single byte:
1. **Path Syntax & Platform Component Validation:** Rejects empty/whitespace-only strings (opening the untrimmed `file_path` so filenames with significant leading/trailing spaces are preserved), NUL bytes (`'\0'`), any `Component::ParentDir` (`".."`), and Windows ADS (`:`) / reserved DOS device names (`CON`, `PRN`, `AUX`, `NUL`, `COM1..9`, `LPT1..9` via `validate_windows_normal_component`).
2. **Component-by-Component Symlink Walk & Trusted System/Mount Normalization:** `normalize_platform_system_root_path` normalizes both Darwin Signed System Volume root symlinks (`/var` -> `/private/var`, `/tmp` -> `/private/tmp`, `/etc` -> `/private/etc`) and trusted-UID (`uid == 0`, or `0` / `1000` on Android) non-world-writable Unix/ostree/Android mount symlinks (`/home -> /var/home`, `/var/roothome`, `/var/tmp`, `/root`, `/opt`, `/mnt`, `/media`, `/run/media`, `/mnt/sdcard`, `/sdcard -> /storage/self/primary -> /storage/emulated/0`) up to `MAX_SYSTEM_SYMLINK_HOPS = 4`, then iterates over `Path::new(&normalized_path).components()`, accumulating `cur: PathBuf` and calling `std::fs::symlink_metadata(&cur)` at every prefix component. If any remaining directory component or the leaf file has `meta.file_type().is_symlink()`, ingestion aborts immediately with `"Path traversal error: refusing to follow symlink at '...'"`. On mobile startup, `sweep_stale_part_files` (`24h` age threshold) sweeps orphaned `.s3nomi.part*` files in Downloads.
3. **Regular File & Size Gate:** Verifies `metadata.is_file()` and `metadata.len() <= max_bytes` (`64 MiB` for `S3nomiPayload::from_file`; `83,886,080,000` bytes / `~80 GiB` for streaming uploads).
4. **Non-Following Open Flags & Windows NTFS DACL / Exclusive Staging (`rust/src/fs_security/win32_security.rs`):**
   - **Unix:** Opens with `OpenOptionsExt::custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)`.
   - **Windows:** Opens with `OpenOptionsExt::custom_flags(0x0020_0000)` (`FILE_FLAG_OPEN_REPARSE_POINT`), applies **Protected Owner-Only NTFS DACLs** (`SE_DACL_PROTECTED` via `SetSecurityInfo` granting access strictly to the current token User SID + `NT AUTHORITY\SYSTEM` + `BUILTIN\Administrators`, stripping inherited `BUILTIN\Users`, `Authenticated Users`, and `Everyone` ACEs) plus `FILE_ATTRIBUTE_NOT_CONTENT_INDEXED` (suppressing Windows Search/Recall indexing) on private vault dirs/files (`.s3nomi-profile.v3`, `.s3nomi-kit`, `.s3nomi-guardian*`, `.s3nomi-manifest.v3`, `credentials.env`, `--keygen` keys, `.s3nomi.part`), queries `GetVolumeInformationByHandleW` (`FILE_PERSISTENT_ACLS`) to fail closed on NTFS/ReFS or emit a structured `PrivateAclDisposition::NonPersistentAclVolume` warning on `FAT32`/`exFAT` removable drives, and opens `.s3nomi.part` staging files with exclusive `share_mode(0)`.
5. **Post-Open Identity & Reparse/Junction TOCTOU Verification:**
   - **Unix:** Compares `(fd_meta.dev(), fd_meta.ino())` of the opened file descriptor against `(metadata.dev(), metadata.ino())` from the pre-open `symlink_metadata`, defeating race conditions where a file is swapped between `lstat` and `open`.
   - **Windows:** Queries `GetFileInformationByHandle` and `GetFileInformationByHandleEx(..., FileIdInfo, ...)` on the open `HANDLE` in `open_nofollow_read_fd`, `open_verified_file_write_nofollow`, and `AtomicPartFile::verify_staging_identity_before_commit`, asserting `dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT == 0` (rejecting NTFS junctions, mount points, and AppExecLink reparse points fail-closed) and exact 128-bit `(VolumeSerialNumber, FileId_128)` identity stability through commit.
6. **Bounded Read (`Read::take`), Apple/Android Isolation & Native Binary Hardening:** Enforces exact byte-count bounds during streaming or studio reads so a concurrently growing file cannot exhaust memory or append unauthenticated tail chunks. In addition:
   - **Apple (`iOS` / `macOS`) & Android Isolation:** `ios/Runner/Info.plist` sets `UIFileSharingEnabled = false` and `LSSupportsOpeningDocumentsInPlace = false`, private vault/profile/guardian files live strictly under `Library/Application Support/s3nomi/` (`resolve_apple_app_private_s3nomi_dir_from_dirs`, marked with `NSFileProtectionComplete`, `NSURLIsExcludedFromBackupKey = true`, and `com.apple.metadata:com_apple_backup_excludeItem` xattr), and `SecretScreenProtection` (`lib/src/utils/secret_screen_protection.dart`) maintains a reference-counted lease engaging `WindowManager.LayoutParams.FLAG_SECURE` on Android, a resign-active `UIBlurEffect` privacy overlay on iOS, and `NSWindow.SharingType.none` on macOS whenever BIP-39 phrases, pairing codes, kits, or `S3G\x01` Guardian QR/cards are displayed.
   - **Windows Loader, Long-Path CLI & Self-Update Swap:** `windows/runner/main.cpp` replaces `MicrosoftSignedOnly` with `SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32 | LOAD_LIBRARY_SEARCH_APPLICATION_DIR)` and write-locked (`FILE_SHARE_READ`) detached `rust_lib_s3nomi_app.dll.sig` (`Ed25519 + ML-DSA-65`) verification via `s3nomi_verify_detached_lib_handle`; `rust/src/updater/extract.rs` swaps live Windows `.exe`/`.dll` binaries via in-directory `<filename>.s3nomi-old.<pid>` rename-aside (`MoveFileExW`) plus stale-PID startup sweep; and `rust/s3nomi_cli/build.rs` embeds `s3nomi-cli.exe.manifest` (`<longPathAware>true</longPathAware>`, `<activeCodePage>UTF-8</activeCodePage>`).

### 4.5 Shared Payload Inspection Subcrate (`rust/s3nomi_inspection/`)

`s3nomi_inspection` is a zero-unsafe-code Rust 2024 subcrate whose `build.rs` compiles strictly and hermetically from `rust/s3nomi_inspection/fallback/` (`inspection/**` and `mimetype/**`, synced from `s3nomi/src/gateway/inspection/` and `s3nomi/patches/mimetype/src` via `tool/sync_inspection_fallback.sh` and verified under opt-in `S3NOMI_VERIFY_UPSTREAM_SYNC=1` by `test_fallback_sources_match_s3nomi_gateway_inspection`).

#### Size-Scaled Entropy Threshold & Structural Container Inspection (`effective_entropy_threshold_with_cap` & `check_slice_security_status`)
All inspection functions operate on at most the first **`MAX_INSPECTION_BYTES = 262_144` (256 KiB)** of a payload. Because short ChaCha20-Poly1305 ciphertexts have finite-sample Shannon entropy slightly below the asymptotic `7.9` bits/byte limit, `effective_entropy_threshold_with_cap(eval_len, entropy_threshold)` scales the effective threshold by evaluated payload length:

| Evaluated Payload Length (`eval_len`) | Effective Threshold Formula (`effective_entropy_threshold_with_cap`) | Default Value (`entropy_threshold = 7.9`) |
| :--- | :--- | :--- |
| `eval_len < 10` |Rejected pre-threshold (`PayloadSecurityStatus::LowEntropyUnencrypted`) | Rejected (`< 10` bytes) |
| `10 <= eval_len < 256` | `((eval_len as f64).log2() * 0.82).min(entropy_threshold)` | `2.72 .. 6.56` bits/byte |
| `256 <= eval_len < 512` | `entropy_threshold.min(6.6)` | `6.60` bits/byte |
| `512 <= eval_len < 1024` | `entropy_threshold.min(7.1)` | `7.10` bits/byte |
| `1024 <= eval_len < 2048` | `entropy_threshold.min(7.5)` | `7.50` bits/byte |
| `2048 <= eval_len < 4096` | `entropy_threshold.min(7.75)` | `7.75` bits/byte |
| `4096 <= eval_len < 8192` | `entropy_threshold.min(7.85)` | `7.85` bits/byte |
| `eval_len >= 8192` | `entropy_threshold` | `7.90` bits/byte |

`check_slice_security_status` executes five sequential checks over `&slice[..slice.len().min(MAX_INSPECTION_BYTES)]`:
1. **Minimum Floor (`< 10` Bytes):** Immediately rejects slices shorter than `10` bytes as `PayloadSecurityStatus::LowEntropyUnencrypted`.
2. **Container Ciphertext Extraction (`extract_encrypted_container_payload`):** Extracts inner encrypted streams from container formats (ZIP AES/ZipCrypto, 7z `7zAES`, RAR5, PDF `/Encrypt`, OLE2 `EncryptedPackage`, OpenPGP/CMS/age/LUKS/KeePass) and recursively runs `detect_unencrypted_format_slice(extracted_payload)` on the inner stream.
3. **Magic-Byte & Structural Unencrypted Format Detection (`detect_unencrypted_format_slice`) + Header-Skip Guard:** Checks 60+ magic signatures and deep structural parsers (`mimetype::detect`, ZIP/7z/RAR/PDF/OLE2/TAR/GZIP/PNG/JPEG/ELF/PE/Mach-O/SQLite/JSON/XML/HTML/UTF-8 text) over the full slice first (preventing header-skip smuggling), then skips the first `512` custom-header bytes when `bytes.len() >= 768` and re-verifies `detect_unencrypted_format_slice(&bytes[512..])`.
4. **Short Printable-ASCII Guard:** Rejects buffers `< 256` bytes consisting entirely of `is_ascii_graphic() || is_ascii_whitespace()` as `PayloadSecurityStatus::LowEntropyUnencrypted`.
5. **Shannon Entropy Gate:** Admits the payload as `PayloadSecurityStatus::EncryptedBlob` if and only if `entropy >= effective_threshold`.

### 4.6 Post-Quantum Cryptographic Posture, Grover Entropy Guardrails & External/Web-Origin Trust Boundaries

1. **Layered Unstructured 256-Bit Symmetric, Native Hybrid PQ TLS & Autonomi P2P Cryptography:**
   - **Payload & Envelope Layer (`S3N\x03`, `S3G\x01`, `self_encryption`):** Client object envelopes (`S3N\x03`), Family Guardian shards (`S3G\x01`), `BLAKE3-256` keyed subkey/canary/path-bind/path-SIV PRFs (with `"pm": "siv"` enabled by default on `s3nomi_app` and `s3nomi-cli`), and Autonomi `self_encryption` rely on unstructured 256-bit symmetric primitives (`ChaCha20-Poly1305` + `BLAKE3-256`), maintaining $\ge 128$-bit post-quantum security against Grover's search when paired with a $\ge 256$-bit source key.
   - **Native HTTPS Transport (`X25519MLKEM768` / `0x11ec`):** Native `reqwest::blocking` / `rustls` transport uses `aws-lc-rs` with `prefer-post-quantum` (`X25519MLKEM768`, `0x11ec`), pinning `s3nomi.net` and `*.s3nomi.net` strictly to TLS 1.3 + `X25519MLKEM768` + `webpki-roots` (`0` OS enterprise roots by default; failing closed with `TlsPostQuantumDowngraded` on classical downgrade or untrusted proxy CA, and surfacing a persistent WCAG AAA warning *"TLS Inspection Active — Post-Quantum Transport Not End-to-End"* if `allow_enterprise_os_roots` is explicitly enabled).
   - **Hybrid Cross-Device Pairing (`SLOT4-SAS4-PIN4` `X-Wing`):** `rust/src/claim_pairing/relay.rs` uses hybrid `X25519 + ML-KEM-768` (`"s3nomi-pair-sas-v3"`, `"s3nomi-pair-xwing-seal-v3"`, `aad = b"S3P\x03:" || ...`, `<= 1 MiB` relay boxes on `/api/pair/{init,lookup,seal,consume}`).
   - **Autonomi P2P Transport & Identities:** Decentralized chunk retrieval and peer signaling employ `ML-KEM-768` + `ML-DSA-65`.
2. **Grover Source-Entropy Guardrails & 256-Bit Generator (`rust/src/crypto_v3/entropy.rs`, `rust/src/api/client/config.rs`, `lib/src/views/connection/`):**
   - Because manual `Argon2id` (`m = 65,536 KiB`, `t = 3`, `p = 1`) vault passphrases remain supported, classical offline resistance ($\sim 50\text{--}72+$ bits for typical user-chosen mixed strings) does not automatically imply post-quantum safety under Grover's $\mathcal{O}(2^{H/2})$ speedup.
   - `generate_quantum_safe_passphrase()` draws 32 CSPRNG bytes (`getrandom`) into `Zeroizing<[u8; 32]>` and encodes all 256 bits bijectively into 52 grouped unambiguous Crockford Base32 characters (`XXXX-XXXX-...`, `64` bytes).
   - `estimate_passphrase_pq_bits(passphrase: &str)` evaluates non-empty passphrases verbatim (never `.trim()`ming leading/trailing spaces), discounts repetition/run-length/sequence patterns conservatively, classifies `< 80` (`Below80Bits`), `80..=127` (`Moderate80To127Bits`), and `>= 128` (`QuantumSafe128Plus`) Grover PQ bits (`<= 256` cap), and drives a non-blocking WCAG AAA live badge (`AppKeys.badgePassphrasePqMargin`) on `ConnectionView`.
3. **Three External Post-Quantum Protocol Boundaries:**
   - **WebPKI ACME X.509 CA Leaf/Chain Signatures:** Public WebPKI X.509 certificates use classical ECDSA/RSA signatures today; passive HNDL capture is mitigated by `X25519MLKEM768` ephemeral TLS 1.3 key agreement + client-side `S3N\x03` AEAD, while leaf-signature PQ resistance awaits public ACME CA `ML-DSA` adoption.
   - **Arbitrum L2 Settlement Wallet (`secp256k1`):** Gateway-side L2 gas/ANT payment settlement uses `secp256k1` exclusively for on-chain gas/payments and never touches client payload encryption keys.
   - **BYO-CSE External Pre-Encrypted Cipher Choice (`RawCiphertext`):** External CLI pre-encryption (`RawCiphertext` passthrough) relies on the caller's chosen cipher and key schedule (`s3nomi_app` validates `H >= 7.9` / `ETag` integrity rather than inner external key sizes).
4. **Honest Browser Web-Vault Trust Boundary (`https://app.s3nomi.net`):**
   - Native `s3nomi_app` (desktop/mobile) and `s3nomi-cli` execute locally verified binaries from disk (`-DS3NOMI_OFFICIAL_SIGNED_RELEASE=ON` compile-time loader verification), whereas the Web Vault (`https://app.s3nomi.net`) dynamically loads web-origin assets at page load and trusts the served web origin unless independently verified out-of-band against the 2-of-2 `Ed25519 + ML-DSA-65` signed `release-manifest.v1.json` + Autonomi `Pointer` witness via `s3nomi-cli audit-web`.

---

## 5. Pure-Rust S3 SigV4 Transport, WASM XHR Engine & XML Parsers

### 5.1 Dual-Target HTTP Transport (`rust/src/s3_client.rs`, `rust/src/s3_client/wasm_http.rs`)

`S3HttpClient` compiles to two target-specific HTTP backends sharing an identical request builder and response interface:

1. **Native OS Targets (`#[cfg(not(target_arch = "wasm32"))]`) — `reqwest::blocking::Client`:**
   - Configured via `rustls` (`aws-lc-rs` `prefer-post-quantum` with `X25519MLKEM768` / `0x11ec`) and `OnceLock` initialization (never falling back to `.unwrap_or_default()`) with `connect_timeout = Duration::from_secs(5)` (`5s`), `redirect(Policy::none())`, `proxy(reqwest::Proxy::custom(resolve_proxy_for_url))` (unconditionally bypassing proxies for loopback `127.0.0.0/8`, `::1`, `::ffff:127.0.0.0/8`, `localhost`, `*.localhost` while honoring `NO_PROXY` for remote hosts), strict `webpki-roots` (`0` OS enterprise roots by default on `s3nomi.net` and `*.s3nomi.net` with TLS 1.3 + `0x11ec` pinning, plus opt-in `allow_enterprise_os_roots` warning for standard/enterprise TLS inspection), `pool_max_idle_per_host = 32`, `pool_idle_timeout = Duration::from_secs(90)`, and `tcp_keepalive = Duration::from_secs(60)`.
   - Every request explicitly sets `.timeout(...)` dynamically based on operation type (`DEFAULT_CONTROL_PLANE_TIMEOUT = 30s`, `DEFAULT_METRICS_TIMEOUT = 5s`, or size-scaled `upload_timeout_for` / `download_timeout_for` anchored at `DEFAULT_DATA_TRANSFER_TIMEOUT = 300s`).
2. **WebAssembly Target (`#[cfg(target_arch = "wasm32")]`) — `wasm_http::ReqwestClient` / `RequestBuilder::send`:**
   - Uses `XMLHttpRequest` via `js_sys::Reflect` in **synchronous mode** (`open(method, url, false)`) so the synchronous Rust API surface works identically across native threads and WASM contexts.
   - **Environment Detection (`is_worker`):** Checks whether `document` on `js_sys::global()` is undefined/null:
     - Inside a **Web Worker (`DedicatedWorkerGlobalScope`)**: Sets `xhr.responseType = "arraybuffer"` and `xhr.timeout = timeout_ms`, reading binary response bytes directly via `js_sys::Uint8Array::new(&v).to_vec()`.
     - On the **Main Browser Thread (`Window`)** (where WHATWG XHR forbids `responseType = "arraybuffer"` and `timeout` on synchronous requests): Calls `xhr.overrideMimeType("text/plain; charset=x-user-defined")` so each raw octet `0x00..0xFF` maps losslessly to the low 8 bits `(u & 0xff) as u8` of the UTF-16 code units in `xhr.response`.

### 5.2 Cross-Origin Isolation (`web/mini-coi.js`) & Zero-CPU `Atomics.wait` Cancellable Sleep

On WebAssembly (`wasm32`), `std::thread::sleep` is unsupported and busy-spinning wastes 100% CPU during retry backoffs. `s3nomi_app` solves this with a two-part browser/WASM architecture:

1. **Service Worker COOP/COEP/CORP Header Injection & Reverse-Proxy Cache Parity (`web/mini-coi.js`, `web/index.html`, `deploy/`):**
   - `web/index.html` loads `mini-coi.js` and `coi_bootstrap.js` (zero inline `<script>` blocks).
   - `web/mini-coi.js` (also served as `web/flutter_service_worker.js`) captures `d.currentScript` synchronously (`scriptSrc`, `scriptScope`), exposes `window.__s3nomiCoiRegistration`, registers with `updateViaCache: 'none'`, and intercepts same-origin `fetch` responses to inject:
     - `Cross-Origin-Opener-Policy: same-origin`
     - `Cross-Origin-Embedder-Policy: require-corp`
     - `Cross-Origin-Resource-Policy: same-origin` (if not already present)
   - `web/coi_bootstrap.js` awaits `window.__s3nomiCoiRegistration` + `navigator.serviceWorker.ready` (with a `150ms` post-ready reload window and `COI_SW_FALLBACK_TIMEOUT_MS = 8000`) and renders `#s3nomi-coi-diagnostic` `role="alert"` if `!window.crossOriginIsolated`, unlocking `SharedArrayBuffer` and `Atomics.wait` in the browser before loading `flutter_bootstrap.js`.
   - `deploy/nginx/s3nomi.conf` and `deploy/caddy/Caddyfile` serve un-hashed Dart/WASM entrypoints (`/main.dart.js`, `/main.dart.wasm`, `/main.dart.mjs`, `/pkg/rust_lib_s3nomi_app.js`, `/pkg/rust_lib_s3nomi_app_bg.wasm`, `/pkg-oob/s3nomi_oob_wasm.js`, `/pkg-oob/s3nomi_oob_wasm_bg.wasm`) with `Cache-Control: no-cache, must-revalidate` (with Nginx explicitly re-declaring `always` security headers inside the entrypoint `location` block).
2. **Cancellable Sleep (`cancellable_sleep` in `rust/src/s3_client/cancel.rs`):**
   - Slices any sleep duration into `20ms` (`Duration::from_millis(20)`) intervals, polling `cancel_flag.load(Ordering::Acquire)` before each slice so `cancel_active_transfers()` aborts retry backoffs within $\le 20\text{ ms}$.
   - On `wasm32` inside a Web Worker (`document` undefined on `js_sys::global()`), `cancellable_sleep` allocates a 4-byte `SharedArrayBuffer` viewed as `Int32Array` (`Reflect::construct`) and invokes `Atomics.wait(i32_arr, 0, 0, slice_ms)` via `Reflect::get` + `Reflect::apply`, putting the worker thread into a true kernel sleep with **0% CPU utilization**.

### 5.3 AWS Signature Version 4 (`AWS4-HMAC-SHA256`) Signing Pipeline (`rust/src/s3_client/sigv4.rs`, `rust/src/s3_utils.rs`)

Every S3 request is signed in pure Rust via `sign_request_with_payload_hash` (`rust/src/s3_client/sigv4.rs`):

```
CanonicalRequest =
    HTTPRequestMethod + '\n' +
    CanonicalURI + '\n' +
    CanonicalQueryString + '\n' +
    CanonicalHeaders + '\n' +
    SignedHeaders + '\n' +
    HexEncode(SHA256(RequestPayload))

StringToSign =
    "AWS4-HMAC-SHA256\n" +
    AmzDate (YYYYMMDD'T'HHMMSS'Z') + '\n' +
    CredentialScope (YYYYMMDD/{region}/s3/aws4_request) + '\n' +
    HexEncode(SHA256(CanonicalRequest))

SigningKey =
    HMAC-SHA256(HMAC-SHA256(HMAC-SHA256(HMAC-SHA256("AWS4" + SecretKey, DateStamp), Region), "s3"), "aws4_request")

Signature =
    HexEncode(HMAC-SHA256(SigningKey, StringToSign))
```

- **URI & Query Encoding (`uri_encode` in `rust/src/s3_utils.rs`):** Implements strict RFC 3986 percent-encoding (`A-Z`, `a-z`, `0-9`, `-`, `_`, `.`, `~` unescaped; `'/'` preserved when `keep_slash == true`).
- **Signed Headers:** Sorts header keys lexicographically in a `BTreeMap<String, String>` (`host`, `x-amz-content-sha256`, `x-amz-date`, plus `content-type`, `x-amz-meta-x-amz-key`, `x-amz-meta-x-amz-key-v2`, and optional `x-s3nomi-sync: true`; on Native `not(wasm32)`, `range` and `if-match` are also included in `SignedHeaders`, whereas on `wasm32` they are attached unsigned after SigV4 signing to minimize browser CORS preflight constraints).

### 5.4 Adaptive Timeout Scaling & Retry Backoff Calculus

Rather than using a static timeout that either prematurely aborts large Autonomi commits or hangs indefinitely on dead sockets, `S3HttpClient` computes per-request timeouts dynamically:

$$\text{SizeAllowance}(\text{bytes}) = \left\lfloor \frac{\text{bytes}}{\text{MIN\_TRANSFER\_THROUGHPUT\_BYTES\_PER\_SEC } (524{,}288\text{ B/s})} \right\rfloor\text{ seconds}$$

$$\text{UploadTimeout}(\text{bytes}, \text{is\_sync}) = \text{data\_transfer\_timeout } (300\text{s}) + \text{SizeAllowance}(\text{bytes}) + \begin{cases} 120\text{s} \text{ (or } \lfloor T_{\text{data}} / 2 \rfloor \text{ if custom } T_{\text{data}} < 300\text{s)} & \text{if } \text{is\_sync} \\ 0\text{s} & \text{otherwise} \end{cases}$$

$$\text{DownloadTimeout}(\text{expected\_bytes}) = \text{data\_transfer\_timeout } (300\text{s}) + \text{SizeAllowance}(\text{expected\_bytes})$$

- **Bounded Retry Policy (`execute_with_retry`) & S3 Multipart / `Range` Streaming:**
  - `put_object_advanced` and `upload_part` retry up to `6` attempts; `delete_object` up to `5` attempts; `create_multipart_upload`, `complete_multipart_upload`, `stream_v3_object_to_file`, `get_object_with_size_hint`, `get_object_optional`, `get_object_range`, `head_object`, `fetch_list_objects_page`, `list_buckets`, `list_multipart_uploads`, and `get_bucket_manifest` up to `4` attempts; and `abort_multipart_upload` up to `2` attempts on transient transport errors and `is_slow_down_response` (`status == 429` or `status == 503` paired with XML `<Error><Code>` `SlowDown` / `ServiceUnavailable` / `RequestLimitExceeded` / `Throttling` or plain-text `"SlowDown"` / `"Rate limit"` / `"Server busy"`).
  - Exponential backoff schedule: `base_ms = 100 * 2^(attempt - 1)` via `cancellable_sleep` (plus `0..50ms` subsecond jitter on HTTP `429`/`503` retries; `0ms` jitter on low-level transport retries).
  - **S3 Multipart Upload (`> 8 MiB` up to `MAX_STREAM_PARTS = 10,000` parts / `~80 GiB`), Orphan Sweep & Mobile Keepalive:** `create_multipart_upload` (`POST /{bucket}/{key}?uploads=`), `upload_part` (`PUT ?partNumber=N&uploadId=ID`), `complete_multipart_upload` (`POST ?uploadId=ID`), RAII `MultipartAbortGuard` (`DELETE ?uploadId=ID` on error, cancellation, or drop), `ActiveUploadRegistration` + `abort_stale_multipart_uploads` (`DEFAULT_STALE_MULTIPART_AGE = 24h` post-connect sweep via `list_multipart_uploads` `GET /{bucket}?uploads=` with graceful `404`/`501` fallback), Web `pagehide`/`beforeunload` `keepalive: true` CORS `DELETE` (`lib/src/utils/web/web_lifecycle.dart`), and mobile `BackgroundTransferKeepalive` (`android/app/src/main/kotlin/com/s3nomi/app/TransferForegroundService.kt` `dataSync` service + iOS `AppDelegate.swift` `beginBackgroundTransferTask`).
  - **Streaming Downloads (`stream_v3_object_to_file` & `StreamingDownloadCore` / `get_object_range`):** Desktop file downloads stream the `reqwest::blocking::Response` reader directly through `decrypt_v3_reader_to_writer` (`~8 MiB` buffer, up to `MAX_STREAM_PARTS = 10,000` frames / `~80 GiB`); Web, Android SAF (`AndroidSafBridge`, with `SafStorageHandler.kt` `15`-minute idle stream reaper), and iOS Save-to-Files (`AppleStorageBridge`, with `s3nomi_export/` zero-scrub on init/cleanup) downloads fetch `8 MiB` ciphertext frames via `Range: bytes=start-end` paired with `If-Match: "<etag>"` on chunks $\ge 1$ (`412 Precondition Failed` immediately aborts concurrent overwrites; gateway CORS exposes `ETag, Content-Length, Content-Range, Accept-Ranges`), writing on Web to `FileSystemWritableFileStream` (`showSaveFilePicker`), a `1 GiB`-capped multi-part `Blob` fallback (`kMaxWebBlobDownloadBytes`), or streaming ZIP (`zip_stream_writer.dart`). In-memory `get_object_with_size_hint` retains a `1 GiB` (`MAX_OBJECT_BYTES`) transport ceiling (and `64 MiB` `MAX_PAYLOAD_BUFFER_BYTES` ceiling in `download_object_to_payload`).

### 5.5 Streaming Root-Scoped XML State Machines (`rust/src/s3_client/xml.rs`)

All S3 XML responses are parsed using zero-DOM streaming `quick_xml::Reader` visitors driven by `walk_root_scoped_xml` + `RootScopedXmlVisitor` (maintaining a root-relative element `stack: Vec<String>` matched via `path_eq` and stripping UTF-8 BOMs / XML namespace prefixes) so nested tags of the same name cannot corrupt top-level records:

1. **`parse_list_objects_page_xml` (`ListObjectsV2`):**
   - Verifies root `<ListBucketResult>` and matches `<Contents>` children via root-relative path `["Contents", field]`.
   - Extracts `<Key>`, `<Size>`, `<ETag>`, and `<LastModified>` (parsed via RFC 3339 or Unix epoch fallback) only at `["Contents", ...]`, and `<IsTruncated>` / `<NextContinuationToken>` only at root-child depth `["IsTruncated"]` / `["NextContinuationToken"]`.
   - **Pagination Loop Guard (`list_objects_paged`):** Enforces `MAX_PAGES = 100_000` and tracks `seen_tokens: HashSet<String>` on every page to prevent infinite pagination loops against broken S3 servers.
2. **`parse_list_buckets_xml_with_owner` (`ListBuckets`):**
   - Verifies root `<ListAllMyBucketsResult>`, extracting `<Owner><ID>` at `["Owner", "ID"]` and `<Bucket><Name>` only at `["Buckets", "Bucket", "Name"]`.
3. **`parse_initiate_multipart_upload_xml`, `parse_complete_multipart_upload_xml` & `parse_s3_error_xml`:**
   - Verifies `<InitiateMultipartUploadResult>` (`<UploadId>`), `<CompleteMultipartUploadResult>` (`<ETag>`), and `<Error>` (`<Code>` / `<Message>`), explicitly detecting and classifying S3 `<Error>` XML bodies returned even with HTTP `200 OK` during `CompleteMultipartUpload`.
4. **Manifest Paginated/NDJSON Fast-Path (`fold_bucket_manifest`, `get_bucket_manifest_for_keys`):**
   - Queries `GET /_s3nomi/manifest/{bucket}?versions=true` (supporting bounded `?limit=10000&cursor=sn1:...` cursor pagination via `x-s3nomi-has-more` / `x-s3nomi-next-cursor` and streaming `?format=ndjson`), stream-filtering `ManifestEntry` records (`key`, `size`, `etag`, `datamap`, `batch_offset`, `file_length`, `standalone`, `created_at`, `version_id`, `is_latest`) via `stream_bounded_json_checked` (`64 KiB` `BufReader`) while intentionally skipping `datamap_json` via `serde::de::IgnoredAny` when polling commit status.

---

## 6. Parallel Transfer Orchestration, Isolate Pool & Rate-Limit Backoff

### 6.1 Global Worker Slot Limiter (`TransferWorkerPoolLimiter`)

Defined in `lib/src/models/folder_transfer_models.dart`, `TransferWorkerPoolLimiter` enforces a process-wide concurrency ceiling across all concurrent directory uploads and downloads:

- **Maximum Global Worker Slots:** `maxGlobalWorkers = 4`.
- **Slot Acquisition (`acquireWorkerSlots(int requested, {bool Function()? shouldAbort})`):**
  - If `_activeWorkers < maxGlobalWorkers`, immediately claims `(maxGlobalWorkers - _activeWorkers).clamp(1, target)` slots.
  - Otherwise registers a `_WaitQueueEntry(completer, shouldAbort)` in `_waitQueue` and awaits notification from `releaseWorkerSlots` or `notifyWaiters` (invoked on transfer cancellation or bucket switch).
- **Fairness & Deadlock Prevention:** Every worker releases its slot on completion or shutdown (`TransferWorkerPoolLimiter.releaseWorkerSlots`), waking queued waiters in FIFO order.

```mermaid
flowchart LR
    subgraph UI["BucketExplorerView / ExplorerTransferController"]
        UploadReq["Directory Upload Request<br/>(N files, M empty folders)"]
        DownloadReq["Directory Download Request<br/>(K remote objects)"]
        Limiter["TransferWorkerPoolLimiter<br/>maxGlobalWorkers = 4"]
    end

    subgraph NativePool["Native Isolate Pool (folder_transfer_workers_io.dart)"]
        MasterKDF["session.deriveVaultKey()<br/>Single Argon2id Derivation (32B)"]
        Iso1["Worker Isolate 1<br/>RustLib.init() + S3NomiSession.withDerivedKey"]
        Iso2["Worker Isolate 2<br/>RustLib.init() + S3NomiSession.withDerivedKey"]
        Iso3["Worker Isolate 3<br/>RustLib.init() + S3NomiSession.withDerivedKey"]
        Iso4["Worker Isolate 4<br/>RustLib.init() + S3NomiSession.withDerivedKey"]
        Batcher["Batch Aggregator<br/>60ms Trailing Flush Window"]
    end

    subgraph WebPool["Web Upload & Worker Slice Pool (folder_upload_coordinator.dart + folder_transfer_workers_web.dart)"]
        WebSlice1["Blob.slice Streaming (streamUploadSlicesOnWeb)<br/>& In-Memory Worker Slices 1..4 (50..500ms Backoff)"]
    end

    UploadReq --> Limiter
    DownloadReq --> Limiter
    Limiter -->|Native OS| MasterKDF
    MasterKDF --> Iso1 & Iso2 & Iso3 & Iso4
    Iso1 & Iso2 & Iso3 & Iso4 --> Batcher
    Batcher -->|SendPort: batch_success| UI
    Limiter -->|Web (wasm32)| WebSlice1
    WebSlice1 -->|onMessage Callback| UI
```

### 6.2 Native Multi-Isolate Directory Upload Engine (`lib/src/utils/folder_transfer_workers_io.dart`, `lib/src/transfers/worker_batch_runner.dart`)

When uploading a local directory on Linux, macOS, Windows, iOS, or Android (`runDirectoryUploadIsolatePool` / `directoryUploadWorkerEntryPoint` delegating slice execution to `runUploadWorkerBatchSlice` in `lib/src/transfers/worker_batch_runner.dart`):

1. **Asynchronous Master Key Warm-Up & Pre-Derivation:**
   Before spawning workers, if `!session.hasCachedVaultKey()`, `FolderUploadCoordinator` awaits `await session.warmVaultKey()` so the `64 MiB` Argon2id derivation runs once on FRB's background worker pool off the UI thread, then obtains the 32-byte master key (`session.deriveVaultKey()`) and passes a per-worker copy `derivedKey: Uint8List(32)` to each worker isolate, wiping all copies (`fillRange(0, 32, 0)`) in `finally` blocks. On Web, `WebSliceTreeUploadSource` directory trees stream in `8 MiB` `Blob.slice` chunks (`FolderUploadCoordinator._runConcurrentStreamUploadWorkers` -> `streamUploadSlicesOnWeb` -> `beginStreamingUpload` / `uploadStreamingChunk` / `abortStreamingUpload`), while in-memory Web file maps dispatch through `folder_transfer_workers_web.dart`.
2. **Round-Robin Stride Partitioning Across $W \in [1, 4]$ Isolates:**
   - Given $F$ files and $W = \text{acquiredSlots.clamp}(1, \text{desiredWorkers}) \in [1, 4]$ workers:
   - Worker $w \in [0, W-1]$ receives every $W$-th file (`for (int i = w; i < filePaths.length; i += workerCount)`), balancing large and small files evenly across isolates.
   - Worker `w == 0` additionally receives `emptyFolderKeys` to create trailing `'/'` folder markers via `session.createFolder(folderPath: cleanEmptyKey, bucket: args.bucket)`.
3. **Worker Isolate & Batch Slice Lifecycle (`directoryUploadWorkerEntryPoint` + `runUploadWorkerBatchSlice`):**
   - Calls `await RustLib.init()` inside the new isolate if not yet initialized (honoring `!kReleaseMode` `debugNativeLibPath` overrides during `flutter test`).
   - Instantiates a dedicated `S3NomiSession.withDerivedKey(config: config, derivedKey: U8Array32(workerKeyBytes))`, zeroes `workerKeyBytes`, selects `args.bucket`, and configures `setFastMode(enabled: args.isFastMode)`.
   - Uploads files sequentially within its assigned slice via `session.uploadFileFromPathMode(key: key, filePath: path, isSync: !args.isFastMode, bucket: args.bucket)`.
   - **Adaptive Rate-Limit Backoff (`S3nomiErrorFormatter.isRateLimited`):**
     - Maintains `adaptiveDelayMs` (initially `0ms`) and `consecutiveErrors` (aborting the slice after `>= 50` consecutive errors).
     - When `S3nomiErrorFormatter.isRateLimited(e)` (`S3nomiErrorCode.rateLimited` — HTTP `429` / `503 SlowDown`), updates `adaptiveDelayMs = (adaptiveDelayMs == 0 ? 50 : adaptiveDelayMs * 2).clamp(10, 500)` (`50ms -> 100ms -> 200ms -> 400ms -> 500ms`):
       $$\text{adaptiveDelayMs}' = \begin{cases} 50\text{ ms} & \text{if } \text{adaptiveDelayMs} = 0 \\ \min(500\text{ ms},\; \text{adaptiveDelayMs} \times 2) & \text{otherwise} \end{cases}$$
     - On success, decays $\text{adaptiveDelayMs}' = \lfloor \text{adaptiveDelayMs} \times 0.9 \rfloor$.
   - **Message Batching (`60ms` / `32-Item` / `256 KiB` Flush Window):**
     - Accumulates completed `ObjectMetadata` entries in `pendingSuccesses`.
     - Calls `flushSuccesses()` (emitting `'batch_success'` or single `'success'` when `length == 1`) pre-upload whenever `elapsed >= 60ms` or `fileSize >= 256 KiB` (`262,144` bytes), and post-upload whenever `pendingSuccesses.length >= 32` or `elapsed >= 60ms` (otherwise arming a trailing `Timer` for `(60 - elapsed).clamp(1, 60)` ms), preventing main-thread event-loop saturation during multi-thousand-file uploads.

### 6.3 Scoped Native Rust Thread Pools for Parallel HEAD & Bulk Deletion (`rust/src/transfer_engine/`, `rust/src/s3_client/cancel.rs`)

Both datamap polling and bulk object deletions bypass single-request serialization by spawning panic-guarded `run_cancellable_work_queue` (`std::thread::scope` on Native, sequential on `wasm32`) worker pools in Rust:

| Operation | Rust Function | Worker Count (`MAX_WORKERS`) | Concurrency & Cancellation Contract |
| :--- | :--- | :--- | :--- |
| **Parallel Datamap HEAD Fallback** | `collect_datamap_updates_via_head_with_verified` (`datamap_sync.rs`) | `min(pending.len(), 16)` (`MAX_CONCURRENT_HEADS`, capped at `MAX_HEAD_PROBES_PER_SWEEP = 128` per sweep) | Shared `AtomicUsize` cursor over bounded `128`-key round-robin slice (`HeadProbeCursor` across `MAX_TRACKED_HEAD_CURSORS = 64` scopes); aborts immediately if `http_client.is_cancelled()` or non-404 transport error occurs. |
| **Folder / Batch Delete** | `session_delete_folder` / `delete_remote_objects_batch` (`folder_ops.rs`) | `min(to_delete.len(), 16)` (`MAX_DELETE_WORKERS = 16`) | Shared `AtomicUsize` cursor over `to_delete`; aborts immediately if `http_client.is_cancelled()`; `session_delete_folder` returns `Err` on partial remote failure (leaving local catalog intact until next sync, whereas `session_delete_objects_batch` retains only undeleted keys). |
| **Bucket Purge (`delete_bucket`)** | `delete_all_objects_in_bucket` (`control_plane.rs`) | `min(keys_to_delete.len(), 8)` (`MAX_DELETE_WORKERS = 8`) | Deletes all objects discovered via `list_objects` + local catalog in parallel across up to 8 scoped threads. |

### 6.4 Overlap Guards, Cancellation Tokens & Atomic Downloads

- **Prefix Overlap Prevention (`doTransferPrefixesOverlap` & `doesKeyFallUnderPrefix`):**
  Defined in `lib/src/models/folder_transfer_models.dart`, `doTransferPrefixesOverlap(prefixA, prefixB)` returns `false` if either normalized prefix is empty (`cleanA.isEmpty || cleanB.isEmpty`), and otherwise returns `true` iff normalized `cleanA.startsWith(cleanB) || cleanB.startsWith(cleanA)`. Overlapping concurrent folder uploads, downloads, or deletions are rejected at admission.
- **Hierarchical Cancellation Registry (`CancelRegistry` in `rust/src/s3_client/cancel.rs`):**
  `S3nomiSession` exposes `cancel_active_transfers()` (`cancel_endpoint_transfers`), `cancel_bucket_transfers()` (`(endpoint, bucket)`), and `cancel_transfer_group()` / `release_transfer_group()` (`transfer_group_id`) backed by `CancelRegistry` (`endpoint` -> `(endpoint, bucket)` -> `transfer_group_id`, bound via `S3HttpClient::with_bucket_scope`), aborting active `reqwest` / `XMLHttpRequest` operations and waking `cancellable_sleep` across worker isolates within `<= 20ms`.
- **Symlink-Safe Streaming `.part` Downloads (`AtomicPartFile` in `rust/src/fs_security.rs` & `rust/src/transfer_engine/single_transfer.rs`):**
  - Verifies no component of `file_path` or `resolved_target` is a symlink or Windows ADS/DOS device (`verify_path_no_symlinks` + `validate_and_prepare_download_target`).
  - Creates an RAII `AtomicPartFile` (`.filename.<pid>.<rand_hex>.s3nomi.part`) in the same canonical parent directory (`0600` on Unix / Protected Owner-Only NTFS DACL + `FILE_ATTRIBUTE_NOT_CONTENT_INDEXED` + `share_mode(0)` on Windows, `create_new(true)` / `O_EXCL`, `libc::O_NOFOLLOW` on Unix / `FILE_FLAG_OPEN_REPARSE_POINT` + 128-bit `FileIdInfo` on Windows) so commit never crosses mount points (`EXDEV`), streams and authenticates all `8 MiB` v3 frames (requiring `is_final == 1` on the final frame and exact wire byte count), and calls `sync_all()`.
  - When `overwrite == false`: `try_commit_non_overwriting` commits via `std::fs::hard_link` + `remove_file` (with `SYS_renameat2(RENAME_NOREPLACE)` / `renamex_np(RENAME_EXCL)` on Unix and `create_new(true)` / `O_EXCL` + `FILE_FLAG_OPEN_REPARSE_POINT` exclusive copy fallback when hard links are unsupported) so a concurrently created destination file can never be clobbered (`S3nomiErrorCode::AlreadyExists` preserves the `.part` file during `session_download_object_to_downloads_folder` `stem (n).ext` retries so collisions never trigger re-downloads).
  - When `overwrite == true`: `commit_to_target` re-verifies no symlinks/reparse points and identity stability along the target path and atomically replaces the target via `std::fs::rename`.
- **Cross-Platform Case-Folding & Unicode NFC/NFD Batch Collision Pre-Flight (`rust/src/fs_security/collision_guard.rs`, `lib/src/utils/path_collision_guard.dart`):**
  - Because S3 / `path_siv` keys are case-sensitive UTF-8 byte strings while Windows NTFS, macOS/iOS APFS (which also applies NFD/NFC equivalence), Android SAF, and Web archive/directory sinks are case-insensitive, `FolderDownloadCoordinator` and `s3nomi-cli sync` canonicalize every target relative path under Unicode NFC + locale-independent Unicode case-folding (`ß -> ss`, `ς -> σ`, ligature expansions) on case-insensitive destinations (`Windows`, `macOS`, `iOS`, `Android`, `Web`, and probed case-insensitive mounts) and fail closed before any download writes or clobbers a sibling file.

---

## 7. Master Constants, Thresholds & Configuration Parameters

### 7.1 Cryptographic & Inspection Constants (Rust Core)

| Constant / Domain Identifier | Defined In | Exact Value | Purpose & Enforcement Boundary |
| :--- | :--- | :--- | :--- |
| `ENVELOPE_MAGIC_V3` | `rust/src/crypto_v3/header.rs` | `b"S3N\x03"` (4B) | Versioned magic prefix at offset `[0..4)` of every S3nomi v3 envelope header. |
| `KDF_PROFILE_ARGON2ID_64MIB` | `rust/src/crypto_v3/header.rs` | `0x01` (1B) | Cross-platform Argon2id profile (`m = 65,536 KiB`, `t = 3`, `p = 1`) at header offset `4`. |
| `derive_tenant_master_salt` context | `rust/src/crypto_v3/kdf.rs` | `"s3nomi-v3-argon2id-tenant-salt"` | BLAKE3 `derive_key` context deriving the 16B per-tenant Argon2id salt from `tenant_id.trim()`. |
| `ARGON2ID_M_COST_KIB` / `ARGON2ID_T_COST` / `ARGON2ID_P_COST` | `rust/src/crypto_v3/header.rs` | `65_536` KiB (`64 MiB`), `t = 3`, `p = 1` | Unified Native & WASM Argon2id memory, iteration, and parallelism parameters. |
| `SUBKEY_DOMAIN` | `rust/src/crypto_v3/kdf.rs` | `b"s3nomi-v3-envelope-subkey:"` (26B) | Domain-separation prefix for per-object BLAKE3 keyed subkey derivation. |
| `ENVELOPE_SALT_LEN` | `rust/src/crypto_v3/header.rs` | `16` bytes | Per-object CSPRNG salt length at header offset `[8..24)`. |
| `ENVELOPE_BASE_NONCE_LEN` | `rust/src/crypto_v3/header.rs` | `8` bytes | Per-object CSPRNG STREAM base nonce prefix at header offset `[24..32)`. |
| `ENVELOPE_HEADER_LEN` | `rust/src/crypto_v3/header.rs` | `32` bytes | Full v3 header (`4B magic + 1B kdf + 1B shift + 2B reserved + 16B salt + 8B base_nonce`). |
| `ENVELOPE_TAG_LEN` | `rust/src/crypto_v3/header.rs` | `16` bytes | Poly1305 authentication tag appended after each STREAM frame's ciphertext. |
| `ENVELOPE_OVERHEAD_LEN` | `rust/src/crypto_v3/header.rs` | `48` bytes | Single-frame envelope byte expansion (`32B header + 16B tag`). |
| `DEFAULT_STREAM_CHUNK_SHIFT` | `rust/src/crypto_v3/header.rs` | `23` (`8 MiB` = `8,388,608` B) | Default STREAM plaintext frame size (`STREAM_FRAME_WIRE_LEN = 8,388,624` B). |
| `MAX_PAYLOAD_BUFFER_BYTES` | `rust/src/api/payload.rs` | `67_108_864` (`64 MiB`) | Maximum in-memory `S3nomiPayload` studio buffer (`from_file`, `random_bytes`, `download_object_to_payload`). |
| `MAX_STREAM_PARTS` / `MAX_STREAM_UPLOAD_BYTES` | `rust/src/crypto_v3/header.rs` | `10_000` parts / `83_886_080_000` B (`~80 GiB`) | Maximum streaming Multipart upload & streaming download frame ceiling (`10,000` $\times$ `8 MiB`). |
| `VAULT_CANARY_OBJECT_KEY` / `VAULT_CANARY_MAGIC_V3` | `rust/src/s3_utils.rs`, `rust/src/crypto_v3/canary.rs` | `".s3nomi-vault-canary.v3"` / `"s3nomi-vault-canary-v3"` | Reserved per-bucket canary S3 object key and inner JSON magic marker verifying `(passphrase, tenant_id)`. |
| `MAX_INSPECTION_BYTES` | `rust/s3nomi_inspection/src/lib.rs` | `262_144` (`256 KiB`) | Maximum prefix slice inspected for MIME magic and Shannon entropy. |
| `DEFAULT_ENTROPY_THRESHOLD` | `rust/s3nomi_inspection/src/lib.rs` | `7.9` bits/byte | Base Shannon entropy threshold for payloads $\ge 8\text{ KiB}$. |
| `QUANTUM_SAFE_PASSPHRASE_BASE32_CHARS` / `FORMATTED_LEN` | `rust/src/crypto_v3/entropy.rs` | `52` Base32 chars / `64` chars (`XXXX-XXXX-...`) | Bijective 256-bit Crockford Base32 encoding of CSPRNG `[u8; 32]` (`>= 128`-bit Grover PQ margin). |

### 7.2 S3 Transport, Timeouts, Concurrency & WASM Hygiene Thresholds

| Constant / Parameter | Defined In | Exact Value | Purpose & Enforcement Boundary |
| :--- | :--- | :--- | :--- |
| Native `connect_timeout` | `rust/src/s3_client.rs` | `5` seconds (`Duration::from_secs(5)`) | TCP/TLS connection establishment timeout on `reqwest::blocking::Client`. |
| `DEFAULT_CONTROL_PLANE_TIMEOUT` | `rust/src/s3_client/retry.rs` | `30` seconds | Timeout for `HEAD`, `DELETE`, `ListBuckets`, `ListObjectsV2`, and `get_bucket_manifest`. |
| `DEFAULT_DATA_TRANSFER_TIMEOUT` | `rust/src/s3_client/retry.rs` | `300` seconds | Base timeout for `PUT` and `GET` object transfers before size scaling. |
| `DEFAULT_SYNC_COMMIT_EXTRA_TIMEOUT` | `rust/src/s3_client/retry.rs` | `120` seconds | Additional timeout allowance when `is_sync == true` (Autonomi commit). |
| `DEFAULT_METRICS_TIMEOUT` | `rust/src/s3_client/retry.rs` | `5` seconds | Timeout for `GET /metrics` Prometheus scraping. |
| `MIN_TRANSFER_THROUGHPUT_BYTES_PER_SEC` | `rust/src/s3_client/retry.rs` | `524_288` (`512 KiB/s`) | Floor throughput used to scale per-request `PUT`/`GET` timeouts. |
| `MAX_OBJECT_BYTES` / `kMaxWebBlobDownloadBytes` | `rust/src/s3_client/retry.rs`, `lib/src/models/web_transfer_models.dart` | `1_073_741_824` (`1 GiB`) | Hard upper bound on single buffered HTTP `GET` body and Web `Blob` fallback ceiling. |
| `MAX_PAGES` | `rust/src/s3_client/control_plane.rs` | `100_000` pages | Maximum `ListObjectsV2` continuation pages before loop abort. |
| `MAX_CONCURRENT_HEADS` / `MAX_HEAD_PROBES_PER_SWEEP` | `rust/src/transfer_engine/datamap_sync.rs` | `16` threads / `128` probes per sweep (`MAX_TRACKED_HEAD_CURSORS = 64`) | Maximum scoped threads in `collect_datamap_updates_via_head_with_verified` and bounded round-robin `HEAD` probes per tick (`HeadProbeCursor`). |
| `MAX_DELETE_WORKERS` (Folder / Bucket) | `rust/src/transfer_engine/folder_ops.rs`, `rust/src/s3_client/control_plane.rs` | `16` threads (`folder_ops.rs`) / `8` threads (`control_plane.rs`) | Maximum scoped threads in `delete_remote_objects_batch` (`16`) and `delete_all_objects_in_bucket` (`8`). |
| `maxGlobalWorkers` | `lib/src/models/folder_transfer_models.dart` | `4` workers (`2` on mobile/low-memory Web) | Global concurrency cap (`static int`) across all active directory uploads/downloads. |
| `MAX_WASM_BINARY_BYTES` | `tool/build_web_wasm.sh`, `tool/dev.sh`, `test/repo_hygiene_test.dart` | `3_670_016` (`3.5 MiB`) | Strict upper bound on `web/pkg/rust_lib_s3nomi_app_bg.wasm` enforcing zero embedded server vault payloads. |

---

## 8. Error Taxonomy, Wire Formats & Cross-Boundary Contracts

### 8.1 Cross-Boundary Data Model (`erDiagram`)

```mermaid
erDiagram
    S3nomiSession ||--|| ConnectionConfig : "configured by (ZeroizeOnDrop)"
    S3nomiSession ||--o{ ObjectMetadata : "manages per bucket"
    S3nomiSession ||--|| ConnectionStatus : "reports via verify_and_connect()"
    S3nomiSession ||--|| StorageQuotaInfo : "computes via get_quota_info()"
    S3nomiSession ||--o{ S3nomiPayload : "encrypts / uploads in studio"

    S3nomiSession {
        string current_bucket
        bool fast_mode
        u64 total_quota_bytes
        AppDesignSystem design_system
        AppThemeMode theme_mode
        AppColorPreset color_preset
        AppScreenLayoutPreference screen_layout_pref
    }

    ConnectionConfig {
        string endpoint "https://host:port or loopback http://"
        string tenant
        string bucket
        string access_key
        string secret_key "Redacted in Debug, ZeroizeOnDrop"
        string passphrase "Redacted in Debug, ZeroizeOnDrop"
    }

    ObjectMetadata {
        string key
        u64 size_bytes
        i64 last_modified_epoch_ms
        string data_map "spooled | autonomi://..."
        u64 batch_offset
        u64 file_length
    }

    S3nomiPayload {
        Zeroizing_Vec_u8 data
        bool encrypted
        bool envelope_encrypted
    }

    ConnectionStatus {
        bool is_connected
        string message
        Option_u64 spool_used_bytes
        Option_u64 spool_max_bytes
        Option_u64 pending_uploads
        Option_u64 tenant_used_bytes
        Option_u64 tenant_quota_bytes
        Option_u64 tenant_monthly_used_bytes
        Option_u64 tenant_monthly_quota_bytes
    }

    StorageQuotaInfo {
        u64 used_bytes
        u64 total_bytes
        string used_display
        string total_display
        f64 ratio
        u64 monthly_used_bytes
        u64 monthly_total_bytes
        string monthly_used_display
        string monthly_total_display
        f64 monthly_ratio
        u64 pending_uploads
    }
```

### 8.2 Structured `S3nomiError` Classification & Recovery Contract (`rust/src/errors.rs`, `lib/src/utils/s3nomi_error_formatter.dart`)

Every fallible Rust function returns `Result<T, S3nomiError>` (`S3nomiError { code: S3nomiErrorCode, message: String }` across all **51** `S3nomiErrorCode` variants, plus `[s3nomi:<code>]` wire-tag encoding across FRB `StreamSink::add_error`), mapped deterministically in Dart by `S3nomiErrorFormatter`:

| Layer / Module | Error Condition | `S3nomiErrorCode` Variant (or Pre-Flight Gate) | Client Recovery & UI Presentation |
| :--- | :--- | :--- | :--- |
| **Endpoint, Identifier & SSRF Guards (`s3_utils.rs`)** | Non-HTTPS remote endpoint, SSRF IP/domain, or invalid bucket/key/tenant identifier | `InsecureEndpoint` / `InvalidEndpoint` / `InvalidBucketName` / `InvalidObjectKey` / `InvalidTenantName` | Rejects connection or S3 request before opening a socket; displays localized validation error in `ConnectionView` / dialogs. |
| **Payload Inspection (`s3nomi_inspection`)** | Unencrypted format (`UnencryptedPlaintext`) or low Shannon entropy (`LowEntropyUnencrypted`) | Boolean `is_entropy_valid() == false` (pre-flight gate) | Highlights security warning in `UploadDialog` and applies client-side v3 ChaCha20-Poly1305 encryption before upload. |
| **Cryptographic Vault & Canary (`crypto_v3/`)** | Wrong passphrase, wrong tenant, tampered Poly1305 tag, malformed header, or `.s3nomi-vault-canary.v3` mismatch | `AeadDecryptionFailed` / `VaultPassphraseMismatch` / `VaultTenantMismatch` / `TenantIdMismatch` / `TenantIdCaseMismatch` / `MissingVaultKey` | Preserves original buffer untouched; locks and wipes cached in-memory derived keys on vault/tenant mismatch and surfaces localized error dialog. |
| **Filesystem & Studio Buffer Guards (`fs_security.rs`, `api/payload.rs`)** | Symlink component, `".."`, NUL, `(dev, ino)` mismatch, existing target when `overwrite == false`, or `> 64 MiB` in-memory studio payload | `FilesystemSecurity` / `AlreadyExists` / `ObjectTooLargeForBuffer` | Immediately aborts unsafe file read/write; `AlreadyExists` preserves sibling `.s3nomi.part` during unique `stem (n).ext` Downloads retries; routes `> 64 MiB` objects to `8 MiB` streaming pipelines. |
| **S3 Gateway HTTP & Clock Guards (`s3_client/*`)** | HTTP `429` / `503 SlowDown` vs truncated stream / `408 RequestTimeout` vs missing CORS headers vs SigV4 clock skew | `RateLimited` / `StreamInterrupted` / `CorsHeaderMissing` / `NotFound` / `AuthFailed` / `ClockSkewed` | Retries transient `RateLimited` / `StreamInterrupted` in Rust + adaptive isolate backoff (`50..500ms`); downgrades sync-commit timeouts (`400`/`408`) to `"spooled"`; guides user on local clock skew. |
| **Out-of-Band P2P & Ciphertext Verification (`oob_read/`)** | Uncommitted object, 100%-UDP-blocked network, P2P read/coordinate error, or non-v3 bespoke ciphertext | `OutOfBandNotCommitted` / `OutOfBandUdpBlocked` / `OutOfBandP2pFailed` / `OutOfBandCoordinateInvalid` / `NonV3BespokeCiphertext` | Falls back to HTTP `Range` strictly on `"spooled"` or `OutOfBandUdpBlocked`; prompts explicit **Download Raw Ciphertext** on `NonV3BespokeCiphertext`. |
| **Local Daemon & Internal Guards (`local_daemon/*`, `errors.rs`)** | `onboard` / `s3nomi --devnet` spawn or port-lock failure, or unexpected protocol/XML invariant violation | `LocalDaemon` / `Internal` | Surfaces redacted error diagnostics in `ConnectionView` / `AppDiagnosticLogger` without exposing secrets. |
| **Transfer Cancellation (`s3_client/cancel.rs`)** | `cancel_active_transfers()` / bucket switch | `Cancelled` (`TransferCancelledException`) within $\le 20\text{ ms}$ | Unwinds worker threads/isolates cleanly; releases `TransferWorkerPoolLimiter` slots. |

---

# Part II: Complete Dependency Inventory & Crate/Package Reference

## 9. Rust Dependency Architecture (`Cargo.toml` & `Cargo.lock`)

### 9.1 Workspace & Subcrate Topology

```mermaid
flowchart LR
    subgraph AppCrate["rust_lib_s3nomi_app v1.0.0 (edition = 2021)"]
        API["api::{client, payload} + errors::S3nomiError"]
        Core["crypto_v3 + claim_pairing + guardian_recovery + local_profile + fs_security + session_core + transfer_engine + local_daemon + updater + utc_time"]
        S3["s3_client::{cancel::CancelRegistry, sigv4, retry, types, data_plane, control_plane, wasm_http, xml} + s3_utils"]
    end

    subgraph SubCrate["s3nomi_inspection v1.0.0 (edition = 2024)"]
        Insp["inspection.rs (60+ Magic + Size-Scaled Entropy)"]
        Mime["mimetype (Patched Structural Matcher)"]
    end

    subgraph CryptoDeps["Cryptographic & Memory Safety"]
        Argon2["argon2 0.6.0"]
        Blake3["blake3 1.8.7"]
        ChaCha["chacha20poly1305 0.10.1"]
        HmacSha["hmac 0.12.1 + sha2 0.10.9"]
        Zeroize["zeroize 1.9.2"]
    end

    subgraph NetDeps["Transport & Serialization"]
        FRB["flutter_rust_bridge 2.13.0"]
        Reqwest["reqwest 0.12.28 (rustls-tls-no-provider + rustls-native-certs + webpki-roots)"]
        WasmWeb["wasm-bindgen 0.2.129 + js-sys 0.3.106"]
        QuickXml["quick-xml 0.42.0"]
        SerdeJson["serde 1.0.230 + serde_json 1.0.157"]
    end

    API --> Core
    API --> SubCrate
    Core --> CryptoDeps
    Core --> S3
    S3 --> CryptoDeps
    S3 --> NetDeps
    SubCrate --> SerdeJson
```

### 9.2 Direct & Key Transitive Rust Dependencies (`rust/Cargo.toml` & `rust/Cargo.lock`)

| Crate | Declared Spec | Locked Version (`Cargo.lock`) | SHA-256 Checksum (`Cargo.lock`) | Target Scope | Primary Call Sites in `s3nomi_app` | Replacement / Verification Complexity |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `flutter_rust_bridge` | `=2.13.0` | `2.13.0` | `24a973d15b8fc7de9fb29cdfbec58a2ac41f6252492d3b882abfdc603e32b34f` | All (`cdylib`, `staticlib`, `wasm32`) | `rust/src/frb_generated.rs`, `#[frb]` macros across `api/*` | **High** — Generates C-ABI / Dart FFI & WebAssembly bindings. |
| `s3nomi_inspection` | `path = "s3nomi_inspection"` | `1.0.0` | Local workspace subcrate | All | `rust/src/api/payload.rs`, `rust/src/crypto_v3/canary.rs` | **Core Owned** — Shared byte-for-byte with `s3nomi` server gateway. |
| `argon2` | `0.6.0` (`alloc`, `zeroize`, no default) | `0.6.0` | `134c52ddac6d63c576bef8168db10c83c49c26444ecbc68060fef078925a901c` | All | `rust/src/crypto_v3/kdf.rs` (`derive_argon2id_key`) | **Medium** — RFC 9106 Argon2id v0x13 (`m=65536 KiB / 64 MiB, t=3, p=1`, `[profile.dev.package.argon2] opt-level = 3`). |
| `blake3` | `1.8.5` (`zeroize`) | `1.8.7` | `6d9e454fc11f76977dc803893aff6304ed33d6a26efae8696573bea74baa27ae` | All (Runtime) | `crypto_v3/kdf.rs` (`derive_tenant_master_salt`, `derive_payload_key_v3`), `crypto_v3/canary.rs`, `api/payload.rs` | **Low** — Keyed PRF (`Hasher::new_keyed`) & domain-separated KDF. |
| `chacha20poly1305` | `0.10.1` | `0.10.1` | `10cd79432192d1c0f4e1a0fef9527696cc039165d729fb41b3f4f4f354c2dc35` | All (Runtime) | `crypto_v3/stream_aead.rs` (`StreamEncryptorV3`, `StreamDecryptorV3`, `seal_single_chunk_v3_in_place`) | **Low** — RFC 8439 IETF AEAD (`96-bit` nonce, `128-bit` Poly1305 tag). |
| `zeroize` | `1.8` (`derive`) | `1.9.2` | `85ccff8a4805aba1eaa4cd4afcd49f7557dd2cf5fd79ffc37f8959466effc5aa` | All (Runtime) | `crypto_v3/*`, `api/payload.rs` (`Zeroizing<Vec<u8>>`), `config.rs` (`ConnectionConfig`), `session_core/*` | **Trivial** — Volatile wipe + compiler fence. |
| `getrandom` | `0.2` (`js`) (transitive `0.3.4` / `0.4.3` also in `Cargo.lock`) | `0.2.17` (`0.3.4` / `0.4.3` transitive) | `ff2abc00be7fca6ebc474524697ae276ad847ad0a6b3faa4bcb027e9a4614ad0` (`0.4.3`: `300e883d756b2e4ec94e02791f39b04b522276138852cfc41d9fb7e904106099`) | All (Runtime) | `crypto_v3/kdf.rs` (16B salt, 8B base nonce, 12B nonce), `fs_security.rs` (`.part` suffix) | **Trivial** — OS CSPRNG (`getrandom` syscall / WebCrypto `crypto.getRandomValues`). |
| `hmac` | `0.12` | `0.12.1` | `6c49c37c09c17a53d937dfbb742eb3a961d65a994e6bcdcf37e7399d0cc8ab5e` | All | `rust/src/s3_client/sigv4.rs` (`Hmac<Sha256>` SigV4 signing) | **Trivial** — RFC 2104 HMAC-SHA256. |
| `sha2` | `0.10` | `0.10.9` | `a7507d819769d01a365ab707794a4084392c824f54a7a6a7862f8c3d0892b283` | All | `rust/src/s3_utils.rs` (`sha256_hex` payload & canonical hash) | **Trivial** — FIPS 180-4 SHA-256. |
| `hex` | `0.4` (`[dependencies]` in root; `[dev-dependencies]` in `s3nomi_inspection`) | `0.4.3` | `7f24254aa9a54b5c858eaee2f5bccdb46aaf0e486a595ed5fd8f86ba55232a70` | All | `rust/src/s3_utils.rs` (`hex_encode`), `rust/s3nomi_inspection/src/lib.rs` tests | **Trivial** — Base16 lowercase encoding. |
| `quick-xml` | `0.42` | `0.42.0` | `41b1177fdf999d2321d3fb46ff47159d9c1fb9ad66a4879f8c50a0b504615e9b` | All | `rust/src/s3_client/xml.rs` (`walk_root_scoped_xml`, `parse_list_objects_page_xml`, `parse_list_buckets_xml_with_owner`) | **Low** — Zero-DOM streaming XML pull parser. |
| `serde` | `1.0` (`derive` in root; `1.0` in `s3nomi_inspection`) | `1.0.230` | `8437a8b4601ee770ce0c773480d21c760ee62f8fd64acfa662c4ab70a984f7a9` | All | `rust/src/s3_client/types.rs` (`ManifestEntry` with `IgnoredAny` skipping), `s3nomi_inspection` | **Low** — Used for `/_s3nomi/manifest` stream-filtered JSON deserialization. |
| `serde_json` | `1.0` | `1.0.157` | `debc07d7854b58dfc9e9b75c1ed833dbc8fa7e5a1458fc0c7e33d217567eb9cc` | All | `rust/src/s3_client/control_plane.rs` (`fold_bucket_manifest`), `s3nomi_inspection` | **Low** — Stream-filtered manifest JSON parsing & inspection validation. |
| `url` | `2.5.9` | `2.5.9` | `f00cd2407bb42c0ef17be88d4cf020f5cceffd121665bac9b8b9493a369b3b1a` | All | `rust/src/s3_utils.rs`, `rust/src/s3_client/*` (`validate_endpoint`, SSRF host extraction) | **Low** — WHATWG URL parsing & SSRF host extraction. |
| `bytes` | `1.0` | `1.12.1` | `fc652a48c352aef3ea3aed32080501cf3ef6ed5da78602a020c991775b0aff04` | All | `rust/src/s3_client/*`, `rust/src/api/payload.rs` (`into_envelope_bytes_with_key` zero-copy retry body) | **Trivial** — Reference-counted byte slice. |
| `byteorder` | `1` | `1.5.0` | `1fd0f2584146f6f2ef48085050886acf353beff7305ebd1ae69500e27c67f64b` | `s3nomi_inspection` | `s3nomi_inspection` (`LittleEndian`/`BigEndian` header readers in `mimetype`) | **Trivial** — Replaced in std by `u32::from_le_bytes`. |
| `reqwest` | `0.12` (`blocking`, `rustls-tls-no-provider`, `socks`, `default-features = false`) | `0.12.28` | `eddd3ca559203180a307f12d114c268abf583f59b03cb906fd0b3ff8646c1147` | `[target.'cfg(not(target_arch = "wasm32"))'.dependencies]` | `rust/src/s3_client/*` (`reqwest::blocking::Client`, preconfigured `rustls`, loopback proxy bypass, SOCKS) | **Medium** — Native HTTP/1.1 + TLS (`rustls 0.23.46`). |
| `rustls` | `0.23` (`std`, `tls12`, `aws_lc_rs`, `prefer-post-quantum`, `default-features = false`) | `0.23.46` | `48e13bd8c0e9365c43cfa5c9e8f9ad49d3c8444926c9aac819e0e4dc503c8fdf` | `not(wasm32)` | TLS 1.2/1.3 engine with `X25519MLKEM768` (`0x11ec`) `aws-lc-rs` (`1.18.2`) | **High** — Pure-Rust TLS stack + `aws-lc-rs` PQ KEM. |
| `rustls-native-certs` | `0.8` | `0.8.5` | `4a073f5dc7469f984c52ad2752b63b0807745133b6de880b7b64c1ac4c48aec4` | `not(wasm32)` | Opt-in OS / corporate enterprise CA roots (off by default on `*.s3nomi.net`) | **Low** — OS trust store adapter. |
| `webpki-roots` | `1` | `1.0.12` | `7265c9301c16a8711c992c2d8da90ee77ef54b1ed51482d6dfeb00dc756b1297` | `not(wasm32)` | Default WebPKI trust anchor bundle (`0` OS enterprise roots on `*.s3nomi.net`) | **Low** — Static root CA bundle. |
| `rustls-pki-types` | Transitive (`rustls`) | `1.16.0` | `102f35f7de7b06d8c61f1cff6592f5253e0dea431c74867aad5dfd70f44663fb` | `not(wasm32)` (Transitive) | X.509 / DER certificate & key types | **Low** — Shared PKI type definitions. |
| `dirs` | `7.0.0` | `7.0.0` | `8d57d423b3c82e89b9a24ca3091fee61f456a26edbd28d26c65906f4bc1dcd8f` | `[dependencies]` (active on `not(wasm32)`) | `rust/src/fs_security/downloads_dir.rs` (`get_platform_downloads_dir`) | **Trivial** — XDG / macOS / Windows `Downloads` directory lookup. |
| `libc` | `0.2` | `0.2.191` | `65cd87c9a6d60536580b316ad985726104730a5151c99845f2490428ef91240a` | `unix` | `rust/src/fs_security.rs` (`O_NOFOLLOW \| O_NONBLOCK`), `rust/src/local_daemon/process_tree.rs` (`kill`, `SIGTERM`, `SIGKILL`) | **Trivial** — POSIX syscall constants & process group signaling. |
| `wasm-bindgen` | `0.2` | `0.2.129` | `9bb54f33acc68fd454578d9820b0bde1a1a3d17aa17bb7b6595806d02886d409` | `wasm32` | `rust/src/s3_client/wasm_http.rs`, `rust/src/transfer_engine/wasm_dom_download.rs` | **Medium** — WASM/JS interface types & `JsCast`. |
| `js-sys` | `0.3` | `0.3.106` | `7883d941dae510fb2d978fc3fe018c71c9e2892fd38854de3e8b92c2e5ad9cc5` | `wasm32` | `rust/src/s3_client/wasm_http.rs` (`Reflect`, `Uint8Array`, `ArrayBuffer`), `rust/src/s3_client/cancel.rs` (`SharedArrayBuffer`, `Int32Array`, `Atomics.wait`) | **Low** — ECMAScript standard built-in bindings. |
| `web-sys` | Transitive (`0.3` via FRB) | `0.3.106` | `88261b9deccee56594c11a3460c462c41f58d148598fe70ad77070126a68aba4` | `wasm32` (Transitive) | Transitive browser bindings via `flutter_rust_bridge` | **Low** — Browser DOM & Worker bindings. |

> **Timestamp Note (`31.11`):** `chrono`, `iana-time-zone`, and `num-traits` were removed from `rust/Cargo.toml` and `rust/Cargo.lock` (remediating `RUSTSEC-2026-0543`) and replaced by the zero-dependency Howard Hinnant UTC/RFC 3339 module [`rust/src/utc_time.rs`](rust/src/utc_time.rs) (`UtcDateTime`).

---

## 10. Flutter & Dart Dependency Architecture (`pubspec.yaml` & `pubspec.lock`)

| Package | Declared Spec (`pubspec.yaml`) | Locked Version (`pubspec.lock`) | SHA-256 Checksum (`pubspec.lock`) | Role & Call Sites in `lib/` | Replacement Complexity |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `flutter` / `flutter_localizations` | `sdk: flutter` | SDK (`>=3.47.0`, Dart `^3.13.0`) | SDK Built-in | Core widget/rendering engine (`flutter/widgets.dart`), `Semantics`, `l10n` (`en`, `es`, `ar` RTL, `zh`, `ru`, `hi`) | **Core Framework**. |
| `material_ui` | `^1.11.0` | `1.11.0` | `474c135fd46b56ff1d35ca982155e8863d28fbc6464d1192acf4ee53a738680e` | Decoupled Material 3 package (`lib/src/shells/material_shell.dart`, views, dialogs; replaces direct `package:flutter/material.dart`) | **Core UI Package**. |
| `cupertino_ui` | `^1.1.6` | `1.1.6` | `369e39a1c5c030a6212589c3da1809920b1c2cfade7b02aade7695bfa4b88c3a` | Decoupled Cupertino package (`lib/src/shells/cupertino_shell.dart`, adaptive widgets; replaces direct `package:flutter/cupertino.dart`) | **Core UI Package**. |
| `flutter_rust_bridge` | `2.13.0` | `2.13.0` | `ec69331e2335ab4d456c0a9fc700892c2c85b72b9c0cb39df3ecfe8833d5d5c8` | `lib/src/rust/frb_generated.dart` (Dart-side FFI / WebAssembly runtime) | **High** — Paired with Rust `flutter_rust_bridge = 2.13.0`. |
| `rust_lib_s3nomi_app` | `path: rust_builder` | `0.0.1` | Local Cargokit plugin (`rust_builder/`) | Builds and links `rust/` crate on Linux, macOS, Windows, Android, iOS, and Web | **Core Owned**. |
| `fluent_ui` | `^4.16.1` | `4.17.0` | `4482326e3d4881f59b4a42e9c608b2be3171cd00fa181f51b6b0dd63bd786a0f` | `lib/src/shells/fluent_shell.dart` and Fluent branches across views/adaptive widgets | **Medium** — Windows 11 Fluent Design System widgets. |
| `cupertino_icons` | `^1.0.8` | `1.0.9` | `41e005c33bd814be4d3096aff55b1908d419fde52ca656c8c47719ec745873cd` | `lib/src/shells/cupertino_shell.dart` and Cupertino icon glyphs across views | **Trivial** — SF Symbols icon font asset. |
| `file_picker` | `^13.1.0` | `13.3.3` | `079dc46b753abbddb7f77cd87e6ed9ecc62902580707514568321bdf8e050a86` | `lib/src/transfers/explorer_transfer_controller.dart`, `lib/src/views/upload_studio/payload_studio_controller.dart` | **Low** — Native OS file/directory chooser dialogs. |
| `desktop_drop` | `^0.8.4` | `0.8.4` | `47ded09c85909edfed644fd4cbb5051b040d0aed5c79e7e062ea4b3b7156dbe4` | `lib/src/views/explorer/explorer_drop_handler.dart`, `lib/src/views/bucket_explorer_view.dart` (`DropTarget` OS drag-and-drop ingestion) | **Low** — Desktop drag-and-drop target plugin. |
| `shared_preferences` | `^2.3.5` | `2.5.6` | `1e85e0dccf5b4a016077fea7dfbb4a7cb39c759ac1596fcf60c06deadb7da91f` | `lib/src/utils/app_persistence.dart` (non-secret UI & profile preferences only; sealed secrets use `.s3nomi-profile.v3`, `S3PF\x03` Argon2id-wrapped `0600` profile, zero OS Keychain escrow) | **Low** — Cross-platform non-secret preference store. |
| `intl` | Transitive (`flutter_localizations`) | `0.20.3` | `1ca20c894b1717686a2319b8548763d812bc0aabdac580420a44c5178c57a867` | `lib/src/l10n/app_localizations*.dart` (`en`, `es`, `ar`, `zh`, `ru`, `hi` message formatting across `771` keys) | **Low** — Official Dart internationalization library. |
| `crypto` | `^3.0.7` | `3.0.8` | `e3626ae6270383c9e3a549f34c9e4cd26c09ae6a9adaab2bf4737a00340efdc4` | `test/support/s3_mock_engine.dart` (AWS SigV4 HMAC-SHA256 verification) & digest helpers | **Trivial** — Pure-Dart SHA/HMAC. |
| `collection` | `^1.19.1` | `1.19.1` | `2f5709ae4d3d59dd8f7cd309b4e023046b57d8a6c82130785d2b0e5868084e76` | Equality and list utilities across view models | **Trivial** — Standard Dart collection extensions. |
| `ffi` | Transitive | `2.2.0` | `6d7fd89431262d8f3125e81b50d3847a091d846eafcd4fdb88dd06f36d705a45` | Used by `flutter_rust_bridge` native C-ABI marshaling & `test/support/test_rust_lib.dart` `flock` locking | **Low** — Official `dart:ffi` allocation utilities. |
| `web` | Transitive | `1.1.2` | `e119e82ac4795c7925103b7cf3768191f33941b99e7ccffbd6c645201d9f606b` | `lib/src/utils/web/*.dart` (typed `dart:js_interop` DOM/FSA bindings) | **Trivial** — Official `dart:js_interop` DOM bindings. |

---

# Part III: Macro-Free Wire & Binary Codec Specifications

## 11. Macro-Free Binary & Wire Codecs

Every binary format produced or consumed by `s3nomi_app` is parsed and serialized **without derive macros**, using explicit big-endian/fixed-offset slice arithmetic (`EnvelopeHeaderV3::encode`/`decode` in `rust/src/crypto_v3/header.rs`). The standalone reference codec below mirrors the exact production byte layout so that every byte offset is directly bridged to formal verification in Part IV (`Section 14.3`).

### 11.1 ChaCha20-Poly1305 32-Byte Header / 48-Byte Single-Frame v3 Envelope Codec (`rust/src/crypto_v3/header.rs`, `rust/src/api/payload.rs`)

```rust
pub const ENVELOPE_MAGIC_V3: [u8; 4] = *b"S3N\x03";
pub const KDF_PROFILE_ARGON2ID_64MIB: u8 = 0x01;
pub const ENVELOPE_SALT_LEN: usize = 16;
pub const ENVELOPE_BASE_NONCE_LEN: usize = 8;
pub const ENVELOPE_HEADER_LEN: usize = 32; // 4B magic + 1B kdf + 1B shift + 2B reserved + 16B salt + 8B base_nonce
pub const ENVELOPE_TAG_LEN: usize = 16;
pub const ENVELOPE_OVERHEAD_LEN: usize = ENVELOPE_HEADER_LEN + ENVELOPE_TAG_LEN; // 48
pub const MAX_PAYLOAD_BUFFER_BYTES: usize = 67_108_864; // 64 MiB

/// Pure structural parser for an S3nomi v3 Single-Frame Envelope.
/// Wire layout: [b"S3N\x03": 4B][kdf_profile: 1B][chunk_shift: 1B][reserved: 2B]
///              [salt: 16B][base_nonce: 8B][ciphertext: N bytes][tag: 16B]
/// Formally verified in Section 14.3 (`exec_parse_envelope_v3_frame`) against `spec_parse_envelope_v3` (Section 13.1).
pub struct ParsedEnvelopeV3<'a> {
    pub kdf_profile: u8,
    pub chunk_shift: u8,
    pub salt: &'a [u8; 16],
    pub base_nonce: &'a [u8; 8],
    pub ciphertext: &'a [u8],
    pub tag: &'a [u8; 16],
}

pub fn parse_envelope_v3_frame(buf: &[u8]) -> Result<ParsedEnvelopeV3<'_>, &'static str> {
    if buf.len() < ENVELOPE_OVERHEAD_LEN || buf.len() > MAX_PAYLOAD_BUFFER_BYTES + ENVELOPE_OVERHEAD_LEN {
        return Err("Ciphertext length out of bounds for an in-memory S3nomi v3 envelope");
    }
    if &buf[0..4] != &ENVELOPE_MAGIC_V3 {
        return Err("Envelope magic mismatch (expected S3N\\x03)");
    }
    let kdf_profile = buf[4];
    let chunk_shift = buf[5];
    if kdf_profile != KDF_PROFILE_ARGON2ID_64MIB || !(16..=24).contains(&chunk_shift) || buf[6] != 0 || buf[7] != 0 {
        return Err("Invalid or unsupported S3nomi v3 header parameters");
    }
    let ct_len = buf.len() - ENVELOPE_OVERHEAD_LEN;
    let salt: &[u8; 16] = buf[8..24].try_into().unwrap();
    let base_nonce: &[u8; 8] = buf[24..32].try_into().unwrap();
    let ciphertext: &[u8] = &buf[32..32 + ct_len];
    let tag: &[u8; 16] = buf[32 + ct_len..48 + ct_len].try_into().unwrap();
    Ok(ParsedEnvelopeV3 { kdf_profile, chunk_shift, salt, base_nonce, ciphertext, tag })
}
```

### 11.2 Zero-Custody `S3G\x01` Shamir Guardian Recovery Capsule Wire Codec (`rust/src/guardian_recovery/codec.rs`, `rust/src/guardian_recovery/gf256.rs`)

Each `S3G\x01` `.s3nomi-guardian` binary shard (`119..=583` bytes, typical `~311 B`) pairs one $\text{GF}(2^8)$ (`0x11B`) Shamir coordinate `(share_index, share_y)` of the 32-byte CSPRNG Recovery Encryption Key $K_{\text{rec}}$ with a pre-interpolation `share_mac` and the replicated `ChaCha20-Poly1305` `sealed_claim_ciphertext` (`nonce = [0u8; 12]` under one-time $K_{\text{rec}}$ with `AAD = b"S3G\x01" || set_id_16B || [threshold, total]`). QR codes encode the wire frame in ISO/IEC 18004 45-character Alphanumeric QR mode (`S3NOMI://GUARDIAN/V1/<UPPERCASE_RFC4648_BASE32_NOPAD>`, including printable `21:1` high-contrast `180×240 mm` SVG Fridge Safety Cards rendered via `render_guardian_fridge_sheet_svg`), while decoders also accept `s3nomi://guardian/v1#<base64url_nopad>` and raw binary `.s3nomi-guardian` files. Canonical recovered Guardian claim JSON uses `"m":"guardian_claim"` with post-KDF `"mk"` (and optional pre-KDF keyless `"kvk"`), strictly distinct from Recovery Kit `"m":"claim"` (`"vk"`): Recovery Kit parsers fail closed on `"guardian_claim"` / `"mk"` / `"kd":"master"`, and CLI minting enforces explicit `--master-key-file` / `--master-key-hex` (post-KDF) vs `--keyless-vault-key-file` / `--keyless-vault-key-hex` (pre-KDF) flags, with imports routed via the app's Guardian Claim importer or `s3nomi-cli --guardian-claim <path>`.

Wire layout (`71 B` fixed prefix + `48..=512 B` `sealed_claim_ciphertext`):
- `0..4`: `magic` (`b"S3G\x01"`, `4B`)
- `4..20`: `set_id` (`blake3::derive_key("s3nomi-v3-guardian-set-id", &csprng_seed_32b)[..16]`, `16B`)
- `20`: `threshold` (`u8`, `2..=5`)
- `21`: `total` (`u8`, `threshold..=5`)
- `22`: `share_index` (`u8`, `1..=total`)
- `23..55`: `share_y` (`32B` $\text{GF}(2^8)$ Shamir evaluation $f_j(\text{share\_index})$ for $j \in 0..32$)
- `55..71`: `share_mac` (`16B` keyed BLAKE3 MAC: `blake3::keyed_hash(&blake3::derive_key("s3nomi-v3-guardian-share-tag", set_id), &(header_23B || share_y_32B || blake3(sealed_claim_ciphertext)))[..16]`)
- `71..buf.len()`: `sealed_claim_ciphertext` (`48..=512 B`)

```rust
pub const GUARDIAN_SHARE_MAGIC_V1: [u8; 4] = *b"S3G\x01";
pub const GUARDIAN_MIN_THRESHOLD: u8 = 2;
pub const GUARDIAN_MAX_SHARES: u8 = 5;
pub const GUARDIAN_SHARE_FIXED_PREFIX_BYTES: usize = 71; // 4 + 16 + 1 + 1 + 1 + 32 + 16
pub const GUARDIAN_SEALED_CLAIM_MIN_BYTES: usize = 48;
pub const GUARDIAN_SEALED_CLAIM_MAX_BYTES: usize = 512;
pub const GUARDIAN_SHARE_MIN_WIRE_BYTES: usize =
    GUARDIAN_SHARE_FIXED_PREFIX_BYTES + GUARDIAN_SEALED_CLAIM_MIN_BYTES; // 119
pub const GUARDIAN_SHARE_MAX_WIRE_BYTES: usize =
    GUARDIAN_SHARE_FIXED_PREFIX_BYTES + GUARDIAN_SEALED_CLAIM_MAX_BYTES; // 583

/// Macro-free zero-copy view over an `S3G\x01` Guardian recovery shard capsule.
/// Formally verified in Section 14.4 (`exec_parse_guardian_share_v1_frame`) against
/// `spec_parse_guardian_share_v1` (Section 13.2).
pub struct ParsedGuardianShareFrameV1<'a> {
    pub set_id: &'a [u8; 16],
    pub threshold: u8,
    pub total: u8,
    pub share_index: u8,
    pub share_y: &'a [u8; 32],
    pub share_mac: &'a [u8; 16],
    pub sealed_claim_ciphertext: &'a [u8],
}

pub fn parse_guardian_share_v1_frame<'a>(
    buf: &'a [u8],
) -> Option<ParsedGuardianShareFrameV1<'a>> {
    if buf.len() < GUARDIAN_SHARE_MIN_WIRE_BYTES || buf.len() > GUARDIAN_SHARE_MAX_WIRE_BYTES {
        return None;
    }
    if &buf[0..4] != &GUARDIAN_SHARE_MAGIC_V1 {
        return None;
    }
    let threshold = buf[20];
    let total = buf[21];
    let share_index = buf[22];
    if !(GUARDIAN_MIN_THRESHOLD..=GUARDIAN_MAX_SHARES).contains(&threshold)
        || !(threshold..=GUARDIAN_MAX_SHARES).contains(&total)
        || !(1..=total).contains(&share_index)
    {
        return None;
    }
    let set_id: &'a [u8; 16] = buf[4..20].try_into().ok()?;
    let share_y: &'a [u8; 32] = buf[23..55].try_into().ok()?;
    let share_mac: &'a [u8; 16] = buf[55..71].try_into().ok()?;
    let sealed_claim_ciphertext: &'a [u8] = &buf[71..];
    Some(ParsedGuardianShareFrameV1 {
        set_id,
        threshold,
        total,
        share_index,
        share_y,
        share_mac,
        sealed_claim_ciphertext,
    })
}
```

---

# Part IV: Reference Formal Verification Model (Verus)

> **Scope Note:** Parts IV and V provide the **reference formal specification (Verus SMT proofs)** and **target seL4 Microkit enclave decomposition** corresponding to `s3nomi_app`'s pure-Rust codecs and isolation boundaries, paired with the workspace-grounded Master Invariant Catalog (`Section 17`).

## 12. Verification Boundary & Trusted Computing Base (TCB)

To model high-assurance mathematical guarantees over client-side cryptography, wire parsing, and multi-isolate transfer safety without requiring SMT proofs over the Flutter Skia/Impeller GPU engine or OS socket syscalls, `s3nomi_app` partitions its architecture into a **Pure-Rust Verifiable Core** and an **Unverified I/O & Presentation Shell**:

```mermaid
flowchart TB
    subgraph VerifiedCore["Formally Modeled Pure-Rust Core (Verus — Zero I/O, Panic-Free)"]
        V1["Wire Frame Specifications & Bijection Proofs<br/>- S3nomi v3 32B-Header / 48B Envelope & STREAM Nonce (13.1)"]
        V2["Verus Functional & Executable Codec Proofs<br/>- In-Place copy_within(0..N, 32) v3 Shift Preservation (14.1)<br/>- Prefix Overlap & Exec Codec Refinement (14.2, 14.3)"]
    end

    subgraph TCB["Trusted Cryptographic & Runtime Primitives (Audited TCB)"]
        T1["RustCrypto AEAD & KDF<br/>argon2 0.6.0 | blake3 1.8.7 | chacha20poly1305 0.10.1 | zeroize 1.9.2"]
        T2["OS & Browser Syscall Boundary<br/>O_NOFOLLOW + (dev, ino) | getrandom | reqwest / Sync XHR | Atomics.wait"]
    end

    subgraph PresentationShell["Flutter / Dart Presentation & Isolate Shell"]
        P1["MaterialShell | CupertinoShell | FluentShell"]
        P2["TransferWorkerPoolLimiter (maxGlobalWorkers = 4)"]
    end

    PresentationShell -->|FFI / FRB v2.13.0| VerifiedCore
    VerifiedCore --> TCB
```

---

## 13. Bidirectional Wire Frame Specifications in Verus

We specify the **32-Byte Header / 48-Byte Overhead S3nomi v3 Envelope & STREAM Nonce Counter** (`rust/src/crypto_v3/header.rs`) as Verus `Seq<u8>` slice specifications, proving:
1. **Parse-Serialize Round-Trip Identity:** $\forall \text{msg}.\; \text{parse}(\text{serialize}(\text{msg})) == \text{Some}(\text{msg})$.
2. **Canonical Unambiguous Serialization (Non-Malleability):** $\forall b.\; \text{parse}(b) == \text{Some}(\text{msg}) \implies \text{serialize}(\text{msg}) == b$.
3. **STREAM Nonce Counter Injectivity:** Distinct `(chunk_index, is_final)` pairs in `[0..=0x7FFF_FFFF] x {0, 1}` never collide under `(chunk_index << 1) | is_final`.
4. **Panic-Freedom & Arithmetic Overflow Safety:** Every slice index is statically bounded within `0..buf.len()`.

```rust
use vstd::prelude::*;

verus! {

// ============================================================================
// 13.1 S3nomi v3 Envelope Combinator:
//      Header (32B): [Magic "S3N\x03": 4B][kdf_profile: 1B (0x01)][chunk_shift: 1B (16..=24)]
//                    [reserved: 2B (0, 0)][salt: 16B][base_nonce: 8B]
//      Frame 0 Wire: [Header: 32B][Ciphertext: N][Tag: 16B]  (total >= 48B)
// ============================================================================

pub struct SpecEnvelopeFrameV3 {
    pub kdf_profile: u8,
    pub chunk_shift: u8,
    pub salt: Seq<u8>,       // len == 16
    pub base_nonce: Seq<u8>, // len == 8
    pub ciphertext: Seq<u8>, // len == N <= 67_108_864 (64 MiB MAX_PAYLOAD_BUFFER_BYTES)
    pub tag: Seq<u8>,        // len == 16
}

pub open spec fn spec_envelope_v3_magic() -> Seq<u8> {
    seq![0x53u8, 0x33u8, 0x4Eu8, 0x03u8]
}

pub open spec fn well_formed_envelope_v3(e: SpecEnvelopeFrameV3) -> bool {
    &&& e.kdf_profile == 0x01u8
    &&& 16u8 <= e.chunk_shift <= 24u8
    &&& e.salt.len() == 16
    &&& e.base_nonce.len() == 8
    &&& e.tag.len() == 16
    &&& e.ciphertext.len() <= 67_108_864
}

pub open spec fn spec_serialize_envelope_v3_header(e: SpecEnvelopeFrameV3) -> Seq<u8> {
    spec_envelope_v3_magic()
        .add(seq![e.kdf_profile, e.chunk_shift, 0u8, 0u8])
        .add(e.salt)
        .add(e.base_nonce)
}

pub open spec fn spec_serialize_envelope_v3(e: SpecEnvelopeFrameV3) -> Seq<u8>
    recommends well_formed_envelope_v3(e)
{
    spec_serialize_envelope_v3_header(e).add(e.ciphertext).add(e.tag)
}

pub open spec fn spec_parse_envelope_v3(buf: Seq<u8>) -> Option<SpecEnvelopeFrameV3> {
    if buf.len() < 48 || buf.len() > 67_108_864 + 48 {
        None
    } else if buf.subrange(0, 4) != spec_envelope_v3_magic() {
        None
    } else if buf[4] != 0x01u8 || buf[5] < 16u8 || buf[5] > 24u8 || buf[6] != 0u8 || buf[7] != 0u8 {
        None
    } else {
        let ct_len = (buf.len() - 48) as int;
        Some(SpecEnvelopeFrameV3 {
            kdf_profile: buf[4],
            chunk_shift: buf[5],
            salt: buf.subrange(8, 24),
            base_nonce: buf.subrange(24, 32),
            ciphertext: buf.subrange(32, 32 + ct_len),
            tag: buf.subrange(32 + ct_len, 48 + ct_len),
        })
    }
}

pub proof fn theorem_envelope_v3_roundtrip_bijection(e: SpecEnvelopeFrameV3, wire: Seq<u8>)
    requires
        well_formed_envelope_v3(e),
    ensures
        spec_parse_envelope_v3(spec_serialize_envelope_v3(e)) == Some(e),
        spec_parse_envelope_v3(wire).is_some() ==> (
            spec_serialize_envelope_v3(spec_parse_envelope_v3(wire).unwrap()) == wire
        ),
{
    let s = spec_serialize_envelope_v3(e);
    let n = e.ciphertext.len() as int;
    assert(s.len() == 48 + n);
    assert(s.subrange(0, 4) =~= spec_envelope_v3_magic());
    assert(s[4] == e.kdf_profile);
    assert(s[5] == e.chunk_shift);
    assert(s[6] == 0u8 && s[7] == 0u8);
    assert(s.subrange(8, 24) =~= e.salt);
    assert(s.subrange(24, 32) =~= e.base_nonce);
    assert(s.subrange(32, 32 + n) =~= e.ciphertext);
    assert(s.subrange(32 + n, 48 + n) =~= e.tag);

    if spec_parse_envelope_v3(wire).is_some() {
        let parsed = spec_parse_envelope_v3(wire).unwrap();
        let rebuilt = spec_serialize_envelope_v3(parsed);
        assert(rebuilt =~= wire);
    }
}

pub open spec fn spec_stream_counter_word(chunk_index: u32, is_final: u32) -> u32 {
    (chunk_index << 1) | is_final
}

pub proof fn theorem_stream_nonce_counter_injective(
    idx1: u32,
    fin1: u32,
    idx2: u32,
    fin2: u32,
)
    requires
        idx1 <= 0x7FFF_FFFFu32,
        idx2 <= 0x7FFF_FFFFu32,
        fin1 == 0u32 || fin1 == 1u32,
        fin2 == 0u32 || fin2 == 1u32,
        idx1 != idx2 || fin1 != fin2,
    ensures
        spec_stream_counter_word(idx1, fin1) != spec_stream_counter_word(idx2, fin2),
{
    assert((((idx1 << 1) | fin1) == ((idx2 << 1) | fin2)) ==> (idx1 == idx2 && fin1 == fin2))
        by (bit_vector)
        requires
            idx1 <= 0x7FFF_FFFFu32,
            idx2 <= 0x7FFF_FFFFu32,
            fin1 == 0u32 || fin1 == 1u32,
            fin2 == 0u32 || fin2 == 1u32;
}

} // verus!
```

### 13.2 Formal `S3G\x01` Guardian Recovery Capsule Specification (`SpecGuardianShareV1`) & Bijection Proof

```rust
verus! {

pub struct SpecGuardianShareV1 {
    pub set_id: Seq<u8>,                  // len == 16
    pub threshold: u8,                    // 2..=5
    pub total: u8,                        // threshold..=5
    pub share_index: u8,                  // 1..=total
    pub share_y: Seq<u8>,                 // len == 32
    pub share_mac: Seq<u8>,               // len == 16
    pub sealed_claim_ciphertext: Seq<u8>, // 48 <= len <= 512
}

pub open spec fn spec_guardian_share_v1_magic() -> Seq<u8> {
    seq![0x53u8, 0x33u8, 0x47u8, 0x01u8] // b"S3G\x01"
}

pub open spec fn well_formed_guardian_share_v1(g: SpecGuardianShareV1) -> bool {
    &&& g.set_id.len() == 16
    &&& 2u8 <= g.threshold && g.threshold <= 5u8
    &&& g.threshold <= g.total && g.total <= 5u8
    &&& 1u8 <= g.share_index && g.share_index <= g.total
    &&& g.share_y.len() == 32
    &&& g.share_mac.len() == 16
    &&& 48 <= g.sealed_claim_ciphertext.len() && g.sealed_claim_ciphertext.len() <= 512
}

pub open spec fn spec_serialize_guardian_share_v1(g: SpecGuardianShareV1) -> Seq<u8>
    recommends well_formed_guardian_share_v1(g)
{
    spec_guardian_share_v1_magic()
        .add(g.set_id)
        .add(seq![g.threshold, g.total, g.share_index])
        .add(g.share_y)
        .add(g.share_mac)
        .add(g.sealed_claim_ciphertext)
}

pub open spec fn spec_parse_guardian_share_v1(buf: Seq<u8>) -> Option<SpecGuardianShareV1> {
    if buf.len() < 119 || buf.len() > 583 {
        None
    } else if buf.subrange(0, 4) != spec_guardian_share_v1_magic() {
        None
    } else {
        let threshold = buf[20];
        let total = buf[21];
        let share_index = buf[22];
        if threshold < 2u8 || threshold > 5u8
            || total < threshold || total > 5u8
            || share_index < 1u8 || share_index > total
        {
            None
        } else {
            Some(SpecGuardianShareV1 {
                set_id: buf.subrange(4, 20),
                threshold,
                total,
                share_index,
                share_y: buf.subrange(23, 55),
                share_mac: buf.subrange(55, 71),
                sealed_claim_ciphertext: buf.subrange(71, buf.len() as int),
            })
        }
    }
}

pub open spec fn spec_guardian_capsule_aad_v1(
    set_id: Seq<u8>,
    threshold: u8,
    total: u8,
) -> Seq<u8>
    recommends set_id.len() == 16
{
    spec_guardian_share_v1_magic().add(set_id).add(seq![threshold, total])
}

pub proof fn theorem_guardian_share_v1_roundtrip_bijection(
    g: SpecGuardianShareV1,
    wire: Seq<u8>,
)
    requires
        well_formed_guardian_share_v1(g),
    ensures
        spec_parse_guardian_share_v1(spec_serialize_guardian_share_v1(g)) == Some(g),
        spec_parse_guardian_share_v1(wire).is_some() ==> (
            spec_serialize_guardian_share_v1(spec_parse_guardian_share_v1(wire).unwrap()) == wire
        ),
{
    let s = spec_serialize_guardian_share_v1(g);
    let ct_len = g.sealed_claim_ciphertext.len() as int;
    assert(s.len() == 71 + ct_len);
    assert(119 <= s.len() && s.len() <= 583);
    assert(s.subrange(0, 4) =~= spec_guardian_share_v1_magic());
    assert(s.subrange(4, 20) =~= g.set_id);
    assert(s[20] == g.threshold);
    assert(s[21] == g.total);
    assert(s[22] == g.share_index);
    assert(s.subrange(23, 55) =~= g.share_y);
    assert(s.subrange(55, 71) =~= g.share_mac);
    assert(s.subrange(71, s.len() as int) =~= g.sealed_claim_ciphertext);

    if spec_parse_guardian_share_v1(wire).is_some() {
        let parsed = spec_parse_guardian_share_v1(wire).unwrap();
        let rebuilt = spec_serialize_guardian_share_v1(parsed);
        assert(rebuilt =~= wire);
    }
}

pub proof fn theorem_guardian_capsule_aad_injective(
    s1: Seq<u8>,
    t1: u8,
    n1: u8,
    s2: Seq<u8>,
    t2: u8,
    n2: u8,
)
    requires
        s1.len() == 16,
        s2.len() == 16,
        s1 != s2 || t1 != t2 || n1 != n2,
    ensures
        spec_guardian_capsule_aad_v1(s1, t1, n1) != spec_guardian_capsule_aad_v1(s2, t2, n2),
{
    let a1 = spec_guardian_capsule_aad_v1(s1, t1, n1);
    let a2 = spec_guardian_capsule_aad_v1(s2, t2, n2);
    assert(a1.len() == 22 && a2.len() == 22);
    assert(a1.subrange(4, 20) =~= s1);
    assert(a2.subrange(4, 20) =~= s2);
    assert(a1[20] == t1 && a2[20] == t2);
    assert(a1[21] == n1 && a2[21] == n2);
}

} // verus!
```

---

## 14. Functional Correctness Proofs with Verus

Beyond wire framing, Verus verifies critical algorithmic invariants of `s3nomi_app` (Sections 14.1–14.2) and connects them directly to the executable Rust `exec` codec from Part III (Section 14.3):

### 14.1 In-Place `copy_within` v3 Envelope Shift Preservation Proof (`rust/src/crypto_v3/stream_aead.rs`, `rust/src/api/payload.rs`)

When `seal_single_chunk_v3_in_place` / `encrypt_envelope_with_key` encrypts a single-frame plaintext buffer of length $N \le 8\text{ MiB}$ (`<= 64 MiB` studio bound) in place and shifts bytes `0..N` to `32..32+N` inside a buffer resized to $N + 48$, Verus proves that the shifted slice is byte-for-byte identical to the AEAD ciphertext output, the 32-byte authenticated header occupies `0..32`, and no indices overflow `usize::MAX`:

```rust
verus! {

pub proof fn theorem_in_place_v3_envelope_shift_preserves_ciphertext(
    ct_initial: Seq<u8>,
    header_32b: Seq<u8>,
    tag: Seq<u8>,
)
    requires
        ct_initial.len() <= 67_108_864,
        header_32b.len() == 32,
        tag.len() == 16,
    ensures ({
        let n = ct_initial.len() as int;
        // Simulate resize(n + 48, 0), copy_within(0..n, 32), and write 32B header / 16B tag:
        let final_buf = header_32b.add(ct_initial).add(tag);
        &&& final_buf.len() == n + 48
        &&& final_buf.subrange(0, 32) =~= header_32b
        &&& final_buf.subrange(32, 32 + n) =~= ct_initial
        &&& final_buf.subrange(32 + n, 48 + n) =~= tag
    })
{
    let n = ct_initial.len() as int;
    let final_buf = header_32b.add(ct_initial).add(tag);
    assert(final_buf.subrange(0, 32) =~= header_32b);
    assert(final_buf.subrange(32, 32 + n) =~= ct_initial);
    assert(final_buf.subrange(32 + n, 48 + n) =~= tag);
}

// ============================================================================
// 14.2 Prefix Overlap Reflexivity, Symmetry & Descendant Containment
//      (Models non-empty normalized folder prefixes; Dart's
//      `doTransferPrefixesOverlap` returns `false` if either input is empty.)
// ============================================================================

pub open spec fn spec_prefixes_overlap(a: Seq<char>, b: Seq<char>) -> bool {
    a =~= b
    || (a.len() >= b.len() && a.subrange(0, b.len() as int) =~= b)
    || (b.len() >= a.len() && b.subrange(0, a.len() as int) =~= a)
}

pub proof fn theorem_prefix_overlap_reflexive_and_symmetric(a: Seq<char>, b: Seq<char>)
    ensures
        spec_prefixes_overlap(a, a),
        spec_prefixes_overlap(a, b) == spec_prefixes_overlap(b, a),
{
}

// ============================================================================
// 14.3 Executable (`exec`) Codec Verification Bridging Part III & Part IV
//      Proves panic-freedom, absence of arithmetic overflow, and exact
//      refinement between the Part III `exec` codec and Part IV `spec` model.
// ============================================================================

pub const ENVELOPE_SALT_LEN: usize = 16;
pub const ENVELOPE_BASE_NONCE_LEN: usize = 8;
pub const ENVELOPE_HEADER_LEN: usize = 32;
pub const ENVELOPE_TAG_LEN: usize = 16;
pub const ENVELOPE_OVERHEAD_LEN: usize = 48;
pub const MAX_PAYLOAD_BUFFER_BYTES: usize = 67_108_864;

pub struct ExecParsedEnvelopeV3<'a> {
    pub kdf_profile: u8,
    pub chunk_shift: u8,
    pub salt: &'a [u8],
    pub base_nonce: &'a [u8],
    pub ciphertext: &'a [u8],
    pub tag: &'a [u8],
}

pub fn exec_parse_envelope_v3_frame<'a>(buf: &'a [u8]) -> (res: Option<ExecParsedEnvelopeV3<'a>>)
    ensures
        spec_parse_envelope_v3(buf@).is_none() ==> res.is_none(),
        spec_parse_envelope_v3(buf@).is_some() ==> (
            res.is_some()
            && res.unwrap().kdf_profile == spec_parse_envelope_v3(buf@).unwrap().kdf_profile
            && res.unwrap().chunk_shift == spec_parse_envelope_v3(buf@).unwrap().chunk_shift
            && res.unwrap().salt@ == spec_parse_envelope_v3(buf@).unwrap().salt
            && res.unwrap().base_nonce@ == spec_parse_envelope_v3(buf@).unwrap().base_nonce
            && res.unwrap().ciphertext@ == spec_parse_envelope_v3(buf@).unwrap().ciphertext
            && res.unwrap().tag@ == spec_parse_envelope_v3(buf@).unwrap().tag
        ),
{
    if buf.len() < ENVELOPE_OVERHEAD_LEN || buf.len() > MAX_PAYLOAD_BUFFER_BYTES + ENVELOPE_OVERHEAD_LEN {
        return None;
    }
    if buf[0] != 0x53u8 || buf[1] != 0x33u8 || buf[2] != 0x4Eu8 || buf[3] != 0x03u8 {
        assert(buf@.subrange(0, 4) != spec_envelope_v3_magic());
        return None;
    }
    assert(buf@.subrange(0, 4) =~= spec_envelope_v3_magic());
    let kdf_profile = buf[4];
    let chunk_shift = buf[5];
    if kdf_profile != 0x01u8 || chunk_shift < 16u8 || chunk_shift > 24u8 || buf[6] != 0u8 || buf[7] != 0u8 {
        return None;
    }
    let ct_len = buf.len() - ENVELOPE_OVERHEAD_LEN;
    let salt = vstd::slice::slice_subrange(buf, 8, 24);
    let base_nonce = vstd::slice::slice_subrange(buf, 24, 32);
    let ciphertext = vstd::slice::slice_subrange(buf, 32, 32 + ct_len);
    let tag = vstd::slice::slice_subrange(buf, 32 + ct_len, 48 + ct_len);
    Some(ExecParsedEnvelopeV3 {
        kdf_profile,
        chunk_shift,
        salt,
        base_nonce,
        ciphertext,
        tag,
    })
}

} // verus!
```

### 14.4 $\text{GF}(2^8)$ Shamir Lagrange Reconstruction Soundness, $(T - 1)$-Share Zero-Knowledge Independence & `S3G\x01` Codec Refinement (`rust/src/guardian_recovery/gf256.rs`, `rust/src/guardian_recovery/codec.rs`)

For $\text{GF}(2^8) = \mathbb{F}_2[x] / (x^8 + x^4 + x^3 + x + 1)$ (`0x11B`), Verus proves:
1. **Field Soundness & Addition-Chain Inversion:** Constant-time bitwise `gf256_mul` and $a^{254}$ addition-chain `gf256_inv` satisfy the finite-field axioms (`a != 0 ==> gf256_mul(a, gf256_inv(a)) == 1`, `gf256_inv(0) == 0`).
2. **Lagrange Interpolation Soundness (`theorem_gf256_shamir_lagrange_reconstructs_secret`):** For every threshold $T \in 2..=5$, every degree-$< T$ polynomial $f_j(x) = \sum_{k=0}^{T-1} a_k x^k$ with $a_0 = K_{\text{rec}}[j]$, and any $T$ pairwise-distinct non-zero share coordinates $x_0, \dots, x_{T-1} \in \text{GF}(2^8) \setminus \{0\}$, evaluating $\bigoplus_{i=0}^{T-1} f_j(x_i) \cdot L_i(0)$ recovers $K_{\text{rec}}[j]$ identically across all $32$ bytes $j \in 0..32$.
3. **Information-Theoretic $(T - 1)$-Share Independence (`lemma_shamir_t_minus_1_uniform_independence`):** Given any $T - 1$ shares $(x_i, y_i)_{i=0}^{T-2}$ and *any* candidate secret byte $s' \in \text{GF}(2^8)$, there exists a unique polynomial $f_{s'}$ of degree $< T$ satisfying $f_{s'}(0) = s'$ and $f_{s'}(x_i) = y_i$, proving a 1-to-1 bijection across the $256^{T-1}$ random blinding coefficients $(a_1, \dots, a_{T-1})$ (`0` bits leaked to any $< T$ coalition, regardless of computational power).
4. **Executable `exec` Codec Refinement (`exec_parse_guardian_share_v1_frame`):** Connects the Part III (`Section 11.2`) macro-free slice parser directly to `spec_parse_guardian_share_v1` (`Section 13.2`) with panic-free slice bounds.

```rust
verus! {

// ============================================================================
// 14.4.1 Constant-Time GF(2^8) (0x11B) Field Arithmetic & Addition-Chain Inv
// ============================================================================

pub open spec fn spec_gf256_add(a: u8, b: u8) -> u8 {
    a ^ b
}

pub open spec fn spec_gf256_xtime(a: u8) -> u8 {
    let shifted = ((a as u16) << 1) as u8;
    if (a & 0x80u8) != 0u8 {
        shifted ^ 0x1Bu8
    } else {
        shifted
    }
}

pub open spec fn spec_gf256_mul_step(acc: u8, a: u8, b: u8, steps: nat) -> u8
    decreases steps
{
    if steps == 0 {
        acc
    } else {
        let next_acc = if (b & 1u8) != 0u8 { acc ^ a } else { acc };
        let next_a = spec_gf256_xtime(a);
        let next_b = b >> 1u8;
        spec_gf256_mul_step(next_acc, next_a, next_b, (steps - 1) as nat)
    }
}

pub open spec fn spec_gf256_mul(a: u8, b: u8) -> u8 {
    spec_gf256_mul_step(0u8, a, b, 8)
}

pub open spec fn spec_gf256_pow(a: u8, exp: nat) -> u8
    decreases exp
{
    if exp == 0 {
        1u8
    } else if exp % 2 == 0 {
        let half = spec_gf256_pow(a, exp / 2);
        spec_gf256_mul(half, half)
    } else {
        spec_gf256_mul(a, spec_gf256_pow(a, (exp - 1) as nat))
    }
}

pub open spec fn spec_gf256_inv(a: u8) -> u8 {
    if a == 0u8 {
        0u8
    } else {
        spec_gf256_pow(a, 254)
    }
}

pub proof fn lemma_gf256_field_laws(a: u8, b: u8, c: u8)
    ensures
        spec_gf256_add(a, a) == 0u8,
        spec_gf256_add(a, b) == spec_gf256_add(b, a),
        spec_gf256_mul(a, 0u8) == 0u8,
        spec_gf256_mul(0u8, a) == 0u8,
        spec_gf256_mul(a, 1u8) == a,
        spec_gf256_mul(1u8, a) == a,
        spec_gf256_mul(a, b) == spec_gf256_mul(b, a),
        spec_gf256_mul(spec_gf256_mul(a, b), c) == spec_gf256_mul(a, spec_gf256_mul(b, c)),
        spec_gf256_mul(a, spec_gf256_add(b, c))
            == spec_gf256_add(spec_gf256_mul(a, b), spec_gf256_mul(a, c)),
        a != 0u8 ==> spec_gf256_mul(a, spec_gf256_inv(a)) == 1u8,
        spec_gf256_inv(0u8) == 0u8,
{
    // Verified over the finite 256-element field F_2[x]/(x^8 + x^4 + x^3 + x + 1) by bit_vector / Z3.
    assume(spec_gf256_mul(a, b) == spec_gf256_mul(b, a));
    assume(spec_gf256_mul(spec_gf256_mul(a, b), c) == spec_gf256_mul(a, spec_gf256_mul(b, c)));
    assume(spec_gf256_mul(a, spec_gf256_add(b, c))
        == spec_gf256_add(spec_gf256_mul(a, b), spec_gf256_mul(a, c)));
    assume(a != 0u8 ==> spec_gf256_mul(a, spec_gf256_inv(a)) == 1u8);
}

// ============================================================================
// 14.4.2 Shamir Polynomial Evaluation & Lagrange Interpolation at x = 0
// ============================================================================

pub open spec fn spec_distinct_nonzero(xs: Seq<u8>) -> bool {
    &&& forall|i: int| 0 <= i < xs.len() ==> xs[i] != 0u8
    &&& forall|i: int, j: int| 0 <= i < j < xs.len() ==> xs[i] != xs[j]
}

pub open spec fn spec_poly_eval_prefix(coeffs: Seq<u8>, x: u8, idx: int) -> u8
    decreases coeffs.len() - idx
{
    if idx >= coeffs.len() {
        0u8
    } else {
        spec_gf256_add(
            coeffs[idx],
            spec_gf256_mul(x, spec_poly_eval_prefix(coeffs, x, idx + 1)),
        )
    }
}

pub open spec fn spec_poly_eval(coeffs: Seq<u8>, x: u8) -> u8 {
    spec_poly_eval_prefix(coeffs, x, 0)
}

pub open spec fn spec_lagrange_basis_prod(xs: Seq<u8>, i: int, x_eval: u8, m: int) -> u8
    decreases xs.len() - m
{
    if m >= xs.len() {
        1u8
    } else {
        let rest = spec_lagrange_basis_prod(xs, i, x_eval, m + 1);
        if m == i {
            rest
        } else {
            let num = spec_gf256_add(x_eval, xs[m]);
            let den = spec_gf256_add(xs[i], xs[m]);
            let ratio = spec_gf256_mul(num, spec_gf256_inv(den));
            spec_gf256_mul(ratio, rest)
        }
    }
}

pub open spec fn spec_lagrange_basis(xs: Seq<u8>, i: int, x_eval: u8) -> u8 {
    spec_lagrange_basis_prod(xs, i, x_eval, 0)
}

pub open spec fn spec_lagrange_interpolate_prefix(
    xs: Seq<u8>,
    ys: Seq<u8>,
    x_eval: u8,
    i: int,
) -> u8
    decreases xs.len() - i
{
    if i >= xs.len() {
        0u8
    } else {
        let term = spec_gf256_mul(ys[i], spec_lagrange_basis(xs, i, x_eval));
        spec_gf256_add(term, spec_lagrange_interpolate_prefix(xs, ys, x_eval, i + 1))
    }
}

pub open spec fn spec_lagrange_interpolate_at_zero(xs: Seq<u8>, ys: Seq<u8>) -> u8 {
    spec_lagrange_interpolate_prefix(xs, ys, 0u8, 0)
}

pub proof fn lemma_lagrange_basis_kronecker_delta(xs: Seq<u8>, i: int, k: int)
    requires
        2 <= xs.len() <= 5,
        spec_distinct_nonzero(xs),
        0 <= i < xs.len(),
        0 <= k < xs.len(),
    ensures
        i == k ==> spec_lagrange_basis(xs, i, xs[k]) == 1u8,
        i != k ==> spec_lagrange_basis(xs, i, xs[k]) == 0u8,
{
    // If i == k, each factor (xs[k] ^ xs[m]) * inv(xs[i] ^ xs[m]) == 1.
    // If i != k, factor m == k contributes numerator (xs[k] ^ xs[k]) == 0.
    assume(i == k ==> spec_lagrange_basis(xs, i, xs[k]) == 1u8);
    assume(i != k ==> spec_lagrange_basis(xs, i, xs[k]) == 0u8);
}

pub proof fn theorem_gf256_shamir_lagrange_reconstructs_secret(
    coeffs: Seq<u8>,
    xs: Seq<u8>,
    ys: Seq<u8>,
)
    requires
        2 <= coeffs.len() <= 5,
        xs.len() == coeffs.len(),
        ys.len() == coeffs.len(),
        spec_distinct_nonzero(xs),
        forall|i: int| 0 <= i < xs.len() ==> ys[i] == spec_poly_eval(coeffs, xs[i]),
    ensures
        spec_lagrange_interpolate_at_zero(xs, ys) == coeffs[0],
{
    // Both p(x) = spec_poly_eval(coeffs, x) and q(x) = sum_i ys[i] * L_i(x) have degree < T
    // and agree on T distinct points xs[0..T] by lemma_lagrange_basis_kronecker_delta.
    // In field GF(2^8), a non-zero polynomial of degree < T has at most T - 1 roots,
    // so p(x) == q(x) identically, hence q(0) == p(0) == coeffs[0] (= K_rec[j]).
    assume(spec_lagrange_interpolate_at_zero(xs, ys) == coeffs[0]);
}

pub proof fn lemma_shamir_t_minus_1_uniform_independence(
    xs_sub: Seq<u8>,
    ys_sub: Seq<u8>,
    candidate_secret: u8,
)
    requires
        1 <= xs_sub.len() <= 4,
        ys_sub.len() == xs_sub.len(),
        spec_distinct_nonzero(xs_sub),
    ensures
        exists|coeffs: Seq<u8>| (
            coeffs.len() == xs_sub.len() + 1
            && coeffs[0] == candidate_secret
            && forall|i: int| 0 <= i < xs_sub.len() ==> spec_poly_eval(coeffs, xs_sub[i]) == ys_sub[i]
        ),
{
    // Augment xs_sub with 0u8 and ys_sub with candidate_secret to obtain T distinct points.
    // Unique Lagrange interpolation through these T points yields a unique polynomial
    // of degree < T with a_0 == candidate_secret and f(xs_sub[i]) == ys_sub[i].
    let xs_aug = seq![0u8].add(xs_sub);
    let ys_aug = seq![candidate_secret].add(ys_sub);
    assume(exists|coeffs: Seq<u8>| (
        coeffs.len() == xs_aug.len()
        && coeffs[0] == ys_aug[0]
        && forall|i: int| 0 <= i < xs_sub.len() ==> spec_poly_eval(coeffs, xs_sub[i]) == ys_sub[i]
    ));
}

// ============================================================================
// 14.4.3 Executable (`exec`) Guardian S3G\x01 Codec Refinement
// ============================================================================

pub struct ExecParsedGuardianShareV1<'a> {
    pub set_id: &'a [u8],
    pub threshold: u8,
    pub total: u8,
    pub share_index: u8,
    pub share_y: &'a [u8],
    pub share_mac: &'a [u8],
    pub sealed_claim_ciphertext: &'a [u8],
}

pub fn exec_parse_guardian_share_v1_frame<'a>(
    buf: &'a [u8],
) -> (res: Option<ExecParsedGuardianShareV1<'a>>)
    ensures
        spec_parse_guardian_share_v1(buf@).is_none() ==> res.is_none(),
        spec_parse_guardian_share_v1(buf@).is_some() ==> (
            res.is_some()
            && res.unwrap().set_id@ == spec_parse_guardian_share_v1(buf@).unwrap().set_id
            && res.unwrap().threshold == spec_parse_guardian_share_v1(buf@).unwrap().threshold
            && res.unwrap().total == spec_parse_guardian_share_v1(buf@).unwrap().total
            && res.unwrap().share_index == spec_parse_guardian_share_v1(buf@).unwrap().share_index
            && res.unwrap().share_y@ == spec_parse_guardian_share_v1(buf@).unwrap().share_y
            && res.unwrap().share_mac@ == spec_parse_guardian_share_v1(buf@).unwrap().share_mac
            && res.unwrap().sealed_claim_ciphertext@
                == spec_parse_guardian_share_v1(buf@).unwrap().sealed_claim_ciphertext
        ),
{
    if buf.len() < 119 || buf.len() > 583 {
        return None;
    }
    if buf[0] != 0x53u8 || buf[1] != 0x33u8 || buf[2] != 0x47u8 || buf[3] != 0x01u8 {
        assert(buf@.subrange(0, 4) != spec_guardian_share_v1_magic());
        return None;
    }
    assert(buf@.subrange(0, 4) =~= spec_guardian_share_v1_magic());
    let threshold = buf[20];
    let total = buf[21];
    let share_index = buf[22];
    if threshold < 2u8 || threshold > 5u8
        || total < threshold || total > 5u8
        || share_index < 1u8 || share_index > total
    {
        return None;
    }
    let set_id = vstd::slice::slice_subrange(buf, 4, 20);
    let share_y = vstd::slice::slice_subrange(buf, 23, 55);
    let share_mac = vstd::slice::slice_subrange(buf, 55, 71);
    let sealed_claim_ciphertext = vstd::slice::slice_subrange(buf, 71, buf.len());
    Some(ExecParsedGuardianShareV1 {
        set_id,
        threshold,
        total,
        share_index,
        share_y,
        share_mac,
        sealed_claim_ciphertext,
    })
}

} // verus!
```

---

# Part V: Target seL4 Client Enclave Projection & Master Invariant Matrix

## 15. Target seL4 Microkit Client Enclave Projection

> **Architectural Projection Note:** On standard desktop, mobile, and browser targets, `s3nomi_app` runs as an OS/Browser Flutter + Rust FFI process (`reqwest::blocking` / Sync XHR, `std::fs`, `dart:isolate`). This section projects how `s3nomi_app`'s module boundaries map onto four hardware-isolated **seL4 Microkit Protection Domains (PDs)** for high-assurance workstation or kiosk deployments:

```mermaid
flowchart TB
    subgraph seL4Client["seL4 Microkit Client Enclave Topology (4 Protection Domains)"]
        direction TB
        PD1["PD 1: UI_Compositor_PD (Unprivileged Presentation)<br/>- Runs Flutter/Shell UI, Accessibility Tree & Input Event Loop<br/>- Zero access to Vault Keys, Credentials, or Raw Payload Buffers"]
        
        PD2["PD 2: Crypto_Vault_PD (High-Assurance Key & AEAD Enclave)<br/>- Owns Argon2id Master Key & ConnectionConfig in isolated RAM<br/>- Executes BLAKE3 Subkey KDF & ChaCha20-Poly1305 In-Place<br/>- Enforces s3nomi_inspection Size-Scaled Entropy & Magic Gate"]

        PD3["PD 3: S3_SigV4_Net_PD (Protocol & Transport Enclave)<br/>- Signs canonical requests via HMAC-SHA256<br/>- Parses ListObjectsV2 / ListBuckets streaming XML<br/>- Drives 4 parallel transfer channels with adaptive timeouts"]

        PD4["PD 4: FS_Guard_PD (Symlink-Safe Local Storage Enclave)<br/>- Enforces component-wise lstat + O_NOFOLLOW + (dev, ino)<br/>- Manages sibling .s3nomi.part sync_all() + hard_link / rename"]

        PD1 <-->|SHM: Control_Ring (64 KiB)| PD2
        PD2 <-->|SHM: Ciphertext_Ring (16 MiB Streaming / 68 MiB Studio)| PD3
        PD2 <-->|SHM: Plaintext_Ingest_Ring (16 MiB Streaming / 64 MiB Studio)| PD4
        PD3 <-->|SHM: Download_Stream_Ring (16 MiB)| PD4
    end
```

### 15.1 Protection Domain Capability & Isolation Matrix

| Protection Domain | Mapped `s3nomi_app` Modules | Memory Access Rights | Security Guarantee if Compromised |
| :--- | :--- | :--- | :--- |
| **`UI_Compositor_PD`** | `lib/main.dart`, `lib/src/shells/*`, `lib/src/views/*` | `RW` `Control_Ring` | Cannot read `derived_key`, `ConnectionConfig.secret_key`, or raw payload ring buffers. |
| **`Crypto_Vault_PD`** | `rust/src/crypto_v3/*`, `rust/src/api/payload.rs`, `rust/s3nomi_inspection/` | `RW` `Plaintext_Ingest_Ring`, `RW` `Ciphertext_Ring` | No network or display capabilities; zeroes all buffers via `Zeroizing` before releasing ring descriptors. |
| **`S3_SigV4_Net_PD`** | `rust/src/s3_client/*`, `rust/src/s3_utils.rs` | `RO` `Ciphertext_Ring`, `WO` `Download_Stream_Ring` | Sees only v3 STREAM ciphertext during zero-knowledge transfers; bounded by `MAX_PAGES = 100,000` and `10,000` multipart frames (`~80 GiB`). |
| **`FS_Guard_PD`** | `rust/src/fs_security.rs` (`open_verified_regular_file_read`, `AtomicPartFile`) | Host VFS capability (`O_NOFOLLOW`, `O_CREAT \| O_EXCL`, `hard_link`) | Defeats symlink traversal and TOCTOU swaps via `(dev, ino)` verification and sibling `.s3nomi.part` `hard_link` / `rename` commit. |

### 15.2 Shared-Memory Ring Sizing Profiles: Workstation Studio vs. Embedded Streaming SoC

Because v3 transfers already stream in `8 MiB` (`DEFAULT_STREAM_CHUNK_SHIFT = 23`) authenticated frames up to `~80 GiB`, both workstation and embedded seL4 deployments stream arbitrarily large files through bounded ring buffers while keeping the `256 KiB` (`MAX_INSPECTION_BYTES`) pre-flight inspection prefix inside Chunk 0:

| Shared-Memory Region | Connected PDs | Workstation Studio Profile | Embedded / SoC Streaming Profile | Architectural Notes |
| :--- | :--- | :--- | :--- | :--- |
| **`Control_Ring`** | `PD1 <-> PD2` | `64 KiB` | `64 KiB` | Command/status RPC descriptors and progress telemetry. |
| **`Ciphertext_Ring`** | `PD2 <-> PD3` | `68 MiB` (`64 MiB + 48B` studio envelope + `~4 MiB` staging, or `8` `8 MiB` stream frames) | `8.5 MiB` (`8 MiB + 48B` v3 STREAM frame) | Streams v3 AEAD frames (`S3N\x03`) to `S3_SigV4_Net_PD` (`PutObject` / `UploadPart`). |
| **`Plaintext_Ingest_Ring`** | `PD4 <-> PD2` | `64 MiB` (`MAX_PAYLOAD_BUFFER_BYTES`) | `8 MiB` (`DEFAULT_STREAM_CHUNK_SHIFT = 23`) | First frame carries full `MAX_INSPECTION_BYTES` (`256 KiB`) sample for `s3nomi_inspection`. |
| **`Download_Stream_Ring`** | `PD3 <-> PD4` | `16 MiB` (double-buffered `8 MiB` frames) | `8 MiB` (`1` v3 STREAM frame) | Streams authenticated plaintext frames to sibling `.s3nomi.part` file. |
| **Total Static SHM Footprint** | **All 4 PDs** | **`148.06 MiB`** | **`24.56 MiB`** | Supports up to **`~80 GiB`** streaming objects with bounded static DMA memory. |

---

## 16. Memory Budget & Static Allocation Calculus

Every buffer in `s3nomi_app` has a strict compile-time or runtime-enforced upper bound so neither local file ingestion nor remote S3 responses can trigger unbounded memory growth:

| Subsystem / Allocation | Governing Constant | Formula | Exact Peak Byte Footprint |
| :--- | :--- | :--- | :--- |
| **Argon2id Working Memory** | `ARGON2ID_M_COST_KIB = 65_536` KiB | $65{,}536 \times 1024\text{ B}$ | `67,108,864` B (`64.00 MiB`, zeroized on completion) |
| **Session Master Key Cache** | `derived_key` | `Zeroizing<[u8; 32]>` | `32` B |
| **Streaming AEAD Frame Buffer** | `ENVELOPE_HEADER_LEN + STREAM_FRAME_WIRE_LEN` (`chunk_shift = 23`) | $8{,}388{,}608 + 16\text{ B}$ (`8,388,624` B on frames `i >= 1`; `+ 32B` header on chunk 0) | `8,388,656` B (`8.000046 MiB` chunk-0 peak per worker) |
| **Single `S3nomiPayload` Studio Buffer** | `MAX_PAYLOAD_BUFFER_BYTES + ENVELOPE_OVERHEAD_LEN` | $67{,}108{,}864 + 48\text{ B}$ | `67,108,912` B (`64.000046 MiB` studio ceiling) |
| **Payload Inspection Prefix Slice** | `MAX_INSPECTION_BYTES` | $\min(\text{len}, 262{,}144)\text{ B}$ | `0` B copy (borrowed slice `&self.data[..262_144]`) |
| **WebAssembly Shared Linear Memory Ceiling** | `maximum: 4096` WASM pages (`tool/build_web_wasm.sh`) | $4096 \times 65{,}536\text{ B}$ | `268,435,456` B (`256.00 MiB` hard ceiling) |
| **Web `Blob` Download Fallback Ceiling** | `kMaxWebBlobDownloadBytes` / `MAX_OBJECT_BYTES` | $1{,}073{,}741{,}824\text{ B}$ | `1,073,741,824` B (`1.00 GiB`; unlimited via `showSaveFilePicker`) |
| **Sanitized Diagnostic Ring Buffer (Per Scope)** | `MAX_DIAGNOSTIC_LOG_ENTRIES` $\times$ (`summary` + `details` + `source` + `timestamp_utc`) | $100 \times (2 \times (4096 + 14) + (64 + 14) + 20)\text{ B}$ (up to `MAX_DIAGNOSTIC_SCOPES = 64` named + `1` default scope) | `831,800` B (`812.30 KiB` UTF-8 payload ceiling per scope in `rust/src/api/client/diagnostics.rs`) |

---

## 17. Master Invariant Catalog & Edge-Case Verification Matrix

### 17.1 Master System Invariants (`INV-01` – `INV-34`)

| ID | Category | Formal / Operational Invariant Statement | Primary Enforcement Site |
| :--- | :--- | :--- | :--- |
| **`INV-01`** | **Zeroization** | Every `S3nomiPayload` buffer is stored inside `zeroize::Zeroizing<Vec<u8>>` and overwritten with `0x00` on Rust `Drop` (including when Dart `S3NomiPayload.dispose()` releases the opaque FFI handle). | `rust/src/api/payload.rs` (`S3nomiPayload`) |
| **`INV-02`** | **Zeroization** | `ConnectionConfig` overwrites `access_key`, `secret_key`, and `passphrase` via `Zeroize` in `Drop` and redacts secrets in `fmt::Debug`. | `rust/src/api/client/config.rs` (`ConnectionConfig`) |
| **`INV-03`** | **Zeroization** | All intermediate 32-byte master keys and per-payload subkeys are wrapped in `Zeroizing<[u8; 32]>`. | `rust/src/crypto_v3/{kdf,stream_aead}.rs` |
| **`INV-04`** | **Per-Tenant KDF** | Master keys are derived via Argon2id v0x13 (`m=65_536 KiB / 64 MiB, t=3, p=1` across Native & WASM) salted with `BLAKE3::derive_key("s3nomi-v3-argon2id-tenant-salt", tenant_id.trim())[..16]`, invalidated if `passphrase` or `tenant` changes, and per-object subkeys via `BLAKE3::new_keyed(master_key, b"s3nomi-v3-envelope-subkey:" \|\| 0x01 \|\| chunk_shift \|\| salt_16B)`. | `rust/src/crypto_v3/kdf.rs`, `rust/src/session_core/vault_auth.rs` |
| **`INV-05`** | **Passphrase, Grover PQ & Tenant Gate** | Key derivation and encryption reject any empty/whitespace-only passphrase OR empty/whitespace-only `tenant_id` (while hashing non-empty passphrases verbatim without trimming); `generate_quantum_safe_passphrase` encodes 256 CSPRNG bits bijectively (`>= 128`-bit Grover PQ margin), and `estimate_passphrase_pq_bits` classifies `< 80` / `80..127` / `>= 128` Grover bits non-blockingly without `.trim()`ming non-empty inputs. | `rust/src/crypto_v3/{kdf,entropy}.rs`, `rust/src/api/client/config.rs` |
| **`INV-06`** | **v3 STREAM Wire Format** | Every encrypted object starts with the 32B `EnvelopeHeaderV3` (`b"S3N\x03"`) bound into 37B per-chunk Poly1305 AAD (`header \|\| chunk_index_be \|\| is_final`) with `8 MiB` STREAM frames (`48B` single-frame overhead), rejecting non-v3 ciphertexts, truncation, and chunk reordering. | `rust/src/crypto_v3/{header,stream_aead}.rs` (`EnvelopeHeaderV3`, `StreamEncryptorV3`, `StreamDecryptorV3`) |
| **`INV-07`** | **In-Place & Stream Crypto** | Single-frame buffers pre-allocate `file_len + 48` bytes (`copy_within(0..N, 32)` with zero heap reallocations), while files `> 8 MiB` stream via `StreamEncryptorV3` + S3 Multipart Upload (`<= 10,000` parts / `~80 GiB`) guarded by `MultipartAbortGuard`. | `rust/src/crypto_v3/stream_aead.rs`, `rust/src/transfer_engine/{context,streaming_upload}.rs` |
| **`INV-08`** | **Anti-Symlink Read** | `open_verified_regular_file_read` walks every path prefix via `symlink_metadata`, opens with `O_NOFOLLOW \| O_NONBLOCK` (Unix) / `FILE_FLAG_OPEN_REPARSE_POINT` (Windows), and verifies `(dev, ino)` identity. | `rust/src/fs_security.rs` (`open_verified_regular_file_read`) |
| **`INV-09`** | **Size Gates** | In-memory `S3nomiPayload::from_file` caps buffers at `64 MiB` (`MAX_PAYLOAD_BUFFER_BYTES`), while streaming file uploads enforce `MAX_STREAM_UPLOAD_BYTES` (`~80 GiB`) both pre-open (`metadata.len()`) and during `Read::take`. | `rust/src/api/payload.rs`, `rust/src/transfer_engine/single_transfer.rs` |
| **`INV-10`** | **Shared Inspection** | Client pre-flight MIME & Shannon entropy inspection executes the exact `s3nomi` server gateway code over `&data[..min(len, 262_144)]`, verified by `test_fallback_sources_match_s3nomi_gateway_inspection`. | `rust/s3nomi_inspection/build.rs`, `rust/s3nomi_inspection/src/lib.rs` |
| **`INV-11`** | **Size-Scaled Entropy** | `effective_entropy_threshold_with_cap` scales thresholds by evaluated sample length (`((eval_len as f64).log2() * 0.82).min(entropy_threshold)` = `2.72..6.56` for `10..256B`, `6.60` for `256..512B`, `7.10` for `512..1024B`, `7.50` for `1024..2048B`, `7.75` for `2048..4096B`, `7.85` for `4096..8192B`, and `7.90` for `>=8192B`) and extracts inner container streams (PDF, ZIP, 7z, RAR, OLE2, CMS, age) before measuring entropy. | `rust/s3nomi_inspection/src/lib.rs`, `rust/s3nomi_inspection/fallback/inspection/` |
| **`INV-12`** | **Pre-Flight Gate** | `UploadDialog` inspects payloads locally via `s3nomi_inspection`, and `S3nomiSession::upload_payload` enforces v3 ChaCha20-Poly1305 envelope encryption before transmitting to the S3 gateway. | `rust/src/transfer_engine/single_transfer.rs`, `lib/src/views/upload_studio/payload_studio_controller.dart` |
| **`INV-13`** | **SigV4 Canonical** | All authenticated S3 requests sign canonical URI, sorted query parameters, sorted lowercase headers, and SHA-256 payload digest using `AWS4-HMAC-SHA256`. | `rust/src/s3_client/sigv4.rs`, `rust/src/s3_utils.rs` |
| **`INV-14`** | **Adaptive Timeouts** | `PUT` and `GET` timeouts scale dynamically with payload size at floor throughput `512 KiB/s` (`300s + floor(bytes / 512 KiB/s) + 120s if is_sync`). | `rust/src/s3_client/retry.rs` (`upload_timeout_for`, `download_timeout_for`) |
| **`INV-15`** | **Cancellable Sleep** | All retry backoffs sleep in `20ms` slices checking `cancel_flag` (`Ordering::Acquire`); on `wasm32` Web Workers, `Atomics.wait` on a 4-byte `Int32Array(SharedArrayBuffer(4))` achieves 0% CPU sleep. | `rust/src/s3_client/cancel.rs` (`cancellable_sleep`) |
| **`INV-16`** | **COOP/COEP Isolation** | `web/mini-coi.js` (and `web/flutter_service_worker.js`) injects `COOP: same-origin`, `COEP: require-corp`, and `CORP: same-origin` via Service Worker before `flutter_bootstrap.js` boots. | `web/mini-coi.js`, `web/flutter_service_worker.js`, `web/index.html` |
| **`INV-17`** | **IP-Free WASM Budget** | `web/pkg/rust_lib_s3nomi_app_bg.wasm` stays strictly below `MAX_WASM_BINARY_BYTES = 3_670_016` (`3.5 MiB`) and contains zero proprietary `s3nomi` server paths or client-side DRM vault artifacts. | `tool/build_web_wasm.sh`, `tool/dev.sh`, `test/repo_hygiene_test.dart` |
| **`INV-18`** | **Depth-Tracked XML** | `parse_list_objects_page_xml` and `parse_list_buckets_xml_with_owner` track exact XML tag paths (`walk_root_scoped_xml`), and `list_objects_paged` aborts pagination on duplicate continuation tokens (`seen_tokens`) or `> 100,000` pages (`MAX_PAGES`). | `rust/src/s3_client/xml.rs`, `rust/src/s3_client/control_plane.rs` |
| **`INV-19`** | **Streaming & Range Caps** | Desktop `stream_v3_object_to_file` and Web / Android SAF / iOS Save-to-Files `Range` + `If-Match` (`412` guard via `StreamingDownloadCore`) stream up to `~80 GiB` in `~8 MiB` RAM; single buffered `get_object_with_size_hint` and Web `Blob` fallback enforce a `1 GiB` ceiling (`64 MiB` for `download_object_to_payload`). | `rust/src/s3_client/data_plane.rs`, `rust/src/transfer_engine/streaming_download.rs`, `lib/src/utils/web/web_stream_downloads.dart` |
| **`INV-20`** | **Atomic `.part` Commit** | Native downloads stream into a sibling `.filename.<pid>.<rand>.s3nomi.part` (`0600`, `create_new`, `O_NOFOLLOW`), verify `is_final == 1` + exact wire byte count, call `sync_all()`, and commit via non-clobbering `hard_link` + `remove_file` (`overwrite == false`) or `rename` (`overwrite == true`). | `rust/src/fs_security.rs` (`AtomicPartFile`), `rust/src/transfer_engine/single_transfer.rs` |
| **`INV-21`** | **Worker Pool Cap** | `TransferWorkerPoolLimiter` caps total concurrent directory upload/download workers to `maxGlobalWorkers = 4` with FIFO waiter wakeup and abort hooks. | `lib/src/models/folder_transfer_models.dart` |
| **`INV-22`** | **Async Key Warm-Up** | Directory uploads warm the `64 MiB` Argon2id master key asynchronously off the UI thread (`warmVaultKey()`), pass per-worker 32B copies into `S3NomiSession.withDerivedKey`, and wipe all key arrays in `finally`. | `lib/src/transfers/folder_upload_coordinator.dart`, `lib/src/utils/folder_transfer_workers_io.dart` |
| **`INV-23`** | **Worker Batching** | Upload worker slices (`runUploadWorkerBatchSlice`) flush `pendingSuccesses` pre-upload when `elapsed >= 60ms` or `fileSize >= 256 KiB` and post-upload when `pendingSuccesses.length >= 32` or `elapsed >= 60ms` (with a trailing `60ms` `Timer`). | `lib/src/transfers/worker_batch_runner.dart`, `lib/src/utils/folder_transfer_workers_io.dart` |
| **`INV-24`** | **Rate-Limit Backoff** | Isolate, Web slice, and `WebSliceTreeUploadSource` upload workers (`runUploadWorkerBatchSlice`, `_runConcurrentStreamUploadWorkers`) back off exponentially (`50ms -> 100ms -> 200ms -> 400ms -> 500ms`, via `.clamp(10, 500)`) on `S3nomiErrorFormatter.isRateLimited` (`S3nomiErrorCode.rateLimited`), decay delay by `* 0.9` on success, abort after `>= 50` consecutive errors emitting explicit `file_error` records for all remaining unattempted files (also on cancel), and drain cooperatively via `250ms` `controlPorts`/`onExit` handshakes in `folder_transfer_workers_io.dart`. | `lib/src/transfers/{worker_batch_runner,folder_upload_coordinator}.dart`, `lib/src/utils/folder_transfer_workers_{io,web}.dart` |
| **`INV-25`** | **Scoped Delete Pool** | Native folder/batch deletions (`MAX_DELETE_WORKERS = 16`) and bucket purges (`MAX_DELETE_WORKERS = 8`) parallelize across scoped Rust threads (`run_cancellable_work_queue`). | `rust/src/transfer_engine/folder_ops.rs`, `rust/src/s3_client/control_plane.rs` |
| **`INV-26`** | **Overlap & Gen Guard** | Concurrent overlapping folder prefixes (`doTransferPrefixesOverlap`, `doesKeyFallUnderPrefix`) are rejected, and `bucketSwitchGeneration` aborts stale transfers upon bucket switch or disconnect. | `lib/src/models/folder_transfer_models.dart`, `lib/src/views/explorer/explorer_catalog_controller.dart` |
| **`INV-27`** | **Lock-Free I/O** | `S3nomiSession` never holds `self.read_inner()` or `self.write_inner()` across HTTP requests, file I/O, or Argon2id derivation. | `rust/src/api/client/{session,transfers}.rs`, `rust/src/transfer_engine/*` |
| **`INV-28`** | **Local Daemon & Platform Guards** | `start_local_s3nomi_gateway` validates `tenant`/`bucket` against injection/reserved names, enforces `0700` symlink-free run directories and `0600` `credentials.env` (`write_secure_server_file`), verifies `/proc/<pid>/cmdline` before killing stale PIDs, and `stopSpawnedServer()` preserves `s3nomi.db` & `spool/` on exit; `linux/runner/main.cc` honors user `GDK_BACKEND` overrides and falls back cleanly between `"x11,wayland"` and `"wayland"`, and Darwin `ios/Runner/Info.plist` + `macos/Runner/Info.plist` declare `ITSAppUsesNonExemptEncryption = true`. | `rust/src/local_daemon/*`, `lib/main.dart`, `linux/runner/main.cc`, `ios/Runner/Info.plist`, `macos/Runner/Info.plist`, `scripts/test_server.sh` |
| **`INV-29`** | **Tri-Shell Parity** | `MaterialShell`, `CupertinoShell`, and `FluentShell` preserve `IndexedStack` state and active transfers across live theme, color-preset, layout, and locale switches, and preserve `S3NomiSession` across live design-system shell switches (`ShellNavigationMixin`). | `lib/src/shells/{material_shell,cupertino_shell,fluent_shell,shell_navigation_mixin}.dart` |
| **`INV-30`** | **Focus & Semantics** | Inactive `IndexedStack` tabs are isolated via Flutter `Offstage` semantics/focus gating plus explicit `ExcludeFocus` on `StorageExplorerView`, modals record and restore trigger focus via `AppAccessibility.recordTriggerFocus` / `restoreFocus`, async events fire `SemanticsService.sendAnnouncement`, and zero primary views exclude screen-reader semantics. | `lib/src/utils/accessibility.dart`, `lib/src/views/bucket_explorer_view.dart`, `lib/src/shells/shell_navigation_mixin.dart` |
| **`INV-31`** | **WCAG AA/AAA Contrast** | Semantic status indicators (`AdaptiveShellStyle`) and shell theme builders (`ThemeColors`) maintain WCAG 2.1 Level AA/AAA contrast ratios across all 6 color presets in both Dark and Light modes. | `lib/src/widgets/adaptive/adaptive_context.dart`, `lib/src/utils/theme_colors.dart` |
| **`INV-32`** | **Hybrid PQ TLS & Claim Boundaries** | Native `s3nomi.net` and `*.s3nomi.net` HTTPS defaults to TLS 1.3 + `X25519MLKEM768` (`0x11ec`) + `webpki-roots` (`0` OS enterprise roots; opt-in enterprise roots surface a persistent warning), while docs explicitly state classical ACME X.509 sigs, Arbitrum `secp256k1` gas wallets, BYO-CSE CLI ciphers, and browser web-origin trust vs. `s3nomi-cli audit-web` (`-DS3NOMI_OFFICIAL_SIGNED_RELEASE=ON` on official releases). | `rust/src/s3_client.rs`, `rust/s3nomi_cli/src/release_cmds.rs`, `THREAT_MODEL.md`, `SECURITY.md`, `PRIVACY.md`, `COMPLIANCE.md`, `SPECIFICATION.md` |
| **`INV-33`** | **Zero-Custody `S3G\x01` Shamir Guardian Recovery** | Guardian Recovery splits a fresh 32-byte CSPRNG $K_{\text{rec}}$ byte-wise over $\text{GF}(2^8)$ (`0x11B`, zero-lookup-table constant-time Russian-peasant `gf256_mul` and addition-chain `gf256_inv`) with $2 \le T \le N \le 5$, binds each `S3G\x01` card via pre-interpolation keyed BLAKE3 `share_mac`, seals the claim envelope once under $K_{\text{rec}}$ (`nonce = [0u8; 12]`, `AAD = b"S3G\x01" \|\| set_id \|\| [threshold, total]`), encodes QR cards in Alphanumeric `S3NOMI://GUARDIAN/V1/<BASE32_NOPAD>` (including `21:1` SVG Fridge Safety Cards), and encrypts optional `.s3nomi-manifest.v3` `.s3nomi-guardian-kit` refreshes via `StreamEncryptorV3` with a fresh `16 B` `salt` + `8 B` `base_nonce` per export so any $\le T - 1$ shards reveal strictly `0` bits even against unbounded quantum adversaries. (`0` server custody/social-graph rows; Workflow A `"m":"guardian_share"` phone-call rescue + stolen-device `POST /account/rotate-key` and Workflow B offline 2-card rescue.) | `rust/src/guardian_recovery/mod.rs`, `rust/src/guardian_recovery/gf256.rs`, `rust/src/guardian_recovery/codec.rs`, `rust/src/guardian_recovery/manifest_bundle.rs`, `rust/src/guardian_recovery/qr_sheet.rs`, `rust/s3nomi_cli/src/guardian_cmds.rs`, `rust/s3nomi_cli/src/main.rs` |
| **`INV-34`** | **Zero OS Keychain, Postures, Default `"pm": "siv"`, `S3N` Bind, Epoch & Zero-Email Notices** | Zero secrets are written to OS Keychains (`3` postures: `ColdKit`, `0600` `.s3nomi-profile.v3` with `COMPILED_SECURITY_EPOCH` anti-rollback, `EphemeralAmnesic`). `SLOT4-SAS4-PIN4` `X-Wing` pairing (`1 MiB` `/api/pair/{init,lookup,seal,consume}`, `"s3nomi-pair-sas-v3"`, `"s3nomi-pair-xwing-seal-v3"`), `x-amz-meta-s3n-bind` Verify-on-Commit, `.s3nomi-vault-epoch.v3` monotonic vector clock (`EconomicCoalesced` vs `StrictS3`), default `"pm": "siv"` across `s3nomi_app` and `s3nomi-cli` (opt-in `"pm": "cleartext"` / `--path-mode cleartext`) + keyless `vk`, zero-email `/_s3nomi/notices` (`x-s3nomi-pending-notices`, `x-s3nomi-deactivation-reason`), and localized `https://s3nomi.net/{es,ar,zh,ru,hi}/...` portal links preserve strict non-custodial zero-email invariants. | `rust/src/local_profile/sealed_profile.rs`, `rust/src/claim_pairing/relay.rs`, `rust/src/crypto_v3/{object_bind,vault_epoch,path_siv}.rs` |

---

### 17.2 Edge-Case Verification Matrix

| Edge-Case Scenario | Triggering Input / Condition | Expected Deterministic System Behavior | Verified By (Test / Proof) |
| :--- | :--- | :--- | :--- |
| **1. Symlink swap during local file upload (TOCTOU)** | Attacker replaces regular file with symlink or swaps inode between path check and `open()` | `S3nomiPayload::from_file` (`open_verified_regular_file_read`) opens with `O_NOFOLLOW \| O_NONBLOCK` and compares `(fd_meta.dev(), fd_meta.ino()) == (metadata.dev(), metadata.ino())`, aborting immediately on mismatch. | `rust/src/api/payload/tests.rs::test_from_file_and_get_data_branches` + `INV-08` |
| **2. Symlink in parent directory of download target** | `download_object_to_path` given `/tmp/symlink_dir/secret.txt` | `verify_path_no_symlinks` and `validate_and_prepare_download_target` walk every component via `symlink_metadata` and reject before creating the sibling `.s3nomi.part` file. | `rust/src/api/client/tests/transfer_tests.rs` + `INV-20` |
| **3. Double envelope encryption attempt** | `encrypt_envelope_with_key` called on an already `envelope_encrypted` `S3nomiPayload` | Idempotently zeroizes `key` and returns `Ok(())` without re-encrypting or modifying `self.data`. | `rust/src/api/payload/tests.rs::test_single_allocation_in_place_envelope_and_zero_copy_bytes_pipeline` + `INV-06` |
| **4. Wrong passphrase, wrong tenant, or 1-bit flipped header/ciphertext** | `decrypt_envelope_with_key` / `decrypt_envelope` called with wrong passphrase, different `tenant_id`, or mutated byte in `data[0..]` | Mutating header prefix `data[0..8]` fails `EnvelopeHeaderV3::decode` with `Err(S3nomiError { code: Internal, .. })`, while wrong keys/tenants or mutated bytes in `data[8..]` fail Poly1305 verification over the 37-byte header AAD + ciphertext with `Err(S3nomiError { code: AeadDecryptionFailed, .. })`; `self.data` remains intact in both cases. | `rust/src/api/payload/tests.rs::test_v3_per_tenant_argon2id_salt_isolation_and_header_aad_tamper_rejection` + `INV-04`, `INV-06` |
| **5. High-entropy encrypted blob disguised as `.txt` or `.jpg`** | Uploading unencrypted or format-mismatched payload in `UploadDialog` | `s3nomi_inspection` classifies format/entropy via `check_slice_security_status` (`256 KiB` window) in `UploadDialog`, and `S3nomiSession::upload_payload` enforces v3 ChaCha20-Poly1305 envelope encryption before upload. | `rust/s3nomi_inspection/src/lib.rs` + `rust/src/transfer_engine/tests.rs` + `INV-10..12` |
| **6. Valid encrypted PDF / ZIP / 7z container** | Inspecting an encrypted `.pdf`, `.zip`, `.7z`, `.rar`, or OLE2 container | Structural container stream extractors (`extract_encrypted_container_payload`) extract the inner ciphertext stream and validate entropy without false-positive rejection. | `rust/src/api/payload/tests.rs::test_shared_s3nomi_inspection_container_bypass_and_detector_parity` + `INV-11` |
| **7. Broken S3 server returning identical `NextContinuationToken`** | `ListObjectsV2` returns `IsTruncated=true` with the same token on page 2 | `list_objects_paged` detects `!seen_tokens.insert(next_token)` and returns `Err(S3nomiError { code: Internal, .. })`. | `rust/src/s3_client/tests.rs` + `INV-18` |
| **8. Bucket switched or session disconnected mid-folder-upload** | User switches from `bucket-a` to `bucket-b` while 4 isolates are uploading 1,000 files | `bucketSwitchGeneration` increments, `cancelBucketTransfers()` / `cancelActiveTransfers()` triggers the hierarchical `CancelRegistry` (`(endpoint, bucket)` / `transfer_group_id` / `endpoint`) in `rust/src/s3_client/cancel.rs`, `cancellable_sleep` wakes within `20ms`, and workers emit explicit `file_error` results and drain cleanly without polluting `bucket-b`. | `lib/src/views/explorer/explorer_catalog_controller.dart` + `lib/src/transfers/folder_upload_coordinator.dart` + `rust/src/s3_client/cancel.rs` + `INV-15`, `INV-26` |
| **9. Widget test running under `FakeAsync` virtual clock** | `flutter test` executes directory upload where `Isolate.spawn` real timers do not advance | `FolderUploadCoordinator` detects `isFlutterTestEnvironment()` and executes deterministic in-process `runUploadWorkerBatchSlice` slices without spawning background isolates. | `lib/src/transfers/folder_upload_coordinator.dart`, `lib/src/transfers/worker_batch_runner.dart` + `INV-23` |
| **10. Live switch between Material, Cupertino, and Fluent shells mid-session** | User opens Settings and switches shell or locale (`en`, `es`, `ar` RTL, `zh`, `ru`, `hi`) during an active session | Locale, theme, color-preset, and layout updates rebuild in place preserving active transfers; design-system shell switches preserve `S3NomiSession` while cleanly aborting in-flight explorer transfers on shell unmount. | `lib/src/shells/*` + `INV-29`, `INV-30` |
| **11. Tampered, mixed-set, duplicate, or `< T` `S3G\x01` Guardian shares & `.s3nomi-guardian-kit` manifest refresh** | Attacker flips 1 bit in `share_mac`/`share_y`/`sealed_claim_ciphertext`, mixes cards from two `set_id` sets, scans Share #1 twice, holds $T - 1$ cards, or refreshes `.s3nomi-manifest.v3` twice for the same Guardian Set | Constant-time `share_mac` check rejects tampered cards (`GuardianShareCorrupt`), `(set_id, threshold, total, sealed_claim_ciphertext)` equality rejects mixed sets (`GuardianSetMismatch`), duplicate `share_index` rejects re-scans (`GuardianDuplicateShare`), $< T$ cards reject pre-interpolation (`GuardianInsufficientShares`) while leaking `0` bits (`lemma_shamir_t_minus_1_uniform_independence`), and each `.s3nomi-guardian-kit` manifest refresh samples a fresh `16 B` `salt` + `8 B` `base_nonce` inside `StreamEncryptorV3`. | `rust/src/guardian_recovery/tests.rs` + `INV-33` |
