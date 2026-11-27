# S3nomi App — Complete System, Protocol & Formal Verification Specification

> **Document Version:** `1.0.0+1` (Comprehensive Architectural, Cryptographic, UI & Formal Verification Reference)  
> **Target Application:** `s3nomi_app` (`lib/` Flutter 3.47+ / Dart `^3.13.0`) + `rust_lib_s3nomi_app` (`v0.1.0`, Rust 2021) + `s3nomi_inspection` (`v0.1.0`, Rust 2024)  
> **Bridge & Concurrency Runtime:** `flutter_rust_bridge` (`v2.13.0`), Native Multi-Isolate Pool (`dart:isolate`) & Cross-Origin Isolated WASM Web Worker Pool (`mini-coi.js` + `Atomics.wait`)  
> **Cryptographic & Inspection Suite:** `argon2` (`0.6.0`, Argon2id v0x13), `blake3` (`1.8.7` Keyed PRF/MAC), `chacha20poly1305` (`0.10.1` IETF AEAD), `hmac`/`sha2` (`0.12.1`/`0.10.9` AWS SigV4), `zeroize` (`1.9.1`), `obfstr` (`0.4.6`)  
> **DRM & Rasterization Engine:** `skrifa` (`0.40.0`) + `ab_glyph_rasterizer` (`0.1.10`) + Compile-Time 4-Share XOR Split-Key Vault + LSB Blue-Channel Forensic Watermark (`S3WM`)  
> **Design Systems & Accessibility:** Material 3 (`MaterialShell`), Apple Human Interface Guidelines (`CupertinoShell`), Windows Fluent Design (`FluentShell`), WCAG 2.1 AAA Contrast Palettes, Bilingual Localization (`en`, `es`)

---

## Table of Contents

- **Part I: System Architecture & Core Client Engine**
  - [1. Executive Summary & Architectural Philosophy](#1-executive-summary--architectural-philosophy)
  - [2. Multi-Shell Presentation Layer, Navigation State Machine & Accessibility](#2-multi-shell-presentation-layer-navigation-state-machine--accessibility)
  - [3. FFI Bridge (`flutter_rust_bridge`) & Client Session State Machine](#3-ffi-bridge-flutter_rust_bridge--client-session-state-machine)
  - [4. Zero-Knowledge Client Cryptographic Vault & Shared Payload Inspection](#4-zero-knowledge-client-cryptographic-vault--shared-payload-inspection)
  - [5. Pure-Rust S3 SigV4 Transport, WASM XHR Engine & XML Parsers](#5-pure-rust-s3-sigv4-transport-wasm-xhr-engine--xml-parsers)
  - [6. Parallel Transfer Orchestration, Isolate Pool & Rate-Limit Backoff](#6-parallel-transfer-orchestration-isolate-pool--rate-limit-backoff)
  - [7. Anti-Exfiltration DRM Vault, Skrifa Rasterizer & Steganographic Watermarking](#7-anti-exfiltration-drm-vault-skrifa-rasterizer--steganographic-watermarking)
  - [8. Master Constants, Thresholds & Configuration Parameters](#8-master-constants-thresholds--configuration-parameters)
  - [9. Error Taxonomy, Wire Formats & Cross-Boundary Contracts](#9-error-taxonomy-wire-formats--cross-boundary-contracts)
- **Part II: Complete Dependency Inventory & Crate/Package Reference**
  - [10. Rust Dependency Architecture (`Cargo.toml` & `Cargo.lock`)](#10-rust-dependency-architecture-cargotoml--cargolock)
  - [11. Flutter & Dart Dependency Architecture (`pubspec.yaml` & `pubspec.lock`)](#11-flutter--dart-dependency-architecture-pubspecyaml--pubspeclock)
- **Part III: Macro-Free Wire & Binary Codec Specifications**
  - [12. Macro-Free Binary & Wire Codecs](#12-macro-free-binary--wire-codecs)
- **Part IV: Reference Formal Verification Model (Verus)**
  - [13. Verification Boundary & Trusted Computing Base (TCB)](#13-verification-boundary--trusted-computing-base-tcb)
  - [14. Bidirectional Wire Frame Specifications in Verus](#14-bidirectional-wire-frame-specifications-in-verus)
  - [15. Functional Correctness Proofs with Verus](#15-functional-correctness-proofs-with-verus)
- **Part V: Target seL4 Client Enclave Projection & Master Invariant Matrix**
  - [16. Target seL4 Microkit Client Enclave Projection](#16-target-sel4-microkit-client-enclave-projection)
  - [17. Memory Budget & Static Allocation Calculus](#17-memory-budget--static-allocation-calculus)
  - [18. Master Invariant Catalog & Edge-Case Verification Matrix](#18-master-invariant-catalog--edge-case-verification-matrix)

---

# Part I: System Architecture & Core Client Engine

## 1. Executive Summary & Architectural Philosophy

**S3nomi App** (`s3nomi_app`) is the zero-knowledge cross-platform client, cryptographic payload studio, parallel S3 transfer orchestrator, durability telemetry inspector, and anti-exfiltration DRM source viewport for the **S3nomi** decentralized Autonomi storage gateway.

The application is engineered around a strict **Dual-Language Separation of Concerns**:
1. **Presentation, Adaptive Shells, Accessibility & Isolate Coordination (`lib/` — Dart / Flutter):**
   Renders native-grade interfaces across three runtime-selectable design systems (**Material 3**, **Apple Cupertino**, and **Microsoft Fluent UI**), manages focus restoration and screen-reader semantics, coordinates multi-isolate (`dart:isolate`) and Web Worker directory transfers, and displays pre-rasterized RGBA8888 frames. Plaintext cryptographic keys and DRM-protected source texts never reside as inspectable Dart strings in the widget tree.
2. **Cryptographic Vault, Shared Inspection, S3 SigV4 Transport & DRM Pixel Engine (`rust/` — Rust 2021 / 2024):**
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
|  | ShellNavigationMixin (IndexedStack: Connection | Explorer | DRM Vault | Durability + Sheet) |  |
|  +---------------+-------------------------------+-------------------------------+-------------+  |
|                  |                               |                               |                |
|  +---------------v---------------+ +-------------v---------------+ +-------------v-------------+  |
|  | ExplorerTransferController    | | UploadDialog (PayloadStudio)| | SecureCodeView (4x Split) |  |
|  | + TransferWorkerPoolLimiter(4)| | Pre-Flight Entropy/MIME GUI | | RawImage + ExcludeSemantics|  |
|  +---------------+---------------+ +-------------+---------------+ +-------------+-------------+  |
+------------------|-------------------------------|-------------------------------|----------------+
                   |                               |                               |
                   v (flutter_rust_bridge v2.13.0 Opaque Handles, Structured S3nomiError & Zero-Copy)
+---------------------------------------------------------------------------------------------------+
|  RUST CORE ENGINE (rust_lib_s3nomi_app v0.1.0 + s3nomi_inspection v0.1.0)                         |
|  +-------------------------------+ +-----------------------------+ +---------------------------+  |
|  | S3nomiSession (Opaque Handle) | | crypto_v3/ + S3nomiPayload  | | DRM Anti-Exfiltration     |  |
|  | - session_core/ Sub-Stores    | | - Zeroizing<Vec<u8>>        | | - 4-Share XOR Split Keys  |  |
|  | - local_daemon/ Child Manager | | - Argon2id (64MiB) + BLAKE3 | | - ChaCha20-Poly1305 Vault |  |
|  | - transfer_engine/ Pipelines  | | - ChaCha20-Poly1305 v3 AEAD | | - Skrifa/ab_glyph RGBA    |  |
|  | - Durability & Metrics Parser | | - 8 MiB STREAM + Multipart  | | - Blue-LSB S3WM Watermark |  |
|  +---------------+---------------+ +-------------+---------------+ +---------------------------+  |
|                  |                               |                                                |
|  +---------------v---------------+ +-------------v---------------------------------------------+  |
|  | S3HttpClient (s3_client/*)    | | s3nomi_inspection (Shared with s3nomi Server Gateway)     |  |
|  | - Native: reqwest::blocking   | | - 60+ Magic Signatures & Deep Structural Parsers          |  |
|  | - WASM: Sync XMLHttpRequest   | | - Size-Scaled Adaptive Entropy Cap (256 KiB Window)       |  |
|  | - Multipart + Range/If-Match  | | - PDF/7z/RAR/OLE2/ZIP/CMS/age Stream Extractors           |  |
|  +-------------------------------+ +-----------------------------------------------------------+  |
+---------------------------------------------------------------------------------------------------+
```

### 1.1 Five Foundational Engineering Pillars

1. **Zero-Knowledge v3 Per-Tenant KDF & Chunked 8 MiB STREAM AEAD (`rust/src/crypto_v3/`, `rust/src/api/payload.rs`):**
   In-memory payloads live inside opaque `S3nomiPayload` handles backed by `zeroize::Zeroizing<Vec<u8>>` (capped at `64 MiB`), while local and browser file transfers stream in bounded `8 MiB` frames up to `~80 GiB`. Passphrases derive a 256-bit Master Key via **Argon2id v0x13** (`m_cost = 65_536 KiB` / `64 MiB`, `t_cost = 3`, `p_cost = 1` identically on Native and WASM) salted with a deterministic 16-byte per-tenant BLAKE3 salt (`blake3::derive_key("s3nomi-v3-argon2id-tenant-salt", tenant_id.trim())[..16]`; blank/whitespace `tenant_id` strictly rejected), which in turn derives a unique 256-bit per-object subkey via **BLAKE3 keyed PRF** (`b"s3nomi-v3-envelope-subkey:" || kdf_profile(0x01) || chunk_shift || salt_16B`). Encryption uses IETF **ChaCha20-Poly1305** with a 32-byte v3 header (`b"S3N\x03" || kdf_profile || chunk_shift || reserved[2] || salt[16] || base_nonce[8]`) bound into Poly1305 AAD alongside `(chunk_index, is_final)`, adding `48` bytes for single-frame payloads and preventing truncation, chunk reordering, and cross-tenant rainbow tables.
2. **Compile-Time Server-Identical Payload Inspection (`rust/s3nomi_inspection/`):**
   Rather than re-implementing MIME or Shannon entropy heuristics on the client, `rust/s3nomi_inspection/build.rs` directly compiles `s3nomi/src/gateway/inspection.rs` and `s3nomi/patches/mimetype/src` when present alongside the repository, or falls back to a byte-identical snapshot verified by `test_fallback_sources_match_s3nomi_gateway_inspection`. Every pre-flight check in the Payload Studio matches the S3nomi gateway's admission control down to the last floating-point bit.
3. **Anti-Exfiltration DRM Pixel Viewport & Steganographic Attribution (`rust/src/drm/`, `rust/build.rs`):**
   Embedded S3nomi source files are encrypted at compile time into `$OUT_DIR/vault_ciphertexts.bin` (`include_bytes!`) with per-file **ChaCha20-Poly1305** keys derived from a 256-bit master key split across four deterministic keyed-BLAKE3 XOR shares (`share_1 ^ share_2 ^ share_3 ^ share_4`) inside `#[inline(never)]` functions guarded by `std::hint::black_box`. At runtime, after passing anti-debug/anti-preload checks (`LD_PRELOAD`, `DYLD_INSERT_LIBRARIES`, `/proc/self/status` `TracerPid`), Rust decrypts only the requested line window, tokenizes syntax in zero-allocation passes, rasterizes glyphs via `skrifa` + `ab_glyph_rasterizer` into an RGBA8888 buffer, and embeds a keyed-BLAKE3 signed forensic watermark (`S3WM`) across the blue-channel LSBs before handing raw pixels to Flutter's `RawImage` wrapped in `ExcludeSemantics(excluding: true)`.
4. **Dual-Target Pure-Rust SigV4 Transport (`rust/src/s3_client/`, `rust/src/s3_utils.rs`):**
   A single pure-Rust AWS Signature Version 4 (`AWS4-HMAC-SHA256`) state machine drives both native OS builds (via `reqwest::blocking::Client` with connection pooling and adaptive throughput timeouts) and WebAssembly builds (via synchronous `XMLHttpRequest` inside Web Workers or the main `Window`, paired with `web/mini-coi.js` Cross-Origin-Isolation and zero-CPU `Atomics.wait` cancellable backoff).
5. **Adaptive Tri-Shell UI & Multi-Isolate Transfer Engine (`lib/src/`):**
   The user can switch instantaneously at runtime between Light/Dark/System theme modes, 6 WCAG-verified color presets (`AdaptiveShellStyle`, `ThemeColors`, `DrmCodePalette`), responsive layout modes, and English/Spanish locales (`en`, `es`) without losing active transfer state or viewport scroll offsets (`IndexedStack`), and can switch between **Material 3**, **Cupertino**, and **Fluent** shells (using decoupled `package:material_ui` and `package:cupertino_ui` packages) while preserving `S3NomiSession` and DRM session state (`DrmSessionViewState`) and cleanly aborting in-flight explorer transfers on shell unmount. Directory uploads and downloads are coordinated by `lib/src/transfers/` and bounded by a global 4-slot semaphore (`TransferWorkerPoolLimiter`) dispatching work across native `Isolate.spawn` workers (with pre-derived 32-byte master keys so Argon2id runs only once per folder) or asynchronous Web Worker / `Blob.slice` streams, with automatic `SlowDown`/`503`/`429` exponential rate-limit backoff.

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
        DrmView["SecureCodeView<br/>1..4 Split Panes + Zoom 7..28px + RawImage"]
        DurabilityView["DurabilityInspectorView<br/>Spooled vs Committed + Prometheus Telemetry"]
        
        WorkerPool["FolderTransferWorkers<br/>TransferWorkerPoolLimiter (maxGlobalWorkers = 4)<br/>Native Isolates (dart:isolate) / Web Slices"]

        Main --> Shells --> NavMixin
        NavMixin --> ConnView
        NavMixin --> ExplorerView
        NavMixin --> DrmView
        NavMixin --> DurabilityView
        ExplorerView --> UploadStudio
        ExplorerView --> WorkerPool
    end

    subgraph FRB["flutter_rust_bridge v2.13.0 Boundary"]
        ClientApi["api::client::{S3nomiSession, GatewayListSource} (Opaque)"]
        PayloadApi["api::payload::S3nomiPayload (Opaque)"]
        DrmApi["api::drm::render_drm_viewport_from_{vault,payload,s3_object_in_bucket}"]
    end

    subgraph RustCore["Rust Native / WASM Core (rust_lib_s3nomi_app)"]
        direction TB
        SessionState["session_core::{VaultAuthState, BucketCatalogStore, QuotaTracker, UiPreferences}<br/>transfer_engine/* + errors::S3nomiError"]
        LocalSrv["local_daemon/* + api/client/local_server.rs<br/>Spawns onboard --db + s3nomi --devnet"]
        CryptoEngine["crypto_v3/* + fs_security.rs + api/payload.rs<br/>Argon2id (64 MiB, t=3, Tenant Salt) + BLAKE3 Subkey<br/>ChaCha20-Poly1305 v3 (32B Header + 8 MiB STREAM)<br/>O_NOFOLLOW + (dev, ino) + AtomicPartFile"]
        InspectionCrate["s3nomi_inspection v0.1.0<br/>60+ Magic Signatures + Structural Parsers<br/>Size-Scaled Adaptive Entropy Cap (256 KiB Window)"]
        DrmEngine["drm::{vault, syntax, rasterizer, watermark}<br/>4-Share XOR Key + ChaCha20-Poly1305 Vault<br/>Anti-Debug (LD_PRELOAD / TracerPid)<br/>Skrifa + ab_glyph_rasterizer + S3WM Blue-LSB"]
        S3Transport["s3_client/* + s3_utils.rs<br/>AWS4-HMAC-SHA256 Signing (S3HttpClient)<br/>Multipart Upload + HTTP Range/If-Match Streaming<br/>Depth-Tracked quick-xml + /_s3nomi/manifest"]
    end

    subgraph Gateway["S3nomi Gateway & Autonomi Network"]
        S3Server["S3nomi Daemon (HTTP S3 + /metrics + /_s3nomi/manifest)"]
    end

    ConnView --> ClientApi
    ExplorerView --> ClientApi
    WorkerPool --> ClientApi
    UploadStudio --> PayloadApi
    DrmView --> DrmApi
    DurabilityView --> ClientApi

    ClientApi --> SessionState
    ClientApi --> LocalSrv
    ClientApi --> S3Transport
    PayloadApi --> CryptoEngine
    CryptoEngine --> InspectionCrate
    DrmApi --> DrmEngine
    DrmApi --> CryptoEngine
    S3Transport --> S3Server
    LocalSrv -.->|spawns & monitors| S3Server
```

---

### 1.3 End-to-End Request & Data Lifecycles

#### 1.3.1 Lifecycle A: Zero-Knowledge Payload Studio Inspection, Envelope Encryption & S3 Upload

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

#### 1.3.2 Lifecycle B: Anti-Exfiltration DRM Vault Decryption, Rasterization & Forensic Watermarking

```mermaid
sequenceDiagram
    autonumber
    actor User
    participant View as SecureCodeView (Flutter)
    participant API as api::drm (Rust FFI)
    participant Vault as drm::vault (Rust)
    participant Syntax as drm::syntax (Rust)
    participant Raster as drm::rasterizer (Rust)
    participant WM as drm::watermark (Rust)

    User->>View: Open Vault File / Scroll / Split Pane / Zoom (7.0..28.0px)
    View->>API: render_drm_viewport_from_vault(file_path, tenant_id, line_offset, width, height, font_size, preset, is_dark)
    API->>Vault: decrypt_vault_file(file_path)
    Vault->>Vault: verify_runtime_integrity() -> Check obfstr!("LD_PRELOAD" / "DYLD_INSERT_LIBRARIES"), /proc/self/status TracerPid == 0
    Vault->>Vault: Reconstruct master_key = vault_key_share_1() ^ .. ^ vault_key_share_4()
    Vault->>Vault: Derive file_key = BLAKE3_keyed(master_key, "s3nomi-drm-vault-aead-v2:" || nonce || path)
    Vault->>Vault: ChaCha20Poly1305::decrypt(nonce, AAD=path, ciphertext) -> Zeroizing<String>
    API->>Raster: DrmRasterizer::render_viewport(code, tenant_id, timestamp, line_offset, width, height, font_size, &palette)
    Raster->>Syntax: advance_block_comment_state(lines[0..line_offset])
    loop Each visible line in viewport
        Raster->>Syntax: tokenize_line_with_state(line, &mut in_block_comment)
        Syntax-->>Raster: Vec<SyntaxSpan<'a>> + DrmCodePalette (WCAG AAA RGB colors)
    end
    Raster->>Raster: Lookup/populate FontSizeGlyphTable (keyed by font_size.to_bits(), ascii: Box<[CachedGlyph; 128]> + non_ascii: RwLock<HashMap>)
    Raster->>Raster: Alpha-blend gutter + line numbers + syntax tokens + badge into RGBA8888 buffer
    Raster->>WM: apply_forensic_watermark(&mut pixels, width, height, tenant_id, timestamp)
    WM->>WM: Reconstruct wm_key = watermark_key_share_1() ^ .. ^ watermark_key_share_4()
    WM->>WM: Build S3WM frame + 8B keyed BLAKE3 MAC; scatter bits across Blue LSBs at stride
    Raster-->>API: DrmRasterOutput { pixels, width, height, total_lines, visible_lines, line_height, line_offset, watermark_embedded }
    API-->>View: DrmViewportFrame { pixels: Uint8List, width, height, total_lines, visible_lines, line_height, line_offset, tenant_id, timestamp, watermark_detected }
    View->>View: ui.decodeImageFromPixels(pixels, PixelFormat.rgba8888) -> RawImage inside ExcludeSemantics
```

---

## 2. Multi-Shell Presentation Layer, Navigation State Machine & Accessibility

### 2.1 Application Bootstrap & Root State (`lib/main.dart`)

The application entry point `main()` in `lib/main.dart` performs deterministic initialization steps before mounting the widget tree:

1. **Flutter Engine Binding & Sanitized Error Guards:** Calls `WidgetsFlutterBinding.ensureInitialized()`, installs `AppDiagnosticLogger.instance.installGlobalErrorHandlers()`, and assigns `ErrorWidget.builder = buildSanitizedErrorFallbackWidget` (rendering a secret-redacted, high-contrast fallback banner with localized semantic error labels). Production `lib/main.dart` ships zero `dart:developer` driver extensions or in-memory test hooks; end-to-end visual walkthroughs reside exclusively under `integration_test/`.
2. **Web Concurrency & FFI / WASM Bootstrap:** Caps `TransferWorkerPoolLimiter.maxGlobalWorkers` on Web (`getEffectiveWebTransferWorkers()`), calls `await RustLib.init()` (loading either the native library `librust_lib_s3nomi_app.{so,dylib,dll}` or the `256 MiB` shared-memory WebAssembly module `rust_lib_s3nomi_app_bg.wasm`), flushes pre-init diagnostics (`flushPreInitToRust`), and initializes mobile Downloads bridges (`AndroidSafBridge.initAndroidDownloadsDirBridge`, `AppleStorageBridge.initAppleDownloadsDirBridge`).
3. **Session & Persistence Restoration (`stopSpawnedServer` Exit Contract):** Instantiates `S3NomiSession(config: ConnectionConfig.defaultConfig())`, restores persisted UI preferences and opt-in OS Keychain credentials via `AppPersistenceService.instance.restoreIntoSession(session)`, and registers both `registerProcessSignalHandlers` and `AppLifecycleListener(onExitRequested: ...)` calling `session.stopSpawnedServer()` — gracefully terminating any app-spawned `s3nomi` daemon while **preserving** `s3nomi.db` and `spool/` across restarts.
4. **Root Stateful Widget (`S3nomiApp` / `_S3nomiAppState`):** Manages reactive presentation state synchronized with the Rust `S3NomiSession`:
   - `activeDesignSystem(osName: defaultTargetPlatform.name)`: `AppDesignSystem` (`auto`, `material`, `cupertino`, `fluent`), resolving `auto` (on both Native and Web via browser host-OS `defaultTargetPlatform.name`) to `cupertino` on iOS/macOS, `fluent` on Windows, and `material` on Linux/Android/BSD.
   - `getThemeMode()`: `AppThemeMode` (`system`, `light`, `dark`).
   - `getColorPreset()`: `AppColorPreset` (`oceanBlue`, `forestEmerald`, `nordicSlate`, `sunsetAmber`, `royalPurple`, `highContrastMono`).
   - `locale`: `Locale?` (`en` English and `es` Spanish supported via `AppLocalizations.supportedLocales`).

### 2.2 Tri-Design-System Adaptive Shells

`S3nomiApp.build` dispatches to one of three top-level shell widgets based on `activeDesign`:

| Design System Enum | Shell Widget (`lib/src/shells/`) | Root App Container | Responsive Navigation Topology (`resolveScreenLayout` at `>= 800 dp`) | Typography & Surface Idioms |
| :--- | :--- | :--- | :--- | :--- |
| `AppDesignSystem.material` | `MaterialShell` (`material_shell.dart`) | `MaterialApp` (`package:material_ui`, Material 3, `ColorScheme.fromSeed` driven by `AppColorPreset`) | Desktop/Tablet (`>= 800 dp`): `NavigationRail`. Compact (`< 800 dp`): `NavigationBar`. | Material 3 Expressive pills, `monospace`, `FilledButton`, `Dialog` / `ModalBottomSheet`. |
| `AppDesignSystem.cupertino` | `CupertinoShell` (`cupertino_shell.dart`) | `CupertinoApp` (`package:cupertino_ui`) wrapped with `AppLocalizations` & `ScaffoldMessenger` | Desktop/Tablet (`>= 800 dp`): macOS-style sidebar. Compact (`< 800 dp`): `CupertinoTabBar`. | `.SF Pro Text` / `Menlo` (`AdaptiveShellStyle`), `ShellCupertinoNavigationBar`, `CupertinoAlertDialog`, `CupertinoActionSheet`. |
| `AppDesignSystem.fluent` | `FluentShell` (`fluent_shell.dart`) | `fluent.FluentApp` (`FluentThemeData`, `AccentColor.swatch` driven by `AppColorPreset`) | `fluent.NavigationView` with `PaneDisplayMode.expanded` (`>= 800 dp`) or `PaneDisplayMode.top` (`< 800 dp`). | `Segoe UI` / `Cascadia Code` (`AdaptiveShellStyle`), `fluent.ContentDialog`, `fluent.ComboBox`, `fluent.FilledButton`. |

### 2.3 Navigation State Machine & `ShellNavigationMixin` (`lib/src/shells/shell_navigation_mixin.dart`)

All three shells mix in `ShellNavigationMixin<T extends StatefulWidget>`, which enforces a unified navigation state machine backed by an `IndexedStack` (`buildShellIndexedStack`) so that switching tabs (as well as live theme, color-preset, layout, and locale changes) preserves active transfer worker pools in `BucketExplorerView` and `DurabilityInspectorView` state, while switching top-level design-system shells preserves:
- The active `S3NomiSession` (`shellSession`), and
- Multi-pane split ratios, scroll line offsets, and font zoom in `SecureCodeView` (persisted per session via `DrmSessionViewState` in `lib/src/views/secure_code/drm_pane_controller.dart`), while cleanly aborting in-flight explorer transfers on shell unmount.

```mermaid
stateDiagram-v2
    [*] --> Tab0_Connection: App Launch (currentIndex == 0)

    state "Index 0: ConnectionView" as Tab0_Connection
    state "Index 1: BucketExplorerView" as Tab1_Explorer
    state "Index 2: SecureCodeView (DRM Vault)" as Tab2_DRM
    state "Index 3: DurabilityInspectorView" as Tab3_Durability
    state "Settings Sheet / Dialog (showAdaptiveSettingsSheet)" as Modal_Settings

    Tab0_Connection --> Tab1_Explorer: onConnected()<br/>Increments connectionRevision, currentIndex = 1
    Tab0_Connection --> Tab2_DRM: onShellNavigationSelect(2)<br/>(Inspects compile-time DRM source vault)

    Tab1_Explorer --> Tab2_DRM: onOpenCodeVault(filePath, title, bucket)<br/>Sets drmFilePath, currentIndex = 2
    Tab2_DRM --> Tab1_Explorer: onBack()<br/>Clears drmFilePath, currentIndex = 1

    Tab1_Explorer --> Tab3_Durability: onInspectDurability(item)<br/>Sets inspectingItem (IndexedStack index = 3)
    Tab3_Durability --> Tab1_Explorer: onBack()<br/>Clears inspectingItem (IndexedStack index = 1)

    Tab1_Explorer --> Tab0_Connection: onShellNavigationSelect(0)
    Tab0_Connection --> Modal_Settings: Open Settings Gear (showAdaptiveSettingsSheet)
    Tab1_Explorer --> Modal_Settings: Open Settings Gear (showAdaptiveSettingsSheet)
    Tab2_DRM --> Modal_Settings: Open Settings Gear (showAdaptiveSettingsSheet)
    Modal_Settings --> Tab0_Connection: Close & AppAccessibility.restoreFocus
```

#### Navigation & Focus Restoration Contract
- **Index 0 (`ConnectionView`):** Configures gateway endpoint, tenant, bucket, AWS SigV4 credentials, zero-knowledge passphrase, OS Keychain persistence (`NativeKeychainBridge`), and desktop developer sandbox launcher (`startLocalS3NomiGateway` / `stopLocalS3NomiGateway` / `shutdownAndCleanupServer`).
- **Index 1 (`BucketExplorerView`):** Full S3 bucket/folder/object explorer, Payload Studio (`UploadDialog`), multi-isolate folder transfers (`ExplorerTransferController`), and Prometheus quota telemetry.
- **Index 2 (`SecureCodeView`):** Always accessible (`onShellNavigationSelect(context, 2)`). Renders either the embedded `s3nomi` source files from the compile-time DRM vault or any decrypted S3 object opened via `onOpenCodeVault`.
- **Index 3 (`DurabilityInspectorView`):** Activated whenever `inspectingItem != null`, displaying Autonomi DataMap coordinates (`autonomi://...` vs `"spooled"`), container `batch_offset`, `file_length`, and chunk durability details.
- **Focus Management (`AppAccessibility`):** Trigger `FocusNode`s (`settingsButtonFocusNode`, `bucketDropdownFocusNode`, `addBucketFocusNode`, `deleteBucketFocusNode`) and `AppAccessibility.recordTriggerFocus` / `restoreFocus` guarantee keyboard focus returns to the originating control when dialogs or subviews close.

### 2.4 WCAG AA/AAA Palette Engine (`AdaptiveShellStyle`, `ThemeColors`) & Accessibility (`AppAccessibility`)

- **`AdaptiveShellStyle` (`lib/src/widgets/adaptive/adaptive_context.dart`) & `ThemeColors` (`lib/src/utils/theme_colors.dart`):** `ThemeColors` constructs Light and Dark `Material`, `Cupertino`, and `Fluent` themes across all 6 `AppColorPreset` presets, while `AdaptiveShellStyle` centralizes semantic foreground, badge, banner, muted-text, and destructive-button (`#991B1B`, `8.31:1`) colors so every status indicator meets **WCAG 2.1 Level AAA** (`>= 7.0:1`) contrast ratios (and Light accent button fills meet **Level AA** `>= 4.5:1`).
- **`AppAccessibility` (`lib/src/utils/accessibility.dart`):**
  - `announce(BuildContext context, String message, {Assertiveness assertiveness = Assertiveness.polite, TextDirection textDirection = TextDirection.ltr})`: Dispatches `SemanticsService.sendAnnouncement(view, message, textDirection, assertiveness: assertiveness)` on `View.maybeOf(context)` so screen readers vocalize asynchronous state transitions (navigation changes, bucket switches, upload completions, DRM zoom/split updates).
  - `recordTriggerFocus` / `consumeTriggerFocus` / `restoreFocus`: Restores keyboard focus deterministically after modal routes or inspector views pop.

### 2.5 Internationalization (`l10n`)

Configured via `l10n.yaml` and `lib/src/l10n/app_*.arb`, `s3nomi_app` ships with complete localized string catalogs in `lib/src/l10n/`:
- `en` (English — `app_en.arb` / `AppLocalizationsEn`)
- `es` (Spanish — `app_es.arb` / `AppLocalizationsEs`)

---

## 3. FFI Bridge (`flutter_rust_bridge`) & Client Session State Machine

### 3.1 `flutter_rust_bridge v2.13.0` Configuration (`flutter_rust_bridge.yaml`)

```yaml
rust_input: crate::api
rust_root: rust/
dart_output: lib/src/rust
```

All public Rust APIs under `rust/src/api/{mod,client,payload,drm}.rs` (and `rust/src/api/client/*.rs`) are compiled into `lib/src/rust/api/*.dart` and `lib/src/rust/frb_generated.dart`, returning structured `Result<T, S3nomiError>` (`rust/src/errors.rs`). Five core structures cross the boundary as **opaque Rust-owned handles** (`#[frb(opaque)]`):
1. `S3nomiSession` (Dart: `S3NomiSession`, defined in `rust/src/api/client/session.rs`) — Thread-safe session controller wrapping `RwLock<S3nomiSessionInner>` and a dedicated non-contending `RwLock<UiPreferences>` (`ZeroizeOnDrop`).
2. `S3nomiPayload` (Dart: `S3NomiPayload`, defined in `rust/src/api/payload.rs`) — Zeroizing memory vault for plaintext/encrypted object bytes (`<= 64 MiB`).
3. `GatewayListSource` (Dart: `GatewayListSource`, defined in `rust/src/api/client/transfers.rs`) — Zeroizing opaque credential handle for paginated `streamGatewayObjects` without copying `secret_key` onto the Dart heap.
4. `StreamingUploadSession` (Dart: `StreamingUploadSession`, defined in `rust/src/api/client/transfers.rs`) — Opaque `StreamingUploadCore` handle for `8 MiB` chunked AEAD + S3 Multipart uploads (firing RAII `AbortMultipartUpload` on drop if unfinalized).
5. `StreamingDownloadSession` (Dart: `StreamingDownloadSession`, defined in `rust/src/api/client/transfers.rs`) — Opaque `StreamingDownloadCore` handle for `8 MiB` `Range` + `If-Match` streaming AEAD downloads.

### 3.2 `S3nomiSession` Internal State & Modular Sub-Stores (`rust/src/session_core/`, `rust/src/api/client/session.rs`)

```rust
#[flutter_rust_bridge::frb(opaque)]
pub struct S3nomiSession {
    pub(super) inner: std::sync::RwLock<S3nomiSessionInner>,
    pub(super) ui_prefs: std::sync::RwLock<UiPreferences>,
}
```

`S3nomiSessionInner` delegates domain invariants to three sub-stores in `rust/src/session_core/` (`VaultAuthState`, `BucketCatalogStore`, `QuotaTracker`, implementing `Zeroize`), while `S3nomiSession` pairs `inner` with dedicated-lock `UiPreferences` and implements `Zeroize` + `ZeroizeOnDrop` (`Drop`):

| Sub-Store / Field | Rust Type | Default Value | Purpose & Invariants |
| :--- | :--- | :--- | :--- |
| `vault_auth.config` | `ConnectionConfig` | User/env config | `endpoint`, `tenant`, `bucket`, `access_key`, `secret_key`, `passphrase`. Implements `ZeroizeOnDrop` and redacts `secret_key` & `passphrase` as `"***REDACTED***"` in `Debug`. |
| `vault_auth.derived_key` | `Option<Zeroizing<[u8; 32]>>` | `None` | Cached 32-byte Argon2id (`64 MiB, t=3, p=1`) master key bound to `(config.passphrase, config.tenant.trim())` (or injected via `with_derived_key` / `set_derived_key`). Invalidated whenever either `passphrase` or `tenant` changes, warmed off the UI thread via `warm_vault_key()` / `verify_and_connect()`, and rejects all-zero `[0u8; 32]` keys. |
| `vault_auth.http_client` | `S3HttpClient` | Configured from `config` | Pure-Rust SigV4 HTTP client with shared endpoint cancellation flag (`Arc<AtomicBool>`). |
| `vault_auth.metrics_token` | `Option<Zeroizing<String>>` | `None` | Optional Bearer token for `GET /metrics` scraping, zeroized on update/drop. |
| `catalog` | `BucketCatalogStore` | Empty catalog | Invariant-enforcing multi-bucket catalog (`buckets`, `current_bucket`, `objects`, `bucket_objects`), streamed/snapshot sync merge & unseen-key pruning, `.s3nomi-vault-canary.v3` filtering, and unverified/pre-metrics pending-upload accounting. |
| `quota` | `QuotaTracker` | `100 GiB` remote (`20 GiB` local sandbox) | Tracks live Prometheus `/metrics` & `ListBuckets` tenant/monthly/spool counters (`tenant_used_bytes`, `total_quota_bytes`, `pending_uploads`, `spool_*`) and optimistic local deltas. |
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
Furthermore, `fetch_pending_datamaps(&self)` (network `GET /_s3nomi/manifest/{bucket}?versions=true` or parallel `HEAD` phase) and `apply_datamap_updates(&self, updates)` (in-memory state reconciliation phase) are explicitly split so background polling never blocks UI reads.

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
2. **Symlink-Safe `0700` Run Directory & Process-Tree Reaping:**
   Creates `<temp_dir>/s3nomi_srv_<port>` with `0700` permissions on Unix (`ensure_secure_server_dir`), verifying no symlink components exist and terminating any prior Fjall lock holder verified via `/proc/<pid>/cmdline` (and `pgrep -P` / `/proc/<pid>/task/*/children` descendant inspection) while guarding against self-PID termination and foreign-process port collisions.
3. **Tenant Provisioning (`onboard` + Fjall LSM-Tree):**
   Reuses existing `credentials.env` when restarting a stopped sandbox or executes `onboard --db <run_dir>/s3nomi.db --tenant <tenant> --bucket <bucket> --quota-gb 20`, parsing credentials into `Zeroizing<String>` and writing `0600`-permissioned `credentials.env` (`write_secure_server_file`).
4. **Daemon Spawn, Health Loop & Data-Preserving Exit:**
   Spawns `s3nomi --devnet ... --max-spool-gb 20` in its own process group on `127.0.0.1:<port>` and polls `GET http://127.0.0.1:<port>/metrics` (up to `35s`) until healthy, returning `LocalServerInfo`. On app exit (`S3nomiApp`), `stop_spawned_server` stops the process tree cleanly while **preserving** `s3nomi.db` and `spool/`; `shutdown_and_cleanup_server` is reserved strictly for explicit **Reset Dev Sandbox DB** actions.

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

- **Passphrase & Tenant Policy:** Strictly rejects empty or whitespace-only passphrases (`!passphrase.trim().is_empty()`) AND empty or whitespace-only tenant IDs (`!tenant_id.trim().is_empty()`) so key derivation can never fall back to a shared global salt, while hashing non-empty passphrases **verbatim** (`passphrase.as_bytes()`, preserving significant leading or trailing whitespace).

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
2. **Component-by-Component Symlink Walk:** Normalizes Darwin Signed System Volume root symlinks (`/var` -> `/private/var`, `/tmp` -> `/private/tmp`, `/etc` -> `/private/etc`) and iterates over `Path::new(&normalized_path).components()`, accumulating `cur: PathBuf` and calling `std::fs::symlink_metadata(&cur)` at every prefix component. If any directory component or the leaf file has `meta.file_type().is_symlink()`, ingestion aborts immediately with `"Path traversal error: refusing to follow symlink at '...'"`.
3. **Regular File & Size Gate:** Verifies `metadata.is_file()` and `metadata.len() <= max_bytes` (`64 MiB` for `S3nomiPayload::from_file`; `83,886,080,000` bytes / `~80 GiB` for streaming uploads).
4. **Non-Following Open Flags:**
   - **Unix:** Opens with `OpenOptionsExt::custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)`.
   - **Windows:** Opens with `OpenOptionsExt::custom_flags(0x0020_0000)` (`FILE_FLAG_OPEN_REPARSE_POINT`).
5. **Post-Open `(dev, ino)` TOCTOU Verification (Unix):** Compares `(fd_meta.dev(), fd_meta.ino())` of the opened file descriptor against `(metadata.dev(), metadata.ino())` from the pre-open `symlink_metadata`, defeating race conditions where a file is swapped between `lstat` and `open`.
6. **Bounded Read (`Read::take`):** Enforces exact byte-count bounds during streaming or studio reads so a concurrently growing file cannot exhaust memory or append unauthenticated tail chunks.

### 4.5 Shared Payload Inspection Subcrate (`rust/s3nomi_inspection/`)

`s3nomi_inspection` is a zero-unsafe-code Rust 2024 subcrate whose `build.rs` links directly to the server's `../../../s3nomi/src/gateway/inspection.rs` and `../../../s3nomi/patches/mimetype/src` at compile time (falling back to `rust/s3nomi_inspection/fallback/` when built standalone, verified by `test_fallback_sources_match_s3nomi_gateway_inspection`).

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

---

## 5. Pure-Rust S3 SigV4 Transport, WASM XHR Engine & XML Parsers

### 5.1 Dual-Target HTTP Transport (`rust/src/s3_client.rs`, `rust/src/s3_client/wasm_http.rs`)

`S3HttpClient` compiles to two target-specific HTTP backends sharing an identical request builder and response interface:

1. **Native OS Targets (`#[cfg(not(target_arch = "wasm32"))]`) — `reqwest::blocking::Client`:**
   - Configured in `get_shared_client()` with `connect_timeout = Duration::from_secs(5)` (`5s`), `redirect(Policy::none())`, `pool_max_idle_per_host = 32`, `pool_idle_timeout = Duration::from_secs(90)`, and `tcp_keepalive = Duration::from_secs(60)`.
   - Every request explicitly sets `.timeout(...)` dynamically based on operation type (`DEFAULT_CONTROL_PLANE_TIMEOUT = 30s`, `DEFAULT_METRICS_TIMEOUT = 5s`, or size-scaled `upload_timeout_for` / `download_timeout_for` anchored at `DEFAULT_DATA_TRANSFER_TIMEOUT = 300s`).
2. **WebAssembly Target (`#[cfg(target_arch = "wasm32")]`) — `wasm_http::ReqwestClient` / `RequestBuilder::send`:**
   - Uses `XMLHttpRequest` via `js_sys::Reflect` in **synchronous mode** (`open(method, url, false)`) so the synchronous Rust API surface works identically across native threads and WASM contexts.
   - **Environment Detection (`is_worker`):** Checks whether `document` on `js_sys::global()` is undefined/null:
     - Inside a **Web Worker (`DedicatedWorkerGlobalScope`)**: Sets `xhr.responseType = "arraybuffer"` and `xhr.timeout = timeout_ms`, reading binary response bytes directly via `js_sys::Uint8Array::new(&v).to_vec()`.
     - On the **Main Browser Thread (`Window`)** (where WHATWG XHR forbids `responseType = "arraybuffer"` and `timeout` on synchronous requests): Calls `xhr.overrideMimeType("text/plain; charset=x-user-defined")` so each raw octet `0x00..0xFF` maps losslessly to the low 8 bits `(u & 0xff) as u8` of the UTF-16 code units in `xhr.response`.

### 5.2 Cross-Origin Isolation (`web/mini-coi.js`) & Zero-CPU `Atomics.wait` Cancellable Sleep

On WebAssembly (`wasm32`), `std::thread::sleep` is unsupported and busy-spinning wastes 100% CPU during retry backoffs. `s3nomi_app` solves this with a two-part browser/WASM architecture:

1. **Service Worker COOP/COEP/CORP Header Injection (`web/mini-coi.js` & `web/index.html`):**
   - `web/index.html` loads `mini-coi.js` before `flutter_bootstrap.js`.
   - `mini-coi.js` (also served as `web/flutter_service_worker.js`) registers itself as a Service Worker that intercepts same-origin `fetch` responses and injects:
     - `Cross-Origin-Opener-Policy: same-origin`
     - `Cross-Origin-Embedder-Policy: require-corp`
     - `Cross-Origin-Resource-Policy: same-origin` (if not already present)
   - This enables `window.crossOriginIsolated === true`, unlocking `SharedArrayBuffer` and `Atomics.wait` in the browser.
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
  - `put_object_advanced` and `upload_part` retry up to `6` attempts; `delete_object` up to `5` attempts; `create_multipart_upload`, `complete_multipart_upload`, `stream_v3_object_to_file`, `get_object_with_size_hint`, `get_object_optional`, `get_object_range`, `head_object`, `fetch_list_objects_page`, `list_buckets`, and `get_bucket_manifest` up to `4` attempts; and `abort_multipart_upload` up to `2` attempts on transient transport errors and `is_slow_down_response` (`status == 429` or `status == 503` paired with XML `<Error><Code>` `SlowDown` / `ServiceUnavailable` / `RequestLimitExceeded` / `Throttling` or plain-text `"SlowDown"` / `"Rate limit"` / `"Server busy"`).
  - Exponential backoff schedule: `base_ms = 100 * 2^(attempt - 1)` via `cancellable_sleep` (plus `0..50ms` subsecond jitter on HTTP `429`/`503` retries; `0ms` jitter on low-level transport retries).
  - **S3 Multipart Upload (`> 8 MiB` up to `MAX_STREAM_PARTS = 10,000` parts / `~80 GiB`):** `create_multipart_upload` (`POST /{bucket}/{key}?uploads=`), `upload_part` (`PUT ?partNumber=N&uploadId=ID`), `complete_multipart_upload` (`POST ?uploadId=ID`), and RAII `MultipartAbortGuard` (`DELETE ?uploadId=ID` on error, cancellation, or drop).
  - **Streaming Downloads (`stream_v3_object_to_file` & `StreamingDownloadCore` / `get_object_range`):** Desktop file downloads stream the `reqwest::blocking::Response` reader directly through `decrypt_v3_reader_to_writer` (`~8 MiB` buffer, up to `MAX_STREAM_PARTS = 10,000` frames / `~80 GiB`); Web, Android SAF (`AndroidSafBridge`), and iOS Save-to-Files (`AppleStorageBridge`) downloads fetch `8 MiB` ciphertext frames via `Range: bytes=start-end` paired with `If-Match: "<etag>"` on chunks $\ge 1$ (`412 Precondition Failed` immediately aborts concurrent overwrites; gateway CORS exposes `ETag, Content-Length, Content-Range, Accept-Ranges`), writing on Web to `FileSystemWritableFileStream` (`showSaveFilePicker`), a `1 GiB`-capped multi-part `Blob` fallback (`kMaxWebBlobDownloadBytes`), or streaming ZIP (`zip_stream_writer.dart`). In-memory `get_object_with_size_hint` retains a `1 GiB` (`MAX_OBJECT_BYTES`) transport ceiling (and `64 MiB` `MAX_PAYLOAD_BUFFER_BYTES` ceiling in `download_object_to_payload`).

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
4. **Manifest JSON Fast-Path (`get_bucket_manifest`):**
   - Queries `GET /_s3nomi/manifest/{bucket}?versions=true`, parsing `Vec<ManifestEntry>` (`key`, `size`, `etag`, `datamap`, `datamap_json`, `batch_offset`, `file_length`, `created_at`, `version_id`, `is_latest`) via `serde_json` to resolve committed `autonomi://` datamaps and container offsets in a single round-trip.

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
| **Parallel Datamap HEAD Fallback** | `collect_datamap_updates_via_head_with_verified` (`datamap_sync.rs`) | `min(pending.len(), 16)` (`MAX_CONCURRENT_HEADS`) | Shared `AtomicUsize` cursor over `pending`; aborts immediately if `http_client.is_cancelled()` or non-404 transport error occurs. |
| **Folder / Batch Delete** | `session_delete_folder` / `delete_remote_objects_batch` (`folder_ops.rs`) | `min(to_delete.len(), 16)` (`MAX_DELETE_WORKERS = 16`) | Shared `AtomicUsize` cursor over `to_delete`; aborts immediately if `http_client.is_cancelled()`; `session_delete_folder` returns `Err` on partial remote failure (leaving local catalog intact until next sync, whereas `session_delete_objects_batch` retains only undeleted keys). |
| **Bucket Purge (`delete_bucket`)** | `delete_all_objects_in_bucket` (`control_plane.rs`) | `min(keys_to_delete.len(), 8)` (`MAX_DELETE_WORKERS = 8`) | Deletes all objects discovered via `list_objects` + local catalog in parallel across up to 8 scoped threads. |

### 6.4 Overlap Guards, Cancellation Tokens & Atomic Downloads

- **Prefix Overlap Prevention (`doTransferPrefixesOverlap` & `doesKeyFallUnderPrefix`):**
  Defined in `lib/src/models/folder_transfer_models.dart`, `doTransferPrefixesOverlap(prefixA, prefixB)` returns `false` if either normalized prefix is empty (`cleanA.isEmpty || cleanB.isEmpty`), and otherwise returns `true` iff normalized `cleanA.startsWith(cleanB) || cleanB.startsWith(cleanA)`. Overlapping concurrent folder uploads, downloads, or deletions are rejected at admission.
- **Endpoint-Scoped Cancellation Registry (`endpoint_cancel_registry`):**
  `S3nomiSession::cancel_active_transfers()` triggers `S3HttpClient::cancel_and_reset()`, which sets the shared `AtomicBool` in `rust/src/s3_client/cancel.rs` for that endpoint across all active worker isolates and installs a fresh `Arc<AtomicBool>` for subsequent transfers.
- **Symlink-Safe Streaming `.part` Downloads (`AtomicPartFile` in `rust/src/fs_security.rs` & `rust/src/transfer_engine/single_transfer.rs`):**
  - Verifies no component of `file_path` or `resolved_target` is a symlink or Windows ADS/DOS device (`verify_path_no_symlinks` + `validate_and_prepare_download_target`).
  - Creates an RAII `AtomicPartFile` (`.filename.<pid>.<rand_hex>.s3nomi.part`) in the same canonical parent directory (`0600`, `create_new(true)` / `O_EXCL`, `libc::O_NOFOLLOW` on Unix / `FILE_FLAG_OPEN_REPARSE_POINT` on Windows) so commit never crosses mount points (`EXDEV`), streams and authenticates all `8 MiB` v3 frames (requiring `is_final == 1` on the final frame and exact wire byte count), and calls `sync_all()`.
  - When `overwrite == false`: `try_commit_non_overwriting` commits via `std::fs::hard_link` + `remove_file` (with `SYS_renameat2(RENAME_NOREPLACE)` / `renamex_np(RENAME_EXCL)` on Unix and `create_new(true)` / `O_EXCL` + `FILE_FLAG_OPEN_REPARSE_POINT` exclusive copy fallback when hard links are unsupported) so a concurrently created destination file can never be clobbered (`S3nomiErrorCode::AlreadyExists` preserves the `.part` file during `session_download_object_to_downloads_folder` `stem (n).ext` retries so collisions never trigger re-downloads).
  - When `overwrite == true`: `commit_to_target` re-verifies no symlinks along the target path and atomically replaces the target via `std::fs::rename`.

---

## 7. Anti-Exfiltration DRM Vault, Skrifa Rasterizer & Steganographic Watermarking

### 7.1 Compile-Time 4-Share XOR Key Splitting & ChaCha20-Poly1305 Vault Packaging (`rust/build.rs`)

At compile time (`cargo build`), `rust/build.rs` scans `../../s3nomi` (or `$S3NOMI_DIR`, falling back hermetically to non-test crate sources when absent), generating `$OUT_DIR/vault_ciphertexts.bin`, `$OUT_DIR/vault_data.rs`, and `$OUT_DIR/watermark_key_shares.rs` via `write_if_changed`:

1. **Deterministic BLAKE3 Build Seed & Keyed-BLAKE3 Key Derivation:**
   - Hashes `(is_standalone_fallback, Option<S3NOMI_BUILD_SEED>, sorted (rel_path, content))` via unkeyed length-prefixed `blake3::Hasher::new()` into a 32-byte `build_seed` (zeroized after build), then derives distinct non-zero 32-byte `master_key` and `wm_master_key` values via `blake3::Hasher::new_keyed(&build_seed)` so builds remain byte-for-byte reproducible without invalidating incremental compilation on test edits.
2. **4-Share XOR Split-Key Construction:**
   - Derives three independent non-zero, pairwise-distinct 32-byte shares $S_1, S_2, S_3$ and computes non-degenerate $S_4 = K_{\text{master}} \oplus S_1 \oplus S_2 \oplus S_3$.
   - Emits `vault_key_share_1..4()` in `$OUT_DIR/vault_data.rs` and `watermark_key_share_1..4()` in `$OUT_DIR/watermark_key_shares.rs` as separate `#[inline(never)]` functions wrapping their byte arrays in `std::hint::black_box(...)` so the compiler cannot constant-fold the keys into `.rodata`.
3. **Per-File ChaCha20-Poly1305 AEAD Encryption (`include_bytes!` Binary Blob):**
   - For each source file with relative path $P$:
     - Derives a unique non-zero 12-byte `nonce` (`s3nomi-drm-vault-file-nonce-v1:`) and encrypts `content.as_bytes()` verbatim.
     - Derives a 32-byte per-file key:
       $$K_{\text{file}} = \text{BLAKE3-KeyedPRF}_{K_{\text{master}}}\!\left(\texttt{"s3nomi-drm-vault-aead-v2:"} \;\|\; \text{nonce}_{12\text{B}} \;\|\; P_{\text{UTF-8}}\right)$$
     - Encrypts the UTF-8 source bytes using `ChaCha20Poly1305::new((&file_key).into()).encrypt(nonce, Payload { msg: plaintext, aad: P.as_bytes() })`.
     - Concatenates all ciphertexts into `$OUT_DIR/vault_ciphertexts.bin` and references `const fn` `VAULT_CIPHERTEXT_BLOB.split_at(end).0.split_at(start).1` slices inside static `VAULT_FILES` (`EncryptedVaultFile { path, category, summary, line_count, original_size, nonce, ciphertext }`).

```
+--------------------------------------------------------------------------------------------------+
|                        COMPILE-TIME & RUNTIME DRM VAULT ARCHITECTURE                             |
+--------------------------------------------------------------------------------------------------+
|  BUILD TIME (rust/build.rs)                                                                      |
|  +---------------------------+     +----------------------------------------------------------+  |
|  | BLAKE3 build_seed ->      |---->| 4-Share XOR Split: S1 ^ S2 ^ S3 ^ S4 = master_key        |  |
|  | keyed master & wm_key     |     | Emitted as #[inline(never)] + std::hint::black_box       |  |
|  +-------------+-------------+     +----------------------------------------------------------+  |
|                |                                                                                 |
|                v                                                                                 |
|  +--------------------------------------------------------------------------------------------+  |
|  | Per-File KDF: BLAKE3::new_keyed(master_key, "s3nomi-drm-vault-aead-v2:" || nonce || path)  |  |
|  | Per-File AEAD: ChaCha20-Poly1305(file_key, nonce[12B], AAD = path) -> vault_ciphertexts.bin|  |
|  +--------------------------------------------------------------------------------------------+  |
+--------------------------------------------------------------------------------------------------+
|  RUNTIME (rust/src/drm/{vault,syntax,rasterizer,watermark}.rs)                                   |
|  1. verify_runtime_integrity(): obfstr!("LD_PRELOAD" / "DYLD_INSERT_LIBRARIES" / "TracerPid:")   |
|  2. decrypt_vault_file(): Reconstruct master_key -> Zeroizing<[u8;32]>, verify Poly1305 tag      |
|  3. tokenize_line_with_state(): Zero-allocation pre-scan + 10-token Rust lexical highlighter     |
|  4. DrmRasterizer::render_viewport(): skrifa + ab_glyph_rasterizer -> RGBA8888 pixel buffer      |
|  5. apply_forensic_watermark(): S3WM + tenant + timestamp + BLAKE3 MAC -> Blue-channel LSBs      |
+--------------------------------------------------------------------------------------------------+
```

### 7.2 Runtime Anti-Debug & Anti-Hook Integrity Guards (`rust/src/drm/vault.rs`)

Before any vault directory listing or viewport render, `verify_runtime_integrity() -> Result<(), S3nomiError>` executes three runtime checks using compile-time obfuscated string literals (`obfstr::obfstr!`):

1. **Linux Dynamic Linker Preload Check (`check_preload_env_vars`):** Reads `std::env::var(obfstr!("LD_PRELOAD")).ok()`; returns `Err(S3nomiError::auth_failed("DRM vault access denied: dynamic library preload hook (LD_PRELOAD) detected"))` if non-empty.
2. **macOS / iOS Dynamic Linker Injection Check (`check_preload_env_vars`):** Reads `std::env::var(obfstr!("DYLD_INSERT_LIBRARIES")).ok()`; returns `Err(S3nomiError::auth_failed("DRM vault access denied: dynamic library injection hook (DYLD_INSERT_LIBRARIES) detected"))` if non-empty.
3. **Linux `ptrace` Debugger Check (`check_proc_status_tracer_pid`):** Reads `obfstr!("/proc/self/status")`, locates the line starting with `obfstr!("TracerPid:")`, parses the integer PID, and returns `Err(S3nomiError::auth_failed("DRM vault access denied: active debugger detected (TracerPid != 0)"))` if `pid != 0`.

### 7.3 Two-Pass Zero-Allocation Rust Syntax Highlighter (`rust/src/drm/syntax.rs`)

To highlight an arbitrary scroll window `[line_offset, line_offset + visible_lines)` of a multi-thousand-line Rust file without allocating tokens for preceding lines:

1. **Pass 1 — Zero-Allocation Block-Comment State Pre-Scanner (`advance_block_comment_state`):**
   Scans lines `0..line_offset` purely at the byte slice level (`bytes: &[u8]`), tracking multi-line `/* ... */` block comments (closing at the first `*/` outside strings/line-comments), `//` line comments, `"..."` string escapes, and `r##"..."##` raw string delimiters, updating `in_block_comment: &mut bool` with **zero heap allocations**.
2. **Pass 2 — Visible Window Tokenizer (`tokenize_line_with_state`):**
   Tokenizes only the visible lines into zero-copy borrowed slices `Vec<SyntaxSpan<'a> { text: &'a str, kind: SyntaxKind }>`, classifying spans into 10 `SyntaxKind` variants:
   - `Keyword`, `Type`, `Function`, `Comment`, `StringLiteral`, `Number`, `Macro`, `Punctuation`, `Operator`, and `Plain`.
3. **6 WCAG AAA Color Palettes (`DrmCodePalette::for_preset(Option<AppColorPreset>, is_dark)`):**
   Supports 6 user-selectable `AppColorPreset` syntax themes (`OceanBlue`, `ForestEmerald`, `NordicSlate`, `SunsetAmber`, `RoyalPurple`, and `HighContrastMono`), each defining 15 RGBA fields (the 14 surface/gutter/syntax tokens below plus a low-opacity `badge` token for the bottom-right deterrent micro-badge) and verified via `RgbaColor::contrast_ratio` (WCAG 2.1 relative luminance $L = 0.2126 R + 0.7152 G + 0.0722 B$) across both Dark and Light modes:

| `AppColorPreset` | Mode | `bg` | `gutter_bg` | `gutter_border` | `gutter_text` | `keyword` | `type` | `function` | `string` | `number` | `comment` | `macro` | `punctuation` | `operator` | `plain` |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **`OceanBlue`** | Dark | `#0F172A` | `#0A0F1D` | `#1E293B` | `#94A3B8` | `#38BDF8` | `#2DD4BF` | `#60A5FA` | `#4ADE80` | `#FBBF24` | `#94A3B8` | `#C084FC` | `#94A3B8` | `#22D3EE` | `#F1F5F9` |
| **`OceanBlue`** | Light | `#F8FAFC` | `#F1F5F9` | `#CBD5E1` | `#475569` | `#0369A1` | `#0F766E` | `#1D4ED8` | `#15803D` | `#B45309` | `#475569` | `#7E22CE` | `#334155` | `#0E7490` | `#0F172A` |
| **`ForestEmerald`** | Dark | `#062015` | `#03140C` | `#133E29` | `#86B39D` | `#86EFAC` | `#5EEAD4` | `#4ADE80` | `#FDBA74` | `#FCD34D` | `#86B39D` | `#6EE7B7` | `#9CB8A9` | `#34D399` | `#ECFDF5` |
| **`ForestEmerald`** | Light | `#F2F9F5` | `#E5F2EB` | `#B8D8C7` | `#2D5A43` | `#166534` | `#115E59` | `#065F46` | `#9A3412` | `#854D0E` | `#3B5E4C` | `#047857` | `#1F3B2E` | `#0F766E` | `#062E1D` |
| **`NordicSlate`** | Dark | `#161B22` | `#0D1117` | `#30363D` | `#8B949E` | `#FF7B72` | `#79C0FF` | `#D2A8FF` | `#A5D6FF` | `#FFA657` | `#8B949E` | `#7EE787` | `#C9D1D9` | `#79C0FF` | `#F0F6FC` |
| **`NordicSlate`** | Light | `#F6F8FA` | `#EDF0F3` | `#D0D7DE` | `#484F58` | `#CF222E` | `#0550AE` | `#8250DF` | `#0A3069` | `#953800` | `#57606A` | `#116329` | `#24292F` | `#0550AE` | `#1F2328` |
| **`SunsetAmber`** | Dark | `#1F1412` | `#140C0A` | `#43261F` | `#BC968B` | `#FF8A65` | `#FFB74D` | `#FFD54F` | `#C5E1A5` | `#FFAB91` | `#BC968B` | `#FF8A65` | `#D7CCC8` | `#FFA726` | `#FBE9E7` |
| **`SunsetAmber`** | Light | `#FDF6F3` | `#FAEBE4` | `#EED0C3` | `#6D4C41` | `#B53008` | `#B71C1C` | `#B53008` | `#33691E` | `#A21B00` | `#6D4C41` | `#7B1FA2` | `#3E2723` | `#B53008` | `#271511` |
| **`RoyalPurple`** | Dark | `#171026` | `#0E0A1A` | `#382556` | `#A992C4` | `#CE93D8` | `#B39DDB` | `#E1BEE7` | `#80CBC4` | `#FFB74D` | `#A992C4` | `#F48FB1` | `#D1C4E9` | `#CE93D8` | `#F5EEFB` |
| **`RoyalPurple`** | Light | `#F9F5FC` | `#EEE4F8` | `#D7C2EC` | `#553C73` | `#4A148C` | `#311B92` | `#6A1B9A` | `#00695C` | `#B53008` | `#5C476E` | `#880E4F` | `#3C1854` | `#6A1B9A` | `#210936` |
| **`HighContrastMono`** | Dark | `#000000` | `#0D0D0D` | `#FFFFFF` | `#D5D5D5` | `#FFFF00` | `#00FFFF` | `#55FF55` | `#FF9999` | `#FFD700` | `#BBBBBB` | `#FF55FF` | `#FFFFFF` | `#00FFFF` | `#FFFFFF` |
| **`HighContrastMono`** | Light | `#FFFFFF` | `#F2F2F2` | `#000000` | `#222222` | `#0000CC` | `#005500` | `#660066` | `#880000` | `#773300` | `#444444` | `#990000` | `#000000` | `#000099` | `#000000` |

### 7.4 `skrifa` + `ab_glyph_rasterizer` Subpixel Glyph Cache & RGBA8888 Compositor (`rust/src/drm/rasterizer.rs`)

1. **Font Metrics & Clamping:**
   - Embeds `LiberationMono-Regular.ttf` at compile time (`FONT_BYTES = include_bytes!("../../assets/LiberationMono-Regular.ttf")`).
   - In `DrmRasterizer::render_viewport`, `font_size` defaults to `14.0` if `!font_size.is_finite()` and is clamped to `[6.0, 72.0]` (while `SecureCodeView` UI zoom controls step in `1.4px` increments across `[7.0, 28.0]`).
2. **Two-Tier Concurrent Glyph Cache (`FontSizeGlyphTable`):**
   - Global cache `GLYPH_TABLES: OnceLock<RwLock<HashMap<u32, Arc<FontSizeGlyphTable>>>>` keyed by `font_size.to_bits()`.
   - Each `FontSizeGlyphTable` pre-rasterizes all 128 ASCII codepoints (`0u8..128u8`) at table creation into a lock-free `ascii: Box<[CachedGlyph; 128]>` table, and caches on-demand Unicode glyphs in `non_ascii: RwLock<HashMap<char, Arc<CachedGlyph>>>`.
   - Outline extraction uses `skrifa::outline::OutlinePen` (`OutlineCollector`) translating TrueType quadratic/cubic Beziers into `ab_glyph_rasterizer::Rasterizer` coverage masks.
3. **Viewport Layout, Exponential Row Fill & Alpha-Blended Composition:**
   - Viewport dimensions are clamped to `1..=8192` (`width.clamp(1, 8192)`, `height.clamp(1, 8192)`).
   - First row (`row 0`) is populated with gutter background, 1px gutter border, and editor background, and then duplicated across all `height` rows via exponential `pixels.copy_within(0..copy_bytes, filled_rows * row_bytes)` in $O(\log H)$ `memcpy` passes.
   - Renders right-aligned 1-based line numbers, syntax-colored token glyphs, and a bottom-right `"S3NOMI DRM PROTECTED • TENANT: <tenant> • TS: <timestamp>"` micro-badge (`palette.badge`) using integer alpha blending:
     $$C_{\text{out}} = \frac{C_{\text{fg}} \cdot \alpha + C_{\text{bg}} \cdot (255 - \alpha)}{255}$$

### 7.5 LSB Blue-Channel Forensic Watermark Protocol (`rust/src/drm/watermark.rs`)

Every rendered DRM frame is signed and watermarked in-place via `apply_forensic_watermark` before leaving Rust:

```
 0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|      Bit-Stream Length Prefix: payload_len (u16 BE, 16 bits)  |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                        Magic: "S3WM"                          |
|                  (0x53, 0x33, 0x57, 0x4D)                     |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|     tenant_len (u16 BE)       |                               |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+                               +
|              Normalized Tenant UTF-8 (1 .. 256 Bytes)         |
~             ("anonymous-tenant" fallback if blank)            ~
|                                                               |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                                                               |
|                Unix Timestamp Seconds (u64 BE)                |
|                          (8 Bytes)                            |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                                                               |
|           Keyed BLAKE3 MAC Truncated Tag (8 Bytes)            |
|        BLAKE3::new_keyed(wm_key)[0..8] over [0..14+N)         |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
```

1. **Tenant Normalization (`WatermarkPayload::normalize_tenant_id`):**
   Trims whitespace, substitutes `"anonymous-tenant"` if empty, and UTF-8 boundary-truncates to `MAX_WATERMARK_TENANT_BYTES = 256` bytes.
2. **Keyed BLAKE3 64-Bit MAC (`WatermarkPayload::to_bytes` & `watermark_key`):**
   Reconstructs the 32-byte `watermark_key()` (`Zeroizing<[u8; 32]>`) from `watermark_key_share_1..4()`, computes `blake3::Hasher::new_keyed(&wm_key)` over `b"S3WM" || tenant_len || tenant_bytes || timestamp_be`, and appends the first `8` bytes of the digest (`total payload = 22..=278` bytes).
3. **Stride-Distributed Blue-Channel LSB Embedding (`apply_forensic_watermark`):**
   - Prepends `payload_len: u16` (big-endian) for `total_bits = 16 + payload.len() * 8` bits (`192..=2240` bits; `200..=2240` bits for normalized non-empty tenants of `1..=256` bytes).
   - Computes pixel stride across `total_pixels = width * height`:
     $$\text{stride} = \max\!\left(1,\; \left\lfloor \frac{\text{total\_pixels}}{\text{total\_bits} + 1} \right\rfloor\right)$$
   - **Minimum Viewport Capacity Bound (`total_pixels >= payload_bits + 128` Runtime Guard; `total_pixels >= total_bits + 1` Stride Injectivity):** Mathematically, the reference index model `watermark_pixel_index` (Section 12.2 / `theorem_watermark_stride_injective`, Section 15.4) guarantees $\text{stride} \ge 1$ with zero bit collisions whenever $\text{total\_pixels} \ge \text{total\_bits} + 1$ ($\ge 2241$ pixels for max `278B` / `2240` bits, $\ge 201$ for min `23B` / `200` bits). At runtime, `apply_forensic_watermark` (`-> bool`) and `extract_forensic_watermark` (`-> Result<WatermarkPayload, S3nomiError>`) inline this stride arithmetic and enforce an additional headroom floor `total_pixels >= payload_bits + 128` (`total_bits + 112`, plus `total_pixels >= 256` on extraction), requiring $\text{total\_pixels} \ge 2352$ (e.g. $\ge 49 \times 48 = 2352$ pixels) for a max `278B` (`2224`-bit) payload and $\text{total\_pixels} \ge 312$ for a min `23B` (`184`-bit) payload (returning `false` / `Err(...)` below that threshold).
   - For bit index $k \in [0, \text{total\_bits})$ (MSB-first within each byte), computes target pixel $p_k = (k \cdot \text{stride}) \bmod \text{total\_pixels}$ and sets the least-significant bit of the **Blue channel** (`pixels[p_k * 4 + 2]`):
     $$\text{Blue}'_{p_k} = (\text{Blue}_{p_k} \mathbin{\&} \texttt{0xFE}) \mathbin{|} b_k$$
   - Modifying only 1 LSB of the Blue channel changes the Blue byte by $< 0.4\%$ ($1/255$, and WCAG relative luminance by $\le 0.065\%$), making the watermark imperceptible to the human eye while surviving lossless PNG screenshots.
4. **Constant-Time Extraction & Verification (`extract_forensic_watermark` in `rust/src/drm/watermark.rs` & `verify_forensic_watermark` in `rust/src/api/drm.rs`):**
   - Scans candidate payload lengths `22..=278`, reads the 16-bit length prefix, reconstructs the payload at the deterministic stride for that length (`WatermarkPayload::from_bytes`), checks magic `b"S3WM"`, recomputes the keyed BLAKE3 MAC, and compares all 8 MAC bytes using a constant-time accumulator (`diff |= a ^ b`).

### 7.6 Multi-Pane Viewport UI & Encrypted S3 Object Preview (`lib/src/views/secure_code/`)

- **Up to 4 Resizable Split Panes (`_maxSplitPanes = 4`):**
  - Users can split the DRM viewport horizontally into 1, 2, 3, or 4 independent panes (`AppKeys.btnDrmSplitAdd`, `AppKeys.btnDrmSplitRemove`), each with its own selected vault file, vertical `DrmScrollbarOverlay` scrollbar, line offset, and `ui.Image` buffer (`lib/src/views/secure_code/{secure_code_view,drm_pane_controller,drm_pane_viewport,drm_shell_toolbar}.dart`).
  - Dragging a splitter handle adjusts `_paneWeights` (initialized to `1.0` per pane and enforcing a `15%` `sumWeights * 0.15` minimum width per pane) while double-tapping resets `_paneWeights` to `List.filled(paneCount, 1.0)` (equal `1.0 / paneCount` width shares).
- **Dynamic Font Zoom (`7.0px .. 28.0px`):**
  - Zoom Out (`AppKeys.btnDrmZoomOut`), Zoom Reset (`AppKeys.btnDrmZoomReset`, `100%` = `14.0px`), and Zoom In (`AppKeys.btnDrmZoomIn`) adjust `_fontSize` in `_zoomStep = 1.4` (`10%`) increments across `[_minFontSize (7.0), _maxFontSize (28.0)]` and re-rasterize all visible panes immediately.
- **Zero-Plaintext S3 Object Preview (`render_drm_viewport_from_payload` & `render_drm_viewport_from_s3_object_in_bucket`):**
  - Any object in `BucketExplorerView` can be opened directly in `SecureCodeView`.
  - `S3nomiSession::download_object_to_payload` downloads and decrypts objects $\le 64\text{ MiB}$ inside Rust into an opaque `S3nomiPayload`; for multi-gigabyte streamed S3 objects exceeding `64 MiB` (`S3nomiErrorCode::ObjectTooLargeForBuffer`), `render_drm_viewport_from_s3_object_in_bucket` (`#[frb(name = "renderDrmViewportFromS3Object")]`, delegating to `render_drm_viewport_from_s3_object`) automatically falls back to `download_object_first_chunk_preview_in_bucket`, fetching and authenticating only Chunk 0 (`<= 8 MiB`) via HTTP `Range`.
  - `render_drm_viewport_from_payload` formats the payload inside Rust (`format_payload_for_drm`: valid UTF-8 source text, or a 16-byte-per-row hex/ASCII dump of `bytes.len().min(4096)` bytes / up to `256` rows for binary/control-character blobs), tokenizes, rasterizes, and watermarks the frame, returning only a `DrmViewportFrame` RGBA8888 image to Flutter.
- **Anti-Scraping Semantics Barrier:**
  - Every `RawImage` displaying a `DrmViewportFrame` is wrapped in `ExcludeSemantics(excluding: true)` alongside accessible container metadata (`AppKeys.drmViewportSemantics`) so OS accessibility tree scrapers cannot extract source text from the viewport.

---

## 8. Master Constants, Thresholds & Configuration Parameters

### 8.1 Cryptographic, Inspection & DRM Viewport Constants (Rust Core & DRM UI)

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
| `WATERMARK_MAGIC` | `rust/src/drm/watermark.rs` | `b"S3WM"` (4B) | Magic header of the steganographic forensic watermark frame. |
| `MAX_WATERMARK_TENANT_BYTES` | `rust/src/drm/watermark.rs` | `256` bytes | Maximum UTF-8 byte length of normalized tenant ID in `S3WM` frame. |
| `_minFontSize` / `_maxFontSize` | `lib/src/views/secure_code/secure_code_view.dart` | `7.0` px .. `28.0` px | UI font zoom range in `SecureCodeView` (`6.0..=72.0` clamped in `DrmRasterizer::render_viewport`). |
| `_defaultFontSize` | `lib/src/views/secure_code/secure_code_view.dart` | `14.0` px (`100%`) | Default 100% zoom font size for the DRM rasterizer. |
| Binary Hex Preview Cap | `rust/src/api/drm.rs` (`format_payload_for_drm`) | `4_096` bytes (`256` rows) | Maximum leading binary bytes formatted as 16-byte-per-row hex/ASCII dump in DRM preview. |

### 8.2 S3 Transport, Timeouts, Concurrency & UI Thresholds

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
| `MAX_CONCURRENT_HEADS` | `rust/src/transfer_engine/datamap_sync.rs` | `16` threads | Maximum scoped threads in `collect_datamap_updates_via_head_with_verified`. |
| `MAX_DELETE_WORKERS` (Folder / Bucket) | `rust/src/transfer_engine/folder_ops.rs`, `rust/src/s3_client/control_plane.rs` | `16` threads (`folder_ops.rs`) / `8` threads (`control_plane.rs`) | Maximum scoped threads in `delete_remote_objects_batch` (`16`) and `delete_all_objects_in_bucket` (`8`). |
| `maxGlobalWorkers` | `lib/src/models/folder_transfer_models.dart` | `4` workers (`2` on mobile/low-memory Web) | Global concurrency cap (`static int`) across all active directory uploads/downloads. |
| `_maxSplitPanes` | `lib/src/views/secure_code/secure_code_view.dart` | `4` panes | Maximum simultaneous horizontal split panes in `SecureCodeView`. |

---

## 9. Error Taxonomy, Wire Formats & Cross-Boundary Contracts

### 9.1 Cross-Boundary Data Model (`erDiagram`)

```mermaid
erDiagram
    S3nomiSession ||--|| ConnectionConfig : "configured by (ZeroizeOnDrop)"
    S3nomiSession ||--o{ ObjectMetadata : "manages per bucket"
    S3nomiSession ||--|| ConnectionStatus : "reports via verify_and_connect()"
    S3nomiSession ||--|| StorageQuotaInfo : "computes via get_quota_info()"
    S3nomiPayload ||--o| DrmViewportFrame : "renders via render_drm_viewport_from_payload()"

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

    DrmViewportFrame {
        Vec_u8 pixels "width * height * 4 RGBA bytes"
        u32 width
        u32 height
        usize total_lines
        usize visible_lines
        u32 line_height
        usize line_offset
        string tenant_id
        u64 timestamp
        bool watermark_detected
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

### 9.2 Structured `S3nomiError` Classification & Recovery Contract (`rust/src/errors.rs`, `lib/src/utils/s3nomi_error_formatter.dart`)

Every fallible Rust function returns `Result<T, S3nomiError>` (`S3nomiError { code: S3nomiErrorCode, message: String }` across all **22** `S3nomiErrorCode` variants, plus `[s3nomi:<code>]` wire-tag encoding across FRB `StreamSink::add_error`), mapped deterministically in Dart by `S3nomiErrorFormatter`:

| Layer / Module | Error Condition | `S3nomiErrorCode` Variant (or Pre-Flight Gate) | Client Recovery & UI Presentation |
| :--- | :--- | :--- | :--- |
| **Endpoint, Identifier & SSRF Guards (`s3_utils.rs`)** | Non-HTTPS remote endpoint, SSRF IP/domain, or invalid bucket/key/tenant identifier | `InsecureEndpoint` / `InvalidEndpoint` / `InvalidBucketName` / `InvalidObjectKey` / `InvalidTenantName` | Rejects connection or S3 request before opening a socket; displays localized validation error in `ConnectionView` / dialogs. |
| **Payload Inspection (`s3nomi_inspection`)** | Unencrypted format (`UnencryptedPlaintext`) or low Shannon entropy (`LowEntropyUnencrypted`) | Boolean `is_entropy_valid() == false` (pre-flight gate) | Highlights security warning in `UploadDialog` and applies client-side v3 ChaCha20-Poly1305 encryption before upload. |
| **Cryptographic Vault & Canary (`crypto_v3/`)** | Wrong passphrase, wrong tenant, tampered Poly1305 tag, malformed header, or `.s3nomi-vault-canary.v3` mismatch | `AeadDecryptionFailed` / `VaultPassphraseMismatch` / `VaultTenantMismatch` / `TenantIdMismatch` / `TenantIdCaseMismatch` / `MissingVaultKey` | Preserves original buffer untouched; wipes stale cached OS Keychain derived keys on vault/tenant mismatch and surfaces localized error dialog. |
| **Filesystem Guard (`fs_security.rs`)** | Symlink component, `".."`, NUL, `(dev, ino)` mismatch, or existing target when `overwrite == false` | `FilesystemSecurity` / `AlreadyExists` | Immediately aborts file read/write; `AlreadyExists` preserves sibling `.s3nomi.part` during unique `stem (n).ext` Downloads retries. |
| **S3 Gateway HTTP (`s3_client/*`)** | HTTP `429` / `503 SlowDown` vs truncated stream / `408 RequestTimeout` vs missing CORS headers | `RateLimited` / `StreamInterrupted` / `CorsHeaderMissing` / `NotFound` / `AuthFailed` | Retries transient `RateLimited` / `StreamInterrupted` in Rust + adaptive isolate backoff (`50..500ms`); downgrades sync-commit timeouts (`400`/`408`) to `"spooled"`. |
| **DRM Vault (`drm/vault.rs`, `api/drm.rs`)** | `LD_PRELOAD`, `DYLD_INSERT_LIBRARIES`, `TracerPid != 0`, or `> 64 MiB` S3 object preview | `AuthFailed` (DRM violation) / `ObjectTooLargeForBuffer` | Refuses vault decryption on debugger/preload hooks; automatically switches `> 64 MiB` S3 DRM previews to `8 MiB` HTTP `Range` Chunk-0 mode. |
| **Local Daemon & Internal Guards (`local_daemon/*`, `errors.rs`)** | `onboard` / `s3nomi --devnet` spawn or port-lock failure, or unexpected protocol/XML invariant violation | `LocalDaemon` / `Internal` | Surfaces redacted error diagnostics in `ConnectionView` / `AppDiagnosticLogger` without exposing secrets. |
| **Transfer Cancellation (`s3_client/cancel.rs`)** | `cancel_active_transfers()` / bucket switch | `Cancelled` (`TransferCancelledException`) within $\le 20\text{ ms}$ | Unwinds worker threads/isolates cleanly; releases `TransferWorkerPoolLimiter` slots. |

---

# Part II: Complete Dependency Inventory & Crate/Package Reference

## 10. Rust Dependency Architecture (`Cargo.toml` & `Cargo.lock`)

### 10.1 Workspace & Subcrate Topology

```mermaid
flowchart LR
    subgraph AppCrate["rust_lib_s3nomi_app v0.1.0 (edition = 2021)"]
        API["api::{client, payload, drm} + errors::S3nomiError"]
        Core["crypto_v3 + fs_security + session_core + transfer_engine + local_daemon"]
        DRM["drm::{vault, syntax, rasterizer, watermark}"]
        S3["s3_client::{cancel, sigv4, retry, types, data_plane, control_plane, wasm_http, xml} + s3_utils"]
    end

    subgraph SubCrate["s3nomi_inspection v0.1.0 (edition = 2024)"]
        Insp["inspection.rs (60+ Magic + Size-Scaled Entropy)"]
        Mime["mimetype (Patched Structural Matcher)"]
    end

    subgraph CryptoDeps["Cryptographic & Memory Safety"]
        Argon2["argon2 0.6.0"]
        Blake3["blake3 1.8.7"]
        ChaCha["chacha20poly1305 0.10.1"]
        HmacSha["hmac 0.12.1 + sha2 0.10.9"]
        Zeroize["zeroize 1.9.1"]
        Obfstr["obfstr 0.4.6"]
    end

    subgraph RasterDeps["DRM Typography & Rasterization"]
        Skrifa["skrifa 0.40.0"]
        AbGlyph["ab_glyph_rasterizer 0.1.10"]
    end

    subgraph NetDeps["Transport & Serialization"]
        FRB["flutter_rust_bridge 2.13.0"]
        Reqwest["reqwest 0.12.28 (rustls-tls)"]
        WasmWeb["wasm-bindgen 0.2.129 + js-sys 0.3.106"]
        QuickXml["quick-xml 0.42.0"]
        SerdeJson["serde 1.0.229 + serde_json 1.0.152"]
    end

    API --> Core
    API --> SubCrate
    Core --> CryptoDeps
    Core --> S3
    DRM --> CryptoDeps
    DRM --> RasterDeps
    S3 --> CryptoDeps
    S3 --> NetDeps
    SubCrate --> SerdeJson
```

### 10.2 Direct & Key Transitive Rust Dependencies (`rust/Cargo.toml` & `rust/Cargo.lock`)

| Crate | Declared Spec | Locked Version (`Cargo.lock`) | SHA-256 Checksum (`Cargo.lock`) | Target Scope | Primary Call Sites in `s3nomi_app` | Replacement / Verification Complexity |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `flutter_rust_bridge` | `=2.13.0` | `2.13.0` | `24a973d15b8fc7de9fb29cdfbec58a2ac41f6252492d3b882abfdc603e32b34f` | All (`cdylib`, `staticlib`, `wasm32`) | `rust/src/frb_generated.rs`, `#[frb]` macros across `api/*` | **High** — Generates C-ABI / Dart FFI & WebAssembly bindings. |
| `s3nomi_inspection` | `path = "s3nomi_inspection"` | `0.1.0` | Local workspace subcrate | All | `rust/src/api/payload.rs`, `rust/src/crypto_v3/canary.rs` | **Core Owned** — Shared byte-for-byte with `s3nomi` server gateway. |
| `argon2` | `0.6.0` (`alloc`, `zeroize`, no default) | `0.6.0` | `134c52ddac6d63c576bef8168db10c83c49c26444ecbc68060fef078925a901c` | All | `rust/src/crypto_v3/kdf.rs` (`derive_argon2id_key`) | **Medium** — RFC 9106 Argon2id v0x13 (`m=65536 KiB / 64 MiB, t=3, p=1`, `[profile.dev.package.argon2] opt-level = 3`). |
| `blake3` | `1.8.5` (`zeroize`) | `1.8.7` | `6d9e454fc11f76977dc803893aff6304ed33d6a26efae8696573bea74baa27ae` | All (Runtime + Build) | `crypto_v3/kdf.rs` (`derive_payload_key_v3`), `vault.rs` (`decrypt_vault_file`), `watermark.rs` (`WatermarkPayload::to_bytes`), `build.rs` | **Low** — Keyed PRF (`Hasher::new_keyed`) & 64-bit MAC. |
| `chacha20poly1305` | `0.10.1` | `0.10.1` | `10cd79432192d1c0f4e1a0fef9527696cc039165d729fb41b3f4f4f354c2dc35` | All (Runtime + Build) | `crypto_v3/stream_aead.rs` (`StreamEncryptorV3`, `StreamDecryptorV3`), `vault.rs` (`decrypt_vault_file`), `build.rs` | **Low** — RFC 8439 IETF AEAD (`96-bit` nonce, `128-bit` Poly1305 tag). |
| `zeroize` | `1.8` (`derive`) | `1.9.1` | `e13084392c5e4bc371903e2935a5eaeed24905a7511356b883835e18a78f6879` | All (Runtime + Build) | `crypto_v3/*`, `api/payload.rs` (`Zeroizing<Vec<u8>>`), `config.rs` (`ConnectionConfig`), `session_core/*`, `vault.rs`, `watermark.rs`, `build.rs` | **Trivial** — Volatile wipe + compiler fence. |
| `getrandom` | `0.2` (`js`) | `0.2.17` | `ff2abc00be7fca6ebc474524697ae276ad847ad0a6b3faa4bcb027e9a4614ad0` | All (Runtime) | `crypto_v3/kdf.rs` (16B salt, 8B base nonce, 12B nonce), `fs_security.rs` (`.part` suffix) | **Trivial** — OS CSPRNG (`getrandom` syscall / WebCrypto `crypto.getRandomValues`). |
| `obfstr` | `0.4.6` | `0.4.6` | `7cf5f1acbf6ef57cef9d127e72c4afd01d6b08692616fd09afad7f7807d6eb78` | All | `rust/src/drm/vault.rs` (`verify_runtime_integrity`) | **Trivial** — Compile-time stack-string XOR obfuscation. |
| `skrifa` | `0.40` | `0.40.0` | `7fbdfe3d2475fbd7ddd1f3e5cf8288a30eb3e5f95832829570cd88115a7434ac` | All | `rust/src/drm/rasterizer.rs` (`FontRef`, `OutlinePen`, glyph metrics) | **Medium** — Pure-Rust TrueType outline parser (Google Fonts `fontations`). |
| `ab_glyph_rasterizer` | `0.1.8` | `0.1.10` | `366ffbaa4442f4684d91e2cd7c5ea7c4ed8add41959a31447066e279e432b618` | All | `rust/src/drm/rasterizer.rs` (`Rasterizer::new`, coverage scanline callback) | **Low** — ~300 LOC pure-Rust anti-aliased Bezier coverage rasterizer. |
| `hmac` | `0.12` | `0.12.1` | `6c49c37c09c17a53d937dfbb742eb3a961d65a994e6bcdcf37e7399d0cc8ab5e` | All | `rust/src/s3_client/sigv4.rs` (`Hmac<Sha256>` SigV4 signing) | **Trivial** — RFC 2104 HMAC-SHA256. |
| `sha2` | `0.10` | `0.10.9` | `a7507d819769d01a365ab707794a4084392c824f54a7a6a7862f8c3d0892b283` | All | `rust/src/s3_utils.rs` (`sha256_hex` payload & canonical hash) | **Trivial** — FIPS 180-4 SHA-256. |
| `hex` | `0.4` | `0.4.3` | `7f24254aa9a54b5c858eaee2f5bccdb46aaf0e486a595ed5fd8f86ba55232a70` | All | `rust/src/s3_utils.rs` (`hex_encode`) | **Trivial** — Base16 lowercase encoding. |
| `quick-xml` | `0.42` | `0.42.0` | `41b1177fdf999d2321d3fb46ff47159d9c1fb9ad66a4879f8c50a0b504615e9b` | All | `rust/src/s3_client/xml.rs` (`walk_root_scoped_xml`, `parse_list_objects_page_xml`, `parse_list_buckets_xml_with_owner`) | **Low** — Zero-DOM streaming XML pull parser. |
| `serde` | `1.0` (`derive`) | `1.0.229` | `4148590afebada386688f18773da617792bf2ef03ffc1e4cbd2b1d45b023e0ba` | All | `rust/src/s3_client/types.rs` (`ManifestEntry`), `s3nomi_inspection` | **Low** — Used for `/_s3nomi/manifest` JSON deserialization. |
| `serde_json` | `1.0` | `1.0.152` | `1741ab7a6cc54a03a89b5d563ed60075c277d9e3cfa73ad0c1f23f23974703c6` | All | `rust/src/s3_client/control_plane.rs` (`get_bucket_manifest`), `s3nomi_inspection` | **Low** — Manifest JSON parsing & inspection validation. |
| `chrono` | `0.4` (`clock`, `std`, `wasmbind`) | `0.4.45` | `1aa79e62e7697b8e29b513a68abacf485adcd1fe8284a4316c5ae868e6633327` | All | `rust/src/s3_client/sigv4.rs` (SigV4 `%Y%m%dT%H%M%SZ`), `rust/src/s3_client/xml.rs` (`DateTime::parse_from_rfc3339`), `rust/src/transfer_engine/folder_ops.rs` | **Low** — UTC timestamp formatting & RFC 3339 parsing. |
| `url` | `2.5.9` | `2.5.9` | `f00cd2407bb42c0ef17be88d4cf020f5cceffd121665bac9b8b9493a369b3b1a` | All | `rust/src/s3_utils.rs`, `rust/src/s3_client/*` (`validate_endpoint`, SSRF host extraction) | **Low** — WHATWG URL parsing & SSRF host extraction. |
| `bytes` | `1.0` | `1.12.1` | `fc652a48c352aef3ea3aed32080501cf3ef6ed5da78602a020c991775b0aff04` | All | `rust/src/s3_client/*`, `rust/src/api/payload.rs` (`into_envelope_bytes_with_key` zero-copy retry body) | **Trivial** — Reference-counted byte slice. |
| `byteorder` | `1` | `1.5.0` | `1fd0f2584146f6f2ef48085050886acf353beff7305ebd1ae69500e27c67f64b` | `s3nomi_inspection` | `s3nomi_inspection` (`LittleEndian`/`BigEndian` header readers in `mimetype`) | **Trivial** — Replaced in std by `u32::from_le_bytes`. |
| `reqwest` | `0.12` (`blocking`, `rustls-tls`) | `0.12.28` | `eddd3ca559203180a307f12d114c268abf583f59b03cb906fd0b3ff8646c1147` | `[dependencies]` (`HeaderMap` on all targets; `blocking::Client` on `not(wasm32)`) | `rust/src/s3_client/*` (`reqwest::blocking::Client`, `HeaderMap`) | **Medium** — Native HTTP/1.1 + TLS (`rustls 0.23.46`) transport. |
| `dirs` | `7.0.0` | `7.0.0` | `8d57d423b3c82e89b9a24ca3091fee61f456a26edbd28d26c65906f4bc1dcd8f` | `[dependencies]` (active on `not(wasm32)`) | `rust/src/fs_security/downloads_dir.rs` (`get_platform_downloads_dir`) | **Trivial** — XDG / macOS / Windows `Downloads` directory lookup. |
| `libc` | `0.2` | `0.2.190` | `ce5d3ddc6d3fa000eb1536d85e147bfe31aacaba692ed6a876f95cb7c855be78` | `unix` | `rust/src/fs_security.rs` (`O_NOFOLLOW \| O_NONBLOCK`), `rust/src/local_daemon/process_tree.rs` (`kill`, `SIGTERM`, `SIGKILL`) | **Trivial** — POSIX syscall constants & process group signaling. |
| `wasm-bindgen` | `0.2` | `0.2.129` | `9bb54f33acc68fd454578d9820b0bde1a1a3d17aa17bb7b6595806d02886d409` | `wasm32` | `rust/src/s3_client/wasm_http.rs`, `rust/src/transfer_engine/wasm_dom_download.rs` | **Medium** — WASM/JS interface types & `JsCast`. |
| `js-sys` | `0.3` | `0.3.106` | `7883d941dae510fb2d978fc3fe018c71c9e2892fd38854de3e8b92c2e5ad9cc5` | `wasm32` | `rust/src/s3_client/wasm_http.rs` (`Reflect`, `Uint8Array`, `ArrayBuffer`), `rust/src/s3_client/cancel.rs` (`SharedArrayBuffer`, `Int32Array`, `Atomics.wait`) | **Low** — ECMAScript standard built-in bindings. |
| `web-sys` | Transitive (`0.3` via FRB) | `0.3.106` | `88261b9deccee56594c11a3460c462c41f58d148598fe70ad77070126a68aba4` | `wasm32` (Transitive) | Transitive browser bindings via `flutter_rust_bridge` | **Low** — Browser DOM & Worker bindings. |

---

## 11. Flutter & Dart Dependency Architecture (`pubspec.yaml` & `pubspec.lock`)

| Package | Declared Spec (`pubspec.yaml`) | Locked Version (`pubspec.lock`) | SHA-256 Checksum (`pubspec.lock`) | Role & Call Sites in `lib/` | Replacement Complexity |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `flutter` / `flutter_localizations` | `sdk: flutter` | SDK (`>=3.47.0`, Dart `^3.13.0`) | SDK Built-in | Core widget/rendering engine (`flutter/widgets.dart`), `RawImage`, `Semantics`, `l10n` (`en`, `es`) | **Core Framework**. |
| `material_ui` | `^1.11.0` | `1.11.0` | `474c135fd46b56ff1d35ca982155e8863d28fbc6464d1192acf4ee53a738680e` | Decoupled Material 3 package (`lib/src/shells/material_shell.dart`, views, dialogs; replaces direct `package:flutter/material.dart`) | **Core UI Package**. |
| `cupertino_ui` | `^1.1.6` | `1.1.6` | `369e39a1c5c030a6212589c3da1809920b1c2cfade7b02aade7695bfa4b88c3a` | Decoupled Cupertino package (`lib/src/shells/cupertino_shell.dart`, adaptive widgets; replaces direct `package:flutter/cupertino.dart`) | **Core UI Package**. |
| `flutter_rust_bridge` | `2.13.0` | `2.13.0` | `ec69331e2335ab4d456c0a9fc700892c2c85b72b9c0cb39df3ecfe8833d5d5c8` | `lib/src/rust/frb_generated.dart` (Dart-side FFI / WebAssembly runtime) | **High** — Paired with Rust `flutter_rust_bridge = 2.13.0`. |
| `rust_lib_s3nomi_app` | `path: rust_builder` | `0.0.1` | Local Cargokit plugin (`rust_builder/`) | Builds and links `rust/` crate on Linux, macOS, Windows, Android, iOS, and Web | **Core Owned**. |
| `fluent_ui` | `^4.16.1` | `4.17.0` | `4482326e3d4881f59b4a42e9c608b2be3171cd00fa181f51b6b0dd63bd786a0f` | `lib/src/shells/fluent_shell.dart` and Fluent branches across views/adaptive widgets | **Medium** — Windows 11 Fluent Design System widgets. |
| `cupertino_icons` | `^1.0.8` | `1.0.9` | `41e005c33bd814be4d3096aff55b1908d419fde52ca656c8c47719ec745873cd` | `lib/src/shells/cupertino_shell.dart` and Cupertino icon glyphs across views | **Trivial** — SF Symbols icon font asset. |
| `file_picker` | `^13.1.0` | `13.3.3` | `079dc46b753abbddb7f77cd87e6ed9ecc62902580707514568321bdf8e050a86` | `lib/src/transfers/explorer_transfer_controller.dart`, `lib/src/views/upload_studio/payload_studio_controller.dart` | **Low** — Native OS file/directory chooser dialogs. |
| `desktop_drop` | `^0.8.4` | `0.8.4` | `47ded09c85909edfed644fd4cbb5051b040d0aed5c79e7e062ea4b3b7156dbe4` | `lib/src/views/explorer/explorer_drop_handler.dart`, `lib/src/views/bucket_explorer_view.dart` (`DropTarget` OS drag-and-drop ingestion) | **Low** — Desktop drag-and-drop target plugin. |
| `shared_preferences` | `^2.3.5` | `2.5.6` | `1e85e0dccf5b4a016077fea7dfbb4a7cb39c759ac1596fcf60c06deadb7da91f` | `lib/src/utils/app_persistence.dart` (non-secret UI & profile preferences only; secrets use `NativeKeychainBridge`) | **Low** — Cross-platform non-secret preference store. |
| `intl` | Transitive (`flutter_localizations`) | `0.20.3` | `1ca20c894b1717686a2319b8548763d812bc0aabdac580420a44c5178c57a867` | `lib/src/l10n/app_localizations*.dart` (`en`, `es` message formatting) | **Low** — Official Dart internationalization library. |
| `crypto` | `^3.0.7` | `3.0.8` | `e3626ae6270383c9e3a549f34c9e4cd26c09ae6a9adaab2bf4737a00340efdc4` | `test/support/s3_mock_engine.dart` (AWS SigV4 HMAC-SHA256 verification) & digest helpers | **Trivial** — Pure-Dart SHA/HMAC. |
| `collection` | `^1.19.1` | `1.19.1` | `2f5709ae4d3d59dd8f7cd309b4e023046b57d8a6c82130785d2b0e5868084e76` | Equality and list utilities across view models | **Trivial** — Standard Dart collection extensions. |
| `ffi` | Transitive | `2.2.0` | `6d7fd89431262d8f3125e81b50d3847a091d846eafcd4fdb88dd06f36d705a45` | Used by `flutter_rust_bridge` native C-ABI marshaling & `test/support/test_rust_lib.dart` `flock` locking | **Low** — Official `dart:ffi` allocation utilities. |
| `web` | Transitive | `1.1.2` | `e119e82ac4795c7925103b7cf3768191f33941b99e7ccffbd6c645201d9f606b` | `lib/src/utils/web/*.dart` (typed `dart:js_interop` DOM/FSA bindings) | **Trivial** — Official `dart:js_interop` DOM bindings. |

---

# Part III: Macro-Free Wire & Binary Codec Specifications

## 12. Macro-Free Binary & Wire Codecs

Every binary format produced or consumed by `s3nomi_app` is parsed and serialized **without derive macros**, using explicit big-endian/fixed-offset slice arithmetic (`EnvelopeHeaderV3::encode`/`decode` in `rust/src/crypto_v3/header.rs`, `WatermarkPayload::to_bytes`/`from_bytes` in `rust/src/drm/watermark.rs`, and 4-share XOR reconstruction in `rust/src/drm/vault.rs`). The standalone reference codecs below mirror those exact production byte layouts so that every byte offset is directly bridged to formal verification in Part IV (`Section 15.6`; note that `WatermarkPayload::new` normalizes empty tenants to `"anonymous-tenant"` so emitted `S3WM` frames always satisfy `1 <= tenant_len <= 256` and exact length `22 + tenant_len`, whereas `WatermarkPayload::from_bytes` also tolerates `tenant_len == 0` / trailing bytes on untrusted inputs).

### 12.1 ChaCha20-Poly1305 32-Byte Header / 48-Byte Single-Frame v3 Envelope Codec (`rust/src/crypto_v3/header.rs`, `rust/src/api/payload.rs`)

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
/// Formally verified in Section 15.6 (`exec_parse_envelope_v3_frame`) against `spec_parse_envelope_v3` (Section 14.1).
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

### 12.2 Forensic Watermark (`S3WM`) Binary Frame & Blue-Channel LSB Codec (`rust/src/drm/watermark.rs`)

```rust
pub const WATERMARK_MAGIC: &[u8; 4] = b"S3WM";
pub const MAX_WATERMARK_TENANT_BYTES: usize = 256;
pub const MIN_WATERMARK_PAYLOAD_LEN: usize = 4 + 2 + 1 + 8 + 8; // 23 bytes (22 bytes if 0-len tenant)
pub const MAX_WATERMARK_PAYLOAD_LEN: usize = 4 + 2 + MAX_WATERMARK_TENANT_BYTES + 8 + 8; // 278 bytes

/// Serializes an S3WM forensic payload:
/// [b"S3WM": 4B][tenant_len: u16 BE][tenant_utf8: N B][timestamp: u64 BE][mac: 8B]
/// Formally modeled by `spec_serialize_watermark` (Section 14.2).
pub fn serialize_watermark_payload(
    tenant_bytes: &[u8],
    timestamp: u64,
    wm_key: &[u8; 32],
) -> Vec<u8> {
    let tenant_len = tenant_bytes.len().min(MAX_WATERMARK_TENANT_BYTES);
    let mut payload = Vec::with_capacity(4 + 2 + tenant_len + 8 + 8);
    payload.extend_from_slice(WATERMARK_MAGIC);
    payload.extend_from_slice(&(tenant_len as u16).to_be_bytes());
    payload.extend_from_slice(&tenant_bytes[..tenant_len]);
    payload.extend_from_slice(&timestamp.to_be_bytes());

    let mut hasher = blake3::Hasher::new_keyed(wm_key);
    hasher.update(&payload);
    let mac = hasher.finalize();
    payload.extend_from_slice(&mac.as_bytes()[0..8]);
    payload
}

/// Pure structural parser for an S3WM forensic watermark payload.
/// Formally verified in Section 15.6 (`exec_parse_watermark_payload`) against `spec_parse_watermark` (Section 14.2).
pub struct ParsedWatermark<'a> {
    pub tenant: &'a [u8],
    pub timestamp: u64,
    pub mac: &'a [u8; 8],
}

pub fn parse_watermark_payload(buf: &[u8]) -> Result<ParsedWatermark<'_>, &'static str> {
    if buf.len() < MIN_WATERMARK_PAYLOAD_LEN {
        return Err("Watermark frame shorter than 23-byte minimum");
    }
    if &buf[0..4] != WATERMARK_MAGIC {
        return Err("Watermark magic mismatch (expected S3WM)");
    }
    let tenant_len = u16::from_be_bytes([buf[4], buf[5]]) as usize;
    if tenant_len < 1 || tenant_len > MAX_WATERMARK_TENANT_BYTES || buf.len() != 22 + tenant_len {
        return Err("Watermark tenant length out of bounds or frame length mismatch");
    }
    let tenant = &buf[6..6 + tenant_len];
    let ts_bytes: [u8; 8] = buf[6 + tenant_len..14 + tenant_len].try_into().unwrap();
    let timestamp = u64::from_be_bytes(ts_bytes);
    let mac: &[u8; 8] = buf[14 + tenant_len..22 + tenant_len].try_into().unwrap();
    Ok(ParsedWatermark { tenant, timestamp, mac })
}

/// Deterministic pixel index for bit `bit_counter` in `[0, total_bits)` across `total_pixels`.
/// Formally verified free of overflow and equal to `spec_watermark_pixel_index` in Section 15.6.
#[inline]
pub const fn watermark_pixel_index(
    bit_counter: usize,
    total_bits: usize,
    total_pixels: usize,
) -> usize {
    let denom = total_bits + 1;
    let raw_stride = total_pixels / denom;
    let stride = if raw_stride < 1 { 1 } else { raw_stride };
    (bit_counter * stride) % total_pixels
}
```

### 12.3 Compile-Time 4-Share XOR Key Reconstructor (`rust/src/drm/vault.rs`)

```rust
/// Reconstructs the 256-bit DRM master key at runtime from 4 deterministic keyed-BLAKE3 XOR shares
/// emitted by `rust/build.rs` inside `#[inline(never)]` black-boxed functions.
/// Formally verified in Section 15.6 (`exec_reconstruct_xor_4_shares`) & Section 15.2 (`theorem_xor_4_share_reconstruction_exact`).
pub fn reconstruct_xor_4_shares(
    s1: [u8; 32],
    s2: [u8; 32],
    s3: [u8; 32],
    s4: [u8; 32],
) -> zeroize::Zeroizing<[u8; 32]> {
    let mut key = zeroize::Zeroizing::new([0u8; 32]);
    let mut i = 0;
    while i < 32 {
        key[i] = s1[i] ^ s2[i] ^ s3[i] ^ s4[i];
        i += 1;
    }
    key
}
```

---

# Part IV: Reference Formal Verification Model (Verus)

> **Scope Note:** Parts IV and V provide the **reference formal specification (Verus SMT proofs)** and **target seL4 Microkit enclave decomposition** corresponding to `s3nomi_app`'s pure-Rust codecs and isolation boundaries, paired with the workspace-grounded Master Invariant Catalog (`Section 18`). Every `spec`, `proof`, and `exec` item in Sections 14 and 15 is verified directly by `verus` (`0.2026.08.09`, `48 verified, 0 errors`).

## 13. Verification Boundary & Trusted Computing Base (TCB)

To model high-assurance mathematical guarantees over client-side cryptography, wire parsing, anti-exfiltration watermarking, and multi-isolate transfer safety without requiring SMT proofs over the Flutter Skia/Impeller GPU engine or OS socket syscalls, `s3nomi_app` partitions its architecture into a **Pure-Rust Verifiable Core** and an **Unverified I/O & Presentation Shell**:

```mermaid
flowchart TB
    subgraph VerifiedCore["Formally Modeled Pure-Rust Core (Verus — Zero I/O, Panic-Free)"]
        V1["Wire Frame Specifications & Bijection Proofs<br/>- S3nomi v3 32B-Header / 48B Envelope & STREAM Nonce (14.1)<br/>- S3WM Forensic Watermark Frame (14.2)<br/>- 4-Share XOR Key Reconstruction Bijection (15.2)"]
        V2["Verus Functional & Executable Codec Proofs<br/>- In-Place copy_within(0..N, 32) v3 Shift Preservation (15.1)<br/>- LSB Blue-Channel Stride Injection & Non-Collision (15.3, 15.4)<br/>- Prefix Overlap & Exec Codec Refinement (15.5, 15.6)"]
    end

    subgraph TCB["Trusted Cryptographic & Runtime Primitives (Audited TCB)"]
        T1["RustCrypto AEAD & KDF<br/>argon2 0.6.0 | blake3 1.8.7 | chacha20poly1305 0.10.1 | zeroize 1.9.1"]
        T2["OS & Browser Syscall Boundary<br/>O_NOFOLLOW + (dev, ino) | getrandom | reqwest / Sync XHR | Atomics.wait"]
    end

    subgraph PresentationShell["Flutter / Dart Presentation & Isolate Shell"]
        P1["MaterialShell | CupertinoShell | FluentShell"]
        P2["TransferWorkerPoolLimiter (maxGlobalWorkers = 4)"]
        P3["SecureCodeView (RawImage + ExcludeSemantics)"]
    end

    PresentationShell -->|FFI / FRB v2.13.0| VerifiedCore
    VerifiedCore --> TCB
```

---

## 14. Bidirectional Wire Frame Specifications in Verus

We specify both the **32-Byte Header / 48-Byte Overhead S3nomi v3 Envelope & STREAM Nonce Counter** (`rust/src/crypto_v3/header.rs`) and the **`S3WM` Forensic Watermark Frame** (`rust/src/drm/watermark.rs`) as Verus `Seq<u8>` slice specifications, proving:
1. **Parse-Serialize Round-Trip Identity:** $\forall \text{msg}.\; \text{parse}(\text{serialize}(\text{msg})) == \text{Some}(\text{msg})$.
2. **Canonical Unambiguous Serialization (Non-Malleability):** $\forall b.\; \text{parse}(b) == \text{Some}(\text{msg}) \implies \text{serialize}(\text{msg}) == b$.
3. **STREAM Nonce Counter Injectivity:** Distinct `(chunk_index, is_final)` pairs in `[0..=0x7FFF_FFFF] x {0, 1}` never collide under `(chunk_index << 1) | is_final`.
4. **Panic-Freedom & Arithmetic Overflow Safety:** Every slice index is statically bounded within `0..buf.len()`.

```rust
use vstd::prelude::*;

verus! {

// ============================================================================
// 14.1 S3nomi v3 Envelope Combinator:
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

// ============================================================================
// 14.2 S3WM Forensic Watermark Frame Combinator:
//      [Magic "S3WM": 4B][tenant_len: u16 BE][tenant: N B][timestamp: u64 BE][mac: 8B]
// ============================================================================

pub struct SpecWatermarkFrame {
    pub tenant: Seq<u8>,  // 1 <= len <= 256
    pub timestamp: u64,
    pub mac: Seq<u8>,     // len == 8
}

pub open spec fn spec_watermark_magic() -> Seq<u8> {
    seq![0x53u8, 0x33u8, 0x57u8, 0x4Du8]
}

pub open spec fn well_formed_watermark(w: SpecWatermarkFrame) -> bool {
    &&& 1 <= w.tenant.len() <= 256
    &&& w.mac.len() == 8
}

pub open spec fn u16_be_seq(v: u16) -> Seq<u8> {
    seq![((v >> 8) & 0xFF) as u8, (v & 0xFF) as u8]
}

pub open spec fn parse_u16_be_seq(s: Seq<u8>) -> u16
    recommends s.len() == 2
{
    (((s[0] as u16) << 8) | (s[1] as u16))
}

pub proof fn lemma_u16_be_roundtrip(v: u16, s: Seq<u8>)
    requires
        s.len() == 2,
    ensures
        parse_u16_be_seq(u16_be_seq(v)) == v,
        u16_be_seq(parse_u16_be_seq(s)) =~= s,
{
    let b0 = s[0];
    let b1 = s[1];
    assert((((((v >> 8) & 0xFF) as u8 as u16) << 8) | (((v & 0xFF) as u8) as u16)) == v) by (bit_vector);
    assert(((((((b0 as u16) << 8) | (b1 as u16)) >> 8) & 0xFF) as u8) == b0) by (bit_vector);
    assert((((((b0 as u16) << 8) | (b1 as u16)) & 0xFF) as u8) == b1) by (bit_vector);
}

pub open spec fn u64_be_seq(v: u64) -> Seq<u8> {
    seq![
        ((v >> 56) & 0xFF) as u8,
        ((v >> 48) & 0xFF) as u8,
        ((v >> 40) & 0xFF) as u8,
        ((v >> 32) & 0xFF) as u8,
        ((v >> 24) & 0xFF) as u8,
        ((v >> 16) & 0xFF) as u8,
        ((v >> 8) & 0xFF) as u8,
        (v & 0xFF) as u8,
    ]
}

pub open spec fn parse_u64_be_seq(s: Seq<u8>) -> u64
    recommends s.len() == 8
{
    ((s[0] as u64) << 56)
        | ((s[1] as u64) << 48)
        | ((s[2] as u64) << 40)
        | ((s[3] as u64) << 32)
        | ((s[4] as u64) << 24)
        | ((s[5] as u64) << 16)
        | ((s[6] as u64) << 8)
        | (s[7] as u64)
}

pub proof fn lemma_u64_be_roundtrip(v: u64, s: Seq<u8>)
    requires
        s.len() == 8,
    ensures
        parse_u64_be_seq(u64_be_seq(v)) == v,
        u64_be_seq(parse_u64_be_seq(s)) =~= s,
{
    let b0 = s[0];
    let b1 = s[1];
    let b2 = s[2];
    let b3 = s[3];
    let b4 = s[4];
    let b5 = s[5];
    let b6 = s[6];
    let b7 = s[7];
    assert((
        ((((v >> 56) & 0xFF) as u8 as u64) << 56)
        | ((((v >> 48) & 0xFF) as u8 as u64) << 48)
        | ((((v >> 40) & 0xFF) as u8 as u64) << 40)
        | ((((v >> 32) & 0xFF) as u8 as u64) << 32)
        | ((((v >> 24) & 0xFF) as u8 as u64) << 24)
        | ((((v >> 16) & 0xFF) as u8 as u64) << 16)
        | ((((v >> 8) & 0xFF) as u8 as u64) << 8)
        | (((v & 0xFF) as u8) as u64)
    ) == v) by (bit_vector);

    let p = ((b0 as u64) << 56)
        | ((b1 as u64) << 48)
        | ((b2 as u64) << 40)
        | ((b3 as u64) << 32)
        | ((b4 as u64) << 24)
        | ((b5 as u64) << 16)
        | ((b6 as u64) << 8)
        | (b7 as u64);
    assert((((p >> 56) & 0xFF) as u8) == b0) by (bit_vector)
        requires p == (((b0 as u64) << 56) | ((b1 as u64) << 48) | ((b2 as u64) << 40) | ((b3 as u64) << 32) | ((b4 as u64) << 24) | ((b5 as u64) << 16) | ((b6 as u64) << 8) | (b7 as u64));
    assert((((p >> 48) & 0xFF) as u8) == b1) by (bit_vector)
        requires p == (((b0 as u64) << 56) | ((b1 as u64) << 48) | ((b2 as u64) << 40) | ((b3 as u64) << 32) | ((b4 as u64) << 24) | ((b5 as u64) << 16) | ((b6 as u64) << 8) | (b7 as u64));
    assert((((p >> 40) & 0xFF) as u8) == b2) by (bit_vector)
        requires p == (((b0 as u64) << 56) | ((b1 as u64) << 48) | ((b2 as u64) << 40) | ((b3 as u64) << 32) | ((b4 as u64) << 24) | ((b5 as u64) << 16) | ((b6 as u64) << 8) | (b7 as u64));
    assert((((p >> 32) & 0xFF) as u8) == b3) by (bit_vector)
        requires p == (((b0 as u64) << 56) | ((b1 as u64) << 48) | ((b2 as u64) << 40) | ((b3 as u64) << 32) | ((b4 as u64) << 24) | ((b5 as u64) << 16) | ((b6 as u64) << 8) | (b7 as u64));
    assert((((p >> 24) & 0xFF) as u8) == b4) by (bit_vector)
        requires p == (((b0 as u64) << 56) | ((b1 as u64) << 48) | ((b2 as u64) << 40) | ((b3 as u64) << 32) | ((b4 as u64) << 24) | ((b5 as u64) << 16) | ((b6 as u64) << 8) | (b7 as u64));
    assert((((p >> 16) & 0xFF) as u8) == b5) by (bit_vector)
        requires p == (((b0 as u64) << 56) | ((b1 as u64) << 48) | ((b2 as u64) << 40) | ((b3 as u64) << 32) | ((b4 as u64) << 24) | ((b5 as u64) << 16) | ((b6 as u64) << 8) | (b7 as u64));
    assert((((p >> 8) & 0xFF) as u8) == b6) by (bit_vector)
        requires p == (((b0 as u64) << 56) | ((b1 as u64) << 48) | ((b2 as u64) << 40) | ((b3 as u64) << 32) | ((b4 as u64) << 24) | ((b5 as u64) << 16) | ((b6 as u64) << 8) | (b7 as u64));
    assert(((p & 0xFF) as u8) == b7) by (bit_vector)
        requires p == (((b0 as u64) << 56) | ((b1 as u64) << 48) | ((b2 as u64) << 40) | ((b3 as u64) << 32) | ((b4 as u64) << 24) | ((b5 as u64) << 16) | ((b6 as u64) << 8) | (b7 as u64));
}

pub open spec fn spec_serialize_watermark(w: SpecWatermarkFrame) -> Seq<u8>
    recommends well_formed_watermark(w)
{
    spec_watermark_magic()
        .add(u16_be_seq(w.tenant.len() as u16))
        .add(w.tenant)
        .add(u64_be_seq(w.timestamp))
        .add(w.mac)
}

pub open spec fn spec_parse_watermark(buf: Seq<u8>) -> Option<SpecWatermarkFrame> {
    if buf.len() < 23 {
        None
    } else if buf.subrange(0, 4) != spec_watermark_magic() {
        None
    } else {
        let tenant_len = parse_u16_be_seq(buf.subrange(4, 6)) as int;
        if tenant_len < 1 || tenant_len > 256 || buf.len() != 22 + tenant_len {
            None
        } else {
            Some(SpecWatermarkFrame {
                tenant: buf.subrange(6, 6 + tenant_len),
                timestamp: parse_u64_be_seq(buf.subrange(6 + tenant_len, 14 + tenant_len)),
                mac: buf.subrange(14 + tenant_len, 22 + tenant_len),
            })
        }
    }
}

pub proof fn theorem_watermark_roundtrip_bijection(w: SpecWatermarkFrame, wire: Seq<u8>)
    requires
        well_formed_watermark(w),
    ensures
        spec_parse_watermark(spec_serialize_watermark(w)) == Some(w),
        spec_parse_watermark(wire).is_some() ==> (
            spec_serialize_watermark(spec_parse_watermark(wire).unwrap()) == wire
        ),
{
    let n = w.tenant.len() as int;
    let s = spec_serialize_watermark(w);
    let len_bytes = u16_be_seq(w.tenant.len() as u16);
    let ts_bytes = u64_be_seq(w.timestamp);
    lemma_u16_be_roundtrip(w.tenant.len() as u16, len_bytes);
    lemma_u64_be_roundtrip(w.timestamp, ts_bytes);

    assert(s.len() == 22 + n);
    assert(s.subrange(0, 4) =~= spec_watermark_magic());
    assert(s.subrange(4, 6) =~= len_bytes);
    assert(s.subrange(6, 6 + n) =~= w.tenant);
    assert(s.subrange(6 + n, 14 + n) =~= ts_bytes);
    assert(s.subrange(14 + n, 22 + n) =~= w.mac);

    if spec_parse_watermark(wire).is_some() {
        let parsed = spec_parse_watermark(wire).unwrap();
        let tn = parse_u16_be_seq(wire.subrange(4, 6)) as int;
        lemma_u16_be_roundtrip(0u16, wire.subrange(4, 6));
        lemma_u64_be_roundtrip(0u64, wire.subrange(6 + tn, 14 + tn));
        assert(parsed.tenant.len() as u16 == parse_u16_be_seq(wire.subrange(4, 6)));
        let rebuilt = spec_serialize_watermark(parsed);
        assert(rebuilt =~= wire);
    }
}

} // verus!
```

---

## 15. Functional Correctness Proofs with Verus

Beyond wire framing, Verus verifies five critical algorithmic invariants of `s3nomi_app` (Sections 15.1–15.5) and connects them directly to the executable Rust `exec` codecs from Part III (Section 15.6):

### 15.1 In-Place `copy_within` v3 Envelope Shift Preservation Proof (`rust/src/crypto_v3/stream_aead.rs`, `rust/src/api/payload.rs`)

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
// 15.2 4-Share XOR Split-Key Reconstruction Identity Proof (drm/vault.rs)
// ============================================================================

pub proof fn theorem_xor_4_share_reconstruction_exact(
    master: u8,
    s1: u8,
    s2: u8,
    s3: u8,
)
    ensures ({
        let s4 = master ^ s1 ^ s2 ^ s3;
        (s1 ^ s2 ^ s3 ^ s4) == master
    })
{
    assert((s1 ^ s2 ^ s3 ^ (master ^ s1 ^ s2 ^ s3)) == master) by (bit_vector);
}

// ============================================================================
// 15.3 Blue-Channel LSB Watermark Bit Injection & Extraction Identity Proof
// ============================================================================

pub proof fn theorem_blue_channel_lsb_embed_extract_identity(blue_byte: u8, bit: u8)
    requires
        bit == 0 || bit == 1,
    ensures ({
        let embedded = (blue_byte & 0xFEu8) | bit;
        &&& (embedded & 1u8) == bit
        // Upper 7 bits of the Blue channel are completely unaltered:
        &&& (embedded & 0xFEu8) == (blue_byte & 0xFEu8)
    })
{
    assert((((blue_byte & 0xFEu8) | bit) & 1u8) == bit) by (bit_vector)
        requires bit == 0 || bit == 1;
    assert((((blue_byte & 0xFEu8) | bit) & 0xFEu8) == (blue_byte & 0xFEu8)) by (bit_vector)
        requires bit == 0 || bit == 1;
}

// ============================================================================
// 15.4 Watermark Stride Non-Collision Proof (drm/watermark.rs)
//      When total_pixels >= total_bits + 1 (e.g., total_pixels >= 2241 for the
//      maximum 278-byte / 2240-bit S3WM frame, or >= 201 for the minimum
//      23-byte / 200-bit frame), every bit_counter in 0..total_bits maps to a
//      strictly distinct pixel index without wrap-around.
// ============================================================================

pub open spec fn spec_watermark_pixel_index(
    bit_counter: int,
    total_bits: int,
    total_pixels: int,
) -> int
    recommends
        total_bits > 0,
        total_pixels >= total_bits + 1,
        0 <= bit_counter < total_bits,
{
    let stride = total_pixels / (total_bits + 1);
    (bit_counter * stride) % total_pixels
}

pub proof fn theorem_watermark_stride_injective(
    i: int,
    j: int,
    total_bits: int,
    total_pixels: int,
)
    requires
        total_bits > 0,
        total_pixels >= total_bits + 1,
        0 <= i < j < total_bits,
    ensures
        spec_watermark_pixel_index(i, total_bits, total_pixels)
            != spec_watermark_pixel_index(j, total_bits, total_pixels),
{
    let denom = total_bits + 1;
    let stride = total_pixels / denom;
    assert(stride >= 1) by (nonlinear_arith)
        requires stride == total_pixels / denom, total_pixels >= denom, denom >= 2;
    assert(j * stride <= (total_bits - 1) * stride) by (nonlinear_arith)
        requires j <= total_bits - 1, stride >= 1;
    assert((total_bits - 1) * stride < denom * stride) by (nonlinear_arith)
        requires denom == total_bits + 1, stride >= 1;
    assert(denom * stride <= total_pixels) by (nonlinear_arith)
        requires stride == total_pixels / denom, denom >= 2;
    assert(0 <= i * stride < j * stride < total_pixels) by (nonlinear_arith)
        requires 0 <= i < j, stride >= 1, j * stride < total_pixels;
    assert((i * stride) % total_pixels == i * stride) by (nonlinear_arith)
        requires 0 <= i * stride < total_pixels;
    assert((j * stride) % total_pixels == j * stride) by (nonlinear_arith)
        requires 0 <= j * stride < total_pixels;
}

// ============================================================================
// 15.5 Prefix Overlap Reflexivity, Symmetry & Descendant Containment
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
// 15.6 Executable (`exec`) Codec Verification Bridging Part III & Part IV
//      Proves panic-freedom, absence of arithmetic overflow, and exact
//      refinement between the Part III `exec` codecs and Part IV `spec` models.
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

pub struct ExecParsedWatermark<'a> {
    pub tenant: &'a [u8],
    pub timestamp: u64,
    pub mac: &'a [u8],
}

pub fn exec_parse_watermark_payload<'a>(buf: &'a [u8]) -> (res: Option<ExecParsedWatermark<'a>>)
    ensures
        spec_parse_watermark(buf@).is_none() ==> res.is_none(),
        spec_parse_watermark(buf@).is_some() ==> (
            res.is_some()
            && res.unwrap().tenant@ == spec_parse_watermark(buf@).unwrap().tenant
            && res.unwrap().timestamp == spec_parse_watermark(buf@).unwrap().timestamp
            && res.unwrap().mac@ == spec_parse_watermark(buf@).unwrap().mac
        ),
{
    if buf.len() < 23 {
        return None;
    }
    if buf[0] != 0x53u8 || buf[1] != 0x33u8 || buf[2] != 0x57u8 || buf[3] != 0x4Du8 {
        assert(buf@.subrange(0, 4) != spec_watermark_magic());
        return None;
    }
    assert(buf@.subrange(0, 4) =~= spec_watermark_magic());
    let tenant_len_u16: u16 = ((buf[4] as u16) << 8) | (buf[5] as u16);
    assert(tenant_len_u16 == parse_u16_be_seq(buf@.subrange(4, 6)));
    let tenant_len: usize = tenant_len_u16 as usize;
    if tenant_len < 1 || tenant_len > 256 || buf.len() != 22 + tenant_len {
        return None;
    }
    let tenant = vstd::slice::slice_subrange(buf, 6, 6 + tenant_len);
    let ts_slice = vstd::slice::slice_subrange(buf, 6 + tenant_len, 14 + tenant_len);
    let timestamp: u64 = ((ts_slice[0] as u64) << 56)
        | ((ts_slice[1] as u64) << 48)
        | ((ts_slice[2] as u64) << 40)
        | ((ts_slice[3] as u64) << 32)
        | ((ts_slice[4] as u64) << 24)
        | ((ts_slice[5] as u64) << 16)
        | ((ts_slice[6] as u64) << 8)
        | (ts_slice[7] as u64);
    assert(timestamp == parse_u64_be_seq(buf@.subrange(6 + tenant_len as int, 14 + tenant_len as int)));
    let mac = vstd::slice::slice_subrange(buf, 14 + tenant_len, 22 + tenant_len);
    Some(ExecParsedWatermark { tenant, timestamp, mac })
}

pub fn exec_watermark_pixel_index(
    bit_counter: usize,
    total_bits: usize,
    total_pixels: usize,
) -> (idx: usize)
    requires
        usize::BITS == 64,
        0 < total_bits <= 2240,
        bit_counter < total_bits,
        0 < total_pixels <= 8192 * 8192,
    ensures
        idx < total_pixels,
        total_pixels >= total_bits + 1 ==> (
            idx as int == spec_watermark_pixel_index(
                bit_counter as int,
                total_bits as int,
                total_pixels as int,
            )
        ),
{
    let denom = total_bits + 1;
    let raw_stride = total_pixels / denom;
    let stride = if raw_stride < 1 { 1 } else { raw_stride };
    assert(raw_stride <= total_pixels) by (nonlinear_arith)
        requires raw_stride == total_pixels / denom, denom >= 2;
    assert(stride <= total_pixels);
    assert(bit_counter * stride <= 2240 * (8192 * 8192)) by (nonlinear_arith)
        requires bit_counter < 2240, stride <= total_pixels, total_pixels <= 8192 * 8192;
    if total_pixels >= total_bits + 1 {
        assert(raw_stride >= 1) by (nonlinear_arith)
            requires raw_stride == total_pixels / denom, total_pixels >= denom, denom >= 2;
        assert(stride == raw_stride);
    }
    (bit_counter * stride) % total_pixels
}

pub fn exec_reconstruct_xor_4_shares(
    s1: &[u8; 32],
    s2: &[u8; 32],
    s3: &[u8; 32],
    s4: &[u8; 32],
) -> (key: [u8; 32])
    ensures
        forall|k: int| 0 <= k < 32 ==> #[trigger] key@[k] == (s1@[k] ^ s2@[k] ^ s3@[k] ^ s4@[k]),
{
    let mut key: [u8; 32] = [0u8; 32];
    let mut i: usize = 0;
    while i < 32
        invariant
            0 <= i <= 32,
            forall|k: int| 0 <= k < i as int ==> #[trigger] key@[k] == (s1@[k] ^ s2@[k] ^ s3@[k] ^ s4@[k]),
        decreases 32 - i,
    {
        key[i] = s1[i] ^ s2[i] ^ s3[i] ^ s4[i];
        i += 1;
    }
    key
}

} // verus!
```

---

# Part V: Target seL4 Client Enclave Projection & Master Invariant Matrix

## 16. Target seL4 Microkit Client Enclave Projection

> **Architectural Projection Note:** On standard desktop, mobile, and browser targets, `s3nomi_app` runs as an OS/Browser Flutter + Rust FFI process (`reqwest::blocking` / Sync XHR, `std::fs`, `dart:isolate`). This section projects how `s3nomi_app`'s module boundaries map onto five hardware-isolated **seL4 Microkit Protection Domains (PDs)** for high-assurance workstation or kiosk deployments:

```mermaid
flowchart TB
    subgraph seL4Client["seL4 Microkit Client Enclave Topology (5 Protection Domains)"]
        direction TB
        PD1["PD 1: UI_Compositor_PD (Unprivileged Presentation)<br/>- Runs Flutter/Shell UI & Input Event Loop<br/>- Zero access to Vault Keys, Credentials, or Plaintext Source<br/>- Reads only watermarked RGBA8888 Framebuffer Region"]
        
        PD2["PD 2: Crypto_Vault_PD (High-Assurance Key & AEAD Enclave)<br/>- Owns Argon2id Master Key & ConnectionConfig in isolated RAM<br/>- Executes BLAKE3 Subkey KDF & ChaCha20-Poly1305 In-Place<br/>- Enforces s3nomi_inspection Size-Scaled Entropy & Magic Gate"]

        PD3["PD 3: DRM_Raster_PD (Anti-Exfiltration Viewport Enclave)<br/>- Holds 4-Share XOR Vault Key & Watermark Key<br/>- Decrypts EncryptedVaultFile, Tokenizes Rust Syntax, Skrifa Rasterizes<br/>- Embeds S3WM Blue-LSB MAC into shared RGBA Framebuffer"]

        PD4["PD 4: S3_SigV4_Net_PD (Protocol & Transport Enclave)<br/>- Signs canonical requests via HMAC-SHA256<br/>- Parses ListObjectsV2 / ListBuckets streaming XML<br/>- Drives 4 parallel transfer channels with adaptive timeouts"]

        PD5["PD 5: FS_Guard_PD (Symlink-Safe Local Storage Enclave)<br/>- Enforces component-wise lstat + O_NOFOLLOW + (dev, ino)<br/>- Manages sibling .s3nomi.part sync_all() + hard_link / rename"]

        PD1 <-->|SHM: Control_Ring (64 KiB)| PD2
        PD1 <-->|SHM: DRM_Framebuffer_RGBA (64 MiB Read-Only to PD1)| PD3
        PD2 <-->|SHM: Ciphertext_Ring (16 MiB Streaming / 68 MiB Studio)| PD4
        PD2 <-->|SHM: Plaintext_Ingest_Ring (16 MiB Streaming / 64 MiB Studio)| PD5
        PD4 <-->|SHM: Download_Stream_Ring (16 MiB)| PD5
    end
```

### 16.1 Protection Domain Capability & Isolation Matrix

| Protection Domain | Mapped `s3nomi_app` Modules | Memory Access Rights | Security Guarantee if Compromised |
| :--- | :--- | :--- | :--- |
| **`UI_Compositor_PD`** | `lib/main.dart`, `lib/src/shells/*`, `lib/src/views/*` | `RW` `Control_Ring`; `RO` `DRM_Framebuffer_RGBA` | Cannot read `derived_key`, `ConnectionConfig.secret_key`, or raw DRM source strings; can only see already-watermarked RGBA8888 pixels. |
| **`Crypto_Vault_PD`** | `rust/src/crypto_v3/*`, `rust/src/api/payload.rs`, `rust/s3nomi_inspection/` | `RW` `Plaintext_Ingest_Ring`, `RW` `Ciphertext_Ring` | No network or display capabilities; zeroes all buffers via `Zeroizing` before releasing ring descriptors. |
| **`DRM_Raster_PD`** | `rust/src/drm/{vault,syntax,rasterizer,watermark}.rs` | `RO` Embedded `.rodata` Vault, `WO` `DRM_Framebuffer_RGBA` | Never exports UTF-8 text; every pixel written to `DRM_Framebuffer_RGBA` carries a keyed-BLAKE3 `S3WM` watermark. |
| **`S3_SigV4_Net_PD`** | `rust/src/s3_client/*`, `rust/src/s3_utils.rs` | `RO` `Ciphertext_Ring`, `WO` `Download_Stream_Ring` | Sees only v3 STREAM ciphertext during zero-knowledge transfers; bounded by `MAX_PAGES = 100,000` and `10,000` multipart frames (`~80 GiB`). |
| **`FS_Guard_PD`** | `rust/src/fs_security.rs` (`open_verified_regular_file_read`, `AtomicPartFile`) | Host VFS capability (`O_NOFOLLOW`, `O_CREAT \| O_EXCL`, `hard_link`) | Defeats symlink traversal and TOCTOU swaps via `(dev, ino)` verification and sibling `.s3nomi.part` `hard_link` / `rename` commit. |

### 16.2 Shared-Memory Ring Sizing Profiles: Workstation Studio vs. Embedded Streaming SoC

Because v3 transfers already stream in `8 MiB` (`DEFAULT_STREAM_CHUNK_SHIFT = 23`) authenticated frames up to `~80 GiB`, both workstation and embedded seL4 deployments stream arbitrarily large files through bounded ring buffers while keeping the `256 KiB` (`MAX_INSPECTION_BYTES`) pre-flight inspection prefix inside Chunk 0:

| Shared-Memory Region | Connected PDs | Workstation Studio Profile | Embedded / SoC Streaming Profile | Architectural Notes |
| :--- | :--- | :--- | :--- | :--- |
| **`Control_Ring`** | `PD1 <-> PD2` | `64 KiB` | `64 KiB` | Command/status RPC descriptors and progress telemetry. |
| **`DRM_Framebuffer_RGBA`** | `PD3 -> PD1` (`RO`) | `64 MiB` (up to `4096 x 4096 x 4`) | `8 MiB` (`1920 x 1080 x 4` 1080p cap) | Watermarked RGBA8888 scanout; satisfies `total_pixels >= payload_bits + 128` (`>= 2352` pixels for max `278B` payload; `INV-19`). |
| **`Ciphertext_Ring`** | `PD2 <-> PD4` | `68 MiB` (`64 MiB + 48B` studio envelope + `~4 MiB` staging, or `8` `8 MiB` stream frames) | `8.5 MiB` (`8 MiB + 48B` v3 STREAM frame) | Streams v3 AEAD frames (`S3N\x03`) to `S3_SigV4_Net_PD` (`PutObject` / `UploadPart`). |
| **`Plaintext_Ingest_Ring`** | `PD5 <-> PD2` | `64 MiB` (`MAX_PAYLOAD_BUFFER_BYTES`) | `8 MiB` (`DEFAULT_STREAM_CHUNK_SHIFT = 23`) | First frame carries full `MAX_INSPECTION_BYTES` (`256 KiB`) sample for `s3nomi_inspection`. |
| **`Download_Stream_Ring`** | `PD4 <-> PD5` | `16 MiB` (double-buffered `8 MiB` frames) | `8 MiB` (`1` v3 STREAM frame) | Streams authenticated plaintext frames to sibling `.s3nomi.part` file. |
| **Total Static SHM Footprint** | **All 5 PDs** | **`212.06 MiB`** | **`32.56 MiB`** | Supports up to **`~80 GiB`** streaming objects with bounded static DMA memory. |

---

## 17. Memory Budget & Static Allocation Calculus

Every buffer in `s3nomi_app` has a strict compile-time or runtime-enforced upper bound so neither local file ingestion, DRM rasterization, nor remote S3 responses can trigger unbounded memory growth:

| Subsystem / Allocation | Governing Constant | Formula | Exact Peak Byte Footprint |
| :--- | :--- | :--- | :--- |
| **Argon2id Working Memory** | `ARGON2ID_M_COST_KIB = 65_536` KiB | $65{,}536 \times 1024\text{ B}$ | `67,108,864` B (`64.00 MiB`, zeroized on completion) |
| **Session Master Key Cache** | `derived_key` | `Zeroizing<[u8; 32]>` | `32` B |
| **Streaming AEAD Frame Buffer** | `ENVELOPE_HEADER_LEN + STREAM_FRAME_WIRE_LEN` (`chunk_shift = 23`) | $8{,}388{,}608 + 16\text{ B}$ (`8,388,624` B on frames `i >= 1`; `+ 32B` header on chunk 0) | `8,388,656` B (`8.000046 MiB` chunk-0 peak per worker) |
| **Single `S3nomiPayload` Studio Buffer** | `MAX_PAYLOAD_BUFFER_BYTES + ENVELOPE_OVERHEAD_LEN` | $67{,}108{,}864 + 48\text{ B}$ | `67,108,912` B (`64.000046 MiB` studio ceiling) |
| **Payload Inspection Prefix Slice** | `MAX_INSPECTION_BYTES` | $\min(\text{len}, 262{,}144)\text{ B}$ | `0` B copy (borrowed slice `&self.data[..262_144]`) |
| **DRM Glyph Table (Per Font Size)** | `FontSizeGlyphTable` (`Box<[CachedGlyph; 128]>`) | $128 \times (48\text{ B } \text{CachedGlyph} + \sim 192\text{ B bitmap})$ | `~30,720` B (`~30.0 KiB` incl. ASCII coverage bitmaps per cached font size) |
| **DRM RGBA8888 Framebuffer (Typical 1080p)** | `1920 x 1080 x 4` | $1920 \times 1080 \times 4\text{ B}$ | `8,294,400` B (`7.91 MiB`) |
| **DRM RGBA8888 Framebuffer (Hard Cap)** | `width/height.clamp(1, 8192)` | $8192 \times 8192 \times 4\text{ B}$ | `268,435,456` B (`256.00 MiB` hard ceiling) |
| **Web `Blob` Download Fallback Ceiling** | `kMaxWebBlobDownloadBytes` / `MAX_OBJECT_BYTES` | $1{,}073{,}741{,}824\text{ B}$ | `1,073,741,824` B (`1.00 GiB`; unlimited via `showSaveFilePicker`) |
| **Sanitized Diagnostic Ring Buffer (Per Scope)** | `MAX_DIAGNOSTIC_LOG_ENTRIES` $\times$ (`summary` + `details` + `source` + `timestamp_utc`) | $100 \times (2 \times (4096 + 14) + (64 + 14) + 20)\text{ B}$ (up to `MAX_DIAGNOSTIC_SCOPES = 64` named + `1` default scope) | `831,800` B (`812.30 KiB` UTF-8 payload ceiling per scope in `rust/src/api/client/diagnostics.rs`) |

---

## 18. Master Invariant Catalog & Edge-Case Verification Matrix

### 18.1 Master System Invariants (`INV-01` – `INV-38`)

| ID | Category | Formal / Operational Invariant Statement | Primary Enforcement Site |
| :--- | :--- | :--- | :--- |
| **`INV-01`** | **Zeroization** | Every `S3nomiPayload` buffer is stored inside `zeroize::Zeroizing<Vec<u8>>` and overwritten with `0x00` on Rust `Drop` (including when Dart `S3NomiPayload.dispose()` releases the opaque FFI handle). | `rust/src/api/payload.rs` (`S3nomiPayload`) |
| **`INV-02`** | **Zeroization** | `ConnectionConfig` overwrites `access_key`, `secret_key`, and `passphrase` via `Zeroize` in `Drop` and redacts secrets in `fmt::Debug`. | `rust/src/api/client/config.rs` (`ConnectionConfig`) |
| **`INV-03`** | **Zeroization** | All intermediate 32-byte master keys, per-payload subkeys, DRM file keys, and watermark keys are wrapped in `Zeroizing<[u8; 32]>`. | `rust/src/crypto_v3/{kdf,stream_aead}.rs`, `rust/src/drm/{vault,watermark}.rs` |
| **`INV-04`** | **Per-Tenant KDF** | Master keys are derived via Argon2id v0x13 (`m=65_536 KiB / 64 MiB, t=3, p=1` across Native & WASM) salted with `BLAKE3::derive_key("s3nomi-v3-argon2id-tenant-salt", tenant_id.trim())[..16]`, invalidated if `passphrase` or `tenant` changes, and per-object subkeys via `BLAKE3::new_keyed(master_key, b"s3nomi-v3-envelope-subkey:" \|\| 0x01 \|\| chunk_shift \|\| salt_16B)`. | `rust/src/crypto_v3/kdf.rs`, `rust/src/session_core/vault_auth.rs` |
| **`INV-05`** | **Passphrase & Tenant Gate** | Key derivation and encryption reject any empty/whitespace-only passphrase OR empty/whitespace-only `tenant_id` (while hashing non-empty passphrases verbatim), and `evaluate_passphrase_strength` scores entropy across length and character diversity (`Weak`/`Fair`/`Good`/`Strong`). | `rust/src/crypto_v3/kdf.rs`, `rust/src/api/client/config.rs` |
| **`INV-06`** | **v3 STREAM Wire Format** | Every encrypted object starts with the 32B `EnvelopeHeaderV3` (`b"S3N\x03"`) bound into 37B per-chunk Poly1305 AAD (`header \|\| chunk_index_be \|\| is_final`) with `8 MiB` STREAM frames (`48B` single-frame overhead), rejecting non-v3 ciphertexts, truncation, and chunk reordering. | `rust/src/crypto_v3/{header,stream_aead}.rs` (`EnvelopeHeaderV3`, `StreamEncryptorV3`, `StreamDecryptorV3`) |
| **`INV-07`** | **In-Place & Stream Crypto** | Single-frame buffers pre-allocate `file_len + 48` bytes (`copy_within(0..N, 32)` with zero heap reallocations), while files `> 8 MiB` stream via `StreamEncryptorV3` + S3 Multipart Upload (`<= 10,000` parts / `~80 GiB`) guarded by `MultipartAbortGuard`. | `rust/src/crypto_v3/stream_aead.rs`, `rust/src/transfer_engine/{context,streaming_upload}.rs` |
| **`INV-08`** | **Anti-Symlink Read** | `open_verified_regular_file_read` walks every path prefix via `symlink_metadata`, opens with `O_NOFOLLOW \| O_NONBLOCK` (Unix) / `FILE_FLAG_OPEN_REPARSE_POINT` (Windows), and verifies `(dev, ino)` identity. | `rust/src/fs_security.rs` (`open_verified_regular_file_read`) |
| **`INV-09`** | **Size Gates** | In-memory `S3nomiPayload::from_file` caps buffers at `64 MiB` (`MAX_PAYLOAD_BUFFER_BYTES`), while streaming file uploads enforce `MAX_STREAM_UPLOAD_BYTES` (`~80 GiB`) both pre-open (`metadata.len()`) and during `Read::take`. | `rust/src/api/payload.rs`, `rust/src/transfer_engine/single_transfer.rs` |
| **`INV-10`** | **Shared Inspection** | Client pre-flight MIME & Shannon entropy inspection executes the exact `s3nomi` server gateway code over `&data[..min(len, 262_144)]`, verified by `test_fallback_sources_match_s3nomi_gateway_inspection`. | `rust/s3nomi_inspection/build.rs`, `rust/s3nomi_inspection/src/lib.rs` |
| **`INV-11`** | **Size-Scaled Entropy** | `effective_entropy_threshold_with_cap` scales thresholds by evaluated sample length (`((eval_len as f64).log2() * 0.82).min(entropy_threshold)` = `2.72..6.56` for `10..256B`, `6.60` for `256..512B`, `7.10` for `512..1024B`, `7.50` for `1024..2048B`, `7.75` for `2048..4096B`, `7.85` for `4096..8192B`, and `7.90` for `>=8192B`) and extracts inner container streams (PDF, ZIP, 7z, RAR, OLE2, CMS, age) before measuring entropy. | `rust/s3nomi_inspection/src/lib.rs`, `rust/s3nomi_inspection/fallback/inspection.rs` |
| **`INV-12`** | **Pre-Flight Gate** | `UploadDialog` inspects payloads locally via `s3nomi_inspection`, and `S3nomiSession::upload_payload` enforces v3 ChaCha20-Poly1305 envelope encryption before transmitting to the S3 gateway. | `rust/src/transfer_engine/single_transfer.rs`, `lib/src/views/upload_studio/payload_studio_controller.dart` |
| **`INV-13`** | **DRM Split-Key** | Compile-time DRM vault master key and watermark key are each split into 4 deterministic XOR shares (`S1 ^ S2 ^ S3 ^ S4`) inside `#[inline(never)]` functions guarded by `std::hint::black_box`. | `rust/build.rs`, `rust/src/drm/vault.rs`, `rust/src/drm/watermark.rs` |
| **`INV-14`** | **DRM Per-File AEAD** | Every embedded vault file (`EncryptedVaultFile`) is encrypted with ChaCha20-Poly1305 using a unique non-zero 12B nonce, `AAD = path.as_bytes()`, and per-file key `BLAKE3_keyed(master_key, "s3nomi-drm-vault-aead-v2:" \|\| nonce \|\| path)`. | `rust/build.rs`, `rust/src/drm/vault.rs` |
| **`INV-15`** | **Anti-Debug Guard** | `verify_runtime_integrity` blocks all vault directory listings and viewport renders if `LD_PRELOAD` or `DYLD_INSERT_LIBRARIES` is set or Linux `/proc/self/status` `TracerPid != 0`. | `rust/src/drm/vault.rs` (`verify_runtime_integrity`) |
| **`INV-16`** | **Zero-Plaintext UI** | Decrypted vault source code and S3 object previews never cross FFI as strings; only watermarked RGBA8888 `DrmViewportFrame` buffers are returned and rendered inside `ExcludeSemantics(excluding: true)`. | `rust/src/api/drm.rs`, `lib/src/views/secure_code/drm_pane_viewport.dart` (`DrmPaneViewport`) |
| **`INV-17`** | **Zero-Alloc Pre-Scan** | `advance_block_comment_state` tracks multi-line `/* ... */`, `//`, `"..."`, and `r#"..."#` state across lines `0..line_offset` with zero heap allocations. | `rust/src/drm/syntax.rs` (`advance_block_comment_state`) |
| **`INV-18`** | **Skrifa Glyph Cache** | `FontSizeGlyphTable` caches font tables keyed by `font_size.to_bits()` in `GLYPH_TABLES`, pre-caching 128 ASCII glyphs in `ascii: Box<[CachedGlyph; 128]>` and Unicode glyphs in `non_ascii: RwLock<HashMap<char, Arc<CachedGlyph>>>`. | `rust/src/drm/rasterizer.rs` (`FontSizeGlyphTable`) |
| **`INV-19`** | **S3WM Watermark** | Every DRM frame with `total_pixels >= payload_bits + 128` (`>= 2352` pixels for max `278B` payload, `>= 312` for min `23B` payload) embeds `b"S3WM" \|\| tenant_len(u16 BE) \|\| tenant \|\| timestamp(u64 BE) \|\| BLAKE3_keyed_MAC[0..8]` across Blue-channel LSBs at stride $\max(1, \lfloor P / (B + 1) \rfloor)$ with guaranteed zero bit collisions (`P >= B + 1`; `theorem_watermark_stride_injective`) and verifies MACs in constant time. | `rust/src/drm/watermark.rs` (`apply_forensic_watermark`, `extract_forensic_watermark`), Verus `14.2`, `15.3`, `15.4`, `15.6` |
| **`INV-20`** | **Multi-Pane Bounds** | `SecureCodeView` supports `1..=4` horizontal split panes, enforcing a `15%` (`sumWeights * 0.15`) minimum pane width and dynamic font zoom `7.0px..28.0px`. | `lib/src/views/secure_code/secure_code_view.dart` |
| **`INV-21`** | **SigV4 Canonical** | All authenticated S3 requests sign canonical URI, sorted query parameters, sorted lowercase headers, and SHA-256 payload digest using `AWS4-HMAC-SHA256`. | `rust/src/s3_client/sigv4.rs`, `rust/src/s3_utils.rs` |
| **`INV-22`** | **Adaptive Timeouts** | `PUT` and `GET` timeouts scale dynamically with payload size at floor throughput `512 KiB/s` (`300s + floor(bytes / 512 KiB/s) + 120s if is_sync`). | `rust/src/s3_client/retry.rs` (`upload_timeout_for`, `download_timeout_for`) |
| **`INV-23`** | **Cancellable Sleep** | All retry backoffs sleep in `20ms` slices checking `cancel_flag` (`Ordering::Acquire`); on `wasm32` Web Workers, `Atomics.wait` on a 4-byte `Int32Array(SharedArrayBuffer(4))` achieves 0% CPU sleep. | `rust/src/s3_client/cancel.rs` (`cancellable_sleep`) |
| **`INV-24`** | **COOP/COEP Isolation** | `web/mini-coi.js` (and `web/flutter_service_worker.js`) injects `COOP: same-origin`, `COEP: require-corp`, and `CORP: same-origin` via Service Worker before `flutter_bootstrap.js` boots. | `web/mini-coi.js`, `web/flutter_service_worker.js`, `web/index.html` |
| **`INV-25`** | **Depth-Tracked XML** | `parse_list_objects_page_xml` and `parse_list_buckets_xml_with_owner` track exact XML tag paths (`walk_root_scoped_xml`), and `list_objects_paged` aborts pagination on duplicate continuation tokens (`seen_tokens`) or `> 100,000` pages (`MAX_PAGES`). | `rust/src/s3_client/xml.rs`, `rust/src/s3_client/control_plane.rs` |
| **`INV-26`** | **Streaming & Range Caps** | Desktop `stream_v3_object_to_file` and Web / Android SAF / iOS Save-to-Files `Range` + `If-Match` (`412` guard via `StreamingDownloadCore`) stream up to `~80 GiB` in `~8 MiB` RAM; single buffered `get_object_with_size_hint` and Web `Blob` fallback enforce a `1 GiB` ceiling (`64 MiB` for `download_object_to_payload`). | `rust/src/s3_client/data_plane.rs`, `rust/src/transfer_engine/streaming_download.rs`, `lib/src/utils/web/web_stream_downloads.dart` |
| **`INV-27`** | **Atomic `.part` Commit** | Native downloads stream into a sibling `.filename.<pid>.<rand>.s3nomi.part` (`0600`, `create_new`, `O_NOFOLLOW`), verify `is_final == 1` + exact wire byte count, call `sync_all()`, and commit via non-clobbering `hard_link` + `remove_file` (`overwrite == false`) or `rename` (`overwrite == true`). | `rust/src/fs_security.rs` (`AtomicPartFile`), `rust/src/transfer_engine/single_transfer.rs` |
| **`INV-28`** | **Worker Pool Cap** | `TransferWorkerPoolLimiter` caps total concurrent directory upload/download workers to `maxGlobalWorkers = 4` with FIFO waiter wakeup and abort hooks. | `lib/src/models/folder_transfer_models.dart` |
| **`INV-29`** | **Async Key Warm-Up** | Directory uploads warm the `64 MiB` Argon2id master key asynchronously off the UI thread (`warmVaultKey()`), pass per-worker 32B copies into `S3NomiSession.withDerivedKey`, and wipe all key arrays in `finally`. | `lib/src/transfers/folder_upload_coordinator.dart`, `lib/src/utils/folder_transfer_workers_io.dart` |
| **`INV-30`** | **Worker Batching** | Upload worker slices (`runUploadWorkerBatchSlice`) flush `pendingSuccesses` pre-upload when `elapsed >= 60ms` or `fileSize >= 256 KiB` and post-upload when `pendingSuccesses.length >= 32` or `elapsed >= 60ms` (with a trailing `60ms` `Timer`). | `lib/src/transfers/worker_batch_runner.dart`, `lib/src/utils/folder_transfer_workers_io.dart` |
| **`INV-31`** | **Rate-Limit Backoff** | Isolate, Web slice, and `WebSliceTreeUploadSource` upload workers (`runUploadWorkerBatchSlice`, `_runConcurrentStreamUploadWorkers`) back off exponentially (`50ms -> 100ms -> 200ms -> 400ms -> 500ms`, via `.clamp(10, 500)`) on `S3nomiErrorFormatter.isRateLimited` (`S3nomiErrorCode.rateLimited`), decay delay by `* 0.9` on success, and abort after `>= 50` consecutive errors. | `lib/src/transfers/{worker_batch_runner,folder_upload_coordinator}.dart`, `lib/src/utils/folder_transfer_workers_{io,web}.dart` |
| **`INV-32`** | **Scoped Delete Pool** | Native folder/batch deletions (`MAX_DELETE_WORKERS = 16`) and bucket purges (`MAX_DELETE_WORKERS = 8`) parallelize across scoped Rust threads (`run_cancellable_work_queue`). | `rust/src/transfer_engine/folder_ops.rs`, `rust/src/s3_client/control_plane.rs` |
| **`INV-33`** | **Overlap & Gen Guard** | Concurrent overlapping folder prefixes (`doTransferPrefixesOverlap`, `doesKeyFallUnderPrefix`) are rejected, and `bucketSwitchGeneration` aborts stale transfers upon bucket switch or disconnect. | `lib/src/models/folder_transfer_models.dart`, `lib/src/views/explorer/explorer_catalog_controller.dart` |
| **`INV-34`** | **Lock-Free I/O** | `S3nomiSession` never holds `self.read_inner()` or `self.write_inner()` across HTTP requests, file I/O, or Argon2id derivation. | `rust/src/api/client/{session,transfers}.rs`, `rust/src/transfer_engine/*` |
| **`INV-35`** | **Local Daemon Guard** | `start_local_s3nomi_gateway` validates `tenant`/`bucket` against injection/reserved names, enforces `0700` symlink-free run directories and `0600` `credentials.env` (`write_secure_server_file`), verifies `/proc/<pid>/cmdline` before killing stale PIDs, and `stopSpawnedServer()` preserves `s3nomi.db` & `spool/` on exit. | `rust/src/local_daemon/*`, `lib/main.dart`, `scripts/test_server.sh` |
| **`INV-36`** | **Tri-Shell Parity** | `MaterialShell`, `CupertinoShell`, and `FluentShell` preserve `IndexedStack` state and active transfers across live theme, color-preset, layout, and locale switches, and preserve `S3NomiSession` and `DrmSessionViewState` across live design-system shell switches (`ShellNavigationMixin`). | `lib/src/shells/{material_shell,cupertino_shell,fluent_shell,shell_navigation_mixin}.dart` |
| **`INV-37`** | **Focus & Semantics** | Inactive `IndexedStack` tabs are isolated via Flutter `Offstage` semantics/focus gating plus explicit `ExcludeFocus` on `StorageExplorerView`, modals record and restore trigger focus via `AppAccessibility.recordTriggerFocus` / `restoreFocus`, and async events fire `SemanticsService.sendAnnouncement`. | `lib/src/utils/accessibility.dart`, `lib/src/views/bucket_explorer_view.dart`, `lib/src/shells/shell_navigation_mixin.dart` |
| **`INV-38`** | **WCAG AA/AAA Contrast** | Semantic status indicators (`AdaptiveShellStyle`), shell theme builders (`ThemeColors`), and all 6 DRM syntax palettes (`DrmCodePalette`) maintain WCAG 2.1 Level AA/AAA contrast ratios in both Dark and Light modes. | `lib/src/widgets/adaptive/adaptive_context.dart`, `lib/src/utils/theme_colors.dart`, `rust/src/drm/syntax.rs` |

---

### 18.2 Edge-Case Verification Matrix

| Edge-Case Scenario | Triggering Input / Condition | Expected Deterministic System Behavior | Verified By (Test / Proof) |
| :--- | :--- | :--- | :--- |
| **1. Symlink swap during local file upload (TOCTOU)** | Attacker replaces regular file with symlink or swaps inode between path check and `open()` | `S3nomiPayload::from_file` (`open_verified_regular_file_read`) opens with `O_NOFOLLOW \| O_NONBLOCK` and compares `(fd_meta.dev(), fd_meta.ino()) == (metadata.dev(), metadata.ino())`, aborting immediately on mismatch. | `rust/src/api/payload/tests.rs::test_from_file_and_get_data_branches` + `INV-08` |
| **2. Symlink in parent directory of download target** | `download_object_to_path` given `/tmp/symlink_dir/secret.txt` | `verify_path_no_symlinks` and `validate_and_prepare_download_target` walk every component via `symlink_metadata` and reject before creating the sibling `.s3nomi.part` file. | `rust/src/api/client/tests/transfer_tests.rs` + `INV-27` |
| **3. Double envelope encryption attempt** | `encrypt_envelope_with_key` called on an already `envelope_encrypted` `S3nomiPayload` | Idempotently zeroizes `key` and returns `Ok(())` without re-encrypting or modifying `self.data`. | `rust/src/api/payload/tests.rs::test_single_allocation_in_place_envelope_and_zero_copy_bytes_pipeline` + `INV-06` |
| **4. Wrong passphrase, wrong tenant, or 1-bit flipped header/ciphertext** | `decrypt_envelope_with_key` / `decrypt_envelope` called with wrong passphrase, different `tenant_id`, or mutated byte in `data[0..]` | Mutating header prefix `data[0..8]` fails `EnvelopeHeaderV3::decode` with `Err(S3nomiError { code: Internal, .. })`, while wrong keys/tenants or mutated bytes in `data[8..]` fail Poly1305 verification over the 37-byte header AAD + ciphertext with `Err(S3nomiError { code: AeadDecryptionFailed, .. })`; `self.data` remains intact in both cases. | `rust/src/api/payload/tests.rs::test_v3_per_tenant_argon2id_salt_isolation_and_header_aad_tamper_rejection` + `INV-04`, `INV-06` |
| **5. High-entropy encrypted blob disguised as `.txt` or `.jpg`** | Uploading unencrypted or format-mismatched payload in `UploadDialog` | `s3nomi_inspection` classifies format/entropy via `check_slice_security_status` (`256 KiB` window) in `UploadDialog`, and `S3nomiSession::upload_payload` enforces v3 ChaCha20-Poly1305 envelope encryption before upload. | `rust/s3nomi_inspection/src/lib.rs` + `rust/src/transfer_engine/tests.rs` + `INV-10..12` |
| **6. Valid encrypted PDF / ZIP / 7z container** | Inspecting an encrypted `.pdf`, `.zip`, `.7z`, `.rar`, or OLE2 container | Structural container stream extractors (`extract_encrypted_container_payload`) extract the inner ciphertext stream and validate entropy without false-positive rejection. | `rust/src/api/payload/tests.rs::test_shared_s3nomi_inspection_container_bypass_and_detector_parity` + `INV-11` |
| **7. `LD_PRELOAD` or `gdb`/`lldb` attached during DRM view** | Launching app with `LD_PRELOAD=/tmp/hook.so` or attaching `ptrace` debugger on Linux | `verify_runtime_integrity` detects obfuscated env var / non-zero `TracerPid` and blocks vault decryption and viewport rendering. | `rust/src/drm/vault.rs` + `INV-15` |
| **8. Screenshot of DRM viewport leaked by tenant** | User captures lossless PNG screenshot of `SecureCodeView` | `extract_forensic_watermark` recovers `S3WM` header, exact `tenant_id`, and `timestamp` from Blue-channel LSBs and verifies the 8-byte keyed BLAKE3 MAC in constant time. | `rust/src/drm/watermark.rs::test_apply_and_extract_watermark_in_pixels` + Verus `14.2`, `15.3`, `15.4`, `15.6` |
| **9. Scrolling directly to line 5,000 inside a multi-line `/* ... */` comment** | `render_drm_viewport_from_vault` called with `line_offset = 5000` | `advance_block_comment_state` pre-scans lines `0..5000` with zero heap allocations, preserving exact multi-line block-comment state at line 5,000. | `rust/src/drm/syntax.rs` tests + `INV-17` |
| **10. Non-finite (`NaN` / `Infinity`) or out-of-range font size in DRM zoom** | `font_size = f32::NAN` or `font_size = 999.0` passed across FFI | `DrmRasterizer::render_viewport` substitutes `14.0` for non-finite values and clamps finite values to `[6.0, 72.0]` (UI zoom clamps to `[7.0, 28.0]`). | `rust/src/drm/rasterizer.rs` tests + `INV-18` |
| **11. Broken S3 server returning identical `NextContinuationToken`** | `ListObjectsV2` returns `IsTruncated=true` with the same token on page 2 | `list_objects_paged` detects `!seen_tokens.insert(next_token)` and returns `Err(S3nomiError { code: Internal, .. })`. | `rust/src/s3_client/tests.rs` + `INV-25` |
| **12. Bucket switched or session disconnected mid-folder-upload** | User switches from `bucket-a` to `bucket-b` while 4 isolates are uploading 1,000 files | `bucketSwitchGeneration` increments, `cancelActiveTransfers()` sets the endpoint's `AtomicBool` in `endpoint_cancel_registry`, `cancellable_sleep` wakes within `20ms`, and workers abort without polluting `bucket-b`. | `lib/src/views/explorer/explorer_catalog_controller.dart` + `lib/src/transfers/folder_upload_coordinator.dart` + `INV-23`, `INV-33` |
| **13. Widget test running under `FakeAsync` virtual clock** | `flutter test` executes directory upload where `Isolate.spawn` real timers do not advance | `FolderUploadCoordinator` detects `isFlutterTestEnvironment()` and executes deterministic in-process `runUploadWorkerBatchSlice` slices without spawning background isolates. | `lib/src/transfers/folder_upload_coordinator.dart`, `lib/src/transfers/worker_batch_runner.dart` + `INV-30` |
| **14. Live switch between Material, Cupertino, and Fluent shells mid-session** | User opens Settings and switches shell or locale (`es` Spanish) while viewing DRM split panes | Locale, theme, color-preset, and layout updates rebuild in place preserving active transfers; design-system shell switches preserve `S3NomiSession` and `DrmSessionViewState` split panes/zoom while cleanly aborting in-flight explorer transfers on shell unmount. | `lib/src/shells/*` + `INV-36`, `INV-37` |
