# AGENT: S3nomi Client Application (`s3nomi_app`)

## 1. Project Overview & Context

`s3nomi_app` is a cross-platform client application (Flutter + Rust) for **S3nomi** (located at `../s3nomi`), an S3-compatible cloud storage gateway backed by the decentralized **Autonomi** storage network.

### S3nomi Gateway Architecture & Mandates
* **Zero-Knowledge Encryption Mandate**: S3nomi strictly rejects unencrypted payloads with `HTTP 403 AccessDenied`. Payloads must either possess AWS CSE headers or pass Shannon entropy inspection ($H \ge 7.9$ bits/byte).
* **Autonomi Coordinate Headers**: S3nomi returns decentralized chunk coordinates on commit (`x-amz-meta-datamap`, `x-amz-meta-batch-offset`, `x-amz-meta-file-length`).
* **Multipart & Streaming Storage**: Objects are streamed and committed either independently or batched into container spools (`__batch__`).
* **Decentralized Disaster Recovery**: State can be reconstructed from Autonomi transaction blocks.

---

## 2. Starting S3nomi to Test Against the Real Backend Every Time

To ensure development and testing always mirror real behavior, S3nomi can be started in an isolated sandbox with embedded Autonomi `devnet` nodes (25 P2P nodes + local Anvil EVM cluster).

### Prerequisites
Ensure the backend binaries are compiled in `../s3nomi`:
```bash
# Compile release binaries (recommended for fast devnet startup)
cd ../s3nomi && cargo build --release
# Binaries produced:
#  - ../s3nomi/target/release/onboard
#  - ../s3nomi/target/release/s3nomi
```

### Option A: Automated Dart Test Fixture (Recommended for CI / Tests)
Use [`test/test_helpers/s3nomi_fixture.dart`](test/test_helpers/s3nomi_fixture.dart) in any test:
```dart
import 'test_helpers/s3nomi_fixture.dart';

void main() {
  late S3nomiTestFixture fixture;

  setUpAll(() async {
    final port = await S3nomiTestFixture.findAvailablePort();
    fixture = S3nomiTestFixture(port: port, tenant: 'test-tenant', bucket: 'test-bucket');
    await fixture.start(); // Provisions DB, onboards tenant, starts daemon, polls /metrics
  });

  tearDownAll(() async {
    await fixture.stop(); // Terminates daemon process and removes temp sandbox
  });

  test('backend test', () async {
    print('Endpoint: ${fixture.credentials.endpoint}');
    print('Access Key: ${fixture.credentials.accessKey}');
  });
}
```

### Option B: Standalone Script Runner
Run [`scripts/test_server.sh`](scripts/test_server.sh) for manual testing or during UI development:
```bash
# Starts s3nomi on port 9120, creates tenant and bucket
./scripts/test_server.sh 9120 my-tenant my-bucket 50

# Exports credentials to current shell:
source /tmp/s3nomi_srv_9120/credentials.env

# Confirm health:
curl -s "http://127.0.0.1:9120/metrics" | grep "s3nomi_spool_max_bytes"
```

### Option C: Manual CLI Execution
```bash
PORT=8080
RUN_DIR="/tmp/s3nomi_srv_${PORT}"
mkdir -p "$RUN_DIR/spool"
DB_PATH="${RUN_DIR}/s3nomi.db"

# 1. Provision tenant & bucket in the Fjall LSM-tree directory
../s3nomi/target/release/onboard \
    --db "$DB_PATH" \
    --tenant "dev-tenant" \
    --bucket "dev-bucket" \
    --quota-gb 100

# 2. Launch daemon with devnet
../s3nomi/target/release/s3nomi \
    --bind "127.0.0.1:${PORT}" \
    --db "$DB_PATH" \
    --spool-dir "$RUN_DIR/spool" \
    --max-spool-gb 50 \
    --upload-workers 4 \
    --download-workers 8 \
    --max-tenant-rps 10000 \
    --commit-batch-size 10 \
    --commit-window-ms 100 \
    --devnet

# 3. Health check (returns spool capacity when ready)
curl -s "http://127.0.0.1:${PORT}/metrics" | grep "s3nomi_spool_max_bytes"
```

---

## 3. Product Exploration: What This App Should Do & How It Should Do It

### Core Vision
A high-security, zero-knowledge cloud storage client that bridges user workflows to the Autonomi decentralized network via S3nomi.

```
┌─────────────────────────────────────────────────────────────────────────────┐
│ Flutter UI Presentation Layer                                               │
│  ├─ Auth & Vault Config (Passphrase, S3nomi Endpoint, API Keys)            │
│  ├─ Live Entropy Gauge (Real-time H >= 7.9 visualization before upload)     │
│  ├─ Bucket & File Explorer (Upload / Download / Delete / Search)            │
│  └─ Autonomi Durability Inspector (DataMap hash & chunk coordinates)       │
└──────────────────────────────────────┬──────────────────────────────────────┘
                                       │ Dart calls via FFI / JS Interop
                                       ▼ (Handles only - No raw bytes moved)
┌─────────────────────────────────────────────────────────────────────────────┐
│ flutter_rust_bridge (RustAutoOpaque Layer)                                  │
│  ├─ S3nomiPayload handle (Pinned in Rust heap / WASM linear memory)          │
│  └─ Background WorkerPool (Web Workers on Web, Threadpool on Desktop)       │
└──────────────────────────────────────┬──────────────────────────────────────┘
                                       │ In-place crypto & zero-copy network
                                       ▼
┌─────────────────────────────────────────────────────────────────────────────┐
│ Rust Core Engine (`rust/src/api/`)                                          │
│  ├─ Crypto Engine: ChaCha20-Poly1305, Argon2id/HKDF, zeroize memory        │
│  ├─ Entropy Verifier: Shannon entropy skip-header formula (matches S3nomi)   │
│  ├─ Chunking & BLAKE3 Hashing: Multipart 5MB-16MB slices                     │
│  └─ S3nomi Transport: SigV4 request signing, streaming Put/Get, coordinate  │
│     parsing (`x-amz-meta-datamap`, `x-amz-meta-batch-offset`)               │
└─────────────────────────────────────────────────────────────────────────────┘
```

### Detailed Functional Specification

#### 1. Zero-Knowledge Cryptographic Vault
* **Per-Tenant Argon2id Master Keys**: Master key derived asynchronously off the UI thread (`warm_vault_key` / `verify_and_connect`) using Argon2id v0x13 (`m = 64 MiB, t = 3, p = 1` across Native and Web/WASM) with a domain-separated `tenant_id` salt (`"s3nomi-v3-argon2id-tenant-salt"`); zeroized immediately when dropped (`zeroize::Zeroizing`) and invalidated whenever `passphrase` or `tenant` changes.
* **Versioned v3 STREAM AEAD**: Uses ChaCha20-Poly1305 in `8 MiB` (`1 << 23`) authenticated segments prefixed with a 32-byte `EnvelopeHeaderV3` (`b"S3N\x03"`, `kdf_profile = 0x01`, `chunk_shift = 23`, 16B CSPRNG salt, 8B CSPRNG base nonce; `48B` single-frame overhead) bound with `chunk_index` and `is_final` into Poly1305 AAD.
* **Pre-Upload Entropy Enforcement**: Computes Shannon entropy $H$ in Rust using identical logic to `s3nomi/src/gateway.rs` over the leading `256 KiB` window (`s3nomi_inspection`). Prevents any upload failing inspection to avoid `HTTP 403 AccessDenied`.

#### 2. Zero-Copy Opaque & Streaming Memory Model
* **Web/WASM Reality**: Zero-copy across the Dart $\leftrightarrow$ WASM boundary is not supported by `flutter_rust_bridge` (buffers are copied if passed by value).
* **Architecture Solution**: Payload Studio buffers (`<= 64 MiB`) stay inside `S3nomiPayload` (`RustAutoOpaque`), while file uploads and downloads up to `~80 GiB` stream in bounded `8 MiB` chunks (`Blob.slice` + `FileSystemWritableFileStream` / `Range` + `If-Match` on Web; streaming file readers + sibling `.part` + `sync_all()` + atomic `hard_link`/`rename` on Native).

#### 3. Web Worker Threading & Isolation
* On Web, all compute tasks run via `flutter_rust_bridge`'s custom `WorkerPool` (`2` workers on mobile/low-memory Web, `4` on desktop Web) over bounded shared WebAssembly linear memory (`maximum: 4096` WASM pages = `256 MiB`).
* [`web/mini-coi.js`](web/mini-coi.js) guarantees `Cross-Origin-Opener-Policy: same-origin` and `Cross-Origin-Embedder-Policy: require-corp` headers so `SharedArrayBuffer` operates in any browser environment.

#### 4. S3 Operations & Multipart Streaming
* **Standard S3 APIs**: `ListBuckets`, `ListObjectsV2`, `PutObject`, `GetObject` (`Range` + `If-Match`), `HeadObject`, `DeleteObject`, `CreateMultipartUpload`, `UploadPart`, `CompleteMultipartUpload`, `AbortMultipartUpload`.
* **Multipart Engine**: Files `<= 8 MiB` upload in a single `PutObject`; files `> 8 MiB` (up to `10,000` parts / `~80 GiB`) stream 8 MiB v3 AEAD chunks via S3 Multipart Upload with automatic RAII `AbortMultipartUpload` cleanup on error or cancellation.

#### 5. Autonomi Durability & DR Verification
* Extracts custom coordinate metadata from S3nomi response headers:
  * `x-amz-meta-datamap`: Decentralized Autonomi file chunk address.
  * `x-amz-meta-batch-offset`: Offset within `__batch__` container spool.
  * `x-amz-meta-file-length`: Length of original file inside batch.
* Displays decentralized durability confirmations to the user.

---

## 4. Accessibility Mission & Standards (WCAG 2.1 AA / AAA)

Accessibility is a non-negotiable core mission of `s3nomi_app`. Security, decentralization, and zero-knowledge privacy must be universally accessible to everyone, including users relying on screen readers (TalkBack, VoiceOver, NVDA, Orca), keyboard navigation, high-contrast displays, or text magnification.

### Core Accessibility Mandates:
1. **Screen-Reader First Semantic Architecture:**
   - Every view, card, input, and interactive control is wrapped in explicit Flutter `Semantics` trees with descriptive human-readable labels.
   - Text fields clearly convey purpose and status (`isTextField: true`, `isObscured: true` for sensitive passphrases and secret keys).
   - Dynamic UI state changes (gateway connection status, entropy compliance gauges, credential autofill, and object deletions) use live regions (`isLiveRegion: true`) and modern multi-window compatible semantic announcements via `AppAccessibility.announce` (`SemanticsService.sendAnnouncement`).
2. **Accessible Tap & Touch Targets:**
   - All interactive elements strictly meet or exceed the WCAG 2.5.5 / Android standard of **48×48 dp minimum touch target size**, including `IconButton`, `TextButton`, `ElevatedButton`, and dropdown controls.
3. **Dynamic Type & Text Scaling (≥ 2.0× Magnification):**
   - All screen layouts, cards, and modal dialogs are designed with fluid `Wrap` and `Expanded` flex layouts.
   - Verified with automated tests to render with **zero layout overflow exceptions** under extreme $2.0\times$ font magnification (WCAG 1.4.4 Resize Text).
4. **Keyboard Sovereignty:**
   - Full keyboard operability throughout the entire application flow (`TextInputAction.next`, `TextInputAction.done`, `onSubmitted`, focus traversal, Enter/Space activation).
5. **Zero-Latency UI Threading:**
   - In-memory cryptographic calculations, payload slicing, and metadata manipulation use synchronous C-ABI calls (`#[flutter_rust_bridge::frb(sync)]`) in Rust, ensuring zero UI thread stutter or frame drops during screen-reader speech synthesis.

---

## 5. Adaptive Multi-Design System Shell Architecture

To deliver a truly native user experience on every operating system without sacrificing code consistency or testing rigor, `s3nomi_app` features an adaptive multi-design system shell architecture:

* **Platform-Native Defaults:**
  * **Windows** $\rightarrow$ **Fluent UI** (`fluent_ui` FluentApp, Acrylic/Mica styling, `NavigationView`, top navigation pane, Fluent icons).
  * **macOS / iOS** $\rightarrow$ **Cupertino** (`CupertinoApp`, `CupertinoNavigationBar`, `CupertinoTabBar`, Apple SF-style iconography).
  * **Android / Linux / BSD** $\rightarrow$ **Material 3** (`MaterialApp`, `ThemeData(useMaterial3: true)`, `Scaffold`, `NavigationBar`).
  * Works identically across native desktop/mobile binaries and Web (`defaultTargetPlatform.name`).
* **Instant User Override via Settings Menu:**
  * Users can override the design system at any time from the Settings menu (`SettingsView`) accessible from the top bar in every shell.
  * Options: **System Default (Auto)**, **Material 3**, **Cupertino**, **Fluent UI**.
* **Zero Presentation Logic in Flutter:**
  * The resolution of host OS strings to active design systems is strictly calculated in Rust:
    ```rust
    pub fn resolve_design_system(preference: AppDesignSystem, os_name: String) -> AppDesignSystem
    ```
  * Active preferences and state are held in `S3NomiSession` in Rust.
* **Full Accessibility Across All Shells:**
  * Settings view features full screen-reader announcements on theme changes, explicit radio button semantics (`isButton: true`, `isSelected: true`, `hasTapAction: true`), 48×48 dp minimum touch targets, and zero layout overflow under 2.0× magnification.

---

## 6. Multi-Window Drag & Drop and Platform Downloads Architecture

To support modern desktop and multi-window environments (Windows, macOS, Linux, and Web):

* **Cross-Platform Drag & Drop (`desktop_drop`):**
  * Integrated `desktop_drop` (`DropTarget`) across `BucketExplorerView`.
  * Users can drag files directly from OS file managers (Windows Explorer, macOS Finder, Linux Nautilus/Dolphin) and drop them onto the active vault.
  * Dropped files are inspected for Shannon entropy in Rust, zero-knowledge encrypted, and committed with Autonomi chunk coordinates.
* **Platform Downloads Folder Integration:**
  * Resolves the canonical host Downloads directory in Rust (`get_platform_downloads_dir()` via `dirs::download_dir()`, `$XDG_DOWNLOAD_DIR`, `$HOME/Downloads`, `%USERPROFILE%\Downloads`).
  * One-click download button on each stored object (`download_object_to_downloads_folder(key)`).
  * Automatically creates missing directories, writes verified payload bytes, and triggers immediate visual feedback and accessibility announcements.
* **Full Bucket Lifecycle Operations:**
  * Added bucket deletion (`delete_bucket`), catalog updating, and quota tracking.

---

## 7. Testing Strategy & Coverage Matrix

To guarantee reliability, avoid regressions, and prove accessibility:

| Level | Suite | Purpose | Execution |
| :--- | :--- | :--- | :--- |
| **Rust Domain Code & Branch Coverage** | `rust/src/api/client.rs`<br>`rust/src/api/s3_client.rs`<br>`rust/src/api/payload.rs`<br>`rust/src/drm/*` | 73 passed tests; 98.28% line coverage (1,369 / 1,393 domain lines): Shannon entropy formula, ChaCha20 roundtrip, BLAKE3 digest & KDF, quota arithmetic, coordinate mapping, design system OS resolution, downloads directory resolution, theme presets, WCAG compliance, screen layout modes, memory allocation caps, safe slicing, path traversal protection, `/metrics` parsing, pure-Rust SigV4 signing, synchronous vs fast mode, DRM rasterizer / steganographic forensic watermarking, and zero-copy FFI uploads/downloads. | `(cd rust && cargo test)`<br>`(cd rust && cargo tarpaulin --ignore-tests --skip-clean)` |
| **Dart FFI Unit & Widget Tests** | `test/` | 47 passed tests: Zero-copy payload fromFile and upload, isolate message serialization, off-thread directory scanning, folder download pipelines, context menus, pulsing progress bars, FFI memory isolation, `RustAutoOpaque` buffer lifecycle, slicing, and full end-to-end backend tests against live S3nomi daemon. | `flutter test --concurrency=1 test/` |
| **Platform Shells Driver Tests** | `integration_test/platform_shells_driver_test.dart` | Drives interactive navigation, tab switching, and native furniture across Material 3, Cupertino, and Fluent UI shells. | `flutter test -d linux integration_test/platform_shells_driver_test.dart` |
| **View Coverage Driver Tests** | `integration_test/view_coverage_test.dart` | Launches the compiled native application binary on the desktop target (e.g. Linux desktop window), driving real interactions end-to-end: autofill, gateway connection, drag-and-drop zone, ZK encryption, download to host Downloads folder with physical file verification, durability inspection, bucket deletion, and live design system switches. | `flutter test -d linux integration_test/view_coverage_test.dart` |
| **Accessibility Driver Tests (WCAG AAA)** | `integration_test/accessibility_driver_test.dart` | Validates in a live application window: Semantics tree annotations, live regions, touch target dimensions (≥48×48 dp), and zero layout overflow under extreme 2.0× font scaling across all views and `SettingsView`. | `flutter test -d linux integration_test/accessibility_driver_test.dart` |
| **Folder Upload Timeout Driver Tests** | `integration_test/folder_upload_timeout_driver_test.dart` | Exercises folder upload timeouts, cancellation tokens, background worker cleanup, and graceful recovery. | `flutter test -d linux integration_test/folder_upload_timeout_driver_test.dart` |
| **Theme & Responsive Mode Driver Tests** | `integration_test/theme_and_responsive_driver_test.dart` | Validates in a live application window: all 6 color presets, light/dark/system mode dynamic switching, responsive screen mode auto-breakpoint switching (Desktop $\ge 800\text{ dp}$ vs Compact $< 800\text{ dp}$), and explicit layout mode overrides. | `flutter test -d linux integration_test/theme_and_responsive_driver_test.dart` |
| **Error Handling & Exception Driver Tests** | `integration_test/error_handling_driver_test.dart` | Validates in a live application window: offline gateway fallback, low-entropy upload disablement with warning badges, Rust Payload Studio allocation cap (>64MB) rejection, and out-of-bounds slicing safety. | `flutter test -d linux integration_test/error_handling_driver_test.dart` |
| **Live End-to-End Walkthrough Driver Tests** | `integration_test/live_driver_walkthrough_test.dart` | Drives the full end-to-end visual walkthrough on Linux or Chrome (`./tool/drive_chrome.sh walkthrough`) with zero driver code shipped in `lib/main.dart`. | `flutter test -d linux integration_test/live_driver_walkthrough_test.dart` |

---

## 8. Development Progress Log

* **Phase 1: Architecture & Bridge Hardening (Complete)**
  * Enabled cross-origin isolation via `mini-coi.js` in `web/index.html`.
  * Added `chacha20poly1305`, `blake3`, `zeroize`, and `getrandom` to Rust crate.
  * Implemented `S3nomiPayload` with `#[frb(opaque)]` smart pointers.
  * Passed 5 Rust unit tests and 5 Dart unit tests.
* **Phase 2: Live Backend Harness & Testing Infrastructure (Complete)**
  * Verified S3nomi devnet startup, tenant onboarding, and metric health checks.
  * Created `scripts/test_server.sh` and `test/test_helpers/s3nomi_fixture.dart`.
  * Automated dynamic port allocation and sandbox directory cleanup (`/tmp/s3nomi_test_*`).
  * Ran end-to-end backend integration tests against live S3nomi (`test/s3nomi_backend_test.dart`).
* **Phase 3: Pure-Rust Core & Pure-UI Flutter Views (Complete)**
  * Implemented synchronous Rust client domain logic (`ConnectionConfig`, `ConnectionStatus`, `StorageQuotaInfo`, `ObjectMetadata`, `S3nomiSession`).
  * Refactored Flutter views into pure UI layers with zero business/crypto logic in Dart.
  * Reached **100.00% branch, line, and function coverage** on all Rust domain code in `rust/src/api/`.
  * Implemented view coverage across all components.
* **Phase 4: Universal Accessibility & WCAG Compliance (Complete)**
  * Formalized the Accessibility Mission as a core product pillar.
  * Upgraded all views with semantic labels, header roles, live regions, and `AppAccessibility.announce`.
  * Enforced minimum 48×48 dp tap targets across all interactive controls.
  * Eliminated all layout overflows under extreme $2.0\times$ text magnification via responsive flex layouts.
* **Phase 5: Adaptive Multi-Design System Shells (Complete)**
  * Added `fluent_ui` and implemented `FluentShell` (Windows), `CupertinoShell` (macOS/iOS), and `MaterialShell` (Android/Linux/BSD).
  * Added `AppDesignSystem` enum and resolution logic in pure Rust (`client.rs`).
  * Built `SettingsView` with live theme switching and WCAG AA/AAA semantics.
* **Phase 6: Desktop Drag & Drop, Platform Downloads, and Driver Suite (Complete)**
  * Integrated multi-window drag & drop (`desktop_drop`) for external file drops.
  * Implemented platform Downloads directory resolution (`dirs`) and verified real file writing to disk.
  * Added bucket deletion and catalog synchronization.
  * Created initial Flutter driver suite launched on real Linux application target.
* **Phase 7: Exhaustive Panic/Exception Handling, Preset Themes, Responsive Modes & Driver Migration (Complete)**
  * **Exhaustive Panic & Exception Handling**:
    - Guarded all Rust bridge entry points with safe character slicing (`take(24)`), safe math (`saturating_add`), memory allocation cap (>100MB rejected with error), and path traversal checks.
    - Added global Flutter error handlers (`FlutterError.onError`, `PlatformDispatcher.instance.onError`) and an accessible custom `ErrorWidget.builder`.
    - Wrapped all UI dialogs, background actions, and download pipelines in try-catch blocks with live user error reporting.
  * **Accessible Preset Themes & System Dark Mode**:
    - Created 6 built-in color presets (`OceanBlue`, `ForestEmerald`, `NordicSlate`, `SunsetAmber`, `RoyalPurple`, `HighContrastMono`) strictly compliant with WCAG 2.1 AAA contrast ratios ($\ge 7.0:1$ text).
    - Added `AppThemeMode` supporting System Default, Light, and Dark modes across Material 3, Cupertino, and Fluent UI.
    - Implemented [`ThemeColors`](lib/src/utils/theme_colors.dart) helper and rich Settings UI with color swatch badges and WCAG AAA compliance indicators.
  * **Dedicated Responsive Desktop/Tablet & Small-Screen Modes**:
    - Added `AppScreenMode` (`DesktopTablet`, `CompactMobile`) and `AppScreenLayoutPreference` (`Auto`, `DesktopTablet`, `CompactMobile`) resolved in Rust.
    - Desktop/tablet mode utilizes space with expanded side navigation rails (`NavigationRail` in Material, sidebar in Cupertino, `PaneDisplayMode.expanded` in Fluent).
    - Compact small-screen mode uses compact bottom navigation bars or top panes.
  * **Driver Test Suite Migration (`integration_test/`)**:
    - Migrated UI tests into 4 dedicated native desktop driver suites: `view_coverage_test.dart`, `accessibility_driver_test.dart`, `theme_and_responsive_driver_test.dart`, and `error_handling_driver_test.dart`.
    - Preserved headless unit tests strictly where appropriate (`test/payload_test.dart` for pure crypto/FFI memory, `test/s3nomi_backend_test.dart` for live daemon onboarding).
    - Achieved 100% pass across all 4 desktop driver suites and 23/23 Cargo tests.
* **Phase 8: Comprehensive Security Remediation, Cryptographic KDF & Open Source Compliance (Complete)**
  * **Cryptographic Hardening & Static Nonce Elimination**:
    - Replaced static test keys and nonces in ChaCha20-Poly1305 with Argon2id v0x13 master key derivation (`derive_key_from_passphrase` with salt `b"s3nomi-v2-master"`), per-payload keyed BLAKE3 subkeys (`derive_key_with_salt` with prefix `b"s3nomi-v2-envelope-subkey:"`), and fresh CSPRNG 16-byte salts and 12-byte nonces generated via `getrandom` per payload.
    - Added in-memory cryptographic key zeroization upon drop (`zeroize::Zeroize`).
    - Added FFI endpoints `encrypt_envelope`, `decrypt_envelope`, `encrypt_envelope_with_key`, `decrypt_envelope_with_key`, `encrypt_with_passphrase`, `decrypt_with_passphrase`, `derive_key_from_passphrase`, and `generate_nonce`.
  * **Transparent Connection Failure & Dedicated Offline Sandbox**:
    - Eliminated silent offline fallbacks that masked gateway failures.
    - Display clear, accessible error banners on network/gateway disconnects with an explicit "Continue in Offline Sandbox Mode" action (`btn_offline_demo`).
  * **Path Traversal & SSRF Defenses**:
    - Hardened `download_object_to_path` to reject path traversal sequences (`..`), null bytes (`\0`), and empty targets.
    - Sanitized filename basenames in `download_object_to_downloads_folder` to eliminate path separators.
    - Added `validate_endpoint` blocking non-HTTP(S) schemes and cloud metadata IPs (`169.254.169.254`).
    - Redacted `secret_key` and `passphrase` in `ConnectionConfig` `Debug` string formatting.
  * **100.00% Branch & Region Coverage Maintained**:
    - Verified 651/651 regions (100.00%), 32/32 functions (100.00%), and 407/407 lines (100.00%) covered across `client.rs` and `payload.rs` in `cargo +nightly llvm-cov`.
    - 26/26 Cargo unit tests passing.
    - 10/10 headless Dart unit & backend tests passing.
  * **GitHub Open Source & Compliance Documentation**:
    - Created [`ACCESSIBILITY.md`](ACCESSIBILITY.md): VPAT / WCAG 2.1 AA & AAA Conformance Report, screen reader instructions for Orca/NVDA/VoiceOver/TalkBack, contrast audit.
    - Created [`SECURITY.md`](SECURITY.md): Zero-knowledge security model, threat matrix, cryptographic specifications, responsible disclosure policy.
    - Created [`README.md`](README.md): Architecture overview, quick start, live devnet setup, driver test execution guide.
    - Created [`CONTRIBUTING.md`](CONTRIBUTING.md): Pure-Rust architectural contract, 100% branch coverage rule, accessibility guidelines, and PR submission checklist.
* **Phase 9: Vulnerability Hunting, S3 RFC 1123 Compliance, Threat Modeling & Liability Reduction (Complete)**
  * **Supply Chain Security & Vulnerability Auditing**:
    - Conducted automated dependency auditing with `cargo audit` against RustSec Advisory Database.
    - Updated transitive crates (`anyhow 1.0.104`, `tokio 1.53.2`, `adler2 2.0.1`, `futures 0.3.34`) resolving all advisories. Verified 0 vulnerabilities across 110 dependencies.
  * **S3 RFC 1123 & Object Key Compliance**:
    - Implemented `validate_bucket_name` in pure Rust (`client.rs`): Enforces RFC 1123 / AWS S3 naming rules (3–63 chars, lowercase alphanumeric, hyphens, dots, no leading/trailing punctuation, no consecutive dots `..`, and no IPv4 formatted names).
    - Implemented `validate_object_key` in pure Rust (`client.rs`): Enforces 1–1024 byte length, rejects null bytes (`\0`) and control characters (< 0x20).
    - Integrated validations into Flutter `BucketExplorerView` (`_showNewBucketDialog`) and `UploadDialog` (`_submitUpload`) before API dispatch.
  * **Proactive Security Feedback & Passphrase Strength Evaluation**:
    - Implemented `is_endpoint_secure` detecting remote unencrypted HTTP vs TLS/HTTPS vs local loopback (`127.0.0.1`, `localhost`, `::1`). Added live UI warning banner in `ConnectionView`.
    - Implemented `evaluate_passphrase_strength` in Rust calculating entropy score (0–4), `PassphraseRating` (`Weak`, `Fair`, `Good`, `Strong`), and actionable feedback. Added live UI strength badge in `ConnectionView`.
  * **Comprehensive STRIDE/DREAD Threat Modeling & Legal Disclaimers**:
    - Created [`THREAT_MODEL.md`](THREAT_MODEL.md): Full STRIDE and DREAD threat matrix across trust zones 0–3 with detailed risk scores and mitigations.
    - Created [`COMPLIANCE.md`](COMPLIANCE.md): Conformance matrix for NIST/FIPS, RFC 8439 / 8937, S3 RFC 1123, GDPR / CCPA, U.S. Section 508, EN 301 549, and EAR (ECCN 5D002).
    - Created [`DISCLAIMER.md`](DISCLAIMER.md): Non-custodial zero-knowledge storage disclaimer, permanent key loss warning, decentralized P2P immutability notice, AS-IS warranty limitation, and cryptographic export notice.
    - Created [`PRIVACY.md`](PRIVACY.md): Zero-telemetry policy, local-only processing guarantee, and GDPR Article 17 cryptographic erasure compliance.
    - Added [`LICENSE-MIT`](LICENSE-MIT) and [`LICENSE-APACHE`](LICENSE-APACHE): Dual open-source licenses.
  * **100.00% Branch & Region Coverage Preserved**:
    - Reached 754/754 regions (100.00%), 36/36 functions (100.00%), and 462/462 lines (100.00%) covered across `client.rs` and `payload.rs`.
    - 30/30 Cargo unit tests passing.
    - 10/10 headless Dart unit & backend tests passing; 0 issues on `dart analyze`.
    - All 4 native Linux driver test suites passing.
* **Phase 10: Live S3nomi Daemon Orchestration, Removal of Precooked State & Live Driver Verification (Complete)**
  * **Elimination of Baked-in / Precooked Elements**:
    - Removed `welcome_package.bin` from `S3nomiSession::new` (session now initializes with an empty object list: `objects: Vec::new()`).
    - Cleared dummy credentials from `ConnectionConfig::default_config()` (now empty strings for endpoint, tenant, bucket, and keys).
    - Removed dummy `sample.bin` fallback objects from `MaterialShell`, `CupertinoShell`, and `FluentShell`.
    - Removed hardcoded `'test-bucket'` fallback from `BucketExplorerView` and implemented accessible empty states when no objects or buckets exist.
    - Updated `DurabilityInspectorView` to support nullable `ObjectMetadata? item` with an accessible "No Object Selected" state.
  * **Pure-Rust Local Server Daemon Orchestrator (`client.rs`)**:
    - Implemented `start_local_s3nomi_gateway(port, tenant, bucket) -> Result<LocalServerInfo, String>` running on FRB's asynchronous threadpool: executes `onboard` binary to provision the Fjall database directory (`--db`) and HMAC credentials, writes `credentials.env`, launches `s3nomi` with `--devnet`, polls health up to 24s via TCP stream, and returns live PID and onboarded credentials.
    - Implemented `stop_local_s3nomi_gateway(pid: u32) -> Result<bool, String>` for graceful SIGTERM shutdown and process verification.
    - Implemented `is_local_s3nomi_running(port: u16) -> bool` using raw `TcpStream` HTTP/1.0 `/metrics` probing without external HTTP dependencies.
  * **Dedicated UI Server Launcher in `ConnectionView`**:
    - Added `btn_start_local_server` (`FilledButton.icon`) styled with accessible contrast, loading indicator, and screen-reader announcements (`AppAccessibility.announce`).
    - Dynamically parses port from endpoint input, invokes `startLocalS3NomiGateway`, auto-fills live credentials into form fields, and connects to the gateway.
  * **End-to-End Live Driver Verification & 100% Test Pass**:
    - Updated `integration_test/view_coverage_test.dart` to launch and connect to the real running S3nomi devnet backend via `S3nomiTestFixture` in `setUpAll`, completely removing offline sandbox fallbacks.
    - Verified 100% pass across all 4 native Linux desktop driver suites (`view_coverage_test.dart`, `accessibility_driver_test.dart`, `theme_and_responsive_driver_test.dart`, `error_handling_driver_test.dart`).
    - Verified 10/10 headless Dart unit & backend tests passing (`flutter test`).
    - Maintained 100.00% branch, region, function, and line coverage in Rust: 1240 / 1240 regions (100.00%), 49 / 49 functions (100.00%), 833 / 833 lines (100.00%) in `cargo +nightly llvm-cov` across 34 unit tests with 0 warnings.
* **Phase 11: Real S3 Path-Style Hierarchies, Desktop Right-Side Drawers, Transparent Dialog Fix & Multi-Shell Driver Verification (Complete)**
  * **S3 Path-Style Folder & Key Hierarchy (Pure Rust Domain Engine)**:
    - Implemented `S3FolderListing` struct (`current_prefix`, `subfolders`, `files`) in `client.rs`.
    - Added `ObjectMetadata::is_folder` and `get_display_name` methods for relative folder display.
    - Implemented `S3nomiSession::list_folders_and_files`, `create_folder` (creates 0-byte directory markers ending with `/`), and `delete_folder` (recursively cleans up all prefix contents).
    - Preserved 100.00% branch and region coverage in Rust (1,334 / 1,334 regions, 51 / 51 functions, 898 / 898 lines across 35 unit tests).
  * **Interactive S3 Breadcrumb & Folder Explorer in Flutter**:
    - Updated `BucketExplorerView` with breadcrumb navigation (`_buildBreadcrumbs`), root crumb (`crumb_root`), and path segments.
    - Added `btn_navigate_up` to navigate to parent directories.
    - Added `btn_new_folder` with dialog to create S3 folder prefixes.
    - Added folder tiles (`tile_folder_$idx`) with navigation on tap and folder deletion (`btn_delete_folder_$idx`).
    - Added file tiles with extension-aware icons, size display, direct downloads, and Durability Inspector access.
    - Updated Multi-Window drag-and-drop to preserve current active prefix.
  * **Transparent Dialog Elimination (Windows / Fluent UI Accessibility Fix)**:
    - Wrapped `UploadDialog` in a solid, opaque `Material` surface (`Theme.of(context).colorScheme.surface`, elevation 12, shadow, and high-contrast outline).
    - Completely resolved accessibility transparency issues when running under `FluentApp` and custom shell themes.
    - Added local file path loader (`input_local_file_path`, `btn_load_local_file`) enabling users to load arbitrary disk files directly into the zero-knowledge payload pipeline.
  * **Desktop Right-Side Settings Drawer & Duplicate Header Fix**:
    - Eliminated duplicate "Settings & Appearance" header by adding `showHeader` property to `SettingsView` (omitting internal title when hosted inside titled dialogs like `ContentDialog`).
    - Implemented slide-in right drawer on large screens (`>= 720dp`) across `FluentShell`, `CupertinoShell`, and `MaterialShell` using `showGeneralDialog` with `SlideTransition` from `Offset(1.0, 0.0)`, saving vertical viewport space on workstations and tablets.
  * **Multi-Shell Native Driver Verification**:
    - Enhanced `integration_test/view_coverage_test.dart` to actively exercise and interact with navigation and settings across all platform shells (`fluent_shell`, `cupertino_shell`, `material_shell`) against live running backend daemons.
    - Verified all 4 native Linux desktop driver suites passing with 100% success.
* **Phase 12: Storage Explorer Renaming, In-Place Storage List Drop Target, Unified Upload FAB & Clean Server/DB Exit Shutdown (Complete)**
  * **Removed Autofill Button & Enhanced Live Server Launch**:
    - Eliminated obsolete `btn_autofill` from `ConnectionView` as `btn_start_local_server` automatically executes onboarding, provisions credentials, and prepopulates the connection form live.
    - Expanded `btn_connect` to full width for enhanced accessibility and visual clarity.
  * **Renamed "Bucket Explorer" to "Storage Explorer"**:
    - Updated navigation labels, semantic announcements, empty states, and view headers across `MaterialShell`, `CupertinoShell`, `FluentShell`, and `DurabilityInspectorView`.
    - Added `StorageExplorerView` as primary class with `typedef BucketExplorerView = StorageExplorerView` and both `view_storage_explorer` and `view_bucket_explorer` keys for 100% backwards compatibility.
  * **Unified Upload FAB with Native File & Folder Pickers**:
    - Eliminated redundant standalone browse buttons and replaced them with a single Floating Action Button (`fab_upload`).
    - Tapping the FAB opens an accessible upload picker sheet (`sheet_upload_picker`) offering:
      1. Native File Picker (`btn_pick_files`) via `FilePicker.pickFiles()`.
      2. Native Directory Picker (`btn_pick_folder`) via `FilePicker.getDirectoryPath()` for recursive folder uploads.
      3. Cryptographic Payload Studio (`btn_open_custom_payload`) for live Shannon entropy testing and slicing.
  * **In-Place Drag & Drop Direct Over Storage Contents**:
    - Removed standalone `card_drag_drop_zone` Card.
    - Wrapped the active storage contents list (breadcrumbs, header, empty state, and folder/file items) inside `DropTarget`.
    - Renders active visual border and indicator banner when dragging over the storage browser.
    - On drop, automatically reads dropped files and recursively traverses dropped directories, uploading each object directly under the currently open S3 prefix (`_currentPrefix`) with zero-knowledge encryption ($H \ge 7.9$).
  * **Automatic Server & Database Teardown on Application Exit**:
    - Pure Rust Engine: Added `shutdown_and_cleanup_local_server(port, pid)` to terminate the gateway process and completely delete the run directory `/tmp/s3nomi_srv_{port}` along with the `s3nomi.db` Fjall LSM-tree directory and spool caches.
    - Session Lifecycle Tracking: `S3nomiSession.set_spawned_server` tracks if the server was started by the app; `shutdown_and_cleanup_server` safely stops and purges the DB *only if* the gateway was started by the app.
    - Flutter Exit Handling: Registered `AppLifecycleListener(onExitRequested: ...)` in `S3nomiApp` and POSIX signal handlers (`ProcessSignal.sigint`, `ProcessSignal.sigterm`) in `main.dart` to guarantee full cleanup on exit, window close, or process termination.
    - Pure-Rust 100.00% Coverage: Maintained 1,396 / 1,396 regions (100.00%), 52 / 52 functions (100.00%), and 936 / 936 lines (100.00%) in `cargo +nightly llvm-cov` across 36 tests.
    - Verified 100% pass across all 4 Linux driver test suites and all 10 headless tests.
* **Phase 13: Enforced Synchronous Uploads, Genuine Autonomi Datamaps & Zero-Mock Backend Concurrency (Complete)**
  * **Strict Synchronous Upload Mode Enforcement**:
    - Pure Rust Engine (`s3_client.rs` & `client.rs`): Injected `("x-s3nomi-sync", "true")` for all PUT object requests, forcing the backend gateway to wait until the decentralized Autonomi network commit completes before returning HTTP 200.
    - Extended Reqwest client HTTP timeout to 120 seconds in `s3_client.rs` to allow decentralized chunk quoting, on-chain EVM payment settlement, and disaster recovery ledger commits to complete without premature timeouts.
    - Removed all synthetic, fake, or template datamap fallbacks in `s3_client.rs`: Non-folder objects return genuine `autonomi://` datamap URIs parsed directly from the `x-amz-meta-datamap` response header, guaranteeing zero fake metadata.
  * **Backend Database Concurrency & Polling Protection (`../s3nomi`)**:
    - Configured embedded Fjall LSM-tree database storage (`s3nomi.db`) in `onboard.rs` and `main.rs` (`--db <dir>`) with single-writer `DbWriter` and lock-free concurrent `DbStore` readers so background writer transactions never block concurrent readers.
    - Expanded `read_pool` max connections from 8 to 64 in `main.rs` to eliminate connection starvation during concurrent client and background worker operations.
    - Extended gateway synchronous commit polling loop to 90 seconds in `gateway.rs` and protected the query with a 500ms non-blocking `tokio::time::timeout`.
  * **OS-Level Pipe Deadlock Elimination in Test Fixture**:
    - Replaced the Dart event-loop stdout/stderr pipe consumer in `s3nomi_fixture.dart` with OS-level kernel file redirection (`exec "$0" "$@" > server.log 2>&1`), preventing 64KB pipe buffer deadlocks while Dart's main isolate executes blocking Rust FFI calls.
    - Added log filtering (`s3nomi=debug,ant_core=info,s3s=info,warn`) to reduce verbose transport trace volume by 99% while preserving all critical server telemetry.
  * **Live End-to-End Persistence & Roundtrip Verification**:
    - Verified all 5 live integration tests in `test/s3nomi_backend_test.dart` pass (`00:18 +5: All tests passed!`): confirms genuine persistence to `disk_info` and `object_index` in `s3nomi.db`, live Autonomi decentralized chunk quoting across 25 nodes, on-chain token payment, disaster recovery ledger sequence publishing, and round-trip payload decryption matching original raw bytes.
    - All 14 tests across the entire Flutter test suite pass cleanly (`flutter test`).
    - All 47 Rust unit tests in `s3nomi_app/rust` pass (`cargo test`).
    - All 68 Rust unit tests in `../s3nomi` pass (`cargo test --lib`).
    - Full roundtrip integration test in `../s3nomi` passes (`cargo test --test integration_test`).
    - Verified clean static analysis with 0 issues (`flutter analyze`).
* **Phase 14: Pixel-Streaming DRM Code Viewer & Anti-Exfiltration Storage Vault (Complete)**
  * **Compile-Time Encrypted S3nomi Storage Vault (`rust/src/drm/vault.rs` & `rust/build.rs`)**:
    - Discovers and packages all 42 proprietary source, test, benchmark, and manifest files of the neighboring `s3nomi` crate (`../s3nomi`).
    - Encrypts file contents at build time using ChaCha20-Poly1305 AEAD (`AAD = path.as_bytes()`) with per-file keyed BLAKE3 subkeys (`b"s3nomi-drm-vault-aead-v2:"`) and a 4-share XOR split master key so plaintext code strings are never stored in binary rodata.
    - Decrypts files in-place on demand using zero-knowledge `Zeroizing<String>` memory containers, securely zeroizing sensitive source strings immediately after rasterization.
    - Exposes `list_vault_files()` providing path, category (Core Source, Unit Test, Integration Test, Binary, Configuration), line counts, and summaries.
  * **Pure-Rust Syntax Highlighting & Glyph Rasterization (`rust/src/drm/rasterizer.rs` & `rust/src/drm/syntax.rs`)**:
    - High-performance monospace TTF font rasterizer using embedded `LiberationMono-Regular.ttf`, `skrifa = "0.40"`, and `ab_glyph_rasterizer = "0.1.8"`.
    - Pure-Rust syntax tokenizer categorizing keywords, types, functions, comments, string literals, numbers, macros, and operators.
    - Renders line gutter, right-aligned line numbers, and syntax-highlighted code directly onto a 2D RGBA pixel buffer in Rust in <1ms without any C/C++ dependencies.
  * **Forensic Watermarking & Analog Leak Attribution (`rust/src/drm/watermark.rs`)**:
    - Steganographically embeds the licensee tenant ID and authenticated timestamp into the blue-channel LSBs of background pixels with BLAKE3 keyed MAC verification.
    - Visually imperceptible (< 0.4% luminance delta) yet deterministically verifiable via `extract_forensic_watermark` and `verify_forensic_watermark`.
    - Protects against the "analog hole" (physical camera photographs of the screen).
  * **Flutter Zero-Text "Dumb Canvas" Presentation (`lib/src/views/secure_code_view.dart`)**:
    - Code is rendered exclusively as raw decoded `ui.Image` pixels via `RawImage` wrapped in `ExcludeSemantics(excluding: true)`.
    - Zero `Text` widgets, zero text nodes in the accessibility tree (blocking TalkBack/UIAutomator scrapers), zero plaintext strings in Dart heap GC, zero clipboard exfiltration.
    - Smooth scrolling with wheel, vertical drag gestures, and keyboard navigation (Arrow Up/Down, Page Up/Down).
    - Integrated seamlessly into all 3 adaptive shells (`MaterialShell`, `CupertinoShell`, `FluentShell`) and the `StorageExplorerView` toolbar and object rows.
  * **Full Verification Suite**:
    - 57 / 57 Rust unit tests passing (`cargo test`).
    - 14 / 14 Flutter tests passing (`flutter test`).
    - Zero static analysis warnings (`flutter analyze`).
* **Phase 15: Dual Upload Modes (Fast Mode vs Synchronous Autonomi Network Commit) (Complete)**
  * **Dual Upload Mode Strategy (`rust/src/api/client/` & `rust/src/s3_client.rs`)**:
    - Implemented `AppUploadMode` enum (`Sync`, `Fast`) exposed across the bridge.
    - Synchronous Mode (`AppUploadMode::Sync`): Injects `("x-s3nomi-sync", "true")` header on `put_object_advanced`, holding the connection open until decentralized chunk quoting, EVM payment settlement, container packing, and disaster recovery ledger commits complete, returning authentic `autonomi://` datamap URIs.
    - Fast Mode (`AppUploadMode::Fast`): Omits `x-s3nomi-sync`, returning an immediate HTTP 200 as soon as the payload is spooled to the gateway's local disk cache (`disk_info`), offloading Autonomi decentralized network commitment to the gateway's background batcher.
    - Session State: Managed in `S3nomiSession.get_upload_mode()` and `set_upload_mode()`.
  * **Intelligent Network Retry & Fallback Mechanism**:
    - Pure-Rust S3 client gracefully handles 503 SlowDown and retry conditions without dropping payloads.
    - UI toggle in `ConnectionView` / `SettingsView` allows runtime switching between Fast and Synchronous modes with explanatory tooltips.
* **Phase 16: Right-Click Context Menus, Recursive S3 Directory Tree Downloads & Off-Thread Isolate Workers (Complete)**
  * **Cross-Platform Secondary Tap & Right-Click Context Menus**:
    - Integrated desktop pointer listeners (`Listener(onPointerDown: ...)`) and secondary tap events on both folder and file items in `StorageExplorerView`.
    - Added accessible 3-dots popup buttons (`btn_folder_options_$idx`, `btn_file_options_$idx`) ensuring keyboard and screen-reader users retain full parity with mouse users.
    - Context actions: Download Folder (Recursive), Delete Folder, Inspect Durability, Copy S3 URI / Path, Download File, Delete File.
  * **Recursive S3 Directory Tree Download & Reassembly**:
    - Pure-Dart & Rust coordinated recursive folder download pipeline: Queries S3 prefix hierarchies, retrieves all child objects sequentially or concurrently, creates corresponding directory structures on the host filesystem under Downloads (`dirs::download_dir()`), and saves verified decrypted payloads.
    - Added real-time download progress tracking with animated progress bar, percentage counter, and processed file indicators.
  * **Off-Thread Dart Isolate Workers (`lib/src/utils/folder_transfer_workers.dart`)**:
    - Pre-scanning deep local directory trees moved off the UI isolate via `compute(_scanDirectoryWorker)`, eliminating UI freezes during directory traversal.
    - Multi-file directory uploads executed in dedicated worker isolates via `Isolate.spawn` with primitive, serializable messages (`DirectoryUploadWorkerArgs`).
    - Fault-tolerant isolate error loop: Isolates log individual file transfer failures without aborting the batch job, successfully finishing all remaining files.
  * **Pulsing Progress Bars (`lib/src/widgets/pulsing_progress_bar.dart`)**:
    - Smoothly animated linear progress indicators for asynchronous operations.
* **Phase 17: DRM Native Shell Furniture, Forensic Leak Attribution & Sticky Viewport Navigation (Complete)**
  * **Native Platform Shell Furniture for Secure Code Viewer (`lib/src/views/secure_code_view.dart`)**:
    - Adapted DRM viewer chrome to match native host shells:
      - **Cupertino Shell**: `CupertinoNavigationBar`, segmented file picker controls, Cupertino button styling.
      - **Fluent Shell**: `fluent_ui` `CommandBar`, `ComboBox` selectors, acrylic background surfaces.
      - **Material Shell**: Material 3 `TopAppBar`, popup menus, tonal container elevations.
    - Constrained Dropdown Geometry: Dropdown selector is dynamically constrained to the longest file path string, preventing horizontal viewport clipping or overflow.
    - Session Memory: Remembers active scroll offset and active selected file across shell changes and navigation switches.
  * **Forensic Watermarking & Leak Attribution Verification (`rust/src/drm/watermark.rs`)**:
    - Deterministic LSB blue-channel steganography embedding licensee tenant ID and Unix timestamp with 64-bit BLAKE3-MAC tamper verification.
    - Verified extraction and tamper-detection unit tests (`test_watermark_tamper_detection`, `test_apply_and_extract_watermark_in_pixels`).
  * **Responsive Sticky Storage Navigation & Quota Relocation**:
    - Sticky Navigation Bar: Breadcrumb trail and "New Folder" primary bar stick to the top of the viewport during scrolling through deep S3 folder listings.
    - Relocated storage quota indicators to `SettingsView` drawer, freeing vertical canvas for storage browsing.
    - Added accessible "Are You Sure?" deletion confirmation dialogs for both files and folders, displaying full prefix paths and affected child counts.
* **Phase 18: Technical Debt Reduction, Explorer Decomposition & Architecture Modularization (Complete)**
  * **Modular Decomposition of Storage Explorer**:
    - Refactored monolithic `bucket_explorer_view.dart` from 3,809 lines to 2,453 lines (>35% reduction in technical debt and cognitive complexity).
    - Extracted modular subsystems:
      - `lib/src/models/folder_transfer_models.dart`: Transfer progress, cancellation tokens, scan models.
      - `lib/src/utils/folder_transfer_workers.dart`: Background isolates and directory scan workers.
      - `lib/src/widgets/pulsing_progress_bar.dart`: Reusable animated progress bar widget.
      - `lib/src/views/explorer/explorer_dialogs.dart`: Delete folder/file confirmation dialogs and folder creation dialogs.
      - `lib/src/views/explorer/explorer_breadcrumbs.dart`: Sticky breadcrumbs navigation bar.
      - `lib/src/views/explorer/transfer_folder_tiles.dart`: Folder and file item renderers with context menus.
  * **Deduplicated Shell Layouts**:
    - Unified navigation rail, drawer, and tab bar patterns across Material 3, Cupertino, and Fluent UI shells.
  * **Exhaustive Test Verification**:
    - **71 Rust Unit Tests** passing (`cargo test`).
    - **98.47% Line Coverage** on hand-written Rust domain code (1,350 / 1,371 lines).
    - **45 Flutter Unit & Widget Tests** passing (`flutter test --concurrency=1 test/`).
    - **4 Native Linux Desktop Integration Driver Suites** passing:
      1. `integration_test/platform_shells_driver_test.dart`
      2. `integration_test/view_coverage_test.dart`
      3. `integration_test/accessibility_driver_test.dart`
      4. `integration_test/folder_upload_timeout_driver_test.dart`
    - Zero static analysis warnings (`flutter analyze`).
* **Phase 19: Complete Zero-Copy FFI Pipeline & Opaque Memory Hardening (Complete)**
  * **Direct OS-to-S3 Upload Pipeline (`upload_file_from_path` & `upload_file_from_path_mode`)**:
    - Eliminated Dart VM heap byte buffer allocations when uploading files from disk.
    - Added safe path validations (rejection of null bytes `\0`, path traversal `..`, and empty paths).
    - In-place AEAD encryption and HTTP streaming occur entirely in Rust without copying byte arrays over FFI.
  * **Zero-Copy Ingestion (`S3nomiPayload::from_file`)**:
    - Files on the host filesystem are loaded directly into Rust heap memory as `RustAutoOpaque` handles without serializing bytes across the bridge.
  * **Opaque Handle Uploads (`upload_payload` & `upload_payload_mode`)**:
    - Allows passing opaque references `&S3nomiPayload` across FFI without byte duplication, preserving in-place encryption states.
  * **In-Memory Zero-Copy Downloads (`download_object_to_payload`)**:
    - S3 objects download and decrypt directly into Rust heap memory, returning opaque handles to Dart without crossing the bridge by value.
  * **Caller Optimizations**:
    - Updated `folder_transfer_workers.dart` to use `uploadFileFromPathMode`.
    - Updated `bucket_explorer_view.dart` to use `_uploadFile` for directory drops, picked files, and dropped files.
    - Updated `upload_dialog.dart` to use `fromFile` and `uploadPayload`.
  * **Exhaustive Test Verification**:
    - **73 Rust Unit Tests** passing (`cargo test`).
    - **98.28% Line Coverage** on hand-written Rust domain code (1,369 / 1,393 lines).
    - **47 Flutter Unit & Widget Tests** passing (`flutter test --concurrency=1 test/`).
    - Zero static analysis warnings (`flutter analyze`).
* **Phase 20: Streaming Multi-Gigabyte Uploads & Platform Release Packaging (Next)**
  * Implement streaming SigV4 chunked transport in Rust for multi-gigabyte uploads over unbounded channels.
  * Multi-window customer demo mode and native installer packaging (.deb, .rpm, .msix, .dmg).




