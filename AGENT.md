# AGENT.md — S3nomi Client Engineering Manual (`s3nomi_app`)

Authoritative architecture map, fast inner-loop verification guide, step-by-step change playbooks, and non-negotiable invariants for human engineers and AI coding agents working in `s3nomi_app`.

---

## 1. System Overview & Gateway Contract

`s3nomi_app` is the cross-platform zero-knowledge client (`Flutter >=3.47.0` / `Dart ^3.13.0` + `Rust 1.85+` workspace `[".", "s3nomi_inspection"]` + `flutter_rust_bridge 2.13.0`) for **S3nomi**, an S3-compatible gateway backed by the decentralized **Autonomi** storage network.

- **Dual-Language Boundary:** Security-critical cryptography, payload inspection, SigV4 S3 transport, session/quota accounting, filesystem guards, local daemon lifecycle, and DRM glyph rasterization live in pure Rust (`rust/`). Flutter (`lib/`) renders adaptive UI across Material 3, Cupertino, and Fluent UI, manages accessibility/focus, and coordinates background worker pools without holding plaintext keys or DRM code strings in the widget tree.
- **Zero-Knowledge Gateway Admission:** S3nomi rejects unencrypted uploads with `HTTP 403 AccessDenied`. `rust/s3nomi_inspection` runs the exact server-side magic-byte and size-scaled Shannon entropy ($H \ge 7.9$ bits/byte for $\ge 8\text{ KiB}$) inspection over the leading `256 KiB` window before transmission.
- **Dual Upload Modes & Autonomi Coordinates:** Fast mode (`is_sync == false`, default) spools immediately on the gateway (`data_map = "spooled"`), while Synchronous mode (`x-s3nomi-sync: true`) waits for decentralized Autonomi consensus and returns `x-amz-meta-datamap` (`autonomi://...`), `x-amz-meta-batch-offset`, and `x-amz-meta-file-length`.
- **Hermetic Standalone Builds vs Optional `../s3nomi`:** `s3nomi_app` compiles, lints, and runs all `242` Rust workspace tests and `228+` fast Flutter tests **100% hermetically** without a sibling `../s3nomi` checkout (`rust/s3nomi_inspection` compiles `fallback/` and `rust/build.rs` deterministically encrypts a standalone fallback vault). Having `../s3nomi` (or `$S3NOMI_DIR`) + Foundry `anvil` built enables embedding the 159 upstream `s3nomi` server files into the DRM vault and running `@Tags(['live-daemon'])` `--devnet` fixtures.

---

## 2. Authoritative Module Map

### 2.1 Rust Workspace (`rust/Cargo.toml` — `[".", "s3nomi_inspection"]`)

`flutter_rust_bridge.yaml` sets `rust_input: crate::api`, encoding `rust/src/api/**` paths directly into generated Dart bindings (`lib/src/rust/api/**`) and C/WASM wire symbols. Keep `rust/src/api/**` as **thin `#[frb]` facades** and implement domain engines in sibling modules under `rust/src/`:

| Path | Responsibility |
| :--- | :--- |
| [`rust/src/lib.rs`](rust/src/lib.rs) | Crate root wiring `api`, `crypto_v3`, `drm`, `errors`, `frb_generated`, `fs_security`, `local_daemon`, `s3_client`, `s3_utils`, `session_core`, `transfer_engine`, and `#[cfg(test)] test_support`. |
| [`rust/src/errors.rs`](rust/src/errors.rs) | Structured `S3nomiError` + 22-variant `S3nomiErrorCode` (`impl FrbException` in Dart + `[s3nomi:<code>]` wire tags for `StreamSink::add_error`). |
| [`rust/src/crypto_v3/`](rust/src/crypto_v3/mod.rs) | Zero-knowledge v3 crypto engine (`header.rs`, `kdf.rs`, `stream_aead.rs`, `canary.rs`, `tests.rs`): `32B` `EnvelopeHeaderV3` (`b"S3N\x03"`), `V3WireLayout`, per-tenant `64 MiB` (`65,536 KiB, t = 3, p = 1`) Argon2id + keyed BLAKE3 KDFs, single/multi-chunk `8 MiB` STREAM ChaCha20-Poly1305 (`37B` AAD), and `.s3nomi-vault-canary.v3` verification. |
| [`rust/src/fs_security.rs`](rust/src/fs_security.rs), [`rust/src/fs_security/downloads_dir.rs`](rust/src/fs_security/downloads_dir.rs) | Component-wise `symlink_metadata` walks, Windows ADS/DOS-device checks, Darwin SSV normalization, `O_NOFOLLOW` / `FILE_FLAG_OPEN_REPARSE_POINT` + `(dev, ino)` verified openers, RAII `AtomicPartFile`, and platform Downloads path resolution. |
| [`rust/src/s3_utils.rs`](rust/src/s3_utils.rs), [`rust/src/s3_client.rs`](rust/src/s3_client.rs), [`rust/src/s3_client/`](rust/src/s3_client) | SSRF / HTTPS-or-loopback validators (`s3_utils.rs`) and dual-target SigV4 S3 client (`cancel.rs`, `sigv4.rs`, `retry.rs`, `types.rs`, `data_plane.rs`, `control_plane.rs`, `wasm_http.rs`, `xml.rs`, `tests.rs`) supporting `reqwest::blocking` on Native and synchronous `XMLHttpRequest` + `Atomics.wait` on `wasm32`. |
| [`rust/src/session_core/`](rust/src/session_core/mod.rs) | Modular session sub-stores (`vault_auth.rs`, `bucket_catalog.rs`, `quota_tracker.rs`, `ui_preferences.rs`, `tests.rs`): `VaultAuthState`, `BucketCatalogStore`, `QuotaTracker`, and dedicated-lock `UiPreferences`. |
| [`rust/src/transfer_engine/`](rust/src/transfer_engine/mod.rs) | Pure-Rust transfer pipelines (`context.rs`, `single_transfer.rs`, `streaming_upload.rs`, `streaming_download.rs`, `datamap_sync.rs`, `folder_ops.rs`, `wasm_dom_download.rs`, `tests.rs`): S3 Multipart uploads (`~80 GiB`), `Range` + `If-Match` streaming downloads, `/_s3nomi/manifest` & parallel `HEAD` polling, and batch `DELETE`. |
| [`rust/src/local_daemon/`](rust/src/local_daemon/mod.rs) | Local `s3nomi --devnet` sandbox engine (`discovery.rs`, `process_tree.rs`, `credentials_env.rs`, `launcher.rs`, `tests.rs`) parameterized by `DaemonEnvConfig` for hermetic testing. |
| [`rust/src/drm/`](rust/src/drm/mod.rs), [`rust/build.rs`](rust/build.rs) | Anti-exfiltration DRM engine (`vault.rs`, `syntax.rs`, `rasterizer.rs`, `watermark.rs`): deterministic build-time 4-share XOR + ChaCha20-Poly1305 `vault_ciphertexts.bin` (`include_bytes!`), anti-preload/anti-debug checks, two-pass syntax highlighter, `skrifa` + `ab_glyph_rasterizer` RGBA8888 renderer, and `S3WM` blue-LSB keyed-BLAKE3 watermarking. |
| [`rust/src/api/`](rust/src/api/mod.rs) | Thin FRB facade: `mod.rs` (`FLUTTER_RUST_BRIDGE_HANDLER` `LazyLock` pool), `payload.rs` + `payload/tests.rs` (`S3nomiPayload` opaque studio handle), `drm.rs` (viewport render FFI), `client.rs` + `client/{config,diagnostics,errors,keychain,local_server,metrics,session,transfers}.rs` (`S3nomiSession`, `GatewayListSource`, `ConnectionConfig`, `LocalServerInfo`), and `client/tests/{mod,support,config_tests,local_server_tests,metrics_quota_tests,session_vault_tests,transfer_tests}.rs`. |
| [`rust/src/test_support/`](rust/src/test_support/mod.rs) | Rust unit-test S3 mock server (`mock_s3.rs` — `TestS3Server`, `RecordedRequest`, `allocate_ephemeral_port`) supporting stateful CRUD, `Range`/`If-Match`, Multipart Upload, `/metrics`, and fault injection. |
| [`rust/s3nomi_inspection/`](rust/s3nomi_inspection/Cargo.toml) | Rust 2024 workspace subcrate (`build.rs`, `src/lib.rs`, `fallback/inspection.rs`, `fallback/mimetype/**`) synced with `../s3nomi` via [`tool/sync_inspection_fallback.sh`](tool/sync_inspection_fallback.sh). |

### 2.2 Flutter Presentation, Transfers & Platform Bridges (`lib/`)

| Path | Responsibility |
| :--- | :--- |
| [`lib/main.dart`](lib/main.dart) | `S3nomiApp` bootstrap, sanitized `ErrorWidget.builder`, `RustLib.init()`, mobile Downloads bridge init, `AppPersistenceService` restore, and `stopSpawnedServer()` exit/signal hooks (**preserving** `s3nomi.db` and `spool/`). |
| [`lib/src/constants/widget_keys.dart`](lib/src/constants/widget_keys.dart) | Single source of truth (`AppKeys`) for all `177` static widget/semantic keys and `28` parameterized key builders. |
| [`lib/src/shells/`](lib/src/shells/shell_navigation_mixin.dart) | `shell_navigation_mixin.dart` (`IndexedStack` state, bucket bar, focus restoration), `material_shell.dart`, `cupertino_shell.dart`, `fluent_shell.dart`, and `adaptive_settings_dialog.dart`. |
| [`lib/src/widgets/`](lib/src/widgets/pulsing_progress_bar.dart) | `adaptive/{adaptive_context,shell_chrome_widgets,adaptive_action_menu,adaptive_text_input_dialog}.dart`, `pulsing_progress_bar.dart`, and `s3nomi_snake_icon.dart`. |
| [`lib/src/views/`](lib/src/views/bucket_explorer_view.dart) | Feature views & controllers:<br>• `connection_view.dart` + `connection/{connection_view,connection_auth_controller,keychain_persistence_card,dev_local_server_sandbox_card,vault_session_actions}.dart`<br>• `bucket_explorer_view.dart` (`StorageExplorerView`) + `explorer/{explorer_breadcrumbs,explorer_catalog_controller,explorer_dialogs,explorer_drop_handler,explorer_focus_registry,explorer_item_tiles_and_menus,transfer_folder_tiles}.dart`<br>• `upload_dialog.dart` + `upload_studio/{upload_dialog,payload_studio_controller,payload_studio_sections}.dart`<br>• `secure_code_view.dart` + `secure_code/{secure_code_view,drm_pane_controller,drm_pane_viewport,drm_shell_toolbar}.dart`<br>• `settings_view.dart` + `settings/{settings_view,appearance_section,vault_security_section,quota_card,diagnostics_card}.dart`<br>• `durability_inspector_view.dart` |
| [`lib/src/transfers/`](lib/src/transfers/explorer_transfer_controller.dart) | Transfer orchestration: `explorer_transfer_controller.dart`, `single_file_transfer_service.dart`, `folder_upload_coordinator.dart`, `folder_download_coordinator.dart`, and `worker_batch_runner.dart`. |
| [`lib/src/models/`](lib/src/models/folder_transfer_models.dart) | `folder_transfer_models.dart` (`TransferWorkerPoolLimiter`, `FolderTransferPhase`, `DirectoryUploadWorkerArgs`, prefix overlap guards) and `web_transfer_models.dart` (`WebUploadFileSliceSource`, `WebFolderDownloadResult`, streaming constants). |
| [`lib/src/utils/`](lib/src/utils/s3nomi_error_formatter.dart) | Cross-cutting services & bridges: `accessibility.dart` (`AppAccessibility`), `theme_colors.dart` (`ThemeColors`), `s3nomi_error_formatter.dart` (`S3nomiErrorFormatter`), `s3nomi_ffi_validators.dart`, `app_persistence.dart` (`AppPersistenceService`), `keychain_bridge.dart` (`NativeKeychainBridge`), `android_saf_bridge.dart` (`AndroidSafBridge`), `apple_storage_bridge.dart` (`AppleStorageBridge`), `streaming_download_pump.dart`, `zip_stream_writer.dart`, `diagnostic_logger.dart` (`AppDiagnosticLogger`), `debug_rust_lib_override.dart`, `web_runtime_config.dart`, `folder_transfer_workers{,_io,_web}.dart`, `platform_io{,_io,_web}.dart`, and `lib/src/utils/web/{fsa_dom_types,web_file_pickers,web_stream_downloads,web_staging_fs}.dart`. |
| [`lib/src/l10n/`](lib/src/l10n/l10n.dart) | Bilingual localization catalogs (`app_en.arb` with `@key.description` metadata, `app_es.arb`) and generated `app_localizations*.dart`. |
| [`lib/src/rust/`](lib/src/rust/frb_generated.dart) | Auto-generated `flutter_rust_bridge` 2.13 Dart/FFI/WASM bindings (**never hand-edit**). |
| Native Host Bridges | Darwin: [`ios/Runner/S3nomiKeychainHandler.swift`](ios/Runner/S3nomiKeychainHandler.swift), [`ios/Runner/AppDelegate.swift`](ios/Runner/AppDelegate.swift), [`macos/Runner/MainFlutterWindow.swift`](macos/Runner/MainFlutterWindow.swift). Android: [`android/app/src/main/kotlin/com/s3nomi/app/MainActivity.kt`](android/app/src/main/kotlin/com/s3nomi/app/MainActivity.kt), [`android/app/src/main/kotlin/com/s3nomi/app/SafStorageHandler.kt`](android/app/src/main/kotlin/com/s3nomi/app/SafStorageHandler.kt), [`android/app/src/main/kotlin/com/s3nomi/app/AndroidKeystoreHandler.kt`](android/app/src/main/kotlin/com/s3nomi/app/AndroidKeystoreHandler.kt). Linux (`libsecret-1.so.0`) & Windows (`CredWriteW` / `CredReadW` / `CredDeleteW`) Keychain FFI: [`rust/src/api/client/keychain.rs`](rust/src/api/client/keychain.rs). |

### 2.3 Test Infrastructure, Tooling & Deployment (`test/`, `integration_test/`, `tool/`, `deploy/`, `web/`)

| Path | Responsibility |
| :--- | :--- |
| [`test/support/`](test/support/s3_mock_core.dart) | Canonical shared test harnesses (re-exported via thin 1-line shims in `test/test_helpers/` and `integration_test/test_helpers/`): `s3_mock_core.dart`, `s3_mock_engine.dart` (`S3MockEngine` + `S3MockHttpServer` with real SigV4 verification, Multipart, `Range`/`If-Match`, `/metrics`, `/_s3nomi/manifest`, `recordedRequests`, and `S3MockFaultRule`), `s3_mock_models.dart`, `s3_mock_server{,_io,_web}.dart` (`MockS3Server`), `s3_timeout_server{,_io,_web}.dart`, `walkthrough_gateway{,_io,_web}.dart`, `s3nomi_fixture{,_io,_web}.dart` (`S3nomiTestFixture`), `spawned_server_driver_helper{,_io,_web}.dart`, `test_rust_lib.dart` (`initTestRustLib` BSD `flock` `--profile dev-ffi` builder), `async_pump.dart`, `web_test_control_client.dart`, and `web_fsa_mock_verifier{,_io,_web}.dart`. |
| [`test/`](test/repo_hygiene_test.dart), [`dart_test.yaml`](dart_test.yaml) | `34` focused unit/widget/hygiene suites (`228+` fast parallel tests across `33` non-live suites + `1` `@Tags(['live-daemon'])` suite; tags `live-daemon`, `build-smoke`, `process-signal`). Pure-Dart hygiene guards run in `<2s`: `repo_hygiene_test.dart`, `widget_keys_hygiene_test.dart`, `localization_hygiene_test.dart`, and `s3nomi_error_formatter_test.dart`. |
| [`integration_test/`](integration_test/view_coverage_test.dart), [`test_driver/`](test_driver/web_test_servers.dart) | `8` desktop/Web driver suites (`simple_test.dart`, `platform_shells_driver_test.dart`, `view_coverage_test.dart`, `accessibility_driver_test.dart`, `theme_and_responsive_driver_test.dart`, `error_handling_driver_test.dart`, `folder_upload_timeout_driver_test.dart`, `live_driver_walkthrough_test.dart`) + Chrome test server runner (`test_driver/web_test_servers.dart`). |
| [`tool/`](tool/dev.sh), [`scripts/test_server.sh`](scripts/test_server.sh) | `tool/dev.sh` (unified developer/CI runner), `tool/generate_frb.sh` (FRB codegen + schema-free `ZeroizeOnDrop` pass), `tool/build_web_wasm.sh` (`256 MiB` shared-memory WASM builder), `tool/drive_chrome.sh` (Chrome driver harness), `tool/sync_inspection_fallback.sh`, and `scripts/test_server.sh` (standalone `s3nomi --devnet` sandbox). |
| [`web/`](web/index.html), [`deploy/`](deploy/nginx/s3nomi.conf) | `web/{index.html,mini-coi.js,flutter_service_worker.js,manifest.json,pkg/*}` (`256 MiB` threaded WASM + COOP/COEP Service Worker) and hardened reverse-proxy CORS configs (`deploy/nginx/s3nomi.conf`, `deploy/caddy/Caddyfile`). |

---

## 3. Fast Verification Matrix (`./tool/dev.sh`)

Always iterate inside the smallest blast-radius cone first (`[profile.dev]` and `[profile.test]` compile incremental Rust edits in `~3s`), then run `./tool/dev.sh ci --skip-wasm` (or full `./tool/dev.sh ci` if `rust/src/api/*` or `web/` changed) before finishing:

| Workflow / Cone | Command | Typical Runtime & Coverage |
| :--- | :--- | :--- |
| **Pure-Dart repo / keys / l10n hygiene** | `flutter test test/repo_hygiene_test.dart test/widget_keys_hygiene_test.dart test/localization_hygiene_test.dart` | `~2–4s` (zero Cargo/FFI compilation) |
| **Single Rust subsystem cone** | `cargo test --manifest-path rust/Cargo.toml --workspace <filter>` *(e.g. `crypto_v3`, `s3_client`, `session_core`, `transfer_engine`, `local_daemon`, `drm`)* | `~2–5s` incremental |
| **Full Rust workspace + Clippy** | `./tool/dev.sh rust` | `~8–12s` (`242` tests across `rust_lib_s3nomi_app` + `s3nomi_inspection`, `clippy -D warnings`) |
| **Single Flutter/FFI widget cone** | `./tool/dev.sh quick test/<suite>_test.dart` *(e.g. `test/payload_crypto_test.dart`, `test/secure_code_widget_test.dart`)* | `~6–12s` (`gen-l10n` + `verify-web-pkg` + `flutter analyze` + `cargo check` + target suite) |
| **All fast parallel Dart/widget tests** | `./tool/dev.sh quick` *(or `flutter test --preset fast`)* | `228+` tests across `33` non-live suites (`--exclude-tags=live-daemon,build-smoke`) |
| **Regenerate FRB + `l10n` bindings** | `./tool/dev.sh codegen` *(use `--check` to verify non-destructively)* | Runs `generate_frb.sh --self-test`, `generate_frb.sh`, `flutter gen-l10n`, and `verify-web-pkg` |
| **Rebuild `256 MiB` Web WASM bundle** | `./tool/dev.sh wasm` *(required whenever `rust/src/api/*` changes)* | Compiles nightly `-Z build-std=std,panic_abort` WASM (`web/pkg/*`) and verifies `<15ms` binary/JS ABI parity |
| **Format changed Rust & Dart files** | `./tool/dev.sh fmt` *(use `--check` to lint without writing)* | Isolated `rustfmt` + `dart format` skipping protected generated/fallback paths |
| **Pre-PR CI Gate (no FFI/Web change)** | `./tool/dev.sh ci --skip-wasm` | `codegen --check` + hermetic standalone `cargo check` + `rust` + `cargo audit` + `dev-ffi` + `flutter analyze` + parallel `flutter test` |
| **Full 7-Stage Pre-PR CI Gate** | `./tool/dev.sh ci` | Full mirror of `.github/workflows/ci.yml` including `wasm --check` |
| **Live `s3nomi --devnet` backend suite** | `flutter test --preset live-daemon` *(requires `../s3nomi` release binaries + `anvil`)* | Runs `@Tags(['live-daemon'])` [`test/s3nomi_backend_test.dart`](test/s3nomi_backend_test.dart) with `concurrency: 1` |
| **Desktop / Chrome driver suites** | `flutter test -d linux integration_test/<suite>_test.dart` or `./tool/drive_chrome.sh` | Runs real window / browser end-to-end integration drivers (pass a suite path or `walkthrough` to `drive_chrome.sh` for a single target) |

---

## 4. Step-by-Step Change Playbooks

### Playbook A: Adding or Modifying a Rust-to-Dart FFI Endpoint
1. **Implement pure domain logic outside `crate::api`:** Put business, crypto, filesystem, S3, session, or transfer logic inside `rust/src/{crypto_v3,fs_security,s3_client,session_core,transfer_engine,local_daemon,drm}/` returning `Result<T, S3nomiError>` (`crate::errors::S3nomiError`). Add unit tests in that module's `tests.rs`.
2. **Expose a thin `#[frb]` wrapper in `rust/src/api/*`:**
   - Use `#[flutter_rust_bridge::frb(sync)]` **only** for sub-millisecond in-memory lookups/validators (`config.rs`, `UiPreferences`, `S3nomiPayload` metadata). Never run network I/O, disk I/O, or `64 MiB` Argon2id on a sync UI-thread call.
   - Keep secrets inside `#[flutter_rust_bridge::frb(opaque)]` handles (`S3nomiSession`, `S3nomiPayload`, `GatewayListSource`) or derive `Zeroize, ZeroizeOnDrop, Default` on value structs (redacting secrets as `"***REDACTED***"` in custom `fmt::Debug`). `tool/generate_frb.sh` automatically rewrites `ZeroizeOnDrop` moves in `frb_generated.rs` to `std::mem::take`.
3. **Regenerate bindings & WASM deterministically:**
   ```bash
   ./tool/dev.sh codegen
   ./tool/dev.sh wasm
   ```
   **Never** hand-edit `rust/src/frb_generated.rs` or `lib/src/rust/**`.
4. **Format & handle errors in Dart:** Route errors through [`S3nomiErrorFormatter`](lib/src/utils/s3nomi_error_formatter.dart) (adding any new `S3nomiErrorCode` variant exhaustively in `rust/src/errors.rs`, `lib/src/utils/s3nomi_error_formatter.dart`, and `lib/src/l10n/app_{en,es}.arb`). Dispose any temporary `RustOpaqueInterface` handles (`S3NomiPayload`, `GatewayListSource`) in `try / finally` blocks.

### Playbook B: Adding or Modifying UI Controls Across All 3 Shells
1. **Enforce decoupled UI imports:** Import `package:material_ui/material_ui.dart` and `package:cupertino_ui/cupertino_ui.dart` (plus `package:fluent_ui/fluent_ui.dart` where needed). **Never** import `package:flutter/material.dart` or `package:flutter/cupertino.dart` in hand-written files under `lib/`, `test/`, `integration_test/`, or `test_driver/`.
2. **Register keys in `AppKeys`:** Add static `Key` / `ValueKey<String>` constants or builders to [`lib/src/constants/widget_keys.dart`](lib/src/constants/widget_keys.dart). Raw `Key('...')` / `ValueKey('...')` instantiations in `lib/` fail [`test/widget_keys_hygiene_test.dart`](test/widget_keys_hygiene_test.dart).
3. **Localize in EN + ES (`l10n`):** Add matching camelCase keys to [`lib/src/l10n/app_en.arb`](lib/src/l10n/app_en.arb) (with a unique `@key.description` metadata block) and [`lib/src/l10n/app_es.arb`](lib/src/l10n/app_es.arb) in canonical order, then run `flutter gen-l10n` (verified by [`test/localization_hygiene_test.dart`](test/localization_hygiene_test.dart)).
4. **Maintain tri-shell & WCAG 2.1 AAA parity:**
   - Support `MaterialShell`, `CupertinoShell`, and `FluentShell` (preferring shared adaptive primitives in `lib/src/widgets/adaptive/*`).
   - Guarantee $\ge 48 \times 48\text{ dp}$ interactive tap targets, explicit `Semantics` labels/roles, `AppAccessibility.announce` for async transitions, focus restoration via `AppAccessibility.recordTriggerFocus` / `restoreFocus`, WCAG AA/AAA contrast ($\ge 7.0:1$ on semantic status/text tokens via `AdaptiveShellStyle`, `ThemeColors`, and `DrmCodePalette`), and `0` `RenderFlex` overflows on `375 dp` viewports at `2.0×` text scale in both `en` and `es`.

### Playbook C: Adding S3 Protocol or Folder Transfer Behavior
1. **Protocol & file safety in Rust:** Add S3 control/data-plane operations in `rust/src/s3_client/*` (using `read_bounded_body_checked`, `execute_with_retry`, and `walk_root_scoped_xml`) and local file operations via `rust/src/fs_security.rs` (`open_verified_regular_file_read`, `AtomicPartFile`). Never hold `S3nomiSession`'s `RwLock` across HTTP calls, disk I/O, or Argon2id KDF.
2. **Session, isolate & key hygiene in Flutter:**
   - Guard every `await` gap in explorer/transfer flows with `mounted` and `isSameBucketSession(initialBucket, initialBucketGen)`.
   - Warm the `64 MiB` Argon2id key once off the UI thread (`await session.warmVaultKey()`), pass per-worker `Uint8List(32)` key copies to `S3NomiSession.withDerivedKey`, scrub every `Uint8List` with `fillRange(0, 32, 0)` in `finally`, and wrap worker pools in `try { ... } finally { shutdownAll(); }` releasing `TransferWorkerPoolLimiter` slots.
3. **Hermetic mock S3 (`TestS3Server` + `S3MockEngine`) & live daemon verification:**
   - Write fast deterministic Rust unit tests against `TestS3Server` ([`rust/src/test_support/mock_s3.rs`](rust/src/test_support/mock_s3.rs)) and Dart/widget tests against [`MockS3Server`](test/support/s3_mock_server.dart) / [`S3MockEngine`](test/support/s3_mock_engine.dart) (`test/support/s3_mock_core.dart`) using `recordedRequests` and `S3MockFaultRule` (`403`, `408`, `412`, `429`, `503 SlowDown`, body truncation) — never spin up ad-hoc inline `HttpServer` or `TcpListener` mocks for S3 traffic.
   - When validating live S3nomi gateway behavior with `../s3nomi` + `anvil`, use [`S3nomiTestFixture`](test/support/s3nomi_fixture.dart) (`S3nomiTestFixture.liveDaemonSkipReason`) or `./scripts/test_server.sh 9120 dev-tenant dev-bucket 50`.

---

## 5. Non-Negotiable Security, Runtime & Compliance Invariants

1. **v3 Cryptographic Wire & KDF Contract (`rust/src/crypto_v3/`):**
   - Master keys use **Argon2id v0x13** (`m = 65,536 KiB` / `64 MiB`, `t = 3`, `p = 1` identically on Native and Web/WASM) with per-tenant salt `blake3::derive_key("s3nomi-v3-argon2id-tenant-salt", tenant_id.trim())[..16]` and per-object subkey `BLAKE3::new_keyed(master_key, b"s3nomi-v3-envelope-subkey:" || 0x01 || chunk_shift || salt_16B)`.
   - Non-empty passphrases are used **verbatim** (never `.trim()` significant leading/trailing whitespace; reject empty/whitespace-only passphrases and empty/whitespace-only tenant IDs).
   - Payloads use `32B` `EnvelopeHeaderV3` (`b"S3N\x03"`) + `8 MiB` (`1 << 23`) STREAM ChaCha20-Poly1305 frames with `37B` per-chunk AAD (`plaintext_len + 48` wire bytes for single-frame objects) and per-bucket `.s3nomi-vault-canary.v3` constant-time verification.
2. **Cleartext S3 Metadata Disclosure:**
   - Client-side v3 STREAM AEAD encrypts **object payload bytes** only; S3 routing/catalog metadata (`bucket`, object `key` / filenames and virtual folder prefixes, `tenant_id`, timestamps, and framed ciphertext wire sizes such as `plaintext_len + 48`) are transmitted in **cleartext** to the gateway. Never store PII or `ePHI` in bucket names or filenames, and preserve qualified HIPAA/SOC 2/DRM disclosures across `README.md`, `SECURITY.md`, `PRIVACY.md`, `COMPLIANCE.md`, `THREAT_MODEL.md`, `DISCLAIMER.md`, and `ACCESSIBILITY.md`.
3. **Transport, Filesystem & Local Sandbox Persistence:**
   - Remote endpoints must use `https://` (`http://` is restricted to loopback `127.0.0.0/8`, `[::1]`, `localhost`); unspecified/link-local/multicast/broadcast/IMDS/embedded-IPv4 (including NAT64) SSRF ranges and HTTP redirects (`Policy::none()` and `validate_xhr_response_url()`) are strictly blocked.
   - Local file reads/writes must go through `rust/src/fs_security.rs` (`O_NOFOLLOW` / `FILE_FLAG_OPEN_REPARSE_POINT`, `(dev, ino)` checks, `0600` sibling `.s3nomi.part` + `sync_all()` + non-clobbering commit). Tests must override Downloads onto ephemeral temp dirs (`session.setDownloadsDirOverride`), never writing to the host `~/Downloads`.
   - App exit and POSIX signal handlers in `lib/main.dart` call `session.stopSpawnedServer()`, stopping any app-spawned `s3nomi` process while **preserving** `s3nomi.db` and `spool/`; destructive directory deletion happens **only** on explicit `shutdownAndCleanupServer()` (**Reset Dev Sandbox DB**) or `scripts/test_server.sh` teardown.
   - Never introduce external relational database or schema-migration references; `s3nomi` uses embedded pure-Rust **Fjall** LSM-tree storage (`--db s3nomi.db`).
4. **Web/WASM `256 MiB` Shared Memory & CORS Contract:**
   - Web compute runs on FRB's `WorkerPool` (`2` workers on mobile/low-memory Web, `4` on desktop Web) over bounded shared WebAssembly linear memory (`maximum: 4096` WASM pages = `256 MiB`) isolated via [`web/mini-coi.js`](web/mini-coi.js) (`Cross-Origin-Opener-Policy: same-origin`, `Cross-Origin-Embedder-Policy: require-corp`).
   - Reverse-proxy configs ([`deploy/nginx/s3nomi.conf`](deploy/nginx/s3nomi.conf), [`deploy/caddy/Caddyfile`](deploy/caddy/Caddyfile)) and `S3MockEngine` must enumerate every `x-s3nomi-tenant-*` and `x-amz-meta-*` header explicitly in `Access-Control-Expose-Headers` (never `x-s3nomi-*` wildcards).
5. **DRM Anti-Exfiltration Canvas & Documented Accessibility Boundary:**
   - `SecureCodeView` renders pure-Rust rasterized and `S3WM`-watermarked RGBA8888 frames exclusively via `RawImage` wrapped in `ExcludeSemantics(excluding: true)` alongside accessible container metadata (`AppKeys.drmViewportSemantics` / `drm_viewport_semantics`) and shell toolbar controls. Plaintext vault or S3 preview source strings must never cross FFI into the Dart heap (`renderDrmViewportFromCode` and `initialCode` remain permanently banned).
