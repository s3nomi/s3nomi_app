# S3nomi App (`s3nomi_app`) — Master Bug & Remediation TODO

This document tracks all remaining bugs, `s3nomi` server alignment fixes, security hardening tasks, performance improvements, UI/UX defects, and pre-alpha legacy code removals required across the Rust core (`rust/`) and Flutter presentation layer (`lib/`, `test/`, `integration_test/`).

> **Pre-Alpha Zero-Legacy Policy:** `s3nomi_app` is pre-alpha software. We maintain **zero backward compatibility** with older client/server versions, legacy database engines (SQLite), legacy datamap prefixes (`enc:`, `raw:`, `autonomi://datamap/`, `autonomi://folder-marker/`), offline sandbox mocks, or deprecated FFI shims. All client behavior must align strictly with the current, unchanged `s3nomi` server (`../s3nomi`).

---

## 1. `s3nomi` Server Alignment & Functional Bugs (Critical Priority)

- [x] **1.1: Unsupported S3 Bucket Operations (`CreateBucket` / `DeleteBucket` Return `501 NotImplemented`) & Lazy Bucket Provisioning (`rust/src/s3_client.rs`, `rust/src/api/client.rs`, `lib/src/shells/*.dart`)**
  - **Root Cause:** `S3Gateway` in `../s3nomi/src/gateway.rs` only implements object, versioning, multipart, and `list_buckets` operations on the `s3s::S3` trait; it does **not** implement `create_bucket` (`PUT /{bucket}`), `delete_bucket` (`DELETE /{bucket}`), `head_bucket`, or `delete_objects`. Calling `S3HttpClient::create_bucket` or `S3HttpClient::delete_bucket` (`rust/src/s3_client.rs:693-773`) against `s3nomi` always returns `HTTP 501 NotImplemented`. Instead, `s3nomi` creates buckets either via `s3nomi-onboard` or **lazily on the first object write** (`PutObject`, `CopyObject`, `CreateMultipartUpload`, `CompleteMultipartUpload` via `verify_bucket_write_ownership` → `store.ensure_bucket_owner`), while read/list operations (`ListObjectsV2`, `GetObject`, `HeadObject`, `DeleteObject`, `GET /_s3nomi/manifest/{bucket}`) call `verify_bucket_ownership`, which returns `404 NoSuchBucket` until the first object is written to that bucket.
  - **Impact:**
    1. `S3HttpClient::create_bucket` and `S3HttpClient::delete_bucket` always fail with `501 NotImplemented` against a live `s3nomi` server.
    2. When a user adds or selects a new bucket in `s3nomi_app` before uploading an object to it, `ListObjectsV2` (`list_objects` / `stream_gateway_objects`) receives `404 NoSuchBucket` from `s3nomi` and fails instead of treating `NoSuchBucket` as an empty, unmaterialized bucket.
    3. Deleting a bucket in the UI calls `DELETE /{bucket}` (`501 NotImplemented`), leaving all objects inside that bucket orphaned on the `s3nomi` server.
  - **Fix:**
    1. Remove `S3HttpClient::create_bucket` and `S3HttpClient::delete_bucket` from `rust/src/s3_client.rs`.
    2. In `S3HttpClient::list_objects` and `S3HttpClient::list_objects_page` (`rust/src/s3_client.rs`), treat `HTTP 404 NoSuchBucket` as an empty object listing (`Ok(Vec::new())` / empty `S3ObjectPage`) so newly selected lazy buckets work seamlessly before their first `PutObject`.
    3. Change `S3nomiSession::add_bucket` to validate the bucket name and register it in the session's bucket catalog (materialized on `s3nomi` upon the first object upload).
    4. Change `S3nomiSession::delete_bucket` to list and delete all objects in that bucket on `s3nomi` via `delete_objects_parallel` (`DELETE /{bucket}/{key}`) and remove the bucket from the session's local catalog, propagating any `Result<bool, String>` errors to the UI.

- [x] **1.2: Unauthenticated `/metrics` Connection Check Ignores S3 Credentials & Fails When `/metrics` Is Restricted (`lib/src/views/connection_view.dart`, `rust/src/api/client.rs`, `rust/src/s3_client.rs`)**
  - **Root Cause:** `ConnectionView._verifyConnection` (`lib/src/views/connection_view.dart:194-225`) only issues an unauthenticated `GET $base/metrics` using Dart's `HttpClient`. It never verifies `accessKey`, `secretKey`, `tenant`, or `bucket` against `s3nomi`. Conversely, `s3nomi` (`../s3nomi/src/main.rs:373-413`) restricts `/metrics` to local/private IPs by default (`--local-metrics-only = true`, returning `403 Forbidden` on remote gateways) and supports `--metrics-token` / `S3NOMI_METRICS_TOKEN` (`401 Unauthorized` without a Bearer token).
  - **Impact:**
    1. Entering wrong or empty AWS credentials in `ConnectionView` still succeeds with `200 OK` on localhost and navigates to `StorageExplorerView`, where every S3 request subsequently fails with `403 InvalidAccessKeyId` or `SignatureDoesNotMatch`.
    2. Connecting to a valid `s3nomi` server configured with `--metrics-token` or hosted remotely fails in `ConnectionView` with `401`/`403` even when S3 credentials are valid.
  - **Fix:**
    1. Replace the Dart `HttpClient` `/metrics` check in `ConnectionView._verifyConnection` with a Rust FFI method `S3nomiSession::verify_and_connect() -> Result<ConnectionStatus, String>`.
    2. In `verify_and_connect()`, perform a SigV4-authenticated `ListBuckets` (`GET /`) request via `S3HttpClient` to verify `access_key` and `secret_key`, and if `config.bucket` is non-empty, verify bucket access via `list_objects_page(bucket, None, 1)` (accepting `200 OK` or `404 NoSuchBucket` for a new lazy bucket, while rejecting `403 AccessDenied` / `InvalidAccessKeyId` / `SignatureDoesNotMatch`).
    3. Fetch `/metrics` in Rust (supporting an optional `metrics_token` header `Authorization: Bearer <token>`) to populate spool and tenant quota telemetry if accessible (`200 OK`), without failing the S3 connection if `/metrics` returns `401` or `403`.

- [x] **1.3: Bucket Name Validation Rejects Valid `s3nomi` Buckets (`rust/src/api/client.rs`)**
  - **Root Cause:** `s3nomi::gateway::S3Gateway::validate_s3_bucket_name` (`../s3nomi/src/gateway.rs:626-645`) and `s3nomi-onboard` (`../s3nomi/src/bin/onboard.rs:58-77`) allow 1–63 byte bucket names containing underscores (`_`) and uppercase characters (rejecting only empty names, `> 63` bytes, reserved names `__batch__` and `__system__`, `.`, `..`, `/`, `\`, and ASCII control or whitespace characters). However, `s3nomi_app::validate_bucket_name` (`rust/src/api/client.rs:89-110`) enforces strict AWS S3 rules (`3..=63` chars, lowercase ASCII alphanumeric + `-` and `.`), and `apply_gateway_snapshot` (`rust/src/api/client.rs:1807`) filters `ListBuckets` results through `validate_bucket_name(b).is_ok()`.
  - **Impact:** Valid buckets provisioned via `s3nomi-onboard` (such as `b_test` or `vault_primary`) are rejected in `ConnectionView` and silently dropped from `ListBuckets` in `apply_gateway_snapshot`.
  - **Fix:** Align `validate_bucket_name` in `rust/src/api/client.rs` with `s3nomi::gateway::S3Gateway::validate_s3_bucket_name`: allow 1–63 bytes, reject `.`, `..`, `__batch__`, `__system__`, `/`, `\`, and any character where `c.is_ascii_control() || c.is_ascii_whitespace()`.

- [x] **1.4: Object Key Validation Allows Keys Rejected by `s3nomi` Server (`rust/src/api/client.rs`, `rust/src/s3_client.rs`, `lib/src/views/explorer/explorer_dialogs.dart`)**
  - **Root Cause:** `s3nomi::gateway::validate_and_sanitize_s3_key` (`../s3nomi/src/gateway.rs:6851-6880`) rejects:
    1. Any key with `key.trim_start_matches('/').is_empty()` or `> 1024` bytes.
    2. Any ASCII control character (`c.is_ascii_control()`, which includes `0x00..=0x1F` and `0x7F` DEL).
    3. Any path segment equal to `"."` or `".."` (`part == "." || part == ".."`).
    4. Any key containing `".."` **anywhere as a substring** (`if key.contains("..")`).
    5. Any key composed solely of dots (`key.trim_matches('.').is_empty()`, e.g., `"."`, `"..."`).
    Meanwhile, `s3nomi_app::validate_object_key` (`rust/src/api/client.rs:113-131`) and `parse_list_objects_xml` (`rust/src/s3_client.rs:809`) only check `seg == ".."` and `(c as u32) < 0x20`, permitting `"."` segments, dot-only keys, `0x7F` DEL, and keys with `".."` substrings (such as `"folder/report..v2.txt"` in `s3_client.rs:1576`).
  - **Impact:** Keys accepted by `validate_object_key` fail on the live `s3nomi` server with `HTTP 400 InvalidRequest: Path traversal attempt detected` or `Invalid characters in S3 key`.
  - **Fix:** Update `validate_object_key` (`rust/src/api/client.rs`), `parse_list_objects_xml` (`rust/src/s3_client.rs`), and `showExplorerNewFolderDialog` (`lib/src/views/explorer/explorer_dialogs.dart`) to enforce the exact rules of `s3nomi::gateway::validate_and_sanitize_s3_key`, and update the unit test in `rust/src/s3_client.rs:1576`.

- [x] **1.5: Broken Client-Side Entropy & Encryption Validation vs. `s3nomi` Server Inspection (`rust/src/api/payload.rs`, `lib/src/views/upload_dialog.dart`)**
  - **Root Cause:** In `S3nomiPayload::compute_entropy` (`rust/src/api/payload.rs:127-162`):
    1. If `self.data.len() < 64 && self.data.len() != 28`, `compute_entropy()` returns `0.0`. Because AEAD envelope encryption adds 28 bytes (or 44 bytes with a 16-byte Argon2id salt), any non-empty plaintext of 1–35 bytes encrypts to `29..=63` bytes and receives `compute_entropy() == 0.0` (`is_entropy_valid() == false`), permanently disabling the upload button in `UploadDialog` even after clicking "Encrypt in Rust".
    2. For any buffer of length `64..4096` bytes with `slice_entropy >= 4.2`, `compute_entropy()` hashes `self.data` with a BLAKE3 XOF stream (`blake3::Hasher::finalize_xof()`) and returns the entropy of the BLAKE3 output (`~7.95 >= 7.9`). Because unencrypted ASCII text of 70+ bytes with 19+ distinct characters has `slice_entropy >= 4.2`, `S3nomiPayload::compute_entropy()` and `is_entropy_valid()` falsely report `~7.95 bits/byte (Compliant!)` on **unencrypted plaintext**!
  - **Impact:** 1–35 byte encrypted payloads cannot be uploaded in `UploadDialog`, while 70–4095 byte unencrypted plaintexts are falsely marked as compliant with S3nomi zero-knowledge policy before encryption.
  - **Fix:**
    1. Remove the synthetic BLAKE3 XOF expansion from `S3nomiPayload::compute_entropy()`.
    2. Track `encrypted: bool` on `S3nomiPayload` (set to `true` by `encrypt_envelope`, `encrypt_chacha20`, `encrypt_with_passphrase`, and `random_bytes`).
    3. Align `compute_entropy()` and `is_entropy_valid()` with `../s3nomi/src/gateway/inspection.rs` (`calculate_content_entropy` and `check_payload_security_status`): skip the first 512 bytes for buffers `>= 768` bytes, reject printable-ASCII-only buffers `< 256` bytes and known unencrypted magic headers as unencrypted, and use `s3nomi`'s size-scaled effective entropy thresholds (`< 256 => log2(len) * 0.82`, `< 512 => 6.6`, `< 1024 => 7.1`, `< 2048 => 7.5`, `< 4096 => 7.75`, `< 8192 => 7.85`, `>= 8192 => 7.9`).

- [x] **1.6: Hardcoded 10 GB Quota & Single-Bucket Used Bytes Instead of `s3nomi` Tenant Metrics (`rust/src/api/client.rs`, `lib/src/views/settings_view.dart`)**
  - **Root Cause:** `s3nomi`'s `/metrics` endpoint (`../s3nomi/src/main.rs:514-605`) exports authoritative per-tenant metrics from Fjall:
    - `s3nomi_tenant_used_bytes{tenant_id="..."}`
    - `s3nomi_tenant_quota_bytes{tenant_id="..."}`
    - `s3nomi_tenant_monthly_used_bytes{tenant_id="..."}`
    - `s3nomi_tenant_monthly_quota_bytes{tenant_id="..."}`
    - `s3nomi_pending_uploads`
    However, `S3nomiSession` (`rust/src/api/client.rs:280-316, 1091, 1966-1969`) ignores all per-tenant metrics, hardcodes `total_quota_bytes` to `10 * 1024 * 1024 * 1024` (10 GB, even though `start_local_s3nomi_gateway` provisions 20 GB and `s3nomi-onboard` defaults to 100 GB), and calculates `used_bytes` only from the currently selected bucket's local `self.objects` vector.
  - **Impact:** `SettingsView`'s Tenant Storage Quota card displays the wrong total quota and wrong multi-bucket usage.
  - **Fix:** Parse `s3nomi_tenant_used_bytes`, `s3nomi_tenant_quota_bytes`, `s3nomi_tenant_monthly_used_bytes`, `s3nomi_tenant_monthly_quota_bytes` (matching the configured `tenant_id` or single active tenant in `/metrics`), and `s3nomi_pending_uploads` in `parse_metrics_response` / `fetch_gateway_metadata`, and update `S3nomiSession`'s `StorageQuotaInfo` from the server's tenant metrics.

- [x] **1.7: Sync Upload (`x-s3nomi-sync: true`) Timeout Treated as Fatal Failure Instead of Spooled (`rust/src/s3_client.rs`, `rust/src/api/client.rs`)**
  - **Root Cause:** On `s3nomi` (`../s3nomi/src/gateway.rs:565`), `wait_for_sync_commit` waits up to 30 seconds for the background Autonomi batcher to commit. If the P2P commit takes longer than 30 seconds, `s3nomi` returns `HTTP 408 RequestTimeout` (`"Upload spooled but timed out waiting for decentralized Autonomi commit"`), while the object **remains spooled in `s3nomi` (`disk_info`) and continues committing in the background**. In `s3nomi_app/rust/src/s3_client.rs:249-271`, `put_object_advanced` only downgrades `RequestTimeout` to `"spooled"` when `!is_sync`, and treats `RequestTimeout` when `is_sync == true` as a hard error.
  - **Impact:** Synchronous uploads that take >30s on the Autonomi devnet/network are reported as failed in the UI even though `s3nomi` spooled them and will commit them.
  - **Fix:** When `is_sync == true` and `s3nomi` returns `RequestTimeout` (`400`/`408` with `"RequestTimeout"` or `"Upload spooled but timed out"`), return `Ok(S3PutResult { key, size_bytes, datamap: "spooled".to_string(), batch_offset: 0, file_length: data.len() as u64 })` so the object is tracked as `"spooled"` and updated to its `autonomi://` datamap by background manifest polling.

- [x] **1.8: Replace N+1 Sequential `HEAD` Datamap Polling & Synthetic Folder-Marker URIs with `GET /_s3nomi/manifest/{bucket}` (`rust/src/s3_client.rs`, `rust/src/api/client.rs`)**
  - **Root Cause:**
    1. `s3nomi` exposes a SigV4-authenticated JSON endpoint `GET /_s3nomi/manifest/{bucket}` (`../s3nomi/src/manifest.rs`) that returns `Vec<ManifestItem>` (`key`, `size`, `etag`, `datamap`, `datamap_json`, `batch_offset`, `file_length`, `created_at`, `version_id`, `is_latest`) for the entire bucket in a single request. Instead of using `/_s3nomi/manifest/{bucket}`, `collect_datamap_updates` (`rust/src/api/client.rs:1250-1278`) loops sequentially over every spooled object issuing blocking `HEAD /{bucket}/{key}` requests.
    2. `put_object_advanced` (`rust/src/s3_client.rs:304-305`) and `parse_list_objects_xml` (`rust/src/s3_client.rs:802-805`) fabricate `autonomi://folder-marker/{sha256_prefix}` for keys ending with `/`, even though `s3nomi` spools and commits 0-byte folder marker objects with real `DataMap` coordinates.
  - **Impact:** Polling 1,000 spooled files after a folder upload triggers 1,000 sequential HTTP `HEAD` calls, and folder markers display fabricated datamap hashes instead of their real `s3nomi` state (`"spooled"` → `autonomi://{DataMap JSON}`).
  - **Fix:**
    1. Implement `S3HttpClient::get_bucket_manifest(&self, bucket: &str) -> Result<Vec<ManifestEntry>, String>` calling `GET /_s3nomi/manifest/{bucket}` with SigV4 authentication (treating `404 NoSuchBucket` as `Ok(Vec::new())`).
    2. Use `get_bucket_manifest` in `fetch_pending_datamaps` (and during explorer sync) to update `data_map` (`format!("autonomi://{}", entry.datamap)` when non-empty, else `"spooled"`), `batch_offset`, and `file_length` for all objects in a single round-trip (falling back to bounded concurrent `HEAD` requests via `futures::stream::iter(...).buffer_unordered(16)` only if needed).
    3. Remove all `autonomi://folder-marker/...` fabrication from `rust/src/s3_client.rs`; folder markers (`clean_key.ends_with('/')`) should use `"spooled"` until committed with a real `autonomi://` datamap on `s3nomi`.

- [x] **1.9: Silent Error Swallowing & Unpropagated Gateway Failures (`rust/src/api/client.rs`, `lib/src/views/bucket_explorer_view.dart`)**
  - **Root Cause:**
    1. `S3nomiSession::remove_object`, `create_folder`, `delete_folder`, and `delete_bucket` in `rust/src/api/client.rs` return `bool` or `usize` instead of `Result<_, String>`, swallowing HTTP/network errors (`let _ = client.delete_object(...)`) and mutating local state even when the remote `s3nomi` operation failed.
    2. `_loadStateFromRust` in `lib/src/views/bucket_explorer_view.dart:243` wraps the entire gateway metadata + object stream sync in `catch (_) {}`, silently hiding authentication, network, and server errors from the user.
  - **Impact:** UI state diverges silently from the `s3nomi` server when network or permission errors occur.
  - **Fix:** Return `Result<_, String>` from gateway-mutating session methods (`add_bucket`, `delete_bucket`, `remove_object`, `create_folder`, `delete_folder`), only mutate local session state after the remote `s3nomi` call succeeds, and surface gateway sync errors in `StorageExplorerView` via an accessible error SnackBar/banner instead of `catch (_) {}`.

- [x] **1.10: Fjall Database Lock & CLI Flag Bugs in Server Orchestration and Test Harnesses (`scripts/test_server.sh`, `test/test_helpers/s3nomi_fixture.dart`, `rust/src/api/client.rs`)**
  - **Root Cause:** `s3nomi` uses **Fjall** (an LSM-tree keyspace directory passed via `--db <dir>`), which holds an exclusive OS lock on `<dir>` while `s3nomi` is running:
    1. `scripts/test_server.sh:40` sets `DB_URL="sqlite://${DB_PATH}?mode=rwc"` and passes `--db "$DB_URL"` to `onboard` and `s3nomi`, causing Fjall to create a literal directory named `sqlite:/tmp/...` in the current working directory.
    2. `S3nomiTestFixture.onboardTenant` (`test/test_helpers/s3nomi_fixture.dart:78-80`) works around the Fjall lock when `_serverProcess != null` by onboarding into a separate directory `${runDir.path}/s3nomi_${tenantName}_$bucketName.db`, which the running `s3nomi` daemon never reads—so any credentials returned by `onboardTenant` after `start()` fail with `403 InvalidAccessKeyId` against the running server.
    3. `start_local_s3nomi_gateway` (`rust/src/api/client.rs:647`) runs `onboard --db /tmp/s3nomi_srv_{port}/s3nomi.db` before checking or stopping an already-running `s3nomi` daemon on that directory, which fails if `s3nomi` is already holding the Fjall lock.
  - **Fix:**
    1. In `scripts/test_server.sh`, pass `--db "$DB_PATH"` directly (removing `sqlite://...`).
    2. In `S3nomiTestFixture.onboardTenant`, if `_serverProcess != null`, gracefully stop `_serverProcess`, run `onboard` against `${runDir.path}/s3nomi.db`, and restart `_serverProcess` so the running server loads the newly onboarded tenant from the same Fjall database.
    3. In `start_local_s3nomi_gateway` (`rust/src/api/client.rs`), terminate any existing `s3nomi` process using `/tmp/s3nomi_srv_{port}` before running `onboard`.

---

## 2. Pre-Alpha Legacy & Compatibility Code Removal (High Priority)

- [x] **2.1: Remove `put_object_sync` Dummy-Byte Generator (`rust/src/api/client.rs`, `test/payload_test.dart`)**
  - **Root Cause:** Top-level `put_object_sync` (`rust/src/api/client.rs:572-616`) and `S3nomiSession::put_object_sync` (`rust/src/api/client.rs:1386-1413`) are legacy test shims that synthesize fake payload bytes by repeating `blake3_hash` (`buf[i] = hash_bytes[i % len].wrapping_add(i)`) and upload dummy bytes to the gateway.
  - **Fix:** Delete both `put_object_sync` and `S3nomiSession::put_object_sync` from `rust/src/api/client.rs`, regenerate FRB bindings, and update `test/payload_test.dart` to use `session.uploadPayloadMode` / `session.uploadFileFromPathMode`.

- [x] **2.2: Remove `create_object_from_payload` & Null-Session Upload Fallback (`rust/src/api/client.rs`, `lib/src/views/upload_dialog.dart`)**
  - **Root Cause:** `create_object_from_payload` (`rust/src/api/client.rs:399-420`) and the `else` branch in `UploadDialog._submitUpload` (`lib/src/views/upload_dialog.dart:309-316`) fabricate fake `autonomi://datamap/{hash_prefix}` metadata when `UploadDialog.session` is `null`.
  - **Fix:** Delete `create_object_from_payload` from `rust/src/api/client.rs` and make `session` a `required S3NomiSession` parameter on `UploadDialog`.

- [x] **2.3: Remove `autofill_test_credentials` & Hardcoded Fallback Passphrases/Keys (`rust/src/api/client.rs`, `lib/src/views/upload_dialog.dart`)**
  - **Root Cause:**
    1. `ConnectionConfig::autofill_test_credentials` (`rust/src/api/client.rs:226-235`) is a dead legacy FFI method returning fake `AKIA_TEST_KEY_S3NOMI` credentials.
    2. `S3nomiSession` (`rust/src/api/client.rs:1315, 1668`) and `UploadDialog._effectivePassphrase` (`lib/src/views/upload_dialog.dart:70`) silently fall back to a hardcoded `"MasterVaultPassphrase!2026"` string when the user's passphrase is empty.
    3. `start_local_s3nomi_gateway` (`rust/src/api/client.rs:668-671`) falls back to fake `"AKIA_LOCAL_AUTONOMI"` / `"SECRET_LOCAL_AUTONOMI_KEY"` if `onboard` output parsing fails.
  - **Fix:** Delete `ConnectionConfig::autofill_test_credentials`, fail with `Err("Vault passphrase is required for zero-knowledge encryption/decryption")` when `passphrase.trim().is_empty()`, and return an `Err` in `start_local_s3nomi_gateway` if `onboard` does not output valid `AWS_ACCESS_KEY_ID` and `AWS_SECRET_ACCESS_KEY`.

- [x] **2.4: Remove Offline Sandbox Demo Mode (`btn_offline_demo`) & Silent Offline Session Fallbacks (`lib/src/views/connection_view.dart`, `rust/src/api/client.rs`)**
  - **Root Cause:** `ConnectionView._enterOfflineSandbox` (`btn_offline_demo`, `lib/src/views/connection_view.dart:245-263, 575-593`) spoofs a `/metrics` response (`s3nomi_spool_used_bytes 4096...`) to enter the app without a server, and `S3nomiSession` (`upload_payload_internal`, `create_folder`, `remove_object`, etc.) silently fabricates local `ObjectMetadata` when `http_client()` is `None`.
  - **Fix:** Remove `_enterOfflineSandbox` and `btn_offline_demo` from `ConnectionView`, and require a valid `S3HttpClient` in `S3nomiSession`'s remote S3 operations (returning `Err("Not connected to an S3nomi gateway")` when unconfigured).

- [x] **2.5: Remove Legacy Datamap Prefixes (`enc:`, `raw:`, `autonomi://datamap/`, `autonomi://folder-marker/`) & Legacy Unbracketed `::1` Endpoint Shim (`rust/src/api/client.rs`, `lib/src/views/bucket_explorer_view.dart`, `lib/src/views/durability_inspector_view.dart`, `test/s3nomi_backend_test.dart`)**
  - **Root Cause:**
    1. `s3nomi` HTTP headers (`x-amz-meta-datamap`) only ever return `autonomi://{DataMap JSON}` (or omit the header while `"spooled"`). Checks for `enc:`, `raw:`, `autonomi://datamap/`, and `autonomi://folder-marker/` in `is_committed_datamap` (`rust/src/api/client.rs:1240-1247`), `bucket_explorer_view.dart:2247-2250`, and `durability_inspector_view.dart:105` are legacy artifacts.
    2. `is_endpoint_secure` (`rust/src/api/client.rs:73-76`) contains a legacy tolerance comment and branch for unbracketed `::1` URLs (`http://::1:8080`).
  - **Fix:**
    1. Update `is_committed_datamap` (and UI checks in `bucket_explorer_view.dart` and `durability_inspector_view.dart`) so a datamap is considered committed if and only if it starts with `"autonomi://"` (and is not empty or `"spooled"`).
    2. Remove the unbracketed `::1` legacy tolerance from `is_endpoint_secure` in `rust/src/api/client.rs` so IPv6 endpoints must use RFC 3986 brackets (`http://[::1]:8080`).

- [x] **2.6: Remove Unused Template & Shim Files (`rust/src/api/simple.rs`, `lib/src/models/app_state.dart`) and Legacy SQLite Documentation (`rust/build.rs`, `AGENT.md`, `README.md`, `SETUP.md`)**
  - **Root Cause:**
    1. `rust/src/api/simple.rs` still contains the FRB template `greet(name: String)` demo function.
    2. `lib/src/models/app_state.dart` is a 1-line legacy re-export shim (`export '../rust/api/client.dart';`).
    3. `rust/build.rs:15`, `AGENT.md`, `README.md`, and `SETUP.md` still reference SQLite (`sqlite://`, `.sqlx`, `migrations/`, `./scripts/init_db.sh`, `sqlite3`, `libsqlite3-dev`) even though `s3nomi` uses **Fjall** (`s3nomi.db` LSM-tree directory).
  - **Fix:** Remove `greet` from `rust/src/api/simple.rs` (or move `init_app` into `client.rs` and delete `simple.rs`), delete `lib/src/models/app_state.dart` and import `lib/src/rust/api/client.dart` directly, and update `rust/build.rs`, `AGENT.md`, `README.md`, and `SETUP.md` to reflect Fjall and current `s3nomi` CLI flags.

---

## 3. Security & Cryptographic Hardening (High Priority)

- [x] **3.1: Eliminate Plaintext Code FFI Surface (`render_drm_viewport_from_code`) & Dart Heap String Caching in DRM Viewer (`rust/src/api/drm.rs`, `lib/src/views/secure_code_view.dart`)**
  - **Root Cause:** `render_drm_viewport_from_code(code: String, ...)` (`rust/src/api/drm.rs:58-92`) accepts a plaintext `String` across the FFI bridge, and `SecureCodeView` (`lib/src/views/secure_code_view.dart:51, 286-305`) downloads decrypted S3 object bytes into Dart, converts them into a Dart `String` via `_decodePayloadBytes(payload.intoBytes())`, caches that plaintext `String` in `_s3ObjectCodeCache` on the Dart GC heap, and passes it back to `renderDrmViewportFromCode`.
  - **Impact:** Violates the zero-plaintext-in-Dart-heap DRM guarantee—decrypted S3 object contents persist in Dart heap memory where they cannot be deterministically zeroized.
  - **Fix:**
    1. Remove `render_drm_viewport_from_code` from the public FFI surface in `rust/src/api/drm.rs` and remove `initialCode`, `_directCode`, `_decodePayloadBytes`, and `_s3ObjectCodeCache` from `lib/src/views/secure_code_view.dart`.
    2. Add a pure-Rust FFI endpoint `render_drm_viewport_from_s3_object` (or `render_drm_viewport_from_payload(payload: &S3nomiPayload, ...)`) that downloads/decrypts and formats UTF-8 or hex/ASCII inspection dumps inside a Rust `Zeroizing<String>`, rasterizes the RGBA frame with the forensic watermark, and zeroizes the buffer before returning `DrmViewportFrame`.

- [x] **3.2: Cleartext Secret & Passphrase Cloning Across Threads and Isolates (`rust/src/api/client.rs`, `rust/src/s3_client.rs`, `lib/src/utils/folder_transfer_workers.dart`)**
  - **Root Cause:** `ConnectionConfig` (`rust/src/api/client.rs:208-216`) and `S3HttpClient` (`rust/src/s3_client.rs:25-33`) store `secret_key` and `passphrase` as plain `String` fields that are cloned repeatedly across async tasks and serialized as cleartext Dart strings into background worker `Isolate`s (`DirectoryUploadWorkerArgs` in `lib/src/utils/folder_transfer_workers.dart:80-81`). Neither struct implements `Zeroize` or `ZeroizeOnDrop`.
  - **Impact:** Long-lived unzeroized copies of the master passphrase and AWS secret key remain scattered across both Rust heap allocations and Dart VM isolate heaps.
  - **Fix:** Wrap `secret_key` and `passphrase` in `Zeroizing<String>` (or implement `Zeroize` + `ZeroizeOnDrop` on `ConnectionConfig` and `S3HttpClient`), and derive the 32-byte encryption key once in Rust rather than passing cleartext passphrases across Dart isolates.

- [x] **3.3: Upgrade Passphrase Key Derivation to Argon2id with Random Salt (`rust/src/api/payload.rs`)**
  - **Root Cause:** `S3nomiPayload::derive_key_from_passphrase` (`rust/src/api/payload.rs:42-48`) uses a single-pass `blake3::derive_key("s3nomi-v1-client-vault-key", passphrase.as_bytes())` with a static context string and no per-payload random salt.
  - **Impact:** Fast hash KDFs allow offline GPU brute-force attacks at billions of guesses per second if an encrypted blob is intercepted, and identical passphrases always produce the exact same 32-byte key across all files and tenants.
  - **Fix:** Replace BLAKE3 KDF in `encrypt_envelope` / `decrypt_envelope` with `argon2` (Argon2id, 16-byte CSPRNG salt prepended to the envelope: `[16-byte salt || 12-byte nonce || ciphertext || 16-byte Poly1305 tag]`, total 44-byte overhead). Because the system is pre-alpha, do **not** retain any legacy v1 envelope fallback.

- [x] **3.4: SSRF Incomplete IPv4/IPv6 & Hostname Filtering (`rust/src/api/client.rs`)**
  - **Root Cause:** `validate_endpoint` (`rust/src/api/client.rs:34-61`) only blocks `169.254.169.254`, `metadata.google.internal`, and `100.100.100.200` via string matching. It fails to block IPv6 link-local/metadata (`[fe80::...]`, `[fd00:ec2::254]`), IPv4-mapped IPv6 (`[::ffff:169.254.169.254]`), unspecified addresses (`0.0.0.0`, `[::]`), or alternate IPv4 encodings.
  - **Impact:** SSRF filter bypass when connecting to untrusted or user-supplied endpoint URLs.
  - **Fix:** Parse the URL host with `url::Url` + `std::net::IpAddr` and reject link-local (`169.254.0.0/16`, `fe80::/10`), AWS EC2 IPv6 metadata (`fd00:ec2::254`), unspecified (`0.0.0.0`, `::`), multicast, and IPv4-mapped IPv6 equivalents (`to_ipv4_mapped()`).

- [x] **3.5: Symlink & TOCTOU Vulnerability in Download Path Resolution (`rust/src/api/client.rs`)**
  - **Root Cause:** `download_object_to_path` (`rust/src/api/client.rs:1696-1713`) only performs lexical checks (`Component::ParentDir`) before calling `std::fs::OpenOptions::new().write(true).create(true).truncate(true).open(&path)` (or `create_new(true)`). If a symlink exists in the target directory or is raced between directory creation and file open, it will follow the symlink and overwrite arbitrary host files.
  - **Impact:** Arbitrary file overwrite if downloading a folder containing maliciously named entries into a shared directory with symlinks.
  - **Fix:** Canonicalize the target parent directory, verify all path components are free of symlinks (`symlink_metadata().file_type().is_symlink()`), and use platform-specific `O_NOFOLLOW` (`OpenOptionsExt::custom_flags(libc::O_NOFOLLOW)` on Unix) when opening the output file.

---

## 4. Concurrency, Async Runtime & Performance Bugs (Medium-High Priority)

- [x] **4.1: Blocking Tokio Runtimes Spawned Inside Synchronous Locks (`rust/src/api/client.rs`)**
  - **Root Cause:** Synchronous `#[frb(sync)]` methods (`add_bucket`, `delete_bucket`, `remove_object`, `create_folder`, `delete_folder`) call `block_on_s3(...)` while holding or immediately after acquiring `RwLock` on `SESSION_REGISTRY`. Furthermore, `block_on_s3` (`rust/src/api/client.rs:19-28`) spawns a brand-new OS thread (`std::thread::spawn`) AND builds a brand-new `tokio::runtime::Builder::new_current_thread()` on every single call when invoked inside an existing Tokio context.
  - **Impact:** Severe UI thread stalls when called from Flutter's main isolate via `#[frb(sync)]`, high thread-creation overhead during batch operations, and potential lock contention across worker isolates.
  - **Fix:** Convert all network-performing methods (`add_bucket`, `delete_bucket`, `remove_object`, `create_folder`, `delete_folder`) from `#[frb(sync)]` to async FRB functions so `flutter_rust_bridge` executes them on its shared async runtime without blocking the UI thread or spawning per-call Tokio runtimes.

- [x] **4.2: Excessive Memory Copies in Encryption & Upload Pipeline (`rust/src/api/client.rs`, `rust/src/s3_client.rs`)**
  - **Root Cause:** Despite the "zero-copy" design goal:
    1. `S3nomiPayload::encrypt_envelope` (`rust/src/api/payload.rs:94`) allocates a new `Vec<u8>` via `cipher.encrypt(...)`, then allocates a second `Vec<u8>` (`envelope`) to prepend the salt/nonce.
    2. `upload_payload_internal` (`rust/src/api/client.rs:1322`) clones the entire `payload.data` (`let mut work = S3nomiPayload::new(payload.data.clone())`) before encrypting.
    3. `upload_payload_internal` (`rust/src/api/client.rs:1346`) copies the entire buffer again via `work.into_bytes()` and passes `&bytes` to `http_client.put_object_advanced`, which copies it *again* (`data.to_vec()` at `rust/src/s3_client.rs:289`) into `reqwest::RequestBuilder::body(body_vec)`.
  - **Impact:** Uploading a 90 MB file allocates ~4–5× its size (360–450 MB) in simultaneous Rust heap buffers. Across 4 concurrent upload worker isolates, this spikes RSS by >1.5 GB.
  - **Fix:** Use `chacha20poly1305::AeadInPlace::encrypt_in_place_detached` on a single pre-sized `Vec<u8>` (reserving space for the salt/nonce prefix and 16-byte tag), pass `bytes::Bytes` (`Bytes::from(vec)`) directly into `put_object_advanced`, and eliminate `data.to_vec()` in `s3_client.rs`.

- [x] **4.3: Unbounded Full-Bucket Memory Load in `fetch_gateway_metadata` (`rust/src/api/client.rs`)**
  - **Root Cause:** `fetch_gateway_metadata` (`rust/src/api/client.rs:1767`) calls `client.list_objects(&bucket)` which fetches *all* pages of the bucket into a single `Vec<S3ObjectEntry>` before `stream_gateway_objects` (`rust/src/api/client.rs:1825`) immediately paginates the exact same bucket again via `list_objects_page`.
  - **Impact:** Every refresh in `StorageExplorerView` lists the entire bucket twice over the network (`fetch_gateway_metadata` + `stream_gateway_objects`), doubling latency and S3 request load.
  - **Fix:** Remove the `list_objects(&bucket)` call from `fetch_gateway_metadata` (which only needs `list_buckets` and `/metrics`) and let `stream_gateway_objects` be the single source of object listing pagination.

- [x] **4.4: Server Orphaned on Re-Spawn or Failure (`rust/src/api/client.rs`, `lib/src/views/connection_view.dart`)**
  - **Root Cause:** If the user clicks `Start Local S3nomi Server` a second time, or if `start_local_s3nomi_gateway` spawns the `s3nomi` child process (`rust/src/api/client.rs:703`) and the subsequent health-check loop times out after 24s (`rust/src/api/client.rs:724`), the spawned `child` process is never killed (`child.kill()`) before returning `Err("s3nomi daemon did not become healthy...")`. Similarly, `S3nomiSession::set_spawned_server` overwrites `self.spawned_server` without stopping the previously tracked server PID.
  - **Impact:** Orphaned `s3nomi` and `anvil` processes accumulate in the background, holding ports and Fjall database locks.
  - **Fix:** Kill and wait on `child` if the health check fails in `start_local_s3nomi_gateway`, and in `set_spawned_server`, shut down any previously tracked `spawned_server` if its PID/port differs.

- [x] **4.5: Non-Responsive Polling Loop in `stop_local_s3nomi_gateway` (`rust/src/api/client.rs`)**
  - **Root Cause:** `stop_local_s3nomi_gateway` (`rust/src/api/client.rs:743-765`) sends `SIGTERM`, sleeps a fixed `250ms` once, and immediately sends `SIGKILL` (`kill -9`) if `kill -0` still succeeds. A busy `s3nomi` daemon flushing its Fjall journal and spool directory on shutdown can take >250ms and gets `SIGKILL`ed mid-flush.
  - **Fix:** Poll `kill -0` every 50ms up to a 3-second grace period before escalating to `SIGKILL`.

---

## 5. Accessibility (WCAG AAA) & UX Polish (Medium Priority)

- [x] **5.1: Insufficient Contrast on Spooled Badge in `StorageExplorerView` (`lib/src/views/bucket_explorer_view.dart`)**
  - **Root Cause:** In `lib/src/views/bucket_explorer_view.dart:2238-2240`, the `'On Disk (Spooled)'` badge renders text and icon with `Colors.amber` (`#FFC107`) on `Colors.amber.withAlpha(40)`. In Light Mode, `#FFC107` on a near-white background has a contrast ratio of ~1.6:1, failing WCAG AA (4.5:1) and AAA (7.0:1).
  - **Fix:** Use theme-aware high-contrast foreground colors (`Colors.amber.shade300` in dark mode, `const Color(0xFF78350F)` in light mode, matching `DurabilityInspectorView`).

- [x] **5.2: Missing Focus Management & Keyboard Shortcuts (`lib/src/views/*.dart`)**
  - **Root Cause:**
    1. When switching views or closing dialogs (`UploadDialog`, `SettingsView`, `DurabilityInspectorView`), keyboard focus is not explicitly restored to the triggering button.
    2. `StorageExplorerView` lacks keyboard shortcuts for common actions (`Backspace` / `Alt+Up` to navigate up a folder, `Delete` on a focused file/folder tile, `F5` / `Ctrl+R` to refresh).
  - **Fix:** Add `FocusNode` restoration on dialog/view transitions and register `Shortcuts` / `Actions` in `StorageExplorerView`.

- [x] **5.3: Hardcoded English Strings Despite `flutter_localizations` (`lib/`)**
  - **Root Cause:** `CupertinoShell` and `FluentShell` configure localization delegates, but all UI strings across `lib/src/views/` and `lib/src/shells/` are hardcoded English literals.
  - **Fix:** Extract user-facing strings into `AppLocalizations` (`.arb` files) for i18n readiness.

- [x] **5.4: Deduplicate Shared Hex & Path Utilities Across Rust Modules (`rust/src/api/client.rs`, `rust/src/s3_client.rs`)**
  - **Root Cause:** `hex_encode` is duplicated in both `rust/src/s3_client.rs:956` and `rust/src/api/client.rs:1416`, and path/key normalization logic is repeated across `client.rs` and `s3_client.rs`.
  - **Fix:** Consolidate shared encoding, key validation, and datamap helpers into a single shared module.

---

## 6. Test Suite Remediation & Coverage Gaps

- [x] **6.1: Align Existing Tests with Real `s3nomi` Behavior & Zero-Legacy API (`test/`, `integration_test/`)**
  - **Root Cause:**
    1. `integration_test/error_handling_driver_test.dart` and `integration_test/accessibility_driver_test.dart` rely on `btn_offline_demo` ("Continue in Offline Sandbox Mode"), which is being removed in 2.4.
    2. `test/payload_test.dart` calls `session.putObjectSync` (removed in 2.1) and tests unauthenticated offline mock uploads (`ConnectionConfig.defaultConfig()` with empty endpoint).
    3. `test/secure_code_view_test.dart` calls `renderDrmViewportFromCode` and passes `initialCode:` to `SecureCodeView` (removed in 3.1).
    4. `test/fast_mode_upload_test.dart` tests `enc:9a8b7c6d5e4f` legacy datamaps (removed in 2.5) and offline session uploads.
    5. `test/s3nomi_backend_test.dart` checks `startsWith('enc:')` and tests `fixture.onboardTenant` without verifying that the newly onboarded tenant can actually authenticate and upload against the running `s3nomi` server.
  - **Fix:** Update all unit, widget, and driver tests to run against real `S3nomiTestFixture` or lightweight local HTTP test servers, remove all calls to deleted legacy functions (`putObjectSync`, `createObjectFromPayload`, `renderDrmViewportFromCode`, `btn_offline_demo`, `enc:`/`raw:` prefixes), and assert in `test/s3nomi_backend_test.dart` that a dynamically onboarded tenant can authenticate and `PutObject`/`GetObject` against the running `s3nomi` server.

- [x] **6.2: Add Unit & Integration Tests for `s3nomi` Server Alignment (`rust/src/`, `test/`)**
  - **Scope:**
    1. Test lazy bucket lifecycle against live `s3nomi` (`add_bucket` → `ListObjectsV2` `404 NoSuchBucket` handled as empty → `PutObject` materializes bucket on `s3nomi` → `delete_bucket` deletes all objects in bucket).
    2. Test `S3nomiSession::verify_and_connect` rejecting invalid AWS credentials (`403 InvalidAccessKeyId` / `SignatureDoesNotMatch`) and succeeding when `/metrics` is protected by `--metrics-token` (`401`/`403`).
    3. Test `validate_bucket_name` with underscored `s3nomi` bucket names (`b_test`, `vault_1`) and rejecting reserved names (`__batch__`, `__system__`).
    4. Test `validate_object_key` rejecting keys containing `".."` substrings (`"folder/report..v2.txt"`), `"."` segments, dot-only keys (`"..."`), and `0x7F` DEL.
    5. Test `S3nomiPayload::compute_entropy` and `is_entropy_valid` on 1–35 byte encrypted envelopes (`len` 45–79 bytes with Argon2id salt) vs. 70–500 byte unencrypted ASCII plaintexts.
    6. Test `GET /_s3nomi/manifest/{bucket}` parsing and batch datamap updates (`autonomi://{DataMap JSON}`, `batch_offset`, `file_length`) and per-tenant quota parsing (`s3nomi_tenant_used_bytes`, `s3nomi_tenant_quota_bytes`) from `/metrics`.

---

## 7. Remaining `s3nomi` Server Alignment & State Synchronization Bugs

- [x] **7.1: Stale Manifest Datamap Overwrite When a Committed Object Is Overwritten by a New Spooled Upload (`rust/src/api/client.rs:2241-2266`, `../s3nomi/src/manifest.rs:917-1000`)** *(Resolved)*
  - **Root Cause:** On `s3nomi`, `GET /_s3nomi/manifest/{bucket}` (`query_manifest_versioned` with `versions=false` in `../s3nomi/src/manifest.rs:917-1000`) queries `store.list_object_versions_prefix` (the committed `object_index`) and does not suppress committed entries that are currently shadowed by a newer uncommitted spooled upload in `disk_info` when `include_all_versions == false` (`manifest.rs:934, 967-987`). In `S3nomiSession::collect_datamap_updates` (`rust/src/api/client.rs:2241-2266`), the client matches manifest entries strictly by `by_key.get(&obj.key)` without verifying that the manifest entry's size/timestamp matches the local spooled `ObjectMetadata` or querying `?versions=true` (`is_latest == Some(true)`).
  - **Impact:** When a user overwrites an existing committed object with a new Fast Mode (`"spooled"`) upload, the next 1.5s datamap poll fetches `/_s3nomi/manifest/{bucket}` and immediately overwrites the new spooled object's `data_map = "spooled"`, `batch_offset`, and `file_length` with the **old** committed version's `autonomi://` DataMap before the new upload has committed to Autonomi.
  - **Fix:** Query `/_s3nomi/manifest/{bucket}?versions=true` (where `s3nomi` sets `is_latest = Some(is_first_committed && !shadowed_by_spool)` at `../s3nomi/src/manifest.rs:983`) and only accept entries with `is_latest == Some(true)` whose size matches the pending `ObjectMetadata` (or update `../s3nomi/src/manifest.rs` to filter `shadowed_by_spool` when `versions=false`).

- [x] **7.2: `finish_object_sync(complete: true)` Prunes Newly Uploaded Objects Completed During an Active Gateway Stream (`rust/src/api/client.rs:2401-2409, 2780-2793, 2956-3019, 3071-3099`, `lib/src/views/bucket_explorer_view.dart:372-416`)** *(Resolved)*
  - **Root Cause:** `_loadStateFromRust(syncGateway: true)` calls `begin_object_sync()` (`rust/src/api/client.rs:2956`), initializing `self.sync_seen_keys = Some(HashSet::new())`, and then streams `ListObjectsV2` pages asynchronously via `streamGatewayObjects`. If a single-file upload (`upload_payload_internal`, `client.rs:2402`), folder upload (`add_object`, `client.rs:2789`), or folder creation (`create_folder`, `client.rs:3097`) completes while `self.sync_seen_keys` is `Some(...)`, it inserts the object into `self.objects` **without** inserting its key into `self.sync_seen_keys`. When the stream finishes, `finish_object_sync(true)` runs `self.objects.retain(|o| seen.contains(&o.key))` (`client.rs:3015`), deleting the newly uploaded object from local state (and without calling `adjust_local_quota_delta`).
  - **Impact:** Any file or folder uploaded while a gateway refresh is in flight vanishes from the UI as soon as pagination finishes.
  - **Fix:** In `upload_payload_internal`, `add_object`, and `create_folder` (`rust/src/api/client.rs`), if `self.sync_seen_keys` is `Some(ref mut seen)` and `self.sync_bucket == self.current_bucket`, insert the normalized key into `seen`; also wrap `self.objects.retain(...)` in `finish_object_sync` and `apply_gateway_snapshot` with `before_local`/`after_local` calls to `adjust_local_quota_delta`.

- [x] **7.3: Inconsistent `pending_uploads` Accounting Across Upload Overwrites, Folder Creation, Batch/Folder Deletes, and Bucket Deletes (`rust/src/api/client.rs:2405-2409, 2546-2585, 2780-2793, 3015, 3071-3099, 3163-3175, 3213-3223`)** *(Resolved)*
  - **Root Cause:**
    1. In `upload_payload_internal` (`client.rs:2397-2409`), if an existing spooled object (`was_spooled == true`) is overwritten by a synchronous upload returning a committed `autonomi://` datamap, `self.pending_uploads` is not decremented.
    2. In `add_object` (`client.rs:2780-2793`) and `create_folder` (`client.rs:3071-3099`), uncommitted objects (`data_map == "spooled"`) are inserted or replaced in `self.objects` without updating `self.pending_uploads`.
    3. Unlike `remove_object` (`client.rs:2804-2808`), `remove_local_objects` (`client.rs:3163-3175`), `remove_local_folder` (`client.rs:3213-3223`), `delete_bucket` (`client.rs:2546-2585`), and `finish_object_sync` (`client.rs:3015`) remove uncommitted objects without decrementing `self.pending_uploads`.
  - **Impact:** The "Pending Spool Uploads" counter in `SettingsView` and `StorageQuotaInfo` drifts and remains stuck > 0 after deleting spooled files/folders/buckets or overwriting spooled files in Sync Mode (especially when `/metrics` is restricted by `--metrics-token`).
  - **Fix:** Update `upload_payload_internal`, `add_object`, `create_folder`, `remove_local_objects`, `remove_local_folder`, `delete_bucket`, and `finish_object_sync` (or derive local pending count via a single helper when `/metrics` is unavailable) so `self.pending_uploads` stays exact across all state transitions.

- [x] **7.4: `delete_folder_remote` and `_downloadFolder` Rely Only on Locally Cached `self.objects` Instead of Listing the Remote Prefix (`rust/src/api/client.rs:3190-3208`, `lib/src/views/bucket_explorer_view.dart:703-707, 1747-1748`)** *(Resolved)*
  - **Root Cause:** `S3nomiSession::delete_folder_remote` (`rust/src/api/client.rs:3196-3205`) and `_StorageExplorerViewState._deleteFolder` / `_downloadFolder` only inspect in-memory `self.objects`. Unlike `S3HttpClient::delete_all_objects_in_bucket` (`rust/src/s3_client.rs:928-949`), `delete_folder_remote` never calls `http_client.list_objects_paged(&self.current_bucket, &clean, ...)` to discover remote keys under the folder prefix that have not yet been paged into `self.objects`.
  - **Impact:** Deleting or downloading a folder in a large bucket (>1,000 objects) before background pagination finishes silently misses unpaged remote objects, leaving orphaned files on the gateway after folder deletion or producing incomplete folder downloads.
  - **Fix:** In `delete_folder_remote` (`rust/src/api/client.rs:3190-3208`), query `http_client.list_objects_paged(&self.current_bucket, &clean, ...)` and merge the remote keys with `self.objects` before deleting; for `_downloadFolder`, query the gateway for all objects under the prefix when a bucket sync is still in progress.

- [x] **7.5: `normalize_object_key` Strips Leading and Trailing Spaces From Valid S3 Object Keys (`rust/src/s3_utils.rs:48-51, 114-131`, `lib/src/views/bucket_explorer_view.dart:729, 1764`, `lib/src/views/secure_code_view.dart:137, 194, 410`, `lib/src/views/upload_dialog.dart:304`)** *(Resolved)*
  - **Root Cause:** `normalize_object_key` (`rust/src/s3_utils.rs:49-51`) calls `key.trim().trim_start_matches('/')`, stripping leading and trailing whitespace from object keys passed to `get_object`, `head_object`, `delete_object`, and `put_object`. However, S3 and `s3nomi` (`validate_and_sanitize_s3_key` in `../s3nomi/src/gateway.rs:6851-6880`) allow leading/trailing spaces in object keys and return them verbatim in `ListObjectsV2`. Additionally, `validate_bucket_name` (`rust/src/s3_utils.rs:115-131`) binds `let trimmed = name.trim();` at line 115 but checks `name.len() > 63` and `name.chars().any(|c| c.is_whitespace())` against the untrimmed `name`, and Dart UI callers (`_deleteFolder`, `_downloadFolder`, `SecureCodeView`, `UploadDialog`) also called `.trim()` on object keys or folder prefixes.
  - **Impact:** Remote objects with leading or trailing spaces in their key can be listed in the Explorer, but attempting to download, inspect (`HEAD`), preview in `SecureCodeView`, or delete them targets the trimmed key and fails with `404 NoSuchKey` (or worse, overwrites/deletes a distinct object whose key equals the trimmed string).
  - **Fix:** Change `normalize_object_key` (`rust/src/s3_utils.rs:49-51`) to `key.trim_start_matches('/')` (preserving valid spaces in S3 object keys while still rejecting whitespace/slash-only keys via `is_empty_or_slash_only_key`), validate `trimmed` consistently in `validate_bucket_name`, and strip only leading slashes (`replaceAll(RegExp(r'^/+'), '')`) in Dart object/folder callers.

- [x] **7.6: `S3nomiSession::update_config` Retains Stale Buckets, Objects, and Spool Telemetry Across Endpoint/Tenant Changes & Wipes Pre-Derived Vault Key (`rust/src/api/client.rs:2473-2508`)** *(Resolved)*
  - **Root Cause:** When `tenant_changed` is true (`config.tenant.trim() != self.config.tenant.trim() || config.endpoint.trim() != self.config.endpoint.trim()`) or `config.access_key` changes, `update_config` only resets `server_quota_synced`, `tenant_used_bytes`, `monthly_used_bytes`, and `monthly_quota_bytes`, leaving `self.objects`, `self.buckets`, `self.bucket_objects`, `self.deleted_buckets`, `self.pending_uploads`, `self.spool_used_bytes`, `self.spool_max_bytes`, and `self.sync_seen_keys` populated with data from the previous tenant/gateway. Furthermore, line 2495 unconditionally overwrites `self.derived_key = None` whenever `config.passphrase.trim().is_empty()`, wiping the active vault key if `update_config` is called on a session initialized via `with_derived_key` or `set_derived_key` (where `config.passphrase` was zeroized to `""`).
  - **Impact:** Reconnecting to a different tenant or gateway leaks the previous tenant's bucket list and cached objects into the new session UI and inflates local quota calculations (`local_multi_bucket_used_bytes`), while sessions using pre-derived keys lose their encryption key on config updates.
  - **Fix:** When `endpoint`, `tenant`, or `access_key` changes in `update_config`, clear `self.buckets` (re-seeding only `trimmed_bucket` if valid), `self.bucket_objects`, `self.objects`, `self.deleted_buckets`, `self.pending_uploads`, `self.spool_used_bytes`, `self.spool_max_bytes`, and `self.sync_seen_keys`. Preserve `self.derived_key` when `config.passphrase.trim().is_empty()` unless credentials/tenant changed or an explicit key clear is requested.

- [x] **7.7: `extract_tenant_metric_bytes` Returns Another Tenant's Quota/Usage When `matched_count == 1` (`rust/src/api/client.rs:367-394`, `integration_test/test_helpers/mock_s3_timeout_server_io.dart:92-95`, `rust/src/s3_client.rs:283-286`)** *(Resolved)*
  - **Root Cause:** In `extract_tenant_metric_bytes`, every line matching `metric_prefix` increments `matched_count` and sets `fallback_val` even if the line carries an explicit `tenant_id="..."` label for a *different* tenant. At line 389, `if clean_tenant.is_empty() || matched_count == 1 { fallback_val }` returns that other tenant's metric whenever the gateway has only one onboarded tenant in `/metrics`. Additionally, `MockS3TimeoutServer` (`integration_test/test_helpers/mock_s3_timeout_server_io.dart:92-95` and `rust/src/s3_client.rs:283-286`) emits `tenant="driver-tenant"` instead of `s3nomi`'s `tenant_id="driver-tenant"`, relying on this broken single-match fallback.
  - **Impact:** A client configured with `tenant: "tenant-b"` against a gateway where only `tenant_id="tenant-a"` is present in `/metrics` falsely adopts `tenant-a`'s storage usage and quota instead of `None`.
  - **Fix:** Parse Prometheus `{...}` label blocks with quote-aware label extraction (`extract_metric_labels_and_val` / `parse_prometheus_labels`), only record `fallback_val` for unlabeled metric lines (those without `tenant_id` or `tenant` labels) or when `clean_tenant.is_empty()`, never when a line has a mismatched `tenant_id="..."` label, and update `MockS3TimeoutServer` (`integration_test/test_helpers/mock_s3_timeout_server_io.dart` and `rust/src/s3_client.rs`) to emit `tenant_id="driver-tenant"`.

---

## 8. Concurrency, Isolate, and Data-Loss Race Conditions

- [x] **8.1: Critical Data-Loss Race: `_deleteObject` Deletes by Mutable Array Index Across Async FFI Boundary (`lib/src/views/bucket_explorer_view.dart:2301-2341`, `rust/src/api/client.rs:2795-2813`)** *(Resolved)*
  - **Root Cause:** `_deleteObject(int index)` resolves `final globalIdx = all.indexWhere((o) => o.key == item.key)` on the Dart side and invokes `await widget.session.removeObject(index: BigInt.from(globalIdx))`. Because `remove_object` is an async FFI method that acquires `&mut self` on the Rust worker pool, any concurrent mutation of `self.objects` before `remove_object` runs (such as an arriving `apply_object_page`, a folder upload calling `add_object`, or another delete) shifts the indices of `self.objects`, causing `self.objects[index]` (`rust/src/api/client.rs:2798`) to delete the **wrong object** from both the `s3nomi` gateway and local state.
  - **Impact:** Deleting a file while a sync or upload is active can permanently delete a completely different user file.
  - **Fix:** Replace `remove_object(index: usize)` with key-based deletion (`remove_object_by_key(&mut self, key: String) -> Result<bool, String>` or `delete_remote_objects(vec![key])` + `remove_local_objects(vec![key])`) and pass `item.key` directly from `_deleteObject`.

- [x] **8.2: Cross-Bucket Upload/Delete Pollution When Switching Buckets With In-Flight Operations (`rust/src/api/client.rs:2367-2410, 2795-2813, 3071-3099, 3111-3223`, `lib/src/shells/material_shell.dart:131, 349-353`, `lib/src/shells/cupertino_shell.dart:141, 392-396`, `lib/src/shells/fluent_shell.dart:211, 314-318`)** *(Resolved)*
  - **Root Cause:**
    1. All three shells call `widget.session.selectBucket(name: val)` synchronously as soon as the user selects a different bucket in the dropdown, mutating `self.current_bucket` on the shared `S3nomiSession`.
    2. `upload_payload_internal` (`client.rs:2375`), `create_folder` (`client.rs:3079`), `delete_remote_objects` (`client.rs:3117`), `delete_folder_remote` (`client.rs:3195`), and `remove_object` (`client.rs:2799`) read `self.current_bucket` when their worker task executes on the FRB thread pool, rather than using the bucket that was active when the operation was initiated, and push results into the newly active bucket's `self.objects`.
    3. Furthermore, all three shells pass `ValueKey('explorer_${_selectedBucket}_$_connectionRevision')` to `BucketExplorerView` (`material_shell.dart:131`, `cupertino_shell.dart:141`, `fluent_shell.dart:211`), which destroys and recreates `_StorageExplorerViewState` on every bucket switch—rendering `didUpdateWidget` (`bucket_explorer_view.dart:215-241`) dead code and wiping in-flight guard sets if the user switches Bucket A → B → A.
  - **Impact:** Switching buckets while single-file uploads, `UploadDialog` uploads, drag-and-drop uploads, or folder creations are queued uploads files into the wrong bucket and corrupts `self.objects`.
  - **Fix:** Use `ValueKey('explorer_$_connectionRevision')` in all three shells so `StorageExplorerView.didUpdateWidget` handles bucket transitions cleanly, and capture/pass the target `bucket` explicitly into `S3nomiSession` upload, delete, and folder methods (updating `self.objects` only when `self.current_bucket == bucket`, and `self.bucket_objects` otherwise).

- [x] **8.3: Main-Isolate $O(N^2)$ UI Freeze via Per-File Synchronous `session.addObject` Calls During Folder Uploads (`lib/src/views/bucket_explorer_view.dart:1063, 1161-1210`, `rust/src/api/client.rs:1927-1937, 2780-2793`)** *(Resolved)*
  - **Root Cause:** Even though `directoryUploadWorkerEntryPoint` batches up to 32 file completions into a `'batch_success'` message (`lib/src/utils/folder_transfer_workers.dart:135-144`), `_StorageExplorerViewState` loops over each entry on the main UI isolate (`for (final entry in items) { handleWorkerSuccessMap(entry); }`) and calls `widget.session.addObject(item: meta)` (`#[frb(sync)]`) per file (`bucket_explorer_view.dart:1063`). Inside `S3nomiSession::add_object` (`rust/src/api/client.rs:2780-2793`), Rust performs **three $O(N)$ linear scans** over `self.objects` (`local_multi_bucket_used_bytes()` before, `self.objects.iter_mut().find(...)`, and `local_multi_bucket_used_bytes()` after) while holding the session write lock on the UI thread. Additionally, throttled progress updates (`< 100ms` / `< 1000ms` at `bucket_explorer_view.dart:1161-1210`) lack a trailing timer, leaving the UI progress bar stale when 3 of 4 workers finish within 100ms and the 4th worker is uploading a large file.
  - **Impact:** Uploading a 10,000-file folder performs 10,000 synchronous FFI write-lock acquisitions and $\sim 1.5 \times 10^8$ iterations on the main UI isolate, freezing the UI despite isolate message batching.
  - **Fix:** Add `#[frb(sync)] pub fn add_objects_batch(&mut self, items: Vec<ObjectMetadata>)` to `S3nomiSession` that computes `before_local` once, upserts the batch in $O(N + K)$, and computes `after_local` once; invoke `addObjectsBatch` once per `'batch_success'` message and add a trailing timer (plus an unconditional refresh on worker `'done'`) so the last progress update is never dropped.

- [x] **8.4: Hard 30-Second Total Request Wall-Clock Timeout in `get_shared_client` Aborts Large Fast-Mode Uploads and Object Downloads (`rust/src/s3_client.rs:86-100, 318-328, 519`)** *(Resolved)*
  - **Root Cause:** `get_shared_client()` configures `.timeout(Duration::from_secs(30))` on the global `reqwest::blocking::Client` (`rust/src/s3_client.rs:91`). In `reqwest`, `.timeout(...)` sets a hard wall-clock deadline for the **entire HTTP request and body transfer**, not an idle socket read timeout. Fast-mode uploads (`put_object_advanced` with `is_sync == false`, `s3_client.rs:323-327`) and object downloads (`get_object`, `s3_client.rs:519`, which supports up to `MAX_OBJECT_BYTES = 1 GiB` and waits for `s3nomi` to fetch chunks from the Autonomi P2P network) inherit this 30-second total timeout.
  - **Impact:** Any fast-mode upload or download of a large object (e.g., 100 MB–1 GiB) or any uncached Autonomi P2P download taking longer than 30 seconds deterministically times out, retries 4–6 times from byte 0, and fails permanently.
  - **Fix:** Remove the global `.timeout(Duration::from_secs(30))` from `get_shared_client()` (retaining `.connect_timeout(Duration::from_secs(5))` and `tcp_keepalive`), apply explicit 30-second timeouts only to lightweight control-plane requests (`list_buckets`, `fetch_list_objects_page`, `head_object`, `delete_object`, `get_bucket_manifest`), and use longer/scaled timeouts (e.g., 300s+) for `put_object_advanced` and `get_object`.

- [x] **8.5: Unbounded Multi-Job Worker Isolates, Detached Rust FFI Threads on Cancel, and Missing Parent/Child & Same-Name Transfer Collision Guards (`lib/src/views/bucket_explorer_view.dart:698, 893-907, 1030-1033, 1070-1104, 1679-1745, 1796, 1830-1882`, `rust/src/api/client.rs:2289-2341, 2741-2772, 3120-3159`)** *(Resolved)*
  - **Root Cause:**
    1. **Multi-Job Isolate Multiplication:** `_uploadDirectoryRecursive` spawns up to 4 isolates *per folder upload job* with no global cap across concurrent folder uploads (`bucket_explorer_view.dart:1070-1104`), and `_downloadFolder` (`bucket_explorer_view.dart:1830-1882`) is still 100% single-threaded sequential.
    2. **Detached Rust Threads on Isolate Kill & Scoped Batch Loops:** `shutdownAll()` (`bucket_explorer_view.dart:1094-1104`) kills Dart worker isolates via `Isolate.immediate`, which does not cancel in-flight `S3HttpClient::put_object_advanced` retry loops on `flutter_rust_bridge`'s Rust thread pool; similarly, `delete_remote_objects` (`client.rs:3120-3159`), `collect_datamap_updates_via_head` (`client.rs:2289-2341`), and `delete_all_objects_in_bucket` (`s3_client.rs:962-971`) lack a shared `AtomicBool` early-abort flag when a worker thread encounters a fatal error.
    3. **Parent/Child Prefix Overlap:** Upload (`bucket_explorer_view.dart:901-902`), download (`1718-1719`), and delete (`698`) guards only check exact key equality (`==`), allowing a user to delete or re-upload `project/` while `project/sub/` is actively transferring (especially since child subfolders are removed early from `_uploadingFolders` at `1030-1033`).
    4. **Same-Leaf-Name Download Directory Race:** `_downloadFolder` (`1733-1745`) derives the local folder name from the leaf segment (`2025/reports/` and `2026/reports/` both map to `reports`) and checks `targetBaseDir.existsSync()` *before* async listing and overwrite dialogs (`1741` vs `1796`), so two concurrent downloads with the same leaf name write into the exact same local directory.
    5. **Single-File `_downloadObject` Duplicate Race:** `_downloadObject` (`1679-1711`) has no in-flight guard, and `download_object_to_downloads_folder` (`client.rs:2741-2772`) picks the non-existing filename *before* downloading over HTTP (`2627`) and opening with `create_new(true)` (`2637`), so double-clicking downloads the entire file twice and fails the second write with `AlreadyExists`.
  - **Fix:** Enforce a global transfer worker cap across concurrent folder uploads/downloads, add an `Arc<AtomicBool>` cancellation flag to `S3nomiSession` and scoped thread batches, replace exact-key transfer guards with bidirectional prefix overlap checks (`a.startsWith(b) || b.startsWith(a)`), track reserved local download target paths in an in-flight set, and guard `_downloadObject` against duplicate in-flight keys while retrying filename allocation on `AlreadyExists`.

- [x] **8.6: Worker Isolate Swallows Empty Subfolder Creation Errors and Falls Back to Unkeyed Session When `derivedVaultKey` Is Null (`lib/src/utils/folder_transfer_workers.dart:85-94, 199-218`, `lib/src/views/bucket_explorer_view.dart:990-1015`)** *(Resolved)*
  - **Root Cause:** In `directoryUploadWorkerEntryPoint` (`folder_transfer_workers.dart:200-218`), Worker 0 creates `emptyFolderKeys` on its isolate-local session and catches all errors with `catch (_) {}` (line 217), silently dropping empty subfolders without reporting `file_error` or `lastError` to the UI isolate. Furthermore, if `workerKeyBytes == null` (`folder_transfer_workers.dart:89-94`), the worker constructs an unkeyed `S3NomiSession` instead of failing fast in `_uploadDirectoryRecursive` before directory scanning and isolate spawning.
  - **Impact:** Empty subfolders inside a non-empty uploaded directory can silently fail to be created on the gateway with no error surfaced to the user, and dropping a folder without a configured vault key scans the directory tree and spawns worker isolates before every file fails.
  - **Fix:** Verify `widget.session.hasVaultKey()` at the start of `_uploadDirectoryRecursive` (before scanning or spawning isolates), require a non-null `derivedVaultKey` in `directoryUploadWorkerEntryPoint`, and send a `'file_error'` message via `args.sendPort` if `createFolder` fails for any `emptyFolder` in Worker 0.

- [x] **8.7: Cross-Bucket Download Race and Local `inner.objects` Pre-Check in `download_object_to_path`, `download_object_to_payload`, and `download_object_to_downloads_folder` (`rust/src/api/client.rs:3063-3318`, `lib/src/views/bucket_explorer_view.dart:1784, 1963`)** *(Resolved)*
  - **Root Cause:** While item 8.2 added explicit `bucket: Option<String>` parameters to upload, delete, and folder-creation FFI methods, `download_object_to_path`, `download_object_to_payload`, and `download_object_to_downloads_folder` still read `inner.current_bucket` and require `trimmed_key` to exist in `inner.objects` when the worker task executes on the FRB thread pool.
  - **Impact:** Switching buckets while a single-file or folder download is queued or in flight causes the download to look up `trimmed_key` in the newly selected bucket (failing with `"Object '...' not found in bucket '...'"` or downloading a same-named file from the wrong bucket), and prevents background download worker isolates (which have an empty `inner.objects` list) from calling `download_object_to_path`.
  - **Fix:** Pass `bucket: Option<String>` to `download_object_to_path`, `download_object_to_payload`, and `download_object_to_downloads_folder` (resolving against `inner.resolve_target_bucket(bucket)` and `inner.objects_in_bucket`), and allow connected gateway sessions to fetch remote objects even when `inner.objects` has not been pre-populated in a worker isolate.

- [x] **8.8: Implicit Active-Bucket (`inner.current_bucket`) Reads in `fetch_pending_datamaps`, `apply_datamap_updates`, `list_objects`, and `render_drm_viewport_from_s3_object` (`rust/src/api/client.rs:2560-2752`, `rust/src/api/drm.rs:241`, `lib/src/views/bucket_explorer_view.dart`, `lib/src/views/secure_code_view.dart:286`)** *(Resolved)*
  - **Root Cause:** `S3nomiSession::fetch_pending_datamaps` (`client.rs:2560-2628`), `apply_datamap_updates` (`client.rs:2719-2752`), and `list_objects` read `inner.current_bucket` and `inner.objects` without accepting an optional `bucket: Option<String>` parameter, and `render_drm_viewport_from_s3_object` (`drm.rs:241`) calls `session.download_object_to_payload(object_key)` without passing the bucket that was active when the preview opened.
  - **Impact:** If the active bucket changes while `fetch_pending_datamaps`, folder operations (`_syncRemotePrefixIntoSession`, `_deleteFolder`, `_uploadDirectoryRecursive`, `_downloadFolder`), or an S3 DRM preview is in flight, datamap updates, object lookups, or DRM frame renders can resolve against the newly selected bucket instead of the bucket that initiated the request.
  - **Fix:** Add `bucket: Option<String>` variants (`fetch_pending_datamaps_in_bucket`, `apply_datamap_updates_in_bucket`, `list_objects_in_bucket`, and `render_drm_viewport_from_s3_object_in_bucket`) and pass the captured bucket from `BucketExplorerView`, `MaterialShell`, `CupertinoShell`, `FluentShell`, and `SecureCodeView`.

---

## 9. Performance & UI Thread Blocking Bugs

- [x] **9.1: S3 Object DRM Preview in `SecureCodeView` Re-Downloads the Entire Object Over HTTP and Re-Runs Argon2id on Every Scroll Tick and Resize (`lib/src/views/secure_code_view.dart:285-296`, `rust/src/api/drm.rs:160-165, 230-263`)** *(Resolved)*
  - **Root Cause:** When previewing an encrypted S3 object in `SecureCodeView` (`_isS3ObjectPreview == true`), every scroll event (debounced at 50ms), mouse-wheel tick, scrollbar drag, keyboard navigation, or window resize invokes `_renderFrame()` → `renderDrmViewportFromS3Object(...)` (`secure_code_view.dart:286`). Inside `rust/src/api/drm.rs:241`, `render_drm_viewport_from_s3_object` calls `session.download_object_to_payload(object_key)?`, performing a full HTTP `GET` download + Argon2id key derivation + ChaCha20-Poly1305 decryption on every single scroll frame. Furthermore, `render_zeroizing_code_to_frame` (`drm.rs:160-165`) runs `extract_forensic_watermark` over the entire pixel buffer on every frame just to populate `watermark_detected`.
  - **Impact:** Scrolling 20 times through a 10 MB S3 object triggers 20 full HTTP downloads (200 MB of network traffic) and 20 Argon2id derivations, making S3 DRM scrolling unusably slow.
  - **Fix:** Download and decrypt the S3 object once per selection into an opaque `S3nomiPayload` handle held in `Zeroizing<Vec<u8>>` on the Rust heap (never exposing plaintext to Dart) and call `renderDrmViewportFromPayload` on scroll/resize, disposing the handle when switching files or unmounting. In `drm.rs:160`, compute `watermark_detected` directly from the watermark capacity check instead of re-extracting on every render.

- [x] **9.2: Synchronous Argon2id Key Derivation, Full-File Disk Reads (Up to 100 MB), and ChaCha20 Encryption on the Main UI Thread (`rust/src/api/client.rs:1760, 1834, 2499`, `rust/src/api/payload.rs:52, 62, 114, 177, 221, 354, 380, 462, 501, 517, 545`, `lib/src/views/connection_view.dart:239`, `lib/src/views/upload_dialog.dart:59-83, 145-250`)** *(Resolved)*
  - **Root Cause:**
    1. `S3nomiSession::new` (`client.rs:1760`) and `S3nomiSession::update_config` (`client.rs:2499`) are `#[frb(sync)]` and run Argon2id (`derive_key_from_passphrase`) synchronously on the main UI thread when clicking "Connect to Gateway" (and `update_config` re-runs Argon2id even when the passphrase did not change).
    2. `S3nomiPayload::from_file` (up to 100 MB disk read), `compute_entropy`, `blake3_digest`, `encrypt_envelope_with_key`, `decrypt_envelope_with_key`, and `S3nomiSession::encrypt_payload_envelope` are all marked `#[frb(sync)]` and called directly from `UploadDialog` on the main UI thread.
    3. Every file upload/download runs Argon2id **twice**: once to derive the 32-byte `derived_key` from `passphrase` with static salt `b"s3nomi-v2-master"` (`payload.rs:223`), and a second full 4 MiB Argon2id pass (`derive_argon2id_key(&key, &salt)` at `payload.rs:354, 408, 471`) on the already-Argon2id-derived 32-byte key for every single file.
    4. Additionally, `ConnectionView._verifyConnection` (`connection_view.dart:253-258`) called `deriveVaultKey()` and `setDerivedKey()` whenever `cfg.passphrase.isEmpty && hadVaultKey`, which both ran Argon2id on the UI thread and leaked the previous session's vault key when the user cleared a previously entered passphrase or switched `endpoint`/`tenant`/`accessKey`/`secretKey` with an empty passphrase.
  - **Impact:** Selecting or encrypting a 50–100 MB file in `UploadDialog` or clicking "Connect" visibly freezes the Flutter UI thread and animation frames, and clearing the passphrase or switching tenants with an empty passphrase in `ConnectionView` reused the old vault key.
  - **Fix:** Made `S3nomiSession::new` and `S3nomiSession::update_config` defer Argon2id derivation lazily until `verify_and_connect` (on FRB's async worker pool) or `derive_vault_key` (outside the RwLock) while preserving the cached key when `config.passphrase` is unchanged; replaced the redundant per-file second 4 MiB Argon2id pass on the already-stretched 256-bit `master_key` with keyed BLAKE3 PRF subkey derivation (`S3nomiPayload::derive_payload_key`); short-circuited `is_entropy_valid` pre-entropy checks before computing Shannon entropy; guarded `UploadDialog` payload mutation handlers while `_isUploading` is active; and restricted empty-passphrase connections in `ConnectionView` strictly to same-tenant pre-derived key sessions (`prevCfg.passphrase.trim().isEmpty && !credsOrTenantChanged`).

- [x] **9.3: `DrmRasterizer::render_viewport` Re-Tokenizes All Preceding Lines From Line 0 on Every Scroll Frame & Misses Byte Literals (`rust/src/drm/rasterizer.rs:55, 127-130`, `rust/src/drm/syntax.rs:356-399, 431`)** *(Resolved)*
  - **Root Cause:** On every viewport render frame, `DrmRasterizer::render_viewport` runs `for line in lines.iter().take(start_line) { let (_, next_comment_state) = tokenize_line_with_state(line, in_block_comment); ... }` (`rasterizer.rs:127-130`). `tokenize_line_with_state` allocates `Vec<char>`, `Vec<usize>`, and `Vec<CodeToken>` and runs full keyword, number, and string lexical analysis on every line before `start_line` just to compute `in_block_comment: bool`. Additionally, `syntax.rs:431` checks raw strings (`chars[i] == 'r' || (chars[i] == 'b' && ...)`) without verifying a token boundary and does not handle byte string/char literals (`b"..."`, `b'...'`).
  - **Impact:** Scrolling deep into large source files (thousands of lines) degrades DRM viewport rendering from $O(\text{visible\_lines})$ to $O(\text{start\_line})$ heap allocations per frame.
  - **Fix:** Add a lightweight zero-allocation `advance_block_comment_state(line: &str, in_block_comment: &mut bool)` byte scanner for lines `0..start_line` that only tracks `//`, `"..."`, `b"..."`, `r#"..."#`, `br#"..."#`, `'...'`, `b'...'`, and `/* ... */`, and handle token-boundary raw strings and `b"..."` / `b'...'` in `tokenize_line_with_state`.

---

## 10. Security, Validation, and Resource Leak Bugs

- [x] **10.1: `ConnectionView._verifyConnection` Allows Connecting With an Empty Passphrase (`lib/src/views/connection_view.dart:125-127, 176-281`)** *(Resolved)*
  - **Root Cause:** `_verifyConnection()` validates `endpoint`, `bucket`, `accessKey`, and `secretKey`, but never checks whether `_passphraseCtrl.text.trim().isEmpty` before calling `widget.session.verifyAndConnect()`. Because `verify_and_connect` only performs S3 `ListBuckets` and `/metrics` requests, connecting with a blank passphrase succeeds with `session.hasVaultKey() == false`.
  - **Impact:** The user enters `StorageExplorerView` with no vault encryption key configured, and every subsequent file upload, folder upload, download, or S3 DRM preview fails with `"Vault passphrase is required for zero-knowledge encryption/decryption"`.
  - **Fix:** Validate `_passphraseCtrl.text.trim().isNotEmpty` in `ConnectionView._verifyConnection`, `ConnectionView._startLocalServer`, `ConnectionConfig::is_valid`, and `S3nomiSession::verify_and_connect` before connecting, and surface localized `missingPassphraseError` in `status_banner`.

- [x] **10.2: Predictable `/tmp/s3nomi_srv_{port}` Directory, World-Readable `credentials.env` Secret Key Exposure, and File I/O Hardening Gaps (`rust/src/api/client.rs:1028, 1143-1166, 2700-2707`, `rust/src/api/payload.rs:545-583`, `rust/Cargo.toml`)** *(Resolved)*
  - **Root Cause:**
    1. `start_local_s3nomi_gateway` creates `/tmp/s3nomi_srv_{port}` in the shared world-writable `/tmp` directory without checking for symlinks or setting `0o700` directory permissions, and writes `AWS_SECRET_ACCESS_KEY` in plaintext to `/tmp/s3nomi_srv_{port}/credentials.env` (`client.rs:1165`) using `std::fs::write` with default umask permissions (`0644` world-readable on Unix).
    2. `S3nomiPayload::from_file` (`rust/src/api/payload.rs:545-583`) does not verify `symlink_metadata` / `O_NOFOLLOW` or bound `read_to_end` with `.take(...)` against FIFOs/growing files.
    3. `download_object_to_path` (`rust/src/api/client.rs:2700-2707`) with `overwrite == true` calls `f.set_len(0)` in-place before `f.write_all(...)`, destroying the existing file if the write fails mid-stream.
    4. `rust/Cargo.toml` lacks `[profile.release]` hardening (`overflow-checks = true`, `strip = "symbols"`).
  - **Impact:** On multi-user systems, local users can read the spawned gateway's `AWS_SECRET_ACCESS_KEY` from `/tmp/s3nomi_srv_{port}/credentials.env`; uploading a symlink/FIFO in `from_file` follows symlinks or hangs; and failed overwrite downloads leave a truncated local file.
  - **Fix:** Create `s3nomi_srv_{port}` with `0o700` permissions (verifying UID ownership and non-symlink status), write `credentials.env`, `server.pid`, and `server.log` with `OpenOptionsExt::mode(0o600)` and `O_NOFOLLOW`, enforce `symlink_metadata` / `O_NOFOLLOW | O_NONBLOCK` / `dev()`+`ino()` verification / `.take(...)` in `S3nomiPayload::from_file`, use atomic temp-file-and-rename on overwrite in `download_object_to_path`, and add `overflow-checks = true` under `[profile.release]` in `rust/Cargo.toml`.

- [x] **10.3: Memory & Focus-Tree Leaks: Undisposed `TextEditingController`s and `FocusNode`s in Dialogs and `StorageExplorerView` (`lib/src/views/explorer/explorer_dialogs.dart:170-171, 327-329`, `lib/src/shells/material_shell.dart:384-385`, `lib/src/shells/cupertino_shell.dart:437-438`, `lib/src/shells/fluent_shell.dart:348-349`, `lib/src/views/bucket_explorer_view.dart:95-100, 110-186`)** *(Resolved)*
  - **Root Cause:**
    1. `showExplorerNewFolderDialog` (`explorer_dialogs.dart:170-171`) and `_showAddBucketDialog` in all three shells (`material_shell.dart:384-385`, `cupertino_shell.dart:437-438`, `fluent_shell.dart:348-349`) allocate a `TextEditingController` and `FocusNode` before `showDialog`/`showCupertinoDialog` and never call `.dispose()` when the modal closes.
    2. `_StorageExplorerViewState` (`bucket_explorer_view.dart:95-100`) stores 6 `Map<String, FocusNode>` caches (`_folderScopeFocusNodes`, `_folderTileFocusNodes`, `_folderOptionsFocusNodes`, `_objectScopeFocusNodes`, `_objectTileFocusNodes`, `_objectOptionsFocusNodes`) that grow unboundedly via `putIfAbsent` as the user navigates folders or deletes items and are never pruned until `dispose()`.
  - **Impact:** Every dialog invocation leaks a `TextEditingController` and `FocusNode`, and browsing large buckets leaks thousands of `FocusNode`s attached to the focus tree.
  - **Fix:** Wrap dialog subtrees with `DialogResourceScope` / `DialogResourceTracker` in `showExplorerNewFolderDialog` and `_showAddBucketDialog` so `TextEditingController` and `FocusNode` are deterministically disposed on dialog unmount, and prune stale keys from the 6 `FocusNode` maps in `_refreshFromSession()` and `didUpdateWidget()`.

- [x] **10.4: `rust/build.rs` Mutates Tracked `src/frb_generated.rs` In-Place and Silently Embeds Empty Vault Files on Read Error (`rust/build.rs:209-211, 252-287`)** *(Resolved)*
  - **Root Cause:** `build.rs:210` uses `fs::read_to_string(file_path).unwrap_or_default()`, which silently embeds an empty string into `vault_assets.bin` if a vault source file cannot be read. Additionally, lines 252–287 rewrite `src/frb_generated.rs` directly in the source tree during `cargo build`, which can race across concurrent `cargo test` / `flutter test` invocations.
  - **Impact:** Unreadable vault source files silently produce 0-line DRM vault entries instead of failing the build, and non-atomic in-place writes to `src/frb_generated.rs` can race if multiple build/test processes run concurrently.
  - **Fix:** Replace `unwrap_or_default()` in `rust/build.rs:210` with `.unwrap_or_else(|e| panic!("Failed to read vault file {:?}: {}", file_path, e))`, and write `src/frb_generated.rs` atomically via a temporary file rename only when content differs.

---

## 11. UI, UX, Accessibility, and Localization Bugs

- [x] **11.1: Uploading an Empty Directory Tree Drops Nested Empty Subfolders, and `DropTarget.onDragDone` Masks Partial Upload Errors (`lib/src/views/bucket_explorer_view.dart:612-618, 994-1007, 3171-3203`)** *(Resolved)*
  - **Root Cause:**
    1. In `_uploadDirectoryRecursive` (`bucket_explorer_view.dart:994-1007`), when `fileKeys.isEmpty` (a directory containing only empty subdirectories), it only calls `createFolder(folderPath: rootFolderKey)` and ignores `emptyFolderKeys` (all nested empty subdirectories), and runs before the `!widget.session.hasVaultKey()` check at line 1009.
    2. In `_startSyncFolderUpload` (`bucket_explorer_view.dart:612`), clicking "New Folder" calls `widget.session.uploadObject(key: cleanPath, rawBytes: Uint8List(0))` instead of `widget.session.createFolder(folderPath: cleanPath)`.
    3. In `DropTarget.onDragDone` (`bucket_explorer_view.dart:3171-3203`), the error branch checks `if (dropError != null && uploadedCount == 0)`, so if 1 of 2 dropped files fails, `dropError` is silently swallowed and a green success SnackBar is shown; conversely, if a duplicate folder drop returns `uploadedCount == 0` with `dropError == null`, it announces `"Uploaded 0 item(s)"`.
  - **Impact:** Nested empty subfolders inside an empty directory are never created on upload; partial drag-and-drop failures are hidden from the user; and skipped drops display a misleading `"Uploaded 0 item(s)"` banner.
  - **Fix:** Check `hasVaultKey()` before line 994 and create all `[rootFolderKey, ...emptyFolderKeys]` when `fileKeys.isEmpty`; use `widget.session.createFolder` in `_startSyncFolderUpload`; and surface `dropError` in `onDragDone` whenever `dropError != null` while skipping the success SnackBar when `uploadedCount == 0`.

- [x] **11.2: Non-Adaptive Overwrite Confirmation Dialog in `_downloadFolder` and Remaining Hardcoded English Strings Bypassing `AppLocalizations` (`lib/src/views/bucket_explorer_view.dart:716, 733, 756, 971, 984, 1027, 1156, 1204, 1275, 1305, 1339-1357, 1406-1480, 1769-1790, 1816-1972, 3177-3201`, `lib/src/views/secure_code_view.dart:207`)** *(Resolved)*
  - **Root Cause:**
    1. `_downloadFolder` (`bucket_explorer_view.dart:1769-1790`) uses a raw Material `showDialog<bool>(builder: (ctx) => AlertDialog(...))` instead of `showAdaptiveConfirmDialog(...)` (`explorer_dialogs.dart`), breaking Cupertino/Fluent native styling and failing to restore keyboard focus on dismissal.
    2. Over 25 user-facing transfer status strings, error messages, and SnackBar messages in `bucket_explorer_view.dart` and `secure_code_view.dart:207` remain hardcoded in English instead of using `AppLocalizations` (`lib/src/l10n/app_en.arb` and `app_es.arb`).
  - **Impact:** Non-native dialog presentation in Cupertino/Fluent shells, lost keyboard focus after cancelling a folder overwrite prompt, and untranslated English strings when running in Spanish (`es`).
  - **Fix:** Replace the raw `AlertDialog` in `_downloadFolder` with `showAdaptiveConfirmDialog`, and extract all remaining hardcoded strings in `bucket_explorer_view.dart` and `secure_code_view.dart` into `app_en.arb` / `app_es.arb`.

- [x] **11.3: Folder Download Overwrite Confirmation Dialog (`dialog_confirm_overwrite`) Is Dead Code & Downloading Folder Tile Duplicates Regular Folder Tile (`lib/src/views/bucket_explorer_view.dart:1736-1766, 3299-3302, 3369-3411`)** *(Resolved)*
  - **Root Cause:**
    1. In `_downloadFolder` (`bucket_explorer_view.dart:1739-1745`), whenever `folderDirName.isNotEmpty` (true for every S3 subfolder), the `while (targetBaseDir.existsSync())` loop renames `targetBaseDir` to `$selectedDirectory/$folderDirName (1)`, `(2)`, etc. until `targetBaseDir` does **not** exist. Immediately after (lines 1761–1764), `conflicts` checks `File('${targetBaseDir.path}/$relPath').existsSync()` inside that non-existent directory, which is always empty—making `dialog_confirm_overwrite` (lines 1766–1790) unreachable dead code.
    2. In `build` (`bucket_explorer_view.dart:3299-3302, 3369-3411`), `visibleSubfolders` filters out `uploadingKeySet` and `deletingKeySet` but does **not** filter out `downloadingKeySet` (`visibleDownloadingFolders`), nor does `totalFolderCount` include `visibleDownloadingFolders` (while `visibleDeletingFolders` includes `d.key == _currentPrefix` if the current folder is being deleted).
  - **Impact:** Selecting an existing destination folder when downloading an S3 folder never prompts the user with `dialog_confirm_overwrite` (silently creating `folder (1)` instead), and while a folder is downloading, both `DownloadingFolderTile` and the regular folder tile are rendered simultaneously in the Explorer list.
  - **Fix:** Remove the auto-renaming `while (targetBaseDir.existsSync())` loop in `_downloadFolder` so existing files in `$selectedDirectory/$folderDirName` trigger `dialog_confirm_overwrite`, filter `!downloadingKeySet.contains(f)` from `visibleSubfolders`, and update `totalFolderCount` to include `visibleDownloadingFolders` and exclude `d.key == _currentPrefix`.

- [x] **11.4: Duplicate `const Key('progress_sync_upload')` Across Concurrent `UploadingFolderTile`s and `Key('crumb_root')` Collision in `ExplorerBreadcrumbBar` (`lib/src/views/explorer/transfer_folder_tiles.dart:308`, `lib/src/views/explorer/explorer_breadcrumbs.dart:177, 196, 223`)** *(Resolved)*
  - **Root Cause:**
    1. `UploadingFolderTile` (`transfer_folder_tiles.dart:308`) passes `indicatorKey: const Key('progress_sync_upload')` to `PulsingProgressBar` for every uploading folder tile instead of scoping the key when multiple folders upload concurrently.
    2. `ExplorerBreadcrumbBar` (`explorer_breadcrumbs.dart:196`) assigns `key: const Key('crumb_root')` to the root bucket button, and at line 223 assigns `Key(seenSegmentNames.add(seg.key) ? 'crumb_${seg.key}' : 'crumb_${seg.value}')` without pre-seeding `'root'` in `seenSegmentNames`. Navigating into a subfolder named `root` (`currentPrefix = 'root/'`) creates a second widget with `Key('crumb_root')` in the same breadcrumb `Row`.
  - **Impact:** Navigating into a subfolder named `root/` throws a Flutter duplicate `Key('crumb_root')` exception, and concurrent folder uploads produce duplicate `Key('progress_sync_upload')` widgets.
  - **Fix:** Initialize `final seenSegmentNames = <String>{'root'};` in `ExplorerBreadcrumbBar.build` (`explorer_breadcrumbs.dart:177`), and scope `indicatorKey` per folder on concurrent `UploadingFolderTile` instances.

- [x] **11.5: `StorageExplorerView` Does Not Reload When Reconnecting With the Same Bucket Name, and `SettingsView` Never Refreshes Gateway Quota Telemetry (`lib/src/views/bucket_explorer_view.dart:210-242`, `lib/src/views/settings_view.dart:675-698`)** *(Resolved)*
  - **Root Cause:**
    1. When `StorageExplorerView` stays mounted inside the shells' `IndexedStack` (especially once item 8.2 removes `_selectedBucket` from `ValueKey`), `didUpdateWidget` (`bucket_explorer_view.dart:210-242`) only calls `_loadStateFromRust()` when `widget.selectedBucket != _selectedBucket`. Reconnecting from `ConnectionView` with the same bucket name switches `isActive` from `false` to `true` without reloading objects from the newly connected gateway.
    2. `SettingsView` (`settings_view.dart:675-698`) only reads cached `widget.session.getQuotaInfo()` synchronously and never refreshes `/metrics` from the gateway when opened.
  - **Impact:** Reconnecting with the same bucket name leaves `StorageExplorerView` displaying stale state without syncing from the gateway, and `SettingsView` shows stale quota/pending-upload counts until the user manually refreshes the Explorer.
  - **Fix:** Trigger `_loadStateFromRust()` in `StorageExplorerView.didUpdateWidget` when `!oldWidget.isActive && widget.isActive` (or when a connection revision counter increments), and trigger an async gateway metadata/quota refresh when `SettingsView` mounts.

- [x] **11.6: `SecureCodeView` Cross-Bucket Scroll Offset Collision, Vault Path Misidentification, and Hardcoded `'s3nomi'` Semantic Header (`lib/src/views/secure_code_view.dart:74-90, 131-136, 192, 274, 308, 429, 507, 550`)** *(Resolved)*
  - **Root Cause:**
    1. `SecureCodeView` keys S3 object scroll offsets in `_scrollOffsetsBySession` by `'s3::$_selectedFilePath'` without including `widget.session.currentBucket()`.
    2. `_detectS3ObjectPreview` (`secure_code_view.dart:80-89`) checks `objects.any((o) => o.key == candidatePath || o.key == clean)` even when `widget.customTitle == null`, so if a user uploads an S3 object whose key matches an embedded vault path (e.g., `src/gateway.rs`), opening the Code Vault tab misidentifies it as an S3 object preview instead of rendering the embedded DRM vault source.
    3. Lines 429, 507, and 550 hardcode `Semantics(header: true, label: 's3nomi', child: Text(widget.customTitle ?? 's3nomi'))`, overriding `widget.customTitle` (`'DRM Secure Preview: ...'`) for screen readers.
  - **Impact:** Same-named files in different buckets share scroll offsets, S3 objects named like vault files hijack the Code Vault tab, and screen readers announce `'s3nomi'` instead of `'DRM Secure Preview: <key>'`.
  - **Fix:** Include the target bucket in the scroll-offset key (`'s3::$bucket::$_selectedFilePath'`), only treat `initialFilePath` as an S3 preview when `widget.customTitle != null` (or when `initialFilePath` is not in `_vaultFiles`), and set `Semantics(header: true, label: widget.customTitle ?? 's3nomi')`.

- [x] **11.7: WCAG 2.5.5 Touch Target (< 48×48 dp) & Missing Semantics/Tooltips on Action Buttons, Plus Always-On `"Devnet Active"` Badge (`lib/src/shells/material_shell.dart:208-222`, `lib/src/shells/cupertino_shell.dart:214-229, 409-431`, `lib/src/shells/fluent_shell.dart:132-157, 331-342`, `lib/src/views/explorer/explorer_breadcrumbs.dart:75, 89, 163`, `lib/src/views/bucket_explorer_view.dart:2484, 2529, 2659, 2982`)** *(Resolved)*
  - **Root Cause:**
    1. `cupertino_shell.dart:409-431` sets `minimumSize: const Size(28, 28)` on `btn_add_bucket` and `btn_delete_bucket` with no `Semantics` label or `Tooltip`; `fluent_shell.dart:151-157, 331-342` omits `Semantics` and `Tooltip` on `open_settings_button`, `btn_add_bucket`, and `btn_delete_bucket` with < 48×48 dp hit targets; and `explorer_breadcrumbs.dart:75, 89, 163` and `bucket_explorer_view.dart:2484, 2529, 2659, 2982` use 36×36 or 40×40 dp minimum sizes on `btn_navigate_up`, `btn_new_folder`, `btn_folder_options_$idx`, `btn_object_options_$idx`, and `btn_refresh_objects`.
    2. All three shells (`material_shell.dart:208-222`, `cupertino_shell.dart:214-229`, `fluent_shell.dart:132-147`) unconditionally render the green `"Devnet Active"` / `"Devnet"` status badge even when disconnected or connected to a remote non-devnet gateway.
  - **Impact:** Violates `AGENT.md` Section 4 mandate (48×48 dp minimum touch targets and screen-reader labels across all 3 shells) and misleads users about connection status before connecting.
  - **Fix:** Enforce 48×48 dp minimum touch targets and localized `Tooltip`/`Semantics` labels on all action buttons across Material, Cupertino, and Fluent shells, and gate the Devnet/connection badge on active gateway connection state.

---

## 12. Test Infrastructure Bugs & Missing Regression Coverage

- [x] **12.1: Indiscriminate `killall -9 anvil` in `S3nomiTestFixture._stopServerProcess` (`test/test_helpers/s3nomi_fixture.dart:100-102`) & Missing Race-Condition Regression Tests (`test/`)** *(Resolved)*
  - **Root Cause:**
    1. While `rust/src/api/client.rs` was fixed in item 2.5 to scope process termination to the spawned `s3nomi` process tree, `S3nomiTestFixture._stopServerProcess` (`test/test_helpers/s3nomi_fixture.dart:100-102`) still executes `await Process.run('killall', ['-9', 'anvil'])`, killing **every** `anvil` process owned by the user across the host machine.
    2. The test suite lacks regression tests for: (a) deleting an object while a sync/upload mutates `self.objects`, (b) uploading an object while `streamGatewayObjects` is mid-pagination (`finish_object_sync` pruning bug), (c) overwriting a committed object with a spooled upload and polling `collect_datamap_updates`, (d) parent/child folder transfer overlap and same-leaf-name concurrent folder downloads, and (e) verifying that scrolling an S3 object in `SecureCodeView` does not re-download the object over HTTP on every scroll tick.
  - **Fix:** Remove `killall -9 anvil` from `test/test_helpers/s3nomi_fixture.dart:100-102` (scoping cleanup to descendants of `_serverProcess.pid`), and add unit/widget regression tests covering each of the above scenarios.

- [x] **12.2: Linux Desktop Bottom-Left Cropped Window on NVIDIA GPUs & `flutter drive` Hang Waiting for `ext.flutter.driver` (`lib/main.dart`, `test_driver/main_test.dart`, Flutter Linux Engine)** *(Resolved)*
  - **Root Cause:**
    1. **Cropped Bottom-Left Window on NVIDIA GPUs:** In Flutter `3.49.0-0.2.pre` (commit `8f5e9b08f7e`), `fl_opengl_manager_get_has_blit_framebuffer()` in `libflutter_linux_gtk.so` disabled `glBlitFramebuffer` whenever `strstr(glGetString(GL_VENDOR), "NVIDIA") != NULL`. When falling back to the `FlShader` textured quad in `fl_compositor_opengl_render()`, the engine computed `offset = ((2.0 * x / width) - 1.0, (2.0 * y / height) - 1.0)` = `(-1.0, -1.0)` and integer-divided `scale = (texture_width / width, texture_height / height)` for a `[-1, 1]` vertex buffer (`gl_Position = vec4(position * scale + offset, 0.0, 1.0)`), shifting normalized device coordinates from `[-1, 1]` to `[-2, 0]` and rendering only the top-right quarter of the UI into the bottom-left quadrant of a mostly black window (upstream issue `flutter/flutter#195885`).
    2. **`VMServiceFlutterDriver` Extension Timeout & Non-Visual Driver Runs:** Running `flutter drive` without `--target` defaults to `--target=lib/main.dart` and `--driver=test_driver/main_test.dart` (`integrationDriver()`). Because `lib/main.dart` initialized `WidgetsFlutterBinding` without registering the `ext.flutter.driver` VM service extension, `FlutterDriver.connect()` hung indefinitely after resuming the isolate (`Flutter Driver extension is taking a long time to become available`). Additionally, `integration_test/simple_test.dart` only checked initial title text, and the other suites in `integration_test/` overrode `tester.view.physicalSize` without setting `LiveTestWidgetsFlutterBindingFramePolicy.fullyLive`, causing `FlViewRendererOpenGL` to log `Timed out waiting for OpenGL frame of size 1280x612 (have 1280x720)` and skip intermediate frames.
  - **Fix:**
    1. Upgraded the Flutter SDK to `3.50.0-1.0.pre-536` (`master`), which includes upstream fix `3f287915e06` (`[Linux] Fix layer position when compositing without glBlitFramebuffer (#196083)`), restoring full-window OpenGL compositing on NVIDIA Linux desktops.
    2. Registered the `ext.flutter.driver` VM service extension in `lib/main.dart` and added `runLiveDriverWalkthrough` (`lib/src/utils/live_driver_walkthrough.dart`) plus a full end-to-end walkthrough in `integration_test/simple_test.dart` that visibly drives Connection, Folder Creation/Traversal, Cryptographic Payload Studio (chunk slicing, ChaCha20-Poly1305 encryption, high-entropy upload), Downloads roundtrip, Autonomi Durability Inspector, DRM Code Vault scrolling, Dark/Light modes, WCAG AAA color presets, and Material 3 / Cupertino / Fluent UI shells.
    3. Enabled `LiveTestWidgetsFlutterBindingFramePolicy.fullyLive`, removed `tester.view.physicalSize` overrides across `integration_test/*.dart`, and updated `MaterialShell`, `CupertinoShell`, and `FluentShell` to resolve screen breakpoints from `LayoutBuilder` constraints (`binding.setSurfaceSize`), eliminating all GTK OpenGL frame size timeout warnings.

- [x] **12.3: `_LoopbackS3Gateway` in `live_driver_walkthrough.dart` Uses Rejected Legacy `enc:` Datamap Prefix and Non-`s3nomi` Bucket/Metrics Endpoints (`lib/src/utils/live_driver_walkthrough.dart:422-428, 454-466, 489`)** *(Resolved)*
  - **Root Cause:** `_LoopbackS3Gateway` (`live_driver_walkthrough.dart:489`) hardcodes `final dm = 'enc:8f9d2a7b4c1e6f03a5d8e2b9c4f1a0e7d6c5b4a39281706f5e4d3c2b1a09f8e7';` and returns it in `x-amz-meta-datamap` and `/_s3nomi/manifest/{bucket}`. Under the Pre-Alpha Zero-Legacy Policy (`s3_utils::is_committed_datamap` and `normalize_manifest_datamap`), `enc:` is a rejected legacy prefix that is downgraded to `"spooled"`. Additionally, lines 454–466 return `200`/`204` on `PUT /{bucket}` and `DELETE /{bucket}` instead of `s3nomi`'s `501 NotImplemented` + lazy bucket provisioning (`404 NoSuchBucket` before first `PutObject`), and `/metrics` (lines 422–428) omits `s3nomi_tenant_monthly_used_bytes` and `s3nomi_tenant_monthly_quota_bytes`.
  - **Impact:** During `runLiveDriverWalkthrough`, uploaded objects never transition to committed `autonomi://` status (`StorageExplorerView` shows the amber spooled badge instead of the green committed badge, and `DurabilityInspectorView` renders `banner_swarm_pending` instead of `banner_swarm_verified`), and the walkthrough's loopback gateway diverges from `s3nomi`'s wire protocol.
  - **Fix:** Replace `enc:...` with a canonical `autonomi://{"chunks":[...]}` DataMap URI (and raw JSON in `/_s3nomi/manifest/{bucket}`), return `501 NotImplemented` on `PUT /{bucket}` and `DELETE /{bucket}`, return `404 NoSuchBucket` on `GET /{bucket}` for unmaterialized buckets, and include `s3nomi_tenant_monthly_used_bytes` and `s3nomi_tenant_monthly_quota_bytes` in `/metrics`.

- [x] **12.4: `scripts/test_server.sh` Run Directory Mismatch With `start_local_s3nomi_gateway` and Orphaned Devnet Child Processes (`scripts/test_server.sh:35-48, 86-90, 110`, `rust/src/api/client.rs:1028, 1084-1089`)** *(Resolved)*
  - **Root Cause:** `scripts/test_server.sh:35` writes `s3nomi.db`, `server.pid`, and `credentials.env` to `/tmp/s3nomi_test_${PORT}`, whereas `start_local_s3nomi_gateway` (`rust/src/api/client.rs:1028`) inspects `/tmp/s3nomi_srv_${PORT}`. If a server is started via `scripts/test_server.sh` on port 8080 and the user clicks "Start Local S3nomi Server" in the app, `is_local_s3nomi_running(8080)` returns `true` (`client.rs:1037`), fails to find `/tmp/s3nomi_srv_8080/credentials.env`, and errors out (`client.rs:1084-1089`). Additionally, `scripts/test_server.sh:39, 46, 110` only sends `kill` to `$OLD_PID` / `$SERVER_PID` without terminating descendant `ant-node` / `anvil` processes.
  - **Impact:** Local servers launched by `scripts/test_server.sh` cannot be reused or cleanly stopped by the app and leak orphaned devnet child processes.
  - **Fix:** Align `scripts/test_server.sh`, `start_local_s3nomi_gateway`, `shutdown_and_cleanup_local_server`, and `test/s3nomi_backend_test.dart:722` on `/tmp/s3nomi_srv_${PORT}` (while also supporting/cleaning up `/tmp/s3nomi_test_${PORT}`), enforce `0o700` directory and `0o600` file permissions, and recursively terminate descendant child processes on stop and health-check timeout.

- [x] **12.5: Web & `wasm32-unknown-unknown` Compilation and Runtime Failures (`lib/main.dart`, `lib/src/views/bucket_explorer_view.dart`, `lib/src/views/upload_dialog.dart`, `lib/src/models/folder_transfer_models.dart`, `lib/src/utils/*.dart`, `rust/src/s3_client.rs`, `rust/src/api/client.rs`, `rust/Cargo.toml`)** *(Resolved)*
  - **Root Cause:**
    1. `bucket_explorer_view.dart` passed `int` instead of `PlatformInt64` (`BigInt` on Web) to `ObjectMetadata(lastModifiedEpochMs: ...)`, breaking `flutter build web` (`dart2js`).
    2. `lib/main.dart`, `lib/src/utils/live_driver_walkthrough.dart`, `lib/src/views/bucket_explorer_view.dart`, `lib/src/views/upload_dialog.dart`, `lib/src/models/folder_transfer_models.dart`, and `lib/src/utils/folder_transfer_workers.dart` unconditionally imported `dart:io` and `dart:isolate` and called `Platform.environment`, `stderr.writeln`, `File`, `Directory`, and `Isolate.spawn` without web guards or conditional imports.
    3. `rust/src/s3_client.rs` imported `reqwest::blocking::Client` (which is gated out on `wasm32`) and called `std::thread::sleep` / `std::thread::scope` / `std::time::SystemTime::now()` without `wasm32` gates or `chrono`'s `wasmbind` feature, breaking `cargo check --target wasm32-unknown-unknown`.
  - **Fix:**
    1. Added conditional platform I/O and worker abstractions (`platform_io.dart`, `folder_transfer_workers.dart`, `live_driver_walkthrough.dart` with `_io.dart` and `_web.dart` implementations), removing all `dart:io` and `dart:isolate` imports from shared Web code and converting `lastModifiedEpochMs` via `toPlatformInt64`.
    2. Guarded file-picker and drag-and-drop paths on `!kIsWeb` in `bucket_explorer_view.dart` so Web uploads read bytes via `xfile.readAsBytes()`.
    3. Added a `#[cfg(target_arch = "wasm32")]` `XMLHttpRequest`-backed client in `rust/src/s3_client.rs`, enabled `chrono` `wasmbind`, and gated `std::thread::scope` / `std::thread::sleep` / process spawning on `not(target_arch = "wasm32")`.

---

## 13. Production Contamination with Test-Only Mock Servers, Virtual Filesystems, and Backdoors

- [x] **13.1: Embedded 730-Line Test Mock Server & Hardcoded Test State in Production `wasm32` Rust Client (`rust/src/s3_client.rs:27-761, 765-770`)** *(Resolved)*
  - **Root Cause:** `wasm_http` in `rust/src/s3_client.rs:27-761` embeds a global in-memory mock S3 server (`WASM_TEST_STATE` / `WasmTestState`), pre-populated test buckets (`driver-bucket`, `shell-bucket`, `test-bucket`), fake virtual files (`/tmp/no-std-http`, `/tmp/s3nomi_wasm_dir_test/...`), and a key derived from the hardcoded passphrase `"TestVaultPassphrase!2026"` (`s3_client.rs:94-114`) directly into production `#[cfg(target_arch = "wasm32")]` builds. `RequestBuilder::send` (`s3_client.rs:765-770`) intercepts requests to ports `39100`, `39200`, `39300`, and `http://127.0.0.1:1` before issuing real HTTP requests.
  - **Impact:** Directly violates the **Pre-Alpha Zero-Legacy/Zero-Mock Policy** (`TODO.md` line 5), bloats the production WASM binary with test fixtures and Argon2id initialization overhead, and hijacks traffic to ports `39100`/`39200`/`39300`.
  - **Fix:** Strip `WasmTestState`, `WASM_TEST_STATE`, and `handle_virtual_s3` out of production `rust/src/s3_client.rs` (moving any test-only mock infrastructure behind a dedicated non-default Cargo feature or external test harness server).

- [x] **13.2: Production FFI Endpoints Repurposed as `wasm-ctl://` & `wasm-write://` Test RPC Channels (`rust/src/api/client.rs:199-222, 279-286, 2948-2967`, `rust/src/api/payload.rs:556-586`, `lib/src/utils/platform_io_web.dart:6-168`)** *(Resolved)*
  - **Root Cause:**
    1. `validate_endpoint` (`rust/src/api/client.rs:199-222`) intercepts `wasm-ctl://reset`, `wasm-ctl://timeout/on`, `wasm-ctl://timeout/off`, `wasm-ctl://vfs/delete/...`, and `wasm-ctl://vfs/symlink/...` to mutate `WASM_TEST_STATE` and returns `Ok(())`. Because `ConnectionConfig::is_valid()` (`client.rs:283`) delegates to `validate_endpoint(&self.endpoint).is_ok()`, `wasm-ctl://` URIs are accepted as valid S3 endpoints in production Web builds.
    2. `S3nomiPayload::from_file` (`rust/src/api/payload.rs:558-572`) intercepts `wasm-write://<path>?hex=<hex>` to write hex-encoded buffers into `WASM_TEST_STATE.virtual_files` and returns an empty `S3nomiPayload` (`data: Vec::new()`), while `lib/src/utils/platform_io_web.dart:25-31, 94` hex-encodes entire file contents into URL strings and passes them to `S3nomiPayload.fromFile`.
    3. `S3nomiSession::add_object` (`rust/src/api/client.rs:2948-2967`) contains a `#[cfg(target_arch = "wasm32")]` hook that synthesizes encrypted payloads using `"TestVaultPassphrase!2026"` and injects them into `WASM_TEST_STATE.buckets`.
  - **Impact:** Pollutes public security-critical validation and payload FFI APIs (`validate_endpoint`, `S3nomiPayload::from_file`, `S3nomiSession::add_object`) with hidden side-effecting RPC commands and unbounded memory growth in `WASM_TEST_STATE`.
  - **Fix:** Remove `wasm-ctl://` handling from `validate_endpoint`, remove `wasm-write://` handling from `S3nomiPayload::from_file`, remove the `wasm32` mock-injection hook from `S3nomiSession::add_object`, and remove the virtual filesystem map from `lib/src/utils/platform_io_web.dart`.

- [x] **13.3: Authentication Backdoor Header `x-s3nomi-bad-sig` in S3 Request Signing (`rust/src/s3_client.rs:422-425, 1159-1168`)** *(Resolved)*
  - **Root Cause:** `S3GatewayClient::sign_and_send` (`rust/src/s3_client.rs:1159-1168`) checks `if *self.secret_key == "wrong-secret-key"` on `wasm32` and injects a custom `x-s3nomi-bad-sig: 1` HTTP header so the embedded mock server (`s3_client.rs:422-425`) can simulate `403 SignatureDoesNotMatch` without verifying AWS SigV4 signatures.
  - **Impact:** Leaks a test-only secret-key sentinel check and custom header into production S3 request signing code and bypasses real cryptographic SigV4 verification in tests.
  - **Fix:** Remove the `"wrong-secret-key"` / `x-s3nomi-bad-sig` check from `S3GatewayClient::sign_and_send` and verify real AWS SigV4 signatures in test servers. (Also fixed `MockS3Server` calling `.trim()` on seeded object keys in `integration_test/test_helpers/mock_s3_server_io.dart` and unescaped XML keys/bucket names in `mock_s3_timeout_server_io.dart` and `live_driver_walkthrough_io.dart`.)

---

## 14. Web (`wasm32`) Runtime Architecture, Synchronous XHR Blocking, & Stubbed Features

- [x] **14.1: Synchronous `XMLHttpRequest` on Browser Main Thread, Spec-Violating `responseType = "arraybuffer"`, and Ignored Timeouts (`rust/src/s3_client.rs:189, 265, 763-877`)** *(Resolved)*
  - **Root Cause:**
    1. `RequestBuilder::send` (`rust/src/s3_client.rs:773-780`) opens `XMLHttpRequest` synchronously (`xhr.open_with_async(&self.method, &self.url, false)`) and then sets `responseType = "arraybuffer"` (`lines 793-797`). Per the WHATWG XHR specification, setting `responseType` on a synchronous XHR on the main browser thread (`Window`) throws `InvalidAccessError`, causing line 793 to fail and lines 849–855 to fall back to `xhr.response_text()`, which corrupts binary ciphertext payloads via UTF-8 lossy decoding.
    2. Synchronous XHR blocks the browser main thread for the entire duration of every S3 upload, download, and metadata request.
    3. `ClientBuilder::timeout` (`s3_client.rs:189`) and `RequestBuilder::timeout` (`s3_client.rs:265`) ignore their `Duration` argument (`let _ = timeout;`).
  - **Impact:** Real binary S3 object downloads over HTTP on Web fail or suffer UTF-8 corruption, network I/O freezes the browser UI, and hung requests never time out.
  - **Fix:** Distinguish Web Worker vs `Window` execution contexts in `wasm_http` (setting `responseType = "arraybuffer"` and `xhr.timeout` in Web Workers without `overrideMimeType` conflicts, and using `x-user-defined` binary octet preservation when invoked on `Window`), propagate client/request timeouts with `HttpError` connect/timeout classification, and parse the `Content-Length` HTTP response header in `wasm_http::Response::content_length` so truncated-body detection in `get_object_with_size_hint` works on `wasm32`.

- [x] **14.2: No-Op `sleep_duration` Causing Zero-Delay Busy-Spin Retry Loops on `wasm32` (`rust/src/s3_client.rs:24-25, 1344, 1511, 1599, 1749, 2110, 2190, 2266`)** *(Resolved)*
  - **Root Cause:** `sleep_duration(_d: Duration)` (`rust/src/s3_client.rs:24-25`) is an empty no-op `{}` on `wasm32`.
  - **Impact:** Whenever an S3 request encounters a transient 5xx, 429, or network error on Web, all 4–6 retry attempts in `put_object_advanced`, `head_object`, `get_object`, `delete_object`, `fetch_list_objects_page`, `list_buckets`, and `get_bucket_manifest` execute back-to-back with 0 ms backoff delay.
  - **Fix:** Implement cancellable 20 ms slice backoff delays in `sleep_cancellable` on `wasm32` using `Atomics.wait` on a 4-byte `SharedArrayBuffer` inside Web Workers (with `js_sys::Date::now()` fallback).

- [x] **14.3: Web File & Folder Downloads Write to In-Memory `/wasm_downloads` VFS Instead of Triggering Browser Downloads (`rust/src/api/client.rs:609-613, 2742-2767`)** *(Resolved)*
  - **Root Cause:** On `wasm32`, `get_platform_downloads_dir()` (`rust/src/api/client.rs:610-613`) returns `PathBuf::from("/wasm_downloads")` and `download_object_to_path` (`client.rs:2742-2767`) writes decrypted bytes into `wasm_vfs_write_file` (`WASM_TEST_STATE.virtual_files` in RAM) instead of invoking a browser file download.
  - **Impact:** Clicking "Download" on any file or folder in the Web app reports success (`"Downloaded ... to /wasm_downloads/..."`) without ever saving the file to the user's disk, while permanently leaking the downloaded buffer in WASM linear memory.
  - **Fix:** Trigger a real browser download on Web using a `Blob` URL and `<a download>` anchor (`triggerBrowserDownload` in `lib/src/utils/platform_io_web.dart` and `trigger_wasm_browser_download` in `rust/src/api/client.rs`) and immediately revoke the object URL and release the in-memory buffer.

- [x] **14.4: Unimplemented Web Directory Upload Worker Pool & Live Driver Walkthrough Stubs (`lib/src/utils/folder_transfer_workers_web.dart:8-77`, `lib/src/utils/live_driver_walkthrough_web.dart:1-7`)** *(Resolved)*
  - **Root Cause:** `runDirectoryUploadIsolatePool` (`folder_transfer_workers_web.dart:59-77`) is a dead stub that ignores all arguments and returns `false` (and `directoryUploadWorkerEntryPoint` at line 57 is `{}`), `scanDirectoryWorker` (`lines 8-55`) only reads from the test-only `listVirtualDirectoryEntries` map, and `runLiveDriverWalkthrough` (`live_driver_walkthrough_web.dart:3-7`) is a no-op returning `bootErrors`.
  - **Impact:** Web folder uploads cannot use parallel workers or scan real browser directory handles, and the live driver walkthrough is non-functional on Web.
  - **Fix:** Implement concurrent upload workers with `TransferWorkerPoolLimiter` slot management, batched progress reporting, and empty-folder creation in `folder_transfer_workers_web.dart`, and share the platform-independent walkthrough driver logic in `lib/src/utils/live_driver_walkthrough.dart` across IO and Web.

---

## 15. Concurrency, Cryptographic, and Build Hardening Debt

- [x] **15.1: Spin-Wait Busy Loops (`std::hint::spin_loop()`) Used for `S3nomiSession` Read/Write Locks (`rust/src/api/client.rs:1914-1933`)** *(Resolved)*
  - **Root Cause:** `S3nomiSession::read_inner` (`client.rs:1914-1922`) and `S3nomiSession::write_inner` (`client.rs:1924-1933`) loop over `self.inner.try_read()` and `self.inner.try_write()` with `std::hint::spin_loop()` instead of blocking on `self.inner.read()` and `self.inner.write()`. Meanwhile, `write_inner` is held across expensive operations including Argon2id key derivation in `update_config` (`client.rs:1966-1988`) and large object list mutations in `apply_object_page` / `remove_local_objects`.
  - **Impact:** Competing threads burn 100% CPU in tight user-space spin loops whenever a write lock is held, risking severe thread starvation and priority inversion on low-core systems.
  - **Fix:** Replace the `try_read`/`try_write` spin loops in `read_inner` and `write_inner` with blocking `self.inner.read().unwrap_or_else(|e| e.into_inner())` and `self.inner.write().unwrap_or_else(|e| e.into_inner())` (with Argon2id key derivation in `update_config` executed outside the write lock).

- [x] **15.2: Hardcoded Fallback Passphrase `'S3nomi#LiveVault2026!'` in `ConnectionView._startLocalServer` (`lib/src/views/connection_view.dart:125-127`)** *(Resolved)*
  - **Root Cause:** Although item 2.3 was marked completed for removing hardcoded fallback passphrases, `ConnectionView._startLocalServer` (`lib/src/views/connection_view.dart:125-127`) still checks `if (_passphraseCtrl.text.trim().isEmpty)` and silently sets `_passphraseCtrl.text = 'S3nomi#LiveVault2026!';`.
  - **Impact:** Users who click "Start Local S3nomi Server" without entering a passphrase have their vault silently encrypted with a hardcoded, publicly known default passphrase, defeating zero-knowledge security.
  - **Fix:** Remove the `'S3nomi#LiveVault2026!'` fallback in `ConnectionView._startLocalServer` (`connection_view.dart:125-127`) and require the user to supply a non-empty passphrase before starting or connecting to a local server.

- [x] **15.3: Static Forensic Watermark Key (`rust/src/drm/watermark.rs:6-8`) & Silent Client-Source Fallback in `rust/build.rs` (`rust/build.rs:158-166`)** *(Resolved)*
  - **Root Cause:**
    1. Unlike `rust/src/drm/vault.rs` (which uses per-build CSPRNG split-XOR key shares generated by `build.rs`), `rust/src/drm/watermark.rs:6-8` hardcodes a static constant `obfstr::obfbytes!(b"S3NOMI_FORENSIC_STEGANO_KEY_2026")` for BLAKE3 keyed MAC watermark signing and verification.
    2. `rust/build.rs:158-166` silently falls back to embedding `s3nomi_app/rust` (the client application's own source code) into `vault_assets.bin` if `../../s3nomi` does not exist on disk.
  - **Impact:** Because the watermark key is static across all builds, extracting it from any binary allows forging or stripping forensic watermarks (`WatermarkPayload::to_bytes` / `verify`) for arbitrary tenant IDs; and building without `../../s3nomi` present silently ships the wrong repository's source code inside the DRM Code Vault.
  - **Fix:** Generate per-build CSPRNG 4-share split-XOR keys in `rust/build.rs` (`OUT_DIR/watermark_key_shares.rs`) for `watermark.rs`, and fail the build in `rust/build.rs` (unless `S3NOMI_ALLOW_FALLBACK_VAULT=1` is set) when the target `../../s3nomi` source tree is missing.

---

## 16. S3 XML Parser Fragility, UI Virtualization, and Codebase Duplication Debt

- [ ] **16.1: Hand-Rolled S3 XML Parser Fragility & Silent `Utc::now()` Fallback on Missing/Invalid `<LastModified>` (`rust/src/s3_client.rs:1896-2041`)**
  - **Root Cause:** `parse_list_objects_xml` and `parse_list_buckets_xml` (`rust/src/s3_client.rs:1896-2041`) parse S3 XML responses using naive substring searches (`find("<Contents>")`, `find_tag_marker`) instead of a standards-compliant XML parser (`quick-xml` or `roxmltree`), and line 1917 falls back to `.unwrap_or_else(Utc::now)` whenever `<LastModified>` is absent or fails RFC 3339 parsing.
  - **Impact:** XML responses with namespace prefixes (`<s3:Contents>`), tag attributes (`<Contents xmlns="...">`), or `<![CDATA[...]]>` sections fail to parse, and malformed or missing `<LastModified>` timestamps are silently replaced with the current client clock time.
  - **Fix:** Replace the substring XML parser in `rust/src/s3_client.rs` with `quick-xml` or `roxmltree`, and default unparseable/missing `<LastModified>` timestamps to `DateTime::<Utc>::UNIX_EPOCH` (or propagate a parse error) instead of `Utc::now()`.

- [ ] **16.2: 7-Way Duplicated HTTP Retry/Backoff Loops (`rust/src/s3_client.rs`) & Cross-Crate Duplication of Gateway Entropy Inspection (`rust/src/api/payload.rs:24-173`)**
  - **Root Cause:**
    1. `put_object_advanced`, `head_object`, `get_object`, `delete_object`, `fetch_list_objects_page`, `list_buckets`, and `get_bucket_manifest` in `rust/src/s3_client.rs` (`lines 1304-1370, 1484-1522, 1558-1610, 1716-1760, 2075-2122, 2158-2201, 2232-2277`) each copy-paste the same ~45-line exponential backoff retry loop.
    2. `has_unencrypted_magic_header`, `effective_entropy_threshold`, `compute_entropy`, and `is_entropy_valid` in `rust/src/api/payload.rs:24-173` are manually copy-pasted from `s3nomi::gateway::inspection`.
  - **Impact:** Updating retry policies, retryable status codes, or payload entropy inspection rules requires synchronized edits across 7 methods and 2 repositories, risking silent client/gateway divergence.
  - **Fix:** Extract a single generic `execute_with_retry` helper in `rust/src/s3_client.rs`, and share the payload entropy/magic-header inspection logic via a common crate between `s3nomi` and `s3nomi_app`.

- [ ] **16.3: Non-Virtualized Object/Folder List Rendering & Artificial `Future.delayed` Latency in `StorageExplorerView` (`lib/src/views/bucket_explorer_view.dart:580-609, 634, 3187-3355`)**
  - **Root Cause:**
    1. `StorageExplorerView.build` (`bucket_explorer_view.dart:3187-3355`) renders all subfolders and files inside a `SingleChildScrollView` + `Column` using eager `for` loops (`lines 3337-3346`) instead of a lazy virtualized `CustomScrollView` / `SliverList.builder` (`ListView.builder`).
    2. `_startSyncFolderUpload` (`bucket_explorer_view.dart:580-609, 634`) runs a fake 50 ms periodic progress timer (`+0.06`, `+0.03`, `+0.015`, `+0.004` capped at `0.92`) and injects `await Future.delayed(const Duration(milliseconds: 350))` before `uploadObject` plus `180ms` afterward.
  - **Impact:** Buckets with thousands of objects instantiate thousands of widget subtrees on every `setState`, causing severe UI frame drops, and creating a new folder incurs 530 ms of artificial sleep latency with simulated progress.
  - **Fix:** Replace `SingleChildScrollView` + `Column` in `StorageExplorerView` with a virtualized `CustomScrollView` + `SliverList.builder`, and remove the fake progress timer and `Future.delayed` sleeps from `_startSyncFolderUpload`.

- [ ] **16.4: Monolithic God-Files, 3-Way Shell Duplication, Inverted Test Helper Shims, and Stray Root Scratch File (`rust/src/api/client.rs`, `rust/src/s3_client.rs`, `lib/src/views/bucket_explorer_view.dart`, `lib/src/shells/*.dart`, `test/test_helpers/*.dart`, `nots`)**
  - **Root Cause:**
    1. `rust/src/api/client.rs` (8,599 lines), `lib/src/views/bucket_explorer_view.dart` (3,369 lines), and `rust/src/s3_client.rs` (3,019 lines) are monolithic God-files mixing unrelated responsibilities (e.g., `client.rs` combines SSRF/endpoint validation, local process lifecycle, Prometheus metrics parsing, session state, transfer workers, and 5,100+ lines of inline tests).
    2. `MaterialShell` (`lib/src/shells/material_shell.dart:307-597`), `CupertinoShell` (`lib/src/shells/cupertino_shell.dart:360-647`), and `FluentShell` (`lib/src/shells/fluent_shell.dart:282-556`) copy-paste ~280 lines each of identical navigation state, bucket dropdown logic, `_showAddBucketDialog`, and `_deleteSelectedBucket` handlers, while `CupertinoShell` and `FluentShell` embed Material `DropdownButton` widgets instead of native Cupertino/Fluent controls.
    3. `test/test_helpers/mock_s3_server.dart`, `mock_s3_timeout_server.dart`, and `s3nomi_fixture.dart` are 1-line `export '../../integration_test/test_helpers/...';` shims that invert the dependency direction between `test/` and `integration_test/`.
    4. An untracked 42-line scratch notes file (`/home/jabell/Desktop/s3nomi_app/nots`) is left in the repository root.
  - **Impact:** High cognitive load, merge conflicts, slow incremental compilation, and inconsistent shell behavior when updating bucket or navigation logic.
  - **Fix:** Split `rust/src/api/client.rs` into focused submodules (`config`, `local_server`, `metrics`, `session`, `transfers`, and externalized tests), extract transfer orchestration from `bucket_explorer_view.dart`, extract shared bucket-management/navigation controller logic across the three shells (using native Cupertino/Fluent bucket pickers), move shared test helpers into `test/test_helpers/` (re-exported by `integration_test/`), and delete `/home/jabell/Desktop/s3nomi_app/nots`.

---

## 17. RustSec Supply-Chain & Dependency Vulnerability Remediation (`cargo audit`)

- [x] **17.1: TLS Stack Vulnerabilities in `rustls 0.23.45`, `rustls-webpki 0.103.15`, and `webpki-roots 1.0.9` (`rust/Cargo.lock`)** *(Resolved)*
  - **Root Cause:** `reqwest 0.12.28` (`features = ["blocking", "rustls-tls"]` via `hyper-rustls 0.27.10` and `tokio-rustls 0.26.6`) locked vulnerable versions of the `rustls` TLS stack (`RUSTSEC-2026-0346`, `0347`, `0348`, `0349`, `0381`, `0382`) in `rust/Cargo.lock`.
  - **Resolution:** Upgraded `rustls` (`0.23.45 -> 0.23.46`), `rustls-webpki` (`0.103.15 -> 0.103.17`), and `webpki-roots` (`1.0.9 -> 1.0.12`) in `rust/Cargo.lock`.

- [x] **17.2: `tokio::io::unix::AsyncFd` I/O Safety Unsoundness Warning in `tokio 1.53.2` (`RUSTSEC-2026-0386`, `rust/Cargo.lock`)** *(Resolved)*
  - **Root Cause:** `tokio 1.53.2` in `rust/Cargo.lock` triggered `RUSTSEC-2026-0386` (`tokio::io::unix::AsyncFd` unsound safe constructors).
  - **Resolution:** Upgraded `tokio` from `1.53.2` to `1.54.1` in `rust/Cargo.lock`.

- [x] **17.3: Unmaintained `ttf-parser 0.25.1` Transitive Dependency via `fontdue` (`RUSTSEC-2026-0192`, `rust/Cargo.toml`, `rust/src/drm/rasterizer.rs`)** *(Resolved)*
  - **Root Cause:** `fontdue` depended on `ttf-parser 0.25.1` (`RUSTSEC-2026-0192` unmaintained).
  - **Resolution:** Replaced `fontdue` with Google Fonts' `skrifa = "0.40"` and `ab_glyph_rasterizer = "0.1.8"` in `rust/Cargo.toml` and `rust/src/drm/rasterizer.rs`. Verified `cargo audit --deny warnings` passes with 0 vulnerabilities and 0 warnings across 231 dependencies.

---

## 18. Web / WASM Runtime, Browser Downloads, Folder Transfers & Chrome Test Harness Bugs

- [x] **18.1: Stale Pre-Compiled Web/WASM Bundle (`web/pkg/*`) Retains Purged Backdoors and Outdated FFI Exports (`web/pkg/rust_lib_s3nomi_app_bg.wasm`, `web/pkg/rust_lib_s3nomi_app.js`)** *(Resolved)*
  - **Root Cause:** `web/pkg/rust_lib_s3nomi_app_bg.wasm` and `web/pkg/rust_lib_s3nomi_app.js` had not been rebuilt since `e27f421`, leaving `wasm-ctl://`, `wasm-write://`, and `x-s3nomi-bad-sig` symbols in the pre-compiled `.wasm` binary.
  - **Resolution:** Rebuilt `web/pkg/rust_lib_s3nomi_app_bg.wasm` and `web/pkg/rust_lib_s3nomi_app.js` via `flutter_rust_bridge_codegen build-web` and verified with `strings` that zero `wasm-ctl`, `wasm-write`, or `x-s3nomi-bad-sig` symbols remain.

- [ ] **18.2: Web Integration Test Helpers Point to Dead Localhost Ports (`39100`, `39200`, `39300`, `9000`) With No Listening HTTP Server and No-Op Control Methods (`integration_test/test_helpers/mock_s3_server_web.dart:15-60`, `integration_test/test_helpers/mock_s3_timeout_server_web.dart:10-25`, `integration_test/test_helpers/s3nomi_fixture_web.dart:43-58`, `lib/src/utils/live_driver_walkthrough_web.dart:4-16`, `tool/drive_chrome.sh:26-45`)**
  - **Root Cause:** When commit `ceb6fb9` removed the in-WASM `WASM_TEST_STATE` mock handler from `rust/src/s3_client.rs`, `MockS3Server` (`http://127.0.0.1:39100`), `MockS3TimeoutServer` (`http://127.0.0.1:39200`), `S3nomiTestFixture` (`http://127.0.0.1:39300`), and `startWalkthroughGateway` (`http://127.0.0.1:9000`) were left returning hardcoded localhost ports with no HTTP server listening on them. In addition, `start()`, `reset()`, `registerKey()`, and `setMode()` in `mock_s3_server_web.dart` and `mock_s3_timeout_server_web.dart` are empty no-ops `{}`, and `seedObject()` only calls `session.addObject(item: item)` locally without seeding any remote server.
  - **Impact:** All 7 Chrome Web integration test suites in `tool/drive_chrome.sh` and `./tool/drive_chrome.sh walkthrough` fail on the first S3 HTTP request with `XHR network error (status 0)`, and server state resets, key registrations, object seeding, and timeout toggles are non-functional on Web.
  - **Fix:** Start real host-side loopback HTTP mock/fixture servers (including CORS headers `Access-Control-Allow-Origin: *`, `Access-Control-Allow-Methods: GET, PUT, HEAD, DELETE, POST, OPTIONS`, `Access-Control-Allow-Headers: *`, and `Access-Control-Expose-Headers: etag, x-amz-meta-datamap, x-amz-meta-batch-offset, x-amz-meta-file-length`) in `test_driver/integration_test.dart` / `tool/drive_chrome.sh`, and wire `mock_s3_server_web.dart` and `mock_s3_timeout_server_web.dart` to HTTP control endpoints on the test server outside production `rust/` code.

- [ ] **18.3: Web Folder Uploads Completely Non-Functional End-to-End & Unzeroized `workerKeyCopy` in Web Upload Worker (`lib/src/views/bucket_explorer_view.dart:1158, 1194-1195, 1422-1423, 1750-1763, 3609`, `lib/src/utils/platform_io_web.dart:88-90`, `lib/src/utils/folder_transfer_workers_web.dart:8-16, 36-57, 68-91, 119-124, 217-222, 246, 323-325`, `lib/src/utils/folder_transfer_workers_io.dart:110-133, 259-264`)**
  - **Root Cause:**
    1. `localDirectoryExistsSync` and `localDirectoryExists` in `lib/src/utils/platform_io_web.dart:88-90` are hardcoded to return `false`, causing `_pickFolder` (`bucket_explorer_view.dart:1755`), `_uploadDirectoryRecursive` (`line 1158`), and drag-and-drop directory detection (`line 3609`) to immediately abort or misclassify dropped directories on Web.
    2. `scanDirectoryWorker` (`folder_transfer_workers_web.dart:8-16`) is a stub that ignores `args.dirPath` and always returns empty `filePaths` and `fileKeys`.
    3. `bucket_explorer_view.dart:1422-1423` disables `runDirectoryUploadIsolatePool` when `kIsWeb` is true (`(!isTestEnv && !kIsWeb) ? runDirectoryUploadIsolatePool : null`).
    4. Both `_runUploadWorkerSlice` (`folder_transfer_workers_web.dart:119-124`) and the fallback loop in `bucket_explorer_view.dart:1563` call `session.uploadFileFromPathMode`, which invokes `S3nomiPayload::from_file` (`rust/src/api/payload.rs:589-593`) and unconditionally returns `Err("Direct host file system paths are not accessible in WebAssembly...")` on `wasm32`.
    5. `directoryUploadWorkerEntryPoint` (`folder_transfer_workers_web.dart:246`) hardcodes `shouldStop: () => false`, `_runUploadWorkerSlice` (`lines 36-57, 323-325`) zeroes `workerKeyBytes` but leaves `workerKeyCopy` (`derivedKey`) unzeroed in the JS heap, and neither `folder_transfer_workers_io.dart:259-264` nor `folder_transfer_workers_web.dart:217-222` cancels `flushTimer` in the `catch` block before emitting `'fatal_error'`.
  - **Impact:** Folder uploads on Web fail across all UI and worker code paths, `workerKeyCopy` remains unzeroed in JS memory, and a pending `flushTimer` can fire after a fatal worker error.
  - **Fix:** Support in-memory file byte slices (`Uint8List` / `XFile` bytes) for Web folder uploads, call `session.uploadObjectMode` instead of `session.uploadFileFromPathMode` on Web, enable `runDirectoryUploadIsolatePool` on Web, wire `shouldStop`, zero `derivedKey` in `_runUploadWorkerSlice`, and cancel `flushTimer` in a `finally` block in both IO and Web workers.

- [ ] **18.4: Web Browser Downloads Silently No-Op in FRB Web Workers, Prematurely Revoke Blob URLs Synchronously, and Ignore `triggerBrowserDownload` Return Value (`rust/src/api/client.rs:2112-2220, 3442-3489`, `lib/src/utils/platform_io_web.dart:27-60, 62-105`, `lib/src/views/bucket_explorer_view.dart:2007-2019, 2228-2235`)**
  - **Root Cause:**
    1. `download_object_to_path` and `download_object_to_downloads_folder` (`rust/src/api/client.rs:3442-3489`) are async FRB methods that execute inside `flutter_rust_bridge`'s Web Worker (`DedicatedWorkerGlobalScope`), where `global.document` is `undefined`. `trigger_wasm_browser_download` (`client.rs:2162-2218`) checks `if doc.is_object() && !doc.is_null() && !doc.is_undefined()`, silently skips creating/clicking the `<a download>` element inside a Web Worker, revokes the Blob URL, and returns `Ok(())`.
    2. Both `triggerBrowserDownload` (`lib/src/utils/platform_io_web.dart:50-56`) and `trigger_wasm_browser_download` (`rust/src/api/client.rs:2195-2217`) invoke `URL.revokeObjectURL(objectUrl)` synchronously on the line immediately after `anchor.click()`, revoking the `blob:` URL before the browser's asynchronous download task starts reading the Blob.
    3. `_downloadObject` (`bucket_explorer_view.dart:2017`) and `_downloadFolder` (`bucket_explorer_view.dart:2235`) ignore the `bool` return value of `triggerBrowserDownload(fileName, bytes)` and do not place `payload.dispose()` inside a `try/finally`, reporting download success even when `triggerBrowserDownload` returns `false`.
    4. `writeLocalFileStringSync` / `writeLocalFileBytesSync` (`lib/src/utils/platform_io_web.dart:78-84`) call `triggerBrowserDownload(path, bytes)` while `localFileExistsSync` (`line 62`) returns `false` and `readLocalFileStringSync` / `readLocalFileBytesSync` (`lines 70-76`) throw `UnsupportedError`, breaking Web integration tests (`simple_test.dart`, `view_coverage_test.dart`, `error_handling_driver_test.dart`, `folder_upload_timeout_driver_test.dart`).
  - **Impact:** Direct calls to `downloadObjectToPath` / `downloadObjectToDownloadsFolder` on Web silently discard downloads; `triggerBrowserDownload` races `anchor.click()` against synchronous `revokeObjectURL`; failed browser downloads show success snackbars; and staging test files on Web triggers unwanted browser downloads and `UnsupportedError` exceptions.
  - **Fix:** Defer `URL.revokeObjectURL(objectUrl)` asynchronously (e.g., after a 30s delay), check the `bool` return value of `triggerBrowserDownload` in `_downloadObject` and `_downloadFolder` (throwing on `false` and disposing `payload` in `try/finally`), return an explicit error (or message the main window) when `trigger_wasm_browser_download` runs without `document`, and back `platform_io_web.dart` file helpers with a Dart-side in-memory store (and guard OS-only filesystem/symlink assertions in `integration_test/*.dart` with `if (!kIsWeb)`).

- [ ] **18.5: Unchecked `js_sys::SharedArrayBuffer::new(4)` in `sleep_cancellable`, `web/mini-coi.js` Service Worker `204`/`4xx`/`5xx` Response Bugs, and Unrecovered Stale Lock in `tool/drive_chrome.sh` (`rust/src/s3_client.rs:59-76`, `web/mini-coi.js:25-35`, `tool/drive_chrome.sh:21-24, 57-68`)**
  - **Root Cause:**
    1. `sleep_cancellable` (`rust/src/s3_client.rs:59-74`) checks that `Atomics.wait` is a function in a worker, then calls `js_sys::SharedArrayBuffer::new(4)` directly without checking if `SharedArrayBuffer` is defined on `globalThis`, throwing `ReferenceError: SharedArrayBuffer is not defined` if `crossOriginIsolated` is `false`.
    2. `web/mini-coi.js:25-35` passes a non-null `body` stream to `new Response(body, { status: 204, ... })` (which throws `TypeError` on `204 No Content` from S3 `DELETE`), returns early on `status > 399` without adding `Cross-Origin-Resource-Policy: cross-origin` (which can block `4xx`/`5xx` S3 error XML bodies under `require-corp`), and lacks a `.catch()` handler on `fetch(r)`.
    3. `tool/drive_chrome.sh:21-24, 57-68` acquires `/tmp/s3nomi_drive_chrome.lock` via `mkdir` without recording `$$` or checking `kill -0`, leaving a stale lock on `SIGKILL` that stalls subsequent runs for 120 seconds.
  - **Impact:** Retry backoff crashes WASM workers when `SharedArrayBuffer` is unavailable, `204`/`4xx`/`5xx` S3 responses can fail under `mini-coi.js`, and a killed `drive_chrome.sh` process blocks future runs for 2 minutes.
  - **Fix:** Check `js_sys::Reflect::get(&global, &"SharedArrayBuffer".into())` before constructing `SharedArrayBuffer` in `s3_client.rs`, restrict `web/mini-coi.js` to same-origin navigation/asset requests (or pass `null` body for `204`/`205`/`304`), and write/check `$LOCK_DIR/pid` with `kill -0` in `tool/drive_chrome.sh`.

---

## 19. Rust Core, S3 Protocol, DRM Security & `s3nomi` Server Alignment Bugs

- [x] **19.1: Anti-Debugging and Library Injection Checks (`verify_runtime_integrity`) Bypassed on S3 Object and Payload DRM Rendering (`rust/src/api/drm.rs`, `rust/src/drm/vault.rs`)** *(Resolved)*
  - **Resolution:** Added `crate::drm::vault::verify_runtime_integrity()?;` at the start of `render_zeroizing_code_to_frame`, `render_drm_viewport_from_payload`, and `render_drm_viewport_from_s3_object_in_bucket` in `rust/src/api/drm.rs`.

- [x] **19.2: `is_local_s3nomi_running` Health Check & `scripts/test_server.sh` Fail When `S3NOMI_METRICS_TOKEN` Is Configured (`rust/src/api/client.rs`, `scripts/test_server.sh`)** *(Resolved)*
  - **Resolution:** Updated `is_local_s3nomi_running` in `rust/src/api/client.rs` (with multi-chunk TCP read loop) and `scripts/test_server.sh` to send `Authorization: Bearer <S3NOMI_METRICS_TOKEN>` when set and recognize `# Unauthorized: Invalid or missing metrics token` as a live `s3nomi` server.

- [x] **19.3: `S3nomiPayload` Client-Side Entropy & Pre-Entropy Inspection Diverges from `s3nomi` Server Inspection (`rust/src/api/payload.rs`)** *(Resolved)*
  - **Resolution:** Capped payload inspection at `MAX_INSPECTION_BYTES = 262_144` (256 KiB), ported encrypted container ciphertext extraction (`extract_encrypted_container_payload`: PDF, 7z, RAR4/RAR5, OLE2, ZIP/WinZip AES, PKCS#7/CMS, `age`) and comprehensive magic-header detection from `s3nomi/src/gateway/inspection.rs`, and removed the `self.encrypted` bypass.

- [x] **19.4: SigV4 Host Header Mismatch When Endpoint Has an Explicit Default Port (`:80` / `:443`) (`rust/src/s3_client.rs`)** *(Resolved)*
  - **Resolution:** Updated `sign_request_with_payload_hash` in `rust/src/s3_client.rs` to strip default `:80` (for `http://`) and `:443` (for `https://`) from the `host` header so SigV4 signatures match normalized HTTP/XHR `Host` headers.

- [x] **19.5: Unvalidated/Unescaped `tenant` & `bucket` in `start_local_s3nomi_gateway` and Stale Credential Reuse Across Tenants (`rust/src/api/client.rs`, `rust/src/s3_utils.rs`, `scripts/test_server.sh`)** *(Resolved)*
  - **Resolution:** Added `validate_tenant_name`, `escape_shell_double_quoted`, and `unescape_shell_double_quoted` in `rust/src/s3_utils.rs`; updated `start_local_s3nomi_gateway` to validate `tenant_clean`, re-run `s3nomi-onboard` when the requested tenant or bucket differs from `credentials.env`, and escape double-quoted exports in `credentials.env` and `scripts/test_server.sh`.

- [x] **19.6: Streamed Object Sync (`sync_seen_keys`) State Corruption on Bucket Switch (`A -> B -> A`), Snapshot Apply, Concurrent Folder Creation, and Unconditional PUT/DELETE Retries (`rust/src/api/client.rs`, `rust/src/s3_client.rs`)** *(Resolved)*
  - **Resolution:** Poisoned `sync_bucket` in `switch_active_bucket` when a sync is in flight so round-trip bucket switches (`A -> B -> A`) never prune `A` with an incomplete `seen` set; recorded snapshot keys in `sync_seen_keys` during `apply_gateway_snapshot`; delegated folder marker insertion in `create_folder_in_bucket` to `add_object_in_bucket` for atomic upsert; and guarded `put_object_advanced` and `delete_object` retry loops with `!self.is_cancelled() && (e.is_connect() || e.is_timeout() || e.is_request())`.

- [x] **19.7: `rust/build.rs` Missing `cargo:rerun-if-changed` for Individual Vault Source Files & `build.rs` (`rust/build.rs`)** *(Resolved)*
  - **Resolution:** Emitted `println!("cargo:rerun-if-changed=build.rs");` and per-file `println!("cargo:rerun-if-changed={}", file_path.display());` directives inside `rust/build.rs`.

---

## 20. Flutter UI, Shells, Concurrency, Memory Leaks, Accessibility & Localization Bugs

- [ ] **20.1: `FluentShell` Unmounts `BucketExplorerView` on Tab Switch, DRM Preview, or Durability Inspection, Aborting Active Transfers & Resetting Explorer State (`lib/src/shells/fluent_shell.dart:182-297`, `lib/src/views/bucket_explorer_view.dart:350-389`)**
  - **Root Cause:** Unlike `MaterialShell` and `CupertinoShell` (which keep `ConnectionView`, `BucketExplorerView`, `SecureCodeView`, and `DurabilityInspectorView` mounted inside a single persistent `IndexedStack`), `FluentShell` (`lib/src/shells/fluent_shell.dart:182-297`) passes each view as a separate `PaneItem.body`. When `NavigationPane.selected` changes (e.g., when previewing an object in `SecureCodeView` or switching tabs), `fluent_ui` unmounts the inactive `PaneItem.body`, triggering `_StorageExplorerViewState.dispose()` (`bucket_explorer_view.dart:350-389`), which calls `widget.session.cancelActiveTransfers()` and resets `_currentPrefix` to root.
  - **Impact:** On Windows / Fluent Design System, previewing any object in DRM Code Vault or switching tabs immediately aborts all in-progress uploads/downloads and loses the user's current folder navigation path.
  - **Fix:** Refactor `FluentShell` to keep `ConnectionView`, `BucketExplorerView`, `SecureCodeView`, and `DurabilityInspectorView` mounted in a single persistent `IndexedStack` (e.g., via `NavigationView.paneBodyBuilder`), matching `MaterialShell` and `CupertinoShell`.

- [ ] **20.2: `TransferWorkerPoolLimiter` Deadlocks Queued Transfer Jobs When Multiple Jobs Wait in `_waitQueue` (`lib/src/models/folder_transfer_models.dart:60-96`)**
  - **Root Cause:** `TransferWorkerPoolLimiter._notifyWaiters()` (`folder_transfer_models.dart:88-96`) wakes only a single waiter (`break;`) when worker slots are released, and `acquireWorkerSlots()` (`lines 60-80`) never calls `_notifyWaiters()` after claiming `available` slots. When 4 slots are released and Job B wakes and claims only 2 slots, the remaining 2 free slots never wake Job C waiting in `_waitQueue`.
  - **Impact:** Starting 3 or more concurrent folder uploads/downloads can leave queued folder transfer jobs permanently deadlocked at 0% even when global worker slots are available.
  - **Fix:** In `TransferWorkerPoolLimiter.acquireWorkerSlots`, call `if (_activeWorkers < maxGlobalWorkers && _waitQueue.isNotEmpty) _notifyWaiters();` after incrementing `_activeWorkers += available`.

- [ ] **20.3: `UploadDialog` Leaks Native Rust `S3NomiPayload` Heap Buffers & Double-Encrypts Random 4KB Test Payloads (`lib/src/views/upload_dialog.dart:39, 64-126, 174-205, 257-269, 290-296`)**
  - **Root Cause:**
    1. `UploadDialog` allocates `S3NomiPayload` opaque handles (which hold `Zeroizing<Vec<u8>>` up to 100 MB on the Rust heap / WASM linear memory) in `_recomputePayload` (called on every keystroke in `_contentCtrl`), `_generateRandomPayload`, `_loadLocalFile`, and `_sliceChunkTest` (`final chunk = _payload!.sliceChunk(...)`), but never calls `.dispose()` on replaced `_payload` instances, on `chunk`, or in `_UploadDialogState.dispose()`.
    2. `_generateRandomPayload()` (`lines 111-112`) calls `S3NomiPayload.randomBytes(length: BigInt.from(4096))` (which already sets `encrypted: true` in Rust) and then wraps it again with `_encryptPayloadEnvelope(payload)`, requiring a configured passphrase and inflating the "4096 bytes" test payload to 4140 bytes (`_rawBytesCount = 4140`).
  - **Impact:** Native Rust/WASM heap buffers up to 100 MB per file load are leaked in `UploadDialog` until Dart GC finalizers run, and clicking "Random 4KB" produces a 4140-byte double-wrapped payload (or fails if no passphrase is set).
  - **Fix:** Dispose previous `_payload` handles before reassigning `_payload`, dispose `chunk` in `_sliceChunkTest()`, call `_payload?.dispose()` in `_UploadDialogState.dispose()`, and avoid double-wrapping `S3NomiPayload.randomBytes` in `_generateRandomPayload()`.

- [ ] **20.4: `ConnectionView.didUpdateWidget` Overwrites Unsaved User Input in Bucket Field & `_startLocalServer` Triggers 5 Re-Entrant `setState` Calls (`lib/src/views/connection_view.dart:36-57, 133-146`)**
  - **Root Cause:**
    1. `ConnectionView.didUpdateWidget` (`connection_view.dart:48-54`) overwrites `_bucketCtrl.text = activeBucket` whenever `_bucketCtrl.text.trim() != activeBucket`, wiping out unsaved user edits in the Target Bucket field on any parent shell rebuild (e.g., opening/closing Settings or changing theme/layout).
    2. `_startLocalServer` (`connection_view.dart:133-146`) mutates `.text` on 5 `TextEditingController`s inside `setState(() { ... })`, each of which has `_onFieldChanged` (`setState(() {})`) attached, triggering 5 synchronous re-entrant `setState` calls.
  - **Impact:** Unsaved edits to the Target Bucket input field are lost whenever the parent shell rebuilds.
  - **Fix:** Track `_lastSyncedBucket` in `_ConnectionViewState` and only update `_bucketCtrl.text` in `didUpdateWidget` when `widget.session.currentBucket()` changed from `_lastSyncedBucket`; assign controller `.text` values outside `setState` in `_startLocalServer`.

- [ ] **20.5: `SecureCodeView` Hidden Split-Pane Re-Rendering, Wrong Active Line Telemetry, Missing Secondary Pane Retry Button, and Unrestored Trigger Focus (`lib/src/views/secure_code_view.dart:258-302, 1005, 1060, 1126, 1662-1676, 2068, 2100`, `lib/src/views/bucket_explorer_view.dart:2611`)**
  - **Root Cause:**
    1. When `SecureCodeView` enters S3 object preview mode (`_isS3ObjectPreview == true`), `didUpdateWidget` (`secure_code_view.dart:299-301`) still calls `_renderExtraPane(i)` on hidden split panes.
    2. `_buildDrmSecurityBar` (`lines 2068, 2100`) always displays `_lineOffset + 1` and `_currentFrame!.totalLines` from Pane 0 even when a secondary split pane (`_activePaneIndex > 0`) is active.
    3. Secondary split pane error states (`lines 1662-1676`) render only `Text(pane.errorMessage!)` with no retry button (unlike the primary pane at `lines 1336-1352`).
    4. `BucketExplorerView` (`line 2611`) calls `AppAccessibility.recordTriggerFocus` before opening `SecureCodeView`, but `SecureCodeView` never calls `AppAccessibility.consumeTriggerFocus()` or `AppAccessibility.restoreFocus(...)` when `onBack` is invoked.
  - **Impact:** Unnecessary FFI rasterization during S3 object preview, inaccurate line counter for split panes 2–4, unrecoverable transient errors in secondary panes, and lost keyboard focus when returning from DRM preview to Storage Explorer.
  - **Fix:** Skip `_renderExtraPane` when `_isS3ObjectPreview` is true, read active pane line metrics in `_buildDrmSecurityBar`, add a retry button to `_buildSecondarySplitPaneColumn`, and consume/restore `AppAccessibility.consumeTriggerFocus()` in `SecureCodeView`.

- [ ] **20.6: Shell Bucket Dialog Re-Entrancy, Missing Focus Restoration, `ErrorWidget.builder` Missing `Directionality`, and Loopback Walkthrough Fast-Mode Bug (`lib/src/shells/material_shell.dart:411-627`, `lib/src/shells/cupertino_shell.dart:476-689`, `lib/src/shells/fluent_shell.dart:394-605`, `lib/main.dart:96-137`, `lib/src/utils/live_driver_walkthrough_io.dart:195-210`)**
  - **Root Cause:**
    1. `_showAddBucketDialog` across all 3 shells awaits `widget.session.addBucket(name: candidate)` without an `isSubmitting` guard, allowing double-clicks to call `Navigator.of(ctx).pop()` twice; neither `_showAddBucketDialog` nor `_deleteSelectedBucket` restores keyboard focus to `btn_add_bucket` / `btn_delete_bucket` on close; and `FluentShell`'s `btn_confirm_delete_bucket` (`fluent_shell.dart:532`) lacks destructive red styling.
    2. `ErrorWidget.builder` (`lib/main.dart:96-137`) renders `Material` -> `Icon` & `Text` without an enclosing `Directionality`, throwing `No Directionality widget found` if triggered above the app shell.
    3. `_LoopbackS3Gateway` (`lib/src/utils/live_driver_walkthrough_io.dart:195-210`) unconditionally sets `x-amz-meta-datamap` on every `PUT` response even when neither `x-s3nomi-sync: true` nor `?sync=true` was sent, preventing Fast Mode uploads from starting in the `"spooled"` state during walkthroughs without the external `s3nomi` binary.
  - **Impact:** Double-clicking "Add" in the Add Bucket dialog can double-pop the navigator stack; root build errors crash `ErrorWidget.builder`; and the loopback walkthrough gateway fails to demonstrate `spooled` -> committed datamap transitions.
  - **Fix:** Guard `btn_confirm_add_bucket` with `isSubmitting` and restore focus to the trigger `FocusNode` on dialog close; wrap `ErrorWidget.builder` in `Directionality(textDirection: TextDirection.ltr, ...)`; and only return `x-amz-meta-datamap` on `PUT` in `_LoopbackS3Gateway` when `x-s3nomi-sync: true` or `?sync=true` is present.

- [ ] **20.7: WCAG 2.5.5 Touch Target (< 48×48 dp), Missing Screen-Reader Semantics, Hardcoded Low-Contrast Colors, and Untranslated Strings (`lib/src/views/secure_code_view.dart`, `lib/src/shells/cupertino_shell.dart`, `lib/src/views/explorer/explorer_breadcrumbs.dart`, `lib/src/views/bucket_explorer_view.dart`, `lib/src/views/connection_view.dart`, `lib/src/views/upload_dialog.dart`, `lib/src/views/durability_inspector_view.dart`, `lib/src/views/settings_view.dart`, `lib/src/shells/adaptive_settings_dialog.dart`, `lib/src/models/folder_transfer_models.dart`)**
  - **Root Cause:**
    1. **Touch Targets (< 48×48 dp) & Missing Semantics:**
       - `SecureCodeView` (`secure_code_view.dart:1057-1076, 1114-1127, 1613-1627, 1941-2048`): `btn_drm_zoom_out`, `btn_drm_zoom_reset`, `btn_drm_zoom_in`, `btn_drm_split_add`, `btn_drm_split_remove`, `btn_drm_close_pane_$paneNumber`, and Cupertino/Fluent `btn_drm_back` are 19×19 dp to 44×44 dp and lack `Semantics(button: true, label: ...)` and `Tooltip`.
       - `CupertinoShell` (`cupertino_shell.dart:258, 358, 441, 460`): `open_settings_button`, `_buildSidebarItem`, `btn_add_bucket`, and `btn_delete_bucket` use `Size(44, 44)` instead of `Size(48, 48)`, and `_buildSidebarItem` lacks `Semantics(button: true, selected: isSelected)`.
       - `ExplorerBreadcrumbBar` (`explorer_breadcrumbs.dart:217-261`), `btn_toggle_fast_mode` (`bucket_explorer_view.dart:3320-3420`, where Cupertino sets `minimumSize: Size.zero`), `btn_retry_gateway_sync` & `btn_dismiss_gateway_sync_error` (`bucket_explorer_view.dart:3858-3875`), and `close_settings_button` (`settings_view.dart:161-180`, plus duplicate close button in Fluent `adaptive_settings_dialog.dart:115-128`) lack 48×48 dp minimum constraints.
    2. **WCAG AA/AAA Contrast Failures:**
       - `ConnectionView` (`connection_view.dart:374-393, 491-539, 606-625`): `status_banner` hardcodes `Colors.green.shade900` / `Colors.red.shade900` in Dark Mode (~1.9:1–2.3:1 contrast on `#121212`), `insecure_endpoint_warning` uses `Colors.amber.shade800`/`900` in Dark Mode (~3.1:1), and `passphrase_strength_badge` uses `Colors.orange` / `Colors.lightGreen` / `Colors.green` in Light Mode (~2.1:1–2.8:1) and `Colors.grey.shade700` in Dark Mode (~3.0:1).
       - Cupertino `btn_toggle_fast_mode` (`bucket_explorer_view.dart:3325-3348`) uses `CupertinoColors.systemYellow` text in Light Mode (~1.4:1 contrast).
       - `UploadDialog` (`upload_dialog.dart:504-572, 644`), `DurabilityInspectorView` (`durability_inspector_view.dart:121, 220, 260-270, 328`), `SettingsView` (`settings_view.dart:497, 834, 857, 867, 905, 930, 936`), and the shells' `devnetActiveBadge` (`material_shell.dart:230`, `cupertino_shell.dart:238`, `fluent_shell.dart:151`) use bare `Colors.green`, `Colors.teal`, `Colors.deepOrange`, and `Colors.grey` in Light/Dark modes (~2.2:1–3.5:1 contrast).
    3. **Untranslated Hardcoded English Strings:**
       - `bucket_explorer_view.dart:915, 940, 957, 986, 1160-1162, 1243, 1254, 1321, 1460, 1489, 1555, 1589, 2164-2165, 2219, 2258, 2287-2290, 3669`, `folder_transfer_models.dart:198, 221, 241`, `transfer_folder_tiles.dart:379`, `secure_code_view.dart:541`, `connection_view.dart:519, 530` (Rust `strength.feedback`), and `settings_view.dart:491, 513` (Rust `preset.name`/`description`) render hardcoded English strings when the app locale is Spanish (`es`).
  - **Impact:** Violates project mandates for 48×48 dp touch targets, WCAG AA/AAA contrast ratios across Light and Dark modes, screen-reader button labeling, and complete `en`/`es` localization.
  - **Fix:** Enforce `BoxConstraints(minWidth: 48, minHeight: 48)` and `Semantics(button: true, label: ...)` across all listed controls, replace hardcoded non-adaptive colors with brightness-aware high-contrast shades (`.shade900` in Light Mode, `.shade200`/`.shade300` in Dark Mode), and route all remaining hardcoded strings through `app_en.arb` / `app_es.arb`.

