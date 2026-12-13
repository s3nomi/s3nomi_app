# Threat Model & Vulnerability Analysis (STRIDE / DREAD)

**System:** S3nomi Client Application (`s3nomi_app`)  
**Methodology:** STRIDE (Spoofing, Tampering, Repudiation, Information Disclosure, Denial of Service, Elevation of Privilege) & DREAD Risk Scoring  
**Date:** November 2026  

---

## 1. System Decomposition & Trust Boundaries

```
┌─────────────────────────────────────────────────────────────┐
│ Trust Zone 0: User Local Environment (Highest Trust)        │
│  ├─ User Master Passphrase & Derived 256-Bit Vault Key      │
│  ├─ Rust Domain Engine (Native Heap / 256 MiB WASM Memory)  │
│  └─ Flutter UI Presentation Layer & Opt-In OS Keychain      │
└──────────────────────────────┬──────────────────────────────┘
                               │ FFI Boundary (RustAutoOpaque)
                               ▼
┌─────────────────────────────────────────────────────────────┐
│ Trust Zone 1: Local / Network Transport Boundary            │
│  └─ HTTPS (or Loopback HTTP) AWS SigV4 Channel (No 3xx)     │
└──────────────────────────────┬──────────────────────────────┘
                               │ Network Boundary
                               ▼
┌─────────────────────────────────────────────────────────────┐
│ Trust Zone 2: S3nomi Gateway (Untrusted Payload Host)       │
│  ├─ Ciphertext Ingestion, Spooling Cache & Quota Enforcer   │
│  └─ Cleartext S3 Catalog (tenant_id, bucket, key, size, ts) │
└──────────────────────────────┬──────────────────────────────┘
                               │ P2P Libp2p Boundary
                               ▼
┌─────────────────────────────────────────────────────────────┐
│ Trust Zone 3: Autonomi P2P Swarm (Decentralized Public Mesh)│
│  └─ Content-Addressed Encrypted Chunk Blocks (XOR Mesh)     │
└─────────────────────────────────────────────────────────────┘
```

---

## 2. STRIDE Threat Analysis

### 1. Spoofing
- **Threat S1:** Attacker impersonates the S3nomi gateway, downgrades transport to cleartext HTTP, or redirects S3 requests to internal/metadata hosts.
  - **Mitigation:** `ensure_endpoint_secure_transport()` enforces `https://` for all non-loopback endpoints before any socket, SigV4 header, or Argon2id derivation runs; `reqwest::redirect::Policy::none()` and WASM `validate_xhr_response_url()` block all HTTP `3xx` redirects; `resolve_and_verify_gateway_tenant()` + CSPRNG-salted `.s3nomi-vault-canary.v3` (`tenant_tag` + `key_tag`) detect gateway tenant mismatches.
  - **DREAD Score:** 3.4 (Low).

### 2. Tampering
- **Threat T1:** Attacker modifies, reorders, truncates, or attempts a raw-ciphertext downgrade on stored ciphertext chunks in transit (on Autonomi P2P or gateway fallback), or mutates envelope header metadata.
  - **Mitigation:** All default Out-of-Band Autonomi P2P reads (`rust/src/oob_read/`, `web/pkg-oob/` + `WebOobStreamProcessorCore`) and HTTP `Range` fallbacks (`StreamingDownloadCore` with `If-Match: "<etag>"`) enforce strict `S3N\x03` v3 STREAM framing: non-empty payloads lacking `b"S3N\x03"` fail closed with `NonV3BespokeCiphertext` (never silently writing unauthenticated raw bytes as plaintext unless the user explicitly selects **Download Raw Ciphertext** / confirms **Force Download Raw Ciphertext**, which verifies any single-part 64-hex BLAKE3 `ETag` before committing `.part` files), and HTTP gateway fallback is restricted exclusively to uncommitted `"spooled"` writes or `OutOfBandUdpBlocked` network environments (never silently masking P2P AEAD tampering). Every `8 MiB` segment is authenticated with a 128-bit Poly1305 MAC tag bound to the 37-byte AAD `header_32B || chunk_index_BE_4B || [is_final]`. Any header bit flip, chunk swap, truncation before `is_final == 1`, or trailing data aborts immediately before committing `.part` files.
  - **DREAD Score:** 1.8 (Mitigated / Very Low).
- **Threat T2:** Path traversal, symlink race, or concurrent file clobbering in file downloads (`../../etc/passwd`).
  - **Mitigation:** `download_object_to_path()` resolves trusted-UID system/ostree/Android mount-point ancestor symlinks safely via `normalize_platform_system_root_path` (`uid == 0` / Android `1000`, non-world-writable, up to `4` hops), walks every remaining component via `symlink_metadata`, opens sibling `.s3nomi.part` files with `0600` + `create_new` + `O_NOFOLLOW`, calls `sync_all()`, sweeps orphaned mobile `.s3nomi.part*` files (`24h` `sweep_stale_part_files`) and iOS `s3nomi_export/` staging files (zero-scrub), and commits via `std::fs::hard_link` (with `RENAME_NOREPLACE` / `RENAME_EXCL` / `O_CREAT|O_EXCL|O_NOFOLLOW` cross-filesystem fallbacks) when `overwrite == false` or atomic `rename` when `overwrite == true`.
  - **DREAD Score:** 1.4 (Mitigated).

### 3. Repudiation
- **Threat R1:** Gateway operator falsely denies receiving or storing an object.
  - **Mitigation:** Decentralized coordinate headers (`x-amz-meta-datamap`, `x-amz-meta-batch-offset`, `x-amz-meta-file-length`) and `/_s3nomi/manifest/{bucket}?versions=true` provide Autonomi transaction references verifying chunk publication.
  - **DREAD Score:** 3.0 (Low).

### 4. Information Disclosure
- **Threat I1:** Plaintext object payload leak to gateway or P2P storage nodes.
  - **Mitigation:** Server-identical Shannon entropy & structural MIME inspection (`s3nomi_inspection`, $H \ge 7.9$ for $\ge 8\text{ KiB}$) and mandatory v3 ChaCha20-Poly1305 STREAM AEAD ensure object payload contents are always encrypted on the client before transmission.
  - **DREAD Score:** 1.8 (Mitigated).
- **Threat I2:** Sensitive credentials (secret key, passphrase, derived vault key) exposed in logs, browser storage, or memory dumps.
  - **Mitigation:** Sensitive fields in `ConnectionConfig` and `LocalServerInfo` are redacted (`***REDACTED***`) in `Debug`; keys and buffers implement `zeroize::Zeroize` + explicit `lock_vault()` / `forget_credentials()`; Web `localStorage` never stores secrets (native OS Keychain persistence is strictly opt-in and never stores the cleartext passphrase).
  - **DREAD Score:** 2.2 (Low).
- **Threat I3:** Cross-tenant dictionary precomputation and two-time pad key/nonce reuse attacks.
  - **Mitigation:** Vault master keys are stretched via Argon2id v0x13 (`m = 64 MiB, t = 3, p = 1` across Native and WASM) salted with a domain-separated per-tenant salt (`blake3::derive_key("s3nomi-v3-argon2id-tenant-salt", tenant_id.trim())[..16]`; blank tenants rejected), defeating global rainbow tables. Each object generates a fresh 16B CSPRNG salt (`b"s3nomi-v3-envelope-subkey:"` keyed BLAKE3 PRF) and 8B CSPRNG STREAM base nonce combined with `(chunk_index << 1) | is_final`.
  - **DREAD Score:** 1.3 (Mitigated).
- **Threat I4:** Cleartext S3 metadata disclosure (`bucket`, `key`/filename, `tenant_id`, upload timestamps, and exact framed wire sizes `plaintext_len + 48`) to the S3nomi gateway operator.
  - **Mitigation & Residual Scope:** Standard S3 REST routing requires cleartext bucket names, object keys/paths, `tenant_id`, and content lengths over the HTTPS channel to Trust Zone 2 (`S3nomi Gateway`). `ConnectionView`, `UploadDialog`, and legal/security docs explicitly warn users never to place sensitive PII, ePHI, or confidential identifiers in bucket names, folder prefixes, or filenames, and to use opaque identifiers when metadata confidentiality is required.
  - **DREAD Score:** 4.6 (Accepted Protocol Boundary / User-Guided Mitigation).
- **Threat I5:** Sealed Share-Capsule (`S3S\x01`) Neighbor-Batch Leakage, Gateway Capsule Snooping, or P2P IP Exposure (`rust/src/share_links/`, `lib/src/views/explorer/explorer_dialogs.dart`, `lib/src/views/connection/open_shared_link_card.dart`).
  - **Mitigation:** Fast `__batch__` pooling remains default; link sharing requires an explicit upload-time **Allow Link Sharing (Standalone Sync Commit)** opt-in (`x-s3nomi-sync: true`, `x-s3nomi-standalone: true`), and the UI exposes `Share Link` strictly on post-commit standalone (`batch_offset == 0`) objects in authenticated non-recovery sessions so a shared `DataMap` never addresses a multi-object `__batch__` container. The `S3S\x01` payload (`V3Subkey` `32B` per-object subkey or `RawCiphertext` BLAKE3 `ETag`, optional sanitized `display_filename`, and `autonomi://` `DataMap`) is sealed with ChaCha20-Poly1305 under `blake3::derive_key("s3nomi-v3-share-capsule-key-v1", &capsule_key)` with self-attesting `aad = b"S3S\x01:" || share_id`, where the 256-bit `capsule_key` travels exclusively in the URL `#fragment` (never sent to the gateway, redacted in `fmt::Debug`, never presigned via S3 `GetObject`). Native **Open Shared Link (Zero-Browser P2P)** validates endpoints (`ensure_endpoint_secure_transport`), unseals capsules once into `ZeroizeOnDrop` memory, streams strictly via native `oob_read` QUIC with zero gateway fallback, surfaces `AdminDisabled` (`HTTP 451`), and prominently warns users via a WCAG AAA **P2P IP OpSec** banner that IP-layer packets remain visible to P2P swarm peers without VPN/Tor.
  - **DREAD Score:** 1.7 (Mitigated).

### 5. Denial of Service (DoS)
- **Threat D1:** Malicious input or concurrent large transfers allocate excessive heap memory leading to OOM crash.
  - **Mitigation:** File uploads (`<= ~80 GiB` / `10,000` parts) and downloads stream in bounded `8 MiB` (`1 << 23`) v3 AEAD frames via S3 Multipart Upload (`AbortMultipartUpload` RAII guard on failure/cancel) and HTTP `Range` / streaming `GET` readers (`FileSystemWritableFileStream` on Chromium or `1 GiB`-capped multi-part `Blob` fallback on Safari/Firefox); in-memory studio `S3nomiPayload` buffers cap at `64 MiB` (`MAX_PAYLOAD_BUFFER_BYTES`), and shared WebAssembly linear memory caps at `256 MiB` (`4096` pages).
  - **DREAD Score:** 2.0 (Low).
- **Threat D2:** Network timeout, unreachable gateway, or gateway outage freezes UI thread or blocks sovereign data recovery.
  - **Mitigation:** Bounded network timeouts (`5s` connect, `30s` control plane, `5s` metrics, `120s` per-chunk P2P idle timeout, and `300s+` size-scaled transfer timeouts with `20ms` cancellable sleep slices); off-UI-thread Argon2id warm-up (`warm_vault_key()`) and background worker pools keep UI rendering responsive. When the S3 gateway is completely unreachable, users can mount a previously exported `.s3nomi-manifest.v3` (zero-knowledge `S3N\x03` encrypted) or `.ndjson` coordinate archive in **Read-Only Out-of-Band Autonomi Recovery** mode (`OfflineOobRecoveryCard`) and stream objects directly from Autonomi P2P peers (with SSRF-validated optional custom QUIC / certificate-pinned WebRTC Direct bootstrap overrides).
  - **DREAD Score:** 1.8 (Low).

### 6. Elevation of Privilege
- **Threat E1:** Buffer overflow across Dart/Rust FFI boundary.
  - **Mitigation:** Rust memory safety prevents buffer overflows; `flutter_rust_bridge` auto-generates type-safe marshalling with `RustAutoOpaque` heap-pinned pointers.
  - **DREAD Score:** 1.2 (Mitigated).

---

## 3. Residual Risks & Operational Recommendations

1. **Cleartext S3 Metadata Hygiene:** Because S3 bucket names, object keys/folder paths, `tenant_id`, timestamps, and exact framed sizes (`plaintext_len + 48` for single-chunk objects) are visible to the S3nomi gateway in cleartext, never place patient names, ePHI, SSNs, or secret project codenames inside filenames or bucket names.
2. **Remote TLS Certificate Hygiene:** All non-loopback gateways are enforced over `https://`; native clients trust host OS enterprise CA roots (`rustls-tls-native-roots`) alongside bundled WebPKI roots (`rustls-tls-webpki-roots`) and bypass proxies unconditionally on loopback endpoints, while operators should deploy valid CA-signed TLS certificates (and hardened CORS headers from `deploy/nginx/s3nomi.conf` or `deploy/caddy/Caddyfile` for Web clients).
3. **Passphrase Entropy & Backup:** Select unique passphrases with $\ge 12$ characters mixing character classes (rated `Good` or `Strong` by `evaluate_passphrase_strength`) and back them up securely offline.
