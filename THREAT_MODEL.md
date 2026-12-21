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
│  └─ Flutter UI Presentation Layer & Zero-Keychain Local Posture│
└──────────────────────────────┬──────────────────────────────┘
                               │ FFI Boundary (RustAutoOpaque)
                               ▼
┌─────────────────────────────────────────────────────────────┐
│ Trust Zone 1: Local / Network Transport Boundary            │
│  └─ Hybrid PQ TLS 1.3 (X25519MLKEM768 / 0x11ec) + WebPKI    │
│     (0 OS roots on *.s3nomi.net by default; Loopback HTTP)  │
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
- **Threat S1:** Attacker impersonates the S3nomi gateway, downgrades transport to cleartext HTTP or classical-only TLS key exchange (Harvest-Now-Decrypt-Later / OS enterprise-CA MITM), or redirects S3 requests to internal/metadata hosts.
  - **Mitigation:** `ensure_endpoint_secure_transport()` enforces `https://` for all non-loopback endpoints before any socket, SigV4 header, or Argon2id derivation runs; native HTTPS transport upgrades to `X25519MLKEM768` (`0x11ec`) hybrid post-quantum TLS 1.3 (`rustls` with `aws-lc-rs` `prefer-post-quantum`), strictly pinning **both** `s3nomi.net`/`*.s3nomi.net` and `s3nomi.link`/`*.s3nomi.link` to TLS 1.3 + `X25519MLKEM768` + `webpki-roots` (`0` OS enterprise roots by default, rejecting classical/CA downgrades with `TlsPostQuantumDowngraded`, while explicit opt-in `allow_enterprise_os_roots` displays *"TLS Inspection Active — Post-Quantum Transport Not End-to-End"*); `reqwest::redirect::Policy::none()` and WASM `validate_xhr_response_url()` block all HTTP `3xx` redirects; `resolve_and_verify_gateway_tenant()` + CSPRNG-salted `.s3nomi-vault-canary.v3` (`tenant_tag` + `key_tag`) + `.s3nomi-vault-epoch.v3` monotonic vector clock detect gateway tenant mismatches and snapshot rollbacks.
  - **DREAD Score:** 3.4 (Low).
- **Threat S2 (Dual-Origin Web Trust Boundary & `s3nomi.link` eTLD+1 Isolation):** Browser users loading `https://app.s3nomi.net` (Web Vault) or `https://s3nomi.link` (isolated share-drop origin) receive dynamic HTML/JS/WASM assets (`web/pkg/`, `web/pkg-oob/`, `web/share.html`, `web/share.js`) at load time, unlike native `s3nomi_app` / `s3nomi-cli` binaries verified locally on disk.
  - **Mitigation & Residual Scope:** Serving public `/s/<share_id>` drop links strictly from the separate `https://s3nomi.link` eTLD+1 (`404` on `/index.html`; `app.s3nomi.net` returns `404` on `/s/*`, `/share.{html,js}`, and `/_s3nomi/shares/*`) isolates abuse/reputation blast radius from the authenticated Web Vault. Default dual-origin `s3nomi-cli audit-web` verifies **both** origins against the 2-of-2 `Ed25519 + ML-DSA-65` signed `release-manifest.v1.json` + Autonomi `Pointer` witness.
  - **DREAD Score:** 4.2 (Accepted Web-Origin Trust Boundary / Out-of-Band Audit Mitigation).
- **Threat S3 (`SLOT4-SAS4-PIN4` `X-Wing` Pairing Relay MITM):** Compromised pairing relay or active attacker substitutes `app_x25519_pk` or strips `app_mlkem768_ek` during `12`-character `K7M4-9R2W-T8X3` device pairing or `S3G\x01` Family Guardian phone-call rescue.
  - **Mitigation:** `rust/src/claim_pairing/relay.rs` binds both classical and PQ keys into `"s3nomi-pair-sas-v3"` (`SAS4`) and wraps the `<= 1 MiB` payload inside `"s3nomi-pair-xwing-seal-v3"` `ChaCha20-Poly1305` (`aad = b"S3P\x03:" || ...`) over `/api/pair/{init,lookup,seal,consume}` (`120s` TTL).
  - **DREAD Score:** 1.5 (Mitigated).

### 2. Tampering
- **Threat T1:** Attacker modifies, reorders, truncates, or attempts a raw-ciphertext downgrade on stored ciphertext chunks in transit (on Autonomi P2P or gateway fallback), or mutates envelope header metadata.
  - **Mitigation:** All default Out-of-Band Autonomi P2P reads (`rust/src/oob_read/`, `web/pkg-oob/` + `WebOobStreamProcessorCore`) and HTTP `Range` fallbacks (`StreamingDownloadCore` with `If-Match: "<etag>"`) enforce strict `S3N\x03` v3 STREAM framing: non-empty payloads lacking `b"S3N\x03"` fail closed with `NonV3BespokeCiphertext` (never silently writing unauthenticated raw bytes as plaintext unless the user explicitly selects **Download Raw Ciphertext** / confirms **Force Download Raw Ciphertext**, which verifies any single-part 64-hex BLAKE3 `ETag` before committing `.part` files), and HTTP gateway fallback is restricted exclusively to uncommitted `"spooled"` writes or `OutOfBandUdpBlocked` network environments (never silently masking P2P AEAD tampering). Every `8 MiB` segment is authenticated with a 128-bit Poly1305 MAC tag bound to the 37-byte AAD `header_32B || chunk_index_BE_4B || [is_final]`. Any header bit flip, chunk swap, truncation before `is_final == 1`, or trailing data aborts immediately before committing `.part` files.
  - **DREAD Score:** 1.8 (Mitigated / Very Low).
- **Threat T2:** Path traversal, symlink/NTFS-junction race, Unicode NFC/NFD or case-folding sibling clobbering, or shared-PC staging tampering (`../../etc/passwd`, `Report.pdf` vs `report.pdf`).
  - **Mitigation:** `download_object_to_path()` resolves trusted-UID system/ostree/Android mount-point ancestor symlinks safely via `normalize_platform_system_root_path` (`uid == 0` / Android `1000`, non-world-writable, up to `4` hops), walks every remaining component via `symlink_metadata`, opens sibling `.s3nomi.part` files with `create_new` (`0600` + `O_NOFOLLOW` on Unix; Protected Owner-Only NTFS DACLs `SE_DACL_PROTECTED` granting current token User SID + `NT AUTHORITY\SYSTEM` + `BUILTIN\Administrators`, `FILE_ATTRIBUTE_NOT_CONTENT_INDEXED`, exclusive `share_mode(0)`, `FILE_FLAG_OPEN_REPARSE_POINT`, `FILE_ATTRIBUTE_REPARSE_POINT == 0`, and handle-based 128-bit `FileIdInfo` TOCTOU verification on Windows, plus `NonPersistentAclVolume` warnings on `FAT32`/`exFAT` exports), calls `sync_all()`, sweeps orphaned mobile `.s3nomi.part*` files (`24h` `sweep_stale_part_files`) and iOS `s3nomi_export/` staging files (zero-scrub), and commits via `std::fs::hard_link` (with `RENAME_NOREPLACE` / `RENAME_EXCL` / `O_CREAT|O_EXCL|O_NOFOLLOW` cross-filesystem fallbacks) when `overwrite == false` or atomic `rename` when `overwrite == true`. Multi-file batches (`FolderDownloadCoordinator` across POSIX, Android SAF, and Web, plus `s3nomi-cli sync` with `<longPathAware>true</longPathAware>` manifest) pre-check target relative paths under Unicode NFC + locale-independent Unicode case-folding (`PathCollisionGuard`, `collision_guard.rs`) on case-insensitive destinations (`Windows`, `macOS`, `iOS`, `Android`, `Web`, and probed case-insensitive mounts) and fail closed before clobbering sibling files.
  - **DREAD Score:** 1.4 (Mitigated).
- **Threat T3:** Untrusted Windows DLL sideloading (`rust_lib_s3nomi_app.dll`), TOCTOU swap between signature verification and `LoadLibraryExW`, or running-`.exe` self-update `ERROR_SHARING_VIOLATION` / stale binary hijack.
  - **Mitigation:** `windows/runner/main.cpp` enforces `SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32 | LOAD_LIBRARY_SEARCH_APPLICATION_DIR)` (replacing `MicrosoftSignedOnly`) and holds a write-locked (`FILE_SHARE_READ`) `CreateFileW` handle across `s3nomi_verify_detached_lib_handle` (`Ed25519 + ML-DSA-65` `rust_lib_s3nomi_app.dll.sig`) and `LoadLibraryExW`. Self-updates on Windows (`rust/src/updater/extract.rs`) rename live running binaries in-place to `<filename>.s3nomi-old.<pid>` (`MoveFileExW`), move the signature-verified binary into place, and sweep dead-PID leftovers on startup.
  - **DREAD Score:** 1.5 (Mitigated).

### 3. Repudiation
- **Threat R1:** Gateway operator falsely denies receiving or storing an object.
  - **Mitigation:** Decentralized coordinate headers (`x-amz-meta-datamap`, `x-amz-meta-batch-offset`, `x-amz-meta-file-length`) and `/_s3nomi/manifest/{bucket}?versions=true` provide Autonomi transaction references verifying chunk publication.
  - **DREAD Score:** 3.0 (Low).

### 4. Information Disclosure
- **Threat I1:** Plaintext object payload leak to gateway or P2P storage nodes.
  - **Mitigation:** Server-identical Shannon entropy & structural MIME inspection (`s3nomi_inspection`, $H \ge 7.9$ for $\ge 8\text{ KiB}$) and mandatory v3 ChaCha20-Poly1305 STREAM AEAD ensure object payload contents are always encrypted on the client before transmission.
  - **DREAD Score:** 1.8 (Mitigated).
- **Threat I2:** Sensitive credentials (secret key, passphrase, derived vault key, BIP-39 phrase, `S3G\x01` Guardian shard) exposed in logs, browser storage, swap/pagefile dumps, USB Finder file sharing, iCloud/Time Machine backups, or mobile app-switcher screenshots.
  - **Mitigation:** Sensitive fields in `ConnectionConfig` and `LocalServerInfo` are redacted (`***REDACTED***`) in `Debug`; keys and buffers implement `zeroize::Zeroize` + explicit `lock_vault()` / `forget_credentials()`; `MlockedSecret32` (`rust/src/crypto_v3/mlock_secret.rs`) locks 256-bit key pages via `mmap`+`mlock`+`MADV_DONTDUMP` on Unix and `VirtualAlloc`+`VirtualLock` (volatile wipe before `VirtualUnlock`/`VirtualFree`) on Windows; Web `localStorage` never stores secrets (zero OS Keychain escrow across all platforms; local persistence uses only explicit `ColdKit`, Argon2id-sealed `0600` `.s3nomi-profile.v3`, or `EphemeralAmnesic` postures); `ios/Runner/Info.plist` sets `UIFileSharingEnabled = false` and `LSSupportsOpeningDocumentsInPlace = false` with private files kept under `Library/Application Support/s3nomi/` (`NSFileProtectionComplete` + `NSURLIsExcludedFromBackupKey = true` + `com.apple.metadata:com_apple_backup_excludeItem`); and `SecretScreenProtection` engages `FLAG_SECURE` (Android), resign-active `UIBlurEffect` (iOS), and `NSWindow.SharingType.none` (macOS) whenever BIP-39 phrases, pairing codes, kits, or `S3G\x01` Guardian QR/cards are displayed.
  - **DREAD Score:** 1.9 (Low).
- **Threat I3:** Cross-tenant dictionary precomputation, two-time pad key/nonce reuse, and quantum offline passphrase search (Grover's $\mathcal{O}(2^{H/2})$ algorithm).
  - **Mitigation:** Vault master keys are stretched via Argon2id v0x13 (`m = 64 MiB, t = 3, p = 1` across Native and WASM) salted with a domain-separated per-tenant salt (`blake3::derive_key("s3nomi-v3-argon2id-tenant-salt", tenant_id.trim())[..16]`; blank tenants rejected), defeating global rainbow tables. Each object generates a fresh 16B CSPRNG salt (`b"s3nomi-v3-envelope-subkey:"` keyed BLAKE3 PRF) and 8B CSPRNG STREAM base nonce combined with `(chunk_index << 1) | is_final`. Unstructured 256-bit symmetric cryptography (`S3N\x03` / `S3S\x01` / `S3G\x01` `ChaCha20-Poly1305` + `BLAKE3-256` + `self_encryption`) retains $\ge 128$-bit post-quantum confidentiality whenever the vault key carries $\ge 256$ bits of uniform source entropy (`generate_quantum_safe_passphrase` 52-char grouped Base32 CSPRNG generator + live non-blocking `estimate_passphrase_pq_bits` Grover guardrail).
  - **DREAD Score:** 1.3 (Mitigated with $\ge 256$-bit source entropy).
- **Threat I4:** Cleartext S3 metadata disclosure (`bucket`, `key`/filename, `tenant_id`, upload timestamps, and exact framed wire sizes `plaintext_len + 48`) to the S3nomi gateway operator.
  - **Mitigation & Residual Scope:** Standard S3 REST routing requires cleartext bucket names, object keys/paths, `tenant_id`, and content lengths over the HTTPS channel to Trust Zone 2 (`S3nomi Gateway`). `ConnectionView`, `UploadDialog`, and legal/security docs explicitly warn users never to place sensitive PII, ePHI, or confidential identifiers in bucket names, folder prefixes, or filenames, and to use opaque identifiers when metadata confidentiality is required.
  - **DREAD Score:** 4.6 (Accepted Protocol Boundary / User-Guided Mitigation).
- **Threat I5:** Sealed Share-Capsule (`S3S\x01`) Neighbor-Batch Leakage, Tenant Attribution, Capsule Rebasing, or P2P IP Exposure (`rust/src/share_links/`, `lib/src/views/explorer/explorer_dialogs.dart`, `lib/src/views/connection/open_shared_link_card.dart`).
  - **Mitigation:** Fast `__batch__` pooling remains default; link sharing requires an explicit upload-time **Allow Link Sharing (Standalone Sync Commit)** opt-in (`x-s3nomi-sync: true`, `x-s3nomi-standalone: true`). Deterministic `16`-slot capability derivation (`s3nomi-v3-share-capability-root-v2` / `s3nomi-v3-raw-share-capability-root-v2`, `s3nomi-v3-share-revoke-verifier-v2`) ensures `POST /_s3nomi/shares` sends **zero `bucket`, zero `key`, and zero raw `revoke_token`**, `POST /_s3nomi/shares/status` probes capability state with zero server-side tenant index, `DELETE /_s3nomi/shares/{share_id}` authenticates strictly via `X-S3nomi-Share-Revoke-Token`, and client-side overwrites/deletes cascade-revoke superseded slots. `S3S\x01` binds `aad = b"S3S\x01:" || share_id` against capsule rebasing and `s3nomi-v3-share-child-datamap-b3-v1:` against Child-`DataMap` substitution (`> 12 MiB` shares); default share links use isolated `https://s3nomi.link/s/<share_id>#<capsule_key>` (with non-burning `HEAD` preflight, `HTTP 451` DMCA takedown surfacing, and optional offline hybrid-PQ `sealed_issuer_box` abuse escrow). Native **Open Shared Link (Zero-Browser P2P)** streams strictly via native `oob_read` QUIC with zero gateway fallback and displays a WCAG AAA **P2P IP OpSec** banner recommending VPN/Tor whenever transport IP anonymity is required.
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

## 3. Residual Risks, Post-Quantum Boundaries & Operational Recommendations

1. **Cleartext S3 Metadata Hygiene:** Because S3 bucket names, object keys/folder paths, `tenant_id`, timestamps, and exact framed sizes (`plaintext_len + 48` for single-chunk objects) are visible to the S3nomi gateway in cleartext, never place patient names, ePHI, SSNs, or secret project codenames inside filenames or bucket names.
2. **Remote TLS Certificate Hygiene & Enterprise Inspection:** All non-loopback gateways are enforced over `https://`; native clients negotiate `X25519MLKEM768` (`0x11ec`) hybrid post-quantum TLS 1.3 and pin both `s3nomi.net`/`*.s3nomi.net` and `s3nomi.link`/`*.s3nomi.link` strictly to `webpki-roots` (`0` OS enterprise roots by default). Opting into `allow_enterprise_os_roots` disables `0x11ec` pinning and triggers a persistent warning (*"TLS Inspection Active — Post-Quantum Transport Not End-to-End"*). Loopback endpoints bypass proxies unconditionally, while operators should deploy valid CA-signed TLS certificates (and hardened CORS headers from `deploy/nginx/s3nomi.conf` or `deploy/caddy/Caddyfile` for Web clients).
3. **Passphrase Entropy (Classical Argon2id vs. Grover Post-Quantum Margin) & Backup:** Classical offline brute-force resistance against captured `.s3nomi-vault-canary.v3` / `S3N\x03` envelopes relies on Argon2id (`64 MiB, t = 3, p = 1`) plus passphrase entropy (`~50–72+` classical bits for shorter mixed passphrases); however, under Grover's quadratic quantum search ($\mathcal{O}(2^{H/2})$), achieving an unconditional **$\ge 128$-bit post-quantum security margin** requires **$\ge 256$ bits of uniform classical source entropy**. Use the 1-click **`Generate 256-Bit Quantum-Safe Passphrase`** generator (`generate_quantum_safe_passphrase` in `rust/src/crypto_v3/entropy.rs`) or an equivalent $\ge 256$-bit secret, monitor the non-blocking Grover margin badge (`estimate_passphrase_pq_bits`), and back passphrases up securely offline.
4. **Three External Post-Quantum Protocol Boundaries:**
   - **WebPKI ACME X.509 CA Leaf/Chain Signatures:** Public WebPKI X.509 certificate chains still use classical ECDSA/RSA signatures today; Harvest-Now-Decrypt-Later (HNDL) confidentiality against passive recording is mitigated by ephemeral `X25519MLKEM768` TLS 1.3 key agreement plus client-side `S3N\x03` zero-knowledge AEAD, while active leaf-certificate spoofing requires breaking classical ECDSA/RSA online during a live session.
   - **Gateway Arbitrum L2 Settlement Wallet (`secp256k1`):** Used solely by the gateway for Arbitrum L2 gas and ANT chunk-payment settlement; it never touches, wraps, or accesses client payload keys.
   - **BYO-CSE External Pre-Encrypted Cipher Choice (`RawCiphertext`):** When uploading externally pre-encrypted objects via CLI/BYO-CSE (`RawCiphertext`), post-quantum resistance of the inner ciphertext depends on the user's chosen external cipher and key size (`s3nomi_app` verifies `H >= 7.9` / `ETag` integrity, not external cipher margins).
5. **Dual-Origin Web Trust Boundary vs. Native Binaries:** Native `s3nomi_app` and `s3nomi-cli` execute locally verified binaries (`-DS3NOMI_OFFICIAL_SIGNED_RELEASE=ON`), whereas browser access via `https://app.s3nomi.net` and `https://s3nomi.link` trusts web-origin assets delivered at load time unless independently verified out-of-band against the 2-of-2 `Ed25519 + ML-DSA-65` signed `release-manifest.v1.json` / Autonomi `Pointer` witness via default dual-origin `s3nomi-cli audit-web`.
6. **Zero OS Keychain Escrow & P2P/VPN/Tor OpSec:** `s3nomi_app` stores zero secrets in OS Keychains (3 explicit postures: `ColdKit`, `0600` `.s3nomi-profile.v3` with `COMPILED_SECURITY_EPOCH`, and `EphemeralAmnesic`). Direct Autonomi P2P reads, `Verify-on-Commit` probes, and `s3nomi.link` share opens expose transport IP addresses to queried swarm nodes unless routed over a VPN, proxy, or Tor (or opt-in **Privacy Proxy Read** for authenticated vault downloads).
