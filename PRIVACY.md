# Privacy Policy & Data Sovereignty Statement

**Product:** S3nomi Client Application (`s3nomi_app`)  
**Effective Date:** November 2026  

---

## 1. Zero-Telemetry Guarantee & Local Device Persistence Scope

`s3nomi_app` is built from first principles to preserve user sovereignty:

1. **No Analytics or Telemetry:** The application contains **zero analytics SDKs, advertising trackers, device fingerprinting, or third-party diagnostic beacons**.
2. **No Developer Data Collection:** The `s3nomi_app` developers do not operate a central telemetry backend and do not collect, log, store, sell, or share your personal data, IP addresses, credentials, vault contents, or S3 metadata.
3. **Local-Only Execution & Transparent Local Storage (`AppPersistenceService` in [`lib/src/utils/app_persistence.dart`](lib/src/utils/app_persistence.dart)):**
   - **Non-Sensitive Preferences:** To preserve workspace state across restarts, `s3nomi_app` stores validated non-sensitive profile and appearance settings (`s3nomi.pref.{endpoint,tenant,bucket,design_system,theme_mode,color_preset,screen_layout,language,fast_mode,custom_oob_bootstrap_seeds}`, plus native boolean opt-in toggle flags `remember_credentials` and `remember_vault_key`) locally on your device via platform `SharedPreferences` (`NSUserDefaults` on macOS/iOS declared under `CA92.1`, `SharedPreferences` on Android, local config files on Linux/Windows, and `window.localStorage` on Web).
   - **Opt-In Native OS Keychain Storage:** S3 Access/Secret keys and an optional `(endpoint, tenant)`-bound 256-bit derived vault key (**never** your cleartext passphrase) are persisted **only if you explicitly enable the Remember toggles** on supported native OS keychains (Apple `Security.framework` Keychain on macOS/iOS, hardware-backed `AndroidKeyStore` AES-256-GCM on Android, `libsecret` Secret Service on Linux hydrated post-first-frame with a `4s` `GCancellable` D-Bus timeout so locked/stalled keyrings never block startup, and Win32 `Credential Locker` on Windows). Secrets are **never** written to browser `localStorage` on Web, iOS temporary `s3nomi_export/` staging directories are zero-scrubbed on startup and cleanup, and secrets can be wiped immediately at any time via **Lock Vault** or **Forget Credentials**.
   - **In-Memory Redacted Crash Diagnostics:** Unhandled framework and asynchronous runtime errors are scrubbed of credentials, passphrases, `Bearer`/SigV4 tokens, URL userinfo, and 256-bit hex keys in Rust (`redact_diagnostic_text`) and retained solely in a bounded in-memory ring buffer (`<= 100` events, **Settings -> Local Diagnostics**) so you can optionally copy a sanitized bug report to your clipboard. Diagnostic logs are never written to disk or transmitted over the network.

---

## 2. Zero-Knowledge Payload Cryptography & Cleartext S3 Metadata Scope

### Client-Side Payload Encryption (v3 STREAM AEAD)
Before any object payload leaves your device for an S3nomi gateway or the Autonomi network:
- **Two-Stage Per-Tenant Key Derivation:** Your passphrase is stretched locally into a 256-bit master key using **Argon2id v0x13** (`m = 65,536 KiB` / `64 MiB`, `t = 3`, `p = 1` identically on Native and Web/WASM) salted with a deterministic domain-separated 16-byte per-tenant salt (`blake3::derive_key("s3nomi-v3-argon2id-tenant-salt", tenant_id.trim())[..16]`). Each object derives a unique 256-bit subkey via keyed **BLAKE3** PRF (`b"s3nomi-v3-envelope-subkey:" || 0x01 || chunk_shift || salt_16B`).
- **Authenticated v3 `S3N\x03` STREAM Encryption & 256-Bit PQ Margin:** Object contents are encrypted in bounded `8 MiB` segments using IETF **ChaCha20-Poly1305** (`S3N\x03`, `S3S\x01` share capsules, gateway `S3G\x01` seals, `BLAKE3-256`, and `self_encryption`) with a 32-byte `EnvelopeHeaderV3` (`b"S3N\x03"`) and per-chunk anti-truncation AAD (`header_32B || chunk_index_BE_4B || [is_final]`). These unstructured 256-bit symmetric primitives retain $\ge 128$-bit post-quantum security against Grover's search when paired with a $\ge 256$-bit CSPRNG passphrase (`generate_quantum_safe_passphrase`); shorter manual passphrases are advised non-blockingly via a live Grover margin indicator (`estimate_passphrase_pq_bits`).
- **Pre-Flight Inspection:** Server-identical Shannon entropy ($H \ge 7.9$ bits/byte for payloads $\ge 8\text{ KiB}$) and MIME magic-byte inspection (`s3nomi_inspection`) prevent accidental plaintext payload uploads.

### Cleartext S3 Metadata Scope (Important Privacy Boundary)
While **object payload contents** are zero-knowledge encrypted on your device, standard S3 protocol headers and catalog fields transmitted to your configured S3nomi gateway are **not encrypted**:
- **Visible to Your Configured S3nomi Gateway:** Your IP address (at transport level), `tenant_id`, AWS Access Key ID, **S3 bucket names**, **full object keys and virtual folder paths (filenames)**, upload/modification timestamps, exact framed ciphertext byte lengths (`plaintext_len + 48` for single-chunk $\le 8\text{ MiB}$ objects), and Autonomi DataMap coordinates (`x-amz-meta-datamap`, `x-amz-meta-batch-offset`, `x-amz-meta-file-length`).
- **Visible on the Public Autonomi P2P Swarm:** Only content-addressed encrypted chunk ciphertexts; S3 bucket names, S3 object keys, and `tenant_id` are held in the S3nomi gateway catalog unless embedded inside an unencrypted filename by the user.
- **User Guidance:** **Do not include personal data, patient names, ePHI, or confidential identifiers inside S3 bucket names, folder paths, or filenames.**

### GDPR & CCPA Technical Alignment
- **GDPR Article 5(1)(f) (Integrity and Confidentiality):** Object payload contents are protected via authenticated ChaCha20-Poly1305 v3 AEAD and TLS (`https://`) transport for remote gateways. Operators must avoid placing personal data in cleartext S3 object keys/bucket names and maintain appropriate data-processing terms with their chosen gateway operator.
- **GDPR Article 17 (Right to Erasure / Cryptographic Erasure):** For encrypted payloads committed to content-addressed decentralized P2P nodes where immutable ciphertext chunks may persist beyond gateway catalog deletion, destroying the client-held key material renders the encrypted payload mathematically unrecoverable ($2^{256}$ symmetric key space). To erase cleartext S3 catalog metadata (`bucket`, `key`, timestamps) on the gateway itself, delete the objects/buckets via S3 `DeleteObject` / bucket deletion on your S3nomi gateway.
- **GDPR Article 25 (Data Protection by Design and by Default) & CCPA / CPRA:** Zero telemetry, zero third-party data sharing or sale, local-only cryptographic key derivation, and opt-in-only native keychain storage.

---

## 3. Network Communications

The only network requests initiated by `s3nomi_app` are:
1. **Directly to Your Configured S3nomi Gateway:** SigV4-authenticated S3 REST operations (`ListBuckets`, `ListObjectsV2`, `ListMultipartUploads` via `GET /{bucket}?uploads=`, `PutObject`, `GetObject`, `HeadObject`, `DeleteObject`, S3 Multipart Upload, `GET /_s3nomi/manifest/{bucket}?versions=true`, and `/_s3nomi/shares` share-capsule management) plus optional `GET /metrics` telemetry against the exact endpoint configured by the user. Remote gateways strictly require `https://` (`ensure_endpoint_secure_transport`); native clients negotiate hybrid post-quantum `X25519MLKEM768` (`0x11ec`) TLS 1.3 and pin `*.s3nomi.net` strictly to `webpki-roots` (`0` OS enterprise roots by default, surfacing an explicit warning if enterprise OS root TLS inspection is opted in); cleartext `http://` is permitted exclusively on local loopback (`127.0.0.1`, `[::1]`, `localhost`), and HTTP `3xx` redirects are disabled. *(External PQ boundaries: WebPKI ACME X.509 CA leaf/chain signatures remain classical ECDSA/RSA today—mitigated against HNDL by `X25519MLKEM768` + `S3N\x03`; gateway Arbitrum `secp256k1` gas wallets never touch client keys; BYO-CSE `RawCiphertext` cipher choice belongs to the external CLI tool.)*
2. **Direct Out-of-Band Autonomi P2P Reads & Zero-Browser Share Links (Committed Downloads, Shared Links & Offline Manifest Recovery):** When downloading committed objects (`autonomi://...`), opening a shared `S3S\x01` link (`OpenSharedLinkCard` / `GET /_s3nomi/shares/{share_id}` with `#<capsule_key>` strictly client-side), or mounting an exported `.s3nomi-manifest.v3` / `.ndjson` archive in Read-Only Out-of-Band Recovery mode, `s3nomi_app` connects directly to decentralized Autonomi P2P storage peers (`ML-KEM-768` + `ML-DSA-65`; multi-peer QUIC via `rust/src/oob_read/` on Native; certificate-pinned `/webrtc-direct/certhash/...` WebRTC Direct via `web/pkg-oob/` on Web) to fetch content-addressed encrypted chunks without sending vault keys, bucket names, or unsealed filenames to P2P nodes. Both the share creator and receiver dialogs display a high-contrast **P2P IP OpSec Notice** warning that zero-knowledge encryption protects payload contents and optional filenames, not P2P UDP/WebRTC IP-layer metadata, and recommending a VPN or Tor when IP anonymity is required.
3. **Execution Trust Boundary (Native Binaries vs. Browser Web-Vault):** Native `s3nomi_app` and `s3nomi-cli` execute locally verified binaries, whereas `https://app.s3nomi.net` trusts web-origin assets at load time unless independently audited against `web-assets-manifest.json` / Autonomi `Pointer` (`s3nomi-cli audit-web`).
4. **Zero Telemetry or Third-Party Tracking:** Zero analytics beacons, advertising pings, crash-upload endpoints, or external font/CDN downloads are ever performed.
