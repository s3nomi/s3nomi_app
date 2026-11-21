# Security Policy & Cryptographic Architecture

**Product:** S3nomi Client Application (`s3nomi_app`)  
**Parent Gateway:** [S3nomi (`../s3nomi`)](https://github.com/autonomi/s3nomi)  
**Storage Layer:** Autonomi Decentralized P2P Network  

---

## 1. Zero-Knowledge Cryptographic Model

`s3nomi_app` is designed under a **Zero-Knowledge (ZK)** security posture. Neither the cloud gateway nor the underlying decentralized storage network ever has access to plaintext data, cryptographic keys, or unencrypted metadata.

### Core Cryptographic Invariants
1. **Versioned v3 STREAM AEAD Envelope Encryption:**
   - **Algorithm & Wire Format:** ChaCha20-Poly1305 (IETF RFC 8439) in chunked **v3 STREAM** framing (`8 MiB` = `8,388,608`-byte plaintext segments; `chunk_shift = 23`). Chunk 0 prepends an authenticated 32-byte header (`[4B Magic "S3N\x03" || 1B kdf_profile (0x01) || 1B chunk_shift (23) || 2B reserved (0) || 16B CSPRNG Salt || 8B CSPRNG Base Nonce]`) for `48`-byte single-frame overhead, while subsequent chunks (`i >= 1`) emit `[Ciphertext_i || 16B Poly1305 Tag]`.
   - **Header & Anti-Truncation Poly1305 AAD:** Every chunk derives a unique 96-bit nonce `[base_nonce (8B) || ((chunk_index << 1) | is_final)_BE (4B)]` and binds the 37-byte AAD `header_32B || chunk_index_BE_4B || [is_final]` into Poly1305, defeating header tampering, chunk reordering, prefix truncation, and trailing-frame injection. Legacy unversioned v1/v2 envelopes are strictly rejected.
   - **Two-Stage Per-Tenant Key Derivation (KDF):** 256-bit vault master keys are derived once per session off the UI thread from `(passphrase, tenant_id)` using **Argon2id v0x13** (`m = 65,536 KiB` = `64 MiB`, `t = 3`, `p = 1` identically across Native and Web/WASM) salted with a deterministic domain-separated 16-byte tenant salt (`blake3::derive_key("s3nomi-v3-argon2id-tenant-salt", tenant_id.trim())[..16]`; blank `tenant_id` is rejected). Each object derives a unique 256-bit AEAD subkey via keyed **BLAKE3** PRF (`b"s3nomi-v3-envelope-subkey:" || kdf_profile || chunk_shift || salt_16B`).
   - **Salt & Nonce Generation:** Every encrypted object generates a fresh 128-bit (16-byte) CSPRNG object salt and 64-bit (8-byte) CSPRNG STREAM base nonce (`getrandom`). Static nonce reuse is forbidden.
   - **Memory Zeroization:** All derived cryptographic keys, streaming frame buffers, and payload handles are held in zeroize-protected memory (`zeroize::Zeroize`, `zeroize::Zeroizing`) and scrubbed immediately on drop.
2. **Shannon Entropy & Magic-Byte Enforcement ($H \ge 7.9$ bits/byte):**
   - The S3nomi gateway strictly rejects spoofed or unencrypted high-entropy payloads.
   - `s3nomi_app` runs pre-flight MIME magic-byte inspection and computes Shannon entropy $H$ in pure Rust (`s3nomi_inspection`) prior to transmission:
     $$H = -\sum_{i=0}^{255} p_i \log_2(p_i)$$
   - Payloads failing the inspection policy are locked out from transmission in the UI with an explicit security warning badge, preventing plaintext data leaks and extension spoofing.
3. **Decentralized Integrity via BLAKE3:**
   - Payloads are hashed using BLAKE3 to verify data integrity against Autonomi DataMap addresses (`autonomi://`).

---

## 2. Threat Model & Defenses

| Threat Vector | Mitigation Strategy | Implementation |
| :--- | :--- | :--- |
| **Plaintext Leakage to Gateway** | Pre-upload Shannon entropy & MIME validation | `S3nomiPayload.is_entropy_valid()` and `s3nomi_inspection` block invalid uploads |
| **Two-Time Pad / Nonce Reuse & Precomputation** | Per-tenant 64 MiB Argon2id salt + per-object CSPRNG salts/base nonces + STREAM counter | `derive_tenant_master_salt()` isolates tenants; `EnvelopeHeaderV3` + `derive_stream_chunk_nonce()` prevent nonce reuse and header/frame tampering |
| **Path Traversal & Partial Write Corruption** | Symlink-free traversal filtering + sibling `.part` + `sync_all()` + non-overwriting `hard_link` | `download_object_to_path()` rejects `..`, `\0`, and symlinks (`O_NOFOLLOW`), authenticates `is_final == 1` before atomic commit, and uses `hard_link` when `overwrite == false` |
| **SSRF (Server-Side Request Forgery)** | Strict URI validation and IP blacklisting | `validate_endpoint()` blocks non-HTTP(S) schemes and cloud metadata IP `169.254.169.254` |
| **Memory Extraction / Core Dumps** | In-memory zeroization, zero production Web download retention & Debug redaction | `zeroize::Zeroize` on AEAD keys/frames; `triggerBrowserDownload` zeroes buffers without `_webInMemoryFiles` retention; `ConnectionConfig` redacts secrets |
| **Buffer Overflow / OOM Attacks** | Bounded 8 MiB streaming frames, 64 MiB studio cap & 1 GiB Web Blob cap | Multi-GB transfers stream in 8 MiB S3 Multipart / HTTP `Range` (`If-Match`) chunks up to `~80 GiB` (10,000 parts); in-memory studio buffers cap at `64 MiB` |
| **UI Stutter / Timing Leaks** | Opaque pointers across FFI boundary | `RustAutoOpaque` pins data in Rust linear memory, preventing serialization overhead |

---

## 3. Reporting a Vulnerability

We take the security of `s3nomi_app` and the decentralized Autonomi network seriously.

If you believe you have discovered a vulnerability in `s3nomi_app`:
1. **Do not disclose publicly** in GitHub issues or discussions.
2. Email your findings to: **security@autonomi.com** (or file a private GitHub Security Advisory).
3. Include:
   - Detailed description of the vulnerability.
   - Proof of concept or reproduction steps.
   - Potential impact and affected versions.
4. You will receive an acknowledgment within **24 hours**, followed by remediation updates.
