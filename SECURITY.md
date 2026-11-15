# Security Policy & Cryptographic Architecture

**Product:** S3nomi Client Application (`s3nomi_app`)  
**Parent Gateway:** [S3nomi (`../s3nomi`)](https://github.com/autonomi/s3nomi)  
**Storage Layer:** Autonomi Decentralized P2P Network  

---

## 1. Zero-Knowledge Cryptographic Model

`s3nomi_app` is designed under a **Zero-Knowledge (ZK)** security posture. Neither the cloud gateway nor the underlying decentralized storage network ever has access to plaintext data, cryptographic keys, or unencrypted metadata.

### Core Cryptographic Invariants
1. **AEAD In-Place Envelope Encryption:**
   - **Algorithm:** ChaCha20-Poly1305 (IETF RFC 8439), producing a 44-byte envelope (`[16B Salt || 12B Nonce || Ciphertext || 16B Poly1305 Tag]`).
   - **Two-Stage Key Derivation (KDF):** 256-bit master keys are derived from the user's vault passphrase using **Argon2id v0x13** (`m=4096 KiB, t=2, p=1`, salt `b"s3nomi-v2-master"`), paired with a per-payload 16-byte CSPRNG salt and keyed **BLAKE3** subkey (`blake3::Hasher::new_keyed` with domain prefix `b"s3nomi-v2-envelope-subkey:"`).
   - **Salt & Nonce Generation:** Every encryption generates a fresh 128-bit (16-byte) salt and 96-bit (12-byte) nonce using the system CSPRNG (`getrandom`). Static nonce reuse is forbidden.
   - **Memory Zeroization:** All derived cryptographic keys and payload buffers are held in zeroize-protected memory (`zeroize::Zeroize`, `zeroize::Zeroizing`) and scrubbed immediately on drop.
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
| **Two-Time Pad / Nonce Reuse** | Cryptographic CSPRNG salts & nonces per payload | `S3nomiPayload.encrypt_envelope_in_place()` generates fresh 16B salts & 12B nonces |
| **Path Traversal in Downloads** | Traversal segment filtering & filename sanitization | `download_object_to_path()` rejects `..` and `\0`; `download_object_to_downloads_folder()` extracts safe basenames |
| **SSRF (Server-Side Request Forgery)** | Strict URI validation and IP blacklisting | `validate_endpoint()` blocks non-HTTP(S) schemes and cloud metadata IP `169.254.169.254` |
| **Memory Extraction / Core Dumps** | In-memory zeroization & Debug redaction | `zeroize::Zeroize` on AEAD keys; custom `Debug` on `ConnectionConfig` redacts `secret_key` and `passphrase` |
| **Buffer Overflow / OOM Attacks** | Hard allocation caps & saturating arithmetic | Allocations $>100\,\text{MB}$ rejected in Rust; chunk slicing uses `saturating_add` |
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
