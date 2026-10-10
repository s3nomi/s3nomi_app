# Security Policy & Cryptographic Architecture

**Product:** S3nomi Client Application (`s3nomi_app`)  
**Parent Gateway:** [S3nomi (`../s3nomi`)](https://github.com/autonomi/s3nomi)  
**Storage Layer:** Autonomi Decentralized P2P Network  

---

## 1. Zero-Knowledge Cryptographic Model

`s3nomi_app` is designed under a **Zero-Knowledge (ZK)** security posture. Neither the cloud gateway nor the underlying decentralized storage network ever has access to plaintext data, cryptographic keys, or unencrypted metadata.

### Core Cryptographic Invariants
1. **AEAD In-Place Encryption:**
   - **Algorithm:** ChaCha20-Poly1305 (IETF RFC 8439).
   - **Key Derivation (KDF):** 256-bit AEAD keys are derived dynamically from the user's master vault passphrase using `blake3::derive_key` with domain-separated context strings (`s3nomi-v1-client-vault-key`).
   - **Nonce Generation:** Every encryption generates a fresh, cryptographically secure 96-bit (12-byte) nonce using the system CSPRNG (`getrandom`). Static nonce reuse is forbidden.
   - **Memory Zeroization:** All derived cryptographic keys are held in zeroize-protected memory buffers and scrubbed immediately on drop (`zeroize::Zeroize`).
2. **Shannon Entropy Enforcement ($H \ge 7.9$ bits/byte):**
   - The S3nomi gateway strictly rejects unencrypted payloads with `HTTP 403 AccessDenied`.
   - `s3nomi_app` computes the Shannon entropy $H$ in pure Rust prior to transmission:
     $$H = -\sum_{i=0}^{255} p_i \log_2(p_i)$$
   - Payloads failing the entropy threshold ($H < 7.9$) are locked out from transmission in the UI with an explicit security warning badge, preventing plaintext data leaks.
3. **Decentralized Integrity via BLAKE3:**
   - Payloads are hashed using BLAKE3 to verify data integrity against Autonomi DataMap addresses (`autonomi://datamap/{hash}`).

---

## 2. Threat Model & Defenses

| Threat Vector | Mitigation Strategy | Implementation |
| :--- | :--- | :--- |
| **Plaintext Leakage to Gateway** | Pre-upload Shannon entropy validation ($H \ge 7.9$) | `S3nomiPayload.is_entropy_valid()` in Rust blocks invalid uploads |
| **Two-Time Pad / Nonce Reuse** | Cryptographic CSPRNG nonces per payload | `S3nomiPayload.encrypt_with_passphrase()` generates fresh 12B nonces |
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
