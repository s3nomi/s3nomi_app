# Threat Model & Vulnerability Analysis (STRIDE / DREAD)

**System:** S3nomi Client Application (`s3nomi_app`)  
**Methodology:** STRIDE (Spoofing, Tampering, Repudiation, Information Disclosure, Denial of Service, Elevation of Privilege) & DREAD Risk Scoring  
**Date:** October 2026  

---

## 1. System Decomposition & Trust Boundaries

```
┌─────────────────────────────────────────────────────────────┐
│ Trust Zone 0: User Local Environment (Highest Trust)        │
│  ├─ User Master Passphrase & Secrets                        │
│  ├─ Rust Domain Engine (Native Heap / WASM Linear Memory)   │
│  └─ Flutter UI Presentation Layer                           │
└──────────────────────────────┬──────────────────────────────┘
                               │ FFI Boundary (RustAutoOpaque)
                               ▼
┌─────────────────────────────────────────────────────────────┐
│ Trust Zone 1: Local / Network Transport Boundary            │
│  └─ TLS / HTTP SigV4 Channel                                │
└──────────────────────────────┬──────────────────────────────┘
                               │ Network Boundary
                               ▼
┌─────────────────────────────────────────────────────────────┐
│ Trust Zone 2: S3nomi Gateway (Untrusted Storage Host)       │
│  └─ Zero-Knowledge Ingestion, Spooling Cache, Catalog DB    │
└──────────────────────────────┬──────────────────────────────┘
                               │ P2P Libp2p Boundary
                               ▼
┌─────────────────────────────────────────────────────────────┐
│ Trust Zone 3: Autonomi P2P Swarm (Decentralized Public Mesh)│
│  └─ Content-Addressed Chunk Blocks (Public Distributed XOR) │
└─────────────────────────────────────────────────────────────┘
```

---

## 2. STRIDE Threat Analysis

### 1. Spoofing
- **Threat S1:** Attacker impersonates the S3nomi gateway using DNS spoofing or local port hijacking.
  - **Mitigation:** TLS certificate verification in `HttpClient` / HTTPS enforcement for remote endpoints; Prometheus spool capacity verification in `parse_metrics_response()`.
  - **DREAD Score:** 5.2 (Low/Medium).

### 2. Tampering
- **Threat T1:** Attacker modifies stored ciphertext chunks in transit or on Autonomi nodes.
  - **Mitigation:** ChaCha20-Poly1305 provides 128-bit Poly1305 MAC tags appended to payloads. Any modification causes immediate decryption failure. BLAKE3 content-addressed hashes verify chunk integrity.
  - **DREAD Score:** 2.0 (Mitigated / Very Low).
- **Threat T2:** Path traversal in file downloads (`../../etc/passwd`).
  - **Mitigation:** `download_object_to_path()` validates and rejects `..` segments and null bytes (`\0`). `download_object_to_downloads_folder()` extracts safe basenames.
  - **DREAD Score:** 1.5 (Mitigated).

### 3. Repudiation
- **Threat R1:** Gateway operator falsely denies receiving or storing an object.
  - **Mitigation:** Decentralized coordinate headers (`x-amz-meta-datamap`, `x-amz-meta-batch-offset`, `x-amz-meta-file-length`) provide Autonomi transaction block references verifying chunk publication.
  - **DREAD Score:** 3.0 (Low).

### 4. Information Disclosure
- **Threat I1:** Plaintext data leak to gateway or P2P storage nodes.
  - **Mitigation:** Shannon entropy enforcement ($H \ge 7.9$) blocks unencrypted payloads prior to transmission. ChaCha20-Poly1305 AEAD ensures zero-knowledge privacy.
  - **DREAD Score:** 1.8 (Mitigated).
- **Threat I2:** Sensitive credentials (secret key, passphrase) exposed in crash reports or memory dumps.
  - **Mitigation:** Sensitive fields in `ConnectionConfig` are redacted (`***REDACTED***`) via custom `Debug` implementation. In-memory keys are zeroized on drop (`zeroize::Zeroize`).
  - **DREAD Score:** 2.2 (Low).
- **Threat I3:** Two-time pad key/nonce reuse attacks.
  - **Mitigation:** Salts (16B) and nonces (12B) are uniquely generated using system CSPRNG (`getrandom::getrandom`) for every encryption operation; master keys are derived via Argon2id v0x13 (`b"s3nomi-v2-master"`) and per-payload subkeys via keyed BLAKE3 (`b"s3nomi-v2-envelope-subkey:"`).
  - **DREAD Score:** 1.5 (Mitigated).

### 5. Denial of Service (DoS)
- **Threat D1:** Malicious input allocates excessive heap memory leading to OOM crash.
  - **Mitigation:** Memory allocation caps enforce a strict $100\,\text{MiB}$ limit per buffer (`S3nomiPayload::random_bytes`, `S3nomiPayload::from_file`); chunk slicing bounds check with `saturating_add`.
  - **DREAD Score:** 2.4 (Low).
- **Threat D2:** Network timeout or unreachable gateway freezes UI thread.
  - **Mitigation:** Bounded network timeouts (`10s` connect, `30s` control plane, `5s` metrics, and `300s+` size-scaled transfer timeouts with `25ms` cancellable sleep slices); global Flutter error boundaries catch unhandled exceptions without crashing the shell.
  - **DREAD Score:** 2.0 (Low).

### 6. Elevation of Privilege
- **Threat E1:** Buffer overflow across Dart/Rust FFI boundary.
  - **Mitigation:** Rust memory safety prevents buffer overflows; `flutter_rust_bridge` auto-generates type-safe C-ABI marshalling with `RustAutoOpaque` heap-pinned pointers.
  - **DREAD Score:** 1.2 (Mitigated).

---

## 3. Residual Risk & Recommendations

1. **Host Endpoint Encryption:** For remote deployments, always use `https://` with valid certificates to prevent cleartext network eavesdropping.
2. **Passphrase Strength:** Users should select passphrases with $\ge 12$ characters (rated `Good` or `Strong` by `evaluate_passphrase_strength`).
