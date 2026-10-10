# Regulatory & Industry Standards Compliance Report

**Product:** S3nomi Client Application (`s3nomi_app`)  
**Scope:** Cryptography, Data Privacy, Cloud/S3 Specifications, Accessibility, and Export Control  
**Report Version:** 1.0 (October 2026)  

---

## 1. Cryptographic Standards (NIST, FIPS, RFC)

| Standard | Scope | Implementation & Conformance |
| :--- | :--- | :--- |
| **RFC 8439** | ChaCha20 and Poly1305 for IETF Protocols | Implemented via `chacha20poly1305` Rust crate. Uses 256-bit keys, 96-bit nonces, and 128-bit authentication tags for authenticated encryption with associated data (AEAD). |
| **RFC 8937** | Random Nonces in AEAD Cryptosystems | Fresh 96-bit nonces are generated per payload using CSPRNG (`getrandom::getrandom`), preventing nonce reuse and two-time pad attacks. |
| **BLAKE3 Cryptographic Hash & KDF** | Fast, Secure Hashing & Key Derivation | Uses BLAKE3 tree hashing and BLAKE3 KDF (`blake3::derive_key`) with domain-separated contexts to derive 256-bit AEAD keys from master passphrases. |
| **FIPS 140-3 Zeroization** | Cryptographic Key Destruction | In-memory key buffers implement `zeroize::Zeroize` to scrub key bytes from heap memory upon completion of encryption/decryption. |

---

## 2. Cloud Storage & S3 Specification Conformance

| Standard | Requirement | Implementation in `s3nomi_app` |
| :--- | :--- | :--- |
| **RFC 1123 / AWS S3 Bucket Naming** | DNS-compliant bucket names | `validate_bucket_name()` enforces: 3–63 characters, lowercase letters, numbers, hyphens, dots, no leading/trailing hyphens/dots, no consecutive dots (`..`), and no IPv4 formatted names. |
| **AWS S3 Object Key Limits** | Object key length & UTF-8 character restrictions | `validate_object_key()` validates key length (1 to 1024 bytes), rejects null bytes (`\0`), and rejects control characters ($< 0x20$). |
| **SigV4 Authentication** | AWS Signature Version 4 HMAC-SHA256 signing | Integrated with S3 credentials (`access_key`, `secret_key`) for signed request headers. |
| **Autonomi Coordinates** | Decentralized chunk coordinate parsing | Native extraction of `x-amz-meta-datamap`, `x-amz-meta-batch-offset`, and `x-amz-meta-file-length`. |

---

## 3. Data Privacy & Sovereignty Regulations

| Regulation | Article / Mandate | Conformance Assessment |
| :--- | :--- | :--- |
| **GDPR (EU 2016/679)** | Article 5(1)(f) (Integrity and Confidentiality) | **Compliant.** Client-side zero-knowledge encryption ensures neither the gateway nor public storage nodes can read personal data. |
| **GDPR (EU 2016/679)** | Article 17 (Right to Erasure) | **Compliant via Cryptographic Erasure.** In content-addressed decentralized storage, destroying client key material renders ciphertext permanently unrecoverable, fulfilling legal standards for erasure. |
| **GDPR (EU 2016/679)** | Article 25 (Data Protection by Design) | **Compliant.** Pure client-side execution, zero external telemetry, zero tracking SDKs. |
| **CCPA / CPRA (California)** | Consumer Data Privacy | **Compliant.** No personal information is collected, sold, or shared. |

---

## 4. Digital Accessibility Standards

| Standard | Scope | Conformance Rating |
| :--- | :--- | :--- |
| **WCAG 2.1 Level AA & AAA** | Universal Web & Software Accessibility | **Supports Level AA and AAA.** 6 certified presets with $\ge 7.0:1$ text contrast; zero layout overflow under $2.0\times$ font scaling; minimum $48\times 48\text{ dp}$ touch targets. (See [`ACCESSIBILITY.md`](ACCESSIBILITY.md)). |
| **U.S. Section 508** | Rehabilitation Act of 1973 (Federal ICT) | **Supports.** Full keyboard operability, screen reader semantics (Orca, NVDA, VoiceOver), and high-contrast theme support. |
| **EU EN 301 549** | Accessibility Requirements for ICT Products | **Supports.** Conforms to Chapter 9 (Web) and Chapter 11 (Software) standards. |

---

## 5. Export Administration Regulations (EAR)

- **U.S. ECCN:** 5D002 (Information Security Software).
- **License Exception:** Distributed publicly as open-source mass-market software under License Exception ENC / TSU (Technology and Software Unrestricted, 15 C.F.R. § 740.13(e)), where source code and binaries are publicly accessible to all users worldwide without restrictions.
