# Privacy Policy & Data Sovereignty Statement

**Product:** S3nomi Client Application (`s3nomi_app`)  
**Effective Date:** October 2026  

---

## 1. Zero-Telemetry & Zero-Tracking Guarantee

`s3nomi_app` is built from first principles to guarantee sovereign privacy:

1. **No Analytics or Telemetry:** The application contains **zero analytics SDKs, advertising trackers, device fingerprinting, or diagnostic beacons**.
2. **No Data Collection:** We do not collect, log, store, sell, or share personal data, IP addresses, vault contents, or metadata.
3. **Local-Only Execution:** All business logic, encryption, entropy validation, layout preferences, and credentials operate strictly locally in the user's process space on their machine.

---

## 2. Zero-Knowledge Cryptography & Personal Data

### Client-Side Encryption
Before any payload leaves your local device to be transmitted to an S3nomi gateway or the Autonomi network:
- It is encrypted in-place using ChaCha20-Poly1305 with a 256-bit master key derived locally from your passphrase via Argon2id v0x13 (`m=4096 KiB, t=2, p=1`) and a per-payload keyed BLAKE3 subkey.
- Pre-flight Shannon entropy ($H \ge 7.9$ bits/byte) and MIME magic-byte inspection (`s3nomi_inspection`) prevent accidental plaintext uploads.
- The cloud gateway and Autonomi P2P nodes only ever receive pseudo-random ciphertext and content-addressed hashes.

### GDPR & CCPA Compliance
- **Article 5(1)(f) (Integrity and Confidentiality):** All data is protected against unauthorized processing via authenticated AEAD cryptography.
- **Article 17 (Right to Erasure / "Right to be Forgotten"):** In content-addressed decentralized storage networks where immutable block caches may persist across P2P nodes, privacy standards recognize **Cryptographic Erasure**. Because payloads are encrypted with unique client keys, destroying the local key material permanently destroys the capability to decrypt the ciphertext, rendering it legally and mathematically irreversibly anonymous.
- **Article 25 (Data Protection by Design and by Default):** Privacy is enforced by technical architecture rather than policy promises.

---

## 3. Network Communications

The only network requests initiated by `s3nomi_app` are:
1. **To User-Configured Gateways:** Direct requests to the S3nomi gateway endpoint explicitly specified by the user (e.g. `http://127.0.0.1:8080/metrics` or custom user-provided endpoint).
2. **No Secondary Traffic:** No third-party network pings, telemetry, or external font/CDN downloads are performed.
