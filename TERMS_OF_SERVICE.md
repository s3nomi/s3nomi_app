# TERMS OF SERVICE (`s3nomi_app` Client & Hosted S3nomi Service)

**Last Updated: December 20, 2026**  
**Operator:** **s3nomi LLC** (`Bremerton, WA`, governed by the laws of **the State of Washington**)  
**Legal & Support Contact:** `info@s3nomi.net`  
**Companion Documents:** [DISCLAIMER.md](DISCLAIMER.md) | [PRIVACY.md](PRIVACY.md) | [SECURITY.md](SECURITY.md) | [COMPLIANCE.md](COMPLIANCE.md) | [LAW_ENFORCEMENT.md](LAW_ENFORCEMENT.md)

---

## 1. Scope: Open-Source Client Software vs. Hosted S3nomi Storage Service

1. **Open-Source Client Software (`s3nomi_app`):** The `s3nomi_app` source code and compiled client binaries are licensed under your choice of the MIT License ([`LICENSE-MIT`](LICENSE-MIT)) or Apache License, Version 2.0 ([`LICENSE-APACHE`](LICENSE-APACHE)), provided **"AS IS"** without warranty of any kind.
2. **Hosted S3nomi Gateway Service (`https://s3.s3nomi.net` / `https://s3nomi.net`):** When you connect `s3nomi_app` (or any S3 client) to a storage gateway operated by **s3nomi LLC**, your use of the hosted Service is governed by these Terms of Service and `../s3nomi/TERMS_OF_SERVICE.md`.

---

## 2. Non-Custodial Zero-Knowledge Encryption & User Key Responsibility

1. **Client-Side Encryption:** `s3nomi_app` derives your 256-bit vault master key locally on your device from `(passphrase, tenant_id)` (`64 MiB` Argon2id v0x13, `s3nomi-v3-argon2id-tenant-salt`) and encrypts payload contents in `8 MiB` `S3N\x03` STREAM ChaCha20-Poly1305 frames before upload.
2. **Zero Key Custody — Permanent Data Loss on Lost Keys:** **s3nomi LLC never receives, stores, escrows, or has access to your Master Passphrase, derived vault keys, or share-capsule `#fragment` keys.** If you lose your Master Passphrase or case-sensitive `Tenant ID`, **s3nomi LLC cannot decrypt or recover your stored files under any circumstances.**
3. **Keyless Recovery Kit Envelopes & Encrypted Path Mode (`"pm": "siv"`):** Keyless onboarding and device-pairing envelopes (`{"v": 1, "m": "claim" | "conn" | "rotate", ...}`) carry a client-generated 256-bit Account Vault Key (`vk`) strictly inside end-to-end encrypted claims (where `"m": "claim"` installs endpoint, tenant, bucket, S3 credentials, and keyless `vk`, `"m": "conn"` attaches credentials on an existing vault without overwriting keys, and `"m": "rotate"` updates S3 credentials in-place while preserving `vk`). When encrypted path mode (`"pm": "siv"`) is enabled, object path segments are deterministically encrypted on-device before transmission so filenames and virtual folder paths remain opaque to the gateway.
4. **Cleartext S3 Metadata Boundary:** Zero-knowledge v3 encryption protects **object payload contents** (and filenames when `"pm": "siv"` path encryption is enabled). Standard S3 routing and catalog fields (`bucket`, `tenant_id`, timestamps, framed ciphertext wire sizes, and cleartext object `key`s when `"pm": "siv"` is not enabled) are transmitted in cleartext to your configured S3nomi gateway. Do not place sensitive PII, patient identifiers, or `ePHI` in bucket names, folder paths, or filenames.

---

## 3. Hosted Subscription Quotas, Out-of-Band Reads & Acceptable Use

1. **Quotas, Non-EEA Scope & Immutability:** Hosted plans are offered exclusively outside the 30-country European Economic Area (`EU-27` plus Iceland, Liechtenstein, and Norway; EEA orders are automatically refunded and canceled). Standard **Annual Auto-Renew** and **1-Year Prepaid Pass** plans cost **`$100.00 USD/year`** for `100 GiB/year` (paced at `8.4 GiB/30-day cycle`), alongside a non-renewing **6-Month Starter Pass** (`$40.00 USD`, `40 GiB` over `180` days, `6.7 GiB/30-day cycle`) and optional **`$10.00 / 10 GiB`** one-time storage top-ups. Plans enforce hard storage, upload-bandwidth (`3x`), and gateway-egress (`10x`) caps with zero automatic overage billing. Because Autonomi P2P storage is permanent and paid on commit, deleting or overwriting already-committed objects does not refund committed storage quota (uncommitted local-spool deletions/overwrites, aborted multiparts, and convergent chunk deduplication credit back automatically). Direct Out-of-Band P2P downloads from Autonomi consume zero gateway payload egress.
2. **Acceptable Use & No HIPAA `ePHI`:** You agree not to store unlawful content, CSAM, malware/ransomware, abuse or DoS the Service or Autonomi network, or upload HIPAA-regulated Electronic Protected Health Information (`ePHI`) (s3nomi LLC does not offer a Business Associate Agreement (`BAA`) and makes no claim of standalone HIPAA or SOC 2 certification).

---

## 4. Warranty Disclaimer, Liability Cap & Governing Law

THE SOFTWARE AND SERVICE ARE PROVIDED **"AS IS"** AND **"AS AVAILABLE"** WITHOUT WARRANTIES OF ANY KIND. TO THE MAXIMUM EXTENT PERMITTED BY LAW, **s3nomi LLC**'S AGGREGATE LIABILITY SHALL NOT EXCEED THE GREATER OF FEES PAID BY YOU IN THE PRECEDING TWELVE (12) MONTHS OR **$100.00 USD**, AND **s3nomi LLC** SHALL NOT BE LIABLE FOR INDIRECT, INCIDENTAL, CONSEQUENTIAL, OR DATA-LOSS DAMAGES. Governed by the laws of **the State of Washington** (AAA commercial arbitration; small-claims court excepted; class-action waiver). Contact: **s3nomi LLC**, Bremerton, WA — `info@s3nomi.net`.
