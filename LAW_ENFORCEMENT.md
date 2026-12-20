# S3nomi App (`s3nomi_app`): Law Enforcement & Technical Architecture Notice

**Operator:** s3nomi LLC (`Bremerton, WA` — governed by the laws of the State of Washington and United States federal law, including the Stored Communications Act, `18 U.S.C. §§ 2701–2713`)  
**Legal Process & Preservation Contact:** `info@s3nomi.net`  
**Companion Documents:** [PRIVACY.md](PRIVACY.md) | [SECURITY.md](SECURITY.md) | [COMPLIANCE.md](COMPLIANCE.md) | [TERMS_OF_SERVICE.md](TERMS_OF_SERVICE.md)

---

## 1. Zero-Telemetry Client Architecture (What `s3nomi_app` Never Possesses Centrally)

`s3nomi_app` is non-custodial, open-source client software running locally on the end user's computer, phone, or web browser (`https://app.s3nomi.net` static WebAssembly bundle):

1. **Zero Developer Telemetry or Central Application Backend:**
   - `s3nomi_app` contains zero analytics, crash-reporting beacons, account databases, or developer-operated relay logs. Running `s3nomi_app` on a native device or loading the static `app.s3nomi.net` WebAssembly bundle transmits zero vault keys, passphrases, or usage logs to **s3nomi LLC**.
2. **100% Client-Side Key Derivation & Payload Encryption (`S3N\x03` & `S3S\x01`):**
   - Vault master keys (`64 MiB` Argon2id v0x13 + keyed BLAKE3) and share-capsule decryption keys (`S3S\x01`, carried exclusively in browser URL `#fragment` identifiers that are never transmitted in HTTP requests) are derived and held strictly in the client device's local RAM (and, only if explicitly opted in by the user on native platforms, the user's local OS Keychain).
   - **s3nomi LLC cannot decrypt `S3N\x03` object ciphertexts, `.s3nomi-manifest.v3` recovery archives, or `S3S\x01` sealed share capsules under any legal instrument**, and cannot push backdoored key-escrow updates covertly against users verifying published `SHA256SUMS` / `SHA256SUMS.asc` open-source builds.
3. **Direct Out-of-Band Autonomi P2P Reads:**
   - Committed downloads and offline `.s3nomi-manifest.v3` recovery sessions fetch content-addressed encrypted chunks directly from public decentralized Autonomi P2P storage nodes over QUIC or WebRTC Direct without traversing **s3nomi LLC** servers.

---

## 2. Hosted S3nomi Gateway Records & Service of Valid Legal Process

When a subscriber uses `s3nomi_app` with a hosted S3nomi gateway operated by **s3nomi LLC** (`https://s3.s3nomi.net`), any valid United States legal process (`18 U.S.C. § 2703` subpoenas, court orders, search warrants, and `§ 2703(f)` 90-day preservation requests) must be served on **s3nomi LLC** (`info@s3nomi.net`) with an **exact zero-email account selector** (`--tenant-id`, `--access-key`, `--bucket`, or `--payment-ref` `pr1:<64-hex>`) in accordance with `../s3nomi/LAW_ENFORCEMENT.md` (S3nomi operates 100% zero-email infrastructure: zero subscriber emails or email hashes are collected, stored, or accepted as selectors):

- **`--scope basic`** (`18 U.S.C. § 2703(c)(2)` subpoena / `§ 2709` NSL): Basic subscriber status, subscription timestamps, quota/byte counters, public `AKIA...` metadata (never `secret_key`), and matched `pr1:` payment-reference blind digests.
- **`--scope metadata`** (`18 U.S.C. § 2703(d)` court order): Adds bucket names and S3 object catalog headers (`s3_key`, `version_id`, `size`, `etag`, `created_at`).
- **`--scope warrant`** (`18 U.S.C. § 2703(a)` search warrant): Adds `ObjectExtraMeta`, `autonomi://{json}` chunk coordinates, and isolated uncommitted `.spool`/`.part` ciphertexts belonging solely to the target tenant (which remain client-side `S3N\x03` encrypted).
