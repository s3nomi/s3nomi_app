# s3nomi App (`s3nomi_app`): Law Enforcement & Technical Architecture Notice

**Operator:** s3nomi LLC (`Bremerton, WA` — governed by the laws of the State of Washington and United States federal law, including the Stored Communications Act, `18 U.S.C. §§ 2701–2713`)  
**Legal Process & Preservation Contact:** `info@s3nomi.net`  
**Companion Documents:** [PRIVACY.md](PRIVACY.md) | [SECURITY.md](SECURITY.md) | [COMPLIANCE.md](COMPLIANCE.md) | [TERMS_OF_SERVICE.md](TERMS_OF_SERVICE.md)

---

## 1. Zero-Telemetry Client Architecture (What `s3nomi_app` Never Possesses Centrally)

`s3nomi_app` is non-custodial, open-source client software running locally on the end user's computer, phone, or web browser (`https://app.s3nomi.net` static WebAssembly Vault):

1. **Zero Developer Telemetry, Zero OS Keychain Escrow & Zero Central App Backend:**
   - `s3nomi_app` contains zero analytics, crash-reporting beacons, central user databases, or developer-operated traffic relays, and writes **zero** secrets to cloud-synced OS Keychains (`0` Keychain escrow). Running `s3nomi_app` on a native device or loading the static `app.s3nomi.net` WebAssembly bundle transmits zero Vault Keys (`vk`), 24-word BIP-39 phrases, `S3G\x01` Guardian shards, passphrases, or usage logs to **s3nomi LLC**.
   - The optional `12`-character cross-device pairing endpoint (`POST /api/pair/{init,lookup,seal,consume}`, `120s` TTL, up to `1 MiB`) relays only an ephemeral **`X-Wing` hybrid `X25519 + ML-KEM-768` + `ChaCha20-Poly1305`** end-to-end encrypted blob (`"s3nomi-pair-xwing-seal-v3"`) verified by a client-computed Short Authentication String (`SLOT4-SAS4-PIN4`, `"s3nomi-pair-sas-v3"`), which **s3nomi LLC** cannot decrypt and which expires from RAM within `120` seconds.
   - **Zero-Custody `S3G\x01` Family Guardian Recovery:** `2-of-3` $\text{GF}(2^8)$ Shamir Guardian cards/files carry zero server custody and **zero** social-graph or family-member rows on `s3nomi` or `s3nomi_site`.
2. **100% Client-Side Key Derivation, Payload Encryption & Default `"pm": "siv"` Path Encryption (`S3N\x03`, `S3G\x01`):**
   - 256-bit keyless Vault Keys (`vk` / 24-word English BIP-39 mnemonics), `64 MiB` Argon2id passphrase keys, deterministic prefix-preserving SIV path-encryption keys (enabled by default as `"pm": "siv"` across `s3nomi_app` and `s3nomi-cli`), and `S3G\x01` Guardian recovery shards exist exclusively on the user's device (in `Zeroizing` / `MlockedSecret32` RAM or an app-private `0600` `.s3nomi-profile.v3` AEAD file with `COMPILED_SECURITY_EPOCH` rollback resistance).
   - **s3nomi LLC cannot decrypt `S3N\x03` object ciphertexts, default SIV-encrypted `base64url_nopad` S3 path segments, `.s3nomi-manifest.v3` recovery archives, `X-Wing` pairing blobs, or `S3G\x01` Guardian shards under any legal instrument**, and cannot push covert key-escrow updates against users verifying published 2-of-2 `Ed25519 + ML-DSA-65` signed releases (`release-manifest.v1.json` + Autonomi `Pointer` witness) and `s3nomi-cli audit-web`.
3. **Direct Out-of-Band Autonomi P2P Reads:**
   - Committed client downloads and offline `.s3nomi-manifest.v3` recovery sessions fetch content-addressed encrypted chunks directly from public decentralized Autonomi P2P storage nodes over QUIC or certificate-pinned WebRTC Direct without traversing **s3nomi LLC** servers.

---

## 2. Hosted s3nomi Gateway Records & Service of Valid Legal Process

When a subscriber uses `s3nomi_app` with a hosted s3nomi gateway operated by **s3nomi LLC** (`https://s3.s3nomi.net`), any valid United States legal process (`18 U.S.C. § 2703` subpoenas, court orders, search warrants, and `§ 2703(f)` preservation requests — `90` days default, configurable `1..=90` days, extendable once up to `180` days maximum) must be served on **s3nomi LLC** (`info@s3nomi.net`) with an **exact zero-email account selector** (`--tenant-id`, `--access-key`, `--bucket`, or `--payment-ref` `pr1:<64-hex>`) in accordance with `../s3nomi/LAW_ENFORCEMENT.md` (s3nomi operates 100% zero-email infrastructure: zero subscriber emails or email hashes are collected, stored, or accepted as selectors; statutory notices are delivered in-band via `/_s3nomi/notices` and `x-s3nomi-pending-notices`):

- **`--scope basic`** (`18 U.S.C. § 2703(c)(2)` subpoena / `§ 2709` NSL): Basic subscriber status, subscription timestamps, quota/byte counters, public `AKIA...` metadata (never `secret_key`), and matched `pr1:` payment-reference blind digests.
- **`--scope metadata`** (`18 U.S.C. § 2703(d)` court order): Adds bucket names (e.g., opaque `sn-<16-char-base32>` identifiers) and S3 object catalog headers (`s3_key` — containing opaque `base64url_nopad` SIV ciphertexts by default under `"pm": "siv"`, or cleartext keys only when opt-in `"pm": "cleartext"` / external S3 tools were used — `version_id`, `size`, `etag`, `created_at`, `is_delete_marker`, `standalone`).
- **`--scope warrant`** (`18 U.S.C. § 2703(a)` search warrant): Adds `ObjectExtraMeta`, `autonomi://{json}` chunk coordinates, and isolated uncommitted `.spool`/`.part` ciphertexts belonging solely to the target tenant (all of which remain client-side encrypted under keys **s3nomi LLC** does not possess).
