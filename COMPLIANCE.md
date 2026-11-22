# Technical Standards, Security Controls & Regulatory Alignment Report

**Product:** S3nomi Client Application (`s3nomi_app`)  
**Scope:** Cryptography, DRM Anti-Exfiltration Scope, S3 Protocol Conformance, Privacy & Healthcare Safeguards, Accessibility (VPAT), and Export Control  
**Report Version:** 3.0 (November 2026)  
**Classification:** Public Engineering & Compliance Reference  

> [!IMPORTANT]
> **Scope & Legal Qualification:** `s3nomi_app` is open-source, non-custodial client software. Technical controls implemented in client software **support** an organization's regulatory compliance program when properly configured and paired with gateway/infrastructure controls, organizational policies, and required legal agreements (such as HIPAA Business Associate Agreements or independent SOC 2 audits), but **software alone does not confer standalone regulatory certification**. In particular, **zero-knowledge encryption covers object payload contents**, while **S3 bucket names, object keys/paths (filenames), `tenant_id`, timestamps, and framed ciphertext sizes remain visible in cleartext to the S3nomi gateway**.

---

## 1. Cryptographic Standards (NIST, FIPS, IETF RFC)

`s3nomi_app` executes all security-critical operations in a pure-Rust cryptographic engine (`rust/src/api/payload.rs`) with zero third-party cloud SDK wrappers.

| Standard | Scope | Implementation & Conformance in `s3nomi_app` |
| :--- | :--- | :--- |
| **RFC 8439 + v3 STREAM AEAD** | ChaCha20-Poly1305 Authenticated Encryption (`S3N\x03`) | Implemented via the `chacha20poly1305` crate in chunked **v3 STREAM** framing (`8 MiB` = `8,388,608`-byte plaintext segments; `chunk_shift = 23`). Prepends an authenticated 32-byte `EnvelopeHeaderV3` (`b"S3N\x03" \|\| kdf_profile (0x01) \|\| chunk_shift (23) \|\| [0,0] \|\| 16B salt \|\| 8B base_nonce`; `48B` single-frame overhead) and binds 37-byte AAD (`header_32B \|\| chunk_index_BE_4B \|\| [is_final]`) into every 128-bit Poly1305 tag to prevent header tampering, chunk reordering, truncation, and trailing-frame injection. |
| **RFC 8937 / STREAM Nonces** | Unique Nonce Construction in AEAD | Generates a fresh 128-bit (16B) CSPRNG object salt and 64-bit (8B) CSPRNG base nonce per encrypted object (`getrandom`), deriving deterministic per-chunk 96-bit nonces `base_nonce_8B \|\| ((chunk_index << 1) \| is_final)_BE_4B` under a unique per-object subkey. Static nonce reuse and legacy unversioned v1/v2 envelopes are rejected. |
| **Argon2id (RFC 9106) & BLAKE3 KDF/MAC** | Per-Tenant Password KDF, Keyed Subkey PRF & Canary Verification | Implements **Argon2id v0x13** (`m = 65,536 KiB` / `64 MiB`, `t = 3`, `p = 1` identically across Native and Web/WASM) salted with a domain-separated 16-byte per-tenant salt (`blake3::derive_key("s3nomi-v3-argon2id-tenant-salt", tenant_id.trim())[..16]`; blank `tenant_id` rejected) to derive 256-bit vault master keys off the UI thread. Derives per-object 256-bit AEAD subkeys via **BLAKE3** (`blake3::Hasher::new_keyed`) over `b"s3nomi-v3-envelope-subkey:" \|\| 0x01 \|\| chunk_shift \|\| salt_16B`, verifies per-bucket `.s3nomi-vault-canary.v3` sentinels (`tenant_tag` + `key_tag`), and keys DRM vault files (`b"s3nomi-drm-vault-aead-v2:"`) and `S3WM` watermark MACs. |
| **Memory Zeroization** | Cryptographic Key & Buffer Scrubbing | In-memory master keys, subkeys, streaming frame buffers, `ConnectionConfig`, and `S3nomiPayload` (`Zeroizing<Vec<u8>>`) implement `zeroize::Zeroize` / `ZeroizeOnDrop`, paired with runtime `lock_vault()` and `forget_credentials()` zeroization controls. *(Note: software-enforced memory zeroization; `s3nomi_app` is not a FIPS 140-3 CMVP-validated cryptographic module).* |
| **Shannon Entropy & MIME Inspection** | Plaintext Payload Leakage & Spoofing Prevention | Compiles server-identical structural magic-byte/container parsers and size-scaled Shannon entropy ($H = -\sum_{i=0}^{255} p_i \log_2(p_i) \ge 7.9$ bits/byte for $\ge 8\text{ KiB}$ over the leading `256 KiB` window; `s3nomi_inspection`) prior to network transmission. |
| **Bounded Streaming & Opaque FFI** | Memory Isolation & OOM Prevention | Uses `RustAutoOpaque` (`#[frb(opaque)]`) for `S3nomiPayload` (`<= 64 MiB` studio cap) and `S3nomiSession`. Files up to `~80 GiB` (`10,000` parts) stream in bounded `8 MiB` v3 frames directly between disk/browser slices (`Blob.slice` / `FileSystemWritableFileStream` / `Range` + `If-Match`) and S3 sockets, with Web shared WASM linear memory capped at `256 MiB` (`4096` pages). |

---

## 2. Digital Rights Management (DRM) & Anti-Exfiltration Scope

`s3nomi_app` includes a pixel-streaming code and binary preview engine (`SecureCodeView`) designed as a **client-side defense-in-depth deterrent** against casual UI scraping, clipboard exfiltration, and unattributed screenshot leaks.

| Capability | Threat Vector Mitigated | Implementation & Residual Client-Side Boundary |
| :--- | :--- | :--- |
| **Zero Text Node Canvas (`ExcludeSemantics`)** | DOM / Accessibility Tree Text Scraping & Automated UI Dumpers | Renders syntax-highlighted UTF-8 code and hex dumps via a pure-Rust monospace glyph rasterizer (`rust/src/drm/rasterizer.rs` using `LiberationMono-Regular.ttf`, `skrifa`, and `ab_glyph_rasterizer`). Flutter receives only RGBA8888 pixel frames (`ui.Image`) inside `RawImage` wrapped in `ExcludeSemantics(excluding: true)`. No Dart `Text` widgets or accessibility text nodes contain source code. *(Accessibility trade-off documented in Section 5 and [`ACCESSIBILITY.md`](ACCESSIBILITY.md#21-documented-security-exception--securecodeview-drm-anti-exfiltration-canvas-excludesemantics)).* |
| **Forensic Watermarking (`S3WM`)** | Unattributed Lossless Screenshot Leakage | Embeds a steganographic `S3WM` payload (`tenant_id` + Unix timestamp + 64-bit keyed BLAKE3 MAC) across blue-channel LSBs (`rust/src/drm/watermark.rs`, $< 0.04\%$ luminance delta). **Limitation:** Because watermark signing currently runs inside the untrusted client binary using a 4-share XOR key (`TODO.md` Item 29.10), watermarks deter casual leaks but do not provide non-repudiable cryptographic proof against an adversary who reverse-engineers the client binary or crops/re-encodes images lossily. |
| **Compile-Time Encrypted Vault & Anti-Debug Checks** | Casual Static Strings Inspection (`strings` / `.rodata` scans) | Encrypts embedded vault files at build time (`rust/build.rs`) with ChaCha20-Poly1305 (`AAD = path.as_bytes()`) and a 4-share XOR split key, guarded by `LD_PRELOAD` / `DYLD_INSERT_LIBRARIES` and Linux `TracerPid` checks (`rust/src/drm/vault.rs`) and `Zeroizing<String>` ephemeral decryption. **Limitation:** Client-side obfuscation on user-controlled hardware/browsers cannot prevent determined reverse engineering, debugger bypasses on non-Linux/WASM targets, or `WebAssembly.Memory` inspection (`TODO.md` Items 28.3 & 29.10). |
| **Dart Heap Plaintext Avoidance** | Accidental Dart GC String Retention During Previews | S3 object previews (`render_drm_viewport_from_payload` / `render_drm_viewport_from_s3_object`, using 8 MiB `Range` Chunk-0 preview for objects `> 64 MiB`) format and rasterize inside Rust `Zeroizing<String>` buffers without marshalling source text into Dart `String` objects. |

---

## 3. Cloud Storage, Transport Security & S3 Protocol Conformance

| Specification | Requirement | Implementation in `s3nomi_app` |
| :--- | :--- | :--- |
| **HTTPS / Loopback Transport & Redirect Gate** | Credential & Ciphertext Transport Protection | `ensure_endpoint_secure_transport()` requires `https://` for all non-loopback gateways (`http://` allowed solely on `127.0.0.0/8`, `[::1]`, `localhost`), disables HTTP `3xx` redirects (`reqwest::redirect::Policy::none()` & `validate_xhr_response_url`), and blocks IPv4/IPv6 link-local/IMDSv1/v2/NAT64 SSRF targets. |
| **S3nomi Bucket & Tenant Naming** | Server-aligned identifier validation | `validate_bucket_name()` enforces `1..=63` UTF-8 bytes (rejecting `.`, `..`, `__batch__`, `__system__`, `/`, `\`, whitespace, and control chars); `validate_tenant_name()` enforces `1..=63` ASCII `[A-Za-z0-9._-]` (no leading `-`, `.`, `..`, or reserved names) and verifies canonical gateway `tenant_id` (`x-s3nomi-tenant-id` / `<Owner><ID>`). |
| **S3nomi Object Key Validation** | Path-traversal & control-character rejection | `validate_object_key()` enforces `1..=1024` UTF-8 bytes and rejects ASCII control characters (`0x00..=0x1F` and `0x7F` DEL), `.` or `..` segments, `".."` substrings anywhere in the key, dot-only keys, and user access to reserved `.s3nomi-vault-canary.v3`. |
| **AWS SigV4 & Multipart / Range Streaming** | Authenticated S3 control & streaming data plane | Pure-Rust `AWS4-HMAC-SHA256` signer (`rust/src/s3_client.rs`) supporting `ListBuckets`, `ListObjectsV2`, `PutObject`, `GetObject` (`Range` + `If-Match` mid-download overwrite protection), `HeadObject`, `DeleteObject`, S3 Multipart Upload (`CreateMultipartUpload` / `UploadPart` / `CompleteMultipartUpload` / RAII `AbortMultipartUpload`), and `GET /_s3nomi/manifest/{bucket}?versions=true`. |
| **Cleartext S3 Metadata Boundary** | Explicit visibility disclosure | Object **payloads** are encrypted (`S3N\x03`); S3 `bucket`, `key` (filenames/folder paths), `tenant_id`, timestamps, framed wire sizes, and `x-amz-meta-*` coordinates are transmitted in cleartext. |

---

## 4. Healthcare & Enterprise Privacy Frameworks (HIPAA, SOC 2, GDPR, CCPA)

| Framework | Mandate / Section | Technical Safeguard Support & Operational Scope in `s3nomi_app` |
| :--- | :--- | :--- |
| **HIPAA Security Rule** | 45 CFR § 164.312(a)(2)(iv) & § 164.312(e)(2)(ii) (Encryption & Decryption); 45 CFR § 164.402 | **Supports Technical Payload-Encryption Safeguards (Not Standalone HIPAA Certification; Metadata Unencrypted).** Client-side ChaCha20-Poly1305 v3 AEAD encrypts object **payload contents** before transmission so payload ciphertexts are unreadable without the client-held vault key. **Critical Healthcare Conditions:** (1) S3 bucket names, object keys/folder paths (filenames), `tenant_id`, timestamps, and file sizes are **not** encrypted — Covered Entities and Business Associates **must never place ePHI, patient names, MRNs, or clinical identifiers in bucket names, folder prefixes, or filenames**; (2) full HIPAA compliance requires organizational administrative/physical safeguards, access/audit controls (45 CFR § 164.308–312), and executed Business Associate Agreements (BAAs) where required. |
| **SOC 2 (AICPA TSC)** | Trust Services Criteria (Security, Confidentiality, Processing Integrity) | **Client-Side Technical Controls Only (Not SOC 2 Audited or Attested).** `s3nomi_app` is open-source client software and has **not** undergone an independent CPA SOC 2 Type I or Type II examination. Its client-side v3 AEAD encryption, Poly1305/BLAKE3 integrity checks, `.s3nomi-vault-canary.v3` key verification, HTTPS/loopback enforcement, and memory zeroization can serve as client-layer technical controls within an organization's broader audited environment. |
| **GDPR (EU 2016/679)** | Art. 5(1)(f) (Confidentiality), Art. 17 (Erasure), Art. 25 (Privacy by Design) | **Supports Technical Privacy Controls (Payload Scope).** Client-side zero-knowledge encryption protects payload contents, and destroying client-held keys provides cryptographic erasure for immutable decentralized P2P ciphertext chunks. Because S3 catalog metadata (`bucket`, `key`, `tenant_id`, timestamps, sizes) is visible to the user-configured gateway, controllers must avoid personal data in S3 keys/bucket names, delete gateway catalog entries via S3 `DeleteObject` / bucket deletion when exercising erasure, and maintain appropriate terms with their gateway operator. |
| **CCPA / CPRA & Apple App Privacy** | Cal. Civ. Code § 1798.100 et seq.; Apple `ITMS-91053` | **Zero Telemetry / Zero Sale.** No personal information is collected, profiled, sold, or shared by the application developers. Local preference storage (`SharedPreferences` / `NSUserDefaults`) and opt-in OS Keychain storage are strictly local to the user's device, and Darwin `PrivacyInfo.xcprivacy` manifests declare `NSPrivacyTracking = false`, `NSPrivacyCollectedDataTypes = []`, and Required Reason APIs `C617.1`, `35F9.1`, and `CA92.1`. |

---

## 5. Digital Accessibility Standards (VPAT Summary)

`s3nomi_app` is engineered to satisfy **WCAG 2.1 Level AA** and targeted **Level AAA** criteria across Material 3, Cupertino, and Fluent UI, with **one documented security exception** for the anti-exfiltration DRM pixel canvas (`SecureCodeView`).

| Standard | Scope | Conformance Status & Documented Security Exception |
| :--- | :--- | :--- |
| **WCAG 2.1 Level AA & Selected AAA** | Cross-Platform Web, Desktop & Mobile UI | **Supports with Documented DRM Security Exception (`SecureCodeView`).**<br>• **Contrast (1.4.3 AA / 1.4.6 AAA):** 6 color presets (`OceanBlue`, `ForestEmerald`, `NordicSlate`, `SunsetAmber`, `RoyalPurple`, `HighContrastMono`) verified at $\ge 7.0:1$ (up to $21.0:1$) text contrast across Light and Dark modes.<br>• **Resize Text (1.4.4 AA):** Fluid `Wrap`/`Flexible`/`LayoutBuilder` layouts verified under $2.0\times$ (200%) text magnification.<br>• **Target Size (2.5.5 AAA):** Primary interactive buttons and controls meet $\ge 48\times 48\text{ dp}$ (`minimumSize`).<br>• **Status Messages (4.1.3 AA):** Dynamic transitions emit live-region updates (`liveRegion: true`) and `AppAccessibility.announce` vocalizations.<br>• **Documented Exception (1.1.1 / 4.1.2 — `SecureCodeView`):** `SecureCodeView` (`lib/src/views/secure_code_view.dart`) intentionally wraps its rasterized code/hex `RawImage` canvas (`drm_dumb_canvas`) in `ExcludeSemantics(excluding: true)` to block accessibility-tree source-code scraping; surrounding viewport status semantics (`drm_viewport_semantics`), file selectors, zoom/split controls, and keyboard navigation remain accessible, and authorized S3 objects can be downloaded/decrypted locally for full screen-reader reading. *(See [`ACCESSIBILITY.md`](ACCESSIBILITY.md)).* |
| **U.S. Section 508** | Rehabilitation Act of 1973 (Revised 508) | **Partially Supports (Supports All Standard Views; `SecureCodeView` DRM Canvas Exception).** Full keyboard operability and screen-reader semantics across Connection, Storage Explorer, Payload Studio, Durability Inspector, Settings, and `SecureCodeView` chrome; verbatim code text inside `drm_dumb_canvas` is excluded by anti-exfiltration design. |
| **EU EN 301 549** | Chapter 9 (Web) & Chapter 11 (Software) | **Partially Supports (Supports All Standard Views; `SecureCodeView` DRM Canvas Exception).** Conforms across standard workflows subject to the documented `ExcludeSemantics` security exception on the DRM pixel canvas. |

---

## 6. Export Administration Regulations (EAR)

- **U.S. Classification:** Open-source cryptographic software implementing standard symmetric/hash primitives (ChaCha20-Poly1305, Argon2id, BLAKE3, HMAC-SHA256; ECCN `5D002` / publicly available open-source encryption software notification scope under 15 C.F.R. § 742.15(b) / § 740.13(e) where applicable; `ITSAppUsesNonExemptEncryption = false` declared in Darwin `Info.plist` for standard OS/open-source exemptions—deployers distributing commercial binaries on App Store Connect remain responsible for verifying jurisdictional export filings).
