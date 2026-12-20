# Security Policy & Cryptographic Architecture

**Product:** S3nomi Client Application (`s3nomi_app`)  
**Parent Gateway:** [S3nomi (`../s3nomi`)](https://s3nomi.net)  
**Storage Layer:** Autonomi Decentralized P2P Network  

---

## 1. Zero-Knowledge Payload Model & Cleartext S3 Metadata Scope

`s3nomi_app` enforces a **Zero-Knowledge (ZK) Object Payload** architecture: all object payload contents are encrypted and authenticated locally on the client before transmission, and neither the S3nomi gateway nor the Autonomi P2P network ever receives plaintext payload bytes, vault passphrases, or derived AEAD keys.

### Cleartext S3 Metadata Boundary (What the Gateway Can See)
Because `s3nomi_app` communicates over the standard path-style AWS S3 REST protocol (`/{bucket}/{key}`) with AWS Signature Version 4 authentication, **S3 routing and catalog metadata are NOT encrypted** and are visible in cleartext to the configured S3nomi gateway operator:
- **S3 Bucket Names (`bucket`)** and **Full Object Keys / Virtual Folder Prefixes (`key`)** — i.e., filenames and directory paths.
- **Authenticated Tenant Identifier (`tenant_id`)** and AWS Access Key ID (`access_key`).
- **Request & Object Modification Timestamps** (`x-amz-date`, `LastModified`, `created_at`).
- **Exact Framed Ciphertext Wire Sizes** (`plaintext_len + 48` bytes for single-chunk payloads $\le 8\text{ MiB}$, or $32 + \text{plaintext\_len} + 16 \cdot K$ bytes across $K$ `8 MiB` v3 STREAM frames) and **Autonomi Commit Coordinates** (`x-amz-meta-datamap`, `x-amz-meta-batch-offset`, `x-amz-meta-file-length`).

> [!WARNING]
> **Never Place Sensitive PII, ePHI, or Confidential Identifiers in Bucket Names, Folder Paths, or Filenames.**
> Zero-knowledge encryption protects **file contents**, not S3 object keys or bucket names. Use opaque or non-identifying object keys (for example, `records/2026/9f4c2b1e.bin` rather than `patients/john-doe-ssn.pdf`) whenever filenames could disclose regulated or sensitive information.

### Core Cryptographic Invariants
1. **Versioned v3 STREAM AEAD Envelope Encryption (`S3N\x03`):**
   - **Algorithm & Wire Format:** ChaCha20-Poly1305 (IETF RFC 8439) in chunked **v3 STREAM** framing (`8 MiB` = `8,388,608`-byte plaintext segments; `chunk_shift = 23`). Chunk 0 prepends an authenticated 32-byte header (`[4B Magic "S3N\x03" || 1B kdf_profile (0x01) || 1B chunk_shift (23) || 2B reserved (0) || 16B CSPRNG Salt || 8B CSPRNG Base Nonce]`) for `48`-byte single-frame overhead, while subsequent chunks (`i >= 1`) emit `[Ciphertext_i || 16B Poly1305 Tag]`.
   - **Header & Anti-Truncation Poly1305 AAD:** Every chunk derives a unique 96-bit nonce `[base_nonce (8B) || ((chunk_index << 1) | is_final)_BE (4B)]` and binds the 37-byte AAD `header_32B || chunk_index_BE_4B || [is_final]` into Poly1305, defeating header tampering, chunk reordering, prefix truncation, and trailing-frame injection. Legacy unversioned v1/v2 envelopes are strictly rejected.
   - **Two-Stage Per-Tenant Key Derivation (KDF):** 256-bit vault master keys are derived once per session off the UI thread from `(passphrase, tenant_id)` using **Argon2id v0x13** (`m = 65,536 KiB` = `64 MiB`, `t = 3`, `p = 1` identically across Native and Web/WASM) salted with a deterministic domain-separated 16-byte tenant salt (`blake3::derive_key("s3nomi-v3-argon2id-tenant-salt", tenant_id.trim())[..16]`; blank `tenant_id` is rejected). Each object derives a unique 256-bit AEAD subkey via keyed **BLAKE3** PRF (`b"s3nomi-v3-envelope-subkey:" || kdf_profile (0x01) || chunk_shift || salt_16B`).
   - **Per-Bucket Vault Canary Verification (`.s3nomi-vault-canary.v3`):** Each initialized bucket stores a hidden v3 STREAM AEAD sentinel bound cryptographically to `(master_key, bucket, tenant_id)` with CSPRNG-salted `tenant_tag` and `key_tag` trailers, preventing accidental passphrase typos on Day 1 and split-key bucket writes on Day 2+.
   - **Guardian Key-Domain Separation (`"m":"guardian_claim"`):** Recovered Guardian claim JSON encodes post-KDF `master_key` under `"m":"guardian_claim"` / `"mk"` (plus optional pre-KDF `"kvk"` for keyless kit/BIP-39 re-export). Recovery Kit import fails closed on Guardian claims to prevent double-KDF vault lockouts; import them strictly via the app's **Import Guardian Claim** action or `s3nomi-cli --guardian-claim <path>`, and mint with explicit `--master-key-file` (post-KDF) or `--keyless-vault-key-file` (pre-KDF) flags.
   - **Salt & Nonce Generation:** Every encrypted object generates a fresh 128-bit (16-byte) CSPRNG object salt and 64-bit (8-byte) CSPRNG STREAM base nonce (`getrandom`). Static nonce reuse is forbidden.
   - **Memory Zeroization & Page Locking (`MlockedSecret32`):** All derived cryptographic keys, passphrase entropy buffers, streaming frame buffers, and payload handles are held in zeroize-protected memory (`zeroize::Zeroize`, `zeroize::Zeroizing`) and scrubbed immediately on drop or via explicit `lock_vault()` / `forget_credentials()` controls. Dedicated 256-bit secret containers (`MlockedSecret32` in `rust/src/crypto_v3/mlock_secret.rs`) use anonymous private `mmap` + `mlock` + `MADV_DONTDUMP` on Unix and `VirtualAlloc` + `VirtualLock` (volatile byte-by-byte wipe + compiler fence before `VirtualUnlock` / `VirtualFree`) on Windows, while secret-bearing UI screens (BIP-39 recovery phrases, pairing codes, kits, and `S3G\x01` Guardian QR/cards) engage reference-counted `SecretScreenProtection` (`WindowManager.LayoutParams.FLAG_SECURE` on Android, resign-active `UIBlurEffect` on iOS, `NSWindow.SharingType.none` on macOS).
   - **Post-Quantum Grover Entropy Margin & 256-Bit Generator (`rust/src/crypto_v3/entropy.rs`):** Layered unstructured 256-bit symmetric primitives (`S3N\x03` / `S3S\x01` / `S3G\x01` `ChaCha20-Poly1305` + `BLAKE3-256` + `self_encryption`) retain $\ge 128$-bit post-quantum security against Grover's $\mathcal{O}(2^{H/2})$ quantum search when backed by $\ge 256$ bits of source entropy. `ConnectionView` provides a 1-click CSPRNG `256`-bit passphrase generator (`generate_quantum_safe_passphrase`, 52 grouped Crockford Base32 symbols) and a non-blocking live Grover margin indicator (`estimate_passphrase_pq_bits`, `< 80` / `80..127` / `>= 128` bits; never trimming non-empty passphrases). Classical shorter passphrases rely on Argon2id (`65,536 KiB`) offline slowdown and remain non-blocking for existing vaults.
2. **Shannon Entropy & Magic-Byte Enforcement ($H \ge 7.9$ bits/byte):**
   - The S3nomi gateway strictly rejects spoofed or unencrypted payloads.
   - `s3nomi_app` runs server-identical pre-flight MIME magic-byte inspection and computes size-scaled Shannon entropy $H$ over the leading `256 KiB` window in pure Rust (`s3nomi_inspection`) prior to transmission:
     $$H = -\sum_{i=0}^{255} p_i \log_2(p_i)$$
   - Payloads failing inspection are encrypted locally via v3 ChaCha20-Poly1305 before upload or locked out in the UI with an explicit security warning badge.
3. **Decentralized Integrity, Out-of-Band P2P Reads & `S3S\x01` Sealed Share Capsules:**
   - Committed downloads stream directly from decentralized Autonomi P2P peers (`rust/src/oob_read/` on Native; `web/pkg-oob/` on Web), enforcing both content-addressed BLAKE3 self-encryption verification and `S3N\x03` Poly1305 AEAD verification (`NonV3BespokeCiphertext` fail-closed on missing `S3N\x03` unless the user explicitly invokes **Download Raw Ciphertext**, which verifies single-part 64-hex BLAKE3 `ETag`).
   - Coordinate archives can be exported as zero-knowledge `S3N\x03`-sealed `.s3nomi-manifest.v3` files for read-only gateway-offline sovereign recovery, and standalone-committed (`batch_offset == 0`) objects opted in at upload time via **Allow Link Sharing (Standalone Sync Commit)** support `S3S\x01` ChaCha20-Poly1305 sealed share capsules (`rust/src/share_links/`, keyed under `"s3nomi-v3-share-capsule-key-v1"` from a 256-bit CSPRNG URL `#fragment` key that is never sent over HTTP). Share creation requires explicit **Raw Ciphertext Share Link** confirmation when the leading 32-byte header probe lacks `b"S3N\x03"`, native **Open Shared Link (Zero-Browser P2P)** streams decrypted/verified files exclusively over native `oob_read` QUIC (`OobReadMode::StrictV3PayloadKey` / `RawCiphertextPassthrough` with zero gateway `GetObject` fallback and zero S3 presigned URLs), and the UI displays high-contrast active-share revocation controls (`AdminDisabled` / `HTTP 451` surfacing) and a mandatory P2P IP OpSec callout.

---

## 2. Threat Model & Defenses

| Threat Vector | Mitigation Strategy | Implementation |
| :--- | :--- | :--- |
| **Plaintext Payload Leakage to Gateway** | Pre-upload Shannon entropy & MIME inspection + v3 AEAD | `S3nomiPayload::is_entropy_valid()`, `s3nomi_inspection`, and `S3nomiSession` enforce v3 encryption prior to S3 transmission |
| **Cleartext S3 Metadata Exposure** | Explicit protocol scope disclosure & in-app filename warnings | `ConnectionView`, `UploadDialog`, and docs warn that `bucket`, `key` (filenames/paths), `tenant_id`, timestamps, and wire sizes are visible to the gateway |
| **Two-Time Pad / Nonce Reuse & Precomputation** | Per-tenant 64 MiB Argon2id salt + per-object CSPRNG salts/base nonces + STREAM counter | `derive_tenant_master_salt()` isolates tenants; `EnvelopeHeaderV3` + `derive_stream_chunk_nonce()` prevent nonce reuse and header/frame tampering |
| **Cleartext Credential Leak / HNDL / Redirect SSRF** | Hybrid PQ TLS 1.3 (`X25519MLKEM768`), strict WebPKI pinning, redirect blocking & IPv4/IPv6 SSRF filters | `ensure_endpoint_secure_transport()` blocks remote `http://` pre-flight; native `rustls` (`aws-lc-rs` `prefer-post-quantum`) negotiates `X25519MLKEM768` (`0x11ec`) and pins `*.s3nomi.net` strictly to TLS 1.3 + `0x11ec` + `webpki-roots` (`0` OS enterprise roots by default, failing closed with `TlsPostQuantumDowngraded`, while explicit opt-in `allow_enterprise_os_roots` displays *"TLS Inspection Active — Post-Quantum Transport Not End-to-End"*); `Policy::none()` & `validate_xhr_response_url()` block `3xx` redirects; loopback bypasses proxies unconditionally; and `validate_endpoint()` blocks link-local, IMDSv1/v2 (`169.254.0.0/16`, `fd00:ec2::254`, `100.100.100.200`), NAT64, and metadata domains |
| **Path Traversal, NTFS Junctions, Case/NFC Collisions & Partial Write Corruption** | Symlink/reparse-free traversal filtering, Protected Owner-Only NTFS DACLs, Unicode NFC + case-folding pre-flight & exclusive atomic `.part` commit | `download_object_to_path()` (`rust/src/transfer_engine/single_transfer.rs`, `rust/src/fs_security.rs`, `rust/src/fs_security/win32_security.rs`, `rust/src/fs_security/collision_guard.rs`, `lib/src/utils/path_collision_guard.dart`, `AtomicPartFile`, and `rust/src/crypto_v3/stream_aead.rs` `decrypt_v3_reader_to_writer`) normalizes trusted-UID system/mount symlinks (`normalize_platform_system_root_path`) while rejecting `..`, `\0`, and user symlinks/reparse points (`O_NOFOLLOW` + `(dev, ino)` on Unix; `FILE_FLAG_OPEN_REPARSE_POINT`, `FILE_ATTRIBUTE_REPARSE_POINT == 0`, and 128-bit `FileIdInfo` on Windows); applies `0600` on Unix and Protected Owner-Only NTFS DACLs (`SE_DACL_PROTECTED` granting current token User SID + `NT AUTHORITY\SYSTEM` + `BUILTIN\Administrators`, stripping `Users`/`Authenticated Users`/`Everyone`) + `FILE_ATTRIBUTE_NOT_CONTENT_INDEXED` + exclusive `share_mode(0)` `.s3nomi.part` staging + `FAT32`/`exFAT` `NonPersistentAclVolume` warnings on Windows (`s3nomi-cli.exe` `<longPathAware>`); sweeps stale mobile `.s3nomi.part*` (`24h` `sweep_stale_part_files`) and iOS `s3nomi_export/` staging files (zero-scrub); runs pre-flight Unicode NFC + case-folding collision detection (`FolderDownloadCoordinator`, `s3nomi-cli sync`) on case-insensitive destinations; authenticates `is_final == 1` before commit; and uses `hard_link` / `RENAME_NOREPLACE` / `RENAME_EXCL` / `O_EXCL` when `overwrite == false` |
| **Memory Extraction, OS Backups & Screen-Capture Leakage** | Page-locked zeroized secrets, Apple private storage/backup exclusion & reference-counted screen protection | `zeroize::Zeroize` on AEAD keys/frames; `MlockedSecret32` (`mlock`/`MADV_DONTDUMP` on Unix, `VirtualAlloc`+`VirtualLock` with volatile wipe before `VirtualUnlock`/`VirtualFree` on Windows); `lock_vault()` / `forget_credentials()`; Web `localStorage` never stores secrets; `ConnectionConfig` redacts secrets; `ios/Runner/Info.plist` sets `UIFileSharingEnabled = false` and `LSSupportsOpeningDocumentsInPlace = false` with private vault/profile/guardian files stored strictly under `Library/Application Support/s3nomi/` (`NSFileProtectionComplete` + `NSURLIsExcludedFromBackupKey = true` + `com.apple.metadata:com_apple_backup_excludeItem`); and `SecretScreenProtection` engages `FLAG_SECURE` (Android), resign-active `UIBlurEffect` (iOS), and `NSWindow.SharingType.none` (macOS) |
| **Windows Native Loader & Self-Update Tampering** | Write-locked detached hybrid-PQ DLL signature check & atomic `<filename>.s3nomi-old.<pid>` swap | `windows/runner/main.cpp` enforces `SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32 \| LOAD_LIBRARY_SEARCH_APPLICATION_DIR)` and verifies write-locked (`FILE_SHARE_READ`) `rust_lib_s3nomi_app.dll.sig` (`Ed25519 + ML-DSA-65`) via `s3nomi_verify_detached_lib_handle`; `rust/src/updater/extract.rs` swaps live Windows `.exe`/`.dll` images via in-directory `<filename>.s3nomi-old.<pid>` rename-aside (`MoveFileExW`) and sweeps stale leftovers on startup |
| **Buffer Overflow / OOM Attacks** | Bounded 8 MiB streaming frames, 64 MiB studio cap, 256 MiB WASM ceiling & 1 GiB Web Blob cap | Multi-GB transfers stream in 8 MiB S3 Multipart / HTTP `Range` (`If-Match`) chunks up to `~80 GiB` (`10,000` parts); shared WASM linear memory caps at `256 MiB` (`4096` pages) |
| **UI Stutter / Heap Duplication** | Opaque pointers across FFI boundary | `RustAutoOpaque` pins payload buffers in Rust linear memory without Dart GC string/byte duplication |

### End-to-End Post-Quantum & Web-Origin Trust Boundaries

1. **Layered Symmetric & P2P Post-Quantum Cryptography:** Client payloads (`S3N\x03`), share capsules (`S3S\x01`), gateway seals (`S3G\x01`), `BLAKE3-256`, and `self_encryption` rely on unstructured 256-bit symmetric primitives ($\ge 128$-bit Grover PQ security with a $\ge 256$-bit source key); native `*.s3nomi.net` TLS enforces `X25519MLKEM768` (`0x11ec`) + WebPKI roots; and Autonomi P2P uses `ML-KEM-768` + `ML-DSA-65`.
2. **External PQ Protocol Boundaries (Not Upgraded by Client Symmetric Cryptography):**
   - **WebPKI ACME X.509 CA Signatures:** Public WebPKI leaf/chain certificates use classical ECDSA/RSA signatures today (HNDL confidentiality is mitigated by ephemeral `X25519MLKEM768` TLS 1.3 + client-side `S3N\x03` AEAD).
   - **Arbitrum L2 Settlement Wallet (`secp256k1`):** Used solely by the gateway for L2 gas/ANT payment settlement; never touches client payload keys.
   - **BYO-CSE External Pre-Encrypted Cipher Choice (`RawCiphertext`):** External CLI cipher strength (`RawCiphertext` mode) is chosen by the caller and outside `s3nomi_app`'s `S3N\x03` key-size guarantees.
3. **Browser Web-Vault Origin Trust Boundary:** Native `s3nomi_app` and `s3nomi-cli` execute locally verified binaries, whereas `https://app.s3nomi.net` trusts web-origin assets at page load unless independently audited against `web-assets-manifest.json` / Autonomi `Pointer` (`s3nomi-cli audit-web`).

---

## 3. Reporting a Vulnerability

We take the security of `s3nomi_app` and the decentralized Autonomi network seriously.

If you believe you have discovered a vulnerability in `s3nomi_app`:
1. **Do not disclose publicly** in GitHub issues or discussions.
2. Report privately via **GitHub Security Advisories** on the repository (or contact **info@s3nomi.net**).
3. Include:
   - Detailed description of the vulnerability.
   - Proof of concept or reproduction steps.
   - Potential impact and affected versions.
4. You will receive an acknowledgment within **24 hours**, followed by remediation updates.
