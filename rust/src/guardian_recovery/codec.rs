//! `S3G\x01` AEAD-sealed Guardian Capsule wire codec, pre-interpolation `share_mac`
//! verification, and ISO/IEC 18004 Alphanumeric QR URI / fragment URI codecs (`40.1`).
//!
//! Binary `.s3nomi-guardian` frame layout (`119..=583` bytes):
//! `[4B magic b"S3G\x01" || 16B set_id || 1B threshold || 1B total || 1B share_index (1..=total)`
//! ` || 32B share_y || 16B share_mac || sealed_claim_ciphertext (48..=512 B)]`
//!
//! `AAD` for `ChaCha20Poly1305` (one-time key `K_rec`, `nonce = [0u8; 12]`):
//! `b"S3G\x01" || set_id (16B) || [threshold, total]`
//!
//! Pre-interpolation `share_mac`:
//! `mac_key = blake3::derive_key("s3nomi-v3-guardian-share-tag", &set_id)`
//! `ct_hash = blake3::hash(sealed_claim_ciphertext)`
//! `share_mac = blake3::keyed_hash(&mac_key, &(header_23B || share_y_32B || ct_hash_32B))[..16]`

use super::gf256::{
    interpolate_at_zero_32, split_secret_32, validate_guardian_quorum, MAX_GUARDIAN_SHARES,
    MIN_GUARDIAN_THRESHOLD,
};
use crate::crypto_v3::ct_eq_bytes;
use crate::errors::S3nomiError;
use crate::local_profile::{
    decode_opaque_qr_base32, encode_opaque_qr_base32, is_strict_rfc4648_base32_token_ci,
    OPAQUE_QR_GUARDIAN_DOMAIN,
};
use crate::s3_utils::{
    ensure_endpoint_secure_transport, validate_bucket_name, validate_tenant_name,
};
use crate::share_links::{decode_base64url_nopad_bounded, encode_base64url_nopad};
use chacha20poly1305::aead::KeyInit;
use chacha20poly1305::{AeadInPlace, ChaCha20Poly1305};
use serde::{Deserialize, Serialize};
use std::fmt;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// 4-byte wire magic prefix identifying an `S3G\x01` Guardian share capsule (`40.1`).
pub const GUARDIAN_SHARE_MAGIC_V1: [u8; 4] = *b"S3G\x01";

/// Byte length of the domain-separated 128-bit `set_id` identifying a Guardian share set.
pub const GUARDIAN_SET_ID_LEN: usize = 16;

/// Byte length of the unauthenticated/MAC-covered 23-byte Guardian frame header:
/// `b"S3G\x01" (4B) || set_id (16B) || threshold (1B) || total (1B) || share_index (1B)`.
pub const GUARDIAN_HEADER_LEN: usize = 23;

/// Byte length of each Shamir share coordinate `y_i` (`32` bytes for 256-bit `K_rec`).
pub const GUARDIAN_SHARE_Y_LEN: usize = 32;

/// Byte length of the pre-interpolation keyed BLAKE3 `share_mac` tag (`16` bytes / 128 bits).
pub const GUARDIAN_SHARE_MAC_LEN: usize = 16;

/// Fixed non-ciphertext framing overhead of an `S3G\x01` frame (`23 + 32 + 16 = 71` bytes).
pub const GUARDIAN_FRAME_OVERHEAD_BYTES: usize =
    GUARDIAN_HEADER_LEN + GUARDIAN_SHARE_Y_LEN + GUARDIAN_SHARE_MAC_LEN;

/// Minimum allowed `sealed_claim_ciphertext` length (`48` bytes).
pub const GUARDIAN_MIN_SEALED_CLAIM_BYTES: usize = 48;

/// Maximum allowed `sealed_claim_ciphertext` length (`512` bytes) so printed QR cards stay compact.
pub const GUARDIAN_MAX_SEALED_CLAIM_BYTES: usize = 512;

/// Minimum valid `.s3nomi-guardian` binary frame length (`119` bytes).
pub const GUARDIAN_MIN_FRAME_BYTES: usize =
    GUARDIAN_FRAME_OVERHEAD_BYTES + GUARDIAN_MIN_SEALED_CLAIM_BYTES;

/// Maximum valid `.s3nomi-guardian` binary frame length (`583` bytes).
pub const GUARDIAN_MAX_FRAME_BYTES: usize =
    GUARDIAN_FRAME_OVERHEAD_BYTES + GUARDIAN_MAX_SEALED_CLAIM_BYTES;

/// Maximum UTF-8 byte length accepted when decoding a textual Guardian share URI input.
pub const GUARDIAN_MAX_TEXT_INPUT_BYTES: usize = 4096;

/// Domain-separated BLAKE3 KDF context deriving `set_id` from a 32-byte CSPRNG seed.
pub const GUARDIAN_SET_ID_KDF_CONTEXT: &str = "s3nomi-v3-guardian-set-id";

/// Domain-separated BLAKE3 KDF context deriving the 256-bit `share_mac` key from `set_id`.
pub const GUARDIAN_SHARE_TAG_KDF_CONTEXT: &str = "s3nomi-v3-guardian-share-tag";

/// Uppercase ISO/IEC 18004 Alphanumeric QR URI prefix (`0-9A-Z:/` only).
pub const GUARDIAN_QR_URI_PREFIX: &str = "S3NOMI://GUARDIAN/V1/";

/// Secondary `base64url_nopad` fragment URI prefix accepted on decode.
pub const GUARDIAN_FRAGMENT_URI_PREFIX: &str = "s3nomi://guardian/v1#";

const CLAIM_JSON_VERSION_V1: u8 = 1;
const CLAIM_JSON_MODE_LEGACY_CLAIM: &str = "claim";
pub const CLAIM_JSON_MODE_GUARDIAN_CLAIM: &str = "guardian_claim";
const BASE32_UPPER_ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

/// Vault object-key path obfuscation mode stored inside the sealed Guardian claim (`40.1`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum GuardianPathMode {
    #[default]
    Siv,
    Cleartext,
}

impl Zeroize for GuardianPathMode {
    fn zeroize(&mut self) {
        *self = Self::Siv;
    }
}

impl GuardianPathMode {
    pub const fn as_wire_str(self) -> &'static str {
        match self {
            Self::Siv => "siv",
            Self::Cleartext => "cleartext",
        }
    }

    pub fn from_wire_str(raw: &str) -> Result<Self, S3nomiError> {
        match raw {
            "siv" => Ok(Self::Siv),
            "cleartext" => Ok(Self::Cleartext),
            _ => Err(S3nomiError::guardian_share_corrupt(
                "Invalid guardian claim path mode (expected 'siv' or 'cleartext')",
            )),
        }
    }
}

/// Decrypted canonical vault claim restored from `>= T` `S3G\x01` Guardian shares (`40.1`, `44.1`).
///
/// Key-domain invariant (`44.1`):
/// - `vault_key` always stores the **post-KDF** `master_key` (`mk` on the wire).
/// - `keyless_vault_key`, when minted from a keyless session, stores the **pre-KDF**
///   keyless vault key (`kvk` on the wire) so post-recovery Complete Recovery Kit export
///   and 24-word BIP-39 display work without confusing it with `master_key`.
#[derive(Clone, Default, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct GuardianClaimPayloadV1 {
    pub endpoint: String,
    pub tenant: String,
    pub bucket: String,
    pub access_key: String,
    pub secret_key: String,
    pub vault_key: [u8; 32],
    pub keyless_vault_key: Option<[u8; 32]>,
    pub path_mode: GuardianPathMode,
}

impl fmt::Debug for GuardianClaimPayloadV1 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GuardianClaimPayloadV1")
            .field("endpoint", &self.endpoint)
            .field("tenant", &self.tenant)
            .field("bucket", &self.bucket)
            .field("access_key", &"***REDACTED***")
            .field("secret_key", &"***REDACTED***")
            .field("vault_key", &"***REDACTED***")
            .field(
                "keyless_vault_key",
                &self.keyless_vault_key.as_ref().map(|_| "***REDACTED***"),
            )
            .field("path_mode", &self.path_mode)
            .finish()
    }
}

#[derive(Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
struct GuardianClaimWireJsonV2 {
    v: u8,
    m: String,
    ep: String,
    tid: String,
    bkt: String,
    ak: String,
    sk: String,
    mk: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    kvk: Option<String>,
    pm: String,
}

#[derive(Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
struct LegacyGuardianClaimWireJsonV1 {
    v: u8,
    m: String,
    ep: String,
    tid: String,
    bkt: String,
    ak: String,
    sk: String,
    vk: String,
    pm: String,
}

fn decode_vault_key_field(raw_vk: &str) -> Result<Zeroizing<[u8; 32]>, S3nomiError> {
    let trimmed = raw_vk.trim();
    if trimmed.len() == 43 {
        let bytes = decode_base64url_nopad_bounded(trimmed, 32).map_err(|_| {
            S3nomiError::guardian_share_corrupt("Malformed base64url vault key in guardian claim")
        })?;
        if bytes.len() != 32 {
            return Err(S3nomiError::guardian_share_corrupt(
                "Decoded guardian vault key must be exactly 32 bytes",
            ));
        }
        let mut out = Zeroizing::new([0u8; 32]);
        out.copy_from_slice(&bytes);
        if ct_eq_bytes(&out, &[0u8; 32]) {
            return Err(S3nomiError::guardian_share_corrupt(
                "All-zero vault key in guardian claim is rejected",
            ));
        }
        return Ok(out);
    }

    Err(S3nomiError::guardian_share_corrupt(
        "Guardian claim vault key must be 43-char base64url_nopad",
    ))
}

impl GuardianClaimPayloadV1 {
    /// Validates all fields of the vault claim without modifying case sensitivity.
    pub fn validate(&self) -> Result<(), S3nomiError> {
        let ep_trimmed = self.endpoint.trim();
        if ep_trimmed != self.endpoint {
            return Err(S3nomiError::invalid_endpoint(
                "Endpoint cannot have leading or trailing whitespace",
            ));
        }
        ensure_endpoint_secure_transport(&self.endpoint)?;

        if self.tenant != self.tenant.trim() {
            return Err(S3nomiError::invalid_tenant_name(
                "Tenant ID cannot have leading or trailing whitespace",
            ));
        }
        validate_tenant_name(&self.tenant)?;

        if self.bucket != self.bucket.trim() {
            return Err(S3nomiError::invalid_bucket_name(
                "Bucket name cannot have leading or trailing whitespace",
            ));
        }
        validate_bucket_name(&self.bucket)?;

        let has_forbidden_cred_char = |c: char| {
            c.is_control()
                || crate::s3_utils::is_unicode_bidi_control(c)
                || crate::s3_utils::is_zero_width_spoof_char(c)
        };
        if self.access_key.trim().is_empty()
            || self.access_key.chars().any(has_forbidden_cred_char)
            || self.secret_key.trim().is_empty()
            || self.secret_key.chars().any(has_forbidden_cred_char)
        {
            return Err(S3nomiError::auth_failed(
                "Guardian claim access_key and secret_key must be non-empty without control, bidi, or zero-width characters",
            ));
        }

        if ct_eq_bytes(&self.vault_key, &[0u8; 32]) {
            return Err(S3nomiError::missing_vault_key(
                "Guardian claim master_key cannot be all zeros",
            ));
        }

        if let Some(ref kvk) = self.keyless_vault_key {
            if ct_eq_bytes(kvk, &[0u8; 32]) {
                return Err(S3nomiError::missing_vault_key(
                    "Guardian claim keyless_vault_key cannot be all zeros",
                ));
            }
            let expected_mk = Zeroizing::new(crate::crypto_v3::derive_master_key_from_vault_key(
                kvk,
                &self.tenant,
            )?);
            if !ct_eq_bytes(&expected_mk, &self.vault_key) {
                return Err(S3nomiError::guardian_share_corrupt(
                    "Guardian claim keyless_vault_key (kvk) does not derive master_key (mk) for tenant",
                ));
            }
        }

        Ok(())
    }

    /// Serializes this claim into canonical compact Guardian JSON inside `Zeroizing<Vec<u8>>`:
    /// `{"v":1,"m":"guardian_claim","ep":...,"tid":...,"bkt":...,"ak":...,"sk":...,"mk":...,"kvk"?:...,"pm":"siv"|"cleartext"}`.
    ///
    /// Uses `"m":"guardian_claim"` and `"mk"` (never `"m":"claim"` / `"vk"`) so Complete Recovery
    /// Kit importers can never mistake a post-KDF `master_key` for a pre-KDF keyless `vk` (`44.1`).
    pub fn to_canonical_claim_json(&self) -> Result<Zeroizing<Vec<u8>>, S3nomiError> {
        self.validate()?;
        let mk_b64 = encode_base64url_nopad(&self.vault_key)?;
        let kvk_b64 = match self.keyless_vault_key {
            Some(ref kvk) => Some(encode_base64url_nopad(kvk)?.to_string()),
            None => None,
        };
        let wire = GuardianClaimWireJsonV2 {
            v: CLAIM_JSON_VERSION_V1,
            m: CLAIM_JSON_MODE_GUARDIAN_CLAIM.to_string(),
            ep: self.endpoint.clone(),
            tid: self.tenant.clone(),
            bkt: self.bucket.clone(),
            ak: self.access_key.clone(),
            sk: self.secret_key.clone(),
            mk: mk_b64.to_string(),
            kvk: kvk_b64,
            pm: self.path_mode.as_wire_str().to_string(),
        };
        let bytes = Zeroizing::new(serde_json::to_vec(&wire).map_err(|e| {
            S3nomiError::internal(format!("Failed serializing guardian claim JSON: {e}"))
        })?);
        Ok(bytes)
    }

    /// Parses and validates a **strict** standalone Guardian claim JSON (`v = 1, m = "guardian_claim"`).
    ///
    /// Rejects `"m":"claim"` Recovery Kits so callers importing a post-KDF Guardian `-o` file can
    /// never silently accept a pre-KDF Complete Recovery Kit (`44.1`).
    pub fn from_guardian_claim_json_strict(raw: &[u8]) -> Result<Self, S3nomiError> {
        let mut parsed: GuardianClaimWireJsonV2 = serde_json::from_slice(raw).map_err(|_| {
            S3nomiError::guardian_share_corrupt(
                "Guardian claim payload must use {\"v\":1,\"m\":\"guardian_claim\",...,\"mk\":...} format (use Recovery Kit import for {\"m\":\"claim\",\"vk\":...} kits)",
            )
        })?;
        if parsed.v != CLAIM_JSON_VERSION_V1 || parsed.m != CLAIM_JSON_MODE_GUARDIAN_CLAIM {
            return Err(S3nomiError::guardian_share_corrupt(
                "Unsupported guardian claim version or mode tag (expected v=1, m=\"guardian_claim\")",
            ));
        }
        let mk_guard = decode_vault_key_field(&parsed.mk)?;
        let keyless_vault_key = match parsed.kvk.as_deref() {
            Some(raw_kvk) => Some(*decode_vault_key_field(raw_kvk)?),
            None => None,
        };
        let path_mode = GuardianPathMode::from_wire_str(&parsed.pm)?;
        let claim = Self {
            endpoint: std::mem::take(&mut parsed.ep),
            tenant: std::mem::take(&mut parsed.tid),
            bucket: std::mem::take(&mut parsed.bkt),
            access_key: std::mem::take(&mut parsed.ak),
            secret_key: std::mem::take(&mut parsed.sk),
            vault_key: *mk_guard,
            keyless_vault_key,
            path_mode,
        };
        claim
            .validate()
            .map_err(|e| S3nomiError::guardian_share_corrupt(e.message))?;
        Ok(claim)
    }

    /// Parses and validates a decrypted `S3G\x01`-sealed Guardian claim payload.
    ///
    /// Accepts the unambiguous `v = 1, m = "guardian_claim"` format (`mk` + optional `kvk`) as
    /// well as legacy `S3G\x01`-contained `v = 1, m = "claim"` (`vk`) frames minted prior to `44.1`.
    pub fn from_canonical_claim_json(raw: &[u8]) -> Result<Self, S3nomiError> {
        #[derive(Deserialize)]
        struct ModePeek {
            #[serde(default)]
            m: String,
        }
        let is_v2_guardian_mode = serde_json::from_slice::<ModePeek>(raw)
            .map(|p| p.m == CLAIM_JSON_MODE_GUARDIAN_CLAIM)
            .unwrap_or(false);
        if is_v2_guardian_mode {
            return Self::from_guardian_claim_json_strict(raw);
        }
        let mut parsed: LegacyGuardianClaimWireJsonV1 =
            serde_json::from_slice(raw).map_err(|_| {
                S3nomiError::guardian_share_corrupt(
                    "Decrypted guardian claim payload is malformed JSON or has unknown fields",
                )
            })?;
        if parsed.v != CLAIM_JSON_VERSION_V1 || parsed.m != CLAIM_JSON_MODE_LEGACY_CLAIM {
            return Err(S3nomiError::guardian_share_corrupt(
                "Unsupported guardian claim version or mode tag",
            ));
        }
        let mk_guard = decode_vault_key_field(&parsed.vk)?;
        let path_mode = GuardianPathMode::from_wire_str(&parsed.pm)?;

        let claim = Self {
            endpoint: std::mem::take(&mut parsed.ep),
            tenant: std::mem::take(&mut parsed.tid),
            bucket: std::mem::take(&mut parsed.bkt),
            access_key: std::mem::take(&mut parsed.ak),
            secret_key: std::mem::take(&mut parsed.sk),
            vault_key: *mk_guard,
            keyless_vault_key: None,
            path_mode,
        };
        claim
            .validate()
            .map_err(|e| S3nomiError::guardian_share_corrupt(e.message))?;
        Ok(claim)
    }
}

/// Macro-free structural view over a raw `S3G\x01` Guardian share wire frame (`SPECIFICATION.md §11.3`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ParsedGuardianShareFrameV1<'a> {
    pub set_id: &'a [u8; GUARDIAN_SET_ID_LEN],
    pub threshold: u8,
    pub total: u8,
    pub share_index: u8,
    pub share_y: &'a [u8; GUARDIAN_SHARE_Y_LEN],
    pub share_mac: &'a [u8; GUARDIAN_SHARE_MAC_LEN],
    pub sealed_claim_ciphertext: &'a [u8],
}

/// Pure structural parser for an `S3G\x01` Guardian share wire frame (`119..=583` bytes).
///
/// Uses explicit fixed-offset slice arithmetic without derive macros, enforcing magic `S3G\x01`,
/// `2 <= threshold <= total <= 5`, and `1 <= share_index <= total`.
pub fn parse_guardian_share_v1_frame(
    buf: &[u8],
) -> Result<ParsedGuardianShareFrameV1<'_>, S3nomiError> {
    if buf.len() < GUARDIAN_MIN_FRAME_BYTES || buf.len() > GUARDIAN_MAX_FRAME_BYTES {
        return Err(S3nomiError::guardian_share_corrupt(format!(
            "Guardian share frame size ({} bytes) outside valid {GUARDIAN_MIN_FRAME_BYTES}..={GUARDIAN_MAX_FRAME_BYTES} byte bounds",
            buf.len()
        )));
    }
    if buf[0..4] != GUARDIAN_SHARE_MAGIC_V1 {
        return Err(S3nomiError::guardian_share_corrupt(
            "Invalid guardian share magic header (expected S3G\\x01)",
        ));
    }
    let threshold = buf[20];
    let total = buf[21];
    let share_index = buf[22];
    validate_guardian_quorum(threshold, total)?;
    if share_index < 1 || share_index > total {
        return Err(S3nomiError::guardian_share_corrupt(format!(
            "Guardian share index #{share_index} out of bounds for 1..={total}"
        )));
    }

    let set_id: &[u8; GUARDIAN_SET_ID_LEN] = buf[4..20].try_into().map_err(|_| {
        S3nomiError::guardian_share_corrupt("Failed extracting 16-byte guardian set_id")
    })?;
    let share_y: &[u8; GUARDIAN_SHARE_Y_LEN] = buf[23..55].try_into().map_err(|_| {
        S3nomiError::guardian_share_corrupt("Failed extracting 32-byte guardian share_y")
    })?;
    let share_mac: &[u8; GUARDIAN_SHARE_MAC_LEN] = buf[55..71].try_into().map_err(|_| {
        S3nomiError::guardian_share_corrupt("Failed extracting 16-byte guardian share_mac")
    })?;
    let sealed_claim_ciphertext = &buf[GUARDIAN_FRAME_OVERHEAD_BYTES..];

    Ok(ParsedGuardianShareFrameV1 {
        set_id,
        threshold,
        total,
        share_index,
        share_y,
        share_mac,
        sealed_claim_ciphertext,
    })
}

/// Formats the 4-hex human visual Guardian Set badge (e.g. `"#A4F9"`).
#[inline]
pub fn set_badge_hex(set_id: &[u8; GUARDIAN_SET_ID_LEN]) -> String {
    format!("#{:02X}{:02X}", set_id[0], set_id[1])
}

/// Computes the 16-byte pre-interpolation `share_mac` tag over
/// `header_23B || share_y_32B || blake3(sealed_claim_ciphertext)`.
pub fn compute_guardian_share_mac(
    header_23b: &[u8; GUARDIAN_HEADER_LEN],
    share_y: &[u8; GUARDIAN_SHARE_Y_LEN],
    sealed_claim_ciphertext: &[u8],
) -> [u8; GUARDIAN_SHARE_MAC_LEN] {
    let mut set_id = [0u8; GUARDIAN_SET_ID_LEN];
    set_id.copy_from_slice(&header_23b[4..20]);
    let mut mac_key = Zeroizing::new(blake3::derive_key(GUARDIAN_SHARE_TAG_KDF_CONTEXT, &set_id));
    let ct_hash = blake3::hash(sealed_claim_ciphertext);

    let mut hasher = blake3::Hasher::new_keyed(&mac_key);
    hasher.update(header_23b);
    hasher.update(share_y);
    hasher.update(ct_hash.as_bytes());
    let mut full = hasher.finalize();
    hasher.zeroize();
    mac_key.zeroize();

    let mut tag = [0u8; GUARDIAN_SHARE_MAC_LEN];
    tag.copy_from_slice(&full.as_bytes()[..GUARDIAN_SHARE_MAC_LEN]);
    full.zeroize();
    tag
}

/// Builds the 22-byte AEAD Associated Data: `b"S3G\x01" || set_id (16B) || [threshold, total]`.
#[inline]
fn build_guardian_aead_aad(
    set_id: &[u8; GUARDIAN_SET_ID_LEN],
    threshold: u8,
    total: u8,
) -> [u8; 22] {
    let mut aad = [0u8; 22];
    aad[0..4].copy_from_slice(&GUARDIAN_SHARE_MAGIC_V1);
    aad[4..20].copy_from_slice(set_id);
    aad[20] = threshold;
    aad[21] = total;
    aad
}

/// Encodes raw bytes into canonical uppercase RFC 4648 §6 Base32 without `'='` padding.
pub fn encode_rfc4648_base32_upper_nopad(bytes: &[u8]) -> String {
    let out_len = (bytes.len().saturating_mul(8)).div_ceil(5);
    let mut out = String::with_capacity(out_len);

    let mut idx = 0usize;
    while idx + 5 <= bytes.len() {
        let b0 = bytes[idx];
        let b1 = bytes[idx + 1];
        let b2 = bytes[idx + 2];
        let b3 = bytes[idx + 3];
        let b4 = bytes[idx + 4];
        out.push(BASE32_UPPER_ALPHABET[(b0 >> 3) as usize] as char);
        out.push(BASE32_UPPER_ALPHABET[(((b0 & 0x07) << 2) | (b1 >> 6)) as usize] as char);
        out.push(BASE32_UPPER_ALPHABET[((b1 >> 1) & 0x1f) as usize] as char);
        out.push(BASE32_UPPER_ALPHABET[(((b1 & 0x01) << 4) | (b2 >> 4)) as usize] as char);
        out.push(BASE32_UPPER_ALPHABET[(((b2 & 0x0f) << 1) | (b3 >> 7)) as usize] as char);
        out.push(BASE32_UPPER_ALPHABET[((b3 >> 2) & 0x1f) as usize] as char);
        out.push(BASE32_UPPER_ALPHABET[(((b3 & 0x03) << 3) | (b4 >> 5)) as usize] as char);
        out.push(BASE32_UPPER_ALPHABET[(b4 & 0x1f) as usize] as char);
        idx += 5;
    }

    let rem = bytes.len() - idx;
    match rem {
        0 => {}
        1 => {
            let b0 = bytes[idx];
            out.push(BASE32_UPPER_ALPHABET[(b0 >> 3) as usize] as char);
            out.push(BASE32_UPPER_ALPHABET[((b0 & 0x07) << 2) as usize] as char);
        }
        2 => {
            let b0 = bytes[idx];
            let b1 = bytes[idx + 1];
            out.push(BASE32_UPPER_ALPHABET[(b0 >> 3) as usize] as char);
            out.push(BASE32_UPPER_ALPHABET[(((b0 & 0x07) << 2) | (b1 >> 6)) as usize] as char);
            out.push(BASE32_UPPER_ALPHABET[((b1 >> 1) & 0x1f) as usize] as char);
            out.push(BASE32_UPPER_ALPHABET[((b1 & 0x01) << 4) as usize] as char);
        }
        3 => {
            let b0 = bytes[idx];
            let b1 = bytes[idx + 1];
            let b2 = bytes[idx + 2];
            out.push(BASE32_UPPER_ALPHABET[(b0 >> 3) as usize] as char);
            out.push(BASE32_UPPER_ALPHABET[(((b0 & 0x07) << 2) | (b1 >> 6)) as usize] as char);
            out.push(BASE32_UPPER_ALPHABET[((b1 >> 1) & 0x1f) as usize] as char);
            out.push(BASE32_UPPER_ALPHABET[(((b1 & 0x01) << 4) | (b2 >> 4)) as usize] as char);
            out.push(BASE32_UPPER_ALPHABET[((b2 & 0x0f) << 1) as usize] as char);
        }
        4 => {
            let b0 = bytes[idx];
            let b1 = bytes[idx + 1];
            let b2 = bytes[idx + 2];
            let b3 = bytes[idx + 3];
            out.push(BASE32_UPPER_ALPHABET[(b0 >> 3) as usize] as char);
            out.push(BASE32_UPPER_ALPHABET[(((b0 & 0x07) << 2) | (b1 >> 6)) as usize] as char);
            out.push(BASE32_UPPER_ALPHABET[((b1 >> 1) & 0x1f) as usize] as char);
            out.push(BASE32_UPPER_ALPHABET[(((b1 & 0x01) << 4) | (b2 >> 4)) as usize] as char);
            out.push(BASE32_UPPER_ALPHABET[(((b2 & 0x0f) << 1) | (b3 >> 7)) as usize] as char);
            out.push(BASE32_UPPER_ALPHABET[((b3 >> 2) & 0x1f) as usize] as char);
            out.push(BASE32_UPPER_ALPHABET[((b3 & 0x03) << 3) as usize] as char);
        }
        _ => unreachable!(),
    }

    out
}

#[inline]
fn decode_base32_quintet_ci(byte: u8) -> Option<u8> {
    match byte {
        b'A'..=b'Z' => Some(byte - b'A'),
        b'a'..=b'z' => Some(byte - b'a'),
        b'2'..=b'7' => Some(byte - b'2' + 26),
        _ => None,
    }
}

/// Case-insensitively decodes canonical RFC 4648 §6 unpadded Base32 up to `max_decoded_bytes`.
pub fn decode_rfc4648_base32_nopad_bounded(
    encoded: &str,
    max_decoded_bytes: usize,
) -> Result<Zeroizing<Vec<u8>>, S3nomiError> {
    let src = encoded.as_bytes();
    let rem = src.len() % 8;
    let tail_bytes = match rem {
        0 => 0usize,
        2 => 1usize,
        4 => 2usize,
        5 => 3usize,
        7 => 4usize,
        _ => {
            return Err(S3nomiError::guardian_share_corrupt(
                "Malformed RFC 4648 Base32 guardian token length",
            ));
        }
    };
    let decoded_len = (src.len() / 8) * 5 + tail_bytes;
    if decoded_len > max_decoded_bytes {
        return Err(S3nomiError::guardian_share_corrupt(format!(
            "Decoded guardian share payload ({decoded_len} bytes) exceeds {max_decoded_bytes}-byte limit"
        )));
    }

    let mut out_raw = Vec::new();
    if decoded_len > 0 && out_raw.try_reserve_exact(decoded_len).is_err() {
        return Err(S3nomiError::object_too_large_for_buffer(
            "Unable to reserve Base32 decode buffer",
        ));
    }
    let mut out = Zeroizing::new(out_raw);

    let full_groups = src.len() / 8;
    for g in 0..full_groups {
        let base = g * 8;
        let q0 = decode_base32_quintet_ci(src[base])
            .ok_or_else(|| S3nomiError::guardian_share_corrupt("Invalid Base32 character"))?;
        let q1 = decode_base32_quintet_ci(src[base + 1])
            .ok_or_else(|| S3nomiError::guardian_share_corrupt("Invalid Base32 character"))?;
        let q2 = decode_base32_quintet_ci(src[base + 2])
            .ok_or_else(|| S3nomiError::guardian_share_corrupt("Invalid Base32 character"))?;
        let q3 = decode_base32_quintet_ci(src[base + 3])
            .ok_or_else(|| S3nomiError::guardian_share_corrupt("Invalid Base32 character"))?;
        let q4 = decode_base32_quintet_ci(src[base + 4])
            .ok_or_else(|| S3nomiError::guardian_share_corrupt("Invalid Base32 character"))?;
        let q5 = decode_base32_quintet_ci(src[base + 5])
            .ok_or_else(|| S3nomiError::guardian_share_corrupt("Invalid Base32 character"))?;
        let q6 = decode_base32_quintet_ci(src[base + 6])
            .ok_or_else(|| S3nomiError::guardian_share_corrupt("Invalid Base32 character"))?;
        let q7 = decode_base32_quintet_ci(src[base + 7])
            .ok_or_else(|| S3nomiError::guardian_share_corrupt("Invalid Base32 character"))?;

        out.push((q0 << 3) | (q1 >> 2));
        out.push((q1 << 6) | (q2 << 1) | (q3 >> 4));
        out.push((q3 << 4) | (q4 >> 1));
        out.push((q4 << 7) | (q5 << 2) | (q6 >> 3));
        out.push((q6 << 5) | q7);
    }

    let tail = full_groups * 8;
    match rem {
        0 => {}
        2 => {
            let q0 = decode_base32_quintet_ci(src[tail])
                .ok_or_else(|| S3nomiError::guardian_share_corrupt("Invalid Base32 character"))?;
            let q1 = decode_base32_quintet_ci(src[tail + 1])
                .ok_or_else(|| S3nomiError::guardian_share_corrupt("Invalid Base32 character"))?;
            if (q1 & 0x03) != 0 {
                return Err(S3nomiError::guardian_share_corrupt(
                    "Non-canonical trailing bits in Base32 guardian token",
                ));
            }
            out.push((q0 << 3) | (q1 >> 2));
        }
        4 => {
            let q0 = decode_base32_quintet_ci(src[tail])
                .ok_or_else(|| S3nomiError::guardian_share_corrupt("Invalid Base32 character"))?;
            let q1 = decode_base32_quintet_ci(src[tail + 1])
                .ok_or_else(|| S3nomiError::guardian_share_corrupt("Invalid Base32 character"))?;
            let q2 = decode_base32_quintet_ci(src[tail + 2])
                .ok_or_else(|| S3nomiError::guardian_share_corrupt("Invalid Base32 character"))?;
            let q3 = decode_base32_quintet_ci(src[tail + 3])
                .ok_or_else(|| S3nomiError::guardian_share_corrupt("Invalid Base32 character"))?;
            if (q3 & 0x0f) != 0 {
                return Err(S3nomiError::guardian_share_corrupt(
                    "Non-canonical trailing bits in Base32 guardian token",
                ));
            }
            out.push((q0 << 3) | (q1 >> 2));
            out.push((q1 << 6) | (q2 << 1) | (q3 >> 4));
        }
        5 => {
            let q0 = decode_base32_quintet_ci(src[tail])
                .ok_or_else(|| S3nomiError::guardian_share_corrupt("Invalid Base32 character"))?;
            let q1 = decode_base32_quintet_ci(src[tail + 1])
                .ok_or_else(|| S3nomiError::guardian_share_corrupt("Invalid Base32 character"))?;
            let q2 = decode_base32_quintet_ci(src[tail + 2])
                .ok_or_else(|| S3nomiError::guardian_share_corrupt("Invalid Base32 character"))?;
            let q3 = decode_base32_quintet_ci(src[tail + 3])
                .ok_or_else(|| S3nomiError::guardian_share_corrupt("Invalid Base32 character"))?;
            let q4 = decode_base32_quintet_ci(src[tail + 4])
                .ok_or_else(|| S3nomiError::guardian_share_corrupt("Invalid Base32 character"))?;
            if (q4 & 0x01) != 0 {
                return Err(S3nomiError::guardian_share_corrupt(
                    "Non-canonical trailing bits in Base32 guardian token",
                ));
            }
            out.push((q0 << 3) | (q1 >> 2));
            out.push((q1 << 6) | (q2 << 1) | (q3 >> 4));
            out.push((q3 << 4) | (q4 >> 1));
        }
        7 => {
            let q0 = decode_base32_quintet_ci(src[tail])
                .ok_or_else(|| S3nomiError::guardian_share_corrupt("Invalid Base32 character"))?;
            let q1 = decode_base32_quintet_ci(src[tail + 1])
                .ok_or_else(|| S3nomiError::guardian_share_corrupt("Invalid Base32 character"))?;
            let q2 = decode_base32_quintet_ci(src[tail + 2])
                .ok_or_else(|| S3nomiError::guardian_share_corrupt("Invalid Base32 character"))?;
            let q3 = decode_base32_quintet_ci(src[tail + 3])
                .ok_or_else(|| S3nomiError::guardian_share_corrupt("Invalid Base32 character"))?;
            let q4 = decode_base32_quintet_ci(src[tail + 4])
                .ok_or_else(|| S3nomiError::guardian_share_corrupt("Invalid Base32 character"))?;
            let q5 = decode_base32_quintet_ci(src[tail + 5])
                .ok_or_else(|| S3nomiError::guardian_share_corrupt("Invalid Base32 character"))?;
            let q6 = decode_base32_quintet_ci(src[tail + 6])
                .ok_or_else(|| S3nomiError::guardian_share_corrupt("Invalid Base32 character"))?;
            if (q6 & 0x07) != 0 {
                return Err(S3nomiError::guardian_share_corrupt(
                    "Non-canonical trailing bits in Base32 guardian token",
                ));
            }
            out.push((q0 << 3) | (q1 >> 2));
            out.push((q1 << 6) | (q2 << 1) | (q3 >> 4));
            out.push((q3 << 4) | (q4 >> 1));
            out.push((q4 << 7) | (q5 << 2) | (q6 >> 3));
        }
        _ => unreachable!(),
    }

    Ok(out)
}

/// Encodes a raw `S3G\x01` binary frame into a scheme-free, brand-free uppercase RFC 4648 Base32
/// no-pad (`A-Z2-7`) opaque QR payload over a stream-masked, BLAKE3-authenticated frame.
///
/// Even Base32-decoding the QR string reveals only uniform high-entropy ciphertext with zero
/// magic bytes, URLs, product names, or JSON keys.
pub fn encode_guardian_share_qr_uri(wire: &[u8]) -> String {
    let mut encoded = encode_opaque_qr_base32(wire, OPAQUE_QR_GUARDIAN_DOMAIN);
    std::mem::take(&mut *encoded)
}

/// Encodes a raw `S3G\x01` binary frame into `s3nomi://guardian/v1#<base64url_nopad>`.
pub fn encode_guardian_share_fragment_uri(wire: &[u8]) -> Result<Zeroizing<String>, S3nomiError> {
    let b64 = encode_base64url_nopad(wire)?;
    Ok(Zeroizing::new(format!(
        "{GUARDIAN_FRAGMENT_URI_PREFIX}{}",
        b64.as_str()
    )))
}

/// Verified single `S3G\x01` Guardian share card with zeroizing storage and secret-redacting `Debug`.
#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct GuardianShareCardV1 {
    pub set_id: [u8; GUARDIAN_SET_ID_LEN],
    pub set_badge: String,
    pub threshold: u8,
    pub total: u8,
    pub share_index: u8,
    pub wire: Vec<u8>,
    pub qr_uri: String,
    pub fragment_uri: String,
}

impl fmt::Debug for GuardianShareCardV1 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GuardianShareCardV1")
            .field("set_badge", &self.set_badge)
            .field("threshold", &self.threshold)
            .field("total", &self.total)
            .field("share_index", &self.share_index)
            .field("wire_len", &self.wire.len())
            .field("qr_uri", &"***REDACTED***")
            .field("fragment_uri", &"***REDACTED***")
            .finish()
    }
}

/// Minted `T`-of-`N` `S3G\x01` Guardian Share Set (`40.1`).
#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct MintedGuardianSetV1 {
    pub set_id: [u8; GUARDIAN_SET_ID_LEN],
    pub set_badge: String,
    pub threshold: u8,
    pub total: u8,
    pub k_rec: [u8; 32],
    pub shares: Vec<GuardianShareCardV1>,
}

impl fmt::Debug for MintedGuardianSetV1 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MintedGuardianSetV1")
            .field("set_badge", &self.set_badge)
            .field("threshold", &self.threshold)
            .field("total", &self.total)
            .field("k_rec", &"***REDACTED***")
            .field("shares_count", &self.shares.len())
            .finish()
    }
}

/// Verifies frame structure and constant-time pre-interpolation `share_mac`, building a
/// canonical [`GuardianShareCardV1`].
fn build_verified_card_from_wire(
    wire_bytes: Zeroizing<Vec<u8>>,
) -> Result<GuardianShareCardV1, S3nomiError> {
    let parsed = parse_guardian_share_v1_frame(&wire_bytes)?;
    let header_23b: &[u8; GUARDIAN_HEADER_LEN] = wire_bytes[0..GUARDIAN_HEADER_LEN]
        .try_into()
        .map_err(|_| S3nomiError::guardian_share_corrupt("Malformed 23-byte guardian header"))?;

    let mut expected_mac =
        compute_guardian_share_mac(header_23b, parsed.share_y, parsed.sealed_claim_ciphertext);
    let mac_ok = ct_eq_bytes(parsed.share_mac, &expected_mac);
    expected_mac.zeroize();
    if !mac_ok {
        return Err(S3nomiError::guardian_share_corrupt(
            "Guardian share authentication tag (share_mac) verification failed",
        ));
    }

    let set_id = *parsed.set_id;
    let set_badge = set_badge_hex(&set_id);
    let threshold = parsed.threshold;
    let total = parsed.total;
    let share_index = parsed.share_index;
    let qr_uri = encode_guardian_share_qr_uri(&wire_bytes);
    let fragment_uri = encode_guardian_share_fragment_uri(&wire_bytes)?;

    Ok(GuardianShareCardV1 {
        set_id,
        set_badge,
        threshold,
        total,
        share_index,
        wire: wire_bytes.to_vec(),
        qr_uri,
        fragment_uri: fragment_uri.to_string(),
    })
}

/// Decodes and MAC-verifies a Guardian share from raw binary `S3G\x01`,
/// `S3NOMI://GUARDIAN/V1/<BASE32_NOPAD>` (case-insensitive), or
/// `s3nomi://guardian/v1#<base64url_nopad>` (case-insensitive scheme/host/path).
pub fn decode_guardian_share_input(raw: &[u8]) -> Result<GuardianShareCardV1, S3nomiError> {
    if raw.starts_with(&GUARDIAN_SHARE_MAGIC_V1) {
        if raw.len() > GUARDIAN_MAX_FRAME_BYTES {
            return Err(S3nomiError::guardian_share_corrupt(format!(
                "Binary guardian share length ({} bytes) exceeds {GUARDIAN_MAX_FRAME_BYTES}-byte limit",
                raw.len()
            )));
        }
        let mut buf = Vec::new();
        if buf.try_reserve_exact(raw.len()).is_err() {
            return Err(S3nomiError::object_too_large_for_buffer(
                "Unable to reserve guardian share buffer",
            ));
        }
        buf.extend_from_slice(raw);
        return build_verified_card_from_wire(Zeroizing::new(buf));
    }

    if raw.len() > GUARDIAN_MAX_TEXT_INPUT_BYTES {
        return Err(S3nomiError::guardian_share_corrupt(format!(
            "Guardian share input exceeds {GUARDIAN_MAX_TEXT_INPUT_BYTES}-byte limit"
        )));
    }
    let text = std::str::from_utf8(raw).map_err(|_| {
        S3nomiError::guardian_share_corrupt(
            "Guardian share input is neither S3G\\x01 binary nor valid UTF-8 URI",
        )
    })?;
    let trimmed = text.trim();
    let trimmed_bytes = trimmed.as_bytes();
    let wire = if trimmed_bytes
        .get(..GUARDIAN_QR_URI_PREFIX.len())
        .is_some_and(|p| p.eq_ignore_ascii_case(GUARDIAN_QR_URI_PREFIX.as_bytes()))
    {
        let payload =
            std::str::from_utf8(&trimmed_bytes[GUARDIAN_QR_URI_PREFIX.len()..]).map_err(|_| {
                S3nomiError::guardian_share_corrupt("Malformed UTF-8 guardian QR URI payload")
            })?;
        decode_rfc4648_base32_nopad_bounded(payload, GUARDIAN_MAX_FRAME_BYTES)?
    } else if trimmed_bytes
        .get(..GUARDIAN_FRAGMENT_URI_PREFIX.len())
        .is_some_and(|p| p.eq_ignore_ascii_case(GUARDIAN_FRAGMENT_URI_PREFIX.as_bytes()))
    {
        let payload = std::str::from_utf8(&trimmed_bytes[GUARDIAN_FRAGMENT_URI_PREFIX.len()..])
            .map_err(|_| {
                S3nomiError::guardian_share_corrupt("Malformed UTF-8 guardian fragment URI payload")
            })?;
        decode_base64url_nopad_bounded(payload, GUARDIAN_MAX_FRAME_BYTES).map_err(|_| {
            S3nomiError::guardian_share_corrupt("Malformed base64url guardian fragment URI")
        })?
    } else if is_strict_rfc4648_base32_token_ci(trimmed) {
        decode_opaque_qr_base32(trimmed, OPAQUE_QR_GUARDIAN_DOMAIN, GUARDIAN_MAX_FRAME_BYTES)
            .map_err(|e| S3nomiError::guardian_share_corrupt(e.message))?
    } else {
        return Err(S3nomiError::guardian_share_corrupt(
            "Unrecognized guardian share input (expected S3G\\x01, scheme-free Base32 token, S3NOMI://GUARDIAN/V1/..., or s3nomi://guardian/v1#...)",
        ));
    };

    build_verified_card_from_wire(wire)
}

/// Mints a fresh `T`-of-`N` `S3G\x01` Guardian Share Set (`2 <= threshold <= total <= 5`) using
/// fresh CSPRNG `k_rec` and `seed_32b` (`40.1`).
pub fn mint_guardian_share_set(
    claim: &GuardianClaimPayloadV1,
    threshold: u8,
    total: u8,
) -> Result<MintedGuardianSetV1, S3nomiError> {
    let mut k_rec = Zeroizing::new([0u8; 32]);
    getrandom::getrandom(&mut k_rec[..]).map_err(|e| {
        S3nomiError::internal(format!(
            "CSPRNG failure generating guardian recovery key: {e}"
        ))
    })?;
    if ct_eq_bytes(&k_rec, &[0u8; 32]) {
        return Err(S3nomiError::internal(
            "CSPRNG returned all-zero guardian recovery key",
        ));
    }

    let mut seed_32b = Zeroizing::new([0u8; 32]);
    getrandom::getrandom(&mut seed_32b[..]).map_err(|e| {
        S3nomiError::internal(format!("CSPRNG failure generating guardian set seed: {e}"))
    })?;

    mint_guardian_share_set_with_secrets(claim, threshold, total, &k_rec, &seed_32b)
}

/// Deterministic mint helper using caller-supplied `k_rec` and `seed_32b` (for unit/property tests
/// and reproducible fixtures; production callers must use [`mint_guardian_share_set`]).
pub(crate) fn mint_guardian_share_set_with_secrets(
    claim: &GuardianClaimPayloadV1,
    threshold: u8,
    total: u8,
    k_rec: &[u8; 32],
    seed_32b: &[u8; 32],
) -> Result<MintedGuardianSetV1, S3nomiError> {
    validate_guardian_quorum(threshold, total)?;
    if ct_eq_bytes(k_rec, &[0u8; 32]) {
        return Err(S3nomiError::guardian_share_corrupt(
            "Guardian recovery key K_rec cannot be all zeros",
        ));
    }

    let claim_json = claim.to_canonical_claim_json()?;

    let mut derived_set_full =
        Zeroizing::new(blake3::derive_key(GUARDIAN_SET_ID_KDF_CONTEXT, seed_32b));
    let mut set_id = [0u8; GUARDIAN_SET_ID_LEN];
    set_id.copy_from_slice(&derived_set_full[..GUARDIAN_SET_ID_LEN]);
    derived_set_full.zeroize();

    let aad = build_guardian_aead_aad(&set_id, threshold, total);
    let cipher = ChaCha20Poly1305::new(k_rec.into());
    let nonce = chacha20poly1305::Nonce::from_slice(&[0u8; 12]);

    let ct_len = claim_json
        .len()
        .checked_add(16)
        .ok_or_else(|| S3nomiError::internal("Guardian claim size overflow"))?;
    if !(GUARDIAN_MIN_SEALED_CLAIM_BYTES..=GUARDIAN_MAX_SEALED_CLAIM_BYTES).contains(&ct_len) {
        return Err(S3nomiError::guardian_share_corrupt(format!(
            "Sealed guardian claim ciphertext ({ct_len} bytes) outside {GUARDIAN_MIN_SEALED_CLAIM_BYTES}..={GUARDIAN_MAX_SEALED_CLAIM_BYTES} byte bounds"
        )));
    }

    let mut ct_buf_raw = Vec::new();
    if ct_buf_raw.try_reserve_exact(ct_len).is_err() {
        return Err(S3nomiError::object_too_large_for_buffer(
            "Unable to reserve sealed guardian claim buffer",
        ));
    }
    let mut ct_buf = Zeroizing::new(ct_buf_raw);
    ct_buf.extend_from_slice(&claim_json);
    let tag = cipher
        .encrypt_in_place_detached(nonce, &aad, &mut ct_buf[..])
        .map_err(|e| S3nomiError::internal(format!("Guardian AEAD seal failure: {e}")))?;
    ct_buf.extend_from_slice(tag.as_slice());

    let y_shares = split_secret_32(k_rec, threshold, total)?;
    let set_badge = set_badge_hex(&set_id);

    let mut cards = Vec::with_capacity(total as usize);
    let frame_len = GUARDIAN_FRAME_OVERHEAD_BYTES + ct_buf.len();

    for (share_index, share_y) in y_shares {
        let mut header_23b = [0u8; GUARDIAN_HEADER_LEN];
        header_23b[0..4].copy_from_slice(&GUARDIAN_SHARE_MAGIC_V1);
        header_23b[4..20].copy_from_slice(&set_id);
        header_23b[20] = threshold;
        header_23b[21] = total;
        header_23b[22] = share_index;

        let mut share_mac = compute_guardian_share_mac(&header_23b, &share_y, &ct_buf);

        let mut wire_raw = Vec::new();
        if wire_raw.try_reserve_exact(frame_len).is_err() {
            return Err(S3nomiError::object_too_large_for_buffer(
                "Unable to reserve guardian share wire frame",
            ));
        }
        let mut wire = Zeroizing::new(wire_raw);
        wire.extend_from_slice(&header_23b);
        wire.extend_from_slice(&*share_y);
        wire.extend_from_slice(&share_mac);
        wire.extend_from_slice(&ct_buf);
        share_mac.zeroize();

        let qr_uri = encode_guardian_share_qr_uri(&wire);
        let fragment_uri = encode_guardian_share_fragment_uri(&wire)?;

        cards.push(GuardianShareCardV1 {
            set_id,
            set_badge: set_badge.clone(),
            threshold,
            total,
            share_index,
            wire: wire.to_vec(),
            qr_uri,
            fragment_uri: fragment_uri.to_string(),
        });
    }

    Ok(MintedGuardianSetV1 {
        set_id,
        set_badge,
        threshold,
        total,
        k_rec: *k_rec,
        shares: cards,
    })
}

/// Constant-time comparison of variable-length slices (after checking identical lengths).
#[inline]
fn ct_eq_slice(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= std::hint::black_box(x ^ y);
    }
    std::hint::black_box(diff) == 0
}

/// Verifies, interpolates, and AEAD-unseals `>= threshold` `S3G\x01` Guardian shares into
/// `(GuardianClaimPayloadV1, Zeroizing<[u8; 32]>)`.
///
/// Enforces pre-interpolation `share_mac` integrity (`GuardianShareCorrupt`), matching
/// `(set_id, threshold, total, sealed_claim_ciphertext)` across all shares (`GuardianSetMismatch`),
/// distinct `share_index` values checked BEFORE count (`GuardianDuplicateShare`), sufficient
/// quorum (`GuardianInsufficientShares`), over-threshold curve consistency, and ChaCha20-Poly1305
/// tag authentication (`GuardianShareCorrupt`).
pub fn combine_guardian_shares(
    shares: &[GuardianShareCardV1],
) -> Result<(GuardianClaimPayloadV1, Zeroizing<[u8; 32]>), S3nomiError> {
    if shares.is_empty() {
        return Err(S3nomiError::guardian_insufficient_shares(format!(
            "At least {MIN_GUARDIAN_THRESHOLD} guardian shares are required (received 0)"
        )));
    }
    if shares.len() > MAX_GUARDIAN_SHARES as usize {
        return Err(S3nomiError::guardian_share_corrupt(format!(
            "Too many guardian shares supplied ({} > max {MAX_GUARDIAN_SHARES})",
            shares.len()
        )));
    }

    #[derive(Zeroize, ZeroizeOnDrop)]
    struct VerifiedParsedCard<'a> {
        share_index: u8,
        share_y: Zeroizing<[u8; 32]>,
        #[zeroize(skip)]
        sealed_claim_ciphertext: &'a [u8],
        set_id: [u8; 16],
        threshold: u8,
        total: u8,
    }

    // 1. Structural & pre-interpolation `share_mac` check on EVERY supplied card.
    let mut parsed_cards: Vec<VerifiedParsedCard<'_>> = Vec::with_capacity(shares.len());
    for card in shares {
        let parsed = parse_guardian_share_v1_frame(&card.wire)?;
        let header_23b: &[u8; GUARDIAN_HEADER_LEN] =
            card.wire[0..GUARDIAN_HEADER_LEN].try_into().map_err(|_| {
                S3nomiError::guardian_share_corrupt("Malformed 23-byte guardian header")
            })?;
        let mut expected_mac =
            compute_guardian_share_mac(header_23b, parsed.share_y, parsed.sealed_claim_ciphertext);
        let mac_ok = ct_eq_bytes(parsed.share_mac, &expected_mac);
        expected_mac.zeroize();
        if !mac_ok {
            return Err(S3nomiError::guardian_share_corrupt(format!(
                "Guardian share #{} failed share_mac authentication",
                parsed.share_index
            )));
        }
        parsed_cards.push(VerifiedParsedCard {
            share_index: parsed.share_index,
            share_y: Zeroizing::new(*parsed.share_y),
            sealed_claim_ciphertext: parsed.sealed_claim_ciphertext,
            set_id: *parsed.set_id,
            threshold: parsed.threshold,
            total: parsed.total,
        });
    }

    // 2. Verify all supplied shares belong to the same set `(set_id, threshold, total, ciphertext)`.
    let ref_ct = parsed_cards[0].sealed_claim_ciphertext;
    let ref_set_id = parsed_cards[0].set_id;
    let ref_threshold = parsed_cards[0].threshold;
    let ref_total = parsed_cards[0].total;

    for (idx, card) in parsed_cards.iter().enumerate().skip(1) {
        if !ct_eq_bytes(&ref_set_id, &card.set_id)
            || card.threshold != ref_threshold
            || card.total != ref_total
            || !ct_eq_slice(ref_ct, card.sealed_claim_ciphertext)
        {
            return Err(S3nomiError::guardian_set_mismatch(format!(
                "Guardian share input #{idx} belongs to a different guardian set or carries mismatched claim ciphertext"
            )));
        }
    }

    // 3. Reject duplicate share_index BEFORE insufficient-count checks.
    for i in 0..parsed_cards.len() {
        for j in (i + 1)..parsed_cards.len() {
            if parsed_cards[i].share_index == parsed_cards[j].share_index {
                return Err(S3nomiError::guardian_duplicate_share(format!(
                    "Duplicate guardian share #{} supplied; scan distinct helper cards",
                    parsed_cards[i].share_index
                )));
            }
        }
    }

    // 4. Enforce threshold quorum.
    if parsed_cards.len() < ref_threshold as usize {
        return Err(S3nomiError::guardian_insufficient_shares(format!(
            "Need {ref_threshold} distinct shares from set {} (received {})",
            set_badge_hex(&ref_set_id),
            parsed_cards.len()
        )));
    }

    // 5. Lagrange-interpolate K_rec at x = 0 from the first `threshold` shares.
    struct ZeroizingSharePoints(Vec<(u8, [u8; 32])>);
    impl Drop for ZeroizingSharePoints {
        fn drop(&mut self) {
            for (x, y) in &mut self.0 {
                x.zeroize();
                y.zeroize();
            }
        }
    }

    let thr_usize = ref_threshold as usize;
    let mut primary_points = ZeroizingSharePoints(Vec::with_capacity(thr_usize));
    for card in parsed_cards.iter().take(thr_usize) {
        primary_points.0.push((card.share_index, *card.share_y));
    }
    let k_rec = interpolate_at_zero_32(&primary_points.0)?;

    // Verify any extra (> threshold) shares lie on the exact same degree-(T-1) Shamir curve.
    for extra in parsed_cards.iter().skip(thr_usize) {
        let mut alt_points = ZeroizingSharePoints(Vec::with_capacity(thr_usize));
        for card in parsed_cards.iter().take(thr_usize - 1) {
            alt_points.0.push((card.share_index, *card.share_y));
        }
        alt_points.0.push((extra.share_index, *extra.share_y));
        let k_rec_alt = interpolate_at_zero_32(&alt_points.0)?;
        if !ct_eq_bytes(&k_rec, &k_rec_alt) {
            return Err(S3nomiError::guardian_share_corrupt(format!(
                "Extra guardian share #{} is inconsistent with the reconstructed Shamir polynomial",
                extra.share_index
            )));
        }
    }
    drop(primary_points);

    // 6. AEAD-unseal the replicated claim ciphertext with K_rec.
    if ref_ct.len() < GUARDIAN_MIN_SEALED_CLAIM_BYTES {
        return Err(S3nomiError::guardian_share_corrupt(
            "Sealed claim ciphertext shorter than minimum v1 envelope",
        ));
    }
    let ct_body_len = ref_ct.len() - 16;
    let mut plain_raw = Vec::new();
    if plain_raw.try_reserve_exact(ct_body_len).is_err() {
        return Err(S3nomiError::object_too_large_for_buffer(
            "Unable to reserve guardian claim plaintext buffer",
        ));
    }
    let mut plain = Zeroizing::new(plain_raw);
    plain.extend_from_slice(&ref_ct[..ct_body_len]);
    let tag = chacha20poly1305::Tag::from_slice(&ref_ct[ct_body_len..]);
    let aad = build_guardian_aead_aad(&ref_set_id, ref_threshold, ref_total);
    let cipher = ChaCha20Poly1305::new((&*k_rec).into());
    let nonce = chacha20poly1305::Nonce::from_slice(&[0u8; 12]);

    cipher
        .decrypt_in_place_detached(nonce, &aad, &mut plain[..], tag)
        .map_err(|_| {
            S3nomiError::guardian_share_corrupt(
                "Guardian claim ChaCha20-Poly1305 decryption failed (corrupt or mismatched shares)",
            )
        })?;

    let claim = GuardianClaimPayloadV1::from_canonical_claim_json(&plain)?;
    Ok((claim, k_rec))
}

/// Convenience helper decoding raw share inputs (`S3G\x01` binary or QR/fragment URIs) and
/// combining them via [`combine_guardian_shares`].
pub fn combine_guardian_share_inputs(
    inputs: &[&[u8]],
) -> Result<(GuardianClaimPayloadV1, Zeroizing<[u8; 32]>), S3nomiError> {
    if inputs.is_empty() {
        return Err(S3nomiError::guardian_insufficient_shares(format!(
            "At least {MIN_GUARDIAN_THRESHOLD} guardian shares are required (received 0)"
        )));
    }
    let mut cards = Vec::with_capacity(inputs.len());
    for raw in inputs {
        cards.push(decode_guardian_share_input(raw)?);
    }
    combine_guardian_shares(&cards)
}
