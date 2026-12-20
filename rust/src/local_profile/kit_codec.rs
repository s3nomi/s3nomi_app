//! Canonical `v = 1` `.s3nomi-kit` / `s3nomi-kit-v1:` token / `s3nomi://claim/v1#` QR URI codec (`33.1`).
//!
//! Pure-Rust domain codec with zero upward dependency on `crate::api`. Uses strict
//! `#[serde(deny_unknown_fields)]`, constant-time 4-byte BLAKE3 integrity verification on
//! compact tokens/URIs, and deterministic `Zeroize` / `ZeroizeOnDrop` scrubbing.

use crate::crypto_v3::ct_eq_bytes;
use crate::errors::S3nomiError;
use crate::s3_utils::{
    ensure_endpoint_secure_transport, is_unicode_bidi_control, is_zero_width_spoof_char,
    validate_bucket_name, validate_tenant_name,
};
use crate::share_links::{decode_base64url_nopad_bounded, encode_base64url_nopad};
use serde::{Deserialize, Serialize};
use std::fmt;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// Canonical kit wire schema version.
pub const KIT_JSON_VERSION_V1: u8 = 1;

/// Compact setup-token prefix (`s3nomi-kit-v1:<base64url_nopad(json || blake3(json)[..4])>`).
pub const KIT_TOKEN_PREFIX_V1: &str = "s3nomi-kit-v1:";

/// Claim QR URI prefix (`s3nomi://claim/v1#<base64url_nopad(json || blake3(json)[..4])>`).
pub const KIT_QR_URI_PREFIX_V1: &str = "s3nomi://claim/v1#";

/// Bounded ceiling on `.s3nomi-kit` / token / QR URI inputs (`64 KiB`).
pub const MAX_KIT_INPUT_BYTES: usize = 64 * 1024;

/// Mode tag (`"m"`) inside a canonical `v = 1` kit payload (`33.1`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum KitMode {
    #[default]
    Claim,
    Conn,
    Rotate,
}

impl Zeroize for KitMode {
    fn zeroize(&mut self) {
        *self = Self::Claim;
    }
}

impl KitMode {
    pub const fn as_wire_str(self) -> &'static str {
        match self {
            Self::Claim => "claim",
            Self::Conn => "conn",
            Self::Rotate => "rotate",
        }
    }

    pub fn from_wire_str(raw: &str) -> Result<Self, S3nomiError> {
        match raw {
            "claim" => Ok(Self::Claim),
            "conn" => Ok(Self::Conn),
            "rotate" => Ok(Self::Rotate),
            _ => Err(S3nomiError::internal(
                "Invalid recovery kit mode (expected 'claim', 'conn', or 'rotate')",
            )),
        }
    }
}

/// Keyless object-key path obfuscation mode (`"pm"`) (`33.1`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ProfilePathMode {
    #[default]
    Siv,
    Cleartext,
}

impl Zeroize for ProfilePathMode {
    fn zeroize(&mut self) {
        *self = Self::Siv;
    }
}

impl ProfilePathMode {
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
            _ => Err(S3nomiError::internal(
                "Invalid profile path mode (expected 'siv' or 'cleartext')",
            )),
        }
    }
}

#[inline]
pub(crate) fn has_forbidden_cred_char(c: char) -> bool {
    c.is_control() || is_unicode_bidi_control(c) || is_zero_width_spoof_char(c)
}

pub(crate) fn validate_s3_credential_pair(
    access_key: &str,
    secret_key: &str,
) -> Result<(), S3nomiError> {
    if access_key.trim().is_empty()
        || access_key.chars().any(has_forbidden_cred_char)
        || secret_key.trim().is_empty()
        || secret_key.chars().any(has_forbidden_cred_char)
    {
        return Err(S3nomiError::auth_failed(
            "S3 access_key and secret_key must be non-empty without control, bidi, or zero-width characters",
        ));
    }
    Ok(())
}

pub(crate) fn decode_base64url_32_nonzero(
    raw: &str,
    label: &str,
) -> Result<Zeroizing<[u8; 32]>, S3nomiError> {
    let trimmed = raw.trim();
    if trimmed.len() != 43 {
        return Err(S3nomiError::missing_vault_key(format!(
            "{label} must be a 43-character base64url_nopad 32-byte key"
        )));
    }
    let decoded = decode_base64url_nopad_bounded(trimmed, 32).map_err(|_| {
        S3nomiError::missing_vault_key(format!("Malformed base64url encoding in {label}"))
    })?;
    if decoded.len() != 32 {
        return Err(S3nomiError::missing_vault_key(format!(
            "Decoded {label} must be exactly 32 bytes"
        )));
    }
    let mut key = Zeroizing::new([0u8; 32]);
    key.copy_from_slice(&decoded);
    if ct_eq_bytes(&key, &[0u8; 32]) {
        return Err(S3nomiError::missing_vault_key(format!(
            "All-zero {label} is rejected"
        )));
    }
    Ok(key)
}

/// Decoded and validated `v = 1` recovery / connection / rotation kit (`33.1`).
#[derive(Clone, Default, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct ParsedRecoveryKitV1 {
    pub mode: KitMode,
    pub endpoint: String,
    pub tenant: String,
    pub bucket: String,
    pub access_key: String,
    pub secret_key: String,
    pub vault_key: Option<[u8; 32]>,
    pub path_mode: ProfilePathMode,
}

impl fmt::Debug for ParsedRecoveryKitV1 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ParsedRecoveryKitV1")
            .field("mode", &self.mode)
            .field("endpoint", &self.endpoint)
            .field("tenant", &self.tenant)
            .field("bucket", &self.bucket)
            .field("access_key", &"***REDACTED***")
            .field("secret_key", &"***REDACTED***")
            .field(
                "vault_key",
                &self.vault_key.as_ref().map(|_| "***REDACTED***"),
            )
            .field("path_mode", &self.path_mode)
            .finish()
    }
}

#[derive(Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
struct KitWireJsonV1 {
    v: u8,
    m: String,
    ep: String,
    tid: String,
    #[serde(default)]
    bkt: String,
    ak: String,
    sk: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    vk: Option<String>,
    pm: String,
}

fn strip_ascii_prefix_ci<'a>(input: &'a str, prefix: &str) -> Option<&'a str> {
    let head = input.get(..prefix.len())?;
    if head.eq_ignore_ascii_case(prefix) {
        Some(&input[prefix.len()..])
    } else {
        None
    }
}

#[inline]
fn ct_eq_4(a: &[u8], b: &[u8]) -> bool {
    if a.len() != 4 || b.len() != 4 {
        return false;
    }
    let mut diff = 0u8;
    for i in 0..4 {
        diff |= std::hint::black_box(a[i] ^ b[i]);
    }
    std::hint::black_box(diff) == 0
}

impl ParsedRecoveryKitV1 {
    /// Validates all kit fields against strict transport, tenant, bucket, credential, and mode invariants.
    pub fn validate(&self) -> Result<(), S3nomiError> {
        if self.endpoint.trim() != self.endpoint
            || self.endpoint.chars().any(has_forbidden_cred_char)
        {
            return Err(S3nomiError::invalid_endpoint(
                "Endpoint cannot have leading/trailing whitespace or control characters",
            ));
        }
        ensure_endpoint_secure_transport(&self.endpoint)?;

        if self.tenant.trim() != self.tenant {
            return Err(S3nomiError::invalid_tenant_name(
                "Tenant ID cannot have leading or trailing whitespace",
            ));
        }
        validate_tenant_name(&self.tenant)?;

        match self.mode {
            KitMode::Claim | KitMode::Conn => {
                if self.bucket.trim() != self.bucket {
                    return Err(S3nomiError::invalid_bucket_name(
                        "Bucket name cannot have leading or trailing whitespace",
                    ));
                }
                validate_bucket_name(&self.bucket)?;
            }
            KitMode::Rotate => {
                if !self.bucket.is_empty() {
                    if self.bucket.trim() != self.bucket {
                        return Err(S3nomiError::invalid_bucket_name(
                            "Bucket name cannot have leading or trailing whitespace",
                        ));
                    }
                    validate_bucket_name(&self.bucket)?;
                }
            }
        }

        validate_s3_credential_pair(&self.access_key, &self.secret_key)?;

        match self.mode {
            KitMode::Claim => {
                let Some(ref vk) = self.vault_key else {
                    return Err(S3nomiError::missing_vault_key(
                        "Claim kit must include a non-zero 32-byte vault key 'vk'",
                    ));
                };
                if ct_eq_bytes(vk, &[0u8; 32]) {
                    return Err(S3nomiError::missing_vault_key(
                        "All-zero vault key 'vk' is rejected",
                    ));
                }
            }
            KitMode::Conn | KitMode::Rotate => {
                if self.vault_key.is_some() {
                    return Err(S3nomiError::internal(format!(
                        "Kit mode '{}' must omit vault key 'vk'",
                        self.mode.as_wire_str()
                    )));
                }
            }
        }

        Ok(())
    }

    /// Serializes this kit into canonical compact UTF-8 JSON inside `Zeroizing<Vec<u8>>`.
    pub fn to_canonical_json_bytes(&self) -> Result<Zeroizing<Vec<u8>>, S3nomiError> {
        self.validate()?;
        let vk = match self.vault_key {
            Some(ref key) => Some(encode_base64url_nopad(key)?.to_string()),
            None => None,
        };
        let wire = KitWireJsonV1 {
            v: KIT_JSON_VERSION_V1,
            m: self.mode.as_wire_str().to_string(),
            ep: self.endpoint.clone(),
            tid: self.tenant.clone(),
            bkt: self.bucket.clone(),
            ak: self.access_key.clone(),
            sk: self.secret_key.clone(),
            vk,
            pm: self.path_mode.as_wire_str().to_string(),
        };
        let bytes = Zeroizing::new(serde_json::to_vec(&wire).map_err(|e| {
            S3nomiError::internal(format!("Failed serializing recovery kit JSON: {e}"))
        })?);
        Ok(bytes)
    }

    fn to_checksummed_b64u_payload(&self) -> Result<Zeroizing<String>, S3nomiError> {
        let json_bytes = self.to_canonical_json_bytes()?;
        let hash = blake3::hash(&json_bytes);
        let mut framed = Zeroizing::new(Vec::with_capacity(json_bytes.len() + 4));
        framed.extend_from_slice(&json_bytes);
        framed.extend_from_slice(&hash.as_bytes()[..4]);
        encode_base64url_nopad(&framed)
    }

    /// Emits `s3nomi-kit-v1:<base64url_nopad(json || blake3(json)[..4])>`.
    pub fn to_setup_token(&self) -> Result<Zeroizing<String>, S3nomiError> {
        let payload = self.to_checksummed_b64u_payload()?;
        let mut out = Zeroizing::new(String::with_capacity(
            KIT_TOKEN_PREFIX_V1.len() + payload.len(),
        ));
        out.push_str(KIT_TOKEN_PREFIX_V1);
        out.push_str(&payload);
        Ok(out)
    }

    /// Emits `s3nomi://claim/v1#<base64url_nopad(json || blake3(json)[..4])>`.
    pub fn to_claim_qr_uri(&self) -> Result<Zeroizing<String>, S3nomiError> {
        let payload = self.to_checksummed_b64u_payload()?;
        let mut out = Zeroizing::new(String::with_capacity(
            KIT_QR_URI_PREFIX_V1.len() + payload.len(),
        ));
        out.push_str(KIT_QR_URI_PREFIX_V1);
        out.push_str(&payload);
        Ok(out)
    }

    /// Parses and validates canonical kit JSON bytes (`#[serde(deny_unknown_fields)]`).
    pub fn from_canonical_json_bytes(raw: &[u8]) -> Result<Self, S3nomiError> {
        if raw.len() > MAX_KIT_INPUT_BYTES {
            return Err(S3nomiError::object_too_large_for_buffer(format!(
                "Recovery kit JSON ({} bytes) exceeds {MAX_KIT_INPUT_BYTES}-byte limit",
                raw.len()
            )));
        }
        // Fail closed with an actionable diagnostic if a user tries to feed a post-KDF Guardian
        // claim (`"m":"guardian_claim"`, `"mk"`, or `"kd":"master"`) into the pre-KDF Recovery
        // Kit parser, preventing silent double-KDF vault lockout (`44.1`).
        // Peek only non-secret discriminator fields (`IgnoredAny` skips `mk` bytes without
        // allocating secret material into an unzeroized `serde_json::Value`).
        #[derive(Deserialize)]
        struct GuardianDomainPeek {
            #[serde(default)]
            m: String,
            #[serde(default)]
            kd: String,
            #[serde(default)]
            mk: Option<serde::de::IgnoredAny>,
        }
        if let Ok(peek) = serde_json::from_slice::<GuardianDomainPeek>(raw) {
            if peek.m == "guardian_claim"
                || peek.mk.is_some()
                || peek.kd.eq_ignore_ascii_case("master")
            {
                return Err(S3nomiError::guardian_share_corrupt(
                    "This file is a post-KDF Guardian-recovered claim (holds master_key, not a pre-KDF Recovery Kit vk). Import it via the app Guardian claim importer or `s3nomi-cli --guardian-claim <path>`, not Recovery Kit import, to avoid double-deriving the key.",
                ));
            }
        }
        let mut parsed: KitWireJsonV1 = serde_json::from_slice(raw).map_err(|_| {
            S3nomiError::internal("Recovery kit JSON is malformed or contains unknown fields")
        })?;
        if parsed.v != KIT_JSON_VERSION_V1 {
            return Err(S3nomiError::internal(format!(
                "Unsupported recovery kit version {} (expected {KIT_JSON_VERSION_V1})",
                parsed.v
            )));
        }
        let mode = KitMode::from_wire_str(&parsed.m)?;
        let path_mode = ProfilePathMode::from_wire_str(&parsed.pm)?;

        let vault_key = match (mode, parsed.vk.as_deref()) {
            (KitMode::Claim, Some(raw_vk)) => {
                Some(*decode_base64url_32_nonzero(raw_vk, "recovery kit 'vk'")?)
            }
            (KitMode::Claim, None) => {
                return Err(S3nomiError::missing_vault_key(
                    "Claim kit is missing required 'vk' field",
                ));
            }
            (KitMode::Conn | KitMode::Rotate, Some(_)) => {
                return Err(S3nomiError::internal(format!(
                    "Kit mode '{}' forbids 'vk' field",
                    mode.as_wire_str()
                )));
            }
            (KitMode::Conn | KitMode::Rotate, None) => None,
        };

        let kit = Self {
            mode,
            endpoint: std::mem::take(&mut parsed.ep),
            tenant: std::mem::take(&mut parsed.tid),
            bucket: std::mem::take(&mut parsed.bkt),
            access_key: std::mem::take(&mut parsed.ak),
            secret_key: std::mem::take(&mut parsed.sk),
            vault_key,
            path_mode,
        };
        kit.validate()?;
        Ok(kit)
    }

    /// Parses raw `.s3nomi-kit` JSON, `s3nomi-kit-v1:...` setup token, or `s3nomi://claim/v1#...` QR URI bytes.
    pub fn parse_bytes(raw: &[u8]) -> Result<Self, S3nomiError> {
        if raw.len() > MAX_KIT_INPUT_BYTES {
            return Err(S3nomiError::object_too_large_for_buffer(format!(
                "Recovery kit input ({} bytes) exceeds {MAX_KIT_INPUT_BYTES}-byte limit",
                raw.len()
            )));
        }
        let as_str = std::str::from_utf8(raw).map_err(|_| {
            S3nomiError::internal("Recovery kit or token input must be valid UTF-8")
        })?;
        Self::parse_str(as_str)
    }

    /// Parses raw `.s3nomi-kit` JSON, `s3nomi-kit-v1:...` setup token, or `s3nomi://claim/v1#...` QR URI text.
    pub fn parse_str(raw: &str) -> Result<Self, S3nomiError> {
        if raw.len() > MAX_KIT_INPUT_BYTES {
            return Err(S3nomiError::object_too_large_for_buffer(format!(
                "Recovery kit input ({} bytes) exceeds {MAX_KIT_INPUT_BYTES}-byte limit",
                raw.len()
            )));
        }
        let trimmed = raw.trim().trim_start_matches('\u{FEFF}').trim();
        if trimmed.is_empty() {
            return Err(S3nomiError::internal(
                "Recovery kit or setup token input cannot be empty",
            ));
        }
        if trimmed.starts_with('{') {
            return Self::from_canonical_json_bytes(trimmed.as_bytes());
        }

        let b64_payload = strip_ascii_prefix_ci(trimmed, KIT_TOKEN_PREFIX_V1)
            .or_else(|| strip_ascii_prefix_ci(trimmed, KIT_QR_URI_PREFIX_V1))
            .ok_or_else(|| {
                S3nomiError::internal(
                    "Unrecognized recovery kit format (expected JSON, 's3nomi-kit-v1:', or 's3nomi://claim/v1#')",
                )
            })?;

        if b64_payload.is_empty() || b64_payload.chars().any(char::is_whitespace) {
            return Err(S3nomiError::internal(
                "Malformed recovery setup token payload",
            ));
        }

        let decoded = decode_base64url_nopad_bounded(b64_payload, MAX_KIT_INPUT_BYTES)
            .map_err(|_| S3nomiError::internal("Malformed base64url recovery token"))?;
        if decoded.len() < 6 {
            return Err(S3nomiError::internal(
                "Truncated recovery token (missing JSON payload or 4-byte checksum)",
            ));
        }
        let split_at = decoded.len() - 4;
        let json_bytes = &decoded[..split_at];
        let tag4 = &decoded[split_at..];
        let expected_hash = blake3::hash(json_bytes);
        if !ct_eq_4(tag4, &expected_hash.as_bytes()[..4]) {
            return Err(S3nomiError::internal(
                "Recovery token checksum verification failed (corrupted or truncated token)",
            ));
        }
        Self::from_canonical_json_bytes(json_bytes)
    }
}
