//! Shared cross-repo claim & pairing envelope (`v = 1`) and 3-word Visual Vault & Binary
//! Build Fingerprint (`33.2.1`, `33.2.2`, `40.2.2`).
//!
//! Supports:
//! - Canonical `v = 1` recovery/connection/rotation kits (`"m": "claim" | "conn" | "rotate"`) via
//!   `ParsedRecoveryKitV1` (`s3nomi://claim/v1#...`, `s3nomi-kit-v1:...`, `.s3nomi-kit` JSON).
//! - Sealed `S3G\x01` Guardian share rescue envelopes (`"m": "guardian_share"`) with optional
//!   `K_rec`-sealed `S3N\x03` `.s3nomi-manifest.v3` payloads (`40.2.2`).

use crate::crypto_v3::{
    BIP39_ENGLISH_WORDS, ENVELOPE_HEADER_LEN, ENVELOPE_MAGIC_V3, ENVELOPE_OVERHEAD_LEN,
};
use crate::errors::S3nomiError;
use crate::guardian_recovery::{
    decode_guardian_share_input, GuardianShareCardV1, GUARDIAN_MAX_FRAME_BYTES,
    GUARDIAN_SHARE_MAGIC_V1, MAX_GUARDIAN_KIT_JSON_BYTES, MAX_GUARDIAN_MANIFEST_BYTES,
};
use crate::local_profile::ParsedRecoveryKitV1;
use crate::share_links::{decode_base64url_nopad_bounded, encode_base64url_nopad};
use serde::{Deserialize, Serialize};
use std::fmt;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// Canonical schema version for `guardian_share` relay envelopes (`40.2.2`).
pub const GUARDIAN_SHARE_ENVELOPE_VERSION_V1: u8 = 1;

/// Mode tag (`"m"`) for a remote Guardian share relay envelope (`40.2.2`).
pub const GUARDIAN_SHARE_ENVELOPE_MODE_V1: &str = "guardian_share";

/// Hard upper bound (`1 MiB - 16 B` Poly1305 tag = `1,048,560 B`) matching `s3nomi_site`'s
/// `MAX_PAIR_PLAINTEXT_BYTES` for sealed `"m": "guardian_share"` pairing relay envelopes (`43.3`).
pub const MAX_GUARDIAN_RELAY_ENVELOPE_BYTES: usize = 1_048_560;

const VISUAL_VK_TAG_CONTEXT: &str = "s3nomi-v3-visual-vk-tag-v1";
const VISUAL_MK_TAG_CONTEXT: &str = "s3nomi-v3-visual-mk-tag-v1";
const VISUAL_FP_CONTEXT: &str = "s3nomi-v3-visual-vault-build-fp-v1";

/// Any inner claim, connection, rotation, or Guardian share payload transmitted over QR, token,
/// file, or `SLOT4-SAS4-PIN4` `X-Wing` relay (`33.2.1`, `40.2.2`).
#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub enum ParsedClaimOrPairingPayloadV1 {
    RecoveryKit(ParsedRecoveryKitV1),
    GuardianShare {
        share_bytes: Vec<u8>,
        manifest_bytes: Option<Vec<u8>>,
    },
}

impl fmt::Debug for ParsedClaimOrPairingPayloadV1 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::RecoveryKit(kit) => f.debug_tuple("RecoveryKit").field(kit).finish(),
            Self::GuardianShare {
                share_bytes,
                manifest_bytes,
            } => f
                .debug_struct("GuardianShare")
                .field("share_bytes_len", &share_bytes.len())
                .field("manifest_bytes_len", &manifest_bytes.as_ref().map(Vec::len))
                .finish(),
        }
    }
}

#[derive(Deserialize)]
struct EnvelopeModePeekV1 {
    v: u8,
    m: String,
}

#[derive(Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
struct GuardianShareEnvelopeWireV1 {
    v: u8,
    m: String,
    share_b64: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    manifest_b64: Option<String>,
}

fn validate_guardian_share_and_manifest(
    share_bytes: &[u8],
    manifest_bytes: Option<&[u8]>,
) -> Result<GuardianShareCardV1, S3nomiError> {
    if !share_bytes.starts_with(&GUARDIAN_SHARE_MAGIC_V1) {
        return Err(S3nomiError::guardian_share_corrupt(
            "Guardian share envelope must contain raw binary S3G\\x01 wire bytes",
        ));
    }
    let card = decode_guardian_share_input(share_bytes)?;
    if let Some(m_bytes) = manifest_bytes {
        let max_manifest = MAX_GUARDIAN_MANIFEST_BYTES + ENVELOPE_HEADER_LEN + 256;
        if m_bytes.len() < ENVELOPE_OVERHEAD_LEN
            || m_bytes.len() > max_manifest
            || m_bytes[0..4] != ENVELOPE_MAGIC_V3
        {
            return Err(S3nomiError::guardian_share_corrupt(
                "Guardian share manifest_b64 must contain a valid S3N\\x03 envelope",
            ));
        }
    }
    Ok(card)
}

impl ParsedClaimOrPairingPayloadV1 {
    /// Parses a recovery kit (`s3nomi://claim/v1#...`, `s3nomi-kit-v1:...`, `.s3nomi-kit` JSON)
    /// or a `"m": "guardian_share"` JSON envelope from UTF-8 bytes.
    pub fn parse_bytes(raw: &[u8]) -> Result<Self, S3nomiError> {
        if raw.len() > MAX_GUARDIAN_KIT_JSON_BYTES {
            return Err(S3nomiError::object_too_large_for_buffer(format!(
                "Claim/pairing envelope ({} bytes) exceeds {MAX_GUARDIAN_KIT_JSON_BYTES}-byte limit",
                raw.len()
            )));
        }
        let as_str = std::str::from_utf8(raw).map_err(|_| {
            S3nomiError::internal("Claim/pairing envelope input must be valid UTF-8")
        })?;
        Self::parse_str(as_str)
    }

    /// Parses a recovery kit (`s3nomi://claim/v1#...`, `s3nomi-kit-v1:...`, `.s3nomi-kit` JSON)
    /// or a `"m": "guardian_share"` JSON envelope from text.
    pub fn parse_str(raw: &str) -> Result<Self, S3nomiError> {
        if raw.len() > MAX_GUARDIAN_KIT_JSON_BYTES {
            return Err(S3nomiError::object_too_large_for_buffer(format!(
                "Claim/pairing envelope ({} bytes) exceeds {MAX_GUARDIAN_KIT_JSON_BYTES}-byte limit",
                raw.len()
            )));
        }
        let trimmed = raw.trim().trim_start_matches('\u{FEFF}').trim();
        if trimmed.is_empty() {
            return Err(S3nomiError::internal(
                "Claim/pairing envelope input cannot be empty",
            ));
        }
        if !trimmed.starts_with('{') {
            return ParsedRecoveryKitV1::parse_str(trimmed).map(Self::RecoveryKit);
        }

        if let Ok(peek) = serde_json::from_str::<EnvelopeModePeekV1>(trimmed) {
            if peek.m == GUARDIAN_SHARE_ENVELOPE_MODE_V1 {
                if trimmed.len() > MAX_GUARDIAN_RELAY_ENVELOPE_BYTES {
                    return Err(S3nomiError::object_too_large_for_buffer(format!(
                        "Guardian share relay envelope ({} bytes) exceeds {MAX_GUARDIAN_RELAY_ENVELOPE_BYTES}-byte limit",
                        trimmed.len()
                    )));
                }
                if peek.v != GUARDIAN_SHARE_ENVELOPE_VERSION_V1 {
                    return Err(S3nomiError::guardian_share_corrupt(format!(
                        "Unsupported guardian share envelope version {} (expected {GUARDIAN_SHARE_ENVELOPE_VERSION_V1})",
                        peek.v
                    )));
                }
                let wire: GuardianShareEnvelopeWireV1 =
                    serde_json::from_str(trimmed).map_err(|_| {
                        S3nomiError::guardian_share_corrupt(
                            "Guardian share envelope JSON is malformed or contains unknown fields",
                        )
                    })?;
                if wire.v != GUARDIAN_SHARE_ENVELOPE_VERSION_V1
                    || wire.m != GUARDIAN_SHARE_ENVELOPE_MODE_V1
                {
                    return Err(S3nomiError::guardian_share_corrupt(
                        "Invalid guardian share envelope version or mode",
                    ));
                }
                let share_decoded =
                    decode_base64url_nopad_bounded(wire.share_b64.trim(), GUARDIAN_MAX_FRAME_BYTES)
                        .map_err(|_| {
                            S3nomiError::guardian_share_corrupt(
                                "Malformed base64url share_b64 in guardian share envelope",
                            )
                        })?;
                let max_manifest = MAX_GUARDIAN_MANIFEST_BYTES + ENVELOPE_HEADER_LEN + 256;
                let manifest_bytes = match wire.manifest_b64.as_deref() {
                    Some(raw_m) => {
                        let decoded = decode_base64url_nopad_bounded(raw_m.trim(), max_manifest)
                            .map_err(|_| {
                                S3nomiError::guardian_share_corrupt(
                                    "Malformed base64url manifest_b64 in guardian share envelope",
                                )
                            })?;
                        Some(decoded.to_vec())
                    }
                    None => None,
                };

                let card = validate_guardian_share_and_manifest(
                    &share_decoded,
                    manifest_bytes.as_deref(),
                )?;
                return Ok(Self::GuardianShare {
                    share_bytes: card.wire.clone(),
                    manifest_bytes,
                });
            }
        }

        ParsedRecoveryKitV1::from_canonical_json_bytes(trimmed.as_bytes()).map(Self::RecoveryKit)
    }

    /// Validates all fields and embedded cryptographic payloads inside this envelope.
    pub fn validate(&self) -> Result<(), S3nomiError> {
        match self {
            Self::RecoveryKit(kit) => kit.validate(),
            Self::GuardianShare {
                share_bytes,
                manifest_bytes,
            } => validate_guardian_share_and_manifest(share_bytes, manifest_bytes.as_deref())
                .map(|_| ()),
        }
    }

    /// Constructs a validated `GuardianShare` envelope from a verified [`GuardianShareCardV1`]
    /// and optional `K_rec`-sealed `S3N\x03` manifest bytes.
    pub fn from_guardian_share(
        card: &GuardianShareCardV1,
        manifest_bytes: Option<&[u8]>,
    ) -> Result<Self, S3nomiError> {
        let verified = validate_guardian_share_and_manifest(&card.wire, manifest_bytes)?;
        Ok(Self::GuardianShare {
            share_bytes: verified.wire.clone(),
            manifest_bytes: manifest_bytes.map(|b| b.to_vec()),
        })
    }

    /// Serializes this envelope into canonical compact UTF-8 JSON inside `Zeroizing<Vec<u8>>`.
    pub fn to_canonical_json_bytes(&self) -> Result<Zeroizing<Vec<u8>>, S3nomiError> {
        match self {
            Self::RecoveryKit(kit) => kit.to_canonical_json_bytes(),
            Self::GuardianShare {
                share_bytes,
                manifest_bytes,
            } => {
                validate_guardian_share_and_manifest(share_bytes, manifest_bytes.as_deref())?;
                let share_b64 = encode_base64url_nopad(share_bytes)?.to_string();
                let manifest_b64 = match manifest_bytes.as_deref() {
                    Some(bytes) => Some(encode_base64url_nopad(bytes)?.to_string()),
                    None => None,
                };
                let wire = GuardianShareEnvelopeWireV1 {
                    v: GUARDIAN_SHARE_ENVELOPE_VERSION_V1,
                    m: GUARDIAN_SHARE_ENVELOPE_MODE_V1.to_string(),
                    share_b64: share_b64.clone(),
                    manifest_b64,
                };
                let mut json = Zeroizing::new(serde_json::to_vec(&wire).map_err(|e| {
                    S3nomiError::internal(format!(
                        "Failed serializing guardian share envelope JSON: {e}"
                    ))
                })?);
                // If attaching the sealed manifest pushes the relay bundle past 1 MiB, degrade
                // gracefully to share-only relay so the 2-of-3 S3G\x01 key share still beams cleanly
                // and pulls `/_s3nomi/manifest/{bucket}` post-recovery (`43.3`).
                if json.len() > MAX_GUARDIAN_RELAY_ENVELOPE_BYTES && wire.manifest_b64.is_some() {
                    let share_only = GuardianShareEnvelopeWireV1 {
                        v: GUARDIAN_SHARE_ENVELOPE_VERSION_V1,
                        m: GUARDIAN_SHARE_ENVELOPE_MODE_V1.to_string(),
                        share_b64,
                        manifest_b64: None,
                    };
                    json = Zeroizing::new(serde_json::to_vec(&share_only).map_err(|e| {
                        S3nomiError::internal(format!(
                            "Failed serializing share-only guardian envelope JSON: {e}"
                        ))
                    })?);
                }
                if json.len() > MAX_GUARDIAN_RELAY_ENVELOPE_BYTES {
                    return Err(S3nomiError::object_too_large_for_buffer(format!(
                        "Guardian share relay envelope ({} bytes) exceeds {MAX_GUARDIAN_RELAY_ENVELOPE_BYTES}-byte limit",
                        json.len()
                    )));
                }
                Ok(json)
            }
        }
    }
}

/// Computes the deterministic 3-word Visual Vault & Binary Build Fingerprint (`"word0-word1-word2"`
/// from [`BIP39_ENGLISH_WORDS`]) bound to `(vk_or_master_tag, tenant_id, binary_manifest_id)` (`33.2.2`).
pub fn compute_visual_vault_build_fingerprint(
    master_key: &[u8; 32],
    keyless_vk: Option<&[u8; 32]>,
    tenant_id: &str,
    binary_manifest_id: &str,
) -> String {
    let vk_or_master_tag = Zeroizing::new(match keyless_vk {
        Some(vk) => blake3::derive_key(VISUAL_VK_TAG_CONTEXT, vk),
        None => blake3::derive_key(VISUAL_MK_TAG_CONTEXT, master_key),
    });

    let clean_tenant = tenant_id.trim().as_bytes();
    let clean_manifest = binary_manifest_id.trim().as_bytes();
    let mut input = Zeroizing::new(Vec::with_capacity(
        32 + 1 + clean_tenant.len() + 1 + clean_manifest.len(),
    ));
    input.extend_from_slice(&*vk_or_master_tag);
    input.push(b':');
    input.extend_from_slice(clean_tenant);
    input.push(b':');
    input.extend_from_slice(clean_manifest);

    let fp = Zeroizing::new(blake3::derive_key(VISUAL_FP_CONTEXT, &input));
    let w0 = ((fp[0] as usize) << 3) | ((fp[1] as usize) >> 5);
    let w1 = (((fp[1] & 0x1F) as usize) << 6) | ((fp[2] as usize) >> 2);
    let w2 = (((fp[2] & 0x03) as usize) << 9) | ((fp[3] as usize) << 1) | ((fp[4] as usize) >> 7);

    format!(
        "{}-{}-{}",
        BIP39_ENGLISH_WORDS[w0], BIP39_ENGLISH_WORDS[w1], BIP39_ENGLISH_WORDS[w2]
    )
}
