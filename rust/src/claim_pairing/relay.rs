//! Byte-exact `SLOT4-SAS4-PIN4` (`K7M4-9R2W-T8X3`) anti-honeypot hybrid `X25519 + ML-KEM-768`
//! (`X-Wing`) pairing relay client and 1-click `/account/rotate-key` client (`33.2.2`, `40.2.2`).
//!
//! Synchronized 1:1 with `../s3nomi_site` `6.8.1` & `40.2.2`:
//! - `74 B` `pin4`-keyed SAS transcript (`s3nomi-pair-sas-v3`)
//! - `1,260 B` `X-Wing` hybrid AEAD key transcript (`s3nomi-pair-xwing-seal-v3`)
//! - `ChaCha20Poly1305` (`nonce = [0u8; 12]`, `aad = b"S3P\x03:" || slot4`)
//! - Dual-target HTTP client routing `*.s3nomi.net` via strict TLS 1.3 `X25519MLKEM768` (`0x11ec`)
//!   on native targets (`37.1`) and synchronous `XMLHttpRequest` on `wasm32` Web Workers.

use super::envelope::ParsedClaimOrPairingPayloadV1;
use crate::api::client::diagnostics::redact_diagnostic_text;
use crate::crypto_v3::ct_eq_bytes;
use crate::errors::{S3nomiError, S3nomiErrorCode};
use crate::local_profile::{KitMode, ParsedRecoveryKitV1, ProfilePathMode};
#[cfg(not(target_arch = "wasm32"))]
use crate::s3_client::is_strict_s3nomi_official_endpoint;
use crate::s3_client::retry::{
    extract_transport_security_error_for_endpoint, read_bounded_body_checked,
    read_bounded_error_text, RetryDecision,
};
use crate::s3_client::{get_shared_client, DEFAULT_CONTROL_PLANE_TIMEOUT};
use crate::s3_utils::{
    ensure_endpoint_secure_transport, is_unicode_bidi_control, is_zero_width_spoof_char,
};
use crate::share_links::{decode_base64url_nopad_bounded, encode_base64url_nopad};
use chacha20poly1305::aead::KeyInit;
use chacha20poly1305::{AeadInPlace, ChaCha20Poly1305};
use fips203::ml_kem_768;
use fips203::traits::{Decaps, Encaps, KeyGen, SerDes};
use http::header::{HeaderMap, HeaderName, HeaderValue};
use serde::{Deserialize, Serialize};
use std::fmt;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// Default official S3nomi pairing relay & account site origin.
pub const DEFAULT_PAIRING_SITE_ORIGIN: &str = "https://s3nomi.net";

/// Canonical 32-character Crockford Base32 alphabet (`0123456789ABCDEFGHJKMNPQRSTVWXYZ`).
pub const CROCKFORD32_ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

/// X25519 scalar and public key length (`32` bytes).
pub const X25519_KEY_LEN: usize = 32;

/// FIPS 203 ML-KEM-768 encapsulation key length (`1,184` bytes).
pub const MLKEM768_EK_LEN: usize = ml_kem_768::EK_LEN;

/// FIPS 203 ML-KEM-768 decapsulation key length (`2,400` bytes).
pub const MLKEM768_DK_LEN: usize = ml_kem_768::DK_LEN;

/// FIPS 203 ML-KEM-768 ciphertext length (`1,088` bytes).
pub const MLKEM768_CT_LEN: usize = ml_kem_768::CT_LEN;

/// Domain separation context for the `74`-byte `pin4`-keyed SAS transcript (`s3nomi-pair-sas-v3`).
pub const PAIR_SAS_KDF_CONTEXT: &str = "s3nomi-pair-sas-v3";

/// Domain separation context for the `1,260`-byte hybrid `X-Wing` AEAD key (`s3nomi-pair-xwing-seal-v3`).
pub const PAIR_XWING_SEAL_KDF_CONTEXT: &str = "s3nomi-pair-xwing-seal-v3";

/// 5-byte AAD prefix (`b"S3P\x03:"`) followed by 4-byte ASCII `slot4`.
pub const PAIR_AEAD_AAD_PREFIX: &[u8; 5] = b"S3P\x03:";

/// Maximum sealed AEAD ciphertext length (`1 MiB`) matching `s3nomi_site/src/vault_kit/pairing.rs`.
pub const MAX_PAIR_SEALED_CIPHERTEXT_BYTES: usize = 1_048_576;

/// Bounded plaintext limit (`1 MiB - 16 B` Poly1305 tag = `1,048,560` bytes) for
/// `SLOT4-SAS4-PIN4` relay sealing, matching `s3nomi_site/src/vault_kit/pairing.rs`.
pub const MAX_PAIR_PLAINTEXT_BYTES: usize = MAX_PAIR_SEALED_CIPHERTEXT_BYTES - 16;

/// Bounded `base64url` ciphertext response limit (`2 MiB`) on `POST /api/pair/consume`,
/// fitting base64url-encoded `1 MiB` ciphertext plus JSON framing.
pub const MAX_PAIR_CONSUME_RESPONSE_BYTES: u64 = 2 * 1024 * 1024;

/// Bounded control response limit (`256 KiB`) for `init`, `lookup`, `seal`, and `rotate-key`.
pub const MAX_PAIR_CONTROL_RESPONSE_BYTES: u64 = 256 * 1024;

/// Known Curve25519 small-order Montgomery `u`-coordinates (little-endian, bit 255 masked to 0).
const LOW_ORDER_X25519_POINTS: [[u8; 32]; 7] = [
    // 0
    [0u8; 32],
    // 1
    [
        1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0,
    ],
    // 325606250916557431795983626356110631294008115727848805560023387167927233504 (order 8)
    [
        0xe0, 0xeb, 0x7a, 0x7c, 0x3b, 0x41, 0xb8, 0xae, 0x16, 0x56, 0xe3, 0xfa, 0xf1, 0x9f, 0xc4,
        0x6a, 0xda, 0x09, 0x8d, 0xeb, 0x9c, 0x32, 0xb1, 0xfd, 0x86, 0x62, 0x05, 0x16, 0x5f, 0x49,
        0xb8, 0x00,
    ],
    // 39382357235489614581723060781553021112529911719440698176882885853963445705823 (order 8)
    [
        0x5f, 0x9c, 0x95, 0xbc, 0xa3, 0x50, 0x8c, 0x24, 0xb1, 0xd0, 0xb1, 0x55, 0x9c, 0x83, 0xef,
        0x5b, 0x04, 0x44, 0x5c, 0xc4, 0x58, 0x1c, 0x8e, 0x86, 0xd8, 0x22, 0x4e, 0xdd, 0xd0, 0x9f,
        0x11, 0x57,
    ],
    // p - 1
    [
        0xec, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0x7f,
    ],
    // p
    [
        0xed, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0x7f,
    ],
    // p + 1
    [
        0xee, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0x7f,
    ],
];

struct GetrandomRng;

impl fips203::RngCore for GetrandomRng {
    fn next_u32(&mut self) -> u32 {
        let mut buf = [0u8; 4];
        self.fill_bytes(&mut buf);
        u32::from_le_bytes(buf)
    }

    fn next_u64(&mut self) -> u64 {
        let mut buf = [0u8; 8];
        self.fill_bytes(&mut buf);
        u64::from_le_bytes(buf)
    }

    fn fill_bytes(&mut self, dest: &mut [u8]) {
        if let Err(err) = self.try_fill_bytes(dest) {
            let _ = err;
            dest.fill(0);
        }
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), fips203::RngError> {
        getrandom::getrandom(dest).map_err(|e| {
            let code =
                std::num::NonZeroU32::new(e.code().get()).unwrap_or(std::num::NonZeroU32::MIN);
            fips203::RngError::from(code)
        })
    }
}

impl fips203::CryptoRng for GetrandomRng {}

/// Parsed and normalized `SLOT4-SAS4-PIN4` (`K7M4-9R2W-T8X3`) pairing code with automatic
/// zeroization of `pin4` and formatted code on drop.
#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct NormalizedPairCode {
    pub slot4: [u8; 4],
    pub sas4: [u8; 4],
    pub pin4: [u8; 4],
    pub formatted: String,
}

impl fmt::Debug for NormalizedPairCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NormalizedPairCode")
            .field("slot4", &std::str::from_utf8(&self.slot4).unwrap_or("????"))
            .field("sas4", &std::str::from_utf8(&self.sas4).unwrap_or("????"))
            .field("pin4", &"***REDACTED***")
            .field("formatted", &"***REDACTED***")
            .finish()
    }
}

fn normalize_crockford_char(b: u8) -> Option<u8> {
    let upper = b.to_ascii_uppercase();
    let mapped = match upper {
        b'O' => b'0',
        b'I' | b'L' => b'1',
        b'U' => return None,
        other => other,
    };
    if CROCKFORD32_ALPHABET.contains(&mapped) {
        Some(mapped)
    } else {
        None
    }
}

/// Normalizes a 4-character Crockford Base32 group (`slot4`, `sas4`, or `pin4`).
pub fn normalize_crockford_4(raw: &str, label: &str) -> Result<[u8; 4], S3nomiError> {
    let mut out = Zeroizing::new([0u8; 4]);
    let mut idx = 0usize;
    for ch in raw.chars() {
        if ch.is_ascii_whitespace() {
            continue;
        }
        if !ch.is_ascii() {
            return Err(S3nomiError::pairing_code_invalid(format!(
                "Invalid non-ASCII character in pairing {label}"
            )));
        }
        let mapped = normalize_crockford_char(ch as u8).ok_or_else(|| {
            S3nomiError::pairing_code_invalid(format!(
                "Invalid Crockford Base32 character in pairing {label}"
            ))
        })?;
        if idx >= 4 {
            return Err(S3nomiError::pairing_code_invalid(format!(
                "Pairing {label} must be exactly 4 Crockford Base32 characters"
            )));
        }
        out[idx] = mapped;
        idx += 1;
    }
    if idx != 4 {
        return Err(S3nomiError::pairing_code_invalid(format!(
            "Pairing {label} must be exactly 4 Crockford Base32 characters"
        )));
    }
    Ok(*out)
}

/// Normalizes a 12-character `SLOT4-SAS4-PIN4` pairing code (`K7M4-9R2W-T8X3`), stripping `'-'`
/// and ASCII whitespace, uppercasing, mapping `O/o -> 0` and `I/i/L/l -> 1`, and rejecting
/// `U/u`, invalid characters, or lengths `!= 12` with `S3nomiErrorCode::PairingCodeInvalid`.
pub fn normalize_crockford_pair_code_12(raw: &str) -> Result<NormalizedPairCode, S3nomiError> {
    let mut chars = Zeroizing::new([0u8; 12]);
    let mut idx = 0usize;
    for ch in raw.chars() {
        if ch == '-' || ch.is_ascii_whitespace() {
            continue;
        }
        if !ch.is_ascii() {
            return Err(S3nomiError::pairing_code_invalid(
                "Pairing code must use ASCII Crockford Base32 characters",
            ));
        }
        let mapped = normalize_crockford_char(ch as u8).ok_or_else(|| {
            S3nomiError::pairing_code_invalid(
                "Pairing code contains invalid Crockford Base32 character",
            )
        })?;
        if idx >= 12 {
            return Err(S3nomiError::pairing_code_invalid(
                "Pairing code must be exactly 12 Crockford Base32 characters",
            ));
        }
        chars[idx] = mapped;
        idx += 1;
    }
    if idx != 12 {
        return Err(S3nomiError::pairing_code_invalid(
            "Pairing code must be exactly 12 Crockford Base32 characters",
        ));
    }

    let mut slot4 = [0u8; 4];
    let mut sas4 = [0u8; 4];
    let mut pin4 = [0u8; 4];
    slot4.copy_from_slice(&chars[0..4]);
    sas4.copy_from_slice(&chars[4..8]);
    pin4.copy_from_slice(&chars[8..12]);

    let mut formatted = String::with_capacity(14);
    for (g_idx, group) in [&slot4, &sas4, &pin4].into_iter().enumerate() {
        if g_idx > 0 {
            formatted.push('-');
        }
        for &b in group {
            formatted.push(b as char);
        }
    }

    Ok(NormalizedPairCode {
        slot4,
        sas4,
        pin4,
        formatted,
    })
}

/// Generates a fresh 20-bit CSPRNG `pin4` (`4` uppercase Crockford Base32 characters) in `Zeroizing`.
pub fn generate_csprng_pin4() -> Result<Zeroizing<[u8; 4]>, S3nomiError> {
    let mut rand_bytes = Zeroizing::new([0u8; 4]);
    getrandom::getrandom(&mut rand_bytes[..]).map_err(|e| {
        S3nomiError::internal(format!("CSPRNG failure generating pairing PIN: {e}"))
    })?;
    let mut pin4 = Zeroizing::new([0u8; 4]);
    for i in 0..4 {
        pin4[i] = CROCKFORD32_ALPHABET[(rand_bytes[i] & 0x1F) as usize];
    }
    Ok(pin4)
}

/// Validates an untrusted 32-byte X25519 public key, rejecting all-zero encodings, all known
/// Curve25519 small-order points (ignoring bit 255 per RFC 7748), and any point annihilated by
/// cofactor clearing (`x25519([0u8; 32], pk) == [0u8; 32]`).
pub fn validate_x25519_public_key(
    pk_bytes: &[u8; X25519_KEY_LEN],
) -> Result<x25519_dalek::PublicKey, S3nomiError> {
    if ct_eq_bytes(pk_bytes, &[0u8; 32]) {
        return Err(S3nomiError::internal(
            "X25519 public key cannot be all zeros",
        ));
    }

    let mut masked = *pk_bytes;
    masked[31] &= 0x7F;
    let mut is_low_order = false;
    for low in &LOW_ORDER_X25519_POINTS {
        is_low_order |= ct_eq_bytes(&masked, low);
    }
    if is_low_order {
        return Err(S3nomiError::internal(
            "X25519 public key is a disallowed small-order point",
        ));
    }

    // Clamping `[0u8; 32]` produces scalar `2^254`, which annihilates every small-order point on
    // Curve25519 and its quadratic twist while never annihilating prime-order points.
    let cofactor_probe = x25519_dalek::x25519([0u8; 32], *pk_bytes);
    if ct_eq_bytes(&cofactor_probe, &[0u8; 32]) {
        return Err(S3nomiError::internal(
            "X25519 public key failed contributory order check",
        ));
    }

    Ok(x25519_dalek::PublicKey::from(*pk_bytes))
}

/// Validates an untrusted 1,184-byte ML-KEM-768 encapsulation key against FIPS 203 §7.2
/// (`< 3329` canonical polynomial coefficient modulus check).
pub fn validate_mlkem768_encaps_key(
    ek_bytes: &[u8; MLKEM768_EK_LEN],
) -> Result<ml_kem_768::EncapsKey, S3nomiError> {
    ml_kem_768::EncapsKey::try_from_bytes(*ek_bytes).map_err(|_| {
        S3nomiError::internal(
            "ML-KEM-768 encapsulation key failed FIPS 203 canonical modulus validation",
        )
    })
}

/// Computes the byte-exact `74 B` `pin4`-keyed Short Authentication String (`sas4`) synchronized
/// 1:1 with `../s3nomi_site` `6.8.1` & `40.2.2`.
///
/// Transcript (`74` bytes):
/// `pin4_ascii_4B || b":" || slot4_ascii_4B || b":" || app_x25519_pk_raw_32B || blake3::hash(&app_mlkem768_ek_raw_1184B)`
pub fn compute_pair_sas4(
    pin4: &[u8; 4],
    slot4: &[u8; 4],
    app_x25519_pk: &[u8; X25519_KEY_LEN],
    app_mlkem768_ek: &[u8; MLKEM768_EK_LEN],
) -> [u8; 4] {
    let ek_hash = blake3::hash(app_mlkem768_ek);
    let mut transcript = Zeroizing::new([0u8; 74]);
    transcript[0..4].copy_from_slice(pin4);
    transcript[4] = b':';
    transcript[5..9].copy_from_slice(slot4);
    transcript[9] = b':';
    transcript[10..42].copy_from_slice(app_x25519_pk);
    transcript[42..74].copy_from_slice(ek_hash.as_bytes());

    let d = Zeroizing::new(blake3::derive_key(PAIR_SAS_KDF_CONTEXT, &*transcript));
    let idx0 = ((d[0] >> 3) & 0x1F) as usize;
    let idx1 = (((d[0] << 2) | (d[1] >> 6)) & 0x1F) as usize;
    let idx2 = ((d[1] >> 1) & 0x1F) as usize;
    let idx3 = (((d[1] << 4) | (d[2] >> 4)) & 0x1F) as usize;

    [
        CROCKFORD32_ALPHABET[idx0],
        CROCKFORD32_ALPHABET[idx1],
        CROCKFORD32_ALPHABET[idx2],
        CROCKFORD32_ALPHABET[idx3],
    ]
}

/// Derives the `32`-byte `ChaCha20Poly1305` AEAD key from the byte-exact `1,260 B` `X-Wing`
/// hybrid transcript synchronized 1:1 with `../s3nomi_site` `6.8.1` & `40.2.2`.
#[allow(clippy::too_many_arguments)]
pub fn derive_pair_xwing_aead_key(
    ss_mlkem768: &[u8; 32],
    ss_x25519: &[u8; 32],
    mlkem768_ct: &[u8; MLKEM768_CT_LEN],
    sender_x25519_pk: &[u8; X25519_KEY_LEN],
    app_x25519_pk: &[u8; X25519_KEY_LEN],
    app_mlkem768_ek: &[u8; MLKEM768_EK_LEN],
    slot4: &[u8; 4],
    sas4: &[u8; 4],
    pin4: &[u8; 4],
) -> Zeroizing<[u8; 32]> {
    let ek_hash = blake3::hash(app_mlkem768_ek);
    let mut transcript = Zeroizing::new([0u8; 1260]);
    transcript[0..32].copy_from_slice(ss_mlkem768);
    transcript[32..64].copy_from_slice(ss_x25519);
    transcript[64..1152].copy_from_slice(mlkem768_ct);
    transcript[1152..1184].copy_from_slice(sender_x25519_pk);
    transcript[1184..1216].copy_from_slice(app_x25519_pk);
    transcript[1216..1248].copy_from_slice(ek_hash.as_bytes());
    transcript[1248..1252].copy_from_slice(slot4);
    transcript[1252..1256].copy_from_slice(sas4);
    transcript[1256..1260].copy_from_slice(pin4);

    Zeroizing::new(blake3::derive_key(
        PAIR_XWING_SEAL_KDF_CONTEXT,
        &*transcript,
    ))
}

/// Builds the 9-byte AEAD AAD `b"S3P\x03:" || slot4_ascii_4B`.
#[inline]
pub fn build_pair_aead_aad(slot4: &[u8; 4]) -> [u8; 9] {
    [
        PAIR_AEAD_AAD_PREFIX[0],
        PAIR_AEAD_AAD_PREFIX[1],
        PAIR_AEAD_AAD_PREFIX[2],
        PAIR_AEAD_AAD_PREFIX[3],
        PAIR_AEAD_AAD_PREFIX[4],
        slot4[0],
        slot4[1],
        slot4[2],
        slot4[3],
    ]
}

/// Sealed ephemeral output produced by [`seal_pair_envelope_local`].
#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct SealedPairCiphertext {
    pub sender_x25519_pk: [u8; X25519_KEY_LEN],
    pub mlkem768_ct: Vec<u8>,
    pub ciphertext: Vec<u8>,
}

impl fmt::Debug for SealedPairCiphertext {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SealedPairCiphertext")
            .field("sender_x25519_pk_len", &self.sender_x25519_pk.len())
            .field("mlkem768_ct_len", &self.mlkem768_ct.len())
            .field("ciphertext_len", &self.ciphertext.len())
            .finish()
    }
}

/// Validates peer keys, verifies `sas4` in constant time **before** encapsulation, runs hybrid
/// `X25519 + ML-KEM-768` encapsulation, and AEAD-seals `plaintext` under the `1,260 B` transcript.
pub fn seal_pair_envelope_local(
    app_x25519_pk: &[u8; X25519_KEY_LEN],
    app_mlkem768_ek: &[u8; MLKEM768_EK_LEN],
    slot4: &[u8; 4],
    sas4: &[u8; 4],
    pin4: &[u8; 4],
    plaintext: &[u8],
) -> Result<SealedPairCiphertext, S3nomiError> {
    if plaintext.is_empty() || plaintext.len() > MAX_PAIR_PLAINTEXT_BYTES {
        return Err(S3nomiError::object_too_large_for_buffer(format!(
            "Pairing plaintext ({} bytes) must be within 1..={MAX_PAIR_PLAINTEXT_BYTES} bytes",
            plaintext.len()
        )));
    }
    let app_pk = validate_x25519_public_key(app_x25519_pk)?;
    let app_ek = validate_mlkem768_encaps_key(app_mlkem768_ek)?;

    let expected_sas4 = compute_pair_sas4(pin4, slot4, app_x25519_pk, app_mlkem768_ek);
    if !ct_eq_bytes(&expected_sas4, sas4) {
        return Err(S3nomiError::pairing_sas_mismatch(
            "Pairing verification code (SAS) mismatch — aborted before key encapsulation",
        ));
    }

    let mut sender_sk_raw = Zeroizing::new([0u8; 32]);
    getrandom::getrandom(&mut sender_sk_raw[..]).map_err(|e| {
        S3nomiError::internal(format!("CSPRNG failure generating sender X25519 key: {e}"))
    })?;
    let sender_sk = x25519_dalek::StaticSecret::from(*sender_sk_raw);
    let sender_pk = x25519_dalek::PublicKey::from(&sender_sk);
    let sender_pk_bytes = sender_pk.to_bytes();
    validate_x25519_public_key(&sender_pk_bytes)?;

    let shared_x25519 = sender_sk.diffie_hellman(&app_pk);
    if !shared_x25519.was_contributory() || ct_eq_bytes(shared_x25519.as_bytes(), &[0u8; 32]) {
        return Err(S3nomiError::internal(
            "X25519 key agreement produced non-contributory all-zero secret",
        ));
    }
    let ss_x25519 = Zeroizing::new(shared_x25519.to_bytes());

    let mut rng = GetrandomRng;
    let (ssk_kem, ct_kem) = app_ek
        .try_encaps_with_rng(&mut rng)
        .map_err(|e| S3nomiError::internal(format!("ML-KEM-768 encapsulation failed: {e}")))?;
    let ss_mlkem = Zeroizing::new(ssk_kem.into_bytes());
    let ct_bytes = ct_kem.into_bytes();

    let aead_key = derive_pair_xwing_aead_key(
        &ss_mlkem,
        &ss_x25519,
        &ct_bytes,
        &sender_pk_bytes,
        app_x25519_pk,
        app_mlkem768_ek,
        slot4,
        sas4,
        pin4,
    );
    let aad = build_pair_aead_aad(slot4);
    let cipher = ChaCha20Poly1305::new((&*aead_key).into());
    let nonce = chacha20poly1305::Nonce::from_slice(&[0u8; 12]);

    let ct_total = plaintext
        .len()
        .checked_add(16)
        .ok_or_else(|| S3nomiError::object_too_large_for_buffer("Pairing ciphertext overflow"))?;
    let mut sealed = Zeroizing::new(Vec::new());
    if sealed.try_reserve_exact(ct_total).is_err() {
        return Err(S3nomiError::object_too_large_for_buffer(
            "Unable to reserve pairing ciphertext buffer",
        ));
    }
    sealed.extend_from_slice(plaintext);
    let tag = cipher
        .encrypt_in_place_detached(nonce, &aad, &mut sealed[..])
        .map_err(|e| S3nomiError::internal(format!("Pairing AEAD seal failed: {e}")))?;
    sealed.extend_from_slice(tag.as_slice());

    Ok(SealedPairCiphertext {
        sender_x25519_pk: sender_pk_bytes,
        mlkem768_ct: ct_bytes.to_vec(),
        ciphertext: std::mem::take(&mut *sealed),
    })
}

/// Decapsulates and AEAD-unseals a relay ciphertext in `Zeroizing` memory, mapping AEAD tag
/// failure (including honeypot seals lacking `pin4`) to `S3nomiErrorCode::PairingSasMismatch`.
#[allow(clippy::too_many_arguments)]
pub fn unseal_pair_ciphertext_local(
    app_x25519_sk: &[u8; X25519_KEY_LEN],
    app_x25519_pk: &[u8; X25519_KEY_LEN],
    app_mlkem768_dk: &[u8; MLKEM768_DK_LEN],
    app_mlkem768_ek: &[u8; MLKEM768_EK_LEN],
    slot4: &[u8; 4],
    sas4: &[u8; 4],
    pin4: &[u8; 4],
    sender_x25519_pk: &[u8; X25519_KEY_LEN],
    mlkem768_ct: &[u8; MLKEM768_CT_LEN],
    ciphertext: &[u8],
) -> Result<Zeroizing<Vec<u8>>, S3nomiError> {
    if ciphertext.len() < 16 || ciphertext.len() > MAX_PAIR_SEALED_CIPHERTEXT_BYTES {
        return Err(S3nomiError::pairing_sas_mismatch(
            "Pairing ciphertext length is outside valid bounds",
        ));
    }

    let sender_pk = validate_x25519_public_key(sender_x25519_pk).map_err(|_| {
        S3nomiError::pairing_sas_mismatch("Sender X25519 public key failed contributory validation")
    })?;
    let app_sk = x25519_dalek::StaticSecret::from(*app_x25519_sk);
    let shared_x25519 = app_sk.diffie_hellman(&sender_pk);
    if !shared_x25519.was_contributory() || ct_eq_bytes(shared_x25519.as_bytes(), &[0u8; 32]) {
        return Err(S3nomiError::pairing_sas_mismatch(
            "Sender X25519 key exchange produced non-contributory secret",
        ));
    }
    let ss_x25519 = Zeroizing::new(shared_x25519.to_bytes());

    let dk = ml_kem_768::DecapsKey::try_from_bytes(*app_mlkem768_dk)
        .map_err(|_| S3nomiError::internal("Invalid local ML-KEM-768 decapsulation key"))?;
    let ct = ml_kem_768::CipherText::try_from_bytes(*mlkem768_ct)
        .map_err(|_| S3nomiError::pairing_sas_mismatch("Malformed ML-KEM-768 ciphertext"))?;
    let ssk_kem = dk
        .try_decaps(&ct)
        .map_err(|_| S3nomiError::pairing_sas_mismatch("ML-KEM-768 decapsulation failed"))?;
    let ss_mlkem = Zeroizing::new(ssk_kem.into_bytes());

    let aead_key = derive_pair_xwing_aead_key(
        &ss_mlkem,
        &ss_x25519,
        mlkem768_ct,
        sender_x25519_pk,
        app_x25519_pk,
        app_mlkem768_ek,
        slot4,
        sas4,
        pin4,
    );
    let aad = build_pair_aead_aad(slot4);
    let cipher = ChaCha20Poly1305::new((&*aead_key).into());
    let nonce = chacha20poly1305::Nonce::from_slice(&[0u8; 12]);

    let mut plain = Zeroizing::new(Vec::new());
    if plain.try_reserve_exact(ciphertext.len()).is_err() {
        return Err(S3nomiError::object_too_large_for_buffer(
            "Unable to reserve pairing unseal buffer",
        ));
    }
    plain.extend_from_slice(ciphertext);
    cipher
        .decrypt_in_place(nonce, &aad, &mut *plain)
        .map_err(|_| {
            S3nomiError::pairing_sas_mismatch(
                "Pairing AEAD authentication failed (PIN/SAS mismatch or tampered relay payload)",
            )
        })?;
    Ok(plain)
}

/// Active target-side `SLOT4-SAS4-PIN4` `X-Wing` pairing session held strictly in zeroizing RAM.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct ActivePairingSession {
    site_origin: String,
    slot4: [u8; 4],
    sas4: [u8; 4],
    pin4: [u8; 4],
    consume_token: String,
    expires_in_secs: u64,
    app_x25519_sk: [u8; X25519_KEY_LEN],
    app_x25519_pk: [u8; X25519_KEY_LEN],
    app_mlkem768_dk: Vec<u8>,
    app_mlkem768_ek: Vec<u8>,
}

impl fmt::Debug for ActivePairingSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ActivePairingSession")
            .field("site_origin", &self.site_origin)
            .field("slot_id", &self.slot_id())
            .field("sas4", &self.sas4())
            .field("pin4", &"***REDACTED***")
            .field("consume_token", &"***REDACTED***")
            .field("expires_in_secs", &self.expires_in_secs)
            .field("app_x25519_sk", &"***REDACTED***")
            .field("app_mlkem768_dk", &"***REDACTED***")
            .finish()
    }
}

impl ActivePairingSession {
    /// Returns the 14-character formatted pairing code `"SLOT4-SAS4-PIN4"` inside `Zeroizing`.
    pub fn formatted_code(&self) -> Zeroizing<String> {
        let mut out = Zeroizing::new(String::with_capacity(14));
        for (idx, group) in [&self.slot4, &self.sas4, &self.pin4]
            .into_iter()
            .enumerate()
        {
            if idx > 0 {
                out.push('-');
            }
            for &b in group {
                out.push(b as char);
            }
        }
        out
    }

    /// Returns the 4-character uppercase Crockford Base32 `SLOT4` identifier.
    pub fn slot_id(&self) -> &str {
        std::str::from_utf8(&self.slot4).unwrap_or("????")
    }

    /// Returns the 4-character `pin4`-keyed SAS checksum string.
    pub fn sas4(&self) -> &str {
        std::str::from_utf8(&self.sas4).unwrap_or("????")
    }

    /// Returns the server-issued TTL in seconds (typically `120`).
    pub fn expires_in_secs(&self) -> u64 {
        self.expires_in_secs
    }

    /// Returns the normalized HTTPS (or loopback HTTP) site origin URL.
    pub fn site_origin(&self) -> &str {
        &self.site_origin
    }
}

fn normalize_pairing_site_origin(site_origin: &str) -> Result<String, S3nomiError> {
    let trimmed = site_origin.trim().trim_end_matches('/');
    let canonical = crate::s3_client::canonicalize_official_www_url(trimmed);
    let normalized = canonical.trim_end_matches('/');
    ensure_endpoint_secure_transport(normalized)?;
    Ok(normalized.to_string())
}

fn format_retry_after_suffix(headers: &HeaderMap) -> String {
    headers
        .get("retry-after")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<u64>().ok())
        .map(|s| format!(" (Retry-After: {}s)", s.clamp(1, 300)))
        .unwrap_or_default()
}

#[cfg(not(target_arch = "wasm32"))]
fn select_relay_client(
    origin: &str,
    allow_enterprise_os_roots: bool,
) -> Result<(&'static reqwest::blocking::Client, bool), S3nomiError> {
    if !allow_enterprise_os_roots && is_strict_s3nomi_official_endpoint(origin) {
        Ok((crate::s3_client::get_strict_s3nomi_pq_client()?, true))
    } else {
        Ok((get_shared_client()?, false))
    }
}

#[cfg(target_arch = "wasm32")]
fn select_relay_client(
    _origin: &str,
    _allow_enterprise_os_roots: bool,
) -> Result<(&'static crate::s3_client::wasm_http::ReqwestClient, bool), S3nomiError> {
    Ok((get_shared_client()?, false))
}

fn claim_post_headers(bearer_token: Option<&str>) -> Result<HeaderMap, S3nomiError> {
    let mut headers = HeaderMap::new();
    headers.insert(
        HeaderName::from_static("x-s3nomi-claim"),
        HeaderValue::from_static("1"),
    );
    headers.insert(
        HeaderName::from_static("content-type"),
        HeaderValue::from_static("application/json"),
    );
    if let Some(tok) = bearer_token {
        let hv = HeaderValue::from_str(&format!("Bearer {tok}")).map_err(|_| {
            S3nomiError::internal("Relay consume_token contains invalid HTTP header bytes")
        })?;
        headers.insert(HeaderName::from_static("authorization"), hv);
    }
    Ok(headers)
}

fn claim_get_headers() -> HeaderMap {
    let mut headers = HeaderMap::new();
    headers.insert(
        HeaderName::from_static("x-s3nomi-claim"),
        HeaderValue::from_static("1"),
    );
    headers
}

fn map_transport_send_err(
    op_label: &str,
    err: &(dyn std::error::Error + 'static),
    is_connect: bool,
    is_timeout: bool,
    is_strict_pq: bool,
) -> S3nomiError {
    if let Some(sec_err) = extract_transport_security_error_for_endpoint(err, is_strict_pq) {
        return sec_err;
    }
    let code = if is_connect || is_timeout {
        S3nomiErrorCode::StreamInterrupted
    } else {
        S3nomiErrorCode::Internal
    };
    let msg = redact_diagnostic_text(format!("{op_label} failed: {err}"));
    S3nomiError::new(code, msg)
}

#[derive(Serialize)]
struct PairInitRequestJson<'a> {
    app_x25519_pk: &'a str,
    app_mlkem768_ek: &'a str,
}

#[derive(Deserialize, Zeroize, ZeroizeOnDrop)]
struct PairInitResponseJson {
    slot_id: String,
    consume_token: String,
    expires_in: u64,
}

#[derive(Deserialize)]
struct PairLookupResponseJson {
    #[serde(default)]
    slot_id: Option<String>,
    app_x25519_pk: String,
    app_mlkem768_ek: String,
}

#[derive(Serialize)]
struct PairSealRequestJson<'a> {
    slot_id: &'a str,
    sender_x25519_pk: &'a str,
    mlkem768_ct: &'a str,
    ciphertext: &'a str,
}

#[derive(Serialize, Zeroize, ZeroizeOnDrop)]
struct PairConsumeRequestJson {
    slot_id: String,
}

#[derive(Deserialize, Zeroize, ZeroizeOnDrop)]
struct PairConsumeResponseJson {
    sender_x25519_pk: String,
    mlkem768_ct: String,
    ciphertext: String,
}

#[derive(Serialize, Zeroize, ZeroizeOnDrop)]
struct RotateKeyRequestJson {
    access_key_id: String,
    secret_access_key: String,
    #[zeroize(skip)]
    confirm_rotate: &'static str,
    #[zeroize(skip)]
    format: &'static str,
    lang: String,
}

#[derive(Deserialize, Zeroize, ZeroizeOnDrop)]
struct RotateKeyResponseJson {
    tenant_id: String,
    #[serde(default)]
    bucket: Option<String>,
    access_key: String,
    secret_key: String,
    endpoint_url: String,
}

fn validate_consume_token(raw: &str) -> Result<Zeroizing<String>, S3nomiError> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > 512
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'='))
    {
        return Err(S3nomiError::internal(
            "Relay returned malformed consume_token",
        ));
    }
    Ok(Zeroizing::new(trimmed.to_string()))
}

/// Target device Step 1: generates ephemeral `X25519` + FIPS 203 `ML-KEM-768` keypairs and a
/// local 20-bit CSPRNG `pin4` (never transmitted to the relay), registers `POST <origin>/api/pair/init`,
/// and returns [`ActivePairingSession`] displaying `"SLOT4-SAS4-PIN4"`.
pub fn init_pairing_slot_on_relay(
    site_origin: &str,
    allow_enterprise_os_roots: bool,
) -> Result<ActivePairingSession, S3nomiError> {
    let origin = normalize_pairing_site_origin(site_origin)?;
    let (client, is_strict_pq) = select_relay_client(&origin, allow_enterprise_os_roots)?;

    let mut x25519_sk_raw = Zeroizing::new([0u8; X25519_KEY_LEN]);
    getrandom::getrandom(&mut x25519_sk_raw[..]).map_err(|e| {
        S3nomiError::internal(format!("CSPRNG failure generating X25519 pairing key: {e}"))
    })?;
    let x25519_sk = x25519_dalek::StaticSecret::from(*x25519_sk_raw);
    let x25519_pk = x25519_dalek::PublicKey::from(&x25519_sk);
    let x25519_pk_bytes = x25519_pk.to_bytes();
    validate_x25519_public_key(&x25519_pk_bytes)?;

    let mut rng = GetrandomRng;
    let (mlkem_ek, mlkem_dk) = ml_kem_768::KG::try_keygen_with_rng(&mut rng)
        .map_err(|e| S3nomiError::internal(format!("ML-KEM-768 keygen failed: {e}")))?;
    let mlkem_ek_bytes = mlkem_ek.into_bytes();
    let mlkem_dk_bytes = Zeroizing::new(mlkem_dk.into_bytes());
    let pin4 = generate_csprng_pin4()?;

    let pk_b64 = encode_base64url_nopad(&x25519_pk_bytes)?;
    let ek_b64 = encode_base64url_nopad(&mlkem_ek_bytes)?;
    let req_body = serde_json::to_vec(&PairInitRequestJson {
        app_x25519_pk: &pk_b64,
        app_mlkem768_ek: &ek_b64,
    })
    .map_err(|e| {
        S3nomiError::internal(format!("Failed serializing /api/pair/init request: {e}"))
    })?;

    let url = format!("{origin}/api/pair/init");
    let headers = claim_post_headers(None)?;
    let resp = client
        .post(&url)
        .headers(headers)
        .body(req_body)
        .timeout(DEFAULT_CONTROL_PLANE_TIMEOUT)
        .send()
        .map_err(|err| {
            map_transport_send_err(
                "POST /api/pair/init",
                &err,
                err.is_connect(),
                err.is_timeout(),
                is_strict_pq,
            )
        })?;

    let status = resp.status();
    let code = status.as_u16();
    if (300..400).contains(&code) {
        drop(resp);
        return Err(S3nomiError::invalid_endpoint(
            "Security error: HTTP redirect on /api/pair/init is forbidden",
        ));
    }
    if !status.is_success() {
        let retry_suffix = format_retry_after_suffix(resp.headers());
        let err_text = read_bounded_error_text(resp, 8 * 1024);
        let safe = redact_diagnostic_text(err_text);
        if code == 429 {
            return Err(S3nomiError::rate_limited(format!(
                "Pairing relay rate limited /api/pair/init{retry_suffix}: {safe}"
            )));
        }
        return Err(S3nomiError::stream_interrupted(format!(
            "Pairing relay POST /api/pair/init returned HTTP {code}: {safe}"
        )));
    }

    let raw_body = Zeroizing::new(
        match read_bounded_body_checked(
            resp,
            1,
            1,
            MAX_PAIR_CONTROL_RESPONSE_BYTES,
            16 * 1024,
            "Failed reading /api/pair/init response",
            |declared, cap| match declared {
                Some(len) => format!("/api/pair/init response ({len} bytes) exceeds {cap} bytes"),
                None => format!("/api/pair/init response exceeds {cap} bytes"),
            },
        ) {
            RetryDecision::Done(b) => b,
            RetryDecision::Retry => {
                return Err(S3nomiError::stream_interrupted(
                    "Incomplete response body from /api/pair/init",
                ))
            }
            RetryDecision::Fail(err) => return Err(err),
        },
    );

    let parsed: PairInitResponseJson = serde_json::from_slice(&raw_body).map_err(|_| {
        S3nomiError::internal("Pairing relay /api/pair/init returned malformed JSON")
    })?;
    let slot4 = normalize_crockford_4(&parsed.slot_id, "slot_id")?;
    let consume_token = validate_consume_token(&parsed.consume_token)?;
    let sas4 = compute_pair_sas4(&pin4, &slot4, &x25519_pk_bytes, &mlkem_ek_bytes);

    Ok(ActivePairingSession {
        site_origin: origin,
        slot4,
        sas4,
        pin4: *pin4,
        consume_token: consume_token.to_string(),
        expires_in_secs: parsed.expires_in,
        app_x25519_sk: x25519_sk.to_bytes(),
        app_x25519_pk: x25519_pk_bytes,
        app_mlkem768_dk: mlkem_dk_bytes.to_vec(),
        app_mlkem768_ek: mlkem_ek_bytes.to_vec(),
    })
}

/// Target device Step 2: polls `POST <origin>/api/pair/consume` (`Authorization: Bearer <token>`),
/// returning `Ok(None)` on `202 Accepted`, `Err(PairingSlotExpired)` on `404`/`410`/`409`, and
/// decapsulating + unsealing + validating [`ParsedClaimOrPairingPayloadV1`] on `200 OK`.
pub fn poll_consume_pairing_slot(
    active: &ActivePairingSession,
    allow_enterprise_os_roots: bool,
) -> Result<Option<ParsedClaimOrPairingPayloadV1>, S3nomiError> {
    let origin = normalize_pairing_site_origin(&active.site_origin)?;
    let (client, is_strict_pq) = select_relay_client(&origin, allow_enterprise_os_roots)?;

    let req_struct = PairConsumeRequestJson {
        slot_id: active.slot_id().to_string(),
    };
    let mut req_body = Zeroizing::new(serde_json::to_vec(&req_struct).map_err(|e| {
        S3nomiError::internal(format!("Failed serializing /api/pair/consume request: {e}"))
    })?);

    let url = format!("{origin}/api/pair/consume");
    let headers = claim_post_headers(Some(&active.consume_token))?;
    let resp = client
        .post(&url)
        .headers(headers)
        .body(std::mem::take(&mut *req_body))
        .timeout(DEFAULT_CONTROL_PLANE_TIMEOUT)
        .send()
        .map_err(|err| {
            map_transport_send_err(
                "POST /api/pair/consume",
                &err,
                err.is_connect(),
                err.is_timeout(),
                is_strict_pq,
            )
        })?;

    let status = resp.status();
    let code = status.as_u16();
    if (300..400).contains(&code) {
        drop(resp);
        return Err(S3nomiError::invalid_endpoint(
            "Security error: HTTP redirect on /api/pair/consume is forbidden",
        ));
    }
    if code == 202 {
        let _ = read_bounded_error_text(resp, 1024);
        return Ok(None);
    }
    if code == 404 || code == 410 || code == 409 {
        let _ = read_bounded_error_text(resp, 4 * 1024);
        return Err(S3nomiError::pairing_slot_expired(
            "Pairing slot expired or already consumed",
        ));
    }
    if !status.is_success() {
        let retry_suffix = format_retry_after_suffix(resp.headers());
        let err_text = read_bounded_error_text(resp, 8 * 1024);
        let safe = redact_diagnostic_text(err_text);
        if code == 429 {
            return Err(S3nomiError::rate_limited(format!(
                "Pairing relay rate limited /api/pair/consume{retry_suffix}: {safe}"
            )));
        }
        if code == 401 || code == 403 {
            return Err(S3nomiError::auth_failed(format!(
                "Pairing consume token rejected (HTTP {code}): {safe}"
            )));
        }
        return Err(S3nomiError::stream_interrupted(format!(
            "Pairing relay POST /api/pair/consume returned HTTP {code}: {safe}"
        )));
    }

    let raw_body = Zeroizing::new(
        match read_bounded_body_checked(
            resp,
            1,
            1,
            MAX_PAIR_CONSUME_RESPONSE_BYTES,
            16 * 1024,
            "Failed reading /api/pair/consume response",
            |declared, cap| match declared {
                Some(len) => {
                    format!("/api/pair/consume response ({len} bytes) exceeds {cap} bytes")
                }
                None => format!("/api/pair/consume response exceeds {cap} bytes"),
            },
        ) {
            RetryDecision::Done(b) => b,
            RetryDecision::Retry => {
                return Err(S3nomiError::stream_interrupted(
                    "Incomplete response body from /api/pair/consume",
                ))
            }
            RetryDecision::Fail(err) => return Err(err),
        },
    );

    let parsed: PairConsumeResponseJson = serde_json::from_slice(&raw_body).map_err(|_| {
        S3nomiError::pairing_sas_mismatch("Pairing relay /api/pair/consume returned malformed JSON")
    })?;

    let sender_pk_vec =
        decode_base64url_nopad_bounded(parsed.sender_x25519_pk.trim(), X25519_KEY_LEN).map_err(
            |_| S3nomiError::pairing_sas_mismatch("Malformed sender_x25519_pk from relay"),
        )?;
    let sender_pk: [u8; X25519_KEY_LEN] = sender_pk_vec.as_slice().try_into().map_err(|_| {
        S3nomiError::pairing_sas_mismatch("sender_x25519_pk must be exactly 32 bytes")
    })?;

    let ct_vec = decode_base64url_nopad_bounded(parsed.mlkem768_ct.trim(), MLKEM768_CT_LEN)
        .map_err(|_| S3nomiError::pairing_sas_mismatch("Malformed mlkem768_ct from relay"))?;
    let ct_arr: [u8; MLKEM768_CT_LEN] = ct_vec.as_slice().try_into().map_err(|_| {
        S3nomiError::pairing_sas_mismatch("mlkem768_ct must be exactly 1,088 bytes")
    })?;

    let ct_cipher =
        decode_base64url_nopad_bounded(parsed.ciphertext.trim(), MAX_PAIR_SEALED_CIPHERTEXT_BYTES)
            .map_err(|_| S3nomiError::pairing_sas_mismatch("Malformed pairing AEAD ciphertext"))?;
    if ct_cipher.len() < 16 || ct_cipher.len() > MAX_PAIR_SEALED_CIPHERTEXT_BYTES {
        return Err(S3nomiError::pairing_sas_mismatch(
            "Pairing ciphertext length is outside valid bounds",
        ));
    }

    let dk_arr: [u8; MLKEM768_DK_LEN] =
        active.app_mlkem768_dk.as_slice().try_into().map_err(|_| {
            S3nomiError::internal("Invalid local ML-KEM-768 decapsulation key length")
        })?;
    let ek_arr: [u8; MLKEM768_EK_LEN] =
        active.app_mlkem768_ek.as_slice().try_into().map_err(|_| {
            S3nomiError::internal("Invalid local ML-KEM-768 encapsulation key length")
        })?;

    let plaintext = unseal_pair_ciphertext_local(
        &active.app_x25519_sk,
        &active.app_x25519_pk,
        &dk_arr,
        &ek_arr,
        &active.slot4,
        &active.sas4,
        &active.pin4,
        &sender_pk,
        &ct_arr,
        &ct_cipher,
    )?;

    let payload = ParsedClaimOrPairingPayloadV1::parse_bytes(&plaintext)?;
    Ok(Some(payload))
}

/// Sender device flow: normalizes `SLOT4-SAS4-PIN4`, queries `GET <origin>/api/pair/lookup?slot=<SLOT4>`,
/// validates `app_x25519_pk` and FIPS 203 `app_mlkem768_ek`, verifies `compute_pair_sas4 == sas4` in
/// **constant time** (aborting with `PairingSasMismatch` BEFORE encapsulation on mismatch), seals
/// `plaintext_envelope_json` under the `1,260 B` `X-Wing` transcript, and posts `POST <origin>/api/pair/seal`.
pub fn seal_payload_to_pairing_code(
    site_origin: &str,
    code_12: &str,
    plaintext_envelope_json: &[u8],
    allow_enterprise_os_roots: bool,
) -> Result<(), S3nomiError> {
    let origin = normalize_pairing_site_origin(site_origin)?;
    let parsed_code = normalize_crockford_pair_code_12(code_12)?;
    if plaintext_envelope_json.is_empty()
        || plaintext_envelope_json.len() > MAX_PAIR_PLAINTEXT_BYTES
    {
        return Err(S3nomiError::object_too_large_for_buffer(format!(
            "Pairing envelope payload ({} bytes) must be within 1..={MAX_PAIR_PLAINTEXT_BYTES} bytes",
            plaintext_envelope_json.len()
        )));
    }

    let (client, is_strict_pq) = select_relay_client(&origin, allow_enterprise_os_roots)?;
    let slot_str = std::str::from_utf8(&parsed_code.slot4)
        .map_err(|_| S3nomiError::pairing_code_invalid("Invalid pairing slot identifier"))?;

    let lookup_url = format!("{origin}/api/pair/lookup?slot={slot_str}");
    let lookup_resp = client
        .get(&lookup_url)
        .headers(claim_get_headers())
        .timeout(DEFAULT_CONTROL_PLANE_TIMEOUT)
        .send()
        .map_err(|err| {
            map_transport_send_err(
                "GET /api/pair/lookup",
                &err,
                err.is_connect(),
                err.is_timeout(),
                is_strict_pq,
            )
        })?;

    let lookup_status = lookup_resp.status();
    let lookup_code = lookup_status.as_u16();
    if (300..400).contains(&lookup_code) {
        drop(lookup_resp);
        return Err(S3nomiError::invalid_endpoint(
            "Security error: HTTP redirect on /api/pair/lookup is forbidden",
        ));
    }
    if lookup_code == 404 || lookup_code == 410 || lookup_code == 409 {
        let _ = read_bounded_error_text(lookup_resp, 4 * 1024);
        return Err(S3nomiError::pairing_slot_expired(
            "Pairing slot expired, not found, or already sealed",
        ));
    }
    if !lookup_status.is_success() {
        let retry_suffix = format_retry_after_suffix(lookup_resp.headers());
        let err_text = read_bounded_error_text(lookup_resp, 8 * 1024);
        let safe = redact_diagnostic_text(err_text);
        if lookup_code == 429 {
            return Err(S3nomiError::rate_limited(format!(
                "Pairing relay rate limited /api/pair/lookup{retry_suffix}: {safe}"
            )));
        }
        return Err(S3nomiError::stream_interrupted(format!(
            "Pairing relay GET /api/pair/lookup returned HTTP {lookup_code}: {safe}"
        )));
    }

    let lookup_raw = Zeroizing::new(
        match read_bounded_body_checked(
            lookup_resp,
            1,
            1,
            MAX_PAIR_CONTROL_RESPONSE_BYTES,
            16 * 1024,
            "Failed reading /api/pair/lookup response",
            |declared, cap| match declared {
                Some(len) => format!("/api/pair/lookup response ({len} bytes) exceeds {cap} bytes"),
                None => format!("/api/pair/lookup response exceeds {cap} bytes"),
            },
        ) {
            RetryDecision::Done(b) => b,
            RetryDecision::Retry => {
                return Err(S3nomiError::stream_interrupted(
                    "Incomplete response body from /api/pair/lookup",
                ))
            }
            RetryDecision::Fail(err) => return Err(err),
        },
    );

    let lookup: PairLookupResponseJson = serde_json::from_slice(&lookup_raw).map_err(|_| {
        S3nomiError::internal("Pairing relay /api/pair/lookup returned malformed JSON")
    })?;
    if let Some(ref returned_slot) = lookup.slot_id {
        let norm_returned = normalize_crockford_4(returned_slot, "slot_id")?;
        if !ct_eq_bytes(&norm_returned, &parsed_code.slot4) {
            return Err(S3nomiError::pairing_code_invalid(
                "Pairing relay returned mismatched slot_id",
            ));
        }
    }

    let app_pk_vec = decode_base64url_nopad_bounded(lookup.app_x25519_pk.trim(), X25519_KEY_LEN)
        .map_err(|_| S3nomiError::internal("Malformed app_x25519_pk from /api/pair/lookup"))?;
    let app_pk: [u8; X25519_KEY_LEN] = app_pk_vec
        .as_slice()
        .try_into()
        .map_err(|_| S3nomiError::internal("app_x25519_pk must be exactly 32 bytes"))?;

    let app_ek_vec = decode_base64url_nopad_bounded(lookup.app_mlkem768_ek.trim(), MLKEM768_EK_LEN)
        .map_err(|_| S3nomiError::internal("Malformed app_mlkem768_ek from /api/pair/lookup"))?;
    let app_ek: [u8; MLKEM768_EK_LEN] = app_ek_vec
        .as_slice()
        .try_into()
        .map_err(|_| S3nomiError::internal("app_mlkem768_ek must be exactly 1,184 bytes"))?;

    // Validates peer keys, checks `sas4` in constant time BEFORE encapsulation, and seals!
    let sealed = seal_pair_envelope_local(
        &app_pk,
        &app_ek,
        &parsed_code.slot4,
        &parsed_code.sas4,
        &parsed_code.pin4,
        plaintext_envelope_json,
    )?;

    let sender_pk_b64 = encode_base64url_nopad(&sealed.sender_x25519_pk)?;
    let mlkem_ct_b64 = encode_base64url_nopad(&sealed.mlkem768_ct)?;
    let ct_b64 = encode_base64url_nopad(&sealed.ciphertext)?;
    let seal_body = serde_json::to_vec(&PairSealRequestJson {
        slot_id: slot_str,
        sender_x25519_pk: &sender_pk_b64,
        mlkem768_ct: &mlkem_ct_b64,
        ciphertext: &ct_b64,
    })
    .map_err(|e| {
        S3nomiError::internal(format!("Failed serializing /api/pair/seal request: {e}"))
    })?;

    let seal_url = format!("{origin}/api/pair/seal");
    let seal_resp = client
        .post(&seal_url)
        .headers(claim_post_headers(None)?)
        .body(seal_body)
        .timeout(DEFAULT_CONTROL_PLANE_TIMEOUT)
        .send()
        .map_err(|err| {
            map_transport_send_err(
                "POST /api/pair/seal",
                &err,
                err.is_connect(),
                err.is_timeout(),
                is_strict_pq,
            )
        })?;

    let seal_status = seal_resp.status();
    let seal_code = seal_status.as_u16();
    if (300..400).contains(&seal_code) {
        drop(seal_resp);
        return Err(S3nomiError::invalid_endpoint(
            "Security error: HTTP redirect on /api/pair/seal is forbidden",
        ));
    }
    if seal_code == 404 || seal_code == 410 || seal_code == 409 {
        let _ = read_bounded_error_text(seal_resp, 4 * 1024);
        return Err(S3nomiError::pairing_slot_expired(
            "Pairing slot expired or was already sealed",
        ));
    }
    if !seal_status.is_success() {
        let retry_suffix = format_retry_after_suffix(seal_resp.headers());
        let err_text = read_bounded_error_text(seal_resp, 8 * 1024);
        let safe = redact_diagnostic_text(err_text);
        if seal_code == 429 {
            return Err(S3nomiError::rate_limited(format!(
                "Pairing relay rate limited /api/pair/seal{retry_suffix}: {safe}"
            )));
        }
        return Err(S3nomiError::stream_interrupted(format!(
            "Pairing relay POST /api/pair/seal returned HTTP {seal_code}: {safe}"
        )));
    }
    let _ = read_bounded_error_text(seal_resp, 4 * 1024);
    Ok(())
}

/// Convenience helper sealing a validated [`ParsedClaimOrPairingPayloadV1`] directly to a
/// 12-character `SLOT4-SAS4-PIN4` code via [`seal_payload_to_pairing_code`].
pub fn seal_claim_or_guardian_to_pairing_code(
    site_origin: &str,
    code_12: &str,
    payload: &ParsedClaimOrPairingPayloadV1,
    allow_enterprise_os_roots: bool,
) -> Result<(), S3nomiError> {
    let json = payload.to_canonical_json_bytes()?;
    seal_payload_to_pairing_code(site_origin, code_12, &json, allow_enterprise_os_roots)
}

#[inline]
fn has_forbidden_cred_char(c: char) -> bool {
    c.is_control() || is_unicode_bidi_control(c) || is_zero_width_spoof_char(c)
}

/// Rotates compromised S3 account credentials via `POST <origin>/account/rotate-key`
/// (`X-S3nomi-Claim: 1`, `confirm_rotate: "1"`, `format: "json"`), returning a validated
/// `"m": "rotate"` [`ParsedRecoveryKitV1`] ready for `s3nomi-cli rotate` and 1-click stolen
/// device deactivation (`33.2.2`, `40.2.2`).
pub fn rotate_account_key_via_site(
    site_origin: &str,
    access_key_id: &str,
    secret_access_key: &str,
    lang: &str,
    allow_enterprise_os_roots: bool,
) -> Result<ParsedRecoveryKitV1, S3nomiError> {
    let origin = normalize_pairing_site_origin(site_origin)?;
    let clean_ak = access_key_id.trim();
    let clean_sk = secret_access_key.trim();
    if clean_ak.is_empty()
        || clean_ak.chars().any(has_forbidden_cred_char)
        || clean_sk.is_empty()
        || clean_sk.chars().any(has_forbidden_cred_char)
    {
        return Err(S3nomiError::auth_failed(
            "Valid non-empty S3 access_key_id and secret_access_key are required for key rotation",
        ));
    }

    let clean_lang = if lang.trim().is_empty() || lang.chars().any(has_forbidden_cred_char) {
        "en"
    } else {
        lang.trim()
    };

    let (client, is_strict_pq) = select_relay_client(&origin, allow_enterprise_os_roots)?;
    let req_payload = RotateKeyRequestJson {
        access_key_id: clean_ak.to_string(),
        secret_access_key: clean_sk.to_string(),
        confirm_rotate: "1",
        format: "json",
        lang: clean_lang.to_string(),
    };
    let mut req_body = Zeroizing::new(serde_json::to_vec(&req_payload).map_err(|e| {
        S3nomiError::internal(format!(
            "Failed serializing /account/rotate-key request: {e}"
        ))
    })?);

    let url = format!("{origin}/account/rotate-key");
    let resp = client
        .post(&url)
        .headers(claim_post_headers(None)?)
        .body(std::mem::take(&mut *req_body))
        .timeout(DEFAULT_CONTROL_PLANE_TIMEOUT)
        .send()
        .map_err(|err| {
            map_transport_send_err(
                "POST /account/rotate-key",
                &err,
                err.is_connect(),
                err.is_timeout(),
                is_strict_pq,
            )
        })?;

    let status = resp.status();
    let code = status.as_u16();
    if (300..400).contains(&code) {
        drop(resp);
        return Err(S3nomiError::invalid_endpoint(
            "Security error: HTTP redirect on /account/rotate-key is forbidden",
        ));
    }
    if !status.is_success() {
        let err_text = read_bounded_error_text(resp, 8 * 1024);
        let safe = redact_diagnostic_text(err_text);
        if code == 401 || code == 403 {
            return Err(S3nomiError::auth_failed(format!(
                "Account key rotation authentication failed (HTTP {code}): {safe}"
            )));
        }
        if code == 404 {
            return Err(S3nomiError::not_found(format!(
                "Account key rotation endpoint returned 404: {safe}"
            )));
        }
        if code == 429 {
            return Err(S3nomiError::rate_limited(format!(
                "Account key rotation rate limited: {safe}"
            )));
        }
        return Err(S3nomiError::stream_interrupted(format!(
            "POST /account/rotate-key returned HTTP {code}: {safe}"
        )));
    }

    let raw_body = Zeroizing::new(
        match read_bounded_body_checked(
            resp,
            1,
            1,
            MAX_PAIR_CONTROL_RESPONSE_BYTES,
            16 * 1024,
            "Failed reading /account/rotate-key response",
            |declared, cap| match declared {
                Some(len) => {
                    format!("/account/rotate-key response ({len} bytes) exceeds {cap} bytes")
                }
                None => format!("/account/rotate-key response exceeds {cap} bytes"),
            },
        ) {
            RetryDecision::Done(b) => b,
            RetryDecision::Retry => {
                return Err(S3nomiError::stream_interrupted(
                    "Incomplete response body from /account/rotate-key",
                ))
            }
            RetryDecision::Fail(err) => return Err(err),
        },
    );

    let mut parsed: RotateKeyResponseJson = serde_json::from_slice(&raw_body).map_err(|_| {
        S3nomiError::internal("Account key rotation endpoint returned malformed JSON")
    })?;

    let kit = ParsedRecoveryKitV1 {
        mode: KitMode::Rotate,
        endpoint: parsed.endpoint_url.trim().trim_end_matches('/').to_string(),
        tenant: parsed.tenant_id.trim().to_string(),
        bucket: parsed.bucket.take().unwrap_or_default().trim().to_string(),
        access_key: std::mem::take(&mut parsed.access_key),
        secret_key: std::mem::take(&mut parsed.secret_key),
        vault_key: None,
        path_mode: ProfilePathMode::Siv,
    };
    kit.validate()?;
    Ok(kit)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pairing_relay_size_limits_match_site_contract_and_reject_oversized_inputs() {
        assert_eq!(MAX_PAIR_SEALED_CIPHERTEXT_BYTES, 1_048_576);
        assert_eq!(MAX_PAIR_PLAINTEXT_BYTES, 1_048_560);
        assert_eq!(MAX_PAIR_CONSUME_RESPONSE_BYTES, 2 * 1024 * 1024);

        let dummy_pk = [0x11u8; X25519_KEY_LEN];
        let dummy_sk = [0x22u8; X25519_KEY_LEN];
        let dummy_ek = [0x33u8; MLKEM768_EK_LEN];
        let dummy_dk = [0x44u8; MLKEM768_DK_LEN];
        let dummy_ct = [0x55u8; MLKEM768_CT_LEN];
        let slot4 = *b"K7M4";
        let sas4 = *b"9R2W";
        let pin4 = *b"T8X3";

        let oversized_plaintext = vec![0xAAu8; MAX_PAIR_PLAINTEXT_BYTES + 1];
        let seal_err = seal_pair_envelope_local(
            &dummy_pk,
            &dummy_ek,
            &slot4,
            &sas4,
            &pin4,
            &oversized_plaintext,
        )
        .expect_err("plaintext at MAX_PAIR_PLAINTEXT_BYTES + 1 must fail closed");
        assert_eq!(seal_err.code, S3nomiErrorCode::ObjectTooLargeForBuffer);

        let oversized_send_err = seal_payload_to_pairing_code(
            "https://s3nomi.net",
            "K7M4-9R2W-T8X3",
            &oversized_plaintext,
            false,
        )
        .expect_err("seal_payload_to_pairing_code must reject MAX_PAIR_PLAINTEXT_BYTES + 1");
        assert_eq!(
            oversized_send_err.code,
            S3nomiErrorCode::ObjectTooLargeForBuffer
        );

        let oversized_ct = vec![0xBBu8; MAX_PAIR_SEALED_CIPHERTEXT_BYTES + 1];
        let unseal_err = unseal_pair_ciphertext_local(
            &dummy_sk,
            &dummy_pk,
            &dummy_dk,
            &dummy_ek,
            &slot4,
            &sas4,
            &pin4,
            &dummy_pk,
            &dummy_ct,
            &oversized_ct,
        )
        .expect_err("ciphertext at MAX_PAIR_SEALED_CIPHERTEXT_BYTES + 1 must fail closed");
        assert_eq!(unseal_err.code, S3nomiErrorCode::PairingSasMismatch);

        let short_ct = vec![0xCCu8; 15];
        let short_err = unseal_pair_ciphertext_local(
            &dummy_sk, &dummy_pk, &dummy_dk, &dummy_ek, &slot4, &sas4, &pin4, &dummy_pk, &dummy_ct,
            &short_ct,
        )
        .expect_err("ciphertext shorter than 16-byte AEAD tag must fail closed");
        assert_eq!(short_err.code, S3nomiErrorCode::PairingSasMismatch);
    }
}
