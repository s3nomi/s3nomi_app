//! Sealed local `.s3nomi-profile.v3` AEAD codec, `COMPILED_SECURITY_EPOCH` anti-downgrade
//! guard, and Local Unlock Passphrase entropy validator (`33.1`).
//!
//! Wire layout (`40`-byte header + `ChaCha20-Poly1305` ciphertext || `16`-byte Poly1305 tag):
//! - `0..4`:   magic `*b"S3PF"`
//! - `4`:      version `0x03`
//! - `5`:      kdf_profile `0x01` (Argon2id `m = 64 MiB, t = 3, p = 1`)
//! - `6`:      flags (`0x00`; bit 0 = `0x01` for optional 32B WebAuthn `prf` mixing)
//! - `7`:      reserved `0x00`
//! - `8..12`:  `security_epoch_be: [u8; 4]` (big-endian monotonic `u32`)
//! - `12..28`: `csprng_salt: [u8; 16]`
//! - `28..40`: `nonce: [u8; 12]`
//!
//! Associated Authenticated Data (`46` bytes): `b"S3PF\x03:" || header_40B`.

use super::kit_codec::{
    decode_base64url_32_nonzero, has_forbidden_cred_char, validate_s3_credential_pair,
    ProfilePathMode,
};
use crate::crypto_v3::{
    ct_eq_bytes, derive_argon2id_key, derive_master_key_from_vault_key,
    estimate_passphrase_pq_bits, generate_nonce, generate_salt, ENVELOPE_SALT_LEN,
};
use crate::errors::S3nomiError;
use crate::s3_utils::{
    ensure_endpoint_secure_transport, validate_bucket_name, validate_tenant_name,
};
use crate::share_links::encode_base64url_nopad;
use chacha20poly1305::aead::KeyInit;
use chacha20poly1305::{AeadInPlace, ChaCha20Poly1305};
use serde::{Deserialize, Serialize};
use std::fmt;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// Monotonic binary security epoch bound into `.s3nomi-profile.v3` headers/AAD (`33.1`).
pub const COMPILED_SECURITY_EPOCH: u32 = 1;

/// 4-byte wire magic prefix for `.s3nomi-profile.v3`.
pub const SEALED_PROFILE_MAGIC: [u8; 4] = *b"S3PF";

/// Sealed profile wire format version byte.
pub const SEALED_PROFILE_VERSION: u8 = 0x03;

/// Argon2id (`m = 64 MiB, t = 3, p = 1`) KDF profile identifier byte.
pub const SEALED_PROFILE_KDF_ARGON2ID_64MIB: u8 = 0x01;

/// Header flag bit 0: indicates optional 32-byte WebAuthn `prf` secret mixing.
pub const SEALED_PROFILE_FLAG_PRF_MIX: u8 = 0x01;

/// Fixed 40-byte `.s3nomi-profile.v3` header length.
pub const SEALED_PROFILE_HEADER_LEN: usize = 40;

/// Maximum accepted `.s3nomi-profile.v3` wire payload size (`64 KiB`).
pub const SEALED_PROFILE_MAX_BYTES: usize = 64 * 1024;

const SEALED_PROFILE_AAD_PREFIX: &[u8; 6] = b"S3PF\x03:";
const PROFILE_WRAP_SALT_CONTEXT: &str = "s3nomi-v3-profile-wrap-salt-v1";
const PROFILE_PRF_MIX_CONTEXT: &str = "s3nomi-v3-profile-prf-mix-v1";

/// Unambiguous 256-word ASCII phonetic list matching `s3nomi-cli` visual vault fingerprints.
const FINGERPRINT_WORDS: [&str; 256] = [
    "acorn", "agate", "alder", "amber", "anchor", "anise", "anvil", "apple", "apron", "arbor",
    "arrow", "aspen", "aster", "atlas", "atoll", "auger", "aurora", "avocado", "azalea", "badge",
    "badger", "bamboo", "banjo", "banyan", "barley", "basalt", "basin", "beacon", "beaver",
    "beech", "beetle", "belfry", "beryl", "birch", "bison", "blade", "bluff", "boulder", "bramble",
    "brass", "breeze", "briar", "bridge", "brook", "brush", "buckeye", "buffalo", "bulrush",
    "burlap", "butte", "cactus", "cairn", "calico", "camel", "canopy", "canyon", "caper",
    "caribou", "carve", "cascade", "cedar", "celery", "chalet", "chalk", "chamois", "cherry",
    "chestnut", "chime", "cinder", "citron", "clay", "cliff", "clover", "cobalt", "cobble",
    "cocoa", "comet", "compass", "condor", "conifer", "copper", "coral", "cornet", "cotton",
    "cougar", "cove", "coyote", "crane", "creek", "crest", "cricket", "crocus", "crow", "crystal",
    "cypress", "dahlia", "daisy", "dapple", "dawn", "deer", "delta", "desert", "dew", "diadem",
    "dingo", "dogwood", "dolphin", "dove", "dragon", "drift", "drizzle", "druid", "dune", "dusk",
    "eagle", "echo", "eddy", "egret", "elder", "elm", "emerald", "ember", "ermine", "estuary",
    "falcon", "fallow", "fawn", "feather", "fennel", "fern", "ferret", "fiddle", "field", "fig",
    "finch", "fir", "fjord", "flame", "flax", "flicker", "flint", "flora", "flute", "fog",
    "forest", "forge", "fossil", "fox", "frigate", "frost", "fungus", "furnace", "gale", "galley",
    "garden", "garnet", "gazelle", "gecko", "geyser", "ginger", "glacier", "glade", "glen",
    "glint", "gopher", "gorge", "granite", "grape", "gravel", "grebe", "griddle", "griffin",
    "grouse", "grove", "gull", "harbor", "hare", "harp", "harvest", "hawk", "hazel", "heath",
    "hedge", "hemlock", "heron", "hickory", "hill", "hollow", "holly", "honey", "horizon",
    "hornet", "hound", "huckle", "hyacinth", "ibex", "icicle", "iguana", "indigo", "ink", "iris",
    "iron", "island", "ivory", "ivy", "jackal", "jade", "jaguar", "jasper", "jay", "juniper",
    "kestrel", "kettle", "kinglet", "kodiak", "lagoon", "larch", "lark", "laurel", "lava",
    "lavender", "leaf", "ledge", "lemur", "lichen", "lilac", "linden", "linnet", "lion", "lizard",
    "loam", "lobster", "locust", "lodge", "lotus", "lupine", "lynx", "magpie", "mahogany",
    "mallard", "mango", "mantis", "maple", "marble", "marmot", "marsh", "marten", "meadow",
    "melon", "mercury", "mesa", "meteor", "mica", "mink", "minnow", "mist",
];

/// Computes a deterministic non-secret 3-word visual vault fingerprint (`word0-word1-word2`)
/// from the 256-bit vault `master_key` (`33.1`).
pub fn compute_vault_fingerprint(master_key: &[u8; 32]) -> String {
    let mut digest = blake3::keyed_hash(master_key, b"s3nomi-v3-visual-vault-fingerprint");
    let bytes = *digest.as_bytes();
    digest.zeroize();
    let w0 = FINGERPRINT_WORDS[bytes[0] as usize];
    let w1 = FINGERPRINT_WORDS[bytes[1] as usize];
    let w2 = FINGERPRINT_WORDS[bytes[2] as usize];
    format!("{w0}-{w1}-{w2}")
}

/// Validates a Local Unlock Passphrase for `.s3nomi-profile.v3` (`33.1`).
///
/// - Empty / whitespace-only passphrases fail with `MissingVaultKey`.
/// - When `allow_low_entropy_tablet_pin == false`, rejects digit-only PINs, `< 12` Unicode
///   characters, or `estimate_passphrase_pq_bits(passphrase).classical_bits < 50` with
///   `WeakLocalProfilePassphrase`, returning `Ok(false)` on acceptance.
/// - When `allow_low_entropy_tablet_pin == true`, requires `>= 6` characters and returns
///   `Ok(true)` (`low_entropy_pin_warning = true`) when the passphrase falls below the
///   high-entropy floor, or `Ok(false)` when strong.
///
/// Non-empty passphrases are **never** trimmed.
pub fn validate_local_profile_passphrase(
    passphrase: &str,
    allow_low_entropy_tablet_pin: bool,
) -> Result<bool, S3nomiError> {
    if passphrase.trim().is_empty() {
        return Err(S3nomiError::missing_vault_key(
            "Local unlock passphrase cannot be empty",
        ));
    }

    let char_count = passphrase.chars().count();
    let non_ws_chars_exist = passphrase.chars().any(|c| !c.is_whitespace());
    let digit_only = non_ws_chars_exist
        && passphrase
            .chars()
            .filter(|c| !c.is_whitespace())
            .all(|c| c.is_numeric());
    let classical_bits = estimate_passphrase_pq_bits(passphrase).classical_bits;
    let fails_high_entropy = digit_only || char_count < 12 || classical_bits < 50;

    if !allow_low_entropy_tablet_pin {
        if fails_high_entropy {
            return Err(S3nomiError::weak_local_profile_passphrase(
                "Local unlock passphrase is too weak for offline profile protection (requires >= 12 characters, non-digit-only characters, and >= 50 bits estimated entropy)",
            ));
        }
        return Ok(false);
    }

    if char_count < 6 {
        return Err(S3nomiError::weak_local_profile_passphrase(
            "Tablet local unlock PIN must be at least 6 characters long",
        ));
    }
    Ok(fails_high_entropy)
}

/// Decrypted payload stored inside a `.s3nomi-profile.v3` sealed envelope (`33.1`).
#[derive(Clone, Default, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct SealedProfilePayload {
    pub endpoint: String,
    pub tenant: String,
    pub bucket: String,
    pub access_key: String,
    pub secret_key: String,
    pub vault_key: Option<[u8; 32]>,
    pub master_key: [u8; 32],
    pub path_mode: ProfilePathMode,
}

impl fmt::Debug for SealedProfilePayload {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SealedProfilePayload")
            .field("endpoint", &self.endpoint)
            .field("tenant", &self.tenant)
            .field("bucket", &self.bucket)
            .field("access_key", &"***REDACTED***")
            .field("secret_key", &"***REDACTED***")
            .field(
                "vault_key",
                &self.vault_key.as_ref().map(|_| "***REDACTED***"),
            )
            .field("master_key", &"***REDACTED***")
            .field("path_mode", &self.path_mode)
            .finish()
    }
}

impl SealedProfilePayload {
    /// Validates transport security, tenant, bucket, S3 credentials (allowing all-empty offline
    /// recovery profiles), and key consistency.
    pub fn validate(&self) -> Result<(), S3nomiError> {
        let has_any_s3_cfg =
            !self.endpoint.is_empty() || !self.access_key.is_empty() || !self.secret_key.is_empty();
        if has_any_s3_cfg {
            if self.endpoint.trim() != self.endpoint
                || self.endpoint.chars().any(has_forbidden_cred_char)
            {
                return Err(S3nomiError::invalid_endpoint(
                    "Endpoint cannot have leading/trailing whitespace or control characters",
                ));
            }
            ensure_endpoint_secure_transport(&self.endpoint)?;
        }

        if self.tenant.trim() != self.tenant {
            return Err(S3nomiError::invalid_tenant_name(
                "Tenant ID cannot have leading or trailing whitespace",
            ));
        }
        validate_tenant_name(&self.tenant)?;

        if !self.bucket.is_empty() {
            if self.bucket.trim() != self.bucket {
                return Err(S3nomiError::invalid_bucket_name(
                    "Bucket name cannot have leading or trailing whitespace",
                ));
            }
            validate_bucket_name(&self.bucket)?;
        }

        if has_any_s3_cfg {
            validate_s3_credential_pair(&self.access_key, &self.secret_key)?;
        }

        if ct_eq_bytes(&self.master_key, &[0u8; 32]) {
            return Err(S3nomiError::missing_vault_key(
                "Sealed profile master_key cannot be all zeros",
            ));
        }
        if let Some(ref vk) = self.vault_key {
            if ct_eq_bytes(vk, &[0u8; 32]) {
                return Err(S3nomiError::missing_vault_key(
                    "Sealed profile vault_key cannot be all zeros",
                ));
            }
            let expected_mk = Zeroizing::new(derive_master_key_from_vault_key(vk, &self.tenant)?);
            if !ct_eq_bytes(&expected_mk, &self.master_key) {
                return Err(S3nomiError::aead_decryption_failed(
                    "Sealed profile keyless vault_key does not match master_key",
                ));
            }
        }
        Ok(())
    }
}

/// Output produced by [`unseal_profile_bytes`] / [`unseal_profile_bytes_with_epoch`].
#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct UnsealedProfileResult {
    pub payload: SealedProfilePayload,
    pub sealed_epoch: u32,
    pub used_prf_mix: bool,
}

impl fmt::Debug for UnsealedProfileResult {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UnsealedProfileResult")
            .field("payload", &self.payload)
            .field("sealed_epoch", &self.sealed_epoch)
            .field("used_prf_mix", &self.used_prf_mix)
            .finish()
    }
}

#[derive(Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
struct SealedProfileWireJsonV3 {
    ep: String,
    tid: String,
    #[serde(default)]
    bkt: String,
    ak: String,
    sk: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    vk_b64: Option<String>,
    master_key_b64: String,
    pm: String,
}

fn derive_profile_wrap_key(
    local_passphrase: &str,
    csprng_salt: &[u8; ENVELOPE_SALT_LEN],
    clean_tenant: &str,
    prf_secret: Option<&[u8; 32]>,
) -> Result<Zeroizing<[u8; 32]>, S3nomiError> {
    let tid_bytes = clean_tenant.as_bytes();
    let mut salt_input = Zeroizing::new(Vec::with_capacity(ENVELOPE_SALT_LEN + tid_bytes.len()));
    salt_input.extend_from_slice(csprng_salt);
    salt_input.extend_from_slice(tid_bytes);

    let mut wrap_salt_full =
        Zeroizing::new(blake3::derive_key(PROFILE_WRAP_SALT_CONTEXT, &salt_input));
    let mut wrap_salt_16 = Zeroizing::new([0u8; ENVELOPE_SALT_LEN]);
    wrap_salt_16.copy_from_slice(&wrap_salt_full[..ENVELOPE_SALT_LEN]);
    wrap_salt_full.zeroize();

    // CRITICAL: Preserve non-empty `local_passphrase` verbatim (never trim!).
    let argon2_key = Zeroizing::new(derive_argon2id_key(
        local_passphrase.as_bytes(),
        &wrap_salt_16,
    ));

    if let Some(prf) = prf_secret {
        if ct_eq_bytes(prf, &[0u8; 32]) {
            return Err(S3nomiError::missing_vault_key(
                "All-zero WebAuthn PRF secret is rejected",
            ));
        }
        let mut mix_in = Zeroizing::new([0u8; 64]);
        mix_in[..32].copy_from_slice(&*argon2_key);
        mix_in[32..].copy_from_slice(prf);
        return Ok(Zeroizing::new(blake3::derive_key(
            PROFILE_PRF_MIX_CONTEXT,
            &*mix_in,
        )));
    }

    Ok(argon2_key)
}

#[inline]
fn build_profile_aad(header_40b: &[u8]) -> [u8; 46] {
    let mut aad = [0u8; 46];
    aad[..6].copy_from_slice(SEALED_PROFILE_AAD_PREFIX);
    aad[6..].copy_from_slice(&header_40b[..SEALED_PROFILE_HEADER_LEN]);
    aad
}

/// Seals `payload` into `.s3nomi-profile.v3` format using [`COMPILED_SECURITY_EPOCH`].
pub fn seal_profile_bytes(
    payload: &SealedProfilePayload,
    local_passphrase: &str,
    allow_low_entropy_tablet_pin: bool,
    prf_secret: Option<&[u8; 32]>,
    min_security_epoch: Option<u32>,
) -> Result<Zeroizing<Vec<u8>>, S3nomiError> {
    seal_profile_bytes_with_epoch(
        payload,
        local_passphrase,
        allow_low_entropy_tablet_pin,
        prf_secret,
        min_security_epoch,
        COMPILED_SECURITY_EPOCH,
    )
}

/// Seals `payload` into `.s3nomi-profile.v3` format under an explicit `compiled_epoch`
/// (allowing adversarial unit tests to verify cross-epoch upgrade and downgrade guards).
pub fn seal_profile_bytes_with_epoch(
    payload: &SealedProfilePayload,
    local_passphrase: &str,
    allow_low_entropy_tablet_pin: bool,
    prf_secret: Option<&[u8; 32]>,
    min_security_epoch: Option<u32>,
    compiled_epoch: u32,
) -> Result<Zeroizing<Vec<u8>>, S3nomiError> {
    if compiled_epoch == 0 {
        return Err(S3nomiError::profile_security_epoch_downgrade(
            "Compiled security epoch must be >= 1",
        ));
    }
    if min_security_epoch.is_some_and(|floor| compiled_epoch < floor) {
        return Err(S3nomiError::profile_security_epoch_downgrade(format!(
            "Binary security epoch ({compiled_epoch}) is below required minimum epoch"
        )));
    }
    payload.validate()?;
    let _ = validate_local_profile_passphrase(local_passphrase, allow_low_entropy_tablet_pin)?;

    let mut csprng_salt = Zeroizing::new(generate_salt()?);
    let mut nonce_bytes = Zeroizing::new(generate_nonce()?);
    let wrap_key = derive_profile_wrap_key(
        local_passphrase,
        &csprng_salt,
        payload.tenant.trim(),
        prf_secret,
    )?;

    let vk_b64 = match payload.vault_key {
        Some(ref vk) => Some(encode_base64url_nopad(vk)?.to_string()),
        None => None,
    };
    let master_key_b64 = encode_base64url_nopad(&payload.master_key)?.to_string();
    let wire = SealedProfileWireJsonV3 {
        ep: payload.endpoint.clone(),
        tid: payload.tenant.clone(),
        bkt: payload.bucket.clone(),
        ak: payload.access_key.clone(),
        sk: payload.secret_key.clone(),
        vk_b64,
        master_key_b64,
        pm: payload.path_mode.as_wire_str().to_string(),
    };
    let plain_json = Zeroizing::new(serde_json::to_vec(&wire).map_err(|e| {
        S3nomiError::internal(format!("Failed serializing sealed profile JSON: {e}"))
    })?);
    let total_len = SEALED_PROFILE_HEADER_LEN + plain_json.len() + 16;
    if total_len > SEALED_PROFILE_MAX_BYTES {
        return Err(S3nomiError::object_too_large_for_buffer(format!(
            "Sealed profile ({total_len} bytes) exceeds {SEALED_PROFILE_MAX_BYTES}-byte limit"
        )));
    }

    let flags = if prf_secret.is_some() {
        SEALED_PROFILE_FLAG_PRF_MIX
    } else {
        0x00
    };
    let mut header = [0u8; SEALED_PROFILE_HEADER_LEN];
    header[0..4].copy_from_slice(&SEALED_PROFILE_MAGIC);
    header[4] = SEALED_PROFILE_VERSION;
    header[5] = SEALED_PROFILE_KDF_ARGON2ID_64MIB;
    header[6] = flags;
    header[7] = 0x00;
    header[8..12].copy_from_slice(&compiled_epoch.to_be_bytes());
    header[12..28].copy_from_slice(&*csprng_salt);
    header[28..40].copy_from_slice(&*nonce_bytes);
    csprng_salt.zeroize();

    let aad = build_profile_aad(&header);
    let mut out = Zeroizing::new(Vec::with_capacity(total_len));
    out.extend_from_slice(&header);
    out.extend_from_slice(&plain_json);

    let cipher = ChaCha20Poly1305::new((&*wrap_key).into());
    let nonce = chacha20poly1305::Nonce::from_slice(&*nonce_bytes);
    let tag = cipher
        .encrypt_in_place_detached(nonce, &aad, &mut out[SEALED_PROFILE_HEADER_LEN..])
        .map_err(|e| S3nomiError::internal(format!("Sealed profile AEAD encrypt failed: {e}")))?;
    nonce_bytes.zeroize();
    out.extend_from_slice(tag.as_slice());

    Ok(out)
}

/// Unseals and verifies a `.s3nomi-profile.v3` wire blob against [`COMPILED_SECURITY_EPOCH`].
pub fn unseal_profile_bytes(
    profile_bytes: &[u8],
    local_passphrase: &str,
    tenant_hint: &str,
    prf_secret: Option<&[u8; 32]>,
    min_allowed_security_epoch: Option<u32>,
) -> Result<UnsealedProfileResult, S3nomiError> {
    unseal_profile_bytes_with_epoch(
        profile_bytes,
        local_passphrase,
        tenant_hint,
        prf_secret,
        min_allowed_security_epoch,
        COMPILED_SECURITY_EPOCH,
    )
}

/// Unseals and verifies a `.s3nomi-profile.v3` wire blob against `current_compiled_epoch`.
///
/// Enforces all header, `COMPILED_SECURITY_EPOCH`, and `tenant_hint` checks **before** running
/// `64 MiB` Argon2id, and verifies AEAD tag integrity over `b"S3PF\x03:" || header_40B`.
pub fn unseal_profile_bytes_with_epoch(
    profile_bytes: &[u8],
    local_passphrase: &str,
    tenant_hint: &str,
    prf_secret: Option<&[u8; 32]>,
    min_allowed_security_epoch: Option<u32>,
    current_compiled_epoch: u32,
) -> Result<UnsealedProfileResult, S3nomiError> {
    if profile_bytes.len() > SEALED_PROFILE_MAX_BYTES {
        return Err(S3nomiError::object_too_large_for_buffer(format!(
            "Sealed profile ({} bytes) exceeds {SEALED_PROFILE_MAX_BYTES}-byte limit",
            profile_bytes.len()
        )));
    }
    if profile_bytes.len() < SEALED_PROFILE_HEADER_LEN + 18 {
        return Err(S3nomiError::aead_decryption_failed(
            "Sealed profile is truncated or malformed",
        ));
    }

    let hdr = &profile_bytes[..SEALED_PROFILE_HEADER_LEN];
    if hdr[0..4] != SEALED_PROFILE_MAGIC
        || hdr[4] != SEALED_PROFILE_VERSION
        || hdr[5] != SEALED_PROFILE_KDF_ARGON2ID_64MIB
        || (hdr[6] & !SEALED_PROFILE_FLAG_PRF_MIX) != 0
        || hdr[7] != 0x00
    {
        return Err(S3nomiError::aead_decryption_failed(
            "Unsupported or corrupt .s3nomi-profile.v3 header",
        ));
    }

    // Check epoch downgrade BEFORE running 64 MiB Argon2id.
    let sealed_epoch = u32::from_be_bytes([hdr[8], hdr[9], hdr[10], hdr[11]]);
    if sealed_epoch == 0
        || sealed_epoch > current_compiled_epoch
        || min_allowed_security_epoch.is_some_and(|floor| sealed_epoch < floor)
    {
        return Err(S3nomiError::profile_security_epoch_downgrade(format!(
            "Sealed profile security epoch ({sealed_epoch}) is incompatible with current epoch ({current_compiled_epoch})"
        )));
    }

    if local_passphrase.trim().is_empty() {
        return Err(S3nomiError::missing_vault_key(
            "Local unlock passphrase is required to unseal .s3nomi-profile.v3",
        ));
    }

    let clean_tid = tenant_hint.trim();
    if clean_tid.is_empty() {
        return Err(S3nomiError::invalid_tenant_name(
            "Tenant ID is required to unseal .s3nomi-profile.v3",
        ));
    }
    validate_tenant_name(clean_tid)?;

    let uses_prf = (hdr[6] & SEALED_PROFILE_FLAG_PRF_MIX) != 0;
    let effective_prf = if uses_prf {
        let Some(prf) = prf_secret else {
            return Err(S3nomiError::missing_vault_key(
                "Hardware key WebAuthn PRF secret is required to unseal this profile",
            ));
        };
        Some(prf)
    } else {
        None
    };

    let mut csprng_salt = [0u8; ENVELOPE_SALT_LEN];
    csprng_salt.copy_from_slice(&hdr[12..28]);
    let nonce_slice = &hdr[28..40];

    let wrap_key =
        derive_profile_wrap_key(local_passphrase, &csprng_salt, clean_tid, effective_prf)?;
    csprng_salt.zeroize();

    let aad = build_profile_aad(hdr);
    let body = &profile_bytes[SEALED_PROFILE_HEADER_LEN..];
    let ct_len = body.len() - 16;
    let mut plain = Zeroizing::new(Vec::with_capacity(ct_len));
    plain.extend_from_slice(&body[..ct_len]);
    let tag = chacha20poly1305::Tag::from_slice(&body[ct_len..]);

    let cipher = ChaCha20Poly1305::new((&*wrap_key).into());
    let nonce = chacha20poly1305::Nonce::from_slice(nonce_slice);
    cipher
        .decrypt_in_place_detached(nonce, &aad, &mut plain[..], tag)
        .map_err(|_| {
            S3nomiError::aead_decryption_failed(
                "Failed to unseal .s3nomi-profile.v3 (wrong passphrase, tenant ID, or tampered profile)",
            )
        })?;

    let mut wire: SealedProfileWireJsonV3 = serde_json::from_slice(&plain).map_err(|_| {
        S3nomiError::aead_decryption_failed(
            "Decrypted .s3nomi-profile.v3 payload is malformed or has unknown fields",
        )
    })?;
    if wire.tid.trim() != clean_tid {
        return Err(S3nomiError::vault_tenant_mismatch(format!(
            "Sealed profile belongs to tenant '{}', not '{clean_tid}'",
            wire.tid
        )));
    }

    let master_key = decode_base64url_32_nonzero(&wire.master_key_b64, "master_key_b64")?;
    let vault_key = match wire.vk_b64.as_deref() {
        Some(raw) => Some(*decode_base64url_32_nonzero(raw, "vk_b64")?),
        None => None,
    };
    let path_mode = ProfilePathMode::from_wire_str(&wire.pm)?;

    let payload = SealedProfilePayload {
        endpoint: std::mem::take(&mut wire.ep),
        tenant: std::mem::take(&mut wire.tid),
        bucket: std::mem::take(&mut wire.bkt),
        access_key: std::mem::take(&mut wire.ak),
        secret_key: std::mem::take(&mut wire.sk),
        vault_key,
        master_key: *master_key,
        path_mode,
    };
    payload.validate()?;

    Ok(UnsealedProfileResult {
        payload,
        sealed_epoch,
        used_prf_mix: uses_prf,
    })
}
