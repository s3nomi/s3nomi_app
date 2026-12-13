use zeroize::{Zeroize, Zeroizing};

use crate::crypto_v3::header::{
    ct_eq_bytes, ARGON2ID_M_COST_KIB, ARGON2ID_P_COST, ARGON2ID_T_COST, DEFAULT_STREAM_CHUNK_SHIFT,
    ENVELOPE_BASE_NONCE_LEN, ENVELOPE_NONCE_LEN, ENVELOPE_SALT_LEN, KDF_PROFILE_ARGON2ID_64MIB,
};
use crate::errors::S3nomiError;

/// Derives a 256-bit vault master key synchronously from a 256-bit keyless Vault Key (`vk`)
/// and trimmed `tenant_id` using keyed BLAKE3 (`33.1`).
///
/// Rejects empty/whitespace-only `tenant_id` (`InvalidTenantName`) and all-zero `vk`
/// (`MissingVaultKey`), and zeroizes the hasher and intermediate digest before returning.
pub fn derive_master_key_from_vault_key(
    vk: &[u8; 32],
    tenant_id: &str,
) -> Result<[u8; 32], S3nomiError> {
    let clean = tenant_id.trim();
    if clean.is_empty() {
        return Err(S3nomiError::invalid_tenant_name(
            "Tenant ID is required for domain-separated keyless master key derivation",
        ));
    }
    if ct_eq_bytes(vk, &[0u8; 32]) {
        return Err(S3nomiError::missing_vault_key(
            "Vault key cannot be all zeros",
        ));
    }
    let mut hasher = blake3::Hasher::new_keyed(vk);
    hasher.update(b"s3nomi-v3-keyless-master-v1:");
    hasher.update(clean.as_bytes());
    let mut digest = hasher.finalize();
    hasher.zeroize();
    let out = *digest.as_bytes();
    digest.zeroize();
    Ok(out)
}

/// Derives a deterministic 128-bit domain-separated Argon2id salt from `tenant_id`.
/// Rejects empty or whitespace-only tenant identifiers so key derivation never falls back
/// to a shared global static salt.
pub fn derive_tenant_master_salt(tenant_id: &str) -> Result<[u8; ENVELOPE_SALT_LEN], S3nomiError> {
    let clean = tenant_id.trim();
    if clean.is_empty() {
        return Err(S3nomiError::invalid_tenant_name(
            "Tenant ID is required for domain-separated Argon2id key derivation",
        ));
    }
    let mut full = blake3::derive_key("s3nomi-v3-argon2id-tenant-salt", clean.as_bytes());
    let mut salt = [0u8; ENVELOPE_SALT_LEN];
    salt.copy_from_slice(&full[..ENVELOPE_SALT_LEN]);
    full.zeroize();
    Ok(salt)
}

/// Stretches `key_material` with `salt` using the unified cross-platform Argon2id v0x13
/// parameter tuple (`m = 64 MiB`, `t = 3`, `p = 1`, 32-byte output).
pub fn derive_argon2id_key(key_material: &[u8], salt: &[u8; ENVELOPE_SALT_LEN]) -> [u8; 32] {
    const ARGON2ID_PARAMS: argon2::Params = match argon2::Params::new(
        ARGON2ID_M_COST_KIB,
        ARGON2ID_T_COST,
        ARGON2ID_P_COST,
        Some(32),
    ) {
        Ok(params) => params,
        Err(_) => panic!("Invalid compile-time Argon2id parameters"),
    };
    let argon2 = argon2::Argon2::new(
        argon2::Algorithm::Argon2id,
        argon2::Version::V0x13,
        ARGON2ID_PARAMS,
    );
    let mut derived = [0u8; 32];
    argon2
        .hash_password_into(key_material, salt, &mut derived)
        .expect("Argon2id key derivation with 16-byte salt and 32-byte output is infallible");
    derived
}

/// Derives a per-object 256-bit AEAD subkey from a 256-bit Argon2id-stretched vault master key,
/// KDF/chunk header parameters, and 16-byte CSPRNG object salt using BLAKE3 in keyed PRF mode.
pub fn derive_payload_key_v3(
    master_key: &[u8; 32],
    kdf_profile: u8,
    chunk_shift: u8,
    salt: &[u8; ENVELOPE_SALT_LEN],
) -> [u8; 32] {
    const SUBKEY_DOMAIN: &[u8] = b"s3nomi-v3-envelope-subkey:";
    let mut hasher = blake3::Hasher::new_keyed(master_key);
    hasher.update(SUBKEY_DOMAIN);
    hasher.update(&[kdf_profile, chunk_shift]);
    hasher.update(salt);
    let mut derived = hasher.finalize();
    hasher.zeroize();
    let out = *derived.as_bytes();
    derived.zeroize();
    out
}

/// Convenience wrapper deriving the v3 per-object AEAD subkey with default header parameters.
#[inline]
pub fn derive_payload_key(master_key: &[u8; 32], salt: &[u8; ENVELOPE_SALT_LEN]) -> [u8; 32] {
    derive_payload_key_v3(
        master_key,
        KDF_PROFILE_ARGON2ID_64MIB,
        DEFAULT_STREAM_CHUNK_SHIFT,
        salt,
    )
}

/// Generates a cryptographically secure 128-bit (16-byte) object salt using CSPRNG.
pub fn generate_salt() -> Result<[u8; ENVELOPE_SALT_LEN], S3nomiError> {
    let mut salt = [0u8; ENVELOPE_SALT_LEN];
    if let Err(e) = getrandom::getrandom(&mut salt) {
        salt.zeroize();
        return Err(S3nomiError::internal(format!(
            "Failed to generate CSPRNG salt: {e}"
        )));
    }
    Ok(salt)
}

/// Generates a cryptographically secure 64-bit (8-byte) STREAM file base nonce using CSPRNG.
pub fn generate_base_nonce() -> Result<[u8; ENVELOPE_BASE_NONCE_LEN], S3nomiError> {
    let mut base = [0u8; ENVELOPE_BASE_NONCE_LEN];
    if let Err(e) = getrandom::getrandom(&mut base) {
        base.zeroize();
        return Err(S3nomiError::internal(format!(
            "Failed to generate CSPRNG base nonce: {e}"
        )));
    }
    Ok(base)
}

/// Generates a cryptographically secure 96-bit (12-byte) nonce using CSPRNG.
pub fn generate_nonce() -> Result<[u8; ENVELOPE_NONCE_LEN], S3nomiError> {
    let mut nonce = [0u8; ENVELOPE_NONCE_LEN];
    if let Err(e) = getrandom::getrandom(&mut nonce) {
        nonce.zeroize();
        return Err(S3nomiError::internal(format!(
            "Failed to generate CSPRNG nonce: {e}"
        )));
    }
    Ok(nonce)
}

/// Derives a cryptographically secure 256-bit vault master key synchronously from `(passphrase, tenant_id)`
/// using Argon2id (`m = 64 MiB`, `t = 3`, `p = 1`).
pub fn derive_key_from_passphrase_sync(
    passphrase: &str,
    tenant_id: &str,
) -> Result<[u8; 32], S3nomiError> {
    if passphrase.trim().is_empty() {
        return Err(S3nomiError::missing_vault_key(
            "Vault passphrase is required for zero-knowledge encryption/decryption",
        ));
    }
    let mut tenant_salt = derive_tenant_master_salt(tenant_id)?;
    let out = derive_argon2id_key(passphrase.as_bytes(), &tenant_salt);
    tenant_salt.zeroize();
    Ok(out)
}

/// Derives a per-object 256-bit AEAD subkey from `(passphrase, tenant_id)` and a 16-byte object salt.
pub fn derive_key_with_salt(
    passphrase: &str,
    tenant_id: &str,
    salt: [u8; ENVELOPE_SALT_LEN],
) -> Result<[u8; 32], S3nomiError> {
    let master_key = Zeroizing::new(derive_key_from_passphrase_sync(passphrase, tenant_id)?);
    Ok(derive_payload_key(&master_key, &salt))
}
