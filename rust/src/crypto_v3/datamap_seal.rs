//! Deterministic hybrid post-quantum (`X25519 + ML-KEM-768`) tenant `DataMap` keypair derivation
//! and wire-locked `s3dm1:` sealed-box codec across Native and `wasm32`.
//!
//! Wire-compatible byte-for-byte with `s3nomi` server `s3dm1:` DataMap sealing:
//! - Public key (`1,216 B`): `x25519_pk (32 B) || mlkem768_ek (1,184 B)`, base64url-no-pad encoded,
//!   fingerprint `hex(blake3(pk_dm)[..16])` (32 lowercase hex chars).
//! - Sealed envelope (`base64url_nopad` after `"s3dm1:"` prefix):
//!   `ephemeral_x25519_pk (32 B) || mlkem768_ct (1,088 B) || chacha20poly1305_ct_and_tag (N + 16 B)`.
//! - Combiner: `BLAKE3::new_derive_key("s3nomi-tenant-datamap-seal-v1")` over
//!   `ss_mlkem (32) || ss_x25519 (32) || mlkem768_ct (1,088) || ephemeral_x25519_pk (32) ||
//!    recipient_x25519_pk (32) || blake3(recipient_mlkem_ek) (32)`.
//! - AEAD: `ChaCha20-Poly1305` with fixed `[0u8; 12]` nonce (unique per fresh ephemeral KEM key)
//!   and empty AAD, sealing UTF-8 JSON `DataMap` payloads up to `64 KiB`.

use std::fmt;

use chacha20poly1305::aead::{Aead, KeyInit};
use chacha20poly1305::{ChaCha20Poly1305, Nonce};
use fips203::ml_kem_768;
use fips203::traits::{Decaps, Encaps, KeyGen, SerDes};
use serde::Deserialize;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::claim_pairing::relay::{validate_mlkem768_encaps_key, validate_x25519_public_key};
use crate::crypto_v3::header::ct_eq_bytes;
use crate::errors::S3nomiError;
use crate::share_links::{decode_base64url_nopad_bounded, encode_base64url_nopad};

/// Domain-separation context for the `X-Wing`-style hybrid-PQ tenant-sealed `DataMap` KDF combiner.
pub const TENANT_DATAMAP_SEAL_DOMAIN: &str = "s3nomi-tenant-datamap-seal-v1";

/// Prefix identifying raw stored tenant-sealed hybrid-PQ `DataMap` tokens (`s3dm1:<base64url>`).
pub const TENANT_SEALED_DATAMAP_PREFIX: &str = "s3dm1:";

/// URI scheme prefix wrapped around `s3dm1:` tokens in S3 headers and compliance exports.
pub const TENANT_SEALED_DATAMAP_URI_PREFIX: &str = "autonomi-sealed://";

/// Domain-separation context for deriving the v1 X25519 tenant `DataMap` secret scalar from `master_key`.
pub const TENANT_DATAMAP_X25519_KDF_CTX_V1: &str = "s3nomi-v3-tenant-datamap-x25519-sk-v1";

/// Domain-separation context for deriving the v1 FIPS 203 ML-KEM-768 `d` seed from `master_key`.
pub const TENANT_DATAMAP_MLKEM768_D_KDF_CTX_V1: &str = "s3nomi-v3-tenant-datamap-mlkem768-d-v1";

/// Domain-separation context for deriving the v1 FIPS 203 ML-KEM-768 `z` seed from `master_key`.
pub const TENANT_DATAMAP_MLKEM768_Z_KDF_CTX_V1: &str = "s3nomi-v3-tenant-datamap-mlkem768-z-v1";

/// Byte length of an X25519 scalar or public key (`32` bytes).
pub const TENANT_DATAMAP_X25519_KEY_LEN: usize = 32;

/// Byte length of a FIPS 203 ML-KEM-768 encapsulation key (`1,184` bytes).
pub const TENANT_DATAMAP_MLKEM768_EK_LEN: usize = ml_kem_768::EK_LEN;

/// Byte length of a FIPS 203 ML-KEM-768 decapsulation key (`2,400` bytes).
pub const TENANT_DATAMAP_MLKEM768_DK_LEN: usize = ml_kem_768::DK_LEN;

/// Byte length of a FIPS 203 ML-KEM-768 ciphertext (`1,088` bytes).
pub const TENANT_DATAMAP_MLKEM768_CT_LEN: usize = ml_kem_768::CT_LEN;

/// Byte length of the composite hybrid-PQ tenant `DataMap` public key
/// (`x25519_pk (32 B) || mlkem768_ek (1,184 B) = 1,216 B`).
pub const TENANT_DATAMAP_PUBKEY_BYTES: usize =
    TENANT_DATAMAP_X25519_KEY_LEN + TENANT_DATAMAP_MLKEM768_EK_LEN;

/// Byte overhead of an `s3dm1:` sealed envelope before the JSON plaintext
/// (`ephemeral_x25519_pk (32 B) || mlkem768_ct (1,088 B) || Poly1305 tag (16 B) = 1,136 B`).
pub const TENANT_SEALED_DATAMAP_OVERHEAD_BYTES: usize =
    TENANT_DATAMAP_X25519_KEY_LEN + TENANT_DATAMAP_MLKEM768_CT_LEN + 16;

/// Maximum permitted serialized UTF-8 JSON `DataMap` plaintext size (`64 KiB`).
pub const MAX_TENANT_SEALED_DATAMAP_JSON_BYTES: usize = 65_536;

/// Minimum decoded byte length of an `s3dm1:` envelope (overhead + 2 bytes for `"{}"`).
pub const MIN_TENANT_SEALED_DATAMAP_BYTES: usize = TENANT_SEALED_DATAMAP_OVERHEAD_BYTES + 2;

/// Maximum decoded byte length of an `s3dm1:` envelope (overhead + `64 KiB` JSON).
pub const MAX_TENANT_SEALED_DATAMAP_BYTES: usize =
    TENANT_SEALED_DATAMAP_OVERHEAD_BYTES + MAX_TENANT_SEALED_DATAMAP_JSON_BYTES;

struct GetrandomRng;

impl fips203::RngCore for GetrandomRng {
    fn next_u32(&mut self) -> u32 {
        let mut buf = Zeroizing::new([0u8; 4]);
        self.fill_bytes(&mut *buf);
        u32::from_le_bytes(*buf)
    }

    fn next_u64(&mut self) -> u64 {
        let mut buf = Zeroizing::new([0u8; 8]);
        self.fill_bytes(&mut *buf);
        u64::from_le_bytes(*buf)
    }

    fn fill_bytes(&mut self, dest: &mut [u8]) {
        self.try_fill_bytes(dest).expect("CSPRNG failure");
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

#[derive(Deserialize, Zeroize, ZeroizeOnDrop)]
struct JsonChunkInfoView {
    #[allow(dead_code)]
    index: u64,
    dst_hash: String,
    src_hash: String,
    #[allow(dead_code)]
    src_size: u64,
}

#[derive(Deserialize, Zeroize, ZeroizeOnDrop)]
struct JsonDataMapView {
    chunk_identifiers: Vec<JsonChunkInfoView>,
    #[serde(default)]
    #[allow(dead_code)]
    child: Option<usize>,
}

#[inline]
fn is_valid_hex_32(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn validate_datamap_json(json_str: &str) -> Result<(), S3nomiError> {
    if json_str.len() > MAX_TENANT_SEALED_DATAMAP_JSON_BYTES {
        return Err(S3nomiError::out_of_band_coordinate_invalid(format!(
            "DataMap JSON exceeds maximum {} bytes",
            MAX_TENANT_SEALED_DATAMAP_JSON_BYTES
        )));
    }
    let view: JsonDataMapView = serde_json::from_str(json_str).map_err(|_| {
        S3nomiError::out_of_band_coordinate_invalid(
            "Tenant-sealed payload is not a valid JSON DataMap object",
        )
    })?;
    for chunk in &view.chunk_identifiers {
        if !is_valid_hex_32(&chunk.dst_hash) || !is_valid_hex_32(&chunk.src_hash) {
            return Err(S3nomiError::out_of_band_coordinate_invalid(
                "Tenant-sealed DataMap contains invalid 32-byte hex chunk hash",
            ));
        }
    }
    Ok(())
}

/// Deterministically derived hybrid-PQ tenant `DataMap` keypair (`X25519 + ML-KEM-768`).
///
/// Private scalars and decapsulation keys are automatically zeroized on drop and redacted in
/// [`fmt::Debug`].
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct TenantDataMapKeypairV1 {
    x25519_sk: [u8; TENANT_DATAMAP_X25519_KEY_LEN],
    #[zeroize(skip)]
    x25519_pk: [u8; TENANT_DATAMAP_X25519_KEY_LEN],
    mlkem_dk: [u8; TENANT_DATAMAP_MLKEM768_DK_LEN],
    #[zeroize(skip)]
    mlkem_ek: [u8; TENANT_DATAMAP_MLKEM768_EK_LEN],
    #[zeroize(skip)]
    pubkey: [u8; TENANT_DATAMAP_PUBKEY_BYTES],
}

impl fmt::Debug for TenantDataMapKeypairV1 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TenantDataMapKeypairV1")
            .field("x25519_sk", &"***REDACTED***")
            .field("mlkem_dk", &"***REDACTED***")
            .field("fingerprint_hex", &self.fingerprint_hex())
            .finish()
    }
}

impl TenantDataMapKeypairV1 {
    /// Returns the composite 1,216-byte public key (`x25519_pk || mlkem768_ek`).
    #[inline]
    pub fn pubkey(&self) -> &[u8; TENANT_DATAMAP_PUBKEY_BYTES] {
        &self.pubkey
    }

    /// Returns the 32-byte X25519 public key component.
    #[inline]
    pub fn x25519_pubkey(&self) -> &[u8; TENANT_DATAMAP_X25519_KEY_LEN] {
        &self.x25519_pk
    }

    /// Returns the 1,184-byte ML-KEM-768 encapsulation key component.
    #[inline]
    pub fn mlkem_encaps_key(&self) -> &[u8; TENANT_DATAMAP_MLKEM768_EK_LEN] {
        &self.mlkem_ek
    }

    /// Returns the 32-character lowercase hex fingerprint (`hex(blake3(pk_dm)[..16])`).
    pub fn fingerprint_hex(&self) -> String {
        tenant_datamap_pubkey_fingerprint_hex(&self.pubkey)
    }

    /// Returns the canonical unpadded base64url encoding of `pk_dm`.
    pub fn pubkey_b64(&self) -> Result<String, S3nomiError> {
        encode_tenant_datamap_pubkey_b64(&self.pubkey)
    }

    /// Opens a tenant-sealed `"s3dm1:<base64url>"` or `"autonomi-sealed://s3dm1:<base64url>"` box
    /// using this pre-derived keypair, avoiding repeated ML-KEM-768 key generation across batches.
    pub fn open_sealed_datamap(&self, sealed_str: &str) -> Result<Zeroizing<String>, S3nomiError> {
        let dk_bytes = Zeroizing::new(self.mlkem_dk);
        let dk = ml_kem_768::DecapsKey::try_from_bytes(*dk_bytes)
            .map_err(|_| S3nomiError::internal("Derived ML-KEM-768 decapsulation key invalid"))?;
        open_tenant_sealed_datamap_with_keys(
            &self.x25519_sk,
            &self.x25519_pk,
            &self.mlkem_ek,
            dk,
            sealed_str,
        )
    }
}

fn ensure_nonzero_master_key(master_key: &[u8; 32]) -> Result<(), S3nomiError> {
    if ct_eq_bytes(master_key, &[0u8; 32]) {
        return Err(S3nomiError::missing_vault_key(
            "Tenant master key must not be all zeros",
        ));
    }
    Ok(())
}

fn derive_x25519_keypair_v1(
    master_key: &[u8; 32],
) -> (
    Zeroizing<[u8; TENANT_DATAMAP_X25519_KEY_LEN]>,
    [u8; TENANT_DATAMAP_X25519_KEY_LEN],
) {
    let sk = Zeroizing::new(blake3::derive_key(
        TENANT_DATAMAP_X25519_KDF_CTX_V1,
        master_key,
    ));
    let pk = x25519_dalek::x25519(*sk, x25519_dalek::X25519_BASEPOINT_BYTES);
    (sk, pk)
}

fn derive_mlkem768_keypair_v1(
    master_key: &[u8; 32],
) -> (ml_kem_768::EncapsKey, ml_kem_768::DecapsKey) {
    let mut d = Zeroizing::new(blake3::derive_key(
        TENANT_DATAMAP_MLKEM768_D_KDF_CTX_V1,
        master_key,
    ));
    let mut z = Zeroizing::new(blake3::derive_key(
        TENANT_DATAMAP_MLKEM768_Z_KDF_CTX_V1,
        master_key,
    ));
    let kp = ml_kem_768::KG::keygen_from_seed(*d, *z);
    d.zeroize();
    z.zeroize();
    kp
}

fn derive_hybrid_pq_box_key(
    domain: &str,
    ss_mlkem: &[u8; 32],
    ss_x25519: &[u8; 32],
    mlkem_ct: &[u8; TENANT_DATAMAP_MLKEM768_CT_LEN],
    ephemeral_x25519_pk: &[u8; TENANT_DATAMAP_X25519_KEY_LEN],
    recipient_x25519_pk: &[u8; TENANT_DATAMAP_X25519_KEY_LEN],
    recipient_mlkem_ek: &[u8; TENANT_DATAMAP_MLKEM768_EK_LEN],
) -> Zeroizing<[u8; 32]> {
    let ek_hash = blake3::hash(recipient_mlkem_ek);
    let mut kdf = blake3::Hasher::new_derive_key(domain);
    kdf.update(ss_mlkem);
    kdf.update(ss_x25519);
    kdf.update(mlkem_ct);
    kdf.update(ephemeral_x25519_pk);
    kdf.update(recipient_x25519_pk);
    kdf.update(ek_hash.as_bytes());
    let mut out = kdf.finalize();
    kdf.zeroize();
    let key = Zeroizing::new(*out.as_bytes());
    out.zeroize();
    key
}

/// Deterministically derives the tenant's full hybrid-PQ `X25519 + ML-KEM-768` `DataMap` keypair
/// from a non-zero 32-byte v3 `master_key`, zeroizing all intermediate seeds.
pub fn derive_tenant_datamap_keypair_v1(
    master_key: &[u8; 32],
) -> Result<TenantDataMapKeypairV1, S3nomiError> {
    ensure_nonzero_master_key(master_key)?;
    let (mut x_sk, x_pk) = derive_x25519_keypair_v1(master_key);
    let (ek, dk) = derive_mlkem768_keypair_v1(master_key);
    let ek_bytes = ek.into_bytes();
    let mut dk_bytes = Zeroizing::new(dk.into_bytes());

    let mut pubkey = [0u8; TENANT_DATAMAP_PUBKEY_BYTES];
    pubkey[..TENANT_DATAMAP_X25519_KEY_LEN].copy_from_slice(&x_pk);
    pubkey[TENANT_DATAMAP_X25519_KEY_LEN..].copy_from_slice(&ek_bytes);

    let keypair = TenantDataMapKeypairV1 {
        x25519_sk: *x_sk,
        x25519_pk: x_pk,
        mlkem_dk: *dk_bytes,
        mlkem_ek: ek_bytes,
        pubkey,
    };
    x_sk.zeroize();
    dk_bytes.zeroize();
    Ok(keypair)
}

/// Deterministically derives only the 1,216-byte composite public key
/// (`x25519_pk (32 B) || mlkem768_ek (1,184 B)`) from a non-zero 32-byte v3 `master_key`,
/// zeroizing all private scalars and intermediate seeds before returning.
pub fn derive_tenant_datamap_pubkey_v1(
    master_key: &[u8; 32],
) -> Result<[u8; TENANT_DATAMAP_PUBKEY_BYTES], S3nomiError> {
    let keypair = derive_tenant_datamap_keypair_v1(master_key)?;
    Ok(*keypair.pubkey())
}

/// Returns the 32-character lowercase hex fingerprint (`hex(blake3(pk_dm)[..16])`).
pub fn tenant_datamap_pubkey_fingerprint_hex(pk: &[u8; TENANT_DATAMAP_PUBKEY_BYTES]) -> String {
    hex::encode(&blake3::hash(pk).as_bytes()[..16])
}

/// Validates a 1,216-byte composite hybrid-PQ tenant `DataMap` public key, enforcing contributory
/// X25519 point validation and FIPS 203 ML-KEM-768 canonical modulus checking.
pub fn validate_tenant_datamap_pubkey(
    pk: &[u8; TENANT_DATAMAP_PUBKEY_BYTES],
) -> Result<([u8; TENANT_DATAMAP_X25519_KEY_LEN], ml_kem_768::EncapsKey), S3nomiError> {
    let mut x_pk = [0u8; TENANT_DATAMAP_X25519_KEY_LEN];
    x_pk.copy_from_slice(&pk[..TENANT_DATAMAP_X25519_KEY_LEN]);
    validate_x25519_public_key(&x_pk).map_err(|_| {
        S3nomiError::out_of_band_coordinate_invalid(
            "Invalid low-order X25519 tenant DataMap public key",
        )
    })?;
    let mut ek_bytes = [0u8; TENANT_DATAMAP_MLKEM768_EK_LEN];
    ek_bytes.copy_from_slice(&pk[TENANT_DATAMAP_X25519_KEY_LEN..]);
    let ek = validate_mlkem768_encaps_key(&ek_bytes).map_err(|_| {
        S3nomiError::out_of_band_coordinate_invalid(
            "Invalid ML-KEM-768 tenant DataMap encapsulation key",
        )
    })?;
    Ok((x_pk, ek))
}

/// Encodes a 1,216-byte composite tenant `DataMap` public key as canonical unpadded base64url.
pub fn encode_tenant_datamap_pubkey_b64(
    pk: &[u8; TENANT_DATAMAP_PUBKEY_BYTES],
) -> Result<String, S3nomiError> {
    let encoded = encode_base64url_nopad(pk)?;
    Ok(encoded.as_str().to_owned())
}

/// Decodes and cryptographically validates a canonical unpadded base64url 1,216-byte
/// hybrid-PQ tenant `DataMap` public key.
pub fn decode_tenant_datamap_pubkey_b64(
    b64: &str,
) -> Result<[u8; TENANT_DATAMAP_PUBKEY_BYTES], S3nomiError> {
    let bytes = decode_base64url_nopad_bounded(b64, TENANT_DATAMAP_PUBKEY_BYTES).map_err(|_| {
        S3nomiError::out_of_band_coordinate_invalid(
            "Invalid tenant DataMap public key base64url encoding",
        )
    })?;
    if bytes.len() != TENANT_DATAMAP_PUBKEY_BYTES {
        return Err(S3nomiError::out_of_band_coordinate_invalid(format!(
            "Tenant DataMap public key must be exactly {} bytes, got {}",
            TENANT_DATAMAP_PUBKEY_BYTES,
            bytes.len()
        )));
    }
    let mut pk = [0u8; TENANT_DATAMAP_PUBKEY_BYTES];
    pk.copy_from_slice(&bytes);
    let _ = validate_tenant_datamap_pubkey(&pk)?;
    Ok(pk)
}

/// Returns `true` if `s` is a structurally valid raw `"s3dm1:<base64url>"` token (without URI prefix).
pub fn is_tenant_sealed_datamap_raw(s: &str) -> bool {
    let Some(b64) = s.strip_prefix(TENANT_SEALED_DATAMAP_PREFIX) else {
        return false;
    };
    let min_b64_len = (MIN_TENANT_SEALED_DATAMAP_BYTES * 4).div_ceil(3);
    let max_b64_len = (MAX_TENANT_SEALED_DATAMAP_BYTES * 4).div_ceil(3);
    if b64.len() < min_b64_len || b64.len() > max_b64_len {
        return false;
    }
    let Ok(decoded) = decode_base64url_nopad_bounded(b64, MAX_TENANT_SEALED_DATAMAP_BYTES) else {
        return false;
    };
    (MIN_TENANT_SEALED_DATAMAP_BYTES..=MAX_TENANT_SEALED_DATAMAP_BYTES).contains(&decoded.len())
}

/// Validates and returns the canonical `"s3dm1:<base64url>"` slice from either a raw `"s3dm1:..."`
/// token or an `"autonomi-sealed://s3dm1:..."` URI.
pub fn strip_tenant_sealed_datamap_uri(s: &str) -> Option<&str> {
    let candidate = s
        .strip_prefix(TENANT_SEALED_DATAMAP_URI_PREFIX)
        .unwrap_or(s);
    if is_tenant_sealed_datamap_raw(candidate) {
        Some(candidate)
    } else {
        None
    }
}

/// Returns `true` if `s` is a structurally valid `"s3dm1:<base64url>"` token or
/// `"autonomi-sealed://s3dm1:<base64url>"` URI.
pub fn is_tenant_sealed_datamap_uri(s: &str) -> bool {
    strip_tenant_sealed_datamap_uri(s).is_some()
}

/// Seals a valid UTF-8 JSON `DataMap` payload (`<= 64 KiB`) to a tenant's 1,216-byte composite
/// hybrid-PQ public key, returning a zeroizing `"s3dm1:<base64url>"` string.
pub fn seal_tenant_datamap_v1(
    recipient_pk: &[u8; TENANT_DATAMAP_PUBKEY_BYTES],
    datamap_json: &str,
) -> Result<Zeroizing<String>, S3nomiError> {
    let (recipient_x25519_pk, ek) = validate_tenant_datamap_pubkey(recipient_pk)?;
    let mut recipient_ek_bytes = [0u8; TENANT_DATAMAP_MLKEM768_EK_LEN];
    recipient_ek_bytes.copy_from_slice(&recipient_pk[TENANT_DATAMAP_X25519_KEY_LEN..]);

    validate_datamap_json(datamap_json)?;

    let mut ephemeral_sk = Zeroizing::new([0u8; TENANT_DATAMAP_X25519_KEY_LEN]);
    getrandom::getrandom(&mut *ephemeral_sk).map_err(|e| {
        S3nomiError::internal(format!(
            "CSPRNG failure generating ephemeral X25519 key: {e}"
        ))
    })?;
    let ephemeral_pk = x25519_dalek::x25519(*ephemeral_sk, x25519_dalek::X25519_BASEPOINT_BYTES);
    let mut ss_x25519 = Zeroizing::new(x25519_dalek::x25519(*ephemeral_sk, recipient_x25519_pk));
    ephemeral_sk.zeroize();
    drop(ephemeral_sk);

    if validate_x25519_public_key(&ephemeral_pk).is_err()
        || ct_eq_bytes(&ss_x25519, &[0u8; TENANT_DATAMAP_X25519_KEY_LEN])
    {
        ss_x25519.zeroize();
        return Err(S3nomiError::out_of_band_coordinate_invalid(
            "Invalid low-order X25519 key encountered during DataMap sealing",
        ));
    }

    let mut rng = GetrandomRng;
    let (ssk_mlkem, mlkem_ct) = ek.try_encaps_with_rng(&mut rng).map_err(|e| {
        ss_x25519.zeroize();
        S3nomiError::internal(format!("ML-KEM-768 encapsulation failed: {e}"))
    })?;
    let mut ss_mlkem = Zeroizing::new(ssk_mlkem.into_bytes());
    let ct_bytes = mlkem_ct.into_bytes();

    let box_key = derive_hybrid_pq_box_key(
        TENANT_DATAMAP_SEAL_DOMAIN,
        &ss_mlkem,
        &ss_x25519,
        &ct_bytes,
        &ephemeral_pk,
        &recipient_x25519_pk,
        &recipient_ek_bytes,
    );
    ss_mlkem.zeroize();
    ss_x25519.zeroize();

    let cipher = ChaCha20Poly1305::new((&*box_key).into());
    let nonce = Nonce::from([0u8; 12]);
    let ciphertext = cipher
        .encrypt(&nonce, datamap_json.as_bytes())
        .map_err(|_| S3nomiError::internal("Tenant-sealed DataMap AEAD encryption failed"))?;

    let mut wire = Zeroizing::new(Vec::with_capacity(
        TENANT_DATAMAP_X25519_KEY_LEN + TENANT_DATAMAP_MLKEM768_CT_LEN + ciphertext.len(),
    ));
    wire.extend_from_slice(&ephemeral_pk);
    wire.extend_from_slice(&ct_bytes);
    wire.extend_from_slice(&ciphertext);

    let b64 = encode_base64url_nopad(&wire)?;
    wire.zeroize();

    let mut out = Zeroizing::new(String::with_capacity(
        TENANT_SEALED_DATAMAP_PREFIX.len() + b64.len(),
    ));
    out.push_str(TENANT_SEALED_DATAMAP_PREFIX);
    out.push_str(&b64);
    Ok(out)
}

/// Opens a tenant-sealed `"s3dm1:<base64url>"` or `"autonomi-sealed://s3dm1:<base64url>"` box
/// using the tenant's non-zero 32-byte v3 `master_key`, returning the validated UTF-8 JSON
/// `DataMap` inside a [`Zeroizing<String>`] buffer.
///
/// Enforces contributory non-low-order `ephemeral_x25519_pk` validation, FIPS 203 `ML-KEM-768`
/// decapsulation, `BLAKE3` hybrid key combiner authentication, `ChaCha20-Poly1305` decryption with
/// `[0u8; 12]` nonce, `<= 64 KiB` UTF-8 bounds, and valid JSON `DataMap` structure while zeroizing
/// all intermediate secret material on both `Ok` and `Err` paths.
pub fn open_tenant_sealed_datamap_v1(
    master_key: &[u8; 32],
    sealed_str: &str,
) -> Result<Zeroizing<String>, S3nomiError> {
    ensure_nonzero_master_key(master_key)?;
    let (mut x_sk, recipient_x25519_pk) = derive_x25519_keypair_v1(master_key);
    let (ek, dk) = derive_mlkem768_keypair_v1(master_key);
    let recipient_ek_bytes = ek.into_bytes();
    let res = open_tenant_sealed_datamap_with_keys(
        &x_sk,
        &recipient_x25519_pk,
        &recipient_ek_bytes,
        dk,
        sealed_str,
    );
    x_sk.zeroize();
    res
}

fn open_tenant_sealed_datamap_with_keys(
    x_sk: &[u8; TENANT_DATAMAP_X25519_KEY_LEN],
    recipient_x25519_pk: &[u8; TENANT_DATAMAP_X25519_KEY_LEN],
    recipient_ek_bytes: &[u8; TENANT_DATAMAP_MLKEM768_EK_LEN],
    dk: ml_kem_768::DecapsKey,
    sealed_str: &str,
) -> Result<Zeroizing<String>, S3nomiError> {
    let canonical = sealed_str
        .strip_prefix(TENANT_SEALED_DATAMAP_URI_PREFIX)
        .unwrap_or(sealed_str);
    let b64 = canonical
        .strip_prefix(TENANT_SEALED_DATAMAP_PREFIX)
        .ok_or_else(|| {
            S3nomiError::out_of_band_coordinate_invalid(
                "Tenant-sealed DataMap is missing required s3dm1: prefix",
            )
        })?;

    let sealed =
        decode_base64url_nopad_bounded(b64, MAX_TENANT_SEALED_DATAMAP_BYTES).map_err(|_| {
            S3nomiError::out_of_band_coordinate_invalid(
                "Invalid tenant-sealed DataMap base64url encoding",
            )
        })?;
    if !(MIN_TENANT_SEALED_DATAMAP_BYTES..=MAX_TENANT_SEALED_DATAMAP_BYTES).contains(&sealed.len())
    {
        return Err(S3nomiError::out_of_band_coordinate_invalid(
            "Tenant-sealed DataMap length outside allowed bounds",
        ));
    }

    let mut ephemeral_pk = [0u8; TENANT_DATAMAP_X25519_KEY_LEN];
    ephemeral_pk.copy_from_slice(&sealed[..TENANT_DATAMAP_X25519_KEY_LEN]);
    validate_x25519_public_key(&ephemeral_pk).map_err(|_| {
        S3nomiError::out_of_band_coordinate_invalid("Invalid low-order X25519 ephemeral public key")
    })?;

    let ct_end = TENANT_DATAMAP_X25519_KEY_LEN + TENANT_DATAMAP_MLKEM768_CT_LEN;
    let mut ct_bytes = [0u8; TENANT_DATAMAP_MLKEM768_CT_LEN];
    ct_bytes.copy_from_slice(&sealed[TENANT_DATAMAP_X25519_KEY_LEN..ct_end]);
    let mlkem_ct = ml_kem_768::CipherText::try_from_bytes(ct_bytes).map_err(|_| {
        S3nomiError::out_of_band_coordinate_invalid("Invalid ML-KEM-768 ciphertext")
    })?;

    let mut ss_x25519 = Zeroizing::new(x25519_dalek::x25519(*x_sk, ephemeral_pk));
    if ct_eq_bytes(&ss_x25519, &[0u8; TENANT_DATAMAP_X25519_KEY_LEN]) {
        ss_x25519.zeroize();
        return Err(S3nomiError::out_of_band_coordinate_invalid(
            "Invalid low-order X25519 ephemeral public key",
        ));
    }

    let ssk_mlkem = dk.try_decaps(&mlkem_ct).map_err(|_| {
        ss_x25519.zeroize();
        S3nomiError::aead_decryption_failed("ML-KEM-768 decapsulation failed")
    })?;
    drop(dk);
    let mut ss_mlkem = Zeroizing::new(ssk_mlkem.into_bytes());

    let box_key = derive_hybrid_pq_box_key(
        TENANT_DATAMAP_SEAL_DOMAIN,
        &ss_mlkem,
        &ss_x25519,
        &ct_bytes,
        &ephemeral_pk,
        recipient_x25519_pk,
        recipient_ek_bytes,
    );
    ss_mlkem.zeroize();
    ss_x25519.zeroize();

    let cipher = ChaCha20Poly1305::new((&*box_key).into());
    let nonce = Nonce::from([0u8; 12]);
    let mut plain_bytes =
        Zeroizing::new(cipher.decrypt(&nonce, &sealed[ct_end..]).map_err(|_| {
            S3nomiError::aead_decryption_failed("Tenant-sealed DataMap AEAD authentication failed")
        })?);

    if plain_bytes.len() > MAX_TENANT_SEALED_DATAMAP_JSON_BYTES {
        plain_bytes.zeroize();
        return Err(S3nomiError::out_of_band_coordinate_invalid(
            "Decrypted tenant DataMap JSON exceeds maximum allowed size",
        ));
    }

    let plain_vec = std::mem::take(&mut *plain_bytes);
    let plain_json = Zeroizing::new(String::from_utf8(plain_vec).map_err(|e| {
        let mut bad_bytes = e.into_bytes();
        bad_bytes.zeroize();
        S3nomiError::out_of_band_coordinate_invalid(
            "Decrypted tenant DataMap payload is not valid UTF-8",
        )
    })?);

    validate_datamap_json(&plain_json)?;
    Ok(plain_json)
}
