//! Standalone 2-of-2 hybrid post-quantum (`Ed25519 + FIPS 204 ML-DSA-65`) root public key
//! definition and C-ABI detached shared-library signature verifier (`39.2`).
//!
//! Used in two places:
//! 1. Linked as a static library into native desktop runners (`linux/runner/main.cc`) to verify
//!    `librust_lib_s3nomi_app.so` via `pread` on open file descriptors before `dlopen` without
//!    mutating file offsets or touching filesystem paths (zero TOCTOU).
//! 2. Imported by `rust_lib_s3nomi_app::updater` as the single source of truth for
//!    [`RELEASE_ROOT_PUBKEY`], [`DEFAULT_RELEASE_MANIFEST_URL`], and
//!    [`CODEBERG_RELEASES_MIRROR_URL`].

use aws_lc_rs::constant_time::verify_slices_are_equal;
use aws_lc_rs::signature::{Ed25519KeyPair, ParsedPublicKey, UnparsedPublicKey, ED25519};
use fips204::ml_dsa_65;
use fips204::traits::{SerDes, Signer, Verifier};
use serde::{Deserialize, Serialize};
use std::fmt;
use zeroize::Zeroizing;

pub const ED25519_PUBKEY_LEN: usize = 32;
pub const ED25519_SIG_LEN: usize = 64;
pub const ML_DSA_65_PUBKEY_LEN: usize = ml_dsa_65::PK_LEN; // 1952
pub const ML_DSA_65_PRIVKEY_LEN: usize = ml_dsa_65::SK_LEN; // 4032
pub const ML_DSA_65_SIG_LEN: usize = ml_dsa_65::SIG_LEN; // 3309

pub const RELEASE_ROOT_PUBKEY_DOMAIN: &[u8] = b"s3nomi-release-root-pubkey-v1\0";
pub const DETACHED_LIB_SIG_SCHEMA_V1: &str = "s3nomi-lib-sig-v1";
pub const DETACHED_LIB_SIG_DOMAIN: &[u8] = b"s3nomi-detached-lib-sig-v1\0";
pub const RELEASE_POINTER_ADDRESS_KDF_CONTEXT: &str = "autonomi.pointer.address.v1";

pub const MAX_DETACHED_LIB_SIG_BYTES: usize = 32 * 1024;

pub const CODEBERG_RELEASES_MIRROR_URL: &str = "https://codeberg.org/s3nomi/s3nomi_app/releases";
pub const DEFAULT_RELEASE_MANIFEST_URL: &str = "https://releases.s3nomi.net/latest.json";

/// C-ABI return codes for [`s3nomi_verify_detached_lib_fd`].
pub const LOADER_VERIFY_OK: i32 = 0;
pub const LOADER_VERIFY_ERR_INVALID_FD: i32 = -1;
pub const LOADER_VERIFY_ERR_EMPTY_OR_IO: i32 = -2;
pub const LOADER_VERIFY_ERR_OVERSIZED_OR_EMPTY_SIG: i32 = -3;
pub const LOADER_VERIFY_ERR_MALFORMED_SIG_OR_ROOT: i32 = -4;
pub const LOADER_VERIFY_ERR_SIZE_MISMATCH: i32 = -5;
pub const LOADER_VERIFY_ERR_BLAKE3_MISMATCH: i32 = -6;
pub const LOADER_VERIFY_ERR_ED25519_INVALID: i32 = -7;
pub const LOADER_VERIFY_ERR_ML_DSA_INVALID: i32 = -8;
pub const LOADER_VERIFY_ERR_INTERNAL: i32 = -9;

/// Offline 2-of-2 hybrid post-quantum release signing root public key (`Ed25519 + ML-DSA-65`).
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct ReleaseRootPubkey {
    pub ed25519_pubkey: [u8; ED25519_PUBKEY_LEN],
    pub ml_dsa_65_pubkey: [u8; ML_DSA_65_PUBKEY_LEN],
}

impl fmt::Debug for ReleaseRootPubkey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ReleaseRootPubkey")
            .field("ed25519_pubkey_hex", &self.ed25519_pubkey_hex())
            .field("composite_blake3_hex", &self.composite_blake3_hex())
            .field(
                "autonomi_pointer_address_hex",
                &self.autonomi_pointer_address_hex(),
            )
            .finish()
    }
}

impl ReleaseRootPubkey {
    /// Computes the domain-separated composite BLAKE3 digest binding both classical and PQ keys:
    /// `BLAKE3("s3nomi-release-root-pubkey-v1\0" || ed25519_pubkey || ml_dsa_65_pubkey)`.
    pub fn composite_blake3_bytes(&self) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new();
        hasher.update(RELEASE_ROOT_PUBKEY_DOMAIN);
        hasher.update(&self.ed25519_pubkey);
        hasher.update(&self.ml_dsa_65_pubkey);
        *hasher.finalize().as_bytes()
    }

    pub fn composite_blake3_hex(&self) -> String {
        hex::encode(self.composite_blake3_bytes())
    }

    /// Derives the deterministic Autonomi `Pointer` address (`BLAKE3::derive_key("autonomi.pointer.address.v1", owner_pk)`).
    pub fn autonomi_pointer_address_bytes(&self) -> [u8; 32] {
        blake3::derive_key(RELEASE_POINTER_ADDRESS_KDF_CONTEXT, &self.ml_dsa_65_pubkey)
    }

    pub fn autonomi_pointer_address_hex(&self) -> String {
        hex::encode(self.autonomi_pointer_address_bytes())
    }

    pub fn ed25519_pubkey_hex(&self) -> String {
        hex::encode(self.ed25519_pubkey)
    }

    pub fn ml_dsa_65_pubkey_hex(&self) -> String {
        hex::encode(self.ml_dsa_65_pubkey)
    }

    pub fn ml_dsa_65_pubkey_blake3_hex(&self) -> String {
        hex::encode(blake3::hash(&self.ml_dsa_65_pubkey).as_bytes())
    }

    /// Validates that both public keys parse cleanly under `aws-lc-rs` and `fips204`.
    pub fn validate(&self) -> Result<(), LoaderVerifyError> {
        ParsedPublicKey::new(&ED25519, &self.ed25519_pubkey[..]).map_err(|_| {
            LoaderVerifyError::MalformedInput("Invalid Ed25519 root public key bytes".to_string())
        })?;
        ml_dsa_65::PublicKey::try_from_bytes(self.ml_dsa_65_pubkey).map_err(|e| {
            LoaderVerifyError::MalformedInput(format!(
                "Invalid ML-DSA-65 root public key bytes: {e}"
            ))
        })?;
        Ok(())
    }

    /// Parses and validates a [`ReleaseRootPubkey`] from hex-encoded `Ed25519` (64 hex) and
    /// `ML-DSA-65` (3904 hex) public keys.
    pub fn from_hex(ed25519_hex: &str, ml_dsa_65_hex: &str) -> Result<Self, LoaderVerifyError> {
        let ed = decode_exact_hex::<ED25519_PUBKEY_LEN>(ed25519_hex, "ed25519_pubkey_hex")?;
        let ml = decode_exact_hex::<ML_DSA_65_PUBKEY_LEN>(ml_dsa_65_hex, "ml_dsa_65_pubkey_hex")?;
        let root = Self {
            ed25519_pubkey: ed,
            ml_dsa_65_pubkey: ml,
        };
        root.validate()?;
        Ok(root)
    }
}

/// Compiled-in S3nomi offline release-signing root public key (`Ed25519 + FIPS 204 ML-DSA-65`).
///
/// Private key material is NEVER stored in the repository.
pub const RELEASE_ROOT_PUBKEY: ReleaseRootPubkey = ReleaseRootPubkey {
    ed25519_pubkey: [
        0x8e, 0x54, 0xbb, 0x33, 0xa9, 0x3a, 0xb8, 0x91, 0x43, 0x7c, 0xc9, 0x4d, 0xaa, 0x0f, 0x9c,
        0x9d, 0xe7, 0x63, 0x4a, 0xa0, 0x63, 0x1a, 0x40, 0x3c, 0x61, 0xf9, 0xf7, 0xac, 0x3d, 0xca,
        0x7a, 0x29,
    ],
    ml_dsa_65_pubkey: [
        0xd0, 0xef, 0xec, 0xa6, 0x06, 0xef, 0x74, 0x07, 0x1f, 0xeb, 0x72, 0xeb, 0xa5, 0x9f, 0xbf,
        0x33, 0x93, 0xa0, 0xc1, 0xc2, 0x62, 0x86, 0x44, 0xa0, 0xb9, 0x3a, 0x76, 0x3e, 0x8e, 0x19,
        0xdd, 0x9d, 0xbd, 0x91, 0x90, 0xca, 0x79, 0x87, 0x71, 0xe8, 0x39, 0x41, 0xd1, 0x12, 0xa4,
        0x88, 0x98, 0xa1, 0xdd, 0x8d, 0x95, 0x38, 0x08, 0x34, 0xd7, 0xe7, 0x04, 0x89, 0x79, 0x47,
        0x00, 0x44, 0xfc, 0xde, 0x71, 0x52, 0x8a, 0x89, 0xac, 0x8c, 0xa4, 0x20, 0xa5, 0xf9, 0xeb,
        0x74, 0xb0, 0x08, 0x4a, 0x44, 0x39, 0xba, 0x59, 0xa8, 0xff, 0x26, 0xef, 0xe6, 0xd4, 0x5b,
        0xd2, 0xbd, 0xd7, 0xe2, 0x6d, 0x29, 0x13, 0x3b, 0x5f, 0x8d, 0x98, 0xf7, 0x47, 0xd8, 0x03,
        0x8a, 0xed, 0xda, 0x3d, 0xb6, 0x95, 0x47, 0xde, 0x5d, 0x82, 0xfd, 0x3c, 0x93, 0x1d, 0x4a,
        0xc4, 0x85, 0xb7, 0xf8, 0xdb, 0xa1, 0x85, 0x29, 0xe4, 0x69, 0x46, 0xa9, 0xb3, 0x8e, 0xa5,
        0xe8, 0x35, 0x7f, 0x04, 0x7d, 0xe5, 0x09, 0xa2, 0x1e, 0x8c, 0xfd, 0x0f, 0x51, 0x46, 0xe9,
        0x31, 0x6a, 0xc0, 0x98, 0xc2, 0xd8, 0xb5, 0x76, 0xaa, 0xc1, 0xa7, 0x0c, 0xa7, 0xa9, 0x84,
        0xc9, 0x64, 0x77, 0x67, 0x12, 0x16, 0x5f, 0xa4, 0x3a, 0xf4, 0xbe, 0xe4, 0x01, 0xc8, 0x58,
        0x5d, 0x99, 0xfd, 0xe9, 0x55, 0x4e, 0xd6, 0x89, 0xb3, 0x3e, 0xd7, 0x07, 0x5d, 0x3d, 0x44,
        0x33, 0x1a, 0x3e, 0x3e, 0xe4, 0x2b, 0x4c, 0x98, 0xef, 0x7b, 0x8c, 0x36, 0x70, 0x40, 0xc7,
        0x67, 0x22, 0x13, 0xf9, 0x6a, 0x38, 0x6b, 0x46, 0x93, 0x3c, 0xbb, 0x1e, 0x3f, 0x21, 0xce,
        0xfb, 0xc1, 0xcc, 0x18, 0xe1, 0x80, 0x0b, 0xca, 0x98, 0x79, 0xbe, 0xc8, 0x50, 0xe6, 0xdd,
        0xdd, 0xc8, 0x75, 0xdd, 0x1c, 0x5f, 0xc3, 0xbc, 0xb5, 0x4f, 0x50, 0xa1, 0x26, 0x28, 0x69,
        0x10, 0xa5, 0x9c, 0x6e, 0x25, 0x51, 0xd4, 0x1f, 0x9f, 0xbb, 0x61, 0x54, 0xde, 0x05, 0x14,
        0x63, 0x05, 0x85, 0x2b, 0xb1, 0xec, 0xc6, 0x2f, 0x6d, 0x17, 0xf0, 0x4f, 0x71, 0x17, 0xf0,
        0xdd, 0x94, 0xdf, 0xbc, 0xab, 0xc8, 0x93, 0x60, 0x54, 0x59, 0xf0, 0x4c, 0x0a, 0xd4, 0x06,
        0x2c, 0x29, 0x48, 0xd3, 0x6a, 0xd9, 0x43, 0x34, 0x9c, 0x9f, 0xc1, 0x03, 0x77, 0x23, 0xbe,
        0x5f, 0x72, 0x48, 0x24, 0x66, 0x52, 0x38, 0xff, 0x86, 0x3f, 0xed, 0x1b, 0x83, 0x32, 0xee,
        0xa3, 0xbc, 0x50, 0xf1, 0xda, 0xc1, 0xf6, 0x61, 0x61, 0xcd, 0xdb, 0x54, 0x50, 0x6d, 0x27,
        0x3e, 0x20, 0x4e, 0x13, 0xcd, 0x05, 0x42, 0xa6, 0xc5, 0x6f, 0xb7, 0x03, 0x28, 0x9b, 0x57,
        0x5b, 0x21, 0xb5, 0x29, 0x6d, 0x57, 0x05, 0xda, 0x20, 0x20, 0x02, 0xd9, 0xe8, 0x57, 0xc7,
        0x10, 0x03, 0xe3, 0x6f, 0xe5, 0xc7, 0xec, 0x9e, 0xa4, 0x7b, 0x00, 0x77, 0xef, 0xe2, 0x06,
        0xa5, 0xa7, 0xe6, 0xb8, 0x53, 0xb4, 0xf0, 0xfc, 0x3c, 0x61, 0xf9, 0x33, 0x94, 0x2c, 0xb7,
        0x22, 0x86, 0x92, 0xd6, 0xdc, 0xee, 0xea, 0x52, 0xea, 0x0b, 0xe6, 0x02, 0x80, 0x29, 0x3f,
        0xe4, 0x38, 0xca, 0xb2, 0xf6, 0x4f, 0x8d, 0x2e, 0xad, 0xdb, 0xfd, 0xec, 0x08, 0xda, 0x93,
        0x54, 0x9c, 0x8f, 0xe8, 0x47, 0x18, 0xc8, 0x7d, 0x47, 0x68, 0x52, 0x97, 0x70, 0x56, 0xd5,
        0x4d, 0xbb, 0x19, 0x20, 0x76, 0x56, 0x23, 0x75, 0x4c, 0x01, 0x08, 0xf8, 0xfa, 0x99, 0x67,
        0x3c, 0xc4, 0xa6, 0xac, 0xc0, 0x95, 0x7c, 0xe6, 0x90, 0xe3, 0x3f, 0x22, 0x7e, 0xad, 0xf0,
        0x23, 0xa1, 0x6e, 0x88, 0xdb, 0xe7, 0xd4, 0x96, 0xfd, 0x2b, 0xde, 0x88, 0x73, 0xc3, 0xb1,
        0x23, 0xcb, 0x26, 0xc6, 0xa5, 0xea, 0xb8, 0xf0, 0xcb, 0x28, 0xb0, 0xb5, 0x26, 0xac, 0xcf,
        0x12, 0x4c, 0x6d, 0xe9, 0xec, 0xbb, 0xd5, 0xbd, 0x7f, 0xe1, 0xe0, 0xe9, 0xc8, 0xb8, 0x26,
        0x7a, 0xc5, 0x7d, 0xbf, 0x71, 0x6f, 0x15, 0x27, 0xe3, 0x33, 0x39, 0xf0, 0x23, 0xd6, 0xa5,
        0xf6, 0xea, 0x19, 0x13, 0xf3, 0x80, 0xc2, 0x3a, 0x0e, 0xc2, 0x4d, 0xa2, 0x05, 0x57, 0x50,
        0xe1, 0x85, 0x1d, 0xc5, 0x7f, 0xa2, 0x1f, 0x0b, 0xf4, 0xf9, 0x09, 0x8f, 0x11, 0xfb, 0x13,
        0x20, 0xb8, 0x18, 0xbf, 0x38, 0xf8, 0x59, 0x4b, 0x8a, 0xf6, 0x1b, 0x0c, 0x19, 0x5a, 0xd6,
        0xa9, 0xa8, 0x2e, 0x7b, 0x9a, 0x63, 0xa2, 0xba, 0x65, 0x62, 0x28, 0x99, 0xf5, 0x02, 0x69,
        0xa9, 0xd2, 0x80, 0x95, 0x3b, 0x6a, 0x86, 0x34, 0x92, 0x9d, 0x48, 0x94, 0x70, 0xa1, 0x59,
        0xbb, 0x61, 0x93, 0x2c, 0x96, 0x4f, 0x37, 0xcc, 0xbd, 0x1a, 0x09, 0x8a, 0xcb, 0x95, 0xb1,
        0x54, 0x35, 0x8d, 0xcc, 0x59, 0x57, 0x69, 0x74, 0xa8, 0x2a, 0x82, 0x51, 0x01, 0x58, 0x86,
        0xf5, 0xf1, 0xd5, 0x91, 0x73, 0xfe, 0xb6, 0x58, 0xfb, 0xe5, 0xb3, 0x91, 0xc3, 0x6e, 0x8c,
        0x88, 0x43, 0xd1, 0xd0, 0xc3, 0xd1, 0x63, 0xea, 0x67, 0x85, 0x0c, 0xee, 0x32, 0x39, 0x39,
        0x9f, 0xbb, 0xfd, 0xbe, 0x21, 0x49, 0x73, 0x91, 0x9a, 0x4e, 0xc4, 0xdf, 0xf0, 0x7c, 0x8f,
        0x04, 0x41, 0xe3, 0x07, 0xb2, 0x2e, 0xf6, 0x5c, 0xa1, 0x92, 0x03, 0x74, 0x06, 0x29, 0x4e,
        0x46, 0xa7, 0xa3, 0x1e, 0xb2, 0x1a, 0x5d, 0x1f, 0xc2, 0x03, 0x98, 0x28, 0xf8, 0xdf, 0xdd,
        0xf0, 0x5f, 0x98, 0xad, 0xa8, 0xe2, 0xaf, 0xa4, 0xcb, 0x6c, 0x39, 0xb4, 0xca, 0xf8, 0x02,
        0xba, 0xe7, 0x94, 0x9c, 0x82, 0x46, 0x5f, 0x52, 0x97, 0x69, 0x5b, 0xe9, 0xf5, 0x35, 0x5e,
        0x30, 0xb3, 0x53, 0x32, 0x8d, 0x82, 0x25, 0xd1, 0x2e, 0xeb, 0x28, 0x7d, 0x93, 0x1f, 0x8a,
        0x7e, 0xce, 0xf9, 0x51, 0xd9, 0x4a, 0x0f, 0x7a, 0x1a, 0x3b, 0xc9, 0x4d, 0xf3, 0x48, 0x94,
        0xec, 0x39, 0x02, 0x3e, 0xe8, 0x4f, 0x03, 0xf6, 0xc0, 0xf6, 0xbb, 0xe9, 0xc7, 0x0b, 0x0a,
        0x74, 0x7b, 0x63, 0x34, 0x81, 0x0e, 0x22, 0xc4, 0x9a, 0xec, 0x9c, 0x7a, 0xf2, 0x07, 0x0c,
        0x0c, 0x75, 0xef, 0xb9, 0x0b, 0x29, 0x61, 0x43, 0x23, 0x78, 0x74, 0x66, 0xeb, 0x39, 0x0e,
        0xc1, 0x76, 0xd3, 0xdb, 0xb2, 0x1e, 0x5c, 0xb8, 0x73, 0x3c, 0x66, 0x6a, 0x35, 0x5b, 0x29,
        0x4d, 0x7a, 0x9e, 0x0b, 0x34, 0x55, 0x90, 0xfb, 0x1c, 0x80, 0xa5, 0xc7, 0xa5, 0x92, 0x17,
        0x53, 0x69, 0x11, 0x3d, 0x81, 0x0a, 0xe0, 0xde, 0x87, 0x52, 0x8d, 0xac, 0xa2, 0x05, 0xd0,
        0x2b, 0x40, 0x69, 0xe5, 0xc3, 0xcd, 0xcd, 0xe6, 0xc8, 0x3b, 0x3e, 0xb9, 0x17, 0x79, 0x17,
        0xc0, 0x5d, 0xf7, 0x16, 0x36, 0x46, 0xe5, 0x9c, 0x4a, 0xf8, 0xd3, 0x76, 0x69, 0x95, 0x08,
        0xc8, 0x74, 0xc1, 0x5c, 0x6c, 0xc9, 0x3c, 0x84, 0xf1, 0x2d, 0x85, 0xe6, 0xb8, 0x95, 0x1f,
        0x60, 0x49, 0x88, 0xc9, 0x9d, 0xd0, 0xb2, 0x3a, 0x73, 0x0b, 0x5e, 0x2a, 0x00, 0xfa, 0xe1,
        0x4f, 0xc3, 0xd6, 0xef, 0x40, 0x42, 0xed, 0x2b, 0xee, 0xb9, 0xe2, 0xfa, 0x6b, 0x9d, 0x76,
        0x68, 0x44, 0x82, 0xf8, 0x70, 0xe4, 0x0f, 0x58, 0x44, 0x14, 0x18, 0x1c, 0x0a, 0x50, 0x14,
        0x0b, 0x42, 0xf7, 0x24, 0x7e, 0x7f, 0x4f, 0x36, 0x89, 0x19, 0x7c, 0xb5, 0x04, 0x32, 0x65,
        0x8d, 0xe5, 0xab, 0x5d, 0x6e, 0x3a, 0xaa, 0xa2, 0x15, 0x7e, 0x14, 0x26, 0xd6, 0xe0, 0x2d,
        0x72, 0xed, 0x88, 0x0b, 0xb5, 0x98, 0xd5, 0x1b, 0xfd, 0x64, 0xb0, 0x4b, 0xa1, 0x32, 0x84,
        0x41, 0x33, 0x89, 0x9b, 0x49, 0x20, 0xac, 0x9c, 0xf7, 0x44, 0x9d, 0x4d, 0xe4, 0x41, 0x2d,
        0x1b, 0x60, 0xea, 0xaf, 0x7d, 0xa7, 0xa0, 0x63, 0x06, 0x1f, 0xd8, 0xc4, 0x2f, 0x8b, 0xbb,
        0xd6, 0x02, 0xd8, 0xa0, 0x95, 0x96, 0x4f, 0x79, 0x64, 0x90, 0x32, 0xc8, 0x6f, 0x2d, 0xbc,
        0x5d, 0x4f, 0x0a, 0xb9, 0x6f, 0x60, 0xef, 0x0c, 0x9e, 0x43, 0x5e, 0xe1, 0x1e, 0x61, 0x3a,
        0x2f, 0xf5, 0xa0, 0x99, 0xb0, 0x65, 0x00, 0xd0, 0x61, 0x00, 0x63, 0xc5, 0x64, 0x36, 0xff,
        0x63, 0x00, 0xfd, 0x4c, 0x5d, 0x73, 0xbf, 0x79, 0x44, 0xb2, 0x72, 0x38, 0x40, 0x2d, 0xf7,
        0x43, 0x73, 0xd4, 0x3a, 0x2b, 0x94, 0x08, 0x11, 0x35, 0x13, 0xf0, 0x68, 0x2d, 0x77, 0x74,
        0x6a, 0xbf, 0xc3, 0xef, 0x66, 0x0e, 0x99, 0x42, 0xe4, 0x78, 0x0f, 0x4a, 0xe7, 0x18, 0xf7,
        0x76, 0x80, 0xc2, 0x45, 0x14, 0x0e, 0x27, 0x38, 0xed, 0x65, 0x6f, 0x7f, 0x49, 0xbc, 0xf7,
        0x5e, 0xcd, 0xfa, 0xf1, 0x89, 0x89, 0xd0, 0x02, 0x95, 0x7b, 0x95, 0x29, 0x2f, 0x1a, 0xa9,
        0xda, 0xcd, 0x7a, 0x71, 0xa7, 0x64, 0xb7, 0x06, 0x42, 0x61, 0x60, 0xd2, 0xd4, 0x89, 0x93,
        0x69, 0x67, 0x26, 0x73, 0x2d, 0x39, 0x45, 0xd6, 0x47, 0x23, 0x3c, 0xf6, 0xe4, 0x6b, 0x5b,
        0xaf, 0xb4, 0x29, 0x84, 0x6b, 0x26, 0x52, 0xc3, 0xf4, 0x5b, 0xa4, 0x00, 0x83, 0x0e, 0xe2,
        0xb6, 0x0a, 0x9d, 0x9f, 0xc8, 0x8e, 0x3a, 0xc1, 0x4e, 0xa9, 0x02, 0xf3, 0xbd, 0x2c, 0x98,
        0xb2, 0x2f, 0xa8, 0x56, 0xcf, 0xc9, 0x36, 0x85, 0x30, 0xac, 0x8c, 0x19, 0x83, 0xd1, 0x5b,
        0x15, 0x59, 0x2b, 0x4f, 0x83, 0x08, 0x94, 0xd3, 0x53, 0x84, 0xb8, 0xe8, 0x00, 0x0c, 0x96,
        0x6c, 0x86, 0xdc, 0x5e, 0x3f, 0x9a, 0x02, 0x47, 0x68, 0x4a, 0x8b, 0x03, 0x96, 0xe8, 0x01,
        0x3b, 0xe4, 0x42, 0x87, 0x27, 0x82, 0x86, 0xee, 0x7d, 0x5e, 0x96, 0xfc, 0xa2, 0x12, 0xde,
        0xc9, 0x25, 0xaf, 0xc7, 0x80, 0x68, 0xf5, 0x71, 0x42, 0x09, 0x83, 0x5c, 0x1c, 0x44, 0x16,
        0xcc, 0xf3, 0xb1, 0xf0, 0xb0, 0xcc, 0x04, 0x34, 0xb6, 0x66, 0x6c, 0x24, 0x7e, 0x05, 0x3e,
        0x51, 0x67, 0x37, 0xa7, 0xe6, 0x9a, 0xce, 0x53, 0x63, 0xaf, 0xe3, 0xfb, 0x62, 0xa2, 0x7c,
        0x63, 0xeb, 0xa3, 0x26, 0xfb, 0x2d, 0x69, 0x16, 0xec, 0xfb, 0x6f, 0xbd, 0x55, 0x65, 0x06,
        0xe3, 0xf4, 0xc8, 0x74, 0xee, 0x87, 0xbf, 0xee, 0x03, 0xc2, 0x50, 0x53, 0x0b, 0xa5, 0x1d,
        0x57, 0x19, 0xe3, 0x14, 0x9e, 0x41, 0x62, 0x71, 0xc6, 0xff, 0xb4, 0x3e, 0x08, 0x8e, 0x74,
        0x96, 0x05, 0xe6, 0x0a, 0x5f, 0x09, 0x7c, 0x04, 0x33, 0x4e, 0x0f, 0xc0, 0x6e, 0xe6, 0xe0,
        0x7f, 0xd5, 0x42, 0xab, 0x89, 0x32, 0x19, 0x71, 0x31, 0x33, 0x30, 0xaa, 0x57, 0xca, 0x8d,
        0x3b, 0x95, 0xb6, 0xe4, 0xbf, 0xef, 0xfc, 0x31, 0x13, 0x7d, 0xb2, 0x4d, 0x26, 0x51, 0x06,
        0xf1, 0x7a, 0x82, 0xd6, 0xb3, 0xeb, 0x81, 0x30, 0xa9, 0xb8, 0x22, 0x13, 0x29, 0xbc, 0xaa,
        0xc1, 0x9f, 0x71, 0x24, 0x65, 0xcb, 0xd7, 0x96, 0xa3, 0x16, 0x3e, 0x50, 0x58, 0x72, 0x44,
        0x76, 0x8b, 0xc9, 0x3b, 0x9a, 0x64, 0x62, 0x87, 0x87, 0xc3, 0xa5, 0xdb, 0x59, 0xf8, 0x73,
        0x99, 0xa7, 0xd9, 0x15, 0x9e, 0xe9, 0xa3, 0x7b, 0x71, 0xc7, 0xbf, 0x96, 0x25, 0xba, 0xf9,
        0x52, 0xbf, 0x7d, 0x38, 0xde, 0x12, 0x4b, 0xdb, 0x0f, 0x8c, 0x6b, 0xda, 0x58, 0x2d, 0xac,
        0xef, 0xec, 0x8b, 0xf2, 0x24, 0xf4, 0x5e, 0x45, 0x21, 0x1f, 0x6e, 0x83, 0x77, 0xbd, 0x6b,
        0x9c, 0xf5, 0x05, 0x1b, 0xd9, 0x94, 0x8c, 0xd5, 0x8f, 0x42, 0xb2, 0x2e, 0xf6, 0x16, 0xd9,
        0x9c, 0xf5, 0xac, 0x93, 0xaf, 0xf2, 0xba, 0xb7, 0x53, 0xd0, 0x4b, 0xe1, 0x1a, 0x1e, 0xd0,
        0x24, 0xad, 0x24, 0x21, 0xfa, 0x07, 0x9a, 0x82, 0xd0, 0x29, 0xe5, 0x9f, 0x9f, 0x6c, 0xb0,
        0x26, 0x84, 0xa0, 0xf2, 0x4f, 0x4f, 0xf0, 0x2a, 0xdc, 0x40, 0x84, 0xe4, 0x82, 0xfb, 0x69,
        0x01, 0xa9, 0x4a, 0xbf, 0xba, 0xdf, 0xee, 0x14, 0xf7, 0x8f, 0x9e, 0xbe, 0xc2, 0xfd, 0x9b,
        0xc4, 0x85, 0x83, 0xe0, 0x90, 0xaa, 0xef, 0x6b, 0x12, 0xb5, 0xef, 0xe4, 0xf3, 0x15, 0x15,
        0x03, 0x4f, 0x6b, 0x7c, 0xac, 0xfa, 0x8d, 0x6e, 0x52, 0x2d, 0xbf, 0x15, 0x06, 0x29, 0x23,
        0x95, 0x27, 0x25, 0xa9, 0x84, 0xa6, 0xa6, 0x16, 0x15, 0xba, 0x2b, 0x28, 0x9e, 0xf5, 0x82,
        0x12, 0xa7, 0x18, 0xce, 0x84, 0x7f, 0x08, 0xea, 0xcd, 0x68, 0xc6, 0x32, 0xa5, 0x30, 0x3c,
        0xf8, 0xb2, 0xb4, 0x4b, 0x2a, 0x3b, 0x1b, 0x4a, 0x09, 0xb9, 0x7e, 0xd4, 0x15, 0x3d, 0x59,
        0x1b, 0x8d, 0x7c, 0xd1, 0xaa, 0xae, 0x91, 0x6a, 0x06, 0xb5, 0x19, 0xe6, 0xb2, 0x70, 0x0e,
        0x6a, 0xff, 0xc8, 0xad, 0x95, 0x26, 0x2a, 0x28, 0xad, 0xc7, 0x5e, 0xf9, 0x81, 0x5d, 0x18,
        0xc2, 0xf5, 0x0b, 0xe3, 0xdb, 0x1a, 0x6f, 0x18, 0xdf, 0xff, 0xf0, 0x9a, 0x18, 0x5e, 0x36,
        0x82, 0xd8, 0x8d, 0x3e, 0xfe, 0x83, 0x4d, 0xb0, 0x0e, 0xcd, 0x3a, 0x24, 0xee, 0x04, 0x1d,
        0x3d, 0xe1, 0x38, 0xfb, 0xb9, 0x45, 0x91, 0x53, 0x27, 0x7d, 0xe1, 0x92, 0xd5, 0x58, 0x09,
        0x62, 0xa1, 0x61, 0x97, 0x32, 0x12, 0x80, 0xeb, 0xe3, 0x08, 0x4e, 0xdf, 0x49, 0xbf, 0x2a,
        0x8f, 0x4d, 0x9d, 0xfc, 0x7c, 0xc5, 0x4b, 0xeb, 0x65, 0xe3, 0xca, 0xee, 0x82, 0x81, 0x78,
        0x65, 0x95, 0x74, 0xf0, 0xbf, 0x36, 0xde, 0xb8, 0x43, 0xb1, 0x7f, 0x3b, 0xce, 0x1c, 0x2d,
        0xfc, 0x10, 0x07, 0x50, 0xcc, 0x56, 0x74, 0x52, 0x8a, 0x29, 0x7f, 0x6f, 0xce, 0x52, 0x97,
        0xf3, 0x67, 0x21, 0x8e, 0xea, 0x4d, 0x56, 0xca, 0x6b, 0xb4, 0xea, 0x87, 0x9e, 0x35, 0x16,
        0xfc, 0x00, 0x93, 0x83, 0x69, 0x37, 0xc6, 0x50, 0x3b, 0xf4, 0x91, 0x3a, 0x45, 0xe5, 0xa0,
        0xb5, 0x48, 0x6a, 0x4b, 0xfd, 0x34, 0x59, 0xa5, 0xbb, 0x0c, 0x98, 0x08, 0x93, 0x12, 0x4c,
        0x60, 0x23, 0xc7, 0xf1, 0x2f, 0xfa, 0xcb, 0xc7, 0xeb, 0x0a, 0xc4, 0x2d, 0x3b, 0x7b, 0xf6,
        0x66, 0xdd, 0x96, 0x1e, 0x32, 0x0b, 0xd3, 0x11, 0x80, 0xce, 0xb7, 0x00, 0x0e, 0x49, 0xca,
        0xf0, 0x6b, 0x62, 0x4f, 0x64, 0x68, 0x86, 0xa7, 0xca, 0x98, 0xa7, 0xa4, 0x89, 0xc9, 0x86,
        0x40, 0x05, 0xb7, 0x00, 0x84, 0xc6, 0x83, 0xda, 0x57, 0x6a, 0xa3, 0xf6, 0x00, 0x33, 0x94,
        0xf8, 0x1c, 0x24, 0x6e, 0xe2, 0x44, 0x56, 0x9f, 0xce, 0x4c, 0x1c, 0x63, 0xb7, 0xc7, 0xb2,
        0xb1, 0x80, 0x1d, 0x4a, 0x56, 0xdd, 0xcf, 0x8f, 0x26, 0x79, 0xc4, 0x5e, 0x0f, 0x18, 0xd8,
        0xae, 0xb4, 0x5e, 0x38, 0x69, 0x66, 0x79, 0x0f, 0x3d, 0xe2, 0xcf, 0x9e, 0x76, 0x10, 0x3c,
        0xf1, 0xed, 0xfb, 0x2f, 0x72, 0x9a, 0x43, 0xb4, 0x54, 0x5b, 0xe1, 0x3d, 0xaf, 0x86, 0xf1,
        0x89, 0x91,
    ],
};

/// 2-of-2 detached signature descriptor (`librust_lib_s3nomi_app.so.sig`) authenticating a native
/// shared library by exact byte length and BLAKE3 digest.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DetachedLibrarySigV1 {
    pub schema: String,
    pub size: u64,
    pub blake3: String,
    pub ed25519_sig: String,
    pub ml_dsa_65_sig: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LoaderVerifyError {
    InvalidFd(String),
    EmptyOrIo(String),
    OversizedOrEmptySignature(String),
    MalformedInput(String),
    SizeMismatch { expected: u64, actual: u64 },
    Blake3Mismatch,
    Ed25519Invalid,
    MlDsaInvalid,
}

impl LoaderVerifyError {
    pub const fn as_c_code(&self) -> i32 {
        match self {
            Self::InvalidFd(_) => LOADER_VERIFY_ERR_INVALID_FD,
            Self::EmptyOrIo(_) => LOADER_VERIFY_ERR_EMPTY_OR_IO,
            Self::OversizedOrEmptySignature(_) => LOADER_VERIFY_ERR_OVERSIZED_OR_EMPTY_SIG,
            Self::MalformedInput(_) => LOADER_VERIFY_ERR_MALFORMED_SIG_OR_ROOT,
            Self::SizeMismatch { .. } => LOADER_VERIFY_ERR_SIZE_MISMATCH,
            Self::Blake3Mismatch => LOADER_VERIFY_ERR_BLAKE3_MISMATCH,
            Self::Ed25519Invalid => LOADER_VERIFY_ERR_ED25519_INVALID,
            Self::MlDsaInvalid => LOADER_VERIFY_ERR_ML_DSA_INVALID,
        }
    }
}

impl fmt::Display for LoaderVerifyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidFd(msg)
            | Self::EmptyOrIo(msg)
            | Self::OversizedOrEmptySignature(msg)
            | Self::MalformedInput(msg) => f.write_str(msg),
            Self::SizeMismatch { expected, actual } => write!(
                f,
                "Detached library byte size mismatch (expected {expected}, got {actual})"
            ),
            Self::Blake3Mismatch => write!(f, "Detached library BLAKE3 digest mismatch"),
            Self::Ed25519Invalid => write!(f, "Detached Ed25519 signature verification failed"),
            Self::MlDsaInvalid => write!(f, "Detached ML-DSA-65 signature verification failed"),
        }
    }
}

impl std::error::Error for LoaderVerifyError {}

fn is_strict_lowercase_hex(s: &str) -> bool {
    s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn decode_exact_hex<const N: usize>(raw: &str, field: &str) -> Result<[u8; N], LoaderVerifyError> {
    let trimmed = raw.trim();
    if trimmed.len() != N * 2 || !is_strict_lowercase_hex(trimmed) {
        return Err(LoaderVerifyError::MalformedInput(format!(
            "Field '{field}' must be {} lowercase hex chars",
            N * 2
        )));
    }
    let mut out = [0u8; N];
    hex::decode_to_slice(trimmed, &mut out).map_err(|_| {
        LoaderVerifyError::MalformedInput(format!("Field '{field}' contains invalid hex"))
    })?;
    Ok(out)
}

/// Builds the domain-separated signing preimage for [`DetachedLibrarySigV1`]:
/// `b"s3nomi-detached-lib-sig-v1\0" || size.to_le_bytes() || blake3_32b`.
pub fn detached_library_sig_preimage(size: u64, blake3_digest: &[u8; 32]) -> Vec<u8> {
    let mut preimage = Vec::with_capacity(DETACHED_LIB_SIG_DOMAIN.len() + 8 + 32);
    preimage.extend_from_slice(DETACHED_LIB_SIG_DOMAIN);
    preimage.extend_from_slice(&size.to_le_bytes());
    preimage.extend_from_slice(blake3_digest);
    preimage
}

/// Signs an arbitrary preimage with BOTH `Ed25519` (`32B` raw seed) and `FIPS 204 ML-DSA-65`
/// (`4032B` private key) wrapped in `Zeroizing`.
pub fn sign_2of2_preimage(
    preimage: &[u8],
    ed25519_seed: &Zeroizing<[u8; 32]>,
    ml_dsa_65_sk: &Zeroizing<[u8; ML_DSA_65_PRIVKEY_LEN]>,
) -> Result<([u8; ED25519_SIG_LEN], [u8; ML_DSA_65_SIG_LEN]), LoaderVerifyError> {
    let ed_pair = Ed25519KeyPair::from_seed_unchecked(&ed25519_seed[..]).map_err(|_| {
        LoaderVerifyError::MalformedInput("Invalid Ed25519 signing seed".to_string())
    })?;
    let ed_sig_raw = ed_pair.sign(preimage);
    let mut ed_sig = [0u8; ED25519_SIG_LEN];
    if ed_sig_raw.as_ref().len() != ED25519_SIG_LEN {
        return Err(LoaderVerifyError::MalformedInput(
            "Unexpected Ed25519 signature length".to_string(),
        ));
    }
    ed_sig.copy_from_slice(ed_sig_raw.as_ref());

    let mut sk_copy = Zeroizing::new(**ml_dsa_65_sk);
    let ml_sk = ml_dsa_65::PrivateKey::try_from_bytes(*sk_copy).map_err(|e| {
        LoaderVerifyError::MalformedInput(format!("Invalid ML-DSA-65 private key: {e}"))
    })?;
    sk_copy.fill(0);
    let ml_sig = ml_sk
        .try_sign(preimage, b"")
        .map_err(|e| LoaderVerifyError::MalformedInput(format!("ML-DSA-65 signing failed: {e}")))?;
    Ok((ed_sig, ml_sig))
}

/// Verifies BOTH `Ed25519` and `FIPS 204 ML-DSA-65` signatures over `preimage` against `root`.
/// Fails closed if either public key is invalid or either signature fails verification.
pub fn verify_2of2_preimage(
    preimage: &[u8],
    ed25519_sig: &[u8],
    ml_dsa_65_sig: &[u8],
    root: &ReleaseRootPubkey,
) -> Result<(), LoaderVerifyError> {
    if ed25519_sig.len() != ED25519_SIG_LEN {
        return Err(LoaderVerifyError::MalformedInput(format!(
            "Ed25519 signature must be {ED25519_SIG_LEN} bytes"
        )));
    }
    if ml_dsa_65_sig.len() != ML_DSA_65_SIG_LEN {
        return Err(LoaderVerifyError::MalformedInput(format!(
            "ML-DSA-65 signature must be {ML_DSA_65_SIG_LEN} bytes"
        )));
    }

    let ed_pk = UnparsedPublicKey::new(&ED25519, &root.ed25519_pubkey[..]);
    if ed_pk.verify(preimage, ed25519_sig).is_err() {
        return Err(LoaderVerifyError::Ed25519Invalid);
    }

    let ml_pk = ml_dsa_65::PublicKey::try_from_bytes(root.ml_dsa_65_pubkey).map_err(|e| {
        LoaderVerifyError::MalformedInput(format!("Invalid ML-DSA-65 public key: {e}"))
    })?;
    let ml_sig_arr: &[u8; ML_DSA_65_SIG_LEN] = ml_dsa_65_sig.try_into().map_err(|_| {
        LoaderVerifyError::MalformedInput("Invalid ML-DSA-65 signature length".to_string())
    })?;
    if !ml_pk.verify(preimage, ml_sig_arr, b"") {
        return Err(LoaderVerifyError::MlDsaInvalid);
    }

    Ok(())
}

/// Signs a library digest `(size, blake3_digest)` with BOTH `Ed25519` and `ML-DSA-65`.
pub fn sign_detached_library_digest(
    size: u64,
    blake3_digest: &[u8; 32],
    ed25519_seed: &Zeroizing<[u8; 32]>,
    ml_dsa_65_sk: &Zeroizing<[u8; ML_DSA_65_PRIVKEY_LEN]>,
) -> Result<DetachedLibrarySigV1, LoaderVerifyError> {
    if size == 0 {
        return Err(LoaderVerifyError::EmptyOrIo(
            "Cannot sign an empty shared library".to_string(),
        ));
    }
    let preimage = detached_library_sig_preimage(size, blake3_digest);
    let (ed_sig, ml_sig) = sign_2of2_preimage(&preimage, ed25519_seed, ml_dsa_65_sk)?;
    Ok(DetachedLibrarySigV1 {
        schema: DETACHED_LIB_SIG_SCHEMA_V1.to_string(),
        size,
        blake3: hex::encode(blake3_digest),
        ed25519_sig: hex::encode(ed_sig),
        ml_dsa_65_sig: hex::encode(ml_sig),
    })
}

/// Hashes `lib_bytes` with `BLAKE3` and produces a 2-of-2 [`DetachedLibrarySigV1`].
pub fn sign_detached_library_bytes(
    lib_bytes: &[u8],
    ed25519_seed: &Zeroizing<[u8; 32]>,
    ml_dsa_65_sk: &Zeroizing<[u8; ML_DSA_65_PRIVKEY_LEN]>,
) -> Result<DetachedLibrarySigV1, LoaderVerifyError> {
    let digest = blake3::hash(lib_bytes);
    sign_detached_library_digest(
        lib_bytes.len() as u64,
        digest.as_bytes(),
        ed25519_seed,
        ml_dsa_65_sk,
    )
}

/// Verifies a [`DetachedLibrarySigV1`] JSON payload against `(size, blake3_digest)` and `root`.
pub fn verify_detached_library_digest_with_root(
    size: u64,
    blake3_digest: &[u8; 32],
    sig_json_bytes: &[u8],
    root: &ReleaseRootPubkey,
) -> Result<(), LoaderVerifyError> {
    if size == 0 {
        return Err(LoaderVerifyError::EmptyOrIo(
            "Shared library cannot be empty".to_string(),
        ));
    }
    if sig_json_bytes.is_empty() || sig_json_bytes.len() > MAX_DETACHED_LIB_SIG_BYTES {
        return Err(LoaderVerifyError::OversizedOrEmptySignature(format!(
            "Detached signature file must be 1..={MAX_DETACHED_LIB_SIG_BYTES} bytes"
        )));
    }

    let parsed: DetachedLibrarySigV1 = serde_json::from_slice(sig_json_bytes).map_err(|e| {
        LoaderVerifyError::MalformedInput(format!("Malformed detached signature JSON: {e}"))
    })?;
    if parsed.schema != DETACHED_LIB_SIG_SCHEMA_V1 {
        return Err(LoaderVerifyError::MalformedInput(format!(
            "Unsupported detached signature schema '{}'",
            parsed.schema
        )));
    }

    let declared_blake3 = decode_exact_hex::<32>(&parsed.blake3, "blake3")?;
    let ed_sig = decode_exact_hex::<ED25519_SIG_LEN>(&parsed.ed25519_sig, "ed25519_sig")?;
    let ml_sig = decode_exact_hex::<ML_DSA_65_SIG_LEN>(&parsed.ml_dsa_65_sig, "ml_dsa_65_sig")?;

    if parsed.size != size {
        return Err(LoaderVerifyError::SizeMismatch {
            expected: parsed.size,
            actual: size,
        });
    }
    if verify_slices_are_equal(&declared_blake3, blake3_digest).is_err() {
        return Err(LoaderVerifyError::Blake3Mismatch);
    }

    let preimage = detached_library_sig_preimage(size, blake3_digest);
    verify_2of2_preimage(&preimage, &ed_sig, &ml_sig, root)
}

/// Convenience wrapper verifying an in-memory shared library slice against `sig_json_bytes` and `root`.
pub fn verify_detached_library_bytes_with_root(
    lib_bytes: &[u8],
    sig_json_bytes: &[u8],
    root: &ReleaseRootPubkey,
) -> Result<(), LoaderVerifyError> {
    let digest = blake3::hash(lib_bytes);
    verify_detached_library_digest_with_root(
        lib_bytes.len() as u64,
        digest.as_bytes(),
        sig_json_bytes,
        root,
    )
}

/// Resolves the active loader root public key.
///
/// - Release builds (`#[cfg(not(debug_assertions))]`): ALWAYS uses compiled-in
///   [`RELEASE_ROOT_PUBKEY`] with zero environment overrides.
/// - Debug builds (`#[cfg(debug_assertions)]`): honors `S3NOMI_DEBUG_TEST_ROOT_PUBKEY_JSON`
///   when set and non-empty (failing closed if malformed), otherwise uses [`RELEASE_ROOT_PUBKEY`].
pub fn resolve_loader_root_pubkey() -> Result<ReleaseRootPubkey, LoaderVerifyError> {
    #[cfg(debug_assertions)]
    {
        if let Some(raw_os) = std::env::var_os("S3NOMI_DEBUG_TEST_ROOT_PUBKEY_JSON") {
            if !raw_os.is_empty() {
                let raw_str = raw_os.to_str().ok_or_else(|| {
                    LoaderVerifyError::MalformedInput(
                        "S3NOMI_DEBUG_TEST_ROOT_PUBKEY_JSON is not valid UTF-8".to_string(),
                    )
                })?;
                if !raw_str.trim().is_empty() {
                    #[derive(Deserialize)]
                    #[serde(deny_unknown_fields)]
                    struct DebugRootPubkeyJson {
                        ed25519_pubkey_hex: String,
                        ml_dsa_65_pubkey_hex: String,
                    }
                    let parsed: DebugRootPubkeyJson =
                        serde_json::from_str(raw_str).map_err(|e| {
                            LoaderVerifyError::MalformedInput(format!(
                                "Invalid S3NOMI_DEBUG_TEST_ROOT_PUBKEY_JSON: {e}"
                            ))
                        })?;
                    return ReleaseRootPubkey::from_hex(
                        &parsed.ed25519_pubkey_hex,
                        &parsed.ml_dsa_65_pubkey_hex,
                    );
                }
            }
        }
    }
    Ok(RELEASE_ROOT_PUBKEY)
}

#[cfg(unix)]
#[allow(clippy::unnecessary_cast)]
const fn is_regular_file_stat(st: &libc::stat) -> bool {
    ((st.st_mode as u32) & (libc::S_IFMT as u32)) == (libc::S_IFREG as u32)
}

#[cfg(unix)]
fn fstat_regular_size(fd: i32, is_sig: bool) -> Result<u64, LoaderVerifyError> {
    if fd < 0 {
        return Err(LoaderVerifyError::InvalidFd(
            "Negative file descriptor".to_string(),
        ));
    }
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    loop {
        let rc = unsafe { libc::fstat(fd, &mut st) };
        if rc == 0 {
            break;
        }
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::EINTR) {
            continue;
        }
        return Err(LoaderVerifyError::InvalidFd(format!("fstat failed: {err}")));
    }
    if !is_regular_file_stat(&st) {
        return Err(LoaderVerifyError::InvalidFd(
            "Descriptor does not refer to a regular file".to_string(),
        ));
    }
    if st.st_size <= 0 {
        if is_sig {
            return Err(LoaderVerifyError::OversizedOrEmptySignature(
                "Detached signature file is empty".to_string(),
            ));
        }
        return Err(LoaderVerifyError::EmptyOrIo(
            "Shared library file is empty".to_string(),
        ));
    }
    u64::try_from(st.st_size)
        .map_err(|_| LoaderVerifyError::EmptyOrIo("File size overflow".to_string()))
}

#[cfg(unix)]
fn pread_exact_slice(fd: i32, buf: &mut [u8], offset: u64) -> Result<usize, LoaderVerifyError> {
    let Ok(off) = libc::off_t::try_from(offset) else {
        return Err(LoaderVerifyError::EmptyOrIo("Offset overflow".to_string()));
    };
    loop {
        let n = unsafe { libc::pread(fd, buf.as_mut_ptr().cast(), buf.len(), off) };
        if n >= 0 {
            return Ok(n as usize);
        }
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::EINTR) {
            continue;
        }
        return Err(LoaderVerifyError::EmptyOrIo(format!("pread failed: {err}")));
    }
}

fn verify_detached_lib_readers_with_root<FLib, FSig>(
    expected_lib_size: u64,
    expected_sig_size: u64,
    mut read_lib_at: FLib,
    mut read_sig_at: FSig,
    root: &ReleaseRootPubkey,
) -> Result<(), LoaderVerifyError>
where
    FLib: FnMut(u64, &mut [u8]) -> Result<usize, LoaderVerifyError>,
    FSig: FnMut(u64, &mut [u8]) -> Result<usize, LoaderVerifyError>,
{
    if expected_sig_size == 0 {
        return Err(LoaderVerifyError::OversizedOrEmptySignature(
            "Detached signature file is empty".to_string(),
        ));
    }
    if expected_sig_size > MAX_DETACHED_LIB_SIG_BYTES as u64 {
        return Err(LoaderVerifyError::OversizedOrEmptySignature(format!(
            "Detached signature exceeds {MAX_DETACHED_LIB_SIG_BYTES} bytes"
        )));
    }
    if expected_lib_size == 0 {
        return Err(LoaderVerifyError::EmptyOrIo(
            "Shared library file is empty".to_string(),
        ));
    }

    let mut sig_buf = Vec::new();
    let max_sig_read = MAX_DETACHED_LIB_SIG_BYTES + 1;
    sig_buf
        .try_reserve_exact(max_sig_read)
        .map_err(|_| LoaderVerifyError::EmptyOrIo("Signature buffer OOM".to_string()))?;
    let mut chunk = [0u8; 4096];
    let mut sig_offset = 0u64;
    while sig_buf.len() < max_sig_read {
        let want = chunk.len().min(max_sig_read - sig_buf.len());
        let n = read_sig_at(sig_offset, &mut chunk[..want])?;
        if n == 0 {
            break;
        }
        sig_buf.extend_from_slice(&chunk[..n]);
        sig_offset = sig_offset.saturating_add(n as u64);
        if sig_offset > MAX_DETACHED_LIB_SIG_BYTES as u64 {
            return Err(LoaderVerifyError::OversizedOrEmptySignature(format!(
                "Detached signature exceeds {MAX_DETACHED_LIB_SIG_BYTES} bytes"
            )));
        }
    }
    if sig_buf.len() as u64 != expected_sig_size {
        return Err(LoaderVerifyError::OversizedOrEmptySignature(
            "Detached signature changed size during verification".to_string(),
        ));
    }

    let mut hasher = blake3::Hasher::new();
    let mut lib_buf = vec![0u8; 64 * 1024];
    let mut lib_offset = 0u64;
    loop {
        let n = read_lib_at(lib_offset, &mut lib_buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&lib_buf[..n]);
        lib_offset = lib_offset
            .checked_add(n as u64)
            .ok_or_else(|| LoaderVerifyError::EmptyOrIo("Library size overflow".to_string()))?;
        if lib_offset > expected_lib_size {
            return Err(LoaderVerifyError::EmptyOrIo(
                "Shared library grew concurrently during verification".to_string(),
            ));
        }
    }
    if lib_offset == 0 || lib_offset != expected_lib_size {
        return Err(LoaderVerifyError::EmptyOrIo(
            "Shared library truncated or changed size during verification".to_string(),
        ));
    }

    let digest = hasher.finalize();
    verify_detached_library_digest_with_root(lib_offset, digest.as_bytes(), &sig_buf, root)
}

#[cfg(unix)]
fn verify_detached_lib_fd_unix(lib_fd: i32, sig_fd: i32) -> Result<(), LoaderVerifyError> {
    if lib_fd < 0 || sig_fd < 0 || lib_fd == sig_fd {
        return Err(LoaderVerifyError::InvalidFd(
            "Invalid or aliased file descriptors".to_string(),
        ));
    }
    let root = resolve_loader_root_pubkey()?;
    let expected_lib_size = fstat_regular_size(lib_fd, false)?;
    let expected_sig_size = fstat_regular_size(sig_fd, true)?;
    verify_detached_lib_readers_with_root(
        expected_lib_size,
        expected_sig_size,
        |offset, buf| pread_exact_slice(lib_fd, buf, offset),
        |offset, buf| pread_exact_slice(sig_fd, buf, offset),
        &root,
    )
}

#[cfg(windows)]
mod win32_handle_verify {
    use super::*;
    use std::ffi::c_void;

    const INVALID_HANDLE_VALUE: isize = -1;
    const FILE_TYPE_DISK: u32 = 1;
    const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x0000_0010;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;
    const FILE_BEGIN: u32 = 0;
    const FILE_CURRENT: u32 = 1;
    const ERROR_HANDLE_EOF: i32 = 38;

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct Filetime {
        dw_low_date_time: u32,
        dw_high_date_time: u32,
    }

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct ByHandleFileInformation {
        dw_file_attributes: u32,
        ft_creation_time: Filetime,
        ft_last_access_time: Filetime,
        ft_last_write_time: Filetime,
        dw_volume_serial_number: u32,
        n_file_size_high: u32,
        n_file_size_low: u32,
        n_number_of_links: u32,
        n_file_index_high: u32,
        n_file_index_low: u32,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct OverlappedOffset {
        offset: u32,
        offset_high: u32,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    union OverlappedPos {
        pos: OverlappedOffset,
        pointer: *mut c_void,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct Overlapped {
        internal: usize,
        internal_high: usize,
        anonymous: OverlappedPos,
        h_event: *mut c_void,
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn GetFileType(h_file: *mut c_void) -> u32;
        fn GetFileInformationByHandle(
            h_file: *mut c_void,
            lp_file_information: *mut ByHandleFileInformation,
        ) -> i32;
        fn SetFilePointerEx(
            h_file: *mut c_void,
            li_distance_to_move: i64,
            lp_new_file_pointer: *mut i64,
            dw_move_method: u32,
        ) -> i32;
        fn ReadFile(
            h_file: *mut c_void,
            lp_buffer: *mut u8,
            n_number_of_bytes_to_read: u32,
            lp_number_of_bytes_read: *mut u32,
            lp_overlapped: *mut Overlapped,
        ) -> i32;
    }

    struct RestoreFilePointerGuard {
        handle: *mut c_void,
        saved_pos: Option<i64>,
    }

    impl RestoreFilePointerGuard {
        fn capture(handle: *mut c_void) -> Self {
            let mut pos: i64 = 0;
            let ok = unsafe { SetFilePointerEx(handle, 0, &mut pos, FILE_CURRENT) };
            Self {
                handle,
                saved_pos: (ok != 0).then_some(pos),
            }
        }
    }

    impl Drop for RestoreFilePointerGuard {
        fn drop(&mut self) {
            if let Some(pos) = self.saved_pos {
                unsafe {
                    let _ = SetFilePointerEx(self.handle, pos, std::ptr::null_mut(), FILE_BEGIN);
                }
            }
        }
    }

    fn validate_raw_handle(raw: isize) -> Result<*mut c_void, LoaderVerifyError> {
        if raw == 0 || raw == INVALID_HANDLE_VALUE {
            return Err(LoaderVerifyError::InvalidFd(
                "Null or INVALID_HANDLE_VALUE Windows handle".to_string(),
            ));
        }
        Ok(raw as *mut c_void)
    }

    fn query_disk_handle_info(
        handle: *mut c_void,
        is_sig: bool,
    ) -> Result<(u64, (u32, u32, u32)), LoaderVerifyError> {
        if unsafe { GetFileType(handle) } != FILE_TYPE_DISK {
            return Err(LoaderVerifyError::InvalidFd(
                "Windows handle does not refer to an on-disk regular file".to_string(),
            ));
        }
        let mut info = ByHandleFileInformation::default();
        if unsafe { GetFileInformationByHandle(handle, &mut info) } == 0 {
            let err = std::io::Error::last_os_error();
            return Err(LoaderVerifyError::InvalidFd(format!(
                "GetFileInformationByHandle failed: {err}"
            )));
        }
        if (info.dw_file_attributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT))
            != 0
        {
            return Err(LoaderVerifyError::InvalidFd(
                "Windows handle refers to a directory or reparse point".to_string(),
            ));
        }
        let size = ((info.n_file_size_high as u64) << 32) | (info.n_file_size_low as u64);
        if size == 0 {
            if is_sig {
                return Err(LoaderVerifyError::OversizedOrEmptySignature(
                    "Detached signature file is empty".to_string(),
                ));
            }
            return Err(LoaderVerifyError::EmptyOrIo(
                "Shared library file is empty".to_string(),
            ));
        }
        Ok((
            size,
            (
                info.dw_volume_serial_number,
                info.n_file_index_high,
                info.n_file_index_low,
            ),
        ))
    }

    fn read_at_offset(
        handle: *mut c_void,
        buf: &mut [u8],
        offset: u64,
    ) -> Result<usize, LoaderVerifyError> {
        let to_read = u32::try_from(buf.len()).unwrap_or(u32::MAX);
        let mut overlapped = Overlapped {
            internal: 0,
            internal_high: 0,
            anonymous: OverlappedPos {
                pos: OverlappedOffset {
                    offset: offset as u32,
                    offset_high: (offset >> 32) as u32,
                },
            },
            h_event: std::ptr::null_mut(),
        };
        let mut bytes_read: u32 = 0;
        let ok = unsafe {
            ReadFile(
                handle,
                buf.as_mut_ptr(),
                to_read,
                &mut bytes_read,
                &mut overlapped,
            )
        };
        if ok != 0 {
            return Ok(bytes_read as usize);
        }
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() == Some(ERROR_HANDLE_EOF) {
            return Ok(bytes_read as usize);
        }
        Err(LoaderVerifyError::EmptyOrIo(format!(
            "ReadFile failed: {err}"
        )))
    }

    pub(super) fn verify_detached_lib_handle_win32(
        lib_handle: isize,
        sig_handle: isize,
    ) -> Result<(), LoaderVerifyError> {
        if lib_handle == sig_handle {
            return Err(LoaderVerifyError::InvalidFd(
                "Aliased library and signature handles".to_string(),
            ));
        }
        let lib_h = validate_raw_handle(lib_handle)?;
        let sig_h = validate_raw_handle(sig_handle)?;
        let root = resolve_loader_root_pubkey()?;

        let (expected_lib_size, lib_id) = query_disk_handle_info(lib_h, false)?;
        let (expected_sig_size, sig_id) = query_disk_handle_info(sig_h, true)?;
        if lib_id == sig_id {
            return Err(LoaderVerifyError::InvalidFd(
                "Aliased library and signature file handles".to_string(),
            ));
        }

        let _lib_ptr_guard = RestoreFilePointerGuard::capture(lib_h);
        let _sig_ptr_guard = RestoreFilePointerGuard::capture(sig_h);
        verify_detached_lib_readers_with_root(
            expected_lib_size,
            expected_sig_size,
            |offset, buf| read_at_offset(lib_h, buf, offset),
            |offset, buf| read_at_offset(sig_h, buf, offset),
            &root,
        )
    }
}

/// C-ABI detached signature verifier for an already-opened shared library Win32 `HANDLE`
/// (`lib_handle`) and signature JSON `HANDLE` (`sig_handle`), validating `FILE_TYPE_DISK`,
/// rejecting directories/reparse points and aliased handles, reading via explicit `OVERLAPPED`
/// 64-bit offsets while restoring caller file pointers, and verifying `2-of-2` `Ed25519 + ML-DSA-65`
/// signatures against [`resolve_loader_root_pubkey`]. Never unwinds across the FFI boundary (`42.1.4`).
#[cfg(windows)]
#[no_mangle]
pub extern "C" fn s3nomi_verify_detached_lib_handle(lib_handle: isize, sig_handle: isize) -> i32 {
    let outcome = std::panic::catch_unwind(|| {
        match win32_handle_verify::verify_detached_lib_handle_win32(lib_handle, sig_handle) {
            Ok(()) => LOADER_VERIFY_OK,
            Err(e) => e.as_c_code(),
        }
    });
    outcome.unwrap_or(LOADER_VERIFY_ERR_INTERNAL)
}

/// C-ABI detached signature verifier for an already-opened shared library FD (`lib_fd`) and
/// signature JSON FD (`sig_fd`), using `pread` on Unix so file offsets are never mutated.
///
/// Returns `0` (`LOADER_VERIFY_OK`) iff BOTH `Ed25519` and `FIPS 204 ML-DSA-65` signatures verify
/// over the exact byte length and BLAKE3 digest of `lib_fd`; returns a negative error code on any
/// error or signature mismatch. Never unwinds across the FFI boundary.
#[no_mangle]
pub extern "C" fn s3nomi_verify_detached_lib_fd(lib_fd: i32, sig_fd: i32) -> i32 {
    let outcome = std::panic::catch_unwind(|| {
        #[cfg(unix)]
        {
            match verify_detached_lib_fd_unix(lib_fd, sig_fd) {
                Ok(()) => LOADER_VERIFY_OK,
                Err(e) => e.as_c_code(),
            }
        }
        #[cfg(not(unix))]
        {
            let _ = (lib_fd, sig_fd);
            LOADER_VERIFY_ERR_INVALID_FD
        }
    });
    outcome.unwrap_or(LOADER_VERIFY_ERR_INTERNAL)
}

#[cfg(test)]
mod tests {
    use super::*;
    use aws_lc_rs::signature::KeyPair;
    use fips204::traits::KeyGen;

    fn make_test_keypair() -> (
        ReleaseRootPubkey,
        Zeroizing<[u8; 32]>,
        Zeroizing<[u8; ML_DSA_65_PRIVKEY_LEN]>,
    ) {
        let mut ed_seed = Zeroizing::new([0u8; 32]);
        aws_lc_rs::rand::fill(&mut ed_seed[..]).expect("ed25519 seed csprng");
        let ed_pair = Ed25519KeyPair::from_seed_unchecked(&ed_seed[..]).expect("ed25519 keypair");
        let mut ed_pk = [0u8; ED25519_PUBKEY_LEN];
        ed_pk.copy_from_slice(ed_pair.public_key().as_ref());

        let (ml_pk_obj, ml_sk_obj) = ml_dsa_65::KG::try_keygen().expect("ml-dsa-65 keygen");
        let ml_pk = ml_pk_obj.into_bytes();
        let ml_sk = Zeroizing::new(ml_sk_obj.into_bytes());
        let root = ReleaseRootPubkey {
            ed25519_pubkey: ed_pk,
            ml_dsa_65_pubkey: ml_pk,
        };
        (root, ed_seed, ml_sk)
    }

    #[test]
    fn test_compiled_release_root_pubkey_is_valid_across_all_parsers() {
        assert_ne!(RELEASE_ROOT_PUBKEY.ed25519_pubkey, [0u8; 32]);
        assert_ne!(RELEASE_ROOT_PUBKEY.ml_dsa_65_pubkey, [0u8; 1952]);
        RELEASE_ROOT_PUBKEY
            .validate()
            .expect("compiled RELEASE_ROOT_PUBKEY must parse under aws-lc-rs and fips204");

        let ant_pk = ant_protocol::pqc::api::MlDsaPublicKey::from_bytes(
            ant_protocol::pqc::api::MlDsaVariant::MlDsa65,
            &RELEASE_ROOT_PUBKEY.ml_dsa_65_pubkey,
        )
        .expect("ant_protocol MlDsaPublicKey parse");
        assert_eq!(
            ant_protocol::pointer::pointer_address(&ant_pk),
            RELEASE_ROOT_PUBKEY.autonomi_pointer_address_bytes()
        );
    }

    #[test]
    fn test_detached_library_sig_roundtrip_and_tamper_rejection() {
        let (root, ed_seed, ml_sk) = make_test_keypair();
        let lib_bytes = b"ELF-fake-shared-library-bytes-39.2";
        let sig = sign_detached_library_bytes(lib_bytes, &ed_seed, &ml_sk).expect("sign");
        let sig_json = serde_json::to_vec(&sig).expect("serialize");

        verify_detached_library_bytes_with_root(lib_bytes, &sig_json, &root)
            .expect("valid 2-of-2 signature must pass");

        // Wrong root fails closed.
        assert_eq!(
            verify_detached_library_bytes_with_root(lib_bytes, &sig_json, &RELEASE_ROOT_PUBKEY)
                .unwrap_err()
                .as_c_code(),
            LOADER_VERIFY_ERR_ED25519_INVALID
        );

        // Tampered library byte fails BLAKE3 or size.
        let mut tampered_lib = lib_bytes.to_vec();
        tampered_lib[0] ^= 0xFF;
        assert_eq!(
            verify_detached_library_bytes_with_root(&tampered_lib, &sig_json, &root)
                .unwrap_err()
                .as_c_code(),
            LOADER_VERIFY_ERR_BLAKE3_MISMATCH
        );

        // Truncated library fails size check.
        assert_eq!(
            verify_detached_library_bytes_with_root(&lib_bytes[..10], &sig_json, &root)
                .unwrap_err()
                .as_c_code(),
            LOADER_VERIFY_ERR_SIZE_MISMATCH
        );

        // Tampered Ed25519 signature fails even when ML-DSA-65 is valid.
        let mut bad_ed = sig.clone();
        bad_ed.ed25519_sig = "00".repeat(ED25519_SIG_LEN);
        assert_eq!(
            verify_detached_library_bytes_with_root(
                lib_bytes,
                &serde_json::to_vec(&bad_ed).expect("json"),
                &root
            )
            .unwrap_err()
            .as_c_code(),
            LOADER_VERIFY_ERR_ED25519_INVALID
        );

        // Tampered ML-DSA-65 signature fails even when Ed25519 is valid.
        let mut bad_ml = sig;
        bad_ml.ml_dsa_65_sig = "00".repeat(ML_DSA_65_SIG_LEN);
        assert_eq!(
            verify_detached_library_bytes_with_root(
                lib_bytes,
                &serde_json::to_vec(&bad_ml).expect("json"),
                &root
            )
            .unwrap_err()
            .as_c_code(),
            LOADER_VERIFY_ERR_ML_DSA_INVALID
        );
    }

    #[cfg(unix)]
    #[test]
    fn test_s3nomi_verify_detached_lib_fd_pread_preserves_offsets_and_rejects_bad_inputs() {
        use std::io::{Seek, SeekFrom, Write};
        use std::os::fd::AsRawFd;

        static ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
        let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());

        let (root, ed_seed, ml_sk) = make_test_keypair();
        let debug_root_json = serde_json::json!({
            "ed25519_pubkey_hex": root.ed25519_pubkey_hex(),
            "ml_dsa_65_pubkey_hex": root.ml_dsa_65_pubkey_hex(),
        })
        .to_string();
        std::env::set_var("S3NOMI_DEBUG_TEST_ROOT_PUBKEY_JSON", &debug_root_json);

        let dir = std::env::temp_dir().join(format!("s3nomi_lv_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("mkdir");

        let lib_path = dir.join("libtest.so");
        let sig_path = dir.join("libtest.so.sig");
        let lib_bytes = b"synthetic-shared-object-payload-0123456789abcdef";
        std::fs::write(&lib_path, lib_bytes).expect("write lib");
        let sig = sign_detached_library_bytes(lib_bytes, &ed_seed, &ml_sk).expect("sign");
        std::fs::write(&sig_path, serde_json::to_vec(&sig).expect("json")).expect("write sig");

        let mut lib_file = std::fs::File::open(&lib_path).expect("open lib");
        let mut sig_file = std::fs::File::open(&sig_path).expect("open sig");
        lib_file.seek(SeekFrom::Start(7)).expect("seek lib");
        sig_file.seek(SeekFrom::Start(5)).expect("seek sig");

        assert_eq!(
            s3nomi_verify_detached_lib_fd(lib_file.as_raw_fd(), sig_file.as_raw_fd()),
            LOADER_VERIFY_OK
        );
        // `pread` must leave caller FD offsets untouched.
        assert_eq!(lib_file.stream_position().expect("pos"), 7);
        assert_eq!(sig_file.stream_position().expect("pos"), 5);

        // Invalid FDs fail closed.
        assert_eq!(
            s3nomi_verify_detached_lib_fd(-1, sig_file.as_raw_fd()),
            LOADER_VERIFY_ERR_INVALID_FD
        );
        assert_eq!(
            s3nomi_verify_detached_lib_fd(lib_file.as_raw_fd(), lib_file.as_raw_fd()),
            LOADER_VERIFY_ERR_INVALID_FD
        );

        // Oversized sig (> 32 KiB) fails with LOADER_VERIFY_ERR_OVERSIZED_OR_EMPTY_SIG.
        let big_sig_path = dir.join("big.sig");
        let mut big_f = std::fs::File::create(&big_sig_path).expect("create big sig");
        big_f
            .write_all(&vec![b' '; MAX_DETACHED_LIB_SIG_BYTES + 1])
            .expect("write big");
        let big_read = std::fs::File::open(&big_sig_path).expect("open big");
        assert_eq!(
            s3nomi_verify_detached_lib_fd(lib_file.as_raw_fd(), big_read.as_raw_fd()),
            LOADER_VERIFY_ERR_OVERSIZED_OR_EMPTY_SIG
        );

        // Empty lib fails with LOADER_VERIFY_ERR_EMPTY_OR_IO.
        let empty_lib_path = dir.join("empty.so");
        std::fs::write(&empty_lib_path, b"").expect("write empty");
        let empty_f = std::fs::File::open(&empty_lib_path).expect("open empty");
        assert_eq!(
            s3nomi_verify_detached_lib_fd(empty_f.as_raw_fd(), sig_file.as_raw_fd()),
            LOADER_VERIFY_ERR_EMPTY_OR_IO
        );

        // Unknown JSON fields in `.so.sig` fail closed (`deny_unknown_fields`).
        let mut sig_val = serde_json::to_value(&sig).expect("to_value");
        sig_val
            .as_object_mut()
            .expect("obj")
            .insert("unauthenticated_extra".to_string(), serde_json::json!(true));
        let extra_sig_bytes = serde_json::to_vec(&sig_val).expect("vec");
        assert!(matches!(
            verify_detached_library_bytes_with_root(lib_bytes, &extra_sig_bytes, &root),
            Err(LoaderVerifyError::MalformedInput(_))
        ));

        std::env::remove_var("S3NOMI_DEBUG_TEST_ROOT_PUBKEY_JSON");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn detached_lib_readers_helper_streams_chunks_and_enforces_size_invariants() {
        let (root, ed_seed, ml_sk) = make_test_keypair();
        let lib_bytes = vec![0x5Au8; 100 * 1024 + 137];
        let sig = sign_detached_library_bytes(&lib_bytes, &ed_seed, &ml_sk).expect("sign");
        let sig_bytes = serde_json::to_vec(&sig).expect("json");

        let read_slice = |data: &[u8], offset: u64, dst: &mut [u8]| -> usize {
            let start = usize::try_from(offset).unwrap_or(data.len());
            if start >= data.len() {
                return 0;
            }
            // Deliberately clamp to short chunks (701 bytes) to exercise streaming re-assembly.
            let n = dst.len().min(701).min(data.len() - start);
            dst[..n].copy_from_slice(&data[start..start + n]);
            n
        };

        verify_detached_lib_readers_with_root(
            lib_bytes.len() as u64,
            sig_bytes.len() as u64,
            |off, dst| Ok(read_slice(&lib_bytes, off, dst)),
            |off, dst| Ok(read_slice(&sig_bytes, off, dst)),
            &root,
        )
        .expect("chunked reader verification succeeds");

        let truncated_err = verify_detached_lib_readers_with_root(
            (lib_bytes.len() + 10) as u64,
            sig_bytes.len() as u64,
            |off, dst| Ok(read_slice(&lib_bytes, off, dst)),
            |off, dst| Ok(read_slice(&sig_bytes, off, dst)),
            &root,
        )
        .expect_err("truncated stream must fail closed");
        assert_eq!(truncated_err.as_c_code(), LOADER_VERIFY_ERR_EMPTY_OR_IO);

        let grown_err = verify_detached_lib_readers_with_root(
            (lib_bytes.len() - 1) as u64,
            sig_bytes.len() as u64,
            |off, dst| Ok(read_slice(&lib_bytes, off, dst)),
            |off, dst| Ok(read_slice(&sig_bytes, off, dst)),
            &root,
        )
        .expect_err("grown stream must fail closed");
        assert_eq!(grown_err.as_c_code(), LOADER_VERIFY_ERR_EMPTY_OR_IO);
    }

    #[cfg(windows)]
    #[test]
    fn windows_verify_detached_lib_handle_preserves_offsets_and_rejects_bad_inputs() {
        use std::io::{Seek, SeekFrom, Write};
        use std::os::windows::io::AsRawHandle;

        static ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
        let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());

        let (root, ed_seed, ml_sk) = make_test_keypair();
        let debug_root_json = serde_json::json!({
            "ed25519_pubkey_hex": root.ed25519_pubkey_hex(),
            "ml_dsa_65_pubkey_hex": root.ml_dsa_65_pubkey_hex(),
        })
        .to_string();
        std::env::set_var("S3NOMI_DEBUG_TEST_ROOT_PUBKEY_JSON", &debug_root_json);

        let dir = std::env::temp_dir().join(format!("s3nomi_lv_win_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("mkdir");

        let lib_path = dir.join("rust_lib_s3nomi_app.dll");
        let sig_path = dir.join("rust_lib_s3nomi_app.dll.sig");
        let lib_bytes = b"PE-synthetic-dll-payload-0123456789abcdef";
        std::fs::write(&lib_path, lib_bytes).expect("write dll");
        let sig = sign_detached_library_bytes(lib_bytes, &ed_seed, &ml_sk).expect("sign");
        std::fs::write(&sig_path, serde_json::to_vec(&sig).expect("json")).expect("write sig");

        let mut lib_file = std::fs::File::open(&lib_path).expect("open dll");
        let mut sig_file = std::fs::File::open(&sig_path).expect("open sig");
        lib_file.seek(SeekFrom::Start(7)).expect("seek lib");
        sig_file.seek(SeekFrom::Start(5)).expect("seek sig");

        let lib_h = lib_file.as_raw_handle() as isize;
        let sig_h = sig_file.as_raw_handle() as isize;
        assert_eq!(
            s3nomi_verify_detached_lib_handle(lib_h, sig_h),
            LOADER_VERIFY_OK
        );
        assert_eq!(lib_file.stream_position().expect("pos"), 7);
        assert_eq!(sig_file.stream_position().expect("pos"), 5);

        assert_eq!(
            s3nomi_verify_detached_lib_handle(-1, sig_h),
            LOADER_VERIFY_ERR_INVALID_FD
        );
        assert_eq!(
            s3nomi_verify_detached_lib_handle(0, sig_h),
            LOADER_VERIFY_ERR_INVALID_FD
        );
        assert_eq!(
            s3nomi_verify_detached_lib_handle(lib_h, lib_h),
            LOADER_VERIFY_ERR_INVALID_FD
        );

        let dup_lib_file = std::fs::File::open(&lib_path).expect("open dup dll");
        assert_eq!(
            s3nomi_verify_detached_lib_handle(lib_h, dup_lib_file.as_raw_handle() as isize),
            LOADER_VERIFY_ERR_INVALID_FD
        );

        let big_sig_path = dir.join("big.dll.sig");
        let mut big_f = std::fs::File::create(&big_sig_path).expect("create big sig");
        big_f
            .write_all(&vec![b' '; MAX_DETACHED_LIB_SIG_BYTES + 1])
            .expect("write big");
        let big_read = std::fs::File::open(&big_sig_path).expect("open big");
        assert_eq!(
            s3nomi_verify_detached_lib_handle(lib_h, big_read.as_raw_handle() as isize),
            LOADER_VERIFY_ERR_OVERSIZED_OR_EMPTY_SIG
        );

        let empty_lib_path = dir.join("empty.dll");
        std::fs::write(&empty_lib_path, b"").expect("write empty");
        let empty_f = std::fs::File::open(&empty_lib_path).expect("open empty");
        assert_eq!(
            s3nomi_verify_detached_lib_handle(empty_f.as_raw_handle() as isize, sig_h),
            LOADER_VERIFY_ERR_EMPTY_OR_IO
        );

        std::env::remove_var("S3NOMI_DEBUG_TEST_ROOT_PUBKEY_JSON");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
