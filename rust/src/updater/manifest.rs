//! Signed release manifest schema, canonical deterministic preimage encoding, and
//! offline 2-of-2 (`Ed25519 + FIPS 204 ML-DSA-65`) signing helpers (`39.2`).

use crate::errors::S3nomiError;
use crate::fs_security::validate_windows_normal_component;
use crate::updater::extract::normalize_archive_relative_path;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use zeroize::Zeroizing;

pub use s3nomi_loader_verify::{
    sign_2of2_preimage, verify_2of2_preimage, ReleaseRootPubkey, CODEBERG_RELEASES_MIRROR_URL,
    DEFAULT_RELEASE_MANIFEST_URL, ED25519_PUBKEY_LEN, ED25519_SIG_LEN, ML_DSA_65_PRIVKEY_LEN,
    ML_DSA_65_PUBKEY_LEN, ML_DSA_65_SIG_LEN, RELEASE_ROOT_PUBKEY,
};

/// Compiled-in release monotonic sequence number baked into this build (`39.2`).
pub const COMPILED_MONOTONIC_SEQ: u64 = 3;

/// Compiled-in application semantic version baked into this build (`39.2`).
pub const COMPILED_APP_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Required schema discriminator for `release-manifest.v1.json`.
pub const RELEASE_MANIFEST_SCHEMA_V1: &str = "s3nomi-release-v1";

/// Domain separator prefixing deterministic [`UnsignedReleaseManifestV1`] JSON bytes before
/// signing with both `Ed25519` and `ML-DSA-65`.
pub const RELEASE_MANIFEST_SIGNING_DOMAIN: &[u8] = b"s3nomi-release-manifest-v1\0";

/// Maximum bounded size (`64 KiB`) accepted for `release-manifest.v1.json` (`< 8 KiB` typical).
pub const MAX_RELEASE_MANIFEST_JSON_BYTES: usize = 65_536;

/// Anti-freeze staleness threshold (`90` days).
pub const RELEASE_MANIFEST_STALE_WINDOW_SECS: u64 = 90 * 86_400;

/// User-facing anti-freeze warning emitted when a signed manifest is expired or older than `90` days.
pub const RELEASE_MANIFEST_STALE_WARNING: &str =
    "Update manifest stale (>90 days) — check Codeberg / Autonomi out-of-band mirrors (https://codeberg.org/s3nomi/s3nomi_app/releases)";

pub const TARGET_LINUX_X86_64: &str = "linux-x86_64";
pub const TARGET_MACOS_UNIVERSAL: &str = "macos-universal";
pub const TARGET_WINDOWS_X86_64: &str = "windows-x86_64";
pub const TARGET_ANDROID_UNIVERSAL: &str = "android-universal";
pub const TARGET_ANDROID_ARM64: &str = "android-arm64";
pub const TARGET_ANDROID_ARMV7: &str = "android-armv7";
pub const TARGET_ANDROID_X86_64: &str = "android-x86_64";
pub const TARGET_CLI_LINUX_X86_64: &str = "s3nomi-cli-linux-x86_64";
pub const TARGET_CLI_MACOS_UNIVERSAL: &str = "s3nomi-cli-macos-universal";
pub const TARGET_CLI_WINDOWS_X86_64: &str = "s3nomi-cli-windows-x86_64";
pub const TARGET_WEB_VAULT_WASM: &str = "web-vault-wasm";

/// Evaluates `option_env!("S3NOMI_STORE_BUILD")`, returning `false` for `None` and trimmed ASCII
/// case-insensitive `"" | "0" | "false" | "no" | "off"`, and `true` for any other non-empty value.
pub(crate) fn is_store_build_env_value(raw: Option<&str>) -> bool {
    let Some(val) = raw else {
        return false;
    };
    let trimmed = val.trim();
    if trimmed.is_empty() || trimmed == "0" {
        return false;
    }
    !(trimmed.eq_ignore_ascii_case("false")
        || trimmed.eq_ignore_ascii_case("no")
        || trimmed.eq_ignore_ascii_case("off"))
}

/// Returns the canonical release manifest target key for the current host OS/architecture.
pub fn current_platform_target_key() -> &'static str {
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    {
        TARGET_LINUX_X86_64
    }
    #[cfg(all(target_os = "linux", target_arch = "aarch64"))]
    {
        "linux-aarch64"
    }
    #[cfg(all(target_os = "linux", target_arch = "arm"))]
    {
        "linux-arm"
    }
    #[cfg(all(target_os = "linux", target_arch = "riscv64"))]
    {
        "linux-riscv64"
    }
    #[cfg(all(
        target_os = "linux",
        not(any(
            target_arch = "x86_64",
            target_arch = "aarch64",
            target_arch = "arm",
            target_arch = "riscv64"
        ))
    ))]
    {
        "linux-other"
    }
    #[cfg(target_os = "macos")]
    {
        TARGET_MACOS_UNIVERSAL
    }
    #[cfg(all(target_os = "windows", target_arch = "x86_64"))]
    {
        TARGET_WINDOWS_X86_64
    }
    #[cfg(all(target_os = "windows", target_arch = "aarch64"))]
    {
        "windows-aarch64"
    }
    #[cfg(all(target_os = "windows", target_arch = "x86"))]
    {
        "windows-x86"
    }
    #[cfg(all(
        target_os = "windows",
        not(any(target_arch = "x86_64", target_arch = "aarch64", target_arch = "x86"))
    ))]
    {
        "windows-other"
    }
    #[cfg(all(target_os = "android", target_arch = "aarch64"))]
    {
        TARGET_ANDROID_ARM64
    }
    #[cfg(all(target_os = "android", target_arch = "x86_64"))]
    {
        TARGET_ANDROID_X86_64
    }
    #[cfg(all(target_os = "android", target_arch = "arm"))]
    {
        TARGET_ANDROID_ARMV7
    }
    #[cfg(all(target_os = "android", target_arch = "x86"))]
    {
        "android-x86"
    }
    #[cfg(all(
        target_os = "android",
        not(any(
            target_arch = "aarch64",
            target_arch = "x86_64",
            target_arch = "arm",
            target_arch = "x86"
        ))
    ))]
    {
        "android-other"
    }
    #[cfg(all(target_os = "ios", target_arch = "aarch64"))]
    {
        "ios-arm64"
    }
    #[cfg(all(target_os = "ios", target_arch = "x86_64"))]
    {
        "ios-x86_64"
    }
    #[cfg(all(
        target_os = "ios",
        not(any(target_arch = "aarch64", target_arch = "x86_64"))
    ))]
    {
        "ios-other"
    }
    #[cfg(not(any(
        target_os = "linux",
        target_os = "macos",
        target_os = "windows",
        target_os = "android",
        target_os = "ios"
    )))]
    {
        "unknown-target"
    }
}

/// Platform release archive digest entry inside `ReleaseManifestV1::targets`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReleaseTargetEntry {
    pub filename: String,
    pub sha256: String,
    pub blake3: String,
    pub size: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inner_binary_rel_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inner_binary_blake3: Option<String>,
}

/// Returns the canonical Android APK target key for the active host CPU architecture.
pub fn current_android_apk_target_key() -> &'static str {
    let host_key = current_platform_target_key();
    if host_key.starts_with("android-") {
        host_key
    } else if cfg!(target_arch = "aarch64") {
        TARGET_ANDROID_ARM64
    } else if cfg!(target_arch = "x86_64") {
        TARGET_ANDROID_X86_64
    } else if cfg!(target_arch = "arm") {
        TARGET_ANDROID_ARMV7
    } else if cfg!(target_arch = "x86") {
        "android-x86"
    } else {
        TARGET_ANDROID_UNIVERSAL
    }
}

/// Resolves `target_key` in `targets`, returning an exact match first; otherwise, when
/// `target_key` starts with `"android-"`, checks `"android-universal"` and then `"android-arm64"`
/// and returns that fallback `(resolved_key, entry)` strictly when `entry.filename` ends
/// (case-insensitively) with `"-android-universal.apk"`.
pub fn resolve_manifest_target_for_key<'a>(
    targets: &'a BTreeMap<String, ReleaseTargetEntry>,
    target_key: &str,
) -> Option<(String, &'a ReleaseTargetEntry)> {
    if let Some((k, entry)) = targets.get_key_value(target_key) {
        return Some((k.clone(), entry));
    }
    if target_key.starts_with("android-") {
        for fallback_key in [TARGET_ANDROID_UNIVERSAL, TARGET_ANDROID_ARM64] {
            if let Some((k, entry)) = targets.get_key_value(fallback_key) {
                if entry
                    .filename
                    .to_ascii_lowercase()
                    .ends_with("-android-universal.apk")
                {
                    return Some((k.clone(), entry));
                }
            }
        }
    }
    None
}

/// Deployment surface ownership tag for dual-surface `s3nomi-cli audit-web` (`43.4`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum WebAssetSurface {
    Vault,
    Share,
    Shared,
}

impl WebAssetSurface {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Vault => "vault",
            Self::Share => "share",
            Self::Shared => "shared",
        }
    }
}

/// Deterministic fallback surface classification matching `tool/dev.sh` `web-manifest`.
pub fn classify_web_asset_surface(rel_path: &str) -> WebAssetSurface {
    let trimmed = rel_path.trim_start_matches('/');
    if trimmed == "share.html" || trimmed == "share.js" {
        WebAssetSurface::Share
    } else if trimmed == "favicon.png"
        || trimmed.starts_with("pkg-oob/")
        || trimmed.starts_with("icons/")
    {
        WebAssetSurface::Shared
    } else {
        WebAssetSurface::Vault
    }
}

/// Attested static Web asset digest entry consumed by `s3nomi-cli audit-web` (`39.1`, `39.2`, `43.4`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReleaseAssetDigest {
    pub sha256: String,
    pub blake3: String,
    pub size: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub surface: Option<WebAssetSurface>,
}

/// Deterministic unsigned manifest structure whose canonical JSON representation (`BTreeMap` keys
/// sorted lexicographically) forms the signing preimage.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UnsignedReleaseManifestV1 {
    pub schema: String,
    pub version: String,
    pub monotonic_seq: u64,
    pub min_allowed_seq: u64,
    pub issued_at_unix: u64,
    pub expires_at_unix: u64,
    pub targets: BTreeMap<String, ReleaseTargetEntry>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub web_assets: Option<BTreeMap<String, ReleaseAssetDigest>>,
}

/// Dual-signed (`Ed25519 + FIPS 204 ML-DSA-65`) `release-manifest.v1.json`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReleaseManifestV1 {
    pub schema: String,
    pub version: String,
    pub monotonic_seq: u64,
    pub min_allowed_seq: u64,
    pub issued_at_unix: u64,
    pub expires_at_unix: u64,
    pub targets: BTreeMap<String, ReleaseTargetEntry>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub web_assets: Option<BTreeMap<String, ReleaseAssetDigest>>,
    pub ed25519_sig: String,
    pub ml_dsa_65_sig: String,
}

impl ReleaseManifestV1 {
    /// Projects the signed manifest back to its canonical [`UnsignedReleaseManifestV1`] payload.
    pub fn to_unsigned(&self) -> UnsignedReleaseManifestV1 {
        UnsignedReleaseManifestV1 {
            schema: self.schema.clone(),
            version: self.version.clone(),
            monotonic_seq: self.monotonic_seq,
            min_allowed_seq: self.min_allowed_seq,
            issued_at_unix: self.issued_at_unix,
            expires_at_unix: self.expires_at_unix,
            targets: self.targets.clone(),
            web_assets: self.web_assets.clone(),
        }
    }
}

#[inline]
pub(crate) fn is_strict_lowercase_hex(s: &str) -> bool {
    s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

pub(crate) fn decode_fixed_lower_hex<const N: usize>(
    raw: &str,
    field: &str,
) -> Result<[u8; N], S3nomiError> {
    if raw.len() != N * 2 || !is_strict_lowercase_hex(raw) {
        return Err(S3nomiError::update_signature_invalid(format!(
            "Release manifest field '{field}' must be {} lowercase hex chars",
            N * 2
        )));
    }
    let mut out = [0u8; N];
    hex::decode_to_slice(raw, &mut out).map_err(|_| {
        S3nomiError::update_signature_invalid(format!(
            "Release manifest field '{field}' contains invalid hex"
        ))
    })?;
    Ok(out)
}

fn validate_safe_target_filename(filename: &str) -> Result<(), S3nomiError> {
    if filename.is_empty() || filename.len() > 128 {
        return Err(S3nomiError::update_signature_invalid(
            "Release manifest target filename length is invalid",
        ));
    }
    if filename == "." || filename == ".." || filename.contains(['/', '\\']) {
        return Err(S3nomiError::update_signature_invalid(
            "Release manifest target filename cannot contain path separators",
        ));
    }
    validate_windows_normal_component(filename).map_err(|e| {
        S3nomiError::update_signature_invalid(format!(
            "Release manifest target filename is unsafe: {e}"
        ))
    })?;
    Ok(())
}

/// Validates structural invariants on [`UnsignedReleaseManifestV1`] before signing or after
/// signature verification.
pub fn validate_unsigned_release_manifest(
    unsigned: &UnsignedReleaseManifestV1,
) -> Result<(), S3nomiError> {
    if unsigned.schema != RELEASE_MANIFEST_SCHEMA_V1 {
        return Err(S3nomiError::update_signature_invalid(format!(
            "Unsupported release manifest schema '{}'",
            unsigned.schema
        )));
    }
    if unsigned.version.is_empty()
        || unsigned.version.len() > 64
        || unsigned
            .version
            .chars()
            .any(|c| c.is_whitespace() || c.is_control())
        || crate::fs_security::contains_unsafe_path_control_or_bidi(&unsigned.version)
    {
        return Err(S3nomiError::update_signature_invalid(
            "Release manifest version string is empty or contains unsafe characters",
        ));
    }
    if unsigned.expires_at_unix <= unsigned.issued_at_unix {
        return Err(S3nomiError::update_signature_invalid(
            "Release manifest expires_at_unix must be strictly greater than issued_at_unix",
        ));
    }
    if unsigned.targets.is_empty() || unsigned.targets.len() > 64 {
        return Err(S3nomiError::update_signature_invalid(
            "Release manifest must define between 1 and 64 targets",
        ));
    }
    for (target_key, entry) in &unsigned.targets {
        if target_key.is_empty()
            || target_key.len() > 64
            || !target_key
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return Err(S3nomiError::update_signature_invalid(format!(
                "Invalid release manifest target key '{target_key}'"
            )));
        }
        validate_safe_target_filename(&entry.filename)?;
        decode_fixed_lower_hex::<32>(&entry.sha256, "target.sha256")?;
        decode_fixed_lower_hex::<32>(&entry.blake3, "target.blake3")?;
        if entry.size == 0 {
            return Err(S3nomiError::update_signature_invalid(format!(
                "Release target '{target_key}' size must be > 0"
            )));
        }
        match (
            entry.inner_binary_rel_path.as_deref(),
            entry.inner_binary_blake3.as_deref(),
        ) {
            (Some(rel_path), Some(b3_hex)) => {
                let normalized = normalize_archive_relative_path(rel_path, false).map_err(|e| {
                    S3nomiError::update_signature_invalid(format!(
                        "Release target '{target_key}' inner_binary_rel_path is unsafe: {e}"
                    ))
                })?;
                if normalized.is_none() {
                    return Err(S3nomiError::update_signature_invalid(format!(
                        "Release target '{target_key}' inner_binary_rel_path cannot be '.'"
                    )));
                }
                decode_fixed_lower_hex::<32>(b3_hex, "target.inner_binary_blake3")?;
            }
            (Some(_), None) | (None, Some(_)) => {
                return Err(S3nomiError::update_signature_invalid(format!(
                    "Release target '{target_key}' must pair inner_binary_rel_path with inner_binary_blake3"
                )));
            }
            (None, None) => {}
        }
    }

    if let Some(ref assets) = unsigned.web_assets {
        if assets.len() > 1024 {
            return Err(S3nomiError::update_signature_invalid(
                "Release manifest web_assets exceeds 1024 entries",
            ));
        }
        for (rel_path, digest) in assets {
            let normalized = normalize_archive_relative_path(rel_path, false).map_err(|e| {
                S3nomiError::update_signature_invalid(format!(
                    "Release manifest web_assets path '{rel_path}' is unsafe: {e}"
                ))
            })?;
            if normalized.is_none() {
                return Err(S3nomiError::update_signature_invalid(
                    "Release manifest web_assets path cannot be '.'",
                ));
            }
            decode_fixed_lower_hex::<32>(&digest.sha256, "web_assets.sha256")?;
            decode_fixed_lower_hex::<32>(&digest.blake3, "web_assets.blake3")?;
        }
    }

    Ok(())
}

/// Builds the domain-separated deterministic signing preimage over [`UnsignedReleaseManifestV1`].
pub fn canonical_release_manifest_preimage(
    unsigned: &UnsignedReleaseManifestV1,
) -> Result<Vec<u8>, S3nomiError> {
    let json_bytes = serde_json::to_vec(unsigned).map_err(|e| {
        S3nomiError::update_signature_invalid(format!(
            "Failed to serialize canonical release manifest: {e}"
        ))
    })?;
    let mut preimage = Vec::with_capacity(RELEASE_MANIFEST_SIGNING_DOMAIN.len() + json_bytes.len());
    preimage.extend_from_slice(RELEASE_MANIFEST_SIGNING_DOMAIN);
    preimage.extend_from_slice(&json_bytes);
    Ok(preimage)
}

/// Signs [`UnsignedReleaseManifestV1`] with BOTH `Ed25519` and `FIPS 204 ML-DSA-65`, returning
/// `(signed_manifest, serialized_json_bytes, manifest_blake3_32b)`.
pub fn sign_release_manifest_v1(
    unsigned: UnsignedReleaseManifestV1,
    ed25519_seed: &Zeroizing<[u8; 32]>,
    ml_dsa_65_sk: &Zeroizing<[u8; ML_DSA_65_PRIVKEY_LEN]>,
) -> Result<(ReleaseManifestV1, Vec<u8>, [u8; 32]), S3nomiError> {
    validate_unsigned_release_manifest(&unsigned)?;
    let preimage = canonical_release_manifest_preimage(&unsigned)?;
    let (ed_sig, ml_sig) =
        sign_2of2_preimage(&preimage, ed25519_seed, ml_dsa_65_sk).map_err(|e| {
            S3nomiError::update_signature_invalid(format!("Failed to sign release manifest: {e}"))
        })?;
    let signed = ReleaseManifestV1 {
        schema: unsigned.schema,
        version: unsigned.version,
        monotonic_seq: unsigned.monotonic_seq,
        min_allowed_seq: unsigned.min_allowed_seq,
        issued_at_unix: unsigned.issued_at_unix,
        expires_at_unix: unsigned.expires_at_unix,
        targets: unsigned.targets,
        web_assets: unsigned.web_assets,
        ed25519_sig: hex::encode(ed_sig),
        ml_dsa_65_sig: hex::encode(ml_sig),
    };
    let raw_bytes = serde_json::to_vec_pretty(&signed).map_err(|e| {
        S3nomiError::update_signature_invalid(format!(
            "Failed to serialize signed release manifest: {e}"
        ))
    })?;
    if raw_bytes.len() > MAX_RELEASE_MANIFEST_JSON_BYTES {
        return Err(S3nomiError::update_signature_invalid(format!(
            "Signed release manifest exceeds {} bytes",
            MAX_RELEASE_MANIFEST_JSON_BYTES
        )));
    }
    let manifest_blake3 = *blake3::hash(&raw_bytes).as_bytes();
    Ok((signed, raw_bytes, manifest_blake3))
}
