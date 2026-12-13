use std::fmt;
use std::ops::Deref;

/// Structured cross-language error classification exposed across `flutter_rust_bridge` (`30.6`).
///
/// Replaces fragile English substring matching across Rust retry/fallback logic and Dart
/// UI/keychain/worker `catch` handlers with exhaustive compile-time variants.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum S3nomiErrorCode {
    Cancelled,
    RateLimited,
    NotFound,
    AlreadyExists,
    ObjectTooLargeForBuffer,
    StreamInterrupted,
    AeadDecryptionFailed,
    VaultPassphraseMismatch,
    VaultTenantMismatch,
    TenantIdMismatch,
    TenantIdCaseMismatch,
    InsecureEndpoint,
    InvalidEndpoint,
    InvalidBucketName,
    InvalidObjectKey,
    InvalidTenantName,
    MissingVaultKey,
    AuthFailed,
    /// System clock skew beyond the S3 SigV4 `15`-minute acceptance window
    /// (`<Code>RequestTimeTooSkewed</Code>`) — distinct from invalid credentials (`32.10`).
    ClockSkewed,
    CorsHeaderMissing,
    FilesystemSecurity,
    LocalDaemon,
    /// Object has no committed `autonomi://` `DataMap` yet (`"spooled"` / uncommitted) (`34.2`).
    OutOfBandNotCommitted,
    /// 100% of outbound UDP QUIC / WebRTC Direct peer handshakes failed (`34.2`).
    OutOfBandUdpBlocked,
    /// Direct out-of-band Autonomi P2P chunk retrieval failed or timed out (`34.2`).
    OutOfBandP2pFailed,
    /// `autonomi://` `DataMap`, `batch_offset`, or `file_length` coordinates are malformed or out of bounds (`34.2`).
    OutOfBandCoordinateInvalid,
    /// Object payload lacks the `S3N\x03` v3 envelope magic header (external bespoke pre-encryption) (`34.2`).
    NonV3BespokeCiphertext,
    /// Link sharing requires an object committed standalone (`x-s3nomi-standalone: true`, `batch_offset == 0`) (`35.1`).
    ShareRequiresStandaloneCommit,
    /// Share link does not exist, has expired, reached `max_opens`, or was revoked (`35.1`).
    ShareLinkExpiredOrRevoked,
    /// Sealed `S3S\x01` share capsule or `#fragment` token is malformed, oversized, or failed AEAD authentication (`35.1`).
    ShareCapsuleInvalid,
    /// Strict WebPKI + TLS 1.3 `X25519MLKEM768` post-quantum verification failed (`37.1`).
    TlsPostQuantumDowngraded,
    /// Authenticated `x-amz-meta-s3n-bind` key-to-header tag mismatch detected on `S3N\x03` read (`38.1`).
    ServerObjectSwapDetected,
    /// Out-of-band 1-chunk Autonomi `Verify-on-Commit` spot-check detected a fabricated or mismatched `DataMap` (`38.1`).
    ServerFakeCommitDetected,
    /// `.s3nomi-vault-epoch.v3` per-device vector clock regressed or was stripped after initialization (`38.1`).
    ServerRollbackDetected,
    /// Gateway returned HTTP 403 with `x-s3nomi-deactivation-reason: lapsed_natural_expiry` (`38.2`).
    SubscriptionLapsedNaturalExpiry,
    /// Self-updater manifest monotonic sequence regressed (`39.2`).
    UpdateRollbackRejected,
    /// Self-updater 2-of-2 `Ed25519 + ML-DSA-65` release manifest signature failed (`39.2`).
    UpdateSignatureInvalid,
    /// Autonomi `ML-DSA-65` `Pointer` witness mismatched or forked (`39.2`).
    UpdateWitnessMismatch,
    /// Staged update archive or extracted binary failed digest, path, or link validation (`39.2`).
    UpdateArchiveTampered,
    /// Sealed `S3G\x01` guardian share frame, `share_mac`, or AEAD capsule is malformed,
    /// tampered, or out of range (`40.1`).
    GuardianShareCorrupt,
    /// Supplied `S3G\x01` guardian shares belong to different sets, `(T, N)` quotas,
    /// or carry mismatched `sealed_claim_ciphertext` blobs (`40.1`).
    GuardianSetMismatch,
    /// Duplicate `share_index` supplied when combining `S3G\x01` guardian shares (`40.1`).
    GuardianDuplicateShare,
    /// Fewer than `threshold` distinct verified `S3G\x01` guardian shares supplied (`40.1`).
    GuardianInsufficientShares,
    /// Sealed `.s3nomi-profile.v3` security epoch regressed or exceeded binary's compiled epoch (`33.1`).
    ProfileSecurityEpochDowngrade,
    /// `"m": "conn"` connection kit detected an existing vault canary or encrypted objects (`33.1`).
    ConnKitCanaryAlreadyExists,
    /// Newly minted `"m": "conn"` keyless vault requires saving/confirming Complete Recovery Kit before upload (`33.1`).
    RecoveryKitBackupRequired,
    /// Local unlock passphrase failed minimum length/entropy floor for `.s3nomi-profile.v3` (`33.1`).
    WeakLocalProfilePassphrase,
    /// Malformed/wrong-length `SLOT4-SAS4-PIN4` pairing code or invalid Crockford Base32 (`33.2`).
    PairingCodeInvalid,
    /// Constant-time `sas4` verification failed or honeypot/wrong-`pin4` AEAD rejection (`33.2`).
    PairingSasMismatch,
    /// Expired or already-consumed `120s` pairing slot (`404`/`410`), or already-sealed (`409`) (`33.2`).
    PairingSlotExpired,
    Internal,
}

/// Structured domain & transport error returned across Rust subsystems and FFI (`30.6`).
#[flutter_rust_bridge::frb(dart_code = "  @override\n  String toString() => message;")]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct S3nomiError {
    pub code: S3nomiErrorCode,
    pub message: String,
}

pub type S3nomiResult<T> = Result<T, S3nomiError>;

/// Maximum UTF-8 byte length retained for `S3nomiError.message` (`36.2`).
pub const MAX_S3NOMI_ERROR_MESSAGE_BYTES: usize = crate::s3_utils::MAX_WIRE_ERROR_TEXT_BYTES;

/// Internal CORS reverse-proxy guidance lists all 17 required exposed header names (~580 B);
/// keep it tightly bounded below `1 KiB` while bounding all wire/domain error codes to `512 B`.
const MAX_CORS_DIAGNOSTIC_ERROR_BYTES: usize = 1024;

#[inline]
fn max_bytes_for_error_code(code: S3nomiErrorCode) -> usize {
    match code {
        S3nomiErrorCode::CorsHeaderMissing => MAX_CORS_DIAGNOSTIC_ERROR_BYTES,
        _ => MAX_S3NOMI_ERROR_MESSAGE_BYTES,
    }
}

#[flutter_rust_bridge::frb(ignore)]
impl S3nomiErrorCode {
    /// Canonical camelCase wire tag matching Dart `S3nomiErrorCode.name`, used to preserve
    /// structured error codes across FRB `StreamSink::add_error` (`30.6`).
    #[inline]
    pub const fn as_wire_tag(self) -> &'static str {
        match self {
            Self::Cancelled => "cancelled",
            Self::RateLimited => "rateLimited",
            Self::NotFound => "notFound",
            Self::AlreadyExists => "alreadyExists",
            Self::ObjectTooLargeForBuffer => "objectTooLargeForBuffer",
            Self::StreamInterrupted => "streamInterrupted",
            Self::AeadDecryptionFailed => "aeadDecryptionFailed",
            Self::VaultPassphraseMismatch => "vaultPassphraseMismatch",
            Self::VaultTenantMismatch => "vaultTenantMismatch",
            Self::TenantIdMismatch => "tenantIdMismatch",
            Self::TenantIdCaseMismatch => "tenantIdCaseMismatch",
            Self::InsecureEndpoint => "insecureEndpoint",
            Self::InvalidEndpoint => "invalidEndpoint",
            Self::InvalidBucketName => "invalidBucketName",
            Self::InvalidObjectKey => "invalidObjectKey",
            Self::InvalidTenantName => "invalidTenantName",
            Self::MissingVaultKey => "missingVaultKey",
            Self::AuthFailed => "authFailed",
            Self::ClockSkewed => "clockSkewed",
            Self::CorsHeaderMissing => "corsHeaderMissing",
            Self::FilesystemSecurity => "filesystemSecurity",
            Self::LocalDaemon => "localDaemon",
            Self::OutOfBandNotCommitted => "outOfBandNotCommitted",
            Self::OutOfBandUdpBlocked => "outOfBandUdpBlocked",
            Self::OutOfBandP2pFailed => "outOfBandP2PFailed",
            Self::OutOfBandCoordinateInvalid => "outOfBandCoordinateInvalid",
            Self::NonV3BespokeCiphertext => "nonV3BespokeCiphertext",
            Self::ShareRequiresStandaloneCommit => "shareRequiresStandaloneCommit",
            Self::ShareLinkExpiredOrRevoked => "shareLinkExpiredOrRevoked",
            Self::ShareCapsuleInvalid => "shareCapsuleInvalid",
            Self::TlsPostQuantumDowngraded => "tlsPostQuantumDowngraded",
            Self::ServerObjectSwapDetected => "serverObjectSwapDetected",
            Self::ServerFakeCommitDetected => "serverFakeCommitDetected",
            Self::ServerRollbackDetected => "serverRollbackDetected",
            Self::SubscriptionLapsedNaturalExpiry => "subscriptionLapsedNaturalExpiry",
            Self::UpdateRollbackRejected => "updateRollbackRejected",
            Self::UpdateSignatureInvalid => "updateSignatureInvalid",
            Self::UpdateWitnessMismatch => "updateWitnessMismatch",
            Self::UpdateArchiveTampered => "updateArchiveTampered",
            Self::GuardianShareCorrupt => "guardianShareCorrupt",
            Self::GuardianSetMismatch => "guardianSetMismatch",
            Self::GuardianDuplicateShare => "guardianDuplicateShare",
            Self::GuardianInsufficientShares => "guardianInsufficientShares",
            Self::ProfileSecurityEpochDowngrade => "profileSecurityEpochDowngrade",
            Self::ConnKitCanaryAlreadyExists => "connKitCanaryAlreadyExists",
            Self::RecoveryKitBackupRequired => "recoveryKitBackupRequired",
            Self::WeakLocalProfilePassphrase => "weakLocalProfilePassphrase",
            Self::PairingCodeInvalid => "pairingCodeInvalid",
            Self::PairingSasMismatch => "pairingSasMismatch",
            Self::PairingSlotExpired => "pairingSlotExpired",
            Self::Internal => "internal",
        }
    }
}

#[flutter_rust_bridge::frb(ignore)]
impl S3nomiError {
    #[inline]
    pub fn new(code: S3nomiErrorCode, message: impl Into<String>) -> Self {
        let raw = message.into();
        let clean = crate::s3_utils::sanitize_wire_error_text(&raw, max_bytes_for_error_code(code));
        Self {
            code,
            message: clean,
        }
    }

    /// Encodes `code` + `message` for FRB `StreamSink::add_error` (which serializes errors via
    /// `AnyhowException` strings) so `S3nomiErrorFormatter` recovers the exact `S3nomiErrorCode`.
    #[inline]
    pub fn to_stream_wire_string(&self) -> String {
        let clean = crate::s3_utils::sanitize_wire_error_text(
            &self.message,
            max_bytes_for_error_code(self.code),
        );
        format!("[s3nomi:{}] {clean}", self.code.as_wire_tag())
    }

    #[inline]
    pub fn cancelled() -> Self {
        Self::new(S3nomiErrorCode::Cancelled, "Transfer cancelled")
    }

    #[inline]
    pub fn rate_limited(message: impl Into<String>) -> Self {
        Self::new(S3nomiErrorCode::RateLimited, message)
    }

    #[inline]
    pub fn not_found(message: impl Into<String>) -> Self {
        Self::new(S3nomiErrorCode::NotFound, message)
    }

    #[inline]
    pub fn already_exists(message: impl Into<String>) -> Self {
        Self::new(S3nomiErrorCode::AlreadyExists, message)
    }

    #[inline]
    pub fn object_too_large_for_buffer(message: impl Into<String>) -> Self {
        Self::new(S3nomiErrorCode::ObjectTooLargeForBuffer, message)
    }

    #[inline]
    pub fn stream_interrupted(message: impl Into<String>) -> Self {
        Self::new(S3nomiErrorCode::StreamInterrupted, message)
    }

    #[inline]
    pub fn aead_decryption_failed(message: impl Into<String>) -> Self {
        Self::new(S3nomiErrorCode::AeadDecryptionFailed, message)
    }

    #[inline]
    pub fn vault_passphrase_mismatch(message: impl Into<String>) -> Self {
        Self::new(S3nomiErrorCode::VaultPassphraseMismatch, message)
    }

    #[inline]
    pub fn vault_tenant_mismatch(message: impl Into<String>) -> Self {
        Self::new(S3nomiErrorCode::VaultTenantMismatch, message)
    }

    #[inline]
    pub fn tenant_id_mismatch(message: impl Into<String>) -> Self {
        Self::new(S3nomiErrorCode::TenantIdMismatch, message)
    }

    #[inline]
    pub fn tenant_id_case_mismatch(message: impl Into<String>) -> Self {
        Self::new(S3nomiErrorCode::TenantIdCaseMismatch, message)
    }

    #[inline]
    pub fn insecure_endpoint(message: impl Into<String>) -> Self {
        Self::new(S3nomiErrorCode::InsecureEndpoint, message)
    }

    #[inline]
    pub fn invalid_endpoint(message: impl Into<String>) -> Self {
        Self::new(S3nomiErrorCode::InvalidEndpoint, message)
    }

    #[inline]
    pub fn invalid_bucket_name(message: impl Into<String>) -> Self {
        Self::new(S3nomiErrorCode::InvalidBucketName, message)
    }

    #[inline]
    pub fn invalid_object_key(message: impl Into<String>) -> Self {
        Self::new(S3nomiErrorCode::InvalidObjectKey, message)
    }

    #[inline]
    pub fn invalid_tenant_name(message: impl Into<String>) -> Self {
        Self::new(S3nomiErrorCode::InvalidTenantName, message)
    }

    #[inline]
    pub fn missing_vault_key(message: impl Into<String>) -> Self {
        Self::new(S3nomiErrorCode::MissingVaultKey, message)
    }

    #[inline]
    pub fn auth_failed(message: impl Into<String>) -> Self {
        Self::new(S3nomiErrorCode::AuthFailed, message)
    }

    /// System clock skew beyond the S3 SigV4 `15`-minute acceptance window (`32.10`).
    #[inline]
    pub fn clock_skewed(message: impl Into<String>) -> Self {
        Self::new(S3nomiErrorCode::ClockSkewed, message)
    }

    #[inline]
    pub fn cors_header_missing(message: impl Into<String>) -> Self {
        Self::new(S3nomiErrorCode::CorsHeaderMissing, message)
    }

    #[inline]
    pub fn filesystem_security(message: impl Into<String>) -> Self {
        Self::new(S3nomiErrorCode::FilesystemSecurity, message)
    }

    #[inline]
    pub fn local_daemon(message: impl Into<String>) -> Self {
        Self::new(S3nomiErrorCode::LocalDaemon, message)
    }

    #[inline]
    pub fn out_of_band_not_committed(message: impl Into<String>) -> Self {
        Self::new(S3nomiErrorCode::OutOfBandNotCommitted, message)
    }

    #[inline]
    pub fn out_of_band_udp_blocked(message: impl Into<String>) -> Self {
        Self::new(S3nomiErrorCode::OutOfBandUdpBlocked, message)
    }

    #[inline]
    pub fn out_of_band_p2p_failed(message: impl Into<String>) -> Self {
        Self::new(S3nomiErrorCode::OutOfBandP2pFailed, message)
    }

    #[inline]
    pub fn out_of_band_coordinate_invalid(message: impl Into<String>) -> Self {
        Self::new(S3nomiErrorCode::OutOfBandCoordinateInvalid, message)
    }

    #[inline]
    pub fn non_v3_bespoke_ciphertext(message: impl Into<String>) -> Self {
        Self::new(S3nomiErrorCode::NonV3BespokeCiphertext, message)
    }

    #[inline]
    pub fn share_requires_standalone_commit(message: impl Into<String>) -> Self {
        Self::new(S3nomiErrorCode::ShareRequiresStandaloneCommit, message)
    }

    #[inline]
    pub fn share_link_expired_or_revoked(message: impl Into<String>) -> Self {
        Self::new(S3nomiErrorCode::ShareLinkExpiredOrRevoked, message)
    }

    #[inline]
    pub fn share_capsule_invalid(message: impl Into<String>) -> Self {
        Self::new(S3nomiErrorCode::ShareCapsuleInvalid, message)
    }

    /// Strict WebPKI + TLS 1.3 `X25519MLKEM768` verification failed or was downgraded (`37.1`).
    #[inline]
    pub fn tls_post_quantum_downgraded(message: impl Into<String>) -> Self {
        Self::new(S3nomiErrorCode::TlsPostQuantumDowngraded, message)
    }

    /// `x-amz-meta-s3n-bind` key-to-header tag failed constant-time verification (`38.1`).
    #[inline]
    pub fn server_object_swap_detected(message: impl Into<String>) -> Self {
        Self::new(S3nomiErrorCode::ServerObjectSwapDetected, message)
    }

    /// Out-of-band 1-chunk Autonomi `Verify-on-Commit` spot-check failed (`38.1`).
    #[inline]
    pub fn server_fake_commit_detected(message: impl Into<String>) -> Self {
        Self::new(S3nomiErrorCode::ServerFakeCommitDetected, message)
    }

    /// `.s3nomi-vault-epoch.v3` monotonic vector clock regressed or was stripped (`38.1`).
    #[inline]
    pub fn server_rollback_detected(message: impl Into<String>) -> Self {
        Self::new(S3nomiErrorCode::ServerRollbackDetected, message)
    }

    /// Gateway rejected request with `403` `x-s3nomi-deactivation-reason: lapsed_natural_expiry` (`38.2`).
    #[inline]
    pub fn subscription_lapsed_natural_expiry(message: impl Into<String>) -> Self {
        Self::new(S3nomiErrorCode::SubscriptionLapsedNaturalExpiry, message)
    }

    /// Self-updater manifest monotonic sequence regressed (`39.2`).
    #[inline]
    pub fn update_rollback_rejected(message: impl Into<String>) -> Self {
        Self::new(S3nomiErrorCode::UpdateRollbackRejected, message)
    }

    /// Self-updater 2-of-2 `Ed25519 + ML-DSA-65` manifest signature failed (`39.2`).
    #[inline]
    pub fn update_signature_invalid(message: impl Into<String>) -> Self {
        Self::new(S3nomiErrorCode::UpdateSignatureInvalid, message)
    }

    /// Autonomi `ML-DSA-65` `Pointer` witness mismatched or forked (`39.2`).
    #[inline]
    pub fn update_witness_mismatch(message: impl Into<String>) -> Self {
        Self::new(S3nomiErrorCode::UpdateWitnessMismatch, message)
    }

    /// Staged update archive or extracted binary failed digest or path validation (`39.2`).
    #[inline]
    pub fn update_archive_tampered(message: impl Into<String>) -> Self {
        Self::new(S3nomiErrorCode::UpdateArchiveTampered, message)
    }

    /// Sealed `S3G\x01` guardian share frame, `share_mac`, or AEAD capsule failed verification (`40.1`).
    #[inline]
    pub fn guardian_share_corrupt(message: impl Into<String>) -> Self {
        Self::new(S3nomiErrorCode::GuardianShareCorrupt, message)
    }

    /// Supplied `S3G\x01` guardian shares belong to different guardian sets (`40.1`).
    #[inline]
    pub fn guardian_set_mismatch(message: impl Into<String>) -> Self {
        Self::new(S3nomiErrorCode::GuardianSetMismatch, message)
    }

    /// Duplicate `share_index` supplied when combining `S3G\x01` guardian shares (`40.1`).
    #[inline]
    pub fn guardian_duplicate_share(message: impl Into<String>) -> Self {
        Self::new(S3nomiErrorCode::GuardianDuplicateShare, message)
    }

    /// Fewer than `threshold` distinct verified `S3G\x01` guardian shares supplied (`40.1`).
    #[inline]
    pub fn guardian_insufficient_shares(message: impl Into<String>) -> Self {
        Self::new(S3nomiErrorCode::GuardianInsufficientShares, message)
    }

    /// Sealed `.s3nomi-profile.v3` security epoch downgrade or mismatch (`33.1`).
    #[inline]
    pub fn profile_security_epoch_downgrade(message: impl Into<String>) -> Self {
        Self::new(S3nomiErrorCode::ProfileSecurityEpochDowngrade, message)
    }

    /// `"m": "conn"` kit refused because bucket already holds a vault canary or objects (`33.1`).
    #[inline]
    pub fn conn_kit_canary_already_exists(message: impl Into<String>) -> Self {
        Self::new(S3nomiErrorCode::ConnKitCanaryAlreadyExists, message)
    }

    /// Uploads blocked until newly minted `"m": "conn"` Recovery Kit is saved/confirmed (`33.1`).
    #[inline]
    pub fn recovery_kit_backup_required(message: impl Into<String>) -> Self {
        Self::new(S3nomiErrorCode::RecoveryKitBackupRequired, message)
    }

    /// Local `.s3nomi-profile.v3` unlock passphrase failed entropy floor (`33.1`).
    #[inline]
    pub fn weak_local_profile_passphrase(message: impl Into<String>) -> Self {
        Self::new(S3nomiErrorCode::WeakLocalProfilePassphrase, message)
    }

    /// Malformed or invalid `SLOT4-SAS4-PIN4` Crockford Base32 pairing code (`33.2`).
    #[inline]
    pub fn pairing_code_invalid(message: impl Into<String>) -> Self {
        Self::new(S3nomiErrorCode::PairingCodeInvalid, message)
    }

    /// Constant-time `sas4` mismatch or pairing AEAD authentication failure (`33.2`).
    #[inline]
    pub fn pairing_sas_mismatch(message: impl Into<String>) -> Self {
        Self::new(S3nomiErrorCode::PairingSasMismatch, message)
    }

    /// Pairing slot expired, consumed, or already sealed (`404`/`410`/`409`) (`33.2`).
    #[inline]
    pub fn pairing_slot_expired(message: impl Into<String>) -> Self {
        Self::new(S3nomiErrorCode::PairingSlotExpired, message)
    }

    #[inline]
    pub fn internal(message: impl Into<String>) -> Self {
        Self::new(S3nomiErrorCode::Internal, message)
    }

    /// Prepends human-readable context while preserving the structured `S3nomiErrorCode`
    /// and sanitizing/bounding the resulting message (`36.2`).
    #[inline]
    pub fn with_prefix(self, prefix: impl fmt::Display) -> Self {
        Self::new(self.code, format!("{prefix}: {}", self.message))
    }

    #[inline]
    pub fn as_str(&self) -> &str {
        &self.message
    }
}

impl fmt::Display for S3nomiError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for S3nomiError {}

impl Deref for S3nomiError {
    type Target = str;

    #[inline]
    fn deref(&self) -> &str {
        &self.message
    }
}

impl AsRef<str> for S3nomiError {
    #[inline]
    fn as_ref(&self) -> &str {
        &self.message
    }
}

impl PartialEq<str> for S3nomiError {
    #[inline]
    fn eq(&self, other: &str) -> bool {
        self.message == other
    }
}

impl PartialEq<&str> for S3nomiError {
    #[inline]
    fn eq(&self, other: &&str) -> bool {
        self.message == *other
    }
}

impl PartialEq<String> for S3nomiError {
    #[inline]
    fn eq(&self, other: &String) -> bool {
        &self.message == other
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_s3nomi_error_new_and_wire_constructors_sanitize_and_bound_messages() {
        let poisoned = S3nomiError::auth_failed(
            "Access denied\x1b]52;c;c2VjcmV0\x07\x1b[2J\u{009b}31m\rFORGED\x08\u{202e}RLO\u{200b}",
        );
        assert_eq!(poisoned.code, S3nomiErrorCode::AuthFailed);
        assert_eq!(poisoned.message, "Access denied FORGEDRLO");
        assert!(!poisoned.to_stream_wire_string().contains('\x1b'));
        assert!(!poisoned.to_stream_wire_string().contains('\u{202e}'));

        let prefixed = S3nomiError::aead_decryption_failed("bad tag\x1b[31m")
            .with_prefix("Failed to decrypt 'invoice_\u{202e}fdp.exe'");
        assert_eq!(
            prefixed.message,
            "Failed to decrypt 'invoice_fdp.exe': bad tag"
        );

        let oversized = S3nomiError::internal("🔒".repeat(5_000));
        assert!(oversized.message.len() <= MAX_S3NOMI_ERROR_MESSAGE_BYTES);
        assert!(oversized.message.ends_with("..."));

        let pq = S3nomiError::tls_post_quantum_downgraded(
            "PeerIncompatible(NoKxGroupsInCommon)\x1b[31m",
        );
        assert_eq!(pq.code, S3nomiErrorCode::TlsPostQuantumDowngraded);
        assert_eq!(pq.code.as_wire_tag(), "tlsPostQuantumDowngraded");
        assert_eq!(pq.message, "PeerIncompatible(NoKxGroupsInCommon)");
        assert_eq!(
            pq.to_stream_wire_string(),
            "[s3nomi:tlsPostQuantumDowngraded] PeerIncompatible(NoKxGroupsInCommon)"
        );

        let g_corrupt = S3nomiError::guardian_share_corrupt("bad mac");
        assert_eq!(g_corrupt.code, S3nomiErrorCode::GuardianShareCorrupt);
        assert_eq!(g_corrupt.code.as_wire_tag(), "guardianShareCorrupt");

        let g_mismatch = S3nomiError::guardian_set_mismatch("set mismatch");
        assert_eq!(g_mismatch.code, S3nomiErrorCode::GuardianSetMismatch);
        assert_eq!(g_mismatch.code.as_wire_tag(), "guardianSetMismatch");

        let g_dup = S3nomiError::guardian_duplicate_share("dup index");
        assert_eq!(g_dup.code, S3nomiErrorCode::GuardianDuplicateShare);
        assert_eq!(g_dup.code.as_wire_tag(), "guardianDuplicateShare");

        let g_insuff = S3nomiError::guardian_insufficient_shares("need 2");
        assert_eq!(g_insuff.code, S3nomiErrorCode::GuardianInsufficientShares);
        assert_eq!(g_insuff.code.as_wire_tag(), "guardianInsufficientShares");

        let epoch_err = S3nomiError::profile_security_epoch_downgrade("epoch mismatch");
        assert_eq!(
            epoch_err.code,
            S3nomiErrorCode::ProfileSecurityEpochDowngrade
        );
        assert_eq!(
            epoch_err.code.as_wire_tag(),
            "profileSecurityEpochDowngrade"
        );

        let conn_err = S3nomiError::conn_kit_canary_already_exists("canary exists");
        assert_eq!(conn_err.code, S3nomiErrorCode::ConnKitCanaryAlreadyExists);
        assert_eq!(conn_err.code.as_wire_tag(), "connKitCanaryAlreadyExists");

        let gate_err = S3nomiError::recovery_kit_backup_required("save kit first");
        assert_eq!(gate_err.code, S3nomiErrorCode::RecoveryKitBackupRequired);
        assert_eq!(gate_err.code.as_wire_tag(), "recoveryKitBackupRequired");

        let weak_err = S3nomiError::weak_local_profile_passphrase("too short");
        assert_eq!(weak_err.code, S3nomiErrorCode::WeakLocalProfilePassphrase);
        assert_eq!(weak_err.code.as_wire_tag(), "weakLocalProfilePassphrase");

        let code_err = S3nomiError::pairing_code_invalid("bad crockford\x1b[31m");
        assert_eq!(code_err.code, S3nomiErrorCode::PairingCodeInvalid);
        assert_eq!(code_err.code.as_wire_tag(), "pairingCodeInvalid");
        assert_eq!(
            code_err.to_stream_wire_string(),
            "[s3nomi:pairingCodeInvalid] bad crockford"
        );

        let sas_err = S3nomiError::pairing_sas_mismatch("sas mismatch");
        assert_eq!(sas_err.code, S3nomiErrorCode::PairingSasMismatch);
        assert_eq!(sas_err.code.as_wire_tag(), "pairingSasMismatch");
        assert_eq!(
            sas_err.to_stream_wire_string(),
            "[s3nomi:pairingSasMismatch] sas mismatch"
        );

        let exp_err = S3nomiError::pairing_slot_expired("slot expired");
        assert_eq!(exp_err.code, S3nomiErrorCode::PairingSlotExpired);
        assert_eq!(exp_err.code.as_wire_tag(), "pairingSlotExpired");
        assert_eq!(
            exp_err.to_stream_wire_string(),
            "[s3nomi:pairingSlotExpired] slot expired"
        );
    }
}
