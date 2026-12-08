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
            Self::Internal => "internal",
        }
    }
}

#[flutter_rust_bridge::frb(ignore)]
impl S3nomiError {
    #[inline]
    pub fn new(code: S3nomiErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }

    /// Encodes `code` + `message` for FRB `StreamSink::add_error` (which serializes errors via
    /// `AnyhowException` strings) so `S3nomiErrorFormatter` recovers the exact `S3nomiErrorCode`.
    #[inline]
    pub fn to_stream_wire_string(&self) -> String {
        format!("[s3nomi:{}] {}", self.code.as_wire_tag(), self.message)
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

    #[inline]
    pub fn internal(message: impl Into<String>) -> Self {
        Self::new(S3nomiErrorCode::Internal, message)
    }

    /// Prepends human-readable context while preserving the structured `S3nomiErrorCode`.
    #[inline]
    pub fn with_prefix(self, prefix: impl fmt::Display) -> Self {
        Self {
            code: self.code,
            message: format!("{prefix}: {}", self.message),
        }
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
