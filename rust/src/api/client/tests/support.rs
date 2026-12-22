use super::*;
use std::sync::atomic::{AtomicU16, Ordering as AtomicOrdering};
use std::sync::LazyLock;

/// Cached `64 MiB` Argon2id (`m = 65,536 KiB, t = 3, p = 1`) master vault key for
/// `("UnitVaultPassphrase!2026", "test-tenant")`, derived once across the entire test binary
/// so non-KDF session and transfer tests run in milliseconds without multi-GiB RSS spikes.
pub(super) static SAMPLE_TEST_VAULT_KEY: LazyLock<[u8; 32]> = LazyLock::new(|| {
    crate::api::payload::S3nomiPayload::derive_key_from_passphrase(
        "UnitVaultPassphrase!2026",
        "test-tenant",
    )
    .expect("derive cached SAMPLE_TEST_VAULT_KEY")
});

static NEXT_SYNTHETIC_PORT: AtomicU16 = AtomicU16::new(56_100);

pub(super) fn next_unique_synthetic_port() -> u16 {
    NEXT_SYNTHETIC_PORT.fetch_add(1, AtomicOrdering::Relaxed)
}

pub(super) fn sample_valid_config() -> ConnectionConfig {
    ConnectionConfig {
        endpoint: "http://127.0.0.1:8080".to_string(),
        tenant: "test-tenant".to_string(),
        bucket: "test-bucket".to_string(),
        access_key: "AKIA_UNIT_TEST_KEY".to_string(),
        secret_key: "SECRET_UNIT_TEST_KEY_3dqSUgSg4JECIdmEvA5".to_string(),
        passphrase: "UnitVaultPassphrase!2026".to_string(),
    }
}

/// Creates a session initialized with the cached [`SAMPLE_TEST_VAULT_KEY`] (`with_derived_key`)
/// in explicit `Cleartext` wire-key mode for raw mock-HTTP S3 server assertions.
pub(super) fn sample_keyed_session(config: ConnectionConfig) -> S3nomiSession {
    let session = S3nomiSession::with_derived_key(config, *SAMPLE_TEST_VAULT_KEY);
    session.set_object_path_encryption_mode(ObjectPathEncryptionMode::Cleartext);
    session
}

/// Creates a non-worker primary session pre-populated with [`SAMPLE_TEST_VAULT_KEY`] so
/// primary-session guards (`verify_and_connect` canary checks, endpoint cancel auto-refresh)
/// execute identically without running `64 MiB` Argon2id per test.
pub(super) fn sample_primary_keyed_session(config: ConnectionConfig) -> S3nomiSession {
    let session = S3nomiSession::new(config);
    session.set_derived_key(*SAMPLE_TEST_VAULT_KEY);
    session.set_object_path_encryption_mode(ObjectPathEncryptionMode::Cleartext);
    session
}

/// Starts a RAII [`TestS3Server`] (bounded shutdown on `Drop`) and returns its matching
/// [`ConnectionConfig`].
pub(super) fn sample_connected_server_and_config() -> (TestS3Server, ConnectionConfig) {
    let srv = TestS3Server::start_permissive();
    let mut cfg = sample_valid_config();
    cfg.endpoint = srv.endpoint();
    (srv, cfg)
}

/// Starts a RAII [`TestS3Server`] and returns `(server, keyed_session)` backed by
/// [`SAMPLE_TEST_VAULT_KEY`].
pub(super) fn sample_connected_keyed_session() -> (TestS3Server, S3nomiSession) {
    let (srv, cfg) = sample_connected_server_and_config();
    let session = sample_keyed_session(cfg);
    (srv, session)
}

/// Encrypts `plaintext` into a genuine v3 `S3N\x03` AEAD envelope using [`SAMPLE_TEST_VAULT_KEY`].
pub(super) fn encrypt_sample_v3_envelope(plaintext: &[u8]) -> Vec<u8> {
    let mut payload = crate::api::payload::S3nomiPayload::new(plaintext.to_vec());
    payload
        .encrypt_envelope_with_key(*SAMPLE_TEST_VAULT_KEY)
        .expect("encrypt_sample_v3_envelope");
    payload.into_bytes()
}

/// Derives the matching `x-amz-meta-s3n-bind` hex tag for a v3 envelope encrypted with
/// [`SAMPLE_TEST_VAULT_KEY`].
pub(super) fn sample_s3n_bind_hex(bucket: &str, key: &str, wire: &[u8]) -> String {
    let mut hdr = [0u8; crate::crypto_v3::ENVELOPE_HEADER_LEN];
    hdr.copy_from_slice(&wire[..crate::crypto_v3::ENVELOPE_HEADER_LEN]);
    crate::crypto_v3::derive_object_path_bind_tag_hex(&SAMPLE_TEST_VAULT_KEY, bucket, key, &hdr)
}
