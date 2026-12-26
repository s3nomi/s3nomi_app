//! Release manifest 2-of-2 signature verification, TUF anti-rollback / anti-freeze enforcement,
//! Autonomi `ML-DSA-65` `Pointer` witness cross-checking, and bounded HTTPS manifest fetching (`39.2`).

use crate::api::client::diagnostics::redact_diagnostic_text;
use crate::errors::{S3nomiError, S3nomiErrorCode};
use crate::oob_read::client_pool::run_on_oob_runtime;
use crate::oob_read::{global_oob_client_pool, OobBootstrapSource};
use crate::s3_client::cancel::cancellable_sleep;
use crate::s3_client::retry::{
    extract_transport_security_error_for_endpoint, read_bounded_body_checked,
    read_bounded_error_text, RetryDecision,
};
use crate::s3_client::{
    select_shared_client_with_strict_pq_for_endpoint, S3HttpClient, DEFAULT_CONTROL_PLANE_TIMEOUT,
};
use crate::s3_utils::ensure_endpoint_secure_transport;
use crate::updater::apk::{stage_verified_apk_update_from_reader, StagedAndroidApkUpdate};
use crate::updater::extract::{
    normalize_archive_relative_path, MAX_UPDATE_ARCHIVE_ENTRIES, MAX_UPDATE_EXTRACTED_BYTES,
};
use crate::updater::manifest::{
    canonical_release_manifest_preimage, current_android_apk_target_key,
    current_platform_target_key, decode_fixed_lower_hex, resolve_manifest_target_for_key,
    validate_unsigned_release_manifest, verify_2of2_preimage, ReleaseManifestV1, ReleaseRootPubkey,
    ReleaseTargetEntry, COMPILED_MONOTONIC_SEQ, ED25519_SIG_LEN, MAX_RELEASE_MANIFEST_JSON_BYTES,
    ML_DSA_65_PRIVKEY_LEN, ML_DSA_65_PUBKEY_LEN, ML_DSA_65_SIG_LEN, RELEASE_MANIFEST_SCHEMA_V1,
    RELEASE_MANIFEST_STALE_WARNING, RELEASE_MANIFEST_STALE_WINDOW_SECS, RELEASE_ROOT_PUBKEY,
};
use ant_protocol::pointer::{Pointer, PointerTarget, PointerTargetKind};
use ant_protocol::pqc::api::{MlDsaPublicKey, MlDsaSecretKey, MlDsaVariant};
use ant_protocol::XorName;
use aws_lc_rs::constant_time::verify_slices_are_equal;
use fips204::ml_dsa_65;
use fips204::traits::{SerDes, Signer};
use flate2::read::GzDecoder;
use std::collections::HashSet;
use std::io::{BufReader, Read};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;
use zeroize::Zeroizing;
use zip::ZipArchive;

/// Monotonic high-water mark of verified `monotonic_seq` observed by this device across restarts.
static PERSISTED_UPDATER_MAX_SEQ: AtomicU64 = AtomicU64::new(0);

/// Default bounded timeout for live Autonomi QUIC `Pointer` witness lookups (`10s`).
pub const DEFAULT_WITNESS_QUIC_TIMEOUT: Duration = Duration::from_secs(10);

/// Default bounded transfer timeout for streaming Android `.apk` downloads (`300s`).
pub const DEFAULT_APK_DOWNLOAD_TIMEOUT: Duration = Duration::from_secs(300);

/// Exports the highest verified release `monotonic_seq` observed by this device (`39.2`).
pub fn export_persisted_updater_max_seq() -> u64 {
    PERSISTED_UPDATER_MAX_SEQ.load(Ordering::Acquire)
}

/// Restores the persisted `monotonic_seq` high-water mark monotonically (`max`), preventing
/// any runtime or downgrade call from lowering the anti-rollback floor (`39.2`).
pub fn restore_persisted_updater_max_seq(seq: u64) -> u64 {
    PERSISTED_UPDATER_MAX_SEQ
        .fetch_max(seq, Ordering::AcqRel)
        .max(seq)
}

#[cfg(test)]
pub(crate) fn reset_persisted_updater_max_seq_for_test(seq: u64) {
    PERSISTED_UPDATER_MAX_SEQ.store(seq, Ordering::Release);
}

/// Result of verifying a `release-manifest.v1.json` payload against a root public key and
/// TUF anti-rollback / anti-freeze policy.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedReleaseManifest {
    pub manifest: ReleaseManifestV1,
    pub manifest_blake3: [u8; 32],
    pub manifest_blake3_hex: String,
    pub update_available: bool,
    pub current_epoch_revoked: bool,
    pub stale_manifest_warning: Option<String>,
    pub next_persisted_max_seen_seq: u64,
}

/// Outcome of the decentralized Autonomi `ML-DSA-65` `Pointer` witness cross-check (`39.2`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WitnessDisposition {
    VerifiedP2p,
    UnverifiedNoUdp,
    SkippedPrivacyProxy,
}

/// Internal result returned by a P2P pointer witness fetcher before manifest cross-verification.
#[derive(Clone, Debug)]
pub enum UpdateWitnessFetchResult {
    Pointer(Pointer),
    UnverifiedNoUdp,
    Fatal(S3nomiError),
}

/// Complete verified outcome returned by [`check_for_app_updates`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UpdateCheckOutcome {
    pub verified: VerifiedReleaseManifest,
    pub witness_disposition: WitnessDisposition,
    pub target_key: String,
    pub target_entry: Option<ReleaseTargetEntry>,
}

/// Verifies `raw_bytes` as a signed `release-manifest.v1.json` against the compiled-in
/// [`RELEASE_ROOT_PUBKEY`].
pub fn verify_release_manifest_bytes(
    raw_bytes: &[u8],
    persisted_max_seen_seq: u64,
    now_unix: u64,
    require_strictly_newer: bool,
) -> Result<VerifiedReleaseManifest, S3nomiError> {
    verify_release_manifest_bytes_with_root(
        raw_bytes,
        &RELEASE_ROOT_PUBKEY,
        persisted_max_seen_seq,
        now_unix,
        require_strictly_newer,
    )
}

/// Verifies `raw_bytes` against `root_pubkey` (requiring BOTH `Ed25519` and `FIPS 204 ML-DSA-65`
/// signatures to validate), then enforces TUF monotonic anti-rollback, epoch revocation, and
/// `> 90` day anti-freeze staleness checks.
pub fn verify_release_manifest_bytes_with_root(
    raw_bytes: &[u8],
    root_pubkey: &ReleaseRootPubkey,
    persisted_max_seen_seq: u64,
    now_unix: u64,
    require_strictly_newer: bool,
) -> Result<VerifiedReleaseManifest, S3nomiError> {
    if raw_bytes.is_empty() || raw_bytes.len() > MAX_RELEASE_MANIFEST_JSON_BYTES {
        return Err(S3nomiError::update_signature_invalid(format!(
            "Release manifest JSON must be 1..={MAX_RELEASE_MANIFEST_JSON_BYTES} bytes"
        )));
    }

    let manifest: ReleaseManifestV1 = serde_json::from_slice(raw_bytes).map_err(|e| {
        S3nomiError::update_signature_invalid(format!("Malformed release manifest JSON: {e}"))
    })?;
    if manifest.schema != RELEASE_MANIFEST_SCHEMA_V1 {
        return Err(S3nomiError::update_signature_invalid(format!(
            "Unsupported release manifest schema '{}'",
            manifest.schema
        )));
    }

    let ed_sig = decode_fixed_lower_hex::<ED25519_SIG_LEN>(&manifest.ed25519_sig, "ed25519_sig")?;
    let ml_sig =
        decode_fixed_lower_hex::<ML_DSA_65_SIG_LEN>(&manifest.ml_dsa_65_sig, "ml_dsa_65_sig")?;

    let unsigned = manifest.to_unsigned();
    let preimage = canonical_release_manifest_preimage(&unsigned)?;
    verify_2of2_preimage(&preimage, &ed_sig, &ml_sig, root_pubkey).map_err(|e| {
        S3nomiError::update_signature_invalid(format!(
            "2-of-2 release manifest signature verification failed: {e}"
        ))
    })?;

    validate_unsigned_release_manifest(&unsigned)?;

    let anti_rollback_floor = COMPILED_MONOTONIC_SEQ.max(persisted_max_seen_seq);
    if manifest.monotonic_seq < COMPILED_MONOTONIC_SEQ
        || manifest.monotonic_seq < persisted_max_seen_seq
    {
        return Err(S3nomiError::update_rollback_rejected(format!(
            "Release manifest monotonic_seq {} regressed below anti-rollback floor {anti_rollback_floor}",
            manifest.monotonic_seq
        )));
    }
    if require_strictly_newer && manifest.monotonic_seq <= COMPILED_MONOTONIC_SEQ {
        return Err(S3nomiError::update_rollback_rejected(format!(
            "Staging update requires strictly newer monotonic_seq > {COMPILED_MONOTONIC_SEQ}, got {}",
            manifest.monotonic_seq
        )));
    }

    let update_available = manifest.monotonic_seq > COMPILED_MONOTONIC_SEQ;
    let current_epoch_revoked = COMPILED_MONOTONIC_SEQ < manifest.min_allowed_seq;
    let stale = now_unix > manifest.expires_at_unix
        || now_unix.saturating_sub(manifest.issued_at_unix) > RELEASE_MANIFEST_STALE_WINDOW_SECS;
    let stale_manifest_warning = if stale {
        Some(RELEASE_MANIFEST_STALE_WARNING.to_string())
    } else {
        None
    };

    let manifest_blake3 = *blake3::hash(raw_bytes).as_bytes();
    let manifest_blake3_hex = hex::encode(manifest_blake3);
    let next_persisted_max_seen_seq = persisted_max_seen_seq.max(manifest.monotonic_seq);

    Ok(VerifiedReleaseManifest {
        manifest,
        manifest_blake3,
        manifest_blake3_hex,
        update_available,
        current_epoch_revoked,
        stale_manifest_warning,
        next_persisted_max_seen_seq,
    })
}

/// Mints a signed Autonomi `ML-DSA-65` `Pointer` wire record witnessing `(monotonic_seq,
/// manifest_blake3)` for `s3nomi-cli sign-release` (`39.1`) and witness tests (`39.2`).
pub fn mint_autonomi_release_pointer_witness(
    ml_dsa_sk_bytes: &Zeroizing<[u8; ML_DSA_65_PRIVKEY_LEN]>,
    ml_dsa_pk_bytes: &[u8; ML_DSA_65_PUBKEY_LEN],
    monotonic_seq: u64,
    manifest_blake3: [u8; 32],
) -> Result<Vec<u8>, S3nomiError> {
    let mut sk_copy = Zeroizing::new(**ml_dsa_sk_bytes);
    let parsed_sk = ml_dsa_65::PrivateKey::try_from_bytes(*sk_copy).map_err(|e| {
        S3nomiError::update_witness_mismatch(format!("Invalid ML-DSA-65 secret key: {e}"))
    })?;
    sk_copy.fill(0);
    let derived_pk = parsed_sk.get_public_key().into_bytes();
    if verify_slices_are_equal(&derived_pk, ml_dsa_pk_bytes).is_err() {
        return Err(S3nomiError::update_witness_mismatch(
            "ML-DSA-65 secret key does not match provided public key",
        ));
    }

    let ant_sk =
        MlDsaSecretKey::from_bytes(MlDsaVariant::MlDsa65, &ml_dsa_sk_bytes[..]).map_err(|e| {
            S3nomiError::update_witness_mismatch(format!("Invalid Autonomi ML-DSA-65 SK: {e}"))
        })?;
    let ant_pk =
        MlDsaPublicKey::from_bytes(MlDsaVariant::MlDsa65, ml_dsa_pk_bytes).map_err(|e| {
            S3nomiError::update_witness_mismatch(format!("Invalid Autonomi ML-DSA-65 PK: {e}"))
        })?;

    let target = PointerTarget::new(PointerTargetKind::Chunk, XorName::from(manifest_blake3));
    let pointer = Pointer::sign(&ant_sk, &ant_pk, monotonic_seq, target).map_err(|e| {
        S3nomiError::update_witness_mismatch(format!(
            "Failed to sign Autonomi Pointer witness: {e}"
        ))
    })?;
    Ok(pointer.to_bytes())
}

/// Verifies a parsed Autonomi `Pointer` against `root_pubkey`, `expected_monotonic_seq`, and
/// `expected_manifest_blake3` (`39.2`).
pub fn verify_autonomi_release_pointer_witness(
    pointer: &Pointer,
    root_pubkey: &ReleaseRootPubkey,
    expected_monotonic_seq: u64,
    expected_manifest_blake3: [u8; 32],
) -> Result<(), S3nomiError> {
    let owner_bytes = pointer.owner().to_bytes();
    if owner_bytes.len() != ML_DSA_65_PUBKEY_LEN
        || verify_slices_are_equal(&owner_bytes, &root_pubkey.ml_dsa_65_pubkey).is_err()
    {
        return Err(S3nomiError::update_witness_mismatch(
            "Autonomi Pointer witness owner key does not match compiled RELEASE_ROOT_PUBKEY",
        ));
    }

    let expected_addr = root_pubkey.autonomi_pointer_address_bytes();
    if verify_slices_are_equal(&pointer.address(), &expected_addr).is_err() {
        return Err(S3nomiError::update_witness_mismatch(
            "Autonomi Pointer witness address does not derive from RELEASE_ROOT_PUBKEY",
        ));
    }

    let pointer_seq = pointer.counter();
    if pointer_seq > expected_monotonic_seq {
        return Err(S3nomiError::update_rollback_rejected(format!(
            "Autonomi P2P witness advertises newer monotonic_seq {pointer_seq} than HTTP manifest {expected_monotonic_seq} (freeze/rollback attack detected)"
        )));
    }
    if pointer_seq < expected_monotonic_seq {
        return Err(S3nomiError::update_witness_mismatch(format!(
            "Autonomi P2P witness counter {pointer_seq} does not match manifest monotonic_seq {expected_monotonic_seq}"
        )));
    }

    let target = pointer.target();
    if target.kind() != Some(PointerTargetKind::Chunk)
        || verify_slices_are_equal(&target.address, &expected_manifest_blake3).is_err()
    {
        return Err(S3nomiError::update_witness_mismatch(
            "Autonomi P2P witness manifest BLAKE3 digest mismatches HTTPS manifest (CDN equivocation detected)",
        ));
    }

    Ok(())
}

/// Parses and verifies wire-encoded Autonomi `Pointer` bytes against `root_pubkey`,
/// `expected_monotonic_seq`, and `expected_manifest_blake3`.
pub fn verify_autonomi_release_pointer_witness_bytes(
    pointer_wire_bytes: &[u8],
    root_pubkey: &ReleaseRootPubkey,
    expected_monotonic_seq: u64,
    expected_manifest_blake3: [u8; 32],
) -> Result<(), S3nomiError> {
    let pointer = Pointer::from_bytes(pointer_wire_bytes).map_err(|e| {
        S3nomiError::update_witness_mismatch(format!(
            "Autonomi Pointer witness failed wire/ML-DSA-65 verification: {e}"
        ))
    })?;
    verify_autonomi_release_pointer_witness(
        &pointer,
        root_pubkey,
        expected_monotonic_seq,
        expected_manifest_blake3,
    )
}

/// Validates a full manifest fetch URL (HTTPS or loopback HTTP only, no SSRF/userinfo/fragments),
/// returning `(parsed_url, normalized_origin)`.
pub fn validate_manifest_fetch_url(raw_url: &str) -> Result<(url::Url, String), S3nomiError> {
    let trimmed = raw_url.trim();
    if trimmed.is_empty() {
        return Err(S3nomiError::invalid_endpoint(
            "Release manifest URL cannot be empty",
        ));
    }
    if trimmed.contains('\0')
        || trimmed
            .chars()
            .any(|c| c.is_whitespace() || (c as u32) < 0x20 || c == '\x7f')
    {
        return Err(S3nomiError::invalid_endpoint(
            "Release manifest URL cannot contain whitespace or control characters",
        ));
    }
    if trimmed.contains('#') {
        return Err(S3nomiError::invalid_endpoint(
            "Release manifest URL cannot contain a URL fragment",
        ));
    }
    let parsed = url::Url::parse(trimmed)
        .map_err(|e| S3nomiError::invalid_endpoint(format!("Invalid release manifest URL: {e}")))?;
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(S3nomiError::invalid_endpoint(
            "Release manifest URL cannot contain embedded credentials",
        ));
    }
    let Some(host_str) = parsed.host_str() else {
        return Err(S3nomiError::invalid_endpoint(
            "Release manifest URL must include a host",
        ));
    };
    let origin = match parsed.port() {
        Some(port) => format!("{}://{host_str}:{port}", parsed.scheme()),
        None => format!("{}://{host_str}", parsed.scheme()),
    };
    ensure_endpoint_secure_transport(&origin)?;
    Ok((parsed, origin))
}

/// Performs an unauthenticated, redirect-blocked (`Policy::none()`), TLS-PQ-hardened (on
/// `*.s3nomi.net`), bounded (`<= 64 KiB`) `GET` of `release-manifest.v1.json`.
pub fn fetch_release_manifest_bytes_from_url(
    raw_url: &str,
    timeout: Duration,
    cancel_flag: Option<&AtomicBool>,
) -> Result<Vec<u8>, S3nomiError> {
    let (parsed_url, _origin) = validate_manifest_fetch_url(raw_url)?;
    let url_str = parsed_url.as_str();
    let (client, is_strict_pq) = select_shared_client_with_strict_pq_for_endpoint(url_str)?;
    let effective_timeout = if timeout.is_zero() {
        DEFAULT_CONTROL_PLANE_TIMEOUT
    } else {
        timeout
    };

    static UNSET_CANCEL: AtomicBool = AtomicBool::new(false);
    let max_attempts = 3u32;
    for attempt in 1..=max_attempts {
        if cancel_flag.is_some_and(|f| f.load(Ordering::Acquire)) {
            return Err(S3nomiError::cancelled());
        }
        let resp = match client.get(url_str).timeout(effective_timeout).send() {
            Ok(r) => r,
            Err(err) => {
                if cancel_flag.is_some_and(|f| f.load(Ordering::Acquire)) {
                    return Err(S3nomiError::cancelled());
                }
                if let Some(sec_err) =
                    extract_transport_security_error_for_endpoint(&err, is_strict_pq)
                {
                    return Err(sec_err);
                }
                let transient = err.is_connect() || err.is_timeout() || err.is_request();
                if transient && attempt < max_attempts {
                    let backoff_ms = 100u64 * (1 << (attempt - 1));
                    if cancellable_sleep(
                        Duration::from_millis(backoff_ms),
                        cancel_flag.unwrap_or(&UNSET_CANCEL),
                    ) {
                        return Err(S3nomiError::cancelled());
                    }
                    continue;
                }
                let code = if err.is_connect() || err.is_timeout() {
                    S3nomiErrorCode::StreamInterrupted
                } else {
                    S3nomiErrorCode::Internal
                };
                let msg = redact_diagnostic_text(format!("Release manifest GET failed: {err}"));
                return Err(S3nomiError::new(code, msg));
            }
        };

        let status = resp.status();
        let code_u16 = status.as_u16();
        if (300..400).contains(&code_u16) {
            drop(resp);
            return Err(S3nomiError::invalid_endpoint(
                "Security error: HTTP redirect on release manifest fetch is forbidden",
            ));
        }
        if status.is_success() {
            match read_bounded_body_checked(
                resp,
                attempt,
                max_attempts,
                MAX_RELEASE_MANIFEST_JSON_BYTES as u64,
                MAX_RELEASE_MANIFEST_JSON_BYTES,
                "Failed to read release manifest response",
                |declared, limit| match declared {
                    Some(len) => format!(
                        "Release manifest response ({len} bytes) exceeds {limit}-byte safety limit"
                    ),
                    None => format!("Release manifest response exceeds {limit}-byte safety limit"),
                },
            ) {
                RetryDecision::Done(bytes) => return Ok(bytes),
                RetryDecision::Retry => {
                    if attempt < max_attempts {
                        let backoff_ms = 100u64 * (1 << (attempt - 1));
                        if cancellable_sleep(
                            Duration::from_millis(backoff_ms),
                            cancel_flag.unwrap_or(&UNSET_CANCEL),
                        ) {
                            return Err(S3nomiError::cancelled());
                        }
                        continue;
                    }
                    return Err(S3nomiError::stream_interrupted(
                        "Release manifest GET exhausted retry attempts on truncated body",
                    ));
                }
                RetryDecision::Fail(err) => {
                    return Err(match err.code {
                        S3nomiErrorCode::ObjectTooLargeForBuffer => {
                            S3nomiError::update_signature_invalid(err.message)
                        }
                        _ => err,
                    });
                }
            }
        }

        let err_text = read_bounded_error_text(resp, MAX_RELEASE_MANIFEST_JSON_BYTES);
        if S3HttpClient::is_slow_down_response(code_u16, &err_text) && attempt < max_attempts {
            let backoff_ms = 150u64 * (1 << (attempt - 1));
            if cancellable_sleep(
                Duration::from_millis(backoff_ms),
                cancel_flag.unwrap_or(&UNSET_CANCEL),
            ) {
                return Err(S3nomiError::cancelled());
            }
            continue;
        }
        let redacted = redact_diagnostic_text(err_text);
        return Err(S3nomiError::new(
            S3nomiErrorCode::StreamInterrupted,
            format!("Release manifest GET returned HTTP {code_u16}: {redacted}"),
        ));
    }

    Err(S3nomiError::internal(
        "Release manifest GET exhausted retry attempts",
    ))
}

/// Fetches the Autonomi `ML-DSA-65` `Pointer` witness over QUIC (`ant_core::data::Client::pointer_get`)
/// on the bounded OOB Tokio runtime.
pub fn fetch_live_autonomi_pointer_witness(
    pointer_address: [u8; 32],
    bootstrap_source: OobBootstrapSource,
    timeout: Duration,
    require_p2p_witness: bool,
) -> UpdateWitnessFetchResult {
    let proxy_blocks_witness = match &bootstrap_source {
        OobBootstrapSource::LocalDevnet { .. } => {
            crate::s3_utils::privacy_proxy_read_for_endpoint(Some("http://127.0.0.1"))
        }
        OobBootstrapSource::Mainnet | OobBootstrapSource::CustomSeeds(_) => {
            crate::s3_utils::privacy_proxy_read_for_endpoint(None)
        }
    };
    if proxy_blocks_witness {
        return UpdateWitnessFetchResult::Fatal(S3nomiError::new(
            S3nomiErrorCode::OutOfBandUdpBlocked,
            "Direct Autonomi QUIC UDP release witness fetch is blocked while Privacy Proxy Read or proxy mode is active",
        ));
    }
    let effective_timeout = if timeout.is_zero() {
        DEFAULT_WITNESS_QUIC_TIMEOUT
    } else {
        timeout
    };
    let addr = XorName::from(pointer_address);
    let runtime_res = run_on_oob_runtime(async move {
        let pool = global_oob_client_pool();
        let client_res =
            tokio::time::timeout(effective_timeout, pool.get_or_connect(&bootstrap_source)).await;
        let client = match client_res {
            Ok(Ok(c)) => c,
            Ok(Err(e)) => return Err(e),
            Err(_) => {
                return Err(S3nomiError::out_of_band_udp_blocked(
                    "Timed out connecting to Autonomi QUIC peers for release witness",
                ));
            }
        };
        let get_res = tokio::time::timeout(effective_timeout, client.pointer_get(&addr)).await;
        pool.release_client_handle(&bootstrap_source, client);
        match get_res {
            Ok(Ok(opt)) => Ok(opt),
            Ok(Err(ant_core::data::Error::PointerForked(msg))) => {
                Err(S3nomiError::update_witness_mismatch(format!(
                    "Autonomi release witness pointer is forked on the network: {}",
                    redact_diagnostic_text(msg)
                )))
            }
            Ok(Err(ant_core::data::Error::Network(msg)))
            | Ok(Err(ant_core::data::Error::Timeout(msg)))
            | Ok(Err(ant_core::data::Error::InsufficientPeers(msg)))
            | Ok(Err(ant_core::data::Error::CloseGroupShortfall(msg))) => {
                Err(S3nomiError::out_of_band_udp_blocked(format!(
                    "Autonomi QUIC witness unreachable: {}",
                    redact_diagnostic_text(msg)
                )))
            }
            Ok(Err(ant_core::data::Error::Io(e))) => {
                Err(S3nomiError::out_of_band_udp_blocked(format!(
                    "Autonomi QUIC witness I/O error: {}",
                    redact_diagnostic_text(e.to_string())
                )))
            }
            Ok(Err(other)) => Err(S3nomiError::out_of_band_p2p_failed(format!(
                "Autonomi QUIC witness query failed: {}",
                redact_diagnostic_text(other.to_string())
            ))),
            Err(_) => Err(S3nomiError::out_of_band_udp_blocked(
                "Timed out awaiting Autonomi QUIC release witness pointer_get",
            )),
        }
    });

    match runtime_res {
        Ok(Some(pointer)) => UpdateWitnessFetchResult::Pointer(pointer),
        Ok(None) => {
            if require_p2p_witness {
                UpdateWitnessFetchResult::Fatal(S3nomiError::update_witness_mismatch(
                    "Autonomi release witness pointer was not found on P2P network",
                ))
            } else {
                UpdateWitnessFetchResult::UnverifiedNoUdp
            }
        }
        Err(err) if err.code == S3nomiErrorCode::UpdateWitnessMismatch => {
            UpdateWitnessFetchResult::Fatal(err)
        }
        Err(err) => {
            if require_p2p_witness {
                UpdateWitnessFetchResult::Fatal(err)
            } else {
                UpdateWitnessFetchResult::UnverifiedNoUdp
            }
        }
    }
}

/// Checks for application updates with injectable manifest + witness transports (for deterministic
/// unit testing of all witness, rollback, freeze, and equivocation paths).
#[allow(clippy::too_many_arguments)]
pub fn check_for_app_updates_with_transport<FM, FW>(
    manifest_url: &str,
    root_pubkey: &ReleaseRootPubkey,
    persisted_max_seen_seq: u64,
    now_unix: u64,
    privacy_proxy_read: bool,
    require_p2p_witness: bool,
    fetch_manifest: FM,
    fetch_witness: FW,
) -> Result<UpdateCheckOutcome, S3nomiError>
where
    FM: FnOnce(&str) -> Result<Vec<u8>, S3nomiError>,
    FW: FnOnce([u8; 32]) -> UpdateWitnessFetchResult,
{
    check_for_app_updates_for_target_with_transport(
        manifest_url,
        current_platform_target_key(),
        root_pubkey,
        persisted_max_seen_seq,
        now_unix,
        privacy_proxy_read,
        require_p2p_witness,
        fetch_manifest,
        fetch_witness,
    )
}

/// Checks for application updates for an explicit `platform_target_key` with injectable manifest
/// and witness transports.
#[allow(clippy::too_many_arguments)]
pub fn check_for_app_updates_for_target_with_transport<FM, FW>(
    manifest_url: &str,
    platform_target_key: &str,
    root_pubkey: &ReleaseRootPubkey,
    persisted_max_seen_seq: u64,
    now_unix: u64,
    privacy_proxy_read: bool,
    require_p2p_witness: bool,
    fetch_manifest: FM,
    fetch_witness: FW,
) -> Result<UpdateCheckOutcome, S3nomiError>
where
    FM: FnOnce(&str) -> Result<Vec<u8>, S3nomiError>,
    FW: FnOnce([u8; 32]) -> UpdateWitnessFetchResult,
{
    let (parsed_url, _origin) = validate_manifest_fetch_url(manifest_url)?;
    let raw_manifest = fetch_manifest(parsed_url.as_str())?;
    let verified = verify_release_manifest_bytes_with_root(
        &raw_manifest,
        root_pubkey,
        persisted_max_seen_seq,
        now_unix,
        false,
    )?;

    let witness_disposition = verify_manifest_witness_with_transport(
        &verified,
        root_pubkey,
        privacy_proxy_read,
        require_p2p_witness,
        fetch_witness,
    )?;

    let target_key = platform_target_key.to_string();
    let target_entry = resolve_manifest_target_for_key(&verified.manifest.targets, &target_key)
        .map(|(_, entry)| entry.clone());

    Ok(UpdateCheckOutcome {
        verified,
        witness_disposition,
        target_key,
        target_entry,
    })
}

fn verify_manifest_witness_with_transport<FW>(
    verified: &VerifiedReleaseManifest,
    root_pubkey: &ReleaseRootPubkey,
    privacy_proxy_read: bool,
    require_p2p_witness: bool,
    fetch_witness: FW,
) -> Result<WitnessDisposition, S3nomiError>
where
    FW: FnOnce([u8; 32]) -> UpdateWitnessFetchResult,
{
    if privacy_proxy_read {
        if require_p2p_witness {
            return Err(S3nomiError::out_of_band_udp_blocked(
                "Privacy Proxy Read is active; cannot perform required direct Autonomi P2P pointer witness check",
            ));
        }
        Ok(WitnessDisposition::SkippedPrivacyProxy)
    } else {
        let pointer_addr = root_pubkey.autonomi_pointer_address_bytes();
        match fetch_witness(pointer_addr) {
            UpdateWitnessFetchResult::Pointer(pointer) => {
                verify_autonomi_release_pointer_witness(
                    &pointer,
                    root_pubkey,
                    verified.manifest.monotonic_seq,
                    verified.manifest_blake3,
                )?;
                Ok(WitnessDisposition::VerifiedP2p)
            }
            UpdateWitnessFetchResult::UnverifiedNoUdp => {
                if require_p2p_witness {
                    return Err(S3nomiError::out_of_band_udp_blocked(
                        "Autonomi P2P witness could not be reached over UDP QUIC",
                    ));
                }
                Ok(WitnessDisposition::UnverifiedNoUdp)
            }
            UpdateWitnessFetchResult::Fatal(err) => Err(err),
        }
    }
}

/// Complete verified outcome returned by [`download_and_stage_verified_android_apk_update`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DownloadedAndroidApkOutcome {
    pub verified: VerifiedReleaseManifest,
    pub witness_disposition: WitnessDisposition,
    pub staged: StagedAndroidApkUpdate,
}

/// Resolves and validates a sibling Android `.apk` download URL relative to `manifest_url`,
/// enforcing single-component `.apk` filename hygiene, HTTPS-or-loopback SSRF rules, no URL
/// credentials/fragments/queries, and identical `scheme://host:port` origin with `manifest_url`.
pub fn resolve_release_artifact_download_url(
    manifest_url: &str,
    filename: &str,
) -> Result<String, S3nomiError> {
    let (parsed_manifest_url, manifest_origin) = validate_manifest_fetch_url(manifest_url)?;

    if filename.is_empty()
        || filename.contains(['#', '?', '%'])
        || filename.chars().any(char::is_whitespace)
    {
        return Err(S3nomiError::update_archive_tampered(
            "Release artifact filename contains unsafe URL characters",
        ));
    }
    if !filename.to_ascii_lowercase().ends_with(".apk") {
        return Err(S3nomiError::update_archive_tampered(format!(
            "Android APK download target filename '{filename}' must end with '.apk'"
        )));
    }
    let norm = normalize_archive_relative_path(filename, false)?.ok_or_else(|| {
        S3nomiError::update_archive_tampered("Android APK download target filename cannot be '.'")
    })?;
    if norm.components().count() != 1 {
        return Err(S3nomiError::update_archive_tampered(format!(
            "Android APK download target filename '{filename}' must be a single path component"
        )));
    }

    let joined = parsed_manifest_url.join(filename).map_err(|e| {
        S3nomiError::invalid_endpoint(format!(
            "Failed resolving Android APK download URL from manifest URL: {e}"
        ))
    })?;
    let (validated_artifact_url, artifact_origin) = validate_manifest_fetch_url(joined.as_str())?;
    if validated_artifact_url.query().is_some() {
        return Err(S3nomiError::invalid_endpoint(
            "Resolved Android APK download URL cannot contain a query string",
        ));
    }
    let same_origin_tuple = (
        validated_artifact_url.scheme(),
        validated_artifact_url.host_str(),
        validated_artifact_url.port_or_known_default(),
    ) == (
        parsed_manifest_url.scheme(),
        parsed_manifest_url.host_str(),
        parsed_manifest_url.port_or_known_default(),
    );
    if artifact_origin != manifest_origin || !same_origin_tuple {
        return Err(S3nomiError::invalid_endpoint(
            "Security error: Android APK download URL origin does not match release manifest origin",
        ));
    }
    Ok(validated_artifact_url.to_string())
}

pub(crate) fn open_verified_apk_http_stream(
    artifact_url: &str,
    target_entry: &ReleaseTargetEntry,
    cancel_flag: Option<&AtomicBool>,
) -> Result<reqwest::blocking::Response, S3nomiError> {
    if cancel_flag.is_some_and(|f| f.load(Ordering::Acquire)) {
        return Err(S3nomiError::cancelled());
    }
    let (validated_url, _origin) = validate_manifest_fetch_url(artifact_url)?;
    let url_str = validated_url.as_str();
    let (client, is_strict_pq) = select_shared_client_with_strict_pq_for_endpoint(url_str)?;

    let resp = match client
        .get(url_str)
        .timeout(DEFAULT_APK_DOWNLOAD_TIMEOUT)
        .send()
    {
        Ok(r) => r,
        Err(err) => {
            if cancel_flag.is_some_and(|f| f.load(Ordering::Acquire)) {
                return Err(S3nomiError::cancelled());
            }
            if let Some(sec_err) = extract_transport_security_error_for_endpoint(&err, is_strict_pq)
            {
                return Err(sec_err);
            }
            let msg = redact_diagnostic_text(format!("Android APK download GET failed: {err}"));
            return Err(S3nomiError::stream_interrupted(msg));
        }
    };

    let status = resp.status();
    let code_u16 = status.as_u16();
    if (300..400).contains(&code_u16) {
        drop(resp);
        return Err(S3nomiError::invalid_endpoint(
            "Security error: HTTP redirect on Android APK download is forbidden",
        ));
    }
    if !status.is_success() {
        let err_text = read_bounded_error_text(resp, MAX_RELEASE_MANIFEST_JSON_BYTES);
        let redacted = redact_diagnostic_text(err_text);
        return Err(S3nomiError::stream_interrupted(format!(
            "Android APK download GET returned HTTP {code_u16}: {redacted}"
        )));
    }
    if let Some(declared_len) = resp.content_length() {
        if declared_len != target_entry.size {
            drop(resp);
            return Err(S3nomiError::update_archive_tampered(format!(
                "Android APK HTTP Content-Length ({declared_len} bytes) does not match signed manifest size ({} bytes)",
                target_entry.size
            )));
        }
    }
    Ok(resp)
}

/// Downloads, cross-witnesses, and stages an Android `.apk` update with injectable manifest,
/// witness, and `.apk` byte-stream transports (for deterministic unit testing of rollback,
/// witness equivocation, redirect, and archive tamper paths).
#[allow(clippy::too_many_arguments)]
pub fn download_and_stage_verified_android_apk_update_with_transport<FM, FW, FA, R>(
    manifest_url: &str,
    target_key: &str,
    staging_root: &Path,
    root_pubkey: &ReleaseRootPubkey,
    persisted_max_seen_seq: u64,
    now_unix: u64,
    privacy_proxy_read: bool,
    require_p2p_witness: bool,
    cancel_flag: Option<&AtomicBool>,
    fetch_manifest: FM,
    fetch_witness: FW,
    open_apk_stream: FA,
) -> Result<DownloadedAndroidApkOutcome, S3nomiError>
where
    FM: FnOnce(&str) -> Result<Vec<u8>, S3nomiError>,
    FW: FnOnce([u8; 32]) -> UpdateWitnessFetchResult,
    FA: FnOnce(&str, &ReleaseTargetEntry) -> Result<R, S3nomiError>,
    R: std::io::Read,
{
    if cancel_flag.is_some_and(|f| f.load(Ordering::Acquire)) {
        return Err(S3nomiError::cancelled());
    }
    let (parsed_url, _origin) = validate_manifest_fetch_url(manifest_url)?;
    let raw_manifest = fetch_manifest(parsed_url.as_str())?;
    let verified = verify_release_manifest_bytes_with_root(
        &raw_manifest,
        root_pubkey,
        persisted_max_seen_seq,
        now_unix,
        true,
    )?;

    let witness_disposition = verify_manifest_witness_with_transport(
        &verified,
        root_pubkey,
        privacy_proxy_read,
        require_p2p_witness,
        fetch_witness,
    )?;

    let (_resolved_key, target_entry) =
        resolve_manifest_target_for_key(&verified.manifest.targets, target_key).ok_or_else(
            || {
                S3nomiError::not_found(format!(
                    "Signed release manifest does not contain Android APK target '{target_key}'"
                ))
            },
        )?;
    let artifact_url =
        resolve_release_artifact_download_url(parsed_url.as_str(), &target_entry.filename)?;
    let apk_reader = open_apk_stream(&artifact_url, target_entry)?;

    let staged = stage_verified_apk_update_from_reader(
        apk_reader,
        &verified,
        target_key,
        staging_root,
        cancel_flag,
    )?;

    Ok(DownloadedAndroidApkOutcome {
        verified,
        witness_disposition,
        staged,
    })
}

/// Re-fetches and verifies the 2-of-2 (`Ed25519 + FIPS 204 ML-DSA-65`) signed release manifest
/// requiring a strictly newer `monotonic_seq`, cross-verifies the live Autonomi `Pointer` witness
/// over QUIC (unless `privacy_proxy_read` is enabled), streams the origin-bound `.apk` over the
/// redirect-blocked (`Policy::none()`) HTTPS client (`300s` transfer timeout) directly into
/// [`stage_verified_apk_update_from_reader`], and monotonically advances the persisted
/// `monotonic_seq` anti-rollback floor on success.
pub fn download_and_stage_verified_android_apk_update(
    manifest_url_override: Option<&str>,
    staging_root: &Path,
    custom_oob_seeds: &[String],
    privacy_proxy_read: bool,
    require_p2p_witness: bool,
    cancel_flag: Option<&AtomicBool>,
) -> Result<DownloadedAndroidApkOutcome, S3nomiError> {
    let manifest_url = manifest_url_override
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(s3nomi_loader_verify::DEFAULT_RELEASE_MANIFEST_URL);

    let (_parsed_url, origin) = validate_manifest_fetch_url(manifest_url)?;
    let bootstrap_source =
        OobBootstrapSource::from_endpoint_and_custom_seeds(Some(&origin), custom_oob_seeds)?;
    let now_unix = (crate::utc_time::now_unix_millis().max(0) as u64) / 1_000;
    let persisted_seq = export_persisted_updater_max_seq();
    let target_key = current_android_apk_target_key();

    let outcome = download_and_stage_verified_android_apk_update_with_transport(
        manifest_url,
        target_key,
        staging_root,
        &RELEASE_ROOT_PUBKEY,
        persisted_seq,
        now_unix,
        privacy_proxy_read,
        require_p2p_witness,
        cancel_flag,
        |url| {
            fetch_release_manifest_bytes_from_url(url, DEFAULT_CONTROL_PLANE_TIMEOUT, cancel_flag)
        },
        |addr| {
            fetch_live_autonomi_pointer_witness(
                addr,
                bootstrap_source,
                DEFAULT_WITNESS_QUIC_TIMEOUT,
                require_p2p_witness,
            )
        },
        |artifact_url, target_entry| {
            open_verified_apk_http_stream(artifact_url, target_entry, cancel_flag)
        },
    )?;

    restore_persisted_updater_max_seq(outcome.verified.next_persisted_max_seen_seq);
    Ok(outcome)
}

/// Checks for application updates from `manifest_url_override` (defaulting to
/// [`s3nomi_loader_verify::DEFAULT_RELEASE_MANIFEST_URL`]), verifies both offline `Ed25519 +
/// ML-DSA-65` signatures against [`RELEASE_ROOT_PUBKEY`], enforces TUF anti-rollback & anti-freeze
/// checks, cross-verifies the Autonomi `Pointer` witness over QUIC when `privacy_proxy_read ==
/// false`, and monotonically advances the process persisted `monotonic_seq` floor on success.
pub fn check_for_app_updates(
    manifest_url_override: Option<&str>,
    custom_oob_seeds: &[String],
    privacy_proxy_read: bool,
    require_p2p_witness: bool,
    cancel_flag: Option<&AtomicBool>,
) -> Result<UpdateCheckOutcome, S3nomiError> {
    let manifest_url = manifest_url_override
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(s3nomi_loader_verify::DEFAULT_RELEASE_MANIFEST_URL);

    let (_parsed_url, origin) = validate_manifest_fetch_url(manifest_url)?;
    let bootstrap_source =
        OobBootstrapSource::from_endpoint_and_custom_seeds(Some(&origin), custom_oob_seeds)?;
    let now_unix = (crate::utc_time::now_unix_millis().max(0) as u64) / 1_000;
    let persisted_seq = export_persisted_updater_max_seq();

    let outcome = check_for_app_updates_with_transport(
        manifest_url,
        &RELEASE_ROOT_PUBKEY,
        persisted_seq,
        now_unix,
        privacy_proxy_read,
        require_p2p_witness,
        |url| {
            fetch_release_manifest_bytes_from_url(url, DEFAULT_CONTROL_PLANE_TIMEOUT, cancel_flag)
        },
        |addr| {
            fetch_live_autonomi_pointer_witness(
                addr,
                bootstrap_source,
                DEFAULT_WITNESS_QUIC_TIMEOUT,
                require_p2p_witness,
            )
        },
    )?;

    restore_persisted_updater_max_seq(outcome.verified.next_persisted_max_seen_seq);
    Ok(outcome)
}

/// Canonical inner relative paths recognized when auto-discovering the CLI executable inside a
/// `s3nomi-cli-*` release archive.
pub const CANONICAL_CLI_ARCHIVE_INNER_PATHS: &[&str] = &[
    "bin/s3nomi-cli",
    "s3nomi-cli",
    "bin/s3nomi-cli.exe",
    "s3nomi-cli.exe",
];

const MAX_INSPECT_TAR_STREAM_OVERHEAD_BYTES: u64 = 4 * 1024 * 1024;
const MAX_INSPECT_ARCHIVE_FILE_BYTES: u64 = 512 * 1024 * 1024;

/// Verified inner executable metadata discovered by bounded stream inspection of a release archive.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InspectedInnerBinary {
    pub rel_path: String,
    pub blake3_hex: String,
    pub size: u64,
}

struct BoundedInspectReader<R> {
    inner: R,
    bytes_read: u64,
    max_bytes: u64,
}

impl<R: Read> BoundedInspectReader<R> {
    fn new(inner: R, max_bytes: u64) -> Self {
        Self {
            inner,
            bytes_read: 0,
            max_bytes,
        }
    }
}

impl<R: Read> Read for BoundedInspectReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let remaining = self
            .max_bytes
            .saturating_add(1)
            .saturating_sub(self.bytes_read);
        if remaining == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "Decompressed archive stream exceeded safety budget",
            ));
        }
        let want = (buf.len() as u64).min(remaining) as usize;
        let n = self.inner.read(&mut buf[..want])?;
        self.bytes_read = self.bytes_read.saturating_add(n as u64);
        if self.bytes_read > self.max_bytes {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "Decompressed archive stream exceeded safety budget",
            ));
        }
        Ok(n)
    }
}

fn rel_path_to_canonical_slash(rel: &Path) -> String {
    rel.components()
        .filter_map(|c| c.as_os_str().to_str())
        .collect::<Vec<_>>()
        .join("/")
}

struct ArchiveInspectTracker {
    entry_count: usize,
    total_bytes: u64,
    seen_paths: HashSet<String>,
    seen_lower_paths: HashSet<String>,
    expected_rel: Option<String>,
    matched: Option<InspectedInnerBinary>,
    scratch: Vec<u8>,
}

impl ArchiveInspectTracker {
    fn new(expected_rel: Option<String>) -> Self {
        Self {
            entry_count: 0,
            total_bytes: 0,
            seen_paths: HashSet::new(),
            seen_lower_paths: HashSet::new(),
            expected_rel,
            matched: None,
            scratch: vec![0u8; 64 * 1024],
        }
    }

    fn bump_entry(&mut self) -> Result<(), S3nomiError> {
        self.entry_count = self.entry_count.saturating_add(1);
        if self.entry_count > MAX_UPDATE_ARCHIVE_ENTRIES {
            return Err(S3nomiError::update_archive_tampered(format!(
                "Release archive exceeds maximum {MAX_UPDATE_ARCHIVE_ENTRIES} entries"
            )));
        }
        Ok(())
    }

    fn register_path(&mut self, canonical: &str) -> Result<(), S3nomiError> {
        let lower = canonical.to_ascii_lowercase();
        if !self.seen_paths.insert(canonical.to_string()) || !self.seen_lower_paths.insert(lower) {
            return Err(S3nomiError::update_archive_tampered(format!(
                "Release archive contains duplicate or case-colliding path '{canonical}'"
            )));
        }
        Ok(())
    }

    fn is_target_binary(&self, canonical: &str) -> bool {
        match self.expected_rel {
            Some(ref expected) => canonical == expected,
            None => CANONICAL_CLI_ARCHIVE_INNER_PATHS.contains(&canonical),
        }
    }

    fn consume_regular_file<R: Read>(
        &mut self,
        canonical: &str,
        declared_size: u64,
        reader: &mut R,
    ) -> Result<(), S3nomiError> {
        self.register_path(canonical)?;
        if declared_size > MAX_UPDATE_EXTRACTED_BYTES {
            return Err(S3nomiError::update_archive_tampered(format!(
                "Release archive entry '{canonical}' exceeds maximum extracted byte budget"
            )));
        }
        let is_match = self.is_target_binary(canonical);
        if is_match && self.matched.is_some() {
            return Err(S3nomiError::update_archive_tampered(format!(
                "Release archive contains duplicate matching CLI binary '{canonical}'"
            )));
        }

        let mut hasher = is_match.then(blake3::Hasher::new);
        let mut entry_bytes = 0u64;
        loop {
            let n = reader.read(&mut self.scratch).map_err(|e| {
                S3nomiError::update_archive_tampered(format!(
                    "Failed reading release archive entry '{canonical}': {e}"
                ))
            })?;
            if n == 0 {
                break;
            }
            let chunk_len = n as u64;
            entry_bytes = entry_bytes.saturating_add(chunk_len);
            self.total_bytes = self.total_bytes.saturating_add(chunk_len);
            if entry_bytes > declared_size || self.total_bytes > MAX_UPDATE_EXTRACTED_BYTES {
                return Err(S3nomiError::update_archive_tampered(format!(
                    "Release archive entry '{canonical}' exceeded declared or total safety byte limit"
                )));
            }
            if let Some(ref mut h) = hasher {
                h.update(&self.scratch[..n]);
            }
        }
        if entry_bytes != declared_size {
            return Err(S3nomiError::update_archive_tampered(format!(
                "Release archive entry '{canonical}' size mismatch (declared {declared_size}, read {entry_bytes})"
            )));
        }
        if let Some(h) = hasher {
            if entry_bytes == 0 {
                return Err(S3nomiError::update_archive_tampered(format!(
                    "Matched inner binary '{canonical}' inside release archive is empty"
                )));
            }
            self.matched = Some(InspectedInnerBinary {
                rel_path: canonical.to_string(),
                blake3_hex: hex::encode(h.finalize().as_bytes()),
                size: entry_bytes,
            });
        }
        Ok(())
    }

    fn finish(self, filename: &str) -> Result<InspectedInnerBinary, S3nomiError> {
        self.matched.ok_or_else(|| {
            let expected_desc = self
                .expected_rel
                .unwrap_or_else(|| CANONICAL_CLI_ARCHIVE_INNER_PATHS.join(" | "));
            S3nomiError::update_archive_tampered(format!(
                "Release archive '{filename}' does not contain expected inner binary ({expected_desc})"
            ))
        })
    }
}

fn inspect_tar_gz_archive(
    file: std::fs::File,
    tracker: &mut ArchiveInspectTracker,
) -> Result<(), S3nomiError> {
    let gz = GzDecoder::new(BufReader::new(file));
    let bounded = BoundedInspectReader::new(
        gz,
        MAX_UPDATE_EXTRACTED_BYTES.saturating_add(MAX_INSPECT_TAR_STREAM_OVERHEAD_BYTES),
    );
    let mut archive = tar::Archive::new(bounded);
    let entries = archive.entries().map_err(|e| {
        S3nomiError::update_archive_tampered(format!("Malformed tar.gz release archive: {e}"))
    })?;

    for entry_res in entries {
        tracker.bump_entry()?;
        let mut entry = entry_res.map_err(|e| {
            S3nomiError::update_archive_tampered(format!("Malformed tar.gz entry: {e}"))
        })?;
        let entry_type = entry.header().entry_type();
        let is_dir = match entry_type {
            tar::EntryType::Regular => false,
            tar::EntryType::Directory => true,
            tar::EntryType::Symlink => {
                return Err(S3nomiError::update_archive_tampered(
                    "Refusing symlink entry inside release tar.gz archive",
                ));
            }
            tar::EntryType::Link => {
                return Err(S3nomiError::update_archive_tampered(
                    "Refusing hardlink entry inside release tar.gz archive",
                ));
            }
            tar::EntryType::Char | tar::EntryType::Block | tar::EntryType::Fifo => {
                return Err(S3nomiError::update_archive_tampered(
                    "Refusing device/FIFO node inside release tar.gz archive",
                ));
            }
            other => {
                return Err(S3nomiError::update_archive_tampered(format!(
                    "Refusing unsupported tar entry type {other:?} inside release archive"
                )));
            }
        };
        match entry.header().link_name() {
            Ok(None) => {}
            Ok(Some(_)) | Err(_) => {
                return Err(S3nomiError::update_archive_tampered(
                    "Refusing tar entry with non-empty link_name",
                ));
            }
        }
        let mode = entry.header().mode().map_err(|e| {
            S3nomiError::update_archive_tampered(format!("Invalid tar mode field: {e}"))
        })?;
        let file_type_bits = mode & 0o170000;
        if file_type_bits != 0 {
            if is_dir && file_type_bits != 0o040000 {
                return Err(S3nomiError::update_archive_tampered(
                    "Refusing tar directory entry with non-directory mode bits",
                ));
            }
            if !is_dir && file_type_bits != 0o100000 {
                return Err(S3nomiError::update_archive_tampered(
                    "Refusing tar regular entry with special file mode bits",
                ));
            }
        }
        let raw_path = entry
            .path()
            .map_err(|e| {
                S3nomiError::update_archive_tampered(format!("Malformed tar entry path: {e}"))
            })?
            .to_str()
            .ok_or_else(|| {
                S3nomiError::update_archive_tampered("Refusing non-UTF-8 tar entry path")
            })?
            .to_string();
        let Some(rel_path) = normalize_archive_relative_path(&raw_path, is_dir)? else {
            continue;
        };
        let canonical = rel_path_to_canonical_slash(&rel_path);
        if is_dir {
            tracker.register_path(&canonical)?;
        } else {
            let declared_size = entry.header().size().map_err(|e| {
                S3nomiError::update_archive_tampered(format!("Malformed tar entry size: {e}"))
            })?;
            tracker.consume_regular_file(&canonical, declared_size, &mut entry)?;
        }
    }
    Ok(())
}

fn inspect_zip_archive(
    file: std::fs::File,
    archive_wire_size: u64,
    tracker: &mut ArchiveInspectTracker,
) -> Result<(), S3nomiError> {
    let mut archive = ZipArchive::new(file).map_err(|e| {
        S3nomiError::update_archive_tampered(format!("Malformed ZIP release archive: {e}"))
    })?;
    if archive.len() > MAX_UPDATE_ARCHIVE_ENTRIES {
        return Err(S3nomiError::update_archive_tampered(format!(
            "Release ZIP archive exceeds maximum {MAX_UPDATE_ARCHIVE_ENTRIES} entries"
        )));
    }
    for idx in 0..archive.len() {
        tracker.bump_entry()?;
        let mut zfile = archive.by_index(idx).map_err(|e| {
            S3nomiError::update_archive_tampered(format!("Malformed ZIP entry #{idx}: {e}"))
        })?;
        if zfile.encrypted() {
            return Err(S3nomiError::update_archive_tampered(
                "Refusing encrypted entry inside release ZIP archive",
            ));
        }
        if zfile.is_symlink() {
            return Err(S3nomiError::update_archive_tampered(
                "Refusing symlink entry inside release ZIP archive",
            ));
        }
        let raw_high_mode = zfile.external_attributes() >> 16;
        let unix_mode = if (raw_high_mode & 0o170000) != 0 {
            Some(raw_high_mode)
        } else {
            zfile.unix_mode()
        };
        if let Some(mode) = unix_mode {
            let file_type_bits = mode & 0o170000;
            if file_type_bits != 0 {
                if zfile.is_dir() && file_type_bits != 0o040000 {
                    return Err(S3nomiError::update_archive_tampered(
                        "Refusing ZIP directory entry with non-directory Unix mode",
                    ));
                }
                if !zfile.is_dir() && file_type_bits != 0o100000 {
                    return Err(S3nomiError::update_archive_tampered(
                        "Refusing ZIP file entry with special Unix mode bits",
                    ));
                }
            }
        }
        if zfile.compressed_size() > archive_wire_size {
            return Err(S3nomiError::update_archive_tampered(
                "ZIP entry compressed size exceeds archive file size",
            ));
        }
        let raw_name = zfile
            .name()
            .map_err(|e| {
                S3nomiError::update_archive_tampered(format!("Non-UTF-8 ZIP entry name: {e}"))
            })?
            .into_owned();
        let is_dir = zfile.is_dir();
        let Some(rel_path) = normalize_archive_relative_path(&raw_name, is_dir)? else {
            continue;
        };
        let canonical = rel_path_to_canonical_slash(&rel_path);
        if is_dir {
            tracker.register_path(&canonical)?;
        } else {
            let declared_size = zfile.size();
            tracker.consume_regular_file(&canonical, declared_size, &mut zfile)?;
        }
    }
    Ok(())
}

/// Safely stream-inspects a `s3nomi-cli-*` `.tar.gz`/`.tgz` or `.zip` archive with bounded
/// decompression limits, symlink/special-entry rejection, and path-traversal guards.
///
/// When `expected_rel_path` is `None`, matches exactly one canonical CLI binary path from
/// [`CANONICAL_CLI_ARCHIVE_INNER_PATHS`]. When `Some(rel)`, matches strictly that normalized
/// relative path.
pub fn inspect_release_archive_inner_binary(
    archive_path: &Path,
    filename: &str,
    expected_rel_path: Option<&str>,
) -> Result<InspectedInnerBinary, S3nomiError> {
    let normalized_expected = match expected_rel_path {
        Some(raw) => {
            let norm = normalize_archive_relative_path(raw, false)?.ok_or_else(|| {
                S3nomiError::update_archive_tampered("Expected inner_binary_rel_path cannot be '.'")
            })?;
            Some(rel_path_to_canonical_slash(&norm))
        }
        None => None,
    };

    let path_str = archive_path
        .to_str()
        .ok_or_else(|| S3nomiError::filesystem_security("Archive path contains invalid UTF-8"))?;
    let (file, wire_size) = crate::fs_security::open_verified_regular_file_read(
        path_str,
        MAX_INSPECT_ARCHIVE_FILE_BYTES,
    )?;

    let mut tracker = ArchiveInspectTracker::new(normalized_expected);
    let lower = filename.to_ascii_lowercase();
    if lower.ends_with(".tar.gz") || lower.ends_with(".tgz") {
        inspect_tar_gz_archive(file, &mut tracker)?;
    } else if lower.ends_with(".zip") {
        inspect_zip_archive(file, wire_size, &mut tracker)?;
    } else {
        return Err(S3nomiError::update_archive_tampered(format!(
            "Unsupported archive format for inner binary inspection: '{filename}'"
        )));
    }
    tracker.finish(filename)
}
