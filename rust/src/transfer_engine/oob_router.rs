//! Out-of-Band Autonomi P2P Read Router, Prefix Manifest Hydrator, Raw-Ciphertext HTTP Fallback
//! Helpers, and `wasm32` Opaque Frame Processor (`34.4`).
//!
//! Enforces **Out-of-Band First** across all 6 platforms (`Linux`, `macOS`, `Windows`, `iOS`,
//! `Android`, `Web`), falling back to `S3HttpClient` HTTP `Range` / `GET` **strictly and
//! exclusively** when:
//! 1. `HEAD` / `/_s3nomi/manifest` confirms the object is genuinely still `"spooled"` on gateway
//!    NVMe (no `autonomi://` `DataMap` yet) -> increments `gateway_spooled_fallbacks`; OR
//! 2. 100% of UDP QUIC / WebRTC Direct bootstrap peers fail handshake (`OutOfBandUdpBlocked`) ->
//!    increments `gateway_udp_blocked_fallbacks`.

use super::context::{
    diagnose_object_decryption_error, prepare_download_target_for_mode,
    prepare_download_target_for_mode_with_wire, resolve_wire_object_key_in_state,
    session_master_key_if_siv_needed, validate_single_file_download_key, PreparedDownloadTarget,
};
use super::datamap_sync::resolve_coordinates_with_bind_for_prefix_remote;
use super::single_transfer::ensure_download_fits_in_memory;
use super::vault_epoch::{
    lookup_object_s3n_bind, record_object_s3n_bind, verify_object_s3n_bind_header,
    ObjectBindCheckContext,
};
use crate::api::client::metrics::ObjectMetadata;
use crate::api::client::session::S3nomiSession;
use crate::api::payload::S3nomiPayload;
use crate::crypto_v3::{
    decode_wire_key_siv_or_cleartext, encrypt_siv_listing_prefix, try_grow_zeroizing_exact,
    EnvelopeHeaderV3, StreamDecryptorV3, V3WireLayout, ENVELOPE_HEADER_LEN, ENVELOPE_OVERHEAD_LEN,
    STREAM_CHUNK_PLAIN_LEN, STREAM_FRAME_WIRE_LEN,
};
use crate::errors::{S3nomiError, S3nomiErrorCode};
use crate::local_profile::ProfilePathMode;
use crate::oob_read::{ensure_leading_v3_magic, verify_raw_ciphertext_blake3_etag};
use crate::s3_client::{ResolvedObjectCoordinates, S3HttpClient};
#[cfg(not(target_arch = "wasm32"))]
use crate::s3_utils::sanitize_download_filename;
use crate::s3_utils::{
    is_committed_datamap, is_reserved_vault_sentinel_key, normalize_etag, normalize_listing_prefix,
    normalize_manifest_datamap,
};
use crate::session_core::OobReadTelemetry;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use zeroize::{Zeroize, Zeroizing};

/// Cross-target coordinate tuple resolved for an Out-of-Band read (`34.4`).
#[derive(Clone, PartialEq, Eq)]
pub struct RoutedOobCoordinates {
    pub datamap: String,
    pub batch_offset: u64,
    pub file_length: u64,
    pub etag: Option<String>,
    pub s3n_bind: Option<String>,
}

impl std::fmt::Debug for RoutedOobCoordinates {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RoutedOobCoordinates")
            .field("datamap_committed", &is_committed_datamap(&self.datamap))
            .field("datamap_len", &self.datamap.len())
            .field("batch_offset", &self.batch_offset)
            .field("file_length", &self.file_length)
            .field("etag", &self.etag)
            .field("s3n_bind_present", &self.s3n_bind.is_some())
            .finish()
    }
}

impl From<&ResolvedObjectCoordinates> for RoutedOobCoordinates {
    fn from(c: &ResolvedObjectCoordinates) -> Self {
        let clean_etag = normalize_etag(&c.etag);
        Self {
            datamap: normalize_manifest_datamap(&c.data_map),
            batch_offset: c.batch_offset,
            file_length: c.file_length,
            etag: (!clean_etag.is_empty()).then_some(clean_etag),
            s3n_bind: c
                .s3n_bind
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(|s| s.to_ascii_lowercase()),
        }
    }
}

#[cfg(not(target_arch = "wasm32"))]
impl From<&RoutedOobCoordinates> for crate::oob_read::OobObjectCoordinates {
    fn from(c: &RoutedOobCoordinates) -> Self {
        Self {
            datamap: c.datamap.clone(),
            batch_offset: c.batch_offset,
            file_length: c.file_length,
            etag: c.etag.clone(),
        }
    }
}

/// Internal read routing decision produced by [`resolve_read_route_for_session`].
#[allow(clippy::large_enum_variant)]
pub enum ObjectReadRoutePlan {
    CommittedOob {
        target_bucket: String,
        clean_key: String,
        wire_key: String,
        recovery_alt_bind_key: Option<String>,
        effective_tenant: String,
        coords: RoutedOobCoordinates,
        custom_seeds: Vec<String>,
        /// Present when connected to an S3 gateway (permitting fallback strictly on
        /// `OutOfBandUdpBlocked`); `None` in Read-Only Offline Recovery mode.
        fallback_target: Option<PreparedDownloadTarget>,
        cancel_flag: Arc<AtomicBool>,
        telemetry: Arc<OobReadTelemetry>,
    },
    /// Object-blind HTTPS chunk streaming via `GET /_s3nomi/chunks/{xorname_hex}` (used for
    /// `Privacy Proxy Read` and `OutOfBandUdpBlocked` fallback on committed objects, especially
    /// `s3dm1:` tenant-sealed DataMaps where server-decrypted `GetObject` returns `403`).
    BlindGatewayChunks {
        target_bucket: String,
        clean_key: String,
        wire_key: String,
        recovery_alt_bind_key: Option<String>,
        effective_tenant: String,
        coords: RoutedOobCoordinates,
        http_client: S3HttpClient,
        /// Present ONLY for unsealed `autonomi://` coordinates so older gateways without
        /// `/_s3nomi/chunks/` can fall back to legacy `GetObject`; strictly `None` for `s3dm1:`
        /// tenant-sealed objects so `GetObject` is never called.
        legacy_get_object_fallback: Option<PreparedDownloadTarget>,
        cancel_flag: Arc<AtomicBool>,
        telemetry: Arc<OobReadTelemetry>,
    },
    HttpGatewayFallback {
        target: PreparedDownloadTarget,
        wire_key: String,
        recovery_alt_bind_key: Option<String>,
        effective_tenant: String,
        expected_etag: Option<String>,
    },
}

/// Route classification returned to Dart Web (`web_stream_downloads.dart` / `web_oob_stream_pump.dart`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WebObjectReadRouteKind {
    CommittedOob,
    GatewaySpooled,
    GatewayUdpBlocked,
    BlindGatewayChunks,
}

/// Resolved Web read plan telling `web_oob_stream_pump.dart` whether to stream via `web/pkg-oob/`
/// (`CommittedOob`), via object-blind `GET /_s3nomi/chunks/{xorname}` (`BlindGatewayChunks`), or
/// fall back to HTTP `Range` (`GatewaySpooled` / `GatewayUdpBlocked`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WebObjectReadPlan {
    pub route: WebObjectReadRouteKind,
    pub target_bucket: String,
    pub clean_key: String,
    pub datamap: String,
    pub datamap_sealed: bool,
    pub batch_offset: u64,
    pub file_length: u64,
    pub etag: Option<String>,
    pub custom_webrtc_seeds: Vec<String>,
}

/// Exact next `[rel_offset .. rel_offset + length)` wire slice requested by [`WebOobStreamProcessorCore`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WebWireByteRange {
    pub rel_offset: u64,
    pub length: u64,
}

#[cfg(all(test, not(target_arch = "wasm32")))]
thread_local! {
    static TEST_OOB_FETCHER_OVERRIDE: std::cell::RefCell<Option<Arc<dyn crate::oob_read::ChunkFetcher>>> =
        const { std::cell::RefCell::new(None) };
}

#[cfg(all(test, not(target_arch = "wasm32")))]
pub(crate) struct TestOobFetcherGuard;

#[cfg(all(test, not(target_arch = "wasm32")))]
impl TestOobFetcherGuard {
    pub(crate) fn install(fetcher: Arc<dyn crate::oob_read::ChunkFetcher>) -> Self {
        TEST_OOB_FETCHER_OVERRIDE.with(|cell| {
            *cell.borrow_mut() = Some(fetcher);
        });
        Self
    }
}

#[cfg(all(test, not(target_arch = "wasm32")))]
impl Drop for TestOobFetcherGuard {
    fn drop(&mut self) {
        TEST_OOB_FETCHER_OVERRIDE.with(|cell| {
            *cell.borrow_mut() = None;
        });
    }
}

#[cfg(not(target_arch = "wasm32"))]
fn current_test_oob_fetcher_override() -> Option<Arc<dyn crate::oob_read::ChunkFetcher>> {
    #[cfg(test)]
    {
        TEST_OOB_FETCHER_OVERRIDE.with(|cell| cell.borrow().clone())
    }
    #[cfg(not(test))]
    {
        None
    }
}

/// Returns `true` when `endpoint` targets a loopback host (`127.0.0.0/8`, `localhost` /
/// `localhost.`, `[::1]`, or mapped/SIIT/legacy/NAT64 embedded-IPv4 loopback).
pub fn is_loopback_endpoint_url(endpoint: &str) -> bool {
    let trimmed = endpoint.trim();
    if trimmed.is_empty() {
        return false;
    }
    let Ok(parsed) = url::Url::parse(trimmed) else {
        return false;
    };
    match parsed.host() {
        Some(url::Host::Domain(d)) => d.trim_end_matches('.').eq_ignore_ascii_case("localhost"),
        Some(url::Host::Ipv4(v4)) => v4.is_loopback(),
        Some(url::Host::Ipv6(v6)) => {
            v6.is_loopback()
                || crate::s3_utils::extract_embedded_ipv4(v6).is_some_and(|v4| v4.is_loopback())
        }
        None => false,
    }
}

/// Returns `true` when `custom_seeds` contains at least one non-empty bootstrap seed token.
fn has_custom_oob_seeds(custom_seeds: &[String]) -> bool {
    custom_seeds.iter().any(|raw| {
        raw.split([',', ';', '\n', '\r'])
            .any(|part| !part.trim().is_empty())
    })
}

/// Returns `true` when `dm` is eligible to be read via object-blind `GET /_s3nomi/chunks/{xorname}`.
fn can_use_blind_chunks(dm: &str) -> bool {
    if crate::s3_utils::is_tenant_sealed_datamap(dm) {
        return true;
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        crate::oob_read::parse_autonomi_datamap_uri(dm).is_ok()
    }
    #[cfg(target_arch = "wasm32")]
    {
        true
    }
}

#[inline]
pub(super) fn is_remote_devnet_without_seeds(
    head_is_devnet: bool,
    endpoint: &str,
    custom_seeds: &[String],
) -> bool {
    (head_is_devnet || crate::s3_client::is_devnet_gateway_endpoint(endpoint))
        && !is_loopback_endpoint_url(endpoint)
        && !has_custom_oob_seeds(custom_seeds)
}

#[allow(clippy::too_many_arguments)]
pub(super) fn resolve_remote_devnet_head_route(
    session: &S3nomiSession,
    target: PreparedDownloadTarget,
    target_wire_key: String,
    effective_tenant: String,
    cached_obj: Option<&ObjectMetadata>,
    head: &crate::s3_client::HeadObjectResult,
    head_size: u64,
    head_file_length: u64,
    clean_head_etag: String,
    resolved_etag: Option<String>,
    head_s3n_bind: Option<String>,
    telemetry: Arc<crate::session_core::OobReadTelemetry>,
    record_fallback_telemetry: bool,
) -> (ObjectReadRoutePlan, WebObjectReadRouteKind) {
    let norm_dm = normalize_manifest_datamap(&head.data_map);
    let is_standalone =
        head.is_standalone && head.batch_offset == 0 && !target.clean_key.ends_with('/');
    if is_committed_datamap(&norm_dm) && can_use_blind_chunks(&norm_dm) {
        let is_sealed = crate::s3_utils::is_tenant_sealed_datamap(&norm_dm);
        record_object_s3n_bind(
            &target.http_client.endpoint,
            &effective_tenant,
            &target.target_bucket,
            &target_wire_key,
            head_s3n_bind.as_deref(),
        );
        {
            let last_mod = cached_obj
                .as_ref()
                .map(|o| o.last_modified_epoch_ms)
                .unwrap_or(0);
            let size_bytes = cached_obj
                .as_ref()
                .map(|o| o.size_bytes)
                .filter(|&s| s > 0)
                .unwrap_or(head_file_length);
            let meta = ObjectMetadata {
                key: target.clean_key.clone(),
                size_bytes,
                last_modified_epoch_ms: last_mod,
                data_map: norm_dm.clone(),
                batch_offset: head.batch_offset,
                file_length: head_file_length,
                is_standalone,
                s3n_bind: head_s3n_bind.clone(),
            };
            let mut inner = session.write_inner();
            if !clean_head_etag.is_empty() {
                inner.oob_state.record_hydrated_coordinates(
                    &target.target_bucket,
                    ResolvedObjectCoordinates {
                        key: target.clean_key.clone(),
                        size_bytes: head_size,
                        etag: clean_head_etag,
                        data_map: norm_dm.clone(),
                        batch_offset: head.batch_offset,
                        file_length: head_file_length,
                        is_standalone,
                        s3n_bind: head_s3n_bind.clone(),
                    },
                );
            }
            inner.apply_datamap_updates(&target.target_bucket, vec![meta]);
        }
        if record_fallback_telemetry {
            telemetry.record_gateway_udp_blocked_fallback();
        }
        let coords = RoutedOobCoordinates {
            datamap: norm_dm,
            batch_offset: head.batch_offset,
            file_length: head_file_length,
            etag: resolved_etag,
            s3n_bind: head_s3n_bind,
        };
        let http_client = target.http_client.clone();
        let cancel_flag = target.http_client.cancel_flag.clone();
        return (
            ObjectReadRoutePlan::BlindGatewayChunks {
                target_bucket: target.target_bucket.clone(),
                clean_key: target.clean_key.clone(),
                wire_key: target_wire_key,
                recovery_alt_bind_key: None,
                effective_tenant,
                coords,
                http_client,
                legacy_get_object_fallback: (!is_sealed).then_some(target),
                cancel_flag,
                telemetry,
            },
            WebObjectReadRouteKind::GatewayUdpBlocked,
        );
    }
    if !clean_head_etag.is_empty() {
        session.read_inner().oob_state.record_hydrated_coordinates(
            &target.target_bucket,
            ResolvedObjectCoordinates {
                key: target.clean_key.clone(),
                size_bytes: head_size,
                etag: clean_head_etag,
                data_map: norm_dm,
                batch_offset: head.batch_offset,
                file_length: head_file_length,
                is_standalone,
                s3n_bind: head_s3n_bind,
            },
        );
    }
    if record_fallback_telemetry {
        telemetry.record_gateway_udp_blocked_fallback();
    }
    (
        ObjectReadRoutePlan::HttpGatewayFallback {
            target,
            wire_key: target_wire_key,
            recovery_alt_bind_key: None,
            effective_tenant,
            expected_etag: resolved_etag,
        },
        WebObjectReadRouteKind::GatewayUdpBlocked,
    )
}

/// Checks whether an Out-of-Band P2P bootstrap transport is eligible for `(endpoint, custom_seeds)`
/// **before** issuing any speculative `HEAD` or `/_s3nomi/manifest` request (`34.4`).
///
/// Returns `Ok(true)` if OOB can be attempted, `Ok(false)` if bootstrap is classified as
/// `OutOfBandUdpBlocked` (e.g., loopback mock server with no `--devnet` QUIC/WebRTC peers, or a
/// remote `--devnet` gateway advertising `x-s3nomi-devnet: 1` with no custom peer seeds), or
/// `Err(S3nomiError)` if custom seeds or discovery files violate security validation.
pub fn check_oob_bootstrap_available(
    endpoint: &str,
    custom_seeds: &[String],
) -> Result<bool, S3nomiError> {
    #[cfg(not(target_arch = "wasm32"))]
    {
        if current_test_oob_fetcher_override().is_some() {
            return Ok(true);
        }
        let source = crate::oob_read::OobBootstrapSource::from_endpoint_and_custom_seeds(
            Some(endpoint),
            custom_seeds,
        )?;
        if !has_custom_oob_seeds(custom_seeds)
            && !is_loopback_endpoint_url(endpoint)
            && crate::s3_client::is_devnet_gateway_endpoint(endpoint)
        {
            return Ok(false);
        }
        if let crate::oob_read::OobBootstrapSource::LocalDevnet { port_hint } = source {
            match crate::oob_read::discover_local_devnet_peers(port_hint) {
                Ok(_) => return Ok(true),
                Err(e) if e.code == S3nomiErrorCode::OutOfBandUdpBlocked => return Ok(false),
                Err(other) => return Err(other),
            }
        }
        Ok(true)
    }

    #[cfg(target_arch = "wasm32")]
    {
        let _ = crate::session_core::validate_custom_oob_bootstrap_seeds(custom_seeds)?;
        if !has_custom_oob_seeds(custom_seeds)
            && (is_loopback_endpoint_url(endpoint)
                || crate::s3_client::is_devnet_gateway_endpoint(endpoint))
        {
            return Ok(false);
        }
        Ok(true)
    }
}

/// Connects a pooled read-only native [`crate::oob_read::ChunkFetcher`] for `(endpoint, custom_seeds)`.
#[cfg(not(target_arch = "wasm32"))]
pub fn connect_native_oob_fetcher(
    endpoint: Option<&str>,
    custom_seeds: &[String],
) -> Result<Arc<dyn crate::oob_read::ChunkFetcher>, S3nomiError> {
    let has_custom_seeds = custom_seeds.iter().any(|s| !s.trim().is_empty());
    let endpoint_for_proxy = if has_custom_seeds {
        None
    } else {
        endpoint.map(str::trim).filter(|s| !s.is_empty())
    };
    if crate::s3_utils::privacy_proxy_read_for_endpoint(endpoint_for_proxy) {
        return Err(S3nomiError::new(
            S3nomiErrorCode::OutOfBandUdpBlocked,
            "Direct Autonomi QUIC UDP P2P access is blocked while Privacy Proxy Read or proxy mode is active",
        ));
    }
    if let Some(test_fetcher) = current_test_oob_fetcher_override() {
        return Ok(test_fetcher);
    }
    let source = crate::oob_read::OobBootstrapSource::from_endpoint_and_custom_seeds(
        endpoint,
        custom_seeds,
    )?;
    let resolved_endpoint_for_proxy = match &source {
        crate::oob_read::OobBootstrapSource::LocalDevnet { .. } => Some("http://127.0.0.1"),
        crate::oob_read::OobBootstrapSource::Mainnet
        | crate::oob_read::OobBootstrapSource::CustomSeeds(_) => None,
    };
    if crate::s3_utils::privacy_proxy_read_for_endpoint(resolved_endpoint_for_proxy) {
        return Err(S3nomiError::new(
            S3nomiErrorCode::OutOfBandUdpBlocked,
            "Direct Autonomi QUIC UDP P2P access is blocked while Privacy Proxy Read or proxy mode is active",
        ));
    }
    let fetcher = crate::oob_read::client_pool::run_on_oob_runtime(
        crate::oob_read::AntCoreChunkFetcher::connect_from_global_pool(source),
    )?;
    Ok(Arc::new(fetcher))
}

/// Resolves whether `(bucket, key)` on `session` should execute via Out-of-Band Autonomi P2P
/// (`CommittedOob`) or fall back strictly to `S3HttpClient` (`HttpGatewayFallback`) (`34.4`).
pub fn resolve_read_route_for_session(
    session: &S3nomiSession,
    key: &str,
    bucket: Option<String>,
    raw_ciphertext: bool,
    check_catalog_not_found: bool,
) -> Result<ObjectReadRoutePlan, S3nomiError> {
    resolve_read_route_for_session_inner(
        session,
        key,
        bucket,
        raw_ciphertext,
        check_catalog_not_found,
        /* record_web_route_telemetry */ true,
    )
    .map(|(plan, _)| plan)
}

fn resolve_read_route_for_session_inner(
    session: &S3nomiSession,
    key: &str,
    bucket: Option<String>,
    raw_ciphertext: bool,
    check_catalog_not_found: bool,
    record_fallback_telemetry: bool,
) -> Result<(ObjectReadRoutePlan, WebObjectReadRouteKind), S3nomiError> {
    let clean_key = validate_single_file_download_key(key)?;
    let _prewarmed_siv_key = session_master_key_if_siv_needed(session)?;
    let session_ui_privacy_proxy = session.explicit_ui_privacy_proxy_read();

    // Snapshot session state under a brief read lock — zero locks held across network I/O.
    let (
        is_recovery,
        is_recovery_raw_only,
        has_vault_key,
        recovery_bucket,
        recovery_wire_key,
        recovery_alt_bind_key,
        recovery_coords,
        recovery_s3n_bind,
        recovery_cancel_flag,
        custom_seeds,
        telemetry,
        effective_tenant,
        gateway_prep,
        cached_obj,
        cached_hydrated,
    ) = {
        let inner = session.read_inner();
        let is_rec = inner.oob_state.is_recovery_only();
        let is_rec_raw = inner.oob_state.is_recovery_raw_only();
        let has_vk = inner.vault_auth.has_vault_key_configured();
        let target_bucket = inner.catalog.resolve_target_bucket(bucket.clone());
        let (rec_wire, rec_alt, rec_coords, rec_bind) = if is_rec {
            let wire_key = resolve_wire_object_key_in_state(
                &inner.vault_auth,
                &inner.catalog,
                &target_bucket,
                &clean_key,
                true,
                true,
            )?;
            let alt_bind = if inner.oob_state.recovery_archive_format_label() == Some("sealed_v3")
                && wire_key != clean_key
            {
                Some(clean_key.clone())
            } else {
                None
            };
            let coords = inner
                .oob_state
                .lookup_recovery_coordinates(&target_bucket, &clean_key);
            let bind = inner
                .catalog
                .get_visible_object_in_bucket(&target_bucket, &clean_key)
                .and_then(|o| o.s3n_bind);
            (wire_key, alt_bind, coords, bind)
        } else {
            (String::new(), None, None, None)
        };
        let rec_cancel = inner
            .vault_auth
            .clone_http_client_for_bucket(&target_bucket)
            .cancel_flag
            .clone();
        let seeds = inner.oob_state.custom_bootstrap_seeds().to_vec();
        let telem = Arc::clone(inner.oob_state.telemetry());
        let tenant = inner.vault_auth.config().tenant.clone();

        if is_rec {
            (
                true,
                is_rec_raw,
                has_vk,
                target_bucket,
                rec_wire,
                rec_alt,
                rec_coords,
                rec_bind,
                rec_cancel,
                seeds,
                telem,
                tenant,
                None,
                None,
                None,
            )
        } else {
            let (target, wire_key) = prepare_download_target_for_mode_with_wire(
                &inner.vault_auth,
                &inner.catalog,
                &clean_key,
                bucket,
                raw_ciphertext,
                check_catalog_not_found,
            )?;
            let obj = inner
                .catalog
                .get_visible_object_in_bucket(&target.target_bucket, &target.clean_key);
            let hydrated = inner
                .oob_state
                .lookup_hydrated_coordinates(&target.target_bucket, &target.clean_key);
            (
                false,
                false,
                has_vk,
                target.target_bucket.clone(),
                wire_key,
                None,
                None,
                None,
                target.http_client.cancel_flag.clone(),
                seeds,
                telem,
                tenant,
                Some(target),
                obj,
                hydrated,
            )
        }
    };

    if is_recovery {
        if session_ui_privacy_proxy || crate::s3_utils::privacy_proxy_read_for_endpoint(None) {
            return Err(S3nomiError::new(
                S3nomiErrorCode::OutOfBandUdpBlocked,
                "Gateway-offline sovereign manifest recovery has no gateway HTTPS path and is blocked while Privacy Proxy Read or proxy mode is active",
            ));
        }
        if !raw_ciphertext && is_recovery_raw_only {
            return Err(S3nomiError::missing_vault_key(
                "This offline recovery session was mounted in passphrase-free Raw Ciphertext mode; use Download Raw Ciphertext or remount with your Tenant ID and Vault Passphrase",
            ));
        }
        if !raw_ciphertext && !has_vault_key {
            return Err(S3nomiError::missing_vault_key(
                "Vault passphrase is required for zero-knowledge encryption/decryption",
            ));
        }
        if recovery_bucket.trim().is_empty() {
            return Err(S3nomiError::invalid_bucket_name(
                "Target bucket cannot be empty",
            ));
        }
        let Some(coords) = recovery_coords else {
            return Err(S3nomiError::not_found(format!(
                "Object '{clean_key}' not found in offline recovery manifest for bucket '{recovery_bucket}'"
            )));
        };
        let mut routed = RoutedOobCoordinates::from(&coords);
        routed.s3n_bind = recovery_s3n_bind;
        return Ok((
            ObjectReadRoutePlan::CommittedOob {
                target_bucket: recovery_bucket,
                clean_key,
                wire_key: recovery_wire_key,
                recovery_alt_bind_key,
                effective_tenant,
                coords: routed,
                custom_seeds,
                fallback_target: None,
                cancel_flag: recovery_cancel_flag,
                telemetry,
            },
            WebObjectReadRouteKind::CommittedOob,
        ));
    }

    let mut target = gateway_prep.ok_or_else(|| {
        S3nomiError::internal("Missing PreparedDownloadTarget in gateway download route")
    })?;
    let target_wire_key = recovery_wire_key;
    let cached_etag = cached_hydrated
        .as_ref()
        .map(|c| normalize_etag(&c.etag))
        .filter(|e| !e.is_empty());

    let cached_or_reg_bind = cached_obj
        .as_ref()
        .and_then(|o| o.s3n_bind.clone())
        .or_else(|| {
            lookup_object_s3n_bind(
                &target.http_client.endpoint,
                &effective_tenant,
                &target.target_bucket,
                &target_wire_key,
            )
        });
    let existing_committed: Option<RoutedOobCoordinates> = cached_obj
        .as_ref()
        .and_then(|obj| {
            let dm = normalize_manifest_datamap(&obj.data_map);
            if !is_committed_datamap(&dm) {
                return None;
            }
            let file_len = if obj.file_length > 0 {
                obj.file_length
            } else {
                obj.size_bytes
            };
            Some(RoutedOobCoordinates {
                datamap: dm,
                batch_offset: obj.batch_offset,
                file_length: file_len,
                etag: cached_etag.clone(),
                s3n_bind: cached_or_reg_bind.clone(),
            })
        })
        .or_else(|| {
            cached_hydrated
                .as_ref()
                .filter(|c| is_committed_datamap(&c.data_map))
                .map(|c| {
                    let mut r = RoutedOobCoordinates::from(c);
                    if r.s3n_bind.is_none() {
                        r.s3n_bind = cached_or_reg_bind.clone();
                    }
                    r
                })
        });

    let proxy_read_active = session_ui_privacy_proxy
        || crate::s3_utils::privacy_proxy_read_for_endpoint(Some(&target.http_client.endpoint));
    let oob_bootstrap_available = if proxy_read_active {
        false
    } else {
        check_oob_bootstrap_available(&target.http_client.endpoint, &custom_seeds)?
    };

    // Opt-in Privacy Proxy Read (`38.1` / `48.2`) OR missing local UDP bootstrap:
    // - Never issue direct Autonomi P2P UDP/WebRTC probes that expose client IP to swarm nodes.
    // - For committed `s3dm1:` objects, route exclusively through object-blind
    //   `GET /_s3nomi/chunks/{xorname_hex}` (`legacy_get_object_fallback: None` — zero `GetObject`!).
    // - For committed unsealed `autonomi://` objects, try blind chunks first and only fall back
    //   to legacy `GetObject` if `/_s3nomi/chunks/` returns `404`/`405`/`501`.
    // - For `"spooled"` objects, fall back directly to Gateway `GetObject`.
    if !oob_bootstrap_available {
        if !proxy_read_active && record_fallback_telemetry {
            telemetry.record_gateway_udp_blocked_fallback();
        }
        if let Some(mut coords) = existing_committed {
            if coords.file_length > target.expected_size {
                target.expected_size = coords.file_length;
            }
            if raw_ciphertext && coords.etag.is_none() {
                if let Ok(head) = target
                    .http_client
                    .head_object(&target.target_bucket, &target_wire_key)
                {
                    let clean_etag = normalize_etag(&head.etag);
                    if !clean_etag.is_empty() {
                        coords.etag = Some(clean_etag);
                    }
                }
            }
            if can_use_blind_chunks(&coords.datamap) {
                let is_sealed = crate::s3_utils::is_tenant_sealed_datamap(&coords.datamap);
                let http_client = target.http_client.clone();
                let cancel_flag = target.http_client.cancel_flag.clone();
                return Ok((
                    ObjectReadRoutePlan::BlindGatewayChunks {
                        target_bucket: target.target_bucket.clone(),
                        clean_key: target.clean_key.clone(),
                        wire_key: target_wire_key,
                        recovery_alt_bind_key: None,
                        effective_tenant,
                        coords,
                        http_client,
                        legacy_get_object_fallback: (!is_sealed).then_some(target),
                        cancel_flag,
                        telemetry,
                    },
                    WebObjectReadRouteKind::GatewayUdpBlocked,
                ));
            }
            let expected_etag = coords.etag;
            return Ok((
                ObjectReadRoutePlan::HttpGatewayFallback {
                    target,
                    wire_key: target_wire_key,
                    recovery_alt_bind_key: None,
                    effective_tenant,
                    expected_etag,
                },
                WebObjectReadRouteKind::GatewayUdpBlocked,
            ));
        }

        // When Privacy Proxy Read is not explicitly active, the cached bucket policy is not
        // `TenantSealed`, and the object is either already cached as non-committed (e.g.
        // `"spooled"`) or the bucket policy is cached as `GatewayInterop`, skip the speculative
        // `HEAD` probe so spooled / loopback-mock fallback stays a single HTTP `GetObject`
        // round-trip. Uncached objects without a cached `GatewayInterop` policy still probe
        // `HEAD` so cold-key / raw-ciphertext sessions discover `s3dm1:` objects and route
        // straight to blind chunks with zero `GetObject` calls.
        let cached_policy = crate::s3_client::cached_bucket_datamap_policy(
            &target.http_client.endpoint,
            &target.http_client.access_key,
            &target.target_bucket,
        );
        let should_probe_head = proxy_read_active
            || cached_policy == Some(crate::s3_client::BucketDataMapPolicyMode::TenantSealed)
            || (cached_obj.is_none()
                && cached_policy
                    != Some(crate::s3_client::BucketDataMapPolicyMode::GatewayInterop));
        let head_opt = if !should_probe_head {
            None
        } else {
            match target
                .http_client
                .head_object(&target.target_bucket, &target_wire_key)
            {
                Ok(head) => Some(head),
                Err(e)
                    if proxy_read_active
                        || cached_policy
                            == Some(crate::s3_client::BucketDataMapPolicyMode::TenantSealed) =>
                {
                    if proxy_read_active
                        && cached_policy
                            != Some(crate::s3_client::BucketDataMapPolicyMode::TenantSealed)
                        && matches!(
                            crate::s3_client::parse_structured_http_error_prefix(&e.message),
                            Some((405 | 501, _))
                        )
                    {
                        None
                    } else {
                        if e.code == S3nomiErrorCode::NotFound
                            && target_wire_key != target.clean_key
                            && !raw_ciphertext
                        {
                            if let Ok(derived_key) = session.derive_vault_key() {
                                return Err(super::context::diagnose_object_decryption_error(
                                    &target.http_client,
                                    &target.target_bucket,
                                    &target.clean_key,
                                    &effective_tenant,
                                    derived_key,
                                    e,
                                    false,
                                ));
                            }
                        }
                        return Err(e);
                    }
                }
                Err(_) => None,
            }
        };
        if let Some(head) = head_opt {
            let head_size = head
                .content_length
                .filter(|&len| len > 0)
                .unwrap_or(head.file_length);
            let head_file_length = if head.file_length > 0 {
                head.file_length
            } else {
                head_size
            };
            if head_file_length > target.expected_size {
                target.expected_size = head_file_length;
            }
            let clean_head_etag = normalize_etag(&head.etag);
            let resolved_etag = (!clean_head_etag.is_empty())
                .then(|| clean_head_etag.clone())
                .or(cached_etag);
            let head_s3n_bind = head
                .s3n_bind
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(|s| s.to_ascii_lowercase())
                .or(cached_or_reg_bind);
            if is_committed_datamap(&head.data_map) {
                let norm_dm = normalize_manifest_datamap(&head.data_map);
                if can_use_blind_chunks(&norm_dm) {
                    let is_sealed = crate::s3_utils::is_tenant_sealed_datamap(&norm_dm);
                    record_object_s3n_bind(
                        &target.http_client.endpoint,
                        &effective_tenant,
                        &target.target_bucket,
                        &target_wire_key,
                        head_s3n_bind.as_deref(),
                    );
                    let coords = RoutedOobCoordinates {
                        datamap: norm_dm,
                        batch_offset: head.batch_offset,
                        file_length: head_file_length,
                        etag: resolved_etag,
                        s3n_bind: head_s3n_bind,
                    };
                    let http_client = target.http_client.clone();
                    let cancel_flag = target.http_client.cancel_flag.clone();
                    return Ok((
                        ObjectReadRoutePlan::BlindGatewayChunks {
                            target_bucket: target.target_bucket.clone(),
                            clean_key: target.clean_key.clone(),
                            wire_key: target_wire_key,
                            recovery_alt_bind_key: None,
                            effective_tenant,
                            coords,
                            http_client,
                            legacy_get_object_fallback: (!is_sealed).then_some(target),
                            cancel_flag,
                            telemetry,
                        },
                        WebObjectReadRouteKind::GatewayUdpBlocked,
                    ));
                }
            }
            return Ok((
                ObjectReadRoutePlan::HttpGatewayFallback {
                    target,
                    wire_key: target_wire_key,
                    recovery_alt_bind_key: None,
                    effective_tenant,
                    expected_etag: resolved_etag,
                },
                WebObjectReadRouteKind::GatewayUdpBlocked,
            ));
        }

        return Ok((
            ObjectReadRoutePlan::HttpGatewayFallback {
                target,
                wire_key: target_wire_key,
                recovery_alt_bind_key: None,
                effective_tenant,
                expected_etag: cached_etag,
            },
            WebObjectReadRouteKind::GatewayUdpBlocked,
        ));
    }

    if let Some(mut coords) = existing_committed {
        // When explicitly downloading raw ciphertext without a cached ETag, perform a best-effort
        // lightweight HEAD so single-part 64-hex BLAKE3 ETag verification runs if available.
        if raw_ciphertext && coords.etag.is_none() {
            if let Ok(head) = target
                .http_client
                .head_object(&target.target_bucket, &target_wire_key)
            {
                let clean_etag = normalize_etag(&head.etag);
                if !clean_etag.is_empty() {
                    let head_bind = head
                        .s3n_bind
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(|s| s.to_ascii_lowercase())
                        .or_else(|| coords.s3n_bind.clone());
                    coords.etag = Some(clean_etag.clone());
                    coords.s3n_bind = head_bind.clone();
                    session.read_inner().oob_state.record_hydrated_coordinates(
                        &target.target_bucket,
                        ResolvedObjectCoordinates {
                            key: target.clean_key.clone(),
                            size_bytes: target.expected_size.max(coords.file_length),
                            etag: clean_etag,
                            data_map: coords.datamap.clone(),
                            batch_offset: coords.batch_offset,
                            file_length: coords.file_length,
                            is_standalone: head.is_standalone
                                && coords.batch_offset == 0
                                && !target.clean_key.ends_with('/'),
                            s3n_bind: head_bind,
                        },
                    );
                }
            }
        }
        if coords.file_length > target.expected_size {
            target.expected_size = coords.file_length;
        }
        let cancel_flag = target.http_client.cancel_flag.clone();
        return Ok((
            ObjectReadRoutePlan::CommittedOob {
                target_bucket: target.target_bucket.clone(),
                clean_key: target.clean_key.clone(),
                wire_key: target_wire_key,
                recovery_alt_bind_key: None,
                effective_tenant,
                coords,
                custom_seeds,
                fallback_target: Some(target),
                cancel_flag,
                telemetry,
            },
            WebObjectReadRouteKind::CommittedOob,
        ));
    }

    // Coordinates are absent or still marked `"spooled"` locally: hydrate via `HEAD /{bucket}/{key}`
    // (`34.1` `resolve_coordinates_for_key_remote` semantics while retaining `head.etag` even when
    // `"spooled"` so raw-ciphertext HTTP gateway fallback can still verify single-part BLAKE3 ETag).
    let head = target
        .http_client
        .head_object(&target.target_bucket, &target_wire_key)?;
    let head_size = head
        .content_length
        .filter(|&len| len > 0)
        .unwrap_or(head.file_length);
    let head_file_length = if head.file_length > 0 {
        head.file_length
    } else {
        head_size
    };
    if head_file_length > target.expected_size {
        target.expected_size = head_file_length;
    }
    let clean_head_etag = normalize_etag(&head.etag);
    let resolved_etag = (!clean_head_etag.is_empty()).then(|| clean_head_etag.clone());

    let head_s3n_bind = head
        .s3n_bind
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.to_ascii_lowercase());
    if is_remote_devnet_without_seeds(
        head.is_devnet_gateway,
        &target.http_client.endpoint,
        &custom_seeds,
    ) {
        #[cfg(not(target_arch = "wasm32"))]
        let skip_for_override = current_test_oob_fetcher_override().is_some();
        #[cfg(target_arch = "wasm32")]
        let skip_for_override = false;
        if !skip_for_override {
            return Ok(resolve_remote_devnet_head_route(
                session,
                target,
                target_wire_key,
                effective_tenant,
                cached_obj.as_ref(),
                &head,
                head_size,
                head_file_length,
                clean_head_etag,
                resolved_etag,
                head_s3n_bind,
                telemetry,
                record_fallback_telemetry,
            ));
        }
    }
    if !is_committed_datamap(&head.data_map) {
        if !clean_head_etag.is_empty() {
            session.read_inner().oob_state.record_hydrated_coordinates(
                &target.target_bucket,
                ResolvedObjectCoordinates {
                    key: target.clean_key.clone(),
                    size_bytes: head_size,
                    etag: clean_head_etag,
                    data_map: head.data_map,
                    batch_offset: head.batch_offset,
                    file_length: head_file_length,
                    is_standalone: head.is_standalone
                        && head.batch_offset == 0
                        && !target.clean_key.ends_with('/'),
                    s3n_bind: head_s3n_bind,
                },
            );
        }
        if record_fallback_telemetry {
            telemetry.record_gateway_spooled_fallback();
        }
        return Ok((
            ObjectReadRoutePlan::HttpGatewayFallback {
                target,
                wire_key: target_wire_key,
                recovery_alt_bind_key: None,
                effective_tenant,
                expected_etag: resolved_etag,
            },
            WebObjectReadRouteKind::GatewaySpooled,
        ));
    }

    record_object_s3n_bind(
        &target.http_client.endpoint,
        &effective_tenant,
        &target.target_bucket,
        &target_wire_key,
        head_s3n_bind.as_deref(),
    );
    let resolved = ResolvedObjectCoordinates {
        key: target.clean_key.clone(),
        size_bytes: head_size,
        etag: clean_head_etag,
        data_map: normalize_manifest_datamap(&head.data_map),
        batch_offset: head.batch_offset,
        file_length: head_file_length,
        is_standalone: head.is_standalone
            && head.batch_offset == 0
            && !target.clean_key.ends_with('/'),
        s3n_bind: head_s3n_bind.clone(),
    };

    // Persist newly committed coordinates into both `oob_state` and `catalog`.
    {
        let last_mod = cached_obj
            .as_ref()
            .map(|o| o.last_modified_epoch_ms)
            .unwrap_or(0);
        let size_bytes = cached_obj
            .as_ref()
            .map(|o| o.size_bytes)
            .filter(|&s| s > 0)
            .unwrap_or(resolved.file_length);
        let meta = ObjectMetadata {
            key: target.clean_key.clone(),
            size_bytes,
            last_modified_epoch_ms: last_mod,
            data_map: normalize_manifest_datamap(&resolved.data_map),
            batch_offset: resolved.batch_offset,
            file_length: resolved.file_length,
            is_standalone: resolved.is_standalone,
            s3n_bind: head_s3n_bind.clone(),
        };
        let mut inner = session.write_inner();
        inner
            .oob_state
            .record_hydrated_coordinates(&target.target_bucket, resolved.clone());
        inner.apply_datamap_updates(&target.target_bucket, vec![meta]);
    }

    let mut coords = RoutedOobCoordinates::from(&resolved);
    coords.s3n_bind = head_s3n_bind;
    let cancel_flag = target.http_client.cancel_flag.clone();
    Ok((
        ObjectReadRoutePlan::CommittedOob {
            target_bucket: target.target_bucket.clone(),
            clean_key: target.clean_key.clone(),
            wire_key: target_wire_key,
            recovery_alt_bind_key: None,
            effective_tenant,
            coords,
            custom_seeds,
            fallback_target: Some(target),
            cancel_flag,
            telemetry,
        },
        WebObjectReadRouteKind::CommittedOob,
    ))
}

/// Prepares the direct HTTP `Range` gateway fallback plan for `wasm32` `session_begin_streaming_download_mode`
/// after `WebOobPreparedDownload.tryOpen` (`resolve_web_object_read_plan_for_session`) has already
/// checked OOB eligibility, cached any `HEAD` `ETag`, and recorded `+1` fallback telemetry (`34.4`).
pub fn prepare_http_gateway_stream_fallback_for_session(
    session: &S3nomiSession,
    key: &str,
    bucket: Option<String>,
    raw_ciphertext: bool,
) -> Result<(PreparedDownloadTarget, String, Option<String>), S3nomiError> {
    let clean_key = validate_single_file_download_key(key)?;
    let _prewarmed_siv_key = session_master_key_if_siv_needed(session)?;
    let inner = session.read_inner();
    if inner.oob_state.is_recovery_only() {
        return Err(S3nomiError::out_of_band_udp_blocked(
            "Web Out-of-Band downloads in Read-Only Offline Recovery mode must run via WebOobWebrtcClient",
        ));
    }
    let target = prepare_download_target_for_mode(
        &inner.vault_auth,
        &inner.catalog,
        &clean_key,
        bucket,
        raw_ciphertext,
        /* check_catalog_not_found */ false,
    )?;
    let effective_tenant = inner.vault_auth.config().tenant.clone();
    let expected_etag = inner
        .oob_state
        .lookup_hydrated_etag(&target.target_bucket, &target.clean_key);
    Ok((target, effective_tenant, expected_etag))
}

#[cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]
pub(crate) fn prepare_http_gateway_stream_fallback_with_wire_for_session(
    session: &S3nomiSession,
    key: &str,
    bucket: Option<String>,
    raw_ciphertext: bool,
) -> Result<(PreparedDownloadTarget, String, String, Option<String>), S3nomiError> {
    let clean_key = validate_single_file_download_key(key)?;
    let _prewarmed_siv_key = session_master_key_if_siv_needed(session)?;
    let inner = session.read_inner();
    if inner.oob_state.is_recovery_only() {
        return Err(S3nomiError::out_of_band_udp_blocked(
            "Web Out-of-Band downloads in Read-Only Offline Recovery mode must run via WebOobWebrtcClient",
        ));
    }
    let (target, wire_key) = prepare_download_target_for_mode_with_wire(
        &inner.vault_auth,
        &inner.catalog,
        &clean_key,
        bucket,
        raw_ciphertext,
        /* check_catalog_not_found */ false,
    )?;
    let effective_tenant = inner.vault_auth.config().tenant.clone();
    let expected_etag = inner
        .oob_state
        .lookup_hydrated_etag(&target.target_bucket, &target.clean_key);
    Ok((target, wire_key, effective_tenant, expected_etag))
}

fn unseal_datamap_for_web_plan(
    session: &S3nomiSession,
    raw_datamap: &str,
) -> Result<(String, bool), S3nomiError> {
    if !crate::s3_utils::is_tenant_sealed_datamap(raw_datamap) {
        return Ok((raw_datamap.to_string(), false));
    }
    let key_guard = Zeroizing::new(session.derive_vault_key()?);
    let unsealed = crate::s3_utils::unseal_datamap_uri_if_sealed(raw_datamap, Some(&*key_guard))?;
    Ok(((*unsealed).clone(), true))
}

/// Resolves a [`WebObjectReadPlan`] for `web_oob_stream_pump.dart` (`34.4`).
pub fn resolve_web_object_read_plan_for_session(
    session: &S3nomiSession,
    key: &str,
    bucket: Option<String>,
    raw_ciphertext: bool,
) -> Result<WebObjectReadPlan, S3nomiError> {
    let (plan, kind) = resolve_read_route_for_session_inner(
        session,
        key,
        bucket,
        raw_ciphertext,
        /* check_catalog_not_found */ false,
        /* record_fallback_telemetry */ true,
    )?;
    match plan {
        ObjectReadRoutePlan::CommittedOob {
            target_bucket,
            clean_key,
            coords,
            custom_seeds,
            ..
        } => {
            let (datamap, datamap_sealed) = unseal_datamap_for_web_plan(session, &coords.datamap)?;
            Ok(WebObjectReadPlan {
                route: WebObjectReadRouteKind::CommittedOob,
                target_bucket,
                clean_key,
                datamap,
                datamap_sealed,
                batch_offset: coords.batch_offset,
                file_length: coords.file_length,
                etag: coords.etag,
                custom_webrtc_seeds: custom_seeds,
            })
        }
        ObjectReadRoutePlan::BlindGatewayChunks {
            target_bucket,
            clean_key,
            coords,
            ..
        } => {
            let (datamap, datamap_sealed) = unseal_datamap_for_web_plan(session, &coords.datamap)?;
            Ok(WebObjectReadPlan {
                route: WebObjectReadRouteKind::BlindGatewayChunks,
                target_bucket,
                clean_key,
                datamap,
                datamap_sealed,
                batch_offset: coords.batch_offset,
                file_length: coords.file_length,
                etag: coords.etag,
                custom_webrtc_seeds: Vec::new(),
            })
        }
        ObjectReadRoutePlan::HttpGatewayFallback {
            target,
            expected_etag,
            ..
        } => Ok(WebObjectReadPlan {
            route: kind,
            target_bucket: target.target_bucket,
            clean_key: target.clean_key,
            datamap: String::new(),
            datamap_sealed: false,
            batch_offset: 0,
            file_length: target.expected_size,
            etag: expected_etag,
            custom_webrtc_seeds: Vec::new(),
        }),
    }
}

/// Upfront `?prefix=` manifest coordinate hydration for `FolderDownloadCoordinator` (`34.4`).
///
/// Streams `GET /_s3nomi/manifest/{bucket}?prefix=<prefix>&format=ndjson` page-by-page (`O(1 page)`
/// zeroized memory), populating `BucketCatalogStore` and `SessionOobState::hydrated_coordinates`
/// so multi-worker folder downloads can group co-batched `__batch__` Autonomi containers by
/// `datamap` + `batchOffset` and execute with zero per-file `HEAD` round-trips.
pub fn hydrate_prefix_coordinates_for_session(
    session: &S3nomiSession,
    prefix: &str,
    bucket: Option<String>,
) -> Result<usize, S3nomiError> {
    let prewarmed_siv_key = session_master_key_if_siv_needed(session)?;
    let (
        http_client,
        target_bucket,
        custom_seeds,
        path_mode,
        siv_master_key,
        explicit_mode,
        tenant,
    ) = {
        let inner = session.read_inner();
        if inner.oob_state.is_recovery_only() {
            return Ok(0);
        }
        let target_bucket = inner.catalog.resolve_target_bucket(bucket);
        if target_bucket.trim().is_empty() {
            return Ok(0);
        }
        let Ok(client) = inner
            .vault_auth
            .require_http_client_for_bucket(&target_bucket)
        else {
            return Ok(0);
        };
        let mode = inner.vault_auth.path_mode();
        let mk =
            prewarmed_siv_key.or_else(|| inner.vault_auth.cached_derived_key().map(Zeroizing::new));
        (
            client,
            target_bucket,
            inner.oob_state.custom_bootstrap_seeds().to_vec(),
            mode,
            mk,
            inner.vault_auth.is_path_mode_explicit(),
            inner.vault_auth.config().tenant.clone(),
        )
    };

    if !check_oob_bootstrap_available(&http_client.endpoint, &custom_seeds)? {
        return Ok(0);
    }

    let clean_prefix = normalize_listing_prefix(prefix);
    let wire_prefix = if path_mode == ProfilePathMode::Siv {
        if let Some(ref mk) = siv_master_key {
            encrypt_siv_listing_prefix(mk, &target_bucket, &clean_prefix)?
        } else if !clean_prefix.is_empty() && explicit_mode {
            return Err(S3nomiError::missing_vault_key(
                "Vault key is required to encrypt SIV prefix coordinates query",
            ));
        } else {
            clean_prefix
        }
    } else {
        clean_prefix
    };
    let (resolved_map, binds_map) = match resolve_coordinates_with_bind_for_prefix_remote(
        &http_client,
        &target_bucket,
        &wire_prefix,
        None,
    ) {
        Ok(m) => m,
        Err(e) if e.code == S3nomiErrorCode::Cancelled => return Err(e),
        // Graceful fallback when connected to a plain S3 server or older gateway lacking `/_s3nomi/manifest`.
        Err(_) => return Ok(0),
    };
    if resolved_map.is_empty() {
        return Ok(0);
    }

    let mut meta_updates: Vec<ObjectMetadata> = Vec::with_capacity(resolved_map.len());
    let mut inner = session.write_inner();
    for (raw_wire_key, mut coords) in resolved_map {
        let (logical_key, was_siv) = if path_mode == ProfilePathMode::Siv {
            if let Some(ref mk) = siv_master_key {
                decode_wire_key_siv_or_cleartext(mk, &target_bucket, &raw_wire_key)
            } else {
                (raw_wire_key.clone(), false)
            }
        } else {
            (raw_wire_key.clone(), false)
        };
        if is_reserved_vault_sentinel_key(&logical_key) {
            continue;
        }
        if path_mode == ProfilePathMode::Siv && siv_master_key.is_some() {
            if was_siv {
                inner
                    .catalog
                    .remove_raw_wire_key_override(&target_bucket, &logical_key);
            } else {
                inner.catalog.record_raw_wire_key_override(
                    &target_bucket,
                    &logical_key,
                    raw_wire_key.clone(),
                );
            }
        }
        coords.key = logical_key.clone();
        let existing = inner
            .catalog
            .get_visible_object_in_bucket(&target_bucket, &logical_key);
        let last_mod = existing
            .as_ref()
            .map(|o| o.last_modified_epoch_ms)
            .unwrap_or(0);
        let size_bytes = existing
            .as_ref()
            .map(|o| o.size_bytes)
            .filter(|&s| s > 0)
            .unwrap_or(coords.size_bytes.max(coords.file_length));
        let entry_bind = binds_map.get(&raw_wire_key).cloned();
        if let Some(ref btag) = entry_bind {
            record_object_s3n_bind(
                &http_client.endpoint,
                &tenant,
                &target_bucket,
                &raw_wire_key,
                Some(btag),
            );
        }
        meta_updates.push(ObjectMetadata {
            key: logical_key,
            size_bytes,
            last_modified_epoch_ms: last_mod,
            data_map: coords.data_map.clone(),
            batch_offset: coords.batch_offset,
            file_length: coords.file_length,
            is_standalone: coords.is_standalone,
            s3n_bind: entry_bind,
        });
        inner
            .oob_state
            .record_hydrated_coordinates(&target_bucket, coords);
    }
    let total_hydrated = meta_updates.len();
    inner.apply_datamap_updates(&target_bucket, meta_updates);
    Ok(total_hydrated)
}

/// Streams raw S3 ciphertext from the HTTP gateway into a pre-validated `resolved_target` via
/// [`crate::fs_security::AtomicPartFile`] (`O_NOFOLLOW`, `0600`, `sync_all()`), verifying
/// single-part 64-hex BLAKE3 `ETag` prior to atomic commit (`34.4`).
#[cfg(not(target_arch = "wasm32"))]
pub fn stream_raw_gateway_to_resolved_path(
    target: &PreparedDownloadTarget,
    expected_etag: Option<&str>,
    original_file_path: &std::path::Path,
    resolved_target: &std::path::Path,
    overwrite: bool,
) -> Result<String, S3nomiError> {
    stream_raw_gateway_to_resolved_path_with_wire_key(
        target,
        &target.clean_key,
        expected_etag,
        original_file_path,
        resolved_target,
        overwrite,
    )
}

#[cfg(not(target_arch = "wasm32"))]
pub(crate) fn stream_raw_gateway_to_resolved_path_with_wire_key(
    target: &PreparedDownloadTarget,
    wire_key: &str,
    expected_etag: Option<&str>,
    original_file_path: &std::path::Path,
    resolved_target: &std::path::Path,
    overwrite: bool,
) -> Result<String, S3nomiError> {
    let parent_dir = resolved_target
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| std::path::Path::new("."));
    let mut part_file =
        crate::fs_security::AtomicPartFile::create_sibling(parent_dir, original_file_path)?;

    target.http_client.stream_raw_object_to_file(
        &target.target_bucket,
        wire_key,
        target.expected_size,
        expected_etag,
        part_file.file_mut()?,
    )?;
    part_file.sync_and_close()?;
    part_file.commit_to_target(resolved_target, original_file_path, overwrite)?;
    Ok(resolved_target.to_string_lossy().to_string())
}

/// Streams raw S3 ciphertext from the HTTP gateway into `dl_dir` via non-overwriting `stem (n).ext`
/// [`crate::fs_security::AtomicPartFile`] commit, verifying single-part 64-hex BLAKE3 `ETag`
/// prior to commit (`34.4`).
#[cfg(not(target_arch = "wasm32"))]
pub fn stream_raw_gateway_to_downloads_dir(
    target: &PreparedDownloadTarget,
    expected_etag: Option<&str>,
    dl_dir: &str,
) -> Result<String, S3nomiError> {
    stream_raw_gateway_to_downloads_dir_with_wire_key(
        target,
        &target.clean_key,
        expected_etag,
        dl_dir,
    )
}

#[cfg(not(target_arch = "wasm32"))]
pub(crate) fn stream_raw_gateway_to_downloads_dir_with_wire_key(
    target: &PreparedDownloadTarget,
    wire_key: &str,
    expected_etag: Option<&str>,
    dl_dir: &str,
) -> Result<String, S3nomiError> {
    let valid_dl_dir = crate::fs_security::validate_downloads_dir_path(dl_dir)?;
    let probe_candidate =
        crate::fs_security::resolve_download_target_in_dir(&valid_dl_dir, &target.clean_key)?;
    let sanitized = probe_candidate
        .file_name()
        .and_then(|n| n.to_str())
        .map(str::to_string)
        .unwrap_or_else(|| sanitize_download_filename(&target.clean_key));
    let dir = std::path::Path::new(&valid_dl_dir);
    let base = std::path::Path::new(&sanitized);
    let stem = base
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or(&sanitized);
    let ext = base.extension().and_then(|e| e.to_str());

    crate::fs_security::verify_path_no_symlinks(&probe_candidate, true)?;
    let canonical_probe =
        crate::fs_security::prepare_canonical_parent_and_leaf(&probe_candidate, true)?;
    let canonical_dir = canonical_probe
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(dir);

    let mut part_file =
        crate::fs_security::AtomicPartFile::create_sibling(canonical_dir, &probe_candidate)?;
    target.http_client.stream_raw_object_to_file(
        &target.target_bucket,
        wire_key,
        target.expected_size,
        expected_etag,
        part_file.file_mut()?,
    )?;
    part_file.sync_and_close()?;

    let mut n = 0u32;
    loop {
        let candidate_name = if n == 0 {
            sanitized.clone()
        } else {
            match ext {
                Some(e) => format!("{stem} ({n}).{e}"),
                None => format!("{stem} ({n})"),
            }
        };
        let resolved_candidate = canonical_dir.join(&candidate_name);
        if resolved_candidate.exists() || resolved_candidate.symlink_metadata().is_ok() {
            n = n.saturating_add(1);
            continue;
        }
        match part_file.try_commit_non_overwriting(&resolved_candidate) {
            Ok(()) => return Ok(resolved_candidate.to_string_lossy().to_string()),
            Err(e) if e.code == S3nomiErrorCode::AlreadyExists => {
                n = n.saturating_add(1);
                continue;
            }
            Err(e) => return Err(e),
        }
    }
}

/// Downloads raw S3 ciphertext `<= 64 MiB` from the HTTP gateway into an in-memory [`S3nomiPayload`],
/// verifying single-part 64-hex BLAKE3 `ETag` when available (`34.4`).
pub fn download_raw_gateway_object_to_payload(
    target: &PreparedDownloadTarget,
    expected_etag_hint: Option<&str>,
) -> Result<S3nomiPayload, S3nomiError> {
    download_raw_gateway_object_to_payload_with_wire_key(
        target,
        &target.clean_key,
        expected_etag_hint,
    )
}

pub(crate) fn download_raw_gateway_object_to_payload_with_wire_key(
    target: &PreparedDownloadTarget,
    wire_key: &str,
    expected_etag_hint: Option<&str>,
) -> Result<S3nomiPayload, S3nomiError> {
    let (raw_bytes, resp_etag) = target.http_client.get_object_with_etag_and_size_hint(
        &target.target_bucket,
        wire_key,
        target.expected_size,
    )?;
    ensure_download_fits_in_memory(raw_bytes.len() as u64)?;
    let effective_etag = if !resp_etag.is_empty() {
        Some(resp_etag.as_str())
    } else {
        expected_etag_hint.filter(|s| !normalize_etag(s).is_empty())
    };
    let digest = blake3::hash(&raw_bytes);
    let mut actual_blake3 = *digest.as_bytes();
    let verify_res = verify_raw_ciphertext_blake3_etag(effective_etag, &actual_blake3);
    actual_blake3.zeroize();
    verify_res?;
    Ok(S3nomiPayload::new(raw_bytes))
}

// ============================================================================
// Web Out-of-Band Frame Processor (`34.4`)
// ============================================================================

struct WebOobStrictV3State {
    master_key: Zeroizing<[u8; 32]>,
    http_client_for_diag: Option<Box<S3HttpClient>>,
    endpoint: String,
    target_bucket: String,
    clean_key: String,
    wire_key: String,
    recovery_alt_bind_key: Option<String>,
    effective_tenant: String,
    is_recovery_only: bool,
    catalog_s3n_bind: Option<String>,
    layout: Option<V3WireLayout>,
    decryptor: Option<Box<StreamDecryptorV3>>,
    partial_chunk0: Zeroizing<Vec<u8>>,
    next_chunk_idx: u32,
    plain_hasher: Box<blake3::Hasher>,
}

enum WebOobProcessorMode {
    StrictV3(Box<WebOobStrictV3State>),
    RawCiphertext {
        expected_etag: Option<String>,
        wire_hasher: Box<blake3::Hasher>,
    },
}

impl Drop for WebOobProcessorMode {
    fn drop(&mut self) {
        match self {
            Self::StrictV3(st) => {
                st.partial_chunk0.zeroize();
                st.plain_hasher.zeroize();
            }
            Self::RawCiphertext { wire_hasher, .. } => {
                wire_hasher.zeroize();
            }
        }
    }
}

struct WebOobStreamProcessorInner {
    total_wire_bytes: u64,
    wire_offset_requested: u64,
    wire_bytes_processed: u64,
    total_output_bytes: u64,
    finished: bool,
    cancel_flag: Arc<AtomicBool>,
    telemetry: Arc<OobReadTelemetry>,
    mode: WebOobProcessorMode,
}

/// Stateful `Zeroizing` Rust frame processor for Web Vault Out-of-Band WebRTC Direct reads (`34.4`).
///
/// Keeps the 256-bit `master_key` strictly inside Rust memory (`Zeroizing<[u8; 32]>`), tells Dart
/// the exact `[rel_offset .. rel_offset + length)` wire slice to pull from `web/pkg-oob/` (`<= 8 MiB`
/// per read), authenticates & decrypts `S3N\x03` frames in-place (or hashes raw ciphertext against
/// single-part 64-hex BLAKE3 `ETag`), and increments `oob_reads_completed` upon verified `finish()`.
pub struct WebOobStreamProcessorCore {
    inner: Mutex<WebOobStreamProcessorInner>,
}

impl WebOobStreamProcessorCore {
    pub fn begin_for_session(
        session: &S3nomiSession,
        key: &str,
        bucket: Option<String>,
        total_wire_bytes: u64,
        raw_ciphertext: bool,
        expected_etag: Option<String>,
    ) -> Result<Self, S3nomiError> {
        let clean_key = validate_single_file_download_key(key)?;
        let session_ui_privacy_proxy = session.explicit_ui_privacy_proxy_read();
        let derived_for_strict = if raw_ciphertext {
            None
        } else {
            let (is_rec_pre, is_rec_raw_only) = {
                let inner = session.read_inner();
                (
                    inner.oob_state.is_recovery_only(),
                    inner.oob_state.is_recovery_raw_only(),
                )
            };
            if is_rec_pre
                && (session_ui_privacy_proxy
                    || crate::s3_utils::privacy_proxy_read_for_endpoint(None))
            {
                return Err(S3nomiError::new(
                    S3nomiErrorCode::OutOfBandUdpBlocked,
                    "Gateway-offline sovereign manifest recovery has no gateway HTTPS path and is blocked while Privacy Proxy Read or proxy mode is active",
                ));
            }
            if is_rec_raw_only {
                return Err(S3nomiError::missing_vault_key(
                    "This offline recovery session was mounted in passphrase-free Raw Ciphertext mode; use Download Raw Ciphertext or remount with your Tenant ID and Vault Passphrase",
                ));
            }
            Some(Zeroizing::new(session.derive_vault_key()?))
        };
        let (
            is_recovery_only,
            target_bucket,
            wire_key,
            recovery_alt_bind_key,
            effective_tenant,
            endpoint,
            catalog_s3n_bind,
            http_client_for_diag,
            cancel_flag,
            telemetry,
        ) = {
            let inner = session.read_inner();
            let is_rec = inner.oob_state.is_recovery_only();
            let tb = inner.catalog.resolve_target_bucket(bucket);
            let client = inner.vault_auth.clone_http_client_for_bucket(&tb);
            let cancel = client.cancel_flag.clone();
            let diag_client = client.is_configured().then(|| Box::new(client));
            let ep = inner.vault_auth.config().endpoint.clone();
            let ten = inner.vault_auth.config().tenant.clone();
            let wkey = if raw_ciphertext {
                clean_key.clone()
            } else {
                resolve_wire_object_key_in_state(
                    &inner.vault_auth,
                    &inner.catalog,
                    &tb,
                    &clean_key,
                    true,
                    true,
                )?
            };
            let alt_bind = if is_rec
                && inner.oob_state.recovery_archive_format_label() == Some("sealed_v3")
                && wkey != clean_key
            {
                Some(clean_key.clone())
            } else {
                None
            };
            let cat_bind = inner
                .catalog
                .get_visible_object_in_bucket(&tb, &clean_key)
                .and_then(|o| o.s3n_bind)
                .or_else(|| lookup_object_s3n_bind(&ep, &ten, &tb, &wkey));
            (
                is_rec,
                tb,
                wkey,
                alt_bind,
                ten,
                ep,
                cat_bind,
                diag_client,
                cancel,
                Arc::clone(inner.oob_state.telemetry()),
            )
        };
        if is_recovery_only
            && (session_ui_privacy_proxy || crate::s3_utils::privacy_proxy_read_for_endpoint(None))
        {
            return Err(S3nomiError::new(
                S3nomiErrorCode::OutOfBandUdpBlocked,
                "Gateway-offline sovereign manifest recovery has no gateway HTTPS path and is blocked while Privacy Proxy Read or proxy mode is active",
            ));
        }

        let mode = if raw_ciphertext {
            let cleaned_etag = expected_etag
                .map(|e| normalize_etag(&e))
                .filter(|e| !e.is_empty());
            WebOobProcessorMode::RawCiphertext {
                expected_etag: cleaned_etag,
                wire_hasher: Box::new(blake3::Hasher::new()),
            }
        } else {
            let derived = derived_for_strict.ok_or_else(|| {
                S3nomiError::missing_vault_key(
                    "Vault passphrase is required for zero-knowledge encryption/decryption",
                )
            })?;
            if total_wire_bytes == 0 {
                return Err(S3nomiError::aead_decryption_failed(format!(
                    "Failed to decrypt '{clean_key}': Empty 0-byte wire payload lacks 48-byte S3N\\x03 authenticated vault envelope"
                )));
            }
            WebOobProcessorMode::StrictV3(Box::new(WebOobStrictV3State {
                master_key: derived,
                http_client_for_diag,
                endpoint,
                target_bucket,
                clean_key,
                wire_key,
                recovery_alt_bind_key,
                effective_tenant,
                is_recovery_only,
                catalog_s3n_bind,
                layout: None,
                decryptor: None,
                partial_chunk0: Zeroizing::new(Vec::new()),
                next_chunk_idx: 0,
                plain_hasher: Box::new(blake3::Hasher::new()),
            }))
        };

        Ok(Self {
            inner: Mutex::new(WebOobStreamProcessorInner {
                total_wire_bytes,
                wire_offset_requested: 0,
                wire_bytes_processed: 0,
                total_output_bytes: if raw_ciphertext { total_wire_bytes } else { 0 },
                finished: false,
                cancel_flag,
                telemetry,
                mode,
            }),
        })
    }

    pub fn total_output_bytes(&self) -> u64 {
        let guard = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        guard.total_output_bytes
    }

    pub fn blake3_hex(&self) -> String {
        let guard = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        match &guard.mode {
            WebOobProcessorMode::StrictV3(st) => st.plain_hasher.finalize().to_hex().to_string(),
            WebOobProcessorMode::RawCiphertext { wire_hasher, .. } => {
                wire_hasher.finalize().to_hex().to_string()
            }
        }
    }

    /// Computes the next `[rel_offset .. rel_offset + length)` wire range Dart should fetch from
    /// `WebOobRangeReaderHandle.readWireRange`, or `None` once all wire bytes have been supplied.
    pub fn next_wire_read_range(&self) -> Result<Option<WebWireByteRange>, S3nomiError> {
        let guard = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        if guard.cancel_flag.load(Ordering::Relaxed) {
            return Err(S3nomiError::cancelled());
        }
        if guard.finished || guard.wire_bytes_processed >= guard.total_wire_bytes {
            return Ok(None);
        }
        match &guard.mode {
            WebOobProcessorMode::RawCiphertext { .. } => {
                let rem = guard
                    .total_wire_bytes
                    .saturating_sub(guard.wire_bytes_processed);
                let len = rem.min(STREAM_CHUNK_PLAIN_LEN as u64);
                Ok(Some(WebWireByteRange {
                    rel_offset: guard.wire_bytes_processed,
                    length: len,
                }))
            }
            WebOobProcessorMode::StrictV3(st) => {
                let WebOobStrictV3State {
                    layout,
                    partial_chunk0,
                    next_chunk_idx,
                    ..
                } = &**st;
                let Some(v3_layout) = layout else {
                    let initial_probe_cap = (ENVELOPE_HEADER_LEN + STREAM_FRAME_WIRE_LEN) as u64;
                    let len = guard.total_wire_bytes.min(initial_probe_cap);
                    return Ok(Some(WebWireByteRange {
                        rel_offset: 0,
                        length: len,
                    }));
                };
                if *next_chunk_idx == 0 {
                    let (_, end0) = v3_layout.chunk_wire_range(0)?;
                    let have = partial_chunk0.len() as u64;
                    if have >= end0 {
                        return Err(S3nomiError::internal(
                            "Chunk 0 already buffered in WebOobStreamProcessor",
                        ));
                    }
                    return Ok(Some(WebWireByteRange {
                        rel_offset: have,
                        length: end0 - have,
                    }));
                }
                if *next_chunk_idx >= v3_layout.total_chunks {
                    return Ok(None);
                }
                let (start, end_excl) = v3_layout.chunk_wire_range(*next_chunk_idx)?;
                Ok(Some(WebWireByteRange {
                    rel_offset: start,
                    length: end_excl - start,
                }))
            }
        }
    }

    /// Feeds the wire slice fetched for [`Self::next_wire_read_range`], returning `Ok(Some(bytes))`
    /// when an authenticated plaintext frame (or raw ciphertext slice) is ready to write, or
    /// `Ok(None)` if Chunk 0 has `chunk_shift == 24` (`16 MiB`) and needs one extra tail slice.
    pub fn push_wire_chunk(&self, wire_chunk: Vec<u8>) -> Result<Option<Vec<u8>>, S3nomiError> {
        let mut incoming = Zeroizing::new(wire_chunk);
        let mut guard = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        if guard.cancel_flag.load(Ordering::Relaxed) {
            return Err(S3nomiError::cancelled());
        }
        if guard.finished {
            return Err(S3nomiError::internal(
                "WebOobStreamProcessor received wire bytes after completion",
            ));
        }
        if incoming.is_empty() {
            return Err(S3nomiError::stream_interrupted(
                "Web Out-of-Band reader returned an unexpected empty 0-byte wire chunk",
            ));
        }

        let total_wire_bytes = guard.total_wire_bytes;
        let prev_wire_processed = guard.wire_bytes_processed;
        let new_total_output_opt: Option<u64>;
        let result = match &mut guard.mode {
            WebOobProcessorMode::RawCiphertext { wire_hasher, .. } => {
                let next_processed = prev_wire_processed
                    .checked_add(incoming.len() as u64)
                    .ok_or_else(|| S3nomiError::internal("Wire byte counter overflow"))?;
                if next_processed > total_wire_bytes {
                    return Err(S3nomiError::aead_decryption_failed(format!(
                        "Web Out-of-Band raw stream exceeded declared wire length ({next_processed} > {total_wire_bytes})"
                    )));
                }
                wire_hasher.update(&incoming);
                guard.wire_bytes_processed = next_processed;
                guard.wire_offset_requested = next_processed;
                return Ok(Some(std::mem::take(&mut *incoming)));
            }
            WebOobProcessorMode::StrictV3(st) => {
                let WebOobStrictV3State {
                    master_key,
                    http_client_for_diag,
                    endpoint,
                    target_bucket,
                    clean_key,
                    wire_key,
                    recovery_alt_bind_key,
                    effective_tenant,
                    is_recovery_only,
                    catalog_s3n_bind,
                    layout,
                    decryptor,
                    partial_chunk0,
                    next_chunk_idx,
                    plain_hasher,
                } = &mut **st;
                if *next_chunk_idx == 0 {
                    if layout.is_none() {
                        if let Err(e) = ensure_leading_v3_magic(&incoming) {
                            return Err(e.with_prefix(format!("Failed to decrypt '{clean_key}'")));
                        }
                        if total_wire_bytes < ENVELOPE_OVERHEAD_LEN as u64
                            || incoming.len() < ENVELOPE_HEADER_LEN
                        {
                            return Err(S3nomiError::aead_decryption_failed(format!(
                                "Failed to decrypt '{clean_key}': Payload too short for ChaCha20-Poly1305 v3 envelope"
                            )));
                        }
                        let header =
                            EnvelopeHeaderV3::decode(&incoming[..ENVELOPE_HEADER_LEN]).map_err(
                                |e| e.with_prefix(format!("Failed to decrypt '{clean_key}'")),
                            )?;
                        let mut hdr32 = [0u8; ENVELOPE_HEADER_LEN];
                        hdr32.copy_from_slice(&incoming[..ENVELOPE_HEADER_LEN]);
                        verify_object_s3n_bind_header(
                            &ObjectBindCheckContext {
                                http_client: http_client_for_diag.as_deref(),
                                endpoint,
                                tenant: effective_tenant,
                                target_bucket,
                                clean_key: wire_key,
                                master_key,
                                is_recovery_only: *is_recovery_only,
                                catalog_s3n_bind: catalog_s3n_bind.as_deref(),
                                inline_s3n_bind: None,
                                recovery_alt_bind_key: recovery_alt_bind_key.as_deref(),
                            },
                            &hdr32,
                        )?;
                        let computed_layout = V3WireLayout::compute(header, total_wire_bytes)
                            .map_err(|e| {
                                e.with_prefix(format!("Failed to decrypt '{clean_key}'"))
                            })?;
                        new_total_output_opt = Some(computed_layout.total_plaintext_len);
                        let (_, end0) = computed_layout.chunk_wire_range(0)?;

                        if (incoming.len() as u64) > end0 {
                            let end0_usize = end0 as usize;
                            incoming[end0_usize..].zeroize();
                            incoming.truncate(end0_usize);
                        }

                        if (incoming.len() as u64) < end0 {
                            *layout = Some(computed_layout);
                            *partial_chunk0 = incoming;
                            None
                        } else {
                            let dec = StreamDecryptorV3::from_header_bytes(
                                **master_key,
                                &incoming[..ENVELOPE_HEADER_LEN],
                            )
                            .map_err(|e| {
                                e.with_prefix(format!("Failed to decrypt '{clean_key}'"))
                            })?;
                            *layout = Some(computed_layout);
                            *decryptor = Some(Box::new(dec));
                            Some((incoming, end0))
                        }
                    } else {
                        let computed_layout = *layout.as_ref().ok_or_else(|| {
                            S3nomiError::internal("Missing V3WireLayout in WebOobStreamProcessor")
                        })?;
                        new_total_output_opt = Some(computed_layout.total_plaintext_len);
                        let (_, end0) = computed_layout.chunk_wire_range(0)?;
                        let combined_len = partial_chunk0
                            .len()
                            .checked_add(incoming.len())
                            .ok_or_else(|| {
                                S3nomiError::object_too_large_for_buffer(
                                    "Chunk 0 length overflow in WebOobStreamProcessor",
                                )
                            })?;
                        if (combined_len as u64) != end0 {
                            return Err(S3nomiError::stream_interrupted(format!(
                                "Failed to decrypt '{clean_key}': truncated chunk 0 ({combined_len} of {end0} bytes)"
                            )));
                        }
                        try_grow_zeroizing_exact(
                            partial_chunk0,
                            combined_len,
                            "Web Out-of-Band chunk 0 completion buffer",
                        )?;
                        partial_chunk0.extend_from_slice(&incoming);
                        incoming.zeroize();
                        let dec = StreamDecryptorV3::from_header_bytes(
                            **master_key,
                            &partial_chunk0[..ENVELOPE_HEADER_LEN],
                        )
                        .map_err(|e| e.with_prefix(format!("Failed to decrypt '{clean_key}'")))?;
                        *decryptor = Some(Box::new(dec));
                        let full_chunk0 = std::mem::replace(partial_chunk0, Zeroizing::new(Vec::new()));
                        Some((full_chunk0, end0))
                    }
                    .map(|(mut raw_chunk0, end0)| -> Result<(Vec<u8>, u64), S3nomiError> {
                        let computed_layout = *layout.as_ref().ok_or_else(|| {
                            S3nomiError::internal("Missing V3WireLayout for Chunk 0 decrypt")
                        })?;
                        let is_final = computed_layout.total_chunks == 1;
                        let frame0_len = raw_chunk0.len() - ENVELOPE_HEADER_LEN;
                        raw_chunk0.copy_within(ENVELOPE_HEADER_LEN.., 0);
                        raw_chunk0[frame0_len..].zeroize();
                        raw_chunk0.truncate(frame0_len);

                        let dec = decryptor.as_mut().ok_or_else(|| {
                            S3nomiError::internal("Missing StreamDecryptorV3 for Chunk 0")
                        })?;
                        if let Err(e) = dec.decrypt_chunk_in_place(&mut raw_chunk0, is_final) {
                            raw_chunk0.zeroize();
                            if let Some(ref client) = http_client_for_diag {
                                return Err(diagnose_object_decryption_error(
                                    client,
                                    target_bucket,
                                    clean_key,
                                    effective_tenant,
                                    **master_key,
                                    e,
                                    false,
                                ));
                            }
                            return Err(e.with_prefix(format!("Failed to decrypt '{clean_key}'")));
                        }
                        plain_hasher.update(&raw_chunk0);
                        *next_chunk_idx = 1;
                        Ok((std::mem::take(&mut *raw_chunk0), end0))
                    })
                    .transpose()?
                } else {
                    new_total_output_opt = None;
                    let computed_layout = *layout.as_ref().ok_or_else(|| {
                        S3nomiError::internal("Missing V3WireLayout in WebOobStreamProcessor")
                    })?;
                    let idx = *next_chunk_idx;
                    if idx >= computed_layout.total_chunks {
                        return Err(S3nomiError::aead_decryption_failed(format!(
                            "Failed to decrypt '{clean_key}': trailing wire bytes after final frame"
                        )));
                    }
                    let (start, end_excl) = computed_layout.chunk_wire_range(idx)?;
                    let expected_len = (end_excl - start) as usize;
                    if incoming.len() != expected_len {
                        return Err(S3nomiError::stream_interrupted(format!(
                            "Failed to decrypt '{clean_key}': incomplete Web Out-of-Band frame {idx} ({} of {expected_len} bytes)",
                            incoming.len()
                        )));
                    }
                    let is_final = idx + 1 == computed_layout.total_chunks;
                    let dec = decryptor.as_mut().ok_or_else(|| {
                        S3nomiError::internal("Missing StreamDecryptorV3 in WebOobStreamProcessor")
                    })?;
                    if let Err(e) = dec.decrypt_chunk_in_place(&mut incoming, is_final) {
                        incoming.zeroize();
                        return Err(e.with_prefix(format!("Failed to decrypt '{clean_key}'")));
                    }
                    plain_hasher.update(&incoming);
                    *next_chunk_idx = idx + 1;
                    Some((std::mem::take(&mut *incoming), end_excl))
                }
            }
        };

        if let Some(total_plain) = new_total_output_opt {
            guard.total_output_bytes = total_plain;
        }
        match result {
            Some((plain_frame, processed_until)) => {
                guard.wire_bytes_processed = processed_until;
                guard.wire_offset_requested = processed_until;
                Ok(Some(plain_frame))
            }
            None => Ok(None),
        }
    }

    /// Finalizes stream integrity (`is_final == 1` AEAD anti-truncation in `StrictV3`, or
    /// single-part 64-hex BLAKE3 `ETag` verification in `RawCiphertext`) and increments
    /// `oob_reads_completed` (`34.4`).
    pub fn finish(&self) -> Result<(), S3nomiError> {
        let mut guard = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        if guard.cancel_flag.load(Ordering::Relaxed) {
            return Err(S3nomiError::cancelled());
        }
        if guard.finished {
            return Ok(());
        }
        if guard.wire_bytes_processed != guard.total_wire_bytes {
            return Err(S3nomiError::stream_interrupted(format!(
                "Truncated Web Out-of-Band stream: processed {} of {} expected wire bytes",
                guard.wire_bytes_processed, guard.total_wire_bytes
            )));
        }
        match &mut guard.mode {
            WebOobProcessorMode::StrictV3(st) => {
                let WebOobStrictV3State {
                    clean_key,
                    decryptor,
                    partial_chunk0,
                    ..
                } = &mut **st;
                partial_chunk0.zeroize();
                partial_chunk0.clear();
                let dec = decryptor.take().ok_or_else(|| {
                    S3nomiError::aead_decryption_failed(format!(
                        "Failed to decrypt '{clean_key}': stream ended before header authentication"
                    ))
                })?;
                dec.finish()
                    .map_err(|e| e.with_prefix(format!("Failed to decrypt '{clean_key}'")))?;
            }
            WebOobProcessorMode::RawCiphertext {
                expected_etag,
                wire_hasher,
            } => {
                let digest = wire_hasher.finalize();
                let mut actual_blake3 = *digest.as_bytes();
                let verify_res =
                    verify_raw_ciphertext_blake3_etag(expected_etag.as_deref(), &actual_blake3);
                actual_blake3.zeroize();
                verify_res?;
            }
        }
        guard.finished = true;
        guard.telemetry.record_oob_read_completed();
        Ok(())
    }
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests {
    use super::*;
    use crate::api::client::config::ConnectionConfig;
    use crate::api::client::oob_recovery::RecoveryManifestExportFormat;
    use crate::api::client::session::S3nomiSession;
    use crate::crypto_v3::{seal_single_chunk_v3_slice, seal_v3_in_place, StreamEncryptorV3};
    use crate::oob_read::ChunkFetcher;
    use crate::test_support::mock_s3::{StoredMockObject, TestS3Server};
    use ant_core::data::XorName;
    use bytes::Bytes;
    use std::collections::HashMap;
    use std::future::Future;
    use std::path::{Path, PathBuf};
    use std::pin::Pin;
    use std::sync::atomic::AtomicUsize;

    struct TempTestDir(PathBuf);

    impl TempTestDir {
        fn new(prefix: &str) -> Self {
            static COUNTER: AtomicUsize = AtomicUsize::new(1);
            let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
            let dir = std::env::temp_dir().join(format!(
                "s3nomi_oob_router_{prefix}_{}_{seq}",
                std::process::id()
            ));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).expect("create TempTestDir");
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755));
            }
            Self(dir)
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TempTestDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[derive(Clone, Default)]
    struct MockAutonomiMesh {
        chunks: Arc<Mutex<HashMap<XorName, Bytes>>>,
        fetches: Arc<AtomicUsize>,
        forced_err: Arc<Mutex<Option<S3nomiError>>>,
    }

    impl MockAutonomiMesh {
        fn store_container(&self, container_bytes: &[u8]) -> String {
            let (dm, encrypted_chunks) =
                self_encryption::encrypt(Bytes::copy_from_slice(container_bytes))
                    .expect("self_encryption::encrypt");
            let mut guard = self.chunks.lock().unwrap();
            for c in encrypted_chunks {
                let addr = self_encryption::hash::content_hash(chunk::content_ref(&c)).0;
                guard.insert(addr, c.content);
            }
            format!(
                "autonomi://{}",
                serde_json::to_string(&dm).expect("serialize DataMap")
            )
        }

        fn set_error(&self, err: Option<S3nomiError>) {
            *self.forced_err.lock().unwrap() = err;
        }
    }

    mod chunk {
        pub(super) fn content_ref(c: &self_encryption::EncryptedChunk) -> &[u8] {
            &c.content
        }
    }

    impl ChunkFetcher for MockAutonomiMesh {
        fn fetch_chunk<'a>(
            &'a self,
            addr: XorName,
        ) -> Pin<Box<dyn Future<Output = Result<Option<Bytes>, S3nomiError>> + Send + 'a>> {
            Box::pin(async move {
                self.fetches.fetch_add(1, Ordering::SeqCst);
                if let Some(err) = self.forced_err.lock().unwrap().clone() {
                    return Err(err);
                }
                Ok(self.chunks.lock().unwrap().get(&addr).cloned())
            })
        }
    }

    fn seed_mock_object(
        server: &TestS3Server,
        bucket: &str,
        key: &str,
        bytes: Vec<u8>,
        etag_hex: &str,
        datamap: &str,
        batch_offset: u64,
    ) {
        let file_length = bytes.len() as u64;
        server.with_store(|s| {
            s.put_object_record(
                bucket,
                StoredMockObject {
                    key: key.to_string(),
                    bytes,
                    etag: etag_hex.to_string(),
                    datamap: datamap.to_string(),
                    batch_offset,
                    file_length,
                    standalone: false,
                    last_modified: "2026-12-07T00:00:00Z".to_string(),
                    version_id: None,
                    is_latest: Some(true),
                    s3n_bind: None,
                    user_metadata: std::collections::BTreeMap::new(),
                },
            );
        });
    }

    fn count_get_object_requests(server: &TestS3Server, bucket: &str, key: &str) -> usize {
        let needle = format!("/{bucket}/{key}");
        server
            .recorded_requests()
            .into_iter()
            .filter(|r| r.method == "GET" && r.path == needle)
            .count()
    }

    fn build_connected_session(
        endpoint: &str,
        tenant: &str,
        bucket: &str,
        passphrase: &str,
    ) -> S3nomiSession {
        let session = S3nomiSession::new(ConnectionConfig {
            endpoint: endpoint.to_string(),
            tenant: tenant.to_string(),
            bucket: bucket.to_string(),
            access_key: "AKIA_OOB_TEST".to_string(),
            secret_key: "SECRET_OOB_TEST_KEY".to_string(),
            passphrase: passphrase.to_string(),
        });
        session.set_object_path_encryption_mode(
            crate::api::client::config::ObjectPathEncryptionMode::Cleartext,
        );
        session.set_gateway_session_active(true);
        session
    }

    #[test]
    fn committed_reads_stream_oob_with_zero_http_get_and_strict_exclusive_fallbacks() {
        let server = TestS3Server::start();
        let tenant = "oob-tenant";
        let bucket = "oob-vault";
        let pass = "OobVaultPassphrase!2026";
        let session = build_connected_session(&server.endpoint(), tenant, bucket, pass);
        let master_key = session.derive_vault_key().expect("derive_vault_key");

        let plain_a = b"Committed Autonomi P2P zero-egress payload alpha (4 KiB)!".repeat(80);
        let wire_a = seal_single_chunk_v3_slice(&plain_a, master_key).expect("seal_v3");
        let etag_a = blake3::hash(&wire_a).to_hex().to_string();
        let mut hdr_a = [0u8; ENVELOPE_HEADER_LEN];
        hdr_a.copy_from_slice(&wire_a[..ENVELOPE_HEADER_LEN]);
        let bind_a = crate::crypto_v3::derive_object_path_bind_tag_hex(
            &master_key,
            bucket,
            "docs/alpha.bin",
            &hdr_a,
        );

        let mesh = MockAutonomiMesh::default();
        let dm_uri_a = mesh.store_container(&wire_a);

        seed_mock_object(
            &server,
            bucket,
            "docs/alpha.bin",
            wire_a.to_vec(),
            &etag_a,
            &dm_uri_a,
            0,
        );
        server.with_store(|s| {
            if let Some(obj) = s
                .objects
                .get_mut(&(bucket.to_string(), "docs/alpha.bin".to_string()))
            {
                obj.s3n_bind = Some(bind_a);
            }
        });

        let plain_spooled = b"Uncommitted spooled NVMe gateway fallback payload!".repeat(70);
        let wire_spooled =
            seal_single_chunk_v3_slice(&plain_spooled, master_key).expect("seal_spooled");
        let etag_spooled = blake3::hash(&wire_spooled).to_hex().to_string();
        let mut hdr_s = [0u8; ENVELOPE_HEADER_LEN];
        hdr_s.copy_from_slice(&wire_spooled[..ENVELOPE_HEADER_LEN]);
        let bind_s = crate::crypto_v3::derive_object_path_bind_tag_hex(
            &master_key,
            bucket,
            "docs/spooled.bin",
            &hdr_s,
        );
        seed_mock_object(
            &server,
            bucket,
            "docs/spooled.bin",
            wire_spooled.to_vec(),
            &etag_spooled,
            "spooled",
            0,
        );
        server.with_store(|s| {
            if let Some(obj) = s
                .objects
                .get_mut(&(bucket.to_string(), "docs/spooled.bin".to_string()))
            {
                obj.s3n_bind = Some(bind_s);
            }
        });

        let tmp = TempTestDir::new("routing");
        let _pp_read = crate::s3_utils::privacy_proxy_test_read_lock();
        let _guard = TestOobFetcherGuard::install(Arc::new(mesh.clone()));

        // 1. Unhydrated committed object resolves coordinates via HEAD (0 HTTP GETs) and downloads OOB.
        let out_a = tmp.path().join("alpha.bin");
        let saved = session
            .download_object_to_path(
                "docs/alpha.bin".to_string(),
                out_a.to_string_lossy().into_owned(),
                false,
            )
            .expect("OOB download_object_to_path");
        assert_eq!(std::fs::read(&saved).unwrap(), plain_a);
        assert_eq!(
            count_get_object_requests(&server, bucket, "docs/alpha.bin"),
            0
        );
        assert_eq!(session.get_oob_read_telemetry().oob_reads_completed, 1);

        // 2. Payload + StreamingDownloadSession also execute OOB with 0 HTTP GETs.
        let payload = session
            .download_object_to_payload("docs/alpha.bin".to_string())
            .expect("OOB download_object_to_payload");
        assert_eq!(payload.into_bytes(), plain_a);

        let stream_dl = session
            .begin_streaming_download_mode("docs/alpha.bin".to_string(), None, false)
            .expect("OOB begin_streaming_download_mode");
        let mut streamed = Vec::new();
        while let Some(chunk) = session
            .read_next_streaming_download_chunk(&stream_dl)
            .expect("OOB read_next_streaming_download_chunk")
        {
            streamed.extend_from_slice(&chunk);
        }
        assert_eq!(streamed, plain_a);
        assert_eq!(
            count_get_object_requests(&server, bucket, "docs/alpha.bin"),
            0
        );
        assert_eq!(session.get_oob_read_telemetry().oob_reads_completed, 3);

        // 3. Spooled object falls back cleanly to HTTP GET and increments gateway_spooled_fallbacks.
        let spooled_payload = session
            .download_object_to_payload("docs/spooled.bin".to_string())
            .expect("spooled fallback");
        assert_eq!(spooled_payload.into_bytes(), plain_spooled);
        assert_eq!(
            count_get_object_requests(&server, bucket, "docs/spooled.bin"),
            1
        );
        assert_eq!(
            session.get_oob_read_telemetry().gateway_spooled_fallbacks,
            1
        );

        // 4. OutOfBandUdpBlocked falls back to HTTP GET/Range when legacy gateway lacks
        //    `/_s3nomi/chunks/` and increments gateway_udp_blocked_fallbacks.
        server.with_store(|st| st.blind_chunks_disabled = true);
        mesh.set_error(Some(S3nomiError::out_of_band_udp_blocked(
            "simulated UDP block",
        )));
        let udp_fallback_payload = session
            .download_object_to_payload("docs/alpha.bin".to_string())
            .expect("UDP blocked fallback");
        assert_eq!(udp_fallback_payload.into_bytes(), plain_a);
        assert_eq!(
            count_get_object_requests(&server, bucket, "docs/alpha.bin"),
            1
        );
        assert_eq!(
            session
                .get_oob_read_telemetry()
                .gateway_udp_blocked_fallbacks,
            1
        );

        // 5. OutOfBandP2pFailed falls back to authenticated HTTP GetObject (43.2),
        //    whereas cryptographic / attestation errors (e.g. AeadDecryptionFailed) MUST fail closed!
        mesh.set_error(Some(S3nomiError::out_of_band_p2p_failed(
            "chunk quorum missing",
        )));
        let p2p_fallback_payload = session
            .download_object_to_payload("docs/alpha.bin".to_string())
            .expect("P2P failure should fall back to authenticated GetObject");
        assert_eq!(p2p_fallback_payload.into_bytes(), plain_a);
        assert_eq!(
            count_get_object_requests(&server, bucket, "docs/alpha.bin"),
            2
        );

        mesh.set_error(Some(S3nomiError::aead_decryption_failed(
            "corrupted tag must not fall back",
        )));
        let crypto_err = session
            .download_object_to_payload("docs/alpha.bin".to_string())
            .expect_err("cryptographic failure must never fall back to HTTP");
        assert_eq!(crypto_err.code, S3nomiErrorCode::AeadDecryptionFailed);
        assert_eq!(
            count_get_object_requests(&server, bucket, "docs/alpha.bin"),
            2
        );
    }

    #[test]
    fn bespoke_non_v3_ciphertext_fails_closed_by_default_and_verifies_blake3_on_explicit_raw_download(
    ) {
        let server = TestS3Server::start();
        let tenant = "bespoke-tenant";
        let bucket = "bespoke-bucket";
        let pass = "BespokeVaultPass!2026";

        // Simulated external `age` / `rclone` pre-encrypted ciphertext lacking `S3N\x03`.
        let mut bespoke_ct = b"age-encryption.org/v1\n-> X25519 external ciphertext\n".to_vec();
        bespoke_ct.extend((0..4096u32).map(|i| ((i.wrapping_mul(73) ^ 0xA5) & 0xFF) as u8));
        let good_etag = blake3::hash(&bespoke_ct).to_hex().to_string();

        let mesh = MockAutonomiMesh::default();
        // Embed inside a batched container at non-zero batch_offset!
        let mut batch_container = vec![0xEEu8; 512];
        let batch_offset = batch_container.len() as u64;
        batch_container.extend_from_slice(&bespoke_ct);
        batch_container.extend_from_slice(&[0x77u8; 256]);
        let batch_dm_uri = mesh.store_container(&batch_container);

        seed_mock_object(
            &server,
            bucket,
            "external/backup.age",
            bespoke_ct.clone(),
            &good_etag,
            &batch_dm_uri,
            batch_offset,
        );
        let bad_etag = "f".repeat(64);
        seed_mock_object(
            &server,
            bucket,
            "external/tampered.age",
            bespoke_ct.clone(),
            &bad_etag,
            &batch_dm_uri,
            batch_offset,
        );

        let session = build_connected_session(&server.endpoint(), tenant, bucket, pass);
        let tmp = TempTestDir::new("bespoke");
        let _pp_read = crate::s3_utils::privacy_proxy_test_read_lock();
        let _guard = TestOobFetcherGuard::install(Arc::new(mesh));

        // Upfront prefix coordinate hydration (`?prefix=external/`).
        let hydrated = session
            .hydrate_prefix_coordinates("external/".to_string(), None)
            .expect("hydrate_prefix_coordinates");
        assert_eq!(hydrated, 2);

        // Default strict v3 download fails closed with NonV3BespokeCiphertext and zero HTTP GETs!
        let strict_path = tmp.path().join("strict_fail.age");
        let strict_err = session
            .download_object_to_path_mode(
                "external/backup.age".to_string(),
                strict_path.to_string_lossy().into_owned(),
                false,
                None,
                false,
            )
            .expect_err("strict v3 must reject non-S3N\\x03 payload");
        assert_eq!(strict_err.code, S3nomiErrorCode::NonV3BespokeCiphertext);
        assert!(!strict_path.exists());
        assert_eq!(
            count_get_object_requests(&server, bucket, "external/backup.age"),
            0
        );

        // Explicit raw_ciphertext: true succeeds Out-of-Band and verifies BLAKE3 ETag!
        let raw_path = tmp.path().join("verified_raw.age");
        session
            .download_object_to_path_mode(
                "external/backup.age".to_string(),
                raw_path.to_string_lossy().into_owned(),
                false,
                None,
                true,
            )
            .expect("explicit raw ciphertext download");
        assert_eq!(std::fs::read(&raw_path).unwrap(), bespoke_ct);
        assert_eq!(
            count_get_object_requests(&server, bucket, "external/backup.age"),
            0
        );

        // Tampered BLAKE3 ETag in raw_ciphertext mode fails closed BEFORE AtomicPartFile commit!
        let tampered_path = tmp.path().join("tampered_raw.age");
        let tampered_err = session
            .download_object_to_path_mode(
                "external/tampered.age".to_string(),
                tampered_path.to_string_lossy().into_owned(),
                false,
                None,
                true,
            )
            .expect_err("BLAKE3 ETag mismatch must reject raw ciphertext commit");
        assert_eq!(tampered_err.code, S3nomiErrorCode::AeadDecryptionFailed);
        assert!(!tampered_path.exists());
        assert_eq!(
            count_get_object_requests(&server, bucket, "external/tampered.age"),
            0
        );
    }

    #[test]
    fn web_oob_stream_processor_handles_custom_chunk_shift_multi_frame_and_raw_blake3() {
        let server = TestS3Server::start_permissive();
        let session = build_connected_session(
            &server.endpoint(),
            "tenant-a",
            "vault",
            "WebProcPassphrase!2026",
        );
        let master_key = session.derive_vault_key().expect("derive_vault_key");

        // Valid non-default chunk_shift = 20 (1 MiB plaintext frames) across 2.5 frames.
        let plain: Vec<u8> = (0u32..(2 * (1 << 20) + 123_456))
            .map(|i| ((i.wrapping_mul(31) ^ 0x5C) & 0xFF) as u8)
            .collect();
        let mut enc = StreamEncryptorV3::new(master_key, 20).expect("StreamEncryptorV3");
        let mut wire = Vec::new();
        for (idx, chunk) in plain.chunks(1 << 20).enumerate() {
            let is_final = idx == 2;
            let frame = enc.encrypt_chunk(chunk, is_final).expect("encrypt_chunk");
            wire.extend_from_slice(&frame);
        }

        let mut hdr_v = [0u8; ENVELOPE_HEADER_LEN];
        hdr_v.copy_from_slice(&wire[..ENVELOPE_HEADER_LEN]);
        let bind_v = crate::crypto_v3::derive_object_path_bind_tag_hex(
            &master_key,
            "vault",
            "video.bin",
            &hdr_v,
        );
        seed_mock_object(
            &server,
            "vault",
            "video.bin",
            wire.clone(),
            "e-vid",
            "spooled",
            0,
        );
        server.with_store(|s| {
            if let Some(obj) = s
                .objects
                .get_mut(&("vault".to_string(), "video.bin".to_string()))
            {
                obj.s3n_bind = Some(bind_v);
            }
        });

        let proc = WebOobStreamProcessorCore::begin_for_session(
            &session,
            "video.bin",
            None,
            wire.len() as u64,
            false,
            None,
        )
        .expect("begin_for_session strict");

        let mut out = Vec::new();
        while let Some(range) = proc.next_wire_read_range().expect("next_wire_read_range") {
            let start = range.rel_offset as usize;
            let end = start + range.length as usize;
            if let Some(plain_chunk) = proc
                .push_wire_chunk(wire[start..end].to_vec())
                .expect("push_wire_chunk")
            {
                out.extend_from_slice(&plain_chunk);
            }
        }
        proc.finish().expect("finish strict v3");
        assert_eq!(out, plain);
        assert_eq!(proc.blake3_hex(), blake3::hash(&plain).to_hex().as_str());
        assert_eq!(session.get_oob_read_telemetry().oob_reads_completed, 1);

        // Non-v3 wire payload fails closed with NonV3BespokeCiphertext in StrictV3!
        let bespoke_wire = vec![0x99u8; 256];
        let strict_non_v3 = WebOobStreamProcessorCore::begin_for_session(
            &session,
            "custom.gpg",
            None,
            bespoke_wire.len() as u64,
            false,
            None,
        )
        .unwrap();
        let non_v3_err = strict_non_v3
            .push_wire_chunk(bespoke_wire.clone())
            .expect_err("must reject missing S3N\\x03");
        assert_eq!(non_v3_err.code, S3nomiErrorCode::NonV3BespokeCiphertext);

        // RawCiphertext processor verifies BLAKE3 ETag.
        let bespoke_etag = blake3::hash(&bespoke_wire).to_hex().to_string();
        let raw_proc = WebOobStreamProcessorCore::begin_for_session(
            &session,
            "custom.gpg",
            None,
            bespoke_wire.len() as u64,
            true,
            Some(bespoke_etag),
        )
        .unwrap();
        let range = raw_proc.next_wire_read_range().unwrap().unwrap();
        let raw_out = raw_proc
            .push_wire_chunk(bespoke_wire[..range.length as usize].to_vec())
            .unwrap()
            .unwrap();
        assert_eq!(raw_out, bespoke_wire);
        raw_proc.finish().expect("raw finish verified");
        assert_eq!(session.get_oob_read_telemetry().oob_reads_completed, 2);
    }

    #[test]
    fn offline_manifest_recovery_exports_mounts_with_verbatim_whitespace_passphrase_and_blocks_mutations(
    ) {
        let server = TestS3Server::start();
        let tenant = "sovereign-tenant";
        let bucket = "sovereign-vault";
        // Intentional leading & trailing spaces in passphrase!
        let verbatim_pass = "  Sovereign Recovery Passphrase! 2026  ";
        let online_session =
            build_connected_session(&server.endpoint(), tenant, bucket, verbatim_pass);
        let master_key = online_session.derive_vault_key().expect("derive_vault_key");

        let secret_plain = b"Recovered directly from Autonomi while gateway is completely offline!";
        let mut wire_vec = Zeroizing::new(secret_plain.to_vec());
        seal_v3_in_place(&mut wire_vec, master_key).expect("seal_v3_in_place");
        let wire_bytes = wire_vec.to_vec();
        let etag = blake3::hash(&wire_bytes).to_hex().to_string();

        let mesh = MockAutonomiMesh::default();
        let dm_uri = mesh.store_container(&wire_bytes);

        seed_mock_object(
            &server,
            bucket,
            "disaster/plan.txt",
            wire_bytes.clone(),
            &etag,
            &dm_uri,
            0,
        );

        let tmp = TempTestDir::new("offline_recovery");
        let sealed_manifest_path = tmp.path().join("sovereign.s3nomi-manifest.v3");
        let ndjson_manifest_path = tmp.path().join("sovereign.ndjson");

        let sealed_res = online_session
            .export_bucket_recovery_manifest_to_path(
                sealed_manifest_path.to_string_lossy().into_owned(),
                RecoveryManifestExportFormat::SealedV3,
                false,
                None,
            )
            .expect("export sealed manifest");
        assert_eq!(sealed_res.exported_entries, 1);
        assert!(sealed_res.sealed_v3);

        let ndjson_res = online_session
            .export_bucket_recovery_manifest_to_path(
                ndjson_manifest_path.to_string_lossy().into_owned(),
                RecoveryManifestExportFormat::PlainNdjson,
                false,
                None,
            )
            .expect("export ndjson manifest");
        assert_eq!(ndjson_res.exported_entries, 1);

        // Shut down / drop the online server completely so NO HTTP endpoint exists!
        drop(online_session);
        drop(server);

        let offline_session = S3nomiSession::new(ConnectionConfig::default_config());
        let _pp_read = crate::s3_utils::privacy_proxy_test_read_lock();
        let _guard = TestOobFetcherGuard::install(Arc::new(mesh));

        // Trimmed passphrase MUST fail decryption on sealed `.s3nomi-manifest.v3`!
        let trimmed_err = offline_session
            .mount_offline_manifest_recovery_from_path(
                sealed_manifest_path.to_string_lossy().into_owned(),
                bucket.to_string(),
                tenant.to_string(),
                verbatim_pass.trim().to_string(),
                false,
            )
            .expect_err("trimmed passphrase must fail sealed manifest AEAD");
        assert_eq!(trimmed_err.code, S3nomiErrorCode::AeadDecryptionFailed);

        // Verbatim passphrase mounts Read-Only Offline Recovery cleanly!
        let summary = offline_session
            .mount_offline_manifest_recovery_from_path(
                sealed_manifest_path.to_string_lossy().into_owned(),
                bucket.to_string(),
                tenant.to_string(),
                verbatim_pass.to_string(),
                false,
            )
            .expect("mount sealed manifest offline");
        assert_eq!(summary.bucket, bucket);
        assert_eq!(summary.object_count, 1);
        assert!(offline_session.is_oob_recovery_only());
        assert!(!offline_session.is_oob_recovery_raw_only());
        assert!(!offline_session.is_gateway_session_active());

        // All write/delete mutations must be rejected in Read-Only Offline Recovery mode!
        assert!(offline_session
            .upload_object("blocked.bin".to_string(), vec![1, 2, 3])
            .is_err());
        assert!(offline_session
            .create_folder("blocked/".to_string())
            .is_err());
        assert!(offline_session
            .add_bucket("second-bucket".to_string())
            .is_err());

        // Scoped worker session inherits recovery state & O(1) coordinates and downloads offline!
        let worker = offline_session
            .derive_scoped_worker_session("offline-dl-group".to_string(), None)
            .expect("derive_scoped_worker_session in offline recovery");
        let recovered_path = tmp.path().join("recovered_plan.txt");
        worker
            .download_object_to_path(
                "disaster/plan.txt".to_string(),
                recovered_path.to_string_lossy().into_owned(),
                false,
            )
            .expect("offline OOB download via worker");
        assert_eq!(std::fs::read(&recovered_path).unwrap(), secret_plain);

        // Passphrase-free Raw Ciphertext mode mounts `.ndjson` and downloads unwrapped ciphertext!
        let raw_summary = offline_session
            .mount_offline_manifest_recovery_from_path(
                ndjson_manifest_path.to_string_lossy().into_owned(),
                bucket.to_string(),
                String::new(),
                String::new(),
                true,
            )
            .expect("mount passphrase-free raw recovery");
        assert!(raw_summary.raw_ciphertext_only);
        assert!(offline_session.is_oob_recovery_only());
        assert!(offline_session.is_oob_recovery_raw_only());
        let raw_recovered = offline_session
            .download_object_to_payload_mode("disaster/plan.txt".to_string(), None, true)
            .expect("offline raw ciphertext download");
        assert_eq!(raw_recovered.into_bytes(), wire_bytes);

        offline_session.exit_offline_manifest_recovery();
        assert!(!offline_session.is_oob_recovery_only());
        assert!(!offline_session.has_vault_key());
        assert!(offline_session.list_buckets().is_empty());
    }

    #[test]
    fn scoped_worker_metadata_overlay_and_list_refresh_coordinate_reconciliation() {
        let server = TestS3Server::start();
        let bucket = "batch-sync-bucket";
        let tenant = "batch-sync-tenant";
        let passphrase = "BatchSyncPassphrase!2026";
        let session = build_connected_session(&server.endpoint(), tenant, bucket, passphrase);
        let master_key = session.derive_vault_key().expect("derive_vault_key");

        let plain_a = b"co-batched file A";
        let plain_b = b"co-batched file B";
        let wire_a = seal_single_chunk_v3_slice(plain_a, master_key).expect("seal_v3 a");
        let wire_b = seal_single_chunk_v3_slice(plain_b, master_key).expect("seal_v3 b");

        let mut container = Vec::with_capacity(wire_a.len() + wire_b.len() + 4096);
        container.extend_from_slice(&wire_a);
        container.extend_from_slice(&wire_b);
        container.resize(container.len().max(4096), 0x42);
        let mesh = MockAutonomiMesh::default();
        let dm_uri = mesh.store_container(&container);
        let _pp_read = crate::s3_utils::privacy_proxy_test_read_lock();
        let _guard = TestOobFetcherGuard::install(Arc::new(mesh));
        let etag_a = blake3::hash(&wire_a).to_hex().to_string();
        let etag_b = blake3::hash(&wire_b).to_hex().to_string();

        seed_mock_object(
            &server,
            bucket,
            "folder/a.bin",
            wire_a.to_vec(),
            &etag_a,
            &dm_uri,
            0,
        );
        seed_mock_object(
            &server,
            bucket,
            "folder/b.bin",
            wire_b.to_vec(),
            &etag_b,
            &dm_uri,
            wire_a.len() as u64,
        );

        // Simulate initial ListObjectsV2 page where XML omits datamap (`"spooled"`, batch_offset=0).
        session.begin_object_sync();
        session.apply_object_page(vec![
            ObjectMetadata {
                key: "folder/a.bin".to_string(),
                size_bytes: wire_a.len() as u64,
                data_map: "spooled".to_string(),
                batch_offset: 0,
                file_length: wire_a.len() as u64,
                last_modified_epoch_ms: 1_775_800_000_000,
                ..ObjectMetadata::default()
            },
            ObjectMetadata {
                key: "folder/b.bin".to_string(),
                size_bytes: wire_b.len() as u64,
                data_map: "spooled".to_string(),
                batch_offset: 0,
                file_length: wire_b.len() as u64,
                last_modified_epoch_ms: 1_775_800_000_000,
                ..ObjectMetadata::default()
            },
        ]);
        session.finish_object_sync(true, false);

        // Derive a scoped worker session (empty BucketCatalogStore) and hydrate prefix coordinates.
        let worker = session
            .derive_scoped_worker_session("batch-worker".to_string(), None)
            .expect("derive worker session");
        let hydrated = worker
            .hydrate_prefix_coordinates("folder/".to_string(), None)
            .expect("hydrate prefix on worker");
        assert_eq!(hydrated, 2);

        // Both worker (empty catalog) and parent session (via shared oob_state overlay) must see
        // the exact co-batched `autonomi://` datamap and `batch_offset`!
        let worker_a = worker
            .get_object_metadata_in_bucket("folder/a.bin".to_string(), None)
            .expect("worker metadata for a.bin");
        let worker_b = worker
            .get_object_metadata_in_bucket("folder/b.bin".to_string(), None)
            .expect("worker metadata for b.bin");
        assert!(worker_a.data_map.starts_with("autonomi://"));
        assert_eq!(worker_a.data_map, worker_b.data_map);
        assert_eq!(worker_a.batch_offset, 0);
        assert_eq!(worker_b.batch_offset, wire_a.len() as u64);

        let parent_b = session
            .get_object_metadata_in_bucket("folder/b.bin".to_string(), None)
            .expect("parent metadata overlay for b.bin");
        assert_eq!(parent_b.data_map, worker_b.data_map);
        assert_eq!(parent_b.batch_offset, wire_a.len() as u64);
        assert!(session
            .get_object_metadata_in_bucket("folder/nonexistent.bin".to_string(), None)
            .is_none());

        // A subsequent ListObjectsV2 refresh (`data_map: "spooled"`) with unchanged size must NOT
        // wipe hydrated coordinates or cached ETag, while pruning `folder/b.bin` on finish_object_sync
        // and changing `folder/a.bin` size must evict stale coordinates!
        session.begin_object_sync();
        session.apply_object_page(vec![ObjectMetadata {
            key: "folder/a.bin".to_string(),
            size_bytes: wire_a.len() as u64,
            data_map: "spooled".to_string(),
            batch_offset: 0,
            file_length: wire_a.len() as u64,
            last_modified_epoch_ms: 1_775_800_000_000,
            ..ObjectMetadata::default()
        }]);
        session.finish_object_sync(true, false);

        assert_eq!(
            session
                .read_inner()
                .oob_state
                .lookup_hydrated_etag(bucket, "folder/a.bin")
                .as_deref(),
            Some(etag_a.as_str())
        );
        assert!(
            session
                .read_inner()
                .oob_state
                .lookup_hydrated_coordinates(bucket, "folder/b.bin")
                .is_none(),
            "remotely deleted key must be pruned from hydrated_coordinates on finish_object_sync"
        );

        // Overwriting `folder/a.bin` with a new size on ListObjectsV2 evicts its old coordinates.
        session.begin_object_sync();
        session.apply_object_page(vec![ObjectMetadata {
            key: "folder/a.bin".to_string(),
            size_bytes: (wire_a.len() + 64) as u64,
            data_map: "spooled".to_string(),
            batch_offset: 0,
            file_length: (wire_a.len() + 64) as u64,
            last_modified_epoch_ms: 1_775_800_005_000,
            ..ObjectMetadata::default()
        }]);
        session.finish_object_sync(true, false);
        assert!(
            session
                .read_inner()
                .oob_state
                .lookup_hydrated_coordinates(bucket, "folder/a.bin")
                .is_none(),
            "size-changing spooled overwrite must evict stale pre-overwrite coordinates"
        );
    }

    #[test]
    fn manifest_export_propagates_remote_errors_restores_profile_on_recovery_exit_and_hardens_webrtc_seeds(
    ) {
        use crate::session_core::{
            validate_custom_oob_bootstrap_seeds, validate_webrtc_direct_seed_str,
        };
        use crate::test_support::mock_s3::MockHttpResponse;

        let tmp = TempTestDir::new("r2_hardening");
        let server = TestS3Server::start();
        let bucket = "hardened-vault";
        let tenant = "hardened-tenant";
        let passphrase = "HardenedPassphrase!2026";
        let session = build_connected_session(&server.endpoint(), tenant, bucket, passphrase);

        // 1. Remote 403 AuthFailed on `/_s3nomi/manifest` MUST propagate as Err (never write a 0-entry file!).
        server.enqueue_response(MockHttpResponse::s3_error(
            403,
            "AccessDenied",
            "Access Denied",
        ));
        let failed_export_path = tmp.path().join("must_not_exist.s3nomi-manifest.v3");
        let path_err = session
            .export_bucket_recovery_manifest_to_path(
                failed_export_path.to_string_lossy().into_owned(),
                RecoveryManifestExportFormat::SealedV3,
                false,
                None,
            )
            .unwrap_err();
        assert_eq!(path_err.code, S3nomiErrorCode::AuthFailed);
        assert!(!failed_export_path.exists());

        server.enqueue_response(MockHttpResponse::s3_error(
            403,
            "AccessDenied",
            "Access Denied",
        ));
        let bytes_err = session
            .export_bucket_recovery_manifest_to_bytes(
                RecoveryManifestExportFormat::PlainNdjson,
                None,
            )
            .unwrap_err();
        assert_eq!(bytes_err.code, S3nomiErrorCode::AuthFailed);

        // 2. Valid remote export succeeds; Debug on `RecoveryManifestBytesExportResult` redacts raw `archive_bytes`.
        let master_key = session.derive_vault_key().expect("derive_vault_key");
        let wire = seal_single_chunk_v3_slice(b"secret-object-contents", master_key).unwrap();
        let etag = blake3::hash(&wire).to_hex().to_string();
        let mesh = MockAutonomiMesh::default();
        let dm_uri = mesh.store_container(&wire);
        seed_mock_object(
            &server,
            bucket,
            "sensitive_secret_filename.pdf",
            wire.to_vec(),
            &etag,
            &dm_uri,
            0,
        );
        let ndjson_bundle = session
            .export_bucket_recovery_manifest_to_bytes(
                RecoveryManifestExportFormat::PlainNdjson,
                None,
            )
            .expect("valid ndjson export");
        let debug_repr = format!("{ndjson_bundle:?}");
        assert!(debug_repr.contains("archive_bytes_len"));
        assert!(
            !debug_repr.contains("sensitive_secret_filename.pdf"),
            "Debug impl on RecoveryManifestBytesExportResult must not leak raw archive_bytes"
        );

        // 3. Mounting Offline Recovery stashes the pre-recovery gateway profile (scrubbing passphrase),
        //    and `exit_offline_manifest_recovery` restores it disconnected (`has_vault_key() == false`).
        let pre_endpoint = server.endpoint();
        session
            .mount_offline_manifest_recovery_from_bytes(
                ndjson_bundle.archive_bytes.clone(),
                "temp-recovery-bucket".to_string(),
                tenant.to_string(),
                passphrase.to_string(),
                false,
            )
            .expect("mount offline recovery over saved profile");
        assert!(session.is_oob_recovery_only());
        assert_eq!(session.current_bucket(), "temp-recovery-bucket");

        session.exit_offline_manifest_recovery();
        assert!(!session.is_oob_recovery_only());
        assert!(!session.has_vault_key());
        assert!(!session.is_gateway_session_active());
        let restored = session.get_config();
        assert_eq!(restored.endpoint, pre_endpoint);
        assert_eq!(restored.tenant, tenant);
        assert_eq!(restored.bucket, bucket);
        assert_eq!(restored.access_key, "AKIA_OOB_TEST");
        assert_eq!(restored.secret_key, "SECRET_OOB_TEST_KEY");
        assert!(restored.passphrase.is_empty());

        // 4. `update_config` with empty endpoint + changed tenant unconditionally exits recovery mode.
        session
            .mount_offline_manifest_recovery_from_bytes(
                ndjson_bundle.archive_bytes.clone(),
                "temp-recovery-bucket".to_string(),
                tenant.to_string(),
                passphrase.to_string(),
                false,
            )
            .expect("re-mount recovery");
        assert!(session.is_oob_recovery_only());
        session.update_config(ConnectionConfig {
            endpoint: String::new(),
            tenant: "different-tenant".to_string(),
            bucket: "other-bucket".to_string(),
            access_key: String::new(),
            secret_key: String::new(),
            passphrase: String::new(),
        });
        assert!(
            !session.is_oob_recovery_only(),
            "context-changing update_config must exit recovery mode even when endpoint is empty"
        );

        // 5. WebRTC Direct multiaddr grammar rejects unknown segments, redacts secrets, detects
        //    NAT64 embedded-IPv6 loopback, and seed splitting handles `[,;\r\n]+`.
        let unknown_seg_err = validate_webrtc_direct_seed_str(
            "/ip4/138.68.140.42/tcp/80/udp/12000/webrtc-direct/certhash/uEiCertHash123/p2p/12D3KooWPeer1",
        )
        .unwrap_err();
        assert_eq!(unknown_seg_err.code, S3nomiErrorCode::InvalidEndpoint);

        let leaked_secret_err = validate_webrtc_direct_seed_str(
            "/ip4/secretKey=SuperSecretKeyValue123/udp/12000/webrtc-direct/certhash/uEiCertHash123/p2p/12D3KooWPeer1",
        )
        .unwrap_err();
        assert!(
            !leaked_secret_err.message.contains("SuperSecretKeyValue123"),
            "error message must redact secret patterns: {}",
            leaked_secret_err.message
        );

        let (_, is_nat64_loopback) = validate_webrtc_direct_seed_str(
            "/ip6/64:ff9b::127.0.0.1/udp/12000/webrtc-direct/certhash/uEiCertHash123/p2p/12D3KooWPeer1",
        )
        .expect("valid NAT64 loopback WebRTC Direct seed");
        assert!(is_nat64_loopback);

        let multi_delim_quic = validate_custom_oob_bootstrap_seeds(&[
            "/ip4/138.68.140.42/udp/12000/quic, /ip4/138.68.140.43/udp/12000/quic; /ip4/138.68.140.44/udp/12000/quic"
                .to_string(),
        ])
        .expect("comma and semicolon separated seeds");
        assert_eq!(multi_delim_quic.len(), 3);

        // 6. `lock_vault` and `forget_credentials` during Offline Recovery cleanly unmount the
        //    synthetic recovery bucket and restore the pre-recovery profile per each contract.
        let profile_session = S3nomiSession::new(ConnectionConfig {
            endpoint: pre_endpoint.clone(),
            tenant: tenant.to_string(),
            bucket: bucket.to_string(),
            access_key: "AKIA_SAVED_PROFILE".to_string(),
            secret_key: "SECRET_SAVED_PROFILE".to_string(),
            passphrase: passphrase.to_string(),
        });
        profile_session
            .mount_offline_manifest_recovery_from_bytes(
                ndjson_bundle.archive_bytes.clone(),
                "temp-recovery-bucket".to_string(),
                tenant.to_string(),
                passphrase.to_string(),
                false,
            )
            .expect("mount recovery before lock_vault");
        profile_session.lock_vault();
        assert!(!profile_session.is_oob_recovery_only());
        assert!(!profile_session.has_vault_key());
        assert_eq!(profile_session.current_bucket(), bucket);
        assert!(!profile_session
            .list_buckets()
            .contains(&"temp-recovery-bucket".to_string()));
        let after_lock = profile_session.get_config();
        assert_eq!(after_lock.endpoint, pre_endpoint);
        assert_eq!(after_lock.tenant, tenant);
        assert_eq!(after_lock.bucket, bucket);
        assert_eq!(after_lock.access_key, "AKIA_SAVED_PROFILE");
        assert_eq!(after_lock.secret_key, "SECRET_SAVED_PROFILE");
        assert!(after_lock.passphrase.is_empty());

        profile_session
            .mount_offline_manifest_recovery_from_bytes(
                ndjson_bundle.archive_bytes.clone(),
                "temp-recovery-bucket".to_string(),
                tenant.to_string(),
                passphrase.to_string(),
                false,
            )
            .expect("mount recovery before forget_credentials");
        profile_session.forget_credentials();
        assert!(!profile_session.is_oob_recovery_only());
        assert!(!profile_session.has_vault_key());
        assert!(profile_session.list_buckets().is_empty());
        let after_forget = profile_session.get_config();
        assert_eq!(after_forget.endpoint, pre_endpoint);
        assert_eq!(after_forget.tenant, tenant);
        assert_eq!(after_forget.bucket, bucket);
        assert!(after_forget.access_key.is_empty());
        assert!(after_forget.secret_key.is_empty());
        assert!(after_forget.passphrase.is_empty());

        // 7. `is_loopback_endpoint_url` handles FQDN `localhost.` and embedded-IPv4 loopback.
        assert!(is_loopback_endpoint_url("http://localhost.:9120"));
        assert!(is_loopback_endpoint_url("http://[64:ff9b::127.0.0.1]:9120"));
        assert!(!is_loopback_endpoint_url("https://s3.s3nomi.net"));
    }

    #[test]
    fn raw_http_range_completes_short_206_chunk0_enforces_if_match_and_web_fallback_counts_once() {
        use crate::test_support::mock_s3::MockHttpResponse;
        use crate::transfer_engine::streaming_download::StreamingDownloadCore;

        let server = TestS3Server::start();
        let _pp_read = crate::s3_utils::privacy_proxy_test_read_lock();
        let _guard = TestOobFetcherGuard::install(Arc::new(MockAutonomiMesh::default()));
        let bucket = "range-safety-bucket";
        let tenant = "range-safety-tenant";
        let pass = "RangeSafetyPass!2026";
        let session = build_connected_session(&server.endpoint(), tenant, bucket, pass);

        // Seed a >8 MiB bespoke raw ciphertext object (9 MiB) with a composite multipart ETag
        // (`<hex>-2`) so integrity relies on exact range byte accounting & `If-Match`.
        let total_len: usize = 9 * 1024 * 1024;
        let bespoke_9mib: Vec<u8> = (0..total_len)
            .map(|i| ((i.wrapping_mul(31).wrapping_add(7)) & 0xFF) as u8)
            .collect();
        let composite_etag = "deadbeefcafebabe0123456789abcdef-2";
        seed_mock_object(
            &server,
            bucket,
            "bespoke/large.age",
            bespoke_9mib.clone(),
            composite_etag,
            "spooled",
            0,
        );
        session.add_object(ObjectMetadata {
            key: "bespoke/large.age".to_string(),
            size_bytes: total_len as u64,
            data_map: "spooled".to_string(),
            batch_offset: 0,
            file_length: total_len as u64,
            last_modified_epoch_ms: 1_775_800_000_000,
            ..ObjectMetadata::default()
        });

        // 1. Verify Web OOB plan -> direct HTTP fallback increments `gateway_spooled_fallbacks` ONCE (+1)
        //    and caches the ETag from the single `HEAD` request.
        session.reset_oob_read_telemetry();
        server.take_requests();
        let web_plan =
            resolve_web_object_read_plan_for_session(&session, "bespoke/large.age", None, true)
                .expect("resolve web spooled plan");
        assert_eq!(web_plan.route, WebObjectReadRouteKind::GatewaySpooled);
        let (target, _tenant, cached_etag) = prepare_http_gateway_stream_fallback_for_session(
            &session,
            "bespoke/large.age",
            None,
            true,
        )
        .expect("prepare direct wasm fallback");
        assert_eq!(cached_etag.as_deref(), Some(composite_etag));
        assert_eq!(
            session.get_oob_read_telemetry().gateway_spooled_fallbacks,
            1,
            "Web spooled fallback must increment gateway_spooled_fallbacks once (+1)"
        );
        let head_reqs_before_range = server
            .recorded_requests()
            .into_iter()
            .filter(|r| r.method == "HEAD" && r.path == format!("/{bucket}/bespoke/large.age"))
            .count();
        assert_eq!(head_reqs_before_range, 1);

        // 2. Simulate an RFC 9110 proxy serving a short 64 KiB `206 Partial Content` window
        //    (omitting ETag on the first 206!) for Chunk 0 (`0..8 MiB`). `begin_http_range_raw_ciphertext`
        //    must complete `[65536 .. 8_388_608)` and pin `If-Match: "deadbeef...-2"` on Chunk 1!
        let short_window = 65536usize;
        server.enqueue_response(
            MockHttpResponse::status(206)
                .with_header(
                    "Content-Range",
                    format!("bytes 0-{}/{total_len}", short_window - 1),
                )
                .with_body(bespoke_9mib[..short_window].to_vec()),
        );

        let dl =
            StreamingDownloadCore::begin_http_range_raw_ciphertext_for_test(target, cached_etag)
                .expect("begin raw http range with short 206 completion");
        let mut reassembled = Vec::with_capacity(total_len);
        while let Some(chunk) = dl.read_next_chunk().expect("read raw chunk") {
            reassembled.extend_from_slice(&chunk);
        }
        assert_eq!(reassembled.len(), total_len);
        assert_eq!(reassembled, bespoke_9mib);

        // Verify `If-Match` header was sent on both the Chunk-0 subrange completion and Chunk-1 GET
        // requests even though the initial short 206 omitted ETag!
        let range_gets: Vec<_> = server
            .recorded_requests()
            .into_iter()
            .filter(|r| r.method == "GET" && r.path == format!("/{bucket}/bespoke/large.age"))
            .collect();
        assert_eq!(
            range_gets.len(),
            3,
            "64 KiB initial + rest of Chunk 0 + 1 MiB Chunk 1"
        );
        assert_eq!(range_gets[0].header("if-match"), None);
        assert_eq!(
            range_gets[1].header("if-match"),
            Some("\"deadbeefcafebabe0123456789abcdef-2\"")
        );
        assert_eq!(
            range_gets[2].header("if-match"),
            Some("\"deadbeefcafebabe0123456789abcdef-2\"")
        );

        // 3. If a broken proxy returns 0 bytes on subrange completion (truncating Chunk 0), fail closed with StreamInterrupted!
        let (target2, _, etag2) = prepare_http_gateway_stream_fallback_for_session(
            &session,
            "bespoke/large.age",
            None,
            true,
        )
        .unwrap();
        server.enqueue_response(
            MockHttpResponse::status(206)
                .with_header(
                    "Content-Range",
                    format!("bytes 0-{}/{total_len}", short_window - 1),
                )
                .with_body(bespoke_9mib[..short_window].to_vec()),
        );
        server.enqueue_response(
            MockHttpResponse::status(206)
                .with_header(
                    "Content-Range",
                    format!("bytes {short_window}-{short_window}/{total_len}"),
                )
                .with_body(Vec::new()),
        );
        let trunc_err =
            StreamingDownloadCore::begin_http_range_raw_ciphertext_for_test(target2, etag2)
                .err()
                .expect("truncated raw Chunk 0 must fail closed");
        assert_eq!(trunc_err.code, S3nomiErrorCode::StreamInterrupted);
    }
}
