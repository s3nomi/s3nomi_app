//! Pure-Rust share-link URL parser, session mint/list/revoke orchestration, and native
//! zero-browser Autonomi P2P Out-of-Band receiver (`35.3`).
//!
//! Security invariants:
//! - URL `#fragment` (`capsule_key`) handling stays strictly inside `Zeroizing` memory and is
//!   never logged, echoed in `S3nomiError` messages, or serialized in `fmt::Debug`.
//! - Share-origin URLs enforce [`ensure_endpoint_secure_transport`] (`https://` for remote hosts;
//!   `http://` strictly for loopback) and reject embedded credentials or SSRF IP ranges.
//! - Native share-link downloads stream **exclusively** via Autonomi P2P QUIC (`oob_read`) into
//!   `O_NOFOLLOW` `0600` [`crate::fs_security::AtomicPartFile`] with **zero** gateway `GetObject`
//!   HTTPS fallback, verifying `datamap_root_blake3` on the unwrapped root `DataMap`, `S3N\x03`
//!   frames (`StreamDecryptorV3::from_header_and_payload_key`), and optional 64-hex BLAKE3 `ETag`.

use super::capsule::{
    decode_capsule_fragment_token, sanitize_share_display_filename, validate_capsule_share_id,
};
#[cfg(not(target_arch = "wasm32"))]
use super::capsule::{unseal_share_capsule_from_fragment, ShareCapsuleV1, SharePayloadMode};
use super::mint::{
    mint_share_capsule_from_header_probe, validate_standalone_share_eligibility,
    MintedShareCapsule, ShareMintCoordinates,
};
use crate::api::client::metrics::ObjectMetadata;
use crate::api::client::session::S3nomiSession;
use crate::crypto_v3::{decode_wire_key_siv_or_cleartext, ENVELOPE_HEADER_LEN};
use crate::errors::{S3nomiError, S3nomiErrorCode};
use crate::local_profile::ProfilePathMode;
use crate::s3_client::retry::{
    read_bounded_error_text, read_bounded_utf8_lossy_checked, RetryDecision,
};
use crate::s3_client::{
    parse_s3_error_xml, validate_non_empty_bucket, validate_share_id, CreateShareCapsuleRequest,
    ResolvedObjectCoordinates, S3HttpClient, MAX_PUBLIC_SHARE_CAPSULE_RESPONSE_BYTES,
};
use crate::s3_utils::{
    ensure_endpoint_secure_transport, is_committed_datamap, normalize_etag,
    normalize_manifest_datamap, normalize_object_key, uri_encode, validate_object_key,
};
use crate::transfer_engine::context::{
    resolve_wire_object_key_in_state, session_master_key_if_siv_needed,
    validate_single_file_download_key,
};
use std::fmt;
#[cfg(not(target_arch = "wasm32"))]
use std::sync::atomic::AtomicBool;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

#[cfg(not(target_arch = "wasm32"))]
use super::mint::mint_share_capsule_oob_with_fetcher;
#[cfg(not(target_arch = "wasm32"))]
use crate::oob_read::{
    stream_oob_object_verified_to_atomic_path, stream_oob_object_verified_to_downloads_dir,
    ChunkFetcher, OobObjectCoordinates, OobRangeRetryPolicy, OobReadMode, OobReadOutcome,
};
#[cfg(not(target_arch = "wasm32"))]
use crate::s3_client::{fetch_public_share_capsule_from_endpoint, DEFAULT_CONTROL_PLANE_TIMEOUT};
#[cfg(not(target_arch = "wasm32"))]
use crate::s3_utils::sanitize_download_filename;
#[cfg(not(target_arch = "wasm32"))]
use crate::transfer_engine::{check_oob_bootstrap_available, connect_native_oob_fetcher};
#[cfg(not(target_arch = "wasm32"))]
use std::path::Path;

/// Parsed share-link URL components with `Zeroizing` `#fragment` secret handling (`35.3`).
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct ParsedShareLinkUrl {
    pub share_origin: Option<String>,
    pub share_id: String,
    pub fragment_token: String,
    pub is_deep_link: bool,
}

impl fmt::Debug for ParsedShareLinkUrl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ParsedShareLinkUrl")
            .field("share_origin", &self.share_origin)
            .field("share_id", &self.share_id)
            .field("fragment_token", &"***REDACTED***")
            .field("is_deep_link", &self.is_deep_link)
            .finish()
    }
}

/// Share capsule metadata entry returned by `GET /_s3nomi/shares` including legal takedown state (`35.3`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ShareLinkStatusItem {
    pub share_id: String,
    pub bucket: String,
    pub key: String,
    pub created_at_ms: u64,
    pub expires_at_ms: Option<u64>,
    pub max_opens: Option<u64>,
    pub open_count: u64,
    pub admin_disabled: bool,
}

/// Newly created share link ready for return to FRB/UI inside `ZeroizeOnDrop` memory (`35.3`).
#[derive(Clone, Default, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct MintShareSessionResult {
    pub share_id: String,
    pub bucket: String,
    pub key: String,
    pub share_url: String,
    pub deep_link_url: String,
    pub created_at_ms: u64,
    pub expires_at_ms: Option<u64>,
    pub max_opens: Option<u64>,
    pub is_raw_ciphertext: bool,
    pub has_verified_blake3_etag: bool,
    pub display_filename: Option<String>,
    pub output_size_bytes: u64,
}

impl fmt::Debug for MintShareSessionResult {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MintShareSessionResult")
            .field("share_id", &self.share_id)
            .field("bucket", &self.bucket)
            .field("key", &self.key)
            .field("share_url", &"***REDACTED***")
            .field("deep_link_url", &"***REDACTED***")
            .field("created_at_ms", &self.created_at_ms)
            .field("expires_at_ms", &self.expires_at_ms)
            .field("max_opens", &self.max_opens)
            .field("is_raw_ciphertext", &self.is_raw_ciphertext)
            .field("has_verified_blake3_etag", &self.has_verified_blake3_etag)
            .field("has_display_filename", &self.display_filename.is_some())
            .field("output_size_bytes", &self.output_size_bytes)
            .finish()
    }
}

/// Validates and parses either a gateway share URL (`https://<origin>/s/<share_id>#<capsule_key>`
/// or loopback `http://...`) or a native deep link (`s3nomi://share/<share_id>#<capsule_key>`) (`35.3`).
///
/// Never echoes the raw URL or `#fragment` into error messages.
pub fn parse_share_link_url(
    raw_url: &str,
    origin_override: Option<&str>,
) -> Result<ParsedShareLinkUrl, S3nomiError> {
    let trimmed_url = Zeroizing::new(raw_url.trim().to_string());
    if trimmed_url.is_empty() {
        return Err(S3nomiError::share_capsule_invalid(
            "Share link URL cannot be empty",
        ));
    }
    if trimmed_url
        .chars()
        .any(|c| c.is_control() || c.is_whitespace())
    {
        return Err(S3nomiError::share_capsule_invalid(
            "Share link URL cannot contain whitespace or control characters",
        ));
    }

    let parsed = url::Url::parse(&trimmed_url)
        .map_err(|_| S3nomiError::share_capsule_invalid("Malformed share link URL syntax"))?;
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(S3nomiError::invalid_endpoint(
            "Share link URL must not contain embedded userinfo credentials",
        ));
    }

    let raw_fragment = parsed.fragment().unwrap_or("");
    let fragment_guard = Zeroizing::new(raw_fragment.to_string());
    if fragment_guard.is_empty() {
        return Err(S3nomiError::share_capsule_invalid(
            "Share link URL is missing the #capsule_key fragment",
        ));
    }
    let _capsule_key = decode_capsule_fragment_token(&fragment_guard)?;

    let scheme = parsed.scheme().to_ascii_lowercase();
    let (is_deep_link, raw_share_id, resolved_origin) = if scheme == "s3nomi" {
        let host = parsed.host_str().unwrap_or("").to_ascii_lowercase();
        let segments: Vec<&str> = parsed
            .path_segments()
            .map(|iter| iter.filter(|s| !s.is_empty()).collect())
            .unwrap_or_default();
        let extracted_id = if host == "share" && segments.len() == 1 {
            Some(segments[0].to_string())
        } else if host == "share" && segments.is_empty() {
            parsed
                .query_pairs()
                .find(|(k, _)| k == "id")
                .map(|(_, v)| v.into_owned())
        } else if host.is_empty()
            && segments.len() == 2
            && (segments[0] == "share" || segments[0] == "s")
        {
            Some(segments[1].to_string())
        } else {
            None
        };
        let raw_id = extracted_id.ok_or_else(|| {
            S3nomiError::share_capsule_invalid(
                "Malformed s3nomi://share/<share_id>#<capsule_key> deep link path",
            )
        })?;
        let candidate_origin = origin_override
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| s.trim_end_matches('/').to_string())
            .or_else(|| {
                parsed
                    .query_pairs()
                    .find(|(k, _)| k == "origin")
                    .map(|(_, v)| v.trim().trim_end_matches('/').to_string())
                    .filter(|s| !s.is_empty())
            });
        if let Some(ref origin) = candidate_origin {
            ensure_endpoint_secure_transport(origin)?;
        }
        (true, raw_id, candidate_origin)
    } else if scheme == "https" || scheme == "http" {
        let host_str = parsed.host_str().ok_or_else(|| {
            S3nomiError::invalid_endpoint("Share link URL is missing a valid host")
        })?;
        let origin = match parsed.port() {
            Some(port) => format!("{scheme}://{host_str}:{port}"),
            None => format!("{scheme}://{host_str}"),
        };
        ensure_endpoint_secure_transport(&origin)?;

        let segments: Vec<&str> = parsed
            .path_segments()
            .map(|iter| iter.filter(|s| !s.is_empty()).collect())
            .unwrap_or_default();
        let extracted_id = if segments.len() == 2 && segments[0] == "s" {
            Some(segments[1].to_string())
        } else if segments.len() == 1 && segments[0] == "share.html" {
            parsed
                .query_pairs()
                .find(|(k, _)| k == "id")
                .map(|(_, v)| v.into_owned())
        } else {
            None
        };
        let raw_id = extracted_id.ok_or_else(|| {
            S3nomiError::share_capsule_invalid(
                "Share link URL path must match /s/<share_id>#<capsule_key>",
            )
        })?;
        (false, raw_id, Some(origin))
    } else {
        return Err(S3nomiError::share_capsule_invalid(
            "Unsupported share link URL scheme (expected https:// or s3nomi://)",
        ));
    };

    let share_id = validate_capsule_share_id(&raw_share_id)?.to_string();
    Ok(ParsedShareLinkUrl {
        share_origin: resolved_origin,
        share_id,
        fragment_token: (*fragment_guard).clone(),
        is_deep_link,
    })
}

fn classify_share_management_http_error(
    op_prefix: &str,
    status: http::StatusCode,
    err_text: &str,
    treat_not_found_as_expired: bool,
) -> S3nomiError {
    let code_u16 = status.as_u16();
    let clean_err =
        crate::api::client::diagnostics::redact_diagnostic_text(err_text.trim().to_string());
    let lower = clean_err.to_ascii_lowercase();
    if code_u16 == 451
        || lower.contains("sharelinkdisabledlegal")
        || lower.contains("share_disabled_legal")
        || lower.contains("unavailable for legal reasons")
    {
        return S3nomiError::share_link_expired_or_revoked(format!(
            "{op_prefix} returned status {status} (ShareLinkDisabledLegal): {clean_err}"
        ));
    }
    if code_u16 == 410
        || (code_u16 == 404 && treat_not_found_as_expired)
        || lower.contains("sharelinkexpiredorrevoked")
        || lower.contains("share_expired")
        || lower.contains("share_revoked")
    {
        return S3nomiError::share_link_expired_or_revoked(format!(
            "{op_prefix} returned status {status}: {clean_err}"
        ));
    }
    if code_u16 == 409 || lower.contains("sharerequiresstandalonecommit") {
        if lower.contains("outofbandnotcommitted")
            || lower.contains("objectnotcommitted")
            || lower.contains("still spooled")
        {
            return S3nomiError::out_of_band_not_committed(format!(
                "{op_prefix} returned status {status}: {clean_err}"
            ));
        }
        return S3nomiError::share_requires_standalone_commit(format!(
            "{op_prefix} returned status {status}: {clean_err}"
        ));
    }
    let base = S3HttpClient::classify_s3_http_error(op_prefix, status, &clean_err);
    if matches!(code_u16, 400 | 422) && matches!(base.code, S3nomiErrorCode::Internal) {
        return S3nomiError::share_capsule_invalid(base.message);
    }
    base
}

fn deserialize_u64_strict<'de, D>(deserializer: D) -> Result<u64, D::Error>
where
    D: serde::Deserializer<'de>,
{
    #[derive(serde::Deserialize)]
    #[serde(untagged)]
    enum FlexU64 {
        Num(u64),
        Text(String),
    }
    match <FlexU64 as serde::Deserialize>::deserialize(deserializer)? {
        FlexU64::Num(v) => Ok(v),
        FlexU64::Text(s) => {
            let trimmed = s.trim();
            if trimmed.is_empty() || !trimmed.bytes().all(|b| b.is_ascii_digit()) {
                return Err(serde::de::Error::custom(
                    "expected non-negative integer u64",
                ));
            }
            trimmed
                .parse::<u64>()
                .map_err(|_| serde::de::Error::custom("expected non-negative integer u64"))
        }
    }
}

#[derive(Debug, Clone, Default, serde::Deserialize)]
struct RawShareWireItem {
    share_id: String,
    #[serde(default)]
    bucket: String,
    #[serde(default)]
    key: String,
    #[serde(default, deserialize_with = "deserialize_u64_strict")]
    created_at_ms: u64,
    #[serde(default)]
    expires_at_ms: Option<u64>,
    #[serde(default)]
    max_opens: Option<u64>,
    #[serde(default, deserialize_with = "deserialize_u64_strict")]
    open_count: u64,
    #[serde(default)]
    admin_disabled: bool,
    #[serde(default)]
    status: Option<String>,
}

/// Lists share links for `bucket` (optionally filtered to `key`) via SigV4-authenticated
/// `GET /_s3nomi/shares?bucket=...`, surfacing `admin_disabled` (`AdminDisabled`) status (`35.3`).
pub fn list_share_links_with_status(
    http_client: &S3HttpClient,
    bucket: &str,
    key: Option<&str>,
) -> Result<Vec<ShareLinkStatusItem>, S3nomiError> {
    let clean_bucket = validate_non_empty_bucket(bucket)?;
    if clean_bucket.is_empty() {
        return Err(S3nomiError::invalid_bucket_name(
            "Bucket name cannot be empty",
        ));
    }
    let mut query_parts = vec![format!("bucket={}", uri_encode(clean_bucket, false))];
    if let Some(raw_key) = key {
        let clean_key = normalize_object_key(raw_key);
        if !clean_key.is_empty() {
            validate_object_key(clean_key)?;
            query_parts.push(format!("key={}", uri_encode(clean_key, false)));
        }
    }
    query_parts.sort();
    let query = query_parts.join("&");
    let path = "/_s3nomi/shares";
    let url = format!("{}{}?{}", http_client.endpoint, path, query);
    let client = http_client.http_client()?;

    let body_opt = http_client.execute_with_retry(
        "S3 GET /_s3nomi/shares",
        4,
        |_| {
            let headers = http_client.sign_request("GET", path, &query, &[], &[], None);
            client
                .get(&url)
                .headers(headers)
                .timeout(http_client.control_plane_timeout)
                .send()
        },
        |attempt, max_attempts, resp| {
            let status = resp.status();
            if (300..400).contains(&status.as_u16()) {
                drop(resp);
                return RetryDecision::Fail(S3nomiError::invalid_endpoint(
                    "Security error: HTTP redirect on /_s3nomi/shares is forbidden",
                ));
            }
            if status.is_success() {
                return match read_bounded_utf8_lossy_checked(
                    resp,
                    attempt,
                    max_attempts,
                    "S3 GET /_s3nomi/shares",
                    "Failed to read share listing response",
                ) {
                    RetryDecision::Done(s) => RetryDecision::Done(Some(s)),
                    RetryDecision::Retry => RetryDecision::Retry,
                    RetryDecision::Fail(e) => RetryDecision::Fail(e),
                };
            }
            let err_text =
                read_bounded_error_text(resp, MAX_PUBLIC_SHARE_CAPSULE_RESPONSE_BYTES as usize);
            let is_lazy_missing_bucket = status.as_u16() == 404
                && (parse_s3_error_xml(&err_text).is_some_and(|x| x.code == "NoSuchBucket")
                    || err_text.contains("NoSuchBucket"));
            if is_lazy_missing_bucket {
                return RetryDecision::Done(None);
            }
            if S3HttpClient::is_slow_down_response(status.as_u16(), &err_text)
                && attempt < max_attempts
            {
                return RetryDecision::Retry;
            }
            RetryDecision::Fail(classify_share_management_http_error(
                "S3 GET /_s3nomi/shares",
                status,
                &err_text,
                false,
            ))
        },
    )?;

    let Some(body_text) = body_opt else {
        return Ok(Vec::new());
    };

    #[derive(serde::Deserialize)]
    #[serde(untagged)]
    enum ShareListWire {
        Array(Vec<RawShareWireItem>),
        Wrapped { shares: Vec<RawShareWireItem> },
    }

    let parsed: ShareListWire = serde_json::from_str(&body_text).map_err(|e| {
        S3nomiError::internal(format!(
            "Failed to parse GET /_s3nomi/shares response JSON: {e}"
        ))
    })?;
    let raw_items = match parsed {
        ShareListWire::Array(v) => v,
        ShareListWire::Wrapped { shares } => shares,
    };

    let mut out = Vec::with_capacity(raw_items.len());
    for rec in raw_items {
        let valid_id = validate_share_id(&rec.share_id)?.to_string();
        let status_disabled = rec.status.as_deref().is_some_and(|s| {
            let norm = s.trim().to_ascii_lowercase().replace(['_', '-'], "");
            norm == "admindisabled"
                || norm == "admindisabledlegal"
                || norm == "disabledlegal"
                || norm == "takedown"
        });
        out.push(ShareLinkStatusItem {
            share_id: valid_id,
            bucket: rec.bucket,
            key: rec.key,
            created_at_ms: rec.created_at_ms,
            expires_at_ms: rec.expires_at_ms,
            max_opens: rec.max_opens,
            open_count: rec.open_count,
            admin_disabled: rec.admin_disabled || status_disabled,
        });
    }
    Ok(out)
}

fn resolve_share_origin(
    endpoint: &str,
    share_origin_override: Option<&str>,
) -> Result<String, S3nomiError> {
    let raw = share_origin_override
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| endpoint.trim())
        .trim_end_matches('/');
    ensure_endpoint_secure_transport(raw)?;
    Ok(raw.to_string())
}

fn probe_leading_header_via_gateway_range(
    http_client: &S3HttpClient,
    bucket: &str,
    clean_key: &str,
    coords: &ShareMintCoordinates,
) -> Result<Zeroizing<Vec<u8>>, S3nomiError> {
    let probe_len = coords.file_length.min(ENVELOPE_HEADER_LEN as u64);
    if probe_len == 0 {
        return Ok(Zeroizing::new(Vec::new()));
    }
    let range_res = http_client.get_object_range(
        bucket,
        clean_key,
        0,
        probe_len - 1,
        coords.etag.as_deref(),
    )?;
    Ok(Zeroizing::new(range_res.bytes))
}

#[allow(clippy::too_many_arguments)]
pub fn mint_and_register_object_share_link(
    session: &S3nomiSession,
    key: &str,
    bucket: Option<String>,
    include_filename: bool,
    ttl_secs: Option<u64>,
    max_opens: Option<u64>,
    allow_raw_ciphertext: bool,
    share_origin: Option<&str>,
) -> Result<MintShareSessionResult, S3nomiError> {
    let clean_key = validate_single_file_download_key(key)?;
    if ttl_secs == Some(0) {
        return Err(S3nomiError::share_capsule_invalid(
            "Share link ttl_secs must be strictly positive when specified",
        ));
    }
    if max_opens == Some(0) {
        return Err(S3nomiError::share_capsule_invalid(
            "Share link max_opens must be strictly positive when specified",
        ));
    }

    {
        let inner = session.read_inner();
        inner
            .oob_state
            .ensure_not_recovery_only("Share link creation")?;
    }
    let prewarmed_siv_key = session_master_key_if_siv_needed(session)?;
    let (
        target_bucket,
        wire_key,
        tenant,
        http_client,
        has_vault_key,
        cached_obj,
        cached_hydrated,
        custom_seeds,
    ) = {
        let inner = session.read_inner();
        inner
            .oob_state
            .ensure_not_recovery_only("Share link creation")?;
        let tb = inner.catalog.resolve_target_bucket(bucket);
        if tb.trim().is_empty() {
            return Err(S3nomiError::invalid_bucket_name(
                "Target bucket cannot be empty",
            ));
        }
        let client = inner.vault_auth.require_http_client_for_bucket(&tb)?;
        let wk = resolve_wire_object_key_in_state(
            &inner.vault_auth,
            &inner.catalog,
            &tb,
            &clean_key,
            true,
            allow_raw_ciphertext,
        )?;
        let ten = inner.vault_auth.config().tenant.clone();
        let has_vk = inner.vault_auth.has_vault_key_configured();
        let obj = inner.catalog.get_visible_object_in_bucket(&tb, &clean_key);
        let hydrated = inner.oob_state.lookup_hydrated_coordinates(&tb, &clean_key);
        let seeds = inner.oob_state.custom_bootstrap_seeds().to_vec();
        (tb, wk, ten, client, has_vk, obj, hydrated, seeds)
    };
    let effective_origin = resolve_share_origin(&http_client.endpoint, share_origin)?;

    let cached_etag = cached_hydrated
        .as_ref()
        .map(|h| normalize_etag(&h.etag))
        .filter(|e| !e.is_empty());

    let mut coords: Option<ShareMintCoordinates> = None;
    if let Some(ref obj) = cached_obj {
        let dm = normalize_manifest_datamap(&obj.data_map);
        let file_len = if obj.file_length > 0 {
            obj.file_length
        } else {
            obj.size_bytes
        };
        if is_committed_datamap(&dm) && obj.is_standalone && obj.batch_offset == 0 {
            coords = Some(ShareMintCoordinates {
                data_map: dm,
                is_standalone: obj.is_standalone,
                batch_offset: obj.batch_offset,
                file_length: file_len,
                etag: cached_etag.clone(),
            });
        }
    } else if let Some(ref hyd) = cached_hydrated {
        let dm = normalize_manifest_datamap(&hyd.data_map);
        if is_committed_datamap(&dm) && hyd.is_standalone && hyd.batch_offset == 0 {
            coords = Some(ShareMintCoordinates {
                data_map: dm,
                is_standalone: hyd.is_standalone,
                batch_offset: hyd.batch_offset,
                file_length: hyd.file_length,
                etag: cached_etag.clone(),
            });
        }
    }

    // Refresh via HEAD when local catalog/hydrated coords lack standalone confirmation, committed
    // DataMap, or single-part ETag.
    let needs_head = match coords.as_ref() {
        None => true,
        Some(c) => c.etag.is_none(),
    };
    if needs_head {
        let head = http_client.head_object(&target_bucket, &wire_key)?;
        let head_size = head
            .content_length
            .filter(|&len| len > 0)
            .unwrap_or(head.file_length);
        let head_file_length = if head.file_length > 0 {
            head.file_length
        } else {
            head_size
        };
        let clean_head_etag = normalize_etag(&head.etag);
        let dm = normalize_manifest_datamap(&head.data_map);
        let standalone = head.is_standalone && head.batch_offset == 0 && !clean_key.ends_with('/');
        let resolved_coords = ShareMintCoordinates {
            data_map: dm.clone(),
            is_standalone: standalone,
            batch_offset: head.batch_offset,
            file_length: head_file_length,
            etag: (!clean_head_etag.is_empty()).then(|| clean_head_etag.clone()),
        };

        if is_committed_datamap(&dm) {
            let clean_bind = head
                .s3n_bind
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(|s| s.to_ascii_lowercase());
            crate::transfer_engine::vault_epoch::record_object_s3n_bind(
                &http_client.endpoint,
                &tenant,
                &target_bucket,
                &wire_key,
                clean_bind.as_deref(),
            );
            let resolved_rec = ResolvedObjectCoordinates {
                key: clean_key.clone(),
                size_bytes: head_size,
                etag: clean_head_etag,
                data_map: dm.clone(),
                batch_offset: head.batch_offset,
                file_length: head_file_length,
                is_standalone: standalone,
                s3n_bind: clean_bind.clone(),
            };
            let meta = ObjectMetadata {
                key: clean_key.clone(),
                size_bytes: cached_obj
                    .as_ref()
                    .map(|o| o.size_bytes)
                    .filter(|&s| s > 0)
                    .unwrap_or(head_file_length),
                last_modified_epoch_ms: cached_obj
                    .as_ref()
                    .map(|o| o.last_modified_epoch_ms)
                    .unwrap_or(0),
                data_map: dm,
                batch_offset: head.batch_offset,
                file_length: head_file_length,
                is_standalone: standalone,
                s3n_bind: clean_bind,
            };
            let mut inner = session.write_inner();
            inner
                .oob_state
                .record_hydrated_coordinates(&target_bucket, resolved_rec);
            inner.apply_datamap_updates(&target_bucket, vec![meta]);
        }
        coords = Some(resolved_coords);
    }

    let mint_coords = coords.ok_or_else(|| {
        S3nomiError::not_found(format!(
            "Object '{clean_key}' not found in bucket '{target_bucket}'"
        ))
    })?;
    let _ = validate_standalone_share_eligibility(&mint_coords, None)?;

    let master_key_guard = if let Some(k) = prewarmed_siv_key {
        Some(k)
    } else if has_vault_key {
        Some(Zeroizing::new(session.derive_vault_key()?))
    } else {
        None
    };
    let master_key_ref = master_key_guard.as_deref();
    let display_filename = if include_filename {
        sanitize_share_display_filename(Some(&clean_key))
    } else {
        None
    };

    let minted: MintedShareCapsule = {
        #[cfg(not(target_arch = "wasm32"))]
        {
            if !crate::s3_utils::privacy_proxy_read_global()
                && check_oob_bootstrap_available(&http_client.endpoint, &custom_seeds)?
            {
                match connect_native_oob_fetcher(Some(&http_client.endpoint), &custom_seeds) {
                    Ok(fetcher) => match mint_share_capsule_oob_with_fetcher(
                        fetcher.as_ref(),
                        &mint_coords,
                        master_key_ref,
                        allow_raw_ciphertext,
                        display_filename.as_deref(),
                        ttl_secs,
                        OobRangeRetryPolicy::default(),
                        Some(http_client.cancel_flag.as_ref()),
                    ) {
                        Ok(m) => m,
                        Err(e) if e.code == S3nomiErrorCode::OutOfBandUdpBlocked => {
                            let leading = probe_leading_header_via_gateway_range(
                                &http_client,
                                &target_bucket,
                                &wire_key,
                                &mint_coords,
                            )?;
                            mint_share_capsule_from_header_probe(
                                &mint_coords,
                                mint_coords.file_length,
                                None,
                                &leading,
                                master_key_ref,
                                allow_raw_ciphertext,
                                display_filename.as_deref(),
                                ttl_secs,
                            )?
                        }
                        Err(e) => return Err(e),
                    },
                    Err(e) if e.code == S3nomiErrorCode::OutOfBandUdpBlocked => {
                        let leading = probe_leading_header_via_gateway_range(
                            &http_client,
                            &target_bucket,
                            &wire_key,
                            &mint_coords,
                        )?;
                        mint_share_capsule_from_header_probe(
                            &mint_coords,
                            mint_coords.file_length,
                            None,
                            &leading,
                            master_key_ref,
                            allow_raw_ciphertext,
                            display_filename.as_deref(),
                            ttl_secs,
                        )?
                    }
                    Err(e) => return Err(e),
                }
            } else {
                let leading = probe_leading_header_via_gateway_range(
                    &http_client,
                    &target_bucket,
                    &wire_key,
                    &mint_coords,
                )?;
                mint_share_capsule_from_header_probe(
                    &mint_coords,
                    mint_coords.file_length,
                    None,
                    &leading,
                    master_key_ref,
                    allow_raw_ciphertext,
                    display_filename.as_deref(),
                    ttl_secs,
                )?
            }
        }
        #[cfg(target_arch = "wasm32")]
        {
            let _ = &custom_seeds;
            let leading = probe_leading_header_via_gateway_range(
                &http_client,
                &target_bucket,
                &wire_key,
                &mint_coords,
            )?;
            mint_share_capsule_from_header_probe(
                &mint_coords,
                mint_coords.file_length,
                None,
                &leading,
                master_key_ref,
                allow_raw_ciphertext,
                display_filename.as_deref(),
                ttl_secs,
            )?
        }
    };

    let req = CreateShareCapsuleRequest {
        bucket: target_bucket.clone(),
        key: wire_key,
        sealed_capsule: minted.sealed_capsule.clone(),
        ttl_secs,
        max_opens,
    };
    let record = http_client.create_share_capsule_with_id_token(&req, &minted.capsule_id_token)?;

    let share_url = format!(
        "{effective_origin}/s/{}#{}",
        record.share_id, *minted.fragment_token
    );
    let deep_link_url = format!(
        "s3nomi://share/{}#{}",
        record.share_id, *minted.fragment_token
    );
    Ok(MintShareSessionResult {
        share_id: record.share_id,
        bucket: record.bucket,
        key: clean_key,
        share_url,
        deep_link_url,
        created_at_ms: record.created_at_ms,
        expires_at_ms: record.expires_at_ms.or(minted.expires_at_unix_ms),
        max_opens: record.max_opens.or(max_opens),
        is_raw_ciphertext: minted.is_raw_ciphertext,
        has_verified_blake3_etag: minted.has_verified_blake3_etag,
        display_filename: minted.display_filename.clone(),
        output_size_bytes: minted.output_size_bytes,
    })
}

pub fn list_object_share_links_for_session(
    session: &S3nomiSession,
    key: Option<&str>,
    bucket: Option<String>,
) -> Result<Vec<ShareLinkStatusItem>, S3nomiError> {
    {
        let inner = session.read_inner();
        inner
            .oob_state
            .ensure_not_recovery_only("List share links")?;
    }
    let prewarmed_siv_key = session_master_key_if_siv_needed(session)?;
    let (target_bucket, http_client, wire_filter, path_mode, master_key) = {
        let inner = session.read_inner();
        inner
            .oob_state
            .ensure_not_recovery_only("List share links")?;
        let tb = inner.catalog.resolve_target_bucket(bucket);
        if tb.trim().is_empty() {
            return Err(S3nomiError::invalid_bucket_name(
                "Target bucket cannot be empty",
            ));
        }
        let client = inner.vault_auth.require_http_client_for_bucket(&tb)?;
        let mode = inner.vault_auth.path_mode();
        let mk =
            prewarmed_siv_key.or_else(|| inner.vault_auth.cached_derived_key().map(Zeroizing::new));
        let wire_key_opt = match key {
            Some(raw) if !normalize_object_key(raw).is_empty() => {
                let clean = normalize_object_key(raw);
                validate_object_key(clean)?;
                Some(resolve_wire_object_key_in_state(
                    &inner.vault_auth,
                    &inner.catalog,
                    &tb,
                    clean,
                    true,
                    true,
                )?)
            }
            _ => None,
        };
        (tb, client, wire_key_opt, mode, mk)
    };
    let mut items =
        list_share_links_with_status(&http_client, &target_bucket, wire_filter.as_deref())?;
    if path_mode == ProfilePathMode::Siv {
        if let Some(ref mk) = master_key {
            for item in &mut items {
                let bkt = if item.bucket.trim().is_empty() {
                    target_bucket.as_str()
                } else {
                    item.bucket.as_str()
                };
                item.key = decode_wire_key_siv_or_cleartext(mk, bkt, &item.key).0;
            }
        }
    }
    Ok(items)
}

pub fn revoke_object_share_link_for_session(
    session: &S3nomiSession,
    share_id: &str,
    bucket: Option<String>,
) -> Result<(), S3nomiError> {
    let clean_id = validate_capsule_share_id(share_id)?;
    let http_client = {
        let inner = session.read_inner();
        inner
            .oob_state
            .ensure_not_recovery_only("Revoke share link")?;
        let tb = inner.catalog.resolve_target_bucket(bucket);
        if tb.trim().is_empty() {
            inner.vault_auth.require_http_client()?
        } else {
            inner.vault_auth.require_http_client_for_bucket(&tb)?
        }
    };
    http_client.revoke_share_capsule(clean_id)
}

/// Unsealed share capsule held strictly in `Zeroizing` Rust memory for zero-browser P2P download (`35.3`).
#[cfg(not(target_arch = "wasm32"))]
pub struct UnsealedShareHandle {
    pub share_id: String,
    pub share_origin: String,
    pub capsule: ShareCapsuleV1,
}

#[cfg(not(target_arch = "wasm32"))]
impl Drop for UnsealedShareHandle {
    fn drop(&mut self) {
        self.share_id.zeroize();
        self.share_origin.zeroize();
    }
}

#[cfg(not(target_arch = "wasm32"))]
impl ZeroizeOnDrop for UnsealedShareHandle {}

#[cfg(not(target_arch = "wasm32"))]
impl fmt::Debug for UnsealedShareHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UnsealedShareHandle")
            .field("share_id", &self.share_id)
            .field("share_origin", &self.share_origin)
            .field("capsule", &self.capsule)
            .finish()
    }
}

#[cfg(not(target_arch = "wasm32"))]
impl UnsealedShareHandle {
    pub fn suggested_filename(&self) -> String {
        if let Some(ref name) = self.capsule.display_filename {
            let safe = sanitize_download_filename(name);
            if !safe.is_empty() && safe != "download" {
                return safe;
            }
            return name.clone();
        }
        match self.capsule.payload_mode {
            SharePayloadMode::RawCiphertext { .. } => "shared-object.s3nomi-enc".to_string(),
            SharePayloadMode::V3Subkey { .. } => "shared-object.bin".to_string(),
        }
    }

    pub fn is_raw_ciphertext(&self) -> bool {
        matches!(
            self.capsule.payload_mode,
            SharePayloadMode::RawCiphertext { .. }
        )
    }

    pub fn has_verified_blake3_etag(&self) -> bool {
        matches!(
            self.capsule.payload_mode,
            SharePayloadMode::RawCiphertext {
                expected_blake3_etag: Some(_)
            }
        )
    }

    pub fn output_size_bytes(&self) -> u64 {
        match self.capsule.payload_mode {
            SharePayloadMode::V3Subkey { plaintext_size, .. } => plaintext_size,
            SharePayloadMode::RawCiphertext { .. } => self.capsule.file_length,
        }
    }

    pub(crate) fn expected_v3_plaintext_size(&self) -> Option<u64> {
        match self.capsule.payload_mode {
            SharePayloadMode::V3Subkey { plaintext_size, .. } => Some(plaintext_size),
            SharePayloadMode::RawCiphertext { .. } => None,
        }
    }

    fn to_oob_coords_and_mode(&self) -> (OobObjectCoordinates, OobReadMode) {
        match &self.capsule.payload_mode {
            SharePayloadMode::V3Subkey { payload_key, .. } => (
                OobObjectCoordinates {
                    datamap: self.capsule.data_map.clone(),
                    batch_offset: 0,
                    file_length: self.capsule.file_length,
                    etag: None,
                },
                OobReadMode::strict_v3_payload_key_from_ref(payload_key),
            ),
            SharePayloadMode::RawCiphertext {
                expected_blake3_etag,
            } => {
                let etag_hex = expected_blake3_etag.map(hex::encode);
                (
                    OobObjectCoordinates {
                        datamap: self.capsule.data_map.clone(),
                        batch_offset: 0,
                        file_length: self.capsule.file_length,
                        etag: etag_hex.clone(),
                    },
                    OobReadMode::raw_ciphertext(etag_hex),
                )
            }
        }
    }
}

/// Parses a share URL (`https://.../s/<share_id>#<capsule_key>` or `s3nomi://share/<share_id>#<capsule_key>`),
/// fetches `GET {origin}/_s3nomi/shares/{share_id}` unauthenticated (`Policy::none()`, `<= 8 KiB`),
/// and unseals `S3S\x01` in `Zeroizing` memory (`35.3`).
#[cfg(not(target_arch = "wasm32"))]
pub fn fetch_and_unseal_share_link(
    raw_url: &str,
    origin_override: Option<&str>,
    cancel_flag: Option<&AtomicBool>,
) -> Result<UnsealedShareHandle, S3nomiError> {
    let parsed = parse_share_link_url(raw_url, origin_override)?;
    let origin = parsed.share_origin.clone().ok_or_else(|| {
        S3nomiError::invalid_endpoint(
            "Gateway share origin URL is required when opening a s3nomi://share/ deep link",
        )
    })?;
    let sealed_bytes = Zeroizing::new(fetch_public_share_capsule_from_endpoint(
        &origin,
        &parsed.share_id,
        DEFAULT_CONTROL_PLANE_TIMEOUT,
        cancel_flag,
    )?);
    let now_ms = crate::utc_time::now_unix_millis().max(0) as u64;
    let capsule = unseal_share_capsule_from_fragment(
        &sealed_bytes,
        &parsed.share_id,
        &parsed.fragment_token,
        now_ms,
    )?;
    Ok(UnsealedShareHandle {
        share_id: parsed.share_id.clone(),
        share_origin: origin,
        capsule,
    })
}

/// Streams and decrypts/verifies an [`UnsealedShareHandle`] directly from Autonomi P2P using
/// `fetcher` into `dl_dir` (`AtomicPartFile` -> `sync_all()` -> non-clobbering commit) with
/// **zero** gateway `GetObject` fallback (`35.3`).
#[cfg(not(target_arch = "wasm32"))]
pub fn download_unsealed_share_with_fetcher_to_downloads_dir(
    handle: &UnsealedShareHandle,
    fetcher: &dyn ChunkFetcher,
    dl_dir: &str,
    policy: OobRangeRetryPolicy,
    cancel_flag: Option<&AtomicBool>,
) -> Result<OobReadOutcome, S3nomiError> {
    let (coords, mode) = handle.to_oob_coords_and_mode();
    let suggested = handle.suggested_filename();
    stream_oob_object_verified_to_downloads_dir(
        &suggested,
        &coords,
        mode,
        fetcher,
        &policy,
        cancel_flag,
        Some(handle.capsule.datamap_root_blake3),
        handle.expected_v3_plaintext_size(),
        dl_dir,
    )
}

/// Streams and decrypts/verifies an [`UnsealedShareHandle`] directly from Autonomi P2P using
/// `fetcher` into `target_path` (`AtomicPartFile` -> `sync_all()` -> atomic commit) with
/// **zero** gateway `GetObject` fallback (`35.3`).
#[cfg(not(target_arch = "wasm32"))]
pub fn download_unsealed_share_with_fetcher_to_path(
    handle: &UnsealedShareHandle,
    fetcher: &dyn ChunkFetcher,
    target_path: &str,
    overwrite: bool,
    policy: OobRangeRetryPolicy,
    cancel_flag: Option<&AtomicBool>,
) -> Result<OobReadOutcome, S3nomiError> {
    let (coords, mode) = handle.to_oob_coords_and_mode();
    stream_oob_object_verified_to_atomic_path(
        &coords,
        mode,
        fetcher,
        &policy,
        cancel_flag,
        Some(handle.capsule.datamap_root_blake3),
        handle.expected_v3_plaintext_size(),
        Path::new(target_path),
        overwrite,
    )
}

/// Downloads an [`UnsealedShareHandle`] directly via native `oob_read` QUIC into `dl_dir`
/// (**zero** gateway `GetObject` HTTPS fallback) (`35.3`).
#[cfg(not(target_arch = "wasm32"))]
pub fn download_unsealed_share_oob_to_downloads_dir(
    handle: &UnsealedShareHandle,
    dl_dir: &str,
    custom_seeds: &[String],
    cancel_flag: Option<&AtomicBool>,
) -> Result<OobReadOutcome, S3nomiError> {
    if crate::s3_utils::privacy_proxy_read_global() {
        return Err(S3nomiError::new(
            S3nomiErrorCode::OutOfBandUdpBlocked,
            "Direct Autonomi QUIC UDP P2P share streaming is suppressed while privacy proxy mode is active",
        ));
    }
    let fetcher = connect_native_oob_fetcher(Some(&handle.share_origin), custom_seeds)?;
    download_unsealed_share_with_fetcher_to_downloads_dir(
        handle,
        fetcher.as_ref(),
        dl_dir,
        OobRangeRetryPolicy::default(),
        cancel_flag,
    )
}

/// Downloads an [`UnsealedShareHandle`] directly via native `oob_read` QUIC into `target_path`
/// (**zero** gateway `GetObject` HTTPS fallback) (`35.3`).
#[cfg(not(target_arch = "wasm32"))]
pub fn download_unsealed_share_oob_to_path(
    handle: &UnsealedShareHandle,
    target_path: &str,
    overwrite: bool,
    custom_seeds: &[String],
    cancel_flag: Option<&AtomicBool>,
) -> Result<OobReadOutcome, S3nomiError> {
    if crate::s3_utils::privacy_proxy_read_global() {
        return Err(S3nomiError::new(
            S3nomiErrorCode::OutOfBandUdpBlocked,
            "Direct Autonomi QUIC UDP P2P share streaming is suppressed while privacy proxy mode is active",
        ));
    }
    let fetcher = connect_native_oob_fetcher(Some(&handle.share_origin), custom_seeds)?;
    download_unsealed_share_with_fetcher_to_path(
        handle,
        fetcher.as_ref(),
        target_path,
        overwrite,
        OobRangeRetryPolicy::default(),
        cancel_flag,
    )
}
