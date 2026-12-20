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
    derive_deterministic_share_slot, derive_raw_share_capability_root_from_secret,
    derive_share_capability_root_from_master_key,
    mint_share_capsule_from_header_probe_with_id_token, validate_standalone_share_eligibility,
    verify_v3_share_header_bind_ct, MintedShareCapsule, ShareCapabilitySlot, ShareMintCoordinates,
    MAX_SHARE_SLOTS_PER_OBJECT,
};
use crate::api::client::metrics::ObjectMetadata;
use crate::api::client::session::S3nomiSession;
use crate::crypto_v3::{ENVELOPE_HEADER_LEN, ENVELOPE_MAGIC_V3, ENVELOPE_OVERHEAD_LEN};
use crate::errors::{S3nomiError, S3nomiErrorCode};
use crate::s3_client::retry::{
    read_bounded_error_text, read_bounded_utf8_lossy_checked, RetryDecision,
};
use crate::s3_client::{
    canonicalize_official_www_url, parse_s3_error_xml, validate_non_empty_bucket,
    validate_share_id, CreateShareCapsuleRequest, ResolvedObjectCoordinates, S3HttpClient,
    ShareStatusProbe, MAX_PUBLIC_SHARE_CAPSULE_RESPONSE_BYTES, SHARE_DEFAULT_TTL_SECS,
    SHARE_MAX_TTL_SECS,
};

/// Official isolated Share-Drop origin (separate eTLD+1 from `s3nomi.net`) (`42.3`, `43.3`).
pub const DEFAULT_OFFICIAL_SHARE_ORIGIN: &str = "https://s3nomi.link";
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
            .map(|s| {
                canonicalize_official_www_url(s)
                    .trim_end_matches('/')
                    .to_string()
            })
            .or_else(|| {
                parsed
                    .query_pairs()
                    .find(|(k, _)| k == "origin")
                    .map(|(_, v)| {
                        canonicalize_official_www_url(v.trim())
                            .trim_end_matches('/')
                            .to_string()
                    })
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
        let raw_origin = match parsed.port() {
            Some(port) => format!("{scheme}://{host_str}:{port}"),
            None => format!("{scheme}://{host_str}"),
        };
        let origin = canonicalize_official_www_url(&raw_origin)
            .trim_end_matches('/')
            .to_string();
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

pub(crate) fn resolve_share_origin(
    endpoint: &str,
    share_origin_override: Option<&str>,
) -> Result<String, S3nomiError> {
    if let Some(explicit) = share_origin_override
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let canonical = canonicalize_official_www_url(explicit);
        let clean = canonical.trim_end_matches('/');
        ensure_endpoint_secure_transport(clean)?;
        return Ok(clean.to_string());
    }
    let clean_endpoint = canonicalize_official_www_url(endpoint.trim());
    let clean_endpoint = clean_endpoint.trim_end_matches('/');
    if let Ok(parsed) = url::Url::parse(clean_endpoint) {
        if let Some(host) = parsed.host_str() {
            let norm = host.trim_end_matches('.').to_ascii_lowercase();
            if norm == "s3nomi.net"
                || (!norm.starts_with('.') && norm.ends_with(".s3nomi.net"))
                || norm == "s3nomi.link"
                || (!norm.starts_with('.') && norm.ends_with(".s3nomi.link"))
            {
                return Ok(DEFAULT_OFFICIAL_SHARE_ORIGIN.to_string());
            }
        }
    }
    ensure_endpoint_secure_transport(clean_endpoint)?;
    Ok(clean_endpoint.to_string())
}

fn derive_session_share_cap_root(
    master_key: Option<&[u8; 32]>,
    secret_access_key: &str,
) -> Zeroizing<[u8; 32]> {
    match master_key {
        Some(mk) => derive_share_capability_root_from_master_key(mk),
        None => derive_raw_share_capability_root_from_secret(secret_access_key),
    }
}

fn derive_slots_for_object(
    cap_root: &[u8; 32],
    bucket: &str,
    wire_key: &str,
    version_or_etag: &str,
) -> Result<Vec<ShareCapabilitySlot>, S3nomiError> {
    let mut slots = Vec::with_capacity(MAX_SHARE_SLOTS_PER_OBJECT as usize);
    for idx in 0..MAX_SHARE_SLOTS_PER_OBJECT {
        slots.push(derive_deterministic_share_slot(
            cap_root,
            bucket,
            wire_key,
            version_or_etag,
            idx,
        )?);
    }
    Ok(slots)
}

/// Automatically revokes all active capability-slot share links (`0..16`) for a deleted or
/// overwritten object version using `X-S3nomi-Share-Revoke-Token` (`42.2`).
///
/// Best-effort: `404` / expired / already-revoked slots are ignored cleanly so deletes and
/// overwrites always succeed even when no share links were minted for the object.
pub fn cascade_revoke_object_share_links(
    http_client: &S3HttpClient,
    cap_root: &[u8; 32],
    bucket: &str,
    wire_key: &str,
    version_or_etag_candidates: &[&str],
) -> u32 {
    let mut seen_ids = std::collections::HashSet::new();
    let mut probes = Vec::new();
    let mut token_map: std::collections::HashMap<String, Zeroizing<[u8; 32]>> =
        std::collections::HashMap::new();

    for ver in version_or_etag_candidates {
        let Ok(slots) = derive_slots_for_object(cap_root, bucket, wire_key, ver) else {
            continue;
        };
        for slot in slots {
            if seen_ids.insert(slot.share_id.clone()) {
                probes.push(ShareStatusProbe {
                    share_id: slot.share_id.clone(),
                    revoke_token: *slot.revoke_token,
                });
                token_map.insert(slot.share_id, slot.revoke_token);
            }
        }
    }
    if probes.is_empty() {
        return 0;
    }
    let Ok(statuses) = http_client.probe_share_capsule_statuses(&probes) else {
        return 0;
    };
    let mut revoked = 0u32;
    for st in statuses {
        if st.status == "active" {
            if let Some(tok) = token_map.get(&st.share_id) {
                if http_client.revoke_share_capsule(&st.share_id, tok).is_ok() {
                    revoked = revoked.saturating_add(1);
                }
            }
        }
    }
    revoked
}

fn probe_leading_header_via_gateway_range(
    http_client: &S3HttpClient,
    bucket: &str,
    clean_key: &str,
    coords: &ShareMintCoordinates,
) -> Result<(Zeroizing<Vec<u8>>, Option<String>), S3nomiError> {
    let probe_len = coords.file_length.min(ENVELOPE_HEADER_LEN as u64);
    if probe_len == 0 {
        return Ok((Zeroizing::new(Vec::new()), None));
    }
    let (range_res, range_bind) = http_client.get_object_range_with_bind(
        bucket,
        clean_key,
        0,
        probe_len - 1,
        coords.etag.as_deref(),
    )?;
    let clean_bind = range_bind
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.to_ascii_lowercase());
    Ok((Zeroizing::new(range_res.bytes), clean_bind))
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
    #[cfg(not(target_arch = "wasm32"))]
    {
        mint_and_register_object_share_link_impl(
            session,
            key,
            bucket,
            include_filename,
            ttl_secs,
            max_opens,
            allow_raw_ciphertext,
            share_origin,
            None,
        )
    }
    #[cfg(target_arch = "wasm32")]
    {
        mint_and_register_object_share_link_impl(
            session,
            key,
            bucket,
            include_filename,
            ttl_secs,
            max_opens,
            allow_raw_ciphertext,
            share_origin,
        )
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn mint_and_register_object_share_link_impl(
    session: &S3nomiSession,
    key: &str,
    bucket: Option<String>,
    include_filename: bool,
    ttl_secs: Option<u64>,
    max_opens: Option<u64>,
    allow_raw_ciphertext: bool,
    share_origin: Option<&str>,
    #[cfg(not(target_arch = "wasm32"))] oob_fetcher_override: Option<&dyn ChunkFetcher>,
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
    let effective_ttl_secs = ttl_secs.unwrap_or(SHARE_DEFAULT_TTL_SECS);
    if effective_ttl_secs == 0 || effective_ttl_secs > SHARE_MAX_TTL_SECS {
        return Err(S3nomiError::share_capsule_invalid(format!(
            "Share link ttl_secs must be within 1..={SHARE_MAX_TTL_SECS}"
        )));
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
    let mut head_s3n_bind_fetched = false;
    let mut head_s3n_bind: Option<String> = None;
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
        let clean_bind = head
            .s3n_bind
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| s.to_ascii_lowercase());
        head_s3n_bind_fetched = true;
        head_s3n_bind = clean_bind.clone();
        let resolved_coords = ShareMintCoordinates {
            data_map: dm.clone(),
            is_standalone: standalone,
            batch_offset: head.batch_offset,
            file_length: head_file_length,
            etag: (!clean_head_etag.is_empty()).then(|| clean_head_etag.clone()),
        };

        if is_committed_datamap(&dm) {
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

    let cap_root = derive_session_share_cap_root(master_key_ref, http_client.secret_key.as_str());
    let version_or_etag = mint_coords.etag.as_deref().unwrap_or("");
    let slots = derive_slots_for_object(&cap_root, &target_bucket, &wire_key, version_or_etag)?;

    // Pre-fetch leading header bytes once via native OOB P2P QUIC when available (retaining the
    // authentic OOB header bytes directly with zero gateway Range re-fetch), falling back to
    // gateway HTTPS Range strictly when OOB is unavailable, privacy proxy is active, wasm32 is
    // active, or OOB returns `OutOfBandUdpBlocked`.
    type HeaderProbeOutcome = (u64, Option<[u8; 32]>, Zeroizing<Vec<u8>>, Option<String>);
    let (resolved_root_size, resolved_root_digest, leading_wire_bytes, range_s3n_bind): HeaderProbeOutcome = {
        #[cfg(not(target_arch = "wasm32"))]
        {
            if let Some(fetcher) = oob_fetcher_override {
                match super::mint::probe_share_header_oob_with_fetcher(
                    fetcher,
                    &mint_coords,
                    OobRangeRetryPolicy::default(),
                    Some(http_client.cancel_flag.as_ref()),
                ) {
                    Ok((root_size, root_digest, leading)) => {
                        (root_size, Some(root_digest), leading, None)
                    }
                    Err(e) if e.code == S3nomiErrorCode::OutOfBandUdpBlocked => {
                        let (leading, range_bind) = probe_leading_header_via_gateway_range(
                            &http_client,
                            &target_bucket,
                            &wire_key,
                            &mint_coords,
                        )?;
                        (mint_coords.file_length, None, leading, range_bind)
                    }
                    Err(e) => return Err(e),
                }
            } else if !crate::s3_utils::privacy_proxy_read_global()
                && check_oob_bootstrap_available(&http_client.endpoint, &custom_seeds)?
            {
                match connect_native_oob_fetcher(Some(&http_client.endpoint), &custom_seeds) {
                    Ok(fetcher) => {
                        match super::mint::probe_share_header_oob_with_fetcher(
                            fetcher.as_ref(),
                            &mint_coords,
                            OobRangeRetryPolicy::default(),
                            Some(http_client.cancel_flag.as_ref()),
                        ) {
                            Ok((root_size, root_digest, leading)) => {
                                (root_size, Some(root_digest), leading, None)
                            }
                            Err(e) if e.code == S3nomiErrorCode::OutOfBandUdpBlocked => {
                                let (leading, range_bind) = probe_leading_header_via_gateway_range(
                                    &http_client,
                                    &target_bucket,
                                    &wire_key,
                                    &mint_coords,
                                )?;
                                (mint_coords.file_length, None, leading, range_bind)
                            }
                            Err(e) => return Err(e),
                        }
                    }
                    Err(e) if e.code == S3nomiErrorCode::OutOfBandUdpBlocked => {
                        let (leading, range_bind) = probe_leading_header_via_gateway_range(
                            &http_client,
                            &target_bucket,
                            &wire_key,
                            &mint_coords,
                        )?;
                        (mint_coords.file_length, None, leading, range_bind)
                    }
                    Err(e) => return Err(e),
                }
            } else {
                let (leading, range_bind) = probe_leading_header_via_gateway_range(
                    &http_client,
                    &target_bucket,
                    &wire_key,
                    &mint_coords,
                )?;
                (mint_coords.file_length, None, leading, range_bind)
            }
        }
        #[cfg(target_arch = "wasm32")]
        {
            let _ = &custom_seeds;
            let (leading, range_bind) = probe_leading_header_via_gateway_range(
                &http_client,
                &target_bucket,
                &wire_key,
                &mint_coords,
            )?;
            (mint_coords.file_length, None, leading, range_bind)
        }
    };

    // Unconditional constant-time `x-amz-meta-s3n-bind` verification on every `S3N\x03` share mint
    // BEFORE any `derive_payload_key_v3` or `POST /_s3nomi/shares` call (zero `local_clock == 0`
    // exemption). Non-v3 `RawCiphertext` objects bypass this check cleanly.
    let expected_prefix_len = mint_coords.file_length.min(ENVELOPE_HEADER_LEN as u64) as usize;
    if leading_wire_bytes.len() < expected_prefix_len {
        return Err(S3nomiError::out_of_band_p2p_failed(format!(
            "Leading header probe returned {} bytes (expected {expected_prefix_len} bytes)",
            leading_wire_bytes.len()
        )));
    }
    let has_v3_magic = leading_wire_bytes.len() >= ENVELOPE_MAGIC_V3.len()
        && leading_wire_bytes[..ENVELOPE_MAGIC_V3.len()] == ENVELOPE_MAGIC_V3;
    if has_v3_magic {
        if mint_coords.file_length < ENVELOPE_OVERHEAD_LEN as u64
            || leading_wire_bytes.len() < ENVELOPE_HEADER_LEN
        {
            return Err(S3nomiError::aead_decryption_failed(format!(
                "Truncated S3N\\x03 v3 envelope ({} wire bytes < minimum {} bytes)",
                mint_coords.file_length, ENVELOPE_OVERHEAD_LEN
            )));
        }
        let Some(mk) = master_key_ref else {
            return Err(S3nomiError::missing_vault_key(
                "Vault must be unlocked to derive a per-object share key for an S3N\\x03 object",
            ));
        };
        let hdr32: &[u8; ENVELOPE_HEADER_LEN] = leading_wire_bytes[..ENVELOPE_HEADER_LEN]
            .try_into()
            .map_err(|_| S3nomiError::aead_decryption_failed("Invalid S3N\\x03 header length"))?;

        // If gateway Range returned an inline `x-amz-meta-s3n-bind` header, it must verify first
        // so a swapped inline header can never be masked by a cached or HEAD tag.
        if let Some(ref inline_bind) = range_s3n_bind {
            verify_v3_share_header_bind_ct(
                mk,
                &target_bucket,
                &wire_key,
                hdr32,
                Some(inline_bind.as_str()),
                "share mint Range response",
            )?;
        }

        if head_s3n_bind_fetched {
            verify_v3_share_header_bind_ct(
                mk,
                &target_bucket,
                &wire_key,
                hdr32,
                head_s3n_bind.as_deref(),
                "share mint HeadObject response",
            )?;
            if let Some(ref tag) = head_s3n_bind {
                crate::transfer_engine::vault_epoch::record_object_s3n_bind(
                    &http_client.endpoint,
                    &tenant,
                    &target_bucket,
                    &wire_key,
                    Some(tag.as_str()),
                );
            }
        } else {
            let cached_bind = cached_obj
                .as_ref()
                .and_then(|o| o.s3n_bind.as_deref())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(|s| s.to_ascii_lowercase())
                .or_else(|| {
                    cached_hydrated
                        .as_ref()
                        .and_then(|h| h.s3n_bind.as_deref())
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(|s| s.to_ascii_lowercase())
                })
                .or_else(|| {
                    crate::transfer_engine::vault_epoch::lookup_object_s3n_bind(
                        &http_client.endpoint,
                        &tenant,
                        &target_bucket,
                        &wire_key,
                    )
                });
            let cached_verified = match cached_bind.as_deref() {
                Some(tag) => verify_v3_share_header_bind_ct(
                    mk,
                    &target_bucket,
                    &wire_key,
                    hdr32,
                    Some(tag),
                    "share mint cached binding",
                )
                .is_ok(),
                None => false,
            };
            if cached_verified {
                if let Some(ref tag) = cached_bind {
                    crate::transfer_engine::vault_epoch::record_object_s3n_bind(
                        &http_client.endpoint,
                        &tenant,
                        &target_bucket,
                        &wire_key,
                        Some(tag.as_str()),
                    );
                }
            } else if cached_bind.is_none() && range_s3n_bind.is_some() {
                crate::transfer_engine::vault_epoch::record_object_s3n_bind(
                    &http_client.endpoint,
                    &tenant,
                    &target_bucket,
                    &wire_key,
                    range_s3n_bind.as_deref(),
                );
            } else {
                // Either cached `s3n-bind` was absent (with no inline Range tag) or mismatched
                // (e.g., cross-device overwrite). Probe live HeadObject and enforce strictly.
                let fresh_head = http_client.head_object(&target_bucket, &wire_key)?;
                let fresh_bind = fresh_head
                    .s3n_bind
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(|s| s.to_ascii_lowercase());
                verify_v3_share_header_bind_ct(
                    mk,
                    &target_bucket,
                    &wire_key,
                    hdr32,
                    fresh_bind.as_deref(),
                    "share mint HeadObject refresh",
                )?;
                crate::transfer_engine::vault_epoch::record_object_s3n_bind(
                    &http_client.endpoint,
                    &tenant,
                    &target_bucket,
                    &wire_key,
                    fresh_bind.as_deref(),
                );
            }
        }
    }

    let mut last_conflict = false;
    let mut created_pair: Option<(MintedShareCapsule, crate::s3_client::ShareCapsuleRecord)> = None;
    for slot in &slots {
        let candidate = mint_share_capsule_from_header_probe_with_id_token(
            &mint_coords,
            resolved_root_size,
            resolved_root_digest,
            &leading_wire_bytes,
            master_key_ref,
            allow_raw_ciphertext,
            display_filename.as_deref(),
            Some(effective_ttl_secs),
            Some(&slot.capsule_id_token),
        )?;
        let req = CreateShareCapsuleRequest {
            capsule_id_token: *slot.capsule_id_token,
            revoke_verifier: slot.revoke_verifier,
            sealed_capsule: candidate.sealed_capsule.clone(),
            ttl_secs: effective_ttl_secs,
            max_opens,
        };
        match http_client.create_share_capsule(&req) {
            Ok(rec) => {
                created_pair = Some((candidate, rec));
                break;
            }
            Err(e) if e.code == S3nomiErrorCode::AlreadyExists => {
                last_conflict = true;
                continue;
            }
            Err(e) => return Err(e),
        }
    }
    let (minted, record) = created_pair.ok_or_else(|| {
        if last_conflict {
            S3nomiError::share_capsule_invalid(format!(
                "All {MAX_SHARE_SLOTS_PER_OBJECT} deterministic share slots are occupied for this object version; revoke an existing link or re-upload"
            ))
        } else {
            S3nomiError::share_capsule_invalid("Failed to register share capability slot")
        }
    })?;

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
        bucket: target_bucket,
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
    let (
        target_bucket,
        http_client,
        wire_filter,
        logical_filter,
        cached_etag,
        has_vk,
        master_key_opt,
    ) = {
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
        let has_key = inner.vault_auth.has_vault_key_configured();
        let mk =
            prewarmed_siv_key.or_else(|| inner.vault_auth.cached_derived_key().map(Zeroizing::new));
        let (wire_key_opt, clean_key_opt, etag_opt) = match key {
            Some(raw) if !normalize_object_key(raw).is_empty() => {
                let clean = normalize_object_key(raw);
                validate_object_key(clean)?;
                let wk = resolve_wire_object_key_in_state(
                    &inner.vault_auth,
                    &inner.catalog,
                    &tb,
                    clean,
                    true,
                    true,
                )?;
                let etag = inner
                    .oob_state
                    .lookup_hydrated_coordinates(&tb, clean)
                    .map(|h| normalize_etag(&h.etag))
                    .filter(|e| !e.is_empty());
                (Some(wk), Some(clean.to_string()), etag)
            }
            _ => (None, None, None),
        };
        (
            tb,
            client,
            wire_key_opt,
            clean_key_opt,
            etag_opt,
            has_key,
            mk,
        )
    };
    let Some(wire_key) = wire_filter else {
        // Object-blind gateways maintain zero `(tenant, bucket) -> share_id` indexes (`42.2`).
        return Ok(Vec::new());
    };
    let master_key_guard = if let Some(mk) = master_key_opt {
        Some(mk)
    } else if has_vk {
        Some(Zeroizing::new(session.derive_vault_key()?))
    } else {
        None
    };
    let cap_root =
        derive_session_share_cap_root(master_key_guard.as_deref(), http_client.secret_key.as_str());
    let mut versions: Vec<String> = Vec::new();
    if let Some(ref e) = cached_etag {
        versions.push(e.clone());
    } else if let Ok(head) = http_client.head_object(&target_bucket, &wire_key) {
        let e = normalize_etag(&head.etag);
        if !e.is_empty() {
            versions.push(e);
        }
    }
    versions.push(String::new());
    let mut seen_ids = std::collections::HashSet::new();
    let mut probes = Vec::new();
    for ver in &versions {
        for slot in derive_slots_for_object(&cap_root, &target_bucket, &wire_key, ver)? {
            if seen_ids.insert(slot.share_id.clone()) {
                probes.push(ShareStatusProbe {
                    share_id: slot.share_id,
                    revoke_token: *slot.revoke_token,
                });
            }
        }
    }
    let statuses = http_client.probe_share_capsule_statuses(&probes)?;
    let display_key = logical_filter.unwrap_or(wire_key);
    let mut items = Vec::new();
    for st in statuses {
        if st.status == "not_found" {
            continue;
        }
        let admin_disabled = st.status == "admin_disabled";
        let created_at_ms = st
            .created_day_utc
            .map(|d| (d as u64).saturating_mul(86_400_000))
            .unwrap_or(0);
        items.push(ShareLinkStatusItem {
            share_id: st.share_id,
            bucket: target_bucket.clone(),
            key: display_key.clone(),
            created_at_ms,
            expires_at_ms: st.expires_at_ms,
            max_opens: st.max_opens,
            open_count: st.open_count,
            admin_disabled,
        });
    }
    Ok(items)
}

pub fn revoke_object_share_link_for_session(
    session: &S3nomiSession,
    share_id: &str,
    bucket: Option<String>,
) -> Result<(), S3nomiError> {
    let clean_id = validate_capsule_share_id(share_id)?;
    let prewarmed_siv_key = session_master_key_if_siv_needed(session)?;
    let (target_bucket, http_client, has_vk, master_key_opt, candidates) = {
        let inner = session.read_inner();
        inner
            .oob_state
            .ensure_not_recovery_only("Revoke share link")?;
        let tb = inner.catalog.resolve_target_bucket(bucket);
        let client = if tb.trim().is_empty() {
            inner.vault_auth.require_http_client()?
        } else {
            inner.vault_auth.require_http_client_for_bucket(&tb)?
        };
        let has_key = inner.vault_auth.has_vault_key_configured();
        let mk =
            prewarmed_siv_key.or_else(|| inner.vault_auth.cached_derived_key().map(Zeroizing::new));
        let mut cands: Vec<(String, String)> = Vec::new();
        if !tb.trim().is_empty() {
            if let Some(objs) = inner.catalog.objects_in_bucket(&tb) {
                for obj in objs {
                    if let Ok(wk) = resolve_wire_object_key_in_state(
                        &inner.vault_auth,
                        &inner.catalog,
                        &tb,
                        &obj.key,
                        true,
                        true,
                    ) {
                        let etag = inner
                            .oob_state
                            .lookup_hydrated_coordinates(&tb, &obj.key)
                            .map(|h| normalize_etag(&h.etag))
                            .unwrap_or_default();
                        cands.push((wk, etag));
                    }
                }
            }
        }
        (tb, client, has_key, mk, cands)
    };
    let master_key_guard = if let Some(mk) = master_key_opt {
        Some(mk)
    } else if has_vk {
        Some(Zeroizing::new(session.derive_vault_key()?))
    } else {
        None
    };
    let cap_root =
        derive_session_share_cap_root(master_key_guard.as_deref(), http_client.secret_key.as_str());
    let mut candidates = candidates;
    if candidates.is_empty() && !target_bucket.trim().is_empty() {
        if let Ok(objs) = http_client.list_objects(&target_bucket, "") {
            for obj in objs {
                if obj.key.is_empty() {
                    continue;
                }
                candidates.push((obj.key, normalize_etag(&obj.etag)));
            }
        }
    }
    for (wk, etag) in &candidates {
        for ver in [etag.as_str(), ""] {
            for slot in derive_slots_for_object(&cap_root, &target_bucket, wk, ver)? {
                if slot.share_id == clean_id {
                    return http_client.revoke_share_capsule(clean_id, &slot.revoke_token);
                }
            }
        }
    }
    Err(S3nomiError::share_link_expired_or_revoked(
        "Could not derive capability revoke token for this share_id from loaded vault objects; provide --revoke-token directly",
    ))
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
    let origin = parsed
        .share_origin
        .clone()
        .unwrap_or_else(|| DEFAULT_OFFICIAL_SHARE_ORIGIN.to_string());
    let origin = canonicalize_official_www_url(&origin)
        .trim_end_matches('/')
        .to_string();
    ensure_endpoint_secure_transport(&origin)?;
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
