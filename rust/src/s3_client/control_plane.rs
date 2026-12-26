use super::cancel::{cancellable_sleep, run_cancellable_work_queue};
use super::retry::{
    clear_gateway_advisory_for_client, decrement_pending_notices_for_client,
    extract_transport_security_error_for_endpoint, get_gateway_advisory_for_client,
    is_lapsed_natural_expiry_header, read_bounded_body_checked, read_bounded_error_text,
    read_bounded_utf8_lossy_checked, set_pending_notices_for_client, stream_bounded_reader_checked,
    RetryDecision, DEFAULT_CONTROL_PLANE_TIMEOUT, DEFAULT_METRICS_TIMEOUT,
};
use super::types::{
    deserialize_non_negative_u64, parse_tenant_quota_headers, validate_non_empty_bucket,
    validate_share_id, zeroize_manifest_entry, BucketDataMapPolicy, BucketDataMapPolicyMode,
    CreateShareCapsuleRequest, GatewayAdvisoryHeaders, ManifestEntry, ManifestQueryOptions,
    MultipartUploadPage, MultipartUploadRecord, RemoteManifestStreamOutcome, S3ObjectPage,
    S3ObjectRecord, ShareCapsuleRecord, ShareStatusProbe, ShareStatusProbeResult,
    TenantQuotaHeaders, ZeroizingManifestPage, MAX_AUTONOMI_CHUNK_BYTES,
    MAX_DATAMAP_KEY_BODY_BYTES, MAX_PUBLIC_SHARE_CAPSULE_RESPONSE_BYTES,
    SHARE_MAX_STATUS_PROBES_PER_REQUEST, SHARE_MAX_TTL_SECS, SHARE_REVOKE_TOKEN_HEADER,
};
use super::xml::{
    format_put_bucket_versioning_xml, parse_bucket_versioning_status_xml,
    parse_list_buckets_xml_with_owner, parse_list_multipart_uploads_page_xml,
    parse_list_objects_page_xml, parse_s3_error_xml,
};
use super::{
    canonicalize_official_www_url, select_shared_client_with_strict_pq_for_endpoint, ReqwestClient,
    S3HttpClient,
};
use crate::api::client::config::{
    AccountNoticeItem, BucketVersioningMode, MaintenanceWindowStatus,
};
use crate::errors::{S3nomiError, S3nomiErrorCode};
use crate::s3_utils::{
    bucket_list_path, bucket_manifest_path, ensure_endpoint_secure_transport, is_committed_datamap,
    is_empty_or_slash_only_key, is_reserved_vault_sentinel_key, normalize_bucket_name,
    normalize_etag, normalize_manifest_datamap, normalize_object_key, object_path,
    sanitize_wire_error_text, sha256_hex, uri_encode, validate_bucket_name, validate_object_key,
    validate_tenant_name,
};
use crate::session_core::MAX_ACTIVE_BUCKET_OBJECTS;
use crate::share_links::{
    decode_base64url_nopad_bounded, derive_share_id_from_token, encode_base64url_nopad,
    validate_sealed_share_capsule_envelope, SHARE_CAPSULE_MAX_WIRE_BYTES,
};
use http::header::HeaderValue;
use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

const MAX_S3_ERROR_BODY_BYTES: usize = 64 * 1024;

#[cfg(test)]
pub(super) fn deserialize_optional_non_negative_u64_for_test<'de, D>(
    deserializer: D,
) -> Result<Option<u64>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    deserialize_optional_non_negative_u64(deserializer)
}

fn deserialize_optional_non_negative_u64<'de, D>(deserializer: D) -> Result<Option<u64>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    struct OptionalNonNegativeU64Visitor;

    impl<'de> serde::de::Visitor<'de> for OptionalNonNegativeU64Visitor {
        type Value = Option<u64>;

        fn expecting(&self, formatter: &mut std::fmt::Formatter) -> std::fmt::Result {
            formatter.write_str("null or a non-negative 64-bit integer")
        }

        fn visit_none<E>(self) -> Result<Self::Value, E>
        where
            E: serde::de::Error,
        {
            Ok(None)
        }

        fn visit_unit<E>(self) -> Result<Self::Value, E>
        where
            E: serde::de::Error,
        {
            Ok(None)
        }

        fn visit_some<D2>(self, deserializer: D2) -> Result<Self::Value, D2::Error>
        where
            D2: serde::Deserializer<'de>,
        {
            deserializer.deserialize_any(self)
        }

        fn visit_u64<E>(self, value: u64) -> Result<Self::Value, E>
        where
            E: serde::de::Error,
        {
            Ok(Some(value))
        }

        fn visit_i64<E>(self, value: i64) -> Result<Self::Value, E>
        where
            E: serde::de::Error,
        {
            if value < 0 {
                Err(E::custom(format!("negative integer {value} is forbidden")))
            } else {
                Ok(Some(value as u64))
            }
        }

        fn visit_str<E>(self, value: &str) -> Result<Self::Value, E>
        where
            E: serde::de::Error,
        {
            let trimmed = value.trim();
            if trimmed.is_empty() || !trimmed.bytes().all(|b| b.is_ascii_digit()) {
                return Err(E::custom(format!("invalid non-negative integer '{value}'")));
            }
            trimmed
                .parse::<u64>()
                .map(Some)
                .map_err(|_| E::custom(format!("integer out of u64 range: '{value}'")))
        }
    }

    deserializer.deserialize_any(OptionalNonNegativeU64Visitor)
}

impl S3HttpClient {
    pub fn delete_object(&self, bucket: &str, key: &str) -> Result<(), S3nomiError> {
        validate_non_empty_bucket(bucket)?;
        let clean_key = normalize_object_key(key);
        let path = object_path(bucket, clean_key);
        let url = format!("{}{}", self.endpoint, path);

        let client = self.http_client()?;

        self.execute_with_retry(
            "S3 DELETE",
            5,
            |_| {
                let headers = self.sign_request("DELETE", &path, "", &[], &[], None);
                client
                    .delete(&url)
                    .headers(headers)
                    .timeout(self.control_plane_timeout)
                    .send()
            },
            |attempt, max_attempts, resp| {
                let status = resp.status();
                if status.is_success() || status.as_u16() == 404 || status.as_u16() == 204 {
                    let _ = resp.bytes();
                    return RetryDecision::Done(());
                }

                let resp_headers = resp.headers().clone();
                let err_text = read_bounded_error_text(resp, MAX_S3_ERROR_BODY_BYTES);
                if Self::is_slow_down_response(status.as_u16(), &err_text) && attempt < max_attempts
                {
                    return RetryDecision::Retry;
                }

                RetryDecision::Fail(Self::classify_s3_http_error_with_headers(
                    "S3 DELETE",
                    status,
                    &resp_headers,
                    &err_text,
                ))
            },
        )
    }

    pub fn list_objects(
        &self,
        bucket: &str,
        prefix: &str,
    ) -> Result<Vec<S3ObjectRecord>, S3nomiError> {
        let mut all_records = Vec::new();
        self.list_objects_paged(bucket, prefix, |page| {
            all_records.extend(page);
            Ok(())
        })?;
        Ok(all_records)
    }

    pub fn list_objects_page(
        &self,
        bucket: &str,
        continuation_token: Option<&str>,
        max_keys: u32,
    ) -> Result<S3ObjectPage, S3nomiError> {
        Ok(self
            .fetch_list_objects_page(bucket, "", continuation_token, max_keys)?
            .unwrap_or_default())
    }

    fn fetch_list_objects_page(
        &self,
        bucket: &str,
        prefix: &str,
        continuation_token: Option<&str>,
        max_keys: u32,
    ) -> Result<Option<S3ObjectPage>, S3nomiError> {
        let clean_bucket = validate_non_empty_bucket(bucket)?;
        let has_continuation = continuation_token.filter(|t| !t.is_empty()).is_some();
        let path = bucket_list_path(clean_bucket);
        let mut parts: Vec<String> = Vec::new();
        if let Some(token) = continuation_token.filter(|t| !t.is_empty()) {
            parts.push(format!("continuation-token={}", uri_encode(token, false)));
        }
        parts.push("list-type=2".to_string());
        if max_keys > 0 {
            parts.push(format!("max-keys={}", max_keys));
        }
        if !prefix.is_empty() {
            parts.push(format!("prefix={}", uri_encode(prefix, false)));
        }
        // SigV4 requires canonical query params sorted by name.
        parts.sort();
        let query = parts.join("&");
        let url = format!("{}{}?{}", self.endpoint, path, query);
        let client = self.http_client()?;

        let xml_opt = self.execute_with_retry(
            "S3 ListObjectsV2",
            4,
            |_| {
                let headers = self.sign_request("GET", &path, &query, &[], &[], None);
                client
                    .get(&url)
                    .headers(headers)
                    .timeout(self.control_plane_timeout)
                    .send()
            },
            |attempt, max_attempts, resp| {
                let status = resp.status();
                if !status.is_success() {
                    let resp_headers = resp.headers().clone();
                    let err_text = read_bounded_error_text(resp, MAX_S3_ERROR_BODY_BYTES);
                    let parsed_xml = parse_s3_error_xml(&err_text);
                    let is_lazy_missing_bucket = match parsed_xml.as_ref() {
                        Some(xml_err) => {
                            xml_err.code == "NoSuchBucket"
                                || (status.as_u16() == 400
                                    && xml_err.code == "InvalidBucketName"
                                    && validate_bucket_name(clean_bucket).is_ok())
                        }
                        None => status.as_u16() == 404 && err_text.contains("not found for tenant"),
                    };
                    if !has_continuation && is_lazy_missing_bucket {
                        // s3nomi provisions buckets lazily on first PutObject; an unmaterialized
                        // bucket returns 404 NoSuchBucket on ListObjectsV2 and has no objects.
                        return RetryDecision::Done(None);
                    }
                    if Self::is_slow_down_response(status.as_u16(), &err_text)
                        && attempt < max_attempts
                    {
                        return RetryDecision::Retry;
                    }
                    return RetryDecision::Fail(Self::classify_s3_http_error_with_headers(
                        "S3 ListObjectsV2",
                        status,
                        &resp_headers,
                        &err_text,
                    ));
                }

                match read_bounded_utf8_lossy_checked(
                    resp,
                    attempt,
                    max_attempts,
                    "S3 ListObjectsV2",
                    "Failed to parse response",
                ) {
                    RetryDecision::Done(t) => RetryDecision::Done(Some(t)),
                    RetryDecision::Retry => RetryDecision::Retry,
                    RetryDecision::Fail(err) => RetryDecision::Fail(err),
                }
            },
        )?;

        let Some(xml) = xml_opt else {
            return Ok(None);
        };
        let page = parse_list_objects_page_xml(&xml, bucket)?;
        Ok(Some(page))
    }

    /// Lists objects one ListObjectsV2 page at a time, handing each parsed page to
    /// `on_page` so callers never need to buffer the whole catalog. Returning `Err`
    /// from `on_page` aborts the listing.
    pub fn list_objects_paged<F>(
        &self,
        bucket: &str,
        prefix: &str,
        mut on_page: F,
    ) -> Result<(), S3nomiError>
    where
        F: FnMut(Vec<S3ObjectRecord>) -> Result<(), S3nomiError>,
    {
        self.list_objects_paged_capped(bucket, prefix, None, &mut on_page)?;
        Ok(())
    }

    /// Same as `list_objects_paged`, but halts page ingestion cleanly once `max_records`
    /// total records have been handed to `on_page` (`32.5`), returning `Ok(true)` when the
    /// cap was reached (structured diagnostic for the caller) instead of streaming an
    /// unbounded listing into a `256 MiB` WASM heap. The final page is truncated so the
    /// caller never observes more than `max_records` records.
    pub fn list_objects_paged_capped<F>(
        &self,
        bucket: &str,
        prefix: &str,
        max_records: Option<usize>,
        mut on_page: F,
    ) -> Result<bool, S3nomiError>
    where
        F: FnMut(Vec<S3ObjectRecord>) -> Result<(), S3nomiError>,
    {
        let mut continuation: Option<String> = None;
        let mut seen_tokens: HashSet<String> = HashSet::new();
        // Hard cap on pages to guard against a misbehaving server looping forever.
        const MAX_PAGES: usize = 100_000;
        let mut total_records: usize = 0;

        for _ in 0..MAX_PAGES {
            if self.is_cancelled() {
                return Err(S3nomiError::cancelled());
            }
            let Some(page) =
                self.fetch_list_objects_page(bucket, prefix, continuation.as_deref(), 0)?
            else {
                return Ok(false);
            };
            let mut records = page.objects;
            let visible_in_page = records
                .iter()
                .filter(|rec| !is_reserved_vault_sentinel_key(&rec.key))
                .count();
            let capped = match max_records {
                Some(limit) if total_records + visible_in_page > limit => {
                    let keep_visible = limit.saturating_sub(total_records);
                    let mut seen_visible = 0usize;
                    let mut cut_idx = records.len();
                    for (idx, rec) in records.iter().enumerate() {
                        if !is_reserved_vault_sentinel_key(&rec.key) {
                            if seen_visible == keep_visible {
                                cut_idx = idx;
                                break;
                            }
                            seen_visible += 1;
                        }
                    }
                    records.truncate(cut_idx);
                    true
                }
                _ => false,
            };
            let kept_visible = records
                .iter()
                .filter(|rec| !is_reserved_vault_sentinel_key(&rec.key))
                .count();
            total_records = total_records.saturating_add(kept_visible);
            on_page(records)?;
            if capped {
                return Ok(true);
            }

            match page.next_continuation_token {
                Some(next) => {
                    if !seen_tokens.insert(next.clone()) {
                        return Err(S3nomiError::internal(format!(
                            "S3 ListObjectsV2 returned duplicate continuation token '{}'",
                            next
                        )));
                    }
                    continuation = Some(next);
                }
                None => return Ok(false),
            }
        }
        Err(S3nomiError::internal(
            "S3 ListObjectsV2 exceeded maximum page count",
        ))
    }

    /// Fetches a single page of active multipart uploads (`GET /{bucket}?uploads=`).
    /// Gracefully returns `Ok(None)` when the bucket does not exist (`404 NoSuchBucket`/`NotFound`)
    /// or when the gateway does not implement `ListMultipartUploads` (`501 NotImplemented`).
    pub fn list_multipart_uploads_page(
        &self,
        bucket: &str,
        key_marker: Option<&str>,
        upload_id_marker: Option<&str>,
        max_uploads: u32,
    ) -> Result<Option<MultipartUploadPage>, S3nomiError> {
        let clean_bucket = validate_non_empty_bucket(bucket)?;
        if clean_bucket.is_empty() {
            return Ok(None);
        }
        let clean_key_marker = key_marker.filter(|s| !s.is_empty());
        let clean_uid_marker = upload_id_marker.filter(|s| !s.is_empty());
        let has_markers = clean_key_marker.is_some() || clean_uid_marker.is_some();
        let path = bucket_list_path(clean_bucket);
        let mut parts: Vec<(&str, String)> = vec![("uploads", String::new())];
        if let Some(km) = clean_key_marker {
            parts.push(("key-marker", uri_encode(km, false)));
        }
        if let Some(um) = clean_uid_marker {
            parts.push(("upload-id-marker", uri_encode(um, false)));
        }
        if max_uploads > 0 {
            parts.push(("max-uploads", max_uploads.to_string()));
        }
        parts.sort_by(|a, b| a.0.cmp(b.0));
        let query = parts
            .into_iter()
            .map(|(k, v)| format!("{k}={v}"))
            .collect::<Vec<_>>()
            .join("&");
        let url = format!("{}{}?{}", self.endpoint, path, query);
        let client = self.http_client()?;

        let xml_opt = self.execute_with_retry(
            "S3 ListMultipartUploads",
            4,
            |_| {
                let headers = self.sign_request("GET", &path, &query, &[], &[], None);
                client
                    .get(&url)
                    .headers(headers)
                    .timeout(self.control_plane_timeout)
                    .send()
            },
            |attempt, max_attempts, resp| {
                let status = resp.status();
                if !status.is_success() {
                    let code = status.as_u16();
                    let resp_headers = resp.headers().clone();
                    let err_text = read_bounded_error_text(resp, MAX_S3_ERROR_BODY_BYTES);
                    let parsed_xml = parse_s3_error_xml(&err_text);
                    if code == 501
                        || parsed_xml
                            .as_ref()
                            .is_some_and(|x| x.code == "NotImplemented")
                    {
                        return RetryDecision::Done(None);
                    }
                    let is_missing_bucket = code == 404
                        && !has_markers
                        && match parsed_xml.as_ref() {
                            Some(xml_err) => {
                                matches!(xml_err.code.as_str(), "NoSuchBucket" | "NotFound")
                            }
                            None => true,
                        };
                    let is_lazy_400 = code == 400
                        && !has_markers
                        && parsed_xml
                            .as_ref()
                            .is_some_and(|x| x.code == "InvalidBucketName")
                        && validate_bucket_name(clean_bucket).is_ok();
                    if is_missing_bucket || is_lazy_400 {
                        return RetryDecision::Done(None);
                    }
                    if Self::is_slow_down_response(code, &err_text) && attempt < max_attempts {
                        return RetryDecision::Retry;
                    }
                    return RetryDecision::Fail(Self::classify_s3_http_error_with_headers(
                        "S3 ListMultipartUploads",
                        status,
                        &resp_headers,
                        &err_text,
                    ));
                }

                match read_bounded_utf8_lossy_checked(
                    resp,
                    attempt,
                    max_attempts,
                    "S3 ListMultipartUploads",
                    "Failed to parse response",
                ) {
                    RetryDecision::Done(t) => RetryDecision::Done(Some(t)),
                    RetryDecision::Retry => RetryDecision::Retry,
                    RetryDecision::Fail(err) => RetryDecision::Fail(err),
                }
            },
        )?;

        let Some(xml) = xml_opt else {
            return Ok(None);
        };
        let page = parse_list_multipart_uploads_page_xml(&xml)?;
        Ok(Some(page))
    }

    /// Lists all active multipart uploads in `bucket` across paginated `GET /{bucket}?uploads=` responses.
    pub fn list_multipart_uploads(
        &self,
        bucket: &str,
    ) -> Result<Vec<MultipartUploadRecord>, S3nomiError> {
        let clean_bucket = validate_non_empty_bucket(bucket)?;
        if clean_bucket.is_empty() {
            return Ok(Vec::new());
        }

        let mut uploads = Vec::new();
        let mut key_marker: Option<String> = None;
        let mut upload_id_marker: Option<String> = None;
        let mut seen_cursors: HashSet<(String, String)> = HashSet::new();
        const MAX_PAGES: usize = 100_000;

        for _ in 0..MAX_PAGES {
            if self.is_cancelled() {
                return Err(S3nomiError::cancelled());
            }
            let Some(page) = self.list_multipart_uploads_page(
                clean_bucket,
                key_marker.as_deref(),
                upload_id_marker.as_deref(),
                0,
            )?
            else {
                return Ok(uploads);
            };
            uploads.extend(page.uploads);
            if !page.is_truncated {
                return Ok(uploads);
            }
            let next_key = page.next_key_marker.unwrap_or_default();
            let next_uid = page.next_upload_id_marker.unwrap_or_default();
            if next_key.is_empty() && next_uid.is_empty() {
                return Err(S3nomiError::internal(
                    "Invalid ListMultipartUploads response: truncated page without pagination markers",
                ));
            }
            if !seen_cursors.insert((next_key.clone(), next_uid.clone())) {
                return Err(S3nomiError::internal(format!(
                    "S3 ListMultipartUploads returned duplicate pagination cursor ('{}', '{}')",
                    next_key, next_uid
                )));
            }
            key_marker = if next_key.is_empty() {
                None
            } else {
                Some(next_key)
            };
            upload_id_marker = if next_uid.is_empty() {
                None
            } else {
                Some(next_uid)
            };
        }
        Err(S3nomiError::internal(
            "S3 ListMultipartUploads exceeded maximum page count",
        ))
    }

    pub fn fetch_metrics(&self, metrics_token: Option<&str>) -> Result<(u16, String), S3nomiError> {
        self.ensure_secure_transport()?;
        let client = self.http_client()?;
        let url = format!("{}/metrics", self.endpoint);
        let mut req = client
            .get(&url)
            .timeout(self.control_plane_timeout.min(DEFAULT_METRICS_TIMEOUT));
        if let Some(token) = metrics_token.map(str::trim).filter(|t| !t.is_empty()) {
            if let Ok(val) = HeaderValue::from_str(&format!("Bearer {}", token)) {
                req = req.header(http::header::AUTHORIZATION, val);
            }
        }
        let resp = req.send().map_err(|e| {
            if let Some(sec_err) =
                extract_transport_security_error_for_endpoint(&e, self.is_strict_pq_transport())
            {
                return sec_err;
            }
            S3nomiError::internal(format!("Metrics request failed: {e}"))
        })?;
        let status = resp.status().as_u16();
        let had_maintenance_hdr = if !(300..400).contains(&status) {
            super::maintenance::record_maintenance_header_for_endpoint(
                &self.endpoint,
                resp.headers(),
            )
        } else {
            false
        };
        let gateway_error_without_maintenance_hdr =
            (status == 502 || status == 503) && !had_maintenance_hdr;
        let body = match read_bounded_utf8_lossy_checked(
            resp,
            1,
            1,
            "S3 /metrics",
            "Failed to read metrics response",
        ) {
            RetryDecision::Done(text) => text,
            RetryDecision::Retry => {
                if gateway_error_without_maintenance_hdr {
                    self.maybe_probe_maintenance_on_gateway_error();
                }
                return Err(S3nomiError::stream_interrupted(
                    "Incomplete /metrics response body",
                ));
            }
            RetryDecision::Fail(err) => {
                if gateway_error_without_maintenance_hdr {
                    self.maybe_probe_maintenance_on_gateway_error();
                }
                return Err(err);
            }
        };
        if gateway_error_without_maintenance_hdr {
            self.maybe_probe_maintenance_on_gateway_error();
        }
        Ok((status, body))
    }

    pub fn list_buckets(&self) -> Result<Vec<String>, S3nomiError> {
        Ok(self.list_buckets_with_quota()?.0)
    }

    pub fn list_buckets_with_quota(
        &self,
    ) -> Result<(Vec<String>, TenantQuotaHeaders), S3nomiError> {
        let path = "/";
        let url = format!("{}{}", self.endpoint, path);
        let client = self.http_client()?;

        let (xml, quota_headers) = self.execute_with_retry(
            "S3 ListBuckets",
            4,
            |_| {
                let headers = self.sign_request("GET", path, "", &[], &[], None);
                client
                    .get(&url)
                    .headers(headers)
                    .timeout(self.control_plane_timeout)
                    .send()
            },
            |attempt, max_attempts, resp| {
                let status = resp.status();
                if status.is_success() {
                    let quota_hdrs = parse_tenant_quota_headers(resp.headers());
                    return match read_bounded_utf8_lossy_checked(
                        resp,
                        attempt,
                        max_attempts,
                        "S3 ListBuckets",
                        "Failed to parse response",
                    ) {
                        RetryDecision::Done(body) => RetryDecision::Done((body, quota_hdrs)),
                        RetryDecision::Retry => RetryDecision::Retry,
                        RetryDecision::Fail(err) => RetryDecision::Fail(err),
                    };
                }
                let resp_headers = resp.headers().clone();
                let err_text = read_bounded_error_text(resp, MAX_S3_ERROR_BODY_BYTES);
                if Self::is_slow_down_response(status.as_u16(), &err_text) && attempt < max_attempts
                {
                    return RetryDecision::Retry;
                }
                RetryDecision::Fail(Self::classify_s3_http_error_with_headers(
                    "S3 ListBuckets",
                    status,
                    &resp_headers,
                    &err_text,
                ))
            },
        )?;

        let (buckets, owner_id) = parse_list_buckets_xml_with_owner(&xml)?;
        let mut resolved_quota = quota_headers;
        if resolved_quota.tenant_id.is_none() {
            if let Some(oid) = owner_id.filter(|id| validate_tenant_name(id).is_ok()) {
                resolved_quota.tenant_id = Some(oid);
            }
        }
        Ok((buckets, resolved_quota))
    }

    /// Default per-page limit sent on every `?format=ndjson` manifest request so responses stay
    /// bounded to a single cursor-paginated page under `s3nomi` Option A semantics.
    pub(crate) const DEFAULT_MANIFEST_PAGE_LIMIT: usize = 1_000;

    fn effective_ndjson_page_limit(
        options: &ManifestQueryOptions,
        clamp_to_max_items: bool,
    ) -> usize {
        let base = options
            .page_limit
            .filter(|&l| l > 0)
            .unwrap_or(Self::DEFAULT_MANIFEST_PAGE_LIMIT)
            .clamp(1, Self::DEFAULT_MANIFEST_PAGE_LIMIT);
        if clamp_to_max_items {
            match options.max_items.filter(|&m| m > 0) {
                Some(max_items) => base.min(max_items),
                None => base,
            }
        } else {
            base
        }
    }

    /// Builds the canonical sorted query string for `GET /_s3nomi/manifest/{bucket}` (`34.1`).
    ///
    /// Sorts parameter keys lexicographically (`cursor`, `format`, `limit`, `prefix`, `versions`)
    /// and RFC 3986 percent-encodes values via [`uri_encode`] so AWS SigV4 canonical query signing
    /// matches `s3nomi`'s `authenticate_manifest_request_with_context` across all options.
    pub(crate) fn build_manifest_query(
        options: &ManifestQueryOptions,
        cursor: Option<&str>,
        format_ndjson: bool,
    ) -> String {
        let mut parts: Vec<(&str, String)> = Vec::with_capacity(5);
        if let Some(cur) = cursor.filter(|c| !c.is_empty()) {
            parts.push(("cursor", uri_encode(cur, false)));
        }
        if format_ndjson {
            parts.push(("format", "ndjson".to_string()));
        }
        if let Some(limit) = options.page_limit.filter(|&l| l > 0) {
            let clamped = limit.min(10_000);
            parts.push(("limit", clamped.to_string()));
        }
        if let Some(prefix) = options.prefix.as_deref().filter(|p| !p.is_empty()) {
            parts.push(("prefix", uri_encode(prefix, false)));
        }
        if options.versions {
            parts.push(("versions", "true".to_string()));
        }
        parts.sort_by(|a, b| a.0.cmp(b.0));
        parts
            .into_iter()
            .map(|(k, v)| format!("{k}={v}"))
            .collect::<Vec<_>>()
            .join("&")
    }

    /// Multi-page cursor-following streaming manifest folder (`31.1`, `34.1`).
    ///
    /// Each page runs inside its own retry-isolated `page_state` (`init_page()`), discarding
    /// non-matching records and nested `datamap_json` trees immediately during JSON token scanning
    /// without retaining rejected entries. Completed pages merge into `total_state` via
    /// `merge_page`, following `x-s3nomi-has-more: true` + `x-s3nomi-next-cursor` up to
    /// `MAX_MANIFEST_PAGES` with duplicate/empty cursor cycle guards.
    pub fn fold_bucket_manifest_pages<Total, Page, InitTotal, InitPage, FoldPage, MergePage>(
        &self,
        bucket: &str,
        options: &ManifestQueryOptions,
        mut init_total: InitTotal,
        mut init_page: InitPage,
        mut fold_page: FoldPage,
        mut merge_page: MergePage,
    ) -> Result<Total, S3nomiError>
    where
        InitTotal: FnMut() -> Total,
        InitPage: FnMut() -> Page,
        FoldPage: FnMut(&Total, &mut Page, ManifestEntry) -> Result<bool, S3nomiError>,
        MergePage: FnMut(&mut Total, Page),
    {
        struct FilteredManifestVisitor<'a, T, P, F> {
            total: &'a T,
            state: &'a mut P,
            fold_entry: &'a mut F,
            remaining_cap: &'a mut Option<usize>,
            reached_cap: &'a mut bool,
            fold_err: &'a mut Option<S3nomiError>,
        }

        impl<'de, T, P, F> serde::de::Visitor<'de> for FilteredManifestVisitor<'_, T, P, F>
        where
            F: FnMut(&T, &mut P, ManifestEntry) -> Result<bool, S3nomiError>,
        {
            type Value = ();

            fn expecting(&self, formatter: &mut std::fmt::Formatter) -> std::fmt::Result {
                formatter.write_str("a JSON array of bucket manifest entries")
            }

            fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
            where
                A: serde::de::SeqAccess<'de>,
            {
                while let Some(mut entry) = seq.next_element::<ManifestEntry>()? {
                    if *self.reached_cap {
                        zeroize_manifest_entry(&mut entry);
                        continue;
                    }
                    if let Some(0) = *self.remaining_cap {
                        *self.reached_cap = true;
                        zeroize_manifest_entry(&mut entry);
                        continue;
                    }
                    if validate_object_key(&entry.key).is_ok() {
                        let clean_key = normalize_object_key(&entry.key);
                        if clean_key.len() != entry.key.len() {
                            entry.key = clean_key.to_string();
                        }
                        entry.etag = normalize_etag(&entry.etag);
                        match (self.fold_entry)(self.total, self.state, entry) {
                            Ok(true) => {
                                if let Some(rem) = self.remaining_cap.as_mut() {
                                    *rem = rem.saturating_sub(1);
                                    if *rem == 0 {
                                        *self.reached_cap = true;
                                    }
                                }
                            }
                            Ok(false) => {}
                            Err(err) => {
                                let msg = err.message.clone();
                                *self.fold_err = Some(err);
                                return Err(serde::de::Error::custom(msg));
                            }
                        }
                    } else {
                        zeroize_manifest_entry(&mut entry);
                    }
                }
                Ok(())
            }
        }

        const MAX_MANIFEST_PAGES: usize = 10_000;

        let clean_bucket = normalize_bucket_name(bucket);
        if clean_bucket.is_empty() {
            return Ok(init_total());
        }
        validate_bucket_name(clean_bucket)?;
        if options.max_items == Some(0) {
            return Ok(init_total());
        }

        let path = bucket_manifest_path(clean_bucket);
        let client = self.http_client()?;
        let mut total_state = init_total();
        let mut remaining_items = options.max_items;
        let mut cursor: Option<String> = None;
        let mut seen_cursors: HashSet<String> = HashSet::new();

        for page_idx in 0..MAX_MANIFEST_PAGES {
            if self.is_cancelled() {
                return Err(S3nomiError::cancelled());
            }
            if remaining_items == Some(0) {
                return Ok(total_state);
            }

            let query = Self::build_manifest_query(options, cursor.as_deref(), false);
            let url = if query.is_empty() {
                format!("{}{}", self.endpoint, path)
            } else {
                format!("{}{}?{}", self.endpoint, path, query)
            };
            let is_first_page = page_idx == 0;

            let page_outcome = self.execute_with_retry(
                "S3 GET manifest",
                4,
                |_| {
                    let headers = self.sign_request("GET", &path, &query, &[], &[], None);
                    client
                        .get(&url)
                        .headers(headers)
                        .timeout(self.control_plane_timeout)
                        .send()
                },
                |attempt, max_attempts, resp| {
                    let status = resp.status();
                    if status.is_success() {
                        let has_more = resp
                            .headers()
                            .get("x-s3nomi-has-more")
                            .and_then(|v| v.to_str().ok())
                            .is_some_and(|v| v.trim().eq_ignore_ascii_case("true"));
                        let next_cursor = resp
                            .headers()
                            .get("x-s3nomi-next-cursor")
                            .and_then(|v| v.to_str().ok())
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                            .map(str::to_string);

                        let mut attempt_page = init_page();
                        let fold_ref = &mut fold_page;
                        let total_ref = &total_state;
                        let mut visitor_rem = remaining_items;
                        let mut visitor_capped = false;
                        return match stream_bounded_reader_checked(
                            resp,
                            attempt,
                            max_attempts,
                            "S3 GET manifest",
                            "Failed to read manifest response",
                            &self.cancel_flag,
                            |reader| {
                                let mut fold_err: Option<S3nomiError> = None;
                                let mut de = serde_json::Deserializer::from_reader(reader);
                                let parse_res = serde::Deserializer::deserialize_seq(
                                    &mut de,
                                    FilteredManifestVisitor {
                                        total: total_ref,
                                        state: &mut attempt_page,
                                        fold_entry: fold_ref,
                                        remaining_cap: &mut visitor_rem,
                                        reached_cap: &mut visitor_capped,
                                        fold_err: &mut fold_err,
                                    },
                                );
                                if let Some(err) = fold_err {
                                    return Err(err);
                                }
                                parse_res.map_err(|e| {
                                    S3nomiError::internal(format!(
                                        "Failed to parse bucket manifest JSON: {e}"
                                    ))
                                })?;
                                de.end().map_err(|e| {
                                    S3nomiError::internal(format!(
                                        "Failed to parse bucket manifest JSON: {e}"
                                    ))
                                })?;
                                Ok(())
                            },
                        ) {
                            RetryDecision::Done(()) => RetryDecision::Done(Some((
                                attempt_page,
                                visitor_rem,
                                visitor_capped,
                                has_more,
                                next_cursor,
                            ))),
                            RetryDecision::Retry => RetryDecision::Retry,
                            RetryDecision::Fail(err) => RetryDecision::Fail(err),
                        };
                    }
                    let resp_headers = resp.headers().clone();
                    let err_text = read_bounded_error_text(resp, MAX_S3_ERROR_BODY_BYTES);
                    let is_lazy_missing_bucket = is_first_page
                        && status.as_u16() == 404
                        && (parse_s3_error_xml(&err_text)
                            .is_some_and(|x| x.code == "NoSuchBucket")
                            || err_text.contains("not found for tenant"));
                    if is_lazy_missing_bucket {
                        return RetryDecision::Done(None);
                    }
                    if Self::is_slow_down_response(status.as_u16(), &err_text)
                        && attempt < max_attempts
                    {
                        return RetryDecision::Retry;
                    }
                    RetryDecision::Fail(Self::classify_s3_http_error_with_headers(
                        "S3 GET manifest",
                        status,
                        &resp_headers,
                        &err_text,
                    ))
                },
            )?;

            let Some((page_state, next_rem, reached_cap, has_more, next_cursor)) = page_outcome
            else {
                return Ok(init_total());
            };

            merge_page(&mut total_state, page_state);
            remaining_items = next_rem;
            if reached_cap || !has_more {
                return Ok(total_state);
            }

            let Some(next_c) = next_cursor else {
                return Err(S3nomiError::internal(
                    "S3 GET manifest: x-s3nomi-has-more=true missing x-s3nomi-next-cursor header",
                ));
            };
            if !seen_cursors.insert(next_c.clone()) {
                return Err(S3nomiError::internal(format!(
                    "S3 GET manifest returned duplicate pagination cursor '{next_c}'"
                )));
            }
            cursor = Some(next_c);
        }

        Err(S3nomiError::internal(
            "S3 GET manifest exceeded maximum page count",
        ))
    }

    /// Stream-deserializes the SigV4-authenticated bucket manifest with explicit query/pagination
    /// options (`34.1`). Single-page responses fold directly into `init_attempt()` with zero
    /// intermediate vector allocation; multi-page cursor continuations stage each subsequent page
    /// so transient per-page retries never corrupt or duplicate previously committed pages.
    pub fn fold_bucket_manifest_with_options<S, Init, Fold>(
        &self,
        bucket: &str,
        options: &ManifestQueryOptions,
        mut init_attempt: Init,
        mut fold_entry: Fold,
    ) -> Result<S, S3nomiError>
    where
        Init: FnMut() -> S,
        Fold: FnMut(&mut S, ManifestEntry),
    {
        enum PageAcc<S> {
            Direct(S),
            Staged(ZeroizingManifestPage),
        }

        let init_cell = std::cell::RefCell::new(&mut init_attempt);
        let fold_cell = std::cell::RefCell::new(&mut fold_entry);
        let on_first_page = std::cell::Cell::new(true);
        self.fold_bucket_manifest_pages(
            bucket,
            options,
            || (*init_cell.borrow_mut())(),
            || {
                if on_first_page.get() {
                    PageAcc::Direct((*init_cell.borrow_mut())())
                } else {
                    PageAcc::Staged(ZeroizingManifestPage::new())
                }
            },
            |_total, acc, entry| {
                match acc {
                    PageAcc::Direct(state) => (*fold_cell.borrow_mut())(state, entry),
                    PageAcc::Staged(zpage) => zpage.try_push(entry)?,
                }
                Ok(true)
            },
            |total, page| match page {
                PageAcc::Direct(first_state) => {
                    *total = first_state;
                    on_first_page.set(false);
                }
                PageAcc::Staged(mut entries) => {
                    let mut f = fold_cell.borrow_mut();
                    entries.drain_into(|entry| (*f)(total, entry));
                }
            },
        )
    }

    /// Stream-deserializes the SigV4-authenticated bucket manifest
    /// (`GET /_s3nomi/manifest/{bucket}?versions=true`, following any `x-s3nomi-has-more` /
    /// `x-s3nomi-next-cursor` pages) element-by-element without buffering the full response
    /// `String` or allocating a `Vec<ManifestEntry>` for non-matching entries (`31.1`, `34.1`).
    ///
    /// Queries `versions=true` so `s3nomi` sets `is_latest: Some(is_first_committed && !shadowed_by_spool)`.
    /// Treats `404 NoSuchBucket` / unmaterialized lazy buckets as `Ok(init_attempt())`.
    pub fn fold_bucket_manifest<S, Init, Fold>(
        &self,
        bucket: &str,
        init_attempt: Init,
        fold_entry: Fold,
    ) -> Result<S, S3nomiError>
    where
        Init: FnMut() -> S,
        Fold: FnMut(&mut S, ManifestEntry),
    {
        self.fold_bucket_manifest_with_options(
            bucket,
            &ManifestQueryOptions::default(),
            init_attempt,
            fold_entry,
        )
    }

    /// Streams the bucket manifest in strict NDJSON mode (`GET /_s3nomi/manifest/{bucket}?format=ndjson&...`)
    /// over a bounded `64 KiB` `BufReader`, skipping `datamap_json` via `serde::de::IgnoredAny`
    /// and failing closed on JSON-array responses or structured mid-stream gateway error records
    /// (`{"type":"s3nomi:stream-error"|"s3nomi:item-error",...}`) (`34.1`, `45.3`).
    pub fn fold_bucket_manifest_ndjson<S, Init, Fold>(
        &self,
        bucket: &str,
        options: &ManifestQueryOptions,
        mut init_attempt: Init,
        mut fold_entry: Fold,
    ) -> Result<S, S3nomiError>
    where
        Init: FnMut() -> S,
        Fold: FnMut(&mut S, ManifestEntry),
    {
        #[derive(Debug, Default, serde::Deserialize)]
        struct NdjsonManifestWireRecord {
            #[serde(rename = "type", default)]
            record_type: Option<String>,
            #[serde(default)]
            status: Option<u16>,
            #[serde(default)]
            message: Option<String>,
            key: Option<String>,
            #[serde(deserialize_with = "deserialize_optional_non_negative_u64", default)]
            size: Option<u64>,
            etag: Option<String>,
            datamap: Option<String>,
            #[serde(default, deserialize_with = "deserialize_non_negative_u64")]
            batch_offset: u64,
            #[serde(default, deserialize_with = "deserialize_non_negative_u64")]
            file_length: u64,
            #[serde(default)]
            created_at: String,
            #[serde(default)]
            version_id: Option<String>,
            #[serde(default)]
            is_latest: Option<bool>,
            #[serde(default)]
            standalone: bool,
            #[serde(default)]
            s3n_bind: Option<String>,
        }

        enum PageAcc<S> {
            Direct(S),
            Staged(ZeroizingManifestPage),
        }

        const MAX_MANIFEST_PAGES: usize = 10_000;

        let clean_bucket = normalize_bucket_name(bucket);
        if clean_bucket.is_empty() || options.max_items == Some(0) {
            return Ok(init_attempt());
        }
        validate_bucket_name(clean_bucket)?;
        let path = bucket_manifest_path(clean_bucket);
        let client = self.http_client()?;

        let mut total_state = init_attempt();
        let mut remaining_items = options.max_items;
        let mut cursor: Option<String> = None;
        let mut seen_cursors: HashSet<String> = HashSet::new();
        let mut on_first_page = true;

        for page_idx in 0..MAX_MANIFEST_PAGES {
            if self.is_cancelled() {
                return Err(S3nomiError::cancelled());
            }
            if remaining_items == Some(0) {
                return Ok(total_state);
            }

            let mut page_options = options.clone();
            page_options.page_limit = Some(Self::effective_ndjson_page_limit(options, true));
            let query = Self::build_manifest_query(&page_options, cursor.as_deref(), true);
            let url = format!("{}{}?{}", self.endpoint, path, query);
            let is_first_page = page_idx == 0;

            let page_outcome = self.execute_with_retry(
                "S3 GET manifest (NDJSON)",
                4,
                |_| {
                    let headers = self.sign_request("GET", &path, &query, &[], &[], None);
                    client
                        .get(&url)
                        .headers(headers)
                        .header(
                            http::header::ACCEPT,
                            HeaderValue::from_static("application/x-ndjson"),
                        )
                        .timeout(self.control_plane_timeout)
                        .send()
                },
                |attempt, max_attempts, resp| {
                    let status = resp.status();
                    if status.is_success() {
                        let has_more = resp
                            .headers()
                            .get("x-s3nomi-has-more")
                            .and_then(|v| v.to_str().ok())
                            .is_some_and(|v| v.trim().eq_ignore_ascii_case("true"));
                        let next_cursor = resp
                            .headers()
                            .get("x-s3nomi-next-cursor")
                            .and_then(|v| v.to_str().ok())
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                            .map(str::to_string);

                        let mut attempt_page = if on_first_page {
                            PageAcc::Direct(init_attempt())
                        } else {
                            PageAcc::Staged(ZeroizingManifestPage::new())
                        };
                        let fold_ref = &mut fold_entry;
                        let page_cap = remaining_items;
                        let mut accepted = 0usize;

                        return match stream_bounded_reader_checked(
                            resp,
                            attempt,
                            max_attempts,
                            "S3 GET manifest (NDJSON)",
                            "Failed to read manifest NDJSON stream",
                            &self.cancel_flag,
                            |buf_reader| {
                                use std::io::BufRead;
                                // Skip leading ASCII whitespace to detect JSON-array fallback vs NDJSON.
                                let first_non_ws = loop {
                                    let buf = buf_reader.fill_buf().map_err(|e| {
                                        S3nomiError::stream_interrupted(format!(
                                            "Failed to read manifest NDJSON stream: {e}"
                                        ))
                                    })?;
                                    if buf.is_empty() {
                                        break None;
                                    }
                                    let ws_len = buf
                                        .iter()
                                        .take_while(|b| b.is_ascii_whitespace())
                                        .count();
                                    if ws_len < buf.len() {
                                        break Some(buf[ws_len]);
                                    }
                                    buf_reader.consume(ws_len);
                                };

                                let Some(first_byte) = first_non_ws else {
                                    return Ok(());
                                };

                                let mut push_entry =
                                    |acc: &mut PageAcc<S>,
                                     entry: ManifestEntry|
                                     -> Result<(), S3nomiError> {
                                        match acc {
                                            PageAcc::Direct(state) => {
                                                fold_ref(state, entry);
                                                Ok(())
                                            }
                                            PageAcc::Staged(zpage) => zpage.try_push(entry),
                                        }
                                    };

                                if first_byte == b'[' {
                                    return Err(S3nomiError::internal(
                                        "Manifest endpoint returned JSON array instead of required NDJSON stream",
                                    ));
                                }

                                let stream = serde_json::Deserializer::from_reader(buf_reader)
                                    .into_iter::<NdjsonManifestWireRecord>();
                                for item_res in stream {
                                    let rec = item_res.map_err(|e| {
                                        S3nomiError::internal(format!(
                                            "Failed to parse bucket manifest NDJSON record: {e}"
                                        ))
                                    })?;
                                    if let Some(kind) = rec.record_type.as_deref() {
                                        let msg = rec
                                            .message
                                            .as_deref()
                                            .filter(|m| !m.trim().is_empty())
                                            .unwrap_or("Gateway aborted NDJSON manifest stream");
                                        let detail = format!(
                                            "S3 GET manifest NDJSON error ({kind}, status={}): {msg}",
                                            rec.status.unwrap_or(500)
                                        );
                                        return Err(match rec.status {
                                            Some(429) => S3nomiError::rate_limited(detail),
                                            Some(401 | 403) => S3nomiError::auth_failed(detail),
                                            _ => S3nomiError::stream_interrupted(detail),
                                        });
                                    }
                                    let rec_key = rec.key.ok_or_else(|| {
                                        S3nomiError::internal(
                                            "Bucket manifest NDJSON record missing required field 'key'",
                                        )
                                    })?;
                                    let rec_size = rec.size.ok_or_else(|| {
                                        S3nomiError::internal(
                                            "Bucket manifest NDJSON record missing required field 'size'",
                                        )
                                    })?;
                                    let rec_etag = rec.etag.ok_or_else(|| {
                                        S3nomiError::internal(
                                            "Bucket manifest NDJSON record missing required field 'etag'",
                                        )
                                    })?;
                                    let rec_datamap = rec.datamap.ok_or_else(|| {
                                        S3nomiError::internal(
                                            "Bucket manifest NDJSON record missing required field 'datamap'",
                                        )
                                    })?;
                                    if page_cap.is_some_and(|cap| accepted >= cap) {
                                        continue;
                                    }
                                    if validate_object_key(&rec_key).is_ok() {
                                        let clean_key = normalize_object_key(&rec_key);
                                        let key = if clean_key.len() != rec_key.len() {
                                            clean_key.to_string()
                                        } else {
                                            rec_key
                                        };
                                        let entry = ManifestEntry {
                                            key,
                                            size: rec_size,
                                            etag: normalize_etag(&rec_etag),
                                            datamap: rec_datamap,
                                            batch_offset: rec.batch_offset,
                                            file_length: rec.file_length,
                                            created_at: rec.created_at,
                                            version_id: rec.version_id,
                                            is_latest: rec.is_latest,
                                            standalone: rec.standalone,
                                            s3n_bind: rec.s3n_bind,
                                        };
                                        push_entry(&mut attempt_page, entry)?;
                                        accepted += 1;
                                    }
                                }
                                Ok(())
                            },
                        ) {
                            RetryDecision::Done(()) => {
                                let next_rem = page_cap.map(|cap| cap.saturating_sub(accepted));
                                let reached_cap = next_rem == Some(0);
                                RetryDecision::Done(Some((
                                    attempt_page,
                                    next_rem,
                                    reached_cap,
                                    has_more,
                                    next_cursor,
                                )))
                            }
                            RetryDecision::Retry => RetryDecision::Retry,
                            RetryDecision::Fail(err) => RetryDecision::Fail(err),
                        };
                    }
                    let resp_headers = resp.headers().clone();
                    let err_text = read_bounded_error_text(resp, MAX_S3_ERROR_BODY_BYTES);
                    let is_lazy_missing_bucket = is_first_page
                        && status.as_u16() == 404
                        && (parse_s3_error_xml(&err_text)
                            .is_some_and(|x| x.code == "NoSuchBucket")
                            || err_text.contains("not found for tenant"));
                    if is_lazy_missing_bucket {
                        return RetryDecision::Done(None);
                    }
                    if Self::is_slow_down_response(status.as_u16(), &err_text)
                        && attempt < max_attempts
                    {
                        return RetryDecision::Retry;
                    }
                    RetryDecision::Fail(Self::classify_s3_http_error_with_headers(
                        "S3 GET manifest (NDJSON)",
                        status,
                        &resp_headers,
                        &err_text,
                    ))
                },
            )?;

            let Some((page_acc, next_rem, reached_cap, has_more, next_cursor)) = page_outcome
            else {
                return Ok(init_attempt());
            };

            match page_acc {
                PageAcc::Direct(first_state) => {
                    total_state = first_state;
                    on_first_page = false;
                }
                PageAcc::Staged(mut entries) => {
                    entries.drain_into(|entry| fold_entry(&mut total_state, entry));
                }
            }

            remaining_items = next_rem;
            if reached_cap || !has_more {
                return Ok(total_state);
            }

            let Some(next_c) = next_cursor else {
                return Err(S3nomiError::internal(
                    "S3 GET manifest (NDJSON): x-s3nomi-has-more=true missing x-s3nomi-next-cursor header",
                ));
            };
            if !seen_cursors.insert(next_c.clone()) {
                return Err(S3nomiError::internal(format!(
                    "S3 GET manifest (NDJSON) returned duplicate pagination cursor '{next_c}'"
                )));
            }
            cursor = Some(next_c);
        }

        Err(S3nomiError::internal(
            "S3 GET manifest (NDJSON) exceeded maximum page count",
        ))
    }

    /// Streams a remote bucket's manifest page-by-page (`O(1 page)` bounded zeroized staging) for
    /// archive export (`34.1`).
    ///
    /// - Enforces `MAX_ACTIVE_BUCKET_OBJECTS` across pages (`options.max_items` clamped to
    ///   `MAX_ACTIVE_BUCKET_OBJECTS`).
    /// - Only committed (`is_committed_datamap`) non-canary entries decrement `remaining_items`,
    ///   while uncommitted entries are still yielded to `on_committed_page` so export summaries
    ///   accurately count `skipped_uncommitted_entries`.
    /// - When `format_ndjson == true`, an HTTP `400` or `501` response on Page 0 (before
    ///   `on_committed_page` has been called) returns
    ///   [`RemoteManifestStreamOutcome::UnsupportedNdjsonOnFirstPage`] so callers can seamlessly
    ///   retry in paginated JSON mode (`format_ndjson == false`) with zero partial bytes written.
    pub(crate) fn stream_bucket_manifest_pages_for_export<F>(
        &self,
        bucket: &str,
        options: &ManifestQueryOptions,
        format_ndjson: bool,
        mut on_committed_page: F,
    ) -> Result<RemoteManifestStreamOutcome, S3nomiError>
    where
        F: FnMut(&mut ZeroizingManifestPage) -> Result<(), S3nomiError>,
    {
        #[derive(Debug, Default, serde::Deserialize)]
        struct NdjsonExportWireRecord {
            #[serde(rename = "type", default)]
            record_type: Option<String>,
            #[serde(default)]
            status: Option<u16>,
            #[serde(default)]
            message: Option<String>,
            key: Option<String>,
            #[serde(deserialize_with = "deserialize_optional_non_negative_u64", default)]
            size: Option<u64>,
            etag: Option<String>,
            datamap: Option<String>,
            #[serde(default, deserialize_with = "deserialize_non_negative_u64")]
            batch_offset: u64,
            #[serde(default, deserialize_with = "deserialize_non_negative_u64")]
            file_length: u64,
            #[serde(default)]
            created_at: String,
            #[serde(default)]
            version_id: Option<String>,
            #[serde(default)]
            is_latest: Option<bool>,
            #[serde(default)]
            standalone: bool,
            #[serde(default)]
            s3n_bind: Option<String>,
        }

        enum PageStep {
            MissingBucket,
            UnsupportedNdjson(u16),
            Page {
                entries: ZeroizingManifestPage,
                next_rem: usize,
                reached_cap: bool,
                has_more: bool,
                next_cursor: Option<String>,
            },
        }

        const MAX_MANIFEST_PAGES: usize = 10_000;

        let clean_bucket = normalize_bucket_name(bucket);
        if clean_bucket.is_empty() || options.max_items == Some(0) {
            return Ok(RemoteManifestStreamOutcome::Completed);
        }
        validate_bucket_name(clean_bucket)?;

        let path = bucket_manifest_path(clean_bucket);
        let client = self.http_client()?;
        let mut remaining_committed = options
            .max_items
            .unwrap_or(MAX_ACTIVE_BUCKET_OBJECTS)
            .min(MAX_ACTIVE_BUCKET_OBJECTS);
        let mut cursor: Option<String> = None;
        let mut seen_cursors: HashSet<String> = HashSet::new();

        for page_idx in 0..MAX_MANIFEST_PAGES {
            if self.is_cancelled() {
                return Err(S3nomiError::cancelled());
            }
            if remaining_committed == 0 {
                return Ok(RemoteManifestStreamOutcome::Completed);
            }

            let query = if format_ndjson {
                let mut page_options = options.clone();
                page_options.page_limit = Some(Self::effective_ndjson_page_limit(options, false));
                Self::build_manifest_query(&page_options, cursor.as_deref(), true)
            } else {
                Self::build_manifest_query(options, cursor.as_deref(), false)
            };
            let url = if query.is_empty() {
                format!("{}{}", self.endpoint, path)
            } else {
                format!("{}{}?{}", self.endpoint, path, query)
            };
            let is_first_page = page_idx == 0;
            let op_label = if format_ndjson {
                "S3 GET manifest (NDJSON)"
            } else {
                "S3 GET manifest"
            };

            let step = match self.execute_with_retry(
                op_label,
                4,
                |_| {
                    let headers = self.sign_request("GET", &path, &query, &[], &[], None);
                    let mut req = client
                        .get(&url)
                        .headers(headers)
                        .timeout(self.control_plane_timeout);
                    if format_ndjson {
                        req = req.header(
                            http::header::ACCEPT,
                            HeaderValue::from_static("application/x-ndjson"),
                        );
                    }
                    req.send()
                },
                |attempt, max_attempts, resp| {
                    let status = resp.status();
                    if status.is_success() {
                        let has_more = resp
                            .headers()
                            .get("x-s3nomi-has-more")
                            .and_then(|v| v.to_str().ok())
                            .is_some_and(|v| v.trim().eq_ignore_ascii_case("true"));
                        let next_cursor = resp
                            .headers()
                            .get("x-s3nomi-next-cursor")
                            .and_then(|v| v.to_str().ok())
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                            .map(str::to_string);

                        let mut page_entries = ZeroizingManifestPage::new();
                        let mut committed_accepted = 0usize;
                        let page_cap = remaining_committed;

                        return match stream_bounded_reader_checked(
                            resp,
                            attempt,
                            max_attempts,
                            op_label,
                            "Failed to read manifest export stream",
                            &self.cancel_flag,
                            |buf_reader| {
                                use std::io::BufRead;
                                let first_non_ws = loop {
                                    let buf = buf_reader.fill_buf().map_err(|e| {
                                        S3nomiError::stream_interrupted(format!(
                                            "Failed to read manifest export stream: {e}"
                                        ))
                                    })?;
                                    if buf.is_empty() {
                                        break None;
                                    }
                                    let ws_len = buf
                                        .iter()
                                        .take_while(|b| b.is_ascii_whitespace())
                                        .count();
                                    if ws_len < buf.len() {
                                        break Some(buf[ws_len]);
                                    }
                                    buf_reader.consume(ws_len);
                                };

                                let Some(first_byte) = first_non_ws else {
                                    return Ok(());
                                };

                                let mut stage_one =
                                    |mut entry: ManifestEntry| -> Result<(), S3nomiError> {
                                        if committed_accepted >= page_cap {
                                            zeroize_manifest_entry(&mut entry);
                                            return Ok(());
                                        }
                                        if entry.is_latest == Some(false)
                                            || validate_object_key(&entry.key).is_err()
                                        {
                                            zeroize_manifest_entry(&mut entry);
                                            return Ok(());
                                        }
                                        let clean_key = normalize_object_key(&entry.key);
                                        if is_empty_or_slash_only_key(clean_key)
                                            || is_reserved_vault_sentinel_key(clean_key)
                                        {
                                            zeroize_manifest_entry(&mut entry);
                                            return Ok(());
                                        }
                                        if clean_key.len() != entry.key.len() {
                                            entry.key = clean_key.to_string();
                                        }
                                        entry.etag = normalize_etag(&entry.etag);
                                        if is_committed_datamap(&normalize_manifest_datamap(
                                            &entry.datamap,
                                        )) {
                                            committed_accepted += 1;
                                        }
                                        page_entries.try_push(entry)
                                    };

                                if first_byte == b'[' {
                                    if format_ndjson {
                                        return Err(S3nomiError::internal(
                                            "Expected NDJSON manifest stream, received legacy JSON array",
                                        ));
                                    }
                                    struct ExportArrayVisitor<'a, F> {
                                        stage_one: &'a mut F,
                                        stage_err: &'a mut Option<S3nomiError>,
                                    }
                                    impl<'de, F> serde::de::Visitor<'de>
                                        for ExportArrayVisitor<'_, F>
                                    where
                                        F: FnMut(ManifestEntry) -> Result<(), S3nomiError>,
                                    {
                                        type Value = ();
                                        fn expecting(
                                            &self,
                                            f: &mut std::fmt::Formatter,
                                        ) -> std::fmt::Result {
                                            f.write_str("a JSON array of manifest entries")
                                        }
                                        fn visit_seq<A>(
                                            self,
                                            mut seq: A,
                                        ) -> Result<Self::Value, A::Error>
                                        where
                                            A: serde::de::SeqAccess<'de>,
                                        {
                                            while let Some(entry) =
                                                seq.next_element::<ManifestEntry>()?
                                            {
                                                if let Err(err) = (self.stage_one)(entry) {
                                                    let msg = err.message.clone();
                                                    *self.stage_err = Some(err);
                                                    return Err(serde::de::Error::custom(msg));
                                                }
                                            }
                                            Ok(())
                                        }
                                    }

                                    let mut stage_err: Option<S3nomiError> = None;
                                    let mut de = serde_json::Deserializer::from_reader(buf_reader);
                                    let parse_res = serde::Deserializer::deserialize_seq(
                                        &mut de,
                                        ExportArrayVisitor {
                                            stage_one: &mut stage_one,
                                            stage_err: &mut stage_err,
                                        },
                                    );
                                    if let Some(err) = stage_err {
                                        return Err(err);
                                    }
                                    parse_res.map_err(|e| {
                                        S3nomiError::internal(format!(
                                            "Failed to parse bucket manifest JSON: {e}"
                                        ))
                                    })?;
                                    de.end().map_err(|e| {
                                        S3nomiError::internal(format!(
                                            "Failed to parse bucket manifest JSON: {e}"
                                        ))
                                    })?;
                                    return Ok(());
                                }

                                let stream = serde_json::Deserializer::from_reader(buf_reader)
                                    .into_iter::<NdjsonExportWireRecord>();
                                for item_res in stream {
                                    let rec = item_res.map_err(|e| {
                                        S3nomiError::internal(format!(
                                            "Failed to parse bucket manifest NDJSON record: {e}"
                                        ))
                                    })?;
                                    if let Some(kind) = rec.record_type.as_deref() {
                                        let msg = rec
                                            .message
                                            .as_deref()
                                            .filter(|m| !m.trim().is_empty())
                                            .unwrap_or("Gateway aborted NDJSON manifest stream");
                                        let detail = format!(
                                            "S3 GET manifest NDJSON error ({kind}, status={}): {msg}",
                                            rec.status.unwrap_or(500)
                                        );
                                        return Err(match rec.status {
                                            Some(429) => S3nomiError::rate_limited(detail),
                                            Some(401 | 403) => S3nomiError::auth_failed(detail),
                                            _ => S3nomiError::stream_interrupted(detail),
                                        });
                                    }
                                    let rec_key = rec.key.ok_or_else(|| {
                                        S3nomiError::internal(
                                            "Bucket manifest NDJSON record missing required field 'key'",
                                        )
                                    })?;
                                    let rec_size = rec.size.ok_or_else(|| {
                                        S3nomiError::internal(
                                            "Bucket manifest NDJSON record missing required field 'size'",
                                        )
                                    })?;
                                    let rec_etag = rec.etag.ok_or_else(|| {
                                        S3nomiError::internal(
                                            "Bucket manifest NDJSON record missing required field 'etag'",
                                        )
                                    })?;
                                    let rec_datamap = rec.datamap.ok_or_else(|| {
                                        S3nomiError::internal(
                                            "Bucket manifest NDJSON record missing required field 'datamap'",
                                        )
                                    })?;
                                    stage_one(ManifestEntry {
                                        key: rec_key,
                                        size: rec_size,
                                        etag: rec_etag,
                                        datamap: rec_datamap,
                                        batch_offset: rec.batch_offset,
                                        file_length: rec.file_length,
                                        created_at: rec.created_at,
                                        version_id: rec.version_id,
                                        is_latest: rec.is_latest,
                                        standalone: rec.standalone,
                                        s3n_bind: rec.s3n_bind,
                                    })?;
                                }
                                Ok(())
                            },
                        ) {
                            RetryDecision::Done(()) => {
                                let next_rem = page_cap.saturating_sub(committed_accepted);
                                let reached_cap = next_rem == 0;
                                RetryDecision::Done(PageStep::Page {
                                    entries: page_entries,
                                    next_rem,
                                    reached_cap,
                                    has_more,
                                    next_cursor,
                                })
                            }
                            RetryDecision::Retry => RetryDecision::Retry,
                            RetryDecision::Fail(err) => RetryDecision::Fail(err),
                        };
                    }

                    let resp_headers = resp.headers().clone();
                    let err_text = read_bounded_error_text(resp, MAX_S3_ERROR_BODY_BYTES);
                    let is_lazy_missing_bucket = is_first_page
                        && status.as_u16() == 404
                        && (parse_s3_error_xml(&err_text)
                            .is_some_and(|x| x.code == "NoSuchBucket")
                            || err_text.contains("not found for tenant"));
                    if is_lazy_missing_bucket {
                        return RetryDecision::Done(PageStep::MissingBucket);
                    }
                    if Self::is_slow_down_response(status.as_u16(), &err_text)
                        && attempt < max_attempts
                    {
                        return RetryDecision::Retry;
                    }
                    if is_first_page && format_ndjson && matches!(status.as_u16(), 400 | 501) {
                        return RetryDecision::Done(PageStep::UnsupportedNdjson(status.as_u16()));
                    }
                    RetryDecision::Fail(Self::classify_s3_http_error_with_headers(
                        op_label,
                        status,
                        &resp_headers,
                        &err_text,
                    ))
                },
            ) {
                Ok(step) => step,
                Err(err)
                    if is_first_page
                        && format_ndjson
                        && err.code == S3nomiErrorCode::ObjectTooLargeForBuffer =>
                {
                    return Ok(RemoteManifestStreamOutcome::NdjsonTooLargeOnFirstPage);
                }
                Err(err) => return Err(err),
            };

            match step {
                PageStep::MissingBucket => return Ok(RemoteManifestStreamOutcome::Completed),
                PageStep::UnsupportedNdjson(code) => {
                    return Ok(RemoteManifestStreamOutcome::UnsupportedNdjsonOnFirstPage(
                        code,
                    ))
                }
                PageStep::Page {
                    mut entries,
                    next_rem,
                    reached_cap,
                    has_more,
                    next_cursor,
                } => {
                    on_committed_page(&mut entries)?;
                    drop(entries);
                    remaining_committed = next_rem;
                    if reached_cap || !has_more {
                        return Ok(RemoteManifestStreamOutcome::Completed);
                    }
                    let Some(next_c) = next_cursor else {
                        return Err(S3nomiError::internal(format!(
                            "{op_label}: x-s3nomi-has-more=true missing x-s3nomi-next-cursor header"
                        )));
                    };
                    if !seen_cursors.insert(next_c.clone()) {
                        return Err(S3nomiError::internal(format!(
                            "{op_label} returned duplicate pagination cursor '{next_c}'"
                        )));
                    }
                    cursor = Some(next_c);
                }
            }
        }

        Err(S3nomiError::internal(
            "S3 GET manifest export exceeded maximum page count",
        ))
    }

    /// Stream-filters `GET /_s3nomi/manifest/{bucket}?versions=true` (following cursor pages)
    /// against `wanted_keys` (`normalize_object_key`-normalized), discarding non-pending entries
    /// and historical (`is_latest == Some(false)`) versions immediately during JSON
    /// deserialization (`31.1`, `34.1`).
    pub fn get_bucket_manifest_for_keys(
        &self,
        bucket: &str,
        wanted_keys: &HashSet<String>,
    ) -> Result<HashMap<String, ManifestEntry>, S3nomiError> {
        let clean_bucket = normalize_bucket_name(bucket);
        if clean_bucket.is_empty() {
            return Ok(HashMap::new());
        }
        validate_bucket_name(clean_bucket)?;
        if wanted_keys.is_empty() {
            return Ok(HashMap::new());
        }
        self.fold_bucket_manifest_pages(
            clean_bucket,
            &ManifestQueryOptions::default(),
            || HashMap::with_capacity(wanted_keys.len()),
            HashMap::new,
            |_total_map, page_map, entry| {
                if entry.is_latest == Some(false) || !wanted_keys.contains(&entry.key) {
                    return Ok(false);
                }
                match page_map.entry(entry.key.clone()) {
                    std::collections::hash_map::Entry::Vacant(v) => {
                        v.insert(entry);
                        Ok(true)
                    }
                    std::collections::hash_map::Entry::Occupied(mut o) => {
                        if entry.is_latest == Some(true) && o.get().is_latest != Some(true) {
                            o.insert(entry);
                        }
                        Ok(false)
                    }
                }
            },
            |total_map, page_map| {
                for (k, entry) in page_map {
                    match total_map.entry(k) {
                        std::collections::hash_map::Entry::Vacant(v) => {
                            v.insert(entry);
                        }
                        std::collections::hash_map::Entry::Occupied(mut o) => {
                            if entry.is_latest == Some(true) && o.get().is_latest != Some(true) {
                                o.insert(entry);
                            }
                        }
                    }
                }
            },
        )
    }

    /// Fetches latest committed manifest entries scoped to `prefix` (`?prefix=...&limit=10000&versions=true`),
    /// excluding `.s3nomi-vault-canary.v3` and uncommitted (`""` / `"spooled"`) entries, and
    /// capping unique committed keys at `max_items.unwrap_or(MAX_ACTIVE_BUCKET_OBJECTS).min(MAX_ACTIVE_BUCKET_OBJECTS)` (`34.1`).
    pub fn get_bucket_manifest_for_prefix(
        &self,
        bucket: &str,
        prefix: &str,
        max_items: Option<usize>,
    ) -> Result<HashMap<String, ManifestEntry>, S3nomiError> {
        let clean_bucket = normalize_bucket_name(bucket);
        if clean_bucket.is_empty() || max_items == Some(0) {
            return Ok(HashMap::new());
        }
        validate_bucket_name(clean_bucket)?;
        let effective_max = max_items
            .unwrap_or(MAX_ACTIVE_BUCKET_OBJECTS)
            .min(MAX_ACTIVE_BUCKET_OBJECTS);
        let clean_prefix = normalize_object_key(prefix);
        let options = ManifestQueryOptions {
            prefix: if clean_prefix.is_empty() {
                None
            } else {
                Some(clean_prefix.to_string())
            },
            versions: true,
            page_limit: Some(10_000),
            max_items: Some(effective_max),
        };
        self.fold_bucket_manifest_pages(
            clean_bucket,
            &options,
            HashMap::new,
            HashMap::new,
            |total_map, page_map, mut entry| {
                if entry.is_latest == Some(false)
                    || is_empty_or_slash_only_key(&entry.key)
                    || is_reserved_vault_sentinel_key(&entry.key)
                {
                    return Ok(false);
                }
                if !clean_prefix.is_empty() && !entry.key.starts_with(clean_prefix) {
                    return Ok(false);
                }
                let normalized_dm = normalize_manifest_datamap(&entry.datamap);
                if !is_committed_datamap(&normalized_dm) {
                    return Ok(false);
                }
                entry.datamap = normalized_dm;
                let already_in_total = total_map.contains_key(&entry.key);
                match page_map.entry(entry.key.clone()) {
                    std::collections::hash_map::Entry::Vacant(v) => {
                        v.insert(entry);
                        Ok(!already_in_total)
                    }
                    std::collections::hash_map::Entry::Occupied(mut o) => {
                        if entry.is_latest == Some(true) && o.get().is_latest != Some(true) {
                            o.insert(entry);
                        }
                        Ok(false)
                    }
                }
            },
            |total_map, page_map| {
                for (k, entry) in page_map {
                    match total_map.entry(k) {
                        std::collections::hash_map::Entry::Vacant(v) => {
                            v.insert(entry);
                        }
                        std::collections::hash_map::Entry::Occupied(mut o) => {
                            if entry.is_latest == Some(true) && o.get().is_latest != Some(true) {
                                o.insert(entry);
                            }
                        }
                    }
                }
            },
        )
    }

    /// Fetches the SigV4-authenticated bucket manifest (`GET /_s3nomi/manifest/{bucket}?versions=true`)
    /// returning metadata and committed `DataMap` coordinates for objects across pages, bounded at
    /// `MAX_ACTIVE_BUCKET_OBJECTS` (`31.1`, `34.1`).
    /// Queries `versions=true` so `s3nomi` sets `is_latest: Some(is_first_committed && !shadowed_by_spool)`.
    /// Treats `404 NoSuchBucket` / unmaterialized lazy buckets as `Ok(Vec::new())`.
    pub fn get_bucket_manifest(&self, bucket: &str) -> Result<Vec<ManifestEntry>, S3nomiError> {
        let options = ManifestQueryOptions {
            max_items: Some(MAX_ACTIVE_BUCKET_OBJECTS),
            ..ManifestQueryOptions::default()
        };
        self.fold_bucket_manifest_pages(
            bucket,
            &options,
            Vec::new,
            ZeroizingManifestPage::new,
            |_total, page, entry| {
                page.try_push(entry)?;
                Ok(true)
            },
            |total, mut page| {
                page.drain_into(|entry| total.push(entry));
            },
        )
    }

    /// Lists and deletes all objects in `bucket` (plus any `extra_keys` known locally).
    /// Because `s3nomi` provisions buckets lazily and does not implement `DELETE /{bucket}`,
    /// deleting a bucket requires deleting every object inside it via `DELETE /{bucket}/{key}`.
    ///
    /// `32.14` sweep note: intentionally **uncapped** `list_objects_paged` — a bucket delete
    /// that halted at `MAX_ACTIVE_BUCKET_OBJECTS` would leave every object past the cap
    /// orphaned in an "already deleted" bucket. Only catalog *ingest* is capped.
    pub fn delete_all_objects_in_bucket(
        &self,
        bucket: &str,
        extra_keys: &[String],
    ) -> Result<usize, S3nomiError> {
        let mut key_set = BTreeSet::new();
        self.list_objects_paged(bucket, "", |page| {
            for rec in page {
                let k = normalize_object_key(&rec.key).to_string();
                if !is_empty_or_slash_only_key(&k) {
                    key_set.insert(k);
                }
            }
            Ok(())
        })?;
        for k in extra_keys {
            let clean = normalize_object_key(k).to_string();
            if !is_empty_or_slash_only_key(&clean) {
                key_set.insert(clean);
            }
        }
        let keys: Vec<String> = key_set.into_iter().collect();
        if keys.is_empty() {
            return Ok(0);
        }

        const MAX_DELETE_WORKERS: usize = 8;
        run_cancellable_work_queue(&keys, MAX_DELETE_WORKERS, &self.cancel_flag, |key| {
            self.delete_object(bucket, key)
        })?;
        Ok(keys.len())
    }

    fn classify_share_http_error(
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
        if lower.contains("outofbandnotcommitted") || lower.contains("objectnotcommitted") {
            return S3nomiError::out_of_band_not_committed(format!(
                "{op_prefix} returned status {status}: {clean_err}"
            ));
        }
        let base = Self::classify_s3_http_error(op_prefix, status, &clean_err);
        if matches!(code_u16, 400 | 422) && matches!(base.code, S3nomiErrorCode::Internal) {
            return S3nomiError::share_capsule_invalid(base.message);
        }
        base
    }

    fn classify_share_http_error_with_headers(
        op_prefix: &str,
        status: http::StatusCode,
        headers: &http::header::HeaderMap,
        err_text: &str,
        treat_not_found_as_expired: bool,
    ) -> S3nomiError {
        if status.as_u16() == 403 && is_lapsed_natural_expiry_header(headers) {
            let clean_err = crate::api::client::diagnostics::redact_diagnostic_text(
                err_text.trim().to_string(),
            );
            return S3nomiError::subscription_lapsed_natural_expiry(format!(
                "{op_prefix} returned status {status} (lapsed_natural_expiry): {clean_err}"
            ));
        }
        Self::classify_share_http_error(op_prefix, status, err_text, treat_not_found_as_expired)
    }

    /// Registers a self-attested, **object-blind** sealed `S3S\x01` share capsule (`48..=4096 B`)
    /// on the s3nomi gateway via SigV4-authenticated `POST /_s3nomi/shares` (`42.2`).
    ///
    /// Sends **only** `{ capsule_id_token_b64, revoke_verifier_b64, capsule_b64, ttl_secs, max_opens }`
    /// with **zero** `bucket`, **zero** `key`, and **zero** raw `revoke_token` fields on the wire.
    /// Returns `Err(S3nomiError)` with `code == S3nomiErrorCode::AlreadyExists` on `409 Conflict`
    /// so the caller can advance to the next deterministic capability slot (`0..16`).
    pub fn create_share_capsule(
        &self,
        req: &CreateShareCapsuleRequest,
    ) -> Result<ShareCapsuleRecord, S3nomiError> {
        validate_sealed_share_capsule_envelope(&req.sealed_capsule)?;
        let ttl_secs = req.ttl_secs;
        if ttl_secs == 0 || ttl_secs > SHARE_MAX_TTL_SECS {
            return Err(S3nomiError::share_capsule_invalid(format!(
                "Share link ttl_secs must be within 1..={SHARE_MAX_TTL_SECS}"
            )));
        }
        if req.max_opens == Some(0) {
            return Err(S3nomiError::share_capsule_invalid(
                "Share link max_opens must be strictly positive when specified",
            ));
        }

        let expected_share_id = derive_share_id_from_token(&req.capsule_id_token)?;
        let tok_b64 = encode_base64url_nopad(&req.capsule_id_token)?;
        let verifier_b64 = encode_base64url_nopad(&req.revoke_verifier)?;
        let capsule_b64 = encode_base64url_nopad(&req.sealed_capsule)?;

        let mut payload_obj = serde_json::Map::new();
        payload_obj.insert(
            "capsule_id_token_b64".to_string(),
            serde_json::Value::String((*tok_b64).clone()),
        );
        payload_obj.insert(
            "revoke_verifier_b64".to_string(),
            serde_json::Value::String((*verifier_b64).clone()),
        );
        payload_obj.insert(
            "capsule_b64".to_string(),
            serde_json::Value::String((*capsule_b64).clone()),
        );
        payload_obj.insert("ttl_secs".to_string(), serde_json::Value::from(ttl_secs));
        if let Some(max_opens) = req.max_opens {
            payload_obj.insert("max_opens".to_string(), serde_json::Value::from(max_opens));
        }
        let json_bytes = bytes::Bytes::from(
            serde_json::to_vec(&serde_json::Value::Object(payload_obj)).map_err(|e| {
                S3nomiError::internal(format!("Failed to serialize share create request: {e}"))
            })?,
        );
        let payload_hash = sha256_hex(&json_bytes);
        let path = "/_s3nomi/shares";
        let url = format!("{}{}", self.endpoint, path);
        let client = self.http_client()?;

        let body_text = self.execute_with_retry(
            "S3 POST /_s3nomi/shares",
            4,
            |_| {
                let headers = self.sign_request_with_payload_hash(
                    "POST",
                    path,
                    "",
                    &[("content-type", "application/json")],
                    &payload_hash,
                    None,
                );
                client
                    .post(&url)
                    .headers(headers)
                    .body(json_bytes.clone())
                    .timeout(self.control_plane_timeout)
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
                    return match read_bounded_body_checked(
                        resp,
                        attempt,
                        max_attempts,
                        MAX_PUBLIC_SHARE_CAPSULE_RESPONSE_BYTES,
                        MAX_PUBLIC_SHARE_CAPSULE_RESPONSE_BYTES as usize,
                        "Failed to read share creation response",
                        |declared, cap| match declared {
                            Some(len) => format!(
                                "S3 POST /_s3nomi/shares response exceeds size limit ({len} > {cap} bytes)"
                            ),
                            None => format!(
                                "S3 POST /_s3nomi/shares response exceeds size limit ({cap} bytes)"
                            ),
                        },
                    ) {
                        RetryDecision::Done(raw) => {
                            RetryDecision::Done(String::from_utf8_lossy(&raw).into_owned())
                        }
                        RetryDecision::Retry => RetryDecision::Retry,
                        RetryDecision::Fail(e) => RetryDecision::Fail(e),
                    };
                }
                let resp_headers = resp.headers().clone();
                let err_text =
                    read_bounded_error_text(resp, MAX_PUBLIC_SHARE_CAPSULE_RESPONSE_BYTES as usize);
                if status.as_u16() == 409 {
                    return RetryDecision::Fail(S3nomiError::new(
                        S3nomiErrorCode::AlreadyExists,
                        "Share capability slot already exists (409 Conflict)",
                    ));
                }
                if Self::is_slow_down_response(status.as_u16(), &err_text) && attempt < max_attempts
                {
                    return RetryDecision::Retry;
                }
                RetryDecision::Fail(Self::classify_share_http_error_with_headers(
                    "S3 POST /_s3nomi/shares",
                    status,
                    &resp_headers,
                    &err_text,
                    false,
                ))
            },
        )?;

        let mut record: ShareCapsuleRecord = serde_json::from_str(&body_text).map_err(|e| {
            S3nomiError::share_capsule_invalid(format!(
                "Failed to parse POST /_s3nomi/shares response JSON: {e}"
            ))
        })?;
        record.share_id = validate_share_id(&record.share_id)?.to_string();
        if record.share_id != expected_share_id {
            return Err(S3nomiError::share_capsule_invalid(
                "Gateway returned mismatched share_id for client-derived capsule_id_token",
            ));
        }
        Ok(record)
    }

    /// Batch-probes up to `32` capability-authenticated share slots via
    /// `POST /_s3nomi/shares/status` (`42.2`). Zero tenant or object indexes on the gateway.
    pub fn probe_share_capsule_statuses(
        &self,
        probes: &[ShareStatusProbe],
    ) -> Result<Vec<ShareStatusProbeResult>, S3nomiError> {
        if probes.is_empty() {
            return Ok(Vec::new());
        }
        let mut all_results = Vec::with_capacity(probes.len());
        for chunk in probes.chunks(SHARE_MAX_STATUS_PROBES_PER_REQUEST) {
            let mut wire_probes = Vec::with_capacity(chunk.len());
            for p in chunk {
                let clean_id = validate_share_id(&p.share_id)?;
                let tok_b64 = encode_base64url_nopad(&p.revoke_token)?;
                wire_probes.push(serde_json::json!({
                    "share_id": clean_id,
                    "revoke_token_b64": *tok_b64,
                }));
            }
            let json_bytes = bytes::Bytes::from(
                serde_json::to_vec(&serde_json::json!({ "probes": wire_probes })).map_err(|e| {
                    S3nomiError::internal(format!("Failed to serialize share status probes: {e}"))
                })?,
            );
            let path = "/_s3nomi/shares/status";
            let url = format!("{}{}", self.endpoint, path);
            let client = self.http_client()?;

            let body_text = self.execute_with_retry(
                "S3 POST /_s3nomi/shares/status",
                4,
                |_| {
                    // Capability-only endpoint: send zero tenant SigV4 headers (`42.2`).
                    client
                        .post(&url)
                        .header(
                            http::header::CONTENT_TYPE,
                            HeaderValue::from_static("application/json"),
                        )
                        .body(json_bytes.clone())
                        .timeout(self.control_plane_timeout)
                        .send()
                },
                |attempt, max_attempts, resp| {
                    let status = resp.status();
                    if (300..400).contains(&status.as_u16()) {
                        drop(resp);
                        return RetryDecision::Fail(S3nomiError::invalid_endpoint(
                            "Security error: HTTP redirect on /_s3nomi/shares/status is forbidden",
                        ));
                    }
                    if status.is_success() {
                        return match read_bounded_utf8_lossy_checked(
                            resp,
                            attempt,
                            max_attempts,
                            "S3 POST /_s3nomi/shares/status",
                            "Failed to read share status response",
                        ) {
                            RetryDecision::Done(s) => RetryDecision::Done(s),
                            RetryDecision::Retry => RetryDecision::Retry,
                            RetryDecision::Fail(e) => RetryDecision::Fail(e),
                        };
                    }
                    let resp_headers = resp.headers().clone();
                    let err_text = read_bounded_error_text(
                        resp,
                        MAX_PUBLIC_SHARE_CAPSULE_RESPONSE_BYTES as usize,
                    );
                    if Self::is_slow_down_response(status.as_u16(), &err_text)
                        && attempt < max_attempts
                    {
                        return RetryDecision::Retry;
                    }
                    RetryDecision::Fail(Self::classify_share_http_error_with_headers(
                        "S3 POST /_s3nomi/shares/status",
                        status,
                        &resp_headers,
                        &err_text,
                        false,
                    ))
                },
            )?;

            #[derive(serde::Deserialize)]
            struct ShareStatusResponseWire {
                results: Vec<ShareStatusProbeResult>,
            }
            let parsed: ShareStatusResponseWire =
                serde_json::from_str(&body_text).map_err(|e| {
                    S3nomiError::internal(format!(
                        "Failed to parse POST /_s3nomi/shares/status response JSON: {e}"
                    ))
                })?;
            for mut item in parsed.results {
                item.share_id = validate_share_id(&item.share_id)?.to_string();
                all_results.push(item);
            }
        }
        Ok(all_results)
    }

    /// Revokes an active share link via capability-authenticated
    /// `DELETE /_s3nomi/shares/{share_id}` sending `X-S3nomi-Share-Revoke-Token` (`42.2`).
    pub fn revoke_share_capsule(
        &self,
        share_id: &str,
        revoke_token: &[u8; 32],
    ) -> Result<(), S3nomiError> {
        let clean_id = validate_share_id(share_id)?;
        let tok_b64 = encode_base64url_nopad(revoke_token)?;
        let path = format!("/_s3nomi/shares/{clean_id}");
        let url = format!("{}{}", self.endpoint, path);
        let client = self.http_client()?;

        self.execute_with_retry(
            "S3 DELETE /_s3nomi/shares",
            4,
            |_| {
                // Capability-only endpoint: send only X-S3nomi-Share-Revoke-Token with zero SigV4 headers (`42.2`).
                let mut headers = http::header::HeaderMap::new();
                if let Ok(hv) = http::header::HeaderValue::from_str(tok_b64.as_str()) {
                    headers.insert(SHARE_REVOKE_TOKEN_HEADER, hv);
                }
                client
                    .delete(&url)
                    .headers(headers)
                    .timeout(self.control_plane_timeout)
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
                if status.is_success() || status.as_u16() == 204 {
                    drop(resp);
                    return RetryDecision::Done(());
                }
                let resp_headers = resp.headers().clone();
                let err_text =
                    read_bounded_error_text(resp, MAX_PUBLIC_SHARE_CAPSULE_RESPONSE_BYTES as usize);
                if Self::is_slow_down_response(status.as_u16(), &err_text) && attempt < max_attempts
                {
                    return RetryDecision::Retry;
                }
                RetryDecision::Fail(Self::classify_share_http_error_with_headers(
                    "S3 DELETE /_s3nomi/shares",
                    status,
                    &resp_headers,
                    &err_text,
                    true,
                ))
            },
        )
    }

    /// Revokes an active share link using an explicit 43-char `base64url_nopad` `revoke_token` (`42.2`).
    pub fn revoke_share_capsule_with_token_b64(
        &self,
        share_id: &str,
        revoke_token_b64: &str,
    ) -> Result<(), S3nomiError> {
        let decoded =
            crate::share_links::decode_base64url_nopad_bounded(revoke_token_b64.trim(), 32)
                .map_err(|_| {
                    S3nomiError::share_capsule_invalid(
                        "revoke_token must be 43-char base64url_nopad (32 bytes)",
                    )
                })?;
        if decoded.len() != 32 {
            return Err(S3nomiError::share_capsule_invalid(
                "revoke_token must decode to exactly 32 bytes",
            ));
        }
        let mut tok = zeroize::Zeroizing::new([0u8; 32]);
        tok.copy_from_slice(&decoded);
        self.revoke_share_capsule(share_id, &tok)
    }

    /// Fetches an opaque `S3S\x01` sealed share capsule (`48..=4096 B`) via **unauthenticated**
    /// `GET /_s3nomi/shares/{share_id}` (bounded `<= 8 KiB` body read, `Policy::none()`, zero
    /// `Authorization` headers) (`35.1`).
    pub fn fetch_public_share_capsule(&self, share_id: &str) -> Result<Vec<u8>, S3nomiError> {
        fetch_public_share_capsule_from_endpoint(
            &self.endpoint,
            share_id,
            self.control_plane_timeout,
            Some(&self.cancel_flag),
        )
    }

    /// Returns the most recently observed in-band `x-s3nomi-pending-notices` and
    /// `x-s3nomi-deactivation-reason` advisory state for this `(endpoint, access_key)` (`38.2`).
    pub fn advisory_headers(&self) -> GatewayAdvisoryHeaders {
        get_gateway_advisory_for_client(&self.endpoint, &self.access_key)
    }

    /// Clears cached in-band advisory state for this `(endpoint, access_key)` (`38.2`).
    pub fn clear_advisory_headers(&self) {
        clear_gateway_advisory_for_client(&self.endpoint, &self.access_key);
    }

    fn parse_versioning_mode_header(
        headers: &http::header::HeaderMap,
    ) -> Result<BucketVersioningMode, S3nomiError> {
        let Some(raw_val) = headers.get("x-s3nomi-versioning-mode") else {
            return Ok(BucketVersioningMode::EconomicCoalesced);
        };
        let raw = raw_val
            .to_str()
            .map_err(|_| {
                S3nomiError::internal("Invalid non-UTF-8 x-s3nomi-versioning-mode response header")
            })?
            .trim();
        if raw.is_empty() {
            return Ok(BucketVersioningMode::EconomicCoalesced);
        }
        if raw.eq_ignore_ascii_case("economic")
            || raw.eq_ignore_ascii_case("economic_coalesced")
            || raw.eq_ignore_ascii_case("economic-coalesced")
            || raw.eq_ignore_ascii_case("economiccoalesced")
        {
            Ok(BucketVersioningMode::EconomicCoalesced)
        } else if raw.eq_ignore_ascii_case("strict")
            || raw.eq_ignore_ascii_case("strict_s3")
            || raw.eq_ignore_ascii_case("strict-s3")
            || raw.eq_ignore_ascii_case("stricts3")
        {
            Ok(BucketVersioningMode::StrictS3)
        } else {
            Err(S3nomiError::internal(format!(
                "Unrecognized x-s3nomi-versioning-mode response header '{raw}'"
            )))
        }
    }

    /// Fetches bucket versioning configuration via SigV4 `GET /{bucket}?versioning=` (`38.2`),
    /// matching `../s3nomi` `GetBucketVersioning` + `x-s3nomi-versioning-mode` semantics.
    pub fn get_bucket_versioning(&self, bucket: &str) -> Result<BucketVersioningMode, S3nomiError> {
        let clean_bucket = validate_non_empty_bucket(bucket)?;
        if clean_bucket.is_empty() {
            return Err(S3nomiError::invalid_bucket_name(
                "Bucket name cannot be empty",
            ));
        }
        let path = bucket_list_path(clean_bucket);
        let query = "versioning=";
        let url = format!("{}{}?{}", self.endpoint, path, query);
        let client = self.http_client()?;

        let (xml, resp_headers) = self.execute_with_retry(
            "S3 GetBucketVersioning",
            4,
            |_| {
                let headers = self.sign_request("GET", &path, query, &[], &[], None);
                client
                    .get(&url)
                    .headers(headers)
                    .timeout(self.control_plane_timeout)
                    .send()
            },
            |attempt, max_attempts, resp| {
                let status = resp.status();
                if status.is_success() {
                    let headers_copy = resp.headers().clone();
                    return match read_bounded_utf8_lossy_checked(
                        resp,
                        attempt,
                        max_attempts,
                        "S3 GetBucketVersioning",
                        "Failed to read GetBucketVersioning response",
                    ) {
                        RetryDecision::Done(body) => RetryDecision::Done((body, headers_copy)),
                        RetryDecision::Retry => RetryDecision::Retry,
                        RetryDecision::Fail(err) => RetryDecision::Fail(err),
                    };
                }
                let resp_headers = resp.headers().clone();
                let err_text = read_bounded_error_text(resp, MAX_S3_ERROR_BODY_BYTES);
                if Self::is_slow_down_response(status.as_u16(), &err_text) && attempt < max_attempts
                {
                    return RetryDecision::Retry;
                }
                RetryDecision::Fail(Self::classify_s3_http_error_with_headers(
                    "S3 GetBucketVersioning",
                    status,
                    &resp_headers,
                    &err_text,
                ))
            },
        )?;

        let parsed_status = parse_bucket_versioning_status_xml(&xml)?;
        let Some(status_str) = parsed_status else {
            return Ok(BucketVersioningMode::Unversioned);
        };
        if status_str.eq_ignore_ascii_case("Suspended") {
            Ok(BucketVersioningMode::Unversioned)
        } else if status_str.eq_ignore_ascii_case("Enabled") {
            Self::parse_versioning_mode_header(&resp_headers)
        } else {
            Err(S3nomiError::internal(format!(
                "Invalid GetBucketVersioning <Status> value '{status_str}'"
            )))
        }
    }

    /// Updates bucket versioning mode via SigV4 `PUT /{bucket}?versioning=` (`38.2`),
    /// sending explicit `<Status>Enabled|Suspended</Status>` XML plus `x-s3nomi-versioning-mode`
    /// (`economic-coalesced` or `strict-s3`).
    pub fn put_bucket_versioning(
        &self,
        bucket: &str,
        mode: BucketVersioningMode,
    ) -> Result<BucketVersioningMode, S3nomiError> {
        let clean_bucket = validate_non_empty_bucket(bucket)?;
        if clean_bucket.is_empty() {
            return Err(S3nomiError::invalid_bucket_name(
                "Bucket name cannot be empty",
            ));
        }
        let path = bucket_list_path(clean_bucket);
        let query = "versioning=";
        let url = format!("{}{}?{}", self.endpoint, path, query);
        let xml_body = format_put_bucket_versioning_xml(mode);
        let payload_bytes = bytes::Bytes::from_static(xml_body.as_bytes());
        let payload_hash = sha256_hex(&payload_bytes);
        let mode_header = match mode {
            BucketVersioningMode::Unversioned => None,
            BucketVersioningMode::EconomicCoalesced => Some("economic-coalesced"),
            BucketVersioningMode::StrictS3 => Some("strict-s3"),
        };
        let client = self.http_client()?;

        self.execute_with_retry(
            "S3 PutBucketVersioning",
            4,
            |_| {
                let mut extra: Vec<(&str, &str)> = vec![("content-type", "application/xml")];
                if let Some(m) = mode_header {
                    extra.push(("x-s3nomi-versioning-mode", m));
                }
                let headers = self.sign_request_with_payload_hash(
                    "PUT",
                    &path,
                    query,
                    &extra,
                    &payload_hash,
                    None,
                );
                client
                    .put(&url)
                    .headers(headers)
                    .body(payload_bytes.clone())
                    .timeout(self.control_plane_timeout)
                    .send()
            },
            |attempt, max_attempts, resp| {
                let status = resp.status();
                if status.is_success() || status.as_u16() == 204 {
                    drop(resp);
                    return RetryDecision::Done(());
                }
                let resp_headers = resp.headers().clone();
                let err_text = read_bounded_error_text(resp, MAX_S3_ERROR_BODY_BYTES);
                if Self::is_slow_down_response(status.as_u16(), &err_text) && attempt < max_attempts
                {
                    return RetryDecision::Retry;
                }
                RetryDecision::Fail(Self::classify_s3_http_error_with_headers(
                    "S3 PutBucketVersioning",
                    status,
                    &resp_headers,
                    &err_text,
                ))
            },
        )?;

        Ok(mode)
    }

    fn validate_notice_id(raw: &str) -> Result<&str, S3nomiError> {
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed.len() > 128 {
            return Err(S3nomiError::invalid_object_key(
                "Account notice ID must be 1..=128 ASCII [A-Za-z0-9_-] characters",
            ));
        }
        if !trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
        {
            return Err(S3nomiError::invalid_object_key(
                "Account notice ID contains invalid characters (expected ASCII [A-Za-z0-9_-])",
            ));
        }
        Ok(trimmed)
    }

    /// Fetches zero-email statutory/account notices via SigV4 `GET /_s3nomi/notices` (`<= 256 KiB`),
    /// accepting either a JSON array or `{"notices": [...]}` and sanitizing all string fields (`38.2`).
    pub fn list_account_notices(&self) -> Result<Vec<AccountNoticeItem>, S3nomiError> {
        const MAX_ACCOUNT_NOTICES_BODY_BYTES: u64 = 256 * 1024;
        let path = "/_s3nomi/notices";
        let url = format!("{}{}", self.endpoint, path);
        let client = self.http_client()?;

        let (raw_bytes, has_pending_header) = self.execute_with_retry(
            "S3 GET /_s3nomi/notices",
            4,
            |_| {
                let headers = self.sign_request("GET", path, "", &[], &[], None);
                client
                    .get(&url)
                    .headers(headers)
                    .timeout(self.control_plane_timeout)
                    .send()
            },
            |attempt, max_attempts, resp| {
                let status = resp.status();
                if (300..400).contains(&status.as_u16()) {
                    drop(resp);
                    return RetryDecision::Fail(S3nomiError::invalid_endpoint(
                        "Security error: HTTP redirect on /_s3nomi/notices is forbidden",
                    ));
                }
                if status.is_success() {
                    let has_hdr = resp.headers().contains_key("x-s3nomi-pending-notices");
                    return match read_bounded_body_checked(
                        resp,
                        attempt,
                        max_attempts,
                        MAX_ACCOUNT_NOTICES_BODY_BYTES,
                        MAX_ACCOUNT_NOTICES_BODY_BYTES as usize,
                        "Failed to read /_s3nomi/notices response",
                        |declared, cap| match declared {
                            Some(len) => format!(
                                "GET /_s3nomi/notices response exceeds size limit ({len} > {cap} bytes)"
                            ),
                            None => format!(
                                "GET /_s3nomi/notices response exceeds size limit ({cap} bytes)"
                            ),
                        },
                    ) {
                        RetryDecision::Done(raw) => RetryDecision::Done((raw, has_hdr)),
                        RetryDecision::Retry => RetryDecision::Retry,
                        RetryDecision::Fail(e) => RetryDecision::Fail(e),
                    };
                }
                let resp_headers = resp.headers().clone();
                let err_text = read_bounded_error_text(resp, MAX_S3_ERROR_BODY_BYTES);
                if Self::is_slow_down_response(status.as_u16(), &err_text) && attempt < max_attempts
                {
                    return RetryDecision::Retry;
                }
                RetryDecision::Fail(Self::classify_s3_http_error_with_headers(
                    "S3 GET /_s3nomi/notices",
                    status,
                    &resp_headers,
                    &err_text,
                ))
            },
        )?;

        #[derive(serde::Deserialize)]
        struct NoticesWire {
            #[allow(dead_code)]
            pending_notices: u64,
            notices: Vec<AccountNoticeItem>,
            #[serde(default)]
            maintenance: Option<serde_json::Value>,
        }

        let parsed: NoticesWire = serde_json::from_slice(&raw_bytes).map_err(|e| {
            S3nomiError::internal(format!("Failed to parse GET /_s3nomi/notices JSON: {e}"))
        })?;
        if let Some(raw_maintenance) = parsed.maintenance {
            if let Ok(status) = serde_json::from_value::<MaintenanceWindowStatus>(raw_maintenance) {
                let _ = super::maintenance::record_maintenance_status_for_endpoint(
                    &self.endpoint,
                    status,
                );
            }
        }
        const MAX_SAFE_DART_DATETIME_MS: u64 = 8_640_000_000_000_000;
        let items = parsed.notices;
        let mut validated_items = Vec::with_capacity(items.len());
        for mut item in items {
            let trimmed_id = item.notice_id.trim();
            if Self::validate_notice_id(trimmed_id).is_err() {
                continue;
            }
            let clean_id = sanitize_wire_error_text(trimmed_id, 128);
            if Self::validate_notice_id(&clean_id).is_err() {
                continue;
            }
            item.notice_id = clean_id;
            item.created_at_ms = item.created_at_ms.min(MAX_SAFE_DART_DATETIME_MS);
            item.restore_eligible_after_ms = item
                .restore_eligible_after_ms
                .map(|ms| ms.min(MAX_SAFE_DART_DATETIME_MS));
            item.kind = sanitize_wire_error_text(item.kind.trim(), 128);
            item.share_id = item
                .share_id
                .take()
                .map(|s| sanitize_wire_error_text(s.trim(), 128))
                .filter(|s| !s.is_empty());
            item.bucket = item
                .bucket
                .take()
                .map(|s| sanitize_wire_error_text(s.trim(), 128))
                .filter(|s| !s.is_empty());
            item.reason_code = item
                .reason_code
                .take()
                .map(|s| sanitize_wire_error_text(s.trim(), 512))
                .filter(|s| !s.is_empty());
            validated_items.push(item);
        }
        if !has_pending_header {
            let unacked = validated_items.iter().filter(|n| !n.acknowledged).count() as u32;
            set_pending_notices_for_client(&self.endpoint, &self.access_key, unacked);
        }
        Ok(validated_items)
    }

    /// Acknowledges an account/statutory notice via SigV4 `POST /_s3nomi/notices/{notice_id}/ack` (`38.2`).
    pub fn acknowledge_account_notice(&self, notice_id: &str) -> Result<(), S3nomiError> {
        let clean_id = Self::validate_notice_id(notice_id)?;
        let path = format!("/_s3nomi/notices/{clean_id}/ack");
        let url = format!("{}{}", self.endpoint, path);
        let client = self.http_client()?;

        let (has_pending_header, body_bytes) = self.execute_with_retry(
            "S3 POST /_s3nomi/notices/ack",
            4,
            |_| {
                let headers = self.sign_request("POST", &path, "", &[], &[], None);
                client
                    .post(&url)
                    .headers(headers)
                    .timeout(self.control_plane_timeout)
                    .send()
            },
            |attempt, max_attempts, resp| {
                let status = resp.status();
                if (300..400).contains(&status.as_u16()) {
                    drop(resp);
                    return RetryDecision::Fail(S3nomiError::invalid_endpoint(
                        "Security error: HTTP redirect on /_s3nomi/notices is forbidden",
                    ));
                }
                if status.is_success() || status.as_u16() == 204 {
                    let has_hdr = resp.headers().contains_key("x-s3nomi-pending-notices");
                    if status.as_u16() == 204 {
                        drop(resp);
                        return RetryDecision::Done((has_hdr, Vec::new()));
                    }
                    return match read_bounded_body_checked(
                        resp,
                        attempt,
                        max_attempts,
                        64 * 1024,
                        4096,
                        "Failed to read /_s3nomi/notices/ack response",
                        |declared, cap| match declared {
                            Some(len) => format!(
                                "POST /_s3nomi/notices/ack response exceeds size limit ({len} > {cap} bytes)"
                            ),
                            None => format!(
                                "POST /_s3nomi/notices/ack response exceeds size limit ({cap} bytes)"
                            ),
                        },
                    ) {
                        RetryDecision::Done(raw) => RetryDecision::Done((has_hdr, raw)),
                        RetryDecision::Retry => RetryDecision::Retry,
                        RetryDecision::Fail(e) => RetryDecision::Fail(e),
                    };
                }
                let resp_headers = resp.headers().clone();
                let err_text = read_bounded_error_text(resp, MAX_S3_ERROR_BODY_BYTES);
                if Self::is_slow_down_response(status.as_u16(), &err_text) && attempt < max_attempts
                {
                    return RetryDecision::Retry;
                }
                RetryDecision::Fail(Self::classify_s3_http_error_with_headers(
                    "S3 POST /_s3nomi/notices/ack",
                    status,
                    &resp_headers,
                    &err_text,
                ))
            },
        )?;

        if !has_pending_header {
            #[derive(serde::Deserialize)]
            struct AckResp {
                #[serde(default)]
                pending_notices: Option<u32>,
            }
            let parsed_pending = if !body_bytes.is_empty() {
                serde_json::from_slice::<AckResp>(&body_bytes)
                    .ok()
                    .and_then(|r| r.pending_notices)
            } else {
                None
            };
            if let Some(count) = parsed_pending {
                set_pending_notices_for_client(&self.endpoint, &self.access_key, count);
            } else {
                decrement_pending_notices_for_client(&self.endpoint, &self.access_key);
            }
        }
        Ok(())
    }

    fn classify_json_control_error(
        op_prefix: &str,
        status: http::StatusCode,
        headers: &http::header::HeaderMap,
        err_text: &str,
    ) -> S3nomiError {
        let status_u16 = status.as_u16();
        if status_u16 == 403 && is_lapsed_natural_expiry_header(headers) {
            let redacted =
                crate::api::client::diagnostics::redact_diagnostic_text(err_text.to_string());
            return S3nomiError::subscription_lapsed_natural_expiry(format!(
                "{op_prefix} returned status {status} (lapsed_natural_expiry): {redacted}"
            ));
        }
        #[derive(serde::Deserialize)]
        struct JsonErrBody {
            #[serde(default)]
            code: String,
            #[serde(default)]
            error: String,
        }
        if let Ok(parsed) = serde_json::from_str::<JsonErrBody>(err_text) {
            let raw_msg = if parsed.error.trim().is_empty() {
                err_text
            } else {
                parsed.error.trim()
            };
            let redacted_msg =
                crate::api::client::diagnostics::redact_diagnostic_text(raw_msg.to_string());
            let msg = sanitize_wire_error_text(redacted_msg.trim(), 384);
            let code_trimmed = parsed.code.trim();
            let safe_code = if code_trimmed.is_empty() {
                ""
            } else if code_trimmed.len() <= 64
                && code_trimmed
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
            {
                code_trimmed
            } else {
                "Error"
            };
            let err_code = match (status_u16, code_trimmed) {
                (404, "NoSuchBucket" | "ChunkNotFound" | "NotFound") => S3nomiErrorCode::NotFound,
                (
                    409,
                    "BucketDataMapPolicyConflict"
                    | "BucketAlreadyExists"
                    | "BucketAlreadyOwnedByYou",
                ) => S3nomiErrorCode::AlreadyExists,
                (400, "InvalidBucketName") => S3nomiErrorCode::InvalidBucketName,
                (
                    401 | 403,
                    "Unauthorized"
                    | "AccessDenied"
                    | "InvalidAccessKeyId"
                    | "SignatureDoesNotMatch",
                ) => S3nomiErrorCode::AuthFailed,
                (429 | 503, "SlowDown" | "ServiceUnavailable") => S3nomiErrorCode::RateLimited,
                (502, "ChunkIntegrityError") => S3nomiErrorCode::ServerFakeCommitDetected,
                (502, "BadGateway") => S3nomiErrorCode::StreamInterrupted,
                _ => match status_u16 {
                    401 | 403 => S3nomiErrorCode::AuthFailed,
                    404 => S3nomiErrorCode::NotFound,
                    409 => S3nomiErrorCode::AlreadyExists,
                    429 | 503 => S3nomiErrorCode::RateLimited,
                    502 | 504 => S3nomiErrorCode::StreamInterrupted,
                    _ => S3nomiErrorCode::Internal,
                },
            };
            let formatted = if safe_code.is_empty() {
                format!("{op_prefix} returned status {status}: {msg}")
            } else {
                format!("{op_prefix} returned status {status} ({safe_code}): {msg}")
            };
            return S3nomiError::new(err_code, formatted);
        }
        let redacted =
            crate::api::client::diagnostics::redact_diagnostic_text(err_text.to_string());
        Self::classify_s3_http_error_with_headers(op_prefix, status, headers, &redacted)
    }

    fn validate_blind_chunk_xorname_hex(raw: &str) -> Result<([u8; 32], String), S3nomiError> {
        let trimmed = raw.trim();
        if trimmed.len() != 64 || !trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(S3nomiError::out_of_band_coordinate_invalid(
                "Autonomi chunk xorname must be exactly 64 ASCII hexadecimal characters",
            ));
        }
        let lower = trimmed.to_ascii_lowercase();
        let mut decoded = [0u8; 32];
        hex::decode_to_slice(&lower, &mut decoded).map_err(|_| {
            S3nomiError::out_of_band_coordinate_invalid(
                "Malformed hexadecimal Autonomi chunk xorname",
            )
        })?;
        Ok((decoded, lower))
    }

    /// Registers or confirms a bucket's hybrid-PQ tenant DataMap public key (`tenant_sealed`)
    /// via SigV4-signed `PUT /_s3nomi/datamap-key/{bucket}`.
    pub fn put_bucket_datamap_pubkey(
        &self,
        bucket: &str,
        pubkey_b64: &str,
        fingerprint_hex: Option<&str>,
    ) -> Result<BucketDataMapPolicy, S3nomiError> {
        self.put_bucket_datamap_policy(
            bucket,
            BucketDataMapPolicyMode::TenantSealed,
            Some(pubkey_b64),
            fingerprint_hex,
        )
    }

    /// Configures a bucket's DataMap encryption policy (`tenant_sealed` or explicit
    /// `gateway_interop`) via SigV4-signed `PUT /_s3nomi/datamap-key/{bucket}`.
    pub fn put_bucket_datamap_policy(
        &self,
        bucket: &str,
        mode: BucketDataMapPolicyMode,
        pubkey_b64: Option<&str>,
        fingerprint_hex: Option<&str>,
    ) -> Result<BucketDataMapPolicy, S3nomiError> {
        let clean_bucket = validate_non_empty_bucket(bucket)?;
        if clean_bucket.is_empty() {
            return Err(S3nomiError::invalid_bucket_name(
                "Bucket name cannot be empty",
            ));
        }
        #[derive(serde::Serialize)]
        struct PutDataMapPolicyBody<'a> {
            mode: &'static str,
            #[serde(skip_serializing_if = "Option::is_none")]
            pubkey: Option<&'a str>,
            #[serde(skip_serializing_if = "Option::is_none")]
            fingerprint_hex: Option<&'a str>,
        }
        let mut expected_tenant_sealed: Option<(
            [u8; crate::crypto_v3::TENANT_DATAMAP_PUBKEY_BYTES],
            String,
        )> = None;
        let body_struct = match mode {
            BucketDataMapPolicyMode::TenantSealed => {
                let pk = pubkey_b64
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| {
                        S3nomiError::internal(
                            "Missing required tenant DataMap public key for tenant_sealed policy",
                        )
                    })?;
                let local_pk = crate::crypto_v3::decode_tenant_datamap_pubkey_b64(pk)?;
                let local_fp = crate::crypto_v3::tenant_datamap_pubkey_fingerprint_hex(&local_pk);
                let fp = fingerprint_hex.map(str::trim).filter(|s| !s.is_empty());
                if let Some(caller_fp) = fp {
                    if !fingerprint_hex_32_ct_eq(caller_fp, &local_fp) {
                        return Err(S3nomiError::auth_failed(
                            "Provided tenant DataMap fingerprint_hex does not match decoded public key",
                        ));
                    }
                }
                expected_tenant_sealed = Some((local_pk, local_fp));
                PutDataMapPolicyBody {
                    mode: "tenant_sealed",
                    pubkey: Some(pk),
                    fingerprint_hex: fp,
                }
            }
            BucketDataMapPolicyMode::GatewayInterop => {
                if pubkey_b64.is_some_and(|s| !s.trim().is_empty())
                    || fingerprint_hex.is_some_and(|s| !s.trim().is_empty())
                {
                    return Err(S3nomiError::internal(
                        "gateway_interop policy must not specify pubkey or fingerprint_hex",
                    ));
                }
                PutDataMapPolicyBody {
                    mode: "gateway_interop",
                    pubkey: None,
                    fingerprint_hex: None,
                }
            }
            BucketDataMapPolicyMode::Unconfigured => {
                return Err(S3nomiError::internal(
                    "Cannot explicitly set bucket DataMap policy to unconfigured",
                ));
            }
        };
        let payload_vec = serde_json::to_vec(&body_struct).map_err(|e| {
            S3nomiError::internal(format!("Failed serializing datamap-key request body: {e}"))
        })?;
        let payload_bytes = bytes::Bytes::from(payload_vec);
        let payload_hash = sha256_hex(&payload_bytes);
        let path = format!("/_s3nomi/datamap-key/{}", uri_encode(clean_bucket, false));
        let url = format!("{}{}", self.endpoint, path);
        let client = self.http_client()?;

        let raw_bytes = self.execute_with_retry(
            "S3 PUT /_s3nomi/datamap-key",
            4,
            |_| {
                let headers = self.sign_request_with_payload_hash(
                    "PUT",
                    &path,
                    "",
                    &[("content-type", "application/json")],
                    &payload_hash,
                    None,
                );
                client
                    .put(&url)
                    .headers(headers)
                    .body(payload_bytes.clone())
                    .timeout(self.control_plane_timeout)
                    .send()
            },
            |attempt, max_attempts, resp| {
                let status = resp.status();
                if (300..400).contains(&status.as_u16()) {
                    drop(resp);
                    return RetryDecision::Fail(S3nomiError::invalid_endpoint(
                        "Security error: HTTP redirect on /_s3nomi/datamap-key is forbidden",
                    ));
                }
                if status.is_success() {
                    return read_bounded_body_checked(
                        resp,
                        attempt,
                        max_attempts,
                        MAX_DATAMAP_KEY_BODY_BYTES as u64,
                        MAX_DATAMAP_KEY_BODY_BYTES,
                        "Failed to read PUT /_s3nomi/datamap-key response",
                        |declared, cap| match declared {
                            Some(len) => format!(
                                "PUT /_s3nomi/datamap-key response exceeds limit ({len} > {cap} bytes)"
                            ),
                            None => format!(
                                "PUT /_s3nomi/datamap-key response exceeds limit ({cap} bytes)"
                            ),
                        },
                    );
                }
                let resp_headers = resp.headers().clone();
                let err_text = read_bounded_error_text(resp, MAX_DATAMAP_KEY_BODY_BYTES);
                if Self::is_slow_down_response(status.as_u16(), &err_text) && attempt < max_attempts
                {
                    return RetryDecision::Retry;
                }
                RetryDecision::Fail(Self::classify_json_control_error(
                    "S3 PUT /_s3nomi/datamap-key",
                    status,
                    &resp_headers,
                    &err_text,
                ))
            },
        )?;

        let raw_policy =
            serde_json::from_slice::<BucketDataMapPolicy>(&raw_bytes).map_err(|e| {
                S3nomiError::internal(format!(
                    "Failed to parse PUT /_s3nomi/datamap-key JSON response: {e}"
                ))
            })?;
        match mode {
            BucketDataMapPolicyMode::TenantSealed => {
                if raw_policy.mode != BucketDataMapPolicyMode::TenantSealed {
                    return Err(S3nomiError::auth_failed(format!(
                        "Bucket '{clean_bucket}' tenant-sealed DataMap PUT returned unexpected policy mode '{}'",
                        raw_policy.mode.as_wire_str()
                    )));
                }
                let (local_pk, local_fp) = expected_tenant_sealed.ok_or_else(|| {
                    S3nomiError::internal("Missing validated tenant DataMap public key state")
                })?;
                let server_fp = raw_policy.fingerprint_hex.as_deref().unwrap_or("");
                if !fingerprint_hex_32_ct_eq(server_fp, &local_fp) {
                    return Err(S3nomiError::auth_failed(format!(
                        "Bucket '{clean_bucket}' tenant-sealed DataMap PUT fingerprint mismatch: \
                         server-returned fingerprint does not match the submitted public key"
                    )));
                }
                if let Some(ref server_pk_b64) = raw_policy.pubkey {
                    let server_pk = crate::crypto_v3::decode_tenant_datamap_pubkey_b64(
                        server_pk_b64.trim(),
                    )
                    .map_err(|_| {
                        S3nomiError::auth_failed(format!(
                            "Bucket '{clean_bucket}' tenant-sealed DataMap PUT returned an invalid public key"
                        ))
                    })?;
                    let server_pk_fp =
                        crate::crypto_v3::tenant_datamap_pubkey_fingerprint_hex(&server_pk);
                    if !crate::crypto_v3::ct_eq_bytes(&server_pk, &local_pk)
                        || !fingerprint_hex_32_ct_eq(&server_pk_fp, &local_fp)
                    {
                        return Err(S3nomiError::auth_failed(format!(
                            "Bucket '{clean_bucket}' tenant-sealed DataMap PUT returned a mismatched public key"
                        )));
                    }
                }
                if !record_bucket_datamap_policy(
                    &self.endpoint,
                    &self.access_key,
                    clean_bucket,
                    BucketDataMapPolicyMode::TenantSealed,
                ) {
                    return Err(S3nomiError::internal(
                        "TenantSealed DataMap policy anchor cache saturated",
                    ));
                }
            }
            _ => {
                if raw_policy.mode != mode {
                    return Err(S3nomiError::auth_failed(format!(
                        "Bucket '{clean_bucket}' DataMap policy PUT returned unexpected mode '{}'",
                        raw_policy.mode.as_wire_str()
                    )));
                }
                record_bucket_datamap_policy(
                    &self.endpoint,
                    &self.access_key,
                    clean_bucket,
                    raw_policy.mode,
                );
            }
        }
        Ok(raw_policy)
    }

    /// Reads a bucket's DataMap encryption policy (`unconfigured`, `gateway_interop`, or
    /// `tenant_sealed`) via SigV4-signed `GET /_s3nomi/datamap-key/{bucket}`.
    pub fn get_bucket_datamap_policy(
        &self,
        bucket: &str,
    ) -> Result<BucketDataMapPolicy, S3nomiError> {
        let clean_bucket = validate_non_empty_bucket(bucket)?;
        if clean_bucket.is_empty() {
            return Err(S3nomiError::invalid_bucket_name(
                "Bucket name cannot be empty",
            ));
        }
        let path = format!("/_s3nomi/datamap-key/{}", uri_encode(clean_bucket, false));
        let url = format!("{}{}", self.endpoint, path);
        let client = self.http_client()?;

        let raw_bytes = self.execute_with_retry(
            "S3 GET /_s3nomi/datamap-key",
            4,
            |_| {
                let headers = self.sign_request("GET", &path, "", &[], &[], None);
                client
                    .get(&url)
                    .headers(headers)
                    .timeout(self.control_plane_timeout)
                    .send()
            },
            |attempt, max_attempts, resp| {
                let status = resp.status();
                if (300..400).contains(&status.as_u16()) {
                    drop(resp);
                    return RetryDecision::Fail(S3nomiError::invalid_endpoint(
                        "Security error: HTTP redirect on /_s3nomi/datamap-key is forbidden",
                    ));
                }
                if status.is_success() {
                    return read_bounded_body_checked(
                        resp,
                        attempt,
                        max_attempts,
                        MAX_DATAMAP_KEY_BODY_BYTES as u64,
                        MAX_DATAMAP_KEY_BODY_BYTES,
                        "Failed to read GET /_s3nomi/datamap-key response",
                        |declared, cap| match declared {
                            Some(len) => format!(
                                "GET /_s3nomi/datamap-key response exceeds limit ({len} > {cap} bytes)"
                            ),
                            None => format!(
                                "GET /_s3nomi/datamap-key response exceeds limit ({cap} bytes)"
                            ),
                        },
                    );
                }
                let resp_headers = resp.headers().clone();
                let err_text = read_bounded_error_text(resp, MAX_DATAMAP_KEY_BODY_BYTES);
                if Self::is_slow_down_response(status.as_u16(), &err_text) && attempt < max_attempts
                {
                    return RetryDecision::Retry;
                }
                RetryDecision::Fail(Self::classify_json_control_error(
                    "S3 GET /_s3nomi/datamap-key",
                    status,
                    &resp_headers,
                    &err_text,
                ))
            },
        )?;

        let raw_policy =
            serde_json::from_slice::<BucketDataMapPolicy>(&raw_bytes).map_err(|e| {
                S3nomiError::internal(format!(
                    "Failed to parse GET /_s3nomi/datamap-key JSON response: {e}"
                ))
            })?;
        // Never write unverified remote GET responses into the global policy cache; callers
        // verify fingerprint/pubkey and downgrade invariants in `sync_bucket_datamap_policy_remote`
        // before calling `record_bucket_datamap_policy`.
        Ok(raw_policy)
    }

    /// Fetches a single content-addressed encrypted Autonomi chunk via object-blind
    /// SigV4-authenticated `GET /_s3nomi/chunks/{xorname_hex}`.
    ///
    /// - Validates `xorname_hex` is strictly 64 ASCII hexadecimal characters.
    /// - Routes automatically through `S3HttpClient`'s configured proxy/SOCKS5/Tor transport on
    ///   native and `fetch`/XHR on `wasm32`, rejecting HTTP redirects.
    /// - Verifies chunk payload size (`1..=4 MiB`) and content-address integrity unconditionally
    ///   on all targets (`blake3::hash(&bytes) == xorname`), zeroizing and failing closed on
    ///   tampered bytes.
    pub fn fetch_encrypted_autonomi_chunk(
        &self,
        xorname_hex: &str,
    ) -> Result<Vec<u8>, S3nomiError> {
        let (expected_addr, lower_hex) = Self::validate_blind_chunk_xorname_hex(xorname_hex)?;
        let path = format!("/_s3nomi/chunks/{lower_hex}");
        let url = format!("{}{}", self.endpoint, path);
        let client = self.http_client()?;
        let timeout = self.control_plane_timeout.max(self.data_transfer_timeout);

        let raw_bytes = self.execute_with_retry(
            "S3 GET /_s3nomi/chunks",
            4,
            |_| {
                let headers = self.sign_request("GET", &path, "", &[], &[], None);
                client
                    .get(&url)
                    .headers(headers)
                    .timeout(timeout)
                    .send()
            },
            |attempt, max_attempts, resp| {
                let status = resp.status();
                if (300..400).contains(&status.as_u16()) {
                    drop(resp);
                    return RetryDecision::Fail(S3nomiError::invalid_endpoint(
                        "Security error: HTTP redirect on /_s3nomi/chunks is forbidden",
                    ));
                }
                if status.is_success() {
                    return read_bounded_body_checked(
                        resp,
                        attempt,
                        max_attempts,
                        MAX_AUTONOMI_CHUNK_BYTES as u64,
                        MAX_AUTONOMI_CHUNK_BYTES,
                        "Failed to read /_s3nomi/chunks response",
                        |declared, cap| match declared {
                            Some(len) => format!(
                                "GET /_s3nomi/chunks response exceeds 4 MiB chunk limit ({len} > {cap} bytes)"
                            ),
                            None => format!(
                                "GET /_s3nomi/chunks response exceeds 4 MiB chunk limit ({cap} bytes)"
                            ),
                        },
                    );
                }
                let resp_headers = resp.headers().clone();
                let err_text = read_bounded_error_text(resp, MAX_S3_ERROR_BODY_BYTES);
                if Self::is_slow_down_response(status.as_u16(), &err_text) && attempt < max_attempts
                {
                    return RetryDecision::Retry;
                }
                RetryDecision::Fail(Self::classify_json_control_error(
                    "S3 GET /_s3nomi/chunks",
                    status,
                    &resp_headers,
                    &err_text,
                ))
            },
        )?;

        if raw_bytes.is_empty() {
            return Err(S3nomiError::server_fake_commit_detected(
                "Returned blind Autonomi chunk payload is empty",
            ));
        }
        let actual_addr = *blake3::hash(&raw_bytes).as_bytes();
        if !crate::crypto_v3::ct_eq_bytes::<32>(&actual_addr, &expected_addr) {
            let mut scrub = raw_bytes;
            zeroize::Zeroize::zeroize(&mut scrub);
            return Err(S3nomiError::server_fake_commit_detected(format!(
                "Blind gateway chunk {lower_hex} failed XorName content-hash verification"
            )));
        }
        Ok(raw_bytes)
    }
}

#[inline]
fn fingerprint_hex_32_ct_eq(server_fp: &str, expected_fp: &str) -> bool {
    let server = server_fp.trim().to_ascii_lowercase();
    let expected = expected_fp.trim().to_ascii_lowercase();
    if server.len() != 32 || expected.len() != 32 {
        return false;
    }
    let (Ok(s_arr), Ok(e_arr)) = (
        <[u8; 32]>::try_from(server.as_bytes()),
        <[u8; 32]>::try_from(expected.as_bytes()),
    ) else {
        return false;
    };
    crate::crypto_v3::ct_eq_bytes::<32>(&s_arr, &e_arr)
}

/// Parses ONLY the trusted structured HTTP status prefix before the first `": "` in an
/// `S3HttpClient` error message (returning `(status_code, optional_code_token)`).
///
/// Untrusted server message text after `": "` is never inspected.
pub fn parse_structured_http_error_prefix(message: &str) -> Option<(u16, Option<&str>)> {
    let prefix = message.split_once(": ").map_or(message, |(p, _)| p);
    let (_, after) = prefix.rsplit_once(" returned status ")?;
    let bytes = after.as_bytes();
    if bytes.len() < 3
        || !bytes[0].is_ascii_digit()
        || !bytes[1].is_ascii_digit()
        || !bytes[2].is_ascii_digit()
    {
        return None;
    }
    let rest = &after[3..];
    if !rest.is_empty() && !rest.starts_with(' ') && !rest.starts_with('(') {
        return None;
    }
    let status: u16 = after[..3].parse().ok()?;
    let raw_code = rest
        .rfind(" (")
        .and_then(|idx| rest[idx + 2..].strip_suffix(')'))
        .or_else(|| rest.strip_prefix('(').and_then(|s| s.strip_suffix(')')));
    let code = match raw_code {
        None => None,
        Some("") => Some(""),
        Some(c)
            if c.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-') =>
        {
            Some(c)
        }
        Some(_) => Some(""),
    };
    Some((status, code))
}

const MAX_CACHED_DATAMAP_POLICIES: usize = 4_096;
const MAX_SEALED_DATAMAP_ANCHORS: usize = 65_536;

type DataMapPolicyCacheKey = (String, String, String);

struct DataMapPolicyCacheState {
    sealed_anchors: HashSet<DataMapPolicyCacheKey>,
    non_sealed_policies: HashMap<DataMapPolicyCacheKey, BucketDataMapPolicyMode>,
    non_sealed_order: VecDeque<DataMapPolicyCacheKey>,
}

impl DataMapPolicyCacheState {
    fn new() -> Self {
        Self {
            sealed_anchors: HashSet::new(),
            non_sealed_policies: HashMap::new(),
            non_sealed_order: VecDeque::new(),
        }
    }

    fn evict_oldest_non_sealed(&mut self) -> bool {
        while let Some(oldest) = self.non_sealed_order.pop_front() {
            if self.non_sealed_policies.remove(&oldest).is_some() {
                return true;
            }
        }
        false
    }
}

type DataMapPolicyCache = std::sync::Mutex<DataMapPolicyCacheState>;

fn datamap_policy_cache() -> &'static DataMapPolicyCache {
    static CACHE: std::sync::OnceLock<DataMapPolicyCache> = std::sync::OnceLock::new();
    CACHE.get_or_init(|| std::sync::Mutex::new(DataMapPolicyCacheState::new()))
}

#[inline]
fn datamap_policy_cache_key(
    endpoint: &str,
    access_key: &str,
    bucket: &str,
) -> DataMapPolicyCacheKey {
    (
        endpoint.trim().trim_end_matches('/').to_string(),
        access_key.trim().to_string(),
        normalize_bucket_name(bucket).to_string(),
    )
}

pub(crate) fn cached_bucket_datamap_policy(
    endpoint: &str,
    access_key: &str,
    bucket: &str,
) -> Option<BucketDataMapPolicyMode> {
    let key = datamap_policy_cache_key(endpoint, access_key, bucket);
    if key.0.is_empty() || key.2.is_empty() {
        return None;
    }
    let guard = datamap_policy_cache()
        .lock()
        .unwrap_or_else(|p| p.into_inner());
    if guard.sealed_anchors.contains(&key) {
        return Some(BucketDataMapPolicyMode::TenantSealed);
    }
    guard.non_sealed_policies.get(&key).copied()
}

pub(crate) fn record_bucket_datamap_policy(
    endpoint: &str,
    access_key: &str,
    bucket: &str,
    mode: BucketDataMapPolicyMode,
) -> bool {
    let key = datamap_policy_cache_key(endpoint, access_key, bucket);
    if key.0.is_empty() || key.2.is_empty() {
        return false;
    }
    let mut guard = datamap_policy_cache()
        .lock()
        .unwrap_or_else(|p| p.into_inner());
    if mode == BucketDataMapPolicyMode::TenantSealed {
        if guard.non_sealed_policies.remove(&key).is_some() {
            guard.non_sealed_order.retain(|k| k != &key);
        }
        if guard.sealed_anchors.contains(&key) {
            return true;
        }
        if guard.sealed_anchors.len() + guard.non_sealed_policies.len()
            >= MAX_CACHED_DATAMAP_POLICIES
        {
            let _ = guard.evict_oldest_non_sealed();
        }
        if guard.sealed_anchors.len() >= MAX_SEALED_DATAMAP_ANCHORS {
            return false;
        }
        guard.sealed_anchors.insert(key);
        return true;
    }
    if guard.sealed_anchors.contains(&key) {
        return false;
    }
    if !guard.non_sealed_policies.contains_key(&key) {
        if guard.sealed_anchors.len() + guard.non_sealed_policies.len()
            >= MAX_CACHED_DATAMAP_POLICIES
            && !guard.evict_oldest_non_sealed()
        {
            return false;
        }
        guard.non_sealed_order.push_back(key.clone());
    }
    guard.non_sealed_policies.insert(key, mode);
    true
}

/// Clears only a non-`TenantSealed` (`gateway_interop` / `unconfigured`) policy entry atomically.
/// Verified `TenantSealed` anti-downgrade anchors are removed strictly by
/// `clear_bucket_datamap_policies_for_client` during explicit session lock / credential teardown.
pub(crate) fn clear_bucket_datamap_policy(endpoint: &str, access_key: &str, bucket: &str) {
    let key = datamap_policy_cache_key(endpoint, access_key, bucket);
    if key.0.is_empty() || key.2.is_empty() {
        return;
    }
    let mut guard = datamap_policy_cache()
        .lock()
        .unwrap_or_else(|p| p.into_inner());
    if guard.non_sealed_policies.remove(&key).is_some() {
        guard.non_sealed_order.retain(|k| k != &key);
    }
}

pub(crate) fn clear_bucket_datamap_policies_for_client(endpoint: &str, access_key: &str) {
    let clean_ep = endpoint.trim().trim_end_matches('/');
    let clean_ak = access_key.trim();
    if clean_ep.is_empty() {
        return;
    }
    let mut guard = datamap_policy_cache()
        .lock()
        .unwrap_or_else(|p| p.into_inner());
    guard
        .sealed_anchors
        .retain(|(ep, ak, _)| !(ep == clean_ep && ak == clean_ak));
    guard
        .non_sealed_policies
        .retain(|(ep, ak, _), _| !(ep == clean_ep && ak == clean_ak));
    guard
        .non_sealed_order
        .retain(|(ep, ak, _)| !(ep == clean_ep && ak == clean_ak));
}

#[cfg(test)]
pub(crate) fn datamap_policy_non_sealed_counts_for_test(
    endpoint: &str,
    access_key: &str,
) -> (usize, usize) {
    let clean_ep = endpoint.trim().trim_end_matches('/');
    let clean_ak = access_key.trim();
    let guard = datamap_policy_cache()
        .lock()
        .unwrap_or_else(|p| p.into_inner());
    let map_cnt = guard
        .non_sealed_policies
        .keys()
        .filter(|(ep, ak, _)| ep == clean_ep && ak == clean_ak)
        .count();
    let order_cnt = guard
        .non_sealed_order
        .iter()
        .filter(|(ep, ak, _)| ep == clean_ep && ak == clean_ak)
        .count();
    (map_cnt, order_cnt)
}

/// Standalone unauthenticated `GET {endpoint}/_s3nomi/shares/{share_id}` fetcher enforcing
/// `ensure_endpoint_secure_transport`, `Policy::none()`, `<= 8 KiB` bounded body reads, and
/// `48..=4096 B` `S3S\x01` envelope validation (`35.1`) plus strict WebPKI + TLS 1.3
/// `X25519MLKEM768` enforcement on `*.s3nomi.net` (`37.1`).
pub fn fetch_public_share_capsule_from_endpoint(
    endpoint: &str,
    share_id: &str,
    timeout: Duration,
    cancel_flag: Option<&AtomicBool>,
) -> Result<Vec<u8>, S3nomiError> {
    let canonical = canonicalize_official_www_url(endpoint.trim());
    let clean_endpoint = canonical.trim_end_matches('/');
    ensure_endpoint_secure_transport(clean_endpoint)?;
    let (client, is_strict_pq) = select_shared_client_with_strict_pq_for_endpoint(clean_endpoint)?;
    fetch_public_share_capsule_with_client(
        clean_endpoint,
        share_id,
        timeout,
        cancel_flag,
        client,
        is_strict_pq,
    )
}

pub(crate) fn fetch_public_share_capsule_with_client(
    endpoint: &str,
    share_id: &str,
    timeout: Duration,
    cancel_flag: Option<&AtomicBool>,
    client: &ReqwestClient,
    is_strict_pq: bool,
) -> Result<Vec<u8>, S3nomiError> {
    let clean_endpoint = endpoint.trim().trim_end_matches('/');
    ensure_endpoint_secure_transport(clean_endpoint)?;
    let clean_id = validate_share_id(share_id)?;
    let url = format!("{clean_endpoint}/_s3nomi/shares/{clean_id}");
    let effective_timeout = if timeout.is_zero() {
        DEFAULT_CONTROL_PLANE_TIMEOUT
    } else {
        timeout
    };

    static UNSET_CANCEL_FLAG: AtomicBool = AtomicBool::new(false);
    let sleep_before_retry =
        |attempt: u32, cancel_flag: Option<&AtomicBool>| -> Result<(), S3nomiError> {
            let base_ms = 100u64 * (1 << (attempt - 1));
            let jitter_ms = crate::utc_time::now_unix_millis().rem_euclid(50) as u64;
            let flag = cancel_flag.unwrap_or(&UNSET_CANCEL_FLAG);
            if cancellable_sleep(Duration::from_millis(base_ms + jitter_ms), flag) {
                return Err(S3nomiError::cancelled());
            }
            Ok(())
        };

    let max_attempts = 3u32;
    for attempt in 1..=max_attempts {
        if cancel_flag.is_some_and(|f| f.load(Ordering::Acquire)) {
            return Err(S3nomiError::cancelled());
        }
        let resp = match client.get(&url).timeout(effective_timeout).send() {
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
                    sleep_before_retry(attempt, cancel_flag)?;
                    continue;
                }
                let code = if err.is_connect() || err.is_timeout() {
                    S3nomiErrorCode::StreamInterrupted
                } else {
                    S3nomiErrorCode::Internal
                };
                let msg = crate::api::client::diagnostics::redact_diagnostic_text(format!(
                    "Public GET /_s3nomi/shares failed: {err}"
                ));
                return Err(S3nomiError::new(code, msg));
            }
        };
        let status = resp.status();
        let code_u16 = status.as_u16();
        if (300..400).contains(&code_u16) {
            drop(resp);
            return Err(S3nomiError::invalid_endpoint(
                "Security error: HTTP redirect on /_s3nomi/shares is forbidden",
            ));
        }
        let _ = super::maintenance::record_maintenance_header_for_endpoint(
            clean_endpoint,
            resp.headers(),
        );
        if status.is_success() {
            let raw_body = match read_bounded_body_checked(
                resp,
                attempt,
                max_attempts,
                MAX_PUBLIC_SHARE_CAPSULE_RESPONSE_BYTES,
                MAX_PUBLIC_SHARE_CAPSULE_RESPONSE_BYTES as usize,
                "Failed to read public share capsule response",
                |declared, limit| {
                    match declared {
                    Some(len) => format!(
                        "Public share capsule response ({len} bytes) exceeds {limit}-byte safety limit"
                    ),
                    None => format!(
                        "Public share capsule response exceeds {limit}-byte safety limit"
                    ),
                }
                },
            ) {
                RetryDecision::Done(b) => b,
                RetryDecision::Retry => {
                    if attempt < max_attempts {
                        sleep_before_retry(attempt, cancel_flag)?;
                        continue;
                    }
                    return Err(S3nomiError::stream_interrupted(
                        "Public GET /_s3nomi/shares exhausted retry attempts on incomplete body",
                    ));
                }
                RetryDecision::Fail(err) => {
                    return Err(match err.code {
                        S3nomiErrorCode::ObjectTooLargeForBuffer => {
                            S3nomiError::share_capsule_invalid(err.message)
                        }
                        _ => err,
                    });
                }
            };

            let capsule_bytes = if raw_body.first() == Some(&b'{') {
                #[derive(serde::Deserialize)]
                struct PublicCapsuleJson {
                    capsule_b64: String,
                }
                let parsed: PublicCapsuleJson = serde_json::from_slice(&raw_body).map_err(|e| {
                    S3nomiError::share_capsule_invalid(format!(
                        "Invalid public share capsule JSON wrapper: {e}"
                    ))
                })?;
                let mut decoded = decode_base64url_nopad_bounded(
                    &parsed.capsule_b64,
                    SHARE_CAPSULE_MAX_WIRE_BYTES,
                )?;
                std::mem::take(&mut *decoded)
            } else {
                raw_body
            };

            validate_sealed_share_capsule_envelope(&capsule_bytes)?;
            return Ok(capsule_bytes);
        }

        let err_text =
            read_bounded_error_text(resp, MAX_PUBLIC_SHARE_CAPSULE_RESPONSE_BYTES as usize);
        if S3HttpClient::is_slow_down_response(code_u16, &err_text) && attempt < max_attempts {
            sleep_before_retry(attempt, cancel_flag)?;
            continue;
        }
        return Err(S3HttpClient::classify_share_http_error(
            "Public GET /_s3nomi/shares",
            status,
            &err_text,
            true,
        ));
    }
    Err(S3nomiError::internal(
        "Public GET /_s3nomi/shares exhausted retry attempts",
    ))
}
