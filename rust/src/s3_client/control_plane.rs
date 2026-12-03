use super::cancel::run_cancellable_work_queue;
use super::retry::{
    read_bounded_utf8_lossy_checked, stream_bounded_json_checked, RetryDecision,
    DEFAULT_METRICS_TIMEOUT,
};
use super::types::{
    parse_tenant_quota_headers, validate_non_empty_bucket, ManifestEntry, MultipartUploadPage,
    MultipartUploadRecord, S3ObjectPage, S3ObjectRecord, TenantQuotaHeaders,
};
use super::xml::{
    parse_list_buckets_xml_with_owner, parse_list_multipart_uploads_page_xml,
    parse_list_objects_page_xml, parse_s3_error_xml,
};
use super::S3HttpClient;
use crate::errors::S3nomiError;
use crate::s3_utils::{
    bucket_list_path, bucket_manifest_path, is_empty_or_slash_only_key, is_vault_canary_key,
    normalize_bucket_name, normalize_etag, normalize_object_key, object_path, uri_encode,
    validate_bucket_name, validate_object_key, validate_tenant_name,
};
use reqwest::header::HeaderValue;
use std::collections::{BTreeSet, HashMap, HashSet};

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

                let err_text = resp.text().unwrap_or_default();
                if Self::is_slow_down_response(status.as_u16(), &err_text) && attempt < max_attempts
                {
                    return RetryDecision::Retry;
                }

                RetryDecision::Fail(Self::classify_s3_http_error("S3 DELETE", status, &err_text))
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
                    let err_text = resp.text().unwrap_or_default();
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
                    return RetryDecision::Fail(Self::classify_s3_http_error(
                        "S3 ListObjectsV2",
                        status,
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
                .filter(|rec| !is_vault_canary_key(&rec.key))
                .count();
            let capped = match max_records {
                Some(limit) if total_records + visible_in_page > limit => {
                    let keep_visible = limit.saturating_sub(total_records);
                    let mut seen_visible = 0usize;
                    let mut cut_idx = records.len();
                    for (idx, rec) in records.iter().enumerate() {
                        if !is_vault_canary_key(&rec.key) {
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
                .filter(|rec| !is_vault_canary_key(&rec.key))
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
                    let err_text = resp.text().unwrap_or_default();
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
                    return RetryDecision::Fail(Self::classify_s3_http_error(
                        "S3 ListMultipartUploads",
                        status,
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
                req = req.header(reqwest::header::AUTHORIZATION, val);
            }
        }
        let resp = req
            .send()
            .map_err(|e| S3nomiError::internal(format!("Metrics request failed: {}", e)))?;
        let status = resp.status().as_u16();
        let body = match read_bounded_utf8_lossy_checked(
            resp,
            1,
            1,
            "S3 /metrics",
            "Failed to read metrics response",
        ) {
            RetryDecision::Done(text) => text,
            RetryDecision::Retry => {
                return Err(S3nomiError::stream_interrupted(
                    "Incomplete /metrics response body",
                ))
            }
            RetryDecision::Fail(err) => return Err(err),
        };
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
                let err_text = resp.text().unwrap_or_default();
                if Self::is_slow_down_response(status.as_u16(), &err_text) && attempt < max_attempts
                {
                    return RetryDecision::Retry;
                }
                RetryDecision::Fail(Self::classify_s3_http_error(
                    "S3 ListBuckets",
                    status,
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

    /// Stream-deserializes the SigV4-authenticated bucket manifest
    /// (`GET /_s3nomi/manifest/{bucket}?versions=true`) element-by-element without buffering the
    /// full response `String` or allocating a `Vec<ManifestEntry>` for non-matching entries (`31.1`).
    ///
    /// Queries `versions=true` so `s3nomi` sets `is_latest: Some(is_first_committed && !shadowed_by_spool)`.
    /// Treats `404 NoSuchBucket` / unmaterialized lazy buckets as `Ok(init_attempt())`.
    pub fn fold_bucket_manifest<S, Init, Fold>(
        &self,
        bucket: &str,
        mut init_attempt: Init,
        mut fold_entry: Fold,
    ) -> Result<S, S3nomiError>
    where
        Init: FnMut() -> S,
        Fold: FnMut(&mut S, ManifestEntry),
    {
        struct FilteredManifestVisitor<'a, S, Fold> {
            state: &'a mut S,
            fold_entry: &'a mut Fold,
        }

        impl<'de, S, Fold> serde::de::Visitor<'de> for FilteredManifestVisitor<'_, S, Fold>
        where
            Fold: FnMut(&mut S, ManifestEntry),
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
                    if validate_object_key(&entry.key).is_ok() {
                        let clean_key = normalize_object_key(&entry.key);
                        if clean_key.len() != entry.key.len() {
                            entry.key = clean_key.to_string();
                        }
                        entry.etag = normalize_etag(&entry.etag);
                        (self.fold_entry)(self.state, entry);
                    }
                }
                Ok(())
            }
        }

        let clean_bucket = normalize_bucket_name(bucket);
        if clean_bucket.is_empty() {
            return Ok(init_attempt());
        }
        validate_bucket_name(clean_bucket)?;
        let path = bucket_manifest_path(clean_bucket);
        let query = "versions=true";
        let url = format!("{}{}?{}", self.endpoint, path, query);
        let client = self.http_client()?;

        let state_opt = self.execute_with_retry(
            "S3 GET manifest",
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
                    let mut attempt_state = init_attempt();
                    let fold_ref = &mut fold_entry;
                    return match stream_bounded_json_checked(
                        resp,
                        attempt,
                        max_attempts,
                        "S3 GET manifest",
                        "Failed to read manifest response",
                        "Failed to parse bucket manifest JSON",
                        &self.cancel_flag,
                        |reader| {
                            let mut de = serde_json::Deserializer::from_reader(reader);
                            serde::Deserializer::deserialize_seq(
                                &mut de,
                                FilteredManifestVisitor {
                                    state: &mut attempt_state,
                                    fold_entry: fold_ref,
                                },
                            )?;
                            de.end()?;
                            Ok(())
                        },
                    ) {
                        RetryDecision::Done(()) => RetryDecision::Done(Some(attempt_state)),
                        RetryDecision::Retry => RetryDecision::Retry,
                        RetryDecision::Fail(err) => RetryDecision::Fail(err),
                    };
                }
                let err_text = resp.text().unwrap_or_default();
                let is_lazy_missing_bucket = status.as_u16() == 404
                    && (parse_s3_error_xml(&err_text).is_some_and(|x| x.code == "NoSuchBucket")
                        || err_text.contains("not found for tenant"));
                if is_lazy_missing_bucket {
                    return RetryDecision::Done(None);
                }
                if Self::is_slow_down_response(status.as_u16(), &err_text) && attempt < max_attempts
                {
                    return RetryDecision::Retry;
                }
                RetryDecision::Fail(Self::classify_s3_http_error(
                    "S3 GET manifest",
                    status,
                    &err_text,
                ))
            },
        )?;

        Ok(state_opt.unwrap_or_else(&mut init_attempt))
    }

    /// Stream-filters `GET /_s3nomi/manifest/{bucket}?versions=true` against `wanted_keys`
    /// (`normalize_object_key`-normalized), discarding non-pending entries and historical
    /// (`is_latest == Some(false)`) versions immediately during JSON deserialization (`31.1`).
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
        self.fold_bucket_manifest(
            clean_bucket,
            || HashMap::with_capacity(wanted_keys.len()),
            |by_key, entry| {
                if entry.is_latest == Some(false) || !wanted_keys.contains(&entry.key) {
                    return;
                }
                match by_key.entry(entry.key.clone()) {
                    std::collections::hash_map::Entry::Vacant(v) => {
                        v.insert(entry);
                    }
                    std::collections::hash_map::Entry::Occupied(mut o) => {
                        if entry.is_latest == Some(true) && o.get().is_latest != Some(true) {
                            o.insert(entry);
                        }
                    }
                }
            },
        )
    }

    /// Fetches the SigV4-authenticated bucket manifest (`GET /_s3nomi/manifest/{bucket}?versions=true`)
    /// returning metadata and committed `DataMap` coordinates for all objects in a single request.
    /// Queries `versions=true` so `s3nomi` sets `is_latest: Some(is_first_committed && !shadowed_by_spool)`.
    /// Treats `404 NoSuchBucket` / unmaterialized lazy buckets as `Ok(Vec::new())`.
    pub fn get_bucket_manifest(&self, bucket: &str) -> Result<Vec<ManifestEntry>, S3nomiError> {
        self.fold_bucket_manifest(bucket, Vec::new, |entries, entry| {
            entries.push(entry);
        })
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
}
