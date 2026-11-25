use super::cancel::run_cancellable_work_queue;
use super::retry::{read_bounded_utf8_lossy_checked, RetryDecision, DEFAULT_METRICS_TIMEOUT};
use super::types::{
    parse_tenant_quota_headers, validate_non_empty_bucket, ManifestEntry, S3ObjectPage,
    S3ObjectRecord, TenantQuotaHeaders,
};
use super::xml::{
    parse_list_buckets_xml_with_owner, parse_list_objects_page_xml, parse_s3_error_xml,
};
use super::S3HttpClient;
use crate::errors::S3nomiError;
use crate::s3_utils::{
    bucket_list_path, bucket_manifest_path, is_empty_or_slash_only_key, normalize_bucket_name,
    normalize_etag, normalize_object_key, object_path, uri_encode, validate_bucket_name,
    validate_object_key, validate_tenant_name,
};
use reqwest::header::HeaderValue;
use std::collections::{BTreeSet, HashSet};

impl S3HttpClient {
    pub fn delete_object(&self, bucket: &str, key: &str) -> Result<(), S3nomiError> {
        validate_non_empty_bucket(bucket)?;
        let clean_key = normalize_object_key(key);
        let path = object_path(bucket, clean_key);
        let url = format!("{}{}", self.endpoint, path);

        self.execute_with_retry(
            "S3 DELETE",
            5,
            |_| {
                let headers = self.sign_request("DELETE", &path, "", &[], &[], None);
                self.client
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

        let xml_opt = self.execute_with_retry(
            "S3 ListObjectsV2",
            4,
            |_| {
                let headers = self.sign_request("GET", &path, &query, &[], &[], None);
                self.client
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
        let mut continuation: Option<String> = None;
        let mut seen_tokens: HashSet<String> = HashSet::new();
        // Hard cap on pages to guard against a misbehaving server looping forever.
        const MAX_PAGES: usize = 100_000;

        for _ in 0..MAX_PAGES {
            if self.is_cancelled() {
                return Err(S3nomiError::cancelled());
            }
            let Some(page) =
                self.fetch_list_objects_page(bucket, prefix, continuation.as_deref(), 0)?
            else {
                return Ok(());
            };
            on_page(page.objects)?;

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
                None => return Ok(()),
            }
        }
        Err(S3nomiError::internal(
            "S3 ListObjectsV2 exceeded maximum page count",
        ))
    }

    pub fn fetch_metrics(&self, metrics_token: Option<&str>) -> Result<(u16, String), S3nomiError> {
        self.ensure_secure_transport()?;
        let url = format!("{}/metrics", self.endpoint);
        let mut req = self
            .client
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

        let (xml, quota_headers) = self.execute_with_retry(
            "S3 ListBuckets",
            4,
            |_| {
                let headers = self.sign_request("GET", path, "", &[], &[], None);
                self.client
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

    /// Fetches the SigV4-authenticated bucket manifest (`GET /_s3nomi/manifest/{bucket}?versions=true`)
    /// returning metadata and committed `DataMap` coordinates for all objects in a single request.
    /// Queries `versions=true` so `s3nomi` sets `is_latest: Some(is_first_committed && !shadowed_by_spool)`.
    /// Treats `404 NoSuchBucket` / unmaterialized lazy buckets as `Ok(Vec::new())`.
    pub fn get_bucket_manifest(&self, bucket: &str) -> Result<Vec<ManifestEntry>, S3nomiError> {
        let clean_bucket = normalize_bucket_name(bucket);
        if clean_bucket.is_empty() {
            return Ok(Vec::new());
        }
        validate_bucket_name(clean_bucket)?;
        let path = bucket_manifest_path(clean_bucket);
        let query = "versions=true";
        let url = format!("{}{}?{}", self.endpoint, path, query);

        let json_body_opt = self.execute_with_retry(
            "S3 GET manifest",
            4,
            |_| {
                let headers = self.sign_request("GET", &path, query, &[], &[], None);
                self.client
                    .get(&url)
                    .headers(headers)
                    .timeout(self.control_plane_timeout)
                    .send()
            },
            |attempt, max_attempts, resp| {
                let status = resp.status();
                if status.is_success() {
                    return match read_bounded_utf8_lossy_checked(
                        resp,
                        attempt,
                        max_attempts,
                        "S3 GET manifest",
                        "Failed to read manifest response",
                    ) {
                        RetryDecision::Done(body) => RetryDecision::Done(Some(body)),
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

        let Some(json_body) = json_body_opt else {
            return Ok(Vec::new());
        };

        let entries: Vec<ManifestEntry> = serde_json::from_str(&json_body).map_err(|e| {
            S3nomiError::internal(format!("Failed to parse bucket manifest JSON: {}", e))
        })?;

        let mut sanitized = Vec::with_capacity(entries.len());
        for mut entry in entries {
            let raw_key = entry.key.clone();
            entry.key = normalize_object_key(&raw_key).to_string();
            entry.etag = normalize_etag(&entry.etag);
            if validate_object_key(&raw_key).is_ok() {
                sanitized.push(entry);
            }
        }
        Ok(sanitized)
    }

    /// Lists and deletes all objects in `bucket` (plus any `extra_keys` known locally).
    /// Because `s3nomi` provisions buckets lazily and does not implement `DELETE /{bucket}`,
    /// deleting a bucket requires deleting every object inside it via `DELETE /{bucket}/{key}`.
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
