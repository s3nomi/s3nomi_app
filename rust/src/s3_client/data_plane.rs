use super::retry::{
    read_bounded_body_checked, read_bounded_error_text, read_bounded_utf8_lossy_checked,
    RetryDecision, BUFFERED_OBJECT_LIMIT,
};
use super::types::{
    parse_s3nomi_commit_headers, resolve_206_total_object_size, validate_non_empty_bucket,
    HeadObjectResult, PutObjectResult, RangeObjectResult, S3NOMI_REQUIRED_CORS_EXPOSE_HEADERS,
};
use super::xml::{
    format_complete_multipart_upload_xml, parse_complete_multipart_upload_xml,
    parse_initiate_multipart_upload_xml, parse_s3_error_xml,
};
use super::S3HttpClient;
use crate::errors::S3nomiError;
#[cfg(not(target_arch = "wasm32"))]
use crate::errors::S3nomiErrorCode;
use crate::s3_utils::{normalize_etag, normalize_object_key, object_path, sha256_hex, uri_encode};
use std::time::Duration;
#[cfg(not(target_arch = "wasm32"))]
use zeroize::Zeroizing;

const MAX_S3_ERROR_BODY_BYTES: usize = 64 * 1024;

impl S3HttpClient {
    pub fn put_object(
        &self,
        bucket: &str,
        key: &str,
        payload: impl Into<bytes::Bytes>,
        is_sync: bool,
    ) -> Result<PutObjectResult, S3nomiError> {
        self.put_object_advanced(bucket, key, payload.into(), is_sync)
    }

    pub fn put_object_advanced(
        &self,
        bucket: &str,
        key: &str,
        payload_bytes: bytes::Bytes,
        is_sync: bool,
    ) -> Result<PutObjectResult, S3nomiError> {
        self.put_object_with_options(bucket, key, payload_bytes, is_sync, false)
    }

    /// Uploads a single-part S3 object (`PUT /{bucket}/{key}`), pairing `x-s3nomi-standalone: true`
    /// with `x-s3nomi-sync: true` whenever `standalone` is requested (`35.1`).
    pub fn put_object_with_options(
        &self,
        bucket: &str,
        key: &str,
        payload_bytes: bytes::Bytes,
        is_sync: bool,
        standalone: bool,
    ) -> Result<PutObjectResult, S3nomiError> {
        validate_non_empty_bucket(bucket)?;
        let clean_key = normalize_object_key(key);
        let payload_len = payload_bytes.len() as u64;
        let path = object_path(bucket, clean_key);
        let url = format!("{}{}", self.endpoint, path);
        let is_folder_marker = clean_key.ends_with('/');
        let effective_standalone = standalone && !is_folder_marker;
        let effective_sync = is_sync || effective_standalone;

        let mut extra_headers = vec![("content-type", "application/octet-stream")];
        if effective_sync {
            extra_headers.push(("x-s3nomi-sync", "true"));
        }
        if effective_standalone {
            extra_headers.push(("x-s3nomi-standalone", "true"));
        }
        if is_folder_marker {
            extra_headers.push(("x-amz-meta-x-amz-key", "folder-marker"));
            extra_headers.push(("x-amz-meta-x-amz-key-v2", "folder-marker"));
        } else {
            extra_headers.push(("x-amz-meta-x-amz-key", "chacha20-poly1305"));
            extra_headers.push(("x-amz-meta-x-amz-key-v2", "chacha20-poly1305"));
        }

        let payload_hash = sha256_hex(&payload_bytes);
        let req_timeout = self.upload_timeout_for(payload_len, effective_sync);
        let client = self.http_client()?;

        self.execute_with_retry(
            "S3 PUT",
            6,
            |_| {
                let headers = self.sign_request_with_payload_hash(
                    "PUT",
                    &path,
                    "",
                    &extra_headers,
                    &payload_hash,
                    None,
                );
                client
                    .put(&url)
                    .headers(headers)
                    .body(payload_bytes.clone())
                    .timeout(req_timeout)
                    .send()
            },
            |attempt, max_attempts, resp| {
                let status = resp.status();
                if status.is_success() {
                    let commit_hdrs = parse_s3nomi_commit_headers(resp.headers());
                    let _ = resp.bytes();
                    return RetryDecision::Done(commit_hdrs.into_put_result(
                        clean_key,
                        effective_sync,
                        effective_standalone,
                        payload_len,
                        None,
                    ));
                }

                let resp_headers = resp.headers().clone();
                let err_text = read_bounded_error_text(resp, MAX_S3_ERROR_BODY_BYTES);
                if let Some(spooled) = Self::try_downgrade_sync_commit_timeout(
                    effective_sync,
                    effective_standalone,
                    status.as_u16(),
                    &resp_headers,
                    &err_text,
                    clean_key,
                    payload_len,
                ) {
                    return RetryDecision::Done(spooled);
                }

                if Self::is_slow_down_response(status.as_u16(), &err_text) && attempt < max_attempts
                {
                    return RetryDecision::Retry;
                }

                RetryDecision::Fail(Self::classify_s3_http_error("S3 PUT", status, &err_text))
            },
        )
    }

    /// Initiates an S3 Multipart Upload (`POST /{bucket}/{key}?uploads=`) carrying S3nomi CSE metadata.
    pub fn create_multipart_upload(&self, bucket: &str, key: &str) -> Result<String, S3nomiError> {
        self.create_multipart_upload_with_options(bucket, key, false)
    }

    /// Initiates an S3 Multipart Upload (`POST /{bucket}/{key}?uploads=`), pairing
    /// `x-s3nomi-standalone: true` with `x-s3nomi-sync: true` when `standalone` is requested (`35.1`).
    pub fn create_multipart_upload_with_options(
        &self,
        bucket: &str,
        key: &str,
        standalone: bool,
    ) -> Result<String, S3nomiError> {
        validate_non_empty_bucket(bucket)?;
        let clean_key = normalize_object_key(key);
        let path = object_path(bucket, clean_key);
        let query = "uploads=";
        let url = format!("{}{}?{}", self.endpoint, path, query);
        let effective_standalone = standalone && !clean_key.ends_with('/');
        let mut extra_headers = vec![
            ("content-type", "application/octet-stream"),
            ("x-amz-meta-x-amz-key", "chacha20-poly1305"),
            ("x-amz-meta-x-amz-key-v2", "chacha20-poly1305"),
        ];
        if effective_standalone {
            extra_headers.push(("x-s3nomi-sync", "true"));
            extra_headers.push(("x-s3nomi-standalone", "true"));
        }
        let client = self.http_client()?;

        let xml = self.execute_with_retry(
            "S3 CreateMultipartUpload",
            4,
            |_| {
                let headers = self.sign_request("POST", &path, query, &extra_headers, &[], None);
                client
                    .post(&url)
                    .headers(headers)
                    .timeout(self.control_plane_timeout)
                    .send()
            },
            |attempt, max_attempts, resp| {
                let status = resp.status();
                if status.is_success() {
                    return read_bounded_utf8_lossy_checked(
                        resp,
                        attempt,
                        max_attempts,
                        "S3 CreateMultipartUpload",
                        "Failed reading CreateMultipartUpload response",
                    );
                }
                let err_text = read_bounded_error_text(resp, MAX_S3_ERROR_BODY_BYTES);
                if Self::is_slow_down_response(status.as_u16(), &err_text) && attempt < max_attempts
                {
                    return RetryDecision::Retry;
                }
                RetryDecision::Fail(Self::classify_s3_http_error(
                    "S3 CreateMultipartUpload",
                    status,
                    &err_text,
                ))
            },
        )?;

        parse_initiate_multipart_upload_xml(&xml)
    }

    /// Uploads a single encrypted multipart frame (`PUT /{bucket}/{key}?partNumber=N&uploadId=ID`),
    /// returning the part's normalized `ETag`.
    pub fn upload_part(
        &self,
        bucket: &str,
        key: &str,
        upload_id: &str,
        part_number: i32,
        part_bytes: bytes::Bytes,
    ) -> Result<String, S3nomiError> {
        if !(1..=10_000).contains(&part_number) {
            return Err(S3nomiError::internal(format!(
                "Invalid multipart partNumber {part_number} (expected 1..=10000)"
            )));
        }
        if upload_id.trim().is_empty() {
            return Err(S3nomiError::internal("Multipart uploadId cannot be empty"));
        }
        validate_non_empty_bucket(bucket)?;
        let clean_key = normalize_object_key(key);
        let path = object_path(bucket, clean_key);
        // Sorted canonical query parameters: `partNumber` < `uploadId`
        let query = format!(
            "partNumber={}&uploadId={}",
            part_number,
            uri_encode(upload_id.trim(), false)
        );
        let url = format!("{}{}?{}", self.endpoint, path, query);
        let payload_hash = sha256_hex(&part_bytes);
        let req_timeout = self.upload_timeout_for(part_bytes.len() as u64, false);
        let client = self.http_client()?;

        self.execute_with_retry(
            "S3 UploadPart",
            6,
            |_| {
                let headers = self.sign_request_with_payload_hash(
                    "PUT",
                    &path,
                    &query,
                    &[("content-type", "application/octet-stream")],
                    &payload_hash,
                    None,
                );
                client
                    .put(&url)
                    .headers(headers)
                    .body(part_bytes.clone())
                    .timeout(req_timeout)
                    .send()
            },
            |attempt, max_attempts, resp| {
                let status = resp.status();
                if status.is_success() {
                    let etag = normalize_etag(
                        resp.headers()
                            .get("etag")
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or(""),
                    );
                    let _ = resp.bytes();
                    if etag.is_empty() {
                        return RetryDecision::Fail(S3nomiError::cors_header_missing(format!(
                            "S3 UploadPart succeeded without an ETag header \
                             (on Web, ensure your S3nomi reverse proxy exposes ETag via \
                             Access-Control-Expose-Headers: {S3NOMI_REQUIRED_CORS_EXPOSE_HEADERS})"
                        )));
                    }
                    return RetryDecision::Done(etag);
                }
                let err_text = read_bounded_error_text(resp, MAX_S3_ERROR_BODY_BYTES);
                if Self::is_slow_down_response(status.as_u16(), &err_text) && attempt < max_attempts
                {
                    return RetryDecision::Retry;
                }
                RetryDecision::Fail(Self::classify_s3_http_error(
                    &format!("S3 UploadPart (part {})", part_number),
                    status,
                    &err_text,
                ))
            },
        )
    }

    /// Finalizes a multipart upload (`POST /{bucket}/{key}?uploadId=ID`), honoring `is_sync`
    /// (`x-s3nomi-sync: true`) and returning committed or spooled S3nomi durability metadata.
    pub fn complete_multipart_upload(
        &self,
        bucket: &str,
        key: &str,
        upload_id: &str,
        parts: &[(i32, String)],
        is_sync: bool,
        total_wire_bytes: u64,
    ) -> Result<PutObjectResult, S3nomiError> {
        self.complete_multipart_upload_with_options(
            bucket,
            key,
            upload_id,
            parts,
            is_sync,
            false,
            total_wire_bytes,
        )
    }

    /// Finalizes a multipart upload (`POST /{bucket}/{key}?uploadId=ID`), honoring `is_sync` and
    /// `standalone` (`x-s3nomi-standalone: true` paired with `x-s3nomi-sync: true`) (`35.1`).
    #[allow(clippy::too_many_arguments)]
    pub fn complete_multipart_upload_with_options(
        &self,
        bucket: &str,
        key: &str,
        upload_id: &str,
        parts: &[(i32, String)],
        is_sync: bool,
        standalone: bool,
        total_wire_bytes: u64,
    ) -> Result<PutObjectResult, S3nomiError> {
        if parts.is_empty() {
            return Err(S3nomiError::internal(
                "CompleteMultipartUpload requires at least one uploaded part",
            ));
        }
        if upload_id.trim().is_empty() {
            return Err(S3nomiError::internal("Multipart uploadId cannot be empty"));
        }
        validate_non_empty_bucket(bucket)?;
        let clean_key = normalize_object_key(key);
        let path = object_path(bucket, clean_key);
        let query = format!("uploadId={}", uri_encode(upload_id.trim(), false));
        let url = format!("{}{}?{}", self.endpoint, path, query);
        let effective_standalone = standalone && !clean_key.ends_with('/');
        let effective_sync = is_sync || effective_standalone;

        let xml_body = bytes::Bytes::from(format_complete_multipart_upload_xml(parts));
        let payload_hash = sha256_hex(&xml_body);
        let mut extra_headers = vec![("content-type", "application/xml")];
        if effective_sync {
            extra_headers.push(("x-s3nomi-sync", "true"));
        }
        if effective_standalone {
            extra_headers.push(("x-s3nomi-standalone", "true"));
        }
        let req_timeout = self.upload_timeout_for(total_wire_bytes, effective_sync);
        let client = self.http_client()?;

        // `32.3`, `32.13`: set when the `POST ?uploadId=` bytes were provably handed to the
        // gateway — either response headers arrived (`Ok(resp)`), a `send()` failed with a
        // NON-connect transport error (post-dispatch read/write timeout or dropped socket), or
        // the `wasm32` transport reports a post-`xhr.send()` drop (`post_dispatched()`), so the
        // commit verdict is INDETERMINATE.
        let post_dispatched = std::sync::atomic::AtomicBool::new(false);
        let last_attempt_definitive_reject = std::sync::atomic::AtomicBool::new(false);
        let result = self.execute_with_retry(
            "S3 CompleteMultipartUpload",
            4,
            |_| {
                last_attempt_definitive_reject.store(false, std::sync::atomic::Ordering::Relaxed);
                let headers = self.sign_request_with_payload_hash(
                    "POST",
                    &path,
                    &query,
                    &extra_headers,
                    &payload_hash,
                    None,
                );
                let sent = client
                    .post(&url)
                    .headers(headers)
                    .body(xml_body.clone())
                    .timeout(req_timeout)
                    .send();
                match sent.as_ref() {
                    // `200 OK` headers arrived: the commit may already have been applied even
                    // if the XML body read then drops mid-stream (`32.13`). A DEFINITIVE
                    // non-success status (`400 InvalidPart`, etc.) is a server verdict, not an
                    // indeterminate dispatch, so it must NOT mark post-dispatch here.
                    Ok(resp) if resp.status().is_success() => {
                        post_dispatched.store(true, std::sync::atomic::Ordering::Relaxed)
                    }
                    Err(e)
                        if !e.is_connect()
                            || crate::s3_client::transport_error_post_dispatched(e) =>
                    {
                        post_dispatched.store(true, std::sync::atomic::Ordering::Relaxed)
                    }
                    _ => {}
                }
                sent
            },
            |attempt, max_attempts, resp| {
                let status = resp.status();
                if status.is_success() {
                    let commit_hdrs = parse_s3nomi_commit_headers(resp.headers());
                    let body_str = match read_bounded_utf8_lossy_checked(
                        resp,
                        attempt,
                        max_attempts,
                        "S3 CompleteMultipartUpload",
                        "Failed reading CompleteMultipartUpload XML",
                    ) {
                        RetryDecision::Done(s) => s,
                        RetryDecision::Retry => return RetryDecision::Retry,
                        RetryDecision::Fail(e) => return RetryDecision::Fail(e),
                    };
                    let xml_etag = match parse_complete_multipart_upload_xml(&body_str) {
                        Ok(t) => t,
                        Err(e) => return RetryDecision::Fail(e),
                    };
                    return RetryDecision::Done(commit_hdrs.into_put_result(
                        clean_key,
                        effective_sync,
                        effective_standalone,
                        total_wire_bytes,
                        Some(xml_etag),
                    ));
                }

                let resp_headers = resp.headers().clone();
                let err_text = read_bounded_error_text(resp, MAX_S3_ERROR_BODY_BYTES);
                if let Some(spooled) = Self::try_downgrade_sync_commit_timeout(
                    effective_sync,
                    effective_standalone,
                    status.as_u16(),
                    &resp_headers,
                    &err_text,
                    clean_key,
                    total_wire_bytes,
                ) {
                    return RetryDecision::Done(spooled);
                }
                // `32.3`: a proxy `502`/`504` after the `POST ?uploadId=` was delivered is
                // INDETERMINATE — the gateway may already have (or still be) assembling and
                // committing the object. Reconcile via `HeadObject` before failing; NEVER let a
                // blind retry/abort destroy up to ~80 GiB of committed parts.
                if Self::is_indeterminate_commit_status(status.as_u16()) {
                    if let Some(reconciled) = self.reconcile_indeterminate_commit(
                        bucket,
                        clean_key,
                        total_wire_bytes,
                        parts,
                        effective_standalone,
                    ) {
                        return RetryDecision::Done(reconciled);
                    }
                    return RetryDecision::Fail(Self::mark_indeterminate_commit_error(
                        Self::classify_s3_http_error(
                            "S3 CompleteMultipartUpload",
                            status,
                            &err_text,
                        ),
                    ));
                }
                if Self::is_slow_down_response(status.as_u16(), &err_text) && attempt < max_attempts
                {
                    return RetryDecision::Retry;
                }
                // A `404 NoSuchUpload` after an earlier post-dispatch drop means Attempt 1 may
                // have already consumed & committed `uploadId`, so keep `post_dispatched` active
                // to reconcile via `HeadObject`. Any OTHER non-indeterminate, non-`SlowDown`
                // HTTP failure (`400 InvalidPart`, `403 AccessDenied`, `400 MalformedXML`, etc.)
                // is a DEFINITIVE server rejection of the upload and MUST allow `MultipartAbortGuard`
                // to clean up `.part` spool files instead of stranding ~80 GiB (`32.13`).
                if status.as_u16() != 404 {
                    last_attempt_definitive_reject
                        .store(true, std::sync::atomic::Ordering::Relaxed);
                }
                RetryDecision::Fail(Self::classify_s3_http_error(
                    "S3 CompleteMultipartUpload",
                    status,
                    &err_text,
                ))
            },
        );
        // `32.3`: a transport error (or `404 NoSuchUpload` race) AFTER an earlier `POST ?uploadId=`
        // was dispatched is INDETERMINATE unless the final attempt received a definitive server
        // rejection (`!last_attempt_definitive_reject`). Reconcile via `HeadObject`; if the object
        // is not provably materialized, mark the error so callers suppress `AbortMultipartUpload`.
        if let Err(err) = result.as_ref() {
            if post_dispatched.load(std::sync::atomic::Ordering::Relaxed)
                && !last_attempt_definitive_reject.load(std::sync::atomic::Ordering::Relaxed)
                && !matches!(err.code, crate::errors::S3nomiErrorCode::Cancelled)
                && !Self::is_indeterminate_commit_error(err)
            {
                if let Some(reconciled) = self.reconcile_indeterminate_commit(
                    bucket,
                    clean_key,
                    total_wire_bytes,
                    parts,
                    effective_standalone,
                ) {
                    return Ok(reconciled);
                }
                return Err(Self::mark_indeterminate_commit_error(result.unwrap_err()));
            }
        }
        result
    }

    /// Best-effort `AbortMultipartUpload` (`DELETE /{bucket}/{key}?uploadId=ID`) that executes
    /// EVEN WHEN `self.is_cancelled()` is true so user cancellations and failed uploads clean up
    /// orphaned `.part` spool files on the gateway.
    pub fn abort_multipart_upload(
        &self,
        bucket: &str,
        key: &str,
        upload_id: &str,
    ) -> Result<(), S3nomiError> {
        if upload_id.trim().is_empty() {
            return Ok(());
        }
        self.ensure_secure_transport()?;
        validate_non_empty_bucket(bucket)?;
        let clean_key = normalize_object_key(key);
        let path = object_path(bucket, clean_key);
        let query = format!("uploadId={}", uri_encode(upload_id.trim(), false));
        let url = format!("{}{}?{}", self.endpoint, path, query);
        let abort_timeout = self.control_plane_timeout.min(Duration::from_secs(10));
        let client = self.http_client()?;

        for attempt in 1..=2u32 {
            let headers = self.sign_request("DELETE", &path, &query, &[], &[], None);
            match client
                .delete(&url)
                .headers(headers)
                .timeout(abort_timeout)
                .send()
            {
                Ok(resp) => {
                    let status_code = resp.status();
                    let status = status_code.as_u16();
                    let err_text = read_bounded_error_text(resp, MAX_S3_ERROR_BODY_BYTES);
                    if (200..300).contains(&status) || status == 404 {
                        return Ok(());
                    }
                    if attempt == 2 {
                        let classified = Self::classify_s3_http_error(
                            "S3 AbortMultipartUpload",
                            status_code,
                            &err_text,
                        );
                        return Err(S3nomiError::new(
                            classified.code,
                            format!("S3 AbortMultipartUpload returned status {status}"),
                        ));
                    }
                }
                Err(e) => {
                    if let Some(sec_err) = super::retry::extract_transport_security_error_for_endpoint(
                        &e,
                        self.is_strict_pq_transport(),
                    ) {
                        return Err(sec_err);
                    }
                    if attempt == 2 {
                        return Err(S3nomiError::internal(format!(
                            "S3 AbortMultipartUpload failed: {e}"
                        )));
                    }
                }
            }
        }
        Ok(())
    }

    /// Fetches a bounded byte range `[start..=end_inclusive]` (`Range: bytes=start-end`) with an
    /// optional `If-Match` precondition so mid-download overwrites fail immediately with `412`.
    pub fn get_object_range(
        &self,
        bucket: &str,
        key: &str,
        start: u64,
        end_inclusive: u64,
        if_match_etag: Option<&str>,
    ) -> Result<RangeObjectResult, S3nomiError> {
        if end_inclusive < start {
            return Err(S3nomiError::internal(format!(
                "Invalid byte range {start}..={end_inclusive}"
            )));
        }
        let max_slice = end_inclusive.saturating_sub(start).saturating_add(1);
        if max_slice > BUFFERED_OBJECT_LIMIT {
            return Err(S3nomiError::object_too_large_for_buffer(format!(
                "Requested Range slice ({max_slice} bytes) exceeds limit {BUFFERED_OBJECT_LIMIT}"
            )));
        }
        validate_non_empty_bucket(bucket)?;
        let clean_key = normalize_object_key(key);
        let path = object_path(bucket, clean_key);
        let url = format!("{}{}", self.endpoint, path);
        let range_val = format!("bytes={start}-{end_inclusive}");
        let quoted_if_match = if_match_etag
            .map(str::trim)
            .filter(|e| !e.is_empty())
            .map(|e| {
                if e.starts_with('"') && e.ends_with('"') {
                    e.to_string()
                } else {
                    format!("\"{}\"", e.trim_matches('"'))
                }
            });
        let req_timeout = self.download_timeout_for(max_slice);
        let client = self.http_client()?;

        self.execute_with_retry(
            "S3 GET Range",
            4,
            |_| {
                let headers = self.build_range_request_headers(
                    &path,
                    &range_val,
                    quoted_if_match.as_deref(),
                );
                client
                    .get(&url)
                    .headers(headers)
                    .timeout(req_timeout)
                    .send()
            },
            |attempt, max_attempts, resp| {
                let status = resp.status();
                if status.as_u16() == 412 {
                    let err_text = read_bounded_error_text(resp, MAX_S3_ERROR_BODY_BYTES);
                    return RetryDecision::Fail(S3nomiError::internal(format!(
                        "Object '{clean_key}' changed concurrently during streaming download (412 Precondition Failed): {err_text}"
                    )));
                }
                if status.as_u16() == 206 {
                    let resp_headers = resp.headers().clone();
                    let etag = normalize_etag(
                        resp_headers
                            .get("etag")
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or(""),
                    );
                    let buf = match read_bounded_body_checked(
                        resp,
                        attempt,
                        max_attempts,
                        max_slice,
                        16 << 20,
                        "Failed reading Range body",
                        |declared, cap| match declared {
                            Some(len) => format!(
                                "Range response slice ({len} bytes) exceeds requested limit {cap}"
                            ),
                            None => format!(
                                "Range response slice exceeds requested limit {cap} bytes"
                            ),
                        },
                    ) {
                        RetryDecision::Done(b) => b,
                        RetryDecision::Retry => return RetryDecision::Retry,
                        RetryDecision::Fail(e) => return RetryDecision::Fail(e),
                    };
                    let total_object_size = match resolve_206_total_object_size(
                        &resp_headers,
                        start,
                        buf.len() as u64,
                        cfg!(target_arch = "wasm32"),
                    ) {
                        Ok(total) => total,
                        Err(cors_err) => return RetryDecision::Fail(cors_err),
                    };
                    return RetryDecision::Done(RangeObjectResult {
                        bytes: buf,
                        total_object_size,
                        etag,
                    });
                }
                if status.as_u16() == 200 {
                    // Fallback if a lightweight test server ignores Range and returns 200 OK full body
                    let etag = normalize_etag(
                        resp.headers()
                            .get("etag")
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or(""),
                    );
                    let mut full = match read_bounded_body_checked(
                        resp,
                        attempt,
                        max_attempts,
                        BUFFERED_OBJECT_LIMIT,
                        16 << 20,
                        "Failed reading GET body",
                        |declared, cap| match declared {
                            Some(len) => format!(
                                "Object too large to buffer in memory ({len} bytes, limit {cap})"
                            ),
                            None => {
                                format!("Object too large to buffer in memory (limit {cap} bytes)")
                            }
                        },
                    ) {
                        RetryDecision::Done(b) => b,
                        RetryDecision::Retry => return RetryDecision::Retry,
                        RetryDecision::Fail(e) => return RetryDecision::Fail(e),
                    };
                    let total_len = full.len() as u64;
                    if start >= total_len {
                        return RetryDecision::Fail(S3nomiError::internal(format!(
                            "Range start {start} exceeds object size {total_len}"
                        )));
                    }
                    let slice_end = (end_inclusive.saturating_add(1)).min(total_len) as usize;
                    // In-place range extraction (`32.1`): `full` is a local owned `Vec<u8>` of up
                    // to `BUFFERED_OBJECT_LIMIT` (64 MiB on `wasm32`). Allocating a *second*
                    // `sliced` buffer (even fallibly) doubles the simultaneous live footprint to
                    // 2x on the shared 256 MiB WASM heap. `copy_within` + `truncate` shifts the
                    // requested window to offset 0 and releases the tail with zero new allocation,
                    // keeping peak at 1x while transferring ownership of `full` out of this scope.
                    full.copy_within(start as usize..slice_end, 0);
                    // Scrub the shifted-out tail before truncating (`32.1` zeroize rule for
                    // in-place compaction) so object-body remnants never remain in spare
                    // capacity once `full` is handed out and later dropped.
                    zeroize::Zeroize::zeroize(&mut full[slice_end - start as usize..]);
                    full.truncate(slice_end - start as usize);
                    return RetryDecision::Done(RangeObjectResult {
                        bytes: full,
                        total_object_size: total_len,
                        etag,
                    });
                }

                let err_text = read_bounded_error_text(resp, MAX_S3_ERROR_BODY_BYTES);
                if Self::is_slow_down_response(status.as_u16(), &err_text) && attempt < max_attempts
                {
                    return RetryDecision::Retry;
                }
                RetryDecision::Fail(Self::classify_s3_http_error(
                    "S3 GET Range",
                    status,
                    &err_text,
                ))
            },
        )
    }

    /// Streams and authenticates a v3 encrypted S3 object directly into `part_file` on Native
    /// targets with bounded single-chunk (~8 MiB) memory. On transient network retry, rewinds
    /// and truncates `part_file` to byte 0 before re-streaming.
    #[cfg(not(target_arch = "wasm32"))]
    pub fn stream_v3_object_to_file(
        &self,
        bucket: &str,
        key: &str,
        expected_size_bytes: u64,
        master_key: [u8; 32],
        part_file: &mut std::fs::File,
    ) -> Result<u64, S3nomiError> {
        use std::io::{Seek, SeekFrom};

        validate_non_empty_bucket(bucket)?;
        let clean_key = normalize_object_key(key);
        let path = object_path(bucket, clean_key);
        let url = format!("{}{}", self.endpoint, path);
        let req_timeout = self.download_timeout_for(expected_size_bytes);
        let key_guard = Zeroizing::new(master_key);
        let client = self.http_client()?;

        self.execute_with_retry(
            "S3 GET stream",
            4,
            |_| {
                let headers = self.sign_request("GET", &path, "", &[], &[], None);
                client
                    .get(&url)
                    .headers(headers)
                    .timeout(req_timeout)
                    .send()
            },
            |attempt, max_attempts, resp| {
                let status = resp.status();
                if status.is_success() {
                    if let Err(e) = part_file
                        .set_len(0)
                        .and_then(|()| part_file.seek(SeekFrom::Start(0)).map(|_| ()))
                    {
                        return RetryDecision::Fail(S3nomiError::internal(format!(
                            "Failed resetting download part file: {e}"
                        )));
                    }
                    let declared = resp.content_length();
                    return match crate::crypto_v3::decrypt_v3_reader_to_writer(
                        resp,
                        part_file,
                        *key_guard,
                        declared,
                        Some(&self.cancel_flag),
                    ) {
                        Ok(plain_bytes) => RetryDecision::Done(plain_bytes),
                        Err(e) => {
                            let retryable_io = e.code == S3nomiErrorCode::StreamInterrupted
                                && !self.is_cancelled();
                            if retryable_io && attempt < max_attempts {
                                RetryDecision::Retry
                            } else {
                                RetryDecision::Fail(
                                    e.with_prefix(format!("Failed to decrypt '{clean_key}'")),
                                )
                            }
                        }
                    };
                }

                let err_text = read_bounded_error_text(resp, MAX_S3_ERROR_BODY_BYTES);
                if Self::is_slow_down_response(status.as_u16(), &err_text) && attempt < max_attempts
                {
                    return RetryDecision::Retry;
                }
                RetryDecision::Fail(Self::classify_s3_http_error("S3 GET", status, &err_text))
            },
        )
    }

    /// Streams raw S3 object ciphertext verbatim into `part_file` on Native targets (`34.4`
    /// explicit `"Download Raw Ciphertext"` HTTP gateway fallback when an object is `"spooled"`
    /// or UDP is blocked), verifying single-part 64-hex BLAKE3 `ETag` (when available) prior to
    /// returning so `AtomicPartFile` never commits tampered bytes.
    #[cfg(not(target_arch = "wasm32"))]
    pub fn stream_raw_object_to_file(
        &self,
        bucket: &str,
        key: &str,
        expected_size_bytes: u64,
        expected_etag_hint: Option<&str>,
        part_file: &mut std::fs::File,
    ) -> Result<u64, S3nomiError> {
        use std::io::{Read, Seek, SeekFrom, Write};
        use zeroize::Zeroize;

        validate_non_empty_bucket(bucket)?;
        let clean_key = normalize_object_key(key);
        let path = object_path(bucket, clean_key);
        let url = format!("{}{}", self.endpoint, path);
        let req_timeout = self.download_timeout_for(expected_size_bytes);
        let client = self.http_client()?;

        self.execute_with_retry(
            "S3 GET raw stream",
            4,
            |_| {
                let headers = self.sign_request("GET", &path, "", &[], &[], None);
                client
                    .get(&url)
                    .headers(headers)
                    .timeout(req_timeout)
                    .send()
            },
            |attempt, max_attempts, mut resp| {
                let status = resp.status();
                if status.is_success() {
                    if let Err(e) = part_file
                        .set_len(0)
                        .and_then(|()| part_file.seek(SeekFrom::Start(0)).map(|_| ()))
                    {
                        return RetryDecision::Fail(S3nomiError::internal(format!(
                            "Failed resetting raw download part file: {e}"
                        )));
                    }
                    let declared = resp.content_length();
                    let resp_etag = normalize_etag(
                        resp.headers()
                            .get("etag")
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or(""),
                    );
                    let effective_etag = if !resp_etag.is_empty() {
                        Some(resp_etag.as_str())
                    } else {
                        expected_etag_hint.filter(|s| !normalize_etag(s).is_empty())
                    };

                    let mut hasher = blake3::Hasher::new();
                    let mut raw_buf = Vec::new();
                    if raw_buf.try_reserve_exact(64 * 1024).is_err() {
                        return RetryDecision::Fail(S3nomiError::object_too_large_for_buffer(
                            "Unable to reserve 64 KiB read buffer for raw download stream",
                        ));
                    }
                    raw_buf.resize(64 * 1024, 0);
                    let mut buf = Zeroizing::new(raw_buf);
                    let mut total_written: u64 = 0;

                    loop {
                        if self.is_cancelled() {
                            hasher.zeroize();
                            return RetryDecision::Fail(S3nomiError::cancelled());
                        }
                        match resp.read(&mut buf[..]) {
                            Ok(0) => break,
                            Ok(n) => {
                                hasher.update(&buf[..n]);
                                if let Err(e) = part_file.write_all(&buf[..n]) {
                                    hasher.zeroize();
                                    return RetryDecision::Fail(S3nomiError::internal(format!(
                                        "Failed writing raw stream chunk for '{clean_key}': {e}"
                                    )));
                                }
                                total_written = total_written.saturating_add(n as u64);
                            }
                            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                            Err(e) => {
                                hasher.zeroize();
                                if !self.is_cancelled() && attempt < max_attempts {
                                    return RetryDecision::Retry;
                                }
                                return RetryDecision::Fail(S3nomiError::stream_interrupted(
                                    format!("Raw download stream interrupted for '{clean_key}': {e}"),
                                ));
                            }
                        }
                    }

                    if let Some(exp) = declared {
                        if total_written != exp {
                            hasher.zeroize();
                            if !self.is_cancelled() && attempt < max_attempts {
                                return RetryDecision::Retry;
                            }
                            return RetryDecision::Fail(S3nomiError::stream_interrupted(format!(
                                "Truncated raw response stream for '{clean_key}': read {total_written} of {exp} expected bytes"
                            )));
                        }
                    }

                    let digest = hasher.finalize();
                    let mut actual_blake3 = *digest.as_bytes();
                    hasher.zeroize();
                    let verify_res = crate::oob_read::verify_raw_ciphertext_blake3_etag(
                        effective_etag,
                        &actual_blake3,
                    );
                    actual_blake3.zeroize();
                    if let Err(e) = verify_res {
                        return RetryDecision::Fail(e);
                    }
                    return RetryDecision::Done(total_written);
                }

                let err_text = read_bounded_error_text(resp, MAX_S3_ERROR_BODY_BYTES);
                if Self::is_slow_down_response(status.as_u16(), &err_text) && attempt < max_attempts
                {
                    return RetryDecision::Retry;
                }
                RetryDecision::Fail(Self::classify_s3_http_error("S3 GET", status, &err_text))
            },
        )
    }

    pub fn head_object(&self, bucket: &str, key: &str) -> Result<HeadObjectResult, S3nomiError> {
        validate_non_empty_bucket(bucket)?;
        let clean_key = normalize_object_key(key);
        let path = object_path(bucket, clean_key);
        let url = format!("{}{}", self.endpoint, path);
        let client = self.http_client()?;

        self.execute_with_retry(
            "S3 HEAD",
            4,
            |_| {
                let headers = self.sign_request("HEAD", &path, "", &[], &[], None);
                client
                    .head(&url)
                    .headers(headers)
                    .timeout(self.control_plane_timeout)
                    .send()
            },
            |attempt, max_attempts, resp| {
                let status = resp.status();
                if status.is_success() {
                    let resp_headers = resp.headers().clone();
                    let commit_hdrs = parse_s3nomi_commit_headers(&resp_headers);
                    let content_length = resp_headers
                        .get("content-length")
                        .and_then(|v| v.to_str().ok())
                        .and_then(|s| s.trim().parse::<u64>().ok());
                    let _ = resp.bytes();
                    return RetryDecision::Done(
                        commit_hdrs.into_head_result(clean_key, content_length),
                    );
                }

                let err_text = read_bounded_error_text(resp, MAX_S3_ERROR_BODY_BYTES);
                if Self::is_slow_down_response(status.as_u16(), &err_text) && attempt < max_attempts
                {
                    return RetryDecision::Retry;
                }
                RetryDecision::Fail(Self::classify_s3_http_error("S3 HEAD", status, &err_text))
            },
        )
    }

    /// Reconciles an INDETERMINATE post-`CompleteMultipartUpload` outcome (`32.3`): after a
    /// proxy `502`/`504` or post-dispatch transport timeout the client cannot know whether the
    /// gateway assembled and committed (or is still committing) the object. Probes
    /// `head_object(bucket, clean_key)` and only accepts the object as committed/spooled when
    /// BOTH its declared wire size (`Content-Length`, falling back to `x-amz-meta-file-length`)
    /// equals `total_wire_bytes` AND its `ETag` equals the composite multipart identity
    /// `composite_multipart_etag(parts)` the gateway derives from the exact part `ETag`s this
    /// client submitted (`<blake3_hex>-<part_count>`, mirroring the gateway's
    /// `compute_composite_multipart_etag`). Size alone is ambiguous under routine same-size
    /// overwrites: a stale object of identical length must NEVER be mistaken for this write.
    /// Returns a `PutObjectResult` carrying the `ETag`, `x-amz-meta-datamap` (or `"spooled"`),
    /// and batch coordinates on proof, or `None` when the `HEAD` fails (`404`/timeout) or the
    /// size/identity does not match — the upload outcome then stays unknown and callers MUST
    /// suppress `AbortMultipartUpload` (`32.3`).
    fn reconcile_indeterminate_commit(
        &self,
        bucket: &str,
        clean_key: &str,
        total_wire_bytes: u64,
        parts: &[(i32, String)],
        requested_standalone: bool,
    ) -> Option<PutObjectResult> {
        let head = self.head_object(bucket, clean_key).ok()?;
        let declared_size = head.content_length.unwrap_or(head.file_length);
        if declared_size != total_wire_bytes {
            return None;
        }
        // Prove THIS write, not mere existence: the observed object ETag must equal the
        // composite identity derived from the part ETags this client committed.
        let expected_etag = crate::s3_utils::composite_multipart_etag(parts);
        if normalize_etag(&head.etag).to_ascii_lowercase() != expected_etag {
            return None;
        }
        let datamap = head.data_map.trim();
        let is_standalone = head.batch_offset == 0
            && !clean_key.ends_with('/')
            && (head.is_standalone || requested_standalone);
        Some(PutObjectResult {
            key: clean_key.to_string(),
            etag: head.etag,
            data_map: if datamap.is_empty() {
                crate::s3_utils::SPOOLED_DATAMAP.to_string()
            } else {
                datamap.to_string()
            },
            batch_offset: head.batch_offset,
            file_length: if head.file_length > 0 {
                head.file_length
            } else {
                total_wire_bytes
            },
            is_standalone,
        })
    }

    pub fn get_object(&self, bucket: &str, key: &str) -> Result<Vec<u8>, S3nomiError> {
        self.get_object_with_size_hint(bucket, key, 0)
    }

    /// Fetches an S3 object up to `max_bytes`, returning `Ok(None)` when the bucket or key
    /// does not exist (`404 NoSuchKey` / `404 NoSuchBucket`) instead of failing.
    pub fn get_object_optional(
        &self,
        bucket: &str,
        key: &str,
        max_bytes: u64,
    ) -> Result<Option<Vec<u8>>, S3nomiError> {
        validate_non_empty_bucket(bucket)?;
        let clean_key = normalize_object_key(key);
        let path = object_path(bucket, clean_key);
        let url = format!("{}{}", self.endpoint, path);
        let cap = max_bytes.clamp(1, BUFFERED_OBJECT_LIMIT);
        let client = self.http_client()?;

        self.execute_with_retry(
            "S3 GET optional",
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
                if status.as_u16() == 404 {
                    let _ = resp.bytes();
                    return RetryDecision::Done(None);
                }
                if status.is_success() {
                    return match read_bounded_body_checked(
                        resp,
                        attempt,
                        max_attempts,
                        cap,
                        64 << 10,
                        "Failed to read response body",
                        |declared, limit| match declared {
                            Some(len) => format!(
                                "Object '{clean_key}' exceeds maximum expected size ({len} > {limit} bytes)"
                            ),
                            None => format!(
                                "Object '{clean_key}' exceeds maximum expected size ({limit} bytes)"
                            ),
                        },
                    ) {
                        RetryDecision::Done(buf) => RetryDecision::Done(Some(buf)),
                        RetryDecision::Retry => RetryDecision::Retry,
                        RetryDecision::Fail(err) => RetryDecision::Fail(err),
                    };
                }

                let err_text = read_bounded_error_text(resp, MAX_S3_ERROR_BODY_BYTES);
                if parse_s3_error_xml(&err_text).is_some_and(|x| {
                    matches!(x.code.as_str(), "NoSuchBucket" | "NoSuchKey" | "NotFound")
                }) {
                    return RetryDecision::Done(None);
                }
                if Self::is_slow_down_response(status.as_u16(), &err_text) && attempt < max_attempts
                {
                    return RetryDecision::Retry;
                }
                RetryDecision::Fail(Self::classify_s3_http_error("S3 GET", status, &err_text))
            },
        )
    }

    pub fn get_object_with_size_hint(
        &self,
        bucket: &str,
        key: &str,
        expected_size_bytes: u64,
    ) -> Result<Vec<u8>, S3nomiError> {
        self.get_object_with_etag_and_size_hint(bucket, key, expected_size_bytes)
            .map(|(bytes, _)| bytes)
    }

    pub fn get_object_with_etag_and_size_hint(
        &self,
        bucket: &str,
        key: &str,
        expected_size_bytes: u64,
    ) -> Result<(Vec<u8>, String), S3nomiError> {
        validate_non_empty_bucket(bucket)?;
        let clean_key = normalize_object_key(key);
        let path = object_path(bucket, clean_key);
        let url = format!("{}{}", self.endpoint, path);
        let req_timeout = self.download_timeout_for(expected_size_bytes);
        let client = self.http_client()?;

        self.execute_with_retry(
            "S3 GET",
            4,
            |_| {
                let headers = self.sign_request("GET", &path, "", &[], &[], None);
                client
                    .get(&url)
                    .headers(headers)
                    .timeout(req_timeout)
                    .send()
            },
            |attempt, max_attempts, resp| {
                let status = resp.status();
                if status.is_success() {
                    let etag = normalize_etag(
                        resp.headers()
                            .get("etag")
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or(""),
                    );
                    return match read_bounded_body_checked(
                        resp,
                        attempt,
                        max_attempts,
                        BUFFERED_OBJECT_LIMIT,
                        64 << 20,
                        "Failed to read response body",
                        |declared, limit| match declared {
                            Some(len) => format!(
                                "Object too large to buffer in memory ({len} bytes, limit {limit})"
                            ),
                            None => {
                                format!(
                                    "Object too large to buffer in memory (limit {limit} bytes)"
                                )
                            }
                        },
                    ) {
                        RetryDecision::Done(buf) => RetryDecision::Done((buf, etag)),
                        RetryDecision::Retry => RetryDecision::Retry,
                        RetryDecision::Fail(err) => RetryDecision::Fail(err),
                    };
                }

                let err_text = read_bounded_error_text(resp, MAX_S3_ERROR_BODY_BYTES);
                if Self::is_slow_down_response(status.as_u16(), &err_text) && attempt < max_attempts
                {
                    return RetryDecision::Retry;
                }
                RetryDecision::Fail(Self::classify_s3_http_error("S3 GET", status, &err_text))
            },
        )
    }
}
