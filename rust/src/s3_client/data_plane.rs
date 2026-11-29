use super::retry::{
    read_bounded_body_checked, read_bounded_utf8_lossy_checked, RetryDecision,
    BUFFERED_OBJECT_LIMIT,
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
        validate_non_empty_bucket(bucket)?;
        let clean_key = normalize_object_key(key);
        let payload_len = payload_bytes.len() as u64;
        let path = object_path(bucket, clean_key);
        let url = format!("{}{}", self.endpoint, path);

        let mut extra_headers = vec![("content-type", "application/octet-stream")];
        if is_sync {
            extra_headers.push(("x-s3nomi-sync", "true"));
        }
        if clean_key.ends_with('/') {
            extra_headers.push(("x-amz-meta-x-amz-key", "folder-marker"));
            extra_headers.push(("x-amz-meta-x-amz-key-v2", "folder-marker"));
        } else {
            extra_headers.push(("x-amz-meta-x-amz-key", "chacha20-poly1305"));
            extra_headers.push(("x-amz-meta-x-amz-key-v2", "chacha20-poly1305"));
        }

        let payload_hash = sha256_hex(&payload_bytes);
        let req_timeout = self.upload_timeout_for(payload_len, is_sync);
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
                        is_sync,
                        payload_len,
                        None,
                    ));
                }

                let resp_headers = resp.headers().clone();
                let err_text = resp.text().unwrap_or_default();
                if let Some(spooled) = Self::try_downgrade_sync_commit_timeout(
                    is_sync,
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
        validate_non_empty_bucket(bucket)?;
        let clean_key = normalize_object_key(key);
        let path = object_path(bucket, clean_key);
        let query = "uploads=";
        let url = format!("{}{}?{}", self.endpoint, path, query);
        let extra_headers = [
            ("content-type", "application/octet-stream"),
            ("x-amz-meta-x-amz-key", "chacha20-poly1305"),
            ("x-amz-meta-x-amz-key-v2", "chacha20-poly1305"),
        ];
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
                let err_text = resp.text().unwrap_or_default();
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
                let err_text = resp.text().unwrap_or_default();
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

        let xml_body = bytes::Bytes::from(format_complete_multipart_upload_xml(parts));
        let payload_hash = sha256_hex(&xml_body);
        let mut extra_headers = vec![("content-type", "application/xml")];
        if is_sync {
            extra_headers.push(("x-s3nomi-sync", "true"));
        }
        let req_timeout = self.upload_timeout_for(total_wire_bytes, is_sync);
        let client = self.http_client()?;

        self.execute_with_retry(
            "S3 CompleteMultipartUpload",
            4,
            |_| {
                let headers = self.sign_request_with_payload_hash(
                    "POST",
                    &path,
                    &query,
                    &extra_headers,
                    &payload_hash,
                    None,
                );
                client
                    .post(&url)
                    .headers(headers)
                    .body(xml_body.clone())
                    .timeout(req_timeout)
                    .send()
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
                        is_sync,
                        total_wire_bytes,
                        Some(xml_etag),
                    ));
                }

                let resp_headers = resp.headers().clone();
                let err_text = resp.text().unwrap_or_default();
                if let Some(spooled) = Self::try_downgrade_sync_commit_timeout(
                    is_sync,
                    status.as_u16(),
                    &resp_headers,
                    &err_text,
                    clean_key,
                    total_wire_bytes,
                ) {
                    return RetryDecision::Done(spooled);
                }
                if Self::is_slow_down_response(status.as_u16(), &err_text) && attempt < max_attempts
                {
                    return RetryDecision::Retry;
                }
                RetryDecision::Fail(Self::classify_s3_http_error(
                    "S3 CompleteMultipartUpload",
                    status,
                    &err_text,
                ))
            },
        )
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
                    let err_text = resp.text().unwrap_or_default();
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
                    !cfg!(target_arch = "wasm32"),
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
                    let err_text = resp.text().unwrap_or_default();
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

                let err_text = resp.text().unwrap_or_default();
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

                let err_text = resp.text().unwrap_or_default();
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
                    let commit_hdrs = parse_s3nomi_commit_headers(resp.headers());
                    let _ = resp.bytes();
                    return RetryDecision::Done(commit_hdrs.into_head_result(clean_key));
                }

                let err_text = resp.text().unwrap_or_default();
                if Self::is_slow_down_response(status.as_u16(), &err_text) && attempt < max_attempts
                {
                    return RetryDecision::Retry;
                }
                RetryDecision::Fail(Self::classify_s3_http_error("S3 HEAD", status, &err_text))
            },
        )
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

                let err_text = resp.text().unwrap_or_default();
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
                    return read_bounded_body_checked(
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
                    );
                }

                let err_text = resp.text().unwrap_or_default();
                if Self::is_slow_down_response(status.as_u16(), &err_text) && attempt < max_attempts
                {
                    return RetryDecision::Retry;
                }
                RetryDecision::Fail(Self::classify_s3_http_error("S3 GET", status, &err_text))
            },
        )
    }
}
