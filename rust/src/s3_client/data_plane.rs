use super::retry::{
    read_bounded_body_checked, read_bounded_error_text, read_bounded_utf8_lossy_checked,
    RetryDecision, BUFFERED_OBJECT_LIMIT,
};
use super::types::{
    parse_s3nomi_commit_headers, resolve_206_total_object_size, validate_non_empty_bucket,
    BucketDataMapPolicyMode, HeadObjectResult, PutObjectResult, RangeObjectResult,
    DATAMAP_PUBKEY_HEADER, S3NOMI_REQUIRED_CORS_EXPOSE_HEADERS,
};
use super::xml::{
    format_complete_multipart_upload_xml, parse_complete_multipart_upload_xml,
    parse_initiate_multipart_upload_xml, parse_s3_error_xml,
};
use super::{cached_bucket_datamap_policy, record_bucket_datamap_policy, S3HttpClient};
use crate::crypto_v3::{
    derive_object_path_bind_tag_hex, ENVELOPE_HEADER_LEN, ENVELOPE_MAGIC_V3, HEADER_S3N_BIND,
};
use crate::errors::{S3nomiError, S3nomiErrorCode};
use crate::s3_utils::{
    is_reserved_vault_sentinel_key, normalize_bucket_name, normalize_etag, normalize_object_key,
    object_path, reject_reserved_vault_sentinel_key, sha256_hex, uri_encode,
};
use std::collections::BTreeMap;
use std::time::Duration;
use zeroize::{Zeroize, Zeroizing};

const MAX_S3_ERROR_BODY_BYTES: usize = 64 * 1024;

/// Conditional write precondition for atomic S3 sentinel updates (`If-Match` / `If-None-Match`, `38.1`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ConditionalPutPrecondition<'a> {
    None,
    IfNoneMatchAny,
    IfMatch(&'a str),
}

/// Outcome of a conditional `PutObject` operation (`38.1`).
#[derive(Clone, Debug)]
pub enum ConditionalPutOutcome {
    Applied(PutObjectResult),
    PreconditionFailed,
}

#[cfg(not(target_arch = "wasm32"))]
struct HeaderVerifyReader<'a, R, F> {
    inner: R,
    verify: &'a F,
    resp_s3n_bind: Option<String>,
    header_buf: [u8; ENVELOPE_HEADER_LEN],
    header_filled: usize,
    header_pos: usize,
    checked: bool,
    verify_err: Option<S3nomiError>,
}

#[cfg(not(target_arch = "wasm32"))]
impl<'a, R: std::io::Read, F> std::io::Read for HeaderVerifyReader<'a, R, F>
where
    F: Fn(Option<&str>, &[u8; ENVELOPE_HEADER_LEN]) -> Result<(), S3nomiError>,
{
    fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
        if out.is_empty() {
            return Ok(0);
        }
        if !self.checked {
            while self.header_filled < ENVELOPE_HEADER_LEN {
                match self.inner.read(&mut self.header_buf[self.header_filled..]) {
                    Ok(0) => break,
                    Ok(n) => self.header_filled += n,
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(e) => return Err(e),
                }
            }
            self.checked = true;
            if self.header_filled == ENVELOPE_HEADER_LEN
                && self.header_buf.starts_with(&ENVELOPE_MAGIC_V3)
            {
                if let Err(err) = (self.verify)(self.resp_s3n_bind.as_deref(), &self.header_buf) {
                    let msg = err.message.clone();
                    self.verify_err = Some(err);
                    return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, msg));
                }
            }
        }
        if self.header_pos < self.header_filled {
            let n = (self.header_filled - self.header_pos).min(out.len());
            out[..n].copy_from_slice(&self.header_buf[self.header_pos..self.header_pos + n]);
            self.header_pos += n;
            return Ok(n);
        }
        self.inner.read(out)
    }
}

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
        self.put_object_with_options_and_bind(bucket, key, payload_bytes, is_sync, standalone, None)
    }

    /// Uploads a single-part S3 object (`PUT /{bucket}/{key}`) with an optional `x-amz-meta-s3n-bind`
    /// cryptographic path-binding tag (`38.1`).
    pub fn put_object_with_options_and_bind(
        &self,
        bucket: &str,
        key: &str,
        payload_bytes: bytes::Bytes,
        is_sync: bool,
        standalone: bool,
        s3n_bind_hex: Option<&str>,
    ) -> Result<PutObjectResult, S3nomiError> {
        match self.put_object_conditional(
            bucket,
            key,
            payload_bytes,
            is_sync,
            standalone,
            s3n_bind_hex,
            ConditionalPutPrecondition::None,
        )? {
            ConditionalPutOutcome::Applied(res) => Ok(res),
            ConditionalPutOutcome::PreconditionFailed => Err(S3nomiError::internal(
                "Unexpected 412 PreconditionFailed on unconditional PUT",
            )),
        }
    }

    /// Executes a `PUT /{bucket}/{key}` with optional `If-Match` / `If-None-Match: *` headers
    /// (`38.1` `.s3nomi-vault-epoch.v3` CAS writes), returning `Ok(None)` on `412 PreconditionFailed`.
    #[allow(clippy::too_many_arguments)]
    pub fn put_object_with_precondition(
        &self,
        bucket: &str,
        key: &str,
        payload_bytes: bytes::Bytes,
        is_sync: bool,
        standalone: bool,
        s3n_bind_hex: Option<&str>,
        if_match_etag: Option<&str>,
        if_none_match_any: bool,
    ) -> Result<Option<PutObjectResult>, S3nomiError> {
        let precondition = if if_none_match_any {
            ConditionalPutPrecondition::IfNoneMatchAny
        } else if let Some(etag) = if_match_etag {
            ConditionalPutPrecondition::IfMatch(etag)
        } else {
            ConditionalPutPrecondition::None
        };
        match self.put_object_conditional(
            bucket,
            key,
            payload_bytes,
            is_sync,
            standalone,
            s3n_bind_hex,
            precondition,
        )? {
            ConditionalPutOutcome::Applied(res) => Ok(Some(res)),
            ConditionalPutOutcome::PreconditionFailed => Ok(None),
        }
    }

    /// Executes a `PUT /{bucket}/{key}` with optional `If-Match` / `If-None-Match` precondition
    /// headers (`38.1` `.s3nomi-vault-epoch.v3` CAS updates) and `x-amz-meta-s3n-bind`.
    #[allow(clippy::too_many_arguments)]
    pub fn put_object_conditional(
        &self,
        bucket: &str,
        key: &str,
        payload_bytes: bytes::Bytes,
        is_sync: bool,
        standalone: bool,
        s3n_bind_hex: Option<&str>,
        precondition: ConditionalPutPrecondition<'_>,
    ) -> Result<ConditionalPutOutcome, S3nomiError> {
        self.put_object_conditional_with_metadata(
            bucket,
            key,
            payload_bytes,
            is_sync,
            standalone,
            s3n_bind_hex,
            precondition,
            None,
            &[],
            false,
        )
    }

    /// Uploads a raw already-encrypted ciphertext object (e.g. `.age`, `.gpg`, `rclone`) with
    /// `x-s3nomi-sync: true` and `x-s3nomi-standalone: true`, preserving the original
    /// `Content-Type` and user `x-amz-meta-*` headers without wrapping or asserting `S3N\x03`.
    pub fn put_raw_ciphertext_standalone_with_metadata(
        &self,
        bucket: &str,
        key: &str,
        raw_ciphertext: bytes::Bytes,
        content_type: Option<&str>,
        user_metadata: &BTreeMap<String, String>,
    ) -> Result<PutObjectResult, S3nomiError> {
        let meta_pairs: Vec<(&str, &str)> = user_metadata
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect();
        match self.put_object_conditional_with_metadata(
            bucket,
            key,
            raw_ciphertext,
            true,
            true,
            None,
            ConditionalPutPrecondition::None,
            content_type,
            &meta_pairs,
            true,
        )? {
            ConditionalPutOutcome::Applied(res) => Ok(res),
            ConditionalPutOutcome::PreconditionFailed => Err(S3nomiError::internal(
                "Unexpected 412 PreconditionFailed on raw standalone PUT",
            )),
        }
    }

    fn effective_datamap_pubkey_for_bucket(&self, bucket: &str) -> Option<&str> {
        let clean_bucket = normalize_bucket_name(bucket);
        if !clean_bucket.is_empty() {
            match cached_bucket_datamap_policy(&self.endpoint, &self.access_key, clean_bucket) {
                Some(BucketDataMapPolicyMode::Unconfigured) => return None,
                Some(BucketDataMapPolicyMode::GatewayInterop) if !self.datamap_pubkey_explicit => {
                    return None;
                }
                _ => {}
            }
        }
        self.datamap_pubkey.as_deref().filter(|s| !s.is_empty())
    }

    fn should_fallback_unconfigured_after_data_plane_409(
        &self,
        bucket: &str,
        err: &S3nomiError,
    ) -> bool {
        if err.code != S3nomiErrorCode::AlreadyExists {
            return false;
        }
        let clean_bucket = normalize_bucket_name(bucket);
        if self
            .effective_datamap_pubkey_for_bucket(clean_bucket)
            .is_none()
        {
            return false;
        }
        if clean_bucket.is_empty()
            || cached_bucket_datamap_policy(&self.endpoint, &self.access_key, clean_bucket)
                .is_some()
        {
            return false;
        }
        if !matches!(
            super::control_plane::parse_structured_http_error_prefix(&err.message),
            Some((409, Some("BucketDataMapPolicyConflict") | None))
        ) || !err.message.contains("BucketDataMapPolicyConflict")
            || !err.message.contains("non-empty bucket")
        {
            return false;
        }
        match self.get_bucket_datamap_policy(clean_bucket) {
            Ok(pol) if pol.mode == BucketDataMapPolicyMode::Unconfigured => {
                record_bucket_datamap_policy(
                    &self.endpoint,
                    &self.access_key,
                    clean_bucket,
                    BucketDataMapPolicyMode::Unconfigured,
                );
                true
            }
            Err(pe)
                if pe.code == S3nomiErrorCode::InvalidBucketName
                    && !crate::s3_utils::is_strict_dns_datamap_bucket_name(clean_bucket) =>
            {
                record_bucket_datamap_policy(
                    &self.endpoint,
                    &self.access_key,
                    clean_bucket,
                    BucketDataMapPolicyMode::Unconfigured,
                );
                true
            }
            _ => false,
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn put_object_conditional_with_metadata(
        &self,
        bucket: &str,
        key: &str,
        payload_bytes: bytes::Bytes,
        is_sync: bool,
        standalone: bool,
        s3n_bind_hex: Option<&str>,
        precondition: ConditionalPutPrecondition<'_>,
        content_type_override: Option<&str>,
        extra_user_metadata: &[(&str, &str)],
        preserve_external_encryption_meta: bool,
    ) -> Result<ConditionalPutOutcome, S3nomiError> {
        let retry_payload = payload_bytes.clone();
        let res = self.put_object_conditional_with_metadata_once(
            bucket,
            key,
            payload_bytes,
            is_sync,
            standalone,
            s3n_bind_hex,
            precondition.clone(),
            content_type_override,
            extra_user_metadata,
            preserve_external_encryption_meta,
        );
        match res {
            Err(ref err)
                if !preserve_external_encryption_meta
                    && self.should_fallback_unconfigured_after_data_plane_409(bucket, err) =>
            {
                self.clone()
                    .with_datamap_pubkey(None)
                    .put_object_conditional_with_metadata_once(
                        bucket,
                        key,
                        retry_payload,
                        is_sync,
                        standalone,
                        s3n_bind_hex,
                        precondition,
                        content_type_override,
                        extra_user_metadata,
                        preserve_external_encryption_meta,
                    )
            }
            other => other,
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn put_object_conditional_with_metadata_once(
        &self,
        bucket: &str,
        key: &str,
        payload_bytes: bytes::Bytes,
        is_sync: bool,
        standalone: bool,
        s3n_bind_hex: Option<&str>,
        precondition: ConditionalPutPrecondition<'_>,
        content_type_override: Option<&str>,
        extra_user_metadata: &[(&str, &str)],
        preserve_external_encryption_meta: bool,
    ) -> Result<ConditionalPutOutcome, S3nomiError> {
        validate_non_empty_bucket(bucket)?;
        let clean_key = normalize_object_key(key);
        let payload_len = payload_bytes.len() as u64;
        let path = object_path(bucket, clean_key);
        let url = format!("{}{}", self.endpoint, path);
        let is_folder_marker = clean_key.ends_with('/');
        let is_sentinel = is_reserved_vault_sentinel_key(clean_key);
        let effective_standalone = standalone && !is_folder_marker && !is_sentinel;
        let effective_sync = is_sync || effective_standalone;

        let effective_ct = content_type_override
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("application/octet-stream");
        let mut extra_headers: Vec<(&str, String)> =
            vec![("content-type", effective_ct.to_string())];
        if effective_sync {
            extra_headers.push(("x-s3nomi-sync", "true".to_string()));
        }
        if effective_standalone {
            extra_headers.push(("x-s3nomi-standalone", "true".to_string()));
        }
        if preserve_external_encryption_meta {
            for (k, v) in extra_user_metadata {
                let lower = k.trim().to_ascii_lowercase();
                if lower.starts_with("x-amz-meta-")
                    && !matches!(
                        lower.as_str(),
                        "x-amz-meta-datamap"
                            | "x-amz-meta-batch-offset"
                            | "x-amz-meta-file-length"
                            | "x-amz-meta-s3n-bind"
                            | "x-amz-meta-standalone"
                    )
                {
                    extra_headers.push((k, v.trim().to_string()));
                }
            }
        } else if is_folder_marker {
            extra_headers.push(("x-amz-meta-x-amz-key", "folder-marker".to_string()));
            extra_headers.push(("x-amz-meta-x-amz-key-v2", "folder-marker".to_string()));
        } else {
            extra_headers.push(("x-amz-meta-x-amz-key", "chacha20-poly1305".to_string()));
            extra_headers.push(("x-amz-meta-x-amz-key-v2", "chacha20-poly1305".to_string()));
        }
        if !is_folder_marker && !is_sentinel {
            if let Some(bind_tag) = s3n_bind_hex.map(str::trim).filter(|s| !s.is_empty()) {
                extra_headers.push((HEADER_S3N_BIND, bind_tag.to_string()));
            }
        }
        if !preserve_external_encryption_meta {
            if let Some(ref err_msg) = self.datamap_pubkey_error {
                return Err(S3nomiError::internal(err_msg.clone()));
            }
            if let Some(pk) = self.effective_datamap_pubkey_for_bucket(bucket) {
                extra_headers.push((DATAMAP_PUBKEY_HEADER, pk.to_string()));
            }
        }
        match precondition {
            ConditionalPutPrecondition::None => {}
            ConditionalPutPrecondition::IfNoneMatchAny => {
                extra_headers.push(("if-none-match", "*".to_string()));
            }
            ConditionalPutPrecondition::IfMatch(etag) => {
                if etag.trim() == "*" {
                    extra_headers.push(("if-match", "*".to_string()));
                } else {
                    let clean = normalize_etag(etag);
                    extra_headers.push(("if-match", format!("\"{clean}\"")));
                }
            }
        }
        let header_refs: Vec<(&str, &str)> = extra_headers
            .iter()
            .map(|(k, v)| (*k, v.as_str()))
            .collect();

        let payload_hash = sha256_hex(&payload_bytes);
        let req_timeout = self.upload_timeout_for(payload_len, effective_sync);
        let client = self.http_client()?;
        let mut timeout_retries = 0u32;

        self.execute_with_retry(
            "S3 PUT",
            6,
            |_| {
                let headers = self.sign_request_with_payload_hash(
                    "PUT",
                    &path,
                    "",
                    &header_refs,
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
                    return RetryDecision::Done(ConditionalPutOutcome::Applied(
                        commit_hdrs.into_put_result(
                            clean_key,
                            effective_sync,
                            effective_standalone,
                            payload_len,
                            None,
                        ),
                    ));
                }

                let resp_headers = resp.headers().clone();
                let err_text = read_bounded_error_text(resp, MAX_S3_ERROR_BODY_BYTES);
                if status.as_u16() == 412
                    || parse_s3_error_xml(&err_text)
                        .is_some_and(|x| x.code.eq_ignore_ascii_case("PreconditionFailed"))
                {
                    return RetryDecision::Done(ConditionalPutOutcome::PreconditionFailed);
                }
                if let Some(spooled) = Self::try_downgrade_sync_commit_timeout(
                    effective_sync,
                    effective_standalone,
                    status.as_u16(),
                    &resp_headers,
                    &err_text,
                    clean_key,
                    payload_len,
                ) {
                    return RetryDecision::Done(ConditionalPutOutcome::Applied(spooled));
                }

                if Self::is_slow_down_response(status.as_u16(), &err_text) && attempt < max_attempts
                {
                    return RetryDecision::Retry;
                }
                if Self::is_retryable_upload_timeout_response(
                    status.as_u16(),
                    &resp_headers,
                    &err_text,
                ) && timeout_retries < 3
                    && attempt < max_attempts
                {
                    timeout_retries += 1;
                    return RetryDecision::Retry;
                }

                RetryDecision::Fail(Self::classify_s3_http_error_with_headers(
                    "S3 PUT",
                    status,
                    &resp_headers,
                    &err_text,
                ))
            },
        )
    }

    /// Initiates an S3 Multipart Upload (`POST /{bucket}/{key}?uploads=`) carrying s3nomi CSE metadata.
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
        self.create_multipart_upload_with_options_and_bind(bucket, key, standalone, None)
    }

    /// Initiates an S3 Multipart Upload (`POST /{bucket}/{key}?uploads=`), attaching
    /// `x-amz-meta-s3n-bind` upfront from `StreamEncryptorV3::header_bytes()` (`38.1`).
    pub fn create_multipart_upload_with_options_and_bind(
        &self,
        bucket: &str,
        key: &str,
        standalone: bool,
        s3n_bind_hex: Option<&str>,
    ) -> Result<String, S3nomiError> {
        match self.create_multipart_upload_with_options_and_bind_once(
            bucket,
            key,
            standalone,
            s3n_bind_hex,
        ) {
            Err(ref err) if self.should_fallback_unconfigured_after_data_plane_409(bucket, err) => {
                self.clone()
                    .with_datamap_pubkey(None)
                    .create_multipart_upload_with_options_and_bind_once(
                        bucket,
                        key,
                        standalone,
                        s3n_bind_hex,
                    )
            }
            other => other,
        }
    }

    fn create_multipart_upload_with_options_and_bind_once(
        &self,
        bucket: &str,
        key: &str,
        standalone: bool,
        s3n_bind_hex: Option<&str>,
    ) -> Result<String, S3nomiError> {
        validate_non_empty_bucket(bucket)?;
        let clean_key = normalize_object_key(key);
        let path = object_path(bucket, clean_key);
        let query = "uploads=";
        let url = format!("{}{}?{}", self.endpoint, path, query);
        let is_folder_marker = clean_key.ends_with('/');
        let is_sentinel = is_reserved_vault_sentinel_key(clean_key);
        let effective_standalone = standalone && !is_folder_marker && !is_sentinel;
        let mut extra_headers = vec![
            ("content-type", "application/octet-stream"),
            ("x-amz-meta-x-amz-key", "chacha20-poly1305"),
            ("x-amz-meta-x-amz-key-v2", "chacha20-poly1305"),
        ];
        if effective_standalone {
            extra_headers.push(("x-s3nomi-sync", "true"));
            extra_headers.push(("x-s3nomi-standalone", "true"));
        }
        let clean_bind = (!is_folder_marker && !is_sentinel)
            .then(|| s3n_bind_hex.map(str::trim).filter(|s| !s.is_empty()))
            .flatten();
        if let Some(bind_tag) = clean_bind {
            extra_headers.push((HEADER_S3N_BIND, bind_tag));
        }
        if let Some(ref err_msg) = self.datamap_pubkey_error {
            return Err(S3nomiError::internal(err_msg.clone()));
        }
        if let Some(pk) = self.effective_datamap_pubkey_for_bucket(bucket) {
            extra_headers.push((DATAMAP_PUBKEY_HEADER, pk));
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
                let resp_headers = resp.headers().clone();
                let err_text = read_bounded_error_text(resp, MAX_S3_ERROR_BODY_BYTES);
                if Self::is_slow_down_response(status.as_u16(), &err_text) && attempt < max_attempts
                {
                    return RetryDecision::Retry;
                }
                RetryDecision::Fail(Self::classify_s3_http_error_with_headers(
                    "S3 CreateMultipartUpload",
                    status,
                    &resp_headers,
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
        let mut timeout_retries = 0u32;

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
                             (on Web, ensure your s3nomi reverse proxy exposes ETag via \
                             Access-Control-Expose-Headers: {S3NOMI_REQUIRED_CORS_EXPOSE_HEADERS})"
                        )));
                    }
                    return RetryDecision::Done(etag);
                }
                let resp_headers = resp.headers().clone();
                let err_text = read_bounded_error_text(resp, MAX_S3_ERROR_BODY_BYTES);
                if Self::is_slow_down_response(status.as_u16(), &err_text) && attempt < max_attempts
                {
                    return RetryDecision::Retry;
                }
                if Self::is_retryable_upload_timeout_response(
                    status.as_u16(),
                    &resp_headers,
                    &err_text,
                ) && timeout_retries < 3
                    && attempt < max_attempts
                {
                    timeout_retries += 1;
                    return RetryDecision::Retry;
                }
                RetryDecision::Fail(Self::classify_s3_http_error_with_headers(
                    &format!("S3 UploadPart (part {})", part_number),
                    status,
                    &resp_headers,
                    &err_text,
                ))
            },
        )
    }

    /// Finalizes a multipart upload (`POST /{bucket}/{key}?uploadId=ID`), honoring `is_sync`
    /// (`x-s3nomi-sync: true`) and returning committed or spooled s3nomi durability metadata.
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
                        Self::classify_s3_http_error_with_headers(
                            "S3 CompleteMultipartUpload",
                            status,
                            &resp_headers,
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
                RetryDecision::Fail(Self::classify_s3_http_error_with_headers(
                    "S3 CompleteMultipartUpload",
                    status,
                    &resp_headers,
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
                    self.record_advisory_headers_from_response(
                        "S3 AbortMultipartUpload",
                        status_code,
                        resp.headers(),
                    );
                    let resp_headers = resp.headers().clone();
                    let err_text = read_bounded_error_text(resp, MAX_S3_ERROR_BODY_BYTES);
                    if (200..300).contains(&status) || status == 404 {
                        return Ok(());
                    }
                    if attempt == 2 {
                        let classified = Self::classify_s3_http_error_with_headers(
                            "S3 AbortMultipartUpload",
                            status_code,
                            &resp_headers,
                            &err_text,
                        );
                        return Err(classified);
                    }
                }
                Err(e) => {
                    if let Some(sec_err) =
                        super::retry::extract_transport_security_error_for_endpoint(
                            &e,
                            self.is_strict_pq_transport(),
                        )
                    {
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
        self.get_object_range_with_bind(bucket, key, start, end_inclusive, if_match_etag)
            .map(|(res, _)| res)
    }

    pub fn get_object_range_with_bind(
        &self,
        bucket: &str,
        key: &str,
        start: u64,
        end_inclusive: u64,
        if_match_etag: Option<&str>,
    ) -> Result<(RangeObjectResult, Option<String>), S3nomiError> {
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
                    let resp_s3n_bind = parse_s3nomi_commit_headers(&resp_headers).s3n_bind;
                    return RetryDecision::Done((
                        RangeObjectResult {
                            bytes: buf,
                            total_object_size,
                            etag,
                        },
                        resp_s3n_bind,
                    ));
                }
                if status.as_u16() == 200 {
                    // Fallback if a lightweight test server ignores Range and returns 200 OK full body
                    let resp_headers = resp.headers().clone();
                    let etag = normalize_etag(
                        resp_headers
                            .get("etag")
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or(""),
                    );
                    let resp_s3n_bind = parse_s3nomi_commit_headers(&resp_headers).s3n_bind;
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
                    return RetryDecision::Done((
                        RangeObjectResult {
                            bytes: full,
                            total_object_size: total_len,
                            etag,
                        },
                        resp_s3n_bind,
                    ));
                }

                let resp_headers = resp.headers().clone();
                let err_text = read_bounded_error_text(resp, MAX_S3_ERROR_BODY_BYTES);
                if Self::is_slow_down_response(status.as_u16(), &err_text) && attempt < max_attempts
                {
                    return RetryDecision::Retry;
                }
                RetryDecision::Fail(Self::classify_s3_http_error_with_headers(
                    "S3 GET Range",
                    status,
                    &resp_headers,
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
        self.stream_v3_object_to_file_verified(
            bucket,
            key,
            expected_size_bytes,
            master_key,
            part_file,
            &|_, _| Ok(()),
        )
    }

    /// Streams and authenticates a v3 encrypted S3 object directly into `part_file` on Native
    /// targets while invoking `verify_header_bind(resp_s3n_bind, &header_32b)` on the leading
    /// `32 B` `EnvelopeHeaderV3` **before** writing any plaintext to `part_file` (`38.1`).
    #[cfg(not(target_arch = "wasm32"))]
    pub fn stream_v3_object_to_file_verified<F>(
        &self,
        bucket: &str,
        key: &str,
        expected_size_bytes: u64,
        master_key: [u8; 32],
        part_file: &mut std::fs::File,
        verify_header_bind: &F,
    ) -> Result<u64, S3nomiError>
    where
        F: Fn(Option<&str>, &[u8; ENVELOPE_HEADER_LEN]) -> Result<(), S3nomiError> + Sync,
    {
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
                    let resp_s3n_bind = parse_s3nomi_commit_headers(resp.headers()).s3n_bind;
                    let mut wrapped = HeaderVerifyReader {
                        inner: resp,
                        verify: verify_header_bind,
                        resp_s3n_bind,
                        header_buf: [0u8; ENVELOPE_HEADER_LEN],
                        header_filled: 0,
                        header_pos: 0,
                        checked: false,
                        verify_err: None,
                    };
                    return match crate::crypto_v3::decrypt_v3_reader_to_writer(
                        &mut wrapped,
                        part_file,
                        *key_guard,
                        declared,
                        Some(&self.cancel_flag),
                    ) {
                        Ok(plain_bytes) => RetryDecision::Done(plain_bytes),
                        Err(e) => {
                            if let Some(bind_err) = wrapped.verify_err.take() {
                                return RetryDecision::Fail(bind_err);
                            }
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

                let resp_headers = resp.headers().clone();
                let err_text = read_bounded_error_text(resp, MAX_S3_ERROR_BODY_BYTES);
                if Self::is_slow_down_response(status.as_u16(), &err_text) && attempt < max_attempts
                {
                    return RetryDecision::Retry;
                }
                RetryDecision::Fail(Self::classify_s3_http_error_with_headers(
                    "S3 GET",
                    status,
                    &resp_headers,
                    &err_text,
                ))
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

                let resp_headers = resp.headers().clone();
                let err_text = read_bounded_error_text(resp, MAX_S3_ERROR_BODY_BYTES);
                if Self::is_slow_down_response(status.as_u16(), &err_text) && attempt < max_attempts
                {
                    return RetryDecision::Retry;
                }
                RetryDecision::Fail(Self::classify_s3_http_error_with_headers(
                    "S3 GET",
                    status,
                    &resp_headers,
                    &err_text,
                ))
            },
        )
    }

    pub fn head_object(&self, bucket: &str, key: &str) -> Result<HeadObjectResult, S3nomiError> {
        self.head_object_with_user_metadata(bucket, key)
            .map(|(head, _)| head)
    }

    /// Executes `HEAD /{bucket}/{key}` returning parsed commit metadata alongside preserved user
    /// `x-amz-meta-*` headers for zero-copy `CopyObject` (`38.1`).
    pub fn head_object_with_user_metadata(
        &self,
        bucket: &str,
        key: &str,
    ) -> Result<(HeadObjectResult, BTreeMap<String, String>), S3nomiError> {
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
                    let content_type = resp_headers
                        .get("content-type")
                        .and_then(|v| v.to_str().ok())
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(ToString::to_string);
                    let mut user_meta = BTreeMap::new();
                    for (name, val) in resp_headers.iter() {
                        let lower = name.as_str().to_ascii_lowercase();
                        if lower.starts_with("x-amz-meta-")
                            && !matches!(
                                lower.as_str(),
                                "x-amz-meta-datamap"
                                    | "x-amz-meta-batch-offset"
                                    | "x-amz-meta-file-length"
                                    | "x-amz-meta-s3n-bind"
                                    | "x-amz-meta-standalone"
                            )
                        {
                            if let Ok(v) = val.to_str() {
                                user_meta.insert(lower, v.trim().to_string());
                            }
                        }
                    }
                    let _ = resp.bytes();
                    return RetryDecision::Done((
                        commit_hdrs.into_head_result_with_content_type(
                            clean_key,
                            content_length,
                            content_type,
                        ),
                        user_meta,
                    ));
                }

                let resp_headers = resp.headers().clone();
                let err_text = read_bounded_error_text(resp, MAX_S3_ERROR_BODY_BYTES);
                if Self::is_slow_down_response(status.as_u16(), &err_text) && attempt < max_attempts
                {
                    return RetryDecision::Retry;
                }
                RetryDecision::Fail(Self::classify_s3_http_error_with_headers(
                    "S3 HEAD",
                    status,
                    &resp_headers,
                    &err_text,
                ))
            },
        )
    }

    fn read_sealed_source_header(
        &self,
        src_head: &HeadObjectResult,
        fallback_file_len: u64,
        key_guard: &[u8; 32],
    ) -> Result<Zeroizing<Vec<u8>>, S3nomiError> {
        #[cfg(not(target_arch = "wasm32"))]
        {
            let dm_json =
                crate::crypto_v3::open_tenant_sealed_datamap_v1(key_guard, &src_head.data_map)?;
            let dm_uri = Zeroizing::new(format!("autonomi://{}", dm_json.as_str()));
            let file_len = if src_head.file_length > 0 {
                src_head.file_length
            } else {
                fallback_file_len
            };
            let want = file_len.min(ENVELOPE_HEADER_LEN as u64);
            if want == 0 {
                return Ok(Zeroizing::new(Vec::new()));
            }
            let fetcher = crate::oob_read::HttpGatewayChunkFetcher::new(self.clone());
            let policy = crate::oob_read::OobRangeRetryPolicy::default();
            let cancel_flag = self.cancel_flag.clone();
            let batch_offset = src_head.batch_offset;
            crate::oob_read::block_on_oob(async move {
                crate::oob_read::fetch_oob_wire_range_async(
                    &dm_uri,
                    batch_offset,
                    file_len,
                    0..want,
                    &fetcher,
                    &policy,
                    Some(cancel_flag.as_ref()),
                )
                .await
            })
        }
        #[cfg(target_arch = "wasm32")]
        {
            let _ = (src_head, fallback_file_len, key_guard);
            Err(S3nomiError::internal(
                "Copying tenant-sealed objects via blind chunk unsealing is not supported on wasm32",
            ))
        }
    }

    /// Performs zero-copy server-side S3 `CopyObject` (`PUT /{dst_bucket}/{dst_key}` with
    /// `x-amz-copy-source` and `x-amz-metadata-directive: REPLACE`) (`38.1`).
    ///
    /// Fetches source `HeadObject` metadata + `32 B` `EnvelopeHeaderV3` (`Range: bytes=0-31` when
    /// `S3N\x03`, or unseals `s3dm1:` in RAM and reads the header via blind `/_s3nomi/chunks`
    /// with `0` `GetObject` calls when the source is tenant-sealed), verifies any existing source
    /// `x-amz-meta-s3n-bind` tag, recomputes `x-amz-meta-s3n-bind` for `(dst_bucket, dst_key)`,
    /// attaches `x-s3nomi-datamap-pubkey` when configured, and explicitly re-supplies
    /// `x-amz-meta-standalone` plus all preserved user `x-amz-meta-*` headers so `REPLACE` never
    /// strips standalone eligibility or user metadata.
    pub fn copy_object(
        &self,
        src_bucket: &str,
        src_key: &str,
        dst_bucket: &str,
        dst_key: &str,
        mut derived_key: [u8; 32],
    ) -> Result<PutObjectResult, S3nomiError> {
        let key_guard = Zeroizing::new(derived_key);
        derived_key.zeroize();

        if let Some(ref err_msg) = self.datamap_pubkey_error {
            return Err(S3nomiError::internal(err_msg.clone()));
        }

        validate_non_empty_bucket(src_bucket)?;
        validate_non_empty_bucket(dst_bucket)?;
        let clean_src_bucket = normalize_bucket_name(src_bucket);
        let clean_dst_bucket = normalize_bucket_name(dst_bucket);
        let src_clean_key = normalize_object_key(src_key);
        let dst_clean_key = normalize_object_key(dst_key);
        reject_reserved_vault_sentinel_key(src_clean_key)?;
        reject_reserved_vault_sentinel_key(dst_clean_key)?;

        let (src_head, user_meta) =
            self.head_object_with_user_metadata(clean_src_bucket, src_clean_key)?;
        let mut src_size = src_head
            .content_length
            .filter(|&len| len > 0)
            .unwrap_or(src_head.file_length);
        let mut dst_bind: Option<String> = None;
        let head_has_s3n_bind = src_head
            .s3n_bind
            .as_deref()
            .map(str::trim)
            .is_some_and(|s| !s.is_empty());

        let src_is_sealed = crate::s3_utils::is_tenant_sealed_datamap(&src_head.data_map);
        if !src_clean_key.ends_with('/') && !dst_clean_key.ends_with('/') {
            if src_is_sealed {
                src_size = src_size.max(src_head.file_length);
                let hdr_bytes = self.read_sealed_source_header(&src_head, src_size, &key_guard)?;
                if hdr_bytes.is_empty() {
                    if head_has_s3n_bind {
                        return Err(S3nomiError::server_object_swap_detected(format!(
                            "Source object '{src_clean_key}' in bucket '{clean_src_bucket}' carries x-amz-meta-s3n-bind on an empty payload"
                        )));
                    }
                } else if hdr_bytes.len() == ENVELOPE_HEADER_LEN
                    && hdr_bytes.starts_with(&ENVELOPE_MAGIC_V3)
                {
                    let mut hdr32 = [0u8; ENVELOPE_HEADER_LEN];
                    hdr32.copy_from_slice(&hdr_bytes[..ENVELOPE_HEADER_LEN]);
                    crate::transfer_engine::vault_epoch::verify_copy_source_s3n_bind_header(
                        &self.endpoint,
                        clean_src_bucket,
                        src_clean_key,
                        &hdr32,
                        src_head.s3n_bind.as_deref(),
                        None,
                        &key_guard,
                    )?;
                    dst_bind = Some(derive_object_path_bind_tag_hex(
                        &key_guard,
                        clean_dst_bucket,
                        dst_clean_key,
                        &hdr32,
                    ));
                } else if head_has_s3n_bind {
                    return Err(S3nomiError::server_object_swap_detected(format!(
                        "Source object '{src_clean_key}' in bucket '{clean_src_bucket}' carries x-amz-meta-s3n-bind without a valid S3N\\x03 envelope header"
                    )));
                }
            } else {
                let expected_etag = (!src_head.etag.is_empty()).then_some(src_head.etag.as_str());
                match self.get_object_range_with_bind(
                    clean_src_bucket,
                    src_clean_key,
                    0,
                    (ENVELOPE_HEADER_LEN - 1) as u64,
                    expected_etag,
                ) {
                    Ok((hdr_slice, range_bind)) => {
                        if hdr_slice.total_object_size > src_size {
                            src_size = hdr_slice.total_object_size;
                        }
                        let range_has_s3n_bind = range_bind
                            .as_deref()
                            .map(str::trim)
                            .is_some_and(|s| !s.is_empty());
                        if hdr_slice.bytes.len() == ENVELOPE_HEADER_LEN
                            && hdr_slice.bytes.starts_with(&ENVELOPE_MAGIC_V3)
                        {
                            let mut hdr32 = [0u8; ENVELOPE_HEADER_LEN];
                            hdr32.copy_from_slice(&hdr_slice.bytes[..ENVELOPE_HEADER_LEN]);
                            crate::transfer_engine::vault_epoch::verify_copy_source_s3n_bind_header(
                                &self.endpoint,
                                clean_src_bucket,
                                src_clean_key,
                                &hdr32,
                                src_head.s3n_bind.as_deref(),
                                range_bind.as_deref(),
                                &key_guard,
                            )?;
                            dst_bind = Some(derive_object_path_bind_tag_hex(
                                &key_guard,
                                clean_dst_bucket,
                                dst_clean_key,
                                &hdr32,
                            ));
                        } else if head_has_s3n_bind || range_has_s3n_bind {
                            return Err(S3nomiError::server_object_swap_detected(format!(
                                "Source object '{src_clean_key}' in bucket '{clean_src_bucket}' carries x-amz-meta-s3n-bind without a valid S3N\\x03 envelope header"
                            )));
                        }
                    }
                    Err(err) => {
                        let is_empty_range = err.message.contains("416")
                            || err.message.contains("InvalidRange")
                            || err.message.contains("Range start 0 exceeds object size 0");
                        if is_empty_range && !head_has_s3n_bind {
                            // Genuinely 0-byte non-v3 external object without x-amz-meta-s3n-bind.
                        } else if is_empty_range && head_has_s3n_bind {
                            return Err(S3nomiError::server_object_swap_detected(format!(
                                "Source object '{src_clean_key}' in bucket '{clean_src_bucket}' carries x-amz-meta-s3n-bind on an empty payload"
                            )));
                        } else {
                            return Err(err);
                        }
                    }
                }
            }
        }

        let copy_source = object_path(clean_src_bucket, src_clean_key);
        let dst_path = object_path(clean_dst_bucket, dst_clean_key);
        let url = format!("{}{}", self.endpoint, dst_path);
        let effective_standalone =
            src_head.is_standalone && src_head.batch_offset == 0 && !dst_clean_key.ends_with('/');

        let mut extra_headers: Vec<(&str, String)> = Vec::new();
        extra_headers.push(("x-amz-copy-source", copy_source));
        extra_headers.push(("x-amz-metadata-directive", "REPLACE".to_string()));
        for (k, v) in &user_meta {
            extra_headers.push((k.as_str(), v.clone()));
        }
        if effective_standalone {
            extra_headers.push(("x-amz-meta-standalone", "true".to_string()));
            extra_headers.push(("x-s3nomi-standalone", "true".to_string()));
        }
        if let Some(ref bind_tag) = dst_bind {
            extra_headers.push((HEADER_S3N_BIND, bind_tag.clone()));
        }
        let copy_pubkey = if src_is_sealed {
            self.datamap_pubkey.as_deref().filter(|s| !s.is_empty())
        } else {
            self.effective_datamap_pubkey_for_bucket(clean_dst_bucket)
        };
        if let Some(pk) = copy_pubkey {
            extra_headers.push((DATAMAP_PUBKEY_HEADER, pk.to_string()));
        }
        let res = self.execute_copy_object_put(
            &dst_path,
            &url,
            &extra_headers,
            dst_bucket,
            dst_clean_key,
            effective_standalone,
            src_size,
            &dst_bind,
        );
        match res {
            Err(ref err)
                if !src_is_sealed
                    && self.should_fallback_unconfigured_after_data_plane_409(
                        clean_dst_bucket,
                        err,
                    ) =>
            {
                let fallback_headers: Vec<(&str, String)> = extra_headers
                    .into_iter()
                    .filter(|(k, _)| *k != DATAMAP_PUBKEY_HEADER)
                    .collect();
                self.clone()
                    .with_datamap_pubkey(None)
                    .execute_copy_object_put(
                        &dst_path,
                        &url,
                        &fallback_headers,
                        dst_bucket,
                        dst_clean_key,
                        effective_standalone,
                        src_size,
                        &dst_bind,
                    )
            }
            other => other,
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn execute_copy_object_put(
        &self,
        dst_path: &str,
        url: &str,
        extra_headers: &[(&str, String)],
        dst_bucket: &str,
        dst_clean_key: &str,
        effective_standalone: bool,
        src_size: u64,
        dst_bind: &Option<String>,
    ) -> Result<PutObjectResult, S3nomiError> {
        let header_refs: Vec<(&str, &str)> = extra_headers
            .iter()
            .map(|(k, v)| (*k, v.as_str()))
            .collect();

        let client = self.http_client()?;
        let empty_hash = sha256_hex(&[]);
        self.execute_with_retry(
            "S3 CopyObject",
            4,
            |_| {
                let headers = self.sign_request_with_payload_hash(
                    "PUT",
                    dst_path,
                    "",
                    &header_refs,
                    &empty_hash,
                    None,
                );
                client
                    .put(url)
                    .headers(headers)
                    .timeout(self.control_plane_timeout)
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
                        "S3 CopyObject",
                        "Failed reading CopyObject response",
                    ) {
                        RetryDecision::Done(s) => s,
                        RetryDecision::Retry => return RetryDecision::Retry,
                        RetryDecision::Fail(e) => return RetryDecision::Fail(e),
                    };
                    let xml_etag = extract_xml_etag_tag(&body_str);
                    let mut out = commit_hdrs.into_put_result(
                        dst_clean_key,
                        false,
                        effective_standalone,
                        src_size,
                        xml_etag,
                    );
                    if out.s3n_bind.is_none() {
                        out.s3n_bind = dst_bind.clone();
                    }
                    crate::transfer_engine::vault_epoch::invalidate_object_s3n_binds_for_endpoint_key(
                        &self.endpoint,
                        dst_bucket,
                        dst_clean_key,
                    );
                    return RetryDecision::Done(out);
                }
                let resp_headers = resp.headers().clone();
                let err_text = read_bounded_error_text(resp, MAX_S3_ERROR_BODY_BYTES);
                if Self::is_slow_down_response(status.as_u16(), &err_text) && attempt < max_attempts
                {
                    return RetryDecision::Retry;
                }
                RetryDecision::Fail(Self::classify_s3_http_error_with_headers(
                    "S3 CopyObject",
                    status,
                    &resp_headers,
                    &err_text,
                ))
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
        let declared_size = head
            .content_length
            .filter(|&len| len > 0)
            .unwrap_or(head.file_length);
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
            s3n_bind: head.s3n_bind,
            is_devnet_gateway: head.is_devnet_gateway,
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
        self.get_object_optional_with_etag(bucket, key, max_bytes)
            .map(|opt| opt.map(|(bytes, _)| bytes))
    }

    /// Fetches an S3 object up to `max_bytes` along with its normalized `ETag` (for conditional
    /// `If-Match` updates such as `.s3nomi-vault-epoch.v3`), returning `Ok(None)` on `404`.
    pub fn get_object_optional_with_etag(
        &self,
        bucket: &str,
        key: &str,
        max_bytes: u64,
    ) -> Result<Option<(Vec<u8>, String)>, S3nomiError> {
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
                        RetryDecision::Done(buf) => RetryDecision::Done(Some((buf, etag))),
                        RetryDecision::Retry => RetryDecision::Retry,
                        RetryDecision::Fail(err) => RetryDecision::Fail(err),
                    };
                }

                let resp_headers = resp.headers().clone();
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
                RetryDecision::Fail(Self::classify_s3_http_error_with_headers(
                    "S3 GET",
                    status,
                    &resp_headers,
                    &err_text,
                ))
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
        self.get_object_with_metadata_and_size_hint(bucket, key, expected_size_bytes)
            .map(|(bytes, etag, _)| (bytes, etag))
    }

    pub fn get_object_with_metadata_and_size_hint(
        &self,
        bucket: &str,
        key: &str,
        expected_size_bytes: u64,
    ) -> Result<(Vec<u8>, String, Option<String>), S3nomiError> {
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
                    let resp_s3n_bind = parse_s3nomi_commit_headers(resp.headers()).s3n_bind;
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
                        RetryDecision::Done(buf) => RetryDecision::Done((buf, etag, resp_s3n_bind)),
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
                    "S3 GET",
                    status,
                    &resp_headers,
                    &err_text,
                ))
            },
        )
    }
}

fn extract_xml_etag_tag(xml: &str) -> Option<String> {
    let start_tag = "<ETag>";
    let end_tag = "</ETag>";
    let start = xml.find(start_tag)? + start_tag.len();
    let end = xml[start..].find(end_tag)? + start;
    let normalized = normalize_etag(&xml[start..end]);
    (!normalized.is_empty()).then_some(normalized)
}
