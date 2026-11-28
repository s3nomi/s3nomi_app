use super::cancel::cancellable_sleep;
use super::types::{parse_s3nomi_commit_headers, PutObjectResult};
use super::xml::{classify_s3_xml_error_code, parse_s3_error_xml};
use super::{HttpResponse, HttpTransportError, S3HttpClient};
use crate::errors::{S3nomiError, S3nomiErrorCode};
use crate::s3_utils::{ensure_endpoint_secure_transport, SPOOLED_DATAMAP};
use crate::utc_time::now_unix_millis;
use reqwest::header::HeaderMap;
use std::io::Read;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

/// Hard cap on objects buffered in memory by `get_object` (1 GiB).
pub const MAX_OBJECT_BYTES: u64 = 1 << 30;

/// Hard cap on control-plane XML/JSON/metrics HTTP bodies buffered in memory (256 MiB).
pub const MAX_CONTROL_PLANE_BODY_BYTES: u64 = 256 << 20;

/// Default total wall-clock timeout for lightweight control-plane S3 requests
/// (`ListBuckets`, `ListObjectsV2`, `HeadObject`, `DeleteObject`, `GET /_s3nomi/manifest/{bucket}`).
pub const DEFAULT_CONTROL_PLANE_TIMEOUT: Duration = Duration::from_secs(30);

/// Default base wall-clock timeout for S3 object data transfers (`PutObject` and `GetObject`).
pub const DEFAULT_DATA_TRANSFER_TIMEOUT: Duration = Duration::from_secs(300);

/// Additional wall-clock allowance for synchronous `PutObject` (`x-s3nomi-sync: true`)
/// while waiting for the S3nomi gateway's decentralized Autonomi commit window.
pub const DEFAULT_SYNC_COMMIT_EXTRA_TIMEOUT: Duration = Duration::from_secs(120);

/// Default timeout for `/metrics` telemetry probes.
pub const DEFAULT_METRICS_TIMEOUT: Duration = Duration::from_secs(5);

/// Conservative minimum throughput floor (512 KiB/s) used to scale data-transfer
/// timeouts upward for large payloads so 100 MiB–1 GiB transfers do not abort mid-stream.
pub const MIN_TRANSFER_THROUGHPUT_BYTES_PER_SEC: u64 = 512 * 1024;

pub(crate) enum RetryDecision<T> {
    Done(T),
    Retry,
    Fail(S3nomiError),
}

/// Reads an HTTP response body up to `max_bytes`, bounding initial `Vec::with_capacity`
/// preallocation to `max_prealloc_bytes`, failing permanently with
/// `S3nomiErrorCode::ObjectTooLargeForBuffer` if `Content-Length` or streamed bytes exceed
/// `max_bytes`, and retrying (`StreamInterrupted` on final attempt) on I/O failure or when
/// received wire bytes are truncated below a declared `Content-Length`.
pub(crate) fn read_bounded_body_checked<F>(
    resp: HttpResponse,
    attempt: u32,
    max_attempts: u32,
    max_bytes: u64,
    max_prealloc_bytes: usize,
    read_err_prefix: &str,
    too_large_msg: F,
) -> RetryDecision<Vec<u8>>
where
    F: Fn(Option<u64>, u64) -> String,
{
    let declared = resp.content_length();
    if let Some(len) = declared {
        if len > max_bytes {
            return RetryDecision::Fail(S3nomiError::object_too_large_for_buffer(too_large_msg(
                Some(len),
                max_bytes,
            )));
        }
    }

    let prealloc = declared
        .unwrap_or(0)
        .min(max_bytes)
        .min(max_prealloc_bytes as u64) as usize;
    let mut buf = Vec::with_capacity(prealloc);

    match resp.take(max_bytes.saturating_add(1)).read_to_end(&mut buf) {
        Ok(_) => {
            if (buf.len() as u64) > max_bytes {
                return RetryDecision::Fail(S3nomiError::object_too_large_for_buffer(
                    too_large_msg(None, max_bytes),
                ));
            }
            if let Some(expected_len) = declared {
                if (buf.len() as u64) < expected_len {
                    if attempt < max_attempts {
                        return RetryDecision::Retry;
                    }
                    return RetryDecision::Fail(S3nomiError::stream_interrupted(format!(
                        "Incomplete response body: received {} of {} bytes",
                        buf.len(),
                        expected_len
                    )));
                }
            }
            RetryDecision::Done(buf)
        }
        Err(e) => {
            if attempt < max_attempts {
                RetryDecision::Retry
            } else {
                RetryDecision::Fail(S3nomiError::stream_interrupted(format!(
                    "{read_err_prefix}: {e}"
                )))
            }
        }
    }
}

/// Reads a bounded control-plane XML/JSON HTTP body, verifying wire `Content-Length`
/// completeness on raw bytes *before* lossy UTF-8 decoding (`1843`).
pub(crate) fn read_bounded_utf8_lossy_checked(
    resp: HttpResponse,
    attempt: u32,
    max_attempts: u32,
    op_label: &str,
    read_err_prefix: &str,
) -> RetryDecision<String> {
    match read_bounded_body_checked(
        resp,
        attempt,
        max_attempts,
        MAX_CONTROL_PLANE_BODY_BYTES,
        4 << 20,
        read_err_prefix,
        |declared, cap| match declared {
            Some(len) => format!("{op_label} response exceeds size limit ({len} > {cap} bytes)"),
            None => format!("{op_label} response exceeds size limit ({cap} bytes)"),
        },
    ) {
        RetryDecision::Done(raw_bytes) => {
            let text = match String::from_utf8(raw_bytes) {
                Ok(valid) => valid,
                Err(err) => String::from_utf8_lossy(err.as_bytes()).into_owned(),
            };
            RetryDecision::Done(text)
        }
        RetryDecision::Retry => RetryDecision::Retry,
        RetryDecision::Fail(err) => RetryDecision::Fail(err),
    }
}

struct BoundedResponseReader<'a> {
    inner: HttpResponse,
    max_bytes: u64,
    cancel_flag: &'a AtomicBool,
    bytes_read: u64,
    exceeded_limit: bool,
    cancelled: bool,
    io_error: Option<std::io::Error>,
}

impl Read for BoundedResponseReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if self.cancel_flag.load(Ordering::Acquire) {
            self.cancelled = true;
            return Err(std::io::Error::other("request cancelled"));
        }
        if buf.is_empty() {
            return Ok(0);
        }
        let remaining_allowed = self
            .max_bytes
            .saturating_add(1)
            .saturating_sub(self.bytes_read);
        if remaining_allowed == 0 {
            self.exceeded_limit = true;
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "response exceeds size limit",
            ));
        }
        let cap = (buf.len() as u64).min(remaining_allowed) as usize;
        match self.inner.read(&mut buf[..cap]) {
            Ok(0) => Ok(0),
            Ok(n) => {
                self.bytes_read = self.bytes_read.saturating_add(n as u64);
                if self.bytes_read > self.max_bytes {
                    self.exceeded_limit = true;
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        "response exceeds size limit",
                    ));
                }
                Ok(n)
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {
                if self.cancel_flag.load(Ordering::Acquire) {
                    self.cancelled = true;
                    return Err(std::io::Error::other("request cancelled"));
                }
                Err(e)
            }
            Err(e) => {
                self.io_error = Some(std::io::Error::new(e.kind(), e.to_string()));
                Err(e)
            }
        }
    }
}

/// Streams and parses a control-plane JSON response body without buffering the full body in RAM,
/// while preserving `MAX_CONTROL_PLANE_BODY_BYTES` enforcement, cancellation checks, transport
/// I/O retry semantics, and wire `Content-Length` truncation detection (`31.1`).
#[allow(clippy::too_many_arguments)]
pub(crate) fn stream_bounded_json_checked<T, P>(
    resp: HttpResponse,
    attempt: u32,
    max_attempts: u32,
    op_label: &str,
    read_err_prefix: &str,
    json_err_prefix: &str,
    cancel_flag: &AtomicBool,
    parse_fn: P,
) -> RetryDecision<T>
where
    P: FnOnce(&mut dyn Read) -> Result<T, serde_json::Error>,
{
    let declared = resp.content_length();
    if let Some(len) = declared {
        if len > MAX_CONTROL_PLANE_BODY_BYTES {
            return RetryDecision::Fail(S3nomiError::object_too_large_for_buffer(format!(
                "{op_label} response exceeds size limit ({len} > {MAX_CONTROL_PLANE_BODY_BYTES} bytes)"
            )));
        }
    }

    let mut reader = BoundedResponseReader {
        inner: resp,
        max_bytes: MAX_CONTROL_PLANE_BODY_BYTES,
        cancel_flag,
        bytes_read: 0,
        exceeded_limit: false,
        cancelled: false,
        io_error: None,
    };

    let parse_res = {
        let mut buf_reader = std::io::BufReader::with_capacity(64 * 1024, &mut reader);
        parse_fn(&mut buf_reader)
    };

    if reader.cancelled || cancel_flag.load(Ordering::Acquire) {
        return RetryDecision::Fail(S3nomiError::cancelled());
    }
    if reader.exceeded_limit {
        return RetryDecision::Fail(S3nomiError::object_too_large_for_buffer(format!(
            "{op_label} response exceeds size limit ({MAX_CONTROL_PLANE_BODY_BYTES} bytes)"
        )));
    }
    if let Some(io_err) = reader.io_error.take() {
        return if attempt < max_attempts {
            RetryDecision::Retry
        } else {
            RetryDecision::Fail(S3nomiError::stream_interrupted(format!(
                "{read_err_prefix}: {io_err}"
            )))
        };
    }

    if declared.is_some() || parse_res.is_ok() {
        let mut scratch = [0u8; 8192];
        loop {
            match reader.read(&mut scratch) {
                Ok(0) => break,
                Ok(_) => {}
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted && !reader.cancelled => {
                    continue;
                }
                Err(_) => break,
            }
        }
        if reader.cancelled || cancel_flag.load(Ordering::Acquire) {
            return RetryDecision::Fail(S3nomiError::cancelled());
        }
        if reader.exceeded_limit {
            return RetryDecision::Fail(S3nomiError::object_too_large_for_buffer(format!(
                "{op_label} response exceeds size limit ({MAX_CONTROL_PLANE_BODY_BYTES} bytes)"
            )));
        }
        if let Some(io_err) = reader.io_error.take() {
            return if attempt < max_attempts {
                RetryDecision::Retry
            } else {
                RetryDecision::Fail(S3nomiError::stream_interrupted(format!(
                    "{read_err_prefix}: {io_err}"
                )))
            };
        }
    }

    if let Some(expected_len) = declared {
        if reader.bytes_read < expected_len {
            return if attempt < max_attempts {
                RetryDecision::Retry
            } else {
                RetryDecision::Fail(S3nomiError::stream_interrupted(format!(
                    "Incomplete response body: received {} of {} bytes",
                    reader.bytes_read, expected_len
                )))
            };
        }
    }

    match parse_res {
        Ok(val) => RetryDecision::Done(val),
        Err(e) => RetryDecision::Fail(S3nomiError::internal(format!("{json_err_prefix}: {e}"))),
    }
}

impl S3HttpClient {
    /// Computes the total wall-clock timeout for a `PutObject` upload of `payload_len` bytes.
    /// Starts from `self.data_transfer_timeout` (default 300s), adds an extra commit window
    /// when `is_sync` is `true`, and scales linearly with `payload_len` assuming a conservative
    /// floor of `MIN_TRANSFER_THROUGHPUT_BYTES_PER_SEC` (512 KiB/s) so large fast-mode or
    /// sync-mode uploads (100 MiB–1 GiB) never time out prematurely.
    pub fn upload_timeout_for(&self, payload_len: u64, is_sync: bool) -> Duration {
        let size_allowance =
            Duration::from_secs(payload_len / MIN_TRANSFER_THROUGHPUT_BYTES_PER_SEC);
        let sync_allowance = if is_sync {
            if self.data_transfer_timeout >= DEFAULT_DATA_TRANSFER_TIMEOUT {
                DEFAULT_SYNC_COMMIT_EXTRA_TIMEOUT
            } else {
                self.data_transfer_timeout / 2
            }
        } else {
            Duration::ZERO
        };
        self.data_transfer_timeout
            .saturating_add(sync_allowance)
            .saturating_add(size_allowance)
    }

    /// Computes the total wall-clock timeout for a `GetObject` download, scaling
    /// linearly above `self.data_transfer_timeout` (default 300s) when `expected_size_bytes`
    /// is provided so uncached Autonomi P2P retrievals and large downloads (up to 1 GiB)
    /// do not abort at 30 seconds.
    pub fn download_timeout_for(&self, expected_size_bytes: u64) -> Duration {
        let size_allowance =
            Duration::from_secs(expected_size_bytes / MIN_TRANSFER_THROUGHPUT_BYTES_PER_SEC);
        self.data_transfer_timeout.saturating_add(size_allowance)
    }

    pub(crate) fn classify_s3_http_error(
        op_prefix: &str,
        status: reqwest::StatusCode,
        err_text: &str,
    ) -> S3nomiError {
        let status_u16 = status.as_u16();
        let code = match parse_s3_error_xml(err_text) {
            Some(xml_err) => classify_s3_xml_error_code(status_u16, &xml_err.code),
            None => match status_u16 {
                401 | 403 => S3nomiErrorCode::AuthFailed,
                404 => S3nomiErrorCode::NotFound,
                408 => S3nomiErrorCode::StreamInterrupted,
                429 | 503 => S3nomiErrorCode::RateLimited,
                _ if err_text.contains("Rate limit") || err_text.contains("Server busy") => {
                    S3nomiErrorCode::RateLimited
                }
                _ => S3nomiErrorCode::Internal,
            },
        };
        S3nomiError::new(
            code,
            format!("{op_prefix} returned status {status}: {err_text}"),
        )
    }

    pub(crate) fn is_slow_down_response(status: u16, err_text: &str) -> bool {
        if status == 503 || status == 429 {
            return true;
        }
        match parse_s3_error_xml(err_text) {
            Some(xml_err) => {
                classify_s3_xml_error_code(status, &xml_err.code) == S3nomiErrorCode::RateLimited
            }
            None => err_text.contains("Rate limit") || err_text.contains("Server busy"),
        }
    }

    pub(crate) fn is_sync_commit_timeout_response(
        is_sync: bool,
        status: u16,
        err_text: &str,
    ) -> bool {
        if !is_sync || (status != 400 && status != 408) {
            return false;
        }
        match parse_s3_error_xml(err_text) {
            Some(xml_err) => {
                xml_err.code == "RequestTimeout"
                    || xml_err.message.contains("Upload spooled but timed out")
                    || xml_err
                        .message
                        .contains("timed out waiting for decentralized Autonomi commit")
            }
            None => {
                err_text.contains("RequestTimeout")
                    || err_text.contains("Upload spooled but timed out")
                    || err_text.contains("timed out waiting for decentralized Autonomi commit")
            }
        }
    }

    pub(crate) fn try_downgrade_sync_commit_timeout(
        is_sync: bool,
        status: u16,
        resp_headers: &HeaderMap,
        err_text: &str,
        clean_key: &str,
        fallback_file_length: u64,
    ) -> Option<PutObjectResult> {
        if !Self::is_sync_commit_timeout_response(is_sync, status, err_text) {
            return None;
        }
        let commit_hdrs = parse_s3nomi_commit_headers(resp_headers);
        Some(PutObjectResult {
            key: clean_key.to_string(),
            etag: commit_hdrs.etag,
            data_map: SPOOLED_DATAMAP.to_string(),
            batch_offset: 0,
            file_length: fallback_file_length,
        })
    }

    fn format_transport_error(op_label: &str, err: &dyn std::error::Error) -> String {
        let mut msg = format!("{} failed: {}", op_label, err);
        let mut curr = err;
        while let Some(src) = curr.source() {
            msg.push_str(&format!(" (caused by: {})", src));
            curr = src;
        }
        msg
    }

    pub(crate) fn ensure_secure_transport(&self) -> Result<(), S3nomiError> {
        ensure_endpoint_secure_transport(&self.endpoint)
    }

    pub(crate) fn execute_with_retry<T, F, H>(
        &self,
        op_label: &str,
        max_attempts: u32,
        mut send_attempt: F,
        mut handle_response: H,
    ) -> Result<T, S3nomiError>
    where
        F: FnMut(u32) -> Result<HttpResponse, HttpTransportError>,
        H: FnMut(u32, u32, HttpResponse) -> RetryDecision<T>,
    {
        self.ensure_secure_transport()?;
        let mut attempt = 0u32;
        loop {
            if self.is_cancelled() {
                return Err(S3nomiError::cancelled());
            }
            attempt += 1;

            match send_attempt(attempt) {
                Ok(resp) => match handle_response(attempt, max_attempts, resp) {
                    RetryDecision::Done(val) => return Ok(val),
                    RetryDecision::Fail(err) => return Err(err),
                    RetryDecision::Retry => {
                        if attempt < max_attempts {
                            let base_ms = 100u64 * (1 << (attempt - 1));
                            let jitter_ms = now_unix_millis().rem_euclid(50) as u64;
                            if cancellable_sleep(
                                Duration::from_millis(base_ms + jitter_ms),
                                &self.cancel_flag,
                            ) {
                                return Err(S3nomiError::cancelled());
                            }
                            continue;
                        }
                        return Err(S3nomiError::internal(format!(
                            "{} exceeded maximum retry attempts",
                            op_label
                        )));
                    }
                },
                Err(e) => {
                    let transient = e.is_connect() || e.is_timeout() || e.is_request();
                    if !self.is_cancelled() && transient && attempt < max_attempts {
                        let base_ms = 100u64 * (1 << (attempt - 1));
                        if cancellable_sleep(Duration::from_millis(base_ms), &self.cancel_flag) {
                            return Err(S3nomiError::cancelled());
                        }
                        continue;
                    }
                    if self.is_cancelled() {
                        return Err(S3nomiError::cancelled());
                    }
                    let code = if e.is_connect() || e.is_timeout() {
                        S3nomiErrorCode::StreamInterrupted
                    } else {
                        S3nomiErrorCode::Internal
                    };
                    return Err(S3nomiError::new(
                        code,
                        Self::format_transport_error(op_label, &e),
                    ));
                }
            }
        }
    }
}
