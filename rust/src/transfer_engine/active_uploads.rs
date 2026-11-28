use crate::errors::S3nomiError;
use crate::s3_client::{MultipartCleanupSummary, S3HttpClient};
use crate::s3_utils::{normalize_bucket_name, normalize_object_key, validate_bucket_name};
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::Duration;

/// Default minimum age before an orphaned S3 multipart upload is considered stale (`24h`).
pub const DEFAULT_STALE_MULTIPART_AGE: Duration = Duration::from_secs(24 * 60 * 60);

#[derive(Debug, Clone, PartialEq, Eq)]
struct ActiveUploadEntry {
    endpoint: String,
    bucket: String,
    key: String,
    upload_id: String,
}

static ACTIVE_UPLOADS: OnceLock<Mutex<BTreeMap<u64, ActiveUploadEntry>>> = OnceLock::new();
static NEXT_UPLOAD_TOKEN: AtomicU64 = AtomicU64::new(1);

fn registry() -> &'static Mutex<BTreeMap<u64, ActiveUploadEntry>> {
    ACTIVE_UPLOADS.get_or_init(|| Mutex::new(BTreeMap::new()))
}

fn normalize_endpoint(endpoint: &str) -> String {
    endpoint.trim().trim_end_matches('/').to_string()
}

/// Non-secret RAII registration token for an in-flight S3 multipart upload.
///
/// The global registry stores only `{ endpoint, bucket, key, upload_id }` under a leaf lock
/// and never retains `S3HttpClient` or `secret_key`.
#[derive(Debug)]
pub(crate) struct ActiveUploadRegistration {
    token: Option<u64>,
}

impl ActiveUploadRegistration {
    pub(crate) fn register(endpoint: &str, bucket: &str, key: &str, upload_id: &str) -> Self {
        let clean_endpoint = normalize_endpoint(endpoint);
        let clean_bucket = normalize_bucket_name(bucket).to_string();
        let clean_key = normalize_object_key(key).to_string();
        let clean_uid = upload_id.trim().to_string();
        if clean_endpoint.is_empty()
            || clean_bucket.is_empty()
            || clean_key.is_empty()
            || clean_uid.is_empty()
        {
            return Self { token: None };
        }
        let token = NEXT_UPLOAD_TOKEN.fetch_add(1, Ordering::Relaxed);
        let entry = ActiveUploadEntry {
            endpoint: clean_endpoint,
            bucket: clean_bucket,
            key: clean_key,
            upload_id: clean_uid,
        };
        let mut guard = registry().lock().unwrap_or_else(|p| p.into_inner());
        guard.insert(token, entry);
        Self { token: Some(token) }
    }

    pub(crate) fn unregister(&mut self) {
        if let Some(token) = self.token.take() {
            let mut guard = registry().lock().unwrap_or_else(|p| p.into_inner());
            guard.remove(&token);
        }
    }
}

impl Drop for ActiveUploadRegistration {
    fn drop(&mut self) {
        self.unregister();
    }
}

/// Returns `true` if `upload_id` is currently tracked as active for `(endpoint, bucket)`.
pub fn is_upload_active(endpoint: &str, bucket: &str, upload_id: &str) -> bool {
    let clean_endpoint = normalize_endpoint(endpoint);
    let clean_bucket = normalize_bucket_name(bucket);
    let clean_uid = upload_id.trim();
    if clean_endpoint.is_empty() || clean_bucket.is_empty() || clean_uid.is_empty() {
        return false;
    }
    let guard = registry().lock().unwrap_or_else(|p| p.into_inner());
    guard.values().any(|entry| {
        entry.endpoint == clean_endpoint
            && entry.bucket == clean_bucket
            && entry.upload_id == clean_uid
    })
}

/// Snapshots `(bucket, key, upload_id)` tuples for all in-flight multipart uploads targeting `endpoint`.
pub fn active_uploads_for_endpoint(endpoint: &str) -> Vec<(String, String, String)> {
    let clean_endpoint = normalize_endpoint(endpoint);
    if clean_endpoint.is_empty() {
        return Vec::new();
    }
    let guard = registry().lock().unwrap_or_else(|p| p.into_inner());
    guard
        .values()
        .filter(|entry| entry.endpoint == clean_endpoint)
        .map(|entry| {
            (
                entry.bucket.clone(),
                entry.key.clone(),
                entry.upload_id.clone(),
            )
        })
        .collect()
}

/// Lists in-progress multipart uploads in `bucket` and aborts orphaned entries older than `min_age`
/// whose `upload_id` does not match any active local upload, using the current UTC clock.
pub fn abort_stale_multipart_uploads(
    http_client: &S3HttpClient,
    bucket: &str,
    min_age: Duration,
) -> Result<MultipartCleanupSummary, S3nomiError> {
    let now_ms = chrono::Utc::now().timestamp_millis();
    abort_stale_multipart_uploads_at(http_client, bucket, min_age, now_ms)
}

/// Deterministic clock-injected variant of [`abort_stale_multipart_uploads`].
pub fn abort_stale_multipart_uploads_at(
    http_client: &S3HttpClient,
    bucket: &str,
    min_age: Duration,
    now_ms: i64,
) -> Result<MultipartCleanupSummary, S3nomiError> {
    let clean_bucket = normalize_bucket_name(bucket);
    if clean_bucket.is_empty() {
        return Ok(MultipartCleanupSummary::default());
    }
    validate_bucket_name(clean_bucket)?;
    http_client.ensure_secure_transport()?;

    let min_age_ms: i64 = i64::try_from(min_age.as_millis()).unwrap_or(i64::MAX);
    let records = http_client.list_multipart_uploads(clean_bucket)?;
    let mut summary = MultipartCleanupSummary {
        listed_count: records.len() as u64,
        ..Default::default()
    };

    for rec in records {
        if is_upload_active(&http_client.endpoint, clean_bucket, &rec.upload_id) {
            summary.skipped_active_count += 1;
            continue;
        }
        let Some(initiated_ms) = rec.initiated_ms else {
            summary.skipped_recent_count += 1;
            continue;
        };
        let age_ms = now_ms.saturating_sub(initiated_ms).max(0);
        if age_ms < min_age_ms {
            summary.skipped_recent_count += 1;
            continue;
        }
        if http_client.is_cancelled() {
            return Err(S3nomiError::cancelled());
        }
        match http_client.abort_multipart_upload(clean_bucket, &rec.key, &rec.upload_id) {
            Ok(()) => summary.aborted_count += 1,
            Err(_) => summary.failed_count += 1,
        }
    }

    Ok(summary)
}
