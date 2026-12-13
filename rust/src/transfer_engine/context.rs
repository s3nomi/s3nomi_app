use super::active_uploads::ActiveUploadRegistration;
use crate::api::client::metrics::ObjectMetadata;
use crate::api::client::session::S3nomiSession;
use crate::errors::{S3nomiError, S3nomiErrorCode};
use crate::s3_client::{PutObjectResult, S3HttpClient};
use crate::s3_utils::{
    committed_or_spooled_datamap, is_empty_or_slash_only_key, is_endpoint_secure,
    is_reserved_vault_sentinel_key, normalize_bucket_name, normalize_listing_prefix,
    normalize_object_key, reject_reserved_vault_sentinel_key, validate_and_normalize_object_key,
    validate_bucket_name, INSECURE_ENDPOINT_ERROR, VAULT_CANARY_OBJECT_KEY,
};
use crate::session_core::{BucketCatalogStore, VaultAuthState};
use zeroize::{Zeroize, Zeroizing};

/// Verifies (and initializes if needed) the per-bucket `.s3nomi-vault-canary.v3` sentinel prior to
/// object writes when vault canary enforcement is active (`30.12`).
pub fn ensure_session_bucket_vault_verified_for_write(
    session: &S3nomiSession,
    target_bucket: &str,
) -> Result<(), S3nomiError> {
    let clean_bucket = normalize_bucket_name(target_bucket);
    if !clean_bucket.is_empty()
        && session
            .read_inner()
            .vault_auth
            .should_verify_bucket_vault_for_write(clean_bucket)
    {
        session
            .read_inner()
            .vault_auth
            .ensure_recovery_kit_backup_not_pending()?;
        let _ = session.verify_bucket_vault(Some(clean_bucket.to_string()), true)?;
    }
    Ok(())
}

/// Records an uploaded object's metadata in `session`'s catalog and quota tracker.
pub fn commit_uploaded_object_metadata(
    session: &S3nomiSession,
    target_bucket: &str,
    clean_key: String,
    payload_len: u64,
    res: PutObjectResult,
) -> ObjectMetadata {
    let meta = build_uploaded_object_metadata(clean_key, payload_len, res);
    let (endpoint, tenant) = {
        let mut inner = session.write_inner();
        let cfg = inner.vault_auth.config();
        let ep = cfg.endpoint.clone();
        let tn = cfg.tenant.clone();
        inner.upsert_objects(target_bucket, vec![meta.clone()]);
        (ep, tn)
    };
    super::vault_epoch::record_object_s3n_bind(
        &endpoint,
        &tenant,
        target_bucket,
        &meta.key,
        meta.s3n_bind.as_deref(),
    );
    meta
}

pub(crate) struct MultipartAbortGuard<'a> {
    http_client: &'a S3HttpClient,
    bucket: &'a str,
    key: &'a str,
    upload_id: &'a str,
    active: bool,
    active_registration: ActiveUploadRegistration,
}

impl<'a> MultipartAbortGuard<'a> {
    pub(crate) fn new(
        http_client: &'a S3HttpClient,
        bucket: &'a str,
        key: &'a str,
        upload_id: &'a str,
    ) -> Self {
        let active_registration =
            ActiveUploadRegistration::register(&http_client.endpoint, bucket, key, upload_id);
        Self {
            http_client,
            bucket,
            key,
            upload_id,
            active: true,
            active_registration,
        }
    }

    pub(crate) fn defuse(&mut self) {
        self.active = false;
        self.active_registration.unregister();
    }

    /// `32.3`: suppresses the destructive `AbortMultipartUpload` on drop WITHOUT unregistering
    /// the active-upload registration, used when `CompleteMultipartUpload` failed with an
    /// INDETERMINATE `502`/`504`/post-dispatch timeout: the gateway may already have
    /// materialized or still be committing the object, so a blind `DELETE ?uploadId=` could
    /// destroy up to ~80 GiB of committed parts. The `24h` `abort_stale_multipart_uploads`
    /// sweep reaps genuinely orphaned uploads.
    pub(crate) fn suppress_abort_on_drop(&mut self) {
        self.active = false;
    }
}

impl Drop for MultipartAbortGuard<'_> {
    fn drop(&mut self) {
        if self.active && !self.upload_id.is_empty() {
            let _ = self
                .http_client
                .abort_multipart_upload(self.bucket, self.key, self.upload_id);
        }
        self.active_registration.unregister();
    }
}

#[derive(Clone, Debug)]
pub struct PreparedUploadTarget {
    pub http_client: S3HttpClient,
    pub target_bucket: String,
    pub clean_key: String,
}

#[derive(Clone, Debug)]
pub struct PreparedDownloadTarget {
    pub http_client: S3HttpClient,
    pub target_bucket: String,
    pub clean_key: String,
    pub expected_size: u64,
}

/// Validates and normalizes an upload object key, rejects `.s3nomi-vault-canary.v3` (and
/// optionally folder markers ending with `/`), and verifies vault-key + gateway connectivity
/// before local file reads or in-memory encryption (`30.12`).
pub fn prepare_upload_auth(
    vault_auth: &VaultAuthState,
    key: &str,
    require_vault_key_for_files: bool,
    reject_folder_marker: bool,
) -> Result<String, S3nomiError> {
    let clean_key = validate_and_normalize_object_key(key)?;
    reject_reserved_vault_sentinel_key(&clean_key)?;
    vault_auth.ensure_recovery_kit_backup_not_pending()?;
    if reject_folder_marker && clean_key.ends_with('/') {
        return Err(S3nomiError::invalid_object_key(
            "Folder markers should be created with createFolder",
        ));
    }
    if require_vault_key_for_files
        && !clean_key.ends_with('/')
        && !vault_auth.has_vault_key_configured()
    {
        return Err(S3nomiError::missing_vault_key(
            "Vault passphrase is required for zero-knowledge encryption/decryption",
        ));
    }
    let _ = vault_auth.require_http_client()?;
    Ok(clean_key)
}

/// Resolves the configured `S3HttpClient` and validated target bucket name (`30.12`).
pub fn resolve_upload_client_and_bucket(
    vault_auth: &VaultAuthState,
    catalog: &BucketCatalogStore,
    bucket: Option<String>,
) -> Result<(S3HttpClient, String), S3nomiError> {
    let target_bucket = catalog.resolve_target_bucket(bucket);
    if !target_bucket.is_empty() {
        validate_bucket_name(&target_bucket)?;
    }
    let http_client = vault_auth.require_http_client_for_bucket(&target_bucket)?;
    Ok((http_client, target_bucket))
}

/// Unified upload pre-flight (`30.12`): validates object key, reserved canary guard, optional
/// folder-marker rejection, vault key configuration, gateway connectivity, and target bucket name.
pub fn prepare_upload_target(
    vault_auth: &VaultAuthState,
    catalog: &BucketCatalogStore,
    key: &str,
    bucket: Option<String>,
    require_vault_key_for_files: bool,
    reject_folder_marker: bool,
) -> Result<PreparedUploadTarget, S3nomiError> {
    let clean_key = prepare_upload_auth(
        vault_auth,
        key,
        require_vault_key_for_files,
        reject_folder_marker,
    )?;
    let (http_client, target_bucket) =
        resolve_upload_client_and_bucket(vault_auth, catalog, bucket)?;
    Ok(PreparedUploadTarget {
        http_client,
        target_bucket,
        clean_key,
    })
}

/// Validates and normalizes an object key for single-file downloads, rejecting empty keys,
/// reserved `.s3nomi-vault-canary.v3`, and trailing-slash folder markers.
pub fn validate_single_file_download_key(key: &str) -> Result<String, S3nomiError> {
    let trimmed_key = normalize_object_key(key);
    if is_empty_or_slash_only_key(trimmed_key) {
        return Err(S3nomiError::invalid_object_key(
            "Object key cannot be empty",
        ));
    }
    reject_reserved_vault_sentinel_key(trimmed_key)?;
    if trimmed_key.ends_with('/') {
        return Err(S3nomiError::invalid_object_key(
            "Cannot download a folder marker as a single file",
        ));
    }
    Ok(trimmed_key.to_string())
}

/// Validates local target path syntax before network download pre-flight.
pub fn validate_download_target_path_syntax(target_path: &str) -> Result<&str, S3nomiError> {
    if target_path.trim().is_empty() {
        return Err(S3nomiError::filesystem_security(
            "Target path cannot be empty",
        ));
    }
    if target_path.split(['/', '\\']).any(|seg| seg == "..") {
        return Err(S3nomiError::filesystem_security(
            "Path traversal error: target path cannot contain '..' segments",
        ));
    }
    if target_path.contains('\0') {
        return Err(S3nomiError::filesystem_security(
            "Path traversal error: target path cannot contain null bytes",
        ));
    }
    if target_path.ends_with(['/', '\\']) {
        return Err(S3nomiError::filesystem_security(
            "Target path cannot be a directory",
        ));
    }
    Ok(target_path)
}

/// Unified download pre-flight (`30.12`, `34.4`) shared across `begin_streaming_download`,
/// `download_object_to_path`, `download_object_to_payload`, and `download_object_to_downloads_folder`.
pub fn prepare_download_target(
    vault_auth: &VaultAuthState,
    catalog: &BucketCatalogStore,
    key: &str,
    bucket: Option<String>,
    check_catalog_not_found: bool,
) -> Result<PreparedDownloadTarget, S3nomiError> {
    prepare_download_target_for_mode(
        vault_auth,
        catalog,
        key,
        bucket,
        false,
        check_catalog_not_found,
    )
}

/// Mode-aware download pre-flight (`34.4`): requires a configured vault passphrase/key when
/// `raw_ciphertext == false` (`StrictV3`), while allowing explicit `raw_ciphertext == true`
/// downloads even on passphrase-free bespoke S3 buckets.
pub fn prepare_download_target_for_mode(
    vault_auth: &VaultAuthState,
    catalog: &BucketCatalogStore,
    key: &str,
    bucket: Option<String>,
    raw_ciphertext: bool,
    check_catalog_not_found: bool,
) -> Result<PreparedDownloadTarget, S3nomiError> {
    let clean_key = validate_single_file_download_key(key)?;
    let target_bucket = catalog.resolve_target_bucket(bucket);
    if !raw_ciphertext
        && vault_auth.is_http_client_configured()
        && !vault_auth.has_vault_key_configured()
    {
        return Err(S3nomiError::missing_vault_key(
            "Vault passphrase is required for zero-knowledge encryption/decryption",
        ));
    }
    let bucket_objs = catalog.objects_in_bucket(&target_bucket);
    let obj_meta = bucket_objs.and_then(|objs| objs.iter().find(|o| o.key == clean_key));
    if check_catalog_not_found && !vault_auth.is_http_client_configured() {
        if bucket_objs.map(|objs| objs.is_empty()).unwrap_or(true) {
            let _ = vault_auth.require_http_client()?;
        }
        if obj_meta.is_none() {
            return Err(S3nomiError::not_found(format!(
                "Object '{clean_key}' not found in bucket '{target_bucket}'"
            )));
        }
    }
    let expected_size = obj_meta
        .map(|o| o.size_bytes.max(o.file_length))
        .unwrap_or(0);
    let http_client = vault_auth.require_http_client_for_bucket(&target_bucket)?;
    if let Some(tag) = obj_meta.and_then(|o| o.s3n_bind.as_deref()) {
        super::vault_epoch::record_object_s3n_bind(
            &http_client.endpoint,
            &vault_auth.config().tenant,
            &target_bucket,
            &clean_key,
            Some(tag),
        );
    }
    if target_bucket.trim().is_empty() {
        return Err(S3nomiError::invalid_bucket_name(
            "Target bucket cannot be empty",
        ));
    }
    Ok(PreparedDownloadTarget {
        http_client,
        target_bucket,
        clean_key,
        expected_size,
    })
}

/// Zero-happy-path-overhead diagnostic enricher (`29.6`, `29.37`): when an object download fails
/// ChaCha20-Poly1305 AEAD verification (`S3nomiErrorCode::AeadDecryptionFailed`), probes
/// `.s3nomi-vault-canary.v3` (if present in `target_bucket`) so wrong-tenant / case-mismatched
/// `tenant_id` errors are reported explicitly instead of surfacing an opaque AEAD tag failure.
pub fn diagnose_object_decryption_error(
    http_client: &S3HttpClient,
    target_bucket: &str,
    clean_key: &str,
    effective_tenant: &str,
    mut derived_key: [u8; 32],
    aead_err: S3nomiError,
    already_prefixed: bool,
) -> S3nomiError {
    let key_guard = Zeroizing::new(derived_key);
    derived_key.zeroize();

    if aead_err.code == S3nomiErrorCode::AeadDecryptionFailed
        && !target_bucket.trim().is_empty()
        && http_client.is_configured()
    {
        let clean_tenant = effective_tenant.trim();
        if let Ok(Some(canary_bytes)) =
            http_client.get_object_optional(target_bucket, VAULT_CANARY_OBJECT_KEY, 65_536)
        {
            if !canary_bytes.is_empty() {
                if let Err(canary_diag) = crate::crypto_v3::verify_vault_canary_v3(
                    &canary_bytes,
                    *key_guard,
                    target_bucket,
                    clean_tenant,
                ) {
                    let msg = if already_prefixed {
                        format!("{canary_diag} ({aead_err})")
                    } else {
                        format!("Failed to decrypt '{clean_key}': {canary_diag} ({aead_err})")
                    };
                    return S3nomiError::new(canary_diag.code, msg);
                }
            }
        }
    }
    if already_prefixed {
        aead_err
    } else {
        aead_err.with_prefix(format!("Failed to decrypt '{clean_key}'"))
    }
}

/// Builds an [`ObjectMetadata`] entry from an S3 upload response (`PutObject` or `CompleteMultipartUpload`).
pub fn build_uploaded_object_metadata(
    clean_key: String,
    payload_len: u64,
    res: PutObjectResult,
) -> ObjectMetadata {
    let is_standalone = res.is_standalone && res.batch_offset == 0 && !clean_key.ends_with('/');
    ObjectMetadata {
        key: clean_key,
        size_bytes: payload_len,
        last_modified_epoch_ms: crate::utc_time::now_unix_millis(),
        data_map: committed_or_spooled_datamap(&res.data_map),
        batch_offset: res.batch_offset,
        file_length: res.file_length,
        is_standalone,
        s3n_bind: res.s3n_bind,
    }
}

/// Streams a bucket's visible `ListObjectsV2` pages (filtering `.s3nomi-vault-canary.v3`) using
/// owned gateway credentials without holding a lock on `S3nomiSession`. Returns `Ok(true)` when
/// HTTP pagination halted at `MAX_ACTIVE_BUCKET_OBJECTS` (`32.14`) so callers can mark the
/// catalog partial instead of pruning valid local objects past the cap.
pub fn for_each_gateway_object_page_from_credentials<F>(
    endpoint: &str,
    access_key: &str,
    secret_key: &str,
    bucket: &str,
    prefix: Option<&str>,
    mut on_page: F,
) -> Result<bool, S3nomiError>
where
    F: FnMut(Vec<ObjectMetadata>) -> Result<(), S3nomiError>,
{
    let clean_bucket = bucket.trim();
    let http_client = S3HttpClient::new(
        endpoint.to_string(),
        access_key.to_string(),
        secret_key.to_string(),
    )
    .with_bucket_scope(clean_bucket);
    if !http_client.is_configured() {
        if endpoint.trim().is_empty() {
            return Err(S3nomiError::invalid_endpoint(
                "Not connected to an S3nomi gateway",
            ));
        }
        return Err(S3nomiError::auth_failed(
            "Not connected to an S3nomi gateway",
        ));
    }
    if !is_endpoint_secure(endpoint) {
        return Err(S3nomiError::insecure_endpoint(INSECURE_ENDPOINT_ERROR));
    }
    if clean_bucket.is_empty() {
        return Ok(false);
    }
    let clean_prefix = prefix.map(normalize_listing_prefix).unwrap_or_default();
    let capped = http_client.list_objects_paged_capped(
        clean_bucket,
        &clean_prefix,
        Some(crate::session_core::MAX_ACTIVE_BUCKET_OBJECTS),
        |page| {
            let metas: Vec<ObjectMetadata> = page
                .into_iter()
                .filter(|rec| !is_reserved_vault_sentinel_key(&rec.key))
                .map(|rec| ObjectMetadata {
                    key: rec.key,
                    size_bytes: rec.size_bytes,
                    last_modified_epoch_ms: rec.last_modified,
                    data_map: rec.data_map,
                    batch_offset: rec.batch_offset,
                    file_length: rec.file_length,
                    is_standalone: false,
                    s3n_bind: None,
                })
                .collect();
            if metas.is_empty() {
                Ok(())
            } else {
                on_page(metas)
            }
        },
    )?;
    Ok(capped)
}
