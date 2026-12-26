use super::active_uploads::ActiveUploadRegistration;
use crate::api::client::metrics::ObjectMetadata;
use crate::api::client::session::S3nomiSession;
use crate::crypto_v3::{
    decode_wire_key_siv_or_cleartext, encrypt_siv_listing_prefix, encrypt_siv_object_key,
};
use crate::errors::{S3nomiError, S3nomiErrorCode};
use crate::local_profile::ProfilePathMode;
use crate::s3_client::{PutObjectResult, S3HttpClient};
use crate::s3_utils::{
    committed_or_spooled_datamap, is_empty_or_slash_only_key, is_endpoint_secure,
    is_reserved_vault_sentinel_key, normalize_bucket_name, normalize_listing_prefix,
    normalize_object_key, reject_reserved_vault_sentinel_key, validate_and_normalize_object_key,
    validate_bucket_name, INSECURE_ENDPOINT_ERROR, VAULT_CANARY_OBJECT_KEY,
};
use crate::session_core::{BucketCatalogStore, VaultAuthState};
use zeroize::{Zeroize, Zeroizing};

/// Pre-warms and returns the 256-bit vault master key OUTSIDE any `RwLock` when the session uses
/// `ProfilePathMode::Siv` and has vault key material configured (`33.2.3`).
pub(crate) fn session_master_key_if_siv_needed(
    session: &S3nomiSession,
) -> Result<Option<Zeroizing<[u8; 32]>>, S3nomiError> {
    let (path_mode, cached, has_vk) = {
        let inner = session.read_inner();
        let pm = inner.vault_auth.path_mode();
        let cached = inner.vault_auth.cached_derived_key().map(Zeroizing::new);
        let has_vk = inner.vault_auth.has_vault_key_configured();
        if pm == ProfilePathMode::Siv
            && cached.is_none()
            && has_vk
            && !inner.oob_state.is_recovery_only()
        {
            let _ = inner.vault_auth.require_http_client()?;
        }
        (pm, cached, has_vk)
    };
    if path_mode != ProfilePathMode::Siv {
        return Ok(None);
    }
    if let Some(key) = cached {
        return Ok(Some(key));
    }
    if !has_vk {
        return Ok(None);
    }
    Ok(Some(Zeroizing::new(session.derive_vault_key()?)))
}

/// Resolves the gateway wire key for `clean_key` in `target_bucket` without invoking Argon2id.
///
/// - In `Cleartext` mode, for empty keys, or for `.s3nomi-vault-*` sentinels, returns normalized
///   `clean_key`.
/// - When `check_override` is `true` in `Siv` mode, preserves any mixed-bucket external cleartext
///   override stored in `catalog.raw_wire_key_override`.
/// - Otherwise derives the deterministic SIV wire key using `vault_auth.cached_derived_key()`.
pub(crate) fn resolve_wire_object_key_in_state(
    vault_auth: &VaultAuthState,
    catalog: &BucketCatalogStore,
    target_bucket: &str,
    clean_key: &str,
    check_override: bool,
    allow_unkeyed_default_fallback: bool,
) -> Result<String, S3nomiError> {
    let norm_key = normalize_object_key(clean_key);
    if norm_key.is_empty()
        || is_reserved_vault_sentinel_key(norm_key)
        || vault_auth.path_mode() == ProfilePathMode::Cleartext
    {
        return Ok(norm_key.to_string());
    }
    let clean_bucket = normalize_bucket_name(target_bucket);
    if check_override {
        if let Some(raw) = catalog.raw_wire_key_override(clean_bucket, norm_key) {
            return Ok(raw.to_string());
        }
    }
    if let Some(mk) = vault_auth.cached_derived_key() {
        let key_guard = Zeroizing::new(mk);
        if clean_bucket.is_empty() {
            return Ok(norm_key.to_string());
        }
        return encrypt_siv_object_key(&key_guard, clean_bucket, norm_key);
    }
    if allow_unkeyed_default_fallback
        && !vault_auth.has_vault_key_configured()
        && !vault_auth.is_path_mode_explicit()
    {
        return Ok(norm_key.to_string());
    }
    if clean_bucket.is_empty() {
        return Ok(norm_key.to_string());
    }
    Err(S3nomiError::missing_vault_key(
        "Vault passphrase is required for zero-knowledge encryption/decryption",
    ))
}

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

/// Drops a pre-attached `x-s3nomi-datamap-pubkey` header on a cloned `S3HttpClient` once bucket
/// vault verification discovers an explicit `gateway_interop` or legacy `unconfigured` policy.
#[inline]
pub(super) fn refresh_client_datamap_pubkey_for_bucket(client: &mut S3HttpClient, bucket: &str) {
    let clean_bucket = normalize_bucket_name(bucket);
    if !clean_bucket.is_empty()
        && matches!(
            crate::s3_client::cached_bucket_datamap_policy(
                &client.endpoint,
                &client.access_key,
                clean_bucket,
            ),
            Some(
                crate::s3_client::BucketDataMapPolicyMode::GatewayInterop
                    | crate::s3_client::BucketDataMapPolicyMode::Unconfigured
            )
        )
    {
        *client = client.clone().with_datamap_pubkey(None);
    }
}

/// Records an uploaded object's metadata in `session`'s catalog and quota tracker, evicting
/// any stale `oob_state.hydrated_coordinates` entry so overwritten objects never send an old
/// `If-Match` ETag (`412 Precondition Failed`).
pub fn commit_uploaded_object_metadata(
    session: &S3nomiSession,
    target_bucket: &str,
    clean_key: String,
    wire_key: &str,
    payload_len: u64,
    res: PutObjectResult,
) -> ObjectMetadata {
    let meta = build_uploaded_object_metadata(clean_key, payload_len, res);
    let (endpoint, tenant) = {
        let mut inner = session.write_inner();
        let cfg = inner.vault_auth.config();
        let ep = cfg.endpoint.clone();
        let tn = cfg.tenant.clone();
        if inner.vault_auth.path_mode() == ProfilePathMode::Siv {
            inner
                .catalog
                .remove_raw_wire_key_override(target_bucket, &meta.key);
        }
        let mut evicted = std::collections::HashSet::with_capacity(1);
        evicted.insert(meta.key.clone());
        inner.oob_state.evict_hydrated_keys(target_bucket, &evicted);
        inner.upsert_objects(target_bucket, vec![meta.clone()]);
        (ep, tn)
    };
    let effective_bind_key = if wire_key.trim().is_empty() {
        &meta.key
    } else {
        wire_key
    };
    super::vault_epoch::record_object_s3n_bind(
        &endpoint,
        &tenant,
        target_bucket,
        effective_bind_key,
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
    pub wire_key: String,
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
    let allow_unkeyed_folder_fallback = clean_key.ends_with('/') || !require_vault_key_for_files;
    let wire_key = resolve_wire_object_key_in_state(
        vault_auth,
        catalog,
        &target_bucket,
        &clean_key,
        false,
        allow_unkeyed_folder_fallback,
    )?;
    Ok(PreparedUploadTarget {
        http_client,
        target_bucket,
        clean_key,
        wire_key,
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
    prepare_download_target_for_mode_inner(
        vault_auth,
        catalog,
        key,
        bucket,
        raw_ciphertext,
        check_catalog_not_found,
        false,
    )
    .map(|(target, _)| target)
}

pub(crate) fn prepare_download_target_for_mode_with_wire(
    vault_auth: &VaultAuthState,
    catalog: &BucketCatalogStore,
    key: &str,
    bucket: Option<String>,
    raw_ciphertext: bool,
    check_catalog_not_found: bool,
) -> Result<(PreparedDownloadTarget, String), S3nomiError> {
    prepare_download_target_for_mode_inner(
        vault_auth,
        catalog,
        key,
        bucket,
        raw_ciphertext,
        check_catalog_not_found,
        false,
    )
}

#[cfg_attr(target_arch = "wasm32", allow(dead_code))]
pub(crate) fn prepare_download_target_for_mode_preflight(
    vault_auth: &VaultAuthState,
    catalog: &BucketCatalogStore,
    key: &str,
    bucket: Option<String>,
    raw_ciphertext: bool,
    check_catalog_not_found: bool,
) -> Result<PreparedDownloadTarget, S3nomiError> {
    prepare_download_target_for_mode_inner(
        vault_auth,
        catalog,
        key,
        bucket,
        raw_ciphertext,
        check_catalog_not_found,
        true,
    )
    .map(|(target, _)| target)
}

fn prepare_download_target_for_mode_inner(
    vault_auth: &VaultAuthState,
    catalog: &BucketCatalogStore,
    key: &str,
    bucket: Option<String>,
    raw_ciphertext: bool,
    check_catalog_not_found: bool,
    allow_deferred_siv_key: bool,
) -> Result<(PreparedDownloadTarget, String), S3nomiError> {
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
    if target_bucket.trim().is_empty() {
        return Err(S3nomiError::invalid_bucket_name(
            "Target bucket cannot be empty",
        ));
    }
    let wire_key = if allow_deferred_siv_key
        && vault_auth.path_mode() == ProfilePathMode::Siv
        && vault_auth.cached_derived_key().is_none()
    {
        catalog
            .raw_wire_key_override(&target_bucket, &clean_key)
            .map(str::to_string)
            .unwrap_or_else(|| clean_key.clone())
    } else {
        resolve_wire_object_key_in_state(
            vault_auth,
            catalog,
            &target_bucket,
            &clean_key,
            true,
            raw_ciphertext,
        )?
    };
    if let Some(tag) = obj_meta.and_then(|o| o.s3n_bind.as_deref()) {
        if !(allow_deferred_siv_key
            && vault_auth.path_mode() == ProfilePathMode::Siv
            && vault_auth.cached_derived_key().is_none())
        {
            super::vault_epoch::record_object_s3n_bind(
                &http_client.endpoint,
                &vault_auth.config().tenant,
                &target_bucket,
                &wire_key,
                Some(tag),
            );
        }
    }
    Ok((
        PreparedDownloadTarget {
            http_client,
            target_bucket,
            clean_key,
            expected_size,
        },
        wire_key,
    ))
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

    let is_not_found = aead_err.code == S3nomiErrorCode::NotFound;
    if (aead_err.code == S3nomiErrorCode::AeadDecryptionFailed || is_not_found)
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
    if already_prefixed || is_not_found {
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
    for_each_gateway_object_page_from_credentials_with_siv(
        endpoint,
        access_key,
        secret_key,
        bucket,
        prefix,
        ProfilePathMode::Cleartext,
        None,
        |metas, _| on_page(metas),
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn for_each_gateway_object_page_from_credentials_with_siv<F>(
    endpoint: &str,
    access_key: &str,
    secret_key: &str,
    bucket: &str,
    prefix: Option<&str>,
    path_mode: ProfilePathMode,
    master_key: Option<&[u8; 32]>,
    mut on_page: F,
) -> Result<bool, S3nomiError>
where
    F: FnMut(Vec<ObjectMetadata>, Vec<(String, Option<String>)>) -> Result<(), S3nomiError>,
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
                "Not connected to an s3nomi gateway",
            ));
        }
        return Err(S3nomiError::auth_failed(
            "Not connected to an s3nomi gateway",
        ));
    }
    if !is_endpoint_secure(endpoint) {
        return Err(S3nomiError::insecure_endpoint(INSECURE_ENDPOINT_ERROR));
    }
    if clean_bucket.is_empty() {
        return Ok(false);
    }
    let clean_prefix = prefix.map(normalize_listing_prefix).unwrap_or_default();
    let wire_prefix = match path_mode {
        ProfilePathMode::Cleartext => clean_prefix,
        ProfilePathMode::Siv => {
            if clean_prefix.is_empty() {
                String::new()
            } else {
                let Some(mk) = master_key else {
                    return Err(S3nomiError::missing_vault_key(
                        "Vault key is required to encrypt SIV listing prefix",
                    ));
                };
                encrypt_siv_listing_prefix(mk, clean_bucket, &clean_prefix)?
            }
        }
    };
    let capped = http_client.list_objects_paged_capped(
        clean_bucket,
        &wire_prefix,
        Some(crate::session_core::MAX_ACTIVE_BUCKET_OBJECTS),
        |page| {
            let mut metas = Vec::with_capacity(page.len());
            let mut wire_overrides: Vec<(String, Option<String>)> = Vec::new();
            for rec in page {
                if is_reserved_vault_sentinel_key(&rec.key) {
                    continue;
                }
                let wire_key = rec.key;
                let logical_key = if path_mode == ProfilePathMode::Siv {
                    if let Some(mk) = master_key {
                        let (decoded, was_siv) =
                            decode_wire_key_siv_or_cleartext(mk, clean_bucket, &wire_key);
                        if is_reserved_vault_sentinel_key(&decoded) {
                            continue;
                        }
                        if was_siv {
                            wire_overrides.push((decoded.clone(), None));
                        } else {
                            wire_overrides.push((decoded.clone(), Some(wire_key)));
                        }
                        decoded
                    } else {
                        wire_overrides.push((wire_key.clone(), Some(wire_key.clone())));
                        wire_key
                    }
                } else {
                    wire_key
                };
                metas.push(ObjectMetadata {
                    key: logical_key,
                    size_bytes: rec.size_bytes,
                    last_modified_epoch_ms: rec.last_modified,
                    data_map: rec.data_map,
                    batch_offset: rec.batch_offset,
                    file_length: rec.file_length,
                    is_standalone: false,
                    s3n_bind: None,
                });
            }
            if metas.is_empty() && wire_overrides.is_empty() {
                Ok(())
            } else {
                on_page(metas, wire_overrides)
            }
        },
    )?;
    Ok(capped)
}
