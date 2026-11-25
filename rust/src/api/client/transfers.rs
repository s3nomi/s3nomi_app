#![allow(unused_imports)]
use super::*;
use crate::s3_client::S3HttpClient;
use crate::s3_utils::{
    committed_or_spooled_datamap, is_committed_datamap as s3_is_committed_datamap,
    is_empty_or_slash_only_key, is_vault_canary_key,
    normalize_folder_prefix as s3_normalize_folder_prefix, normalize_listing_prefix,
    normalize_manifest_datamap as s3_normalize_manifest_datamap, normalize_object_key,
    sanitize_download_filename, validate_and_normalize_folder_key,
    validate_and_normalize_object_key, SPOOLED_DATAMAP, VAULT_CANARY_OBJECT_KEY,
};
#[cfg(not(target_arch = "wasm32"))]
use crate::s3_utils::{
    escape_shell_double_quoted, unescape_shell_double_quoted,
    validate_tenant_name as s3_validate_tenant_name,
};
use std::cmp::Ordering;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// Owned connection details for streaming a bucket listing without borrowing the session.
/// Marked `#[frb(opaque)]` so `secret_key` remains strictly in Rust memory and is never
/// serialized onto the Dart GC heap.
#[flutter_rust_bridge::frb(opaque)]
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct GatewayListSource {
    pub(crate) endpoint: String,
    pub(crate) access_key: String,
    pub(crate) secret_key: String,
    pub(crate) bucket: String,
}

impl GatewayListSource {
    #[flutter_rust_bridge::frb(sync)]
    pub fn new(endpoint: String, access_key: String, secret_key: String, bucket: String) -> Self {
        Self {
            endpoint,
            access_key,
            secret_key,
            bucket,
        }
    }

    /// Clones connection credentials inside Rust memory while targeting `bucket`,
    /// avoiding any round-trip of `secret_key` through Dart.
    #[flutter_rust_bridge::frb(sync)]
    pub fn with_bucket(&self, bucket: String) -> Self {
        Self {
            endpoint: self.endpoint.clone(),
            access_key: self.access_key.clone(),
            secret_key: self.secret_key.clone(),
            bucket,
        }
    }

    /// Returns `true` when `endpoint`, `access_key`, and `secret_key` are all non-empty.
    #[flutter_rust_bridge::frb(sync)]
    pub fn is_configured(&self) -> bool {
        !self.endpoint.trim().is_empty()
            && !self.access_key.trim().is_empty()
            && !self.secret_key.trim().is_empty()
    }

    #[flutter_rust_bridge::frb(sync)]
    pub fn bucket(&self) -> String {
        self.bucket.clone()
    }
}

impl std::fmt::Debug for GatewayListSource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GatewayListSource")
            .field("endpoint", &self.endpoint)
            .field("access_key", &self.access_key)
            .field("secret_key", &"***REDACTED***")
            .field("bucket", &self.bucket)
            .finish()
    }
}

/// Streams the bucket listing to Dart one page at a time instead of buffering the
/// whole catalog in Rust. Errors surface as a stream error so the caller can skip pruning.
#[flutter_rust_bridge::frb(ignore, name = "_rust_stream_gateway_objects")]
pub fn stream_gateway_objects(
    source: &GatewayListSource,
    sink: crate::frb_generated::StreamSink<Vec<ObjectMetadata>>,
) -> Result<(), S3nomiError> {
    stream_gateway_objects_with_prefix(source, None, sink)
}

/// Streams the bucket listing (optionally filtered by `prefix`) to Dart one page at a time.
#[flutter_rust_bridge::frb(name = "streamGatewayObjects")]
pub fn stream_gateway_objects_with_prefix(
    source: &GatewayListSource,
    prefix: Option<String>,
    sink: crate::frb_generated::StreamSink<Vec<ObjectMetadata>>,
) -> Result<(), S3nomiError> {
    // Report failures through the stream itself. Returning `Err` from a stream
    // function only rejects its (unawaited) Dart Future, which surfaces as an
    // uncaught async error instead of reaching the caller's `await for`.
    if let Err(e) = stream_gateway_objects_inner(source, prefix.as_deref(), &sink) {
        let _ = sink.add_error(flutter_rust_bridge::for_generated::anyhow::Error::msg(
            e.to_stream_wire_string(),
        ));
    }
    Ok(())
}

pub(super) fn for_each_gateway_object_page<F>(
    source: &GatewayListSource,
    on_page: F,
) -> Result<(), S3nomiError>
where
    F: FnMut(Vec<ObjectMetadata>) -> Result<(), S3nomiError>,
{
    for_each_gateway_object_page_with_prefix(source, None, on_page)
}

pub(super) fn for_each_gateway_object_page_with_prefix<F>(
    source: &GatewayListSource,
    prefix: Option<&str>,
    mut on_page: F,
) -> Result<(), S3nomiError>
where
    F: FnMut(Vec<ObjectMetadata>) -> Result<(), S3nomiError>,
{
    let http_client = S3HttpClient::new(
        source.endpoint.clone(),
        source.access_key.clone(),
        source.secret_key.clone(),
    );
    if !http_client.is_configured() {
        if source.endpoint.trim().is_empty() {
            return Err(S3nomiError::invalid_endpoint(
                "Not connected to an S3nomi gateway",
            ));
        }
        return Err(S3nomiError::auth_failed(
            "Not connected to an S3nomi gateway",
        ));
    }
    if !is_endpoint_secure(&source.endpoint) {
        return Err(S3nomiError::insecure_endpoint(INSECURE_ENDPOINT_ERROR));
    }
    let bucket = source.bucket.trim();
    if bucket.is_empty() {
        return Ok(());
    }
    let clean_prefix = prefix.map(normalize_listing_prefix).unwrap_or_default();
    http_client.list_objects_paged(bucket, &clean_prefix, |page| {
        let metas: Vec<ObjectMetadata> = page
            .into_iter()
            .filter(|rec| !is_vault_canary_key(&rec.key))
            .map(|rec| ObjectMetadata {
                key: rec.key,
                size_bytes: rec.size_bytes,
                last_modified_epoch_ms: rec.last_modified,
                data_map: rec.data_map,
                batch_offset: rec.batch_offset,
                file_length: rec.file_length,
            })
            .collect();
        if metas.is_empty() {
            Ok(())
        } else {
            on_page(metas)
        }
    })
}

pub(super) fn stream_gateway_objects_inner(
    source: &GatewayListSource,
    prefix: Option<&str>,
    sink: &crate::frb_generated::StreamSink<Vec<ObjectMetadata>>,
) -> Result<(), S3nomiError> {
    for_each_gateway_object_page_with_prefix(source, prefix, |metas| {
        sink.add(metas)
            .map_err(|e| S3nomiError::stream_interrupted(format!("Stream closed: {}", e)))
    })
}

#[cfg(all(not(target_arch = "wasm32"), any(windows, test)))]
#[flutter_rust_bridge::frb(ignore)]
pub(crate) fn validate_windows_normal_component(part: &str) -> Result<(), S3nomiError> {
    if part.contains(':') {
        return Err(S3nomiError::filesystem_security(format!(
            "Path traversal error: NTFS Alternate Data Stream or colon is forbidden in Windows path component '{part}'"
        )));
    }
    if part
        .chars()
        .any(|c| c.is_control() || matches!(c, '<' | '>' | '"' | '|' | '?' | '*'))
    {
        return Err(S3nomiError::filesystem_security(format!(
            "Invalid characters in Windows target path component '{part}'"
        )));
    }
    if part.ends_with('.') || part.ends_with(' ') {
        return Err(S3nomiError::filesystem_security(format!(
            "Invalid Windows target path component '{part}': trailing dots or spaces are forbidden"
        )));
    }
    let stem = part.split('.').next().unwrap_or("");
    if crate::s3_utils::is_windows_reserved_device_stem(stem) {
        return Err(S3nomiError::filesystem_security(format!(
            "Invalid Windows target path component '{part}': reserved DOS device name"
        )));
    }
    Ok(())
}

#[cfg(not(target_arch = "wasm32"))]
pub(super) fn verify_no_symlink_components(
    file_path: &std::path::Path,
    overwrite: bool,
) -> Result<(), S3nomiError> {
    use std::path::{Component, PathBuf};

    let normalized = super::local_server::normalize_platform_system_root_path(file_path);
    let scan_path = normalized.as_path();

    let _ = scan_path
        .file_name()
        .filter(|n| !n.is_empty() && *n != "." && *n != "..")
        .ok_or_else(|| {
            S3nomiError::filesystem_security("Target path must specify a valid file name")
        })?;

    let mut cur = PathBuf::new();
    let mut components = scan_path.components().peekable();
    while let Some(comp) = components.next() {
        let is_last = components.peek().is_none();
        match comp {
            Component::Prefix(p) => cur.push(p.as_os_str()),
            Component::RootDir => cur.push(comp.as_os_str()),
            Component::CurDir => {
                if cur.as_os_str().is_empty() {
                    cur.push(".");
                }
            }
            Component::ParentDir => {
                return Err(S3nomiError::filesystem_security(
                    "Path traversal error: target path cannot contain '..' segments",
                ));
            }
            Component::Normal(part) => {
                #[cfg(windows)]
                if let Some(part_str) = part.to_str() {
                    validate_windows_normal_component(part_str)?;
                }
                cur.push(part);
                match std::fs::symlink_metadata(&cur) {
                    Ok(meta) => {
                        if meta.file_type().is_symlink() {
                            return Err(S3nomiError::filesystem_security(format!(
                                "Path traversal error: refusing to follow symlink at '{}'",
                                cur.display()
                            )));
                        }
                        if is_last {
                            if meta.file_type().is_dir() {
                                return Err(S3nomiError::filesystem_security(format!(
                                    "Target path '{}' is a directory",
                                    file_path.display()
                                )));
                            }
                            if !overwrite {
                                return Err(S3nomiError::already_exists(format!(
                                    "Refusing to overwrite existing file: {}",
                                    file_path.display()
                                )));
                            }
                        } else if !meta.file_type().is_dir() {
                            return Err(S3nomiError::filesystem_security(format!(
                                "Failed to create parent directory '{}': path component is not a directory",
                                cur.display()
                            )));
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                    Err(e) => {
                        return Err(S3nomiError::internal(format!(
                            "Failed to inspect path component '{}': {e}",
                            cur.display()
                        )));
                    }
                }
            }
        }
    }
    Ok(())
}

#[cfg(not(target_arch = "wasm32"))]
pub(super) fn prepare_and_canonicalize_download_target(
    file_path: &std::path::Path,
    overwrite: bool,
) -> Result<std::path::PathBuf, S3nomiError> {
    use std::path::{Component, Path, PathBuf};

    let normalized = super::local_server::normalize_platform_system_root_path(file_path);
    let scan_path = normalized.as_path();

    let file_name = scan_path
        .file_name()
        .filter(|n| !n.is_empty() && *n != "." && *n != "..")
        .ok_or_else(|| {
            S3nomiError::filesystem_security("Target path must specify a valid file name")
        })?;

    let parent = scan_path.parent().unwrap_or_else(|| Path::new(""));
    let mut cur = PathBuf::new();
    for comp in parent.components() {
        match comp {
            Component::Prefix(p) => cur.push(p.as_os_str()),
            Component::RootDir => cur.push(comp.as_os_str()),
            Component::CurDir => {
                if cur.as_os_str().is_empty() {
                    cur.push(".");
                }
            }
            Component::ParentDir => {
                return Err(S3nomiError::filesystem_security(
                    "Path traversal error: target path cannot contain '..' segments",
                ));
            }
            Component::Normal(part) => {
                #[cfg(windows)]
                if let Some(part_str) = part.to_str() {
                    validate_windows_normal_component(part_str)?;
                }
                cur.push(part);
                match std::fs::symlink_metadata(&cur) {
                    Ok(meta) => {
                        if meta.file_type().is_symlink() {
                            return Err(S3nomiError::filesystem_security(format!(
                                "Path traversal error: refusing to follow symlink at '{}'",
                                cur.display()
                            )));
                        }
                        if !meta.file_type().is_dir() {
                            return Err(S3nomiError::filesystem_security(format!(
                                "Failed to create parent directory '{}': path component is not a directory",
                                cur.display()
                            )));
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                        if let Err(create_err) = std::fs::create_dir(&cur) {
                            if create_err.kind() != std::io::ErrorKind::AlreadyExists {
                                return Err(S3nomiError::internal(format!(
                                    "Failed to create parent directory: {create_err}"
                                )));
                            }
                        }
                        let meta = std::fs::symlink_metadata(&cur).map_err(|e| {
                            S3nomiError::internal(format!(
                                "Failed to verify parent directory '{}': {e}",
                                cur.display()
                            ))
                        })?;
                        if meta.file_type().is_symlink() {
                            return Err(S3nomiError::filesystem_security(format!(
                                "Path traversal error: refusing to follow symlink at '{}'",
                                cur.display()
                            )));
                        }
                        if !meta.file_type().is_dir() {
                            return Err(S3nomiError::filesystem_security(format!(
                                "Failed to create parent directory '{}': path component is not a directory",
                                cur.display()
                            )));
                        }
                    }
                    Err(e) => {
                        return Err(S3nomiError::internal(format!(
                            "Failed to create parent directory: {e}"
                        )));
                    }
                }
            }
        }
    }

    let effective_parent = if cur.as_os_str().is_empty() {
        Path::new(".")
    } else {
        cur.as_path()
    };

    let canonical_parent = std::fs::canonicalize(effective_parent).map_err(|e| {
        S3nomiError::internal(format!(
            "Failed to canonicalize parent directory '{}': {e}",
            effective_parent.display()
        ))
    })?;

    let resolved_target = canonical_parent.join(file_name);
    verify_no_symlink_components(&resolved_target, overwrite)?;
    verify_no_symlink_components(scan_path, overwrite)?;

    Ok(resolved_target)
}

#[cfg(target_arch = "wasm32")]
pub(super) fn trigger_wasm_browser_download(
    payload_bytes: &[u8],
    target_path: &str,
) -> Result<(), S3nomiError> {
    use wasm_bindgen::JsCast;
    use wasm_bindgen::JsValue;

    let raw_name = std::path::Path::new(target_path)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or(target_path);
    let download_name = sanitize_download_filename(raw_name);

    let global = js_sys::global();
    let doc = js_sys::Reflect::get(&global, &JsValue::from_str("document"))
        .ok()
        .filter(|d| d.is_object() && !d.is_null() && !d.is_undefined())
        .ok_or_else(|| {
            S3nomiError::internal(
                "Browser DOM document is unavailable in Worker context; use downloadObjectToPayload and triggerBrowserDownload on the main UI thread",
            )
        })?;
    let create_el_fn = js_sys::Reflect::get(&doc, &JsValue::from_str("createElement"))
        .ok()
        .and_then(|v| v.dyn_into::<js_sys::Function>().ok())
        .ok_or_else(|| S3nomiError::internal("document.createElement is unavailable"))?;

    let u8_array = js_sys::Uint8Array::new_with_length(payload_bytes.len() as u32);
    u8_array.copy_from(payload_bytes);

    // Invoke optional `@visibleForTesting` Chrome download observer hook when installed
    // (`globalThis.__s3nomiTestDownloadHook(targetPath, chunkIndex, chunkBytes, isComplete, totalBytes, blake3Hex)`).
    if let Ok(hook_val) =
        js_sys::Reflect::get(&global, &JsValue::from_str("__s3nomiTestDownloadHook"))
    {
        if let Ok(hook_fn) = hook_val.dyn_into::<js_sys::Function>() {
            let blake3_hex = blake3::hash(payload_bytes).to_hex().to_string();
            let args = js_sys::Array::new();
            args.push(&JsValue::from_str(target_path));
            args.push(&JsValue::from_f64(0.0));
            args.push(&u8_array);
            args.push(&JsValue::from_bool(true));
            args.push(&JsValue::from_f64(payload_bytes.len() as f64));
            args.push(&JsValue::from_str(&blake3_hex));
            let _ = js_sys::Reflect::apply(&hook_fn, &global, &args);
        }
    }

    let parts = js_sys::Array::new();
    parts.push(&u8_array);

    let blob_opts = js_sys::Object::new();
    let _ = js_sys::Reflect::set(
        &blob_opts,
        &JsValue::from_str("type"),
        &JsValue::from_str("application/octet-stream"),
    );

    let blob_ctor = js_sys::Reflect::get(&global, &JsValue::from_str("Blob"))
        .map_err(|_| S3nomiError::internal("Browser Blob API is unavailable"))?;
    let blob_ctor_fn = blob_ctor
        .dyn_ref::<js_sys::Function>()
        .ok_or_else(|| S3nomiError::internal("Browser Blob constructor is unavailable"))?;

    let blob_args = js_sys::Array::of2(&parts, &blob_opts);
    let blob = js_sys::Reflect::construct(blob_ctor_fn, &blob_args)
        .map_err(|_| S3nomiError::internal("Failed to construct download Blob"))?;

    let url_obj = js_sys::Reflect::get(&global, &JsValue::from_str("URL"))
        .map_err(|_| S3nomiError::internal("Browser URL API is unavailable"))?;
    let create_obj_url = js_sys::Reflect::get(&url_obj, &JsValue::from_str("createObjectURL"))
        .ok()
        .and_then(|v| v.dyn_into::<js_sys::Function>().ok())
        .ok_or_else(|| S3nomiError::internal("URL.createObjectURL is unavailable"))?;
    let revoke_obj_url = js_sys::Reflect::get(&url_obj, &JsValue::from_str("revokeObjectURL"))
        .ok()
        .and_then(|v| v.dyn_into::<js_sys::Function>().ok());

    let object_url = create_obj_url
        .call1(&url_obj, &blob)
        .map_err(|_| S3nomiError::internal("URL.createObjectURL failed"))?;

    let click_result: Result<(), S3nomiError> = (|| {
        let anchor = create_el_fn
            .call1(&doc, &JsValue::from_str("a"))
            .map_err(|_| S3nomiError::internal("Failed to create download anchor element"))?;
        let _ = js_sys::Reflect::set(&anchor, &JsValue::from_str("href"), &object_url);
        let _ = js_sys::Reflect::set(
            &anchor,
            &JsValue::from_str("download"),
            &JsValue::from_str(&download_name),
        );
        let body = js_sys::Reflect::get(&doc, &JsValue::from_str("body")).ok();
        let appended = if let Some(ref b) = body {
            if b.is_object() && !b.is_null() {
                js_sys::Reflect::get(b, &JsValue::from_str("appendChild"))
                    .ok()
                    .and_then(|f| f.dyn_into::<js_sys::Function>().ok())
                    .and_then(|f| f.call1(b, &anchor).ok())
                    .is_some()
            } else {
                false
            }
        } else {
            false
        };
        let click_fn = js_sys::Reflect::get(&anchor, &JsValue::from_str("click"))
            .ok()
            .and_then(|v| v.dyn_into::<js_sys::Function>().ok())
            .ok_or_else(|| S3nomiError::internal("Anchor click method is unavailable"))?;
        let click_res = click_fn
            .call0(&anchor)
            .map(|_| ())
            .map_err(|_| S3nomiError::internal("Anchor click invocation failed"));
        if appended {
            if let Some(ref b) = body {
                if let Some(remove_fn) = js_sys::Reflect::get(b, &JsValue::from_str("removeChild"))
                    .ok()
                    .and_then(|f| f.dyn_into::<js_sys::Function>().ok())
                {
                    let _ = remove_fn.call1(b, &anchor);
                }
            }
        }
        click_res
    })();

    if let Err(err) = click_result {
        if let Some(revoke_fn) = revoke_obj_url {
            let _ = revoke_fn.call1(&url_obj, &object_url);
        }
        return Err(err);
    }

    if let Some(revoke_fn) = revoke_obj_url {
        let scheduled = js_sys::Reflect::get(&global, &JsValue::from_str("setTimeout"))
            .ok()
            .and_then(|v| v.dyn_into::<js_sys::Function>().ok())
            .and_then(|set_timeout_fn| {
                let bound_revoke = revoke_fn.bind1(&url_obj, &object_url);
                set_timeout_fn
                    .call2(&global, &bound_revoke, &JsValue::from_f64(30_000.0))
                    .ok()
            })
            .is_some();
        if !scheduled {
            let _ = revoke_fn.call1(&url_obj, &object_url);
        }
    }

    Ok(())
}

struct MultipartAbortGuard<'a> {
    http_client: &'a S3HttpClient,
    bucket: &'a str,
    key: &'a str,
    upload_id: &'a str,
    active: bool,
}

impl<'a> MultipartAbortGuard<'a> {
    fn new(
        http_client: &'a S3HttpClient,
        bucket: &'a str,
        key: &'a str,
        upload_id: &'a str,
    ) -> Self {
        Self {
            http_client,
            bucket,
            key,
            upload_id,
            active: true,
        }
    }

    fn defuse(&mut self) {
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
    }
}

struct StreamingUploadInner {
    http_client: S3HttpClient,
    target_bucket: String,
    clean_key: String,
    is_sync: bool,
    upload_id: Option<String>,
    encryptor: crate::api::payload::StreamEncryptorV3,
    completed_parts: Vec<(i32, String)>,
    total_wire_bytes: u64,
    finished_or_aborted: bool,
}

impl Drop for StreamingUploadInner {
    fn drop(&mut self) {
        if !self.finished_or_aborted {
            if let Some(ref uid) = self.upload_id {
                let _ = self.http_client.abort_multipart_upload(
                    &self.target_bucket,
                    &self.clean_key,
                    uid,
                );
            }
            self.finished_or_aborted = true;
        }
    }
}

/// Opaque handle for chunked streaming AEAD + S3 Multipart uploads (e.g. Web `Blob.slice` uploads).
/// Automatically fires `AbortMultipartUpload` on drop if not finalized.
#[flutter_rust_bridge::frb(opaque)]
pub struct StreamingUploadSession {
    inner: std::sync::Mutex<StreamingUploadInner>,
}

struct StreamingDownloadInner {
    http_client: S3HttpClient,
    target_bucket: String,
    clean_key: String,
    etag: String,
    layout: crate::api::payload::V3WireLayout,
    decryptor: crate::api::payload::StreamDecryptorV3,
    buffered_first_chunk: Option<Zeroizing<Vec<u8>>>,
    yielded_chunks: u32,
    hasher: blake3::Hasher,
}

impl Drop for StreamingDownloadInner {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.hasher.zeroize();
    }
}

/// Opaque handle for chunked Range (`If-Match`) streaming AEAD downloads with ~8 MiB peak memory.
#[flutter_rust_bridge::frb(opaque)]
pub struct StreamingDownloadSession {
    inner: std::sync::Mutex<StreamingDownloadInner>,
    total_plaintext_bytes: u64,
    total_chunks: u32,
}

impl StreamingDownloadSession {
    #[flutter_rust_bridge::frb(sync)]
    pub fn total_plaintext_bytes(&self) -> u64 {
        self.total_plaintext_bytes
    }

    #[flutter_rust_bridge::frb(sync)]
    pub fn total_chunks(&self) -> u32 {
        self.total_chunks
    }

    #[flutter_rust_bridge::frb(sync)]
    pub fn blake3_hex(&self) -> String {
        let guard = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        guard.hasher.finalize().to_hex().to_string()
    }
}

impl S3nomiSession {
    #[flutter_rust_bridge::frb(ignore)]
    pub(super) fn reject_reserved_canary_key(clean_key: &str) -> Result<(), S3nomiError> {
        if is_vault_canary_key(clean_key) {
            return Err(S3nomiError::invalid_object_key(format!(
                "Object key '{VAULT_CANARY_OBJECT_KEY}' is reserved for S3nomi vault key verification"
            )));
        }
        Ok(())
    }

    #[flutter_rust_bridge::frb(ignore)]
    pub(super) fn ensure_bucket_vault_verified_for_write(
        &self,
        target_bucket: &str,
    ) -> Result<(), S3nomiError> {
        let clean_bucket = crate::s3_utils::normalize_bucket_name(target_bucket);
        if clean_bucket.is_empty() {
            return Ok(());
        }
        let should_verify = {
            let inner = self.read_inner();
            if !inner.vault_canary_guard_enabled || inner.is_worker_session {
                return Ok(());
            }
            if let Some(ref key) = inner.derived_key {
                let kh = S3nomiSessionInner::compute_key_commitment(key);
                !inner.is_bucket_vault_verified(clean_bucket, &kh)
            } else {
                true
            }
        };
        if should_verify {
            let _ = self.verify_bucket_vault(Some(clean_bucket.to_string()), true)?;
        }
        Ok(())
    }

    /// Zero-happy-path-overhead diagnostic enricher (`29.6`, `29.37`): when an object download fails
    /// ChaCha20-Poly1305 AEAD verification (`S3nomiErrorCode::AeadDecryptionFailed`), probes
    /// `.s3nomi-vault-canary.v3` (if present in `target_bucket`) so wrong-tenant / case-mismatched
    /// `tenant_id` errors are reported explicitly instead of surfacing an opaque AEAD tag failure.
    #[flutter_rust_bridge::frb(ignore)]
    fn diagnose_object_decryption_error(
        &self,
        http_client: &S3HttpClient,
        target_bucket: &str,
        clean_key: &str,
        mut derived_key: [u8; 32],
        aead_err: S3nomiError,
        already_prefixed: bool,
    ) -> S3nomiError {
        if aead_err.code == S3nomiErrorCode::AeadDecryptionFailed
            && !target_bucket.trim().is_empty()
        {
            let effective_tenant = self.read_inner().config.tenant.trim().to_string();
            if let Ok(Some(canary_bytes)) =
                http_client.get_object_optional(target_bucket, VAULT_CANARY_OBJECT_KEY, 65_536)
            {
                if !canary_bytes.is_empty() {
                    if let Err(canary_diag) =
                        crate::api::payload::S3nomiPayload::verify_vault_canary_v3(
                            &canary_bytes,
                            derived_key,
                            target_bucket,
                            &effective_tenant,
                        )
                    {
                        derived_key.zeroize();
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
        derived_key.zeroize();
        if already_prefixed {
            aead_err
        } else {
            aead_err.with_prefix(format!("Failed to decrypt '{clean_key}'"))
        }
    }

    #[flutter_rust_bridge::frb(ignore, name = "_rust_upload_payload")]
    pub fn upload_payload(
        &self,
        key: String,
        payload: &crate::api::payload::S3nomiPayload,
    ) -> Result<ObjectMetadata, S3nomiError> {
        self.upload_payload_in_bucket(key, payload, None)
    }

    #[flutter_rust_bridge::frb(name = "upload_payload")]
    pub fn upload_payload_in_bucket(
        &self,
        key: String,
        payload: &crate::api::payload::S3nomiPayload,
        bucket: Option<String>,
    ) -> Result<ObjectMetadata, S3nomiError> {
        let is_sync = !self.is_fast_mode();
        self.upload_payload_mode_in_bucket(key, payload, is_sync, bucket)
    }

    #[flutter_rust_bridge::frb(ignore, name = "_rust_upload_payload_mode")]
    pub fn upload_payload_mode(
        &self,
        key: String,
        payload: &crate::api::payload::S3nomiPayload,
        is_sync: bool,
    ) -> Result<ObjectMetadata, S3nomiError> {
        self.upload_payload_mode_in_bucket(key, payload, is_sync, None)
    }

    #[flutter_rust_bridge::frb(name = "upload_payload_mode")]
    pub fn upload_payload_mode_in_bucket(
        &self,
        key: String,
        payload: &crate::api::payload::S3nomiPayload,
        is_sync: bool,
        bucket: Option<String>,
    ) -> Result<ObjectMetadata, S3nomiError> {
        let clean_key = validate_and_normalize_object_key(&key)?;
        Self::reject_reserved_canary_key(&clean_key)?;
        let encrypted_bytes = if clean_key.ends_with('/') {
            let _ = self.read_inner().require_http_client()?;
            bytes::Bytes::new()
        } else if payload.is_envelope_encrypted() {
            let _ = self.read_inner().require_http_client()?;
            bytes::Bytes::copy_from_slice(payload.get_data())
        } else {
            {
                let inner = self.read_inner();
                if !inner.has_vault_key_configured() {
                    return Err(S3nomiError::missing_vault_key(
                        "Vault passphrase is required for zero-knowledge encryption/decryption",
                    ));
                }
                let _ = inner.require_http_client()?;
            }
            let derived_key = Zeroizing::new(self.derive_vault_key()?);
            payload.to_envelope_bytes_with_key(*derived_key)?
        };
        self.upload_payload_internal(clean_key, encrypted_bytes, is_sync, bucket)
    }

    #[flutter_rust_bridge::frb(ignore, name = "_rust_upload_file_from_path")]
    pub fn upload_file_from_path(
        &self,
        key: String,
        file_path: String,
    ) -> Result<ObjectMetadata, S3nomiError> {
        self.upload_file_from_path_in_bucket(key, file_path, None)
    }

    #[flutter_rust_bridge::frb(name = "upload_file_from_path")]
    pub fn upload_file_from_path_in_bucket(
        &self,
        key: String,
        file_path: String,
        bucket: Option<String>,
    ) -> Result<ObjectMetadata, S3nomiError> {
        let is_sync = !self.is_fast_mode();
        self.upload_file_from_path_mode_in_bucket(key, file_path, is_sync, bucket)
    }

    #[flutter_rust_bridge::frb(ignore, name = "_rust_upload_file_from_path_mode")]
    pub fn upload_file_from_path_mode(
        &self,
        key: String,
        file_path: String,
        is_sync: bool,
    ) -> Result<ObjectMetadata, S3nomiError> {
        self.upload_file_from_path_mode_in_bucket(key, file_path, is_sync, None)
    }

    #[flutter_rust_bridge::frb(name = "upload_file_from_path_mode")]
    pub fn upload_file_from_path_mode_in_bucket(
        &self,
        key: String,
        file_path: String,
        is_sync: bool,
        bucket: Option<String>,
    ) -> Result<ObjectMetadata, S3nomiError> {
        let clean_key = validate_and_normalize_object_key(&key)?;
        Self::reject_reserved_canary_key(&clean_key)?;
        if clean_key.ends_with('/') {
            let _ = self.read_inner().require_http_client()?;
            let _ = crate::api::payload::S3nomiPayload::from_file(&file_path)?;
            return self.upload_payload_internal(clean_key, bytes::Bytes::new(), is_sync, bucket);
        }

        {
            let inner = self.read_inner();
            if !inner.has_vault_key_configured() {
                return Err(S3nomiError::missing_vault_key(
                    "Vault passphrase is required for zero-knowledge encryption/decryption",
                ));
            }
            let _ = inner.require_http_client()?;
        }

        #[cfg(target_arch = "wasm32")]
        {
            let payload = crate::api::payload::S3nomiPayload::from_file(&file_path)?;
            let derived_key = Zeroizing::new(self.derive_vault_key()?);
            let encrypted_bytes = payload.into_envelope_bytes_with_key(*derived_key)?;
            return self.upload_payload_internal(clean_key, encrypted_bytes, is_sync, bucket);
        }

        #[cfg(not(target_arch = "wasm32"))]
        {
            use crate::api::payload::{
                S3nomiPayload, StreamEncryptorV3, DEFAULT_STREAM_CHUNK_SHIFT,
                ENVELOPE_OVERHEAD_LEN, MAX_STREAM_UPLOAD_BYTES, STREAM_CHUNK_PLAIN_LEN,
            };
            use std::io::Read;

            let (mut file, file_len) =
                S3nomiPayload::open_verified_regular_file(&file_path, MAX_STREAM_UPLOAD_BYTES)?;
            let derived_key = Zeroizing::new(self.derive_vault_key()?);

            if file_len <= STREAM_CHUNK_PLAIN_LEN as u64 {
                let cap = (file_len as usize).saturating_add(ENVELOPE_OVERHEAD_LEN);
                let mut raw = Vec::with_capacity(cap);
                (&mut file)
                    .take((STREAM_CHUNK_PLAIN_LEN as u64) + 1)
                    .read_to_end(&mut raw)
                    .map_err(|e| {
                        S3nomiError::internal(format!("Failed to read file {file_path}: {e}"))
                    })?;
                if raw.len() <= STREAM_CHUNK_PLAIN_LEN {
                    let payload = S3nomiPayload::new(raw);
                    let encrypted_bytes = payload.into_envelope_bytes_with_key(*derived_key)?;
                    return self.upload_payload_internal(
                        clean_key,
                        encrypted_bytes,
                        is_sync,
                        bucket,
                    );
                }
                // File grew past 8 MiB concurrently: fall through to streaming multipart after rewind
                use std::io::{Seek, SeekFrom};
                file.seek(SeekFrom::Start(0)).map_err(|e| {
                    S3nomiError::internal(format!("Failed to seek {file_path}: {e}"))
                })?;
            }

            let (http_client, target_bucket) = {
                let inner = self.read_inner();
                let http_client = inner.require_http_client()?;
                let target_bucket = inner.resolve_target_bucket(bucket);
                if !target_bucket.is_empty() {
                    validate_bucket_name(&target_bucket)?;
                }
                (http_client, target_bucket)
            };
            self.ensure_bucket_vault_verified_for_write(&target_bucket)?;

            let upload_id = http_client.create_multipart_upload(&target_bucket, &clean_key)?;
            let mut abort_guard =
                MultipartAbortGuard::new(&http_client, &target_bucket, &clean_key, &upload_id);
            let mut encryptor = StreamEncryptorV3::new(*derived_key, DEFAULT_STREAM_CHUNK_SHIFT)?;
            let mut plain_buf: Zeroizing<Vec<u8>> =
                Zeroizing::new(vec![0u8; STREAM_CHUNK_PLAIN_LEN]);
            let mut parts: Vec<(i32, String)> = Vec::new();
            let mut total_wire_bytes: u64 = 0;
            let mut carry_byte: Option<u8> = None;

            loop {
                if http_client.is_cancelled() {
                    return Err(S3nomiError::cancelled());
                }
                plain_buf.resize(STREAM_CHUNK_PLAIN_LEN, 0);
                let mut filled = 0usize;
                if let Some(b) = carry_byte.take() {
                    plain_buf[0] = b;
                    filled = 1;
                }
                while filled < STREAM_CHUNK_PLAIN_LEN {
                    match file.read(&mut plain_buf[filled..]) {
                        Ok(0) => break,
                        Ok(n) => filled += n,
                        Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                        Err(e) => {
                            return Err(S3nomiError::internal(format!(
                                "Failed reading {file_path}: {e}"
                            )))
                        }
                    }
                }
                plain_buf.truncate(filled);

                // 1-byte EOF lookahead so exact 8 MiB multiples mark the final 8 MiB chunk `is_final = true`
                let mut lookahead = [0u8; 1];
                let peek_n = loop {
                    match file.read(&mut lookahead) {
                        Ok(n) => break n,
                        Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                        Err(e) => {
                            return Err(S3nomiError::internal(format!(
                                "Failed reading {file_path}: {e}"
                            )))
                        }
                    }
                };
                let is_final = if peek_n == 0 {
                    true
                } else {
                    carry_byte = Some(lookahead[0]);
                    false
                };

                let part_number = (encryptor.next_chunk_index() as i32)
                    .checked_add(1)
                    .ok_or_else(|| S3nomiError::internal("Multipart part number overflow"))?;
                if part_number > crate::api::payload::MAX_STREAM_PARTS as i32 {
                    return Err(S3nomiError::object_too_large_for_buffer(format!(
                        "File exceeds maximum S3 Multipart Upload limit of {} parts",
                        crate::api::payload::MAX_STREAM_PARTS
                    )));
                }

                let enc_frame = encryptor.encrypt_chunk(&plain_buf, is_final)?;
                plain_buf.zeroize();
                total_wire_bytes = total_wire_bytes.saturating_add(enc_frame.len() as u64);
                let etag = http_client.upload_part(
                    &target_bucket,
                    &clean_key,
                    &upload_id,
                    part_number,
                    bytes::Bytes::from(enc_frame),
                )?;
                parts.push((part_number, etag));

                if is_final {
                    break;
                }
            }

            // If file shrunk concurrently to <= 1 part during read, abort multipart and single-PUT if 1 part
            if parts.len() == 1 {
                // Single-part CompleteMultipartUpload is valid on S3/s3nomi (`part_rows.len() == 1` skips 5 MiB check!)
            }

            let res = http_client.complete_multipart_upload(
                &target_bucket,
                &clean_key,
                &upload_id,
                &parts,
                is_sync,
                total_wire_bytes,
            )?;
            abort_guard.defuse();
            drop(abort_guard);
            Ok(self.record_uploaded_object_metadata(
                target_bucket,
                clean_key,
                total_wire_bytes,
                res,
            ))
        }
    }

    /// Starts a chunked streaming AEAD upload session (used on Web with `Blob.slice` to upload
    /// multi-GB files without materializing the whole file in JS or WASM memory).
    pub fn begin_streaming_upload(
        &self,
        key: String,
        total_plaintext_bytes: u64,
        is_sync: bool,
        bucket: Option<String>,
    ) -> Result<StreamingUploadSession, S3nomiError> {
        use crate::api::payload::{
            StreamEncryptorV3, DEFAULT_STREAM_CHUNK_SHIFT, MAX_STREAM_UPLOAD_BYTES,
            STREAM_CHUNK_PLAIN_LEN,
        };

        let clean_key = validate_and_normalize_object_key(&key)?;
        Self::reject_reserved_canary_key(&clean_key)?;
        if clean_key.ends_with('/') {
            return Err(S3nomiError::invalid_object_key(
                "Folder markers should be created with createFolder",
            ));
        }
        if total_plaintext_bytes > MAX_STREAM_UPLOAD_BYTES {
            return Err(S3nomiError::object_too_large_for_buffer(format!(
                "File size ({} MB) exceeds maximum supported streaming upload size ({} MB)",
                total_plaintext_bytes / (1024 * 1024),
                MAX_STREAM_UPLOAD_BYTES / (1024 * 1024)
            )));
        }

        let (http_client, target_bucket) = {
            let inner = self.read_inner();
            if !inner.has_vault_key_configured() {
                return Err(S3nomiError::missing_vault_key(
                    "Vault passphrase is required for zero-knowledge encryption/decryption",
                ));
            }
            let http_client = inner.require_http_client()?;
            let target_bucket = inner.resolve_target_bucket(bucket);
            if !target_bucket.is_empty() {
                validate_bucket_name(&target_bucket)?;
            }
            (http_client, target_bucket)
        };
        let derived_key = Zeroizing::new(self.derive_vault_key()?);
        self.ensure_bucket_vault_verified_for_write(&target_bucket)?;

        let encryptor = StreamEncryptorV3::new(*derived_key, DEFAULT_STREAM_CHUNK_SHIFT)?;
        let upload_id = if total_plaintext_bytes > STREAM_CHUNK_PLAIN_LEN as u64 {
            Some(http_client.create_multipart_upload(&target_bucket, &clean_key)?)
        } else {
            None
        };

        Ok(StreamingUploadSession {
            inner: std::sync::Mutex::new(StreamingUploadInner {
                http_client,
                target_bucket,
                clean_key,
                is_sync,
                upload_id,
                encryptor,
                completed_parts: Vec::new(),
                total_wire_bytes: 0,
                finished_or_aborted: false,
            }),
        })
    }

    /// Encrypts and uploads the next `<= 8 MiB` plaintext chunk for `upload`.
    /// Returns `Ok(Some(ObjectMetadata))` when `is_final == true`, or `Ok(None)` for intermediate parts.
    pub fn upload_streaming_chunk(
        &self,
        upload: &StreamingUploadSession,
        mut plaintext_chunk: Vec<u8>,
        is_final: bool,
    ) -> Result<Option<ObjectMetadata>, S3nomiError> {
        use zeroize::Zeroize;

        let mut guard = upload.inner.lock().unwrap_or_else(|p| p.into_inner());
        if guard.finished_or_aborted {
            plaintext_chunk.zeroize();
            return Err(S3nomiError::internal(
                "Streaming upload session is already finalized or aborted",
            ));
        }
        if guard.http_client.is_cancelled() {
            plaintext_chunk.zeroize();
            if let Some(ref uid) = guard.upload_id {
                let _ = guard.http_client.abort_multipart_upload(
                    &guard.target_bucket,
                    &guard.clean_key,
                    uid,
                );
            }
            guard.finished_or_aborted = true;
            return Err(S3nomiError::cancelled());
        }

        let part_number = (guard.encryptor.next_chunk_index() as i32) + 1;
        let enc_res = guard.encryptor.encrypt_chunk(&plaintext_chunk, is_final);
        plaintext_chunk.zeroize();
        let enc_frame = match enc_res {
            Ok(f) => f,
            Err(e) => {
                if let Some(ref uid) = guard.upload_id {
                    let _ = guard.http_client.abort_multipart_upload(
                        &guard.target_bucket,
                        &guard.clean_key,
                        uid,
                    );
                }
                guard.finished_or_aborted = true;
                return Err(e);
            }
        };
        guard.total_wire_bytes = guard
            .total_wire_bytes
            .saturating_add(enc_frame.len() as u64);

        if guard.upload_id.is_none() {
            if !is_final {
                // Caller passed more than 1 chunk despite `total_plaintext_bytes <= 8 MiB`: promote to Multipart!
                let uid = guard
                    .http_client
                    .create_multipart_upload(&guard.target_bucket, &guard.clean_key)?;
                guard.upload_id = Some(uid);
            } else {
                let target_bucket = guard.target_bucket.clone();
                let clean_key = guard.clean_key.clone();
                let is_sync = guard.is_sync;
                let total_wire = guard.total_wire_bytes;
                let res = guard.http_client.put_object_advanced(
                    &target_bucket,
                    &clean_key,
                    bytes::Bytes::from(enc_frame),
                    is_sync,
                );
                guard.finished_or_aborted = true;
                let put_res = res?;
                drop(guard);
                return Ok(Some(self.record_uploaded_object_metadata(
                    target_bucket,
                    clean_key,
                    total_wire,
                    put_res,
                )));
            }
        }

        let uid = guard.upload_id.clone().unwrap_or_default();
        let etag = match guard.http_client.upload_part(
            &guard.target_bucket,
            &guard.clean_key,
            &uid,
            part_number,
            bytes::Bytes::from(enc_frame),
        ) {
            Ok(t) => t,
            Err(e) => {
                let _ = guard.http_client.abort_multipart_upload(
                    &guard.target_bucket,
                    &guard.clean_key,
                    &uid,
                );
                guard.finished_or_aborted = true;
                return Err(e);
            }
        };
        guard.completed_parts.push((part_number, etag));

        if !is_final {
            return Ok(None);
        }

        let target_bucket = guard.target_bucket.clone();
        let clean_key = guard.clean_key.clone();
        let is_sync = guard.is_sync;
        let total_wire = guard.total_wire_bytes;
        let parts = guard.completed_parts.clone();
        let complete_res = guard.http_client.complete_multipart_upload(
            &target_bucket,
            &clean_key,
            &uid,
            &parts,
            is_sync,
            total_wire,
        );
        if complete_res.is_err() {
            let _ = guard
                .http_client
                .abort_multipart_upload(&target_bucket, &clean_key, &uid);
        }
        guard.finished_or_aborted = true;
        let put_res = complete_res?;
        drop(guard);
        Ok(Some(self.record_uploaded_object_metadata(
            target_bucket,
            clean_key,
            total_wire,
            put_res,
        )))
    }

    /// Explicitly aborts an in-flight `StreamingUploadSession` and removes gateway `.part` files.
    pub fn abort_streaming_upload(
        &self,
        upload: &StreamingUploadSession,
    ) -> Result<(), S3nomiError> {
        let mut guard = upload.inner.lock().unwrap_or_else(|p| p.into_inner());
        if guard.finished_or_aborted {
            return Ok(());
        }
        guard.finished_or_aborted = true;
        if let Some(ref uid) = guard.upload_id {
            guard.http_client.abort_multipart_upload(
                &guard.target_bucket,
                &guard.clean_key,
                uid,
            )?;
        }
        Ok(())
    }

    /// Begins a chunked Range (`If-Match`) streaming download, fetching and authenticating Chunk 0
    /// immediately so passphrase or corruption errors fail before opening a local output stream.
    pub fn begin_streaming_download(
        &self,
        key: String,
        bucket: Option<String>,
    ) -> Result<StreamingDownloadSession, S3nomiError> {
        use crate::api::payload::{
            EnvelopeHeaderV3, StreamDecryptorV3, V3WireLayout, ENVELOPE_HEADER_LEN,
            STREAM_FRAME_WIRE_LEN,
        };

        let trimmed_key = normalize_object_key(&key);
        if is_empty_or_slash_only_key(trimmed_key) {
            return Err(S3nomiError::invalid_object_key(
                "Object key cannot be empty",
            ));
        }
        Self::reject_reserved_canary_key(trimmed_key)?;
        if trimmed_key.ends_with('/') {
            return Err(S3nomiError::invalid_object_key(
                "Cannot download a folder marker as a single file",
            ));
        }

        let (http_client, target_bucket) = {
            let inner = self.read_inner();
            let target_bucket = inner.resolve_target_bucket(bucket);
            if inner.http_client.is_configured() && !inner.has_vault_key_configured() {
                return Err(S3nomiError::missing_vault_key(
                    "Vault passphrase is required for zero-knowledge encryption/decryption",
                ));
            }
            let http_client = inner.require_http_client()?;
            if target_bucket.trim().is_empty() {
                return Err(S3nomiError::invalid_bucket_name(
                    "Target bucket cannot be empty",
                ));
            }
            (http_client, target_bucket)
        };
        let derived_key = Zeroizing::new(self.derive_vault_key()?);

        let chunk0_max_end = ((ENVELOPE_HEADER_LEN + STREAM_FRAME_WIRE_LEN) as u64) - 1;
        let first_range =
            http_client.get_object_range(&target_bucket, trimmed_key, 0, chunk0_max_end, None)?;
        if first_range.bytes.len() < ENVELOPE_HEADER_LEN {
            return Err(S3nomiError::internal(format!(
                "Failed to decrypt '{trimmed_key}': Payload too short for ChaCha20-Poly1305 v3 envelope"
            )));
        }

        let header = EnvelopeHeaderV3::decode(&first_range.bytes[..ENVELOPE_HEADER_LEN])
            .map_err(|e| e.with_prefix(format!("Failed to decrypt '{trimmed_key}'")))?;
        let layout = V3WireLayout::compute(header, first_range.total_object_size)
            .map_err(|e| e.with_prefix(format!("Failed to decrypt '{trimmed_key}'")))?;
        let (_, expected_end0) = layout.chunk_wire_range(0)?;

        // If header configured a larger `chunk_shift` (e.g. 24 = 16 MiB) than our initial 8 MiB probe,
        // fetch the exact remainder of chunk 0 using `If-Match`.
        let mut raw_chunk0 = first_range.bytes;
        if (raw_chunk0.len() as u64) < expected_end0 {
            let extra = http_client.get_object_range(
                &target_bucket,
                trimmed_key,
                raw_chunk0.len() as u64,
                expected_end0 - 1,
                if first_range.etag.is_empty() {
                    None
                } else {
                    Some(first_range.etag.as_str())
                },
            )?;
            raw_chunk0.extend_from_slice(&extra.bytes);
        } else if (raw_chunk0.len() as u64) > expected_end0 {
            raw_chunk0.truncate(expected_end0 as usize);
        }
        if (raw_chunk0.len() as u64) != expected_end0 {
            return Err(S3nomiError::stream_interrupted(format!(
                "Failed to decrypt '{trimmed_key}': truncated chunk 0 ({} of {expected_end0} bytes)",
                raw_chunk0.len()
            )));
        }

        let mut decryptor =
            StreamDecryptorV3::from_header_bytes(*derived_key, &raw_chunk0[..ENVELOPE_HEADER_LEN])
                .map_err(|e| e.with_prefix(format!("Failed to decrypt '{trimmed_key}'")))?;
        let is_final = layout.total_chunks == 1;
        let mut frame0 = Zeroizing::new(raw_chunk0[ENVELOPE_HEADER_LEN..].to_vec());
        if let Err(e) = decryptor.decrypt_chunk_in_place(&mut frame0, is_final) {
            return Err(self.diagnose_object_decryption_error(
                &http_client,
                &target_bucket,
                trimmed_key,
                *derived_key,
                e,
                false,
            ));
        }

        Ok(StreamingDownloadSession {
            total_plaintext_bytes: layout.total_plaintext_len,
            total_chunks: layout.total_chunks,
            inner: std::sync::Mutex::new(StreamingDownloadInner {
                http_client,
                target_bucket,
                clean_key: trimmed_key.to_string(),
                etag: first_range.etag,
                layout,
                decryptor,
                buffered_first_chunk: Some(frame0),
                yielded_chunks: 0,
                hasher: blake3::Hasher::new(),
            }),
        })
    }

    /// Reads, authenticates, and decrypts the next chunk (`<= 8 MiB`) from an active
    /// `StreamingDownloadSession`, returning `Ok(None)` after the final authenticated frame.
    pub fn read_next_streaming_download_chunk(
        &self,
        download: &StreamingDownloadSession,
    ) -> Result<Option<Vec<u8>>, S3nomiError> {
        let mut guard = download.inner.lock().unwrap_or_else(|p| p.into_inner());
        if guard.http_client.is_cancelled() {
            return Err(S3nomiError::cancelled());
        }
        if guard.yielded_chunks >= guard.layout.total_chunks {
            if !guard.decryptor.is_finished() {
                return Err(S3nomiError::aead_decryption_failed(
                    "Decryption failure: stream ended without authenticated final frame",
                ));
            }
            return Ok(None);
        }

        if guard.yielded_chunks == 0 {
            if let Some(mut first) = guard.buffered_first_chunk.take() {
                guard.hasher.update(&first);
                guard.yielded_chunks = 1;
                return Ok(Some(std::mem::take(&mut *first)));
            }
        }

        let idx = guard.yielded_chunks;
        let (start, end_excl) = guard.layout.chunk_wire_range(idx)?;
        let if_match = if guard.etag.is_empty() {
            None
        } else {
            Some(guard.etag.as_str())
        };
        let range_res = guard.http_client.get_object_range(
            &guard.target_bucket,
            &guard.clean_key,
            start,
            end_excl - 1,
            if_match,
        )?;
        let expected_len = (end_excl - start) as usize;
        if range_res.bytes.len() != expected_len {
            return Err(S3nomiError::stream_interrupted(format!(
                "Failed to decrypt '{}': incomplete Range frame {} ({} of {expected_len} bytes)",
                guard.clean_key,
                idx,
                range_res.bytes.len()
            )));
        }

        let is_final = idx + 1 == guard.layout.total_chunks;
        let mut frame = Zeroizing::new(range_res.bytes);
        let clean_key_copy = guard.clean_key.clone();
        guard
            .decryptor
            .decrypt_chunk_in_place(&mut frame, is_final)
            .map_err(|e| e.with_prefix(format!("Failed to decrypt '{clean_key_copy}'")))?;
        guard.hasher.update(&frame);
        guard.yielded_chunks = idx + 1;
        Ok(Some(std::mem::take(&mut *frame)))
    }

    #[flutter_rust_bridge::frb(ignore, name = "_rust_upload_object")]
    pub fn upload_object(
        &self,
        key: String,
        raw_bytes: Vec<u8>,
    ) -> Result<ObjectMetadata, S3nomiError> {
        self.upload_object_in_bucket(key, raw_bytes, None)
    }

    #[flutter_rust_bridge::frb(name = "upload_object")]
    pub fn upload_object_in_bucket(
        &self,
        key: String,
        raw_bytes: Vec<u8>,
        bucket: Option<String>,
    ) -> Result<ObjectMetadata, S3nomiError> {
        let is_sync = !self.is_fast_mode();
        self.upload_object_mode_in_bucket(key, raw_bytes, is_sync, bucket)
    }

    #[flutter_rust_bridge::frb(ignore, name = "_rust_upload_object_mode")]
    pub fn upload_object_mode(
        &self,
        key: String,
        raw_bytes: Vec<u8>,
        is_sync: bool,
    ) -> Result<ObjectMetadata, S3nomiError> {
        self.upload_object_mode_in_bucket(key, raw_bytes, is_sync, None)
    }

    #[flutter_rust_bridge::frb(name = "upload_object_mode")]
    pub fn upload_object_mode_in_bucket(
        &self,
        key: String,
        raw_bytes: Vec<u8>,
        is_sync: bool,
        bucket: Option<String>,
    ) -> Result<ObjectMetadata, S3nomiError> {
        let payload = crate::api::payload::S3nomiPayload::new(raw_bytes);
        let clean_key = validate_and_normalize_object_key(&key)?;
        Self::reject_reserved_canary_key(&clean_key)?;
        let encrypted_bytes = if clean_key.ends_with('/') {
            let _ = self.read_inner().require_http_client()?;
            bytes::Bytes::new()
        } else {
            {
                let inner = self.read_inner();
                if !inner.has_vault_key_configured() {
                    return Err(S3nomiError::missing_vault_key(
                        "Vault passphrase is required for zero-knowledge encryption/decryption",
                    ));
                }
                let _ = inner.require_http_client()?;
            }
            let derived_key = Zeroizing::new(self.derive_vault_key()?);
            payload.into_envelope_bytes_with_key(*derived_key)?
        };
        self.upload_payload_internal(clean_key, encrypted_bytes, is_sync, bucket)
    }

    #[flutter_rust_bridge::frb(ignore, name = "_rust_upload_object_sync")]
    pub fn upload_object_sync(
        &self,
        key: String,
        raw_bytes: Vec<u8>,
    ) -> Result<ObjectMetadata, S3nomiError> {
        self.upload_object_sync_in_bucket(key, raw_bytes, None)
    }

    #[flutter_rust_bridge::frb(name = "upload_object_sync")]
    pub fn upload_object_sync_in_bucket(
        &self,
        key: String,
        raw_bytes: Vec<u8>,
        bucket: Option<String>,
    ) -> Result<ObjectMetadata, S3nomiError> {
        self.upload_object_mode_in_bucket(key, raw_bytes, true, bucket)
    }

    /// Convenience wrapper (not exposed over FFI) running fetch + apply back to back.
    #[flutter_rust_bridge::frb(ignore)]
    pub fn update_pending_datamaps(&self) -> Result<usize, S3nomiError> {
        self.update_pending_datamaps_in_bucket(None)
    }

    #[flutter_rust_bridge::frb(ignore)]
    pub fn update_pending_datamaps_in_bucket(
        &self,
        bucket: Option<String>,
    ) -> Result<usize, S3nomiError> {
        let target_bucket = {
            let inner = self.read_inner();
            inner.resolve_target_bucket(bucket)
        };
        if target_bucket.trim().is_empty() {
            return Ok(0);
        }
        let updates = self.fetch_pending_datamaps_in_bucket(Some(target_bucket.clone()));
        Ok(self.apply_datamap_updates_in_bucket(updates, Some(target_bucket)))
    }

    /// Network phase: HEADs every object lacking a real datamap. Takes `&self` so
    /// flutter_rust_bridge only holds a shared read lock during the HTTP calls.
    #[flutter_rust_bridge::frb(ignore, name = "_rust_fetch_pending_datamaps")]
    pub fn fetch_pending_datamaps(&self) -> Vec<ObjectMetadata> {
        self.fetch_pending_datamaps_in_bucket(None)
    }

    #[flutter_rust_bridge::frb(name = "fetch_pending_datamaps")]
    pub fn fetch_pending_datamaps_in_bucket(&self, bucket: Option<String>) -> Vec<ObjectMetadata> {
        self.collect_datamap_updates(bucket)
    }

    #[flutter_rust_bridge::frb(ignore)]
    pub(super) fn is_committed_datamap(data_map: &str) -> bool {
        s3_is_committed_datamap(data_map)
    }

    #[flutter_rust_bridge::frb(ignore)]
    pub(super) fn normalize_manifest_datamap(raw: &str) -> String {
        s3_normalize_manifest_datamap(raw)
    }

    #[flutter_rust_bridge::frb(ignore)]
    pub(super) fn collect_datamap_updates(&self, bucket: Option<String>) -> Vec<ObjectMetadata> {
        let (http_client, endpoint, target_bucket, pending, overwritten_datamaps) = {
            let inner = self.read_inner();
            let target_bucket = inner.resolve_target_bucket(bucket);
            let pending: Vec<ObjectMetadata> = inner
                .objects_in_bucket(&target_bucket)
                .map(|objs| {
                    objs.iter()
                        .filter(|o| {
                            !is_vault_canary_key(&o.key) && !Self::is_committed_datamap(&o.data_map)
                        })
                        .cloned()
                        .collect()
                })
                .unwrap_or_default();
            (
                inner.clone_http_client(),
                inner.config.endpoint.clone(),
                target_bucket,
                pending,
                inner.overwritten_datamaps.clone(),
            )
        };

        if !http_client.is_configured()
            || !is_endpoint_secure(&endpoint)
            || target_bucket.trim().is_empty()
            || pending.is_empty()
        {
            return Vec::new();
        }

        if http_client.is_cancelled() {
            return Vec::new();
        }

        if let Ok(manifest_entries) = http_client.get_bucket_manifest(&target_bucket) {
            let mut by_key: std::collections::HashMap<String, crate::s3_client::ManifestEntry> =
                std::collections::HashMap::with_capacity(manifest_entries.len());
            for entry in manifest_entries {
                if entry.is_latest == Some(false) {
                    continue;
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
            }

            let mut updates = Vec::new();
            let mut resolved_keys = std::collections::HashSet::new();
            for obj in &pending {
                if let Some(entry) = by_key.get(&obj.key) {
                    let normalized = Self::normalize_manifest_datamap(&entry.datamap);
                    if Self::is_committed_datamap(&normalized) {
                        let size_matches = entry.size == obj.size_bytes;
                        let old_dm =
                            overwritten_datamaps.get(&(target_bucket.clone(), obj.key.clone()));
                        let was_overwritten = old_dm.is_some();
                        if (entry.is_latest == Some(true) || was_overwritten) && !size_matches {
                            continue;
                        }
                        if old_dm.is_some_and(|prev| prev == &normalized || prev == &entry.datamap)
                        {
                            continue;
                        }
                        let mut updated = obj.clone();
                        updated.data_map = normalized;
                        if entry.batch_offset > 0 {
                            updated.batch_offset = entry.batch_offset;
                        }
                        if entry.file_length > 0 {
                            updated.file_length = entry.file_length;
                        }
                        resolved_keys.insert(obj.key.clone());
                        updates.push(updated);
                    }
                }
            }
            {
                let mut inner = self.write_inner();
                for obj in &pending {
                    if !resolved_keys.contains(&obj.key) {
                        inner
                            .unverified_listed_pending
                            .remove(&(target_bucket.clone(), obj.key.clone()));
                    }
                }
                if let Some(p) = inner.pending_uploads {
                    let counted = inner.local_counted_pending_uploads();
                    if counted > p {
                        inner.pending_uploads = Some(counted);
                    }
                }
            }
            return updates;
        }

        if http_client.is_cancelled() {
            return Vec::new();
        }

        let (updates, verified_uncommitted) = Self::collect_datamap_updates_via_head_with_verified(
            &http_client,
            &target_bucket,
            &pending,
            &overwritten_datamaps,
        );
        if !verified_uncommitted.is_empty() {
            let mut inner = self.write_inner();
            for key in verified_uncommitted {
                inner
                    .unverified_listed_pending
                    .remove(&(target_bucket.clone(), key));
            }
            if let Some(p) = inner.pending_uploads {
                let counted = inner.local_counted_pending_uploads();
                if counted > p {
                    inner.pending_uploads = Some(counted);
                }
            }
        }
        updates
    }

    #[flutter_rust_bridge::frb(ignore)]
    #[allow(dead_code)]
    pub(super) fn collect_datamap_updates_via_head(
        http_client: &S3HttpClient,
        current_bucket: &str,
        pending: &[ObjectMetadata],
        overwritten_datamaps: &std::collections::HashMap<(String, String), String>,
    ) -> Vec<ObjectMetadata> {
        Self::collect_datamap_updates_via_head_with_verified(
            http_client,
            current_bucket,
            pending,
            overwritten_datamaps,
        )
        .0
    }

    #[flutter_rust_bridge::frb(ignore)]
    fn collect_datamap_updates_via_head_with_verified(
        http_client: &S3HttpClient,
        current_bucket: &str,
        pending: &[ObjectMetadata],
        overwritten_datamaps: &std::collections::HashMap<(String, String), String>,
    ) -> (Vec<ObjectMetadata>, Vec<String>) {
        #[cfg(target_arch = "wasm32")]
        {
            let mut updates = Vec::new();
            let mut verified_uncommitted = Vec::new();
            for obj in pending {
                if http_client.is_cancelled() {
                    break;
                }
                match http_client.head_object(current_bucket, &obj.key) {
                    Ok(head_res) => {
                        if Self::is_committed_datamap(&head_res.data_map) {
                            let old_dm = overwritten_datamaps
                                .get(&(current_bucket.to_string(), obj.key.clone()));
                            let was_overwritten = old_dm.is_some();
                            let normalized_dm =
                                Self::normalize_manifest_datamap(&head_res.data_map);
                            if (was_overwritten
                                && head_res.file_length > 0
                                && head_res.file_length != obj.size_bytes)
                                || old_dm.is_some_and(|prev| {
                                    prev == &head_res.data_map || prev == &normalized_dm
                                })
                            {
                                verified_uncommitted.push(obj.key.clone());
                                continue;
                            }
                            let mut updated = obj.clone();
                            updated.data_map = head_res.data_map;
                            if head_res.batch_offset > 0 {
                                updated.batch_offset = head_res.batch_offset;
                            }
                            if head_res.file_length > 0 {
                                updated.file_length = head_res.file_length;
                            }
                            updates.push(updated);
                        } else {
                            verified_uncommitted.push(obj.key.clone());
                        }
                    }
                    Err(e) => {
                        if e.code != S3nomiErrorCode::NotFound {
                            break;
                        }
                    }
                }
            }
            return (updates, verified_uncommitted);
        }

        #[cfg(not(target_arch = "wasm32"))]
        {
            use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
            const MAX_CONCURRENT_HEADS: usize = 16;
            let workers = pending.len().min(MAX_CONCURRENT_HEADS);
            if workers == 0 {
                return (Vec::new(), Vec::new());
            }
            let next = AtomicUsize::new(0);
            let abort = AtomicBool::new(false);
            let abort_ref = &abort;
            let bucket = current_bucket;
            let updates_mutex: std::sync::Mutex<Vec<ObjectMetadata>> =
                std::sync::Mutex::new(Vec::new());
            let uncommitted_mutex: std::sync::Mutex<Vec<String>> =
                std::sync::Mutex::new(Vec::new());

            std::thread::scope(|scope| {
                for _ in 0..workers {
                    scope.spawn(|| loop {
                        if abort_ref.load(Ordering::Relaxed) || http_client.is_cancelled() {
                            abort_ref.store(true, Ordering::Relaxed);
                            break;
                        }
                        let idx = next.fetch_add(1, Ordering::Relaxed);
                        let Some(obj) = pending.get(idx) else {
                            break;
                        };
                        match http_client.head_object(bucket, &obj.key) {
                            Ok(head_res) => {
                                if Self::is_committed_datamap(&head_res.data_map) {
                                    let old_dm = overwritten_datamaps
                                        .get(&(bucket.to_string(), obj.key.clone()));
                                    let was_overwritten = old_dm.is_some();
                                    let normalized_dm =
                                        Self::normalize_manifest_datamap(&head_res.data_map);
                                    if !(was_overwritten
                                        && head_res.file_length > 0
                                        && head_res.file_length != obj.size_bytes)
                                        && !old_dm.is_some_and(|prev| {
                                            prev == &head_res.data_map || prev == &normalized_dm
                                        })
                                    {
                                        let mut updated = obj.clone();
                                        updated.data_map = head_res.data_map;
                                        if head_res.batch_offset > 0 {
                                            updated.batch_offset = head_res.batch_offset;
                                        }
                                        if head_res.file_length > 0 {
                                            updated.file_length = head_res.file_length;
                                        }
                                        if let Ok(mut guard) = updates_mutex.lock() {
                                            guard.push(updated);
                                        }
                                    } else if let Ok(mut guard) = uncommitted_mutex.lock() {
                                        guard.push(obj.key.clone());
                                    }
                                } else if let Ok(mut guard) = uncommitted_mutex.lock() {
                                    guard.push(obj.key.clone());
                                }
                            }
                            Err(e) => {
                                if e.code != S3nomiErrorCode::NotFound {
                                    abort_ref.store(true, Ordering::Relaxed);
                                    break;
                                }
                            }
                        }
                    });
                }
            });

            (
                updates_mutex
                    .into_inner()
                    .unwrap_or_else(|e| e.into_inner()),
                uncommitted_mutex
                    .into_inner()
                    .unwrap_or_else(|e| e.into_inner()),
            )
        }
    }

    /// Local-state phase; fast, so the write lock is held briefly.
    /// Returns the number of objects updated.
    #[flutter_rust_bridge::frb(ignore, name = "_rust_apply_datamap_updates")]
    pub fn apply_datamap_updates(&self, updates: Vec<ObjectMetadata>) -> usize {
        self.apply_datamap_updates_in_bucket(updates, None)
    }

    #[flutter_rust_bridge::frb(sync, name = "apply_datamap_updates")]
    pub fn apply_datamap_updates_in_bucket(
        &self,
        updates: Vec<ObjectMetadata>,
        bucket: Option<String>,
    ) -> usize {
        let mut inner = self.write_inner();
        let target_bucket = inner.resolve_target_bucket(bucket);
        if target_bucket.trim().is_empty() {
            return 0;
        }
        let before_pending = inner.local_counted_pending_uploads();
        let mut updated_count = 0;
        let mut cleared_overwritten: Vec<String> = Vec::new();
        let stale_datamaps = inner.overwritten_datamaps.clone();
        if let Some(target_objects) = inner.existing_objects_in_bucket_mut(&target_bucket) {
            for upd in updates {
                let clean_key = normalize_object_key(&upd.key).to_string();
                let candidate_dm = if Self::is_committed_datamap(&upd.data_map) {
                    Self::normalize_manifest_datamap(&upd.data_map)
                } else {
                    upd.data_map.clone()
                };
                if stale_datamaps
                    .get(&(target_bucket.clone(), clean_key.clone()))
                    .is_some_and(|old_dm| old_dm == &candidate_dm || old_dm == &upd.data_map)
                {
                    continue;
                }
                if let Some(obj) = target_objects.iter_mut().find(|o| o.key == clean_key) {
                    if (upd.size_bytes > 0 && obj.size_bytes != upd.size_bytes)
                        || (upd.last_modified_epoch_ms > 0
                            && obj.last_modified_epoch_ms > upd.last_modified_epoch_ms)
                    {
                        continue;
                    }
                    obj.data_map = candidate_dm;
                    if upd.batch_offset > 0 {
                        obj.batch_offset = upd.batch_offset;
                    }
                    if upd.file_length > 0 {
                        obj.file_length = upd.file_length;
                    }
                    let now_committed = Self::is_committed_datamap(&obj.data_map);
                    if now_committed {
                        cleared_overwritten.push(clean_key);
                    }
                    updated_count += 1;
                }
            }
        }
        let mut resolved_unverified_count = 0u64;
        for clean_key in cleared_overwritten {
            inner
                .overwritten_datamaps
                .remove(&(target_bucket.clone(), clean_key.clone()));
            if inner
                .unverified_listed_pending
                .remove(&(target_bucket.clone(), clean_key))
            {
                resolved_unverified_count += 1;
            }
        }
        let after_pending = inner.local_counted_pending_uploads();
        inner.adjust_local_pending_delta(before_pending, after_pending);
        inner.reconcile_resolved_unverified_pending(
            before_pending,
            after_pending,
            resolved_unverified_count,
        );
        if let Some(p) = inner.pending_uploads {
            if after_pending > p {
                inner.pending_uploads = Some(after_pending);
            }
        }
        updated_count
    }

    pub(super) fn record_uploaded_object_metadata(
        &self,
        target_bucket: String,
        clean_key: String,
        payload_len: u64,
        res: crate::s3_client::PutObjectResult,
    ) -> ObjectMetadata {
        let data_map = committed_or_spooled_datamap(&res.data_map);
        let batch_offset = res.batch_offset;
        let file_length = res.file_length;

        let meta = ObjectMetadata {
            key: clean_key,
            size_bytes: payload_len,
            last_modified_epoch_ms: chrono::Utc::now().timestamp_millis(),
            data_map,
            batch_offset,
            file_length,
        };

        let mut inner = self.write_inner();
        if !inner.deleted_buckets.contains(&target_bucket) {
            inner.promote_unverified_pending_keys(
                &target_bucket,
                std::iter::once(meta.key.as_str()),
            );
            let before_local = inner.local_multi_bucket_used_bytes();
            let before_pending = inner.local_counted_pending_uploads();
            let prev_committed_dm =
                if let Some(target_objects) = inner.objects_in_bucket_mut(&target_bucket) {
                    let prev_committed_dm = target_objects
                        .iter()
                        .find(|o| o.key == meta.key && Self::is_committed_datamap(&o.data_map))
                        .map(|o| o.data_map.clone());
                    target_objects.retain(|o| o.key != meta.key);
                    target_objects.push(meta.clone());
                    prev_committed_dm
                } else {
                    None
                };
            if Self::is_committed_datamap(&meta.data_map) {
                inner
                    .overwritten_datamaps
                    .remove(&(target_bucket.clone(), meta.key.clone()));
            } else if let Some(old_dm) = prev_committed_dm {
                inner
                    .overwritten_datamaps
                    .insert((target_bucket.clone(), meta.key.clone()), old_dm);
            }
            inner
                .unverified_listed_pending
                .remove(&(target_bucket.clone(), meta.key.clone()));
            inner
                .unverified_pre_metrics_bytes
                .remove(&(target_bucket.clone(), meta.key.clone()));
            inner
                .pending_pre_metrics_bytes
                .remove(&(target_bucket.clone(), meta.key.clone()));
            if inner.sync_bucket == target_bucket {
                if let Some(seen) = inner.sync_seen_keys.as_mut() {
                    seen.insert(meta.key.clone());
                }
            }
            let after_local = inner.local_multi_bucket_used_bytes();
            let after_pending = inner.local_counted_pending_uploads();
            inner.adjust_local_quota_delta(before_local, after_local);
            inner.adjust_local_pending_delta(before_pending, after_pending);
        }
        meta
    }

    pub(super) fn upload_payload_internal(
        &self,
        clean_key: String,
        encrypted_bytes: bytes::Bytes,
        is_sync: bool,
        bucket: Option<String>,
    ) -> Result<ObjectMetadata, S3nomiError> {
        use crate::api::payload::{
            EnvelopeHeaderV3, V3WireLayout, ENVELOPE_HEADER_LEN, STREAM_FRAME_WIRE_LEN,
        };

        let payload_len = encrypted_bytes.len() as u64;
        let (http_client, target_bucket) = {
            let inner = self.read_inner();
            let http_client = inner.require_http_client()?;
            let target_bucket = inner.resolve_target_bucket(bucket);
            if !target_bucket.is_empty() {
                validate_bucket_name(&target_bucket)?;
            }
            (http_client, target_bucket)
        };
        if !clean_key.ends_with('/') && !is_vault_canary_key(&clean_key) {
            self.ensure_bucket_vault_verified_for_write(&target_bucket)?;
        }

        let res = if !clean_key.ends_with('/')
            && encrypted_bytes.len() > ENVELOPE_HEADER_LEN + STREAM_FRAME_WIRE_LEN
        {
            let header = EnvelopeHeaderV3::decode(&encrypted_bytes[..ENVELOPE_HEADER_LEN])?;
            let layout = V3WireLayout::compute(header, payload_len)?;
            let upload_id = http_client.create_multipart_upload(&target_bucket, &clean_key)?;
            let mut abort_guard =
                MultipartAbortGuard::new(&http_client, &target_bucket, &clean_key, &upload_id);
            let mut parts = Vec::with_capacity(layout.total_chunks as usize);
            for chunk_idx in 0..layout.total_chunks {
                if http_client.is_cancelled() {
                    return Err(S3nomiError::cancelled());
                }
                let (start, end) = layout.chunk_wire_range(chunk_idx)?;
                let part_number = (chunk_idx as i32) + 1;
                let part_slice = encrypted_bytes.slice(start as usize..end as usize);
                let etag = http_client.upload_part(
                    &target_bucket,
                    &clean_key,
                    &upload_id,
                    part_number,
                    part_slice,
                )?;
                parts.push((part_number, etag));
            }
            let complete = http_client.complete_multipart_upload(
                &target_bucket,
                &clean_key,
                &upload_id,
                &parts,
                is_sync,
                payload_len,
            )?;
            abort_guard.defuse();
            drop(abort_guard);
            complete
        } else {
            http_client.put_object_advanced(&target_bucket, &clean_key, encrypted_bytes, is_sync)?
        };

        Ok(self.record_uploaded_object_metadata(target_bucket, clean_key, payload_len, res))
    }

    /// Saves an object to `target_path`, streaming and authenticating 8 MiB v3 frames directly
    /// into a sibling `.part` file (`O_NOFOLLOW`, `0600`), calling `sync_all()`, and committing
    /// atomically on the same filesystem (`hard_link` + `remove_file` when `overwrite == false`,
    /// `rename` when `overwrite == true`).
    #[flutter_rust_bridge::frb(ignore, name = "_rust_download_object_to_path")]
    pub fn download_object_to_path(
        &self,
        key: String,
        target_path: String,
        overwrite: bool,
    ) -> Result<String, S3nomiError> {
        self.download_object_to_path_in_bucket(key, target_path, overwrite, None)
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[flutter_rust_bridge::frb(ignore)]
    fn create_sibling_part_file(
        parent_dir: &std::path::Path,
        display_target: &std::path::Path,
    ) -> Result<(std::path::PathBuf, std::fs::File), S3nomiError> {
        let mut rand_bytes = [0u8; 8];
        let _ = getrandom::getrandom(&mut rand_bytes);
        let rand_suffix = u64::from_le_bytes(rand_bytes);
        let base_label = display_target
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("download");
        let temp_name = format!(
            ".{}.{}.{:016x}.s3nomi.part",
            base_label,
            std::process::id(),
            rand_suffix
        );
        let temp_path = parent_dir.join(temp_name);

        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
        }
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            opts.custom_flags(0x0020_0000);
        }
        let temp_file = opts.open(&temp_path).map_err(|e| {
            S3nomiError::internal(format!(
                "Failed to write to {}: {e}",
                display_target.display()
            ))
        })?;

        let fd_meta = temp_file.metadata().map_err(|e| {
            let _ = std::fs::remove_file(&temp_path);
            S3nomiError::internal(format!(
                "Failed to inspect temp file for {}: {e}",
                display_target.display()
            ))
        })?;
        if fd_meta.file_type().is_symlink() || !fd_meta.file_type().is_file() {
            drop(temp_file);
            let _ = std::fs::remove_file(&temp_path);
            return Err(S3nomiError::filesystem_security(format!(
                "Path traversal error: temporary file for '{}' is not a regular file",
                display_target.display()
            )));
        }
        Ok((temp_path, temp_file))
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[flutter_rust_bridge::frb(ignore)]
    pub(crate) fn is_hard_link_unsupported_error(err: &std::io::Error) -> bool {
        if matches!(
            err.kind(),
            std::io::ErrorKind::Unsupported | std::io::ErrorKind::PermissionDenied
        ) {
            return true;
        }
        #[cfg(unix)]
        if let Some(code) = err.raw_os_error() {
            if matches!(
                code,
                libc::EPERM | libc::EOPNOTSUPP | libc::ENOSYS | libc::EXDEV | libc::EMLINK
            ) {
                return true;
            }
        }
        #[cfg(windows)]
        if let Some(code) = err.raw_os_error() {
            // ERROR_INVALID_FUNCTION (1), ERROR_ACCESS_DENIED (5), ERROR_NOT_SAME_DEVICE (17),
            // ERROR_NOT_SUPPORTED (50), ERROR_TOO_MANY_LINKS (1142)
            if matches!(code, 1 | 5 | 17 | 50 | 1142) {
                return true;
            }
        }
        false
    }

    /// Portable, symlink-safe, race-free non-overwriting fallback using `O_CREAT | O_EXCL | O_NOFOLLOW`
    /// (`OpenOptions::create_new(true)`) + buffered copy + `sync_all()`, used when neither `hard_link`
    /// nor kernel `RENAME_NOREPLACE`/`RENAME_EXCL` is supported by the mount (e.g. FUSE, FAT32, exFAT, SMB).
    #[cfg(not(target_arch = "wasm32"))]
    #[flutter_rust_bridge::frb(ignore)]
    pub(crate) fn commit_part_file_exclusive_copy(
        temp_path: &std::path::Path,
        resolved_target: &std::path::Path,
        original_file_path: &std::path::Path,
        remove_part_on_already_exists: bool,
    ) -> Result<(), S3nomiError> {
        use std::io::{Read, Write};

        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
        }
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            opts.custom_flags(0x0020_0000);
        }

        let mut dest_file = match opts.open(resolved_target) {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                if remove_part_on_already_exists {
                    let _ = std::fs::remove_file(temp_path);
                }
                return Err(S3nomiError::already_exists(format!(
                    "Refusing to overwrite existing file: {}",
                    original_file_path.display()
                )));
            }
            #[cfg(unix)]
            Err(e) if e.raw_os_error() == Some(libc::ELOOP) => {
                let _ = std::fs::remove_file(temp_path);
                return Err(S3nomiError::filesystem_security(format!(
                    "Path traversal error: refusing to follow symlink at '{}': {e}",
                    original_file_path.display()
                )));
            }
            Err(e) => {
                let _ = std::fs::remove_file(temp_path);
                return Err(S3nomiError::internal(format!(
                    "Failed to write to {}: {e}",
                    original_file_path.display()
                )));
            }
        };

        let copy_res: Result<(), S3nomiError> = (|| {
            let fd_meta = dest_file.metadata().map_err(|e| {
                S3nomiError::internal(format!(
                    "Failed to inspect created target {}: {e}",
                    original_file_path.display()
                ))
            })?;
            if fd_meta.file_type().is_symlink() || !fd_meta.file_type().is_file() {
                return Err(S3nomiError::filesystem_security(format!(
                    "Path traversal error: target '{}' is not a regular file",
                    original_file_path.display()
                )));
            }
            let mut src_file = std::fs::File::open(temp_path).map_err(|e| {
                S3nomiError::internal(format!(
                    "Failed to reopen staged download for {}: {e}",
                    original_file_path.display()
                ))
            })?;
            let mut buf = vec![0u8; 64 * 1024];
            let copy_inner: Result<(), S3nomiError> = (|| {
                loop {
                    let n = src_file.read(&mut buf).map_err(|e| {
                        S3nomiError::internal(format!(
                            "Failed to read staged download for {}: {e}",
                            original_file_path.display()
                        ))
                    })?;
                    if n == 0 {
                        break;
                    }
                    dest_file.write_all(&buf[..n]).map_err(|e| {
                        S3nomiError::internal(format!(
                            "Failed to write to {}: {e}",
                            original_file_path.display()
                        ))
                    })?;
                }
                dest_file.sync_all().map_err(|e| {
                    S3nomiError::internal(format!(
                        "Failed to sync {}: {e}",
                        original_file_path.display()
                    ))
                })
            })();
            buf.zeroize();
            copy_inner
        })();

        drop(dest_file);
        if let Err(e) = copy_res {
            let _ = std::fs::remove_file(resolved_target);
            let _ = std::fs::remove_file(temp_path);
            return Err(e);
        }
        let _ = std::fs::remove_file(temp_path);
        Ok(())
    }

    /// Commits `temp_path` to `resolved_target` without overwriting when `std::fs::hard_link`
    /// is unsupported by the underlying filesystem (e.g. Android FUSE/`sdcardfs`, FAT32/exFAT, SMB).
    #[cfg(not(target_arch = "wasm32"))]
    #[flutter_rust_bridge::frb(ignore)]
    pub(crate) fn commit_part_file_without_hard_link(
        temp_path: &std::path::Path,
        resolved_target: &std::path::Path,
        original_file_path: &std::path::Path,
        remove_part_on_already_exists: bool,
    ) -> Result<(), S3nomiError> {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            use std::os::unix::ffi::OsStrExt;
            const RENAME_NOREPLACE_FLAG: libc::c_uint = 1;
            if let (Ok(temp_c), Ok(target_c)) = (
                std::ffi::CString::new(temp_path.as_os_str().as_bytes()),
                std::ffi::CString::new(resolved_target.as_os_str().as_bytes()),
            ) {
                let rc = unsafe {
                    libc::syscall(
                        libc::SYS_renameat2,
                        libc::AT_FDCWD,
                        temp_c.as_ptr(),
                        libc::AT_FDCWD,
                        target_c.as_ptr(),
                        RENAME_NOREPLACE_FLAG,
                    )
                };
                if rc == 0 {
                    return Ok(());
                }
                let err = std::io::Error::last_os_error();
                if err.kind() == std::io::ErrorKind::AlreadyExists
                    || err.raw_os_error() == Some(libc::EEXIST)
                {
                    if remove_part_on_already_exists {
                        let _ = std::fs::remove_file(temp_path);
                    }
                    return Err(S3nomiError::already_exists(format!(
                        "Refusing to overwrite existing file: {}",
                        original_file_path.display()
                    )));
                }
                if err.raw_os_error() == Some(libc::ELOOP) {
                    let _ = std::fs::remove_file(temp_path);
                    return Err(S3nomiError::filesystem_security(format!(
                        "Path traversal error: refusing to follow symlink at '{}': {err}",
                        original_file_path.display()
                    )));
                }
            }
        }

        #[cfg(any(target_os = "macos", target_os = "ios"))]
        {
            use std::os::unix::ffi::OsStrExt;
            if let (Ok(temp_c), Ok(target_c)) = (
                std::ffi::CString::new(temp_path.as_os_str().as_bytes()),
                std::ffi::CString::new(resolved_target.as_os_str().as_bytes()),
            ) {
                let rc = unsafe {
                    libc::renamex_np(temp_c.as_ptr(), target_c.as_ptr(), libc::RENAME_EXCL)
                };
                if rc == 0 {
                    return Ok(());
                }
                let err = std::io::Error::last_os_error();
                if err.kind() == std::io::ErrorKind::AlreadyExists
                    || err.raw_os_error() == Some(libc::EEXIST)
                {
                    if remove_part_on_already_exists {
                        let _ = std::fs::remove_file(temp_path);
                    }
                    return Err(S3nomiError::already_exists(format!(
                        "Refusing to overwrite existing file: {}",
                        original_file_path.display()
                    )));
                }
                if err.raw_os_error() == Some(libc::ELOOP) {
                    let _ = std::fs::remove_file(temp_path);
                    return Err(S3nomiError::filesystem_security(format!(
                        "Path traversal error: refusing to follow symlink at '{}': {err}",
                        original_file_path.display()
                    )));
                }
            }
        }

        Self::commit_part_file_exclusive_copy(
            temp_path,
            resolved_target,
            original_file_path,
            remove_part_on_already_exists,
        )
    }

    /// Commits a verified, `sync_all()`-flushed sibling `.part` file to `resolved_target`.
    /// When `overwrite == false`, uses `hard_link` + `remove_file` so an existing file at
    /// `resolved_target` is NEVER overwritten; on `AlreadyExists`, `temp_path` is left intact
    /// if `remove_part_on_already_exists == false` so `download_object_to_downloads_folder`
    /// can immediately retry `stem (n+1).ext` without re-downloading.
    #[cfg(not(target_arch = "wasm32"))]
    #[flutter_rust_bridge::frb(ignore)]
    fn commit_part_file_to_target(
        temp_path: &std::path::Path,
        resolved_target: &std::path::Path,
        original_file_path: &std::path::Path,
        overwrite: bool,
        remove_part_on_already_exists: bool,
    ) -> Result<(), S3nomiError> {
        if let Err(e) = verify_no_symlink_components(resolved_target, overwrite)
            .and_then(|()| verify_no_symlink_components(original_file_path, overwrite))
        {
            if remove_part_on_already_exists || e.code != S3nomiErrorCode::AlreadyExists {
                let _ = std::fs::remove_file(temp_path);
            }
            return Err(e);
        }

        if !overwrite {
            match std::fs::symlink_metadata(resolved_target) {
                Ok(meta) if meta.file_type().is_symlink() => {
                    let _ = std::fs::remove_file(temp_path);
                    return Err(S3nomiError::filesystem_security(format!(
                        "Path traversal error: refusing to follow symlink at '{}'",
                        original_file_path.display()
                    )));
                }
                Ok(_) => {
                    if remove_part_on_already_exists {
                        let _ = std::fs::remove_file(temp_path);
                    }
                    return Err(S3nomiError::already_exists(format!(
                        "Refusing to overwrite existing file: {}",
                        original_file_path.display()
                    )));
                }
                Err(_) => {}
            }

            match std::fs::hard_link(temp_path, resolved_target) {
                Ok(()) => {
                    let _ = std::fs::remove_file(temp_path);
                    return Ok(());
                }
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                    if remove_part_on_already_exists {
                        let _ = std::fs::remove_file(temp_path);
                    }
                    return Err(S3nomiError::already_exists(format!(
                        "Refusing to overwrite existing file: {}",
                        original_file_path.display()
                    )));
                }
                #[cfg(unix)]
                Err(e) if e.raw_os_error() == Some(libc::ELOOP) => {
                    let _ = std::fs::remove_file(temp_path);
                    return Err(S3nomiError::filesystem_security(format!(
                        "Path traversal error: refusing to follow symlink at '{}': {e}",
                        original_file_path.display()
                    )));
                }
                Err(ref e) if Self::is_hard_link_unsupported_error(e) => {
                    return Self::commit_part_file_without_hard_link(
                        temp_path,
                        resolved_target,
                        original_file_path,
                        remove_part_on_already_exists,
                    );
                }
                Err(e) => {
                    let _ = std::fs::remove_file(temp_path);
                    return Err(S3nomiError::internal(format!(
                        "Failed to write to {}: {e}",
                        original_file_path.display()
                    )));
                }
            }
        }

        if let Ok(target_meta) = std::fs::symlink_metadata(resolved_target) {
            if target_meta.file_type().is_symlink() {
                let _ = std::fs::remove_file(temp_path);
                return Err(S3nomiError::filesystem_security(format!(
                    "Path traversal error: refusing to follow symlink at '{}'",
                    original_file_path.display()
                )));
            }
            if target_meta.file_type().is_dir() {
                let _ = std::fs::remove_file(temp_path);
                return Err(S3nomiError::filesystem_security(format!(
                    "Target path '{}' is a directory",
                    original_file_path.display()
                )));
            }
            #[cfg(unix)]
            if target_meta.file_type().is_file() {
                let _ = std::fs::set_permissions(temp_path, target_meta.permissions());
            }
        }

        if let Err(e) = std::fs::rename(temp_path, resolved_target) {
            let _ = std::fs::remove_file(temp_path);
            return Err(S3nomiError::internal(format!(
                "Failed to write to {}: {e}",
                original_file_path.display()
            )));
        }
        Ok(())
    }

    #[flutter_rust_bridge::frb(name = "download_object_to_path")]
    pub fn download_object_to_path_in_bucket(
        &self,
        key: String,
        target_path: String,
        overwrite: bool,
        bucket: Option<String>,
    ) -> Result<String, S3nomiError> {
        let trimmed_key = normalize_object_key(&key);
        if is_empty_or_slash_only_key(trimmed_key) {
            return Err(S3nomiError::invalid_object_key(
                "Object key cannot be empty",
            ));
        }
        Self::reject_reserved_canary_key(trimmed_key)?;
        if trimmed_key.ends_with('/') {
            return Err(S3nomiError::invalid_object_key(
                "Cannot download a folder marker as a single file",
            ));
        }

        if target_path.trim().is_empty() {
            return Err(S3nomiError::filesystem_security(
                "Target path cannot be empty",
            ));
        }
        let trimmed_target = target_path.as_str();
        if trimmed_target.split(['/', '\\']).any(|seg| seg == "..") {
            return Err(S3nomiError::filesystem_security(
                "Path traversal error: target path cannot contain '..' segments",
            ));
        }
        if trimmed_target.contains('\0') {
            return Err(S3nomiError::filesystem_security(
                "Path traversal error: target path cannot contain null bytes",
            ));
        }
        if trimmed_target.ends_with(['/', '\\']) {
            return Err(S3nomiError::filesystem_security(
                "Target path cannot be a directory",
            ));
        }

        let (http_client, target_bucket, expected_size) = {
            let inner = self.read_inner();
            let target_bucket = inner.resolve_target_bucket(bucket);
            if inner.http_client.is_configured() && !inner.has_vault_key_configured() {
                return Err(S3nomiError::missing_vault_key(
                    "Vault passphrase is required for zero-knowledge encryption/decryption",
                ));
            }
            let bucket_objs = inner.objects_in_bucket(&target_bucket);
            let obj_meta = bucket_objs.and_then(|objs| objs.iter().find(|o| o.key == trimmed_key));
            if !inner.http_client.is_configured() {
                if bucket_objs.map(|objs| objs.is_empty()).unwrap_or(true) {
                    let _ = inner.require_http_client()?;
                }
                if obj_meta.is_none() {
                    return Err(S3nomiError::not_found(format!(
                        "Object '{trimmed_key}' not found in bucket '{target_bucket}'"
                    )));
                }
            } else if target_bucket.trim().is_empty() {
                return Err(S3nomiError::invalid_bucket_name(
                    "Target bucket cannot be empty",
                ));
            }
            let expected_size = obj_meta
                .map(|o| o.size_bytes.max(o.file_length))
                .unwrap_or(0);
            let http_client = inner.require_http_client()?;
            (http_client, target_bucket, expected_size)
        };

        #[cfg(target_arch = "wasm32")]
        {
            let _ = (http_client, expected_size);
            let payload = self.download_object_to_payload_in_bucket(
                trimmed_key.to_string(),
                Some(target_bucket),
            )?;
            return Self::write_downloaded_payload_to_path(
                payload.get_data(),
                trimmed_target,
                overwrite,
            );
        }

        #[cfg(not(target_arch = "wasm32"))]
        {
            let file_path = std::path::Path::new(trimmed_target);
            verify_no_symlink_components(file_path, overwrite)?;
            let resolved_target = prepare_and_canonicalize_download_target(file_path, overwrite)?;
            if !overwrite {
                match std::fs::symlink_metadata(&resolved_target) {
                    Ok(meta) if meta.file_type().is_symlink() => {
                        return Err(S3nomiError::filesystem_security(format!(
                            "Path traversal error: refusing to follow symlink at '{}'",
                            file_path.display()
                        )));
                    }
                    Ok(_) => {
                        return Err(S3nomiError::already_exists(format!(
                            "Refusing to overwrite existing file: {}",
                            file_path.display()
                        )));
                    }
                    Err(_) => {}
                }
            } else if let Ok(existing_meta) = std::fs::symlink_metadata(&resolved_target) {
                if existing_meta.file_type().is_symlink() {
                    return Err(S3nomiError::filesystem_security(format!(
                        "Path traversal error: refusing to follow symlink at '{}'",
                        file_path.display()
                    )));
                }
                if existing_meta.file_type().is_dir() {
                    return Err(S3nomiError::filesystem_security(format!(
                        "Target path '{}' is a directory",
                        file_path.display()
                    )));
                }
            }

            let derived_key = Zeroizing::new(self.derive_vault_key()?);
            let parent_dir = resolved_target
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or_else(|| std::path::Path::new("."));
            let (temp_path, mut temp_file) = Self::create_sibling_part_file(parent_dir, file_path)?;

            let stream_res = http_client
                .stream_v3_object_to_file(
                    &target_bucket,
                    trimmed_key,
                    expected_size,
                    *derived_key,
                    &mut temp_file,
                )
                .and_then(|_| {
                    temp_file.sync_all().map_err(|e| {
                        S3nomiError::internal(format!(
                            "Failed to sync {}: {e}",
                            file_path.display()
                        ))
                    })
                });
            drop(temp_file);
            if let Err(e) = stream_res {
                let _ = std::fs::remove_file(&temp_path);
                return Err(self.diagnose_object_decryption_error(
                    &http_client,
                    &target_bucket,
                    trimmed_key,
                    *derived_key,
                    e,
                    true,
                ));
            }

            Self::commit_part_file_to_target(
                &temp_path,
                &resolved_target,
                file_path,
                overwrite,
                true,
            )?;
            Ok(resolved_target.to_string_lossy().to_string())
        }
    }

    #[flutter_rust_bridge::frb(ignore)]
    pub(super) fn write_downloaded_payload_to_path(
        payload_bytes: &[u8],
        trimmed_target: &str,
        overwrite: bool,
    ) -> Result<String, S3nomiError> {
        #[cfg(target_arch = "wasm32")]
        {
            let _ = overwrite;
            trigger_wasm_browser_download(payload_bytes, trimmed_target)?;
            Ok(trimmed_target.to_string())
        }

        #[cfg(not(target_arch = "wasm32"))]
        {
            use std::io::Write;
            let file_path = std::path::Path::new(trimmed_target);
            verify_no_symlink_components(file_path, overwrite)?;
            let resolved_target = prepare_and_canonicalize_download_target(file_path, overwrite)?;
            if !overwrite {
                match std::fs::symlink_metadata(&resolved_target) {
                    Ok(meta) if meta.file_type().is_symlink() => {
                        return Err(S3nomiError::filesystem_security(format!(
                            "Path traversal error: refusing to follow symlink at '{}'",
                            file_path.display()
                        )));
                    }
                    Ok(_) => {
                        return Err(S3nomiError::already_exists(format!(
                            "Refusing to overwrite existing file: {}",
                            file_path.display()
                        )));
                    }
                    Err(_) => {}
                }
            } else if let Ok(existing_meta) = std::fs::symlink_metadata(&resolved_target) {
                if existing_meta.file_type().is_symlink() {
                    return Err(S3nomiError::filesystem_security(format!(
                        "Path traversal error: refusing to follow symlink at '{}'",
                        file_path.display()
                    )));
                }
                if existing_meta.file_type().is_dir() {
                    return Err(S3nomiError::filesystem_security(format!(
                        "Target path '{}' is a directory",
                        file_path.display()
                    )));
                }
            }

            let parent_dir = resolved_target
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or_else(|| std::path::Path::new("."));
            let (temp_path, mut temp_file) = Self::create_sibling_part_file(parent_dir, file_path)?;

            let write_res = temp_file
                .write_all(payload_bytes)
                .and_then(|()| temp_file.sync_all())
                .map_err(|e| {
                    S3nomiError::internal(format!(
                        "Failed to write to {}: {e}",
                        file_path.display()
                    ))
                });
            drop(temp_file);
            if let Err(e) = write_res {
                let _ = std::fs::remove_file(&temp_path);
                return Err(e);
            }

            Self::commit_part_file_to_target(
                &temp_path,
                &resolved_target,
                file_path,
                overwrite,
                true,
            )?;
            Ok(resolved_target.to_string_lossy().to_string())
        }
    }

    #[flutter_rust_bridge::frb(ignore, name = "_rust_download_object_to_payload")]
    pub fn download_object_to_payload(
        &self,
        key: String,
    ) -> Result<crate::api::payload::S3nomiPayload, S3nomiError> {
        self.download_object_to_payload_in_bucket(key, None)
    }

    #[flutter_rust_bridge::frb(name = "download_object_to_payload")]
    pub fn download_object_to_payload_in_bucket(
        &self,
        key: String,
        bucket: Option<String>,
    ) -> Result<crate::api::payload::S3nomiPayload, S3nomiError> {
        use crate::api::payload::{
            ENVELOPE_HEADER_LEN, ENVELOPE_TAG_LEN, MAX_PAYLOAD_BUFFER_BYTES, STREAM_CHUNK_PLAIN_LEN,
        };

        let trimmed_key = normalize_object_key(&key);
        if is_empty_or_slash_only_key(trimmed_key) {
            return Err(S3nomiError::invalid_object_key(
                "Object key cannot be empty",
            ));
        }
        Self::reject_reserved_canary_key(trimmed_key)?;
        if trimmed_key.ends_with('/') {
            return Err(S3nomiError::invalid_object_key(
                "Cannot download a folder marker as a single file",
            ));
        }

        let max_in_memory_wire_bytes = (ENVELOPE_HEADER_LEN
            + MAX_PAYLOAD_BUFFER_BYTES
            + (MAX_PAYLOAD_BUFFER_BYTES.div_ceil(STREAM_CHUNK_PLAIN_LEN) + 1) * ENVELOPE_TAG_LEN)
            as u64;

        let (http_client, target_bucket, expected_size) = {
            let inner = self.read_inner();
            let target_bucket = inner.resolve_target_bucket(bucket);
            if inner.http_client.is_configured() && !inner.has_vault_key_configured() {
                return Err(S3nomiError::missing_vault_key(
                    "Vault passphrase is required for zero-knowledge encryption/decryption",
                ));
            }
            let bucket_objs = inner.objects_in_bucket(&target_bucket);
            let obj_meta = bucket_objs.and_then(|objs| objs.iter().find(|o| o.key == trimmed_key));
            if !inner.http_client.is_configured() {
                if bucket_objs.map(|objs| objs.is_empty()).unwrap_or(true) {
                    let _ = inner.require_http_client()?;
                }
                if obj_meta.is_none() {
                    return Err(S3nomiError::not_found(format!(
                        "Object '{trimmed_key}' not found in bucket '{target_bucket}'"
                    )));
                }
            }
            let expected_size = obj_meta
                .map(|o| o.size_bytes.max(o.file_length))
                .unwrap_or(0);
            let http_client = inner.require_http_client()?;
            if target_bucket.trim().is_empty() {
                return Err(S3nomiError::invalid_bucket_name(
                    "Target bucket cannot be empty",
                ));
            }
            (http_client, target_bucket, expected_size)
        };
        if expected_size > max_in_memory_wire_bytes {
            return Err(S3nomiError::object_too_large_for_buffer(format!(
                "Object too large to buffer in memory ({expected_size} bytes, limit {} MB); use streaming download instead",
                MAX_PAYLOAD_BUFFER_BYTES / (1024 * 1024)
            )));
        }

        let derived_key = Zeroizing::new(self.derive_vault_key()?);
        let enc_bytes =
            http_client.get_object_with_size_hint(&target_bucket, trimmed_key, expected_size)?;
        if enc_bytes.len() as u64 > max_in_memory_wire_bytes {
            return Err(S3nomiError::object_too_large_for_buffer(format!(
                "Object too large to buffer in memory ({} bytes, limit {} MB); use streaming download instead",
                enc_bytes.len(),
                MAX_PAYLOAD_BUFFER_BYTES / (1024 * 1024)
            )));
        }

        let mut payload = crate::api::payload::S3nomiPayload::new(enc_bytes);
        if let Err(e) = payload.decrypt_envelope_with_key(*derived_key) {
            return Err(self.diagnose_object_decryption_error(
                &http_client,
                &target_bucket,
                trimmed_key,
                *derived_key,
                e,
                false,
            ));
        }
        Ok(payload)
    }

    /// Fetches and decrypts only Chunk 0 (`<= 8 MiB`) of a large remote S3 object via HTTP `Range`
    /// so `SecureCodeView` can preview multi-gigabyte S3 objects without whole-file buffering.
    #[flutter_rust_bridge::frb(ignore)]
    pub fn download_object_first_chunk_preview_in_bucket(
        &self,
        key: String,
        bucket: Option<String>,
    ) -> Result<crate::api::payload::S3nomiPayload, S3nomiError> {
        use crate::api::payload::{ENVELOPE_HEADER_LEN, STREAM_FRAME_WIRE_LEN};

        let trimmed_key = normalize_object_key(&key);
        let (http_client, target_bucket) = {
            let inner = self.read_inner();
            let target_bucket = inner.resolve_target_bucket(bucket);
            let http_client = inner.require_http_client()?;
            if target_bucket.trim().is_empty() {
                return Err(S3nomiError::invalid_bucket_name(
                    "Target bucket cannot be empty",
                ));
            }
            (http_client, target_bucket)
        };
        let derived_key = Zeroizing::new(self.derive_vault_key()?);
        let end_inclusive = ((ENVELOPE_HEADER_LEN + STREAM_FRAME_WIRE_LEN) as u64) - 1;
        let range_res =
            http_client.get_object_range(&target_bucket, trimmed_key, 0, end_inclusive, None)?;
        crate::api::payload::S3nomiPayload::decrypt_first_chunk_preview(
            &range_res.bytes,
            range_res.total_object_size,
            *derived_key,
        )
        .map_err(|e| {
            self.diagnose_object_decryption_error(
                &http_client,
                &target_bucket,
                trimmed_key,
                *derived_key,
                e,
                false,
            )
        })
    }

    #[flutter_rust_bridge::frb(ignore, name = "_rust_download_object_to_downloads_folder")]
    pub fn download_object_to_downloads_folder(&self, key: String) -> Result<String, S3nomiError> {
        self.download_object_to_downloads_folder_in_bucket(key, None)
    }

    #[flutter_rust_bridge::frb(name = "download_object_to_downloads_folder")]
    pub fn download_object_to_downloads_folder_in_bucket(
        &self,
        key: String,
        bucket: Option<String>,
    ) -> Result<String, S3nomiError> {
        let trimmed_key = normalize_object_key(&key);
        if is_empty_or_slash_only_key(trimmed_key) {
            return Err(S3nomiError::invalid_object_key(
                "Object key cannot be empty",
            ));
        }
        Self::reject_reserved_canary_key(trimmed_key)?;
        if trimmed_key.ends_with('/') {
            return Err(S3nomiError::invalid_object_key(
                "Cannot download a folder marker as a single file",
            ));
        }
        let dl_dir = self.get_downloads_dir();
        let sanitized = sanitize_download_filename(trimmed_key);
        let dir = std::path::Path::new(&dl_dir);

        #[cfg(target_arch = "wasm32")]
        {
            let payload =
                self.download_object_to_payload_in_bucket(trimmed_key.to_string(), bucket)?;
            let candidate = dir.join(&sanitized);
            return Self::write_downloaded_payload_to_path(
                payload.get_data(),
                &candidate.to_string_lossy(),
                false,
            );
        }

        #[cfg(not(target_arch = "wasm32"))]
        {
            let base = std::path::Path::new(&sanitized);
            let stem = base
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or(&sanitized);
            let ext = base.extension().and_then(|e| e.to_str());
            let (http_client, target_bucket, expected_size) = {
                let inner = self.read_inner();
                let target_bucket = inner.resolve_target_bucket(bucket);
                if inner.http_client.is_configured() && !inner.has_vault_key_configured() {
                    return Err(S3nomiError::missing_vault_key(
                        "Vault passphrase is required for zero-knowledge encryption/decryption",
                    ));
                }
                let bucket_objs = inner.objects_in_bucket(&target_bucket);
                let obj_meta =
                    bucket_objs.and_then(|objs| objs.iter().find(|o| o.key == trimmed_key));
                if !inner.http_client.is_configured() {
                    if bucket_objs.map(|objs| objs.is_empty()).unwrap_or(true) {
                        let _ = inner.require_http_client()?;
                    }
                    if obj_meta.is_none() {
                        return Err(S3nomiError::not_found(format!(
                            "Object '{trimmed_key}' not found in bucket '{target_bucket}'"
                        )));
                    }
                }
                let expected_size = obj_meta
                    .map(|o| o.size_bytes.max(o.file_length))
                    .unwrap_or(0);
                let http_client = inner.require_http_client()?;
                if target_bucket.trim().is_empty() {
                    return Err(S3nomiError::invalid_bucket_name(
                        "Target bucket cannot be empty",
                    ));
                }
                (http_client, target_bucket, expected_size)
            };

            let derived_key = Zeroizing::new(self.derive_vault_key()?);
            let probe_candidate = dir.join(&sanitized);
            verify_no_symlink_components(&probe_candidate, true)?;
            let canonical_probe = prepare_and_canonicalize_download_target(&probe_candidate, true)?;
            let canonical_dir = canonical_probe
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or(dir);

            // Stream and authenticate once into a sibling `.part` file (`~8 MiB` RAM), flush via
            // `sync_all()`, then atomically link into the first available `stem (n).ext` slot!
            let (temp_path, mut temp_file) =
                Self::create_sibling_part_file(canonical_dir, &probe_candidate)?;
            let stream_res = http_client
                .stream_v3_object_to_file(
                    &target_bucket,
                    trimmed_key,
                    expected_size,
                    *derived_key,
                    &mut temp_file,
                )
                .and_then(|_| {
                    temp_file.sync_all().map_err(|e| {
                        S3nomiError::internal(format!(
                            "Failed to sync {}: {e}",
                            probe_candidate.display()
                        ))
                    })
                });
            drop(temp_file);
            if let Err(e) = stream_res {
                let _ = std::fs::remove_file(&temp_path);
                return Err(self.diagnose_object_decryption_error(
                    &http_client,
                    &target_bucket,
                    trimmed_key,
                    *derived_key,
                    e,
                    true,
                ));
            }

            let mut n = 0u32;
            loop {
                let candidate_name = if n == 0 {
                    sanitized.clone()
                } else {
                    match ext {
                        Some(e) => format!("{} ({}).{}", stem, n, e),
                        None => format!("{} ({})", stem, n),
                    }
                };
                let resolved_candidate = canonical_dir.join(&candidate_name);
                if resolved_candidate.exists() || resolved_candidate.symlink_metadata().is_ok() {
                    n = n.saturating_add(1);
                    continue;
                }
                match Self::commit_part_file_to_target(
                    &temp_path,
                    &resolved_candidate,
                    &resolved_candidate,
                    false,
                    false,
                ) {
                    Ok(()) => return Ok(resolved_candidate.to_string_lossy().to_string()),
                    Err(e) if e.code == S3nomiErrorCode::AlreadyExists => {
                        n = n.saturating_add(1);
                        continue;
                    }
                    Err(e) => {
                        let _ = std::fs::remove_file(&temp_path);
                        return Err(e);
                    }
                }
            }
        }
    }

    #[flutter_rust_bridge::frb(ignore, name = "_rust_create_folder")]
    pub fn create_folder(&self, folder_path: String) -> Result<bool, S3nomiError> {
        self.create_folder_in_bucket(folder_path, None)
    }

    #[flutter_rust_bridge::frb(name = "create_folder")]
    pub fn create_folder_in_bucket(
        &self,
        folder_path: String,
        bucket: Option<String>,
    ) -> Result<bool, S3nomiError> {
        let clean = validate_and_normalize_folder_key(&folder_path)?;
        let (http_client, target_bucket) = {
            let inner = self.read_inner();
            let http_client = inner.require_http_client()?;
            let target_bucket = inner.resolve_target_bucket(bucket);
            if !target_bucket.is_empty() {
                validate_bucket_name(&target_bucket)?;
            }
            if inner
                .objects_in_bucket(&target_bucket)
                .map(|objs| objs.iter().any(|o| o.key == clean))
                .unwrap_or(false)
            {
                return Ok(false);
            }
            (http_client, target_bucket)
        };

        let res =
            http_client.put_object_advanced(&target_bucket, &clean, bytes::Bytes::new(), false)?;
        let data_map = committed_or_spooled_datamap(&res.data_map);

        let folder_marker = ObjectMetadata {
            key: clean,
            size_bytes: 0,
            last_modified_epoch_ms: chrono::Utc::now().timestamp_millis(),
            data_map,
            batch_offset: 0,
            file_length: 0,
        };
        self.add_object_in_bucket(folder_marker, Some(target_bucket));
        Ok(true)
    }

    /// Convenience wrapper (not exposed over FFI) running both phases back to back.
    #[flutter_rust_bridge::frb(ignore)]
    pub fn delete_objects_batch(&self, keys: Vec<String>) -> Result<usize, S3nomiError> {
        let target_bucket = self.read_inner().current_bucket.clone();
        self.delete_remote_objects_in_bucket(keys.clone(), Some(target_bucket.clone()))?;
        Ok(self.remove_local_objects_in_bucket(keys, Some(target_bucket)))
    }

    /// Network phase of a batch delete. Takes `&self` so flutter_rust_bridge only
    /// holds a shared read lock while HTTP requests are in flight, keeping other
    /// session reads (theme, listings) responsive.
    #[flutter_rust_bridge::frb(ignore, name = "_rust_delete_remote_objects")]
    pub fn delete_remote_objects(&self, keys: Vec<String>) -> Result<(), S3nomiError> {
        self.delete_remote_objects_in_bucket(keys, None)
    }

    #[flutter_rust_bridge::frb(name = "delete_remote_objects")]
    pub fn delete_remote_objects_in_bucket(
        &self,
        keys: Vec<String>,
        bucket: Option<String>,
    ) -> Result<(), S3nomiError> {
        let (http_client, current_bucket) = {
            let inner = self.read_inner();
            (
                inner.require_http_client()?,
                inner.resolve_target_bucket(bucket),
            )
        };
        if keys.is_empty() {
            return Ok(());
        }
        if !current_bucket.is_empty() {
            validate_bucket_name(&current_bucket)?;
        }

        #[cfg(target_arch = "wasm32")]
        {
            for k in &keys {
                if http_client.is_cancelled() {
                    return Err(S3nomiError::cancelled());
                }
                let clean_k = normalize_object_key(k);
                if !is_empty_or_slash_only_key(clean_k) && !is_vault_canary_key(clean_k) {
                    http_client.delete_object(&current_bucket, clean_k)?;
                }
            }
            return Ok(());
        }

        #[cfg(not(target_arch = "wasm32"))]
        {
            use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering as AtomicOrdering};
            // Bounded worker pool: at most 16 workers, created once per call,
            // each pulling the next key from a shared counter.
            const MAX_WORKERS: usize = 16;
            let workers = keys.len().min(MAX_WORKERS);
            let next = AtomicUsize::new(0);
            let abort = AtomicBool::new(false);
            let first_err: std::sync::Mutex<Option<S3nomiError>> = std::sync::Mutex::new(None);
            let keys_ref = &keys;
            let client_ref = &http_client;
            let bucket_ref = &current_bucket;
            let abort_ref = &abort;
            let err_ref = &first_err;
            std::thread::scope(|scope| {
                for _ in 0..workers {
                    scope.spawn(|| loop {
                        if abort_ref.load(AtomicOrdering::Relaxed) || client_ref.is_cancelled() {
                            if client_ref.is_cancelled() {
                                abort_ref.store(true, AtomicOrdering::Relaxed);
                                let mut guard = err_ref.lock().unwrap_or_else(|e| e.into_inner());
                                if guard.is_none() {
                                    *guard = Some(S3nomiError::cancelled());
                                }
                            }
                            break;
                        }
                        let i = next.fetch_add(1, AtomicOrdering::Relaxed);
                        match keys_ref.get(i) {
                            Some(k) => {
                                let clean_k = normalize_object_key(k);
                                if !is_empty_or_slash_only_key(clean_k)
                                    && !is_vault_canary_key(clean_k)
                                {
                                    if let Err(e) = client_ref.delete_object(bucket_ref, clean_k) {
                                        abort_ref.store(true, AtomicOrdering::Relaxed);
                                        let mut guard =
                                            err_ref.lock().unwrap_or_else(|e| e.into_inner());
                                        if guard.is_none() {
                                            *guard = Some(e);
                                        }
                                        break;
                                    }
                                }
                            }
                            None => break,
                        }
                    });
                }
            });

            if let Some(err) = first_err.into_inner().unwrap_or_else(|e| e.into_inner()) {
                return Err(err);
            }
            Ok(())
        }
    }

    /// Local-state phase of a batch delete; fast, so the write lock is held briefly.
    #[flutter_rust_bridge::frb(ignore, name = "_rust_remove_local_objects")]
    pub fn remove_local_objects(&self, keys: Vec<String>) -> usize {
        self.remove_local_objects_in_bucket(keys, None)
    }

    #[flutter_rust_bridge::frb(sync, name = "remove_local_objects")]
    pub fn remove_local_objects_in_bucket(
        &self,
        keys: Vec<String>,
        bucket: Option<String>,
    ) -> usize {
        let key_set: std::collections::HashSet<String> = keys
            .into_iter()
            .map(|k| normalize_object_key(&k).to_string())
            .filter(|k| !is_empty_or_slash_only_key(k))
            .collect();
        let mut inner = self.write_inner();
        let target_bucket = inner.resolve_target_bucket(bucket);
        inner.promote_unverified_pending_keys(&target_bucket, key_set.iter().map(String::as_str));
        let before_local = inner.local_multi_bucket_used_bytes();
        let before_pending = inner.local_counted_pending_uploads();
        let removed_count = if inner.current_bucket == target_bucket {
            let initial_len = inner.objects.len();
            inner.objects.retain(|o| !key_set.contains(&o.key));
            initial_len - inner.objects.len()
        } else if let Some(objs) = inner.bucket_objects.get_mut(&target_bucket) {
            let initial_len = objs.len();
            objs.retain(|o| !key_set.contains(&o.key));
            initial_len - objs.len()
        } else {
            0
        };
        inner
            .overwritten_datamaps
            .retain(|(b, k), _| b != &target_bucket || !key_set.contains(k));
        inner
            .unverified_listed_pending
            .retain(|(b, k)| b != &target_bucket || !key_set.contains(k));
        inner
            .unverified_pre_metrics_bytes
            .retain(|(b, k), _| b != &target_bucket || !key_set.contains(k));
        inner
            .pending_pre_metrics_bytes
            .retain(|(b, k), _| b != &target_bucket || !key_set.contains(k));
        if inner.sync_bucket == target_bucket {
            if let Some(seen) = inner.sync_seen_keys.as_mut() {
                seen.retain(|k| !key_set.contains(k));
            }
        }
        let after_local = inner.local_multi_bucket_used_bytes();
        let after_pending = inner.local_counted_pending_uploads();
        inner.adjust_local_quota_delta(before_local, after_local);
        inner.adjust_local_pending_delta(before_pending, after_pending);
        removed_count
    }

    #[flutter_rust_bridge::frb(ignore)]
    pub(super) fn normalize_folder_prefix(folder_prefix: &str) -> Option<String> {
        s3_normalize_folder_prefix(folder_prefix)
    }

    /// Convenience wrapper running both folder-delete phases back to back on a worker thread.
    #[flutter_rust_bridge::frb(ignore, name = "_rust_delete_folder")]
    pub fn delete_folder(&self, folder_prefix: String) -> Result<usize, S3nomiError> {
        self.delete_folder_in_bucket(folder_prefix, None)
    }

    #[flutter_rust_bridge::frb(name = "delete_folder")]
    pub fn delete_folder_in_bucket(
        &self,
        folder_prefix: String,
        bucket: Option<String>,
    ) -> Result<usize, S3nomiError> {
        let target_bucket = self.read_inner().resolve_target_bucket(bucket);
        self.delete_folder_remote_in_bucket(folder_prefix.clone(), Some(target_bucket.clone()))?;
        Ok(self.remove_local_folder_in_bucket(folder_prefix, Some(target_bucket)))
    }

    /// Network phase of a folder delete. Takes `&self` so flutter_rust_bridge only
    /// holds a shared read lock while HTTP requests are in flight.
    #[flutter_rust_bridge::frb(ignore, name = "_rust_delete_folder_remote")]
    pub fn delete_folder_remote(&self, folder_prefix: String) -> Result<(), S3nomiError> {
        self.delete_folder_remote_in_bucket(folder_prefix, None)
    }

    #[flutter_rust_bridge::frb(name = "delete_folder_remote")]
    pub fn delete_folder_remote_in_bucket(
        &self,
        folder_prefix: String,
        bucket: Option<String>,
    ) -> Result<(), S3nomiError> {
        let Some(clean) = Self::normalize_folder_prefix(&folder_prefix) else {
            self.read_inner().require_http_client()?;
            return Ok(());
        };

        let (http_client, target_bucket, local_keys) = {
            let inner = self.read_inner();
            let http_client = inner.require_http_client()?;
            let target_bucket = inner.resolve_target_bucket(bucket);
            if !target_bucket.is_empty() {
                validate_bucket_name(&target_bucket)?;
            }
            let local_keys: Vec<String> = inner
                .objects_in_bucket(&target_bucket)
                .map(|objs| {
                    objs.iter()
                        .filter(|o| o.key.starts_with(&clean))
                        .map(|o| o.key.clone())
                        .collect()
                })
                .unwrap_or_default();
            (http_client, target_bucket, local_keys)
        };

        let mut key_set: std::collections::BTreeSet<String> = local_keys.into_iter().collect();
        if !target_bucket.trim().is_empty() {
            http_client.list_objects_paged(&target_bucket, &clean, |page| {
                for rec in page {
                    let k = normalize_object_key(&rec.key).to_string();
                    if !is_empty_or_slash_only_key(&k) && k.starts_with(&clean) {
                        key_set.insert(k);
                    }
                }
                Ok(())
            })?;
        }

        if key_set.is_empty() {
            key_set.insert(clean);
        }

        let keys_to_delete: Vec<String> = key_set.into_iter().collect();
        self.delete_remote_objects_in_bucket(keys_to_delete, Some(target_bucket))
    }

    /// Local-state phase of a folder delete; fast, so the write lock is held briefly.
    /// Returns the number of local objects removed.
    #[flutter_rust_bridge::frb(ignore, name = "_rust_remove_local_folder")]
    pub fn remove_local_folder(&self, folder_prefix: String) -> usize {
        self.remove_local_folder_in_bucket(folder_prefix, None)
    }

    #[flutter_rust_bridge::frb(sync, name = "remove_local_folder")]
    pub fn remove_local_folder_in_bucket(
        &self,
        folder_prefix: String,
        bucket: Option<String>,
    ) -> usize {
        let Some(clean) = Self::normalize_folder_prefix(&folder_prefix) else {
            return 0;
        };
        let mut inner = self.write_inner();
        let target_bucket = inner.resolve_target_bucket(bucket);
        let matching_unverified: Vec<String> = inner
            .unverified_listed_pending
            .iter()
            .filter(|(b, k)| b == &target_bucket && k.starts_with(&clean))
            .map(|(_, k)| k.clone())
            .collect();
        inner.promote_unverified_pending_keys(
            &target_bucket,
            matching_unverified.iter().map(String::as_str),
        );
        let before_local = inner.local_multi_bucket_used_bytes();
        let before_pending = inner.local_counted_pending_uploads();
        let removed_count = if inner.current_bucket == target_bucket {
            let initial_len = inner.objects.len();
            inner.objects.retain(|o| !o.key.starts_with(&clean));
            initial_len - inner.objects.len()
        } else if let Some(objs) = inner.bucket_objects.get_mut(&target_bucket) {
            let initial_len = objs.len();
            objs.retain(|o| !o.key.starts_with(&clean));
            initial_len - objs.len()
        } else {
            0
        };
        inner
            .overwritten_datamaps
            .retain(|(b, k), _| b != &target_bucket || !k.starts_with(&clean));
        inner
            .unverified_listed_pending
            .retain(|(b, k)| b != &target_bucket || !k.starts_with(&clean));
        inner
            .unverified_pre_metrics_bytes
            .retain(|(b, k), _| b != &target_bucket || !k.starts_with(&clean));
        inner
            .pending_pre_metrics_bytes
            .retain(|(b, k), _| b != &target_bucket || !k.starts_with(&clean));
        if inner.sync_bucket == target_bucket {
            if let Some(seen) = inner.sync_seen_keys.as_mut() {
                seen.retain(|k| !k.starts_with(&clean));
            }
        }
        let after_local = inner.local_multi_bucket_used_bytes();
        let after_pending = inner.local_counted_pending_uploads();
        inner.adjust_local_quota_delta(before_local, after_local);
        inner.adjust_local_pending_delta(before_pending, after_pending);
        removed_count
    }
}
