#![allow(unused_imports)]
use std::cmp::Ordering;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};
use crate::s3_client::S3HttpClient;
use crate::s3_utils::{
    committed_or_spooled_datamap, is_committed_datamap as s3_is_committed_datamap,
    is_empty_or_slash_only_key, normalize_folder_prefix as s3_normalize_folder_prefix,
    normalize_listing_prefix, normalize_manifest_datamap as s3_normalize_manifest_datamap,
    normalize_object_key, sanitize_download_filename, validate_and_normalize_folder_key,
    validate_and_normalize_object_key, SPOOLED_DATAMAP,
};
#[cfg(not(target_arch = "wasm32"))]
use crate::s3_utils::{
    escape_shell_double_quoted, unescape_shell_double_quoted,
    validate_tenant_name as s3_validate_tenant_name,
};
use super::*;

/// Owned connection details for streaming a bucket listing without borrowing the session.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct GatewayListSource {
    pub endpoint: String,
    pub access_key: String,
    pub secret_key: String,
    pub bucket: String,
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
pub fn stream_gateway_objects(
    source: GatewayListSource,
    sink: crate::frb_generated::StreamSink<Vec<ObjectMetadata>>,
) -> Result<(), String> {
    stream_gateway_objects_with_prefix(source, None, sink)
}

/// Streams the bucket listing (optionally filtered by `prefix`) to Dart one page at a time.
#[flutter_rust_bridge::frb(ignore)]
pub fn stream_gateway_objects_with_prefix(
    source: GatewayListSource,
    prefix: Option<String>,
    sink: crate::frb_generated::StreamSink<Vec<ObjectMetadata>>,
) -> Result<(), String> {
    // Report failures through the stream itself. Returning `Err` from a stream
    // function only rejects its (unawaited) Dart Future, which surfaces as an
    // uncaught async error instead of reaching the caller's `await for`.
    if let Err(e) = stream_gateway_objects_inner(source, prefix.as_deref(), &sink) {
        let _ = sink.add_error(e);
    }
    Ok(())
}

pub(super) fn for_each_gateway_object_page<F>(
    source: &GatewayListSource,
    on_page: F,
) -> Result<(), String>
where
    F: FnMut(Vec<ObjectMetadata>) -> Result<(), String>,
{
    for_each_gateway_object_page_with_prefix(source, None, on_page)
}

pub(super) fn for_each_gateway_object_page_with_prefix<F>(
    source: &GatewayListSource,
    prefix: Option<&str>,
    mut on_page: F,
) -> Result<(), String>
where
    F: FnMut(Vec<ObjectMetadata>) -> Result<(), String>,
{
    let http_client = S3HttpClient::new(
        source.endpoint.clone(),
        source.access_key.clone(),
        source.secret_key.clone(),
    );
    if !http_client.is_configured() {
        return Err("Not connected to an S3nomi gateway".to_string());
    }
    if !is_endpoint_secure(&source.endpoint) {
        return Err("Gateway endpoint is not secure (HTTPS or loopback required)".to_string());
    }
    let bucket = source.bucket.trim();
    if bucket.is_empty() {
        return Ok(());
    }
    let clean_prefix = prefix.map(normalize_listing_prefix).unwrap_or_default();
    http_client.list_objects_paged(bucket, &clean_prefix, |page| {
        let metas: Vec<ObjectMetadata> = page
            .into_iter()
            .map(|rec| ObjectMetadata {
                key: rec.key,
                size_bytes: rec.size_bytes,
                last_modified_epoch_ms: rec.last_modified,
                data_map: rec.data_map,
                batch_offset: rec.batch_offset,
                file_length: rec.file_length,
            })
            .collect();
        on_page(metas)
    })
}

pub(super) fn stream_gateway_objects_inner(
    source: GatewayListSource,
    prefix: Option<&str>,
    sink: &crate::frb_generated::StreamSink<Vec<ObjectMetadata>>,
) -> Result<(), String> {
    for_each_gateway_object_page_with_prefix(&source, prefix, |metas| {
        sink.add(metas).map_err(|e| format!("Stream closed: {}", e))
    })
}

#[cfg(not(target_arch = "wasm32"))]
pub(super) fn verify_no_symlink_components(file_path: &std::path::Path, overwrite: bool) -> Result<(), String> {
    use std::path::{Component, PathBuf};

    let _ = file_path
        .file_name()
        .filter(|n| !n.is_empty() && *n != "." && *n != "..")
        .ok_or_else(|| "Target path must specify a valid file name".to_string())?;

    let mut cur = PathBuf::new();
    let mut components = file_path.components().peekable();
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
                return Err(
                    "Path traversal error: target path cannot contain '..' segments".to_string(),
                );
            }
            Component::Normal(part) => {
                cur.push(part);
                match std::fs::symlink_metadata(&cur) {
                    Ok(meta) => {
                        if meta.file_type().is_symlink() {
                            return Err(format!(
                                "Path traversal error: refusing to follow symlink at '{}'",
                                cur.display()
                            ));
                        }
                        if is_last {
                            if meta.file_type().is_dir() {
                                return Err(format!(
                                    "Target path '{}' is a directory",
                                    file_path.display()
                                ));
                            }
                            if !overwrite {
                                return Err(format!(
                                    "Refusing to overwrite existing file: {}",
                                    file_path.display()
                                ));
                            }
                        } else if !meta.file_type().is_dir() {
                            return Err(format!(
                                "Failed to create parent directory '{}': path component is not a directory",
                                cur.display()
                            ));
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                    Err(e) => {
                        return Err(format!(
                            "Failed to inspect path component '{}': {e}",
                            cur.display()
                        ));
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
) -> Result<std::path::PathBuf, String> {
    use std::path::{Component, Path, PathBuf};

    let file_name = file_path
        .file_name()
        .filter(|n| !n.is_empty() && *n != "." && *n != "..")
        .ok_or_else(|| "Target path must specify a valid file name".to_string())?;

    let parent = file_path.parent().unwrap_or_else(|| Path::new(""));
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
                return Err(
                    "Path traversal error: target path cannot contain '..' segments".to_string(),
                );
            }
            Component::Normal(part) => {
                cur.push(part);
                match std::fs::symlink_metadata(&cur) {
                    Ok(meta) => {
                        if meta.file_type().is_symlink() {
                            return Err(format!(
                                "Path traversal error: refusing to follow symlink at '{}'",
                                cur.display()
                            ));
                        }
                        if !meta.file_type().is_dir() {
                            return Err(format!(
                                "Failed to create parent directory '{}': path component is not a directory",
                                cur.display()
                            ));
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                        if let Err(create_err) = std::fs::create_dir(&cur) {
                            if create_err.kind() != std::io::ErrorKind::AlreadyExists {
                                return Err(format!(
                                    "Failed to create parent directory: {create_err}"
                                ));
                            }
                        }
                        let meta = std::fs::symlink_metadata(&cur).map_err(|e| {
                            format!("Failed to verify parent directory '{}': {e}", cur.display())
                        })?;
                        if meta.file_type().is_symlink() {
                            return Err(format!(
                                "Path traversal error: refusing to follow symlink at '{}'",
                                cur.display()
                            ));
                        }
                        if !meta.file_type().is_dir() {
                            return Err(format!(
                                "Failed to create parent directory '{}': path component is not a directory",
                                cur.display()
                            ));
                        }
                    }
                    Err(e) => {
                        return Err(format!("Failed to create parent directory: {e}"));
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
        format!(
            "Failed to canonicalize parent directory '{}': {e}",
            effective_parent.display()
        )
    })?;

    let resolved_target = canonical_parent.join(file_name);
    verify_no_symlink_components(&resolved_target, overwrite)?;
    verify_no_symlink_components(file_path, overwrite)?;

    Ok(resolved_target)
}

#[cfg(target_arch = "wasm32")]
pub(super) fn trigger_wasm_browser_download(payload_bytes: &[u8], target_path: &str) -> Result<(), String> {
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
            "Browser DOM document is unavailable in Worker context; use downloadObjectToPayload and triggerBrowserDownload on the main UI thread".to_string()
        })?;
    let create_el_fn = js_sys::Reflect::get(&doc, &JsValue::from_str("createElement"))
        .ok()
        .and_then(|v| v.dyn_into::<js_sys::Function>().ok())
        .ok_or_else(|| "document.createElement is unavailable".to_string())?;

    let u8_array = js_sys::Uint8Array::new_with_length(payload_bytes.len() as u32);
    u8_array.copy_from(payload_bytes);

    let parts = js_sys::Array::new();
    parts.push(&u8_array);

    let blob_opts = js_sys::Object::new();
    let _ = js_sys::Reflect::set(
        &blob_opts,
        &JsValue::from_str("type"),
        &JsValue::from_str("application/octet-stream"),
    );

    let blob_ctor = js_sys::Reflect::get(&global, &JsValue::from_str("Blob"))
        .map_err(|_| "Browser Blob API is unavailable".to_string())?;
    let blob_ctor_fn = blob_ctor
        .dyn_ref::<js_sys::Function>()
        .ok_or_else(|| "Browser Blob constructor is unavailable".to_string())?;

    let blob_args = js_sys::Array::of2(&parts, &blob_opts);
    let blob = js_sys::Reflect::construct(blob_ctor_fn, &blob_args)
        .map_err(|_| "Failed to construct download Blob".to_string())?;

    let url_obj = js_sys::Reflect::get(&global, &JsValue::from_str("URL"))
        .map_err(|_| "Browser URL API is unavailable".to_string())?;
    let create_obj_url = js_sys::Reflect::get(&url_obj, &JsValue::from_str("createObjectURL"))
        .ok()
        .and_then(|v| v.dyn_into::<js_sys::Function>().ok())
        .ok_or_else(|| "URL.createObjectURL is unavailable".to_string())?;
    let revoke_obj_url = js_sys::Reflect::get(&url_obj, &JsValue::from_str("revokeObjectURL"))
        .ok()
        .and_then(|v| v.dyn_into::<js_sys::Function>().ok());

    let object_url = create_obj_url
        .call1(&url_obj, &blob)
        .map_err(|_| "URL.createObjectURL failed".to_string())?;

    let click_result: Result<(), String> = (|| {
        let anchor = create_el_fn
            .call1(&doc, &JsValue::from_str("a"))
            .map_err(|_| "Failed to create download anchor element".to_string())?;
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
            .ok_or_else(|| "Anchor click method is unavailable".to_string())?;
        let click_res = click_fn
            .call0(&anchor)
            .map(|_| ())
            .map_err(|_| "Anchor click invocation failed".to_string());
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


impl S3nomiSession {
    pub fn upload_payload(
        &self,
        key: String,
        payload: &crate::api::payload::S3nomiPayload,
    ) -> Result<ObjectMetadata, String> {
        self.upload_payload_in_bucket(key, payload, None)
    }

    #[flutter_rust_bridge::frb(ignore)]
    pub fn upload_payload_in_bucket(
        &self,
        key: String,
        payload: &crate::api::payload::S3nomiPayload,
        bucket: Option<String>,
    ) -> Result<ObjectMetadata, String> {
        let is_sync = !self.is_fast_mode();
        self.upload_payload_mode_in_bucket(key, payload, is_sync, bucket)
    }

    pub fn upload_payload_mode(
        &self,
        key: String,
        payload: &crate::api::payload::S3nomiPayload,
        is_sync: bool,
    ) -> Result<ObjectMetadata, String> {
        self.upload_payload_mode_in_bucket(key, payload, is_sync, None)
    }

    #[flutter_rust_bridge::frb(ignore)]
    pub fn upload_payload_mode_in_bucket(
        &self,
        key: String,
        payload: &crate::api::payload::S3nomiPayload,
        is_sync: bool,
        bucket: Option<String>,
    ) -> Result<ObjectMetadata, String> {
        let clean_key = validate_and_normalize_object_key(&key)?;
        let encrypted_bytes = if clean_key.ends_with('/') {
            bytes::Bytes::new()
        } else if payload.is_envelope_encrypted() {
            bytes::Bytes::copy_from_slice(payload.get_data())
        } else {
            let derived_key = Zeroizing::new(self.derive_vault_key()?);
            payload.to_envelope_bytes_with_key(*derived_key)?
        };
        self.upload_payload_internal(clean_key, encrypted_bytes, is_sync, bucket)
    }

    pub fn upload_file_from_path(
        &self,
        key: String,
        file_path: String,
    ) -> Result<ObjectMetadata, String> {
        self.upload_file_from_path_in_bucket(key, file_path, None)
    }

    #[flutter_rust_bridge::frb(ignore)]
    pub fn upload_file_from_path_in_bucket(
        &self,
        key: String,
        file_path: String,
        bucket: Option<String>,
    ) -> Result<ObjectMetadata, String> {
        let is_sync = !self.is_fast_mode();
        self.upload_file_from_path_mode_in_bucket(key, file_path, is_sync, bucket)
    }

    pub fn upload_file_from_path_mode(
        &self,
        key: String,
        file_path: String,
        is_sync: bool,
    ) -> Result<ObjectMetadata, String> {
        self.upload_file_from_path_mode_in_bucket(key, file_path, is_sync, None)
    }

    #[flutter_rust_bridge::frb(ignore)]
    pub fn upload_file_from_path_mode_in_bucket(
        &self,
        key: String,
        file_path: String,
        is_sync: bool,
        bucket: Option<String>,
    ) -> Result<ObjectMetadata, String> {
        let clean_key = validate_and_normalize_object_key(&key)?;
        let payload = crate::api::payload::S3nomiPayload::from_file(&file_path)?;
        let encrypted_bytes = if clean_key.ends_with('/') {
            bytes::Bytes::new()
        } else {
            let derived_key = Zeroizing::new(self.derive_vault_key()?);
            payload.into_envelope_bytes_with_key(*derived_key)?
        };
        self.upload_payload_internal(clean_key, encrypted_bytes, is_sync, bucket)
    }

    pub fn upload_object(
        &self,
        key: String,
        raw_bytes: Vec<u8>,
    ) -> Result<ObjectMetadata, String> {
        self.upload_object_in_bucket(key, raw_bytes, None)
    }

    #[flutter_rust_bridge::frb(ignore)]
    pub fn upload_object_in_bucket(
        &self,
        key: String,
        raw_bytes: Vec<u8>,
        bucket: Option<String>,
    ) -> Result<ObjectMetadata, String> {
        let is_sync = !self.is_fast_mode();
        self.upload_object_mode_in_bucket(key, raw_bytes, is_sync, bucket)
    }

    pub fn upload_object_mode(
        &self,
        key: String,
        raw_bytes: Vec<u8>,
        is_sync: bool,
    ) -> Result<ObjectMetadata, String> {
        self.upload_object_mode_in_bucket(key, raw_bytes, is_sync, None)
    }

    #[flutter_rust_bridge::frb(ignore)]
    pub fn upload_object_mode_in_bucket(
        &self,
        key: String,
        raw_bytes: Vec<u8>,
        is_sync: bool,
        bucket: Option<String>,
    ) -> Result<ObjectMetadata, String> {
        let payload = crate::api::payload::S3nomiPayload::new(raw_bytes);
        let clean_key = validate_and_normalize_object_key(&key)?;
        let encrypted_bytes = if clean_key.ends_with('/') {
            bytes::Bytes::new()
        } else {
            let derived_key = Zeroizing::new(self.derive_vault_key()?);
            payload.into_envelope_bytes_with_key(*derived_key)?
        };
        self.upload_payload_internal(clean_key, encrypted_bytes, is_sync, bucket)
    }

    pub fn upload_object_sync(
        &self,
        key: String,
        raw_bytes: Vec<u8>,
    ) -> Result<ObjectMetadata, String> {
        self.upload_object_sync_in_bucket(key, raw_bytes, None)
    }

    #[flutter_rust_bridge::frb(ignore)]
    pub fn upload_object_sync_in_bucket(
        &self,
        key: String,
        raw_bytes: Vec<u8>,
        bucket: Option<String>,
    ) -> Result<ObjectMetadata, String> {
        self.upload_object_mode_in_bucket(key, raw_bytes, true, bucket)
    }

    /// Convenience wrapper (not exposed over FFI) running fetch + apply back to back.
    #[flutter_rust_bridge::frb(ignore)]
    pub fn update_pending_datamaps(&self) -> Result<usize, String> {
        self.update_pending_datamaps_in_bucket(None)
    }

    #[flutter_rust_bridge::frb(ignore)]
    pub fn update_pending_datamaps_in_bucket(
        &self,
        bucket: Option<String>,
    ) -> Result<usize, String> {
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
    pub fn fetch_pending_datamaps(&self) -> Vec<ObjectMetadata> {
        self.fetch_pending_datamaps_in_bucket(None)
    }

    #[flutter_rust_bridge::frb(ignore)]
    pub fn fetch_pending_datamaps_in_bucket(
        &self,
        bucket: Option<String>,
    ) -> Vec<ObjectMetadata> {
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
                        .filter(|o| !Self::is_committed_datamap(&o.data_map))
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
                        if old_dm
                            .is_some_and(|prev| prev == &normalized || prev == &entry.datamap)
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
                        if !e.contains("404")
                            && !e.contains("NoSuchKey")
                            && !e.contains("Not Found")
                        {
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
                                if !e.contains("404")
                                    && !e.contains("NoSuchKey")
                                    && !e.contains("Not Found")
                                {
                                    abort_ref.store(true, Ordering::Relaxed);
                                    break;
                                }
                            }
                        }
                    });
                }
            });

            (
                updates_mutex.into_inner().unwrap_or_else(|e| e.into_inner()),
                uncommitted_mutex
                    .into_inner()
                    .unwrap_or_else(|e| e.into_inner()),
            )
        }
    }

    /// Local-state phase; fast, so the write lock is held briefly.
    /// Returns the number of objects updated.
    #[flutter_rust_bridge::frb(sync)]
    pub fn apply_datamap_updates(&self, updates: Vec<ObjectMetadata>) -> usize {
        self.apply_datamap_updates_in_bucket(updates, None)
    }

    #[flutter_rust_bridge::frb(ignore)]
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

    pub(super) fn upload_payload_internal(
        &self,
        clean_key: String,
        encrypted_bytes: bytes::Bytes,
        is_sync: bool,
        bucket: Option<String>,
    ) -> Result<ObjectMetadata, String> {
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
        let res = http_client.put_object_advanced(
            &target_bucket,
            &clean_key,
            encrypted_bytes,
            is_sync,
        )?;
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
        Ok(meta)
    }


    /// Saves an object to `target_path`. If the file already exists the call fails
    /// unless `overwrite` is true (callers should confirm with the user first).
    pub fn download_object_to_path(
        &self,
        key: String,
        target_path: String,
        overwrite: bool,
    ) -> Result<String, String> {
        self.download_object_to_path_in_bucket(key, target_path, overwrite, None)
    }

    #[flutter_rust_bridge::frb(ignore)]
    pub fn download_object_to_path_in_bucket(
        &self,
        key: String,
        target_path: String,
        overwrite: bool,
        bucket: Option<String>,
    ) -> Result<String, String> {
        let trimmed_key = normalize_object_key(&key);
        if is_empty_or_slash_only_key(trimmed_key) {
            return Err("Object key cannot be empty".to_string());
        }
        if trimmed_key.ends_with('/') {
            return Err("Cannot download a folder marker as a single file".to_string());
        }

        if target_path.trim().is_empty() {
            return Err("Target path cannot be empty".to_string());
        }
        let trimmed_target = target_path.as_str();
        if trimmed_target.split(['/', '\\']).any(|seg| seg == "..") {
            return Err("Path traversal error: target path cannot contain '..' segments".to_string());
        }
        if trimmed_target.contains('\0') {
            return Err("Path traversal error: target path cannot contain null bytes".to_string());
        }
        if trimmed_target.ends_with(['/', '\\']) {
            return Err("Target path cannot be a directory".to_string());
        }

        let target_bucket = {
            let inner = self.read_inner();
            let target_bucket = inner.resolve_target_bucket(bucket);
            if inner.http_client.is_configured() && !inner.has_vault_key_configured() {
                return Err(
                    "Vault passphrase is required for zero-knowledge encryption/decryption"
                        .to_string(),
                );
            }
            let bucket_objs = inner.objects_in_bucket(&target_bucket);
            let obj_meta = bucket_objs.and_then(|objs| objs.iter().find(|o| o.key == trimmed_key));
            if !inner.http_client.is_configured() {
                if bucket_objs.map(|objs| objs.is_empty()).unwrap_or(true) {
                    let _ = inner.require_http_client()?;
                }
                if obj_meta.is_none() {
                    return Err(format!(
                        "Object '{trimmed_key}' not found in bucket '{target_bucket}'"
                    ));
                }
            } else if target_bucket.trim().is_empty() {
                return Err("Target bucket cannot be empty".to_string());
            }
            target_bucket
        };

        #[cfg(target_arch = "wasm32")]
        {
            let payload =
                self.download_object_to_payload_in_bucket(trimmed_key.to_string(), Some(target_bucket))?;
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

            let payload = self
                .download_object_to_payload_in_bucket(trimmed_key.to_string(), Some(target_bucket))?;
            Self::write_downloaded_payload_to_path(payload.get_data(), trimmed_target, overwrite)
        }
    }

    #[flutter_rust_bridge::frb(ignore)]
    pub(super) fn write_downloaded_payload_to_path(
        payload_bytes: &[u8],
        trimmed_target: &str,
        overwrite: bool,
    ) -> Result<String, String> {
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
                let mut opts = std::fs::OpenOptions::new();
                // create_new closes the check-then-write race on the exists() check above.
                opts.write(true).create_new(true);
                #[cfg(unix)]
                {
                    use std::os::unix::fs::OpenOptionsExt;
                    opts.custom_flags(libc::O_NOFOLLOW);
                }
                #[cfg(windows)]
                {
                    use std::os::windows::fs::OpenOptionsExt;
                    opts.custom_flags(0x0020_0000); // FILE_FLAG_OPEN_REPARSE_POINT
                }
                let mut f = opts.open(&resolved_target).map_err(|e| {
                    #[cfg(unix)]
                    if e.raw_os_error() == Some(libc::ELOOP) {
                        return format!(
                            "Path traversal error: refusing to follow symlink at '{}': {e}",
                            file_path.display()
                        );
                    }
                    if e.kind() == std::io::ErrorKind::AlreadyExists {
                        return format!(
                            "Refusing to overwrite existing file: {}",
                            file_path.display()
                        );
                    }
                    format!("Failed to write to {}: {e}", file_path.display())
                })?;

                let fd_meta = f.metadata().map_err(|e| {
                    format!("Failed to inspect opened file {}: {e}", file_path.display())
                })?;
                if fd_meta.file_type().is_symlink() || !fd_meta.file_type().is_file() {
                    let _ = std::fs::remove_file(&resolved_target);
                    return Err(format!(
                        "Path traversal error: target '{}' is not a regular file",
                        file_path.display()
                    ));
                }
                let path_meta = std::fs::symlink_metadata(&resolved_target).map_err(|e| {
                    format!(
                        "Failed to verify opened target '{}': {e}",
                        file_path.display()
                    )
                })?;
                if path_meta.file_type().is_symlink() {
                    return Err(format!(
                        "Path traversal error: refusing to follow symlink at '{}'",
                        file_path.display()
                    ));
                }
                #[cfg(unix)]
                {
                    use std::os::unix::fs::MetadataExt;
                    if fd_meta.dev() != path_meta.dev() || fd_meta.ino() != path_meta.ino() {
                        return Err(format!(
                            "Path traversal error: TOCTOU race detected on '{}'",
                            file_path.display()
                        ));
                    }
                }
                verify_no_symlink_components(&resolved_target, true)?;
                verify_no_symlink_components(file_path, true)?;

                if let Err(e) = f
                    .write_all(payload_bytes)
                    .and_then(|()| f.sync_all())
                {
                    drop(f);
                    let _ = std::fs::remove_file(&resolved_target);
                    return Err(format!("Failed to write to {}: {e}", file_path.display()));
                }
            } else {
                // Atomic overwrite: write to a sibling temporary file with create_new(true) + O_NOFOLLOW,
                // flush to disk via sync_all(), re-verify no symlinks in the target path, and atomically
                // rename over resolved_target so an existing file is never truncated in-place before the
                // new payload is completely written.
                if let Ok(existing_meta) = std::fs::symlink_metadata(&resolved_target) {
                    if existing_meta.file_type().is_symlink() {
                        return Err(format!(
                            "Path traversal error: refusing to follow symlink at '{}'",
                            file_path.display()
                        ));
                    }
                    if existing_meta.file_type().is_dir() {
                        return Err(format!(
                            "Target path '{}' is a directory",
                            file_path.display()
                        ));
                    }
                }

                let parent_dir = resolved_target
                    .parent()
                    .filter(|p| !p.as_os_str().is_empty())
                    .unwrap_or_else(|| std::path::Path::new("."));
                let mut rand_bytes = [0u8; 8];
                let _ = getrandom::getrandom(&mut rand_bytes);
                let rand_suffix = u64::from_le_bytes(rand_bytes);
                let temp_name = format!(
                    ".s3nomi_dl_tmp_{}_{:016x}",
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
                let mut temp_file = opts
                    .open(&temp_path)
                    .map_err(|e| format!("Failed to write to {}: {e}", file_path.display()))?;

                let write_res: Result<(), String> = (|| {
                    let fd_meta = temp_file.metadata().map_err(|e| {
                        format!("Failed to inspect temp file for {}: {e}", file_path.display())
                    })?;
                    if fd_meta.file_type().is_symlink() || !fd_meta.file_type().is_file() {
                        return Err(format!(
                            "Path traversal error: temporary file for '{}' is not a regular file",
                            file_path.display()
                        ));
                    }
                    #[cfg(unix)]
                    if let Ok(existing_meta) = std::fs::symlink_metadata(&resolved_target) {
                        if existing_meta.file_type().is_file() {
                            let _ = temp_file.set_permissions(existing_meta.permissions());
                        }
                    }

                    temp_file
                        .write_all(payload_bytes)
                        .map_err(|e| format!("Failed to write to {}: {e}", file_path.display()))?;
                    temp_file
                        .sync_all()
                        .map_err(|e| format!("Failed to sync {}: {e}", file_path.display()))?;
                    Ok(())
                })();
                drop(temp_file);
                if let Err(e) = write_res {
                    let _ = std::fs::remove_file(&temp_path);
                    return Err(e);
                }

                if let Err(e) = verify_no_symlink_components(&resolved_target, true)
                    .and_then(|()| verify_no_symlink_components(file_path, true))
                {
                    let _ = std::fs::remove_file(&temp_path);
                    return Err(e);
                }
                if let Ok(target_meta) = std::fs::symlink_metadata(&resolved_target) {
                    if target_meta.file_type().is_symlink() {
                        let _ = std::fs::remove_file(&temp_path);
                        return Err(format!(
                            "Path traversal error: refusing to follow symlink at '{}'",
                            file_path.display()
                        ));
                    }
                    if target_meta.file_type().is_dir() {
                        let _ = std::fs::remove_file(&temp_path);
                        return Err(format!(
                            "Target path '{}' is a directory",
                            file_path.display()
                        ));
                    }
                }

                if let Err(e) = std::fs::rename(&temp_path, &resolved_target) {
                    let _ = std::fs::remove_file(&temp_path);
                    return Err(format!("Failed to write to {}: {e}", file_path.display()));
                }
            }

            Ok(resolved_target.to_string_lossy().to_string())
        }
    }

    pub fn download_object_to_payload(&self, key: String) -> Result<crate::api::payload::S3nomiPayload, String> {
        self.download_object_to_payload_in_bucket(key, None)
    }

    #[flutter_rust_bridge::frb(ignore)]
    pub fn download_object_to_payload_in_bucket(
        &self,
        key: String,
        bucket: Option<String>,
    ) -> Result<crate::api::payload::S3nomiPayload, String> {
        let trimmed_key = normalize_object_key(&key);
        if is_empty_or_slash_only_key(trimmed_key) {
            return Err("Object key cannot be empty".to_string());
        }
        if trimmed_key.ends_with('/') {
            return Err("Cannot download a folder marker as a single file".to_string());
        }

        let (http_client, target_bucket, expected_size) = {
            let inner = self.read_inner();
            let target_bucket = inner.resolve_target_bucket(bucket);
            if inner.http_client.is_configured() && !inner.has_vault_key_configured() {
                return Err(
                    "Vault passphrase is required for zero-knowledge encryption/decryption"
                        .to_string(),
                );
            }
            let bucket_objs = inner.objects_in_bucket(&target_bucket);
            let obj_meta = bucket_objs.and_then(|objs| objs.iter().find(|o| o.key == trimmed_key));
            if !inner.http_client.is_configured() {
                if bucket_objs.map(|objs| objs.is_empty()).unwrap_or(true) {
                    let _ = inner.require_http_client()?;
                }
                if obj_meta.is_none() {
                    return Err(format!(
                        "Object '{trimmed_key}' not found in bucket '{target_bucket}'"
                    ));
                }
            }
            let expected_size = obj_meta
                .map(|o| o.size_bytes.max(o.file_length))
                .unwrap_or(0);
            let http_client = inner.require_http_client()?;
            if target_bucket.trim().is_empty() {
                return Err("Target bucket cannot be empty".to_string());
            }
            (http_client, target_bucket, expected_size)
        };
        let derived_key = Zeroizing::new(self.derive_vault_key()?);

        let enc_bytes =
            http_client.get_object_with_size_hint(&target_bucket, trimmed_key, expected_size)?;

        let mut payload = crate::api::payload::S3nomiPayload::new(enc_bytes);
        payload
            .decrypt_envelope_with_key(*derived_key)
            .map_err(|e| format!("Failed to decrypt '{trimmed_key}': {e}"))?;
        Ok(payload)
    }

    pub fn download_object_to_downloads_folder(&self, key: String) -> Result<String, String> {
        self.download_object_to_downloads_folder_in_bucket(key, None)
    }

    #[flutter_rust_bridge::frb(ignore)]
    pub fn download_object_to_downloads_folder_in_bucket(
        &self,
        key: String,
        bucket: Option<String>,
    ) -> Result<String, String> {
        let trimmed_key = normalize_object_key(&key);
        if is_empty_or_slash_only_key(trimmed_key) {
            return Err("Object key cannot be empty".to_string());
        }
        if trimmed_key.ends_with('/') {
            return Err("Cannot download a folder marker as a single file".to_string());
        }
        let dl_dir = get_platform_downloads_dir();
        let sanitized = sanitize_download_filename(trimmed_key);
        let dir = std::path::Path::new(&dl_dir);
        let base = std::path::Path::new(&sanitized);
        let stem = base.file_stem().and_then(|s| s.to_str()).unwrap_or(&sanitized);
        let ext = base.extension().and_then(|e| e.to_str());
        #[cfg(target_arch = "wasm32")]
        let target_exists = |_: &std::path::Path| -> bool { false };
        #[cfg(not(target_arch = "wasm32"))]
        let target_exists = |p: &std::path::Path| -> bool {
            p.exists() || p.symlink_metadata().is_ok()
        };

        // Download and decrypt the payload once so a concurrent filename collision
        // (`AlreadyExists` on `create_new(true)`) can immediately retry the next
        // `stem (n).ext` candidate without re-fetching from the S3 gateway.
        let payload = self.download_object_to_payload_in_bucket(trimmed_key.to_string(), bucket)?;

        let mut n = 0u32;
        loop {
            let candidate = if n == 0 {
                dir.join(&sanitized)
            } else {
                let name = match ext {
                    Some(e) => format!("{} ({}).{}", stem, n, e),
                    None => format!("{} ({})", stem, n),
                };
                dir.join(name)
            };
            if target_exists(&candidate) {
                n = n.saturating_add(1);
                continue;
            }
            match Self::write_downloaded_payload_to_path(
                payload.get_data(),
                &candidate.to_string_lossy(),
                false,
            ) {
                Ok(saved_path) => return Ok(saved_path),
                Err(e) if e.starts_with("Refusing to overwrite existing file:") => {
                    n = n.saturating_add(1);
                    continue;
                }
                Err(e) => return Err(e),
            }
        }
    }


    pub fn create_folder(&self, folder_path: String) -> Result<bool, String> {
        self.create_folder_in_bucket(folder_path, None)
    }

    #[flutter_rust_bridge::frb(ignore)]
    pub fn create_folder_in_bucket(
        &self,
        folder_path: String,
        bucket: Option<String>,
    ) -> Result<bool, String> {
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
    pub fn delete_objects_batch(&self, keys: Vec<String>) -> Result<usize, String> {
        let target_bucket = self.read_inner().current_bucket.clone();
        self.delete_remote_objects_in_bucket(keys.clone(), Some(target_bucket.clone()))?;
        Ok(self.remove_local_objects_in_bucket(keys, Some(target_bucket)))
    }

    /// Network phase of a batch delete. Takes `&self` so flutter_rust_bridge only
    /// holds a shared read lock while HTTP requests are in flight, keeping other
    /// session reads (theme, listings) responsive.
    pub fn delete_remote_objects(&self, keys: Vec<String>) -> Result<(), String> {
        self.delete_remote_objects_in_bucket(keys, None)
    }

    #[flutter_rust_bridge::frb(ignore)]
    pub fn delete_remote_objects_in_bucket(
        &self,
        keys: Vec<String>,
        bucket: Option<String>,
    ) -> Result<(), String> {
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
                    return Err("Transfer cancelled".to_string());
                }
                let clean_k = normalize_object_key(k);
                if !is_empty_or_slash_only_key(clean_k) {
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
            let first_err: std::sync::Mutex<Option<String>> = std::sync::Mutex::new(None);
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
                                    *guard = Some("Transfer cancelled".to_string());
                                }
                            }
                            break;
                        }
                        let i = next.fetch_add(1, AtomicOrdering::Relaxed);
                        match keys_ref.get(i) {
                            Some(k) => {
                                let clean_k = normalize_object_key(k);
                                if !is_empty_or_slash_only_key(clean_k) {
                                    if let Err(e) = client_ref.delete_object(bucket_ref, clean_k) {
                                        abort_ref.store(true, AtomicOrdering::Relaxed);
                                        let mut guard = err_ref.lock().unwrap_or_else(|e| e.into_inner());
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
    #[flutter_rust_bridge::frb(sync)]
    pub fn remove_local_objects(&self, keys: Vec<String>) -> usize {
        self.remove_local_objects_in_bucket(keys, None)
    }

    #[flutter_rust_bridge::frb(ignore)]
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
    pub fn delete_folder(&self, folder_prefix: String) -> Result<usize, String> {
        self.delete_folder_in_bucket(folder_prefix, None)
    }

    #[flutter_rust_bridge::frb(ignore)]
    pub fn delete_folder_in_bucket(
        &self,
        folder_prefix: String,
        bucket: Option<String>,
    ) -> Result<usize, String> {
        let target_bucket = self.read_inner().resolve_target_bucket(bucket);
        self.delete_folder_remote_in_bucket(folder_prefix.clone(), Some(target_bucket.clone()))?;
        Ok(self.remove_local_folder_in_bucket(folder_prefix, Some(target_bucket)))
    }

    /// Network phase of a folder delete. Takes `&self` so flutter_rust_bridge only
    /// holds a shared read lock while HTTP requests are in flight.
    pub fn delete_folder_remote(&self, folder_prefix: String) -> Result<(), String> {
        self.delete_folder_remote_in_bucket(folder_prefix, None)
    }

    #[flutter_rust_bridge::frb(ignore)]
    pub fn delete_folder_remote_in_bucket(
        &self,
        folder_prefix: String,
        bucket: Option<String>,
    ) -> Result<(), String> {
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
    #[flutter_rust_bridge::frb(sync)]
    pub fn remove_local_folder(&self, folder_prefix: String) -> usize {
        self.remove_local_folder_in_bucket(folder_prefix, None)
    }

    #[flutter_rust_bridge::frb(ignore)]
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

