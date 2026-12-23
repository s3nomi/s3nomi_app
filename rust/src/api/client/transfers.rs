//! Thin `#[frb]` FFI facade for zero-knowledge object transfers, paginated gateway streaming,
//! datamap polling, and folder operations (`30.12`).

use super::metrics::ObjectMetadata;
use super::session::S3nomiSession;
use crate::api::payload::S3nomiPayload;
use crate::errors::S3nomiError;
use crate::local_profile::ProfilePathMode;
#[cfg(test)]
use crate::transfer_engine::write_downloaded_payload_to_path as engine_write_payload;
use crate::transfer_engine::{
    for_each_gateway_object_page_from_credentials_with_siv, hydrate_prefix_coordinates_for_session,
    session_apply_datamap_updates, session_begin_streaming_download,
    session_begin_streaming_download_mode, session_begin_streaming_upload,
    session_begin_streaming_upload_with_options, session_create_folder, session_delete_folder,
    session_delete_folder_remote, session_delete_objects_batch, session_delete_remote_objects,
    session_download_first_chunk_preview, session_download_object_to_downloads_folder,
    session_download_object_to_downloads_folder_mode, session_download_object_to_path,
    session_download_object_to_path_mode, session_download_object_to_payload,
    session_download_object_to_payload_mode, session_fetch_pending_datamaps,
    session_promote_raw_ciphertext_object_to_standalone, session_remove_local_folder,
    session_remove_local_objects, session_update_pending_datamaps, session_upload_file_from_path,
    session_upload_file_from_path_with_options, session_upload_object,
    session_upload_object_with_options, session_upload_payload,
    session_upload_payload_with_options, session_upload_streaming_chunk, StreamingDownloadCore,
    StreamingUploadCore,
};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use zeroize::Zeroize;

#[cfg(test)]
#[allow(unused_imports)]
pub(crate) use crate::fs_security::validate_windows_normal_component;
#[cfg(all(test, not(target_arch = "wasm32")))]
#[allow(unused_imports)]
pub(crate) use crate::fs_security::verify_path_no_symlinks as verify_no_symlink_components;

/// Shared map capturing mixed-bucket external cleartext wire keys and clearing stale
/// overrides for `(bucket, logical_key)` during paged S3 listings (`33.2.3`).
pub(crate) type WireKeyOverrideMap = Arc<Mutex<HashMap<(String, String), Option<String>>>>;

/// Owned connection details for streaming a bucket listing without borrowing the session.
/// Marked `#[frb(opaque)]` so `secret_key` remains strictly in Rust memory and is never
/// serialized onto the Dart GC heap.
#[flutter_rust_bridge::frb(opaque)]
#[derive(Clone)]
pub struct GatewayListSource {
    pub(crate) endpoint: String,
    pub(crate) access_key: String,
    pub(crate) secret_key: String,
    pub(crate) bucket: String,
    pub(crate) path_mode: ProfilePathMode,
    pub(crate) master_key: Option<[u8; 32]>,
    pub(crate) cleartext_wire_overrides: WireKeyOverrideMap,
    /// `32.14`: set by `stream_gateway_objects` when HTTP pagination halted at
    /// `MAX_ACTIVE_BUCKET_OBJECTS`; shared with every `with_bucket` clone so the
    /// Dart caller can mark the session catalog partial before `finishObjectSync`.
    pub(crate) listing_capped: std::sync::Arc<std::sync::atomic::AtomicBool>,
}

impl zeroize::Zeroize for GatewayListSource {
    fn zeroize(&mut self) {
        self.endpoint.zeroize();
        self.access_key.zeroize();
        self.secret_key.zeroize();
        self.bucket.zeroize();
        if let Some(mk) = self.master_key.as_mut() {
            mk.zeroize();
        }
        self.master_key = None;
        self.path_mode = ProfilePathMode::Cleartext;
    }
}

impl Drop for GatewayListSource {
    fn drop(&mut self) {
        self.zeroize();
    }
}

// Manual `Drop` (to zeroize before the shared `Arc<AtomicBool>` is released) suppresses
// the `ZeroizeOnDrop` derive, so declare the marker explicitly: `drop` zeroizes every
// secret field above.
impl zeroize::ZeroizeOnDrop for GatewayListSource {}

impl GatewayListSource {
    #[flutter_rust_bridge::frb(sync)]
    pub fn new(endpoint: String, access_key: String, secret_key: String, bucket: String) -> Self {
        Self {
            endpoint,
            access_key,
            secret_key,
            bucket,
            path_mode: ProfilePathMode::Cleartext,
            master_key: None,
            cleartext_wire_overrides: Arc::new(Mutex::new(HashMap::new())),
            listing_capped: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
        }
    }

    pub(crate) fn new_with_siv(
        endpoint: String,
        access_key: String,
        secret_key: String,
        bucket: String,
        path_mode: ProfilePathMode,
        master_key: Option<[u8; 32]>,
        cleartext_wire_overrides: WireKeyOverrideMap,
    ) -> Self {
        Self {
            endpoint,
            access_key,
            secret_key,
            bucket,
            path_mode,
            master_key,
            cleartext_wire_overrides,
            listing_capped: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
        }
    }

    /// Clones connection credentials inside Rust memory while targeting `bucket`,
    /// avoiding any round-trip of `secret_key` through Dart. Starts with a fresh
    /// `listing_capped` flag (`32.14`) so a capped listing on another bucket never
    /// bleeds into the derived bucket's source (`Clone` still shares the `Arc` across
    /// FRB worker boundaries for the same stream).
    #[flutter_rust_bridge::frb(sync)]
    pub fn with_bucket(&self, bucket: String) -> Self {
        Self {
            endpoint: self.endpoint.clone(),
            access_key: self.access_key.clone(),
            secret_key: self.secret_key.clone(),
            bucket,
            path_mode: self.path_mode,
            master_key: self.master_key,
            cleartext_wire_overrides: Arc::clone(&self.cleartext_wire_overrides),
            listing_capped: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
        }
    }

    /// `32.14`: `true` once the latest gateway listing stream through this source
    /// halted at `MAX_ACTIVE_BUCKET_OBJECTS`.
    #[flutter_rust_bridge::frb(sync)]
    pub fn is_listing_capped(&self) -> bool {
        self.listing_capped
            .load(std::sync::atomic::Ordering::SeqCst)
    }

    pub(crate) fn set_listing_capped(&self, capped: bool) {
        self.listing_capped
            .store(capped, std::sync::atomic::Ordering::SeqCst);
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
            .field("path_mode", &self.path_mode)
            .field("has_master_key", &self.master_key.is_some())
            .finish()
    }
}

/// Streams the bucket listing to Dart one page at a time instead of buffering the
/// whole catalog in Rust. Errors surface as a stream error so the caller can skip pruning.
#[cfg(feature = "frb-ffi")]
#[flutter_rust_bridge::frb(ignore, name = "_rust_stream_gateway_objects")]
pub fn stream_gateway_objects(
    source: &GatewayListSource,
    sink: crate::frb_generated::StreamSink<Vec<ObjectMetadata>>,
) -> Result<(), S3nomiError> {
    stream_gateway_objects_with_prefix(source, None, sink)
}

/// Streams the bucket listing (optionally filtered by `prefix`) to Dart one page at a time.
/// When HTTP pagination halts at `MAX_ACTIVE_BUCKET_OBJECTS` (`32.14`), the source's
/// `is_listing_capped()` flag is set before the stream closes so the Dart caller can mark
/// the session catalog partial (skip pruning) before `finishObjectSync`.
#[cfg(feature = "frb-ffi")]
#[flutter_rust_bridge::frb(name = "streamGatewayObjects")]
pub fn stream_gateway_objects_with_prefix(
    source: &GatewayListSource,
    prefix: Option<String>,
    sink: crate::frb_generated::StreamSink<Vec<ObjectMetadata>>,
) -> Result<(), S3nomiError> {
    if let Err(e) = for_each_gateway_object_page_with_prefix(source, prefix.as_deref(), |metas| {
        sink.add(metas)
            .map_err(|err| S3nomiError::stream_interrupted(format!("Stream closed: {err}")))
    }) {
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
    source.set_listing_capped(false);
    let target_bucket = source.bucket.trim().to_string();
    let capped = for_each_gateway_object_page_from_credentials_with_siv(
        &source.endpoint,
        &source.access_key,
        &source.secret_key,
        &source.bucket,
        prefix,
        source.path_mode,
        source.master_key.as_ref(),
        |metas, wire_overrides| {
            if !wire_overrides.is_empty() && !target_bucket.is_empty() {
                let mut guard = source
                    .cleartext_wire_overrides
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                for (logical_key, raw_override) in wire_overrides {
                    guard.insert((target_bucket.clone(), logical_key), raw_override);
                }
            }
            on_page(metas)
        },
    )?;
    if capped {
        source.set_listing_capped(true);
    }
    Ok(())
}

/// Opaque handle for chunked streaming AEAD + S3 Multipart uploads (e.g. Web `Blob.slice` uploads).
/// Automatically fires `AbortMultipartUpload` on drop if not finalized.
#[flutter_rust_bridge::frb(opaque)]
pub struct StreamingUploadSession(pub(crate) StreamingUploadCore);

/// Opaque handle for chunked Range (`If-Match`) streaming AEAD downloads with ~8 MiB peak memory.
#[flutter_rust_bridge::frb(opaque)]
pub struct StreamingDownloadSession(pub(crate) StreamingDownloadCore);

impl StreamingDownloadSession {
    #[flutter_rust_bridge::frb(sync)]
    pub fn total_plaintext_bytes(&self) -> u64 {
        self.0.total_plaintext_bytes()
    }

    #[flutter_rust_bridge::frb(sync)]
    pub fn total_chunks(&self) -> u32 {
        self.0.total_chunks()
    }

    #[flutter_rust_bridge::frb(sync)]
    pub fn blake3_hex(&self) -> String {
        self.0.blake3_hex()
    }
}

impl S3nomiSession {
    #[flutter_rust_bridge::frb(ignore, name = "_rust_upload_payload")]
    pub fn upload_payload(
        &self,
        key: String,
        payload: &S3nomiPayload,
    ) -> Result<ObjectMetadata, S3nomiError> {
        self.upload_payload_in_bucket(key, payload, None)
    }

    #[flutter_rust_bridge::frb(name = "upload_payload")]
    pub fn upload_payload_in_bucket(
        &self,
        key: String,
        payload: &S3nomiPayload,
        bucket: Option<String>,
    ) -> Result<ObjectMetadata, S3nomiError> {
        self.upload_payload_mode_in_bucket(key, payload, !self.is_fast_mode(), bucket)
    }

    #[flutter_rust_bridge::frb(ignore, name = "_rust_upload_payload_mode")]
    pub fn upload_payload_mode(
        &self,
        key: String,
        payload: &S3nomiPayload,
        is_sync: bool,
    ) -> Result<ObjectMetadata, S3nomiError> {
        self.upload_payload_mode_in_bucket(key, payload, is_sync, None)
    }

    #[flutter_rust_bridge::frb(name = "upload_payload_mode")]
    pub fn upload_payload_mode_in_bucket(
        &self,
        key: String,
        payload: &S3nomiPayload,
        is_sync: bool,
        bucket: Option<String>,
    ) -> Result<ObjectMetadata, S3nomiError> {
        session_upload_payload(self, &key, payload, is_sync, bucket)
    }

    /// Uploads a payload with explicit `is_sync` and `standalone` (`x-s3nomi-standalone: true` +
    /// `x-s3nomi-sync: true`) opt-in for post-commit share link creation (`35.3`).
    pub fn upload_payload_with_options(
        &self,
        key: String,
        payload: &S3nomiPayload,
        is_sync: bool,
        standalone: bool,
        bucket: Option<String>,
    ) -> Result<ObjectMetadata, S3nomiError> {
        session_upload_payload_with_options(self, &key, payload, is_sync, standalone, bucket)
    }

    /// Re-uploads an existing externally encrypted raw-ciphertext object (`.age`, `.gpg`,
    /// `rclone`) in place as `is_sync: true`, `standalone: true`, preserving original
    /// `Content-Type` and user `x-amz-meta-*` headers without wrapping in `S3N\x03`.
    pub fn promote_raw_ciphertext_object_to_standalone(
        &self,
        key: String,
        bucket: Option<String>,
    ) -> Result<ObjectMetadata, S3nomiError> {
        session_promote_raw_ciphertext_object_to_standalone(self, &key, bucket)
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
        self.upload_file_from_path_mode_in_bucket(key, file_path, !self.is_fast_mode(), bucket)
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
        session_upload_file_from_path(self, &key, &file_path, is_sync, bucket)
    }

    /// Uploads a local file with explicit `is_sync` and `standalone` (`x-s3nomi-standalone: true`
    /// + `x-s3nomi-sync: true`) opt-in for post-commit share link creation (`35.3`).
    pub fn upload_file_from_path_with_options(
        &self,
        key: String,
        file_path: String,
        is_sync: bool,
        standalone: bool,
        bucket: Option<String>,
    ) -> Result<ObjectMetadata, S3nomiError> {
        session_upload_file_from_path_with_options(
            self, &key, &file_path, is_sync, standalone, bucket,
        )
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
        session_begin_streaming_upload(self, &key, total_plaintext_bytes, is_sync, bucket)
            .map(StreamingUploadSession)
    }

    /// Starts a chunked streaming AEAD upload session with explicit `standalone` (`x-s3nomi-standalone: true`
    /// + `x-s3nomi-sync: true`) opt-in (`35.3`).
    pub fn begin_streaming_upload_with_options(
        &self,
        key: String,
        total_plaintext_bytes: u64,
        is_sync: bool,
        standalone: bool,
        bucket: Option<String>,
    ) -> Result<StreamingUploadSession, S3nomiError> {
        session_begin_streaming_upload_with_options(
            self,
            &key,
            total_plaintext_bytes,
            is_sync,
            standalone,
            bucket,
        )
        .map(StreamingUploadSession)
    }

    /// Encrypts and uploads the next `<= 8 MiB` plaintext chunk for `upload`.
    /// Returns `Ok(Some(ObjectMetadata))` when `is_final == true`, or `Ok(None)` for intermediate parts.
    pub fn upload_streaming_chunk(
        &self,
        upload: &StreamingUploadSession,
        plaintext_chunk: Vec<u8>,
        is_final: bool,
    ) -> Result<Option<ObjectMetadata>, S3nomiError> {
        session_upload_streaming_chunk(self, &upload.0, plaintext_chunk, is_final)
    }

    /// Explicitly aborts an in-flight `StreamingUploadSession` and removes gateway `.part` files.
    pub fn abort_streaming_upload(
        &self,
        upload: &StreamingUploadSession,
    ) -> Result<(), S3nomiError> {
        upload.0.abort()
    }

    /// Begins an Out-of-Band-first chunked streaming download, fetching and authenticating Chunk 0
    /// immediately so passphrase, `NonV3BespokeCiphertext`, or corruption errors fail before
    /// opening a local output stream.
    pub fn begin_streaming_download(
        &self,
        key: String,
        bucket: Option<String>,
    ) -> Result<StreamingDownloadSession, S3nomiError> {
        session_begin_streaming_download(self, &key, bucket).map(StreamingDownloadSession)
    }

    /// Mode-aware Out-of-Band-first chunked streaming download (`34.4`): `raw_ciphertext == false`
    /// enforces strict `S3N\x03` AEAD; `raw_ciphertext == true` streams unwrapped S3 ciphertext
    /// bytes verbatim and verifies single-part 64-hex BLAKE3 `ETag` when available.
    pub fn begin_streaming_download_mode(
        &self,
        key: String,
        bucket: Option<String>,
        raw_ciphertext: bool,
    ) -> Result<StreamingDownloadSession, S3nomiError> {
        session_begin_streaming_download_mode(self, &key, bucket, raw_ciphertext)
            .map(StreamingDownloadSession)
    }

    /// Reads, authenticates, and decrypts the next chunk (`<= 8 MiB`) from an active
    /// `StreamingDownloadSession`, returning `Ok(None)` after the final authenticated frame.
    pub fn read_next_streaming_download_chunk(
        &self,
        download: &StreamingDownloadSession,
    ) -> Result<Option<Vec<u8>>, S3nomiError> {
        download.0.read_next_chunk()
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
        self.upload_object_mode_in_bucket(key, raw_bytes, !self.is_fast_mode(), bucket)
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
        session_upload_object(self, &key, raw_bytes, is_sync, bucket)
    }

    /// Uploads raw bytes with explicit `is_sync` and `standalone` (`x-s3nomi-standalone: true` +
    /// `x-s3nomi-sync: true`) opt-in for post-commit share link creation (`35.3`).
    pub fn upload_object_with_options(
        &self,
        key: String,
        raw_bytes: Vec<u8>,
        is_sync: bool,
        standalone: bool,
        bucket: Option<String>,
    ) -> Result<ObjectMetadata, S3nomiError> {
        session_upload_object_with_options(self, &key, raw_bytes, is_sync, standalone, bucket)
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

    #[flutter_rust_bridge::frb(ignore)]
    pub fn update_pending_datamaps(&self) -> Result<usize, S3nomiError> {
        self.update_pending_datamaps_in_bucket(None)
    }

    #[flutter_rust_bridge::frb(ignore)]
    pub fn update_pending_datamaps_in_bucket(
        &self,
        bucket: Option<String>,
    ) -> Result<usize, S3nomiError> {
        session_update_pending_datamaps(self, bucket)
    }

    /// Network phase: HEADs every object lacking a real datamap. Takes `&self` so
    /// flutter_rust_bridge only holds a shared read lock during the HTTP calls.
    #[flutter_rust_bridge::frb(ignore, name = "_rust_fetch_pending_datamaps")]
    pub fn fetch_pending_datamaps(&self) -> Result<Vec<ObjectMetadata>, S3nomiError> {
        self.fetch_pending_datamaps_in_bucket(None)
    }

    #[flutter_rust_bridge::frb(name = "fetch_pending_datamaps")]
    pub fn fetch_pending_datamaps_in_bucket(
        &self,
        bucket: Option<String>,
    ) -> Result<Vec<ObjectMetadata>, S3nomiError> {
        session_fetch_pending_datamaps(self, bucket)
    }

    #[cfg(test)]
    #[flutter_rust_bridge::frb(ignore)]
    pub(super) fn is_committed_datamap(data_map: &str) -> bool {
        crate::s3_utils::is_committed_datamap(data_map)
    }

    #[cfg(test)]
    #[flutter_rust_bridge::frb(ignore)]
    pub(super) fn normalize_manifest_datamap(raw: &str) -> String {
        crate::s3_utils::normalize_manifest_datamap(raw)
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
        session_apply_datamap_updates(self, updates, bucket)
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

    #[flutter_rust_bridge::frb(name = "download_object_to_path")]
    pub fn download_object_to_path_in_bucket(
        &self,
        key: String,
        target_path: String,
        overwrite: bool,
        bucket: Option<String>,
    ) -> Result<String, S3nomiError> {
        session_download_object_to_path(self, &key, &target_path, overwrite, bucket)
    }

    /// Mode-aware Out-of-Band-first file download (`34.4`): `raw_ciphertext == false` enforces
    /// strict `S3N\x03` AEAD; `raw_ciphertext == true` writes unwrapped Autonomi S3 object bytes
    /// verbatim (verifying single-part 64-hex BLAKE3 `ETag` prior to `AtomicPartFile` commit).
    pub fn download_object_to_path_mode(
        &self,
        key: String,
        target_path: String,
        overwrite: bool,
        bucket: Option<String>,
        raw_ciphertext: bool,
    ) -> Result<String, S3nomiError> {
        session_download_object_to_path_mode(
            self,
            &key,
            &target_path,
            overwrite,
            bucket,
            raw_ciphertext,
        )
    }

    #[cfg(test)]
    #[flutter_rust_bridge::frb(ignore)]
    pub(super) fn write_downloaded_payload_to_path(
        payload_bytes: &[u8],
        trimmed_target: &str,
        overwrite: bool,
    ) -> Result<String, S3nomiError> {
        engine_write_payload(payload_bytes, trimmed_target, overwrite)
    }

    #[flutter_rust_bridge::frb(ignore, name = "_rust_download_object_to_payload")]
    pub fn download_object_to_payload(&self, key: String) -> Result<S3nomiPayload, S3nomiError> {
        self.download_object_to_payload_in_bucket(key, None)
    }

    #[flutter_rust_bridge::frb(name = "download_object_to_payload")]
    pub fn download_object_to_payload_in_bucket(
        &self,
        key: String,
        bucket: Option<String>,
    ) -> Result<S3nomiPayload, S3nomiError> {
        session_download_object_to_payload(self, &key, bucket)
    }

    pub fn download_object_to_payload_mode(
        &self,
        key: String,
        bucket: Option<String>,
        raw_ciphertext: bool,
    ) -> Result<S3nomiPayload, S3nomiError> {
        session_download_object_to_payload_mode(self, &key, bucket, raw_ciphertext)
    }

    /// Fetches and decrypts only Chunk 0 (`<= 8 MiB`) of a large remote S3 object via HTTP `Range`
    /// without whole-file buffering.
    #[flutter_rust_bridge::frb(ignore)]
    pub fn download_object_first_chunk_preview_in_bucket(
        &self,
        key: String,
        bucket: Option<String>,
    ) -> Result<S3nomiPayload, S3nomiError> {
        session_download_first_chunk_preview(self, &key, bucket)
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
        session_download_object_to_downloads_folder(self, &key, bucket)
    }

    pub fn download_object_to_downloads_folder_mode(
        &self,
        key: String,
        bucket: Option<String>,
        raw_ciphertext: bool,
    ) -> Result<String, S3nomiError> {
        session_download_object_to_downloads_folder_mode(self, &key, bucket, raw_ciphertext)
    }

    /// Upfront `?prefix=` manifest coordinate hydration for multi-worker folder downloads (`34.4`).
    pub fn hydrate_prefix_coordinates(
        &self,
        prefix: String,
        bucket: Option<String>,
    ) -> Result<usize, S3nomiError> {
        hydrate_prefix_coordinates_for_session(self, &prefix, bucket)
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
        session_create_folder(self, &folder_path, bucket)
    }

    #[flutter_rust_bridge::frb(ignore)]
    pub fn delete_objects_batch(&self, keys: Vec<String>) -> Result<usize, S3nomiError> {
        session_delete_objects_batch(self, keys)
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
        session_delete_remote_objects(self, &keys, bucket)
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
        session_remove_local_objects(self, keys, bucket)
    }

    #[cfg(test)]
    #[flutter_rust_bridge::frb(ignore)]
    pub(super) fn normalize_folder_prefix(folder_prefix: &str) -> Option<String> {
        crate::s3_utils::normalize_folder_prefix(folder_prefix)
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
        session_delete_folder(self, &folder_prefix, bucket)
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
        session_delete_folder_remote(self, &folder_prefix, bucket)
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
        session_remove_local_folder(self, &folder_prefix, bucket)
    }
}
