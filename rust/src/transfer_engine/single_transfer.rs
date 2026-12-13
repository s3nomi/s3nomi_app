use super::context::{
    commit_uploaded_object_metadata, diagnose_object_decryption_error,
    ensure_session_bucket_vault_verified_for_write, prepare_upload_target,
    validate_download_target_path_syntax, validate_single_file_download_key, MultipartAbortGuard,
    PreparedDownloadTarget, PreparedUploadTarget,
};
use super::oob_router::{
    download_raw_gateway_object_to_payload, resolve_read_route_for_session, ObjectReadRoutePlan,
};
#[cfg(not(target_arch = "wasm32"))]
use super::oob_router::{stream_raw_gateway_to_downloads_dir, stream_raw_gateway_to_resolved_path};
use crate::api::client::metrics::ObjectMetadata;
use crate::api::client::session::S3nomiSession;
use crate::api::payload::{S3nomiPayload, MAX_PAYLOAD_BUFFER_BYTES};
use crate::crypto_v3::{
    seal_single_chunk_v3_in_place, seal_v3_in_place, EnvelopeHeaderV3, V3WireLayout,
    ENVELOPE_HEADER_LEN, ENVELOPE_MAGIC_V3, ENVELOPE_TAG_LEN, STREAM_CHUNK_PLAIN_LEN,
    STREAM_FRAME_WIRE_LEN,
};
use crate::errors::S3nomiError;
#[cfg(not(target_arch = "wasm32"))]
use crate::errors::S3nomiErrorCode;
use crate::oob_read::ensure_leading_v3_magic;
use crate::s3_client::{PutObjectResult, S3HttpClient};
use crate::s3_utils::{is_vault_canary_key, normalize_object_key, sanitize_download_filename};
use zeroize::{Zeroize, Zeroizing};

/// Seals an owned plaintext buffer into a v3 envelope (`<= 8 MiB` in-place single-chunk or
/// multi-chunk stream) while zeroizing both `raw_bytes` and `derived_key` (`30.12`).
pub fn seal_raw_object_bytes(
    mut raw: Zeroizing<Vec<u8>>,
    mut derived_key: [u8; 32],
) -> Result<bytes::Bytes, S3nomiError> {
    let key_guard = Zeroizing::new(derived_key);
    derived_key.zeroize();

    if raw.len() <= STREAM_CHUNK_PLAIN_LEN {
        seal_single_chunk_v3_in_place(&mut raw, *key_guard)?;
        Ok(bytes::Bytes::from(std::mem::take(&mut *raw)))
    } else {
        // In-place multi-chunk seal (`32.1`): `seal_v3_slice(&raw)` would allocate a second
        // full-size wire buffer (>2x simultaneous heap peak) on the shared 256 MiB `wasm32`
        // heap while `raw` is still live.
        seal_v3_in_place(&mut raw, *key_guard)?;
        Ok(bytes::Bytes::from(std::mem::take(&mut *raw)))
    }
}

/// Uploads an already-sealed v3 envelope (or 0-byte folder marker), using S3 Multipart Upload
/// with RAII abort cleanup when `encrypted_bytes` spans multiple 8 MiB frames (`30.12`).
pub fn upload_encrypted_envelope(
    http_client: &S3HttpClient,
    target_bucket: &str,
    clean_key: &str,
    encrypted_bytes: bytes::Bytes,
    is_sync: bool,
) -> Result<(u64, PutObjectResult), S3nomiError> {
    upload_encrypted_envelope_with_options(
        http_client,
        target_bucket,
        clean_key,
        encrypted_bytes,
        is_sync,
        false,
    )
}

/// Uploads an already-sealed v3 envelope (or 0-byte folder marker) with explicit `standalone`
/// commit opt-in (`x-s3nomi-standalone: true` + `x-s3nomi-sync: true`) (`35.1`).
pub fn upload_encrypted_envelope_with_options(
    http_client: &S3HttpClient,
    target_bucket: &str,
    clean_key: &str,
    encrypted_bytes: bytes::Bytes,
    is_sync: bool,
    standalone: bool,
) -> Result<(u64, PutObjectResult), S3nomiError> {
    let payload_len = encrypted_bytes.len() as u64;
    let effective_standalone = standalone && !clean_key.ends_with('/');
    let effective_sync = is_sync || effective_standalone;
    let res = if !clean_key.ends_with('/')
        && encrypted_bytes.len() > ENVELOPE_HEADER_LEN + STREAM_FRAME_WIRE_LEN
    {
        let header = EnvelopeHeaderV3::decode(&encrypted_bytes[..ENVELOPE_HEADER_LEN])?;
        let layout = V3WireLayout::compute(header, payload_len)?;
        let upload_id = http_client.create_multipart_upload_with_options(
            target_bucket,
            clean_key,
            effective_standalone,
        )?;
        let mut abort_guard =
            MultipartAbortGuard::new(http_client, target_bucket, clean_key, &upload_id);
        let mut parts = Vec::with_capacity(layout.total_chunks as usize);
        for chunk_idx in 0..layout.total_chunks {
            if http_client.is_cancelled() {
                return Err(S3nomiError::cancelled());
            }
            let (start, end) = layout.chunk_wire_range(chunk_idx)?;
            let part_number = (chunk_idx as i32) + 1;
            let part_slice = encrypted_bytes.slice(start as usize..end as usize);
            let etag = http_client.upload_part(
                target_bucket,
                clean_key,
                &upload_id,
                part_number,
                part_slice,
            )?;
            parts.push((part_number, etag));
        }
        let complete = http_client.complete_multipart_upload_with_options(
            target_bucket,
            clean_key,
            &upload_id,
            &parts,
            effective_sync,
            effective_standalone,
            payload_len,
        );
        if let Err(err) = complete.as_ref() {
            // `32.3`: an INDETERMINATE `502`/`504`/post-dispatch timeout must NOT trigger the
            // RAII `AbortMultipartUpload` on drop — the gateway may already have committed.
            if crate::s3_client::S3HttpClient::is_indeterminate_commit_error(err) {
                abort_guard.suppress_abort_on_drop();
            }
        }
        let complete = complete?;
        abort_guard.defuse();
        drop(abort_guard);
        complete
    } else {
        http_client.put_object_with_options(
            target_bucket,
            clean_key,
            encrypted_bytes,
            effective_sync,
            effective_standalone,
        )?
    };
    Ok((payload_len, res))
}

fn finish_prepared_upload(
    session: &S3nomiSession,
    target: PreparedUploadTarget,
    encrypted_bytes: bytes::Bytes,
    is_sync: bool,
    standalone: bool,
) -> Result<ObjectMetadata, S3nomiError> {
    if !target.clean_key.ends_with('/') && !is_vault_canary_key(&target.clean_key) {
        ensure_session_bucket_vault_verified_for_write(session, &target.target_bucket)?;
    }
    let (payload_len, res) = upload_encrypted_envelope_with_options(
        &target.http_client,
        &target.target_bucket,
        &target.clean_key,
        encrypted_bytes,
        is_sync,
        standalone,
    )?;
    Ok(commit_uploaded_object_metadata(
        session,
        &target.target_bucket,
        target.clean_key,
        payload_len,
        res,
    ))
}

pub fn session_upload_payload(
    session: &S3nomiSession,
    key: &str,
    payload: &S3nomiPayload,
    is_sync: bool,
    bucket: Option<String>,
) -> Result<ObjectMetadata, S3nomiError> {
    session_upload_payload_with_options(session, key, payload, is_sync, false, bucket)
}

pub fn session_upload_payload_with_options(
    session: &S3nomiSession,
    key: &str,
    payload: &S3nomiPayload,
    is_sync: bool,
    standalone: bool,
    bucket: Option<String>,
) -> Result<ObjectMetadata, S3nomiError> {
    let target = {
        let inner = session.read_inner();
        inner.oob_state.ensure_not_recovery_only("Object upload")?;
        prepare_upload_target(
            &inner.vault_auth,
            &inner.catalog,
            key,
            bucket,
            !payload.is_envelope_encrypted(),
            false,
        )?
    };
    let encrypted = if target.clean_key.ends_with('/') {
        bytes::Bytes::new()
    } else if payload.is_envelope_encrypted() {
        // Fallible copy (`32.1`): `Bytes::copy_from_slice` performs an infallible allocation of
        // up to `MAX_PAYLOAD_BUFFER_BYTES` (64 MiB); on the shared `wasm32` heap that OOM is a
        // `panic = "abort"` trap. Reserve exactly first and surface `ObjectTooLargeForBuffer`.
        let src = payload.get_data();
        let mut dst: Vec<u8> = Vec::new();
        if !src.is_empty() && dst.try_reserve_exact(src.len()).is_err() {
            return Err(S3nomiError::object_too_large_for_buffer(format!(
                "Unable to reserve {} bytes for envelope upload of '{}'",
                src.len(),
                target.clean_key
            )));
        }
        dst.extend_from_slice(src);
        bytes::Bytes::from(dst)
    } else {
        let derived_key = Zeroizing::new(session.derive_vault_key()?);
        payload.to_envelope_bytes_with_key(*derived_key)?
    };
    finish_prepared_upload(session, target, encrypted, is_sync, standalone)
}

pub fn session_upload_object(
    session: &S3nomiSession,
    key: &str,
    raw_bytes: Vec<u8>,
    is_sync: bool,
    bucket: Option<String>,
) -> Result<ObjectMetadata, S3nomiError> {
    session_upload_object_with_options(session, key, raw_bytes, is_sync, false, bucket)
}

pub fn session_upload_object_with_options(
    session: &S3nomiSession,
    key: &str,
    raw_bytes: Vec<u8>,
    is_sync: bool,
    standalone: bool,
    bucket: Option<String>,
) -> Result<ObjectMetadata, S3nomiError> {
    let (target, encrypted) = {
        let raw = Zeroizing::new(raw_bytes);
        let target = {
            let inner = session.read_inner();
            inner.oob_state.ensure_not_recovery_only("Object upload")?;
            prepare_upload_target(&inner.vault_auth, &inner.catalog, key, bucket, true, false)?
        };
        let encrypted = if target.clean_key.ends_with('/') {
            // Explicitly zeroize caller plaintext buffer before issuing any network I/O (`30.9`).
            drop(raw);
            bytes::Bytes::new()
        } else {
            let derived_key = Zeroizing::new(session.derive_vault_key()?);
            seal_raw_object_bytes(raw, *derived_key)?
        };
        (target, encrypted)
    };
    finish_prepared_upload(session, target, encrypted, is_sync, standalone)
}

pub fn session_upload_file_from_path(
    session: &S3nomiSession,
    key: &str,
    file_path: &str,
    is_sync: bool,
    bucket: Option<String>,
) -> Result<ObjectMetadata, S3nomiError> {
    session_upload_file_from_path_with_options(session, key, file_path, is_sync, false, bucket)
}

pub fn session_upload_file_from_path_with_options(
    session: &S3nomiSession,
    key: &str,
    file_path: &str,
    is_sync: bool,
    standalone: bool,
    bucket: Option<String>,
) -> Result<ObjectMetadata, S3nomiError> {
    let target = {
        let inner = session.read_inner();
        inner.oob_state.ensure_not_recovery_only("File upload")?;
        prepare_upload_target(&inner.vault_auth, &inner.catalog, key, bucket, true, false)?
    };
    if target.clean_key.ends_with('/') {
        let _ = S3nomiPayload::from_file(file_path)?;
        return finish_prepared_upload(session, target, bytes::Bytes::new(), is_sync, false);
    }

    #[cfg(target_arch = "wasm32")]
    {
        let payload = S3nomiPayload::from_file(file_path)?;
        let derived_key = Zeroizing::new(session.derive_vault_key()?);
        let encrypted_bytes = payload.into_envelope_bytes_with_key(*derived_key)?;
        return finish_prepared_upload(session, target, encrypted_bytes, is_sync, standalone);
    }

    #[cfg(not(target_arch = "wasm32"))]
    {
        use crate::crypto_v3::MAX_STREAM_UPLOAD_BYTES;

        let (mut file, file_len) = crate::fs_security::open_verified_regular_file_read(
            file_path,
            MAX_STREAM_UPLOAD_BYTES,
        )?;
        let derived_key = Zeroizing::new(session.derive_vault_key()?);
        if let Some(encrypted_bytes) =
            try_seal_small_file_single_chunk(&mut file, file_path, file_len, *derived_key)?
        {
            return finish_prepared_upload(session, target, encrypted_bytes, is_sync, standalone);
        }

        ensure_session_bucket_vault_verified_for_write(session, &target.target_bucket)?;
        let (total_wire, res) = stream_file_multipart_upload_with_options(
            &mut file,
            file_path,
            &target.http_client,
            &target.target_bucket,
            &target.clean_key,
            *derived_key,
            is_sync,
            standalone,
        )?;
        Ok(commit_uploaded_object_metadata(
            session,
            &target.target_bucket,
            target.clean_key,
            total_wire,
            res,
        ))
    }
}

/// Attempts to read and seal a local file `<= 8 MiB` into a single-chunk v3 envelope.
/// If the file grew past `8 MiB` concurrently during the read, rewinds `file` to byte `0`
/// and returns `Ok(None)` so the caller can stream via Multipart Upload.
#[cfg(not(target_arch = "wasm32"))]
pub fn try_seal_small_file_single_chunk(
    file: &mut std::fs::File,
    file_path: &str,
    file_len: u64,
    mut derived_key: [u8; 32],
) -> Result<Option<bytes::Bytes>, S3nomiError> {
    use crate::crypto_v3::ENVELOPE_OVERHEAD_LEN;
    use std::io::{Read, Seek, SeekFrom};

    let key_guard = Zeroizing::new(derived_key);
    derived_key.zeroize();

    if file_len > STREAM_CHUNK_PLAIN_LEN as u64 {
        return Ok(None);
    }

    let cap = (file_len as usize).saturating_add(ENVELOPE_OVERHEAD_LEN);
    let mut raw: Zeroizing<Vec<u8>> = Zeroizing::new(Vec::new());
    if cap > 0 && raw.try_reserve_exact(cap).is_err() {
        return Err(S3nomiError::object_too_large_for_buffer(format!(
            "Unable to reserve {cap} bytes to seal file {file_path}"
        )));
    }
    // Bounded, fallible growth loop (`32.1`): `Read::read_to_end` grows the `Vec` infallibly
    // (doubling strategy); read through a fixed 64 KiB window and `try_reserve` before every
    // extend so allocator pressure becomes a clean error instead of an abort. The read window
    // itself is reserved fallibly too — an infallible `vec![0u8; 64 KiB]` OOM would be a
    // `panic = "abort"` `unreachable` trap on the shared `wasm32` heap.
    const SINGLE_CHUNK_READ_WINDOW_BYTES: usize = 64 * 1024;
    let mut window: Vec<u8> = Vec::new();
    if window
        .try_reserve_exact(SINGLE_CHUNK_READ_WINDOW_BYTES)
        .is_err()
    {
        return Err(S3nomiError::object_too_large_for_buffer(format!(
            "Unable to reserve {SINGLE_CHUNK_READ_WINDOW_BYTES} bytes to seal file {file_path}"
        )));
    }
    window.resize(SINGLE_CHUNK_READ_WINDOW_BYTES, 0);
    let mut reader = file.take((STREAM_CHUNK_PLAIN_LEN as u64) + 1);
    loop {
        match reader.read(&mut window) {
            Ok(0) => break,
            Ok(n) => {
                // Zeroizing relocation growth (`32.13`): `raw` is a live plaintext
                // `Zeroizing<Vec<u8>>` — a direct `try_reserve` that MOVES the block frees the
                // old plaintext buffer unzeroized. Relocate into a fresh exact-capacity vector
                // and zeroize the old allocation instead. Amortize by doubling the current
                // length (bounded by the `8 MiB + 1` sentinel window) so a file that raced past
                // its `file_len` reservation doesn't relocate every 64 KiB window — but ONLY
                // when the existing capacity is insufficient.
                let needed = raw.len() + n;
                if raw.capacity() < needed {
                    let new_cap = needed.max((raw.len() * 2).min(STREAM_CHUNK_PLAIN_LEN + 1));
                    if crate::crypto_v3::try_grow_zeroizing_exact(
                        &mut raw,
                        new_cap,
                        "single-chunk seal read buffer",
                    )
                    .is_err()
                    {
                        return Err(S3nomiError::object_too_large_for_buffer(format!(
                            "Unable to reserve memory while reading file {file_path}"
                        )));
                    }
                }
                raw.extend_from_slice(&window[..n]);
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => {
                return Err(S3nomiError::internal(format!(
                    "Failed to read file {file_path}: {e}"
                )))
            }
        }
    }
    if raw.len() <= STREAM_CHUNK_PLAIN_LEN {
        seal_single_chunk_v3_in_place(&mut raw, *key_guard)?;
        return Ok(Some(bytes::Bytes::from(std::mem::take(&mut *raw))));
    }

    file.seek(SeekFrom::Start(0))
        .map_err(|e| S3nomiError::internal(format!("Failed to seek {file_path}: {e}")))?;
    Ok(None)
}

/// Streams a local file in `8 MiB` v3 AEAD frames via S3 Multipart Upload with 1-byte EOF
/// lookahead and RAII `AbortMultipartUpload` cleanup on error or cancellation (`30.12`).
#[cfg(not(target_arch = "wasm32"))]
pub fn stream_file_multipart_upload(
    file: &mut std::fs::File,
    file_path: &str,
    http_client: &S3HttpClient,
    target_bucket: &str,
    clean_key: &str,
    derived_key: [u8; 32],
    is_sync: bool,
) -> Result<(u64, PutObjectResult), S3nomiError> {
    stream_file_multipart_upload_with_options(
        file,
        file_path,
        http_client,
        target_bucket,
        clean_key,
        derived_key,
        is_sync,
        false,
    )
}

#[cfg(not(target_arch = "wasm32"))]
#[allow(clippy::too_many_arguments)]
pub fn stream_file_multipart_upload_with_options(
    file: &mut std::fs::File,
    file_path: &str,
    http_client: &S3HttpClient,
    target_bucket: &str,
    clean_key: &str,
    mut derived_key: [u8; 32],
    is_sync: bool,
    standalone: bool,
) -> Result<(u64, PutObjectResult), S3nomiError> {
    use crate::crypto_v3::{StreamEncryptorV3, DEFAULT_STREAM_CHUNK_SHIFT, MAX_STREAM_PARTS};
    use std::io::Read;

    let key_guard = Zeroizing::new(derived_key);
    derived_key.zeroize();

    let effective_standalone = standalone && !clean_key.ends_with('/');
    let effective_sync = is_sync || effective_standalone;
    let upload_id = http_client.create_multipart_upload_with_options(
        target_bucket,
        clean_key,
        effective_standalone,
    )?;
    let mut abort_guard =
        MultipartAbortGuard::new(http_client, target_bucket, clean_key, &upload_id);
    let mut encryptor = StreamEncryptorV3::new(*key_guard, DEFAULT_STREAM_CHUNK_SHIFT)?;
    let mut plain_buf: Zeroizing<Vec<u8>> = Zeroizing::new(Vec::new());
    // Fallible preallocation (`32.1`): infallible `vec![0u8; 8 MiB]` OOM would abort.
    plain_buf
        .try_reserve_exact(STREAM_CHUNK_PLAIN_LEN)
        .map_err(|_| {
            S3nomiError::object_too_large_for_buffer(format!(
                "Unable to reserve {STREAM_CHUNK_PLAIN_LEN} bytes for multipart upload of '{clean_key}'"
            ))
        })?;
    plain_buf.resize(STREAM_CHUNK_PLAIN_LEN, 0);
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
        if part_number > MAX_STREAM_PARTS as i32 {
            return Err(S3nomiError::object_too_large_for_buffer(format!(
                "File exceeds maximum S3 Multipart Upload limit of {MAX_STREAM_PARTS} parts"
            )));
        }

        let enc_frame = encryptor.encrypt_chunk(&plain_buf, is_final)?;
        plain_buf.zeroize();
        total_wire_bytes = total_wire_bytes.saturating_add(enc_frame.len() as u64);
        let etag = http_client.upload_part(
            target_bucket,
            clean_key,
            &upload_id,
            part_number,
            bytes::Bytes::from(enc_frame),
        )?;
        parts.push((part_number, etag));

        if is_final {
            break;
        }
    }

    let res = http_client.complete_multipart_upload_with_options(
        target_bucket,
        clean_key,
        &upload_id,
        &parts,
        effective_sync,
        effective_standalone,
        total_wire_bytes,
    );
    if let Err(err) = res.as_ref() {
        // `32.3`: an INDETERMINATE `502`/`504`/post-dispatch timeout must NOT trigger the
        // RAII `AbortMultipartUpload` on drop — the gateway may already have committed.
        if crate::s3_client::S3HttpClient::is_indeterminate_commit_error(err) {
            abort_guard.suppress_abort_on_drop();
        }
    }
    let res = res?;
    abort_guard.defuse();
    drop(abort_guard);
    Ok((total_wire_bytes, res))
}

/// Writes decrypted payload bytes atomically to `trimmed_target` via a sibling `.part` file
/// (`O_NOFOLLOW`, `0600`, `sync_all()`) on native targets, or triggers a browser download on `wasm32`.
pub fn write_downloaded_payload_to_path(
    payload_bytes: &[u8],
    trimmed_target: &str,
    overwrite: bool,
) -> Result<String, S3nomiError> {
    #[cfg(target_arch = "wasm32")]
    {
        let _ = overwrite;
        super::wasm_dom_download::trigger_wasm_browser_download(payload_bytes, trimmed_target)?;
        Ok(trimmed_target.to_string())
    }

    #[cfg(not(target_arch = "wasm32"))]
    {
        use std::io::Write;
        let file_path = std::path::Path::new(trimmed_target);
        let resolved_target =
            crate::fs_security::validate_and_prepare_download_target(trimmed_target, overwrite)?;
        let parent_dir = resolved_target
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| std::path::Path::new("."));
        let mut part_file =
            crate::fs_security::AtomicPartFile::create_sibling(parent_dir, file_path)?;

        part_file
            .file_mut()?
            .write_all(payload_bytes)
            .map_err(|e| {
                S3nomiError::internal(format!("Failed to write to {}: {e}", file_path.display()))
            })?;
        part_file.sync_and_close()?;
        part_file.commit_to_target(&resolved_target, file_path, overwrite)?;
        Ok(resolved_target.to_string_lossy().to_string())
    }
}

/// Executes `download_object_to_path` across both Native (`.part` streaming) and `wasm32` (DOM `Blob`).
/// Validates and prepares the local destination path **before** running `derive_key` so existing-file
/// or symlink rejections never trigger a redundant 64 MiB Argon2id derivation (`HEAD` parity).
pub fn execute_download_to_path<K>(
    target: &PreparedDownloadTarget,
    effective_tenant: &str,
    trimmed_target: &str,
    overwrite: bool,
    derive_key: K,
) -> Result<String, S3nomiError>
where
    K: FnOnce() -> Result<[u8; 32], S3nomiError>,
{
    #[cfg(target_arch = "wasm32")]
    {
        ensure_download_fits_in_memory(target.expected_size)?;
        let derived_key = Zeroizing::new(derive_key()?);
        let payload = download_object_to_memory_payload(target, effective_tenant, *derived_key)?;
        return write_downloaded_payload_to_path(payload.get_data(), trimmed_target, overwrite);
    }

    #[cfg(not(target_arch = "wasm32"))]
    {
        let resolved_target =
            crate::fs_security::validate_and_prepare_download_target(trimmed_target, overwrite)?;
        let derived_key = Zeroizing::new(derive_key()?);
        stream_download_to_resolved_path(
            target,
            effective_tenant,
            *derived_key,
            std::path::Path::new(trimmed_target),
            &resolved_target,
            overwrite,
        )
    }
}

pub fn session_download_object_to_path(
    session: &S3nomiSession,
    key: &str,
    target_path: &str,
    overwrite: bool,
    bucket: Option<String>,
) -> Result<String, S3nomiError> {
    session_download_object_to_path_mode(session, key, target_path, overwrite, bucket, false)
}

pub fn session_download_object_to_path_mode(
    session: &S3nomiSession,
    key: &str,
    target_path: &str,
    overwrite: bool,
    bucket: Option<String>,
    raw_ciphertext: bool,
) -> Result<String, S3nomiError> {
    let _ = validate_single_file_download_key(key)?;
    let trimmed_target = validate_download_target_path_syntax(target_path)?;

    // Pre-validate local destination path BEFORE Argon2id or network/OOB calls so `!overwrite`
    // existing-file or symlink rejections fail immediately without unnecessary key derivation.
    #[cfg(not(target_arch = "wasm32"))]
    let prevalidated_target = {
        // First verify session auth / recovery pre-flight quickly under a read lock when
        // disconnected so unauthenticated calls keep returning auth/not-found before touching FS.
        let inner = session.read_inner();
        if !inner.oob_state.is_recovery_only() {
            let _ = super::context::prepare_download_target_for_mode(
                &inner.vault_auth,
                &inner.catalog,
                key,
                bucket.clone(),
                raw_ciphertext,
                true,
            )?;
        }
        drop(inner);
        crate::fs_security::validate_and_prepare_download_target(trimmed_target, overwrite)?
    };

    let route = resolve_read_route_for_session(session, key, bucket, raw_ciphertext, true)?;

    match route {
        ObjectReadRoutePlan::HttpGatewayFallback {
            target,
            effective_tenant,
            expected_etag,
        } => {
            if raw_ciphertext {
                #[cfg(target_arch = "wasm32")]
                {
                    ensure_download_fits_in_memory(target.expected_size)?;
                    let payload =
                        download_raw_gateway_object_to_payload(&target, expected_etag.as_deref())?;
                    return write_downloaded_payload_to_path(
                        payload.get_data(),
                        trimmed_target,
                        overwrite,
                    );
                }
                #[cfg(not(target_arch = "wasm32"))]
                {
                    return stream_raw_gateway_to_resolved_path(
                        &target,
                        expected_etag.as_deref(),
                        std::path::Path::new(trimmed_target),
                        &prevalidated_target,
                        overwrite,
                    );
                }
            }

            #[cfg(target_arch = "wasm32")]
            {
                return execute_download_to_path(
                    &target,
                    &effective_tenant,
                    trimmed_target,
                    overwrite,
                    || session.derive_vault_key(),
                );
            }
            #[cfg(not(target_arch = "wasm32"))]
            {
                let derived_key = Zeroizing::new(session.derive_vault_key()?);
                stream_download_to_resolved_path(
                    &target,
                    &effective_tenant,
                    *derived_key,
                    std::path::Path::new(trimmed_target),
                    &prevalidated_target,
                    overwrite,
                )
            }
        }
        ObjectReadRoutePlan::CommittedOob {
            target_bucket,
            clean_key,
            effective_tenant,
            coords,
            custom_seeds,
            fallback_target,
            cancel_flag,
            telemetry,
        } => {
            #[cfg(not(target_arch = "wasm32"))]
            {
                let derived_key = if raw_ciphertext {
                    None
                } else {
                    Some(Zeroizing::new(session.derive_vault_key()?))
                };
                let oob_mode = match &derived_key {
                    Some(k) => crate::oob_read::OobReadMode::strict_v3_from_key_ref(k),
                    None => crate::oob_read::OobReadMode::raw_ciphertext(coords.etag.clone()),
                };
                let endpoint_hint = fallback_target
                    .as_ref()
                    .map(|t| t.http_client.endpoint.as_str());
                let oob_coords = crate::oob_read::OobObjectCoordinates::from(&coords);
                let policy = crate::oob_read::OobRangeRetryPolicy::default();

                let oob_res =
                    super::oob_router::connect_native_oob_fetcher(endpoint_hint, &custom_seeds)
                        .and_then(|fetcher| {
                            crate::oob_read::stream_oob_object_to_atomic_path(
                                &oob_coords,
                                oob_mode,
                                fetcher.as_ref(),
                                &policy,
                                Some(cancel_flag.as_ref()),
                                std::path::Path::new(trimmed_target),
                                overwrite,
                            )
                        });

                match oob_res {
                    Ok(outcome) => {
                        telemetry.record_oob_read_completed();
                        Ok(outcome
                            .committed_path
                            .unwrap_or_else(|| prevalidated_target.to_string_lossy().to_string()))
                    }
                    Err(e) if e.code == S3nomiErrorCode::OutOfBandUdpBlocked => {
                        if let Some(target) = fallback_target {
                            telemetry.record_gateway_udp_blocked_fallback();
                            if raw_ciphertext {
                                stream_raw_gateway_to_resolved_path(
                                    &target,
                                    coords.etag.as_deref(),
                                    std::path::Path::new(trimmed_target),
                                    &prevalidated_target,
                                    overwrite,
                                )
                            } else {
                                let key_guard = derived_key.ok_or_else(|| {
                                    S3nomiError::missing_vault_key(
                                        "Vault passphrase is required for zero-knowledge encryption/decryption",
                                    )
                                })?;
                                stream_download_to_resolved_path(
                                    &target,
                                    &effective_tenant,
                                    *key_guard,
                                    std::path::Path::new(trimmed_target),
                                    &prevalidated_target,
                                    overwrite,
                                )
                            }
                        } else {
                            Err(e)
                        }
                    }
                    Err(e) => {
                        if !raw_ciphertext
                            && matches!(
                                e.code,
                                S3nomiErrorCode::AeadDecryptionFailed
                                    | S3nomiErrorCode::NonV3BespokeCiphertext
                            )
                        {
                            if let (Some(ref target), Some(ref key_guard)) =
                                (&fallback_target, &derived_key)
                            {
                                return Err(diagnose_object_decryption_error(
                                    &target.http_client,
                                    &target_bucket,
                                    &clean_key,
                                    &effective_tenant,
                                    **key_guard,
                                    e,
                                    false,
                                ));
                            }
                            return Err(e.with_prefix(format!("Failed to decrypt '{clean_key}'")));
                        }
                        Err(e)
                    }
                }
            }

            #[cfg(target_arch = "wasm32")]
            {
                let _ = (target_bucket, clean_key, custom_seeds, cancel_flag);
                let Some(target) = fallback_target else {
                    return Err(S3nomiError::out_of_band_udp_blocked(
                        "Web Out-of-Band downloads in Read-Only Offline Recovery mode must run via WebOobWebrtcClient",
                    ));
                };
                telemetry.record_gateway_udp_blocked_fallback();
                if raw_ciphertext {
                    ensure_download_fits_in_memory(target.expected_size)?;
                    let payload =
                        download_raw_gateway_object_to_payload(&target, coords.etag.as_deref())?;
                    write_downloaded_payload_to_path(payload.get_data(), trimmed_target, overwrite)
                } else {
                    execute_download_to_path(
                        &target,
                        &effective_tenant,
                        trimmed_target,
                        overwrite,
                        || session.derive_vault_key(),
                    )
                }
            }
        }
    }
}

/// Executes `download_object_to_downloads_folder` across both Native (`stem (n).ext` non-overwriting
/// `.part` commit) and `wasm32` (DOM `Blob`).
pub fn execute_download_to_downloads_folder<K>(
    target: &PreparedDownloadTarget,
    effective_tenant: &str,
    dl_dir: &str,
    derive_key: K,
) -> Result<String, S3nomiError>
where
    K: FnOnce() -> Result<[u8; 32], S3nomiError>,
{
    #[cfg(target_arch = "wasm32")]
    {
        ensure_download_fits_in_memory(target.expected_size)?;
        let derived_key = Zeroizing::new(derive_key()?);
        let sanitized = sanitize_download_filename(&target.clean_key);
        let payload = download_object_to_memory_payload(target, effective_tenant, *derived_key)?;
        let candidate = std::path::Path::new(dl_dir).join(&sanitized);
        return write_downloaded_payload_to_path(
            payload.get_data(),
            &candidate.to_string_lossy(),
            false,
        );
    }

    #[cfg(not(target_arch = "wasm32"))]
    {
        let derived_key = Zeroizing::new(derive_key()?);
        stream_download_to_downloads_dir(target, effective_tenant, *derived_key, dl_dir)
    }
}

pub fn session_download_object_to_downloads_folder(
    session: &S3nomiSession,
    key: &str,
    bucket: Option<String>,
) -> Result<String, S3nomiError> {
    session_download_object_to_downloads_folder_mode(session, key, bucket, false)
}

pub fn session_download_object_to_downloads_folder_mode(
    session: &S3nomiSession,
    key: &str,
    bucket: Option<String>,
    raw_ciphertext: bool,
) -> Result<String, S3nomiError> {
    let clean_key_check = validate_single_file_download_key(key)?;
    let dl_dir = session.get_downloads_dir();

    #[cfg(not(target_arch = "wasm32"))]
    {
        let inner = session.read_inner();
        if !inner.oob_state.is_recovery_only() {
            let _ = super::context::prepare_download_target_for_mode(
                &inner.vault_auth,
                &inner.catalog,
                key,
                bucket.clone(),
                raw_ciphertext,
                true,
            )?;
        }
        drop(inner);
        let valid_dl_dir = crate::fs_security::validate_downloads_dir_path(&dl_dir)?;
        let probe_candidate =
            crate::fs_security::resolve_download_target_in_dir(&valid_dl_dir, &clean_key_check)?;
        crate::fs_security::verify_path_no_symlinks(&probe_candidate, true)?;
        let _ = crate::fs_security::prepare_canonical_parent_and_leaf(&probe_candidate, true)?;
    }
    #[cfg(target_arch = "wasm32")]
    let _ = clean_key_check;

    let route = resolve_read_route_for_session(session, key, bucket, raw_ciphertext, true)?;

    match route {
        ObjectReadRoutePlan::HttpGatewayFallback {
            target,
            effective_tenant,
            expected_etag,
        } => {
            if raw_ciphertext {
                #[cfg(target_arch = "wasm32")]
                {
                    ensure_download_fits_in_memory(target.expected_size)?;
                    let sanitized = sanitize_download_filename(&target.clean_key);
                    let payload =
                        download_raw_gateway_object_to_payload(&target, expected_etag.as_deref())?;
                    let candidate = std::path::Path::new(&dl_dir).join(&sanitized);
                    return write_downloaded_payload_to_path(
                        payload.get_data(),
                        &candidate.to_string_lossy(),
                        false,
                    );
                }
                #[cfg(not(target_arch = "wasm32"))]
                {
                    return stream_raw_gateway_to_downloads_dir(
                        &target,
                        expected_etag.as_deref(),
                        &dl_dir,
                    );
                }
            }

            execute_download_to_downloads_folder(&target, &effective_tenant, &dl_dir, || {
                session.derive_vault_key()
            })
        }
        ObjectReadRoutePlan::CommittedOob {
            target_bucket,
            clean_key,
            effective_tenant,
            coords,
            custom_seeds,
            fallback_target,
            cancel_flag,
            telemetry,
        } => {
            #[cfg(not(target_arch = "wasm32"))]
            {
                let derived_key = if raw_ciphertext {
                    None
                } else {
                    Some(Zeroizing::new(session.derive_vault_key()?))
                };
                let oob_mode = match &derived_key {
                    Some(k) => crate::oob_read::OobReadMode::strict_v3_from_key_ref(k),
                    None => crate::oob_read::OobReadMode::raw_ciphertext(coords.etag.clone()),
                };
                let endpoint_hint = fallback_target
                    .as_ref()
                    .map(|t| t.http_client.endpoint.as_str());
                let oob_coords = crate::oob_read::OobObjectCoordinates::from(&coords);
                let policy = crate::oob_read::OobRangeRetryPolicy::default();

                let oob_res =
                    super::oob_router::connect_native_oob_fetcher(endpoint_hint, &custom_seeds)
                        .and_then(|fetcher| {
                            crate::oob_read::stream_oob_object_to_downloads_dir(
                                &clean_key,
                                &oob_coords,
                                oob_mode,
                                fetcher.as_ref(),
                                &policy,
                                Some(cancel_flag.as_ref()),
                                &dl_dir,
                            )
                        });

                match oob_res {
                    Ok(outcome) => {
                        telemetry.record_oob_read_completed();
                        outcome.committed_path.ok_or_else(|| {
                            S3nomiError::internal(
                                "Out-of-Band downloads-folder commit succeeded without target path",
                            )
                        })
                    }
                    Err(e) if e.code == S3nomiErrorCode::OutOfBandUdpBlocked => {
                        if let Some(target) = fallback_target {
                            telemetry.record_gateway_udp_blocked_fallback();
                            if raw_ciphertext {
                                stream_raw_gateway_to_downloads_dir(
                                    &target,
                                    coords.etag.as_deref(),
                                    &dl_dir,
                                )
                            } else {
                                let key_guard = derived_key.ok_or_else(|| {
                                    S3nomiError::missing_vault_key(
                                        "Vault passphrase is required for zero-knowledge encryption/decryption",
                                    )
                                })?;
                                stream_download_to_downloads_dir(
                                    &target,
                                    &effective_tenant,
                                    *key_guard,
                                    &dl_dir,
                                )
                            }
                        } else {
                            Err(e)
                        }
                    }
                    Err(e) => {
                        if !raw_ciphertext
                            && matches!(
                                e.code,
                                S3nomiErrorCode::AeadDecryptionFailed
                                    | S3nomiErrorCode::NonV3BespokeCiphertext
                            )
                        {
                            if let (Some(ref target), Some(ref key_guard)) =
                                (&fallback_target, &derived_key)
                            {
                                return Err(diagnose_object_decryption_error(
                                    &target.http_client,
                                    &target_bucket,
                                    &clean_key,
                                    &effective_tenant,
                                    **key_guard,
                                    e,
                                    false,
                                ));
                            }
                            return Err(e.with_prefix(format!("Failed to decrypt '{clean_key}'")));
                        }
                        Err(e)
                    }
                }
            }

            #[cfg(target_arch = "wasm32")]
            {
                let _ = (target_bucket, clean_key, custom_seeds, cancel_flag);
                let Some(target) = fallback_target else {
                    return Err(S3nomiError::out_of_band_udp_blocked(
                        "Web Out-of-Band downloads in Read-Only Offline Recovery mode must run via WebOobWebrtcClient",
                    ));
                };
                telemetry.record_gateway_udp_blocked_fallback();
                if raw_ciphertext {
                    ensure_download_fits_in_memory(target.expected_size)?;
                    let sanitized = sanitize_download_filename(&target.clean_key);
                    let payload =
                        download_raw_gateway_object_to_payload(&target, coords.etag.as_deref())?;
                    let candidate = std::path::Path::new(&dl_dir).join(&sanitized);
                    write_downloaded_payload_to_path(
                        payload.get_data(),
                        &candidate.to_string_lossy(),
                        false,
                    )
                } else {
                    execute_download_to_downloads_folder(
                        &target,
                        &effective_tenant,
                        &dl_dir,
                        || session.derive_vault_key(),
                    )
                }
            }
        }
    }
}

/// Streams and authenticates an S3 object in `8 MiB` v3 frames into a sibling `.part` file
/// and atomically commits it to pre-validated `resolved_target` (`30.12`).
#[cfg(not(target_arch = "wasm32"))]
pub fn stream_download_to_resolved_path(
    target: &PreparedDownloadTarget,
    effective_tenant: &str,
    mut derived_key: [u8; 32],
    original_file_path: &std::path::Path,
    resolved_target: &std::path::Path,
    overwrite: bool,
) -> Result<String, S3nomiError> {
    let key_guard = Zeroizing::new(derived_key);
    derived_key.zeroize();

    let parent_dir = resolved_target
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| std::path::Path::new("."));
    let mut part_file =
        crate::fs_security::AtomicPartFile::create_sibling(parent_dir, original_file_path)?;

    let stream_res = target
        .http_client
        .stream_v3_object_to_file(
            &target.target_bucket,
            &target.clean_key,
            target.expected_size,
            *key_guard,
            part_file.file_mut()?,
        )
        .and_then(|_| part_file.sync_and_close());
    if let Err(e) = stream_res {
        drop(part_file);
        return Err(diagnose_object_decryption_error(
            &target.http_client,
            &target.target_bucket,
            &target.clean_key,
            effective_tenant,
            *key_guard,
            e,
            true,
        ));
    }

    part_file.commit_to_target(resolved_target, original_file_path, overwrite)?;
    Ok(resolved_target.to_string_lossy().to_string())
}

/// Streams and authenticates an S3 object into a sibling `.part` file inside `dl_dir`, then
/// atomically links it into the first non-colliding `stem (n).ext` filename slot (`30.12`).
#[cfg(not(target_arch = "wasm32"))]
pub fn stream_download_to_downloads_dir(
    target: &PreparedDownloadTarget,
    effective_tenant: &str,
    mut derived_key: [u8; 32],
    dl_dir: &str,
) -> Result<String, S3nomiError> {
    let key_guard = Zeroizing::new(derived_key);
    derived_key.zeroize();

    let valid_dl_dir = crate::fs_security::validate_downloads_dir_path(dl_dir)?;
    let probe_candidate =
        crate::fs_security::resolve_download_target_in_dir(&valid_dl_dir, &target.clean_key)?;
    let sanitized = probe_candidate
        .file_name()
        .and_then(|n| n.to_str())
        .map(str::to_string)
        .unwrap_or_else(|| sanitize_download_filename(&target.clean_key));
    let dir = std::path::Path::new(&valid_dl_dir);
    let base = std::path::Path::new(&sanitized);
    let stem = base
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or(&sanitized);
    let ext = base.extension().and_then(|e| e.to_str());

    crate::fs_security::verify_path_no_symlinks(&probe_candidate, true)?;
    let canonical_probe =
        crate::fs_security::prepare_canonical_parent_and_leaf(&probe_candidate, true)?;
    let canonical_dir = canonical_probe
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(dir);

    let mut part_file =
        crate::fs_security::AtomicPartFile::create_sibling(canonical_dir, &probe_candidate)?;
    let stream_res = target
        .http_client
        .stream_v3_object_to_file(
            &target.target_bucket,
            &target.clean_key,
            target.expected_size,
            *key_guard,
            part_file.file_mut()?,
        )
        .and_then(|_| part_file.sync_and_close());
    if let Err(e) = stream_res {
        drop(part_file);
        return Err(diagnose_object_decryption_error(
            &target.http_client,
            &target.target_bucket,
            &target.clean_key,
            effective_tenant,
            *key_guard,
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
                Some(e) => format!("{stem} ({n}).{e}"),
                None => format!("{stem} ({n})"),
            }
        };
        let resolved_candidate = canonical_dir.join(&candidate_name);
        if resolved_candidate.exists() || resolved_candidate.symlink_metadata().is_ok() {
            n = n.saturating_add(1);
            continue;
        }
        match part_file.try_commit_non_overwriting(&resolved_candidate) {
            Ok(()) => return Ok(resolved_candidate.to_string_lossy().to_string()),
            Err(e) if e.code == S3nomiErrorCode::AlreadyExists => {
                n = n.saturating_add(1);
                continue;
            }
            Err(e) => return Err(e),
        }
    }
}

pub const fn max_in_memory_wire_bytes() -> u64 {
    (ENVELOPE_HEADER_LEN
        + MAX_PAYLOAD_BUFFER_BYTES
        + (MAX_PAYLOAD_BUFFER_BYTES.div_ceil(STREAM_CHUNK_PLAIN_LEN) + 1) * ENVELOPE_TAG_LEN)
        as u64
}

pub fn ensure_download_fits_in_memory(wire_size: u64) -> Result<(), S3nomiError> {
    if wire_size > max_in_memory_wire_bytes() {
        return Err(S3nomiError::object_too_large_for_buffer(format!(
            "Object too large to buffer in memory ({wire_size} bytes, limit {} MB); use streaming download instead",
            MAX_PAYLOAD_BUFFER_BYTES / (1024 * 1024)
        )));
    }
    Ok(())
}

/// Downloads and decrypts an object `<= 64 MiB` into an in-memory [`S3nomiPayload`].
pub fn download_object_to_memory_payload(
    target: &PreparedDownloadTarget,
    effective_tenant: &str,
    mut derived_key: [u8; 32],
) -> Result<S3nomiPayload, S3nomiError> {
    let key_guard = Zeroizing::new(derived_key);
    derived_key.zeroize();

    let enc_bytes = target.http_client.get_object_with_size_hint(
        &target.target_bucket,
        &target.clean_key,
        target.expected_size,
    )?;
    ensure_download_fits_in_memory(enc_bytes.len() as u64)?;
    if !enc_bytes.is_empty()
        && (enc_bytes.len() < ENVELOPE_MAGIC_V3.len()
            || enc_bytes[..ENVELOPE_MAGIC_V3.len()] != ENVELOPE_MAGIC_V3)
    {
        return Err(ensure_leading_v3_magic(&enc_bytes)
            .unwrap_err()
            .with_prefix(format!("Failed to decrypt '{}'", target.clean_key)));
    }

    let mut payload = S3nomiPayload::new(enc_bytes);
    if let Err(e) = payload.decrypt_envelope_with_key(*key_guard) {
        return Err(diagnose_object_decryption_error(
            &target.http_client,
            &target.target_bucket,
            &target.clean_key,
            effective_tenant,
            *key_guard,
            e,
            false,
        ));
    }
    Ok(payload)
}

pub fn session_download_object_to_payload(
    session: &S3nomiSession,
    key: &str,
    bucket: Option<String>,
) -> Result<S3nomiPayload, S3nomiError> {
    session_download_object_to_payload_mode(session, key, bucket, false)
}

pub fn session_download_object_to_payload_mode(
    session: &S3nomiSession,
    key: &str,
    bucket: Option<String>,
    raw_ciphertext: bool,
) -> Result<S3nomiPayload, S3nomiError> {
    let route = resolve_read_route_for_session(session, key, bucket, raw_ciphertext, true)?;

    match route {
        ObjectReadRoutePlan::HttpGatewayFallback {
            target,
            effective_tenant,
            expected_etag,
        } => {
            ensure_download_fits_in_memory(target.expected_size)?;
            if raw_ciphertext {
                download_raw_gateway_object_to_payload(&target, expected_etag.as_deref())
            } else {
                let derived_key = Zeroizing::new(session.derive_vault_key()?);
                download_object_to_memory_payload(&target, &effective_tenant, *derived_key)
            }
        }
        ObjectReadRoutePlan::CommittedOob {
            target_bucket,
            clean_key,
            effective_tenant,
            coords,
            custom_seeds,
            fallback_target,
            cancel_flag,
            telemetry,
        } => {
            ensure_download_fits_in_memory(coords.file_length)?;

            #[cfg(not(target_arch = "wasm32"))]
            {
                let derived_key = if raw_ciphertext {
                    None
                } else {
                    Some(Zeroizing::new(session.derive_vault_key()?))
                };
                let oob_mode = match &derived_key {
                    Some(k) => crate::oob_read::OobReadMode::strict_v3_from_key_ref(k),
                    None => crate::oob_read::OobReadMode::raw_ciphertext(coords.etag.clone()),
                };
                let endpoint_hint = fallback_target
                    .as_ref()
                    .map(|t| t.http_client.endpoint.as_str());
                let oob_coords = crate::oob_read::OobObjectCoordinates::from(&coords);
                let policy = crate::oob_read::OobRangeRetryPolicy::default();

                let reserve_cap = (coords.file_length as usize).min(MAX_PAYLOAD_BUFFER_BYTES);
                let mut vec_buf = Vec::new();
                if reserve_cap > 0 && vec_buf.try_reserve_exact(reserve_cap).is_err() {
                    return Err(S3nomiError::object_too_large_for_buffer(format!(
                        "Unable to reserve {reserve_cap} bytes for Out-of-Band payload buffer"
                    )));
                }
                let mut sink_buf = Zeroizing::new(vec_buf);

                let oob_res =
                    super::oob_router::connect_native_oob_fetcher(endpoint_hint, &custom_seeds)
                        .and_then(|fetcher| {
                            crate::oob_read::stream_oob_object_to_writer(
                                &oob_coords,
                                oob_mode,
                                fetcher.as_ref(),
                                &policy,
                                Some(cancel_flag.as_ref()),
                                &mut *sink_buf,
                            )
                        });

                match oob_res {
                    Ok(_) => {
                        if sink_buf.len() > MAX_PAYLOAD_BUFFER_BYTES {
                            return Err(S3nomiError::object_too_large_for_buffer(format!(
                                "Object exceeds {} MB in-memory payload buffer limit",
                                MAX_PAYLOAD_BUFFER_BYTES / (1024 * 1024)
                            )));
                        }
                        telemetry.record_oob_read_completed();
                        Ok(S3nomiPayload::new(std::mem::take(&mut *sink_buf)))
                    }
                    Err(e) if e.code == S3nomiErrorCode::OutOfBandUdpBlocked => {
                        drop(sink_buf);
                        if let Some(target) = fallback_target {
                            telemetry.record_gateway_udp_blocked_fallback();
                            ensure_download_fits_in_memory(target.expected_size)?;
                            if raw_ciphertext {
                                download_raw_gateway_object_to_payload(
                                    &target,
                                    coords.etag.as_deref(),
                                )
                            } else {
                                let key_guard = derived_key.ok_or_else(|| {
                                    S3nomiError::missing_vault_key(
                                        "Vault passphrase is required for zero-knowledge encryption/decryption",
                                    )
                                })?;
                                download_object_to_memory_payload(
                                    &target,
                                    &effective_tenant,
                                    *key_guard,
                                )
                            }
                        } else {
                            Err(e)
                        }
                    }
                    Err(e) => {
                        drop(sink_buf);
                        if !raw_ciphertext {
                            if let (Some(ref target), Some(ref key_guard)) =
                                (&fallback_target, &derived_key)
                            {
                                return Err(diagnose_object_decryption_error(
                                    &target.http_client,
                                    &target_bucket,
                                    &clean_key,
                                    &effective_tenant,
                                    **key_guard,
                                    e,
                                    false,
                                ));
                            }
                            if matches!(
                                e.code,
                                S3nomiErrorCode::AeadDecryptionFailed
                                    | S3nomiErrorCode::NonV3BespokeCiphertext
                            ) {
                                return Err(
                                    e.with_prefix(format!("Failed to decrypt '{clean_key}'"))
                                );
                            }
                        }
                        Err(e)
                    }
                }
            }

            #[cfg(target_arch = "wasm32")]
            {
                let _ = (target_bucket, clean_key, custom_seeds, cancel_flag);
                let Some(target) = fallback_target else {
                    return Err(S3nomiError::out_of_band_udp_blocked(
                        "Web Out-of-Band downloads in Read-Only Offline Recovery mode must run via WebOobWebrtcClient",
                    ));
                };
                telemetry.record_gateway_udp_blocked_fallback();
                ensure_download_fits_in_memory(target.expected_size)?;
                if raw_ciphertext {
                    download_raw_gateway_object_to_payload(&target, coords.etag.as_deref())
                } else {
                    let derived_key = Zeroizing::new(session.derive_vault_key()?);
                    download_object_to_memory_payload(&target, &effective_tenant, *derived_key)
                }
            }
        }
    }
}

/// Fetches and decrypts only Chunk 0 (`<= 8 MiB`) via HTTP `Range` without buffering the whole object.
pub fn download_first_chunk_preview(
    http_client: &S3HttpClient,
    target_bucket: &str,
    trimmed_key: &str,
    effective_tenant: &str,
    mut derived_key: [u8; 32],
) -> Result<S3nomiPayload, S3nomiError> {
    let key_guard = Zeroizing::new(derived_key);
    derived_key.zeroize();

    let end_inclusive = ((ENVELOPE_HEADER_LEN + STREAM_FRAME_WIRE_LEN) as u64) - 1;
    let range_res =
        http_client.get_object_range(target_bucket, trimmed_key, 0, end_inclusive, None)?;
    if !range_res.bytes.is_empty()
        && (range_res.bytes.len() < ENVELOPE_MAGIC_V3.len()
            || range_res.bytes[..ENVELOPE_MAGIC_V3.len()] != ENVELOPE_MAGIC_V3)
    {
        return Err(ensure_leading_v3_magic(&range_res.bytes)
            .unwrap_err()
            .with_prefix(format!("Failed to decrypt '{trimmed_key}'")));
    }
    S3nomiPayload::decrypt_first_chunk_preview(
        &range_res.bytes,
        range_res.total_object_size,
        *key_guard,
    )
    .map_err(|e| {
        diagnose_object_decryption_error(
            http_client,
            target_bucket,
            trimmed_key,
            effective_tenant,
            *key_guard,
            e,
            false,
        )
    })
}

pub fn session_download_first_chunk_preview(
    session: &S3nomiSession,
    key: &str,
    bucket: Option<String>,
) -> Result<S3nomiPayload, S3nomiError> {
    let trimmed_key = normalize_object_key(key);
    if trimmed_key.is_empty() {
        return Err(S3nomiError::invalid_object_key(
            "Object key cannot be empty",
        ));
    }
    let route = resolve_read_route_for_session(session, trimmed_key, bucket, false, false)?;
    let derived_key = Zeroizing::new(session.derive_vault_key()?);

    match route {
        ObjectReadRoutePlan::HttpGatewayFallback {
            target,
            effective_tenant,
            ..
        } => download_first_chunk_preview(
            &target.http_client,
            &target.target_bucket,
            &target.clean_key,
            &effective_tenant,
            *derived_key,
        ),
        ObjectReadRoutePlan::CommittedOob {
            target_bucket,
            clean_key,
            effective_tenant,
            coords,
            custom_seeds,
            fallback_target,
            cancel_flag,
            telemetry,
        } => {
            #[cfg(not(target_arch = "wasm32"))]
            {
                let endpoint_hint = fallback_target
                    .as_ref()
                    .map(|t| t.http_client.endpoint.as_str());
                let oob_coords = crate::oob_read::OobObjectCoordinates::from(&coords);
                let policy = crate::oob_read::OobRangeRetryPolicy::default();
                let oob_res =
                    super::oob_router::connect_native_oob_fetcher(endpoint_hint, &custom_seeds)
                        .and_then(|fetcher| {
                            crate::oob_read::read_oob_first_v3_chunk_preview(
                                &oob_coords,
                                &derived_key,
                                fetcher.as_ref(),
                                &policy,
                                Some(cancel_flag.as_ref()),
                            )
                        });
                match oob_res {
                    Ok(payload) => {
                        telemetry.record_oob_read_completed();
                        Ok(payload)
                    }
                    Err(e) if e.code == S3nomiErrorCode::OutOfBandUdpBlocked => {
                        if let Some(target) = fallback_target {
                            telemetry.record_gateway_udp_blocked_fallback();
                            download_first_chunk_preview(
                                &target.http_client,
                                &target.target_bucket,
                                &target.clean_key,
                                &effective_tenant,
                                *derived_key,
                            )
                        } else {
                            Err(e)
                        }
                    }
                    Err(e) => {
                        if matches!(
                            e.code,
                            S3nomiErrorCode::AeadDecryptionFailed
                                | S3nomiErrorCode::NonV3BespokeCiphertext
                        ) {
                            if let Some(ref target) = fallback_target {
                                return Err(diagnose_object_decryption_error(
                                    &target.http_client,
                                    &target_bucket,
                                    &clean_key,
                                    &effective_tenant,
                                    *derived_key,
                                    e,
                                    false,
                                ));
                            }
                            return Err(e.with_prefix(format!("Failed to decrypt '{clean_key}'")));
                        }
                        Err(e)
                    }
                }
            }

            #[cfg(target_arch = "wasm32")]
            {
                let _ = (target_bucket, clean_key, coords, custom_seeds, cancel_flag);
                let Some(target) = fallback_target else {
                    return Err(S3nomiError::out_of_band_udp_blocked(
                        "Web Out-of-Band previews in Read-Only Offline Recovery mode must run via WebOobWebrtcClient",
                    ));
                };
                telemetry.record_gateway_udp_blocked_fallback();
                download_first_chunk_preview(
                    &target.http_client,
                    &target.target_bucket,
                    &target.clean_key,
                    &effective_tenant,
                    *derived_key,
                )
            }
        }
    }
}
