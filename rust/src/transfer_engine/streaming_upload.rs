use super::active_uploads::ActiveUploadRegistration;
use super::context::{
    commit_uploaded_object_metadata, ensure_session_bucket_vault_verified_for_write,
    prepare_upload_target, refresh_client_datamap_pubkey_for_bucket,
    session_master_key_if_siv_needed, PreparedUploadTarget,
};
use super::single_transfer::{
    best_effort_revoke_prior_standalone_share_links, capture_prior_standalone_share_revoke_target,
    PriorShareRevokeTarget,
};
use super::vault_epoch::{
    maybe_advance_session_bucket_vault_epoch, record_session_commit_verification_disposition,
    verify_committed_datamap_spot_check_with_key, VaultCommitDisposition,
};
use crate::api::client::metrics::ObjectMetadata;
use crate::api::client::session::S3nomiSession;
use crate::crypto_v3::{
    derive_object_path_bind_tag_hex, StreamEncryptorV3, DEFAULT_STREAM_CHUNK_SHIFT,
    MAX_STREAM_UPLOAD_BYTES, STREAM_CHUNK_PLAIN_LEN,
};
use crate::errors::S3nomiError;
use crate::s3_client::{PutObjectResult, S3HttpClient};
use crate::s3_utils::{
    is_committed_datamap, is_reserved_vault_sentinel_key, normalize_bucket_name,
    normalize_object_key, reject_reserved_vault_sentinel_key, validate_and_normalize_object_key,
};
use std::sync::Mutex;
use zeroize::{Zeroize, Zeroizing};

pub struct CompletedStreamingUpload {
    pub target_bucket: String,
    pub clean_key: String,
    pub wire_key: String,
    pub total_wire_bytes: u64,
    pub put_result: PutObjectResult,
}

struct StreamingUploadInner {
    http_client: S3HttpClient,
    target_bucket: String,
    clean_key: String,
    wire_key: String,
    is_sync: bool,
    standalone: bool,
    s3n_bind_hex: Option<String>,
    upload_id: Option<String>,
    active_registration: Option<ActiveUploadRegistration>,
    encryptor: StreamEncryptorV3,
    completed_parts: Vec<(i32, String)>,
    total_wire_bytes: u64,
    prior_share_revoke: Option<PriorShareRevokeTarget>,
    finished_or_aborted: bool,
}

impl Drop for StreamingUploadInner {
    fn drop(&mut self) {
        if !self.finished_or_aborted {
            if let Some(ref uid) = self.upload_id {
                let _ = self.http_client.abort_multipart_upload(
                    &self.target_bucket,
                    &self.wire_key,
                    uid,
                );
            }
            self.finished_or_aborted = true;
        }
        if let Some(mut reg) = self.active_registration.take() {
            reg.unregister();
        }
        self.prior_share_revoke = None;
    }
}

/// Core stateful chunked AEAD + S3 Multipart upload engine (`30.12`).
///
/// Automatically fires `AbortMultipartUpload` on drop if not finalized.
pub struct StreamingUploadCore {
    inner: Mutex<StreamingUploadInner>,
}

/// Validates key, canary guard, folder-marker prohibition, and `MAX_STREAM_UPLOAD_BYTES` limit
/// prior to session auth/KDF checks.
pub fn validate_streaming_upload_request(
    key: &str,
    total_plaintext_bytes: u64,
) -> Result<String, S3nomiError> {
    let clean_key = validate_and_normalize_object_key(key)?;
    reject_reserved_vault_sentinel_key(&clean_key)?;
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
    Ok(clean_key)
}

impl StreamingUploadCore {
    pub fn begin(
        target: PreparedUploadTarget,
        derived_key: [u8; 32],
        total_plaintext_bytes: u64,
        is_sync: bool,
    ) -> Result<Self, S3nomiError> {
        Self::begin_with_options(target, derived_key, total_plaintext_bytes, is_sync, false)
    }

    pub fn begin_with_options(
        target: PreparedUploadTarget,
        mut derived_key: [u8; 32],
        total_plaintext_bytes: u64,
        is_sync: bool,
        standalone: bool,
    ) -> Result<Self, S3nomiError> {
        let key_guard = Zeroizing::new(derived_key);
        derived_key.zeroize();

        let effective_standalone = standalone && !target.clean_key.ends_with('/');
        let effective_sync = is_sync || effective_standalone;
        let encryptor = StreamEncryptorV3::new(*key_guard, DEFAULT_STREAM_CHUNK_SHIFT)?;
        let clean_bucket = normalize_bucket_name(&target.target_bucket);
        let clean_key = normalize_object_key(&target.clean_key);
        let norm_wire_key = normalize_object_key(&target.wire_key);
        let bind_key = if norm_wire_key.is_empty() {
            clean_key
        } else {
            norm_wire_key
        };
        let s3n_bind_hex =
            (!clean_key.ends_with('/') && !is_reserved_vault_sentinel_key(clean_key)).then(|| {
                derive_object_path_bind_tag_hex(
                    &key_guard,
                    clean_bucket,
                    bind_key,
                    encryptor.header_bytes(),
                )
            });
        let upload_id = if total_plaintext_bytes > STREAM_CHUNK_PLAIN_LEN as u64 {
            Some(
                target
                    .http_client
                    .create_multipart_upload_with_options_and_bind(
                        &target.target_bucket,
                        bind_key,
                        effective_standalone,
                        s3n_bind_hex.as_deref(),
                    )?,
            )
        } else {
            None
        };
        let active_registration = upload_id.as_ref().map(|uid| {
            ActiveUploadRegistration::register(
                &target.http_client.endpoint,
                &target.target_bucket,
                bind_key,
                uid,
            )
        });

        let wire_key_owned = bind_key.to_string();
        Ok(Self {
            inner: Mutex::new(StreamingUploadInner {
                http_client: target.http_client,
                target_bucket: target.target_bucket,
                clean_key: target.clean_key,
                wire_key: wire_key_owned,
                is_sync: effective_sync,
                standalone: effective_standalone,
                s3n_bind_hex,
                upload_id,
                active_registration,
                encryptor,
                completed_parts: Vec::new(),
                total_wire_bytes: 0,
                prior_share_revoke: None,
                finished_or_aborted: false,
            }),
        })
    }

    pub(crate) fn set_prior_share_revoke(&self, prior: Option<PriorShareRevokeTarget>) {
        let mut guard = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        guard.prior_share_revoke = prior;
    }

    pub(crate) fn take_prior_share_revoke(&self) -> Option<PriorShareRevokeTarget> {
        let mut guard = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        guard.prior_share_revoke.take()
    }

    pub fn upload_chunk(
        &self,
        mut plaintext_chunk: Vec<u8>,
        is_final: bool,
    ) -> Result<Option<CompletedStreamingUpload>, S3nomiError> {
        let mut guard = self.inner.lock().unwrap_or_else(|p| p.into_inner());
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
                    &guard.wire_key,
                    uid,
                );
            }
            guard.finished_or_aborted = true;
            guard.prior_share_revoke = None;
            if let Some(mut reg) = guard.active_registration.take() {
                reg.unregister();
            }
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
                        &guard.wire_key,
                        uid,
                    );
                }
                guard.finished_or_aborted = true;
                guard.prior_share_revoke = None;
                if let Some(mut reg) = guard.active_registration.take() {
                    reg.unregister();
                }
                return Err(e);
            }
        };
        guard.total_wire_bytes = guard
            .total_wire_bytes
            .saturating_add(enc_frame.len() as u64);

        if guard.upload_id.is_none() {
            if !is_final {
                // Caller passed more than 1 chunk despite `total_plaintext_bytes <= 8 MiB`: promote to Multipart!
                let standalone = guard.standalone;
                let bind_tag = guard.s3n_bind_hex.clone();
                let uid = match guard
                    .http_client
                    .create_multipart_upload_with_options_and_bind(
                        &guard.target_bucket,
                        &guard.wire_key,
                        standalone,
                        bind_tag.as_deref(),
                    ) {
                    Ok(uid) => uid,
                    Err(e) => {
                        guard.finished_or_aborted = true;
                        guard.prior_share_revoke = None;
                        return Err(e);
                    }
                };
                guard.active_registration = Some(ActiveUploadRegistration::register(
                    &guard.http_client.endpoint,
                    &guard.target_bucket,
                    &guard.wire_key,
                    &uid,
                ));
                guard.upload_id = Some(uid);
            } else {
                let target_bucket = guard.target_bucket.clone();
                let clean_key = guard.clean_key.clone();
                let wire_key = guard.wire_key.clone();
                let is_sync = guard.is_sync;
                let standalone = guard.standalone;
                let total_wire = guard.total_wire_bytes;
                let bind_tag = guard.s3n_bind_hex.clone();
                let res = guard.http_client.put_object_with_options_and_bind(
                    &target_bucket,
                    &wire_key,
                    bytes::Bytes::from(enc_frame),
                    is_sync,
                    standalone,
                    bind_tag.as_deref(),
                );
                guard.finished_or_aborted = true;
                let mut put_result = match res {
                    Ok(ok) => ok,
                    Err(e) => {
                        guard.prior_share_revoke = None;
                        return Err(e);
                    }
                };
                if put_result.s3n_bind.is_none() {
                    put_result.s3n_bind = bind_tag;
                }
                return Ok(Some(CompletedStreamingUpload {
                    target_bucket,
                    clean_key,
                    wire_key,
                    total_wire_bytes: total_wire,
                    put_result,
                }));
            }
        }

        let uid = guard.upload_id.clone().unwrap_or_default();
        let etag = match guard.http_client.upload_part(
            &guard.target_bucket,
            &guard.wire_key,
            &uid,
            part_number,
            bytes::Bytes::from(enc_frame),
        ) {
            Ok(t) => t,
            Err(e) => {
                let _ = guard.http_client.abort_multipart_upload(
                    &guard.target_bucket,
                    &guard.wire_key,
                    &uid,
                );
                guard.finished_or_aborted = true;
                guard.prior_share_revoke = None;
                if let Some(mut reg) = guard.active_registration.take() {
                    reg.unregister();
                }
                return Err(e);
            }
        };
        guard.completed_parts.push((part_number, etag));

        if !is_final {
            return Ok(None);
        }

        let target_bucket = guard.target_bucket.clone();
        let clean_key = guard.clean_key.clone();
        let wire_key = guard.wire_key.clone();
        let is_sync = guard.is_sync;
        let standalone = guard.standalone;
        let total_wire = guard.total_wire_bytes;
        let parts = guard.completed_parts.clone();
        let complete_res = guard.http_client.complete_multipart_upload_with_options(
            &target_bucket,
            &wire_key,
            &uid,
            &parts,
            is_sync,
            standalone,
            total_wire,
        );
        if let Err(err) = complete_res.as_ref() {
            // `32.3`: NEVER abort an INDETERMINATE post-dispatch `502`/`504`/timeout commit —
            // the gateway may already have materialized or still be committing the assembled
            // object. The `24h` `abort_stale_multipart_uploads` sweep reaps genuinely orphaned
            // uploads; deterministic `4xx` rejections still abort immediately below.
            if !crate::s3_client::S3HttpClient::is_indeterminate_commit_error(err) {
                let _ = guard
                    .http_client
                    .abort_multipart_upload(&target_bucket, &wire_key, &uid);
            }
        }
        guard.finished_or_aborted = true;
        if let Some(mut reg) = guard.active_registration.take() {
            reg.unregister();
        }
        let mut put_result = match complete_res {
            Ok(ok) => ok,
            Err(e) => {
                guard.prior_share_revoke = None;
                return Err(e);
            }
        };
        if put_result.s3n_bind.is_none() {
            put_result.s3n_bind = guard.s3n_bind_hex.clone();
        }
        Ok(Some(CompletedStreamingUpload {
            target_bucket,
            clean_key,
            wire_key,
            total_wire_bytes: total_wire,
            put_result,
        }))
    }

    pub fn abort(&self) -> Result<(), S3nomiError> {
        let mut guard = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        if guard.finished_or_aborted {
            return Ok(());
        }
        guard.finished_or_aborted = true;
        guard.prior_share_revoke = None;
        let res = if let Some(ref uid) = guard.upload_id {
            guard
                .http_client
                .abort_multipart_upload(&guard.target_bucket, &guard.wire_key, uid)
        } else {
            Ok(())
        };
        if let Some(mut reg) = guard.active_registration.take() {
            reg.unregister();
        }
        res
    }
}

pub fn session_begin_streaming_upload(
    session: &S3nomiSession,
    key: &str,
    total_plaintext_bytes: u64,
    is_sync: bool,
    bucket: Option<String>,
) -> Result<StreamingUploadCore, S3nomiError> {
    session_begin_streaming_upload_with_options(
        session,
        key,
        total_plaintext_bytes,
        is_sync,
        false,
        bucket,
    )
}

pub fn session_begin_streaming_upload_with_options(
    session: &S3nomiSession,
    key: &str,
    total_plaintext_bytes: u64,
    is_sync: bool,
    standalone: bool,
    bucket: Option<String>,
) -> Result<StreamingUploadCore, S3nomiError> {
    session
        .read_inner()
        .oob_state
        .ensure_not_recovery_only("Streaming upload")?;
    let _ = validate_streaming_upload_request(key, total_plaintext_bytes)?;
    let prewarmed_siv_key = session_master_key_if_siv_needed(session)?;
    let target = {
        let inner = session.read_inner();
        prepare_upload_target(&inner.vault_auth, &inner.catalog, key, bucket, true, true)?
    };
    let derived_key = match prewarmed_siv_key {
        Some(k) => k,
        None => Zeroizing::new(session.derive_vault_key()?),
    };
    let mut target = target;
    ensure_session_bucket_vault_verified_for_write(session, &target.target_bucket)?;
    refresh_client_datamap_pubkey_for_bucket(&mut target.http_client, &target.target_bucket);
    let prior_share_revoke = capture_prior_standalone_share_revoke_target(session, &target)?;
    let core = StreamingUploadCore::begin_with_options(
        target,
        *derived_key,
        total_plaintext_bytes,
        is_sync,
        standalone,
    )?;
    core.set_prior_share_revoke(prior_share_revoke);
    Ok(core)
}

pub fn session_upload_streaming_chunk(
    session: &S3nomiSession,
    core: &StreamingUploadCore,
    plaintext_chunk: Vec<u8>,
    is_final: bool,
) -> Result<Option<ObjectMetadata>, S3nomiError> {
    session
        .read_inner()
        .vault_auth
        .ensure_recovery_kit_backup_not_pending()?;
    let Some(done) = core.upload_chunk(plaintext_chunk, is_final)? else {
        return Ok(None);
    };
    let (http_client, endpoint, tenant, custom_seeds, cancel_flag, master_key_opt) = {
        let inner = session.read_inner();
        let cfg = inner.vault_auth.config();
        let client = inner
            .vault_auth
            .clone_http_client_for_bucket(&done.target_bucket);
        let cancel = client.cancel_flag.clone();
        let mk = inner
            .vault_auth
            .cached_derived_key()
            .map(zeroize::Zeroizing::new);
        (
            client,
            cfg.endpoint.clone(),
            cfg.tenant.clone(),
            inner.oob_state.custom_bootstrap_seeds().to_vec(),
            cancel,
            mk,
        )
    };
    if is_committed_datamap(&done.put_result.data_map) && !done.clean_key.ends_with('/') {
        let disp = match verify_committed_datamap_spot_check_with_key(
            &endpoint,
            &custom_seeds,
            &done.put_result.data_map,
            done.put_result.batch_offset,
            done.put_result.file_length,
            Some(cancel_flag.as_ref()),
            master_key_opt.as_deref(),
        ) {
            Ok(d) => d,
            Err(err) => {
                let _ = core.take_prior_share_revoke();
                return Err(err);
            }
        };
        record_session_commit_verification_disposition(
            session,
            &endpoint,
            &tenant,
            &done.target_bucket,
            &done.clean_key,
            disp,
        );
    } else if !done.clean_key.ends_with('/') {
        record_session_commit_verification_disposition(
            session,
            &endpoint,
            &tenant,
            &done.target_bucket,
            &done.clean_key,
            VaultCommitDisposition::SpooledPendingCommit,
        );
    }
    let meta = commit_uploaded_object_metadata(
        session,
        &done.target_bucket,
        done.clean_key,
        &done.wire_key,
        done.total_wire_bytes,
        done.put_result,
    );
    let prior_share_revoke = core.take_prior_share_revoke();
    best_effort_revoke_prior_standalone_share_links(
        &http_client,
        &done.target_bucket,
        &done.wire_key,
        prior_share_revoke,
    );
    maybe_advance_session_bucket_vault_epoch(session, &done.target_bucket)?;
    Ok(Some(meta))
}
