//! Thin `#[frb]` FFI facade for Out-of-Band Autonomi P2P telemetry, custom bootstrap multiaddr
//! overrides, Web Vault OOB frame decryption/passthrough, `.s3nomi-manifest.v3` / `.ndjson`
//! Recovery Manifest Export, and Read-Only Gateway-Offline Sovereign Recovery (`34.4`).

use super::config::{validate_bucket_name, ConnectionConfig};
use super::session::{decode_guardian_share_or_kit_input, S3nomiSession};
#[cfg(not(target_arch = "wasm32"))]
use crate::crypto_v3::ENVELOPE_HEADER_LEN;
use crate::crypto_v3::{
    decode_bip39_24_words, derive_key_from_passphrase_sync, derive_master_key_from_vault_key,
    ENVELOPE_MAGIC_V3,
};
use crate::errors::{S3nomiError, S3nomiErrorCode};
use crate::local_profile::{unseal_profile_bytes, ParsedRecoveryKitV1, ProfilePathMode};
use crate::s3_client::{ManifestEntry, ManifestQueryOptions};
use crate::s3_utils::{normalize_bucket_name, sanitize_download_filename, validate_tenant_name};
use crate::session_core::ConfigChangeDiff;
use crate::transfer_engine::{
    export_manifest_entries_to_bytes, export_remote_bucket_manifest_to_bytes_with_siv_decode,
    import_offline_manifest_from_bytes_in_bucket, resolve_web_object_read_plan_for_session,
    resolve_wire_object_key_in_state, session_master_key_if_siv_needed, ImportedOfflineManifest,
    ManifestArchiveFormat, WebOobStreamProcessorCore,
};
#[cfg(not(target_arch = "wasm32"))]
use crate::transfer_engine::{
    export_manifest_entries_to_path, export_remote_bucket_manifest_to_path_with_siv_decode,
    import_offline_manifest_from_path_in_bucket, MAX_OFFLINE_MANIFEST_ARCHIVE_BYTES,
};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

pub use crate::transfer_engine::{WebObjectReadPlan, WebObjectReadRouteKind, WebWireByteRange};

/// Default bucket identifier mounted when the user leaves the recovery bucket name blank.
pub const DEFAULT_OFFLINE_RECOVERY_BUCKET: &str = "recovered-vault";

/// Snapshot of Out-of-Band P2P read routing telemetry counters exposed to `SettingsDiagnosticsCard` (`34.4`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct OobReadTelemetrySnapshot {
    pub oob_reads_completed: u64,
    pub gateway_spooled_fallbacks: u64,
    pub gateway_udp_blocked_fallbacks: u64,
}

/// Export archive format selectable from `SettingsVaultSecuritySection` (`34.4`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecoveryManifestExportFormat {
    /// Zero-knowledge `S3N\x03` (`8 MiB` STREAM ChaCha20-Poly1305) sealed manifest archive.
    SealedV3,
    /// Interoperable UTF-8 NDJSON manifest archive (`1` committed coordinate JSON record per line).
    PlainNdjson,
}

impl From<RecoveryManifestExportFormat> for ManifestArchiveFormat {
    fn from(fmt: RecoveryManifestExportFormat) -> Self {
        match fmt {
            RecoveryManifestExportFormat::SealedV3 => ManifestArchiveFormat::SealedV3,
            RecoveryManifestExportFormat::PlainNdjson => ManifestArchiveFormat::PlainNdjson,
        }
    }
}

/// Summary returned after atomically writing a Recovery Manifest archive to a local filesystem path (`34.4`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecoveryManifestExportResult {
    pub saved_path: String,
    pub exported_entries: u64,
    pub skipped_uncommitted_entries: u64,
    pub archive_bytes_written: u64,
    pub sealed_v3: bool,
}

/// Bounded in-memory Recovery Manifest export bundle for Web `Blob`/FSA, Android SAF, and iOS (`34.4`).
#[derive(Clone, Default, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct RecoveryManifestBytesExportResult {
    pub archive_bytes: Vec<u8>,
    pub suggested_filename: String,
    pub exported_entries: u64,
    pub skipped_uncommitted_entries: u64,
    pub sealed_v3: bool,
}

impl std::fmt::Debug for RecoveryManifestBytesExportResult {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RecoveryManifestBytesExportResult")
            .field("archive_bytes_len", &self.archive_bytes.len())
            .field("suggested_filename", &self.suggested_filename)
            .field("exported_entries", &self.exported_entries)
            .field(
                "skipped_uncommitted_entries",
                &self.skipped_uncommitted_entries,
            )
            .field("sealed_v3", &self.sealed_v3)
            .finish()
    }
}

/// Summary returned when mounting an offline coordinate manifest in Read-Only Out-of-Band Recovery mode (`34.4`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OfflineManifestRecoverySummary {
    pub bucket: String,
    pub object_count: u64,
    pub skipped_uncommitted_count: u64,
    pub archive_format: String,
    pub raw_ciphertext_only: bool,
    pub ingest_capped: bool,
}

/// Multi-source key material accepted by `mount_offline_manifest_recovery_with_material_*` (`33.1`):
/// Master Passphrase, `.s3nomi-kit`/`s3nomi-kit-v1:` token, 24-word English BIP-39 phrase + Tenant ID,
/// `.s3nomi-profile.v3` + Local Unlock Passphrase, or `T`-of-`N` `S3G\x01` Guardian shares/kits.
///
/// Derives `Zeroize, ZeroizeOnDrop, Default` and redacts all secrets in `fmt::Debug`.
#[derive(Clone, Default, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct OfflineRecoveryKeyMaterial {
    pub passphrase: String,
    pub kit_or_token_bytes: Vec<u8>,
    pub bip39_phrase: String,
    pub sealed_profile_bytes: Vec<u8>,
    pub local_profile_passphrase: String,
    pub guardian_share_inputs: Vec<Vec<u8>>,
}

impl std::fmt::Debug for OfflineRecoveryKeyMaterial {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OfflineRecoveryKeyMaterial")
            .field("has_passphrase", &!self.passphrase.trim().is_empty())
            .field("kit_or_token_bytes_len", &self.kit_or_token_bytes.len())
            .field("has_bip39_phrase", &!self.bip39_phrase.trim().is_empty())
            .field("sealed_profile_bytes_len", &self.sealed_profile_bytes.len())
            .field(
                "has_local_profile_passphrase",
                &!self.local_profile_passphrase.trim().is_empty(),
            )
            .field(
                "guardian_share_inputs_count",
                &self.guardian_share_inputs.len(),
            )
            .finish()
    }
}

/// Opaque FRB handle wrapping [`WebOobStreamProcessorCore`] so the 256-bit `master_key` never leaves
/// `Zeroizing` Rust memory during Web Vault WebRTC Direct downloads (`34.4`).
#[flutter_rust_bridge::frb(opaque)]
pub struct WebOobStreamProcessor(pub(crate) WebOobStreamProcessorCore);

impl WebOobStreamProcessor {
    #[flutter_rust_bridge::frb(sync)]
    pub fn total_output_bytes(&self) -> u64 {
        self.0.total_output_bytes()
    }

    #[flutter_rust_bridge::frb(sync)]
    pub fn blake3_hex(&self) -> String {
        self.0.blake3_hex()
    }

    #[flutter_rust_bridge::frb(sync)]
    pub fn next_wire_read_range(&self) -> Result<Option<WebWireByteRange>, S3nomiError> {
        self.0.next_wire_read_range()
    }

    pub fn push_wire_chunk(&self, wire_chunk: Vec<u8>) -> Result<Option<Vec<u8>>, S3nomiError> {
        self.0.push_wire_chunk(wire_chunk)
    }

    pub fn finish(&self) -> Result<(), S3nomiError> {
        self.0.finish()
    }
}

fn format_label_for_manifest(fmt: ManifestArchiveFormat) -> &'static str {
    match fmt {
        ManifestArchiveFormat::SealedV3 => "sealed_v3",
        ManifestArchiveFormat::PlainNdjson => "plain_ndjson",
        ManifestArchiveFormat::PlainJsonArray => "plain_json_array",
    }
}

fn suggested_manifest_filename(bucket: &str, fmt: RecoveryManifestExportFormat) -> String {
    let base = sanitize_download_filename(if bucket.trim().is_empty() {
        DEFAULT_OFFLINE_RECOVERY_BUCKET
    } else {
        bucket.trim()
    });
    match fmt {
        RecoveryManifestExportFormat::SealedV3 => format!("{base}.s3nomi-manifest.v3"),
        RecoveryManifestExportFormat::PlainNdjson => format!("{base}.manifest.ndjson"),
    }
}

fn resolve_recovery_bucket_name(raw_bucket: &str) -> Result<String, S3nomiError> {
    let clean = normalize_bucket_name(raw_bucket);
    let candidate = if clean.is_empty() {
        DEFAULT_OFFLINE_RECOVERY_BUCKET
    } else {
        clean
    };
    validate_bucket_name(candidate)?;
    Ok(candidate.to_string())
}

fn non_empty_normalized_bucket(raw: &str) -> Option<String> {
    let clean = normalize_bucket_name(raw);
    if clean.is_empty() {
        None
    } else {
        Some(clean.to_string())
    }
}

fn resolve_effective_recovery_bucket(
    explicit_bucket: &str,
    embedded_bucket: Option<&str>,
) -> Result<String, S3nomiError> {
    if !explicit_bucket.is_empty() {
        return Ok(explicit_bucket.to_string());
    }
    if let Some(emb) = embedded_bucket.filter(|b| !normalize_bucket_name(b).is_empty()) {
        return resolve_recovery_bucket_name(emb);
    }
    Ok(DEFAULT_OFFLINE_RECOVERY_BUCKET.to_string())
}

fn collect_recovery_entries_from_session(
    session: &S3nomiSession,
    target_bucket: &str,
    format: RecoveryManifestExportFormat,
) -> Result<Vec<ManifestEntry>, S3nomiError> {
    if matches!(format, RecoveryManifestExportFormat::PlainNdjson) {
        let _ = session_master_key_if_siv_needed(session)?;
    }
    let inner = session.read_inner();
    let encrypt_plain_keys = matches!(format, RecoveryManifestExportFormat::PlainNdjson)
        && inner.vault_auth.path_mode() == ProfilePathMode::Siv;
    let objs = inner.catalog.list_visible_objects_in_bucket(target_bucket);
    let mut out = Vec::with_capacity(objs.len());
    for obj in &objs {
        let Some(mut entry) = crate::transfer_engine::manifest_entry_from_object_metadata(obj)
        else {
            continue;
        };
        if let Some(coords) = inner
            .oob_state
            .lookup_recovery_coordinates(target_bucket, &entry.key)
            .or_else(|| {
                inner
                    .oob_state
                    .lookup_hydrated_coordinates(target_bucket, &entry.key)
            })
        {
            if !coords.etag.is_empty() {
                entry.etag = coords.etag;
            }
        }
        if encrypt_plain_keys {
            entry.key = resolve_wire_object_key_in_state(
                &inner.vault_auth,
                &inner.catalog,
                target_bucket,
                &entry.key,
                true,
                true,
            )?;
        }
        out.push(entry);
    }
    Ok(out)
}

impl S3nomiSession {
    /// Returns a snapshot of Out-of-Band P2P read routing counters (`oob_reads_completed`,
    /// `gateway_spooled_fallbacks`, `gateway_udp_blocked_fallbacks`) (`34.4`).
    #[flutter_rust_bridge::frb(sync)]
    pub fn get_oob_read_telemetry(&self) -> OobReadTelemetrySnapshot {
        let (oob, spooled, udp_blocked) = self.read_inner().oob_state.telemetry().snapshot();
        OobReadTelemetrySnapshot {
            oob_reads_completed: oob,
            gateway_spooled_fallbacks: spooled,
            gateway_udp_blocked_fallbacks: udp_blocked,
        }
    }

    #[flutter_rust_bridge::frb(sync)]
    pub fn reset_oob_read_telemetry(&self) {
        self.read_inner().oob_state.telemetry().reset();
    }

    /// Increments `gateway_udp_blocked_fallbacks` when `web/pkg-oob/` reports `OutOfBandUdpBlocked`
    /// on the browser `Window` event loop and falls back to `S3HttpClient` HTTP `Range` (`34.4`).
    #[flutter_rust_bridge::frb(sync)]
    pub fn record_web_udp_blocked_fallback(&self) {
        self.read_inner()
            .oob_state
            .telemetry()
            .record_gateway_udp_blocked_fallback();
    }

    /// Returns the validated custom Autonomi bootstrap multiaddr overrides configured on this session.
    #[flutter_rust_bridge::frb(sync)]
    pub fn get_custom_oob_bootstrap_seeds(&self) -> Vec<String> {
        self.read_inner()
            .oob_state
            .custom_bootstrap_seeds()
            .to_vec()
    }

    /// Validates and installs optional custom Autonomi bootstrap multiaddr overrides (QUIC on
    /// Native, certificate-pinned WebRTC Direct on Web), rejecting SSRF/link-local/IMDS and mixed
    /// loopback + public seed lists (`34.4`).
    #[flutter_rust_bridge::frb(sync)]
    pub fn set_custom_oob_bootstrap_seeds(
        &self,
        seeds: Vec<String>,
    ) -> Result<Vec<String>, S3nomiError> {
        let mut inner = self.write_inner();
        inner.oob_state.set_custom_bootstrap_seeds(seeds)?;
        Ok(inner.oob_state.custom_bootstrap_seeds().to_vec())
    }

    /// `true` when this session is mounted in Read-Only Offline Out-of-Band Recovery mode (`34.4`).
    #[flutter_rust_bridge::frb(sync)]
    pub fn is_oob_recovery_only(&self) -> bool {
        self.read_inner().oob_state.is_recovery_only()
    }

    /// `true` when this session is mounted in passphrase-free Raw Ciphertext Offline Recovery mode (`34.4`).
    #[flutter_rust_bridge::frb(sync)]
    pub fn is_oob_recovery_raw_only(&self) -> bool {
        self.read_inner().oob_state.is_recovery_raw_only()
    }

    /// Exits Read-Only Offline Out-of-Band Recovery mode, zeroizing any derived vault key and
    /// imported coordinate catalog in-place while restoring the pre-recovery disconnected gateway
    /// connection profile (`endpoint`, `tenant`, `bucket`, `access_key`, `secret_key` with
    /// `passphrase` cleared) (`34.4`).
    #[flutter_rust_bridge::frb(sync)]
    pub fn exit_offline_manifest_recovery(&self) {
        self.set_latest_commit_verification_disposition_internal(None);
        let mut inner = self.write_inner();
        inner.exit_recovery_and_restore_profile(true);
    }

    /// Resolves whether a Web Vault download should stream via `web/pkg-oob/` WebRTC Direct
    /// (`CommittedOob`), via object-blind `GET /_s3nomi/chunks/{xorname}` (`BlindGatewayChunks`),
    /// or fall back to HTTP `Range` (`GatewaySpooled` / `GatewayUdpBlocked`) (`34.4`).
    pub fn resolve_web_object_read_plan(
        &self,
        key: String,
        bucket: Option<String>,
        raw_ciphertext: bool,
    ) -> Result<WebObjectReadPlan, S3nomiError> {
        resolve_web_object_read_plan_for_session(self, &key, bucket, raw_ciphertext)
    }

    /// Fetches a single content-addressed encrypted Autonomi chunk via SigV4-authenticated
    /// `GET /_s3nomi/chunks/{xorname_hex}`, verifying size (`1..=4 MiB`) and BLAKE3 XorName hash.
    pub fn fetch_encrypted_autonomi_chunk(
        &self,
        xorname_hex: String,
    ) -> Result<Vec<u8>, S3nomiError> {
        let http_client = {
            let inner = self.read_inner();
            if inner.oob_state.is_recovery_only() {
                return Err(S3nomiError::out_of_band_udp_blocked(
                    "Blind gateway chunk fetches are unavailable in gateway-offline recovery mode",
                ));
            }
            inner.vault_auth.clone_http_client()
        };
        http_client.fetch_encrypted_autonomi_chunk(&xorname_hex)
    }

    /// Opens an opaque [`WebOobStreamProcessor`] keeping `master_key` in `Zeroizing` Rust memory
    /// while streaming `8 MiB` WebRTC Direct frames on Web (`34.4`).
    pub fn begin_web_oob_stream_processor(
        &self,
        key: String,
        bucket: Option<String>,
        total_wire_bytes: u64,
        raw_ciphertext: bool,
        expected_etag: Option<String>,
    ) -> Result<WebOobStreamProcessor, S3nomiError> {
        WebOobStreamProcessorCore::begin_for_session(
            self,
            &key,
            bucket,
            total_wire_bytes,
            raw_ciphertext,
            expected_etag,
        )
        .map(WebOobStreamProcessor)
    }

    /// Exports a bucket's committed Autonomi coordinate manifest (`.s3nomi-manifest.v3` or
    /// `.ndjson`) atomically to `target_path` via `O_NOFOLLOW` `0600` `AtomicPartFile` (`34.4`).
    pub fn export_bucket_recovery_manifest_to_path(
        &self,
        target_path: String,
        format: RecoveryManifestExportFormat,
        overwrite: bool,
        bucket: Option<String>,
    ) -> Result<RecoveryManifestExportResult, S3nomiError> {
        #[cfg(target_arch = "wasm32")]
        {
            let _ = (target_path, format, overwrite, bucket);
            Err(S3nomiError::internal(
                "Filesystem path manifest export is unavailable on Web; use exportBucketRecoveryManifestToBytes",
            ))
        }

        #[cfg(not(target_arch = "wasm32"))]
        {
            let archive_fmt = ManifestArchiveFormat::from(format);
            let (is_recovery, target_bucket, http_client_opt, cancel_flag, is_siv) = {
                let inner = self.read_inner();
                let tb = inner.catalog.resolve_target_bucket(bucket);
                if tb.trim().is_empty() {
                    return Err(S3nomiError::invalid_bucket_name(
                        "Select an active bucket before exporting a recovery manifest",
                    ));
                }
                validate_bucket_name(&tb)?;
                if matches!(format, RecoveryManifestExportFormat::SealedV3)
                    && !inner.vault_auth.has_vault_key_configured()
                {
                    return Err(S3nomiError::missing_vault_key(
                        "Vault passphrase is required to export a sealed .s3nomi-manifest.v3 archive (use PlainNdjson for passphrase-free raw ciphertext buckets)",
                    ));
                }
                let is_rec = inner.oob_state.is_recovery_only();
                let client = if is_rec {
                    None
                } else {
                    Some(inner.vault_auth.require_http_client_for_bucket(&tb)?)
                };
                let cancel = inner
                    .vault_auth
                    .clone_http_client_for_bucket(&tb)
                    .cancel_flag
                    .clone();
                let is_siv = inner.vault_auth.path_mode() == ProfilePathMode::Siv;
                (is_rec, tb, client, cancel, is_siv)
            };

            if !is_recovery {
                if let Some(ref http_client) = http_client_opt {
                    match export_remote_bucket_manifest_to_path_with_siv_decode(
                        http_client,
                        &target_bucket,
                        &ManifestQueryOptions::default(),
                        archive_fmt,
                        &target_path,
                        overwrite,
                        is_siv,
                        || self.derive_vault_key(),
                    ) {
                        Ok((saved_path, summary)) => {
                            let disp =
                                crate::fs_security::enforce_private_file_security_after_commit(
                                    std::path::Path::new(&saved_path),
                                )?;
                            self.record_private_save_acl_disposition(disp);
                            return Ok(RecoveryManifestExportResult {
                                saved_path,
                                exported_entries: summary.exported_entries as u64,
                                skipped_uncommitted_entries: summary.skipped_uncommitted_entries
                                    as u64,
                                archive_bytes_written: summary.archive_bytes_written,
                                sealed_v3: matches!(
                                    summary.format,
                                    ManifestArchiveFormat::SealedV3
                                ),
                            });
                        }
                        Err(remote_err) => {
                            // Propagate all auth, clock-skew, rate-limit, stream-interrupted, CORS,
                            // filesystem, cancellation, and transport errors immediately so a
                            // failed/partial remote query can NEVER silently produce an empty or
                            // truncated disaster-recovery archive. Local-catalog fallback is
                            // permitted strictly when the server returns `NotFound` (`404` on
                            // `/_s3nomi/manifest`, e.g. plain S3 or unmaterialized lazy bucket) AND
                            // the local catalog is uncapped and holds committed coordinates.
                            if remote_err.code != S3nomiErrorCode::NotFound
                                || self.is_active_bucket_ingest_capped()
                            {
                                return Err(remote_err);
                            }
                            let entries = collect_recovery_entries_from_session(
                                self,
                                &target_bucket,
                                format,
                            )?;
                            if entries.is_empty() {
                                return Err(remote_err);
                            }
                            let (saved_path, summary) = export_manifest_entries_to_path(
                                entries,
                                archive_fmt,
                                &target_path,
                                overwrite,
                                Some(cancel_flag.as_ref()),
                                || self.derive_vault_key(),
                            )?;
                            let disp =
                                crate::fs_security::enforce_private_file_security_after_commit(
                                    std::path::Path::new(&saved_path),
                                )?;
                            self.record_private_save_acl_disposition(disp);
                            return Ok(RecoveryManifestExportResult {
                                saved_path,
                                exported_entries: summary.exported_entries as u64,
                                skipped_uncommitted_entries: summary.skipped_uncommitted_entries
                                    as u64,
                                archive_bytes_written: summary.archive_bytes_written,
                                sealed_v3: matches!(
                                    summary.format,
                                    ManifestArchiveFormat::SealedV3
                                ),
                            });
                        }
                    }
                }
            }

            let entries = collect_recovery_entries_from_session(self, &target_bucket, format)?;
            let (saved_path, summary) = export_manifest_entries_to_path(
                entries,
                archive_fmt,
                &target_path,
                overwrite,
                Some(cancel_flag.as_ref()),
                || self.derive_vault_key(),
            )?;
            let disp = crate::fs_security::enforce_private_file_security_after_commit(
                std::path::Path::new(&saved_path),
            )?;
            self.record_private_save_acl_disposition(disp);
            Ok(RecoveryManifestExportResult {
                saved_path,
                exported_entries: summary.exported_entries as u64,
                skipped_uncommitted_entries: summary.skipped_uncommitted_entries as u64,
                archive_bytes_written: summary.archive_bytes_written,
                sealed_v3: matches!(summary.format, ManifestArchiveFormat::SealedV3),
            })
        }
    }

    /// Exports a bucket's committed Autonomi coordinate manifest into bounded memory bytes with a
    /// sanitized suggested filename (for Web FSA/`Blob`, Android SAF, and iOS share/save) (`34.4`).
    pub fn export_bucket_recovery_manifest_to_bytes(
        &self,
        format: RecoveryManifestExportFormat,
        bucket: Option<String>,
    ) -> Result<RecoveryManifestBytesExportResult, S3nomiError> {
        let archive_fmt = ManifestArchiveFormat::from(format);
        let (is_recovery, target_bucket, http_client_opt, cancel_flag, is_siv) = {
            let inner = self.read_inner();
            let tb = inner.catalog.resolve_target_bucket(bucket);
            if tb.trim().is_empty() {
                return Err(S3nomiError::invalid_bucket_name(
                    "Select an active bucket before exporting a recovery manifest",
                ));
            }
            validate_bucket_name(&tb)?;
            if matches!(format, RecoveryManifestExportFormat::SealedV3)
                && !inner.vault_auth.has_vault_key_configured()
            {
                return Err(S3nomiError::missing_vault_key(
                    "Vault passphrase is required to export a sealed .s3nomi-manifest.v3 archive (use PlainNdjson for passphrase-free raw ciphertext buckets)",
                ));
            }
            let is_rec = inner.oob_state.is_recovery_only();
            let client = if is_rec {
                None
            } else {
                Some(inner.vault_auth.require_http_client_for_bucket(&tb)?)
            };
            let cancel = inner
                .vault_auth
                .clone_http_client_for_bucket(&tb)
                .cancel_flag
                .clone();
            let is_siv = inner.vault_auth.path_mode() == ProfilePathMode::Siv;
            (is_rec, tb, client, cancel, is_siv)
        };

        let master_key_opt = match format {
            RecoveryManifestExportFormat::SealedV3 => {
                Some(Zeroizing::new(self.derive_vault_key()?))
            }
            RecoveryManifestExportFormat::PlainNdjson => None,
        };
        let suggested_filename = suggested_manifest_filename(&target_bucket, format);

        if !is_recovery {
            if let Some(ref http_client) = http_client_opt {
                match export_remote_bucket_manifest_to_bytes_with_siv_decode(
                    http_client,
                    &target_bucket,
                    &ManifestQueryOptions::default(),
                    archive_fmt,
                    master_key_opt.as_ref().map(|k| **k),
                    is_siv,
                ) {
                    Ok((archive_bytes, summary)) => {
                        return Ok(RecoveryManifestBytesExportResult {
                            archive_bytes,
                            suggested_filename,
                            exported_entries: summary.exported_entries as u64,
                            skipped_uncommitted_entries: summary.skipped_uncommitted_entries as u64,
                            sealed_v3: matches!(summary.format, ManifestArchiveFormat::SealedV3),
                        });
                    }
                    Err(remote_err) => {
                        if remote_err.code != S3nomiErrorCode::NotFound
                            || self.is_active_bucket_ingest_capped()
                        {
                            return Err(remote_err);
                        }
                        let entries =
                            collect_recovery_entries_from_session(self, &target_bucket, format)?;
                        if entries.is_empty() {
                            return Err(remote_err);
                        }
                        let (archive_bytes, summary) = export_manifest_entries_to_bytes(
                            entries,
                            archive_fmt,
                            master_key_opt.as_ref().map(|k| **k),
                            Some(cancel_flag.as_ref()),
                        )?;
                        return Ok(RecoveryManifestBytesExportResult {
                            archive_bytes,
                            suggested_filename,
                            exported_entries: summary.exported_entries as u64,
                            skipped_uncommitted_entries: summary.skipped_uncommitted_entries as u64,
                            sealed_v3: matches!(summary.format, ManifestArchiveFormat::SealedV3),
                        });
                    }
                }
            }
        }

        let entries = collect_recovery_entries_from_session(self, &target_bucket, format)?;
        let (archive_bytes, summary) = export_manifest_entries_to_bytes(
            entries,
            archive_fmt,
            master_key_opt.as_ref().map(|k| **k),
            Some(cancel_flag.as_ref()),
        )?;
        Ok(RecoveryManifestBytesExportResult {
            archive_bytes,
            suggested_filename,
            exported_entries: summary.exported_entries as u64,
            skipped_uncommitted_entries: summary.skipped_uncommitted_entries as u64,
            sealed_v3: matches!(summary.format, ManifestArchiveFormat::SealedV3),
        })
    }

    /// Imports an offline `.s3nomi-manifest.v3`, `.ndjson`, or `.json` coordinate archive from
    /// `archive_path` (`O_NOFOLLOW` + `(dev, ino)` verified) and mounts `BucketExplorerView` in a
    /// Read-Only Out-of-Band Autonomi Recovery session (`34.4`).
    ///
    /// Preserves non-empty `passphrase` verbatim (never trimming intentional leading/trailing
    /// whitespace) and derives Argon2id off the UI thread with zero locks held.
    pub fn mount_offline_manifest_recovery_from_path(
        &self,
        archive_path: String,
        bucket_name: String,
        tenant_id: String,
        passphrase: String,
        raw_ciphertext_only: bool,
    ) -> Result<OfflineManifestRecoverySummary, S3nomiError> {
        let passphrase_guard = Zeroizing::new(passphrase);

        #[cfg(target_arch = "wasm32")]
        {
            let _ = (
                archive_path,
                bucket_name,
                tenant_id,
                passphrase_guard,
                raw_ciphertext_only,
            );
            Err(S3nomiError::internal(
                "Filesystem path manifest import is unavailable on Web; use mountOfflineManifestRecoveryFromBytes",
            ))
        }

        #[cfg(not(target_arch = "wasm32"))]
        {
            let clean_bucket = resolve_recovery_bucket_name(&bucket_name)?;
            let clean_tenant = tenant_id.trim().to_string();
            let has_passphrase = !passphrase_guard.trim().is_empty();

            // Peek the first 4 bytes via `open_verified_regular_file_read` (`O_NOFOLLOW` +
            // `(dev, ino)`) BEFORE running 64 MiB Argon2id so invalid paths/symlinks fail fast and
            // `.s3nomi-manifest.v3` enforces `tenant_id` + `passphrase` even if `raw_ciphertext_only`
            // was toggled.
            let is_sealed_v3 = {
                use std::io::Read;
                let (mut probe_file, _) = crate::fs_security::open_verified_regular_file_read(
                    &archive_path,
                    crate::transfer_engine::MAX_OFFLINE_MANIFEST_ARCHIVE_BYTES,
                )?;
                let mut hdr = [0u8; 4];
                let n = probe_file.read(&mut hdr).unwrap_or(0);
                n == 4 && hdr == ENVELOPE_MAGIC_V3
            };

            let need_vault_key = is_sealed_v3 || !raw_ciphertext_only;
            let derived_key: Option<Zeroizing<[u8; 32]>> = if need_vault_key {
                if !has_passphrase {
                    return Err(S3nomiError::missing_vault_key(
                        "Vault passphrase is required to unseal .s3nomi-manifest.v3 or decrypt S3N\\x03 vault files",
                    ));
                }
                if clean_tenant.is_empty() {
                    return Err(S3nomiError::invalid_tenant_name(
                        "Tenant ID is required for domain-separated Argon2id key derivation",
                    ));
                }
                validate_tenant_name(&clean_tenant)?;
                // CRITICAL: Pass `passphrase_guard.as_str()` verbatim without `.trim()`!
                Some(Zeroizing::new(derive_key_from_passphrase_sync(
                    passphrase_guard.as_str(),
                    &clean_tenant,
                )?))
            } else {
                if !clean_tenant.is_empty() {
                    validate_tenant_name(&clean_tenant)?;
                }
                None
            };

            let imported = import_offline_manifest_from_path_in_bucket(
                &archive_path,
                derived_key.as_ref().map(|k| **k),
                Some(&clean_bucket),
                None,
                None,
            )?;
            let retain_key = if raw_ciphertext_only {
                None
            } else {
                derived_key
            };
            Ok(self.commit_mounted_offline_recovery(
                clean_bucket,
                clean_tenant,
                raw_ciphertext_only,
                retain_key,
                None,
                None,
                imported,
            ))
        }
    }

    /// Imports an offline `.s3nomi-manifest.v3`, `.ndjson`, or `.json` coordinate archive from
    /// memory bytes (zeroizing the input buffer before returning) and mounts `BucketExplorerView`
    /// in a Read-Only Out-of-Band Autonomi Recovery session (`34.4`).
    pub fn mount_offline_manifest_recovery_from_bytes(
        &self,
        archive_bytes: Vec<u8>,
        bucket_name: String,
        tenant_id: String,
        passphrase: String,
        raw_ciphertext_only: bool,
    ) -> Result<OfflineManifestRecoverySummary, S3nomiError> {
        let mut archive_guard = Zeroizing::new(archive_bytes);
        let passphrase_guard = Zeroizing::new(passphrase);

        let clean_bucket = resolve_recovery_bucket_name(&bucket_name)?;
        let clean_tenant = tenant_id.trim().to_string();
        let has_passphrase = !passphrase_guard.trim().is_empty();
        let is_sealed_v3 = archive_guard.len() >= 4 && archive_guard[..4] == ENVELOPE_MAGIC_V3;

        let need_vault_key = is_sealed_v3 || !raw_ciphertext_only;
        let derived_key: Option<Zeroizing<[u8; 32]>> = if need_vault_key {
            if !has_passphrase {
                archive_guard.zeroize();
                return Err(S3nomiError::missing_vault_key(
                    "Vault passphrase is required to unseal .s3nomi-manifest.v3 or decrypt S3N\\x03 vault files",
                ));
            }
            if clean_tenant.is_empty() {
                archive_guard.zeroize();
                return Err(S3nomiError::invalid_tenant_name(
                    "Tenant ID is required for domain-separated Argon2id key derivation",
                ));
            }
            validate_tenant_name(&clean_tenant)?;
            // CRITICAL: Pass `passphrase_guard.as_str()` verbatim without `.trim()`!
            Some(Zeroizing::new(derive_key_from_passphrase_sync(
                passphrase_guard.as_str(),
                &clean_tenant,
            )?))
        } else {
            if !clean_tenant.is_empty() {
                validate_tenant_name(&clean_tenant)?;
            }
            None
        };

        let import_res = import_offline_manifest_from_bytes_in_bucket(
            &archive_guard,
            derived_key.as_ref().map(|k| **k),
            Some(&clean_bucket),
            None,
            None,
        );
        archive_guard.zeroize();
        let imported = import_res?;

        let retain_key = if raw_ciphertext_only {
            None
        } else {
            derived_key
        };
        Ok(self.commit_mounted_offline_recovery(
            clean_bucket,
            clean_tenant,
            raw_ciphertext_only,
            retain_key,
            None,
            None,
            imported,
        ))
    }

    #[allow(clippy::too_many_arguments)]
    #[flutter_rust_bridge::frb(ignore)]
    fn commit_mounted_offline_recovery(
        &self,
        clean_bucket: String,
        clean_tenant: String,
        raw_ciphertext_only: bool,
        derived_key: Option<Zeroizing<[u8; 32]>>,
        preferred_path_mode: Option<ProfilePathMode>,
        sealable_credentials: Option<crate::session_core::RecoverySealableCredentials>,
        mut imported: ImportedOfflineManifest,
    ) -> OfflineManifestRecoverySummary {
        let format_label = format_label_for_manifest(imported.archive_format).to_string();
        let object_count = imported.objects.len() as u64;
        let skipped_uncommitted_count = imported.skipped_uncommitted_count as u64;
        let ingest_capped = imported.ingest_capped;

        let effective_path_mode = if imported.detected_siv_keys {
            ProfilePathMode::Siv
        } else if imported.archive_format != ManifestArchiveFormat::SealedV3 {
            ProfilePathMode::Cleartext
        } else {
            preferred_path_mode.unwrap_or(ProfilePathMode::Siv)
        };
        let objects = std::mem::take(&mut imported.objects);
        let coordinates_by_key = std::mem::take(&mut imported.coordinates_by_key);
        let raw_wire_overrides = std::mem::take(&mut imported.raw_wire_key_overrides);

        let mut inner = self.write_inner();
        let mut pre_recovery_cfg = inner
            .oob_state
            .take_pre_recovery_config()
            .unwrap_or_else(|| inner.vault_auth.config().clone());
        pre_recovery_cfg.passphrase.zeroize();
        pre_recovery_cfg.passphrase.clear();
        inner.vault_auth.forget_credentials();
        inner.catalog.clear_all();
        inner.quota.reset(false);

        let recovery_tenant = if raw_ciphertext_only {
            String::new()
        } else {
            clean_tenant
        };
        let resolved_seal_creds = if raw_ciphertext_only {
            None
        } else {
            sealable_credentials.or_else(|| {
                if !recovery_tenant.is_empty()
                    && pre_recovery_cfg.tenant.trim() == recovery_tenant
                    && !pre_recovery_cfg.endpoint.trim().is_empty()
                    && !pre_recovery_cfg.access_key.trim().is_empty()
                    && !pre_recovery_cfg.secret_key.is_empty()
                {
                    Some(crate::session_core::RecoverySealableCredentials {
                        endpoint: pre_recovery_cfg.endpoint.trim().to_string(),
                        access_key: pre_recovery_cfg.access_key.trim().to_string(),
                        secret_key: pre_recovery_cfg.secret_key.clone(),
                        vault_key: None,
                    })
                } else {
                    None
                }
            })
        };
        let recovery_cfg = ConnectionConfig {
            endpoint: String::new(),
            bucket: clean_bucket.clone(),
            access_key: String::new(),
            secret_key: String::new(),
            tenant: recovery_tenant,
            passphrase: String::new(),
        };
        inner.vault_auth.apply_updated_config(
            recovery_cfg,
            ConfigChangeDiff {
                context_changed: true,
                credentials_changed: true,
                secret_key_changed: true,
                next_derived_key: derived_key,
                next_keyless_vault_key: None,
            },
        );
        inner.vault_auth.set_path_mode(effective_path_mode);

        inner.catalog.register_and_activate_bucket(&clean_bucket);
        if effective_path_mode == ProfilePathMode::Siv
            && imported.archive_format != ManifestArchiveFormat::SealedV3
            && imported.detected_siv_keys
        {
            for (logical_key, wire_key) in raw_wire_overrides {
                inner
                    .catalog
                    .record_raw_wire_key_override(&clean_bucket, &logical_key, wire_key);
            }
        }
        inner.upsert_objects(&clean_bucket, objects);
        inner
            .catalog
            .mark_active_bucket_ingest_capped(ingest_capped);
        inner.oob_state.enter_recovery_mode(
            raw_ciphertext_only,
            format_label.clone(),
            &clean_bucket,
            coordinates_by_key,
            Some(pre_recovery_cfg),
        );
        inner
            .oob_state
            .set_recovery_sealable_credentials(resolved_seal_creds);

        OfflineManifestRecoverySummary {
            bucket: clean_bucket,
            object_count,
            skipped_uncommitted_count,
            archive_format: format_label,
            raw_ciphertext_only,
            ingest_capped,
        }
    }

    /// Keyless/passphrase-unified offline Read-Only Recovery mount from a local path (`O_NOFOLLOW`) (`33.1`).
    ///
    /// Accepts any of the five recovery key sources in [`OfflineRecoveryKeyMaterial`] and automatically
    /// unseals both `master_key`-sealed `.s3nomi-manifest.v3` archives and `K_rec`-sealed Guardian
    /// manifest sidecars (or `.s3nomi-guardian-kit` JSON bundles).
    pub fn mount_offline_manifest_recovery_with_material_from_path(
        &self,
        archive_path: String,
        bucket_name: String,
        tenant_id: String,
        mut material: OfflineRecoveryKeyMaterial,
        raw_ciphertext_only: bool,
    ) -> Result<OfflineManifestRecoverySummary, S3nomiError> {
        #[cfg(target_arch = "wasm32")]
        {
            let _ = (
                archive_path,
                bucket_name,
                tenant_id,
                &mut material,
                raw_ciphertext_only,
            );
            material.zeroize();
            Err(S3nomiError::internal(
                "Filesystem path manifest import is unavailable on Web; use mountOfflineManifestRecoveryWithMaterialFromBytes",
            ))
        }

        #[cfg(not(target_arch = "wasm32"))]
        {
            use std::io::Read;
            let explicit_bucket = normalize_bucket_name(&bucket_name).to_string();
            if !explicit_bucket.is_empty() {
                validate_bucket_name(&explicit_bucket)?;
            }
            let clean_tenant = tenant_id.trim().to_string();
            let trimmed_path = archive_path.trim();
            if trimmed_path.is_empty() {
                if !material.guardian_share_inputs.is_empty() {
                    let res = self.mount_offline_manifest_recovery_with_material_from_bytes(
                        Vec::new(),
                        explicit_bucket,
                        clean_tenant,
                        material,
                        raw_ciphertext_only,
                    );
                    return res;
                }
                material.zeroize();
                return Err(S3nomiError::filesystem_security(
                    "Offline recovery archive path cannot be empty",
                ));
            }

            let (file_len, hdr, is_sealed_v3, maybe_json) = {
                let (probe_file, file_len) = crate::fs_security::open_verified_regular_file_read(
                    trimmed_path,
                    MAX_OFFLINE_MANIFEST_ARCHIVE_BYTES,
                )?;
                let mut hdr_buf = [0u8; 32];
                let n = (&probe_file).take(32).read(&mut hdr_buf).unwrap_or(0);
                let slice = &hdr_buf[..n];
                let is_v3 = n >= 4 && slice[..4] == ENVELOPE_MAGIC_V3;
                let starts_brace = slice
                    .iter()
                    .copied()
                    .find(|b| !b.is_ascii_whitespace())
                    .is_some_and(|b| b == b'{');
                (file_len, n, is_v3, starts_brace)
            };
            let _ = hdr;

            let need_vault_key = is_sealed_v3 || !raw_ciphertext_only;
            let resolved = resolve_offline_material(&material, &clean_tenant, need_vault_key);
            material.zeroize();
            let resolved = resolved?;

            let (
                clean_bucket,
                effective_tenant,
                imported,
                retain_key,
                preferred_path_mode,
                sealable_credentials,
            ) = match resolved {
                ResolvedOfflineMaterial::Guardian {
                    effective_tenant,
                    embedded_bucket,
                    master_key,
                    fallback_vk_key,
                    k_rec,
                    preferred_path_mode,
                    sealable_credentials,
                    ..
                } => {
                    let clean_bucket = resolve_effective_recovery_bucket(
                        &explicit_bucket,
                        embedded_bucket.as_deref(),
                    )?;
                    let (imp, used_key) = if maybe_json
                        && file_len <= crate::guardian_recovery::MAX_GUARDIAN_KIT_JSON_BYTES as u64
                    {
                        let (mut kit_file, _) =
                            crate::fs_security::open_verified_regular_file_read(
                                trimmed_path,
                                crate::guardian_recovery::MAX_GUARDIAN_KIT_JSON_BYTES as u64,
                            )?;
                        let mut raw_json = Zeroizing::new(Vec::new());
                        kit_file.read_to_end(&mut raw_json).map_err(|e| {
                            S3nomiError::filesystem_security(format!(
                                "Failed reading guardian kit archive '{trimmed_path}': {e}"
                            ))
                        })?;
                        import_guardian_archive_bytes(
                            &raw_json,
                            Some(&clean_bucket),
                            *master_key,
                            fallback_vk_key.as_deref().copied(),
                            &k_rec,
                            &[],
                        )?
                    } else if is_sealed_v3
                        && file_len
                            <= (crate::guardian_recovery::MAX_GUARDIAN_MANIFEST_BYTES
                                + ENVELOPE_HEADER_LEN
                                + 256) as u64
                    {
                        let (mut stream_file, _) =
                            crate::fs_security::open_verified_regular_file_read(
                                trimmed_path,
                                MAX_OFFLINE_MANIFEST_ARCHIVE_BYTES,
                            )?;
                        let mut unsealed_inner = Zeroizing::new(Vec::new());
                        if crate::guardian_recovery::unseal_manifest_reader_from_guardian_set(
                            &k_rec,
                            &mut stream_file,
                            &mut *unsealed_inner,
                            Some(file_len),
                        )
                        .is_ok()
                        {
                            import_manifest_bytes_with_fallback(
                                &unsealed_inner,
                                Some(&clean_bucket),
                                *master_key,
                                fallback_vk_key.as_deref().copied(),
                            )?
                        } else {
                            import_manifest_path_with_fallback(
                                trimmed_path,
                                Some(&clean_bucket),
                                *master_key,
                                fallback_vk_key.as_deref().copied(),
                            )?
                        }
                    } else {
                        import_manifest_path_with_fallback(
                            trimmed_path,
                            Some(&clean_bucket),
                            *master_key,
                            fallback_vk_key.as_deref().copied(),
                        )?
                    };
                    let keep = if raw_ciphertext_only {
                        None
                    } else {
                        Some(used_key)
                    };
                    (
                        clean_bucket,
                        effective_tenant,
                        imp,
                        keep,
                        preferred_path_mode,
                        sealable_credentials,
                    )
                }
                ResolvedOfflineMaterial::Direct {
                    effective_tenant,
                    embedded_bucket,
                    master_key,
                    preferred_path_mode,
                    sealable_credentials,
                } => {
                    let clean_bucket = resolve_effective_recovery_bucket(
                        &explicit_bucket,
                        embedded_bucket.as_deref(),
                    )?;
                    let imported = import_offline_manifest_from_path_in_bucket(
                        trimmed_path,
                        Some(*master_key),
                        Some(&clean_bucket),
                        None,
                        None,
                    )?;
                    let keep = if raw_ciphertext_only {
                        None
                    } else {
                        Some(master_key)
                    };
                    (
                        clean_bucket,
                        effective_tenant,
                        imported,
                        keep,
                        preferred_path_mode,
                        sealable_credentials,
                    )
                }
                ResolvedOfflineMaterial::NoneProvided { effective_tenant } => {
                    let clean_bucket = resolve_effective_recovery_bucket(&explicit_bucket, None)?;
                    let imported = import_offline_manifest_from_path_in_bucket(
                        trimmed_path,
                        None,
                        Some(&clean_bucket),
                        None,
                        None,
                    )?;
                    (clean_bucket, effective_tenant, imported, None, None, None)
                }
            };

            Ok(self.commit_mounted_offline_recovery(
                clean_bucket,
                effective_tenant,
                raw_ciphertext_only,
                retain_key,
                preferred_path_mode,
                sealable_credentials,
                imported,
            ))
        }
    }

    /// Keyless/passphrase-unified offline Read-Only Recovery mount from memory bytes (`33.1`).
    ///
    /// Supports all five unlock credential forms in [`OfflineRecoveryKeyMaterial`] and automatically
    /// handles `master_key`-sealed `.s3nomi-manifest.v3` archives, `K_rec`-sealed guardian manifest
    /// sidecars, and `.s3nomi-guardian-kit` JSON payloads. Zeroizes input buffers on return/error.
    pub fn mount_offline_manifest_recovery_with_material_from_bytes(
        &self,
        archive_bytes: Vec<u8>,
        bucket_name: String,
        tenant_id: String,
        mut material: OfflineRecoveryKeyMaterial,
        raw_ciphertext_only: bool,
    ) -> Result<OfflineManifestRecoverySummary, S3nomiError> {
        let mut archive_guard = Zeroizing::new(archive_bytes);
        let explicit_bucket = normalize_bucket_name(&bucket_name).to_string();
        if !explicit_bucket.is_empty() {
            if let Err(e) = validate_bucket_name(&explicit_bucket) {
                archive_guard.zeroize();
                material.zeroize();
                return Err(e);
            }
        }
        let clean_tenant = tenant_id.trim().to_string();

        let is_sealed_v3 = archive_guard.len() >= 4 && archive_guard[..4] == ENVELOPE_MAGIC_V3;
        let has_sidecar_guardian = !material.guardian_share_inputs.is_empty();
        let need_vault_key = is_sealed_v3 || !raw_ciphertext_only || has_sidecar_guardian;

        let resolved = resolve_offline_material(&material, &clean_tenant, need_vault_key);
        material.zeroize();
        let resolved = match resolved {
            Ok(r) => r,
            Err(e) => {
                archive_guard.zeroize();
                return Err(e);
            }
        };

        let (
            clean_bucket,
            effective_tenant,
            imported,
            retain_key,
            preferred_path_mode,
            sealable_credentials,
        ) = match resolved {
            ResolvedOfflineMaterial::Guardian {
                effective_tenant,
                embedded_bucket,
                master_key,
                fallback_vk_key,
                k_rec,
                sidecar_manifests,
                preferred_path_mode,
                sealable_credentials,
            } => {
                let clean_bucket = match resolve_effective_recovery_bucket(
                    &explicit_bucket,
                    embedded_bucket.as_deref(),
                ) {
                    Ok(b) => b,
                    Err(e) => {
                        archive_guard.zeroize();
                        return Err(e);
                    }
                };
                let res = import_guardian_archive_bytes(
                    &archive_guard,
                    Some(&clean_bucket),
                    *master_key,
                    fallback_vk_key.as_deref().copied(),
                    &k_rec,
                    &sidecar_manifests,
                );
                archive_guard.zeroize();
                let (imp, used_key) = res?;
                let keep = if raw_ciphertext_only {
                    None
                } else {
                    Some(used_key)
                };
                (
                    clean_bucket,
                    effective_tenant,
                    imp,
                    keep,
                    preferred_path_mode,
                    sealable_credentials,
                )
            }
            ResolvedOfflineMaterial::Direct {
                effective_tenant,
                embedded_bucket,
                master_key,
                preferred_path_mode,
                sealable_credentials,
            } => {
                let clean_bucket = match resolve_effective_recovery_bucket(
                    &explicit_bucket,
                    embedded_bucket.as_deref(),
                ) {
                    Ok(b) => b,
                    Err(e) => {
                        archive_guard.zeroize();
                        return Err(e);
                    }
                };
                let res = import_offline_manifest_from_bytes_in_bucket(
                    &archive_guard,
                    Some(*master_key),
                    Some(&clean_bucket),
                    None,
                    None,
                );
                archive_guard.zeroize();
                let imported = res?;
                let keep = if raw_ciphertext_only {
                    None
                } else {
                    Some(master_key)
                };
                (
                    clean_bucket,
                    effective_tenant,
                    imported,
                    keep,
                    preferred_path_mode,
                    sealable_credentials,
                )
            }
            ResolvedOfflineMaterial::NoneProvided { effective_tenant } => {
                let clean_bucket = match resolve_effective_recovery_bucket(&explicit_bucket, None) {
                    Ok(b) => b,
                    Err(e) => {
                        archive_guard.zeroize();
                        return Err(e);
                    }
                };
                let res = import_offline_manifest_from_bytes_in_bucket(
                    &archive_guard,
                    None,
                    Some(&clean_bucket),
                    None,
                    None,
                );
                archive_guard.zeroize();
                let imported = res?;
                (clean_bucket, effective_tenant, imported, None, None, None)
            }
        };

        Ok(self.commit_mounted_offline_recovery(
            clean_bucket,
            effective_tenant,
            raw_ciphertext_only,
            retain_key,
            preferred_path_mode,
            sealable_credentials,
            imported,
        ))
    }

    /// CLI/internal helper: mounts an offline manifest from a verified path using an already-derived
    /// 256-bit `master_key` (avoiding redundant 64 MiB Argon2id after `.s3nomi-profile.v3` unlock) (`33.2`).
    #[flutter_rust_bridge::frb(ignore)]
    pub fn mount_offline_manifest_recovery_with_prederived_key_from_path(
        &self,
        archive_path: String,
        bucket_name: String,
        tenant_id: String,
        master_key: [u8; 32],
        preferred_path_mode: Option<ProfilePathMode>,
        raw_ciphertext_only: bool,
    ) -> Result<OfflineManifestRecoverySummary, S3nomiError> {
        let mut mk_guard = Zeroizing::new(master_key);
        #[cfg(target_arch = "wasm32")]
        {
            let _ = (
                archive_path,
                bucket_name,
                tenant_id,
                &mut mk_guard,
                preferred_path_mode,
                raw_ciphertext_only,
            );
            Err(S3nomiError::internal(
                "Filesystem path manifest import is unavailable on Web",
            ))
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            let clean_bucket = resolve_recovery_bucket_name(&bucket_name)?;
            let clean_tenant = tenant_id.trim().to_string();
            if !clean_tenant.is_empty() {
                validate_tenant_name(&clean_tenant)?;
            }
            let imported = import_offline_manifest_from_path_in_bucket(
                archive_path.trim(),
                Some(*mk_guard),
                Some(&clean_bucket),
                None,
                None,
            )?;
            let retain_key = if raw_ciphertext_only {
                mk_guard.zeroize();
                None
            } else {
                Some(mk_guard)
            };
            Ok(self.commit_mounted_offline_recovery(
                clean_bucket,
                clean_tenant,
                raw_ciphertext_only,
                retain_key,
                preferred_path_mode,
                None,
                imported,
            ))
        }
    }

    /// CLI/internal helper: mounts an offline manifest from memory bytes using an already-derived
    /// 256-bit `master_key` (`33.2`).
    #[flutter_rust_bridge::frb(ignore)]
    pub fn mount_offline_manifest_recovery_with_prederived_key_from_bytes(
        &self,
        archive_bytes: Vec<u8>,
        bucket_name: String,
        tenant_id: String,
        master_key: [u8; 32],
        preferred_path_mode: Option<ProfilePathMode>,
        raw_ciphertext_only: bool,
    ) -> Result<OfflineManifestRecoverySummary, S3nomiError> {
        let mut archive_guard = Zeroizing::new(archive_bytes);
        let mut mk_guard = Zeroizing::new(master_key);
        let clean_bucket = resolve_recovery_bucket_name(&bucket_name)?;
        let clean_tenant = tenant_id.trim().to_string();
        if !clean_tenant.is_empty() {
            validate_tenant_name(&clean_tenant)?;
        }
        let imported = import_offline_manifest_from_bytes_in_bucket(
            &archive_guard,
            Some(*mk_guard),
            Some(&clean_bucket),
            None,
            None,
        );
        archive_guard.zeroize();
        let imported = imported?;
        let retain_key = if raw_ciphertext_only {
            mk_guard.zeroize();
            None
        } else {
            Some(mk_guard)
        };
        Ok(self.commit_mounted_offline_recovery(
            clean_bucket,
            clean_tenant,
            raw_ciphertext_only,
            retain_key,
            preferred_path_mode,
            None,
            imported,
        ))
    }
}

enum ResolvedOfflineMaterial {
    Guardian {
        effective_tenant: String,
        embedded_bucket: Option<String>,
        master_key: Zeroizing<[u8; 32]>,
        fallback_vk_key: Option<Zeroizing<[u8; 32]>>,
        k_rec: Zeroizing<[u8; 32]>,
        sidecar_manifests: Vec<Vec<u8>>,
        preferred_path_mode: Option<ProfilePathMode>,
        sealable_credentials: Option<crate::session_core::RecoverySealableCredentials>,
    },
    Direct {
        effective_tenant: String,
        embedded_bucket: Option<String>,
        master_key: Zeroizing<[u8; 32]>,
        preferred_path_mode: Option<ProfilePathMode>,
        sealable_credentials: Option<crate::session_core::RecoverySealableCredentials>,
    },
    NoneProvided {
        effective_tenant: String,
    },
}

fn non_empty_sealable_creds(
    endpoint: &str,
    access_key: &str,
    secret_key: &str,
    vault_key: Option<[u8; 32]>,
) -> Option<crate::session_core::RecoverySealableCredentials> {
    let ep = endpoint.trim();
    let ak = access_key.trim();
    if ep.is_empty() || ak.is_empty() || secret_key.is_empty() {
        return None;
    }
    Some(crate::session_core::RecoverySealableCredentials {
        endpoint: ep.to_string(),
        access_key: ak.to_string(),
        secret_key: secret_key.to_string(),
        vault_key,
    })
}

fn resolve_offline_material(
    material: &OfflineRecoveryKeyMaterial,
    clean_tenant: &str,
    need_vault_key: bool,
) -> Result<ResolvedOfflineMaterial, S3nomiError> {
    if !material.guardian_share_inputs.is_empty() {
        let mut cards = Vec::with_capacity(material.guardian_share_inputs.len());
        let mut sidecars = Vec::new();
        for raw in &material.guardian_share_inputs {
            let (card, opt_manifest) = decode_guardian_share_or_kit_input(raw)?;
            cards.push(card);
            if let Some(m) = opt_manifest {
                sidecars.push(m);
            }
        }
        let (claim, k_rec) = crate::guardian_recovery::combine_guardian_shares(&cards)?;
        if !clean_tenant.is_empty() && clean_tenant != claim.tenant.trim() {
            return Err(S3nomiError::vault_tenant_mismatch(format!(
                "Guardian shares belong to tenant '{}', not '{clean_tenant}'",
                claim.tenant
            )));
        }
        let effective_tenant = if clean_tenant.is_empty() {
            claim.tenant.trim().to_string()
        } else {
            clean_tenant.to_string()
        };
        let fallback_vk_key = if !effective_tenant.is_empty() {
            Some(Zeroizing::new(derive_master_key_from_vault_key(
                &claim.vault_key,
                &effective_tenant,
            )?))
        } else {
            None
        };
        let pm = match claim.path_mode {
            crate::guardian_recovery::GuardianPathMode::Siv => ProfilePathMode::Siv,
            crate::guardian_recovery::GuardianPathMode::Cleartext => ProfilePathMode::Cleartext,
        };
        let sealable_credentials = non_empty_sealable_creds(
            &claim.endpoint,
            &claim.access_key,
            &claim.secret_key,
            claim.keyless_vault_key.or(Some(claim.vault_key)),
        );
        return Ok(ResolvedOfflineMaterial::Guardian {
            effective_tenant,
            embedded_bucket: non_empty_normalized_bucket(&claim.bucket),
            master_key: Zeroizing::new(claim.vault_key),
            fallback_vk_key,
            k_rec,
            sidecar_manifests: sidecars,
            preferred_path_mode: Some(pm),
            sealable_credentials,
        });
    }

    if !material.sealed_profile_bytes.is_empty() {
        if clean_tenant.is_empty() {
            return Err(S3nomiError::invalid_tenant_name(
                "Tenant ID is required to unseal .s3nomi-profile.v3 for offline recovery",
            ));
        }
        validate_tenant_name(clean_tenant)?;
        let unsealed = unseal_profile_bytes(
            &material.sealed_profile_bytes,
            &material.local_profile_passphrase,
            clean_tenant,
            None,
            None,
        )?;
        let sealable_credentials = non_empty_sealable_creds(
            &unsealed.payload.endpoint,
            &unsealed.payload.access_key,
            &unsealed.payload.secret_key,
            unsealed.payload.vault_key,
        );
        return Ok(ResolvedOfflineMaterial::Direct {
            effective_tenant: unsealed.payload.tenant.clone(),
            embedded_bucket: non_empty_normalized_bucket(&unsealed.payload.bucket),
            master_key: Zeroizing::new(unsealed.payload.master_key),
            preferred_path_mode: Some(unsealed.payload.path_mode),
            sealable_credentials,
        });
    }

    #[cfg(not(target_arch = "wasm32"))]
    if material.kit_or_token_bytes.is_empty()
        && material.bip39_phrase.trim().is_empty()
        && material.passphrase.trim().is_empty()
        && !material.local_profile_passphrase.trim().is_empty()
    {
        if clean_tenant.is_empty() {
            return Err(S3nomiError::invalid_tenant_name(
                "Tenant ID is required to unseal .s3nomi-profile.v3 for offline recovery",
            ));
        }
        validate_tenant_name(clean_tenant)?;
        let default_target = crate::fs_security::resolve_default_sealed_profile_path()?;
        let profile_bytes = crate::fs_security::read_sealed_profile_bytes(&default_target)?;
        let unsealed = unseal_profile_bytes(
            &profile_bytes,
            &material.local_profile_passphrase,
            clean_tenant,
            None,
            None,
        )?;
        let sealable_credentials = non_empty_sealable_creds(
            &unsealed.payload.endpoint,
            &unsealed.payload.access_key,
            &unsealed.payload.secret_key,
            unsealed.payload.vault_key,
        );
        return Ok(ResolvedOfflineMaterial::Direct {
            effective_tenant: unsealed.payload.tenant.clone(),
            embedded_bucket: non_empty_normalized_bucket(&unsealed.payload.bucket),
            master_key: Zeroizing::new(unsealed.payload.master_key),
            preferred_path_mode: Some(unsealed.payload.path_mode),
            sealable_credentials,
        });
    }

    if !material.kit_or_token_bytes.is_empty() {
        let kit = ParsedRecoveryKitV1::parse_bytes(&material.kit_or_token_bytes)?;
        let vk = kit.vault_key.ok_or_else(|| {
            S3nomiError::missing_vault_key(
                "Offline recovery requires a Complete Recovery Kit (\"claim\") containing vault key (vk)",
            )
        })?;
        if !clean_tenant.is_empty() && clean_tenant != kit.tenant.trim() {
            return Err(S3nomiError::vault_tenant_mismatch(format!(
                "Recovery kit belongs to tenant '{}', not '{clean_tenant}'",
                kit.tenant
            )));
        }
        let effective_tenant = if clean_tenant.is_empty() {
            kit.tenant.trim().to_string()
        } else {
            clean_tenant.to_string()
        };
        let master_key = Zeroizing::new(derive_master_key_from_vault_key(&vk, &effective_tenant)?);
        let sealable_credentials =
            non_empty_sealable_creds(&kit.endpoint, &kit.access_key, &kit.secret_key, Some(vk));
        return Ok(ResolvedOfflineMaterial::Direct {
            effective_tenant,
            embedded_bucket: non_empty_normalized_bucket(&kit.bucket),
            master_key,
            preferred_path_mode: Some(kit.path_mode),
            sealable_credentials,
        });
    }

    if !material.bip39_phrase.trim().is_empty() {
        if clean_tenant.is_empty() {
            return Err(S3nomiError::invalid_tenant_name(
                "Tenant ID is required with 24-word BIP-39 phrase for domain-separated key derivation",
            ));
        }
        validate_tenant_name(clean_tenant)?;
        let vk = decode_bip39_24_words(&material.bip39_phrase)?;
        let master_key = Zeroizing::new(derive_master_key_from_vault_key(&vk, clean_tenant)?);
        return Ok(ResolvedOfflineMaterial::Direct {
            effective_tenant: clean_tenant.to_string(),
            embedded_bucket: None,
            master_key,
            preferred_path_mode: Some(ProfilePathMode::Siv),
            sealable_credentials: None,
        });
    }

    if !material.passphrase.trim().is_empty() {
        if clean_tenant.is_empty() {
            return Err(S3nomiError::invalid_tenant_name(
                "Tenant ID is required for domain-separated Argon2id key derivation",
            ));
        }
        validate_tenant_name(clean_tenant)?;
        // CRITICAL: Pass `material.passphrase.as_str()` verbatim without `.trim()`!
        let master_key = Zeroizing::new(derive_key_from_passphrase_sync(
            material.passphrase.as_str(),
            clean_tenant,
        )?);
        return Ok(ResolvedOfflineMaterial::Direct {
            effective_tenant: clean_tenant.to_string(),
            embedded_bucket: None,
            master_key,
            preferred_path_mode: None,
            sealable_credentials: None,
        });
    }

    if need_vault_key {
        return Err(S3nomiError::missing_vault_key(
            "Passphrase, Recovery Kit, BIP-39 phrase, Sealed Profile, or Guardian Shares required to unseal .s3nomi-manifest.v3 or decrypt S3N\\x03 vault files",
        ));
    }
    if !clean_tenant.is_empty() {
        validate_tenant_name(clean_tenant)?;
    }
    Ok(ResolvedOfflineMaterial::NoneProvided {
        effective_tenant: clean_tenant.to_string(),
    })
}

fn import_manifest_bytes_with_fallback(
    bytes: &[u8],
    bucket_hint: Option<&str>,
    primary_key: [u8; 32],
    fallback_vk_key: Option<[u8; 32]>,
) -> Result<(ImportedOfflineManifest, Zeroizing<[u8; 32]>), S3nomiError> {
    match import_offline_manifest_from_bytes_in_bucket(
        bytes,
        Some(primary_key),
        bucket_hint,
        None,
        None,
    ) {
        Ok(imp) => Ok((imp, Zeroizing::new(primary_key))),
        Err(err)
            if matches!(
                err.code,
                S3nomiErrorCode::AeadDecryptionFailed | S3nomiErrorCode::VaultPassphraseMismatch
            ) =>
        {
            if let Some(fb) = fallback_vk_key {
                let imp = import_offline_manifest_from_bytes_in_bucket(
                    bytes,
                    Some(fb),
                    bucket_hint,
                    None,
                    None,
                )?;
                return Ok((imp, Zeroizing::new(fb)));
            }
            Err(err)
        }
        Err(err) => Err(err),
    }
}

#[cfg(not(target_arch = "wasm32"))]
fn import_manifest_path_with_fallback(
    path: &str,
    bucket_hint: Option<&str>,
    primary_key: [u8; 32],
    fallback_vk_key: Option<[u8; 32]>,
) -> Result<(ImportedOfflineManifest, Zeroizing<[u8; 32]>), S3nomiError> {
    match import_offline_manifest_from_path_in_bucket(
        path,
        Some(primary_key),
        bucket_hint,
        None,
        None,
    ) {
        Ok(imp) => Ok((imp, Zeroizing::new(primary_key))),
        Err(err)
            if matches!(
                err.code,
                S3nomiErrorCode::AeadDecryptionFailed | S3nomiErrorCode::VaultPassphraseMismatch
            ) =>
        {
            if let Some(fb) = fallback_vk_key {
                let imp = import_offline_manifest_from_path_in_bucket(
                    path,
                    Some(fb),
                    bucket_hint,
                    None,
                    None,
                )?;
                return Ok((imp, Zeroizing::new(fb)));
            }
            Err(err)
        }
        Err(err) => Err(err),
    }
}

fn import_guardian_archive_bytes(
    archive_bytes: &[u8],
    bucket_hint: Option<&str>,
    master_key: [u8; 32],
    fallback_vk_key: Option<[u8; 32]>,
    k_rec: &[u8; 32],
    sidecar_manifests: &[Vec<u8>],
) -> Result<(ImportedOfflineManifest, Zeroizing<[u8; 32]>), S3nomiError> {
    let source_wire: Zeroizing<Vec<u8>> = if archive_bytes.is_empty() {
        let Some(sidecar) = sidecar_manifests.first() else {
            return Err(S3nomiError::missing_vault_key(
                "No offline manifest archive or embedded Guardian sealed_manifest_b64 was provided",
            ));
        };
        crate::guardian_recovery::unseal_manifest_from_guardian_set(k_rec, sidecar)?
    } else if archive_bytes
        .iter()
        .copied()
        .find(|b| !b.is_ascii_whitespace())
        .is_some_and(|b| b == b'{')
    {
        match crate::guardian_recovery::GuardianKitFileV1::from_json_bytes(archive_bytes) {
            Ok(kit) => {
                let (_card, opt_manifest) = kit.decode_and_verify()?;
                let Some(sealed) = opt_manifest else {
                    return Err(S3nomiError::guardian_share_corrupt(
                        "Guardian kit JSON does not include sealed_manifest_b64",
                    ));
                };
                crate::guardian_recovery::unseal_manifest_from_guardian_set(k_rec, &sealed)?
            }
            Err(kit_err) => {
                // Allow plain `.manifest.ndjson` archives (whose lines also start with `{`)
                // when mounted with Guardian shares, preserving `kit_err` if neither matches.
                return import_manifest_bytes_with_fallback(
                    archive_bytes,
                    bucket_hint,
                    master_key,
                    fallback_vk_key,
                )
                .map_err(|_| kit_err);
            }
        }
    } else if archive_bytes.len() >= 4 && archive_bytes[..4] == ENVELOPE_MAGIC_V3 {
        if let Ok(inner) =
            crate::guardian_recovery::unseal_manifest_from_guardian_set(k_rec, archive_bytes)
        {
            inner
        } else {
            return import_manifest_bytes_with_fallback(
                archive_bytes,
                bucket_hint,
                master_key,
                fallback_vk_key,
            );
        }
    } else {
        return import_manifest_bytes_with_fallback(
            archive_bytes,
            bucket_hint,
            master_key,
            fallback_vk_key,
        );
    };

    import_manifest_bytes_with_fallback(&source_wire, bucket_hint, master_key, fallback_vk_key)
}
