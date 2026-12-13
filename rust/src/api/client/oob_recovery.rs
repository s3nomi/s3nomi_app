//! Thin `#[frb]` FFI facade for Out-of-Band Autonomi P2P telemetry, custom bootstrap multiaddr
//! overrides, Web Vault OOB frame decryption/passthrough, `.s3nomi-manifest.v3` / `.ndjson`
//! Recovery Manifest Export, and Read-Only Gateway-Offline Sovereign Recovery (`34.4`).

use super::config::{validate_bucket_name, ConnectionConfig};
use super::session::S3nomiSession;
use crate::crypto_v3::{derive_key_from_passphrase_sync, ENVELOPE_MAGIC_V3};
use crate::errors::{S3nomiError, S3nomiErrorCode};
use crate::s3_client::{ManifestEntry, ManifestQueryOptions};
use crate::s3_utils::{normalize_bucket_name, sanitize_download_filename, validate_tenant_name};
use crate::session_core::ConfigChangeDiff;
use crate::transfer_engine::{
    export_manifest_entries_to_bytes, export_remote_bucket_manifest_to_bytes,
    import_offline_manifest_from_bytes, resolve_web_object_read_plan_for_session,
    ImportedOfflineManifest, ManifestArchiveFormat, WebOobStreamProcessorCore,
};
#[cfg(not(target_arch = "wasm32"))]
use crate::transfer_engine::{
    export_manifest_entries_to_path, export_remote_bucket_manifest_to_path,
    import_offline_manifest_from_path,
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

fn collect_recovery_entries_from_session(
    session: &S3nomiSession,
    target_bucket: &str,
) -> Vec<ManifestEntry> {
    let inner = session.read_inner();
    let objs = inner.catalog.list_visible_objects_in_bucket(target_bucket);
    objs.iter()
        .filter_map(|obj| {
            let mut entry = crate::transfer_engine::manifest_entry_from_object_metadata(obj)?;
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
            Some(entry)
        })
        .collect()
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
    /// (`CommittedOob`) or fall back to HTTP `Range` (`GatewaySpooled` / `GatewayUdpBlocked`) (`34.4`).
    pub fn resolve_web_object_read_plan(
        &self,
        key: String,
        bucket: Option<String>,
        raw_ciphertext: bool,
    ) -> Result<WebObjectReadPlan, S3nomiError> {
        resolve_web_object_read_plan_for_session(self, &key, bucket, raw_ciphertext)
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
            let (is_recovery, target_bucket, http_client_opt, cancel_flag) = {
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
                (is_rec, tb, client, cancel)
            };

            if !is_recovery {
                if let Some(ref http_client) = http_client_opt {
                    match export_remote_bucket_manifest_to_path(
                        http_client,
                        &target_bucket,
                        &ManifestQueryOptions::default(),
                        archive_fmt,
                        &target_path,
                        overwrite,
                        || self.derive_vault_key(),
                    ) {
                        Ok((saved_path, summary)) => {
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
                            let entries =
                                collect_recovery_entries_from_session(self, &target_bucket);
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

            let entries = collect_recovery_entries_from_session(self, &target_bucket);
            let (saved_path, summary) = export_manifest_entries_to_path(
                entries,
                archive_fmt,
                &target_path,
                overwrite,
                Some(cancel_flag.as_ref()),
                || self.derive_vault_key(),
            )?;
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
        let (is_recovery, target_bucket, http_client_opt, cancel_flag) = {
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
            (is_rec, tb, client, cancel)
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
                match export_remote_bucket_manifest_to_bytes(
                    http_client,
                    &target_bucket,
                    &ManifestQueryOptions::default(),
                    archive_fmt,
                    master_key_opt.as_ref().map(|k| **k),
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
                        let entries = collect_recovery_entries_from_session(self, &target_bucket);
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

        let entries = collect_recovery_entries_from_session(self, &target_bucket);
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

            let imported = import_offline_manifest_from_path(
                &archive_path,
                derived_key.as_ref().map(|k| **k),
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

        let import_res = import_offline_manifest_from_bytes(
            &archive_guard,
            derived_key.as_ref().map(|k| **k),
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
            imported,
        ))
    }

    #[flutter_rust_bridge::frb(ignore)]
    fn commit_mounted_offline_recovery(
        &self,
        clean_bucket: String,
        clean_tenant: String,
        raw_ciphertext_only: bool,
        derived_key: Option<Zeroizing<[u8; 32]>>,
        imported: ImportedOfflineManifest,
    ) -> OfflineManifestRecoverySummary {
        let format_label = format_label_for_manifest(imported.archive_format).to_string();
        let object_count = imported.objects.len() as u64;
        let skipped_uncommitted_count = imported.skipped_uncommitted_count as u64;
        let ingest_capped = imported.ingest_capped;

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

        let recovery_cfg = ConnectionConfig {
            endpoint: String::new(),
            bucket: clean_bucket.clone(),
            access_key: String::new(),
            secret_key: String::new(),
            tenant: if raw_ciphertext_only {
                String::new()
            } else {
                clean_tenant
            },
            passphrase: String::new(),
        };
        inner.vault_auth.apply_updated_config(
            recovery_cfg,
            ConfigChangeDiff {
                context_changed: true,
                secret_key_changed: true,
                next_derived_key: derived_key,
            },
        );

        inner.catalog.register_and_activate_bucket(&clean_bucket);
        inner.upsert_objects(&clean_bucket, imported.objects);
        inner
            .catalog
            .mark_active_bucket_ingest_capped(ingest_capped);
        inner.oob_state.enter_recovery_mode(
            raw_ciphertext_only,
            format_label.clone(),
            &clean_bucket,
            imported.coordinates_by_key,
            Some(pre_recovery_cfg),
        );

        OfflineManifestRecoverySummary {
            bucket: clean_bucket,
            object_count,
            skipped_uncommitted_count,
            archive_format: format_label,
            raw_ciphertext_only,
            ingest_capped,
        }
    }
}
