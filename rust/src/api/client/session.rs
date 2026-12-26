use super::config::{
    validate_bucket_name, AccountNoticeItem, AppColorPreset, AppDesignSystem,
    AppScreenLayoutPreference, AppScreenMode, AppThemeMode, BucketVaultStatus,
    BucketVersioningMode, CommitVerificationDisposition, ConnectionConfig,
    ExportedRecoveryKitBundle, GuardianQuorumProgress, HeldGuardianShareInfo,
    MaintenanceWindowStatus, MintedGuardianSetSummary, ObjectPathEncryptionMode,
    PairingConsumeOutcome, StagedApkUpdateReport, StartedPairingCodeInfo, UnlockedProfileSummary,
    UpdateCheckReport, VaultUnlockPosture,
};
use super::local_server::{
    get_platform_downloads_dir, shutdown_and_cleanup_local_server, stop_local_s3nomi_gateway,
    stop_local_server_preserving_data, LocalServerInfo,
};
use super::metrics::{
    parse_metrics_response_for_tenant, ConnectionStatus, ObjectMetadata, S3FolderListing,
    StorageQuotaInfo,
};
use super::oob_recovery::{OfflineManifestRecoverySummary, RecoveryManifestExportResult};
use super::transfers::{for_each_gateway_object_page, GatewayListSource};
use crate::errors::S3nomiError;
use crate::fs_security::validate_downloads_dir_path;
use crate::local_profile::kit_codec::validate_s3_credential_pair;
use crate::local_profile::{
    compute_vault_fingerprint, seal_profile_bytes, unseal_profile_bytes, KitMode,
    ParsedRecoveryKitV1, ProfilePathMode, SealedProfilePayload, COMPILED_SECURITY_EPOCH,
};
use crate::s3_client::S3HttpClient;
use crate::s3_utils::{
    ensure_endpoint_secure_transport, is_empty_or_slash_only_key, is_reserved_vault_sentinel_key,
    normalize_bucket_name, normalize_object_key, reject_reserved_vault_sentinel_key,
    validate_tenant_name,
};
use crate::session_core::{
    probe_or_init_bucket_vault_remote, BucketCatalogStore, KeyDerivationPrep, QuotaTracker,
    SessionOobState, UiPreferences, VaultAuthState,
};
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex, RwLock, RwLockReadGuard, RwLockWriteGuard};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// Result of the network phase of a gateway sync, applied to the session afterwards.
#[derive(Debug, Clone, Default)]
pub struct GatewaySnapshot {
    pub buckets: Vec<String>,
    pub objects: Vec<ObjectMetadata>,
    /// True only when `objects` is the complete, successfully fetched remote listing
    /// (so objects absent from it may be pruned locally).
    pub objects_listed: bool,
    pub datamap_updates: Vec<ObjectMetadata>,
    pub tenant_used_bytes: Option<u64>,
    pub tenant_quota_bytes: Option<u64>,
    pub tenant_monthly_used_bytes: Option<u64>,
    pub tenant_monthly_quota_bytes: Option<u64>,
    pub pending_uploads: Option<u64>,
    pub spool_used_bytes: Option<u64>,
    pub spool_max_bytes: Option<u64>,
}

/// Summary of an orphaned S3 multipart upload cleanup pass (`31.5`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MultipartCleanupResult {
    pub listed_count: u64,
    pub aborted_count: u64,
    pub skipped_active_count: u64,
    pub skipped_recent_count: u64,
    pub failed_count: u64,
}

/// Pre-signed `DELETE` request metadata for best-effort browser unload multipart aborts (`31.5`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SignedAbortRequest {
    pub url: String,
    pub headers: Vec<(String, String)>,
}

/// Newly minted zero-knowledge share link (`https://<origin>/s/<share_id>#<capsule_key>`) (`35.3`).
///
/// Derives `Zeroize, ZeroizeOnDrop, Default` and redacts `#<capsule_key>` in `fmt::Debug`.
#[derive(Clone, Default, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct CreatedShareLink {
    pub share_id: String,
    pub bucket: String,
    pub key: String,
    pub share_url: String,
    pub deep_link_url: String,
    pub created_at_ms: u64,
    pub expires_at_ms: Option<u64>,
    pub max_opens: Option<u64>,
    pub is_raw_ciphertext: bool,
    pub has_verified_blake3_etag: bool,
    pub display_filename: Option<String>,
    pub output_size_bytes: u64,
}

impl std::fmt::Debug for CreatedShareLink {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let redacted_share =
            crate::api::client::diagnostics::redact_diagnostic_text(self.share_url.clone());
        let redacted_deep =
            crate::api::client::diagnostics::redact_diagnostic_text(self.deep_link_url.clone());
        f.debug_struct("CreatedShareLink")
            .field("share_id", &self.share_id)
            .field("bucket", &self.bucket)
            .field("key", &self.key)
            .field("share_url", &redacted_share)
            .field("deep_link_url", &redacted_deep)
            .field("created_at_ms", &self.created_at_ms)
            .field("expires_at_ms", &self.expires_at_ms)
            .field("max_opens", &self.max_opens)
            .field("is_raw_ciphertext", &self.is_raw_ciphertext)
            .field("has_verified_blake3_etag", &self.has_verified_blake3_etag)
            .field("has_display_filename", &self.display_filename.is_some())
            .field("output_size_bytes", &self.output_size_bytes)
            .finish()
    }
}

/// Active share link entry returned by `list_object_share_links` (`35.3`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ShareLinkListItem {
    pub share_id: String,
    pub bucket: String,
    pub key: String,
    pub created_at_ms: u64,
    pub expires_at_ms: Option<u64>,
    pub max_opens: Option<u64>,
    pub open_count: u64,
    pub admin_disabled: bool,
}

/// Outcome returned after downloading and decrypting/verifying a shared link via native P2P QUIC (`35.3`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ReceivedShareDownloadResult {
    pub saved_path: String,
    pub share_id: String,
    pub display_filename: Option<String>,
    pub wire_bytes_read: u64,
    pub output_bytes_written: u64,
    pub is_raw_ciphertext: bool,
    pub verified_blake3_etag: bool,
}

/// Opaque handle holding an unsealed `S3S\x01` share capsule strictly inside `Zeroizing` Rust
/// memory so the 256-bit `payload_key` and `autonomi://` `DataMap` never enter the Dart GC heap (`35.3`).
#[flutter_rust_bridge::frb(opaque)]
pub struct OpenedShareLink {
    #[cfg(not(target_arch = "wasm32"))]
    handle: std::sync::Mutex<Option<std::sync::Arc<crate::share_links::UnsealedShareHandle>>>,
    share_id: String,
    share_origin: String,
    display_filename: Option<String>,
    suggested_filename: String,
    output_size_bytes: u64,
    wire_size_bytes: u64,
    expires_at_ms: Option<u64>,
    is_raw_ciphertext: bool,
    has_verified_blake3_etag: bool,
}

impl Zeroize for OpenedShareLink {
    fn zeroize(&mut self) {
        #[cfg(not(target_arch = "wasm32"))]
        {
            if let Ok(mut guard) = self.handle.lock() {
                *guard = None;
            }
        }
        self.share_id.zeroize();
        self.share_origin.zeroize();
        if let Some(ref mut name) = self.display_filename {
            name.zeroize();
        }
        self.display_filename = None;
        self.suggested_filename.zeroize();
        self.output_size_bytes = 0;
        self.wire_size_bytes = 0;
        self.expires_at_ms = None;
        self.is_raw_ciphertext = false;
        self.has_verified_blake3_etag = false;
    }
}

impl Drop for OpenedShareLink {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for OpenedShareLink {}

impl std::fmt::Debug for OpenedShareLink {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OpenedShareLink")
            .field("share_id", &self.share_id)
            .field("share_origin", &self.share_origin)
            .field("has_display_filename", &self.display_filename.is_some())
            .field("output_size_bytes", &self.output_size_bytes)
            .field("wire_size_bytes", &self.wire_size_bytes)
            .field("expires_at_ms", &self.expires_at_ms)
            .field("is_raw_ciphertext", &self.is_raw_ciphertext)
            .field("has_verified_blake3_etag", &self.has_verified_blake3_etag)
            .finish()
    }
}

impl OpenedShareLink {
    #[flutter_rust_bridge::frb(sync)]
    pub fn share_id(&self) -> String {
        self.share_id.clone()
    }

    #[flutter_rust_bridge::frb(sync)]
    pub fn share_origin(&self) -> String {
        self.share_origin.clone()
    }

    #[flutter_rust_bridge::frb(sync)]
    pub fn display_filename(&self) -> Option<String> {
        self.display_filename.clone()
    }

    #[flutter_rust_bridge::frb(sync)]
    pub fn suggested_filename(&self) -> String {
        self.suggested_filename.clone()
    }

    #[flutter_rust_bridge::frb(sync)]
    pub fn output_size_bytes(&self) -> u64 {
        self.output_size_bytes
    }

    #[flutter_rust_bridge::frb(sync)]
    pub fn wire_size_bytes(&self) -> u64 {
        self.wire_size_bytes
    }

    #[flutter_rust_bridge::frb(sync)]
    pub fn expires_at_ms(&self) -> Option<u64> {
        self.expires_at_ms
    }

    #[flutter_rust_bridge::frb(sync)]
    pub fn is_raw_ciphertext(&self) -> bool {
        self.is_raw_ciphertext
    }

    #[flutter_rust_bridge::frb(sync)]
    pub fn has_verified_blake3_etag(&self) -> bool {
        self.has_verified_blake3_etag
    }

    #[flutter_rust_bridge::frb(sync)]
    pub fn close(&self) {
        #[cfg(not(target_arch = "wasm32"))]
        {
            let taken = {
                let mut guard = self.handle.lock().unwrap_or_else(|e| e.into_inner());
                guard.take()
            };
            drop(taken);
        }
    }
}

/// Opaque handle holding an active `SLOT4-SAS4-PIN4` hybrid `X-Wing` pairing session strictly
/// inside zeroizing Rust memory (`33.2.2`, `40.2.2`).
#[flutter_rust_bridge::frb(opaque)]
pub struct PairingRelayHandle {
    active: Mutex<Option<crate::claim_pairing::ActivePairingSession>>,
    pending_rotate_kit: Mutex<Option<crate::local_profile::ParsedRecoveryKitV1>>,
    info: StartedPairingCodeInfo,
}

impl Zeroize for PairingRelayHandle {
    fn zeroize(&mut self) {
        if let Ok(mut guard) = self.active.lock() {
            *guard = None;
        }
        if let Ok(mut guard) = self.pending_rotate_kit.lock() {
            *guard = None;
        }
        self.info.formatted_code.zeroize();
        self.info.slot_id.zeroize();
        self.info.site_origin.zeroize();
        self.info.expires_in_secs = 0;
    }
}

impl Drop for PairingRelayHandle {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for PairingRelayHandle {}

impl std::fmt::Debug for PairingRelayHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PairingRelayHandle")
            .field("slot_id", &self.info.slot_id)
            .field("site_origin", &self.info.site_origin)
            .field("expires_in_secs", &self.info.expires_in_secs)
            .field("formatted_code", &"***REDACTED***")
            .field(
                "active",
                &self.active.lock().ok().is_some_and(|g| g.is_some()),
            )
            .finish()
    }
}

impl PairingRelayHandle {
    #[flutter_rust_bridge::frb(sync)]
    pub fn info(&self) -> StartedPairingCodeInfo {
        self.info.clone()
    }

    #[flutter_rust_bridge::frb(sync)]
    pub fn close(&self) {
        let taken = {
            let mut guard = self.active.lock().unwrap_or_else(|e| e.into_inner());
            guard.take()
        };
        let taken_kit = {
            let mut guard = self
                .pending_rotate_kit
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            guard.take()
        };
        drop(taken);
        drop(taken_kit);
    }
}

struct MintedGuardianSetInternal {
    minted: crate::guardian_recovery::MintedGuardianSetV1,
    sealed_manifest_bytes: Option<Zeroizing<Vec<u8>>>,
}

impl Zeroize for MintedGuardianSetInternal {
    fn zeroize(&mut self) {
        self.minted.zeroize();
        if let Some(mut manifest) = self.sealed_manifest_bytes.take() {
            manifest.zeroize();
        }
    }
}

impl Drop for MintedGuardianSetInternal {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for MintedGuardianSetInternal {}

/// Opaque handle holding a freshly minted `T`-of-`N` `S3G\x01` Family Guardian share set (and
/// optional `K_rec`-sealed `.s3nomi-manifest.v3` snapshot) strictly inside `ZeroizeOnDrop` Rust
/// memory so shares and `K_rec` never enter the Dart GC heap (`40.2`).
#[flutter_rust_bridge::frb(opaque)]
pub struct MintedGuardianSetHandle {
    inner: Mutex<Option<MintedGuardianSetInternal>>,
    summary: MintedGuardianSetSummary,
    last_save_non_persistent_acl: std::sync::atomic::AtomicBool,
}

impl Zeroize for MintedGuardianSetHandle {
    fn zeroize(&mut self) {
        if let Ok(mut guard) = self.inner.lock() {
            if let Some(mut internal) = guard.take() {
                internal.zeroize();
            }
        }
        self.summary.set_badge.zeroize();
        self.summary.threshold = 0;
        self.summary.total = 0;
        self.summary.includes_manifest_snapshot = false;
        self.summary.manifest_object_count = 0;
        self.last_save_non_persistent_acl
            .store(false, std::sync::atomic::Ordering::Release);
    }
}

impl Drop for MintedGuardianSetHandle {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for MintedGuardianSetHandle {}

impl std::fmt::Debug for MintedGuardianSetHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MintedGuardianSetHandle")
            .field("summary", &self.summary)
            .field(
                "active",
                &self.inner.lock().ok().is_some_and(|g| g.is_some()),
            )
            .finish()
    }
}

impl MintedGuardianSetHandle {
    fn with_card_and_manifest<T>(
        &self,
        share_index: u8,
        f: impl FnOnce(
            &crate::guardian_recovery::GuardianShareCardV1,
            Option<&[u8]>,
        ) -> Result<T, S3nomiError>,
    ) -> Result<T, S3nomiError> {
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let Some(ref internal) = *guard else {
            return Err(S3nomiError::guardian_share_corrupt(
                "Minted guardian set handle has already been closed or scrubbed",
            ));
        };
        let card = internal
            .minted
            .shares
            .iter()
            .find(|c| c.share_index == share_index)
            .ok_or_else(|| {
                S3nomiError::guardian_share_corrupt(format!(
                    "Guardian share index #{share_index} not found in set {} (expected 1..={})",
                    internal.minted.set_badge, internal.minted.total
                ))
            })?;
        let manifest_slice = internal.sealed_manifest_bytes.as_deref().map(Vec::as_slice);
        f(card, manifest_slice)
    }

    #[flutter_rust_bridge::frb(sync)]
    pub fn summary(&self) -> MintedGuardianSetSummary {
        self.summary.clone()
    }

    /// Returns `true` when the most recent `save_share_*_to_path` export on this handle landed on
    /// a `FAT32`/`exFAT` or other non-ACL volume (`PrivateAclDisposition::NonPersistentAclVolume`) (`42.1`).
    #[flutter_rust_bridge::frb(sync)]
    pub fn last_save_non_persistent_acl_volume(&self) -> bool {
        self.last_save_non_persistent_acl
            .load(std::sync::atomic::Ordering::Acquire)
    }

    /// Renders a printable `21:1` WCAG 2.1 AAA SVG Fridge Safety Sheet for `share_index` (`1..=total`)
    /// containing zero plaintext `tid`, `bkt`, `ep`, `ak`, `sk`, or `vk` (`40.2`).
    #[flutter_rust_bridge::frb(sync)]
    pub fn render_share_fridge_safety_sheet_svg(
        &self,
        share_index: u8,
    ) -> Result<String, S3nomiError> {
        self.with_card_and_manifest(share_index, |card, _| {
            crate::guardian_recovery::render_guardian_fridge_sheet_svg(card)
        })
    }

    /// Renders an unbranded `"Wall Art / Plain Matrix"` printable `21:1` WCAG 2.1 AAA SVG sheet
    /// (`180mm x 240mm`, `160x160 mm` centered QR with zero text, labels, URLs, or app markers)
    /// for `share_index` (`1..=total`).
    #[flutter_rust_bridge::frb(sync)]
    pub fn render_share_plain_matrix_sheet_svg(
        &self,
        share_index: u8,
    ) -> Result<String, S3nomiError> {
        self.with_card_and_manifest(share_index, |card, _| {
            crate::guardian_recovery::render_guardian_plain_matrix_svg(card)
        })
    }

    /// Renders a compact `21:1` unbranded inline SVG QR code for `share_index` (`1..=total`).
    #[flutter_rust_bridge::frb(sync)]
    pub fn render_share_qr_svg(&self, share_index: u8) -> Result<String, S3nomiError> {
        self.with_card_and_manifest(share_index, |card, _| {
            let mut svg_guard = crate::claim_pairing::render_claim_qr_svg(&card.qr_uri, "QR Code")?;
            Ok(std::mem::take(&mut *svg_guard))
        })
    }

    /// Exports `share_index` (`1..=total`) either as `.s3nomi-guardian-kit` JSON (when
    /// `include_manifest_if_available` is `true` and a `K_rec`-sealed manifest was minted) or as
    /// a raw `S3G\x01` `.s3nomi-guardian` binary frame (`40.2`).
    pub fn export_share_file_bytes(
        &self,
        share_index: u8,
        include_manifest_if_available: bool,
    ) -> Result<Vec<u8>, S3nomiError> {
        self.with_card_and_manifest(share_index, |card, opt_manifest| {
            if include_manifest_if_available {
                if let Some(sm) = opt_manifest {
                    let kit =
                        crate::guardian_recovery::GuardianKitFileV1::from_card_and_optional_manifest(
                            card,
                            Some(sm),
                        )?;
                    let mut json_bytes = kit.to_json_bytes()?;
                    return Ok(std::mem::take(&mut *json_bytes));
                }
            }
            Ok(card.wire.clone())
        })
    }

    #[cfg(not(target_arch = "wasm32"))]
    fn save_private_svg_to_path(
        &self,
        svg: Zeroizing<String>,
        target_path: &str,
        overwrite: bool,
        sheet_label: &str,
    ) -> Result<String, S3nomiError> {
        use std::io::Write;
        let trimmed = target_path.trim();
        if trimmed.is_empty() {
            return Err(S3nomiError::filesystem_security(format!(
                "{sheet_label} destination path cannot be empty"
            )));
        }
        let resolved_target =
            crate::fs_security::validate_and_prepare_download_target(trimmed, overwrite)?;
        let file_path = std::path::Path::new(trimmed);
        let parent_dir = resolved_target
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| std::path::Path::new("."));
        let mut part_file =
            crate::fs_security::AtomicPartFile::create_sibling(parent_dir, file_path)?;
        part_file
            .file_mut()?
            .write_all(svg.as_bytes())
            .map_err(|e| {
                S3nomiError::filesystem_security(format!(
                    "Failed writing {sheet_label} '{}': {e}",
                    resolved_target.display()
                ))
            })?;
        part_file.sync_and_close()?;
        part_file.commit_to_target(&resolved_target, file_path, overwrite)?;
        let disp =
            crate::fs_security::enforce_private_file_security_after_commit(&resolved_target)?;
        self.last_save_non_persistent_acl.store(
            disp == crate::fs_security::PrivateAclDisposition::NonPersistentAclVolume,
            std::sync::atomic::Ordering::Release,
        );
        Ok(resolved_target.to_string_lossy().to_string())
    }

    /// Writes `share_index`'s printable `21:1` WCAG 2.1 AAA SVG Fridge Safety Sheet atomically
    /// to `target_path` with `0600` `O_NOFOLLOW` protections (`AtomicPartFile`, `sync_all`) (`40.2`).
    pub fn save_share_fridge_safety_sheet_svg_to_path(
        &self,
        share_index: u8,
        target_path: String,
        overwrite: bool,
    ) -> Result<String, S3nomiError> {
        #[cfg(target_arch = "wasm32")]
        {
            let _ = (share_index, target_path, overwrite);
            Err(S3nomiError::internal(
                "Local guardian safety sheet file export is unavailable in browser WASM",
            ))
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            if target_path.trim().is_empty() {
                return Err(S3nomiError::filesystem_security(
                    "Guardian safety sheet destination path cannot be empty",
                ));
            }
            let svg = Zeroizing::new(self.render_share_fridge_safety_sheet_svg(share_index)?);
            self.save_private_svg_to_path(svg, &target_path, overwrite, "guardian safety sheet")
        }
    }

    /// Writes `share_index`'s unbranded plain-matrix `21:1` WCAG 2.1 AAA SVG sheet atomically
    /// to `target_path` with `0600` `O_NOFOLLOW` protections (`AtomicPartFile`, `sync_all`),
    /// post-commit private ACL enforcement, and `last_save_non_persistent_acl_volume` tracking.
    pub fn save_share_plain_matrix_sheet_svg_to_path(
        &self,
        share_index: u8,
        target_path: String,
        overwrite: bool,
    ) -> Result<String, S3nomiError> {
        #[cfg(target_arch = "wasm32")]
        {
            let _ = (share_index, target_path, overwrite);
            Err(S3nomiError::internal(
                "Local guardian plain-matrix sheet file export is unavailable in browser WASM",
            ))
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            if target_path.trim().is_empty() {
                return Err(S3nomiError::filesystem_security(
                    "Guardian plain-matrix sheet destination path cannot be empty",
                ));
            }
            let svg = Zeroizing::new(self.render_share_plain_matrix_sheet_svg(share_index)?);
            self.save_private_svg_to_path(
                svg,
                &target_path,
                overwrite,
                "guardian plain-matrix sheet",
            )
        }
    }

    /// Writes `share_index` (`1..=total`) atomically to `target_path` with `0600` `O_NOFOLLOW`
    /// protections (`AtomicPartFile`, `sync_all`) (`40.2`).
    pub fn save_share_file_to_path(
        &self,
        share_index: u8,
        target_path: String,
        include_manifest_if_available: bool,
        overwrite: bool,
    ) -> Result<String, S3nomiError> {
        #[cfg(target_arch = "wasm32")]
        {
            let _ = (
                share_index,
                target_path,
                include_manifest_if_available,
                overwrite,
            );
            Err(S3nomiError::internal(
                "Local guardian share file export is unavailable in browser WASM",
            ))
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            use std::io::Write;
            let trimmed = target_path.trim();
            if trimmed.is_empty() {
                return Err(S3nomiError::filesystem_security(
                    "Guardian share destination path cannot be empty",
                ));
            }
            let bytes = Zeroizing::new(
                self.export_share_file_bytes(share_index, include_manifest_if_available)?,
            );
            let resolved_target =
                crate::fs_security::validate_and_prepare_download_target(trimmed, overwrite)?;
            let file_path = std::path::Path::new(trimmed);
            let parent_dir = resolved_target
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or_else(|| std::path::Path::new("."));
            let mut part_file =
                crate::fs_security::AtomicPartFile::create_sibling(parent_dir, file_path)?;
            part_file.file_mut()?.write_all(&bytes).map_err(|e| {
                S3nomiError::filesystem_security(format!(
                    "Failed writing guardian share file '{}': {e}",
                    resolved_target.display()
                ))
            })?;
            part_file.sync_and_close()?;
            part_file.commit_to_target(&resolved_target, file_path, overwrite)?;
            let disp =
                crate::fs_security::enforce_private_file_security_after_commit(&resolved_target)?;
            self.last_save_non_persistent_acl.store(
                disp == crate::fs_security::PrivateAclDisposition::NonPersistentAclVolume,
                std::sync::atomic::Ordering::Release,
            );
            Ok(resolved_target.to_string_lossy().to_string())
        }
    }

    #[flutter_rust_bridge::frb(sync)]
    pub fn close(&self) {
        let taken = {
            let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            guard.take()
        };
        drop(taken);
    }
}

pub(crate) struct SessionQrScanRollbackCheckpoint {
    pub(crate) catalog: BucketCatalogStore,
    pub(crate) quota: QuotaTracker,
    pub(crate) oob_state: SessionOobState,
}

impl Zeroize for SessionQrScanRollbackCheckpoint {
    fn zeroize(&mut self) {
        self.oob_state.clear_hydrated_coordinates();
        self.oob_state.zeroize();
        self.catalog.clear_all();
    }
}

impl Drop for SessionQrScanRollbackCheckpoint {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for SessionQrScanRollbackCheckpoint {}

pub(crate) struct S3nomiSessionInner {
    pub(crate) vault_auth: VaultAuthState,
    pub(crate) catalog: BucketCatalogStore,
    pub(crate) quota: QuotaTracker,
    pub(crate) oob_state: SessionOobState,
    pub(crate) qr_scan_checkpoint: Option<SessionQrScanRollbackCheckpoint>,
    pub(crate) spawned_server: Option<LocalServerInfo>,
    pub(crate) fast_mode: bool,
    /// Optional session-scoped writable Downloads directory override checked before
    /// the process-global `get_platform_downloads_dir()` fallback (`30.4`).
    pub(crate) downloads_dir_override: Option<String>,
    /// Transient wire-key overrides collected by `GatewayListSource` during paged S3
    /// listings and drained per page into `catalog` inside `apply_object_page` (`33.2.3`).
    pub(crate) pending_list_wire_overrides: super::transfers::WireKeyOverrideMap,
}

impl Zeroize for S3nomiSessionInner {
    fn zeroize(&mut self) {
        if let Some(mut cp) = self.qr_scan_checkpoint.take() {
            cp.zeroize();
        }
        self.vault_auth.zeroize();
        self.oob_state.zeroize();
        if let Some(srv) = self.spawned_server.as_mut() {
            srv.zeroize();
        }
        if let Ok(mut pending) = self.pending_list_wire_overrides.lock() {
            pending.clear();
        }
    }
}

#[flutter_rust_bridge::frb(opaque)]
pub struct S3nomiSession {
    pub(super) inner: RwLock<S3nomiSessionInner>,
    /// Dedicated lightweight lock for non-secret UI presentation preferences so synchronous
    /// shell/theme reads never contend behind catalog or vault mutations (`30.11`).
    pub(super) ui_prefs: RwLock<UiPreferences>,
    /// Lock-free atomic `CommitVerificationDisposition` code (`0 = None`, `1..=4 = Some(...)`)
    /// so `#[frb(sync)]` UI reads/toggles never contend behind `inner` write locks (`38.1`).
    pub(super) latest_commit_disposition_code: std::sync::atomic::AtomicU8,
    /// Records whether the most recent local private kit, profile, or manifest export landed on a
    /// `FAT32`/`exFAT` volume lacking persistent OS user ACLs (`42.1`).
    pub(super) last_private_save_non_persistent_acl: std::sync::atomic::AtomicBool,
}

impl Zeroize for S3nomiSession {
    fn zeroize(&mut self) {
        self.latest_commit_disposition_code
            .store(0, std::sync::atomic::Ordering::Release);
        self.last_private_save_non_persistent_acl
            .store(false, std::sync::atomic::Ordering::Release);
        self.write_inner().zeroize();
    }
}

impl Drop for S3nomiSession {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for S3nomiSession {}

impl S3nomiSessionInner {
    pub(super) fn spawned_server_matches_endpoint(&self, endpoint: &str) -> bool {
        let Some(srv) = self.spawned_server.as_ref() else {
            return false;
        };
        let active_ep = endpoint.trim().trim_end_matches('/');
        if active_ep.is_empty() {
            return true;
        }
        let srv_ep = srv.endpoint.trim().trim_end_matches('/');
        if active_ep.eq_ignore_ascii_case(srv_ep) {
            return true;
        }
        if srv.port > 0 {
            let p = srv.port;
            let loopback_aliases = [
                format!("http://127.0.0.1:{p}"),
                format!("http://localhost:{p}"),
                format!("http://[::1]:{p}"),
            ];
            return loopback_aliases
                .iter()
                .any(|alias| active_ep.eq_ignore_ascii_case(alias));
        }
        false
    }

    pub(super) fn spawned_server_matches_active_endpoint(&self) -> bool {
        self.spawned_server_matches_endpoint(&self.vault_auth.config().endpoint)
    }

    pub(super) fn apply_metrics_status(&mut self, status: &ConnectionStatus) {
        self.catalog.clear_pre_metrics_tracking();
        let matches_local = self.spawned_server_matches_active_endpoint();
        self.quota.apply_metrics_status(status, matches_local);
    }

    pub(crate) fn upsert_objects(
        &mut self,
        target_bucket: &str,
        items: Vec<ObjectMetadata>,
    ) -> usize {
        self.oob_state
            .sync_from_object_metadata_batch(target_bucket, &items);
        self.catalog
            .upsert_objects(target_bucket, items, &mut self.quota)
    }

    pub(crate) fn remove_keys(&mut self, target_bucket: &str, keys: &HashSet<String>) -> usize {
        self.oob_state.evict_hydrated_keys(target_bucket, keys);
        self.catalog
            .remove_keys(target_bucket, keys, &mut self.quota)
    }

    pub(crate) fn remove_prefix(&mut self, target_bucket: &str, clean_prefix: &str) -> usize {
        self.oob_state
            .evict_hydrated_prefix(target_bucket, clean_prefix);
        self.catalog
            .remove_prefix(target_bucket, clean_prefix, &mut self.quota)
    }

    pub(crate) fn apply_datamap_updates(
        &mut self,
        target_bucket: &str,
        updates: Vec<ObjectMetadata>,
    ) -> usize {
        self.oob_state
            .sync_from_object_metadata_batch(target_bucket, &updates);
        self.catalog
            .apply_datamap_updates(target_bucket, updates, &mut self.quota)
    }

    pub(crate) fn exit_recovery_and_restore_profile(&mut self, keep_saved_s3_keys: bool) {
        if let Some(mut cp) = self.qr_scan_checkpoint.take() {
            cp.zeroize();
        }
        let restored_cfg = self.oob_state.exit_recovery_mode_taking_saved_config();
        self.vault_auth.forget_credentials();
        self.catalog.clear_all();
        self.quota.reset(false);
        if let Some(mut cfg) = restored_cfg {
            cfg.passphrase.zeroize();
            cfg.passphrase.clear();
            if !keep_saved_s3_keys {
                cfg.access_key.zeroize();
                cfg.access_key.clear();
                cfg.secret_key.zeroize();
                cfg.secret_key.clear();
            }
            let trimmed_bucket = cfg.bucket.trim().to_string();
            if keep_saved_s3_keys
                && !trimmed_bucket.is_empty()
                && validate_bucket_name(&trimmed_bucket).is_ok()
            {
                let _ = self.catalog.reset_for_new_context(&trimmed_bucket);
                cfg.bucket = trimmed_bucket;
            } else if !trimmed_bucket.is_empty() && validate_bucket_name(&trimmed_bucket).is_ok() {
                cfg.bucket = trimmed_bucket;
            } else {
                cfg.bucket.clear();
            }
            let matches_local = self.spawned_server_matches_endpoint(&cfg.endpoint);
            self.quota.reset(matches_local);
            let diff = self.vault_auth.classify_config_change(&cfg);
            self.vault_auth.apply_updated_config(
                cfg,
                crate::session_core::ConfigChangeDiff {
                    next_derived_key: None,
                    next_keyless_vault_key: None,
                    ..diff
                },
            );
            #[cfg(not(target_arch = "wasm32"))]
            if !self.vault_auth.config().endpoint.trim().is_empty() {
                crate::s3_client::set_active_endpoint_global(Some(
                    &self.vault_auth.config().endpoint,
                ));
            } else {
                crate::s3_client::set_active_endpoint_global(None);
            }
        }
    }

    pub(crate) fn mark_verified_uncommitted_keys<I, S>(&mut self, target_bucket: &str, keys: I)
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        self.catalog
            .mark_verified_uncommitted_keys(target_bucket, keys, &mut self.quota);
    }
}

impl S3nomiSession {
    #[flutter_rust_bridge::frb(ignore)]
    pub(crate) fn read_inner(&self) -> RwLockReadGuard<'_, S3nomiSessionInner> {
        self.inner.read().unwrap_or_else(|e| e.into_inner())
    }

    #[flutter_rust_bridge::frb(ignore)]
    pub(crate) fn write_inner(&self) -> RwLockWriteGuard<'_, S3nomiSessionInner> {
        self.inner.write().unwrap_or_else(|e| e.into_inner())
    }

    #[flutter_rust_bridge::frb(ignore)]
    fn read_ui_prefs(&self) -> RwLockReadGuard<'_, UiPreferences> {
        self.ui_prefs.read().unwrap_or_else(|e| e.into_inner())
    }

    #[flutter_rust_bridge::frb(ignore)]
    fn write_ui_prefs(&self) -> RwLockWriteGuard<'_, UiPreferences> {
        self.ui_prefs.write().unwrap_or_else(|e| e.into_inner())
    }

    #[flutter_rust_bridge::frb(ignore)]
    pub(crate) fn explicit_ui_privacy_proxy_read(&self) -> bool {
        self.read_ui_prefs().privacy_proxy_read()
    }

    #[cfg(test)]
    #[flutter_rust_bridge::frb(ignore)]
    pub(crate) fn set_ui_privacy_proxy_read_only_for_tests(&self, enabled: bool) {
        self.write_ui_prefs().set_privacy_proxy_read(enabled);
    }

    #[flutter_rust_bridge::frb(sync)]
    pub fn new(mut config: ConnectionConfig) -> Self {
        let trimmed = config.bucket.trim().to_string();
        let initial_bucket = if !trimmed.is_empty() && validate_bucket_name(&trimmed).is_ok() {
            trimmed.clone()
        } else {
            String::new()
        };
        config.bucket = trimmed;

        Self {
            inner: RwLock::new(S3nomiSessionInner {
                vault_auth: VaultAuthState::new(config),
                catalog: BucketCatalogStore::new(initial_bucket),
                quota: QuotaTracker::new(),
                oob_state: SessionOobState::new(),
                qr_scan_checkpoint: None,
                spawned_server: None,
                fast_mode: true,
                downloads_dir_override: None,
                pending_list_wire_overrides: Arc::new(Mutex::new(HashMap::new())),
            }),
            ui_prefs: RwLock::new(UiPreferences::new()),
            latest_commit_disposition_code: std::sync::atomic::AtomicU8::new(0),
            last_private_save_non_persistent_acl: std::sync::atomic::AtomicBool::new(false),
        }
    }

    #[flutter_rust_bridge::frb(ignore)]
    #[cfg(not(target_arch = "wasm32"))]
    pub(crate) fn record_private_save_acl_disposition(
        &self,
        disp: crate::fs_security::PrivateAclDisposition,
    ) {
        self.last_private_save_non_persistent_acl.store(
            disp == crate::fs_security::PrivateAclDisposition::NonPersistentAclVolume,
            std::sync::atomic::Ordering::Release,
        );
    }

    /// Returns `true` when the most recent private kit, sealed profile, or manifest save on this
    /// session targeted a `FAT32`/`exFAT` or other non-ACL volume (`42.1`).
    #[flutter_rust_bridge::frb(sync)]
    pub fn last_private_save_non_persistent_acl_volume(&self) -> bool {
        self.last_private_save_non_persistent_acl
            .load(std::sync::atomic::Ordering::Acquire)
    }

    /// Probes whether `dir_path` behaves case-insensitively (`Windows`, `macOS`, `iOS`, or a
    /// Linux-mounted `FAT32`/`exFAT`/SMB share) for pre-flight batch collision detection (`42.1`).
    pub fn probe_local_directory_case_insensitive(dir_path: String) -> Result<bool, S3nomiError> {
        let trimmed = dir_path.trim();
        if trimmed.is_empty() {
            return Err(S3nomiError::filesystem_security(
                "Directory path for case-sensitivity probe cannot be empty",
            ));
        }
        #[cfg(target_arch = "wasm32")]
        {
            let _ = trimmed;
            Ok(true)
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            Ok(crate::fs_security::probe_directory_case_insensitive(
                std::path::Path::new(trimmed),
            ))
        }
    }

    /// Sets (or clears when `path` is `None`) a session-scoped writable Downloads directory override,
    /// checked before the process-global `get_platform_downloads_dir()` fallback.
    #[flutter_rust_bridge::frb(sync)]
    pub fn set_downloads_dir_override(&self, path: Option<String>) -> Result<(), S3nomiError> {
        let validated = match path {
            Some(raw) => Some(validate_downloads_dir_path(&raw)?),
            None => None,
        };
        let mut inner = self.write_inner();
        inner.downloads_dir_override = validated;
        Ok(())
    }

    /// Resolves the effective Downloads directory for this session, preferring any session-scoped
    /// override before falling back to `get_platform_downloads_dir()`.
    #[flutter_rust_bridge::frb(sync)]
    pub fn get_downloads_dir(&self) -> String {
        if let Some(override_dir) = self.read_inner().downloads_dir_override.clone() {
            #[cfg(all(
                not(target_arch = "wasm32"),
                any(target_os = "linux", target_os = "macos", target_os = "windows")
            ))]
            crate::fs_security::downloads_dir::trigger_desktop_downloads_stale_part_sweep_once(
                &override_dir,
            );
            return override_dir;
        }
        get_platform_downloads_dir()
    }

    /// Creates a session initialized with a pre-derived 256-bit vault encryption key,
    /// avoiding passing cleartext passphrases across background worker isolates.
    #[flutter_rust_bridge::frb(sync)]
    pub fn with_derived_key(mut config: ConnectionConfig, mut derived_key: [u8; 32]) -> Self {
        config.passphrase.zeroize();
        let session = Self::new(config);
        session.set_derived_key(derived_key);
        {
            let mut inner = session.write_inner();
            inner.vault_auth.mark_as_worker_session();
            inner.vault_auth.set_path_mode_default(ProfilePathMode::Siv);
        }
        derived_key.zeroize();
        session
    }

    /// Creates a worker-scoped session initialized with a pre-derived 256-bit vault key
    /// and bound to `transfer_group_id` so cancelling this transfer group does not abort
    /// unrelated operations on the same endpoint or bucket (`31.7`).
    #[flutter_rust_bridge::frb(sync)]
    pub fn with_derived_key_scoped(
        mut config: ConnectionConfig,
        mut derived_key: [u8; 32],
        transfer_group_id: String,
    ) -> Self {
        config.passphrase.zeroize();
        let session = Self::new(config);
        session.set_derived_key(derived_key);
        {
            let mut inner = session.write_inner();
            inner.vault_auth.mark_as_worker_scoped_session();
            inner.vault_auth.set_transfer_group_id(transfer_group_id);
            inner.vault_auth.set_path_mode_default(ProfilePathMode::Siv);
        }
        derived_key.zeroize();
        session
    }

    /// Clones credentials and any cached derived vault key (or passphrase) inside Rust
    /// into an isolated worker session bound to `transfer_group_id` and an optional
    /// `bucket` override without exposing secrets to Dart (`31.7`).
    #[flutter_rust_bridge::frb(sync)]
    pub fn derive_scoped_worker_session(
        &self,
        transfer_group_id: String,
        bucket: Option<String>,
    ) -> Result<S3nomiSession, S3nomiError> {
        let (mut cfg, target_bucket, fast_mode, downloads_dir_override) = {
            let inner = self.read_inner();
            if !inner.oob_state.is_recovery_only() {
                let _ = inner.vault_auth.require_http_client()?;
            }
            let target_bucket = inner.catalog.resolve_target_bucket(bucket);
            if !target_bucket.is_empty() {
                validate_bucket_name(&target_bucket)?;
            }
            (
                inner.vault_auth.config().clone(),
                target_bucket,
                inner.fast_mode,
                inner.downloads_dir_override.clone(),
            )
        };
        let worker_bucket = target_bucket.clone();
        cfg.bucket = target_bucket;
        let scoped = Self::new(cfg);
        {
            let src_inner = self.read_inner();
            let mut dst_inner = scoped.write_inner();
            src_inner
                .vault_auth
                .copy_cached_secrets_into(&mut dst_inner.vault_auth);
            dst_inner.oob_state = src_inner.oob_state.clone_for_scoped_worker();
            dst_inner
                .catalog
                .clone_scoped_bucket_state_from(&src_inner.catalog, &worker_bucket);
            dst_inner.fast_mode = fast_mode;
            dst_inner.downloads_dir_override = downloads_dir_override;
            dst_inner.vault_auth.mark_as_worker_scoped_session();
            dst_inner
                .vault_auth
                .set_transfer_group_id(transfer_group_id);
        }
        let copied_ui_prefs = *self.read_ui_prefs();
        *scoped.write_ui_prefs() = copied_ui_prefs;
        if copied_ui_prefs.privacy_proxy_read() {
            crate::s3_utils::set_privacy_proxy_read_global(true);
        }
        Ok(scoped)
    }

    /// Updates the session's pre-derived 256-bit vault encryption key in-place.
    /// Rejects all-zero 32-byte keys (`[0u8; 32]`) so a zeroized buffer can never be installed.
    #[flutter_rust_bridge::frb(sync)]
    pub fn set_derived_key(&self, derived_key: [u8; 32]) {
        self.write_inner().vault_auth.set_derived_key(derived_key);
    }

    /// Installs pre-derived master key, optional keyless `vk`, path encryption mode, and unlock
    /// posture in one zeroizing lock acquisition (used by `s3nomi_cli` to avoid double Argon2id
    /// derivation after unsealing `.s3nomi-profile.v3`).
    #[flutter_rust_bridge::frb(ignore)]
    pub fn install_cli_unlocked_material(
        &self,
        mut master_key: [u8; 32],
        mut keyless_vault_key: Option<[u8; 32]>,
        path_mode: ObjectPathEncryptionMode,
        posture: VaultUnlockPosture,
    ) {
        let mut inner = self.write_inner();
        let cfg = inner.vault_auth.config().clone();
        inner.vault_auth.apply_updated_config(
            cfg,
            crate::session_core::ConfigChangeDiff {
                context_changed: false,
                credentials_changed: false,
                secret_key_changed: false,
                next_derived_key: Some(Zeroizing::new(master_key)),
                next_keyless_vault_key: keyless_vault_key.map(Zeroizing::new),
            },
        );
        inner.vault_auth.set_path_mode(path_mode.into());
        inner.vault_auth.set_unlock_posture(posture);
        master_key.zeroize();
        keyless_vault_key.zeroize();
    }

    /// CLI/internal helper: records a mixed-bucket external cleartext wire key fallback in the
    /// session catalog so SIV-mode downloads can still fetch unencrypted external objects (`33.2`).
    #[flutter_rust_bridge::frb(ignore)]
    pub fn record_raw_wire_key_override(&self, bucket: &str, logical_key: &str, wire_key: String) {
        self.write_inner()
            .catalog
            .record_raw_wire_key_override(bucket, logical_key, wire_key);
    }

    /// Returns whether the gateway session is currently active and unlocked (`29.30`, `29.49`).
    #[flutter_rust_bridge::frb(sync)]
    pub fn is_gateway_session_active(&self) -> bool {
        self.read_inner().vault_auth.is_gateway_session_active()
    }

    /// Explicitly marks the gateway session active or inactive (e.g., `false` after restoring
    /// persisted startup credentials before the user clicks Connect).
    #[flutter_rust_bridge::frb(sync)]
    pub fn set_gateway_session_active(&self, active: bool) {
        self.write_inner()
            .vault_auth
            .set_gateway_session_active(active);
    }

    /// Exports the cached 256-bit Argon2id vault key as a 64-character lowercase hex string
    /// (`None` if not yet derived).
    #[flutter_rust_bridge::frb(sync)]
    pub fn export_cached_vault_key_hex(&self) -> Option<String> {
        self.read_inner().vault_auth.export_cached_vault_key_hex()
    }

    /// Imports a 64-character hex-encoded 256-bit vault key into RAM, zeroizing
    /// the hex string buffer immediately and rejecting malformed or all-zero keys.
    #[flutter_rust_bridge::frb(sync)]
    pub fn import_vault_key_hex(&self, mut hex_key: String) -> Result<(), S3nomiError> {
        let trimmed = Zeroizing::new(hex_key.trim().to_string());
        hex_key.zeroize();
        if trimmed.len() != 64 {
            return Err(S3nomiError::missing_vault_key(
                "Vault key hex must be exactly 64 hex characters (32 bytes)",
            ));
        }
        let mut decoded = Zeroizing::new([0u8; 32]);
        hex::decode_to_slice(trimmed.as_bytes(), &mut *decoded).map_err(|_| {
            S3nomiError::missing_vault_key("Vault key hex contains invalid hexadecimal characters")
        })?;
        if decoded.iter().all(|&b| b == 0) {
            return Err(S3nomiError::missing_vault_key(
                "All-zero vault key is rejected",
            ));
        }
        self.set_derived_key(*decoded);
        Ok(())
    }

    /// Returns the active object path encryption mode (`EncryptedSiv` or `Cleartext`) (`33.2.3`).
    #[flutter_rust_bridge::frb(sync)]
    pub fn get_object_path_encryption_mode(&self) -> ObjectPathEncryptionMode {
        self.read_inner().vault_auth.path_mode().into()
    }

    /// Explicitly configures object path encryption mode (`EncryptedSiv` or `Cleartext`) (`33.2.3`).
    #[flutter_rust_bridge::frb(sync)]
    pub fn set_object_path_encryption_mode(&self, mode: ObjectPathEncryptionMode) {
        self.write_inner().vault_auth.set_path_mode(mode.into());
    }

    /// Encodes a logical object key (or trailing-slash folder prefix) into the wire object key
    /// sent over S3 HTTP using the cached in-memory vault key (`33.2.3`).
    ///
    /// Never invokes 64 MiB Argon2id on the synchronous FFI thread: returns
    /// [`S3nomiErrorCode::MissingVaultKey`] if `EncryptedSiv` is active without a cached vault key.
    #[flutter_rust_bridge::frb(sync)]
    pub fn encode_wire_object_key(
        &self,
        key: String,
        bucket: Option<String>,
    ) -> Result<String, S3nomiError> {
        let clean_key = crate::s3_utils::validate_and_normalize_object_key(&key)?;
        let inner = self.read_inner();
        if is_reserved_vault_sentinel_key(&clean_key)
            || inner.vault_auth.path_mode() == ProfilePathMode::Cleartext
        {
            return Ok(clean_key);
        }
        let Some(mk) = inner.vault_auth.cached_derived_key() else {
            return Err(S3nomiError::missing_vault_key(
                "Vault key must be derived or unlocked in memory before encoding encrypted SIV object keys",
            ));
        };
        let key_guard = Zeroizing::new(mk);
        let target_bucket = inner.catalog.resolve_target_bucket(bucket);
        if let Some(raw) = inner
            .catalog
            .raw_wire_key_override(&target_bucket, &clean_key)
        {
            return Ok(raw.to_string());
        }
        validate_bucket_name(&target_bucket)?;
        crate::crypto_v3::encrypt_siv_object_key(&key_guard, &target_bucket, &clean_key)
    }

    /// Locks the zero-knowledge vault in-place (`29.4`, `29.32`): aborts active transfers,
    /// zeroizes `passphrase` and `derived_key` in Rust memory, clears cached object listings,
    /// and marks the gateway session inactive while preserving non-secret profile settings.
    #[flutter_rust_bridge::frb(sync)]
    pub fn lock_vault(&self) {
        self.set_latest_commit_verification_disposition_internal(None);
        let mut inner = self.write_inner();
        if let Ok(mut pending) = inner.pending_list_wire_overrides.lock() {
            pending.clear();
        }
        if inner.oob_state.is_recovery_only() {
            inner.exit_recovery_and_restore_profile(true);
            return;
        }
        if let Some(mut cp) = inner.qr_scan_checkpoint.take() {
            cp.zeroize();
        }
        inner.vault_auth.lock_vault();
        inner.oob_state.exit_recovery_mode();
        inner.catalog.clear_cached_objects();
    }

    /// Zeroizes all S3 credentials (`access_key`, `secret_key`), `passphrase`, `derived_key`,
    /// `http_client`, `metrics_token`, and cached bucket/object state in-place (`29.4`, `29.32`),
    /// retaining only non-sensitive endpoint/tenant/bucket & UI preferences.
    #[flutter_rust_bridge::frb(sync)]
    pub fn forget_credentials(&self) {
        self.set_latest_commit_verification_disposition_internal(None);
        let mut inner = self.write_inner();
        if let Ok(mut pending) = inner.pending_list_wire_overrides.lock() {
            pending.clear();
        }
        if let Some(srv) = inner.spawned_server.as_mut() {
            srv.access_key.zeroize();
            srv.access_key.clear();
            srv.secret_key.zeroize();
            srv.secret_key.clear();
        }
        if inner.oob_state.is_recovery_only() {
            inner.exit_recovery_and_restore_profile(false);
            return;
        }
        if let Some(mut cp) = inner.qr_scan_checkpoint.take() {
            cp.zeroize();
        }
        inner.vault_auth.forget_credentials();
        inner.oob_state.exit_recovery_mode();
        inner.catalog.clear_all();
        let matches_local = inner.spawned_server_matches_active_endpoint();
        inner.quota.reset(matches_local);
    }

    /// Returns whether this session has an active 256-bit vault encryption key configured
    /// (either already derived/cached in memory or derivable from a configured passphrase).
    #[flutter_rust_bridge::frb(sync)]
    pub fn has_vault_key(&self) -> bool {
        self.read_inner().vault_auth.has_vault_key_configured()
    }

    #[cfg(test)]
    #[flutter_rust_bridge::frb(ignore)]
    pub(crate) fn is_derived_key_cached(&self) -> bool {
        self.read_inner().vault_auth.has_cached_vault_key()
    }

    /// Signals all in-flight S3 HTTP operations associated with this session (and its
    /// endpoint across worker isolates) to abort immediately, while installing a fresh
    /// cancellation token so subsequent operations on this session proceed normally.
    #[flutter_rust_bridge::frb(sync)]
    pub fn cancel_active_transfers(&self) {
        self.write_inner().vault_auth.cancel_active_transfers();
    }

    /// Signals only operations registered under `transfer_group_id` to abort without
    /// affecting sibling transfers on the same endpoint or bucket (`31.7`).
    #[flutter_rust_bridge::frb(sync)]
    pub fn cancel_transfer_group(transfer_group_id: String) {
        crate::s3_client::cancel_transfer_group(&transfer_group_id);
    }

    /// Removes `transfer_group_id` from the active cancellation registry after clean
    /// completion or worker drain (`31.7`).
    #[flutter_rust_bridge::frb(sync)]
    pub fn release_transfer_group(transfer_group_id: String) {
        crate::s3_client::release_transfer_group(&transfer_group_id);
    }

    /// Signals all operations and transfer groups targeting `bucket` (or the active
    /// bucket when `None`) on this session's endpoint to abort without cancelling other
    /// buckets (`31.7`).
    #[flutter_rust_bridge::frb(sync)]
    pub fn cancel_bucket_transfers(&self, bucket: Option<String>) {
        let (endpoint, target_bucket) = {
            let inner = self.read_inner();
            (
                inner.vault_auth.normalized_endpoint_key(),
                inner.catalog.resolve_target_bucket(bucket),
            )
        };
        let _ = crate::s3_client::cancel_bucket_transfers(&endpoint, &target_bucket);
    }

    #[flutter_rust_bridge::frb(ignore)]
    pub fn set_transfer_cancelled(&self, cancelled: bool) {
        self.write_inner()
            .vault_auth
            .set_transfer_cancelled(cancelled);
    }

    #[flutter_rust_bridge::frb(ignore)]
    pub fn is_transfer_cancelled(&self) -> bool {
        self.read_inner()
            .vault_auth
            .clone_http_client()
            .is_cancelled()
    }

    /// Returns `true` if the Argon2id vault master key has already been derived and cached
    /// in memory for the current `(passphrase, tenant)` configuration.
    #[flutter_rust_bridge::frb(sync)]
    pub fn has_cached_vault_key(&self) -> bool {
        self.read_inner().vault_auth.has_cached_vault_key()
    }

    /// Asynchronously derives and caches the 256-bit Argon2id vault master key on FRB's
    /// background worker pool / Web Worker so the UI thread never blocks on 64 MiB Argon2id.
    pub fn warm_vault_key(&self) -> Result<[u8; 32], S3nomiError> {
        self.derive_vault_key()
    }

    /// Returns the session's 256-bit vault encryption key derived once in Rust and cached.
    #[flutter_rust_bridge::frb(sync)]
    pub fn derive_vault_key(&self) -> Result<[u8; 32], S3nomiError> {
        let (passphrase, tenant) = match self.read_inner().vault_auth.prepare_key_derivation()? {
            KeyDerivationPrep::Cached(key) => return Ok(key),
            KeyDerivationPrep::NeedDerive { passphrase, tenant } => (passphrase, tenant),
        };

        #[cfg(not(target_arch = "wasm32"))]
        let derived = {
            let passphrase_ref = passphrase.as_str();
            let tenant_ref = tenant.as_str();
            std::thread::scope(|s| {
                let handle = std::thread::Builder::new()
                    .name("s3nomi-vault-kdf".to_string())
                    .stack_size(crate::oob_read::client_pool::NATIVE_WORKER_STACK_BYTES)
                    .spawn_scoped(s, move || {
                        crate::crypto_v3::derive_key_from_passphrase_sync(
                            passphrase_ref,
                            tenant_ref,
                        )
                        .map(Zeroizing::new)
                    })
                    .map_err(|e| {
                        S3nomiError::internal(format!(
                            "Failed to spawn vault key derivation thread: {e}"
                        ))
                    })?;
                match handle.join() {
                    Ok(res) => res,
                    Err(panic_payload) => std::panic::resume_unwind(panic_payload),
                }
            })?
        };
        #[cfg(target_arch = "wasm32")]
        let derived = Zeroizing::new(crate::crypto_v3::derive_key_from_passphrase_sync(
            &passphrase,
            &tenant,
        )?);
        self.write_inner()
            .vault_auth
            .commit_derived_key_after_kdf(&passphrase, &tenant, derived)
    }

    /// Encrypts a payload in-place using the session's pre-derived 256-bit vault key
    /// without exposing the cleartext passphrase to Dart.
    #[flutter_rust_bridge::frb(sync)]
    pub fn encrypt_payload_envelope(
        &self,
        payload: &mut crate::api::payload::S3nomiPayload,
    ) -> Result<(), S3nomiError> {
        let key = Zeroizing::new(self.derive_vault_key()?);
        payload.encrypt_envelope_with_key(*key)
    }

    #[flutter_rust_bridge::frb(sync)]
    pub fn set_metrics_token(&self, token: Option<String>) {
        self.write_inner().vault_auth.set_metrics_token(token);
    }

    #[flutter_rust_bridge::frb(sync)]
    pub fn get_metrics_token(&self) -> Option<String> {
        self.read_inner().vault_auth.metrics_token()
    }

    /// Returns whether per-bucket vault canary verification is active on this session (`29.5`, `29.34`).
    #[flutter_rust_bridge::frb(sync)]
    pub fn is_vault_canary_enforcement_active(&self) -> bool {
        self.read_inner().vault_auth.is_vault_canary_guard_enabled()
    }

    #[flutter_rust_bridge::frb(ignore)]
    pub(super) fn verify_or_init_bucket_vault_internal(
        &self,
        http_client: &S3HttpClient,
        bucket: &str,
        effective_tenant: &str,
        mut derived_key: [u8; 32],
        create_canary_if_empty: bool,
    ) -> Result<BucketVaultStatus, S3nomiError> {
        let key_guard = Zeroizing::new(derived_key);
        derived_key.zeroize();

        let clean_bucket = normalize_bucket_name(bucket).to_string();
        if clean_bucket.is_empty() {
            return Ok(BucketVaultStatus::UninitializedEmptyVault);
        }
        validate_bucket_name(&clean_bucket)?;
        let key_hash = VaultAuthState::compute_key_commitment(&key_guard);

        if self
            .read_inner()
            .vault_auth
            .is_bucket_vault_verified(&clean_bucket, &key_hash)
        {
            return Ok(BucketVaultStatus::VerifiedExistingVault);
        }

        match probe_or_init_bucket_vault_remote(
            http_client,
            &clean_bucket,
            effective_tenant,
            *key_guard,
            create_canary_if_empty,
        ) {
            Ok(BucketVaultStatus::VerifiedExistingVault) => {
                self.write_inner().vault_auth.record_bucket_vault_verified(
                    &clean_bucket,
                    effective_tenant,
                    key_hash,
                );
                Ok(BucketVaultStatus::VerifiedExistingVault)
            }
            Ok(BucketVaultStatus::UninitializedEmptyVault) => {
                Ok(BucketVaultStatus::UninitializedEmptyVault)
            }
            Err(failure) => {
                if failure.invalidate_bucket_cache {
                    let mut inner = self.write_inner();
                    let is_active = inner.catalog.current_bucket() == clean_bucket;
                    inner
                        .vault_auth
                        .invalidate_bucket_verification(&clean_bucket, is_active);
                }
                Err(failure.error)
            }
        }
    }

    /// Pre-flight check for `ConnectionView` (`29.5`, `29.8`, `29.47`): enforces secure transport
    /// (`HTTPS` or loopback), authenticates S3 credentials (`ListBuckets`), checks bucket access,
    /// derives the Argon2id master key, and probes whether the target bucket already contains a
    /// verified vault canary / encrypted object (`VerifiedExistingVault`) or is a brand-new vault
    /// requiring double-entry passphrase confirmation (`UninitializedEmptyVault`).
    pub fn probe_bucket_vault_status(&self) -> Result<BucketVaultStatus, S3nomiError> {
        let res = self.probe_bucket_vault_status_impl();
        if res.is_err() {
            self.write_inner()
                .vault_auth
                .set_gateway_session_active(false);
        }
        res
    }

    fn probe_bucket_vault_status_impl(&self) -> Result<BucketVaultStatus, S3nomiError> {
        let (mut preflight_input, has_key_or_passphrase) = {
            let inner = self.read_inner();
            let has_kp = inner.vault_auth.has_vault_key_configured()
                || !inner.vault_auth.config().passphrase.trim().is_empty();
            (inner.vault_auth.snapshot_gateway_preflight(), has_kp)
        };
        if !has_key_or_passphrase {
            // Allow pre-passphrase `m: conn` setup probes to run transport/tenant/bucket preflight
            // and inspect bucket occupancy without requiring a derived key yet.
            preflight_input.has_vault_key = true;
        }
        let preflight = VaultAuthState::resolve_and_verify_gateway_preflight(preflight_input)?;
        let _ = preflight.http_client.fetch_maintenance_status();

        let target_bucket = if !preflight.configured_bucket.is_empty() {
            preflight.configured_bucket
        } else {
            preflight
                .remote_buckets
                .iter()
                .map(|b| b.trim().to_string())
                .find(|b| !b.is_empty() && validate_bucket_name(b).is_ok())
                .unwrap_or_default()
        };

        {
            let mut inner = self.write_inner();
            inner.oob_state.exit_recovery_mode();
            inner.vault_auth.enable_vault_canary_guard();
            inner
                .vault_auth
                .apply_resolved_gateway_tenant(&preflight.effective_tenant);
            #[cfg(not(target_arch = "wasm32"))]
            if !preflight.http_client.endpoint.trim().is_empty() {
                crate::s3_client::set_active_endpoint_global(Some(&preflight.http_client.endpoint));
            }
        }
        #[cfg(not(target_arch = "wasm32"))]
        crate::s3_client::warm_os_system_proxy_cache();

        if !has_key_or_passphrase {
            if target_bucket.is_empty() {
                return Ok(BucketVaultStatus::UninitializedEmptyVault);
            }
            return crate::session_core::vault_auth::probe_bucket_vault_presence_without_key(
                &preflight.http_client,
                &target_bucket,
            );
        }

        let derived_key = Zeroizing::new(self.derive_vault_key()?);
        if target_bucket.is_empty() {
            return Ok(BucketVaultStatus::UninitializedEmptyVault);
        }
        self.verify_or_init_bucket_vault_internal(
            &preflight.http_client,
            &target_bucket,
            &preflight.effective_tenant,
            *derived_key,
            false,
        )
    }

    /// Verifies (and optionally initializes if empty) the per-bucket v3 vault canary for `bucket`
    /// (defaulting to `current_bucket`), rejecting mismatched passphrases before uploads (`29.5`, `29.34`).
    pub fn verify_bucket_vault(
        &self,
        bucket: Option<String>,
        create_canary_if_empty: bool,
    ) -> Result<BucketVaultStatus, S3nomiError> {
        let (http_client, target_bucket, effective_tenant) = {
            let mut inner = self.write_inner();
            inner
                .oob_state
                .ensure_not_recovery_only("Bucket vault verification")?;
            if create_canary_if_empty {
                inner.vault_auth.ensure_recovery_kit_backup_not_pending()?;
            }
            inner.vault_auth.enable_vault_canary_guard();
            if inner.vault_auth.is_http_client_configured()
                && !inner.vault_auth.has_vault_key_configured()
            {
                return Err(S3nomiError::missing_vault_key(
                    "Vault passphrase is required for zero-knowledge encryption/decryption",
                ));
            }
            let target_bucket = inner.catalog.resolve_target_bucket(bucket);
            let http_client = inner
                .vault_auth
                .require_http_client_for_bucket(&target_bucket)?;
            let effective_tenant = inner.vault_auth.config().tenant.trim().to_string();
            (http_client, target_bucket, effective_tenant)
        };
        if target_bucket.trim().is_empty() {
            return Ok(BucketVaultStatus::UninitializedEmptyVault);
        }
        let derived_key = Zeroizing::new(self.derive_vault_key()?);
        let status = self.verify_or_init_bucket_vault_internal(
            &http_client,
            &target_bucket,
            &effective_tenant,
            *derived_key,
            create_canary_if_empty,
        )?;
        #[cfg(not(target_arch = "wasm32"))]
        if !http_client.endpoint.trim().is_empty() {
            crate::s3_client::set_active_endpoint_global(Some(&http_client.endpoint));
        }
        crate::transfer_engine::vault_epoch::maybe_verify_session_bucket_vault_epoch(
            self,
            &target_bucket,
        )?;
        Ok(status)
    }

    /// Explicitly writes and binds the per-bucket `.s3nomi-vault-canary.v3` sentinel on initial vault
    /// creation after the user confirms their new Master Passphrase (`29.5`).
    pub fn initialize_bucket_vault_canary(
        &self,
        bucket: Option<String>,
    ) -> Result<bool, S3nomiError> {
        let target_bucket = {
            let inner = self.read_inner();
            inner
                .oob_state
                .ensure_not_recovery_only("Vault canary initialization")?;
            inner.catalog.resolve_target_bucket(bucket)
        };
        if target_bucket.trim().is_empty() {
            return Ok(false);
        }
        let _ = self.verify_bucket_vault(Some(target_bucket), true)?;
        Ok(true)
    }

    /// Verifies S3 credentials (`access_key` + `secret_key`) via a SigV4-authenticated
    /// `ListBuckets` (`GET /`) request, verifies access to `config.bucket` if non-empty
    /// via `list_objects_page(bucket, None, 1)` (accepting `200 OK` or `404 NoSuchBucket`
    /// for a new lazy bucket while rejecting `403 AccessDenied`), verifies or initializes
    /// the per-bucket `.s3nomi-vault-canary.v3` key sentinel (`29.5`), and fetches `/metrics`
    /// (with an optional Bearer token) to populate spool and tenant quota telemetry
    /// without failing the S3 connection if `/metrics` returns `401` or `403`.
    pub fn verify_and_connect(&self) -> Result<ConnectionStatus, S3nomiError> {
        let result = self.verify_and_connect_impl();
        self.write_inner()
            .vault_auth
            .set_gateway_session_active(result.is_ok());
        result
    }

    fn verify_and_connect_impl(&self) -> Result<ConnectionStatus, S3nomiError> {
        let preflight_input = self.read_inner().vault_auth.snapshot_gateway_preflight();
        let preflight = VaultAuthState::resolve_and_verify_gateway_preflight(preflight_input)?;
        let _ = preflight.http_client.fetch_maintenance_status();

        let remote_bucket_set: HashSet<String> = preflight
            .remote_buckets
            .iter()
            .map(|b| b.trim().to_string())
            .filter(|b| !b.is_empty())
            .collect();

        if !preflight.configured_bucket.is_empty()
            && !remote_bucket_set.contains(&preflight.configured_bucket)
        {
            preflight
                .http_client
                .list_objects_page(&preflight.configured_bucket, None, 1)?;
        }

        let active_bucket_for_canary = {
            let mut inner = self.write_inner();
            inner.oob_state.exit_recovery_mode();
            inner.vault_auth.enable_vault_canary_guard();
            inner
                .vault_auth
                .apply_resolved_gateway_tenant(&preflight.effective_tenant);
            #[cfg(not(target_arch = "wasm32"))]
            if !preflight.http_client.endpoint.trim().is_empty() {
                crate::s3_client::set_active_endpoint_global(Some(&preflight.http_client.endpoint));
            }
            inner.catalog.add_remote_buckets(&preflight.remote_buckets);
            if !preflight.configured_bucket.is_empty() {
                let activated = inner
                    .catalog
                    .register_and_activate_bucket(&preflight.configured_bucket)
                    .to_string();
                inner.vault_auth.set_config_bucket(activated);
            } else if let Some(first) = inner.catalog.activate_first_bucket_if_empty() {
                inner.vault_auth.set_config_bucket(first);
            }
            inner.catalog.current_bucket().to_string()
        };
        #[cfg(not(target_arch = "wasm32"))]
        crate::s3_client::warm_os_system_proxy_cache();

        // Pre-warm and cache the tenant-salted Argon2id vault master key on the background worker
        // thread AFTER `ListBuckets` has populated `config.tenant` (when blank in the UI).
        let derived_key = Zeroizing::new(self.derive_vault_key()?);

        // Verify per-bucket `.s3nomi-vault-canary.v3` (or pre-existing encrypted v3 object header)
        // before permitting gateway session activation (`29.5`). For already-materialized empty
        // buckets, initialize the canary immediately; unmaterialized lazy buckets stay lazy until
        // first object write or explicit `initialize_bucket_vault_canary()`.
        if !active_bucket_for_canary.is_empty() {
            let create_canary_if_empty = remote_bucket_set.contains(&active_bucket_for_canary)
                && !self
                    .read_inner()
                    .vault_auth
                    .is_recovery_kit_backup_required();
            self.verify_or_init_bucket_vault_internal(
                &preflight.http_client,
                &active_bucket_for_canary,
                &preflight.effective_tenant,
                *derived_key,
                create_canary_if_empty,
            )?;
            crate::transfer_engine::vault_epoch::maybe_verify_session_bucket_vault_epoch(
                self,
                &active_bucket_for_canary,
            )?;
        }

        let quota_hdrs = preflight.quota_hdrs;
        match preflight
            .http_client
            .fetch_metrics(preflight.metrics_token.as_deref().map(String::as_str))
        {
            Ok((200, body)) => {
                let mut parsed =
                    parse_metrics_response_for_tenant(200, &body, &preflight.effective_tenant);
                if parsed.tenant_used_bytes.is_none() {
                    parsed.tenant_used_bytes = quota_hdrs.used_bytes;
                }
                if parsed.tenant_quota_bytes.is_none() {
                    parsed.tenant_quota_bytes = quota_hdrs.quota_bytes;
                }
                if parsed.tenant_monthly_used_bytes.is_none() {
                    parsed.tenant_monthly_used_bytes = quota_hdrs.monthly_used_bytes;
                }
                if parsed.tenant_monthly_quota_bytes.is_none() {
                    parsed.tenant_monthly_quota_bytes = quota_hdrs.monthly_quota_bytes;
                }
                self.write_inner().apply_metrics_status(&parsed);
                if parsed.is_connected {
                    Ok(parsed)
                } else {
                    Ok(ConnectionStatus {
                        is_connected: true,
                        message: "Connected to s3nomi Gateway! S3 credentials verified."
                            .to_string(),
                        spool_used_bytes: parsed.spool_used_bytes,
                        spool_max_bytes: parsed.spool_max_bytes,
                        pending_uploads: parsed.pending_uploads,
                        tenant_used_bytes: parsed.tenant_used_bytes,
                        tenant_quota_bytes: parsed.tenant_quota_bytes,
                        tenant_monthly_used_bytes: parsed.tenant_monthly_used_bytes,
                        tenant_monthly_quota_bytes: parsed.tenant_monthly_quota_bytes,
                    })
                }
            }
            _ => {
                let restricted = ConnectionStatus {
                    is_connected: true,
                    message:
                        "Connected to s3nomi Gateway! S3 credentials verified (metrics telemetry restricted)."
                            .to_string(),
                    spool_used_bytes: None,
                    spool_max_bytes: None,
                    pending_uploads: None,
                    tenant_used_bytes: quota_hdrs.used_bytes,
                    tenant_quota_bytes: quota_hdrs.quota_bytes,
                    tenant_monthly_used_bytes: quota_hdrs.monthly_used_bytes,
                    tenant_monthly_quota_bytes: quota_hdrs.monthly_quota_bytes,
                };
                self.write_inner().apply_metrics_status(&restricted);
                Ok(restricted)
            }
        }
    }

    #[flutter_rust_bridge::frb(sync)]
    pub fn is_fast_mode(&self) -> bool {
        self.read_inner().fast_mode
    }

    #[flutter_rust_bridge::frb(sync)]
    pub fn set_fast_mode(&self, enabled: bool) {
        self.write_inner().fast_mode = enabled;
    }

    #[flutter_rust_bridge::frb(sync)]
    pub fn get_spawned_server(&self) -> Option<LocalServerInfo> {
        self.read_inner().spawned_server.clone()
    }

    #[flutter_rust_bridge::frb(sync)]
    pub fn set_spawned_server(&self, server: Option<LocalServerInfo>) {
        let prev = {
            let mut inner = self.write_inner();
            let prev = inner.spawned_server.take();
            if server.is_some() {
                inner.quota.on_spawned_server_attached();
            }
            inner.spawned_server = server.clone();
            prev
        };
        if let Some(prev) = prev {
            match &server {
                Some(next) => {
                    if prev.port != next.port {
                        let _ = shutdown_and_cleanup_local_server(prev.port, prev.pid);
                    } else if prev.pid > 0 && prev.pid != next.pid {
                        let _ = stop_local_s3nomi_gateway(prev.pid);
                    }
                }
                None => {
                    let _ = shutdown_and_cleanup_local_server(prev.port, prev.pid);
                }
            }
        }
    }

    /// Gracefully stops the session's spawned local `s3nomi` daemon while preserving its
    /// Fjall database (`s3nomi.db`), `spool/`, and `credentials.env` across restarts (`29.9`, `29.68`).
    #[flutter_rust_bridge::frb(sync)]
    pub fn stop_spawned_server(&self) -> bool {
        let srv = self.write_inner().spawned_server.take();
        if let Some(mut srv) = srv {
            let stopped = stop_local_server_preserving_data(srv.port, srv.pid).unwrap_or(false);
            srv.zeroize();
            stopped
        } else {
            false
        }
    }

    /// Explicitly stops the session's spawned local server AND permanently deletes its temporary
    /// `s3nomi_srv_{port}` directory (`s3nomi.db` and `spool/`). Used only for explicit sandbox resets
    /// and test suite teardown (`29.9`).
    #[flutter_rust_bridge::frb(sync)]
    pub fn shutdown_and_cleanup_server(&self) -> bool {
        let srv = self.write_inner().spawned_server.take();
        if let Some(mut srv) = srv {
            let cleaned = shutdown_and_cleanup_local_server(srv.port, srv.pid).unwrap_or(false);
            srv.zeroize();
            cleaned
        } else {
            false
        }
    }

    #[flutter_rust_bridge::frb(sync)]
    pub fn get_theme_mode(&self) -> AppThemeMode {
        self.read_ui_prefs().theme_mode()
    }

    #[flutter_rust_bridge::frb(sync)]
    pub fn set_theme_mode(&self, mode: AppThemeMode) {
        self.write_ui_prefs().set_theme_mode(mode);
    }

    #[flutter_rust_bridge::frb(sync)]
    pub fn get_color_preset(&self) -> AppColorPreset {
        self.read_ui_prefs().color_preset()
    }

    #[flutter_rust_bridge::frb(sync)]
    pub fn set_color_preset(&self, preset: AppColorPreset) {
        self.write_ui_prefs().set_color_preset(preset);
    }

    #[flutter_rust_bridge::frb(sync)]
    pub fn get_screen_layout_preference(&self) -> AppScreenLayoutPreference {
        self.read_ui_prefs().screen_layout_preference()
    }

    #[flutter_rust_bridge::frb(sync)]
    pub fn set_screen_layout_preference(&self, pref: AppScreenLayoutPreference) {
        self.write_ui_prefs().set_screen_layout_preference(pref);
    }

    #[flutter_rust_bridge::frb(sync)]
    pub fn resolve_screen_layout(&self, width_dp: f64) -> AppScreenMode {
        self.read_ui_prefs().resolve_screen_layout(width_dp)
    }

    #[flutter_rust_bridge::frb(sync)]
    pub fn get_design_system(&self) -> AppDesignSystem {
        self.read_ui_prefs().design_system()
    }

    #[flutter_rust_bridge::frb(sync)]
    pub fn set_design_system(&self, system: AppDesignSystem) {
        self.write_ui_prefs().set_design_system(system);
    }

    #[flutter_rust_bridge::frb(sync)]
    pub fn active_design_system(&self, os_name: String) -> AppDesignSystem {
        self.read_ui_prefs().active_design_system(&os_name)
    }

    /// Returns whether OS enterprise root CAs are opted in for TLS connections (`37.1`).
    ///
    /// Default is `false`: `*.s3nomi.net` enforces strict WebPKI (`webpki-roots` only) +
    /// TLS 1.3 `X25519MLKEM768`.
    #[flutter_rust_bridge::frb(sync)]
    pub fn allow_enterprise_os_roots(&self) -> bool {
        self.read_ui_prefs().allow_enterprise_os_roots()
    }

    /// Opts in (`true`) or restores strict WebPKI + TLS 1.3 `X25519MLKEM768` (`false`) (`37.1`).
    #[flutter_rust_bridge::frb(sync)]
    pub fn set_allow_enterprise_os_roots(&self, allow: bool) {
        self.write_ui_prefs().set_allow_enterprise_os_roots(allow);
        crate::s3_client::set_allow_enterprise_os_roots_global(allow);
    }

    /// Returns whether opt-in Privacy Proxy Read routing via gateway HTTPS is enabled (`38.1.3`).
    #[flutter_rust_bridge::frb(sync)]
    pub fn privacy_proxy_read(&self) -> bool {
        if self.read_ui_prefs().privacy_proxy_read()
            || crate::s3_utils::explicit_privacy_proxy_read_global()
        {
            return true;
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            match self.inner.try_read() {
                Ok(inner) => {
                    crate::s3_client::effective_proxy_suppresses_direct_udp_for_endpoint_nonblocking(
                        Some(&inner.vault_auth.config().endpoint),
                    )
                }
                Err(_) => {
                    crate::s3_client::effective_proxy_suppresses_direct_udp_for_endpoint_nonblocking(
                        None,
                    )
                }
            }
        }
        #[cfg(target_arch = "wasm32")]
        {
            false
        }
    }

    /// Enables or disables opt-in Privacy Proxy Read routing via gateway HTTPS (`38.1.3`).
    #[flutter_rust_bridge::frb(sync)]
    pub fn set_privacy_proxy_read(&self, enabled: bool) {
        self.write_ui_prefs().set_privacy_proxy_read(enabled);
        crate::s3_utils::set_privacy_proxy_read_global(enabled);
        if !enabled {
            let _ = self.latest_commit_disposition_code.compare_exchange(
                4,
                0,
                std::sync::atomic::Ordering::AcqRel,
                std::sync::atomic::Ordering::Acquire,
            );
        }
    }

    /// Returns the active bucket's cached DataMap encryption posture without blocking on network I/O.
    #[flutter_rust_bridge::frb(sync)]
    pub fn active_bucket_datamap_posture(
        &self,
        bucket: Option<String>,
    ) -> super::config::ActiveBucketDataMapPosture {
        match self.inner.try_read() {
            Ok(inner) => inner
                .vault_auth
                .active_bucket_datamap_posture_nonblocking(bucket.as_deref()),
            Err(_) => super::config::ActiveBucketDataMapPosture {
                bucket: bucket.unwrap_or_default(),
                mode: super::config::DataMapEncryptionPostureMode::Unkeyed,
                key_fingerprint_short: None,
            },
        }
    }

    /// Returns the most recently observed `x-s3nomi-pending-notices` count for this session (`38.2`).
    #[flutter_rust_bridge::frb(sync)]
    pub fn pending_account_notices_count(&self) -> u32 {
        let inner = self.read_inner();
        if inner.oob_state.is_recovery_only() {
            return 0;
        }
        inner
            .vault_auth
            .clone_http_client()
            .advisory_headers()
            .pending_notices
            .unwrap_or(0)
    }

    /// Returns the sticky cached scheduled Zulu maintenance window for this session's configured
    /// endpoint (`0` network I/O).
    ///
    /// Remains `Active` across clock overrun, `502`/`503` gateway outages, and logout until the
    /// server explicitly reports `AllClear` at an equal or newer revision.
    #[flutter_rust_bridge::frb(sync)]
    pub fn current_maintenance_window(&self) -> Option<MaintenanceWindowStatus> {
        let endpoint = self
            .inner
            .try_read()
            .ok()
            .map(|inner| inner.vault_auth.config().endpoint.clone())?;
        crate::s3_client::get_maintenance_status_for_endpoint(&endpoint)
    }

    /// Returns the sticky cached scheduled Zulu maintenance window for an arbitrary endpoint
    /// origin (`0` network I/O), enabling pre-unlock banner display in `ConnectionView`.
    #[flutter_rust_bridge::frb(sync)]
    pub fn maintenance_window_for_endpoint(endpoint: String) -> Option<MaintenanceWindowStatus> {
        crate::s3_client::get_maintenance_status_for_endpoint(&endpoint)
    }

    /// Probes unauthenticated `GET /_s3nomi/maintenance` (`<= 64 KiB`, `Cache-Control: no-store`)
    /// for `endpoint_override` (or the session's configured endpoint), updating and returning the
    /// sticky maintenance status without throwing on offline/legacy `404` responses.
    pub fn probe_maintenance_window(
        &self,
        endpoint_override: Option<String>,
    ) -> Option<MaintenanceWindowStatus> {
        let (endpoint, cancel_flag) = {
            let inner = self.read_inner();
            if inner.oob_state.is_recovery_only()
                || inner.vault_auth.has_pending_unsealed_guardian_manifest()
            {
                return None;
            }
            let ep = endpoint_override
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| inner.vault_auth.config().endpoint.clone());
            let flag = std::sync::Arc::clone(&inner.vault_auth.clone_http_client().cancel_flag);
            (ep, flag)
        };
        let timeout = crate::s3_client::DEFAULT_METRICS_TIMEOUT;
        let _ = crate::s3_client::fetch_maintenance_status_from_endpoint(
            &endpoint,
            timeout,
            Some(cancel_flag.as_ref()),
        );
        crate::s3_client::get_maintenance_status_for_endpoint(&endpoint)
    }

    /// Returns the most recently observed `x-s3nomi-deactivation-reason` header for this session (`38.2`).
    #[flutter_rust_bridge::frb(sync)]
    pub fn gateway_deactivation_reason(&self) -> Option<String> {
        let inner = self.read_inner();
        if inner.oob_state.is_recovery_only() {
            return None;
        }
        inner
            .vault_auth
            .clone_http_client()
            .advisory_headers()
            .deactivation_reason
    }

    /// Returns `true` when the gateway signalled `x-s3nomi-deactivation-reason: lapsed_natural_expiry` (`38.2`).
    #[flutter_rust_bridge::frb(sync)]
    pub fn is_subscription_lapsed_natural_expiry(&self) -> bool {
        self.gateway_deactivation_reason()
            .as_deref()
            .is_some_and(|r| r.eq_ignore_ascii_case("lapsed_natural_expiry"))
    }

    /// Returns `true` strictly when the active authenticated gateway session most recently
    /// advertised `x-s3nomi-shares-eligible: true`. Defaults to `false` and resets to `false`
    /// on lock, credential forget, recovery-only mode, or endpoint/tenant context change.
    #[flutter_rust_bridge::frb(sync)]
    pub fn is_shares_eligible(&self) -> bool {
        let inner = self.read_inner();
        if inner.oob_state.is_recovery_only() {
            return false;
        }
        inner
            .vault_auth
            .clone_http_client()
            .advisory_headers()
            .shares_eligible
            .unwrap_or(false)
    }

    /// Returns `true` when the active gateway endpoint advertised `x-s3nomi-devnet: 1` / `true`.
    #[flutter_rust_bridge::frb(sync)]
    pub fn is_devnet_gateway(&self) -> bool {
        let inner = self.read_inner();
        if inner.oob_state.is_recovery_only() {
            return false;
        }
        inner.vault_auth.clone_http_client().is_devnet_gateway()
    }

    #[flutter_rust_bridge::frb(sync)]
    pub fn get_config(&self) -> ConnectionConfig {
        self.read_inner().vault_auth.config().clone()
    }

    #[flutter_rust_bridge::frb(sync)]
    pub fn update_config(&self, mut config: ConnectionConfig) {
        let mut inner = self.write_inner();
        let diff = inner.vault_auth.classify_config_change(&config);
        let trimmed_bucket = config.bucket.trim().to_string();

        if diff.context_changed {
            inner.oob_state.exit_recovery_mode();
            if let Ok(mut pending) = inner.pending_list_wire_overrides.lock() {
                pending.clear();
            }
            let matches_local = inner.spawned_server_matches_endpoint(&config.endpoint);
            inner.quota.reset(matches_local);
            if inner.catalog.reset_for_new_context(&trimmed_bucket) {
                config.bucket = trimmed_bucket;
            } else if trimmed_bucket.is_empty() {
                config.bucket.clear();
            } else {
                config.bucket = trimmed_bucket;
            }
        } else if !trimmed_bucket.is_empty() && validate_bucket_name(&trimmed_bucket).is_ok() {
            inner.catalog.register_and_activate_bucket(&trimmed_bucket);
            config.bucket = trimmed_bucket;
        } else if trimmed_bucket.is_empty() {
            config.bucket = inner.catalog.current_bucket().to_string();
        } else {
            config.bucket = trimmed_bucket;
        }

        inner.vault_auth.apply_updated_config(config, diff);
        #[cfg(not(target_arch = "wasm32"))]
        if !inner.vault_auth.config().endpoint.trim().is_empty() {
            crate::s3_client::set_active_endpoint_global(Some(&inner.vault_auth.config().endpoint));
        } else {
            crate::s3_client::set_active_endpoint_global(None);
        }
    }

    #[flutter_rust_bridge::frb(sync)]
    pub fn list_buckets(&self) -> Vec<String> {
        self.read_inner().catalog.buckets().to_vec()
    }

    #[flutter_rust_bridge::frb(sync)]
    pub fn current_bucket(&self) -> String {
        self.read_inner().catalog.current_bucket().to_string()
    }

    pub fn add_bucket(&self, name: String) -> Result<bool, S3nomiError> {
        let trimmed = name.trim();
        let mut inner = self.write_inner();
        inner
            .oob_state
            .ensure_not_recovery_only("Bucket creation")?;
        // s3nomi provisions buckets lazily on the first object write (PutObject);
        // PUT /{bucket} (CreateBucket) is not supported and returns 501 NotImplemented.
        let added = inner.catalog.add_bucket_local(trimmed)?;
        if added {
            let active = inner.catalog.current_bucket().to_string();
            inner.vault_auth.set_config_bucket(active);
        }
        Ok(added)
    }

    #[flutter_rust_bridge::frb(sync)]
    pub fn select_bucket(&self, name: String) -> bool {
        let trimmed = name.trim();
        let mut inner = self.write_inner();
        if inner.catalog.select_bucket_local(trimmed) {
            let active = inner.catalog.current_bucket().to_string();
            inner.vault_auth.set_config_bucket(active);
            true
        } else {
            false
        }
    }

    pub fn delete_bucket(&self, name: String) -> Result<bool, S3nomiError> {
        let trimmed = name.trim();
        let _prewarmed_siv_key = crate::transfer_engine::session_master_key_if_siv_needed(self)?;
        let (http_client, wire_keys, clean_tenant) = {
            let inner = self.read_inner();
            inner
                .oob_state
                .ensure_not_recovery_only("Bucket deletion")?;
            let http_client = inner.vault_auth.require_http_client_for_bucket(trimmed)?;
            let Some(local_keys) = inner.catalog.keys_for_deletable_bucket(trimmed) else {
                return Ok(false);
            };
            let mut wire_keys = Vec::with_capacity(local_keys.len());
            for lk in local_keys {
                let wk = crate::transfer_engine::resolve_wire_object_key_in_state(
                    &inner.vault_auth,
                    &inner.catalog,
                    trimmed,
                    &lk,
                    true,
                    true,
                )?;
                wire_keys.push(wk);
            }
            let clean_tenant = inner.vault_auth.config().tenant.trim().to_string();
            (http_client, wire_keys, clean_tenant)
        };
        http_client.delete_all_objects_in_bucket(trimmed, &wire_keys)?;
        crate::transfer_engine::vault_epoch::clear_bucket_vault_epoch_state(
            &http_client.endpoint,
            &clean_tenant,
            trimmed,
        );
        let mut inner = self.write_inner();
        let S3nomiSessionInner {
            vault_auth,
            catalog,
            quota,
            oob_state,
            ..
        } = &mut *inner;
        if let Some(next_active) = catalog.delete_bucket_local(trimmed, quota) {
            oob_state.evict_hydrated_bucket(trimmed);
            vault_auth.remove_verified_vault_bucket(trimmed);
            vault_auth.set_config_bucket(next_active);
            Ok(true)
        } else {
            Ok(false)
        }
    }

    #[flutter_rust_bridge::frb(ignore, name = "_rust_list_objects")]
    pub fn list_objects(&self) -> Vec<ObjectMetadata> {
        self.list_objects_in_bucket(None)
    }

    #[flutter_rust_bridge::frb(sync, name = "list_objects")]
    pub fn list_objects_in_bucket(&self, bucket: Option<String>) -> Vec<ObjectMetadata> {
        let inner = self.read_inner();
        let target_bucket = inner.catalog.resolve_target_bucket(bucket);
        inner.catalog.list_visible_objects_in_bucket(&target_bucket)
    }

    /// `O(1)` point lookup of a single object's metadata by exact key (`32.6`), replacing the
    /// `O(E × N)` full-bucket `listObjects()` clones in empty-folder creation loops. Returns
    /// `None` when the key is absent or is the reserved `.s3nomi-vault-canary.v3` marker.
    #[flutter_rust_bridge::frb(sync, name = "get_object_metadata")]
    pub fn get_object_metadata_in_bucket(
        &self,
        key: String,
        bucket: Option<String>,
    ) -> Option<ObjectMetadata> {
        let clean_key = normalize_object_key(&key);
        if clean_key.is_empty() || crate::s3_utils::is_reserved_vault_sentinel_key(clean_key) {
            return None;
        }
        let inner = self.read_inner();
        let target_bucket = inner.catalog.resolve_target_bucket(bucket);
        let cat_meta = inner
            .catalog
            .get_visible_object_in_bucket(&target_bucket, clean_key);
        let oob_coords = inner
            .oob_state
            .lookup_recovery_coordinates(&target_bucket, clean_key)
            .or_else(|| {
                inner
                    .oob_state
                    .lookup_hydrated_coordinates(&target_bucket, clean_key)
            });
        match (cat_meta, oob_coords) {
            (Some(mut meta), Some(coords)) => {
                if !crate::s3_utils::is_committed_datamap(&meta.data_map)
                    && crate::s3_utils::is_committed_datamap(&coords.data_map)
                    && (meta.size_bytes == 0
                        || coords.size_bytes == meta.size_bytes
                        || coords.file_length == meta.size_bytes)
                {
                    meta.data_map = coords.data_map;
                    meta.batch_offset = coords.batch_offset;
                    if coords.file_length > 0 {
                        meta.file_length = coords.file_length;
                    }
                    meta.is_standalone = coords.is_standalone
                        && coords.batch_offset == 0
                        && !clean_key.ends_with('/');
                    if meta.s3n_bind.is_none() {
                        meta.s3n_bind = coords.s3n_bind;
                    }
                } else if crate::s3_utils::is_committed_datamap(&meta.data_map) {
                    if coords.is_standalone && meta.batch_offset == 0 && !clean_key.ends_with('/') {
                        meta.is_standalone = true;
                    }
                    if meta.s3n_bind.is_none() && meta.data_map == coords.data_map {
                        meta.s3n_bind = coords.s3n_bind;
                    }
                }
                Some(meta)
            }
            (Some(meta), None) => Some(meta),
            (None, Some(coords))
                if inner.oob_state.is_worker_clone() || inner.oob_state.is_recovery_only() =>
            {
                let file_len = if coords.file_length > 0 {
                    coords.file_length
                } else {
                    coords.size_bytes
                };
                let size_bytes = if coords.size_bytes > 0 {
                    coords.size_bytes
                } else {
                    file_len
                };
                Some(ObjectMetadata {
                    key: clean_key.to_string(),
                    size_bytes,
                    data_map: coords.data_map,
                    batch_offset: coords.batch_offset,
                    file_length: file_len,
                    last_modified_epoch_ms: 0,
                    is_standalone: coords.is_standalone
                        && coords.batch_offset == 0
                        && !clean_key.ends_with('/'),
                    s3n_bind: coords.s3n_bind,
                })
            }
            _ => None,
        }
    }

    #[flutter_rust_bridge::frb(ignore, name = "_rust_add_object")]
    pub fn add_object(&self, item: ObjectMetadata) {
        self.add_object_in_bucket(item, None);
    }

    #[flutter_rust_bridge::frb(sync, name = "add_object")]
    pub fn add_object_in_bucket(&self, item: ObjectMetadata, bucket: Option<String>) {
        self.add_objects_batch_in_bucket(vec![item], bucket);
    }

    #[flutter_rust_bridge::frb(ignore, name = "_rust_add_objects_batch")]
    pub fn add_objects_batch(&self, items: Vec<ObjectMetadata>) {
        self.add_objects_batch_in_bucket(items, None);
    }

    #[flutter_rust_bridge::frb(sync, name = "add_objects_batch")]
    pub fn add_objects_batch_in_bucket(&self, items: Vec<ObjectMetadata>, bucket: Option<String>) {
        let mut inner = self.write_inner();
        if inner.oob_state.is_recovery_only() {
            return;
        }
        let target_bucket = inner.catalog.resolve_target_bucket(bucket);
        inner.upsert_objects(&target_bucket, items);
    }

    #[flutter_rust_bridge::frb(ignore, name = "_rust_remove_object")]
    pub fn remove_object(&self, key: String) -> Result<bool, S3nomiError> {
        self.remove_object_in_bucket(key, None)
    }

    #[flutter_rust_bridge::frb(name = "remove_object")]
    pub fn remove_object_in_bucket(
        &self,
        key: String,
        bucket: Option<String>,
    ) -> Result<bool, S3nomiError> {
        let clean_key = normalize_object_key(&key).to_string();
        reject_reserved_vault_sentinel_key(&clean_key)?;
        {
            let inner = self.read_inner();
            inner
                .oob_state
                .ensure_not_recovery_only("Object deletion")?;
        }
        let _prewarmed_siv_key = if !is_empty_or_slash_only_key(&clean_key) {
            crate::transfer_engine::session_master_key_if_siv_needed(self)?
        } else {
            None
        };
        let (http_client, target_bucket, wire_key) = {
            let inner = self.read_inner();
            inner
                .oob_state
                .ensure_not_recovery_only("Object deletion")?;
            let target_bucket = inner.catalog.resolve_target_bucket(bucket);
            let http_client = inner
                .vault_auth
                .require_http_client_for_bucket(&target_bucket)?;
            let exists = inner
                .catalog
                .get_visible_object_in_bucket(&target_bucket, &clean_key)
                .is_some();
            if is_empty_or_slash_only_key(&clean_key) || !exists {
                return Ok(false);
            }
            let wire_key = crate::transfer_engine::resolve_wire_object_key_in_state(
                &inner.vault_auth,
                &inner.catalog,
                &target_bucket,
                &clean_key,
                true,
                true,
            )?;
            (http_client, target_bucket, wire_key)
        };
        http_client.delete_object(&target_bucket, &wire_key)?;
        if !is_empty_or_slash_only_key(&clean_key)
            && !crate::s3_utils::is_reserved_vault_sentinel_key(&clean_key)
        {
            crate::transfer_engine::vault_epoch::maybe_advance_session_bucket_vault_epoch(
                self,
                &target_bucket,
            )?;
        }
        let mut key_set = HashSet::with_capacity(1);
        key_set.insert(clean_key);
        let removed = self.write_inner().remove_keys(&target_bucket, &key_set);
        Ok(removed > 0)
    }

    #[flutter_rust_bridge::frb(ignore)]
    pub fn remove_object_by_key(&self, key: String) -> Result<bool, S3nomiError> {
        self.remove_object(key)
    }

    /// Convenience wrapper (not exposed over FFI) running `fetch_gateway_metadata`,
    /// `apply_gateway_snapshot`, and paged object streaming via `for_each_gateway_object_page`
    /// without buffering the entire bucket catalog into a single `Vec`.
    #[flutter_rust_bridge::frb(ignore)]
    pub fn sync_from_gateway(&self) -> Result<usize, S3nomiError> {
        self.read_inner()
            .oob_state
            .ensure_not_recovery_only("Gateway sync")?;
        let meta = self.fetch_gateway_metadata()?;
        self.apply_gateway_snapshot(meta);
        if !self.current_bucket().trim().is_empty() {
            let _ = crate::transfer_engine::session_master_key_if_siv_needed(self)?;
            let source = self.object_stream_source();
            self.begin_object_sync();
            let res = for_each_gateway_object_page(&source, |page| {
                self.apply_object_page(page);
                Ok(())
            });
            // `32.14`: never prune past the `MAX_ACTIVE_BUCKET_OBJECTS` HTTP cap.
            self.finish_object_sync(res.is_ok(), source.is_listing_capped());
            res?;
        }
        Ok(self.read_inner().catalog.active_objects_len())
    }

    /// Local-state phase of a gateway sync; fast, so the write lock is held briefly.
    /// Returns the resulting number of known objects.
    #[flutter_rust_bridge::frb(sync)]
    pub fn apply_gateway_snapshot(&self, snapshot: GatewaySnapshot) -> usize {
        {
            let mut inner = self.write_inner();
            if inner.oob_state.is_recovery_only() {
                return inner.catalog.active_objects_len();
            }
            let S3nomiSessionInner {
                vault_auth,
                catalog,
                quota,
                ..
            } = &mut *inner;
            catalog.add_remote_buckets(&snapshot.buckets);
            if let Some(first) = catalog.activate_first_bucket_if_empty() {
                vault_auth.set_config_bucket(first);
            }

            let has_used_metrics = snapshot.tenant_used_bytes.is_some()
                || snapshot.tenant_monthly_used_bytes.is_some();
            catalog.prepare_pre_metrics_for_snapshot(has_used_metrics, snapshot.objects_listed);
            quota.apply_snapshot_telemetry(
                snapshot.tenant_quota_bytes,
                snapshot.tenant_used_bytes,
                snapshot.tenant_monthly_used_bytes,
                snapshot.tenant_monthly_quota_bytes,
                snapshot.pending_uploads,
                snapshot.spool_used_bytes,
                snapshot.spool_max_bytes,
            );

            catalog.merge_snapshot_listing(
                snapshot.objects,
                snapshot.objects_listed,
                snapshot.pending_uploads.is_some(),
                quota,
            );
        }

        self.apply_datamap_updates(snapshot.datamap_updates);
        self.read_inner().catalog.active_objects_len()
    }

    /// Network phase for gateway metadata (`list_buckets` and `/metrics` only).
    /// Pair with `stream_gateway_objects` for paginated object listing and
    /// `fetch_pending_datamaps` for datamap resolution.
    pub fn fetch_gateway_metadata(&self) -> Result<GatewaySnapshot, S3nomiError> {
        let (http_client, token, tenant) = {
            let inner = self.read_inner();
            inner
                .oob_state
                .ensure_not_recovery_only("Gateway metadata fetch")?;
            (
                inner.vault_auth.require_http_client()?,
                inner.vault_auth.effective_metrics_token(),
                inner.vault_auth.config().tenant.clone(),
            )
        };
        let (buckets, quota_hdrs) = http_client.list_buckets_with_quota()?;
        let effective_tenant = VaultAuthState::resolve_and_verify_gateway_tenant(
            &tenant,
            quota_hdrs.tenant_id.as_deref(),
        )?;
        if !effective_tenant.is_empty() {
            self.write_inner()
                .vault_auth
                .apply_resolved_gateway_tenant(&effective_tenant);
        }
        let mut snapshot = GatewaySnapshot {
            buckets,
            objects: Vec::new(),
            objects_listed: false,
            datamap_updates: Vec::new(),
            tenant_used_bytes: quota_hdrs.used_bytes,
            tenant_quota_bytes: quota_hdrs.quota_bytes,
            tenant_monthly_used_bytes: quota_hdrs.monthly_used_bytes,
            tenant_monthly_quota_bytes: quota_hdrs.monthly_quota_bytes,
            ..GatewaySnapshot::default()
        };
        if let Ok((200, body)) = http_client.fetch_metrics(token.as_deref().map(String::as_str)) {
            let parsed = parse_metrics_response_for_tenant(200, &body, &effective_tenant);
            if parsed.tenant_used_bytes.is_some() {
                snapshot.tenant_used_bytes = parsed.tenant_used_bytes;
            }
            if parsed.tenant_quota_bytes.is_some() {
                snapshot.tenant_quota_bytes = parsed.tenant_quota_bytes;
            }
            if parsed.tenant_monthly_used_bytes.is_some() {
                snapshot.tenant_monthly_used_bytes = parsed.tenant_monthly_used_bytes;
            }
            if parsed.tenant_monthly_quota_bytes.is_some() {
                snapshot.tenant_monthly_quota_bytes = parsed.tenant_monthly_quota_bytes;
            }
            snapshot.pending_uploads = parsed.pending_uploads;
            snapshot.spool_used_bytes = parsed.spool_used_bytes;
            snapshot.spool_max_bytes = parsed.spool_max_bytes;
        }
        Ok(snapshot)
    }

    /// Snapshot of what is needed to stream the current bucket's listing. Returned as an
    /// opaque handle so `secret_key` stays in Rust memory while releasing the session lock.
    #[flutter_rust_bridge::frb(sync)]
    pub fn object_stream_source(&self) -> GatewayListSource {
        let inner = self.read_inner();
        let cfg = inner.vault_auth.config();
        let cached_mk = inner.vault_auth.cached_derived_key();
        let effective_path_mode = if inner.vault_auth.path_mode() == ProfilePathMode::Siv
            && cached_mk.is_none()
            && !inner.vault_auth.has_vault_key_configured()
            && !inner.vault_auth.is_path_mode_explicit()
        {
            ProfilePathMode::Cleartext
        } else {
            inner.vault_auth.path_mode()
        };
        GatewayListSource::new_with_siv(
            cfg.endpoint.clone(),
            cfg.access_key.clone(),
            cfg.secret_key.clone(),
            inner.catalog.current_bucket().to_string(),
            effective_path_mode,
            cached_mk,
            Arc::clone(&inner.pending_list_wire_overrides),
        )
    }

    /// Starts a streamed object sync: resets the set of keys seen remotely.
    #[flutter_rust_bridge::frb(sync)]
    pub fn begin_object_sync(&self) {
        let mut inner = self.write_inner();
        if inner.oob_state.is_recovery_only() {
            return;
        }
        if let Ok(mut pending) = inner.pending_list_wire_overrides.lock() {
            pending.clear();
        }
        inner.catalog.begin_page_sync();
    }

    /// Merges one streamed page of remote objects into local state.
    #[flutter_rust_bridge::frb(sync)]
    pub fn apply_object_page(&self, page: Vec<ObjectMetadata>) -> usize {
        let mut inner = self.write_inner();
        if inner.oob_state.is_recovery_only() {
            return inner.catalog.active_objects_len();
        }
        let page_keys: Vec<String> = page
            .iter()
            .map(|o| normalize_object_key(&o.key).to_string())
            .filter(|k| !k.is_empty())
            .collect();
        let S3nomiSessionInner {
            catalog,
            quota,
            oob_state,
            pending_list_wire_overrides,
            ..
        } = &mut *inner;
        let current = catalog.current_bucket().to_string();
        if let Ok(mut pending) = pending_list_wire_overrides.lock() {
            for k in &page_keys {
                if let Some(opt_wire) = pending.remove(&(current.clone(), k.clone())) {
                    match opt_wire {
                        Some(raw_wire) => {
                            catalog.record_raw_wire_key_override(&current, k, raw_wire);
                        }
                        None => {
                            catalog.remove_raw_wire_key_override(&current, k);
                        }
                    }
                }
            }
        }
        let count = catalog.merge_gateway_page(page, quota);
        oob_state.reconcile_after_gateway_page_merge(&current, &page_keys, |k| {
            catalog.get_visible_object_in_bucket(&current, k)
        });
        count
    }

    /// Ends a streamed object sync. Prunes local objects absent from the remote
    /// listing only when `complete` is true (i.e. the stream finished without error)
    /// AND `streamCapped` is false (`32.14`): when HTTP pagination halted at
    /// `MAX_ACTIVE_BUCKET_OBJECTS` the catalog is only partially known, so unseen
    /// local objects past the cap must never be pruned.
    #[flutter_rust_bridge::frb(sync)]
    pub fn finish_object_sync(&self, complete: bool, stream_capped: bool) -> usize {
        let mut inner = self.write_inner();
        if inner.oob_state.is_recovery_only() {
            return inner.catalog.active_objects_len();
        }
        let S3nomiSessionInner {
            catalog,
            quota,
            oob_state,
            pending_list_wire_overrides,
            ..
        } = &mut *inner;
        let current = catalog.current_bucket().to_string();
        if let Ok(mut pending) = pending_list_wire_overrides.lock() {
            for ((bkt, k), opt_wire) in pending.drain() {
                if bkt == current {
                    match opt_wire {
                        Some(raw_wire) => {
                            catalog.record_raw_wire_key_override(&bkt, &k, raw_wire);
                        }
                        None => {
                            catalog.remove_raw_wire_key_override(&bkt, &k);
                        }
                    }
                }
            }
        }
        let count = catalog.finish_page_sync(complete, stream_capped, quota);
        if complete && !stream_capped {
            oob_state.prune_absent_hydrated_keys(&current, |k| {
                catalog.get_visible_object_in_bucket(&current, k).is_some()
            });
        }
        count
    }

    /// `true` once gateway-page ingestion into the active bucket halted at
    /// `MAX_ACTIVE_BUCKET_OBJECTS` (`32.14`): the explorer surfaces this as a
    /// partial-catalog diagnostic instead of treating the listing as complete.
    #[flutter_rust_bridge::frb(sync)]
    pub fn is_active_bucket_ingest_capped(&self) -> bool {
        self.read_inner().catalog.is_active_bucket_ingest_capped()
    }

    #[flutter_rust_bridge::frb(sync)]
    pub fn get_quota_info(&self) -> StorageQuotaInfo {
        let inner = self.read_inner();
        inner.quota.compute_quota_info(
            inner.catalog.local_multi_bucket_used_bytes(),
            inner.catalog.local_multi_bucket_pending_uploads(),
            inner.catalog.local_counted_pending_uploads(),
        )
    }

    #[flutter_rust_bridge::frb(sync)]
    pub fn list_folders_and_files(&self, prefix: String) -> S3FolderListing {
        self.read_inner().catalog.list_folders_and_files(&prefix)
    }

    /// Lists and aborts orphaned S3 multipart uploads in `bucket` (defaulting to the active bucket)
    /// older than `min_age_secs` (defaulting to `86_400`s = 24 hours) that do not match any active
    /// local multipart upload on this endpoint (`31.5`).
    pub fn cleanup_stale_multipart_uploads(
        &self,
        bucket: Option<String>,
        min_age_secs: Option<u64>,
    ) -> Result<MultipartCleanupResult, S3nomiError> {
        let (http_client, target_bucket) = {
            let inner = self.read_inner();
            inner
                .oob_state
                .ensure_not_recovery_only("Multipart upload cleanup")?;
            let target_bucket = inner.catalog.resolve_target_bucket(bucket);
            let http_client = inner
                .vault_auth
                .require_http_client_for_bucket(&target_bucket)?;
            (http_client, target_bucket)
        };
        let min_age = match min_age_secs {
            Some(secs) => std::time::Duration::from_secs(secs),
            None => crate::transfer_engine::DEFAULT_STALE_MULTIPART_AGE,
        };
        let summary = crate::transfer_engine::abort_stale_multipart_uploads(
            &http_client,
            &target_bucket,
            min_age,
        )?;
        Ok(MultipartCleanupResult {
            listed_count: summary.listed_count,
            aborted_count: summary.aborted_count,
            skipped_active_count: summary.skipped_active_count,
            skipped_recent_count: summary.skipped_recent_count,
            failed_count: summary.failed_count,
        })
    }

    /// Prepares SigV4-signed `DELETE` abort requests for all locally active multipart uploads
    /// matching this session's endpoint (for best-effort Web `pagehide`/`beforeunload` cleanup).
    /// Excludes browser-forbidden Fetch headers (`host`, `content-length`, case-insensitive) and
    /// never exposes `secret_key` (`31.5`).
    #[flutter_rust_bridge::frb(sync)]
    pub fn prepare_active_multipart_abort_requests(&self) -> Vec<SignedAbortRequest> {
        let http_client = {
            let inner = self.read_inner();
            let Ok(client) = inner.vault_auth.require_http_client() else {
                return Vec::new();
            };
            client
        };
        if http_client.ensure_secure_transport().is_err() {
            return Vec::new();
        }
        let active = crate::transfer_engine::active_uploads_for_endpoint(&http_client.endpoint);
        if active.is_empty() {
            return Vec::new();
        }
        active
            .into_iter()
            .filter_map(|(bucket, key, upload_id)| {
                let clean_bucket = normalize_bucket_name(&bucket);
                let clean_key = normalize_object_key(&key);
                let clean_uid = upload_id.trim();
                if clean_bucket.is_empty() || clean_key.is_empty() || clean_uid.is_empty() {
                    return None;
                }
                if crate::s3_utils::validate_bucket_name(clean_bucket).is_err() {
                    return None;
                }
                let path = crate::s3_utils::object_path(clean_bucket, clean_key);
                let query = format!("uploadId={}", crate::s3_utils::uri_encode(clean_uid, false));
                let url = format!("{}{}?{}", http_client.endpoint, path, query);
                let signed_headers =
                    http_client.sign_request("DELETE", &path, &query, &[], &[], None);
                let headers: Vec<(String, String)> = signed_headers
                    .iter()
                    .filter_map(|(name, value)| {
                        let key_str = name.as_str();
                        if key_str.eq_ignore_ascii_case("host")
                            || key_str.eq_ignore_ascii_case("content-length")
                        {
                            return None;
                        }
                        value
                            .to_str()
                            .ok()
                            .map(|val_str| (key_str.to_string(), val_str.to_string()))
                    })
                    .collect();
                Some(SignedAbortRequest { url, headers })
            })
            .collect()
    }

    /// Validates share URL syntax, `#capsule_key` token length, and SSRF/HTTPS transport rules
    /// synchronously without leaking the `#fragment` secret (`35.3`).
    #[flutter_rust_bridge::frb(sync)]
    pub fn validate_share_link_url_input(
        share_url: String,
        origin_override: Option<String>,
    ) -> Result<bool, S3nomiError> {
        let parsed =
            crate::share_links::parse_share_link_url(&share_url, origin_override.as_deref())?;
        Ok(parsed.is_deep_link)
    }

    /// Mints a zero-knowledge `S3S\x01` share capsule for a standalone-committed (`is_standalone &&
    /// batch_offset == 0`) object, registers it via `POST /_s3nomi/shares`, and returns the formatted
    /// `https://<origin>/s/<share_id>#<capsule_key>` link inside a `ZeroizeOnDrop` struct (`35.3`).
    #[allow(clippy::too_many_arguments)]
    pub fn create_object_share_link(
        &self,
        key: String,
        bucket: Option<String>,
        include_filename: bool,
        ttl_secs: Option<u64>,
        max_opens: Option<u64>,
        allow_raw_ciphertext: bool,
        share_origin: Option<String>,
    ) -> Result<CreatedShareLink, S3nomiError> {
        let minted = crate::share_links::mint_and_register_object_share_link(
            self,
            &key,
            bucket,
            include_filename,
            ttl_secs,
            max_opens,
            allow_raw_ciphertext,
            share_origin.as_deref(),
        )?;
        Ok(CreatedShareLink {
            share_id: minted.share_id.clone(),
            bucket: minted.bucket.clone(),
            key: minted.key.clone(),
            share_url: minted.share_url.clone(),
            deep_link_url: minted.deep_link_url.clone(),
            created_at_ms: minted.created_at_ms,
            expires_at_ms: minted.expires_at_ms,
            max_opens: minted.max_opens,
            is_raw_ciphertext: minted.is_raw_ciphertext,
            has_verified_blake3_etag: minted.has_verified_blake3_etag,
            display_filename: minted.display_filename.clone(),
            output_size_bytes: minted.output_size_bytes,
        })
    }

    /// Lists share links for `bucket` (optionally filtered to `key`) via `GET /_s3nomi/shares`,
    /// surfacing `admin_disabled` legal takedown status (`35.3`).
    pub fn list_object_share_links(
        &self,
        key: Option<String>,
        bucket: Option<String>,
    ) -> Result<Vec<ShareLinkListItem>, S3nomiError> {
        let items =
            crate::share_links::list_object_share_links_for_session(self, key.as_deref(), bucket)?;
        Ok(items
            .into_iter()
            .map(|r| ShareLinkListItem {
                share_id: r.share_id,
                bucket: r.bucket,
                key: r.key,
                created_at_ms: r.created_at_ms,
                expires_at_ms: r.expires_at_ms,
                max_opens: r.max_opens,
                open_count: r.open_count,
                admin_disabled: r.admin_disabled,
            })
            .collect())
    }

    /// Revokes an active share link via `DELETE /_s3nomi/shares/{share_id}` (`35.3`).
    pub fn revoke_object_share_link(
        &self,
        share_id: String,
        bucket: Option<String>,
    ) -> Result<(), S3nomiError> {
        crate::share_links::revoke_object_share_link_for_session(self, &share_id, bucket)
    }

    /// Fetches `GET /_s3nomi/shares/{share_id}` unauthenticated (`Policy::none()`, `<= 8 KiB`) and
    /// unseals the `S3S\x01` capsule into an opaque `ZeroizeOnDrop` [`OpenedShareLink`] handle (`35.3`).
    pub fn open_shared_link_capsule(
        &self,
        share_url: String,
        origin_override: Option<String>,
    ) -> Result<OpenedShareLink, S3nomiError> {
        #[cfg(target_arch = "wasm32")]
        {
            let _ = (share_url, origin_override);
            Err(S3nomiError::out_of_band_udp_blocked(
                "Native zero-browser P2P QUIC share receiver is unavailable in browser WASM; open the /s/<share_id>#<capsule_key> link in the browser",
            ))
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            let cancel_flag = {
                let inner = self.read_inner();
                inner.vault_auth.clone_http_client().cancel_flag.clone()
            };
            let handle = crate::share_links::fetch_and_unseal_share_link(
                &share_url,
                origin_override.as_deref(),
                Some(cancel_flag.as_ref()),
            )?;
            let share_id = handle.share_id.clone();
            let share_origin = handle.share_origin.clone();
            let display_filename = handle.capsule.display_filename.clone();
            let suggested_filename = handle.suggested_filename();
            let output_size_bytes = handle.output_size_bytes();
            let wire_size_bytes = handle.capsule.file_length;
            let expires_at_ms = handle.capsule.expires_at_unix_ms;
            let is_raw_ciphertext = handle.is_raw_ciphertext();
            let has_verified_blake3_etag = handle.has_verified_blake3_etag();
            Ok(OpenedShareLink {
                handle: std::sync::Mutex::new(Some(std::sync::Arc::new(handle))),
                share_id,
                share_origin,
                display_filename,
                suggested_filename,
                output_size_bytes,
                wire_size_bytes,
                expires_at_ms,
                is_raw_ciphertext,
                has_verified_blake3_etag,
            })
        }
    }

    /// Streams and decrypts/verifies an [`OpenedShareLink`] strictly via native `oob_read` QUIC
    /// into an `O_NOFOLLOW` `0600` `AtomicPartFile` inside the session Downloads directory (`35.3`).
    pub fn download_opened_share_to_downloads_dir(
        &self,
        opened: &OpenedShareLink,
    ) -> Result<ReceivedShareDownloadResult, S3nomiError> {
        #[cfg(target_arch = "wasm32")]
        {
            let _ = opened;
            Err(S3nomiError::out_of_band_udp_blocked(
                "Native zero-browser P2P QUIC share download is unavailable in browser WASM",
            ))
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            let (dl_dir, custom_seeds, cancel_flag, telemetry) = {
                let inner = self.read_inner();
                let dir = match inner.downloads_dir_override.as_deref() {
                    Some(p) => validate_downloads_dir_path(p)?,
                    None => get_platform_downloads_dir(),
                };
                let seeds = inner.oob_state.custom_bootstrap_seeds().to_vec();
                let cancel = inner.vault_auth.clone_http_client().cancel_flag.clone();
                let telem = std::sync::Arc::clone(inner.oob_state.telemetry());
                (dir, seeds, cancel, telem)
            };
            let handle = {
                let guard = opened.handle.lock().unwrap_or_else(|e| e.into_inner());
                guard.as_ref().map(std::sync::Arc::clone).ok_or_else(|| {
                    S3nomiError::share_capsule_invalid(
                        "Opened share link handle has already been closed or scrubbed",
                    )
                })?
            };
            let outcome = crate::share_links::download_unsealed_share_oob_to_downloads_dir(
                handle.as_ref(),
                &dl_dir,
                &custom_seeds,
                Some(cancel_flag.as_ref()),
            )?;
            telemetry.record_oob_read_completed();
            Ok(ReceivedShareDownloadResult {
                saved_path: outcome.committed_path.unwrap_or_default(),
                share_id: handle.share_id.clone(),
                display_filename: handle.capsule.display_filename.clone(),
                wire_bytes_read: outcome.wire_bytes_read,
                output_bytes_written: outcome.output_bytes_written,
                is_raw_ciphertext: handle.is_raw_ciphertext(),
                verified_blake3_etag: outcome.verified_blake3_etag,
            })
        }
    }

    /// Streams and decrypts/verifies an [`OpenedShareLink`] strictly via native `oob_read` QUIC
    /// into an `O_NOFOLLOW` `0600` `AtomicPartFile` at `target_path` (`35.3`).
    pub fn download_opened_share_to_path(
        &self,
        opened: &OpenedShareLink,
        target_path: String,
        overwrite: bool,
    ) -> Result<ReceivedShareDownloadResult, S3nomiError> {
        #[cfg(target_arch = "wasm32")]
        {
            let _ = (opened, target_path, overwrite);
            Err(S3nomiError::out_of_band_udp_blocked(
                "Native zero-browser P2P QUIC share download is unavailable in browser WASM",
            ))
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            let (custom_seeds, cancel_flag, telemetry) = {
                let inner = self.read_inner();
                let seeds = inner.oob_state.custom_bootstrap_seeds().to_vec();
                let cancel = inner.vault_auth.clone_http_client().cancel_flag.clone();
                let telem = std::sync::Arc::clone(inner.oob_state.telemetry());
                (seeds, cancel, telem)
            };
            let handle = {
                let guard = opened.handle.lock().unwrap_or_else(|e| e.into_inner());
                guard.as_ref().map(std::sync::Arc::clone).ok_or_else(|| {
                    S3nomiError::share_capsule_invalid(
                        "Opened share link handle has already been closed or scrubbed",
                    )
                })?
            };
            let outcome = crate::share_links::download_unsealed_share_oob_to_path(
                handle.as_ref(),
                &target_path,
                overwrite,
                &custom_seeds,
                Some(cancel_flag.as_ref()),
            )?;
            telemetry.record_oob_read_completed();
            Ok(ReceivedShareDownloadResult {
                saved_path: outcome.committed_path.unwrap_or(target_path),
                share_id: handle.share_id.clone(),
                display_filename: handle.capsule.display_filename.clone(),
                wire_bytes_read: outcome.wire_bytes_read,
                output_bytes_written: outcome.output_bytes_written,
                is_raw_ciphertext: handle.is_raw_ciphertext(),
                verified_blake3_etag: outcome.verified_blake3_etag,
            })
        }
    }

    /// Queries the active bucket's versioning mode via `GET /{bucket}?versioning=` (`38.2`).
    pub fn get_active_bucket_versioning(&self) -> Result<BucketVersioningMode, S3nomiError> {
        let (http_client, active_bucket) = {
            let inner = self.read_inner();
            inner
                .oob_state
                .ensure_not_recovery_only("Bucket versioning query")?;
            let tb = inner.catalog.current_bucket().trim().to_string();
            let target_bucket = if tb.is_empty() {
                inner.vault_auth.config().bucket.trim().to_string()
            } else {
                tb
            };
            if target_bucket.is_empty() {
                return Err(S3nomiError::invalid_bucket_name(
                    "Select an active bucket before querying bucket versioning",
                ));
            }
            validate_bucket_name(&target_bucket)?;
            let client = inner
                .vault_auth
                .require_http_client_for_bucket(&target_bucket)?;
            (client, target_bucket)
        };
        http_client.get_bucket_versioning(&active_bucket)
    }

    /// Updates the active bucket's versioning mode via `PUT /{bucket}?versioning=` (`38.2`).
    pub fn set_active_bucket_versioning(
        &self,
        mode: BucketVersioningMode,
    ) -> Result<BucketVersioningMode, S3nomiError> {
        let (http_client, active_bucket) = {
            let inner = self.read_inner();
            inner
                .oob_state
                .ensure_not_recovery_only("Bucket versioning update")?;
            let tb = inner.catalog.current_bucket().trim().to_string();
            let target_bucket = if tb.is_empty() {
                inner.vault_auth.config().bucket.trim().to_string()
            } else {
                tb
            };
            if target_bucket.is_empty() {
                return Err(S3nomiError::invalid_bucket_name(
                    "Select an active bucket before updating bucket versioning",
                ));
            }
            validate_bucket_name(&target_bucket)?;
            let client = inner
                .vault_auth
                .require_http_client_for_bucket(&target_bucket)?;
            (client, target_bucket)
        };
        http_client.put_bucket_versioning(&active_bucket, mode)
    }

    /// Fetches zero-email statutory and account notices via `GET /_s3nomi/notices` (`38.2`).
    pub fn fetch_account_notices(&self) -> Result<Vec<AccountNoticeItem>, S3nomiError> {
        let http_client = {
            let inner = self.read_inner();
            inner
                .oob_state
                .ensure_not_recovery_only("Account notices fetch")?;
            inner.vault_auth.require_http_client()?
        };
        http_client.list_account_notices()
    }

    /// Acknowledges an account or statutory notice via `POST /_s3nomi/notices/{notice_id}/ack` (`38.2`).
    pub fn acknowledge_account_notice(&self, notice_id: String) -> Result<(), S3nomiError> {
        let http_client = {
            let inner = self.read_inner();
            inner
                .oob_state
                .ensure_not_recovery_only("Account notice acknowledgement")?;
            inner.vault_auth.require_http_client()?
        };
        http_client.acknowledge_account_notice(&notice_id)
    }

    /// Exports persisted multi-device `client_instance_id` and per-`(endpoint, tenant, bucket)`
    /// `.s3nomi-vault-epoch.v3` clocks into JSON for durable local persistence (`38.1`).
    #[flutter_rust_bridge::frb(sync)]
    pub fn export_persisted_vault_epoch_state_json() -> String {
        crate::transfer_engine::vault_epoch::export_persisted_vault_epoch_state_json()
            .unwrap_or_default()
    }

    /// Restores persisted `client_instance_id` and monotonic `.s3nomi-vault-epoch.v3` clocks
    /// from durable local storage JSON (`38.1`).
    #[flutter_rust_bridge::frb(sync)]
    pub fn restore_persisted_vault_epoch_state_json(raw_json: String) -> Result<(), S3nomiError> {
        crate::transfer_engine::vault_epoch::set_persisted_vault_epoch_state_json(&raw_json)
    }

    /// Verifies remote `.s3nomi-vault-epoch.v3` anti-rollback state for `bucket` (defaulting to
    /// `current_bucket()`) whenever this device has a persisted clock `> 0` (`38.1`).
    pub fn verify_active_bucket_vault_epoch(
        &self,
        bucket: Option<String>,
    ) -> Result<(), S3nomiError> {
        let target_bucket = {
            let inner = self.read_inner();
            let tb = inner.catalog.resolve_target_bucket(bucket);
            if tb.trim().is_empty() {
                inner.vault_auth.config().bucket.trim().to_string()
            } else {
                tb
            }
        };
        if target_bucket.trim().is_empty() {
            return Ok(());
        }
        validate_bucket_name(&target_bucket)?;
        crate::transfer_engine::vault_epoch::maybe_verify_session_bucket_vault_epoch(
            self,
            &target_bucket,
        )
    }

    /// Performs a single coalesced coordinator-level `.s3nomi-vault-epoch.v3` bump for `bucket`
    /// (defaulting to `current_bucket()`) after a completed user upload or delete batch (`38.1`).
    pub fn advance_active_bucket_vault_epoch(
        &self,
        bucket: Option<String>,
    ) -> Result<(), S3nomiError> {
        let target_bucket = {
            let inner = self.read_inner();
            let tb = inner.catalog.resolve_target_bucket(bucket);
            if tb.trim().is_empty() {
                inner.vault_auth.config().bucket.trim().to_string()
            } else {
                tb
            }
        };
        if target_bucket.trim().is_empty() {
            return Ok(());
        }
        validate_bucket_name(&target_bucket)?;
        crate::transfer_engine::vault_epoch::maybe_advance_session_bucket_vault_epoch_coalesced(
            self,
            &target_bucket,
        )
    }

    /// Returns the most recent `Verify-on-Commit` disposition recorded on this session (`38.1`).
    #[flutter_rust_bridge::frb(sync)]
    pub fn latest_commit_verification_disposition(&self) -> Option<CommitVerificationDisposition> {
        match self
            .latest_commit_disposition_code
            .load(std::sync::atomic::Ordering::Acquire)
        {
            1 => Some(CommitVerificationDisposition::SpooledPendingCommit),
            2 => Some(CommitVerificationDisposition::CommittedVerifiedP2p),
            3 => Some(CommitVerificationDisposition::CommittedUnverifiedNoUdp),
            4 => Some(CommitVerificationDisposition::CommittedSkippedPrivacyProxy),
            _ => None,
        }
    }

    /// Records the latest Web OOB sidecar `Verify-on-Commit` disposition on this session (`38.1`).
    #[flutter_rust_bridge::frb(sync)]
    pub fn record_web_commit_verification_disposition(
        &self,
        disposition: CommitVerificationDisposition,
    ) {
        self.set_latest_commit_verification_disposition_internal(Some(disposition));
    }

    #[flutter_rust_bridge::frb(ignore)]
    pub(crate) fn set_latest_commit_verification_disposition_internal(
        &self,
        disposition: Option<CommitVerificationDisposition>,
    ) {
        let code = match disposition {
            None => 0,
            Some(CommitVerificationDisposition::SpooledPendingCommit) => 1,
            Some(CommitVerificationDisposition::CommittedVerifiedP2p) => 2,
            Some(CommitVerificationDisposition::CommittedUnverifiedNoUdp) => 3,
            Some(CommitVerificationDisposition::CommittedSkippedPrivacyProxy) => 4,
        };
        self.latest_commit_disposition_code
            .store(code, std::sync::atomic::Ordering::Release);
    }

    #[flutter_rust_bridge::frb(ignore)]
    #[allow(clippy::type_complexity)]
    fn fetch_and_import_lapsed_manifest(
        &self,
    ) -> Result<
        (
            String,
            String,
            ProfilePathMode,
            Zeroizing<[u8; 32]>,
            Zeroizing<Vec<u8>>,
            crate::transfer_engine::ManifestExportSummary,
            crate::transfer_engine::ImportedOfflineManifest,
        ),
        S3nomiError,
    > {
        let (http_client, target_bucket, mut clean_tenant, path_mode) = {
            let inner = self.read_inner();
            inner
                .oob_state
                .ensure_not_recovery_only("Lapsed manifest rescue")?;
            let tb = inner.catalog.current_bucket().trim().to_string();
            let target_bucket = if tb.is_empty() {
                inner.vault_auth.config().bucket.trim().to_string()
            } else {
                tb
            };
            if target_bucket.is_empty() {
                return Err(S3nomiError::invalid_bucket_name(
                    "Select an active bucket before rescuing your manifest",
                ));
            }
            validate_bucket_name(&target_bucket)?;
            if !inner.vault_auth.has_vault_key_configured() {
                return Err(S3nomiError::missing_vault_key(
                    "Vault passphrase or cached vault key is required to seal and mount .s3nomi-manifest.v3 recovery",
                ));
            }
            let client = inner
                .vault_auth
                .require_http_client_for_bucket(&target_bucket)?;
            let tenant = inner.vault_auth.config().tenant.trim().to_string();
            (client, target_bucket, tenant, inner.vault_auth.path_mode())
        };

        if clean_tenant.is_empty() {
            if let Ok((_, quota_hdrs)) = http_client.list_buckets_with_quota() {
                if let Some(tid) = quota_hdrs.tenant_id {
                    let trimmed = tid.trim().to_string();
                    if !trimmed.is_empty() {
                        self.write_inner()
                            .vault_auth
                            .apply_resolved_gateway_tenant(&trimmed);
                        clean_tenant = trimmed;
                    }
                }
            }
        }

        if clean_tenant.is_empty() {
            return Err(S3nomiError::invalid_tenant_name(
                "Tenant ID is required to seal and mount a sovereign .s3nomi-manifest.v3 rescue archive",
            ));
        }
        validate_tenant_name(&clean_tenant)?;

        let derived_key = Zeroizing::new(self.derive_vault_key()?);
        let (sealed_bytes_raw, export_summary) =
            crate::transfer_engine::export_remote_bucket_manifest_to_bytes_with_siv_decode(
                &http_client,
                &target_bucket,
                &crate::s3_client::ManifestQueryOptions::default(),
                crate::transfer_engine::ManifestArchiveFormat::SealedV3,
                Some(*derived_key),
                path_mode == ProfilePathMode::Siv,
            )?;
        let sealed_bytes = Zeroizing::new(sealed_bytes_raw);

        let imported = crate::transfer_engine::import_offline_manifest_from_bytes_in_bucket(
            &sealed_bytes,
            Some(*derived_key),
            Some(&target_bucket),
            None,
            None,
        )?;
        Ok((
            target_bucket,
            clean_tenant,
            path_mode,
            derived_key,
            sealed_bytes,
            export_summary,
            imported,
        ))
    }

    #[flutter_rust_bridge::frb(ignore)]
    fn mount_lapsed_recovery_into_session(
        &self,
        target_bucket: &str,
        clean_tenant: String,
        path_mode: ProfilePathMode,
        derived_key: Zeroizing<[u8; 32]>,
        imported: crate::transfer_engine::ImportedOfflineManifest,
    ) {
        let mut inner = self.write_inner();
        let mut pre_recovery_cfg = inner
            .oob_state
            .take_pre_recovery_config()
            .unwrap_or_else(|| inner.vault_auth.config().clone());
        let pre_keyless_vk = inner.vault_auth.keyless_vault_key();
        pre_recovery_cfg.passphrase.zeroize();
        pre_recovery_cfg.passphrase.clear();
        let lapsed_seal_creds = if !clean_tenant.is_empty()
            && pre_recovery_cfg.tenant.trim() == clean_tenant
            && !pre_recovery_cfg.endpoint.trim().is_empty()
            && !pre_recovery_cfg.access_key.trim().is_empty()
            && !pre_recovery_cfg.secret_key.is_empty()
        {
            Some(crate::session_core::RecoverySealableCredentials {
                endpoint: pre_recovery_cfg.endpoint.trim().to_string(),
                access_key: pre_recovery_cfg.access_key.trim().to_string(),
                secret_key: pre_recovery_cfg.secret_key.clone(),
                vault_key: pre_keyless_vk,
            })
        } else {
            None
        };
        inner.vault_auth.forget_credentials();
        inner.catalog.clear_all();
        inner.quota.reset(false);
        self.set_latest_commit_verification_disposition_internal(None);

        let recovery_cfg = ConnectionConfig {
            endpoint: String::new(),
            bucket: target_bucket.to_string(),
            access_key: String::new(),
            secret_key: String::new(),
            tenant: clean_tenant,
            passphrase: String::new(),
        };
        inner.vault_auth.apply_updated_config(
            recovery_cfg,
            crate::session_core::ConfigChangeDiff {
                context_changed: true,
                credentials_changed: true,
                secret_key_changed: true,
                next_derived_key: Some(derived_key),
                next_keyless_vault_key: None,
            },
        );
        #[cfg(not(target_arch = "wasm32"))]
        crate::s3_client::set_active_endpoint_global(None);
        inner.vault_auth.set_path_mode(path_mode);

        inner.catalog.register_and_activate_bucket(target_bucket);
        inner.upsert_objects(target_bucket, imported.objects);
        if path_mode == ProfilePathMode::Siv
            && imported.archive_format != crate::transfer_engine::ManifestArchiveFormat::SealedV3
            && imported.detected_siv_keys
        {
            for (logical_k, wire_k) in imported.raw_wire_key_overrides {
                inner
                    .catalog
                    .record_raw_wire_key_override(target_bucket, &logical_k, wire_k);
            }
        }
        inner
            .catalog
            .mark_active_bucket_ingest_capped(imported.ingest_capped);
        inner.oob_state.enter_recovery_mode(
            false,
            "sealed_v3".to_string(),
            target_bucket,
            imported.coordinates_by_key,
            Some(pre_recovery_cfg),
        );
        inner
            .oob_state
            .set_recovery_sealable_credentials(lapsed_seal_creds);
    }

    /// Pulls the active bucket's sealed `.s3nomi-manifest.v3` via `GET /_s3nomi/manifest/{bucket}`
    /// (allowed up to `64 MiB` during `lapsed_natural_expiry`), immediately mounts Read-Only
    /// Out-of-Band P2P recovery on this session, and returns the sealed manifest bytes (`38.2`).
    pub fn export_lapsed_manifest_and_mount_oob_recovery(&self) -> Result<Vec<u8>, S3nomiError> {
        let (
            target_bucket,
            clean_tenant,
            path_mode,
            derived_key,
            mut sealed_bytes,
            _summary,
            imported,
        ) = self.fetch_and_import_lapsed_manifest()?;
        self.mount_lapsed_recovery_into_session(
            &target_bucket,
            clean_tenant,
            path_mode,
            derived_key,
            imported,
        );
        Ok(std::mem::take(&mut *sealed_bytes))
    }

    /// Pulls the active bucket's sealed `.s3nomi-manifest.v3` via `GET /_s3nomi/manifest/{bucket}`
    /// (`64 MiB` post-expiry rescue allowance), writes it atomically to `target_path` via
    /// `fs_security::AtomicPartFile` (`O_NOFOLLOW`, `0600`, `(dev, ino)` verification, respecting
    /// `overwrite`), mounts Read-Only OOB P2P recovery into `self`, and returns
    /// [`RecoveryManifestExportResult`] (`38.2`).
    pub fn export_lapsed_manifest_to_path_and_mount_oob_recovery(
        &self,
        target_path: String,
        overwrite: bool,
    ) -> Result<RecoveryManifestExportResult, S3nomiError> {
        #[cfg(target_arch = "wasm32")]
        {
            let _ = (target_path, overwrite);
            Err(S3nomiError::internal(
                "Filesystem path manifest rescue is unavailable on Web; use exportLapsedManifestAndMountOobRecovery",
            ))
        }

        #[cfg(not(target_arch = "wasm32"))]
        {
            use std::io::Write;

            let trimmed_target =
                crate::transfer_engine::validate_download_target_path_syntax(&target_path)?;
            let file_path = std::path::Path::new(trimmed_target);
            let resolved_target = crate::fs_security::validate_and_prepare_download_target(
                trimmed_target,
                overwrite,
            )?;
            let parent_dir = resolved_target
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or_else(|| std::path::Path::new("."));
            let mut part_file =
                crate::fs_security::AtomicPartFile::create_sibling(parent_dir, file_path)?;

            let (
                target_bucket,
                clean_tenant,
                path_mode,
                derived_key,
                sealed_bytes,
                export_summary,
                imported,
            ) = self.fetch_and_import_lapsed_manifest()?;

            part_file
                .file_mut()?
                .write_all(&sealed_bytes)
                .map_err(|e| {
                    S3nomiError::internal(format!("Failed writing {}: {e}", file_path.display()))
                })?;
            part_file.sync_and_close()?;
            part_file.commit_to_target(&resolved_target, file_path, overwrite)?;
            let disp =
                crate::fs_security::enforce_private_file_security_after_commit(&resolved_target)?;
            self.record_private_save_acl_disposition(disp);
            drop(sealed_bytes);

            self.mount_lapsed_recovery_into_session(
                &target_bucket,
                clean_tenant,
                path_mode,
                derived_key,
                imported,
            );

            Ok(RecoveryManifestExportResult {
                saved_path: resolved_target.to_string_lossy().to_string(),
                exported_entries: export_summary.exported_entries as u64,
                skipped_uncommitted_entries: export_summary.skipped_uncommitted_entries as u64,
                archive_bytes_written: export_summary.archive_bytes_written,
                sealed_v3: true,
            })
        }
    }

    /// Checks for compromise-proof 2-of-2 (`Ed25519 + FIPS 204 ML-DSA-65`) signed application
    /// updates from `manifest_url_override` (defaulting to `https://releases.s3nomi.net/latest.json`)
    /// and cross-verifies the decentralized Autonomi `ML-DSA-65` `Pointer` witness over QUIC
    /// unless `privacy_proxy_read` is enabled (`39.2`).
    pub fn check_for_updates(
        &self,
        manifest_url_override: Option<String>,
    ) -> Result<UpdateCheckReport, S3nomiError> {
        #[cfg(target_arch = "wasm32")]
        {
            let _ = manifest_url_override;
            Err(S3nomiError::internal(
                "Native self-updater is unavailable in browser WASM",
            ))
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            if !crate::api::client::config::compiled_release_attestation_info().updater_supported {
                return Err(S3nomiError::internal(
                    "Native self-updater is disabled in store or unsupported platform builds",
                ));
            }
            let privacy_proxy_read = self.read_ui_prefs().privacy_proxy_read()
                || crate::s3_utils::explicit_privacy_proxy_read_global()
                || crate::s3_client::effective_proxy_suppresses_direct_udp_for_endpoint(Some(
                    manifest_url_override
                        .as_deref()
                        .unwrap_or(s3nomi_loader_verify::DEFAULT_RELEASE_MANIFEST_URL),
                ));
            let (custom_seeds, cancel_flag) = {
                let inner = self.read_inner();
                (
                    inner.oob_state.custom_bootstrap_seeds().to_vec(),
                    inner.vault_auth.clone_http_client().cancel_flag.clone(),
                )
            };
            let manifest_url_ref = manifest_url_override.as_deref();
            let custom_seeds_ref = custom_seeds.as_slice();
            let cancel_flag_ref = cancel_flag.as_ref();
            let outcome = std::thread::scope(|s| {
                match std::thread::Builder::new()
                    .name("s3nomi-updater".to_string())
                    .stack_size(crate::oob_read::client_pool::NATIVE_WORKER_STACK_BYTES)
                    .spawn_scoped(s, || {
                        crate::updater::check_for_app_updates(
                            manifest_url_ref,
                            custom_seeds_ref,
                            privacy_proxy_read,
                            false,
                            Some(cancel_flag_ref),
                        )
                    }) {
                    Ok(handle) => match handle.join() {
                        Ok(res) => res,
                        Err(panic_payload) => std::panic::resume_unwind(panic_payload),
                    },
                    Err(_) => crate::updater::check_for_app_updates(
                        manifest_url_ref,
                        custom_seeds_ref,
                        privacy_proxy_read,
                        false,
                        Some(cancel_flag_ref),
                    ),
                }
            })?;
            Ok(outcome.into())
        }
    }

    /// Re-fetches and verifies the 2-of-2 (`Ed25519 + FIPS 204 ML-DSA-65`) signed release
    /// manifest, cross-verifies the Autonomi `ML-DSA-65` `Pointer` witness over QUIC unless
    /// `privacy_proxy_read` is enabled, and downloads + stages the verified `0600` Android `.apk`
    /// inside `staging_root` with zero path re-open TOCTOU.
    pub fn download_and_stage_android_apk_update(
        &self,
        staging_root: String,
        manifest_url_override: Option<String>,
    ) -> Result<StagedApkUpdateReport, S3nomiError> {
        #[cfg(target_arch = "wasm32")]
        {
            let _ = (staging_root, manifest_url_override);
            Err(S3nomiError::internal(
                "Native Android APK self-updater is unavailable in browser WASM",
            ))
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            if !crate::api::client::config::compiled_release_attestation_info().updater_supported {
                return Err(S3nomiError::internal(
                    "Direct Android APK self-updater is disabled in store or unsupported platform builds",
                ));
            }
            let trimmed_root = staging_root.trim();
            if trimmed_root.is_empty() {
                return Err(S3nomiError::filesystem_security(
                    "Android APK updater staging directory path cannot be empty",
                ));
            }
            let privacy_proxy_read = self.read_ui_prefs().privacy_proxy_read()
                || crate::s3_utils::explicit_privacy_proxy_read_global()
                || crate::s3_client::effective_proxy_suppresses_direct_udp_for_endpoint(Some(
                    manifest_url_override
                        .as_deref()
                        .unwrap_or(s3nomi_loader_verify::DEFAULT_RELEASE_MANIFEST_URL),
                ));
            let (custom_seeds, cancel_flag) = {
                let inner = self.read_inner();
                (
                    inner.oob_state.custom_bootstrap_seeds().to_vec(),
                    inner.vault_auth.clone_http_client().cancel_flag.clone(),
                )
            };
            let staging_root_path = std::path::Path::new(trimmed_root);
            let manifest_url_ref = manifest_url_override.as_deref();
            let custom_seeds_ref = custom_seeds.as_slice();
            let cancel_flag_ref = cancel_flag.as_ref();
            let outcome = std::thread::scope(|s| {
                match std::thread::Builder::new()
                    .name("s3nomi-apk-updater".to_string())
                    .stack_size(crate::oob_read::client_pool::NATIVE_WORKER_STACK_BYTES)
                    .spawn_scoped(s, || {
                        crate::updater::download_and_stage_verified_android_apk_update(
                            manifest_url_ref,
                            staging_root_path,
                            custom_seeds_ref,
                            privacy_proxy_read,
                            false,
                            Some(cancel_flag_ref),
                        )
                    }) {
                    Ok(handle) => match handle.join() {
                        Ok(res) => res,
                        Err(panic_payload) => std::panic::resume_unwind(panic_payload),
                    },
                    Err(_) => crate::updater::download_and_stage_verified_android_apk_update(
                        manifest_url_ref,
                        staging_root_path,
                        custom_seeds_ref,
                        privacy_proxy_read,
                        false,
                        Some(cancel_flag_ref),
                    ),
                }
            })?;
            Ok(outcome.into())
        }
    }

    /// Returns the active local vault unlock posture (`33.1`).
    #[flutter_rust_bridge::frb(sync)]
    pub fn get_unlock_posture(&self) -> VaultUnlockPosture {
        self.read_inner().vault_auth.get_unlock_posture()
    }

    /// Updates the local vault unlock posture in-place (`33.1`).
    #[flutter_rust_bridge::frb(sync)]
    pub fn set_unlock_posture(&self, posture: VaultUnlockPosture) {
        self.write_inner().vault_auth.set_unlock_posture(posture);
    }

    /// Returns `true` when `"m": "conn"` minted a fresh 256-bit vault key that must still be
    /// exported and confirmed before uploads or vault canary writes are permitted (`33.1`).
    #[flutter_rust_bridge::frb(sync)]
    pub fn is_recovery_kit_backup_required(&self) -> bool {
        self.read_inner()
            .vault_auth
            .is_recovery_kit_backup_required()
    }

    /// Clears the mandatory Complete Recovery Kit save gate after the user confirms saving their
    /// freshly minted key (`33.1`).
    #[flutter_rust_bridge::frb(sync)]
    pub fn confirm_recovery_kit_backup_saved(&self) {
        self.write_inner()
            .vault_auth
            .confirm_recovery_kit_backup_saved();
    }

    /// Imports a canonical `.s3nomi-kit` JSON file, `s3nomi-kit-v1:` token, or `s3nomi://claim/v1#`
    /// QR URI from bytes (zeroizing the input buffer immediately) (`33.1`).
    ///
    /// - `"claim"`: installs endpoint/tenant/bucket/S3 creds + keyless `vk` (`derived_key = BLAKE3(vk, tenant)`).
    /// - `"conn"`: installs endpoint/tenant/bucket/S3 creds and `path_mode` with NO vault key and
    ///   returns `requires_vault_passphrase = true` so the user enters their Vault Passphrase for
    ///   either initial setup or connecting another device to an existing passphrase vault.
    /// - `"rotate"`: rotates S3 `ak`/`sk` on an already-unlocked vault with matching `(endpoint, tenant)`
    ///   while preserving `derived_key`, `keyless_vault_key`, `verified_vault_buckets`,
    ///   `vault_canary_guard_enabled`, and `current_bucket()`.
    pub fn import_kit_or_token_from_bytes(
        &self,
        kit_bytes: Vec<u8>,
        posture: VaultUnlockPosture,
    ) -> Result<UnlockedProfileSummary, S3nomiError> {
        let mut kit_guard = Zeroizing::new(kit_bytes);
        let parsed = ParsedRecoveryKitV1::parse_bytes(&kit_guard);
        kit_guard.zeroize();
        self.apply_parsed_recovery_kit(parsed?, posture)
    }

    /// Imports a standalone post-KDF Guardian claim JSON (`{"v":1,"m":"guardian_claim",...,"mk":...}`)
    /// emitted by `s3nomi-cli guardian combine -o` without double-deriving `master_key` (`44.1`).
    ///
    /// Preserves optional pre-KDF `keyless_vault_key` (`kvk`) so Complete Recovery Kit export and
    /// 24-word BIP-39 display continue working after keyless Guardian recovery.
    pub fn import_guardian_claim_from_bytes(
        &self,
        claim_bytes: Vec<u8>,
        posture: VaultUnlockPosture,
    ) -> Result<UnlockedProfileSummary, S3nomiError> {
        let mut claim_guard = Zeroizing::new(claim_bytes);
        let parsed_res =
            crate::guardian_recovery::GuardianClaimPayloadV1::from_guardian_claim_json_strict(
                &claim_guard,
            );
        claim_guard.zeroize();
        let mut claim = parsed_res?;
        let master_key = Zeroizing::new(claim.vault_key);
        let keyless_vk = claim.keyless_vault_key.take();
        let path_mode = match claim.path_mode {
            crate::guardian_recovery::GuardianPathMode::Siv => ProfilePathMode::Siv,
            crate::guardian_recovery::GuardianPathMode::Cleartext => ProfilePathMode::Cleartext,
        };
        let cfg = ConnectionConfig {
            endpoint: std::mem::take(&mut claim.endpoint),
            tenant: std::mem::take(&mut claim.tenant),
            bucket: std::mem::take(&mut claim.bucket),
            access_key: std::mem::take(&mut claim.access_key),
            secret_key: std::mem::take(&mut claim.secret_key),
            passphrase: String::new(),
        };
        drop(claim);
        Ok(self.install_unlocked_profile_into_session(
            cfg,
            *master_key,
            keyless_vk,
            path_mode,
            posture,
            false,
            false,
            false,
        ))
    }

    fn apply_parsed_recovery_kit(
        &self,
        mut kit: ParsedRecoveryKitV1,
        posture: VaultUnlockPosture,
    ) -> Result<UnlockedProfileSummary, S3nomiError> {
        match kit.mode {
            KitMode::Claim => {
                let vk = Zeroizing::new(kit.vault_key.take().ok_or_else(|| {
                    S3nomiError::missing_vault_key(
                        "Complete Recovery Kit (\"claim\") must contain a 256-bit vault key (vk)",
                    )
                })?);
                let master_key = Zeroizing::new(
                    crate::crypto_v3::derive_master_key_from_vault_key(&vk, &kit.tenant)?,
                );
                let cfg = ConnectionConfig {
                    endpoint: std::mem::take(&mut kit.endpoint),
                    tenant: std::mem::take(&mut kit.tenant),
                    bucket: std::mem::take(&mut kit.bucket),
                    access_key: std::mem::take(&mut kit.access_key),
                    secret_key: std::mem::take(&mut kit.secret_key),
                    passphrase: String::new(),
                };
                Ok(self.install_unlocked_profile_into_session(
                    cfg,
                    *master_key,
                    Some(*vk),
                    kit.path_mode,
                    posture,
                    false,
                    false,
                    false,
                ))
            }
            KitMode::Conn => {
                let clean_bucket = normalize_bucket_name(&kit.bucket).to_string();
                let cfg = ConnectionConfig {
                    endpoint: std::mem::take(&mut kit.endpoint),
                    tenant: std::mem::take(&mut kit.tenant),
                    bucket: clean_bucket.clone(),
                    access_key: std::mem::take(&mut kit.access_key),
                    secret_key: std::mem::take(&mut kit.secret_key),
                    passphrase: String::new(),
                };
                let summary_ep = cfg.endpoint.clone();
                let summary_tid = cfg.tenant.clone();
                let summary_ak = cfg.access_key.clone();
                {
                    let mut inner = self.write_inner();
                    inner.oob_state.exit_recovery_mode();
                    let matches_local = inner.spawned_server_matches_endpoint(&cfg.endpoint);
                    inner.quota.reset(matches_local);
                    let _ = inner.catalog.reset_for_new_context(&clean_bucket);
                    let diff = crate::session_core::ConfigChangeDiff {
                        context_changed: true,
                        secret_key_changed: true,
                        credentials_changed: true,
                        next_derived_key: None,
                        next_keyless_vault_key: None,
                    };
                    inner.vault_auth.apply_updated_config(cfg, diff);
                    #[cfg(not(target_arch = "wasm32"))]
                    if !inner.vault_auth.config().endpoint.trim().is_empty() {
                        crate::s3_client::set_active_endpoint_global(Some(
                            &inner.vault_auth.config().endpoint,
                        ));
                    } else {
                        crate::s3_client::set_active_endpoint_global(None);
                    }
                    inner.vault_auth.set_path_mode(kit.path_mode);
                    inner.vault_auth.set_unlock_posture(posture);
                    inner.vault_auth.set_recovery_kit_backup_required(false);
                }
                Ok(UnlockedProfileSummary {
                    endpoint: summary_ep,
                    tenant: summary_tid,
                    bucket: clean_bucket,
                    access_key: summary_ak,
                    path_mode: kit.path_mode.into(),
                    posture,
                    requires_recovery_kit_backup: false,
                    requires_vault_passphrase: true,
                    vault_fingerprint: String::new(),
                    upgraded_security_epoch: false,
                    low_entropy_pin_warning: false,
                })
            }
            KitMode::Rotate => self.apply_rotation_kit(kit, posture),
        }
    }

    /// Registers a fresh `SLOT4-SAS4-PIN4` hybrid `X-Wing` (`X25519 + ML-KEM-768`) pairing slot
    /// on the relay (`POST <origin>/api/pair/init`) with local CSPRNG `pin4` retained strictly
    /// in zeroizing Rust memory (`33.2.2`, `40.2.2`).
    pub fn start_pairing_code_session(
        &self,
        site_origin: Option<String>,
    ) -> Result<(PairingRelayHandle, StartedPairingCodeInfo), S3nomiError> {
        let origin = site_origin
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(crate::claim_pairing::DEFAULT_PAIRING_SITE_ORIGIN);
        let allow_roots = self.allow_enterprise_os_roots();
        let active = crate::claim_pairing::init_pairing_slot_on_relay(origin, allow_roots)?;
        let mut code_guard = active.formatted_code();
        let info = StartedPairingCodeInfo {
            formatted_code: std::mem::take(&mut *code_guard),
            slot_id: active.slot_id().to_string(),
            expires_in_secs: active.expires_in_secs(),
            site_origin: active.site_origin().to_string(),
        };
        let handle = PairingRelayHandle {
            active: Mutex::new(Some(active)),
            pending_rotate_kit: Mutex::new(None),
            info: info.clone(),
        };
        Ok((handle, info))
    }

    /// Polls `POST <origin>/api/pair/consume` once, returning `Ok(None)` while `202 Accepted` or
    /// decapsulating/applying `"claim"`, `"conn"`, `"rotate"`, or `GuardianShare` payloads on `200 OK`.
    pub fn poll_and_apply_pairing_code(
        &self,
        handle: &PairingRelayHandle,
        posture: VaultUnlockPosture,
    ) -> Result<Option<PairingConsumeOutcome>, S3nomiError> {
        let cached_rotate = {
            let mut guard = handle
                .pending_rotate_kit
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            guard.take()
        };
        let mut payload = if let Some(kit) = cached_rotate {
            crate::claim_pairing::ParsedClaimOrPairingPayloadV1::RecoveryKit(kit)
        } else {
            let active_copy = {
                let guard = handle.active.lock().unwrap_or_else(|e| e.into_inner());
                let Some(ref active) = *guard else {
                    return Err(S3nomiError::pairing_slot_expired(
                        "Pairing slot handle is closed or already consumed",
                    ));
                };
                Zeroizing::new(active.clone())
            };
            let allow_roots = self.allow_enterprise_os_roots();
            let Some(fetched) =
                crate::claim_pairing::poll_consume_pairing_slot(&active_copy, allow_roots)?
            else {
                return Ok(None);
            };
            fetched
        };

        match &mut payload {
            crate::claim_pairing::ParsedClaimOrPairingPayloadV1::RecoveryKit(kit) => {
                let is_rotate = matches!(kit.mode, KitMode::Rotate);
                if is_rotate && !self.has_vault_key() {
                    // Retain the consumed rotation kit in zeroizing Rust memory so the one-shot
                    // relay slot is not burned when the user unlocks after polling.
                    let stashed = std::mem::take(kit);
                    let mut guard = handle
                        .pending_rotate_kit
                        .lock()
                        .unwrap_or_else(|e| e.into_inner());
                    *guard = Some(stashed);
                    return Err(S3nomiError::missing_vault_key(
                        "Unlock the vault before applying a key-rotation pairing kit",
                    ));
                }
                let was_sealed_profile = is_rotate
                    && self.get_unlock_posture() == VaultUnlockPosture::SealedLocalProfile;
                let effective_posture = if was_sealed_profile {
                    VaultUnlockPosture::SealedLocalProfile
                } else {
                    posture
                };
                let summary = self.apply_parsed_recovery_kit(kit.clone(), effective_posture)?;
                handle.close();
                Ok(Some(PairingConsumeOutcome {
                    unlocked_profile: Some(summary),
                    guardian_quorum_progress: None,
                    reseal_profile_recommended: was_sealed_profile,
                    has_pending_offline_manifest: false,
                }))
            }
            crate::claim_pairing::ParsedClaimOrPairingPayloadV1::GuardianShare {
                share_bytes,
                manifest_bytes,
            } => {
                handle.close();
                let mut taken_share = Zeroizing::new(std::mem::take(share_bytes));
                let taken_manifest = manifest_bytes
                    .take()
                    .filter(|m| !m.is_empty())
                    .map(Zeroizing::new);
                let card_res = crate::guardian_recovery::decode_guardian_share_input(&taken_share);
                taken_share.zeroize();
                let card = card_res?;
                let outcome =
                    self.stage_verified_guardian_card_or_unlock(card, taken_manifest, posture)?;
                Ok(Some(outcome))
            }
        }
    }

    /// Decodes and MAC-verifies a single `S3G\x01` Guardian share (raw binary, QR URI, fragment URI,
    /// `.s3nomi-guardian-kit` JSON, or QR SVG) inside `ZeroizeOnDrop` Rust RAM, staging it until
    /// quorum (`>= threshold`) is met and automatically combining & unlocking the vault (`33.2`, `40.2`).
    pub fn stage_guardian_share_or_unlock(
        &self,
        raw_share_input: Vec<u8>,
        posture: VaultUnlockPosture,
    ) -> Result<PairingConsumeOutcome, S3nomiError> {
        let mut raw_guard = Zeroizing::new(raw_share_input);
        let decoded_res = decode_guardian_share_or_kit_or_svg_input(&raw_guard);
        raw_guard.zeroize();
        let (card, opt_manifest) = decoded_res?;
        let manifest_guard = opt_manifest.filter(|m| !m.is_empty());
        self.stage_verified_guardian_card_or_unlock(card, manifest_guard, posture)
    }

    /// Clears and zeroizes any partially staged `S3G\x01` Guardian shares and optional manifest
    /// sidecar held inside `S3nomiSession` RAM (`33.2`, `40.2`).
    #[flutter_rust_bridge::frb(sync)]
    pub fn clear_staged_guardian_shares(&self) {
        self.write_inner().vault_auth.clear_staged_guardian_shares();
    }

    /// Returns non-secret progress metadata for any partially staged `S3G\x01` Guardian shares
    /// held inside `S3nomiSession` `ZeroizeOnDrop` RAM, or `None` when none are staged (`33.2`, `40.2`).
    #[flutter_rust_bridge::frb(sync)]
    pub fn staged_guardian_quorum_progress(&self) -> Option<GuardianQuorumProgress> {
        self.read_inner()
            .vault_auth
            .staged_guardian_quorum_progress()
    }

    /// Mints a `T`-of-`N` `S3G\x01` Family Guardian share set (`2 <= threshold <= total <= 5`)
    /// inside an opaque `ZeroizeOnDrop` [`MintedGuardianSetHandle`] without exposing `K_rec`,
    /// share coordinates, or vault secrets across FFI (`40.2`).
    pub fn mint_family_guardian_set(
        &self,
        threshold: u8,
        total: u8,
        include_manifest_snapshot: bool,
    ) -> Result<(MintedGuardianSetHandle, MintedGuardianSetSummary), S3nomiError> {
        crate::guardian_recovery::validate_guardian_quorum(threshold, total)?;

        let (endpoint, tenant, active_bucket, access_key, mut secret_key, path_mode, http_client) = {
            let inner = self.read_inner();
            inner
                .oob_state
                .ensure_not_recovery_only("Minting Family Guardian shares")?;
            let cfg = inner.vault_auth.config();
            let cur_bkt = inner.catalog.current_bucket().trim();
            let active_bucket = if cur_bkt.is_empty() {
                normalize_bucket_name(&cfg.bucket).to_string()
            } else {
                normalize_bucket_name(cur_bkt).to_string()
            };
            (
                cfg.endpoint.trim().to_string(),
                cfg.tenant.trim().to_string(),
                active_bucket,
                cfg.access_key.trim().to_string(),
                Zeroizing::new(cfg.secret_key.clone()),
                inner.vault_auth.path_mode(),
                inner
                    .vault_auth
                    .clone_http_client_for_bucket(if cur_bkt.is_empty() {
                        cfg.bucket.trim()
                    } else {
                        cur_bkt
                    }),
            )
        };

        if endpoint.is_empty() {
            return Err(S3nomiError::invalid_endpoint(
                "Endpoint is required to mint Family Guardian shares",
            ));
        }
        ensure_endpoint_secure_transport(&endpoint)?;
        if tenant.is_empty() {
            return Err(S3nomiError::invalid_tenant_name(
                "Tenant ID is required to mint Family Guardian shares",
            ));
        }
        validate_tenant_name(&tenant)?;
        if active_bucket.is_empty() {
            return Err(S3nomiError::invalid_bucket_name(
                "Select an active bucket before minting Family Guardian shares",
            ));
        }
        validate_bucket_name(&active_bucket)?;
        if access_key.is_empty() || secret_key.trim().is_empty() {
            return Err(S3nomiError::auth_failed(
                "Access Key ID and Secret Access Key are required to mint Family Guardian shares",
            ));
        }
        validate_s3_credential_pair(&access_key, &secret_key)?;

        let master_key = Zeroizing::new(self.derive_vault_key()?);
        let keyless_vault_key = self.read_inner().vault_auth.keyless_vault_key();
        let claim = crate::guardian_recovery::GuardianClaimPayloadV1 {
            endpoint,
            tenant,
            bucket: active_bucket.clone(),
            access_key,
            secret_key: std::mem::take(&mut *secret_key),
            vault_key: *master_key,
            keyless_vault_key,
            path_mode: match path_mode {
                ProfilePathMode::Siv => crate::guardian_recovery::GuardianPathMode::Siv,
                ProfilePathMode::Cleartext => crate::guardian_recovery::GuardianPathMode::Cleartext,
            },
        };
        let minted = crate::guardian_recovery::mint_guardian_share_set(&claim, threshold, total)?;
        drop(claim);

        let (sealed_manifest_bytes, manifest_object_count) = if include_manifest_snapshot {
            let (inner_manifest_raw, export_summary) =
                crate::transfer_engine::export_remote_bucket_manifest_to_bytes_with_siv_decode(
                    &http_client,
                    &active_bucket,
                    &crate::s3_client::ManifestQueryOptions::default(),
                    crate::transfer_engine::ManifestArchiveFormat::SealedV3,
                    Some(*master_key),
                    path_mode == ProfilePathMode::Siv,
                )?;
            let inner_manifest = Zeroizing::new(inner_manifest_raw);
            let sealed = Zeroizing::new(crate::guardian_recovery::seal_manifest_for_guardian_set(
                &minted.k_rec,
                &inner_manifest,
            )?);
            drop(inner_manifest);
            (Some(sealed), export_summary.exported_entries as u64)
        } else {
            (None, 0)
        };

        let summary = MintedGuardianSetSummary {
            set_badge: minted.set_badge.clone(),
            threshold: minted.threshold,
            total: minted.total,
            includes_manifest_snapshot: sealed_manifest_bytes.is_some(),
            manifest_object_count,
        };
        let handle = MintedGuardianSetHandle {
            inner: Mutex::new(Some(MintedGuardianSetInternal {
                minted,
                sealed_manifest_bytes,
            })),
            summary: summary.clone(),
            last_save_non_persistent_acl: std::sync::atomic::AtomicBool::new(false),
        };
        Ok((handle, summary))
    }

    /// Mounts a previously unsealed Guardian offline manifest snapshot (stashed in `ZeroizeOnDrop`
    /// RAM when `stage_guardian_share_or_unlock` or `poll_and_apply_pairing_code` combined a
    /// `.s3nomi-guardian-kit` quorum) into Read-Only Out-of-Band Autonomi P2P Recovery (`40.2`).
    pub fn mount_pending_guardian_offline_manifest(
        &self,
        raw_ciphertext_only: bool,
    ) -> Result<OfflineManifestRecoverySummary, S3nomiError> {
        let (mut manifest_bytes, bucket, tenant, derived_key, path_mode, guardian_seal_creds) = {
            let mut inner = self.write_inner();
            let manifest_bytes = inner
                .vault_auth
                .take_pending_unsealed_guardian_manifest()
                .ok_or_else(|| {
                    S3nomiError::not_found(
                        "No pending Guardian offline manifest snapshot is available to mount",
                    )
                })?;
            let derived_key =
                Zeroizing::new(inner.vault_auth.cached_derived_key().ok_or_else(|| {
                    S3nomiError::missing_vault_key(
                        "Session vault key is required to mount pending Guardian offline manifest",
                    )
                })?);
            let keyless_vk = inner.vault_auth.keyless_vault_key();
            let cfg = inner.vault_auth.config();
            let cur_bkt = inner.catalog.current_bucket().trim();
            let bucket = if cur_bkt.is_empty() {
                cfg.bucket.trim().to_string()
            } else {
                cur_bkt.to_string()
            };
            let tenant = cfg.tenant.trim().to_string();
            let path_mode = inner.vault_auth.path_mode();
            let seal_creds = if !raw_ciphertext_only
                && !cfg.endpoint.trim().is_empty()
                && !cfg.access_key.trim().is_empty()
                && !cfg.secret_key.is_empty()
            {
                Some(crate::session_core::RecoverySealableCredentials {
                    endpoint: cfg.endpoint.trim().to_string(),
                    access_key: cfg.access_key.trim().to_string(),
                    secret_key: cfg.secret_key.clone(),
                    vault_key: keyless_vk,
                })
            } else {
                None
            };
            (
                manifest_bytes,
                bucket,
                tenant,
                derived_key,
                path_mode,
                seal_creds,
            )
        };
        let raw_bytes = std::mem::take(&mut *manifest_bytes);
        let summary = self.mount_offline_manifest_recovery_with_prederived_key_from_bytes(
            raw_bytes,
            bucket,
            tenant,
            *derived_key,
            Some(path_mode),
            raw_ciphertext_only,
        )?;
        if let Some(creds) = guardian_seal_creds {
            self.write_inner()
                .oob_state
                .set_recovery_sealable_credentials(Some(creds));
        }
        Ok(summary)
    }

    /// Scrubs and zeroizes any unmounted Guardian offline manifest snapshot stashed in session RAM
    /// (called once live `verify_and_connect()` succeeds) (`40.2`).
    #[flutter_rust_bridge::frb(sync)]
    pub fn clear_pending_guardian_offline_manifest(&self) {
        self.write_inner()
            .vault_auth
            .clear_pending_guardian_offline_manifest();
    }

    /// Returns `true` when an unsealed Guardian offline manifest snapshot is waiting in session RAM (`40.2`).
    #[flutter_rust_bridge::frb(sync)]
    pub fn has_pending_guardian_offline_manifest(&self) -> bool {
        match self.inner.try_read() {
            Ok(g) => g.vault_auth.has_pending_unsealed_guardian_manifest(),
            Err(std::sync::TryLockError::Poisoned(p)) => p
                .into_inner()
                .vault_auth
                .has_pending_unsealed_guardian_manifest(),
            Err(std::sync::TryLockError::WouldBlock) => false,
        }
    }

    /// Forwards an opaque held Guardian share from the local `0600` `O_NOFOLLOW` drawer to a
    /// remote `SLOT4-SAS4-PIN4` `X-Wing` pairing slot without reconstructing `K_rec` or exposing
    /// vault secrets in helper RAM or Dart heap (`40.2`).
    pub fn forward_held_guardian_share_to_pairing_code(
        &self,
        share_id: String,
        pairing_code: String,
        site_origin: Option<String>,
        custom_dir: Option<String>,
    ) -> Result<(), S3nomiError> {
        let valid_id = crate::fs_security::validate_held_guardian_share_id(&share_id)?;
        #[cfg(target_arch = "wasm32")]
        {
            let _ = (valid_id, pairing_code, site_origin, custom_dir);
            Err(S3nomiError::internal(
                "Local held guardian shares drawer is unavailable in browser WASM; use forwardGuardianShareBytesToPairingCode",
            ))
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            let code_guard = Zeroizing::new(pairing_code);
            let record_bytes = crate::fs_security::read_held_guardian_share_record(
                valid_id,
                custom_dir.as_deref(),
            )?;
            let decoded = decode_held_guardian_record_bytes(valid_id, record_bytes)?;
            let mut card = decoded.card;
            let mut manifest_bytes = decoded.manifest_bytes;
            let origin = resolve_pairing_site_origin(site_origin.as_deref());
            let allow_roots = self.allow_enterprise_os_roots();
            let res = seal_verified_guardian_card_to_pairing_code(
                origin,
                &code_guard,
                &card,
                manifest_bytes.as_deref().map(Vec::as_slice),
                allow_roots,
            );
            card.zeroize();
            if let Some(mut m) = manifest_bytes.take() {
                m.zeroize();
            }
            res
        }
    }

    /// Forwards uploaded/picked `.s3nomi-guardian`, `.s3nomi-guardian-kit`, URI, or SVG bytes to a
    /// remote `SLOT4-SAS4-PIN4` `X-Wing` pairing slot without reconstructing `K_rec` or exposing
    /// vault secrets in helper RAM (`40.2`).
    pub fn forward_guardian_share_bytes_to_pairing_code(
        &self,
        raw_share_or_kit_bytes: Vec<u8>,
        pairing_code: String,
        site_origin: Option<String>,
    ) -> Result<(), S3nomiError> {
        let mut raw_guard = Zeroizing::new(raw_share_or_kit_bytes);
        let code_guard = Zeroizing::new(pairing_code);
        let decoded_res = decode_guardian_share_or_kit_or_svg_input(&raw_guard);
        raw_guard.zeroize();
        let (mut card, opt_manifest) = decoded_res?;
        let mut manifest_guard = opt_manifest.filter(|m| !m.is_empty());
        let origin = resolve_pairing_site_origin(site_origin.as_deref());
        let allow_roots = self.allow_enterprise_os_roots();
        let res = seal_verified_guardian_card_to_pairing_code(
            origin,
            &code_guard,
            &card,
            manifest_guard.as_deref().map(Vec::as_slice),
            allow_roots,
        );
        card.zeroize();
        if let Some(mut m) = manifest_guard.take() {
            m.zeroize();
        }
        res
    }

    fn stage_verified_guardian_card_or_unlock(
        &self,
        card: crate::guardian_recovery::GuardianShareCardV1,
        manifest_bytes: Option<Zeroizing<Vec<u8>>>,
        posture: VaultUnlockPosture,
    ) -> Result<PairingConsumeOutcome, S3nomiError> {
        let staged = {
            let mut inner = self.write_inner();
            inner
                .vault_auth
                .stage_guardian_share(card, manifest_bytes)?
        };
        match staged {
            crate::session_core::StagedGuardianShareStatus::Incomplete(progress) => {
                Ok(PairingConsumeOutcome {
                    unlocked_profile: None,
                    guardian_quorum_progress: Some(progress),
                    reseal_profile_recommended: false,
                    has_pending_offline_manifest: false,
                })
            }
            crate::session_core::StagedGuardianShareStatus::ReadyToCombine {
                cards,
                manifest,
                progress,
            } => {
                let (summary, has_pending_offline_manifest) = self
                    .combine_and_install_guardian_cards_with_optional_manifest(
                        cards, manifest, posture,
                    )?;
                Ok(PairingConsumeOutcome {
                    unlocked_profile: Some(summary),
                    guardian_quorum_progress: Some(progress),
                    reseal_profile_recommended: false,
                    has_pending_offline_manifest,
                })
            }
        }
    }

    /// Extracts and validates a `s3nomi://claim/v1#...`, `s3nomi-kit-v1:...`,
    /// `S3NOMI://GUARDIAN/V1/...`, SVG `data-s3nomi-qr`, or single-`<path>` QR SVG payload in
    /// `Zeroizing` memory and installs or routes it into the session (`33.2.2`).
    pub fn import_claim_qr_payload(
        &self,
        raw_qr_input: String,
        posture: VaultUnlockPosture,
    ) -> Result<UnlockedProfileSummary, S3nomiError> {
        let mut input_guard = Zeroizing::new(raw_qr_input);
        let mut primary = crate::claim_pairing::extract_claim_or_guardian_qr_payload(&input_guard)?;
        let looks_guardian = |s: &str| {
            let b = s.as_bytes();
            b.get(..crate::guardian_recovery::GUARDIAN_QR_URI_PREFIX.len())
                .is_some_and(|p| {
                    p.eq_ignore_ascii_case(
                        crate::guardian_recovery::GUARDIAN_QR_URI_PREFIX.as_bytes(),
                    )
                })
                || b.get(..crate::guardian_recovery::GUARDIAN_FRAGMENT_URI_PREFIX.len())
                    .is_some_and(|p| {
                        p.eq_ignore_ascii_case(
                            crate::guardian_recovery::GUARDIAN_FRAGMENT_URI_PREFIX.as_bytes(),
                        )
                    })
                || crate::guardian_recovery::decode_guardian_share_input(b).is_ok()
        };
        let is_guardian = looks_guardian(&primary);
        if is_guardian {
            let mut guardian_inputs: Vec<Vec<u8>> = Vec::new();
            for tok in input_guard.split_whitespace() {
                if let Ok(mut candidate) =
                    crate::claim_pairing::extract_claim_or_guardian_qr_payload(tok)
                {
                    if looks_guardian(&candidate) {
                        guardian_inputs.push(std::mem::take(&mut *candidate).into_bytes());
                    }
                }
            }
            if guardian_inputs.is_empty() {
                guardian_inputs.push(std::mem::take(&mut *primary).into_bytes());
            }
            input_guard.zeroize();
            return self.unlock_with_guardian_shares(guardian_inputs, posture);
        }
        input_guard.zeroize();
        self.import_kit_or_token_from_bytes(std::mem::take(&mut *primary).into_bytes(), posture)
    }

    /// Decodes a `s3nomi://claim/v1#...`, `s3nomi-kit-v1:...`, or `S3NOMI://GUARDIAN/V1/...` QR
    /// code directly from an 8-bit grayscale camera frame inside `Zeroizing` memory and imports
    /// or unlocks the vault (`33.2.2`).
    pub fn import_claim_qr_luma_frame(
        &self,
        luma: Vec<u8>,
        width: u32,
        height: u32,
        posture: VaultUnlockPosture,
    ) -> Result<UnlockedProfileSummary, S3nomiError> {
        let mut luma_guard = Zeroizing::new(luma);
        let decoded_res =
            crate::claim_pairing::decode_qr_from_grayscale_frame(&luma_guard, width, height);
        luma_guard.zeroize();
        let mut payload = decoded_res?;
        let payload_str = std::mem::take(&mut *payload);
        self.import_claim_qr_payload(payload_str, posture)
    }

    /// Non-mutating live camera frame variant of [`Self::import_claim_qr_payload`].
    ///
    /// Returns `Ok(None)` when no valid QR matrix is detected in this video frame (leaving session
    /// state untouched), `Ok(Some(summary))` when a valid `s3nomi` QR code is imported, and `Err`
    /// on invalid frame dimensions or when a decoded QR code is not a valid `s3nomi` payload.
    pub fn try_import_claim_qr_luma_frame(
        &self,
        luma: Vec<u8>,
        width: u32,
        height: u32,
        posture: VaultUnlockPosture,
    ) -> Result<Option<UnlockedProfileSummary>, S3nomiError> {
        let mut luma_guard = Zeroizing::new(luma);
        let decoded_res =
            crate::claim_pairing::try_decode_qr_from_grayscale_frame(&luma_guard, width, height);
        luma_guard.zeroize();
        let Some(mut payload) = decoded_res? else {
            return Ok(None);
        };
        let payload_str = std::mem::take(&mut *payload);
        self.import_claim_qr_payload(payload_str, posture).map(Some)
    }

    /// Decodes a single `S3NOMI://GUARDIAN/V1/...` or `s3nomi://guardian/v1#...` QR code directly
    /// from an 8-bit grayscale camera frame inside `Zeroizing` memory and stages it until quorum
    /// unlocks the vault (`33.2.2`, `40.2`).
    pub fn stage_guardian_qr_luma_frame_or_unlock(
        &self,
        luma: Vec<u8>,
        width: u32,
        height: u32,
        posture: VaultUnlockPosture,
    ) -> Result<PairingConsumeOutcome, S3nomiError> {
        let mut luma_guard = Zeroizing::new(luma);
        let decoded_res =
            crate::claim_pairing::decode_qr_from_grayscale_frame(&luma_guard, width, height);
        luma_guard.zeroize();
        let mut payload = decoded_res?;
        let payload_bytes = std::mem::take(&mut *payload).into_bytes();
        self.stage_guardian_share_or_unlock(payload_bytes, posture)
    }

    /// Non-mutating live camera frame variant of [`Self::stage_guardian_qr_luma_frame_or_unlock`].
    ///
    /// Returns `Ok(None)` when no valid QR matrix is detected in this video frame (leaving staged
    /// shares and session state untouched), `Ok(Some(outcome))` when a valid Guardian QR share is
    /// staged or unlocks the vault, and `Err` on invalid frame dimensions or when a decoded QR code
    /// is not a valid Guardian share payload.
    pub fn try_stage_guardian_qr_luma_frame_or_unlock(
        &self,
        luma: Vec<u8>,
        width: u32,
        height: u32,
        posture: VaultUnlockPosture,
    ) -> Result<Option<PairingConsumeOutcome>, S3nomiError> {
        let mut luma_guard = Zeroizing::new(luma);
        let decoded_res =
            crate::claim_pairing::try_decode_qr_from_grayscale_frame(&luma_guard, width, height);
        luma_guard.zeroize();
        let Some(mut payload) = decoded_res? else {
            return Ok(None);
        };
        let payload_bytes = std::mem::take(&mut *payload).into_bytes();
        self.stage_guardian_share_or_unlock(payload_bytes, posture)
            .map(Some)
    }

    /// Renders a WCAG 2.1 AAA (`21:1` single-`<path>`) inline SVG QR code for the active
    /// keyless session's `s3nomi://claim/v1#...` recovery URI (`33.2.2`).
    #[flutter_rust_bridge::frb(sync)]
    pub fn render_active_claim_qr_svg(&self) -> Result<String, S3nomiError> {
        let bundle = self.build_recovery_kit_bundle_internal()?;
        let mut svg_guard =
            crate::claim_pairing::render_claim_qr_svg(&bundle.claim_qr_uri, "QR Code")?;
        Ok(std::mem::take(&mut *svg_guard))
    }

    /// Computes the instant (`< 1 µs`) 3-word Visual Vault & Binary Build Fingerprint bound to
    /// `(vk_or_master_tag, tenant_id, binary_manifest_id)` when unlocked (`33.2.2`).
    #[flutter_rust_bridge::frb(sync)]
    pub fn visual_vault_and_build_fingerprint(&self) -> Option<String> {
        let (mk_opt, keyless_vk, tenant) = {
            let inner = self.read_inner();
            (
                inner.vault_auth.cached_derived_key().map(Zeroizing::new),
                inner.vault_auth.keyless_vault_key().map(Zeroizing::new),
                inner.vault_auth.config().tenant.trim().to_string(),
            )
        };
        let mk = mk_opt?;
        if tenant.is_empty() {
            return None;
        }
        let attest = crate::api::client::config::compiled_release_attestation_info();
        let build_id = if !attest.root_composite_blake3_hex.trim().is_empty() {
            attest.root_composite_blake3_hex.as_str()
        } else {
            attest.compiled_version.as_str()
        };
        Some(
            crate::claim_pairing::compute_visual_vault_build_fingerprint(
                &mk,
                keyless_vk.as_deref(),
                &tenant,
                build_id,
            ),
        )
    }

    /// Captures a `ZeroizeOnDrop` in-RAM rollback checkpoint of `VaultAuthState`, `oob_state`
    /// (including Offline Manifest Recovery coordinates & sealable credentials), `catalog`, and
    /// `quota` before live camera QR scanning mutates session state.
    #[flutter_rust_bridge::frb(sync)]
    pub fn stash_qr_scan_rollback_checkpoint(&self) {
        let mut inner = self.write_inner();
        if let Some(mut prev) = inner.qr_scan_checkpoint.take() {
            prev.zeroize();
        }
        inner.vault_auth.stash_qr_scan_rollback_checkpoint();
        let snapshot = SessionQrScanRollbackCheckpoint {
            catalog: inner.catalog.clone(),
            quota: inner.quota.clone(),
            oob_state: inner.oob_state.snapshot_for_qr_rollback(),
        };
        inner.qr_scan_checkpoint = Some(snapshot);
    }

    /// Restores (`restore = true`) or zeroizes and discards (`restore = false`) the previously
    /// stashed `ZeroizeOnDrop` QR scan rollback checkpoint inside Rust RAM without exposing
    /// secret material to Dart.
    #[flutter_rust_bridge::frb(sync)]
    pub fn restore_or_discard_qr_scan_rollback_checkpoint(&self, restore: bool) {
        let mut inner = self.write_inner();
        inner
            .vault_auth
            .restore_or_discard_qr_scan_rollback_checkpoint(restore);
        let Some(mut cp) = inner.qr_scan_checkpoint.take() else {
            return;
        };
        if restore {
            inner.catalog = std::mem::take(&mut cp.catalog);
            inner.quota = std::mem::take(&mut cp.quota);
            let restored_oob = std::mem::take(&mut cp.oob_state);
            inner.oob_state.zeroize();
            inner.oob_state = restored_oob;
        }
        cp.zeroize();
    }

    /// Seals a validated claim/conn/rotate kit or Guardian share JSON envelope to a remote
    /// `SLOT4-SAS4-PIN4` pairing code using hybrid `X25519 + ML-KEM-768` (`X-Wing`) (`33.2.2`, `40.2.2`).
    pub fn seal_payload_to_remote_pairing_code(
        &self,
        site_origin: Option<String>,
        pairing_code: String,
        payload_json: Vec<u8>,
    ) -> Result<(), S3nomiError> {
        let code_guard = Zeroizing::new(pairing_code);
        let mut payload_guard = Zeroizing::new(payload_json);
        let parsed =
            crate::claim_pairing::ParsedClaimOrPairingPayloadV1::parse_bytes(&payload_guard)?;
        payload_guard.zeroize();
        let origin = site_origin
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(crate::claim_pairing::DEFAULT_PAIRING_SITE_ORIGIN);
        let allow_roots = self.allow_enterprise_os_roots();
        crate::claim_pairing::seal_claim_or_guardian_to_pairing_code(
            origin,
            &code_guard,
            &parsed,
            allow_roots,
        )
    }

    /// Calls `POST <origin>/account/rotate-key` with the session's current S3 credentials and
    /// applies the returned `"m": "rotate"` kit in-place while preserving `derived_key`, `vk`,
    /// `path_mode`, and active bucket (`33.2.2`, `40.2.2`).
    pub fn rotate_s3_credentials_via_site(
        &self,
        site_origin: Option<String>,
        lang: Option<String>,
    ) -> Result<UnlockedProfileSummary, S3nomiError> {
        let (access_key, secret_key, allow_roots, posture) = {
            let inner = self.read_inner();
            inner.oob_state.ensure_not_recovery_only("Key rotation")?;
            if inner.vault_auth.cached_derived_key().is_none() {
                return Err(S3nomiError::missing_vault_key(
                    "Unlock the vault before rotating S3 credentials",
                ));
            }
            let cfg = inner.vault_auth.config();
            (
                cfg.access_key.clone(),
                Zeroizing::new(cfg.secret_key.clone()),
                self.allow_enterprise_os_roots(),
                inner.vault_auth.get_unlock_posture(),
            )
        };
        let origin = site_origin
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(crate::claim_pairing::DEFAULT_PAIRING_SITE_ORIGIN);
        let clean_lang = lang
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("en");
        let kit = crate::claim_pairing::rotate_account_key_via_site(
            origin,
            &access_key,
            &secret_key,
            clean_lang,
            allow_roots,
        )?;
        self.apply_rotation_kit(kit, posture)
    }

    /// Reads and imports a `.s3nomi-kit` / token file from a symlink-free path (`33.1`).
    pub fn import_kit_from_path(
        &self,
        kit_path: String,
        posture: VaultUnlockPosture,
    ) -> Result<UnlockedProfileSummary, S3nomiError> {
        #[cfg(target_arch = "wasm32")]
        {
            let _ = (kit_path, posture);
            Err(S3nomiError::internal(
                "Local filesystem kit import is unavailable in browser WASM",
            ))
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            use std::io::Read;
            let trimmed = kit_path.trim();
            if trimmed.is_empty() {
                return Err(S3nomiError::filesystem_security(
                    "Recovery kit file path cannot be empty",
                ));
            }
            let max_bytes = (crate::local_profile::MAX_KIT_INPUT_BYTES + 1) as u64;
            let (file, _) =
                crate::fs_security::open_verified_regular_file_read(trimmed, max_bytes)?;
            let mut buf = Zeroizing::new(Vec::new());
            file.take(max_bytes).read_to_end(&mut buf).map_err(|e| {
                S3nomiError::filesystem_security(format!(
                    "Failed reading recovery kit file '{trimmed}': {e}"
                ))
            })?;
            if buf.len() > crate::local_profile::MAX_KIT_INPUT_BYTES {
                return Err(S3nomiError::object_too_large_for_buffer(format!(
                    "Recovery kit file exceeds {}-byte limit",
                    crate::local_profile::MAX_KIT_INPUT_BYTES
                )));
            }
            let raw = std::mem::take(&mut *buf);
            self.import_kit_or_token_from_bytes(raw, posture)
        }
    }

    /// Unlocks a keyless vault session directly from its 24-word English BIP-39 recovery phrase (`33.1`).
    #[allow(clippy::too_many_arguments)]
    pub fn unlock_with_bip39_phrase(
        &self,
        endpoint: String,
        tenant: String,
        bucket: String,
        access_key: String,
        secret_key: String,
        bip39_phrase: String,
        posture: VaultUnlockPosture,
    ) -> Result<UnlockedProfileSummary, S3nomiError> {
        let mut secret_guard = Zeroizing::new(secret_key);
        let phrase_guard = Zeroizing::new(bip39_phrase);

        let clean_ep = endpoint.trim().to_string();
        ensure_endpoint_secure_transport(&clean_ep)?;
        let clean_tenant = tenant.trim().to_string();
        validate_tenant_name(&clean_tenant)?;
        let clean_bucket = normalize_bucket_name(&bucket).to_string();
        if !clean_bucket.is_empty() {
            validate_bucket_name(&clean_bucket)?;
        }
        let clean_ak = access_key.trim().to_string();
        validate_s3_credential_pair(&clean_ak, &secret_guard)?;

        let vk = crate::crypto_v3::decode_bip39_24_words(&phrase_guard)?;
        let master_key = Zeroizing::new(crate::crypto_v3::derive_master_key_from_vault_key(
            &vk,
            &clean_tenant,
        )?);
        let cfg = ConnectionConfig {
            endpoint: clean_ep,
            tenant: clean_tenant,
            bucket: clean_bucket,
            access_key: clean_ak,
            secret_key: std::mem::take(&mut *secret_guard),
            passphrase: String::new(),
        };
        Ok(self.install_unlocked_profile_into_session(
            cfg,
            *master_key,
            Some(*vk),
            ProfilePathMode::Siv,
            posture,
            false,
            false,
            false,
        ))
    }

    /// Combines a `T`-of-`N` quorum of `S3G\x01` Guardian shares (raw binary, QR URI, fragment URI,
    /// `.s3nomi-guardian-kit` JSON, or printable Fridge Card `.svg`) and installs the recovered live
    /// vault session (`33.1`).
    pub fn unlock_with_guardian_shares(
        &self,
        mut share_inputs: Vec<Vec<u8>>,
        posture: VaultUnlockPosture,
    ) -> Result<UnlockedProfileSummary, S3nomiError> {
        let mut cards = Vec::with_capacity(share_inputs.len());
        let mut attached_manifest: Option<Zeroizing<Vec<u8>>> = None;
        let parse_res = (|| -> Result<(), S3nomiError> {
            for raw in &share_inputs {
                let (card, opt_manifest) = decode_guardian_share_or_kit_or_svg_input(raw)?;
                if let Some(mut manifest) = opt_manifest {
                    if attached_manifest.is_none() && !manifest.is_empty() {
                        attached_manifest = Some(manifest);
                    } else {
                        manifest.zeroize();
                    }
                }
                cards.push(card);
            }
            Ok(())
        })();
        for item in &mut share_inputs {
            item.zeroize();
        }
        share_inputs.clear();
        if let Err(err) = parse_res {
            for card in &mut cards {
                card.zeroize();
            }
            cards.clear();
            if let Some(mut m) = attached_manifest.take() {
                m.zeroize();
            }
            return Err(err);
        }

        self.combine_and_install_guardian_cards_with_optional_manifest(
            cards,
            attached_manifest,
            posture,
        )
        .map(|(summary, _)| summary)
    }

    fn combine_and_install_guardian_cards_with_optional_manifest(
        &self,
        mut cards: Vec<crate::guardian_recovery::GuardianShareCardV1>,
        mut sealed_manifest: Option<Zeroizing<Vec<u8>>>,
        posture: VaultUnlockPosture,
    ) -> Result<(UnlockedProfileSummary, bool), S3nomiError> {
        let combine_res = crate::guardian_recovery::combine_guardian_shares(&cards);
        for card in &mut cards {
            card.zeroize();
        }
        cards.clear();
        drop(cards);

        let (mut claim, mut k_rec) = match combine_res {
            Ok(pair) => pair,
            Err(e) => {
                if let Some(mut m) = sealed_manifest.take() {
                    m.zeroize();
                }
                return Err(e);
            }
        };

        let unsealed_manifest = if let Some(mut sealed) = sealed_manifest.take() {
            let unseal_res =
                crate::guardian_recovery::unseal_manifest_from_guardian_set(&k_rec, &sealed);
            sealed.zeroize();
            drop(sealed);
            k_rec.zeroize();
            drop(k_rec);
            Some(unseal_res?)
        } else {
            k_rec.zeroize();
            drop(k_rec);
            None
        };

        let master_key = Zeroizing::new(claim.vault_key);
        let keyless_vk = claim.keyless_vault_key.take();
        let path_mode = match claim.path_mode {
            crate::guardian_recovery::GuardianPathMode::Siv => ProfilePathMode::Siv,
            crate::guardian_recovery::GuardianPathMode::Cleartext => ProfilePathMode::Cleartext,
        };
        let cfg = ConnectionConfig {
            endpoint: std::mem::take(&mut claim.endpoint),
            tenant: std::mem::take(&mut claim.tenant),
            bucket: std::mem::take(&mut claim.bucket),
            access_key: std::mem::take(&mut claim.access_key),
            secret_key: std::mem::take(&mut claim.secret_key),
            passphrase: String::new(),
        };
        drop(claim);

        let summary = self.install_unlocked_profile_into_session(
            cfg,
            *master_key,
            keyless_vk,
            path_mode,
            posture,
            false,
            false,
            false,
        );

        let has_pending_offline_manifest = if let Some(unsealed) = unsealed_manifest {
            let non_empty = !unsealed.is_empty();
            if non_empty {
                self.write_inner()
                    .vault_auth
                    .set_pending_unsealed_guardian_manifest(Some(unsealed));
            }
            non_empty
        } else {
            false
        };

        Ok((summary, has_pending_offline_manifest))
    }

    /// Exports the session's Complete Recovery Kit (`kit_json`, `setup_token`, `claim_qr_uri`,
    /// 24-word English BIP-39 phrase, and non-secret `vault_fingerprint`) (`33.1`).
    ///
    /// Fails closed unless the active session holds a keyless 256-bit `vault_key` (`vk`).
    #[flutter_rust_bridge::frb(sync)]
    pub fn export_complete_recovery_kit_bundle(
        &self,
    ) -> Result<ExportedRecoveryKitBundle, S3nomiError> {
        self.build_recovery_kit_bundle_internal()
    }

    /// Writes the canonical Complete Recovery Kit `.s3nomi-kit` JSON atomically with `0600`
    /// permissions (`AtomicPartFile`, `O_NOFOLLOW`, `sync_all`) (`33.1`).
    pub fn save_complete_recovery_kit_to_path(
        &self,
        target_path: String,
        overwrite: bool,
    ) -> Result<String, S3nomiError> {
        #[cfg(target_arch = "wasm32")]
        {
            let _ = (target_path, overwrite);
            Err(S3nomiError::internal(
                "Local recovery kit export is unavailable in browser WASM",
            ))
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            use std::io::Write;
            let trimmed = target_path.trim();
            if trimmed.is_empty() {
                return Err(S3nomiError::filesystem_security(
                    "Recovery kit destination path cannot be empty",
                ));
            }
            let bundle = self.build_recovery_kit_bundle_internal()?;
            let resolved_target =
                crate::fs_security::validate_and_prepare_download_target(trimmed, overwrite)?;
            let file_path = std::path::Path::new(trimmed);
            let parent_dir = resolved_target
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or_else(|| std::path::Path::new("."));
            let mut part_file =
                crate::fs_security::AtomicPartFile::create_sibling(parent_dir, file_path)?;
            part_file
                .file_mut()?
                .write_all(bundle.kit_json.as_bytes())
                .map_err(|e| {
                    S3nomiError::filesystem_security(format!(
                        "Failed writing recovery kit file '{}': {e}",
                        resolved_target.display()
                    ))
                })?;
            part_file.sync_and_close()?;
            part_file.commit_to_target(&resolved_target, file_path, overwrite)?;
            let disp =
                crate::fs_security::enforce_private_file_security_after_commit(&resolved_target)?;
            self.record_private_save_acl_disposition(disp);
            Ok(resolved_target.to_string_lossy().to_string())
        }
    }

    /// Seals the active unlocked session into `.s3nomi-profile.v3` ciphertext protected by
    /// `local_passphrase` (`64 MiB` Argon2id + `ChaCha20-Poly1305` + `COMPILED_SECURITY_EPOCH` AAD) (`33.1`).
    pub fn seal_session_to_profile_bytes(
        &self,
        local_passphrase: String,
        allow_low_entropy_tablet_pin: bool,
        min_security_epoch: Option<u32>,
    ) -> Result<Vec<u8>, S3nomiError> {
        let pass_guard = Zeroizing::new(local_passphrase);
        if min_security_epoch.is_some_and(|floor| floor > COMPILED_SECURITY_EPOCH) {
            return Err(S3nomiError::profile_security_epoch_downgrade(format!(
                "Binary COMPILED_SECURITY_EPOCH ({COMPILED_SECURITY_EPOCH}) is older than required floor ({})",
                min_security_epoch.unwrap_or(0)
            )));
        }

        // Check Ciphertext Mode before attempting to derive/seal keys.
        if self.read_inner().oob_state.is_recovery_raw_only() {
            return Err(S3nomiError::missing_vault_key(
                "Cannot seal a local profile in Ciphertext Mode without vault decryption keys",
            ));
        }

        // Derive master key BEFORE acquiring any lock if passphrase-configured.
        let master_key = Zeroizing::new(self.derive_vault_key()?);
        let payload = {
            let inner = self.read_inner();
            let cfg = inner.vault_auth.config();
            let tenant = cfg.tenant.trim().to_string();
            let active_bucket = {
                let b = inner.catalog.current_bucket().trim();
                if b.is_empty() {
                    cfg.bucket.trim().to_string()
                } else {
                    b.to_string()
                }
            };
            if inner.oob_state.is_recovery_only() {
                if inner.oob_state.is_recovery_raw_only() {
                    return Err(S3nomiError::missing_vault_key(
                        "Cannot seal a local profile in Ciphertext Mode without vault decryption keys",
                    ));
                }
                let (endpoint, access_key, secret_key, raw_vk) =
                    if let Some(creds) = inner.oob_state.recovery_sealable_credentials() {
                        (
                            creds.endpoint.trim().to_string(),
                            creds.access_key.trim().to_string(),
                            creds.secret_key.clone(),
                            creds.vault_key,
                        )
                    } else {
                        (String::new(), String::new(), String::new(), None)
                    };
                let verified_vk = raw_vk.filter(|vk| {
                    crate::crypto_v3::derive_master_key_from_vault_key(vk, &tenant)
                        .is_ok_and(|d| crate::crypto_v3::ct_eq_bytes(&d, &master_key))
                });
                SealedProfilePayload {
                    endpoint,
                    tenant,
                    bucket: active_bucket,
                    access_key,
                    secret_key,
                    vault_key: verified_vk,
                    master_key: *master_key,
                    path_mode: inner.vault_auth.path_mode(),
                }
            } else {
                SealedProfilePayload {
                    endpoint: cfg.endpoint.trim().to_string(),
                    tenant,
                    bucket: active_bucket,
                    access_key: cfg.access_key.trim().to_string(),
                    secret_key: cfg.secret_key.clone(),
                    vault_key: inner.vault_auth.keyless_vault_key(),
                    master_key: *master_key,
                    path_mode: inner.vault_auth.path_mode(),
                }
            }
        };

        let mut sealed = seal_profile_bytes(
            &payload,
            &pass_guard,
            allow_low_entropy_tablet_pin,
            None,
            min_security_epoch,
        )?;
        Ok(std::mem::take(&mut *sealed))
    }

    /// Seals the active unlocked session and writes `.s3nomi-profile.v3` atomically with `0600`
    /// permissions (`0700` symlink-free app config dir) (`33.1`).
    pub fn save_sealed_profile_to_disk(
        &self,
        local_passphrase: String,
        allow_low_entropy_tablet_pin: bool,
        min_security_epoch: Option<u32>,
        custom_path: Option<String>,
    ) -> Result<String, S3nomiError> {
        #[cfg(target_arch = "wasm32")]
        {
            let _ = (
                local_passphrase,
                allow_low_entropy_tablet_pin,
                min_security_epoch,
                custom_path,
            );
            Err(S3nomiError::internal(
                "Native sealed profile disk storage is unavailable in browser WASM",
            ))
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            let sealed_bytes = Zeroizing::new(self.seal_session_to_profile_bytes(
                local_passphrase,
                allow_low_entropy_tablet_pin,
                min_security_epoch,
            )?);
            let target = crate::fs_security::resolve_sealed_profile_target(custom_path.as_deref())?;
            let (_, disp) = crate::fs_security::write_sealed_profile_atomic_with_disposition(
                &target,
                &sealed_bytes,
            )?;
            self.record_private_save_acl_disposition(disp);
            Ok(target.to_string_lossy().to_string())
        }
    }

    /// Unseals `.s3nomi-profile.v3` bytes using `local_passphrase` + `tenant_hint`, checks
    /// `COMPILED_SECURITY_EPOCH` / `min_allowed_security_epoch`, installs the unlocked profile into
    /// the session, and optionally runs `verify_and_connect()` when `verify_online == true` (`33.1`).
    pub fn unlock_from_sealed_profile_bytes(
        &self,
        profile_bytes: Vec<u8>,
        local_passphrase: String,
        tenant_hint: String,
        min_allowed_security_epoch: Option<u32>,
        verify_online: bool,
    ) -> Result<UnlockedProfileSummary, S3nomiError> {
        let profile_guard = Zeroizing::new(profile_bytes);
        let pass_guard = Zeroizing::new(local_passphrase);

        let mut unsealed = unseal_profile_bytes(
            &profile_guard,
            &pass_guard,
            &tenant_hint,
            None,
            min_allowed_security_epoch,
        )?;
        if unsealed.payload.endpoint.trim().is_empty()
            || unsealed.payload.access_key.trim().is_empty()
            || unsealed.payload.secret_key.is_empty()
        {
            return Err(S3nomiError::auth_failed(
                "This sealed profile stores offline recovery keys only (no S3 gateway credentials); use Offline Manifest Recovery or sign in with your Setup QR / Connection Kit",
            ));
        }
        let low_entropy_pin_warning =
            crate::local_profile::validate_local_profile_passphrase(&pass_guard, true)
                .unwrap_or(false);
        let upgraded_security_epoch = unsealed.sealed_epoch < COMPILED_SECURITY_EPOCH;
        let payload = &mut unsealed.payload;
        let master_key = Zeroizing::new(payload.master_key);
        let vk = payload.vault_key.take();
        let path_mode = payload.path_mode;
        let cfg = ConnectionConfig {
            endpoint: std::mem::take(&mut payload.endpoint),
            tenant: std::mem::take(&mut payload.tenant),
            bucket: std::mem::take(&mut payload.bucket),
            access_key: std::mem::take(&mut payload.access_key),
            secret_key: std::mem::take(&mut payload.secret_key),
            passphrase: String::new(),
        };
        let mut summary = self.install_unlocked_profile_into_session(
            cfg,
            *master_key,
            vk,
            path_mode,
            VaultUnlockPosture::SealedLocalProfile,
            false,
            upgraded_security_epoch,
            low_entropy_pin_warning,
        );
        if verify_online {
            let _ = self.verify_and_connect()?;
            summary.bucket = self.current_bucket();
            summary.tenant = self.get_config().tenant.clone();
        }
        Ok(summary)
    }

    /// Reads, verifies, and unlocks the native `.s3nomi-profile.v3` file on disk (`0600`, symlink-free),
    /// transparently re-sealing if `sealed_epoch < COMPILED_SECURITY_EPOCH` (`33.1`).
    pub fn unlock_from_native_sealed_profile(
        &self,
        local_passphrase: String,
        tenant_hint: String,
        min_allowed_security_epoch: Option<u32>,
        custom_path: Option<String>,
        verify_online: bool,
    ) -> Result<UnlockedProfileSummary, S3nomiError> {
        #[cfg(target_arch = "wasm32")]
        {
            let _ = (
                local_passphrase,
                tenant_hint,
                min_allowed_security_epoch,
                custom_path,
                verify_online,
            );
            Err(S3nomiError::internal(
                "Native sealed profile disk storage is unavailable in browser WASM",
            ))
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            let target = crate::fs_security::resolve_sealed_profile_target(custom_path.as_deref())?;
            let profile_bytes = crate::fs_security::read_sealed_profile_bytes(&target)?;
            let pass_guard = Zeroizing::new(local_passphrase);
            let mut unsealed = unseal_profile_bytes(
                &profile_bytes,
                &pass_guard,
                &tenant_hint,
                None,
                min_allowed_security_epoch,
            )?;
            let low_entropy_pin_warning =
                crate::local_profile::validate_local_profile_passphrase(&pass_guard, true)
                    .unwrap_or(false);
            let upgraded_security_epoch = unsealed.sealed_epoch < COMPILED_SECURITY_EPOCH;
            if upgraded_security_epoch {
                let re_sealed =
                    seal_profile_bytes(&unsealed.payload, &pass_guard, true, None, None)?;
                crate::fs_security::write_sealed_profile_atomic(&target, &re_sealed)?;
            }

            let payload = &mut unsealed.payload;
            let master_key = Zeroizing::new(payload.master_key);
            let vk = payload.vault_key.take();
            let path_mode = payload.path_mode;
            let cfg = ConnectionConfig {
                endpoint: std::mem::take(&mut payload.endpoint),
                tenant: std::mem::take(&mut payload.tenant),
                bucket: std::mem::take(&mut payload.bucket),
                access_key: std::mem::take(&mut payload.access_key),
                secret_key: std::mem::take(&mut payload.secret_key),
                passphrase: String::new(),
            };
            let mut summary = self.install_unlocked_profile_into_session(
                cfg,
                *master_key,
                vk,
                path_mode,
                VaultUnlockPosture::SealedLocalProfile,
                false,
                upgraded_security_epoch,
                low_entropy_pin_warning,
            );
            if verify_online {
                let _ = self.verify_and_connect()?;
                summary.bucket = self.current_bucket();
                summary.tenant = self.get_config().tenant.clone();
            }
            Ok(summary)
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn install_unlocked_profile_into_session(
        &self,
        mut cfg: ConnectionConfig,
        mut master_key: [u8; 32],
        mut keyless_vault_key: Option<[u8; 32]>,
        path_mode: ProfilePathMode,
        posture: VaultUnlockPosture,
        requires_recovery_kit_backup: bool,
        upgraded_security_epoch: bool,
        low_entropy_pin_warning: bool,
    ) -> UnlockedProfileSummary {
        let vault_fingerprint = compute_vault_fingerprint(&master_key);
        let clean_bucket = normalize_bucket_name(&cfg.bucket).to_string();
        cfg.bucket = clean_bucket.clone();

        let summary_ep = cfg.endpoint.clone();
        let summary_tid = cfg.tenant.clone();
        let summary_ak = cfg.access_key.clone();

        {
            let mut inner = self.write_inner();
            inner.oob_state.exit_recovery_mode();
            let matches_local = inner.spawned_server_matches_endpoint(&cfg.endpoint);
            inner.quota.reset(matches_local);
            let _ = inner.catalog.reset_for_new_context(&clean_bucket);
            let diff = crate::session_core::ConfigChangeDiff {
                context_changed: true,
                secret_key_changed: true,
                credentials_changed: true,
                next_derived_key: Some(Zeroizing::new(master_key)),
                next_keyless_vault_key: keyless_vault_key.map(Zeroizing::new),
            };
            inner.vault_auth.apply_updated_config(cfg, diff);
            #[cfg(not(target_arch = "wasm32"))]
            if !inner.vault_auth.config().endpoint.trim().is_empty() {
                crate::s3_client::set_active_endpoint_global(Some(
                    &inner.vault_auth.config().endpoint,
                ));
            } else {
                crate::s3_client::set_active_endpoint_global(None);
            }
            inner.vault_auth.set_path_mode(path_mode);
            inner.vault_auth.set_unlock_posture(posture);
            inner
                .vault_auth
                .set_recovery_kit_backup_required(requires_recovery_kit_backup);
        }

        master_key.zeroize();
        keyless_vault_key.zeroize();

        UnlockedProfileSummary {
            endpoint: summary_ep,
            tenant: summary_tid,
            bucket: clean_bucket,
            access_key: summary_ak,
            path_mode: path_mode.into(),
            posture,
            requires_recovery_kit_backup,
            requires_vault_passphrase: false,
            vault_fingerprint,
            upgraded_security_epoch,
            low_entropy_pin_warning,
        }
    }

    fn apply_rotation_kit(
        &self,
        mut kit: ParsedRecoveryKitV1,
        posture: VaultUnlockPosture,
    ) -> Result<UnlockedProfileSummary, S3nomiError> {
        let mut inner = self.write_inner();
        inner.oob_state.ensure_not_recovery_only("Key rotation")?;
        let master_key = match inner.vault_auth.prepare_key_derivation() {
            Ok(KeyDerivationPrep::Cached(k)) => Zeroizing::new(k),
            _ => {
                return Err(S3nomiError::missing_vault_key(
                    "Unlock the vault before importing a credential rotation kit (\"rotate\")",
                ));
            }
        };

        let cur_cfg = inner.vault_auth.config().clone();
        if cur_cfg.endpoint.trim().trim_end_matches('/')
            != kit.endpoint.trim().trim_end_matches('/')
        {
            return Err(S3nomiError::invalid_endpoint(
                "Rotation kit endpoint does not match the active vault session",
            ));
        }
        if cur_cfg.tenant.trim() != kit.tenant.trim() || cur_cfg.tenant.trim().is_empty() {
            return Err(S3nomiError::invalid_tenant_name(
                "Rotation kit tenant does not match the active vault session",
            ));
        }

        let clean_kit_bucket = normalize_bucket_name(&kit.bucket).to_string();
        let target_bucket = if !clean_kit_bucket.is_empty() {
            inner
                .catalog
                .register_and_activate_bucket(&clean_kit_bucket);
            clean_kit_bucket
        } else {
            let cur_bkt = inner.catalog.current_bucket().trim().to_string();
            if cur_bkt.is_empty() {
                cur_cfg.bucket.trim().to_string()
            } else {
                cur_bkt
            }
        };

        let next_cfg = ConnectionConfig {
            endpoint: cur_cfg.endpoint.clone(),
            tenant: cur_cfg.tenant.clone(),
            bucket: target_bucket.clone(),
            access_key: std::mem::take(&mut kit.access_key),
            secret_key: std::mem::take(&mut kit.secret_key),
            passphrase: cur_cfg.passphrase.clone(),
        };

        let existing_vk = inner.vault_auth.keyless_vault_key();
        let preserved_path_mode = inner.vault_auth.path_mode();
        let diff = inner.vault_auth.classify_config_change(&next_cfg);
        let summary_ep = next_cfg.endpoint.clone();
        let summary_tid = next_cfg.tenant.clone();
        let summary_ak = next_cfg.access_key.clone();

        inner.vault_auth.apply_updated_config(
            next_cfg,
            crate::session_core::ConfigChangeDiff {
                context_changed: false,
                credentials_changed: true,
                secret_key_changed: diff.secret_key_changed,
                next_derived_key: Some(Zeroizing::new(*master_key)),
                next_keyless_vault_key: existing_vk.map(Zeroizing::new),
            },
        );
        #[cfg(not(target_arch = "wasm32"))]
        if !inner.vault_auth.config().endpoint.trim().is_empty() {
            crate::s3_client::set_active_endpoint_global(Some(&inner.vault_auth.config().endpoint));
        } else {
            crate::s3_client::set_active_endpoint_global(None);
        }
        inner.vault_auth.set_path_mode(preserved_path_mode);
        inner.vault_auth.set_unlock_posture(posture);

        let requires_recovery_kit_backup = inner.vault_auth.is_recovery_kit_backup_required();
        let vault_fingerprint = compute_vault_fingerprint(&master_key);

        Ok(UnlockedProfileSummary {
            endpoint: summary_ep,
            tenant: summary_tid,
            bucket: target_bucket,
            access_key: summary_ak,
            path_mode: preserved_path_mode.into(),
            posture,
            requires_recovery_kit_backup,
            requires_vault_passphrase: false,
            vault_fingerprint,
            upgraded_security_epoch: false,
            low_entropy_pin_warning: false,
        })
    }

    fn build_recovery_kit_bundle_internal(&self) -> Result<ExportedRecoveryKitBundle, S3nomiError> {
        let (cfg, vk, path_mode) = {
            let inner = self.read_inner();
            inner
                .oob_state
                .ensure_not_recovery_only("Exporting Complete Recovery Kit")?;
            let vk = inner.vault_auth.keyless_vault_key().ok_or_else(|| {
                S3nomiError::missing_vault_key(
                    "Session does not hold a keyless 256-bit vault key (vk); Complete Recovery Kit export is unavailable for passphrase-only sessions",
                )
            })?;
            let mut cfg = inner.vault_auth.config().clone();
            let cur_bkt = inner.catalog.current_bucket().trim();
            if !cur_bkt.is_empty() {
                cfg.bucket = cur_bkt.to_string();
            }
            (cfg, Zeroizing::new(vk), inner.vault_auth.path_mode())
        };

        let active_bucket = cfg.bucket.trim().to_string();
        if active_bucket.is_empty() {
            return Err(S3nomiError::invalid_bucket_name(
                "A bucket name is required to export a Complete Recovery Kit",
            ));
        }
        let master_key = Zeroizing::new(crate::crypto_v3::derive_master_key_from_vault_key(
            &vk,
            &cfg.tenant,
        )?);

        let kit = ParsedRecoveryKitV1 {
            mode: KitMode::Claim,
            endpoint: cfg.endpoint.trim().to_string(),
            tenant: cfg.tenant.trim().to_string(),
            bucket: active_bucket,
            access_key: cfg.access_key.trim().to_string(),
            secret_key: cfg.secret_key.clone(),
            vault_key: Some(*vk),
            path_mode,
        };
        let kit_json_bytes = kit.to_canonical_json_bytes()?;
        let kit_json = String::from_utf8(kit_json_bytes.to_vec()).map_err(|_| {
            S3nomiError::internal("Recovery kit JSON serialization produced non-UTF-8 bytes")
        })?;
        let mut setup_token_guard = kit.to_setup_token()?;
        let mut claim_qr_guard = kit.to_claim_qr_uri()?;
        let word_guards = crate::crypto_v3::encode_bip39_24_words(&vk)?;
        let bip39_words = word_guards
            .into_iter()
            .map(|mut w| std::mem::take(&mut *w))
            .collect();
        let vault_fingerprint = compute_vault_fingerprint(&master_key);

        Ok(ExportedRecoveryKitBundle {
            kit_json,
            setup_token: std::mem::take(&mut *setup_token_guard),
            claim_qr_uri: std::mem::take(&mut *claim_qr_guard),
            bip39_words,
            vault_fingerprint,
        })
    }
}

fn resolve_pairing_site_origin(site_origin: Option<&str>) -> &str {
    site_origin
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(crate::claim_pairing::DEFAULT_PAIRING_SITE_ORIGIN)
}

fn seal_verified_guardian_card_to_pairing_code(
    site_origin: &str,
    code_12: &str,
    card: &crate::guardian_recovery::GuardianShareCardV1,
    manifest_bytes: Option<&[u8]>,
    allow_enterprise_os_roots: bool,
) -> Result<(), S3nomiError> {
    let parsed = crate::claim_pairing::ParsedClaimOrPairingPayloadV1::from_guardian_share(
        card,
        manifest_bytes,
    )?;
    crate::claim_pairing::seal_claim_or_guardian_to_pairing_code(
        site_origin,
        code_12,
        &parsed,
        allow_enterprise_os_roots,
    )
}

#[cfg(not(target_arch = "wasm32"))]
const HELD_GUARDIAN_RECORD_VERSION_V1: u8 = 1;

#[cfg(not(target_arch = "wasm32"))]
#[derive(Clone, serde::Serialize, serde::Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
struct HeldGuardianRecordV1 {
    v: u8,
    nickname: String,
    saved_at_unix: u64,
    share_b64: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    sealed_manifest_b64: Option<String>,
}

#[cfg(not(target_arch = "wasm32"))]
fn compute_held_guardian_share_id(set_id: &[u8; 16], share_index: u8) -> String {
    let mut input = [0u8; 17];
    input[..16].copy_from_slice(set_id);
    input[16] = share_index;
    let digest = blake3::derive_key("s3nomi-held-share-id-v1", &input);
    hex::encode(&digest[..8])
}

#[cfg(not(target_arch = "wasm32"))]
struct DecodedHeldGuardianRecord {
    info: HeldGuardianShareInfo,
    card: crate::guardian_recovery::GuardianShareCardV1,
    manifest_bytes: Option<Zeroizing<Vec<u8>>>,
}

#[cfg(not(target_arch = "wasm32"))]
fn decode_held_guardian_record_bytes(
    expected_share_id: &str,
    raw_bytes: Zeroizing<Vec<u8>>,
) -> Result<DecodedHeldGuardianRecord, S3nomiError> {
    let mut rec: HeldGuardianRecordV1 = serde_json::from_slice(&raw_bytes).map_err(|_| {
        S3nomiError::guardian_share_corrupt(
            "Held guardian share record is malformed JSON or contains unknown fields",
        )
    })?;
    if rec.v != HELD_GUARDIAN_RECORD_VERSION_V1 {
        return Err(S3nomiError::guardian_share_corrupt(format!(
            "Unsupported held guardian record version {} (expected {HELD_GUARDIAN_RECORD_VERSION_V1})",
            rec.v
        )));
    }
    let clean_nickname = crate::fs_security::validate_held_guardian_nickname(&rec.nickname)?;
    let share_wire = crate::share_links::decode_base64url_nopad_bounded(
        rec.share_b64.trim(),
        crate::guardian_recovery::GUARDIAN_MAX_FRAME_BYTES,
    )
    .map_err(|_| {
        S3nomiError::guardian_share_corrupt(
            "Malformed base64url share_b64 in held guardian share record",
        )
    })?;
    if !share_wire.starts_with(&crate::guardian_recovery::GUARDIAN_SHARE_MAGIC_V1) {
        return Err(S3nomiError::guardian_share_corrupt(
            "Held guardian share record must contain raw S3G\\x01 frame bytes",
        ));
    }
    let card = crate::guardian_recovery::decode_guardian_share_input(&share_wire)?;
    let computed_id = compute_held_guardian_share_id(&card.set_id, card.share_index);
    if computed_id != expected_share_id {
        return Err(S3nomiError::guardian_share_corrupt(
            "Held guardian share_id does not match embedded S3G\\x01 frame",
        ));
    }

    let max_manifest = crate::guardian_recovery::MAX_GUARDIAN_MANIFEST_BYTES
        + crate::crypto_v3::ENVELOPE_HEADER_LEN
        + 256;
    let manifest_bytes = match rec.sealed_manifest_b64.as_deref() {
        Some(raw_b64) => {
            let decoded =
                crate::share_links::decode_base64url_nopad_bounded(raw_b64.trim(), max_manifest)
                    .map_err(|_| {
                        S3nomiError::guardian_share_corrupt(
                            "Malformed base64url sealed_manifest_b64 in held guardian share record",
                        )
                    })?;
            if decoded.len() < crate::crypto_v3::ENVELOPE_OVERHEAD_LEN
                || decoded[0..4] != crate::crypto_v3::ENVELOPE_MAGIC_V3
            {
                return Err(S3nomiError::guardian_share_corrupt(
                    "Held guardian share record sealed_manifest_b64 lacks valid S3N\\x03 envelope",
                ));
            }
            Some(decoded)
        }
        None => None,
    };

    let info = HeldGuardianShareInfo {
        share_id: computed_id,
        nickname: clean_nickname,
        set_badge: card.set_badge.clone(),
        share_index: card.share_index,
        threshold: card.threshold,
        total: card.total,
        has_manifest_snapshot: manifest_bytes.is_some(),
        saved_at_unix: rec.saved_at_unix,
    };
    rec.zeroize();
    Ok(DecodedHeldGuardianRecord {
        info,
        card,
        manifest_bytes,
    })
}

/// Lists non-secret metadata for all opaque `S3G\x01` Family Guardian shares stored in the helper's
/// `0600` `O_NOFOLLOW` `"Family Shares Held"` drawer (`40.2`).
pub fn list_held_guardian_shares(
    custom_dir: Option<String>,
) -> Result<Vec<HeldGuardianShareInfo>, S3nomiError> {
    #[cfg(target_arch = "wasm32")]
    {
        let _ = custom_dir;
        Ok(Vec::new())
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let share_ids = crate::fs_security::list_held_guardian_share_ids(custom_dir.as_deref())?;
        let mut items = Vec::with_capacity(share_ids.len());
        for share_id in share_ids {
            let raw_bytes = crate::fs_security::read_held_guardian_share_record(
                &share_id,
                custom_dir.as_deref(),
            )?;
            let mut decoded = decode_held_guardian_record_bytes(&share_id, raw_bytes)?;
            decoded.card.zeroize();
            if let Some(mut m) = decoded.manifest_bytes.take() {
                m.zeroize();
            }
            items.push(decoded.info);
        }
        items.sort_by(|a, b| {
            b.saved_at_unix
                .cmp(&a.saved_at_unix)
                .then_with(|| a.nickname.cmp(&b.nickname))
                .then_with(|| a.share_id.cmp(&b.share_id))
        });
        Ok(items)
    }
}

/// Verifies `share_mac` and stores an opaque `S3G\x01` Family Guardian share (or `.s3nomi-guardian-kit`)
/// into the local `0600` `O_NOFOLLOW` `"Family Shares Held"` drawer without combining shares or
/// decrypting any vault secrets (`40.2`).
pub fn save_held_guardian_share_bytes(
    nickname: String,
    raw_share_or_kit_bytes: Vec<u8>,
    custom_dir: Option<String>,
) -> Result<HeldGuardianShareInfo, S3nomiError> {
    let mut raw_guard = Zeroizing::new(raw_share_or_kit_bytes);
    let clean_nickname = crate::fs_security::validate_held_guardian_nickname(&nickname)?;
    #[cfg(target_arch = "wasm32")]
    {
        raw_guard.zeroize();
        let _ = (clean_nickname, custom_dir);
        Err(S3nomiError::internal(
            "Local held guardian shares drawer is unavailable in browser WASM",
        ))
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let decoded_res = decode_guardian_share_or_kit_or_svg_input(&raw_guard);
        raw_guard.zeroize();
        let (mut card, opt_manifest) = decoded_res?;
        let mut manifest_guard = opt_manifest.filter(|m| !m.is_empty());

        let share_id = compute_held_guardian_share_id(&card.set_id, card.share_index);
        let saved_at_unix = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);

        let mut share_b64 = crate::share_links::encode_base64url_nopad(&card.wire)?;
        let mut sealed_manifest_b64 = match manifest_guard.as_deref() {
            Some(bytes) => {
                let mut enc = crate::share_links::encode_base64url_nopad(bytes)?;
                Some(std::mem::take(&mut *enc))
            }
            None => None,
        };
        if let Some(mut m) = manifest_guard.take() {
            m.zeroize();
        }

        let info = HeldGuardianShareInfo {
            share_id: share_id.clone(),
            nickname: clean_nickname.clone(),
            set_badge: card.set_badge.clone(),
            share_index: card.share_index,
            threshold: card.threshold,
            total: card.total,
            has_manifest_snapshot: sealed_manifest_b64.is_some(),
            saved_at_unix,
        };
        card.zeroize();

        let mut record = HeldGuardianRecordV1 {
            v: HELD_GUARDIAN_RECORD_VERSION_V1,
            nickname: clean_nickname,
            saved_at_unix,
            share_b64: std::mem::take(&mut *share_b64),
            sealed_manifest_b64: sealed_manifest_b64.take(),
        };
        let json_bytes = Zeroizing::new(serde_json::to_vec(&record).map_err(|e| {
            S3nomiError::internal(format!("Failed serializing held guardian record: {e}"))
        })?);
        record.zeroize();

        crate::fs_security::write_held_guardian_share_record_atomic(
            &share_id,
            &json_bytes,
            custom_dir.as_deref(),
        )?;
        Ok(info)
    }
}

/// Reads an opaque `.s3nomi-guardian`, `.s3nomi-guardian-kit`, URI, or SVG file via
/// `open_verified_regular_file_read` (`O_NOFOLLOW`, bounded) and stores it in `"Family Shares Held"` (`40.2`).
pub fn save_held_guardian_share_from_path(
    nickname: String,
    source_path: String,
    custom_dir: Option<String>,
) -> Result<HeldGuardianShareInfo, S3nomiError> {
    #[cfg(target_arch = "wasm32")]
    {
        let _ = (nickname, source_path, custom_dir);
        Err(S3nomiError::internal(
            "Local held guardian shares drawer is unavailable in browser WASM",
        ))
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        use std::io::Read;
        let trimmed = source_path.trim();
        if trimmed.is_empty() {
            return Err(S3nomiError::filesystem_security(
                "Guardian share source file path cannot be empty",
            ));
        }
        let max_bytes =
            (crate::guardian_recovery::MAX_GUARDIAN_KIT_JSON_BYTES as u64).saturating_add(1);
        let (file, _) = crate::fs_security::open_verified_regular_file_read(trimmed, max_bytes)?;
        let mut buf = Zeroizing::new(Vec::new());
        file.take(max_bytes).read_to_end(&mut buf).map_err(|e| {
            S3nomiError::filesystem_security(format!(
                "Failed reading guardian share file '{trimmed}': {e}"
            ))
        })?;
        if buf.len() > crate::guardian_recovery::MAX_GUARDIAN_KIT_JSON_BYTES {
            return Err(S3nomiError::object_too_large_for_buffer(format!(
                "Guardian share file exceeds {}-byte limit",
                crate::guardian_recovery::MAX_GUARDIAN_KIT_JSON_BYTES
            )));
        }
        let raw = std::mem::take(&mut *buf);
        save_held_guardian_share_bytes(nickname, raw, custom_dir)
    }
}

/// Securely zero-overwrites, syncs, and removes a held Guardian share record (`0600`, `O_NOFOLLOW`) (`40.2`).
pub fn delete_held_guardian_share(
    share_id: String,
    custom_dir: Option<String>,
) -> Result<bool, S3nomiError> {
    let valid_id = crate::fs_security::validate_held_guardian_share_id(&share_id)?;
    #[cfg(target_arch = "wasm32")]
    {
        let _ = (valid_id, custom_dir);
        Ok(false)
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        crate::fs_security::secure_delete_held_guardian_share(valid_id, custom_dir.as_deref())
    }
}

/// Returns `true` when `input` decodes and authenticates as a single Guardian share token
/// (scheme-free Base32 token, legacy `S3NOMI://GUARDIAN/V1/...`, or `s3nomi://guardian/v1#...`)
/// without returning any secret bytes across FFI.
#[flutter_rust_bridge::frb(sync)]
pub fn is_valid_guardian_share_text(input: String) -> bool {
    let guard = Zeroizing::new(input);
    let trimmed = guard.trim();
    if trimmed.is_empty() {
        return false;
    }
    crate::guardian_recovery::decode_guardian_share_input(trimmed.as_bytes()).is_ok()
}

pub(super) fn decode_guardian_share_or_kit_input(
    raw: &[u8],
) -> Result<
    (
        crate::guardian_recovery::GuardianShareCardV1,
        Option<Vec<u8>>,
    ),
    S3nomiError,
> {
    if let Ok(card) = crate::guardian_recovery::decode_guardian_share_input(raw) {
        return Ok((card, None));
    }
    if let Ok(text) = std::str::from_utf8(raw) {
        if text.trim_start().starts_with('{') {
            let kit = crate::guardian_recovery::GuardianKitFileV1::from_json_bytes(raw)?;
            return kit.decode_and_verify();
        }
    }
    crate::guardian_recovery::decode_guardian_share_input(raw).map(|card| (card, None))
}

fn decode_guardian_share_or_kit_or_svg_input(
    raw: &[u8],
) -> Result<crate::guardian_recovery::DecodedGuardianShareWithManifest, S3nomiError> {
    crate::guardian_recovery::decode_guardian_share_or_kit_or_svg_input(raw)
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod vault_kdf_stack_tests {
    use super::{ConnectionConfig, S3nomiSession};
    use zeroize::Zeroizing;

    #[test]
    fn cold_derive_vault_key_succeeds_from_one_mib_caller_thread() {
        let session = S3nomiSession::new(ConnectionConfig {
            endpoint: "http://127.0.0.1:9000".to_string(),
            tenant: "stack-test-tenant".to_string(),
            bucket: "stack-test-bucket".to_string(),
            access_key: "test-access-key".to_string(),
            secret_key: "test-secret-key".to_string(),
            passphrase: " correct horse battery staple ".to_string(),
        });
        assert!(!session.has_cached_vault_key());

        let derived_cold = std::thread::Builder::new()
            .name("constrained-caller".to_string())
            .stack_size(1024 * 1024)
            .spawn(move || {
                let first = Zeroizing::new(
                    session
                        .derive_vault_key()
                        .expect("cold derive_vault_key must succeed off caller stack"),
                );
                assert!(session.has_cached_vault_key());
                let second = Zeroizing::new(
                    session
                        .derive_vault_key()
                        .expect("cached derive_vault_key must succeed inline"),
                );
                assert_eq!(*first, *second);
                *first
            })
            .expect("spawn constrained caller thread")
            .join()
            .expect("constrained caller thread completed without stack overflow");

        let mut derived_cold = Zeroizing::new(derived_cold);
        assert!(derived_cold.iter().any(|&b| b != 0));
        derived_cold.fill(0);
    }
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod guardian_plain_matrix_and_classification_tests {
    use super::{
        is_valid_guardian_share_text, MintedGuardianSetHandle, MintedGuardianSetInternal,
        MintedGuardianSetSummary,
    };
    use crate::guardian_recovery::{
        mint_guardian_share_set, GuardianClaimPayloadV1, GuardianPathMode,
    };
    use std::sync::{atomic::AtomicBool, Mutex};

    fn sample_minted_handle() -> (MintedGuardianSetHandle, String) {
        let claim = GuardianClaimPayloadV1 {
            endpoint: "http://127.0.0.1:9000".to_string(),
            tenant: "guardian-plain-matrix-tenant".to_string(),
            bucket: "guardian-plain-matrix-bucket".to_string(),
            access_key: "AKIA_GUARDIAN_MATRIX_TEST".to_string(),
            secret_key: "SK_GUARDIAN_MATRIX_TEST".to_string(),
            vault_key: [0x42u8; 32],
            keyless_vault_key: None,
            path_mode: GuardianPathMode::Siv,
        };
        let minted = mint_guardian_share_set(&claim, 2, 3).expect("mint guardian set");
        let share1_token = minted.shares[0].qr_uri.clone();
        let summary = MintedGuardianSetSummary {
            set_badge: minted.set_badge.clone(),
            threshold: minted.threshold,
            total: minted.total,
            includes_manifest_snapshot: false,
            manifest_object_count: 0,
        };
        let handle = MintedGuardianSetHandle {
            inner: Mutex::new(Some(MintedGuardianSetInternal {
                minted,
                sealed_manifest_bytes: None,
            })),
            summary,
            last_save_non_persistent_acl: AtomicBool::new(false),
        };
        (handle, share1_token)
    }

    #[test]
    fn guardian_share_text_classifier_accepts_real_tokens_and_rejects_non_guardian_inputs() {
        let (_handle, share1_token) = sample_minted_handle();
        assert!(is_valid_guardian_share_text(share1_token.clone()));
        assert!(is_valid_guardian_share_text(format!(
            "  {} \n",
            share1_token.to_ascii_lowercase()
        )));
        assert!(!is_valid_guardian_share_text(String::new()));
        assert!(!is_valid_guardian_share_text("   ".to_string()));
        assert!(!is_valid_guardian_share_text(
            "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567".repeat(8)
        ));
        assert!(!is_valid_guardian_share_text(format!(
            "{share1_token}\n{share1_token}"
        )));
    }

    #[test]
    fn guardian_plain_matrix_svg_save_enforces_private_mode_and_rejects_symlinks_and_empty_paths() {
        let (handle, _share1_token) = sample_minted_handle();
        let svg = handle
            .render_share_plain_matrix_sheet_svg(1)
            .expect("render plain matrix svg");
        assert!(svg.contains("width=\"180mm\" height=\"240mm\""));
        assert!(!svg.contains("<text"));
        assert!(!svg.contains("<title"));

        let err_empty =
            handle.save_share_plain_matrix_sheet_svg_to_path(1, "   ".to_string(), true);
        assert!(err_empty.is_err());

        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("unix epoch")
            .as_nanos();
        let temp_dir = std::env::temp_dir().join(format!(
            "s3nomi_guardian_plain_matrix_{}_{stamp}",
            std::process::id()
        ));
        std::fs::create_dir_all(&temp_dir).expect("create temp dir");
        let target_path = temp_dir.join("qr-sheet-1.svg");
        let saved = handle
            .save_share_plain_matrix_sheet_svg_to_path(
                1,
                target_path.to_string_lossy().to_string(),
                true,
            )
            .expect("save plain matrix svg");
        let saved_content = std::fs::read_to_string(&saved).expect("read saved svg");
        assert_eq!(saved_content, svg);
        assert!(!handle.last_save_non_persistent_acl_volume());

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&saved)
                .expect("stat saved svg")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600);

            let victim = temp_dir.join("victim.txt");
            std::fs::write(&victim, "untouched").expect("write victim");
            let link = temp_dir.join("link.svg");
            std::os::unix::fs::symlink(&victim, &link).expect("create symlink");
            let symlink_res = handle.save_share_plain_matrix_sheet_svg_to_path(
                1,
                link.to_string_lossy().to_string(),
                true,
            );
            assert!(symlink_res.is_err());
            assert_eq!(
                std::fs::read_to_string(&victim).expect("read victim"),
                "untouched"
            );
        }

        let _ = std::fs::remove_dir_all(&temp_dir);
    }
}
