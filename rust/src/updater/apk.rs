//! Pure-Rust TOCTOU-free Android `.apk` package staging and verification.
//!
//! Security invariants:
//! - Never extracts `.apk` archives as desktop executables or sets `0755` permissions.
//! - Sweeps stale `apk_seq_*` directories inside the verified `0700` app-private staging root
//!   without following symlinks or Windows reparse points so mobile flash never accumulates old APKs.
//! - Streams incoming `.apk` bytes into an `O_NOFOLLOW` `0600` [`AtomicPartFile`] using a
//!   heap-allocated chunk buffer, `fsync`s the staged FD, verifies `size + SHA-256 + BLAKE3` on the
//!   same verified inode (`(dev, ino)` / `FileIdInfo`), and confirms the verified FD parses as a
//!   valid ZIP/APK archive containing a regular `"AndroidManifest.xml"` entry before atomic commit.

use crate::api::client::diagnostics::redact_diagnostic_text;
use crate::errors::S3nomiError;
#[cfg(windows)]
use crate::fs_security::win32_security;
use crate::fs_security::AtomicPartFile;
use crate::updater::extract::{
    normalize_archive_relative_path, prepare_private_staging_dir,
    sync_and_open_verified_read_same_inode, verify_archive_fd_digests, DirCleanupGuard,
    IO_COPY_CHUNK_BYTES, MAX_UPDATE_EXTRACTED_BYTES,
};
use crate::updater::manifest::{
    decode_fixed_lower_hex, resolve_manifest_target_for_key, COMPILED_MONOTONIC_SEQ,
};
use crate::updater::verify::VerifiedReleaseManifest;
use aws_lc_rs::constant_time::verify_slices_are_equal;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use zip::ZipArchive;

/// Verified staged Android `.apk` update package ready for explicit user-confirmed OS installation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StagedAndroidApkUpdate {
    pub version: String,
    pub monotonic_seq: u64,
    pub target_key: String,
    pub filename: String,
    pub staging_dir: PathBuf,
    pub apk_path: PathBuf,
    pub apk_size: u64,
    pub apk_sha256_hex: String,
    pub apk_blake3_hex: String,
}

#[inline]
fn is_reparse_or_symlink(meta: &std::fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        win32_security::is_windows_reparse_point_metadata(meta)
    }
    #[cfg(not(windows))]
    {
        meta.file_type().is_symlink()
    }
}

fn remove_private_apk_bundle_dir_no_symlinks(
    dir: &Path,
    remaining_depth: usize,
) -> std::io::Result<()> {
    let meta = std::fs::symlink_metadata(dir)?;
    if is_reparse_or_symlink(&meta) || !meta.is_dir() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "Refusing symlink or non-directory APK staging bundle path",
        ));
    }
    for child_res in std::fs::read_dir(dir)?.take(4_096) {
        let child = child_res?;
        let child_path = dir.join(child.file_name());
        let child_meta = std::fs::symlink_metadata(&child_path)?;
        if is_reparse_or_symlink(&child_meta) {
            #[cfg(windows)]
            if child_meta.is_dir() {
                std::fs::remove_dir(&child_path)?;
                continue;
            }
            std::fs::remove_file(&child_path)?;
        } else if !child_meta.is_dir() {
            std::fs::remove_file(&child_path)?;
        } else if remaining_depth > 0 {
            remove_private_apk_bundle_dir_no_symlinks(&child_path, remaining_depth - 1)?;
        } else {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "Stale APK staging bundle exceeded maximum directory depth",
            ));
        }
    }
    std::fs::remove_dir(dir)
}

/// Safely sweeps previous `apk_seq_*` staging bundle directories inside `staging_root` (skipping
/// symlinks, Windows reparse points, and non-directories) so mobile storage never accumulates
/// stale `.apk` downloads. Returns the number of stale bundle directories removed.
pub fn sweep_stale_staged_apk_bundles(staging_root: &Path) -> usize {
    let Ok(root_meta) = std::fs::symlink_metadata(staging_root) else {
        return 0;
    };
    if is_reparse_or_symlink(&root_meta) || !root_meta.is_dir() {
        return 0;
    }

    let Ok(entries) = std::fs::read_dir(staging_root) else {
        return 0;
    };
    let mut removed = 0usize;
    for entry_res in entries.take(4_096) {
        let Ok(entry) = entry_res else {
            continue;
        };
        let file_name = entry.file_name();
        let Some(name_str) = file_name.to_str() else {
            continue;
        };
        if !name_str.starts_with("apk_seq_") {
            continue;
        }
        let entry_path = staging_root.join(&file_name);
        let Ok(meta) = std::fs::symlink_metadata(&entry_path) else {
            continue;
        };
        if is_reparse_or_symlink(&meta) || !meta.is_dir() {
            continue;
        }
        if remove_private_apk_bundle_dir_no_symlinks(&entry_path, 4).is_ok() {
            removed += 1;
        }
    }
    removed
}

/// Stages an Android `.apk` update stream from `reader` into an app-private `0700` directory
/// (`apk_seq_<seq>_<nonce>`) under `staging_root` via [`AtomicPartFile`] (`O_NOFOLLOW`, `0600`),
/// verifies exact `size + SHA-256 + BLAKE3` on the `fsync`ed FD without path re-open TOCTOU,
/// validates ZIP structure and presence of `"AndroidManifest.xml"` on that same FD, and commits
/// the `0600` `.apk` atomically.
pub fn stage_verified_apk_update_from_reader<R: Read>(
    reader: R,
    verified_manifest: &VerifiedReleaseManifest,
    target_key: &str,
    staging_root: &Path,
    cancel_flag: Option<&AtomicBool>,
) -> Result<StagedAndroidApkUpdate, S3nomiError> {
    if cancel_flag.is_some_and(|f| f.load(Ordering::Acquire)) {
        return Err(S3nomiError::cancelled());
    }
    if verified_manifest.manifest.monotonic_seq <= COMPILED_MONOTONIC_SEQ {
        return Err(S3nomiError::update_rollback_rejected(format!(
            "Staging Android APK update requires strictly newer monotonic_seq > {COMPILED_MONOTONIC_SEQ}, got {}",
            verified_manifest.manifest.monotonic_seq
        )));
    }

    let (_resolved_key, target) =
        resolve_manifest_target_for_key(&verified_manifest.manifest.targets, target_key)
            .ok_or_else(|| {
                S3nomiError::not_found(format!(
                    "Signed release manifest does not contain Android APK target '{target_key}'"
                ))
            })?;

    if !target.filename.to_ascii_lowercase().ends_with(".apk") {
        return Err(S3nomiError::update_archive_tampered(format!(
            "Android APK target filename '{}' must end with '.apk'",
            target.filename
        )));
    }
    let norm_filename =
        normalize_archive_relative_path(&target.filename, false)?.ok_or_else(|| {
            S3nomiError::update_archive_tampered("Android APK target filename cannot be '.'")
        })?;
    if norm_filename.components().count() != 1 {
        return Err(S3nomiError::update_archive_tampered(format!(
            "Android APK target filename '{}' must be a single path component",
            target.filename
        )));
    }
    if target.size == 0 || target.size > MAX_UPDATE_EXTRACTED_BYTES {
        return Err(S3nomiError::update_archive_tampered(format!(
            "Android APK target '{target_key}' size {} is outside allowed bounds",
            target.size
        )));
    }

    if let Some(ref inner_rel) = target.inner_binary_rel_path {
        let norm_inner = normalize_archive_relative_path(inner_rel, false)?.ok_or_else(|| {
            S3nomiError::update_archive_tampered("Manifest inner_binary_rel_path cannot be '.'")
        })?;
        if norm_inner != norm_filename {
            return Err(S3nomiError::update_archive_tampered(format!(
                "Manifest inner_binary_rel_path '{inner_rel}' does not match APK filename '{}'",
                target.filename
            )));
        }
    }
    if let Some(ref inner_b3_hex) = target.inner_binary_blake3 {
        let expected_b3 = decode_fixed_lower_hex::<32>(&target.blake3, "target.blake3")
            .map_err(|e| S3nomiError::update_archive_tampered(e.message))?;
        let inner_b3 = decode_fixed_lower_hex::<32>(inner_b3_hex, "inner_binary_blake3")
            .map_err(|e| S3nomiError::update_archive_tampered(e.message))?;
        if verify_slices_are_equal(&inner_b3, &expected_b3).is_err() {
            return Err(S3nomiError::update_archive_tampered(
                "Manifest inner_binary_blake3 does not match Android APK target.blake3",
            ));
        }
    }

    let clean_root = prepare_private_staging_dir(staging_root)?;
    let _ = sweep_stale_staged_apk_bundles(&clean_root);

    let mut rand_bytes = [0u8; 8];
    if getrandom::getrandom(&mut rand_bytes).is_err() {
        let fallback = crate::utc_time::now_unix_millis() as u64 ^ (std::process::id() as u64);
        rand_bytes = fallback.to_le_bytes();
    }
    let bundle_dir_name = format!(
        "apk_seq_{}_{}",
        verified_manifest.manifest.monotonic_seq,
        hex::encode(rand_bytes)
    );
    let bundle_dir = clean_root.join(&bundle_dir_name);
    let mut bundle_guard = DirCleanupGuard::new(bundle_dir.clone());
    let verified_bundle_dir = prepare_private_staging_dir(&bundle_dir)?;

    let apk_dest_path = verified_bundle_dir.join(&norm_filename);
    let mut apk_part = AtomicPartFile::create_sibling(&verified_bundle_dir, &apk_dest_path)?;

    let mut copy_buf = vec![0u8; IO_COPY_CHUNK_BYTES];
    let mut written = 0u64;
    let mut limited_in = reader.take(target.size.saturating_add(1));
    loop {
        if cancel_flag.is_some_and(|f| f.load(Ordering::Acquire)) {
            return Err(S3nomiError::cancelled());
        }
        let n = limited_in.read(&mut copy_buf).map_err(|e| {
            if cancel_flag.is_some_and(|f| f.load(Ordering::Acquire)) {
                return S3nomiError::cancelled();
            }
            let redacted = redact_diagnostic_text(e.to_string());
            S3nomiError::update_archive_tampered(format!(
                "Failed reading Android APK stream: {redacted}"
            ))
        })?;
        if n == 0 {
            break;
        }
        if cancel_flag.is_some_and(|f| f.load(Ordering::Acquire)) {
            return Err(S3nomiError::cancelled());
        }
        written = written.saturating_add(n as u64);
        if written > target.size {
            return Err(S3nomiError::update_archive_tampered(format!(
                "Android APK stream exceeded declared manifest size {}",
                target.size
            )));
        }
        apk_part
            .file_mut()?
            .write_all(&copy_buf[..n])
            .map_err(|e| {
                let redacted = redact_diagnostic_text(e.to_string());
                S3nomiError::internal(format!("Failed staging Android APK file: {redacted}"))
            })?;
    }
    if written != target.size {
        return Err(S3nomiError::update_archive_tampered(format!(
            "Android APK stream truncated ({written} != {} bytes)",
            target.size
        )));
    }

    let mut verified_fd = sync_and_open_verified_read_same_inode(&mut apk_part, target.size)?;
    verify_archive_fd_digests(&mut verified_fd, target)?;

    verified_fd.seek(SeekFrom::Start(0)).map_err(|e| {
        let redacted = redact_diagnostic_text(e.to_string());
        S3nomiError::update_archive_tampered(format!(
            "Failed rewinding verified APK FD: {redacted}"
        ))
    })?;
    {
        let mut apk_zip = ZipArchive::new(&mut verified_fd).map_err(|e| {
            let redacted = redact_diagnostic_text(e.to_string());
            S3nomiError::update_archive_tampered(format!(
                "Staged Android APK is not a valid ZIP/APK archive: {redacted}"
            ))
        })?;
        let manifest_entry = apk_zip.by_name("AndroidManifest.xml").map_err(|e| {
            let redacted = redact_diagnostic_text(e.to_string());
            S3nomiError::update_archive_tampered(format!(
                "Staged Android APK is missing required AndroidManifest.xml entry: {redacted}"
            ))
        })?;
        if manifest_entry.is_dir() || manifest_entry.is_symlink() {
            return Err(S3nomiError::update_archive_tampered(
                "Staged Android APK AndroidManifest.xml entry must be a regular file",
            ));
        }
    }
    drop(verified_fd);

    apk_part.commit_to_target(&apk_dest_path, &apk_dest_path, false)?;
    #[cfg(windows)]
    let _ = win32_security::apply_win32_owner_only_dacl_to_path(
        &apk_dest_path,
        false,
        true,
        &apk_dest_path.display().to_string(),
    )?;
    bundle_guard.disarm();

    Ok(StagedAndroidApkUpdate {
        version: verified_manifest.manifest.version.clone(),
        monotonic_seq: verified_manifest.manifest.monotonic_seq,
        target_key: target_key.to_string(),
        filename: target.filename.clone(),
        staging_dir: verified_bundle_dir,
        apk_path: apk_dest_path,
        apk_size: target.size,
        apk_sha256_hex: target.sha256.clone(),
        apk_blake3_hex: target.blake3.clone(),
    })
}

/// Convenience wrapper staging and verifying an in-memory Android `.apk` byte slice via
/// [`stage_verified_apk_update_from_reader`].
pub fn stage_verified_apk_update_bytes(
    apk_bytes: &[u8],
    verified_manifest: &VerifiedReleaseManifest,
    target_key: &str,
    staging_root: &Path,
) -> Result<StagedAndroidApkUpdate, S3nomiError> {
    stage_verified_apk_update_from_reader(
        std::io::Cursor::new(apk_bytes),
        verified_manifest,
        target_key,
        staging_root,
        None,
    )
}
