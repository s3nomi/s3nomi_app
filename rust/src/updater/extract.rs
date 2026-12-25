//! Pure-Rust TOCTOU-free update archive staging and extraction (`39.2`).
//!
//! Security invariants:
//! - Never writes to `/tmp` or invokes external `tar` / `unzip` / `Expand-Archive` subprocesses.
//! - Stages incoming archives exclusively inside a verified app-private `0700` directory via
//!   `O_NOFOLLOW` [`AtomicPartFile`], `fsync`s the staged FD, and re-verifies `size + SHA-256 + BLAKE3`
//!   directly on the verified open FD (zero path re-open TOCTOU) before extraction.
//! - Extracts strictly in pure Rust (`flate2` + `tar` or `zip`), rejecting `..`, leading `/` or `\`,
//!   drive/UNC prefixes, NUL/control/bidi chars, symlinks, hardlinks, FIFOs/devices, duplicate
//!   normalized or case-colliding paths, unmanifested extra files (when an allowlist is supplied),
//!   and decompression bombs (`MAX_UPDATE_ARCHIVE_ENTRIES`, `MAX_UPDATE_EXTRACTED_BYTES`).
//! - Re-verifies the extracted inner binary's `BLAKE3` digest on its `fsync`ed FD before atomic commit
//!   and never auto-executes or silently overwrites the running binary.

use crate::errors::S3nomiError;
#[cfg(not(windows))]
use crate::fs_security::open_verified_regular_file_read;
#[cfg(windows)]
use crate::fs_security::win32_security;
use crate::fs_security::{
    contains_unsafe_path_control_or_bidi, normalize_platform_system_root_path,
    validate_windows_normal_component, verify_path_no_symlinks, AtomicPartFile,
};
use crate::updater::manifest::{
    decode_fixed_lower_hex, ReleaseTargetEntry, COMPILED_MONOTONIC_SEQ,
};
use crate::updater::verify::VerifiedReleaseManifest;
use aws_lc_rs::constant_time::verify_slices_are_equal;
use flate2::read::GzDecoder;
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::io::{BufReader, Read, Seek, SeekFrom, Write};
use std::path::{Component, Path, PathBuf};
use zip::ZipArchive;

/// Maximum number of entries allowed in a single update archive (`39.2`).
pub const MAX_UPDATE_ARCHIVE_ENTRIES: usize = 512;

/// Maximum cumulative uncompressed bytes allowed across an update archive (`512 MiB`, `39.2`).
pub const MAX_UPDATE_EXTRACTED_BYTES: u64 = 512 * 1024 * 1024;

/// Maximum UTF-8 byte length for any normalized relative path inside an update archive.
pub const MAX_ARCHIVE_PATH_BYTES: usize = 512;

/// Maximum path depth inside an update archive.
pub const MAX_ARCHIVE_PATH_COMPONENTS: usize = 32;

/// Maximum extra decompressed bytes permitted for tar headers/padding beyond `MAX_UPDATE_EXTRACTED_BYTES`.
const MAX_TAR_STREAM_OVERHEAD_BYTES: u64 = 4 * 1024 * 1024;

pub(super) const IO_COPY_CHUNK_BYTES: usize = 64 * 1024;

/// Supported pure-Rust update archive and standalone binary formats.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UpdateArchiveFormat {
    TarGz,
    Zip,
    StandaloneBinary,
}

/// Verified staged update bundle ready for explicit user-confirmed installation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StagedUpdateBundle {
    pub version: String,
    pub monotonic_seq: u64,
    pub target_key: String,
    pub staging_dir: PathBuf,
    pub archive_path: PathBuf,
    pub archive_size: u64,
    pub archive_sha256_hex: String,
    pub archive_blake3_hex: String,
    pub extracted_dir: PathBuf,
    pub extracted_files: Vec<PathBuf>,
    pub inner_binary_path: Option<PathBuf>,
    pub inner_binary_blake3_hex: Option<String>,
}

pub(super) struct DirCleanupGuard {
    dir: PathBuf,
    armed: bool,
}

impl DirCleanupGuard {
    pub(super) fn new(dir: PathBuf) -> Self {
        Self { dir, armed: true }
    }

    pub(super) fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for DirCleanupGuard {
    fn drop(&mut self) {
        if self.armed {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }
}

struct BoundedTarStreamReader<R> {
    inner: R,
    bytes_read: u64,
    max_bytes: u64,
}

impl<R: Read> BoundedTarStreamReader<R> {
    fn new(inner: R, max_bytes: u64) -> Self {
        Self {
            inner,
            bytes_read: 0,
            max_bytes,
        }
    }
}

impl<R: Read> Read for BoundedTarStreamReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let remaining = self
            .max_bytes
            .saturating_add(1)
            .saturating_sub(self.bytes_read);
        if remaining == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "Decompressed archive stream exceeded safety budget",
            ));
        }
        let want = (buf.len() as u64).min(remaining) as usize;
        let n = self.inner.read(&mut buf[..want])?;
        self.bytes_read = self.bytes_read.saturating_add(n as u64);
        if self.bytes_read > self.max_bytes {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "Decompressed archive stream exceeded safety budget",
            ));
        }
        Ok(n)
    }
}

/// Infers update package format strictly from a manifest target filename
/// (`.tar.gz`, `.tgz`, `.zip`, `.appimage`, or `.exe`).
///
/// Note: `.dmg` (macOS disk image) and `.apk` (Android package) are intentionally
/// excluded here because they are OS-mounted / package-installer artifacts signed
/// by `s3nomi-cli` for download manifests rather than in-place desktop self-extraction targets.
pub fn infer_archive_format_from_filename(
    filename: &str,
) -> Result<UpdateArchiveFormat, S3nomiError> {
    let lower = filename.to_ascii_lowercase();
    if lower.ends_with(".tar.gz") || lower.ends_with(".tgz") {
        Ok(UpdateArchiveFormat::TarGz)
    } else if lower.ends_with(".zip") {
        Ok(UpdateArchiveFormat::Zip)
    } else if lower.ends_with(".appimage") || lower.ends_with(".exe") {
        Ok(UpdateArchiveFormat::StandaloneBinary)
    } else {
        Err(S3nomiError::update_archive_tampered(format!(
            "Unsupported update archive extension in target filename '{filename}'"
        )))
    }
}

/// Validates and normalizes an archive entry path, returning `Ok(None)` solely for benign `"."` /
/// `"./"` directory markers and rejecting all traversal, absolute/UNC/drive paths, backslashes,
/// NUL/control/bidi/zero-width spoofing chars, and Windows DOS-device names.
pub fn normalize_archive_relative_path(
    raw_name: &str,
    is_dir: bool,
) -> Result<Option<PathBuf>, S3nomiError> {
    if raw_name.is_empty() || raw_name.len() > MAX_ARCHIVE_PATH_BYTES {
        return Err(S3nomiError::update_archive_tampered(
            "Archive entry path is empty or exceeds maximum length",
        ));
    }
    if raw_name.contains('\0') || contains_unsafe_path_control_or_bidi(raw_name) {
        return Err(S3nomiError::update_archive_tampered(
            "Archive entry path contains NUL, control, bidi, or zero-width characters",
        ));
    }
    if raw_name.starts_with('/') || raw_name.starts_with('\\') || raw_name.contains('\\') {
        return Err(S3nomiError::update_archive_tampered(format!(
            "Archive entry path '{raw_name}' cannot be absolute or contain backslashes"
        )));
    }
    if raw_name.contains(':') {
        return Err(S3nomiError::update_archive_tampered(format!(
            "Archive entry path '{raw_name}' cannot contain drive/ADS colons"
        )));
    }

    let trimmed = if is_dir {
        raw_name.strip_suffix('/').unwrap_or(raw_name)
    } else {
        if raw_name.ends_with('/') {
            return Err(S3nomiError::update_archive_tampered(format!(
                "Archive file entry '{raw_name}' cannot end with '/'"
            )));
        }
        raw_name
    };

    if trimmed == "." || (is_dir && trimmed.is_empty() && raw_name == "./") {
        return Ok(None);
    }

    let stripped = trimmed.strip_prefix("./").unwrap_or(trimmed);
    if stripped.is_empty() {
        return if is_dir {
            Ok(None)
        } else {
            Err(S3nomiError::update_archive_tampered(
                "Archive file entry normalized to empty path",
            ))
        };
    }

    let mut segments = Vec::new();
    for seg in stripped.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            return Err(S3nomiError::update_archive_tampered(format!(
                "Archive entry path '{raw_name}' contains unsafe segment '{seg}'"
            )));
        }
        validate_windows_normal_component(seg).map_err(|e| {
            S3nomiError::update_archive_tampered(format!(
                "Archive entry path '{raw_name}' failed filename hygiene: {e}"
            ))
        })?;
        segments.push(seg);
        if segments.len() > MAX_ARCHIVE_PATH_COMPONENTS {
            return Err(S3nomiError::update_archive_tampered(format!(
                "Archive entry path '{raw_name}' exceeds maximum component depth"
            )));
        }
    }

    let mut out = PathBuf::new();
    for seg in segments {
        out.push(seg);
    }
    Ok(Some(out))
}

#[inline]
fn rel_path_to_canonical_slash(rel: &Path) -> String {
    rel.components()
        .filter_map(|c| match c {
            Component::Normal(s) => s.to_str(),
            _ => None,
        })
        .collect::<Vec<_>>()
        .join("/")
}

/// Returns the app-private updater staging directory inside OS local app data / cache (never `/tmp`).
pub fn default_app_updater_staging_dir() -> Result<PathBuf, S3nomiError> {
    let base = dirs::data_local_dir()
        .or_else(dirs::cache_dir)
        .ok_or_else(|| {
            S3nomiError::filesystem_security(
                "Unable to resolve app-private local data directory for updater staging",
            )
        })?;
    Ok(base.join("s3nomi").join("updater_staging"))
}

fn verify_path_ancestors_no_symlinks_for_dir(dir: &Path) -> Result<PathBuf, S3nomiError> {
    if let Some(raw_s) = dir.to_str() {
        if raw_s.trim().is_empty() {
            return Err(S3nomiError::filesystem_security(
                "Updater staging directory path cannot be empty",
            ));
        }
        if raw_s.contains('\0') || contains_unsafe_path_control_or_bidi(raw_s) {
            return Err(S3nomiError::filesystem_security(
                "Updater staging directory path contains unsafe control or null characters",
            ));
        }
        if raw_s.split(['/', '\\']).any(|seg| seg == "..") {
            return Err(S3nomiError::filesystem_security(
                "Updater staging directory path cannot contain '..' segments",
            ));
        }
    }

    let normalized = normalize_platform_system_root_path(dir);
    let mut cur = PathBuf::new();
    for comp in normalized.components() {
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
                    "Updater staging directory cannot contain '..' components",
                ));
            }
            Component::Normal(seg) => {
                cur.push(seg);
                match std::fs::symlink_metadata(&cur) {
                    Ok(meta) => {
                        if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                            return Err(S3nomiError::filesystem_security(format!(
                                "Refusing symlink or non-directory component '{}' in updater staging path",
                                cur.display()
                            )));
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                    Err(e) => {
                        return Err(S3nomiError::filesystem_security(format!(
                            "Failed to inspect updater staging component '{}': {e}",
                            cur.display()
                        )));
                    }
                }
            }
        }
    }
    Ok(normalized)
}

/// Ensures `staging_root` exists as a non-symlink, caller-owned `0700` directory and returns its
/// symlink-free canonical path.
pub fn prepare_private_staging_dir(staging_root: &Path) -> Result<PathBuf, S3nomiError> {
    let normalized = verify_path_ancestors_no_symlinks_for_dir(staging_root)?;

    let mut cur = PathBuf::new();
    let total_components = normalized.components().count();
    for (idx, comp) in normalized.components().enumerate() {
        let is_leaf = idx + 1 == total_components;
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
                    "Updater staging directory cannot contain '..'",
                ));
            }
            Component::Normal(seg) => {
                cur.push(seg);
                match std::fs::symlink_metadata(&cur) {
                    Ok(meta) => {
                        if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                            return Err(S3nomiError::filesystem_security(format!(
                                "Refusing symlink or non-directory '{}' in staging path",
                                cur.display()
                            )));
                        }
                        if is_leaf {
                            verify_private_dir_ownership_and_perms(&cur, &meta, false)?;
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                        if let Err(create_err) = std::fs::create_dir(&cur) {
                            if create_err.kind() != std::io::ErrorKind::AlreadyExists {
                                return Err(S3nomiError::filesystem_security(format!(
                                    "Failed to create private staging directory '{}': {create_err}",
                                    cur.display()
                                )));
                            }
                        }
                        #[cfg(unix)]
                        {
                            use std::os::unix::fs::PermissionsExt;
                            std::fs::set_permissions(&cur, std::fs::Permissions::from_mode(0o700))
                                .map_err(|e| {
                                    S3nomiError::filesystem_security(format!(
                                        "Failed to enforce 0700 permissions on '{}': {e}",
                                        cur.display()
                                    ))
                                })?;
                        }
                        let created_meta = std::fs::symlink_metadata(&cur).map_err(|e| {
                            S3nomiError::filesystem_security(format!(
                                "Failed to inspect created staging dir '{}': {e}",
                                cur.display()
                            ))
                        })?;
                        if created_meta.file_type().is_symlink()
                            || !created_meta.file_type().is_dir()
                        {
                            return Err(S3nomiError::filesystem_security(format!(
                                "Created staging path '{}' is symlink or non-directory",
                                cur.display()
                            )));
                        }
                        if is_leaf {
                            verify_private_dir_ownership_and_perms(&cur, &created_meta, true)?;
                        }
                    }
                    Err(e) => {
                        return Err(S3nomiError::filesystem_security(format!(
                            "Failed to inspect staging directory '{}': {e}",
                            cur.display()
                        )));
                    }
                }
            }
        }
    }

    let canonical = std::fs::canonicalize(&normalized).map_err(|e| {
        S3nomiError::filesystem_security(format!(
            "Failed to canonicalize staging directory '{}': {e}",
            normalized.display()
        ))
    })?;
    let verified_canonical = verify_path_ancestors_no_symlinks_for_dir(&canonical)?;
    let canonical_meta = std::fs::symlink_metadata(&verified_canonical).map_err(|e| {
        S3nomiError::filesystem_security(format!(
            "Failed to inspect canonical staging directory '{}': {e}",
            verified_canonical.display()
        ))
    })?;
    verify_private_dir_ownership_and_perms(&verified_canonical, &canonical_meta, false)?;
    Ok(verified_canonical)
}

fn verify_private_dir_ownership_and_perms(
    dir: &Path,
    meta: &std::fs::Metadata,
    newly_created: bool,
) -> Result<(), S3nomiError> {
    if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
        return Err(S3nomiError::filesystem_security(format!(
            "Refusing symlink or non-directory staging dir '{}'",
            dir.display()
        )));
    }
    #[cfg(windows)]
    if win32_security::is_windows_reparse_point_metadata(meta) {
        return Err(S3nomiError::filesystem_security(format!(
            "Refusing Windows reparse/junction staging dir '{}'",
            dir.display()
        )));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let uid = unsafe { libc::geteuid() };
        if meta.uid() != uid {
            return Err(S3nomiError::filesystem_security(format!(
                "Refusing staging dir '{}' owned by foreign UID {} (expected {uid})",
                dir.display(),
                meta.uid()
            )));
        }
        let mode = meta.mode() & 0o777;
        if (mode & 0o077) != 0 {
            if !newly_created && (mode & 0o022) != 0 {
                return Err(S3nomiError::filesystem_security(format!(
                    "Refusing group/world-writable staging dir '{}' (mode {:04o})",
                    dir.display(),
                    mode
                )));
            }
            std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700)).map_err(|e| {
                S3nomiError::filesystem_security(format!(
                    "Failed to tighten staging dir '{}' to 0700: {e}",
                    dir.display()
                ))
            })?;
            let recheck = std::fs::symlink_metadata(dir).map_err(|e| {
                S3nomiError::filesystem_security(format!(
                    "Failed to re-stat staging dir '{}': {e}",
                    dir.display()
                ))
            })?;
            if (recheck.mode() & 0o077) != 0 {
                return Err(S3nomiError::filesystem_security(format!(
                    "Staging dir '{}' failed 0700 permission verification",
                    dir.display()
                )));
            }
        }
        #[cfg(any(target_os = "macos", target_os = "ios"))]
        crate::fs_security::apply_apple_backup_exclusion_xattr_to_path(dir);
    }
    #[cfg(windows)]
    {
        let _ = newly_created;
        let _ = win32_security::apply_win32_owner_only_dacl_to_path(
            dir,
            true,
            true,
            &dir.display().to_string(),
        )?;
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = (dir, newly_created);
    }
    Ok(())
}

/// Flushes `AtomicPartFile` via `sync_all()` and obtains a read-only `File` handle bound strictly
/// to the SAME verified inode (`(dev, ino)` on Unix via `/proc/self/fd`, or 128-bit `FileIdInfo`
/// with exclusive `share_mode(0)` reopen on Windows after closing the write handle).
pub(super) fn sync_and_open_verified_read_same_inode(
    part: &mut AtomicPartFile,
    max_bytes: u64,
) -> Result<std::fs::File, S3nomiError> {
    let orig_meta = {
        let f = part.file_mut()?;
        f.sync_all().map_err(|e| {
            S3nomiError::internal(format!("Failed to fsync staged update file: {e}"))
        })?;
        f.metadata().map_err(|e| {
            S3nomiError::filesystem_security(format!(
                "Failed to inspect staged update file FD: {e}"
            ))
        })?
    };
    if orig_meta.file_type().is_symlink() || !orig_meta.file_type().is_file() {
        return Err(S3nomiError::filesystem_security(
            "Staged update file FD is not a regular file",
        ));
    }
    if orig_meta.len() > max_bytes {
        return Err(S3nomiError::update_archive_tampered(format!(
            "Staged update file exceeds {max_bytes} byte limit"
        )));
    }

    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        use std::os::windows::io::AsRawHandle;

        let orig_ident = win32_security::query_handle_identity_and_verify_no_reparse(
            part.file_mut()?.as_raw_handle(),
            "staged update file",
        )?;
        // Release the exclusive write handle (`share_mode(0)`) before reopening with `share_mode(0)`
        // and verifying identical 128-bit NTFS FileID.
        part.sync_and_close()?;

        let read_file = std::fs::OpenOptions::new()
            .read(true)
            .share_mode(0)
            .custom_flags(win32_security::FILE_FLAG_OPEN_REPARSE_POINT)
            .open(part.path())
            .map_err(|e| {
                S3nomiError::filesystem_security(format!(
                    "Failed reopening staged update file exclusively: {e}"
                ))
            })?;
        let read_meta = read_file.metadata().map_err(|e| {
            S3nomiError::filesystem_security(format!(
                "Failed inspecting reopened staged update file: {e}"
            ))
        })?;
        if win32_security::is_windows_reparse_point_metadata(&read_meta)
            || !read_meta.file_type().is_file()
        {
            return Err(S3nomiError::filesystem_security(
                "Staged update file became symlink/reparse or non-regular file (TOCTOU detected)",
            ));
        }
        if read_meta.len() > max_bytes {
            return Err(S3nomiError::update_archive_tampered(format!(
                "Staged update file exceeds {max_bytes} byte limit"
            )));
        }
        let read_ident = win32_security::query_handle_identity_and_verify_no_reparse(
            read_file.as_raw_handle(),
            "staged update read handle",
        )?;
        if !read_ident.matches_identity(&orig_ident) {
            return Err(S3nomiError::filesystem_security(
                "Staged update file FileID mismatch (TOCTOU detected)",
            ));
        }
        Ok(read_file)
    }

    #[cfg(not(windows))]
    {
        #[cfg(target_os = "linux")]
        {
            use std::os::fd::AsRawFd;
            use std::os::unix::fs::MetadataExt;
            let orig_dev_ino = (orig_meta.dev(), orig_meta.ino());
            let raw_fd = part.file_mut()?.as_raw_fd();
            let proc_fd_path = format!("/proc/self/fd/{raw_fd}");
            match std::fs::File::open(&proc_fd_path) {
                Ok(read_file) => {
                    let read_meta = read_file.metadata().map_err(|e| {
                        S3nomiError::filesystem_security(format!(
                            "Failed to stat reopened staged FD: {e}"
                        ))
                    })?;
                    if read_meta.file_type().is_symlink()
                        || !read_meta.file_type().is_file()
                        || (read_meta.dev(), read_meta.ino()) != orig_dev_ino
                    {
                        return Err(S3nomiError::filesystem_security(
                            "Staged update file inode changed concurrently (TOCTOU detected)",
                        ));
                    }
                    return Ok(read_file);
                }
                Err(e)
                    if matches!(
                        e.raw_os_error(),
                        Some(libc::ENOENT | libc::ENOTDIR | libc::EACCES)
                    ) => {}
                Err(e) => {
                    return Err(S3nomiError::filesystem_security(format!(
                        "Failed to open staged update file descriptor: {e}"
                    )));
                }
            }
        }

        let part_path_str = part.path().to_str().ok_or_else(|| {
            S3nomiError::filesystem_security("Staged update file path is not valid UTF-8")
        })?;
        let (read_file, _) = open_verified_regular_file_read(part_path_str, max_bytes)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let read_meta = read_file.metadata().map_err(|e| {
                S3nomiError::filesystem_security(format!("Failed to stat staged update file: {e}"))
            })?;
            if (read_meta.dev(), read_meta.ino()) != (orig_meta.dev(), orig_meta.ino()) {
                return Err(S3nomiError::filesystem_security(
                    "Staged update file inode mismatch (TOCTOU detected)",
                ));
            }
        }
        Ok(read_file)
    }
}

pub(super) fn verify_archive_fd_digests(
    file: &mut std::fs::File,
    target: &ReleaseTargetEntry,
) -> Result<(), S3nomiError> {
    let expected_sha256 = decode_fixed_lower_hex::<32>(&target.sha256, "target.sha256")
        .map_err(|e| S3nomiError::update_archive_tampered(e.message))?;
    let expected_blake3 = decode_fixed_lower_hex::<32>(&target.blake3, "target.blake3")
        .map_err(|e| S3nomiError::update_archive_tampered(e.message))?;

    file.seek(SeekFrom::Start(0)).map_err(|e| {
        S3nomiError::update_archive_tampered(format!("Failed to seek staged archive FD: {e}"))
    })?;

    let mut sha_hasher = Sha256::new();
    let mut b3_hasher = blake3::Hasher::new();
    let mut buf = vec![0u8; IO_COPY_CHUNK_BYTES];
    let mut total_read = 0u64;
    let max_allow = target.size.saturating_add(1);
    let mut limited = (&mut *file).take(max_allow);

    loop {
        let n = limited.read(&mut buf).map_err(|e| {
            S3nomiError::update_archive_tampered(format!("Failed reading staged archive FD: {e}"))
        })?;
        if n == 0 {
            break;
        }
        sha_hasher.update(&buf[..n]);
        b3_hasher.update(&buf[..n]);
        total_read = total_read.saturating_add(n as u64);
        if total_read > target.size {
            return Err(S3nomiError::update_archive_tampered(format!(
                "Staged archive size exceeded manifest target size {}",
                target.size
            )));
        }
    }

    if total_read != target.size {
        return Err(S3nomiError::update_archive_tampered(format!(
            "Staged archive byte size {total_read} does not match manifest size {}",
            target.size
        )));
    }

    let actual_sha256: [u8; 32] = sha_hasher.finalize().into();
    if verify_slices_are_equal(&actual_sha256, &expected_sha256).is_err() {
        return Err(S3nomiError::update_archive_tampered(
            "Staged archive SHA-256 digest mismatch against signed manifest",
        ));
    }

    let actual_blake3 = b3_hasher.finalize();
    if verify_slices_are_equal(actual_blake3.as_bytes(), &expected_blake3).is_err() {
        return Err(S3nomiError::update_archive_tampered(
            "Staged archive BLAKE3 digest mismatch against signed manifest",
        ));
    }

    file.seek(SeekFrom::Start(0)).map_err(|e| {
        S3nomiError::update_archive_tampered(format!("Failed to rewind staged archive FD: {e}"))
    })?;
    Ok(())
}

struct ExtractionTracker {
    extract_dir: PathBuf,
    seen_entries: usize,
    cumulative_bytes: u64,
    seen_files: HashSet<String>,
    seen_files_ci: HashSet<String>,
    seen_dirs: HashSet<String>,
    seen_dirs_ci: HashSet<String>,
    allowlist: Option<HashSet<String>>,
    expected_inner_rel: Option<String>,
    expected_inner_blake3: Option<[u8; 32]>,
    extracted_files: Vec<PathBuf>,
    verified_inner_binary_path: Option<PathBuf>,
    verified_inner_binary_blake3_hex: Option<String>,
}

impl ExtractionTracker {
    fn new(
        extract_dir: PathBuf,
        target: &ReleaseTargetEntry,
        allowed_rel_paths: Option<&[&str]>,
    ) -> Result<Self, S3nomiError> {
        let allowlist = if let Some(raw_list) = allowed_rel_paths {
            let mut set = HashSet::new();
            for item in raw_list {
                let norm = normalize_archive_relative_path(item, false)?.ok_or_else(|| {
                    S3nomiError::update_archive_tampered("Allowlist entry cannot be '.'")
                })?;
                set.insert(rel_path_to_canonical_slash(&norm));
            }
            Some(set)
        } else {
            None
        };

        let (expected_inner_rel, expected_inner_blake3) = match (
            target.inner_binary_rel_path.as_deref(),
            target.inner_binary_blake3.as_deref(),
        ) {
            (Some(rel), Some(b3_hex)) => {
                let norm = normalize_archive_relative_path(rel, false)?.ok_or_else(|| {
                    S3nomiError::update_archive_tampered(
                        "Manifest inner_binary_rel_path cannot be '.'",
                    )
                })?;
                let b3 = decode_fixed_lower_hex::<32>(b3_hex, "inner_binary_blake3")
                    .map_err(|e| S3nomiError::update_archive_tampered(e.message))?;
                (Some(rel_path_to_canonical_slash(&norm)), Some(b3))
            }
            (None, None) => (None, None),
            _ => {
                return Err(S3nomiError::update_archive_tampered(
                    "Manifest target must pair inner_binary_rel_path and inner_binary_blake3",
                ));
            }
        };

        Ok(Self {
            extract_dir,
            seen_entries: 0,
            cumulative_bytes: 0,
            seen_files: HashSet::new(),
            seen_files_ci: HashSet::new(),
            seen_dirs: HashSet::new(),
            seen_dirs_ci: HashSet::new(),
            allowlist,
            expected_inner_rel,
            expected_inner_blake3,
            extracted_files: Vec::new(),
            verified_inner_binary_path: None,
            verified_inner_binary_blake3_hex: None,
        })
    }

    fn bump_entry_count(&mut self) -> Result<(), S3nomiError> {
        self.seen_entries = self.seen_entries.saturating_add(1);
        if self.seen_entries > MAX_UPDATE_ARCHIVE_ENTRIES {
            return Err(S3nomiError::update_archive_tampered(format!(
                "Update archive exceeds maximum {MAX_UPDATE_ARCHIVE_ENTRIES} entries"
            )));
        }
        Ok(())
    }

    fn ensure_subdir_chain(&mut self, rel_dir: &Path) -> Result<PathBuf, S3nomiError> {
        let mut cur = self.extract_dir.clone();
        let mut prefix = String::new();
        for comp in rel_dir.components() {
            let Component::Normal(seg) = comp else {
                return Err(S3nomiError::update_archive_tampered(
                    "Unexpected non-normal component in archive directory path",
                ));
            };
            let seg_str = seg.to_str().ok_or_else(|| {
                S3nomiError::update_archive_tampered("Non-UTF-8 path component in archive")
            })?;
            if !prefix.is_empty() {
                prefix.push('/');
            }
            prefix.push_str(seg_str);
            let prefix_ci = prefix.to_ascii_lowercase();
            if self.seen_files.contains(&prefix) || self.seen_files_ci.contains(&prefix_ci) {
                return Err(S3nomiError::update_archive_tampered(format!(
                    "Archive entry '{prefix}' collides with an extracted regular file"
                )));
            }
            cur.push(seg);
            match std::fs::symlink_metadata(&cur) {
                Ok(meta) => {
                    let is_reparse = {
                        #[cfg(windows)]
                        {
                            win32_security::is_windows_reparse_point_metadata(&meta)
                        }
                        #[cfg(not(windows))]
                        {
                            meta.file_type().is_symlink()
                        }
                    };
                    if is_reparse || !meta.file_type().is_dir() {
                        return Err(S3nomiError::update_archive_tampered(format!(
                            "Refusing symlink or non-directory inside staging extract tree '{}'",
                            cur.display()
                        )));
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    std::fs::create_dir(&cur).map_err(|e| {
                        S3nomiError::filesystem_security(format!(
                            "Failed to create staging subdirectory '{}': {e}",
                            cur.display()
                        ))
                    })?;
                    #[cfg(unix)]
                    {
                        use std::os::unix::fs::PermissionsExt;
                        std::fs::set_permissions(&cur, std::fs::Permissions::from_mode(0o700))
                            .map_err(|e| {
                                S3nomiError::filesystem_security(format!(
                                    "Failed to set 0700 on '{}': {e}",
                                    cur.display()
                                ))
                            })?;
                    }
                }
                Err(e) => {
                    return Err(S3nomiError::filesystem_security(format!(
                        "Failed to inspect staging subdirectory '{}': {e}",
                        cur.display()
                    )));
                }
            }
            self.seen_dirs.insert(prefix.clone());
            self.seen_dirs_ci.insert(prefix_ci);
        }
        Ok(cur)
    }

    fn register_directory(&mut self, rel: &Path) -> Result<(), S3nomiError> {
        let canonical = rel_path_to_canonical_slash(rel);
        let canonical_ci = canonical.to_ascii_lowercase();
        if self.seen_files.contains(&canonical) || self.seen_files_ci.contains(&canonical_ci) {
            return Err(S3nomiError::update_archive_tampered(format!(
                "Archive directory '{canonical}' collides with existing file entry"
            )));
        }
        let _ = self.ensure_subdir_chain(rel)?;
        Ok(())
    }

    fn extract_regular_file<R: Read>(
        &mut self,
        rel: &Path,
        declared_size: u64,
        is_executable: bool,
        reader: R,
    ) -> Result<(), S3nomiError> {
        let canonical = rel_path_to_canonical_slash(rel);
        let canonical_ci = canonical.to_ascii_lowercase();
        if !self.seen_files.insert(canonical.clone())
            || !self.seen_files_ci.insert(canonical_ci.clone())
        {
            return Err(S3nomiError::update_archive_tampered(format!(
                "Archive contains duplicate or case-colliding path '{canonical}'"
            )));
        }
        if self.seen_dirs.contains(&canonical) || self.seen_dirs_ci.contains(&canonical_ci) {
            return Err(S3nomiError::update_archive_tampered(format!(
                "Archive file '{canonical}' collides with existing directory entry"
            )));
        }
        if let Some(ref allowlist) = self.allowlist {
            if !allowlist.contains(&canonical) {
                return Err(S3nomiError::update_archive_tampered(format!(
                    "Archive contains unmanifested extra file '{canonical}'"
                )));
            }
        }

        let remaining_budget = MAX_UPDATE_EXTRACTED_BYTES.saturating_sub(self.cumulative_bytes);
        if declared_size > remaining_budget {
            return Err(S3nomiError::update_archive_tampered(format!(
                "Archive entry '{canonical}' exceeds cumulative {MAX_UPDATE_EXTRACTED_BYTES}-byte extraction limit"
            )));
        }

        let parent_dir = match rel.parent().filter(|p| !p.as_os_str().is_empty()) {
            Some(rel_parent) => self.ensure_subdir_chain(rel_parent)?,
            None => self.extract_dir.clone(),
        };
        let dest_path = self.extract_dir.join(rel);
        let mut part = AtomicPartFile::create_sibling(&parent_dir, &dest_path)?;

        let mut buf = vec![0u8; IO_COPY_CHUNK_BYTES];
        let mut entry_read = 0u64;
        let max_read = remaining_budget.saturating_add(1);
        let mut limited = reader.take(max_read);
        loop {
            let n = limited.read(&mut buf).map_err(|e| {
                S3nomiError::update_archive_tampered(format!(
                    "Failed decompressing archive entry '{canonical}': {e}"
                ))
            })?;
            if n == 0 {
                break;
            }
            entry_read = entry_read.saturating_add(n as u64);
            if entry_read > remaining_budget {
                return Err(S3nomiError::update_archive_tampered(format!(
                    "Archive decompression bomb detected while reading '{canonical}'"
                )));
            }
            part.file_mut()?.write_all(&buf[..n]).map_err(|e| {
                S3nomiError::internal(format!("Failed writing staged entry '{canonical}': {e}"))
            })?;
        }
        if entry_read != declared_size {
            return Err(S3nomiError::update_archive_tampered(format!(
                "Archive entry '{canonical}' byte count ({entry_read}) differs from header ({declared_size})"
            )));
        }
        self.cumulative_bytes = self.cumulative_bytes.saturating_add(entry_read);

        let is_expected_inner = self
            .expected_inner_rel
            .as_deref()
            .is_some_and(|expected| expected == canonical);

        if is_expected_inner {
            let expected_b3 = self.expected_inner_blake3.ok_or_else(|| {
                S3nomiError::update_archive_tampered("Missing expected inner_binary_blake3 digest")
            })?;
            let mut read_fd =
                sync_and_open_verified_read_same_inode(&mut part, MAX_UPDATE_EXTRACTED_BYTES)?;
            read_fd.seek(SeekFrom::Start(0)).map_err(|e| {
                S3nomiError::update_archive_tampered(format!(
                    "Failed seeking extracted binary FD: {e}"
                ))
            })?;
            let mut b3_hasher = blake3::Hasher::new();
            let mut fd_read = 0u64;
            let mut verify_limited = (&mut read_fd).take(entry_read.saturating_add(1));
            loop {
                let n = verify_limited.read(&mut buf).map_err(|e| {
                    S3nomiError::update_archive_tampered(format!(
                        "Failed re-reading extracted binary FD: {e}"
                    ))
                })?;
                if n == 0 {
                    break;
                }
                fd_read = fd_read.saturating_add(n as u64);
                b3_hasher.update(&buf[..n]);
            }
            if fd_read != entry_read {
                return Err(S3nomiError::update_archive_tampered(
                    "Extracted inner binary size changed before commit",
                ));
            }
            let actual_b3 = b3_hasher.finalize();
            if verify_slices_are_equal(actual_b3.as_bytes(), &expected_b3).is_err() {
                return Err(S3nomiError::update_archive_tampered(format!(
                    "Extracted inner binary '{canonical}' BLAKE3 mismatch against signed manifest"
                )));
            }
            drop(read_fd);
            self.verified_inner_binary_path = Some(dest_path.clone());
            self.verified_inner_binary_blake3_hex = Some(hex::encode(actual_b3.as_bytes()));
        } else {
            part.file_mut()?.sync_all().map_err(|e| {
                S3nomiError::internal(format!("Failed syncing staged file '{canonical}': {e}"))
            })?;
        }

        #[cfg(unix)]
        if is_executable || is_expected_inner {
            use std::os::unix::fs::PermissionsExt;
            part.file_mut()?
                .set_permissions(std::fs::Permissions::from_mode(0o700))
                .map_err(|e| {
                    S3nomiError::filesystem_security(format!(
                        "Failed setting 0700 executable mode on '{canonical}': {e}"
                    ))
                })?;
        }
        #[cfg(not(unix))]
        let _ = is_executable;

        part.commit_to_target(&dest_path, &dest_path, false)?;
        self.extracted_files.push(dest_path);
        Ok(())
    }

    fn finish(self) -> Result<ExtractedFilesSummary, S3nomiError> {
        if let Some(ref expected) = self.expected_inner_rel {
            if self.verified_inner_binary_path.is_none() {
                return Err(S3nomiError::update_archive_tampered(format!(
                    "Verified update archive did not contain manifest inner_binary_rel_path '{expected}'"
                )));
            }
        }
        Ok(ExtractedFilesSummary {
            extracted_files: self.extracted_files,
            inner_binary_path: self.verified_inner_binary_path,
            inner_binary_blake3_hex: self.verified_inner_binary_blake3_hex,
        })
    }
}

struct ExtractedFilesSummary {
    extracted_files: Vec<PathBuf>,
    inner_binary_path: Option<PathBuf>,
    inner_binary_blake3_hex: Option<String>,
}

fn extract_tar_gz_from_verified_fd(
    file: std::fs::File,
    tracker: &mut ExtractionTracker,
) -> Result<(), S3nomiError> {
    let buf_reader = BufReader::new(file);
    let gz = GzDecoder::new(buf_reader);
    let bounded = BoundedTarStreamReader::new(
        gz,
        MAX_UPDATE_EXTRACTED_BYTES.saturating_add(MAX_TAR_STREAM_OVERHEAD_BYTES),
    );
    let mut archive = tar::Archive::new(bounded);
    let entries = archive.entries().map_err(|e| {
        S3nomiError::update_archive_tampered(format!("Malformed tar.gz archive header: {e}"))
    })?;

    for entry_res in entries {
        tracker.bump_entry_count()?;
        let mut entry = entry_res.map_err(|e| {
            S3nomiError::update_archive_tampered(format!("Malformed tar.gz entry: {e}"))
        })?;

        let entry_type = entry.header().entry_type();
        let is_dir = match entry_type {
            tar::EntryType::Regular => false,
            tar::EntryType::Directory => true,
            tar::EntryType::Symlink => {
                return Err(S3nomiError::update_archive_tampered(
                    "Refusing symlink entry inside update tar.gz archive",
                ));
            }
            tar::EntryType::Link => {
                return Err(S3nomiError::update_archive_tampered(
                    "Refusing hardlink entry inside update tar.gz archive",
                ));
            }
            tar::EntryType::Char | tar::EntryType::Block | tar::EntryType::Fifo => {
                return Err(S3nomiError::update_archive_tampered(
                    "Refusing device/FIFO node inside update tar.gz archive",
                ));
            }
            other => {
                return Err(S3nomiError::update_archive_tampered(format!(
                    "Refusing unsupported tar entry type {other:?} inside update archive"
                )));
            }
        };

        match entry.header().link_name() {
            Ok(None) => {}
            Ok(Some(_)) | Err(_) => {
                return Err(S3nomiError::update_archive_tampered(
                    "Refusing tar entry with non-empty link_name",
                ));
            }
        }

        let mode = entry.header().mode().map_err(|e| {
            S3nomiError::update_archive_tampered(format!("Invalid tar mode field: {e}"))
        })?;
        let file_type_bits = mode & 0o170000;
        if file_type_bits != 0 {
            if is_dir && file_type_bits != 0o040000 {
                return Err(S3nomiError::update_archive_tampered(
                    "Refusing tar directory entry with non-directory mode bits",
                ));
            }
            if !is_dir && file_type_bits != 0o100000 {
                return Err(S3nomiError::update_archive_tampered(
                    "Refusing tar regular entry with special file mode bits",
                ));
            }
        }

        let raw_path = entry
            .path()
            .map_err(|e| {
                S3nomiError::update_archive_tampered(format!("Malformed tar entry path: {e}"))
            })?
            .to_str()
            .ok_or_else(|| {
                S3nomiError::update_archive_tampered("Refusing non-UTF-8 tar entry path")
            })?
            .to_string();

        let Some(rel_path) = normalize_archive_relative_path(&raw_path, is_dir)? else {
            continue;
        };

        if is_dir {
            tracker.register_directory(&rel_path)?;
        } else {
            let declared_size = entry.header().size().map_err(|e| {
                S3nomiError::update_archive_tampered(format!("Malformed tar entry size: {e}"))
            })?;
            let is_exec = (mode & 0o100) != 0;
            tracker.extract_regular_file(&rel_path, declared_size, is_exec, &mut entry)?;
        }
    }

    Ok(())
}

fn extract_zip_from_verified_fd(
    file: std::fs::File,
    archive_wire_size: u64,
    tracker: &mut ExtractionTracker,
) -> Result<(), S3nomiError> {
    let mut archive = ZipArchive::new(file)
        .map_err(|e| S3nomiError::update_archive_tampered(format!("Malformed ZIP archive: {e}")))?;

    if archive.len() > MAX_UPDATE_ARCHIVE_ENTRIES {
        return Err(S3nomiError::update_archive_tampered(format!(
            "Update ZIP archive exceeds maximum {MAX_UPDATE_ARCHIVE_ENTRIES} entries"
        )));
    }

    for idx in 0..archive.len() {
        tracker.bump_entry_count()?;
        let mut zfile = archive.by_index(idx).map_err(|e| {
            S3nomiError::update_archive_tampered(format!("Malformed ZIP entry #{idx}: {e}"))
        })?;

        if zfile.encrypted() {
            return Err(S3nomiError::update_archive_tampered(
                "Refusing encrypted entry inside update ZIP archive",
            ));
        }
        if zfile.is_symlink() {
            return Err(S3nomiError::update_archive_tampered(
                "Refusing symlink entry inside update ZIP archive",
            ));
        }
        let raw_high_mode = zfile.external_attributes() >> 16;
        let unix_mode = if (raw_high_mode & 0o170000) != 0 {
            Some(raw_high_mode)
        } else {
            zfile.unix_mode()
        };
        if let Some(mode) = unix_mode {
            let file_type_bits = mode & 0o170000;
            if file_type_bits != 0 {
                if zfile.is_dir() && file_type_bits != 0o040000 {
                    return Err(S3nomiError::update_archive_tampered(
                        "Refusing ZIP directory entry with non-directory Unix mode",
                    ));
                }
                if !zfile.is_dir() && file_type_bits != 0o100000 {
                    return Err(S3nomiError::update_archive_tampered(
                        "Refusing ZIP file entry with special Unix mode bits",
                    ));
                }
            }
        }
        if zfile.compressed_size() > archive_wire_size {
            return Err(S3nomiError::update_archive_tampered(
                "ZIP entry compressed size exceeds archive file size",
            ));
        }

        let raw_name = zfile
            .name()
            .map_err(|e| {
                S3nomiError::update_archive_tampered(format!("Non-UTF-8 ZIP entry name: {e}"))
            })?
            .into_owned();
        let is_dir = zfile.is_dir();
        let Some(rel_path) = normalize_archive_relative_path(&raw_name, is_dir)? else {
            continue;
        };

        if is_dir {
            tracker.register_directory(&rel_path)?;
        } else {
            let declared_size = zfile.size();
            let is_exec = unix_mode.is_some_and(|m| (m & 0o100) != 0);
            tracker.extract_regular_file(&rel_path, declared_size, is_exec, &mut zfile)?;
        }
    }

    Ok(())
}

fn stage_standalone_binary_from_verified_fd(
    mut verified_fd: std::fs::File,
    extract_dir: &Path,
    target: &ReleaseTargetEntry,
    allowed_rel_paths: Option<&[&str]>,
) -> Result<ExtractedFilesSummary, S3nomiError> {
    let norm = normalize_archive_relative_path(&target.filename, false)?.ok_or_else(|| {
        S3nomiError::update_archive_tampered("Standalone binary filename cannot be '.'")
    })?;
    if norm.components().count() != 1 {
        return Err(S3nomiError::update_archive_tampered(format!(
            "Standalone binary filename '{}' must be a single path component",
            target.filename
        )));
    }
    let canonical_name = rel_path_to_canonical_slash(&norm);

    if let Some(raw_list) = allowed_rel_paths {
        let mut permitted = false;
        for item in raw_list {
            let allow_norm = normalize_archive_relative_path(item, false)?.ok_or_else(|| {
                S3nomiError::update_archive_tampered("Allowlist entry cannot be '.'")
            })?;
            if rel_path_to_canonical_slash(&allow_norm) == canonical_name {
                permitted = true;
                break;
            }
        }
        if !permitted {
            return Err(S3nomiError::update_archive_tampered(format!(
                "Standalone binary '{canonical_name}' is not permitted by allowlist"
            )));
        }
    }

    if let Some(ref inner_rel) = target.inner_binary_rel_path {
        let norm_inner = normalize_archive_relative_path(inner_rel, false)?.ok_or_else(|| {
            S3nomiError::update_archive_tampered("Manifest inner_binary_rel_path cannot be '.'")
        })?;
        if rel_path_to_canonical_slash(&norm_inner) != canonical_name {
            return Err(S3nomiError::update_archive_tampered(format!(
                "Manifest inner_binary_rel_path '{inner_rel}' does not match standalone binary '{canonical_name}'"
            )));
        }
    }

    let expected_b3 = decode_fixed_lower_hex::<32>(&target.blake3, "target.blake3")
        .map_err(|e| S3nomiError::update_archive_tampered(e.message))?;
    if let Some(ref inner_b3_hex) = target.inner_binary_blake3 {
        let inner_b3 = decode_fixed_lower_hex::<32>(inner_b3_hex, "inner_binary_blake3")
            .map_err(|e| S3nomiError::update_archive_tampered(e.message))?;
        if verify_slices_are_equal(&inner_b3, &expected_b3).is_err() {
            return Err(S3nomiError::update_archive_tampered(
                "Manifest inner_binary_blake3 does not match standalone binary target.blake3",
            ));
        }
    }

    let dest_path = extract_dir.join(&norm);
    let mut part = AtomicPartFile::create_sibling(extract_dir, &dest_path)?;

    verified_fd.seek(SeekFrom::Start(0)).map_err(|e| {
        S3nomiError::update_archive_tampered(format!("Failed rewinding verified binary FD: {e}"))
    })?;
    let mut buf = vec![0u8; IO_COPY_CHUNK_BYTES];
    let mut copied = 0u64;
    let mut limited = (&mut verified_fd).take(target.size.saturating_add(1));
    loop {
        let n = limited.read(&mut buf).map_err(|e| {
            S3nomiError::update_archive_tampered(format!(
                "Failed reading verified standalone binary FD: {e}"
            ))
        })?;
        if n == 0 {
            break;
        }
        copied = copied.saturating_add(n as u64);
        if copied > target.size {
            return Err(S3nomiError::update_archive_tampered(
                "Standalone binary exceeded declared manifest size",
            ));
        }
        part.file_mut()?.write_all(&buf[..n]).map_err(|e| {
            S3nomiError::internal(format!(
                "Failed writing staged standalone binary '{canonical_name}': {e}"
            ))
        })?;
    }
    if copied != target.size {
        return Err(S3nomiError::update_archive_tampered(format!(
            "Standalone binary size {copied} differs from manifest size {}",
            target.size
        )));
    }

    let mut staged_read =
        sync_and_open_verified_read_same_inode(&mut part, MAX_UPDATE_EXTRACTED_BYTES)?;
    staged_read.seek(SeekFrom::Start(0)).map_err(|e| {
        S3nomiError::update_archive_tampered(format!(
            "Failed seeking staged standalone binary FD: {e}"
        ))
    })?;
    let mut b3_hasher = blake3::Hasher::new();
    let mut re_read = 0u64;
    let mut verify_limited = (&mut staged_read).take(target.size.saturating_add(1));
    loop {
        let n = verify_limited.read(&mut buf).map_err(|e| {
            S3nomiError::update_archive_tampered(format!(
                "Failed re-reading staged standalone binary FD: {e}"
            ))
        })?;
        if n == 0 {
            break;
        }
        re_read = re_read.saturating_add(n as u64);
        b3_hasher.update(&buf[..n]);
    }
    if re_read != target.size {
        return Err(S3nomiError::update_archive_tampered(
            "Staged standalone binary size changed before commit",
        ));
    }
    let actual_b3 = b3_hasher.finalize();
    if verify_slices_are_equal(actual_b3.as_bytes(), &expected_b3).is_err() {
        return Err(S3nomiError::update_archive_tampered(format!(
            "Staged standalone binary '{canonical_name}' BLAKE3 mismatch against signed manifest"
        )));
    }
    drop(staged_read);

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        part.file_mut()?
            .set_permissions(std::fs::Permissions::from_mode(0o755))
            .map_err(|e| {
                S3nomiError::filesystem_security(format!(
                    "Failed setting 0755 executable mode on '{canonical_name}': {e}"
                ))
            })?;
    }

    part.commit_to_target(&dest_path, &dest_path, false)?;
    #[cfg(windows)]
    let _ = win32_security::apply_win32_owner_only_dacl_to_path(
        &dest_path,
        false,
        true,
        &dest_path.display().to_string(),
    )?;

    Ok(ExtractedFilesSummary {
        extracted_files: vec![dest_path.clone()],
        inner_binary_path: Some(dest_path),
        inner_binary_blake3_hex: Some(target.blake3.clone()),
    })
}

/// Stages an update archive or standalone binary from `reader` into an app-private `0700` directory
/// under `staging_root` via `AtomicPartFile` (`O_NOFOLLOW`, `0600`), verifies `size + SHA-256 + BLAKE3`
/// on the `fsync`ed FD without re-opening by path, extracts strictly in pure Rust (or verifies and
/// commits `.AppImage` / `.exe` standalone binaries directly), re-verifies any declared
/// `inner_binary_rel_path` FD BLAKE3 before atomic commit, and returns [`StagedUpdateBundle`].
pub fn stage_and_extract_verified_update_from_reader<R: Read>(
    reader: R,
    verified_manifest: &VerifiedReleaseManifest,
    target_key: &str,
    staging_root: &Path,
    allowed_rel_paths: Option<&[&str]>,
) -> Result<StagedUpdateBundle, S3nomiError> {
    if verified_manifest.manifest.monotonic_seq <= COMPILED_MONOTONIC_SEQ {
        return Err(S3nomiError::update_rollback_rejected(format!(
            "Staging update requires strictly newer monotonic_seq > {COMPILED_MONOTONIC_SEQ}, got {}",
            verified_manifest.manifest.monotonic_seq
        )));
    }
    let target = verified_manifest
        .manifest
        .targets
        .get(target_key)
        .ok_or_else(|| {
            S3nomiError::not_found(format!(
                "Signed release manifest does not contain target '{target_key}'"
            ))
        })?;
    if target.size == 0 || target.size > MAX_UPDATE_EXTRACTED_BYTES {
        return Err(S3nomiError::update_archive_tampered(format!(
            "Release target '{target_key}' size {} is outside allowed bounds",
            target.size
        )));
    }
    let format = infer_archive_format_from_filename(&target.filename)?;
    if format == UpdateArchiveFormat::StandaloneBinary {
        let norm = normalize_archive_relative_path(&target.filename, false)?.ok_or_else(|| {
            S3nomiError::update_archive_tampered("Standalone binary filename cannot be '.'")
        })?;
        if norm.components().count() != 1 {
            return Err(S3nomiError::update_archive_tampered(format!(
                "Standalone binary filename '{}' must be a single path component",
                target.filename
            )));
        }
    }

    let clean_root = prepare_private_staging_dir(staging_root)?;
    let mut rand_bytes = [0u8; 8];
    if getrandom::getrandom(&mut rand_bytes).is_err() {
        let fallback = crate::utc_time::now_unix_millis() as u64 ^ (std::process::id() as u64);
        rand_bytes = fallback.to_le_bytes();
    }
    let bundle_dir_name = format!(
        "seq_{}_{}",
        verified_manifest.manifest.monotonic_seq,
        hex::encode(rand_bytes)
    );
    let bundle_dir = clean_root.join(&bundle_dir_name);
    let mut bundle_guard = DirCleanupGuard::new(bundle_dir.clone());
    let verified_bundle_dir = prepare_private_staging_dir(&bundle_dir)?;

    let archive_dest_path = verified_bundle_dir.join(&target.filename);
    let mut archive_part =
        AtomicPartFile::create_sibling(&verified_bundle_dir, &archive_dest_path)?;

    let mut copy_buf = vec![0u8; IO_COPY_CHUNK_BYTES];
    let mut written = 0u64;
    let mut limited_in = reader.take(target.size.saturating_add(1));
    loop {
        let n = limited_in.read(&mut copy_buf).map_err(|e| {
            S3nomiError::update_archive_tampered(format!(
                "Failed reading update archive stream: {e}"
            ))
        })?;
        if n == 0 {
            break;
        }
        written = written.saturating_add(n as u64);
        if written > target.size {
            return Err(S3nomiError::update_archive_tampered(format!(
                "Update archive stream exceeded declared manifest size {}",
                target.size
            )));
        }
        archive_part
            .file_mut()?
            .write_all(&copy_buf[..n])
            .map_err(|e| S3nomiError::internal(format!("Failed staging update archive: {e}")))?;
    }
    if written != target.size {
        return Err(S3nomiError::update_archive_tampered(format!(
            "Update archive stream truncated ({written} != {} bytes)",
            target.size
        )));
    }

    let mut verified_fd = sync_and_open_verified_read_same_inode(&mut archive_part, target.size)?;
    verify_archive_fd_digests(&mut verified_fd, target)?;

    let extract_dir = verified_bundle_dir.join("extracted");
    let verified_extract_dir = prepare_private_staging_dir(&extract_dir)?;

    let summary = match format {
        UpdateArchiveFormat::TarGz => {
            let mut tracker =
                ExtractionTracker::new(verified_extract_dir.clone(), target, allowed_rel_paths)?;
            extract_tar_gz_from_verified_fd(verified_fd, &mut tracker)?;
            tracker.finish()?
        }
        UpdateArchiveFormat::Zip => {
            let mut tracker =
                ExtractionTracker::new(verified_extract_dir.clone(), target, allowed_rel_paths)?;
            extract_zip_from_verified_fd(verified_fd, target.size, &mut tracker)?;
            tracker.finish()?
        }
        UpdateArchiveFormat::StandaloneBinary => stage_standalone_binary_from_verified_fd(
            verified_fd,
            &verified_extract_dir,
            target,
            allowed_rel_paths,
        )?,
    };

    archive_part.commit_to_target(&archive_dest_path, &archive_dest_path, false)?;
    bundle_guard.disarm();

    Ok(StagedUpdateBundle {
        version: verified_manifest.manifest.version.clone(),
        monotonic_seq: verified_manifest.manifest.monotonic_seq,
        target_key: target_key.to_string(),
        staging_dir: verified_bundle_dir,
        archive_path: archive_dest_path,
        archive_size: target.size,
        archive_sha256_hex: target.sha256.clone(),
        archive_blake3_hex: target.blake3.clone(),
        extracted_dir: verified_extract_dir,
        extracted_files: summary.extracted_files,
        inner_binary_path: summary.inner_binary_path,
        inner_binary_blake3_hex: summary.inner_binary_blake3_hex,
    })
}

/// Convenience wrapper staging and extracting an in-memory update archive slice via
/// [`stage_and_extract_verified_update_from_reader`].
pub fn stage_and_extract_verified_update_bytes(
    archive_bytes: &[u8],
    verified_manifest: &VerifiedReleaseManifest,
    target_key: &str,
    staging_root: &Path,
    allowed_rel_paths: Option<&[&str]>,
) -> Result<StagedUpdateBundle, S3nomiError> {
    stage_and_extract_verified_update_from_reader(
        std::io::Cursor::new(archive_bytes),
        verified_manifest,
        target_key,
        staging_root,
        allowed_rel_paths,
    )
}

fn is_cross_device_move_error(err: &std::io::Error) -> bool {
    #[cfg(unix)]
    if err.raw_os_error() == Some(libc::EXDEV) {
        return true;
    }
    #[cfg(windows)]
    if matches!(err.raw_os_error(), Some(17)) {
        // ERROR_NOT_SAME_DEVICE
        return true;
    }
    let _ = err;
    false
}

fn move_file_preserving_exclusive(src: &Path, dst: &Path) -> std::io::Result<()> {
    #[cfg(windows)]
    {
        win32_security::move_file_win32_write_through(src, dst, false)
    }
    #[cfg(not(windows))]
    {
        std::fs::rename(src, dst)
    }
}

fn rollback_aside_binary(aside: &Path, live_target: &Path) {
    #[cfg(windows)]
    let _ = win32_security::move_file_win32_write_through(aside, live_target, true);
    #[cfg(not(windows))]
    let _ = std::fs::rename(aside, live_target);
}

fn copy_verified_binary_into_sibling_part(
    staged_src: &Path,
    live_parent: &Path,
    live_target: &Path,
) -> Result<(), S3nomiError> {
    let mut part = AtomicPartFile::create_sibling(live_parent, live_target)?;
    let mut src_file = std::fs::OpenOptions::new()
        .read(true)
        .open(staged_src)
        .map_err(|e| {
            S3nomiError::internal(format!(
                "Failed reading staged binary '{}': {e}",
                staged_src.display()
            ))
        })?;
    let mut buf = vec![0u8; IO_COPY_CHUNK_BYTES];
    loop {
        let n = src_file.read(&mut buf).map_err(|e| {
            S3nomiError::internal(format!(
                "Failed streaming staged binary '{}': {e}",
                staged_src.display()
            ))
        })?;
        if n == 0 {
            break;
        }
        part.file_mut()?.write_all(&buf[..n]).map_err(|e| {
            S3nomiError::internal(format!(
                "Failed writing staged binary replacement '{}': {e}",
                live_target.display()
            ))
        })?;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        part.file_mut()?
            .set_permissions(std::fs::Permissions::from_mode(0o755))
            .map_err(|e| {
                S3nomiError::filesystem_security(format!(
                    "Failed setting executable permissions on '{}': {e}",
                    live_target.display()
                ))
            })?;
    }
    part.sync_and_close()?;
    part.commit_to_target(live_target, live_target, false)?;
    let _ = std::fs::remove_file(staged_src);
    Ok(())
}

/// Atomically installs a verified `staged_src` binary into `live_target`, safely handling locked
/// running `.exe` / `.dll` images on Windows (and live binaries on Unix) by first renaming any
/// existing `live_target` aside in the same directory to `<filename>.s3nomi-old.<pid>` and
/// rolling back the rename-aside backup if placing `staged_src` into `live_target` fails (`42.1.4`).
///
/// Returns `Ok(Some(aside_path))` when an existing binary was moved aside, or `Ok(None)` when
/// `live_target` did not previously exist.
pub fn install_verified_binary_with_rename_aside(
    staged_src: &Path,
    live_target: &Path,
) -> Result<Option<PathBuf>, S3nomiError> {
    if staged_src.as_os_str().is_empty() || live_target.as_os_str().is_empty() {
        return Err(S3nomiError::filesystem_security(
            "Binary swap source and target paths cannot be empty",
        ));
    }
    verify_path_no_symlinks(staged_src, true)?;
    verify_path_no_symlinks(live_target, true)?;

    let staged_meta = std::fs::symlink_metadata(staged_src).map_err(|e| {
        S3nomiError::filesystem_security(format!(
            "Failed inspecting staged binary '{}': {e}",
            staged_src.display()
        ))
    })?;
    let staged_is_reparse = {
        #[cfg(windows)]
        {
            win32_security::is_windows_reparse_point_metadata(&staged_meta)
        }
        #[cfg(not(windows))]
        {
            staged_meta.file_type().is_symlink()
        }
    };
    if staged_is_reparse || !staged_meta.file_type().is_file() {
        return Err(S3nomiError::filesystem_security(format!(
            "Refusing symlink or non-regular staged binary '{}'",
            staged_src.display()
        )));
    }

    let live_parent = live_target
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .ok_or_else(|| {
            S3nomiError::filesystem_security(format!(
                "Target binary '{}' must have a parent directory",
                live_target.display()
            ))
        })?;
    let file_name = live_target
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| {
            S3nomiError::filesystem_security(format!(
                "Target binary '{}' filename must be valid UTF-8",
                live_target.display()
            ))
        })?;

    let existing_meta = match std::fs::symlink_metadata(live_target) {
        Ok(meta) => {
            let is_reparse = {
                #[cfg(windows)]
                {
                    win32_security::is_windows_reparse_point_metadata(&meta)
                }
                #[cfg(not(windows))]
                {
                    meta.file_type().is_symlink()
                }
            };
            if is_reparse || !meta.file_type().is_file() {
                return Err(S3nomiError::filesystem_security(format!(
                    "Refusing symlink or non-regular live binary target '{}'",
                    live_target.display()
                )));
            }
            Some(meta)
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => {
            return Err(S3nomiError::filesystem_security(format!(
                "Failed inspecting live binary target '{}': {e}",
                live_target.display()
            )));
        }
    };

    let pid = std::process::id();
    let aside_path = if existing_meta.is_some() {
        let mut chosen: Option<PathBuf> = None;
        for attempt in 0u32..16 {
            let cand = if attempt == 0 {
                live_parent.join(format!("{file_name}.s3nomi-old.{pid}"))
            } else {
                live_parent.join(format!("{file_name}.s3nomi-old.{pid}.{attempt}"))
            };
            match std::fs::symlink_metadata(&cand) {
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    chosen = Some(cand);
                    break;
                }
                _ => continue,
            }
        }
        let aside = chosen.ok_or_else(|| {
            S3nomiError::internal(format!(
                "Unable to allocate unique rename-aside filename for '{}'",
                live_target.display()
            ))
        })?;
        move_file_preserving_exclusive(live_target, &aside).map_err(|e| {
            S3nomiError::internal(format!(
                "Failed renaming live binary '{}' aside to '{}': {e}",
                live_target.display(),
                aside.display()
            ))
        })?;
        Some(aside)
    } else {
        None
    };

    let install_res: Result<(), S3nomiError> =
        match move_file_preserving_exclusive(staged_src, live_target) {
            Ok(()) => {
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    if let Some(ref prev_meta) = existing_meta {
                        let prev_mode = prev_meta.permissions().mode() & 0o777;
                        let _ = std::fs::set_permissions(
                            live_target,
                            std::fs::Permissions::from_mode(prev_mode | 0o700),
                        );
                    } else {
                        let _ = std::fs::set_permissions(
                            live_target,
                            std::fs::Permissions::from_mode(0o755),
                        );
                    }
                }
                Ok(())
            }
            Err(ref e) if is_cross_device_move_error(e) => {
                copy_verified_binary_into_sibling_part(staged_src, live_parent, live_target)
            }
            Err(e) => Err(S3nomiError::internal(format!(
                "Failed installing staged binary '{}' to '{}': {e}",
                staged_src.display(),
                live_target.display()
            ))),
        };

    if let Err(err) = install_res {
        if let Some(ref aside) = aside_path {
            rollback_aside_binary(aside, live_target);
        }
        return Err(err);
    }

    Ok(aside_path)
}

fn parse_old_update_binary_pid(file_name: &str) -> Option<u32> {
    let idx = file_name.find(".s3nomi-old.")?;
    let suffix = &file_name[idx + ".s3nomi-old.".len()..];
    let pid_part = suffix.split('.').next()?;
    let pid: u32 = pid_part.parse().ok()?;
    if pid == 0 {
        None
    } else {
        Some(pid)
    }
}

fn is_pid_alive_for_update_sweep(pid: u32) -> bool {
    if pid == 0 || pid == std::process::id() {
        return true;
    }

    #[cfg(unix)]
    {
        if pid > i32::MAX as u32 {
            return true;
        }
        let rc = unsafe { libc::kill(pid as libc::pid_t, 0) };
        if rc == 0 {
            return true;
        }
        let err = std::io::Error::last_os_error();
        err.raw_os_error() != Some(libc::ESRCH)
    }

    #[cfg(windows)]
    {
        use std::ffi::c_void;
        const SYNCHRONIZE: u32 = 0x0010_0000;
        const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x0000_1000;
        const STILL_ACTIVE: u32 = 259;
        const WAIT_OBJECT_0: u32 = 0;
        const ERROR_ACCESS_DENIED: i32 = 5;
        const ERROR_INVALID_PARAMETER: i32 = 87;

        #[link(name = "kernel32")]
        extern "system" {
            fn OpenProcess(
                dw_desired_access: u32,
                b_inherit_handle: i32,
                dw_process_id: u32,
            ) -> *mut c_void;
            fn GetExitCodeProcess(h_process: *mut c_void, lp_exit_code: *mut u32) -> i32;
            fn WaitForSingleObject(h_handle: *mut c_void, dw_milliseconds: u32) -> u32;
            fn CloseHandle(h_object: *mut c_void) -> i32;
        }

        let mut handle =
            unsafe { OpenProcess(SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
        let mut query_limited = true;
        if handle.is_null() {
            let err = std::io::Error::last_os_error();
            match err.raw_os_error() {
                Some(ERROR_INVALID_PARAMETER) => return false,
                Some(ERROR_ACCESS_DENIED) => {
                    query_limited = false;
                    handle = unsafe { OpenProcess(SYNCHRONIZE, 0, pid) };
                    if handle.is_null() {
                        let err2 = std::io::Error::last_os_error();
                        return err2.raw_os_error() != Some(ERROR_INVALID_PARAMETER);
                    }
                }
                _ => return true,
            }
        }
        let alive = {
            let wait_res = unsafe { WaitForSingleObject(handle, 0) };
            if wait_res == WAIT_OBJECT_0 {
                false
            } else if query_limited {
                let mut exit_code: u32 = 0;
                if unsafe { GetExitCodeProcess(handle, &mut exit_code) } != 0 {
                    exit_code == STILL_ACTIVE
                } else {
                    true
                }
            } else {
                // WAIT_TIMEOUT (process did not exit within 0ms) -> still running.
                true
            }
        };
        unsafe {
            CloseHandle(handle);
        }
        alive
    }

    #[cfg(not(any(unix, windows)))]
    {
        false
    }
}

/// Best-effort cleanup of stale `<binary>.s3nomi-old.<pid>` backups left behind after an
/// in-place self-update, preserving any file whose owning PID is still alive (`std::process::id()`,
/// `kill(pid, 0)` on Unix, `OpenProcess`/`GetExitCodeProcess` on Windows) or still write/image-locked
/// (`PermissionDenied` / `ERROR_SHARING_VIOLATION`). Returns count removed (`42.1.4`).
pub fn sweep_stale_old_update_binaries(dir: &Path) -> usize {
    let Ok(dir_meta) = std::fs::symlink_metadata(dir) else {
        return 0;
    };
    let dir_is_reparse = {
        #[cfg(windows)]
        {
            win32_security::is_windows_reparse_point_metadata(&dir_meta)
        }
        #[cfg(not(windows))]
        {
            dir_meta.file_type().is_symlink()
        }
    };
    if dir_is_reparse || !dir_meta.is_dir() {
        return 0;
    }

    let Ok(entries) = std::fs::read_dir(dir) else {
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
        let Some(pid) = parse_old_update_binary_pid(name_str) else {
            continue;
        };
        if is_pid_alive_for_update_sweep(pid) {
            continue;
        }
        let entry_path = dir.join(&file_name);
        let Ok(meta) = std::fs::symlink_metadata(&entry_path) else {
            continue;
        };
        let entry_is_reparse = {
            #[cfg(windows)]
            {
                win32_security::is_windows_reparse_point_metadata(&meta)
            }
            #[cfg(not(windows))]
            {
                meta.file_type().is_symlink()
            }
        };
        if entry_is_reparse || !meta.is_file() {
            continue;
        }
        if std::fs::remove_file(&entry_path).is_ok() {
            removed += 1;
        }
    }
    removed
}

#[cfg(test)]
mod rename_aside_tests {
    use super::*;

    #[test]
    fn rename_aside_binary_swap_rollback_and_stale_pid_sweep() {
        let sandbox =
            std::env::temp_dir().join(format!("s3nomi_rename_aside_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&sandbox);
        std::fs::create_dir_all(&sandbox).expect("mkdir");

        let bin_dir = sandbox.join("bin");
        let stage_dir = sandbox.join("stage");
        std::fs::create_dir_all(&bin_dir).expect("mkdir bin");
        std::fs::create_dir_all(&stage_dir).expect("mkdir stage");

        let live_bin = bin_dir.join("s3nomi-cli.exe");
        let staged_v2 = stage_dir.join("s3nomi-cli.exe");
        std::fs::write(&live_bin, b"binary-v1-image").expect("write v1");
        std::fs::write(&staged_v2, b"binary-v2-image").expect("write v2");

        let aside = install_verified_binary_with_rename_aside(&staged_v2, &live_bin)
            .expect("rename-aside swap succeeds")
            .expect("old binary moved aside");
        assert_eq!(
            std::fs::read(&live_bin).expect("read v2"),
            b"binary-v2-image"
        );
        assert_eq!(
            std::fs::read(&aside).expect("read aside"),
            b"binary-v1-image"
        );
        assert!(!staged_v2.exists());

        // Live current process PID `.s3nomi-old.<my_pid>` must NOT be swept while alive.
        assert_eq!(sweep_stale_old_update_binaries(&bin_dir), 0);
        assert!(aside.exists());

        // Dead synthetic PID leftover MUST be swept.
        let dead_pid_old = bin_dir.join("s3nomi-cli.exe.s3nomi-old.99999999");
        std::fs::write(&dead_pid_old, b"dead-pid-old").expect("write dead pid file");
        assert_eq!(sweep_stale_old_update_binaries(&bin_dir), 1);
        assert!(!dead_pid_old.exists());
        assert!(aside.exists(), "live current PID backup must remain");

        // Rollback when staged source disappears (or fails verification): directory as staged_src fails
        // before touching live_bin; verify missing staged_src fails cleanly while preserving live_bin.
        let missing_stage = stage_dir.join("nonexistent-v3.exe");
        assert!(install_verified_binary_with_rename_aside(&missing_stage, &live_bin).is_err());
        assert_eq!(
            std::fs::read(&live_bin).expect("read v2"),
            b"binary-v2-image"
        );

        let _ = std::fs::remove_dir_all(&sandbox);
    }

    #[test]
    fn multi_chunk_archive_digest_verification_and_copy_use_heap_buffers() {
        let sandbox = std::env::temp_dir().join(format!(
            "s3nomi_extract_heap_buf_test_{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&sandbox);
        std::fs::create_dir_all(&sandbox).expect("mkdir");

        // Larger than 2x IO_COPY_CHUNK_BYTES (64 KiB) to exercise multi-chunk heap buffer loops.
        let payload_len = IO_COPY_CHUNK_BYTES * 2 + 1234;
        let payload: Vec<u8> = (0..payload_len)
            .map(|i| ((i * 31 + 7) & 0xff) as u8)
            .collect();
        let src_path = sandbox.join("payload.bin");
        let dst_dir = sandbox.join("dst");
        let dst_path = dst_dir.join("payload.bin");
        std::fs::create_dir_all(&dst_dir).expect("mkdir dst");
        std::fs::write(&src_path, &payload).expect("write payload");

        let sha256_hex = hex::encode(Sha256::digest(&payload));
        let blake3_hex = blake3::hash(&payload).to_hex().to_string();
        let target = ReleaseTargetEntry {
            filename: "payload.bin".to_string(),
            sha256: sha256_hex,
            blake3: blake3_hex,
            size: payload.len() as u64,
            inner_binary_rel_path: None,
            inner_binary_blake3: None,
        };

        let mut src_file = std::fs::File::open(&src_path).expect("open payload");
        verify_archive_fd_digests(&mut src_file, &target)
            .expect("matching multi-chunk digests must verify");

        let mut bad_target = target.clone();
        bad_target.blake3 = "0".repeat(64);
        assert!(
            verify_archive_fd_digests(&mut src_file, &bad_target).is_err(),
            "mismatched digest must fail closed"
        );

        copy_verified_binary_into_sibling_part(&src_path, &dst_dir, &dst_path)
            .expect("multi-chunk sibling copy must succeed");
        assert_eq!(std::fs::read(&dst_path).expect("read copied"), payload);
        assert!(!src_path.exists());

        let _ = std::fs::remove_dir_all(&sandbox);
    }
}
