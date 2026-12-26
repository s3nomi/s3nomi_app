//! Cross-platform Downloads directory resolution & override validation (`30.12`).
//!
//! Centralizes Android `/proc/self/cmdline` app-storage discovery, Apple iOS `Documents/` and
//! macOS App Sandbox container unwrapping (with Signed System Volume `/var -> /private/var`
//! normalization), Linux `$XDG_DOWNLOAD_DIR`, and Windows `%USERPROFILE%` / `%HOMEDRIVE%%HOMEPATH%`
//! fallbacks outside `crate::api`.

#[cfg(not(target_arch = "wasm32"))]
use super::normalize_darwin_system_root_path;
use super::validate_downloads_dir_path;
use crate::errors::S3nomiError;
use std::sync::{OnceLock, RwLock};

fn platform_downloads_dir_override_store() -> &'static RwLock<Option<String>> {
    static OVERRIDE: OnceLock<RwLock<Option<String>>> = OnceLock::new();
    OVERRIDE.get_or_init(|| RwLock::new(None))
}

/// Extracts `<real_home>` when `home` points inside a macOS App Sandbox container
/// (`<real_home>/Library/Containers/<bundle_id>/Data`).
#[cfg(not(target_arch = "wasm32"))]
pub fn extract_macos_sandbox_real_home(home: &std::path::Path) -> Option<std::path::PathBuf> {
    use std::path::{Component, PathBuf};

    let comps: Vec<Component<'_>> = home.components().collect();
    if comps.len() < 5 {
        return None;
    }
    let n = comps.len();
    let (
        Component::Normal(lib_os),
        Component::Normal(containers_os),
        Component::Normal(bundle_os),
        Component::Normal(data_os),
    ) = (comps[n - 4], comps[n - 3], comps[n - 2], comps[n - 1])
    else {
        return None;
    };
    if lib_os != "Library" || containers_os != "Containers" || data_os != "Data" {
        return None;
    }
    let bundle_id = bundle_os.to_str()?;
    if bundle_id.is_empty()
        || !bundle_id.contains('.')
        || bundle_id.starts_with('.')
        || bundle_id.ends_with('.')
        || bundle_id.contains("..")
        || !bundle_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-' || b == b'_')
    {
        return None;
    }

    let mut real_home = PathBuf::new();
    for c in &comps[..n - 4] {
        real_home.push(c.as_os_str());
    }
    if real_home.as_os_str().is_empty() {
        None
    } else {
        Some(real_home)
    }
}

/// Resolves the canonical writable user-visible Downloads/Documents directory on Apple platforms:
/// - **iOS**: resolves container `Documents/` (`UIFileSharingEnabled` / Files app root) instead of
///   `$HOME/Downloads` (which is unwritable/invisible at the iOS container root), normalizing `/var` -> `/private/var`.
/// - **macOS**: unwraps App Sandbox container `$HOME` (`<real_home>/Library/Containers/<bundle_id>/Data/Downloads`
///   symlink created by `containermanagerd`) to `<real_home>/Downloads` after verifying canonical target identity.
#[cfg(not(target_arch = "wasm32"))]
pub fn resolve_apple_platform_downloads_dir(
    is_ios: bool,
    home_dir: Option<&std::path::Path>,
    document_dir: Option<&std::path::Path>,
    download_dir: Option<&std::path::Path>,
    fs_root: &std::path::Path,
) -> Option<std::path::PathBuf> {
    if is_ios {
        let doc = document_dir
            .map(std::path::Path::to_path_buf)
            .or_else(|| home_dir.map(|h| h.join("Documents")))?;
        return Some(normalize_darwin_system_root_path(&doc, fs_root));
    }

    if let Some(raw_home) = home_dir {
        let norm_home = normalize_darwin_system_root_path(raw_home, fs_root);
        if let Some(real_home) = extract_macos_sandbox_real_home(&norm_home) {
            let real_downloads =
                normalize_darwin_system_root_path(&real_home.join("Downloads"), fs_root);
            let container_downloads = norm_home.join("Downloads");
            let real_downloads_safe = real_downloads
                .symlink_metadata()
                .map(|m| m.file_type().is_dir() && !m.file_type().is_symlink())
                .unwrap_or(false);
            if real_downloads_safe {
                match container_downloads.symlink_metadata() {
                    Ok(meta) if meta.file_type().is_symlink() => {
                        if let (Ok(canon_container), Ok(canon_real)) = (
                            std::fs::canonicalize(&container_downloads),
                            std::fs::canonicalize(&real_downloads),
                        ) {
                            if canon_container == canon_real {
                                return Some(real_downloads);
                            }
                        }
                        // Refuse container symlink if it points outside `<real_home>/Downloads`.
                        return None;
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                        return Some(real_downloads);
                    }
                    Ok(meta) if meta.file_type().is_dir() => {
                        return Some(container_downloads);
                    }
                    _ => {}
                }
            }
        }
    }

    let dl = download_dir
        .map(std::path::Path::to_path_buf)
        .or_else(|| home_dir.map(|h| h.join("Downloads")))?;
    Some(normalize_darwin_system_root_path(&dl, fs_root))
}

#[cfg(not(target_arch = "wasm32"))]
fn is_flutter_test_process() -> bool {
    std::env::var_os("FLUTTER_TEST")
        .map(|v| !v.is_empty() && v != "0" && v != "false")
        .unwrap_or(false)
        || std::env::var_os("S3NOMI_TEST_FFI_LIB_PATH")
            .map(|v| !v.is_empty())
            .unwrap_or(false)
}

#[cfg(all(
    not(target_arch = "wasm32"),
    any(target_os = "linux", target_os = "macos", target_os = "windows")
))]
const MAX_SWEPT_DESKTOP_DIRS: usize = 16;

/// Pure per-directory sweep-deduplication gate (`32.15`):
/// - skips empty paths, `flutter test` (`cdylib` FFI test runs), and not-yet-created directories
///   (so a non-existent `~/Downloads` at launch does not burn a slot before the first download
///   creates it),
/// - sweeps each distinct existing directory at most once up to `MAX_SWEPT_DESKTOP_DIRS` (`16`),
///   ensuring session-level or platform-level Downloads overrides are swept too.
#[cfg(all(
    not(target_arch = "wasm32"),
    any(target_os = "linux", target_os = "macos", target_os = "windows")
))]
fn should_schedule_desktop_sweep_for_dir(
    swept_dirs: &mut std::collections::HashSet<String>,
    dir: &str,
    in_flutter_test: bool,
) -> bool {
    if dir.is_empty() || in_flutter_test {
        return false;
    }
    if swept_dirs.contains(dir) || swept_dirs.len() >= MAX_SWEPT_DESKTOP_DIRS {
        return false;
    }
    if !std::fs::symlink_metadata(dir)
        .map(|m| m.file_type().is_dir())
        .unwrap_or(false)
    {
        return false;
    }
    swept_dirs.insert(dir.to_string());
    true
}

#[cfg(any(target_os = "android", target_os = "ios"))]
fn trigger_mobile_downloads_stale_part_sweep(dir: &str) {
    if dir.is_empty() || is_flutter_test_process() {
        return;
    }
    let dir_owned = dir.to_string();
    let _ = std::thread::Builder::new()
        .name("s3nomi-part-sweep".to_string())
        .spawn(move || {
            let _ = super::sweep_stale_part_files(
                std::path::Path::new(&dir_owned),
                super::STALE_PART_FILE_MAX_AGE,
            );
        });
}

/// Synchronously sweeps crash-orphaned `.s3nomi.part*` files in `dir` (`32.15`), returning the
/// number of removed files (`0` on any error). This is the single production sweep entry point
/// invoked by the background sweep thread spawned by
/// [`trigger_desktop_downloads_stale_part_sweep_once`], and is also exposed so sandboxed
/// `tempdir` unit tests can exercise the exact sweep deterministically without spawning threads.
#[cfg(all(
    not(target_arch = "wasm32"),
    any(target_os = "linux", target_os = "macos", target_os = "windows")
))]
pub fn run_desktop_downloads_stale_part_sweep(dir: &str) -> usize {
    super::sweep_stale_part_files(std::path::Path::new(dir), super::STALE_PART_FILE_MAX_AGE)
        .unwrap_or_default()
}

/// Records the directories handed to the desktop sweep trigger while `cargo test` runs
/// (`32.15`): under `#[cfg(test)]` the trigger never spawns a sweep thread, so the host
/// runner's real `~/Downloads` is never touched; unit tests assert return-path reachability
/// from this bounded log and sweep sandboxed `tempdir`s via
/// [`run_desktop_downloads_stale_part_sweep`] instead.
#[cfg(test)]
pub(crate) fn desktop_sweep_trigger_log_for_test() -> &'static std::sync::Mutex<Vec<String>> {
    static LOG: std::sync::OnceLock<std::sync::Mutex<Vec<String>>> = std::sync::OnceLock::new();
    LOG.get_or_init(|| std::sync::Mutex::new(Vec::new()))
}

/// Serializes tests that mutate the process-global `platform_downloads_dir_override_store`
/// (`32.15`) so parallel `cargo test` threads never observe each other's override.
#[cfg(test)]
pub(crate) fn downloads_override_test_lock() -> &'static std::sync::Mutex<()> {
    static LOCK: std::sync::OnceLock<std::sync::Mutex<()>> = std::sync::OnceLock::new();
    LOCK.get_or_init(|| std::sync::Mutex::new(()))
}

/// Triggers the bounded per-directory desktop `.s3nomi.part*` orphan sweep when a validated
/// Downloads directory is resolved (`32.7`, reachability + `flutter test` FFI guard in `32.15`:
/// invoked from `S3nomiSession::get_downloads_dir`, the override-store, `S3NOMI_DOWNLOADS_DIR`,
/// macOS, and Linux/Windows fallback return paths).
/// Under `#[cfg(test)]` or `flutter test` (`FLUTTER_TEST` / `S3NOMI_TEST_FFI_LIB_PATH`) no
/// background OS thread is spawned so tests never touch the host `~/Downloads` or race `tempDir`
/// teardown.
#[cfg(all(
    not(target_arch = "wasm32"),
    any(target_os = "linux", target_os = "macos", target_os = "windows")
))]
pub(crate) fn trigger_desktop_downloads_stale_part_sweep_once(dir: &str) {
    #[cfg(test)]
    {
        let _ = should_schedule_desktop_sweep_for_dir;
        let _ = is_flutter_test_process;
        let mut log = desktop_sweep_trigger_log_for_test()
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        if log.len() < 64 && !log.iter().any(|recorded| recorded == dir) {
            log.push(dir.to_string());
        }
    }
    #[cfg(not(test))]
    {
        static SWEPT_DESKTOP_DIRS: std::sync::OnceLock<
            std::sync::Mutex<std::collections::HashSet<String>>,
        > = std::sync::OnceLock::new();
        let store = SWEPT_DESKTOP_DIRS
            .get_or_init(|| std::sync::Mutex::new(std::collections::HashSet::new()));
        let should_spawn = {
            let mut swept = store.lock().unwrap_or_else(|p| p.into_inner());
            should_schedule_desktop_sweep_for_dir(&mut swept, dir, is_flutter_test_process())
        };
        if !should_spawn {
            return;
        }
        let dir_owned = dir.to_string();
        let _ = std::thread::Builder::new()
            .name("s3nomi-part-sweep".to_string())
            .spawn(move || {
                run_desktop_downloads_stale_part_sweep(&dir_owned);
            });
    }
}

/// Registers (or clears when `path` is `None`) a host-provided writable Downloads directory,
/// used on mobile platforms such as Android where `dirs::download_dir()` and `$HOME` are unset.
pub fn set_platform_downloads_dir_override(path: Option<String>) -> Result<(), S3nomiError> {
    let validated = match path {
        Some(raw) => Some(validate_downloads_dir_path(&raw)?),
        None => None,
    };
    #[cfg(any(target_os = "android", target_os = "ios"))]
    let sweep_target = validated.clone();
    let mut guard = platform_downloads_dir_override_store()
        .write()
        .unwrap_or_else(|p| p.into_inner());
    *guard = validated;
    drop(guard);
    #[cfg(any(target_os = "android", target_os = "ios"))]
    if let Some(dir) = sweep_target {
        trigger_mobile_downloads_stale_part_sweep(&dir);
    }
    Ok(())
}

#[cfg(not(target_arch = "wasm32"))]
pub(super) fn parse_android_package_from_cmdline(cmdline_bytes: &[u8]) -> Option<&str> {
    let raw_arg0 = cmdline_bytes.split(|&b| b == 0).next().unwrap_or(&[]);
    let proc_name = std::str::from_utf8(raw_arg0).ok()?.trim();
    // Strip optional Android `:process_suffix` (e.g. `com.s3nomi.app:background`).
    let pkg = proc_name.split(':').next().unwrap_or("").trim();
    if pkg.is_empty()
        || !pkg.contains('.')
        || pkg.starts_with('.')
        || pkg.ends_with('.')
        || pkg.contains("..")
        || !pkg
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'_')
    {
        return None;
    }
    Some(pkg)
}

/// Pure helper resolving an Android app-private internal `files/` directory from
/// `/proc/self/cmdline` and effective UID (`user_id = euid / 100_000`).
///
/// Unlike [`resolve_android_app_downloads_dir_from_proc`], this never consults external FUSE
/// storage (`/storage/emulated`) and canonicalizes OS app-data roots so ancestor symlinks such as
/// `/data/user/0 -> /data/data` unwrap cleanly to the real symlink-free directory path.
#[cfg(not(target_arch = "wasm32"))]
pub fn resolve_android_app_private_files_dir_from_proc(
    cmdline_bytes: &[u8],
    euid: u32,
    data_legacy_root: &std::path::Path,
    data_user_root: &std::path::Path,
) -> Option<std::path::PathBuf> {
    let pkg = parse_android_package_from_cmdline(cmdline_bytes)?;
    let user_id = euid / 100_000;
    let user_dir = data_user_root.join(user_id.to_string());
    let candidates: Vec<std::path::PathBuf> = if user_id == 0 {
        vec![user_dir.join(pkg), data_legacy_root.join(pkg)]
    } else {
        vec![user_dir.join(pkg)]
    };

    let mut saw_existing = false;
    for app_root in &candidates {
        match app_root.symlink_metadata() {
            Ok(raw_meta) => {
                saw_existing = true;
                if super::is_symlink_or_reparse_metadata(&raw_meta) {
                    continue;
                }
                let Ok(canon) = super::canonicalize_long_path_safe(app_root) else {
                    continue;
                };
                let Ok(meta) = canon.symlink_metadata() else {
                    continue;
                };
                if !meta.file_type().is_dir() || super::is_symlink_or_reparse_metadata(&meta) {
                    continue;
                }
                #[cfg(unix)]
                {
                    use std::os::unix::fs::MetadataExt;
                    if meta.uid() != euid {
                        continue;
                    }
                }
                return Some(canon.join("files"));
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(_) => {
                saw_existing = true;
                continue;
            }
        }
    }

    if saw_existing {
        return None;
    }

    let preferred_parent = if user_id == 0 {
        if user_dir.exists() {
            user_dir
        } else if data_legacy_root.exists() {
            data_legacy_root.to_path_buf()
        } else {
            user_dir
        }
    } else {
        user_dir
    };
    let resolved_parent =
        super::canonicalize_long_path_safe(&preferred_parent).unwrap_or(preferred_parent);
    Some(resolved_parent.join(pkg).join("files"))
}

/// Pure helper resolving the Android app-private internal `files/s3nomi` configuration directory
/// (`/data/user/<user_id>/<pkg>/files/s3nomi`, falling back to `/data/data/<pkg>/files/s3nomi`
/// for user 0). Never inspects or returns `/storage/emulated/...` external storage.
#[cfg(not(target_arch = "wasm32"))]
pub fn resolve_android_app_private_s3nomi_dir_from_proc(
    cmdline_bytes: &[u8],
    euid: u32,
    data_legacy_root: &std::path::Path,
    data_user_root: &std::path::Path,
) -> Option<std::path::PathBuf> {
    resolve_android_app_private_files_dir_from_proc(
        cmdline_bytes,
        euid,
        data_legacy_root,
        data_user_root,
    )
    .map(|files_dir| files_dir.join("s3nomi"))
}

/// Pure helper resolving an Android app-scoped writable Downloads directory from `/proc/self/cmdline`
/// and effective UID (`user_id = euid / 100_000`) so Android never falls back to read-only `/Downloads`.
#[cfg(not(target_arch = "wasm32"))]
pub fn resolve_android_app_downloads_dir_from_proc(
    cmdline_bytes: &[u8],
    euid: u32,
    external_storage_root: &std::path::Path,
    data_user_root: &std::path::Path,
    data_legacy_root: &std::path::Path,
) -> Option<std::path::PathBuf> {
    let pkg = parse_android_package_from_cmdline(cmdline_bytes)?;

    let user_id = euid / 100_000;
    let ext_app_root = external_storage_root
        .join(user_id.to_string())
        .join("Android")
        .join("data")
        .join(pkg);
    if ext_app_root
        .symlink_metadata()
        .map(|m| m.file_type().is_dir() && !m.file_type().is_symlink())
        .unwrap_or(false)
    {
        return Some(ext_app_root.join("files").join("Download"));
    }

    let internal_user_app = data_user_root.join(user_id.to_string()).join(pkg);
    if internal_user_app
        .symlink_metadata()
        .map(|m| m.file_type().is_dir() && !m.file_type().is_symlink())
        .unwrap_or(false)
    {
        return Some(internal_user_app.join("files").join("Downloads"));
    }

    let legacy_app = data_legacy_root.join(pkg);
    if legacy_app
        .symlink_metadata()
        .map(|m| m.file_type().is_dir() && !m.file_type().is_symlink())
        .unwrap_or(false)
    {
        return Some(legacy_app.join("files").join("Downloads"));
    }

    Some(internal_user_app.join("files").join("Downloads"))
}

/// Pure desktop Downloads directory resolver covering Linux (`$XDG_DOWNLOAD_DIR`, `dirs::download_dir()`,
/// `$HOME/Downloads`) and Windows (`dirs::download_dir()`, `%USERPROFILE%\Downloads`,
/// `%HOMEDRIVE%%HOMEPATH%\Downloads`, `dirs::home_dir()\Downloads`) before falling back to `current_dir()/Downloads`.
#[cfg(not(target_arch = "wasm32"))]
#[allow(clippy::too_many_arguments)]
pub fn resolve_desktop_downloads_dir_fallback(
    is_windows: bool,
    xdg_download_dir: Option<&str>,
    os_download_dir: Option<&std::path::Path>,
    env_home: Option<&str>,
    env_userprofile: Option<&str>,
    env_homedrive: Option<&str>,
    env_homepath: Option<&str>,
    os_home_dir: Option<&std::path::Path>,
    current_dir: Option<&std::path::Path>,
) -> std::path::PathBuf {
    use std::path::{Path, PathBuf};

    if !is_windows {
        if let Some(raw_xdg) = xdg_download_dir.map(str::trim).filter(|s| !s.is_empty()) {
            let xdg_path = Path::new(raw_xdg);
            if xdg_path.is_absolute() {
                if let Ok(valid_xdg) = validate_downloads_dir_path(raw_xdg) {
                    return PathBuf::from(valid_xdg);
                }
            }
        }
    }

    if let Some(dl) = os_download_dir.filter(|p| {
        !p.as_os_str().is_empty()
            && p.to_str()
                .is_none_or(|s| !super::contains_unsafe_path_control_or_bidi(s))
    }) {
        return dl.to_path_buf();
    }

    let non_empty_path = |opt: Option<&str>| -> Option<PathBuf> {
        let s = opt?.trim();
        if s.is_empty() || super::contains_unsafe_path_control_or_bidi(s) {
            None
        } else {
            Some(PathBuf::from(s))
        }
    };

    if is_windows {
        if let Some(up) = non_empty_path(env_userprofile) {
            return up.join("Downloads");
        }
        if let (Some(drive), Some(hpath)) = (
            env_homedrive
                .map(str::trim)
                .filter(|s| !s.is_empty() && !super::contains_unsafe_path_control_or_bidi(s)),
            env_homepath
                .map(str::trim)
                .filter(|s| !s.is_empty() && !super::contains_unsafe_path_control_or_bidi(s)),
        ) {
            return PathBuf::from(format!("{drive}{hpath}")).join("Downloads");
        }
        if let Some(home) = non_empty_path(env_home) {
            return home.join("Downloads");
        }
        if let Some(home) = os_home_dir.filter(|p| {
            !p.as_os_str().is_empty()
                && p.to_str()
                    .is_none_or(|s| !super::contains_unsafe_path_control_or_bidi(s))
        }) {
            return home.join("Downloads");
        }
    } else {
        if let Some(home) = non_empty_path(env_home) {
            return home.join("Downloads");
        }
        if let Some(home) = os_home_dir.filter(|p| {
            !p.as_os_str().is_empty()
                && p.to_str()
                    .is_none_or(|s| !super::contains_unsafe_path_control_or_bidi(s))
        }) {
            return home.join("Downloads");
        }
        if let Some(up) = non_empty_path(env_userprofile) {
            return up.join("Downloads");
        }
    }

    current_dir
        .filter(|p| {
            !p.as_os_str().is_empty()
                && p.to_str()
                    .is_none_or(|s| !super::contains_unsafe_path_control_or_bidi(s))
        })
        .map(|p| p.join("Downloads"))
        .unwrap_or_else(|| PathBuf::from("Downloads"))
}

/// Derives a safe local download basename from a remote `s3_key` (stripping Unicode bidi
/// overrides, zero-width spoofing chars, C0/C1 controls, and ANSI escape sequences while
/// keeping the remote `s3_key` unaltered for SigV4 wire requests) (`36.2`).
pub fn derive_safe_download_filename_for_key(s3_key: &str) -> String {
    crate::s3_utils::sanitize_download_filename(s3_key)
}

/// Resolves a validated local single-file download path `<downloads_dir>/<sanitized_basename>`
/// from a remote `s3_key` (`36.2`).
pub fn resolve_download_target_in_dir(
    downloads_dir: &str,
    s3_key: &str,
) -> Result<std::path::PathBuf, S3nomiError> {
    let valid_dir = validate_downloads_dir_path(downloads_dir)?;
    let safe_name = derive_safe_download_filename_for_key(s3_key);
    if super::contains_unsafe_path_control_or_bidi(&safe_name) {
        return Err(S3nomiError::filesystem_security(
            "Derived download filename contains unsafe control or bidirectional characters",
        ));
    }
    Ok(std::path::PathBuf::from(valid_dir).join(safe_name))
}

/// Resolves a validated local relative folder-download path inside `base_dir` from `rel_s3_key`,
/// stripping traversal segments, ANSI escapes, C0/C1 controls, zero-width chars, and Unicode
/// bidi overrides across both Windows and POSIX targets (`36.2`).
#[cfg(test)]
pub fn resolve_folder_download_target_in_dir(
    base_dir: &str,
    rel_s3_key: &str,
    is_windows: bool,
) -> Result<std::path::PathBuf, S3nomiError> {
    let valid_dir = validate_downloads_dir_path(base_dir)?;
    let rel = crate::s3_utils::sanitize_download_relative_path(
        rel_s3_key,
        if is_windows { "windows" } else { "posix" },
    );
    let mut out = std::path::PathBuf::from(valid_dir);
    if rel.is_empty() {
        out.push("downloaded_object");
        return Ok(out);
    }
    for seg in rel.split('/') {
        if !seg.is_empty() && seg != "." && seg != ".." {
            out.push(seg);
        }
    }
    Ok(out)
}

/// Resolves the canonical writable Downloads directory on the active host OS.
pub fn get_platform_downloads_dir() -> String {
    if let Some(override_dir) = platform_downloads_dir_override_store()
        .read()
        .unwrap_or_else(|p| p.into_inner())
        .clone()
    {
        // `32.15`: the override path (set by `main.dart` on macOS/desktop at startup) is the
        // dominant production return path, so the once-per-process stale-part sweep must fire
        // here too — previously it was unreachable behind this early `return`.
        #[cfg(all(
            not(target_arch = "wasm32"),
            any(target_os = "linux", target_os = "macos", target_os = "windows")
        ))]
        trigger_desktop_downloads_stale_part_sweep_once(&override_dir);
        return override_dir;
    }
    #[cfg(target_arch = "wasm32")]
    {
        "Downloads".to_string()
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        if let Ok(env_dir) = std::env::var("S3NOMI_DOWNLOADS_DIR") {
            if let Ok(valid) = validate_downloads_dir_path(&env_dir) {
                #[cfg(all(
                    not(target_arch = "wasm32"),
                    any(target_os = "linux", target_os = "macos", target_os = "windows")
                ))]
                trigger_desktop_downloads_stale_part_sweep_once(&valid);
                return valid;
            }
        }
        #[cfg(target_os = "android")]
        {
            if let Ok(cmdline) = std::fs::read("/proc/self/cmdline") {
                let euid = unsafe { libc::geteuid() };
                if let Some(android_dir) = resolve_android_app_downloads_dir_from_proc(
                    &cmdline,
                    euid,
                    std::path::Path::new("/storage/emulated"),
                    std::path::Path::new("/data/user"),
                    std::path::Path::new("/data/data"),
                ) {
                    return super::normalize_platform_system_root_path(&android_dir)
                        .to_string_lossy()
                        .to_string();
                }
            }
        }
        #[cfg(any(target_os = "macos", target_os = "ios"))]
        {
            let env_home = std::env::var_os("HOME")
                .filter(|h| !h.is_empty())
                .map(std::path::PathBuf::from);
            let home_dir = env_home.or_else(dirs::home_dir);
            let doc_dir = dirs::document_dir();
            let dl_dir = dirs::download_dir();
            if let Some(apple_dir) = resolve_apple_platform_downloads_dir(
                cfg!(target_os = "ios"),
                home_dir.as_deref(),
                doc_dir.as_deref(),
                dl_dir.as_deref(),
                std::path::Path::new("/"),
            ) {
                let resolved = apple_dir.to_string_lossy().to_string();
                #[cfg(target_os = "macos")]
                trigger_desktop_downloads_stale_part_sweep_once(&resolved);
                return resolved;
            }
        }
        let xdg_dl = std::env::var("XDG_DOWNLOAD_DIR").ok();
        let os_dl = dirs::download_dir();
        let env_home = std::env::var("HOME").ok();
        let env_up = std::env::var("USERPROFILE").ok();
        let env_hd = std::env::var("HOMEDRIVE").ok();
        let env_hp = std::env::var("HOMEPATH").ok();
        let os_home = dirs::home_dir();
        let cur_dir = std::env::current_dir().ok();
        let resolved = resolve_desktop_downloads_dir_fallback(
            cfg!(windows),
            xdg_dl.as_deref(),
            os_dl.as_deref(),
            env_home.as_deref(),
            env_up.as_deref(),
            env_hd.as_deref(),
            env_hp.as_deref(),
            os_home.as_deref(),
            cur_dir.as_deref(),
        );
        let resolved = super::normalize_platform_system_root_path(&resolved)
            .to_string_lossy()
            .to_string();
        #[cfg(any(target_os = "linux", target_os = "windows"))]
        trigger_desktop_downloads_stale_part_sweep_once(&resolved);
        resolved
    }
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests {
    use super::*;
    use std::path::Path;

    /// Recursively normalizes every directory under `root` to `0o755` (`32.7`): under
    /// `umask 0000` runners, `create_dir_all` produces `0777` non-sticky directories that
    /// `is_world_writable_non_sticky` rightly rejects, so synthetic `fs_root` trees must
    /// explicitly pin safe modes to pass deterministically.
    #[cfg(unix)]
    fn set_dir_tree_mode_0755(root: &Path) -> std::io::Result<()> {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(root, std::fs::Permissions::from_mode(0o755))?;
        for entry in std::fs::read_dir(root)? {
            let entry = entry?;
            let meta = entry.metadata()?; // lstat-based: does not follow symlinks
            if meta.is_dir() && !meta.file_type().is_symlink() {
                set_dir_tree_mode_0755(&entry.path())?;
            }
        }
        Ok(())
    }

    #[test]
    fn test_downloads_dir_pure_resolvers_cover_desktop_android_and_apple_guards() {
        let tmp = std::env::temp_dir().join(format!(
            "s3nomi_dl_dir_unit_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).unwrap();

        let xdg_valid = tmp.join("custom_xdg_downloads");
        std::fs::create_dir_all(&xdg_valid).unwrap();
        let xdg_str = xdg_valid.to_string_lossy().to_string();
        assert_eq!(
            resolve_desktop_downloads_dir_fallback(
                false,
                Some(&xdg_str),
                Some(Path::new("/ignored/os/dl")),
                Some("/ignored/home"),
                None,
                None,
                None,
                None,
                None,
            ),
            super::super::normalize_platform_system_root_path(&xdg_valid)
        );

        // Traversal in XDG_DOWNLOAD_DIR is rejected and falls back cleanly.
        let fallback = resolve_desktop_downloads_dir_fallback(
            false,
            Some("/tmp/../etc/passwd"),
            None,
            Some("/home/alice"),
            None,
            None,
            None,
            None,
            None,
        );
        assert_eq!(fallback, Path::new("/home/alice/Downloads"));

        // Android package validation rejects traversal or non-package argv[0].
        assert!(resolve_android_app_downloads_dir_from_proc(
            b"com.s3nomi..bad\0",
            10123,
            &tmp,
            &tmp,
            &tmp,
        )
        .is_none());
        let android_dl = resolve_android_app_downloads_dir_from_proc(
            b"com.s3nomi.app:worker\0",
            200_042,
            &tmp.join("ext"),
            &tmp.join("user"),
            &tmp.join("legacy"),
        )
        .unwrap();
        assert_eq!(
            android_dl,
            tmp.join("user/2/com.s3nomi.app/files/Downloads")
        );

        // macOS sandbox container home extraction rejects invalid bundle IDs.
        assert!(extract_macos_sandbox_real_home(Path::new(
            "/Users/alice/Library/Containers/invalid_no_dot/Data"
        ))
        .is_none());
        assert_eq!(
            extract_macos_sandbox_real_home(Path::new(
                "/Users/alice/Library/Containers/com.s3nomi.app/Data"
            )),
            Some(Path::new("/Users/alice").to_path_buf())
        );

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[cfg(unix)]
    #[test]
    fn test_resolve_apple_platform_downloads_dir_ios_ssv_and_macos_sandbox_symlink_guard() {
        use std::os::unix::fs::symlink;

        let fake_root = std::env::temp_dir().join(format!(
            "s3nomi_apple_dl_unit_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        let _ = std::fs::remove_dir_all(&fake_root);
        let private_var = fake_root.join("private/var");
        std::fs::create_dir_all(&private_var).unwrap();
        set_dir_tree_mode_0755(&fake_root).unwrap();
        symlink(Path::new("private/var"), fake_root.join("var")).unwrap();

        // 1. iOS resolves Documents/ and normalizes /var -> /private/var under fake_root.
        let ios_home = fake_root.join("var/mobile/Containers/Data/Application/UUID");
        std::fs::create_dir_all(ios_home.join("Documents")).unwrap();
        let ios_dl =
            resolve_apple_platform_downloads_dir(true, Some(&ios_home), None, None, &fake_root)
                .unwrap();
        assert_eq!(
            ios_dl,
            private_var.join("mobile/Containers/Data/Application/UUID/Documents")
        );

        // 2. macOS App Sandbox unwraps valid container symlink to <real_home>/Downloads,
        //    and rejects a tampered symlink pointing outside <real_home>/Downloads (`None`).
        let real_home = fake_root.join("Users/alice");
        let real_downloads = real_home.join("Downloads");
        let container_home = real_home.join("Library/Containers/com.s3nomi.app/Data");
        let outside_dir = fake_root.join("Users/mallory/Downloads");
        std::fs::create_dir_all(&real_downloads).unwrap();
        std::fs::create_dir_all(&container_home).unwrap();
        std::fs::create_dir_all(&outside_dir).unwrap();

        let container_dl_link = container_home.join("Downloads");
        symlink(&real_downloads, &container_dl_link).unwrap();
        assert_eq!(
            resolve_apple_platform_downloads_dir(
                false,
                Some(&container_home),
                None,
                None,
                &fake_root,
            ),
            Some(real_downloads.clone())
        );

        std::fs::remove_file(&container_dl_link).unwrap();
        symlink(&outside_dir, &container_dl_link).unwrap();
        assert!(
            resolve_apple_platform_downloads_dir(
                false,
                Some(&container_home),
                None,
                None,
                &fake_root,
            )
            .is_none(),
            "container Downloads symlink pointing outside <real_home>/Downloads must be rejected"
        );

        let _ = std::fs::remove_dir_all(&fake_root);
    }

    #[cfg(unix)]
    #[test]
    fn test_desktop_downloads_dir_with_ostree_system_root_normalization() {
        use std::os::unix::fs::symlink;

        let sandbox = std::env::temp_dir().join(format!(
            "s3nomi_ostree_dl_unit_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        let _ = std::fs::remove_dir_all(&sandbox);
        std::fs::create_dir_all(&sandbox).unwrap();
        let norm_sandbox = super::super::normalize_platform_system_root_path(&sandbox);

        let fake_root = norm_sandbox.join("ostree_root");
        let real_dl = fake_root.join("var/home/alice/Downloads");
        std::fs::create_dir_all(&real_dl).unwrap();
        set_dir_tree_mode_0755(&fake_root).unwrap();
        symlink(Path::new("var/home"), fake_root.join("home")).unwrap();

        let fallback_via_home = resolve_desktop_downloads_dir_fallback(
            false,
            None,
            None,
            Some(&fake_root.join("home/alice").to_string_lossy()),
            None,
            None,
            None,
            None,
            None,
        );
        assert_eq!(
            super::super::normalize_unix_system_root_path(&fallback_via_home, &fake_root),
            real_dl
        );
        assert_eq!(
            super::super::validate_downloads_dir_path_with_system_root(
                &fallback_via_home.to_string_lossy(),
                Some(&fake_root),
            )
            .unwrap(),
            real_dl.to_string_lossy()
        );

        let _ = std::fs::remove_dir_all(&sandbox);
    }

    /// `32.15`: the once-per-process desktop sweep trigger must fire on EVERY validated
    /// desktop Downloads return path — including the macOS `platform_downloads_dir_override_store`
    /// early-return and the validated `S3NOMI_DOWNLOADS_DIR` path — while `#[cfg(test)]`
    /// suppresses background OS threads so `cargo test` never sweeps the host `~/Downloads`.
    #[cfg(all(
        not(target_arch = "wasm32"),
        any(target_os = "linux", target_os = "macos", target_os = "windows")
    ))]
    #[test]
    fn test_desktop_stale_part_sweep_reachable_from_all_validated_return_paths() {
        // Serialize against other tests mutating the process-global override store.
        let _override_guard = downloads_override_test_lock()
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        let tmp = std::env::temp_dir().join(format!(
            "s3nomi_dl_sweep_reach_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).unwrap();
        #[cfg(unix)]
        set_dir_tree_mode_0755(&tmp).unwrap();
        let tmp = super::super::normalize_platform_system_root_path(&tmp);

        let override_dir = tmp.join("override_downloads");
        std::fs::create_dir_all(&override_dir).unwrap();
        #[cfg(unix)]
        set_dir_tree_mode_0755(&override_dir).unwrap();
        let override_str = override_dir.to_string_lossy().to_string();

        // 1. Override-store return path reaches the trigger (previously 100% unreachable).
        set_platform_downloads_dir_override(Some(override_str.clone())).unwrap();
        let resolved_override = get_platform_downloads_dir();
        set_platform_downloads_dir_override(None).unwrap();
        assert_eq!(resolved_override, override_str);
        let log = desktop_sweep_trigger_log_for_test()
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        assert!(
            log.iter().any(|recorded| recorded == &override_str),
            "override-store return path must trigger the desktop stale-part sweep, log: {log:?}"
        );

        // 2. Deterministic synchronous sweep helper removes ONLY stale `.s3nomi.part*` files
        //    inside the sandboxed tempdir (never a host `~/Downloads` thread).
        let now = std::time::SystemTime::now();
        let old_mtime = now - std::time::Duration::from_secs(26 * 60 * 60);
        let stale_part = override_dir.join(".stale.bin.4242.0123456789abcdef.s3nomi.part");
        {
            let f = std::fs::File::create(&stale_part).unwrap();
            f.set_modified(old_mtime).unwrap();
        }
        let young_part = override_dir.join(".fresh.bin.4242.fedcba9876543210.s3nomi.part");
        {
            let _f = std::fs::File::create(&young_part).unwrap();
        }
        let kept = override_dir.join("notes.txt");
        {
            let f = std::fs::File::create(&kept).unwrap();
            f.set_modified(old_mtime).unwrap();
        }
        assert_eq!(run_desktop_downloads_stale_part_sweep(&override_str), 1);
        assert!(
            !stale_part.exists(),
            "stale part must be swept synchronously"
        );
        assert!(young_part.exists());
        assert!(kept.exists());
        drop(log);

        // 3. `S3NOMI_DOWNLOADS_DIR` return path reaches the trigger too.
        let env_dir = tmp.join("env_downloads");
        std::fs::create_dir_all(&env_dir).unwrap();
        #[cfg(unix)]
        set_dir_tree_mode_0755(&env_dir).unwrap();
        let env_str = env_dir.to_string_lossy().to_string();
        std::env::set_var("S3NOMI_DOWNLOADS_DIR", &env_str);
        let resolved_env = get_platform_downloads_dir();
        std::env::remove_var("S3NOMI_DOWNLOADS_DIR");
        assert_eq!(resolved_env, env_str);
        let log = desktop_sweep_trigger_log_for_test()
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        assert!(
            log.iter().any(|recorded| recorded == &env_str),
            "validated S3NOMI_DOWNLOADS_DIR return path must trigger the desktop sweep, log: {log:?}"
        );
        drop(log);

        // 4. `S3nomiSession::get_downloads_dir()` session-scoped override reaches the trigger,
        //    and `should_schedule_desktop_sweep_for_dir` enforces `FLUTTER_TEST` suppression +
        //    per-directory deduplication without burning slots on not-yet-created directories.
        let sess_dir = tmp.join("session_override_downloads");
        std::fs::create_dir_all(&sess_dir).unwrap();
        #[cfg(unix)]
        set_dir_tree_mode_0755(&sess_dir).unwrap();
        let sess_str = sess_dir.to_string_lossy().to_string();
        let session =
            crate::api::client::S3nomiSession::new(crate::api::client::ConnectionConfig {
                endpoint: String::new(),
                tenant: String::new(),
                bucket: "b".to_string(),
                access_key: String::new(),
                secret_key: String::new(),
                passphrase: String::new(),
            });
        session
            .set_downloads_dir_override(Some(sess_str.clone()))
            .unwrap();
        assert_eq!(session.get_downloads_dir(), sess_str);
        let log = desktop_sweep_trigger_log_for_test()
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        assert!(
            log.iter().any(|recorded| recorded == &sess_str),
            "session downloads_dir_override return path must trigger desktop sweep, log: {log:?}"
        );
        drop(log);

        let mut swept = std::collections::HashSet::new();
        let missing_dir = tmp.join("not_created_yet");
        let missing_str = missing_dir.to_string_lossy().to_string();
        assert!(
            !should_schedule_desktop_sweep_for_dir(&mut swept, &sess_str, true),
            "flutter test environment must suppress background sweep threads"
        );
        assert!(
            !should_schedule_desktop_sweep_for_dir(&mut swept, &missing_str, false),
            "non-existent Downloads dir must not consume a sweep slot before creation"
        );
        std::fs::create_dir_all(&missing_dir).unwrap();
        assert!(should_schedule_desktop_sweep_for_dir(
            &mut swept,
            &missing_str,
            false
        ));
        assert!(
            !should_schedule_desktop_sweep_for_dir(&mut swept, &missing_str, false),
            "already-swept directory must not spawn a duplicate sweep"
        );
        assert!(
            should_schedule_desktop_sweep_for_dir(&mut swept, &sess_str, false),
            "distinct override directory must still be swept"
        );

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn test_downloads_dir_derives_bidi_safe_targets_and_rejects_poisoned_env() {
        let tmp = std::env::temp_dir().join(format!(
            "s3nomi_dl_bidi_unit_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).unwrap();
        #[cfg(unix)]
        set_dir_tree_mode_0755(&tmp).unwrap();
        let norm_tmp = super::super::normalize_platform_system_root_path(&tmp);
        let tmp_str = norm_tmp.to_string_lossy().to_string();

        // Poisoned XDG_DOWNLOAD_DIR / HOME / USERPROFILE containing bidi/ANSI is ignored cleanly.
        let env_fallback = resolve_desktop_downloads_dir_fallback(
            false,
            Some("/tmp/dl_\u{202e}fake"),
            Some(Path::new("/tmp/os_\x1b[31mdl")),
            Some("/home/\u{200b}evil"),
            None,
            None,
            None,
            Some(Path::new("/home/safe_alice")),
            None,
        );
        assert_eq!(env_fallback, Path::new("/home/safe_alice/Downloads"));

        // Bidi/ANSI-spoofed remote S3 key resolves locally to `invoice_fdp.exe` while canonical
        // remote `s3_key` remains untouched for SigV4 addressing.
        let remote_key = "docs/invoice_\u{202e}fdp.exe";
        assert_eq!(
            crate::s3_utils::normalize_object_key(remote_key),
            remote_key
        );
        let target = resolve_download_target_in_dir(&tmp_str, remote_key).unwrap();
        assert_eq!(target, norm_tmp.join("invoice_fdp.exe"));

        let folder_target = resolve_folder_download_target_in_dir(
            &tmp_str,
            "sub/\u{202e}../\x1b[31mfin\x1b[0m/invoice_\u{202e}fdp.exe",
            false,
        )
        .unwrap();
        assert_eq!(folder_target, norm_tmp.join("sub/fin/invoice_fdp.exe"));

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[cfg(unix)]
    #[test]
    fn android_app_private_files_dir_unwraps_user_zero_symlink_and_ignores_external_storage() {
        let tmp = std::env::temp_dir().join(format!(
            "s3nomi_android_priv_dir_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        let _ = std::fs::remove_dir_all(&tmp);

        let data_legacy = tmp.join("data/data");
        let data_user = tmp.join("data/user");
        let app_data = data_legacy.join("com.s3nomi.app");
        let ext_downloads =
            tmp.join("storage/emulated/0/Android/data/com.s3nomi.app/files/Downloads");
        std::fs::create_dir_all(&app_data).unwrap();
        std::fs::create_dir_all(&data_user).unwrap();
        std::fs::create_dir_all(&ext_downloads).unwrap();
        std::os::unix::fs::symlink(&data_legacy, data_user.join("0")).unwrap();
        set_dir_tree_mode_0755(&tmp).unwrap();

        let current_uid = unsafe { libc::geteuid() };
        let user0_euid = current_uid % 100_000;
        if user0_euid == current_uid {
            let resolved = resolve_android_app_private_files_dir_from_proc(
                b"com.s3nomi.app\0",
                user0_euid,
                &data_legacy,
                &data_user,
            )
            .expect("expected internal files dir for user 0");
            let expected = std::fs::canonicalize(&app_data).unwrap().join("files");
            assert_eq!(resolved, expected);
            assert!(!resolved.to_string_lossy().contains("storage/emulated"));
            assert!(!resolved.to_string_lossy().contains("/data/user/0/"));

            let s3nomi_dir = resolved.join("s3nomi");
            super::super::ensure_secure_private_parent_dir(&s3nomi_dir)
                .expect("resolved private s3nomi dir must pass symlink/permission enforcement");
            super::super::verify_path_no_symlinks(&s3nomi_dir.join(".s3nomi-profile.v3"), true)
                .expect("resolved private s3nomi dir must have zero symlink ancestors");

            // Process suffix `:background` strips cleanly while resolving the same internal root.
            let bg_resolved = resolve_android_app_private_files_dir_from_proc(
                b"com.s3nomi.app:background\0",
                user0_euid,
                &data_legacy,
                &data_user,
            )
            .expect("expected internal files dir for :background process");
            assert_eq!(bg_resolved, expected);
        }

        // Secondary Android user (euid = 1_010_123 -> user_id = 10) resolves under data/user/10.
        let user10_dir = data_user.join("10");
        std::fs::create_dir_all(&user10_dir).unwrap();
        set_dir_tree_mode_0755(&user10_dir).unwrap();
        let secondary_resolved = resolve_android_app_private_files_dir_from_proc(
            b"com.s3nomi.app\0",
            1_010_123,
            &data_legacy,
            &data_user,
        )
        .expect("expected internal files dir for secondary Android user");
        let expected_user10 = std::fs::canonicalize(&user10_dir)
            .unwrap()
            .join("com.s3nomi.app/files");
        assert_eq!(secondary_resolved, expected_user10);

        // An existing app dir owned by a different UID must be rejected.
        let foreign_app = user10_dir.join("com.s3nomi.app");
        std::fs::create_dir_all(&foreign_app).unwrap();
        assert_ne!(current_uid, 1_010_123);
        assert!(
            resolve_android_app_private_files_dir_from_proc(
                b"com.s3nomi.app\0",
                1_010_123,
                &data_legacy,
                &data_user,
            )
            .is_none(),
            "existing app root owned by another UID must be rejected"
        );

        // Traversal and malformed process names are rejected.
        for bad in [
            &b"../evil\0"[..],
            &b"no_dot\0"[..],
            &b".leading.dot\0"[..],
            &b"trailing.dot.\0"[..],
            &b"com..evil\0"[..],
            &b"\0"[..],
        ] {
            assert!(
                resolve_android_app_private_files_dir_from_proc(
                    bad,
                    user0_euid,
                    &data_legacy,
                    &data_user,
                )
                .is_none(),
                "malformed cmdline {:?} must return None",
                String::from_utf8_lossy(bad)
            );
        }

        // Process suffix `:background` strips cleanly even if user 0 dirs do not yet exist.
        let empty_legacy = tmp.join("empty_legacy");
        let empty_user = tmp.join("empty_user");
        std::fs::create_dir_all(&empty_legacy).unwrap();
        std::fs::create_dir_all(&empty_user).unwrap();
        assert_eq!(
            resolve_android_app_private_files_dir_from_proc(
                b"com.s3nomi.app:background\0",
                0,
                &empty_legacy,
                &empty_user,
            ),
            Some(
                std::fs::canonicalize(&empty_legacy)
                    .unwrap()
                    .join("com.s3nomi.app/files")
            )
        );

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[cfg(unix)]
    #[test]
    fn android_private_s3nomi_dir_prefers_data_user_over_legacy_and_never_uses_external_storage() {
        let tmp = std::env::temp_dir().join(format!(
            "s3nomi_android_priv_s3nomi_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        let _ = std::fs::remove_dir_all(&tmp);

        let data_user = tmp.join("data/user");
        let data_legacy = tmp.join("data/data");
        let user0_app = data_user.join("0/com.s3nomi.app");
        let legacy_app = data_legacy.join("com.s3nomi.app");
        let ext_app = tmp.join("storage/emulated/0/Android/data/com.s3nomi.app/files");
        std::fs::create_dir_all(&user0_app).unwrap();
        std::fs::create_dir_all(&legacy_app).unwrap();
        std::fs::create_dir_all(&ext_app).unwrap();
        set_dir_tree_mode_0755(&tmp).unwrap();

        let current_uid = unsafe { libc::geteuid() };
        let user0_euid = current_uid % 100_000;
        if user0_euid == current_uid {
            // Both real /data/user/0/<pkg> and /data/data/<pkg> exist alongside external storage:
            // must select /data/user/0/<pkg>/files/s3nomi.
            let preferred = resolve_android_app_private_s3nomi_dir_from_proc(
                b"com.s3nomi.app\0",
                user0_euid,
                &data_legacy,
                &data_user,
            )
            .expect("expected internal s3nomi dir under data/user/0");
            assert_eq!(
                preferred,
                std::fs::canonicalize(&user0_app)
                    .unwrap()
                    .join("files/s3nomi")
            );
            assert!(!preferred.to_string_lossy().contains("storage/emulated"));

            // Removing /data/user/0/<pkg> must fall back strictly to /data/data/<pkg>/files/s3nomi,
            // never /storage/emulated/...
            std::fs::remove_dir_all(&user0_app).unwrap();
            let fallback = resolve_android_app_private_s3nomi_dir_from_proc(
                b"com.s3nomi.app\0",
                user0_euid,
                &data_legacy,
                &data_user,
            )
            .expect("expected legacy fallback under data/data");
            assert_eq!(
                fallback,
                std::fs::canonicalize(&legacy_app)
                    .unwrap()
                    .join("files/s3nomi")
            );
            assert!(!fallback.to_string_lossy().contains("storage/emulated"));

            // Symlinked <pkg> dir itself pointing at external storage must be skipped in favor of
            // real legacy /data/data/<pkg> and rejected outright once legacy is also absent.
            std::os::unix::fs::symlink(&ext_app, &user0_app).unwrap();
            assert_eq!(
                resolve_android_app_private_s3nomi_dir_from_proc(
                    b"com.s3nomi.app\0",
                    user0_euid,
                    &data_legacy,
                    &data_user,
                ),
                Some(
                    std::fs::canonicalize(&legacy_app)
                        .unwrap()
                        .join("files/s3nomi")
                )
            );
            std::fs::remove_dir_all(&legacy_app).unwrap();
            assert!(resolve_android_app_private_s3nomi_dir_from_proc(
                b"com.s3nomi.app\0",
                user0_euid,
                &data_legacy,
                &data_user,
            )
            .is_none());
        }

        // Secondary user (euid = 1_010_123 -> user_id = 10) never falls back to legacy or external.
        let ext_u10 = tmp.join("storage/emulated/10/Android/data/com.s3nomi.app/files");
        std::fs::create_dir_all(&ext_u10).unwrap();
        let u10_expected = data_user.join("10/com.s3nomi.app/files/s3nomi");
        assert_eq!(
            resolve_android_app_private_s3nomi_dir_from_proc(
                b"com.s3nomi.app\0",
                1_010_123,
                &data_legacy,
                &data_user,
            ),
            Some(u10_expected)
        );

        let _ = std::fs::remove_dir_all(&tmp);
    }
}
