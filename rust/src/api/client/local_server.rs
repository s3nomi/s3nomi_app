#![allow(unused_imports)]
use super::*;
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
use std::cmp::Ordering;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

fn platform_downloads_dir_override_store() -> &'static std::sync::RwLock<Option<String>> {
    static OVERRIDE: std::sync::OnceLock<std::sync::RwLock<Option<String>>> =
        std::sync::OnceLock::new();
    OVERRIDE.get_or_init(|| std::sync::RwLock::new(None))
}

#[cfg(not(target_arch = "wasm32"))]
#[flutter_rust_bridge::frb(ignore)]
pub(crate) fn normalize_darwin_system_root_path(
    path: &std::path::Path,
    fs_root: &std::path::Path,
) -> std::path::PathBuf {
    use std::path::{Component, Path, PathBuf};

    let Ok(rel) = path.strip_prefix(fs_root) else {
        return path.to_path_buf();
    };
    let mut comps = rel.components();
    let Some(Component::Normal(first_os)) = comps.next() else {
        return path.to_path_buf();
    };
    let Some(first_str) = first_os.to_str() else {
        return path.to_path_buf();
    };
    if !matches!(first_str, "var" | "tmp" | "etc") {
        return path.to_path_buf();
    }

    let root_link = fs_root.join(first_str);
    let private_parent = fs_root.join("private");
    let private_target = private_parent.join(first_str);

    let is_expected_ssv_link = root_link
        .symlink_metadata()
        .map(|m| m.file_type().is_symlink())
        .unwrap_or(false)
        && std::fs::read_link(&root_link)
            .map(|target| {
                target == Path::new("private").join(first_str) || target == private_target
            })
            .unwrap_or(false)
        && private_parent
            .symlink_metadata()
            .map(|m| m.file_type().is_dir() && !m.file_type().is_symlink())
            .unwrap_or(false)
        && private_target
            .symlink_metadata()
            .map(|m| m.file_type().is_dir() && !m.file_type().is_symlink())
            .unwrap_or(false);

    if !is_expected_ssv_link {
        return path.to_path_buf();
    }

    let mut rewritten = PathBuf::from(&private_target);
    for rem in comps {
        rewritten.push(rem.as_os_str());
    }
    rewritten
}

#[cfg(not(target_arch = "wasm32"))]
#[flutter_rust_bridge::frb(ignore)]
pub(crate) fn normalize_platform_system_root_path(path: &std::path::Path) -> std::path::PathBuf {
    #[cfg(any(target_os = "macos", target_os = "ios"))]
    {
        return normalize_darwin_system_root_path(path, std::path::Path::new("/"));
    }
    #[cfg(not(any(target_os = "macos", target_os = "ios")))]
    {
        path.to_path_buf()
    }
}

#[cfg(not(target_arch = "wasm32"))]
#[flutter_rust_bridge::frb(ignore)]
pub(crate) fn extract_macos_sandbox_real_home(
    home: &std::path::Path,
) -> Option<std::path::PathBuf> {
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
#[flutter_rust_bridge::frb(ignore)]
pub(crate) fn resolve_apple_platform_downloads_dir(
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

#[flutter_rust_bridge::frb(ignore)]
pub(crate) fn validate_downloads_dir_path(raw: &str) -> Result<String, S3nomiError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(S3nomiError::filesystem_security(
            "Downloads directory override cannot be empty",
        ));
    }
    if trimmed.contains('\0') {
        return Err(S3nomiError::filesystem_security(
            "Downloads directory override cannot contain null bytes",
        ));
    }
    if trimmed.split(['/', '\\']).any(|seg| seg == "..") {
        return Err(S3nomiError::filesystem_security(
            "Path traversal error: downloads directory override cannot contain '..' segments",
        ));
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let normalized_p = normalize_platform_system_root_path(std::path::Path::new(trimmed));
        let mut cur = std::path::PathBuf::new();
        for comp in normalized_p.components() {
            match comp {
                std::path::Component::Prefix(pref) => cur.push(pref.as_os_str()),
                std::path::Component::RootDir => cur.push(comp.as_os_str()),
                std::path::Component::CurDir => {
                    if cur.as_os_str().is_empty() {
                        cur.push(".");
                    }
                }
                std::path::Component::ParentDir => {
                    return Err(S3nomiError::filesystem_security(
                        "Path traversal error: downloads directory override cannot contain '..' segments",
                    ));
                }
                std::path::Component::Normal(seg) => {
                    cur.push(seg);
                    if let Ok(meta) = std::fs::symlink_metadata(&cur) {
                        if meta.file_type().is_symlink() {
                            return Err(S3nomiError::filesystem_security(format!(
                                "Path traversal error: refusing symlink in downloads directory override '{}'",
                                cur.display()
                            )));
                        }
                        if !meta.file_type().is_dir() {
                            return Err(S3nomiError::filesystem_security(format!(
                                "Downloads directory override '{}' is not a directory",
                                cur.display()
                            )));
                        }
                    }
                }
            }
        }
        return Ok(normalized_p.to_string_lossy().to_string());
    }
    #[cfg(target_arch = "wasm32")]
    Ok(trimmed.to_string())
}

/// Registers (or clears when `path` is `None`) a host-provided writable Downloads directory,
/// used on mobile platforms such as Android where `dirs::download_dir()` and `$HOME` are unset.
#[flutter_rust_bridge::frb(sync)]
pub fn set_platform_downloads_dir_override(path: Option<String>) -> Result<(), S3nomiError> {
    let validated = match path {
        Some(raw) => Some(validate_downloads_dir_path(&raw)?),
        None => None,
    };
    let mut guard = platform_downloads_dir_override_store()
        .write()
        .unwrap_or_else(|p| p.into_inner());
    *guard = validated;
    Ok(())
}

/// Pure helper resolving an Android app-scoped writable Downloads directory from `/proc/self/cmdline`
/// and effective UID (`user_id = euid / 100_000`) so Android never falls back to read-only `/Downloads`.
#[cfg(not(target_arch = "wasm32"))]
#[flutter_rust_bridge::frb(ignore)]
pub(crate) fn resolve_android_app_downloads_dir_from_proc(
    cmdline_bytes: &[u8],
    euid: u32,
    external_storage_root: &std::path::Path,
    data_user_root: &std::path::Path,
    data_legacy_root: &std::path::Path,
) -> Option<std::path::PathBuf> {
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
#[flutter_rust_bridge::frb(ignore)]
#[allow(clippy::too_many_arguments)]
pub(crate) fn resolve_desktop_downloads_dir_fallback(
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

    if let Some(dl) = os_download_dir.filter(|p| !p.as_os_str().is_empty()) {
        return dl.to_path_buf();
    }

    let non_empty_path = |opt: Option<&str>| -> Option<PathBuf> {
        let s = opt?.trim();
        if s.is_empty() {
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
            env_homedrive.map(str::trim).filter(|s| !s.is_empty()),
            env_homepath.map(str::trim).filter(|s| !s.is_empty()),
        ) {
            return PathBuf::from(format!("{drive}{hpath}")).join("Downloads");
        }
        if let Some(home) = non_empty_path(env_home) {
            return home.join("Downloads");
        }
        if let Some(home) = os_home_dir.filter(|p| !p.as_os_str().is_empty()) {
            return home.join("Downloads");
        }
    } else {
        if let Some(home) = non_empty_path(env_home) {
            return home.join("Downloads");
        }
        if let Some(home) = os_home_dir.filter(|p| !p.as_os_str().is_empty()) {
            return home.join("Downloads");
        }
        if let Some(up) = non_empty_path(env_userprofile) {
            return up.join("Downloads");
        }
    }

    current_dir
        .filter(|p| !p.as_os_str().is_empty())
        .map(|p| p.join("Downloads"))
        .unwrap_or_else(|| PathBuf::from("Downloads"))
}

#[flutter_rust_bridge::frb(sync)]
pub fn get_platform_downloads_dir() -> String {
    if let Some(override_dir) = platform_downloads_dir_override_store()
        .read()
        .unwrap_or_else(|p| p.into_inner())
        .clone()
    {
        return override_dir;
    }
    #[cfg(target_arch = "wasm32")]
    {
        return "Downloads".to_string();
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        if let Ok(env_dir) = std::env::var("S3NOMI_DOWNLOADS_DIR") {
            if let Ok(valid) = validate_downloads_dir_path(&env_dir) {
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
                    return android_dir.to_string_lossy().to_string();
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
                return apple_dir.to_string_lossy().to_string();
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
        resolve_desktop_downloads_dir_fallback(
            cfg!(windows),
            xdg_dl.as_deref(),
            os_dl.as_deref(),
            env_home.as_deref(),
            env_up.as_deref(),
            env_hd.as_deref(),
            env_hp.as_deref(),
            os_home.as_deref(),
            cur_dir.as_deref(),
        )
        .to_string_lossy()
        .to_string()
    }
}

#[derive(Clone, Default, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct LocalServerInfo {
    pub pid: u32,
    pub port: u16,
    pub endpoint: String,
    pub tenant: String,
    pub bucket: String,
    pub access_key: String,
    pub secret_key: String,
    pub is_running: bool,
    pub message: String,
}

impl std::fmt::Debug for LocalServerInfo {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LocalServerInfo")
            .field("pid", &self.pid)
            .field("port", &self.port)
            .field("endpoint", &self.endpoint)
            .field("tenant", &self.tenant)
            .field("bucket", &self.bucket)
            .field("access_key", &self.access_key)
            .field("secret_key", &"***REDACTED***")
            .field("is_running", &self.is_running)
            .field("message", &self.message)
            .finish()
    }
}

#[flutter_rust_bridge::frb(ignore)]
pub(crate) fn is_regular_executable_file(path: &std::path::Path) -> bool {
    let Ok(meta) = std::fs::metadata(path) else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        return (meta.permissions().mode() & 0o111) != 0;
    }
    #[cfg(not(unix))]
    {
        true
    }
}

#[flutter_rust_bridge::frb(ignore)]
pub(crate) fn executable_name_candidates_for_ext(name: &str, exe_ext: &str) -> Vec<String> {
    let trimmed_ext = exe_ext.trim().trim_start_matches('.');
    if trimmed_ext.is_empty() {
        return vec![name.to_string()];
    }
    let suffix = format!(".{trimmed_ext}");
    if name
        .get(name.len().saturating_sub(suffix.len())..)
        .is_some_and(|tail| tail.eq_ignore_ascii_case(&suffix))
    {
        return vec![name.to_string()];
    }
    vec![format!("{name}{suffix}"), name.to_string()]
}

#[flutter_rust_bridge::frb(ignore)]
pub(crate) fn find_s3nomi_binary_in_roots(
    name: &str,
    exe_ext: &str,
    roots: &[&std::path::Path],
    require_exec_bit: bool,
) -> Option<std::path::PathBuf> {
    let candidate_names = executable_name_candidates_for_ext(name, exe_ext);
    for root in roots {
        for profile in ["release", "debug"] {
            for cand_name in &candidate_names {
                let p = root.join("target").join(profile).join(cand_name);
                let ok = if require_exec_bit {
                    is_regular_executable_file(&p)
                } else {
                    std::fs::metadata(&p).map(|m| m.is_file()).unwrap_or(false)
                };
                if ok {
                    return Some(p);
                }
            }
        }
    }
    None
}

#[flutter_rust_bridge::frb(ignore)]
pub fn find_s3nomi_binary(name: &str) -> Option<std::path::PathBuf> {
    if let Ok(disabled) = std::env::var(format!("DISABLE_{}_BIN", name.to_uppercase())) {
        if disabled == "1" {
            return None;
        }
    }

    if let Ok(env_path) = std::env::var(format!("{}_BIN", name.to_uppercase())) {
        let p = std::path::PathBuf::from(&env_path);
        if p.exists() {
            return Some(p);
        }
        let exe_ext = std::env::consts::EXE_EXTENSION;
        if !exe_ext.is_empty() {
            let p_exe = std::path::PathBuf::from(format!("{env_path}.{exe_ext}"));
            if p_exe.exists() {
                return Some(p_exe);
            }
        }
    }

    let exe_ext = std::env::consts::EXE_EXTENSION;
    if let Ok(s3nomi_dir) = std::env::var("S3NOMI_DIR") {
        let base = std::path::PathBuf::from(s3nomi_dir);
        if let Some(found) = find_s3nomi_binary_in_roots(name, exe_ext, &[base.as_path()], true) {
            return Some(found);
        }
    }

    let sibling_roots = [
        std::path::Path::new("../s3nomi"),
        std::path::Path::new("../../s3nomi"),
    ];
    find_s3nomi_binary_in_roots(name, exe_ext, &sibling_roots, true)
}

/// Returns `true` only on desktop targets when both local `onboard` and `s3nomi` executables
/// are present and executable on disk (`false` on Web, Android, and iOS; Item `29.9`, `29.70`).
#[flutter_rust_bridge::frb(sync)]
pub fn are_local_s3nomi_dev_binaries_available() -> bool {
    #[cfg(any(target_arch = "wasm32", target_os = "android", target_os = "ios"))]
    {
        return false;
    }
    #[cfg(not(any(target_arch = "wasm32", target_os = "android", target_os = "ios")))]
    {
        find_s3nomi_binary("onboard").is_some_and(|p| is_regular_executable_file(&p))
            && find_s3nomi_binary("s3nomi").is_some_and(|p| is_regular_executable_file(&p))
    }
}

#[flutter_rust_bridge::frb(sync)]
pub fn is_local_s3nomi_running(port: u16) -> bool {
    if port == 0 {
        return false;
    }
    use std::io::{Read, Write};
    use std::net::{SocketAddr, TcpStream};
    use std::time::Duration;

    let addr: SocketAddr = match format!("127.0.0.1:{}", port).parse() {
        Ok(a) => a,
        Err(_) => return false,
    };

    if let Ok(mut stream) = TcpStream::connect_timeout(&addr, Duration::from_millis(250)) {
        let _ = stream.set_read_timeout(Some(Duration::from_millis(500)));
        let _ = stream.set_write_timeout(Some(Duration::from_millis(500)));
        let auth_header = std::env::var("S3NOMI_METRICS_TOKEN")
            .ok()
            .map(|mut s| {
                let trimmed = s.trim().to_string();
                s.zeroize();
                trimmed
            })
            .filter(|s| !s.is_empty())
            .map(|tok| Zeroizing::new(format!("Authorization: Bearer {}\r\n", tok)))
            .unwrap_or_default();
        let req = Zeroizing::new(format!(
            "GET /metrics HTTP/1.0\r\nHost: 127.0.0.1:{}\r\n{}Connection: close\r\n\r\n",
            port,
            auth_header.as_str()
        ));
        if stream.write_all(req.as_bytes()).is_ok() {
            let mut buf = [0u8; 1024];
            let mut total = 0usize;
            while total < buf.len() {
                match stream.read(&mut buf[total..]) {
                    Ok(0) => break,
                    Ok(n) => {
                        total += n;
                        let partial = String::from_utf8_lossy(&buf[..total]);
                        if partial.contains("s3nomi_spool_")
                            || partial.contains("s3nomi_tenant_")
                            || partial.contains("s3nomi_pending_uploads")
                            || partial.contains("# Unauthorized: Invalid or missing metrics token")
                            || partial.contains("# Access Denied: /metrics endpoint is restricted")
                        {
                            return true;
                        }
                    }
                    Err(ref e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(_) => break,
                }
            }
        }
    }
    false
}

#[cfg(unix)]
pub(super) fn is_pid_alive(pid: u32) -> bool {
    if pid == 0 || pid > i32::MAX as u32 {
        return false;
    }
    if let Ok(status_str) = std::fs::read_to_string(format!("/proc/{}/status", pid)) {
        for line in status_str.lines() {
            if let Some(state) = line.strip_prefix("State:") {
                if state.trim_start().starts_with('Z') {
                    return false;
                }
            }
        }
    }
    unsafe { libc::kill(pid as libc::pid_t, 0) == 0 }
}

#[cfg(unix)]
pub(super) fn send_unix_signal(pid: u32, sig: libc::c_int) -> bool {
    if pid == 0 || pid > i32::MAX as u32 {
        return false;
    }
    unsafe { libc::kill(pid as libc::pid_t, sig) == 0 }
}

#[cfg(unix)]
pub(super) fn collect_descendant_pids(parent_pid: u32) -> Vec<u32> {
    let self_pid = std::process::id();
    if parent_pid == 0 || parent_pid == self_pid {
        return Vec::new();
    }
    let mut descendants = Vec::new();
    let mut queue = std::collections::VecDeque::new();
    let mut visited = std::collections::HashSet::new();
    queue.push_back(parent_pid);
    visited.insert(parent_pid);

    if let Ok(proc_entries) = std::fs::read_dir("/proc") {
        let mut procs: Vec<(u32, u32, u32)> = Vec::new();
        for entry in proc_entries.flatten() {
            let file_name = entry.file_name();
            let Some(pid) = file_name.to_str().and_then(|s| s.parse::<u32>().ok()) else {
                continue;
            };
            if pid == 0 {
                continue;
            }
            if let Ok(stat_str) = std::fs::read_to_string(entry.path().join("stat")) {
                if let Some(end_comm) = stat_str.rfind(')') {
                    let fields: Vec<&str> = stat_str[end_comm + 1..].split_whitespace().collect();
                    if fields.len() >= 3 {
                        let ppid = fields[1].parse::<u32>().unwrap_or(0);
                        let pgrp = fields[2].parse::<u32>().unwrap_or(0);
                        procs.push((pid, ppid, pgrp));
                    }
                }
            }
        }

        let group_pids: Vec<u32> = procs
            .iter()
            .filter_map(|&(pid, _, pgrp)| (pgrp == parent_pid && pid > 0).then_some(pid))
            .collect();
        if !group_pids.contains(&self_pid) {
            for gpid in group_pids {
                if visited.insert(gpid) {
                    descendants.push(gpid);
                    queue.push_back(gpid);
                }
            }
        }

        while let Some(ppid) = queue.pop_front() {
            for &(child_pid, proc_ppid, _) in &procs {
                if proc_ppid == ppid
                    && child_pid > 0
                    && child_pid != self_pid
                    && visited.insert(child_pid)
                {
                    descendants.push(child_pid);
                    queue.push_back(child_pid);
                }
            }
        }
        return descendants;
    }

    if let Ok(out) = std::process::Command::new("pgrep")
        .arg("-g")
        .arg(parent_pid.to_string())
        .output()
    {
        let stdout = String::from_utf8_lossy(&out.stdout);
        let group_pids: Vec<u32> = stdout
            .lines()
            .filter_map(|l| l.trim().parse::<u32>().ok())
            .filter(|&p| p > 0)
            .collect();
        if !group_pids.contains(&self_pid) {
            for gpid in group_pids {
                if visited.insert(gpid) {
                    descendants.push(gpid);
                    queue.push_back(gpid);
                }
            }
        }
    }

    while let Some(ppid) = queue.pop_front() {
        if let Ok(out) = std::process::Command::new("pgrep")
            .arg("-P")
            .arg(ppid.to_string())
            .output()
        {
            let stdout = String::from_utf8_lossy(&out.stdout);
            for line in stdout.lines() {
                if let Ok(child_pid) = line.trim().parse::<u32>() {
                    if child_pid > 0 && child_pid != self_pid && visited.insert(child_pid) {
                        descendants.push(child_pid);
                        queue.push_back(child_pid);
                    }
                }
            }
        }
    }
    descendants
}

#[cfg(unix)]
pub(super) fn path_references_run_dir(text: &str, run_dir: &str) -> bool {
    let clean_dir = run_dir.trim().trim_end_matches('/');
    if clean_dir.is_empty() {
        return false;
    }
    for (idx, _) in text.match_indices(clean_dir) {
        let before = text[..idx].chars().next_back();
        let valid_start = match before {
            None => true,
            Some(c) => {
                c.is_whitespace()
                    || c == '\0'
                    || c == '='
                    || c == '"'
                    || c == '\''
                    || c == ':'
                    || c == ';'
                    || c == ','
            }
        };
        let after = text[idx + clean_dir.len()..].chars().next();
        let valid_end = match after {
            None => true,
            Some(c) => {
                c == '/'
                    || c.is_whitespace()
                    || c == '\0'
                    || c == '"'
                    || c == '\''
                    || c == ':'
                    || c == ';'
                    || c == ','
            }
        };
        if valid_start && valid_end {
            return true;
        }
    }
    false
}

#[cfg(unix)]
pub(super) fn single_pid_uses_run_dir(pid: u32, run_dir: &str) -> bool {
    if pid == 0 || pid == std::process::id() || run_dir.trim().is_empty() {
        return false;
    }
    if let Ok(cmdline) = std::fs::read(format!("/proc/{}/cmdline", pid)) {
        let cmd_str = String::from_utf8_lossy(&cmdline).replace('\0', " ");
        if path_references_run_dir(&cmd_str, run_dir) {
            return true;
        }
    }
    if let Ok(cwd) = std::fs::read_link(format!("/proc/{}/cwd", pid)) {
        if path_references_run_dir(&cwd.to_string_lossy(), run_dir) {
            return true;
        }
    }
    if let Ok(entries) = std::fs::read_dir(format!("/proc/{}/fd", pid)) {
        for entry in entries.flatten() {
            if let Ok(target) = std::fs::read_link(entry.path()) {
                if path_references_run_dir(&target.to_string_lossy(), run_dir) {
                    return true;
                }
            }
        }
    }
    false
}

#[cfg(unix)]
pub(super) fn pid_uses_run_dir(pid: u32, run_dir: &str) -> bool {
    if single_pid_uses_run_dir(pid, run_dir) {
        return true;
    }
    for cpid in collect_descendant_pids(pid) {
        if single_pid_uses_run_dir(cpid, run_dir) {
            return true;
        }
    }
    false
}

#[cfg(unix)]
pub(super) fn terminate_existing_server_for_dir(run_dir: &str, pid_path: &str) -> bool {
    let self_pid = std::process::id();
    let mut stopped_any = false;
    let mut killed_pids = std::collections::HashSet::new();

    if let Ok(pid_str) = read_secure_server_file_to_string(std::path::Path::new(pid_path)) {
        if let Ok(old_pid) = pid_str.trim().parse::<u32>() {
            if old_pid > 0 && old_pid != self_pid && pid_uses_run_dir(old_pid, run_dir) {
                if let Ok(true) = stop_local_s3nomi_gateway(old_pid) {
                    stopped_any = true;
                }
                killed_pids.insert(old_pid);
            }
        }
    }

    if !run_dir.trim().is_empty() {
        if let Ok(out) = std::process::Command::new("pgrep")
            .arg("-f")
            .arg("--")
            .arg(run_dir)
            .output()
        {
            let stdout = String::from_utf8_lossy(&out.stdout);
            for line in stdout.lines() {
                if let Ok(pid) = line.trim().parse::<u32>() {
                    if pid > 0
                        && pid != self_pid
                        && !killed_pids.contains(&pid)
                        && pid_uses_run_dir(pid, run_dir)
                    {
                        if let Ok(true) = stop_local_s3nomi_gateway(pid) {
                            stopped_any = true;
                        }
                        killed_pids.insert(pid);
                    }
                }
            }
        }
    }

    stopped_any
}

#[cfg(unix)]
pub(super) const STOP_SERVER_POLL_INTERVAL_MS: u64 = 50;
#[cfg(unix)]
pub(super) const STOP_SERVER_GRACE_PERIOD_MS: u64 = 3_000;
#[cfg(unix)]
pub(super) const STOP_SERVER_MAX_POLLS: usize =
    (STOP_SERVER_GRACE_PERIOD_MS / STOP_SERVER_POLL_INTERVAL_MS) as usize;

#[flutter_rust_bridge::frb(sync)]
pub fn stop_local_s3nomi_gateway(pid: u32) -> Result<bool, S3nomiError> {
    if pid == 0 {
        return Ok(false);
    }
    #[cfg(any(target_arch = "wasm32", target_os = "android", target_os = "ios"))]
    {
        let _ = pid;
        return Ok(false);
    }
    #[cfg(all(unix, not(any(target_os = "android", target_os = "ios"))))]
    {
        if pid == std::process::id() {
            return Ok(false);
        }
        let mut descendants = collect_descendant_pids(pid);
        let signaled_parent = send_unix_signal(pid, libc::SIGTERM);
        if !signaled_parent && descendants.is_empty() {
            return Ok(false);
        }
        let mut signaled_descendants = false;
        for poll_idx in 0..=STOP_SERVER_MAX_POLLS {
            if !is_pid_alive(pid) {
                if !signaled_descendants {
                    signaled_descendants = true;
                    for &cpid in &descendants {
                        if is_pid_alive(cpid) {
                            let _ = send_unix_signal(cpid, libc::SIGTERM);
                        }
                    }
                }
                if descendants.iter().all(|&cpid| !is_pid_alive(cpid)) {
                    return Ok(true);
                }
            }
            if poll_idx < STOP_SERVER_MAX_POLLS {
                std::thread::sleep(std::time::Duration::from_millis(
                    STOP_SERVER_POLL_INTERVAL_MS,
                ));
            }
        }
        for cpid in collect_descendant_pids(pid) {
            if !descendants.contains(&cpid) {
                descendants.push(cpid);
            }
        }
        for &cpid in &descendants {
            let _ = send_unix_signal(cpid, libc::SIGKILL);
        }
        let _ = send_unix_signal(pid, libc::SIGKILL);
        for _ in 0..20 {
            if !is_pid_alive(pid) && descendants.iter().all(|&cpid| !is_pid_alive(cpid)) {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(25));
        }
        Ok(true)
    }
    #[cfg(all(not(unix), not(target_arch = "wasm32")))]
    {
        if pid == std::process::id() {
            return Ok(false);
        }
        let status = std::process::Command::new("taskkill")
            .args(["/T", "/F", "/PID", &pid.to_string()])
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status();
        match status {
            Ok(s) => Ok(s.success()),
            Err(e) => Err(S3nomiError::local_daemon(format!(
                "Failed to stop PID {}: {}",
                pid, e
            ))),
        }
    }
}

#[cfg(not(target_arch = "wasm32"))]
pub(super) fn verify_secure_server_dir_meta(
    dir: &std::path::Path,
    meta: &std::fs::Metadata,
) -> Result<(), S3nomiError> {
    if meta.file_type().is_symlink() {
        return Err(S3nomiError::filesystem_security(format!(
            "Security error: refusing to use symlinked server directory {}",
            dir.display()
        )));
    }
    if !meta.file_type().is_dir() {
        return Err(S3nomiError::filesystem_security(format!(
            "Security error: server directory path {} is not a directory",
            dir.display()
        )));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let current_uid = unsafe { libc::geteuid() };
        if meta.uid() != current_uid {
            return Err(S3nomiError::filesystem_security(format!(
                "Security error: server directory {} is owned by UID {}, expected {}",
                dir.display(),
                meta.uid(),
                current_uid
            )));
        }
    }
    Ok(())
}

#[cfg(not(target_arch = "wasm32"))]
pub(super) fn ensure_secure_server_dir(dir: &std::path::Path) -> Result<(), S3nomiError> {
    if let Ok(meta) = std::fs::symlink_metadata(dir) {
        verify_secure_server_dir_meta(dir, &meta)?;
    } else {
        std::fs::create_dir_all(dir).map_err(|e| {
            S3nomiError::local_daemon(format!(
                "Failed to create server directory {}: {}",
                dir.display(),
                e
            ))
        })?;
    }
    let meta = std::fs::symlink_metadata(dir).map_err(|e| {
        S3nomiError::local_daemon(format!(
            "Failed to inspect server directory {}: {}",
            dir.display(),
            e
        ))
    })?;
    verify_secure_server_dir_meta(dir, &meta)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700)).map_err(|e| {
            S3nomiError::local_daemon(format!(
                "Failed to set 0700 permissions on server directory {}: {}",
                dir.display(),
                e
            ))
        })?;
    }
    Ok(())
}

#[cfg(not(target_arch = "wasm32"))]
pub(super) fn open_secure_server_file_for_write(
    path: &std::path::Path,
) -> Result<std::fs::File, S3nomiError> {
    if let Ok(meta) = std::fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err(S3nomiError::filesystem_security(format!(
                "Security error: refusing to write to symlink {}",
                path.display()
            )));
        }
        if !meta.file_type().is_file() {
            return Err(S3nomiError::filesystem_security(format!(
                "Security error: server file path {} is not a regular file",
                path.display()
            )));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let current_uid = unsafe { libc::geteuid() };
            if meta.uid() != current_uid {
                return Err(S3nomiError::filesystem_security(format!(
                    "Security error: server file {} is owned by UID {}, expected {}",
                    path.display(),
                    meta.uid(),
                    current_uid
                )));
            }
        }
        let _ = std::fs::remove_file(path);
    }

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
    let file = opts.open(path).map_err(|e| {
        S3nomiError::local_daemon(format!(
            "Failed to create secure file {}: {}",
            path.display(),
            e
        ))
    })?;
    let fd_meta = file.metadata().map_err(|e| {
        S3nomiError::local_daemon(format!(
            "Failed to inspect secure file {}: {}",
            path.display(),
            e
        ))
    })?;
    if fd_meta.file_type().is_symlink() || !fd_meta.file_type().is_file() {
        let _ = std::fs::remove_file(path);
        return Err(S3nomiError::filesystem_security(format!(
            "Security error: opened file {} is not a regular file",
            path.display()
        )));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = file.set_permissions(std::fs::Permissions::from_mode(0o600));
    }
    Ok(file)
}

#[cfg(not(target_arch = "wasm32"))]
pub(super) fn write_secure_server_file(
    path: &std::path::Path,
    content: &[u8],
) -> Result<(), S3nomiError> {
    use std::io::Write;
    let mut file = open_secure_server_file_for_write(path)?;
    file.write_all(content).map_err(|e| {
        S3nomiError::local_daemon(format!("Failed to write to {}: {}", path.display(), e))
    })?;
    file.sync_all().map_err(|e| {
        S3nomiError::local_daemon(format!("Failed to sync {}: {}", path.display(), e))
    })?;
    Ok(())
}

#[cfg(not(target_arch = "wasm32"))]
pub(super) fn read_secure_server_file_to_string(
    path: &std::path::Path,
) -> Result<String, S3nomiError> {
    use std::io::Read;
    let meta = std::fs::symlink_metadata(path).map_err(|e| {
        S3nomiError::local_daemon(format!("Failed to inspect {}: {}", path.display(), e))
    })?;
    if meta.file_type().is_symlink() {
        return Err(S3nomiError::filesystem_security(format!(
            "Security error: refusing to read symlink {}",
            path.display()
        )));
    }
    if !meta.file_type().is_file() {
        return Err(S3nomiError::filesystem_security(format!(
            "Security error: {} is not a regular file",
            path.display()
        )));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let current_uid = unsafe { libc::geteuid() };
        if meta.uid() != current_uid {
            return Err(S3nomiError::filesystem_security(format!(
                "Security error: {} is owned by UID {}, expected {}",
                path.display(),
                meta.uid(),
                current_uid
            )));
        }
    }
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        opts.custom_flags(0x0020_0000);
    }
    let file = opts.open(path).map_err(|e| {
        S3nomiError::local_daemon(format!("Failed to open {}: {}", path.display(), e))
    })?;
    let mut out = String::new();
    file.take(64 * 1024).read_to_string(&mut out).map_err(|e| {
        S3nomiError::local_daemon(format!("Failed to read {}: {}", path.display(), e))
    })?;
    Ok(out)
}

/// Gracefully stops a spawned local `s3nomi` daemon (polling `SIGTERM` up to 3s for clean Fjall
/// WAL flush and removing only transient `server.pid` files) while **preserving** `s3nomi.db`,
/// `spool/`, `credentials.env`, and `server.log` intact across application restarts (`29.9`, `29.68`).
#[flutter_rust_bridge::frb(sync)]
pub fn stop_local_server_preserving_data(port: u16, pid: u32) -> Result<bool, S3nomiError> {
    #[cfg(any(target_arch = "wasm32", target_os = "android", target_os = "ios"))]
    {
        let _ = (port, pid);
        return Ok(false);
    }
    #[cfg(not(any(target_arch = "wasm32", target_os = "android", target_os = "ios")))]
    {
        if port == 0 && pid == 0 {
            return Ok(false);
        }
        let mut did_stop = false;
        if pid > 0 && pid != std::process::id() {
            if let Ok(true) = stop_local_s3nomi_gateway(pid) {
                did_stop = true;
            }
        }
        if port > 0 {
            let temp_dir = std::env::temp_dir();
            for prefix in ["s3nomi_srv_", "s3nomi_test_"] {
                let run_path = temp_dir.join(format!("{prefix}{port}"));
                let Ok(meta) = std::fs::symlink_metadata(&run_path) else {
                    continue;
                };
                if verify_secure_server_dir_meta(&run_path, &meta).is_err() {
                    continue;
                }
                let pid_path = run_path.join("server.pid");
                #[cfg(unix)]
                {
                    if terminate_existing_server_for_dir(
                        &run_path.to_string_lossy(),
                        &pid_path.to_string_lossy(),
                    ) {
                        did_stop = true;
                    }
                }
                if let Ok(pid_meta) = std::fs::symlink_metadata(&pid_path) {
                    if pid_meta.file_type().is_file() && !pid_meta.file_type().is_symlink() {
                        let _ = std::fs::remove_file(&pid_path);
                    }
                }
            }
        }
        Ok(did_stop)
    }
}

/// Explicitly stops a local developer sandbox server AND permanently deletes its temporary
/// `s3nomi_srv_{port}` / `s3nomi_test_{port}` directory (`s3nomi.db` and `spool/`).
/// Must ONLY be invoked for explicit ephemeral sandbox resets or test teardown — never on normal app exit (`29.9`).
#[flutter_rust_bridge::frb(sync)]
pub fn shutdown_and_cleanup_local_server(port: u16, pid: u32) -> Result<bool, S3nomiError> {
    #[cfg(any(target_arch = "wasm32", target_os = "android", target_os = "ios"))]
    {
        let _ = (port, pid);
        return Ok(false);
    }
    #[cfg(not(any(target_arch = "wasm32", target_os = "android", target_os = "ios")))]
    {
        let mut did_stop = false;
        if pid > 0 && pid != std::process::id() {
            if let Ok(stopped) = stop_local_s3nomi_gateway(pid) {
                did_stop = stopped;
            }
        }
        if port > 0 {
            let temp_dir = std::env::temp_dir();
            for prefix in ["s3nomi_srv_", "s3nomi_test_"] {
                let run_path = temp_dir.join(format!("{prefix}{port}"));
                let Ok(meta) = std::fs::symlink_metadata(&run_path) else {
                    continue;
                };
                if verify_secure_server_dir_meta(&run_path, &meta).is_err() {
                    continue;
                }
                #[cfg(unix)]
                {
                    let pid_path = run_path.join("server.pid");
                    if terminate_existing_server_for_dir(
                        &run_path.to_string_lossy(),
                        &pid_path.to_string_lossy(),
                    ) {
                        did_stop = true;
                    }
                }
                let _ = std::fs::remove_dir_all(&run_path);
            }
        }
        Ok(did_stop || port > 0)
    }
}

#[cfg(not(target_arch = "wasm32"))]
pub(crate) fn parse_credentials_env_file(
    path: &std::path::Path,
) -> Option<(String, String, String, String)> {
    let content = Zeroizing::new(read_secure_server_file_to_string(path).ok()?);
    let mut ak_found = String::new();
    let mut sk_found = String::new();
    let mut tn_found = String::new();
    let mut bk_found = String::new();
    for line in content.lines() {
        let trimmed = line.trim();
        if let Some(ak) = trimmed.strip_prefix("export AWS_ACCESS_KEY_ID=\"") {
            let ak = ak.strip_suffix('"').unwrap_or(ak).trim();
            ak_found.zeroize();
            ak_found = unescape_shell_double_quoted(ak);
        } else if let Some(sk) = trimmed.strip_prefix("export AWS_SECRET_ACCESS_KEY=\"") {
            let sk = sk.strip_suffix('"').unwrap_or(sk).trim();
            sk_found.zeroize();
            sk_found = unescape_shell_double_quoted(sk);
        } else if let Some(tn) = trimmed.strip_prefix("export S3NOMI_TEST_TENANT=\"") {
            let tn = tn.strip_suffix('"').unwrap_or(tn).trim();
            tn_found = unescape_shell_double_quoted(tn);
        } else if let Some(bk) = trimmed.strip_prefix("export S3NOMI_TEST_BUCKET=\"") {
            let bk = bk.strip_suffix('"').unwrap_or(bk).trim();
            bk_found = unescape_shell_double_quoted(bk);
        }
    }
    if !ak_found.is_empty() && !sk_found.is_empty() {
        Some((ak_found, sk_found, tn_found, bk_found))
    } else {
        ak_found.zeroize();
        sk_found.zeroize();
        None
    }
}

pub fn start_local_s3nomi_gateway(
    port: u16,
    tenant: String,
    bucket: String,
) -> Result<LocalServerInfo, S3nomiError> {
    #[cfg(target_arch = "wasm32")]
    {
        let _ = (port, tenant, bucket);
        return Err(S3nomiError::local_daemon(
            "Local S3nomi server cannot be spawned from a web browser. Connect to a running S3nomi gateway endpoint instead.",
        ));
    }
    #[cfg(any(target_os = "android", target_os = "ios"))]
    {
        let _ = (port, tenant, bucket);
        return Err(S3nomiError::local_daemon(
            "Local S3nomi server cannot be spawned on mobile devices (Android/iOS). Connect to a running S3nomi gateway endpoint instead.",
        ));
    }
    #[cfg(not(any(target_arch = "wasm32", target_os = "android", target_os = "ios")))]
    {
        if port == 0 {
            return Err(S3nomiError::local_daemon(
                "Invalid port 0: Port must be between 1 and 65535",
            ));
        }

        let tenant_clean = if tenant.trim().is_empty() {
            crate::s3_utils::DEFAULT_LOCAL_SERVER_TENANT.to_string()
        } else {
            tenant.trim().to_string()
        };

        let bucket_clean = if bucket.trim().is_empty() {
            crate::s3_utils::DEFAULT_LOCAL_SERVER_BUCKET.to_string()
        } else {
            bucket.trim().to_string()
        };

        s3_validate_tenant_name(&tenant_clean)?;
        validate_bucket_name(&bucket_clean)?;

        let endpoint = format!("http://127.0.0.1:{}", port);
        let temp_dir = std::env::temp_dir();
        let srv_dir = temp_dir.join(format!("s3nomi_srv_{}", port));
        let legacy_test_dir = temp_dir.join(format!("s3nomi_test_{}", port));

        // Reject symlinked or foreign-owned server directory before reading or modifying anything.
        if let Ok(meta) = std::fs::symlink_metadata(&srv_dir) {
            verify_secure_server_dir_meta(&srv_dir, &meta)?;
        }
        if let Ok(meta) = std::fs::symlink_metadata(&legacy_test_dir) {
            verify_secure_server_dir_meta(&legacy_test_dir, &meta)?;
        }

        let run_dir = srv_dir.to_string_lossy().to_string();
        let spool_dir = format!("{}/spool", run_dir);
        let db_path = format!("{}/s3nomi.db", run_dir);
        let log_path = format!("{}/server.log", run_dir);
        let pid_path = format!("{}/server.pid", run_dir);
        let env_path = format!("{}/credentials.env", run_dir);

        // If already running on this port, reuse only when valid credentials match
        // (checking both s3nomi_srv_{port} and s3nomi_test_{port} from scripts/test_server.sh).
        if is_local_s3nomi_running(port) {
            let candidate_dirs = [&srv_dir, &legacy_test_dir];
            let mut access_key = String::new();
            let mut secret_key = String::new();
            let mut active_dir = &srv_dir;
            let mut can_reuse = false;
            let mut active_pid_verified = false;
            let mut saw_any_valid_creds = false;

            for cand_dir in candidate_dirs {
                let cand_env = cand_dir.join("credentials.env");
                if let Some((mut ak_found, mut sk_found, tn_found, bk_found)) =
                    parse_credentials_env_file(&cand_env)
                {
                    let has_valid_creds = !ak_found.is_empty() && !sk_found.is_empty();
                    if has_valid_creds {
                        saw_any_valid_creds = true;
                    }
                    let effective_env_tenant = if tn_found.is_empty() {
                        crate::s3_utils::DEFAULT_LOCAL_SERVER_TENANT
                    } else {
                        tn_found.as_str()
                    };
                    let effective_env_bucket = if bk_found.is_empty() {
                        crate::s3_utils::DEFAULT_LOCAL_SERVER_BUCKET
                    } else {
                        bk_found.as_str()
                    };
                    let matches_target = has_valid_creds
                        && effective_env_tenant == tenant_clean
                        && effective_env_bucket == bucket_clean;
                    if matches_target {
                        let cand_pid: u32 =
                            read_secure_server_file_to_string(&cand_dir.join("server.pid"))
                                .ok()
                                .and_then(|s| s.trim().parse().ok())
                                .unwrap_or(0);
                        #[cfg(unix)]
                        let pid_verified = cand_pid > 0
                            && is_pid_alive(cand_pid)
                            && pid_uses_run_dir(cand_pid, &cand_dir.to_string_lossy());
                        #[cfg(not(unix))]
                        let pid_verified = cand_pid > 0;

                        if !can_reuse || (pid_verified && !active_pid_verified) {
                            access_key.zeroize();
                            secret_key.zeroize();
                            access_key = ak_found;
                            secret_key = sk_found;
                            active_dir = cand_dir;
                            can_reuse = true;
                            active_pid_verified = pid_verified;
                            if pid_verified {
                                break;
                            }
                            continue;
                        }
                    }
                    ak_found.zeroize();
                    sk_found.zeroize();
                }
            }

            let has_fjall_db = srv_dir.join("s3nomi.db").join("version").exists()
                || legacy_test_dir.join("s3nomi.db").join("version").exists();

            if can_reuse {
                let pid: u32 = read_secure_server_file_to_string(&active_dir.join("server.pid"))
                    .ok()
                    .and_then(|s| s.trim().parse().ok())
                    .unwrap_or(0);

                return Ok(LocalServerInfo {
                    pid,
                    port,
                    endpoint,
                    tenant: tenant_clean,
                    bucket: bucket_clean,
                    access_key,
                    secret_key,
                    is_running: true,
                    message: format!("S3nomi server is already active on port {}", port),
                });
            }

            if !has_fjall_db && !saw_any_valid_creds {
                access_key.zeroize();
                secret_key.zeroize();
                return Err(S3nomiError::local_daemon(format!(
                "S3nomi server is already active on port {}, but valid AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY were not found in {}",
                port, env_path
            )));
            }
            access_key.zeroize();
            secret_key.zeroize();
        }

        // Locate binaries
        let onboard_bin = find_s3nomi_binary("onboard").ok_or_else(|| {
        S3nomiError::local_daemon(
            "Cannot find 'onboard' binary. Please build s3nomi via: (cd ../s3nomi && cargo build --release)",
        )
    })?;
        let s3nomi_bin = find_s3nomi_binary("s3nomi").ok_or_else(|| {
        S3nomiError::local_daemon(
            "Cannot find 's3nomi' binary. Please build s3nomi via: (cd ../s3nomi && cargo build --release)",
        )
    })?;

        // Terminate any existing s3nomi process using /tmp/s3nomi_srv_{port} or /tmp/s3nomi_test_{port}
        // before running onboard so Fjall's exclusive directory lock on s3nomi.db is released.
        #[cfg(unix)]
        {
            terminate_existing_server_for_dir(&run_dir, &pid_path);
            if legacy_test_dir.exists() {
                let legacy_pid = legacy_test_dir.join("server.pid");
                terminate_existing_server_for_dir(
                    &legacy_test_dir.to_string_lossy(),
                    &legacy_pid.to_string_lossy(),
                );
            }
        }

        // Reject if a foreign process outside s3nomi_srv_{port} / s3nomi_test_{port} is still actively
        // listening on 127.0.0.1:{port} (preventing doomed EADDRINUSE spawns and false health probes; 29.70).
        let bind_probe_addr = std::net::SocketAddr::from(([127, 0, 0, 1], port));
        if std::net::TcpStream::connect_timeout(
            &bind_probe_addr,
            std::time::Duration::from_millis(150),
        )
        .is_ok()
        {
            return Err(S3nomiError::local_daemon(format!(
            "Port {} is already in use by another process on 127.0.0.1:{}. Choose a different port or stop the existing service.",
            port, port
        )));
        }

        let had_existing_db = std::path::Path::new(&db_path).join("version").exists();
        let reused_existing_credentials = if had_existing_db {
            parse_credentials_env_file(std::path::Path::new(&env_path)).and_then(
                |(mut ak, mut sk, env_tenant, env_bucket)| {
                    let effective_env_tenant = if env_tenant.is_empty() {
                        crate::s3_utils::DEFAULT_LOCAL_SERVER_TENANT
                    } else {
                        env_tenant.as_str()
                    };
                    let effective_env_bucket = if env_bucket.is_empty() {
                        crate::s3_utils::DEFAULT_LOCAL_SERVER_BUCKET
                    } else {
                        env_bucket.as_str()
                    };
                    if effective_env_tenant == tenant_clean && effective_env_bucket == bucket_clean
                    {
                        Some((Zeroizing::new(ak), Zeroizing::new(sk)))
                    } else {
                        ak.zeroize();
                        sk.zeroize();
                        None
                    }
                },
            )
        } else {
            None
        };

        if !had_existing_db {
            let _ = std::fs::remove_dir_all(&srv_dir);
        } else {
            let _ = std::fs::remove_file(&pid_path);
            if reused_existing_credentials.is_none() {
                let _ = std::fs::remove_file(&env_path);
            }
        }
        ensure_secure_server_dir(&srv_dir)?;
        ensure_secure_server_dir(std::path::Path::new(&spool_dir))?;

        // 1. Provision tenant (or reuse existing credentials when s3nomi.db + matching credentials.env exist)
        let (mut access_key, mut secret_key) = if let Some((existing_ak, existing_sk)) =
            reused_existing_credentials
        {
            (existing_ak, existing_sk)
        } else {
            let run_onboard = || {
                std::process::Command::new(&onboard_bin)
                    .arg("--db")
                    .arg(&db_path)
                    .arg("--tenant")
                    .arg(&tenant_clean)
                    .arg("--bucket")
                    .arg(&bucket_clean)
                    .arg("--quota-gb")
                    .arg("20")
                    .output()
            };

            let mut onboard_output = match run_onboard() {
                Ok(out) => out,
                Err(e) => {
                    return Err(S3nomiError::local_daemon(format!(
                        "Failed to execute onboard: {}",
                        e
                    )))
                }
            };

            if !onboard_output.status.success() && had_existing_db {
                // An existing ephemeral s3nomi.db from a prior tenant can reject onboarding the
                // same default bucket name (QuotaError::BucketOwnedByAnotherTenant). Wipe srv_dir
                // and retry onboarding against a clean Fjall database.
                onboard_output.stdout.zeroize();
                onboard_output.stderr.zeroize();
                let _ = std::fs::remove_dir_all(&srv_dir);
                ensure_secure_server_dir(&srv_dir)?;
                ensure_secure_server_dir(std::path::Path::new(&spool_dir))?;
                onboard_output = match run_onboard() {
                    Ok(out) => out,
                    Err(e) => {
                        return Err(S3nomiError::local_daemon(format!(
                            "Failed to execute onboard: {}",
                            e
                        )))
                    }
                };
            }

            if !onboard_output.status.success() {
                onboard_output.stdout.zeroize();
                let err = String::from_utf8_lossy(&onboard_output.stderr).into_owned();
                onboard_output.stderr.zeroize();
                return Err(S3nomiError::local_daemon(format!(
                    "Onboard failed: {}",
                    err
                )));
            }

            let mut access_key = Zeroizing::new(String::new());
            let mut secret_key = Zeroizing::new(String::new());
            {
                let onboard_stdout = String::from_utf8_lossy(&onboard_output.stdout);
                for line in onboard_stdout.lines() {
                    let trimmed = line.trim();
                    if let Some(ak) = trimmed.strip_prefix("export AWS_ACCESS_KEY_ID=\"") {
                        let ak = ak.strip_suffix('"').unwrap_or(ak).trim();
                        access_key.zeroize();
                        *access_key = unescape_shell_double_quoted(ak);
                    } else if let Some(sk) = trimmed.strip_prefix("export AWS_SECRET_ACCESS_KEY=\"")
                    {
                        let sk = sk.strip_suffix('"').unwrap_or(sk).trim();
                        secret_key.zeroize();
                        *secret_key = unescape_shell_double_quoted(sk);
                    } else if let Some((k, v)) = trimmed.split_once(':') {
                        let k_trimmed = k.trim();
                        if k_trimmed == "Access Key ID" {
                            access_key.zeroize();
                            *access_key = v.trim().to_string();
                        } else if k_trimmed == "Secret Key" {
                            secret_key.zeroize();
                            *secret_key = v.trim().to_string();
                        }
                    }
                }
            }
            onboard_output.stdout.zeroize();
            onboard_output.stderr.zeroize();

            if access_key.is_empty() || secret_key.is_empty() {
                return Err(S3nomiError::local_daemon(
                "Failed to parse onboard credentials: onboard did not output valid AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY",
            ));
            }

            let env_content = zeroize::Zeroizing::new(format!(
            "export AWS_ACCESS_KEY_ID=\"{}\"\nexport AWS_SECRET_ACCESS_KEY=\"{}\"\nexport AWS_ENDPOINT_URL=\"{}\"\nexport S3NOMI_TEST_BUCKET=\"{}\"\nexport S3NOMI_TEST_TENANT=\"{}\"\n",
            escape_shell_double_quoted(&access_key),
            escape_shell_double_quoted(&secret_key),
            escape_shell_double_quoted(&endpoint),
            escape_shell_double_quoted(&bucket_clean),
            escape_shell_double_quoted(&tenant_clean)
        ));
            write_secure_server_file(std::path::Path::new(&env_path), env_content.as_bytes())?;
            (access_key, secret_key)
        };

        // 2. Launch s3nomi daemon
        let log_file = open_secure_server_file_for_write(std::path::Path::new(&log_path))
            .map_err(|e| e.with_prefix(format!("Failed to create log file {}", log_path)))?;
        let log_file_err = log_file.try_clone().map_err(|e| {
            S3nomiError::local_daemon(format!("Failed to clone log file handle: {}", e))
        })?;

        let mut cmd = std::process::Command::new(&s3nomi_bin);
        cmd.arg("--bind")
            .arg(format!("127.0.0.1:{}", port))
            .arg("--db")
            .arg(&db_path)
            .arg("--spool-dir")
            .arg(&spool_dir)
            .arg("--max-spool-gb")
            .arg("20")
            .arg("--upload-workers")
            .arg("2")
            .arg("--download-workers")
            .arg("4")
            .arg("--commit-batch-size")
            .arg("5")
            .arg("--commit-window-ms")
            .arg("100")
            .arg("--devnet")
            .stdin(std::process::Stdio::null())
            .stdout(log_file)
            .stderr(log_file_err);
        #[cfg(unix)]
        {
            use std::os::unix::process::CommandExt;
            cmd.process_group(0);
        }

        let child = match cmd.spawn() {
            Ok(c) => c,
            Err(e) => {
                return Err(S3nomiError::local_daemon(format!(
                    "Failed to spawn s3nomi process: {}",
                    e
                )))
            }
        };

        let mut child = child;
        let pid = child.id();
        if let Err(e) =
            write_secure_server_file(std::path::Path::new(&pid_path), pid.to_string().as_bytes())
        {
            let _ = stop_local_s3nomi_gateway(pid);
            let _ = child.kill();
            let _ = child.wait();
            return Err(e.with_prefix(format!("Failed to write PID file {}", pid_path)));
        }

        let retries: usize = std::env::var("S3NOMI_HEALTH_RETRIES")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(120);

        let mut healthy = false;
        let mut exited_early: Option<std::process::ExitStatus> = None;
        for _ in 0..retries {
            if let Ok(Some(status)) = child.try_wait() {
                exited_early = Some(status);
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(200));
            if let Ok(Some(status)) = child.try_wait() {
                exited_early = Some(status);
                break;
            }
            if is_local_s3nomi_running(port) {
                if let Ok(Some(status)) = child.try_wait() {
                    exited_early = Some(status);
                    break;
                }
                healthy = true;
                break;
            }
        }

        if !healthy {
            let _ = stop_local_s3nomi_gateway(pid);
            #[cfg(unix)]
            terminate_existing_server_for_dir(&run_dir, &pid_path);
            let _ = child.kill();
            let _ = child.wait();
            let _ = std::fs::remove_file(&pid_path);
            if let Some(status) = exited_early {
                return Err(S3nomiError::local_daemon(format!(
                    "S3nomi server exited prematurely with status {} on port {}. See log at {}",
                    status, port, log_path
                )));
            }
            return Err(S3nomiError::local_daemon(format!(
                "S3nomi server failed health check on port {} within 35 seconds. See log at {}",
                port, log_path
            )));
        }

        std::thread::spawn(move || {
            let _ = child.wait();
        });

        Ok(LocalServerInfo {
            pid,
            port,
            endpoint,
            tenant: tenant_clean,
            bucket: bucket_clean,
            access_key: std::mem::take(&mut *access_key),
            secret_key: std::mem::take(&mut *secret_key),
            is_running: true,
            message: format!("S3nomi daemon active on port {} (PID {})", port, pid),
        })
    }
}
