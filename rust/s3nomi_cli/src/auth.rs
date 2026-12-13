use crate::cli::{GlobalArgs, VersioningArg, DEFAULT_ENDPOINT, DEFAULT_REGION};
use crate::output::{scrub, scrub_diagnostic_inline};
use rust_lib_s3nomi_app::api::client::{BucketVersioningMode, ConnectionConfig, S3nomiSession};
use rust_lib_s3nomi_app::errors::S3nomiError;
use rust_lib_s3nomi_app::fs_security::{
    open_verified_regular_file_read, validate_and_prepare_download_target, AtomicPartFile,
};
use rust_lib_s3nomi_app::s3_client::{
    set_allow_enterprise_os_roots_global, set_explicit_proxy_url_global,
};
use rust_lib_s3nomi_app::s3_utils::{
    normalize_bucket_name, normalize_listing_prefix, normalize_object_key,
    set_privacy_proxy_read_global, validate_bucket_name, validate_endpoint, validate_object_key,
    validate_tenant_name,
};
use rust_lib_s3nomi_app::updater::{
    export_persisted_updater_max_seq, prepare_private_staging_dir,
    restore_persisted_updater_max_seq,
};
use serde::{Deserialize, Serialize};
use std::io::{BufRead, IsTerminal, Read, Write};
use std::path::{Path, PathBuf};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

const MAX_CREDENTIALS_FILE_BYTES: u64 = 256 * 1024;
const MAX_PASSPHRASE_FILE_BYTES: u64 = 64 * 1024;
const MAX_STATE_FILE_BYTES: u64 = 4 * 1024 * 1024;
const VAULT_EPOCH_STATE_FILENAME: &str = "vault_epoch_state.v3.json";
const UPDATER_SEQ_STATE_FILENAME: &str = "updater_max_seq.json";

#[derive(Default, Zeroize, ZeroizeOnDrop)]
struct LoadedCredentialsFile {
    endpoint: Option<String>,
    region: Option<String>,
    tenant: Option<String>,
    bucket: Option<String>,
    access_key: Option<String>,
    secret_key: Option<String>,
    passphrase: Option<String>,
}

#[derive(Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
struct JsonCredentialsFile {
    #[serde(default)]
    endpoint: Option<String>,
    #[serde(default)]
    region: Option<String>,
    #[serde(default)]
    tenant: Option<String>,
    #[serde(default)]
    bucket: Option<String>,
    #[serde(default)]
    access_key: Option<String>,
    #[serde(default)]
    secret_key: Option<String>,
    #[serde(default)]
    passphrase: Option<String>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct UpdaterSeqStateFile {
    max_seen_seq: u64,
}

pub struct CliStateStore {
    state_dir: PathBuf,
}

fn resolve_default_state_dir() -> Result<PathBuf, S3nomiError> {
    #[cfg(windows)]
    {
        if let Some(base) = std::env::var_os("LOCALAPPDATA")
            .filter(|v| !v.is_empty())
            .or_else(|| std::env::var_os("APPDATA").filter(|v| !v.is_empty()))
            .or_else(|| std::env::var_os("USERPROFILE").filter(|v| !v.is_empty()))
        {
            return Ok(PathBuf::from(base).join("s3nomi").join("cli_state"));
        }
    }
    #[cfg(not(windows))]
    {
        if let Some(xdg) = std::env::var_os("XDG_DATA_HOME").filter(|v| !v.is_empty()) {
            return Ok(PathBuf::from(xdg).join("s3nomi").join("cli_state"));
        }
        if let Some(home) = std::env::var_os("HOME").filter(|v| !v.is_empty()) {
            return Ok(PathBuf::from(home)
                .join(".local")
                .join("share")
                .join("s3nomi")
                .join("cli_state"));
        }
    }
    Err(S3nomiError::filesystem_security(
        "Unable to resolve app-private state directory (pass --state-dir)",
    ))
}

impl CliStateStore {
    pub fn open(override_dir: Option<&Path>) -> Result<Self, S3nomiError> {
        let raw_dir = if let Some(d) = override_dir {
            d.to_path_buf()
        } else if let Some(env_dir) = std::env::var_os("S3NOMI_CLI_STATE_DIR")
            .filter(|s| !s.is_empty())
            .map(PathBuf::from)
        {
            env_dir
        } else {
            resolve_default_state_dir()?
        };

        let verified_dir = prepare_private_staging_dir(&raw_dir)?;
        let store = Self {
            state_dir: verified_dir,
        };
        store.load_into_globals()?;
        Ok(store)
    }

    pub fn dir(&self) -> &Path {
        &self.state_dir
    }

    fn load_into_globals(&self) -> Result<(), S3nomiError> {
        let epoch_path = self.state_dir.join(VAULT_EPOCH_STATE_FILENAME);
        if let Some(epoch_str) = read_optional_state_utf8(&epoch_path, MAX_STATE_FILE_BYTES)? {
            if !epoch_str.trim().is_empty() {
                S3nomiSession::restore_persisted_vault_epoch_state_json(epoch_str)?;
            }
        }

        let seq_path = self.state_dir.join(UPDATER_SEQ_STATE_FILENAME);
        if let Some(seq_str) = read_optional_state_utf8(&seq_path, 64 * 1024)? {
            if !seq_str.trim().is_empty() {
                let parsed: UpdaterSeqStateFile = serde_json::from_str(&seq_str).map_err(|e| {
                    S3nomiError::internal(format!(
                        "Malformed updater anti-rollback state '{}': {e}",
                        seq_path.display()
                    ))
                })?;
                restore_persisted_updater_max_seq(parsed.max_seen_seq);
            }
        }
        Ok(())
    }

    pub fn save_vault_epoch(&self) -> Result<(), S3nomiError> {
        let json = S3nomiSession::export_persisted_vault_epoch_state_json();
        if json.trim().is_empty() {
            return Ok(());
        }
        let target = self.state_dir.join(VAULT_EPOCH_STATE_FILENAME);
        write_atomic_private_file(&self.state_dir, &target, json.as_bytes())
    }

    pub fn save_updater_max_seq(&self) -> Result<(), S3nomiError> {
        let max_seen_seq = export_persisted_updater_max_seq();
        let target = self.state_dir.join(UPDATER_SEQ_STATE_FILENAME);
        let payload = serde_json::to_vec_pretty(&UpdaterSeqStateFile { max_seen_seq })
            .map_err(|e| S3nomiError::internal(format!("Failed serializing updater seq: {e}")))?;
        write_atomic_private_file(&self.state_dir, &target, &payload)
    }

    pub fn verify_state_files_integrity(&self) -> Result<(bool, bool), S3nomiError> {
        let epoch_path = self.state_dir.join(VAULT_EPOCH_STATE_FILENAME);
        let has_epoch =
            if let Some(raw) = read_optional_state_utf8(&epoch_path, MAX_STATE_FILE_BYTES)? {
                if !raw.trim().is_empty() {
                    S3nomiSession::restore_persisted_vault_epoch_state_json(raw)?;
                    true
                } else {
                    false
                }
            } else {
                false
            };

        let seq_path = self.state_dir.join(UPDATER_SEQ_STATE_FILENAME);
        let has_seq = if let Some(raw) = read_optional_state_utf8(&seq_path, 64 * 1024)? {
            if !raw.trim().is_empty() {
                let parsed: UpdaterSeqStateFile = serde_json::from_str(&raw).map_err(|e| {
                    S3nomiError::internal(format!(
                        "Corrupt updater anti-rollback state '{}': {e}",
                        seq_path.display()
                    ))
                })?;
                restore_persisted_updater_max_seq(parsed.max_seen_seq);
                true
            } else {
                false
            }
        } else {
            false
        };
        Ok((has_epoch, has_seq))
    }
}

fn read_optional_state_utf8(path: &Path, max_bytes: u64) -> Result<Option<String>, S3nomiError> {
    match std::fs::symlink_metadata(path) {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => {
            return Err(S3nomiError::filesystem_security(format!(
                "Failed inspecting state file '{}': {e}",
                path.display()
            )));
        }
    }
    let path_str = path.to_str().ok_or_else(|| {
        S3nomiError::filesystem_security("State file path contains invalid UTF-8")
    })?;
    let (mut file, _) = open_verified_regular_file_read(path_str, max_bytes)?;
    let mut buf = Vec::new();
    file.read_to_end(&mut buf).map_err(|e| {
        S3nomiError::filesystem_security(format!(
            "Failed reading state file '{}': {e}",
            path.display()
        ))
    })?;
    let s = String::from_utf8(buf).map_err(|_| {
        S3nomiError::filesystem_security(format!(
            "State file '{}' is not valid UTF-8",
            path.display()
        ))
    })?;
    Ok(Some(s))
}

pub fn ensure_safe_non_symlink_dir(dir: &Path) -> Result<PathBuf, S3nomiError> {
    let dir_str = dir.to_str().ok_or_else(|| {
        S3nomiError::filesystem_security("Directory path contains invalid UTF-8")
    })?;
    if dir_str.trim().is_empty() {
        return Err(S3nomiError::filesystem_security(
            "Directory path cannot be empty",
        ));
    }
    let pre_probe = dir.join(".__s3nomi_dir_probe");
    rust_lib_s3nomi_app::fs_security::verify_path_no_symlinks(&pre_probe, true)?;
    if !dir.exists() {
        std::fs::create_dir_all(dir).map_err(|e| {
            S3nomiError::filesystem_security(format!(
                "Failed creating directory '{}': {e}",
                dir.display()
            ))
        })?;
    }
    let meta = std::fs::symlink_metadata(dir).map_err(|e| {
        S3nomiError::filesystem_security(format!(
            "Failed inspecting directory '{}': {e}",
            dir.display()
        ))
    })?;
    if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
        return Err(S3nomiError::filesystem_security(format!(
            "Refusing symlink or non-directory '{}'",
            dir.display()
        )));
    }
    let canonical = std::fs::canonicalize(dir).map_err(|e| {
        S3nomiError::filesystem_security(format!(
            "Failed canonicalizing directory '{}': {e}",
            dir.display()
        ))
    })?;
    let post_probe = canonical.join(".__s3nomi_dir_probe");
    rust_lib_s3nomi_app::fs_security::verify_path_no_symlinks(&post_probe, true)?;
    Ok(canonical)
}

pub fn write_atomic_file_with_mode_and_overwrite(
    parent_dir: &Path,
    target_path: &Path,
    bytes: &[u8],
    unix_mode: u32,
    overwrite: bool,
) -> Result<(), S3nomiError> {
    let target_str = target_path.to_str().ok_or_else(|| {
        S3nomiError::filesystem_security("Target path contains invalid UTF-8")
    })?;
    let resolved = validate_and_prepare_download_target(target_str, overwrite)?;
    let mut part = AtomicPartFile::create_sibling(parent_dir, target_path)?;
    part.file_mut()?
        .write_all(bytes)
        .map_err(|e| S3nomiError::internal(format!("Failed writing '{}': {e}", target_str)))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        part.file_mut()?
            .set_permissions(std::fs::Permissions::from_mode(unix_mode))
            .map_err(|e| {
                S3nomiError::filesystem_security(format!(
                    "Failed enforcing {:04o} permissions on '{}': {e}",
                    unix_mode, target_str
                ))
            })?;
    }
    #[cfg(not(unix))]
    let _ = unix_mode;
    part.sync_and_close()?;
    part.commit_to_target(&resolved, target_path, overwrite)?;
    #[cfg(unix)]
    {
        // `commit_to_target(..., true)` preserves an existing target's permissions by default;
        // re-enforce `unix_mode` on the committed regular file FD (`O_NOFOLLOW`) so overwriting
        // an existing `0644` file via `--keygen --overwrite` always restores strict `0600` mode.
        use std::os::unix::fs::PermissionsExt;
        let (committed_f, _) = open_verified_regular_file_read(target_str, u64::MAX)?;
        committed_f
            .set_permissions(std::fs::Permissions::from_mode(unix_mode))
            .map_err(|e| {
                S3nomiError::filesystem_security(format!(
                    "Failed enforcing {:04o} permissions on committed '{}': {e}",
                    unix_mode, target_str
                ))
            })?;
    }
    Ok(())
}

pub fn write_atomic_file_with_mode(
    parent_dir: &Path,
    target_path: &Path,
    bytes: &[u8],
    unix_mode: u32,
) -> Result<(), S3nomiError> {
    write_atomic_file_with_mode_and_overwrite(parent_dir, target_path, bytes, unix_mode, true)
}

pub fn write_atomic_private_file_with_overwrite(
    parent_dir: &Path,
    target_path: &Path,
    bytes: &[u8],
    overwrite: bool,
) -> Result<(), S3nomiError> {
    write_atomic_file_with_mode_and_overwrite(parent_dir, target_path, bytes, 0o600, overwrite)
}

pub fn write_atomic_private_file(
    parent_dir: &Path,
    target_path: &Path,
    bytes: &[u8],
) -> Result<(), S3nomiError> {
    write_atomic_private_file_with_overwrite(parent_dir, target_path, bytes, true)
}

/// Strips at most a single trailing `\n` or `\r\n` without ever trimming leading/trailing spaces
/// from a passphrase (`HUMAN.md` & `AGENT.md` verbatim passphrase invariant).
pub fn strip_single_trailing_newline(raw: &mut String) {
    if raw.ends_with('\n') {
        raw.pop();
        if raw.ends_with('\r') {
            raw.pop();
        }
    } else if raw.ends_with('\r') {
        raw.pop();
    }
}

pub fn read_verified_secret_file(
    path: &Path,
    max_bytes: u64,
) -> Result<Zeroizing<String>, S3nomiError> {
    let path_str = path.to_str().ok_or_else(|| {
        S3nomiError::filesystem_security("Secret file path contains invalid UTF-8")
    })?;
    let (mut file, _) = open_verified_regular_file_read(path_str, max_bytes)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if let Ok(meta) = file.metadata() {
            if (meta.mode() & 0o077) != 0 {
                eprintln!(
                    "WARNING [OpSec]: Secret file '{}' has group/world permissions ({:04o}); recommend chmod 0600",
                    scrub(&path.display().to_string()),
                    meta.mode() & 0o777
                );
            }
        }
    }
    let mut raw_bytes = Zeroizing::new(Vec::new());
    file.read_to_end(&mut raw_bytes).map_err(|e| {
        S3nomiError::filesystem_security(format!("Failed reading '{}': {e}", path.display()))
    })?;
    let text = String::from_utf8(std::mem::take(&mut *raw_bytes)).map_err(|_| {
        S3nomiError::vault_passphrase_mismatch(format!(
            "File '{}' is not valid UTF-8",
            path.display()
        ))
    })?;
    Ok(Zeroizing::new(text))
}

fn load_credentials_file(path: &Path) -> Result<LoadedCredentialsFile, S3nomiError> {
    let raw = read_verified_secret_file(path, MAX_CREDENTIALS_FILE_BYTES)?;
    let trimmed = raw.trim_start();
    if trimmed.starts_with('{') {
        let mut parsed: JsonCredentialsFile = serde_json::from_str(trimmed).map_err(|e| {
            S3nomiError::internal(format!(
                "Invalid JSON credentials file '{}': {e}",
                path.display()
            ))
        })?;
        return Ok(LoadedCredentialsFile {
            endpoint: parsed.endpoint.take(),
            region: parsed.region.take(),
            tenant: parsed.tenant.take(),
            bucket: parsed.bucket.take(),
            access_key: parsed.access_key.take(),
            secret_key: parsed.secret_key.take(),
            passphrase: parsed.passphrase.take(),
        });
    }

    let mut out = LoadedCredentialsFile::default();
    for line in raw.lines() {
        let line_clean = line.trim_end_matches('\r');
        let line_trimmed = line_clean.trim_start();
        if line_trimmed.is_empty() || line_trimmed.starts_with('#') {
            continue;
        }
        let body = line_trimmed.strip_prefix("export ").unwrap_or(line_trimmed);
        let Some((k, v)) = body.split_once('=') else {
            return Err(S3nomiError::internal(format!(
                "Malformed KEY=VALUE line in credentials file '{}'",
                path.display()
            )));
        };
        let key_norm = k.trim().to_ascii_uppercase();
        let mut val_unquoted = Zeroizing::new(
            if let Some(inner) = v.strip_prefix('"').and_then(|s| s.strip_suffix('"')) {
                inner.to_string()
            } else if let Some(inner) = v.strip_prefix('\'').and_then(|s| s.strip_suffix('\'')) {
                inner.to_string()
            } else {
                v.to_string()
            },
        );
        match key_norm.as_str() {
            "S3NOMI_ENDPOINT" | "ENDPOINT" => out.endpoint = Some(val_unquoted.trim().to_string()),
            "S3NOMI_REGION" | "REGION" => out.region = Some(val_unquoted.trim().to_string()),
            "S3NOMI_TENANT" | "TENANT" => out.tenant = Some(val_unquoted.trim().to_string()),
            "S3NOMI_BUCKET" | "BUCKET" => out.bucket = Some(val_unquoted.trim().to_string()),
            "S3NOMI_ACCESS_KEY" | "AWS_ACCESS_KEY_ID" | "ACCESS_KEY" => {
                out.access_key = Some(val_unquoted.trim().to_string())
            }
            "S3NOMI_SECRET_KEY" | "AWS_SECRET_ACCESS_KEY" | "SECRET_KEY" => {
                out.secret_key = Some(std::mem::take(&mut *val_unquoted))
            }
            "S3NOMI_PASSPHRASE" | "PASSPHRASE" => {
                // Preserve non-empty passphrase verbatim (never trim leading/trailing spaces).
                out.passphrase = Some(std::mem::take(&mut *val_unquoted));
            }
            _ => {}
        }
    }
    Ok(out)
}

#[cfg(unix)]
struct UnixEchoGuard {
    fd: libc::c_int,
    orig: libc::termios,
}

#[cfg(unix)]
impl UnixEchoGuard {
    fn disable_echo() -> Result<Self, S3nomiError> {
        use std::os::unix::io::AsRawFd;
        let fd = std::io::stdin().as_raw_fd();
        let mut orig: libc::termios = unsafe { std::mem::zeroed() };
        if unsafe { libc::tcgetattr(fd, &mut orig) } != 0 {
            return Err(S3nomiError::internal(format!(
                "Failed reading terminal attributes for secure prompt: {}",
                std::io::Error::last_os_error()
            )));
        }
        let mut no_echo = orig;
        no_echo.c_lflag &= !libc::ECHO;
        if unsafe { libc::tcsetattr(fd, libc::TCSAFLUSH, &no_echo) } != 0 {
            return Err(S3nomiError::internal(format!(
                "Failed disabling terminal echo for secure prompt: {}",
                std::io::Error::last_os_error()
            )));
        }
        Ok(Self { fd, orig })
    }
}

#[cfg(unix)]
impl Drop for UnixEchoGuard {
    fn drop(&mut self) {
        unsafe {
            let _ = libc::tcsetattr(self.fd, libc::TCSAFLUSH, &self.orig);
        }
    }
}

#[cfg(windows)]
mod win_console {
    use rust_lib_s3nomi_app::errors::S3nomiError;

    const STD_INPUT_HANDLE: u32 = 0xFFFF_FFF6; // (DWORD)-10
    const ENABLE_ECHO_INPUT: u32 = 0x0004;

    extern "system" {
        fn GetStdHandle(nStdHandle: u32) -> isize;
        fn GetConsoleMode(hConsoleHandle: isize, lpMode: *mut u32) -> i32;
        fn SetConsoleMode(hConsoleHandle: isize, dwMode: u32) -> i32;
    }

    pub struct WindowsEchoGuard {
        handle: isize,
        orig_mode: u32,
    }

    impl WindowsEchoGuard {
        pub fn disable_echo() -> Result<Self, S3nomiError> {
            let handle = unsafe { GetStdHandle(STD_INPUT_HANDLE) };
            if handle == 0 || handle == -1 {
                return Err(S3nomiError::internal(
                    "Failed obtaining Windows console handle for secure prompt",
                ));
            }
            let mut orig_mode: u32 = 0;
            if unsafe { GetConsoleMode(handle, &mut orig_mode) } == 0 {
                return Err(S3nomiError::internal(
                    "Failed reading Windows console mode for secure prompt",
                ));
            }
            let no_echo = orig_mode & !ENABLE_ECHO_INPUT;
            if unsafe { SetConsoleMode(handle, no_echo) } == 0 {
                return Err(S3nomiError::internal(
                    "Failed disabling Windows console echo for secure prompt",
                ));
            }
            Ok(Self { handle, orig_mode })
        }
    }

    impl Drop for WindowsEchoGuard {
        fn drop(&mut self) {
            unsafe {
                let _ = SetConsoleMode(self.handle, self.orig_mode);
            }
        }
    }
}

/// Prompts interactively on a TTY with terminal echo disabled (`~ECHO` / `~ENABLE_ECHO_INPUT`),
/// restoring terminal state unconditionally on drop and preserving leading/trailing whitespace.
pub fn prompt_secret_tty(prompt: &str) -> Result<Zeroizing<String>, S3nomiError> {
    if !std::io::stdin().is_terminal() {
        return Err(S3nomiError::missing_vault_key(format!(
            "Cannot prompt for secret on non-interactive stdin ({prompt}); pass env/file/stdin flags"
        )));
    }
    eprint!("{prompt}");
    let _ = std::io::stderr().flush();

    #[cfg(unix)]
    let _guard = UnixEchoGuard::disable_echo()?;
    #[cfg(windows)]
    let _guard = win_console::WindowsEchoGuard::disable_echo()?;

    let mut line = Zeroizing::new(String::new());
    let res = std::io::stdin().lock().read_line(&mut line);
    eprintln!();
    res.map_err(|e| S3nomiError::internal(format!("Failed reading secret from TTY: {e}")))?;
    strip_single_trailing_newline(&mut line);
    Ok(line)
}

/// Prompts for explicit yes/no confirmation on interactive TTY (`update` confirmation gate).
pub fn prompt_confirm_tty(prompt: &str) -> Result<bool, S3nomiError> {
    if !std::io::stdin().is_terminal() {
        return Ok(false);
    }
    eprint!("{prompt}");
    let _ = std::io::stderr().flush();
    let mut line = String::new();
    std::io::stdin()
        .lock()
        .read_line(&mut line)
        .map_err(|e| S3nomiError::internal(format!("Failed reading confirmation: {e}")))?;
    let ans = line.trim().to_ascii_lowercase();
    Ok(ans == "y" || ans == "yes")
}

/// Reads stdin line-by-line cleanly when `--secret-key-stdin` and/or `--passphrase-stdin` are set.
struct StdinSecrets {
    secret_key: Option<Zeroizing<String>>,
    passphrase: Option<Zeroizing<String>>,
}

fn read_stdin_secrets(
    want_secret_key: bool,
    want_passphrase: bool,
) -> Result<StdinSecrets, S3nomiError> {
    if !want_secret_key && !want_passphrase {
        return Ok(StdinSecrets {
            secret_key: None,
            passphrase: None,
        });
    }
    let stdin = std::io::stdin();
    let mut lock = stdin.lock();
    let secret_key = if want_secret_key {
        let mut s = Zeroizing::new(String::new());
        let n = lock.read_line(&mut s).map_err(|e| {
            S3nomiError::internal(format!("Failed reading secret key from stdin: {e}"))
        })?;
        if n == 0 {
            return Err(S3nomiError::auth_failed(
                "EOF reached while reading secret key from --secret-key-stdin",
            ));
        }
        strip_single_trailing_newline(&mut s);
        Some(Zeroizing::new(s.trim().to_string()))
    } else {
        None
    };

    let passphrase = if want_passphrase {
        let mut p = Zeroizing::new(String::new());
        let n = lock.read_line(&mut p).map_err(|e| {
            S3nomiError::internal(format!("Failed reading passphrase from stdin: {e}"))
        })?;
        if n == 0 {
            return Err(S3nomiError::missing_vault_key(
                "EOF reached while reading passphrase from --passphrase-stdin",
            ));
        }
        strip_single_trailing_newline(&mut p);
        Some(p)
    } else {
        None
    };

    Ok(StdinSecrets {
        secret_key,
        passphrase,
    })
}

fn env_var_zeroizing(name: &str) -> Option<Zeroizing<String>> {
    std::env::var(name)
        .ok()
        .map(Zeroizing::new)
        .filter(|v| !v.is_empty())
}

/// Applies global transport/proxy/TLS/OOB flags before any network call.
pub fn configure_global_transport(args: &GlobalArgs) -> Result<(), S3nomiError> {
    set_allow_enterprise_os_roots_global(args.allow_enterprise_os_roots);
    if args.allow_enterprise_os_roots {
        eprintln!(
            "WARNING [OpSec]: --allow-enterprise-os-roots enabled; trusting OS root CAs instead of strict WebPKI-only TLS 1.3 X25519MLKEM768"
        );
    }

    let proxy_opt = args
        .proxy
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .or_else(|| {
            std::env::var("S3NOMI_PROXY")
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
        });

    if let Some(ref proxy_url) = proxy_opt {
        set_explicit_proxy_url_global(Some(proxy_url))?;
        let clean_proxy = scrub_diagnostic_inline(proxy_url);
        if args.allow_direct_udp_with_proxy {
            set_privacy_proxy_read_global(false);
            eprintln!(
                "WARNING [OpSec]: --allow-direct-udp-with-proxy is active alongside --proxy '{clean_proxy}'. Direct Autonomi QUIC UDP packets bypass TCP-only SOCKS5/Tor proxies and can leak your host IP!"
            );
        } else {
            set_privacy_proxy_read_global(true);
            eprintln!(
                "WARNING [OpSec]: --proxy '{clean_proxy}' is active — TCP-only SOCKS5/Tor/HTTP proxies cannot tunnel Autonomi QUIC UDP. Direct P2P UDP is suppressed (privacy_proxy_read=true) unless --allow-direct-udp-with-proxy is explicitly passed."
            );
        }
    } else {
        set_explicit_proxy_url_global(None)?;
        set_privacy_proxy_read_global(false);
    }

    Ok(())
}

/// Resolved CLI configuration + secrets before opening a `S3nomiSession`.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct ResolvedCliConfig {
    pub endpoint: String,
    pub region: String,
    pub tenant: String,
    pub default_bucket: String,
    pub access_key: String,
    pub secret_key: String,
    pub passphrase: String,
    pub proxy_active: bool,
    pub force_privacy_proxy_read: bool,
    pub allow_enterprise_os_roots: bool,
    #[zeroize(skip)]
    pub oob_seeds: Vec<String>,
}

impl ResolvedCliConfig {
    pub fn resolve(
        args: &GlobalArgs,
        require_gateway_creds: bool,
        require_passphrase: bool,
    ) -> Result<Self, S3nomiError> {
        let cred_file = match args.credentials_file.as_deref() {
            Some(path) => load_credentials_file(path)?,
            None => LoadedCredentialsFile::default(),
        };

        let endpoint = args
            .endpoint
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .or_else(|| {
                std::env::var("S3NOMI_ENDPOINT")
                    .ok()
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
            })
            .or_else(|| cred_file.endpoint.clone())
            .unwrap_or_else(|| DEFAULT_ENDPOINT.to_string());

        if require_gateway_creds {
            validate_endpoint(&endpoint)?;
        }

        let region = args
            .region
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .or_else(|| {
                std::env::var("S3NOMI_REGION")
                    .ok()
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
            })
            .or_else(|| cred_file.region.clone())
            .unwrap_or_else(|| DEFAULT_REGION.to_string());

        let tenant = args
            .tenant
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .or_else(|| {
                std::env::var("S3NOMI_TENANT")
                    .ok()
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
            })
            .or_else(|| cred_file.tenant.clone())
            .unwrap_or_default();
        if !tenant.is_empty() {
            validate_tenant_name(&tenant)?;
        }

        let default_bucket = args
            .bucket
            .as_deref()
            .map(normalize_bucket_name)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .or_else(|| {
                std::env::var("S3NOMI_BUCKET")
                    .ok()
                    .map(|s| normalize_bucket_name(&s).to_string())
                    .filter(|s| !s.is_empty())
            })
            .or_else(|| {
                cred_file
                    .bucket
                    .as_deref()
                    .map(|s| normalize_bucket_name(s).to_string())
                    .filter(|s| !s.is_empty())
            })
            .unwrap_or_default();
        if !default_bucket.is_empty() {
            validate_bucket_name(&default_bucket)?;
        }

        let access_key = args
            .access_key
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .or_else(|| {
                std::env::var("S3NOMI_ACCESS_KEY")
                    .ok()
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
            })
            .or_else(|| cred_file.access_key.clone())
            .unwrap_or_default();

        let stdin_secrets = read_stdin_secrets(args.secret_key_stdin, args.passphrase_stdin)?;

        let mut secret_key = Zeroizing::new(String::new());
        if let Some(sk) = stdin_secrets.secret_key {
            secret_key = sk;
        } else if let Some(ref var_name) = args.secret_key_env {
            let trimmed_var = var_name.trim();
            if trimmed_var.is_empty() {
                return Err(S3nomiError::auth_failed(
                    "--secret-key-env variable name cannot be empty",
                ));
            }
            secret_key = env_var_zeroizing(trimmed_var).ok_or_else(|| {
                S3nomiError::auth_failed(format!(
                    "Environment variable '{trimmed_var}' specified by --secret-key-env is unset or empty"
                ))
            })?;
        } else if let Some(sk) = env_var_zeroizing("S3NOMI_SECRET_KEY") {
            secret_key = sk;
        } else if let Some(ref sk) = cred_file.secret_key {
            secret_key = Zeroizing::new(sk.clone());
        } else if require_gateway_creds && std::io::stdin().is_terminal() {
            secret_key = prompt_secret_tty("S3 Secret Key: ")?;
        }

        if require_gateway_creds && (access_key.trim().is_empty() || secret_key.trim().is_empty()) {
            return Err(S3nomiError::auth_failed(
                "S3 access key and secret key are required (pass --access-key / S3NOMI_ACCESS_KEY and --secret-key-env / S3NOMI_SECRET_KEY / --secret-key-stdin / --credentials-file)",
            ));
        }

        let mut passphrase = Zeroizing::new(String::new());
        if let Some(p) = stdin_secrets.passphrase {
            passphrase = p;
        } else if let Some(ref pfile) = args.passphrase_file {
            let mut loaded = read_verified_secret_file(pfile, MAX_PASSPHRASE_FILE_BYTES)?;
            strip_single_trailing_newline(&mut loaded);
            passphrase = loaded;
        } else if let Some(ref var_name) = args.passphrase_env {
            let trimmed_var = var_name.trim();
            if trimmed_var.is_empty() {
                return Err(S3nomiError::missing_vault_key(
                    "--passphrase-env variable name cannot be empty",
                ));
            }
            passphrase = env_var_zeroizing(trimmed_var).ok_or_else(|| {
                S3nomiError::missing_vault_key(format!(
                    "Environment variable '{trimmed_var}' specified by --passphrase-env is unset or empty"
                ))
            })?;
        } else if let Some(p) = env_var_zeroizing("S3NOMI_PASSPHRASE") {
            passphrase = p;
        } else if let Some(ref p) = cred_file.passphrase {
            passphrase = Zeroizing::new(p.clone());
        } else if require_passphrase && std::io::stdin().is_terminal() {
            passphrase = prompt_secret_tty("Vault Passphrase: ")?;
        }

        if require_passphrase && passphrase.trim().is_empty() {
            return Err(S3nomiError::missing_vault_key(
                "Vault passphrase is required (pass S3NOMI_PASSPHRASE, --passphrase-env, --passphrase-file, --passphrase-stdin, or --credentials-file)",
            ));
        }

        let proxy_active = args
            .proxy
            .as_deref()
            .is_some_and(|s| !s.trim().is_empty())
            || std::env::var("S3NOMI_PROXY").is_ok_and(|s| !s.trim().is_empty());

        Ok(Self {
            endpoint,
            region,
            tenant,
            default_bucket,
            access_key,
            secret_key: std::mem::take(&mut *secret_key),
            passphrase: std::mem::take(&mut *passphrase),
            proxy_active,
            force_privacy_proxy_read: proxy_active && !args.allow_direct_udp_with_proxy,
            allow_enterprise_os_roots: args.allow_enterprise_os_roots,
            oob_seeds: args.oob_seed.clone(),
        })
    }

    pub fn build_session(&mut self, bucket_override: Option<&str>) -> Result<S3nomiSession, S3nomiError> {
        let bucket = bucket_override
            .map(normalize_bucket_name)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .unwrap_or_else(|| self.default_bucket.clone());
        if !bucket.is_empty() {
            validate_bucket_name(&bucket)?;
        }

        let cfg = ConnectionConfig {
            endpoint: self.endpoint.clone(),
            tenant: self.tenant.clone(),
            bucket,
            access_key: self.access_key.clone(),
            secret_key: std::mem::take(&mut self.secret_key),
            passphrase: std::mem::take(&mut self.passphrase),
        };
        let session = S3nomiSession::new(cfg);
        session.set_allow_enterprise_os_roots(self.allow_enterprise_os_roots);
        if self.force_privacy_proxy_read {
            session.set_privacy_proxy_read(true);
        }
        if !self.oob_seeds.is_empty() {
            session.set_custom_oob_bootstrap_seeds(self.oob_seeds.clone())?;
        }
        Ok(session)
    }

    pub fn build_http_client(&self) -> Result<rust_lib_s3nomi_app::s3_client::S3HttpClient, S3nomiError> {
        validate_endpoint(&self.endpoint)?;
        let mut client = rust_lib_s3nomi_app::s3_client::S3HttpClient::new(
            self.endpoint.clone(),
            self.access_key.clone(),
            self.secret_key.clone(),
        );
        if !self.region.trim().is_empty() {
            client.region = self.region.clone();
        }
        Ok(client)
    }
}

/// Parses `<s3://bucket/key>` or `<key>` (using `default_bucket`), validating both bucket and key.
pub fn parse_s3_target(
    raw: &str,
    default_bucket: Option<&str>,
) -> Result<(String, String), S3nomiError> {
    let trimmed = raw.trim();
    if let Some(rest) = trimmed.strip_prefix("s3://") {
        let Some((raw_bucket, raw_key)) = rest.split_once('/') else {
            return Err(S3nomiError::invalid_object_key(format!(
                "S3 object URI '{raw}' must include '/<key>' (s3://bucket/key)"
            )));
        };
        let bucket = normalize_bucket_name(raw_bucket);
        validate_bucket_name(bucket)?;
        if bucket.is_empty() {
            return Err(S3nomiError::invalid_bucket_name(
                "S3 bucket name in s3:// URI cannot be empty",
            ));
        }
        let key = normalize_object_key(raw_key);
        validate_object_key(key)?;
        if key.is_empty() {
            return Err(S3nomiError::invalid_object_key(
                "Object key cannot be empty",
            ));
        }
        return Ok((bucket.to_string(), key.to_string()));
    }

    let bucket = default_bucket
        .map(normalize_bucket_name)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            S3nomiError::invalid_bucket_name(
                "Target bucket is required (pass s3://bucket/key or --bucket <name>)",
            )
        })?;
    validate_bucket_name(bucket)?;
    let key = normalize_object_key(trimmed);
    validate_object_key(key)?;
    if key.is_empty() {
        return Err(S3nomiError::invalid_object_key(
            "Object key cannot be empty",
        ));
    }
    Ok((bucket.to_string(), key.to_string()))
}

/// Parses an optional `s3://bucket[/prefix]` or `<prefix>` (for `ls`, `sync`).
pub fn parse_s3_bucket_or_prefix(
    raw: Option<&str>,
    default_bucket: Option<&str>,
) -> Result<(String, String), S3nomiError> {
    let Some(raw_str) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        let bucket = default_bucket
            .map(normalize_bucket_name)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                S3nomiError::invalid_bucket_name(
                    "Bucket name is required (pass s3://bucket[/prefix] or --bucket <name>)",
                )
            })?;
        validate_bucket_name(bucket)?;
        return Ok((bucket.to_string(), String::new()));
    };

    if let Some(rest) = raw_str.strip_prefix("s3://") {
        let (raw_bucket, raw_prefix) = match rest.split_once('/') {
            Some((b, p)) => (b, p),
            None => (rest, ""),
        };
        let bucket = normalize_bucket_name(raw_bucket);
        if bucket.is_empty() {
            return Err(S3nomiError::invalid_bucket_name(
                "Bucket name in s3:// URI cannot be empty",
            ));
        }
        validate_bucket_name(bucket)?;
        let prefix = normalize_listing_prefix(raw_prefix);
        if !prefix.is_empty() {
            validate_object_key(&prefix)?;
        }
        return Ok((bucket.to_string(), prefix));
    }

    let bucket = default_bucket
        .map(normalize_bucket_name)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            S3nomiError::invalid_bucket_name(
                "Bucket name is required (pass s3://bucket[/prefix] or --bucket <name>)",
            )
        })?;
    validate_bucket_name(bucket)?;
    let prefix = normalize_listing_prefix(raw_str);
    if !prefix.is_empty() {
        validate_object_key(&prefix)?;
    }
    Ok((bucket.to_string(), prefix))
}

/// Parses an optional `s3://bucket[/]` or bucket name (for `versioning`, `manifest export`, `status`).
pub fn parse_s3_bucket_only(
    raw: Option<&str>,
    default_bucket: Option<&str>,
) -> Result<String, S3nomiError> {
    let Some(raw_str) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        let bucket = default_bucket
            .map(normalize_bucket_name)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                S3nomiError::invalid_bucket_name(
                    "Bucket name is required (pass s3://bucket or --bucket <name>)",
                )
            })?;
        validate_bucket_name(bucket)?;
        return Ok(bucket.to_string());
    };

    let candidate = if let Some(rest) = raw_str.strip_prefix("s3://") {
        let (b, tail) = rest.split_once('/').unwrap_or((rest, ""));
        if !tail.trim_matches('/').is_empty() {
            return Err(S3nomiError::invalid_bucket_name(format!(
                "Expected bucket URI without object key, got '{raw_str}'"
            )));
        }
        b
    } else {
        raw_str
    };
    let clean = normalize_bucket_name(candidate);
    if clean.is_empty() {
        return Err(S3nomiError::invalid_bucket_name(
            "Bucket name cannot be empty",
        ));
    }
    validate_bucket_name(clean)?;
    Ok(clean.to_string())
}

/// Parses a human-friendly TTL string (`3600`, `3600s`, `30m`, `24h`, `7d`, `2w`) into seconds.
pub fn parse_ttl_secs(raw: &str) -> Result<u64, S3nomiError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(S3nomiError::internal("TTL duration cannot be empty"));
    }
    let lower = trimmed.to_ascii_lowercase();
    let (num_str, mult): (&str, u64) = if let Some(n) = lower.strip_suffix('s') {
        (n, 1)
    } else if let Some(n) = lower.strip_suffix('m') {
        (n, 60)
    } else if let Some(n) = lower.strip_suffix('h') {
        (n, 3600)
    } else if let Some(n) = lower.strip_suffix('d') {
        (n, 86_400)
    } else if let Some(n) = lower.strip_suffix('w') {
        (n, 7 * 86_400)
    } else {
        (lower.as_str(), 1)
    };
    let count = num_str.trim().parse::<u64>().map_err(|_| {
        S3nomiError::internal(format!(
            "Invalid TTL duration '{trimmed}' (expected e.g. 24h, 7d, 3600s)"
        ))
    })?;
    let secs = count.checked_mul(mult).ok_or_else(|| {
        S3nomiError::internal(format!("TTL duration '{trimmed}' overflows u64"))
    })?;
    if secs == 0 {
        return Err(S3nomiError::internal("TTL duration must be > 0 seconds"));
    }
    Ok(secs)
}

impl From<VersioningArg> for BucketVersioningMode {
    fn from(arg: VersioningArg) -> Self {
        match arg {
            VersioningArg::Unversioned => BucketVersioningMode::Unversioned,
            VersioningArg::EconomicCoalesced => BucketVersioningMode::EconomicCoalesced,
            VersioningArg::StrictS3 => BucketVersioningMode::StrictS3,
        }
    }
}

pub fn format_versioning_mode(mode: BucketVersioningMode) -> &'static str {
    match mode {
        BucketVersioningMode::Unversioned => "unversioned",
        BucketVersioningMode::EconomicCoalesced => "economic-coalesced",
        BucketVersioningMode::StrictS3 => "strict-s3",
    }
}
