//! Thin `#[frb]` FFI facade for local server orchestration and platform Downloads directory
//! resolution (`30.12`).
//!
//! Delegates cross-platform Downloads path resolution to [`crate::fs_security::downloads_dir`]
//! and local `s3nomi` sandbox management to [`crate::local_daemon`], populating
//! [`crate::local_daemon::DaemonEnvConfig`] from `std::env` exclusively at this boundary.

use crate::errors::S3nomiError;
use crate::local_daemon::{DaemonEnvConfig, DaemonLaunchOutcome};
use zeroize::{Zeroize, ZeroizeOnDrop};

#[cfg(all(test, not(target_arch = "wasm32")))]
#[allow(unused_imports)]
pub(crate) use crate::fs_security::downloads_dir::{
    extract_macos_sandbox_real_home, resolve_android_app_downloads_dir_from_proc,
    resolve_apple_platform_downloads_dir, resolve_desktop_downloads_dir_fallback,
};
#[cfg(all(test, not(target_arch = "wasm32")))]
#[allow(unused_imports)]
pub(crate) use crate::fs_security::normalize_darwin_system_root_path;
#[cfg(test)]
#[allow(unused_imports)]
pub(crate) use crate::fs_security::validate_downloads_dir_path;

#[cfg(all(test, unix, not(any(target_os = "android", target_os = "ios"))))]
#[allow(unused_imports)]
pub(crate) use crate::local_daemon::{
    collect_descendant_pids, is_pid_alive, path_references_run_dir, pid_uses_run_dir,
    single_pid_uses_run_dir, terminate_existing_server_for_dir, STOP_SERVER_GRACE_PERIOD_MS,
};
#[cfg(all(test, not(target_arch = "wasm32")))]
#[allow(unused_imports)]
pub(crate) use crate::local_daemon::{
    ensure_secure_server_dir, read_secure_server_file_to_string, write_secure_server_file,
};
#[cfg(test)]
#[allow(unused_imports)]
pub(crate) use crate::local_daemon::{
    executable_name_candidates_for_ext, find_s3nomi_binary_in_roots,
};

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

impl From<DaemonLaunchOutcome> for LocalServerInfo {
    fn from(mut out: DaemonLaunchOutcome) -> Self {
        Self {
            pid: out.pid,
            port: out.port,
            endpoint: std::mem::take(&mut out.endpoint),
            tenant: std::mem::take(&mut out.tenant),
            bucket: std::mem::take(&mut out.bucket),
            access_key: std::mem::take(&mut *out.access_key),
            secret_key: std::mem::take(&mut *out.secret_key),
            is_running: out.is_running,
            message: std::mem::take(&mut out.message),
        }
    }
}

/// Registers (or clears when `path` is `None`) a host-provided writable Downloads directory,
/// used on mobile platforms such as Android where `dirs::download_dir()` and `$HOME` are unset.
#[flutter_rust_bridge::frb(sync)]
pub fn set_platform_downloads_dir_override(path: Option<String>) -> Result<(), S3nomiError> {
    crate::fs_security::downloads_dir::set_platform_downloads_dir_override(path)
}

#[flutter_rust_bridge::frb(sync)]
pub fn get_platform_downloads_dir() -> String {
    crate::fs_security::downloads_dir::get_platform_downloads_dir()
}

#[flutter_rust_bridge::frb(ignore)]
pub fn find_s3nomi_binary(name: &str) -> Option<std::path::PathBuf> {
    let env = DaemonEnvConfig::from_process_env_for_binary(name);
    crate::local_daemon::find_s3nomi_binary_with_env(name, &env)
}

/// Returns `true` only on desktop targets when both local `onboard` and `s3nomi` executables
/// are present and executable on disk (`false` on Web, Android, and iOS; Item `29.9`, `29.70`).
#[flutter_rust_bridge::frb(sync)]
pub fn are_local_s3nomi_dev_binaries_available() -> bool {
    let env = DaemonEnvConfig::from_process_env();
    crate::local_daemon::are_local_s3nomi_dev_binaries_available_with_env(&env)
}

#[flutter_rust_bridge::frb(sync)]
pub fn is_local_s3nomi_running(port: u16) -> bool {
    let env = DaemonEnvConfig::from_process_env();
    crate::local_daemon::is_local_s3nomi_running_with_env(port, &env)
}

#[flutter_rust_bridge::frb(sync)]
pub fn stop_local_s3nomi_gateway(pid: u32) -> Result<bool, S3nomiError> {
    crate::local_daemon::stop_local_s3nomi_gateway(pid)
}

/// Gracefully stops a spawned local `s3nomi` daemon (polling `SIGTERM` up to 3s for clean Fjall
/// WAL flush and removing only transient `server.pid` files) while **preserving** `s3nomi.db`,
/// `spool/`, `credentials.env`, and `server.log` intact across application restarts (`29.9`, `29.68`).
#[flutter_rust_bridge::frb(sync)]
pub fn stop_local_server_preserving_data(port: u16, pid: u32) -> Result<bool, S3nomiError> {
    let env = DaemonEnvConfig::from_process_env();
    crate::local_daemon::stop_local_server_preserving_data_with_env(port, pid, &env)
}

/// Explicitly stops a local developer sandbox server AND permanently deletes its temporary
/// `s3nomi_srv_{port}` / `s3nomi_test_{port}` directory (`s3nomi.db` and `spool/`).
/// Must ONLY be invoked for explicit ephemeral sandbox resets or test teardown — never on normal app exit (`29.9`).
#[flutter_rust_bridge::frb(sync)]
pub fn shutdown_and_cleanup_local_server(port: u16, pid: u32) -> Result<bool, S3nomiError> {
    let env = DaemonEnvConfig::from_process_env();
    crate::local_daemon::shutdown_and_cleanup_local_server_with_env(port, pid, &env)
}

pub fn start_local_s3nomi_gateway(
    port: u16,
    tenant: String,
    bucket: String,
) -> Result<LocalServerInfo, S3nomiError> {
    let env = DaemonEnvConfig::from_process_env();
    crate::local_daemon::start_local_s3nomi_gateway_with_env(port, tenant, bucket, &env)
        .map(LocalServerInfo::from)
}
