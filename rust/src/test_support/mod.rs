//! Shared `#[cfg(test)]` test infrastructure (`30.13`).

pub mod mock_s3;

use std::ops::Deref;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

static NEXT_TEMP_SEQ: AtomicUsize = AtomicUsize::new(1);
static VAULT_EPOCH_GLOBAL_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// Serializes unit tests that mutate process-global persisted vault epoch state or client instance IDs.
pub(crate) fn acquire_vault_epoch_global_test_lock() -> std::sync::MutexGuard<'static, ()> {
    VAULT_EPOCH_GLOBAL_TEST_LOCK
        .lock()
        .unwrap_or_else(|poison| poison.into_inner())
}

/// RAII ephemeral test sandbox directory automatically removed on `Drop` (including panic unwinds).
pub struct TempTestDir(PathBuf);

impl TempTestDir {
    pub fn new(prefix: &str) -> Self {
        let seq = NEXT_TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "s3nomi_{prefix}_{}_{nanos}_{seq}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).expect("create TempTestDir");
        Self(path)
    }

    pub fn path(&self) -> &Path {
        &self.0
    }

    pub fn path_str(&self) -> String {
        self.0.to_string_lossy().to_string()
    }
}

impl Deref for TempTestDir {
    type Target = Path;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl Drop for TempTestDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// RAII guard that removes an arbitrary file or directory path on `Drop` (used when testing
/// FFI boundary helpers that construct `std::env::temp_dir().join("s3nomi_srv_<port>")`).
pub struct TempPathCleanupGuard(PathBuf);

impl TempPathCleanupGuard {
    pub fn new(path: PathBuf) -> Self {
        Self(path)
    }
}

impl Drop for TempPathCleanupGuard {
    fn drop(&mut self) {
        if let Ok(meta) = std::fs::symlink_metadata(&self.0) {
            if meta.is_dir() && !meta.file_type().is_symlink() {
                let _ = std::fs::remove_dir_all(&self.0);
            } else {
                let _ = std::fs::remove_file(&self.0);
            }
        }
    }
}

/// RAII guard that stops and cleans up spawned test child PIDs and local gateway ports on `Drop`
/// so a mid-test assertion panic never leaks background `serve_forever()` or `sleep` processes.
#[cfg(not(target_arch = "wasm32"))]
#[allow(dead_code)]
#[derive(Default)]
pub struct TestProcessCleanupGuard {
    pids: Vec<u32>,
    daemon_ports: Vec<(u16, crate::local_daemon::DaemonEnvConfig)>,
}

#[cfg(not(target_arch = "wasm32"))]
#[allow(dead_code)]
impl TestProcessCleanupGuard {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn track_pid(&mut self, pid: u32) {
        if pid > 0 {
            self.pids.push(pid);
        }
    }

    pub fn track_daemon_port(&mut self, port: u16, env: &crate::local_daemon::DaemonEnvConfig) {
        if port > 0 {
            self.daemon_ports.push((port, env.clone()));
        }
    }
}

#[cfg(not(target_arch = "wasm32"))]
impl Drop for TestProcessCleanupGuard {
    fn drop(&mut self) {
        for (port, env) in self.daemon_ports.drain(..) {
            let pid_file = env
                .temp_dir
                .join(format!("s3nomi_srv_{port}"))
                .join("server.pid");
            if pid_file.exists() {
                let _ =
                    crate::local_daemon::shutdown_and_cleanup_local_server_with_env(port, 0, &env);
            }
        }
        for pid in self.pids.drain(..) {
            #[cfg(unix)]
            if crate::local_daemon::is_pid_alive(pid) {
                let _ = crate::local_daemon::stop_local_s3nomi_gateway(pid);
            }
            #[cfg(not(unix))]
            let _ = crate::local_daemon::stop_local_s3nomi_gateway(pid);
        }
    }
}

/// Writes an executable (`0755`) shell script, closes the write descriptor, and waits briefly so
/// any concurrent `fork()` -> `execve()` window in sibling test threads closes inherited `O_CLOEXEC`
/// descriptors instead of surfacing `ETXTBSY` (`os error 26: Text file busy`).
#[cfg(unix)]
pub fn write_exec_script(path: &Path, content: &str) {
    use std::io::Write;
    use std::os::unix::fs::PermissionsExt;
    {
        let mut file = std::fs::File::create(path).expect("create mock script");
        file.write_all(content.as_bytes())
            .expect("write mock script");
        file.set_permissions(std::fs::Permissions::from_mode(0o755))
            .expect("chmod 0755 mock script");
        let _ = file.sync_all();
    }
    std::thread::sleep(std::time::Duration::from_millis(15));
}

/// Spawns `script_path` with null stdio, retrying transient `ErrorKind::ExecutableFileBusy`
/// (`ETXTBSY`) across concurrent multi-threaded `fork()` windows.
#[cfg(unix)]
pub fn spawn_script_null_stdio(script_path: &Path) -> std::process::Child {
    for attempt in 0..30 {
        match std::process::Command::new(script_path)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
        {
            Ok(child) => return child,
            Err(e) if e.kind() == std::io::ErrorKind::ExecutableFileBusy && attempt < 29 => {
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
            Err(e) => panic!("failed to spawn {}: {e}", script_path.display()),
        }
    }
    unreachable!()
}
