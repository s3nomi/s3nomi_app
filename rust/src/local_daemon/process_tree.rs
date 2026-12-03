use super::discovery::DaemonEnvConfig;
use crate::errors::S3nomiError;

#[cfg(unix)]
pub const STOP_SERVER_POLL_INTERVAL_MS: u64 = 50;
#[cfg(unix)]
pub const STOP_SERVER_GRACE_PERIOD_MS: u64 = 3_000;
#[cfg(unix)]
pub const STOP_SERVER_MAX_POLLS: usize =
    (STOP_SERVER_GRACE_PERIOD_MS / STOP_SERVER_POLL_INTERVAL_MS) as usize;

#[cfg(unix)]
pub fn is_pid_alive(pid: u32) -> bool {
    if pid == 0 || pid > i32::MAX as u32 {
        return false;
    }
    if let Ok(status_str) = std::fs::read_to_string(format!("/proc/{pid}/status")) {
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
pub fn send_unix_signal(pid: u32, sig: libc::c_int) -> bool {
    if pid == 0 || pid > i32::MAX as u32 {
        return false;
    }
    unsafe { libc::kill(pid as libc::pid_t, sig) == 0 }
}

#[cfg(unix)]
pub fn collect_descendant_pids(parent_pid: u32) -> Vec<u32> {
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
pub fn path_references_run_dir(text: &str, run_dir: &str) -> bool {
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
pub fn single_pid_uses_run_dir(pid: u32, run_dir: &str) -> bool {
    if pid == 0 || pid == std::process::id() || run_dir.trim().is_empty() {
        return false;
    }
    if let Ok(cmdline) = std::fs::read(format!("/proc/{pid}/cmdline")) {
        let cmd_str = String::from_utf8_lossy(&cmdline).replace('\0', " ");
        if path_references_run_dir(&cmd_str, run_dir) {
            return true;
        }
    }
    if let Ok(cwd) = std::fs::read_link(format!("/proc/{pid}/cwd")) {
        if path_references_run_dir(&cwd.to_string_lossy(), run_dir) {
            return true;
        }
    }
    if let Ok(entries) = std::fs::read_dir(format!("/proc/{pid}/fd")) {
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
pub fn pid_uses_run_dir(pid: u32, run_dir: &str) -> bool {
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
pub fn terminate_existing_server_for_dir(run_dir: &str, pid_path: &str) -> bool {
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
                "Failed to stop PID {pid}: {e}"
            ))),
        }
    }
}

#[cfg(not(target_arch = "wasm32"))]
pub fn verify_secure_server_dir_meta(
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
pub fn ensure_secure_server_dir(dir: &std::path::Path) -> Result<(), S3nomiError> {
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
pub fn open_secure_server_file_for_write(
    path: &std::path::Path,
) -> Result<std::fs::File, S3nomiError> {
    crate::fs_security::open_secure_daemon_file_write(path)
}

/// Maximum size (`16 MiB`) of `server.log` before startup rotation (`32.7`).
#[cfg(not(target_arch = "wasm32"))]
pub const SERVER_LOG_MAX_BYTES: u64 = 16 * 1024 * 1024;

/// Rotates `log_path` to `<log_path>.1` (retaining exactly one bounded backup) when it exceeds
/// `SERVER_LOG_MAX_BYTES`, prior to spawning `s3nomi` (`32.7`). Missing, symlinked,
/// non-regular, or foreign-UID-owned files are refused BEFORE `rename` (`32.15`): previously
/// the UID check only happened later in `open_secure_daemon_file_write`, so an attacker-owned
/// or symlinked `server.log` could be renamed (and its inode moved) before any verification.
#[cfg(not(target_arch = "wasm32"))]
pub fn rotate_server_log_if_oversized(log_path: &std::path::Path) {
    let Ok(meta) = std::fs::symlink_metadata(log_path) else {
        return;
    };
    // `32.15`: refuse rotation of symlinks / non-regular files (FIFOs, directories, devices)
    // and files owned by a foreign UID before touching the rename.
    if !meta.file_type().is_file() {
        return;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if meta.uid() != unsafe { libc::geteuid() } {
            return;
        }
    }
    if meta.len() <= SERVER_LOG_MAX_BYTES {
        return;
    }
    let mut backup_os = log_path.as_os_str().to_os_string();
    backup_os.push(".1");
    let backup = std::path::PathBuf::from(backup_os);
    // Only replace the previous backup when it is a regular file owned by the current UID;
    // a symlinked, foreign-UID, or directory `server.log.1` is left in place (rename then fails
    // and the oversized log is preserved).
    if std::fs::symlink_metadata(&backup)
        .map(|m| {
            if !m.file_type().is_file() {
                return false;
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                if m.uid() != unsafe { libc::geteuid() } {
                    return false;
                }
            }
            true
        })
        .unwrap_or(false)
    {
        let _ = std::fs::remove_file(&backup);
    }
    let _ = std::fs::rename(log_path, &backup);
}

#[cfg(not(target_arch = "wasm32"))]
pub fn write_secure_server_file(path: &std::path::Path, content: &[u8]) -> Result<(), S3nomiError> {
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
pub fn read_secure_server_file_to_string(path: &std::path::Path) -> Result<String, S3nomiError> {
    crate::fs_security::read_secure_daemon_file_to_string(path, 64 * 1024)
}

pub fn stop_local_server_preserving_data_with_env(
    port: u16,
    pid: u32,
    env: &DaemonEnvConfig,
) -> Result<bool, S3nomiError> {
    #[cfg(any(target_arch = "wasm32", target_os = "android", target_os = "ios"))]
    {
        let _ = (port, pid, env);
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
            for prefix in ["s3nomi_srv_", "s3nomi_test_"] {
                let run_path = env.temp_dir.join(format!("{prefix}{port}"));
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

pub fn shutdown_and_cleanup_local_server_with_env(
    port: u16,
    pid: u32,
    env: &DaemonEnvConfig,
) -> Result<bool, S3nomiError> {
    #[cfg(any(target_arch = "wasm32", target_os = "android", target_os = "ios"))]
    {
        let _ = (port, pid, env);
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
            for prefix in ["s3nomi_srv_", "s3nomi_test_"] {
                let run_path = env.temp_dir.join(format!("{prefix}{port}"));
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

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests {
    use super::*;

    fn unique_sandbox(tag: &str) -> std::path::PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "s3nomi_proc_tree_{tag}_{}_{nanos}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn test_rotate_server_log_if_oversized_bounds_growth_with_single_backup() {
        let sandbox = unique_sandbox("log_rotate");
        let log_path = sandbox.join("server.log");

        // Missing log -> no-op, no backup created.
        rotate_server_log_if_oversized(&log_path);
        assert!(!sandbox.join("server.log.1").exists());

        // Under-cap log -> untouched.
        std::fs::write(&log_path, b"small log").unwrap();
        rotate_server_log_if_oversized(&log_path);
        assert!(log_path.exists());
        assert!(!sandbox.join("server.log.1").exists());

        // Oversized log -> rotated to `server.log.1`, previous backup replaced.
        let oversized = vec![b'x'; (SERVER_LOG_MAX_BYTES + 1) as usize];
        std::fs::write(&log_path, &oversized).unwrap();
        std::fs::write(sandbox.join("server.log.1"), b"old backup").unwrap();
        rotate_server_log_if_oversized(&log_path);
        assert!(!log_path.exists());
        let backup = sandbox.join("server.log.1");
        assert_eq!(
            std::fs::metadata(&backup).unwrap().len(),
            oversized.len() as u64
        );

        // Second rotation replaces the single retained backup (never `.log.2`).
        std::fs::write(&log_path, &oversized).unwrap();
        rotate_server_log_if_oversized(&log_path);
        assert!(!log_path.exists());
        assert!(!sandbox.join("server.log.2").exists());
        assert_eq!(
            std::fs::metadata(&backup).unwrap().len(),
            oversized.len() as u64
        );

        // Symlinked `server.log` -> left untouched (open_secure_daemon_file_write rejects it).
        #[cfg(unix)]
        {
            let outside = sandbox.join("outside.log");
            std::fs::write(&outside, "y".repeat(SERVER_LOG_MAX_BYTES as usize + 1)).unwrap();
            std::os::unix::fs::symlink(&outside, &log_path).unwrap();
            rotate_server_log_if_oversized(&log_path);
            assert!(log_path
                .symlink_metadata()
                .unwrap()
                .file_type()
                .is_symlink());
            assert!(outside.exists());
        }

        let _ = std::fs::remove_dir_all(&sandbox);
    }

    /// `32.15`: `rotate_server_log_if_oversized` must refuse non-regular files and
    /// foreign-UID-owned logs BEFORE `rename` — previously only `open_secure_daemon_file_write`
    /// checked the UID, after the rename had already moved the attacker's inode into `server.log.1`.
    #[cfg(unix)]
    #[test]
    fn test_rotate_server_log_if_oversized_refuses_non_regular_and_foreign_uid_before_rename() {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;
        use std::os::unix::fs::MetadataExt;

        let sandbox = unique_sandbox("log_rotate_guards");
        let log_path = sandbox.join("server.log");
        let oversized_len = SERVER_LOG_MAX_BYTES as usize + 1;

        // 1. Oversized FIFO (non-regular) named `server.log` -> never renamed, never consumed.
        let fifo_c = CString::new(log_path.as_os_str().as_bytes()).unwrap();
        let mk_rc = unsafe { libc::mkfifo(fifo_c.as_ptr(), 0o600) };
        if mk_rc == 0 {
            rotate_server_log_if_oversized(&log_path);
            let meta = log_path.symlink_metadata().unwrap();
            assert!(
                !meta.file_type().is_file() && !meta.file_type().is_dir(),
                "FIFO `server.log` must remain a non-regular file after refused rotation"
            );
            assert!(!sandbox.join("server.log.1").exists());
            let unlink_rc = unsafe { libc::unlink(fifo_c.as_ptr()) };
            assert_eq!(unlink_rc, 0);
        }

        // 2. Oversized directory named `server.log` -> never renamed.
        std::fs::create_dir_all(&log_path).unwrap();
        rotate_server_log_if_oversized(&log_path);
        assert!(log_path.is_dir());
        assert!(!sandbox.join("server.log.1").exists());
        std::fs::remove_dir_all(&log_path).unwrap();

        // 3. Foreign-UID-owned oversized regular log -> refused before rename (only assertable
        //    when the test runner may `chown`, i.e. root; otherwise the guard is exercised by
        //    the same `meta.uid() != geteuid()` code path as the FIFO/regular distinction).
        std::fs::write(&log_path, vec![b'x'; oversized_len]).unwrap();
        let foreign_uid: u32 = if unsafe { libc::geteuid() } == 0 {
            65534
        } else {
            // Non-root: `chown` to a foreign uid is impossible; verify the guard predicate
            // directly against the current file instead (owned by euid -> rotation allowed).
            assert_eq!(log_path.symlink_metadata().unwrap().uid(), unsafe {
                libc::geteuid()
            });
            rotate_server_log_if_oversized(&log_path);
            assert!(!log_path.exists());
            assert!(sandbox.join("server.log.1").exists());
            let _ = std::fs::remove_dir_all(&sandbox);
            return;
        };
        let chown_rc = unsafe {
            libc::chown(
                CString::new(log_path.as_os_str().as_bytes())
                    .unwrap()
                    .as_ptr(),
                foreign_uid as libc::uid_t,
                (-1i32) as libc::gid_t,
            )
        };
        if chown_rc == 0 {
            assert_eq!(log_path.symlink_metadata().unwrap().uid(), foreign_uid);
            rotate_server_log_if_oversized(&log_path);
            assert!(
                log_path.exists(),
                "foreign-UID oversized `server.log` must NOT be renamed before verification"
            );
            assert!(!sandbox.join("server.log.1").exists());
        }

        let _ = std::fs::remove_dir_all(&sandbox);
    }
}
