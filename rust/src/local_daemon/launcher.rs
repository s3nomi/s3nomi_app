use super::discovery::DaemonEnvConfig;
use crate::errors::S3nomiError;
#[cfg(not(any(target_arch = "wasm32", target_os = "android", target_os = "ios")))]
use std::path::{Path, PathBuf};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// Zeroize-guarded launch result returned by the local daemon engine before FFI conversion (`30.12`).
#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct DaemonLaunchOutcome {
    pub pid: u32,
    pub port: u16,
    pub endpoint: String,
    pub tenant: String,
    pub bucket: String,
    pub access_key: Zeroizing<String>,
    pub secret_key: Zeroizing<String>,
    pub is_running: bool,
    pub message: String,
}

impl std::fmt::Debug for DaemonLaunchOutcome {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DaemonLaunchOutcome")
            .field("pid", &self.pid)
            .field("port", &self.port)
            .field("endpoint", &self.endpoint)
            .field("tenant", &self.tenant)
            .field("bucket", &self.bucket)
            .field("access_key", &self.access_key.as_str())
            .field("secret_key", &"***REDACTED***")
            .field("is_running", &self.is_running)
            .field("message", &self.message)
            .finish()
    }
}

#[cfg(not(any(target_arch = "wasm32", target_os = "android", target_os = "ios")))]
#[derive(Debug, Clone)]
pub struct ValidatedLaunchRequest {
    pub port: u16,
    pub endpoint: String,
    pub tenant: String,
    pub bucket: String,
    pub srv_dir: PathBuf,
    pub legacy_test_dir: PathBuf,
    pub run_dir: String,
    pub spool_dir: PathBuf,
    pub db_path: PathBuf,
    pub log_path: PathBuf,
    pub pid_path: PathBuf,
    pub env_path: PathBuf,
}

#[cfg(not(any(target_arch = "wasm32", target_os = "android", target_os = "ios")))]
pub struct PreparedSandboxDirs {
    pub had_existing_db: bool,
    pub reused_existing_credentials: Option<(Zeroizing<String>, Zeroizing<String>)>,
}

#[cfg(not(any(target_arch = "wasm32", target_os = "android", target_os = "ios")))]
impl std::fmt::Debug for PreparedSandboxDirs {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PreparedSandboxDirs")
            .field("had_existing_db", &self.had_existing_db)
            .field(
                "reused_existing_credentials",
                &self
                    .reused_existing_credentials
                    .as_ref()
                    .map(|_| "***REDACTED***"),
            )
            .finish()
    }
}

#[cfg(not(any(target_arch = "wasm32", target_os = "android", target_os = "ios")))]
pub struct SpawnedGatewayProcess {
    pub child: std::process::Child,
    pub pid: u32,
}

/// Stage 1 of local daemon startup (`30.12`): validates port, tenant, and RFC 1123 bucket name,
/// resolves sandbox paths under `env.temp_dir`, and rejects symlinked or foreign-owned directories.
#[cfg(not(any(target_arch = "wasm32", target_os = "android", target_os = "ios")))]
pub fn validate_launch_request(
    port: u16,
    tenant: &str,
    bucket: &str,
    env: &DaemonEnvConfig,
) -> Result<ValidatedLaunchRequest, S3nomiError> {
    use super::process_tree::verify_secure_server_dir_meta;
    use crate::s3_utils::{
        validate_bucket_name, validate_tenant_name, DEFAULT_LOCAL_SERVER_BUCKET,
        DEFAULT_LOCAL_SERVER_TENANT,
    };

    if port == 0 {
        return Err(S3nomiError::local_daemon(
            "Invalid port 0: Port must be between 1 and 65535",
        ));
    }

    let tenant_clean = if tenant.trim().is_empty() {
        DEFAULT_LOCAL_SERVER_TENANT.to_string()
    } else {
        tenant.trim().to_string()
    };

    let bucket_clean = if bucket.trim().is_empty() {
        DEFAULT_LOCAL_SERVER_BUCKET.to_string()
    } else {
        bucket.trim().to_string()
    };

    validate_tenant_name(&tenant_clean)?;
    validate_bucket_name(&bucket_clean)?;

    let endpoint = format!("http://127.0.0.1:{port}");
    let srv_dir = env.temp_dir.join(format!("s3nomi_srv_{port}"));
    let legacy_test_dir = env.temp_dir.join(format!("s3nomi_test_{port}"));

    if let Ok(meta) = std::fs::symlink_metadata(&srv_dir) {
        verify_secure_server_dir_meta(&srv_dir, &meta)?;
    }
    if let Ok(meta) = std::fs::symlink_metadata(&legacy_test_dir) {
        verify_secure_server_dir_meta(&legacy_test_dir, &meta)?;
    }

    let run_dir = srv_dir.to_string_lossy().to_string();
    let spool_dir = PathBuf::from(format!("{run_dir}/spool"));
    let db_path = PathBuf::from(format!("{run_dir}/s3nomi.db"));
    let log_path = PathBuf::from(format!("{run_dir}/server.log"));
    let pid_path = PathBuf::from(format!("{run_dir}/server.pid"));
    let env_path = PathBuf::from(format!("{run_dir}/credentials.env"));

    Ok(ValidatedLaunchRequest {
        port,
        endpoint,
        tenant: tenant_clean,
        bucket: bucket_clean,
        srv_dir,
        legacy_test_dir,
        run_dir,
        spool_dir,
        db_path,
        log_path,
        pid_path,
        env_path,
    })
}

/// Checks whether a compatible `s3nomi` daemon is already serving `req.port` with matching
/// tenant and bucket credentials (`s3nomi_srv_{port}` or `s3nomi_test_{port}`).
#[cfg(not(any(target_arch = "wasm32", target_os = "android", target_os = "ios")))]
pub fn try_reuse_running_gateway(
    req: &ValidatedLaunchRequest,
    env: &DaemonEnvConfig,
) -> Result<Option<DaemonLaunchOutcome>, S3nomiError> {
    use super::credentials_env::parse_credentials_env_file_zeroizing;
    use super::discovery::is_local_s3nomi_running_with_env;
    use super::process_tree::read_secure_server_file_to_string;
    #[cfg(unix)]
    use super::process_tree::{is_pid_alive, pid_uses_run_dir};
    use crate::s3_utils::{DEFAULT_LOCAL_SERVER_BUCKET, DEFAULT_LOCAL_SERVER_TENANT};

    if !is_local_s3nomi_running_with_env(req.port, env) {
        return Ok(None);
    }

    let candidate_dirs = [&req.srv_dir, &req.legacy_test_dir];
    let mut access_key = Zeroizing::new(String::new());
    let mut secret_key = Zeroizing::new(String::new());
    let mut active_dir = &req.srv_dir;
    let mut can_reuse = false;
    let mut active_pid_verified = false;
    let mut saw_any_valid_creds = false;

    for cand_dir in candidate_dirs {
        let cand_env = cand_dir.join("credentials.env");
        if let Some(mut parsed) = parse_credentials_env_file_zeroizing(&cand_env) {
            let has_valid_creds = !parsed.access_key.is_empty() && !parsed.secret_key.is_empty();
            if has_valid_creds {
                saw_any_valid_creds = true;
            }
            let effective_env_tenant = if parsed.tenant.is_empty() {
                DEFAULT_LOCAL_SERVER_TENANT
            } else {
                parsed.tenant.as_str()
            };
            let effective_env_bucket = if parsed.bucket.is_empty() {
                DEFAULT_LOCAL_SERVER_BUCKET
            } else {
                parsed.bucket.as_str()
            };
            let matches_target = has_valid_creds
                && effective_env_tenant == req.tenant
                && effective_env_bucket == req.bucket;
            if matches_target {
                let cand_pid: u32 = read_secure_server_file_to_string(&cand_dir.join("server.pid"))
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
                    *access_key = std::mem::take(&mut *parsed.access_key);
                    *secret_key = std::mem::take(&mut *parsed.secret_key);
                    active_dir = cand_dir;
                    can_reuse = true;
                    active_pid_verified = pid_verified;
                    if pid_verified {
                        break;
                    }
                    continue;
                }
            }
        }
    }

    let has_fjall_db = req.srv_dir.join("s3nomi.db").join("version").exists()
        || req
            .legacy_test_dir
            .join("s3nomi.db")
            .join("version")
            .exists();

    if can_reuse {
        let pid: u32 = read_secure_server_file_to_string(&active_dir.join("server.pid"))
            .ok()
            .and_then(|s| s.trim().parse().ok())
            .unwrap_or(0);

        return Ok(Some(DaemonLaunchOutcome {
            pid,
            port: req.port,
            endpoint: req.endpoint.clone(),
            tenant: req.tenant.clone(),
            bucket: req.bucket.clone(),
            access_key,
            secret_key,
            is_running: true,
            message: format!("S3nomi server is already active on port {}", req.port),
        }));
    }

    if !has_fjall_db && !saw_any_valid_creds {
        return Err(S3nomiError::local_daemon(format!(
            "S3nomi server is already active on port {}, but valid AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY were not found in {}",
            req.port,
            req.env_path.display()
        )));
    }

    Ok(None)
}

/// Stage 2 of local daemon startup (`30.12`): terminates stale sandbox daemons holding the
/// Fjall lock, rejects foreign processes occupying `127.0.0.1:{port}`, and prepares `0700`
/// `srv_dir` and `spool/` directories while preserving reusable Fjall DB state.
#[cfg(not(any(target_arch = "wasm32", target_os = "android", target_os = "ios")))]
pub fn prepare_sandbox_dirs(
    req: &ValidatedLaunchRequest,
) -> Result<PreparedSandboxDirs, S3nomiError> {
    use super::credentials_env::parse_credentials_env_file_zeroizing;
    use super::process_tree::ensure_secure_server_dir;
    #[cfg(unix)]
    use super::process_tree::terminate_existing_server_for_dir;
    use crate::s3_utils::{DEFAULT_LOCAL_SERVER_BUCKET, DEFAULT_LOCAL_SERVER_TENANT};

    #[cfg(unix)]
    {
        terminate_existing_server_for_dir(&req.run_dir, &req.pid_path.to_string_lossy());
        if req.legacy_test_dir.exists() {
            let legacy_pid = req.legacy_test_dir.join("server.pid");
            terminate_existing_server_for_dir(
                &req.legacy_test_dir.to_string_lossy(),
                &legacy_pid.to_string_lossy(),
            );
        }
    }

    let bind_probe_addr = std::net::SocketAddr::from(([127, 0, 0, 1], req.port));
    if std::net::TcpStream::connect_timeout(&bind_probe_addr, std::time::Duration::from_millis(150))
        .is_ok()
    {
        return Err(S3nomiError::local_daemon(format!(
            "Port {} is already in use by another process on 127.0.0.1:{}. Choose a different port or stop the existing service.",
            req.port, req.port
        )));
    }

    let had_existing_db = req.db_path.join("version").exists();
    let reused_existing_credentials = if had_existing_db {
        parse_credentials_env_file_zeroizing(&req.env_path).and_then(|mut parsed| {
            let effective_env_tenant = if parsed.tenant.is_empty() {
                DEFAULT_LOCAL_SERVER_TENANT
            } else {
                parsed.tenant.as_str()
            };
            let effective_env_bucket = if parsed.bucket.is_empty() {
                DEFAULT_LOCAL_SERVER_BUCKET
            } else {
                parsed.bucket.as_str()
            };
            if effective_env_tenant == req.tenant && effective_env_bucket == req.bucket {
                Some((
                    Zeroizing::new(std::mem::take(&mut *parsed.access_key)),
                    Zeroizing::new(std::mem::take(&mut *parsed.secret_key)),
                ))
            } else {
                None
            }
        })
    } else {
        None
    };

    if !had_existing_db {
        let _ = std::fs::remove_dir_all(&req.srv_dir);
    } else {
        let _ = std::fs::remove_file(&req.pid_path);
        if reused_existing_credentials.is_none() {
            let _ = std::fs::remove_file(&req.env_path);
        }
    }
    ensure_secure_server_dir(&req.srv_dir)?;
    ensure_secure_server_dir(&req.spool_dir)?;

    Ok(PreparedSandboxDirs {
        had_existing_db,
        reused_existing_credentials,
    })
}

/// Stage 3 of local daemon startup (`30.12`): reuses existing matching `credentials.env` or
/// executes `onboard` (retrying once on clean Fjall state if a prior tenant owned the bucket),
/// parses credentials via [`super::credentials_env::parse_aws_credentials`], and writes `0600` `credentials.env`.
#[cfg(not(any(target_arch = "wasm32", target_os = "android", target_os = "ios")))]
pub fn provision_or_load_credentials(
    req: &ValidatedLaunchRequest,
    onboard_bin: &Path,
    sandbox: PreparedSandboxDirs,
) -> Result<(Zeroizing<String>, Zeroizing<String>), S3nomiError> {
    use super::credentials_env::{format_credentials_env, parse_aws_credentials};
    use super::process_tree::{ensure_secure_server_dir, write_secure_server_file};

    if let Some((existing_ak, existing_sk)) = sandbox.reused_existing_credentials {
        return Ok((existing_ak, existing_sk));
    }

    let run_onboard = || {
        std::process::Command::new(onboard_bin)
            .arg("--db")
            .arg(&req.db_path)
            .arg("--tenant")
            .arg(&req.tenant)
            .arg("--bucket")
            .arg(&req.bucket)
            .arg("--quota-gb")
            .arg("20")
            .output()
    };

    let mut onboard_output = run_onboard()
        .map_err(|e| S3nomiError::local_daemon(format!("Failed to execute onboard: {e}")))?;

    if !onboard_output.status.success() && sandbox.had_existing_db {
        // An existing ephemeral s3nomi.db from a prior tenant can reject onboarding the
        // same default bucket name (QuotaError::BucketOwnedByAnotherTenant). Wipe srv_dir
        // and retry onboarding against a clean Fjall database.
        onboard_output.stdout.zeroize();
        onboard_output.stderr.zeroize();
        let _ = std::fs::remove_dir_all(&req.srv_dir);
        ensure_secure_server_dir(&req.srv_dir)?;
        ensure_secure_server_dir(&req.spool_dir)?;
        onboard_output = run_onboard()
            .map_err(|e| S3nomiError::local_daemon(format!("Failed to execute onboard: {e}")))?;
    }

    if !onboard_output.status.success() {
        onboard_output.stdout.zeroize();
        let err = String::from_utf8_lossy(&onboard_output.stderr).into_owned();
        onboard_output.stderr.zeroize();
        return Err(S3nomiError::local_daemon(format!("Onboard failed: {err}")));
    }

    let parsed = {
        let onboard_stdout = String::from_utf8_lossy(&onboard_output.stdout);
        parse_aws_credentials(&onboard_stdout, true)
    };
    onboard_output.stdout.zeroize();
    onboard_output.stderr.zeroize();

    let Some(mut creds) = parsed else {
        return Err(S3nomiError::local_daemon(
            "Failed to parse onboard credentials: onboard did not output valid AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY",
        ));
    };

    let env_content = format_credentials_env(
        &creds.access_key,
        &creds.secret_key,
        &req.endpoint,
        &req.bucket,
        &req.tenant,
    );
    write_secure_server_file(&req.env_path, env_content.as_bytes())?;

    Ok((
        Zeroizing::new(std::mem::take(&mut *creds.access_key)),
        Zeroizing::new(std::mem::take(&mut *creds.secret_key)),
    ))
}

/// Stage 4 of local daemon startup (`30.12`): opens `0600` `server.log`, spawns `s3nomi --devnet`
/// in its own process group, and persists `server.pid` (reaping the child immediately on failure).
#[cfg(not(any(target_arch = "wasm32", target_os = "android", target_os = "ios")))]
pub fn spawn_gateway_process(
    req: &ValidatedLaunchRequest,
    s3nomi_bin: &Path,
) -> Result<SpawnedGatewayProcess, S3nomiError> {
    use super::process_tree::{
        open_secure_server_file_for_write, rotate_server_log_if_oversized,
        stop_local_s3nomi_gateway, write_secure_server_file,
    };

    let log_display = req.log_path.to_string_lossy();
    // Bound multi-week `--devnet` sandbox log growth (`32.7`): rotate `server.log` ->
    // `server.log.1` (1 backup) when it exceeds `SERVER_LOG_MAX_BYTES` before spawning.
    rotate_server_log_if_oversized(&req.log_path);
    let log_file = open_secure_server_file_for_write(&req.log_path)
        .map_err(|e| e.with_prefix(format!("Failed to create log file {log_display}")))?;
    let log_file_err = log_file
        .try_clone()
        .map_err(|e| S3nomiError::local_daemon(format!("Failed to clone log file handle: {e}")))?;

    let mut cmd = std::process::Command::new(s3nomi_bin);
    cmd.arg("--bind")
        .arg(format!("127.0.0.1:{}", req.port))
        .arg("--db")
        .arg(&req.db_path)
        .arg("--spool-dir")
        .arg(&req.spool_dir)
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

    let mut child = cmd
        .spawn()
        .map_err(|e| S3nomiError::local_daemon(format!("Failed to spawn s3nomi process: {e}")))?;

    let pid = child.id();
    if let Err(e) = write_secure_server_file(&req.pid_path, pid.to_string().as_bytes()) {
        let _ = stop_local_s3nomi_gateway(pid);
        let _ = child.kill();
        let _ = child.wait();
        let pid_display = req.pid_path.to_string_lossy();
        return Err(e.with_prefix(format!("Failed to write PID file {pid_display}")));
    }

    Ok(SpawnedGatewayProcess { child, pid })
}

/// Stage 5 of local daemon startup (`30.12`): polls `/metrics` up to `env.health_retries`,
/// reaps the daemon process tree if it exits prematurely or times out, and spawns a background
/// `wait()` reaper thread once healthy.
#[cfg(not(any(target_arch = "wasm32", target_os = "android", target_os = "ios")))]
pub fn await_gateway_ready_or_reap(
    req: &ValidatedLaunchRequest,
    mut spawned: SpawnedGatewayProcess,
    credentials: (Zeroizing<String>, Zeroizing<String>),
    env: &DaemonEnvConfig,
) -> Result<DaemonLaunchOutcome, S3nomiError> {
    use super::discovery::is_local_s3nomi_running_with_env;
    use super::process_tree::stop_local_s3nomi_gateway;
    #[cfg(unix)]
    use super::process_tree::terminate_existing_server_for_dir;

    let (access_key, secret_key) = credentials;
    let pid = spawned.pid;
    let mut healthy = false;
    let mut exited_early: Option<std::process::ExitStatus> = None;

    for _ in 0..env.health_retries {
        if let Ok(Some(status)) = spawned.child.try_wait() {
            exited_early = Some(status);
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(200));
        if let Ok(Some(status)) = spawned.child.try_wait() {
            exited_early = Some(status);
            break;
        }
        if is_local_s3nomi_running_with_env(req.port, env) {
            if let Ok(Some(status)) = spawned.child.try_wait() {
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
        terminate_existing_server_for_dir(&req.run_dir, &req.pid_path.to_string_lossy());
        let _ = spawned.child.kill();
        let _ = spawned.child.wait();
        let _ = std::fs::remove_file(&req.pid_path);
        let log_display = req.log_path.to_string_lossy();
        if let Some(status) = exited_early {
            return Err(S3nomiError::local_daemon(format!(
                "S3nomi server exited prematurely with status {} on port {}. See log at {}",
                status, req.port, log_display
            )));
        }
        return Err(S3nomiError::local_daemon(format!(
            "S3nomi server failed health check on port {} within 35 seconds. See log at {}",
            req.port, log_display
        )));
    }

    std::thread::spawn(move || {
        let _ = spawned.child.wait();
    });

    Ok(DaemonLaunchOutcome {
        pid,
        port: req.port,
        endpoint: req.endpoint.clone(),
        tenant: req.tenant.clone(),
        bucket: req.bucket.clone(),
        access_key,
        secret_key,
        is_running: true,
        message: format!("S3nomi daemon active on port {} (PID {})", req.port, pid),
    })
}

/// Orchestrates local developer sandbox startup with explicit [`DaemonEnvConfig`].
pub fn start_local_s3nomi_gateway_with_env(
    port: u16,
    tenant: String,
    bucket: String,
    env: &DaemonEnvConfig,
) -> Result<DaemonLaunchOutcome, S3nomiError> {
    #[cfg(target_arch = "wasm32")]
    {
        let _ = (port, tenant, bucket, env);
        return Err(S3nomiError::local_daemon(
            "Local S3nomi server cannot be spawned from a web browser. Connect to a running S3nomi gateway endpoint instead.",
        ));
    }
    #[cfg(any(target_os = "android", target_os = "ios"))]
    {
        let _ = (port, tenant, bucket, env);
        return Err(S3nomiError::local_daemon(
            "Local S3nomi server cannot be spawned on mobile devices (Android/iOS). Connect to a running S3nomi gateway endpoint instead.",
        ));
    }
    #[cfg(not(any(target_arch = "wasm32", target_os = "android", target_os = "ios")))]
    {
        use super::discovery::find_s3nomi_binary_with_env;

        let req = validate_launch_request(port, &tenant, &bucket, env)?;
        if let Some(reused) = try_reuse_running_gateway(&req, env)? {
            return Ok(reused);
        }

        let onboard_bin = find_s3nomi_binary_with_env("onboard", env).ok_or_else(|| {
            #[cfg(windows)]
            {
                S3nomiError::local_daemon(super::discovery::windows_local_daemon_guidance_message(
                    "onboard",
                ))
            }
            #[cfg(not(windows))]
            {
                S3nomiError::local_daemon(
                    "Cannot find 'onboard' binary. Please build s3nomi via: (cd ../s3nomi && cargo build --release)",
                )
            }
        })?;
        let s3nomi_bin = find_s3nomi_binary_with_env("s3nomi", env).ok_or_else(|| {
            #[cfg(windows)]
            {
                S3nomiError::local_daemon(super::discovery::windows_local_daemon_guidance_message(
                    "s3nomi",
                ))
            }
            #[cfg(not(windows))]
            {
                S3nomiError::local_daemon(
                    "Cannot find 's3nomi' binary. Please build s3nomi via: (cd ../s3nomi && cargo build --release)",
                )
            }
        })?;

        let sandbox = prepare_sandbox_dirs(&req)?;
        let credentials = provision_or_load_credentials(&req, &onboard_bin, sandbox)?;
        let spawned = spawn_gateway_process(&req, &s3nomi_bin)?;
        await_gateway_ready_or_reap(&req, spawned, credentials, env)
    }
}
