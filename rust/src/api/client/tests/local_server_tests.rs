#![allow(unused_mut, unused_imports)]
use super::*;

#[cfg_attr(not(unix), allow(dead_code))]
const MOCK_PYTHON_S3NOMI_DAEMON: &str = r#"#!/bin/sh
PORT=8080
while [ $# -gt 0 ]; do
  if [ "$1" = "--bind" ]; then
    PORT=$(echo "$2" | cut -d: -f2)
    shift 2
  else
    shift
  fi
done
exec python3 -c "from http.server import HTTPServer, BaseHTTPRequestHandler
import sys
class H(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b's3nomi_spool_max_bytes 50')
    def log_message(self, format, *args):
        pass
HTTPServer(('127.0.0.1', int(sys.argv[1])), H).serve_forever()" "$PORT"
"#;

#[test]
fn test_find_s3nomi_binary_branches() {
    let sandbox = TempTestDir::new("find_bin");

    // Via explicit binary override in DaemonEnvConfig
    let env_sh = DaemonEnvConfig::hermetic(sandbox.path().to_path_buf())
        .with_bin_override("sh_test", "/bin/sh");
    assert!(find_s3nomi_binary_with_env("sh_test", &env_sh).is_some());

    // Override pointing to non-existent path
    let env_missing = DaemonEnvConfig::hermetic(sandbox.path().to_path_buf())
        .with_bin_override("sh_nonexistent", sandbox.join("nonexistent_path_xyz_123"));
    assert!(find_s3nomi_binary_with_env("sh_nonexistent", &env_missing).is_none());

    // Known missing candidate on both FFI wrapper and hermetic config
    assert!(find_s3nomi_binary("completely_missing_nonexistent_binary").is_none());

    // Fake s3nomi workspace root containing executable release binaries
    let fake_s3nomi_root = sandbox.join("s3nomi_repo");
    let rel_dir = fake_s3nomi_root.join("target").join("release");
    std::fs::create_dir_all(&rel_dir).unwrap();
    let s3nomi_bin = rel_dir.join("s3nomi");
    let onboard_bin = rel_dir.join("onboard");
    std::fs::write(&s3nomi_bin, b"#!/bin/sh\nexit 0\n").unwrap();
    std::fs::write(&onboard_bin, b"#!/bin/sh\nexit 0\n").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&s3nomi_bin, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::set_permissions(&onboard_bin, std::fs::Permissions::from_mode(0o755)).unwrap();
    }

    // Disabled via DaemonEnvConfig even when s3nomi_dir contains executable
    let env_disabled = DaemonEnvConfig::hermetic(sandbox.path().to_path_buf())
        .with_s3nomi_dir(Some(fake_s3nomi_root.clone()))
        .with_bin_disabled("s3nomi", true);
    assert!(find_s3nomi_binary_with_env("s3nomi", &env_disabled).is_none());

    // Discovered via s3nomi_dir when enabled
    let env_enabled = DaemonEnvConfig::hermetic(sandbox.path().to_path_buf())
        .with_s3nomi_dir(Some(fake_s3nomi_root));
    let s3nomi_res = find_s3nomi_binary_with_env("s3nomi", &env_enabled);
    let onboard_res = find_s3nomi_binary_with_env("onboard", &env_enabled);
    assert!(s3nomi_res.is_some_and(|p| p.exists()));
    assert!(onboard_res.is_some_and(|p| p.exists()));
}

#[test]
fn test_is_local_s3nomi_running_and_mock_server() {
    // Port 0
    assert!(!is_local_s3nomi_running(0));

    // Closed port
    let closed_port = allocate_ephemeral_port();
    assert!(!is_local_s3nomi_running(closed_port));

    // Mock HTTP server responding with healthy s3nomi metrics
    let healthy_srv = TestS3Server::from_responses([
        MockHttpResponse::http10(200).with_text("s3nomi_spool_max_bytes 10737418240\n")
    ]);
    assert!(is_local_s3nomi_running(healthy_srv.port()));

    // Mock HTTP server responding with non-healthy 404 response
    let unhealthy_srv = TestS3Server::from_responses([MockHttpResponse::http10(404)]);
    assert!(!is_local_s3nomi_running(unhealthy_srv.port()));
}

#[test]
fn test_stop_local_s3nomi_gateway_branches() {
    // PID 0 returns Ok(false)
    assert_eq!(stop_local_s3nomi_gateway(0), Ok(false));

    // Non-existent PID returns Ok(false)
    assert_eq!(stop_local_s3nomi_gateway(9999999), Ok(false));
}

#[test]
fn test_start_local_s3nomi_gateway_validation_and_running_branches() {
    let sandbox = TempTestDir::new("start_gw_branches");
    let base_env = DaemonEnvConfig::hermetic(sandbox.path().to_path_buf());

    // Port 0 error (FFI facade + hermetic engine)
    let err0 = start_local_s3nomi_gateway(0, "t".into(), "b".into());
    assert!(err0.is_err());
    assert!(err0.unwrap_err().contains("Invalid port 0"));

    // Invalid bucket name error
    let err_bucket = start_local_s3nomi_gateway(8080, "t".into(), "__batch__".into());
    assert!(err_bucket.is_err());
    assert!(err_bucket.unwrap_err().contains("reserved"));

    // Server already running branch with TestS3Server + sandbox credentials.env
    let running_srv = TestS3Server::from_responses([
        MockHttpResponse::http10(200).with_text("s3nomi_spool_max_bytes 50\n")
    ]);
    let port = running_srv.port();
    let run_dir = sandbox.join(format!("s3nomi_srv_{port}"));
    std::fs::create_dir_all(&run_dir).unwrap();
    write_secure_server_file(
        &run_dir.join("credentials.env"),
        b"export AWS_ACCESS_KEY_ID=\"AK_MOCK_123\"\nexport AWS_SECRET_ACCESS_KEY=\"SK_MOCK_456\"\nexport UNRELATED=\"IGNORED\"\n",
    )
    .unwrap();
    write_secure_server_file(&run_dir.join("server.pid"), b"12345\n").unwrap();

    let info: LocalServerInfo =
        start_local_s3nomi_gateway_with_env(port, "".into(), "".into(), &base_env)
            .expect("reuse running server")
            .into();
    assert_eq!(info.port, port);
    assert_eq!(info.access_key, "AK_MOCK_123");
    assert_eq!(info.secret_key, "SK_MOCK_456");
    assert_eq!(info.pid, 12345);
    assert!(info.is_running);
    assert_eq!(info.tenant, "dev-tenant");
    assert_eq!(info.bucket, "dev-bucket");
    drop(running_srv);

    // Server already running branch without credentials env file must fail instead of returning fake credentials
    let running_no_creds = TestS3Server::from_responses([
        MockHttpResponse::http10(200).with_text("s3nomi_spool_max_bytes 50\n")
    ]);
    let err_fb = start_local_s3nomi_gateway_with_env(
        running_no_creds.port(),
        "custom-t".into(),
        "custom-b".into(),
        &base_env,
    )
    .unwrap_err();
    assert!(
        err_fb.contains("valid AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY"),
        "Expected missing credentials error, got: {err_fb}"
    );
    drop(running_no_creds);

    // Error branch: missing onboard binary
    let port_unoccupied = allocate_ephemeral_port();
    let env_no_onboard = base_env.clone().with_bin_disabled("onboard", true);
    let err_no_onboard = start_local_s3nomi_gateway_with_env(
        port_unoccupied,
        "valid-tenant".into(),
        "valid-bucket".into(),
        &env_no_onboard,
    )
    .unwrap_err();
    assert!(err_no_onboard.contains("Cannot find 'onboard'"));

    #[cfg(unix)]
    {
        let mock_onboard_ok = sandbox.join("mock_onboard_ok.sh");
        write_exec_script(
            &mock_onboard_ok,
            "#!/bin/sh\necho 'Access Key ID: AK_TEST'\necho 'Secret Key: SK_TEST'\nexit 0\n",
        );

        // Error branch: missing s3nomi binary (while onboard is present)
        let env_no_s3nomi = base_env
            .clone()
            .with_bin_override("onboard", &mock_onboard_ok)
            .with_bin_disabled("s3nomi", true);
        let err_no_s3nomi = start_local_s3nomi_gateway_with_env(
            allocate_ephemeral_port(),
            "valid-tenant".into(),
            "valid-bucket".into(),
            &env_no_s3nomi,
        )
        .unwrap_err();
        assert!(err_no_s3nomi.contains("Cannot find 's3nomi'"));

        // Error branch: onboard process fails
        let mock_onboard_fail = sandbox.join("mock_onboard_fail.sh");
        let mock_s3nomi_hang = sandbox.join("mock_s3nomi_hang.sh");
        write_exec_script(&mock_onboard_fail, "#!/bin/sh\nexit 1\n");
        write_exec_script(&mock_s3nomi_hang, "#!/bin/sh\nsleep 10\n");

        let env_onboard_fail = base_env
            .clone()
            .with_bin_override("onboard", &mock_onboard_fail)
            .with_bin_override("s3nomi", &mock_s3nomi_hang);
        let err_onboard_fail = start_local_s3nomi_gateway_with_env(
            allocate_ephemeral_port(),
            "valid-tenant".into(),
            "valid-bucket".into(),
            &env_onboard_fail,
        )
        .unwrap_err();
        assert!(err_onboard_fail.contains("Onboard failed"));

        // Error branch: onboard outputs invalid credentials
        let mock_onboard_nokeys = sandbox.join("mock_onboard_nokeys.sh");
        write_exec_script(&mock_onboard_nokeys, "#!/bin/sh\necho 'no keys'\nexit 0\n");
        let env_nokeys = base_env
            .clone()
            .with_bin_override("onboard", &mock_onboard_nokeys)
            .with_bin_override("s3nomi", &mock_s3nomi_hang);
        let err_nokeys = start_local_s3nomi_gateway_with_env(
            allocate_ephemeral_port(),
            "valid-tenant".into(),
            "valid-bucket".into(),
            &env_nokeys,
        )
        .unwrap_err();
        assert!(err_nokeys.contains("Failed to parse onboard credentials"));

        // Error branch: server health check timeout (`with_health_retries(1)`)
        let env_timeout = base_env
            .clone()
            .with_bin_override("onboard", &mock_onboard_ok)
            .with_bin_override("s3nomi", &mock_s3nomi_hang)
            .with_health_retries(1);
        let err_timeout = start_local_s3nomi_gateway_with_env(
            allocate_ephemeral_port(),
            "valid-tenant".into(),
            "valid-bucket".into(),
            &env_timeout,
        )
        .unwrap_err();
        assert!(err_timeout.contains("failed health check"));

        // Error branch: onboard fails to execute (directory instead of executable binary)
        let non_exec_dir = sandbox.join("dir_not_binary");
        std::fs::create_dir_all(&non_exec_dir).unwrap();
        let env_onboard_exec = base_env
            .clone()
            .with_bin_override("onboard", &non_exec_dir)
            .with_bin_override("s3nomi", &mock_s3nomi_hang);
        let err_onboard_exec = start_local_s3nomi_gateway_with_env(
            allocate_ephemeral_port(),
            "valid-tenant".into(),
            "valid-bucket".into(),
            &env_onboard_exec,
        )
        .unwrap_err();
        assert!(err_onboard_exec.contains("Failed to execute onboard"));

        // Error branch: s3nomi fails to spawn (directory instead of executable binary)
        let env_spawn_fail = base_env
            .clone()
            .with_bin_override("onboard", &mock_onboard_ok)
            .with_bin_override("s3nomi", &non_exec_dir);
        let err_spawn = start_local_s3nomi_gateway_with_env(
            allocate_ephemeral_port(),
            "valid-tenant".into(),
            "valid-bucket".into(),
            &env_spawn_fail,
        )
        .unwrap_err();
        assert!(err_spawn.contains("Failed to spawn s3nomi process"));

        // Full spawn and health poll success branch
        let mock_onboard_good = sandbox.join("mock_onboard_good.sh");
        let mock_s3nomi_good = sandbox.join("mock_s3nomi_good.sh");
        write_exec_script(
            &mock_onboard_good,
            "#!/bin/sh\necho 'Other Header: Ignored Info'\necho 'Access Key ID: AK_UNIT_123'\necho 'Secret Key: SK_UNIT_456'\nexit 0\n",
        );
        write_exec_script(&mock_s3nomi_good, MOCK_PYTHON_S3NOMI_DAEMON);

        let port_live = allocate_ephemeral_port();
        let env_live = base_env
            .clone()
            .with_bin_override("onboard", &mock_onboard_good)
            .with_bin_override("s3nomi", &mock_s3nomi_good);
        let mut proc_guard = TestProcessCleanupGuard::new();
        proc_guard.track_daemon_port(port_live, &env_live);
        let live_info: LocalServerInfo = start_local_s3nomi_gateway_with_env(
            port_live,
            "live-unit-tenant".into(),
            "live-unit-bucket".into(),
            &env_live,
        )
        .expect("live spawn should succeed")
        .into();
        proc_guard.track_pid(live_info.pid);

        assert_eq!(live_info.port, port_live);
        assert_eq!(live_info.tenant, "live-unit-tenant");
        assert_eq!(live_info.bucket, "live-unit-bucket");
        assert_eq!(live_info.access_key, "AK_UNIT_123");
        assert_eq!(live_info.secret_key, "SK_UNIT_456");
        assert!(live_info.is_running);
        assert!(is_local_s3nomi_running_with_env(port_live, &env_live));

        let stop_res = stop_local_s3nomi_gateway(live_info.pid);
        assert_eq!(stop_res, Ok(true));
        let _ = shutdown_and_cleanup_local_server_with_env(port_live, live_info.pid, &env_live);
    }
}

#[test]
fn test_shutdown_and_cleanup_server_and_session() {
    let sandbox = TempTestDir::new("shutdown_cleanup");
    let env = DaemonEnvConfig::hermetic(sandbox.path().to_path_buf());

    // 1. Port 0, PID 0 returns Ok(false)
    assert_eq!(shutdown_and_cleanup_local_server(0, 0), Ok(false));

    // 2. Port > 0, non-existent directory inside hermetic sandbox
    let absent_port = next_unique_synthetic_port();
    assert_eq!(
        shutdown_and_cleanup_local_server_with_env(absent_port, 0, &env),
        Ok(true)
    );

    // 3. Port > 0, existing run dir and db file inside hermetic sandbox
    let port = next_unique_synthetic_port();
    let run_dir = sandbox.join(format!("s3nomi_srv_{port}"));
    std::fs::create_dir_all(&run_dir).unwrap();
    let db_file = run_dir.join("s3nomi.db");
    std::fs::write(&db_file, b"fjall dummy database content").unwrap();
    assert!(db_file.exists());

    let res = shutdown_and_cleanup_local_server_with_env(port, 0, &env);
    assert_eq!(res, Ok(true));
    assert!(!run_dir.exists());

    // 4. PID > 0 (dummy non-existent process pid)
    let _ = shutdown_and_cleanup_local_server_with_env(next_unique_synthetic_port(), 9999998, &env);

    // 5. S3nomiSession spawned server tracking and cleanup (exercises FFI boundary with unique port)
    let mut session = S3nomiSession::new(ConnectionConfig::default_config());
    assert!(session.get_spawned_server().is_none());
    assert!(!session.shutdown_and_cleanup_server());

    let port_session = next_unique_synthetic_port();
    let session_dir = std::env::temp_dir().join(format!("s3nomi_srv_{port_session}"));
    let _session_dir_guard = TempPathCleanupGuard::new(session_dir.clone());
    let _ = std::fs::remove_dir_all(&session_dir);
    std::fs::create_dir_all(&session_dir).unwrap();
    std::fs::write(session_dir.join("s3nomi.db"), b"database").unwrap();

    let info = LocalServerInfo {
        pid: 0,
        port: port_session,
        endpoint: format!("http://127.0.0.1:{port_session}"),
        tenant: "test-tenant".to_string(),
        bucket: "test-vault".to_string(),
        access_key: "test-ak".to_string(),
        secret_key: "test-sk".to_string(),
        is_running: true,
        message: "running".to_string(),
    };

    session.set_spawned_server(Some(info.clone()));
    assert_eq!(session.get_spawned_server(), Some(info));
    assert!(session.shutdown_and_cleanup_server());
    assert!(session.get_spawned_server().is_none());
    assert!(!session_dir.exists());
    assert!(!session.shutdown_and_cleanup_server());
}

#[test]
fn test_server_helpers_edge_cases() {
    assert!(!is_local_s3nomi_running(0));
    assert!(!is_local_s3nomi_running(allocate_ephemeral_port()));
    assert!(!stop_local_s3nomi_gateway(0).unwrap());
}

#[test]
#[cfg(unix)]
fn test_start_local_s3nomi_gateway_terminates_existing_fjall_lock_holder_before_onboard() {
    let sandbox = TempTestDir::new("fjall_lock_holder");
    let port = allocate_ephemeral_port();

    let run_dir = sandbox.join(format!("s3nomi_srv_{port}"));
    let db_dir = run_dir.join("s3nomi.db");
    let spool_dir = run_dir.join("spool");
    let pid_file = run_dir.join("server.pid");
    let lock_holder_pid_file = sandbox.join("lock_holder.pid");
    std::fs::create_dir_all(&db_dir).unwrap();
    std::fs::create_dir_all(&spool_dir).unwrap();
    std::fs::write(db_dir.join("version"), b"2").unwrap();

    // Spawn a background process referencing run_dir (simulating an existing s3nomi daemon
    // holding the Fjall lock on s3nomi_srv_{port}/s3nomi.db before HTTP metrics are ready).
    let mut stale_child = std::process::Command::new("sh")
        .arg("-c")
        .arg(format!("sleep 30 # --db {}", db_dir.display()))
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap();
    let stale_pid = stale_child.id();
    let mut proc_guard = TestProcessCleanupGuard::new();
    proc_guard.track_pid(stale_pid);
    write_secure_server_file(&pid_file, format!("{stale_pid}\n").as_bytes()).unwrap();
    std::fs::write(&lock_holder_pid_file, format!("{stale_pid}\n")).unwrap();
    std::thread::spawn(move || {
        let _ = stale_child.wait();
    });
    assert!(is_pid_alive(stale_pid));

    let mock_onboard = sandbox.join("mock_onboard_fjall.sh");
    let mock_s3nomi = sandbox.join("mock_s3nomi_fjall.sh");

    write_exec_script(
        &mock_onboard,
        &format!(
            "#!/bin/sh\n\
             if [ -f \"{lock_pid}\" ]; then\n\
               OLD_PID=$(cat \"{lock_pid}\")\n\
               if [ -n \"$OLD_PID\" ] && kill -0 \"$OLD_PID\" 2>/dev/null; then\n\
                 echo \"Fjall database lock held by running s3nomi PID $OLD_PID\" >&2\n\
                 exit 1\n\
               fi\n\
             fi\n\
             TENANT=\"dev-tenant\"\n\
             while [ $# -gt 0 ]; do\n\
               if [ \"$1\" = \"--tenant\" ]; then\n\
                 TENANT=\"$2\"\n\
                 shift 2\n\
               elif [ \"$1\" = \"--db\" ]; then\n\
                 mkdir -p \"$2\"\n\
                 echo 2 > \"$2/version\"\n\
                 shift 2\n\
               else\n\
                 shift\n\
               fi\n\
             done\n\
             echo \"Access Key ID: AK_${{TENANT}}\"\n\
             echo \"Secret Key: SK_${{TENANT}}\"\n\
             exit 0\n",
            lock_pid = lock_holder_pid_file.display()
        ),
    );
    write_exec_script(&mock_s3nomi, MOCK_PYTHON_S3NOMI_DAEMON);

    let env = DaemonEnvConfig::hermetic(sandbox.path().to_path_buf())
        .with_bin_override("onboard", &mock_onboard)
        .with_bin_override("s3nomi", &mock_s3nomi);
    proc_guard.track_daemon_port(port, &env);

    // 1. start_local_s3nomi_gateway_with_env must terminate stale_pid BEFORE running mock_onboard
    let info1: LocalServerInfo =
        start_local_s3nomi_gateway_with_env(port, "tenant_one".into(), "bucket_one".into(), &env)
            .expect("must stop existing Fjall lock holder before onboard")
            .into();
    proc_guard.track_pid(info1.pid);
    assert!(!is_pid_alive(stale_pid));
    assert_eq!(info1.access_key, "AK_tenant_one");
    assert_eq!(info1.secret_key, "SK_tenant_one");
    assert!(is_pid_alive(info1.pid));

    // 2. Calling again with the same tenant & bucket reuses the running server
    let info_same: LocalServerInfo =
        start_local_s3nomi_gateway_with_env(port, "tenant_one".into(), "bucket_one".into(), &env)
            .expect("same tenant/bucket should reuse running server")
            .into();
    assert_eq!(info_same.pid, info1.pid);
    assert_eq!(info_same.access_key, "AK_tenant_one");

    // 3. Calling with a new tenant stops info1.pid (releasing Fjall lock), re-onboards, and spawns new daemon
    std::fs::write(&lock_holder_pid_file, format!("{}\n", info1.pid)).unwrap();
    let info2: LocalServerInfo =
        start_local_s3nomi_gateway_with_env(port, "tenant_two".into(), "bucket_two".into(), &env)
            .expect("re-onboarding a new tenant on the same port must stop previous daemon")
            .into();
    proc_guard.track_pid(info2.pid);
    assert!(!is_pid_alive(info1.pid));
    assert_eq!(info2.access_key, "AK_tenant_two");
    assert_eq!(info2.secret_key, "SK_tenant_two");
    assert!(is_pid_alive(info2.pid));

    // 4. shutdown_and_cleanup_local_server_with_env with pid == 0 still terminates info2.pid via server.pid/run_dir
    assert_eq!(
        shutdown_and_cleanup_local_server_with_env(port, 0, &env),
        Ok(true)
    );
    assert!(!is_pid_alive(info2.pid));
    assert!(!run_dir.exists());
}

#[test]
fn test_pid_uses_run_dir_boundary_and_unrelated_s3nomi_rejection() {
    #[cfg(unix)]
    {
        assert!(path_references_run_dir(
            "s3nomi --db /tmp/s3nomi_srv_900/s3nomi.db",
            "/tmp/s3nomi_srv_900"
        ));
        assert!(path_references_run_dir(
            "s3nomi --db=/tmp/s3nomi_srv_900/s3nomi.db",
            "/tmp/s3nomi_srv_900"
        ));
        assert!(path_references_run_dir(
            "s3nomi \"/tmp/s3nomi_srv_900\"",
            "/tmp/s3nomi_srv_900"
        ));
        assert!(!path_references_run_dir(
            "s3nomi --db /tmp/s3nomi_srv_9000/s3nomi.db",
            "/tmp/s3nomi_srv_900"
        ));
        assert!(!path_references_run_dir(
            "s3nomi --bind 127.0.0.1:9000",
            "/tmp/s3nomi_srv_900"
        ));

        let sandbox = TempTestDir::new("pid_run_dir_boundary");
        let dir_short = sandbox.join("s3nomi_srv_5910");
        let dir_long = sandbox.join("s3nomi_srv_59100");
        ensure_secure_server_dir(&dir_short).unwrap();
        ensure_secure_server_dir(&dir_long).unwrap();

        // Spawn an unrelated process whose command line contains both "s3nomi" and the prefix-colliding dir_long
        let mut unrelated_child = std::process::Command::new("sh")
            .arg("-c")
            .arg(format!(
                "sleep 30 # s3nomi --db {}/s3nomi.db",
                dir_long.display()
            ))
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .unwrap();
        let unrelated_pid = unrelated_child.id();
        let mut proc_guard = TestProcessCleanupGuard::new();
        proc_guard.track_pid(unrelated_pid);

        let short_run_dir = dir_short.to_string_lossy().to_string();
        let short_pid_path = dir_short.join("server.pid");
        write_secure_server_file(&short_pid_path, format!("{unrelated_pid}\n").as_bytes()).unwrap();

        assert!(
            !pid_uses_run_dir(unrelated_pid, &short_run_dir),
            "Unrelated s3nomi process on prefix-colliding port 59100 must not match 5910"
        );
        assert!(
            !terminate_existing_server_for_dir(&short_run_dir, &short_pid_path.to_string_lossy()),
            "terminate_existing_server_for_dir must not kill unrelated PID"
        );
        assert!(
            is_pid_alive(unrelated_pid),
            "Unrelated s3nomi process must remain alive"
        );

        let _ = unrelated_child.kill();
        let _ = unrelated_child.wait();
    }
}

#[test]
#[cfg(unix)]
fn test_start_local_s3nomi_gateway_reuses_credentials_env_on_stopped_restart() {
    let sandbox = TempTestDir::new("reuse_creds_restart");
    let port = allocate_ephemeral_port();
    let count_file = sandbox.join("onboard_count.txt");
    let mock_onboard = sandbox.join("mock_onboard_reuse.sh");
    let mock_s3nomi = sandbox.join("mock_s3nomi_reuse.sh");

    write_exec_script(
        &mock_onboard,
        &format!(
            "#!/bin/sh\n\
             COUNT=0\n\
             if [ -f \"{cnt}\" ]; then COUNT=$(cat \"{cnt}\"); fi\n\
             COUNT=$((COUNT + 1))\n\
             echo \"$COUNT\" > \"{cnt}\"\n\
             while [ $# -gt 0 ]; do\n\
               if [ \"$1\" = \"--db\" ]; then\n\
                 mkdir -p \"$2\"\n\
                 echo 2 > \"$2/version\"\n\
                 shift 2\n\
               else\n\
                 shift\n\
               fi\n\
             done\n\
             echo \"Access Key ID: AK_RUN_${{COUNT}}\"\n\
             echo \"Secret Key: SK_RUN_${{COUNT}}\"\n\
             exit 0\n",
            cnt = count_file.display()
        ),
    );
    write_exec_script(&mock_s3nomi, MOCK_PYTHON_S3NOMI_DAEMON);

    let env = DaemonEnvConfig::hermetic(sandbox.path().to_path_buf())
        .with_bin_override("onboard", &mock_onboard)
        .with_bin_override("s3nomi", &mock_s3nomi);
    let mut proc_guard = TestProcessCleanupGuard::new();
    proc_guard.track_daemon_port(port, &env);

    let info1: LocalServerInfo = start_local_s3nomi_gateway_with_env(
        port,
        "persist-tenant".into(),
        "persist-bucket".into(),
        &env,
    )
    .expect("first start should onboard and start server")
    .into();
    proc_guard.track_pid(info1.pid);
    assert_eq!(info1.access_key, "AK_RUN_1");
    assert_eq!(info1.secret_key, "SK_RUN_1");
    assert_eq!(std::fs::read_to_string(&count_file).unwrap().trim(), "1");

    // Stop the daemon while leaving s3nomi.db/version and credentials.env intact
    assert!(stop_local_s3nomi_gateway(info1.pid).unwrap());
    assert!(!is_local_s3nomi_running_with_env(port, &env));

    // Restarting with the same tenant & bucket must reuse credentials.env without re-running onboard
    let info2: LocalServerInfo = start_local_s3nomi_gateway_with_env(
        port,
        "persist-tenant".into(),
        "persist-bucket".into(),
        &env,
    )
    .expect("second start should reuse credentials.env without re-onboarding")
    .into();
    proc_guard.track_pid(info2.pid);
    assert_eq!(info2.access_key, "AK_RUN_1");
    assert_eq!(info2.secret_key, "SK_RUN_1");
    assert_eq!(
        std::fs::read_to_string(&count_file).unwrap().trim(),
        "1",
        "onboard must not be re-executed when s3nomi.db and matching credentials.env exist"
    );

    let _ = shutdown_and_cleanup_local_server_with_env(port, info2.pid, &env);
}

#[test]
#[cfg(unix)]
fn test_server_orphan_cleanup_on_health_failure_and_set_spawned_server_replacement() {
    let sandbox = TempTestDir::new("orphan_cleanup");

    // 0. Guard branches in collect_descendant_pids and single_pid_uses_run_dir
    assert!(collect_descendant_pids(0).is_empty());
    assert!(collect_descendant_pids(std::process::id()).is_empty());
    assert!(!pid_uses_run_dir(0, "/tmp/s3nomi_srv_test"));
    assert!(!pid_uses_run_dir(
        std::process::id(),
        "/tmp/s3nomi_srv_test"
    ));
    assert!(!pid_uses_run_dir(1, "   "));

    // Verify pid_uses_run_dir detects descendant process holding run_dir when parent cmdline does not
    let wrapper_script = sandbox.join("parent_wrapper_desc_test.sh");
    let unique_run_dir = sandbox.join("desc_only_run_dir_tag_991");
    let unique_run_dir_str = unique_run_dir.to_string_lossy().to_string();
    write_exec_script(
        &wrapper_script,
        &format!("#!/bin/sh\nsh -c 'sleep 30 # {unique_run_dir_str}' &\nwait\n"),
    );
    let mut wrapper_child = spawn_script_null_stdio(&wrapper_script);
    let wrapper_pid = wrapper_child.id();
    let mut proc_guard = TestProcessCleanupGuard::new();
    proc_guard.track_pid(wrapper_pid);
    std::thread::spawn(move || {
        let _ = wrapper_child.wait();
    });
    for _ in 0..20 {
        if !collect_descendant_pids(wrapper_pid).is_empty() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(25));
    }
    assert!(!single_pid_uses_run_dir(wrapper_pid, &unique_run_dir_str));
    assert!(pid_uses_run_dir(wrapper_pid, &unique_run_dir_str));
    assert_eq!(stop_local_s3nomi_gateway(wrapper_pid), Ok(true));
    assert!(!is_pid_alive(wrapper_pid));

    // 1. Health-check failure must kill & reap both the spawned s3nomi child process
    //    AND any child/descendant processes (e.g. anvil / antnode) it spawned.
    let port_fail = allocate_ephemeral_port();
    let daemon_pid_file = sandbox.join("orphan_daemon.pid");
    let anvil_pid_file = sandbox.join("orphan_anvil.pid");
    let mock_onboard = sandbox.join("mock_onboard_orphan.sh");
    let mock_s3nomi_fail = sandbox.join("mock_s3nomi_orphan.sh");

    write_exec_script(
        &mock_onboard,
        "#!/bin/sh\necho 'export AWS_ACCESS_KEY_ID=\"AK_ORPHAN\"'\necho 'export AWS_SECRET_ACCESS_KEY=\"SK_ORPHAN\"'\nexit 0\n",
    );
    write_exec_script(
        &mock_s3nomi_fail,
        &format!(
            "#!/bin/sh\n\
             echo $$ > \"{daemon_pid}\"\n\
             sleep 60 &\n\
             ANVIL_PID=$!\n\
             echo $ANVIL_PID > \"{anvil_pid}\"\n\
             wait $ANVIL_PID\n",
            daemon_pid = daemon_pid_file.display(),
            anvil_pid = anvil_pid_file.display(),
        ),
    );

    let env_orphan = DaemonEnvConfig::hermetic(sandbox.path().to_path_buf())
        .with_bin_override("onboard", &mock_onboard)
        .with_bin_override("s3nomi", &mock_s3nomi_fail)
        .with_health_retries(2);

    let res = start_local_s3nomi_gateway_with_env(
        port_fail,
        "orphan-tenant".into(),
        "orphan-bucket".into(),
        &env_orphan,
    );
    assert!(res.is_err());
    assert!(res.unwrap_err().contains("failed health check"));

    let daemon_pid: u32 = std::fs::read_to_string(&daemon_pid_file)
        .expect("daemon pid file must be written")
        .trim()
        .parse()
        .unwrap();
    let anvil_pid: u32 = std::fs::read_to_string(&anvil_pid_file)
        .expect("anvil child pid file must be written")
        .trim()
        .parse()
        .unwrap();

    assert!(
        !is_pid_alive(daemon_pid),
        "spawned s3nomi daemon PID {daemon_pid} must be killed and reaped on health-check failure"
    );
    assert!(
        !is_pid_alive(anvil_pid),
        "spawned child (anvil) PID {anvil_pid} must not be orphaned on health-check failure"
    );
    let fail_run_dir = sandbox.join(format!("s3nomi_srv_{port_fail}"));
    assert!(
        !fail_run_dir.join("server.pid").exists(),
        "stale server.pid must be removed on health-check failure"
    );

    // 2. S3nomiSession::set_spawned_server must stop previously tracked server when PID or port differs
    let port1 = next_unique_synthetic_port();
    let port2 = next_unique_synthetic_port();

    let dir1 = std::env::temp_dir().join(format!("s3nomi_srv_{port1}"));
    let dir2 = std::env::temp_dir().join(format!("s3nomi_srv_{port2}"));
    let _dir1_guard = TempPathCleanupGuard::new(dir1.clone());
    let _dir2_guard = TempPathCleanupGuard::new(dir2.clone());
    let _ = std::fs::remove_dir_all(&dir1);
    let _ = std::fs::remove_dir_all(&dir2);
    std::fs::create_dir_all(&dir1).unwrap();
    std::fs::create_dir_all(&dir2).unwrap();
    std::fs::write(dir1.join("s3nomi.db"), b"db1").unwrap();
    std::fs::write(dir2.join("s3nomi.db"), b"db2").unwrap();

    let mut spawn_dummy_daemon = |tag_dir: &std::path::Path| -> u32 {
        let mut child = std::process::Command::new("sh")
            .arg("-c")
            .arg(format!("sleep 60 # --db {}", tag_dir.display()))
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .unwrap();
        let pid = child.id();
        proc_guard.track_pid(pid);
        std::thread::spawn(move || {
            let _ = child.wait();
        });
        pid
    };

    let pid1 = spawn_dummy_daemon(&dir1);
    assert!(is_pid_alive(pid1));

    let mut session = S3nomiSession::new(ConnectionConfig::default_config());
    let info1 = LocalServerInfo {
        pid: pid1,
        port: port1,
        endpoint: format!("http://127.0.0.1:{port1}"),
        tenant: "t1".into(),
        bucket: "b1".into(),
        access_key: "ak1".into(),
        secret_key: "sk1".into(),
        is_running: true,
        message: "srv1".into(),
    };
    session.set_spawned_server(Some(info1.clone()));
    assert!(is_pid_alive(pid1));

    // 2a. Setting identical (port1, pid1) must keep pid1 alive and dir1 intact
    session.set_spawned_server(Some(info1.clone()));
    assert!(is_pid_alive(pid1));
    assert!(dir1.exists());

    // 2b. Setting a new PID on the SAME port (port1, pid2) must stop pid1 while keeping pid2 alive and dir1 intact
    let pid2 = spawn_dummy_daemon(&dir1);
    assert!(is_pid_alive(pid2));
    let mut info1_respawned = info1.clone();
    info1_respawned.pid = pid2;
    session.set_spawned_server(Some(info1_respawned));
    assert!(
        !is_pid_alive(pid1),
        "previous PID {pid1} on same port must be stopped"
    );
    assert!(
        is_pid_alive(pid2),
        "new PID {pid2} on same port must remain alive"
    );
    assert!(
        dir1.exists(),
        "dir1 must be preserved when re-spawning on the same port"
    );

    // 2c. Setting a server on a DIFFERENT port (port2, pid3) must shut down pid2 and clean up dir1
    let pid3 = spawn_dummy_daemon(&dir2);
    assert!(is_pid_alive(pid3));
    let info2 = LocalServerInfo {
        pid: pid3,
        port: port2,
        endpoint: format!("http://127.0.0.1:{port2}"),
        tenant: "t2".into(),
        bucket: "b2".into(),
        access_key: "ak2".into(),
        secret_key: "sk2".into(),
        is_running: true,
        message: "srv2".into(),
    };
    session.set_spawned_server(Some(info2));
    assert!(
        !is_pid_alive(pid2),
        "previous PID {pid2} on old port1 must be stopped"
    );
    assert!(!dir1.exists(), "old port1 run directory must be cleaned up");
    assert!(
        is_pid_alive(pid3),
        "new PID {pid3} on port2 must remain alive"
    );
    assert!(dir2.exists());

    // 2d. Setting None must shut down pid3 and clean up dir2
    session.set_spawned_server(None);
    assert!(
        !is_pid_alive(pid3),
        "PID {pid3} must be stopped when set_spawned_server(None) is called"
    );
    assert!(
        !dir2.exists(),
        "port2 run directory must be cleaned up when set_spawned_server(None) is called"
    );
    assert!(session.get_spawned_server().is_none());
}

#[test]
#[cfg(unix)]
fn test_stop_local_s3nomi_gateway_graceful_flush_polling_and_sigkill_escalation() {
    use std::time::{Duration, Instant};

    let sandbox = TempTestDir::new("graceful_flush_sigkill");

    // 1. Graceful SIGTERM shutdown taking > 250ms (400ms Fjall journal & spool flush):
    //    Verify stop_local_s3nomi_gateway polls kill -0 every 50ms without SIGKILLing mid-flush
    //    or interrupting the SIGTERM handler's flush subprocess.
    let flush_ready = sandbox.join("fjall_flush_ready.pid");
    let flush_marker = sandbox.join("fjall_flush_marker.txt");
    let flush_script = sandbox.join("graceful_flush.sh");

    write_exec_script(
        &flush_script,
        &format!(
            "#!/bin/sh\n\
             trap 'sleep 0.4 && printf \"FJALL_JOURNAL_AND_SPOOL_FLUSHED\" > \"{marker}\"; exit 0' TERM\n\
             sleep 60 &\n\
             CHILD_PID=$!\n\
             echo $CHILD_PID > \"{ready}\"\n\
             wait $CHILD_PID\n",
            marker = flush_marker.display(),
            ready = flush_ready.display(),
        ),
    );

    let mut flush_child = spawn_script_null_stdio(&flush_script);
    let flush_pid = flush_child.id();
    let mut proc_guard = TestProcessCleanupGuard::new();
    proc_guard.track_pid(flush_pid);
    std::thread::spawn(move || {
        let _ = flush_child.wait();
    });

    for _ in 0..50 {
        if let Ok(s) = std::fs::read_to_string(&flush_ready) {
            if s.trim().parse::<u32>().is_ok() {
                break;
            }
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(is_pid_alive(flush_pid));

    let t_start = Instant::now();
    let stop_res = stop_local_s3nomi_gateway(flush_pid);
    let elapsed = t_start.elapsed();

    assert_eq!(stop_res, Ok(true));
    assert!(
        !is_pid_alive(flush_pid),
        "gracefully flushing daemon PID {flush_pid} must have exited"
    );
    assert!(
        elapsed >= Duration::from_millis(350),
        "stop_local_s3nomi_gateway must wait for the >250ms SIGTERM flush (elapsed: {elapsed:?})"
    );
    assert!(
        elapsed < Duration::from_millis(2500),
        "stop_local_s3nomi_gateway must return as soon as kill -0 polling detects exit without waiting full 3s (elapsed: {elapsed:?})"
    );
    let marker_contents = std::fs::read_to_string(&flush_marker)
        .expect("SIGTERM flush handler must complete writing Fjall journal marker without being SIGKILLed after 250ms");
    assert_eq!(marker_contents, "FJALL_JOURNAL_AND_SPOOL_FLUSHED");

    // 2. Unresponsive daemon (and child) ignoring SIGTERM:
    //    Verify stop_local_s3nomi_gateway polls kill -0 every 50ms for the 3-second grace period
    //    before escalating to SIGKILL and reaping both parent and descendant processes.
    let stubborn_child_pid_file = sandbox.join("stubborn_child.pid");
    let stubborn_script = sandbox.join("stubborn.sh");

    write_exec_script(
        &stubborn_script,
        &format!(
            "#!/bin/sh\n\
             trap '' TERM\n\
             sh -c \"trap '' TERM; sleep 60\" &\n\
             CHILD_PID=$!\n\
             echo $CHILD_PID > \"{child_pid_file}\"\n\
             while :; do sleep 1; done\n",
            child_pid_file = stubborn_child_pid_file.display(),
        ),
    );

    let mut stubborn_proc = spawn_script_null_stdio(&stubborn_script);
    let stubborn_pid = stubborn_proc.id();
    proc_guard.track_pid(stubborn_pid);
    std::thread::spawn(move || {
        let _ = stubborn_proc.wait();
    });

    let mut stubborn_child_pid = 0u32;
    for _ in 0..30 {
        if let Ok(s) = std::fs::read_to_string(&stubborn_child_pid_file) {
            if let Ok(p) = s.trim().parse::<u32>() {
                if p > 0 {
                    stubborn_child_pid = p;
                    break;
                }
            }
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(
        stubborn_child_pid > 0,
        "stubborn child PID must be recorded"
    );
    proc_guard.track_pid(stubborn_child_pid);
    assert!(is_pid_alive(stubborn_pid));
    assert!(is_pid_alive(stubborn_child_pid));

    let t_kill_start = Instant::now();
    let kill_res = stop_local_s3nomi_gateway(stubborn_pid);
    let kill_elapsed = t_kill_start.elapsed();

    assert_eq!(kill_res, Ok(true));
    assert!(
        kill_elapsed >= Duration::from_millis(STOP_SERVER_GRACE_PERIOD_MS),
        "stop_local_s3nomi_gateway must poll for the full 3-second grace period before SIGKILL (elapsed: {kill_elapsed:?})"
    );
    assert!(
        !is_pid_alive(stubborn_pid),
        "stubborn daemon PID {stubborn_pid} must be terminated via SIGKILL after 3s grace period"
    );
    assert!(
        !is_pid_alive(stubborn_child_pid),
        "stubborn child PID {stubborn_child_pid} must be terminated via SIGKILL after 3s grace period"
    );
}

#[test]
fn test_secure_server_dir_permissions_symlink_rejection_and_atomic_download_overwrite() {
    let sandbox = TempTestDir::new("sec_dir_atomic_dl");

    // 1. Atomic overwrite in write_downloaded_payload_to_path replaces inode via rename
    //    without truncating an already-open reader's file descriptor in-place.
    let atomic_dir = sandbox.join("atomic_dl");
    std::fs::create_dir_all(&atomic_dir).expect("create atomic_dir");
    let target_file = atomic_dir.join("document.bin");
    let initial_bytes = b"Initial important file content before overwrite";
    std::fs::write(&target_file, initial_bytes).expect("write initial file");

    let mut open_reader = std::fs::File::open(&target_file).expect("open existing file");
    let new_bytes = b"Replacement payload written atomically via sibling temp rename!";
    let written_path = S3nomiSession::write_downloaded_payload_to_path(
        new_bytes,
        &target_file.to_string_lossy(),
        true,
    )
    .expect("atomic overwrite should succeed");
    assert_eq!(
        std::fs::read(&written_path).expect("read replaced file"),
        new_bytes
    );

    #[cfg(unix)]
    {
        use std::io::Read;
        let mut old_fd_contents = Vec::new();
        open_reader
            .read_to_end(&mut old_fd_contents)
            .expect("read from old fd");
        assert_eq!(old_fd_contents, initial_bytes);
    }
    drop(open_reader);

    // 2. Secure server directory & file helpers enforce 0700 / 0600 and reject symlinks
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let sec_dir = sandbox.join("sec_dir");
        ensure_secure_server_dir(&sec_dir).expect("ensure_secure_server_dir");
        let dir_mode = std::fs::symlink_metadata(&sec_dir)
            .expect("stat sec_dir")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(
            dir_mode, 0o700,
            "Server directory must have 0700 permissions"
        );

        let cred_path = sec_dir.join("credentials.env");
        write_secure_server_file(&cred_path, b"export AWS_ACCESS_KEY_ID=\"AK\"\n")
            .expect("write_secure_server_file");
        let file_mode = std::fs::symlink_metadata(&cred_path)
            .expect("stat cred_path")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(
            file_mode, 0o600,
            "credentials.env must have 0600 permissions"
        );

        // Symlinked credentials.env must be rejected on write and read
        let victim_file = sec_dir.join("victim.txt");
        std::fs::write(&victim_file, b"untouched").expect("write victim");
        let _ = std::fs::remove_file(&cred_path);
        std::os::unix::fs::symlink(&victim_file, &cred_path).expect("symlink cred_path");
        assert!(
            write_secure_server_file(&cred_path, b"overwrite").is_err(),
            "write_secure_server_file must reject symlink"
        );
        assert!(
            read_secure_server_file_to_string(&cred_path).is_err(),
            "read_secure_server_file_to_string must reject symlink"
        );
        assert_eq!(std::fs::read(&victim_file).unwrap(), b"untouched");

        // Symlinked s3nomi_srv_{port} must be rejected by start_local_s3nomi_gateway_with_env
        let port = allocate_ephemeral_port();
        let srv_link = sandbox.join(format!("s3nomi_srv_{port}"));
        let target_dir = sandbox.join(format!("s3nomi_srv_target_{port}"));
        std::fs::create_dir_all(&target_dir).unwrap();
        std::os::unix::fs::symlink(&target_dir, &srv_link).unwrap();

        let env = DaemonEnvConfig::hermetic(sandbox.path().to_path_buf());
        let sym_err = start_local_s3nomi_gateway_with_env(
            port,
            "test-tenant".to_string(),
            "test-bucket".to_string(),
            &env,
        )
        .expect_err("symlinked s3nomi_srv_{port} must be rejected");
        assert!(
            sym_err.contains("symlink"),
            "Expected symlink rejection error, got: {sym_err}"
        );
    }
}

#[test]
fn test_stop_local_server_preserving_data_and_session_stop_spawned_server() {
    assert_eq!(stop_local_server_preserving_data(0, 0), Ok(false));

    let mut empty_session = S3nomiSession::new(ConnectionConfig::default_config());
    assert!(!empty_session.stop_spawned_server());

    #[cfg(unix)]
    {
        let sandbox = TempTestDir::new("preserve_data_stop");
        let port = next_unique_synthetic_port();

        let srv_dir = std::env::temp_dir().join(format!("s3nomi_srv_{port}"));
        let _srv_dir_guard = TempPathCleanupGuard::new(srv_dir.clone());
        let _ = std::fs::remove_dir_all(&srv_dir);
        ensure_secure_server_dir(&srv_dir).unwrap();
        let db_dir = srv_dir.join("s3nomi.db");
        let spool_dir = srv_dir.join("spool");
        ensure_secure_server_dir(&db_dir).unwrap();
        ensure_secure_server_dir(&spool_dir).unwrap();
        std::fs::write(db_dir.join("version"), b"2\n").unwrap();
        std::fs::write(
            spool_dir.join("spooled_object.bin"),
            b"encrypted-spool-payload",
        )
        .unwrap();
        write_secure_server_file(
            &srv_dir.join("credentials.env"),
            b"export AWS_ACCESS_KEY_ID=\"AK_PERSIST\"\nexport AWS_SECRET_ACCESS_KEY=\"SK_PERSIST\"\nexport S3NOMI_TEST_TENANT=\"dev-tenant\"\nexport S3NOMI_TEST_BUCKET=\"dev-bucket\"\n",
        )
        .unwrap();

        let flush_marker = sandbox.join("preserve_flush.txt");
        let ready_file = sandbox.join("preserve_ready.pid");
        let script_path = sandbox.join("preserve_daemon.sh");
        write_exec_script(
            &script_path,
            &format!(
                "#!/bin/sh\n\
                 trap 'sleep 0.2 && printf \"FLUSHED_OK\" > \"{marker}\"; exit 0' TERM\n\
                 sleep 60 &\n\
                 CPID=$!\n\
                 echo $CPID > \"{ready}\"\n\
                 wait $CPID # --db {run_dir}\n",
                marker = flush_marker.display(),
                ready = ready_file.display(),
                run_dir = srv_dir.display(),
            ),
        );

        let mut child = spawn_script_null_stdio(&script_path);
        let pid = child.id();
        let mut proc_guard = TestProcessCleanupGuard::new();
        proc_guard.track_pid(pid);
        std::thread::spawn(move || {
            let _ = child.wait();
        });
        for _ in 0..100 {
            if ready_file.exists() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        write_secure_server_file(&srv_dir.join("server.pid"), format!("{pid}\n").as_bytes())
            .unwrap();
        assert!(is_pid_alive(pid));

        let session = S3nomiSession::new(ConnectionConfig::default_config());
        session.set_spawned_server(Some(LocalServerInfo {
            pid,
            port,
            endpoint: format!("http://127.0.0.1:{port}"),
            tenant: "dev-tenant".into(),
            bucket: "dev-bucket".into(),
            access_key: "AK_PERSIST".into(),
            secret_key: "SK_PERSIST".into(),
            is_running: true,
            message: "active".into(),
        }));

        // stop_spawned_server stops the daemon cleanly while keeping s3nomi.db, spool/, and credentials.env intact!
        assert!(session.stop_spawned_server());
        assert!(session.get_spawned_server().is_none());
        assert!(!is_pid_alive(pid));
        assert_eq!(
            std::fs::read_to_string(&flush_marker).unwrap(),
            "FLUSHED_OK"
        );
        assert!(
            !srv_dir.join("server.pid").exists(),
            "transient server.pid must be removed on graceful stop"
        );
        assert!(
            db_dir.join("version").exists(),
            "Fjall s3nomi.db must be preserved across app exit"
        );
        assert_eq!(
            std::fs::read(spool_dir.join("spooled_object.bin")).unwrap(),
            b"encrypted-spool-payload",
            "spooled objects must be preserved across app exit"
        );
        assert!(srv_dir.join("credentials.env").exists());

        let _ = std::fs::remove_dir_all(&srv_dir);
    }
}

#[test]
fn test_binary_discovery_exe_extension_self_pid_guard_and_foreign_port_rejection() {
    use crate::api::client::local_server::{
        executable_name_candidates_for_ext, find_s3nomi_binary_in_roots,
    };

    // 1. Cross-platform `.exe` candidate generation and directory/non-exec filtering (29.70)
    assert_eq!(
        executable_name_candidates_for_ext("onboard", "exe"),
        vec!["onboard.exe".to_string(), "onboard".to_string()]
    );
    assert_eq!(
        executable_name_candidates_for_ext("onboard.EXE", "exe"),
        vec!["onboard.EXE".to_string()]
    );
    assert_eq!(
        executable_name_candidates_for_ext("onboard", ""),
        vec!["onboard".to_string()]
    );

    let tmp = TempTestDir::new("bin_disc");
    let rel_dir = tmp.join("target").join("release");
    let dbg_dir = tmp.join("target").join("debug");
    std::fs::create_dir_all(&rel_dir).unwrap();
    std::fs::create_dir_all(&dbg_dir).unwrap();
    // Directory named `onboard` in release must be skipped, while `onboard.exe` in debug is found!
    std::fs::create_dir_all(rel_dir.join("onboard")).unwrap();
    let win_exe = dbg_dir.join("onboard.exe");
    std::fs::write(&win_exe, b"MZ-mock-pe").unwrap();
    let found_win = find_s3nomi_binary_in_roots("onboard", "exe", &[tmp.path()], false).unwrap();
    assert_eq!(found_win, win_exe);

    // 2. Self-PID guard on stop_local_s3nomi_gateway must never signal the current process!
    assert_eq!(stop_local_s3nomi_gateway(std::process::id()), Ok(false));

    // 3. are_local_s3nomi_dev_binaries_available_with_env rejects disabled or directory paths and accepts executables
    let base_env = DaemonEnvConfig::hermetic(tmp.path().to_path_buf());
    assert!(!are_local_s3nomi_dev_binaries_available_with_env(
        &base_env.clone().with_bin_disabled("onboard", true)
    ));
    assert!(
        !are_local_s3nomi_dev_binaries_available_with_env(
            &base_env
                .clone()
                .with_bin_override("onboard", tmp.path())
                .with_bin_override("s3nomi", tmp.path())
        ),
        "directories must not be treated as valid local s3nomi executables"
    );

    let mock_ob = tmp.join("mock_ob_bin");
    let mock_s3 = tmp.join("mock_s3_bin");
    std::fs::write(&mock_ob, b"#!/bin/sh\nexit 0\n").unwrap();
    std::fs::write(&mock_s3, b"#!/bin/sh\nexit 0\n").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&mock_ob, std::fs::Permissions::from_mode(0o644)).unwrap();
        std::fs::set_permissions(&mock_s3, std::fs::Permissions::from_mode(0o644)).unwrap();
        let non_exec_env = base_env
            .clone()
            .with_bin_override("onboard", &mock_ob)
            .with_bin_override("s3nomi", &mock_s3);
        assert!(
            !are_local_s3nomi_dev_binaries_available_with_env(&non_exec_env),
            "non-executable files on Unix must not be reported as available binaries"
        );
        std::fs::set_permissions(&mock_ob, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::set_permissions(&mock_s3, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    let valid_bin_env = base_env
        .with_bin_override("onboard", &mock_ob)
        .with_bin_override("s3nomi", &mock_s3);
    assert!(are_local_s3nomi_dev_binaries_available_with_env(
        &valid_bin_env
    ));

    // 4. Foreign TCP listener occupying 127.0.0.1:{port} is rejected before onboarding/spawning (29.70)
    let foreign_store = MockS3Store {
        metrics_behavior: MetricsBehavior::FixedResponse(MockHttpResponse::http10(404)),
        ..MockS3Store::default()
    };
    let foreign_srv = TestS3Server::start_with_store_and_hook(foreign_store, None);
    let foreign_err = start_local_s3nomi_gateway_with_env(
        foreign_srv.port(),
        "dev-tenant".into(),
        "dev-bucket".into(),
        &valid_bin_env,
    )
    .expect_err("foreign TCP listener occupying port must be rejected cleanly");
    assert!(
        foreign_err.contains("already in use by another process"),
        "unexpected error: {foreign_err}"
    );
    drop(foreign_srv);

    // 5. RUSTSEC-2026-0592 regression guard (29.71): deeply nested `blob:` URLs must never
    //    trigger stack overflow in `url::Url::origin()` or endpoint/redirect validators.
    let nested_blob = format!("{}https://example.com/uuid", "blob:".repeat(512));
    let parsed_nested = url::Url::parse(&nested_blob).unwrap();
    let _ = parsed_nested.origin();
    assert!(validate_endpoint(&nested_blob).is_err());
    assert!(crate::s3_client::validate_xhr_response_url(
        "https://s3.example.com/bucket/key",
        Some(nested_blob.as_str()),
    )
    .is_err());
}
