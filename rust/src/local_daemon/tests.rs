use super::*;
#[cfg(all(unix, not(any(target_os = "android", target_os = "ios"))))]
use crate::errors::S3nomiErrorCode;
use std::path::PathBuf;

#[cfg(not(target_arch = "wasm32"))]
fn unique_test_dir(tag: &str) -> PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "s3nomi_local_daemon_{tag}_{}_{nanos}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn test_from_process_env_and_platform_safe_guards_never_panic() {
    let env = DaemonEnvConfig::from_process_env();
    let custom_env = DaemonEnvConfig::from_process_env_for_binary("custom_tool");
    assert!(!is_local_s3nomi_running_with_env(0, &env));
    assert!(!is_local_s3nomi_running_with_env(0, &custom_env));
    assert_eq!(stop_local_s3nomi_gateway(0), Ok(false));
    let hermetic = DaemonEnvConfig::hermetic(PathBuf::new());
    assert_eq!(
        stop_local_server_preserving_data_with_env(0, 0, &hermetic),
        Ok(false)
    );
    assert_eq!(
        shutdown_and_cleanup_local_server_with_env(0, 0, &hermetic),
        Ok(false)
    );
}

#[test]
fn test_parse_aws_credentials_unifies_shell_exports_and_onboard_colon_lines() {
    let env_text = concat!(
        "export AWS_ACCESS_KEY_ID=\"AKIA_FIRST\"\n",
        "export AWS_ACCESS_KEY_ID=\"AKIA_ESCAPED_\\\"QUOTE\\\"\"\n",
        "export AWS_SECRET_ACCESS_KEY=\"SK_SECRET_\\\\SLASH\"\n",
        "export AWS_ENDPOINT_URL=\"http://127.0.0.1:9191\"\n",
        "export S3NOMI_TEST_TENANT=\"alpha-tenant\"\n",
        "export S3NOMI_TEST_BUCKET=\"alpha-bucket\"\n",
    );
    let parsed_env = parse_aws_credentials(env_text, false).expect("valid credentials.env");
    assert_eq!(parsed_env.access_key.as_str(), "AKIA_ESCAPED_\"QUOTE\"");
    assert_eq!(parsed_env.secret_key.as_str(), "SK_SECRET_\\SLASH");
    assert_eq!(parsed_env.tenant, "alpha-tenant");
    assert_eq!(parsed_env.bucket, "alpha-bucket");
    assert!(
        format!("{parsed_env:?}").contains("***REDACTED***"),
        "Debug formatting must redact secret_key"
    );

    let colon_text =
        "Tenant onboarded!\n  Access Key ID: AKIA_COLON_123\n  Secret Key: SK_COLON_456\n";
    assert!(parse_aws_credentials(colon_text, false).is_none());
    let parsed_colon = parse_aws_credentials(colon_text, true).expect("valid onboard stdout");
    assert_eq!(parsed_colon.access_key.as_str(), "AKIA_COLON_123");
    assert_eq!(parsed_colon.secret_key.as_str(), "SK_COLON_456");

    assert!(parse_aws_credentials("export AWS_ACCESS_KEY_ID=\"ONLY_AK\"\n", true).is_none());
    assert!(parse_aws_credentials("export AWS_SECRET_ACCESS_KEY=\"ONLY_SK\"\n", true).is_none());

    let formatted = format_credentials_env(
        "AKIA_RT_\"1\"",
        "SK_RT_$2`\\",
        "http://127.0.0.1:9000",
        "rt-bucket",
        "rt-tenant",
    );
    let reparsed = parse_aws_credentials(&formatted, false).expect("roundtrip parse");
    assert_eq!(reparsed.access_key.as_str(), "AKIA_RT_\"1\"");
    assert_eq!(reparsed.secret_key.as_str(), "SK_RT_$2`\\");
    assert_eq!(reparsed.bucket, "rt-bucket");
    assert_eq!(reparsed.tenant, "rt-tenant");
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn test_daemon_env_config_binary_discovery_is_hermetic_without_process_env() {
    let sandbox = unique_test_dir("discovery");
    let fake_s3nomi_root = sandbox.join("s3nomi_repo");
    let rel_dir = fake_s3nomi_root.join("target/release");
    std::fs::create_dir_all(&rel_dir).unwrap();

    let onboard_bin = rel_dir.join("onboard");
    let s3nomi_bin = rel_dir.join("s3nomi");
    std::fs::write(&onboard_bin, b"#!/bin/sh\nexit 0\n").unwrap();
    std::fs::write(&s3nomi_bin, b"#!/bin/sh\nexit 0\n").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&onboard_bin, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::set_permissions(&s3nomi_bin, std::fs::Permissions::from_mode(0o755)).unwrap();
    }

    let env = DaemonEnvConfig::hermetic(sandbox.clone())
        .with_s3nomi_dir(Some(fake_s3nomi_root.clone()))
        .with_metrics_token(Some("secret-metrics-token".to_string()));
    assert!(format!("{env:?}").contains("***REDACTED***"));
    assert_eq!(
        find_s3nomi_binary_with_env("onboard", &env).as_deref(),
        Some(onboard_bin.as_path())
    );
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    assert!(are_local_s3nomi_dev_binaries_available_with_env(&env));
    #[cfg(any(target_os = "android", target_os = "ios"))]
    assert!(!are_local_s3nomi_dev_binaries_available_with_env(&env));

    let disabled_env = env.clone().with_bin_disabled("onboard", true);
    assert!(find_s3nomi_binary_with_env("onboard", &disabled_env).is_none());
    assert!(!are_local_s3nomi_dev_binaries_available_with_env(
        &disabled_env
    ));

    let custom_exe = sandbox.join("custom_onboard.exe");
    std::fs::write(&custom_exe, b"MZ").unwrap();
    let win_env = DaemonEnvConfig::hermetic(sandbox.clone())
        .with_exe_extension("exe")
        .with_bin_override("onboard", sandbox.join("custom_onboard"));
    assert_eq!(
        find_s3nomi_binary_with_env("onboard", &win_env).as_deref(),
        Some(custom_exe.as_path())
    );

    let _ = std::fs::remove_dir_all(&sandbox);
}

#[cfg(all(unix, not(any(target_os = "android", target_os = "ios"))))]
#[test]
fn test_staged_launcher_validates_rejects_symlinks_retries_onboard_and_reaps_early_exit() {
    use std::os::unix::fs::symlink;

    let sandbox = unique_test_dir("staged_launcher");
    let env = DaemonEnvConfig::hermetic(sandbox.clone()).with_health_retries(3);

    assert_eq!(
        validate_launch_request(0, "dev-tenant", "dev-bucket", &env)
            .unwrap_err()
            .code,
        S3nomiErrorCode::LocalDaemon
    );
    assert_eq!(
        validate_launch_request(19123, "bad/tenant", "dev-bucket", &env)
            .unwrap_err()
            .code,
        S3nomiErrorCode::InvalidTenantName
    );
    assert_eq!(
        validate_launch_request(19123, "dev-tenant", "bad..bucket", &env)
            .unwrap_err()
            .code,
        S3nomiErrorCode::InvalidBucketName
    );

    let outside = sandbox.join("outside_target");
    std::fs::create_dir_all(&outside).unwrap();
    let sym_srv = sandbox.join("s3nomi_srv_19124");
    symlink(&outside, &sym_srv).unwrap();
    assert_eq!(
        validate_launch_request(19124, "", "", &env)
            .unwrap_err()
            .code,
        S3nomiErrorCode::FilesystemSecurity
    );
    let _ = std::fs::remove_file(&sym_srv);

    let occupied_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let occupied_port = occupied_listener.local_addr().unwrap().port();
    let occupied_req = validate_launch_request(occupied_port, "", "", &env).unwrap();
    let occupied_err = prepare_sandbox_dirs(&occupied_req).unwrap_err();
    assert_eq!(occupied_err.code, S3nomiErrorCode::LocalDaemon);
    assert!(occupied_err.message.contains("already in use"));
    drop(occupied_listener);

    let free_port = crate::test_support::mock_s3::allocate_ephemeral_port();

    let req = validate_launch_request(free_port, "new-tenant", "shared-bucket", &env).unwrap();
    std::fs::create_dir_all(req.db_path.join("sub")).unwrap();
    std::fs::write(req.db_path.join("version"), b"2").unwrap();
    let stale_marker = req.db_path.join("stale_tenant_lock");
    std::fs::write(&stale_marker, b"stale").unwrap();

    let mock_onboard = sandbox.join("mock_onboard.sh");
    let onboard_script = format!(
        "#!/bin/sh\nif [ -f \"{}\" ]; then\n  echo \"BucketOwnedByAnotherTenant\" >&2\n  exit 1\nfi\necho 'Access Key ID: AKIA_RETRY_OK'\necho 'Secret Key: SK_RETRY_OK'\n",
        stale_marker.display()
    );
    crate::test_support::write_exec_script(&mock_onboard, &onboard_script);

    let mock_s3nomi_fail = sandbox.join("mock_s3nomi_fail.sh");
    crate::test_support::write_exec_script(&mock_s3nomi_fail, "#!/bin/sh\nexit 42\n");

    let launch_env = env
        .clone()
        .with_bin_override("onboard", &mock_onboard)
        .with_bin_override("s3nomi", &mock_s3nomi_fail);
    let err = start_local_s3nomi_gateway_with_env(
        free_port,
        "new-tenant".to_string(),
        "shared-bucket".to_string(),
        &launch_env,
    )
    .unwrap_err();
    assert_eq!(err.code, S3nomiErrorCode::LocalDaemon);
    assert!(
        err.message.contains("exited prematurely"),
        "unexpected error: {err}"
    );
    assert!(!stale_marker.exists(), "stale DB must be wiped on retry");
    assert!(
        !req.pid_path.exists(),
        "server.pid must be cleaned up on early exit"
    );
    let saved_creds = parse_credentials_env_file(&req.env_path).expect("credentials.env saved");
    assert_eq!(saved_creds.0, "AKIA_RETRY_OK");
    assert_eq!(saved_creds.1, "SK_RETRY_OK");

    assert_eq!(
        shutdown_and_cleanup_local_server_with_env(free_port, 0, &launch_env),
        Ok(true)
    );
    assert!(!req.srv_dir.exists());

    let _ = std::fs::remove_dir_all(&sandbox);
}

#[test]
fn windows_daemon_missing_binary_error_guides_wsl2_docker_and_remote_gateway() {
    for bin_name in ["onboard", "s3nomi"] {
        let msg = super::discovery::windows_local_daemon_guidance_message(bin_name);
        assert!(msg.contains(&format!("Cannot find '{bin_name}'")));
        assert!(msg.contains("Linux/Unix"));
        assert!(msg.contains("WSL2"));
        assert!(msg.contains("Docker"));
        assert!(msg.contains("https://127.0.0.1:"));
        assert!(msg.contains("https://s3.s3nomi.net"));
    }

    #[cfg(windows)]
    {
        use crate::errors::S3nomiErrorCode;
        use crate::test_support::mock_s3::allocate_ephemeral_port;
        use crate::test_support::TempTestDir;

        let proc_env = DaemonEnvConfig::from_process_env();
        assert!(
            proc_env.sibling_roots.is_empty(),
            "Windows DaemonEnvConfig should not probe sibling Unix source trees by default"
        );

        let sandbox = TempTestDir::new("win_daemon_guidance");
        let port = allocate_ephemeral_port();
        let herm = DaemonEnvConfig::hermetic(sandbox.path().to_path_buf());
        let err = start_local_s3nomi_gateway_with_env(
            port,
            "win-tenant".to_string(),
            "win-bucket".to_string(),
            &herm,
        )
        .expect_err("hermetic Windows daemon launch without binaries must return guidance");
        assert_eq!(err.code, S3nomiErrorCode::LocalDaemon);
        assert!(err.message.contains("Cannot find 'onboard'"));
        assert!(err.message.contains("WSL2"));
        assert!(err.message.contains("Docker"));
        assert!(err.message.contains("https://s3.s3nomi.net"));
    }
}
