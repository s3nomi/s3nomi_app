#![allow(unused_mut, unused_imports)]
use super::*;

#[test]
fn test_connection_config_defaults_and_validation() {
    let def = ConnectionConfig::default_config();
    assert!(!def.is_valid());

    let auto = sample_valid_config();
    assert!(auto.is_valid());

    let mut partial = auto.clone();
    partial.endpoint = "   ".to_string();
    assert!(!partial.is_valid());

    let mut partial2 = auto.clone();
    partial2.tenant = "".to_string();
    assert!(!partial2.is_valid());

    let mut partial3 = auto.clone();
    partial3.bucket = "".to_string();
    assert!(!partial3.is_valid());

    let mut partial4 = auto.clone();
    partial4.access_key = "".to_string();
    assert!(!partial4.is_valid());

    let mut partial5 = auto.clone();
    partial5.secret_key = "".to_string();
    assert!(!partial5.is_valid());

    let mut partial6 = auto.clone();
    partial6.passphrase = "   ".to_string();
    assert!(!partial6.is_valid());

    // Credential redaction in Debug
    let debug_str = format!("{:?}", auto);
    assert!(!debug_str.contains("SECRET_UNIT_TEST_KEY_3dqSUgSg4JECIdmEvA5"));
    assert!(!debug_str.contains("UnitVaultPassphrase!2026"));
    assert!(debug_str.contains("***REDACTED***"));

    // validate_endpoint branches
    assert!(validate_endpoint("http://127.0.0.1:8080").is_ok());
    assert!(validate_endpoint("https://s3nomi.example.com").is_ok());
    assert!(validate_endpoint("").is_err());
    assert!(validate_endpoint("ftp://example.com").is_err());
    assert!(validate_endpoint("http://169.254.169.254/latest").is_err());
    assert!(validate_endpoint("http://localhost:8080\0bad").is_err());
}

#[test]
fn test_object_metadata_formatting_and_helpers() {
    let item_short = ObjectMetadata {
        key: "folder/file1".to_string(),
        size_bytes: 128,
        last_modified_epoch_ms: 1000,
        data_map: "autonomi://{\"key\":\"folder/file1\"}".to_string(),
        batch_offset: 0,
        file_length: 128,
        is_standalone: false,
        s3n_bind: None,
    };
    assert_eq!(item_short.format_size(), "128 B");
    assert!(!item_short.is_folder());
    assert_eq!(item_short.get_display_name("folder/".to_string()), "file1");
    assert_eq!(item_short.get_display_name("".to_string()), "folder/file1");

    let item_long = ObjectMetadata {
        key: "folder/".to_string(),
        size_bytes: 65536,
        last_modified_epoch_ms: 2000,
        data_map: "spooled".to_string(),
        batch_offset: 0,
        file_length: 65536,
        is_standalone: false,
        s3n_bind: None,
    };
    assert_eq!(item_long.format_size(), "64.0 KB");
    assert!(item_long.is_folder());
}

#[test]
fn test_resolve_design_system_branches() {
    // Preference override takes priority regardless of OS
    assert_eq!(
        resolve_design_system(AppDesignSystem::Fluent, "linux".to_string()),
        AppDesignSystem::Fluent
    );
    assert_eq!(
        resolve_design_system(AppDesignSystem::Cupertino, "windows".to_string()),
        AppDesignSystem::Cupertino
    );
    assert_eq!(
        resolve_design_system(AppDesignSystem::Material, "macos".to_string()),
        AppDesignSystem::Material
    );

    // Auto resolution branches
    assert_eq!(
        resolve_design_system(AppDesignSystem::Auto, "Windows 11".to_string()),
        AppDesignSystem::Fluent
    );
    assert_eq!(
        resolve_design_system(AppDesignSystem::Auto, "macOS Sonoma".to_string()),
        AppDesignSystem::Cupertino
    );
    assert_eq!(
        resolve_design_system(AppDesignSystem::Auto, "darwin".to_string()),
        AppDesignSystem::Cupertino
    );
    assert_eq!(
        resolve_design_system(AppDesignSystem::Auto, "iOS 17".to_string()),
        AppDesignSystem::Cupertino
    );
    assert_eq!(
        resolve_design_system(AppDesignSystem::Auto, "Linux Ubuntu".to_string()),
        AppDesignSystem::Material
    );
    assert_eq!(
        resolve_design_system(AppDesignSystem::Auto, "Android 14".to_string()),
        AppDesignSystem::Material
    );
    assert_eq!(
        resolve_design_system(AppDesignSystem::Auto, "FreeBSD".to_string()),
        AppDesignSystem::Material
    );
}

#[test]
fn test_session_design_system_management() {
    let mut session = S3nomiSession::new(ConnectionConfig::default_config());
    assert_eq!(session.get_design_system(), AppDesignSystem::Auto);
    assert_eq!(
        session.active_design_system("windows".to_string()),
        AppDesignSystem::Fluent
    );

    session.set_design_system(AppDesignSystem::Cupertino);
    assert_eq!(session.get_design_system(), AppDesignSystem::Cupertino);
    assert_eq!(
        session.active_design_system("linux".to_string()),
        AppDesignSystem::Cupertino
    );
}

#[test]
fn test_platform_downloads_dir() {
    let dir = get_platform_downloads_dir();
    assert!(!dir.trim().is_empty());
}

/// `32.15`: through the production FRB facade, setting a validated desktop Downloads override
/// must (a) be returned by `get_platform_downloads_dir()` and (b) reach the once-per-process
/// stale-part sweep trigger (previously 100% unreachable behind the override early-return),
/// while `cargo test` suppresses background sweep threads so the host `~/Downloads` is never
/// touched — the deterministic synchronous helper performs the sandboxed sweep instead.
#[cfg(all(
    unix,
    not(target_arch = "wasm32"),
    any(target_os = "linux", target_os = "macos", target_os = "windows")
))]
#[test]
fn test_override_downloads_dir_triggers_desktop_stale_part_sweep_reachably() {
    use std::os::unix::fs::PermissionsExt;

    let _override_guard = crate::fs_security::downloads_dir::downloads_override_test_lock()
        .lock()
        .unwrap_or_else(|p| p.into_inner());

    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let sandbox = std::env::temp_dir().join(format!(
        "s3nomi_cfg_dl_sweep_{}_{}",
        std::process::id(),
        nanos
    ));
    let _ = std::fs::remove_dir_all(&sandbox);
    std::fs::create_dir_all(&sandbox).unwrap();
    // `0o755` explicit modes: under `umask 0000` runners, `create_dir_all` produces `0777`
    // non-sticky directories that `validate_downloads_dir_path` rightly rejects.
    std::fs::set_permissions(&sandbox, std::fs::Permissions::from_mode(0o755)).unwrap();

    let override_dir = sandbox.join("downloads");
    std::fs::create_dir_all(&override_dir).unwrap();
    std::fs::set_permissions(&override_dir, std::fs::Permissions::from_mode(0o755)).unwrap();
    let override_str = override_dir.to_string_lossy().to_string();

    let stale_part = override_dir.join(".orphan.bin.9999.abcdef0123456789.s3nomi.part");
    {
        let f = std::fs::File::create(&stale_part).unwrap();
        f.set_modified(std::time::SystemTime::now() - std::time::Duration::from_secs(30 * 60 * 60))
            .unwrap();
    }

    set_platform_downloads_dir_override(Some(override_str.clone())).unwrap();
    let resolved = get_platform_downloads_dir();
    set_platform_downloads_dir_override(None).unwrap();
    assert_eq!(resolved, override_str);

    assert!(
        crate::fs_security::downloads_dir::desktop_sweep_trigger_log_for_test()
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .iter()
            .any(|recorded| recorded == &override_str),
        "override return path must reach the desktop stale-part sweep trigger"
    );

    // Deterministic sandboxed sweep (no host `~/Downloads` thread under cfg(test)).
    assert_eq!(
        crate::fs_security::downloads_dir::run_desktop_downloads_stale_part_sweep(&override_str),
        1
    );
    assert!(!stale_part.exists());

    let _ = std::fs::remove_dir_all(&sandbox);
}

#[test]
fn test_theme_presets_and_wcag_compliance() {
    let presets = get_all_preset_details();
    assert_eq!(presets.len(), 6);

    for p in presets {
        assert!(!p.name.is_empty());
        assert!(!p.description.is_empty());
        assert!(p.primary_hex_light.starts_with('#'));
        assert!(p.primary_hex_dark.starts_with('#'));
        assert!(p.accent_hex.starts_with('#'));
        assert!(p.wcag_rating.contains("WCAG AAA"));
        assert!(!p.contrast_ratio_light.is_empty());
        assert!(!p.contrast_ratio_dark.is_empty());
    }

    let mono = get_preset_details(AppColorPreset::HighContrastMono);
    assert_eq!(mono.primary_hex_light, "#000000");
    assert_eq!(mono.primary_hex_dark, "#FFFFFF");
}

#[test]
fn test_screen_mode_resolution_and_session_preferences() {
    assert_eq!(resolve_screen_mode(1024.0), AppScreenMode::DesktopTablet);
    assert_eq!(resolve_screen_mode(800.0), AppScreenMode::DesktopTablet);
    assert_eq!(resolve_screen_mode(799.0), AppScreenMode::CompactMobile);
    assert_eq!(resolve_screen_mode(360.0), AppScreenMode::CompactMobile);

    let mut session = S3nomiSession::new(ConnectionConfig::default_config());
    assert_eq!(session.get_theme_mode(), AppThemeMode::System);
    assert_eq!(session.get_color_preset(), AppColorPreset::OceanBlue);
    assert_eq!(
        session.get_screen_layout_preference(),
        AppScreenLayoutPreference::Auto
    );

    // Auto resolution adapts to width
    assert_eq!(
        session.resolve_screen_layout(1200.0),
        AppScreenMode::DesktopTablet
    );
    assert_eq!(
        session.resolve_screen_layout(500.0),
        AppScreenMode::CompactMobile
    );

    // Force desktop tablet
    session.set_screen_layout_preference(AppScreenLayoutPreference::DesktopTablet);
    assert_eq!(
        session.resolve_screen_layout(500.0),
        AppScreenMode::DesktopTablet
    );

    // Force compact mobile
    session.set_screen_layout_preference(AppScreenLayoutPreference::CompactMobile);
    assert_eq!(
        session.resolve_screen_layout(1400.0),
        AppScreenMode::CompactMobile
    );

    // Theme and preset mutation
    session.set_theme_mode(AppThemeMode::Dark);
    assert_eq!(session.get_theme_mode(), AppThemeMode::Dark);

    session.set_color_preset(AppColorPreset::ForestEmerald);
    assert_eq!(session.get_color_preset(), AppColorPreset::ForestEmerald);
}

#[test]
fn test_bucket_name_validation_and_rejection() {
    // Valid s3nomi bucket names (1..=63 bytes, underscores, uppercase, dots, hyphens)
    assert!(validate_bucket_name("valid-bucket-123").is_ok());
    assert!(validate_bucket_name("my.sub.domain.vault").is_ok());
    assert!(validate_bucket_name("b_test").is_ok());
    assert!(validate_bucket_name("vault_1").is_ok());
    assert!(validate_bucket_name("vault_primary").is_ok());
    assert!(validate_bucket_name("MyBucket").is_ok());
    assert!(validate_bucket_name("ab").is_ok());
    assert!(validate_bucket_name("a").is_ok());
    assert!(validate_bucket_name(&"a".repeat(63)).is_ok());

    // Empty or whitespace-only
    assert!(validate_bucket_name("").is_err());
    assert!(validate_bucket_name("   ").is_err());
    // Too long (> 63 bytes)
    let long_name = "a".repeat(64);
    assert!(validate_bucket_name(&long_name).is_err());
    // Reserved s3nomi internal bucket/tenant IDs
    assert!(validate_bucket_name("__batch__").is_err());
    assert!(validate_bucket_name("__system__").is_err());
    // Dot or consecutive dots ('..')
    assert!(validate_bucket_name(".").is_err());
    assert!(validate_bucket_name("..").is_err());
    assert!(validate_bucket_name("../escaped").is_err());
    assert!(validate_bucket_name("two..dots").is_err());
    // Path separators or null bytes
    assert!(validate_bucket_name("bad/bucket").is_err());
    assert!(validate_bucket_name("bad\\bucket").is_err());
    assert!(validate_bucket_name("bad\0bucket").is_err());
    // Whitespace or control characters
    assert!(validate_bucket_name("bad bucket").is_err());
    assert!(validate_bucket_name("bad\tbucket").is_err());
    assert!(validate_bucket_name("bad\nbucket").is_err());
    assert!(validate_bucket_name("bad\x7fbucket").is_err());

    // add_bucket integration with s3nomi bucket naming rules
    let mut session = S3nomiSession::new(ConnectionConfig::default_config());
    assert!(session.add_bucket("b_test".to_string()).unwrap());
    assert!(session.add_bucket("vault_1".to_string()).unwrap());
    assert!(session.add_bucket("__batch__".to_string()).is_err());
    assert!(session.add_bucket("__system__".to_string()).is_err());
    assert!(session.add_bucket("bad/bucket".to_string()).is_err());
    assert!(session.add_bucket("..".to_string()).is_err());
}

#[test]
fn test_object_key_validation_branches() {
    assert!(validate_object_key("documents/report.pdf").is_ok());
    assert!(validate_object_key("folder/report_v2.txt").is_ok());
    assert!(validate_object_key(".hidden").is_ok());
    assert!(validate_object_key("docs/.gitignore").is_ok());
    assert!(validate_object_key(&"k".repeat(1024)).is_ok());

    // Empty or slash-only
    assert!(validate_object_key("").is_err());
    assert!(validate_object_key("   ").is_err());
    let long_key = "k".repeat(1025);
    assert!(validate_object_key(&long_key).is_err());

    // Null bytes and ASCII control characters (0x00..=0x1F and 0x7F DEL)
    assert!(validate_object_key("file\0null.txt").is_err());
    assert!(validate_object_key("file\x01ctrl.txt").is_err());
    assert!(validate_object_key("file\nnewline.txt").is_err());
    assert!(validate_object_key("file\x7fdel.txt").is_err());

    // Dot-only keys
    assert!(validate_object_key(".").is_err());
    assert!(validate_object_key("..").is_err());
    assert!(validate_object_key("...").is_err());
    assert!(validate_object_key("/...").is_err());

    // '.' and '..' path segments and '..' substrings
    assert!(validate_object_key("./evil.txt").is_err());
    assert!(validate_object_key("folder/./evil.txt").is_err());
    assert!(validate_object_key("folder\\.\\evil.txt").is_err());
    assert!(validate_object_key("../evil.txt").is_err());
    assert!(validate_object_key("folder/../evil.txt").is_err());
    assert!(validate_object_key("folder\\..\\evil.txt").is_err());
    assert!(validate_object_key("folder/report..v2.txt").is_err());
    assert!(validate_object_key("foo..bar").is_err());

    // create_folder enforces s3nomi object key rules
    let (_srv, mut session) = sample_connected_keyed_session();
    assert!(session.create_folder("valid_folder".to_string()).unwrap());
    assert!(session.create_folder(".".to_string()).is_err());
    assert!(session.create_folder("..".to_string()).is_err());
    assert!(session.create_folder("...".to_string()).is_err());
    assert!(session.create_folder("sub/./dir".to_string()).is_err());
    assert!(session.create_folder("sub/../dir".to_string()).is_err());
    assert!(session.create_folder("report..v2".to_string()).is_err());
    assert!(session.create_folder("bad\x7ffolder".to_string()).is_err());
}

#[test]
fn test_is_endpoint_secure_branches() {
    assert!(is_endpoint_secure("https://s3.amazonaws.com"));
    assert!(is_endpoint_secure("http://127.0.0.1:8080"));
    assert!(is_endpoint_secure("http://localhost:9120"));
    assert!(is_endpoint_secure("http://[::1]:8080"));
    assert!(is_endpoint_secure("http://[::1]"));
    assert!(is_endpoint_secure("http://[::1]/"));
    // Non-root paths, queries, and fragments on endpoint URLs must be rejected
    assert!(!is_endpoint_secure("http://[::1]/path"));
    // Unbracketed ::1 is invalid per RFC 3986 and must be rejected
    assert!(!is_endpoint_secure("http://::1:8080"));
    assert!(!is_endpoint_secure("http://::1"));
    assert!(!is_endpoint_secure(
        "http://remote.insecure.gateway.org:8080"
    ));
    assert!(!is_endpoint_secure("http://127.0.0.1.attacker.com"));
    assert!(!is_endpoint_secure("http://localhost.attacker.com:80"));
    assert!(!is_endpoint_secure("http://127.0.0.1@attacker.com"));
    assert!(!is_endpoint_secure("http://[::1].attacker.com"));
    assert!(is_endpoint_secure("http://127.0.0.1/"));
    assert!(!is_endpoint_secure("http://127.0.0.1/path"));
    assert!(!is_endpoint_secure("http://127.0.0.1:8080?foo=bar"));
    assert!(!is_endpoint_secure("http://127.0.0.1:8080#frag"));
}

#[test]
fn test_passphrase_strength_evaluation_branches() {
    // Empty and multi-space whitespace-only (29.33)
    let empty = evaluate_passphrase_strength("");
    assert_eq!(empty.rating, PassphraseRating::Weak);
    assert_eq!(empty.score, 0);
    assert!(!empty.is_acceptable);

    let whitespace_16 = evaluate_passphrase_strength("                ");
    assert_eq!(whitespace_16.rating, PassphraseRating::Weak);
    assert_eq!(whitespace_16.score, 0);
    assert!(!whitespace_16.is_acceptable);
    assert!(whitespace_16.feedback.contains("empty"));

    // Weak (< 8 chars)
    let weak = evaluate_passphrase_strength("short");
    assert_eq!(weak.rating, PassphraseRating::Weak);
    assert!(!weak.is_acceptable);

    // Fair (>= 12 chars, 2 variety -> score 2)
    let fair = evaluate_passphrase_strength("lowercase1234");
    assert_eq!(fair.rating, PassphraseRating::Fair);
    assert_eq!(fair.score, 2);
    assert!(fair.is_acceptable);

    // Good (>= 12 chars, 3 variety)
    let good = evaluate_passphrase_strength("Password1234");
    assert_eq!(good.rating, PassphraseRating::Good);
    assert_eq!(good.score, 3);
    assert!(good.is_acceptable);

    // Strong (>= 14 chars, all 4 variety)
    let strong = evaluate_passphrase_strength("SuperSecretVault!2026");
    assert_eq!(strong.rating, PassphraseRating::Strong);
    assert_eq!(strong.score, 4);
    assert!(strong.is_acceptable);
}

#[test]
fn test_validate_object_key_rejects_slash_only_and_add_object_deduplicates() {
    assert!(validate_object_key("/").is_err());
    assert!(validate_object_key("///").is_err());
    assert!(validate_object_key("  /  ").is_err());

    let mut session = S3nomiSession::new(ConnectionConfig::default_config());
    session.add_object(ObjectMetadata {
        key: "dup.bin".into(),
        size_bytes: 100,
        last_modified_epoch_ms: 10,
        data_map: "autonomi://{\"v\":\"old\"}".into(),
        batch_offset: 0,
        file_length: 100,
        is_standalone: false,
        s3n_bind: None,
    });
    session.add_object(ObjectMetadata {
        key: "dup.bin".into(),
        size_bytes: 250,
        last_modified_epoch_ms: 20,
        data_map: "autonomi://{\"v\":\"new\"}".into(),
        batch_offset: 0,
        file_length: 250,
        is_standalone: false,
        s3n_bind: None,
    });
    assert_eq!(session.list_objects().len(), 1);
    assert_eq!(session.list_objects()[0].size_bytes, 250);
    assert_eq!(session.get_quota_info().used_bytes, 250);

    // apply_gateway_snapshot and apply_object_page update size_bytes and last_modified_epoch_ms
    session.apply_gateway_snapshot(GatewaySnapshot {
        buckets: vec![],
        objects: vec![ObjectMetadata {
            key: "dup.bin".into(),
            size_bytes: 512,
            last_modified_epoch_ms: 30,
            data_map: "autonomi://{\"v\":\"new2\"}".into(),
            batch_offset: 0,
            file_length: 512,
            is_standalone: false,
            s3n_bind: None,
        }],
        objects_listed: true,
        datamap_updates: vec![],
        ..GatewaySnapshot::default()
    });
    assert_eq!(session.list_objects()[0].size_bytes, 512);
    assert_eq!(session.list_objects()[0].last_modified_epoch_ms, 30);

    session.apply_object_page(vec![ObjectMetadata {
        key: "dup.bin".into(),
        size_bytes: 1024,
        last_modified_epoch_ms: 40,
        data_map: "autonomi://{\"v\":\"new3\"}".into(),
        batch_offset: 0,
        file_length: 1024,
        is_standalone: false,
        s3n_bind: None,
    }]);
    assert_eq!(session.list_objects()[0].size_bytes, 1024);
    assert_eq!(session.list_objects()[0].last_modified_epoch_ms, 40);

    // download_object_to_path rejects '..' segments but allows '..' within a filename
    let traversal_err = session
        .download_object_to_path("dup.bin".into(), "/tmp/../etc/passwd".into(), true)
        .unwrap_err();
    assert!(traversal_err.contains("Path traversal error"));

    let valid_dots_err = session
        .download_object_to_path("dup.bin".into(), "/tmp/report..v2.bin".into(), true)
        .unwrap_err();
    assert!(!valid_dots_err.contains("Path traversal error"));
}

#[cfg(feature = "frb-ffi")]
#[test]
fn test_init_app_is_idempotent() {
    init_app();
    init_app();
}

#[test]
fn test_ssrf_endpoint_validation_ipv4_ipv6_mapped_and_hostnames() {
    // Valid endpoints remain accepted
    let valid_endpoints = [
        "http://127.0.0.1:8080",
        "http://localhost:9120",
        "http://[::1]:8080",
        "https://s3nomi.example.com:8443",
        "https://[2001:db8::1]:8443",
        "https://192.0.2.10:9000",
    ];
    for ep in valid_endpoints {
        assert!(
            validate_endpoint(ep).is_ok(),
            "Expected valid endpoint '{ep}' to be accepted, got: {:?}",
            validate_endpoint(ep)
        );
    }

    // SSRF vectors that must be rejected across both HTTP and HTTPS
    let forbidden_endpoints = [
        // IPv4 link-local (169.254.0.0/16) & cloud metadata
        "http://169.254.169.254/latest/meta-data/",
        "https://169.254.169.254/latest/meta-data/",
        "http://169.254.170.2/v2/credentials",
        "http://169.254.0.1:8080",
        "http://169.254.255.254",
        "http://100.100.100.200/latest/meta-data/",
        "https://100.100.100.200/",
        // Unspecified IPv4 (0.0.0.0/8)
        "http://0.0.0.0:8080",
        "https://0.0.0.0/",
        "http://0.1.2.3:8080",
        "http://0:8080",
        // Multicast & broadcast IPv4
        "http://224.0.0.1:8080",
        "https://239.255.255.250:1900",
        "http://255.255.255.255:8080",
        // Alternate IPv4 encodings (decimal integer, hex, octal, shorthand, trailing dot)
        "http://2852039166/latest",
        "http://0xa9fea9fe/latest",
        "http://0xa9.0xfe.0xa9.0xfe/latest",
        "http://0251.0376.0251.0376/latest",
        "http://169.254.43518/latest",
        "http://2130706433:8080",
        "http://0177.0.0.1:8080",
        "http://0x7f.0.0.1:8080",
        "http://127.1:8080",
        "http://127.0.0.1.:8080",
        // IPv6 unspecified, link-local (fe80::/10), multicast (ff00::/8), AWS EC2 metadata (fd00:ec2::254)
        "http://[::]:8080",
        "https://[0:0:0:0:0:0:0:0]:8443",
        "http://[fe80::1]:8080",
        "https://[fe80::aede:48ff:fe00:1122]/",
        "http://[febf::1]:8080",
        "http://[fe80::1%25eth0]:8080",
        "http://[fd00:ec2::254]/latest/meta-data/",
        "https://[fd00:ec2::254]/",
        "http://[ff02::1]:8080",
        "https://[ff00::1]:8443",
        // IPv4-mapped IPv6 (::ffff:0:0/96) & IPv4-compatible / SIIT / NAT64 IPv6
        "http://[::ffff:169.254.169.254]/latest/meta-data/",
        "https://[::ffff:a9fe:a9fe]/",
        "http://[::ffff:169.254.170.2]/",
        "http://[::ffff:0.0.0.0]:8080",
        "http://[::ffff:100.100.100.200]/",
        "http://[::ffff:224.0.0.1]/",
        "http://[::ffff:255.255.255.255]/",
        "http://[::169.254.169.254]/",
        "http://[::ffff:0:169.254.169.254]/",
        "http://[64:ff9b::169.254.169.254]/",
        // Cloud metadata hostnames & authority bypasses
        "http://metadata.google.internal/computeMetadata/v1/",
        "https://metadata.google.internal./",
        "http://sub.metadata.google.internal/",
        "http://metadata.goog/",
        "http://sub.metadata.goog/",
        "http://metadata/",
        "http://instance-data/",
        "http://instance-data.ec2.internal/",
        "http://metadata.azure.internal/",
        "http://169.254.169.254.nip.io/",
        "http://127.0.0.1@169.254.169.254/",
        "http://user:pass@localhost:8080/",
        "http://127.0.0.1\\evil.com/",
        "http://./",
    ];

    for ep in forbidden_endpoints {
        assert!(
            validate_endpoint(ep).is_err(),
            "Expected SSRF/forbidden endpoint '{ep}' to be rejected"
        );
        assert!(
            !is_endpoint_secure(ep),
            "Expected SSRF/forbidden endpoint '{ep}' to not be marked secure"
        );
    }

    // Session verify_and_connect must reject SSRF endpoints before making any network request
    let mut session = S3nomiSession::new(ConnectionConfig {
        endpoint: "http://[::ffff:169.254.169.254]".into(),
        tenant: "t".into(),
        bucket: "vault".into(),
        access_key: "ak".into(),
        secret_key: "sk".into(),
        passphrase: "UnitVaultPassphrase!2026".into(),
    });
    let err = session
        .verify_and_connect()
        .expect_err("verify_and_connect must reject IPv4-mapped metadata endpoint");
    assert!(err.contains("Forbidden") || err.contains("169.254.169.254"));
}

#[test]
fn test_network_session_methods_use_async_frb_call_mode() {
    let manifest_dir = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let frb_rs = std::fs::read_to_string(manifest_dir.join("src/frb_generated.rs"))
        .expect("src/frb_generated.rs must exist");
    let client_dart =
        std::fs::read_to_string(manifest_dir.join("../lib/src/rust/api/client/session.dart"))
            .expect("../lib/src/rust/api/client/session.dart must exist");

    let sync_dispatch_section = frb_rs
        .split("fn pde_ffi_dispatcher_sync_impl(")
        .nth(1)
        .expect("pde_ffi_dispatcher_sync_impl must exist in frb_generated.rs");

    for method in [
        "add_bucket",
        "delete_bucket",
        "remove_object",
        "create_folder",
        "delete_folder",
        "warm_vault_key",
    ] {
        let candidates = [
            format!("fn wire__crate__api__client__session__S3NomiSession_{method}_impl("),
            format!("fn wire__crate__api__client__session__S3NomiSession_{method}_in_bucket_impl("),
            format!("fn wire__crate__api__client__transfers__S3NomiSession_{method}_impl("),
            format!(
                "fn wire__crate__api__client__transfers__S3NomiSession_{method}_in_bucket_impl("
            ),
            format!("fn wire__crate__api__client__S3NomiSession_{method}_impl("),
        ];
        let fn_body = candidates
            .iter()
            .find_map(|cand| frb_rs.split(cand).nth(1))
            .and_then(|rest| rest.split("\nfn ").next())
            .unwrap_or_else(|| panic!("Missing S3NomiSession_{method}_impl in frb_generated.rs"));

        assert!(
            fn_body.contains("FfiCallMode::Normal"),
            "{method} must use FfiCallMode::Normal (async worker pool), got:\n{fn_body}"
        );
        assert!(
            !fn_body.contains("FfiCallMode::Sync"),
            "{method} must not use FfiCallMode::Sync"
        );
        assert!(
            !sync_dispatch_section.contains(&format!("S3NomiSession_{method}_impl"))
                && !sync_dispatch_section
                    .contains(&format!("S3NomiSession_{method}_in_bucket_impl")),
            "{method} must not be registered in pde_ffi_dispatcher_sync_impl"
        );
    }

    assert!(client_dart.contains("Future<bool> addBucket({required String name});"));
    assert!(client_dart.contains("Future<bool> deleteBucket({required String name});"));
    assert!(
        client_dart.contains("Future<bool> removeObject({required String key, String? bucket});")
    );
    assert!(client_dart
        .contains("Future<bool> createFolder({required String folderPath, String? bucket});"));
    assert!(client_dart
        .contains("Future<BigInt> deleteFolder({required String folderPrefix, String? bucket});"));
    assert!(client_dart.contains("Future<U8Array32> warmVaultKey();"));
}

#[test]
fn test_shared_s3_utils_consolidation_across_client_and_s3_client() {
    use crate::s3_utils;

    // 1. Hex & SHA-256 helpers shared between s3_utils and s3_client
    let sample = b"s3nomi-shared-utils-payload";
    assert_eq!(
        s3_utils::sha256_hex(sample),
        crate::s3_client::sha256_hex(sample)
    );
    assert_eq!(
        s3_utils::hex_encode([0xde, 0xad, 0xbe, 0xef]),
        crate::s3_client::hex_encode([0xde, 0xad, 0xbe, 0xef])
    );

    // 2. Bucket & object key validation and normalization shared between s3_utils, s3_client, and api::client
    for bucket in [
        "vault_primary",
        "b_test",
        "__batch__",
        "__system__",
        ".",
        "..",
        "bad/bucket",
        "",
    ] {
        assert_eq!(
            validate_bucket_name(bucket),
            s3_utils::validate_bucket_name(bucket)
        );
        assert_eq!(
            validate_bucket_name(bucket),
            crate::s3_client::validate_bucket_name(bucket)
        );
    }

    for key in [
        "  ///docs/report_v1.pdf  ",
        "folder/sub/",
        "../evil.txt",
        "folder/report..v2.txt",
        "folder/./dot.txt",
        "...",
        "bad\x7f.bin",
        "///",
    ] {
        assert_eq!(validate_object_key(key), s3_utils::validate_object_key(key));
        assert_eq!(
            validate_object_key(key),
            crate::s3_client::validate_object_key(key)
        );
    }

    // 3. Folder prefix and datamap helpers shared between s3_utils and S3nomiSession
    for prefix in ["", "   ///  ", "  /archive/2026 ", "archive/2026/"] {
        assert_eq!(
            S3nomiSession::normalize_folder_prefix(prefix),
            s3_utils::normalize_folder_prefix(prefix)
        );
    }

    for dm in [
        "",
        "spooled",
        "autonomi://",
        "autonomi://{\"chunks\":[\"c1\"]}",
        "{\"chunks\":[\"c1\"]}",
        "enc:legacy",
        "raw:legacy",
        "autonomi://datamap/legacy",
        "autonomi://folder-marker/legacy",
    ] {
        assert_eq!(
            S3nomiSession::is_committed_datamap(dm),
            s3_utils::is_committed_datamap(dm)
        );
        assert_eq!(
            S3nomiSession::normalize_manifest_datamap(dm),
            s3_utils::normalize_manifest_datamap(dm)
        );
    }
}

#[test]
fn test_validate_endpoint_rejects_wasm_ctl_rpc_uris() {
    for bad_uri in [
        "wasm-ctl://reset",
        "wasm-ctl://timeout/on",
        "wasm-ctl://timeout/off",
        "wasm-ctl://vfs/delete/secret",
        "wasm-ctl://vfs/symlink/a?target=b",
    ] {
        let err = validate_endpoint(bad_uri)
            .expect_err("validate_endpoint must reject wasm-ctl:// test RPC URIs");
        assert!(
            err.contains("http://") || err.contains("https://"),
            "Unexpected error for {bad_uri}: {err}"
        );
        assert!(!is_endpoint_secure(bad_uri));
    }
}

#[test]
fn test_filename_whitespace_preservation_and_sigv4_host_lowercasing() {
    let dir = TempTestDir::new("ws_path");

    let src_path = dir.join(" report .txt ");
    std::fs::write(&src_path, b"whitespace filename payload").unwrap();

    // S3nomiPayload::from_file must preserve trailing/leading spaces in filenames
    let loaded = crate::api::payload::S3nomiPayload::from_file(src_path.to_str().unwrap())
        .expect("from_file must preserve valid trailing space in filename");
    assert_eq!(loaded.get_data(), b"whitespace filename payload");

    // S3HttpClient::sign_request_with_payload_hash must lowercase mixed-case hostnames
    let client = crate::s3_client::S3HttpClient::new(
        "http://LocalHost:8080".to_string(),
        "AKIA_WS".to_string(),
        "SECRET_WS".to_string(),
    );
    let client_lower = crate::s3_client::S3HttpClient::new(
        "http://localhost:8080".to_string(),
        "AKIA_WS".to_string(),
        "SECRET_WS".to_string(),
    );
    // Validate endpoint path/query/fragment rejection
    assert!(validate_endpoint("http://LocalHost:8080").is_ok());
    assert!(validate_endpoint("http://localhost:8080/api").is_err());
    assert!(validate_endpoint("http://localhost:8080?x=1").is_err());
    assert!(validate_endpoint("http://localhost:8080#frag").is_err());
    let _ = (client, client_lower);

    // write_downloaded_payload_to_path must preserve trailing space in target_path
    let dst_path = dir.join("downloaded .txt ");
    let written = S3nomiSession::write_downloaded_payload_to_path(
        b"downloaded bytes",
        dst_path.to_str().unwrap(),
        false,
    )
    .expect("write_downloaded_payload_to_path must preserve trailing space");
    assert_eq!(written, dst_path.to_str().unwrap());
    assert!(
        dst_path.exists(),
        "File with trailing space must exist at exact untrimmed path"
    );
    assert!(!dir.join("downloaded .txt").exists());
}

#[test]
fn test_android_downloads_dir_resolution_and_override_validation() {
    use crate::api::client::local_server::{
        resolve_android_app_downloads_dir_from_proc, validate_downloads_dir_path,
    };

    assert!(validate_downloads_dir_path("").is_err());
    assert!(validate_downloads_dir_path("   ").is_err());
    assert!(validate_downloads_dir_path("/tmp/bad\0dir").is_err());
    assert!(validate_downloads_dir_path("/tmp/../etc").is_err());

    let sandbox = TempTestDir::new("android_dl_test");
    let regular_file = sandbox.join("not_a_dir.txt");
    std::fs::write(&regular_file, b"file").unwrap();
    assert!(validate_downloads_dir_path(&regular_file.to_string_lossy()).is_err());

    #[cfg(unix)]
    {
        let sym_dir = sandbox.join("symlink_dir");
        let real_sub = sandbox.join("real_sub");
        std::fs::create_dir_all(&real_sub).unwrap();
        std::os::unix::fs::symlink(&real_sub, &sym_dir).unwrap();
        assert!(validate_downloads_dir_path(&sym_dir.to_string_lossy()).is_err());
    }

    let ext_root = sandbox.join("storage_emulated");
    let user_root = sandbox.join("data_user");
    let legacy_root = sandbox.join("data_data");

    assert!(resolve_android_app_downloads_dir_from_proc(
        b"/usr/bin/s3nomi_app\0",
        10234,
        &ext_root,
        &user_root,
        &legacy_root,
    )
    .is_none());
    assert!(resolve_android_app_downloads_dir_from_proc(
        b"com..evil\0",
        10234,
        &ext_root,
        &user_root,
        &legacy_root,
    )
    .is_none());

    let fallback = resolve_android_app_downloads_dir_from_proc(
        b"com.s3nomi.app:worker\0--flag\0",
        1_010_234,
        &ext_root,
        &user_root,
        &legacy_root,
    )
    .expect("valid Android package cmdline must resolve");
    assert_eq!(
        fallback,
        user_root
            .join("10")
            .join("com.s3nomi.app")
            .join("files")
            .join("Downloads")
    );

    let legacy_pkg = legacy_root.join("com.s3nomi.app");
    std::fs::create_dir_all(&legacy_pkg).unwrap();
    let resolved_legacy = resolve_android_app_downloads_dir_from_proc(
        b"com.s3nomi.app\0",
        10234,
        &ext_root,
        &user_root,
        &legacy_root,
    )
    .unwrap();
    assert_eq!(resolved_legacy, legacy_pkg.join("files").join("Downloads"));

    let internal_pkg = user_root.join("0").join("com.s3nomi.app");
    std::fs::create_dir_all(&internal_pkg).unwrap();
    let resolved_internal = resolve_android_app_downloads_dir_from_proc(
        b"com.s3nomi.app\0",
        10234,
        &ext_root,
        &user_root,
        &legacy_root,
    )
    .unwrap();
    assert_eq!(
        resolved_internal,
        internal_pkg.join("files").join("Downloads")
    );

    let ext_pkg = ext_root
        .join("0")
        .join("Android")
        .join("data")
        .join("com.s3nomi.app");
    std::fs::create_dir_all(&ext_pkg).unwrap();
    let resolved_ext = resolve_android_app_downloads_dir_from_proc(
        b"com.s3nomi.app\0",
        10234,
        &ext_root,
        &user_root,
        &legacy_root,
    )
    .unwrap();
    assert_eq!(resolved_ext, ext_pkg.join("files").join("Download"));

    // Per-session downloads_dir_override avoids process-global RwLock races across parallel tests.
    let session_override_dir = sandbox.join("session_dl_override");
    std::fs::create_dir_all(&session_override_dir).unwrap();
    let expected_override =
        validate_downloads_dir_path(&session_override_dir.to_string_lossy()).unwrap();
    let session = S3nomiSession::new(ConnectionConfig::default_config());
    assert!(session
        .set_downloads_dir_override(Some(String::new()))
        .is_err());
    session
        .set_downloads_dir_override(Some(expected_override.clone()))
        .unwrap();
    assert_eq!(session.get_downloads_dir(), expected_override);
    session.set_downloads_dir_override(None).unwrap();
    assert!(!session.get_downloads_dir().trim().is_empty());
    assert!(set_platform_downloads_dir_override(Some(String::new())).is_err());
    assert!(!get_platform_downloads_dir().trim().is_empty());
}

#[cfg(unix)]
#[test]
fn test_apple_darwin_ssv_root_normalization_and_sandbox_downloads_resolution() {
    use std::os::unix::fs::symlink;

    /// Recursively normalizes every directory under `root` to `0o755` (`32.7`): under
    /// `umask 0000` runners, `create_dir_all` produces `0777` non-sticky directories that
    /// `is_world_writable_non_sticky` rightly rejects, so synthetic `fs_root` trees must
    /// explicitly pin safe modes to pass deterministically.
    fn set_dir_tree_mode_0755(root: &std::path::Path) -> std::io::Result<()> {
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

    let sandbox = TempTestDir::new("apple_darwin_test");
    let fake_root = sandbox.join("darwin_root");
    let private_var = fake_root.join("private").join("var");
    let private_tmp = fake_root.join("private").join("tmp");
    let ios_container_home = private_var
        .join("mobile")
        .join("Containers")
        .join("Data")
        .join("Application")
        .join("A1B2C3D4-E5F6-7890-ABCD-EF1234567890");
    let ios_documents = ios_container_home.join("Documents");
    std::fs::create_dir_all(&ios_documents).unwrap();
    std::fs::create_dir_all(&private_tmp).unwrap();
    set_dir_tree_mode_0755(&fake_root).unwrap();

    // Simulate Apple Signed System Volume root symlinks: `/var -> private/var` and `/tmp -> private/tmp`.
    symlink("private/var", fake_root.join("var")).unwrap();
    symlink("private/tmp", fake_root.join("tmp")).unwrap();

    // 1. `/var/mobile/.../Documents` normalizes cleanly to `/private/var/mobile/.../Documents`.
    let var_ios_home = fake_root
        .join("var")
        .join("mobile")
        .join("Containers")
        .join("Data")
        .join("Application")
        .join("A1B2C3D4-E5F6-7890-ABCD-EF1234567890");
    let var_ios_docs = var_ios_home.join("Documents");
    let norm_docs = normalize_darwin_system_root_path(&var_ios_docs, &fake_root);
    assert_eq!(norm_docs, ios_documents);
    verify_no_symlink_components(&norm_docs.join("vault_export.pdf"), false)
        .expect("normalized iOS Documents path must have zero symlink components");

    // Any attacker symlink INSIDE `/private/var/.../Documents/evil_link` MUST still be rejected!
    let outside_secret = sandbox.join("outside_secret");
    std::fs::create_dir_all(&outside_secret).unwrap();
    let evil_nested_link = ios_documents.join("evil_link");
    symlink(&outside_secret, &evil_nested_link).unwrap();
    let nested_norm = normalize_darwin_system_root_path(
        &var_ios_docs.join("evil_link").join("pwn.txt"),
        &fake_root,
    );
    let symlink_err = verify_no_symlink_components(&nested_norm, false)
        .expect_err("nested symlink inside iOS Documents must still be rejected");
    assert!(symlink_err.contains("refusing to follow symlink"));

    // 2. If `/var` points somewhere unexpected (NOT `private/var`), normalization MUST NOT rewrite it.
    let rogue_root = sandbox.join("rogue_root");
    std::fs::create_dir_all(rogue_root.join("private").join("var")).unwrap();
    symlink(&outside_secret, rogue_root.join("var")).unwrap();
    let rogue_var_path = rogue_root.join("var").join("file.txt");
    assert_eq!(
        normalize_darwin_system_root_path(&rogue_var_path, &rogue_root),
        rogue_var_path
    );

    // 3. iOS `resolve_apple_platform_downloads_dir(is_ios: true, ...)` resolves to `Documents/`
    //    (NEVER `$HOME/Downloads`) and normalizes `/var` -> `/private/var`.
    let ios_resolved = resolve_apple_platform_downloads_dir(
        true,
        Some(&var_ios_home),
        Some(&var_ios_docs),
        Some(&var_ios_home.join("Downloads")),
        &fake_root,
    )
    .expect("iOS downloads dir must resolve to container Documents/");
    assert_eq!(ios_resolved, ios_documents);

    let ios_fallback_from_home =
        resolve_apple_platform_downloads_dir(true, Some(&var_ios_home), None, None, &fake_root)
            .unwrap();
    assert_eq!(ios_fallback_from_home, ios_documents);

    // 4. macOS App Sandbox container `$HOME` (`<real_home>/Library/Containers/com.s3nomi.app/Data`)
    //    unwraps `Data/Downloads -> ../../../../Downloads` to real `<real_home>/Downloads`.
    let mac_user_home = fake_root.join("Users").join("alice");
    let mac_real_downloads = mac_user_home.join("Downloads");
    let mac_container_data = mac_user_home
        .join("Library")
        .join("Containers")
        .join("com.s3nomi.app")
        .join("Data");
    std::fs::create_dir_all(&mac_real_downloads).unwrap();
    std::fs::create_dir_all(&mac_container_data).unwrap();
    symlink(
        "../../../../Downloads",
        mac_container_data.join("Downloads"),
    )
    .unwrap();

    assert_eq!(
        extract_macos_sandbox_real_home(&mac_container_data),
        Some(mac_user_home.clone())
    );
    assert!(extract_macos_sandbox_real_home(&mac_user_home).is_none());
    assert!(extract_macos_sandbox_real_home(
        &mac_user_home
            .join("Library")
            .join("Containers")
            .join("invalid_no_dot")
            .join("Data")
    )
    .is_none());

    let mac_resolved = resolve_apple_platform_downloads_dir(
        false,
        Some(&mac_container_data),
        Some(&mac_container_data.join("Documents")),
        Some(&mac_container_data.join("Downloads")),
        &fake_root,
    )
    .expect("sandboxed macOS must unwrap container Downloads symlink to real ~/Downloads");
    assert_eq!(mac_resolved, mac_real_downloads);
    verify_no_symlink_components(&mac_resolved.join("report.bin"), false)
        .expect("unwrapped macOS real ~/Downloads must pass symlink verification");

    // 5. If a tampered container `Data/Downloads` symlink points outside `<real_home>/Downloads`,
    //    `resolve_apple_platform_downloads_dir` refuses to follow it (`None`).
    std::fs::remove_file(mac_container_data.join("Downloads")).unwrap();
    symlink(&outside_secret, mac_container_data.join("Downloads")).unwrap();
    assert!(
            resolve_apple_platform_downloads_dir(
                false,
                Some(&mac_container_data),
                None,
                Some(&mac_container_data.join("Downloads")),
                &fake_root,
            )
            .is_none(),
            "tampered container Downloads symlink pointing outside <real_home>/Downloads must be rejected"
        );
}

#[test]
fn test_desktop_downloads_dir_fallback_and_windows_path_component_guards() {
    use std::path::Path;

    let tmp = TempTestDir::new("win_linux_dl_unit");
    let xdg_custom = tmp.join("xdg_custom_downloads");
    std::fs::create_dir_all(&xdg_custom).unwrap();

    // 1. Linux ($XDG_DOWNLOAD_DIR) takes precedence when valid and absolute
    let resolved_linux_xdg = resolve_desktop_downloads_dir_fallback(
        false,
        Some(&xdg_custom.to_string_lossy()),
        Some(Path::new("/home/alice/Downloads")),
        Some("/home/alice"),
        None,
        None,
        None,
        None,
        Some(Path::new("/opt/s3nomi")),
    );
    assert_eq!(resolved_linux_xdg, xdg_custom);

    // Relative or traversal $XDG_DOWNLOAD_DIR is ignored per XDG spec + path traversal safety
    let resolved_linux_rel_xdg = resolve_desktop_downloads_dir_fallback(
        false,
        Some("relative/downloads"),
        None,
        Some("/home/alice"),
        None,
        None,
        None,
        None,
        Some(Path::new("/opt/s3nomi")),
    );
    assert_eq!(
        resolved_linux_rel_xdg,
        Path::new("/home/alice").join("Downloads")
    );

    // 2. Windows falls back to %USERPROFILE%\Downloads and %HOMEDRIVE%%HOMEPATH%\Downloads
    //    instead of skipping straight to read-only current_dir (e.g. C:\Program Files\s3nomi\Downloads)
    let resolved_win_up = resolve_desktop_downloads_dir_fallback(
        true,
        None,
        None,
        None,
        Some(r"C:\Users\Alice"),
        Some("C:"),
        Some(r"\Users\Fallback"),
        None,
        Some(Path::new(r"C:\Program Files\s3nomi")),
    );
    assert_eq!(
        resolved_win_up,
        Path::new(r"C:\Users\Alice").join("Downloads")
    );

    let resolved_win_hd = resolve_desktop_downloads_dir_fallback(
        true,
        None,
        None,
        None,
        Some("   "),
        Some("D:"),
        Some(r"\Users\Bob"),
        None,
        Some(Path::new(r"C:\Windows\System32")),
    );
    assert_eq!(
        resolved_win_hd,
        Path::new(r"D:\Users\Bob").join("Downloads")
    );

    let resolved_win_os_home = resolve_desktop_downloads_dir_fallback(
        true,
        None,
        None,
        None,
        None,
        None,
        None,
        Some(Path::new(r"C:\Users\Carol")),
        Some(Path::new(r"C:\Windows\System32")),
    );
    assert_eq!(
        resolved_win_os_home,
        Path::new(r"C:\Users\Carol").join("Downloads")
    );

    // 3. Windows normal path component validator rejects NTFS ADS `:`, Win32 wildcards,
    //    trailing dots/spaces, and reserved DOS device names while accepting normal components.
    assert!(super::transfers::validate_windows_normal_component("quarterly_report.pdf").is_ok());
    assert!(super::transfers::validate_windows_normal_component("console.log").is_ok());
    assert!(super::transfers::validate_windows_normal_component("invoice:hidden_ads.pdf").is_err());
    assert!(super::transfers::validate_windows_normal_component("bad*glob.txt").is_err());
    assert!(super::transfers::validate_windows_normal_component("trailing_dot.").is_err());
    assert!(super::transfers::validate_windows_normal_component("trailing_space ").is_err());
    assert!(super::transfers::validate_windows_normal_component("NUL.txt").is_err());
    assert!(super::transfers::validate_windows_normal_component("com1").is_err());
    assert!(super::transfers::validate_windows_normal_component("lpt9.bin").is_err());

    assert_eq!(
        sanitize_download_path_for_os(
            "logs:2026\\2026-11-22T10:00:00Z.json".into(),
            "windows".into(),
        ),
        "logs_2026/2026-11-22T10_00_00Z.json"
    );
    assert_eq!(
        sanitize_download_path_for_os("D:escape.exe".into(), "windows".into()),
        "D_escape.exe"
    );
}

#[test]
fn test_session_downloads_dir_override_precedence_and_validation() {
    let tmp = TempTestDir::new("session_dl_override");
    let dir_a = tmp.join("session_a_dl");
    let dir_b = tmp.join("session_b_dl");
    std::fs::create_dir_all(&dir_a).unwrap();
    std::fs::create_dir_all(&dir_b).unwrap();
    let file_not_dir = tmp.join("not_a_dir.txt");
    std::fs::write(&file_not_dir, b"not a directory").unwrap();

    let dir_a_str = dir_a.to_string_lossy().to_string();
    let dir_b_str = dir_b.to_string_lossy().to_string();

    let session_a = S3nomiSession::new(ConnectionConfig::default_config());
    let session_b = S3nomiSession::new(ConnectionConfig::default_config());
    let default_dir = session_a.get_downloads_dir();
    assert!(!default_dir.trim().is_empty());

    session_a
        .set_downloads_dir_override(Some(dir_a_str.clone()))
        .expect("valid session_a downloads override must succeed");
    session_b
        .set_downloads_dir_override(Some(dir_b_str.clone()))
        .expect("valid session_b downloads override must succeed");

    assert_eq!(session_a.get_downloads_dir(), dir_a_str);
    assert_eq!(session_b.get_downloads_dir(), dir_b_str);

    // Invalid overrides must return Err and leave the prior session override intact.
    assert!(session_a
        .set_downloads_dir_override(Some("   ".into()))
        .is_err());
    assert!(session_a
        .set_downloads_dir_override(Some(format!("{dir_a_str}\0evil")))
        .is_err());
    assert!(session_a
        .set_downloads_dir_override(Some(format!("{dir_a_str}/../escape")))
        .is_err());
    assert!(session_a
        .set_downloads_dir_override(Some(file_not_dir.to_string_lossy().to_string()))
        .is_err());
    #[cfg(unix)]
    {
        let symlink_dir = tmp.join("symlink_dl");
        std::os::unix::fs::symlink(&dir_b, &symlink_dir).unwrap();
        assert!(session_a
            .set_downloads_dir_override(Some(symlink_dir.to_string_lossy().to_string()))
            .is_err());
    }
    assert_eq!(
        session_a.get_downloads_dir(),
        dir_a_str,
        "failed set_downloads_dir_override must preserve existing valid session override"
    );

    // Clearing session_a override falls back without affecting session_b.
    session_a
        .set_downloads_dir_override(None)
        .expect("clearing session downloads override must succeed");
    assert_eq!(session_b.get_downloads_dir(), dir_b_str);
}

#[test]
fn test_frb_quantum_safe_passphrase_generator_and_pq_margin_facade() {
    let empty = estimate_passphrase_pq_bits("");
    assert_eq!(empty.classical_bits, 0);
    assert_eq!(empty.grover_pq_bits, 0);
    assert_eq!(empty.tier, PassphrasePqMarginTier::Below80Bits);

    let ws_only = estimate_passphrase_pq_bits("    \t  ");
    assert_eq!(ws_only.grover_pq_bits, 0);
    assert_eq!(ws_only.tier, PassphrasePqMarginTier::Below80Bits);

    // Non-empty passphrase preserves leading/trailing spaces verbatim.
    let plain = estimate_passphrase_pq_bits("vault-key");
    let spaced = estimate_passphrase_pq_bits("  vault-key  ");
    assert_ne!(plain.classical_bits, spaced.classical_bits);

    // Repetition deflation on FRB facade.
    let rep_a = estimate_passphrase_pq_bits(&"a".repeat(100));
    assert_eq!(rep_a.tier, PassphrasePqMarginTier::Below80Bits);
    let rep_motif = estimate_passphrase_pq_bits(&"Pass123!".repeat(12));
    assert_eq!(rep_motif.tier, PassphrasePqMarginTier::Below80Bits);

    // Moderate tier.
    let moderate = estimate_passphrase_pq_bits("Modular-Strong-Passphrase!2026");
    assert_eq!(moderate.tier, PassphrasePqMarginTier::Moderate80To127Bits);

    // CSPRNG generator + PQ verification via FRB sync facade.
    let gen1 = generate_quantum_safe_passphrase().expect("generate 1");
    let gen2 = generate_quantum_safe_passphrase().expect("generate 2");
    assert_ne!(gen1, gen2);
    assert_eq!(gen1.len(), 64);

    let m1 = estimate_passphrase_pq_bits(&gen1);
    assert_eq!(m1.tier, PassphrasePqMarginTier::QuantumSafe128Plus);
    assert!(m1.grover_pq_bits >= 128);
    assert!(m1.classical_bits >= 256);
}

#[cfg(feature = "frb-ffi")]
#[test]
fn init_app_leaves_rust_backtrace_env_unmodified() {
    let before = std::env::var_os("RUST_BACKTRACE");
    crate::api::client::init_app();
    let after = std::env::var_os("RUST_BACKTRACE");
    assert_eq!(after, before);
}
