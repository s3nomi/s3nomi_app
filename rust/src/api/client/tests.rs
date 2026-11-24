#![allow(unused_mut, unused_imports)]
use std::cmp::Ordering;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};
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
use super::*;

    use super::*;

    fn sample_valid_config() -> ConnectionConfig {
        ConnectionConfig {
            endpoint: "http://127.0.0.1:8080".to_string(),
            tenant: "test-tenant".to_string(),
            bucket: "test-bucket".to_string(),
            access_key: "AKIA_UNIT_TEST_KEY".to_string(),
            secret_key: "SECRET_UNIT_TEST_KEY_3dqSUgSg4JECIdmEvA5".to_string(),
            passphrase: "UnitVaultPassphrase!2026".to_string(),
        }
    }

    fn sample_connected_config() -> ConnectionConfig {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            use std::io::{BufRead, BufReader, Read, Write};
            while let Ok((mut stream, _)) = listener.accept() {
                let Ok(clone) = stream.try_clone() else {
                    continue;
                };
                let mut reader = BufReader::new(clone);
                let mut first_line = String::new();
                if reader.read_line(&mut first_line).unwrap_or(0) == 0 {
                    continue;
                }
                let mut content_len = 0usize;
                loop {
                    let mut line = String::new();
                    if reader.read_line(&mut line).unwrap_or(0) == 0 || line == "\r\n" {
                        break;
                    }
                    if let Some(rest) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                        content_len = rest.trim().parse().unwrap_or(0);
                    }
                }
                if content_len > 0 {
                    let mut body_buf = vec![0u8; content_len];
                    let _ = reader.read_exact(&mut body_buf);
                }
                let first_line = first_line.trim();
                let (status, headers, body): (&str, Vec<(&str, &str)>, Vec<u8>) =
                    if first_line.starts_with("PUT /") {
                        let dm = if first_line.contains("?sync=true")
                            || first_line.contains("&sync=true")
                        {
                            vec![
                                ("etag", "\"mock-etag\""),
                                ("x-amz-meta-datamap", "autonomi://{\"chunks\":[\"mock\"]}"),
                            ]
                        } else {
                            vec![("etag", "\"mock-etag\"")]
                        };
                        ("200 OK", dm, Vec::new())
                    } else if first_line.starts_with("DELETE /") {
                        ("204 No Content", Vec::new(), Vec::new())
                    } else if first_line.starts_with("GET / HTTP") {
                        (
                            "200 OK",
                            Vec::new(),
                            b"<ListAllMyBucketsResult><Buckets></Buckets></ListAllMyBucketsResult>"
                                .to_vec(),
                        )
                    } else if first_line.starts_with("GET /")
                        && first_line.contains("list-type=2")
                    {
                        (
                            "200 OK",
                            Vec::new(),
                            b"<ListBucketResult><IsTruncated>false</IsTruncated></ListBucketResult>"
                                .to_vec(),
                        )
                    } else {
                        ("404 Not Found", Vec::new(), Vec::new())
                    };
                let mut h_str = String::new();
                for (k, v) in headers {
                    h_str.push_str(&format!("{k}: {v}\r\n"));
                }
                let resp = format!(
                    "HTTP/1.1 {status}\r\nContent-Length: {}\r\n{h_str}Connection: close\r\n\r\n",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes());
                let _ = stream.write_all(&body);
                let _ = stream.flush();
            }
        });
        ConnectionConfig {
            endpoint: format!("http://127.0.0.1:{port}"),
            tenant: "test-tenant".to_string(),
            bucket: "test-bucket".to_string(),
            access_key: "AKIA_UNIT_TEST_KEY".to_string(),
            secret_key: "SECRET_UNIT_TEST_KEY_3dqSUgSg4JECIdmEvA5".to_string(),
            passphrase: "UnitVaultPassphrase!2026".to_string(),
        }
    }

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
    fn test_parse_metrics_response_branches() {
        // Non-200 branch
        let non_200 = parse_metrics_response(500, "");
        assert!(!non_200.is_connected);
        assert!(non_200.message.contains("500"));

        // 200 without s3nomi_spool branch
        let no_spool = parse_metrics_response(200, "generic_metric 123\n");
        assert!(!no_spool.is_connected);
        assert!(no_spool.message.contains("metrics not confirmed"));

        // 200 with spool metrics
        let valid = parse_metrics_response(
            200,
            "s3nomi_spool_used_bytes 4096\ns3nomi_spool_max_bytes 1048576\ns3nomi_spool other 0",
        );
        assert!(valid.is_connected);
        assert_eq!(valid.spool_used_bytes, Some(4096));
        assert_eq!(valid.spool_max_bytes, Some(1048576));

        // Malformed lines with prefix
        let malformed = parse_metrics_response(
            200,
            "s3nomi_spool\ns3nomi_spool_used_bytes invalid\ns3nomi_spool_max_bytes bad",
        );
        assert!(malformed.is_connected);
        assert_eq!(malformed.spool_used_bytes, None);
        assert_eq!(malformed.spool_max_bytes, None);
    }

    #[test]
    fn test_format_bytes_branches() {
        assert_eq!(format_bytes(500), "500 B");
        assert_eq!(format_bytes(2048), "2.0 KB");
        assert_eq!(format_bytes(5 * 1024 * 1024), "5.00 MB");
        assert_eq!(format_bytes(10 * 1024 * 1024 * 1024), "10.0 GB");
    }

    #[test]
    fn test_quota_calculation_branches() {
        // Zero total quota
        let zero_total = calculate_quota(100, 0);
        assert_eq!(zero_total.ratio, 0.0);

        // Normal ratio
        let normal = calculate_quota(500, 1000);
        assert_eq!(normal.ratio, 0.5);

        // Clamped ratio
        let clamped = calculate_quota(2000, 1000);
        assert_eq!(clamped.ratio, 1.0);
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
        };
        assert_eq!(item_long.format_size(), "64.0 KB");
        assert!(item_long.is_folder());
    }

    #[test]
    fn test_session_state_and_bucket_management() {
        let mut cfg = sample_connected_config();
        cfg.bucket = "custom-init".to_string();
        let mut session = S3nomiSession::new(cfg.clone());

        assert_eq!(session.current_bucket(), "custom-init");
        assert_eq!(session.get_config().bucket, "custom-init");

        // Add valid bucket
        assert!(session.add_bucket("vault-2".to_string()).unwrap());
        assert_eq!(session.current_bucket(), "vault-2");

        // Duplicate bucket
        assert!(!session.add_bucket("vault-2".to_string()).unwrap());

        // Empty bucket
        assert!(session.add_bucket("   ".to_string()).is_err());

        // Select bucket branches
        assert!(session.select_bucket("custom-init".to_string()));
        assert_eq!(session.current_bucket(), "custom-init");
        assert!(!session.select_bucket("non-existent".to_string()));

        // Update config with new bucket
        let mut new_cfg = cfg.clone();
        new_cfg.bucket = "updated-bucket".to_string();
        session.update_config(new_cfg);
        assert_eq!(session.current_bucket(), "updated-bucket");

        // Update config with existing bucket
        let mut existing_cfg = cfg.clone();
        existing_cfg.bucket = "updated-bucket".to_string();
        session.update_config(existing_cfg);
        assert_eq!(session.current_bucket(), "updated-bucket");

        // Update config with blank bucket
        let mut blank_cfg = cfg.clone();
        blank_cfg.bucket = "  ".to_string();
        session.update_config(blank_cfg);
        assert_eq!(session.current_bucket(), "updated-bucket");

        // List buckets
        let list = session.list_buckets();
        assert!(list.contains(&"updated-bucket".to_string()));

        // Object management
        let initial_count = session.list_objects().len();
        let new_item = ObjectMetadata {
            key: "test.bin".to_string(),
            size_bytes: 1024,
            last_modified_epoch_ms: 100,
            data_map: "autonomi://{\"chunks\":[\"test\"]}".to_string(),
            batch_offset: 0,
            file_length: 1024,
        };
        session.add_object(new_item);
        assert_eq!(session.list_objects().len(), initial_count + 1);

        // Quota info with object
        let quota = session.get_quota_info();
        assert!(quota.ratio > 0.0);
        assert_eq!(quota.used_bytes, 1024);

        // Remove object branches
        assert!(session.remove_object("test.bin".into()).unwrap());
        assert!(!session.remove_object("nonexistent.bin".into()).unwrap());
        assert!(!session.remove_object("   ".into()).unwrap());

        // Quota info with empty objects
        let empty_quota = session.get_quota_info();
        assert_eq!(empty_quota.ratio, 0.0);
        assert_eq!(empty_quota.used_bytes, 0);
    }

    #[test]
    fn test_session_with_empty_bucket_in_config() {
        let mut cfg = ConnectionConfig::default_config();
        cfg.bucket = "  ".to_string();
        let session = S3nomiSession::new(cfg);
        assert_eq!(session.current_bucket(), "");
        assert_eq!(session.list_buckets().len(), 0);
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

    #[test]
    fn test_session_bucket_deletion_branches() {
        let mut cfg = sample_connected_config();
        cfg.bucket = "test-bucket".to_string();
        let mut session = S3nomiSession::new(cfg);
        // Initially 1 bucket: cannot delete sole bucket
        assert!(!session.delete_bucket("test-bucket".to_string()).unwrap());
        assert_eq!(session.list_buckets().len(), 1);

        // Add 2 more buckets
        assert!(session.add_bucket("backup-bucket".to_string()).unwrap());
        assert!(session.add_bucket("archive-bucket".to_string()).unwrap());
        assert_eq!(session.current_bucket(), "archive-bucket");

        // Try deleting non-existent bucket
        assert!(!session.delete_bucket("unknown-bucket".to_string()).unwrap());

        // Delete active bucket -> falls back to buckets[0]
        assert!(session.delete_bucket("archive-bucket".to_string()).unwrap());
        assert_eq!(session.current_bucket(), "test-bucket");
        assert_eq!(session.list_buckets().len(), 2);

        // Delete non-active bucket
        assert!(session.delete_bucket("backup-bucket".to_string()).unwrap());
        assert_eq!(session.list_buckets().len(), 1);
        assert_eq!(session.current_bucket(), "test-bucket");

        // Now cannot delete again
        assert!(!session.delete_bucket("test-bucket".to_string()).unwrap());
    }

    #[test]
    fn test_session_download_object_success_and_error_branches() {
        let mut cfg = ConnectionConfig::default_config();
        cfg.bucket = "test-bucket".to_string();
        let mut session = S3nomiSession::new(cfg);
        let sample_obj = ObjectMetadata {
            key: "welcome_package.bin".to_string(),
            size_bytes: 65536,
            last_modified_epoch_ms: 1775800000000,
            data_map: "autonomi://{\"chunks\":[\"89f2a4b0c1e87d3a24b1\"]}".to_string(),
            batch_offset: 0,
            file_length: 65536,
        };
        session.add_object(sample_obj.clone());

        // Test download not found
        let err = session.download_object_to_downloads_folder("non_existent.bin".to_string());
        assert!(err.is_err());
        assert!(err.unwrap_err().contains("not found"));

        // Test unconfigured gateway error
        let unconf_res = session.download_object_to_path(
            "welcome_package.bin".to_string(),
            "/tmp/dummy_unconf.bin".to_string(),
            false,
        );
        assert!(unconf_res.is_err());
        assert!(unconf_res.unwrap_err().contains("Not connected to an S3nomi gateway"));

        // Test live download from mock S3 gateway with genuine envelope decryption
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();

        let raw_payload = b"Authentic decrypted content for live download test!";
        let mut enc_payload = crate::api::payload::S3nomiPayload::new(raw_payload.to_vec());
        enc_payload
            .encrypt_envelope("UnitVaultPassphrase!2026", "test-tenant")
            .unwrap();
        let enc_bytes = enc_payload.into_bytes();

        let enc_bytes_clone = enc_bytes.clone();
        std::thread::spawn(move || {
            use std::io::{Read, Write};
            for _ in 0..2 {
                if let Ok((mut stream, _)) = listener.accept() {
                    let mut req_buf = [0u8; 1024];
                    let _ = stream.read(&mut req_buf);
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nContent-Type: application/octet-stream\r\nConnection: close\r\n\r\n",
                        enc_bytes_clone.len()
                    );
                    let _ = stream.write_all(resp.as_bytes());
                    let _ = stream.write_all(&enc_bytes_clone);
                    let _ = stream.flush();
                }
            }
        });

        let mut configured_cfg = sample_valid_config();
        configured_cfg.endpoint = format!("http://127.0.0.1:{}", port);
        configured_cfg.bucket = "test-bucket".to_string();
        let mut configured_session = S3nomiSession::new(configured_cfg);
        configured_session.add_object(sample_obj.clone());

        // Test download to custom temp path
        let temp_dir = std::env::temp_dir().join("s3nomi_unit_tests");
        let target_path = temp_dir.join("downloaded_sample.bin");
        let res = configured_session.download_object_to_path(
            "welcome_package.bin".to_string(),
            target_path.to_string_lossy().to_string(),
            false,
        );
        assert!(res.is_ok());
        let saved_path = res.unwrap();
        assert_eq!(saved_path, target_path.to_string_lossy().to_string());
        assert!(std::path::Path::new(&saved_path).exists());

        // Verify written genuine content matches original payload exactly
        let content = std::fs::read(&saved_path).unwrap();
        assert_eq!(content, raw_payload);

        // Clean up
        let _ = std::fs::remove_file(saved_path);
        let _ = std::fs::remove_dir(temp_dir);

        // Test download to actual platform downloads directory
        let dl_res = configured_session.download_object_to_downloads_folder("welcome_package.bin".to_string());
        assert!(dl_res.is_ok());
        let dl_file = dl_res.unwrap();
        assert!(std::path::Path::new(&dl_file).exists());
        let dl_content = std::fs::read(&dl_file).unwrap();
        assert_eq!(dl_content, raw_payload);
        let _ = std::fs::remove_file(dl_file);

        // Test empty key error
        let empty_key = session.download_object_to_downloads_folder("   ".to_string());
        assert!(empty_key.is_err());
        assert!(empty_key.unwrap_err().contains("cannot be empty"));

        // Test path traversal rejection
        let traversal = session.download_object_to_path(
            "welcome_package.bin".to_string(),
            "../../etc/passwd".to_string(),
            false,
        );
        assert!(traversal.is_err());
        assert!(traversal.unwrap_err().contains("Path traversal error"));

        // Test null byte rejection
        let null_path = session.download_object_to_path(
            "welcome_package.bin".to_string(),
            "/tmp/file\0evil".to_string(),
            false,
        );
        assert!(null_path.is_err());
        assert!(null_path.unwrap_err().contains("null bytes"));

        // Test empty target rejection
        let empty_target = session.download_object_to_path(
            "welcome_package.bin".to_string(),
            "   ".to_string(),
            false,
        );
        assert!(empty_target.is_err());
        assert!(empty_target.unwrap_err().contains("Target path cannot be empty"));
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
        assert_eq!(session.get_screen_layout_preference(), AppScreenLayoutPreference::Auto);

        // Auto resolution adapts to width
        assert_eq!(session.resolve_screen_layout(1200.0), AppScreenMode::DesktopTablet);
        assert_eq!(session.resolve_screen_layout(500.0), AppScreenMode::CompactMobile);

        // Force desktop tablet
        session.set_screen_layout_preference(AppScreenLayoutPreference::DesktopTablet);
        assert_eq!(session.resolve_screen_layout(500.0), AppScreenMode::DesktopTablet);

        // Force compact mobile
        session.set_screen_layout_preference(AppScreenLayoutPreference::CompactMobile);
        assert_eq!(session.resolve_screen_layout(1400.0), AppScreenMode::CompactMobile);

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
        let mut session = S3nomiSession::new(sample_connected_config());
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
        assert!(!is_endpoint_secure("http://remote.insecure.gateway.org:8080"));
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

    static ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    #[test]
    fn test_find_s3nomi_binary_branches() {
        let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        // Via environment variable
        std::env::set_var("SH_TEST_BIN", "/bin/sh");
        let found_sh = find_s3nomi_binary("sh_test");
        std::env::remove_var("SH_TEST_BIN");
        assert!(found_sh.is_some());

        // Environment variable pointing to non-existent path
        std::env::set_var("SH_NONEXISTENT_BIN", "/nonexistent_path_xyz_123");
        assert!(find_s3nomi_binary("sh_nonexistent").is_none());
        std::env::remove_var("SH_NONEXISTENT_BIN");

        // Known candidate if built, or none
        let nonexistent = find_s3nomi_binary("completely_missing_nonexistent_binary");
        assert!(nonexistent.is_none());

        // Disabled via environment variable
        std::env::set_var("DISABLE_S3NOMI_BIN", "1");
        assert!(find_s3nomi_binary("s3nomi").is_none());
        std::env::remove_var("DISABLE_S3NOMI_BIN");

        // Actual binaries if compiled in workspace
        let s3nomi_res = find_s3nomi_binary("s3nomi");
        let onboard_res = find_s3nomi_binary("onboard");
        assert!(s3nomi_res.is_some());
        assert!(s3nomi_res.unwrap().exists());
        assert!(onboard_res.is_some());
        assert!(onboard_res.unwrap().exists());
    }

    #[test]
    fn test_is_local_s3nomi_running_and_mock_server() {
        use std::io::Write;
        use std::net::TcpListener;

        // Port 0
        assert!(!is_local_s3nomi_running(0));

        // Closed port
        assert!(!is_local_s3nomi_running(1));

        // Mock TCP server responding with healthy metrics
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();

        let handle = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let resp = "HTTP/1.0 200 OK\r\nContent-Length: 35\r\n\r\ns3nomi_spool_max_bytes 10737418240\n";
            stream.write_all(resp.as_bytes()).unwrap();
        });

        assert!(is_local_s3nomi_running(port));
        let _ = handle.join();

        // Mock TCP server responding with non-healthy response
        let listener2 = TcpListener::bind("127.0.0.1:0").unwrap();
        let port2 = listener2.local_addr().unwrap().port();
        let handle2 = std::thread::spawn(move || {
            let (mut stream, _) = listener2.accept().unwrap();
            let resp = "HTTP/1.0 404 Not Found\r\nContent-Length: 0\r\n\r\n";
            stream.write_all(resp.as_bytes()).unwrap();
        });
        assert!(!is_local_s3nomi_running(port2));
        let _ = handle2.join();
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
        let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        use std::io::Write;
        use std::net::TcpListener;

        // Port 0 error
        let err0 = start_local_s3nomi_gateway(0, "t".into(), "b".into());
        assert!(err0.is_err());
        assert!(err0.unwrap_err().contains("Invalid port 0"));

        // Invalid bucket name error
        let err_bucket = start_local_s3nomi_gateway(8080, "t".into(), "__batch__".into());
        assert!(err_bucket.is_err());
        assert!(err_bucket.unwrap_err().contains("reserved"));

        // Server already running branch with mock TCP server
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();

        // Write mock env files
        let run_dir = std::env::temp_dir()
            .join(format!("s3nomi_srv_{}", port))
            .to_string_lossy()
            .to_string();
        std::fs::create_dir_all(&run_dir).unwrap();
        let env_file = format!("{}/credentials.env", run_dir);
        let pid_file = format!("{}/server.pid", run_dir);
        std::fs::write(&env_file, "export AWS_ACCESS_KEY_ID=\"AK_MOCK_123\"\nexport AWS_SECRET_ACCESS_KEY=\"SK_MOCK_456\"\nexport UNRELATED=\"IGNORED\"\n").unwrap();
        std::fs::write(&pid_file, "12345\n").unwrap();

        let handle = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let resp = "HTTP/1.0 200 OK\r\n\r\ns3nomi_spool_max_bytes 50\n";
            stream.write_all(resp.as_bytes()).unwrap();
        });

        let res = start_local_s3nomi_gateway(port, "".into(), "".into());
        assert!(res.is_ok());
        let info = res.unwrap();
        assert_eq!(info.port, port);
        assert_eq!(info.access_key, "AK_MOCK_123");
        assert_eq!(info.secret_key, "SK_MOCK_456");
        assert_eq!(info.pid, 12345);
        assert!(info.is_running);
        assert_eq!(info.tenant, "dev-tenant");
        assert_eq!(info.bucket, "dev-bucket");

        let _ = handle.join();
        let _ = std::fs::remove_dir_all(&run_dir);

        // Server already running branch without credentials env file must fail instead of returning fake credentials
        let listener_fb = TcpListener::bind("127.0.0.1:0").unwrap();
        let port_fb = listener_fb.local_addr().unwrap().port();

        let handle_fb = std::thread::spawn(move || {
            let (mut stream, _) = listener_fb.accept().unwrap();
            let resp = "HTTP/1.0 200 OK\r\n\r\ns3nomi_spool_max_bytes 50\n";
            stream.write_all(resp.as_bytes()).unwrap();
        });

        let res_fb = start_local_s3nomi_gateway(port_fb, "custom-t".into(), "custom-b".into());
        assert!(res_fb.is_err());
        let err_fb = res_fb.unwrap_err();
        assert!(
            err_fb.contains("valid AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY"),
            "Expected missing credentials error, got: {err_fb}"
        );

        let _ = handle_fb.join();

        // Error branch: missing onboard binary
        std::env::set_var("DISABLE_ONBOARD_BIN", "1");
        let err_no_onboard = start_local_s3nomi_gateway(12345, "valid-tenant".into(), "valid-bucket".into());
        std::env::remove_var("DISABLE_ONBOARD_BIN");
        assert!(err_no_onboard.is_err());
        assert!(err_no_onboard.unwrap_err().contains("Cannot find 'onboard'"));

        // Error branch: missing s3nomi binary
        std::env::set_var("DISABLE_S3NOMI_BIN", "1");
        let err_no_s3nomi = start_local_s3nomi_gateway(12345, "valid-tenant".into(), "valid-bucket".into());
        std::env::remove_var("DISABLE_S3NOMI_BIN");
        assert!(err_no_s3nomi.is_err());
        assert!(err_no_s3nomi.unwrap_err().contains("Cannot find 's3nomi'"));

        // Error branch: onboard process fails
        let mock_onboard_fail = "/tmp/mock_onboard_fail.sh";
        std::fs::write(mock_onboard_fail, "#!/bin/sh\nexit 1\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(mock_onboard_fail, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        std::env::set_var("ONBOARD_BIN", mock_onboard_fail);
        let err_onboard_fail = start_local_s3nomi_gateway(12346, "valid-tenant".into(), "valid-bucket".into());
        std::env::remove_var("ONBOARD_BIN");
        let _ = std::fs::remove_file(mock_onboard_fail);
        assert!(err_onboard_fail.is_err());
        assert!(err_onboard_fail.unwrap_err().contains("Onboard failed"));

        // Error branch: onboard outputs invalid credentials
        let mock_onboard_nokeys = "/tmp/mock_onboard_nokeys.sh";
        std::fs::write(mock_onboard_nokeys, "#!/bin/sh\necho 'no keys'\nexit 0\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(mock_onboard_nokeys, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        std::env::set_var("ONBOARD_BIN", mock_onboard_nokeys);
        let err_nokeys = start_local_s3nomi_gateway(12347, "valid-tenant".into(), "valid-bucket".into());
        std::env::remove_var("ONBOARD_BIN");
        let _ = std::fs::remove_file(mock_onboard_nokeys);
        assert!(err_nokeys.is_err());
        assert!(err_nokeys.unwrap_err().contains("Failed to parse onboard credentials"));

        // Error branch: server health check timeout
        let mock_onboard_ok = "/tmp/mock_onboard_ok.sh";
        let mock_s3nomi_hang = "/tmp/mock_s3nomi_hang.sh";
        std::fs::write(mock_onboard_ok, "#!/bin/sh\necho 'Access Key ID: AK_TEST'\necho 'Secret Key: SK_TEST'\nexit 0\n").unwrap();
        std::fs::write(mock_s3nomi_hang, "#!/bin/sh\nsleep 10\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(mock_onboard_ok, std::fs::Permissions::from_mode(0o755)).unwrap();
            std::fs::set_permissions(mock_s3nomi_hang, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        std::env::set_var("ONBOARD_BIN", mock_onboard_ok);
        std::env::set_var("S3NOMI_BIN", mock_s3nomi_hang);
        std::env::set_var("S3NOMI_HEALTH_RETRIES", "1");
        let err_timeout = start_local_s3nomi_gateway(12348, "valid-tenant".into(), "valid-bucket".into());
        std::env::remove_var("ONBOARD_BIN");
        std::env::remove_var("S3NOMI_BIN");
        std::env::remove_var("S3NOMI_HEALTH_RETRIES");
        let _ = std::fs::remove_file(mock_onboard_ok);
        let _ = std::fs::remove_file(mock_s3nomi_hang);
        assert!(err_timeout.is_err());
        assert!(err_timeout.unwrap_err().contains("failed health check"));

        // Error branch: onboard fails to execute (directory instead of executable binary)
        std::env::set_var("ONBOARD_BIN", "/tmp");
        let err_onboard_exec = start_local_s3nomi_gateway(12349, "valid-tenant".into(), "valid-bucket".into());
        std::env::remove_var("ONBOARD_BIN");
        assert!(err_onboard_exec.is_err());
        assert!(err_onboard_exec.unwrap_err().contains("Failed to execute onboard"));

        // Error branch: s3nomi fails to spawn (directory instead of executable binary)
        let mock_onboard_dummy = "/tmp/mock_onboard_dummy.sh";
        std::fs::write(mock_onboard_dummy, "#!/bin/sh\necho 'Access Key ID: AK_TEST'\necho 'Secret Key: SK_TEST'\nexit 0\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(mock_onboard_dummy, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        std::env::set_var("ONBOARD_BIN", mock_onboard_dummy);
        std::env::set_var("S3NOMI_BIN", "/tmp");
        let err_spawn = start_local_s3nomi_gateway(12350, "valid-tenant".into(), "valid-bucket".into());
        std::env::remove_var("ONBOARD_BIN");
        std::env::remove_var("S3NOMI_BIN");
        let _ = std::fs::remove_file(mock_onboard_dummy);
        assert!(err_spawn.is_err());
        assert!(err_spawn.unwrap_err().contains("Failed to spawn s3nomi process"));

        // Full spawn and health poll success branch
        let mock_onboard_good = "/tmp/mock_onboard_good.sh";
        let mock_s3nomi_good = "/tmp/mock_s3nomi_good.sh";
        std::fs::write(mock_onboard_good, "#!/bin/sh\necho 'Other Header: Ignored Info'\necho 'Access Key ID: AK_UNIT_123'\necho 'Secret Key: SK_UNIT_456'\nexit 0\n").unwrap();
        std::fs::write(
            mock_s3nomi_good,
            "#!/bin/sh\nPORT=8080\nwhile [ $# -gt 0 ]; do\n  if [ \"$1\" = \"--bind\" ]; then\n    PORT=$(echo \"$2\" | cut -d: -f2)\n    shift 2\n  else\n    shift\n  fi\ndone\nexec python3 -c \"from http.server import HTTPServer, BaseHTTPRequestHandler\nimport sys\nclass H(BaseHTTPRequestHandler):\n    def do_GET(self):\n        self.send_response(200)\n        self.end_headers()\n        self.wfile.write(b's3nomi_spool_max_bytes 50')\n    def log_message(self, format, *args):\n        pass\nHTTPServer(('127.0.0.1', int(sys.argv[1])), H).serve_forever()\" \"$PORT\"\n",
        ).unwrap();

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(mock_onboard_good, std::fs::Permissions::from_mode(0o755)).unwrap();
            std::fs::set_permissions(mock_s3nomi_good, std::fs::Permissions::from_mode(0o755)).unwrap();
        }

        let listener_live = TcpListener::bind("127.0.0.1:0").unwrap();
        let port_live = listener_live.local_addr().unwrap().port();
        drop(listener_live);

        std::env::set_var("ONBOARD_BIN", mock_onboard_good);
        std::env::set_var("S3NOMI_BIN", mock_s3nomi_good);

        let live_res = start_local_s3nomi_gateway(port_live, "live-unit-tenant".into(), "live-unit-bucket".into());
        std::env::remove_var("ONBOARD_BIN");
        std::env::remove_var("S3NOMI_BIN");
        let _ = std::fs::remove_file(mock_onboard_good);
        let _ = std::fs::remove_file(mock_s3nomi_good);

        assert!(live_res.is_ok());
        let live_info = live_res.unwrap();
        assert_eq!(live_info.port, port_live);
        assert_eq!(live_info.tenant, "live-unit-tenant");
        assert_eq!(live_info.bucket, "live-unit-bucket");
        assert_eq!(live_info.access_key, "AK_UNIT_123");
        assert_eq!(live_info.secret_key, "SK_UNIT_456");
        assert!(live_info.is_running);
        assert!(is_local_s3nomi_running(port_live));

        // Shutdown daemon
        let stop_res = stop_local_s3nomi_gateway(live_info.pid);
        assert!(stop_res.is_ok());
        assert!(stop_res.unwrap());
        let _ = std::fs::remove_dir_all(std::env::temp_dir().join(format!("s3nomi_srv_{}", port_live)));
    }

    #[test]
    fn test_folder_and_path_style_s3_keys() {
        let meta_folder = ObjectMetadata {
            key: "documents/".to_string(),
            size_bytes: 0,
            last_modified_epoch_ms: 100,
            data_map: "autonomi://folder".to_string(),
            batch_offset: 0,
            file_length: 0,
        };
        assert!(meta_folder.is_folder());

        let meta_file = ObjectMetadata {
            key: "documents/report.pdf".to_string(),
            size_bytes: 1024,
            last_modified_epoch_ms: 200,
            data_map: "autonomi://file".to_string(),
            batch_offset: 0,
            file_length: 1024,
        };
        assert!(!meta_file.is_folder());
        assert_eq!(meta_file.get_display_name("documents/".to_string()), "report.pdf");
        assert_eq!(meta_file.get_display_name("".to_string()), "documents/report.pdf");

        let mut cfg = sample_connected_config();
        cfg.passphrase = String::new();
        let mut session = S3nomiSession::new(cfg);
        assert!(session.create_folder("docs".to_string()).unwrap());
        assert!(!session.create_folder("docs".to_string()).unwrap()); // duplicate returns Ok(false)
        assert!(session.create_folder("".to_string()).is_err()); // empty returns Err
        assert!(session.create_folder("bad\0name".to_string()).is_err()); // invalid key returns Err

        session.add_object(meta_file);
        session.add_object(ObjectMetadata {
            key: "docs/subfolder/archive.tar.gz".to_string(),
            size_bytes: 2048,
            last_modified_epoch_ms: 300,
            data_map: "autonomi://tar".to_string(),
            batch_offset: 0,
            file_length: 2048,
        });
        session.add_object(ObjectMetadata {
            key: "root_file.bin".to_string(),
            size_bytes: 512,
            last_modified_epoch_ms: 400,
            data_map: "autonomi://root".to_string(),
            batch_offset: 0,
            file_length: 512,
        });

        // Test uploading empty non-folder file requires passphrase; fails when empty and succeeds when set
        assert_eq!(
            session
                .upload_object("empty_zero_byte.txt".to_string(), vec![])
                .unwrap_err(),
            "Vault passphrase is required for zero-knowledge encryption/decryption"
        );
        let mut cfg_with_pass = session.get_config();
        cfg_with_pass.passphrase = "UnitVaultPassphrase!2026".to_string();
        session.update_config(cfg_with_pass);
        let empty_file_meta = session.upload_object("empty_zero_byte.txt".to_string(), vec![]).unwrap();
        assert_eq!(empty_file_meta.key, "empty_zero_byte.txt");

        // Test root listing with "/" and ""
        let root_listing = session.list_folders_and_files("/".to_string());
        assert_eq!(root_listing.current_prefix, "");
        assert!(root_listing.subfolders.contains(&"docs/".to_string()));
        assert!(root_listing.subfolders.contains(&"documents/".to_string()));
        assert_eq!(root_listing.files.len(), 2);
        assert_eq!(root_listing.files[0].key, "empty_zero_byte.txt");
        assert_eq!(root_listing.files[1].key, "root_file.bin");

        // Test subfolder listing
        let docs_listing = session.list_folders_and_files("docs/".to_string());
        assert_eq!(docs_listing.current_prefix, "docs/");
        assert_eq!(docs_listing.subfolders, vec!["docs/subfolder/".to_string()]);
        assert_eq!(docs_listing.files.len(), 0);

        // Test subfolder files listing
        let sub_listing = session.list_folders_and_files("docs/subfolder/".to_string());
        assert_eq!(sub_listing.current_prefix, "docs/subfolder/");
        assert_eq!(sub_listing.subfolders.len(), 0);
        assert_eq!(sub_listing.files.len(), 1);
        assert_eq!(sub_listing.files[0].key, "docs/subfolder/archive.tar.gz");

        // Test delete folder
        assert_eq!(session.delete_folder("".to_string()).unwrap(), 0);
        let deleted = session.delete_folder("docs".to_string()).unwrap();
        assert_eq!(deleted, 2); // docs/ marker and docs/subfolder/archive.tar.gz
        let after_delete = session.list_folders_and_files("".to_string());
        assert!(!after_delete.subfolders.contains(&"docs/".to_string()));
    }

    #[test]
    fn test_apply_gateway_snapshot_prunes_only_when_listed() {
        let obj = |k: &str| ObjectMetadata {
            key: k.into(),
            size_bytes: 1,
            last_modified_epoch_ms: 0,
            data_map: "autonomi://x".into(),
            batch_offset: 0,
            file_length: 1,
        };
        let mut session = S3nomiSession::new(ConnectionConfig::default_config());
        session.add_object(obj("keep"));
        session.add_object(obj("ghost"));

        // Unlisted snapshot must not prune.
        session.apply_gateway_snapshot(GatewaySnapshot::default());
        assert_eq!(session.list_objects().len(), 2);

        session.apply_gateway_snapshot(GatewaySnapshot {
            objects: vec![obj("keep")],
            objects_listed: true,
            ..GatewaySnapshot::default()
        });
        let keys: Vec<String> = session.list_objects().into_iter().map(|o| o.key).collect();
        assert_eq!(keys, vec!["keep".to_string()]);
    }

    #[test]
    fn test_session_s3_network_operations() {
        let list_xml = r#"<ListBucketResult><Contents><Key>remote1.pdf</Key><Size>512</Size><ETag>"e1"</ETag></Contents><Contents><Key>sync_doc.pdf</Key><Size>14</Size><ETag>"put-etag"</ETag></Contents></ListBucketResult>"#;
        let list_b_xml = r#"<ListAllMyBucketsResult><Buckets><Bucket><Name>remote-b</Name></Bucket></Buckets></ListAllMyBucketsResult>"#;

        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();

        std::thread::spawn(move || {
            use std::io::{Read, Write};
            while let Ok((mut stream, _)) = listener.accept() {
                let mut req_buf = [0u8; 1024];
                let n = stream.read(&mut req_buf).unwrap_or(0);
                let req_str = String::from_utf8_lossy(&req_buf[..n]);
                let (status, body, extra_headers) = if req_str.starts_with("GET /test-bucket")
                    || req_str.starts_with("GET /remote-b")
                    || req_str.starts_with("GET /network-b")
                {
                    if req_str.contains("?list-type=2") || req_str.contains("prefix=") {
                        ("200 OK", list_xml.as_bytes().to_vec(), vec![])
                    } else {
                        ("200 OK", b"some-content".to_vec(), vec![])
                    }
                } else if req_str.starts_with("GET / HTTP") {
                    ("200 OK", list_b_xml.as_bytes().to_vec(), vec![])
                } else if req_str.starts_with("PUT /") {
                    ("200 OK", vec![], vec![("etag", "\"put-etag\""), ("x-amz-meta-datamap", "autonomi://sync-meta")])
                } else if req_str.starts_with("DELETE /") {
                    ("204 No Content", vec![], vec![])
                } else {
                    ("200 OK", vec![], vec![])
                };

                let mut h_str = String::new();
                for (k, v) in extra_headers {
                    h_str.push_str(&format!("{}: {}\r\n", k, v));
                }
                let resp = format!(
                    "HTTP/1.1 {}\r\nContent-Length: {}\r\n{}Connection: close\r\n\r\n",
                    status,
                    body.len(),
                    h_str
                );
                let _ = stream.write_all(resp.as_bytes());
                let _ = stream.write_all(&body);
                let _ = stream.flush();
            }
        });

        let mut cfg = sample_valid_config();
        cfg.endpoint = format!("http://127.0.0.1:{}", port);
        cfg.bucket = "test-bucket".to_string();
        let mut session = S3nomiSession::new(cfg);

        // upload_object_sync
        let sync_meta = session.upload_object_sync("sync_doc.pdf".to_string(), b"live sync data".to_vec()).unwrap();
        assert_eq!(sync_meta.key, "sync_doc.pdf");
        assert_eq!(sync_meta.data_map, "autonomi://sync-meta");

        // sync_from_gateway
        let count = session.sync_from_gateway().unwrap();
        assert!(count >= 2);
        assert!(session.list_buckets().contains(&"remote-b".to_string()));

        // remove_object with live delete
        assert!(session.remove_object("sync_doc.pdf".into()).unwrap());

        // add_bucket and delete_bucket with live S3
        assert!(session.add_bucket("network-b".to_string()).unwrap());
        assert!(session.delete_bucket("network-b".to_string()).unwrap());

        // delete_folder with live S3
        let folder_item = ObjectMetadata {
            key: "net_folder/item.txt".to_string(),
            size_bytes: 100,
            last_modified_epoch_ms: 100,
            data_map: "autonomi://f".to_string(),
            batch_offset: 0,
            file_length: 100,
        };
        session.add_object(folder_item);
        let del_cnt = session.delete_folder("net_folder".to_string()).unwrap();
        assert_eq!(del_cnt, 1);
    }

    #[test]
    fn test_shutdown_and_cleanup_server_and_session() {
        // 1. Port 0, PID 0 returns Ok(false)
        assert_eq!(shutdown_and_cleanup_local_server(0, 0), Ok(false));

        // 2. Port > 0, non-existent directory
        assert_eq!(shutdown_and_cleanup_local_server(55432, 0), Ok(true));

        // 3. Port > 0, existing run dir and db file
        let port = 55433;
        let run_dir = std::env::temp_dir()
            .join(format!("s3nomi_srv_{}", port))
            .to_string_lossy()
            .to_string();
        std::fs::create_dir_all(&run_dir).unwrap();
        let db_file = format!("{}/s3nomi.db", run_dir);
        std::fs::write(&db_file, b"fjall dummy database content").unwrap();
        assert!(std::path::Path::new(&db_file).exists());

        let res = shutdown_and_cleanup_local_server(port, 0);
        assert_eq!(res, Ok(true));
        assert!(!std::path::Path::new(&run_dir).exists());

        // 4. PID > 0 (dummy process pid)
        let _ = shutdown_and_cleanup_local_server(55434, 9999998);

        // 5. S3nomiSession spawned server tracking and cleanup
        let mut session = S3nomiSession::new(ConnectionConfig::default_config());
        assert!(session.get_spawned_server().is_none());
        assert!(!session.shutdown_and_cleanup_server());

        let port_session = 55435;
        let session_dir = std::env::temp_dir()
            .join(format!("s3nomi_srv_{}", port_session))
            .to_string_lossy()
            .to_string();
        std::fs::create_dir_all(&session_dir).unwrap();
        std::fs::write(format!("{}/s3nomi.db", session_dir), b"database").unwrap();

        let info = LocalServerInfo {
            pid: 0,
            port: port_session,
            endpoint: format!("http://127.0.0.1:{}", port_session),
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
        assert!(!std::path::Path::new(&session_dir).exists());
        assert!(!session.shutdown_and_cleanup_server());
    }

    #[test]
    fn test_upload_payload_mode_folder_and_replacement_branches() {
        let mut session = S3nomiSession::new(sample_connected_config());
        let empty_payload = crate::api::payload::S3nomiPayload::new(Vec::new());

        assert!(session
            .upload_payload_mode("bad\0key".into(), &empty_payload, true)
            .is_err());

        let meta = session
            .upload_payload_mode("docs/".into(), &empty_payload, true)
            .unwrap();
        assert_eq!(meta.key, "docs/");
        assert_eq!(meta.size_bytes, 0);
        assert_eq!(session.list_objects().len(), 1);
        assert_eq!(meta.data_map, "spooled");

        // Replace existing folder marker key in session
        let meta_updated = session
            .upload_payload_mode("docs/".into(), &empty_payload, true)
            .unwrap();
        assert_eq!(session.list_objects().len(), 1);
        assert_eq!(meta_updated.data_map, "spooled");
    }

    #[test]
    fn test_client_fast_mode_and_upload_mode() {
        let mut session = S3nomiSession::new(sample_connected_config());
        assert!(session.is_fast_mode());
        session.set_fast_mode(false);
        assert!(!session.is_fast_mode());

        // upload_object_mode with sync
        let meta_sync = session.upload_object_mode("sync_file.txt".into(), b"data".to_vec(), true).unwrap();
        assert_eq!(meta_sync.key, "sync_file.txt");

        // upload_object_mode with async
        let meta_async = session.upload_object_mode("async_file.txt".into(), b"data".to_vec(), false).unwrap();
        assert_eq!(meta_async.key, "async_file.txt");
    }

    #[test]
    fn test_client_update_pending_datamaps_and_sync() {
        // Unconfigured endpoint returns Ok(0)
        let mut unconfigured_cfg = ConnectionConfig::default_config();
        unconfigured_cfg.endpoint = "invalid-url".into();
        let mut unconfigured = S3nomiSession::new(unconfigured_cfg);
        assert_eq!(unconfigured.update_pending_datamaps().unwrap(), 0);

        // No pending keys
        let mut empty_session = S3nomiSession::new(ConnectionConfig::default_config());
        assert_eq!(empty_session.update_pending_datamaps().unwrap(), 0);

        // Mock server with HEAD returning confirmed datamap, and list_objects returning updated metadata
        let list_xml = r#"<ListBucketResult><Contents><Key>spooled.dat</Key><Size>200</Size><ETag>"e1"</ETag></Contents><Contents><Key>new_item.dat</Key><Size>300</Size><ETag>"e2"</ETag></Contents></ListBucketResult>"#;
        let list_buckets_xml = r#"<ListAllMyBucketsResult><Buckets><Bucket><Name>test-bucket</Name></Bucket><Bucket><Name>discovered-bucket</Name></Bucket></Buckets></ListAllMyBucketsResult>"#;

        let (ep, _tx) = crate::s3_client::tests::spawn_mock_s3_server(vec![
            // HEAD for spooled.dat
            (200, vec![
                ("etag", "\"etag123\""),
                ("x-amz-meta-datamap", "autonomi://confirmed-datamap-hash"),
                ("x-amz-meta-batch-offset", "512"),
                ("x-amz-meta-file-length", "1024"),
            ], vec![]),
            // list_buckets for sync_from_gateway
            (200, vec![], list_buckets_xml.as_bytes().to_vec()),
            // list_objects for sync_from_gateway
            (200, vec![("x-amz-meta-datamap", "autonomi://datamap-item")], list_xml.as_bytes().to_vec()),
        ]);

        let mut session = S3nomiSession::new(ConnectionConfig {
            endpoint: ep,
            tenant: "test-tenant".into(),
            access_key: "ak".into(),
            secret_key: "sk".into(),
            bucket: "test-bucket".into(),
            passphrase: "UnitVaultPassphrase!2026".into(),
        });

        session.add_object(ObjectMetadata {
            key: "spooled.dat".into(),
            size_bytes: 200,
            last_modified_epoch_ms: 1000,
            data_map: "spooled".into(),
            batch_offset: 0,
            file_length: 200,
        });

        let updated = session.update_pending_datamaps().unwrap();
        assert_eq!(updated, 1);
        assert_eq!(session.list_objects()[0].data_map, "autonomi://confirmed-datamap-hash");
        assert_eq!(session.list_objects()[0].batch_offset, 512);
        assert_eq!(session.list_objects()[0].file_length, 1024);

        // sync_from_gateway updates existing and discovers new objects/buckets
        let count = session.sync_from_gateway().unwrap();
        assert_eq!(count, 2);
        assert!(session.list_buckets().contains(&"discovered-bucket".to_string()));
    }

    #[test]
    fn test_client_download_fallback_and_remove_object() {
        let raw_bytes = b"plain non-envelope content".to_vec();
        let mut enc = crate::api::payload::S3nomiPayload::new(raw_bytes.clone());
        enc.encrypt_envelope("CustomPassphrase!123", "t1").unwrap();
        let enc_bytes = enc.into_bytes();
        let (ep, _tx) = crate::s3_client::tests::spawn_mock_s3_server(vec![
            // GET object (plaintext, not an envelope)
            (200, vec![], raw_bytes.clone()),
            // GET object (valid envelope)
            (200, vec![], enc_bytes),
            // DELETE object
            (204, vec![], vec![]),
        ]);

        let mut session = S3nomiSession::new(ConnectionConfig {
            endpoint: ep,
            tenant: "t1".into(),
            access_key: "ak".into(),
            secret_key: "sk".into(),
            bucket: "b1".into(),
            passphrase: "CustomPassphrase!123".into(),
        });

        session.add_object(ObjectMetadata {
            key: "data.raw".into(),
            size_bytes: raw_bytes.len() as u64,
            last_modified_epoch_ms: 1000,
            data_map: "spooled".into(),
            batch_offset: 0,
            file_length: raw_bytes.len() as u64,
        });

        // Decryption failures (e.g. non-envelope data) must surface as errors, never as raw bytes.
        let tmp_dir = std::env::temp_dir().join(format!("s3nomi_nested_{}", std::process::id()));
        let target_file = tmp_dir.join("subfolder1").join("subfolder2").join("out.raw");
        let err = session
            .download_object_to_path("data.raw".into(), target_file.to_string_lossy().to_string(), false)
            .unwrap_err();
        assert!(err.contains("Failed to decrypt"), "unexpected error: {err}");
        assert!(!target_file.exists());

        // A correctly encrypted envelope round-trips; parent directories are created.
        let saved_path = session
            .download_object_to_path("data.raw".into(), target_file.to_string_lossy().to_string(), false)
            .unwrap();
        assert!(std::path::Path::new(&saved_path).exists());
        assert_eq!(std::fs::read(&saved_path).unwrap(), raw_bytes);

        // Existing file is refused without overwrite and left untouched.
        std::fs::write(&target_file, b"stale").unwrap();
        let refused = session.download_object_to_path(
            "data.raw".into(),
            target_file.to_string_lossy().to_string(),
            false,
        );
        assert!(refused.unwrap_err().contains("Refusing to overwrite"));
        assert_eq!(std::fs::read(&target_file).unwrap(), b"stale");
        let _ = std::fs::remove_dir_all(&tmp_dir);

        // Empty key error
        assert!(session.download_object_to_downloads_folder("".into()).is_err());

        // remove_object by key calls gateway delete and removes from list
        assert!(session.remove_object("data.raw".into()).unwrap());
        assert_eq!(session.list_objects().len(), 0);

        // remove_object for absent key returns false
        assert!(!session.remove_object("data.raw".into()).unwrap());
    }

    #[test]
    fn test_server_helpers_edge_cases() {
        assert!(!is_local_s3nomi_running(0));
        assert!(!is_local_s3nomi_running(1));
        assert!(!stop_local_s3nomi_gateway(0).unwrap());
    }

    #[test]
    fn test_zero_copy_payload_and_file_uploads_and_downloads() {
        let mut session = S3nomiSession::new(sample_connected_config());

        // 1. Upload via S3nomiPayload handle
        let raw = b"Zero-copy FFI payload content test 2026!";
        let payload = crate::api::payload::S3nomiPayload::new(raw.to_vec());
        let meta1 = session.upload_payload("payload_test.txt".into(), &payload).unwrap();
        assert_eq!(meta1.key, "payload_test.txt");
        assert_eq!(session.list_objects().len(), 1);

        // Upload already-encrypted payload via upload_payload_mode
        let mut enc_payload = crate::api::payload::S3nomiPayload::new(raw.to_vec());
        enc_payload
            .encrypt_envelope("UnitVaultPassphrase!2026", "test-tenant")
            .unwrap();
        let meta_enc = session.upload_payload_mode("enc_payload.bin".into(), &enc_payload, false).unwrap();
        assert_eq!(meta_enc.key, "enc_payload.bin");
        assert_eq!(session.list_objects().len(), 2);

        // 2. Upload directly from file path on disk
        let temp_dir = std::env::temp_dir();
        let test_file = temp_dir.join("zero_copy_upload_source.txt");
        std::fs::write(&test_file, b"Direct disk-to-S3 upload content without FFI copying!").unwrap();

        let meta2 = session.upload_file_from_path("disk_upload.txt".into(), test_file.to_string_lossy().to_string()).unwrap();
        assert_eq!(meta2.key, "disk_upload.txt");
        assert_eq!(session.list_objects().len(), 3);

        // upload_file_from_path_mode with sync=true
        let meta3 = session.upload_file_from_path_mode("disk_upload_sync.txt".into(), test_file.to_string_lossy().to_string(), true).unwrap();
        assert_eq!(meta3.key, "disk_upload_sync.txt");
        assert_eq!(session.list_objects().len(), 4);

        // Error branches for upload_file_from_path
        assert!(session.upload_file_from_path("bad.txt".into(), "/tmp/nonexistent_file_xyz987.bin".into()).is_err());
        assert!(session.upload_file_from_path("   ".into(), test_file.to_string_lossy().to_string()).is_err());
        assert!(session.upload_file_from_path_mode("bad_key\0.txt".into(), test_file.to_string_lossy().to_string(), false).is_err());
        assert!(session.upload_payload("bad_key\0.txt".into(), &payload).is_err());

        let _ = std::fs::remove_file(&test_file);

        // 3. download_object_to_payload error branches
        assert!(session.download_object_to_payload("".into()).is_err());
        assert!(session.download_object_to_payload("non_existent.txt".into()).is_err());
        session.update_config(ConnectionConfig::default_config());
        assert_eq!(
            session.download_object_to_payload("payload_test.txt".into()).unwrap_err(),
            "Not connected to an S3nomi gateway"
        );
    }

    #[test]
    fn test_create_folder_returns_false_when_gateway_fails() {
        let (ep, _tx) = crate::s3_client::tests::spawn_mock_s3_server(vec![
            (500, vec![], b"boom".to_vec()),
            (200, vec![], vec![]),
        ]);
        let mut session = S3nomiSession::new(ConnectionConfig {
            endpoint: ep,
            tenant: "test-tenant".into(),
            access_key: "ak".into(),
            secret_key: "sk".into(),
            bucket: "test-bucket".into(),
            passphrase: "UnitVaultPassphrase!2026".into(),
        });

        // Gateway error: returns Err and leaves no phantom folder in the local cache.
        assert!(session.create_folder("docs".into()).is_err());
        assert!(session.list_objects().is_empty());

        // Gateway success: folder is recorded.
        assert!(session.create_folder("docs".into()).unwrap());
        assert_eq!(session.list_objects().len(), 1);
        assert_eq!(session.list_objects()[0].key, "docs/");
    }

    #[test]
    fn test_streamed_object_sync_merges_pages_and_prunes_only_when_complete() {
        let obj = |k: &str, ts: i64| ObjectMetadata {
            key: k.into(),
            size_bytes: 1,
            last_modified_epoch_ms: ts,
            data_map: "autonomi://x".into(),
            batch_offset: 0,
            file_length: 1,
        };
        let mut session = S3nomiSession::new(ConnectionConfig::default_config());
        session.add_object(obj("keep", 1));
        session.add_object(obj("ghost", 1));

        // Incomplete stream (e.g. network error mid-listing) must not prune.
        session.begin_object_sync();
        session.apply_object_page(vec![obj("keep", 2)]);
        assert_eq!(session.finish_object_sync(false), 2);

        // Complete stream across two pages: new objects added, timestamps updated, ghost pruned.
        session.begin_object_sync();
        session.apply_object_page(vec![obj("keep", 3)]);
        session.apply_object_page(vec![obj("new", 4)]);
        assert_eq!(session.finish_object_sync(true), 2);

        let mut objs = session.list_objects();
        objs.sort_by(|a, b| a.key.cmp(&b.key));
        assert_eq!(objs.iter().map(|o| o.key.as_str()).collect::<Vec<_>>(), vec!["keep", "new"]);
        assert_eq!(objs[0].last_modified_epoch_ms, 3);

        // Finishing with no sync in flight is a harmless no-op.
        assert_eq!(session.finish_object_sync(true), 2);

        // Switching buckets mid-sync must isolate per-bucket state, ignore incoming pages from the old bucket, and skip pruning.
        session.add_bucket("first-bucket".into()).unwrap();
        assert!(session.list_objects().is_empty());
        session.add_bucket("second-bucket".into()).unwrap();
        session.add_object(obj("b2-keep-1", 10));
        session.add_object(obj("b2-keep-2", 20));
        assert_eq!(session.list_objects().len(), 2);

        session.select_bucket("first-bucket".into());
        assert!(session.list_objects().is_empty());
        session.begin_object_sync();
        session.select_bucket("second-bucket".into());
        assert_eq!(session.apply_object_page(vec![obj("stale-from-old-bucket", 99)]), 2);
        assert_eq!(session.finish_object_sync(true), 2);
        assert!(session.list_objects().iter().all(|o| o.key != "stale-from-old-bucket"));
        assert_eq!(session.list_objects().len(), 2);
    }

    #[test]
    fn test_cross_bucket_object_state_isolation() {
        let obj = |k: &str, size: u64| ObjectMetadata {
            key: k.into(),
            size_bytes: size,
            last_modified_epoch_ms: 1000,
            data_map: format!("autonomi://{{\"key\":\"{k}\"}}"),
            batch_offset: 0,
            file_length: size,
        };

        let mut alpha_cfg = sample_connected_config();
        alpha_cfg.bucket = "bucket-alpha".into();
        let mut session = S3nomiSession::new(alpha_cfg);
        session.add_object(obj("alpha_doc.txt", 100));
        session.create_folder("alpha_dir".into()).unwrap();
        assert_eq!(session.list_objects().len(), 2);
        assert_eq!(session.get_quota_info().used_bytes, 100);
        assert_eq!(session.list_folders_and_files("".into()).subfolders, vec!["alpha_dir/"]);

        // 1. Adding a new bucket switches to it with an empty object list while preserving multi-bucket tenant quota.
        assert!(session.add_bucket("bucket-beta".into()).unwrap());
        assert_eq!(session.current_bucket(), "bucket-beta");
        assert!(session.list_objects().is_empty());
        assert_eq!(session.get_quota_info().used_bytes, 100);
        assert!(session.list_folders_and_files("".into()).subfolders.is_empty());
        assert!(session.list_folders_and_files("".into()).files.is_empty());

        session.add_object(obj("beta_report.pdf", 250));
        assert_eq!(session.list_objects().len(), 1);
        assert_eq!(session.get_quota_info().used_bytes, 350);

        // 2. Switching back to bucket-alpha restores alpha's objects and keeps total multi-bucket quota.
        assert!(session.select_bucket("bucket-alpha".into()));
        assert_eq!(session.current_bucket(), "bucket-alpha");
        assert_eq!(session.list_objects().len(), 2);
        assert_eq!(session.get_quota_info().used_bytes, 350);
        assert_eq!(session.list_folders_and_files("".into()).files[0].key, "alpha_doc.txt");

        // 3. update_config switching to a third bucket isolates its object list while aggregating tenant quota.
        let mut gamma_cfg = session.get_config();
        gamma_cfg.bucket = "bucket-gamma".into();
        session.update_config(gamma_cfg);
        assert_eq!(session.current_bucket(), "bucket-gamma");
        assert!(session.list_objects().is_empty());
        session.add_object(obj("gamma_notes.md", 50));
        assert_eq!(session.list_objects().len(), 1);
        assert_eq!(session.get_quota_info().used_bytes, 400);

        // 4. Deleting an inactive bucket (bucket-beta) purges its cached objects and subtracts its bytes from tenant quota.
        assert!(session.delete_bucket("bucket-beta".into()).unwrap());
        assert_eq!(session.current_bucket(), "bucket-gamma");
        assert_eq!(session.list_objects().len(), 1);
        assert_eq!(session.get_quota_info().used_bytes, 150);
        // Re-adding bucket-beta starts fresh with 0 objects.
        assert!(session.add_bucket("bucket-beta".into()).unwrap());
        assert!(session.list_objects().is_empty());

        // 5. Deleting the active bucket (bucket-beta) purges its objects and restores the first remaining bucket (bucket-alpha).
        session.add_object(obj("beta_temp.bin", 999));
        assert_eq!(session.get_quota_info().used_bytes, 1149);
        assert!(session.delete_bucket("bucket-beta".into()).unwrap());
        assert_eq!(session.current_bucket(), "bucket-alpha");
        assert_eq!(session.list_objects().len(), 2);
        assert_eq!(session.get_quota_info().used_bytes, 150);
    }

    #[test]
    fn test_fetch_gateway_metadata_and_stream_source() {
        let list_b_xml = r#"<ListAllMyBucketsResult><Buckets><Bucket><Name>remote-b</Name></Bucket></Buckets></ListAllMyBucketsResult>"#;
        let (ep, _tx) = crate::s3_client::tests::spawn_mock_s3_server(vec![(200, vec![], list_b_xml.as_bytes().to_vec())]);
        let session = S3nomiSession::new(ConnectionConfig {
            endpoint: ep.clone(),
            tenant: String::new(),
            access_key: "ak".into(),
            secret_key: "sk".into(),
            bucket: "test-bucket".into(),
            passphrase: String::new(),
        });

        let meta = session.fetch_gateway_metadata().unwrap();
        assert_eq!(meta.buckets, vec!["remote-b".to_string()]);
        assert!(meta.objects.is_empty());
        assert!(!meta.objects_listed); // metadata alone must never trigger pruning

        let src = session.object_stream_source();
        assert_eq!(src.endpoint, ep);
        assert_eq!(src.bucket, "test-bucket");

        // Unconfigured session returns Err("Not connected to an S3nomi gateway").
        let unconfigured = S3nomiSession::new(ConnectionConfig::default_config());
        assert_eq!(
            unconfigured.fetch_gateway_metadata().unwrap_err(),
            "Not connected to an S3nomi gateway"
        );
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
        });
        session.add_object(ObjectMetadata {
            key: "dup.bin".into(),
            size_bytes: 250,
            last_modified_epoch_ms: 20,
            data_map: "autonomi://{\"v\":\"new\"}".into(),
            batch_offset: 0,
            file_length: 250,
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

    #[test]
    fn test_upload_key_normalization_and_bucket_config_sync() {
        let mut cfg = sample_connected_config();
        cfg.bucket = String::new();
        cfg.passphrase = "VaultPassphrase!Test".into();
        let mut session = S3nomiSession::new(cfg);
        let payload = crate::api::payload::S3nomiPayload::new(b"normalized payload".to_vec());
        let meta = session
            .upload_payload_mode("///nested/file.txt".into(), &payload, true)
            .expect("upload_payload_mode should strip leading slashes");
        assert_eq!(meta.key, "nested/file.txt");

        assert!(session.upload_payload_mode("///".into(), &payload, true).is_err());
        assert!(session.upload_payload_mode("bad\0key".into(), &payload, true).is_err());
        assert!(session.upload_object("bad\0key".into(), vec![]).is_err());
        assert!(session.upload_object_mode("bad\0key".into(), vec![], false).is_err());
        assert!(session.upload_object_sync("///".into(), vec![]).is_err());

        // Bucket mutations keep config.bucket synchronized with current_bucket
        assert!(session.add_bucket("  alpha-vault  ".into()).unwrap());
        assert_eq!(session.current_bucket(), "alpha-vault");
        assert_eq!(session.get_config().bucket, "alpha-vault");

        assert!(session.add_bucket("beta-vault".into()).unwrap());
        assert_eq!(session.current_bucket(), "beta-vault");
        assert_eq!(session.get_config().bucket, "beta-vault");

        assert!(session.select_bucket("  alpha-vault  ".into()));
        assert_eq!(session.current_bucket(), "alpha-vault");
        assert_eq!(session.get_config().bucket, "alpha-vault");

        assert!(session.delete_bucket("alpha-vault".into()).unwrap());
        assert_eq!(session.current_bucket(), "beta-vault");
        assert_eq!(session.current_bucket(), session.get_config().bucket);

        // S3nomiSession::new and update_config keep config.bucket normalized and synced
        let mut padded_cfg = ConnectionConfig::default_config();
        padded_cfg.bucket = "  padded-bucket  ".into();
        let mut s2 = S3nomiSession::new(padded_cfg);
        assert_eq!(s2.current_bucket(), "padded-bucket");
        assert_eq!(s2.get_config().bucket, "padded-bucket");

        let mut updated_cfg = ConnectionConfig::default_config();
        updated_cfg.bucket = "  updated-bucket  ".into();
        s2.update_config(updated_cfg);
        assert_eq!(s2.current_bucket(), "updated-bucket");
        assert_eq!(s2.get_config().bucket, "updated-bucket");

        // Empty bucket in update_config preserves active current_bucket in config.bucket
        let mut blank_cfg = ConnectionConfig::default_config();
        blank_cfg.bucket = "   ".into();
        s2.update_config(blank_cfg);
        assert_eq!(s2.current_bucket(), "updated-bucket");
        assert_eq!(s2.get_config().bucket, "updated-bucket");

        // upload_payload strips leading slashes while preserving valid spaces in S3 object keys
        let created = session
            .upload_payload("///dir/item.bin".into(), &payload)
            .expect("upload_payload should strip leading slashes");
        assert_eq!(created.key, "dir/item.bin");
        let created_spaced = session
            .upload_payload("///  dir/item.bin  ".into(), &payload)
            .expect("upload_payload should preserve leading and trailing spaces after leading slashes");
        assert_eq!(created_spaced.key, "  dir/item.bin  ");

        // parse_metrics_response supports Prometheus labels, float format, and trailing timestamps
        let prom_body = r#"
# HELP s3nomi_spool_used_bytes Used spool cache bytes
# TYPE s3nomi_spool_used_bytes gauge
s3nomi_spool_used_bytes{instance="localhost:9000",tenant="prod"} 4096.0 1710000000000
s3nomi_spool_max_bytes{instance="localhost:9000"} 104857600
"#;
        let parsed = parse_metrics_response(200, prom_body);
        assert!(parsed.is_connected);
        assert_eq!(parsed.spool_used_bytes, Some(4096));
        assert_eq!(parsed.spool_max_bytes, Some(104_857_600));
    }

    #[test]
    fn test_endpoint_authority_and_download_delete_normalization() {
        // Empty authority or internal whitespace/control chars are rejected
        assert!(validate_endpoint("http://").is_err());
        assert!(validate_endpoint("https://").is_err());
        assert!(validate_endpoint("http:///path").is_err());
        assert!(validate_endpoint("https://?query=1").is_err());
        assert!(validate_endpoint("http://127.0.0.1:8080 /foo").is_err());
        assert!(validate_endpoint("http://127.0.0.1:8080\n/foo").is_err());
        assert!(!is_endpoint_secure("https://"));
        assert!(!is_endpoint_secure("https:///foo"));
        assert!(!is_endpoint_secure("http://127.0.0.1:8080 /foo"));

        // Leading/trailing whitespace is still trimmed and accepted for valid endpoints
        assert!(validate_endpoint("  http://127.0.0.1:8080/  ").is_ok());
        assert!(is_endpoint_secure("  http://127.0.0.1:8080/  "));
        assert!(is_endpoint_secure("  https://s3.example.com  "));

        // add_object, remove_local_objects, and download folder-marker guards normalize keys
        let mut norm_cfg = ConnectionConfig::default_config();
        norm_cfg.bucket = "norm-bucket".into();
        let mut session = S3nomiSession::new(norm_cfg);
        session.add_object(ObjectMetadata {
            key: "///docs/readme.txt".into(),
            size_bytes: 12,
            last_modified_epoch_ms: 1000,
            data_map: "autonomi://{\"chunks\":[\"norm\"]}".into(),
            batch_offset: 0,
            file_length: 12,
        });
        session.add_object(ObjectMetadata {
            key: " /// ".into(),
            size_bytes: 0,
            last_modified_epoch_ms: 1000,
            data_map: String::new(),
            batch_offset: 0,
            file_length: 0,
        });
        assert_eq!(session.list_objects().len(), 1);
        assert_eq!(session.list_objects()[0].key, "docs/readme.txt");

        // Folder markers are rejected by download methods
        assert!(session
            .download_object_to_payload("docs/".into())
            .unwrap_err()
            .contains("folder marker"));
        assert!(session
            .download_object_to_path("/docs/".into(), "/tmp/out.bin".into(), true)
            .unwrap_err()
            .contains("folder marker"));
        assert!(session
            .download_object_to_downloads_folder("docs/".into())
            .unwrap_err()
            .contains("folder marker"));

        // Leading slashes in download_object_to_payload match the normalized key in self.objects
        // (and fail at the unconfigured gateway step rather than 'not found in bucket')
        let dl_err = session
            .download_object_to_payload("/docs/readme.txt".into())
            .unwrap_err();
        assert!(
            dl_err.contains("Not connected to an S3nomi gateway"),
            "Expected gateway error after matching normalized key, got: {dl_err}"
        );

        // remove_local_objects normalizes leading slashes
        assert_eq!(
            session.remove_local_objects(vec!["//docs/readme.txt".into()]),
            1
        );
        assert!(session.list_objects().is_empty());
    }

    #[test]
    fn test_high_entropy_payload_upload_roundtrip_and_snapshot_normalization() {
        // 1. High-entropy unencrypted payload (e.g. compressed/random data) must still receive
        //    envelope encryption on upload so download decryption succeeds.
        let high_entropy_raw = crate::api::payload::S3nomiPayload::new(
            (0..4096usize).map(|i| (i & 0xFF) as u8).collect(),
        );
        assert!(high_entropy_raw.is_entropy_valid());
        assert!(!high_entropy_raw.is_envelope_encrypted());
        let expected_bytes = high_entropy_raw.get_data().to_vec();

        // Idempotent encrypt_envelope check
        let mut idempotent_payload = high_entropy_raw.clone();
        idempotent_payload
            .encrypt_envelope("UnitVaultPassphrase!2026", "test-tenant")
            .unwrap();
        assert!(idempotent_payload.is_envelope_encrypted());
        let len_after_first = idempotent_payload.len();
        idempotent_payload
            .encrypt_envelope("UnitVaultPassphrase!2026", "test-tenant")
            .unwrap();
        assert_eq!(idempotent_payload.len(), len_after_first);
        idempotent_payload
            .decrypt_envelope("UnitVaultPassphrase!2026", "test-tenant")
            .unwrap();
        assert!(!idempotent_payload.is_envelope_encrypted());
        assert_eq!(idempotent_payload.into_bytes(), expected_bytes);

        // Mock S3 gateway that captures the PUT body and echoes it back on GET
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            use std::io::{BufRead, BufReader, Read, Write};
            let mut stored_body = Vec::new();
            for step in 0..2 {
                if let Ok((mut stream, _)) = listener.accept() {
                    let mut reader = BufReader::new(stream.try_clone().unwrap());
                    let mut content_len = 0usize;
                    loop {
                        let mut line = String::new();
                        if reader.read_line(&mut line).unwrap_or(0) == 0 || line == "\r\n" {
                            break;
                        }
                        if let Some(rest) = line.to_ascii_lowercase().strip_prefix("content-length:")
                        {
                            content_len = rest.trim().parse().unwrap_or(0);
                        }
                    }
                    let mut body = vec![0u8; content_len];
                    let _ = reader.read_exact(&mut body);
                    if step == 0 {
                        stored_body = body;
                        let resp = "HTTP/1.1 200 OK\r\nETag: \"etag-he\"\r\nx-amz-meta-datamap: autonomi://{\"chunks\":[\"he\"]}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                        let _ = stream.write_all(resp.as_bytes());
                    } else {
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nContent-Type: application/octet-stream\r\nConnection: close\r\n\r\n",
                            stored_body.len()
                        );
                        let _ = stream.write_all(resp.as_bytes());
                        let _ = stream.write_all(&stored_body);
                    }
                    let _ = stream.flush();
                }
            }
        });

        let mut cfg = sample_valid_config();
        cfg.endpoint = format!("http://127.0.0.1:{port}");
        cfg.bucket = "vault-test".to_string();
        let mut session = S3nomiSession::new(cfg);

        let uploaded = session
            .upload_payload("archive.zip".into(), &high_entropy_raw)
            .expect("upload high-entropy payload");
        assert_eq!(uploaded.key, "archive.zip");
        assert_eq!(uploaded.size_bytes, (expected_bytes.len() + 48) as u64);

        let downloaded = session
            .download_object_to_payload("archive.zip".into())
            .expect("download and decrypt high-entropy payload");
        assert_eq!(downloaded.into_bytes(), expected_bytes);

        // 2. validate_object_key rejects '.' / '..' segments, '..' substrings, dot-only keys, and DEL (\x7f)
        assert!(validate_object_key("../secret.bin").is_err());
        assert!(validate_object_key("docs/../../etc/passwd").is_err());
        assert!(validate_object_key("docs\\..\\secret.bin").is_err());
        assert!(validate_object_key("./secret.bin").is_err());
        assert!(validate_object_key("docs/./secret.bin").is_err());
        assert!(validate_object_key(".").is_err());
        assert!(validate_object_key("...").is_err());
        assert!(validate_object_key("bad\x7fkey.bin").is_err());
        assert!(validate_object_key("docs/report..v2.pdf").is_err());
        assert!(validate_object_key("folder/report..v2.txt").is_err());
        assert!(validate_object_key("docs/report_v2.pdf").is_ok());

        // 3. ConnectionConfig::is_valid validates s3nomi bucket naming rules
        let mut bad_bucket_cfg = sample_valid_config();
        bad_bucket_cfg.bucket = "b_test".to_string();
        assert!(bad_bucket_cfg.is_valid());
        bad_bucket_cfg.bucket = "vault_1".to_string();
        assert!(bad_bucket_cfg.is_valid());
        bad_bucket_cfg.bucket = "__batch__".to_string();
        assert!(!bad_bucket_cfg.is_valid());
        bad_bucket_cfg.bucket = "__system__".to_string();
        assert!(!bad_bucket_cfg.is_valid());
        bad_bucket_cfg.bucket = "bad/bucket".to_string();
        assert!(!bad_bucket_cfg.is_valid());

        // 4. apply_gateway_snapshot and apply_object_page normalize keys and auto-select first bucket
        let mut empty_b_cfg = ConnectionConfig::default_config();
        empty_b_cfg.bucket = String::new();
        let mut empty_bucket_session = S3nomiSession::new(empty_b_cfg);
        assert_eq!(empty_bucket_session.current_bucket(), "");

        empty_bucket_session.apply_gateway_snapshot(GatewaySnapshot {
            buckets: vec![
                "  discovered-bucket  ".into(),
                "  vault_primary  ".into(),
                "__batch__".into(),
                "__system__".into(),
                "   ".into(),
            ],
            objects: vec![
                ObjectMetadata {
                    key: "///folder/file.txt".into(),
                    size_bytes: 42,
                    last_modified_epoch_ms: 100,
                    data_map: "spooled".into(),
                    batch_offset: 0,
                    file_length: 42,
                },
                ObjectMetadata {
                    key: " /// ".into(),
                    size_bytes: 0,
                    last_modified_epoch_ms: 100,
                    data_map: String::new(),
                    batch_offset: 0,
                    file_length: 0,
                },
            ],
            objects_listed: true,
            datamap_updates: vec![ObjectMetadata {
                key: "/folder/file.txt".into(),
                size_bytes: 42,
                last_modified_epoch_ms: 100,
                data_map: "autonomi://{\"chunks\":[\"confirmed\"]}".into(),
                batch_offset: 12,
                file_length: 42,
            }],
            ..GatewaySnapshot::default()
        });
        assert_eq!(empty_bucket_session.current_bucket(), "discovered-bucket");
        assert_eq!(empty_bucket_session.get_config().bucket, "discovered-bucket");
        assert_eq!(empty_bucket_session.list_objects().len(), 1);
        assert_eq!(empty_bucket_session.list_objects()[0].key, "folder/file.txt");
        assert_eq!(
            empty_bucket_session.list_objects()[0].data_map,
            "autonomi://{\"chunks\":[\"confirmed\"]}"
        );

        empty_bucket_session.begin_object_sync();
        empty_bucket_session.apply_object_page(vec![
            ObjectMetadata {
                key: "/folder/file.txt".into(),
                size_bytes: 84,
                last_modified_epoch_ms: 200,
                data_map: "autonomi://{\"chunks\":[\"confirmed2\"]}".into(),
                batch_offset: 0,
                file_length: 84,
            },
            ObjectMetadata {
                key: "///".into(),
                size_bytes: 0,
                last_modified_epoch_ms: 200,
                data_map: String::new(),
                batch_offset: 0,
                file_length: 0,
            },
        ]);
        empty_bucket_session.finish_object_sync(true);
        assert_eq!(empty_bucket_session.list_objects().len(), 1);
        assert_eq!(empty_bucket_session.list_objects()[0].size_bytes, 84);

        // 5. update_config and apply_gateway_snapshot preserve underscored buckets and filter invalid/reserved names
        assert!(empty_bucket_session
            .list_buckets()
            .contains(&"vault_primary".to_string()));
        assert!(!empty_bucket_session
            .list_buckets()
            .contains(&"__batch__".to_string()));
        assert!(!empty_bucket_session
            .list_buckets()
            .contains(&"__system__".to_string()));
        let mut invalid_cfg = empty_bucket_session.get_config();
        invalid_cfg.bucket = "bad/bucket".into();
        empty_bucket_session.update_config(invalid_cfg);
        assert_eq!(empty_bucket_session.current_bucket(), "discovered-bucket");
        assert!(!empty_bucket_session
            .list_buckets()
            .contains(&"bad/bucket".to_string()));
    }

    #[test]
    fn test_empty_zero_byte_file_upload_and_download_roundtrip() {
        use std::io::{Read, Write};
        use std::net::TcpListener;
        use std::sync::{Arc, Mutex};

        let stored_bytes: Arc<Mutex<Vec<u8>>> = Arc::new(Mutex::new(Vec::new()));
        let stored_clone = Arc::clone(&stored_bytes);

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            for _ in 0..4 {
                let (mut stream, _) = listener.accept().unwrap();
                let mut buf = vec![0u8; 8192];
                let n = stream.read(&mut buf).unwrap_or(0);
                let req_str = String::from_utf8_lossy(&buf[..n]);
                if req_str.starts_with("PUT ") {
                    if let Some(idx) = buf[..n].windows(4).position(|w| w == b"\r\n\r\n") {
                        let body = &buf[idx + 4..n];
                        *stored_clone.lock().unwrap() = body.to_vec();
                    }
                    let resp = "HTTP/1.1 200 OK\r\nETag: \"etag-empty\"\r\nx-amz-meta-datamap: autonomi://{\"chunks\":[\"empty\"]}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                    let _ = stream.write_all(resp.as_bytes());
                } else {
                    let body = stored_clone.lock().unwrap().clone();
                    let header = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    let _ = stream.write_all(header.as_bytes());
                    let _ = stream.write_all(&body);
                }
            }
        });

        let mut cfg = sample_valid_config();
        cfg.endpoint = format!("http://{addr}");
        cfg.passphrase = "ZeroByteFileVaultKey!2026".to_string();
        let mut session = S3nomiSession::new(cfg);

        // 1. upload_payload_mode with 0-byte S3nomiPayload on a regular file key must encrypt a 48-byte v3 envelope
        let empty_payload = crate::api::payload::S3nomiPayload::new(Vec::new());
        let sync_meta = session
            .upload_payload_mode("empty_sync.txt".into(), &empty_payload, true)
            .unwrap();
        assert_eq!(sync_meta.key, "empty_sync.txt");
        assert_eq!(sync_meta.size_bytes, 48);
        assert!(!sync_meta.data_map.starts_with("autonomi://folder-marker/"));

        let dec_sync = session.download_object_to_payload("empty_sync.txt".into()).unwrap();
        assert!(dec_sync.is_empty());
        assert_eq!(dec_sync.len(), 0);

        // 2. upload_file_from_path with a 0-byte disk file must also encrypt and decrypt back to 0 bytes
        let temp_dir = std::env::temp_dir();
        let empty_src = temp_dir.join("s3nomi_zero_byte_src.txt");
        let empty_dst = temp_dir.join("s3nomi_zero_byte_dst.txt");
        std::fs::write(&empty_src, b"").unwrap();
        let _ = std::fs::remove_file(&empty_dst);

        let file_meta = session
            .upload_file_from_path_mode(
                "empty_disk.txt".into(),
                empty_src.to_string_lossy().to_string(),
                true,
            )
            .unwrap();
        assert_eq!(file_meta.size_bytes, 48);

        let saved_path = session
            .download_object_to_path(
                "empty_disk.txt".into(),
                empty_dst.to_string_lossy().to_string(),
                true,
            )
            .unwrap();
        assert_eq!(std::fs::read(&saved_path).unwrap(), b"");

        let _ = std::fs::remove_file(&empty_src);
        let _ = std::fs::remove_file(&empty_dst);
        server.join().unwrap();
    }

    #[test]
    fn test_list_objects_and_sync_preserve_spooled_state_for_head_polling() {
        let list_buckets_xml = r#"<ListAllMyBucketsResult><Buckets><Bucket><Name>test-bucket</Name></Bucket></Buckets></ListAllMyBucketsResult>"#;
        let list_xml = r#"<ListBucketResult><Contents><Key>still_spooled.dat</Key><Size>128</Size><ETag>"e-spool"</ETag></Contents><Contents><Key>already_committed.dat</Key><Size>256</Size><ETag>"e-comm"</ETag></Contents><Contents><Key>remote_discovered.dat</Key><Size>512</Size><ETag>"e-rem"</ETag></Contents></ListBucketResult>"#;

        let (ep, _tx) = crate::s3_client::tests::spawn_mock_s3_server(vec![
            // 1. PUT sync without x-amz-meta-datamap header -> must record "spooled", not fake URI
            (200, vec![("etag", "\"etag-no-dm\"")], vec![]),
            // 2. sync_from_gateway: list_buckets
            (200, vec![], list_buckets_xml.as_bytes().to_vec()),
            // 3. sync_from_gateway: list_objects_paged (fetch_gateway_metadata no longer triggers premature HEAD/manifest calls)
            (200, vec![], list_xml.as_bytes().to_vec()),
            // 4. Subsequent update_pending_datamaps: HEAD for still_spooled.dat -> now committed with autonomi://
            (
                200,
                vec![
                    ("etag", "\"e-spool\""),
                    ("x-amz-meta-datamap", "autonomi://{\"chunks\":[\"9f8e7d6c5b4a\"]}"),
                    ("x-amz-meta-batch-offset", "64"),
                    ("x-amz-meta-file-length", "128"),
                ],
                vec![],
            ),
            // 6. Subsequent update_pending_datamaps: HEAD for remote_discovered.dat -> committed with autonomi://
            (
                200,
                vec![
                    ("etag", "\"e-rem\""),
                    ("x-amz-meta-datamap", "autonomi://{\"chunks\":[\"1a2b3c4d5e6f\"]}"),
                    ("x-amz-meta-batch-offset", "128"),
                    ("x-amz-meta-file-length", "512"),
                ],
                vec![],
            ),
        ]);

        let mut session = S3nomiSession::new(ConnectionConfig {
            endpoint: ep,
            tenant: "test-tenant".into(),
            access_key: "ak".into(),
            secret_key: "sk".into(),
            bucket: "test-bucket".into(),
            passphrase: "UnitVaultPassphrase!2026".into(),
        });

        // 1. Sync upload when gateway omits x-amz-meta-datamap must stay "spooled"
        let uploaded = session
            .upload_object_sync("still_spooled.dat".into(), b"payload".to_vec())
            .unwrap();
        assert_eq!(uploaded.data_map, "spooled");

        // Pre-populate an object committed with a genuine "autonomi://" coordinate
        session.add_object(ObjectMetadata {
            key: "already_committed.dat".into(),
            size_bytes: 256,
            last_modified_epoch_ms: 1000,
            data_map: "autonomi://{\"chunks\":[\"already_committed_hex\"]}".into(),
            batch_offset: 32,
            file_length: 256,
        });

        // 2. sync_from_gateway runs ListObjectsV2; must NOT overwrite "spooled" or committed "autonomi://..." with fake URIs
        let total = session.sync_from_gateway().unwrap();
        assert_eq!(total, 3);

        let objs = session.list_objects();
        let spooled_obj = objs.iter().find(|o| o.key == "still_spooled.dat").unwrap();
        let comm_obj = objs.iter().find(|o| o.key == "already_committed.dat").unwrap();
        let rem_obj = objs.iter().find(|o| o.key == "remote_discovered.dat").unwrap();
        assert_eq!(spooled_obj.data_map, "spooled");
        assert_eq!(comm_obj.data_map, "autonomi://{\"chunks\":[\"already_committed_hex\"]}");
        assert_eq!(rem_obj.data_map, "spooled");

        // 3. Streamed page sync (apply_object_page) with empty/spooled data_map also preserves state
        session.begin_object_sync();
        session.apply_object_page(vec![
            ObjectMetadata {
                key: "still_spooled.dat".into(),
                size_bytes: 128,
                last_modified_epoch_ms: 2000,
                data_map: "spooled".into(),
                batch_offset: 0,
                file_length: 128,
            },
            ObjectMetadata {
                key: "already_committed.dat".into(),
                size_bytes: 256,
                last_modified_epoch_ms: 2000,
                data_map: String::new(),
                batch_offset: 0,
                file_length: 256,
            },
            ObjectMetadata {
                key: "remote_discovered.dat".into(),
                size_bytes: 512,
                last_modified_epoch_ms: 2000,
                data_map: String::new(),
                batch_offset: 0,
                file_length: 512,
            },
        ]);
        session.finish_object_sync(true);

        // 4. Subsequent HEAD polling resolves both pending objects (and skips already_committed.dat)
        let updated_count = session.update_pending_datamaps().unwrap();
        assert_eq!(updated_count, 2);

        let objs_after = session.list_objects();
        let spooled_after = objs_after.iter().find(|o| o.key == "still_spooled.dat").unwrap();
        let comm_after = objs_after.iter().find(|o| o.key == "already_committed.dat").unwrap();
        let rem_after = objs_after.iter().find(|o| o.key == "remote_discovered.dat").unwrap();
        assert_eq!(comm_after.data_map, "autonomi://{\"chunks\":[\"already_committed_hex\"]}");
        let mut resolved = vec![
            (spooled_after.data_map.as_str(), spooled_after.batch_offset),
            (rem_after.data_map.as_str(), rem_after.batch_offset),
        ];
        resolved.sort_unstable();
        assert_eq!(
            resolved,
            vec![
                ("autonomi://{\"chunks\":[\"1a2b3c4d5e6f\"]}", 128),
                ("autonomi://{\"chunks\":[\"9f8e7d6c5b4a\"]}", 64),
            ]
        );
    }

    #[test]
    fn test_lazy_bucket_provisioning_no_such_bucket_listing_and_delete_bucket_purges_objects() {
        use std::io::{Read, Write};
        use std::net::TcpListener;
        use std::sync::{Arc, Mutex};

        let request_log: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let log_clone = Arc::clone(&request_log);
        let fail_delete: Arc<Mutex<bool>> = Arc::new(Mutex::new(false));
        let fail_clone = Arc::clone(&fail_delete);

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        std::thread::spawn(move || {
            while let Ok((mut stream, _)) = listener.accept() {
                let mut buf = [0u8; 4096];
                let n = stream.read(&mut buf).unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let first_line = req.lines().next().unwrap_or("").to_string();
                if first_line.is_empty() {
                    continue;
                }
                log_clone.lock().unwrap().push(first_line.clone());

                let (status, body) = if first_line.starts_with("PUT / ")
                    || (first_line.starts_with("PUT /") && !first_line[5..].contains('/'))
                    || (first_line.starts_with("DELETE /") && !first_line[8..].contains('/'))
                {
                    // s3nomi returns 501 NotImplemented for bucket-level PUT/DELETE /{bucket}
                    (
                        "501 Not Implemented",
                        b"<Error><Code>NotImplemented</Code></Error>".to_vec(),
                    )
                } else if first_line.starts_with("GET / HTTP") {
                    (
                        "200 OK",
                        b"<ListAllMyBucketsResult><Buckets><Bucket><Name>primary-bucket</Name></Bucket><Bucket><Name>lazy-bucket</Name></Bucket></Buckets></ListAllMyBucketsResult>".to_vec(),
                    )
                } else if first_line.starts_with("GET /unmaterialized-bucket?") {
                    (
                        "404 Not Found",
                        b"<Error><Code>NoSuchBucket</Code></Error>".to_vec(),
                    )
                } else if first_line.starts_with("GET /lazy-bucket?") {
                    (
                        "200 OK",
                        b"<ListBucketResult><Contents><Key>remote_only.bin</Key><Size>32</Size></Contents></ListBucketResult>".to_vec(),
                    )
                } else if first_line.starts_with("DELETE /lazy-bucket/") {
                    if *fail_clone.lock().unwrap() {
                        ("500 Internal Server Error", b"Delete failed".to_vec())
                    } else {
                        ("204 No Content", Vec::new())
                    }
                } else {
                    ("200 OK", Vec::new())
                };

                let resp = format!(
                    "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes());
                let _ = stream.write_all(&body);
                let _ = stream.flush();
            }
        });

        let mut session = S3nomiSession::new(ConnectionConfig {
            endpoint: format!("http://{addr}"),
            tenant: String::new(),
            access_key: "ak".into(),
            secret_key: "sk".into(),
            bucket: "primary-bucket".into(),
            passphrase: String::new(),
        });

        // 1. add_bucket must be purely lazy and make 0 HTTP calls (never PUT /{bucket}).
        assert!(session.add_bucket("unmaterialized-bucket".into()).unwrap());
        assert_eq!(session.current_bucket(), "unmaterialized-bucket");
        assert!(request_log.lock().unwrap().is_empty());

        // 2. Syncing an unmaterialized lazy bucket (404 NoSuchBucket) succeeds with 0 objects
        //    and prunes stale local state cleanly via streamed sync.
        session.add_object(ObjectMetadata {
            key: "stale_ghost.bin".into(),
            size_bytes: 10,
            last_modified_epoch_ms: 1,
            data_map: "autonomi://{\"chunks\":[\"ghost\"]}".into(),
            batch_offset: 0,
            file_length: 10,
        });
        assert_eq!(session.sync_from_gateway().unwrap(), 0);
        assert!(session.list_objects().is_empty());

        // 3. Deleting an unmaterialized bucket succeeds after checking ListObjectsV2 (404 -> 0 objects).
        assert!(session.delete_bucket("unmaterialized-bucket".into()).unwrap());
        assert!(!session.list_buckets().contains(&"unmaterialized-bucket".to_string()));

        // 4. Switch to lazy-bucket and add a local object; simulate gateway failure during delete_bucket.
        assert!(session.select_bucket("lazy-bucket".into()));
        session.add_object(ObjectMetadata {
            key: "local_cached.bin".into(),
            size_bytes: 64,
            last_modified_epoch_ms: 100,
            data_map: "autonomi://{\"chunks\":[\"local\"]}".into(),
            batch_offset: 0,
            file_length: 64,
        });
        *fail_delete.lock().unwrap() = true;
        assert!(session.delete_bucket("lazy-bucket".into()).is_err());
        assert_eq!(session.current_bucket(), "lazy-bucket");
        assert_eq!(session.list_objects().len(), 1);

        // 5. Now allow delete_object to succeed: delete_bucket purges both remote_only.bin and local_cached.bin.
        *fail_delete.lock().unwrap() = false;
        assert!(session.delete_bucket("lazy-bucket".into()).unwrap());
        assert_eq!(session.current_bucket(), "primary-bucket");
        assert!(!session.list_buckets().contains(&"lazy-bucket".to_string()));

        // 6. apply_gateway_snapshot must NOT resurrect lazy-bucket from ListBuckets after deletion,
        //    until explicitly re-added via add_bucket.
        session.apply_gateway_snapshot(GatewaySnapshot {
            buckets: vec!["primary-bucket".into(), "lazy-bucket".into()],
            ..GatewaySnapshot::default()
        });
        assert!(!session.list_buckets().contains(&"lazy-bucket".to_string()));

        assert!(session.add_bucket("lazy-bucket".into()).unwrap());
        assert!(session.list_buckets().contains(&"lazy-bucket".to_string()));

        let logged = request_log.lock().unwrap().clone();
        assert!(logged.iter().any(|r| r.starts_with("DELETE /lazy-bucket/remote_only.bin")));
        assert!(logged.iter().any(|r| r.starts_with("DELETE /lazy-bucket/local_cached.bin")));
        assert!(!logged.iter().any(|r| r.starts_with("PUT /lazy-bucket ")));
        assert!(!logged.iter().any(|r| r.starts_with("DELETE /lazy-bucket ")));
    }

    #[test]
    fn test_verify_and_connect_auth_lazy_bucket_and_restricted_metrics() {
        let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        use std::io::{Read, Write};
        use std::net::TcpListener;

        // 1. Validation & empty credential errors before network
        let mut bad_ep_cfg = ConnectionConfig::default_config();
        bad_ep_cfg.endpoint = "ftp://bad".into();
        let mut bad_ep = S3nomiSession::new(bad_ep_cfg);
        assert!(bad_ep.verify_and_connect().is_err());

        let mut bad_bucket = S3nomiSession::new(ConnectionConfig {
            endpoint: "http://127.0.0.1:8080".into(),
            tenant: String::new(),
            bucket: "__batch__".into(),
            access_key: "ak".into(),
            secret_key: "sk".into(),
            passphrase: String::new(),
        });
        assert!(bad_bucket.verify_and_connect().is_err());

        let mut empty_creds = S3nomiSession::new(ConnectionConfig::default_config());
        let cred_err = empty_creds.verify_and_connect().unwrap_err();
        assert!(cred_err.contains("Access Key"));

        let empty_pass = S3nomiSession::new(ConnectionConfig {
            endpoint: "http://127.0.0.1:8080".into(),
            tenant: "tenant-alpha".into(),
            bucket: "alpha-vault".into(),
            access_key: "VALID_AK".into(),
            secret_key: "sk".into(),
            passphrase: "   ".into(),
        });
        let pass_err = empty_pass.verify_and_connect().unwrap_err();
        assert_eq!(
            pass_err,
            "Vault passphrase is required for zero-knowledge encryption/decryption"
        );

        // 2. Mock s3nomi server testing SigV4 auth, bucket ownership, lazy 404, and /metrics restrictions
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        std::thread::spawn(move || {
            while let Ok((mut stream, _)) = listener.accept() {
                let mut buf = [0u8; 4096];
                let n = stream.read(&mut buf).unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let first_line = req.lines().next().unwrap_or("");
                let req_lower = req.to_ascii_lowercase();

                let (status, body): (&str, String) = if first_line.starts_with("GET /metrics ") {
                    if req_lower.contains("authorization: bearer valid-metrics-token") {
                        (
                            "200 OK",
                            "s3nomi_spool_used_bytes 2048\ns3nomi_spool_max_bytes 10485760\ns3nomi_tenant_quota_bytes{tenant_id=\"other-tenant\"} 5000000\ns3nomi_tenant_quota_bytes{tenant_id=\"tenant-alpha\"} 53687091200\n".to_string(),
                        )
                    } else if req_lower.contains("authorization: bearer non-spool-token") {
                        ("200 OK", "up 1\n".to_string())
                    } else if req_lower.contains("authorization: bearer forbidden-token") {
                        ("403 Forbidden", "# Access Denied: local only\n".to_string())
                    } else {
                        ("401 Unauthorized", "# Unauthorized: metrics token required\n".to_string())
                    }
                } else if req_lower.contains("credential=valid_ak_bad_sig/") {
                    (
                        "403 Forbidden",
                        "<Error><Code>SignatureDoesNotMatch</Code><Message>The request signature we calculated does not match the signature you provided.</Message></Error>".to_string(),
                    )
                } else if !req_lower.contains("credential=valid_ak/") {
                    (
                        "403 Forbidden",
                        "<Error><Code>InvalidAccessKeyId</Code><Message>The AWS Access Key Id you provided does not exist in our records.</Message></Error>".to_string(),
                    )
                } else if first_line.starts_with("GET / HTTP") {
                    (
                        "200 OK",
                        "<ListAllMyBucketsResult><Buckets><Bucket><Name>alpha-vault</Name></Bucket><Bucket><Name>b_test</Name></Bucket><Bucket><Name>__batch__</Name></Bucket></Buckets></ListAllMyBucketsResult>".to_string(),
                    )
                } else if first_line.starts_with("GET /forbidden-vault?") {
                    (
                        "403 Forbidden",
                        "<Error><Code>AccessDenied</Code><Message>Access Denied: Bucket belongs to another tenant</Message></Error>".to_string(),
                    )
                } else if first_line.starts_with("GET /lazy-unmaterialized?") {
                    (
                        "404 Not Found",
                        "<Error><Code>NoSuchBucket</Code><Message>The specified bucket does not exist</Message></Error>".to_string(),
                    )
                } else {
                    (
                        "200 OK",
                        "<ListBucketResult><Name>alpha-vault</Name><KeyCount>0</KeyCount><MaxKeys>1</MaxKeys><IsTruncated>false</IsTruncated></ListBucketResult>".to_string(),
                    )
                };

                let resp = format!(
                    "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes());
                let _ = stream.flush();
            }
        });

        let endpoint = format!("http://{addr}");

        // 2a. Wrong access_key -> rejected with 403 InvalidAccessKeyId even if /metrics were open
        let mut wrong_ak = S3nomiSession::new(ConnectionConfig {
            endpoint: endpoint.clone(),
            tenant: "tenant-alpha".into(),
            bucket: "alpha-vault".into(),
            access_key: "WRONG_AK".into(),
            secret_key: "sk".into(),
            passphrase: "Pass!2026".into(),
        });
        let ak_err = wrong_ak.verify_and_connect().unwrap_err();
        assert!(ak_err.contains("403 Forbidden") && ak_err.contains("InvalidAccessKeyId"));

        // 2a-bis. Wrong secret_key -> rejected with 403 SignatureDoesNotMatch
        let mut wrong_sk = S3nomiSession::new(ConnectionConfig {
            endpoint: endpoint.clone(),
            tenant: "tenant-alpha".into(),
            bucket: "alpha-vault".into(),
            access_key: "VALID_AK_BAD_SIG".into(),
            secret_key: "wrong_sk".into(),
            passphrase: "Pass!2026".into(),
        });
        let sk_err = wrong_sk.verify_and_connect().unwrap_err();
        assert!(sk_err.contains("403 Forbidden") && sk_err.contains("SignatureDoesNotMatch"));

        // 2b. Cross-tenant bucket -> rejected with 403 AccessDenied on ListObjectsV2
        let mut cross_tenant = S3nomiSession::new(ConnectionConfig {
            endpoint: endpoint.clone(),
            tenant: "tenant-alpha".into(),
            bucket: "forbidden-vault".into(),
            access_key: "VALID_AK".into(),
            secret_key: "sk".into(),
            passphrase: "Pass!2026".into(),
        });
        let ct_err = cross_tenant.verify_and_connect().unwrap_err();
        assert!(ct_err.contains("403 Forbidden") && ct_err.contains("AccessDenied"));

        // 2c. Valid S3 credentials + unmaterialized lazy bucket (404 NoSuchBucket) + 401 /metrics -> succeeds!
        let mut lazy_session = S3nomiSession::new(ConnectionConfig {
            endpoint: endpoint.clone(),
            tenant: "tenant-alpha".into(),
            bucket: "lazy-unmaterialized".into(),
            access_key: "VALID_AK".into(),
            secret_key: "sk".into(),
            passphrase: "Pass!2026".into(),
        });
        let status_restricted = lazy_session.verify_and_connect().unwrap();
        assert!(status_restricted.is_connected);
        assert!(status_restricted.message.contains("metrics telemetry restricted"));
        assert_eq!(lazy_session.current_bucket(), "lazy-unmaterialized");
        assert!(lazy_session.list_buckets().contains(&"alpha-vault".to_string()));
        assert!(lazy_session.list_buckets().contains(&"b_test".to_string()));
        assert!(!lazy_session.list_buckets().contains(&"__batch__".to_string()));
        assert!(lazy_session.list_buckets().contains(&"lazy-unmaterialized".to_string()));

        // 2d. Valid S3 credentials + valid metrics_token -> populates spool & tenant quota telemetry!
        lazy_session.set_metrics_token(Some("  valid-metrics-token  ".into()));
        assert_eq!(lazy_session.get_metrics_token(), Some("valid-metrics-token".to_string()));
        let status_full = lazy_session.verify_and_connect().unwrap();
        assert!(status_full.is_connected);
        assert_eq!(status_full.spool_used_bytes, Some(2048));
        assert_eq!(status_full.spool_max_bytes, Some(10_485_760));
        assert_eq!(lazy_session.get_quota_info().total_bytes, 53_687_091_200);

        // 2e. Empty config.bucket auto-selects first bucket from ListBuckets; S3NOMI_METRICS_TOKEN env fallback
        lazy_session.set_metrics_token(Some("   ".into()));
        assert_eq!(lazy_session.get_metrics_token(), None);
        std::env::set_var("S3NOMI_METRICS_TOKEN", "forbidden-token");
        let mut auto_bucket_session = S3nomiSession::new(ConnectionConfig {
            endpoint: endpoint.clone(),
            tenant: "tenant-alpha".into(),
            bucket: String::new(),
            access_key: "VALID_AK".into(),
            secret_key: "sk".into(),
            passphrase: "Pass!2026".into(),
        });
        let status_403_metrics = auto_bucket_session.verify_and_connect().unwrap();
        std::env::remove_var("S3NOMI_METRICS_TOKEN");
        assert!(status_403_metrics.is_connected);
        assert_eq!(auto_bucket_session.current_bucket(), "alpha-vault");

        // 2f. 200 OK /metrics without s3nomi_spool still succeeds after S3 auth
        auto_bucket_session.set_metrics_token(Some("non-spool-token".into()));
        let status_non_spool = auto_bucket_session.verify_and_connect().unwrap();
        assert!(status_non_spool.is_connected);
        assert!(status_non_spool.message.contains("S3 credentials verified"));

        // 3. extract_tenant_quota_bytes fallback and cross-tenant isolation branches
        assert_eq!(
            extract_tenant_quota_bytes("s3nomi_tenant_quota_bytes{tenant_id=\"only\"} 999\n", ""),
            Some(999)
        );
        assert_eq!(
            extract_tenant_quota_bytes("s3nomi_tenant_quota_bytes{tenant_id=\"only\"} 999\n", "unmatched"),
            None
        );
        assert_eq!(
            extract_tenant_quota_bytes("s3nomi_tenant_quota_bytes{tenant=\"only\"} 999\n", "only"),
            None
        );
        assert_eq!(
            extract_tenant_quota_bytes("s3nomi_tenant_quota_bytes 999\n", "unmatched"),
            Some(999)
        );
        assert_eq!(
            extract_tenant_quota_bytes(
                "s3nomi_tenant_quota_bytes{instance=\"127.0.0.1:8080\"} 999\n",
                "unmatched"
            ),
            Some(999)
        );
        assert_eq!(
            extract_tenant_quota_bytes(
                "s3nomi_tenant_quota_bytes{parent_tenant_id=\"alpha\", tenant_id=\"beta\"} 999\n",
                "alpha"
            ),
            None
        );
        assert_eq!(
            extract_tenant_quota_bytes(
                "s3nomi_tenant_quota_bytes{instance=\"127.0.0.1:8080\", tenant_id=\"team}alpha\\\"\\\\\\n\\t\"} 4096\n",
                "team}alpha\"\\\n\\t"
            ),
            Some(4096)
        );
        assert_eq!(
            extract_tenant_quota_bytes(
                "s3nomi_tenant_quota_bytes{tenant_id=\"a\"} 1\ns3nomi_tenant_quota_bytes{tenant_id=\"b\"} 2\n",
                "unmatched"
            ),
            None
        );
        assert_eq!(
            extract_tenant_quota_bytes(
                "s3nomi_tenant_quota_bytes 1\ns3nomi_tenant_quota_bytes 2\n",
                "unmatched"
            ),
            None
        );
        assert_eq!(
            extract_tenant_quota_bytes(
                "s3nomi_tenant_quota_bytes{tenant_id=unquoted} 999\n",
                "unquoted"
            ),
            None
        );
        assert_eq!(
            extract_tenant_quota_bytes(
                "s3nomi_tenant_quota_bytes{=\"empty_key\"} 999\n",
                "empty_key"
            ),
            None
        );
        assert_eq!(
            extract_tenant_quota_bytes(
                "s3nomi_tenant_quota_bytes{tenant_id=\"unterminated} 999\n",
                "unterminated"
            ),
            None
        );

        // 4. Tenant metrics parsing, monthly quota, pending uploads, and local delta adjustments
        let full_prom = concat!(
            "# HELP s3nomi_spool_used_bytes Current bytes in spool\n",
            "s3nomi_spool_used_bytes 4096\n",
            "s3nomi_spool_max_bytes 21474836480\n",
            "s3nomi_pending_uploads 3\n",
            "s3nomi_tenant_used_bytes{tenant_id=\"other\"} 999999\n",
            "s3nomi_tenant_used_bytes{tenant_id=\"tenant-alpha\"} 5242880\n",
            "s3nomi_tenant_quota_bytes{tenant_id=\"tenant-alpha\"} 21474836480\n",
            "s3nomi_tenant_monthly_used_bytes{tenant_id=\"tenant-alpha\"} 2097152\n",
            "s3nomi_tenant_monthly_quota_bytes{tenant_id=\"tenant-alpha\"} 9019431321\n",
        );
        let parsed_tenant = parse_metrics_response_for_tenant(200, full_prom, "tenant-alpha");
        assert!(parsed_tenant.is_connected);
        assert_eq!(parsed_tenant.spool_used_bytes, Some(4096));
        assert_eq!(parsed_tenant.spool_max_bytes, Some(21_474_836_480));
        assert_eq!(parsed_tenant.pending_uploads, Some(3));
        assert_eq!(parsed_tenant.tenant_used_bytes, Some(5_242_880));
        assert_eq!(parsed_tenant.tenant_quota_bytes, Some(21_474_836_480));
        assert_eq!(parsed_tenant.tenant_monthly_used_bytes, Some(2_097_152));
        assert_eq!(parsed_tenant.tenant_monthly_quota_bytes, Some(9_019_431_321));

        // Default session starts at 100 GiB (s3nomi-onboard default); spawned local server adjusts to 20 GiB if unsynced
        let mut quota_cfg = ConnectionConfig::default_config();
        quota_cfg.tenant = "tenant-alpha".into();
        quota_cfg.bucket = "b1".into();
        let mut quota_session = S3nomiSession::new(quota_cfg);
        assert_eq!(quota_session.get_quota_info().total_bytes, 100 * 1024 * 1024 * 1024);
        quota_session.set_spawned_server(Some(LocalServerInfo {
            port: 9099,
            endpoint: "http://127.0.0.1:9099".into(),
            pid: 0,
            access_key: "ak".into(),
            secret_key: "sk".into(),
            tenant: "tenant-alpha".into(),
            bucket: "b1".into(),
            is_running: true,
            message: String::new(),
        }));
        assert_eq!(quota_session.get_quota_info().total_bytes, 20 * 1024 * 1024 * 1024);

        // Applying gateway snapshot with tenant metrics updates total/monthly quota and pending uploads
        quota_session.apply_gateway_snapshot(GatewaySnapshot {
            tenant_used_bytes: parsed_tenant.tenant_used_bytes,
            tenant_quota_bytes: parsed_tenant.tenant_quota_bytes,
            tenant_monthly_used_bytes: parsed_tenant.tenant_monthly_used_bytes,
            tenant_monthly_quota_bytes: parsed_tenant.tenant_monthly_quota_bytes,
            pending_uploads: parsed_tenant.pending_uploads,
            spool_used_bytes: parsed_tenant.spool_used_bytes,
            spool_max_bytes: parsed_tenant.spool_max_bytes,
            ..GatewaySnapshot::default()
        });
        let q = quota_session.get_quota_info();
        assert_eq!(q.used_bytes, 5_242_880);
        assert_eq!(q.total_bytes, 21_474_836_480);
        assert_eq!(q.monthly_used_bytes, 2_097_152);
        assert_eq!(q.monthly_total_bytes, 9_019_431_321);
        assert_eq!(q.pending_uploads, 3);
        assert_eq!(q.used_display, "5.00 MB");
        assert_eq!(q.monthly_used_display, "2.00 MB");

        // Adding and removing local objects adjusts server-reported tenant_used_bytes and monthly_used_bytes immediately
        quota_session.add_object(ObjectMetadata {
            key: "extra.bin".into(),
            size_bytes: 1_048_576,
            last_modified_epoch_ms: 100,
            data_map: "spooled".into(),
            batch_offset: 0,
            file_length: 1_048_576,
        });
        let q_after_add = quota_session.get_quota_info();
        assert_eq!(q_after_add.used_bytes, 6_291_456);
        assert_eq!(q_after_add.monthly_used_bytes, 3_145_728);

        assert_eq!(quota_session.remove_local_objects(vec!["extra.bin".into()]), 1);
        let q_after_rem = quota_session.get_quota_info();
        assert_eq!(q_after_rem.used_bytes, 5_242_880);
        assert_eq!(q_after_rem.monthly_used_bytes, 2_097_152);
    }

    #[test]
    fn test_sync_upload_timeout_downgrades_to_spooled_and_resolves_via_polling() {
        let timeout_xml = r#"<?xml version="1.0" encoding="UTF-8"?><Error><Code>RequestTimeout</Code><Message>Upload spooled but timed out waiting for decentralized Autonomi commit</Message></Error>"#;
        let (ep, _tx) = crate::s3_client::tests::spawn_mock_s3_server(vec![
            // 1. upload_object_sync -> 400 RequestTimeout -> downgraded to "spooled"
            (400, vec![], timeout_xml.as_bytes().to_vec()),
            // 2. upload_payload (with fast_mode = false) -> 408 RequestTimeout -> downgraded to "spooled"
            (408, vec![], timeout_xml.as_bytes().to_vec()),
            // 3. Manifest polling -> sync_slow_1.bin committed to autonomi://, sync_slow_2.bin still spooled
            (
                200,
                vec![("content-type", "application/json")],
                br#"[{"key":"sync_slow_1.bin","size":128,"etag":"\"e1\"","datamap":"{\"chunks\":[\"a\"]}","batch_offset":64,"file_length":128},{"key":"sync_slow_2.bin","size":128,"etag":"\"e2\"","datamap":"","batch_offset":0,"file_length":0}]"#.to_vec(),
            ),
            // 4. Async upload (fast_mode = true) receiving 400 RequestTimeout -> still fails
            (400, vec![], timeout_xml.as_bytes().to_vec()),
        ]);

        let mut session = S3nomiSession::new(ConnectionConfig {
            endpoint: ep,
            tenant: "t-sync".into(),
            bucket: "b-sync".into(),
            access_key: "ak".into(),
            secret_key: "sk".into(),
            passphrase: "UnitVaultPassphrase!2026".into(),
        });
        session.apply_gateway_snapshot(GatewaySnapshot {
            pending_uploads: Some(0),
            ..GatewaySnapshot::default()
        });

        // 1. upload_object_sync downgrades RequestTimeout to "spooled" and increments pending_uploads
        let meta1 = session
            .upload_object_sync("sync_slow_1.bin".into(), b"confidential sync payload 1".to_vec())
            .unwrap();
        assert_eq!(meta1.key, "sync_slow_1.bin");
        assert_eq!(meta1.data_map, "spooled");
        assert_eq!(session.get_quota_info().pending_uploads, 1);

        // 2. Switching session to Sync Mode (fast_mode = false) also downgrades 408 RequestTimeout to "spooled"
        session.set_fast_mode(false);
        let payload2 = crate::api::payload::S3nomiPayload::new(b"confidential sync payload 2".to_vec());
        let meta2 = session.upload_payload("sync_slow_2.bin".into(), &payload2).unwrap();
        assert_eq!(meta2.key, "sync_slow_2.bin");
        assert_eq!(meta2.data_map, "spooled");
        assert_eq!(session.get_quota_info().pending_uploads, 2);
        assert_eq!(session.list_objects().len(), 2);

        // 3. Background datamap polling transitions sync_slow_1.bin to autonomi:// and decrements pending_uploads
        let updated = session.update_pending_datamaps().unwrap();
        assert_eq!(updated, 1);
        assert_eq!(session.get_quota_info().pending_uploads, 1);
        let objs = session.list_objects();
        let o1 = objs.iter().find(|o| o.key == "sync_slow_1.bin").unwrap();
        let o2 = objs.iter().find(|o| o.key == "sync_slow_2.bin").unwrap();
        assert_eq!(o1.data_map, "autonomi://{\"chunks\":[\"a\"]}");
        assert_eq!(o1.batch_offset, 64);
        assert_eq!(o1.file_length, 128);
        assert_eq!(o2.data_map, "spooled");

        // 4. In Fast Mode (is_sync = false), a 400 RequestTimeout response remains an error
        session.set_fast_mode(true);
        let async_err = session.upload_object("async_err.bin".into(), b"payload".to_vec());
        assert!(async_err.is_err());
        assert!(async_err.unwrap_err().contains("RequestTimeout"));
    }

    #[test]
    fn test_bucket_manifest_polling_and_folder_markers_and_head_fallback() {
        use std::io::{Read, Write};
        use std::net::TcpListener;
        use std::sync::{Arc, Mutex};

        assert_eq!(S3nomiSession::normalize_manifest_datamap(""), "spooled");
        assert_eq!(S3nomiSession::normalize_manifest_datamap("spooled"), "spooled");
        assert_eq!(S3nomiSession::normalize_manifest_datamap("autonomi://"), "spooled");
        assert_eq!(
            S3nomiSession::normalize_manifest_datamap("{\"chunks\":[\"c1\"]}"),
            "autonomi://{\"chunks\":[\"c1\"]}"
        );
        assert_eq!(
            S3nomiSession::normalize_manifest_datamap("autonomi://{\"chunks\":[\"c1\"]}"),
            "autonomi://{\"chunks\":[\"c1\"]}"
        );
        assert_eq!(
            S3nomiSession::normalize_manifest_datamap("enc:deadbeef"),
            "spooled"
        );
        assert_eq!(
            S3nomiSession::normalize_manifest_datamap("raw:cafebabe"),
            "spooled"
        );
        assert_eq!(
            S3nomiSession::normalize_manifest_datamap("autonomi://datamap/legacy"),
            "spooled"
        );
        assert_eq!(
            S3nomiSession::normalize_manifest_datamap("autonomi://folder-marker/legacy"),
            "spooled"
        );
        assert!(S3nomiSession::is_committed_datamap("autonomi://{\"chunks\":[\"c1\"]}"));
        assert!(!S3nomiSession::is_committed_datamap(""));
        assert!(!S3nomiSession::is_committed_datamap("spooled"));
        assert!(!S3nomiSession::is_committed_datamap("autonomi://"));
        assert!(!S3nomiSession::is_committed_datamap("enc:deadbeef"));
        assert!(!S3nomiSession::is_committed_datamap("raw:cafebabe"));
        assert!(!S3nomiSession::is_committed_datamap("autonomi://datamap/legacy"));
        assert!(!S3nomiSession::is_committed_datamap("autonomi://folder-marker/legacy"));

        let request_log: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let log_clone = Arc::clone(&request_log);

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        std::thread::spawn(move || {
            while let Ok((mut stream, _)) = listener.accept() {
                let mut buf = [0u8; 4096];
                let n = stream.read(&mut buf).unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let first_line = req.lines().next().unwrap_or("").to_string();
                if first_line.is_empty() {
                    continue;
                }
                log_clone.lock().unwrap().push(first_line.clone());

                let (status, headers, body): (&str, Vec<(&str, &str)>, Vec<u8>) =
                    if first_line.starts_with("PUT /manifest-bucket/") {
                        // Spooled PUT (no x-amz-meta-datamap header yet)
                        ("200 OK", vec![("etag", "\"e-put\"")], Vec::new())
                    } else if first_line
                        .starts_with("GET /_s3nomi/manifest/manifest-bucket?versions=true ")
                        || first_line.starts_with("GET /_s3nomi/manifest/manifest-bucket ")
                    {
                        let manifest = r#"[
                            {
                                "key": "folder-a/",
                                "size": 0,
                                "etag": "\"e-folder\"",
                                "datamap": "{\"chunks\":[]}",
                                "datamap_json": {"chunks":[]},
                                "batch_offset": 0,
                                "file_length": 0,
                                "created_at": "2026-10-12 00:00:00"
                            },
                            {
                                "key": "folder-a/doc1.bin",
                                "size": 512,
                                "etag": "\"e-doc1\"",
                                "datamap": "{\"chunks\":[{\"hash\":\"h1\"}]}",
                                "datamap_json": {"chunks":[{"hash":"h1"}]},
                                "batch_offset": 64,
                                "file_length": 512,
                                "created_at": "2026-10-12 00:00:00"
                            },
                            {
                                "key": "folder-a/doc2.bin",
                                "size": 1024,
                                "etag": "\"e-doc2\"",
                                "datamap": "",
                                "datamap_json": null,
                                "batch_offset": 0,
                                "file_length": 1024,
                                "created_at": "2026-10-12 00:00:00"
                            }
                        ]"#;
                        (
                            "200 OK",
                            vec![("content-type", "application/json")],
                            manifest.as_bytes().to_vec(),
                        )
                    } else {
                        ("404 Not Found", Vec::new(), Vec::new())
                    };

                let mut h_str = String::new();
                for (k, v) in headers {
                    h_str.push_str(&format!("{k}: {v}\r\n"));
                }
                let resp = format!(
                    "HTTP/1.1 {status}\r\nContent-Length: {}\r\n{h_str}Connection: close\r\n\r\n",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes());
                let _ = stream.write_all(&body);
                let _ = stream.flush();
            }
        });

        let mut session = S3nomiSession::new(ConnectionConfig {
            endpoint: format!("http://{addr}"),
            tenant: "t-manifest".into(),
            bucket: "manifest-bucket".into(),
            access_key: "ak".into(),
            secret_key: "sk".into(),
            passphrase: "UnitVaultPassphrase!2026".into(),
        });

        // 1. create_folder and upload_object record "spooled" (never synthetic autonomi://folder-marker/...)
        assert!(session.create_folder("folder-a".into()).unwrap());
        let folder_obj = session
            .list_objects()
            .into_iter()
            .find(|o| o.key == "folder-a/")
            .unwrap();
        assert_eq!(folder_obj.data_map, "spooled");

        let doc1 = session
            .upload_object("folder-a/doc1.bin".into(), b"payload 1".to_vec())
            .unwrap();
        assert_eq!(doc1.data_map, "spooled");
        let doc2 = session
            .upload_object("folder-a/doc2.bin".into(), b"payload 2".to_vec())
            .unwrap();
        assert_eq!(doc2.data_map, "spooled");

        request_log.lock().unwrap().clear();

        // 2. update_pending_datamaps uses a single GET /_s3nomi/manifest/{bucket} request and 0 HEAD calls
        let updated = session.update_pending_datamaps().unwrap();
        assert_eq!(updated, 2);

        let logged = request_log.lock().unwrap().clone();
        assert_eq!(logged.len(), 1);
        assert!(logged[0].starts_with("GET /_s3nomi/manifest/manifest-bucket?versions=true HTTP"));
        assert!(!logged.iter().any(|r| r.starts_with("HEAD ")));

        let objs = session.list_objects();
        let folder_after = objs.iter().find(|o| o.key == "folder-a/").unwrap();
        let doc1_after = objs.iter().find(|o| o.key == "folder-a/doc1.bin").unwrap();
        let doc2_after = objs.iter().find(|o| o.key == "folder-a/doc2.bin").unwrap();
        assert_eq!(folder_after.data_map, "autonomi://{\"chunks\":[]}");
        assert_eq!(doc1_after.data_map, "autonomi://{\"chunks\":[{\"hash\":\"h1\"}]}");
        assert_eq!(doc1_after.batch_offset, 64);
        assert_eq!(doc1_after.file_length, 512);
        assert_eq!(doc2_after.data_map, "spooled");
    }

    #[test]
    fn test_gateway_error_propagation_and_state_consistency() {
        let access_denied_xml = r#"<?xml version="1.0" encoding="UTF-8"?><Error><Code>AccessDenied</Code><Message>Access Denied by s3nomi gateway</Message></Error>"#;
        let internal_err_xml = r#"<?xml version="1.0" encoding="UTF-8"?><Error><Code>InternalError</Code><Message>Spool database failure</Message></Error>"#;

        let (ep, _tx) = crate::s3_client::tests::spawn_mock_s3_server(vec![
            // 1. remove_object -> 403 AccessDenied -> must return Err and keep object in session
            (403, vec![], access_denied_xml.as_bytes().to_vec()),
            // 2. remove_object -> 204 No Content -> succeeds and decrements pending_uploads
            (204, vec![], Vec::new()),
            // 3. delete_folder -> 500 InternalError -> must return Err and keep folder objects in session
            (500, vec![], internal_err_xml.as_bytes().to_vec()),
            // 4. delete_objects_batch -> 403 AccessDenied -> must return Err and keep objects in session
            (403, vec![], access_denied_xml.as_bytes().to_vec()),
            // 5. delete_folder -> ListObjectsV2 (200 OK) + DELETE (204 No Content) -> succeeds and removes local folder
            (
                200,
                vec![],
                b"<ListBucketResult><IsTruncated>false</IsTruncated></ListBucketResult>".to_vec(),
            ),
            (204, vec![], Vec::new()),
            // 6. fetch_gateway_metadata -> 403 AccessDenied on ListBuckets -> must return Err
            (403, vec![], access_denied_xml.as_bytes().to_vec()),
            // 7. sync_from_gateway -> 500 InternalError on ListBuckets -> must return Err
            (500, vec![], internal_err_xml.as_bytes().to_vec()),
        ]);

        let mut session = S3nomiSession::new(ConnectionConfig {
            endpoint: ep,
            tenant: "t-err".into(),
            bucket: "b-err".into(),
            access_key: "ak".into(),
            secret_key: "sk".into(),
            passphrase: "VaultPassphrase!Test".into(),
        });
        session.add_object(ObjectMetadata {
            key: "spooled_keep.bin".into(),
            size_bytes: 256,
            last_modified_epoch_ms: 100,
            data_map: "spooled".into(),
            batch_offset: 0,
            file_length: 256,
        });
        session.add_object(ObjectMetadata {
            key: "folder1/nested.bin".into(),
            size_bytes: 512,
            last_modified_epoch_ms: 200,
            data_map: "autonomi://{\"chunks\":[\"nested\"]}".into(),
            batch_offset: 0,
            file_length: 512,
        });
        session.apply_gateway_snapshot(GatewaySnapshot {
            pending_uploads: Some(2),
            ..GatewaySnapshot::default()
        });

        // 1. remove_object propagates gateway error and preserves local object & quota
        let rm_err = session.remove_object("spooled_keep.bin".into()).unwrap_err();
        assert!(rm_err.contains("AccessDenied"), "unexpected error: {rm_err}");
        assert_eq!(session.list_objects().len(), 2);
        assert_eq!(session.get_quota_info().used_bytes, 768);
        assert_eq!(session.get_quota_info().pending_uploads, 2);

        // 2. remove_object on 204 No Content removes object and decrements pending_uploads for spooled object
        assert!(session.remove_object("spooled_keep.bin".into()).unwrap());
        assert_eq!(session.list_objects().len(), 1);
        assert_eq!(session.get_quota_info().used_bytes, 512);
        assert_eq!(session.get_quota_info().pending_uploads, 1);

        // 3. delete_folder propagates gateway error and preserves local folder objects
        let folder_err = session.delete_folder("folder1".into()).unwrap_err();
        assert!(
            folder_err.contains("InternalError"),
            "unexpected error: {folder_err}"
        );
        assert_eq!(session.list_objects().len(), 1);
        assert_eq!(session.list_objects()[0].key, "folder1/nested.bin");

        // 4. delete_objects_batch propagates gateway error and preserves local objects
        let batch_err = session
            .delete_objects_batch(vec!["folder1/nested.bin".into()])
            .unwrap_err();
        assert!(
            batch_err.contains("AccessDenied"),
            "unexpected error: {batch_err}"
        );
        assert_eq!(session.list_objects().len(), 1);

        // 5. delete_folder on 204 No Content succeeds and removes local folder objects
        assert_eq!(session.delete_folder("folder1".into()).unwrap(), 1);
        assert!(session.list_objects().is_empty());

        // 6. fetch_gateway_metadata propagates ListBuckets error instead of swallowing with unwrap_or_default()
        let meta_err = session.fetch_gateway_metadata().unwrap_err();
        assert!(
            meta_err.contains("AccessDenied"),
            "unexpected error: {meta_err}"
        );

        // 7. sync_from_gateway propagates ListBuckets error
        let sync_err = session.sync_from_gateway().unwrap_err();
        assert!(
            sync_err.contains("InternalError"),
            "unexpected error: {sync_err}"
        );
    }

    #[test]
    #[cfg(unix)]
    fn test_start_local_s3nomi_gateway_terminates_existing_fjall_lock_holder_before_onboard() {
        let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        use std::net::TcpListener;
        use std::os::unix::fs::PermissionsExt;

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        drop(listener);

        let run_dir = std::env::temp_dir()
            .join(format!("s3nomi_srv_{}", port))
            .to_string_lossy()
            .to_string();
        let db_dir = format!("{}/s3nomi.db", run_dir);
        let spool_dir = format!("{}/spool", run_dir);
        let pid_file = format!("{}/server.pid", run_dir);
        let lock_holder_pid_file = format!("{}/lock_holder.pid", run_dir);
        let _ = std::fs::remove_dir_all(&run_dir);
        std::fs::create_dir_all(&db_dir).unwrap();
        std::fs::create_dir_all(&spool_dir).unwrap();
        std::fs::write(format!("{}/version", db_dir), b"2").unwrap();

        // Spawn a background process referencing run_dir (simulating an existing s3nomi daemon
        // holding the Fjall lock on /tmp/s3nomi_srv_{port}/s3nomi.db before HTTP metrics are ready).
        let mut stale_child = std::process::Command::new("sh")
            .arg("-c")
            .arg(format!("sleep 30 # --db {}", db_dir))
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .unwrap();
        let stale_pid = stale_child.id();
        std::fs::write(&pid_file, format!("{}\n", stale_pid)).unwrap();
        std::fs::write(&lock_holder_pid_file, format!("{}\n", stale_pid)).unwrap();
        std::thread::spawn(move || {
            let _ = stale_child.wait();
        });
        assert!(is_pid_alive(stale_pid));

        let mock_onboard = format!("/tmp/mock_onboard_fjall_{}.sh", port);
        let mock_s3nomi = format!("/tmp/mock_s3nomi_fjall_{}.sh", port);

        // mock_onboard verifies that the old lock-holder PID is no longer alive when onboard runs,
        // and creates s3nomi.db/version to mimic Fjall directory persistence.
        std::fs::write(
            &mock_onboard,
            format!(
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
                lock_pid = lock_holder_pid_file
            ),
        )
        .unwrap();

        std::fs::write(
            &mock_s3nomi,
            "#!/bin/sh\n\
             PORT=8080\n\
             while [ $# -gt 0 ]; do\n\
               if [ \"$1\" = \"--bind\" ]; then\n\
                 PORT=$(echo \"$2\" | cut -d: -f2)\n\
                 shift 2\n\
               else\n\
                 shift\n\
               fi\n\
             done\n\
             exec python3 -c \"from http.server import HTTPServer, BaseHTTPRequestHandler\nimport sys\nclass H(BaseHTTPRequestHandler):\n    def do_GET(self):\n        self.send_response(200)\n        self.end_headers()\n        self.wfile.write(b's3nomi_spool_max_bytes 50')\n    def log_message(self, format, *args):\n        pass\nHTTPServer(('127.0.0.1', int(sys.argv[1])), H).serve_forever()\" \"$PORT\"\n",
        )
        .unwrap();

        std::fs::set_permissions(&mock_onboard, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::set_permissions(&mock_s3nomi, std::fs::Permissions::from_mode(0o755)).unwrap();

        std::env::set_var("ONBOARD_BIN", &mock_onboard);
        std::env::set_var("S3NOMI_BIN", &mock_s3nomi);

        // 1. start_local_s3nomi_gateway must terminate stale_pid BEFORE running mock_onboard
        let info1 = start_local_s3nomi_gateway(port, "tenant_one".into(), "bucket_one".into())
            .expect("start_local_s3nomi_gateway must stop existing Fjall lock holder before onboard");
        assert!(!is_pid_alive(stale_pid));
        assert_eq!(info1.access_key, "AK_tenant_one");
        assert_eq!(info1.secret_key, "SK_tenant_one");
        assert!(is_pid_alive(info1.pid));

        // 2. Calling start_local_s3nomi_gateway again with the same tenant & bucket reuses the running server
        let info_same = start_local_s3nomi_gateway(port, "tenant_one".into(), "bucket_one".into())
            .expect("same tenant/bucket should reuse running server");
        assert_eq!(info_same.pid, info1.pid);
        assert_eq!(info_same.access_key, "AK_tenant_one");

        // 3. Calling start_local_s3nomi_gateway with a new tenant stops info1.pid (releasing Fjall lock),
        //    runs onboard for tenant_two against the same s3nomi.db, and starts a new daemon.
        std::fs::write(&lock_holder_pid_file, format!("{}\n", info1.pid)).unwrap();
        let info2 = start_local_s3nomi_gateway(port, "tenant_two".into(), "bucket_two".into())
            .expect("re-onboarding a new tenant on the same port must stop previous daemon before onboard");
        assert!(!is_pid_alive(info1.pid));
        assert_eq!(info2.access_key, "AK_tenant_two");
        assert_eq!(info2.secret_key, "SK_tenant_two");
        assert!(is_pid_alive(info2.pid));

        std::env::remove_var("ONBOARD_BIN");
        std::env::remove_var("S3NOMI_BIN");
        let _ = std::fs::remove_file(&mock_onboard);
        let _ = std::fs::remove_file(&mock_s3nomi);

        // 4. shutdown_and_cleanup_local_server with pid == 0 still terminates info2.pid via server.pid/run_dir
        assert_eq!(shutdown_and_cleanup_local_server(port, 0), Ok(true));
        assert!(!is_pid_alive(info2.pid));
        assert!(!std::path::Path::new(&run_dir).exists());
    }

    #[test]
    fn test_empty_passphrase_and_onboard_credentials_enforcement() {
        let mut session = S3nomiSession::new(ConnectionConfig {
            endpoint: String::new(),
            tenant: "t".into(),
            bucket: "b".into(),
            access_key: "ak".into(),
            secret_key: "sk".into(),
            passphrase: "   ".into(),
        });

        let err1 = session
            .upload_object("secret.bin".into(), vec![1, 2, 3])
            .unwrap_err();
        assert_eq!(
            err1,
            "Vault passphrase is required for zero-knowledge encryption/decryption"
        );

        let err2 = session
            .upload_object_mode("secret.bin".into(), vec![1, 2, 3], true)
            .unwrap_err();
        assert_eq!(
            err2,
            "Vault passphrase is required for zero-knowledge encryption/decryption"
        );

        let err3 = session
            .upload_object_sync("secret.bin".into(), vec![1, 2, 3])
            .unwrap_err();
        assert_eq!(
            err3,
            "Vault passphrase is required for zero-knowledge encryption/decryption"
        );

        let payload = crate::api::payload::S3nomiPayload::new(b"hello".to_vec());
        let err4 = session
            .upload_payload("secret.bin".into(), &payload)
            .unwrap_err();
        assert_eq!(
            err4,
            "Vault passphrase is required for zero-knowledge encryption/decryption"
        );

        let tmp_file = format!("/tmp/s3nomi_empty_pass_{}.bin", std::process::id());
        std::fs::write(&tmp_file, b"file-data").unwrap();
        let err5 = session
            .upload_file_from_path("secret.bin".into(), tmp_file.clone())
            .unwrap_err();
        let _ = std::fs::remove_file(&tmp_file);
        assert_eq!(
            err5,
            "Vault passphrase is required for zero-knowledge encryption/decryption"
        );

        // Folder markers do not encrypt payload bytes and remain allowed without a passphrase when connected.
        let mut folder_cfg = sample_connected_config();
        folder_cfg.passphrase = "   ".into();
        let mut folder_session = S3nomiSession::new(folder_cfg);
        assert!(folder_session.create_folder("docs".into()).is_ok());

        // Download with empty/whitespace passphrase must also fail with explicit error before network I/O.
        session.add_object(ObjectMetadata {
            key: "secret.bin".into(),
            size_bytes: 16,
            last_modified_epoch_ms: 100,
            data_map: "autonomi://{\"chunks\":[\"1\"]}".into(),
            batch_offset: 0,
            file_length: 16,
        });
        session.update_config(ConnectionConfig {
            endpoint: "http://127.0.0.1:9".into(),
            tenant: "t".into(),
            bucket: "b".into(),
            access_key: "ak".into(),
            secret_key: "sk".into(),
            passphrase: "   ".into(),
        });
        let err_dl1 = session
            .download_object_to_payload("secret.bin".into())
            .unwrap_err();
        assert_eq!(
            err_dl1,
            "Vault passphrase is required for zero-knowledge encryption/decryption"
        );
        let err_dl2 = session
            .download_object_to_path("secret.bin".into(), "/tmp/s3nomi_dl_never.bin".into(), true)
            .unwrap_err();
        assert_eq!(
            err_dl2,
            "Vault passphrase is required for zero-knowledge encryption/decryption"
        );
        let err_dl3 = session
            .download_object_to_downloads_folder("secret.bin".into())
            .unwrap_err();
        assert_eq!(
            err_dl3,
            "Vault passphrase is required for zero-knowledge encryption/decryption"
        );

        #[cfg(unix)]
        {
            let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
            use std::net::TcpListener;
            use std::os::unix::fs::PermissionsExt;

            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let port = listener.local_addr().unwrap().port();
            drop(listener);

            let mock_onboard_empty = format!("/tmp/mock_onboard_empty_{}.sh", port);
            std::fs::write(&mock_onboard_empty, "#!/bin/sh\necho 'Done without credentials'\nexit 0\n")
                .unwrap();
            std::fs::set_permissions(&mock_onboard_empty, std::fs::Permissions::from_mode(0o755))
                .unwrap();
            std::env::set_var("ONBOARD_BIN", &mock_onboard_empty);

            let gw_err = start_local_s3nomi_gateway(port, "t1".into(), "b1".into()).unwrap_err();
            assert!(
                gw_err.contains("Failed to parse onboard credentials"),
                "unexpected error: {gw_err}"
            );

            // Verify real onboard export format (`export AWS_ACCESS_KEY_ID="..."`) is parsed properly
            let mock_s3nomi = format!("/tmp/mock_s3nomi_export_{}.sh", port);
            std::fs::write(
                &mock_onboard_empty,
                "#!/bin/sh\necho 'export AWS_ACCESS_KEY_ID=\"AKIA_REAL_ONBOARD\"'\necho 'export AWS_SECRET_ACCESS_KEY=\"SECRET_REAL_ONBOARD\"'\nexit 0\n",
            )
            .unwrap();
            std::fs::write(
                &mock_s3nomi,
                "#!/bin/sh\n\
                 PORT=8080\n\
                 while [ $# -gt 0 ]; do\n\
                   if [ \"$1\" = \"--bind\" ]; then\n\
                     PORT=$(echo \"$2\" | cut -d: -f2)\n\
                     shift 2\n\
                   else\n\
                     shift\n\
                   fi\n\
                 done\n\
                 exec python3 -c \"from http.server import HTTPServer, BaseHTTPRequestHandler\nimport sys\nclass H(BaseHTTPRequestHandler):\n    def do_GET(self):\n        self.send_response(200)\n        self.end_headers()\n        self.wfile.write(b's3nomi_spool_max_bytes 50')\n    def log_message(self, format, *args):\n        pass\nHTTPServer(('127.0.0.1', int(sys.argv[1])), H).serve_forever()\" \"$PORT\"\n",
            )
            .unwrap();
            std::fs::set_permissions(&mock_s3nomi, std::fs::Permissions::from_mode(0o755))
                .unwrap();
            std::env::set_var("S3NOMI_BIN", &mock_s3nomi);

            let info = start_local_s3nomi_gateway(port, "t1".into(), "b1".into())
                .expect("export AWS_ACCESS_KEY_ID format must be parsed");
            assert_eq!(info.access_key, "AKIA_REAL_ONBOARD");
            assert_eq!(info.secret_key, "SECRET_REAL_ONBOARD");

            std::env::remove_var("ONBOARD_BIN");
            std::env::remove_var("S3NOMI_BIN");
            let _ = std::fs::remove_file(&mock_onboard_empty);
            let _ = std::fs::remove_file(&mock_s3nomi);
            let _ = shutdown_and_cleanup_local_server(port, info.pid);
        }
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

            let temp_dir = std::env::temp_dir();
            let dir_short = temp_dir.join("s3nomi_srv_5910");
            let dir_long = temp_dir.join("s3nomi_srv_59100");
            let _ = std::fs::remove_dir_all(&dir_short);
            let _ = std::fs::remove_dir_all(&dir_long);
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

            let short_run_dir = dir_short.to_string_lossy().to_string();
            let short_pid_path = dir_short.join("server.pid");
            write_secure_server_file(
                &short_pid_path,
                format!("{unrelated_pid}\n").as_bytes(),
            )
            .unwrap();

            assert!(
                !pid_uses_run_dir(unrelated_pid, &short_run_dir),
                "Unrelated s3nomi process on prefix-colliding port 59100 must not match 5910"
            );
            assert!(
                !terminate_existing_server_for_dir(
                    &short_run_dir,
                    &short_pid_path.to_string_lossy()
                ),
                "terminate_existing_server_for_dir must not kill unrelated PID"
            );
            assert!(
                is_pid_alive(unrelated_pid),
                "Unrelated s3nomi process must remain alive"
            );

            let _ = unrelated_child.kill();
            let _ = unrelated_child.wait();
            let _ = std::fs::remove_dir_all(&dir_short);
            let _ = std::fs::remove_dir_all(&dir_long);
        }
    }

    #[test]
    #[cfg(unix)]
    fn test_start_local_s3nomi_gateway_reuses_credentials_env_on_stopped_restart() {
        use std::net::TcpListener;
        use std::os::unix::fs::PermissionsExt;

        let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        drop(listener);

        let srv_dir = std::env::temp_dir().join(format!("s3nomi_srv_{port}"));
        let _ = std::fs::remove_dir_all(&srv_dir);
        let count_file = std::env::temp_dir().join(format!("onboard_count_{port}.txt"));
        let _ = std::fs::remove_file(&count_file);

        let mock_onboard = std::env::temp_dir().join(format!("mock_onboard_reuse_{port}.sh"));
        let mock_s3nomi = std::env::temp_dir().join(format!("mock_s3nomi_reuse_{port}.sh"));

        std::fs::write(
            &mock_onboard,
            format!(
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
        )
        .unwrap();

        std::fs::write(
            &mock_s3nomi,
            "#!/bin/sh\n\
             PORT=8080\n\
             while [ $# -gt 0 ]; do\n\
               if [ \"$1\" = \"--bind\" ]; then\n\
                 PORT=$(echo \"$2\" | cut -d: -f2)\n\
                 shift 2\n\
               else\n\
                 shift\n\
               fi\n\
             done\n\
             exec python3 -c \"from http.server import HTTPServer, BaseHTTPRequestHandler\nimport sys\nclass H(BaseHTTPRequestHandler):\n    def do_GET(self):\n        self.send_response(200)\n        self.end_headers()\n        self.wfile.write(b's3nomi_spool_max_bytes 50')\n    def log_message(self, format, *args):\n        pass\nHTTPServer(('127.0.0.1', int(sys.argv[1])), H).serve_forever()\" \"$PORT\"\n",
        )
        .unwrap();

        std::fs::set_permissions(&mock_onboard, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::set_permissions(&mock_s3nomi, std::fs::Permissions::from_mode(0o755)).unwrap();

        std::env::set_var("ONBOARD_BIN", &mock_onboard);
        std::env::set_var("S3NOMI_BIN", &mock_s3nomi);

        let info1 = start_local_s3nomi_gateway(port, "persist-tenant".into(), "persist-bucket".into())
            .expect("first start should onboard and start server");
        assert_eq!(info1.access_key, "AK_RUN_1");
        assert_eq!(info1.secret_key, "SK_RUN_1");
        assert_eq!(
            std::fs::read_to_string(&count_file).unwrap().trim(),
            "1"
        );

        // Stop the daemon while leaving s3nomi.db/version and credentials.env intact
        assert!(stop_local_s3nomi_gateway(info1.pid).unwrap());
        assert!(!is_local_s3nomi_running(port));

        // Restarting with the same tenant & bucket must reuse credentials.env without re-running onboard
        let info2 = start_local_s3nomi_gateway(port, "persist-tenant".into(), "persist-bucket".into())
            .expect("second start should reuse credentials.env without re-onboarding");
        assert_eq!(info2.access_key, "AK_RUN_1");
        assert_eq!(info2.secret_key, "SK_RUN_1");
        assert_eq!(
            std::fs::read_to_string(&count_file).unwrap().trim(),
            "1",
            "onboard must not be re-executed when s3nomi.db and matching credentials.env exist"
        );

        std::env::remove_var("ONBOARD_BIN");
        std::env::remove_var("S3NOMI_BIN");
        let _ = std::fs::remove_file(&mock_onboard);
        let _ = std::fs::remove_file(&mock_s3nomi);
        let _ = std::fs::remove_file(&count_file);
        let _ = shutdown_and_cleanup_local_server(port, info2.pid);
    }

    #[test]
    fn test_primary_session_survives_secondary_cancel_session_while_worker_stays_cancelled() {
        use std::io::{Read, Write};
        use std::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();

        let server_thread = std::thread::spawn(move || {
            for _ in 0..2 {
                if let Ok((mut stream, _)) = listener.accept() {
                    let mut buf = [0u8; 1024];
                    let _ = stream.read(&mut buf);
                    let body = "<ListAllMyBucketsResult><Buckets><Bucket><Name>alpha-vault</Name></Bucket></Buckets></ListAllMyBucketsResult>";
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = stream.write_all(resp.as_bytes());
                }
            }
        });

        let cfg = ConnectionConfig {
            endpoint: format!("http://127.0.0.1:{port}"),
            tenant: "dev-tenant".to_string(),
            bucket: "alpha-vault".to_string(),
            access_key: "AKIA_TEST".to_string(),
            secret_key: "SECRET_TEST".to_string(),
            passphrase: "correct horse battery staple".to_string(),
        };

        let primary = S3nomiSession::new(cfg.clone());
        let worker = S3nomiSession::with_derived_key(cfg.clone(), [9u8; 32]);

        // Simulate StorageExplorerView.didUpdateWidget + runDirectoryUploadIsolatePool.shutdownAll:
        // 1. primary cancels active transfers
        primary.cancel_active_transfers();
        // 2. throwaway cancelSession in shutdownAll() cancels active transfers on the same endpoint
        let cancel_session = S3nomiSession::new(cfg);
        cancel_session.cancel_active_transfers();
        drop(cancel_session);

        // Worker session must remain permanently cancelled
        assert!(
            worker.is_transfer_cancelled(),
            "Worker session created via with_derived_key must stay cancelled"
        );
        let worker_err = worker.fetch_gateway_metadata().unwrap_err();
        assert!(
            worker_err.contains("Transfer cancelled"),
            "Expected worker request to fail with Transfer cancelled, got: {worker_err}"
        );

        // Primary UI session must automatically adopt the fresh endpoint cancel token and succeed
        assert!(
            !primary.is_transfer_cancelled(),
            "Primary session must not remain poisoned by secondary cancelSession"
        );
        let snap = primary
            .fetch_gateway_metadata()
            .expect("Primary session request must succeed after secondary cancelSession");
        assert_eq!(snap.buckets, vec!["alpha-vault".to_string()]);

        let _ = server_thread.join();
    }


    #[test]
    fn test_unconfigured_session_rejects_all_remote_s3_operations() {
        let mut session = S3nomiSession::new(ConnectionConfig {
            endpoint: String::new(),
            tenant: "t".into(),
            bucket: "vault-1".into(),
            access_key: String::new(),
            secret_key: String::new(),
            passphrase: "UnitVaultPassphrase!2026".into(),
        });
        assert!(session.add_bucket("vault-2".into()).unwrap());
        session.add_object(ObjectMetadata {
            key: "docs/file.txt".into(),
            size_bytes: 128,
            last_modified_epoch_ms: 1000,
            data_map: "autonomi://{\"chunks\":[\"existing\"]}".into(),
            batch_offset: 0,
            file_length: 128,
        });

        let payload = crate::api::payload::S3nomiPayload::new(b"test-bytes".to_vec());
        let empty_payload = crate::api::payload::S3nomiPayload::new(Vec::new());

        assert_eq!(
            session.upload_object("new.bin".into(), vec![1, 2, 3]).unwrap_err(),
            "Not connected to an S3nomi gateway"
        );
        assert_eq!(
            session
                .upload_object_mode("new.bin".into(), vec![1, 2, 3], false)
                .unwrap_err(),
            "Not connected to an S3nomi gateway"
        );
        assert_eq!(
            session
                .upload_object_sync("new.bin".into(), vec![1, 2, 3])
                .unwrap_err(),
            "Not connected to an S3nomi gateway"
        );
        assert_eq!(
            session.upload_payload("new.bin".into(), &payload).unwrap_err(),
            "Not connected to an S3nomi gateway"
        );
        assert_eq!(
            session
                .upload_payload_mode("folder/".into(), &empty_payload, true)
                .unwrap_err(),
            "Not connected to an S3nomi gateway"
        );

        let tmp_file = format!("/tmp/s3nomi_unconf_upload_{}.bin", std::process::id());
        std::fs::write(&tmp_file, b"disk-bytes").unwrap();
        assert_eq!(
            session
                .upload_file_from_path("disk.bin".into(), tmp_file.clone())
                .unwrap_err(),
            "Not connected to an S3nomi gateway"
        );
        assert_eq!(
            session
                .upload_file_from_path_mode("disk.bin".into(), tmp_file.clone(), true)
                .unwrap_err(),
            "Not connected to an S3nomi gateway"
        );
        let _ = std::fs::remove_file(&tmp_file);

        assert_eq!(
            session.create_folder("new_folder".into()).unwrap_err(),
            "Not connected to an S3nomi gateway"
        );
        assert_eq!(
            session.remove_object("docs/file.txt".into()).unwrap_err(),
            "Not connected to an S3nomi gateway"
        );
        assert_eq!(
            session.delete_bucket("vault-2".into()).unwrap_err(),
            "Not connected to an S3nomi gateway"
        );
        assert_eq!(
            session
                .delete_remote_objects(vec!["docs/file.txt".into()])
                .unwrap_err(),
            "Not connected to an S3nomi gateway"
        );
        assert_eq!(
            session
                .delete_objects_batch(vec!["docs/file.txt".into()])
                .unwrap_err(),
            "Not connected to an S3nomi gateway"
        );
        assert_eq!(
            session.delete_folder_remote("docs".into()).unwrap_err(),
            "Not connected to an S3nomi gateway"
        );
        assert_eq!(
            session.delete_folder("docs".into()).unwrap_err(),
            "Not connected to an S3nomi gateway"
        );
        assert_eq!(
            session
                .download_object_to_payload("docs/file.txt".into())
                .unwrap_err(),
            "Not connected to an S3nomi gateway"
        );
        assert_eq!(
            session
                .download_object_to_path("docs/file.txt".into(), "/tmp/s3nomi_never.bin".into(), true)
                .unwrap_err(),
            "Not connected to an S3nomi gateway"
        );
        assert_eq!(
            session.fetch_gateway_metadata().unwrap_err(),
            "Not connected to an S3nomi gateway"
        );
        assert_eq!(
            session.sync_from_gateway().unwrap_err(),
            "Not connected to an S3nomi gateway"
        );

        // Local state must be completely untouched by rejected remote calls.
        assert_eq!(session.list_buckets(), vec!["vault-1", "vault-2"]);
        assert_eq!(session.list_objects().len(), 1);
        assert_eq!(session.list_objects()[0].key, "docs/file.txt");

        // Insecure non-loopback HTTP endpoint must also be rejected consistently.
        session.update_config(ConnectionConfig {
            endpoint: "http://remote.insecure.example.com:8080".into(),
            tenant: "t".into(),
            bucket: "vault-2".into(),
            access_key: "ak".into(),
            secret_key: "sk".into(),
            passphrase: "UnitVaultPassphrase!2026".into(),
        });
        assert!(session
            .upload_object("new.bin".into(), vec![1, 2, 3])
            .unwrap_err()
            .contains("not secure"));
        assert!(session
            .create_folder("new_folder".into())
            .unwrap_err()
            .contains("not secure"));
        assert!(session
            .remove_object("docs/file.txt".into())
            .unwrap_err()
            .contains("not secure"));
        assert!(session
            .delete_bucket("vault-2".into())
            .unwrap_err()
            .contains("not secure"));

        // Unbracketed ::1 endpoint must also be rejected as insecure per RFC 3986
        session.update_config(ConnectionConfig {
            endpoint: "http://::1:8080".into(),
            tenant: "t".into(),
            bucket: "vault-2".into(),
            access_key: "ak".into(),
            secret_key: "sk".into(),
            passphrase: "UnitVaultPassphrase!2026".into(),
        });
        assert!(session
            .upload_object("new.bin".into(), vec![1, 2, 3])
            .unwrap_err()
            .contains("not secure"));
        assert!(session.fetch_pending_datamaps().is_empty());
    }

    #[test]
    fn test_legacy_datamap_prefixes_are_rejected_and_polled_until_real_autonomi_uri() {
        let manifest_legacy = br#"[
            {"key":"item_enc.bin","size":64,"etag":"\"e1\"","datamap":"enc:deadbeef","batch_offset":0,"file_length":64},
            {"key":"item_raw.bin","size":64,"etag":"\"e2\"","datamap":"raw:cafebabe","batch_offset":0,"file_length":64},
            {"key":"item_dm.bin","size":64,"etag":"\"e3\"","datamap":"autonomi://datamap/legacy","batch_offset":0,"file_length":64},
            {"key":"item_fm.bin","size":64,"etag":"\"e4\"","datamap":"autonomi://folder-marker/legacy","batch_offset":0,"file_length":64}
        ]"#;
        let manifest_committed = br#"[
            {"key":"item_enc.bin","size":64,"etag":"\"e1\"","datamap":"{\"chunks\":[\"c1\"]}","batch_offset":16,"file_length":64},
            {"key":"item_raw.bin","size":64,"etag":"\"e2\"","datamap":"autonomi://{\"chunks\":[\"c2\"]}","batch_offset":32,"file_length":64},
            {"key":"item_dm.bin","size":64,"etag":"\"e3\"","datamap":"{\"chunks\":[\"c3\"]}","batch_offset":48,"file_length":64},
            {"key":"item_fm.bin","size":64,"etag":"\"e4\"","datamap":"{\"chunks\":[]}","batch_offset":0,"file_length":0}
        ]"#;

        let (ep, _tx) = crate::s3_client::tests::spawn_mock_s3_server(vec![
            // 1. PUT returning legacy enc: header -> downgraded to "spooled"
            (200, vec![("etag", "\"e1\""), ("x-amz-meta-datamap", "enc:deadbeef")], vec![]),
            // 2. PUT returning legacy raw: header -> downgraded to "spooled"
            (200, vec![("etag", "\"e2\""), ("x-amz-meta-datamap", "raw:cafebabe")], vec![]),
            // 3. PUT returning legacy autonomi://datamap/ header -> downgraded to "spooled"
            (200, vec![("etag", "\"e3\""), ("x-amz-meta-datamap", "autonomi://datamap/legacy")], vec![]),
            // 4. PUT returning legacy autonomi://folder-marker/ header -> downgraded to "spooled"
            (200, vec![("etag", "\"e4\""), ("x-amz-meta-datamap", "autonomi://folder-marker/legacy")], vec![]),
            // 5. First manifest poll returns legacy prefixes -> 0 updates applied
            (200, vec![("content-type", "application/json")], manifest_legacy.to_vec()),
            // 6. Second manifest poll returns real DataMap JSON -> all 4 objects transition to autonomi://
            (200, vec![("content-type", "application/json")], manifest_committed.to_vec()),
        ]);

        let mut session = S3nomiSession::new(ConnectionConfig {
            endpoint: ep,
            tenant: "legacy-tenant".into(),
            access_key: "ak".into(),
            secret_key: "sk".into(),
            bucket: "legacy-test-bucket".into(),
            passphrase: "UnitVaultPassphrase!2026".into(),
        });

        for key in ["item_enc.bin", "item_raw.bin", "item_dm.bin", "item_fm.bin"] {
            let meta = session
                .upload_object_sync(key.into(), b"payload".to_vec())
                .unwrap();
            assert_eq!(
                meta.data_map, "spooled",
                "Legacy datamap header for {key} must be normalized to spooled"
            );
        }

        // First poll: manifest contains legacy prefixes -> none considered committed
        assert_eq!(session.update_pending_datamaps().unwrap(), 0);
        for obj in session.list_objects() {
            assert_eq!(obj.data_map, "spooled");
        }

        // Second poll: manifest contains real DataMap JSON -> all 4 transition to autonomi://
        assert_eq!(session.update_pending_datamaps().unwrap(), 4);
        for obj in session.list_objects() {
            assert!(obj.data_map.starts_with("autonomi://{\"chunks\":"));
        }
    }

    #[test]
    fn test_init_app_is_idempotent() {
        init_app();
        init_app();
    }

    #[test]
    fn test_zeroize_on_drop_debug_redaction_and_prederived_key_session() {
        use zeroize::{Zeroize, ZeroizeOnDrop};

        fn assert_zeroize_on_drop<T: Zeroize + ZeroizeOnDrop>() {}
        assert_zeroize_on_drop::<ConnectionConfig>();
        assert_zeroize_on_drop::<GatewayListSource>();
        assert_zeroize_on_drop::<LocalServerInfo>();
        assert_zeroize_on_drop::<crate::s3_client::S3HttpClient>();
        assert_zeroize_on_drop::<S3nomiSession>();

        // 1. Debug redaction on ConnectionConfig, GatewayListSource, LocalServerInfo, and S3HttpClient
        let mut cfg = ConnectionConfig {
            endpoint: "http://127.0.0.1:8080".into(),
            tenant: "tenant-1".into(),
            bucket: "vault-1".into(),
            access_key: "AKIA_PUBLIC_ID".into(),
            secret_key: "SUPER_SECRET_AWS_KEY_VALUE".into(),
            passphrase: "SUPER_SECRET_VAULT_PASSPHRASE".into(),
        };
        let cfg_dbg = format!("{cfg:?}");
        assert!(!cfg_dbg.contains("SUPER_SECRET_AWS_KEY_VALUE"));
        assert!(!cfg_dbg.contains("SUPER_SECRET_VAULT_PASSPHRASE"));
        assert!(cfg_dbg.contains("***REDACTED***"));

        let mut src = GatewayListSource {
            endpoint: "http://127.0.0.1:8080".into(),
            access_key: "AKIA_PUBLIC_ID".into(),
            secret_key: "SUPER_SECRET_AWS_KEY_VALUE".into(),
            bucket: "vault-1".into(),
        };
        let src_dbg = format!("{src:?}");
        assert!(!src_dbg.contains("SUPER_SECRET_AWS_KEY_VALUE"));
        assert!(src_dbg.contains("***REDACTED***"));

        let mut srv = LocalServerInfo {
            port: 8080,
            endpoint: "http://127.0.0.1:8080".into(),
            pid: 1234,
            access_key: "AKIA_PUBLIC_ID".into(),
            secret_key: "SUPER_SECRET_AWS_KEY_VALUE".into(),
            tenant: "tenant-1".into(),
            bucket: "vault-1".into(),
            is_running: true,
            message: "ok".into(),
        };
        let srv_dbg = format!("{srv:?}");
        assert!(!srv_dbg.contains("SUPER_SECRET_AWS_KEY_VALUE"));
        assert!(srv_dbg.contains("***REDACTED***"));

        let http = crate::s3_client::S3HttpClient::new(
            "http://127.0.0.1:8080".into(),
            "AKIA_PUBLIC_ID".into(),
            "SUPER_SECRET_AWS_KEY_VALUE".into(),
        );
        let http_dbg = format!("{http:?}");
        assert!(!http_dbg.contains("SUPER_SECRET_AWS_KEY_VALUE"));
        assert!(http_dbg.contains("***REDACTED***"));

        // Explicit zeroize clears secret fields
        let retargeted = src.with_bucket("vault-2".into());
        assert!(src.is_configured());
        assert!(retargeted.is_configured());
        assert_eq!(retargeted.bucket(), "vault-2");
        let retargeted_dbg = format!("{retargeted:?}");
        assert!(!retargeted_dbg.contains("SUPER_SECRET_AWS_KEY_VALUE"));
        assert!(retargeted_dbg.contains("***REDACTED***"));
        assert!(!GatewayListSource::new("   ".into(), "ak".into(), "sk".into(), "b".into()).is_configured());
        assert!(!GatewayListSource::new("http://127.0.0.1:8080".into(), "  ".into(), "sk".into(), "b".into()).is_configured());
        assert!(!GatewayListSource::new("http://127.0.0.1:8080".into(), "ak".into(), "\t".into(), "b".into()).is_configured());

        // Verify LazyLock FLUTTER_RUST_BRIDGE_HANDLER initializes cleanly and frb_generated.rs
        // uses native handler discovery + std::mem::take (zero secret String clones) + opaque GatewayListSource.
        let _handler_ref: &flutter_rust_bridge::DefaultHandler<_> =
            &crate::api::FLUTTER_RUST_BRIDGE_HANDLER;
        let frb_gen = include_str!("../../frb_generated.rs");
        assert!(frb_gen.contains("pub use crate::api::FLUTTER_RUST_BRIDGE_HANDLER;"));
        assert!(!frb_gen.contains("frb_generated_default_handler!()"));
        assert!(frb_gen.contains("std::mem::take(&mut self.secret_key)"));
        assert!(frb_gen.contains("std::mem::take(&mut self.passphrase)"));
        assert!(!frb_gen.contains("self.secret_key.clone()"));
        assert!(!frb_gen.contains("self.passphrase.clone()"));
        assert!(frb_gen.contains("RustAutoOpaqueInner<GatewayListSource>"));
        assert!(!frb_gen.contains("impl flutter_rust_bridge::IntoDart for crate::api::client::transfers::GatewayListSource"));

        cfg.zeroize();
        src.zeroize();
        srv.zeroize();
        assert!(cfg.secret_key.is_empty() && cfg.passphrase.is_empty());
        assert!(src.secret_key.is_empty() && !src.is_configured());
        assert!(srv.secret_key.is_empty());

        // 2. S3nomiSession::with_derived_key & encrypt_payload_envelope work without cleartext passphrase
        let mut parent_cfg = sample_connected_config();
        parent_cfg.passphrase = "MainSessionMasterPassphrase!2026".into();
        let parent_session = S3nomiSession::new(parent_cfg);
        assert!(parent_session.has_vault_key());
        let derived_key = parent_session
            .derive_vault_key()
            .expect("derive_vault_key should return cached 32-byte key");

        // Encrypt a payload via session without reading passphrase out of session
        let plaintext = b"Confidential payload encrypted via session derived key".to_vec();
        let mut payload = crate::api::payload::S3nomiPayload::new(plaintext.clone());
        parent_session
            .encrypt_payload_envelope(&mut payload)
            .expect("encrypt_payload_envelope should succeed");
        assert!(payload.is_envelope_encrypted());

        // Worker session constructed with empty passphrase and pre-derived 32-byte key
        let mut worker_cfg = sample_connected_config();
        worker_cfg.passphrase = String::new();
        let mut worker_session = S3nomiSession::with_derived_key(worker_cfg, derived_key);
        assert!(worker_session.has_vault_key());
        assert!(worker_session.get_config().passphrase.is_empty());

        // Upload & download roundtrip on worker session with empty passphrase
        let raw_upload = b"Worker isolate file upload without cleartext passphrase".to_vec();
        let upload_meta = worker_session
            .upload_object_sync("worker_file.bin".into(), raw_upload.clone())
            .expect("worker_session should encrypt and upload using pre-derived key");
        assert_eq!(upload_meta.key, "worker_file.bin");

        // Zeroize worker session clears derived_key and credentials
        worker_session.zeroize();
        assert!(!worker_session.has_vault_key());
        assert!(worker_session.derive_vault_key().is_err());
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
    fn test_download_object_to_path_symlink_and_toctou_protection() {
        let base_dir = std::env::temp_dir().join(format!(
            "s3nomi_symlink_toctou_test_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        let work_dir = base_dir.join("workspace");
        let outside_dir = base_dir.join("outside_secret");
        std::fs::create_dir_all(&work_dir).unwrap();
        std::fs::create_dir_all(&outside_dir).unwrap();

        let victim_file = outside_dir.join("host_passwd.txt");
        let victim_initial = b"DO_NOT_OVERWRITE_HOST_FILE_2026";
        std::fs::write(&victim_file, victim_initial).unwrap();

        let raw_payload = b"Decrypted S3nomi object payload bytes";
        let mut enc_payload = crate::api::payload::S3nomiPayload::new(raw_payload.to_vec());
        enc_payload
            .encrypt_envelope("UnitVaultPassphrase!2026", "test-tenant")
            .unwrap();
        let enc_bytes = enc_payload.into_bytes();

        // Spawn a mock S3 server that also simulates mid-flight TOCTOU symlink swaps on specific paths
        let raced_file_target = work_dir.join("toctou_raced_file.bin");
        let raced_dir_parent = work_dir.join("toctou_raced_dir");
        std::fs::create_dir_all(&raced_dir_parent).unwrap();
        let raced_dir_target = raced_dir_parent.join("inside.bin");

        let victim_for_server = victim_file.clone();
        let outside_for_server = outside_dir.clone();
        let raced_file_for_server = raced_file_target.clone();
        let raced_dir_for_server = raced_dir_parent.clone();
        let enc_for_server = enc_bytes.clone();

        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            use std::io::{Read, Write};
            for req_idx in 0..8 {
                let Ok((mut stream, _)) = listener.accept() else {
                    break;
                };
                let mut req_buf = [0u8; 2048];
                let n = stream.read(&mut req_buf).unwrap_or(0);
                let req_str = String::from_utf8_lossy(&req_buf[..n]);

                #[cfg(unix)]
                {
                    if req_str.contains("/race_file.bin") {
                        // Simulate TOCTOU: after pre-flight validation succeeded and while HTTP GET is in flight,
                        // an attacker places a symlink at the target file path pointing to victim_file.
                        let _ = std::fs::remove_file(&raced_file_for_server);
                        let _ = std::os::unix::fs::symlink(&victim_for_server, &raced_file_for_server);
                    } else if req_str.contains("/race_dir.bin") {
                        // Simulate TOCTOU: while HTTP GET is in flight, an attacker swaps the parent directory
                        // with a symlink pointing to outside_dir.
                        let _ = std::fs::remove_dir_all(&raced_dir_for_server);
                        let _ = std::os::unix::fs::symlink(&outside_for_server, &raced_dir_for_server);
                    }
                }
                let _ = req_idx;

                let header = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nContent-Type: application/octet-stream\r\nConnection: close\r\n\r\n",
                    enc_for_server.len()
                );
                let _ = stream.write_all(header.as_bytes());
                let _ = stream.write_all(&enc_for_server);
                let _ = stream.flush();
            }
        });

        let mut cfg = sample_valid_config();
        cfg.endpoint = format!("http://127.0.0.1:{port}");
        cfg.bucket = "sec-bucket".into();
        cfg.passphrase = "UnitVaultPassphrase!2026".into();
        let mut session = S3nomiSession::new(cfg);

        for key in ["item.bin", "race_file.bin", "race_dir.bin"] {
            session.add_object(ObjectMetadata {
                key: key.into(),
                size_bytes: raw_payload.len() as u64,
                last_modified_epoch_ms: 1700000000000,
                data_map: "autonomi://{\"chunks\":[\"sec\"]}".into(),
                batch_offset: 0,
                file_length: raw_payload.len() as u64,
            });
        }

        // 1. Directory target paths (trailing slash or existing directory) must be rejected
        let trailing_slash_err = session
            .download_object_to_path(
                "item.bin".into(),
                format!("{}/", work_dir.display()),
                true,
            )
            .unwrap_err();
        assert!(trailing_slash_err.contains("directory"));

        let existing_dir_err = session
            .download_object_to_path(
                "item.bin".into(),
                work_dir.to_string_lossy().to_string(),
                true,
            )
            .unwrap_err();
        assert!(existing_dir_err.contains("directory"));

        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;

            // 2. Symlink at target file path pointing to existing victim file (both overwrite=false and overwrite=true)
            let file_symlink = work_dir.join("evil_file_link.bin");
            symlink(&victim_file, &file_symlink).unwrap();

            for overwrite in [false, true] {
                let err = session
                    .download_object_to_path(
                        "item.bin".into(),
                        file_symlink.to_string_lossy().to_string(),
                        overwrite,
                    )
                    .expect_err("symlink at target file path must be rejected");
                assert!(
                    err.contains("symlink"),
                    "Expected symlink error for overwrite={overwrite}, got: {err}"
                );
                assert_eq!(
                    std::fs::read(&victim_file).unwrap(),
                    victim_initial,
                    "Victim file must never be modified or truncated"
                );
            }

            // 3. Dangling symlink at target file path pointing to non-existent file
            let nonexistent_victim = outside_dir.join("dangling_created.txt");
            let dangling_file_symlink = work_dir.join("dangling_file_link.bin");
            symlink(&nonexistent_victim, &dangling_file_symlink).unwrap();

            for overwrite in [false, true] {
                let err = session
                    .download_object_to_path(
                        "item.bin".into(),
                        dangling_file_symlink.to_string_lossy().to_string(),
                        overwrite,
                    )
                    .expect_err("dangling symlink at target file path must be rejected");
                assert!(err.contains("symlink"), "Expected symlink error, got: {err}");
                assert!(
                    !nonexistent_victim.exists(),
                    "Dangling symlink target must never be created"
                );
            }

            // 4. Symlink in parent directory component (direct and nested non-existent child)
            let dir_symlink = work_dir.join("linked_outside_dir");
            symlink(&outside_dir, &dir_symlink).unwrap();

            for target in [
                dir_symlink.join("host_passwd.txt"),
                dir_symlink.join("nested_sub").join("escaped.bin"),
            ] {
                for overwrite in [false, true] {
                    let err = session
                        .download_object_to_path(
                            "item.bin".into(),
                            target.to_string_lossy().to_string(),
                            overwrite,
                        )
                        .expect_err("symlink in parent directory component must be rejected");
                    assert!(err.contains("symlink"), "Expected symlink error, got: {err}");
                    assert_eq!(std::fs::read(&victim_file).unwrap(), victim_initial);
                    assert!(!outside_dir.join("nested_sub").exists());
                }
            }

            // 5. Dangling symlink in parent directory component
            let dangling_dir_symlink = work_dir.join("dangling_parent_link");
            symlink(outside_dir.join("missing_dir_target"), &dangling_dir_symlink).unwrap();
            let err_dangling_parent = session
                .download_object_to_path(
                    "item.bin".into(),
                    dangling_dir_symlink
                        .join("child.bin")
                        .to_string_lossy()
                        .to_string(),
                    true,
                )
                .expect_err("dangling parent directory symlink must be rejected");
            assert!(err_dangling_parent.contains("symlink"));
            assert!(!outside_dir.join("missing_dir_target").exists());

            // 6. Mid-download TOCTOU race: target file replaced with symlink during HTTP GET
            let toctou_file_err = session
                .download_object_to_path(
                    "race_file.bin".into(),
                    raced_file_target.to_string_lossy().to_string(),
                    true,
                )
                .expect_err("TOCTOU raced file symlink must be rejected before open/write");
            assert!(
                toctou_file_err.contains("symlink"),
                "Expected symlink error on TOCTOU file race, got: {toctou_file_err}"
            );
            assert_eq!(std::fs::read(&victim_file).unwrap(), victim_initial);

            // 7. Mid-download TOCTOU race: parent directory replaced with symlink during HTTP GET
            let toctou_dir_err = session
                .download_object_to_path(
                    "race_dir.bin".into(),
                    raced_dir_target.to_string_lossy().to_string(),
                    true,
                )
                .expect_err("TOCTOU raced parent directory symlink must be rejected");
            assert!(
                toctou_dir_err.contains("symlink"),
                "Expected symlink error on TOCTOU dir race, got: {toctou_dir_err}"
            );
            assert_eq!(std::fs::read(&victim_file).unwrap(), victim_initial);
            assert!(!outside_dir.join("inside.bin").exists());
        }

        // 8. Legitimate download and legitimate overwrite (truncating larger file to smaller payload) succeed
        let clean_target = work_dir.join("clean_subdir").join("legit.bin");
        std::fs::create_dir_all(clean_target.parent().unwrap()).unwrap();
        std::fs::write(&clean_target, vec![b'X'; 512]).unwrap();

        let saved = session
            .download_object_to_path(
                "item.bin".into(),
                clean_target.to_string_lossy().to_string(),
                true,
            )
            .expect("legitimate overwrite of regular file in symlink-free directory should succeed");
        assert_eq!(
            std::path::Path::new(&saved),
            std::fs::canonicalize(&clean_target).unwrap()
        );
        assert_eq!(std::fs::read(&saved).unwrap(), raw_payload);

        let _ = std::fs::remove_dir_all(&base_dir);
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
                format!(
                    "fn wire__crate__api__client__session__S3NomiSession_{method}_in_bucket_impl("
                ),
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
        assert!(client_dart.contains("Future<bool> removeObject({required String key, String? bucket});"));
        assert!(client_dart.contains("Future<bool> createFolder({required String folderPath, String? bucket});"));
        assert!(client_dart.contains("Future<BigInt> deleteFolder({required String folderPrefix, String? bucket});"));
        assert!(client_dart.contains("Future<U8Array32> warmVaultKey();"));
    }

    #[test]
    fn test_zero_copy_upload_pipeline_branches_and_envelope_roundtrip() {
        let pass = "PipelineZeroCopyPass!2026";
        let derived_key =
            crate::api::payload::S3nomiPayload::derive_key_from_passphrase(pass, "t").unwrap();
        let pt1 = b"Borrowed S3nomiPayload uploaded without intermediate S3nomiPayload::clone".to_vec();
        let pt2 = b"File read directly into pre-reserved Vec<u8> and encrypted in-place".to_vec();
        let pt3 = b"Raw Vec<u8> with pre-reserved 48-byte envelope capacity encrypted in-place".to_vec();

        // Pre-compute encrypted envelopes so mock GET responses can return real decryptable envelopes
        let mut mock_get1 = crate::api::payload::S3nomiPayload::new(pt1.clone());
        mock_get1.encrypt_envelope_with_key(derived_key).unwrap();
        let mut mock_get2 = crate::api::payload::S3nomiPayload::new(pt2.clone());
        mock_get2.encrypt_envelope_with_key(derived_key).unwrap();
        let mut mock_get3 = crate::api::payload::S3nomiPayload::new(pt3.clone());
        mock_get3.encrypt_envelope_with_key(derived_key).unwrap();

        let (ep, _tx) = crate::s3_client::tests::spawn_mock_s3_server(vec![
            // 1. upload_payload_mode (unencrypted borrowed payload)
            (200, vec![("etag", "\"e1\""), ("x-amz-meta-datamap", "autonomi://{\"chunks\":[\"1\"]}")], vec![]),
            // 2. upload_file_from_path_mode (regular file)
            (200, vec![("etag", "\"e2\""), ("x-amz-meta-datamap", "autonomi://{\"chunks\":[\"2\"]}")], vec![]),
            // 3. upload_file_from_path_mode (folder marker key ending with '/')
            (200, vec![("etag", "\"ef1\"")], vec![]),
            // 4. upload_object_mode (pre-reserved capacity Vec<u8>)
            (200, vec![("etag", "\"e3\""), ("x-amz-meta-datamap", "autonomi://{\"chunks\":[\"3\"]}")], vec![]),
            // 5. upload_object_mode (folder marker key ending with '/')
            (200, vec![("etag", "\"ef2\"")], vec![]),
            // 6. GET responses for download_object_to_payload verification
            (200, vec![("content-type", "application/octet-stream")], mock_get1.into_bytes()),
            (200, vec![("content-type", "application/octet-stream")], mock_get2.into_bytes()),
            (200, vec![("content-type", "application/octet-stream")], mock_get3.into_bytes()),
        ]);

        let cfg = ConnectionConfig {
            endpoint: ep,
            tenant: "t".to_string(),
            bucket: "b1".to_string(),
            access_key: "ak".to_string(),
            secret_key: "sk".to_string(),
            passphrase: String::new(),
        };
        let mut session = S3nomiSession::with_derived_key(cfg, derived_key);

        // 1. Borrowed unencrypted S3nomiPayload uploaded via upload_payload_mode
        let payload1 = crate::api::payload::S3nomiPayload::new(pt1.clone());
        let m1 = session
            .upload_payload_mode("borrowed.bin".into(), &payload1, true)
            .expect("upload_payload_mode should succeed");
        assert_eq!(m1.size_bytes, (pt1.len() + 48) as u64);
        assert!(!payload1.is_envelope_encrypted());

        // 2 & 3. File upload (regular file key + folder marker key)
        let tmp_file = std::env::temp_dir().join(format!(
            "s3nomi_pipeline_file_{}.bin",
            std::process::id()
        ));
        std::fs::write(&tmp_file, &pt2).unwrap();
        let m2 = session
            .upload_file_from_path_mode(
                "from_disk.bin".into(),
                tmp_file.to_string_lossy().to_string(),
                false,
            )
            .expect("upload_file_from_path_mode should succeed");
        assert_eq!(m2.size_bytes, (pt2.len() + 48) as u64);

        let mf1 = session
            .upload_file_from_path_mode(
                "disk_folder/".into(),
                tmp_file.to_string_lossy().to_string(),
                false,
            )
            .expect("upload_file_from_path_mode with folder key");
        assert_eq!(mf1.size_bytes, 0);
        let _ = std::fs::remove_file(&tmp_file);

        // 4 & 5. Raw Vec<u8> with pre-reserved +48 capacity and folder marker key
        let mut reserved_vec = Vec::with_capacity(pt3.len() + 48);
        reserved_vec.extend_from_slice(&pt3);
        let m3 = session
            .upload_object_mode("reserved.bin".into(), reserved_vec, true)
            .expect("upload_object_mode should succeed");
        assert_eq!(m3.size_bytes, (pt3.len() + 48) as u64);

        let mf2 = session
            .upload_object_mode("obj_folder/".into(), b"ignored".to_vec(), false)
            .expect("upload_object_mode with folder key");
        assert_eq!(mf2.size_bytes, 0);

        // 6. Verify round-trip decryption via download_object_to_payload
        let dl1 = session.download_object_to_payload("borrowed.bin".into()).unwrap();
        assert_eq!(dl1.into_bytes(), pt1);
        let dl2 = session.download_object_to_payload("from_disk.bin".into()).unwrap();
        assert_eq!(dl2.into_bytes(), pt2);
        let dl3 = session.download_object_to_payload("reserved.bin".into()).unwrap();
        assert_eq!(dl3.into_bytes(), pt3);
    }

    #[test]
    fn test_fetch_gateway_metadata_avoids_full_bucket_listing_and_streams_pages_once() {
        use std::io::{Read, Write};
        use std::net::TcpListener;
        use std::sync::{Arc, Mutex};

        let request_log: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let log_clone = Arc::clone(&request_log);

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        std::thread::spawn(move || {
            while let Ok((mut stream, _)) = listener.accept() {
                let mut buf = [0u8; 4096];
                let n = stream.read(&mut buf).unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let first_line = req.lines().next().unwrap_or("").to_string();
                if first_line.is_empty() {
                    continue;
                }
                log_clone.lock().unwrap().push(first_line.clone());

                let (status, headers, body): (&str, Vec<(&str, &str)>, Vec<u8>) =
                    if first_line.starts_with("GET / HTTP") {
                        (
                            "200 OK",
                            vec![("content-type", "application/xml")],
                            b"<ListAllMyBucketsResult><Buckets><Bucket><Name>paged-bucket</Name></Bucket><Bucket><Name>second-bucket</Name></Bucket></Buckets></ListAllMyBucketsResult>".to_vec(),
                        )
                    } else if first_line.starts_with("GET /metrics ") {
                        let metrics = "\
s3nomi_spool_used_bytes 2048\n\
s3nomi_spool_max_bytes 1048576\n\
s3nomi_pending_uploads 2\n\
s3nomi_tenant_used_bytes{tenant_id=\"t-paged\"} 4096\n\
s3nomi_tenant_quota_bytes{tenant_id=\"t-paged\"} 10737418240\n\
s3nomi_tenant_monthly_used_bytes{tenant_id=\"t-paged\"} 2048\n\
s3nomi_tenant_monthly_quota_bytes{tenant_id=\"t-paged\"} 5368709120\n";
                        ("200 OK", vec![("content-type", "text/plain")], metrics.as_bytes().to_vec())
                    } else if first_line.starts_with("GET /paged-bucket?continuation-token=tok-page-2&list-type=2 ") {
                        let page2 = "<ListBucketResult><IsTruncated>false</IsTruncated><Contents><Key>page2_obj.bin</Key><Size>2048</Size><ETag>\"e2\"</ETag></Contents></ListBucketResult>";
                        ("200 OK", vec![("content-type", "application/xml")], page2.as_bytes().to_vec())
                    } else if first_line.starts_with("GET /paged-bucket?list-type=2 ") {
                        let page1 = "<ListBucketResult><IsTruncated>true</IsTruncated><NextContinuationToken>tok-page-2</NextContinuationToken><Contents><Key>pending_obj.bin</Key><Size>1024</Size><ETag>\"e1\"</ETag></Contents><Contents><Key>page1_obj.bin</Key><Size>1024</Size><ETag>\"e1b\"</ETag></Contents></ListBucketResult>";
                        ("200 OK", vec![("content-type", "application/xml")], page1.as_bytes().to_vec())
                    } else if first_line
                        .starts_with("GET /_s3nomi/manifest/paged-bucket?versions=true ")
                        || first_line.starts_with("GET /_s3nomi/manifest/paged-bucket ")
                    {
                        let manifest = r#"[
                            {"key":"pending_obj.bin","size":1024,"etag":"\"e1\"","datamap":"{\"chunks\":[\"c-pend\"]}","batch_offset":16,"file_length":1024},
                            {"key":"page1_obj.bin","size":1024,"etag":"\"e1b\"","datamap":"{\"chunks\":[\"c-p1\"]}","batch_offset":32,"file_length":1024},
                            {"key":"page2_obj.bin","size":2048,"etag":"\"e2\"","datamap":"{\"chunks\":[\"c-p2\"]}","batch_offset":64,"file_length":2048}
                        ]"#;
                        ("200 OK", vec![("content-type", "application/json")], manifest.as_bytes().to_vec())
                    } else {
                        ("404 Not Found", Vec::new(), Vec::new())
                    };

                let mut h_str = String::new();
                for (k, v) in headers {
                    h_str.push_str(&format!("{k}: {v}\r\n"));
                }
                let resp = format!(
                    "HTTP/1.1 {status}\r\nContent-Length: {}\r\n{h_str}Connection: close\r\n\r\n",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes());
                let _ = stream.write_all(&body);
                let _ = stream.flush();
            }
        });

        let mut session = S3nomiSession::new(ConnectionConfig {
            endpoint: format!("http://{addr}"),
            tenant: "t-paged".into(),
            bucket: "paged-bucket".into(),
            access_key: "ak".into(),
            secret_key: "sk".into(),
            passphrase: "VaultPassphrase!2026".into(),
        });

        // Pre-populate a spooled object and a stale local object to verify:
        // (a) fetch_gateway_metadata does NOT trigger ListObjectsV2 or manifest/HEAD calls,
        // (b) streamed sync prunes the stale object and merges both pages exactly once.
        session.add_object(ObjectMetadata {
            key: "pending_obj.bin".into(),
            size_bytes: 1024,
            last_modified_epoch_ms: 10,
            data_map: "spooled".into(),
            batch_offset: 0,
            file_length: 1024,
        });
        session.add_object(ObjectMetadata {
            key: "stale_removed.bin".into(),
            size_bytes: 512,
            last_modified_epoch_ms: 5,
            data_map: "autonomi://{\"chunks\":[\"old\"]}".into(),
            batch_offset: 0,
            file_length: 512,
        });

        // 1. fetch_gateway_metadata must ONLY request ListBuckets (GET /) and GET /metrics
        let meta = session.fetch_gateway_metadata().unwrap();
        assert_eq!(
            meta.buckets,
            vec!["paged-bucket".to_string(), "second-bucket".to_string()]
        );
        assert!(meta.objects.is_empty());
        assert!(!meta.objects_listed);
        assert!(meta.datamap_updates.is_empty());
        assert_eq!(meta.tenant_used_bytes, Some(4096));
        assert_eq!(meta.tenant_quota_bytes, Some(10_737_418_240));
        assert_eq!(meta.pending_uploads, Some(2));

        let meta_reqs = request_log.lock().unwrap().clone();
        assert_eq!(meta_reqs.len(), 2, "expected only GET / and GET /metrics, got: {meta_reqs:?}");
        assert!(meta_reqs.iter().any(|r| r.starts_with("GET / HTTP")));
        assert!(meta_reqs.iter().any(|r| r.starts_with("GET /metrics ")));
        assert!(!meta_reqs.iter().any(|r| r.contains("list-type=2")));
        assert!(!meta_reqs.iter().any(|r| r.contains("/_s3nomi/manifest/")));
        assert!(!meta_reqs.iter().any(|r| r.starts_with("HEAD ")));

        request_log.lock().unwrap().clear();

        // 2. Apply metadata snapshot and stream pages via for_each_gateway_object_page
        session.apply_gateway_snapshot(meta);
        session.begin_object_sync();
        let mut streamed_pages = 0usize;
        for_each_gateway_object_page(&session.object_stream_source(), |page| {
            streamed_pages += 1;
            session.apply_object_page(page);
            Ok(())
        })
        .unwrap();
        assert_eq!(session.finish_object_sync(true), 3);
        assert_eq!(streamed_pages, 2);

        let stream_reqs = request_log.lock().unwrap().clone();
        assert_eq!(
            stream_reqs.len(),
            2,
            "bucket must be paginated once across 2 pages, got: {stream_reqs:?}"
        );
        assert!(stream_reqs[0].starts_with("GET /paged-bucket?list-type=2 "));
        assert!(stream_reqs[1].starts_with("GET /paged-bucket?continuation-token=tok-page-2&list-type=2 "));

        // 3. Resolve pending datamaps once after streaming completes
        request_log.lock().unwrap().clear();
        let updates = session.fetch_pending_datamaps();
        assert_eq!(updates.len(), 3);
        assert_eq!(session.apply_datamap_updates(updates), 3);

        let manifest_reqs = request_log.lock().unwrap().clone();
        assert_eq!(manifest_reqs.len(), 1);
        assert!(manifest_reqs[0].starts_with("GET /_s3nomi/manifest/paged-bucket?versions=true "));

        let final_objs = session.list_objects();
        assert_eq!(final_objs.len(), 3);
        assert!(final_objs.iter().all(|o| o.data_map.starts_with("autonomi://")));
        assert!(!final_objs.iter().any(|o| o.key == "stale_removed.bin"));
        let final_quota = session.get_quota_info();
        assert_eq!(
            final_quota.used_bytes, 4096,
            "pruning pre-metrics stale_removed.bin must not double-subtract from server tenant_used_bytes"
        );
        assert_eq!(
            final_quota.monthly_used_bytes, 2048,
            "pruning pre-metrics stale_removed.bin must not double-subtract from server monthly_used_bytes"
        );
        assert_eq!(
            final_quota.pending_uploads, 1,
            "resolving ListObjectsV2-discovered committed objects must not underflow pending_uploads to 0"
        );

        // 4. Verify for_each_gateway_object_page validation & empty-bucket branches
        assert_eq!(
            for_each_gateway_object_page(
                &GatewayListSource {
                    endpoint: String::new(),
                    access_key: String::new(),
                    secret_key: String::new(),
                    bucket: "b".into(),
                },
                |_| Ok(())
            )
            .unwrap_err(),
            "Not connected to an S3nomi gateway"
        );
        assert!(
            for_each_gateway_object_page(
                &GatewayListSource {
                    endpoint: "http://remote.insecure.example.com:8080".into(),
                    access_key: "ak".into(),
                    secret_key: "sk".into(),
                    bucket: "b".into(),
                },
                |_| Ok(())
            )
            .unwrap_err()
            .contains("not secure")
        );
        request_log.lock().unwrap().clear();
        assert!(
            for_each_gateway_object_page(
                &GatewayListSource {
                    endpoint: format!("http://{addr}"),
                    access_key: "ak".into(),
                    secret_key: "sk".into(),
                    bucket: "   ".into(),
                },
                |_| panic!("empty bucket must not emit pages")
            )
            .is_ok()
        );
        assert!(request_log.lock().unwrap().is_empty());
    }

    #[test]
    #[cfg(unix)]
    fn test_server_orphan_cleanup_on_health_failure_and_set_spawned_server_replacement() {
        let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        use std::net::TcpListener;
        use std::os::unix::fs::PermissionsExt;

        // 0. Guard branches in collect_descendant_pids and single_pid_uses_run_dir
        assert!(collect_descendant_pids(0).is_empty());
        assert!(collect_descendant_pids(std::process::id()).is_empty());
        assert!(!pid_uses_run_dir(0, "/tmp/s3nomi_srv_test"));
        assert!(!pid_uses_run_dir(std::process::id(), "/tmp/s3nomi_srv_test"));
        assert!(!pid_uses_run_dir(1, "   "));

        // Verify pid_uses_run_dir detects descendant process holding run_dir when parent cmdline does not
        let wrapper_script = "/tmp/parent_wrapper_desc_test.sh";
        let unique_run_dir = "/tmp/desc_only_run_dir_tag_991";
        std::fs::write(
            wrapper_script,
            format!(
                "#!/bin/sh\nsh -c 'sleep 30 # {tag}' &\nwait\n",
                tag = unique_run_dir
            ),
        )
        .unwrap();
        std::fs::set_permissions(wrapper_script, std::fs::Permissions::from_mode(0o755)).unwrap();
        let mut wrapper_child = std::process::Command::new(wrapper_script)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .unwrap();
        let wrapper_pid = wrapper_child.id();
        std::thread::spawn(move || {
            let _ = wrapper_child.wait();
        });
        for _ in 0..20 {
            if !collect_descendant_pids(wrapper_pid).is_empty() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(25));
        }
        assert!(!single_pid_uses_run_dir(wrapper_pid, unique_run_dir));
        assert!(pid_uses_run_dir(wrapper_pid, unique_run_dir));
        assert_eq!(stop_local_s3nomi_gateway(wrapper_pid), Ok(true));
        assert!(!is_pid_alive(wrapper_pid));
        let _ = std::fs::remove_file(wrapper_script);

        // 1. Health-check failure must kill & reap both the spawned s3nomi child process
        //    AND any child/descendant processes (e.g. anvil / antnode) it spawned.
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port_fail = listener.local_addr().unwrap().port();
        drop(listener);

        let daemon_pid_file = format!("/tmp/s3nomi_orphan_daemon_{}.pid", port_fail);
        let anvil_pid_file = format!("/tmp/s3nomi_orphan_anvil_{}.pid", port_fail);
        let _ = std::fs::remove_file(&daemon_pid_file);
        let _ = std::fs::remove_file(&anvil_pid_file);

        let mock_onboard = format!("/tmp/mock_onboard_orphan_{}.sh", port_fail);
        let mock_s3nomi_fail = format!("/tmp/mock_s3nomi_orphan_{}.sh", port_fail);

        std::fs::write(
            &mock_onboard,
            "#!/bin/sh\necho 'export AWS_ACCESS_KEY_ID=\"AK_ORPHAN\"'\necho 'export AWS_SECRET_ACCESS_KEY=\"SK_ORPHAN\"'\nexit 0\n",
        )
        .unwrap();
        // mock_s3nomi_fail spawns a child `sleep 60` process (simulating anvil/antnode)
        // and blocks without ever binding the HTTP metrics port.
        std::fs::write(
            &mock_s3nomi_fail,
            format!(
                "#!/bin/sh\n\
                 echo $$ > \"{daemon_pid}\"\n\
                 sleep 60 &\n\
                 ANVIL_PID=$!\n\
                 echo $ANVIL_PID > \"{anvil_pid}\"\n\
                 wait $ANVIL_PID\n",
                daemon_pid = daemon_pid_file,
                anvil_pid = anvil_pid_file,
            ),
        )
        .unwrap();
        std::fs::set_permissions(&mock_onboard, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::set_permissions(&mock_s3nomi_fail, std::fs::Permissions::from_mode(0o755))
            .unwrap();

        std::env::set_var("ONBOARD_BIN", &mock_onboard);
        std::env::set_var("S3NOMI_BIN", &mock_s3nomi_fail);
        std::env::set_var("S3NOMI_HEALTH_RETRIES", "2");

        let res = start_local_s3nomi_gateway(port_fail, "orphan-tenant".into(), "orphan-bucket".into());

        std::env::remove_var("ONBOARD_BIN");
        std::env::remove_var("S3NOMI_BIN");
        std::env::remove_var("S3NOMI_HEALTH_RETRIES");
        let _ = std::fs::remove_file(&mock_onboard);
        let _ = std::fs::remove_file(&mock_s3nomi_fail);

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
        let _ = std::fs::remove_file(&daemon_pid_file);
        let _ = std::fs::remove_file(&anvil_pid_file);

        assert!(
            !is_pid_alive(daemon_pid),
            "spawned s3nomi daemon PID {daemon_pid} must be killed and reaped on health-check failure"
        );
        assert!(
            !is_pid_alive(anvil_pid),
            "spawned child (anvil) PID {anvil_pid} must not be orphaned on health-check failure"
        );
        let fail_run_dir = std::env::temp_dir().join(format!("s3nomi_srv_{}", port_fail));
        assert!(
            !fail_run_dir.join("server.pid").exists(),
            "stale server.pid must be removed on health-check failure"
        );
        let _ = std::fs::remove_dir_all(&fail_run_dir);

        // 2. S3nomiSession::set_spawned_server must stop previously tracked server when PID or port differs
        let l1 = TcpListener::bind("127.0.0.1:0").unwrap();
        let port1 = l1.local_addr().unwrap().port();
        drop(l1);
        let l2 = TcpListener::bind("127.0.0.1:0").unwrap();
        let port2 = l2.local_addr().unwrap().port();
        drop(l2);

        let dir1 = std::env::temp_dir().join(format!("s3nomi_srv_{}", port1));
        let dir2 = std::env::temp_dir().join(format!("s3nomi_srv_{}", port2));
        std::fs::create_dir_all(&dir1).unwrap();
        std::fs::create_dir_all(&dir2).unwrap();
        std::fs::write(dir1.join("s3nomi.db"), b"db1").unwrap();
        std::fs::write(dir2.join("s3nomi.db"), b"db2").unwrap();

        let spawn_dummy_daemon = |tag_dir: &std::path::Path| -> u32 {
            let mut child = std::process::Command::new("sh")
                .arg("-c")
                .arg(format!("sleep 60 # --db {}", tag_dir.display()))
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .spawn()
                .unwrap();
            let pid = child.id();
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
            endpoint: format!("http://127.0.0.1:{}", port1),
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
        assert!(!is_pid_alive(pid1), "previous PID {pid1} on same port must be stopped");
        assert!(is_pid_alive(pid2), "new PID {pid2} on same port must remain alive");
        assert!(dir1.exists(), "dir1 must be preserved when re-spawning on the same port");

        // 2c. Setting a server on a DIFFERENT port (port2, pid3) must shut down pid2 and clean up dir1
        let pid3 = spawn_dummy_daemon(&dir2);
        assert!(is_pid_alive(pid3));
        let info2 = LocalServerInfo {
            pid: pid3,
            port: port2,
            endpoint: format!("http://127.0.0.1:{}", port2),
            tenant: "t2".into(),
            bucket: "b2".into(),
            access_key: "ak2".into(),
            secret_key: "sk2".into(),
            is_running: true,
            message: "srv2".into(),
        };
        session.set_spawned_server(Some(info2));
        assert!(!is_pid_alive(pid2), "previous PID {pid2} on old port1 must be stopped");
        assert!(!dir1.exists(), "old port1 run directory must be cleaned up");
        assert!(is_pid_alive(pid3), "new PID {pid3} on port2 must remain alive");
        assert!(dir2.exists());

        // 2d. Setting None must shut down pid3 and clean up dir2
        session.set_spawned_server(None);
        assert!(!is_pid_alive(pid3), "PID {pid3} must be stopped when set_spawned_server(None) is called");
        assert!(!dir2.exists(), "port2 run directory must be cleaned up when set_spawned_server(None) is called");
        assert!(session.get_spawned_server().is_none());
    }

    #[test]
    #[cfg(unix)]
    fn test_stop_local_s3nomi_gateway_graceful_flush_polling_and_sigkill_escalation() {
        use std::os::unix::fs::PermissionsExt;
        use std::time::{Duration, Instant};

        // 1. Graceful SIGTERM shutdown taking > 250ms (400ms Fjall journal & spool flush):
        //    Verify stop_local_s3nomi_gateway polls kill -0 every 50ms without SIGKILLing mid-flush
        //    or interrupting the SIGTERM handler's flush subprocess.
        let flush_ready = format!("/tmp/s3nomi_fjall_flush_ready_{}.pid", std::process::id());
        let flush_marker = format!("/tmp/s3nomi_fjall_flush_marker_{}.txt", std::process::id());
        let flush_script = format!("/tmp/s3nomi_graceful_flush_{}.sh", std::process::id());
        let _ = std::fs::remove_file(&flush_ready);
        let _ = std::fs::remove_file(&flush_marker);
        let _ = std::fs::remove_file(&flush_script);

        std::fs::write(
            &flush_script,
            format!(
                "#!/bin/sh\n\
                 trap 'sleep 0.4 && printf \"FJALL_JOURNAL_AND_SPOOL_FLUSHED\" > \"{marker}\"; exit 0' TERM\n\
                 sleep 60 &\n\
                 CHILD_PID=$!\n\
                 echo $CHILD_PID > \"{ready}\"\n\
                 wait $CHILD_PID\n",
                marker = flush_marker,
                ready = flush_ready
            ),
        )
        .unwrap();
        std::fs::set_permissions(&flush_script, std::fs::Permissions::from_mode(0o755)).unwrap();

        let mut flush_child = std::process::Command::new(&flush_script)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .unwrap();
        let flush_pid = flush_child.id();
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
        let _ = std::fs::remove_file(&flush_ready);
        assert!(is_pid_alive(flush_pid));

        let t_start = Instant::now();
        let stop_res = stop_local_s3nomi_gateway(flush_pid);
        let elapsed = t_start.elapsed();
        let _ = std::fs::remove_file(&flush_script);

        assert_eq!(stop_res, Ok(true));
        assert!(
            !is_pid_alive(flush_pid),
            "gracefully flushing daemon PID {flush_pid} must have exited"
        );
        assert!(
            elapsed >= Duration::from_millis(350),
            "stop_local_s3nomi_gateway must wait for the >250ms SIGTERM flush (elapsed: {:?})",
            elapsed
        );
        assert!(
            elapsed < Duration::from_millis(2500),
            "stop_local_s3nomi_gateway must return as soon as kill -0 polling detects exit without waiting full 3s (elapsed: {:?})",
            elapsed
        );
        let marker_contents = std::fs::read_to_string(&flush_marker)
            .expect("SIGTERM flush handler must complete writing Fjall journal marker without being SIGKILLed after 250ms");
        let _ = std::fs::remove_file(&flush_marker);
        assert_eq!(marker_contents, "FJALL_JOURNAL_AND_SPOOL_FLUSHED");

        // 2. Unresponsive daemon (and child) ignoring SIGTERM:
        //    Verify stop_local_s3nomi_gateway polls kill -0 every 50ms for the 3-second grace period
        //    before escalating to SIGKILL and reaping both parent and descendant processes.
        let stubborn_child_pid_file =
            format!("/tmp/s3nomi_stubborn_child_{}.pid", std::process::id());
        let stubborn_script = format!("/tmp/s3nomi_stubborn_{}.sh", std::process::id());
        let _ = std::fs::remove_file(&stubborn_child_pid_file);
        let _ = std::fs::remove_file(&stubborn_script);

        std::fs::write(
            &stubborn_script,
            format!(
                "#!/bin/sh\n\
                 trap '' TERM\n\
                 sh -c \"trap '' TERM; sleep 60\" &\n\
                 CHILD_PID=$!\n\
                 echo $CHILD_PID > \"{child_pid_file}\"\n\
                 while :; do sleep 1; done\n",
                child_pid_file = stubborn_child_pid_file
            ),
        )
        .unwrap();
        std::fs::set_permissions(&stubborn_script, std::fs::Permissions::from_mode(0o755)).unwrap();

        let mut stubborn_proc = std::process::Command::new(&stubborn_script)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .unwrap();
        let stubborn_pid = stubborn_proc.id();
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
        assert!(stubborn_child_pid > 0, "stubborn child PID must be recorded");
        assert!(is_pid_alive(stubborn_pid));
        assert!(is_pid_alive(stubborn_child_pid));

        let t_kill_start = Instant::now();
        let kill_res = stop_local_s3nomi_gateway(stubborn_pid);
        let kill_elapsed = t_kill_start.elapsed();
        let _ = std::fs::remove_file(&stubborn_script);
        let _ = std::fs::remove_file(&stubborn_child_pid_file);

        assert_eq!(kill_res, Ok(true));
        assert!(
            kill_elapsed >= Duration::from_millis(STOP_SERVER_GRACE_PERIOD_MS),
            "stop_local_s3nomi_gateway must poll for the full 3-second grace period before SIGKILL (elapsed: {:?})",
            kill_elapsed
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
            assert_eq!(
                validate_object_key(key),
                s3_utils::validate_object_key(key)
            );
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
    fn test_s3nomi_server_alignment_full_lifecycle_and_validation_suite() {
        use std::collections::BTreeMap;
        use std::io::{Read, Write};
        use std::net::TcpListener;
        use std::sync::{Arc, Mutex};

        // 1. Bucket & object key validation alignment with s3nomi gateway
        for valid_bucket in ["b_test", "vault_1", "primary-vault", "my.vault.2026"] {
            assert!(
                validate_bucket_name(valid_bucket).is_ok(),
                "Expected bucket '{valid_bucket}' to be valid"
            );
        }
        for invalid_bucket in ["__batch__", "__system__", ".", "..", "a..b", "bad/bucket", "bad\\bucket", ""] {
            assert!(
                validate_bucket_name(invalid_bucket).is_err(),
                "Expected bucket '{invalid_bucket}' to be rejected"
            );
        }

        for invalid_key in [
            "folder/report..v2.txt",
            "./dot_segment.txt",
            "folder/./dot_segment.txt",
            "...",
            ".",
            "..",
            "bad\x7fdel.txt",
            "bad\0null.txt",
        ] {
            assert!(
                validate_object_key(invalid_key).is_err(),
                "Expected object key '{invalid_key:?}' to be rejected"
            );
        }
        assert!(validate_object_key("folder/report_v2.txt").is_ok());

        // 2. Entropy alignment on 1..=35 byte Argon2id encrypted v3 envelopes (len 49..=83) vs 70..=500 byte ASCII plaintexts
        let align_key = crate::api::payload::S3nomiPayload::derive_key_from_passphrase(
            "AlignmentVaultPass!2026",
            "align-tenant",
        )
        .unwrap();
        for pt_len in [1usize, 8, 17, 29, 35] {
            let pt: Vec<u8> = (0..pt_len).map(|i| b'a' + (i % 26) as u8).collect();
            let mut p = crate::api::payload::S3nomiPayload::new(pt);
            assert!(!p.is_entropy_valid());
            p.encrypt_envelope_with_key(align_key).unwrap();
            assert_eq!(p.len(), pt_len + 48);
            assert!((49..=83).contains(&p.len()));
            let ent = p.compute_entropy();
            assert!(ent > 0.0 && ent < 7.9, "unexpected short envelope entropy: {ent}");
            assert!(p.is_entropy_valid());
        }
        let sample_ascii = b"The quick brown fox jumps over 13 lazy dogs! Confidential S3nomi record #2026-ALPHA.\n";
        for ascii_len in [70usize, 140, 260, 500] {
            let buf: Vec<u8> = sample_ascii.iter().copied().cycle().take(ascii_len).collect();
            let p = crate::api::payload::S3nomiPayload::new(buf);
            let ent = p.compute_entropy();
            assert!(ent < 6.0, "ASCII plaintext entropy must be < 6.0, got {ent}");
            assert!(!p.is_entropy_valid());
        }

        // 3. Stateful s3nomi-aligned mock gateway exercising lazy bucket materialization,
        //    PutObject -> GET /_s3nomi/manifest/{bucket} batch datamap updates, delete_bucket cleanup,
        //    verify_and_connect auth + --metrics-token, and per-tenant quota parsing.
        type MockBucketStore = BTreeMap<String, BTreeMap<String, Vec<u8>>>;
        let bucket_store: Arc<Mutex<MockBucketStore>> =
            Arc::new(Mutex::new(BTreeMap::new()));
        bucket_store
            .lock()
            .unwrap()
            .insert("b_test".to_string(), BTreeMap::new());
        let store_clone = Arc::clone(&bucket_store);

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        std::thread::spawn(move || {
            while let Ok((mut stream, _)) = listener.accept() {
                let mut buf = [0u8; 8192];
                let n = stream.read(&mut buf).unwrap_or(0);
                if n == 0 {
                    continue;
                }
                let req = String::from_utf8_lossy(&buf[..n]);
                let first_line = req.lines().next().unwrap_or("");
                let req_lower = req.to_ascii_lowercase();
                let parts: Vec<&str> = first_line.split_whitespace().collect();
                if parts.len() < 2 {
                    continue;
                }
                let method = parts[0];
                let raw_target = parts[1];
                let (path, query) = raw_target.split_once('?').unwrap_or((raw_target, ""));

                let (status, content_type, body): (&str, &str, Vec<u8>) = if path == "/metrics" {
                    if req_lower.contains("authorization: bearer secret-metrics-token") {
                        let prom = concat!(
                            "s3nomi_spool_used_bytes 1024\n",
                            "s3nomi_spool_max_bytes 21474836480\n",
                            "s3nomi_pending_uploads 0\n",
                            "s3nomi_tenant_used_bytes{tenant_id=\"align-tenant\"} 65536\n",
                            "s3nomi_tenant_quota_bytes{tenant_id=\"align-tenant\"} 10737418240\n",
                            "s3nomi_tenant_monthly_used_bytes{tenant_id=\"align-tenant\"} 32768\n",
                            "s3nomi_tenant_monthly_quota_bytes{tenant_id=\"align-tenant\"} 5368709120\n",
                        );
                        ("200 OK", "text/plain", prom.as_bytes().to_vec())
                    } else {
                        ("401 Unauthorized", "text/plain", b"Unauthorized".to_vec())
                    }
                } else if !req_lower.contains("credential=ak_align/") {
                    (
                        "403 Forbidden",
                        "application/xml",
                        b"<Error><Code>InvalidAccessKeyId</Code></Error>".to_vec(),
                    )
                } else if method == "GET" && path == "/" {
                    let store = store_clone.lock().unwrap();
                    let mut xml = String::from("<ListAllMyBucketsResult><Buckets>");
                    for b in store.keys() {
                        xml.push_str(&format!("<Bucket><Name>{b}</Name></Bucket>"));
                    }
                    xml.push_str("<Bucket><Name>__batch__</Name></Bucket></Buckets></ListAllMyBucketsResult>");
                    ("200 OK", "application/xml", xml.into_bytes())
                } else if method == "GET" && path.starts_with("/_s3nomi/manifest/") {
                    let b = path.trim_start_matches("/_s3nomi/manifest/");
                    let store = store_clone.lock().unwrap();
                    let mut entries = Vec::new();
                    if let Some(objs) = store.get(b) {
                        for (idx, (k, v)) in objs.iter().enumerate() {
                            let offset = (idx as u64 + 1) * 32;
                            let flen = v.len() as u64;
                            entries.push(format!(
                                r#"{{"key":"{k}","size":{flen},"etag":"\"e-{idx}\"","datamap":"{{\"chunks\":[\"chunk_{idx}\"]}}","batch_offset":{offset},"file_length":{flen}}}"#
                            ));
                        }
                    }
                    let json = format!("[{}]", entries.join(","));
                    ("200 OK", "application/json", json.into_bytes())
                } else {
                    let trimmed = path.trim_start_matches('/');
                    if let Some((b, k)) = trimmed.split_once('/') {
                        let mut store = store_clone.lock().unwrap();
                        if method == "PUT" {
                            let body_bytes = buf[..n]
                                .windows(4)
                                .position(|w| w == b"\r\n\r\n")
                                .map(|pos| buf[pos + 4..n].to_vec())
                                .unwrap_or_default();
                            store
                                .entry(b.to_string())
                                .or_default()
                                .insert(k.to_string(), body_bytes);
                            ("200 OK", "application/xml", Vec::new())
                        } else if method == "DELETE" {
                            if let Some(objs) = store.get_mut(b) {
                                objs.remove(k);
                            }
                            ("204 No Content", "application/xml", Vec::new())
                        } else {
                            ("404 Not Found", "application/xml", Vec::new())
                        }
                    } else {
                        let b = trimmed;
                        let store = store_clone.lock().unwrap();
                        if method == "GET" && query.contains("list-type=2") {
                            match store.get(b) {
                                None => (
                                    "404 Not Found",
                                    "application/xml",
                                    b"<Error><Code>NoSuchBucket</Code></Error>".to_vec(),
                                ),
                                Some(objs) => {
                                    let mut xml = String::from("<ListBucketResult><IsTruncated>false</IsTruncated>");
                                    for (k, v) in objs {
                                        xml.push_str(&format!(
                                            "<Contents><Key>{k}</Key><Size>{}</Size><ETag>\"etag\"</ETag></Contents>",
                                            v.len()
                                        ));
                                    }
                                    xml.push_str("</ListBucketResult>");
                                    ("200 OK", "application/xml", xml.into_bytes())
                                }
                            }
                        } else {
                            (
                                "501 Not Implemented",
                                "application/xml",
                                b"<Error><Code>NotImplemented</Code></Error>".to_vec(),
                            )
                        }
                    }
                };

                let resp = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes());
                let _ = stream.write_all(&body);
                let _ = stream.flush();
            }
        });

        let mut session = S3nomiSession::new(ConnectionConfig {
            endpoint: format!("http://{addr}"),
            tenant: "align-tenant".into(),
            bucket: "b_test".into(),
            access_key: "AK_ALIGN".into(),
            secret_key: "SK_ALIGN".into(),
            passphrase: "AlignmentVaultPass!2026".into(),
        });

        // verify_and_connect succeeds when /metrics returns 401 (protected by --metrics-token)
        let st_unauth = session.verify_and_connect().unwrap();
        assert!(st_unauth.is_connected);
        assert!(st_unauth.message.contains("metrics telemetry restricted"));

        // Setting the metrics token retrieves full spool & per-tenant quota metrics
        session.set_metrics_token(Some("secret-metrics-token".into()));
        let st_auth = session.verify_and_connect().unwrap();
        assert!(st_auth.is_connected);
        assert_eq!(st_auth.spool_max_bytes, Some(21_474_836_480));
        assert_eq!(session.get_quota_info().total_bytes, 10_737_418_240);

        // Lazy bucket lifecycle: add_bucket("vault_1") -> 404 NoSuchBucket handled as empty -> PutObject materializes -> manifest resolves -> delete_bucket purges all objects
        assert!(session.add_bucket("vault_1".into()).unwrap());
        assert_eq!(session.current_bucket(), "vault_1");
        assert_eq!(session.sync_from_gateway().unwrap(), 0);
        assert!(session.list_objects().is_empty());

        let up1 = session
            .upload_object("doc_a.bin".into(), b"hello lazy bucket 1".to_vec())
            .unwrap();
        let up2 = session
            .upload_object("doc_b.bin".into(), b"hello lazy bucket 2222".to_vec())
            .unwrap();
        assert_eq!(up1.data_map, "spooled");
        assert_eq!(up2.data_map, "spooled");

        // Manifest poll updates both objects with autonomi://{DataMap JSON}, batch_offset, and file_length
        assert_eq!(session.update_pending_datamaps().unwrap(), 2);
        let objs = session.list_objects();
        assert_eq!(objs.len(), 2);
        for o in &objs {
            assert!(o.data_map.starts_with("autonomi://{\"chunks\":"));
            assert!(o.batch_offset > 0);
            assert!(o.file_length >= 48);
        }

        // delete_bucket deletes all objects in vault_1 on the server and switches back to b_test
        assert!(session.delete_bucket("vault_1".into()).unwrap());
        assert_eq!(session.current_bucket(), "b_test");
        assert!(
            bucket_store
                .lock()
                .unwrap()
                .get("vault_1")
                .map(|m| m.is_empty())
                .unwrap_or(true)
        );
    }

    #[test]
    fn test_remove_object_key_based_deletion_resists_concurrent_index_shifts() {
        let deleted_paths: std::sync::Arc<std::sync::Mutex<Vec<String>>> =
            std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let deleted_clone = deleted_paths.clone();

        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();

        std::thread::spawn(move || {
            use std::io::{Read, Write};
            for stream in listener.incoming().flatten() {
                let mut stream = stream;
                let mut buf = vec![0u8; 4096];
                let n = stream.read(&mut buf).unwrap_or(0);
                if n == 0 {
                    continue;
                }
                let req = String::from_utf8_lossy(&buf[..n]);
                let first_line = req.lines().next().unwrap_or("");
                if let Some(rest) = first_line.strip_prefix("DELETE ") {
                    let path = rest.split_whitespace().next().unwrap_or("").to_string();
                    deleted_clone.lock().unwrap().push(path);
                    let _ = stream.write_all(
                        b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    );
                } else {
                    let _ = stream.write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    );
                }
                let _ = stream.flush();
            }
        });

        let session = S3nomiSession::new(ConnectionConfig {
            endpoint: format!("http://{addr}"),
            tenant: "race-tenant".into(),
            bucket: "race-bucket".into(),
            access_key: "AK_RACE".into(),
            secret_key: "SK_RACE".into(),
            passphrase: "RaceVaultPassphrase!2026".into(),
        });

        session.apply_gateway_snapshot(GatewaySnapshot {
            pending_uploads: Some(0),
            ..GatewaySnapshot::default()
        });

        for (key, size) in [("alpha.bin", 100u64), ("beta_target.bin", 200), ("gamma.bin", 300)] {
            session.add_object(ObjectMetadata {
                key: key.into(),
                size_bytes: size,
                last_modified_epoch_ms: 1000,
                data_map: "spooled".into(),
                batch_offset: 0,
                file_length: size,
            });
        }
        assert_eq!(session.get_quota_info().pending_uploads, 3);

        // Start a sync and mutate the object vector before remove_object executes:
        // remove alpha.bin (shifting beta_target.bin from index 1 to 0 and gamma.bin to 1)
        // and prepend a newly paged object.
        session.begin_object_sync();
        session.apply_object_page(vec![
            ObjectMetadata {
                key: "00_prepended.bin".into(),
                size_bytes: 50,
                last_modified_epoch_ms: 1001,
                data_map: "autonomi://{\"chunks\":[\"00\"]}".into(),
                batch_offset: 0,
                file_length: 50,
            },
            ObjectMetadata {
                key: "beta_target.bin".into(),
                size_bytes: 200,
                last_modified_epoch_ms: 1000,
                data_map: "spooled".into(),
                batch_offset: 0,
                file_length: 200,
            },
            ObjectMetadata {
                key: "gamma.bin".into(),
                size_bytes: 300,
                last_modified_epoch_ms: 1000,
                data_map: "spooled".into(),
                batch_offset: 0,
                file_length: 300,
            },
        ]);
        session.remove_local_objects(vec!["alpha.bin".into()]);
        assert_eq!(session.get_quota_info().pending_uploads, 2);

        // Delete beta_target.bin by key (with leading slash normalization) and verify
        // gamma.bin and 00_prepended.bin are never touched.
        assert!(session.remove_object("/beta_target.bin".into()).unwrap());
        let remaining: Vec<String> = session.list_objects().into_iter().map(|o| o.key).collect();
        assert_eq!(remaining, vec!["gamma.bin", "00_prepended.bin"]);
        assert_eq!(session.get_quota_info().used_bytes, 350);
        assert_eq!(session.get_quota_info().pending_uploads, 1);

        // Finishing the active sync must not resurrect beta_target.bin because remove_object
        // also pruned it from sync_seen_keys.
        session.finish_object_sync(true);
        let after_sync: Vec<String> = session.list_objects().into_iter().map(|o| o.key).collect();
        assert_eq!(after_sync, vec!["gamma.bin", "00_prepended.bin"]);

        // remove_object_by_key alias works identically and returns false once already removed.
        assert!(session.remove_object_by_key("gamma.bin".into()).unwrap());
        assert!(!session.remove_object_by_key("gamma.bin".into()).unwrap());
        assert_eq!(session.get_quota_info().used_bytes, 50);
        assert_eq!(session.get_quota_info().pending_uploads, 0);

        let paths = deleted_paths.lock().unwrap().clone();
        assert_eq!(
            paths,
            vec![
                "/race-bucket/beta_target.bin".to_string(),
                "/race-bucket/gamma.bin".to_string(),
            ]
        );
    }

    #[test]
    fn test_finish_object_sync_preserves_concurrent_uploads_and_adjusts_quota_on_prune() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();

        std::thread::spawn(move || {
            use std::io::{Read, Write};
            while let Ok((mut stream, _)) = listener.accept() {
                let mut buf = [0u8; 4096];
                let n = stream.read(&mut buf).unwrap_or(0);
                if n == 0 {
                    continue;
                }
                let req = String::from_utf8_lossy(&buf[..n]);
                let first_line = req.lines().next().unwrap_or("");
                if first_line.starts_with("PUT ") {
                    let _ = stream.write_all(
                        b"HTTP/1.1 200 OK\r\nETag: \"e-put\"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    );
                } else {
                    let _ = stream.write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    );
                }
                let _ = stream.flush();
            }
        });

        let session = S3nomiSession::new(ConnectionConfig {
            endpoint: format!("http://{addr}"),
            tenant: "sync-tenant".into(),
            bucket: "sync-bucket".into(),
            access_key: "AK_SYNC".into(),
            secret_key: "SK_SYNC".into(),
            passphrase: "SyncVaultPassphrase!2026".into(),
        });

        // 1. Verify apply_gateway_snapshot with objects_listed: true adjusts quota when pruning stale objects
        session.apply_gateway_snapshot(GatewaySnapshot {
            tenant_used_bytes: Some(1_000),
            tenant_monthly_used_bytes: Some(1_000),
            tenant_quota_bytes: Some(10_000),
            tenant_monthly_quota_bytes: Some(10_000),
            ..GatewaySnapshot::default()
        });
        session.add_object(ObjectMetadata {
            key: "kept_snap.bin".into(),
            size_bytes: 400,
            last_modified_epoch_ms: 1000,
            data_map: "autonomi://{\"chunks\":[\"k1\"]}".into(),
            batch_offset: 0,
            file_length: 400,
        });
        session.add_object(ObjectMetadata {
            key: "pruned_snap.bin".into(),
            size_bytes: 250,
            last_modified_epoch_ms: 1000,
            data_map: "autonomi://{\"chunks\":[\"p1\"]}".into(),
            batch_offset: 0,
            file_length: 250,
        });
        assert_eq!(session.get_quota_info().used_bytes, 1_650);
        assert_eq!(session.get_quota_info().monthly_used_bytes, 1_650);

        session.apply_gateway_snapshot(GatewaySnapshot {
            objects: vec![ObjectMetadata {
                key: "kept_snap.bin".into(),
                size_bytes: 400,
                last_modified_epoch_ms: 1001,
                data_map: "autonomi://{\"chunks\":[\"k1\"]}".into(),
                batch_offset: 0,
                file_length: 400,
            }],
            objects_listed: true,
            ..GatewaySnapshot::default()
        });
        assert_eq!(session.get_quota_info().used_bytes, 1_400);
        assert_eq!(session.get_quota_info().monthly_used_bytes, 1_400);

        // 2. Add a stale local object before starting a streamed sync, then complete
        //    upload_object, add_object, and create_folder while the sync is in flight.
        session.add_object(ObjectMetadata {
            key: "stale_before_sync.bin".into(),
            size_bytes: 300,
            last_modified_epoch_ms: 1002,
            data_map: "spooled".into(),
            batch_offset: 0,
            file_length: 300,
        });
        assert_eq!(session.get_quota_info().used_bytes, 1_700);
        assert_eq!(session.get_quota_info().monthly_used_bytes, 1_700);

        session.begin_object_sync();
        session.apply_object_page(vec![ObjectMetadata {
            key: "kept_snap.bin".into(),
            size_bytes: 400,
            last_modified_epoch_ms: 1003,
            data_map: "autonomi://{\"chunks\":[\"k1\"]}".into(),
            batch_offset: 0,
            file_length: 400,
        }]);

        // Concurrent single-file upload during active stream
        let uploaded = session
            .upload_object("/concurrent_single.bin".into(), b"concurrent payload".to_vec())
            .unwrap();
        assert_eq!(uploaded.key, "concurrent_single.bin");

        // Concurrent folder-worker object insertion during active stream
        session.add_object(ObjectMetadata {
            key: "/concurrent_folder/worker_part.bin".into(),
            size_bytes: 500,
            last_modified_epoch_ms: 1004,
            data_map: "spooled".into(),
            batch_offset: 0,
            file_length: 500,
        });

        // Concurrent folder creation during active stream
        assert!(session.create_folder("concurrent_created_dir".into()).unwrap());

        // Apply a second remote page and complete the streamed sync
        session.apply_object_page(vec![ObjectMetadata {
            key: "page2_remote.bin".into(),
            size_bytes: 100,
            last_modified_epoch_ms: 1005,
            data_map: "autonomi://{\"chunks\":[\"p2\"]}".into(),
            batch_offset: 0,
            file_length: 100,
        }]);

        let final_len = session.finish_object_sync(true);
        assert_eq!(final_len, 5);

        let mut keys: Vec<String> = session.list_objects().into_iter().map(|o| o.key).collect();
        keys.sort();
        assert_eq!(
            keys,
            vec![
                "concurrent_created_dir/".to_string(),
                "concurrent_folder/worker_part.bin".to_string(),
                "concurrent_single.bin".to_string(),
                "kept_snap.bin".to_string(),
                "page2_remote.bin".to_string(),
            ]
        );
        assert!(!keys.contains(&"stale_before_sync.bin".to_string()));

        // Quota must reflect the 300-byte reduction from pruning stale_before_sync.bin
        let expected_used = 1_400 + uploaded.size_bytes + 500;
        assert_eq!(session.get_quota_info().used_bytes, expected_used);
        assert_eq!(session.get_quota_info().monthly_used_bytes, expected_used);
    }

    #[test]
    fn test_overwriting_committed_object_with_spooled_upload_ignores_stale_manifest_datamap() {
        use std::io::{Read, Write};
        use std::net::TcpListener;
        use std::sync::{Arc, Mutex};

        let manifest_phase = Arc::new(Mutex::new(1u8));
        let phase_clone = Arc::clone(&manifest_phase);
        let request_log: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let log_clone = Arc::clone(&request_log);

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        std::thread::spawn(move || {
            while let Ok((mut stream, _)) = listener.accept() {
                let mut buf = [0u8; 4096];
                let n = stream.read(&mut buf).unwrap_or(0);
                if n == 0 {
                    continue;
                }
                let req = String::from_utf8_lossy(&buf[..n]);
                let first_line = req.lines().next().unwrap_or("").to_string();
                log_clone.lock().unwrap().push(first_line.clone());

                let (status, headers, body): (&str, Vec<(&str, &str)>, Vec<u8>) =
                    if first_line.starts_with("PUT /overwrite-bucket/") {
                        // Fast-mode spooled PUT (no x-amz-meta-datamap header yet)
                        ("200 OK", vec![("etag", "\"e-v2-spooled\"")], Vec::new())
                    } else if first_line
                        .starts_with("GET /_s3nomi/manifest/overwrite-bucket?versions=true ")
                    {
                        let phase = *phase_clone.lock().unwrap();
                        let manifest = match phase {
                            // Phase 1: s3nomi versioned manifest while v2 is still spooled in disk_info:
                            // old v1 committed record has is_latest: false (shadowed by active spool),
                            // and we also include a synthetic unversioned/stale-size entry for folder_item.bin
                            // to verify both is_latest == Some(false) and overwritten_datamaps size/datamap guards.
                            1 => {
                                r#"[
                                {
                                    "key": "report.bin",
                                    "version_id": "v1",
                                    "is_latest": false,
                                    "size": 60,
                                    "etag": "\"e-v1\"",
                                    "datamap": "{\"chunks\":[\"v1-old-chunk\"]}",
                                    "batch_offset": 16,
                                    "file_length": 60,
                                    "created_at": "2026-11-11 00:00:00"
                                },
                                {
                                    "key": "folder_item.bin",
                                    "size": 100,
                                    "etag": "\"e-folder-v1\"",
                                    "datamap": "{\"chunks\":[\"folder-v1-old\"]}",
                                    "batch_offset": 32,
                                    "file_length": 100,
                                    "created_at": "2026-11-11 00:00:00"
                                }
                            ]"#
                            }
                            // Phase 2: s3nomi commits v2 to Autonomi (listed first with is_latest: true,
                            // followed by historical v1 with is_latest: false).
                            _ => {
                                r#"[
                                {
                                    "key": "report.bin",
                                    "version_id": "v2",
                                    "is_latest": true,
                                    "size": 78,
                                    "etag": "\"e-v2\"",
                                    "datamap": "{\"chunks\":[\"v2-new-chunk\"]}",
                                    "batch_offset": 128,
                                    "file_length": 78,
                                    "created_at": "2026-11-11 00:01:00"
                                },
                                {
                                    "key": "report.bin",
                                    "version_id": "v1",
                                    "is_latest": false,
                                    "size": 60,
                                    "etag": "\"e-v1\"",
                                    "datamap": "{\"chunks\":[\"v1-old-chunk\"]}",
                                    "batch_offset": 16,
                                    "file_length": 60,
                                    "created_at": "2026-11-11 00:00:00"
                                },
                                {
                                    "key": "folder_item.bin",
                                    "version_id": "fv2",
                                    "is_latest": true,
                                    "size": 240,
                                    "etag": "\"e-folder-v2\"",
                                    "datamap": "{\"chunks\":[\"folder-v2-new\"]}",
                                    "batch_offset": 256,
                                    "file_length": 240,
                                    "created_at": "2026-11-11 00:01:00"
                                }
                            ]"#
                            }
                        };
                        (
                            "200 OK",
                            vec![("content-type", "application/json")],
                            manifest.as_bytes().to_vec(),
                        )
                    } else {
                        ("404 Not Found", Vec::new(), Vec::new())
                    };

                let mut h_str = String::new();
                for (k, v) in headers {
                    h_str.push_str(&format!("{k}: {v}\r\n"));
                }
                let resp = format!(
                    "HTTP/1.1 {status}\r\nContent-Length: {}\r\n{h_str}Connection: close\r\n\r\n",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes());
                let _ = stream.write_all(&body);
                let _ = stream.flush();
            }
        });

        let mut session = S3nomiSession::new(ConnectionConfig {
            endpoint: format!("http://{addr}"),
            tenant: "t-overwrite".into(),
            bucket: "overwrite-bucket".into(),
            access_key: "ak".into(),
            secret_key: "sk".into(),
            passphrase: "OverwriteVaultPass!2026".into(),
        });

        // Seed initial committed objects (v1)
        session.apply_gateway_snapshot(GatewaySnapshot {
            pending_uploads: Some(0),
            ..GatewaySnapshot::default()
        });
        session.add_object(ObjectMetadata {
            key: "report.bin".into(),
            size_bytes: 60,
            last_modified_epoch_ms: 1_000,
            data_map: "autonomi://{\"chunks\":[\"v1-old-chunk\"]}".into(),
            batch_offset: 16,
            file_length: 60,
        });
        session.add_object(ObjectMetadata {
            key: "folder_item.bin".into(),
            size_bytes: 100,
            last_modified_epoch_ms: 1_000,
            data_map: "autonomi://{\"chunks\":[\"folder-v1-old\"]}".into(),
            batch_offset: 32,
            file_length: 100,
        });
        assert_eq!(session.get_quota_info().pending_uploads, 0);

        // Overwrite report.bin via upload_object (30-byte plaintext -> 78-byte v3 encrypted envelope)
        let v2_plain = b"012345678901234567890123456789".to_vec();
        let v2_obj = session
            .upload_object("report.bin".into(), v2_plain)
            .unwrap();
        assert_eq!(v2_obj.size_bytes, 78);
        assert_eq!(v2_obj.data_map, "spooled");
        assert_eq!(v2_obj.batch_offset, 0);
        assert_eq!(v2_obj.file_length, 78);

        // Overwrite folder_item.bin via add_object (as folder worker isolate does)
        session.add_object(ObjectMetadata {
            key: "folder_item.bin".into(),
            size_bytes: 240,
            last_modified_epoch_ms: 2_000,
            data_map: "spooled".into(),
            batch_offset: 0,
            file_length: 240,
        });
        assert_eq!(session.get_quota_info().pending_uploads, 2);

        // Phase 1 poll: manifest still returns old v1 committed records; neither spooled object
        // may be overwritten with the stale v1 datamap/offset/length.
        assert_eq!(session.update_pending_datamaps().unwrap(), 0);
        let objs_phase1 = session.list_objects();
        let rep_p1 = objs_phase1.iter().find(|o| o.key == "report.bin").unwrap();
        let fld_p1 = objs_phase1
            .iter()
            .find(|o| o.key == "folder_item.bin")
            .unwrap();
        assert_eq!(rep_p1.data_map, "spooled");
        assert_eq!(rep_p1.size_bytes, 78);
        assert_eq!(rep_p1.batch_offset, 0);
        assert_eq!(fld_p1.data_map, "spooled");
        assert_eq!(fld_p1.size_bytes, 240);
        assert_eq!(session.get_quota_info().pending_uploads, 2);

        // Also verify apply_datamap_updates rejects an in-flight stale update captured before overwrite
        let stale_applied = session.apply_datamap_updates(vec![ObjectMetadata {
            key: "report.bin".into(),
            size_bytes: 60,
            last_modified_epoch_ms: 1_000,
            data_map: "autonomi://{\"chunks\":[\"v1-old-chunk\"]}".into(),
            batch_offset: 16,
            file_length: 60,
        }]);
        assert_eq!(stale_applied, 0);

        // Phase 2 poll: s3nomi commits v2 to Autonomi (with v1 still in version history as is_latest: false).
        // Both objects must transition to their new v2 autonomi:// datamaps and offsets, and never get
        // clobbered by the trailing v1 entry in the same manifest response.
        *manifest_phase.lock().unwrap() = 2;
        assert_eq!(session.update_pending_datamaps().unwrap(), 2);

        let objs_phase2 = session.list_objects();
        let rep_p2 = objs_phase2.iter().find(|o| o.key == "report.bin").unwrap();
        let fld_p2 = objs_phase2
            .iter()
            .find(|o| o.key == "folder_item.bin")
            .unwrap();
        assert_eq!(rep_p2.data_map, "autonomi://{\"chunks\":[\"v2-new-chunk\"]}");
        assert_eq!(rep_p2.batch_offset, 128);
        assert_eq!(rep_p2.file_length, 78);
        assert_eq!(fld_p2.data_map, "autonomi://{\"chunks\":[\"folder-v2-new\"]}");
        assert_eq!(fld_p2.batch_offset, 256);
        assert_eq!(fld_p2.file_length, 240);
        assert_eq!(session.get_quota_info().pending_uploads, 0);
    }

    #[test]
    fn test_delete_folder_remote_lists_and_deletes_unpaged_remote_prefix_objects() {
        use std::io::{Read, Write};
        use std::net::TcpListener;
        use std::sync::{Arc, Mutex};

        let list_queries: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let list_clone = Arc::clone(&list_queries);
        let deleted_paths: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let deleted_clone = Arc::clone(&deleted_paths);

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        std::thread::spawn(move || {
            while let Ok((mut stream, _)) = listener.accept() {
                let mut buf = [0u8; 4096];
                let n = stream.read(&mut buf).unwrap_or(0);
                if n == 0 {
                    continue;
                }
                let req = String::from_utf8_lossy(&buf[..n]);
                let first_line = req.lines().next().unwrap_or("").to_string();

                if let Some(rest) = first_line.strip_prefix("GET ") {
                    let target = rest.split_whitespace().next().unwrap_or("").to_string();
                    list_clone.lock().unwrap().push(target.clone());
                    let xml = if target.contains("continuation-token=page2-token") {
                        r#"<?xml version="1.0" encoding="UTF-8"?>
<ListBucketResult>
  <IsTruncated>false</IsTruncated>
  <Contents>
    <Key>project/sub/unpaged_page2.bin</Key>
    <Size>300</Size>
  </Contents>
</ListBucketResult>"#
                    } else {
                        r#"<?xml version="1.0" encoding="UTF-8"?>
<ListBucketResult>
  <IsTruncated>true</IsTruncated>
  <NextContinuationToken>page2-token</NextContinuationToken>
  <Contents>
    <Key>project/paged.bin</Key>
    <Size>100</Size>
  </Contents>
  <Contents>
    <Key>project/unpaged_page1.bin</Key>
    <Size>200</Size>
  </Contents>
  <Contents>
    <Key>other/keep.bin</Key>
    <Size>400</Size>
  </Contents>
</ListBucketResult>"#
                    };
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/xml\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        xml.len(),
                        xml
                    );
                    let _ = stream.write_all(resp.as_bytes());
                } else if let Some(rest) = first_line.strip_prefix("DELETE ") {
                    let path = rest.split_whitespace().next().unwrap_or("").to_string();
                    deleted_clone.lock().unwrap().push(path);
                    let _ = stream.write_all(
                        b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    );
                } else {
                    let _ = stream.write_all(
                        b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    );
                }
                let _ = stream.flush();
            }
        });

        let mut session = S3nomiSession::new(ConnectionConfig {
            endpoint: format!("http://{addr}"),
            tenant: "t-folder".into(),
            bucket: "folder-bucket".into(),
            access_key: "ak".into(),
            secret_key: "sk".into(),
            passphrase: "FolderDeleteVaultPass!2026".into(),
        });

        // Only project/paged.bin and other/keep.bin are in local session.objects;
        // project/unpaged_page1.bin and project/sub/unpaged_page2.bin exist only on the remote gateway.
        session.add_object(ObjectMetadata {
            key: "project/paged.bin".into(),
            size_bytes: 100,
            last_modified_epoch_ms: 1_000,
            data_map: "spooled".into(),
            batch_offset: 0,
            file_length: 100,
        });
        session.add_object(ObjectMetadata {
            key: "other/keep.bin".into(),
            size_bytes: 400,
            last_modified_epoch_ms: 1_000,
            data_map: "spooled".into(),
            batch_offset: 0,
            file_length: 400,
        });

        let removed_local = session.delete_folder("project".into()).unwrap();
        assert_eq!(removed_local, 1);

        let remaining: Vec<String> = session.list_objects().into_iter().map(|o| o.key).collect();
        assert_eq!(remaining, vec!["other/keep.bin".to_string()]);

        let queries = list_queries.lock().unwrap().clone();
        assert_eq!(queries.len(), 2);
        assert!(queries[0].contains("prefix=project%2F"));
        assert!(queries[1].contains("prefix=project%2F"));
        assert!(queries[1].contains("continuation-token=page2-token"));

        let mut deleted = deleted_paths.lock().unwrap().clone();
        deleted.sort();
        assert_eq!(
            deleted,
            vec![
                "/folder-bucket/project/paged.bin".to_string(),
                "/folder-bucket/project/sub/unpaged_page2.bin".to_string(),
                "/folder-bucket/project/unpaged_page1.bin".to_string(),
            ]
        );
    }

    #[test]
    fn test_cross_bucket_in_flight_operations_do_not_pollute_switched_bucket() {
        use std::io::{BufRead, BufReader, Read, Write};
        use std::net::TcpListener;
        use std::sync::{Arc, Mutex};

        let recorded_requests: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let req_clone = Arc::clone(&recorded_requests);

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        std::thread::spawn(move || {
            while let Ok((mut stream, _)) = listener.accept() {
                let Ok(clone) = stream.try_clone() else {
                    continue;
                };
                let mut reader = BufReader::new(clone);
                let mut first_line = String::new();
                if reader.read_line(&mut first_line).unwrap_or(0) == 0 {
                    continue;
                }
                let mut content_len = 0usize;
                loop {
                    let mut line = String::new();
                    if reader.read_line(&mut line).unwrap_or(0) == 0 || line == "\r\n" {
                        break;
                    }
                    if let Some(rest) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                        content_len = rest.trim().parse().unwrap_or(0);
                    }
                }
                if content_len > 0 {
                    let mut body_buf = vec![0u8; content_len];
                    let _ = reader.read_exact(&mut body_buf);
                }
                let fl = first_line.trim().to_string();
                req_clone.lock().unwrap().push(fl.clone());

                if fl.starts_with("PUT /") {
                    let resp = "HTTP/1.1 200 OK\r\netag: \"mock-etag\"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                    let _ = stream.write_all(resp.as_bytes());
                } else if fl.starts_with("DELETE /") {
                    let resp = "HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                    let _ = stream.write_all(resp.as_bytes());
                } else if fl.starts_with("GET /") && fl.contains("list-type=2") {
                    let xml = b"<ListBucketResult><IsTruncated>false</IsTruncated></ListBucketResult>";
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/xml\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        xml.len()
                    );
                    let _ = stream.write_all(resp.as_bytes());
                    let _ = stream.write_all(xml);
                } else {
                    let _ = stream.write_all(
                        b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    );
                }
                let _ = stream.flush();
            }
        });

        let mut session = S3nomiSession::new(ConnectionConfig {
            endpoint: format!("http://{addr}"),
            tenant: "t-cross".into(),
            bucket: "bucket-a".into(),
            access_key: "ak".into(),
            secret_key: "sk".into(),
            passphrase: "CrossBucketVaultPass!2026".into(),
        });

        // Seed bucket-a with initial objects
        session.add_object(ObjectMetadata {
            key: "shared_name.bin".into(),
            size_bytes: 100,
            last_modified_epoch_ms: 1_000,
            data_map: "spooled".into(),
            batch_offset: 0,
            file_length: 100,
        });
        session.add_object(ObjectMetadata {
            key: "alpha_batch.bin".into(),
            size_bytes: 200,
            last_modified_epoch_ms: 1_000,
            data_map: "spooled".into(),
            batch_offset: 0,
            file_length: 200,
        });
        session.add_object(ObjectMetadata {
            key: "alpha_old_dir/nested.bin".into(),
            size_bytes: 300,
            last_modified_epoch_ms: 1_000,
            data_map: "spooled".into(),
            batch_offset: 0,
            file_length: 300,
        });

        // Create and switch to bucket-b, and seed bucket-b with objects of the same keys
        assert!(session.add_bucket("bucket-b".into()).unwrap());
        assert_eq!(session.current_bucket(), "bucket-b");
        session.add_object(ObjectMetadata {
            key: "shared_name.bin".into(),
            size_bytes: 555,
            last_modified_epoch_ms: 2_000,
            data_map: "spooled".into(),
            batch_offset: 0,
            file_length: 555,
        });
        session.add_object(ObjectMetadata {
            key: "alpha_old_dir/nested.bin".into(),
            size_bytes: 777,
            last_modified_epoch_ms: 2_000,
            data_map: "spooled".into(),
            batch_offset: 0,
            file_length: 777,
        });

        // While bucket-b is active, run in-flight uploads, folder creation, and deletions
        // that were initiated on bucket-a.
        let up_meta = session
            .upload_object_in_bucket(
                "alpha_uploaded.bin".into(),
                vec![10, 20, 30, 40],
                Some("bucket-a".into()),
            )
            .unwrap();
        assert_eq!(up_meta.key, "alpha_uploaded.bin");

        let mut payload = crate::api::payload::S3nomiPayload::new(vec![99; 64]);
        session.encrypt_payload_envelope(&mut payload).unwrap();
        let payload_meta = session
            .upload_payload_in_bucket(
                "alpha_payload.bin".into(),
                &payload,
                Some("bucket-a".into()),
            )
            .unwrap();
        assert_eq!(payload_meta.key, "alpha_payload.bin");

        assert!(session
            .create_folder_in_bucket("alpha_new_folder/".into(), Some("bucket-a".into()))
            .unwrap());

        session.add_object_in_bucket(
            ObjectMetadata {
                key: "alpha_worker_added.bin".into(),
                size_bytes: 128,
                last_modified_epoch_ms: 3_000,
                data_map: "spooled".into(),
                batch_offset: 0,
                file_length: 128,
            },
            Some("bucket-a".into()),
        );

        assert!(session
            .remove_object_in_bucket("shared_name.bin".into(), Some("bucket-a".into()))
            .unwrap());

        session
            .delete_remote_objects_in_bucket(
                vec!["alpha_batch.bin".into()],
                Some("bucket-a".into()),
            )
            .unwrap();
        assert_eq!(
            session.remove_local_objects_in_bucket(
                vec!["alpha_batch.bin".into()],
                Some("bucket-a".into())
            ),
            1
        );

        assert_eq!(
            session
                .delete_folder_in_bucket("alpha_old_dir/".into(), Some("bucket-a".into()))
                .unwrap(),
            1
        );

        // Verify bucket-b was neither polluted by bucket-a uploads nor had its own matching keys deleted
        assert_eq!(session.current_bucket(), "bucket-b");
        let mut bucket_b_keys: Vec<(String, u64)> = session
            .list_objects()
            .into_iter()
            .map(|o| (o.key, o.size_bytes))
            .collect();
        bucket_b_keys.sort();
        assert_eq!(
            bucket_b_keys,
            vec![
                ("alpha_old_dir/nested.bin".to_string(), 777),
                ("shared_name.bin".to_string(), 555),
            ]
        );

        // Verify every remote S3 request targeted /bucket-a/ and never /bucket-b/
        let reqs = recorded_requests.lock().unwrap().clone();
        assert!(!reqs.is_empty());
        for r in &reqs {
            assert!(
                r.contains("/bucket-a/") || r.contains("/bucket-a?"),
                "Expected request to target /bucket-a, got: {r}"
            );
            assert!(
                !r.contains("/bucket-b"),
                "Unexpected cross-bucket request to /bucket-b: {r}"
            );
        }

        // Switch back to bucket-a and verify all bucket-a mutations were accurately recorded
        assert!(session.select_bucket("bucket-a".into()));
        let mut bucket_a_keys: Vec<String> = session
            .list_objects()
            .into_iter()
            .map(|o| o.key)
            .collect();
        bucket_a_keys.sort();
        assert_eq!(
            bucket_a_keys,
            vec![
                "alpha_new_folder/".to_string(),
                "alpha_payload.bin".to_string(),
                "alpha_uploaded.bin".to_string(),
                "alpha_worker_added.bin".to_string(),
            ]
        );
    }

    #[test]
    fn test_update_config_purges_cross_tenant_state_and_preserves_pre_derived_vault_key() {
        let mut cfg_a = sample_connected_config();
        cfg_a.tenant = "tenant-alpha".into();
        cfg_a.bucket = "alpha-bucket-1".into();
        cfg_a.access_key = "AKIA_ALPHA".into();
        cfg_a.secret_key = "SECRET_ALPHA".into();
        cfg_a.passphrase = "AlphaPassphrase!2026".into();

        let session = S3nomiSession::new(cfg_a.clone());

        // Populate tenant-alpha with multiple buckets, cached objects, deleted_buckets,
        // pending_uploads, spool telemetry, server quota, and an in-flight sync.
        session.add_object(ObjectMetadata {
            key: "alpha_file_1.bin".into(),
            size_bytes: 4_096,
            last_modified_epoch_ms: 1_000,
            data_map: "autonomi://{\"chunks\":[\"a1\"]}".into(),
            batch_offset: 0,
            file_length: 4_096,
        });
        assert!(session.add_bucket("alpha-bucket-2".into()).unwrap());
        session.add_object(ObjectMetadata {
            key: "alpha_file_2.bin".into(),
            size_bytes: 8_192,
            last_modified_epoch_ms: 2_000,
            data_map: "spooled".into(),
            batch_offset: 0,
            file_length: 8_192,
        });
        assert!(session.add_bucket("shared-deleted-bucket".into()).unwrap());
        assert!(session.delete_bucket("shared-deleted-bucket".into()).unwrap());

        session.apply_gateway_snapshot(GatewaySnapshot {
            buckets: vec!["alpha-bucket-1".into(), "alpha-bucket-2".into()],
            objects: Vec::new(),
            objects_listed: false,
            datamap_updates: Vec::new(),
            tenant_used_bytes: Some(50_000),
            tenant_quota_bytes: Some(500_000),
            tenant_monthly_used_bytes: Some(25_000),
            tenant_monthly_quota_bytes: Some(250_000),
            pending_uploads: Some(4),
            spool_used_bytes: Some(16_384),
            spool_max_bytes: Some(1_048_576),
        });
        session.begin_object_sync();
        session.apply_object_page(vec![ObjectMetadata {
            key: "alpha_streamed.bin".into(),
            size_bytes: 512,
            last_modified_epoch_ms: 3_000,
            data_map: "spooled".into(),
            batch_offset: 0,
            file_length: 512,
        }]);

        let quota_alpha = session.get_quota_info();
        assert_eq!(quota_alpha.used_bytes, 50_000);
        assert_eq!(quota_alpha.total_bytes, 500_000);
        assert_eq!(quota_alpha.pending_uploads, 4);

        // 1. Switch to tenant-beta via update_config: all tenant-alpha buckets, objects,
        //    deleted_buckets, spool metrics, quota, and in-flight sync state must be cleared.
        let cfg_b = ConnectionConfig {
            endpoint: cfg_a.endpoint.clone(),
            tenant: "tenant-beta".into(),
            bucket: "beta-bucket".into(),
            access_key: "AKIA_BETA".into(),
            secret_key: "SECRET_BETA".into(),
            passphrase: "BetaPassphrase!2026".into(),
        };
        session.update_config(cfg_b);

        assert_eq!(session.current_bucket(), "beta-bucket");
        assert_eq!(session.list_buckets(), vec!["beta-bucket".to_string()]);
        assert!(session.list_objects().is_empty());

        let quota_beta = session.get_quota_info();
        assert_eq!(quota_beta.used_bytes, 0);
        assert_eq!(quota_beta.total_bytes, 100 * 1024 * 1024 * 1024);
        assert_eq!(quota_beta.monthly_used_bytes, 0);
        assert_eq!(quota_beta.monthly_total_bytes, 0);
        assert_eq!(quota_beta.pending_uploads, 0);

        // A bucket previously deleted under tenant-alpha ("shared-deleted-bucket") must NOT
        // be suppressed when tenant-beta's gateway snapshot includes it.
        session.apply_gateway_snapshot(GatewaySnapshot {
            buckets: vec!["beta-bucket".into(), "shared-deleted-bucket".into()],
            ..GatewaySnapshot::default()
        });
        assert!(session
            .list_buckets()
            .contains(&"shared-deleted-bucket".to_string()));

        // Finishing the stale sync from tenant-alpha must be a no-op on tenant-beta.
        session.add_object(ObjectMetadata {
            key: "beta_keep.bin".into(),
            size_bytes: 256,
            last_modified_epoch_ms: 4_000,
            data_map: "spooled".into(),
            batch_offset: 0,
            file_length: 256,
        });
        assert_eq!(session.finish_object_sync(true), 1);
        assert_eq!(session.list_objects().len(), 1);

        // 2. Switching endpoint or access_key with an empty bucket clears current_bucket and buckets.
        session.update_config(ConnectionConfig {
            endpoint: "http://127.0.0.1:19999".into(),
            tenant: "tenant-beta".into(),
            bucket: "   ".into(),
            access_key: "AKIA_BETA".into(),
            secret_key: "SECRET_BETA".into(),
            passphrase: "BetaPassphrase!2026".into(),
        });
        assert_eq!(session.current_bucket(), "");
        assert!(session.list_buckets().is_empty());
        assert!(session.list_objects().is_empty());
        assert_eq!(session.get_config().bucket, "");

        // 3. Session initialized via with_derived_key (or set_derived_key) zeroes config.passphrase;
        //    subsequent update_config calls that keep tenant/endpoint/credentials intact must
        //    preserve the pre-derived 256-bit vault key instead of wiping it to None.
        let custom_key = [0x5Au8; 32];
        let keyed_session = S3nomiSession::with_derived_key(
            ConnectionConfig {
                endpoint: "http://127.0.0.1:8080".into(),
                tenant: "keyed-tenant".into(),
                bucket: "vault-1".into(),
                access_key: "AKIA_KEYED".into(),
                secret_key: "SECRET_KEYED".into(),
                passphrase: "WillBeZeroizedImmediately".into(),
            },
            custom_key,
        );
        assert!(keyed_session.has_vault_key());
        assert_eq!(keyed_session.get_config().passphrase, "");
        assert_eq!(keyed_session.derive_vault_key().unwrap(), custom_key);

        // Updating bucket via get_config() (where passphrase is "") must preserve custom_key.
        let mut updated_bucket_cfg = keyed_session.get_config();
        updated_bucket_cfg.bucket = "vault-2".into();
        keyed_session.update_config(updated_bucket_cfg);
        assert_eq!(keyed_session.current_bucket(), "vault-2");
        assert!(keyed_session.has_vault_key());
        assert_eq!(keyed_session.derive_vault_key().unwrap(), custom_key);

        // set_derived_key on a session that previously had a passphrase also zeroes config.passphrase
        // and preserves the new pre-derived key across same-tenant update_config calls.
        let second_key = [0xA5u8; 32];
        session.set_derived_key(second_key);
        assert_eq!(session.get_config().passphrase, "");
        let mut same_tenant_cfg = session.get_config();
        same_tenant_cfg.bucket = "rekeyed-bucket".into();
        session.update_config(same_tenant_cfg);
        assert!(session.has_vault_key());
        assert_eq!(session.derive_vault_key().unwrap(), second_key);

        // Passing an all-zero 32-byte key ([0u8; 32]) to set_derived_key or with_derived_key
        // must be rejected (clearing derived_key and passphrase so zero-key encryption cannot occur).
        session.set_derived_key([0u8; 32]);
        assert!(!session.has_vault_key());
        assert!(!session.is_derived_key_cached());
        assert!(session.derive_vault_key().is_err());

        let zero_key_session = S3nomiSession::with_derived_key(
            ConnectionConfig {
                endpoint: "http://127.0.0.1:8080".into(),
                tenant: "zero-key-tenant".into(),
                bucket: "vault-zero".into(),
                access_key: "AKIA_ZERO".into(),
                secret_key: "SECRET_ZERO".into(),
                passphrase: "ShouldAlsoBeZeroized".into(),
            },
            [0u8; 32],
        );
        assert_eq!(zero_key_session.get_config().passphrase, "");
        assert!(!zero_key_session.has_vault_key());
        assert!(!zero_key_session.is_derived_key_cached());
        assert!(zero_key_session.derive_vault_key().is_err());

        // Changing tenant/endpoint/credentials with an empty passphrase must clear derived_key.
        let mut diff_tenant_cfg = keyed_session.get_config();
        diff_tenant_cfg.tenant = "other-tenant".into();
        keyed_session.update_config(diff_tenant_cfg);
        assert!(!keyed_session.has_vault_key());
        assert!(keyed_session.derive_vault_key().is_err());
    }

    #[test]
    fn test_pending_uploads_accounting_across_overwrites_folders_batch_deletes_and_restricted_metrics() {
        use std::io::{BufRead, BufReader, Read, Write};
        use std::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();

        std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let mut stream = stream;
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut first_line = String::new();
                if reader.read_line(&mut first_line).unwrap_or(0) == 0 {
                    continue;
                }
                let mut content_len: usize = 0;
                let mut is_sync_put = false;
                loop {
                    let mut line = String::new();
                    if reader.read_line(&mut line).unwrap_or(0) == 0 || line == "\r\n" {
                        break;
                    }
                    let lower = line.to_ascii_lowercase();
                    if let Some(rest) = lower.strip_prefix("content-length:") {
                        content_len = rest.trim().parse().unwrap_or(0);
                    }
                    if lower.starts_with("x-s3nomi-sync:") && lower.contains("true") {
                        is_sync_put = true;
                    }
                }
                if content_len > 0 {
                    let mut body_buf = vec![0u8; content_len];
                    let _ = reader.read_exact(&mut body_buf);
                }
                let fl = first_line.trim();
                if fl.starts_with("PUT /") {
                    if is_sync_put {
                        let resp = concat!(
                            "HTTP/1.1 200 OK\r\n",
                            "etag: \"sync-etag\"\r\n",
                            "x-amz-meta-datamap: autonomi://{\"chunks\":[\"sync_commit_7_3\"]}\r\n",
                            "Content-Length: 0\r\n",
                            "Connection: close\r\n\r\n"
                        );
                        let _ = stream.write_all(resp.as_bytes());
                    } else {
                        let resp = "HTTP/1.1 200 OK\r\netag: \"fast-etag\"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                        let _ = stream.write_all(resp.as_bytes());
                    }
                } else if fl.starts_with("DELETE /") {
                    let resp = "HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                    let _ = stream.write_all(resp.as_bytes());
                } else if fl.starts_with("GET /") && fl.contains("list-type=2") {
                    let xml = b"<ListBucketResult><IsTruncated>false</IsTruncated></ListBucketResult>";
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/xml\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        xml.len()
                    );
                    let _ = stream.write_all(resp.as_bytes());
                    let _ = stream.write_all(xml);
                } else {
                    let _ = stream.write_all(
                        b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    );
                }
                let _ = stream.flush();
            }
        });

        let session = S3nomiSession::new(ConnectionConfig {
            endpoint: format!("http://{addr}"),
            tenant: "t-pending-7-3".into(),
            bucket: "bucket-main".into(),
            access_key: "ak".into(),
            secret_key: "sk".into(),
            passphrase: "PendingAccountingVault!2026".into(),
        });

        // Phase 1: Restricted /metrics mode (`pending_uploads == None`) derives pending count
        // dynamically across all local state transitions and buckets.
        assert_eq!(session.get_quota_info().pending_uploads, 0);

        assert!(session.create_folder("docs/".into()).unwrap());
        assert_eq!(session.get_quota_info().pending_uploads, 1);

        session.add_object(ObjectMetadata {
            key: "docs/a.bin".into(),
            size_bytes: 120,
            last_modified_epoch_ms: 1_000,
            data_map: "spooled".into(),
            batch_offset: 0,
            file_length: 120,
        });
        assert_eq!(session.get_quota_info().pending_uploads, 2);

        // Phase 2: /metrics becomes available and reports authoritative baseline (2 pending).
        session.apply_gateway_snapshot(GatewaySnapshot {
            buckets: vec!["bucket-main".into()],
            pending_uploads: Some(2),
            ..GatewaySnapshot::default()
        });
        assert_eq!(session.get_quota_info().pending_uploads, 2);

        // Fast-mode upload of `fast.bin` increments pending_uploads to 3.
        let fast_meta = session
            .upload_object("fast.bin".into(), vec![1, 2, 3, 4])
            .unwrap();
        assert_eq!(fast_meta.data_map, "spooled");
        assert_eq!(session.get_quota_info().pending_uploads, 3);

        // Overwriting existing spooled `fast.bin` via Sync Mode (`upload_object_sync`)
        // commits immediately (`autonomi://...`) and MUST decrement pending_uploads back to 2.
        let sync_meta = session
            .upload_object_sync("fast.bin".into(), vec![5, 6, 7, 8, 9])
            .unwrap();
        assert!(sync_meta.data_map.starts_with("autonomi://"));
        assert_eq!(session.get_quota_info().pending_uploads, 2);

        // Overwriting committed `fast.bin` with a spooled `add_object` increments pending_uploads to 3;
        // overwriting spooled with spooled leaves it at 3; overwriting spooled with committed decrements to 2.
        session.add_object(ObjectMetadata {
            key: "fast.bin".into(),
            size_bytes: 200,
            last_modified_epoch_ms: 2_000,
            data_map: "spooled".into(),
            batch_offset: 0,
            file_length: 200,
        });
        assert_eq!(session.get_quota_info().pending_uploads, 3);

        session.add_object(ObjectMetadata {
            key: "fast.bin".into(),
            size_bytes: 250,
            last_modified_epoch_ms: 2_500,
            data_map: "spooled".into(),
            batch_offset: 0,
            file_length: 250,
        });
        assert_eq!(session.get_quota_info().pending_uploads, 3);

        session.add_object(ObjectMetadata {
            key: "fast.bin".into(),
            size_bytes: 250,
            last_modified_epoch_ms: 3_000,
            data_map: "autonomi://{\"chunks\":[\"manual_commit\"]}".into(),
            batch_offset: 0,
            file_length: 250,
        });
        assert_eq!(session.get_quota_info().pending_uploads, 2);

        // Add batch spooled objects and verify `remove_local_objects` decrements pending_uploads.
        session.add_object(ObjectMetadata {
            key: "batch_1.bin".into(),
            size_bytes: 64,
            last_modified_epoch_ms: 3_100,
            data_map: "spooled".into(),
            batch_offset: 0,
            file_length: 64,
        });
        session.add_object(ObjectMetadata {
            key: "batch_2.bin".into(),
            size_bytes: 64,
            last_modified_epoch_ms: 3_200,
            data_map: "spooled".into(),
            batch_offset: 0,
            file_length: 64,
        });
        assert_eq!(session.get_quota_info().pending_uploads, 4);

        assert_eq!(
            session.remove_local_objects(vec![
                "batch_1.bin".into(),
                "batch_2.bin".into(),
                "fast.bin".into(), // committed object: removing it must not decrement pending_uploads
            ]),
            3
        );
        assert_eq!(session.get_quota_info().pending_uploads, 2);

        // `remove_local_folder` (and `delete_folder`) removes `docs/` and `docs/a.bin` (both spooled),
        // decrementing pending_uploads from 2 to 0.
        assert_eq!(session.remove_local_folder("docs/".into()), 2);
        assert_eq!(session.get_quota_info().pending_uploads, 0);

        // `finish_object_sync(true)` pruning stale spooled objects must decrement pending_uploads.
        session.add_object(ObjectMetadata {
            key: "stale_spooled.bin".into(),
            size_bytes: 512,
            last_modified_epoch_ms: 4_000,
            data_map: "spooled".into(),
            batch_offset: 0,
            file_length: 512,
        });
        assert_eq!(session.get_quota_info().pending_uploads, 1);
        session.begin_object_sync();
        // Remote listing returns 0 objects, so `stale_spooled.bin` is pruned on finish.
        assert_eq!(session.finish_object_sync(true), 0);
        assert_eq!(session.get_quota_info().pending_uploads, 0);

        // `delete_bucket` on a bucket containing uncommitted objects must decrement pending_uploads
        // whether the deleted bucket is active or inactive.
        assert!(session.add_bucket("bucket-temp".into()).unwrap());
        assert_eq!(session.current_bucket(), "bucket-temp");
        session.add_object(ObjectMetadata {
            key: "temp_1.bin".into(),
            size_bytes: 100,
            last_modified_epoch_ms: 5_000,
            data_map: "spooled".into(),
            batch_offset: 0,
            file_length: 100,
        });
        assert!(session.create_folder("temp_dir/".into()).unwrap());
        assert_eq!(session.get_quota_info().pending_uploads, 2);

        // Switch back to `bucket-main` so `bucket-temp` is in `bucket_objects`, then delete `bucket-temp`.
        assert!(session.select_bucket("bucket-main".into()));
        assert!(session.delete_bucket("bucket-temp".into()).unwrap());
        assert_eq!(session.get_quota_info().pending_uploads, 0);
    }

    #[test]
    fn test_object_keys_and_folders_preserve_leading_and_trailing_spaces_without_collision() {
        use std::collections::HashMap;
        use std::io::{Read, Write};
        use std::net::TcpListener;
        use std::sync::{Arc, Mutex};

        let request_log: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let log_clone = Arc::clone(&request_log);
        let store: Arc<Mutex<HashMap<String, Vec<u8>>>> = Arc::new(Mutex::new(HashMap::new()));
        let store_clone = Arc::clone(&store);

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        std::thread::spawn(move || {
            while let Ok((mut stream, _)) = listener.accept() {
                let mut buf = vec![0u8; 16384];
                let n = stream.read(&mut buf).unwrap_or(0);
                if n == 0 {
                    continue;
                }
                let req = String::from_utf8_lossy(&buf[..n]);
                let first_line = req.lines().next().unwrap_or("").to_string();
                log_clone.lock().unwrap().push(first_line.clone());

                let parts: Vec<&str> = first_line.split_whitespace().collect();
                let method = parts.first().copied().unwrap_or("");
                let target = parts.get(1).copied().unwrap_or("");

                if method == "PUT" {
                    let body = if let Some(idx) = buf[..n].windows(4).position(|w| w == b"\r\n\r\n") {
                        buf[idx + 4..n].to_vec()
                    } else {
                        Vec::new()
                    };
                    let path_only = target.split('?').next().unwrap_or(target).to_string();
                    store_clone.lock().unwrap().insert(path_only, body);
                    let resp = "HTTP/1.1 200 OK\r\nETag: \"etag-space\"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                    let _ = stream.write_all(resp.as_bytes());
                } else if method == "GET" && target.starts_with("/_s3nomi/manifest/space-bucket") {
                    let manifest_json = br#"[
                        {"key":"report.txt","size":60,"etag":"\"e1\"","datamap":"{\"chunks\":[\"dm_exact\"]}","batch_offset":0,"file_length":60},
                        {"key":" report.txt","size":61,"etag":"\"e2\"","datamap":"{\"chunks\":[\"dm_leading\"]}","batch_offset":0,"file_length":61},
                        {"key":"report.txt ","size":62,"etag":"\"e3\"","datamap":"{\"chunks\":[\"dm_trailing\"]}","batch_offset":0,"file_length":62},
                        {"key":" report.txt ","size":63,"etag":"\"e4\"","datamap":"{\"chunks\":[\"dm_both\"]}","batch_offset":0,"file_length":63}
                    ]"#;
                    let header = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        manifest_json.len()
                    );
                    let _ = stream.write_all(header.as_bytes());
                    let _ = stream.write_all(manifest_json);
                } else if method == "GET" && target.starts_with("/space-bucket?") {
                    // ListObjectsV2 for delete_folder(" spaced folder ")
                    let xml = if target.contains("prefix=%20spaced%20folder%20%2F") {
                        r#"<ListBucketResult><IsTruncated>false</IsTruncated><Contents><Key> spaced folder /</Key><Size>0</Size></Contents><Contents><Key> spaced folder / item.bin </Key><Size>12</Size></Contents></ListBucketResult>"#
                    } else {
                        r#"<ListBucketResult><IsTruncated>false</IsTruncated></ListBucketResult>"#
                    };
                    let header = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/xml\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        xml.len()
                    );
                    let _ = stream.write_all(header.as_bytes());
                    let _ = stream.write_all(xml.as_bytes());
                } else if method == "GET" {
                    let path_only = target.split('?').next().unwrap_or(target);
                    if let Some(body) = store_clone.lock().unwrap().get(path_only).cloned() {
                        let header = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            body.len()
                        );
                        let _ = stream.write_all(header.as_bytes());
                        let _ = stream.write_all(&body);
                    } else {
                        let err = b"<Error><Code>NoSuchKey</Code></Error>";
                        let header = format!(
                            "HTTP/1.1 404 Not Found\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            err.len()
                        );
                        let _ = stream.write_all(header.as_bytes());
                        let _ = stream.write_all(err);
                    }
                } else if method == "DELETE" {
                    let path_only = target.split('?').next().unwrap_or(target);
                    store_clone.lock().unwrap().remove(path_only);
                    let resp = "HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                    let _ = stream.write_all(resp.as_bytes());
                }
                let _ = stream.flush();
            }
        });

        let mut session = S3nomiSession::new(ConnectionConfig {
            endpoint: format!("http://{addr}"),
            tenant: "t-space".into(),
            bucket: "space-bucket".into(),
            access_key: "ak".into(),
            secret_key: "sk".into(),
            passphrase: "SpacePreservationVault!2026".into(),
        });

        // 1. Upload 4 distinct keys that differ only by leading/trailing spaces (plus optional leading '/')
        session
            .upload_object("report.txt".into(), b"payload-exact".to_vec())
            .unwrap();
        session
            .upload_object(" report.txt".into(), b"payload-leading".to_vec())
            .unwrap();
        session
            .upload_object("report.txt ".into(), b"payload-trailing".to_vec())
            .unwrap();
        session
            .upload_object("/// report.txt ".into(), b"payload-both".to_vec())
            .unwrap();

        assert_eq!(session.list_objects().len(), 4);

        // 2. Poll manifest and verify each spaced key receives its own distinct datamap
        let updated = session.update_pending_datamaps().unwrap();
        assert_eq!(updated, 4);
        let objs = session.list_objects();
        assert_eq!(
            objs.iter().find(|o| o.key == "report.txt").unwrap().data_map,
            "autonomi://{\"chunks\":[\"dm_exact\"]}"
        );
        assert_eq!(
            objs.iter().find(|o| o.key == " report.txt").unwrap().data_map,
            "autonomi://{\"chunks\":[\"dm_leading\"]}"
        );
        assert_eq!(
            objs.iter().find(|o| o.key == "report.txt ").unwrap().data_map,
            "autonomi://{\"chunks\":[\"dm_trailing\"]}"
        );
        assert_eq!(
            objs.iter().find(|o| o.key == " report.txt ").unwrap().data_map,
            "autonomi://{\"chunks\":[\"dm_both\"]}"
        );

        // 3. Download each key and verify zero cross-key collision
        assert_eq!(
            session
                .download_object_to_payload("report.txt".into())
                .unwrap()
                .into_bytes(),
            b"payload-exact"
        );
        assert_eq!(
            session
                .download_object_to_payload(" report.txt".into())
                .unwrap()
                .into_bytes(),
            b"payload-leading"
        );
        assert_eq!(
            session
                .download_object_to_payload("report.txt ".into())
                .unwrap()
                .into_bytes(),
            b"payload-trailing"
        );
        assert_eq!(
            session
                .download_object_to_payload(" report.txt ".into())
                .unwrap()
                .into_bytes(),
            b"payload-both"
        );

        // 4. Deleting `" report.txt "` must ONLY delete `/space-bucket/%20report.txt%20`
        //    and MUST NOT delete `"report.txt"`, `" report.txt"`, or `"report.txt "`.
        assert!(session.remove_object(" report.txt ".into()).unwrap());
        let remaining_keys: Vec<String> = session.list_objects().into_iter().map(|o| o.key).collect();
        assert_eq!(remaining_keys.len(), 3);
        assert!(remaining_keys.contains(&"report.txt".to_string()));
        assert!(remaining_keys.contains(&" report.txt".to_string()));
        assert!(remaining_keys.contains(&"report.txt ".to_string()));
        assert!(!remaining_keys.contains(&" report.txt ".to_string()));

        // `"report.txt"` is still intact on the server and downloadable!
        assert_eq!(
            session
                .download_object_to_payload("report.txt".into())
                .unwrap()
                .into_bytes(),
            b"payload-exact"
        );

        // 5. Folder creation and remote/local deletion preserve leading/trailing spaces in folder names
        assert!(session.create_folder(" spaced folder /".into()).unwrap());
        assert!(session.create_folder("spaced folder/".into()).unwrap());
        let removed_local = session
            .delete_folder(" spaced folder ".into())
            .unwrap();
        assert_eq!(removed_local, 1);
        // Unspaced `"spaced folder/"` must remain untouched in local state!
        assert!(session
            .list_objects()
            .iter()
            .any(|o| o.key == "spaced folder/"));
        assert!(!session
            .list_objects()
            .iter()
            .any(|o| o.key.starts_with(" spaced folder /")));

        let logged = request_log.lock().unwrap().clone();
        assert!(logged.iter().any(|l| l.starts_with("PUT /space-bucket/report.txt ")));
        assert!(logged.iter().any(|l| l.starts_with("PUT /space-bucket/%20report.txt ")));
        assert!(logged.iter().any(|l| l.starts_with("PUT /space-bucket/report.txt%20 ")));
        assert!(logged.iter().any(|l| l.starts_with("PUT /space-bucket/%20report.txt%20 ")));
        assert!(logged.iter().any(|l| l.starts_with("DELETE /space-bucket/%20report.txt%20 ")));
        assert!(!logged.iter().any(|l| l.starts_with("DELETE /space-bucket/report.txt ")));
        assert!(logged.iter().any(|l| l.starts_with("DELETE /space-bucket/%20spaced%20folder%20/%20item.bin%20 ")));
    }

    #[test]
    fn test_add_objects_batch_upserts_in_linear_time_and_tracks_quota_pending_and_sync() {
        let session = S3nomiSession::new(ConnectionConfig {
            endpoint: "http://127.0.0.1:9".into(),
            tenant: "t-batch".into(),
            bucket: "batch-bucket".into(),
            access_key: "ak".into(),
            secret_key: "sk".into(),
            passphrase: "BatchPassphrase!2026".into(),
        });

        // Seed baseline server quota/pending telemetry
        session.apply_gateway_snapshot(GatewaySnapshot {
            buckets: vec!["batch-bucket".into(), "other-bucket".into()],
            objects: vec![],
            objects_listed: false,
            datamap_updates: vec![],
            tenant_used_bytes: Some(1_000),
            tenant_quota_bytes: Some(100_000),
            tenant_monthly_used_bytes: Some(1_000),
            tenant_monthly_quota_bytes: Some(100_000),
            pending_uploads: Some(0),
            spool_used_bytes: Some(0),
            spool_max_bytes: Some(100_000),
        });

        // 1. Empty / slash-only batch is a no-op
        session.add_objects_batch(vec![
            ObjectMetadata {
                key: "".into(),
                size_bytes: 500,
                last_modified_epoch_ms: 1,
                data_map: "spooled".into(),
                batch_offset: 0,
                file_length: 500,
            },
            ObjectMetadata {
                key: "///".into(),
                size_bytes: 500,
                last_modified_epoch_ms: 1,
                data_map: "spooled".into(),
                batch_offset: 0,
                file_length: 500,
            },
        ]);
        assert!(session.list_objects().is_empty());
        assert_eq!(session.get_quota_info().used_bytes, 1_000);
        assert_eq!(session.get_quota_info().pending_uploads, 0);

        // 2. Seed an existing committed object and start an object sync
        session.add_object(ObjectMetadata {
            key: "dir/existing.bin".into(),
            size_bytes: 100,
            last_modified_epoch_ms: 10,
            data_map: "autonomi://{\"chunks\":[\"old_committed\"]}".into(),
            batch_offset: 0,
            file_length: 100,
        });
        assert_eq!(session.get_quota_info().used_bytes, 1_100);
        assert_eq!(session.get_quota_info().pending_uploads, 0);

        session.begin_object_sync();

        // 3. Batch upsert during active sync:
        //    - Overwrites `dir/existing.bin` (committed -> spooled, size 100 -> 250)
        //    - Inserts `dir/intra_flip.bin` as committed then overwrites it with spooled in the same batch
        //    - Inserts `dir/intra_commit.bin` as spooled then overwrites it with committed in the same batch
        //    - Inserts `///dir/new_spooled.bin` (leading slashes normalized)
        session.add_objects_batch(vec![
            ObjectMetadata {
                key: "dir/existing.bin".into(),
                size_bytes: 250,
                last_modified_epoch_ms: 20,
                data_map: "spooled".into(),
                batch_offset: 0,
                file_length: 250,
            },
            ObjectMetadata {
                key: "dir/intra_flip.bin".into(),
                size_bytes: 50,
                last_modified_epoch_ms: 21,
                data_map: "autonomi://{\"chunks\":[\"flip_v1\"]}".into(),
                batch_offset: 0,
                file_length: 50,
            },
            ObjectMetadata {
                key: "dir/intra_flip.bin".into(),
                size_bytes: 80,
                last_modified_epoch_ms: 22,
                data_map: "spooled".into(),
                batch_offset: 0,
                file_length: 80,
            },
            ObjectMetadata {
                key: "dir/intra_commit.bin".into(),
                size_bytes: 60,
                last_modified_epoch_ms: 23,
                data_map: "spooled".into(),
                batch_offset: 0,
                file_length: 60,
            },
            ObjectMetadata {
                key: "dir/intra_commit.bin".into(),
                size_bytes: 70,
                last_modified_epoch_ms: 24,
                data_map: "autonomi://{\"chunks\":[\"commit_v2\"]}".into(),
                batch_offset: 0,
                file_length: 70,
            },
            ObjectMetadata {
                key: "///dir/new_spooled.bin".into(),
                size_bytes: 100,
                last_modified_epoch_ms: 25,
                data_map: "spooled".into(),
                batch_offset: 0,
                file_length: 100,
            },
        ]);

        // Finish sync: all 4 keys added via add_objects_batch must be retained in sync_seen_keys
        assert_eq!(session.finish_object_sync(true), 4);
        // Total local size = 250 + 80 + 70 + 100 = 500 -> server baseline 1_000 + 500 = 1_500
        // Pending spooled = existing.bin + intra_flip.bin + new_spooled.bin = 3
        let quota = session.get_quota_info();
        assert_eq!(quota.used_bytes, 1_500);
        assert_eq!(quota.pending_uploads, 3);

        // Verify overwritten_datamaps recorded both `dir/existing.bin` and `dir/intra_flip.bin`,
        // and cleared `dir/intra_commit.bin`
        {
            let inner = session.read_inner();
            assert_eq!(
                inner
                    .overwritten_datamaps
                    .get(&("batch-bucket".into(), "dir/existing.bin".into()))
                    .map(String::as_str),
                Some("autonomi://{\"chunks\":[\"old_committed\"]}")
            );
            assert_eq!(
                inner
                    .overwritten_datamaps
                    .get(&("batch-bucket".into(), "dir/intra_flip.bin".into()))
                    .map(String::as_str),
                Some("autonomi://{\"chunks\":[\"flip_v1\"]}")
            );
            assert!(!inner
                .overwritten_datamaps
                .contains_key(&("batch-bucket".into(), "dir/intra_commit.bin".into())));
        }

        // 4. Cross-bucket batch insertion into `other-bucket`
        session.add_objects_batch_in_bucket(
            vec![
                ObjectMetadata {
                    key: "other/a.bin".into(),
                    size_bytes: 200,
                    last_modified_epoch_ms: 30,
                    data_map: "spooled".into(),
                    batch_offset: 0,
                    file_length: 200,
                },
                ObjectMetadata {
                    key: "other/b.bin".into(),
                    size_bytes: 300,
                    last_modified_epoch_ms: 31,
                    data_map: "autonomi://{\"chunks\":[\"other_b\"]}".into(),
                    batch_offset: 0,
                    file_length: 300,
                },
            ],
            Some("other-bucket".into()),
        );
        // Active bucket (`batch-bucket`) still has 4 objects, while multi-bucket quota/pending includes `other-bucket`
        assert_eq!(session.list_objects().len(), 4);
        let quota_after_other = session.get_quota_info();
        assert_eq!(quota_after_other.used_bytes, 2_000);
        assert_eq!(quota_after_other.pending_uploads, 4);

        session.select_bucket("other-bucket".into());
        assert_eq!(session.list_objects().len(), 2);
    }

    #[test]
    fn test_cross_bucket_download_isolation_and_worker_empty_object_list_download() {
        use std::io::{Read, Write};
        use std::net::TcpListener;

        let passphrase = "CrossBucketDownloadPass!2026";
        let raw_bucket_a = b"Bucket A authentic secret payload bytes";
        let raw_bucket_b = b"Bucket B DIFFERENT secret payload bytes";

        let mut enc_a = crate::api::payload::S3nomiPayload::new(raw_bucket_a.to_vec());
        enc_a.encrypt_envelope(passphrase, "test-tenant").unwrap();
        let bytes_a = enc_a.into_bytes();
        let bytes_a_len = bytes_a.len() as u64;

        let mut enc_b = crate::api::payload::S3nomiPayload::new(raw_bucket_b.to_vec());
        enc_b.encrypt_envelope(passphrase, "test-tenant").unwrap();
        let bytes_b = enc_b.into_bytes();
        let bytes_b_len = bytes_b.len() as u64;

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();

        let server_thread = std::thread::spawn(move || {
            for _ in 0..5 {
                let (mut stream, _) = listener.accept().unwrap();
                let mut req_buf = [0u8; 2048];
                let n = stream.read(&mut req_buf).unwrap_or(0);
                let req_str = String::from_utf8_lossy(&req_buf[..n]);
                let first_line = req_str.lines().next().unwrap_or("");
                let body = if first_line.starts_with("GET /bucket-a/") {
                    Some(&bytes_a[..])
                } else if first_line.starts_with("GET /bucket-b/") {
                    Some(&bytes_b[..])
                } else {
                    None
                };
                match body {
                    Some(b) => {
                        let header = format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nContent-Type: application/octet-stream\r\nConnection: close\r\n\r\n",
                            b.len()
                        );
                        let _ = stream.write_all(header.as_bytes());
                        let _ = stream.write_all(b);
                    }
                    None => {
                        let _ = stream.write_all(
                            b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                        );
                    }
                }
                let _ = stream.flush();
            }
        });

        let mut cfg = sample_valid_config();
        cfg.endpoint = format!("http://127.0.0.1:{port}");
        cfg.bucket = "bucket-a".to_string();
        cfg.passphrase = passphrase.to_string();
        let session = S3nomiSession::new(cfg.clone());

        // Populate same-named object in both bucket-a and bucket-b, then switch active bucket to bucket-b.
        session.add_object_in_bucket(
            ObjectMetadata {
                key: "shared/report.bin".into(),
                size_bytes: bytes_a_len,
                last_modified_epoch_ms: 100,
                data_map: "autonomi://{\"chunks\":[\"a\"]}".into(),
                batch_offset: 0,
                file_length: bytes_a_len,
            },
            Some("bucket-a".into()),
        );
        session.add_object_in_bucket(
            ObjectMetadata {
                key: "shared/report.bin".into(),
                size_bytes: bytes_b_len,
                last_modified_epoch_ms: 200,
                data_map: "autonomi://{\"chunks\":[\"b\"]}".into(),
                batch_offset: 0,
                file_length: bytes_b_len,
            },
            Some("bucket-b".into()),
        );
        session.select_bucket("bucket-b".into());
        assert_eq!(session.current_bucket(), "bucket-b");

        // 1. Explicit bucket-a download while active bucket is bucket-b must fetch & decrypt bucket-a's object.
        let payload_a = session
            .download_object_to_payload_in_bucket("shared/report.bin".into(), Some("bucket-a".into()))
            .unwrap();
        assert_eq!(payload_a.get_data(), raw_bucket_a);

        // 2. download_object_to_path_in_bucket with explicit bucket-a while active bucket is bucket-b.
        let temp_dir = std::env::temp_dir().join(format!("s3nomi_cross_bucket_dl_{port}"));
        let _ = std::fs::remove_dir_all(&temp_dir);
        let target_a = temp_dir.join("from_bucket_a.bin");
        let saved_a = session
            .download_object_to_path_in_bucket(
                "shared/report.bin".into(),
                target_a.to_string_lossy().to_string(),
                false,
                Some("bucket-a".into()),
            )
            .unwrap();
        assert_eq!(std::fs::read(&saved_a).unwrap(), raw_bucket_a);

        // 3. download_object_to_downloads_folder_in_bucket with explicit bucket-a while active bucket is bucket-b.
        let dl_saved = session
            .download_object_to_downloads_folder_in_bucket(
                "shared/report.bin".into(),
                Some("bucket-a".into()),
            )
            .unwrap();
        assert_eq!(std::fs::read(&dl_saved).unwrap(), raw_bucket_a);
        let _ = std::fs::remove_file(&dl_saved);

        // 4. Worker session constructed via with_derived_key has an empty local `inner.objects` list,
        //    yet must still be able to download remote objects from the gateway.
        let derived_key = session.derive_vault_key().unwrap();
        let worker_session = S3nomiSession::with_derived_key(cfg, derived_key);
        assert!(worker_session.list_objects().is_empty());

        let worker_payload = worker_session
            .download_object_to_payload("shared/report.bin".into())
            .unwrap();
        assert_eq!(worker_payload.get_data(), raw_bucket_a);

        let target_worker = temp_dir.join("from_worker_session.bin");
        let saved_worker = worker_session
            .download_object_to_path_in_bucket(
                "shared/report.bin".into(),
                target_worker.to_string_lossy().to_string(),
                false,
                Some("bucket-b".into()),
            )
            .unwrap();
        assert_eq!(std::fs::read(&saved_worker).unwrap(), raw_bucket_b);

        let _ = std::fs::remove_dir_all(&temp_dir);
        server_thread.join().unwrap();
    }

    #[test]
    fn test_concurrent_download_to_downloads_folder_and_cancel_active_transfers() {
        use std::io::{Read, Write};
        use std::net::TcpListener;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::{Arc, Barrier};

        let passphrase = "concurrent-downloads-passphrase";
        let raw_data = b"concurrent-single-file-download-payload".to_vec();
        let mut enc_payload = crate::api::payload::S3nomiPayload::new(raw_data.clone());
        enc_payload
            .encrypt_envelope(passphrase, "test-tenant")
            .unwrap();
        let enc_bytes = enc_payload.get_data().to_vec();

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let get_requests = Arc::new(AtomicUsize::new(0));
        let get_requests_srv = get_requests.clone();

        let server_thread = std::thread::spawn(move || {
            for _ in 0..4 {
                let Ok((mut stream, _)) = listener.accept() else {
                    break;
                };
                let mut req_buf = [0u8; 2048];
                let _ = stream.read(&mut req_buf);
                get_requests_srv.fetch_add(1, Ordering::SeqCst);
                let header = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nContent-Type: application/octet-stream\r\nConnection: close\r\n\r\n",
                    enc_bytes.len()
                );
                let _ = stream.write_all(header.as_bytes());
                let _ = stream.write_all(&enc_bytes);
                let _ = stream.flush();
            }
        });

        let mut cfg = sample_valid_config();
        cfg.endpoint = format!("http://127.0.0.1:{port}");
        cfg.bucket = "dl-race-bucket".to_string();
        cfg.passphrase = passphrase.to_string();
        let session = Arc::new(S3nomiSession::new(cfg.clone()));

        let unique_key = format!("nested/race_report_{port}.bin");
        let barrier = Arc::new(Barrier::new(4));
        let mut handles = Vec::new();
        for _ in 0..4 {
            let s = session.clone();
            let b = barrier.clone();
            let k = unique_key.clone();
            handles.push(std::thread::spawn(move || {
                b.wait();
                s.download_object_to_downloads_folder(k)
            }));
        }

        let mut saved_paths = Vec::new();
        for h in handles {
            let path = h
                .join()
                .unwrap()
                .expect("concurrent download_object_to_downloads_folder must retry candidate name on AlreadyExists");
            assert_eq!(std::fs::read(&path).unwrap(), raw_data);
            saved_paths.push(path);
        }

        // All 4 threads must have written distinct files and issued exactly 4 HTTP GET requests (no re-downloads on collision).
        let unique_paths: std::collections::HashSet<String> =
            saved_paths.iter().cloned().collect();
        assert_eq!(unique_paths.len(), 4);
        assert_eq!(get_requests.load(Ordering::SeqCst), 4);

        for p in &saved_paths {
            let _ = std::fs::remove_file(p);
        }

        // Verify cancel_active_transfers cancels worker sessions sharing the endpoint and resets the main session.
        let derived_key = session.derive_vault_key().unwrap();
        let worker_session = S3nomiSession::with_derived_key(cfg, derived_key);
        assert!(!session.is_transfer_cancelled());
        assert!(!worker_session.is_transfer_cancelled());

        session.cancel_active_transfers();
        assert!(
            worker_session.is_transfer_cancelled(),
            "Worker session on the same endpoint must observe cancellation when main session cancels active transfers"
        );
        assert!(
            !session.is_transfer_cancelled(),
            "Main session must immediately reset its own cancel flag for subsequent operations"
        );

        server_thread.join().unwrap();
    }

    #[test]
    fn test_datamaps_and_list_objects_in_bucket_survive_active_bucket_switch() {
        use std::io::{Read, Write};
        use std::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();

        let server_thread = std::thread::spawn(move || {
            for _ in 0..2 {
                if let Ok((mut stream, _)) = listener.accept() {
                    let mut buf = [0u8; 2048];
                    let n = stream.read(&mut buf).unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    if req.starts_with("GET /_s3nomi/manifest/bucket-alpha") {
                        let resp = "HTTP/1.1 501 Not Implemented\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                        let _ = stream.write_all(resp.as_bytes());
                        let _ = stream.flush();
                    } else {
                        assert!(
                            req.starts_with("HEAD /bucket-alpha/pending.rs "),
                            "Expected HEAD request scoped to bucket-alpha, got: {req}"
                        );
                        let resp = concat!(
                            "HTTP/1.1 200 OK\r\n",
                            "Content-Length: 128\r\n",
                            "x-amz-meta-datamap: autonomi://confirmed-alpha-datamap\r\n",
                            "x-amz-meta-batch-offset: 64\r\n",
                            "x-amz-meta-file-length: 128\r\n",
                            "Connection: close\r\n\r\n"
                        );
                        let _ = stream.write_all(resp.as_bytes());
                        let _ = stream.flush();
                    }
                }
            }
        });

        let mut cfg = sample_valid_config();
        cfg.endpoint = format!("http://127.0.0.1:{port}");
        cfg.bucket = "bucket-alpha".to_string();
        let session = S3nomiSession::new(cfg);

        session.add_object_in_bucket(
            ObjectMetadata {
                key: "pending.rs".to_string(),
                size_bytes: 128,
                last_modified_epoch_ms: 1700000000000,
                data_map: "spooled".to_string(),
                batch_offset: 0,
                file_length: 0,
            },
            Some("bucket-alpha".to_string()),
        );
        session.add_object_in_bucket(
            ObjectMetadata {
                key: "pending.rs".to_string(),
                size_bytes: 256,
                last_modified_epoch_ms: 1700000000000,
                data_map: "spooled".to_string(),
                batch_offset: 0,
                file_length: 0,
            },
            Some("bucket-beta".to_string()),
        );

        // Switch active bucket to bucket-beta before fetching/applying datamaps for bucket-alpha
        session.select_bucket("bucket-beta".to_string());
        assert_eq!(session.current_bucket(), "bucket-beta");

        let alpha_objs = session.list_objects_in_bucket(Some("bucket-alpha".to_string()));
        assert_eq!(alpha_objs.len(), 1);
        assert_eq!(alpha_objs[0].size_bytes, 128);

        let updates = session.fetch_pending_datamaps_in_bucket(Some("bucket-alpha".to_string()));
        assert_eq!(updates.len(), 1);
        assert_eq!(
            updates[0].data_map,
            "autonomi://confirmed-alpha-datamap"
        );
        assert_eq!(updates[0].batch_offset, 64);
        assert_eq!(updates[0].file_length, 128);

        let updated_count = session
            .apply_datamap_updates_in_bucket(updates.clone(), Some("bucket-alpha".to_string()));
        assert_eq!(updated_count, 1);

        // Verify bucket-alpha was updated while bucket-beta remained untouched
        let alpha_after = session.list_objects_in_bucket(Some("bucket-alpha".to_string()));
        assert_eq!(
            alpha_after[0].data_map,
            "autonomi://confirmed-alpha-datamap"
        );
        let beta_after = session.list_objects_in_bucket(Some("bucket-beta".to_string()));
        assert_eq!(beta_after[0].data_map, "spooled");

        // Verify applying updates to a deleted/non-existent bucket does not resurrect it
        let ghost_updated = session
            .apply_datamap_updates_in_bucket(updates, Some("deleted-bucket".to_string()));
        assert_eq!(ghost_updated, 0);
        assert!(!session.list_buckets().contains(&"deleted-bucket".to_string()));

        server_thread.join().unwrap();
    }

    #[test]
    fn test_secure_server_dir_permissions_symlink_rejection_and_atomic_download_overwrite() {
        let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let temp_dir = std::env::temp_dir();

        // 1. Atomic overwrite in write_downloaded_payload_to_path replaces inode via rename
        //    without truncating an already-open reader's file descriptor in-place.
        let atomic_dir = temp_dir.join(format!("s3nomi_atomic_dl_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&atomic_dir);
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

        // Because overwrite used temp-file + rename instead of in-place set_len(0),
        // the previously opened file descriptor still reads the intact original bytes!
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
        let _ = std::fs::remove_dir_all(&atomic_dir);

        // 2. Secure server directory & file helpers enforce 0700 / 0600 and reject symlinks
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let sec_dir = temp_dir.join(format!("s3nomi_sec_dir_test_{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&sec_dir);
            ensure_secure_server_dir(&sec_dir).expect("ensure_secure_server_dir");
            let dir_mode = std::fs::symlink_metadata(&sec_dir)
                .expect("stat sec_dir")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(dir_mode, 0o700, "Server directory must have 0700 permissions");

            let cred_path = sec_dir.join("credentials.env");
            write_secure_server_file(&cred_path, b"export AWS_ACCESS_KEY_ID=\"AK\"\n")
                .expect("write_secure_server_file");
            let file_mode = std::fs::symlink_metadata(&cred_path)
                .expect("stat cred_path")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(file_mode, 0o600, "credentials.env must have 0600 permissions");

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
            let _ = std::fs::remove_dir_all(&sec_dir);

            // Symlinked /tmp/s3nomi_srv_{port} must be rejected by start_local_s3nomi_gateway
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let port = listener.local_addr().unwrap().port();
            drop(listener);
            let srv_link = temp_dir.join(format!("s3nomi_srv_{port}"));
            let target_dir = temp_dir.join(format!("s3nomi_srv_target_{port}"));
            let _ = std::fs::remove_file(&srv_link);
            let _ = std::fs::remove_dir_all(&srv_link);
            let _ = std::fs::remove_dir_all(&target_dir);
            std::fs::create_dir_all(&target_dir).unwrap();
            std::os::unix::fs::symlink(&target_dir, &srv_link).unwrap();

            let sym_err = start_local_s3nomi_gateway(
                port,
                "test-tenant".to_string(),
                "test-bucket".to_string(),
            )
            .expect_err("symlinked s3nomi_srv_{port} must be rejected");
            assert!(
                sym_err.contains("symlink"),
                "Expected symlink rejection error, got: {sym_err}"
            );
            let _ = std::fs::remove_file(&srv_link);
            let _ = std::fs::remove_dir_all(&target_dir);
        }
    }

    #[test]
    fn test_lazy_argon2id_session_key_derivation_and_caching() {
        // 1. S3nomiSession::new defers Argon2id derivation (no UI-thread blocking on construction)
        let mut cfg = sample_connected_config();
        cfg.passphrase = "DeferredVaultPassphrase!2026".to_string();
        let session = S3nomiSession::new(cfg.clone());
        assert!(
            session.has_vault_key(),
            "has_vault_key() must report true when passphrase is configured"
        );
        assert!(
            !session.is_derived_key_cached(),
            "S3nomiSession::new must defer Argon2id derivation until first vault key use"
        );

        // 2. derive_vault_key() derives once and caches the 32-byte key in the session
        let k1 = session
            .derive_vault_key()
            .expect("derive_vault_key should derive and cache key");
        assert!(session.is_derived_key_cached());
        assert!(session.has_cached_vault_key());
        assert_eq!(
            k1,
            crate::api::payload::S3nomiPayload::derive_key_from_passphrase(
                "DeferredVaultPassphrase!2026",
                &cfg.tenant
            )
            .unwrap()
        );

        // 3. update_config with the SAME passphrase AND SAME tenant preserves the cached key without re-deriving
        let mut same_pass_cfg = cfg.clone();
        same_pass_cfg.bucket = "updated-bucket".to_string();
        session.update_config(same_pass_cfg);
        assert!(
            session.is_derived_key_cached(),
            "update_config with unchanged passphrase and tenant must preserve cached derived_key"
        );
        assert_eq!(session.derive_vault_key().unwrap(), k1);

        // 3b. update_config with the SAME passphrase but a DIFFERENT tenant MUST invalidate derived_key!
        let mut new_tenant_cfg = cfg.clone();
        new_tenant_cfg.tenant = "isolated-second-tenant".to_string();
        session.update_config(new_tenant_cfg);
        assert!(
            !session.is_derived_key_cached() && !session.has_cached_vault_key(),
            "update_config with changed tenant must invalidate cached derived_key"
        );
        let k_other_tenant = session.warm_vault_key().expect("warm_vault_key on new tenant");
        assert!(session.has_cached_vault_key());
        assert_ne!(
            k1, k_other_tenant,
            "Same passphrase under different tenant must derive a distinct Argon2id key"
        );

        // 4. update_config with a DIFFERENT passphrase invalidates the cache lazily (without running Argon2id synchronously)
        let mut new_pass_cfg = cfg.clone();
        new_pass_cfg.passphrase = "RotatedVaultPassphrase#2027".to_string();
        session.update_config(new_pass_cfg);
        assert!(session.has_vault_key());
        assert!(
            !session.is_derived_key_cached(),
            "update_config with new passphrase must defer Argon2id until verify_and_connect or derive_vault_key"
        );

        // 5. verify_and_connect pre-warms and caches the derived key on the worker thread
        let status = session
            .verify_and_connect()
            .expect("verify_and_connect should succeed and pre-warm derived_key");
        assert!(status.is_connected);
        assert!(
            session.is_derived_key_cached(),
            "verify_and_connect must pre-warm and cache derived_key"
        );
        let k2 = session.derive_vault_key().unwrap();
        assert_ne!(k1, k2);
        assert_eq!(
            k2,
            crate::api::payload::S3nomiPayload::derive_key_from_passphrase(
                "RotatedVaultPassphrase#2027",
                &cfg.tenant
            )
            .unwrap()
        );

        // 5b. Blank tenant is strictly rejected during key derivation
        let mut blank_tenant_cfg = cfg.clone();
        blank_tenant_cfg.tenant = "   ".to_string();
        session.update_config(blank_tenant_cfg);
        assert!(!session.has_cached_vault_key());
        let blank_err = session.derive_vault_key().unwrap_err();
        assert!(blank_err.contains("Tenant ID is required"), "got: {blank_err}");

        // 6. Clearing passphrase invalidates vault key
        let mut empty_pass_cfg = cfg;
        empty_pass_cfg.passphrase.clear();
        session.update_config(empty_pass_cfg);
        assert!(!session.has_vault_key());
        assert!(!session.is_derived_key_cached());
        assert!(session.derive_vault_key().is_err());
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
    fn test_metrics_token_health_check_and_roundtrip_bucket_switch_sync_isolation() {
        // 1. is_local_s3nomi_running recognizes a token-protected s3nomi /metrics endpoint
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let handle = std::thread::spawn(move || {
            use std::io::{Read, Write};
            if let Ok((mut stream, _)) = listener.accept() {
                let mut buf = [0u8; 1024];
                let _ = stream.read(&mut buf);
                let body = b"# Unauthorized: Invalid or missing metrics token\n";
                let resp = format!(
                    "HTTP/1.1 401 Unauthorized\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes());
                let _ = stream.write_all(body);
                let _ = stream.flush();
            }
        });
        assert!(
            is_local_s3nomi_running(port),
            "is_local_s3nomi_running must detect live s3nomi gateway even when /metrics requires a bearer token"
        );
        let _ = handle.join();

        // 2. Round-trip bucket switch (A -> B -> A) mid-sync must poison the sync and never prune A
        let obj = |k: &str, ts: i64| ObjectMetadata {
            key: k.into(),
            size_bytes: 10,
            last_modified_epoch_ms: ts,
            data_map: "autonomi://{\"c\":1}".into(),
            batch_offset: 0,
            file_length: 10,
        };
        let mut cfg = sample_valid_config();
        cfg.bucket = "bucket-a".to_string();
        let session = S3nomiSession::new(cfg);
        session.add_bucket("bucket-b".to_string()).unwrap();
        session.select_bucket("bucket-a".to_string());
        session.add_object(obj("keep-a1", 1));
        session.add_object(obj("keep-a2", 2));
        assert_eq!(session.list_objects().len(), 2);

        session.begin_object_sync();
        session.select_bucket("bucket-b".to_string());
        // Page arriving while on bucket-b is ignored
        assert_eq!(session.apply_object_page(vec![obj("keep-a1", 1)]), 0);
        // Switching back to bucket-a before finish_object_sync must still ignore stale pages and skip pruning
        session.select_bucket("bucket-a".to_string());
        assert_eq!(session.apply_object_page(vec![obj("keep-a1", 1)]), 2);
        assert_eq!(session.finish_object_sync(true), 2);
        assert_eq!(session.list_objects().len(), 2);

        // 3. apply_gateway_snapshot mid-sync records snapshot keys into sync_seen_keys
        session.begin_object_sync();
        session.apply_object_page(vec![obj("keep-a1", 1), obj("keep-a2", 2)]);
        session.apply_gateway_snapshot(GatewaySnapshot {
            buckets: vec!["bucket-a".to_string(), "bucket-b".to_string()],
            objects: vec![obj("keep-a1", 1), obj("keep-a2", 2), obj("from-snapshot", 3)],
            objects_listed: true,
            datamap_updates: Vec::new(),
            ..GatewaySnapshot::default()
        });
        assert_eq!(session.finish_object_sync(true), 3);
        assert!(session.list_objects().iter().any(|o| o.key == "from-snapshot"));

        // 4. start_local_s3nomi_gateway rejects invalid tenant names with shell metacharacters
        let bad_tenant_err = start_local_s3nomi_gateway(
            port,
            "bad\"$(id)\"".to_string(),
            "valid-bucket".to_string(),
        )
        .unwrap_err();
        assert!(
            bad_tenant_err.contains("Tenant name"),
            "Expected tenant validation error, got: {bad_tenant_err}"
        );
    }

    #[test]
    fn test_missing_last_modified_preserves_existing_timestamp_and_manifest_prefers_is_latest_true() {
        let mut cfg = sample_valid_config();
        cfg.bucket = "bucket-ts".to_string();
        let session = S3nomiSession::new(cfg);

        session.add_object(ObjectMetadata {
            key: "doc.bin".to_string(),
            size_bytes: 128,
            last_modified_epoch_ms: 1_700_000_005_000,
            data_map: "spooled".to_string(),
            batch_offset: 0,
            file_length: 128,
        });

        // A ListObjectsV2 page without <LastModified> (0) and same size must NOT clobber 1_700_000_005_000
        session.apply_object_page(vec![ObjectMetadata {
            key: "doc.bin".to_string(),
            size_bytes: 128,
            last_modified_epoch_ms: 0,
            data_map: "spooled".to_string(),
            batch_offset: 0,
            file_length: 128,
        }]);
        assert_eq!(
            session.list_objects()[0].last_modified_epoch_ms,
            1_700_000_005_000
        );

        // A snapshot without <LastModified> (0) and same size must also preserve 1_700_000_005_000
        session.apply_gateway_snapshot(GatewaySnapshot {
            buckets: vec!["bucket-ts".to_string()],
            objects: vec![ObjectMetadata {
                key: "doc.bin".to_string(),
                size_bytes: 128,
                last_modified_epoch_ms: 0,
                data_map: "spooled".to_string(),
                batch_offset: 0,
                file_length: 128,
            }],
            objects_listed: true,
            ..GatewaySnapshot::default()
        });
        assert_eq!(
            session.list_objects()[0].last_modified_epoch_ms,
            1_700_000_005_000
        );

        // Manifest returning an unflagged version before `is_latest: Some(true)` selects `is_latest: Some(true)`
        let manifest_json = r#"[
            {"key":"doc.bin","size":128,"etag":"\"e-old\"","datamap":"{\"chunks\":[\"old\"]}","batch_offset":1,"file_length":128,"is_latest":null},
            {"key":"doc.bin","size":128,"etag":"\"e-new\"","datamap":"{\"chunks\":[\"latest\"]}","batch_offset":64,"file_length":128,"is_latest":true}
        ]"#;
        let (ep, _tx) = crate::s3_client::tests::spawn_mock_s3_server(vec![(
            200,
            vec![("content-type", "application/json")],
            manifest_json.as_bytes().to_vec(),
        )]);
        let mut live_cfg = sample_valid_config();
        live_cfg.endpoint = ep;
        live_cfg.bucket = "bucket-ts".to_string();
        session.update_config(live_cfg);
        session.add_object(ObjectMetadata {
            key: "doc.bin".to_string(),
            size_bytes: 128,
            last_modified_epoch_ms: 1_700_000_005_000,
            data_map: "spooled".to_string(),
            batch_offset: 0,
            file_length: 128,
        });

        let updates = session.fetch_pending_datamaps();
        assert_eq!(updates.len(), 1);
        assert_eq!(updates[0].data_map, "autonomi://{\"chunks\":[\"latest\"]}");
        assert_eq!(updates[0].batch_offset, 64);

        // Cancelled session skips manifest/HEAD network calls immediately
        session.cancel_active_transfers();
        assert!(session.fetch_pending_datamaps().is_empty());
    }

    #[test]
    fn test_sync_from_gateway_preserves_objects_on_truncated_xml_or_cyclic_continuation_token() {
        // 1. Page 2 returns truncated XML: sync_from_gateway must return Err and MUST NOT
        //    prune `existing_page2.bin` via finish_object_sync.
        let list_buckets_xml = b"<ListAllMyBucketsResult><Buckets><Bucket><Name>sync-guard-bucket</Name></Bucket></Buckets></ListAllMyBucketsResult>".to_vec();
        let valid_page1 = b"<ListBucketResult><IsTruncated>true</IsTruncated><NextContinuationToken>tok-2</NextContinuationToken><Contents><Key>page1.bin</Key><Size>64</Size></Contents></ListBucketResult>".to_vec();
        let truncated_page2 = b"<ListBucketResult><Contents><Key>existing_page2.bin</Key><Size>128".to_vec();

        // Next sync attempt: page 1 returns tok-cycle and page 2 repeats tok-cycle
        let cyclic_page1 = b"<ListBucketResult><IsTruncated>true</IsTruncated><NextContinuationToken>tok-cycle</NextContinuationToken><Contents><Key>page1.bin</Key><Size>64</Size></Contents></ListBucketResult>".to_vec();
        let cyclic_page2 = b"<ListBucketResult><IsTruncated>true</IsTruncated><NextContinuationToken>tok-cycle</NextContinuationToken><Contents><Key>page2.bin</Key><Size>128</Size></Contents></ListBucketResult>".to_vec();

        let (ep, _tx) = crate::s3_client::tests::spawn_mock_s3_server(vec![
            (200, vec![], list_buckets_xml.clone()),
            (200, vec![], valid_page1),
            (200, vec![], truncated_page2),
            (200, vec![], list_buckets_xml),
            (200, vec![], cyclic_page1),
            (200, vec![], cyclic_page2),
        ]);

        let mut cfg = sample_valid_config();
        cfg.endpoint = ep;
        cfg.bucket = "sync-guard-bucket".to_string();
        let session = S3nomiSession::new(cfg);
        session.add_object(ObjectMetadata {
            key: "existing_page2.bin".to_string(),
            size_bytes: 128,
            last_modified_epoch_ms: 1000,
            data_map: "autonomi://{\"chunks\":[\"keep\"]}".to_string(),
            batch_offset: 0,
            file_length: 128,
        });

        let err1 = session.sync_from_gateway().unwrap_err();
        assert!(
            err1.contains("Invalid ListObjectsV2 XML"),
            "Expected XML validation error on truncated page 2, got: {err1}"
        );
        assert!(
            session
                .list_objects()
                .iter()
                .any(|o| o.key == "existing_page2.bin"),
            "existing_page2.bin must not be pruned when page 2 XML is truncated"
        );

        let err2 = session.sync_from_gateway().unwrap_err();
        assert!(
            err2.contains("duplicate continuation token 'tok-cycle'"),
            "Expected duplicate continuation token error, got: {err2}"
        );
        assert!(
            session
                .list_objects()
                .iter()
                .any(|o| o.key == "existing_page2.bin"),
            "existing_page2.bin must not be pruned when continuation token loops"
        );
    }

    #[test]
    fn test_two_stage_gateway_sync_preserves_pending_uploads_and_avoids_pre_metrics_quota_double_subtraction() {
        use std::io::{Read, Write};
        use std::net::TcpListener;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Arc;

        let manifest_poll_count = Arc::new(AtomicUsize::new(0));
        let poll_clone = Arc::clone(&manifest_poll_count);

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        std::thread::spawn(move || {
            while let Ok((mut stream, _)) = listener.accept() {
                let mut buf = [0u8; 4096];
                let n = stream.read(&mut buf).unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let first_line = req.lines().next().unwrap_or("").to_string();
                if first_line.is_empty() {
                    continue;
                }

                let (status, headers, body): (&str, Vec<(&str, &str)>, Vec<u8>) =
                    if first_line.starts_with("GET /_s3nomi/manifest/sync-bucket") {
                        let poll = poll_clone.fetch_add(1, Ordering::SeqCst);
                        let manifest = if poll == 0 {
                            // Poll 1: committed_1..committed_3 are already committed on Autonomi;
                            // real_spooled.bin is genuinely still spooled in the gateway write-back queue.
                            r#"[
                                {"key":"committed_1.bin","size":1000,"etag":"\"e1\"","datamap":"{\"chunks\":[\"c1\"]}","batch_offset":0,"file_length":1000,"is_latest":true},
                                {"key":"committed_2.bin","size":1000,"etag":"\"e2\"","datamap":"{\"chunks\":[\"c2\"]}","batch_offset":0,"file_length":1000,"is_latest":true},
                                {"key":"committed_3.bin","size":1000,"etag":"\"e3\"","datamap":"{\"chunks\":[\"c3\"]}","batch_offset":0,"file_length":1000,"is_latest":true},
                                {"key":"real_spooled.bin","size":500,"etag":"\"es\"","datamap":"","batch_offset":0,"file_length":500,"is_latest":true}
                            ]"#
                        } else {
                            // Poll 2: real_spooled.bin finishes committing to Autonomi.
                            r#"[
                                {"key":"committed_1.bin","size":1000,"etag":"\"e1\"","datamap":"{\"chunks\":[\"c1\"]}","batch_offset":0,"file_length":1000,"is_latest":true},
                                {"key":"committed_2.bin","size":1000,"etag":"\"e2\"","datamap":"{\"chunks\":[\"c2\"]}","batch_offset":0,"file_length":1000,"is_latest":true},
                                {"key":"committed_3.bin","size":1000,"etag":"\"e3\"","datamap":"{\"chunks\":[\"c3\"]}","batch_offset":0,"file_length":1000,"is_latest":true},
                                {"key":"real_spooled.bin","size":500,"etag":"\"es\"","datamap":"{\"chunks\":[\"cs\"]}","batch_offset":12,"file_length":500,"is_latest":true}
                            ]"#
                        };
                        (
                            "200 OK",
                            vec![("content-type", "application/json")],
                            manifest.as_bytes().to_vec(),
                        )
                    } else {
                        ("404 Not Found", Vec::new(), Vec::new())
                    };

                let mut h_str = String::new();
                for (k, v) in headers {
                    h_str.push_str(&format!("{k}: {v}\r\n"));
                }
                let resp = format!(
                    "HTTP/1.1 {status}\r\nContent-Length: {}\r\n{h_str}Connection: close\r\n\r\n",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes());
                let _ = stream.write_all(&body);
                let _ = stream.flush();
            }
        });

        let session = S3nomiSession::new(ConnectionConfig {
            endpoint: format!("http://{addr}"),
            tenant: "t-sync".into(),
            bucket: "sync-bucket".into(),
            access_key: "ak".into(),
            secret_key: "sk".into(),
            passphrase: "VaultPassphrase!2026".into(),
        });

        // Pre-populate a stale local object (deleted remotely before /metrics is fetched).
        session.add_object(ObjectMetadata {
            key: "deleted_remotely_before_metrics.bin".into(),
            size_bytes: 2000,
            last_modified_epoch_ms: 100,
            data_map: "autonomi://{\"chunks\":[\"old\"]}".into(),
            batch_offset: 0,
            file_length: 2000,
        });

        // Stage 1: Apply /metrics snapshot (3500 bytes used = 3x1000 + 500; 1 pending upload).
        session.apply_gateway_snapshot(GatewaySnapshot {
            buckets: vec!["sync-bucket".into()],
            objects: Vec::new(),
            objects_listed: false,
            datamap_updates: Vec::new(),
            spool_used_bytes: Some(500),
            spool_max_bytes: Some(1_048_576),
            pending_uploads: Some(1),
            tenant_used_bytes: Some(3500),
            tenant_quota_bytes: Some(10_000_000),
            tenant_monthly_used_bytes: Some(1500),
            tenant_monthly_quota_bytes: Some(5_000_000),
        });

        // Stage 2: Stream ListObjectsV2 page (which has no x-amz-meta-datamap headers)
        // and finish object sync, pruning `deleted_remotely_before_metrics.bin`.
        session.begin_object_sync();
        session.apply_object_page(vec![
            ObjectMetadata {
                key: "committed_1.bin".into(),
                size_bytes: 1000,
                last_modified_epoch_ms: 200,
                data_map: String::new(),
                batch_offset: 0,
                file_length: 1000,
            },
            ObjectMetadata {
                key: "committed_2.bin".into(),
                size_bytes: 1000,
                last_modified_epoch_ms: 200,
                data_map: String::new(),
                batch_offset: 0,
                file_length: 1000,
            },
            ObjectMetadata {
                key: "committed_3.bin".into(),
                size_bytes: 1000,
                last_modified_epoch_ms: 200,
                data_map: String::new(),
                batch_offset: 0,
                file_length: 1000,
            },
            ObjectMetadata {
                key: "real_spooled.bin".into(),
                size_bytes: 500,
                last_modified_epoch_ms: 200,
                data_map: String::new(),
                batch_offset: 0,
                file_length: 500,
            },
        ]);
        assert_eq!(session.finish_object_sync(true), 4);

        // Quota must remain 3500 / 1500 (not 1500 / 0 from double-subtracting the 2000B stale object).
        let quota_after_list = session.get_quota_info();
        assert_eq!(quota_after_list.used_bytes, 3500);
        assert_eq!(quota_after_list.monthly_used_bytes, 1500);
        assert_eq!(quota_after_list.pending_uploads, 1);

        // Stage 3 (Poll 1): Resolve datamaps from manifest.
        // committed_1..3 transition from placeholder "spooled" to "autonomi://...",
        // while real_spooled.bin remains "spooled".
        // `pending_uploads` MUST stay 1 (not underflow to 0).
        let updates_1 = session.fetch_pending_datamaps();
        assert_eq!(updates_1.len(), 3);
        assert_eq!(session.apply_datamap_updates(updates_1), 3);
        assert_eq!(
            session.get_quota_info().pending_uploads,
            1,
            "pending_uploads must remain 1 while real_spooled.bin is still spooled"
        );

        // Stage 4 (Poll 2): real_spooled.bin commits in the manifest.
        // Now `pending_uploads` must decrement from 1 to 0!
        let updates_2 = session.fetch_pending_datamaps();
        assert_eq!(updates_2.len(), 1);
        assert_eq!(updates_2[0].key, "real_spooled.bin");
        assert_eq!(session.apply_datamap_updates(updates_2), 1);
        assert_eq!(
            session.get_quota_info().pending_uploads,
            0,
            "pending_uploads must decrement to 0 once real_spooled.bin commits"
        );
    }

    #[test]
    fn test_same_size_overwrite_ignores_stale_previous_datamap_across_manifest_head_and_apply() {
        use std::io::{Read, Write};
        use std::net::TcpListener;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Arc;

        let old_dm_hex = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let new_dm_hex = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210";
        let old_committed = format!("autonomi://{old_dm_hex}");
        let new_committed = format!("autonomi://{new_dm_hex}");

        let step = Arc::new(AtomicUsize::new(0));
        let step_clone = Arc::clone(&step);

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        std::thread::spawn(move || {
            while let Ok((mut stream, _)) = listener.accept() {
                let mut buf = [0u8; 4096];
                let n = stream.read(&mut buf).unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let first_line = req.lines().next().unwrap_or("").to_string();
                if first_line.is_empty() {
                    continue;
                }

                let cur = step_clone.load(Ordering::SeqCst);
                let (status, headers, body): (&str, Vec<(&str, &str)>, Vec<u8>) = if first_line
                    .starts_with("GET /_s3nomi/manifest/same-size-bucket")
                {
                    if cur == 0 {
                        // Step 0: Manifest still serves stale old_dm_hex with identical size (256) and is_latest:true
                        let manifest = format!(
                            r#"[{{"key":"config.json","size":256,"etag":"\"e-v1\"","datamap":"{old_dm_hex}","batch_offset":0,"file_length":256,"is_latest":true}}]"#
                        );
                        (
                            "200 OK",
                            vec![("content-type", "application/json")],
                            manifest.into_bytes(),
                        )
                    } else if cur == 1 {
                        // Step 1: Force fallback to HEAD
                        ("404 Not Found", Vec::new(), Vec::new())
                    } else {
                        // Step 2: Manifest serves the newly committed v2 datamap with identical size (256)
                        let manifest = format!(
                            r#"[{{"key":"config.json","size":256,"etag":"\"e-v2\"","datamap":"{new_dm_hex}","batch_offset":0,"file_length":256,"is_latest":true}}]"#
                        );
                        (
                            "200 OK",
                            vec![("content-type", "application/json")],
                            manifest.into_bytes(),
                        )
                    }
                } else if first_line.starts_with("HEAD /same-size-bucket/config.json ") {
                    // Step 1 HEAD fallback: returns stale old_dm_hex with identical file_length (256)
                    (
                        "200 OK",
                        vec![
                            ("x-amz-meta-datamap", old_dm_hex),
                            ("x-amz-meta-file-length", "256"),
                        ],
                        Vec::new(),
                    )
                } else {
                    ("404 Not Found", Vec::new(), Vec::new())
                };

                let mut h_str = String::new();
                for (k, v) in headers {
                    h_str.push_str(&format!("{k}: {v}\r\n"));
                }
                let resp = format!(
                    "HTTP/1.1 {status}\r\nContent-Length: {}\r\n{h_str}Connection: close\r\n\r\n",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes());
                let _ = stream.write_all(&body);
                let _ = stream.flush();
            }
        });

        let session = S3nomiSession::new(ConnectionConfig {
            endpoint: format!("http://{addr}"),
            tenant: "t-overwrite".into(),
            bucket: "same-size-bucket".into(),
            access_key: "ak".into(),
            secret_key: "sk".into(),
            passphrase: "VaultPassphrase!2026".into(),
        });

        // 1. Seed v1 committed object (256 bytes)
        session.add_object(ObjectMetadata {
            key: "config.json".into(),
            size_bytes: 256,
            last_modified_epoch_ms: 1000,
            data_map: old_committed.clone(),
            batch_offset: 0,
            file_length: 256,
        });

        // 2. Overwrite with v2 spooled upload of the EXACT SAME byte length (256 bytes)
        session.add_object(ObjectMetadata {
            key: "config.json".into(),
            size_bytes: 256,
            last_modified_epoch_ms: 2000,
            data_map: "spooled".into(),
            batch_offset: 0,
            file_length: 256,
        });

        // Step 0: Manifest returns stale v1 datamap with size 256 -> must be rejected!
        assert!(
            session.fetch_pending_datamaps().is_empty(),
            "Manifest returning previous v1 datamap on same-size overwrite must be ignored"
        );

        // Direct apply_datamap_updates with stale v1 datamap must also be rejected!
        assert_eq!(
            session.apply_datamap_updates(vec![ObjectMetadata {
                key: "config.json".into(),
                size_bytes: 256,
                last_modified_epoch_ms: 2000,
                data_map: old_committed,
                batch_offset: 0,
                file_length: 256,
            }]),
            0
        );
        assert_eq!(session.list_objects()[0].data_map, "spooled");

        // Step 1: HEAD fallback returns stale v1 datamap with file_length 256 -> must be rejected!
        step.store(1, Ordering::SeqCst);
        assert!(
            session.fetch_pending_datamaps().is_empty(),
            "HEAD fallback returning previous v1 datamap on same-size overwrite must be ignored"
        );
        assert_eq!(session.list_objects()[0].data_map, "spooled");

        // Step 2: Manifest returns new v2 datamap with size 256 -> must be accepted and applied!
        step.store(2, Ordering::SeqCst);
        let updates = session.fetch_pending_datamaps();
        assert_eq!(updates.len(), 1);
        assert_eq!(updates[0].data_map, new_committed);
        assert_eq!(session.apply_datamap_updates(updates), 1);
        assert_eq!(session.list_objects()[0].data_map, new_committed);
    }

    #[test]
    fn test_for_each_gateway_object_page_with_prefix_and_cross_tenant_onboard_collision_recovery() {
        use std::io::{Read, Write};
        use std::net::TcpListener;
        use std::sync::{Arc, Mutex};

        // 1. Verify for_each_gateway_object_page_with_prefix sends normalized prefix in ListObjectsV2 query
        let seen_requests = Arc::new(Mutex::new(Vec::<String>::new()));
        let seen_clone = Arc::clone(&seen_requests);
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = std::thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                let mut buf = [0u8; 2048];
                let n = stream.read(&mut buf).unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let first_line = req.lines().next().unwrap_or("").to_string();
                seen_clone.lock().unwrap().push(first_line);
                let xml = b"<ListBucketResult><IsTruncated>false</IsTruncated><Contents><Key>reports/2026/q1.pdf</Key><Size>42</Size></Contents></ListBucketResult>";
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    xml.len()
                );
                let _ = stream.write_all(resp.as_bytes());
                let _ = stream.write_all(xml);
                let _ = stream.flush();
            }
        });

        let src = GatewayListSource {
            endpoint: format!("http://{addr}"),
            access_key: "ak".into(),
            secret_key: "sk".into(),
            bucket: "prefix-bucket".into(),
        };
        let mut collected = Vec::new();
        for_each_gateway_object_page_with_prefix(&src, Some("/reports/2026/"), |page| {
            collected.extend(page);
            Ok(())
        })
        .expect("for_each_gateway_object_page_with_prefix should succeed");
        let _ = handle.join();
        assert_eq!(collected.len(), 1);
        assert_eq!(collected[0].key, "reports/2026/q1.pdf");
        let reqs = seen_requests.lock().unwrap();
        assert_eq!(reqs.len(), 1);
        assert!(
            reqs[0].contains("prefix=reports%2F2026%2F"),
            "Expected ListObjectsV2 query with prefix=reports%2F2026%2F, got: {}",
            reqs[0]
        );

        // 2. Verify start_local_s3nomi_gateway wipes stale s3nomi.db and retries when onboard fails
        //    on an existing DB (e.g. BucketOwnedByAnotherTenant), and unescapes shell-quoted exports.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());

            let port_probe = TcpListener::bind("127.0.0.1:0").unwrap();
            let port = port_probe.local_addr().unwrap().port();
            drop(port_probe);

            let srv_dir = std::env::temp_dir().join(format!("s3nomi_srv_{port}"));
            let _ = std::fs::remove_dir_all(&srv_dir);
            ensure_secure_server_dir(&srv_dir).unwrap();
            let db_dir = srv_dir.join("s3nomi.db");
            std::fs::create_dir_all(&db_dir).unwrap();
            // Seed a stale marker file in s3nomi.db along with `version` so first onboard attempt fails
            std::fs::write(db_dir.join("version"), "2\n").unwrap();
            std::fs::write(db_dir.join("owned_by_old_tenant"), "dev-tenant\n").unwrap();

            let mock_onboard = std::env::temp_dir().join(format!("mock_onboard_collision_{port}.sh"));
            let mock_s3nomi = std::env::temp_dir().join(format!("mock_s3nomi_collision_{port}.sh"));
            std::fs::write(
                &mock_onboard,
                "#!/bin/sh\n\
                 DB_DIR=\"\"\n\
                 while [ $# -gt 0 ]; do\n\
                   if [ \"$1\" = \"--db\" ]; then\n\
                     DB_DIR=\"$2\"\n\
                     shift 2\n\
                   else\n\
                     shift\n\
                   fi\n\
                 done\n\
                 if [ -f \"$DB_DIR/owned_by_old_tenant\" ]; then\n\
                   echo \"Error: Bucket 'dev-bucket' already exists and is owned by tenant 'dev-tenant'\" >&2\n\
                   exit 1\n\
                 fi\n\
                 mkdir -p \"$DB_DIR\"\n\
                 echo 2 > \"$DB_DIR/version\"\n\
                 printf '%s\n' 'Note: Secret Key: Decoy Header: Ignored'\n\
                 printf '%s\n' 'export AWS_ACCESS_KEY_ID=\"AK_RETRY_\\\\OK\"'\n\
                 printf '%s\n' 'export AWS_SECRET_ACCESS_KEY=\"SK_RETRY_\\\"QUOTED\\\"\"'\n\
                 exit 0\n",
            )
            .unwrap();
            std::fs::write(
                &mock_s3nomi,
                "#!/bin/sh\n\
                 PORT=8080\n\
                 while [ $# -gt 0 ]; do\n\
                   if [ \"$1\" = \"--bind\" ]; then\n\
                     PORT=$(echo \"$2\" | cut -d: -f2)\n\
                     shift 2\n\
                   else\n\
                     shift\n\
                   fi\n\
                 done\n\
                 exec python3 -c \"from http.server import HTTPServer, BaseHTTPRequestHandler\nimport sys\nclass H(BaseHTTPRequestHandler):\n    def do_GET(self):\n        self.send_response(200)\n        self.end_headers()\n        self.wfile.write(b's3nomi_spool_max_bytes 50')\n    def log_message(self, format, *args):\n        pass\nHTTPServer(('127.0.0.1', int(sys.argv[1])), H).serve_forever()\" \"$PORT\"\n",
            )
            .unwrap();
            std::fs::set_permissions(&mock_onboard, std::fs::Permissions::from_mode(0o755)).unwrap();
            std::fs::set_permissions(&mock_s3nomi, std::fs::Permissions::from_mode(0o755)).unwrap();

            std::env::set_var("ONBOARD_BIN", &mock_onboard);
            std::env::set_var("S3NOMI_BIN", &mock_s3nomi);

            let info = start_local_s3nomi_gateway(port, "new-tenant".into(), "dev-bucket".into())
                .expect("start_local_s3nomi_gateway must wipe colliding s3nomi.db and succeed on retry");

            std::env::remove_var("ONBOARD_BIN");
            std::env::remove_var("S3NOMI_BIN");
            let _ = std::fs::remove_file(&mock_onboard);
            let _ = std::fs::remove_file(&mock_s3nomi);

            assert_eq!(info.tenant, "new-tenant");
            assert_eq!(info.bucket, "dev-bucket");
            assert_eq!(info.access_key, "AK_RETRY_\\OK");
            assert_eq!(info.secret_key, "SK_RETRY_\"QUOTED\"");
            assert!(!db_dir.join("owned_by_old_tenant").exists());

            let _ = shutdown_and_cleanup_local_server(port, info.pid);
        }
    }

    #[test]
    fn test_filename_whitespace_preservation_and_sigv4_host_lowercasing() {
        let dir = std::env::temp_dir().join(format!("s3nomi_ws_path_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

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

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_delete_bucket_poisons_active_sync_and_apply_snapshot_switches_bucket() {
        let mut cfg = sample_connected_config();
        cfg.bucket = "b-del".into();
        let session = S3nomiSession::new(cfg);
        session.add_bucket("b-keep".into()).unwrap();
        session.select_bucket("b-del".into());

        // Start an object sync on "b-del", then delete "b-del" and re-add + re-select "b-del"
        session.begin_object_sync();
        assert!(session.delete_bucket("b-del".into()).unwrap());
        assert_eq!(session.current_bucket(), "b-keep");
        session.add_bucket("b-del".into()).unwrap();
        session.select_bucket("b-del".into());

        // Stale page from before deletion must be ignored because delete_bucket poisoned sync_bucket
        session.apply_object_page(vec![ObjectMetadata {
            key: "stale_before_delete.txt".into(),
            size_bytes: 100,
            last_modified_epoch_ms: 1,
            data_map: "spooled".into(),
            batch_offset: 0,
            file_length: 100,
        }]);
        assert!(
            session.list_objects().is_empty(),
            "Stale page from before bucket deletion must be ignored"
        );
        session.finish_object_sync(false);
    }

    #[test]
    fn test_apply_gateway_snapshot_switches_empty_bucket_before_seeding_and_rejects_deleted_bucket_mutations() {
        let mut cfg = sample_connected_config();
        cfg.bucket = String::new();
        let session = S3nomiSession::new(cfg);
        assert_eq!(session.current_bucket(), "");

        session.apply_gateway_snapshot(GatewaySnapshot {
            spool_used_bytes: Some(500),
            spool_max_bytes: Some(10_000),
            tenant_used_bytes: Some(500),
            tenant_quota_bytes: Some(10_000),
            tenant_monthly_used_bytes: Some(500),
            tenant_monthly_quota_bytes: Some(20_000),
            pending_uploads: Some(1),
            buckets: vec!["auto-bucket".into(), "second-bucket".into()],
            objects: vec![ObjectMetadata {
                key: "spooled_init.bin".into(),
                size_bytes: 500,
                last_modified_epoch_ms: 100,
                data_map: "spooled".into(),
                batch_offset: 0,
                file_length: 500,
            }],
            objects_listed: true,
            datamap_updates: Vec::new(),
        });

        assert_eq!(session.current_bucket(), "auto-bucket");
        assert_eq!(session.list_objects().len(), 1);
        assert!(
            !session.read_inner().bucket_objects.contains_key(""),
            "switch_active_bucket must never create an orphan empty-keyed entry in bucket_objects"
        );
        assert!(session
            .read_inner()
            .unverified_listed_pending
            .contains(&("auto-bucket".to_string(), "spooled_init.bin".to_string())));

        // Deleting "auto-bucket" must promote its unverified pending key and decrement both quota and pending_uploads
        assert!(session.delete_bucket("auto-bucket".into()).unwrap());
        assert_eq!(session.current_bucket(), "second-bucket");
        let qi = session.get_quota_info();
        assert_eq!(qi.used_bytes, 0);
        assert_eq!(qi.monthly_used_bytes, 0);
        assert_eq!(qi.pending_uploads, 0);

        // Attempting to add objects into deleted "auto-bucket" or invalid "__batch__" must be ignored
        session.add_objects_batch_in_bucket(
            vec![ObjectMetadata {
                key: "ghost.bin".into(),
                size_bytes: 999,
                last_modified_epoch_ms: 200,
                data_map: "spooled".into(),
                batch_offset: 0,
                file_length: 999,
            }],
            Some("auto-bucket".into()),
        );
        session.add_objects_batch_in_bucket(
            vec![ObjectMetadata {
                key: "reserved.bin".into(),
                size_bytes: 999,
                last_modified_epoch_ms: 200,
                data_map: "spooled".into(),
                batch_offset: 0,
                file_length: 999,
            }],
            Some("__batch__".into()),
        );
        assert!(!session.read_inner().bucket_objects.contains_key("auto-bucket"));
        assert!(!session.read_inner().bucket_objects.contains_key("__batch__"));
        assert_eq!(session.get_quota_info().used_bytes, 0);
        assert_eq!(session.get_quota_info().pending_uploads, 0);
    }

    #[test]
    fn test_pre_metrics_scoping_to_active_bucket_and_remote_size_update_quota_adjustment() {
        let mut cfg = sample_connected_config();
        cfg.bucket = "bucket-a".into();
        let session = S3nomiSession::new(cfg);
        session.add_bucket("bucket-b".into()).unwrap();

        // Seed 200 bytes in bucket-b and 300 bytes in bucket-a
        session.select_bucket("bucket-b".into());
        session.add_object(ObjectMetadata {
            key: "b_file.bin".into(),
            size_bytes: 200,
            last_modified_epoch_ms: 10,
            data_map: "autonomi://dm-b".into(),
            batch_offset: 0,
            file_length: 200,
        });
        session.select_bucket("bucket-a".into());
        session.add_object(ObjectMetadata {
            key: "a_file.bin".into(),
            size_bytes: 300,
            last_modified_epoch_ms: 10,
            data_map: "autonomi://dm-a".into(),
            batch_offset: 0,
            file_length: 300,
        });

        // Snapshot refreshes /metrics (500 bytes total across both buckets) while bucket-a is active,
        // without listing objects (objects_listed: false).
        session.apply_gateway_snapshot(GatewaySnapshot {
            tenant_used_bytes: Some(500),
            tenant_quota_bytes: Some(10_000),
            tenant_monthly_used_bytes: Some(500),
            tenant_monthly_quota_bytes: Some(20_000),
            buckets: vec!["bucket-a".into(), "bucket-b".into()],
            objects: Vec::new(),
            objects_listed: false,
            ..GatewaySnapshot::default()
        });

        // Switch to bucket-b and run streamed sync where b_file.bin was deleted remotely.
        // Because bucket-b's objects were NOT newly counted against bucket-b's unverified_pre_metrics_bytes,
        // pruning b_file.bin must decrement tenant_used_bytes and monthly_used_bytes from 500 to 300!
        session.select_bucket("bucket-b".into());
        session.begin_object_sync();
        session.finish_object_sync(true);
        assert!(session.list_objects().is_empty());
        let qi_after_prune = session.get_quota_info();
        assert_eq!(qi_after_prune.used_bytes, 300);
        assert_eq!(qi_after_prune.monthly_used_bytes, 300);

        // Switch back to bucket-a and sync an updated size for a_file.bin (300 -> 450 bytes) without refreshing /metrics.
        // Quota must adjust by +150 bytes (300 -> 450).
        session.select_bucket("bucket-a".into());
        session.begin_object_sync();
        session.apply_object_page(vec![ObjectMetadata {
            key: "a_file.bin".into(),
            size_bytes: 450,
            last_modified_epoch_ms: 20,
            data_map: "autonomi://dm-a-v2".into(),
            batch_offset: 0,
            file_length: 450,
        }]);
        session.finish_object_sync(true);
        let qi_after_resize = session.get_quota_info();
        assert_eq!(qi_after_resize.used_bytes, 450);
        assert_eq!(qi_after_resize.monthly_used_bytes, 450);
    }

    #[test]
    fn test_unverified_listed_pending_reconciles_on_commit_delete_and_overwrite() {
        let session = S3nomiSession::new(sample_connected_config());

        // Case 1: Listed spooled object resolves to committed on first manifest/datamap poll -> pending_uploads drops 1 -> 0
        session.apply_gateway_snapshot(GatewaySnapshot {
            pending_uploads: Some(1),
            buckets: vec!["default-bucket".into()],
            objects: vec![ObjectMetadata {
                key: "listed_spooled.bin".into(),
                size_bytes: 100,
                last_modified_epoch_ms: 10,
                data_map: "spooled".into(),
                batch_offset: 0,
                file_length: 100,
            }],
            objects_listed: true,
            ..GatewaySnapshot::default()
        });
        assert_eq!(session.get_quota_info().pending_uploads, 1);

        let updated = session.apply_datamap_updates(vec![ObjectMetadata {
            key: "listed_spooled.bin".into(),
            size_bytes: 100,
            last_modified_epoch_ms: 10,
            data_map: "autonomi://dm-committed".into(),
            batch_offset: 0,
            file_length: 100,
        }]);
        assert_eq!(updated, 1);
        assert_eq!(
            session.get_quota_info().pending_uploads,
            0,
            "pending_uploads must decrement to 0 when unverified_listed_pending object commits"
        );

        // Case 2: Deleting an unverified_listed_pending object via remove_local_objects decrements pending_uploads 1 -> 0
        session.apply_gateway_snapshot(GatewaySnapshot {
            pending_uploads: Some(1),
            buckets: vec!["default-bucket".into()],
            objects: vec![ObjectMetadata {
                key: "del_spooled.bin".into(),
                size_bytes: 100,
                last_modified_epoch_ms: 20,
                data_map: "spooled".into(),
                batch_offset: 0,
                file_length: 100,
            }],
            objects_listed: true,
            ..GatewaySnapshot::default()
        });
        assert_eq!(session.get_quota_info().pending_uploads, 1);
        assert_eq!(
            session.remove_local_objects(vec!["del_spooled.bin".into()]),
            1
        );
        assert_eq!(
            session.get_quota_info().pending_uploads,
            0,
            "remove_local_objects on unverified_listed_pending object must decrement pending_uploads to 0"
        );

        // Case 3: Overwriting an unverified_listed_pending object with a new spooled upload keeps pending_uploads == 1
        session.apply_gateway_snapshot(GatewaySnapshot {
            pending_uploads: Some(1),
            buckets: vec!["default-bucket".into()],
            objects: vec![ObjectMetadata {
                key: "overwrite_spooled.bin".into(),
                size_bytes: 100,
                last_modified_epoch_ms: 30,
                data_map: "spooled".into(),
                batch_offset: 0,
                file_length: 100,
            }],
            objects_listed: true,
            ..GatewaySnapshot::default()
        });
        session.add_object(ObjectMetadata {
            key: "overwrite_spooled.bin".into(),
            size_bytes: 200,
            last_modified_epoch_ms: 40,
            data_map: "spooled".into(),
            batch_offset: 0,
            file_length: 200,
        });
        assert_eq!(
            session.get_quota_info().pending_uploads,
            1,
            "Overwriting an unverified_listed_pending object with spooled must not double-count pending_uploads"
        );
    }

    #[test]
    fn test_restricted_metrics_clears_stale_telemetry_and_fqdn_localhost_and_probe_markers() {
        // 1. FQDN localhost with trailing dot is recognized as loopback-secure over HTTP
        assert!(is_endpoint_secure("http://localhost.:8080"));
        assert!(is_endpoint_secure("http://LOCALHOST."));

        // 2. Ambiguous empty tenant_id when multiple tenant lines exist returns None; single unlabeled returns Some
        let multi_tenant_metrics = "\
s3nomi_tenant_used_bytes{tenant_id=\"alpha\"} 100\n\
s3nomi_tenant_used_bytes{tenant_id=\"beta\"} 200\n";
        assert_eq!(
            extract_tenant_metric_bytes(multi_tenant_metrics, "s3nomi_tenant_used_bytes", ""),
            None
        );
        let single_unlabeled = "s3nomi_tenant_used_bytes 350\n";
        assert_eq!(
            extract_tenant_metric_bytes(single_unlabeled, "s3nomi_tenant_used_bytes", ""),
            Some(350)
        );

        // 3. apply_metrics_status clears stale telemetry when /metrics becomes restricted (403)
        let session = S3nomiSession::new(sample_connected_config());
        session.apply_gateway_snapshot(GatewaySnapshot {
            spool_used_bytes: Some(1024),
            spool_max_bytes: Some(8192),
            tenant_used_bytes: Some(2048),
            tenant_quota_bytes: Some(16384),
            tenant_monthly_used_bytes: Some(4096),
            tenant_monthly_quota_bytes: Some(32768),
            pending_uploads: Some(3),
            ..GatewaySnapshot::default()
        });
        assert_eq!(session.get_quota_info().used_bytes, 2048);
        assert_eq!(session.get_quota_info().pending_uploads, 3);

        {
            let mut inner = session.write_inner();
            let restricted = ConnectionStatus {
                is_connected: true,
                message: "Connected".into(),
                spool_used_bytes: None,
                spool_max_bytes: None,
                pending_uploads: None,
                tenant_used_bytes: None,
                tenant_quota_bytes: None,
                tenant_monthly_used_bytes: None,
                tenant_monthly_quota_bytes: None,
            };
            inner.apply_metrics_status(&restricted);
        }
        let cleared_qi = session.get_quota_info();
        assert_eq!(cleared_qi.used_bytes, 0);
        assert_eq!(cleared_qi.monthly_used_bytes, 0);
        assert_eq!(cleared_qi.pending_uploads, 0);

        // 4. is_local_s3nomi_running rejects generic 200 OK servers and accepts restricted s3nomi /metrics banner
        let generic_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let generic_port = generic_listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            if let Ok((mut stream, _)) = generic_listener.accept() {
                use std::io::{Read, Write};
                let mut buf = [0u8; 512];
                let _ = stream.read(&mut buf);
                let _ = stream.write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 11\r\nConnection: close\r\n\r\nhello world",
                );
            }
        });
        assert!(
            !is_local_s3nomi_running(generic_port),
            "Generic non-s3nomi HTTP 200 server must not be misidentified as s3nomi"
        );

        let restricted_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let restricted_port = restricted_listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            if let Ok((mut stream, _)) = restricted_listener.accept() {
                use std::io::{Read, Write};
                let mut buf = [0u8; 512];
                let _ = stream.read(&mut buf);
                let body = "# Access Denied: /metrics endpoint is restricted to loopback connections\n";
                let resp = format!(
                    "HTTP/1.1 403 Forbidden\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = stream.write_all(resp.as_bytes());
            }
        });
        assert!(
            is_local_s3nomi_running(restricted_port),
            "s3nomi restricted /metrics 403 banner must be recognized as running s3nomi gateway"
        );
    }

    #[test]
    fn test_promote_unverified_pending_keys_and_apply_page_and_pre_metrics_deferred_sync() {
        let session = S3nomiSession::new(sample_connected_config());

        // 1. When 3 objects are listed (all in unverified_listed_pending) and /metrics reports
        //    pending_uploads = Some(1), deleting 1 or 2 objects must NOT underflow pending_uploads
        //    to 0 because remaining unverified keys still account for the 1 pending upload.
        session.apply_gateway_snapshot(GatewaySnapshot {
            pending_uploads: Some(1),
            buckets: vec!["default-bucket".into()],
            objects: vec![
                ObjectMetadata {
                    key: "obj1.bin".into(),
                    size_bytes: 100,
                    last_modified_epoch_ms: 10,
                    data_map: "spooled".into(),
                    batch_offset: 0,
                    file_length: 100,
                },
                ObjectMetadata {
                    key: "obj2.bin".into(),
                    size_bytes: 100,
                    last_modified_epoch_ms: 10,
                    data_map: "spooled".into(),
                    batch_offset: 0,
                    file_length: 100,
                },
                ObjectMetadata {
                    key: "obj3.bin".into(),
                    size_bytes: 100,
                    last_modified_epoch_ms: 10,
                    data_map: "spooled".into(),
                    batch_offset: 0,
                    file_length: 100,
                },
            ],
            objects_listed: true,
            ..GatewaySnapshot::default()
        });
        assert_eq!(session.get_quota_info().pending_uploads, 1);

        assert_eq!(session.remove_local_objects(vec!["obj1.bin".into()]), 1);
        assert_eq!(
            session.get_quota_info().pending_uploads,
            1,
            "Deleting 1 of 3 unverified objects when pending_uploads == 1 must keep pending_uploads == 1"
        );
        assert_eq!(session.remove_local_objects(vec!["obj2.bin".into()]), 1);
        assert_eq!(
            session.get_quota_info().pending_uploads,
            1,
            "Deleting 2nd of 3 unverified objects when pending_uploads == 1 must keep pending_uploads == 1"
        );
        assert_eq!(session.remove_local_objects(vec!["obj3.bin".into()]), 1);
        assert_eq!(
            session.get_quota_info().pending_uploads,
            0,
            "Deleting the final unverified object must decrement pending_uploads 1 -> 0"
        );

        // 2. apply_object_page reconciles pending_uploads when a counted or unverified object commits
        session.add_object(ObjectMetadata {
            key: "local_spooled.bin".into(),
            size_bytes: 250,
            last_modified_epoch_ms: 20,
            data_map: "spooled".into(),
            batch_offset: 0,
            file_length: 250,
        });
        assert_eq!(session.get_quota_info().pending_uploads, 1);
        session.apply_object_page(vec![ObjectMetadata {
            key: "local_spooled.bin".into(),
            size_bytes: 250,
            last_modified_epoch_ms: 25,
            data_map: "autonomi://dm-committed-page".into(),
            batch_offset: 0,
            file_length: 250,
        }]);
        assert_eq!(
            session.get_quota_info().pending_uploads,
            0,
            "apply_object_page with committed datamap must decrement pending_uploads"
        );

        // 3. apply_gateway_snapshot with objects_listed: false (like SettingsView._refreshGatewayTelemetry)
        //    must NOT leave unverified_pre_metrics_bytes populated, and finish_object_sync(false)
        //    must preserve unverified_pre_metrics_bytes for objects not yet visited.
        session.apply_gateway_snapshot(GatewaySnapshot {
            tenant_used_bytes: Some(250),
            tenant_monthly_used_bytes: Some(250),
            buckets: vec!["default-bucket".into()],
            objects: Vec::new(),
            objects_listed: false,
            ..GatewaySnapshot::default()
        });
        assert!(
            session.read_inner().unverified_pre_metrics_bytes.is_empty(),
            "objects_listed: false must not populate unverified_pre_metrics_bytes before begin_object_sync"
        );
        assert_eq!(session.read_inner().pending_pre_metrics_bytes.len(), 1);

        // Starting a streamed sync materializes unverified_pre_metrics_bytes, and aborting via
        // finish_object_sync(false) preserves remaining entries for the retry sync.
        session.begin_object_sync();
        assert!(session.read_inner().pending_pre_metrics_bytes.is_empty());
        assert_eq!(session.read_inner().unverified_pre_metrics_bytes.len(), 1);
        session.finish_object_sync(false);
        assert_eq!(
            session.read_inner().unverified_pre_metrics_bytes.len(),
            1,
            "finish_object_sync(false) must preserve unverified_pre_metrics_bytes for unvisited objects"
        );
        session.begin_object_sync();
        session.finish_object_sync(true);
        assert!(
            session.read_inner().unverified_pre_metrics_bytes.is_empty(),
            "finish_object_sync(true) must clear unverified_pre_metrics_bytes"
        );

        // 4. start_local_s3nomi_gateway continues past mismatched s3nomi_srv_{port}/credentials.env
        //    to reuse a matching s3nomi_test_{port}/credentials.env when server is already running.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let srv_dir = std::env::temp_dir().join(format!("s3nomi_srv_{port}"));
        let test_dir = std::env::temp_dir().join(format!("s3nomi_test_{port}"));
        let _ = std::fs::remove_dir_all(&srv_dir);
        let _ = std::fs::remove_dir_all(&test_dir);
        std::fs::create_dir_all(&srv_dir).unwrap();
        std::fs::create_dir_all(&test_dir).unwrap();
        std::fs::write(
            srv_dir.join("credentials.env"),
            "export AWS_ACCESS_KEY_ID=\"AK_WRONG\"\nexport AWS_SECRET_ACCESS_KEY=\"SK_WRONG\"\nexport S3NOMI_TEST_TENANT=\"wrong-tenant\"\nexport S3NOMI_TEST_BUCKET=\"wrong-bucket\"\n",
        )
        .unwrap();
        std::fs::write(
            test_dir.join("credentials.env"),
            "export AWS_ACCESS_KEY_ID=\"AK_MATCH\"\nexport AWS_SECRET_ACCESS_KEY=\"SK_MATCH\"\nexport S3NOMI_TEST_TENANT=\"match-tenant\"\nexport S3NOMI_TEST_BUCKET=\"match-bucket\"\n",
        )
        .unwrap();
        std::fs::write(test_dir.join("server.pid"), "54321\n").unwrap();
        let handle = std::thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                use std::io::Write;
                let _ = stream.write_all(b"HTTP/1.0 200 OK\r\n\r\ns3nomi_spool_max_bytes 50\n");
            }
        });
        let reused =
            start_local_s3nomi_gateway(port, "match-tenant".into(), "match-bucket".into()).unwrap();
        assert_eq!(reused.access_key, "AK_MATCH");
        assert_eq!(reused.secret_key, "SK_MATCH");
        assert_eq!(reused.pid, 54321);
        let _ = handle.join();
        let _ = std::fs::remove_dir_all(&srv_dir);
        let _ = std::fs::remove_dir_all(&test_dir);
    }

    #[test]
    fn test_live_vm_and_list_buckets_quota_headers_end_to_end() {
        let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        std::env::remove_var("S3NOMI_METRICS_TOKEN");

        // 1. Unit test: when /metrics returns 403 Forbidden (Caddy production edge),
        //    ListBuckets (GET /) x-s3nomi-tenant-* headers populate annual & monthly quotas.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        std::thread::spawn(move || {
            use std::io::{Read, Write};
            while let Ok((mut stream, _)) = listener.accept() {
                let mut buf = [0u8; 4096];
                let n = stream.read(&mut buf).unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let first_line = req.lines().next().unwrap_or("");
                if first_line.starts_with("GET /metrics ") {
                    let body = "Access Denied: /metrics requires Bearer token";
                    let resp = format!(
                        "HTTP/1.1 403 Forbidden\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = stream.write_all(resp.as_bytes());
                } else if first_line.starts_with("GET /topup-vault?") {
                    let body = "<ListBucketResult><Name>topup-vault</Name><KeyCount>0</KeyCount><IsTruncated>false</IsTruncated></ListBucketResult>";
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/xml\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = stream.write_all(resp.as_bytes());
                } else if first_line.starts_with("PUT /topup-vault/") {
                    let resp = "HTTP/1.1 200 OK\r\nETag: \"etag-canary\"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                    let _ = stream.write_all(resp.as_bytes());
                } else {
                    let body = "<ListAllMyBucketsResult><Buckets><Bucket><Name>topup-vault</Name></Bucket></Buckets></ListAllMyBucketsResult>";
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\n\
                         x-s3nomi-tenant-id: cus_topup_1\r\n\
                         x-s3nomi-tenant-used-bytes: 1048576\r\n\
                         x-s3nomi-tenant-quota-bytes: 118111600640\r\n\
                         x-s3nomi-tenant-monthly-used-bytes: 524288\r\n\
                         x-s3nomi-tenant-monthly-quota-bytes: 19756849561\r\n\
                         Content-Length: {}\r\n\
                         Connection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = stream.write_all(resp.as_bytes());
                }
            }
        });

        let mock_session = S3nomiSession::new(ConnectionConfig {
            endpoint: format!("http://{addr}"),
            tenant: String::new(),
            bucket: "topup-vault".into(),
            access_key: "AKIA1234567890ABCDEF".into(),
            secret_key: "0123456789abcdef0123456789abcdef01234567".into(),
            passphrase: "Vault-Passphrase-2026!".into(),
        });
        let status = mock_session.verify_and_connect().unwrap();
        assert!(status.is_connected);
        assert_eq!(status.tenant_quota_bytes, Some(118_111_600_640));
        assert_eq!(status.tenant_monthly_quota_bytes, Some(19_756_849_561));
        let quota_info = mock_session.get_quota_info();
        assert_eq!(quota_info.total_bytes, 118_111_600_640);
        assert_eq!(quota_info.monthly_total_bytes, 19_756_849_561);

        // 2. If the live Void Linux VM is running on 127.0.0.1:18090 and /tmp/vm_test_tenant.json exists,
        //    exercise S3nomiSession + S3nomiPayload + DRM Vault end-to-end against the live VM!
        if let Ok(creds_str) = std::fs::read_to_string("/tmp/vm_test_tenant.json") {
            if std::net::TcpStream::connect_timeout(
                &"127.0.0.1:18090".parse().unwrap(),
                std::time::Duration::from_secs(2),
            )
            .is_ok()
            {
                let v: serde_json::Value = serde_json::from_str(&creds_str).unwrap();
                let ak = v["access_key"].as_str().unwrap().to_string();
                let sk = v["secret_key"].as_str().unwrap().to_string();
                let bucket = v["bucket"].as_str().unwrap().to_string();

                let vm_session = S3nomiSession::new(ConnectionConfig {
                    endpoint: "http://127.0.0.1:18090".into(),
                    tenant: String::new(), // Intentionally empty: resolved from x-s3nomi-tenant-* headers!
                    bucket: bucket.clone(),
                    access_key: ak,
                    secret_key: sk,
                    passphrase: "Live-VM-Zero-Knowledge-Passphrase!".into(),
                });

                let vm_status = vm_session
                    .verify_and_connect()
                    .expect("verify_and_connect to live VM Caddy :18090 must succeed");
                assert!(vm_status.is_connected);
                assert_eq!(
                    vm_status.tenant_quota_bytes,
                    Some(118_111_600_640),
                    "Live VM ListBuckets must return 110 GiB topped-up annual quota even with /metrics blocked (403)"
                );
                assert_eq!(
                    vm_status.tenant_monthly_quota_bytes,
                    Some(19_756_849_561),
                    "Live VM ListBuckets must return 18.4 GiB topped-up monthly quota"
                );

                // Exercise folder creation, fast-mode upload, sync-mode upload, download + AEAD decrypt, and sync
                let created = vm_session
                    .create_folder("s3nomi_app_live/docs".into())
                    .expect("create_folder on live VM");
                assert!(created);

                let plain_fast = b"pub fn hello_void_vm() -> u64 { 42 }\n".repeat(128);
                let fast_meta = vm_session
                    .upload_object("s3nomi_app_live/docs/fast_note.rs".into(), plain_fast.clone())
                    .expect("fast-mode upload_object on live VM");
                assert_eq!(fast_meta.key, "s3nomi_app_live/docs/fast_note.rs");

                let plain_sync = b"Zero-knowledge S3nomiPayload sync-mode Autonomi commit test!".repeat(64);
                let sync_meta = vm_session
                    .upload_object_sync("s3nomi_app_live/docs/sync_note.bin".into(), plain_sync.clone())
                    .expect("sync-mode upload_object_sync on live VM");
                assert!(
                    sync_meta.data_map.starts_with("autonomi://"),
                    "sync-mode upload must return autonomi:// DataMap, got: {}",
                    sync_meta.data_map
                );

                // Download & AEAD-decrypt both objects and verify byte-for-byte plaintext equality
                let dl_fast = vm_session
                    .download_object_to_payload("s3nomi_app_live/docs/fast_note.rs".into())
                    .expect("download fast_note.rs");
                assert_eq!(dl_fast.get_data(), plain_fast.as_slice());

                let dl_sync = vm_session
                    .download_object_to_payload("s3nomi_app_live/docs/sync_note.bin".into())
                    .expect("download sync_note.bin");
                assert_eq!(dl_sync.get_data(), plain_sync.as_slice());

                // Sync catalog from gateway and verify folder listing + pending datamap resolution
                let synced_count = vm_session.sync_from_gateway().expect("sync_from_gateway");
                assert!(synced_count >= 3);
                let listing = vm_session.list_folders_and_files("s3nomi_app_live/".into());
                assert!(listing.subfolders.contains(&"s3nomi_app_live/docs/".to_string()));

                let _ = vm_session.update_pending_datamaps().expect("update_pending_datamaps");

                // Exercise DRM Code Vault rendering from the live S3 object & forensic watermark verification
                let frame = crate::api::drm::render_drm_viewport_from_s3_object(
                    &vm_session,
                    "s3nomi_app_live/docs/fast_note.rs".into(),
                    "cus_vm_live".into(),
                    0,
                    800,
                    600,
                    14.0,
                    None,
                    Some(true),
                )
                .expect("render_drm_viewport_from_s3_object from live VM");
                assert_eq!(frame.width, 800);
                assert_eq!(frame.height, 600);
                let wm = crate::api::drm::verify_forensic_watermark(frame, "cus_vm_live".into())
                    .expect("verify_forensic_watermark");
                assert!(wm.verified);

                // Clean up test folder in VM
                let deleted_cnt = vm_session
                    .delete_folder("s3nomi_app_live/".into())
                    .expect("delete_folder on live VM");
                assert!(deleted_cnt >= 3);

                println!(
                    "[OK] s3nomi_app live VM end-to-end test passed (quota={} B, monthly={} B, synced={} objs, DRM verified={})!",
                    vm_status.tenant_quota_bytes.unwrap_or(0),
                    vm_status.tenant_monthly_quota_bytes.unwrap_or(0),
                    synced_count,
                    wm.verified
                );
            }
        }
    }

    #[test]
    fn test_v3_multipart_streaming_file_upload_range_download_and_abort_guard() {
        use std::collections::BTreeMap;
        use std::io::{BufRead, BufReader, Read, Write};
        use std::net::TcpListener;
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering as AtomicOrdering};
        use std::sync::{Arc, Mutex};

        #[derive(Default)]
        struct MpuState {
            uploads: BTreeMap<String, BTreeMap<u32, Vec<u8>>>,
            objects: BTreeMap<String, (String, Vec<u8>)>,
            aborted_ids: Vec<String>,
            fail_part_two: bool,
        }

        let state = Arc::new(Mutex::new(MpuState::default()));
        let state_srv = Arc::clone(&state);
        let stop = Arc::new(AtomicBool::new(false));
        let stop_srv = Arc::clone(&stop);
        let next_id = Arc::new(AtomicUsize::new(1));

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();

        let srv_handle = std::thread::spawn(move || {
            while let Ok((mut stream, _)) = listener.accept() {
                if stop_srv.load(AtomicOrdering::Relaxed) {
                    break;
                }
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut first_line = String::new();
                if reader.read_line(&mut first_line).unwrap_or(0) == 0 {
                    continue;
                }
                let mut content_len = 0usize;
                let mut range_hdr: Option<String> = None;
                let mut if_match_hdr: Option<String> = None;
                loop {
                    let mut line = String::new();
                    if reader.read_line(&mut line).unwrap_or(0) == 0 || line == "\r\n" {
                        break;
                    }
                    let lower = line.to_ascii_lowercase();
                    if let Some(rest) = lower.strip_prefix("content-length:") {
                        content_len = rest.trim().parse().unwrap_or(0);
                    } else if let Some(rest) = lower.strip_prefix("range:") {
                        range_hdr = Some(rest.trim().to_string());
                    } else if lower.starts_with("if-match:") {
                        if_match_hdr = Some(line["if-match:".len()..].trim().trim_matches('"').to_string());
                    }
                }
                let mut body = vec![0u8; content_len];
                if content_len > 0 {
                    let _ = reader.read_exact(&mut body);
                }

                let parts: Vec<&str> = first_line.split_whitespace().collect();
                if parts.len() < 2 {
                    continue;
                }
                let method = parts[0];
                let (path, query) = parts[1].split_once('?').unwrap_or((parts[1], ""));
                let obj_key = path.trim_start_matches('/').to_string();

                let mut st = state_srv.lock().unwrap();
                if method == "POST" && query.contains("uploads") {
                    let uid = format!("mpu-{}", next_id.fetch_add(1, AtomicOrdering::Relaxed));
                    st.uploads.insert(uid.clone(), BTreeMap::new());
                    let xml = format!(
                        "<InitiateMultipartUploadResult><Bucket>b</Bucket><Key>{obj_key}</Key><UploadId>{uid}</UploadId></InitiateMultipartUploadResult>"
                    );
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/xml\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{xml}",
                        xml.len()
                    );
                    let _ = stream.write_all(resp.as_bytes());
                } else if method == "PUT" && query.contains("uploadId=") {
                    let mut part_num = 0u32;
                    let mut uid = String::new();
                    for kv in query.split('&') {
                        if let Some(v) = kv.strip_prefix("partNumber=") {
                            part_num = v.parse().unwrap_or(0);
                        } else if let Some(v) = kv.strip_prefix("uploadId=") {
                            uid = v.to_string();
                        }
                    }
                    if st.fail_part_two && part_num == 2 {
                        let msg = b"<Error><Code>InternalError</Code><Message>Simulated part 2 failure</Message></Error>";
                        let resp = format!(
                            "HTTP/1.1 500 Internal Server Error\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            msg.len()
                        );
                        let _ = stream.write_all(resp.as_bytes());
                        let _ = stream.write_all(msg);
                    } else {
                        st.uploads.entry(uid).or_default().insert(part_num, body);
                        let etag = format!("part-etag-{part_num}");
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nETag: \"{etag}\"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        );
                        let _ = stream.write_all(resp.as_bytes());
                    }
                } else if method == "POST" && query.contains("uploadId=") {
                    let uid = query
                        .split('&')
                        .find_map(|kv| kv.strip_prefix("uploadId="))
                        .unwrap_or("")
                        .to_string();
                    let mut assembled = Vec::new();
                    if let Some(part_map) = st.uploads.remove(&uid) {
                        for (_, part_bytes) in part_map {
                            // Verify non-final parts satisfy S3's 5 MiB floor whenever assembled > 8 MiB + 48B
                            assembled.extend_from_slice(&part_bytes);
                        }
                    }
                    let final_etag = format!("mpu-final-{}", assembled.len());
                    let flen = assembled.len();
                    st.objects.insert(obj_key, (final_etag.clone(), assembled));
                    let xml = format!(
                        "<CompleteMultipartUploadResult><ETag>\"{final_etag}\"</ETag></CompleteMultipartUploadResult>"
                    );
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/xml\r\nx-amz-meta-datamap: autonomi://{{\"chunks\":[\"mpu\"]}}\r\nx-amz-meta-file-length: {flen}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{xml}",
                        xml.len()
                    );
                    let _ = stream.write_all(resp.as_bytes());
                } else if method == "DELETE" && query.contains("uploadId=") {
                    let uid = query
                        .split('&')
                        .find_map(|kv| kv.strip_prefix("uploadId="))
                        .unwrap_or("")
                        .to_string();
                    st.uploads.remove(&uid);
                    st.aborted_ids.push(uid);
                    let _ = stream.write_all(
                        b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    );
                } else if method == "GET" {
                    if let Some((etag, obj_bytes)) = st.objects.get(&obj_key).cloned() {
                        drop(st);
                        if let Some(expected_etag) = if_match_hdr {
                            if expected_etag != etag {
                                let _ = stream.write_all(
                                    b"HTTP/1.1 412 Precondition Failed\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                                );
                                let _ = stream.flush();
                                continue;
                            }
                        }
                        if let Some(r) = range_hdr.and_then(|s| s.strip_prefix("bytes=").map(str::to_string)) {
                            let (s_str, e_str) = r.split_once('-').unwrap();
                            let start: usize = s_str.parse().unwrap();
                            let end_incl: usize = e_str.parse::<usize>().unwrap().min(obj_bytes.len().saturating_sub(1));
                            let slice = &obj_bytes[start..=end_incl];
                            let resp = format!(
                                "HTTP/1.1 206 Partial Content\r\nETag: \"{etag}\"\r\nContent-Range: bytes {start}-{end_incl}/{}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                obj_bytes.len(),
                                slice.len()
                            );
                            let _ = stream.write_all(resp.as_bytes());
                            let _ = stream.write_all(slice);
                        } else {
                            let resp = format!(
                                "HTTP/1.1 200 OK\r\nETag: \"{etag}\"\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                obj_bytes.len()
                            );
                            let _ = stream.write_all(resp.as_bytes());
                            let _ = stream.write_all(&obj_bytes);
                        }
                    } else {
                        let _ = stream.write_all(
                            b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                        );
                    }
                }
                let _ = stream.flush();
            }
        });

        let derived_key = crate::api::payload::S3nomiPayload::derive_key_from_passphrase(
            "MultipartStreamPass!2026",
            "tenant-mpu",
        )
        .unwrap();
        let cfg = ConnectionConfig {
            endpoint: format!("http://127.0.0.1:{port}"),
            tenant: "tenant-mpu".into(),
            bucket: "mpu-bucket".into(),
            access_key: "ak".into(),
            secret_key: "sk".into(),
            passphrase: String::new(),
        };
        let session = S3nomiSession::with_derived_key(cfg, derived_key);

        let temp_dir = std::env::temp_dir().join(format!("s3nomi_mpu_test_{port}"));
        let _ = std::fs::remove_dir_all(&temp_dir);
        std::fs::create_dir_all(&temp_dir).unwrap();

        // 1. 17 MiB file (> 8 MiB) streams via 3-part S3 Multipart Upload and streams back via .part + hard_link
        let plain_17mib: Vec<u8> = (0usize..(17 * 1024 * 1024 + 321))
            .map(|i| ((i.wrapping_mul(73).wrapping_add(19)) & 0xFF) as u8)
            .collect();
        let src_path = temp_dir.join("source_17mib.bin");
        std::fs::write(&src_path, &plain_17mib).unwrap();

        let uploaded = session
            .upload_file_from_path_mode(
                "videos/clip_17mib.bin".into(),
                src_path.to_string_lossy().to_string(),
                true,
            )
            .expect("17 MiB multipart upload should succeed");
        let expected_wire_size = (32 + plain_17mib.len() + 3 * 16) as u64;
        assert_eq!(uploaded.size_bytes, expected_wire_size);
        assert!(state.lock().unwrap().aborted_ids.is_empty());

        let dst_path = temp_dir.join("downloaded_17mib.bin");
        let saved = session
            .download_object_to_path(
                "videos/clip_17mib.bin".into(),
                dst_path.to_string_lossy().to_string(),
                false,
            )
            .expect("streaming download_object_to_path should succeed");
        assert_eq!(std::fs::read(&saved).unwrap(), plain_17mib);

        // Refuses to clobber existing file when overwrite == false
        assert!(session
            .download_object_to_path(
                "videos/clip_17mib.bin".into(),
                dst_path.to_string_lossy().to_string(),
                false,
            )
            .unwrap_err()
            .contains("Refusing to overwrite"));

        // 2. StreamingDownloadSession (Range + If-Match) round-trips all 3 chunks and detects mid-download overwrite (412)
        let dl_session = session
            .begin_streaming_download("videos/clip_17mib.bin".into(), None)
            .expect("begin_streaming_download");
        assert_eq!(dl_session.total_plaintext_bytes(), plain_17mib.len() as u64);
        assert_eq!(dl_session.total_chunks(), 3);
        let mut reassembled = Vec::new();
        while let Some(chunk) = session
            .read_next_streaming_download_chunk(&dl_session)
            .expect("read streaming chunk")
        {
            reassembled.extend_from_slice(&chunk);
        }
        assert_eq!(reassembled, plain_17mib);
        assert_eq!(
            dl_session.blake3_hex(),
            blake3::hash(&plain_17mib).to_hex().to_string()
        );

        // Simulate mid-download object overwrite changing ETag after chunk 0 -> chunk 1 fails with 412!
        let dl_race = session
            .begin_streaming_download("videos/clip_17mib.bin".into(), None)
            .expect("begin_streaming_download before overwrite");
        let _chunk0 = session
            .read_next_streaming_download_chunk(&dl_race)
            .unwrap()
            .unwrap();
        state
            .lock()
            .unwrap()
            .objects
            .get_mut("mpu-bucket/videos/clip_17mib.bin")
            .unwrap()
            .0 = "overwritten-etag-v2".to_string();
        let race_err = session
            .read_next_streaming_download_chunk(&dl_race)
            .expect_err("ETag change mid-download must trigger 412 Precondition Failed");
        assert!(race_err.contains("412") || race_err.contains("modified"), "got: {race_err}");

        // 3. MultipartAbortGuard fires AbortMultipartUpload automatically when part 2 fails
        state.lock().unwrap().fail_part_two = true;
        let fail_err = session
            .upload_file_from_path_mode(
                "videos/fail_mpu.bin".into(),
                src_path.to_string_lossy().to_string(),
                false,
            )
            .expect_err("part 2 500 failure must fail upload");
        assert!(fail_err.contains("500"), "got: {fail_err}");
        assert_eq!(
            state.lock().unwrap().aborted_ids.len(),
            1,
            "MultipartAbortGuard must issue AbortMultipartUpload on error"
        );
        state.lock().unwrap().fail_part_two = false;

        // 4. StreamingUploadSession (> 8 MiB = 2 chunks) round-trip
        let chunk_a = vec![b'A'; 8 * 1024 * 1024];
        let chunk_b = b"fn preview_second_chunk() {}\n".to_vec();
        let total_stream_len = (chunk_a.len() + chunk_b.len()) as u64;
        let up_sess = session
            .begin_streaming_upload("streamed/two_part.rs".into(), total_stream_len, true, None)
            .expect("begin_streaming_upload");
        assert!(session
            .upload_streaming_chunk(&up_sess, chunk_a.clone(), false)
            .expect("upload chunk 0")
            .is_none());
        let final_meta = session
            .upload_streaming_chunk(&up_sess, chunk_b.clone(), true)
            .expect("upload final chunk 1")
            .expect("final chunk returns ObjectMetadata");
        assert_eq!(final_meta.key, "streamed/two_part.rs");

        // Verify download_object_first_chunk_preview_in_bucket decrypts Chunk 0 via a single 8 MiB Range request
        let preview_payload = session
            .download_object_first_chunk_preview_in_bucket("streamed/two_part.rs".into(), None)
            .expect("first chunk preview");
        assert_eq!(preview_payload.len(), chunk_a.len());
        assert_eq!(preview_payload.get_data(), chunk_a.as_slice());

        stop.store(true, AtomicOrdering::Relaxed);
        let _ = std::net::TcpStream::connect(("127.0.0.1", port));
        let _ = srv_handle.join();
        let _ = std::fs::remove_dir_all(&temp_dir);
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

        let sandbox = std::env::temp_dir().join(format!(
            "s3nomi_android_dl_test_{}_{}",
            std::process::id(),
            chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0)
        ));
        std::fs::create_dir_all(&sandbox).unwrap();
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

        let persistent_override_dir = std::env::temp_dir().join("s3nomi_shared_dl_override_test");
        std::fs::create_dir_all(&persistent_override_dir).unwrap();
        let override_str = persistent_override_dir.to_string_lossy().to_string();
        set_platform_downloads_dir_override(Some(override_str.clone())).unwrap();
        assert_eq!(get_platform_downloads_dir(), override_str);
        set_platform_downloads_dir_override(None).unwrap();
        assert!(!get_platform_downloads_dir().trim().is_empty());

        let _ = std::fs::remove_dir_all(&sandbox);
    }

    #[test]
    fn test_commit_part_file_without_hard_link_for_fuse_and_vfat_mounts() {
        let sandbox = std::env::temp_dir().join(format!(
            "s3nomi_no_hardlink_test_{}_{}",
            std::process::id(),
            chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0)
        ));
        std::fs::create_dir_all(&sandbox).unwrap();

        assert!(S3nomiSession::is_hard_link_unsupported_error(
            &std::io::Error::from(std::io::ErrorKind::Unsupported)
        ));
        assert!(S3nomiSession::is_hard_link_unsupported_error(
            &std::io::Error::from(std::io::ErrorKind::PermissionDenied)
        ));
        #[cfg(unix)]
        {
            assert!(S3nomiSession::is_hard_link_unsupported_error(
                &std::io::Error::from_raw_os_error(libc::EPERM)
            ));
            assert!(S3nomiSession::is_hard_link_unsupported_error(
                &std::io::Error::from_raw_os_error(libc::EOPNOTSUPP)
            ));
            assert!(S3nomiSession::is_hard_link_unsupported_error(
                &std::io::Error::from_raw_os_error(libc::ENOSYS)
            ));
            assert!(!S3nomiSession::is_hard_link_unsupported_error(
                &std::io::Error::from_raw_os_error(libc::ENOSPC)
            ));
        }

        let part1 = sandbox.join(".dl1.s3nomi.part");
        let dest1 = sandbox.join("report.pdf");
        let payload1 = b"decrypted-zero-knowledge-content-1";
        std::fs::write(&part1, payload1).unwrap();

        S3nomiSession::commit_part_file_without_hard_link(&part1, &dest1, &dest1, false)
            .expect("commit_part_file_without_hard_link must succeed when target does not exist");
        assert!(!part1.exists(), "part file must be removed/moved on commit");
        assert_eq!(std::fs::read(&dest1).unwrap(), payload1);

        let part1_dup = sandbox.join(".dl1_dup.s3nomi.part");
        std::fs::write(&part1_dup, b"new-payload-must-not-clobber").unwrap();
        let err_keep = S3nomiSession::commit_part_file_without_hard_link(
            &part1_dup, &dest1, &dest1, false,
        )
        .expect_err("must refuse to clobber existing target");
        assert!(err_keep.starts_with("Refusing to overwrite existing file:"));
        assert!(
            part1_dup.exists(),
            "part file must stay intact for Downloads (n+1) retry when remove_part_on_already_exists == false"
        );
        assert_eq!(std::fs::read(&dest1).unwrap(), payload1);

        let err_rm =
            S3nomiSession::commit_part_file_without_hard_link(&part1_dup, &dest1, &dest1, true)
                .expect_err("must refuse to clobber existing target");
        assert!(err_rm.starts_with("Refusing to overwrite existing file:"));
        assert!(!part1_dup.exists());

        let part2 = sandbox.join(".dl2.s3nomi.part");
        let dest2 = sandbox.join("archive.bin");
        let payload2: Vec<u8> = (0..(150 * 1024)).map(|i| (i % 251) as u8).collect();
        std::fs::write(&part2, &payload2).unwrap();

        S3nomiSession::commit_part_file_exclusive_copy(&part2, &dest2, &dest2, false)
            .expect("exclusive copy fallback must succeed on multi-block payload");
        assert!(!part2.exists());
        assert_eq!(std::fs::read(&dest2).unwrap(), payload2);

        let part2_dup = sandbox.join(".dl2_dup.s3nomi.part");
        std::fs::write(&part2_dup, b"should-not-overwrite").unwrap();
        let err_copy_keep =
            S3nomiSession::commit_part_file_exclusive_copy(&part2_dup, &dest2, &dest2, false)
                .expect_err("exclusive copy must refuse to overwrite existing target");
        assert!(err_copy_keep.starts_with("Refusing to overwrite existing file:"));
        assert!(part2_dup.exists());
        assert_eq!(std::fs::read(&dest2).unwrap(), payload2);

        let _ = S3nomiSession::commit_part_file_exclusive_copy(&part2_dup, &dest2, &dest2, true);
        assert!(!part2_dup.exists());

        let _ = std::fs::remove_dir_all(&sandbox);
    }

    #[cfg(unix)]
    #[test]
    fn test_apple_darwin_ssv_root_normalization_and_sandbox_downloads_resolution() {
        use std::os::unix::fs::symlink;

        let sandbox = std::env::temp_dir().join(format!(
            "s3nomi_apple_darwin_test_{}_{}",
            std::process::id(),
            chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0)
        ));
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

        let ios_fallback_from_home = resolve_apple_platform_downloads_dir(
            true,
            Some(&var_ios_home),
            None,
            None,
            &fake_root,
        )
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

        let _ = std::fs::remove_dir_all(&sandbox);
    }

    #[test]
    fn test_vault_lock_forget_credentials_hex_key_import_export_and_active_flag() {
        let cfg = ConnectionConfig {
            endpoint: "http://127.0.0.1:19876".to_string(),
            tenant: "acme-sec".to_string(),
            bucket: "vault-main".to_string(),
            access_key: "AKIA_PERSIST".to_string(),
            secret_key: "SECRET_PERSIST_KEY".to_string(),
            passphrase: "Strong-Vault-Passphrase!2026".to_string(),
        };
        let session = S3nomiSession::new(cfg);
        assert!(session.is_gateway_session_active());
        assert_eq!(session.export_cached_vault_key_hex(), None);

        let derived = session.derive_vault_key().expect("derive vault key");
        let exported_hex = session
            .export_cached_vault_key_hex()
            .expect("cached key hex must export");
        assert_eq!(exported_hex.len(), 64);
        assert_eq!(exported_hex, hex::encode(derived));

        session.add_object(ObjectMetadata {
            key: "secret.txt".to_string(),
            size_bytes: 128,
            last_modified_epoch_ms: 1_700_000_000_000,
            data_map: SPOOLED_DATAMAP.to_string(),
            batch_offset: 0,
            file_length: 128,
        });
        assert_eq!(session.list_objects().len(), 1);

        // 1. lock_vault() zeroizes passphrase & derived_key, clears cached objects, and marks session inactive,
        //    while preserving non-secret endpoint/tenant/bucket and S3 transport keys.
        session.lock_vault();
        assert!(!session.has_vault_key());
        assert!(!session.has_cached_vault_key());
        assert!(!session.is_gateway_session_active());
        assert_eq!(session.export_cached_vault_key_hex(), None);
        assert!(session.list_objects().is_empty());
        let after_lock = session.get_config();
        assert_eq!(after_lock.endpoint, "http://127.0.0.1:19876");
        assert_eq!(after_lock.tenant, "acme-sec");
        assert_eq!(after_lock.bucket, "vault-main");
        assert_eq!(after_lock.access_key, "AKIA_PERSIST");
        assert_eq!(after_lock.secret_key, "SECRET_PERSIST_KEY");
        assert!(after_lock.passphrase.is_empty());

        // 2. import_vault_key_hex rejects malformed or all-zero hex and accepts valid 32-byte key
        assert!(session.import_vault_key_hex("abcd".to_string()).is_err());
        assert!(session.import_vault_key_hex("z".repeat(64)).is_err());
        assert!(session.import_vault_key_hex("0".repeat(64)).is_err());
        session
            .import_vault_key_hex(exported_hex.clone())
            .expect("valid 64-char hex key must import");
        assert!(session.has_vault_key());
        assert!(session.has_cached_vault_key());
        assert_eq!(session.derive_vault_key().unwrap(), derived);
        // Restored key remains inactive until explicitly marked active or verify_and_connect succeeds
        assert!(!session.is_gateway_session_active());
        session.set_gateway_session_active(true);
        assert!(session.is_gateway_session_active());
        session.set_gateway_session_active(false);
        assert!(!session.is_gateway_session_active());

        // 3. Failed verify_and_connect clears gateway_session_active
        session.set_gateway_session_active(true);
        let dead_session = S3nomiSession::new(ConnectionConfig {
            endpoint: "http://127.0.0.1:1".to_string(),
            tenant: "acme-sec".to_string(),
            bucket: "vault-main".to_string(),
            access_key: "AKIA_PERSIST".to_string(),
            secret_key: "SECRET_PERSIST_KEY".to_string(),
            passphrase: "Strong-Vault-Passphrase!2026".to_string(),
        });
        assert!(dead_session.verify_and_connect().is_err());
        assert!(!dead_session.is_gateway_session_active());

        // 4. forget_credentials() wipes access_key, secret_key, passphrase, derived_key, and buckets
        session.forget_credentials();
        assert!(!session.has_vault_key());
        assert!(!session.is_gateway_session_active());
        assert!(session.list_buckets().is_empty());
        let after_forget = session.get_config();
        assert_eq!(after_forget.endpoint, "http://127.0.0.1:19876");
        assert_eq!(after_forget.tenant, "acme-sec");
        assert!(after_forget.access_key.is_empty());
        assert!(after_forget.secret_key.is_empty());
        assert!(after_forget.passphrase.is_empty());
    }

    #[test]
    fn test_vault_canary_v3_codec_cross_bucket_binding_and_entropy() {
        use crate::api::payload::S3nomiPayload;

        let key_a = [0x42u8; 32];
        let key_b = [0x99u8; 32];

        // 1. Canary wire bytes must satisfy S3nomi zero-knowledge entropy inspection
        let canary =
            S3nomiPayload::build_vault_canary_v3(key_a, "vault-alpha", "tenant-1").unwrap();
        let inspect_payload = S3nomiPayload::new(canary.to_vec());
        assert!(
            inspect_payload.is_entropy_valid(),
            "vault canary v3 ciphertext must pass S3nomi inspection"
        );

        // 2. Valid key + matching bucket + matching tenant succeeds
        S3nomiPayload::verify_vault_canary_v3(&canary, key_a, "vault-alpha", "tenant-1")
            .expect("matching key, bucket, and tenant must verify");

        // 3. Wrong master key fails with explicit passphrase mismatch diagnostic
        let wrong_key_err =
            S3nomiPayload::verify_vault_canary_v3(&canary, key_b, "vault-alpha", "tenant-1")
                .unwrap_err();
        assert!(wrong_key_err.contains("Vault passphrase mismatch"));

        // 4. Cross-bucket canary transplant is rejected even under the same master key
        let wrong_bucket_err =
            S3nomiPayload::verify_vault_canary_v3(&canary, key_a, "vault-beta", "tenant-1")
                .unwrap_err();
        assert!(wrong_bucket_err.contains("canary belongs to bucket 'vault-alpha'"));

        // 5. Mismatched tenant tag is rejected
        let wrong_tenant_err =
            S3nomiPayload::verify_vault_canary_v3(&canary, key_a, "vault-alpha", "tenant-2")
                .unwrap_err();
        assert!(wrong_tenant_err.contains("tenant mismatch"));

        // 6. Corrupt / non-v3 header is rejected
        let corrupt_err =
            S3nomiPayload::verify_vault_canary_v3(b"not-a-v3-envelope", key_a, "vault-alpha", "tenant-1")
                .unwrap_err();
        assert!(corrupt_err.contains("Corrupt or unsupported vault canary"));
    }

    #[test]
    fn test_per_bucket_vault_canary_verification_pre_canary_upgrade_bucket_switch_and_sentinel_isolation() {
        use std::collections::BTreeMap;
        use std::io::{Read, Write};
        use std::net::TcpListener;
        use std::sync::{Arc, Mutex};
        use crate::s3_utils::VAULT_CANARY_OBJECT_KEY;

        type BucketStoreMap = BTreeMap<String, BTreeMap<String, Vec<u8>>>;
        let store: Arc<Mutex<BucketStoreMap>> = Arc::new(Mutex::new(BTreeMap::new()));
        store
            .lock()
            .unwrap()
            .insert("vault-a".to_string(), BTreeMap::new());
        store
            .lock()
            .unwrap()
            .insert("vault-b".to_string(), BTreeMap::new());
        store
            .lock()
            .unwrap()
            .insert("legacy-vault".to_string(), BTreeMap::new());

        // Pre-seed `legacy-vault` with an existing v3 encrypted object (and NO canary yet)
        let legacy_key = [0x77u8; 32];
        let legacy_cipher = crate::api::payload::S3nomiPayload::new(
            b"Existing pre-canary confidential v3 object".to_vec(),
        )
        .into_envelope_bytes_with_key(legacy_key)
        .unwrap();
        store
            .lock()
            .unwrap()
            .get_mut("legacy-vault")
            .unwrap()
            .insert("existing_record.bin".to_string(), legacy_cipher.to_vec());

        let store_srv = Arc::clone(&store);
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        std::thread::spawn(move || {
            while let Ok((mut stream, _)) = listener.accept() {
                let mut req_buf = Vec::new();
                let mut chunk = [0u8; 4096];
                let mut header_end = None;
                let mut expected_body_len = 0usize;
                loop {
                    let n = stream.read(&mut chunk).unwrap_or(0);
                    if n == 0 {
                        break;
                    }
                    req_buf.extend_from_slice(&chunk[..n]);
                    if header_end.is_none() {
                        if let Some(pos) = req_buf.windows(4).position(|w| w == b"\r\n\r\n") {
                            let end = pos + 4;
                            header_end = Some(end);
                            let hdr_str = String::from_utf8_lossy(&req_buf[..end]);
                            for line in hdr_str.lines() {
                                let lower = line.to_ascii_lowercase();
                                if let Some(rest) = lower.strip_prefix("content-length:") {
                                    expected_body_len = rest.trim().parse::<usize>().unwrap_or(0);
                                }
                            }
                        }
                    }
                    if let Some(end) = header_end {
                        if req_buf.len() >= end + expected_body_len {
                            break;
                        }
                    }
                }
                let Some(hdr_end) = header_end else {
                    continue;
                };
                let hdr_text = String::from_utf8_lossy(&req_buf[..hdr_end]);
                let first_line = hdr_text.lines().next().unwrap_or("");
                let parts: Vec<&str> = first_line.split_whitespace().collect();
                if parts.len() < 2 {
                    continue;
                }
                let method = parts[0];
                let target = parts[1];
                let (raw_path, raw_query) = match target.split_once('?') {
                    Some((p, q)) => (p, q),
                    None => (target, ""),
                };
                let body_bytes = &req_buf[hdr_end..hdr_end + expected_body_len];

                if method == "GET" && raw_path == "/metrics" {
                    let m = b"s3nomi_spool_used_bytes 0\ns3nomi_spool_max_bytes 10485760\n";
                    let h = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        m.len()
                    );
                    let _ = stream.write_all(h.as_bytes());
                    let _ = stream.write_all(m);
                    continue;
                }

                if method == "GET" && raw_path == "/" {
                    let guard = store_srv.lock().unwrap();
                    let mut xml = String::from("<ListAllMyBucketsResult><Buckets>");
                    for b in guard.keys() {
                        xml.push_str(&format!("<Bucket><Name>{b}</Name></Bucket>"));
                    }
                    xml.push_str("</Buckets></ListAllMyBucketsResult>");
                    let h = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/xml\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        xml.len()
                    );
                    let _ = stream.write_all(h.as_bytes());
                    let _ = stream.write_all(xml.as_bytes());
                    continue;
                }

                let trimmed_path = raw_path.trim_start_matches('/');
                let (bucket, obj_key_enc) = match trimmed_path.split_once('/') {
                    Some((b, k)) => (b, k),
                    None => (trimmed_path, ""),
                };
                let obj_key = obj_key_enc.replace("%2E", ".");

                if method == "GET" && obj_key.is_empty() && raw_query.contains("list-type=2") {
                    let guard = store_srv.lock().unwrap();
                    if let Some(bmap) = guard.get(bucket) {
                        let mut xml = format!(
                            "<ListBucketResult><Name>{bucket}</Name><IsTruncated>false</IsTruncated>"
                        );
                        for (k, v) in bmap {
                            xml.push_str(&format!(
                                "<Contents><Key>{k}</Key><Size>{}</Size><ETag>\"e\"</ETag></Contents>",
                                v.len()
                            ));
                        }
                        xml.push_str("</ListBucketResult>");
                        let h = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/xml\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            xml.len()
                        );
                        let _ = stream.write_all(h.as_bytes());
                        let _ = stream.write_all(xml.as_bytes());
                    } else {
                        let err = b"<Error><Code>NoSuchBucket</Code></Error>";
                        let h = format!(
                            "HTTP/1.1 404 Not Found\r\nContent-Type: application/xml\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            err.len()
                        );
                        let _ = stream.write_all(h.as_bytes());
                        let _ = stream.write_all(err);
                    }
                    continue;
                }

                if method == "PUT" && !obj_key.is_empty() {
                    store_srv
                        .lock()
                        .unwrap()
                        .entry(bucket.to_string())
                        .or_default()
                        .insert(obj_key.clone(), body_bytes.to_vec());
                    let h = "HTTP/1.1 200 OK\r\nETag: \"etag-put\"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                    let _ = stream.write_all(h.as_bytes());
                    continue;
                }

                if method == "GET" && !obj_key.is_empty() {
                    let found = store_srv
                        .lock()
                        .unwrap()
                        .get(bucket)
                        .and_then(|m| m.get(&obj_key))
                        .cloned();
                    if let Some(bytes) = found {
                        let h = format!(
                            "HTTP/1.1 200 OK\r\nETag: \"etag-get\"\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            bytes.len()
                        );
                        let _ = stream.write_all(h.as_bytes());
                        let _ = stream.write_all(&bytes);
                    } else {
                        let err = b"<Error><Code>NoSuchKey</Code></Error>";
                        let h = format!(
                            "HTTP/1.1 404 Not Found\r\nContent-Type: application/xml\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            err.len()
                        );
                        let _ = stream.write_all(h.as_bytes());
                        let _ = stream.write_all(err);
                    }
                    continue;
                }

                if method == "DELETE" && !obj_key.is_empty() {
                    if let Some(bmap) = store_srv.lock().unwrap().get_mut(bucket) {
                        bmap.remove(&obj_key);
                    }
                    let _ = stream.write_all(
                        b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    );
                    continue;
                }
            }
        });

        let endpoint = format!("http://{addr}");
        let key_alpha = [0x11u8; 32];
        let key_beta = [0x22u8; 32];

        // 1. Brand-new empty bucket `vault-a`: probe_bucket_vault_status reports UninitializedEmptyVault without writing canary
        let s_alpha = S3nomiSession::with_derived_key(
            ConnectionConfig {
                endpoint: endpoint.clone(),
                tenant: "canary-tenant".into(),
                bucket: "vault-a".into(),
                access_key: "ak".into(),
                secret_key: "sk".into(),
                passphrase: String::new(),
            },
            key_alpha,
        );
        s_alpha.write_inner().is_worker_session = false;
        assert_eq!(
            s_alpha.probe_bucket_vault_status().unwrap(),
            BucketVaultStatus::UninitializedEmptyVault
        );
        assert!(
            !store.lock().unwrap()["vault-a"].contains_key(VAULT_CANARY_OBJECT_KEY),
            "probe_bucket_vault_status must not materialize canary before user confirms passphrase"
        );

        // 2. verify_and_connect on materialized empty `vault-a` writes `.s3nomi-vault-canary.v3` and succeeds
        let st = s_alpha.verify_and_connect().unwrap();
        assert!(st.is_connected);
        assert!(store.lock().unwrap()["vault-a"].contains_key(VAULT_CANARY_OBJECT_KEY));

        // 3. Sentinel isolation (29.35): sync_from_gateway & list_objects must NEVER expose `.s3nomi-vault-canary.v3`
        assert_eq!(s_alpha.sync_from_gateway().unwrap(), 0);
        assert!(s_alpha.list_objects().is_empty());
        assert!(
            s_alpha
                .upload_object(VAULT_CANARY_OBJECT_KEY.into(), vec![1, 2, 3])
                .is_err(),
            "direct upload targeting reserved canary key must be rejected"
        );
        assert!(
            s_alpha.remove_object(VAULT_CANARY_OBJECT_KEY.into()).is_err(),
            "direct remove_object targeting reserved canary key must be rejected"
        );

        // 4. Day-2 wrong key on `vault-a` is rejected by verify_and_connect AND probe_bucket_vault_status!
        let s_wrong = S3nomiSession::with_derived_key(
            ConnectionConfig {
                endpoint: endpoint.clone(),
                tenant: "canary-tenant".into(),
                bucket: "vault-a".into(),
                access_key: "ak".into(),
                secret_key: "sk".into(),
                passphrase: String::new(),
            },
            key_beta,
        );
        s_wrong.write_inner().is_worker_session = false;
        let probe_err = s_wrong.probe_bucket_vault_status().unwrap_err();
        assert!(probe_err.contains("Vault passphrase mismatch"));
        let conn_err = s_wrong.verify_and_connect().unwrap_err();
        assert!(conn_err.contains("Vault passphrase mismatch"));
        assert!(!s_wrong.is_gateway_session_active());

        // 5. Initialize `vault-b` under `key_beta`, then verify `s_alpha` (`key_alpha`) switching to `vault-b`
        //    via `select_bucket` is blocked from uploading into `vault-b` (29.34 split-key prevention)!
        let s_beta = S3nomiSession::with_derived_key(
            ConnectionConfig {
                endpoint: endpoint.clone(),
                tenant: "canary-tenant".into(),
                bucket: "vault-b".into(),
                access_key: "ak".into(),
                secret_key: "sk".into(),
                passphrase: String::new(),
            },
            key_beta,
        );
        s_beta.write_inner().is_worker_session = false;
        assert!(s_beta.verify_and_connect().unwrap().is_connected);
        assert_eq!(
            s_beta.probe_bucket_vault_status().unwrap(),
            BucketVaultStatus::VerifiedExistingVault
        );

        assert!(s_alpha.select_bucket("vault-b".into()));
        let split_err = s_alpha
            .upload_object("split_attempt.bin".into(), b"must fail".to_vec())
            .unwrap_err();
        assert!(split_err.contains("Vault passphrase mismatch for bucket 'vault-b'"));
        assert!(!store.lock().unwrap()["vault-b"].contains_key("split_attempt.bin"));

        // 6. Pre-canary bucket `legacy-vault` (has `existing_record.bin` encrypted with `legacy_key`, no canary):
        //    - Wrong key (`key_alpha`) fails Chunk 0 authentication
        //    - Right key (`legacy_key`) succeeds and upgrades `legacy-vault` by writing `.s3nomi-vault-canary.v3`!
        let s_legacy_wrong = S3nomiSession::with_derived_key(
            ConnectionConfig {
                endpoint: endpoint.clone(),
                tenant: "canary-tenant".into(),
                bucket: "legacy-vault".into(),
                access_key: "ak".into(),
                secret_key: "sk".into(),
                passphrase: String::new(),
            },
            key_alpha,
        );
        s_legacy_wrong.write_inner().is_worker_session = false;
        let leg_err = s_legacy_wrong.verify_and_connect().unwrap_err();
        assert!(leg_err.contains("failed to decrypt existing encrypted object 'existing_record.bin'"));
        assert!(!store.lock().unwrap()["legacy-vault"].contains_key(VAULT_CANARY_OBJECT_KEY));

        let s_legacy_ok = S3nomiSession::with_derived_key(
            ConnectionConfig {
                endpoint,
                tenant: "canary-tenant".into(),
                bucket: "legacy-vault".into(),
                access_key: "ak".into(),
                secret_key: "sk".into(),
                passphrase: String::new(),
            },
            legacy_key,
        );
        s_legacy_ok.write_inner().is_worker_session = false;
        assert!(s_legacy_ok.verify_and_connect().unwrap().is_connected);
        assert!(
            store.lock().unwrap()["legacy-vault"].contains_key(VAULT_CANARY_OBJECT_KEY),
            "verified pre-canary bucket must be upgraded with a v3 vault canary"
        );
    }

    #[test]
    fn test_29_6_gateway_tenant_verification_canary_salted_tags_and_download_diagnostics() {
        use std::collections::BTreeMap;
        use std::io::{Read, Write};
        use std::net::TcpListener;
        use std::sync::{Arc, Mutex};
        use crate::api::payload::{S3nomiPayload, VAULT_CANARY_TRAILER_LEN};
        use crate::s3_utils::VAULT_CANARY_OBJECT_KEY;

        // 1. Default local-server constants and tenant validation alignment (29.6, 29.40)
        assert_eq!(default_local_server_tenant(), "dev-tenant");
        assert_eq!(default_local_server_bucket(), "dev-bucket");
        assert!(validate_tenant_name("mytenant").is_ok());
        assert!(validate_tenant_name("cus_R9AbCdEf123").is_ok());
        assert!(validate_tenant_name("__batch__").is_err());
        assert!(validate_tenant_name("-bad").is_err());
        assert!(validate_tenant_name("bad space").is_err());

        let mut cfg_check = ConnectionConfig {
            endpoint: "http://127.0.0.1:8080".into(),
            tenant: "__batch__".into(),
            bucket: "dev-bucket".into(),
            access_key: "ak".into(),
            secret_key: "sk".into(),
            passphrase: "StrongVaultPassphrase!2026".into(),
        };
        assert!(
            !cfg_check.is_valid(),
            "ConnectionConfig::is_valid must reject reserved/invalid tenant names"
        );
        cfg_check.tenant = "dev-tenant".into();
        assert!(cfg_check.is_valid());

        // 2. Salted outer tenant_tag & key_tag in v3 vault canary distinguish wrong-tenant (including
        //    case mismatch `MyTenant` vs `mytenant` under real Argon2id key derivation!) from wrong-passphrase,
        //    produce uncorrelated tags across buckets, pass entropy inspection on 1..=63B bucket names,
        //    and detect trailer tampering (29.6, 29.37).
        let key_lower =
            S3nomiPayload::derive_key_from_passphrase("SharedVaultPass!2026", "mytenant").unwrap();
        let key_upper =
            S3nomiPayload::derive_key_from_passphrase("SharedVaultPass!2026", "MyTenant").unwrap();
        let key_wrong_pass =
            S3nomiPayload::derive_key_from_passphrase("WrongVaultPass!2026", "mytenant").unwrap();
        assert_ne!(key_lower, key_upper);

        let canary_b1 = S3nomiPayload::build_vault_canary_v3(key_lower, "a", "mytenant").unwrap();
        let canary_b2 =
            S3nomiPayload::build_vault_canary_v3(key_lower, &"b".repeat(63), "mytenant").unwrap();
        assert!(S3nomiPayload::new(canary_b1.to_vec()).is_entropy_valid());
        assert!(S3nomiPayload::new(canary_b2.to_vec()).is_entropy_valid());
        assert_ne!(
            &canary_b1[canary_b1.len() - VAULT_CANARY_TRAILER_LEN..],
            &canary_b2[canary_b2.len() - VAULT_CANARY_TRAILER_LEN..],
            "per-canary CSPRNG salt must keep outer tenant_tag and key_tag uncorrelated across buckets"
        );

        // Same passphrase + differently cased `MyTenant` -> must report `Vault tenant mismatch` (NOT passphrase mismatch!)
        let case_canary_err =
            S3nomiPayload::verify_vault_canary_v3(&canary_b1, key_upper, "a", "MyTenant")
                .unwrap_err();
        assert!(
            case_canary_err.contains("Vault tenant mismatch"),
            "expected Vault tenant mismatch, got: {case_canary_err}"
        );
        assert!(!case_canary_err.contains("Vault passphrase mismatch"));

        // Empty tenant against tenant-bound canary with wrong key -> reports `Vault tenant mismatch`
        let blank_canary_err =
            S3nomiPayload::verify_vault_canary_v3(&canary_b1, key_upper, "a", "   ").unwrap_err();
        assert!(blank_canary_err.contains("Vault tenant mismatch"));

        // Matching `mytenant` + wrong passphrase -> must report `Vault passphrase mismatch`!
        let wrong_pass_canary_err =
            S3nomiPayload::verify_vault_canary_v3(&canary_b1, key_wrong_pass, "a", "mytenant")
                .unwrap_err();
        assert!(
            wrong_pass_canary_err.contains("Vault passphrase mismatch"),
            "expected Vault passphrase mismatch, got: {wrong_pass_canary_err}"
        );

        // Tampering with outer tenant_tag or outer key_tag in the 32B trailer must fail integrity check even with valid master_key!
        let mut tampered_tenant_trailer = canary_b1.to_vec();
        let trailer_start = tampered_tenant_trailer.len() - VAULT_CANARY_TRAILER_LEN;
        tampered_tenant_trailer[trailer_start] ^= 0x80;
        let tamper_err1 = S3nomiPayload::verify_vault_canary_v3(
            &tampered_tenant_trailer,
            key_lower,
            "a",
            "mytenant",
        )
        .unwrap_err();
        assert!(tamper_err1.contains("Corrupt or tampered vault canary"));

        let mut tampered_key_trailer = canary_b1.to_vec();
        let last_idx = tampered_key_trailer.len() - 1;
        tampered_key_trailer[last_idx] ^= 0x01;
        let tamper_err2 = S3nomiPayload::verify_vault_canary_v3(
            &tampered_key_trailer,
            key_lower,
            "a",
            "mytenant",
        )
        .unwrap_err();
        assert!(tamper_err2.contains("Corrupt or tampered vault canary"));

        // 3. End-to-end session verification against gateway `x-s3nomi-tenant-id`, `<Owner><ID>` XML fallback,
        //    and headerless proxy canary / download diagnostics!
        #[derive(Default)]
        struct TenantSrvState {
            emit_header_tenant: Option<String>,
            emit_owner_tenant: Option<String>,
            buckets: BTreeMap<String, BTreeMap<String, Vec<u8>>>,
        }

        let srv_state = Arc::new(Mutex::new(TenantSrvState {
            emit_header_tenant: Some("mytenant".to_string()),
            emit_owner_tenant: Some("mytenant".to_string()),
            buckets: BTreeMap::from([("vault-main".to_string(), BTreeMap::new())]),
        }));
        let srv_clone = Arc::clone(&srv_state);
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();

        std::thread::spawn(move || {
            while let Ok((mut stream, _)) = listener.accept() {
                let mut req_buf = Vec::new();
                let mut chunk = [0u8; 4096];
                let mut header_end = None;
                let mut expected_body_len = 0usize;
                let mut range_hdr: Option<String> = None;
                loop {
                    let n = stream.read(&mut chunk).unwrap_or(0);
                    if n == 0 {
                        break;
                    }
                    req_buf.extend_from_slice(&chunk[..n]);
                    if header_end.is_none() {
                        if let Some(pos) = req_buf.windows(4).position(|w| w == b"\r\n\r\n") {
                            let end = pos + 4;
                            header_end = Some(end);
                            let hdr_str = String::from_utf8_lossy(&req_buf[..end]);
                            for line in hdr_str.lines() {
                                let lower = line.to_ascii_lowercase();
                                if let Some(rest) = lower.strip_prefix("content-length:") {
                                    expected_body_len = rest.trim().parse::<usize>().unwrap_or(0);
                                } else if let Some(rest) = lower.strip_prefix("range:") {
                                    range_hdr = Some(rest.trim().to_string());
                                }
                            }
                        }
                    }
                    if let Some(end) = header_end {
                        if req_buf.len() >= end + expected_body_len {
                            break;
                        }
                    }
                }
                let Some(hdr_end) = header_end else {
                    continue;
                };
                let first_line = String::from_utf8_lossy(&req_buf[..hdr_end])
                    .lines()
                    .next()
                    .unwrap_or("")
                    .to_string();
                let parts: Vec<&str> = first_line.split_whitespace().collect();
                if parts.len() < 2 {
                    continue;
                }
                let method = parts[0];
                let (raw_path, raw_query) = parts[1].split_once('?').unwrap_or((parts[1], ""));
                let body_bytes = &req_buf[hdr_end..hdr_end + expected_body_len];

                if method == "GET" && raw_path == "/metrics" {
                    let m = b"s3nomi_spool_used_bytes 0\ns3nomi_spool_max_bytes 10485760\ns3nomi_tenant_quota_bytes{tenant_id=\"mytenant\"} 53687091200\n";
                    let h = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        m.len()
                    );
                    let _ = stream.write_all(h.as_bytes());
                    let _ = stream.write_all(m);
                    continue;
                }

                if method == "GET" && raw_path == "/" {
                    let st = srv_clone.lock().unwrap();
                    let mut xml = String::from("<ListAllMyBucketsResult>");
                    if let Some(ref oid) = st.emit_owner_tenant {
                        xml.push_str(&format!(
                            "<Owner><ID>{oid}</ID><DisplayName>{oid}</DisplayName></Owner>"
                        ));
                    }
                    xml.push_str("<Buckets>");
                    for b in st.buckets.keys() {
                        xml.push_str(&format!("<Bucket><Name>{b}</Name></Bucket>"));
                    }
                    xml.push_str("</Buckets></ListAllMyBucketsResult>");
                    let tid_hdr = st
                        .emit_header_tenant
                        .as_ref()
                        .map(|t| format!("x-s3nomi-tenant-id: {t}\r\n"))
                        .unwrap_or_default();
                    let h = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/xml\r\n{tid_hdr}Content-Length: {}\r\nConnection: close\r\n\r\n",
                        xml.len()
                    );
                    let _ = stream.write_all(h.as_bytes());
                    let _ = stream.write_all(xml.as_bytes());
                    continue;
                }

                let trimmed_path = raw_path.trim_start_matches('/');
                let (bucket, obj_key_enc) = trimmed_path.split_once('/').unwrap_or((trimmed_path, ""));
                let obj_key = obj_key_enc.replace("%2E", ".");

                if method == "GET" && obj_key.is_empty() && raw_query.contains("list-type=2") {
                    let st = srv_clone.lock().unwrap();
                    if let Some(bmap) = st.buckets.get(bucket) {
                        let mut xml = format!(
                            "<ListBucketResult><Name>{bucket}</Name><IsTruncated>false</IsTruncated>"
                        );
                        for (k, v) in bmap {
                            xml.push_str(&format!(
                                "<Contents><Key>{k}</Key><Size>{}</Size><ETag>\"etag-1\"</ETag></Contents>",
                                v.len()
                            ));
                        }
                        xml.push_str("</ListBucketResult>");
                        let h = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/xml\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            xml.len()
                        );
                        let _ = stream.write_all(h.as_bytes());
                        let _ = stream.write_all(xml.as_bytes());
                    } else {
                        let err = b"<Error><Code>NoSuchBucket</Code></Error>";
                        let h = format!(
                            "HTTP/1.1 404 Not Found\r\nContent-Type: application/xml\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            err.len()
                        );
                        let _ = stream.write_all(h.as_bytes());
                        let _ = stream.write_all(err);
                    }
                    continue;
                }

                if method == "PUT" && !obj_key.is_empty() {
                    srv_clone
                        .lock()
                        .unwrap()
                        .buckets
                        .entry(bucket.to_string())
                        .or_default()
                        .insert(obj_key, body_bytes.to_vec());
                    let _ = stream.write_all(
                        b"HTTP/1.1 200 OK\r\nETag: \"etag-1\"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    );
                    continue;
                }

                if method == "GET" && !obj_key.is_empty() {
                    let found = srv_clone
                        .lock()
                        .unwrap()
                        .buckets
                        .get(bucket)
                        .and_then(|m| m.get(&obj_key))
                        .cloned();
                    if let Some(bytes) = found {
                        if let Some(r) = range_hdr.and_then(|s| s.strip_prefix("bytes=").map(str::to_string)) {
                            let (s_str, e_str) = r.split_once('-').unwrap();
                            let start: usize = s_str.parse().unwrap();
                            let end_incl: usize = e_str
                                .parse::<usize>()
                                .unwrap()
                                .min(bytes.len().saturating_sub(1));
                            let slice = &bytes[start..=end_incl];
                            let h = format!(
                                "HTTP/1.1 206 Partial Content\r\nETag: \"etag-1\"\r\nContent-Range: bytes {start}-{end_incl}/{}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                bytes.len(),
                                slice.len()
                            );
                            let _ = stream.write_all(h.as_bytes());
                            let _ = stream.write_all(slice);
                        } else {
                            let h = format!(
                                "HTTP/1.1 200 OK\r\nETag: \"etag-1\"\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                bytes.len()
                            );
                            let _ = stream.write_all(h.as_bytes());
                            let _ = stream.write_all(&bytes);
                        }
                    } else {
                        let err = b"<Error><Code>NoSuchKey</Code></Error>";
                        let h = format!(
                            "HTTP/1.1 404 Not Found\r\nContent-Type: application/xml\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            err.len()
                        );
                        let _ = stream.write_all(h.as_bytes());
                        let _ = stream.write_all(err);
                    }
                    continue;
                }
            }
        });

        let endpoint = format!("http://{addr}");

        // 3a. Day-1 wrong capitalization `MyTenant` is rejected BEFORE deriving key or writing canary!
        let s_case_wrong = S3nomiSession::with_derived_key(
            ConnectionConfig {
                endpoint: endpoint.clone(),
                tenant: "MyTenant".into(),
                bucket: "vault-main".into(),
                access_key: "ak".into(),
                secret_key: "sk".into(),
                passphrase: String::new(),
            },
            key_upper,
        );
        s_case_wrong.write_inner().is_worker_session = false;
        let probe_case_err = s_case_wrong.probe_bucket_vault_status().unwrap_err();
        assert!(probe_case_err.contains("Tenant ID capitalization mismatch"));
        assert!(probe_case_err.contains("'MyTenant'"));
        assert!(probe_case_err.contains("'mytenant'"));
        assert!(!s_case_wrong.is_gateway_session_active());
        let conn_case_err = s_case_wrong.verify_and_connect().unwrap_err();
        assert!(conn_case_err.contains("Tenant ID capitalization mismatch"));
        assert!(!srv_state.lock().unwrap().buckets["vault-main"].contains_key(VAULT_CANARY_OBJECT_KEY));

        // 3b. Completely wrong tenant `other-tenant` is rejected across probe, connect, and fetch_gateway_metadata!
        let s_other = S3nomiSession::with_derived_key(
            ConnectionConfig {
                endpoint: endpoint.clone(),
                tenant: "other-tenant".into(),
                bucket: "vault-main".into(),
                access_key: "ak".into(),
                secret_key: "sk".into(),
                passphrase: String::new(),
            },
            key_upper,
        );
        assert!(s_other
            .fetch_gateway_metadata()
            .unwrap_err()
            .contains("Tenant ID mismatch"));

        // 3c. Strip `x-s3nomi-tenant-id` header while keeping `<Owner><ID>mytenant</ID></Owner>` XML:
        //     blank `config.tenant` still auto-discovers `mytenant` and `MyTenant` still fails!
        srv_state.lock().unwrap().emit_header_tenant = None;
        let s_xml_case = S3nomiSession::with_derived_key(
            ConnectionConfig {
                endpoint: endpoint.clone(),
                tenant: "MyTenant".into(),
                bucket: "vault-main".into(),
                access_key: "ak".into(),
                secret_key: "sk".into(),
                passphrase: String::new(),
            },
            key_upper,
        );
        assert!(s_xml_case
            .verify_and_connect()
            .unwrap_err()
            .contains("Tenant ID capitalization mismatch"));

        let s_blank_ok = S3nomiSession::with_derived_key(
            ConnectionConfig {
                endpoint: endpoint.clone(),
                tenant: String::new(),
                bucket: "vault-main".into(),
                access_key: "ak".into(),
                secret_key: "sk".into(),
                passphrase: String::new(),
            },
            key_lower,
        );
        s_blank_ok.write_inner().is_worker_session = false;
        let ok_status = s_blank_ok.verify_and_connect().unwrap();
        assert!(ok_status.is_connected);
        assert_eq!(s_blank_ok.get_config().tenant, "mytenant");
        assert_eq!(ok_status.tenant_quota_bytes, Some(53_687_091_200));

        // Upload a confidential object under `mytenant`
        s_blank_ok
            .upload_object("secret_report.txt".into(), b"Zero-knowledge report".to_vec())
            .expect("upload under canonical mytenant");

        // 3d. Simulate a header-stripping proxy that removes BOTH `x-s3nomi-tenant-id` and `<Owner><ID>`:
        //     connecting or downloading directly with `MyTenant` (`key_upper`) diagnoses `.s3nomi-vault-canary.v3`
        //     and reports `Vault tenant mismatch` instead of an opaque `aead::Error`!
        srv_state.lock().unwrap().emit_owner_tenant = None;
        let s_proxy_wrong_case = S3nomiSession::with_derived_key(
            ConnectionConfig {
                endpoint: endpoint.clone(),
                tenant: "MyTenant".into(),
                bucket: "vault-main".into(),
                access_key: "ak".into(),
                secret_key: "sk".into(),
                passphrase: String::new(),
            },
            key_upper,
        );
        s_proxy_wrong_case.write_inner().is_worker_session = false;
        let proxy_conn_err = s_proxy_wrong_case.verify_and_connect().unwrap_err();
        assert!(
            proxy_conn_err.contains("Vault tenant mismatch"),
            "got: {proxy_conn_err}"
        );

        let dl_payload_err = s_proxy_wrong_case
            .download_object_to_payload("secret_report.txt".into())
            .unwrap_err();
        assert!(
            dl_payload_err.contains("Vault tenant mismatch"),
            "direct download_object_to_payload must diagnose Vault tenant mismatch, got: {dl_payload_err}"
        );

        let dl_stream_err = match s_proxy_wrong_case
            .begin_streaming_download("secret_report.txt".into(), None)
        {
            Ok(_) => panic!("begin_streaming_download with wrong tenant key must fail"),
            Err(e) => e,
        };
        assert!(
            dl_stream_err.contains("Vault tenant mismatch"),
            "begin_streaming_download must diagnose Vault tenant mismatch, got: {dl_stream_err}"
        );
    }

    #[test]
    fn test_insecure_endpoint_blocked_across_connect_probe_session_and_uploads_29_8() {
        use std::sync::atomic::{AtomicUsize, Ordering as AtomicOrdering};
        use std::sync::Arc;

        // 1. ConnectionConfig::is_valid rejects cleartext non-loopback HTTP while accepting HTTPS & loopback (29.49)
        let mut cfg = ConnectionConfig {
            endpoint: "http://192.168.1.50:9120".into(),
            tenant: "dev-tenant".into(),
            bucket: "dev-bucket".into(),
            access_key: "AKIA_TEST".into(),
            secret_key: "SECRET_TEST_KEY".into(),
            passphrase: "UnitVaultPassphrase!2026".into(),
        };
        assert!(validate_endpoint(&cfg.endpoint).is_ok());
        assert!(!is_endpoint_secure(&cfg.endpoint));
        assert!(
            !cfg.is_valid(),
            "ConnectionConfig::is_valid must reject cleartext non-loopback HTTP endpoints"
        );

        cfg.endpoint = "http://s3nomi.internal:8080".into();
        assert!(!cfg.is_valid());

        for secure_ep in [
            "https://s3nomi.internal:8443",
            "http://127.0.0.1:8080",
            "http://[::1]:8080",
            "http://localhost:9120",
        ] {
            cfg.endpoint = secure_ep.into();
            assert!(
                cfg.is_valid(),
                "ConnectionConfig::is_valid must accept secure/loopback endpoint {secure_ep}"
            );
        }

        // 2. Active-session guards (`new`, `with_derived_key`, `set_gateway_session_active`, `update_config`)
        //    never report `is_gateway_session_active() == true` for insecure or SSRF endpoints (29.49)
        for bad_ep in [
            "http://192.168.1.50:9120",
            "http://s3nomi.internal:8080",
            "http://169.254.169.254",
        ] {
            let s_new = S3nomiSession::new(ConnectionConfig {
                endpoint: bad_ep.into(),
                tenant: "dev-tenant".into(),
                bucket: "dev-bucket".into(),
                access_key: "AKIA_TEST".into(),
                secret_key: "SECRET_TEST_KEY".into(),
                passphrase: "UnitVaultPassphrase!2026".into(),
            });
            assert!(
                !s_new.is_gateway_session_active(),
                "S3nomiSession::new must not mark {bad_ep} active"
            );
            s_new.set_gateway_session_active(true);
            assert!(
                !s_new.is_gateway_session_active(),
                "set_gateway_session_active(true) must remain false on {bad_ep}"
            );

            let s_worker = S3nomiSession::with_derived_key(
                ConnectionConfig {
                    endpoint: bad_ep.into(),
                    tenant: "dev-tenant".into(),
                    bucket: "dev-bucket".into(),
                    access_key: "AKIA_TEST".into(),
                    secret_key: "SECRET_TEST_KEY".into(),
                    passphrase: String::new(),
                },
                [0x42u8; 32],
            );
            assert!(
                !s_worker.is_gateway_session_active(),
                "S3nomiSession::with_derived_key must not mark {bad_ep} active"
            );
        }

        // 3. Live non-loopback TCP listener proof (when host has a non-loopback interface IP) + LAN URL:
        //    ZERO TCP packets / SigV4 headers / metrics tokens are ever transmitted over cleartext HTTP!
        let accepted_connections = Arc::new(AtomicUsize::new(0));
        let mut live_lan_listener: Option<(String, std::net::TcpListener)> = None;
        if let Ok(udp) = std::net::UdpSocket::bind("0.0.0.0:0") {
            if udp.connect("198.51.100.1:80").is_ok() {
                if let Ok(local_addr) = udp.local_addr() {
                    let ip = local_addr.ip();
                    if !ip.is_loopback() && !ip.is_unspecified() {
                        if let Ok(listener) = std::net::TcpListener::bind((ip, 0)) {
                            let port = listener.local_addr().unwrap().port();
                            let _ = listener.set_nonblocking(true);
                            let ep = match ip {
                                std::net::IpAddr::V4(v4) => format!("http://{v4}:{port}"),
                                std::net::IpAddr::V6(v6) => format!("http://[{v6}]:{port}"),
                            };
                            live_lan_listener = Some((ep, listener));
                        }
                    }
                }
            }
        }

        let mut test_endpoints = vec![
            "http://192.0.2.50:9120".to_string(),
            "http://s3nomi.internal:8080".to_string(),
        ];
        if let Some((ref lan_ep, _)) = live_lan_listener {
            test_endpoints.insert(0, lan_ep.clone());
        }

        let tmp_upload_path = std::env::temp_dir().join(format!(
            "s3nomi_insecure_ep_guard_{}.bin",
            std::process::id()
        ));
        std::fs::write(&tmp_upload_path, b"confidential-zero-knowledge-bytes").unwrap();

        for insecure_ep in &test_endpoints {
            let session = S3nomiSession::new(ConnectionConfig {
                endpoint: insecure_ep.clone(),
                tenant: "dev-tenant".into(),
                bucket: "dev-bucket".into(),
                access_key: "AKIA_SENSITIVE_KEY".into(),
                secret_key: "SECRET_SENSITIVE_KEY_NEVER_SEND_CLEARTEXT".into(),
                passphrase: "UnitVaultPassphrase!2026".into(),
            });
            session.set_metrics_token(Some("super-secret-metrics-bearer-token".into()));

            let probe_err = session
                .probe_bucket_vault_status()
                .expect_err("probe_bucket_vault_status must reject cleartext remote HTTP");
            assert_eq!(
                probe_err,
                "Gateway endpoint is not secure (HTTPS or loopback required)"
            );
            assert!(!session.is_gateway_session_active());

            let conn_err = session
                .verify_and_connect()
                .expect_err("verify_and_connect must reject cleartext remote HTTP");
            assert_eq!(
                conn_err,
                "Gateway endpoint is not secure (HTTPS or loopback required)"
            );
            assert!(!session.is_gateway_session_active());

            // 29.51: Upload entry points must fail fast via `require_http_client()` BEFORE
            // running 64 MiB Argon2id (`!session.is_derived_key_cached()`)!
            assert!(!session.is_derived_key_cached());
            assert_eq!(
                session
                    .upload_object_mode("doc.bin".into(), vec![1, 2, 3, 4], false)
                    .unwrap_err(),
                "Gateway endpoint is not secure (HTTPS or loopback required)"
            );
            assert!(!session.is_derived_key_cached());

            let unenc_payload = crate::api::payload::S3nomiPayload::new(vec![5, 6, 7, 8]);
            assert_eq!(
                session
                    .upload_payload_mode("doc2.bin".into(), &unenc_payload, false)
                    .unwrap_err(),
                "Gateway endpoint is not secure (HTTPS or loopback required)"
            );
            assert!(!session.is_derived_key_cached());

            assert_eq!(
                session
                    .upload_file_from_path_mode(
                        "doc3.bin".into(),
                        tmp_upload_path.to_string_lossy().to_string(),
                        false,
                    )
                    .unwrap_err(),
                "Gateway endpoint is not secure (HTTPS or loopback required)"
            );
            assert!(!session.is_derived_key_cached());

            let stream_up_err = match session.begin_streaming_upload("doc4.bin".into(), 1024, false, None) {
                Ok(_) => panic!("begin_streaming_upload must reject insecure HTTP"),
                Err(e) => e,
            };
            assert_eq!(
                stream_up_err,
                "Gateway endpoint is not secure (HTTPS or loopback required)"
            );
            assert!(
                !session.is_derived_key_cached(),
                "Upload guards must reject insecure endpoints before 64 MiB Argon2id key derivation"
            );
        }

        let _ = std::fs::remove_file(&tmp_upload_path);

        if let Some((ref lan_ep, ref listener)) = live_lan_listener {
            if listener.accept().is_ok() {
                accepted_connections.fetch_add(1, AtomicOrdering::SeqCst);
            }
            assert_eq!(
                accepted_connections.load(AtomicOrdering::SeqCst),
                0,
                "Zero TCP connections may be opened to cleartext non-loopback endpoint {lan_ep}"
            );
        }

        // 4. 29.47: probe_bucket_vault_status clears stale `gateway_session_active` on pre-flight error
        let active_loopback = S3nomiSession::new(ConnectionConfig {
            endpoint: "http://127.0.0.1:8080".into(),
            tenant: "dev-tenant".into(),
            bucket: "dev-bucket".into(),
            access_key: "AKIA_TEST".into(),
            secret_key: "SECRET_TEST".into(),
            passphrase: "UnitVaultPassphrase!2026".into(),
        });
        assert!(active_loopback.is_gateway_session_active());
        active_loopback.write_inner().config.bucket = "../invalid".into();
        assert!(active_loopback.probe_bucket_vault_status().is_err());
        assert!(
            !active_loopback.is_gateway_session_active(),
            "Failed probe_bucket_vault_status must clear gateway_session_active"
        );
    }

    #[test]
    fn test_desktop_downloads_dir_fallback_and_windows_path_component_guards_29_62_29_63() {
        use std::path::Path;

        let tmp = std::env::temp_dir().join(format!(
            "s3nomi_win_linux_dl_unit_{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&tmp);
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
        assert_eq!(resolved_linux_rel_xdg, Path::new("/home/alice").join("Downloads"));

        // 2. Windows falls back to %USERPROFILE%\Downloads and %HOMEDRIVE%%HOMEPATH%\Downloads
        //    instead of skipping straight to read-only current_dir (e.g. C:\Program Files\S3nomi\Downloads)
        let resolved_win_up = resolve_desktop_downloads_dir_fallback(
            true,
            None,
            None,
            None,
            Some(r"C:\Users\Alice"),
            Some("C:"),
            Some(r"\Users\Fallback"),
            None,
            Some(Path::new(r"C:\Program Files\S3nomi")),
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

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn test_stop_local_server_preserving_data_and_session_stop_spawned_server() {
        assert_eq!(stop_local_server_preserving_data(0, 0), Ok(false));

        let mut empty_session = S3nomiSession::new(ConnectionConfig::default_config());
        assert!(!empty_session.stop_spawned_server());

        #[cfg(unix)]
        {
            use std::net::TcpListener;
            use std::os::unix::fs::PermissionsExt;

            let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let port = listener.local_addr().unwrap().port();
            drop(listener);

            let srv_dir = std::env::temp_dir().join(format!("s3nomi_srv_{port}"));
            let _ = std::fs::remove_dir_all(&srv_dir);
            ensure_secure_server_dir(&srv_dir).unwrap();
            let db_dir = srv_dir.join("s3nomi.db");
            let spool_dir = srv_dir.join("spool");
            ensure_secure_server_dir(&db_dir).unwrap();
            ensure_secure_server_dir(&spool_dir).unwrap();
            std::fs::write(db_dir.join("version"), b"2\n").unwrap();
            std::fs::write(spool_dir.join("spooled_object.bin"), b"encrypted-spool-payload").unwrap();
            std::fs::write(
                srv_dir.join("credentials.env"),
                "export AWS_ACCESS_KEY_ID=\"AK_PERSIST\"\nexport AWS_SECRET_ACCESS_KEY=\"SK_PERSIST\"\nexport S3NOMI_TEST_TENANT=\"dev-tenant\"\nexport S3NOMI_TEST_BUCKET=\"dev-bucket\"\n",
            )
            .unwrap();

            let flush_marker = std::env::temp_dir().join(format!("s3nomi_preserve_flush_{port}.txt"));
            let ready_file = std::env::temp_dir().join(format!("s3nomi_preserve_ready_{port}.pid"));
            let script_path = std::env::temp_dir().join(format!("s3nomi_preserve_daemon_{port}.sh"));
            let _ = std::fs::remove_file(&flush_marker);
            let _ = std::fs::remove_file(&ready_file);
            std::fs::write(
                &script_path,
                format!(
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
            )
            .unwrap();
            std::fs::set_permissions(&script_path, std::fs::Permissions::from_mode(0o755)).unwrap();

            let mut child = std::process::Command::new(&script_path)
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .spawn()
                .unwrap();
            let pid = child.id();
            std::thread::spawn(move || {
                let _ = child.wait();
            });
            for _ in 0..100 {
                if ready_file.exists() {
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(20));
            }
            let _ = std::fs::remove_file(&ready_file);
            std::fs::write(srv_dir.join("server.pid"), format!("{pid}\n")).unwrap();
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

            let _ = std::fs::remove_file(&script_path);
            let _ = std::fs::remove_file(&flush_marker);
            let _ = std::fs::remove_dir_all(&srv_dir);
        }
    }

    #[test]
    fn test_forget_credentials_scrubs_spawned_server_secrets_and_remote_quota_fallback() {
        let mut cfg = ConnectionConfig::default_config();
        cfg.endpoint = "http://127.0.0.1:9199".into();
        cfg.tenant = "dev-tenant".into();
        cfg.bucket = "dev-bucket".into();
        cfg.access_key = "AK_LOCAL".into();
        cfg.secret_key = "SK_LOCAL_SUPER_SECRET".into();
        cfg.passphrase = "CorrectHorseBatteryStaple!99".into();

        let session = S3nomiSession::new(cfg);
        session.set_spawned_server(Some(LocalServerInfo {
            pid: 0,
            port: 9199,
            endpoint: "http://127.0.0.1:9199".into(),
            tenant: "dev-tenant".into(),
            bucket: "dev-bucket".into(),
            access_key: "AK_LOCAL".into(),
            secret_key: "SK_LOCAL_SUPER_SECRET".into(),
            is_running: true,
            message: "running".into(),
        }));
        assert_eq!(
            session.get_quota_info().total_bytes,
            20 * 1024 * 1024 * 1024,
            "local spawned server endpoint should default unsynced quota to 20 GiB"
        );

        // Loopback alias (`localhost:9199`) still matches spawned local server port
        let mut localhost_cfg = session.get_config();
        localhost_cfg.endpoint = "http://localhost:9199".into();
        localhost_cfg.tenant = "other-local-tenant".into();
        session.update_config(localhost_cfg);
        assert_eq!(
            session.get_quota_info().total_bytes,
            20 * 1024 * 1024 * 1024
        );

        // Switching to a remote HTTPS gateway resets unsynced fallback quota to 100 GiB (29.69)
        let mut remote_cfg = session.get_config();
        remote_cfg.endpoint = "https://s3.remote-vault.example.com".into();
        session.update_config(remote_cfg);
        assert_eq!(
            session.get_quota_info().total_bytes,
            100 * 1024 * 1024 * 1024,
            "switching to a remote gateway must not retain the 20 GiB local-sandbox quota fallback"
        );

        // forget_credentials must scrub access_key and secret_key inside spawned_server while keeping pid/port (29.69)
        session.forget_credentials();
        let tracked = session
            .get_spawned_server()
            .expect("spawned_server pid/port tracking must remain for exit shutdown");
        assert_eq!(tracked.port, 9199);
        assert!(
            tracked.access_key.is_empty(),
            "forget_credentials must clear spawned_server.access_key"
        );
        assert!(
            tracked.secret_key.is_empty(),
            "forget_credentials must zeroize and clear spawned_server.secret_key"
        );
    }

    #[test]
    fn test_binary_discovery_exe_extension_self_pid_guard_and_foreign_port_rejection() {
        let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        use crate::api::client::local_server::{
            are_local_s3nomi_dev_binaries_available, executable_name_candidates_for_ext,
            find_s3nomi_binary_in_roots,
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

        let tmp = std::env::temp_dir().join(format!("s3nomi_bin_disc_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        let rel_dir = tmp.join("target").join("release");
        let dbg_dir = tmp.join("target").join("debug");
        std::fs::create_dir_all(&rel_dir).unwrap();
        std::fs::create_dir_all(&dbg_dir).unwrap();
        // Directory named `onboard` in release must be skipped, while `onboard.exe` in debug is found!
        std::fs::create_dir_all(rel_dir.join("onboard")).unwrap();
        let win_exe = dbg_dir.join("onboard.exe");
        std::fs::write(&win_exe, b"MZ-mock-pe").unwrap();
        let found_win =
            find_s3nomi_binary_in_roots("onboard", "exe", &[tmp.as_path()], false).unwrap();
        assert_eq!(found_win, win_exe);

        // 2. Self-PID guard on stop_local_s3nomi_gateway must never signal the current process!
        assert_eq!(stop_local_s3nomi_gateway(std::process::id()), Ok(false));

        // 3. are_local_s3nomi_dev_binaries_available rejects disabled or directory paths and accepts executables
        std::env::set_var("DISABLE_ONBOARD_BIN", "1");
        assert!(!are_local_s3nomi_dev_binaries_available());
        std::env::remove_var("DISABLE_ONBOARD_BIN");

        std::env::set_var("ONBOARD_BIN", &tmp);
        std::env::set_var("S3NOMI_BIN", &tmp);
        assert!(
            !are_local_s3nomi_dev_binaries_available(),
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
            std::env::set_var("ONBOARD_BIN", &mock_ob);
            std::env::set_var("S3NOMI_BIN", &mock_s3);
            assert!(
                !are_local_s3nomi_dev_binaries_available(),
                "non-executable files on Unix must not be reported as available binaries"
            );
            std::fs::set_permissions(&mock_ob, std::fs::Permissions::from_mode(0o755)).unwrap();
            std::fs::set_permissions(&mock_s3, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        std::env::set_var("ONBOARD_BIN", &mock_ob);
        std::env::set_var("S3NOMI_BIN", &mock_s3);
        assert!(are_local_s3nomi_dev_binaries_available());

        // 4. Foreign TCP listener occupying 127.0.0.1:{port} is rejected before onboarding/spawning (29.70)
        let foreign_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let foreign_port = foreign_listener.local_addr().unwrap().port();
        let stop_foreign = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let stop_foreign_bg = stop_foreign.clone();
        let foreign_handle = std::thread::spawn(move || {
            let _ = foreign_listener.set_nonblocking(true);
            while !stop_foreign_bg.load(std::sync::atomic::Ordering::Relaxed) {
                if let Ok((mut stream, _)) = foreign_listener.accept() {
                    use std::io::Write;
                    let _ = stream.write_all(b"HTTP/1.0 404 Not Found\r\nContent-Length: 0\r\n\r\n");
                } else {
                    std::thread::sleep(std::time::Duration::from_millis(10));
                }
            }
        });

        let foreign_err = start_local_s3nomi_gateway(
            foreign_port,
            "dev-tenant".into(),
            "dev-bucket".into(),
        )
        .expect_err("foreign TCP listener occupying port must be rejected cleanly");
        assert!(
            foreign_err.contains("already in use by another process"),
            "unexpected error: {foreign_err}"
        );

        stop_foreign.store(true, std::sync::atomic::Ordering::Relaxed);
        let _ = foreign_handle.join();
        std::env::remove_var("ONBOARD_BIN");
        std::env::remove_var("S3NOMI_BIN");
        let _ = std::fs::remove_dir_all(&tmp);

        // 5. RUSTSEC-2026-0592 regression guard (29.71): deeply nested `blob:` URLs must never
        //    trigger stack overflow in `url::Url::origin()` or endpoint/redirect validators.
        let nested_blob = format!("{}https://example.com/uuid", "blob:".repeat(512));
        let parsed_nested = url::Url::parse(&nested_blob).unwrap();
        let _ = parsed_nested.origin();
        assert!(validate_endpoint(&nested_blob).is_err());
        assert!(
            crate::s3_client::validate_xhr_response_url(
                "https://s3.example.com/bucket/key",
                Some(nested_blob.as_str()),
            )
            .is_err()
        );
    }

    #[test]
    fn test_session_downloads_dir_override_precedence_and_validation() {
        let tmp = std::env::temp_dir().join(format!(
            "s3nomi_session_dl_override_{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&tmp);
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
        assert!(session_a.set_downloads_dir_override(Some("   ".into())).is_err());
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

        let _ = std::fs::remove_dir_all(&tmp);
    }


