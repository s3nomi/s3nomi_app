use flate2::write::GzEncoder;
use flate2::Compression;
use rust_lib_s3nomi_app::updater::{
    current_platform_target_key, ReleaseAssetDigest, WebAssetSurface, COMPILED_MONOTONIC_SEQ,
};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(prefix: &str) -> Self {
        let mut rand = [0u8; 6];
        let _ = aws_lc_rs::rand::fill(&mut rand);
        let dir = std::env::temp_dir().join(format!(
            "s3nomi_cli_it_{prefix}_{}_{}",
            std::process::id(),
            hex::encode(rand)
        ));
        std::fs::create_dir_all(&dir).expect("create temp dir");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700));
        }
        #[cfg(windows)]
        {
            let _ =
                rust_lib_s3nomi_app::fs_security::win32_security::apply_win32_owner_only_dacl_to_path(
                    &dir,
                    true,
                    true,
                    &dir.display().to_string(),
                );
        }
        let dir = rust_lib_s3nomi_app::fs_security::normalize_platform_system_root_path(&dir);
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn write_test_secret_file(path: &Path, bytes: impl AsRef<[u8]>) {
    std::fs::write(path, bytes.as_ref()).expect("write test secret file");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
            .expect("chmod test secret file 0600");
    }
    #[cfg(windows)]
    {
        rust_lib_s3nomi_app::fs_security::win32_security::apply_win32_owner_only_dacl_to_path(
            path,
            false,
            true,
            &path.display().to_string(),
        )
        .expect("apply protected owner-only NTFS DACL to test secret file");
    }
}

type RouteMap = Arc<Mutex<BTreeMap<String, (u16, String, Vec<u8>)>>>;

struct StaticWebServer {
    addr: SocketAddr,
    stop: Arc<AtomicBool>,
    routes: RouteMap,
    handle: Option<JoinHandle<()>>,
}

impl StaticWebServer {
    fn start(routes: BTreeMap<String, (u16, String, Vec<u8>)>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock web server");
        listener.set_nonblocking(true).expect("set_nonblocking");
        let addr = listener.local_addr().expect("local_addr");
        let stop = Arc::new(AtomicBool::new(false));
        let stop_clone = Arc::clone(&stop);
        let routes_arc = Arc::new(Mutex::new(routes));
        let routes_clone = Arc::clone(&routes_arc);

        let handle = std::thread::spawn(move || {
            while !stop_clone.load(Ordering::Acquire) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let _ = stream.set_nonblocking(false);
                        let mut reader = BufReader::new(stream.try_clone().expect("clone"));
                        let mut req_line = String::new();
                        if reader.read_line(&mut req_line).unwrap_or(0) == 0 {
                            continue;
                        }
                        let mut parts = req_line.split_whitespace();
                        let method = parts.next().unwrap_or("");
                        let path = parts.next().unwrap_or("/").split('?').next().unwrap_or("/");
                        let mut content_len = 0usize;
                        loop {
                            let mut line = String::new();
                            if reader.read_line(&mut line).unwrap_or(0) == 0 {
                                break;
                            }
                            let trimmed = line.trim_end_matches(['\r', '\n']);
                            if trimmed.is_empty() {
                                break;
                            }
                            if let Some((k, v)) = trimmed.split_once(':') {
                                if k.trim().eq_ignore_ascii_case("content-length") {
                                    content_len = v.trim().parse().unwrap_or(0);
                                }
                            }
                        }
                        if content_len > 0 {
                            let mut discard = vec![0u8; content_len];
                            let _ = reader.read_exact(&mut discard);
                        }
                        let (st, ct, body) = routes_clone
                            .lock()
                            .expect("lock routes")
                            .get(path)
                            .cloned()
                            .unwrap_or((404, "text/plain".to_string(), b"Not Found".to_vec()));
                        let reason = if st == 200 { "OK" } else { "Not Found" };
                        let hdr = format!(
                            "HTTP/1.1 {st} {reason}\r\nContent-Type: {ct}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            body.len()
                        );
                        let _ = stream.write_all(hdr.as_bytes());
                        if method != "HEAD" {
                            let _ = stream.write_all(&body);
                        }
                        let _ = stream.flush();
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(std::time::Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });

        Self {
            addr,
            stop,
            routes: routes_arc,
            handle: Some(handle),
        }
    }

    fn url(&self) -> String {
        format!("http://{}", self.addr)
    }
}

impl Drop for StaticWebServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        let _ = TcpStream::connect(self.addr);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

fn cli_bin() -> &'static str {
    env!("CARGO_BIN_EXE_s3nomi-cli")
}

#[test]
fn test_cli_binary_version_doctor_offline_profile_and_proxy_warning() {
    let tmp = TempDirGuard::new("doctor_bin");
    let state_dir = tmp.path().join("state");

    let ver_out = Command::new(cli_bin())
        .arg("--version")
        .output()
        .expect("run --version");
    assert!(ver_out.status.success());
    assert!(String::from_utf8_lossy(&ver_out.stdout).contains("s3nomi-cli"));

    let doc_out = Command::new(cli_bin())
        .args([
            "--state-dir",
            &state_dir.display().to_string(),
            "doctor",
            "--offline",
            "--json",
        ])
        .output()
        .expect("run doctor --offline");
    assert!(
        doc_out.status.success(),
        "doctor --offline failed: {}",
        String::from_utf8_lossy(&doc_out.stderr)
    );
    let doc_json: serde_json::Value =
        serde_json::from_slice(&doc_out.stdout).expect("parse doctor json");
    assert_eq!(doc_json["offline"], true);
    assert_eq!(doc_json["healthy"], true);
    assert_eq!(doc_json["compiled_security_epoch"], 1);

    // Build minimal canonical sealed binary `.s3nomi-profile.v3` fixtures (magic + v + kdf + reserved + u32 BE epoch + payload) (45.3).
    fn make_sealed_profile_fixture(epoch: u32) -> Vec<u8> {
        let mut buf =
            Vec::with_capacity(rust_lib_s3nomi_app::local_profile::SEALED_PROFILE_HEADER_LEN + 24);
        buf.extend_from_slice(&rust_lib_s3nomi_app::local_profile::SEALED_PROFILE_MAGIC);
        buf.push(rust_lib_s3nomi_app::local_profile::SEALED_PROFILE_VERSION);
        buf.push(rust_lib_s3nomi_app::local_profile::SEALED_PROFILE_KDF_ARGON2ID_64MIB);
        buf.extend_from_slice(&[0u8; 2]);
        buf.extend_from_slice(&epoch.to_be_bytes());
        buf.extend_from_slice(
            &[0u8; rust_lib_s3nomi_app::local_profile::SEALED_PROFILE_HEADER_LEN - 12],
        );
        buf.extend_from_slice(&[0xABu8; 24]);
        buf
    }

    let good_profile = tmp.path().join("good.s3nomi-profile.v3");
    write_test_secret_file(&good_profile, make_sealed_profile_fixture(1));
    let ok_prof = Command::new(cli_bin())
        .args([
            "--state-dir",
            &state_dir.display().to_string(),
            "doctor",
            "--offline",
            "--profile",
            &good_profile.display().to_string(),
        ])
        .output()
        .expect("doctor good profile");
    assert!(ok_prof.status.success());

    let bad_profile = tmp.path().join("downgraded.s3nomi-profile.v3");
    write_test_secret_file(&bad_profile, make_sealed_profile_fixture(0));
    let bad_prof = Command::new(cli_bin())
        .args([
            "--state-dir",
            &state_dir.display().to_string(),
            "doctor",
            "--offline",
            "--profile",
            &bad_profile.display().to_string(),
        ])
        .output()
        .expect("doctor downgraded profile");
    assert!(!bad_prof.status.success());

    // Legacy plaintext JSON profile must be rejected (45.3).
    let legacy_json_profile = tmp.path().join("legacy.s3nomi-profile.v3");
    write_test_secret_file(
        &legacy_json_profile,
        serde_json::json!({
            "schema": "s3nomi-profile-v3",
            "security_epoch": 1
        })
        .to_string(),
    );
    let legacy_prof = Command::new(cli_bin())
        .args([
            "--state-dir",
            &state_dir.display().to_string(),
            "doctor",
            "--offline",
            "--profile",
            &legacy_json_profile.display().to_string(),
        ])
        .output()
        .expect("doctor legacy json profile");
    assert!(!legacy_prof.status.success());

    let proxy_proc = Command::new(cli_bin())
        .args([
            "--state-dir",
            &state_dir.display().to_string(),
            "--proxy",
            "socks5h://127.0.0.1:9050",
            "doctor",
            "--offline",
        ])
        .output()
        .expect("run proxy doctor");
    assert!(proxy_proc.status.success());
    let stderr_str = String::from_utf8_lossy(&proxy_proc.stderr);
    assert!(stderr_str.contains("WARNING [OpSec]"));
    assert!(stderr_str.contains("QUIC UDP"));
}

#[test]
fn test_cli_binary_sign_release_self_verify_update_and_audit_web() {
    let tmp = TempDirGuard::new("release_audit_bin");
    let state_dir = tmp.path().join("state");
    let out_dir = tmp.path().join("release_out");
    let key_file = tmp.path().join("release_root_key.json");

    // 1. Keygen (0600)
    let kg = Command::new(cli_bin())
        .args([
            "--state-dir",
            &state_dir.display().to_string(),
            "sign-release",
            "--keygen",
            &key_file.display().to_string(),
            "--json",
        ])
        .output()
        .expect("run keygen");
    assert!(
        kg.status.success(),
        "{}",
        String::from_utf8_lossy(&kg.stderr)
    );
    let kg_stdout = String::from_utf8_lossy(&kg.stdout);
    assert!(!kg_stdout.contains("seed"));
    assert!(!kg_stdout.contains("ml_dsa_65_sk"));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&key_file)
            .expect("stat key")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
    }

    let key_raw: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&key_file).expect("read key")).expect("json");
    let debug_root_env = serde_json::json!({
        "ed25519_pubkey_hex": key_raw["ed25519_pubkey_hex"],
        "ml_dsa_65_pubkey_hex": key_raw["ml_dsa_65_pubkey_hex"]
    })
    .to_string();

    // 2. Build real tar.gz archive + dummy .so + web-assets-manifest.json
    let inner_bin = tmp.path().join("s3nomi-cli");
    std::fs::write(&inner_bin, b"#!/bin/sh\necho s3nomi-cli-v2\n").expect("write inner bin");
    let archive_name = format!("s3nomi-cli-{}.tar.gz", current_platform_target_key());
    let archive_path = out_dir.join(&archive_name);
    std::fs::create_dir_all(&out_dir).expect("mkdir out_dir");
    {
        let f = std::fs::File::create(&archive_path).expect("create tar.gz");
        let enc = GzEncoder::new(f, Compression::default());
        let mut tar_b = tar::Builder::new(enc);
        let mut hdr = tar::Header::new_gnu();
        let data = std::fs::read(&inner_bin).expect("read inner");
        hdr.set_size(data.len() as u64);
        hdr.set_mode(0o755);
        hdr.set_cksum();
        tar_b
            .append_data(&mut hdr, "bin/s3nomi-cli", &data[..])
            .expect("append tar");
        let enc = tar_b.into_inner().expect("finish tar");
        enc.finish().expect("finish gz");
    }

    let so_path = out_dir.join("librust_lib_s3nomi_app.so");
    std::fs::write(&so_path, b"ELF-dummy-shared-object-39.1").expect("write dummy so");
    let dll_path = out_dir.join("rust_lib_s3nomi_app.dll");
    std::fs::write(&dll_path, b"MZ-dummy-shared-library-43.4").expect("write dummy dll");

    let index_bytes = b"<!doctype html><html><title>s3nomi</title></html>".to_vec();
    let wasm_bytes = b"\x00asm\x01\x00\x00\x00verified-wasm-bytes".to_vec();
    let digest_entry = |bytes: &[u8]| ReleaseAssetDigest {
        size: bytes.len() as u64,
        sha256: hex::encode(Sha256::digest(bytes)),
        blake3: hex::encode(blake3::hash(bytes).as_bytes()),
        surface: Some(WebAssetSurface::Vault),
    };
    let web_manifest_file = tmp.path().join("web-assets-manifest.json");
    let web_manifest_json = serde_json::json!({
        "schema": "s3nomi-web-assets-v1",
        "assets": {
            "index.html": digest_entry(&index_bytes),
            "pkg/rust_lib_s3nomi_app_bg.wasm": digest_entry(&wasm_bytes)
        }
    });
    std::fs::write(&web_manifest_file, web_manifest_json.to_string()).expect("write web manifest");

    let cli_target_key = format!("s3nomi-cli-{}", current_platform_target_key());
    let target_spec = format!(
        "{cli_target_key}={}@bin/s3nomi-cli:{}",
        archive_path.display(),
        inner_bin.display()
    );

    let next_seq = COMPILED_MONOTONIC_SEQ + 1;
    let next_seq_str = next_seq.to_string();
    let min_seq_str = COMPILED_MONOTONIC_SEQ.to_string();
    let sign_out = Command::new(cli_bin())
        .args([
            "--state-dir",
            &state_dir.display().to_string(),
            "sign-release",
            "--version",
            "0.2.0",
            "--monotonic-seq",
            &next_seq_str,
            "--min-allowed-seq",
            &min_seq_str,
            "--target",
            &target_spec,
            "--web-assets-manifest",
            &web_manifest_file.display().to_string(),
            "--shared-lib",
            &so_path.display().to_string(),
            "--shared-lib",
            &dll_path.display().to_string(),
            "--signing-key-file",
            &key_file.display().to_string(),
            "--out-dir",
            &out_dir.display().to_string(),
        ])
        .output()
        .expect("run sign-release");
    assert!(
        sign_out.status.success(),
        "sign-release failed: {}",
        String::from_utf8_lossy(&sign_out.stderr)
    );
    assert!(
        out_dir.join("librust_lib_s3nomi_app.so.sig").is_file(),
        "expected librust_lib_s3nomi_app.so.sig"
    );
    assert!(
        out_dir.join("rust_lib_s3nomi_app.dll.sig").is_file(),
        "expected rust_lib_s3nomi_app.dll.sig"
    );
    let sums_text = std::fs::read_to_string(out_dir.join("SHA256SUMS")).expect("read SHA256SUMS");
    assert!(sums_text.contains("  librust_lib_s3nomi_app.so"));
    assert!(sums_text.contains("  rust_lib_s3nomi_app.dll"));

    // `--verify-embedded-root` must reject a freshly generated keypair that doesn't match compiled RELEASE_ROOT_PUBKEY.
    let verify_mismatch = Command::new(cli_bin())
        .args([
            "--state-dir",
            &state_dir.display().to_string(),
            "sign-release",
            "--verify-embedded-root",
            "--signing-key-file",
            &key_file.display().to_string(),
        ])
        .output()
        .expect("run verify-embedded-root");
    assert!(
        !verify_mismatch.status.success(),
        "sign-release --verify-embedded-root must reject mismatched signing key"
    );
    let mismatch_stderr = String::from_utf8_lossy(&verify_mismatch.stderr);
    assert!(
        mismatch_stderr.contains("RELEASE_ROOT_PUBKEY"),
        "expected RELEASE_ROOT_PUBKEY mismatch error, got: {mismatch_stderr}"
    );

    // `--print-rust-pubkey` emits a copy-pasteable RELEASE_ROOT_PUBKEY literal.
    let print_pk = Command::new(cli_bin())
        .args([
            "--state-dir",
            &state_dir.display().to_string(),
            "sign-release",
            "--print-rust-pubkey",
            "--signing-key-file",
            &key_file.display().to_string(),
        ])
        .output()
        .expect("run print-rust-pubkey");
    assert!(
        print_pk.status.success(),
        "print-rust-pubkey failed: {}",
        String::from_utf8_lossy(&print_pk.stderr)
    );
    let print_stdout = String::from_utf8_lossy(&print_pk.stdout);
    assert!(print_stdout.contains("pub const RELEASE_ROOT_PUBKEY: ReleaseRootPubkey ="));
    assert!(print_stdout.contains("ed25519_pubkey:"));
    assert!(print_stdout.contains("ml_dsa_65_pubkey:"));

    // Re-running `--keygen` against an existing key file must fail closed unless `--overwrite` is passed!
    let keygen_dup = Command::new(cli_bin())
        .args([
            "--state-dir",
            &state_dir.display().to_string(),
            "sign-release",
            "--keygen",
            &key_file.display().to_string(),
        ])
        .output()
        .expect("run duplicate keygen");
    assert!(
        !keygen_dup.status.success(),
        "sign-release --keygen must refuse overwriting an existing key file without --overwrite"
    );

    // `--keygen --overwrite` against a pre-existing 0644 dummy file must restore strict 0600 permissions!
    let overwrite_key_file = tmp.path().join("overwrite_key.json");
    std::fs::write(&overwrite_key_file, b"{}").expect("write dummy key file");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&overwrite_key_file, std::fs::Permissions::from_mode(0o644))
            .expect("chmod 0644");
    }
    let keygen_ovw = Command::new(cli_bin())
        .args([
            "--state-dir",
            &state_dir.display().to_string(),
            "sign-release",
            "--keygen",
            &overwrite_key_file.display().to_string(),
            "--overwrite",
        ])
        .output()
        .expect("run keygen --overwrite");
    assert!(keygen_ovw.status.success());
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let mode = std::fs::symlink_metadata(&overwrite_key_file)
            .expect("stat overwrite_key_file")
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600, "--keygen --overwrite must enforce 0600");
    }

    // Authenticated `--proxy` warning on stderr must redact proxy user:pass@ credentials!
    let auth_proxy_warn = Command::new(cli_bin())
        .args([
            "--state-dir",
            &state_dir.display().to_string(),
            "--proxy",
            "socks5h://opsecuser:UltraSecretProxyPass99@127.0.0.1:9050",
            "doctor",
            "--offline",
        ])
        .output()
        .expect("run doctor with auth proxy");
    assert!(auth_proxy_warn.status.success());
    let proxy_stderr = String::from_utf8_lossy(&auth_proxy_warn.stderr);
    assert!(
        !proxy_stderr.contains("UltraSecretProxyPass99"),
        "stderr leaked proxy password: {proxy_stderr}"
    );

    // 3. self-verify --offline
    let sv_ok = Command::new(cli_bin())
        .env("S3NOMI_DEBUG_TEST_ROOT_PUBKEY_JSON", &debug_root_env)
        .args([
            "--state-dir",
            &state_dir.display().to_string(),
            "self-verify",
            "--offline",
            "--artifacts-dir",
            &out_dir.display().to_string(),
        ])
        .output()
        .expect("run self-verify");
    assert!(
        sv_ok.status.success(),
        "self-verify failed: {}",
        String::from_utf8_lossy(&sv_ok.stderr)
    );
    assert!(String::from_utf8_lossy(&sv_ok.stdout).contains("Detached .so.sig OK"));

    // `self-verify --shared-lib <unverified_so>` with no `.sig` sibling must fail closed!
    let unsigned_so = tmp.path().join("libunsigned.so");
    std::fs::write(&unsigned_so, b"unsigned-elf-bytes").expect("write unsigned so");
    let sv_missing_sig = Command::new(cli_bin())
        .env("S3NOMI_DEBUG_TEST_ROOT_PUBKEY_JSON", &debug_root_env)
        .args([
            "--state-dir",
            &state_dir.display().to_string(),
            "self-verify",
            "--offline",
            "--shared-lib",
            &unsigned_so.display().to_string(),
        ])
        .output()
        .expect("run self-verify missing sig");
    assert!(
        !sv_missing_sig.status.success(),
        "self-verify --shared-lib must fail closed when <so>.sig is missing"
    );

    // 4. update --manifest <local> --apply --install-target <live_bin> --yes
    let staging_dir = tmp.path().join("staging");
    let install_target = tmp.path().join("installed_s3nomi_cli_bin");
    std::fs::write(&install_target, b"previous-cli-binary-bytes")
        .expect("write initial install_target binary");
    let upd_ok = Command::new(cli_bin())
        .env("S3NOMI_DEBUG_TEST_ROOT_PUBKEY_JSON", &debug_root_env)
        .args([
            "--state-dir",
            &state_dir.display().to_string(),
            "update",
            "--manifest",
            &out_dir
                .join("release-manifest.v1.json")
                .display()
                .to_string(),
            "--staging-dir",
            &staging_dir.display().to_string(),
            "--apply",
            "--install-target",
            &install_target.display().to_string(),
            "--yes",
            "--json",
        ])
        .output()
        .expect("run update");
    assert!(
        upd_ok.status.success(),
        "update failed: {}",
        String::from_utf8_lossy(&upd_ok.stderr)
    );
    let upd_json: serde_json::Value =
        serde_json::from_slice(&upd_ok.stdout).expect("parse update json");
    assert_eq!(upd_json["latest_version"], "0.2.0");
    assert_eq!(upd_json["latest_monotonic_seq"], next_seq);
    assert!(upd_json["inner_binary_path"].as_str().is_some());
    assert_eq!(
        upd_json["applied_binary_path"].as_str(),
        Some(install_target.display().to_string().as_str())
    );
    let aside_path =
        std::path::PathBuf::from(upd_json["renamed_aside_old_binary_path"].as_str().expect(
            "renamed_aside_old_binary_path must be populated when --apply replaces existing target",
        ));
    assert_eq!(
        std::fs::read(&aside_path).expect("read renamed-aside old binary"),
        b"previous-cli-binary-bytes"
    );
    assert_ne!(
        std::fs::read(&install_target).expect("read swapped install_target"),
        b"previous-cli-binary-bytes"
    );

    // Local-manifest `update --require-p2p-witness` with `--proxy` active must fail closed!
    let proxy_witness_conflict = Command::new(cli_bin())
        .env("S3NOMI_DEBUG_TEST_ROOT_PUBKEY_JSON", &debug_root_env)
        .args([
            "--state-dir",
            &state_dir.display().to_string(),
            "--proxy",
            "socks5h://127.0.0.1:9050",
            "update",
            "--manifest",
            &out_dir
                .join("release-manifest.v1.json")
                .display()
                .to_string(),
            "--require-p2p-witness",
            "--check-only",
        ])
        .output()
        .expect("run update proxy witness conflict");
    assert!(!proxy_witness_conflict.status.success());

    // 5. audit-web AND remote HTTP `update --manifest <http_url> --yes` against mock web server
    let mut routes = BTreeMap::new();
    routes.insert(
        "/latest.json".to_string(),
        (
            200,
            "application/json".to_string(),
            std::fs::read(out_dir.join("latest.json")).expect("read latest.json"),
        ),
    );
    routes.insert(
        format!("/{}", archive_path.file_name().unwrap().to_str().unwrap()),
        (
            200,
            "application/gzip".to_string(),
            std::fs::read(&archive_path).expect("read archive"),
        ),
    );
    routes.insert(
        "/web-assets-manifest.json".to_string(),
        (
            200,
            "application/json".to_string(),
            web_manifest_json.to_string().into_bytes(),
        ),
    );
    routes.insert(
        "/index.html".to_string(),
        (200, "text/html".to_string(), index_bytes.clone()),
    );
    routes.insert(
        "/pkg/rust_lib_s3nomi_app_bg.wasm".to_string(),
        (200, "application/wasm".to_string(), wasm_bytes.clone()),
    );
    let srv = StaticWebServer::start(routes);

    let audit_ok = Command::new(cli_bin())
        .env("S3NOMI_DEBUG_TEST_ROOT_PUBKEY_JSON", &debug_root_env)
        .args([
            "--state-dir",
            &state_dir.display().to_string(),
            "audit-web",
            &srv.url(),
            "--manifest",
            &out_dir
                .join("release-manifest.v1.json")
                .display()
                .to_string(),
            "--skip-p2p-witness",
        ])
        .output()
        .expect("run audit-web");
    assert!(
        audit_ok.status.success(),
        "audit-web failed: {}",
        String::from_utf8_lossy(&audit_ok.stderr)
    );

    // Remote HTTP `update --manifest http://127.0.0.1:<port>/latest.json --yes` downloads and extracts cleanly!
    let http_staging_dir = tmp.path().join("http_staging");
    let http_upd_ok = Command::new(cli_bin())
        .env("S3NOMI_DEBUG_TEST_ROOT_PUBKEY_JSON", &debug_root_env)
        .args([
            "--state-dir",
            &state_dir.display().to_string(),
            "update",
            "--manifest",
            &format!("{}/latest.json", srv.url()),
            "--staging-dir",
            &http_staging_dir.display().to_string(),
            "--yes",
            "--json",
        ])
        .output()
        .expect("run remote HTTP update");
    assert!(
        http_upd_ok.status.success(),
        "remote HTTP update failed: {}",
        String::from_utf8_lossy(&http_upd_ok.stderr)
    );
    let http_upd_json: serde_json::Value =
        serde_json::from_slice(&http_upd_ok.stdout).expect("parse http update json");
    assert_eq!(http_upd_json["latest_version"], "0.2.0");
    assert!(http_upd_json["inner_binary_path"].as_str().is_some());

    // Flip 1 byte in pkg/rust_lib_s3nomi_app_bg.wasm -> fail closed with diff!
    let mut flipped_wasm = wasm_bytes.clone();
    flipped_wasm[10] ^= 0x01;
    srv.routes.lock().expect("lock").insert(
        "/pkg/rust_lib_s3nomi_app_bg.wasm".to_string(),
        (200, "application/wasm".to_string(), flipped_wasm),
    );
    let audit_bad = Command::new(cli_bin())
        .env("S3NOMI_DEBUG_TEST_ROOT_PUBKEY_JSON", &debug_root_env)
        .args([
            "--state-dir",
            &state_dir.display().to_string(),
            "audit-web",
            &srv.url(),
            "--manifest",
            &out_dir
                .join("release-manifest.v1.json")
                .display()
                .to_string(),
            "--skip-p2p-witness",
        ])
        .output()
        .expect("run tampered audit-web");
    assert!(!audit_bad.status.success());
    let err_txt = String::from_utf8_lossy(&audit_bad.stderr);
    assert!(err_txt.contains("pkg/rust_lib_s3nomi_app_bg.wasm"));
    assert!(err_txt.contains("served bytes mismatch"));

    // Extra unattested asset -> fail closed!
    srv.routes.lock().expect("lock").insert(
        "/pkg/rust_lib_s3nomi_app_bg.wasm".to_string(),
        (200, "application/wasm".to_string(), wasm_bytes.clone()),
    );
    let extra_manifest = serde_json::json!({
        "schema": "s3nomi-web-assets-v1",
        "assets": {
            "index.html": digest_entry(&index_bytes),
            "pkg/rust_lib_s3nomi_app_bg.wasm": digest_entry(&wasm_bytes),
            "evil.js": digest_entry(b"alert(1)")
        }
    });
    srv.routes.lock().expect("lock").insert(
        "/web-assets-manifest.json".to_string(),
        (
            200,
            "application/json".to_string(),
            extra_manifest.to_string().into_bytes(),
        ),
    );
    let audit_extra = Command::new(cli_bin())
        .env("S3NOMI_DEBUG_TEST_ROOT_PUBKEY_JSON", &debug_root_env)
        .args([
            "--state-dir",
            &state_dir.display().to_string(),
            "audit-web",
            &srv.url(),
            "--manifest",
            &out_dir
                .join("release-manifest.v1.json")
                .display()
                .to_string(),
            "--skip-p2p-witness",
        ])
        .output()
        .expect("run extra asset audit-web");
    assert!(!audit_extra.status.success());
    assert!(String::from_utf8_lossy(&audit_extra.stderr).contains("evil.js"));
}

#[test]
fn test_cli_binary_guardian_mint_combine_and_offline_rescue() {
    let tmp = TempDirGuard::new("guardian_bin");
    let state_dir = tmp.path().join("state");
    let out_dir = tmp.path().join("guardian_out");

    let vk = [0x5Au8; 32];
    let vk_file = tmp.path().join("vk.hex");
    write_test_secret_file(&vk_file, format!("{}\n", hex::encode(vk)));

    let creds_file = tmp.path().join("creds.json");
    write_test_secret_file(
        &creds_file,
        serde_json::json!({
            "endpoint": "https://s3.s3nomi.net",
            "tenant": "Grandparent-40",
            "bucket": "sn-guardian123456",
            "access_key": "AK_BIN_TEST",
            "secret_key": "SK_BIN_SUPER_SECRET"
        })
        .to_string(),
    );

    let ndjson_manifest = tmp.path().join("coords.ndjson");
    std::fs::write(
        &ndjson_manifest,
        concat!(
            r#"{"key":"tax/2025.pdf","size":1234,"etag":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","datamap":"autonomi://deadbeef01","batch_offset":0,"file_length":1234,"is_latest":true,"standalone":true}"#,
            "\n",
            r#"{"key":"photos/family.png","size":5678,"etag":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","datamap":"autonomi://deadbeef02","batch_offset":1234,"file_length":5678,"is_latest":true,"standalone":false}"#,
            "\n"
        ),
    )
    .expect("write ndjson manifest");

    // 1. `s3nomi-cli guardian mint`
    let mint_out = Command::new(cli_bin())
        .args([
            "--state-dir",
            &state_dir.display().to_string(),
            "--credentials-file",
            &creds_file.display().to_string(),
            "--json",
            "guardian",
            "mint",
            "--master-key-file",
            &vk_file.display().to_string(),
            "--path-mode",
            "siv",
            "--threshold",
            "2",
            "--total",
            "3",
            "--manifest",
            &ndjson_manifest.display().to_string(),
            "--out-dir",
            &out_dir.display().to_string(),
        ])
        .output()
        .expect("run guardian mint");
    assert!(
        mint_out.status.success(),
        "guardian mint failed: {}",
        String::from_utf8_lossy(&mint_out.stderr)
    );
    let mint_json: serde_json::Value =
        serde_json::from_slice(&mint_out.stdout).expect("parse mint json");
    assert_eq!(mint_json["threshold"], 2);
    assert_eq!(mint_json["total"], 3);
    assert_eq!(mint_json["has_sealed_manifest"], true);
    let badge = mint_json["set_badge"].as_str().expect("set_badge");
    assert!(badge.starts_with('#') && badge.len() == 5);

    let s1 = out_dir.join("share-1.s3nomi-guardian");
    let kit2 = out_dir.join("share-2.s3nomi-guardian-kit");
    let s3 = out_dir.join("share-3.s3nomi-guardian");
    let svg1 = out_dir.join("share-1-fridge-sheet.svg");
    for p in [&s1, &kit2, &s3, &svg1] {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(p).expect("meta").permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
        #[cfg(windows)]
        {
            use std::os::windows::io::AsRawHandle;
            let f = std::fs::File::open(p).expect("open guardian output");
            rust_lib_s3nomi_app::fs_security::win32_security::verify_win32_owner_only_dacl_on_handle(
                f.as_raw_handle(),
                &p.display().to_string(),
            )
            .expect("guardian output must carry protected owner-only NTFS DACL");
        }
    }

    // 2. `s3nomi-cli guardian combine` redacts secrets by default.
    let combine_redacted = Command::new(cli_bin())
        .args([
            "--state-dir",
            &state_dir.display().to_string(),
            "--json",
            "guardian",
            "combine",
            "--share",
            &s1.display().to_string(),
            "--share",
            &s3.display().to_string(),
        ])
        .output()
        .expect("run combine redacted");
    assert!(combine_redacted.status.success());
    let redacted_stdout = String::from_utf8_lossy(&combine_redacted.stdout);
    assert!(!redacted_stdout.contains("AK_BIN_TEST"));
    assert!(!redacted_stdout.contains("SK_BIN_SUPER_SECRET"));
    assert!(!redacted_stdout.contains(&hex::encode(vk)));

    // 3. `s3nomi-cli guardian combine --reveal-secrets -o claim.json`
    let claim_out_path = tmp.path().join("recovered.claim.json");
    let combine_revealed = Command::new(cli_bin())
        .args([
            "--state-dir",
            &state_dir.display().to_string(),
            "--json",
            "guardian",
            "combine",
            "--share",
            &s1.display().to_string(),
            "--share",
            &kit2.display().to_string(),
            "--reveal-secrets",
            "-o",
            &claim_out_path.display().to_string(),
        ])
        .output()
        .expect("run combine revealed");
    assert!(combine_revealed.status.success());
    let rev_json: serde_json::Value =
        serde_json::from_slice(&combine_revealed.stdout).expect("parse revealed json");
    assert_eq!(rev_json["access_key"], "AK_BIN_TEST");
    assert_eq!(rev_json["secret_key"], "SK_BIN_SUPER_SECRET");
    assert_eq!(rev_json["vault_key_hex"], hex::encode(vk));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&claim_out_path)
            .expect("meta")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
    }

    // 4. `s3nomi-cli guardian rescue --share <s1> --share <kit2> --list --json`
    let rescue_out = Command::new(cli_bin())
        .args([
            "--state-dir",
            &state_dir.display().to_string(),
            "--json",
            "guardian",
            "rescue",
            "--share",
            &s1.display().to_string(),
            "--share",
            &kit2.display().to_string(),
            "--list",
        ])
        .output()
        .expect("run guardian rescue");
    assert!(
        rescue_out.status.success(),
        "guardian rescue failed: {}",
        String::from_utf8_lossy(&rescue_out.stderr)
    );
    let rescue_json: serde_json::Value =
        serde_json::from_slice(&rescue_out.stdout).expect("parse rescue json");
    assert_eq!(rescue_json["mode"], "offline_manifest_oob");
    assert_eq!(rescue_json["object_count"], 2);
    assert_eq!(rescue_json["set_badge"], badge);

    // 5. Duplicate share fails cleanly with GuardianDuplicateShare.
    let dup_out = Command::new(cli_bin())
        .args([
            "--state-dir",
            &state_dir.display().to_string(),
            "--json",
            "guardian",
            "combine",
            "--share",
            &s1.display().to_string(),
            "--share",
            &s1.display().to_string(),
        ])
        .output()
        .expect("run dup combine");
    assert!(!dup_out.status.success());
    assert!(String::from_utf8_lossy(&dup_out.stderr).contains("GuardianDuplicateShare"));
}

#[test]
fn test_cli_binary_claim_pair_rotate_profile_and_siv_interop() {
    use rust_lib_s3nomi_app::api::client::{
        ConnectionConfig, ObjectPathEncryptionMode, S3nomiSession,
    };
    use rust_lib_s3nomi_app::local_profile::{
        KitMode, ParsedRecoveryKitV1, ProfilePathMode, SEALED_PROFILE_MAGIC,
    };
    use rust_lib_s3nomi_app::s3_utils::is_reserved_vault_sentinel_key;
    use std::process::Stdio;

    #[derive(Clone)]
    struct BinObj {
        bytes: Vec<u8>,
        etag: String,
        datamap: String,
        standalone: bool,
        s3n_bind: Option<String>,
    }

    #[derive(Clone)]
    struct BinSealedBlob {
        sender_x25519_pk: String,
        mlkem768_ct: String,
        ciphertext: String,
    }

    #[derive(Clone)]
    struct BinSlotEntry {
        consume_token: String,
        app_x25519_pk: String,
        app_mlkem768_ek: String,
        sealed: Option<BinSealedBlob>,
    }

    #[derive(Default)]
    struct UnifiedMock {
        objects: BTreeMap<(String, String), BinObj>,
        next_idx: usize,
        slots: BTreeMap<String, BinSlotEntry>,
    }

    fn pct_decode(input: &str) -> String {
        let bytes = input.as_bytes();
        let mut out = Vec::with_capacity(bytes.len());
        let mut i = 0;
        while i < bytes.len() {
            if bytes[i] == b'%' && i + 2 < bytes.len() {
                if let Some(b) = std::str::from_utf8(&bytes[i + 1..i + 3])
                    .ok()
                    .and_then(|s| u8::from_str_radix(s, 16).ok())
                {
                    out.push(b);
                    i += 3;
                    continue;
                }
            }
            out.push(bytes[i]);
            i += 1;
        }
        String::from_utf8_lossy(&out).to_string()
    }

    fn qparam(query: &str, name: &str) -> Option<String> {
        query.split('&').filter(|p| !p.is_empty()).find_map(|p| {
            let (k, v) = p.split_once('=').unwrap_or((p, ""));
            (k == name).then(|| pct_decode(v))
        })
    }

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind unified mock");
    listener.set_nonblocking(true).expect("nonblocking");
    let addr = listener.local_addr().expect("addr");
    let origin = format!("http://{addr}");
    let stop = Arc::new(AtomicBool::new(false));
    let stop_bg = Arc::clone(&stop);
    let state_bg = Arc::new(Mutex::new(UnifiedMock::default()));
    let state_view = Arc::clone(&state_bg);
    let slot_ids = ["B7K4", "D9M2", "F3P8", "H6R5"];

    let srv_handle = std::thread::spawn(move || {
        while !stop_bg.load(Ordering::Acquire) {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    let _ = stream.set_nonblocking(false);
                    let mut reader = BufReader::new(stream.try_clone().expect("clone"));
                    let mut req_line = String::new();
                    if reader.read_line(&mut req_line).unwrap_or(0) == 0 {
                        continue;
                    }
                    let mut parts = req_line.split_whitespace();
                    let method = parts.next().unwrap_or("").to_string();
                    let target = parts.next().unwrap_or("/").to_string();
                    let (path, query) = target.split_once('?').unwrap_or((&target, ""));
                    let mut content_len = 0usize;
                    let mut hdrs = BTreeMap::new();
                    loop {
                        let mut line = String::new();
                        if reader.read_line(&mut line).unwrap_or(0) == 0 {
                            break;
                        }
                        let tr = line.trim_end_matches(['\r', '\n']);
                        if tr.is_empty() {
                            break;
                        }
                        if let Some((k, v)) = tr.split_once(':') {
                            let kl = k.trim().to_ascii_lowercase();
                            let vv = v.trim().to_string();
                            if kl == "content-length" {
                                content_len = vv.parse().unwrap_or(0);
                            }
                            hdrs.insert(kl, vv);
                        }
                    }
                    let mut body = vec![0u8; content_len];
                    if content_len > 0 {
                        let _ = reader.read_exact(&mut body);
                    }

                    let (code, resp_hdrs, resp_body): (u16, Vec<(String, String)>, Vec<u8>) = {
                        let mut st = state_bg.lock().expect("lock unified");
                        if method == "POST" && path == "/api/pair/init" {
                            let req: serde_json::Value =
                                serde_json::from_slice(&body).expect("pair init");
                            let idx = st.next_idx;
                            st.next_idx += 1;
                            let sid = slot_ids[idx % slot_ids.len()].to_string();
                            let tok = format!("bin_tok_{idx}");
                            st.slots.insert(
                                sid.clone(),
                                BinSlotEntry {
                                    consume_token: tok.clone(),
                                    app_x25519_pk: req["app_x25519_pk"]
                                        .as_str()
                                        .unwrap_or("")
                                        .to_string(),
                                    app_mlkem768_ek: req["app_mlkem768_ek"]
                                        .as_str()
                                        .unwrap_or("")
                                        .to_string(),
                                    sealed: None,
                                },
                            );
                            (
                                200,
                                vec![("Content-Type".into(), "application/json".into())],
                                serde_json::json!({
                                    "slot_id": sid,
                                    "consume_token": tok,
                                    "expires_in": 120
                                })
                                .to_string()
                                .into_bytes(),
                            )
                        } else if method == "GET" && path == "/api/pair/lookup" {
                            let sid = qparam(query, "slot").unwrap_or_default();
                            if let Some(entry) = st.slots.get(&sid) {
                                (
                                    200,
                                    vec![("Content-Type".into(), "application/json".into())],
                                    serde_json::json!({
                                        "slot_id": sid,
                                        "app_x25519_pk": entry.app_x25519_pk,
                                        "app_mlkem768_ek": entry.app_mlkem768_ek
                                    })
                                    .to_string()
                                    .into_bytes(),
                                )
                            } else {
                                (404, vec![], b"{}".to_vec())
                            }
                        } else if method == "POST" && path == "/api/pair/seal" {
                            let req: serde_json::Value =
                                serde_json::from_slice(&body).expect("pair seal");
                            let sid = req["slot_id"].as_str().unwrap_or("");
                            if let Some(entry) = st.slots.get_mut(sid) {
                                entry.sealed = Some(BinSealedBlob {
                                    sender_x25519_pk: req["sender_x25519_pk"]
                                        .as_str()
                                        .unwrap_or("")
                                        .to_string(),
                                    mlkem768_ct: req["mlkem768_ct"]
                                        .as_str()
                                        .unwrap_or("")
                                        .to_string(),
                                    ciphertext: req["ciphertext"]
                                        .as_str()
                                        .unwrap_or("")
                                        .to_string(),
                                });
                                (
                                    200,
                                    vec![("Content-Type".into(), "application/json".into())],
                                    b"{\"ok\":true}".to_vec(),
                                )
                            } else {
                                (404, vec![], b"{}".to_vec())
                            }
                        } else if method == "POST" && path == "/api/pair/consume" {
                            let req: serde_json::Value =
                                serde_json::from_slice(&body).expect("pair consume");
                            assert!(
                                req.get("consume_token").is_none(),
                                "consume_token must not be sent in /api/pair/consume JSON body"
                            );
                            let sid = req["slot_id"].as_str().unwrap_or("");
                            let auth_hdr =
                                hdrs.get("authorization").map(String::as_str).unwrap_or("");
                            if let Some(entry) = st.slots.get(sid).cloned() {
                                let expected_auth = format!("Bearer {}", entry.consume_token);
                                if auth_hdr != expected_auth {
                                    (401, vec![], b"{}".to_vec())
                                } else if let Some(blob) = entry.sealed {
                                    st.slots.remove(sid);
                                    (
                                        200,
                                        vec![("Content-Type".into(), "application/json".into())],
                                        serde_json::json!({
                                            "sender_x25519_pk": blob.sender_x25519_pk,
                                            "mlkem768_ct": blob.mlkem768_ct,
                                            "ciphertext": blob.ciphertext
                                        })
                                        .to_string()
                                        .into_bytes(),
                                    )
                                } else {
                                    (
                                        202,
                                        vec![("Content-Type".into(), "application/json".into())],
                                        b"{\"status\":\"pending\"}".to_vec(),
                                    )
                                }
                            } else {
                                (404, vec![], b"{}".to_vec())
                            }
                        } else if method == "GET" && path == "/" {
                            let xml = "<ListAllMyBucketsResult><Owner><ID>bin-tenant</ID></Owner><Buckets><Bucket><Name>bin-siv-bucket</Name></Bucket></Buckets></ListAllMyBucketsResult>";
                            (
                                200,
                                vec![("x-s3nomi-tenant-id".into(), "bin-tenant".into())],
                                xml.as_bytes().to_vec(),
                            )
                        } else if method == "GET" && path == "/metrics" {
                            (200, vec![], Vec::new())
                        } else if let Some(rb) = path.strip_prefix("/_s3nomi/manifest/") {
                            let bucket = pct_decode(rb.trim_matches('/'));
                            let prefix = qparam(query, "prefix").unwrap_or_default();
                            let entries: Vec<serde_json::Value> = st
                                .objects
                                .iter()
                                .filter(|((b, k), _)| {
                                    b == &bucket && (prefix.is_empty() || k.starts_with(&prefix))
                                })
                                .map(|((_, k), o)| {
                                    serde_json::json!({
                                        "key": k,
                                        "size": o.bytes.len(),
                                        "etag": o.etag,
                                        "datamap": o.datamap,
                                        "batch_offset": 0,
                                        "file_length": o.bytes.len(),
                                        "created_at": "2026-12-13T00:00:00Z",
                                        "version_id": "v1",
                                        "is_latest": true,
                                        "standalone": o.standalone,
                                        "s3n_bind": o.s3n_bind
                                    })
                                })
                                .collect();
                            (
                                200,
                                vec![("Content-Type".into(), "application/json".into())],
                                serde_json::Value::Array(entries).to_string().into_bytes(),
                            )
                        } else {
                            let tr = path.trim_start_matches('/');
                            let (b_raw, k_raw) = tr.split_once('/').unwrap_or((tr, ""));
                            let b = pct_decode(b_raw);
                            let k = pct_decode(k_raw);
                            if k.is_empty() && method == "GET" {
                                let prefix = qparam(query, "prefix").unwrap_or_default();
                                let mut xml = format!("<ListBucketResult><Name>{b}</Name><Prefix>{prefix}</Prefix><IsTruncated>false</IsTruncated>");
                                for ((ob, ok), o) in &st.objects {
                                    if ob == &b && (prefix.is_empty() || ok.starts_with(&prefix)) {
                                        xml.push_str(&format!(
                                            "<Contents><Key>{ok}</Key><LastModified>2026-12-13T00:00:00Z</LastModified><ETag>\"{}\"</ETag><Size>{}</Size></Contents>",
                                            o.etag,
                                            o.bytes.len()
                                        ));
                                    }
                                }
                                xml.push_str("</ListBucketResult>");
                                (200, vec![], xml.into_bytes())
                            } else {
                                match method.as_str() {
                                    "PUT" => {
                                        let etag = hex::encode(blake3::hash(&body).as_bytes());
                                        let standalone = hdrs
                                            .get("x-s3nomi-standalone")
                                            .is_some_and(|v| v == "true");
                                        let is_sync =
                                            hdrs.get("x-s3nomi-sync").is_some_and(|v| v == "true")
                                                || standalone;
                                        let dm = if is_sync {
                                            format!("autonomi://bin{etag}")
                                        } else {
                                            "spooled".to_string()
                                        };
                                        let bind = hdrs.get("x-amz-meta-s3n-bind").cloned();
                                        st.objects.insert(
                                            (b, k),
                                            BinObj {
                                                bytes: body.clone(),
                                                etag: etag.clone(),
                                                datamap: dm.clone(),
                                                standalone,
                                                s3n_bind: bind.clone(),
                                            },
                                        );
                                        let mut out_h = vec![
                                            ("ETag".into(), format!("\"{etag}\"")),
                                            ("x-amz-meta-batch-offset".into(), "0".into()),
                                            (
                                                "x-amz-meta-file-length".into(),
                                                body.len().to_string(),
                                            ),
                                            (
                                                "x-amz-meta-standalone".into(),
                                                standalone.to_string(),
                                            ),
                                        ];
                                        if let Some(bv) = bind {
                                            out_h.push(("x-amz-meta-s3n-bind".into(), bv));
                                        }
                                        (200, out_h, Vec::new())
                                    }
                                    "HEAD" | "GET" => {
                                        if let Some(o) = st.objects.get(&(b, k)).cloned() {
                                            let mut out_h = vec![
                                                ("ETag".into(), format!("\"{}\"", o.etag)),
                                                (
                                                    "Content-Length".into(),
                                                    o.bytes.len().to_string(),
                                                ),
                                                ("x-amz-meta-batch-offset".into(), "0".into()),
                                                (
                                                    "x-amz-meta-file-length".into(),
                                                    o.bytes.len().to_string(),
                                                ),
                                                (
                                                    "x-amz-meta-standalone".into(),
                                                    o.standalone.to_string(),
                                                ),
                                            ];
                                            if let Some(bv) = o.s3n_bind {
                                                out_h.push(("x-amz-meta-s3n-bind".into(), bv));
                                            }
                                            if method == "HEAD" {
                                                (200, out_h, Vec::new())
                                            } else if let Some(rv) = hdrs.get("range") {
                                                if let Some(spec) = rv.strip_prefix("bytes=") {
                                                    let (s_s, e_s) =
                                                        spec.split_once('-').unwrap_or(("0", ""));
                                                    let start = s_s.parse::<usize>().unwrap_or(0);
                                                    let end = e_s
                                                        .parse::<usize>()
                                                        .unwrap_or(o.bytes.len().saturating_sub(1))
                                                        .min(o.bytes.len().saturating_sub(1));
                                                    out_h.push((
                                                        "Content-Range".into(),
                                                        format!(
                                                            "bytes {start}-{end}/{}",
                                                            o.bytes.len()
                                                        ),
                                                    ));
                                                    (206, out_h, o.bytes[start..=end].to_vec())
                                                } else {
                                                    (200, out_h, o.bytes)
                                                }
                                            } else {
                                                (200, out_h, o.bytes)
                                            }
                                        } else {
                                            (404, vec![], Vec::new())
                                        }
                                    }
                                    "DELETE" => {
                                        st.objects.remove(&(b, k));
                                        (204, vec![], Vec::new())
                                    }
                                    _ => (405, vec![], Vec::new()),
                                }
                            }
                        }
                    };
                    let mut raw = format!(
                        "HTTP/1.1 {code} OK\r\nContent-Length: {}\r\nConnection: close\r\n",
                        resp_body.len()
                    );
                    for (k, v) in resp_hdrs {
                        raw.push_str(&format!("{k}: {v}\r\n"));
                    }
                    raw.push_str("\r\n");
                    let _ = stream.write_all(raw.as_bytes());
                    if method != "HEAD" && !resp_body.is_empty() {
                        let _ = stream.write_all(&resp_body);
                    }
                    let _ = stream.flush();
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(std::time::Duration::from_millis(5));
                }
                Err(_) => break,
            }
        }
    });

    let tmp = TempDirGuard::new("claim_pair_rot_siv_bin");
    let state_dir = tmp.path().join("state");
    let vk = [0x94u8; 32];
    let claim_kit = ParsedRecoveryKitV1 {
        mode: KitMode::Claim,
        endpoint: origin.clone(),
        tenant: "bin-tenant".to_string(),
        bucket: "bin-siv-bucket".to_string(),
        access_key: "BIN_ORIG_AK".to_string(),
        secret_key: "BIN_ORIG_SK".to_string(),
        vault_key: Some(vk),
        path_mode: ProfilePathMode::Siv,
    };
    let claim_path = tmp.path().join("bin_claim.s3nomi-kit");
    write_test_secret_file(
        &claim_path,
        claim_kit.to_canonical_json_bytes().expect("claim json"),
    );

    // 1. Subprocess `s3nomi-cli claim --seal-profile` + `doctor --profile` binary S3PF anti-downgrade check.
    let prof_claimed = tmp.path().join("claimed.s3nomi-profile.v3");
    let claim_out = Command::new(cli_bin())
        .env("S3NOMI_TEST_BIN_LP", "binary-local-pin-88")
        .args([
            "--state-dir",
            &state_dir.display().to_string(),
            "--local-passphrase-env",
            "S3NOMI_TEST_BIN_LP",
            "--json",
            "claim",
            "--input",
            &claim_path.display().to_string(),
            "--seal-profile",
            &prof_claimed.display().to_string(),
            "--allow-low-entropy-pin",
        ])
        .output()
        .expect("run bin claim");
    assert!(
        claim_out.status.success(),
        "bin claim failed: {}",
        String::from_utf8_lossy(&claim_out.stderr)
    );
    let claim_json: serde_json::Value =
        serde_json::from_slice(&claim_out.stdout).expect("parse claim json");
    assert_eq!(claim_json["path_mode"], "siv");
    assert_eq!(claim_json["canary_verified"], true);
    let raw_prof = std::fs::read(&prof_claimed).expect("read prof");
    assert!(raw_prof.starts_with(&SEALED_PROFILE_MAGIC));

    let doc_s3pf = Command::new(cli_bin())
        .args([
            "--state-dir",
            &state_dir.display().to_string(),
            "doctor",
            "--offline",
            "--profile",
            &prof_claimed.display().to_string(),
        ])
        .output()
        .expect("doctor binary profile");
    assert!(doc_s3pf.status.success());

    let mut downgraded_prof = raw_prof;
    downgraded_prof[8..12].copy_from_slice(&0u32.to_be_bytes());
    let downgraded_path = tmp.path().join("downgraded_bin.s3nomi-profile.v3");
    write_test_secret_file(&downgraded_path, &downgraded_prof);
    let doc_downgrade = Command::new(cli_bin())
        .args([
            "--state-dir",
            &state_dir.display().to_string(),
            "doctor",
            "--offline",
            "--profile",
            &downgraded_path.display().to_string(),
        ])
        .output()
        .expect("doctor downgraded s3pf");
    assert!(!doc_downgrade.status.success());

    // 2. Two-process `s3nomi-cli pair` receiver <-> sender against loopback mock relay -> seals `paired.v3`.
    let paired_prof = tmp.path().join("paired.s3nomi-profile.v3");
    let mut recv_child = Command::new(cli_bin())
        .env("S3NOMI_TEST_BIN_LP", "binary-local-pin-88")
        .args([
            "--state-dir",
            &state_dir.display().to_string(),
            "--local-passphrase-env",
            "S3NOMI_TEST_BIN_LP",
            "--json",
            "pair",
            "--site-origin",
            &origin,
            "--timeout-secs",
            "20",
            "--poll-interval-ms",
            "50",
            "--seal-profile",
            &paired_prof.display().to_string(),
            "--allow-low-entropy-pin",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn pair receiver");

    let recv_stderr = recv_child.stderr.take().expect("stderr");
    let mut err_reader = BufReader::new(recv_stderr);
    let mut code_opt = None;
    let mut err_buf = String::new();
    for _ in 0..20 {
        let mut line = String::new();
        if err_reader.read_line(&mut line).unwrap_or(0) == 0 {
            break;
        }
        err_buf.push_str(&line);
        if let Some(idx) = line.find("PAIRING CODE") {
            if let Some((_, rhs)) = line[idx..].rsplit_once(':') {
                code_opt = Some(rhs.trim().to_string());
                break;
            }
        }
    }
    let pair_code = code_opt.unwrap_or_else(|| panic!("missing pairing code in stderr: {err_buf}"));

    let send_out = Command::new(cli_bin())
        .args([
            "--state-dir",
            &state_dir.display().to_string(),
            "--json",
            "pair",
            "--site-origin",
            &origin,
            "--send-code",
            &pair_code,
            "--send-kit",
            &claim_path.display().to_string(),
        ])
        .output()
        .expect("run pair sender");
    assert!(
        send_out.status.success(),
        "pair sender failed: {}",
        String::from_utf8_lossy(&send_out.stderr)
    );

    let recv_out = recv_child.wait_with_output().expect("wait pair receiver");
    assert!(
        recv_out.status.success(),
        "pair receiver failed: {}",
        err_buf
    );
    let recv_json: serde_json::Value =
        serde_json::from_slice(&recv_out.stdout).expect("parse pair recv json");
    assert_eq!(recv_json["mode"], "receive");
    assert_eq!(recv_json["canary_verified"], true);

    // 3. Subprocess `s3nomi-cli rotate --offline` re-seals `paired.v3`.
    let rot_kit = ParsedRecoveryKitV1 {
        mode: KitMode::Rotate,
        endpoint: origin.clone(),
        tenant: "bin-tenant".to_string(),
        bucket: String::new(),
        access_key: "BIN_ROTATED_AK".to_string(),
        secret_key: "BIN_ROTATED_SK".to_string(),
        vault_key: None,
        path_mode: ProfilePathMode::Cleartext,
    };
    let rot_path = tmp.path().join("bin_rotate.kit");
    write_test_secret_file(
        &rot_path,
        rot_kit.to_canonical_json_bytes().expect("rot bytes"),
    );

    let rot_out = Command::new(cli_bin())
        .env("S3NOMI_TEST_BIN_LP", "binary-local-pin-88")
        .args([
            "--state-dir",
            &state_dir.display().to_string(),
            "--profile",
            &paired_prof.display().to_string(),
            "--local-passphrase-env",
            "S3NOMI_TEST_BIN_LP",
            "--kit",
            &rot_path.display().to_string(),
            "--json",
            "rotate",
            "--offline",
            "--allow-low-entropy-pin",
        ])
        .output()
        .expect("run rotate");
    assert!(
        rot_out.status.success(),
        "bin rotate failed: {}",
        String::from_utf8_lossy(&rot_out.stderr)
    );
    let rot_json: serde_json::Value =
        serde_json::from_slice(&rot_out.stdout).expect("parse rotate json");
    assert_eq!(rot_json["resealed_profile"], true);
    assert_eq!(rot_json["access_key"], "BIN_ROTATED_AK");
    assert_eq!(rot_json["path_mode"], "siv");

    // 4. Subprocess `put` -> `ls` -> `get` using `--profile paired.v3` in SIV mode + S3nomiSession interop!
    let src_file = tmp.path().join("bin_notes.txt");
    std::fs::write(&src_file, b"Binary SIV interop content 2026").expect("write");
    let put_out = Command::new(cli_bin())
        .env("S3NOMI_TEST_BIN_LP", "binary-local-pin-88")
        .args([
            "--state-dir",
            &state_dir.display().to_string(),
            "--profile",
            &paired_prof.display().to_string(),
            "--local-passphrase-env",
            "S3NOMI_TEST_BIN_LP",
            "--json",
            "put",
            "--standalone",
            &src_file.display().to_string(),
            "s3://bin-siv-bucket/notes/2026/bin_notes.txt",
        ])
        .output()
        .expect("run put with --profile");
    assert!(
        put_out.status.success(),
        "bin put failed: {}",
        String::from_utf8_lossy(&put_out.stderr)
    );

    {
        let st = state_view.lock().expect("lock view");
        let wire_keys: Vec<&String> = st
            .objects
            .keys()
            .filter(|(b, k)| b == "bin-siv-bucket" && !is_reserved_vault_sentinel_key(k))
            .map(|(_, k)| k)
            .collect();
        assert_eq!(wire_keys.len(), 1);
        assert!(!wire_keys[0].contains("notes"));
        assert!(!wire_keys[0].contains("bin_notes"));
    }

    let ls_out = Command::new(cli_bin())
        .env("S3NOMI_TEST_BIN_LP", "binary-local-pin-88")
        .args([
            "--state-dir",
            &state_dir.display().to_string(),
            "--profile",
            &paired_prof.display().to_string(),
            "--local-passphrase-env",
            "S3NOMI_TEST_BIN_LP",
            "--json",
            "ls",
            "s3://bin-siv-bucket/notes/",
        ])
        .output()
        .expect("run ls with --profile");
    assert!(ls_out.status.success());
    let ls_json: serde_json::Value = serde_json::from_slice(&ls_out.stdout).expect("ls json");
    assert_eq!(ls_json["objects"][0]["key"], "notes/2026/bin_notes.txt");

    let dl_out_path = tmp.path().join("bin_dl.txt");
    let get_out = Command::new(cli_bin())
        .env("S3NOMI_TEST_BIN_LP", "binary-local-pin-88")
        .args([
            "--state-dir",
            &state_dir.display().to_string(),
            "--profile",
            &paired_prof.display().to_string(),
            "--local-passphrase-env",
            "S3NOMI_TEST_BIN_LP",
            "--json",
            "get",
            "--force-gateway-https",
            "s3://bin-siv-bucket/notes/2026/bin_notes.txt",
            "-o",
            &dl_out_path.display().to_string(),
        ])
        .output()
        .expect("run get with --profile");
    assert!(get_out.status.success());
    assert_eq!(
        std::fs::read(&dl_out_path).expect("read dl"),
        b"Binary SIV interop content 2026"
    );

    // GUI S3nomiSession using rotated claim reads exact same CLI-uploaded SIV file cleanly!
    let gui_rot = S3nomiSession::new(ConnectionConfig::default_config());
    let mut rotated_claim = claim_kit;
    rotated_claim.access_key = "BIN_ROTATED_AK".to_string();
    rotated_claim.secret_key = "BIN_ROTATED_SK".to_string();
    gui_rot
        .import_kit_or_token_from_bytes(
            rotated_claim
                .to_canonical_json_bytes()
                .expect("rot")
                .to_vec(),
            rust_lib_s3nomi_app::api::client::VaultUnlockPosture::ColdKitOrGuardian,
        )
        .expect("gui import");
    assert_eq!(
        gui_rot.get_object_path_encryption_mode(),
        ObjectPathEncryptionMode::EncryptedSiv
    );
    gui_rot.verify_and_connect().expect("gui verify");
    gui_rot.sync_from_gateway().expect("gui sync");
    let payload = gui_rot
        .download_object_to_payload("notes/2026/bin_notes.txt".to_string())
        .expect("gui dl");
    assert_eq!(payload.into_bytes(), b"Binary SIV interop content 2026");

    stop.store(true, Ordering::Release);
    let _ = TcpStream::connect(addr);
    let _ = srv_handle.join();
}

#[test]
fn cli_sign_release_artifacts_dir_enables_update_apply_and_sign_ffi_lib_stays_isolated() {
    let tmp = TempDirGuard::new("s3nomi_artifacts_dir_apply");
    let state_dir = tmp.path().join("state");
    let artifacts_dir = tmp.path().join("artifacts");
    let bundle_dir = tmp.path().join("bundle");
    std::fs::create_dir_all(&artifacts_dir).expect("mkdir artifacts");
    std::fs::create_dir_all(&bundle_dir).expect("mkdir bundle");

    let key_file = tmp.path().join("release_key.json");
    let keygen_out = Command::new(cli_bin())
        .args([
            "--state-dir",
            &state_dir.display().to_string(),
            "sign-release",
            "--keygen",
            &key_file.display().to_string(),
        ])
        .output()
        .expect("run keygen");
    assert!(
        keygen_out.status.success(),
        "keygen failed: {}",
        String::from_utf8_lossy(&keygen_out.stderr)
    );
    let key_json: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&key_file).expect("read key")).expect("parse key");
    let debug_root_env = serde_json::json!({
        "ed25519_pubkey_hex": key_json["ed25519_pubkey_hex"].as_str().expect("ed pk"),
        "ml_dsa_65_pubkey_hex": key_json["ml_dsa_65_pubkey_hex"].as_str().expect("ml pk"),
    })
    .to_string();

    // Build a CLI .tar.gz for the current platform + universal Android APK inside artifacts_dir.
    let cli_archive_name = format!("s3nomi-cli-1.0.4-{}.tar.gz", current_platform_target_key());
    let new_cli_bytes = b"#!/bin/sh\necho s3nomi-cli-upgraded\n";
    {
        let f = std::fs::File::create(artifacts_dir.join(&cli_archive_name)).expect("create gz");
        let enc = GzEncoder::new(f, Compression::default());
        let mut tar_b = tar::Builder::new(enc);
        let mut hdr = tar::Header::new_gnu();
        hdr.set_size(new_cli_bytes.len() as u64);
        hdr.set_mode(0o755);
        hdr.set_cksum();
        tar_b
            .append_data(&mut hdr, "bin/s3nomi-cli", &new_cli_bytes[..])
            .expect("append bin");
        tar_b
            .into_inner()
            .expect("finish tar")
            .finish()
            .expect("finish gz");
    }
    let apk_name = "s3nomi-app-1.0.4-android-universal.apk";
    std::fs::write(artifacts_dir.join(apk_name), b"universal-apk-fixture").expect("write apk");

    let next_seq = (COMPILED_MONOTONIC_SEQ + 2).to_string();
    let sign_out = Command::new(cli_bin())
        .args([
            "--state-dir",
            &state_dir.display().to_string(),
            "sign-release",
            "--version",
            "1.0.4",
            "--monotonic-seq",
            &next_seq,
            "--artifacts-dir",
            &artifacts_dir.display().to_string(),
            "--signing-key-file",
            &key_file.display().to_string(),
            "--out-dir",
            &artifacts_dir.display().to_string(),
        ])
        .output()
        .expect("run sign-release --artifacts-dir");
    assert!(
        sign_out.status.success(),
        "sign-release --artifacts-dir failed: {}",
        String::from_utf8_lossy(&sign_out.stderr)
    );

    let manifest_path = artifacts_dir.join("release-manifest.v1.json");
    let manifest_val: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&manifest_path).expect("read manifest"))
            .expect("parse manifest");
    let cli_target_key = format!("s3nomi-cli-{}", current_platform_target_key());
    let expected_inner_b3 = hex::encode(blake3::hash(new_cli_bytes).as_bytes());
    assert_eq!(
        manifest_val["targets"][&cli_target_key]["inner_binary_rel_path"].as_str(),
        Some("bin/s3nomi-cli")
    );
    assert_eq!(
        manifest_val["targets"][&cli_target_key]["inner_binary_blake3"].as_str(),
        Some(expected_inner_b3.as_str())
    );
    for abi_key in ["android-arm64", "android-armv7", "android-x86_64"] {
        assert_eq!(
            manifest_val["targets"][abi_key]["filename"].as_str(),
            Some(apk_name)
        );
        assert!(manifest_val["targets"][abi_key]["inner_binary_blake3"].is_null());
    }
    let sums_text = std::fs::read_to_string(artifacts_dir.join("SHA256SUMS")).expect("read sums");
    assert_eq!(
        sums_text
            .lines()
            .filter(|line| line.ends_with(apk_name))
            .count(),
        1
    );

    // End-to-end `update --apply` succeeds using the manifest generated strictly from `--artifacts-dir`.
    let staging_dir = tmp.path().join("staging");
    let install_target = tmp.path().join("live_s3nomi_cli");
    std::fs::write(&install_target, b"old-cli-binary").expect("write old cli");
    let upd_out = Command::new(cli_bin())
        .env("S3NOMI_DEBUG_TEST_ROOT_PUBKEY_JSON", &debug_root_env)
        .args([
            "--state-dir",
            &state_dir.display().to_string(),
            "update",
            "--manifest",
            &manifest_path.display().to_string(),
            "--staging-dir",
            &staging_dir.display().to_string(),
            "--apply",
            "--install-target",
            &install_target.display().to_string(),
            "--yes",
        ])
        .output()
        .expect("run update --apply");
    assert!(
        upd_out.status.success(),
        "update --apply failed: {}",
        String::from_utf8_lossy(&upd_out.stderr)
    );
    assert_eq!(
        std::fs::read(&install_target).expect("read updated cli"),
        new_cli_bytes
    );

    // Standalone `sign-ffi-lib` writes only <lib>.sig into bundle_dir and passes `self-verify`.
    let bundled_so = bundle_dir.join("librust_lib_s3nomi_app.so");
    std::fs::write(&bundled_so, b"\x7fELF-bundled-so-fixture").expect("write bundled so");
    let sign_lib_out = Command::new(cli_bin())
        .args([
            "--state-dir",
            &state_dir.display().to_string(),
            "sign-ffi-lib",
            "--shared-lib",
            &bundled_so.display().to_string(),
            "--signing-key-file",
            &key_file.display().to_string(),
        ])
        .output()
        .expect("run sign-ffi-lib");
    assert!(
        sign_lib_out.status.success(),
        "sign-ffi-lib failed: {}",
        String::from_utf8_lossy(&sign_lib_out.stderr)
    );
    let mut bundle_entries: Vec<String> = std::fs::read_dir(&bundle_dir)
        .expect("readdir bundle")
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    bundle_entries.sort();
    assert_eq!(
        bundle_entries,
        vec![
            "librust_lib_s3nomi_app.so".to_string(),
            "librust_lib_s3nomi_app.so.sig".to_string(),
        ]
    );

    let sv_bundle = Command::new(cli_bin())
        .env("S3NOMI_DEBUG_TEST_ROOT_PUBKEY_JSON", &debug_root_env)
        .args([
            "--state-dir",
            &state_dir.display().to_string(),
            "self-verify",
            "--offline",
            "--shared-lib",
            &bundled_so.display().to_string(),
        ])
        .output()
        .expect("run self-verify on bundle");
    assert!(
        sv_bundle.status.success(),
        "self-verify on sign-ffi-lib output failed: {}",
        String::from_utf8_lossy(&sv_bundle.stderr)
    );

    // `self-verify --offline --artifacts-dir` fails closed when a manifested archive is missing.
    std::fs::remove_file(artifacts_dir.join(apk_name)).expect("delete apk");
    let sv_missing = Command::new(cli_bin())
        .env("S3NOMI_DEBUG_TEST_ROOT_PUBKEY_JSON", &debug_root_env)
        .args([
            "--state-dir",
            &state_dir.display().to_string(),
            "self-verify",
            "--offline",
            "--artifacts-dir",
            &artifacts_dir.display().to_string(),
        ])
        .output()
        .expect("run self-verify missing archive");
    assert!(!sv_missing.status.success());
}

#[test]
fn cli_help_documents_global_ipv4_only_flag() {
    let out = Command::new(cli_bin())
        .arg("--help")
        .output()
        .expect("run s3nomi-cli --help");
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("--ipv4-only"),
        "expected --ipv4-only in --help output: {stdout}"
    );
}

#[test]
fn cli_ipv4_only_flag_rejects_ipv6_only_custom_seed_fail_closed() {
    let tmp = TempDirGuard::new("ipv4_only_flag_v6_seed");
    let out = Command::new(cli_bin())
        .args([
            "--json",
            "--ipv4-only",
            "--state-dir",
            &tmp.path().display().to_string(),
            "--oob-seed",
            "/ip6/2001:db8::1/udp/12000/quic",
            "doctor",
            "--offline",
        ])
        .output()
        .expect("run s3nomi-cli --ipv4-only with ipv6-only seed");
    assert!(
        !out.status.success(),
        "expected failure for IPv6-only seed under --ipv4-only"
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("InvalidEndpoint"),
        "expected InvalidEndpoint error, got: {stderr}"
    );
    assert!(
        stderr.contains("/ip6/"),
        "expected /ip6/ diagnostic detail, got: {stderr}"
    );
}

#[test]
fn cli_ipv4_only_env_var_rejects_ipv6_only_custom_seed_fail_closed() {
    let tmp = TempDirGuard::new("ipv4_only_env_v6_seed");
    for val in ["1", "true"] {
        let out = Command::new(cli_bin())
            .env("S3NOMI_IPV4_ONLY", val)
            .args([
                "--state-dir",
                &tmp.path().display().to_string(),
                "--oob-seed",
                "/ip6/2001:db8::2/udp/12000/quic",
                "doctor",
                "--offline",
            ])
            .output()
            .expect("run s3nomi-cli with S3NOMI_IPV4_ONLY");
        assert!(
            !out.status.success(),
            "expected failure for IPv6-only seed under S3NOMI_IPV4_ONLY={val}"
        );
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains("InvalidEndpoint"),
            "expected InvalidEndpoint error for S3NOMI_IPV4_ONLY={val}, got: {stderr}"
        );
    }
}

#[test]
fn cli_ipv4_only_flag_allows_mixed_ipv6_and_ipv4_seeds_by_filtering_ipv6() {
    let tmp = TempDirGuard::new("ipv4_only_mixed_seeds");
    let out = Command::new(cli_bin())
        .args([
            "--ipv4-only",
            "--state-dir",
            &tmp.path().display().to_string(),
            "--oob-seed",
            "/ip6/2001:db8::1/udp/12000/quic",
            "--oob-seed",
            "/ip4/198.51.100.10/udp/12001/quic",
            "doctor",
            "--offline",
        ])
        .output()
        .expect("run s3nomi-cli --ipv4-only with mixed seeds");
    assert!(
        out.status.success(),
        "expected success when IPv4 seed remains after filtering IPv6: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn cli_ipv4_only_flag_accepted_after_subcommand() {
    let tmp = TempDirGuard::new("ipv4_only_after_subcmd");
    let out = Command::new(cli_bin())
        .args([
            "--state-dir",
            &tmp.path().display().to_string(),
            "doctor",
            "--offline",
            "--ipv4-only",
        ])
        .output()
        .expect("run s3nomi-cli doctor --offline --ipv4-only");
    assert!(
        out.status.success(),
        "expected global --ipv4-only accepted after subcommand: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}
