use flate2::write::GzEncoder;
use flate2::Compression;
use rust_lib_s3nomi_app::updater::{current_platform_target_key, ReleaseAssetDigest};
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
                        let path = parts
                            .next()
                            .unwrap_or("/")
                            .split('?')
                            .next()
                            .unwrap_or("/");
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

    let good_profile = tmp.path().join("good.s3nomi-profile.v3");
    std::fs::write(
        &good_profile,
        serde_json::json!({
            "schema": "s3nomi-profile-v3",
            "security_epoch": 1
        })
        .to_string(),
    )
    .expect("write good profile");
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
    std::fs::write(
        &bad_profile,
        serde_json::json!({
            "schema": "s3nomi-profile-v3",
            "security_epoch": 0
        })
        .to_string(),
    )
    .expect("write bad profile");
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
    assert!(kg.status.success(), "{}", String::from_utf8_lossy(&kg.stderr));
    let kg_stdout = String::from_utf8_lossy(&kg.stdout);
    assert!(!kg_stdout.contains("seed"));
    assert!(!kg_stdout.contains("ml_dsa_65_sk"));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&key_file).expect("stat key").permissions().mode() & 0o777;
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

    let index_bytes = b"<!doctype html><html><title>S3nomi</title></html>".to_vec();
    let wasm_bytes = b"\x00asm\x01\x00\x00\x00verified-wasm-bytes".to_vec();
    let digest_entry = |bytes: &[u8]| ReleaseAssetDigest {
        size: bytes.len() as u64,
        sha256: hex::encode(Sha256::digest(bytes)),
        blake3: hex::encode(blake3::hash(bytes).as_bytes()),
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

    let sign_out = Command::new(cli_bin())
        .args([
            "--state-dir",
            &state_dir.display().to_string(),
            "sign-release",
            "--version",
            "0.2.0",
            "--monotonic-seq",
            "2",
            "--min-allowed-seq",
            "1",
            "--target",
            &target_spec,
            "--web-assets-manifest",
            &web_manifest_file.display().to_string(),
            "--shared-lib",
            &so_path.display().to_string(),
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

    // 4. update --manifest <local> --yes
    let staging_dir = tmp.path().join("staging");
    let upd_ok = Command::new(cli_bin())
        .env("S3NOMI_DEBUG_TEST_ROOT_PUBKEY_JSON", &debug_root_env)
        .args([
            "--state-dir",
            &state_dir.display().to_string(),
            "update",
            "--manifest",
            &out_dir.join("release-manifest.v1.json").display().to_string(),
            "--staging-dir",
            &staging_dir.display().to_string(),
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
    assert_eq!(upd_json["latest_monotonic_seq"], 2);
    assert!(upd_json["inner_binary_path"].as_str().is_some());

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
            &out_dir.join("release-manifest.v1.json").display().to_string(),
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
            &out_dir.join("release-manifest.v1.json").display().to_string(),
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
            &out_dir.join("release-manifest.v1.json").display().to_string(),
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
            &out_dir.join("release-manifest.v1.json").display().to_string(),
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
    std::fs::write(&vk_file, format!("{}\n", hex::encode(vk))).expect("write vk");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&vk_file, std::fs::Permissions::from_mode(0o600))
            .expect("chmod vk");
    }

    let creds_file = tmp.path().join("creds.json");
    std::fs::write(
        &creds_file,
        serde_json::json!({
            "endpoint": "https://s3.s3nomi.net",
            "tenant": "Grandparent-40",
            "bucket": "sn-guardian123456",
            "access_key": "AK_BIN_TEST",
            "secret_key": "SK_BIN_SUPER_SECRET"
        })
        .to_string(),
    )
    .expect("write creds");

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
            "--vault-key-file",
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
