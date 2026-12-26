use crate::auth::{
    configure_global_transport, parse_s3_bucket_only, parse_s3_bucket_or_prefix, parse_s3_target,
    parse_ttl_secs, strip_single_trailing_newline,
};
use crate::cli::{
    AuditSurfaceArg, DataMapModeArg, DatamapEncryptionCommands, GlobalArgs, ManifestCommands,
    ShareCommands, VersioningArg, VersioningCommands, DEFAULT_SHARE_ORIGIN, DEFAULT_WEB_ORIGIN,
};
use crate::release_cmds::{
    audit_web_targets_with_root, audit_web_with_root, resolve_audit_targets,
};
use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair};
use fips204::ml_dsa_65;
use fips204::traits::{KeyGen, SerDes};
use rust_lib_s3nomi_app::api::client::{AccountNoticeItem, BucketVersioningMode};
use rust_lib_s3nomi_app::s3_client::{
    explicit_proxy_url_global, set_explicit_proxy_url_global,
    set_explicit_proxy_url_global_with_loopback, validate_explicit_proxy_url,
};
use rust_lib_s3nomi_app::s3_utils::privacy_proxy_read_global;
use rust_lib_s3nomi_app::updater::{
    mint_autonomi_release_pointer_witness, sign_release_manifest_v1, ReleaseAssetDigest,
    ReleaseTargetEntry, UnsignedReleaseManifestV1, UpdateWitnessFetchResult, WebAssetSurface,
    RELEASE_MANIFEST_SCHEMA_V1,
};
use rust_lib_s3nomi_app::utc_time::now_unix_millis;
use s3nomi_loader_verify::{ReleaseRootPubkey, ML_DSA_65_PRIVKEY_LEN};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use zeroize::Zeroizing;

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(prefix: &str) -> Self {
        let mut rand = [0u8; 6];
        let _ = aws_lc_rs::rand::fill(&mut rand);
        let dir = std::env::temp_dir().join(format!(
            "s3nomi_cli_test_{prefix}_{}_{}",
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

fn test_global_args(endpoint: &str, state_dir: &Path) -> GlobalArgs {
    GlobalArgs {
        endpoint: Some(endpoint.to_string()),
        region: Some("us-east-1".to_string()),
        tenant: Some("cli-test-tenant".to_string()),
        bucket: Some("vault-cli".to_string()),
        access_key: Some("CLI_TEST_AK".to_string()),
        secret_key_env: None,
        secret_key_stdin: false,
        credentials_file: None,
        passphrase_env: None,
        passphrase_file: None,
        passphrase_stdin: false,
        profile: None,
        local_passphrase_env: None,
        local_passphrase_file: None,
        local_passphrase_stdin: false,
        kit: None,
        guardian_claim: None,
        path_mode: None,
        proxy: None,
        allow_direct_udp_with_proxy: false,
        allow_enterprise_os_roots: false,
        oob_seed: Vec::new(),
        state_dir: Some(state_dir.to_path_buf()),
        json: false,
    }
}

#[derive(Clone, Default)]
struct StoredObj {
    bytes: Vec<u8>,
    etag: String,
    datamap: String,
    batch_offset: u64,
    file_length: u64,
    standalone: bool,
    s3n_bind: Option<String>,
    user_meta: BTreeMap<String, String>,
    version_id: String,
}

#[derive(Clone)]
struct StoredShare {
    share_id: String,
    bucket: String,
    key: String,
    revoke_verifier: Option<[u8; 32]>,
    capsule_bytes: Vec<u8>,
    created_at_ms: u64,
    expires_at_ms: Option<u64>,
    max_opens: Option<u64>,
    open_count: u64,
    admin_disabled: bool,
}

#[derive(Default)]
struct MockStore {
    buckets: Vec<String>,
    objects: BTreeMap<(String, String), Vec<StoredObj>>,
    versioning: BTreeMap<String, BucketVersioningMode>,
    datamap_policies: BTreeMap<String, (String, Option<String>, Option<String>)>,
    datamap_key_status_override: Option<u16>,
    datamap_key_error_override: Option<(u16, String, String)>,
    override_datamap_fingerprint_hex: Option<String>,
    seal_datamap_when_pubkey_present: bool,
    notices: Vec<AccountNoticeItem>,
    shares: BTreeMap<String, StoredShare>,
    deactivation_reason: Option<String>,
    maintenance_header: Option<String>,
    maintenance_json: Option<serde_json::Value>,
    full_get_count: usize,
    requests: Vec<(String, String, String, BTreeMap<String, String>)>,
    static_routes: BTreeMap<String, (u16, String, Vec<u8>)>,
    next_ver: u64,
}

impl MockStore {
    fn latest_obj(&self, bucket: &str, key: &str) -> Option<&StoredObj> {
        self.objects
            .get(&(bucket.to_string(), key.to_string()))?
            .last()
    }
}

struct MockServer {
    addr: SocketAddr,
    stop: Arc<AtomicBool>,
    store: Arc<Mutex<MockStore>>,
    handle: Option<JoinHandle<()>>,
}

impl MockServer {
    fn start(store: MockStore) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock server");
        listener
            .set_nonblocking(true)
            .expect("set_nonblocking mock");
        let addr = listener.local_addr().expect("local_addr");
        let stop = Arc::new(AtomicBool::new(false));
        let stop_clone = Arc::clone(&stop);
        let store_arc = Arc::new(Mutex::new(store));
        let store_clone = Arc::clone(&store_arc);

        let handle = std::thread::spawn(move || {
            while !stop_clone.load(Ordering::Acquire) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let _ = stream.set_nonblocking(false);
                        handle_http_conn(&mut stream, &store_clone);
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
            store: store_arc,
            handle: Some(handle),
        }
    }

    fn url(&self) -> String {
        format!("http://{}", self.addr)
    }
}

impl Drop for MockServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        let _ = TcpStream::connect(self.addr);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Ok(s), true) = (
                std::str::from_utf8(&bytes[i + 1..i + 3]),
                bytes[i + 1].is_ascii_hexdigit() && bytes[i + 2].is_ascii_hexdigit(),
            ) {
                if let Ok(b) = u8::from_str_radix(s, 16) {
                    out.push(b);
                    i += 3;
                    continue;
                }
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).to_string()
}

fn handle_http_conn(stream: &mut TcpStream, store: &Arc<Mutex<MockStore>>) {
    let mut reader = BufReader::new(stream.try_clone().expect("clone stream"));
    let mut req_line = String::new();
    if reader.read_line(&mut req_line).unwrap_or(0) == 0 {
        return;
    }
    let parts: Vec<&str> = req_line.split_whitespace().collect();
    if parts.len() < 2 {
        return;
    }
    let method = parts[0].to_string();
    let target = parts[1];
    let (path, query) = target.split_once('?').unwrap_or((target, ""));

    let mut headers = BTreeMap::new();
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
            let kl = k.trim().to_ascii_lowercase();
            let vv = v.trim().to_string();
            if kl == "content-length" {
                content_len = vv.parse::<usize>().unwrap_or(0);
            }
            headers.insert(kl, vv);
        }
    }

    let mut body = vec![0u8; content_len];
    if content_len > 0 {
        let _ = reader.read_exact(&mut body);
    }

    let (status, resp_headers, resp_body) =
        route_mock_request(store, &method, path, query, &headers, &body);

    let reason = match status {
        200 => "OK",
        204 => "No Content",
        206 => "Partial Content",
        403 => "Forbidden",
        404 => "Not Found",
        409 => "Conflict",
        416 => "Range Not Satisfiable",
        _ => "Error",
    };
    let mut raw = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Length: {}\r\nConnection: close\r\n",
        resp_body.len()
    );
    for (k, v) in resp_headers {
        raw.push_str(&format!("{k}: {v}\r\n"));
    }
    raw.push_str("\r\n");
    let _ = stream.write_all(raw.as_bytes());
    if method != "HEAD" && !resp_body.is_empty() {
        let _ = stream.write_all(&resp_body);
    }
    let _ = stream.flush();
}

fn query_param(query: &str, name: &str) -> Option<String> {
    for pair in query.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        if k == name {
            return Some(percent_decode(v));
        }
    }
    None
}

fn route_mock_request(
    store_arc: &Arc<Mutex<MockStore>>,
    method: &str,
    path: &str,
    query: &str,
    headers: &BTreeMap<String, String>,
    body: &[u8],
) -> (u16, Vec<(String, String)>, Vec<u8>) {
    let mut store = store_arc.lock().expect("lock store");
    store.requests.push((
        method.to_string(),
        path.to_string(),
        query.to_string(),
        headers.clone(),
    ));

    if let Some((st, ct, payload)) = store.static_routes.get(path).cloned() {
        return (st, vec![("Content-Type".into(), ct)], payload);
    }

    let mut base_hdrs: Vec<(String, String)> = Vec::new();
    let pending = store.notices.iter().filter(|n| !n.acknowledged).count();
    base_hdrs.push(("x-s3nomi-pending-notices".into(), pending.to_string()));
    if let Some(ref reason) = store.deactivation_reason {
        base_hdrs.push(("x-s3nomi-deactivation-reason".into(), reason.clone()));
    }
    if let Some(ref maint_hdr) = store.maintenance_header {
        base_hdrs.push(("x-s3nomi-maintenance".into(), maint_hdr.clone()));
    }

    if method == "GET" && path == "/_s3nomi/maintenance" {
        let payload = serde_json::json!({
            "maintenance": store.maintenance_json,
        })
        .to_string();
        base_hdrs.push(("Content-Type".into(), "application/json".into()));
        return (200, base_hdrs, payload.into_bytes());
    }

    if method == "GET" && path == "/metrics" {
        let text = "s3nomi_spool_used_bytes 1024\ns3nomi_spool_max_bytes 1048576\ns3nomi_pending_uploads 0\ns3nomi_tenant_used_bytes{tenant=\"cli-test-tenant\"} 4096\ns3nomi_tenant_quota_bytes{tenant=\"cli-test-tenant\"} 1073741824\ns3nomi_tenant_monthly_used_bytes{tenant=\"cli-test-tenant\"} 2048\ns3nomi_tenant_monthly_quota_bytes{tenant=\"cli-test-tenant\"} 2147483648\n";
        return (200, base_hdrs, text.as_bytes().to_vec());
    }

    if method == "GET" && path == "/" {
        let mut xml = String::from(
            "<ListAllMyBucketsResult><Owner><ID>cli-test-tenant</ID></Owner><Buckets>",
        );
        for b in &store.buckets {
            xml.push_str(&format!("<Bucket><Name>{b}</Name></Bucket>"));
        }
        xml.push_str("</Buckets></ListAllMyBucketsResult>");
        base_hdrs.push(("x-s3nomi-tenant-id".into(), "cli-test-tenant".into()));
        base_hdrs.push(("x-s3nomi-tenant-used-bytes".into(), "4096".into()));
        base_hdrs.push(("x-s3nomi-tenant-quota-bytes".into(), "1073741824".into()));
        base_hdrs.push(("x-s3nomi-tenant-monthly-used-bytes".into(), "2048".into()));
        base_hdrs.push((
            "x-s3nomi-tenant-monthly-quota-bytes".into(),
            "2147483648".into(),
        ));
        return (200, base_hdrs, xml.into_bytes());
    }

    if path == "/_s3nomi/notices" {
        let pending = store.notices.iter().filter(|n| !n.acknowledged).count();
        let payload = serde_json::json!({
            "pending_notices": pending,
            "notices": store.notices,
            "maintenance": store.maintenance_json,
        })
        .to_string();
        base_hdrs.push(("Content-Type".into(), "application/json".into()));
        return (200, base_hdrs, payload.into_bytes());
    }

    if let Some(rest) = path.strip_prefix("/_s3nomi/notices/") {
        if let Some(nid) = rest.strip_suffix("/ack") {
            for n in &mut store.notices {
                if n.notice_id == nid {
                    n.acknowledged = true;
                }
            }
            let new_pending = store.notices.iter().filter(|n| !n.acknowledged).count();
            let mut hdrs = vec![
                ("Content-Type".into(), "application/json".into()),
                ("x-s3nomi-pending-notices".into(), new_pending.to_string()),
            ];
            if let Some(ref reason) = store.deactivation_reason {
                hdrs.push(("x-s3nomi-deactivation-reason".into(), reason.clone()));
            }
            if let Some(ref maint_hdr) = store.maintenance_header {
                hdrs.push(("x-s3nomi-maintenance".into(), maint_hdr.clone()));
            }
            let body = serde_json::json!({
                "status": "acknowledged",
                "notice_id": nid,
            })
            .to_string();
            return (200, hdrs, body.into_bytes());
        }
    }

    if path == "/_s3nomi/shares/status" && method == "POST" {
        let parsed: serde_json::Value =
            serde_json::from_slice(body).unwrap_or(serde_json::Value::Null);
        let probes = parsed["probes"].as_array().cloned().unwrap_or_default();
        let mut results = Vec::new();
        for p in probes {
            let sid = p["share_id"].as_str().unwrap_or("");
            let tok_b64 = p["revoke_token_b64"].as_str().unwrap_or("");
            let matched = store.shares.get(sid).and_then(|rec| {
                let expected = rec.revoke_verifier?;
                let dec =
                    rust_lib_s3nomi_app::share_links::decode_base64url_nopad_bounded(tok_b64, 32)
                        .ok()?;
                let arr: [u8; 32] = dec.as_slice().try_into().ok()?;
                let cand =
                    rust_lib_s3nomi_app::share_links::derive_revoke_verifier_from_token(&arr);
                (cand == expected).then_some(rec)
            });
            if let Some(rec) = matched {
                let status = if rec.admin_disabled {
                    "admin_disabled"
                } else {
                    "active"
                };
                results.push(serde_json::json!({
                    "share_id": rec.share_id,
                    "status": status,
                    "created_day_utc": (rec.created_at_ms / 86_400_000) as u32,
                    "expires_at_ms": rec.expires_at_ms,
                    "max_opens": rec.max_opens,
                    "open_count": rec.open_count,
                }));
            } else {
                results.push(serde_json::json!({
                    "share_id": sid,
                    "status": "not_found",
                }));
            }
        }
        let resp = serde_json::json!({ "results": results }).to_string();
        base_hdrs.push(("Content-Type".into(), "application/json".into()));
        return (200, base_hdrs, resp.into_bytes());
    }

    if path == "/_s3nomi/shares" {
        if method == "POST" {
            let parsed: serde_json::Value =
                serde_json::from_slice(body).unwrap_or(serde_json::Value::Null);
            let bucket = parsed["bucket"].as_str().unwrap_or("").to_string();
            let key = parsed["key"].as_str().unwrap_or("").to_string();
            let id_tok_b64 = parsed["capsule_id_token_b64"].as_str().unwrap_or("");
            let Ok(tok_bytes) =
                rust_lib_s3nomi_app::share_links::decode_base64url_nopad_bounded(id_tok_b64, 32)
            else {
                return (400, base_hdrs, b"invalid capsule_id_token_b64".to_vec());
            };
            let Ok(tok_arr): Result<[u8; 24], _> = tok_bytes.as_slice().try_into() else {
                return (400, base_hdrs, b"invalid token len".to_vec());
            };
            let Ok(share_id) =
                rust_lib_s3nomi_app::share_links::derive_share_id_from_token(&tok_arr)
            else {
                return (400, base_hdrs, b"invalid token".to_vec());
            };
            let revoke_verifier = parsed["revoke_verifier_b64"]
                .as_str()
                .and_then(|s| {
                    rust_lib_s3nomi_app::share_links::decode_base64url_nopad_bounded(s, 32).ok()
                })
                .and_then(|b| <[u8; 32]>::try_from(b.as_slice()).ok());
            let cap_b64 = parsed["capsule_b64"].as_str().unwrap_or("");
            let Ok(cap_bytes) =
                rust_lib_s3nomi_app::share_links::decode_base64url_nopad_bounded(cap_b64, 4096)
            else {
                return (400, base_hdrs, b"invalid capsule_b64".to_vec());
            };
            if !bucket.is_empty() || !key.is_empty() {
                let is_standalone = store
                    .latest_obj(&bucket, &key)
                    .is_some_and(|o| o.standalone && o.batch_offset == 0);
                if !is_standalone {
                    return (
                        409,
                        base_hdrs,
                        b"<Error><Code>ShareRequiresStandaloneCommit</Code></Error>".to_vec(),
                    );
                }
            }
            if store.shares.contains_key(&share_id) {
                return (409, base_hdrs, b"collision".to_vec());
            }
            let now_ms = now_unix_millis().max(0) as u64;
            let ttl_secs = parsed["ttl_secs"].as_u64();
            let max_opens = parsed["max_opens"].as_u64();
            let expires_at_ms = ttl_secs.map(|t| now_ms + t * 1000);
            store.shares.insert(
                share_id.clone(),
                StoredShare {
                    share_id: share_id.clone(),
                    bucket: bucket.clone(),
                    key: key.clone(),
                    revoke_verifier,
                    capsule_bytes: cap_bytes.to_vec(),
                    created_at_ms: now_ms,
                    expires_at_ms,
                    max_opens,
                    open_count: 0,
                    admin_disabled: false,
                },
            );
            let resp = serde_json::json!({
                "share_id": share_id,
                "created_day_utc": (now_ms / 86_400_000) as u32,
                "created_at_ms": now_ms,
                "expires_at_ms": expires_at_ms,
                "max_opens": max_opens,
                "open_count": 0u64
            })
            .to_string();
            base_hdrs.push(("Content-Type".into(), "application/json".into()));
            return (201, base_hdrs, resp.into_bytes());
        } else if method == "GET" {
            let bucket_f = query_param(query, "bucket");
            let key_f = query_param(query, "key");
            let list: Vec<serde_json::Value> = store
                .shares
                .values()
                .filter(|s| bucket_f.as_ref().is_none_or(|b| &s.bucket == b))
                .filter(|s| key_f.as_ref().is_none_or(|k| &s.key == k))
                .map(|s| {
                    serde_json::json!({
                        "share_id": s.share_id,
                        "bucket": s.bucket,
                        "key": s.key,
                        "created_at_ms": s.created_at_ms,
                        "expires_at_ms": s.expires_at_ms,
                        "max_opens": s.max_opens,
                        "open_count": s.open_count,
                        "admin_disabled": s.admin_disabled,
                        "status": if s.admin_disabled { "AdminDisabled" } else { "Active" }
                    })
                })
                .collect();
            let resp = serde_json::json!({ "shares": list }).to_string();
            base_hdrs.push(("Content-Type".into(), "application/json".into()));
            return (200, base_hdrs, resp.into_bytes());
        }
    }

    if let Some(raw_sid) = path.strip_prefix("/_s3nomi/shares/") {
        let sid = percent_decode(raw_sid);
        if method == "DELETE" {
            if let Some(existing) = store.shares.get(&sid) {
                if let Some(expected) = existing.revoke_verifier {
                    let tok_hdr = headers
                        .get("x-s3nomi-share-revoke-token")
                        .map(String::as_str)
                        .unwrap_or("");
                    let ok = rust_lib_s3nomi_app::share_links::decode_base64url_nopad_bounded(
                        tok_hdr, 32,
                    )
                    .ok()
                    .and_then(|b| <[u8; 32]>::try_from(b.as_slice()).ok())
                    .is_some_and(|arr| {
                        rust_lib_s3nomi_app::share_links::derive_revoke_verifier_from_token(&arr)
                            == expected
                    });
                    if !ok {
                        return (404, base_hdrs, Vec::new());
                    }
                }
                if !existing.admin_disabled {
                    store.shares.remove(&sid);
                }
            }
            return (204, base_hdrs, Vec::new());
        } else if method == "HEAD" {
            if let Some(s) = store.shares.get(&sid) {
                if s.admin_disabled {
                    return (451, base_hdrs, Vec::new());
                }
                let rem = s
                    .max_opens
                    .map(|m| m.saturating_sub(s.open_count).to_string())
                    .unwrap_or_else(|| "unlimited".to_string());
                base_hdrs.push(("x-s3nomi-share-remaining-opens".into(), rem));
                if let Some(exp) = s.expires_at_ms {
                    base_hdrs.push(("x-s3nomi-share-expires-at-ms".into(), exp.to_string()));
                }
                return (200, base_hdrs, Vec::new());
            }
            return (404, base_hdrs, Vec::new());
        } else if method == "GET" {
            if let Some(s) = store.shares.get_mut(&sid) {
                s.open_count += 1;
                return (200, base_hdrs, s.capsule_bytes.clone());
            }
            return (404, base_hdrs, Vec::new());
        }
    }

    if let Some(raw_bucket) = path.strip_prefix("/_s3nomi/datamap-key/") {
        let bucket = percent_decode(raw_bucket.trim_matches('/'));
        base_hdrs.push(("Content-Type".into(), "application/json".into()));
        if let Some((code, ref err_code, ref err_msg)) = store.datamap_key_error_override {
            let err_body = serde_json::json!({
                "error": err_msg,
                "code": err_code
            })
            .to_string();
            return (code, base_hdrs, err_body.into_bytes());
        }
        if let Some(code) = store.datamap_key_status_override {
            let err_body = serde_json::json!({
                "error": format!("Status {code}"),
                "code": if code == 501 { "NotImplemented" } else { "NotFound" }
            })
            .to_string();
            return (code, base_hdrs, err_body.into_bytes());
        }
        if method == "GET" {
            let resp = match store.datamap_policies.get(&bucket) {
                Some((mode, pubkey, fp)) if mode == "tenant_sealed" => {
                    let effective_fp = store
                        .override_datamap_fingerprint_hex
                        .clone()
                        .or_else(|| fp.clone());
                    serde_json::json!({
                        "bucket": bucket,
                        "mode": "tenant_sealed",
                        "pubkey": pubkey,
                        "fingerprint_hex": effective_fp,
                    })
                }
                Some((mode, _, _)) if mode == "gateway_interop" => serde_json::json!({
                    "bucket": bucket,
                    "mode": "gateway_interop",
                }),
                _ => serde_json::json!({
                    "bucket": bucket,
                    "mode": "unconfigured",
                }),
            };
            return (200, base_hdrs, resp.to_string().into_bytes());
        }
        if method == "PUT" {
            let Ok(parsed) = serde_json::from_slice::<serde_json::Value>(body) else {
                return (
                    400,
                    base_hdrs,
                    br#"{"code":"InvalidRequest","error":"Invalid JSON"}"#.to_vec(),
                );
            };
            let mode = parsed.get("mode").and_then(|v| v.as_str()).unwrap_or("");
            match mode {
                "gateway_interop" => {
                    let has_objects = store.objects.keys().any(|(b, _)| b == &bucket);
                    if has_objects
                        && store
                            .datamap_policies
                            .get(&bucket)
                            .is_some_and(|(m, _, _)| m == "tenant_sealed")
                    {
                        return (
                            409,
                            base_hdrs,
                            br#"{"code":"BucketDataMapPolicyConflict","error":"Cannot downgrade non-empty tenant_sealed bucket"}"#
                                .to_vec(),
                        );
                    }
                    store
                        .datamap_policies
                        .insert(bucket.clone(), ("gateway_interop".to_string(), None, None));
                    let resp = serde_json::json!({
                        "bucket": bucket,
                        "mode": "gateway_interop",
                    });
                    return (200, base_hdrs, resp.to_string().into_bytes());
                }
                "tenant_sealed" => {
                    let Some(pk_b64) = parsed.get("pubkey").and_then(|v| v.as_str()) else {
                        return (
                            400,
                            base_hdrs,
                            br#"{"code":"InvalidRequest","error":"Missing pubkey"}"#.to_vec(),
                        );
                    };
                    let Ok(pk_bytes) =
                        rust_lib_s3nomi_app::crypto_v3::decode_tenant_datamap_pubkey_b64(pk_b64)
                    else {
                        return (
                            400,
                            base_hdrs,
                            br#"{"code":"InvalidRequest","error":"Invalid pubkey"}"#.to_vec(),
                        );
                    };
                    let fp_hex =
                        rust_lib_s3nomi_app::crypto_v3::tenant_datamap_pubkey_fingerprint_hex(
                            &pk_bytes,
                        );
                    if let Some((existing_mode, existing_pk, _)) =
                        store.datamap_policies.get(&bucket)
                    {
                        if existing_mode == "tenant_sealed"
                            && existing_pk.as_deref() != Some(pk_b64)
                        {
                            return (
                                409,
                                base_hdrs,
                                br#"{"code":"BucketDataMapPolicyConflict","error":"Conflicting tenant DataMap pubkey"}"#
                                    .to_vec(),
                            );
                        }
                    }
                    store.datamap_policies.insert(
                        bucket.clone(),
                        (
                            "tenant_sealed".to_string(),
                            Some(pk_b64.to_string()),
                            Some(fp_hex.clone()),
                        ),
                    );
                    let effective_fp = store
                        .override_datamap_fingerprint_hex
                        .clone()
                        .unwrap_or(fp_hex);
                    let resp = serde_json::json!({
                        "bucket": bucket,
                        "mode": "tenant_sealed",
                        "pubkey": pk_b64,
                        "fingerprint_hex": effective_fp,
                    });
                    return (200, base_hdrs, resp.to_string().into_bytes());
                }
                _ => {
                    return (
                        400,
                        base_hdrs,
                        br#"{"code":"InvalidRequest","error":"Invalid mode"}"#.to_vec(),
                    );
                }
            }
        }
    }

    if let Some(raw_bucket) = path.strip_prefix("/_s3nomi/manifest/") {
        let bucket = percent_decode(raw_bucket.trim_matches('/'));
        let prefix = query_param(query, "prefix").unwrap_or_default();
        let format_ndjson = query_param(query, "format").as_deref() == Some("ndjson");
        let mut entries: Vec<serde_json::Value> = Vec::new();
        for ((b, k), versions) in &store.objects {
            if b != &bucket || (!prefix.is_empty() && !k.starts_with(&prefix)) {
                continue;
            }
            for (idx, v) in versions.iter().enumerate() {
                let is_latest = idx + 1 == versions.len();
                entries.push(serde_json::json!({
                    "key": k,
                    "size": v.bytes.len(),
                    "etag": v.etag,
                    "datamap": v.datamap,
                    "batch_offset": v.batch_offset,
                    "file_length": v.file_length,
                    "created_at": "2026-12-13T00:00:00Z",
                    "version_id": v.version_id,
                    "is_latest": is_latest,
                    "standalone": v.standalone,
                    "s3n_bind": v.s3n_bind
                }));
            }
        }
        let body_str = if format_ndjson {
            entries
                .iter()
                .map(|e| e.to_string())
                .collect::<Vec<_>>()
                .join("\n")
        } else {
            serde_json::Value::Array(entries).to_string()
        };
        return (200, base_hdrs, body_str.into_bytes());
    }

    let trimmed = path.trim_start_matches('/');
    let (bucket_raw, key_raw) = match trimmed.split_once('/') {
        Some((b, k)) => (b, k),
        None => (trimmed, ""),
    };
    let bucket = percent_decode(bucket_raw);
    let key = percent_decode(key_raw);

    if key.is_empty() {
        if query == "versioning="
            || query
                .split('&')
                .any(|p| p == "versioning" || p == "versioning=")
        {
            if method == "GET" {
                let mode = store.versioning.get(&bucket).copied().unwrap_or_default();
                let (xml, hdr) = match mode {
                    BucketVersioningMode::Unversioned => (
                        "<VersioningConfiguration><Status>Suspended</Status></VersioningConfiguration>",
                        None,
                    ),
                    BucketVersioningMode::EconomicCoalesced => (
                        "<VersioningConfiguration><Status>Enabled</Status></VersioningConfiguration>",
                        Some("economic-coalesced"),
                    ),
                    BucketVersioningMode::StrictS3 => (
                        "<VersioningConfiguration><Status>Enabled</Status></VersioningConfiguration>",
                        Some("strict-s3"),
                    ),
                };
                if let Some(h) = hdr {
                    base_hdrs.push(("x-s3nomi-versioning-mode".into(), h.into()));
                }
                return (200, base_hdrs, xml.as_bytes().to_vec());
            } else if method == "PUT" {
                let body_str = String::from_utf8_lossy(body);
                let mode = if body_str.contains("Suspended") {
                    BucketVersioningMode::Unversioned
                } else if headers
                    .get("x-s3nomi-versioning-mode")
                    .is_some_and(|v| v.contains("strict"))
                {
                    BucketVersioningMode::StrictS3
                } else {
                    BucketVersioningMode::EconomicCoalesced
                };
                store.versioning.insert(bucket, mode);
                let mode_hdr = match mode {
                    BucketVersioningMode::Unversioned => "unversioned",
                    BucketVersioningMode::EconomicCoalesced => "economic-coalesced",
                    BucketVersioningMode::StrictS3 => "strict-s3",
                };
                base_hdrs.push(("x-s3nomi-versioning-mode".into(), mode_hdr.into()));
                return (200, base_hdrs, Vec::new());
            }
        }

        if method == "GET" {
            let prefix = query_param(query, "prefix").unwrap_or_default();
            let mut xml = format!(
                "<ListBucketResult><Name>{bucket}</Name><Prefix>{prefix}</Prefix><IsTruncated>false</IsTruncated>"
            );
            for ((b, k), vers) in &store.objects {
                if b == &bucket && (prefix.is_empty() || k.starts_with(&prefix)) {
                    if let Some(obj) = vers.last() {
                        xml.push_str(&format!(
                            "<Contents><Key>{k}</Key><LastModified>2026-12-13T00:00:00Z</LastModified><ETag>\"{}\"</ETag><Size>{}</Size></Contents>",
                            obj.etag,
                            obj.bytes.len()
                        ));
                    }
                }
            }
            xml.push_str("</ListBucketResult>");
            return (200, base_hdrs, xml.into_bytes());
        }
    }

    match method {
        "PUT" => {
            if !store.buckets.contains(&bucket) {
                store.buckets.push(bucket.clone());
            }
            if let Some(copy_src) = headers.get("x-amz-copy-source") {
                let clean_src = percent_decode(copy_src.trim_start_matches('/'));
                let (sb, sk) = clean_src.split_once('/').unwrap_or(("", ""));
                let Some(src_obj) = store.latest_obj(sb, sk).cloned() else {
                    return (404, base_hdrs, Vec::new());
                };
                store.next_ver += 1;
                let vid = format!("v{}", store.next_ver);
                let mut user_meta = if headers
                    .get("x-amz-metadata-directive")
                    .is_some_and(|v| v.eq_ignore_ascii_case("REPLACE"))
                {
                    BTreeMap::new()
                } else {
                    src_obj.user_meta.clone()
                };
                for (k, v) in headers {
                    if k.starts_with("x-amz-meta-")
                        && k != "x-amz-meta-s3n-bind"
                        && k != "x-amz-meta-standalone"
                    {
                        user_meta.insert(k.clone(), v.clone());
                    }
                }
                let standalone = headers
                    .get("x-amz-meta-standalone")
                    .is_some_and(|v| v == "true")
                    || headers
                        .get("x-s3nomi-standalone")
                        .is_some_and(|v| v == "true");
                let s3n_bind = headers.get("x-amz-meta-s3n-bind").cloned();
                let new_obj = StoredObj {
                    bytes: src_obj.bytes,
                    etag: src_obj.etag.clone(),
                    datamap: src_obj.datamap.clone(),
                    batch_offset: src_obj.batch_offset,
                    file_length: src_obj.file_length,
                    standalone,
                    s3n_bind: s3n_bind.clone(),
                    user_meta,
                    version_id: vid,
                };
                store
                    .objects
                    .entry((bucket, key))
                    .or_default()
                    .push(new_obj);
                if let Some(b) = s3n_bind {
                    base_hdrs.push(("x-amz-meta-s3n-bind".into(), b));
                }
                base_hdrs.push(("x-amz-meta-standalone".into(), standalone.to_string()));
                base_hdrs.push(("ETag".into(), format!("\"{}\"", src_obj.etag)));
                let xml = format!(
                    "<CopyObjectResult><ETag>\"{}\"</ETag></CopyObjectResult>",
                    src_obj.etag
                );
                return (200, base_hdrs, xml.into_bytes());
            }

            let standalone = headers
                .get("x-s3nomi-standalone")
                .is_some_and(|v| v == "true");
            let is_sync = headers.get("x-s3nomi-sync").is_some_and(|v| v == "true") || standalone;
            let etag = hex::encode(blake3::hash(body).as_bytes());
            let datamap = if is_sync {
                let total = body.len() as u64;
                let c0 = total / 3;
                let c1 = total / 3;
                let c2 = total - c0 - c1;
                let h0 = hex::encode(blake3::hash(b"c0").as_bytes());
                let h1 = hex::encode(blake3::hash(b"c1").as_bytes());
                let h2 = hex::encode(blake3::hash(b"c2").as_bytes());
                let plain_json = format!(
                    "{{\"chunk_identifiers\":[{{\"index\":0,\"dst_hash\":\"{h0}\",\"src_hash\":\"{etag}\",\"src_size\":{c0}}},{{\"index\":1,\"dst_hash\":\"{h1}\",\"src_hash\":\"{etag}\",\"src_size\":{c1}}},{{\"index\":2,\"dst_hash\":\"{h2}\",\"src_hash\":\"{etag}\",\"src_size\":{c2}}}],\"child\":null}}"
                );
                let inline_pk = headers
                    .get("x-s3nomi-datamap-pubkey")
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty());
                let sealed_pk = match store.datamap_policies.get(&bucket) {
                    Some((mode, pk, _)) if mode == "tenant_sealed" => pk.clone(),
                    Some((mode, _, _)) if mode == "gateway_interop" => None,
                    _ => {
                        if let Some(ref pk_b64) = inline_pk {
                            if let Ok(pk_bytes) =
                                rust_lib_s3nomi_app::crypto_v3::decode_tenant_datamap_pubkey_b64(
                                    pk_b64,
                                )
                            {
                                let fp =
                                    rust_lib_s3nomi_app::crypto_v3::tenant_datamap_pubkey_fingerprint_hex(&pk_bytes);
                                store.datamap_policies.insert(
                                    bucket.clone(),
                                    ("tenant_sealed".to_string(), Some(pk_b64.clone()), Some(fp)),
                                );
                            }
                        }
                        inline_pk
                    }
                };
                if store.seal_datamap_when_pubkey_present {
                    if let Some(pk_b64) = sealed_pk {
                        let pk_bytes =
                            rust_lib_s3nomi_app::crypto_v3::decode_tenant_datamap_pubkey_b64(
                                &pk_b64,
                            )
                            .expect("valid pubkey for mock seal");
                        let token = rust_lib_s3nomi_app::crypto_v3::seal_tenant_datamap_v1(
                            &pk_bytes,
                            &plain_json,
                        )
                        .expect("mock seal datamap");
                        format!("autonomi-sealed://{}", *token)
                    } else {
                        format!("autonomi://{plain_json}")
                    }
                } else {
                    format!("autonomi://{plain_json}")
                }
            } else {
                "spooled".to_string()
            };
            let s3n_bind = headers.get("x-amz-meta-s3n-bind").cloned();
            store.next_ver += 1;
            let vid = format!("v{}", store.next_ver);
            let mut user_meta = BTreeMap::new();
            for (k, v) in headers {
                if k.starts_with("x-amz-meta-")
                    && k != "x-amz-meta-s3n-bind"
                    && k != "x-amz-meta-standalone"
                {
                    user_meta.insert(k.clone(), v.clone());
                }
            }
            let obj = StoredObj {
                bytes: body.to_vec(),
                etag: etag.clone(),
                datamap: datamap.clone(),
                batch_offset: 0,
                file_length: body.len() as u64,
                standalone,
                s3n_bind: s3n_bind.clone(),
                user_meta,
                version_id: vid,
            };
            store.objects.entry((bucket, key)).or_default().push(obj);
            base_hdrs.push(("ETag".into(), format!("\"{etag}\"")));
            base_hdrs.push(("x-amz-meta-batch-offset".into(), "0".into()));
            base_hdrs.push(("x-amz-meta-file-length".into(), body.len().to_string()));
            base_hdrs.push(("x-amz-meta-standalone".into(), standalone.to_string()));
            if is_sync {
                base_hdrs.push(("x-amz-meta-datamap".into(), datamap));
            }
            if let Some(b) = s3n_bind {
                base_hdrs.push(("x-amz-meta-s3n-bind".into(), b));
            }
            (200, base_hdrs, Vec::new())
        }
        "HEAD" => {
            let Some(obj) = store.latest_obj(&bucket, &key).cloned() else {
                return (404, base_hdrs, Vec::new());
            };
            base_hdrs.push(("ETag".into(), format!("\"{}\"", obj.etag)));
            base_hdrs.push(("Content-Length".into(), obj.bytes.len().to_string()));
            base_hdrs.push((
                "x-amz-meta-batch-offset".into(),
                obj.batch_offset.to_string(),
            ));
            base_hdrs.push(("x-amz-meta-file-length".into(), obj.file_length.to_string()));
            base_hdrs.push(("x-amz-meta-standalone".into(), obj.standalone.to_string()));
            if obj.datamap != "spooled" {
                base_hdrs.push(("x-amz-meta-datamap".into(), obj.datamap));
            }
            if let Some(b) = obj.s3n_bind {
                base_hdrs.push(("x-amz-meta-s3n-bind".into(), b));
            }
            for (k, v) in obj.user_meta {
                base_hdrs.push((k, v));
            }
            (200, base_hdrs, Vec::new())
        }
        "GET" => {
            let Some(obj) = store.latest_obj(&bucket, &key).cloned() else {
                return (404, base_hdrs, Vec::new());
            };
            if let Some(range_val) = headers.get("range") {
                if let Some(spec) = range_val.strip_prefix("bytes=") {
                    if let Some((s, e)) = spec.split_once('-') {
                        let start = s.parse::<usize>().unwrap_or(0);
                        if start >= obj.bytes.len() {
                            return (416, base_hdrs, Vec::new());
                        }
                        let end = e
                            .parse::<usize>()
                            .unwrap_or(obj.bytes.len() - 1)
                            .min(obj.bytes.len() - 1);
                        base_hdrs.push(("ETag".into(), format!("\"{}\"", obj.etag)));
                        base_hdrs.push((
                            "Content-Range".into(),
                            format!("bytes {start}-{end}/{}", obj.bytes.len()),
                        ));
                        if let Some(b) = obj.s3n_bind {
                            base_hdrs.push(("x-amz-meta-s3n-bind".into(), b));
                        }
                        return (206, base_hdrs, obj.bytes[start..=end].to_vec());
                    }
                }
            }
            if !rust_lib_s3nomi_app::s3_utils::is_reserved_vault_sentinel_key(&key) {
                store.full_get_count += 1;
            }
            base_hdrs.push(("ETag".into(), format!("\"{}\"", obj.etag)));
            base_hdrs.push((
                "x-amz-meta-batch-offset".into(),
                obj.batch_offset.to_string(),
            ));
            base_hdrs.push(("x-amz-meta-file-length".into(), obj.file_length.to_string()));
            base_hdrs.push(("x-amz-meta-standalone".into(), obj.standalone.to_string()));
            if let Some(b) = obj.s3n_bind {
                base_hdrs.push(("x-amz-meta-s3n-bind".into(), b));
            }
            (200, base_hdrs, obj.bytes)
        }
        "DELETE" => {
            if let Some(vid) = query_param(query, "versionId") {
                if let Some(vers) = store.objects.get_mut(&(bucket.clone(), key.clone())) {
                    vers.retain(|v| v.version_id != vid);
                    if vers.is_empty() {
                        store.objects.remove(&(bucket, key));
                    }
                }
            } else {
                store.objects.remove(&(bucket, key));
            }
            (204, base_hdrs, Vec::new())
        }
        _ => (405, base_hdrs, Vec::new()),
    }
}

fn make_test_root_keys() -> (
    ReleaseRootPubkey,
    Zeroizing<[u8; 32]>,
    Zeroizing<[u8; ML_DSA_65_PRIVKEY_LEN]>,
) {
    let mut ed_seed = Zeroizing::new([0u8; 32]);
    aws_lc_rs::rand::fill(&mut ed_seed[..]).expect("rand");
    let ed_pair = Ed25519KeyPair::from_seed_unchecked(&ed_seed[..]).expect("ed pair");
    let mut ed_pk = [0u8; 32];
    ed_pk.copy_from_slice(ed_pair.public_key().as_ref());
    let (ml_pk_obj, ml_sk_obj) = ml_dsa_65::KG::try_keygen().expect("mldsa");
    let root = ReleaseRootPubkey {
        ed25519_pubkey: ed_pk,
        ml_dsa_65_pubkey: ml_pk_obj.into_bytes(),
    };
    (root, ed_seed, Zeroizing::new(ml_sk_obj.into_bytes()))
}

#[test]
fn test_in_process_audit_web_with_p2p_pointer_witness() {
    let tmp = TempDirGuard::new("audit_p2p");
    let index_bytes = b"<!doctype html><html><title>s3nomi</title></html>".to_vec();
    let digest_entry = |bytes: &[u8]| ReleaseAssetDigest {
        size: bytes.len() as u64,
        sha256: hex::encode(Sha256::digest(bytes)),
        blake3: hex::encode(blake3::hash(bytes).as_bytes()),
        surface: Some(WebAssetSurface::Vault),
    };

    let (root2, ed_seed2, ml_sk2) = make_test_root_keys();
    let now_u = (now_unix_millis().max(0) as u64) / 1_000;
    let mut wa = BTreeMap::new();
    wa.insert("index.html".to_string(), digest_entry(&index_bytes));
    let mut targets2 = BTreeMap::new();
    targets2.insert(
        "linux-x86_64".to_string(),
        ReleaseTargetEntry {
            filename: "s3nomi.tar.gz".into(),
            sha256: hex::encode(Sha256::digest(b"pkg")),
            blake3: hex::encode(blake3::hash(b"pkg").as_bytes()),
            size: 3,
            inner_binary_rel_path: None,
            inner_binary_blake3: None,
        },
    );
    let unsigned2 = UnsignedReleaseManifestV1 {
        schema: RELEASE_MANIFEST_SCHEMA_V1.to_string(),
        version: "0.3.0".to_string(),
        monotonic_seq: 10,
        min_allowed_seq: 1,
        issued_at_unix: now_u,
        expires_at_unix: now_u + 86_400,
        targets: targets2,
        web_assets: Some(wa),
    };
    let (_signed2, raw_m2, b3_2) =
        sign_release_manifest_v1(unsigned2, &ed_seed2, &ml_sk2).expect("sign");
    let ptr_bytes =
        mint_autonomi_release_pointer_witness(&ml_sk2, &root2.ml_dsa_65_pubkey, 10, b3_2)
            .expect("witness");
    let ptr = ant_protocol::pointer::Pointer::from_bytes(&ptr_bytes).expect("parse ptr");
    let m2_path = tmp.path().join("m2.json");
    std::fs::write(&m2_path, &raw_m2).expect("write m2");

    let mut store = MockStore::default();
    store.static_routes.insert(
        "/web-assets-manifest.json".to_string(),
        (
            200,
            "application/json".to_string(),
            serde_json::json!({
                "schema": "s3nomi-web-assets-v1",
                "assets": { "index.html": digest_entry(&index_bytes) }
            })
            .to_string()
            .into_bytes(),
        ),
    );
    store.static_routes.insert(
        "/index.html".to_string(),
        (200, "text/html".to_string(), index_bytes),
    );
    for isolated in ["/s/sh_probe", "/share.html", "/share.js"] {
        store.static_routes.insert(
            isolated.to_string(),
            (404, "text/plain".to_string(), b"Not Found".to_vec()),
        );
    }
    let srv = MockServer::start(store);

    let audit_p2p = audit_web_with_root(
        &srv.url(),
        &m2_path.display().to_string(),
        crate::cli::AuditSurfaceArg::Vault,
        &root2,
        0,
        now_u,
        false,
        true,
        false,
        |_| UpdateWitnessFetchResult::Pointer(ptr),
    )
    .expect("audit with pointer");
    assert!(audit_p2p.passed);
    assert_eq!(audit_p2p.surface, "vault");
    assert_eq!(audit_p2p.witness_disposition, "verified_p2p");
}

#[test]
fn test_dual_surface_audit_web_vault_and_share_isolation_and_fail_closed() {
    let tmp = TempDirGuard::new("dual_surface_audit");
    let index_bytes = b"<!doctype html><html><title>Vault</title></html>".to_vec();
    let share_html = b"<!doctype html><html><title>Share</title></html>".to_vec();
    let share_js = b"// share.js".to_vec();
    let oob_wasm = b"\x00asm\x01\x00\x00\x00oob".to_vec();
    let favicon_png = b"\x89PNG\r\n\x1a\nicon".to_vec();

    let tagged = |bytes: &[u8], surface: WebAssetSurface| ReleaseAssetDigest {
        size: bytes.len() as u64,
        sha256: hex::encode(Sha256::digest(bytes)),
        blake3: hex::encode(blake3::hash(bytes).as_bytes()),
        surface: Some(surface),
    };

    let (root, ed_seed, ml_sk) = make_test_root_keys();
    let now_u = (now_unix_millis().max(0) as u64) / 1_000;
    let mut wa = BTreeMap::new();
    wa.insert(
        "index.html".to_string(),
        tagged(&index_bytes, WebAssetSurface::Vault),
    );
    wa.insert(
        "share.html".to_string(),
        tagged(&share_html, WebAssetSurface::Share),
    );
    wa.insert(
        "share.js".to_string(),
        tagged(&share_js, WebAssetSurface::Share),
    );
    wa.insert(
        "pkg-oob/s3nomi_oob_wasm_bg.wasm".to_string(),
        tagged(&oob_wasm, WebAssetSurface::Shared),
    );
    wa.insert(
        "favicon.png".to_string(),
        tagged(&favicon_png, WebAssetSurface::Shared),
    );

    let mut targets = BTreeMap::new();
    targets.insert(
        "linux-x86_64".to_string(),
        ReleaseTargetEntry {
            filename: "s3nomi.tar.gz".into(),
            sha256: hex::encode(Sha256::digest(b"pkg")),
            blake3: hex::encode(blake3::hash(b"pkg").as_bytes()),
            size: 3,
            inner_binary_rel_path: None,
            inner_binary_blake3: None,
        },
    );
    let unsigned = UnsignedReleaseManifestV1 {
        schema: RELEASE_MANIFEST_SCHEMA_V1.to_string(),
        version: "0.4.0".to_string(),
        monotonic_seq: 12,
        min_allowed_seq: 1,
        issued_at_unix: now_u,
        expires_at_unix: now_u + 86_400,
        targets,
        web_assets: Some(wa.clone()),
    };
    let (_signed, raw_manifest, _b3) =
        sign_release_manifest_v1(unsigned, &ed_seed, &ml_sk).expect("sign");
    let manifest_path = tmp.path().join("release-manifest.v1.json");
    std::fs::write(&manifest_path, &raw_manifest).expect("write manifest");

    // 1. Isolated Vault origin passes (shared `web-assets-manifest.json` OK; /share.html, /share.js, /s/sh_probe -> 404).
    let full_manifest_json = serde_json::json!({
        "schema": "s3nomi-web-assets-v1",
        "assets": wa,
    })
    .to_string()
    .into_bytes();
    let mut vault_store = MockStore::default();
    vault_store.static_routes.insert(
        "/web-assets-manifest.json".to_string(),
        (200, "application/json".to_string(), full_manifest_json),
    );
    vault_store.static_routes.insert(
        "/index.html".to_string(),
        (200, "text/html".to_string(), index_bytes.clone()),
    );
    vault_store.static_routes.insert(
        "/pkg-oob/s3nomi_oob_wasm_bg.wasm".to_string(),
        (200, "application/wasm".to_string(), oob_wasm.clone()),
    );
    vault_store.static_routes.insert(
        "/favicon.png".to_string(),
        (200, "image/png".to_string(), favicon_png.clone()),
    );
    for isolated in ["/s/sh_probe", "/share.html", "/share.js"] {
        vault_store.static_routes.insert(
            isolated.to_string(),
            (404, "text/plain".to_string(), b"Not Found".to_vec()),
        );
    }
    let vault_srv = MockServer::start(vault_store);

    let vault_ok = audit_web_with_root(
        &vault_srv.url(),
        &manifest_path.display().to_string(),
        crate::cli::AuditSurfaceArg::Vault,
        &root,
        0,
        now_u,
        false,
        false,
        true,
        |_| UpdateWitnessFetchResult::UnverifiedNoUdp,
    )
    .expect("vault audit");
    assert!(
        vault_ok.passed,
        "expected vault pass, diffs={:?}",
        vault_ok.diffs
    );
    assert_eq!(vault_ok.surface, "vault");
    assert_eq!(vault_ok.verified_asset_count, 3);

    // 2. Vault origin leaking /share.html (HTTP 200) MUST fail closed.
    let mut leaky_vault_store = MockStore::default();
    leaky_vault_store.static_routes.insert(
        "/web-assets-manifest.json".to_string(),
        (
            200,
            "application/json".to_string(),
            serde_json::json!({ "schema": "s3nomi-web-assets-v1", "assets": wa })
                .to_string()
                .into_bytes(),
        ),
    );
    leaky_vault_store.static_routes.insert(
        "/index.html".to_string(),
        (200, "text/html".to_string(), index_bytes.clone()),
    );
    leaky_vault_store.static_routes.insert(
        "/pkg-oob/s3nomi_oob_wasm_bg.wasm".to_string(),
        (200, "application/wasm".to_string(), oob_wasm.clone()),
    );
    leaky_vault_store.static_routes.insert(
        "/favicon.png".to_string(),
        (200, "image/png".to_string(), favicon_png.clone()),
    );
    leaky_vault_store.static_routes.insert(
        "/share.html".to_string(),
        (200, "text/html".to_string(), share_html.clone()),
    );
    for isolated in ["/s/sh_probe", "/share.js"] {
        leaky_vault_store.static_routes.insert(
            isolated.to_string(),
            (404, "text/plain".to_string(), b"Not Found".to_vec()),
        );
    }
    let leaky_vault_srv = MockServer::start(leaky_vault_store);

    let vault_leaked = audit_web_with_root(
        &leaky_vault_srv.url(),
        &manifest_path.display().to_string(),
        crate::cli::AuditSurfaceArg::Vault,
        &root,
        0,
        now_u,
        false,
        false,
        true,
        |_| UpdateWitnessFetchResult::UnverifiedNoUdp,
    )
    .expect("leaky vault audit returns diffs");
    assert!(!vault_leaked.passed);
    assert!(
        vault_leaked
            .diffs
            .iter()
            .any(|d| d.path == "/share.html" && d.reason.contains("HTTP 404")),
        "expected /share.html 404 violation, got {:?}",
        vault_leaked.diffs
    );

    // 3. Isolated Share origin passes (share + shared verified; /index.html and /web-assets-manifest.json -> 404).
    let mut share_store = MockStore::default();
    share_store.static_routes.insert(
        "/share.html".to_string(),
        (200, "text/html".to_string(), share_html.clone()),
    );
    share_store.static_routes.insert(
        "/share.js".to_string(),
        (200, "application/javascript".to_string(), share_js.clone()),
    );
    share_store.static_routes.insert(
        "/pkg-oob/s3nomi_oob_wasm_bg.wasm".to_string(),
        (200, "application/wasm".to_string(), oob_wasm.clone()),
    );
    share_store.static_routes.insert(
        "/favicon.png".to_string(),
        (200, "image/png".to_string(), favicon_png.clone()),
    );
    for isolated in ["/index.html", "/web-assets-manifest.json"] {
        share_store.static_routes.insert(
            isolated.to_string(),
            (404, "text/plain".to_string(), b"Not Found".to_vec()),
        );
    }
    let share_srv = MockServer::start(share_store);

    let share_ok = audit_web_with_root(
        &share_srv.url(),
        &manifest_path.display().to_string(),
        crate::cli::AuditSurfaceArg::Share,
        &root,
        0,
        now_u,
        false,
        false,
        true,
        |_| UpdateWitnessFetchResult::UnverifiedNoUdp,
    )
    .expect("share audit");
    assert!(
        share_ok.passed,
        "expected share pass, diffs={:?}",
        share_ok.diffs
    );
    assert_eq!(share_ok.surface, "share");
    assert_eq!(share_ok.verified_asset_count, 4);

    // 4. Share origin leaking /index.html (HTTP 200) MUST fail closed.
    let mut leaky_share_store = MockStore::default();
    leaky_share_store.static_routes.insert(
        "/share.html".to_string(),
        (200, "text/html".to_string(), share_html),
    );
    leaky_share_store.static_routes.insert(
        "/share.js".to_string(),
        (200, "application/javascript".to_string(), share_js),
    );
    leaky_share_store.static_routes.insert(
        "/pkg-oob/s3nomi_oob_wasm_bg.wasm".to_string(),
        (200, "application/wasm".to_string(), oob_wasm),
    );
    leaky_share_store.static_routes.insert(
        "/favicon.png".to_string(),
        (200, "image/png".to_string(), favicon_png),
    );
    leaky_share_store.static_routes.insert(
        "/index.html".to_string(),
        (200, "text/html".to_string(), index_bytes),
    );
    leaky_share_store.static_routes.insert(
        "/web-assets-manifest.json".to_string(),
        (404, "text/plain".to_string(), b"Not Found".to_vec()),
    );
    let leaky_share_srv = MockServer::start(leaky_share_store);

    let share_leaked = audit_web_with_root(
        &leaky_share_srv.url(),
        &manifest_path.display().to_string(),
        crate::cli::AuditSurfaceArg::Share,
        &root,
        0,
        now_u,
        false,
        false,
        true,
        |_| UpdateWitnessFetchResult::UnverifiedNoUdp,
    )
    .expect("leaky share audit returns diffs");
    assert!(!share_leaked.passed);
    assert!(
        share_leaked
            .diffs
            .iter()
            .any(|d| d.path == "/index.html" && d.reason.contains("HTTP 404")),
        "expected /index.html 404 violation, got {:?}",
        share_leaked.diffs
    );

    // 5. Auto-surface resolution matches s3nomi.link / *.s3nomi.link strictly (no suffix-spoofing).
    assert_eq!(
        crate::release_cmds::resolve_audit_surface(
            "https://app.s3nomi.net",
            crate::cli::AuditSurfaceArg::Auto
        ),
        crate::cli::AuditSurfaceArg::Vault
    );
    assert_eq!(
        crate::release_cmds::resolve_audit_surface(
            "https://s3nomi.link",
            crate::cli::AuditSurfaceArg::Auto
        ),
        crate::cli::AuditSurfaceArg::Share
    );
    assert_eq!(
        crate::release_cmds::resolve_audit_surface(
            "https://www.s3nomi.link",
            crate::cli::AuditSurfaceArg::Auto
        ),
        crate::cli::AuditSurfaceArg::Share
    );
    assert_eq!(
        crate::release_cmds::resolve_audit_surface(
            "https://evil-s3nomi.link",
            crate::cli::AuditSurfaceArg::Auto
        ),
        crate::cli::AuditSurfaceArg::Vault
    );
}

#[test]
fn default_audit_web_resolves_both_vault_and_share_origins() {
    assert_eq!(
        resolve_audit_targets(None, AuditSurfaceArg::Auto),
        vec![
            (DEFAULT_WEB_ORIGIN.to_string(), AuditSurfaceArg::Vault),
            (DEFAULT_SHARE_ORIGIN.to_string(), AuditSurfaceArg::Share),
        ]
    );
    assert_eq!(
        resolve_audit_targets(Some("   "), AuditSurfaceArg::Auto),
        vec![
            (DEFAULT_WEB_ORIGIN.to_string(), AuditSurfaceArg::Vault),
            (DEFAULT_SHARE_ORIGIN.to_string(), AuditSurfaceArg::Share),
        ]
    );
    assert_eq!(
        resolve_audit_targets(None, AuditSurfaceArg::Vault),
        vec![(DEFAULT_WEB_ORIGIN.to_string(), AuditSurfaceArg::Vault)]
    );
    assert_eq!(
        resolve_audit_targets(None, AuditSurfaceArg::Share),
        vec![(DEFAULT_SHARE_ORIGIN.to_string(), AuditSurfaceArg::Share)]
    );
    assert_eq!(
        resolve_audit_targets(Some("https://s3nomi.link/"), AuditSurfaceArg::Auto),
        vec![("https://s3nomi.link".to_string(), AuditSurfaceArg::Share)]
    );
    assert_eq!(
        resolve_audit_targets(Some("https://app.s3nomi.net/"), AuditSurfaceArg::Auto),
        vec![("https://app.s3nomi.net".to_string(), AuditSurfaceArg::Vault)]
    );
    assert_eq!(
        resolve_audit_targets(Some("https://evil-s3nomi.link"), AuditSurfaceArg::Auto),
        vec![(
            "https://evil-s3nomi.link".to_string(),
            AuditSurfaceArg::Vault
        )]
    );
}

#[test]
fn dual_origin_audit_web_passes_both_and_fails_closed_when_either_origin_violates_contract() {
    let tmp = TempDirGuard::new("dual_origin_batch_audit");
    let index_bytes = b"<!doctype html><html><title>Vault</title></html>".to_vec();
    let share_html = b"<!doctype html><html><title>Share</title></html>".to_vec();
    let share_js = b"// share.js".to_vec();
    let oob_wasm = b"\x00asm\x01\x00\x00\x00oob".to_vec();
    let favicon_png = b"\x89PNG\r\n\x1a\nicon".to_vec();

    let tagged = |bytes: &[u8], surface: WebAssetSurface| ReleaseAssetDigest {
        size: bytes.len() as u64,
        sha256: hex::encode(Sha256::digest(bytes)),
        blake3: hex::encode(blake3::hash(bytes).as_bytes()),
        surface: Some(surface),
    };

    let (root, ed_seed, ml_sk) = make_test_root_keys();
    let now_u = (now_unix_millis().max(0) as u64) / 1_000;
    let mut wa = BTreeMap::new();
    wa.insert(
        "index.html".to_string(),
        tagged(&index_bytes, WebAssetSurface::Vault),
    );
    wa.insert(
        "share.html".to_string(),
        tagged(&share_html, WebAssetSurface::Share),
    );
    wa.insert(
        "share.js".to_string(),
        tagged(&share_js, WebAssetSurface::Share),
    );
    wa.insert(
        "pkg-oob/s3nomi_oob_wasm_bg.wasm".to_string(),
        tagged(&oob_wasm, WebAssetSurface::Shared),
    );
    wa.insert(
        "favicon.png".to_string(),
        tagged(&favicon_png, WebAssetSurface::Shared),
    );

    let mut targets_map = BTreeMap::new();
    targets_map.insert(
        "linux-x86_64".to_string(),
        ReleaseTargetEntry {
            filename: "s3nomi.tar.gz".into(),
            sha256: hex::encode(Sha256::digest(b"pkg")),
            blake3: hex::encode(blake3::hash(b"pkg").as_bytes()),
            size: 3,
            inner_binary_rel_path: None,
            inner_binary_blake3: None,
        },
    );
    let unsigned = UnsignedReleaseManifestV1 {
        schema: RELEASE_MANIFEST_SCHEMA_V1.to_string(),
        version: "0.4.1".to_string(),
        monotonic_seq: 15,
        min_allowed_seq: 1,
        issued_at_unix: now_u,
        expires_at_unix: now_u + 86_400,
        targets: targets_map,
        web_assets: Some(wa.clone()),
    };
    let (_signed, raw_manifest, b3) =
        sign_release_manifest_v1(unsigned, &ed_seed, &ml_sk).expect("sign");
    let ptr_bytes = mint_autonomi_release_pointer_witness(&ml_sk, &root.ml_dsa_65_pubkey, 15, b3)
        .expect("witness");
    let ptr = ant_protocol::pointer::Pointer::from_bytes(&ptr_bytes).expect("parse ptr");
    let manifest_path = tmp.path().join("release-manifest.v1.json");
    std::fs::write(&manifest_path, &raw_manifest).expect("write manifest");

    let build_vault_store = |leak_share_html: bool, manifest_override: Option<Vec<u8>>| {
        let mut s = MockStore::default();
        let manifest_body = manifest_override.unwrap_or_else(|| {
            serde_json::json!({
                "schema": "s3nomi-web-assets-v1",
                "assets": wa,
            })
            .to_string()
            .into_bytes()
        });
        s.static_routes.insert(
            "/web-assets-manifest.json".to_string(),
            (200, "application/json".to_string(), manifest_body),
        );
        s.static_routes.insert(
            "/index.html".to_string(),
            (200, "text/html".to_string(), index_bytes.clone()),
        );
        s.static_routes.insert(
            "/pkg-oob/s3nomi_oob_wasm_bg.wasm".to_string(),
            (200, "application/wasm".to_string(), oob_wasm.clone()),
        );
        s.static_routes.insert(
            "/favicon.png".to_string(),
            (200, "image/png".to_string(), favicon_png.clone()),
        );
        s.static_routes.insert(
            "/s/sh_probe".to_string(),
            (404, "text/plain".to_string(), b"Not Found".to_vec()),
        );
        s.static_routes.insert(
            "/share.js".to_string(),
            (404, "text/plain".to_string(), b"Not Found".to_vec()),
        );
        s.static_routes.insert(
            "/share.html".to_string(),
            if leak_share_html {
                (200, "text/html".to_string(), share_html.clone())
            } else {
                (404, "text/plain".to_string(), b"Not Found".to_vec())
            },
        );
        s
    };

    let build_share_store = |tamper_share_js: bool, leak_index_html: bool| {
        let mut s = MockStore::default();
        s.static_routes.insert(
            "/share.html".to_string(),
            (200, "text/html".to_string(), share_html.clone()),
        );
        let js_body = if tamper_share_js {
            b"// share.js TAMPERED".to_vec()
        } else {
            share_js.clone()
        };
        s.static_routes.insert(
            "/share.js".to_string(),
            (200, "application/javascript".to_string(), js_body),
        );
        s.static_routes.insert(
            "/pkg-oob/s3nomi_oob_wasm_bg.wasm".to_string(),
            (200, "application/wasm".to_string(), oob_wasm.clone()),
        );
        s.static_routes.insert(
            "/favicon.png".to_string(),
            (200, "image/png".to_string(), favicon_png.clone()),
        );
        s.static_routes.insert(
            "/index.html".to_string(),
            if leak_index_html {
                (200, "text/html".to_string(), index_bytes.clone())
            } else {
                (404, "text/plain".to_string(), b"Not Found".to_vec())
            },
        );
        s.static_routes.insert(
            "/web-assets-manifest.json".to_string(),
            (404, "text/plain".to_string(), b"Not Found".to_vec()),
        );
        s
    };

    let vault_ok_srv = MockServer::start(build_vault_store(false, None));
    let share_ok_srv = MockServer::start(build_share_store(false, false));
    let targets_ok = vec![
        (vault_ok_srv.url(), AuditSurfaceArg::Vault),
        (share_ok_srv.url(), AuditSurfaceArg::Share),
    ];

    // 1. Both origins pass with verified P2P witness checked once.
    let batch_ok = audit_web_targets_with_root(
        &targets_ok,
        &manifest_path.display().to_string(),
        &root,
        0,
        now_u,
        false,
        true,
        false,
        |_| UpdateWitnessFetchResult::Pointer(ptr),
    )
    .expect("dual-origin batch pass");
    assert!(
        batch_ok.passed,
        "expected dual pass: {:?}",
        batch_ok.origins
    );
    assert_eq!(batch_ok.witness_disposition, "verified_p2p");
    assert_eq!(batch_ok.origins.len(), 2);
    assert_eq!(batch_ok.origins[0].surface, "vault");
    assert_eq!(batch_ok.origins[1].surface, "share");
    assert_eq!(batch_ok.verified_asset_count, 7);
    let batch_json = serde_json::to_value(&batch_ok).expect("serialize batch json");
    assert_eq!(batch_json["passed"], true);
    assert_eq!(
        batch_json["origins"]
            .as_array()
            .expect("origins array")
            .len(),
        2
    );

    // 2. Vault passes, Share has tampered /share.js and leaked /index.html -> overall fail closed.
    let share_bad_srv = MockServer::start(build_share_store(true, true));
    let targets_share_bad = vec![
        (vault_ok_srv.url(), AuditSurfaceArg::Vault),
        (share_bad_srv.url(), AuditSurfaceArg::Share),
    ];
    let batch_share_bad = audit_web_targets_with_root(
        &targets_share_bad,
        &manifest_path.display().to_string(),
        &root,
        0,
        now_u,
        false,
        false,
        true,
        |_| UpdateWitnessFetchResult::UnverifiedNoUdp,
    )
    .expect("dual-origin batch share fail returns report");
    assert!(!batch_share_bad.passed);
    assert!(batch_share_bad.origins[0].passed);
    assert!(!batch_share_bad.origins[1].passed);
    assert!(batch_share_bad.origins[1]
        .diffs
        .iter()
        .any(|d| d.path == "share.js" && d.reason.contains("served bytes mismatch")));
    assert!(batch_share_bad.origins[1]
        .diffs
        .iter()
        .any(|d| d.path == "/index.html" && d.reason.contains("HTTP 404")));

    // 3. Vault leaks /share.html (HTTP 200), Share passes -> overall fail closed.
    let vault_bad_srv = MockServer::start(build_vault_store(true, None));
    let targets_vault_bad = vec![
        (vault_bad_srv.url(), AuditSurfaceArg::Vault),
        (share_ok_srv.url(), AuditSurfaceArg::Share),
    ];
    let batch_vault_bad = audit_web_targets_with_root(
        &targets_vault_bad,
        &manifest_path.display().to_string(),
        &root,
        0,
        now_u,
        false,
        false,
        true,
        |_| UpdateWitnessFetchResult::UnverifiedNoUdp,
    )
    .expect("dual-origin batch vault fail returns report");
    assert!(!batch_vault_bad.passed);
    assert!(!batch_vault_bad.origins[0].passed);
    assert!(batch_vault_bad.origins[0]
        .diffs
        .iter()
        .any(|d| d.path == "/share.html" && d.reason.contains("HTTP 404")));
    assert!(batch_vault_bad.origins[1].passed);

    // 4. Vault returns malformed web-assets-manifest.json, Share still audited and overall fails closed.
    let vault_err_srv = MockServer::start(build_vault_store(false, Some(b"{not-json".to_vec())));
    let targets_vault_err = vec![
        (vault_err_srv.url(), AuditSurfaceArg::Vault),
        (share_ok_srv.url(), AuditSurfaceArg::Share),
    ];
    let batch_vault_err = audit_web_targets_with_root(
        &targets_vault_err,
        &manifest_path.display().to_string(),
        &root,
        0,
        now_u,
        false,
        false,
        true,
        |_| UpdateWitnessFetchResult::UnverifiedNoUdp,
    )
    .expect("dual-origin batch vault error returns report");
    assert!(!batch_vault_err.passed);
    assert!(!batch_vault_err.origins[0].passed);
    assert!(batch_vault_err.origins[0]
        .diffs
        .iter()
        .any(|d| d.path == "/" && d.reason.contains("Malformed live web-assets-manifest.json")));
    assert!(batch_vault_err.origins[1].passed);
}

#[test]
fn test_cli_vault_lifecycle_put_ls_cp_get_versioning_notices_status_share_rm_sync_and_scrub() {
    let tmp = TempDirGuard::new("vault_lifecycle");
    let state_dir = tmp.path().join("state");
    let sync_src = tmp.path().join("sync_src");
    let sync_dst = tmp.path().join("sync_dst");
    std::fs::create_dir_all(&sync_src).expect("mkdir sync_src");

    // Verbatim passphrase with intentional leading & trailing spaces via --passphrase-file
    let passphrase_file = tmp.path().join("pass.txt");
    write_test_secret_file(&passphrase_file, "  Vault Passphrase With Spaces  \n");

    let mut store = MockStore::default();
    store.buckets.push("vault-cli".to_string());
    store.deactivation_reason = Some("lapsed_natural_expiry".to_string());
    store.notices.push(AccountNoticeItem {
        notice_id: "notice-001".to_string(),
        created_at_ms: 1_700_000_000_000,
        kind: "dmca_takedown".to_string(),
        share_id: Some("sh_test123".to_string()),
        bucket: Some("vault-cli".to_string()),
        reason_code: Some("bad\x1b[2J\u{202e}reason".to_string()),
        restore_eligible_after_ms: None,
        acknowledged: false,
    });
    let srv = MockServer::start(store);

    let mut args = test_global_args(&srv.url(), &state_dir);
    args.passphrase_file = Some(passphrase_file.clone());
    let mut env_secret = Zeroizing::new("CLI_TEST_SK".to_string());
    let cred_file = tmp.path().join("creds.json");
    write_test_secret_file(
        &cred_file,
        serde_json::json!({
            "endpoint": srv.url(),
            "region": "us-east-1",
            "tenant": "cli-test-tenant",
            "bucket": "vault-cli",
            "access_key": "CLI_TEST_AK",
            "secret_key": &*env_secret,
            "passphrase": "  Vault Passphrase With Spaces  "
        })
        .to_string(),
    );
    env_secret.clear();
    args.credentials_file = Some(cred_file);
    args.path_mode = Some(crate::cli::PathModeArg::Cleartext);

    let state = crate::auth::CliStateStore::open(Some(&state_dir)).expect("open state");

    // 1. Put standalone file
    let local_file = tmp.path().join("hello.txt");
    let plaintext = b"Zero-knowledge CLI payload 39.1!";
    std::fs::write(&local_file, plaintext).expect("write hello.txt");

    crate::vault_cmds::cmd_put(
        &args,
        &local_file,
        "s3://vault-cli/docs/hello.txt",
        crate::vault_cmds::PutOptions {
            standalone: true,
            sync: true,
            verify_on_commit: false,
            overwrite: false,
            datamap_mode: None,
        },
        &state,
    )
    .expect("cmd_put standalone");

    {
        let st = srv.store.lock().expect("lock");
        let obj = st
            .latest_obj("vault-cli", "docs/hello.txt")
            .expect("stored obj");
        assert!(obj.standalone);
        assert!(obj.s3n_bind.is_some());
        assert!(obj.bytes.starts_with(b"S3N\x03"));
    }

    // 2. Server-side CopyObject recomputes s3n-bind with zero full payload GET
    let gets_before_cp = srv.store.lock().expect("lock").full_get_count;
    crate::vault_cmds::cmd_cp(
        &args,
        "s3://vault-cli/docs/hello.txt",
        "s3://vault-cli/archive/copied.txt",
        &state,
    )
    .expect("cmd_cp");
    {
        let st = srv.store.lock().expect("lock");
        assert_eq!(
            st.full_get_count, gets_before_cp,
            "cp must never download full user object payload"
        );
        assert!(
            st.requests.iter().any(|(m, p, _, hdrs)| {
                m == "GET"
                    && p == "/vault-cli/docs/hello.txt"
                    && hdrs.get("range").is_some_and(|r| r == "bytes=0-31")
            }),
            "cp must read only Range: bytes=0-31 from source object"
        );
        let src_bind = st
            .latest_obj("vault-cli", "docs/hello.txt")
            .and_then(|o| o.s3n_bind.clone());
        let dst_obj = st
            .latest_obj("vault-cli", "archive/copied.txt")
            .expect("copied obj");
        assert!(dst_obj.standalone);
        assert_ne!(dst_obj.s3n_bind, src_bind);
    }

    // 3. Get decrypted (force gateway https) + raw ciphertext
    let out_plain = tmp.path().join("downloaded.txt");
    let out_raw = tmp.path().join("downloaded.raw");
    {
        let _proxy_lock = CLI_PROXY_ENV_MUTEX
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        crate::vault_cmds::cmd_get(
            &args,
            "s3://vault-cli/archive/copied.txt",
            &out_plain,
            false,
            true,
            false,
            &state,
        )
        .expect("cmd_get decrypted");
        crate::vault_cmds::cmd_get(
            &args,
            "s3://vault-cli/archive/copied.txt",
            &out_raw,
            true,
            true,
            false,
            &state,
        )
        .expect("cmd_get raw");
    }
    assert_eq!(std::fs::read(&out_plain).expect("read plain"), plaintext);
    assert!(std::fs::read(&out_raw)
        .expect("read raw")
        .starts_with(b"S3N\x03"));

    // 4. ls + ls --versions
    crate::vault_cmds::cmd_ls(&args, Some("s3://vault-cli/"), false).expect("cmd_ls");
    crate::vault_cmds::cmd_ls(&args, Some("s3://vault-cli/"), true).expect("cmd_ls versions");

    // 5. Versioning get & set
    crate::vault_cmds::cmd_versioning(
        &args,
        &VersioningCommands::Set {
            mode: VersioningArg::StrictS3,
            target: Some("s3://vault-cli".to_string()),
        },
    )
    .expect("versioning set");
    crate::vault_cmds::cmd_versioning(
        &args,
        &VersioningCommands::Get {
            target: Some("s3://vault-cli".to_string()),
        },
    )
    .expect("versioning get");
    assert_eq!(
        *srv.store
            .lock()
            .expect("lock")
            .versioning
            .get("vault-cli")
            .expect("versioning"),
        BucketVersioningMode::StrictS3
    );

    // 6. Notices list + ack
    crate::vault_cmds::cmd_notices(&args, Some("notice-001")).expect("notices ack");
    assert!(srv.store.lock().expect("lock").notices[0].acknowledged);

    // 7. Status
    crate::vault_cmds::cmd_status(&args, Some("s3://vault-cli"), &state).expect("cmd_status");

    // 8. Share create / ls / revoke (verifying zero presigned URLs & AdminDisabled visibility)
    crate::share_cmds::cmd_share(
        &args,
        &ShareCommands::Create {
            target: "s3://vault-cli/archive/copied.txt".to_string(),
            ttl: Some("24h".to_string()),
            max_opens: Some(3),
            include_filename: true,
            raw_ciphertext: false,
            reupload_standalone: false,
            web_origin: None,
        },
        &state,
    )
    .expect("share create");
    let created_sid = srv
        .store
        .lock()
        .expect("lock")
        .shares
        .keys()
        .next()
        .cloned()
        .expect("created share");
    srv.store
        .lock()
        .expect("lock")
        .shares
        .get_mut(&created_sid)
        .expect("share")
        .admin_disabled = true;
    crate::share_cmds::cmd_share(
        &args,
        &ShareCommands::Ls {
            target: Some("s3://vault-cli/archive/copied.txt".to_string()),
        },
        &state,
    )
    .expect("share ls");
    srv.store
        .lock()
        .expect("lock")
        .shares
        .get_mut(&created_sid)
        .expect("share")
        .admin_disabled = false;
    crate::share_cmds::cmd_share(
        &args,
        &ShareCommands::Revoke {
            share_id: created_sid.clone(),
            revoke_token: None,
            target: Some("s3://vault-cli/archive/copied.txt".to_string()),
        },
        &state,
    )
    .expect("share revoke");
    assert!(srv.store.lock().expect("lock").shares.is_empty());

    // 9. Manifest export (sealed S3N\x03) WITH `--tenant` omitted (resolves x-s3nomi-tenant-id via ListBuckets) + offline recovery list
    let mut args_no_tenant = args.clone();
    args_no_tenant.tenant = None;
    let manifest_path = tmp.path().join("vault.s3nomi-manifest.v3");
    crate::vault_cmds::cmd_manifest(
        &args_no_tenant,
        &ManifestCommands::Export {
            target: Some("s3://vault-cli".to_string()),
            output: manifest_path.clone(),
            plain_ndjson: false,
            overwrite: false,
        },
    )
    .expect("manifest export without --tenant must resolve gateway tenant_id");
    crate::vault_cmds::cmd_manifest(
        &args,
        &ManifestCommands::Recover {
            manifest: manifest_path,
            bucket: Some("vault-cli".to_string()),
            tenant: Some("cli-test-tenant".to_string()),
            raw_ciphertext: false,
            list: true,
            key: None,
            output: None,
            overwrite: false,
        },
    )
    .expect("manifest recover list");

    // 10. Sync upload -> skip -> download (including prefix without trailing slash + --overwrite refusal on modified local file) -> symlink rejection
    std::fs::write(sync_src.join("one.txt"), b"sync payload 1").expect("write one");
    std::fs::create_dir_all(sync_src.join("nested")).expect("mkdir nested");
    std::fs::write(sync_src.join("nested/two.txt"), b"sync payload 2").expect("write two");

    crate::vault_cmds::cmd_sync(
        &args,
        &sync_src.display().to_string(),
        "s3://vault-cli/synced",
        false,
        false,
        false,
        &state,
    )
    .expect("sync upload without trailing slash");
    assert!(
        srv.store
            .lock()
            .expect("lock")
            .latest_obj("vault-cli", "synced/one.txt")
            .is_some(),
        "non-trailing-slash sync prefix must upload under synced/one.txt"
    );
    crate::vault_cmds::cmd_sync(
        &args,
        "s3://vault-cli/synced",
        &sync_dst.display().to_string(),
        false,
        false,
        false,
        &state,
    )
    .expect("sync download without trailing slash");

    // Modify local file so length differs: `overwrite = false` must refuse to clobber, `overwrite = true` replaces.
    std::fs::write(sync_dst.join("one.txt"), b"locally modified longer payload")
        .expect("modify local");
    let no_overwrite_err = crate::vault_cmds::cmd_sync(
        &args,
        "s3://vault-cli/synced",
        &sync_dst.display().to_string(),
        false,
        false,
        false,
        &state,
    )
    .expect_err("sync download without --overwrite must refuse clobbering modified local file");
    assert_eq!(
        no_overwrite_err.code,
        rust_lib_s3nomi_app::errors::S3nomiErrorCode::AlreadyExists
    );
    crate::vault_cmds::cmd_sync(
        &args,
        "s3://vault-cli/synced",
        &sync_dst.display().to_string(),
        false,
        false,
        true,
        &state,
    )
    .expect("sync download with --overwrite");
    assert_eq!(
        std::fs::read(sync_dst.join("one.txt")).expect("read synced one"),
        b"sync payload 1"
    );
    assert_eq!(
        std::fs::read(sync_dst.join("nested/two.txt")).expect("read synced two"),
        b"sync payload 2"
    );

    #[cfg(unix)]
    {
        std::os::unix::fs::symlink("/etc/passwd", sync_src.join("evil_link"))
            .expect("create symlink");
        let symlink_err = crate::vault_cmds::cmd_sync(
            &args,
            &sync_src.display().to_string(),
            "s3://vault-cli/synced/",
            false,
            false,
            false,
            &state,
        )
        .expect_err("sync must reject symlinks");
        assert!(symlink_err.message.to_ascii_lowercase().contains("symlink"));
    }

    // 11. rm (--version-id and --recursive)
    let vid = srv
        .store
        .lock()
        .expect("lock")
        .latest_obj("vault-cli", "docs/hello.txt")
        .expect("obj")
        .version_id
        .clone();
    crate::vault_cmds::cmd_rm(
        &args,
        "s3://vault-cli/docs/hello.txt",
        false,
        Some(&vid),
        &state,
    )
    .expect("rm versionId");
    assert!(srv
        .store
        .lock()
        .expect("lock")
        .latest_obj("vault-cli", "docs/hello.txt")
        .is_none());
    crate::vault_cmds::cmd_rm(&args, "s3://vault-cli/synced/", true, None, &state)
        .expect("rm recursive");
    assert!(srv
        .store
        .lock()
        .expect("lock")
        .latest_obj("vault-cli", "synced/one.txt")
        .is_none());

    // Single-object `rm` and `rm --version-id` must refuse deleting reserved vault sentinels!
    for sentinel in [".s3nomi-vault-canary.v3", ".s3nomi-vault-epoch.v3"] {
        let target_uri = format!("s3://vault-cli/{sentinel}");
        assert!(
            crate::vault_cmds::cmd_rm(&args, &target_uri, false, None, &state).is_err(),
            "single rm must reject reserved sentinel {sentinel}"
        );
        assert!(
            crate::vault_cmds::cmd_rm(&args, &target_uri, false, Some("v1"), &state).is_err(),
            "rm --version-id must reject reserved sentinel {sentinel}"
        );
    }

    // 12. Sanitizer strips ANSI/C1/Bidi injection sequences & redacts proxy/URL userinfo + capsule keys in diagnostics
    let scrubbed = crate::output::scrub("evil\x1b[31m\u{202e}name\r\nline2");
    assert!(!scrubbed.contains('\x1b'));
    assert!(!scrubbed.contains('\u{202e}'));
    assert!(!scrubbed.contains('\r'));
    assert!(!scrubbed.contains('\n'));

    let diag_proxy = crate::output::scrub_diagnostic_inline(
        "socks5h://proxyuser:TopSecretPass123@127.0.0.1:9050",
    );
    assert!(
        !diag_proxy.contains("TopSecretPass123"),
        "proxy password must be redacted in diagnostics: {diag_proxy}"
    );
    let diag_err = crate::output::scrub_error(
        "failed opening https://app.s3nomi.net/s/sh_1234567890abcdef#SecretCapsuleKey123456789012345678901234567 and http://u:MySecretPw@proxy:8080",
    );
    assert!(!diag_err.contains("SecretCapsuleKey123456789012345678901234567"));
    assert!(!diag_err.contains("MySecretPw"));
}

#[test]
fn test_proxy_override_opsec_warning_and_parsers() {
    let _guard = CliProxyEnvGuard::acquire_cleared();
    // URI, TTL, and newline stripping helpers
    assert_eq!(
        parse_s3_target("s3://my-bucket/dir/file.bin", None).expect("uri"),
        ("my-bucket".to_string(), "dir/file.bin".to_string())
    );
    assert_eq!(
        parse_s3_target("file.bin", Some("fallback-b")).expect("default bucket"),
        ("fallback-b".to_string(), "file.bin".to_string())
    );
    assert_eq!(
        parse_s3_bucket_or_prefix(Some("s3://b/sub"), None).expect("prefix"),
        ("b".to_string(), "sub".to_string())
    );
    assert_eq!(
        parse_s3_bucket_only(Some("s3://b/"), None).expect("bucket only"),
        "b".to_string()
    );
    assert_eq!(parse_ttl_secs("24h").expect("24h"), 86_400);
    assert_eq!(parse_ttl_secs("7d").expect("7d"), 7 * 86_400);
    assert_eq!(parse_ttl_secs("3600s").expect("3600s"), 3600);

    // Never trim intentional whitespace on passphrases
    let mut p = String::from("  keep spaces  \r\n");
    strip_single_trailing_newline(&mut p);
    assert_eq!(p, "  keep spaces  ");

    // Proxy validation & global override
    assert!(validate_explicit_proxy_url("socks5h://127.0.0.1:9050").is_ok());
    assert!(validate_explicit_proxy_url("ftp://127.0.0.1:21").is_err());
    assert!(validate_explicit_proxy_url("http://").is_err());

    let tmp = TempDirGuard::new("proxy");
    let mut args = test_global_args("https://s3.s3nomi.net", tmp.path());
    args.proxy = Some("socks5h://127.0.0.1:9050".to_string());
    configure_global_transport(&args).expect("configure proxy");
    assert_eq!(
        explicit_proxy_url_global().as_deref(),
        Some("socks5h://127.0.0.1:9050")
    );
    assert!(
        privacy_proxy_read_global(),
        "--proxy must suppress direct QUIC UDP by default"
    );

    // Even when `args.proxy` is `None` (e.g. configured via `S3NOMI_PROXY`), `cmd_open_share`
    // must block direct QUIC UDP leak unless `--allow-direct-udp-with-proxy` is passed.
    let mut env_proxy_args = test_global_args("https://s3.s3nomi.net", tmp.path());
    env_proxy_args.proxy = None;
    let udp_block_err = crate::share_cmds::cmd_open_share(
        &env_proxy_args,
        "https://app.s3nomi.net/s/sh_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa#BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB",
        &tmp.path().join("blocked.bin"),
        None,
        false,
    )
    .expect_err("open-share must refuse UDP leak when global proxy/privacy_proxy_read is active");
    assert_eq!(
        udp_block_err.code,
        rust_lib_s3nomi_app::errors::S3nomiErrorCode::OutOfBandUdpBlocked
    );

    args.allow_direct_udp_with_proxy = true;
    configure_global_transport(&args).expect("configure proxy allow udp");
    assert!(!privacy_proxy_read_global());

    set_explicit_proxy_url_global_with_loopback(Some("http://127.0.0.1:9999"), true)
        .expect("loopback flag");
    set_explicit_proxy_url_global(None).expect("clear proxy");
    assert_eq!(explicit_proxy_url_global(), None);
}

static CLI_PROXY_ENV_MUTEX: Mutex<()> = Mutex::new(());

struct CliProxyEnvGuard {
    saved: Vec<(&'static str, Option<std::ffi::OsString>)>,
    saved_explicit_proxy: Option<(String, bool)>,
    saved_active_endpoint: Option<String>,
    saved_allow_direct_udp: bool,
    saved_explicit_privacy_proxy: bool,
    _lock: std::sync::MutexGuard<'static, ()>,
}

impl CliProxyEnvGuard {
    const KEYS: [&'static str; 10] = [
        "HTTP_PROXY",
        "http_proxy",
        "HTTPS_PROXY",
        "https_proxy",
        "ALL_PROXY",
        "all_proxy",
        "NO_PROXY",
        "no_proxy",
        "S3NOMI_PROXY",
        "S3NOMI_ENDPOINT",
    ];

    fn acquire_cleared() -> Self {
        let lock = CLI_PROXY_ENV_MUTEX
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let saved = Self::KEYS
            .iter()
            .map(|&k| (k, std::env::var_os(k)))
            .collect::<Vec<_>>();
        for k in Self::KEYS {
            std::env::remove_var(k);
        }
        let saved_explicit_proxy = explicit_proxy_url_global().map(|u| {
            (
                u,
                rust_lib_s3nomi_app::s3_client::explicit_proxy_allows_loopback_global(),
            )
        });
        let saved_active_endpoint = rust_lib_s3nomi_app::s3_client::active_endpoint_global();
        let saved_allow_direct_udp =
            rust_lib_s3nomi_app::s3_utils::allow_direct_udp_with_proxy_global();
        let saved_explicit_privacy_proxy =
            rust_lib_s3nomi_app::s3_utils::explicit_privacy_proxy_read_global();
        let _ = set_explicit_proxy_url_global(None);
        rust_lib_s3nomi_app::s3_client::set_active_endpoint_global(None);
        rust_lib_s3nomi_app::s3_utils::set_allow_direct_udp_with_proxy_global(false);
        rust_lib_s3nomi_app::s3_utils::set_privacy_proxy_read_global(false);
        Self {
            saved,
            saved_explicit_proxy,
            saved_active_endpoint,
            saved_allow_direct_udp,
            saved_explicit_privacy_proxy,
            _lock: lock,
        }
    }
}

impl Drop for CliProxyEnvGuard {
    fn drop(&mut self) {
        for (k, v) in self.saved.drain(..) {
            match v {
                Some(val) => std::env::set_var(k, val),
                None => std::env::remove_var(k),
            }
        }
        match self.saved_explicit_proxy.take() {
            Some((url, allow_loopback)) => {
                let _ = set_explicit_proxy_url_global_with_loopback(Some(&url), allow_loopback);
            }
            None => {
                let _ = set_explicit_proxy_url_global(None);
            }
        }
        rust_lib_s3nomi_app::s3_client::set_active_endpoint_global(
            self.saved_active_endpoint.as_deref(),
        );
        rust_lib_s3nomi_app::s3_utils::set_allow_direct_udp_with_proxy_global(
            self.saved_allow_direct_udp,
        );
        rust_lib_s3nomi_app::s3_utils::set_privacy_proxy_read_global(
            self.saved_explicit_privacy_proxy,
        );
    }
}

#[test]
fn env_all_and_https_proxy_force_privacy_proxy_read_and_block_open_share_udp() {
    let _guard = CliProxyEnvGuard::acquire_cleared();
    let tmp = TempDirGuard::new("cli_env_proxy");

    // 1. ALL_PROXY suppresses direct UDP without --proxy or S3NOMI_PROXY
    std::env::set_var("ALL_PROXY", "socks5h://user:topsecret@127.0.0.1:9050");
    let mut args = test_global_args("https://s3.s3nomi.net", tmp.path());
    args.endpoint = None;
    configure_global_transport(&args).expect("configure with ALL_PROXY");
    assert!(
        privacy_proxy_read_global(),
        "ALL_PROXY must automatically enable privacy_proxy_read_global"
    );
    assert!(
        !rust_lib_s3nomi_app::s3_utils::explicit_privacy_proxy_read_global(),
        "env-only ALL_PROXY must not latch explicit privacy_proxy_read_global"
    );
    assert!(
        !rust_lib_s3nomi_app::s3_utils::allow_direct_udp_with_proxy_global(),
        "allow_direct_udp_with_proxy_global must stay false by default"
    );

    let mut resolved =
        crate::auth::ResolvedCliConfig::resolve(&args, false, false).expect("resolve config");
    assert!(resolved.proxy_active);
    assert!(!resolved.force_privacy_proxy_read);
    let session = resolved.build_session(None).expect("build session");
    assert!(session.privacy_proxy_read());
    assert!(
        !rust_lib_s3nomi_app::s3_utils::explicit_privacy_proxy_read_global(),
        "build_session must not latch explicit privacy_proxy_read_global for env-only proxy"
    );

    let err = crate::share_cmds::cmd_open_share(
        &args,
        "https://app.s3nomi.net/s/sh_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa#BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB",
        &tmp.path().join("blocked_all_proxy.bin"),
        None,
        false,
    )
    .expect_err("open-share must refuse UDP leak under ALL_PROXY");
    assert_eq!(
        err.code,
        rust_lib_s3nomi_app::errors::S3nomiErrorCode::OutOfBandUdpBlocked
    );

    // 2. HTTPS_PROXY suppresses direct UDP for remote HTTPS endpoints without latching global opt-in
    std::env::remove_var("ALL_PROXY");
    std::env::set_var("HTTPS_PROXY", "http://user:topsecret@proxy.example:8080");
    let https_args = test_global_args("https://s3.s3nomi.net", tmp.path());
    configure_global_transport(&https_args).expect("configure with HTTPS_PROXY");
    assert!(privacy_proxy_read_global());
    assert!(!rust_lib_s3nomi_app::s3_utils::explicit_privacy_proxy_read_global());
    let resolved_https =
        crate::auth::ResolvedCliConfig::resolve(&https_args, false, false).expect("resolve https");
    assert!(resolved_https.proxy_active);
    assert!(!resolved_https.force_privacy_proxy_read);

    // 3. HTTP_PROXY suppresses direct UDP for non-loopback HTTP endpoints without latching global opt-in
    std::env::remove_var("HTTPS_PROXY");
    std::env::set_var("HTTP_PROXY", "http://user:topsecret@proxy.example:8080");
    let http_args = test_global_args("http://remote.example:8080", tmp.path());
    configure_global_transport(&http_args).expect("configure with HTTP_PROXY");
    assert!(privacy_proxy_read_global());
    assert!(!rust_lib_s3nomi_app::s3_utils::explicit_privacy_proxy_read_global());
    let resolved_http =
        crate::auth::ResolvedCliConfig::resolve(&http_args, false, false).expect("resolve http");
    assert!(resolved_http.proxy_active);
    assert!(!resolved_http.force_privacy_proxy_read);
}

#[test]
fn loopback_and_no_proxy_endpoints_do_not_trigger_cli_env_proxy_suppression() {
    let _guard = CliProxyEnvGuard::acquire_cleared();
    let tmp = TempDirGuard::new("cli_env_bypass");

    std::env::set_var("ALL_PROXY", "socks5h://127.0.0.1:9050");
    std::env::set_var("HTTPS_PROXY", "http://proxy.example:8080");

    let loopback_args = test_global_args("http://127.0.0.1:9120", tmp.path());
    configure_global_transport(&loopback_args).expect("configure loopback");
    assert!(!privacy_proxy_read_global());
    let resolved_loopback =
        crate::auth::ResolvedCliConfig::resolve(&loopback_args, false, false).expect("resolve");
    assert!(!resolved_loopback.proxy_active);
    assert!(!resolved_loopback.force_privacy_proxy_read);

    std::env::set_var("NO_PROXY", "s3.s3nomi.net");
    let no_proxy_args = test_global_args("https://s3.s3nomi.net", tmp.path());
    configure_global_transport(&no_proxy_args).expect("configure NO_PROXY");
    assert!(!privacy_proxy_read_global());
    let resolved_no_proxy =
        crate::auth::ResolvedCliConfig::resolve(&no_proxy_args, false, false).expect("resolve");
    assert!(!resolved_no_proxy.proxy_active);
    assert!(!resolved_no_proxy.force_privacy_proxy_read);
}

#[test]
fn allow_direct_udp_flag_overrides_env_proxy_and_opsec_warning_redacts_userinfo() {
    let _guard = CliProxyEnvGuard::acquire_cleared();
    let tmp = TempDirGuard::new("cli_env_allow_udp");

    let socks_proxy = "socks5h://user:topsecret@127.0.0.1:9050";
    let http_proxy = "http://alice:hunter2secret@proxy.example:8080";
    let schemeless_proxy = "user:topsecret@proxy.example:8080";
    let schemeless_scheme_like_password = "user:p://word@proxy.example:8080";
    std::env::set_var("ALL_PROXY", socks_proxy);

    let mut args = test_global_args("https://s3.s3nomi.net", tmp.path());
    args.allow_direct_udp_with_proxy = true;
    configure_global_transport(&args).expect("configure with allow-direct-udp-with-proxy");
    assert!(rust_lib_s3nomi_app::s3_utils::allow_direct_udp_with_proxy_global());
    assert!(!privacy_proxy_read_global());

    let resolved = crate::auth::ResolvedCliConfig::resolve(&args, false, false).expect("resolve");
    assert!(resolved.proxy_active);
    assert!(!resolved.force_privacy_proxy_read);

    for (proxy, secret) in [
        (socks_proxy, "topsecret"),
        (http_proxy, "hunter2secret"),
        (schemeless_proxy, "topsecret"),
    ] {
        for allow_udp in [false, true] {
            let msg = crate::auth::format_proxy_opsec_warning(
                "environment proxy (ALL_PROXY/HTTPS_PROXY/HTTP_PROXY)",
                proxy,
                allow_udp,
            );
            assert!(msg.starts_with("WARNING [OpSec]:"), "unexpected msg: {msg}");
            assert!(
                msg.contains("[REDACTED]"),
                "expected redacted userinfo in warning: {msg}"
            );
            assert!(
                !msg.contains(secret),
                "proxy password leaked in OpSec warning: {msg}"
            );
        }
    }

    for allow_udp in [false, true] {
        let msg = crate::auth::format_proxy_opsec_warning(
            "environment proxy (ALL_PROXY/HTTPS_PROXY/HTTP_PROXY)",
            schemeless_scheme_like_password,
            allow_udp,
        );
        assert!(msg.starts_with("WARNING [OpSec]:"), "unexpected msg: {msg}");
        assert!(
            msg.contains("[REDACTED]@proxy.example:8080"),
            "expected redacted userinfo in warning: {msg}"
        );
        for leaked in ["user", "p://", "word"] {
            assert!(
                !msg.contains(leaked),
                "schemeless proxy credential fragment '{leaked}' leaked in OpSec warning: {msg}"
            );
        }
    }
}

#[test]
fn open_share_blocks_raw_udp_for_remote_share_url_even_with_loopback_env_endpoint() {
    let _guard = CliProxyEnvGuard::acquire_cleared();
    let tmp = TempDirGuard::new("cli_open_share_remote_env_proxy");

    std::env::set_var("S3NOMI_ENDPOINT", "http://127.0.0.1:9120");
    std::env::set_var("HTTPS_PROXY", "http://proxy.example:8080");

    let mut args = test_global_args("", tmp.path());
    args.endpoint = None;
    configure_global_transport(&args).expect("configure loopback S3NOMI_ENDPOINT");
    assert!(
        !privacy_proxy_read_global(),
        "loopback S3NOMI_ENDPOINT must not suppress direct UDP globally"
    );

    let dest = tmp.path().join("share.bin");
    let err = crate::share_cmds::cmd_open_share(
        &args,
        "https://app.s3nomi.net/s/0123456789abcdef#aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        &dest,
        None,
        false,
    )
    .expect_err("open-share to remote HTTPS origin must fail closed under HTTPS_PROXY");
    assert_eq!(
        err.code,
        rust_lib_s3nomi_app::errors::S3nomiErrorCode::OutOfBandUdpBlocked
    );
}

#[test]
fn open_share_allows_no_proxy_target_when_endpoint_is_unset_under_https_proxy() {
    let _guard = CliProxyEnvGuard::acquire_cleared();
    let tmp = TempDirGuard::new("cli_open_share_no_proxy_unset_ep");

    std::env::set_var("HTTPS_PROXY", "http://proxy.example:8080");
    std::env::set_var("NO_PROXY", "app.s3nomi.net");

    let mut args = test_global_args("", tmp.path());
    args.endpoint = None;
    configure_global_transport(&args).expect("configure without endpoint hint");
    assert!(
        !rust_lib_s3nomi_app::s3_utils::explicit_privacy_proxy_read_global(),
        "env-only HTTPS_PROXY with unset endpoint must not latch explicit privacy_proxy_read_global"
    );

    let dest = tmp.path().join("share.bin");
    let err = crate::share_cmds::cmd_open_share(
        &args,
        "https://app.s3nomi.net/s/invalid#short",
        &dest,
        None,
        false,
    )
    .expect_err("malformed share link should fail locally after passing proxy gate");
    assert_ne!(
        err.code,
        rust_lib_s3nomi_app::errors::S3nomiErrorCode::OutOfBandUdpBlocked,
        "NO_PROXY-matched share target must not be blocked with OutOfBandUdpBlocked"
    );
}

#[test]
fn open_share_allows_https_target_when_only_http_proxy_is_set_and_endpoint_is_unset() {
    let _guard = CliProxyEnvGuard::acquire_cleared();
    let tmp = TempDirGuard::new("cli_open_share_http_proxy_https_target");

    std::env::set_var("HTTP_PROXY", "http://proxy.example:8080");

    let mut args = test_global_args("", tmp.path());
    args.endpoint = None;
    configure_global_transport(&args).expect("configure without endpoint hint");
    assert!(
        !rust_lib_s3nomi_app::s3_utils::explicit_privacy_proxy_read_global(),
        "env-only HTTP_PROXY with unset endpoint must not latch explicit privacy_proxy_read_global"
    );

    let dest = tmp.path().join("share.bin");
    let err = crate::share_cmds::cmd_open_share(
        &args,
        "https://app.s3nomi.net/s/invalid#short",
        &dest,
        None,
        false,
    )
    .expect_err("malformed share link should fail locally after passing proxy gate");
    assert_ne!(
        err.code,
        rust_lib_s3nomi_app::errors::S3nomiErrorCode::OutOfBandUdpBlocked,
        "HTTP_PROXY without HTTPS_PROXY/ALL_PROXY must not block HTTPS share targets"
    );
}

#[test]
fn loopback_profile_does_not_latch_privacy_proxy_read_or_suppress_quic_under_https_proxy() {
    use rust_lib_s3nomi_app::local_profile::{KitMode, ParsedRecoveryKitV1, ProfilePathMode};

    let _guard = CliProxyEnvGuard::acquire_cleared();
    let tmp = TempDirGuard::new("cli_loopback_profile_https_proxy");
    let state_dir = tmp.path().join("state");
    let state = crate::auth::CliStateStore::open(Some(&state_dir)).expect("state store");
    let srv = MockServer::start(MockStore {
        buckets: vec!["vault-cli".to_string()],
        ..Default::default()
    });

    let claim_kit = ParsedRecoveryKitV1 {
        mode: KitMode::Claim,
        endpoint: srv.url(),
        tenant: "cli-test-tenant".to_string(),
        bucket: "vault-cli".to_string(),
        access_key: "LOOPBACK_AK".to_string(),
        secret_key: "LOOPBACK_SK".to_string(),
        vault_key: Some([0x42u8; 32]),
        path_mode: ProfilePathMode::Siv,
    };
    let claim_path = tmp.path().join("loopback.s3nomi-kit");
    write_test_secret_file(
        &claim_path,
        claim_kit.to_canonical_json_bytes().expect("claim bytes"),
    );
    let lp_file = tmp.path().join("local_pin.txt");
    write_test_secret_file(&lp_file, "correct-local-unlock-phrase-99\n");
    let prof_path = tmp.path().join("loopback.s3nomi-profile.v3");

    let mut claim_args = test_global_args(&srv.url(), &state_dir);
    claim_args.endpoint = None;
    claim_args.tenant = None;
    claim_args.bucket = None;
    claim_args.access_key = None;
    claim_args.local_passphrase_file = Some(lp_file.clone());
    crate::onboarding_cmds::cmd_claim(
        &claim_args,
        Some(&claim_path.display().to_string()),
        false,
        Some(&prof_path),
        None,
        false,
        false,
        false,
        &state,
    )
    .expect("seal loopback profile");

    // Re-open with unset endpoint and HTTPS_PROXY active.
    std::env::set_var("HTTPS_PROXY", "http://proxy.example:8080");
    let mut args = test_global_args("", &state_dir);
    args.endpoint = None;
    args.tenant = Some("cli-test-tenant".to_string());
    args.bucket = None;
    args.access_key = None;
    args.profile = Some(prof_path);
    args.local_passphrase_file = Some(lp_file);

    configure_global_transport(&args).expect("configure without endpoint hint");
    assert!(!rust_lib_s3nomi_app::s3_utils::explicit_privacy_proxy_read_global());

    let mut resolved =
        crate::auth::ResolvedCliConfig::resolve(&args, false, false).expect("resolve profile");
    assert!(resolved.endpoint.starts_with("http://127.0.0.1:"));
    assert!(!resolved.proxy_active);
    assert!(!resolved.force_privacy_proxy_read);
    assert!(!rust_lib_s3nomi_app::s3_utils::explicit_privacy_proxy_read_global());
    assert!(!privacy_proxy_read_global());

    let session = resolved
        .build_session(None)
        .expect("build loopback session");
    assert!(!session.privacy_proxy_read());
    assert!(!privacy_proxy_read_global());
}

#[test]
fn test_guardian_mint_combine_and_rescue_live_gateway_and_offline_manifest() {
    use rust_lib_s3nomi_app::errors::S3nomiErrorCode;
    use rust_lib_s3nomi_app::guardian_recovery::{
        decode_guardian_share_input, GuardianClaimPayloadV1, GuardianKitFileV1, GuardianPathMode,
    };

    let tmp = TempDirGuard::new("guardian_cli");
    let state_dir = tmp.path().join("state");
    let state = crate::auth::CliStateStore::open(Some(&state_dir)).expect("state store");

    let srv = MockServer::start(MockStore {
        buckets: vec!["vault-cli".to_string()],
        ..Default::default()
    });

    let mut args = test_global_args(&srv.url(), &state_dir);
    let sk_file = tmp.path().join("sk.txt");
    std::fs::write(&sk_file, "CLI_TEST_SK\n").expect("write sk");
    let pp_file = tmp.path().join("pp.txt");
    write_test_secret_file(&pp_file, "guardian-passphrase-40-1\n");
    args.passphrase_file = Some(pp_file.clone());
    // `GlobalArgs` reads secret key via env or credentials_file
    let cred_file = tmp.path().join("creds.json");
    write_test_secret_file(
        &cred_file,
        serde_json::json!({
            "endpoint": srv.url(),
            "tenant": "cli-test-tenant",
            "bucket": "vault-cli",
            "access_key": "CLI_TEST_AK",
            "secret_key": "CLI_TEST_SK",
            "passphrase": "guardian-passphrase-40-1"
        })
        .to_string(),
    );
    args.credentials_file = Some(cred_file);

    // Upload an object in SIV mode so vault canary, vault epoch, and SIV-encrypted path/payload exist on MockServer.
    args.path_mode = Some(crate::cli::PathModeArg::Siv);
    let secret_doc = tmp.path().join("will.txt");
    std::fs::write(&secret_doc, b"Confidential estate instructions 40.1").expect("write doc");
    crate::vault_cmds::cmd_put(
        &args,
        &secret_doc,
        "s3://vault-cli/estate/will.txt",
        crate::vault_cmds::PutOptions {
            standalone: false,
            sync: false,
            verify_on_commit: false,
            overwrite: false,
            datamap_mode: None,
        },
        &state,
    )
    .expect("put object");

    // Verify SIV wire encryption on MockServer and mark committed DataMap so remote manifest export includes it.
    let siv_wire_key = {
        use rust_lib_s3nomi_app::s3_utils::is_reserved_vault_sentinel_key;
        let mut store = srv.store.lock().expect("lock store");
        assert!(
            !store
                .objects
                .contains_key(&("vault-cli".to_string(), "estate/will.txt".to_string())),
            "SIV upload must never store plaintext object key on gateway"
        );
        let wire_key = store
            .objects
            .keys()
            .find(|(b, k)| b == "vault-cli" && !is_reserved_vault_sentinel_key(k))
            .map(|(_, k)| k.clone())
            .expect("SIV wire object stored");
        assert!(!wire_key.contains("estate") && !wire_key.contains("will.txt"));
        if let Some(versions) = store
            .objects
            .get_mut(&("vault-cli".to_string(), wire_key.clone()))
        {
            if let Some(obj) = versions.last_mut() {
                obj.datamap = "autonomi://guardian010203".to_string();
                obj.standalone = true;
                obj.batch_offset = 0;
                obj.file_length = obj.bytes.len() as u64;
            }
        }
        wire_key
    };

    // Derive the exact vk to verify claim key fidelity and export the real remote SIV bucket manifests.
    let vk = rust_lib_s3nomi_app::crypto_v3::derive_key_from_passphrase_sync(
        "guardian-passphrase-40-1",
        "cli-test-tenant",
    )
    .expect("derive vk");
    let manifest_path = tmp.path().join("vault.s3nomi-manifest.v3");
    crate::vault_cmds::cmd_manifest_with_state(
        &args,
        &ManifestCommands::Export {
            target: Some("s3://vault-cli".to_string()),
            output: manifest_path.clone(),
            plain_ndjson: false,
            overwrite: false,
        },
        Some(&state),
    )
    .expect("export remote SIV SealedV3 manifest");
    let ndjson_manifest_path = tmp.path().join("vault_siv.ndjson");
    crate::vault_cmds::cmd_manifest_with_state(
        &args,
        &ManifestCommands::Export {
            target: Some("s3://vault-cli".to_string()),
            output: ndjson_manifest_path.clone(),
            plain_ndjson: true,
            overwrite: false,
        },
        Some(&state),
    )
    .expect("export remote SIV PlainNdjson manifest");
    let ndjson_text = std::fs::read_to_string(&ndjson_manifest_path).expect("read ndjson");
    assert!(ndjson_text.contains(&siv_wire_key));
    assert!(!ndjson_text.contains("estate/will.txt"));

    let guardian_dir = tmp.path().join("guardian_cards");
    crate::guardian_cmds::cmd_guardian(
        &args,
        &crate::cli::GuardianCommands::Mint {
            master_key_hex: None,
            master_key_file: None,
            keyless_vault_key_hex: None,
            keyless_vault_key_file: None,
            vault_key_hex: None,
            vault_key_file: None,
            threshold: 2,
            total: 3,
            manifest: Some(manifest_path),
            out_dir: guardian_dir.clone(),
            overwrite: false,
            plain_matrix: false,
        },
        &state,
    )
    .expect("guardian mint");
    args.path_mode = None;

    let s1 = guardian_dir.join("share-1.s3nomi-guardian");
    let s2 = guardian_dir.join("share-2.s3nomi-guardian");
    let s3 = guardian_dir.join("share-3.s3nomi-guardian");
    let svg1 = guardian_dir.join("share-1-fridge-sheet.svg");
    let kit2 = guardian_dir.join("share-2.s3nomi-guardian-kit");
    let kit3 = guardian_dir.join("share-3.s3nomi-guardian-kit");
    for p in [&s1, &s2, &s3, &svg1, &kit2, &kit3] {
        assert!(p.exists(), "Expected minted file {}", p.display());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(p).expect("meta").permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "Expected 0600 on {}", p.display());
        }
    }

    let svg_raw = std::fs::read_to_string(&svg1).expect("read svg");
    assert!(svg_raw.contains("Family Cloud Safety Card"));
    assert!(!svg_raw.contains("cli-test-tenant"));
    assert!(!svg_raw.contains("vault-cli"));
    assert!(!svg_raw.contains("CLI_TEST_AK"));
    assert!(!svg_raw.contains("CLI_TEST_SK"));
    assert!(!svg_raw.contains(&hex::encode(vk)));

    let kit2_raw = std::fs::read(&kit2).expect("read kit2");
    let kit2_str = std::str::from_utf8(&kit2_raw).expect("utf8");
    assert!(!kit2_str.contains("estate/will.txt"));
    assert!(!kit2_str.contains("autonomi://"));
    let parsed_kit2 = GuardianKitFileV1::from_json_bytes(&kit2_raw).expect("parse kit2");
    assert!(parsed_kit2.sealed_manifest_b64.is_some());

    // Combine Share #1 + QR URI of Share #3 -> write 0600 claim JSON.
    let s3_card =
        decode_guardian_share_input(&std::fs::read(&s3).expect("read s3")).expect("decode s3");
    let recovered_claim_path = tmp.path().join("recovered_claim.json");
    crate::guardian_cmds::cmd_guardian(
        &args,
        &crate::cli::GuardianCommands::Combine {
            shares: vec![s1.display().to_string(), s3_card.qr_uri.clone()],
            output: Some(recovered_claim_path.clone()),
            overwrite: false,
            reveal_secrets: false,
        },
        &state,
    )
    .expect("guardian combine");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&recovered_claim_path)
            .expect("meta")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
    }
    let rec_claim = GuardianClaimPayloadV1::from_canonical_claim_json(
        &std::fs::read(&recovered_claim_path).expect("read claim"),
    )
    .expect("parse claim");
    assert_eq!(rec_claim.tenant, "cli-test-tenant");
    assert_eq!(rec_claim.bucket, "vault-cli");
    assert_eq!(rec_claim.access_key, "CLI_TEST_AK");
    assert_eq!(rec_claim.secret_key, "CLI_TEST_SK");
    assert_eq!(rec_claim.vault_key, vk);
    assert_eq!(rec_claim.path_mode, GuardianPathMode::Siv);

    // Duplicate share fails with GuardianDuplicateShare.
    let dup_err = crate::guardian_cmds::cmd_guardian(
        &args,
        &crate::cli::GuardianCommands::Combine {
            shares: vec![s1.display().to_string(), s1.display().to_string()],
            output: None,
            overwrite: false,
            reveal_secrets: false,
        },
        &state,
    )
    .expect_err("duplicate must fail");
    assert_eq!(dup_err.code, S3nomiErrorCode::GuardianDuplicateShare);

    // Live gateway rescue downloads & decrypts `estate/will.txt` using ONLY the shares!
    let bare_args = GlobalArgs {
        endpoint: None,
        region: None,
        tenant: None,
        bucket: None,
        access_key: None,
        secret_key_env: None,
        secret_key_stdin: false,
        credentials_file: None,
        passphrase_env: None,
        passphrase_file: None,
        passphrase_stdin: false,
        profile: None,
        local_passphrase_env: None,
        local_passphrase_file: None,
        local_passphrase_stdin: false,
        kit: None,
        guardian_claim: None,
        path_mode: None,
        proxy: None,
        allow_direct_udp_with_proxy: false,
        allow_enterprise_os_roots: false,
        oob_seed: Vec::new(),
        state_dir: Some(state_dir.clone()),
        json: false,
    };
    let rescued_doc = tmp.path().join("rescued_will.txt");
    crate::guardian_cmds::cmd_guardian(
        &bare_args,
        &crate::cli::GuardianCommands::Rescue {
            shares: vec![s1.display().to_string(), s2.display().to_string()],
            sealed_manifest: None,
            list: false,
            key: Some("estate/will.txt".to_string()),
            output: Some(rescued_doc.clone()),
            overwrite: false,
            verify_gateway: true,
        },
        &state,
    )
    .expect("live guardian rescue");
    assert_eq!(
        std::fs::read(&rescued_doc).expect("read rescued"),
        b"Confidential estate instructions 40.1"
    );

    // Offline manifest rescue via Share #1 + Kit #2 unseals K_rec-wrapped manifest offline in SIV mode
    // WITHOUT passing --path-mode!
    crate::guardian_cmds::cmd_guardian(
        &bare_args,
        &crate::cli::GuardianCommands::Rescue {
            shares: vec![s1.display().to_string(), kit2.display().to_string()],
            sealed_manifest: None,
            list: true,
            key: None,
            output: None,
            overwrite: false,
            verify_gateway: false,
        },
        &state,
    )
    .expect("offline guardian rescue --list");

    // Also verify SIV-keyed PlainNdjson sealed manifest decodes wire keys to logical keys automatically
    // via claim.path_mode == GuardianPathMode::Siv (even when --path-mode is omitted).
    let ndjson_raw = std::fs::read(&ndjson_manifest_path).expect("read ndjson");
    let c1 = decode_guardian_share_input(&std::fs::read(&s1).expect("s1")).expect("c1");
    let c2 = decode_guardian_share_input(&std::fs::read(&s2).expect("s2")).expect("c2");
    let (comb_claim, k_rec) =
        rust_lib_s3nomi_app::guardian_recovery::combine_guardian_shares(&[c1, c2]).expect("comb");
    let sealed_ndjson =
        rust_lib_s3nomi_app::guardian_recovery::seal_manifest_for_guardian_set(&k_rec, &ndjson_raw)
            .expect("seal ndjson");
    let (ndjson_sess, ndjson_imp) =
        rust_lib_s3nomi_app::guardian_recovery::mount_guardian_offline_manifest_session(
            &comb_claim,
            &k_rec,
            &sealed_ndjson,
        )
        .expect("mount SIV PlainNdjson guardian session");
    assert_eq!(
        ndjson_sess.get_object_path_encryption_mode(),
        rust_lib_s3nomi_app::api::client::ObjectPathEncryptionMode::EncryptedSiv
    );
    assert!(ndjson_imp.detected_siv_keys);
    assert!(ndjson_sess
        .list_objects()
        .iter()
        .any(|o| o.key == "estate/will.txt"));
    let sealed_ndjson_path = tmp.path().join("sealed_siv_ndjson.v3");
    std::fs::write(&sealed_ndjson_path, &sealed_ndjson).expect("write sealed ndjson");
    crate::guardian_cmds::cmd_guardian(
        &bare_args,
        &crate::cli::GuardianCommands::Rescue {
            shares: vec![s1.display().to_string(), s2.display().to_string()],
            sealed_manifest: Some(sealed_ndjson_path),
            list: true,
            key: None,
            output: None,
            overwrite: false,
            verify_gateway: true,
        },
        &state,
    )
    .expect("offline guardian rescue with PlainNdjson SIV manifest and --verify-gateway");

    // Verify `guardian mint` inherits Cleartext from `--kit` when `--path-mode` is omitted,
    // and defaults to SIV when neither `--path-mode`, `--kit`, nor `--profile` is passed.
    let clear_kit = rust_lib_s3nomi_app::local_profile::ParsedRecoveryKitV1 {
        mode: rust_lib_s3nomi_app::local_profile::KitMode::Claim,
        endpoint: srv.url(),
        tenant: "cli-test-tenant".to_string(),
        bucket: "vault-cli".to_string(),
        access_key: "CLI_TEST_AK".to_string(),
        secret_key: "CLI_TEST_SK".to_string(),
        vault_key: Some(vk),
        path_mode: rust_lib_s3nomi_app::local_profile::ProfilePathMode::Cleartext,
    };
    let clear_kit_path = tmp.path().join("clear.s3nomi-kit");
    write_test_secret_file(
        &clear_kit_path,
        clear_kit.to_canonical_json_bytes().expect("clear kit"),
    );
    let kit_mint_args = GlobalArgs {
        kit: Some(clear_kit_path),
        path_mode: None,
        ..test_global_args(&srv.url(), &state_dir)
    };
    let clear_guard_dir = tmp.path().join("guardian_clear_kit");
    crate::guardian_cmds::cmd_guardian(
        &kit_mint_args,
        &crate::cli::GuardianCommands::Mint {
            master_key_hex: None,
            master_key_file: None,
            keyless_vault_key_hex: None,
            keyless_vault_key_file: None,
            vault_key_hex: None,
            vault_key_file: None,
            threshold: 2,
            total: 3,
            manifest: None,
            out_dir: clear_guard_dir.clone(),
            overwrite: false,
            plain_matrix: false,
        },
        &state,
    )
    .expect("guardian mint inheriting cleartext from --kit");
    let cg1 = decode_guardian_share_input(
        &std::fs::read(clear_guard_dir.join("share-1.s3nomi-guardian")).expect("cg1"),
    )
    .expect("cg1");
    let cg2 = decode_guardian_share_input(
        &std::fs::read(clear_guard_dir.join("share-2.s3nomi-guardian")).expect("cg2"),
    )
    .expect("cg2");
    let (clear_claim, _) =
        rust_lib_s3nomi_app::guardian_recovery::combine_guardian_shares(&[cg1, cg2])
            .expect("combine clear");
    assert_eq!(
        clear_claim.path_mode,
        rust_lib_s3nomi_app::guardian_recovery::GuardianPathMode::Cleartext
    );
    let clear_live_sess =
        rust_lib_s3nomi_app::guardian_recovery::build_recovered_live_session_from_claim(
            &clear_claim,
        )
        .expect("build clear live session");
    assert_eq!(
        clear_live_sess.get_object_path_encryption_mode(),
        rust_lib_s3nomi_app::api::client::ObjectPathEncryptionMode::Cleartext
    );

    // Multibyte UTF-8 straddling byte index 21 and unrecognized URI schemes fail cleanly
    // without UTF-8 slicing panics or leaking secret tokens in scrubbed diagnostics.
    let straddling_err = crate::guardian_cmds::cmd_guardian(
        &bare_args,
        &crate::cli::GuardianCommands::Combine {
            shares: vec![
                "01234567890123456789🔒".to_string(),
                s1.display().to_string(),
            ],
            output: None,
            overwrite: false,
            reveal_secrets: false,
        },
        &state,
    )
    .expect_err("non-existent multibyte share arg must fail cleanly");
    assert!(
        !crate::output::scrub_error(&straddling_err.message).contains("SECRET"),
        "diagnostic scrubber remained clean"
    );

    let bad_scheme_err = crate::guardian_cmds::cmd_guardian(
        &bare_args,
        &crate::cli::GuardianCommands::Combine {
            shares: vec![
                "S3NOMI://GUARDIAN/V2/SUPERSECRETBASE32PAYLOAD".to_string(),
                s1.display().to_string(),
            ],
            output: None,
            overwrite: false,
            reveal_secrets: false,
        },
        &state,
    )
    .expect_err("unsupported URI scheme/version must fail without opening file");
    assert_eq!(bad_scheme_err.code, S3nomiErrorCode::GuardianShareCorrupt);
    assert!(!bad_scheme_err.message.contains("SUPERSECRETBASE32PAYLOAD"));
    assert!(
        !crate::output::scrub_error(&s3_card.qr_uri).contains(&s3_card.qr_uri[21..]),
        "scrub_error must redact S3NOMI://GUARDIAN/V1/<BASE32> share payloads"
    );
}

#[allow(clippy::type_complexity)]
struct MockRelayServer {
    addr: SocketAddr,
    stop: Arc<AtomicBool>,
    rotated_calls: Arc<Mutex<Vec<serde_json::Value>>>,
    handle: Option<JoinHandle<()>>,
}

impl MockRelayServer {
    fn start(
        rotate_ak: String,
        rotate_sk: String,
        expected_tenant: String,
        expected_s3_endpoint: String,
    ) -> Self {
        #[derive(Clone)]
        struct SealedSlotBlob {
            sender_x25519_pk: String,
            mlkem768_ct: String,
            ciphertext: String,
        }
        #[derive(Clone)]
        struct RelaySlotEntry {
            consume_token: String,
            app_x25519_pk: String,
            app_mlkem768_ek: String,
            sealed: Option<SealedSlotBlob>,
        }
        #[derive(Default)]
        struct RelayState {
            next_idx: usize,
            slots: BTreeMap<String, RelaySlotEntry>,
        }
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind relay");
        listener.set_nonblocking(true).expect("nonblocking");
        let addr = listener.local_addr().expect("addr");
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);
        let st_bg = Arc::new(Mutex::new(RelayState::default()));
        let rot_log = Arc::new(Mutex::new(Vec::new()));
        let rot_bg = Arc::clone(&rot_log);

        let slot_ids = ["K7M4", "M8N5", "P9Q2", "R3T7"];

        let handle = std::thread::spawn(move || {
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

                        let (code, status_txt, resp_body) = if method == "POST"
                            && target == "/api/pair/init"
                        {
                            let req: serde_json::Value =
                                serde_json::from_slice(&body).expect("json init");
                            let mut st = st_bg.lock().expect("lock relay");
                            let idx = st.next_idx;
                            st.next_idx += 1;
                            let sid = slot_ids[idx % slot_ids.len()].to_string();
                            let tok = format!("tok_cli_{idx}");
                            st.slots.insert(
                                sid.clone(),
                                RelaySlotEntry {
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
                                "OK",
                                serde_json::json!({
                                    "slot_id": sid,
                                    "consume_token": tok,
                                    "expires_in": 120
                                })
                                .to_string(),
                            )
                        } else if method == "GET" && target.starts_with("/api/pair/lookup?slot=") {
                            let sid = target.trim_start_matches("/api/pair/lookup?slot=");
                            let st = st_bg.lock().expect("lock relay");
                            if let Some(entry) = st.slots.get(sid) {
                                (
                                    200,
                                    "OK",
                                    serde_json::json!({
                                        "slot_id": sid,
                                        "app_x25519_pk": entry.app_x25519_pk,
                                        "app_mlkem768_ek": entry.app_mlkem768_ek
                                    })
                                    .to_string(),
                                )
                            } else {
                                (404, "Not Found", "{}".to_string())
                            }
                        } else if method == "POST" && target == "/api/pair/seal" {
                            let req: serde_json::Value =
                                serde_json::from_slice(&body).expect("json seal");
                            let sid = req["slot_id"].as_str().unwrap_or("");
                            let mut st = st_bg.lock().expect("lock relay");
                            if let Some(entry) = st.slots.get_mut(sid) {
                                entry.sealed = Some(SealedSlotBlob {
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
                                (200, "OK", r#"{"ok":true}"#.to_string())
                            } else {
                                (404, "Not Found", "{}".to_string())
                            }
                        } else if method == "POST" && target == "/api/pair/consume" {
                            let req: serde_json::Value =
                                serde_json::from_slice(&body).expect("json consume");
                            assert!(
                                req.get("consume_token").is_none(),
                                "consume_token must not be sent in /api/pair/consume JSON body"
                            );
                            let sid = req["slot_id"].as_str().unwrap_or("");
                            let auth_hdr =
                                hdrs.get("authorization").map(String::as_str).unwrap_or("");
                            let mut st = st_bg.lock().expect("lock relay");
                            if let Some(entry) = st.slots.get(sid).cloned() {
                                let expected_auth = format!("Bearer {}", entry.consume_token);
                                if auth_hdr != expected_auth {
                                    (401, "Unauthorized", "{}".to_string())
                                } else if let Some(blob) = entry.sealed {
                                    st.slots.remove(sid);
                                    (
                                        200,
                                        "OK",
                                        serde_json::json!({
                                            "sender_x25519_pk": blob.sender_x25519_pk,
                                            "mlkem768_ct": blob.mlkem768_ct,
                                            "ciphertext": blob.ciphertext
                                        })
                                        .to_string(),
                                    )
                                } else {
                                    (202, "Accepted", r#"{"status":"pending"}"#.to_string())
                                }
                            } else {
                                (404, "Not Found", "{}".to_string())
                            }
                        } else if method == "POST" && target == "/account/rotate-key" {
                            let req: serde_json::Value =
                                serde_json::from_slice(&body).expect("json rotate");
                            rot_bg.lock().expect("lock rot").push(req);
                            (
                                200,
                                "OK",
                                serde_json::json!({
                                    "tenant_id": expected_tenant,
                                    "bucket": "",
                                    "access_key": rotate_ak,
                                    "secret_key": rotate_sk,
                                    "endpoint_url": expected_s3_endpoint,
                                })
                                .to_string(),
                            )
                        } else {
                            (404, "Not Found", "{}".to_string())
                        };
                        let raw = format!(
                            "HTTP/1.1 {code} {status_txt}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            resp_body.len(),
                            resp_body
                        );
                        let _ = stream.write_all(raw.as_bytes());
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
            rotated_calls: rot_log,
            handle: Some(handle),
        }
    }

    fn origin(&self) -> String {
        format!("http://{}", self.addr)
    }
}

impl Drop for MockRelayServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        let _ = TcpStream::connect(self.addr);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

#[test]
fn test_cli_claim_kit_token_qr_conn_and_seal_profile() {
    use rust_lib_s3nomi_app::api::client::{
        ObjectPathEncryptionMode, S3nomiSession, VaultUnlockPosture,
    };
    use rust_lib_s3nomi_app::errors::S3nomiErrorCode;
    use rust_lib_s3nomi_app::local_profile::{
        KitMode, ParsedRecoveryKitV1, ProfilePathMode, SEALED_PROFILE_MAGIC,
    };

    let tmp = TempDirGuard::new("claim_cli");
    let state_dir = tmp.path().join("state");
    let state = crate::auth::CliStateStore::open(Some(&state_dir)).expect("state");

    let srv = MockServer::start(MockStore {
        buckets: vec!["vault-cli".to_string()],
        ..Default::default()
    });

    let vk = [0x61u8; 32];
    let claim_kit = ParsedRecoveryKitV1 {
        mode: KitMode::Claim,
        endpoint: srv.url(),
        tenant: "cli-test-tenant".to_string(),
        bucket: "vault-cli".to_string(),
        access_key: "CLI_TEST_AK".to_string(),
        secret_key: "CLI_TEST_SK".to_string(),
        vault_key: Some(vk),
        path_mode: ProfilePathMode::Siv,
    };
    let claim_path = tmp.path().join("vault.s3nomi-kit");
    write_test_secret_file(
        &claim_path,
        claim_kit.to_canonical_json_bytes().expect("claim bytes"),
    );

    let lp_file = tmp.path().join("local_pin.txt");
    write_test_secret_file(&lp_file, "correct-local-unlock-phrase-99\n");

    let prof_path = tmp.path().join("device.s3nomi-profile.v3");
    let mut args = test_global_args(&srv.url(), &state_dir);
    args.endpoint = None;
    args.tenant = None;
    args.bucket = None;
    args.access_key = None;
    args.local_passphrase_file = Some(lp_file.clone());

    // 1. Claim from `.s3nomi-kit` -> initialize canary + seal 0600 binary `.s3nomi-profile.v3`.
    crate::onboarding_cmds::cmd_claim(
        &args,
        Some(&claim_path.display().to_string()),
        false,
        Some(&prof_path),
        None,
        false,
        false,
        false,
        &state,
    )
    .expect("cmd_claim .s3nomi-kit");

    let raw_prof = std::fs::read(&prof_path).expect("read sealed profile");
    assert!(raw_prof.starts_with(&SEALED_PROFILE_MAGIC));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(&prof_path)
                .expect("meta")
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
    }
    assert!(
        srv.store
            .lock()
            .expect("lock")
            .latest_obj("vault-cli", ".s3nomi-vault-canary.v3")
            .is_some(),
        "claim without --offline must initialize .s3nomi-vault-canary.v3"
    );
    assert_eq!(
        state.lookup_profile_tenant(&prof_path).as_deref(),
        Some("cli-test-tenant")
    );

    // 2. Claim via s3nomi-kit-v1: token AND s3nomi://claim/v1# QR SVG offline!
    let token_file = tmp.path().join("token.txt");
    write_test_secret_file(&token_file, claim_kit.to_setup_token().expect("token"));
    let prof_tok = tmp.path().join("tok.s3nomi-profile.v3");
    crate::onboarding_cmds::cmd_claim(
        &args,
        Some(&token_file.display().to_string()),
        false,
        Some(&prof_tok),
        None,
        true,
        false,
        false,
        &state,
    )
    .expect("cmd_claim token offline");

    let qr_sess =
        S3nomiSession::new(rust_lib_s3nomi_app::api::client::ConnectionConfig::default_config());
    qr_sess
        .import_claim_qr_payload(
            claim_kit.to_claim_qr_uri().expect("qr").to_string(),
            VaultUnlockPosture::ColdKitOrGuardian,
        )
        .expect("import qr");
    let svg_file = tmp.path().join("claim_qr.svg");
    write_test_secret_file(
        &svg_file,
        qr_sess.render_active_claim_qr_svg().expect("svg"),
    );
    crate::onboarding_cmds::cmd_claim(
        &args,
        Some(&svg_file.display().to_string()),
        false,
        None,
        None,
        true,
        false,
        false,
        &state,
    )
    .expect("cmd_claim SVG offline");

    // 3. Conn setup kit uses a Vault Passphrase (rejects --export-complete-kit), derives the
    //    passphrase vault key, initializes the canary, and seals `.s3nomi-profile.v3` (`vault_key: None`).
    let conn_srv = MockServer::start(MockStore {
        buckets: vec!["fresh-conn-bucket".to_string()],
        ..Default::default()
    });
    let conn_kit = ParsedRecoveryKitV1 {
        mode: KitMode::Conn,
        endpoint: conn_srv.url(),
        tenant: "cli-test-tenant".to_string(),
        bucket: "fresh-conn-bucket".to_string(),
        access_key: "CLI_TEST_AK".to_string(),
        secret_key: "CLI_TEST_SK".to_string(),
        vault_key: None,
        path_mode: ProfilePathMode::Siv,
    };
    let conn_file = tmp.path().join("conn.kit");
    write_test_secret_file(
        &conn_file,
        conn_kit.to_canonical_json_bytes().expect("conn"),
    );
    let conn_pass_file = tmp.path().join("conn_pass.txt");
    write_test_secret_file(&conn_pass_file, "correct-horse-battery-staple-cli\n");

    let mut conn_args = args.clone();
    conn_args.passphrase_file = Some(conn_pass_file.clone());
    conn_args.local_passphrase_file = None;

    let exported_kit = tmp.path().join("exported.s3nomi-kit");
    let export_err = crate::onboarding_cmds::cmd_claim(
        &conn_args,
        Some(&conn_file.display().to_string()),
        false,
        None,
        Some(&exported_kit),
        false,
        false,
        false,
        &state,
    )
    .expect_err("conn kit must reject --export-complete-kit");
    assert_eq!(export_err.code, S3nomiErrorCode::MissingVaultKey);

    let conn_prof_path = tmp.path().join("conn.s3nomi-profile.v3");

    // Weak Vault Passphrase with --seal-profile must fail closed BEFORE creating the remote canary.
    let weak_pass_file = tmp.path().join("weak_conn_pass.txt");
    write_test_secret_file(&weak_pass_file, "1234\n");
    let mut weak_conn_args = conn_args.clone();
    weak_conn_args.passphrase_file = Some(weak_pass_file);
    let weak_err = crate::onboarding_cmds::cmd_claim(
        &weak_conn_args,
        Some(&conn_file.display().to_string()),
        false,
        Some(&conn_prof_path),
        None,
        false,
        false,
        false,
        &state,
    )
    .expect_err("weak passphrase with --seal-profile must fail closed before canary init");
    assert_eq!(weak_err.code, S3nomiErrorCode::WeakLocalProfilePassphrase);
    assert!(
        conn_srv
            .store
            .lock()
            .expect("lock")
            .latest_obj("fresh-conn-bucket", ".s3nomi-vault-canary.v3")
            .is_none(),
        "weak --seal-profile passphrase must NOT materialize remote vault canary"
    );

    crate::onboarding_cmds::cmd_claim(
        &conn_args,
        Some(&conn_file.display().to_string()),
        false,
        Some(&conn_prof_path),
        None,
        false,
        false,
        false,
        &state,
    )
    .expect("cmd_claim conn with vault passphrase + --seal-profile");
    assert!(
        conn_srv
            .store
            .lock()
            .expect("lock")
            .latest_obj("fresh-conn-bucket", ".s3nomi-vault-canary.v3")
            .is_some(),
        "conn + vault passphrase must initialize vault canary"
    );

    // Sealed passphrase profile unseals using the Vault Passphrase fallback on subsequent CLI invocation.
    let mut conn_prof_args = args.clone();
    conn_prof_args.profile = Some(conn_prof_path);
    conn_prof_args.local_passphrase_file = Some(conn_pass_file);
    let mut conn_resolved = crate::auth::ResolvedCliConfig::resolve_with_state(
        &conn_prof_args,
        Some(&state),
        true,
        true,
    )
    .expect("resolve sealed conn --profile");
    let conn_built = conn_resolved
        .build_session(Some("fresh-conn-bucket"))
        .expect("build session from sealed conn profile");
    assert!(conn_built.has_vault_key());
    assert_eq!(
        conn_built
            .export_complete_recovery_kit_bundle()
            .expect_err("passphrase-sealed profile has no keyless vk")
            .code,
        S3nomiErrorCode::MissingVaultKey
    );

    // 4. Subsequent --profile commands work without passphrase or --tenant!
    let mut prof_args = args.clone();
    prof_args.profile = Some(prof_path.clone());
    crate::vault_cmds::cmd_status(&prof_args, Some("vault-cli"), &state)
        .expect("status with --profile");

    // 5. Reject --bip39-stdin + --local-passphrase-stdin collision.
    let mut stdin_collision = args;
    stdin_collision.local_passphrase_stdin = true;
    let col_err = crate::onboarding_cmds::cmd_claim(
        &stdin_collision,
        None,
        true,
        None,
        None,
        true,
        false,
        false,
        &state,
    )
    .expect_err("stdin collision must fail");
    assert_eq!(col_err.code, S3nomiErrorCode::InvalidObjectKey);

    let resolved =
        crate::auth::ResolvedCliConfig::resolve_with_state(&prof_args, Some(&state), true, true)
            .expect("resolve --profile");
    let mut resolved_mut = resolved;
    let built = resolved_mut
        .build_session(Some("vault-cli"))
        .expect("build session");
    assert_eq!(
        built.get_object_path_encryption_mode(),
        ObjectPathEncryptionMode::EncryptedSiv
    );
}

#[test]
fn test_cli_pair_send_and_rotate_reseal_profile() {
    use rust_lib_s3nomi_app::api::client::{ConnectionConfig, S3nomiSession, VaultUnlockPosture};
    use rust_lib_s3nomi_app::errors::S3nomiErrorCode;
    use rust_lib_s3nomi_app::local_profile::{KitMode, ParsedRecoveryKitV1, ProfilePathMode};

    let tmp = TempDirGuard::new("pair_rotate_cli");
    let state_dir = tmp.path().join("state");
    let state = crate::auth::CliStateStore::open(Some(&state_dir)).expect("state");

    let s3 = MockServer::start(MockStore {
        buckets: vec!["vault-cli".to_string()],
        ..Default::default()
    });
    let relay = MockRelayServer::start(
        "AK_ROTATED_SITE".to_string(),
        "SK_ROTATED_SITE_SECRET".to_string(),
        "cli-test-tenant".to_string(),
        s3.url(),
    );

    let vk = [0x72u8; 32];
    let claim_kit = ParsedRecoveryKitV1 {
        mode: KitMode::Claim,
        endpoint: s3.url(),
        tenant: "cli-test-tenant".to_string(),
        bucket: "vault-cli".to_string(),
        access_key: "CLI_TEST_AK".to_string(),
        secret_key: "CLI_TEST_SK".to_string(),
        vault_key: Some(vk),
        path_mode: ProfilePathMode::Siv,
    };
    let send_kit_path = tmp.path().join("send.s3nomi-kit");
    write_test_secret_file(
        &send_kit_path,
        claim_kit.to_canonical_json_bytes().expect("send bytes"),
    );

    // 1. Pairing sender CLI (`cmd_pair --send-code ... --send-kit ...`) against receiver session.
    let recv_sess = S3nomiSession::new(ConnectionConfig::default_config());
    let (handle, info) = recv_sess
        .start_pairing_code_session(Some(relay.origin()))
        .expect("start_pairing_code_session");

    let bare_args = test_global_args(&s3.url(), &state_dir);
    crate::onboarding_cmds::cmd_pair(
        &bare_args,
        Some(&relay.origin()),
        30,
        50,
        None,
        None,
        true,
        false,
        false,
        Some(&info.formatted_code),
        Some(&send_kit_path),
        &state,
    )
    .expect("cmd_pair sender");

    let outcome = recv_sess
        .poll_and_apply_pairing_code(&handle, VaultUnlockPosture::SealedLocalProfile)
        .expect("poll")
        .expect("consumed");
    assert_eq!(
        outcome
            .unlocked_profile
            .as_ref()
            .expect("summary")
            .access_key,
        "CLI_TEST_AK"
    );

    // 2. Claim into a sealed `.s3nomi-profile.v3`, then rotate offline via `--kit rotate.kit` and re-seal.
    let lp_file = tmp.path().join("lp.txt");
    write_test_secret_file(&lp_file, "local-profile-rotate-pin\n");
    let prof_path = tmp.path().join("rot.s3nomi-profile.v3");
    let mut prof_args = GlobalArgs {
        profile: None,
        local_passphrase_file: Some(lp_file),
        endpoint: None,
        region: None,
        tenant: None,
        bucket: None,
        access_key: None,
        ..test_global_args(&s3.url(), &state_dir)
    };
    crate::onboarding_cmds::cmd_claim(
        &prof_args,
        Some(&send_kit_path.display().to_string()),
        false,
        Some(&prof_path),
        None,
        false,
        false,
        false,
        &state,
    )
    .expect("claim + seal profile");

    let off_rot_kit = ParsedRecoveryKitV1 {
        mode: KitMode::Rotate,
        endpoint: s3.url(),
        tenant: "cli-test-tenant".to_string(),
        bucket: String::new(),
        access_key: "AK_OFFLINE_ROTATED".to_string(),
        secret_key: "SK_OFFLINE_ROTATED".to_string(),
        vault_key: None,
        path_mode: ProfilePathMode::Cleartext,
    };
    let off_rot_path = tmp.path().join("offline_rotate.kit");
    write_test_secret_file(
        &off_rot_path,
        off_rot_kit.to_canonical_json_bytes().expect("off rot"),
    );

    prof_args.profile = Some(prof_path.clone());
    prof_args.kit = Some(off_rot_path);
    crate::onboarding_cmds::cmd_rotate(&prof_args, None, "en", None, false, false, false, &state)
        .expect("cmd_rotate offline kit + reseal profile");

    prof_args.kit = None;
    let after_off =
        crate::auth::ResolvedCliConfig::resolve_with_state(&prof_args, Some(&state), true, true)
            .expect("resolve resealed profile");
    assert_eq!(after_off.access_key, "AK_OFFLINE_ROTATED");
    assert_eq!(after_off.secret_key, "SK_OFFLINE_ROTATED");
    assert_eq!(after_off.path_mode, ProfilePathMode::Siv);

    // 3. Cross-tenant rotation kit fails closed.
    let mut wrong_rot_kit = off_rot_kit.clone();
    wrong_rot_kit.tenant = "other-tenant".to_string();
    let wrong_rot_path = tmp.path().join("wrong_rotate.kit");
    write_test_secret_file(
        &wrong_rot_path,
        wrong_rot_kit.to_canonical_json_bytes().expect("wrong rot"),
    );
    prof_args.kit = Some(wrong_rot_path);
    let tenant_err = crate::onboarding_cmds::cmd_rotate(
        &prof_args, None, "en", None, true, false, false, &state,
    )
    .expect_err("wrong tenant rotation must fail");
    assert_eq!(tenant_err.code, S3nomiErrorCode::InvalidTenantName);

    // 4. Live `/account/rotate-key` via `--site-origin` updates credentials + re-seals profile.
    prof_args.kit = None;
    let saved_kit = tmp.path().join("post_rotate_backup.s3nomi-kit");
    crate::onboarding_cmds::cmd_rotate(
        &prof_args,
        Some(&relay.origin()),
        "fr",
        Some(&saved_kit),
        true,
        false,
        false,
        &state,
    )
    .expect("cmd_rotate live site");
    assert_eq!(relay.rotated_calls.lock().expect("lock").len(), 1);
    let after_live =
        crate::auth::ResolvedCliConfig::resolve_with_state(&prof_args, Some(&state), true, true)
            .expect("resolve live resealed profile");
    assert_eq!(after_live.access_key, "AK_ROTATED_SITE");
    assert_eq!(after_live.secret_key, "SK_ROTATED_SITE_SECRET");
    assert!(saved_kit.exists());
}

#[test]
fn test_cli_siv_path_mode_interop_put_ls_cp_sync_manifest_share_rm_get() {
    use rust_lib_s3nomi_app::api::client::{
        ConnectionConfig, ObjectPathEncryptionMode, S3nomiSession,
    };
    use rust_lib_s3nomi_app::local_profile::{KitMode, ParsedRecoveryKitV1, ProfilePathMode};
    use rust_lib_s3nomi_app::s3_utils::is_reserved_vault_sentinel_key;

    let tmp = TempDirGuard::new("siv_cli_interop");
    let state_dir = tmp.path().join("state");
    let state = crate::auth::CliStateStore::open(Some(&state_dir)).expect("state");

    let srv = MockServer::start(MockStore {
        buckets: vec!["siv-cli".to_string(), "siv-cli-dest".to_string()],
        ..Default::default()
    });

    let vk = [0x83u8; 32];
    let claim_kit = ParsedRecoveryKitV1 {
        mode: KitMode::Claim,
        endpoint: srv.url(),
        tenant: "cli-test-tenant".to_string(),
        bucket: "siv-cli".to_string(),
        access_key: "CLI_TEST_AK".to_string(),
        secret_key: "CLI_TEST_SK".to_string(),
        vault_key: Some(vk),
        path_mode: ProfilePathMode::Siv,
    };
    let kit_path = tmp.path().join("siv.kit");
    write_test_secret_file(&kit_path, claim_kit.to_canonical_json_bytes().expect("kit"));

    let args = GlobalArgs {
        endpoint: None,
        region: None,
        tenant: None,
        bucket: None,
        access_key: None,
        kit: Some(kit_path),
        path_mode: Some(crate::cli::PathModeArg::Siv),
        ..test_global_args(&srv.url(), &state_dir)
    };

    // 1. CLI `put` uploads to SIV wire key (never cleartext on mock S3!).
    let tax_src = tmp.path().join("tax_return.pdf");
    std::fs::write(&tax_src, b"SIV Tax Return Confidential Payload 2026").expect("write");
    crate::vault_cmds::cmd_put(
        &args,
        &tax_src,
        "s3://siv-cli/docs/2026/tax_return.pdf",
        crate::vault_cmds::PutOptions {
            standalone: true,
            sync: true,
            verify_on_commit: false,
            overwrite: false,
            datamap_mode: None,
        },
        &state,
    )
    .expect("SIV cmd_put");

    {
        let store = srv.store.lock().expect("lock");
        let non_sentinel_keys: Vec<&String> = store
            .objects
            .keys()
            .filter(|(b, k)| b == "siv-cli" && !is_reserved_vault_sentinel_key(k))
            .map(|(_, k)| k)
            .collect();
        assert_eq!(non_sentinel_keys.len(), 1);
        assert!(!non_sentinel_keys[0].contains("docs"));
        assert!(!non_sentinel_keys[0].contains("2026"));
        assert!(!non_sentinel_keys[0].contains("tax_return"));
    }

    // 2. Interop: GUI `S3nomiSession` unlocked with same Claim Kit reads the CLI-uploaded SIV file!
    let gui_sess = S3nomiSession::new(ConnectionConfig::default_config());
    gui_sess
        .import_kit_or_token_from_bytes(
            claim_kit.to_canonical_json_bytes().expect("kit").to_vec(),
            rust_lib_s3nomi_app::api::client::VaultUnlockPosture::ColdKitOrGuardian,
        )
        .expect("import kit into gui_sess");
    assert_eq!(
        gui_sess.get_object_path_encryption_mode(),
        ObjectPathEncryptionMode::EncryptedSiv
    );
    gui_sess.verify_and_connect().expect("gui verify");
    gui_sess.sync_from_gateway().expect("gui sync");
    let listed = gui_sess.list_objects();
    assert!(listed.iter().any(|o| o.key == "docs/2026/tax_return.pdf"));
    let dl_gui = gui_sess
        .download_object_to_payload("docs/2026/tax_return.pdf".to_string())
        .expect("gui download cli object");
    assert_eq!(
        dl_gui.into_bytes(),
        b"SIV Tax Return Confidential Payload 2026"
    );

    // 3. CLI `ls`, `ls --versions`, `get`, `cp`, `share create`, `sync`, `manifest export+recover`, `rm`.
    crate::vault_cmds::cmd_ls_with_state(&args, Some("s3://siv-cli/docs/"), false, Some(&state))
        .expect("SIV cmd_ls");
    crate::vault_cmds::cmd_ls_with_state(&args, Some("s3://siv-cli/docs/"), true, Some(&state))
        .expect("SIV cmd_ls versions");

    let cli_get = tmp.path().join("tax_out.pdf");
    {
        let _proxy_lock = CLI_PROXY_ENV_MUTEX
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        crate::vault_cmds::cmd_get(
            &args,
            "s3://siv-cli/docs/2026/tax_return.pdf",
            &cli_get,
            false,
            true,
            false,
            &state,
        )
        .expect("SIV cmd_get");
    }
    assert_eq!(
        std::fs::read(&cli_get).expect("read"),
        b"SIV Tax Return Confidential Payload 2026"
    );

    crate::vault_cmds::cmd_cp(
        &args,
        "s3://siv-cli/docs/2026/tax_return.pdf",
        "s3://siv-cli/archive/tax_copy.pdf",
        &state,
    )
    .expect("SIV cmd_cp");

    crate::share_cmds::cmd_share(
        &args,
        &crate::cli::ShareCommands::Create {
            target: "s3://siv-cli/docs/2026/tax_return.pdf".to_string(),
            ttl: Some("24h".to_string()),
            max_opens: Some(1),
            include_filename: true,
            raw_ciphertext: false,
            reupload_standalone: false,
            web_origin: Some("https://app.s3nomi.net".to_string()),
        },
        &state,
    )
    .expect("SIV cmd_share create");
    {
        let store = srv.store.lock().expect("lock");
        let share = store.shares.values().next().expect("stored share");
        // Object-blind gateway stores zero plaintext or SIV bucket/key on share capsules.
        assert!(share.bucket.is_empty());
        assert!(share.key.is_empty());
        assert!(share.revoke_verifier.is_some());
        let _ = &gui_sess;
    }

    let sync_local_out = tmp.path().join("sync_dl");
    crate::vault_cmds::cmd_sync(
        &args,
        "s3://siv-cli/docs/",
        &sync_local_out.display().to_string(),
        false,
        false,
        false,
        &state,
    )
    .expect("SIV sync download");
    assert_eq!(
        std::fs::read(sync_local_out.join("2026/tax_return.pdf")).expect("sync read"),
        b"SIV Tax Return Confidential Payload 2026"
    );

    let man_v3 = tmp.path().join("siv.s3nomi-manifest.v3");
    crate::vault_cmds::cmd_manifest_with_state(
        &args,
        &crate::cli::ManifestCommands::Export {
            target: Some("s3://siv-cli".to_string()),
            output: man_v3.clone(),
            plain_ndjson: false,
            overwrite: false,
        },
        Some(&state),
    )
    .expect("SIV manifest export");
    crate::vault_cmds::cmd_manifest_with_state(
        &args,
        &crate::cli::ManifestCommands::Recover {
            manifest: man_v3,
            bucket: Some("siv-cli".to_string()),
            tenant: Some("cli-test-tenant".to_string()),
            raw_ciphertext: false,
            list: true,
            key: None,
            output: None,
            overwrite: false,
        },
        Some(&state),
    )
    .expect("SIV manifest recover");

    crate::vault_cmds::cmd_rm(
        &args,
        "s3://siv-cli/archive/tax_copy.pdf",
        false,
        None,
        &state,
    )
    .expect("SIV cmd_rm single");
    crate::vault_cmds::cmd_rm(&args, "s3://siv-cli/docs/", true, None, &state)
        .expect("SIV cmd_rm recursive");
    assert!(
        srv.store
            .lock()
            .expect("lock")
            .objects
            .keys()
            .filter(|(b, k)| b == "siv-cli" && !is_reserved_vault_sentinel_key(k))
            .count()
            == 0,
        "all non-sentinel SIV objects deleted"
    );
}

#[test]
fn sync_download_preflight_rejects_nfc_nfd_and_case_collisions_before_get() {
    let tmp = TempDirGuard::new("sync_collision_preflight");
    let state_dir = tmp.path().join("state");
    let payload_file = tmp.path().join("sample.bin");
    std::fs::write(&payload_file, b"collision-preflight-payload").expect("write payload");

    let mut store = MockStore::default();
    store.buckets.push("vault-collision".to_string());
    let srv = MockServer::start(store);

    let cred_file = tmp.path().join("creds.json");
    write_test_secret_file(
        &cred_file,
        serde_json::json!({
            "endpoint": srv.url(),
            "region": "us-east-1",
            "tenant": "cli-test-tenant",
            "bucket": "vault-collision",
            "access_key": "CLI_TEST_AK",
            "secret_key": "CLI_TEST_SK",
            "passphrase": "collision-preflight-vault-secret"
        })
        .to_string(),
    );

    let args = GlobalArgs {
        bucket: Some("vault-collision".to_string()),
        credentials_file: Some(cred_file),
        ..test_global_args(&srv.url(), &state_dir)
    };
    let state = crate::auth::CliStateStore::open(Some(&state_dir)).expect("open state");

    let put_opts = crate::vault_cmds::PutOptions {
        standalone: false,
        sync: false,
        verify_on_commit: false,
        overwrite: false,
        datamap_mode: None,
    };

    // 1. Unicode NFC vs NFD colliding object keys under `nfc_prefix/`.
    crate::vault_cmds::cmd_put(
        &args,
        &payload_file,
        "s3://vault-collision/nfc_prefix/caf\u{00e9}.txt",
        put_opts,
        &state,
    )
    .expect("put NFC key");
    crate::vault_cmds::cmd_put(
        &args,
        &payload_file,
        "s3://vault-collision/nfc_prefix/cafe\u{0301}.txt",
        put_opts,
        &state,
    )
    .expect("put NFD key");

    // 2. Case-only colliding object keys under `case_prefix/`.
    crate::vault_cmds::cmd_put(
        &args,
        &payload_file,
        "s3://vault-collision/case_prefix/Report.pdf",
        put_opts,
        &state,
    )
    .expect("put Report.pdf");
    crate::vault_cmds::cmd_put(
        &args,
        &payload_file,
        "s3://vault-collision/case_prefix/report.pdf",
        put_opts,
        &state,
    )
    .expect("put report.pdf");

    srv.store.lock().expect("lock").full_get_count = 0;

    let nfc_dst = tmp.path().join("nfc_dst");
    let nfc_err = crate::vault_cmds::cmd_sync(
        &args,
        "s3://vault-collision/nfc_prefix/",
        &nfc_dst.display().to_string(),
        false,
        false,
        true,
        &state,
    )
    .expect_err("sync download must fail closed on NFC/NFD collision before any GET");
    assert_eq!(
        nfc_err.code,
        rust_lib_s3nomi_app::errors::S3nomiErrorCode::FilesystemSecurity
    );
    assert!(nfc_err.message.contains("caf\u{00e9}.txt"));
    assert!(nfc_err.message.contains("cafe\u{0301}.txt"));
    assert_eq!(srv.store.lock().expect("lock").full_get_count, 0);
    assert_eq!(
        std::fs::read_dir(&nfc_dst).expect("read nfc_dst").count(),
        0,
        "zero files must be written when NFC/NFD collision preflight aborts"
    );

    let case_dst = tmp.path().join("case_dst");
    let case_err = crate::vault_cmds::cmd_sync_with_options(
        &args,
        "s3://vault-collision/case_prefix/",
        &case_dst.display().to_string(),
        crate::vault_cmds::SyncOptions {
            delete: false,
            standalone: false,
            overwrite: true,
            case_insensitive_override: Some(true),
        },
        &state,
    )
    .expect_err("sync download must fail closed on case-folding collision before any GET");
    assert_eq!(
        case_err.code,
        rust_lib_s3nomi_app::errors::S3nomiErrorCode::FilesystemSecurity
    );
    assert!(case_err.message.contains("Report.pdf"));
    assert!(case_err.message.contains("report.pdf"));
    assert_eq!(srv.store.lock().expect("lock").full_get_count, 0);
    assert_eq!(
        std::fs::read_dir(&case_dst).expect("read case_dst").count(),
        0,
        "zero files must be written when case collision preflight aborts"
    );
}

#[test]
fn private_overwrite_enforces_strict_owner_permissions_and_rejects_unsafe_windows_dacl() {
    let tmp = TempDirGuard::new("private_overwrite_tighten");
    let key_out = tmp.path().join("release_signing_key.json");
    std::fs::write(&key_out, b"{\"stale\":\"permissive\"}").expect("seed stale file");

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&key_out, std::fs::Permissions::from_mode(0o644))
            .expect("set permissive 0644");
    }

    let empty_targets: Vec<String> = Vec::new();
    let empty_libs: Vec<PathBuf> = Vec::new();
    let sign_args = GlobalArgs {
        json: true,
        ..test_global_args("https://s3.s3nomi.net", tmp.path())
    };
    crate::release_cmds::cmd_sign_release(
        &sign_args,
        Some(&key_out),
        false,
        false,
        None,
        Some(1),
        Some(1),
        None,
        None,
        Some(90),
        None,
        &empty_targets,
        None,
        &empty_libs,
        None,
        false,
        tmp.path(),
        true,
    )
    .expect("--keygen --overwrite must tighten permissive target");

    let read_back = crate::auth::read_verified_secret_file(&key_out, 64 * 1024)
        .expect("tightened signing key must read cleanly");
    assert!(read_back.contains("s3nomi-release-signing-key-v1"));

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::symlink_metadata(&key_out)
            .expect("stat key_out")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(
            mode, 0o600,
            "--keygen --overwrite must enforce 0600 on previously 0644 file"
        );
    }

    #[cfg(windows)]
    {
        use rust_lib_s3nomi_app::fs_security::win32_security;
        use std::os::windows::io::AsRawHandle;

        let handle = win32_security::open_handle_reparse_safe(
            &key_out,
            win32_security::READ_CONTROL | win32_security::FILE_READ_ATTRIBUTES,
            win32_security::FILE_SHARE_ALL,
        )
        .expect("open tightened key handle");
        assert!(win32_security::is_win32_dacl_protected_on_handle(
            handle.as_raw_handle(),
            "key_out"
        )
        .expect("query protected dacl"));
        win32_security::verify_win32_owner_only_dacl_on_handle(handle.as_raw_handle(), "key_out")
            .expect("tightened NTFS DACL must exclude non-owners");
        drop(handle);

        let icacls_status = std::process::Command::new("icacls")
            .arg(&key_out)
            .args(["/grant", "*S-1-1-0:(R)"])
            .status()
            .expect("run icacls");
        assert!(icacls_status.success(), "icacls /grant Everyone failed");

        let err = crate::auth::read_verified_secret_file(&key_out, 64 * 1024)
            .expect_err("read_verified_secret_file must fail closed on world-readable NTFS ACL");
        assert_eq!(
            err.code,
            rust_lib_s3nomi_app::errors::S3nomiErrorCode::FilesystemSecurity
        );

        // Re-tighten, then grant read to NT AUTHORITY\INTERACTIVE (*S-1-5-4) — must ALSO fail
        // closed under the strict owner/SYSTEM/Administrators SID allowlist!
        let _ =
            rust_lib_s3nomi_app::fs_security::enforce_private_file_security_after_commit(&key_out)
                .expect("re-tighten key_out");
        let interactive_status = std::process::Command::new("icacls")
            .arg(&key_out)
            .args(["/grant", "*S-1-5-4:(R)"])
            .status()
            .expect("run icacls interactive");
        assert!(
            interactive_status.success(),
            "icacls /grant INTERACTIVE failed"
        );
        let interactive_err = crate::auth::read_verified_secret_file(&key_out, 64 * 1024)
            .expect_err("non-allowlisted INTERACTIVE SID must fail closed");
        assert_eq!(
            interactive_err.code,
            rust_lib_s3nomi_app::errors::S3nomiErrorCode::FilesystemSecurity
        );

        // Re-tighten, then re-enable DACL inheritance (`/inheritance:e`, clearing SE_DACL_PROTECTED)
        // — must ALSO fail closed!
        let _ =
            rust_lib_s3nomi_app::fs_security::enforce_private_file_security_after_commit(&key_out)
                .expect("re-tighten key_out before inheritance check");
        let inh_status = std::process::Command::new("icacls")
            .arg(&key_out)
            .arg("/inheritance:e")
            .status()
            .expect("run icacls inheritance:e");
        assert!(inh_status.success(), "icacls /inheritance:e failed");
        let unprotected_err = crate::auth::read_verified_secret_file(&key_out, 64 * 1024)
            .expect_err("unprotected DACL without SE_DACL_PROTECTED must fail closed");
        assert_eq!(
            unprotected_err.code,
            rust_lib_s3nomi_app::errors::S3nomiErrorCode::FilesystemSecurity
        );
    }
}

#[test]
fn cli_apply_staged_binary_swap_and_stale_old_sweep() {
    let tmp = TempDirGuard::new("cli_binary_swap");
    let live_exe = tmp.path().join("s3nomi-cli.exe");
    let staged_exe = tmp.path().join("staged_s3nomi-cli.exe");
    std::fs::write(&live_exe, b"old-cli-image").expect("write live");
    std::fs::write(&staged_exe, b"new-cli-image").expect("write staged");

    let aside = crate::release_cmds::apply_staged_cli_binary_swap(&staged_exe, &live_exe)
        .expect("apply binary swap")
        .expect("old binary moved aside");
    assert_eq!(
        std::fs::read(&live_exe).expect("read new"),
        b"new-cli-image"
    );
    assert_eq!(std::fs::read(&aside).expect("read aside"), b"old-cli-image");

    let stale_dead = tmp.path().join("s3nomi-cli.exe.s3nomi-old.99999998");
    std::fs::write(&stale_dead, b"stale-old").expect("write stale");
    let swept = rust_lib_s3nomi_app::updater::sweep_stale_old_update_binaries(tmp.path());
    assert_eq!(swept, 1);
    assert!(!stale_dead.exists());
    assert!(aside.exists());
}

#[test]
fn cli_guardian_key_domains_separate_keyless_vk_from_master_key() {
    use rust_lib_s3nomi_app::crypto_v3::derive_master_key_from_vault_key;

    let tmp = TempDirGuard::new("cli_guardian_44_1");
    let state_dir = tmp.path().join("state");
    let out_dir = tmp.path().join("cards");
    let claim_out = tmp.path().join("recovered.guardian-claim.json");
    let kvk = [0x6Au8; 32];
    let expected_mk = derive_master_key_from_vault_key(&kvk, "cli-test-tenant").expect("derive mk");

    let kvk_file = tmp.path().join("kvk.hex");
    write_test_secret_file(&kvk_file, hex::encode(kvk));

    let creds_file = tmp.path().join("creds.json");
    write_test_secret_file(
        &creds_file,
        serde_json::json!({
            "endpoint": "https://s3.s3nomi.net",
            "tenant": "cli-test-tenant",
            "bucket": "vault-cli",
            "access_key": "CLI_TEST_AK",
            "secret_key": "CLI_44_1_SECRET"
        })
        .to_string(),
    );

    let mut args = test_global_args("https://s3.s3nomi.net", &state_dir);
    args.credentials_file = Some(creds_file);
    let state = crate::auth::CliStateStore::open(Some(&state_dir)).expect("open state");

    // 1. Ambiguous legacy --vault-key-file must fail closed with guidance.
    let legacy_err = crate::guardian_cmds::cmd_guardian(
        &args,
        &crate::cli::GuardianCommands::Mint {
            master_key_hex: None,
            master_key_file: None,
            keyless_vault_key_hex: None,
            keyless_vault_key_file: None,
            vault_key_hex: None,
            vault_key_file: Some(kvk_file.clone()),
            threshold: 2,
            total: 3,
            manifest: None,
            out_dir: out_dir.clone(),
            overwrite: false,
            plain_matrix: false,
        },
        &state,
    )
    .expect_err("legacy flag must be rejected");
    assert!(legacy_err.message.contains("--master-key-file"));
    assert!(legacy_err.message.contains("--keyless-vault-key-file"));

    // 2. Mint with --keyless-vault-key-file derives master_key and preserves kvk inside claim.
    crate::guardian_cmds::cmd_guardian(
        &args,
        &crate::cli::GuardianCommands::Mint {
            master_key_hex: None,
            master_key_file: None,
            keyless_vault_key_hex: None,
            keyless_vault_key_file: Some(kvk_file),
            vault_key_hex: None,
            vault_key_file: None,
            threshold: 2,
            total: 3,
            manifest: None,
            out_dir: out_dir.clone(),
            overwrite: false,
            plain_matrix: false,
        },
        &state,
    )
    .expect("mint with keyless vk");

    crate::guardian_cmds::cmd_guardian(
        &args,
        &crate::cli::GuardianCommands::Combine {
            shares: vec![
                out_dir
                    .join("share-1.s3nomi-guardian")
                    .display()
                    .to_string(),
                out_dir
                    .join("share-2.s3nomi-guardian")
                    .display()
                    .to_string(),
            ],
            output: Some(claim_out.clone()),
            overwrite: false,
            reveal_secrets: false,
        },
        &state,
    )
    .expect("combine");

    // 3. --kit rejects the combine -o output (never double-derives).
    let kit_err = crate::auth::load_recovery_kit_file(&claim_out)
        .expect_err("--kit must reject guardian_claim");
    assert!(kit_err.message.contains("--guardian-claim"));

    // 4. --guardian-claim loads exact post-KDF master_key AND preserves pre-KDF kvk.
    let loaded = crate::auth::load_guardian_claim_file(&claim_out).expect("load guardian claim");
    assert_eq!(loaded.prederived_master_key, Some(expected_mk));
    assert_eq!(loaded.vault_key, Some(kvk));
}

#[test]
fn sync_download_delete_preserves_case_folded_and_nfd_local_files() {
    let tmp = TempDirGuard::new("sync_dl_delete_case_nfd");
    let state_dir = tmp.path().join("state");
    let payload_file = tmp.path().join("sample.bin");
    let plaintext = b"preserve-me-during-sync-delete!";
    std::fs::write(&payload_file, plaintext).expect("write payload");

    let mut store = MockStore::default();
    store.buckets.push("vault-sync-del".to_string());
    let srv = MockServer::start(store);

    let cred_file = tmp.path().join("creds.json");
    write_test_secret_file(
        &cred_file,
        serde_json::json!({
            "endpoint": srv.url(),
            "region": "us-east-1",
            "tenant": "cli-test-tenant",
            "bucket": "vault-sync-del",
            "access_key": "CLI_TEST_AK",
            "secret_key": "CLI_TEST_SK",
            "passphrase": "sync-delete-case-nfd-vault-secret"
        })
        .to_string(),
    );

    let args = GlobalArgs {
        bucket: Some("vault-sync-del".to_string()),
        credentials_file: Some(cred_file),
        ..test_global_args(&srv.url(), &state_dir)
    };
    let state = crate::auth::CliStateStore::open(Some(&state_dir)).expect("open state");

    let put_opts = crate::vault_cmds::PutOptions {
        standalone: false,
        sync: false,
        verify_on_commit: false,
        overwrite: false,
        datamap_mode: None,
    };
    crate::vault_cmds::cmd_put(
        &args,
        &payload_file,
        "s3://vault-sync-del/docs/Report.pdf",
        put_opts,
        &state,
    )
    .expect("put Report.pdf");
    crate::vault_cmds::cmd_put(
        &args,
        &payload_file,
        "s3://vault-sync-del/docs/caf\u{00e9}.txt",
        put_opts,
        &state,
    )
    .expect("put NFC cafe");

    let local_dst = tmp.path().join("local_dst");
    std::fs::create_dir_all(&local_dst).expect("mkdir local_dst");
    let case_variant = local_dst.join("report.pdf");
    let nfd_variant = local_dst.join("cafe\u{0301}.txt");
    let stale_file = local_dst.join("obsolete.txt");
    std::fs::write(&case_variant, plaintext).expect("write lowercase variant");
    std::fs::write(&nfd_variant, plaintext).expect("write NFD variant");
    std::fs::write(&stale_file, b"delete-me").expect("write stale file");

    crate::vault_cmds::cmd_sync_with_options(
        &args,
        "s3://vault-sync-del/docs/",
        &local_dst.display().to_string(),
        crate::vault_cmds::SyncOptions {
            delete: true,
            standalone: false,
            overwrite: true,
            case_insensitive_override: Some(true),
        },
        &state,
    )
    .expect("sync download --delete");

    assert!(
        case_variant.exists(),
        "case-folded local file 'report.pdf' matching remote 'Report.pdf' must not be deleted"
    );
    assert!(
        nfd_variant.exists(),
        "NFD local file matching NFC remote key must not be deleted"
    );
    assert!(
        !stale_file.exists(),
        "truly extraneous local file 'obsolete.txt' must still be deleted"
    );
}

#[test]
fn sync_upload_delete_cascade_revokes_active_share_links() {
    let tmp = TempDirGuard::new("sync_up_delete_revoke");
    let state_dir = tmp.path().join("state");
    let local_dir = tmp.path().join("local_src");
    std::fs::create_dir_all(&local_dir).expect("mkdir local_src");
    let kept_file = local_dir.join("keep.txt");
    std::fs::write(&kept_file, b"keep-payload").expect("write keep.txt");

    let stale_file = tmp.path().join("shared_old.txt");
    std::fs::write(&stale_file, b"shared-old-payload").expect("write shared_old.txt");

    let mut store = MockStore::default();
    store.buckets.push("vault-sync-rev".to_string());
    let srv = MockServer::start(store);

    let cred_file = tmp.path().join("creds.json");
    write_test_secret_file(
        &cred_file,
        serde_json::json!({
            "endpoint": srv.url(),
            "region": "us-east-1",
            "tenant": "cli-test-tenant",
            "bucket": "vault-sync-rev",
            "access_key": "CLI_TEST_AK",
            "secret_key": "CLI_TEST_SK",
            "passphrase": "sync-upload-revoke-vault-secret"
        })
        .to_string(),
    );

    let args = GlobalArgs {
        bucket: Some("vault-sync-rev".to_string()),
        credentials_file: Some(cred_file),
        ..test_global_args(&srv.url(), &state_dir)
    };
    let state = crate::auth::CliStateStore::open(Some(&state_dir)).expect("open state");

    crate::vault_cmds::cmd_put(
        &args,
        &stale_file,
        "s3://vault-sync-rev/docs/shared_old.txt",
        crate::vault_cmds::PutOptions {
            standalone: true,
            sync: true,
            verify_on_commit: false,
            overwrite: false,
            datamap_mode: None,
        },
        &state,
    )
    .expect("put standalone object");

    crate::share_cmds::cmd_share(
        &args,
        &crate::cli::ShareCommands::Create {
            target: "s3://vault-sync-rev/docs/shared_old.txt".to_string(),
            ttl: Some("1h".to_string()),
            max_opens: Some(5),
            include_filename: true,
            raw_ciphertext: false,
            reupload_standalone: false,
            web_origin: None,
        },
        &state,
    )
    .expect("mint share link for object");
    assert_eq!(srv.store.lock().expect("lock").shares.len(), 1);

    crate::vault_cmds::cmd_sync_with_options(
        &args,
        &local_dir.display().to_string(),
        "s3://vault-sync-rev/docs/",
        crate::vault_cmds::SyncOptions {
            delete: true,
            standalone: false,
            overwrite: true,
            case_insensitive_override: None,
        },
        &state,
    )
    .expect("sync upload --delete");

    assert!(
        srv.store.lock().expect("lock").shares.is_empty(),
        "sync upload --delete must cascade-revoke active share links for deleted remote objects"
    );
}

#[test]
fn share_create_raw_ciphertext_reupload_standalone_preserves_verified_s3n_bind_and_rejects_swap() {
    let tmp = TempDirGuard::new("share_raw_reupload_bind");
    let state_dir = tmp.path().join("state");
    let src_file = tmp.path().join("doc.txt");
    std::fs::write(&src_file, b"secret-v3-doc-for-raw-reupload").expect("write doc");

    let mut store = MockStore::default();
    store.buckets.push("vault-raw-bind".to_string());
    let srv = MockServer::start(store);

    let cred_file = tmp.path().join("creds.json");
    write_test_secret_file(
        &cred_file,
        serde_json::json!({
            "endpoint": srv.url(),
            "region": "us-east-1",
            "tenant": "cli-test-tenant",
            "bucket": "vault-raw-bind",
            "access_key": "CLI_TEST_AK",
            "secret_key": "CLI_TEST_SK",
            "passphrase": "raw-reupload-bind-vault-secret"
        })
        .to_string(),
    );

    let args = GlobalArgs {
        bucket: Some("vault-raw-bind".to_string()),
        credentials_file: Some(cred_file),
        path_mode: Some(crate::cli::PathModeArg::Cleartext),
        ..test_global_args(&srv.url(), &state_dir)
    };
    let state = crate::auth::CliStateStore::open(Some(&state_dir)).expect("open state");

    // Upload non-standalone S3N\x03 object (so --reupload-standalone triggers).
    crate::vault_cmds::cmd_put(
        &args,
        &src_file,
        "s3://vault-raw-bind/docs/doc.txt",
        crate::vault_cmds::PutOptions {
            standalone: false,
            sync: false,
            verify_on_commit: false,
            overwrite: false,
            datamap_mode: None,
        },
        &state,
    )
    .expect("put non-standalone object");

    let original_bind = srv
        .store
        .lock()
        .expect("lock")
        .objects
        .get(&("vault-raw-bind".to_string(), "docs/doc.txt".to_string()))
        .and_then(|v| v.last())
        .and_then(|o| o.s3n_bind.clone())
        .expect("original object must carry x-amz-meta-s3n-bind");

    // Reupload raw ciphertext preserving valid s3n_bind.
    crate::share_cmds::cmd_share(
        &args,
        &crate::cli::ShareCommands::Create {
            target: "s3://vault-raw-bind/docs/doc.txt".to_string(),
            ttl: Some("1h".to_string()),
            max_opens: Some(2),
            include_filename: false,
            raw_ciphertext: true,
            reupload_standalone: true,
            web_origin: None,
        },
        &state,
    )
    .expect("raw-ciphertext --reupload-standalone must preserve valid s3n_bind");

    let after_bind = srv
        .store
        .lock()
        .expect("lock")
        .objects
        .get(&("vault-raw-bind".to_string(), "docs/doc.txt".to_string()))
        .and_then(|v| v.last())
        .and_then(|o| o.s3n_bind.clone());
    assert_eq!(after_bind.as_deref(), Some(original_bind.as_str()));

    // Strict vault read must succeed after raw-ciphertext reupload.
    let dl_out = tmp.path().join("doc_out.txt");
    {
        let _proxy_lock = CLI_PROXY_ENV_MUTEX
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        crate::vault_cmds::cmd_get(
            &args,
            "s3://vault-raw-bind/docs/doc.txt",
            &dl_out,
            false,
            true,
            true,
            &state,
        )
        .expect("strict vault read must succeed with preserved s3n_bind");
    }
    assert_eq!(
        std::fs::read(&dl_out).expect("read dl_out"),
        b"secret-v3-doc-for-raw-reupload"
    );

    // Tamper remote s3n_bind and mark non-standalone; reupload must fail closed with swap error.
    {
        let mut st = srv.store.lock().expect("lock");
        let obj = st
            .objects
            .get_mut(&("vault-raw-bind".to_string(), "docs/doc.txt".to_string()))
            .and_then(|v| v.last_mut())
            .expect("target object");
        obj.standalone = false;
        obj.s3n_bind = Some("ff".repeat(32));
    }
    let swap_err = crate::share_cmds::cmd_share(
        &args,
        &crate::cli::ShareCommands::Create {
            target: "s3://vault-raw-bind/docs/doc.txt".to_string(),
            ttl: Some("1h".to_string()),
            max_opens: Some(2),
            include_filename: false,
            raw_ciphertext: true,
            reupload_standalone: true,
            web_origin: None,
        },
        &state,
    )
    .expect_err("swapped x-amz-meta-s3n-bind must fail closed before reupload");
    assert_eq!(
        swap_err.code,
        rust_lib_s3nomi_app::errors::S3nomiErrorCode::ServerObjectSwapDetected
    );

    // Stripped (`None`) x-amz-meta-s3n-bind on an S3N\x03 object must also fail closed instead of
    // minting a fresh binding tag during raw-ciphertext reupload.
    {
        let mut st = srv.store.lock().expect("lock");
        let obj = st
            .objects
            .get_mut(&("vault-raw-bind".to_string(), "docs/doc.txt".to_string()))
            .and_then(|v| v.last_mut())
            .expect("target object");
        obj.standalone = false;
        obj.s3n_bind = None;
    }
    let stripped_err = crate::share_cmds::cmd_share(
        &args,
        &crate::cli::ShareCommands::Create {
            target: "s3://vault-raw-bind/docs/doc.txt".to_string(),
            ttl: Some("1h".to_string()),
            max_opens: Some(2),
            include_filename: false,
            raw_ciphertext: true,
            reupload_standalone: true,
            web_origin: None,
        },
        &state,
    )
    .expect_err("missing x-amz-meta-s3n-bind must fail closed before reupload");
    assert_eq!(
        stripped_err.code,
        rust_lib_s3nomi_app::errors::S3nomiErrorCode::ServerObjectSwapDetected
    );
}

#[test]
fn share_create_raw_ciphertext_reupload_standalone_rejects_locked_vault_for_v3_envelope() {
    let tmp = TempDirGuard::new("share_raw_locked_v3");
    let state_dir = tmp.path().join("state");
    let src_file = tmp.path().join("doc.txt");
    std::fs::write(&src_file, b"secret-v3-doc-locked-check").expect("write doc");

    let mut store = MockStore::default();
    store.buckets.push("vault-raw-locked".to_string());
    let srv = MockServer::start(store);

    let unlocked_cred = tmp.path().join("unlocked.json");
    write_test_secret_file(
        &unlocked_cred,
        serde_json::json!({
            "endpoint": srv.url(),
            "region": "us-east-1",
            "tenant": "cli-test-tenant",
            "bucket": "vault-raw-locked",
            "access_key": "CLI_TEST_AK",
            "secret_key": "CLI_TEST_SK",
            "passphrase": "locked-check-vault-secret"
        })
        .to_string(),
    );
    let locked_cred = tmp.path().join("locked.json");
    write_test_secret_file(
        &locked_cred,
        serde_json::json!({
            "endpoint": srv.url(),
            "region": "us-east-1",
            "tenant": "cli-test-tenant",
            "bucket": "vault-raw-locked",
            "access_key": "CLI_TEST_AK",
            "secret_key": "CLI_TEST_SK"
        })
        .to_string(),
    );

    let state = crate::auth::CliStateStore::open(Some(&state_dir)).expect("open state");
    let unlocked_args = GlobalArgs {
        bucket: Some("vault-raw-locked".to_string()),
        credentials_file: Some(unlocked_cred),
        ..test_global_args(&srv.url(), &state_dir)
    };
    crate::vault_cmds::cmd_put(
        &unlocked_args,
        &src_file,
        "s3://vault-raw-locked/docs/doc.txt",
        crate::vault_cmds::PutOptions {
            standalone: false,
            sync: false,
            verify_on_commit: false,
            overwrite: false,
            datamap_mode: None,
        },
        &state,
    )
    .expect("put non-standalone v3 object");
    let wire_key = {
        let store = srv.store.lock().expect("lock store");
        store
            .objects
            .keys()
            .find_map(|(b, k)| {
                (b == "vault-raw-locked"
                    && !rust_lib_s3nomi_app::s3_utils::is_reserved_vault_sentinel_key(k))
                .then(|| k.clone())
            })
            .expect("stored SIV wire key")
    };

    let locked_args = GlobalArgs {
        bucket: Some("vault-raw-locked".to_string()),
        credentials_file: Some(locked_cred),
        ..test_global_args(&srv.url(), &state_dir)
    };
    let locked_err = crate::share_cmds::cmd_share(
        &locked_args,
        &crate::cli::ShareCommands::Create {
            target: format!("s3://vault-raw-locked/{wire_key}"),
            ttl: Some("1h".to_string()),
            max_opens: Some(2),
            include_filename: false,
            raw_ciphertext: true,
            reupload_standalone: true,
            web_origin: None,
        },
        &state,
    )
    .expect_err("locked vault must refuse raw-ciphertext --reupload-standalone of S3N\\x03 object");
    assert_eq!(
        locked_err.code,
        rust_lib_s3nomi_app::errors::S3nomiErrorCode::MissingVaultKey
    );
}

#[test]
fn claim_export_complete_kit_initializes_canary_on_lazy_unmaterialized_bucket() {
    use rust_lib_s3nomi_app::local_profile::{KitMode, ParsedRecoveryKitV1, ProfilePathMode};
    use rust_lib_s3nomi_app::s3_utils::VAULT_CANARY_OBJECT_KEY;

    let tmp = TempDirGuard::new("claim_lazy_canary");
    let state_dir = tmp.path().join("state");
    let state = crate::auth::CliStateStore::open(Some(&state_dir)).expect("open state");

    // Deliberately leave `lazy-unmaterialized` OUT of `store.buckets` so ListObjects returns 404 NoSuchBucket.
    let srv = MockServer::start(MockStore::default());
    let claim_kit = ParsedRecoveryKitV1 {
        mode: KitMode::Claim,
        endpoint: srv.url(),
        tenant: "cli-test-tenant".to_string(),
        bucket: "lazy-unmaterialized".to_string(),
        access_key: "CLI_TEST_AK".to_string(),
        secret_key: "CLI_TEST_SK".to_string(),
        vault_key: Some([0x61u8; 32]),
        path_mode: ProfilePathMode::Siv,
    };
    let claim_path = tmp.path().join("claim.s3nomi-kit");
    write_test_secret_file(
        &claim_path,
        claim_kit.to_canonical_json_bytes().expect("claim kit json"),
    );
    let exported_kit = tmp.path().join("complete.s3nomi-kit");

    let mut args = test_global_args(&srv.url(), &state_dir);
    args.endpoint = None;
    args.tenant = None;
    args.bucket = None;
    args.access_key = None;

    crate::onboarding_cmds::cmd_claim(
        &args,
        Some(&claim_path.display().to_string()),
        false,
        None,
        Some(&exported_kit),
        false,
        false,
        false,
        &state,
    )
    .expect("cmd_claim --export-complete-kit on lazy bucket");

    assert!(
        srv.store.lock().expect("lock").objects.contains_key(&(
            "lazy-unmaterialized".to_string(),
            VAULT_CANARY_OBJECT_KEY.to_string(),
        )),
        "claim --export-complete-kit must materialize .s3nomi-vault-canary.v3 even on lazy bucket"
    );

    // Also verify `m: conn` + Vault Passphrase initializes canary on a lazy unmaterialized bucket.
    let conn_srv = MockServer::start(MockStore::default());
    let conn_kit = ParsedRecoveryKitV1 {
        mode: KitMode::Conn,
        endpoint: conn_srv.url(),
        tenant: "cli-test-tenant".to_string(),
        bucket: "lazy-conn-unmaterialized".to_string(),
        access_key: "CLI_TEST_AK".to_string(),
        secret_key: "CLI_TEST_SK".to_string(),
        vault_key: None,
        path_mode: ProfilePathMode::Siv,
    };
    let conn_path = tmp.path().join("setup.s3nomi-kit");
    write_test_secret_file(
        &conn_path,
        conn_kit.to_canonical_json_bytes().expect("conn kit json"),
    );
    let conn_pass_path = tmp.path().join("lazy_conn_pass.txt");
    write_test_secret_file(&conn_pass_path, "lazy-conn-passphrase-2026\n");

    let mut conn_args = test_global_args(&conn_srv.url(), &state_dir);
    conn_args.endpoint = None;
    conn_args.tenant = None;
    conn_args.bucket = None;
    conn_args.access_key = None;
    conn_args.passphrase_file = Some(conn_pass_path);

    crate::onboarding_cmds::cmd_claim(
        &conn_args,
        Some(&conn_path.display().to_string()),
        false,
        None,
        None,
        false,
        false,
        false,
        &state,
    )
    .expect("cmd_claim conn + passphrase on lazy bucket");

    assert!(
        conn_srv.store.lock().expect("lock").objects.contains_key(&(
            "lazy-conn-unmaterialized".to_string(),
            VAULT_CANARY_OBJECT_KEY.to_string(),
        )),
        "conn + passphrase must materialize .s3nomi-vault-canary.v3 even on lazy bucket"
    );
}

#[test]
fn guardian_combine_and_rescue_decode_printable_fridge_card_svg() {
    let tmp = TempDirGuard::new("cli_guardian_svg");
    let state_dir = tmp.path().join("state");
    let out_dir = tmp.path().join("cards");
    let claim_out = tmp.path().join("recovered_svg.guardian-claim.json");
    let kvk = [0x47u8; 32];

    let kvk_file = tmp.path().join("kvk.hex");
    write_test_secret_file(&kvk_file, hex::encode(kvk));
    let creds_file = tmp.path().join("creds.json");
    write_test_secret_file(
        &creds_file,
        serde_json::json!({
            "endpoint": "https://s3.s3nomi.net",
            "tenant": "cli-test-tenant",
            "bucket": "vault-cli",
            "access_key": "CLI_TEST_AK",
            "secret_key": "CLI_SVG_SECRET"
        })
        .to_string(),
    );

    let mut args = test_global_args("https://s3.s3nomi.net", &state_dir);
    args.credentials_file = Some(creds_file);
    let state = crate::auth::CliStateStore::open(Some(&state_dir)).expect("open state");

    crate::guardian_cmds::cmd_guardian(
        &args,
        &crate::cli::GuardianCommands::Mint {
            master_key_hex: None,
            master_key_file: None,
            keyless_vault_key_hex: None,
            keyless_vault_key_file: Some(kvk_file),
            vault_key_hex: None,
            vault_key_file: None,
            threshold: 2,
            total: 3,
            manifest: None,
            out_dir: out_dir.clone(),
            overwrite: false,
            plain_matrix: false,
        },
        &state,
    )
    .expect("mint guardian shares");

    let fridge_svg = out_dir.join("share-1-fridge-sheet.svg");
    let share_2 = out_dir.join("share-2.s3nomi-guardian");
    assert!(fridge_svg.exists());
    assert!(share_2.exists());

    crate::guardian_cmds::cmd_guardian(
        &args,
        &crate::cli::GuardianCommands::Combine {
            shares: vec![
                fridge_svg.display().to_string(),
                share_2.display().to_string(),
            ],
            output: Some(claim_out.clone()),
            overwrite: false,
            reveal_secrets: false,
        },
        &state,
    )
    .expect("guardian combine must accept Fridge Card SVG + binary share");

    let loaded = crate::auth::load_guardian_claim_file(&claim_out).expect("load claim");
    assert_eq!(loaded.vault_key, Some(kvk));
}

#[test]
fn persists_stable_device_id_across_cli_state_store_opens() {
    let tmp = TempDirGuard::new("s3nomi_cli_stable_dev_id");
    let state_dir = tmp.path().join("state");
    let _first = crate::auth::CliStateStore::open(Some(&state_dir)).expect("open first");
    let first_id = rust_lib_s3nomi_app::transfer_engine::current_vault_epoch_client_instance_id();
    assert_eq!(first_id.len(), 32);
    assert!(first_id.bytes().all(|b| b.is_ascii_hexdigit()));

    let dev_file = state_dir.join("vault_device_id.v3");
    assert!(dev_file.exists());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&dev_file).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "vault_device_id.v3 must be written 0600");
    }

    // Simulate a fresh process picking a different random ID before reopening the state dir.
    rust_lib_s3nomi_app::transfer_engine::set_vault_epoch_client_instance_id(
        "deadbeefdeadbeefdeadbeefdeadbeef",
    )
    .unwrap();
    let _second = crate::auth::CliStateStore::open(Some(&state_dir)).expect("open second");
    let second_id = rust_lib_s3nomi_app::transfer_engine::current_vault_epoch_client_instance_id();
    assert_eq!(second_id, first_id);
}

#[test]
fn passphrase_cli_defaults_to_siv_path_mode_supports_unkeyed_raw_ciphertext_and_explicit_cleartext()
{
    use rust_lib_s3nomi_app::local_profile::ProfilePathMode;
    use rust_lib_s3nomi_app::s3_utils::is_reserved_vault_sentinel_key;

    let tmp = TempDirGuard::new("cli_default_siv_mode");
    let state_dir = tmp.path().join("state");
    let state = crate::auth::CliStateStore::open(Some(&state_dir)).expect("open state");

    let srv = MockServer::start(MockStore {
        buckets: vec![
            "default-siv-bkt".to_string(),
            "explicit-clear-bkt".to_string(),
        ],
        ..Default::default()
    });

    let creds_file = tmp.path().join("creds.json");
    write_test_secret_file(
        &creds_file,
        serde_json::json!({
            "access_key": "CLI_TEST_AK",
            "secret_key": "CLI_DEFAULT_SIV_SK"
        })
        .to_string(),
    );
    let pass_file = tmp.path().join("pass.txt");
    write_test_secret_file(&pass_file, "CliDefaultSivPassphrase!2026\n");

    let mut args = test_global_args(&srv.url(), &state_dir);
    args.bucket = Some("default-siv-bkt".to_string());
    args.credentials_file = Some(creds_file.clone());
    args.passphrase_file = Some(pass_file);
    args.path_mode = None;

    let resolved =
        crate::auth::ResolvedCliConfig::resolve_with_state(&args, Some(&state), true, true)
            .expect("resolve default");
    assert_eq!(resolved.path_mode, ProfilePathMode::Siv);
    assert!(!resolved.path_mode_explicit);

    let src_file = tmp.path().join("ledger.csv");
    std::fs::write(&src_file, b"id,amount\n1,100\n").expect("write ledger");
    crate::vault_cmds::cmd_put(
        &args,
        &src_file,
        "s3://default-siv-bkt/finance/2026/ledger.csv",
        crate::vault_cmds::PutOptions {
            standalone: false,
            sync: true,
            verify_on_commit: false,
            overwrite: false,
            datamap_mode: None,
        },
        &state,
    )
    .expect("put with default SIV path mode");

    let wire_key = {
        let store = srv.store.lock().expect("lock store");
        let keys: Vec<String> = store
            .objects
            .keys()
            .filter_map(|(b, k)| {
                if b == "default-siv-bkt" && !is_reserved_vault_sentinel_key(k) {
                    Some(k.clone())
                } else {
                    None
                }
            })
            .collect();
        assert_eq!(keys.len(), 1);
        assert_ne!(keys[0], "finance/2026/ledger.csv");
        assert!(!keys[0].contains('.'));
        keys[0].clone()
    };

    // Unkeyed `ls` and `get --raw-ciphertext` without `--path-mode` must fall back to raw wire keys cleanly,
    // while explicit `--path-mode siv` without a vault key fails closed with `MissingVaultKey`.
    let mut raw_args = test_global_args(&srv.url(), &state_dir);
    raw_args.bucket = Some("default-siv-bkt".to_string());
    raw_args.credentials_file = Some(creds_file.clone());
    raw_args.passphrase_file = None;
    raw_args.path_mode = None;
    let unkeyed_resolved =
        crate::auth::ResolvedCliConfig::resolve_with_state(&raw_args, Some(&state), false, false)
            .expect("resolve unkeyed default");
    assert_eq!(unkeyed_resolved.path_mode, ProfilePathMode::Cleartext);
    assert!(!unkeyed_resolved.path_mode_explicit);
    crate::vault_cmds::cmd_ls(&raw_args, Some("s3://default-siv-bkt/"), false)
        .expect("unkeyed ls must succeed with default path_mode");

    let mut explicit_unkeyed_siv_args = raw_args.clone();
    explicit_unkeyed_siv_args.path_mode = Some(crate::cli::PathModeArg::Siv);
    let err = crate::vault_cmds::cmd_ls(
        &explicit_unkeyed_siv_args,
        Some("s3://default-siv-bkt/"),
        false,
    )
    .expect_err("explicit --path-mode siv without vault key must fail closed");
    assert_eq!(
        err.code,
        rust_lib_s3nomi_app::errors::S3nomiErrorCode::MissingVaultKey
    );

    let raw_out = tmp.path().join("raw_cipher.s3n");
    crate::vault_cmds::cmd_get(
        &raw_args,
        &format!("s3://default-siv-bkt/{wire_key}"),
        &raw_out,
        true,
        false,
        false,
        &state,
    )
    .expect("unkeyed get --raw-ciphertext must succeed with default path_mode");
    let raw_bytes = std::fs::read(&raw_out).expect("read raw ciphertext");
    assert!(raw_bytes.starts_with(b"S3N\x03"));

    // Explicit `--path-mode cleartext` remains opt-in for third-party bucket layouts.
    let mut clear_args = args.clone();
    clear_args.bucket = Some("explicit-clear-bkt".to_string());
    clear_args.path_mode = Some(crate::cli::PathModeArg::Cleartext);
    crate::vault_cmds::cmd_put(
        &clear_args,
        &src_file,
        "s3://explicit-clear-bkt/finance/2026/ledger.csv",
        crate::vault_cmds::PutOptions {
            standalone: false,
            sync: true,
            verify_on_commit: false,
            overwrite: false,
            datamap_mode: None,
        },
        &state,
    )
    .expect("put with explicit --path-mode cleartext");
    let store = srv.store.lock().expect("lock store");
    assert!(store.objects.contains_key(&(
        "explicit-clear-bkt".to_string(),
        "finance/2026/ledger.csv".to_string()
    )));
}

#[test]
fn datamap_encryption_status_handles_unconfigured_and_legacy_unsupported_gateways() {
    let tmp = TempDirGuard::new("cli_dm_status_legacy");
    let state_dir = tmp.path().join("state");
    let state = crate::auth::CliStateStore::open(Some(&state_dir)).expect("open state");

    let srv = MockServer::start(MockStore {
        buckets: vec!["fresh-vault".to_string()],
        ..Default::default()
    });
    let creds_file = tmp.path().join("creds.json");
    write_test_secret_file(
        &creds_file,
        serde_json::json!({
            "access_key": "CLI_DM_AK",
            "secret_key": "CLI_DM_SK"
        })
        .to_string(),
    );
    let mut args = test_global_args(&srv.url(), &state_dir);
    args.credentials_file = Some(creds_file);
    args.bucket = Some("fresh-vault".to_string());
    args.json = true;

    crate::vault_cmds::cmd_datamap_encryption_with_state(
        &args,
        &DatamapEncryptionCommands::Status { bucket: None },
        Some(&state),
    )
    .expect("status on unconfigured bucket succeeds without vault key");

    srv.store.lock().expect("lock").datamap_key_status_override = Some(501);
    crate::vault_cmds::cmd_datamap_encryption_with_state(
        &args,
        &DatamapEncryptionCommands::Status {
            bucket: Some("fresh-vault".to_string()),
        },
        Some(&state),
    )
    .expect("status gracefully handles legacy 501 NotImplemented gateway");

    srv.store.lock().expect("lock").datamap_key_status_override = Some(404);
    crate::vault_cmds::cmd_datamap_encryption_with_state(
        &args,
        &DatamapEncryptionCommands::Status {
            bucket: Some("fresh-vault".to_string()),
        },
        Some(&state),
    )
    .expect("status gracefully handles 404 unconfigured bucket");
}

#[test]
fn datamap_encryption_enable_verifies_keypair_and_rejects_mismatched_server_fingerprint() {
    let tmp = TempDirGuard::new("cli_dm_enable_verify");
    let state_dir = tmp.path().join("state");
    let state = crate::auth::CliStateStore::open(Some(&state_dir)).expect("open state");

    let srv = MockServer::start(MockStore {
        buckets: vec!["sealed-bkt".to_string()],
        ..Default::default()
    });
    let creds_file = tmp.path().join("creds.json");
    write_test_secret_file(
        &creds_file,
        serde_json::json!({
            "access_key": "CLI_DM_EN_AK",
            "secret_key": "CLI_DM_EN_SK"
        })
        .to_string(),
    );
    let pass_file = tmp.path().join("pass.txt");
    write_test_secret_file(&pass_file, "TenantSealedEnablePass!2026\n");

    let mut args = test_global_args(&srv.url(), &state_dir);
    args.credentials_file = Some(creds_file);
    args.passphrase_file = Some(pass_file);
    args.bucket = Some("sealed-bkt".to_string());

    crate::vault_cmds::cmd_datamap_encryption_with_state(
        &args,
        &DatamapEncryptionCommands::Enable { bucket: None },
        Some(&state),
    )
    .expect("enable registers hybrid-PQ tenant pubkey");

    {
        let store = srv.store.lock().expect("lock");
        let (mode, pk, fp) = store
            .datamap_policies
            .get("sealed-bkt")
            .expect("policy recorded");
        assert_eq!(mode, "tenant_sealed");
        assert!(pk.as_ref().is_some_and(|s| !s.is_empty()));
        assert!(fp.as_ref().is_some_and(|s| s.len() == 32));
    }

    // Status with matching local vault key verifies cleanly.
    crate::vault_cmds::cmd_datamap_encryption_with_state(
        &args,
        &DatamapEncryptionCommands::Status { bucket: None },
        Some(&state),
    )
    .expect("status verifies matching local keypair");

    // Conflicting server fingerprint must fail closed.
    srv.store
        .lock()
        .expect("lock")
        .override_datamap_fingerprint_hex = Some("00000000000000000000000000000000".to_string());
    let mismatch_err = crate::vault_cmds::cmd_datamap_encryption_with_state(
        &args,
        &DatamapEncryptionCommands::Status { bucket: None },
        Some(&state),
    )
    .expect_err("mismatched fingerprint must fail closed");
    assert_eq!(
        mismatch_err.code,
        rust_lib_s3nomi_app::errors::S3nomiErrorCode::AuthFailed
    );
}

#[test]
fn mb_and_put_datamap_mode_configure_tenant_sealed_and_gateway_interop_headers() {
    let tmp = TempDirGuard::new("cli_dm_mb_put");
    let state_dir = tmp.path().join("state");
    let state = crate::auth::CliStateStore::open(Some(&state_dir)).expect("open state");

    let srv = MockServer::start(MockStore {
        buckets: vec!["sealed-put-bkt".to_string(), "interop-put-bkt".to_string()],
        seal_datamap_when_pubkey_present: true,
        ..Default::default()
    });
    let creds_file = tmp.path().join("creds.json");
    write_test_secret_file(
        &creds_file,
        serde_json::json!({
            "access_key": "CLI_DM_PUT_AK",
            "secret_key": "CLI_DM_PUT_SK"
        })
        .to_string(),
    );
    let pass_file = tmp.path().join("pass.txt");
    write_test_secret_file(&pass_file, "MbAndPutDatamapModePass!2026\n");
    let src_file = tmp.path().join("sample.bin");
    std::fs::write(&src_file, b"hello-datamap-mode-payload").expect("write sample");

    let mut args = test_global_args(&srv.url(), &state_dir);
    args.credentials_file = Some(creds_file.clone());
    args.passphrase_file = Some(pass_file.clone());

    // 1. mb --datamap-mode tenant-sealed fails closed without vault key material.
    let mut no_key_args = args.clone();
    no_key_args.passphrase_file = None;
    no_key_args.passphrase_env = Some("S3NOMI_UNSET_TEST_PASS_FOR_MISSING_KEY".to_string());
    let err = crate::vault_cmds::cmd_mb_with_state(
        &no_key_args,
        "s3://no-key-sealed",
        Some(DataMapModeArg::TenantSealed),
        Some(&state),
    )
    .expect_err("mb --datamap-mode tenant-sealed must fail without vault key");
    assert_eq!(
        err.code,
        rust_lib_s3nomi_app::errors::S3nomiErrorCode::MissingVaultKey
    );

    // 2. mb with default mode on a keyed vault enables tenant_sealed; put seals datamap as s3dm1:.
    crate::vault_cmds::cmd_mb_with_state(&args, "s3://sealed-put-bkt", None, Some(&state))
        .expect("mb defaults keyed vault to tenant_sealed");
    crate::vault_cmds::cmd_put(
        &args,
        &src_file,
        "s3://sealed-put-bkt/docs/secret.bin",
        crate::vault_cmds::PutOptions {
            standalone: false,
            sync: true,
            verify_on_commit: false,
            overwrite: false,
            datamap_mode: Some(DataMapModeArg::TenantSealed),
        },
        &state,
    )
    .expect("put with tenant-sealed");

    {
        let store = srv.store.lock().expect("lock");
        let sealed_put_req = store
            .requests
            .iter()
            .find(|(m, p, _, _)| {
                m == "PUT"
                    && p.starts_with("/sealed-put-bkt/")
                    && !p.contains(".s3nomi-")
                    && !p.contains("canary")
            })
            .expect("sealed put request recorded");
        assert!(
            sealed_put_req.3.contains_key("x-s3nomi-datamap-pubkey"),
            "tenant-sealed put must send x-s3nomi-datamap-pubkey"
        );
        let obj = store
            .objects
            .iter()
            .find(|((b, k), _)| {
                b == "sealed-put-bkt" && !k.starts_with(".s3nomi-") && !k.contains("canary")
            })
            .and_then(|(_, vers)| vers.last())
            .expect("sealed object stored");
        assert!(
            obj.datamap.starts_with("autonomi-sealed://s3dm1:"),
            "expected sealed s3dm1: datamap, got {}",
            obj.datamap
        );
    }

    // 3. Downgrading non-empty tenant_sealed bucket to gateway-interop returns 409 conflict.
    let conflict_err = crate::vault_cmds::cmd_datamap_encryption_with_state(
        &args,
        &DatamapEncryptionCommands::GatewayInterop {
            bucket: Some("sealed-put-bkt".to_string()),
        },
        Some(&state),
    )
    .expect_err("downgrading non-empty tenant_sealed bucket must reject with 409");
    assert_eq!(
        conflict_err.code,
        rust_lib_s3nomi_app::errors::S3nomiErrorCode::AlreadyExists
    );

    // 4. put --datamap-mode gateway-interop omits x-s3nomi-datamap-pubkey and commits unsealed autonomi://.
    crate::vault_cmds::cmd_put(
        &args,
        &src_file,
        "s3://interop-put-bkt/docs/shared.bin",
        crate::vault_cmds::PutOptions {
            standalone: false,
            sync: true,
            verify_on_commit: false,
            overwrite: false,
            datamap_mode: Some(DataMapModeArg::GatewayInterop),
        },
        &state,
    )
    .expect("put with gateway-interop");

    {
        let store = srv.store.lock().expect("lock");
        let (mode, _, _) = store
            .datamap_policies
            .get("interop-put-bkt")
            .expect("interop policy recorded");
        assert_eq!(mode, "gateway_interop");
        let interop_put_req = store
            .requests
            .iter()
            .find(|(m, p, _, _)| {
                m == "PUT"
                    && p.starts_with("/interop-put-bkt/")
                    && !p.contains(".s3nomi-")
                    && !p.contains("canary")
            })
            .expect("interop put request recorded");
        assert!(
            !interop_put_req.3.contains_key("x-s3nomi-datamap-pubkey"),
            "gateway-interop put must omit x-s3nomi-datamap-pubkey"
        );
        let obj = store
            .objects
            .iter()
            .find(|((b, k), _)| {
                b == "interop-put-bkt" && !k.starts_with(".s3nomi-") && !k.contains("canary")
            })
            .and_then(|(_, vers)| vers.last())
            .expect("interop object stored");
        assert!(
            obj.datamap.starts_with("autonomi://{"),
            "expected unsealed autonomi:// datamap, got {}",
            obj.datamap
        );
    }
}

#[test]
fn datamap_encryption_gateway_interop_cli_keeps_json_stdout_pure_and_warns_on_stderr() {
    let tmp = TempDirGuard::new("cli_dm_interop_stdio");
    let state_dir = tmp.path().join("state");
    let state = crate::auth::CliStateStore::open(Some(&state_dir)).expect("open state");
    let srv = MockServer::start(MockStore {
        buckets: vec!["interop-stdio-bkt".to_string()],
        ..Default::default()
    });
    let creds_file = tmp.path().join("creds.json");
    write_test_secret_file(
        &creds_file,
        serde_json::json!({
            "access_key": "CLI_STDIO_AK",
            "secret_key": "CLI_STDIO_SK"
        })
        .to_string(),
    );

    let mut args = test_global_args(&srv.url(), &state_dir);
    args.credentials_file = Some(creds_file);
    args.bucket = Some("interop-stdio-bkt".to_string());
    args.json = true;

    let (stdout_str, stderr_opt) = crate::vault_cmds::run_datamap_encryption_captured(
        &args,
        &DatamapEncryptionCommands::GatewayInterop {
            bucket: Some("interop-stdio-bkt".to_string()),
        },
        Some(&state),
    )
    .expect("gateway-interop succeeds");

    let parsed: serde_json::Value =
        serde_json::from_str(&stdout_str).expect("stdout must be pure valid JSON");
    assert_eq!(parsed["bucket"], "interop-stdio-bkt");
    assert_eq!(parsed["mode"], "gateway_interop");
    let stderr_str = stderr_opt.expect("stderr must emit OpSec guidance for gateway-interop");
    assert!(
        stderr_str.contains("gateway-interop")
            && stderr_str.contains("rclone")
            && stderr_str.contains("restic")
            && stderr_str.contains("kopia"),
        "stderr must emit OpSec guidance for gateway-interop, got: {stderr_str}"
    );
}

#[test]
fn put_datamap_mode_gateway_interop_rejects_existing_object_without_mutating_sealed_policy() {
    let tmp = TempDirGuard::new("cli_dm_no_overwrite");
    let state_dir = tmp.path().join("state");
    let state = crate::auth::CliStateStore::open(Some(&state_dir)).expect("open state");

    let srv = MockServer::start(MockStore {
        buckets: vec!["sealed-existing-bkt".to_string()],
        seal_datamap_when_pubkey_present: true,
        ..Default::default()
    });
    let creds_file = tmp.path().join("creds.json");
    write_test_secret_file(
        &creds_file,
        serde_json::json!({
            "access_key": "CLI_DM_NO_OV_AK",
            "secret_key": "CLI_DM_NO_OV_SK"
        })
        .to_string(),
    );
    let pass_file = tmp.path().join("pass.txt");
    write_test_secret_file(&pass_file, "NoOverwriteSealedPass!2026\n");
    let src_file = tmp.path().join("doc.bin");
    std::fs::write(&src_file, b"original-sealed-object").expect("write sample");

    let mut args = test_global_args(&srv.url(), &state_dir);
    args.credentials_file = Some(creds_file);
    args.passphrase_file = Some(pass_file);

    crate::vault_cmds::cmd_put(
        &args,
        &src_file,
        "s3://sealed-existing-bkt/docs/item.bin",
        crate::vault_cmds::PutOptions {
            standalone: false,
            sync: true,
            verify_on_commit: false,
            overwrite: false,
            datamap_mode: Some(DataMapModeArg::TenantSealed),
        },
        &state,
    )
    .expect("initial tenant-sealed upload succeeds");

    let puts_before = srv
        .store
        .lock()
        .expect("lock")
        .requests
        .iter()
        .filter(|(m, p, _, _)| m == "PUT" && p == "/_s3nomi/datamap-key/sealed-existing-bkt")
        .count();

    let err = crate::vault_cmds::cmd_put(
        &args,
        &src_file,
        "s3://sealed-existing-bkt/docs/item.bin",
        crate::vault_cmds::PutOptions {
            standalone: false,
            sync: true,
            verify_on_commit: false,
            overwrite: false,
            datamap_mode: Some(DataMapModeArg::GatewayInterop),
        },
        &state,
    )
    .expect_err("non-overwrite put over existing object must reject");
    assert_eq!(
        err.code,
        rust_lib_s3nomi_app::errors::S3nomiErrorCode::AlreadyExists
    );

    let store = srv.store.lock().expect("lock");
    let puts_after = store
        .requests
        .iter()
        .filter(|(m, p, _, _)| m == "PUT" && p == "/_s3nomi/datamap-key/sealed-existing-bkt")
        .count();
    assert_eq!(
        puts_after, puts_before,
        "rejected non-overwrite put must issue 0 PUT /_s3nomi/datamap-key calls"
    );
    let (mode, _, _) = store
        .datamap_policies
        .get("sealed-existing-bkt")
        .expect("sealed policy preserved");
    assert_eq!(mode, "tenant_sealed");
}

#[test]
fn put_datamap_mode_with_wrong_passphrase_fails_canary_before_mutating_policy() {
    let tmp = TempDirGuard::new("cli_dm_wrong_pass");
    let state_dir = tmp.path().join("state");
    let state = crate::auth::CliStateStore::open(Some(&state_dir)).expect("open state");

    let srv = MockServer::start(MockStore {
        buckets: vec!["canary-guard-bkt".to_string()],
        seal_datamap_when_pubkey_present: true,
        ..Default::default()
    });
    let creds_file = tmp.path().join("creds.json");
    write_test_secret_file(
        &creds_file,
        serde_json::json!({
            "access_key": "CLI_DM_WP_AK",
            "secret_key": "CLI_DM_WP_SK"
        })
        .to_string(),
    );
    let good_pass = tmp.path().join("good_pass.txt");
    write_test_secret_file(&good_pass, "CorrectVaultPass!2026\n");
    let bad_pass = tmp.path().join("bad_pass.txt");
    write_test_secret_file(&bad_pass, "WrongVaultPass!2026\n");
    let src_file = tmp.path().join("payload.bin");
    std::fs::write(&src_file, b"canary-protected-data").expect("write payload");

    let mut good_args = test_global_args(&srv.url(), &state_dir);
    good_args.credentials_file = Some(creds_file.clone());
    good_args.passphrase_file = Some(good_pass);
    crate::vault_cmds::cmd_put(
        &good_args,
        &src_file,
        "s3://canary-guard-bkt/docs/initial.bin",
        crate::vault_cmds::PutOptions {
            standalone: false,
            sync: true,
            verify_on_commit: false,
            overwrite: false,
            datamap_mode: Some(DataMapModeArg::TenantSealed),
        },
        &state,
    )
    .expect("initial upload creates vault canary");

    let puts_before = srv
        .store
        .lock()
        .expect("lock")
        .requests
        .iter()
        .filter(|(m, p, _, _)| m == "PUT" && p == "/_s3nomi/datamap-key/canary-guard-bkt")
        .count();

    let mut bad_args = test_global_args(&srv.url(), &state_dir);
    bad_args.credentials_file = Some(creds_file);
    bad_args.passphrase_file = Some(bad_pass);

    for mode in [DataMapModeArg::TenantSealed, DataMapModeArg::GatewayInterop] {
        let err = crate::vault_cmds::cmd_put(
            &bad_args,
            &src_file,
            "s3://canary-guard-bkt/docs/new-item.bin",
            crate::vault_cmds::PutOptions {
                standalone: false,
                sync: true,
                verify_on_commit: false,
                overwrite: false,
                datamap_mode: Some(mode),
            },
            &state,
        )
        .expect_err("wrong passphrase must fail canary verification before policy mutation");
        assert!(
            matches!(
                err.code,
                rust_lib_s3nomi_app::errors::S3nomiErrorCode::VaultPassphraseMismatch
                    | rust_lib_s3nomi_app::errors::S3nomiErrorCode::VaultTenantMismatch
                    | rust_lib_s3nomi_app::errors::S3nomiErrorCode::AuthFailed
            ),
            "unexpected error code for wrong passphrase: {:?}",
            err.code
        );
    }

    let store = srv.store.lock().expect("lock");
    let puts_after = store
        .requests
        .iter()
        .filter(|(m, p, _, _)| m == "PUT" && p == "/_s3nomi/datamap-key/canary-guard-bkt")
        .count();
    assert_eq!(
        puts_after, puts_before,
        "wrong-passphrase put attempts must issue 0 PUT /_s3nomi/datamap-key calls"
    );
}

#[test]
fn put_datamap_mode_gateway_interop_initializes_empty_bucket_cleanly() {
    let tmp = TempDirGuard::new("cli_dm_empty_interop");
    let state_dir = tmp.path().join("state");
    let state = crate::auth::CliStateStore::open(Some(&state_dir)).expect("open state");

    let srv = MockServer::start(MockStore {
        buckets: vec!["brand-new-interop".to_string()],
        seal_datamap_when_pubkey_present: true,
        ..Default::default()
    });
    let creds_file = tmp.path().join("creds.json");
    write_test_secret_file(
        &creds_file,
        serde_json::json!({
            "access_key": "CLI_DM_EMPTY_AK",
            "secret_key": "CLI_DM_EMPTY_SK"
        })
        .to_string(),
    );
    let pass_file = tmp.path().join("pass.txt");
    write_test_secret_file(&pass_file, "EmptyInteropPass!2026\n");
    let src_file = tmp.path().join("interop.bin");
    std::fs::write(&src_file, b"brand-new-interop-content").expect("write interop file");

    let mut args = test_global_args(&srv.url(), &state_dir);
    args.credentials_file = Some(creds_file);
    args.passphrase_file = Some(pass_file);

    crate::vault_cmds::cmd_put(
        &args,
        &src_file,
        "s3://brand-new-interop/data/file.bin",
        crate::vault_cmds::PutOptions {
            standalone: false,
            sync: true,
            verify_on_commit: false,
            overwrite: false,
            datamap_mode: Some(DataMapModeArg::GatewayInterop),
        },
        &state,
    )
    .expect("gateway-interop put on empty bucket initializes cleanly");

    let store = srv.store.lock().expect("lock");
    let (mode, pk, _) = store
        .datamap_policies
        .get("brand-new-interop")
        .expect("gateway_interop policy recorded");
    assert_eq!(mode, "gateway_interop");
    assert!(pk.is_none());
    let obj = store
        .objects
        .iter()
        .find(|((b, k), _)| {
            b == "brand-new-interop" && !k.starts_with(".s3nomi-") && !k.contains("canary")
        })
        .and_then(|(_, vers)| vers.last())
        .expect("interop object uploaded");
    assert!(
        obj.datamap.starts_with("autonomi://{"),
        "expected unsealed autonomi:// datamap on empty gateway_interop bucket, got {}",
        obj.datamap
    );
}

#[test]
fn datamap_encryption_status_fails_closed_on_spoofed_error_body_text_and_accepts_codeless_404() {
    let tmp = TempDirGuard::new("cli_dm_strict_http");
    let state_dir = tmp.path().join("state");
    let state = crate::auth::CliStateStore::open(Some(&state_dir)).expect("open state");

    let srv = MockServer::start(MockStore {
        buckets: vec!["strict-http-bkt".to_string()],
        ..Default::default()
    });
    let creds_file = tmp.path().join("creds.json");
    write_test_secret_file(
        &creds_file,
        serde_json::json!({
            "access_key": "CLI_DM_STRICT_AK",
            "secret_key": "CLI_DM_STRICT_SK"
        })
        .to_string(),
    );
    let mut args = test_global_args(&srv.url(), &state_dir);
    args.credentials_file = Some(creds_file);
    args.bucket = Some("strict-http-bkt".to_string());
    args.json = true;

    // HTTP 500 JSON echoing "NotImplemented" / "returned status 404" must fail closed.
    srv.store.lock().expect("lock").datamap_key_error_override = Some((
        500,
        "InternalError".to_string(),
        "Upstream said NotImplemented and returned status 404".to_string(),
    ));
    let err_500 = crate::vault_cmds::cmd_datamap_encryption_with_state(
        &args,
        &DatamapEncryptionCommands::Status { bucket: None },
        Some(&state),
    )
    .expect_err("HTTP 500 echoing NotImplemented/404 must fail closed");
    assert_ne!(
        err_500.code,
        rust_lib_s3nomi_app::errors::S3nomiErrorCode::NotFound
    );

    // HTTP 403 JSON echoing "NotImplemented" / "MethodNotAllowed" / "returned status 404" must fail closed.
    srv.store.lock().expect("lock").datamap_key_error_override = Some((
        403,
        "AccessDenied".to_string(),
        "NotImplemented MethodNotAllowed returned status 404".to_string(),
    ));
    let err_403 = crate::vault_cmds::cmd_datamap_encryption_with_state(
        &args,
        &DatamapEncryptionCommands::Status { bucket: None },
        Some(&state),
    )
    .expect_err("HTTP 403 echoing NotImplemented/404 must fail closed");
    assert_eq!(
        err_403.code,
        rust_lib_s3nomi_app::errors::S3nomiErrorCode::AuthFailed
    );

    // Codeless JSON 404 omits empty `()` and parses as Some((404, None)) -> unconfigured.
    srv.store.lock().expect("lock").datamap_key_error_override =
        Some((404, String::new(), "bucket not found".to_string()));
    crate::vault_cmds::cmd_datamap_encryption_with_state(
        &args,
        &DatamapEncryptionCommands::Status { bucket: None },
        Some(&state),
    )
    .expect("codeless JSON 404 must map cleanly to unconfigured");
}

#[test]
fn guardian_mint_plain_matrix_exports_brand_free_svg() {
    use clap::Parser;

    let tmp = TempDirGuard::new("cli_guardian_plain_matrix");
    let state_dir = tmp.path().join("state");
    let out_dir = tmp.path().join("cards");
    let kvk = [0x58u8; 32];

    let kvk_file = tmp.path().join("kvk.hex");
    write_test_secret_file(&kvk_file, hex::encode(kvk));
    let creds_file = tmp.path().join("creds.json");
    write_test_secret_file(
        &creds_file,
        serde_json::json!({
            "endpoint": "https://s3.s3nomi.net",
            "tenant": "cli-test-tenant",
            "bucket": "vault-cli",
            "access_key": "CLI_TEST_AK",
            "secret_key": "CLI_PLAIN_MATRIX_SECRET"
        })
        .to_string(),
    );

    let parsed = crate::cli::Cli::try_parse_from([
        "s3nomi-cli",
        "--credentials-file",
        creds_file.to_str().expect("creds path utf8"),
        "--state-dir",
        state_dir.to_str().expect("state path utf8"),
        "guardian",
        "mint",
        "--keyless-vault-key-file",
        kvk_file.to_str().expect("kvk path utf8"),
        "--threshold",
        "2",
        "--total",
        "3",
        "--out-dir",
        out_dir.to_str().expect("out path utf8"),
        "--plain-matrix",
    ])
    .expect("parse guardian mint --plain-matrix");

    let state = crate::auth::CliStateStore::open(Some(&state_dir)).expect("open state");
    let crate::cli::Commands::Guardian { action } = parsed.command else {
        panic!("expected guardian subcommand");
    };
    crate::guardian_cmds::cmd_guardian(&parsed.global, &action, &state)
        .expect("mint guardian shares with --plain-matrix");

    let plain_svg = out_dir.join("share-1-plain-matrix.svg");
    let fridge_svg = out_dir.join("share-1-fridge-sheet.svg");
    assert!(plain_svg.exists(), "Expected plain matrix SVG");
    assert!(
        !fridge_svg.exists(),
        "Did not expect labeled fridge sheet when --plain-matrix is set"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&plain_svg)
            .expect("meta")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
    }

    let svg_raw = std::fs::read_to_string(&plain_svg).expect("read plain matrix svg");
    assert!(!svg_raw.contains("<text"));
    assert!(!svg_raw.contains("<title"));
    let svg_lower = svg_raw
        .replace(r#"xmlns="http://www.w3.org/2000/svg""#, "")
        .to_ascii_lowercase();
    for forbidden in ["s3nomi", "guardian", "claim", "vault", "safe", "://"] {
        assert!(
            !svg_lower.contains(forbidden),
            "plain matrix SVG must not contain {forbidden:?}: {svg_raw}"
        );
    }
    assert!(!svg_raw.contains("cli-test-tenant"));
    assert!(!svg_raw.contains("CLI_TEST_AK"));
    assert!(!svg_raw.contains("CLI_PLAIN_MATRIX_SECRET"));
    assert!(!svg_raw.contains(&hex::encode(kvk)));
}

#[test]
fn format_maintenance_advisory_line_shows_zulu_window_and_manifest_export_reminder_without_pii() {
    use rust_lib_s3nomi_app::api::client::{MaintenanceWindowState, MaintenanceWindowStatus};

    let active = MaintenanceWindowStatus {
        state: MaintenanceWindowState::Active,
        notice_id: "cli-maint-1".to_string(),
        revision: 1,
        starts_at_zulu: "2026-10-01T02:00:00Z".to_string(),
        ends_at_zulu: "2026-10-01T04:00:00Z".to_string(),
        announced_at_zulu: "2026-09-30T12:00:00Z".to_string(),
        cleared_at_zulu: None,
        reason_code: "scheduled_maintenance".to_string(),
        operator_note: Some("SECRET_OPERATOR_NOTE_SHOULD_NOT_LEAK".to_string()),
        summary: "Scheduled upgrade".to_string(),
        backup_manifests_reminder: true,
        manifest_backup_guidance: "Back up manifests offline.".to_string(),
    };
    let line = crate::output::format_maintenance_advisory_line(&active)
        .expect("active maintenance must format advisory line");
    assert!(line.contains("2026-10-01T02:00:00Z"));
    assert!(line.contains("2026-10-01T04:00:00Z"));
    assert!(line.contains("s3nomi-cli manifest export"));
    assert!(line.contains("offline"));
    assert!(!line.contains("SECRET_OPERATOR_NOTE_SHOULD_NOT_LEAK"));

    let mut cleared = active;
    cleared.state = MaintenanceWindowState::AllClear;
    cleared.cleared_at_zulu = Some("2026-10-01T04:05:00Z".to_string());
    assert!(crate::output::format_maintenance_advisory_line(&cleared).is_none());
}

#[test]
fn cli_status_ls_put_and_notices_observe_active_maintenance_until_all_clear() {
    use clap::Parser;
    use rust_lib_s3nomi_app::api::client::MaintenanceWindowState;

    let tmp = TempDirGuard::new("cli-maint-cmds");
    let state_dir = tmp.path().join("state");
    let mut store = MockStore::default();
    store.buckets.push("vault-cli".to_string());
    store.maintenance_header = Some(
        "active;id=cli-win-1;rev=1;start=2026-10-15T01:00:00Z;end=2026-10-15T03:00:00Z;backup_manifests=true"
            .to_string(),
    );
    store.maintenance_json = Some(serde_json::json!({
        "state": "active",
        "notice_id": "cli-win-1",
        "revision": 1,
        "starts_at_zulu": "2026-10-15T01:00:00Z",
        "ends_at_zulu": "2026-10-15T03:00:00Z",
        "announced_at_zulu": "2026-10-14T18:00:00Z",
        "cleared_at_zulu": null,
        "reason_code": "scheduled_maintenance",
        "backup_manifests_reminder": true,
        "summary": "Scheduled maintenance window",
        "manifest_backup_guidance": "Export bucket coordinate manifests offline."
    }));
    store.notices.push(AccountNoticeItem {
        notice_id: "ntc-cli-1".to_string(),
        created_at_ms: 1_700_000_000_000,
        kind: "account_status".to_string(),
        share_id: None,
        bucket: None,
        reason_code: None,
        restore_eligible_after_ms: None,
        acknowledged: false,
    });
    let srv = MockServer::start(store);

    let cred_file = tmp.path().join("creds.json");
    write_test_secret_file(
        &cred_file,
        serde_json::json!({
            "endpoint": srv.url(),
            "region": "us-east-1",
            "tenant": "cli-test-tenant",
            "bucket": "vault-cli",
            "access_key": "CLI_TEST_AK",
            "secret_key": "CLI_TEST_SK",
            "passphrase": "cli-maint-passphrase"
        })
        .to_string(),
    );

    let parsed = crate::cli::Cli::try_parse_from([
        "s3nomi-cli",
        "--json",
        "--path-mode",
        "cleartext",
        "--credentials-file",
        cred_file.to_str().expect("creds path utf8"),
        "--state-dir",
        state_dir.to_str().expect("state path utf8"),
        "status",
    ])
    .expect("parse cli global args");
    let args = parsed.global;
    let state = crate::auth::CliStateStore::open(Some(&state_dir)).expect("open state");

    let local_file = tmp.path().join("sample.txt");
    std::fs::write(&local_file, b"encrypted maintenance payload").expect("write sample");

    crate::vault_cmds::cmd_put(
        &args,
        &local_file,
        "s3://vault-cli/sample.txt",
        crate::vault_cmds::PutOptions {
            standalone: false,
            sync: true,
            verify_on_commit: false,
            overwrite: true,
            datamap_mode: None,
        },
        &state,
    )
    .expect("cmd_put succeeds during active maintenance");
    assert_eq!(
        rust_lib_s3nomi_app::s3_client::get_maintenance_status_for_endpoint(&srv.url())
            .map(|s| s.state),
        Some(MaintenanceWindowState::Active)
    );

    crate::vault_cmds::cmd_ls_with_state(&args, Some("s3://vault-cli/"), false, Some(&state))
        .expect("cmd_ls succeeds during active maintenance");
    crate::vault_cmds::cmd_status(&args, Some("s3://vault-cli"), &state)
        .expect("cmd_status succeeds during active maintenance");
    crate::vault_cmds::cmd_notices_with_state(&args, Some("ntc-cli-1"), Some(&state))
        .expect("cmd_notices succeeds during active maintenance");

    // Acknowledging the notice must NOT clear the active maintenance window.
    let active_after_ack =
        rust_lib_s3nomi_app::s3_client::get_maintenance_status_for_endpoint(&srv.url())
            .expect("maintenance stays cached");
    assert_eq!(active_after_ack.state, MaintenanceWindowState::Active);
    assert_eq!(active_after_ack.starts_at_zulu, "2026-10-15T01:00:00Z");
    assert_eq!(active_after_ack.ends_at_zulu, "2026-10-15T03:00:00Z");
    let line = crate::output::format_maintenance_advisory_line(&active_after_ack)
        .expect("advisory line stays active");
    assert!(line.contains("2026-10-15T01:00:00Z"));
    assert!(line.contains("2026-10-15T03:00:00Z"));
    assert!(line.contains("s3nomi-cli manifest export"));

    // Transition to explicit all_clear and confirm CLI sees cleared state.
    {
        let mut st = srv.store.lock().expect("lock");
        st.maintenance_header =
            Some("all_clear;id=cli-win-1;rev=2;cleared=2026-10-15T03:10:00Z".to_string());
        st.maintenance_json = Some(serde_json::json!({
            "state": "all_clear",
            "notice_id": "cli-win-1",
            "revision": 2,
            "starts_at_zulu": "2026-10-15T01:00:00Z",
            "ends_at_zulu": "2026-10-15T03:00:00Z",
            "announced_at_zulu": "2026-10-14T18:00:00Z",
            "cleared_at_zulu": "2026-10-15T03:10:00Z",
            "reason_code": "scheduled_maintenance",
            "backup_manifests_reminder": false,
            "summary": "All clear",
            "manifest_backup_guidance": ""
        }));
    }
    crate::vault_cmds::cmd_notices_with_state(&args, None, Some(&state))
        .expect("cmd_notices observes all_clear");
    let cleared = rust_lib_s3nomi_app::s3_client::get_maintenance_status_for_endpoint(&srv.url())
        .expect("all_clear cached");
    assert_eq!(cleared.state, MaintenanceWindowState::AllClear);
    assert!(crate::output::format_maintenance_advisory_line(&cleared).is_none());
}
