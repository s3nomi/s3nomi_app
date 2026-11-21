use std::fs;
use std::path::{Path, PathBuf};

fn get_file_summary(rel_path: &str) -> &'static str {
    match rel_path {
        "Cargo.toml" => "S3nomi Gateway manifest and crate dependencies",
        "src/lib.rs" => "Crate entrypoint and public module exports",
        "src/main.rs" => "CLI gateway daemon entrypoint and signal handling",
        "src/gateway.rs" => "S3 HTTP reverse proxy, entropy check, and request routing",
        "src/gateway_test.rs" => "S3 gateway API, headers, and entropy tests",
        "src/batcher.rs" => "Strict actor batcher with commit window and spool compaction",
        "src/batcher_test.rs" => "Actor batcher concurrency and commit tests",
        "src/transfer.rs" => "Multi-part transfer engine with Autonomi coordinate tracking",
        "src/transfer_test.rs" => "Transfer concurrency, retry, and chunking tests",
        "src/db.rs" => "Fjall LSM-tree state database actor and metadata repository",
        "src/db_test.rs" => "Fjall database transaction and state persistence tests",
        "src/db/models.rs" => "Fjall persisted domain models and keyspace records",
        "src/db/store.rs" => "Embedded Fjall LSM-tree keyspace store and concurrent reader",
        "src/db/writer.rs" => "Fjall single-writer actor and transactional write batches",
        "src/gateway/guards.rs" => "S3 gateway request guards and ownership verification",
        "src/gateway/inspection.rs" => "Zero-knowledge payload entropy and magic-byte inspection",
        "src/gateway/rate_limit.rs" => "Per-tenant token-bucket rate limiter actor",
        "src/main_test.rs" => "CLI gateway daemon startup, metrics, and signal tests",
        "src/manifest_test.rs" => "Decentralized datamap manifest and version query tests",
        "src/quota.rs" => "Per-tenant monthly and yearly storage quota actor",
        "src/quota_test.rs" => "Tenant storage quota accounting and reset tests",
        "src/test_utils.rs" => "Shared test fixtures and mock utilities",
        "tests/common/mod.rs" => "Shared integration test harness and devnet utilities",
        "src/crypto.rs" => "ChaCha20-Poly1305 AEAD envelope encryption engine",
        "src/crypto_test.rs" => "AEAD envelope encryption roundtrip tests",
        "src/auth.rs" => "AWS SigV4 authentication and credential validation",
        "src/auth_test.rs" => "SigV4 canonical request and HMAC verification tests",
        "src/recovery.rs" => "Decentralized disaster recovery ledger sequencer",
        "src/recovery_test.rs" => "State reconstruction from Autonomi ledger tests",
        "src/manifest.rs" => "Decentralized datamap manifest and chunk topology",
        "src/bin/onboard.rs" => "Tenant provisioning and bucket initialization CLI",
        "src/bin/recover.rs" => "Disaster recovery replay and reconstruction CLI",
        "src/bin/storm.rs" => "High-throughput concurrent load testing harness",
        "tests/integration_test.rs" => "End-to-end multi-tenant S3 roundtrip test suite",
        "tests/disaster_recovery_test.rs" => "Simulated total gateway destruction and restore suite",
        "tests/multipart_and_retry_test.rs" => "Chunked multipart upload and network fault injection suite",
        "tests/s3bench_test.rs" => "High-performance S3 throughput and latency benchmarks",
        "tests/scaled_stress_test.rs" => "Sustained high-concurrency object upload and retrieval stress suite",
        "tests/security_redteam_test.rs" => "Adversarial red-team security and entropy bypass test suite",
        "tests/security_harness.rs" => "Security red-team test harness utilities",
        "benches/payload_inspection.rs" => "Shannon entropy calculation and header inspection benchmarks",
        _ => "S3nomi proprietary component",
    }
}

fn get_file_category(rel_path: &str) -> &'static str {
    if rel_path.starts_with("src/bin/") {
        "Binary"
    } else if rel_path.starts_with("tests/") {
        "Integration Test"
    } else if rel_path.ends_with("_test.rs") {
        "Unit Test"
    } else if rel_path.starts_with("benches/") {
        "Benchmark"
    } else if rel_path == "Cargo.toml" {
        "Configuration"
    } else {
        "Core Source"
    }
}

fn encrypt_bytes(
    master_key: &[u8; 32],
    path: &str,
    nonce_bytes: &[u8; 12],
    plaintext: &[u8],
) -> Vec<u8> {
    use chacha20poly1305::{
        aead::{Aead, KeyInit, Payload},
        ChaCha20Poly1305, Key, Nonce,
    };
    use zeroize::Zeroize;

    let mut hasher = blake3::Hasher::new_keyed(master_key);
    hasher.update(b"s3nomi-drm-vault-aead-v2:");
    hasher.update(nonce_bytes);
    hasher.update(path.as_bytes());
    let mut derived_key = hasher.finalize();
    hasher.zeroize();

    let key = Key::from_slice(derived_key.as_bytes());
    let nonce = Nonce::from_slice(nonce_bytes);
    let cipher = ChaCha20Poly1305::new(key);
    derived_key.zeroize();
    cipher
        .encrypt(
            nonce,
            Payload {
                msg: plaintext,
                aad: path.as_bytes(),
            },
        )
        .expect("Failed to encrypt DRM vault asset with ChaCha20-Poly1305")
}

fn format_byte_array_literal(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(|b| format!("0x{:02x}", b))
        .collect::<Vec<_>>()
        .join(", ")
}

fn emit_share_fn(code: &mut String, fn_name: &str, share: &[u8; 32]) {
    code.push_str("#[inline(never)]\n");
    code.push_str(&format!("pub fn {}() -> [u8; 32] {{\n", fn_name));
    code.push_str(&format!(
        "    std::hint::black_box([{}])\n",
        format_byte_array_literal(share)
    ));
    code.push_str("}\n\n");
}

fn collect_s3nomi_files(dir: &Path, base: &Path, list: &mut Vec<PathBuf>) {
    println!("cargo:rerun-if-changed={}", dir.display());
    let is_root = dir == base;
    if let Ok(entries) = fs::read_dir(dir) {
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
                let should_traverse = if is_root {
                    matches!(name, "src" | "tests" | "benches")
                } else {
                    !matches!(
                        name,
                        "target" | ".git" | "patches" | "spool" | "s3nomi_inspection"
                    )
                };
                if should_traverse {
                    collect_s3nomi_files(&path, base, list);
                }
            } else if path.is_file() {
                let is_rs = !is_root && path.extension().and_then(|e| e.to_str()) == Some("rs");
                let is_root_cargo =
                    is_root && path.file_name().and_then(|n| n.to_str()) == Some("Cargo.toml");
                if is_rs || is_root_cargo {
                    list.push(path);
                }
            }
        }
    }
}

fn main() {
    let out_dir = std::env::var("OUT_DIR").expect("OUT_DIR not set");
    let dest_path = Path::new(&out_dir).join("vault_data.rs");

    let manifest_dir = std::env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR not set");
    let s3nomi_dir = std::env::var("S3NOMI_DIR")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| Path::new(&manifest_dir).join("../../s3nomi"));

    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-env-changed=S3NOMI_DIR");
    println!("cargo:rerun-if-env-changed=S3NOMI_ALLOW_FALLBACK_VAULT");
    println!("cargo:rerun-if-changed={}/src", s3nomi_dir.display());
    println!("cargo:rerun-if-changed={}/tests", s3nomi_dir.display());
    println!("cargo:rerun-if-changed={}/benches", s3nomi_dir.display());
    println!("cargo:rerun-if-changed={}/Cargo.toml", s3nomi_dir.display());

    let mut files = Vec::new();
    let mut base_dir = s3nomi_dir.clone();
    if s3nomi_dir.exists() {
        collect_s3nomi_files(&s3nomi_dir, &s3nomi_dir, &mut files);
    }
    if files.is_empty() {
        let allow_fallback = std::env::var("S3NOMI_ALLOW_FALLBACK_VAULT")
            .ok()
            .map(|v| {
                let t = v.trim();
                t == "1" || t.eq_ignore_ascii_case("true")
            })
            .unwrap_or(false);
        if allow_fallback {
            println!(
                "cargo:warning=S3nomi source directory not found at {}; embedding fallback vault files from {}",
                s3nomi_dir.display(),
                manifest_dir
            );
            base_dir = PathBuf::from(&manifest_dir);
            collect_s3nomi_files(&base_dir, &base_dir, &mut files);
        } else {
            panic!(
                "S3nomi source directory not found or contains no Rust source files at {} (set S3NOMI_DIR to a valid s3nomi checkout or S3NOMI_ALLOW_FALLBACK_VAULT=1 to override)",
                s3nomi_dir.display()
            );
        }
    }
    files.sort();

    let mut master_key = [0u8; 32];
    let mut share_1 = [0u8; 32];
    let mut share_2 = [0u8; 32];
    let mut share_3 = [0u8; 32];
    getrandom::getrandom(&mut master_key).expect("OS CSPRNG failure generating DRM master key");
    getrandom::getrandom(&mut share_1).expect("OS CSPRNG failure generating DRM key share 1");
    getrandom::getrandom(&mut share_2).expect("OS CSPRNG failure generating DRM key share 2");
    getrandom::getrandom(&mut share_3).expect("OS CSPRNG failure generating DRM key share 3");

    let mut share_4 = [0u8; 32];
    for i in 0..32 {
        share_4[i] = master_key[i] ^ share_1[i] ^ share_2[i] ^ share_3[i];
    }

    let mut wm_master_key = [0u8; 32];
    let mut wm_share_1 = [0u8; 32];
    let mut wm_share_2 = [0u8; 32];
    let mut wm_share_3 = [0u8; 32];
    getrandom::getrandom(&mut wm_master_key)
        .expect("OS CSPRNG failure generating DRM watermark master key");
    getrandom::getrandom(&mut wm_share_1)
        .expect("OS CSPRNG failure generating DRM watermark key share 1");
    getrandom::getrandom(&mut wm_share_2)
        .expect("OS CSPRNG failure generating DRM watermark key share 2");
    getrandom::getrandom(&mut wm_share_3)
        .expect("OS CSPRNG failure generating DRM watermark key share 3");

    let mut wm_share_4 = [0u8; 32];
    for i in 0..32 {
        wm_share_4[i] = wm_master_key[i] ^ wm_share_1[i] ^ wm_share_2[i] ^ wm_share_3[i];
    }
    let wm_dest_path = Path::new(&out_dir).join("watermark_key_shares.rs");
    let mut wm_code = String::new();
    wm_code.push_str("// Auto-generated by build.rs - S3nomi DRM Forensic Watermark key shares\n\n");
    emit_share_fn(&mut wm_code, "watermark_key_share_1", &wm_share_1);
    emit_share_fn(&mut wm_code, "watermark_key_share_2", &wm_share_2);
    emit_share_fn(&mut wm_code, "watermark_key_share_3", &wm_share_3);
    emit_share_fn(&mut wm_code, "watermark_key_share_4", &wm_share_4);
    fs::write(&wm_dest_path, wm_code).expect("Failed to write watermark_key_shares.rs");

    let mut code = String::new();
    code.push_str("// Auto-generated by build.rs - S3nomi DRM Vault storage\n\n");
    emit_share_fn(&mut code, "vault_key_share_1", &share_1);
    emit_share_fn(&mut code, "vault_key_share_2", &share_2);

    code.push_str("#[derive(Clone, Copy, Debug)]\n");
    code.push_str("pub struct EncryptedVaultFile {\n");
    code.push_str("    pub path: &'static str,\n");
    code.push_str("    pub category: &'static str,\n");
    code.push_str("    pub summary: &'static str,\n");
    code.push_str("    pub line_count: usize,\n");
    code.push_str("    pub original_size: usize,\n");
    code.push_str("    pub nonce: [u8; 12],\n");
    code.push_str("    pub ciphertext: &'static [u8],\n");
    code.push_str("}\n\n");

    code.push_str("pub static VAULT_FILES: &[EncryptedVaultFile] = &[\n");

    let mut used_nonces = std::collections::HashSet::new();
    for file_path in &files {
        println!("cargo:rerun-if-changed={}", file_path.display());
        let rel_path = file_path
            .strip_prefix(&base_dir)
            .unwrap()
            .to_str()
            .unwrap()
            .replace('\\', "/");

        let content = fs::read_to_string(file_path)
            .unwrap_or_else(|e| panic!("Failed to read vault file {:?}: {}", file_path, e));
        let line_count = content.lines().count();
        let original_size = content.len();
        let category = get_file_category(&rel_path);
        let summary = get_file_summary(&rel_path);

        let mut nonce = [0u8; 12];
        loop {
            getrandom::getrandom(&mut nonce).expect("OS CSPRNG failure generating per-file nonce");
            if nonce != [0u8; 12] && used_nonces.insert(nonce) {
                break;
            }
        }
        let encrypted = encrypt_bytes(&master_key, &rel_path, &nonce, content.as_bytes());

        code.push_str("    EncryptedVaultFile {\n");
        code.push_str(&format!("        path: {:?},\n", rel_path));
        code.push_str(&format!("        category: {:?},\n", category));
        code.push_str(&format!("        summary: {:?},\n", summary));
        code.push_str(&format!("        line_count: {},\n", line_count));
        code.push_str(&format!("        original_size: {},\n", original_size));
        code.push_str(&format!(
            "        nonce: [{}],\n",
            format_byte_array_literal(&nonce)
        ));
        code.push_str("        ciphertext: &[\n            ");
        for (i, byte) in encrypted.iter().enumerate() {
            code.push_str(&format!("0x{:02x}, ", byte));
            if (i + 1) % 16 == 0 {
                code.push_str("\n            ");
            }
        }
        code.push_str("\n        ],\n");
        code.push_str("    },\n");
    }

    code.push_str("];\n\n");
    emit_share_fn(&mut code, "vault_key_share_3", &share_3);
    emit_share_fn(&mut code, "vault_key_share_4", &share_4);

    fs::write(&dest_path, code).expect("Failed to write vault_data.rs");

    let frb_path = Path::new(&manifest_dir).join("src/frb_generated.rs");
    println!("cargo:rerun-if-changed=src/frb_generated.rs");
    if let Ok(frb_src) = fs::read_to_string(&frb_path) {
        let mut patched = frb_src.clone();
        for cfg_ty in [
            "crate::api::client::ConnectionConfig",
            "crate::api::client::config::ConnectionConfig",
        ] {
            patched = patched.replace(
                &format!("impl flutter_rust_bridge::IntoDart for {cfg_ty} {{\n    fn into_dart(self) -> flutter_rust_bridge::for_generated::DartAbi {{\n        [\n            self.endpoint.into_into_dart().into_dart(),\n            self.tenant.into_into_dart().into_dart(),\n            self.bucket.into_into_dart().into_dart(),\n            self.access_key.into_into_dart().into_dart(),\n            self.secret_key.into_into_dart().into_dart(),\n            self.passphrase.into_into_dart().into_dart(),\n        ]\n        .into_dart()\n    }}\n}}"),
                &format!("impl flutter_rust_bridge::IntoDart for {cfg_ty} {{\n    fn into_dart(self) -> flutter_rust_bridge::for_generated::DartAbi {{\n        [\n            self.endpoint.clone().into_into_dart().into_dart(),\n            self.tenant.clone().into_into_dart().into_dart(),\n            self.bucket.clone().into_into_dart().into_dart(),\n            self.access_key.clone().into_into_dart().into_dart(),\n            self.secret_key.clone().into_into_dart().into_dart(),\n            self.passphrase.clone().into_into_dart().into_dart(),\n        ]\n        .into_dart()\n    }}\n}}"),
            );
            patched = patched.replace(
                &format!("impl SseEncode for {cfg_ty} {{\n    // Codec=Sse (Serialization based), see doc to use other codecs\n    fn sse_encode(self, serializer: &mut flutter_rust_bridge::for_generated::SseSerializer) {{\n        <String>::sse_encode(self.endpoint, serializer);\n        <String>::sse_encode(self.tenant, serializer);\n        <String>::sse_encode(self.bucket, serializer);\n        <String>::sse_encode(self.access_key, serializer);\n        <String>::sse_encode(self.secret_key, serializer);\n        <String>::sse_encode(self.passphrase, serializer);\n    }}\n}}"),
                &format!("impl SseEncode for {cfg_ty} {{\n    // Codec=Sse (Serialization based), see doc to use other codecs\n    fn sse_encode(self, serializer: &mut flutter_rust_bridge::for_generated::SseSerializer) {{\n        <String>::sse_encode(self.endpoint.clone(), serializer);\n        <String>::sse_encode(self.tenant.clone(), serializer);\n        <String>::sse_encode(self.bucket.clone(), serializer);\n        <String>::sse_encode(self.access_key.clone(), serializer);\n        <String>::sse_encode(self.secret_key.clone(), serializer);\n        <String>::sse_encode(self.passphrase.clone(), serializer);\n    }}\n}}"),
            );
        }
        for src_ty in [
            "crate::api::client::GatewayListSource",
            "crate::api::client::transfers::GatewayListSource",
        ] {
            patched = patched.replace(
                &format!("impl flutter_rust_bridge::IntoDart for {src_ty} {{\n    fn into_dart(self) -> flutter_rust_bridge::for_generated::DartAbi {{\n        [\n            self.endpoint.into_into_dart().into_dart(),\n            self.access_key.into_into_dart().into_dart(),\n            self.secret_key.into_into_dart().into_dart(),\n            self.bucket.into_into_dart().into_dart(),\n        ]\n        .into_dart()\n    }}\n}}"),
                &format!("impl flutter_rust_bridge::IntoDart for {src_ty} {{\n    fn into_dart(self) -> flutter_rust_bridge::for_generated::DartAbi {{\n        [\n            self.endpoint.clone().into_into_dart().into_dart(),\n            self.access_key.clone().into_into_dart().into_dart(),\n            self.secret_key.clone().into_into_dart().into_dart(),\n            self.bucket.clone().into_into_dart().into_dart(),\n        ]\n        .into_dart()\n    }}\n}}"),
            );
            patched = patched.replace(
                &format!("impl SseEncode for {src_ty} {{\n    // Codec=Sse (Serialization based), see doc to use other codecs\n    fn sse_encode(self, serializer: &mut flutter_rust_bridge::for_generated::SseSerializer) {{\n        <String>::sse_encode(self.endpoint, serializer);\n        <String>::sse_encode(self.access_key, serializer);\n        <String>::sse_encode(self.secret_key, serializer);\n        <String>::sse_encode(self.bucket, serializer);\n    }}\n}}"),
                &format!("impl SseEncode for {src_ty} {{\n    // Codec=Sse (Serialization based), see doc to use other codecs\n    fn sse_encode(self, serializer: &mut flutter_rust_bridge::for_generated::SseSerializer) {{\n        <String>::sse_encode(self.endpoint.clone(), serializer);\n        <String>::sse_encode(self.access_key.clone(), serializer);\n        <String>::sse_encode(self.secret_key.clone(), serializer);\n        <String>::sse_encode(self.bucket.clone(), serializer);\n    }}\n}}"),
            );
        }
        for srv_ty in [
            "crate::api::client::LocalServerInfo",
            "crate::api::client::local_server::LocalServerInfo",
        ] {
            patched = patched.replace(
                &format!("impl flutter_rust_bridge::IntoDart for {srv_ty} {{\n    fn into_dart(self) -> flutter_rust_bridge::for_generated::DartAbi {{\n        [\n            self.pid.into_into_dart().into_dart(),\n            self.port.into_into_dart().into_dart(),\n            self.endpoint.into_into_dart().into_dart(),\n            self.tenant.into_into_dart().into_dart(),\n            self.bucket.into_into_dart().into_dart(),\n            self.access_key.into_into_dart().into_dart(),\n            self.secret_key.into_into_dart().into_dart(),\n            self.is_running.into_into_dart().into_dart(),\n            self.message.into_into_dart().into_dart(),\n        ]\n        .into_dart()\n    }}\n}}"),
                &format!("impl flutter_rust_bridge::IntoDart for {srv_ty} {{\n    fn into_dart(self) -> flutter_rust_bridge::for_generated::DartAbi {{\n        [\n            self.pid.into_into_dart().into_dart(),\n            self.port.into_into_dart().into_dart(),\n            self.endpoint.clone().into_into_dart().into_dart(),\n            self.tenant.clone().into_into_dart().into_dart(),\n            self.bucket.clone().into_into_dart().into_dart(),\n            self.access_key.clone().into_into_dart().into_dart(),\n            self.secret_key.clone().into_into_dart().into_dart(),\n            self.is_running.into_into_dart().into_dart(),\n            self.message.clone().into_into_dart().into_dart(),\n        ]\n        .into_dart()\n    }}\n}}"),
            );
            patched = patched.replace(
                &format!("impl SseEncode for {srv_ty} {{\n    // Codec=Sse (Serialization based), see doc to use other codecs\n    fn sse_encode(self, serializer: &mut flutter_rust_bridge::for_generated::SseSerializer) {{\n        <u32>::sse_encode(self.pid, serializer);\n        <u16>::sse_encode(self.port, serializer);\n        <String>::sse_encode(self.endpoint, serializer);\n        <String>::sse_encode(self.tenant, serializer);\n        <String>::sse_encode(self.bucket, serializer);\n        <String>::sse_encode(self.access_key, serializer);\n        <String>::sse_encode(self.secret_key, serializer);\n        <bool>::sse_encode(self.is_running, serializer);\n        <String>::sse_encode(self.message, serializer);\n    }}\n}}"),
                &format!("impl SseEncode for {srv_ty} {{\n    // Codec=Sse (Serialization based), see doc to use other codecs\n    fn sse_encode(self, serializer: &mut flutter_rust_bridge::for_generated::SseSerializer) {{\n        <u32>::sse_encode(self.pid, serializer);\n        <u16>::sse_encode(self.port, serializer);\n        <String>::sse_encode(self.endpoint.clone(), serializer);\n        <String>::sse_encode(self.tenant.clone(), serializer);\n        <String>::sse_encode(self.bucket.clone(), serializer);\n        <String>::sse_encode(self.access_key.clone(), serializer);\n        <String>::sse_encode(self.secret_key.clone(), serializer);\n        <bool>::sse_encode(self.is_running, serializer);\n        <String>::sse_encode(self.message.clone(), serializer);\n    }}\n}}"),
            );
        }
        if patched != frb_src {
            let mut rand_suffix = [0u8; 8];
            let _ = getrandom::getrandom(&mut rand_suffix);
            let suffix_hex: String = rand_suffix.iter().map(|b| format!("{:02x}", b)).collect();
            let tmp_path = frb_path.with_file_name(format!(
                ".frb_generated.rs.tmp.{}.{}",
                std::process::id(),
                suffix_hex
            ));
            if fs::write(&tmp_path, &patched).is_ok()
                && fs::rename(&tmp_path, &frb_path).is_err()
            {
                let _ = fs::remove_file(&tmp_path);
            }
        }
    }
}
