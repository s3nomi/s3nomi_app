use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use zeroize::Zeroize;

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
        "tests/disaster_recovery_test.rs" => {
            "Simulated total gateway destruction and restore suite"
        }
        "tests/multipart_and_retry_test.rs" => {
            "Chunked multipart upload and network fault injection suite"
        }
        "tests/s3bench_test.rs" => "High-performance S3 throughput and latency benchmarks",
        "tests/scaled_stress_test.rs" => {
            "Sustained high-concurrency object upload and retrieval stress suite"
        }
        "tests/security_redteam_test.rs" => {
            "Adversarial red-team security and entropy bypass test suite"
        }
        "tests/security_harness.rs" => "Security red-team test harness utilities",
        "benches/payload_inspection.rs" => {
            "Shannon entropy calculation and header inspection benchmarks"
        }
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

fn is_standalone_excluded_file(file_name: &str) -> bool {
    file_name == "frb_generated.rs"
        || file_name == "tests.rs"
        || file_name.ends_with("_test.rs")
        || file_name.ends_with("_tests.rs")
}

fn collect_s3nomi_files(
    dir: &Path,
    base: &Path,
    standalone_fallback_mode: bool,
    list: &mut Vec<PathBuf>,
) {
    // Watch sibling `../../s3nomi` directories so newly added server files trigger rebuilds;
    // in standalone fallback mode, watch only individual non-test production files so atomic
    // editor saves to `tests.rs` inside `rust/src/**` never invalidate `build.rs`.
    if !standalone_fallback_mode {
        println!("cargo:rerun-if-changed={}", dir.display());
    }
    let is_root = dir == base;
    if let Ok(entries) = fs::read_dir(dir) {
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
                let should_traverse = if is_root {
                    if standalone_fallback_mode {
                        name == "src"
                    } else {
                        matches!(name, "src" | "tests" | "benches")
                    }
                } else if standalone_fallback_mode {
                    !matches!(
                        name,
                        "target"
                            | ".git"
                            | "patches"
                            | "spool"
                            | "s3nomi_inspection"
                            | "tests"
                            | "benches"
                            | "test_support"
                    )
                } else {
                    !matches!(
                        name,
                        "target" | ".git" | "patches" | "spool" | "s3nomi_inspection"
                    )
                };
                if should_traverse {
                    collect_s3nomi_files(&path, base, standalone_fallback_mode, list);
                }
            } else if path.is_file() {
                let file_name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
                if standalone_fallback_mode && is_standalone_excluded_file(file_name) {
                    continue;
                }
                let is_rs = !is_root && path.extension().and_then(|e| e.to_str()) == Some("rs");
                let is_root_cargo = is_root && file_name == "Cargo.toml";
                if is_rs || is_root_cargo {
                    list.push(path);
                }
            }
        }
    }
}

fn derive_non_zero_32(build_seed: &[u8; 32], domain: &[u8], disallow: &[[u8; 32]]) -> [u8; 32] {
    for counter in 0u64.. {
        let mut hasher = blake3::Hasher::new_keyed(build_seed);
        hasher.update(&(domain.len() as u64).to_le_bytes());
        hasher.update(domain);
        hasher.update(&counter.to_le_bytes());
        let candidate = *hasher.finalize().as_bytes();
        hasher.zeroize();
        if candidate != [0u8; 32] && !disallow.contains(&candidate) {
            return candidate;
        }
    }
    unreachable!("64-bit counter space exhausted deriving 32-byte key share")
}

fn derive_four_share_keys(build_seed: &[u8; 32], prefix: &str) -> ([u8; 32], [[u8; 32]; 4]) {
    let master = derive_non_zero_32(build_seed, format!("{prefix}:master").as_bytes(), &[]);
    let s1 = derive_non_zero_32(build_seed, format!("{prefix}:share1").as_bytes(), &[master]);
    let s2 = derive_non_zero_32(
        build_seed,
        format!("{prefix}:share2").as_bytes(),
        &[master, s1],
    );
    for attempt in 0u64.. {
        let s3_domain = format!("{prefix}:share3:{attempt}");
        let s3 = derive_non_zero_32(build_seed, s3_domain.as_bytes(), &[master, s1, s2]);
        let mut s4 = [0u8; 32];
        let mut partial_123 = [0u8; 32];
        for i in 0..32 {
            partial_123[i] = s1[i] ^ s2[i] ^ s3[i];
            s4[i] = master[i] ^ partial_123[i];
        }
        let valid = s4 != [0u8; 32]
            && s4 != master
            && s4 != s1
            && s4 != s2
            && s4 != s3
            && partial_123 != master;
        partial_123.zeroize();
        if valid {
            return (master, [s1, s2, s3, s4]);
        }
        s4.zeroize();
    }
    unreachable!("64-bit attempt space exhausted deriving 4-share XOR split")
}

fn derive_file_nonce(
    build_seed: &[u8; 32],
    file_index: usize,
    rel_path: &str,
    used_nonces: &mut HashSet<[u8; 12]>,
) -> [u8; 12] {
    for counter in 0u64.. {
        let mut hasher = blake3::Hasher::new_keyed(build_seed);
        hasher.update(b"s3nomi-drm-vault-file-nonce-v1:");
        hasher.update(&(file_index as u64).to_le_bytes());
        hasher.update(&(rel_path.len() as u64).to_le_bytes());
        hasher.update(rel_path.as_bytes());
        hasher.update(&counter.to_le_bytes());
        let digest = hasher.finalize();
        hasher.zeroize();
        let mut nonce = [0u8; 12];
        nonce.copy_from_slice(&digest.as_bytes()[..12]);
        if nonce != [0u8; 12] && used_nonces.insert(nonce) {
            return nonce;
        }
    }
    unreachable!("64-bit counter space exhausted deriving per-file 12-byte nonce")
}

fn write_if_changed(path: &Path, contents: &[u8]) {
    if let Ok(existing) = fs::read(path) {
        if existing == contents {
            return;
        }
    }
    fs::write(path, contents)
        .unwrap_or_else(|e| panic!("Failed to write {}: {}", path.display(), e));
}

fn main() {
    let out_dir = std::env::var("OUT_DIR").expect("OUT_DIR not set");
    let out_path = Path::new(&out_dir);
    let dest_path = out_path.join("vault_data.rs");
    let blob_dest_path = out_path.join("vault_ciphertexts.bin");
    let wm_dest_path = out_path.join("watermark_key_shares.rs");

    let manifest_dir = std::env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR not set");
    let s3nomi_dir = std::env::var("S3NOMI_DIR")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| Path::new(&manifest_dir).join("../../s3nomi"));

    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-env-changed=S3NOMI_DIR");
    println!("cargo:rerun-if-env-changed=S3NOMI_BUILD_SEED");

    let mut files = Vec::new();
    let mut base_dir = s3nomi_dir.clone();
    if s3nomi_dir.exists() {
        for subdir in ["src", "tests", "benches", "Cargo.toml"] {
            let candidate = s3nomi_dir.join(subdir);
            if candidate.exists() {
                println!("cargo:rerun-if-changed={}", candidate.display());
            }
        }
        collect_s3nomi_files(&s3nomi_dir, &s3nomi_dir, false, &mut files);
    }

    let is_standalone_fallback = if files.is_empty() {
        base_dir = PathBuf::from(&manifest_dir);
        collect_s3nomi_files(&base_dir, &base_dir, true, &mut files);
        true
    } else {
        false
    };

    let mut loaded_files: Vec<(String, String)> = files
        .iter()
        .map(|file_path| {
            println!("cargo:rerun-if-changed={}", file_path.display());
            let rel_path = file_path
                .strip_prefix(&base_dir)
                .unwrap()
                .to_str()
                .unwrap()
                .replace('\\', "/");
            let content = fs::read_to_string(file_path)
                .unwrap_or_else(|e| panic!("Failed to read vault file {:?}: {}", file_path, e));
            (rel_path, content)
        })
        .collect();
    loaded_files.sort_by(|a, b| a.0.cmp(&b.0));

    let mut seed_hasher = blake3::Hasher::new();
    seed_hasher.update(b"s3nomi-drm-deterministic-build-seed-v1:");
    seed_hasher.update(&[u8::from(is_standalone_fallback)]);
    match std::env::var_os("S3NOMI_BUILD_SEED") {
        Some(extra_seed) => {
            let seed_bytes = extra_seed.as_encoded_bytes();
            seed_hasher.update(&[1u8]);
            seed_hasher.update(&(seed_bytes.len() as u64).to_le_bytes());
            seed_hasher.update(seed_bytes);
        }
        None => {
            seed_hasher.update(&[0u8]);
        }
    }
    seed_hasher.update(&(loaded_files.len() as u64).to_le_bytes());
    for (rel_path, content) in &loaded_files {
        seed_hasher.update(&(rel_path.len() as u64).to_le_bytes());
        seed_hasher.update(rel_path.as_bytes());
        seed_hasher.update(&(content.len() as u64).to_le_bytes());
        seed_hasher.update(content.as_bytes());
    }
    let mut build_seed = *seed_hasher.finalize().as_bytes();
    seed_hasher.zeroize();

    let (mut master_key, mut vault_shares) = derive_four_share_keys(&build_seed, "vault-key-v2");
    let (mut wm_master_key, mut wm_shares) =
        derive_four_share_keys(&build_seed, "watermark-key-v2");

    let mut wm_code = String::new();
    wm_code
        .push_str("// Auto-generated by build.rs - S3nomi DRM Forensic Watermark key shares\n\n");
    emit_share_fn(&mut wm_code, "watermark_key_share_1", &wm_shares[0]);
    emit_share_fn(&mut wm_code, "watermark_key_share_2", &wm_shares[1]);
    emit_share_fn(&mut wm_code, "watermark_key_share_3", &wm_shares[2]);
    emit_share_fn(&mut wm_code, "watermark_key_share_4", &wm_shares[3]);
    write_if_changed(&wm_dest_path, wm_code.as_bytes());

    let mut code = String::new();
    code.push_str("// Auto-generated by build.rs - S3nomi DRM Vault storage\n\n");
    code.push_str(&format!(
        "pub const VAULT_IS_STANDALONE_FALLBACK: bool = {};\n\n",
        is_standalone_fallback
    ));
    code.push_str(
        "static VAULT_CIPHERTEXT_BLOB: &[u8] =\n    include_bytes!(concat!(env!(\"OUT_DIR\"), \"/vault_ciphertexts.bin\"));\n\n",
    );
    emit_share_fn(&mut code, "vault_key_share_1", &vault_shares[0]);
    emit_share_fn(&mut code, "vault_key_share_2", &vault_shares[1]);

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

    let mut ciphertext_blob = Vec::new();
    let mut used_nonces = HashSet::new();
    for (idx, (rel_path, content)) in loaded_files.iter().enumerate() {
        let line_count = content.lines().count();
        let original_size = content.len();
        let category = get_file_category(rel_path);
        let summary = get_file_summary(rel_path);

        let nonce = derive_file_nonce(&build_seed, idx, rel_path, &mut used_nonces);
        let encrypted = encrypt_bytes(&master_key, rel_path, &nonce, content.as_bytes());
        let start = ciphertext_blob.len();
        ciphertext_blob.extend_from_slice(&encrypted);
        let end = ciphertext_blob.len();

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
        code.push_str(&format!(
            "        ciphertext: VAULT_CIPHERTEXT_BLOB.split_at({}).0.split_at({}).1,\n",
            end, start
        ));
        code.push_str("    },\n");
    }

    code.push_str("];\n\n");
    emit_share_fn(&mut code, "vault_key_share_3", &vault_shares[2]);
    emit_share_fn(&mut code, "vault_key_share_4", &vault_shares[3]);

    write_if_changed(&blob_dest_path, &ciphertext_blob);
    write_if_changed(&dest_path, code.as_bytes());

    for (_, mut content) in loaded_files {
        content.zeroize();
    }
    build_seed.zeroize();
    master_key.zeroize();
    vault_shares.zeroize();
    wm_master_key.zeroize();
    wm_shares.zeroize();
}
