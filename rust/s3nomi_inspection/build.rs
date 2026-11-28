use std::fs;
use std::path::{Path, PathBuf};

fn copy_dir_recursive(src: &Path, dst: &Path) {
    println!("cargo:rerun-if-changed={}", src.display());
    fs::create_dir_all(dst).expect("Failed to create output directory");
    let entries = fs::read_dir(src)
        .unwrap_or_else(|e| panic!("Failed to read directory {}: {e}", src.display()));
    for entry in entries.flatten() {
        let path = entry.path();
        let file_name = entry.file_name();
        let dst_path = dst.join(&file_name);
        if path.is_dir() {
            copy_dir_recursive(&path, &dst_path);
        } else if path.is_file() {
            println!("cargo:rerun-if-changed={}", path.display());
            fs::copy(&path, &dst_path).unwrap_or_else(|e| {
                panic!(
                    "Failed to copy {} to {}: {e}",
                    path.display(),
                    dst_path.display()
                )
            });
        }
    }
}

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-env-changed=S3NOMI_DIR");

    let manifest_dir =
        PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR not set"));
    let out_dir = PathBuf::from(std::env::var("OUT_DIR").expect("OUT_DIR not set"));

    let s3nomi_dir = std::env::var("S3NOMI_DIR")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| manifest_dir.join("../../../s3nomi"));

    let live_inspection_dir = s3nomi_dir.join("src/gateway/inspection");
    let live_mimetype_dir = s3nomi_dir.join("patches/mimetype/src");

    let (inspection_src_dir, mimetype_src_dir) =
        if live_inspection_dir.join("mod.rs").is_file() && live_mimetype_dir.is_dir() {
            (live_inspection_dir, live_mimetype_dir)
        } else {
            let fallback_dir = manifest_dir.join("fallback");
            (
                fallback_dir.join("inspection"),
                fallback_dir.join("mimetype"),
            )
        };

    let out_mimetype_dir = out_dir.join("mimetype");
    if out_mimetype_dir.exists() {
        fs::remove_dir_all(&out_mimetype_dir).expect("Failed to clean OUT_DIR/mimetype");
    }
    copy_dir_recursive(&mimetype_src_dir, &out_mimetype_dir);

    let mimetype_mod_rs = "pub(crate) mod magic;\npub mod mime;\npub(crate) mod tree;\n\npub use mime::{detect, set_rate_limit};\n";
    fs::write(out_mimetype_dir.join("mod.rs"), mimetype_mod_rs)
        .expect("Failed to write OUT_DIR/mimetype/mod.rs");

    let out_inspection_dir = out_dir.join("inspection");
    if out_inspection_dir.exists() {
        fs::remove_dir_all(&out_inspection_dir).expect("Failed to clean OUT_DIR/inspection");
    }
    copy_dir_recursive(&inspection_src_dir, &out_inspection_dir);

    let mod_path = out_inspection_dir.join("mod.rs");
    let raw_mod = fs::read_to_string(&mod_path).unwrap_or_else(|e| {
        panic!(
            "Failed to read inspection mod.rs at {}: {e}",
            mod_path.display()
        )
    });
    assert!(
        raw_mod.contains("\nmod containers;") && raw_mod.contains("tracing::info!("),
        "s3nomi_inspection/build.rs: unexpected inspection/mod.rs structure in {}",
        inspection_src_dir.display()
    );
    let patched_mod = format!(
        "{}\npub(crate) use entropy::has_whatwg_binary_bytes;\npub use signatures::detect_unencrypted_format_slice;\n",
        raw_mod.replacen(
            "\nmod containers;",
            "\nuse crate::tracing;\n\nmod containers;",
            1
        )
    );
    fs::write(&mod_path, patched_mod).expect("Failed to write OUT_DIR/inspection/mod.rs");

    let sig_path = out_inspection_dir.join("signatures.rs");
    let raw_sig = fs::read_to_string(&sig_path).unwrap_or_else(|e| {
        panic!(
            "Failed to read inspection signatures.rs at {}: {e}",
            sig_path.display()
        )
    });
    let sig_target = "pub(in crate::gateway::inspection) fn detect_unencrypted_format_slice(";
    assert!(
        raw_sig.contains("\nuse super::InspectionBuffer;") && raw_sig.contains(sig_target),
        "s3nomi_inspection/build.rs: expected `detect_unencrypted_format_slice` signature not found in {}",
        sig_path.display()
    );
    let patched_sig = raw_sig
        .replacen(
            "\nuse super::InspectionBuffer;",
            "\nuse crate::mimetype;\nuse super::InspectionBuffer;",
            1,
        )
        .replacen(sig_target, "pub fn detect_unencrypted_format_slice(", 1);
    fs::write(&sig_path, patched_sig).expect("Failed to write OUT_DIR/inspection/signatures.rs");

    let ent_path = out_inspection_dir.join("entropy.rs");
    let raw_ent = fs::read_to_string(&ent_path).unwrap_or_else(|e| {
        panic!(
            "Failed to read inspection entropy.rs at {}: {e}",
            ent_path.display()
        )
    });
    let ent_target = "pub(in crate::gateway::inspection) fn has_whatwg_binary_bytes(";
    assert!(
        raw_ent.contains(ent_target),
        "s3nomi_inspection/build.rs: expected `has_whatwg_binary_bytes` signature not found in {}",
        ent_path.display()
    );
    let patched_ent = raw_ent.replacen(ent_target, "pub(crate) fn has_whatwg_binary_bytes(", 1);
    fs::write(&ent_path, patched_ent).expect("Failed to write OUT_DIR/inspection/entropy.rs");

    fs::write(
        out_dir.join("gateway.rs"),
        "#[path = \"inspection/mod.rs\"]\npub mod inspection;\n",
    )
    .expect("Failed to write OUT_DIR/gateway.rs");

    let entry_rs = "\
#[allow(dead_code, unused_imports, clippy::all)]\n\
#[path = \"mimetype/mod.rs\"]\n\
pub mod mimetype;\n\
\n\
pub(crate) use mimetype::{magic, mime, tree};\n\
\n\
#[allow(dead_code, unused_imports, clippy::all)]\n\
#[path = \"gateway.rs\"]\n\
pub(crate) mod gateway;\n\
\n\
pub use gateway::inspection::{\n\
    HEAD_INSPECTION_BYTES, InspectionBuffer, PayloadSecurityStatus, TAIL_RING_BYTES,\n\
    TailEntropyScanner, calculate_content_entropy, calculate_entropy_slice,\n\
    check_payload_security_status, detect_unencrypted_format,\n\
    detect_unencrypted_format_slice, extract_encrypted_container_payload,\n\
};\n\
pub(crate) use gateway::inspection::has_whatwg_binary_bytes;\n";
    fs::write(out_dir.join("inspection.rs"), entry_rs)
        .expect("Failed to write OUT_DIR/inspection.rs");
}
