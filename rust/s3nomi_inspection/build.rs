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

    let manifest_dir = PathBuf::from(
        std::env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR not set"),
    );
    let out_dir = PathBuf::from(std::env::var("OUT_DIR").expect("OUT_DIR not set"));

    let s3nomi_dir = std::env::var("S3NOMI_DIR")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| manifest_dir.join("../../../s3nomi"));

    let live_inspection = s3nomi_dir.join("src/gateway/inspection.rs");
    let live_mimetype_dir = s3nomi_dir.join("patches/mimetype/src");

    let (inspection_path, mimetype_src_dir) =
        if live_inspection.is_file() && live_mimetype_dir.is_dir() {
            (live_inspection, live_mimetype_dir)
        } else {
            let fallback_dir = manifest_dir.join("fallback");
            (
                fallback_dir.join("inspection.rs"),
                fallback_dir.join("mimetype"),
            )
        };

    println!("cargo:rerun-if-changed={}", inspection_path.display());

    let out_mimetype_dir = out_dir.join("mimetype");
    copy_dir_recursive(&mimetype_src_dir, &out_mimetype_dir);

    let mod_rs =
        "pub(crate) mod magic;\npub mod mime;\npub(crate) mod tree;\n\npub use mime::{detect, set_rate_limit};\n";
    fs::write(out_mimetype_dir.join("mod.rs"), mod_rs)
        .expect("Failed to write OUT_DIR/mimetype/mod.rs");

    let raw_inspection = fs::read_to_string(&inspection_path).unwrap_or_else(|e| {
        panic!(
            "Failed to read inspection source at {}: {e}",
            inspection_path.display()
        )
    });
    let raw_inspection: String = raw_inspection
        .lines()
        .map(|line| {
            if let Some(rest) = line.strip_prefix("//!") {
                format!("//{rest}\n")
            } else {
                format!("{line}\n")
            }
        })
        .collect();

    let target_sig = "pub fn detect_unencrypted_format(\n    buffer: &InspectionBuffer,\n    entropy: f64,\n    effective_threshold: f64,\n) -> Option<&'static str> {\n    let slice = buffer.as_slice();";
    let replacement_sig = "pub fn detect_unencrypted_format(\n    buffer: &InspectionBuffer,\n    entropy: f64,\n    effective_threshold: f64,\n) -> Option<&'static str> {\n    detect_unencrypted_format_slice(buffer.as_slice(), entropy, effective_threshold)\n}\n\n/// Zero-copy slice variant of [`detect_unencrypted_format`].\npub fn detect_unencrypted_format_slice(\n    buffer: &[u8],\n    entropy: f64,\n    effective_threshold: f64,\n) -> Option<&'static str> {\n    let slice = &buffer[..buffer.len().min(MAX_INSPECTION_BYTES)];";

    let transformed = if raw_inspection.contains(target_sig) {
        raw_inspection.replacen(target_sig, replacement_sig, 1)
    } else {
        format!(
            "{raw_inspection}\n\npub fn detect_unencrypted_format_slice(\n    slice: &[u8],\n    entropy: f64,\n    effective_threshold: f64,\n) -> Option<&'static str> {{\n    let slice = &slice[..slice.len().min(MAX_INSPECTION_BYTES)];\n    let mut buf = InspectionBuffer::new();\n    buf.extend_from_slice(slice);\n    detect_unencrypted_format(&buf, entropy, effective_threshold)\n}}\n"
        )
    };

    let header = "#[allow(dead_code, unused_imports, clippy::all)]\n#[path = \"mimetype/mod.rs\"]\npub mod mimetype;\n\npub(crate) use mimetype::{magic, mime, tree};\n\n";
    fs::write(out_dir.join("inspection.rs"), format!("{header}{transformed}"))
        .expect("Failed to write OUT_DIR/inspection.rs");
}
