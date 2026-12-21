fn main() {
    println!("cargo:rerun-if-changed=s3nomi-cli.exe.manifest");

    let target_os = std::env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    let target_env = std::env::var("CARGO_CFG_TARGET_ENV").unwrap_or_default();
    if target_os == "windows" {
        if target_env == "msvc" {
            println!("cargo:rustc-link-arg-bin=s3nomi-cli=/STACK:16777216");
            if let Some(manifest_dir) = std::env::var_os("CARGO_MANIFEST_DIR") {
                let manifest_path =
                    std::path::PathBuf::from(manifest_dir).join("s3nomi-cli.exe.manifest");
                if manifest_path.is_file() {
                    println!("cargo:rustc-link-arg-bin=s3nomi-cli=/MANIFEST:EMBED");
                    println!(
                        "cargo:rustc-link-arg-bin=s3nomi-cli=/MANIFESTINPUT:{}",
                        manifest_path.display()
                    );
                }
            }
        } else if target_env == "gnu" {
            println!("cargo:rustc-link-arg-bin=s3nomi-cli=-Wl,--stack,16777216");
        }
    }
}
