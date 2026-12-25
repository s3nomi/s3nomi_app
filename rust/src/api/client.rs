pub mod config;
pub mod diagnostics;
pub mod errors;
pub mod local_server;
pub mod metrics;
pub mod oob_recovery;
pub mod session;
pub mod transfers;

#[cfg(test)]
mod tests;

pub use config::*;
pub use diagnostics::*;
pub use errors::*;
pub use local_server::*;
pub use metrics::*;
pub use oob_recovery::*;
pub use session::*;
pub use transfers::*;

#[cfg(any(all(feature = "frb-ffi", not(target_arch = "wasm32")), test))]
fn resolve_startup_old_binary_sweep_dirs(
    appimage_env: Option<&std::ffi::OsStr>,
    current_exe: Option<&std::path::Path>,
) -> Vec<std::path::PathBuf> {
    use std::path::{Component, Path, PathBuf};

    let mut dirs: Vec<PathBuf> = Vec::new();

    if let Some(raw_appimage) = appimage_env.filter(|v| !v.is_empty()) {
        let has_nul = {
            #[cfg(unix)]
            {
                use std::os::unix::ffi::OsStrExt;
                raw_appimage.as_bytes().contains(&0)
            }
            #[cfg(windows)]
            {
                use std::os::windows::ffi::OsStrExt;
                raw_appimage.encode_wide().any(|u| u == 0)
            }
            #[cfg(not(any(unix, windows)))]
            {
                raw_appimage.to_string_lossy().as_bytes().contains(&0)
            }
        };
        if !has_nul {
            let appimage_path = Path::new(raw_appimage);
            let is_valid_abs = appimage_path.is_absolute()
                && !appimage_path
                    .components()
                    .any(|c| matches!(c, Component::ParentDir));
            if is_valid_abs {
                if let Some(parent) = appimage_path.parent().filter(|p| !p.as_os_str().is_empty()) {
                    dirs.push(parent.to_path_buf());
                }
            }
        }
    }

    if let Some(exe_parent) = current_exe
        .and_then(Path::parent)
        .filter(|p| !p.as_os_str().is_empty())
    {
        if !dirs.iter().any(|d| d == exe_parent) {
            dirs.push(exe_parent.to_path_buf());
        }
    }

    dirs
}

#[cfg(any(all(feature = "frb-ffi", not(target_arch = "wasm32")), test))]
fn sweep_startup_old_update_binaries(
    appimage_env: Option<&std::ffi::OsStr>,
    current_exe: Option<&std::path::Path>,
) -> usize {
    let mut removed = 0usize;
    for dir in resolve_startup_old_binary_sweep_dirs(appimage_env, current_exe) {
        removed = removed.saturating_add(crate::updater::sweep_stale_old_update_binaries(&dir));
    }
    removed
}

#[cfg(feature = "frb-ffi")]
#[flutter_rust_bridge::frb(init)]
pub fn init_app() {
    // Warm the lazy FRB handler without calling `setup_default_user_utils()`, which mutates
    // `RUST_BACKTRACE=1` on a multi-threaded FFI worker and installs a backtrace hook that
    // conflicts with Flutter Engine's embedded LLVM libunwind (`unw_get_reg`).
    let _ = &*crate::api::FLUTTER_RUST_BRIDGE_HANDLER;
    #[cfg(not(target_arch = "wasm32"))]
    {
        static STARTUP_OLD_BINARY_SWEEP: std::sync::Once = std::sync::Once::new();
        STARTUP_OLD_BINARY_SWEEP.call_once(|| {
            #[cfg(target_os = "linux")]
            let appimage_env = std::env::var_os("APPIMAGE");
            #[cfg(not(target_os = "linux"))]
            let appimage_env: Option<std::ffi::OsString> = None;
            let current_exe = std::env::current_exe().ok();
            let _ =
                sweep_startup_old_update_binaries(appimage_env.as_deref(), current_exe.as_deref());
        });
    }
}

#[cfg(test)]
mod startup_sweep_tests {
    use super::{resolve_startup_old_binary_sweep_dirs, sweep_startup_old_update_binaries};
    use std::ffi::OsStr;
    use std::path::{Path, PathBuf};

    #[test]
    fn startup_sweep_includes_outer_appimage_parent_and_distinct_current_exe_parent() {
        let base = std::env::temp_dir().join("s3nomi_sweep_resolve");
        let outer_dir = base.join("apps");
        let mount_dir = base.join("mount").join("usr").join("bundle");
        let outer_appimage = outer_dir.join("s3nomi.AppImage");
        let mounted_exe = mount_dir.join("s3nomi_app");

        let resolved = resolve_startup_old_binary_sweep_dirs(
            Some(outer_appimage.as_os_str()),
            Some(mounted_exe.as_path()),
        );
        assert_eq!(resolved, vec![outer_dir.clone(), mount_dir]);

        let same_dir_exe = outer_dir.join("s3nomi_app");
        let deduped = resolve_startup_old_binary_sweep_dirs(
            Some(outer_appimage.as_os_str()),
            Some(same_dir_exe.as_path()),
        );
        assert_eq!(deduped, vec![outer_dir]);
    }

    #[test]
    fn startup_sweep_rejects_empty_relative_traversal_and_nul_appimage_values() {
        let exe_dir = std::env::temp_dir().join("s3nomi_sweep_exe_only");
        let exe_path = exe_dir.join("s3nomi_app");

        let mut invalid_values: Vec<&OsStr> = vec![
            OsStr::new(""),
            OsStr::new("s3nomi.AppImage"),
            OsStr::new("./s3nomi.AppImage"),
            OsStr::new("apps/s3nomi.AppImage"),
        ];
        let traversal_one = exe_dir.join("..").join("other").join("s3nomi.AppImage");
        let traversal_two = exe_dir.join("sub").join("..");
        invalid_values.push(traversal_one.as_os_str());
        invalid_values.push(traversal_two.as_os_str());

        #[cfg(unix)]
        let nul_path_bytes = b"/opt/apps/s3nomi\0.AppImage".to_vec();
        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStrExt;
            invalid_values.push(OsStr::from_bytes(&nul_path_bytes));
        }

        for invalid in invalid_values {
            let dirs =
                resolve_startup_old_binary_sweep_dirs(Some(invalid), Some(Path::new(&exe_path)));
            assert_eq!(
                dirs,
                vec![exe_dir.clone()],
                "invalid APPIMAGE value {invalid:?} must be ignored"
            );
        }

        assert_eq!(
            resolve_startup_old_binary_sweep_dirs(None, None),
            Vec::<PathBuf>::new()
        );
    }

    #[test]
    fn startup_sweep_removes_stale_old_backups_from_outer_appimage_and_exe_dirs() {
        let sandbox =
            std::env::temp_dir().join(format!("s3nomi_appimage_sweep_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&sandbox);
        let outer_dir = sandbox.join("outer");
        let exe_dir = sandbox.join("bundle");
        std::fs::create_dir_all(&outer_dir).expect("create outer dir");
        std::fs::create_dir_all(&exe_dir).expect("create exe dir");

        let outer_appimage = outer_dir.join("s3nomi.AppImage");
        let current_exe = exe_dir.join("s3nomi_app");
        let stale_outer = outer_dir.join("s3nomi.AppImage.s3nomi-old.99999999");
        let stale_exe = exe_dir.join("s3nomi_app.s3nomi-old.99999998");
        let live_outer =
            outer_dir.join(format!("s3nomi.AppImage.s3nomi-old.{}", std::process::id()));

        std::fs::write(&stale_outer, b"stale-outer").expect("write stale outer");
        std::fs::write(&stale_exe, b"stale-exe").expect("write stale exe");
        std::fs::write(&live_outer, b"live-outer").expect("write live outer");

        let removed = sweep_startup_old_update_binaries(
            Some(outer_appimage.as_os_str()),
            Some(current_exe.as_path()),
        );
        assert_eq!(removed, 2);
        assert!(!stale_outer.exists());
        assert!(!stale_exe.exists());
        assert!(live_outer.exists(), "live PID backup must remain");

        let _ = std::fs::remove_dir_all(&sandbox);
    }
}
