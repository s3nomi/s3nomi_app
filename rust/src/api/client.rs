pub mod config;
pub mod diagnostics;
pub mod errors;
#[cfg(feature = "frb-ffi")]
pub mod keychain;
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
#[cfg(feature = "frb-ffi")]
pub use keychain::*;
pub use local_server::*;
pub use metrics::*;
pub use oob_recovery::*;
pub use session::*;
pub use transfers::*;

#[cfg(feature = "frb-ffi")]
#[flutter_rust_bridge::frb(init)]
pub fn init_app() {
    flutter_rust_bridge::setup_default_user_utils();
    #[cfg(not(target_arch = "wasm32"))]
    {
        static STARTUP_OLD_BINARY_SWEEP: std::sync::Once = std::sync::Once::new();
        STARTUP_OLD_BINARY_SWEEP.call_once(|| {
            if let Ok(exe) = std::env::current_exe() {
                if let Some(dir) = exe.parent() {
                    let _ = crate::updater::sweep_stale_old_update_binaries(dir);
                }
            }
        });
    }
}
