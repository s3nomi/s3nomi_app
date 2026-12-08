pub mod config;
pub mod diagnostics;
pub mod errors;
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
pub use keychain::*;
pub use local_server::*;
pub use metrics::*;
pub use oob_recovery::*;
pub use session::*;
pub use transfers::*;

#[flutter_rust_bridge::frb(init)]
pub fn init_app() {
    flutter_rust_bridge::setup_default_user_utils();
}
