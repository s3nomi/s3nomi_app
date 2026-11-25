//! Local `s3nomi` developer sandbox daemon orchestration engine (`30.12`).
//!
//! Decomposes local server discovery, `/proc` + `pgrep` process-tree reaping, `credentials.env`
//! / `onboard` credential parsing, and staged sandbox startup outside `crate::api`. All internal
//! helpers accept an explicit [`DaemonEnvConfig`] (populated from `std::env` only at the public
//! FFI boundary) so unit tests run hermetically without process-global `std::env::set_var` locks.

pub mod credentials_env;
pub mod discovery;
pub mod launcher;
pub mod process_tree;

pub use credentials_env::*;
pub use discovery::*;
pub use launcher::*;
pub use process_tree::*;

#[cfg(test)]
mod tests;
