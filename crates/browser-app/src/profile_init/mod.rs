//! Shared target-agnostic profile directory bootstrap for [`crate::BrowserApp`].
//!
//! Used by both desktop startup (`crates/browser-app/src/main.rs`) and C-ABI/mobile hosts
//! (`crates/browser-app-ffi/src/lifecycle.rs`) so `config.toml`, `audit.redb`, `tabs.redb`, and
//! `profile.redb` share one validated, lock-resilient initialization path.

mod bootstrap;
mod passkeys;
#[cfg(feature = "persistence")]
mod stores;
mod types;
mod validation;

pub(crate) use bootstrap::open_with_profile;
pub use types::{ProfileBootstrapError, ProfileBootstrapOptions, ProfileBootstrapReport};
pub use validation::validate_profile_dir;
