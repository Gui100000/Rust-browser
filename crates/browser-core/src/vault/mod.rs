//! Pure-Rust BYOK LLM API key vault abstractions, zero-on-drop secrets, and taint-guarded access.
//!
//! This module defines the cross-device credential vault boundary for `browser-core`:
//!
//! - [`LlmProviderId`], [`VaultKeyHandle`], [`ByokProviderRef`], and [`VaultConfig`] are
//!   TOML/JSON-serializable metadata types that contain **only** opaque handles and validated
//!   HTTPS endpoints — never raw API keys.
//! - [`SecretApiKey`] wraps raw secret bytes with redacted [`fmt::Debug`](std::fmt::Debug),
//!   zero-on-drop memory wiping in safe Pure Rust, and intentionally omits `Serialize`,
//!   `Deserialize`, `Clone`, and `Display`.
//! - [`ApiKeyVault`] defines a platform-agnostic storage trait implemented by
//!   [`ZeroizingMemoryVault`] (for deterministic tests and headless/mobile injection) and future
//!   OS-keyring adapters.
//! - [`TaintGuardedVault`] enforces
//!   [`TaintFirewall::evaluate`](crate::taint::TaintFirewall::evaluate) with
//!   [`ActionSensitivity::CredentialAccess`](crate::taint::ActionSensitivity::CredentialAccess)
//!   before every vault operation, failing closed on untrusted web content and requiring human
//!   approval for external tool output.

mod guard;
mod models;
mod secret;
mod storage;

pub use self::guard::{ByokCredentialVerifier, TaintGuardedVault, VaultAccessOutcome};
pub use self::models::{
    ByokProviderRef, LlmProviderId, MAX_PROVIDER_ID_LEN, MAX_VAULT_KEY_HANDLE_LEN, VaultConfig,
    VaultKeyHandle,
};
pub use self::secret::SecretApiKey;
pub use self::storage::{ApiKeyVault, ZeroizingMemoryVault};

#[cfg(test)]
use self::secret::zeroize_slice;
#[cfg(test)]
use crate::error::CoreError;
#[cfg(test)]
use crate::taint::TrustLevel;

#[cfg(test)]
#[path = "../vault_tests.rs"]
mod tests;
