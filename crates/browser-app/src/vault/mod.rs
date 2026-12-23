//! Fail-closed BYOK [`TaintGuardedVault`] wiring and zeroizing credential callbacks for
//! [`BrowserApp`].
//!
//! Every credential operation (`store`, `contains`, scoped `use`, and `delete`) evaluates
//! [`browser_core::TaintGuardedVault`] before touching the backing [`ZeroizingMemoryVault`] and
//! records a redacted [`AuditRecord`] on the orchestrator's non-pausable [`browser_core::AuditSink`].
//! Raw API key material is never logged, serialized, or retained outside [`SecretApiKey`] /
//! [`ZeroizingSecret`] zero-on-drop containers.

mod backend;
mod configuration;
mod operations;
mod policy;
#[cfg(test)]
mod tests;

#[cfg(doc)]
use browser_core::{AuditRecord, SecretApiKey, TaintGuardedVault, ZeroizingMemoryVault};
#[cfg(doc)]
use web_engine::ZeroizingSecret;

#[cfg(doc)]
use crate::BrowserApp;

pub use backend::ByokVaultBackend;
#[cfg(test)]
pub(crate) use policy::is_reserved_internal_vault_handle;
#[cfg(any(test, all(feature = "persistence", feature = "desktop-keyring")))]
pub(crate) use policy::profile_master_keyring_service_name;
