#[cfg(feature = "persistence")]
use std::sync::Arc;
use std::sync::RwLock;
use std::sync::atomic::AtomicU64;

use crate::error::CoreError;

mod evaluation;
mod grants;
mod models;
#[cfg(feature = "persistence")]
mod persistence;

pub use self::models::{
    GrantDuration, PreAuthorizationDecision, PreAuthorizationGrant, PreAuthorizationScope,
};

/// Thread-safe in-memory store for granular human pre-authorization grants.
///
/// Enforces fail-closed invariants:
/// - Only [`crate::taint::TrustLevel::UserDirect`] or [`crate::taint::TrustLevel::TrustedSystem`]
///   may mint grants; attempts from [`crate::taint::TrustLevel::UntrustedWebContent`] or
///   [`crate::taint::TrustLevel::ExternalToolOutput`] fail with [`CoreError::TaintBlocked`].
/// - [`crate::taint::TrustLevel::UntrustedWebContent`] is unconditionally denied before grant
///   lookup so it can never match or consume any pre-authorization grant regardless of claimed
///   sensitivity.
/// - Finite grants (`AllowOnce`, `AllowTimes`) are atomically decremented under a write lock.
///
/// # Examples
///
/// ```
/// use browser_core::{
///     ActionRiskLevel, ActionSensitivity, GrantDuration, PreAuthorizationDecision,
///     PreAuthorizationScope, PreAuthorizationStore, TrustLevel,
/// };
///
/// let store = PreAuthorizationStore::new();
/// let scope = PreAuthorizationScope::new("https://api.example.com", "form.submit", None)
///     .expect("valid scope");
/// let grant = store
///     .grant(
///         TrustLevel::UserDirect,
///         scope,
///         GrantDuration::AllowOnce,
///         ActionRiskLevel::High,
///         "Allow single checkout form submission",
///     )
///     .expect("human grant succeeds");
///
/// let first = store
///     .evaluate_and_consume(
///         "https://api.example.com",
///         "form.submit",
///         ActionSensitivity::FormSubmission,
///         TrustLevel::ExternalToolOutput,
///         None,
///         None,
///     )
///     .expect("evaluation succeeds");
/// assert_eq!(
///     first,
///     PreAuthorizationDecision::Allowed {
///         grant_id: grant.grant_id,
///         remaining_uses: Some(0),
///     }
/// );
///
/// // Second invocation requires fresh human approval because AllowOnce is exhausted.
/// let second = store
///     .evaluate_and_consume(
///         "https://api.example.com",
///         "form.submit",
///         ActionSensitivity::FormSubmission,
///         TrustLevel::ExternalToolOutput,
///         None,
///         None,
///     )
///     .expect("evaluation succeeds");
/// assert!(matches!(
///     second,
///     PreAuthorizationDecision::RequiresHumanApproval { .. }
/// ));
/// ```
#[derive(Debug, Default)]
pub struct PreAuthorizationStore {
    grants: RwLock<Vec<PreAuthorizationGrant>>,
    next_id: AtomicU64,
    #[cfg(feature = "persistence")]
    profile_store: RwLock<Option<Arc<crate::persistence::RedbProfileStore>>>,
}

impl PreAuthorizationStore {
    /// Creates an empty [`PreAuthorizationStore`].
    #[must_use]
    pub fn new() -> Self {
        Self {
            grants: RwLock::new(Vec::new()),
            next_id: AtomicU64::new(1),
            #[cfg(feature = "persistence")]
            profile_store: RwLock::new(None),
        }
    }

    /// Returns a cloned snapshot of all grants (active, exhausted, and revoked).
    pub fn list_grants(&self) -> Result<Vec<PreAuthorizationGrant>, CoreError> {
        let guard = self.grants.read().map_err(|_| {
            CoreError::ConfigError("pre-authorization store lock poisoned".to_owned())
        })?;
        Ok(guard.clone())
    }

    /// Returns `Ok(true)` if `grant_id` exists in this store and is currently active (not revoked
    /// and not exhausted).
    pub fn is_grant_active(&self, grant_id: &str) -> Result<bool, CoreError> {
        let guard = self.grants.read().map_err(|_| {
            CoreError::ConfigError("pre-authorization store lock poisoned".to_owned())
        })?;
        Ok(guard
            .iter()
            .any(|g| g.grant_id == grant_id && g.is_active()))
    }
}
