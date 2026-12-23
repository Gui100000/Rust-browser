use std::sync::RwLock;

use super::models::VaultKeyHandle;
use super::secret::SecretApiKey;
use super::storage::ApiKeyVault;
use crate::error::CoreError;
use crate::taint::{ActionSensitivity, TaintDecision, TaintFirewall, TrustLevel};

/// Fail-closed outcome of a [`TaintGuardedVault`] operation.
///
/// Distinguishes between an allowed vault operation and a paused operation that requires explicit
/// human approval (for example, when triggered by [`TrustLevel::ExternalToolOutput`]). Hard
/// denials (such as [`TrustLevel::UntrustedWebContent`]) are returned as
/// `Err(CoreError::TaintBlocked(_))`.
#[derive(Debug, PartialEq, Eq)]
pub enum VaultAccessOutcome<T> {
    /// The [`TaintFirewall`] allowed credential access and the underlying vault returned `T`.
    Allowed(T),
    /// The [`TaintFirewall`] paused credential access pending explicit human approval.
    ///
    /// The underlying [`ApiKeyVault`] was not touched.
    RequireHumanApproval {
        /// Explanation from the [`TaintFirewall`] for why human approval is required.
        reason: String,
    },
}

impl<T> VaultAccessOutcome<T> {
    /// Returns `true` if the operation was allowed and executed against the underlying vault.
    #[must_use]
    pub const fn is_allowed(&self) -> bool {
        matches!(self, Self::Allowed(_))
    }

    /// Returns `true` if the operation was paused pending explicit human approval.
    #[must_use]
    pub const fn requires_human_approval(&self) -> bool {
        matches!(self, Self::RequireHumanApproval { .. })
    }

    /// Consumes this outcome and returns `Some(value)` if it was [`Self::Allowed`].
    #[must_use]
    pub fn into_allowed(self) -> Option<T> {
        match self {
            Self::Allowed(value) => Some(value),
            Self::RequireHumanApproval { .. } => None,
        }
    }
}

/// Fail-closed [`ApiKeyVault`] wrapper enforcing [`TaintFirewall`] checks before every operation.
///
/// Before delegating to the underlying vault `V`, every method evaluates
/// `firewall.evaluate(trust, ActionSensitivity::CredentialAccess)`:
/// - [`TaintDecision::Deny`] returns `Err(CoreError::TaintBlocked(reason))` without touching `V`.
/// - [`TaintDecision::RequireHumanApproval`] returns
///   `Ok(VaultAccessOutcome::RequireHumanApproval { reason })` without touching `V`.
/// - [`TaintDecision::Allow`] delegates to `V` and wraps the result in
///   `Ok(VaultAccessOutcome::Allowed(result))`.
///
/// # Examples
///
/// ```
/// use browser_core::{
///     CoreError, DefaultTaintFirewall, SecretApiKey, TaintGuardedVault, TrustLevel,
///     VaultAccessOutcome, VaultKeyHandle, ZeroizingMemoryVault,
/// };
///
/// let guarded = TaintGuardedVault::new(
///     ZeroizingMemoryVault::new(),
///     DefaultTaintFirewall::default(),
/// );
/// let handle = VaultKeyHandle::new("byok:openai:default").expect("valid handle");
///
/// // Direct user action is allowed to store and read credentials.
/// let stored = guarded
///     .store_key(
///         TrustLevel::UserDirect,
///         &handle,
///         SecretApiKey::new("sk-user-key").expect("valid key"),
///     )
///     .expect("store succeeds");
/// assert_eq!(stored, VaultAccessOutcome::Allowed(()));
///
/// // Untrusted web content is unconditionally denied before touching the vault.
/// let denied = guarded.get_key(TrustLevel::UntrustedWebContent, &handle);
/// assert!(matches!(denied, Err(CoreError::TaintBlocked(_))));
///
/// // External tool output requires explicit human approval before touching the vault.
/// let pending = guarded
///     .get_key(TrustLevel::ExternalToolOutput, &handle)
///     .expect("fail-closed approval outcome");
/// assert!(pending.requires_human_approval());
/// ```
#[derive(Debug)]
pub struct TaintGuardedVault<V: ApiKeyVault, F: TaintFirewall> {
    pub(super) vault: V,
    firewall: RwLock<F>,
}

impl<V: ApiKeyVault, F: TaintFirewall> TaintGuardedVault<V, F> {
    /// Wraps `vault` with `firewall` so every credential operation is taint-checked.
    #[must_use]
    pub const fn new(vault: V, firewall: F) -> Self {
        Self {
            vault,
            firewall: RwLock::new(firewall),
        }
    }

    /// Replaces the active [`TaintFirewall`] policy in place without disturbing stored keys or
    /// invalidating existing shared handles to this vault.
    pub fn set_firewall(&self, firewall: F) {
        match self.firewall.write() {
            Ok(mut guard) => *guard = firewall,
            Err(poisoned) => *poisoned.into_inner() = firewall,
        }
    }

    /// Evaluates `f` against a shared reference to the currently configured [`TaintFirewall`],
    /// returning `None` fail-closed if the internal lock is poisoned.
    pub fn with_firewall<R>(&self, f: impl FnOnce(&F) -> R) -> Option<R> {
        self.firewall.read().ok().map(|guard| f(&*guard))
    }

    /// Returns a cloned snapshot of the currently configured [`TaintFirewall`], or `None`
    /// fail-closed if the internal lock is poisoned.
    #[must_use]
    pub fn firewall_snapshot(&self) -> Option<F>
    where
        F: Clone,
    {
        self.with_firewall(Clone::clone)
    }

    /// Evaluates the currently configured [`TaintFirewall`] against `trust` and `sensitivity`,
    /// failing closed with [`TaintDecision::Deny`] if the internal lock is poisoned.
    #[must_use]
    pub fn evaluate_taint(
        &self,
        trust: TrustLevel,
        sensitivity: ActionSensitivity,
    ) -> TaintDecision {
        match self.firewall.read() {
            Ok(firewall) => firewall.evaluate(trust, sensitivity),
            Err(_) => TaintDecision::Deny {
                reason: "taint firewall state unavailable; failing closed".to_owned(),
            },
        }
    }

    fn guard<T, Op>(&self, trust: TrustLevel, op: Op) -> Result<VaultAccessOutcome<T>, CoreError>
    where
        Op: FnOnce(&V) -> Result<T, CoreError>,
    {
        match self.evaluate_taint(trust, ActionSensitivity::CredentialAccess) {
            TaintDecision::Allow => op(&self.vault).map(VaultAccessOutcome::Allowed),
            TaintDecision::RequireHumanApproval { reason } => {
                Ok(VaultAccessOutcome::RequireHumanApproval { reason })
            }
            TaintDecision::Deny { reason } => Err(CoreError::TaintBlocked(reason)),
        }
    }

    /// Evaluates credential taint policy and, if allowed, stores `secret` under `handle`.
    ///
    /// If denied or paused for human approval, `secret` is dropped and wiped without touching the
    /// underlying vault.
    pub fn store_key(
        &self,
        trust: TrustLevel,
        handle: &VaultKeyHandle,
        secret: SecretApiKey,
    ) -> Result<VaultAccessOutcome<()>, CoreError> {
        self.guard(trust, |vault| vault.store_key(handle, secret))
    }

    /// Evaluates credential taint policy and, if allowed, retrieves the secret for `handle`.
    pub fn get_key(
        &self,
        trust: TrustLevel,
        handle: &VaultKeyHandle,
    ) -> Result<VaultAccessOutcome<Option<SecretApiKey>>, CoreError> {
        self.guard(trust, |vault| vault.get_key(handle))
    }

    /// Evaluates credential taint policy and, if allowed, deletes the secret for `handle`.
    pub fn delete_key(
        &self,
        trust: TrustLevel,
        handle: &VaultKeyHandle,
    ) -> Result<VaultAccessOutcome<bool>, CoreError> {
        self.guard(trust, |vault| vault.delete_key(handle))
    }

    /// Evaluates credential taint policy and, if allowed, checks whether `handle` exists.
    pub fn contains_key(
        &self,
        trust: TrustLevel,
        handle: &VaultKeyHandle,
    ) -> Result<VaultAccessOutcome<bool>, CoreError> {
        self.guard(trust, |vault| vault.contains_key(handle))
    }
}

/// Object-safe verifier for checking live BYOK key presence without exposing secret material.
///
/// Implemented for [`TaintGuardedVault`] so orchestration crates (such as `agent-mcp`) can verify
/// that a requested BYOK credential handle actually exists in the host vault while keeping
/// `secret_exposed: false` and enforcing [`TaintFirewall`] fail-closed invariants.
pub trait ByokCredentialVerifier: Send + Sync {
    /// Checks whether `handle` is currently present in the backing vault under `trust` without
    /// returning or exposing raw secret bytes.
    fn verify_key_present(
        &self,
        trust: TrustLevel,
        handle: &VaultKeyHandle,
    ) -> Result<VaultAccessOutcome<bool>, CoreError>;
}

impl<V: ApiKeyVault, F: TaintFirewall> ByokCredentialVerifier for TaintGuardedVault<V, F> {
    fn verify_key_present(
        &self,
        trust: TrustLevel,
        handle: &VaultKeyHandle,
    ) -> Result<VaultAccessOutcome<bool>, CoreError> {
        self.contains_key(trust, handle)
    }
}
