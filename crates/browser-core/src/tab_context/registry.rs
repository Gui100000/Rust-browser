//! Thread-safe [`TabContextRegistry`] managing per-tab [`SecondaryTabContext`] instances.

use std::collections::BTreeMap;
use std::sync::RwLock;

use super::context::SecondaryTabContext;
use super::profile::{
    SelectiveCopyItem, SelectiveCopyRecord, TabContextMode, UnifiedSharedRiskAck,
};
use crate::error::CoreError;
use crate::tab::TabId;
use crate::taint::TrustLevel;

/// Thread-safe registry managing per-tab [`SecondaryTabContext`] instances across active tabs.
///
/// # Examples
///
/// ```
/// use browser_core::{
///     SelectiveCopyItem, TabContextMode, TabContextRegistry, TabId, TrustLevel,
/// };
///
/// let registry = TabContextRegistry::new();
/// let tab = TabId(1);
/// let ctx = registry.ensure_tab_context(tab).expect("context created");
/// assert_eq!(ctx.mode(), TabContextMode::DualIsolated);
/// assert!(ctx.is_terminal_sandbox_required());
///
/// registry
///     .selective_copy_from_human(
///         tab,
///         TrustLevel::UserDirect,
///         SelectiveCopyItem::Setting {
///             key: "locale".to_owned(),
///             value: "en-US".to_owned(),
///         },
///     )
///     .expect("human copy succeeds");
/// ```
#[derive(Debug, Default)]
pub struct TabContextRegistry {
    contexts: RwLock<BTreeMap<TabId, SecondaryTabContext>>,
}

impl TabContextRegistry {
    /// Creates an empty [`TabContextRegistry`].
    #[must_use]
    pub fn new() -> Self {
        Self {
            contexts: RwLock::new(BTreeMap::new()),
        }
    }

    /// Ensures a [`SecondaryTabContext`] exists for `tab_id` (creating one in default
    /// [`TabContextMode::DualIsolated`] mode if absent) and returns a cloned snapshot.
    pub fn ensure_tab_context(&self, tab_id: TabId) -> Result<SecondaryTabContext, CoreError> {
        let mut guard = self
            .contexts
            .write()
            .map_err(|_| CoreError::ConfigError("tab context registry lock poisoned".to_owned()))?;
        let entry = guard
            .entry(tab_id)
            .or_insert_with(|| SecondaryTabContext::new(tab_id));
        Ok(entry.clone())
    }

    /// Returns a cloned snapshot of `tab_id`'s [`SecondaryTabContext`], or `Ok(None)` if not
    /// registered.
    pub fn get_tab_context(&self, tab_id: TabId) -> Result<Option<SecondaryTabContext>, CoreError> {
        let guard = self
            .contexts
            .read()
            .map_err(|_| CoreError::ConfigError("tab context registry lock poisoned".to_owned()))?;
        Ok(guard.get(&tab_id).cloned())
    }

    /// Removes `tab_id`'s context from the registry, returning `Ok(true)` if an entry existed.
    pub fn remove_tab_context(&self, tab_id: TabId) -> Result<bool, CoreError> {
        let mut guard = self
            .contexts
            .write()
            .map_err(|_| CoreError::ConfigError("tab context registry lock poisoned".to_owned()))?;
        Ok(guard.remove(&tab_id).is_some())
    }

    /// Returns the active [`TabContextMode`] for `tab_id`, or [`CoreError::TabNotFound`] if the
    /// tab is not registered.
    pub fn tab_mode(&self, tab_id: TabId) -> Result<TabContextMode, CoreError> {
        let guard = self
            .contexts
            .read()
            .map_err(|_| CoreError::ConfigError("tab context registry lock poisoned".to_owned()))?;
        guard
            .get(&tab_id)
            .map(SecondaryTabContext::mode)
            .ok_or(CoreError::TabNotFound(tab_id))
    }

    /// Returns a cloned snapshot of the agent settings for `tab_id`.
    pub fn view_agent_settings(
        &self,
        tab_id: TabId,
        viewer_trust: TrustLevel,
    ) -> Result<BTreeMap<String, String>, CoreError> {
        let guard = self
            .contexts
            .read()
            .map_err(|_| CoreError::ConfigError("tab context registry lock poisoned".to_owned()))?;
        let ctx = guard.get(&tab_id).ok_or(CoreError::TabNotFound(tab_id))?;
        ctx.view_agent_settings(viewer_trust)
    }

    /// Inserts or updates an isolated agent setting for `tab_id` (requires
    /// [`TrustLevel::UserDirect`]).
    pub fn set_agent_setting(
        &self,
        tab_id: TabId,
        editor_trust: TrustLevel,
        key: impl Into<String>,
        value: impl Into<String>,
    ) -> Result<(), CoreError> {
        let mut guard = self
            .contexts
            .write()
            .map_err(|_| CoreError::ConfigError("tab context registry lock poisoned".to_owned()))?;
        let ctx = guard
            .get_mut(&tab_id)
            .ok_or(CoreError::TabNotFound(tab_id))?;
        ctx.set_agent_setting(editor_trust, key, value)
    }

    /// Removes an isolated agent setting for `tab_id` (requires [`TrustLevel::UserDirect`]).
    pub fn remove_agent_setting(
        &self,
        tab_id: TabId,
        editor_trust: TrustLevel,
        key: &str,
    ) -> Result<Option<String>, CoreError> {
        let mut guard = self
            .contexts
            .write()
            .map_err(|_| CoreError::ConfigError("tab context registry lock poisoned".to_owned()))?;
        let ctx = guard
            .get_mut(&tab_id)
            .ok_or(CoreError::TabNotFound(tab_id))?;
        ctx.remove_agent_setting(editor_trust, key)
    }

    /// Selectively copies an item from Human -> Agent for `tab_id` (requires
    /// [`TrustLevel::UserDirect`]) and returns the redacted [`SelectiveCopyRecord`].
    pub fn selective_copy_from_human(
        &self,
        tab_id: TabId,
        actor_trust: TrustLevel,
        item: SelectiveCopyItem,
    ) -> Result<SelectiveCopyRecord, CoreError> {
        let mut guard = self
            .contexts
            .write()
            .map_err(|_| CoreError::ConfigError("tab context registry lock poisoned".to_owned()))?;
        let ctx = guard
            .get_mut(&tab_id)
            .ok_or(CoreError::TabNotFound(tab_id))?;
        ctx.selective_copy_from_human(actor_trust, item)
    }

    /// Opts `tab_id` into [`TabContextMode::UnifiedShared`] with explicit human risk
    /// acknowledgment (requires [`TrustLevel::UserDirect`]).
    pub fn opt_in_unified_shared(
        &self,
        tab_id: TabId,
        actor_trust: TrustLevel,
        risk_acknowledgment: impl Into<String>,
    ) -> Result<UnifiedSharedRiskAck, CoreError> {
        let mut guard = self
            .contexts
            .write()
            .map_err(|_| CoreError::ConfigError("tab context registry lock poisoned".to_owned()))?;
        let ctx = guard
            .get_mut(&tab_id)
            .ok_or(CoreError::TabNotFound(tab_id))?;
        ctx.opt_in_unified_shared(actor_trust, risk_acknowledgment)
    }

    /// Restores `tab_id` to [`TabContextMode::DualIsolated`].
    pub fn restore_dual_isolated(
        &self,
        tab_id: TabId,
        actor_trust: TrustLevel,
    ) -> Result<(), CoreError> {
        let mut guard = self
            .contexts
            .write()
            .map_err(|_| CoreError::ConfigError("tab context registry lock poisoned".to_owned()))?;
        let ctx = guard
            .get_mut(&tab_id)
            .ok_or(CoreError::TabNotFound(tab_id))?;
        ctx.restore_dual_isolated(actor_trust)
    }

    /// Returns a cloned snapshot of the redacted selective-copy audit log for `tab_id`.
    pub fn copy_audit_log(&self, tab_id: TabId) -> Result<Vec<SelectiveCopyRecord>, CoreError> {
        let guard = self
            .contexts
            .read()
            .map_err(|_| CoreError::ConfigError("tab context registry lock poisoned".to_owned()))?;
        let ctx = guard.get(&tab_id).ok_or(CoreError::TabNotFound(tab_id))?;
        Ok(ctx.copy_audit_log().to_vec())
    }

    /// Unconditionally returns `true`: agent terminal sandboxing is always required for every tab
    /// regardless of [`TabContextMode`].
    #[must_use]
    pub const fn is_terminal_sandbox_required(&self, _tab_id: TabId) -> bool {
        true
    }

    /// Unconditionally returns `true`: HITL approval before real-terminal promotion is always
    /// required for every tab regardless of [`TabContextMode`].
    #[must_use]
    pub const fn is_hitl_terminal_promotion_required(&self, _tab_id: TabId) -> bool {
        true
    }

    /// Always fails closed: disabling agent terminal sandboxing is unconditionally forbidden.
    pub fn disable_terminal_sandbox(
        &self,
        _tab_id: TabId,
        _actor_trust: TrustLevel,
    ) -> Result<(), CoreError> {
        Err(CoreError::TaintBlocked(
            "terminal sandboxing is an un-bypassable security invariant and cannot be disabled"
                .to_owned(),
        ))
    }

    /// Always fails closed: disabling the HITL gate before real-terminal promotion is
    /// unconditionally forbidden.
    pub fn disable_hitl_terminal_gate(
        &self,
        _tab_id: TabId,
        _actor_trust: TrustLevel,
    ) -> Result<(), CoreError> {
        Err(CoreError::TaintBlocked(
            "HITL terminal promotion gate is an un-bypassable security invariant and cannot be disabled"
                .to_owned(),
        ))
    }
}
