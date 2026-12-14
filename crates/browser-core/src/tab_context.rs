//! Per-tab dual/secondary browser context isolation (default ON).
//!
//! Each browser tab defaults to [`TabContextMode::DualIsolated`], giving autonomous agents an
//! isolated [`AgentContextProfile`] with dedicated storage, OAuth/cookie, and vault partitions
//! plus isolated agent settings. The human operator ([`TrustLevel::UserDirect`]) may inspect or
//! edit any tab's agent settings, selectively copy individual items from Human -> Agent with
//! redacted audit metadata, or explicitly opt a tab into [`TabContextMode::UnifiedShared`] at
//! their own risk by recording a [`UnifiedSharedRiskAck`].
//!
//! # Un-bypassable Security Boundary Invariant
//!
//! Even when a tab is explicitly opted into [`TabContextMode::UnifiedShared`], strict terminal
//! security boundaries—specifically the sandboxed agent terminal and the human-in-the-loop
//! (HITL) gate before real-terminal promotion—**always** remain enforced. Both
//! [`SecondaryTabContext::is_terminal_sandbox_required`] and
//! [`SecondaryTabContext::is_hitl_terminal_promotion_required`] unconditionally return `true`, and
//! any attempt to disable them fails closed with [`CoreError::TaintBlocked`].

use std::collections::BTreeMap;
use std::fmt;
use std::sync::RwLock;

use serde::{Deserialize, Serialize};

use crate::audit::{current_utc_timestamp_ms, redact_sensitive_text};
use crate::error::CoreError;
use crate::tab::{StoragePartitionId, TabId};
use crate::taint::TrustLevel;

/// Maximum permitted length for setting keys, partition labels, and risk acknowledgment notes.
const MAX_METADATA_FIELD_LEN: usize = 512;

/// Default maximum number of selective-copy audit records retained per tab context.
pub const DEFAULT_COPY_AUDIT_CAPACITY: usize = 256;

const fn always_true() -> bool {
    true
}

/// Isolation mode governing how an autonomous agent interacts with a tab's browser context.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TabContextMode {
    /// Default ON: agent operates in an isolated secondary browser context per tab with
    /// dedicated settings, storage, OAuth/cookie, and vault partitions.
    #[default]
    DualIsolated,
    /// Explicit human opt-in at the operator's own risk: shares the tab's browsing context
    /// with the agent while still strictly enforcing terminal sandboxing and HITL promotion gates.
    UnifiedShared,
}

/// Explicit risk acknowledgment recorded when a human opts a tab into
/// [`TabContextMode::UnifiedShared`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnifiedSharedRiskAck {
    /// Provenance trust level of the operator who accepted the risk (always
    /// [`TrustLevel::UserDirect`]).
    pub acknowledged_by: TrustLevel,
    /// Non-empty, redacted human risk acknowledgment note.
    pub acknowledgment_note: String,
    /// UTC timestamp in milliseconds when the risk acknowledgment was recorded.
    pub acknowledged_at_ms: u64,
}

/// Metadata-only reference to a cookie partition entry selectively copied from Human -> Agent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CopiedCookieEntry {
    /// Target cookie domain (e.g., `"api.example.com"`).
    pub domain: String,
    /// Cookie name (e.g., `"session_hint"`).
    pub name: String,
    /// Source or destination cookie partition identifier.
    pub partition_id: String,
}

/// Metadata-only reference to an OAuth handle selectively copied from Human -> Agent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CopiedOAuthHandle {
    /// OAuth provider slug (e.g., `"github"`).
    pub provider_id: String,
    /// Opaque handle identifier referencing the authorized OAuth client/token entry.
    pub handle_id: String,
    /// Approved OAuth scopes associated with this handle.
    pub scopes: Vec<String>,
}

/// Individual item that a human operator ([`TrustLevel::UserDirect`]) may selectively copy
/// from the human browser context into a tab's isolated agent context.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum SelectiveCopyItem {
    /// Copy a single key/value configuration setting into the agent profile.
    Setting {
        /// Setting key name.
        key: String,
        /// Setting value.
        value: String,
    },
    /// Copy a scoped cookie partition entry reference into the agent's cookie partition.
    CookiePartitionEntry {
        /// Cookie domain.
        domain: String,
        /// Cookie name.
        name: String,
        /// Cookie partition identifier.
        partition_id: String,
    },
    /// Copy an opaque OAuth handle reference into the agent's OAuth partition.
    OAuthHandleRef {
        /// OAuth provider identifier.
        provider_id: String,
        /// Opaque OAuth handle identifier.
        handle_id: String,
        /// Scopes permitted for this handle.
        scopes: Vec<String>,
    },
    /// Copy a single origin-scoped storage entry into the agent's storage partition.
    StorageEntry {
        /// Origin owning the storage entry (e.g., `"https://app.example.com"`).
        origin: String,
        /// Storage key name.
        key: String,
        /// Storage value.
        value: String,
    },
}

impl fmt::Debug for SelectiveCopyItem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Setting { key, value } => f
                .debug_struct("SelectiveCopyItem::Setting")
                .field("key", key)
                .field("value", &redact_sensitive_text(value))
                .finish(),
            Self::CookiePartitionEntry {
                domain,
                name,
                partition_id,
            } => f
                .debug_struct("SelectiveCopyItem::CookiePartitionEntry")
                .field("domain", domain)
                .field("name", name)
                .field("partition_id", partition_id)
                .finish(),
            Self::OAuthHandleRef {
                provider_id,
                handle_id: _,
                scopes,
            } => f
                .debug_struct("SelectiveCopyItem::OAuthHandleRef")
                .field("provider_id", provider_id)
                .field("handle_id", &"[REDACTED_HANDLE]")
                .field("scopes", scopes)
                .finish(),
            Self::StorageEntry { origin, key, .. } => f
                .debug_struct("SelectiveCopyItem::StorageEntry")
                .field("origin", origin)
                .field("key", key)
                .field("value", &"[REDACTED]")
                .finish(),
        }
    }
}

/// Redacted audit metadata recorded whenever a human selectively copies an item from
/// Human -> Agent for a tab.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SelectiveCopyRecord {
    /// Tab whose agent context received the copied item.
    pub tab_id: TabId,
    /// Canonical snake-case kind of the copied item.
    pub item_kind: String,
    /// Redacted summary describing the copied item without leaking raw secret values.
    pub redacted_summary: String,
    /// Provenance trust level of the actor who performed the copy (always
    /// [`TrustLevel::UserDirect`]).
    pub copied_by: TrustLevel,
    /// UTC timestamp in milliseconds when the copy occurred.
    pub copied_at_ms: u64,
}

/// Isolated per-tab agent context profile holding dedicated partition identifiers, isolated
/// settings, selectively copied references, and the un-bypassable terminal sandbox invariant.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentContextProfile {
    /// Isolated key/value settings specific to the agent context for this tab.
    pub settings: BTreeMap<String, String>,
    /// Dedicated OAuth and cookie partition identifier isolated from the human tab context.
    pub oauth_cookie_partition_id: String,
    /// Dedicated DOM/storage partition identifier isolated from the human tab context.
    pub storage_partition_id: StoragePartitionId,
    /// Dedicated secret/vault partition identifier isolated from the human tab context.
    pub vault_partition_id: String,
    /// Cookie partition entry references explicitly copied from Human -> Agent.
    #[serde(default)]
    pub copied_cookies: BTreeMap<String, CopiedCookieEntry>,
    /// OAuth handle references explicitly copied from Human -> Agent.
    #[serde(default)]
    pub copied_oauth_handles: BTreeMap<String, CopiedOAuthHandle>,
    /// Origin-scoped storage entries explicitly copied from Human -> Agent (keyed by
    /// `"{origin}::{key}"`).
    #[serde(default)]
    pub copied_storage_entries: BTreeMap<String, String>,
    /// Un-bypassable invariant: agent terminal sandboxing is always enforced.
    #[serde(default = "always_true")]
    terminal_sandbox_enforced: bool,
}

impl fmt::Debug for AgentContextProfile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AgentContextProfile")
            .field("settings_count", &self.settings.len())
            .field("oauth_cookie_partition_id", &self.oauth_cookie_partition_id)
            .field("storage_partition_id", &self.storage_partition_id)
            .field("vault_partition_id", &self.vault_partition_id)
            .field("copied_cookies_count", &self.copied_cookies.len())
            .field(
                "copied_oauth_handles_count",
                &self.copied_oauth_handles.len(),
            )
            .field(
                "copied_storage_entries_count",
                &self.copied_storage_entries.len(),
            )
            .field(
                "terminal_sandbox_enforced",
                &self.is_terminal_sandbox_required(),
            )
            .finish()
    }
}

impl AgentContextProfile {
    /// Creates a new isolated [`AgentContextProfile`] with deterministic per-tab partition IDs
    /// and `terminal_sandbox_enforced = true`.
    #[must_use]
    pub fn for_tab(tab_id: TabId) -> Self {
        Self {
            settings: BTreeMap::new(),
            oauth_cookie_partition_id: format!("agent-oauth-tab-{}", tab_id.0),
            storage_partition_id: StoragePartitionId(format!("agent-storage-tab-{}", tab_id.0)),
            vault_partition_id: format!("agent-vault-tab-{}", tab_id.0),
            copied_cookies: BTreeMap::new(),
            copied_oauth_handles: BTreeMap::new(),
            copied_storage_entries: BTreeMap::new(),
            terminal_sandbox_enforced: true,
        }
    }

    /// Unconditionally returns `true`: agent terminal sandboxing can never be disabled.
    #[must_use]
    pub const fn is_terminal_sandbox_required(&self) -> bool {
        let _ = self.terminal_sandbox_enforced;
        true
    }

    /// Unconditionally returns `true`: the HITL gate before real-terminal promotion can never be
    /// disabled.
    #[must_use]
    pub const fn is_hitl_terminal_promotion_required(&self) -> bool {
        true
    }
}

/// Per-tab dual/secondary browser context state combining isolation mode, optional
/// [`UnifiedSharedRiskAck`], isolated [`AgentContextProfile`], and redacted copy audit history.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecondaryTabContext {
    /// Tab identifier owning this dual context.
    pub tab_id: TabId,
    mode: TabContextMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    unified_risk_ack: Option<UnifiedSharedRiskAck>,
    agent_profile: AgentContextProfile,
    #[serde(default)]
    copy_audit_log: Vec<SelectiveCopyRecord>,
}

impl SecondaryTabContext {
    /// Creates a new [`SecondaryTabContext`] for `tab_id` in the default
    /// [`TabContextMode::DualIsolated`] mode.
    #[must_use]
    pub fn new(tab_id: TabId) -> Self {
        Self {
            tab_id,
            mode: TabContextMode::DualIsolated,
            unified_risk_ack: None,
            agent_profile: AgentContextProfile::for_tab(tab_id),
            copy_audit_log: Vec::new(),
        }
    }

    /// Returns the active [`TabContextMode`] for this tab.
    #[must_use]
    pub const fn mode(&self) -> TabContextMode {
        self.mode
    }

    /// Returns `true` when this tab is operating in [`TabContextMode::DualIsolated`].
    #[must_use]
    pub const fn is_dual_isolated(&self) -> bool {
        matches!(self.mode, TabContextMode::DualIsolated)
    }

    /// Returns the recorded [`UnifiedSharedRiskAck`], if the human opted this tab into
    /// [`TabContextMode::UnifiedShared`].
    #[must_use]
    pub const fn unified_risk_ack(&self) -> Option<&UnifiedSharedRiskAck> {
        self.unified_risk_ack.as_ref()
    }

    /// Returns a shared reference to the isolated [`AgentContextProfile`].
    #[must_use]
    pub const fn agent_profile(&self) -> &AgentContextProfile {
        &self.agent_profile
    }

    /// Returns the redacted selective-copy audit log for this tab.
    #[must_use]
    pub fn copy_audit_log(&self) -> &[SelectiveCopyRecord] {
        &self.copy_audit_log
    }

    /// Unconditionally returns `true` in both [`TabContextMode::DualIsolated`] and
    /// [`TabContextMode::UnifiedShared`] modes: agent terminal sandboxing can never be bypassed.
    #[must_use]
    pub const fn is_terminal_sandbox_required(&self) -> bool {
        self.agent_profile.is_terminal_sandbox_required()
    }

    /// Unconditionally returns `true` in both [`TabContextMode::DualIsolated`] and
    /// [`TabContextMode::UnifiedShared`] modes: HITL approval before real-terminal promotion can
    /// never be bypassed.
    #[must_use]
    pub const fn is_hitl_terminal_promotion_required(&self) -> bool {
        self.agent_profile.is_hitl_terminal_promotion_required()
    }

    /// Always fails closed: attempting to disable agent terminal sandboxing is unconditionally
    /// rejected regardless of mode or caller provenance.
    pub fn disable_terminal_sandbox(&mut self, _actor_trust: TrustLevel) -> Result<(), CoreError> {
        Err(CoreError::TaintBlocked(
            "terminal sandboxing is an un-bypassable security invariant and cannot be disabled"
                .to_owned(),
        ))
    }

    /// Always fails closed: attempting to disable the HITL gate before real-terminal promotion is
    /// unconditionally rejected regardless of mode or caller provenance.
    pub fn disable_hitl_terminal_gate(
        &mut self,
        _actor_trust: TrustLevel,
    ) -> Result<(), CoreError> {
        Err(CoreError::TaintBlocked(
            "HITL terminal promotion gate is an un-bypassable security invariant and cannot be disabled"
                .to_owned(),
        ))
    }

    /// Opts this tab into [`TabContextMode::UnifiedShared`] at the human operator's own risk.
    ///
    /// Strictly requires [`TrustLevel::UserDirect`] provenance and a non-empty risk
    /// acknowledgment note. Terminal sandboxing and HITL real-terminal promotion gates remain
    /// unconditionally enforced.
    pub fn opt_in_unified_shared(
        &mut self,
        actor_trust: TrustLevel,
        risk_acknowledgment: impl Into<String>,
    ) -> Result<UnifiedSharedRiskAck, CoreError> {
        require_user_direct(actor_trust, "opt tab into UnifiedShared context mode")?;

        let raw_note = risk_acknowledgment.into();
        let clean_note = validate_non_empty_field("risk_acknowledgment", &raw_note)?;
        let ack = UnifiedSharedRiskAck {
            acknowledged_by: TrustLevel::UserDirect,
            acknowledgment_note: redact_sensitive_text(&clean_note),
            acknowledged_at_ms: current_utc_timestamp_ms(),
        };

        self.mode = TabContextMode::UnifiedShared;
        self.unified_risk_ack = Some(ack.clone());
        self.agent_profile.terminal_sandbox_enforced = true;
        Ok(ack)
    }

    /// Restores this tab to [`TabContextMode::DualIsolated`] and clears any prior
    /// [`UnifiedSharedRiskAck`].
    ///
    /// Permits [`TrustLevel::UserDirect`] or [`TrustLevel::TrustedSystem`] (fails closed for
    /// [`TrustLevel::UntrustedWebContent`] and [`TrustLevel::ExternalToolOutput`]).
    pub fn restore_dual_isolated(&mut self, actor_trust: TrustLevel) -> Result<(), CoreError> {
        if !matches!(
            actor_trust,
            TrustLevel::UserDirect | TrustLevel::TrustedSystem
        ) {
            return Err(CoreError::TaintBlocked(
                "only direct human user or trusted system may change tab context isolation mode"
                    .to_owned(),
            ));
        }
        self.mode = TabContextMode::DualIsolated;
        self.unified_risk_ack = None;
        self.agent_profile.terminal_sandbox_enforced = true;
        Ok(())
    }

    /// Returns a cloned snapshot of the tab's isolated agent settings for human or system
    /// inspection. Fails closed for [`TrustLevel::UntrustedWebContent`] and
    /// [`TrustLevel::ExternalToolOutput`].
    pub fn view_agent_settings(
        &self,
        viewer_trust: TrustLevel,
    ) -> Result<BTreeMap<String, String>, CoreError> {
        if !matches!(
            viewer_trust,
            TrustLevel::UserDirect | TrustLevel::TrustedSystem
        ) {
            return Err(CoreError::TaintBlocked(
                "only direct human user or trusted system may inspect agent tab settings"
                    .to_owned(),
            ));
        }
        Ok(self.agent_profile.settings.clone())
    }

    /// Inserts or updates a single isolated agent setting for this tab.
    ///
    /// Strictly requires [`TrustLevel::UserDirect`].
    pub fn set_agent_setting(
        &mut self,
        editor_trust: TrustLevel,
        key: impl Into<String>,
        value: impl Into<String>,
    ) -> Result<(), CoreError> {
        require_user_direct(editor_trust, "edit agent tab settings")?;
        let key_clean = validate_non_empty_field("setting key", &key.into())?;
        let val_raw = value.into();
        if val_raw.chars().any(char::is_control) {
            return Err(CoreError::ConfigError(
                "setting value must not contain control characters".to_owned(),
            ));
        }
        self.agent_profile.settings.insert(key_clean, val_raw);
        Ok(())
    }

    /// Removes a single isolated agent setting by key, returning the previous value if present.
    ///
    /// Strictly requires [`TrustLevel::UserDirect`].
    pub fn remove_agent_setting(
        &mut self,
        editor_trust: TrustLevel,
        key: &str,
    ) -> Result<Option<String>, CoreError> {
        require_user_direct(editor_trust, "remove agent tab settings")?;
        let key_clean = validate_non_empty_field("setting key", key)?;
        Ok(self.agent_profile.settings.remove(&key_clean))
    }

    /// Selectively copies a single item from the human browser context into this tab's isolated
    /// [`AgentContextProfile`], recording redacted audit metadata.
    ///
    /// Strictly requires [`TrustLevel::UserDirect`]; fails closed for
    /// [`TrustLevel::UntrustedWebContent`], [`TrustLevel::ExternalToolOutput`], and
    /// [`TrustLevel::TrustedSystem`].
    pub fn selective_copy_from_human(
        &mut self,
        actor_trust: TrustLevel,
        item: SelectiveCopyItem,
    ) -> Result<SelectiveCopyRecord, CoreError> {
        require_user_direct(
            actor_trust,
            "selectively copy items from Human to Agent tab context",
        )?;

        let (item_kind, raw_summary) = match item {
            SelectiveCopyItem::Setting { key, value } => {
                let key_clean = validate_non_empty_field("setting key", &key)?;
                if value.chars().any(char::is_control) {
                    return Err(CoreError::ConfigError(
                        "setting value must not contain control characters".to_owned(),
                    ));
                }
                self.agent_profile
                    .settings
                    .insert(key_clean.clone(), value.clone());
                (
                    "setting",
                    format!(
                        "copied setting '{key_clean}'={}",
                        redact_sensitive_text(&value)
                    ),
                )
            }
            SelectiveCopyItem::CookiePartitionEntry {
                domain,
                name,
                partition_id,
            } => {
                let domain_clean = validate_non_empty_field("cookie domain", &domain)?;
                let name_clean = validate_non_empty_field("cookie name", &name)?;
                let partition_clean =
                    validate_non_empty_field("cookie partition_id", &partition_id)?;
                let composite_key = format!("{domain_clean}::{name_clean}");
                self.agent_profile.copied_cookies.insert(
                    composite_key,
                    CopiedCookieEntry {
                        domain: domain_clean.clone(),
                        name: name_clean.clone(),
                        partition_id: partition_clean.clone(),
                    },
                );
                (
                    "cookie_partition_entry",
                    format!(
                        "copied cookie '{name_clean}' for domain '{domain_clean}' (partition '{partition_clean}')"
                    ),
                )
            }
            SelectiveCopyItem::OAuthHandleRef {
                provider_id,
                handle_id,
                scopes,
            } => {
                let provider_clean = validate_non_empty_field("oauth provider_id", &provider_id)?;
                let handle_clean = validate_non_empty_field("oauth handle_id", &handle_id)?;
                let mut clean_scopes = Vec::with_capacity(scopes.len());
                for scope in scopes {
                    clean_scopes.push(validate_non_empty_field("oauth scope", &scope)?);
                }
                let scope_count = clean_scopes.len();
                self.agent_profile.copied_oauth_handles.insert(
                    provider_clean.clone(),
                    CopiedOAuthHandle {
                        provider_id: provider_clean.clone(),
                        handle_id: handle_clean,
                        scopes: clean_scopes,
                    },
                );
                (
                    "oauth_handle_ref",
                    format!(
                        "copied OAuth handle reference for provider '{provider_clean}' ({scope_count} scopes, handle=[REDACTED])"
                    ),
                )
            }
            SelectiveCopyItem::StorageEntry { origin, key, value } => {
                let origin_clean = validate_non_empty_field("storage origin", &origin)?;
                let key_clean = validate_non_empty_field("storage key", &key)?;
                if value.chars().any(char::is_control) {
                    return Err(CoreError::ConfigError(
                        "storage value must not contain control characters".to_owned(),
                    ));
                }
                let composite_key = format!("{origin_clean}::{key_clean}");
                self.agent_profile
                    .copied_storage_entries
                    .insert(composite_key, value);
                (
                    "storage_entry",
                    format!(
                        "copied storage entry '{key_clean}' for origin '{origin_clean}' (value=[REDACTED])"
                    ),
                )
            }
        };

        let record = SelectiveCopyRecord {
            tab_id: self.tab_id,
            item_kind: item_kind.to_owned(),
            redacted_summary: redact_sensitive_text(&raw_summary),
            copied_by: TrustLevel::UserDirect,
            copied_at_ms: current_utc_timestamp_ms(),
        };

        if self.copy_audit_log.len() >= DEFAULT_COPY_AUDIT_CAPACITY {
            self.copy_audit_log.remove(0);
        }
        self.copy_audit_log.push(record.clone());
        Ok(record)
    }
}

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

fn require_user_direct(actor_trust: TrustLevel, action_desc: &str) -> Result<(), CoreError> {
    if actor_trust != TrustLevel::UserDirect {
        return Err(CoreError::TaintBlocked(format!(
            "only direct human user (UserDirect) may {action_desc}"
        )));
    }
    Ok(())
}

fn validate_non_empty_field(field_name: &str, raw: &str) -> Result<String, CoreError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(CoreError::ConfigError(format!(
            "{field_name} must not be empty"
        )));
    }
    if trimmed.len() > MAX_METADATA_FIELD_LEN {
        return Err(CoreError::ConfigError(format!(
            "{field_name} exceeds maximum length of {MAX_METADATA_FIELD_LEN} bytes"
        )));
    }
    if trimmed.chars().any(char::is_control) {
        return Err(CoreError::ConfigError(format!(
            "{field_name} must not contain control characters"
        )));
    }
    Ok(trimmed.to_owned())
}
