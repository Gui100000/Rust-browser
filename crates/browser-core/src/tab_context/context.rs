//! Per-tab [`SecondaryTabContext`] state machine and selective-copy policy enforcement.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use super::profile::{
    AgentContextProfile, CopiedCookieEntry, CopiedOAuthHandle, SelectiveCopyItem,
    SelectiveCopyRecord, TabContextMode, UnifiedSharedRiskAck,
};
use crate::audit::{current_utc_timestamp_ms, redact_sensitive_text};
use crate::error::CoreError;
use crate::tab::TabId;
use crate::taint::TrustLevel;

/// Maximum permitted length for setting keys, partition labels, and risk acknowledgment notes.
const MAX_METADATA_FIELD_LEN: usize = 512;

/// Default maximum number of selective-copy audit records retained per tab context.
pub const DEFAULT_COPY_AUDIT_CAPACITY: usize = 256;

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
