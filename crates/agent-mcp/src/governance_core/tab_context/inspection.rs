use std::collections::BTreeMap;

use browser_core::{
    CoreError, SecondaryTabContext, SelectiveCopyRecord, StoragePartitionId, TabContextMode, TabId,
    UnifiedSharedRiskAck, redact_sensitive_text, sanitize_auth_message,
};
use serde::{Deserialize, Serialize};

use crate::protocol::AgentError;

use super::super::GovernanceServices;

/// Metadata-only, redacted inspection snapshot of a tab's [`SecondaryTabContext`].
///
/// Never exposes raw secrets, OAuth handle values, or unredacted storage payloads.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TabContextInspection {
    /// Tab identifier owning this dual context.
    pub tab_id: TabId,
    /// Active [`TabContextMode`] (`DualIsolated` by default).
    pub mode: TabContextMode,
    /// Convenience flag indicating whether `mode == TabContextMode::DualIsolated`.
    pub is_dual_isolated: bool,
    /// Recorded human risk acknowledgment when opted into [`TabContextMode::UnifiedShared`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unified_risk_ack: Option<UnifiedSharedRiskAck>,
    /// Dedicated OAuth/cookie partition identifier for the tab's agent context.
    pub oauth_cookie_partition_id: String,
    /// Dedicated DOM/storage partition identifier for the tab's agent context.
    pub storage_partition_id: StoragePartitionId,
    /// Dedicated secret/vault partition identifier for the tab's agent context.
    pub vault_partition_id: String,
    /// Redacted view of isolated agent settings (every value passed through secret redaction).
    pub redacted_settings: BTreeMap<String, String>,
    /// Number of cookie partition entry references selectively copied from Human -> Agent.
    pub copied_cookies_count: usize,
    /// Number of OAuth handle references selectively copied from Human -> Agent.
    pub copied_oauth_handles_count: usize,
    /// Number of origin-scoped storage entries selectively copied from Human -> Agent.
    pub copied_storage_entries_count: usize,
    /// Redacted Human -> Agent selective-copy audit trail for this tab.
    pub copy_audit_log: Vec<SelectiveCopyRecord>,
    /// Un-bypassable security invariant: agent terminal sandboxing is always required (`true`).
    pub terminal_sandbox_required: bool,
    /// Un-bypassable security invariant: HITL gate before real-terminal promotion is always
    /// required (`true`).
    pub hitl_terminal_promotion_required: bool,
    /// Always `false`: inspection responses never expose raw secret values.
    pub secret_exposed: bool,
}

impl TabContextInspection {
    /// Projects a [`SecondaryTabContext`] into a redacted, metadata-only [`TabContextInspection`].
    #[must_use]
    pub fn from_context(ctx: &SecondaryTabContext) -> Self {
        let profile = ctx.agent_profile();
        let redacted_settings = profile
            .settings
            .iter()
            .map(|(k, v)| (k.clone(), redact_sensitive_text(v)))
            .collect();
        Self {
            tab_id: ctx.tab_id,
            mode: ctx.mode(),
            is_dual_isolated: ctx.is_dual_isolated(),
            unified_risk_ack: ctx.unified_risk_ack().cloned(),
            oauth_cookie_partition_id: profile.oauth_cookie_partition_id.clone(),
            storage_partition_id: profile.storage_partition_id.clone(),
            vault_partition_id: profile.vault_partition_id.clone(),
            redacted_settings,
            copied_cookies_count: profile.copied_cookies.len(),
            copied_oauth_handles_count: profile.copied_oauth_handles.len(),
            copied_storage_entries_count: profile.copied_storage_entries.len(),
            copy_audit_log: ctx.copy_audit_log().to_vec(),
            terminal_sandbox_required: ctx.is_terminal_sandbox_required(),
            hitl_terminal_promotion_required: ctx.is_hitl_terminal_promotion_required(),
            secret_exposed: false,
        }
    }
}

pub(crate) fn map_tab_context_error(err: CoreError) -> AgentError {
    match err {
        CoreError::TaintBlocked(reason) => AgentError::TaintDenied(reason),
        other => AgentError::Core(other),
    }
}

pub(crate) fn parse_optional_auth_message_arg(
    arguments: &serde_json::Value,
    key: &str,
) -> Result<Option<String>, AgentError> {
    match arguments.get(key) {
        None | Some(serde_json::Value::Null) => Ok(None),
        Some(val) => {
            let raw = val
                .as_str()
                .ok_or_else(|| AgentError::Protocol(format!("`{key}` must be a string")))?;
            sanitize_auth_message(raw)
                .map(Some)
                .map_err(AgentError::Core)
        }
    }
}

pub(crate) fn inspect_tab_context_inner(
    services: &GovernanceServices,
    tab_id: TabId,
) -> Result<TabContextInspection, AgentError> {
    let ctx = services
        .tab_context_registry
        .get_tab_context(tab_id)
        .map_err(map_tab_context_error)?
        .ok_or(AgentError::Core(CoreError::TabNotFound(tab_id)))?;
    Ok(TabContextInspection::from_context(&ctx))
}
