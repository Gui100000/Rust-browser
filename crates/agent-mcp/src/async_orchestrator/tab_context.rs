use browser_core::{
    ActionRiskLevel, ActorIdentity, AuthorizationRequest, ControlMode, CoreError,
    HumanAuthorizationResponse, PreAuthorizationDecision, PreAuthorizationGrant,
    PreAuthorizationScope, SelectiveCopyItem, SelectiveCopyRecord, TabContextMode,
    TabContextRegistry, TabId, TrustLevel, UnifiedSharedRiskAck, redact_sensitive_text,
};
use web_engine::WebEngineFactory;

use crate::governance_core::{
    TabContextInspection, apply_human_authorization_response_inner, inspect_tab_context_inner,
    map_tab_context_error, opt_in_unified_shared_inner, record_mcp_action_log,
    restore_dual_isolated_inner, selective_copy_human_to_agent_inner,
};
use crate::protocol::AgentError;

use super::AsyncSharedStateOrchestrator;

impl<F: WebEngineFactory> AsyncSharedStateOrchestrator<F> {
    /// Returns a shared reference to the per-tab [`TabContextRegistry`].
    #[must_use]
    pub const fn tab_context_registry(&self) -> &TabContextRegistry {
        &self.services.tab_context_registry
    }

    /// Returns the active [`TabContextMode`] for `tab_id` (defaults to
    /// [`TabContextMode::DualIsolated`]).
    ///
    /// # Errors
    /// Returns [`AgentError::Core`] with [`CoreError::TabNotFound`] if `tab_id` is not registered.
    pub fn tab_context_mode(&self, tab_id: TabId) -> Result<TabContextMode, AgentError> {
        if !self.read_registry().tabs.contains_key(&tab_id) {
            return Err(AgentError::Core(CoreError::TabNotFound(tab_id)));
        }
        self.services
            .tab_context_registry
            .tab_mode(tab_id)
            .map_err(map_tab_context_error)
    }

    /// Returns a metadata-only, redacted [`TabContextInspection`] snapshot for `tab_id` without
    /// exposing raw secrets.
    ///
    /// # Errors
    /// Returns [`AgentError::Core`] with [`CoreError::TabNotFound`] if `tab_id` is not registered.
    pub fn inspect_tab_context(&self, tab_id: TabId) -> Result<TabContextInspection, AgentError> {
        if !self.read_registry().tabs.contains_key(&tab_id) {
            return Err(AgentError::Core(CoreError::TabNotFound(tab_id)));
        }
        inspect_tab_context_inner(&self.services, tab_id)
    }

    /// Switches `tab_id` to [`TabContextMode::UnifiedShared`] with an explicit
    /// [`UnifiedSharedRiskAck`].
    ///
    /// Strictly requires [`TrustLevel::UserDirect`]; fails closed with
    /// [`AgentError::TaintDenied`] for [`TrustLevel::UntrustedWebContent`],
    /// [`TrustLevel::ExternalToolOutput`], [`TrustLevel::TrustedSystem`], or AI agents attempting
    /// self-escalation. Records a redacted, non-pausable audit entry.
    pub fn opt_in_unified_shared_context(
        &self,
        tab_id: TabId,
        actor: ActorIdentity,
        actor_trust: TrustLevel,
        risk_acknowledgment: impl AsRef<str>,
    ) -> Result<UnifiedSharedRiskAck, AgentError> {
        if !self.read_registry().tabs.contains_key(&tab_id) {
            return Err(AgentError::Core(CoreError::TabNotFound(tab_id)));
        }
        opt_in_unified_shared_inner(
            &self.services,
            tab_id,
            &actor,
            actor_trust,
            None,
            risk_acknowledgment.as_ref(),
        )
    }

    /// Reverts `tab_id` back to [`TabContextMode::DualIsolated`] and clears any prior
    /// [`UnifiedSharedRiskAck`]. Records a redacted, non-pausable audit entry.
    pub fn restore_dual_isolated_context(
        &self,
        tab_id: TabId,
        actor: ActorIdentity,
        actor_trust: TrustLevel,
    ) -> Result<(), AgentError> {
        if !self.read_registry().tabs.contains_key(&tab_id) {
            return Err(AgentError::Core(CoreError::TabNotFound(tab_id)));
        }
        restore_dual_isolated_inner(&self.services, tab_id, &actor, actor_trust, None)
    }

    /// Selectively copies a single [`SelectiveCopyItem`] from Human -> Agent for `tab_id`
    /// (strictly requires [`TrustLevel::UserDirect`]) and records a redacted, non-pausable audit
    /// entry.
    pub fn selective_copy_human_to_agent(
        &self,
        tab_id: TabId,
        actor: ActorIdentity,
        actor_trust: TrustLevel,
        item: SelectiveCopyItem,
    ) -> Result<SelectiveCopyRecord, AgentError> {
        if !self.read_registry().tabs.contains_key(&tab_id) {
            return Err(AgentError::Core(CoreError::TabNotFound(tab_id)));
        }
        selective_copy_human_to_agent_inner(&self.services, tab_id, &actor, actor_trust, None, item)
    }

    /// Unconditionally returns `true`: agent terminal sandboxing is always required for every tab
    /// regardless of [`TabContextMode`].
    #[must_use]
    pub const fn is_terminal_sandbox_required(&self, tab_id: TabId) -> bool {
        self.services
            .tab_context_registry
            .is_terminal_sandbox_required(tab_id)
    }

    /// Unconditionally returns `true`: HITL approval before real-terminal promotion is always
    /// required for every tab regardless of [`TabContextMode`].
    #[must_use]
    pub const fn is_hitl_terminal_promotion_required(&self, tab_id: TabId) -> bool {
        self.services
            .tab_context_registry
            .is_hitl_terminal_promotion_required(tab_id)
    }

    /// Evaluates a bidirectional [`AuthorizationRequest`] (validating and sanitizing any attached
    /// `agent_message` <= 1,000 chars) against the orchestrator's [`browser_core::PreAuthorizationStore`]
    /// and records redacted audit metadata if `agent_message` is present.
    pub fn evaluate_authorization_request(
        &self,
        request: &AuthorizationRequest,
    ) -> Result<PreAuthorizationDecision, AgentError> {
        let decision = self
            .services
            .pre_auth_store
            .evaluate_request(request)
            .map_err(map_tab_context_error)?;
        if let Some(msg) = request.agent_message()
            && !msg.is_empty()
        {
            let redacted = redact_sensitive_text(msg);
            record_mcp_action_log(
                &self.services.action_log,
                &ActorIdentity::AutonomousAgent {
                    agent_id: request.actor.clone().unwrap_or_else(|| "agent".to_owned()),
                },
                ControlMode::AutonomousAgent,
                request.source_trust,
                self.active_tab_id(),
                "pre_auth_check",
                Some(&request.origin),
                format!(
                    "authorization request for {}::{} (agent_message={redacted})",
                    request.origin, request.action_kind
                ),
                None,
                None,
            );
        }
        Ok(decision)
    }

    /// Applies a [`HumanAuthorizationResponse`] (any of the 5
    /// [`browser_core::HumanAuthorizationDecision`] variants plus optional sanitized
    /// `human_message` <= 1,000 chars) for `scope`, recording redacted audit and action-log
    /// entries.
    pub fn apply_human_authorization_response(
        &self,
        approver_trust: TrustLevel,
        scope: PreAuthorizationScope,
        max_risk_level: ActionRiskLevel,
        human_rationale: impl AsRef<str>,
        response: &HumanAuthorizationResponse,
    ) -> Result<Option<PreAuthorizationGrant>, AgentError> {
        apply_human_authorization_response_inner(
            &self.services,
            self.active_tab_id(),
            &ActorIdentity::Human,
            approver_trust,
            None,
            scope,
            max_risk_level,
            human_rationale.as_ref(),
            response,
        )
    }
}
