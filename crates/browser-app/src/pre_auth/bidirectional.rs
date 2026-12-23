//! Bidirectional Agent <-> Human authorization requests, handoff safety prompt surfacing, and
//! scope/risk-checked message resolution for [`BrowserApp`].

use agent_mcp::{AgentError, McpServerInterface};
use browser_core::authorization::{
    ActionRiskLevel, AuthorizationRequest, PreAuthorizationDecision, PreAuthorizationScope,
};
use browser_core::{
    ActorIdentity, AuditEventKind, AuditOutcome, AuditRecord, CoreError, HandoffState, TabManager,
    TabState, TrustLevel, redact_sensitive_text,
};
use browser_ui::UiShell;
use browser_ui::safety_prompt::{
    PreAuthDecisionCommand, PreAuthDecisionWithMessage, SafetyPromptModel,
};

use super::{PendingPreAuthRequest, PreAuthRequest, PreAuthWithMessageResolutionOutcome};
use crate::BrowserApp;

impl BrowserApp {
    /// Evaluates a bidirectional [`AuthorizationRequest`] (carrying an optional 1,000-char
    /// `agent_message`) through [`agent_mcp::SharedStateOrchestrator::evaluate_authorization_request`].
    ///
    /// When [`PreAuthorizationDecision::RequiresHumanApproval`] is returned, opens a
    /// [`SafetyPromptModel`] populated with the sanitized `agent_message` and retains pending
    /// context for [`Self::handle_pre_auth_decision_with_message`].
    ///
    /// # Errors
    /// Returns [`AgentError`] if authorization evaluation or `agent_message` validation fails.
    pub fn evaluate_authorization_request(
        &mut self,
        request: &AuthorizationRequest,
        action_summary: impl Into<String>,
        taint_source: Option<String>,
        allow_times_count: u32,
    ) -> Result<PreAuthorizationDecision, AgentError> {
        let mut scoped_request = request.clone();
        if scoped_request.session_id.is_none() {
            scoped_request.session_id = Some(self.tabs.session_id().0.clone());
        }
        let decision = self
            .orchestrator
            .evaluate_authorization_request(&scoped_request)?;

        if let PreAuthorizationDecision::RequiresHumanApproval { assessment } = &decision {
            let summary = action_summary.into();
            let prompt = SafetyPromptModel::from_pre_authorization_with_agent_message(
                assessment,
                summary.clone(),
                taint_source.clone(),
                allow_times_count,
                scoped_request.agent_message(),
            )
            .map_err(AgentError::Core)?;
            let mut pre_auth_req = PreAuthRequest::new(
                scoped_request.origin.clone(),
                scoped_request.action_kind.clone(),
                scoped_request.sensitivity,
                scoped_request.source_trust,
                summary,
            )
            .with_allow_times_count(allow_times_count);
            if let Some(actor) = scoped_request.actor.clone() {
                pre_auth_req = pre_auth_req.with_actor(actor);
            }
            if let Some(taint) = taint_source {
                pre_auth_req = pre_auth_req.with_taint_source(taint);
            }
            pre_auth_req.agent_message = scoped_request.agent_message.clone();
            self.pending_pre_auth = Some(PendingPreAuthRequest {
                request: pre_auth_req,
                assessment: assessment.clone(),
            });
            self.ui.open_safety_prompt(prompt);
        }

        self.sync_action_log_viewer();
        Ok(decision)
    }

    /// Opens a [`SafetyPromptModel`] in [`browser_ui::HeadlessUiShell`] for the active tab's
    /// pending [`agent_mcp::HandoffTicket`] (or pending MCP elicitation), surfacing any incoming
    /// sanitized `agent_message` (up to 1,000 chars) onto the safety prompt.
    ///
    /// Returns `None` if no active handoff ticket or pending elicitation exists.
    pub fn open_handoff_safety_prompt_for_active_tab(&mut self) -> Option<&SafetyPromptModel> {
        let active_tab_id = self.tabs.active_tab().map(|tab| tab.id);
        let (reason, agent_message) = active_tab_id
            .and_then(|tab_id| self.orchestrator.active_handoff_ticket(tab_id))
            .map(|ticket| (ticket.reason, ticket.agent_message.clone()))
            .or_else(|| {
                self.orchestrator
                    .pending_elicitation()
                    .map(|req| (req.reason, req.agent_message.clone()))
            })?;

        let mut prompt = SafetyPromptModel::from_handoff_reason(reason);
        let _ = prompt.set_agent_message(agent_message.as_deref());
        self.ui.open_safety_prompt(prompt);
        self.ui.active_safety_prompt()
    }

    /// Resolves a pending pre-authorization prompt and/or an active
    /// [`HandoffState::WaitingForHuman`] pause with a [`PreAuthDecisionWithMessage`] covering all
    /// 5 decision variants (`AllowOnce`, `AllowTimes`, `AllowForSession`, `AllowPermanently`,
    /// `Deny`) plus an optional sanitized 1,000-char **Human -> Agent** message.
    ///
    /// Strictly enforces [`TrustLevel::UserDirect`]: any non-human caller fails closed with
    /// [`AgentError::TaintDenied`].
    ///
    /// # Errors
    /// - Returns [`AgentError::TaintDenied`] if `approver_trust != TrustLevel::UserDirect`.
    /// - Returns [`AgentError::Core`] if message validation fails or neither a pre-authorization
    ///   prompt nor a human handoff is pending.
    pub fn handle_pre_auth_decision_with_message(
        &mut self,
        payload: PreAuthDecisionWithMessage,
        approver_trust: TrustLevel,
        human_rationale: &str,
    ) -> Result<PreAuthWithMessageResolutionOutcome, AgentError> {
        self.resolve_pre_auth_decision_with_message_inner(
            payload,
            approver_trust,
            None,
            human_rationale,
        )
    }

    /// Resolves a pending pre-authorization prompt and/or an active
    /// [`HandoffState::WaitingForHuman`] pause with a [`PreAuthDecisionWithMessage`] after
    /// verifying that any active pending pre-authorization request matches `expected_origin`,
    /// `expected_action_kind`, and `max_risk_level`.
    ///
    /// - Enforces [`TrustLevel::UserDirect`] provenance first.
    /// - Enforces ASCII case-insensitive equality on `origin` and `action_kind` and requires
    ///   `pending.assessment.level <= max_risk_level`.
    /// - Fails closed with [`AgentError::Core`] (`CoreError::ConfigError`) and records a redacted
    ///   audit entry when any scope or risk mismatch is detected, leaving `pending_pre_auth`
    ///   intact and minting zero grants.
    ///
    /// # Errors
    /// - Returns [`AgentError::TaintDenied`] if `approver_trust != TrustLevel::UserDirect`.
    /// - Returns [`AgentError::Core`] if message validation fails, neither a pre-authorization
    ///   prompt nor a human handoff is pending, or the pending prompt mismatches the expected
    ///   scope or risk cap.
    pub fn handle_pre_auth_decision_with_message_checked(
        &mut self,
        payload: PreAuthDecisionWithMessage,
        approver_trust: TrustLevel,
        expected_origin: &str,
        expected_action_kind: &str,
        max_risk_level: ActionRiskLevel,
        human_rationale: &str,
    ) -> Result<PreAuthWithMessageResolutionOutcome, AgentError> {
        self.resolve_pre_auth_decision_with_message_inner(
            payload,
            approver_trust,
            Some((expected_origin, expected_action_kind, max_risk_level)),
            human_rationale,
        )
    }

    fn resolve_pre_auth_decision_with_message_inner(
        &mut self,
        payload: PreAuthDecisionWithMessage,
        approver_trust: TrustLevel,
        expected_scope: Option<(&str, &str, ActionRiskLevel)>,
        human_rationale: &str,
    ) -> Result<PreAuthWithMessageResolutionOutcome, AgentError> {
        if approver_trust != TrustLevel::UserDirect {
            let reason = "only direct local human users (TrustLevel::UserDirect) may resolve authorization prompts with messages".to_owned();
            let mut audit = AuditRecord::new(
                self.actor_for_trust(approver_trust),
                approver_trust,
                AuditEventKind::SensitiveAction,
                AuditOutcome::Denied {
                    reason: reason.clone(),
                },
                format!("pre_auth_with_message resolution blocked: trust={approver_trust:?}"),
            );
            if let Some(tab_id) = self.tabs.active_tab().map(|tab| tab.id) {
                audit = audit.with_tab_id(tab_id);
            }
            self.orchestrator.audit_sink().record(audit);
            return Err(AgentError::TaintDenied(reason));
        }

        let session_id = self.tabs.session_id().0.clone();
        let response = payload
            .to_human_authorization_response(session_id)
            .map_err(AgentError::Core)?;
        let effective_rationale = if human_rationale.trim().is_empty() {
            response
                .human_message
                .as_deref()
                .filter(|msg| !msg.trim().is_empty())
                .unwrap_or(match payload.decision {
                    PreAuthDecisionCommand::Deny => "Denied by human operator",
                    _ => "Approved by human operator",
                })
        } else {
            human_rationale
        };

        let pending = self.pending_pre_auth.clone();
        let in_handoff = matches!(
            self.orchestrator.handoff().state(),
            HandoffState::WaitingForHuman { .. }
        );
        if pending.is_none() && !in_handoff {
            return Err(AgentError::Core(CoreError::ConfigError(
                "no active pre-authorization prompt or human handoff is pending".to_owned(),
            )));
        }

        if let (Some(pending_req), Some((expected_origin, expected_action_kind, max_risk_level))) =
            (pending.as_ref(), expected_scope)
        {
            let caller_origin = expected_origin.trim();
            let caller_action = expected_action_kind.trim();
            let pending_origin = pending_req.request.origin.trim();
            let pending_action = pending_req.request.action_kind.trim();
            let origin_matches =
                !caller_origin.is_empty() && pending_origin.eq_ignore_ascii_case(caller_origin);
            let action_matches =
                !caller_action.is_empty() && pending_action.eq_ignore_ascii_case(caller_action);
            let risk_allowed = pending_req.assessment.level <= max_risk_level;
            if !origin_matches || !action_matches || !risk_allowed {
                let redacted_expected_origin = redact_sensitive_text(caller_origin);
                let redacted_expected_action = redact_sensitive_text(caller_action);
                let redacted_pending_origin = redact_sensitive_text(pending_origin);
                let redacted_pending_action = redact_sensitive_text(pending_action);
                let reason = format!(
                    "pending pre-authorization scope or risk mismatch (expected origin={redacted_expected_origin} action={redacted_expected_action} max_risk={max_risk_level}, pending origin={redacted_pending_origin} action={redacted_pending_action} risk={})",
                    pending_req.assessment.level
                );
                let mut audit = AuditRecord::new(
                    ActorIdentity::Human,
                    TrustLevel::UserDirect,
                    AuditEventKind::SensitiveAction,
                    AuditOutcome::Denied {
                        reason: reason.clone(),
                    },
                    format!("pre_auth scope/risk verification blocked: {reason}"),
                );
                if let Some(tab_id) = self.tabs.active_tab().map(|tab| tab.id) {
                    audit = audit.with_tab_id(tab_id);
                }
                self.orchestrator.audit_sink().record(audit);
                return Err(AgentError::Core(CoreError::ConfigError(reason)));
            }
        }

        let grant = if let Some(pending_req) = pending {
            let scope = PreAuthorizationScope::new(
                pending_req.request.origin.clone(),
                pending_req.request.action_kind.clone(),
                pending_req.request.actor.clone(),
            )
            .map_err(AgentError::Core)?;
            let minted = self.orchestrator.apply_human_authorization_response(
                approver_trust,
                scope,
                pending_req.assessment.level,
                effective_rationale,
                &response,
            )?;
            self.pending_pre_auth = None;
            minted
        } else {
            None
        };

        let handoff_receipt = if in_handoff {
            let receipt = self
                .orchestrator
                .resolve_handoff_with_response(response.clone(), None)?;
            if let Some(active_tab) = self.tabs.active_tab()
                && active_tab.state == TabState::WaitingForHuman
            {
                let active_id = active_tab.id;
                let _ = self.tabs.set_tab_state(active_id, TabState::Ready);
            }
            self.ui.reset_emergency_stop();
            self.ui.sync_handoff(self.orchestrator.handoff().state());
            self.ui.sync_tabs(&self.tabs.list_tabs());
            Some(receipt)
        } else {
            None
        };

        if self.ui.active_safety_prompt().is_some() {
            self.ui.dismiss_safety_prompt();
        }
        self.sync_action_log_viewer();

        Ok(PreAuthWithMessageResolutionOutcome {
            decision: payload.decision,
            human_message: response.human_message,
            grant,
            handoff_receipt,
        })
    }
}
