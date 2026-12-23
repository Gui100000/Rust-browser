use browser_core::{
    ActorIdentity, AuditEventKind, AuditOutcome, ControlMode, HandoffReason, LifecycleEvent, TabId,
    TrustLevel, redact_sensitive_text,
};
#[cfg(doc)]
use browser_core::{AuditSink, HandoffController, HandoffState};
use web_engine::WebEngineBackend;

use crate::governance_core::{GovernanceCore, SubscriptionClearPlan, record_mcp_action_log};
use crate::protocol::{AgentError, McpElicitationRequest};

use super::SharedStateOrchestrator;

impl<E: WebEngineBackend> SharedStateOrchestrator<E> {
    /// Transitions the active [`ControlMode`] and synchronizes MCP resource subscription pause flags.
    ///
    /// If the orchestrator is currently in `HandoffState::WaitingForHuman`, the waiting state and
    /// pending elicitation are preserved so an active HITL gate cannot be bypassed without calling
    /// [`Self::resume_from_human`].
    pub fn switch_control_mode(&mut self, target: ControlMode) {
        if self.handoff.switch_mode(target).is_ok() {
            self.pending_elicitation = None;
        }
        let paused = !self.handoff.can_emit_agent_updates();
        for sub in &mut self.subscriptions {
            sub.paused_for_human = paused;
        }
    }

    pub(in crate::orchestrator) fn trigger_human_handoff_with_context(
        &mut self,
        tab_id: TabId,
        reason: HandoffReason,
        prompt: &str,
        actor: Option<ActorIdentity>,
        correlation_id: Option<String>,
        agent_message: Option<String>,
    ) {
        let plan = GovernanceCore::plan_handoff_entry(self.handoff.state(), None, false);
        if plan.entering_waiting {
            let _ = self.core.hook_bus.dispatch(&LifecycleEvent::OnHandoff {
                tab_id,
                reason,
                prompt: prompt.to_owned(),
            });
        }
        self.handoff.request_human_intervention(reason);
        if let Some(tab) = self.tabs.get(&tab_id) {
            tab.handoff_gate.suspend();
        }
        if plan.pause_hooks {
            self.core.hook_bus.set_paused(true);
        }
        match plan.subscription_clear {
            SubscriptionClearPlan::Tab(tid) => self.services.clear_subscription_events_for_tab(tid),
            SubscriptionClearPlan::All => self.services.clear_subscription_events(),
        }
        for sub in &mut self.subscriptions {
            sub.paused_for_human = plan.pause_subscriptions;
        }
        let _ = self.issue_handoff_ticket(tab_id, reason, prompt, agent_message.clone());
        let audit_actor = actor.clone().unwrap_or_default();
        let audit_summary = match agent_message.as_deref() {
            Some(msg) => format!(
                "human handoff triggered ({reason:?}): {prompt}; agent_message={}",
                redact_sensitive_text(msg)
            ),
            None => format!("human handoff triggered ({reason:?}): {prompt}"),
        };
        self.services.record_audit(
            audit_actor.clone(),
            audit_actor.default_trust_level(),
            correlation_id.as_deref(),
            Some(tab_id),
            AuditEventKind::HandoffTriggered,
            AuditOutcome::HumanApprovalRequired,
            audit_summary.clone(),
        );
        if agent_message.is_some() {
            let err_hint = AgentError::HumanApprovalRequired(prompt.to_owned());
            record_mcp_action_log(
                &self.services.action_log,
                &audit_actor,
                self.current_control_mode(),
                audit_actor.default_trust_level(),
                Some(tab_id),
                "handoff_request",
                None,
                audit_summary,
                correlation_id.as_deref(),
                Some(&err_hint),
            );
        }
        self.pending_elicitation = Some(McpElicitationRequest {
            tab_id,
            reason,
            prompt: prompt.to_owned(),
            actor,
            correlation_id,
            agent_message,
        });
    }

    /// Triggers human intervention (Zero-Token Sleep) and records an MCP elicitation request.
    ///
    /// Emits [`LifecycleEvent::OnHandoff`] once during the transition into
    /// [`HandoffState::WaitingForHuman`], pauses the hook bus until [`Self::resume_from_human`]
    /// or [`Self::resolve_handoff`] completes, and always records an immutable
    /// [`AuditEventKind::HandoffTriggered`] entry on the non-pausable [`AuditSink`].
    pub fn trigger_human_handoff(&mut self, tab_id: TabId, reason: HandoffReason, prompt: &str) {
        self.trigger_human_handoff_with_context(tab_id, reason, prompt, None, None, None);
    }

    /// Immediately halts agent execution ("Stop Agent / Take Control"), transitions
    /// [`HandoffController`] into [`HandoffState::WaitingForHuman`] with
    /// [`HandoffReason::ManualEmergencyStop`], pauses active hooks and resource subscriptions,
    /// records an MCP elicitation request, and always emits an [`AuditEventKind::EmergencyStop`]
    /// compliance audit record.
    pub fn emergency_stop(&mut self) {
        let tab_id = self.active_tab_id;
        let prompt = "Emergency stop activated by human operator; agent execution halted.";
        let plan = GovernanceCore::plan_handoff_entry(self.handoff.state(), None, false);
        if plan.entering_waiting {
            let _ = self.core.hook_bus.dispatch(&LifecycleEvent::OnHandoff {
                tab_id,
                reason: HandoffReason::ManualEmergencyStop,
                prompt: prompt.to_owned(),
            });
        }
        self.handoff.emergency_stop();
        if let Some(tab) = self.tabs.get(&tab_id) {
            tab.handoff_gate.suspend();
        }
        if plan.pause_hooks {
            self.core.hook_bus.set_paused(true);
        }
        match plan.subscription_clear {
            SubscriptionClearPlan::Tab(tid) => self.services.clear_subscription_events_for_tab(tid),
            SubscriptionClearPlan::All => self.services.clear_subscription_events(),
        }
        for sub in &mut self.subscriptions {
            sub.paused_for_human = plan.pause_subscriptions;
        }
        let _ = self.issue_handoff_ticket(tab_id, HandoffReason::ManualEmergencyStop, prompt, None);
        self.services.record_audit(
            ActorIdentity::Human,
            TrustLevel::UserDirect,
            None,
            Some(tab_id),
            AuditEventKind::EmergencyStop,
            AuditOutcome::HumanApprovalRequired,
            prompt,
        );
        self.pending_elicitation = Some(McpElicitationRequest {
            tab_id,
            reason: HandoffReason::ManualEmergencyStop,
            prompt: prompt.to_owned(),
            actor: Some(ActorIdentity::Human),
            correlation_id: None,
            agent_message: None,
        });
    }
}
