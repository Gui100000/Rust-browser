use browser_core::{
    ActorIdentity, AuditEventKind, AuditOutcome, ControlMode, HandoffResolution,
    HumanAuthorizationDecision, HumanAuthorizationResponse, TabId, TrustLevel,
    redact_sensitive_text, sanitize_optional_auth_message,
};
#[cfg(doc)]
use browser_core::{AuditSink, HandoffState};
use web_engine::WebEngineBackend;

use crate::governance_core::{GovernanceCore, extract_origin, record_mcp_action_log};
use crate::protocol::{AgentError, HandoffResolutionReceipt, SubscriptionEvent};

use super::SharedStateOrchestrator;

impl<E: WebEngineBackend> SharedStateOrchestrator<E> {
    /// Resolves a pending [`HandoffState::WaitingForHuman`] pause with a structured
    /// [`HumanAuthorizationResponse`] (any of the five [`HumanAuthorizationDecision`] variants
    /// plus optional sanitized `human_message` up to 1,000 chars).
    ///
    /// Both `human_decision` and `human_message` are stored on the completed handoff record so
    /// the agent receives them when calling `resume_handoff`, and any sensitive tokens in
    /// `human_message` are redacted before recording to [`AuditSink`] and
    /// [`browser_core::BrowserActionLogStore`].
    pub fn resolve_handoff_with_response(
        &mut self,
        response: HumanAuthorizationResponse,
        override_mode: Option<ControlMode>,
    ) -> Result<HandoffResolutionReceipt, AgentError> {
        response.decision.validate()?;
        let human_message = sanitize_optional_auth_message(response.human_message.as_deref())?;
        let resolution = match response.decision {
            HumanAuthorizationDecision::AllowOnce
            | HumanAuthorizationDecision::AllowTimes { .. }
            | HumanAuthorizationDecision::AllowForSession { .. }
            | HumanAuthorizationDecision::AllowPermanently => HandoffResolution::Approved,
            HumanAuthorizationDecision::Deny => HandoffResolution::Denied {
                reason: human_message
                    .clone()
                    .or_else(|| Some("human operator denied handoff".to_owned())),
            },
        };
        let (next_mode, tab_id, handoff_id, agent_message) = self.resolve_handoff_inner(
            resolution,
            override_mode,
            Some(response.decision.clone()),
            human_message.clone(),
        )?;
        Ok(HandoffResolutionReceipt {
            tab_id,
            handoff_id,
            next_mode,
            decision: response.decision,
            human_message,
            agent_message,
        })
    }

    /// Resolves a pending [`HandoffState::WaitingForHuman`] pause with an explicit
    /// [`HandoffResolution`] (`Approved`, `Denied`, or `Cancelled`), resets per-tab circuit
    /// breakers, unpauses hooks and subscriptions according to the resulting mode, and always
    /// records an [`AuditEventKind::HandoffResolved`] entry on the non-pausable [`AuditSink`].
    ///
    /// When `override_mode` is `None`:
    /// - [`HandoffResolution::Approved`] restores the `previous_mode` active prior to handoff.
    /// - [`HandoffResolution::Denied`] and [`HandoffResolution::Cancelled`] default fail-closed
    ///   to [`ControlMode::HumanGui`].
    pub fn resolve_handoff(
        &mut self,
        resolution: HandoffResolution,
        override_mode: Option<ControlMode>,
    ) -> Result<ControlMode, AgentError> {
        let (next_mode, _, _, _) =
            self.resolve_handoff_inner(resolution, override_mode, None, None)?;
        Ok(next_mode)
    }

    fn resolve_handoff_inner(
        &mut self,
        resolution: HandoffResolution,
        override_mode: Option<ControlMode>,
        human_decision: Option<HumanAuthorizationDecision>,
        human_message: Option<String>,
    ) -> Result<(ControlMode, TabId, Option<String>, Option<String>), AgentError> {
        let (pending_tab_id, pending_corr_id, pending_agent_message) =
            match self.pending_elicitation.as_ref() {
                Some(req) => (
                    req.tab_id,
                    req.correlation_id.clone(),
                    req.agent_message.clone(),
                ),
                None => (self.active_tab_id, None, None),
            };
        let pending_handoff_id = self
            .core
            .active_handoff_tickets
            .get(&pending_tab_id)
            .or_else(|| self.core.active_handoff_tickets.values().next())
            .map(|entry| entry.ticket.handoff_id.clone());

        let resolution_plan = match GovernanceCore::plan_handoff_resolution(
            self.handoff.state(),
            &resolution,
            override_mode,
            false,
        ) {
            Ok(plan) => plan,
            Err(err) => {
                self.services.record_audit(
                    ActorIdentity::Human,
                    TrustLevel::UserDirect,
                    pending_corr_id.as_deref(),
                    Some(pending_tab_id),
                    AuditEventKind::HandoffResolved,
                    AuditOutcome::Error {
                        message: err.to_string(),
                    },
                    format!("handoff resolution failed ({resolution:?}): {err}"),
                );
                return Err(AgentError::Core(err));
            }
        };
        let next_mode = resolution_plan.next_mode;

        let audit_outcome = match &resolution {
            HandoffResolution::Approved => AuditOutcome::Approved,
            HandoffResolution::Denied { reason } => AuditOutcome::Denied {
                reason: reason
                    .as_deref()
                    .map(redact_sensitive_text)
                    .unwrap_or_else(|| "human operator denied handoff".to_owned()),
            },
            HandoffResolution::Cancelled => AuditOutcome::Denied {
                reason: "human operator cancelled handoff".to_owned(),
            },
        };
        let summary = match human_message.as_deref() {
            Some(msg) => format!(
                "human resolved handoff ({resolution:?}, decision={human_decision:?}) -> {next_mode:?}; human_message={}",
                redact_sensitive_text(msg)
            ),
            None => format!("human resolved handoff ({resolution:?}) -> {next_mode:?}"),
        };

        self.handoff
            .resolve_from_human(resolution.clone(), next_mode)?;
        self.services.record_audit(
            ActorIdentity::Human,
            TrustLevel::UserDirect,
            pending_corr_id.as_deref(),
            Some(pending_tab_id),
            AuditEventKind::HandoffResolved,
            audit_outcome,
            summary.clone(),
        );
        if human_decision.is_some() || human_message.is_some() {
            let denied_err = match resolution {
                HandoffResolution::Approved => None,
                HandoffResolution::Denied { .. } | HandoffResolution::Cancelled => Some(
                    AgentError::TaintDenied("human operator denied handoff".to_owned()),
                ),
            };
            record_mcp_action_log(
                &self.services.action_log,
                &ActorIdentity::Human,
                next_mode,
                TrustLevel::UserDirect,
                Some(pending_tab_id),
                "handoff_resolved",
                None,
                summary,
                pending_corr_id.as_deref(),
                denied_err.as_ref(),
            );
        }

        let active_id = self.active_tab_id;
        let engine_url = self.engine.current_url().to_owned();
        let engine_graph = self.engine.extract_semantic_graph();
        for (&tab_id, tab) in &mut self.tabs {
            if tab_id == active_id {
                let effective_url = if engine_url.is_empty() {
                    tab.gov.url_str().to_owned()
                } else {
                    engine_url.clone()
                };
                let _ = tab.gov.commit_navigation(
                    effective_url.clone(),
                    extract_origin(&effective_url),
                    engine_graph.clone(),
                    None,
                );
            }
            tab.gov.reset_circuit_breaker();
        }
        self.pending_elicitation = None;
        if resolution_plan.unpause_hooks {
            self.core.hook_bus.set_paused(false);
        }
        let can_emit = self.handoff.can_emit_agent_updates();
        for sub in &mut self.subscriptions {
            sub.paused_for_human = resolution_plan.pause_subscriptions;
        }

        let ticket_tabs: Vec<TabId> = self.core.active_handoff_tickets.keys().copied().collect();
        for ticket_tab_id in ticket_tabs {
            let ticket_handoff_id = self
                .core
                .active_handoff_tickets
                .get(&ticket_tab_id)
                .map(|entry| entry.ticket.handoff_id.clone());
            let pending_terminal = self.core.take_pending_terminal_for_tab(ticket_tab_id);
            let (post_url, post_origin, post_graph) =
                if let Some(tab) = self.tabs.get(&ticket_tab_id) {
                    (
                        tab.gov.url_str().to_owned(),
                        tab.gov.origin_str().to_owned(),
                        Some(tab.gov.graph_or_default()),
                    )
                } else {
                    (String::new(), String::new(), None)
                };
            if let Some(event) = self.core.complete_handoff_ticket_with_response(
                ticket_tab_id,
                post_url,
                &post_origin,
                post_graph.as_ref(),
                can_emit,
                human_decision.clone(),
                human_message.clone(),
            ) {
                self.services.enqueue_subscription_event(event);
            }
            if let (Some(handoff_id), Some(pending)) = (ticket_handoff_id, pending_terminal) {
                match self.core.authorize_and_execute_terminal_command(
                    &self.services,
                    ticket_tab_id,
                    &pending.request,
                    resolution.clone(),
                    pending.actor,
                    false,
                    |_| {},
                ) {
                    Ok(result) => {
                        self.core.record_completed_handoff_terminal_outcome(
                            &handoff_id,
                            Some(result.clone()),
                            None,
                        );
                        if can_emit {
                            self.services.enqueue_subscription_event(
                                SubscriptionEvent::TerminalCommandCompleted {
                                    handoff_id,
                                    tab_id: ticket_tab_id,
                                    result,
                                },
                            );
                        }
                    }
                    Err(err) => {
                        self.core.record_completed_handoff_terminal_outcome(
                            &handoff_id,
                            None,
                            Some(err.to_string()),
                        );
                    }
                }
            }
        }

        for tab in self.tabs.values() {
            if tab.handoff_gate.is_suspended() {
                tab.handoff_gate.notify_resumed();
            }
        }
        self.services.subscription_notifier.notify_all();

        Ok((
            next_mode,
            pending_tab_id,
            pending_handoff_id,
            pending_agent_message,
        ))
    }

    /// Resumes agent execution after human intervention with [`HandoffResolution::Approved`],
    /// resets and re-seeds per-tab circuit breakers with each tab's current semantic graph root
    /// hash, unpauses hooks and subscriptions, and records an [`AuditEventKind::HandoffResolved`]
    /// audit entry.
    pub fn resume_from_human(
        &mut self,
        override_mode: Option<ControlMode>,
    ) -> Result<ControlMode, AgentError> {
        self.resolve_handoff(HandoffResolution::Approved, override_mode)
    }
}
