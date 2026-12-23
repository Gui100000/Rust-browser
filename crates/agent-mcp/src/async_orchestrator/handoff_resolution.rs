use browser_core::{
    ActorIdentity, AuditEventKind, AuditOutcome, ControlMode, HandoffResolution, HandoffState,
    HumanAuthorizationDecision, HumanAuthorizationResponse, TabId, TrustLevel,
    redact_sensitive_text, sanitize_optional_auth_message,
};
#[cfg(doc)]
use browser_core::{AuditSink, CoreError};
use web_engine::{AsyncWebEngineBackend, SemanticGraph, WebEngineFactory};

use crate::governance_core::{GovernanceCore, extract_origin};
use crate::handoff_gate::BoxFuture;
#[cfg(doc)]
use crate::handoff_gate::HandoffWaitGate;
use crate::protocol::{AgentError, HandoffResolutionReceipt};
#[cfg(doc)]
use crate::protocol::{HandoffTicket, SubscriptionEvent};

use super::AsyncSharedStateOrchestrator;

impl<F: WebEngineFactory> AsyncSharedStateOrchestrator<F> {
    /// Resolves a pending [`HandoffState::WaitingForHuman`] pause on `tab_id` with a structured
    /// [`HumanAuthorizationResponse`] (any of the five [`HumanAuthorizationDecision`] variants
    /// plus optional sanitized `human_message` up to 1,000 chars).
    ///
    /// Both `human_decision` and `human_message` are stored on the completed handoff record so
    /// the agent receives them when calling `resume_handoff`, and any sensitive tokens in
    /// `human_message` are redacted before recording to [`AuditSink`] and
    /// [`browser_core::BrowserActionLogStore`].
    ///
    /// # Errors
    /// - Returns [`AgentError::Core`] with [`CoreError::ConfigError`] if
    ///   `response.decision` or `response.human_message` fails validation.
    /// - Returns [`AgentError::Core`] with [`CoreError::TabNotFound`] if `tab_id` is not registered.
    /// - Returns [`AgentError::Core`] with [`CoreError::InvalidTransition`] if `tab_id` is not
    ///   currently in [`HandoffState::WaitingForHuman`].
    pub fn resolve_handoff_with_response(
        &self,
        tab_id: TabId,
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
        let (next_mode, handoff_id, agent_message) = self.resolve_handoff_inner(
            tab_id,
            resolution,
            override_mode,
            Some(response.decision.clone()),
            human_message.clone(),
            None,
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

    /// Asynchronously resolves a pending [`HandoffState::WaitingForHuman`] pause on `tab_id`
    /// with a structured [`HumanAuthorizationResponse`], refreshing live URL and
    /// [`SemanticGraph`] state from the tab's async engine outside all locks before computing the
    /// post-handoff diff.
    ///
    /// # Errors
    /// - Returns [`AgentError::Core`] with [`CoreError::ConfigError`] if `response` fails validation.
    /// - Returns [`AgentError::Core`] with [`CoreError::TabNotFound`] if `tab_id` is not registered.
    /// - Returns [`AgentError::Core`] with [`CoreError::InvalidTransition`] if `tab_id` is not
    ///   currently in [`HandoffState::WaitingForHuman`].
    pub fn resolve_handoff_with_response_async(
        &self,
        tab_id: TabId,
        response: HumanAuthorizationResponse,
        override_mode: Option<ControlMode>,
    ) -> BoxFuture<'_, Result<HandoffResolutionReceipt, AgentError>> {
        Box::pin(async move {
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
            let session = self.tab_session(tab_id)?;
            let engine_snapshot = if matches!(
                session.handoff_state(),
                HandoffState::WaitingForHuman { .. }
            ) {
                let engine = session.engine();
                let live_url = engine.current_url().await;
                let live_graph = engine.extract_semantic_graph().await;
                Some((live_url, live_graph))
            } else {
                None
            };
            let (next_mode, handoff_id, agent_message) = self.resolve_handoff_inner(
                tab_id,
                resolution,
                override_mode,
                Some(response.decision.clone()),
                human_message.clone(),
                engine_snapshot,
            )?;
            Ok(HandoffResolutionReceipt {
                tab_id,
                handoff_id,
                next_mode,
                decision: response.decision,
                human_message,
                agent_message,
            })
        })
    }

    /// Resolves a pending [`HandoffState::WaitingForHuman`] pause on `tab_id` with an explicit
    /// [`HandoffResolution`] (`Approved`, `Denied`, or `Cancelled`), resets that tab's
    /// [`browser_core::MerkleCircuitBreaker`], completes the active [`HandoffTicket`] and queues
    /// a [`SubscriptionEvent::HandoffResumed`] wakeup event, unpauses `GovernanceCore::hook_bus`
    /// when no tab remains waiting, unpauses its subscriptions when active, records an
    /// [`AuditEventKind::HandoffResolved`] compliance audit entry, and wakes all parked
    /// [`HandoffWaitGate`] waiters on `tab_id` exactly once with zero polling.
    ///
    /// When `override_mode` is `None`:
    /// - [`HandoffResolution::Approved`] restores the `previous_mode` active prior to handoff.
    /// - [`HandoffResolution::Denied`] and [`HandoffResolution::Cancelled`] default fail-closed
    ///   to [`ControlMode::HumanGui`].
    ///
    /// # Errors
    /// - Returns [`AgentError::Core`] with [`CoreError::TabNotFound`] if `tab_id` is not registered.
    /// - Returns [`AgentError::Core`] with [`CoreError::InvalidTransition`] if `tab_id` is not
    ///   currently in [`HandoffState::WaitingForHuman`].
    pub fn resolve_handoff(
        &self,
        tab_id: TabId,
        resolution: HandoffResolution,
        override_mode: Option<ControlMode>,
    ) -> Result<ControlMode, AgentError> {
        let (next_mode, _, _) =
            self.resolve_handoff_inner(tab_id, resolution, override_mode, None, None, None)?;
        Ok(next_mode)
    }

    /// Asynchronously resolves a pending [`HandoffState::WaitingForHuman`] pause on `tab_id`,
    /// refreshing live URL and [`SemanticGraph`] state from the tab's async engine outside all
    /// locks before computing the post-handoff diff.
    ///
    /// # Errors
    /// - Returns [`AgentError::Core`] with [`CoreError::TabNotFound`] if `tab_id` is not registered.
    /// - Returns [`AgentError::Core`] with [`CoreError::InvalidTransition`] if `tab_id` is not
    ///   currently in [`HandoffState::WaitingForHuman`].
    pub fn resolve_handoff_async(
        &self,
        tab_id: TabId,
        resolution: HandoffResolution,
        override_mode: Option<ControlMode>,
    ) -> BoxFuture<'_, Result<ControlMode, AgentError>> {
        Box::pin(async move {
            let session = self.tab_session(tab_id)?;
            let engine_snapshot = if matches!(
                session.handoff_state(),
                HandoffState::WaitingForHuman { .. }
            ) {
                let engine = session.engine();
                let live_url = engine.current_url().await;
                let live_graph = engine.extract_semantic_graph().await;
                Some((live_url, live_graph))
            } else {
                None
            };
            let (next_mode, _, _) = self.resolve_handoff_inner(
                tab_id,
                resolution,
                override_mode,
                None,
                None,
                engine_snapshot,
            )?;
            Ok(next_mode)
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn resolve_handoff_inner(
        &self,
        tab_id: TabId,
        resolution: HandoffResolution,
        override_mode: Option<ControlMode>,
        human_decision: Option<HumanAuthorizationDecision>,
        human_message: Option<String>,
        engine_snapshot: Option<(Option<String>, SemanticGraph)>,
    ) -> Result<(ControlMode, Option<String>, Option<String>), AgentError> {
        let session = self.tab_session(tab_id)?;

        let (
            next_mode,
            pending_corr_id,
            pending_handoff_id,
            pending_agent_message,
            audit_outcome,
            summary,
            resumed_event,
            can_emit,
            completed_handoff_id,
            pending_terminal,
            terminal_snapshot,
        ) = {
            let mut core = self.write_core();
            let pending_handoff_id = core
                .active_handoff_tickets
                .get(&tab_id)
                .map(|entry| entry.ticket.handoff_id.clone());
            let mut state = session.lock_state();
            let (pending_corr_id, pending_agent_message) = state
                .pending_elicitation
                .as_ref()
                .map_or((None, None), |req| {
                    (req.correlation_id.clone(), req.agent_message.clone())
                });

            let resolution_plan = match GovernanceCore::plan_handoff_resolution(
                state.handoff.state(),
                &resolution,
                override_mode,
                false,
            ) {
                Ok(plan) => plan,
                Err(err) => {
                    drop(state);
                    drop(core);
                    self.services.record_audit(
                        ActorIdentity::Human,
                        TrustLevel::UserDirect,
                        pending_corr_id.as_deref(),
                        Some(tab_id),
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

            state
                .handoff
                .resolve_from_human(resolution.clone(), next_mode)?;
            if let Some((live_url_opt, live_graph)) = engine_snapshot {
                let effective_url = live_url_opt
                    .filter(|u| !u.is_empty())
                    .unwrap_or_else(|| state.gov.url_str().to_owned());
                let effective_origin = extract_origin(&effective_url);
                let _ =
                    state
                        .gov
                        .commit_navigation(effective_url, effective_origin, live_graph, None);
            }
            state.gov.reset_circuit_breaker();
            state.gov.last_diff = None;
            state.pending_elicitation = None;

            let can_emit = state.handoff.can_emit_agent_updates();
            let paused = !can_emit;
            for sub in &mut state.subscriptions {
                sub.paused_for_human = paused;
            }
            let post_url = state.gov.url_str().to_owned();
            let post_origin = state.gov.origin_str().to_owned();
            let post_graph = state.gov.last_graph.clone();
            drop(state);

            let completed_handoff_id = core
                .active_handoff_tickets
                .get(&tab_id)
                .map(|entry| entry.ticket.handoff_id.clone());
            let pending_terminal = core.take_pending_terminal_for_tab(tab_id);
            let terminal_snapshot = pending_terminal
                .as_ref()
                .map(|_| core.snapshot_for_sans_io());
            let resumed_event = core.complete_handoff_ticket_with_response(
                tab_id,
                post_url,
                &post_origin,
                post_graph.as_deref(),
                can_emit,
                human_decision.clone(),
                human_message.clone(),
            );
            (
                next_mode,
                pending_corr_id,
                pending_handoff_id,
                pending_agent_message,
                audit_outcome,
                summary,
                resumed_event,
                can_emit,
                completed_handoff_id,
                pending_terminal,
                terminal_snapshot,
            )
        };
        self.bump_reconciliation_epoch();

        if !self.any_tab_waiting_for_human() {
            self.read_core().hook_bus.set_paused(false);
        }

        if let Some(event) = resumed_event {
            self.services.enqueue_subscription_event(event);
        }

        if let (Some(handoff_id), Some(pending), Some(snapshot)) =
            (completed_handoff_id, pending_terminal, terminal_snapshot)
        {
            self.execute_pending_terminal_after_handoff(
                tab_id,
                handoff_id,
                pending,
                snapshot,
                resolution.clone(),
                can_emit,
            );
        }

        self.services.record_audit(
            ActorIdentity::Human,
            TrustLevel::UserDirect,
            pending_corr_id.as_deref(),
            Some(tab_id),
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
            self.services.record_browser_action(
                "mcp",
                &ActorIdentity::Human,
                next_mode,
                TrustLevel::UserDirect,
                Some(tab_id),
                "handoff_resolved",
                None,
                summary,
                pending_corr_id.as_deref(),
                denied_err.as_ref(),
            );
        }

        // Wake parked waiters strictly outside any state mutex.
        session.handoff_gate.notify_resumed();
        self.services.subscription_notifier.notify_all();
        Ok((next_mode, pending_handoff_id, pending_agent_message))
    }
}
