use std::collections::BTreeMap;
use std::sync::Arc;

use browser_core::{
    ActorIdentity, AuditEventKind, AuditOutcome, ControlMode, CoreError, HandoffReason,
    HandoffResolution, HandoffState, LifecycleEvent, TabId, TrustLevel,
};
#[cfg(doc)]
use browser_core::{AuditSink, HandoffController};
use web_engine::WebEngineFactory;

use crate::governance_core::HandoffTriggerRequest;
#[cfg(doc)]
use crate::handoff_gate::HandoffWaitGate;
use crate::handoff_gate::{BoxFuture, HandoffGateEvent};
#[cfg(doc)]
use crate::protocol::McpToolOutcome;
use crate::protocol::{
    AgentError, ClientCapabilities, HandoffTicket, McpElicitationRequest, SubscriptionEvent,
    SubscriptionFilter,
};

use super::{AsyncSharedStateOrchestrator, AsyncTabSession};

impl<F: WebEngineFactory> AsyncSharedStateOrchestrator<F> {
    /// Returns the negotiated MCP client capabilities (defaults to minimal capabilities so
    /// minimal clients receive [`McpToolOutcome::WaitingForHumanFallback`]).
    #[must_use]
    pub fn client_capabilities(&self) -> ClientCapabilities {
        self.read_core().client_capabilities
    }

    /// Updates the negotiated MCP client capabilities used by [`Self::call_tool_v2`].
    pub fn set_client_capabilities(&self, capabilities: ClientCapabilities) {
        self.write_core().client_capabilities = capabilities;
    }

    /// Returns the active [`HandoffTicket`] for `tab_id`, if a handoff pause is currently open.
    #[must_use]
    pub fn active_handoff_ticket(&self, tab_id: TabId) -> Option<HandoffTicket> {
        self.read_core()
            .active_handoff_tickets
            .get(&tab_id)
            .map(|entry| entry.ticket.clone())
    }

    /// Validates an MCP `2026-07-28` [`SubscriptionFilter`] without queuing events.
    ///
    /// # Errors
    /// - Returns [`AgentError::Protocol`] if `filter.resource_uri_prefix` is not a valid
    ///   `browser://` URI prefix.
    /// - Returns [`AgentError::Core`] with [`CoreError::TabNotFound`] if `filter.tab_id`
    ///   targets an unregistered tab.
    pub fn accepted_subscription_filter(
        &self,
        filter: &SubscriptionFilter,
    ) -> Result<(), AgentError> {
        if let Some(ref prefix) = filter.resource_uri_prefix {
            crate::governance_core::validate_resource_uri_prefix(prefix)?;
        }
        if let Some(tab_id) = filter.tab_id
            && !self.read_registry().tabs.contains_key(&tab_id)
        {
            return Err(AgentError::Core(CoreError::TabNotFound(tab_id)));
        }
        Ok(())
    }

    /// Drains matching [`SubscriptionEvent`] notifications that are eligible for delivery under
    /// `filter`, suppressing all events for tabs currently paused in Zero-Token Sleep
    /// ([`HandoffState::WaitingForHuman`]).
    #[must_use]
    pub fn drain_subscription_events(&self, filter: &SubscriptionFilter) -> Vec<SubscriptionEvent> {
        // Snapshot per-tab Zero-Token Sleep eligibility before locking the leaf
        // `subscription_events` mutex so we never nest locks.
        let tab_can_emit: BTreeMap<TabId, bool> = {
            let sessions: Vec<(TabId, Arc<AsyncTabSession<F::Engine>>)> = {
                let reg = self.read_registry();
                reg.tabs
                    .iter()
                    .map(|(&id, s)| (id, Arc::clone(s)))
                    .collect()
            };
            sessions
                .into_iter()
                .map(|(id, session)| (id, session.lock_state().handoff.can_emit_agent_updates()))
                .collect()
        };

        self.services
            .drain_subscription_events_with(filter, |tab_id| {
                tab_can_emit.get(&tab_id).copied().unwrap_or(false)
            })
    }

    /// Awaits handoff resolution (or tab closure) for `tab_id` via its [`HandoffWaitGate`] with
    /// zero polling loops and zero locks held across `.await`.
    ///
    /// If `tab_id` is not registered or was already closed, the returned future resolves
    /// immediately with [`HandoffGateEvent::TabClosed`].
    pub fn await_handoff_resume(&self, tab_id: TabId) -> BoxFuture<'_, HandoffGateEvent> {
        let gate = self.tab_handoff_gate(tab_id).ok();
        Box::pin(async move {
            match gate {
                Some(gate) => gate.wait_until_resumed().await,
                None => HandoffGateEvent::TabClosed,
            }
        })
    }

    /// Transitions `tab_id` into [`HandoffState::WaitingForHuman`] (Zero-Token Sleep), suspends
    /// its [`HandoffWaitGate`], pauses its subscriptions, issues an MCP `2026-07-28`
    /// [`HandoffTicket`], records a pending [`McpElicitationRequest`], dispatches
    /// [`LifecycleEvent::OnHandoff`], and emits a compliance [`AuditEventKind::HandoffTriggered`]
    /// record on the non-pausable [`AuditSink`].
    ///
    /// Other tabs remain completely unaffected.
    ///
    /// # Errors
    /// Returns [`AgentError::Core`] with [`CoreError::TabNotFound`] if `tab_id` is not registered.
    pub fn trigger_human_handoff(
        &self,
        tab_id: TabId,
        reason: HandoffReason,
        prompt: &str,
    ) -> Result<(), AgentError> {
        let session = self.tab_session(tab_id)?;
        let _ = self.trigger_tab_handoff_inner(&session, reason, prompt, None, None, true);
        Ok(())
    }

    /// Immediately halts agent execution on `tab_id` ("Stop Agent / Take Control"), transitions
    /// that tab's [`HandoffController`] into [`HandoffState::WaitingForHuman`] with
    /// [`HandoffReason::ManualEmergencyStop`], suspends its [`HandoffWaitGate`], pauses its
    /// subscriptions, issues an MCP `2026-07-28` [`HandoffTicket`], records an
    /// [`McpElicitationRequest`], dispatches [`LifecycleEvent::OnHandoff`], and logs an
    /// [`AuditEventKind::EmergencyStop`] compliance audit entry.
    ///
    /// Other tabs remain completely unaffected. If `tab_id` is not registered, this is a no-op
    /// after recording an error audit entry.
    pub fn emergency_stop(&self, tab_id: TabId) {
        let prompt = "Emergency stop activated by human operator; agent execution halted.";
        let Ok(session) = self.tab_session(tab_id) else {
            self.services.record_audit(
                ActorIdentity::Human,
                TrustLevel::UserDirect,
                None,
                Some(tab_id),
                AuditEventKind::EmergencyStop,
                AuditOutcome::Error {
                    message: CoreError::TabNotFound(tab_id).to_string(),
                },
                "emergency stop targeted unregistered tab",
            );
            return;
        };

        {
            let mut core = self.write_core();
            let (fallback_origin, fallback_graph) = {
                let mut state = session.lock_state();
                state.handoff.emergency_stop();
                for sub in &mut state.subscriptions {
                    sub.paused_for_human = true;
                }
                state.pending_elicitation = Some(McpElicitationRequest {
                    tab_id,
                    reason: HandoffReason::ManualEmergencyStop,
                    prompt: prompt.to_owned(),
                    actor: Some(ActorIdentity::Human),
                    correlation_id: None,
                });
                (
                    state.gov.origin_str().to_owned(),
                    state.gov.graph_or_default(),
                )
            };
            let _ = core.issue_handoff_ticket(
                tab_id,
                HandoffReason::ManualEmergencyStop,
                prompt,
                fallback_origin,
                fallback_graph,
            );
            let _ = core.dispatch_hook(
                &self.services,
                true,
                LifecycleEvent::OnHandoff {
                    tab_id,
                    reason: HandoffReason::ManualEmergencyStop,
                    prompt: prompt.to_owned(),
                },
                tab_id,
                &ActorIdentity::Human,
                TrustLevel::UserDirect,
                None,
            );
        }
        session.handoff_gate.suspend();
        self.services.record_audit(
            ActorIdentity::Human,
            TrustLevel::UserDirect,
            None,
            Some(tab_id),
            AuditEventKind::EmergencyStop,
            AuditOutcome::HumanApprovalRequired,
            prompt,
        );
    }

    /// Resolves a pending [`HandoffState::WaitingForHuman`] pause on `tab_id` with an explicit
    /// [`HandoffResolution`] (`Approved`, `Denied`, or `Cancelled`), resets that tab's
    /// [`browser_core::MerkleCircuitBreaker`], completes the active [`HandoffTicket`] and queues
    /// a [`SubscriptionEvent::HandoffResumed`] wakeup event, unpauses its subscriptions when
    /// active, records an [`AuditEventKind::HandoffResolved`] compliance audit entry, and wakes
    /// all parked [`HandoffWaitGate`] waiters on `tab_id` exactly once with zero polling.
    ///
    /// # Errors
    /// - Returns [`AgentError::Core`] with [`CoreError::TabNotFound`] if `tab_id` is not registered.
    /// - Returns [`AgentError::Core`] with [`CoreError::InvalidTransition`] if `tab_id` is not
    ///   currently in [`HandoffState::WaitingForHuman`].
    pub fn resolve_handoff(
        &self,
        tab_id: TabId,
        resolution: HandoffResolution,
        audit_reason: Option<String>,
    ) -> Result<HandoffState, AgentError> {
        let session = self.tab_session(tab_id)?;

        let (new_state, pending_corr_id, audit_outcome, summary, resumed_event) = {
            let mut core = self.write_core();
            let mut state = session.lock_state();
            let pending_corr_id = state
                .pending_elicitation
                .as_ref()
                .and_then(|req| req.correlation_id.clone());

            let next_mode = match state.handoff.state() {
                HandoffState::WaitingForHuman { previous_mode, .. } => match &resolution {
                    HandoffResolution::Approved => previous_mode,
                    HandoffResolution::Denied { .. } | HandoffResolution::Cancelled => {
                        ControlMode::HumanGui
                    }
                },
                HandoffState::Active { .. } => {
                    let err = CoreError::InvalidTransition(
                        "cannot resolve_handoff when not in WaitingForHuman state".to_owned(),
                    );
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

            let audit_outcome = match &resolution {
                HandoffResolution::Approved => AuditOutcome::Approved,
                HandoffResolution::Denied { reason } => AuditOutcome::Denied {
                    reason: reason
                        .clone()
                        .or_else(|| audit_reason.clone())
                        .unwrap_or_else(|| "human operator denied handoff".to_owned()),
                },
                HandoffResolution::Cancelled => AuditOutcome::Denied {
                    reason: audit_reason
                        .clone()
                        .unwrap_or_else(|| "human operator cancelled handoff".to_owned()),
                },
            };

            let summary = match audit_reason {
                Some(ref reason) if !reason.trim().is_empty() => {
                    format!("human resolved handoff ({resolution:?}) -> {next_mode:?}: {reason}")
                }
                _ => format!("human resolved handoff ({resolution:?}) -> {next_mode:?}"),
            };

            state
                .handoff
                .resolve_from_human(resolution.clone(), next_mode)?;
            state.gov.reset_circuit_breaker();
            state.gov.last_diff = None;
            state.pending_elicitation = None;

            let can_emit = state.handoff.can_emit_agent_updates();
            let paused = !can_emit;
            for sub in &mut state.subscriptions {
                sub.paused_for_human = paused;
            }
            let new_state = state.handoff.state();
            let post_url = state.gov.url_str().to_owned();
            let post_origin = state.gov.origin_str().to_owned();
            let post_graph = state.gov.last_graph.clone();
            drop(state);

            let resumed_event = core.complete_handoff_ticket_for_tab(
                tab_id,
                post_url,
                &post_origin,
                post_graph.as_deref(),
                can_emit,
            );
            (
                new_state,
                pending_corr_id,
                audit_outcome,
                summary,
                resumed_event,
            )
        };

        if let Some(event) = resumed_event {
            self.services.enqueue_subscription_event(event);
        }

        self.services.record_audit(
            ActorIdentity::Human,
            TrustLevel::UserDirect,
            pending_corr_id.as_deref(),
            Some(tab_id),
            AuditEventKind::HandoffResolved,
            audit_outcome,
            summary,
        );

        // Wake parked waiters strictly outside any state mutex.
        session.handoff_gate.notify_resumed();
        Ok(new_state)
    }

    pub(super) fn resolve_session(
        &self,
        requested: Option<TabId>,
    ) -> Result<Arc<AsyncTabSession<F::Engine>>, AgentError> {
        let reg = self.read_registry();
        let tab_id = requested
            .or(reg.active_tab_id)
            .ok_or(AgentError::Core(CoreError::TabNotFound(TabId(0))))?;
        reg.tabs
            .get(&tab_id)
            .cloned()
            .ok_or(AgentError::Core(CoreError::TabNotFound(tab_id)))
    }

    pub(super) fn current_or_issued_ticket_for_waiting(
        &self,
        session: &AsyncTabSession<F::Engine>,
    ) -> HandoffTicket {
        let tab_id = session.tab_id;
        let mut core = self.write_core();
        if let Some(existing) = core.active_handoff_tickets.get(&tab_id) {
            return existing.ticket.clone();
        }
        let (reason, prompt, fallback_origin, fallback_graph) = {
            let state = session.lock_state();
            let reason = match state.handoff.state() {
                HandoffState::WaitingForHuman { reason, .. } => reason,
                HandoffState::Active { .. } => HandoffReason::UserRequested,
            };
            let prompt = state.pending_elicitation.as_ref().map_or_else(
                || format!("Human intervention required ({reason:?})."),
                |req| req.prompt.clone(),
            );
            (
                reason,
                prompt,
                state.gov.origin_str().to_owned(),
                state.gov.graph_or_default(),
            )
        };
        core.issue_handoff_ticket(tab_id, reason, &prompt, fallback_origin, fallback_graph)
    }

    pub(super) fn apply_handoff_trigger(
        &self,
        session: &AsyncTabSession<F::Engine>,
        trigger: HandoffTriggerRequest,
    ) -> HandoffTicket {
        self.trigger_tab_handoff_inner(
            session,
            trigger.reason,
            &trigger.prompt,
            trigger.actor,
            trigger.correlation_id,
            true,
        )
    }

    pub(super) fn trigger_tab_handoff_inner(
        &self,
        session: &AsyncTabSession<F::Engine>,
        reason: HandoffReason,
        prompt: &str,
        actor: Option<ActorIdentity>,
        correlation_id: Option<String>,
        fire_on_handoff: bool,
    ) -> HandoffTicket {
        let tab_id = session.tab_id;
        let audit_actor = actor.clone().unwrap_or_default();
        let ticket = {
            let mut core = self.write_core();
            let (fallback_origin, fallback_graph) = {
                let mut state = session.lock_state();
                state.handoff.request_human_intervention(reason);
                for sub in &mut state.subscriptions {
                    sub.paused_for_human = true;
                }
                state.pending_elicitation = Some(McpElicitationRequest {
                    tab_id,
                    reason,
                    prompt: prompt.to_owned(),
                    actor: actor.clone(),
                    correlation_id: correlation_id.clone(),
                });
                (
                    state.gov.origin_str().to_owned(),
                    state.gov.graph_or_default(),
                )
            };
            let ticket =
                core.issue_handoff_ticket(tab_id, reason, prompt, fallback_origin, fallback_graph);
            if fire_on_handoff {
                let _ = core.dispatch_hook(
                    &self.services,
                    true,
                    LifecycleEvent::OnHandoff {
                        tab_id,
                        reason,
                        prompt: prompt.to_owned(),
                    },
                    tab_id,
                    &audit_actor,
                    audit_actor.default_trust_level(),
                    correlation_id.as_deref(),
                );
            }
            ticket
        };
        session.handoff_gate.suspend();
        self.services.record_audit(
            audit_actor.clone(),
            audit_actor.default_trust_level(),
            correlation_id.as_deref(),
            Some(tab_id),
            AuditEventKind::HandoffTriggered,
            AuditOutcome::HumanApprovalRequired,
            format!("human handoff triggered ({reason:?}): {prompt}"),
        );
        ticket
    }

    pub(super) fn check_tab_active_and_mode(
        session: &AsyncTabSession<F::Engine>,
    ) -> Result<ControlMode, AgentError> {
        let state = session.lock_state();
        if !state.handoff.can_emit_agent_updates() {
            return Err(AgentError::ZeroTokenSleepActive);
        }
        let mode = match state.handoff.state() {
            HandoffState::Active { mode } => mode,
            HandoffState::WaitingForHuman { previous_mode, .. } => previous_mode,
        };
        Ok(mode)
    }
}
