use std::collections::BTreeMap;
use std::sync::Arc;

use browser_core::{
    ActorIdentity, AuditEventKind, AuditOutcome, ControlMode, CoreError, HandoffReason,
    HandoffResolution, HandoffState, HumanAuthorizationDecision, HumanAuthorizationResponse,
    LifecycleEvent, TabId, TrustLevel, redact_sensitive_text, sanitize_optional_auth_message,
};
#[cfg(doc)]
use browser_core::{AuditSink, HandoffController};
use web_engine::{AsyncWebEngineBackend, SemanticGraph, WebEngineFactory};

use crate::governance_core::{
    GovernanceCore, HandoffTriggerRequest, SubscriptionClearPlan, extract_origin,
};
#[cfg(doc)]
use crate::handoff_gate::HandoffWaitGate;
use crate::handoff_gate::{BoxFuture, HandoffGateEvent};
#[cfg(doc)]
use crate::protocol::McpToolOutcome;
use crate::protocol::{
    AgentError, ClientCapabilities, HandoffResolutionReceipt, HandoffTicket, McpElicitationRequest,
    SubscriptionEvent, SubscriptionFilter,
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

    /// Returns `true` if `tab_id` exists and is permitted to emit agent updates.
    #[must_use]
    pub fn can_emit_agent_updates_for_tab(&self, tab_id: TabId) -> bool {
        self.tab_session(tab_id)
            .is_ok_and(|session| session.lock_state().handoff.can_emit_agent_updates())
    }

    /// Returns `true` when Zero-Token Sleep or human-only control pauses subscription delivery
    /// for `filter`.
    ///
    /// When `filter.tab_id` is `Some(tab_id)`, evaluates strictly that tab's emission status.
    /// When `filter.tab_id` is `None`, returns `true` when at least one tab exists and no tab can
    /// emit agent updates.
    #[must_use]
    pub fn is_paused_for_filter(&self, filter: &SubscriptionFilter) -> bool {
        if let Some(tab_id) = filter.tab_id {
            !self.can_emit_agent_updates_for_tab(tab_id)
        } else {
            self.tab_count() > 0 && !self.can_emit_any_agent_updates()
        }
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

    /// Non-destructively reads matching [`SubscriptionEvent`] items whose sequence number is
    /// strictly greater than `*cursor`, advancing `*cursor` for the caller's session without
    /// consuming events from other concurrent sessions.
    #[must_use]
    pub fn read_subscription_events_since(
        &self,
        cursor: &mut u64,
        filter: &SubscriptionFilter,
    ) -> Vec<SubscriptionEvent> {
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
            .read_subscription_events_since_with(cursor, filter, |tab_id| {
                tab_can_emit.get(&tab_id).copied().unwrap_or(false)
            })
    }

    /// Returns a shared handle to the event-driven [`crate::governance_core::SubscriptionEventNotifier`]
    /// woken whenever subscription events are enqueued or cleared.
    #[must_use]
    pub fn subscription_event_notifier(
        &self,
    ) -> Arc<crate::governance_core::SubscriptionEventNotifier> {
        self.services.subscription_notifier()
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
        let _ = self.trigger_tab_handoff_inner(&session, reason, prompt, None, None, None, true);
        Ok(())
    }

    /// Returns `true` if at least one registered tab is currently in
    /// [`HandoffState::WaitingForHuman`].
    pub(super) fn any_tab_waiting_for_human(&self) -> bool {
        let sessions: Vec<Arc<AsyncTabSession<F::Engine>>> = {
            let reg = self.read_registry();
            reg.tabs.values().cloned().collect()
        };
        sessions.into_iter().any(|session| {
            matches!(
                session.handoff_state(),
                HandoffState::WaitingForHuman { .. }
            )
        })
    }

    /// Immediately halts agent execution across all registered tabs ("Stop Agent / Take Control"),
    /// transitions every tab's [`HandoffController`] into [`HandoffState::WaitingForHuman`] with
    /// [`HandoffReason::ManualEmergencyStop`], dispatches [`LifecycleEvent::OnHandoff`] only for
    /// tabs entering the waiting state, pauses `GovernanceCore::hook_bus`, clears queued
    /// subscription events, suspends every tab's [`HandoffWaitGate`], pauses subscriptions, issues
    /// MCP `2026-07-28` [`HandoffTicket`]s, records [`McpElicitationRequest`]s, and logs
    /// [`AuditEventKind::EmergencyStop`] compliance audit entries.
    ///
    /// For single-tab isolation, use [`Self::emergency_stop_tab`].
    pub fn emergency_stop(&self) {
        let prompt = "Emergency stop activated by human operator; agent execution halted.";
        let sessions: Vec<(TabId, Arc<AsyncTabSession<F::Engine>>)> = {
            let reg = self.read_registry();
            reg.tabs
                .iter()
                .map(|(&id, session)| (id, Arc::clone(session)))
                .collect()
        };

        if sessions.is_empty() {
            self.read_core().hook_bus.set_paused(true);
            self.services.clear_subscription_events();
            self.services.record_audit(
                ActorIdentity::Human,
                TrustLevel::UserDirect,
                None,
                None,
                AuditEventKind::EmergencyStop,
                AuditOutcome::HumanApprovalRequired,
                prompt,
            );
            return;
        }

        let mut entering_tabs = Vec::new();
        for (tab_id, session) in &sessions {
            let tab_id = *tab_id;
            let entering_waiting = {
                let mut core = self.write_core();
                let (plan, fallback_origin, fallback_graph) = {
                    let mut state = session.lock_state();
                    let plan =
                        GovernanceCore::plan_handoff_entry(state.handoff.state(), None, false);
                    state.handoff.emergency_stop();
                    for sub in &mut state.subscriptions {
                        sub.paused_for_human = plan.pause_subscriptions;
                    }
                    state.pending_elicitation = Some(McpElicitationRequest {
                        tab_id,
                        reason: HandoffReason::ManualEmergencyStop,
                        prompt: prompt.to_owned(),
                        actor: Some(ActorIdentity::Human),
                        correlation_id: None,
                        agent_message: None,
                    });
                    (
                        plan,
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
                plan.entering_waiting
            };
            if entering_waiting {
                entering_tabs.push(tab_id);
            }
            session.handoff_gate.suspend();
        }

        for tab_id in entering_tabs {
            let _ = self.dispatch_hook_unlocked(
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

        self.read_core().hook_bus.set_paused(true);
        self.services.clear_subscription_events();

        for (tab_id, _) in &sessions {
            self.services.record_audit(
                ActorIdentity::Human,
                TrustLevel::UserDirect,
                None,
                Some(*tab_id),
                AuditEventKind::EmergencyStop,
                AuditOutcome::HumanApprovalRequired,
                prompt,
            );
        }
    }

    /// Immediately halts agent execution on a single `tab_id` ("Stop Agent / Take Control"),
    /// leaving all other registered tabs completely unaffected.
    ///
    /// Transitions `tab_id`'s [`HandoffController`] into [`HandoffState::WaitingForHuman`] with
    /// [`HandoffReason::ManualEmergencyStop`], guards [`LifecycleEvent::OnHandoff`] with
    /// `entering_waiting`, clears queued subscription events for `tab_id`, pauses
    /// `GovernanceCore::hook_bus` if no other tab can emit agent updates, suspends its
    /// [`HandoffWaitGate`], pauses its subscriptions, issues an MCP `2026-07-28` [`HandoffTicket`],
    /// records an [`McpElicitationRequest`], and logs an [`AuditEventKind::EmergencyStop`]
    /// compliance audit entry.
    pub fn emergency_stop_tab(&self, tab_id: TabId) {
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

        let previous_state = {
            let mut core = self.write_core();
            let (previous_state, fallback_origin, fallback_graph) = {
                let mut state = session.lock_state();
                let previous_state = state.handoff.state();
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
                    agent_message: None,
                });
                (
                    previous_state,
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
            previous_state
        };
        let plan = GovernanceCore::plan_handoff_entry(
            previous_state,
            Some(tab_id),
            self.can_emit_any_agent_updates(),
        );
        if plan.entering_waiting {
            let _ = self.dispatch_hook_unlocked(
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
        match plan.subscription_clear {
            SubscriptionClearPlan::Tab(tid) => self.services.clear_subscription_events_for_tab(tid),
            SubscriptionClearPlan::All => self.services.clear_subscription_events(),
        }
        if plan.pause_hooks {
            self.read_core().hook_bus.set_paused(true);
        }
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
        let (reason, prompt, agent_message, fallback_origin, fallback_graph) = {
            let state = session.lock_state();
            let reason = match state.handoff.state() {
                HandoffState::WaitingForHuman { reason, .. } => reason,
                HandoffState::Active { .. } => HandoffReason::UserRequested,
            };
            let (prompt, agent_message) = state.pending_elicitation.as_ref().map_or_else(
                || (format!("Human intervention required ({reason:?})."), None),
                |req| (req.prompt.clone(), req.agent_message.clone()),
            );
            (
                reason,
                prompt,
                agent_message,
                state.gov.origin_str().to_owned(),
                state.gov.graph_or_default(),
            )
        };
        core.issue_handoff_ticket_with_message(
            tab_id,
            reason,
            &prompt,
            fallback_origin,
            fallback_graph,
            agent_message,
        )
    }

    pub(super) fn apply_handoff_trigger(
        &self,
        session: &AsyncTabSession<F::Engine>,
        trigger: HandoffTriggerRequest,
    ) -> HandoffTicket {
        let pending_terminal = trigger.pending_terminal;
        let ticket = self.trigger_tab_handoff_inner(
            session,
            trigger.reason,
            &trigger.prompt,
            trigger.actor,
            trigger.correlation_id,
            trigger.agent_message,
            true,
        );
        if let Some(pending) = pending_terminal
            && let Some(entry) = self
                .write_core()
                .active_handoff_tickets
                .get_mut(&session.tab_id)
        {
            entry.pending_terminal = Some(*pending);
        }
        ticket
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn trigger_tab_handoff_inner(
        &self,
        session: &AsyncTabSession<F::Engine>,
        reason: HandoffReason,
        prompt: &str,
        actor: Option<ActorIdentity>,
        correlation_id: Option<String>,
        agent_message: Option<String>,
        fire_on_handoff: bool,
    ) -> HandoffTicket {
        let tab_id = session.tab_id;
        let audit_actor = actor.clone().unwrap_or_default();
        let (ticket, mode_for_log, previous_state) = {
            let mut core = self.write_core();
            let (fallback_origin, fallback_graph, mode_for_log, previous_state) = {
                let mut state = session.lock_state();
                let previous_state = state.handoff.state();
                let mode_for_log = match previous_state {
                    HandoffState::Active { mode } => mode,
                    HandoffState::WaitingForHuman { previous_mode, .. } => previous_mode,
                };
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
                    agent_message: agent_message.clone(),
                });
                (
                    state.gov.origin_str().to_owned(),
                    state.gov.graph_or_default(),
                    mode_for_log,
                    previous_state,
                )
            };
            let ticket = core.issue_handoff_ticket_with_message(
                tab_id,
                reason,
                prompt,
                fallback_origin,
                fallback_graph,
                agent_message.clone(),
            );
            (ticket, mode_for_log, previous_state)
        };
        let plan = GovernanceCore::plan_handoff_entry(
            previous_state,
            Some(tab_id),
            self.can_emit_any_agent_updates(),
        );
        if fire_on_handoff && plan.entering_waiting {
            let _ = self.dispatch_hook_unlocked(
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
        session.handoff_gate.suspend();
        match plan.subscription_clear {
            SubscriptionClearPlan::Tab(tid) => self.services.clear_subscription_events_for_tab(tid),
            SubscriptionClearPlan::All => self.services.clear_subscription_events(),
        }
        if plan.pause_hooks {
            self.read_core().hook_bus.set_paused(true);
        }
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
            self.services.record_browser_action(
                "mcp",
                &audit_actor,
                mode_for_log,
                audit_actor.default_trust_level(),
                Some(tab_id),
                "handoff_request",
                None,
                audit_summary,
                correlation_id.as_deref(),
                Some(&err_hint),
            );
        }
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
