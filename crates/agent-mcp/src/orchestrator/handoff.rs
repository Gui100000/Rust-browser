use browser_core::{
    ActorIdentity, AuditEventKind, AuditOutcome, ControlMode, CoreError, HandoffController,
    HandoffReason, HandoffResolution, HandoffState, HumanAuthorizationDecision,
    HumanAuthorizationResponse, LifecycleEvent, TabId, TrustLevel, redact_sensitive_text,
    sanitize_optional_auth_message,
};
#[cfg(doc)]
use browser_core::{AuditSink, NavigationPolicy};
use web_engine::{
    EngineError, PreparedDocument, PureRustWebEngine, SemanticGraph, WebEngineBackend,
};

use crate::governance_core::{
    GateOutcome, GovernanceCore, HandoffTriggerRequest, SubscriptionClearPlan,
    audit_outcome_for_error, extract_origin, record_mcp_action_log, validate_resource_uri_prefix,
};
use crate::protocol::{
    AgentError, ClientCapabilities, HandoffResolutionReceipt, HandoffTicket, McpElicitationRequest,
    SubscriptionEvent, SubscriptionFilter,
};

use super::SharedStateOrchestrator;

impl<E: WebEngineBackend> SharedStateOrchestrator<E> {
    pub(super) fn apply_handoff_trigger(&mut self, trigger: HandoffTriggerRequest) {
        let tab_id = trigger.tab_id;
        let pending_terminal = trigger.pending_terminal;
        self.trigger_human_handoff_with_context(
            tab_id,
            trigger.reason,
            &trigger.prompt,
            trigger.actor,
            trigger.correlation_id,
            trigger.agent_message,
        );
        if let Some(pending) = pending_terminal
            && let Some(entry) = self.core.active_handoff_tickets.get_mut(&tab_id)
        {
            entry.pending_terminal = Some(*pending);
        }
    }

    pub(super) fn unwrap_gate<T>(&mut self, outcome: GateOutcome<T>) -> Result<T, AgentError> {
        match outcome {
            GateOutcome::Proceed(val) => Ok(val),
            GateOutcome::Reject {
                error,
                trigger_handoff,
            } => {
                if let Some(trigger) = trigger_handoff {
                    self.apply_handoff_trigger(trigger);
                }
                Err(error)
            }
        }
    }

    /// Returns a shared reference to the [`HandoffController`].
    #[must_use]
    pub const fn handoff(&self) -> &HandoffController {
        &self.handoff
    }

    /// Configures negotiated MCP `2026-07-28` [`ClientCapabilities`] for this session.
    pub const fn set_client_capabilities(&mut self, capabilities: ClientCapabilities) {
        self.core.client_capabilities = capabilities;
    }

    /// Returns the currently negotiated MCP `2026-07-28` [`ClientCapabilities`].
    #[must_use]
    pub const fn client_capabilities(&self) -> ClientCapabilities {
        self.core.client_capabilities
    }

    /// Returns the currently active non-blocking [`HandoffTicket`] for `tab_id`, if any.
    #[must_use]
    pub fn active_handoff_ticket(&self, tab_id: TabId) -> Option<&HandoffTicket> {
        self.core
            .active_handoff_tickets
            .get(&tab_id)
            .map(|entry| &entry.ticket)
    }

    fn issue_handoff_ticket(
        &mut self,
        tab_id: TabId,
        reason: HandoffReason,
        local_ui_notice: &str,
        agent_message: Option<String>,
    ) -> HandoffTicket {
        let (origin, graph) = self.tabs.get(&tab_id).map_or_else(
            || (String::new(), SemanticGraph::default()),
            |tab| (tab.gov.origin_str().to_owned(), tab.gov.graph_or_default()),
        );
        self.core.issue_handoff_ticket_with_message(
            tab_id,
            reason,
            local_ui_notice,
            origin,
            graph,
            agent_message,
        )
    }

    pub(super) fn current_or_issued_ticket_for_waiting(
        &mut self,
        preferred_tab: TabId,
    ) -> HandoffTicket {
        if let Some(entry) = self.core.active_handoff_tickets.get(&preferred_tab) {
            return entry.ticket.clone();
        }
        if let Some(entry) = self.core.active_handoff_tickets.values().next() {
            return entry.ticket.clone();
        }
        let reason = match self.handoff.state() {
            HandoffState::WaitingForHuman { reason, .. } => reason,
            HandoffState::Active { .. } => HandoffReason::UserRequested,
        };
        let (notice, agent_message) = self.pending_elicitation.as_ref().map_or_else(
            || {
                (
                    "Human intervention required in local browser UI.".to_owned(),
                    None,
                )
            },
            |req| (req.prompt.clone(), req.agent_message.clone()),
        );
        self.issue_handoff_ticket(preferred_tab, reason, &notice, agent_message)
    }

    /// Validates a [`SubscriptionFilter`] for MCP `2026-07-28` `subscriptions/listen`.
    ///
    /// Enforces the `browser://` URI prefix scheme, byte-length and character bounds, and
    /// ensures any targeted [`TabId`] refers to a registered tab.
    pub fn accepted_subscription_filter(
        &self,
        filter: &SubscriptionFilter,
    ) -> Result<(), AgentError> {
        if let Some(ref prefix) = filter.resource_uri_prefix {
            validate_resource_uri_prefix(prefix)?;
        }
        if let Some(tab_id) = filter.tab_id
            && !self.tabs.contains_key(&tab_id)
        {
            return Err(AgentError::Core(CoreError::TabNotFound(tab_id)));
        }
        Ok(())
    }

    /// Drains queued [`SubscriptionEvent`] values matching `filter` in FIFO order.
    ///
    /// Strictly enforces **Zero-Token Sleep**: while [`HandoffController::can_emit_agent_updates`]
    /// is `false` (including [`HandoffState::WaitingForHuman`] and [`ControlMode::HumanGui`]),
    /// this method unconditionally returns an empty `Vec` so zero screenshots, semantic graphs,
    /// or DOM diffs leave the orchestrator.
    pub fn drain_subscription_events(
        &mut self,
        filter: &SubscriptionFilter,
    ) -> Vec<SubscriptionEvent> {
        if !self.handoff.can_emit_agent_updates() {
            return Vec::new();
        }
        self.services
            .drain_subscription_events_with(filter, |_| true)
    }

    /// Non-destructively reads matching [`SubscriptionEvent`] items whose sequence number is
    /// strictly greater than `*cursor`, advancing `*cursor` for the caller's session without
    /// consuming events from other concurrent sessions.
    ///
    /// Suppresses all delivery while Zero-Token Sleep is active.
    #[must_use]
    pub fn read_subscription_events_since(
        &self,
        cursor: &mut u64,
        filter: &SubscriptionFilter,
    ) -> Vec<SubscriptionEvent> {
        if !self.handoff.can_emit_agent_updates() {
            return Vec::new();
        }
        self.services
            .read_subscription_events_since_with(cursor, filter, |_| true)
    }

    /// Returns a shared handle to the event-driven [`crate::governance_core::SubscriptionEventNotifier`]
    /// woken whenever subscription events are enqueued or cleared.
    #[must_use]
    pub fn subscription_event_notifier(
        &self,
    ) -> std::sync::Arc<crate::governance_core::SubscriptionEventNotifier> {
        self.services.subscription_notifier()
    }

    fn record_human_navigation_outcome(
        &self,
        tab_id: Option<TabId>,
        url: &str,
        summary: String,
        error: Option<&AgentError>,
    ) {
        self.services.record_browser_action(
            "human",
            &ActorIdentity::Human,
            ControlMode::HumanGui,
            TrustLevel::UserDirect,
            tab_id,
            "navigate_human",
            Some(url),
            summary.clone(),
            None,
            error,
        );
        let outcome = error.map_or(AuditOutcome::Allowed, audit_outcome_for_error);
        self.services.record_audit(
            ActorIdentity::Human,
            TrustLevel::UserDirect,
            None,
            tab_id,
            AuditEventKind::Navigation,
            outcome,
            summary,
        );
    }

    /// Navigates interactively on behalf of a human operator in [`ControlMode::HumanGui`]
    /// (or during human intervention).
    ///
    /// Enforces [`NavigationPolicy`] (scheme/SSRF protection), but is never blocked by automated
    /// crawler (`robots.txt`) or Text and Data Mining (`tdmrep.json`, `noai`) opt-outs.
    pub fn navigate_human(
        &mut self,
        url: &str,
        tab_id: Option<TabId>,
    ) -> Result<String, AgentError> {
        let target_tab = match self.resolve_tab_id(tab_id) {
            Ok(tab) => tab,
            Err(err) => {
                let summary = format!("human navigation to {url} failed tab resolution");
                self.record_human_navigation_outcome(tab_id, url, summary, Some(&err));
                return Err(err);
            }
        };
        let validated = match self.core.validate_navigation_url(url) {
            Ok(v) => v,
            Err(err) => {
                let summary = format!("human navigation blocked for {url}");
                self.record_human_navigation_outcome(Some(target_tab), url, summary, Some(&err));
                return Err(err);
            }
        };
        // Interactive human browsing in ControlMode::HumanGui is never blocked by crawler/TDM opt-outs.
        let _ = self
            .core
            .evaluate_rights_for_url(validated.as_str(), ControlMode::HumanGui, None);
        if let Err(err) = self.engine.navigate(validated.as_str()) {
            let agent_err = AgentError::Engine(err);
            let summary = format!("human navigation error for {}", validated.as_str());
            self.record_human_navigation_outcome(
                Some(target_tab),
                validated.as_str(),
                summary,
                Some(&agent_err),
            );
            return Err(agent_err);
        }
        let current_url = self.engine.current_url().to_owned();
        let new_origin = extract_origin(&current_url);
        let current = self.engine.extract_semantic_graph();
        let tab = self
            .tabs
            .get_mut(&target_tab)
            .ok_or(AgentError::Core(CoreError::TabNotFound(target_tab)))?;
        let _ = tab
            .gov
            .commit_navigation(current_url.clone(), new_origin, current, None);
        let summary = format!("human navigated to {current_url}");
        self.record_human_navigation_outcome(Some(target_tab), &current_url, summary, None);
        Ok(current_url)
    }

    /// Records a failed interactive human navigation (for example, an off-thread background fetch
    /// error) in both the human Action Log and [`AuditEventKind::Navigation`] compliance log.
    pub fn record_human_navigation_failure(
        &mut self,
        tab_id: Option<TabId>,
        requested_url: &str,
        engine_err: &EngineError,
    ) {
        let resolved_tab = self.resolve_tab_id(tab_id).ok().or(tab_id);
        let agent_err = AgentError::Engine(engine_err.clone());
        let summary = format!("human navigation error for {requested_url}");
        self.record_human_navigation_outcome(
            resolved_tab,
            requested_url,
            summary,
            Some(&agent_err),
        );
    }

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

    pub(super) fn trigger_human_handoff_with_context(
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

impl SharedStateOrchestrator<PureRustWebEngine> {
    /// Commits a pre-fetched [`PreparedDocument`] on behalf of an interactive human operator in
    /// [`ControlMode::HumanGui`], updating per-tab governance snapshots, human Action Log entries,
    /// and [`AuditEventKind::Navigation`] compliance records on both success and failure.
    pub fn commit_human_fetched_page(
        &mut self,
        tab_id: Option<TabId>,
        requested_url: &str,
        prepared: PreparedDocument,
    ) -> Result<String, AgentError> {
        let target_tab = match self.resolve_tab_id(tab_id) {
            Ok(tab) => tab,
            Err(err) => {
                let summary = format!("human navigation to {requested_url} failed tab resolution");
                self.record_human_navigation_outcome(tab_id, requested_url, summary, Some(&err));
                return Err(err);
            }
        };
        let validated = match self.core.validate_navigation_url(requested_url) {
            Ok(v) => v,
            Err(err) => {
                let summary = format!("human navigation blocked for {requested_url}");
                self.record_human_navigation_outcome(
                    Some(target_tab),
                    requested_url,
                    summary,
                    Some(&err),
                );
                return Err(err);
            }
        };
        // Interactive human browsing in ControlMode::HumanGui is never blocked by crawler/TDM opt-outs.
        let _ = self
            .core
            .evaluate_rights_for_url(validated.as_str(), ControlMode::HumanGui, None);
        if let Err(err) = self
            .engine
            .commit_prepared_document(validated.as_str(), prepared)
        {
            let agent_err = AgentError::Engine(err);
            let summary = format!("human navigation error for {}", validated.as_str());
            self.record_human_navigation_outcome(
                Some(target_tab),
                validated.as_str(),
                summary,
                Some(&agent_err),
            );
            return Err(agent_err);
        }
        let current_url = {
            let engine_url = self.engine.current_url();
            if engine_url.is_empty() {
                validated.as_str().to_owned()
            } else {
                engine_url.to_owned()
            }
        };
        let new_origin = extract_origin(&current_url);
        let current = self.engine.extract_semantic_graph();
        let tab = self
            .tabs
            .get_mut(&target_tab)
            .ok_or(AgentError::Core(CoreError::TabNotFound(target_tab)))?;
        let _ = tab
            .gov
            .commit_navigation(current_url.clone(), new_origin, current, None);
        let summary = format!("human navigated to {current_url}");
        self.record_human_navigation_outcome(Some(target_tab), &current_url, summary, None);
        Ok(current_url)
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use browser_core::{
        ActionActorSegment, ActionLogFilter, ActionOutcome, AuditEventKind, AuditOutcome,
        ControlMode, CoreError, InMemoryAuditSink, TabId,
    };
    use web_engine::{
        DomDocument, EngineError, FetchedPageMetadata, FetchedSubresourceBundle,
        HttpResponseMetadata, PreparedDocument, PureRustWebEngine, WebEngineBackend,
    };

    use crate::SharedStateOrchestrator;
    use crate::protocol::AgentError;

    fn sample_prepared_document(final_url: &str, html: &str) -> PreparedDocument {
        PreparedDocument {
            dom: DomDocument::parse_html_uncomputed(html),
            page_metadata: FetchedPageMetadata {
                response: HttpResponseMetadata {
                    final_url: final_url.to_owned(),
                    status_code: 200,
                    content_type: Some("text/html; charset=utf-8".to_owned()),
                    content_language: None,
                    x_robots_tag: None,
                    tdm_reservation: None,
                    tdm_policy: None,
                    headers: BTreeMap::new(),
                    raw_headers: Vec::new(),
                },
                robots_txt: None,
            },
            subresources: FetchedSubresourceBundle::default(),
        }
    }

    #[test]
    fn commit_human_fetched_page_updates_governance_action_log_and_audit_on_success() {
        let mut orch =
            SharedStateOrchestrator::new(PureRustWebEngine::new(), ControlMode::HumanGui)
                .with_audit_sink(InMemoryAuditSink::new());
        let tab_id = TabId(1);
        let prepared = sample_prepared_document(
            "https://example.org/final",
            "<html><head><title>Final</title></head><body><h1>Committed Heading</h1></body></html>",
        );

        let final_url = orch
            .commit_human_fetched_page(Some(tab_id), "https://example.org/start", prepared)
            .expect("commit_human_fetched_page should succeed");
        assert_eq!(final_url, "https://example.org/final");
        assert_eq!(orch.engine().current_url(), "https://example.org/final");

        // Governance snapshot updated for tab 1.
        let tab_snap = orch
            .tab_targets_snapshot()
            .into_iter()
            .find(|t| t.tab_id == tab_id)
            .expect("tab 1 present in orchestrator");
        assert_eq!(tab_snap.url, "https://example.org/final");
        let tab_state = orch.tabs.get(&tab_id).expect("tab 1 state");
        assert_eq!(tab_state.gov.origin_str(), "https://example.org");
        assert!(!tab_state.gov.graph_or_default().nodes.is_empty());

        // Human Action Log recorded.
        let actions = orch.action_log_store().query(&ActionLogFilter::default());
        assert_eq!(actions.len(), 1);
        assert_eq!(actions[0].segment, ActionActorSegment::Human);
        assert_eq!(actions[0].action_kind, "navigate_human");
        assert_eq!(actions[0].tab_id, Some(tab_id.0));
        assert_eq!(
            actions[0].target.as_deref(),
            Some("https://example.org/final")
        );
        assert_eq!(actions[0].outcome, ActionOutcome::Succeeded);

        // AuditEventKind::Navigation recorded with AuditOutcome::Allowed.
        let audit_events = orch.audit_sink().snapshot();
        assert_eq!(audit_events.len(), 1);
        assert_eq!(audit_events[0].event, AuditEventKind::Navigation);
        assert_eq!(audit_events[0].tab_id, Some(tab_id));
        assert_eq!(audit_events[0].outcome, AuditOutcome::Allowed);
    }

    #[test]
    fn commit_human_fetched_page_logs_failures_for_missing_tab_policy_block_and_engine_error() {
        let mut orch =
            SharedStateOrchestrator::new(PureRustWebEngine::new(), ControlMode::HumanGui)
                .with_audit_sink(InMemoryAuditSink::new());

        // 1. Missing tab ID.
        let missing_err = orch
            .commit_human_fetched_page(
                Some(TabId(99)),
                "https://example.org/missing",
                sample_prepared_document(
                    "https://example.org/missing",
                    "<html><body>Missing</body></html>",
                ),
            )
            .expect_err("unregistered tab must fail");
        assert!(matches!(
            missing_err,
            AgentError::Core(CoreError::TabNotFound(TabId(99)))
        ));

        // 2. Policy-blocked requested URL.
        let blocked_err = orch
            .commit_human_fetched_page(
                Some(TabId(1)),
                "javascript:alert(1)",
                sample_prepared_document(
                    "javascript:alert(1)",
                    "<html><body>Blocked</body></html>",
                ),
            )
            .expect_err("disallowed scheme must be blocked");
        assert!(matches!(blocked_err, AgentError::NavigationBlocked(_)));

        // 3. Commit-time engine error (HTTPS -> HTTP downgrade redirect).
        let downgrade_err = orch
            .commit_human_fetched_page(
                Some(TabId(1)),
                "https://example.org/secure",
                sample_prepared_document(
                    "http://example.org/insecure",
                    "<html><body>Downgrade</body></html>",
                ),
            )
            .expect_err("HTTPS->HTTP downgrade redirect must fail at commit");
        assert!(matches!(downgrade_err, AgentError::Engine(_)));

        let actions = orch.action_log_store().query(&ActionLogFilter::default());
        assert_eq!(actions.len(), 3);
        assert!(
            actions.iter().all(
                |e| e.segment == ActionActorSegment::Human && e.action_kind == "navigate_human"
            )
        );
        assert_eq!(actions[0].outcome, ActionOutcome::Failed);
        assert_eq!(actions[1].outcome, ActionOutcome::DeniedByPolicy);
        assert_eq!(actions[2].outcome, ActionOutcome::Failed);

        let audit_events = orch.audit_sink().snapshot();
        assert_eq!(audit_events.len(), 3);
        assert!(
            audit_events
                .iter()
                .all(|e| e.event == AuditEventKind::Navigation)
        );
        assert!(matches!(
            audit_events[0].outcome,
            AuditOutcome::Error { .. }
        ));
        assert!(matches!(
            audit_events[1].outcome,
            AuditOutcome::Denied { .. }
        ));
        assert!(matches!(
            audit_events[2].outcome,
            AuditOutcome::Error { .. }
        ));
    }

    #[test]
    fn record_human_navigation_failure_logs_action_and_audit_entries() {
        let mut orch =
            SharedStateOrchestrator::new(PureRustWebEngine::new(), ControlMode::HumanGui)
                .with_audit_sink(InMemoryAuditSink::new());
        let engine_err = EngineError::NavigationFailed {
            url: "https://offline.example/page".to_owned(),
            reason: "DNS resolution failed: NXDOMAIN".to_owned(),
        };

        orch.record_human_navigation_failure(
            Some(TabId(1)),
            "https://offline.example/page",
            &engine_err,
        );

        let actions = orch.action_log_store().query(&ActionLogFilter::default());
        assert_eq!(actions.len(), 1);
        assert_eq!(actions[0].segment, ActionActorSegment::Human);
        assert_eq!(actions[0].action_kind, "navigate_human");
        assert_eq!(actions[0].tab_id, Some(1));
        assert_eq!(
            actions[0].target.as_deref(),
            Some("https://offline.example/page")
        );
        assert_eq!(actions[0].outcome, ActionOutcome::Failed);

        let audit_events = orch.audit_sink().snapshot();
        assert_eq!(audit_events.len(), 1);
        assert_eq!(audit_events[0].event, AuditEventKind::Navigation);
        assert_eq!(audit_events[0].tab_id, Some(TabId(1)));
        assert!(matches!(
            audit_events[0].outcome,
            AuditOutcome::Error { ref message } if message.contains("DNS resolution failed")
        ));
    }
}
