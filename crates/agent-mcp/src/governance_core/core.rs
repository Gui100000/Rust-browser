use std::collections::{BTreeMap, VecDeque};
use std::sync::Arc;

use browser_core::{
    ActionSensitivity, ActorIdentity, AgentConfig, AgentDisclosure, AntiLoopCircuitBreaker,
    AuditEventKind, AuditOutcome, ByokProviderRef, CircuitBreakerStatus, ControlMode, CoreError,
    DeviceFormFactor, DisabledTerminalBackend, HandoffReason, HandoffResolution, HandoffState,
    HookDecision, HumanAuthorizationDecision, InMemoryHookBus, InMemorySkillRegistry,
    LifecycleEvent, LlmProviderId, NavigationPolicy, PolicyCheckingWasiSandbox, RightsDecision,
    RightsMetadata, RightsPolicyEvaluator, SandboxExecutionPolicy, TabId, TaintDecision,
    TaintFirewall, TerminalBackend, TerminalCommandResult, TrustLevel, ValidatedUrl, VaultConfig,
    WasiResourceLimits, WasiSandbox,
};
use file_normalizer::{DocumentNormalizer, PlainTextNormalizer};
use serde_json::json;
use web_engine::SemanticGraph;

use crate::protocol::{
    AgentError, ClientCapabilities, HandoffTicket, InputRequestDescriptor, InputRequestMode,
    MAX_HANDOFF_WAIT_CAP_SECS, McpToolOutcome, McpToolResponse, SubscriptionEvent,
};

use super::{
    ActiveHandoffEntry, CompletedHandoffRecord, DEFAULT_AGENT_DISCLOSURE_NAME, GateOutcome,
    GovernanceCore, GovernanceServices, HandoffTriggerRequest, MAX_ACTIVE_HANDOFF_TICKETS,
    PendingTerminalHandoff, TabGovernanceState, bounded_semantic_diff_json, handoff_reason_slug,
    parse_capped_wait_secs, parse_max_diff_nodes,
};

/// Sans-I/O plan describing which queued subscription events should be cleared on handoff entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SubscriptionClearPlan {
    /// Clear queued subscription events belonging strictly to one tab.
    Tab(TabId),
    /// Clear all queued subscription events across every tab.
    All,
}

/// Sans-I/O transition plan computed by [`GovernanceCore::plan_handoff_entry`] for both sync and
/// async orchestrators.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct HandoffEntryPlan {
    /// `true` only when transitioning from an active state into `WaitingForHuman`.
    pub entering_waiting: bool,
    /// `true` when the shared lifecycle hook bus should be paused.
    pub pause_hooks: bool,
    /// `true` when per-tab / session subscription delivery should be paused for human control.
    pub pause_subscriptions: bool,
    /// Subscription event queue clearing directive for Zero-Token Sleep.
    pub subscription_clear: SubscriptionClearPlan,
}

/// Sans-I/O transition plan computed by [`GovernanceCore::plan_handoff_resolution`] for both sync
/// and async orchestrators.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct HandoffResolutionPlan {
    /// Resulting [`ControlMode`] after resolving the handoff.
    pub next_mode: ControlMode,
    /// `true` when no waiting tabs remain and the shared hook bus should be unpaused.
    pub unpause_hooks: bool,
    /// `true` when subscriptions should remain paused (e.g., `ControlMode::HumanGui`).
    pub pause_subscriptions: bool,
}

impl GovernanceCore {
    pub(crate) fn new<F: TaintFirewall + 'static>(
        taint_firewall: F,
        navigation_policy: NavigationPolicy,
        config: &AgentConfig,
    ) -> Self {
        let mut skill_registry = InMemorySkillRegistry::new();
        if config.skills_enabled {
            let _ = browser_core::register_builtin_modern_web_guidance(&mut skill_registry);
        }
        Self {
            taint_firewall: Arc::new(taint_firewall),
            navigation_policy,
            rights_evaluator: Arc::new(RightsPolicyEvaluator::default()),
            normalizer: Arc::new(PlainTextNormalizer),
            hook_bus: InMemoryHookBus::with_enabled(config.hooks_enabled),
            skill_registry,
            skills_enabled: config.skills_enabled,
            vault_config: VaultConfig::default(),
            device_form_factor: DeviceFormFactor::Desktop,
            sandbox_policy: SandboxExecutionPolicy::default(),
            wasi_limits: WasiResourceLimits::default(),
            wasi_sandbox: Arc::new(PolicyCheckingWasiSandbox::with_noop(
                DeviceFormFactor::Desktop,
                SandboxExecutionPolicy::default(),
            )),
            custom_wasi_sandbox: false,
            terminal_backend: Arc::new(DisabledTerminalBackend),
            client_capabilities: ClientCapabilities::default(),
            active_handoff_tickets: BTreeMap::new(),
            completed_handoffs: BTreeMap::new(),
            completed_handoff_order: VecDeque::new(),
            next_handoff_id: 1,
        }
    }

    /// Returns a lightweight sans-I/O execution snapshot sharing `Arc`-backed policy, sandbox,
    /// and [`InMemoryHookBus`] handles so [`crate::AsyncSharedStateOrchestrator`] can drop its
    /// `GovernanceCore` read lock before invoking [`Self::execute_sans_io_mcp_tool`] (which may
    /// execute WASI sandboxes or [`browser_core::LifecycleHook::on_event`] callbacks).
    pub(crate) fn snapshot_for_sans_io(&self) -> Self {
        Self {
            taint_firewall: Arc::clone(&self.taint_firewall),
            navigation_policy: self.navigation_policy.clone(),
            rights_evaluator: Arc::clone(&self.rights_evaluator),
            normalizer: Arc::clone(&self.normalizer),
            hook_bus: self.hook_bus.clone(),
            skill_registry: self.skill_registry.clone(),
            skills_enabled: self.skills_enabled,
            vault_config: self.vault_config.clone(),
            device_form_factor: self.device_form_factor,
            sandbox_policy: self.sandbox_policy,
            wasi_limits: self.wasi_limits.clone(),
            wasi_sandbox: Arc::clone(&self.wasi_sandbox),
            custom_wasi_sandbox: self.custom_wasi_sandbox,
            terminal_backend: Arc::clone(&self.terminal_backend),
            client_capabilities: self.client_capabilities,
            active_handoff_tickets: BTreeMap::new(),
            completed_handoffs: BTreeMap::new(),
            completed_handoff_order: VecDeque::new(),
            next_handoff_id: self.next_handoff_id,
        }
    }

    pub(crate) fn set_device_form_factor(&mut self, form_factor: DeviceFormFactor) {
        self.device_form_factor = form_factor;
        if !self.custom_wasi_sandbox {
            self.wasi_sandbox = Arc::new(PolicyCheckingWasiSandbox::with_noop(
                self.device_form_factor,
                self.sandbox_policy,
            ));
        }
    }

    pub(crate) fn set_sandbox_policy(&mut self, policy: SandboxExecutionPolicy) {
        self.sandbox_policy = policy;
        if !self.custom_wasi_sandbox {
            self.wasi_sandbox = Arc::new(PolicyCheckingWasiSandbox::with_noop(
                self.device_form_factor,
                self.sandbox_policy,
            ));
        }
    }

    pub(crate) fn set_normalizer_arc(&mut self, normalizer: Arc<dyn DocumentNormalizer>) {
        self.normalizer = normalizer;
    }

    pub(crate) fn set_wasi_limits(&mut self, limits: WasiResourceLimits) {
        self.wasi_limits = limits;
    }

    pub(crate) fn set_wasi_sandbox<W: WasiSandbox + 'static>(&mut self, sandbox: W) {
        self.set_wasi_sandbox_arc(Arc::new(sandbox));
    }

    pub(crate) fn set_wasi_sandbox_arc(&mut self, sandbox: Arc<dyn WasiSandbox>) {
        self.wasi_sandbox = sandbox;
        self.custom_wasi_sandbox = true;
    }

    pub(crate) fn set_terminal_backend<T: TerminalBackend + 'static>(&mut self, backend: T) {
        self.set_terminal_backend_arc(Arc::new(backend));
    }

    pub(crate) fn set_terminal_backend_arc(&mut self, backend: Arc<dyn TerminalBackend>) {
        self.terminal_backend = backend;
    }

    /// Resolves outbound AI [`AgentDisclosure`] metadata for a [`HandoffState`].
    #[must_use]
    pub(crate) fn agent_disclosure_for_state(state: HandoffState) -> Option<AgentDisclosure> {
        match state {
            HandoffState::Active {
                mode: ControlMode::AutonomousAgent,
            } => Some(AgentDisclosure::new(
                DEFAULT_AGENT_DISCLOSURE_NAME,
                env!("CARGO_PKG_VERSION"),
                ActorIdentity::AutonomousAgent {
                    agent_id: "shared-state-orchestrator".to_owned(),
                },
            )),
            HandoffState::Active {
                mode: ControlMode::HeadlessGrounding,
            } => Some(AgentDisclosure::new(
                DEFAULT_AGENT_DISCLOSURE_NAME,
                env!("CARGO_PKG_VERSION"),
                ActorIdentity::HeadlessGrounding {
                    client_id: "headless-grounding".to_owned(),
                },
            )),
            HandoffState::Active {
                mode: ControlMode::Collaborative,
            } => Some(AgentDisclosure::new(
                DEFAULT_AGENT_DISCLOSURE_NAME,
                env!("CARGO_PKG_VERSION"),
                ActorIdentity::AutonomousAgent {
                    agent_id: "collaborative-agent".to_owned(),
                },
            )),
            HandoffState::Active {
                mode: ControlMode::HumanGui,
            }
            | HandoffState::WaitingForHuman { .. } => None,
        }
    }

    pub(crate) fn validate_navigation_url(&self, raw: &str) -> Result<ValidatedUrl, AgentError> {
        self.navigation_policy
            .validate_url(raw)
            .map_err(|err| match err {
                CoreError::NavigationBlocked(reason) => AgentError::NavigationBlocked(reason),
                other => AgentError::Core(other),
            })
    }

    pub(crate) fn evaluate_rights_for_url(
        &self,
        url: &str,
        mode: ControlMode,
        page_metadata: Option<&RightsMetadata>,
    ) -> RightsDecision {
        self.rights_evaluator.evaluate_url(url, mode, page_metadata)
    }

    pub(crate) fn enforce_rights_policy(
        &self,
        url: &str,
        mode: ControlMode,
        page_metadata: Option<&RightsMetadata>,
    ) -> Result<RightsDecision, AgentError> {
        match self.evaluate_rights_for_url(url, mode, page_metadata) {
            RightsDecision::BlockAutomatedIngestion { reason } => {
                Err(AgentError::RightsOptOutBlocked { reason })
            }
            decision => Ok(decision),
        }
    }

    pub(crate) fn resolve_byok_provider(
        &self,
        provider: &LlmProviderId,
    ) -> Result<ByokProviderRef, AgentError> {
        let entry = self
            .vault_config
            .find_by_provider(provider)
            .ok_or_else(|| {
                AgentError::Protocol(format!("BYOK provider `{provider}` is not configured"))
            })?;
        entry.validate()?;
        Ok(entry.clone())
    }

    pub(crate) fn evaluate_taint_policy(
        &self,
        services: &GovernanceServices,
        trust: TrustLevel,
        sensitivity: ActionSensitivity,
        tab_id: TabId,
        actor: &ActorIdentity,
        correlation_id: Option<&str>,
    ) -> GateOutcome<()> {
        match self.taint_firewall.evaluate(trust, sensitivity) {
            TaintDecision::Allow => {
                services.record_audit(
                    actor.clone(),
                    trust,
                    correlation_id,
                    Some(tab_id),
                    AuditEventKind::TaintDecision,
                    AuditOutcome::Allowed,
                    format!("taint firewall allowed {sensitivity:?}"),
                );
                GateOutcome::Proceed(())
            }
            TaintDecision::Deny { reason } => {
                services.record_audit(
                    actor.clone(),
                    trust,
                    correlation_id,
                    Some(tab_id),
                    AuditEventKind::TaintDecision,
                    AuditOutcome::Denied {
                        reason: reason.clone(),
                    },
                    format!("taint firewall denied {sensitivity:?}: {reason}"),
                );
                GateOutcome::Reject {
                    error: AgentError::TaintDenied(reason),
                    trigger_handoff: None,
                }
            }
            TaintDecision::RequireHumanApproval { reason } => {
                services.record_audit(
                    actor.clone(),
                    trust,
                    correlation_id,
                    Some(tab_id),
                    AuditEventKind::TaintDecision,
                    AuditOutcome::HumanApprovalRequired,
                    format!("taint firewall escalated {sensitivity:?} to human approval: {reason}"),
                );
                let handoff_reason = match sensitivity {
                    ActionSensitivity::PaymentOrDestructive => HandoffReason::PaymentConfirmation,
                    ActionSensitivity::CredentialAccess => HandoffReason::TwoFactorAuth,
                    ActionSensitivity::ReadOnly
                    | ActionSensitivity::Navigation
                    | ActionSensitivity::FormSubmission
                    | ActionSensitivity::LocalFileUpload => HandoffReason::UserRequested,
                };
                GateOutcome::Reject {
                    error: AgentError::HumanApprovalRequired(reason.clone()),
                    trigger_handoff: Some(HandoffTriggerRequest {
                        tab_id,
                        reason: handoff_reason,
                        prompt: reason,
                        actor: Some(actor.clone()),
                        correlation_id: correlation_id.map(str::to_owned),
                        agent_message: None,
                        pending_terminal: None,
                    }),
                }
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn dispatch_hook(
        &self,
        services: &GovernanceServices,
        can_emit: bool,
        event: LifecycleEvent,
        tab_id: TabId,
        actor: &ActorIdentity,
        trust: TrustLevel,
        correlation_id: Option<&str>,
    ) -> GateOutcome<()> {
        if !can_emit {
            return GateOutcome::Reject {
                error: AgentError::ZeroTokenSleepActive,
                trigger_handoff: None,
            };
        }
        match self.hook_bus.dispatch(&event) {
            HookDecision::Continue => GateOutcome::Proceed(()),
            HookDecision::Block { reason } => {
                services.record_audit(
                    actor.clone(),
                    trust,
                    correlation_id,
                    Some(tab_id),
                    AuditEventKind::HookBlock,
                    AuditOutcome::Denied {
                        reason: reason.clone(),
                    },
                    format!("lifecycle hook blocked action: {reason}"),
                );
                GateOutcome::Reject {
                    error: AgentError::HookBlocked(reason),
                    trigger_handoff: None,
                }
            }
            HookDecision::RequireHumanApproval { reason } => {
                services.record_audit(
                    actor.clone(),
                    trust,
                    correlation_id,
                    Some(tab_id),
                    AuditEventKind::HookBlock,
                    AuditOutcome::HumanApprovalRequired,
                    format!("lifecycle hook required human approval: {reason}"),
                );
                GateOutcome::Reject {
                    error: AgentError::HumanApprovalRequired(reason.clone()),
                    trigger_handoff: Some(HandoffTriggerRequest {
                        tab_id,
                        reason: HandoffReason::UserRequested,
                        prompt: reason,
                        actor: Some(actor.clone()),
                        correlation_id: correlation_id.map(str::to_owned),
                        agent_message: None,
                        pending_terminal: None,
                    }),
                }
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn record_circuit_breaker(
        &self,
        services: &GovernanceServices,
        tab_id: TabId,
        tab_state: &mut TabGovernanceState,
        stability_hash: u64,
        actor: &ActorIdentity,
        trust: TrustLevel,
        correlation_id: Option<&str>,
    ) -> GateOutcome<()> {
        let status = tab_state.circuit_breaker.record_action_hash(stability_hash);
        if let CircuitBreakerStatus::Tripped {
            consecutive_no_op_actions,
        } = status
        {
            services.record_audit(
                actor.clone(),
                trust,
                correlation_id,
                Some(tab_id),
                AuditEventKind::CircuitBreakerTrip,
                AuditOutcome::HumanApprovalRequired,
                format!(
                    "circuit breaker tripped after {consecutive_no_op_actions} consecutive non-mutating actions (root_hash={stability_hash})"
                ),
            );
            let _ = self
                .hook_bus
                .dispatch(&LifecycleEvent::OnCircuitBreakerTrip {
                    tab_id,
                    root_hash: stability_hash,
                    consecutive_repeats: consecutive_no_op_actions,
                });
            return GateOutcome::Reject {
                error: AgentError::CircuitBreakerTripped,
                trigger_handoff: Some(HandoffTriggerRequest {
                    tab_id,
                    reason: HandoffReason::CircuitBreakerTripped,
                    prompt: "Agent repeated 3 actions without DOM/semantic mutation; human handoff required.".to_owned(),
                    actor: Some(actor.clone()),
                    correlation_id: correlation_id.map(str::to_owned),
                    agent_message: None,
                    pending_terminal: None,
                }),
            };
        }
        GateOutcome::Proceed(())
    }

    /// Computes the sans-I/O handoff entry plan (`entering_waiting`, hook pause flag, subscription
    /// pause flag, and subscription event clearing directive) shared by both
    /// [`crate::SharedStateOrchestrator`] and [`crate::AsyncSharedStateOrchestrator`].
    #[must_use]
    pub(crate) const fn plan_handoff_entry(
        previous_state: HandoffState,
        target_tab: Option<TabId>,
        any_other_tab_can_emit: bool,
    ) -> HandoffEntryPlan {
        let entering_waiting = !matches!(previous_state, HandoffState::WaitingForHuman { .. });
        let subscription_clear = match target_tab {
            Some(tab_id) => SubscriptionClearPlan::Tab(tab_id),
            None => SubscriptionClearPlan::All,
        };
        HandoffEntryPlan {
            entering_waiting,
            pause_hooks: !any_other_tab_can_emit,
            pause_subscriptions: true,
            subscription_clear,
        }
    }

    /// Computes the sans-I/O handoff resolution plan (`next_mode`, hook unpause flag, and
    /// subscription pause flag) shared by both sync and async orchestrators.
    pub(crate) fn plan_handoff_resolution(
        current_state: HandoffState,
        resolution: &HandoffResolution,
        override_mode: Option<ControlMode>,
        any_other_tab_waiting: bool,
    ) -> Result<HandoffResolutionPlan, CoreError> {
        let next_mode = match current_state {
            HandoffState::WaitingForHuman { previous_mode, .. } => {
                match (resolution, override_mode) {
                    (_, Some(explicit)) => explicit,
                    (HandoffResolution::Approved, None) => previous_mode,
                    (HandoffResolution::Denied { .. } | HandoffResolution::Cancelled, None) => {
                        ControlMode::HumanGui
                    }
                }
            }
            HandoffState::Active { .. } => {
                return Err(CoreError::InvalidTransition(
                    "cannot resolve_handoff when not in WaitingForHuman state".to_owned(),
                ));
            }
        };
        Ok(HandoffResolutionPlan {
            next_mode,
            unpause_hooks: !any_other_tab_waiting,
            pause_subscriptions: matches!(next_mode, ControlMode::HumanGui),
        })
    }

    /// Looks up the owning [`TabId`] for an active or recently completed `handoff_id`.
    #[must_use]
    pub(crate) fn handoff_tab_id(&self, handoff_id: &str) -> Option<TabId> {
        if let Some(entry) = self
            .active_handoff_tickets
            .values()
            .find(|entry| entry.ticket.handoff_id == handoff_id)
        {
            return Some(entry.ticket.tab_id);
        }
        self.completed_handoffs
            .get(handoff_id)
            .map(|record| record.ticket.tab_id)
    }

    pub(crate) fn issue_handoff_ticket(
        &mut self,
        tab_id: TabId,
        reason: HandoffReason,
        local_ui_notice: &str,
        fallback_origin: String,
        fallback_graph: SemanticGraph,
    ) -> HandoffTicket {
        self.issue_handoff_ticket_with_message(
            tab_id,
            reason,
            local_ui_notice,
            fallback_origin,
            fallback_graph,
            None,
        )
    }

    pub(crate) fn issue_handoff_ticket_with_message(
        &mut self,
        tab_id: TabId,
        reason: HandoffReason,
        local_ui_notice: &str,
        fallback_origin: String,
        fallback_graph: SemanticGraph,
        agent_message: Option<String>,
    ) -> HandoffTicket {
        self.issue_handoff_ticket_with_context(
            tab_id,
            reason,
            local_ui_notice,
            fallback_origin,
            fallback_graph,
            agent_message,
            None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn issue_handoff_ticket_with_context(
        &mut self,
        tab_id: TabId,
        reason: HandoffReason,
        local_ui_notice: &str,
        fallback_origin: String,
        fallback_graph: SemanticGraph,
        agent_message: Option<String>,
        pending_terminal: Option<PendingTerminalHandoff>,
    ) -> HandoffTicket {
        let id = self.next_handoff_id;
        self.next_handoff_id = self.next_handoff_id.saturating_add(1);

        let ticket = HandoffTicket {
            handoff_id: format!("handoff-{id}"),
            request_state: format!("rs-{id}-tab-{}-{}", tab_id.0, handoff_reason_slug(reason)),
            tab_id,
            reason,
            local_ui_notice: local_ui_notice.to_owned(),
            wait_cap_secs: MAX_HANDOFF_WAIT_CAP_SECS,
            agent_message,
        };

        let (pre_handoff_origin, pre_handoff_graph) =
            if let Some(existing) = self.active_handoff_tickets.get(&tab_id) {
                (
                    existing.pre_handoff_origin.clone(),
                    existing.pre_handoff_graph.clone(),
                )
            } else {
                (fallback_origin, fallback_graph)
            };

        if self.active_handoff_tickets.len() >= MAX_ACTIVE_HANDOFF_TICKETS
            && !self.active_handoff_tickets.contains_key(&tab_id)
            && let Some(&oldest_tab) = self.active_handoff_tickets.keys().next()
        {
            self.active_handoff_tickets.remove(&oldest_tab);
        }

        self.active_handoff_tickets.insert(
            tab_id,
            ActiveHandoffEntry {
                ticket: ticket.clone(),
                pre_handoff_origin,
                pre_handoff_graph,
                pending_terminal,
            },
        );
        ticket
    }

    pub(crate) fn take_pending_terminal_for_tab(
        &mut self,
        tab_id: TabId,
    ) -> Option<PendingTerminalHandoff> {
        self.active_handoff_tickets
            .get_mut(&tab_id)
            .and_then(|entry| entry.pending_terminal.take())
    }

    pub(crate) fn record_completed_handoff_terminal_outcome(
        &mut self,
        handoff_id: &str,
        terminal_result: Option<TerminalCommandResult>,
        terminal_error: Option<String>,
    ) {
        if let Some(record) = self.completed_handoffs.get_mut(handoff_id) {
            record.terminal_result = terminal_result;
            record.terminal_error = terminal_error;
        }
    }

    pub(crate) fn build_handoff_outcome(&self, ticket: HandoffTicket) -> McpToolOutcome {
        if self.client_capabilities.supports_input_required {
            let request_id = format!("input-{}", ticket.handoff_id);
            let prompt = ticket.local_ui_notice.clone();
            McpToolOutcome::InputRequired {
                ticket,
                input_requests: vec![InputRequestDescriptor {
                    request_id,
                    prompt,
                    mode: InputRequestMode::LocalUiHandoff,
                }],
            }
        } else {
            McpToolOutcome::WaitingForHumanFallback { ticket }
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn complete_handoff_ticket_with_response(
        &mut self,
        tab_id: TabId,
        post_url: String,
        post_origin: &str,
        post_graph: Option<&SemanticGraph>,
        can_emit: bool,
        human_decision: Option<HumanAuthorizationDecision>,
        human_message: Option<String>,
    ) -> Option<SubscriptionEvent> {
        let entry = self.active_handoff_tickets.remove(&tab_id)?;
        let post_diff = post_graph.map(|graph| {
            if entry.pre_handoff_origin.is_empty() || entry.pre_handoff_origin != post_origin {
                SemanticGraph::default().diff(graph)
            } else {
                entry.pre_handoff_graph.diff(graph)
            }
        });
        let handoff_id = entry.ticket.handoff_id.clone();
        if self.completed_handoffs.len() >= MAX_ACTIVE_HANDOFF_TICKETS
            && !self.completed_handoffs.contains_key(&handoff_id)
            && let Some(oldest_id) = self.completed_handoff_order.pop_front()
        {
            self.completed_handoffs.remove(&oldest_id);
        }
        self.completed_handoff_order.push_back(handoff_id.clone());
        self.completed_handoffs.insert(
            handoff_id.clone(),
            CompletedHandoffRecord {
                ticket: entry.ticket,
                url: if post_url.is_empty() {
                    "about:blank".to_owned()
                } else {
                    post_url
                },
                semantic_diff: post_diff.clone(),
                human_decision,
                human_message,
                terminal_result: None,
                terminal_error: None,
            },
        );
        can_emit.then_some(SubscriptionEvent::HandoffResumed {
            handoff_id,
            tab_id,
            semantic_diff: post_diff,
        })
    }

    pub(crate) fn handle_handoff_status(
        &self,
        target_tab: TabId,
        is_waiting: bool,
        arguments: &serde_json::Value,
    ) -> Result<McpToolOutcome, AgentError> {
        let effective_wait_secs = parse_capped_wait_secs(arguments)?;

        if is_waiting {
            let ticket = self
                .active_handoff_tickets
                .get(&target_tab)
                .or_else(|| self.active_handoff_tickets.values().next())
                .map(|entry| &entry.ticket);
            return Ok(McpToolOutcome::Complete(McpToolResponse {
                success: true,
                payload: json!({
                    "status": "waiting_for_human",
                    "tab_id": target_tab,
                    "wait_cap_secs": MAX_HANDOFF_WAIT_CAP_SECS,
                    "effective_wait_secs": effective_wait_secs,
                    "ticket": ticket,
                }),
            }));
        }

        let requested_id = arguments
            .get("handoff_id")
            .and_then(serde_json::Value::as_str);
        let resumed_record = requested_id
            .and_then(|id| self.completed_handoffs.get(id))
            .or_else(|| {
                self.completed_handoffs
                    .values()
                    .find(|rec| rec.ticket.tab_id == target_tab)
            });

        if let Some(record) = resumed_record {
            Ok(McpToolOutcome::Complete(McpToolResponse {
                success: true,
                payload: json!({
                    "status": "resumed",
                    "tab_id": record.ticket.tab_id,
                    "handoff_id": record.ticket.handoff_id,
                    "wait_cap_secs": MAX_HANDOFF_WAIT_CAP_SECS,
                    "effective_wait_secs": effective_wait_secs,
                }),
            }))
        } else {
            Ok(McpToolOutcome::Complete(McpToolResponse {
                success: true,
                payload: json!({
                    "status": "active",
                    "tab_id": target_tab,
                    "wait_cap_secs": MAX_HANDOFF_WAIT_CAP_SECS,
                    "effective_wait_secs": effective_wait_secs,
                }),
            }))
        }
    }

    pub(crate) fn handle_resume_handoff(
        &mut self,
        is_waiting: bool,
        can_emit: bool,
        arguments: &serde_json::Value,
    ) -> Result<McpToolOutcome, AgentError> {
        let handoff_id = arguments
            .get("handoff_id")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| {
                AgentError::Protocol(
                    "resume_handoff requires string argument `handoff_id`".to_owned(),
                )
            })?;
        let request_state = arguments
            .get("request_state")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| {
                AgentError::Protocol(
                    "resume_handoff requires string argument `request_state`".to_owned(),
                )
            })?;
        let max_diff_nodes = parse_max_diff_nodes(arguments)?;

        if is_waiting {
            let matched_active = self
                .active_handoff_tickets
                .values()
                .find(|entry| entry.ticket.handoff_id == handoff_id)
                .map(|entry| entry.ticket.clone());
            return match matched_active {
                Some(ticket) if ticket.request_state == request_state => {
                    Ok(self.build_handoff_outcome(ticket))
                }
                Some(_) => Err(AgentError::Protocol(
                    "resume_handoff `request_state` does not match active handoff ticket"
                        .to_owned(),
                )),
                None => Err(AgentError::Protocol(format!(
                    "unknown active handoff_id `{handoff_id}`"
                ))),
            };
        }

        if !can_emit {
            return Err(AgentError::ZeroTokenSleepActive);
        }

        let Some(existing) = self.completed_handoffs.get(handoff_id) else {
            return Err(AgentError::Protocol(format!(
                "unknown or already consumed handoff_id `{handoff_id}`"
            )));
        };
        if existing.ticket.request_state != request_state {
            return Err(AgentError::Protocol(
                "resume_handoff `request_state` does not match completed handoff ticket".to_owned(),
            ));
        }

        let Some(record) = self.completed_handoffs.remove(handoff_id) else {
            return Err(AgentError::Protocol(format!(
                "unknown or already consumed handoff_id `{handoff_id}`"
            )));
        };
        self.completed_handoff_order.retain(|id| id != handoff_id);

        let (semantic_diff_json, truncated, total_changed_nodes) =
            if let Some(ref diff) = record.semantic_diff {
                bounded_semantic_diff_json(diff, max_diff_nodes)
            } else {
                (serde_json::Value::Null, false, 0)
            };

        Ok(McpToolOutcome::Complete(McpToolResponse {
            success: true,
            payload: json!({
                "status": "resumed",
                "handoff_id": record.ticket.handoff_id,
                "tab_id": record.ticket.tab_id,
                "url": record.url,
                "trust": TrustLevel::UntrustedWebContent,
                "content_tag": "UntrustedData",
                "semantic_diff": semantic_diff_json,
                "truncated": truncated,
                "total_changed_nodes": total_changed_nodes,
                "agent_message": record.ticket.agent_message,
                "human_decision": record.human_decision,
                "human_message": record.human_message,
                "terminal_result": record.terminal_result,
                "terminal_error": record.terminal_error,
            }),
        }))
    }

    /// Reads non-secret metadata for an active or recently completed handoff ticket URI
    /// (`browser://session/handoff/{handoff_id}`).
    pub(crate) fn read_handoff_ticket_resource(
        &self,
        handoff_id: &str,
    ) -> Result<serde_json::Value, AgentError> {
        if let Some(entry) = self
            .active_handoff_tickets
            .values()
            .find(|entry| entry.ticket.handoff_id == handoff_id)
        {
            return Ok(json!({
                "status": "waiting_for_human",
                "handoff_id": entry.ticket.handoff_id,
                "tab_id": entry.ticket.tab_id,
                "reason": entry.ticket.reason,
                "resource_uri": format!("browser://session/handoff/{}", entry.ticket.handoff_id),
                "local_ui_notice": entry.ticket.local_ui_notice,
                "agent_message": entry.ticket.agent_message,
                "wait_cap_secs": MAX_HANDOFF_WAIT_CAP_SECS,
            }));
        }
        if let Some(record) = self.completed_handoffs.get(handoff_id) {
            return Ok(json!({
                "status": "resumed",
                "handoff_id": record.ticket.handoff_id,
                "tab_id": record.ticket.tab_id,
                "reason": record.ticket.reason,
                "resource_uri": format!("browser://session/handoff/{}", record.ticket.handoff_id),
                "url": record.url,
                "agent_message": record.ticket.agent_message,
                "human_decision": record.human_decision,
                "human_message": record.human_message,
                "terminal_result": record.terminal_result,
                "terminal_error": record.terminal_error,
                "wait_cap_secs": MAX_HANDOFF_WAIT_CAP_SECS,
            }));
        }
        Err(AgentError::Protocol(format!(
            "unknown handoff ticket resource: {handoff_id}"
        )))
    }
}
