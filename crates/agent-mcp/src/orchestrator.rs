//! Shared-state orchestrator coordinating MCP, CDP, headless grounding, per-tab isolation,
//! fail-closed taint policy enforcement, Zero-Token Sleep, and anti-loop circuit breaking.

use std::collections::BTreeMap;
use std::sync::Arc;

#[cfg(test)]
use browser_core::{ActionSensitivity, HookDecision};
use browser_core::{
    ActorIdentity, AgentConfig, AgentDisclosure, AuditEventKind, AuditOutcome, AuditRecord,
    AuditSink, BrowserActionLogStore, ByokProviderRef, ControlMode, CoreError,
    DefaultTaintFirewall, DeviceFormFactor, HandoffController, HandoffReason, HandoffResolution,
    HandoffState, InMemoryHookBus, InMemorySkillRegistry, LifecycleEvent, LifecycleHook,
    LlmProviderId, NavigationPolicy, PreAuthorizationStore, RightsDecision, RightsMetadata,
    RightsPolicyEvaluator, SandboxExecutionPolicy, SkillManifest, SkillRegistry, TabId,
    TaintFirewall, TerminalBackend, TerminalCommandRequest, TerminalCommandResult, TrustLevel,
    VaultConfig, WasiSandbox, redact_sensitive_text,
};
use file_normalizer::DocumentNormalizer;
#[cfg(test)]
use file_normalizer::{NormalizationInput, PlainTextNormalizer};
use serde_json::json;
use web_engine::{CompatibilityDiagnostic, SemanticGraph, WebEngineBackend};

pub use crate::governance_core::{
    DEFAULT_MAX_DIFF_NODES, HARD_MAX_DIFF_NODES, MAX_ACTIVE_HANDOFF_TICKETS, MAX_RESOURCE_URI_LEN,
    MAX_SUBSCRIPTION_EVENTS, MAX_SUBSCRIPTIONS,
};
use crate::governance_core::{
    GateOutcome, GovernanceCore, GovernanceServices, HandoffTriggerRequest, RollbackTarget,
    SansIoToolOutcome, TabGovernanceState, attach_rollback_notice, audit_outcome_for_error,
    classify_mcp_tool, extract_origin, parse_rollback_arguments, record_mcp_action_log,
    try_execute_privileged_mcp_tool, validate_resource_uri, validate_resource_uri_prefix,
};
use crate::handoff_gate::HandoffWaitGate;
use crate::multi_agent_bridge::{HumanInspectionPolicy, MultiAgentBridge};
use crate::protocol::{
    AgentError, AttributedGroundingRequest, CdpBridge, CdpCommand, CdpResponse, ClientCapabilities,
    GroundingEndpoint, GroundingRequest, GroundingResponse, HandoffTicket, McpElicitationRequest,
    McpResourceSubscription, McpServerInterface, McpToolCall, McpToolOutcome, McpToolResponse,
    SubscriptionEvent, SubscriptionFilter,
};
use crate::rollback::{
    ActionCheckpoint, ActionCheckpointId, ActionRollbackJournal, RollbackNotice, RollbackReceipt,
};
use crate::session_handoff::SessionHandoffWorkspace;

/// Isolated per-tab runtime state tracked by [`SharedStateOrchestrator`].
struct TabRuntimeState {
    gov: TabGovernanceState,
    handoff_gate: Arc<HandoffWaitGate>,
}

impl TabRuntimeState {
    fn new(url: String, graph: SemanticGraph, max_repeats: u32) -> Self {
        Self {
            gov: TabGovernanceState::with_initial(url, graph, max_repeats),
            handoff_gate: Arc::new(HandoffWaitGate::new()),
        }
    }

    fn blank(max_repeats: u32) -> Self {
        Self::new(String::new(), SemanticGraph::default(), max_repeats)
    }
}

/// Coordinates shared browser state across MCP, CDP, and headless grounding while enforcing
/// per-tab isolation, navigation policy, taint firewall boundaries, Zero-Token Sleep, and
/// the 3-action anti-loop circuit breaker.
pub struct SharedStateOrchestrator<E: WebEngineBackend> {
    engine: E,
    services: GovernanceServices,
    core: GovernanceCore,
    handoff: HandoffController,
    tabs: BTreeMap<TabId, TabRuntimeState>,
    active_tab_id: TabId,
    subscriptions: Vec<McpResourceSubscription>,
    next_subscription_id: u64,
    pending_elicitation: Option<McpElicitationRequest>,
    rollback_journal: ActionRollbackJournal,
}

impl<E: WebEngineBackend> SharedStateOrchestrator<E> {
    /// Creates a new shared-state orchestrator wrapping a [`WebEngineBackend`] with a strict
    /// [`DefaultTaintFirewall`], default [`NavigationPolicy`], and default [`AgentConfig`].
    #[must_use]
    pub fn new(engine: E, initial_mode: ControlMode) -> Self {
        Self::with_config(engine, initial_mode, AgentConfig::default())
    }

    /// Creates a new shared-state orchestrator configured with an explicit [`AgentConfig`],
    /// strict [`DefaultTaintFirewall`], and default [`NavigationPolicy`].
    #[must_use]
    pub fn with_config(engine: E, initial_mode: ControlMode, config: AgentConfig) -> Self {
        Self::with_policies_and_config(
            engine,
            initial_mode,
            DefaultTaintFirewall::new(true),
            NavigationPolicy::default(),
            config,
        )
    }

    /// Creates a new shared-state orchestrator with an explicitly injected [`TaintFirewall`]
    /// and default [`NavigationPolicy`].
    #[must_use]
    pub fn with_taint_firewall<F: TaintFirewall + 'static>(
        engine: E,
        initial_mode: ControlMode,
        taint_firewall: F,
    ) -> Self {
        Self::with_policies(
            engine,
            initial_mode,
            taint_firewall,
            NavigationPolicy::default(),
        )
    }

    /// Creates a new shared-state orchestrator with explicit [`TaintFirewall`] and [`NavigationPolicy`].
    #[must_use]
    pub fn with_policies<F: TaintFirewall + 'static>(
        engine: E,
        initial_mode: ControlMode,
        taint_firewall: F,
        navigation_policy: NavigationPolicy,
    ) -> Self {
        Self::with_policies_and_config(
            engine,
            initial_mode,
            taint_firewall,
            navigation_policy,
            AgentConfig::default(),
        )
    }

    /// Creates a new shared-state orchestrator with explicit [`TaintFirewall`],
    /// [`NavigationPolicy`], and [`AgentConfig`].
    #[must_use]
    pub fn with_policies_and_config<F: TaintFirewall + 'static>(
        engine: E,
        initial_mode: ControlMode,
        taint_firewall: F,
        navigation_policy: NavigationPolicy,
        config: AgentConfig,
    ) -> Self {
        let initial_url = engine.current_url().to_owned();
        let initial_graph = engine.extract_semantic_graph();
        let initial_tab = TabId(1);
        let mut tabs = BTreeMap::new();
        tabs.insert(
            initial_tab,
            TabRuntimeState::new(
                initial_url,
                initial_graph,
                config.circuit_breaker_max_repeats,
            ),
        );
        let zero_token_sleep = config.zero_token_sleep_enabled;
        let core = GovernanceCore::new(taint_firewall, navigation_policy, &config);
        let services = GovernanceServices::new(config);
        Self {
            engine,
            services,
            core,
            handoff: HandoffController::new(initial_mode, zero_token_sleep),
            tabs,
            active_tab_id: initial_tab,
            subscriptions: Vec::new(),
            next_subscription_id: 1,
            pending_elicitation: None,
            rollback_journal: ActionRollbackJournal::new(),
        }
    }

    /// Returns a shared reference to the underlying [`WebEngineBackend`].
    #[must_use]
    pub const fn engine(&self) -> &E {
        &self.engine
    }

    /// Returns a mutable reference to the underlying [`WebEngineBackend`].
    pub fn engine_mut(&mut self) -> &mut E {
        &mut self.engine
    }

    /// Replaces the underlying [`WebEngineBackend`] in place and returns the previous instance.
    pub fn replace_engine(&mut self, engine: E) -> E {
        std::mem::replace(&mut self.engine, engine)
    }

    /// Configures the bounded capacity of this orchestrator's [`SessionHandoffWorkspace`].
    #[must_use]
    pub fn with_session_handoff_capacity(mut self, max_packets: usize) -> Self {
        self.services.session_handoff_workspace =
            SessionHandoffWorkspace::with_capacity(max_packets);
        self
    }

    /// Configures the bounded ring-buffer capacity of this orchestrator's
    /// [`BrowserActionLogStore`].
    #[must_use]
    pub fn with_action_log_capacity(mut self, max_entries: usize) -> Self {
        self.services.action_log = BrowserActionLogStore::with_capacity(max_entries);
        self
    }

    /// Returns a shared reference to the browser-hosted [`SessionHandoffWorkspace`].
    #[must_use]
    pub const fn session_handoff_workspace(&self) -> &SessionHandoffWorkspace {
        &self.services.session_handoff_workspace
    }

    /// Returns a shared reference to the segmented [`BrowserActionLogStore`].
    #[must_use]
    pub const fn action_log_store(&self) -> &BrowserActionLogStore {
        &self.services.action_log
    }

    /// Returns a shared reference to the human [`PreAuthorizationStore`].
    #[must_use]
    pub const fn pre_authorization_store(&self) -> &PreAuthorizationStore {
        &self.services.pre_auth_store
    }

    /// Configures the bounded per-tab ring capacity of the [`ActionRollbackJournal`].
    #[must_use]
    pub fn with_rollback_capacity(mut self, max_checkpoints_per_tab: usize) -> Self {
        self.rollback_journal = ActionRollbackJournal::with_capacity(max_checkpoints_per_tab);
        self
    }

    /// Overrides the configured [`DocumentNormalizer`] used during headless grounding.
    #[must_use]
    pub fn with_normalizer<N: DocumentNormalizer + 'static>(mut self, normalizer: N) -> Self {
        self.core.set_normalizer_arc(Arc::new(normalizer));
        self
    }

    /// Replaces the configured [`DocumentNormalizer`] at runtime with a boxed trait object.
    pub fn set_normalizer_boxed(&mut self, normalizer: Box<dyn DocumentNormalizer>) {
        self.core.set_normalizer_arc(Arc::from(normalizer));
    }

    /// Returns a shared reference to the configured [`DocumentNormalizer`].
    #[must_use]
    pub fn normalizer(&self) -> &dyn DocumentNormalizer {
        self.core.normalizer.as_ref()
    }

    /// Overrides the configured non-pausable compliance [`AuditSink`].
    ///
    /// Unlike [`InMemoryHookBus`], the audit sink is never paused during Zero-Token Sleep.
    #[must_use]
    pub fn with_audit_sink<S: AuditSink + 'static>(mut self, sink: S) -> Self {
        self.services.set_audit_sink(sink);
        self
    }

    /// Replaces the configured non-pausable compliance [`AuditSink`] at runtime with a boxed
    /// trait object, keeping the internal [`MultiAgentBridge`] synchronized.
    pub fn set_audit_sink_boxed(&mut self, sink: Box<dyn AuditSink>) {
        self.services.set_audit_sink_arc(Arc::from(sink));
    }

    /// Configures the [`HumanInspectionPolicy`] used by this orchestrator's [`MultiAgentBridge`].
    #[must_use]
    pub fn with_multi_agent_bridge_policy(self, policy: HumanInspectionPolicy) -> Self {
        self.services.multi_agent_bridge.set_policy(policy);
        self
    }

    /// Returns a shared reference to the [`MultiAgentBridge`] coordinating multi-agent and
    /// non-agentic LLM collaboration with real-time human inspection.
    #[must_use]
    pub const fn multi_agent_bridge(&self) -> &MultiAgentBridge {
        &self.services.multi_agent_bridge
    }

    /// Returns a shared reference to the non-pausable compliance [`AuditSink`].
    #[must_use]
    pub fn audit_sink(&self) -> &dyn AuditSink {
        self.services.audit_sink.as_ref()
    }

    /// Returns a point-in-time snapshot of all recorded compliance [`AuditRecord`] entries.
    #[must_use]
    pub fn audit_records(&self) -> Vec<AuditRecord> {
        self.services.audit_sink.snapshot()
    }

    /// Returns structured outbound AI [`AgentDisclosure`] metadata when the orchestrator is
    /// actively operating in an autonomous or collaborative mode (`AutonomousAgent`,
    /// `HeadlessGrounding`, or `Collaborative`), and `None` in [`ControlMode::HumanGui`] or
    /// while paused in [`HandoffState::WaitingForHuman`].
    #[must_use]
    pub fn active_agent_disclosure(&self) -> Option<AgentDisclosure> {
        GovernanceCore::agent_disclosure_for_state(self.handoff.state())
    }

    fn apply_handoff_trigger(&mut self, trigger: HandoffTriggerRequest) {
        self.trigger_human_handoff_with_context(
            trigger.tab_id,
            trigger.reason,
            &trigger.prompt,
            trigger.actor,
            trigger.correlation_id,
        );
    }

    fn unwrap_gate<T>(&mut self, outcome: GateOutcome<T>) -> Result<T, AgentError> {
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

    /// Registers an isolated per-tab runtime context if not already present.
    pub fn register_tab(&mut self, tab_id: TabId) {
        let max_repeats = self.services.config.circuit_breaker_max_repeats;
        self.tabs
            .entry(tab_id)
            .or_insert_with(|| TabRuntimeState::blank(max_repeats));
    }

    /// Tears down and removes a tab's isolated runtime context, waking any pending
    /// [`HandoffWaitGate`] waiters for `tab_id` with [`crate::HandoffGateEvent::TabClosed`].
    pub fn close_tab(&mut self, tab_id: TabId) -> Result<(), AgentError> {
        let Some(removed_tab) = self.tabs.remove(&tab_id) else {
            return Err(AgentError::Core(CoreError::TabNotFound(tab_id)));
        };
        removed_tab.handoff_gate.notify_closed();
        self.core.active_handoff_tickets.remove(&tab_id);
        self.rollback_journal.clear_tab(tab_id);
        if self.active_tab_id == tab_id
            && let Some(&next_id) = self.tabs.keys().next()
        {
            self.active_tab_id = next_id;
        }
        Ok(())
    }

    /// Returns the per-tab [`HandoffWaitGate`] for `tab_id` so async hosts can await handoff
    /// resolution with zero polling and without holding a mutable borrow or lock on
    /// [`SharedStateOrchestrator`].
    pub fn tab_handoff_gate(&self, tab_id: TabId) -> Result<Arc<HandoffWaitGate>, AgentError> {
        self.tabs
            .get(&tab_id)
            .map(|tab| Arc::clone(&tab.handoff_gate))
            .ok_or(AgentError::Core(CoreError::TabNotFound(tab_id)))
    }

    /// Sets the active target [`TabId`] used when requests omit an explicit `tab_id`.
    pub fn set_active_tab(&mut self, tab_id: TabId) -> Result<(), AgentError> {
        if !self.tabs.contains_key(&tab_id) {
            return Err(AgentError::Core(CoreError::TabNotFound(tab_id)));
        }
        self.active_tab_id = tab_id;
        Ok(())
    }

    /// Returns the currently active [`TabId`].
    #[must_use]
    pub const fn active_tab_id(&self) -> TabId {
        self.active_tab_id
    }

    /// Returns a chronological (oldest-to-newest) read-only snapshot of recorded action
    /// checkpoints for `tab_id`.
    ///
    /// # Errors
    /// Returns [`AgentError::Core`] with [`CoreError::TabNotFound`] if `tab_id` is not registered.
    pub fn list_action_checkpoints(
        &self,
        tab_id: TabId,
    ) -> Result<Vec<ActionCheckpoint>, AgentError> {
        if !self.tabs.contains_key(&tab_id) {
            return Err(AgentError::Core(CoreError::TabNotFound(tab_id)));
        }
        Ok(self.rollback_journal.peek_history(tab_id))
    }

    /// Returns a non-destructive reference to the pending [`RollbackNotice`] awaiting delivery to
    /// the agent on `tab_id`, if any.
    ///
    /// # Errors
    /// Returns [`AgentError::Core`] with [`CoreError::TabNotFound`] if `tab_id` is not registered.
    pub fn pending_rollback_notice(
        &self,
        tab_id: TabId,
    ) -> Result<Option<&RollbackNotice>, AgentError> {
        let tab = self
            .tabs
            .get(&tab_id)
            .ok_or(AgentError::Core(CoreError::TabNotFound(tab_id)))?;
        Ok(tab.gov.pending_rollback_notice.as_ref())
    }

    /// Rolls back `steps` (`>= 1`) recorded mutating actions on `tab_id` on behalf of a local
    /// human operator (`ActorIdentity::Human`, `TrustLevel::UserDirect`), even while an agent
    /// is actively running.
    ///
    /// Restores the target snapshot state, resets the tab's [`browser_core::MerkleCircuitBreaker`]
    /// oscillation counters, queues a [`RollbackNotice`] containing `human_reason` for the agent's
    /// next tool response, and emits an immutable non-pausable [`AuditSink`] record.
    ///
    /// # Errors
    /// - Returns [`AgentError::Core`] with [`CoreError::TabNotFound`] if `tab_id` is not registered.
    /// - Returns [`AgentError::Rollback`] if `steps == 0`, `human_reason` is empty/too long, or
    ///   `steps` exceeds retained history.
    pub fn rollback_agent_steps(
        &mut self,
        tab_id: TabId,
        steps: usize,
        human_reason: &str,
    ) -> Result<RollbackReceipt, AgentError> {
        self.rollback_agent_steps_with_trust(
            tab_id,
            steps,
            human_reason,
            TrustLevel::UserDirect,
            ActorIdentity::Human,
        )
    }

    /// Rolls back `steps` (`>= 1`) recorded mutating actions on `tab_id` while enforcing explicit
    /// caller [`TrustLevel`] authorization (fail-closed: strictly denies
    /// [`TrustLevel::UntrustedWebContent`] and any non-[`TrustLevel::UserDirect`] caller).
    ///
    /// # Errors
    /// - Returns [`AgentError::TaintDenied`] if `trust != TrustLevel::UserDirect`.
    /// - Returns [`AgentError::Core`] with [`CoreError::TabNotFound`] if `tab_id` is not registered.
    /// - Returns [`AgentError::Rollback`] on invalid step count, empty reason, or bounds errors.
    pub fn rollback_agent_steps_with_trust(
        &mut self,
        tab_id: TabId,
        steps: usize,
        human_reason: &str,
        trust: TrustLevel,
        actor: ActorIdentity,
    ) -> Result<RollbackReceipt, AgentError> {
        self.execute_rollback_inner(
            tab_id,
            RollbackTarget::Steps(steps),
            human_reason,
            trust,
            actor,
            None,
        )
    }

    /// Restores `tab_id` to a specific retained [`ActionCheckpointId`] on behalf of a local human
    /// operator (`ActorIdentity::Human`, `TrustLevel::UserDirect`).
    ///
    /// # Errors
    /// - Returns [`AgentError::Core`] with [`CoreError::TabNotFound`] if `tab_id` is not registered.
    /// - Returns [`AgentError::Rollback`] if `human_reason` is invalid, `checkpoint_id` is not
    ///   found, or `tab_id` is already at `checkpoint_id`.
    pub fn restore_agent_to_checkpoint(
        &mut self,
        tab_id: TabId,
        checkpoint_id: ActionCheckpointId,
        human_reason: &str,
    ) -> Result<RollbackReceipt, AgentError> {
        self.restore_agent_to_checkpoint_with_trust(
            tab_id,
            checkpoint_id,
            human_reason,
            TrustLevel::UserDirect,
            ActorIdentity::Human,
        )
    }

    /// Restores `tab_id` to a specific retained [`ActionCheckpointId`] while enforcing explicit
    /// caller [`TrustLevel`] authorization (fail-closed for non-[`TrustLevel::UserDirect`]).
    ///
    /// # Errors
    /// - Returns [`AgentError::TaintDenied`] if `trust != TrustLevel::UserDirect`.
    /// - Returns [`AgentError::Core`] with [`CoreError::TabNotFound`] if `tab_id` is not registered.
    /// - Returns [`AgentError::Rollback`] on invalid reason or checkpoint lookup errors.
    pub fn restore_agent_to_checkpoint_with_trust(
        &mut self,
        tab_id: TabId,
        checkpoint_id: ActionCheckpointId,
        human_reason: &str,
        trust: TrustLevel,
        actor: ActorIdentity,
    ) -> Result<RollbackReceipt, AgentError> {
        self.execute_rollback_inner(
            tab_id,
            RollbackTarget::Checkpoint(checkpoint_id),
            human_reason,
            trust,
            actor,
            None,
        )
    }

    fn execute_rollback_inner(
        &mut self,
        tab_id: TabId,
        target: RollbackTarget,
        human_reason: &str,
        trust: TrustLevel,
        actor: ActorIdentity,
        correlation_id: Option<&str>,
    ) -> Result<RollbackReceipt, AgentError> {
        if trust != TrustLevel::UserDirect {
            let deny_reason =
                "untrusted or non-human caller cannot trigger action rollback".to_owned();
            self.services.record_audit(
                actor,
                trust,
                correlation_id,
                Some(tab_id),
                AuditEventKind::SensitiveAction,
                AuditOutcome::Denied {
                    reason: deny_reason.clone(),
                },
                format!(
                    "denied action rollback on tab {}: caller trust {:?} is not UserDirect",
                    tab_id.0, trust
                ),
            );
            return Err(AgentError::TaintDenied(deny_reason));
        }

        if !self.tabs.contains_key(&tab_id) {
            return Err(AgentError::Core(CoreError::TabNotFound(tab_id)));
        }

        let receipt = match target {
            RollbackTarget::Steps(steps) => {
                self.rollback_journal
                    .rollback_steps(tab_id, steps, human_reason)?
            }
            RollbackTarget::Checkpoint(checkpoint_id) => self
                .rollback_journal
                .restore_to_checkpoint(tab_id, checkpoint_id, human_reason)?,
        };

        if tab_id == self.active_tab_id && !receipt.target_url.is_empty() {
            let _ = self.engine.navigate(&receipt.target_url);
        }

        let tab = self
            .tabs
            .get_mut(&tab_id)
            .ok_or(AgentError::Core(CoreError::TabNotFound(tab_id)))?;
        tab.gov.apply_rollback_receipt(&receipt);

        self.services.record_audit(
            actor,
            trust,
            correlation_id,
            Some(tab_id),
            AuditEventKind::SensitiveAction,
            AuditOutcome::Allowed,
            format!(
                "human action rollback on tab {}: rolled back {} step(s) to {} (reason: {})",
                tab_id.0,
                receipt.rolled_back_steps,
                redact_sensitive_text(&receipt.target_url),
                receipt.human_reason.redacted()
            ),
        );

        Ok(receipt)
    }

    /// Replaces the configured [`TaintFirewall`] at runtime.
    pub fn set_taint_firewall<F: TaintFirewall + 'static>(&mut self, taint_firewall: F) {
        self.core.taint_firewall = Arc::new(taint_firewall);
    }

    fn resolve_tab_id(&self, requested: Option<TabId>) -> Result<TabId, AgentError> {
        let tab_id = requested.unwrap_or(self.active_tab_id);
        if self.tabs.contains_key(&tab_id) {
            Ok(tab_id)
        } else {
            Err(AgentError::Core(CoreError::TabNotFound(tab_id)))
        }
    }

    /// Returns a shared reference to the configured [`AgentConfig`].
    #[must_use]
    pub const fn config(&self) -> &AgentConfig {
        &self.services.config
    }

    /// Overrides the configured [`NavigationPolicy`].
    #[must_use]
    pub fn with_navigation_policy(mut self, policy: NavigationPolicy) -> Self {
        self.core.navigation_policy = policy;
        self
    }

    /// Overrides the configured [`RightsPolicyEvaluator`] used to enforce `robots.txt`,
    /// `tdmrep.json`, and page-level rights/TDM opt-outs.
    #[must_use]
    pub fn with_rights_evaluator(mut self, evaluator: RightsPolicyEvaluator) -> Self {
        self.core.rights_evaluator = Arc::new(evaluator);
        self
    }

    /// Replaces the configured [`RightsPolicyEvaluator`] at runtime.
    pub fn set_rights_evaluator(&mut self, evaluator: RightsPolicyEvaluator) {
        self.core.rights_evaluator = Arc::new(evaluator);
    }

    /// Returns a shared reference to the configured [`RightsPolicyEvaluator`].
    #[must_use]
    pub fn rights_evaluator(&self) -> &RightsPolicyEvaluator {
        self.core.rights_evaluator.as_ref()
    }

    /// Overrides the configured non-secret BYOK [`VaultConfig`] metadata.
    ///
    /// [`VaultConfig`] stores only opaque [`browser_core::VaultKeyHandle`] references and
    /// validated HTTPS endpoints — never raw [`browser_core::SecretApiKey`] bytes.
    #[must_use]
    pub fn with_vault_config(mut self, vault_config: VaultConfig) -> Self {
        self.core.vault_config = vault_config;
        self
    }

    /// Replaces the configured non-secret BYOK [`VaultConfig`] metadata at runtime.
    pub fn set_vault_config(&mut self, vault_config: VaultConfig) {
        self.core.vault_config = vault_config;
    }

    /// Returns a shared reference to the configured non-secret BYOK [`VaultConfig`] metadata.
    #[must_use]
    pub const fn vault_config(&self) -> &VaultConfig {
        &self.core.vault_config
    }

    /// Configures the active [`DeviceFormFactor`] used to evaluate WASI and desktop terminal
    /// sandbox boundaries (defaults to [`DeviceFormFactor::Desktop`]).
    #[must_use]
    pub fn with_device_form_factor(mut self, form_factor: DeviceFormFactor) -> Self {
        self.set_device_form_factor(form_factor);
        self
    }

    /// Updates the active [`DeviceFormFactor`] at runtime.
    pub fn set_device_form_factor(&mut self, form_factor: DeviceFormFactor) {
        self.core.set_device_form_factor(form_factor);
    }

    /// Returns the configured [`DeviceFormFactor`].
    #[must_use]
    pub const fn device_form_factor(&self) -> DeviceFormFactor {
        self.core.device_form_factor
    }

    /// Overrides the configured [`SandboxExecutionPolicy`].
    #[must_use]
    pub fn with_sandbox_policy(mut self, policy: SandboxExecutionPolicy) -> Self {
        self.set_sandbox_policy(policy);
        self
    }

    /// Replaces the configured [`SandboxExecutionPolicy`] at runtime.
    pub fn set_sandbox_policy(&mut self, policy: SandboxExecutionPolicy) {
        self.core.set_sandbox_policy(policy);
    }

    /// Returns a shared reference to the configured [`SandboxExecutionPolicy`].
    #[must_use]
    pub const fn sandbox_policy(&self) -> &SandboxExecutionPolicy {
        &self.core.sandbox_policy
    }

    /// Overrides the configured [`WasiSandbox`] implementation.
    #[must_use]
    pub fn with_wasi_sandbox<W: WasiSandbox + 'static>(mut self, sandbox: W) -> Self {
        self.set_wasi_sandbox(sandbox);
        self
    }

    /// Replaces the configured [`WasiSandbox`] implementation at runtime.
    pub fn set_wasi_sandbox<W: WasiSandbox + 'static>(&mut self, sandbox: W) {
        self.core.set_wasi_sandbox(sandbox);
    }

    /// Replaces the configured [`WasiSandbox`] implementation at runtime with a boxed trait
    /// object. Subsequent calls to [`Self::set_device_form_factor`] or
    /// [`Self::set_sandbox_policy`] preserve this custom sandbox instead of resetting it to
    /// defaults.
    pub fn set_wasi_sandbox_boxed(&mut self, sandbox: Box<dyn WasiSandbox>) {
        self.core.set_wasi_sandbox_arc(Arc::from(sandbox));
    }

    /// Returns a shared reference to the configured [`WasiSandbox`].
    #[must_use]
    pub fn wasi_sandbox(&self) -> &dyn WasiSandbox {
        self.core.wasi_sandbox.as_ref()
    }

    /// Overrides the configured desktop [`TerminalBackend`] implementation (defaults to
    /// [`browser_core::DisabledTerminalBackend`]).
    #[must_use]
    pub fn with_terminal_backend<T: TerminalBackend + 'static>(mut self, backend: T) -> Self {
        self.set_terminal_backend(backend);
        self
    }

    /// Replaces the configured desktop [`TerminalBackend`] implementation at runtime.
    pub fn set_terminal_backend<T: TerminalBackend + 'static>(&mut self, backend: T) {
        self.core.set_terminal_backend(backend);
    }

    /// Replaces the configured desktop [`TerminalBackend`] implementation at runtime with a
    /// boxed trait object.
    pub fn set_terminal_backend_boxed(&mut self, backend: Box<dyn TerminalBackend>) {
        self.core.set_terminal_backend_arc(Arc::from(backend));
    }

    /// Returns a shared reference to the configured [`TerminalBackend`].
    #[must_use]
    pub fn terminal_backend(&self) -> &dyn TerminalBackend {
        self.core.terminal_backend.as_ref()
    }

    /// Authorizes and executes a desktop [`TerminalCommandRequest`] after an explicit human
    /// [`HandoffResolution`] (`Approved`, `Denied`, or `Cancelled`).
    ///
    /// Mints the non-forgeable [`browser_core::TerminalApprovalToken`] via
    /// [`SandboxExecutionPolicy::authorize_terminal_with_human`] **only** when:
    /// - `tab_id` is registered,
    /// - [`Self::device_form_factor`] is [`DeviceFormFactor::Desktop`] and desktop terminal
    ///   execution is permitted by [`SandboxExecutionPolicy`],
    /// - `request.trust` is not [`TrustLevel::UntrustedWebContent`], and
    /// - `resolution` is [`HandoffResolution::Approved`].
    ///
    /// If the orchestrator is currently paused in [`HandoffState::WaitingForHuman`], this method
    /// resolves the pending handoff cleanly (restoring the previous mode on approval, or
    /// fail-closed to [`ControlMode::HumanGui`] on denial/cancellation) and records redacted
    /// compliance events on the non-pausable [`AuditSink`].
    ///
    /// # Errors
    /// - Returns [`AgentError::Core`] with [`CoreError::TabNotFound`] if `tab_id` is not registered.
    /// - Returns [`AgentError::Core`] with [`CoreError::ConfigError`] if `request` fails validation.
    /// - Returns [`AgentError::TaintDenied`] if policy, device form factor, trust provenance,
    ///   human resolution, or the underlying [`TerminalBackend`] denies execution.
    pub fn approve_and_run_terminal_command(
        &mut self,
        tab_id: TabId,
        request: &TerminalCommandRequest,
        resolution: HandoffResolution,
        actor: ActorIdentity,
    ) -> Result<TerminalCommandResult, AgentError> {
        let _ = self.resolve_tab_id(Some(tab_id))?;
        let is_waiting = matches!(self.handoff.state(), HandoffState::WaitingForHuman { .. });
        let mut pending_resolution: Option<HandoffResolution> = None;
        let result = self.core.authorize_and_execute_terminal_command(
            &self.services,
            tab_id,
            request,
            resolution,
            actor,
            is_waiting,
            |res| {
                pending_resolution = Some(res);
            },
        );
        if let Some(res) = pending_resolution {
            let _ = self.resolve_handoff(res, None);
        }
        result
    }

    /// Evaluates fail-closed BYOK vault credential access for `provider` under `trust` and `actor`.
    ///
    /// Enforces the configured [`TaintFirewall`] (defaulting to strict [`DefaultTaintFirewall`])
    /// with [`browser_core::ActionSensitivity::CredentialAccess`]:
    /// - [`TrustLevel::UntrustedWebContent`] is unconditionally denied fail-closed with
    ///   [`AgentError::TaintDenied`] and recorded as a redacted [`AuditRecord`] on the
    ///   non-pausable [`AuditSink`].
    /// - [`TrustLevel::ExternalToolOutput`] transitions the orchestrator into
    ///   [`HandoffState::WaitingForHuman`] (Zero-Token Sleep, per-tab
    ///   [`HandoffWaitGate::suspend`], [`McpElicitationRequest`], and compliance [`AuditRecord`])
    ///   and returns [`AgentError::HumanApprovalRequired`].
    /// - [`TrustLevel::UserDirect`] and [`TrustLevel::TrustedSystem`] return the validated
    ///   non-secret [`ByokProviderRef`] metadata entry if configured, never exposing raw
    ///   [`browser_core::SecretApiKey`] bytes.
    pub fn evaluate_vault_access(
        &mut self,
        trust: TrustLevel,
        provider: &LlmProviderId,
        actor: ActorIdentity,
    ) -> Result<ByokProviderRef, AgentError> {
        let tab_id = self.active_tab_id;
        let outcome =
            self.core
                .evaluate_vault_access(&self.services, tab_id, trust, provider, &actor);
        self.unwrap_gate(outcome)
    }

    /// Overrides the configured [`InMemoryHookBus`].
    #[must_use]
    pub fn with_hook_bus(mut self, hook_bus: InMemoryHookBus) -> Self {
        self.core.hook_bus = hook_bus;
        self
    }

    /// Overrides the configured [`InMemorySkillRegistry`].
    #[must_use]
    pub fn with_skill_registry(mut self, skill_registry: InMemorySkillRegistry) -> Self {
        self.core.skill_registry = skill_registry;
        self
    }

    /// Enables or disables MCP `list_skills` / `get_skill` invocation.
    #[must_use]
    pub const fn with_skills_enabled(mut self, enabled: bool) -> Self {
        self.core.skills_enabled = enabled;
        self
    }

    /// Returns a shared reference to the [`InMemoryHookBus`].
    #[must_use]
    pub const fn hook_bus(&self) -> &InMemoryHookBus {
        &self.core.hook_bus
    }

    /// Returns a mutable reference to the [`InMemoryHookBus`].
    pub fn hook_bus_mut(&mut self) -> &mut InMemoryHookBus {
        &mut self.core.hook_bus
    }

    /// Registers a [`LifecycleHook`] on the orchestrator's hook bus.
    pub fn register_hook<H: LifecycleHook + 'static>(&mut self, hook: H) {
        self.core.hook_bus.register(hook);
    }

    /// Returns a shared reference to the [`InMemorySkillRegistry`].
    #[must_use]
    pub const fn skill_registry(&self) -> &InMemorySkillRegistry {
        &self.core.skill_registry
    }

    /// Returns a mutable reference to the [`InMemorySkillRegistry`].
    pub fn skill_registry_mut(&mut self) -> &mut InMemorySkillRegistry {
        &mut self.core.skill_registry
    }

    /// Parses and registers a `SKILL.md` workflow in the orchestrator's skill registry.
    pub fn register_skill_markdown(
        &mut self,
        markdown: &str,
        trust: TrustLevel,
    ) -> Result<SkillManifest, AgentError> {
        self.core
            .skill_registry
            .register_markdown(markdown, trust)
            .map_err(AgentError::Core)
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
    ) -> HandoffTicket {
        let (origin, graph) = self.tabs.get(&tab_id).map_or_else(
            || (String::new(), SemanticGraph::default()),
            |tab| (tab.gov.origin_str().to_owned(), tab.gov.graph_or_default()),
        );
        self.core
            .issue_handoff_ticket(tab_id, reason, local_ui_notice, origin, graph)
    }

    fn current_or_issued_ticket_for_waiting(&mut self, preferred_tab: TabId) -> HandoffTicket {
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
        let notice = self
            .pending_elicitation
            .as_ref()
            .map_or("Human intervention required in local browser UI.", |req| {
                req.prompt.as_str()
            })
            .to_owned();
        self.issue_handoff_ticket(preferred_tab, reason, &notice)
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
        self.core.drain_subscription_events_with(filter, |_| true)
    }

    /// Dispatches an inbound [`McpToolCall`] using the non-blocking MCP `2026-07-28`
    /// [`McpToolOutcome`] contract.
    ///
    /// - Supports built-in `handoff_status` (with `wait_secs` strictly capped to `<= 25` seconds)
    ///   and `resume_handoff` (correlating `handoff_id` + opaque `request_state` after human
    ///   completion and returning the post-handoff semantic diff tagged untrusted).
    /// - Never blocks on server-to-client `elicit` calls: when [`HandoffState::WaitingForHuman`]
    ///   is active or triggered (circuit breaker trip, taint `HumanApprovalRequired`, or active
    ///   handoff), immediately returns [`McpToolOutcome::InputRequired`] (if
    ///   `supports_input_required == true`) or [`McpToolOutcome::WaitingForHumanFallback`]
    ///   (for minimal clients).
    pub fn call_tool_v2(&mut self, call: McpToolCall) -> Result<McpToolOutcome, AgentError> {
        let actor = call.effective_actor();
        let trust = call.trust;
        let correlation_id = call.correlation_id.clone();
        let tool_name = call.tool_name.clone();
        let requested_tab = call.tab_id;
        let is_waiting = matches!(self.handoff.state(), HandoffState::WaitingForHuman { .. });

        match call.tool_name.as_str() {
            "handoff_status" => {
                let result = self.resolve_tab_id(call.tab_id).and_then(|target_tab| {
                    self.core
                        .handle_handoff_status(target_tab, is_waiting, &call.arguments)
                });
                let outcome = match &result {
                    Ok(_) => AuditOutcome::Allowed,
                    Err(err) => audit_outcome_for_error(err),
                };
                self.services.record_audit(
                    actor,
                    trust,
                    correlation_id.as_deref(),
                    requested_tab.or(Some(self.active_tab_id)),
                    AuditEventKind::McpToolCall,
                    outcome,
                    "mcp v2 tool `handoff_status`",
                );
                return result;
            }
            "resume_handoff" => {
                let can_emit = self.handoff.can_emit_agent_updates();
                let result = self
                    .core
                    .handle_resume_handoff(is_waiting, can_emit, &call.arguments);
                let outcome = match &result {
                    Ok(McpToolOutcome::Complete(_)) => AuditOutcome::Allowed,
                    Ok(
                        McpToolOutcome::InputRequired { .. }
                        | McpToolOutcome::WaitingForHumanFallback { .. },
                    ) => AuditOutcome::HumanApprovalRequired,
                    Err(err) => audit_outcome_for_error(err),
                };
                self.services.record_audit(
                    actor,
                    trust,
                    correlation_id.as_deref(),
                    requested_tab.or(Some(self.active_tab_id)),
                    AuditEventKind::McpToolCall,
                    outcome,
                    "mcp v2 tool `resume_handoff`",
                );
                return result;
            }
            _ => {}
        }

        let target_tab = match self.resolve_tab_id(call.tab_id) {
            Ok(tab) => tab,
            Err(err) => {
                self.services.record_audit(
                    actor,
                    trust,
                    correlation_id.as_deref(),
                    requested_tab,
                    AuditEventKind::McpToolCall,
                    audit_outcome_for_error(&err),
                    format!("mcp v2 tool `{tool_name}` failed tab resolution"),
                );
                return Err(err);
            }
        };

        if is_waiting {
            let ticket = self.current_or_issued_ticket_for_waiting(target_tab);
            self.services.record_audit(
                actor,
                trust,
                correlation_id.as_deref(),
                Some(target_tab),
                AuditEventKind::McpToolCall,
                AuditOutcome::HumanApprovalRequired,
                format!(
                    "mcp v2 tool `{tool_name}` paused under WaitingForHuman (ticket={})",
                    ticket.handoff_id
                ),
            );
            return Ok(self.core.build_handoff_outcome(ticket));
        }

        match self.handle_tool_call(call) {
            Ok(response) => Ok(McpToolOutcome::Complete(response)),
            Err(AgentError::CircuitBreakerTripped | AgentError::HumanApprovalRequired(_)) => {
                let ticket = self.current_or_issued_ticket_for_waiting(target_tab);
                Ok(self.core.build_handoff_outcome(ticket))
            }
            Err(other) => Err(other),
        }
    }

    /// Returns a shared reference to the configured [`TaintFirewall`].
    #[must_use]
    pub fn taint_firewall(&self) -> &dyn TaintFirewall {
        self.core.taint_firewall.as_ref()
    }

    /// Returns a shared reference to the configured [`NavigationPolicy`].
    #[must_use]
    pub const fn navigation_policy(&self) -> &NavigationPolicy {
        &self.core.navigation_policy
    }

    /// Returns structured web platform compatibility diagnostics reported by the active engine.
    #[must_use]
    pub fn diagnostics(&self) -> Vec<CompatibilityDiagnostic> {
        self.engine.diagnostics()
    }

    const fn current_control_mode(&self) -> ControlMode {
        match self.handoff.state() {
            HandoffState::Active { mode } => mode,
            HandoffState::WaitingForHuman { previous_mode, .. } => previous_mode,
        }
    }

    /// Evaluates the configured [`RightsPolicyEvaluator`] for `url` and optional page-level
    /// [`RightsMetadata`] under the orchestrator's active [`ControlMode`].
    ///
    /// Interactive [`ControlMode::HumanGui`] is never blocked by crawler or TDM opt-outs.
    #[must_use]
    pub fn evaluate_rights_for_url(
        &self,
        url: &str,
        page_metadata: Option<&RightsMetadata>,
    ) -> RightsDecision {
        self.core
            .evaluate_rights_for_url(url, self.current_control_mode(), page_metadata)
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
                self.services.record_audit(
                    ActorIdentity::Human,
                    TrustLevel::UserDirect,
                    None,
                    tab_id,
                    AuditEventKind::Navigation,
                    audit_outcome_for_error(&err),
                    format!("human navigation to {url} failed tab resolution"),
                );
                return Err(err);
            }
        };
        let validated = match self.core.validate_navigation_url(url) {
            Ok(v) => v,
            Err(err) => {
                self.services.record_audit(
                    ActorIdentity::Human,
                    TrustLevel::UserDirect,
                    None,
                    Some(target_tab),
                    AuditEventKind::Navigation,
                    audit_outcome_for_error(&err),
                    format!("human navigation blocked for {url}"),
                );
                return Err(err);
            }
        };
        // Interactive human browsing in ControlMode::HumanGui is never blocked by crawler/TDM opt-outs.
        let _ = self
            .core
            .evaluate_rights_for_url(validated.as_str(), ControlMode::HumanGui, None);
        if let Err(err) = self.engine.navigate(validated.as_str()) {
            let agent_err = AgentError::Engine(err);
            self.services.record_audit(
                ActorIdentity::Human,
                TrustLevel::UserDirect,
                None,
                Some(target_tab),
                AuditEventKind::Navigation,
                audit_outcome_for_error(&agent_err),
                format!("human navigation error for {}", validated.as_str()),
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
        self.services.record_audit(
            ActorIdentity::Human,
            TrustLevel::UserDirect,
            None,
            Some(target_tab),
            AuditEventKind::Navigation,
            AuditOutcome::Allowed,
            format!("human navigated to {current_url}"),
        );
        Ok(current_url)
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

    fn trigger_human_handoff_with_context(
        &mut self,
        tab_id: TabId,
        reason: HandoffReason,
        prompt: &str,
        actor: Option<ActorIdentity>,
        correlation_id: Option<String>,
    ) {
        let entering_waiting =
            !matches!(self.handoff.state(), HandoffState::WaitingForHuman { .. });
        if entering_waiting {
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
        self.core.hook_bus.set_paused(true);
        self.core.subscription_events.clear();
        for sub in &mut self.subscriptions {
            sub.paused_for_human = true;
        }
        let _ = self.issue_handoff_ticket(tab_id, reason, prompt);
        let audit_actor = actor.clone().unwrap_or_default();
        self.services.record_audit(
            audit_actor.clone(),
            audit_actor.default_trust_level(),
            correlation_id.as_deref(),
            Some(tab_id),
            AuditEventKind::HandoffTriggered,
            AuditOutcome::HumanApprovalRequired,
            format!("human handoff triggered ({reason:?}): {prompt}"),
        );
        self.pending_elicitation = Some(McpElicitationRequest {
            tab_id,
            reason,
            prompt: prompt.to_owned(),
            actor,
            correlation_id,
        });
    }

    /// Triggers human intervention (Zero-Token Sleep) and records an MCP elicitation request.
    ///
    /// Emits [`LifecycleEvent::OnHandoff`] once during the transition into
    /// [`HandoffState::WaitingForHuman`], pauses the hook bus until [`Self::resume_from_human`]
    /// or [`Self::resolve_handoff`] completes, and always records an immutable
    /// [`AuditEventKind::HandoffTriggered`] entry on the non-pausable [`AuditSink`].
    pub fn trigger_human_handoff(&mut self, tab_id: TabId, reason: HandoffReason, prompt: &str) {
        self.trigger_human_handoff_with_context(tab_id, reason, prompt, None, None);
    }

    /// Immediately halts agent execution ("Stop Agent / Take Control"), transitions
    /// [`HandoffController`] into [`HandoffState::WaitingForHuman`] with
    /// [`HandoffReason::ManualEmergencyStop`], pauses active hooks and resource subscriptions,
    /// records an MCP elicitation request, and always emits an [`AuditEventKind::EmergencyStop`]
    /// compliance audit record.
    pub fn emergency_stop(&mut self) {
        let tab_id = self.active_tab_id;
        let prompt = "Emergency stop activated by human operator; agent execution halted.";
        let entering_waiting =
            !matches!(self.handoff.state(), HandoffState::WaitingForHuman { .. });
        if entering_waiting {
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
        self.core.hook_bus.set_paused(true);
        self.core.subscription_events.clear();
        for sub in &mut self.subscriptions {
            sub.paused_for_human = true;
        }
        let _ = self.issue_handoff_ticket(tab_id, HandoffReason::ManualEmergencyStop, prompt);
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
        });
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
        let (pending_tab_id, pending_corr_id) = match self.pending_elicitation.as_ref() {
            Some(req) => (req.tab_id, req.correlation_id.clone()),
            None => (self.active_tab_id, None),
        };

        let next_mode = match self.handoff.state() {
            HandoffState::WaitingForHuman { previous_mode, .. } => {
                match (&resolution, override_mode) {
                    (_, Some(explicit)) => explicit,
                    (HandoffResolution::Approved, None) => previous_mode,
                    (HandoffResolution::Denied { .. } | HandoffResolution::Cancelled, None) => {
                        ControlMode::HumanGui
                    }
                }
            }
            HandoffState::Active { .. } => {
                let err = CoreError::InvalidTransition(
                    "cannot resolve_handoff when not in WaitingForHuman state".to_owned(),
                );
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

        let audit_outcome = match &resolution {
            HandoffResolution::Approved => AuditOutcome::Approved,
            HandoffResolution::Denied { reason } => AuditOutcome::Denied {
                reason: reason
                    .clone()
                    .unwrap_or_else(|| "human operator denied handoff".to_owned()),
            },
            HandoffResolution::Cancelled => AuditOutcome::Denied {
                reason: "human operator cancelled handoff".to_owned(),
            },
        };
        let summary = format!("human resolved handoff ({resolution:?}) -> {next_mode:?}");

        self.handoff.resolve_from_human(resolution, next_mode)?;
        self.services.record_audit(
            ActorIdentity::Human,
            TrustLevel::UserDirect,
            pending_corr_id.as_deref(),
            Some(pending_tab_id),
            AuditEventKind::HandoffResolved,
            audit_outcome,
            summary,
        );

        let active_id = self.active_tab_id;
        let engine_url = self.engine.current_url().to_owned();
        let engine_graph = self.engine.extract_semantic_graph();
        for (&tab_id, tab) in &mut self.tabs {
            if tab_id == active_id
                && (tab.gov.url_str().is_empty() || tab.gov.url_str() == engine_url)
            {
                let _ = tab.gov.commit_navigation(
                    engine_url.clone(),
                    extract_origin(&engine_url),
                    engine_graph.clone(),
                    None,
                );
            }
            tab.gov.reset_circuit_breaker();
        }
        self.pending_elicitation = None;
        self.core.hook_bus.set_paused(false);
        let can_emit = self.handoff.can_emit_agent_updates();
        let paused = !can_emit;
        for sub in &mut self.subscriptions {
            sub.paused_for_human = paused;
        }

        let ticket_tabs: Vec<TabId> = self.core.active_handoff_tickets.keys().copied().collect();
        for ticket_tab_id in ticket_tabs {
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
            self.core.complete_handoff_ticket_for_tab(
                ticket_tab_id,
                post_url,
                &post_origin,
                post_graph.as_ref(),
                can_emit,
            );
        }

        for tab in self.tabs.values() {
            if tab.handoff_gate.is_suspended() {
                tab.handoff_gate.notify_resumed();
            }
        }

        Ok(next_mode)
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

    /// Executes a headless grounding request with explicit audit attribution metadata.
    pub fn ground_with_attribution(
        &mut self,
        request: GroundingRequest,
        actor: Option<ActorIdentity>,
        correlation_id: Option<String>,
    ) -> Result<GroundingResponse, AgentError> {
        let effective_actor = actor.unwrap_or_default();
        let trust = request.trust;
        let requested_tab = request.tab_id;
        let requested_url = request.url.clone();
        let result = self.ground_inner(request, &effective_actor, correlation_id.as_deref());
        let outcome = match &result {
            Ok(_) => AuditOutcome::Allowed,
            Err(err) => audit_outcome_for_error(err),
        };
        let summary = match &result {
            Ok(resp) => format!("grounding completed for {}", resp.url),
            Err(_) => format!("grounding failed for {requested_url}"),
        };
        self.services.record_audit(
            effective_actor,
            trust,
            correlation_id.as_deref(),
            requested_tab.or(Some(self.active_tab_id)),
            AuditEventKind::GroundingRequest,
            outcome,
            summary,
        );
        result
    }

    /// Executes an [`AttributedGroundingRequest`] carrying explicit actor and correlation metadata.
    pub fn ground_attributed(
        &mut self,
        request: AttributedGroundingRequest,
    ) -> Result<GroundingResponse, AgentError> {
        self.ground_with_attribution(request.request, request.actor, request.correlation_id)
    }

    fn handle_tool_call_inner(
        &mut self,
        call: McpToolCall,
        actor: &ActorIdentity,
        correlation_id: Option<&str>,
    ) -> Result<McpToolResponse, AgentError> {
        if call.tool_name.as_str() == "handoff_status" {
            let target_tab = self.resolve_tab_id(call.tab_id)?;
            let is_waiting = matches!(self.handoff.state(), HandoffState::WaitingForHuman { .. });
            return match self
                .core
                .handle_handoff_status(target_tab, is_waiting, &call.arguments)?
            {
                McpToolOutcome::Complete(resp) => Ok(resp),
                McpToolOutcome::InputRequired { ticket, .. }
                | McpToolOutcome::WaitingForHumanFallback { ticket } => {
                    Err(AgentError::HumanApprovalRequired(ticket.local_ui_notice))
                }
            };
        }

        if call.tool_name.as_str() == "resume_handoff" {
            let is_waiting = matches!(self.handoff.state(), HandoffState::WaitingForHuman { .. });
            let can_emit = self.handoff.can_emit_agent_updates();
            return match self
                .core
                .handle_resume_handoff(is_waiting, can_emit, &call.arguments)?
            {
                McpToolOutcome::Complete(resp) => Ok(resp),
                McpToolOutcome::InputRequired { ticket, .. }
                | McpToolOutcome::WaitingForHumanFallback { ticket } => {
                    Err(AgentError::HumanApprovalRequired(ticket.local_ui_notice))
                }
            };
        }

        if call.tool_name.as_str() == "rollback_agent_steps" {
            let target_tab = self.resolve_tab_id(call.tab_id)?;
            if call.trust != TrustLevel::UserDirect {
                let deny_reason =
                    "untrusted or non-human caller cannot trigger action rollback".to_owned();
                self.services.record_audit(
                    actor.clone(),
                    call.trust,
                    correlation_id,
                    Some(target_tab),
                    AuditEventKind::SensitiveAction,
                    AuditOutcome::Denied {
                        reason: deny_reason.clone(),
                    },
                    format!(
                        "denied MCP rollback_agent_steps on tab {}: trust {:?}",
                        target_tab.0, call.trust
                    ),
                );
                return Err(AgentError::TaintDenied(deny_reason));
            }
            let (target, reason) = parse_rollback_arguments(&call.arguments)?;
            let receipt = self.execute_rollback_inner(
                target_tab,
                target,
                &reason,
                call.trust,
                actor.clone(),
                correlation_id,
            )?;
            return Ok(McpToolResponse {
                success: true,
                payload: json!({
                    "tab_id": target_tab,
                    "receipt": receipt,
                }),
            });
        }

        if let Some(privileged_result) = try_execute_privileged_mcp_tool(
            &self.services,
            call.tab_id.or(Some(self.active_tab_id)),
            &call,
            actor,
            correlation_id,
        ) {
            return privileged_result;
        }

        if !self.handoff.can_emit_agent_updates() {
            return Err(AgentError::ZeroTokenSleepActive);
        }

        let target_tab = self.resolve_tab_id(call.tab_id)?;
        let can_emit = self.handoff.can_emit_agent_updates();
        let mode = self.current_control_mode();

        let validated_nav_url = if matches!(call.tool_name.as_str(), "navigate" | "download") {
            if let Some(url) = call
                .arguments
                .get("url")
                .and_then(serde_json::Value::as_str)
            {
                Some(self.core.validate_navigation_url(url)?)
            } else {
                None
            }
        } else {
            None
        };

        let sensitivity = classify_mcp_tool(call.tool_name.as_str());
        if call.tool_name.as_str() != "run_terminal_command" {
            let taint_outcome = self.core.evaluate_taint_policy(
                &self.services,
                call.trust,
                sensitivity,
                target_tab,
                actor,
                correlation_id,
            );
            self.unwrap_gate(taint_outcome)?;
        }

        match self.core.execute_sans_io_mcp_tool(
            &self.services,
            target_tab,
            can_emit,
            validated_nav_url.clone(),
            &call,
            actor,
            correlation_id,
        ) {
            SansIoToolOutcome::Response(resp) => return Ok(resp),
            SansIoToolOutcome::Reject {
                error,
                trigger_handoff,
            } => {
                if let Some(trigger) = trigger_handoff {
                    self.apply_handoff_trigger(trigger);
                }
                return Err(error);
            }
            SansIoToolOutcome::NeedsEngineOrTab => {}
        }

        match call.tool_name.as_str() {
            "navigate" => {
                let prep_outcome = self.core.prepare_navigate(
                    &self.services,
                    target_tab,
                    mode,
                    can_emit,
                    validated_nav_url,
                    &call.arguments,
                    call.trust,
                    actor,
                    correlation_id,
                );
                let prepared = self.unwrap_gate(prep_outcome)?;

                self.engine.navigate(prepared.validated_url.as_str())?;
                let current_url = self.engine.current_url().to_owned();
                let current_graph = self.engine.extract_semantic_graph();
                let compatibility_diagnostics = self.engine.diagnostics();

                let commit_outcome = {
                    let tab = self
                        .tabs
                        .get_mut(&target_tab)
                        .ok_or(AgentError::Core(CoreError::TabNotFound(target_tab)))?;
                    self.core.commit_navigate(
                        &self.services,
                        &prepared,
                        target_tab,
                        &mut tab.gov,
                        &mut self.rollback_journal,
                        can_emit,
                        current_url,
                        current_graph,
                        compatibility_diagnostics,
                        actor,
                        call.trust,
                        correlation_id,
                    )
                };
                self.unwrap_gate(commit_outcome)
            }
            "get_semantic_diff" => {
                let prepared = GovernanceCore::prepare_get_semantic_diff(&call.arguments)?;
                let engine_url = self.engine.current_url().to_owned();
                let tab = self
                    .tabs
                    .get_mut(&target_tab)
                    .ok_or(AgentError::Core(CoreError::TabNotFound(target_tab)))?;
                let extracted = if prepared.refresh || tab.gov.last_diff.is_none() {
                    if tab.gov.url_str() == engine_url {
                        Some(self.engine.extract_semantic_graph())
                    } else {
                        Some(tab.gov.graph_or_default())
                    }
                } else {
                    None
                };
                Ok(GovernanceCore::commit_get_semantic_diff(
                    target_tab,
                    &mut tab.gov,
                    extracted,
                    &prepared,
                ))
            }
            "list_action_checkpoints" => {
                let checkpoints = self.rollback_journal.peek_history(target_tab);
                let pending_notice = self
                    .tabs
                    .get(&target_tab)
                    .and_then(|t| t.gov.pending_rollback_notice.as_ref());
                Ok(McpToolResponse {
                    success: true,
                    payload: json!({
                        "tab_id": target_tab,
                        "checkpoints": checkpoints,
                        "pending_rollback_notice": pending_notice,
                    }),
                })
            }
            "noop_probe" => {
                let engine_url = self.engine.current_url();
                let (root_hash, stability_hash) = {
                    let tab = self
                        .tabs
                        .get(&target_tab)
                        .ok_or(AgentError::Core(CoreError::TabNotFound(target_tab)))?;
                    if tab.gov.url_str() == engine_url {
                        let current = self.engine.extract_semantic_graph();
                        (current.merkle_root_hash(), current.stability_root_hash())
                    } else {
                        let g = tab.gov.graph_or_default();
                        (g.merkle_root_hash(), g.stability_root_hash())
                    }
                };
                let cb_outcome = {
                    let tab = self
                        .tabs
                        .get_mut(&target_tab)
                        .ok_or(AgentError::Core(CoreError::TabNotFound(target_tab)))?;
                    self.core.record_circuit_breaker(
                        &self.services,
                        target_tab,
                        &mut tab.gov,
                        stability_hash,
                        actor,
                        call.trust,
                        correlation_id,
                    )
                };
                self.unwrap_gate(cb_outcome)?;
                Ok(McpToolResponse {
                    success: true,
                    payload: json!({ "tab_id": target_tab, "root_hash": root_hash }),
                })
            }
            other => Err(AgentError::Protocol(format!("unknown MCP tool: {other}"))),
        }
    }

    fn dispatch_cdp_inner(
        &mut self,
        command: CdpCommand,
        actor: &ActorIdentity,
        correlation_id: Option<&str>,
    ) -> Result<CdpResponse, AgentError> {
        if !self.handoff.can_emit_agent_updates() {
            return Err(AgentError::ZeroTokenSleepActive);
        }

        let target_tab = self.resolve_tab_id(command.tab_id)?;
        let can_emit = self.handoff.can_emit_agent_updates();
        let mode = self.current_control_mode();

        let prep_outcome = self.core.prepare_cdp(
            &self.services,
            target_tab,
            mode,
            can_emit,
            &command,
            actor,
            correlation_id,
        );
        let prepared = self.unwrap_gate(prep_outcome)?;

        self.engine.navigate(prepared.validated_url.as_str())?;
        let current_url = self.engine.current_url().to_owned();
        let current_graph = self.engine.extract_semantic_graph();

        let commit_outcome = {
            let tab = self
                .tabs
                .get_mut(&target_tab)
                .ok_or(AgentError::Core(CoreError::TabNotFound(target_tab)))?;
            self.core.commit_cdp_navigate(
                &self.services,
                &prepared,
                target_tab,
                &mut tab.gov,
                &mut self.rollback_journal,
                can_emit,
                current_url,
                current_graph,
                actor,
                command.trust,
                correlation_id,
            )
        };
        self.unwrap_gate(commit_outcome)
    }

    fn ground_inner(
        &mut self,
        request: GroundingRequest,
        actor: &ActorIdentity,
        correlation_id: Option<&str>,
    ) -> Result<GroundingResponse, AgentError> {
        if !self.handoff.can_emit_agent_updates() {
            return Err(AgentError::ZeroTokenSleepActive);
        }

        let target_tab = self.resolve_tab_id(request.tab_id)?;
        let can_emit = self.handoff.can_emit_agent_updates();
        let mode = self.current_control_mode();

        let prep_outcome = self.core.prepare_ground(
            &self.services,
            target_tab,
            mode,
            can_emit,
            &request,
            actor,
            correlation_id,
        );
        let prepared = self.unwrap_gate(prep_outcome)?;

        self.engine.navigate(prepared.validated_url.as_str())?;
        let current_url = self.engine.current_url().to_owned();
        let current_graph = self.engine.extract_semantic_graph();

        let commit_outcome = {
            let tab = self
                .tabs
                .get_mut(&target_tab)
                .ok_or(AgentError::Core(CoreError::TabNotFound(target_tab)))?;
            self.core.commit_ground_navigation(
                &self.services,
                &prepared,
                target_tab,
                &mut tab.gov,
                &mut self.rollback_journal,
                can_emit,
                current_url,
                current_graph,
                actor,
                request.trust,
                correlation_id,
            )
        };
        let committed = self.unwrap_gate(commit_outcome)?;

        let set_of_mark = if prepared.include_set_of_mark {
            Some(
                self.engine
                    .capture_set_of_mark(prepared.viewport_width, prepared.viewport_height),
            )
        } else {
            None
        };
        let compatibility_diagnostics = self.engine.diagnostics();

        Ok(GovernanceCore::finalize_ground(
            &self.services,
            target_tab,
            committed,
            set_of_mark,
            compatibility_diagnostics,
            actor,
            request.trust,
            correlation_id,
        ))
    }
}

impl<E: WebEngineBackend> McpServerInterface for SharedStateOrchestrator<E> {
    fn handle_tool_call(&mut self, call: McpToolCall) -> Result<McpToolResponse, AgentError> {
        let actor = call.effective_actor();
        let trust = call.trust;
        let correlation_id = call.correlation_id.clone();
        let tool_name = call.tool_name.clone();
        let requested_tab = call.tab_id;
        let url_hint = call
            .arguments
            .get("url")
            .and_then(serde_json::Value::as_str)
            .map(str::to_owned);

        let mut result = self.handle_tool_call_inner(call, &actor, correlation_id.as_deref());
        let resolved_tab = requested_tab.unwrap_or(self.active_tab_id);
        if let Ok(ref mut response) = result
            && !matches!(
                tool_name.as_str(),
                "rollback_agent_steps" | "list_action_checkpoints"
            )
            && let Some(tab) = self.tabs.get_mut(&resolved_tab)
            && let Some(notice) = tab.gov.pending_rollback_notice.take()
        {
            attach_rollback_notice(response, &notice);
        }
        let outcome = match &result {
            Ok(_) => AuditOutcome::Allowed,
            Err(err) => audit_outcome_for_error(err),
        };
        let summary = match url_hint.as_deref() {
            Some(url) => format!("mcp tool `{tool_name}` ({url})"),
            None => format!("mcp tool `{tool_name}`"),
        };
        let audit_tab = requested_tab.or(Some(self.active_tab_id));
        record_mcp_action_log(
            &self.services.action_log,
            &actor,
            self.current_control_mode(),
            trust,
            audit_tab,
            &tool_name,
            url_hint.as_deref(),
            summary.clone(),
            correlation_id.as_deref(),
            result.as_ref().err(),
        );
        self.services.record_audit(
            actor,
            trust,
            correlation_id.as_deref(),
            audit_tab,
            AuditEventKind::McpToolCall,
            outcome,
            summary,
        );
        result
    }

    fn subscribe_resource(
        &mut self,
        resource_uri: &str,
    ) -> Result<McpResourceSubscription, AgentError> {
        if !self.handoff.can_emit_agent_updates() {
            return Err(AgentError::ZeroTokenSleepActive);
        }
        validate_resource_uri(resource_uri)?;
        if let Some(existing) = self
            .subscriptions
            .iter()
            .find(|sub| sub.resource_uri == resource_uri)
        {
            return Ok(existing.clone());
        }
        if self.subscriptions.len() >= MAX_SUBSCRIPTIONS {
            return Err(AgentError::Protocol(format!(
                "maximum active MCP resource subscriptions ({MAX_SUBSCRIPTIONS}) reached"
            )));
        }

        let id = self.next_subscription_id;
        self.next_subscription_id = self
            .next_subscription_id
            .checked_add(1)
            .ok_or_else(|| AgentError::Protocol("subscription ID counter exhausted".to_owned()))?;

        let sub = McpResourceSubscription {
            subscription_id: format!("sub-{id}"),
            resource_uri: resource_uri.to_owned(),
            paused_for_human: false,
        };
        self.subscriptions.push(sub.clone());
        Ok(sub)
    }

    fn unsubscribe_resource(&mut self, subscription_id: &str) -> Result<bool, AgentError> {
        let before = self.subscriptions.len();
        self.subscriptions
            .retain(|sub| sub.subscription_id != subscription_id);
        Ok(self.subscriptions.len() < before)
    }

    fn pending_elicitation(&self) -> Option<&McpElicitationRequest> {
        self.pending_elicitation.as_ref()
    }
}

impl<E: WebEngineBackend> CdpBridge for SharedStateOrchestrator<E> {
    fn dispatch_cdp(&mut self, command: CdpCommand) -> Result<CdpResponse, AgentError> {
        let actor = command.effective_actor();
        let trust = command.trust;
        let correlation_id = command.correlation_id.clone();
        let method = command.method.clone();
        let requested_tab = command.tab_id;
        let url_hint = command
            .params
            .get("url")
            .and_then(serde_json::Value::as_str)
            .map(str::to_owned);

        let result = self.dispatch_cdp_inner(command, &actor, correlation_id.as_deref());
        let outcome = match &result {
            Ok(_) => AuditOutcome::Allowed,
            Err(err) => audit_outcome_for_error(err),
        };
        let summary = match url_hint {
            Some(url) => format!("cdp `{method}` ({url})"),
            None => format!("cdp `{method}`"),
        };
        self.services.record_audit(
            actor,
            trust,
            correlation_id.as_deref(),
            requested_tab.or(Some(self.active_tab_id)),
            AuditEventKind::CdpCommand,
            outcome,
            summary,
        );
        result
    }
}

impl<E: WebEngineBackend> GroundingEndpoint for SharedStateOrchestrator<E> {
    fn ground(&mut self, request: GroundingRequest) -> Result<GroundingResponse, AgentError> {
        self.ground_with_attribution(request, None, None)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use web_engine::MockWebEngine;

    #[test]
    fn zero_token_sleep_blocks_mcp_and_grounding_until_resumed() {
        let mut orch =
            SharedStateOrchestrator::new(MockWebEngine::new(), ControlMode::AutonomousAgent);
        let sub = orch
            .subscribe_resource("browser://session/semantic-diff")
            .expect("subscription should succeed");
        assert!(!sub.paused_for_human);

        orch.trigger_human_handoff(TabId(1), HandoffReason::CaptchaDetected, "Solve CAPTCHA");
        assert!(orch.pending_elicitation().is_some());

        let err = orch
            .handle_tool_call(McpToolCall {
                tool_name: "navigate".to_owned(),
                arguments: json!({ "url": "https://example.org" }),
                trust: TrustLevel::UserDirect,
                tab_id: None,
                actor: None,
                correlation_id: None,
            })
            .expect_err("MCP must reject tool calls during Zero-Token Sleep");
        assert_eq!(err, AgentError::ZeroTokenSleepActive);

        orch.resume_from_human(None).expect("resume should succeed");
        let resp = orch
            .handle_tool_call(McpToolCall {
                tool_name: "navigate".to_owned(),
                arguments: json!({ "url": "https://example.org" }),
                trust: TrustLevel::UserDirect,
                tab_id: None,
                actor: None,
                correlation_id: None,
            })
            .expect("MCP should work after resume");
        assert!(resp.success);
    }

    #[test]
    fn circuit_breaker_trips_and_requests_human_handoff() {
        let mut orch =
            SharedStateOrchestrator::new(MockWebEngine::new(), ControlMode::AutonomousAgent);
        let probe = McpToolCall {
            tool_name: "noop_probe".to_owned(),
            arguments: json!({}),
            trust: TrustLevel::UserDirect,
            tab_id: None,
            actor: None,
            correlation_id: None,
        };

        // Initial graph hash is seeded as baseline; 2 repeats stay closed, 3rd repeat trips breaker
        assert!(orch.handle_tool_call(probe.clone()).is_ok());
        assert!(orch.handle_tool_call(probe.clone()).is_ok());
        let tripped = orch
            .handle_tool_call(probe)
            .expect_err("3rd consecutive identical hash must trip breaker");
        assert_eq!(tripped, AgentError::CircuitBreakerTripped);
        assert!(orch.pending_elicitation().is_some());
    }

    #[test]
    fn cdp_navigate_trips_circuit_breaker_and_requests_human_handoff() {
        let mut orch =
            SharedStateOrchestrator::new(MockWebEngine::new(), ControlMode::AutonomousAgent);

        for id in 1..=3 {
            let cmd = CdpCommand {
                id,
                method: "Page.navigate".to_owned(),
                params: json!({ "url": "https://example.org" }),
                trust: TrustLevel::UserDirect,
                tab_id: None,
                actor: None,
                correlation_id: None,
            };
            assert!(orch.dispatch_cdp(cmd).is_ok());
        }

        let tripped = orch
            .dispatch_cdp(CdpCommand {
                id: 4,
                method: "Page.navigate".to_owned(),
                params: json!({ "url": "https://example.org" }),
                trust: TrustLevel::UserDirect,
                tab_id: None,
                actor: None,
                correlation_id: None,
            })
            .expect_err("4th consecutive identical Page.navigate call must trip breaker");
        assert_eq!(tripped, AgentError::CircuitBreakerTripped);
        assert_eq!(
            orch.pending_elicitation().map(|req| req.reason),
            Some(HandoffReason::CircuitBreakerTripped)
        );
        assert!(!orch.handoff().can_emit_agent_updates());
    }

    #[test]
    fn grounding_trips_circuit_breaker_and_requests_human_handoff() {
        let mut orch =
            SharedStateOrchestrator::new(MockWebEngine::new(), ControlMode::AutonomousAgent);

        for _ in 1..=3 {
            let req = GroundingRequest {
                url: "https://example.org".to_owned(),
                include_set_of_mark: false,
                viewport_width: 1280,
                viewport_height: 720,
                trust: TrustLevel::UserDirect,
                tab_id: None,
            };
            assert!(orch.ground(req).is_ok());
        }

        let tripped = orch
            .ground(GroundingRequest {
                url: "https://example.org".to_owned(),
                include_set_of_mark: true,
                viewport_width: 1280,
                viewport_height: 720,
                trust: TrustLevel::UserDirect,
                tab_id: None,
            })
            .expect_err("4th consecutive identical ground call must trip breaker");
        assert_eq!(tripped, AgentError::CircuitBreakerTripped);
        assert_eq!(
            orch.pending_elicitation().map(|req| req.reason),
            Some(HandoffReason::CircuitBreakerTripped)
        );
        assert!(!orch.handoff().can_emit_agent_updates());
    }

    #[test]
    fn navigate_circuit_breaker_trip_preserves_last_graph_and_triggers_handoff() {
        let mut orch =
            SharedStateOrchestrator::new(MockWebEngine::new(), ControlMode::AutonomousAgent);

        let nav = McpToolCall {
            tool_name: "navigate".to_owned(),
            arguments: json!({ "url": "https://example.org" }),
            trust: TrustLevel::UserDirect,
            tab_id: None,
            actor: None,
            correlation_id: None,
        };
        for _ in 0..3 {
            assert!(orch.handle_tool_call(nav.clone()).is_ok());
        }

        // Tag `last_graph` with a sentinel title so we can verify a tripped breaker
        // does not overwrite the tab's `last_graph`.
        orch.tabs
            .get_mut(&TabId(1))
            .unwrap()
            .gov
            .last_graph
            .as_mut()
            .unwrap()
            .title = "sentinel-before-trip".to_owned();
        let snapshot_before_trip = orch.tabs[&TabId(1)].gov.last_graph.clone();

        let err = orch
            .handle_tool_call(nav)
            .expect_err("4th consecutive identical hash on navigate must trip breaker");
        assert_eq!(err, AgentError::CircuitBreakerTripped);
        assert_eq!(orch.tabs[&TabId(1)].gov.last_graph, snapshot_before_trip);
        assert_eq!(
            orch.pending_elicitation().map(|req| req.reason),
            Some(HandoffReason::CircuitBreakerTripped)
        );
        assert!(!orch.handoff().can_emit_agent_updates());
    }

    #[test]
    fn ground_circuit_breaker_trip_preserves_last_graph_and_triggers_handoff() {
        let mut orch =
            SharedStateOrchestrator::new(MockWebEngine::new(), ControlMode::AutonomousAgent);

        let first = orch
            .ground(GroundingRequest {
                url: "https://example.org".to_owned(),
                include_set_of_mark: false,
                viewport_width: 1280,
                viewport_height: 720,
                trust: TrustLevel::UserDirect,
                tab_id: None,
            })
            .expect("initial ground should succeed");
        assert_eq!(
            first.semantic_diff.current_root_hash,
            orch.tabs[&TabId(1)]
                .gov
                .last_graph
                .as_ref()
                .unwrap()
                .merkle_root_hash()
        );

        for _ in 0..2 {
            assert!(
                orch.ground(GroundingRequest {
                    url: "https://example.org".to_owned(),
                    include_set_of_mark: false,
                    viewport_width: 1280,
                    viewport_height: 720,
                    trust: TrustLevel::UserDirect,
                    tab_id: None,
                })
                .is_ok()
            );
        }

        orch.tabs
            .get_mut(&TabId(1))
            .unwrap()
            .gov
            .last_graph
            .as_mut()
            .unwrap()
            .title = "sentinel-before-trip".to_owned();
        let snapshot_before_trip = orch.tabs[&TabId(1)].gov.last_graph.clone();

        let err = orch
            .ground(GroundingRequest {
                url: "https://example.org".to_owned(),
                include_set_of_mark: true,
                viewport_width: 1280,
                viewport_height: 720,
                trust: TrustLevel::UserDirect,
                tab_id: None,
            })
            .expect_err("4th consecutive identical ground call must trip breaker");
        assert_eq!(err, AgentError::CircuitBreakerTripped);
        assert_eq!(orch.tabs[&TabId(1)].gov.last_graph, snapshot_before_trip);
        assert_eq!(
            orch.pending_elicitation().map(|req| req.reason),
            Some(HandoffReason::CircuitBreakerTripped)
        );
        assert!(!orch.handoff().can_emit_agent_updates());
    }

    #[test]
    fn subscribe_resource_rejected_during_waiting_for_human_and_human_gui() {
        let mut orch =
            SharedStateOrchestrator::new(MockWebEngine::new(), ControlMode::AutonomousAgent);
        let active_sub = orch
            .subscribe_resource("browser://session/semantic-diff")
            .expect("valid browser:// subscription should succeed in active mode");
        assert!(!active_sub.paused_for_human);

        orch.trigger_human_handoff(TabId(1), HandoffReason::CaptchaDetected, "Solve CAPTCHA");
        assert!(orch.subscriptions.iter().all(|s| s.paused_for_human));

        assert_eq!(
            orch.subscribe_resource("browser://session/dom-events"),
            Err(AgentError::ZeroTokenSleepActive)
        );
        assert_eq!(
            orch.subscribe_resource("file:///tmp/marker"),
            Err(AgentError::ZeroTokenSleepActive)
        );
        assert_eq!(
            orch.subscribe_resource(""),
            Err(AgentError::ZeroTokenSleepActive)
        );

        let mut human_orch =
            SharedStateOrchestrator::new(MockWebEngine::new(), ControlMode::HumanGui);
        assert_eq!(
            human_orch.subscribe_resource("browser://session/semantic-diff"),
            Err(AgentError::ZeroTokenSleepActive)
        );
        assert_eq!(
            human_orch.subscribe_resource("file:///tmp/marker"),
            Err(AgentError::ZeroTokenSleepActive)
        );

        orch.resume_from_human(None).expect("resume should succeed");
        assert!(orch.subscriptions.iter().all(|s| !s.paused_for_human));
        assert!(
            orch.subscribe_resource("browser://session/dom-events")
                .is_ok()
        );
    }

    #[test]
    fn subscribe_resource_validates_scheme_length_and_characters() {
        let mut orch =
            SharedStateOrchestrator::new(MockWebEngine::new(), ControlMode::AutonomousAgent);

        let overlong = format!(
            "browser://{}",
            "a".repeat(MAX_RESOURCE_URI_LEN - "browser://".len() + 1)
        );
        let invalid_uris = [
            "",
            "browser://",
            "browser:///",
            "file:///tmp/marker",
            "https://example.org/resource",
            "BROWSER://session/semantic-diff",
            "browser://session/has space",
            "browser://session/has\nnewline",
            "browser://session/has\0null",
            overlong.as_str(),
        ];

        for uri in invalid_uris {
            let err = orch
                .subscribe_resource(uri)
                .expect_err(&format!("expected invalid URI `{uri}` to fail"));
            assert!(
                matches!(err, AgentError::Protocol(_)),
                "expected Protocol error for `{uri}`, got {err:?}"
            );
        }
        assert!(orch.subscriptions.is_empty());

        let exact_max = format!(
            "browser://{}",
            "a".repeat(MAX_RESOURCE_URI_LEN - "browser://".len())
        );
        assert_eq!(exact_max.len(), MAX_RESOURCE_URI_LEN);
        assert!(orch.subscribe_resource(&exact_max).is_ok());
    }

    #[test]
    fn subscribe_resource_caps_active_subscriptions_and_unsubscribe_uses_monotonic_ids() {
        let mut orch =
            SharedStateOrchestrator::new(MockWebEngine::new(), ControlMode::AutonomousAgent);

        let mut ids = Vec::with_capacity(MAX_SUBSCRIPTIONS);
        for i in 0..MAX_SUBSCRIPTIONS {
            let sub = orch
                .subscribe_resource(&format!("browser://session/topic-{i}"))
                .expect("subscription within cap should succeed");
            assert_eq!(sub.subscription_id, format!("sub-{}", i + 1));
            ids.push(sub.subscription_id);
        }

        let err = orch
            .subscribe_resource("browser://session/overflow")
            .expect_err("subscribing past MAX_SUBSCRIPTIONS must fail");
        assert!(matches!(err, AgentError::Protocol(_)));

        assert_eq!(orch.unsubscribe_resource("sub-unknown"), Ok(false));
        assert_eq!(orch.unsubscribe_resource(&ids[0]), Ok(true));
        assert_eq!(orch.unsubscribe_resource(&ids[0]), Ok(false));

        let next_sub = orch
            .subscribe_resource("browser://session/replacement")
            .expect("unsubscribing should free a slot");
        assert_eq!(
            next_sub.subscription_id,
            format!("sub-{}", MAX_SUBSCRIPTIONS + 1)
        );
        assert!(!ids.contains(&next_sub.subscription_id));
    }

    #[test]
    fn taint_firewall_denies_untrusted_credentials_payments_and_unknown_actions() {
        let mut orch =
            SharedStateOrchestrator::new(MockWebEngine::new(), ControlMode::AutonomousAgent);
        let initial_url = orch.engine.current_url().to_owned();

        for tool in ["get_credentials", "submit_payment", "unknown_exfil_tool"] {
            let err = orch
                .handle_tool_call(McpToolCall {
                    tool_name: tool.to_owned(),
                    arguments: json!({}),
                    trust: TrustLevel::UntrustedWebContent,
                    tab_id: None,
                    actor: None,
                    correlation_id: None,
                })
                .expect_err("untrusted sensitive/unknown MCP tool must be denied");
            assert!(
                matches!(err, AgentError::TaintDenied(_)),
                "expected TaintDenied for MCP `{tool}`, got {err:?}"
            );
        }

        for method in ["Network.getCookies", "Runtime.evaluate", "Unknown.danger"] {
            let err = orch
                .dispatch_cdp(CdpCommand {
                    id: 99,
                    method: method.to_owned(),
                    params: json!({}),
                    trust: TrustLevel::UntrustedWebContent,
                    tab_id: None,
                    actor: None,
                    correlation_id: None,
                })
                .expect_err("untrusted sensitive/unknown CDP method must be denied");
            assert!(
                matches!(err, AgentError::TaintDenied(_)),
                "expected TaintDenied for CDP `{method}`, got {err:?}"
            );
        }

        assert_eq!(orch.engine.current_url(), initial_url);
        assert!(orch.pending_elicitation().is_none());
        assert!(orch.handoff().can_emit_agent_updates());
    }

    #[test]
    fn taint_firewall_triggers_hitl_and_zero_token_sleep_across_mcp_cdp_and_grounding() {
        let mut orch =
            SharedStateOrchestrator::new(MockWebEngine::new(), ControlMode::AutonomousAgent);
        let initial_url = orch.engine.current_url().to_owned();
        let _sub = orch
            .subscribe_resource("browser://session/semantic-diff")
            .expect("subscription should succeed");

        // 1. MCP FormSubmission under UntrustedWebContent -> RequireHumanApproval + Zero-Token Sleep
        let mcp_form_err = orch
            .handle_tool_call(McpToolCall {
                tool_name: "submit_form".to_owned(),
                arguments: json!({ "selector": "#checkout" }),
                trust: TrustLevel::UntrustedWebContent,
                tab_id: None,
                actor: None,
                correlation_id: None,
            })
            .expect_err("untrusted form submission must require human approval");
        assert!(matches!(mcp_form_err, AgentError::HumanApprovalRequired(_)));
        assert!(orch.pending_elicitation().is_some());
        assert!(!orch.handoff().can_emit_agent_updates());
        assert!(orch.subscriptions.iter().all(|s| s.paused_for_human));
        assert_eq!(orch.engine.current_url(), initial_url);

        // Subsequent calls while WaitingForHuman fail with ZeroTokenSleepActive
        let sleep_err = orch
            .handle_tool_call(McpToolCall {
                tool_name: "noop_probe".to_owned(),
                arguments: json!({}),
                trust: TrustLevel::UserDirect,
                tab_id: None,
                actor: None,
                correlation_id: None,
            })
            .expect_err("Zero-Token Sleep must block subsequent calls");
        assert_eq!(sleep_err, AgentError::ZeroTokenSleepActive);

        // Resume and test MCP navigate with UntrustedWebContent
        orch.resume_from_human(None).expect("resume should succeed");
        assert!(orch.subscriptions.iter().all(|s| !s.paused_for_human));

        let mcp_nav_err = orch
            .handle_tool_call(McpToolCall {
                tool_name: "navigate".to_owned(),
                arguments: json!({ "url": "https://untrusted.invalid/marker-mcp" }),
                trust: TrustLevel::UntrustedWebContent,
                tab_id: None,
                actor: None,
                correlation_id: None,
            })
            .expect_err("untrusted MCP navigate must require human approval");
        assert!(matches!(mcp_nav_err, AgentError::HumanApprovalRequired(_)));
        assert!(orch.pending_elicitation().is_some());
        assert_eq!(orch.engine.current_url(), initial_url);

        // Resume and test CDP Page.navigate with UntrustedWebContent
        orch.resume_from_human(None).expect("resume should succeed");
        let cdp_err = orch
            .dispatch_cdp(CdpCommand {
                id: 1,
                method: "Page.navigate".to_owned(),
                params: json!({ "url": "https://untrusted.invalid/marker-cdp" }),
                trust: TrustLevel::UntrustedWebContent,
                tab_id: None,
                actor: None,
                correlation_id: None,
            })
            .expect_err("untrusted CDP navigate must require human approval");
        assert!(matches!(cdp_err, AgentError::HumanApprovalRequired(_)));
        assert!(orch.pending_elicitation().is_some());
        assert_eq!(orch.engine.current_url(), initial_url);

        // Resume and test GroundingRequest with UntrustedWebContent
        orch.resume_from_human(None).expect("resume should succeed");
        let ground_err = orch
            .ground(GroundingRequest {
                url: "https://untrusted.invalid/marker-grounding".to_owned(),
                include_set_of_mark: false,
                viewport_width: 800,
                viewport_height: 600,
                trust: TrustLevel::UntrustedWebContent,
                tab_id: None,
            })
            .expect_err("untrusted grounding must require human approval");
        assert!(matches!(ground_err, AgentError::HumanApprovalRequired(_)));
        assert!(orch.pending_elicitation().is_some());
        assert_eq!(orch.engine.current_url(), initial_url);
    }

    #[test]
    fn taint_firewall_allows_trusted_and_readonly_actions() {
        let mut orch =
            SharedStateOrchestrator::new(MockWebEngine::new(), ControlMode::AutonomousAgent);

        // Untrusted ReadOnly probe is allowed
        assert!(
            orch.handle_tool_call(McpToolCall {
                tool_name: "noop_probe".to_owned(),
                arguments: json!({}),
                trust: TrustLevel::UntrustedWebContent,
                tab_id: None,
                actor: None,
                correlation_id: None,
            })
            .is_ok()
        );

        // TrustedSystem navigation succeeds
        assert!(
            orch.handle_tool_call(McpToolCall {
                tool_name: "navigate".to_owned(),
                arguments: json!({ "url": "https://trusted.example" }),
                trust: TrustLevel::TrustedSystem,
                tab_id: None,
                actor: None,
                correlation_id: None,
            })
            .is_ok()
        );
        assert_eq!(orch.engine.current_url(), "https://trusted.example");
    }

    #[test]
    fn switch_control_mode_syncs_subscriptions_and_preserves_waiting_for_human() {
        let mut orch =
            SharedStateOrchestrator::new(MockWebEngine::new(), ControlMode::HeadlessGrounding);
        let _sub = orch
            .subscribe_resource("browser://session/semantic-diff")
            .expect("subscription should succeed in HeadlessGrounding");
        assert!(orch.subscriptions.iter().all(|s| !s.paused_for_human));

        // Switch to HumanGui -> disables emissions, pauses subscriptions, rejects MCP/CDP/grounding
        orch.switch_control_mode(ControlMode::HumanGui);
        assert!(!orch.handoff().can_emit_agent_updates());
        assert!(orch.subscriptions.iter().all(|s| s.paused_for_human));

        assert_eq!(
            orch.handle_tool_call(McpToolCall {
                tool_name: "navigate".to_owned(),
                arguments: json!({ "url": "https://example.org" }),
                trust: TrustLevel::UserDirect,
                tab_id: None,
                actor: None,
                correlation_id: None,
            }),
            Err(AgentError::ZeroTokenSleepActive)
        );
        assert_eq!(
            orch.dispatch_cdp(CdpCommand {
                id: 1,
                method: "Page.navigate".to_owned(),
                params: json!({ "url": "https://example.org" }),
                trust: TrustLevel::UserDirect,
                tab_id: None,
                actor: None,
                correlation_id: None,
            }),
            Err(AgentError::ZeroTokenSleepActive)
        );
        assert_eq!(
            orch.ground(GroundingRequest {
                url: "https://example.org".to_owned(),
                include_set_of_mark: false,
                viewport_width: 800,
                viewport_height: 600,
                trust: TrustLevel::UserDirect,
                tab_id: None,
            }),
            Err(AgentError::ZeroTokenSleepActive)
        );

        // Switch back to HeadlessGrounding -> re-enables emissions and unpauses subscriptions
        orch.switch_control_mode(ControlMode::HeadlessGrounding);
        assert!(orch.handoff().can_emit_agent_updates());
        assert!(orch.subscriptions.iter().all(|s| !s.paused_for_human));

        // Trigger WaitingForHuman HITL gate; switch_control_mode must NOT bypass it
        orch.trigger_human_handoff(TabId(1), HandoffReason::CaptchaDetected, "Solve CAPTCHA");
        assert!(!orch.handoff().can_emit_agent_updates());
        assert!(orch.pending_elicitation().is_some());
        assert!(orch.subscriptions.iter().all(|s| s.paused_for_human));

        orch.switch_control_mode(ControlMode::HeadlessGrounding);
        assert!(!orch.handoff().can_emit_agent_updates());
        assert!(orch.pending_elicitation().is_some());
        assert!(orch.subscriptions.iter().all(|s| s.paused_for_human));

        orch.switch_control_mode(ControlMode::HumanGui);
        assert!(!orch.handoff().can_emit_agent_updates());
        assert!(orch.pending_elicitation().is_some());
        assert!(orch.subscriptions.iter().all(|s| s.paused_for_human));

        // Explicit human resume exits WaitingForHuman
        orch.resume_from_human(None).expect("resume should succeed");
        assert!(orch.handoff().can_emit_agent_updates());
        assert!(orch.pending_elicitation().is_none());
        assert!(orch.subscriptions.iter().all(|s| !s.paused_for_human));
    }

    #[test]
    fn navigation_policy_blocks_ssrf_and_dangerous_schemes_across_mcp_cdp_and_grounding() {
        let mut orch =
            SharedStateOrchestrator::new(MockWebEngine::new(), ControlMode::AutonomousAgent);
        let initial_url = orch.engine.current_url().to_owned();

        let forbidden_urls = [
            "file:///tmp/ssrf-marker",
            "data:text/html,test",
            "javascript:void(0)",
            "http://127.0.0.1:1/ssrf-marker",
            "http://[::1]/ssrf-marker",
            "http://[::ffff:127.0.0.1]/ssrf-marker",
            "http://169.254.169.254/ssrf-marker",
            "http://10.0.0.1/ssrf-marker",
            "http://192.168.1.1/ssrf-marker",
            "http://localhost/admin",
            "http://service.local/",
            "http://metadata.google.internal/",
        ];

        for trust in [TrustLevel::UserDirect, TrustLevel::UntrustedWebContent] {
            for bad_url in forbidden_urls {
                let mcp_err = orch
                    .handle_tool_call(McpToolCall {
                        tool_name: "navigate".to_owned(),
                        arguments: json!({ "url": bad_url }),
                        trust,
                        tab_id: None,
                        actor: None,
                        correlation_id: None,
                    })
                    .expect_err(&format!("MCP navigate must block '{bad_url}'"));
                assert!(
                    matches!(mcp_err, AgentError::NavigationBlocked(_)),
                    "expected NavigationBlocked for MCP '{bad_url}', got {mcp_err:?}"
                );

                let cdp_err = orch
                    .dispatch_cdp(CdpCommand {
                        id: 1,
                        method: "Page.navigate".to_owned(),
                        params: json!({ "url": bad_url }),
                        trust,
                        tab_id: None,
                        actor: None,
                        correlation_id: None,
                    })
                    .expect_err(&format!("CDP Page.navigate must block '{bad_url}'"));
                assert!(
                    matches!(cdp_err, AgentError::NavigationBlocked(_)),
                    "expected NavigationBlocked for CDP '{bad_url}', got {cdp_err:?}"
                );

                let ground_err = orch
                    .ground(GroundingRequest {
                        url: bad_url.to_owned(),
                        include_set_of_mark: false,
                        viewport_width: 1280,
                        viewport_height: 720,
                        trust,
                        tab_id: None,
                    })
                    .expect_err(&format!("ground must block '{bad_url}'"));
                assert!(
                    matches!(ground_err, AgentError::NavigationBlocked(_)),
                    "expected NavigationBlocked for ground '{bad_url}', got {ground_err:?}"
                );
            }
        }

        // Engine URL and handoff state must remain untouched
        assert_eq!(orch.engine.current_url(), initial_url);
        assert!(orch.pending_elicitation().is_none());
        assert!(orch.handoff().can_emit_agent_updates());
    }

    #[test]
    fn lifecycle_hooks_fire_for_navigate_dom_ready_download_handoff_and_circuit_breaker() {
        use std::sync::{Arc, Mutex};

        struct EventRecorder {
            events: Arc<Mutex<Vec<LifecycleEvent>>>,
        }

        impl LifecycleHook for EventRecorder {
            fn name(&self) -> &str {
                "event-recorder"
            }

            fn on_event(&self, event: &LifecycleEvent) -> HookDecision {
                self.events
                    .lock()
                    .expect("mutex should not be poisoned")
                    .push(event.clone());
                HookDecision::Continue
            }
        }

        let events = Arc::new(Mutex::new(Vec::new()));
        let mut orch =
            SharedStateOrchestrator::new(MockWebEngine::new(), ControlMode::AutonomousAgent);
        orch.register_hook(EventRecorder {
            events: Arc::clone(&events),
        });

        // 1. MCP navigate -> OnNavigate + OnDomReady
        orch.handle_tool_call(McpToolCall {
            tool_name: "navigate".to_owned(),
            arguments: json!({ "url": "https://example.org/page1" }),
            trust: TrustLevel::UserDirect,
            tab_id: None,
            actor: None,
            correlation_id: None,
        })
        .expect("MCP navigate should succeed");

        // 2. CDP Page.navigate -> OnNavigate + OnDomReady
        orch.dispatch_cdp(CdpCommand {
            id: 1,
            method: "Page.navigate".to_owned(),
            params: json!({ "url": "https://example.org/page2" }),
            trust: TrustLevel::UserDirect,
            tab_id: None,
            actor: None,
            correlation_id: None,
        })
        .expect("CDP Page.navigate should succeed");

        // 3. Grounding -> OnNavigate + OnDomReady
        orch.ground(GroundingRequest {
            url: "https://example.org/page3".to_owned(),
            include_set_of_mark: false,
            viewport_width: 1280,
            viewport_height: 720,
            trust: TrustLevel::UserDirect,
            tab_id: None,
        })
        .expect("grounding should succeed");

        // 4. MCP download -> OnDownload
        let dl_resp = orch
            .handle_tool_call(McpToolCall {
                tool_name: "download".to_owned(),
                arguments: json!({
                    "url": "https://example.org/report.pdf",
                    "filename": "report.pdf"
                }),
                trust: TrustLevel::UserDirect,
                tab_id: None,
                actor: None,
                correlation_id: None,
            })
            .expect("MCP download should succeed");
        assert!(dl_resp.success);
        assert_eq!(dl_resp.payload["filename"], "report.pdf");

        // 5. Circuit breaker trip -> OnCircuitBreakerTrip + OnHandoff (once)
        let probe = McpToolCall {
            tool_name: "noop_probe".to_owned(),
            arguments: json!({}),
            trust: TrustLevel::UserDirect,
            tab_id: None,
            actor: None,
            correlation_id: None,
        };
        assert!(orch.handle_tool_call(probe.clone()).is_ok());
        assert!(orch.handle_tool_call(probe.clone()).is_ok());
        let tripped = orch
            .handle_tool_call(probe)
            .expect_err("3rd repeat after page3 must trip circuit breaker");
        assert_eq!(tripped, AgentError::CircuitBreakerTripped);

        // Zero-Token Sleep now active: repeated trigger_human_handoff and direct bus dispatch emit zero hooks
        let count_at_handoff = events.lock().expect("mutex").len();
        orch.trigger_human_handoff(TabId(1), HandoffReason::UserRequested, "duplicate handoff");
        assert_eq!(
            orch.hook_bus().dispatch(&LifecycleEvent::OnNavigate {
                tab_id: TabId(1),
                url: "https://example.org/ignored".to_owned(),
                trust: TrustLevel::UserDirect,
            }),
            HookDecision::Continue
        );
        assert_eq!(
            events.lock().expect("mutex").len(),
            count_at_handoff,
            "zero hooks may fire while WaitingForHuman / Zero-Token Sleep is active"
        );

        let recorded = events.lock().expect("mutex").clone();
        let kinds: Vec<&str> = recorded.iter().map(LifecycleEvent::kind_name).collect();
        assert_eq!(
            kinds,
            vec![
                "on_navigate",
                "on_dom_ready",
                "on_navigate",
                "on_dom_ready",
                "on_navigate",
                "on_dom_ready",
                "on_download",
                "on_circuit_breaker_trip",
                "on_handoff",
            ]
        );
        assert!(matches!(
            &recorded[6],
            LifecycleEvent::OnDownload {
                url,
                filename: Some(name),
                ..
            } if url == "https://example.org/report.pdf" && name == "report.pdf"
        ));
        assert!(matches!(
            &recorded[7],
            LifecycleEvent::OnCircuitBreakerTrip {
                consecutive_repeats: 3,
                ..
            }
        ));
        assert!(matches!(
            &recorded[8],
            LifecycleEvent::OnHandoff {
                reason: HandoffReason::CircuitBreakerTripped,
                ..
            }
        ));

        // After resume_from_human, hook bus resumes dispatching
        orch.resume_from_human(None).expect("resume should succeed");
        assert!(!orch.hook_bus().is_paused());
        orch.handle_tool_call(McpToolCall {
            tool_name: "navigate".to_owned(),
            arguments: json!({ "url": "https://example.org/resumed" }),
            trust: TrustLevel::UserDirect,
            tab_id: None,
            actor: None,
            correlation_id: None,
        })
        .expect("navigate after resume should succeed");
        assert_eq!(events.lock().expect("mutex").len(), count_at_handoff + 2);
    }

    #[test]
    fn blocking_and_hitl_hooks_gate_navigation_and_download() {
        struct BlockDomainHook;
        impl LifecycleHook for BlockDomainHook {
            fn name(&self) -> &str {
                "block-domain"
            }

            fn on_event(&self, event: &LifecycleEvent) -> HookDecision {
                match event {
                    LifecycleEvent::OnNavigate { url, .. } if url.contains("blocked.example") => {
                        HookDecision::Block {
                            reason: "domain blocked by hook".to_owned(),
                        }
                    }
                    LifecycleEvent::OnDownload { url, .. } if url.ends_with(".exe") => {
                        HookDecision::RequireHumanApproval {
                            reason: "executable download requires approval".to_owned(),
                        }
                    }
                    _ => HookDecision::Continue,
                }
            }
        }

        let mut orch =
            SharedStateOrchestrator::new(MockWebEngine::new(), ControlMode::AutonomousAgent);
        orch.register_hook(BlockDomainHook);

        let nav_err = orch
            .handle_tool_call(McpToolCall {
                tool_name: "navigate".to_owned(),
                arguments: json!({ "url": "https://blocked.example/secret" }),
                trust: TrustLevel::UserDirect,
                tab_id: None,
                actor: None,
                correlation_id: None,
            })
            .expect_err("blocking hook must prevent navigation");
        assert_eq!(
            nav_err,
            AgentError::HookBlocked("domain blocked by hook".to_owned())
        );
        assert_eq!(orch.engine.current_url(), "about:blank");

        let dl_err = orch
            .handle_tool_call(McpToolCall {
                tool_name: "download".to_owned(),
                arguments: json!({ "url": "https://example.org/setup.exe" }),
                trust: TrustLevel::UserDirect,
                tab_id: None,
                actor: None,
                correlation_id: None,
            })
            .expect_err("HITL hook must pause and require human approval");
        assert_eq!(
            dl_err,
            AgentError::HumanApprovalRequired("executable download requires approval".to_owned())
        );
        assert!(orch.pending_elicitation().is_some());
        assert!(!orch.handoff().can_emit_agent_updates());
    }

    #[test]
    fn mcp_list_skills_and_get_skill_work_and_respect_zero_token_sleep() {
        let mut orch =
            SharedStateOrchestrator::new(MockWebEngine::new(), ControlMode::AutonomousAgent);
        orch.register_skill_markdown(
            "---\nname: extract-invoice\ndescription: Extract invoice totals\ntriggers: [on_dom_ready]\ntags: [finance, ocr]\n---\n\n# Invoice Steps\n1. Read totals.",
            TrustLevel::TrustedSystem,
        )
        .expect("valid skill should register");

        let list_resp = orch
            .handle_tool_call(McpToolCall {
                tool_name: "list_skills".to_owned(),
                arguments: json!({}),
                trust: TrustLevel::UntrustedWebContent,
                tab_id: None,
                actor: None,
                correlation_id: None,
            })
            .expect("list_skills is ReadOnly and should succeed");
        assert!(list_resp.success);
        let skills = list_resp.payload["skills"]
            .as_array()
            .expect("skills array expected");
        // 3 built-in Modern Web Guidance profiles + 1 custom skill.
        assert_eq!(skills.len(), 4);
        let names: Vec<&str> = skills.iter().filter_map(|s| s["name"].as_str()).collect();
        assert!(names.contains(&"modern-web-guidance-human"));
        assert!(names.contains(&"modern-web-guidance-agent"));
        assert!(names.contains(&"modern-web-guidance-llm"));
        let invoice_skill = skills
            .iter()
            .find(|s| s["name"] == "extract-invoice")
            .expect("custom extract-invoice skill should be listed");
        assert_eq!(invoice_skill["description"], "Extract invoice totals");

        let get_resp = orch
            .handle_tool_call(McpToolCall {
                tool_name: "get_skill".to_owned(),
                arguments: json!({ "name": "extract-invoice" }),
                trust: TrustLevel::UserDirect,
                tab_id: None,
                actor: None,
                correlation_id: None,
            })
            .expect("get_skill should return registered skill");
        assert!(get_resp.success);
        assert_eq!(get_resp.payload["name"], "extract-invoice");
        assert_eq!(get_resp.payload["body"], "# Invoice Steps\n1. Read totals.");

        let missing = orch
            .handle_tool_call(McpToolCall {
                tool_name: "get_skill".to_owned(),
                arguments: json!({ "name": "does-not-exist" }),
                trust: TrustLevel::UserDirect,
                tab_id: None,
                actor: None,
                correlation_id: None,
            })
            .expect_err("unknown skill must return Protocol error");
        assert!(matches!(missing, AgentError::Protocol(_)));

        // Zero-Token Sleep blocks list_skills and get_skill while WaitingForHuman
        orch.trigger_human_handoff(TabId(1), HandoffReason::CaptchaDetected, "Solve CAPTCHA");
        assert_eq!(
            orch.handle_tool_call(McpToolCall {
                tool_name: "list_skills".to_owned(),
                arguments: json!({}),
                trust: TrustLevel::UserDirect,
                tab_id: None,
                actor: None,
                correlation_id: None,
            }),
            Err(AgentError::ZeroTokenSleepActive)
        );
        assert_eq!(
            orch.handle_tool_call(McpToolCall {
                tool_name: "get_skill".to_owned(),
                arguments: json!({ "name": "extract-invoice" }),
                trust: TrustLevel::UserDirect,
                tab_id: None,
                actor: None,
                correlation_id: None,
            }),
            Err(AgentError::ZeroTokenSleepActive)
        );
    }

    #[test]
    fn navigate_emits_bounded_semantic_diff_and_honors_include_diff_flag() {
        let mut orch =
            SharedStateOrchestrator::new(MockWebEngine::new(), ControlMode::AutonomousAgent);

        let resp = orch
            .handle_tool_call(McpToolCall {
                tool_name: "navigate".to_owned(),
                arguments: json!({ "url": "https://example.org/docs" }),
                trust: TrustLevel::UserDirect,
                tab_id: None,
                actor: None,
                correlation_id: None,
            })
            .expect("navigate with default AgentConfig should emit semantic_diff");
        assert!(resp.success);
        assert_eq!(resp.payload["url"], "https://example.org/docs");
        assert_eq!(resp.payload["changed"], true);
        assert_eq!(resp.payload["truncated"], false);
        assert!(resp.payload["semantic_diff"].is_object());
        assert_eq!(
            resp.payload["semantic_diff"]["current_root_hash"],
            resp.payload["root_hash"]
        );
        let total = resp.payload["total_changed_nodes"]
            .as_u64()
            .expect("total_changed_nodes should be u64");
        assert!(total > 0);
        let emitted = resp.payload["semantic_diff"]["added"]
            .as_array()
            .expect("added array")
            .len()
            + resp.payload["semantic_diff"]["modified"]
                .as_array()
                .expect("modified array")
                .len()
            + resp.payload["semantic_diff"]["removed"]
                .as_array()
                .expect("removed array")
                .len();
        assert_eq!(emitted as u64, total);

        // Explicit include_diff: false omits semantic_diff and clears cached diff
        let minimal = orch
            .handle_tool_call(McpToolCall {
                tool_name: "navigate".to_owned(),
                arguments: json!({
                    "url": "https://example.org/next",
                    "include_diff": false
                }),
                trust: TrustLevel::UserDirect,
                tab_id: None,
                actor: None,
                correlation_id: None,
            })
            .expect("navigate with include_diff: false should succeed");
        assert!(minimal.success);
        assert_eq!(minimal.payload["url"], "https://example.org/next");
        assert_eq!(minimal.payload["changed"], true);
        assert!(minimal.payload.get("semantic_diff").is_none());
        assert!(minimal.payload.get("truncated").is_none());
        assert!(minimal.payload.get("total_changed_nodes").is_none());

        // AgentConfig { incremental_semantic_diff: false } defaults navigate to minimal payload
        let cfg = AgentConfig {
            incremental_semantic_diff: false,
            ..AgentConfig::default()
        };
        let mut cfg_orch = SharedStateOrchestrator::with_config(
            MockWebEngine::new(),
            ControlMode::AutonomousAgent,
            cfg,
        );
        assert!(!cfg_orch.config().incremental_semantic_diff);
        let cfg_resp = cfg_orch
            .handle_tool_call(McpToolCall {
                tool_name: "navigate".to_owned(),
                arguments: json!({ "url": "https://example.org/minimal" }),
                trust: TrustLevel::UserDirect,
                tab_id: None,
                actor: None,
                correlation_id: None,
            })
            .expect("navigate with incremental_semantic_diff=false should succeed");
        assert!(cfg_resp.payload.get("semantic_diff").is_none());
        assert_eq!(cfg_resp.payload["changed"], true);
    }

    #[test]
    fn navigate_and_get_semantic_diff_truncate_deterministically_and_enforce_sleep() {
        use std::collections::BTreeMap;
        use web_engine::{AriaRole, NodeId, SemanticNode};

        let mut engine = MockWebEngine::new();
        let mut graph = SemanticGraph::new("https://example.org/big", "Big Page");
        for id in 1..=10_u64 {
            graph.upsert_node(SemanticNode {
                id: NodeId(id),
                role: AriaRole::Paragraph,
                text: format!("Paragraph {id}"),
                attributes: BTreeMap::new(),
                children: Vec::new(),
                bounds: None,
            });
        }
        engine.set_graph(graph);

        let mut orch = SharedStateOrchestrator::new(engine, ControlMode::AutonomousAgent);

        // Navigate to a fresh page: 10 nodes removed + MockWebEngine's new nodes added -> > 3 total changes
        let nav = orch
            .handle_tool_call(McpToolCall {
                tool_name: "navigate".to_owned(),
                arguments: json!({
                    "url": "https://example.org/small",
                    "include_diff": true,
                    "max_diff_nodes": 3
                }),
                trust: TrustLevel::UserDirect,
                tab_id: None,
                actor: None,
                correlation_id: None,
            })
            .expect("bounded navigate should succeed");
        assert_eq!(nav.payload["truncated"], true);
        let total = nav.payload["total_changed_nodes"]
            .as_u64()
            .expect("total_changed_nodes should be u64");
        assert!(total > 3);
        let emitted = nav.payload["semantic_diff"]["added"]
            .as_array()
            .expect("added")
            .len()
            + nav.payload["semantic_diff"]["modified"]
                .as_array()
                .expect("modified")
                .len()
            + nav.payload["semantic_diff"]["removed"]
                .as_array()
                .expect("removed")
                .len();
        assert_eq!(emitted, 3);

        // get_semantic_diff returns cached diff with caller-specified max_diff_nodes
        let cached = orch
            .handle_tool_call(McpToolCall {
                tool_name: "get_semantic_diff".to_owned(),
                arguments: json!({ "max_diff_nodes": 5000 }),
                trust: TrustLevel::UntrustedWebContent,
                tab_id: None,
                actor: None,
                correlation_id: None,
            })
            .expect("get_semantic_diff is ReadOnly and should return cached diff");
        assert_eq!(cached.payload["truncated"], false);
        assert_eq!(cached.payload["total_changed_nodes"], total);

        // get_semantic_diff with refresh: true computes fresh diff against last_graph (now empty)
        let refreshed = orch
            .handle_tool_call(McpToolCall {
                tool_name: "get_semantic_diff".to_owned(),
                arguments: json!({ "refresh": true }),
                trust: TrustLevel::UserDirect,
                tab_id: None,
                actor: None,
                correlation_id: None,
            })
            .expect("get_semantic_diff refresh should succeed");
        assert_eq!(refreshed.payload["changed"], false);
        assert_eq!(refreshed.payload["total_changed_nodes"], 0);
        assert_eq!(refreshed.payload["truncated"], false);

        // Zero-Token Sleep blocks get_semantic_diff
        orch.trigger_human_handoff(TabId(1), HandoffReason::CaptchaDetected, "Solve CAPTCHA");
        assert_eq!(
            orch.handle_tool_call(McpToolCall {
                tool_name: "get_semantic_diff".to_owned(),
                arguments: json!({}),
                trust: TrustLevel::UserDirect,
                tab_id: None,
                actor: None,
                correlation_id: None,
            }),
            Err(AgentError::ZeroTokenSleepActive)
        );
    }

    #[test]
    fn circuit_breaker_detects_two_state_oscillation_and_reseeds_after_resume() {
        let mut orch =
            SharedStateOrchestrator::new(MockWebEngine::new(), ControlMode::AutonomousAgent);

        // Oscillating navigation A -> B -> A -> B trips breaker on the 4th call
        let nav_a = McpToolCall {
            tool_name: "navigate".to_owned(),
            arguments: json!({ "url": "https://example.org/a", "include_diff": false }),
            trust: TrustLevel::UserDirect,
            tab_id: None,
            actor: None,
            correlation_id: None,
        };
        let nav_b = McpToolCall {
            tool_name: "navigate".to_owned(),
            arguments: json!({ "url": "https://example.org/b", "include_diff": false }),
            trust: TrustLevel::UserDirect,
            tab_id: None,
            actor: None,
            correlation_id: None,
        };

        assert!(orch.handle_tool_call(nav_a.clone()).is_ok());
        assert!(orch.handle_tool_call(nav_b.clone()).is_ok());
        assert!(orch.handle_tool_call(nav_a).is_ok());
        let tripped = orch
            .handle_tool_call(nav_b)
            .expect_err("repeating A -> B -> A -> B oscillation must trip breaker");
        assert_eq!(tripped, AgentError::CircuitBreakerTripped);
        assert_eq!(
            orch.pending_elicitation().map(|req| req.reason),
            Some(HandoffReason::CircuitBreakerTripped)
        );

        // After resume_from_human, breaker is re-seeded with current graph so 3 noop_probes trip it
        orch.resume_from_human(None).expect("resume should succeed");
        let probe = McpToolCall {
            tool_name: "noop_probe".to_owned(),
            arguments: json!({}),
            trust: TrustLevel::UserDirect,
            tab_id: None,
            actor: None,
            correlation_id: None,
        };
        assert!(orch.handle_tool_call(probe.clone()).is_ok());
        assert!(orch.handle_tool_call(probe.clone()).is_ok());
        assert_eq!(
            orch.handle_tool_call(probe),
            Err(AgentError::CircuitBreakerTripped)
        );
    }

    #[test]
    fn subscribe_resource_deduplicates_by_uri_even_at_capacity() {
        let mut orch =
            SharedStateOrchestrator::new(MockWebEngine::new(), ControlMode::AutonomousAgent);

        let first = orch
            .subscribe_resource("browser://session/semantic-diff")
            .expect("first subscription should succeed");
        let dup = orch
            .subscribe_resource("browser://session/semantic-diff")
            .expect("duplicate subscription should return existing entry");
        assert_eq!(dup, first);
        assert_eq!(orch.subscriptions.len(), 1);

        // Fill up to MAX_SUBSCRIPTIONS
        for i in 1..MAX_SUBSCRIPTIONS {
            orch.subscribe_resource(&format!("browser://session/topic-{i}"))
                .expect("subscription within cap should succeed");
        }
        assert_eq!(orch.subscriptions.len(), MAX_SUBSCRIPTIONS);

        // Re-subscribing to an existing URI at capacity still succeeds via deduplication
        let dup_at_cap = orch
            .subscribe_resource("browser://session/semantic-diff")
            .expect("duplicate URI at cap should return existing subscription");
        assert_eq!(dup_at_cap, first);
        assert_eq!(orch.subscriptions.len(), MAX_SUBSCRIPTIONS);

        // A genuinely new URI beyond cap is rejected
        assert!(matches!(
            orch.subscribe_resource("browser://session/new-overflow"),
            Err(AgentError::Protocol(_))
        ));
    }

    #[test]
    fn emergency_stop_halts_agent_pauses_subscriptions_and_blocks_calls() {
        let mut orch =
            SharedStateOrchestrator::new(MockWebEngine::new(), ControlMode::AutonomousAgent);
        let sub = orch
            .subscribe_resource("browser://session/semantic-diff")
            .expect("subscription should succeed");
        assert!(!sub.paused_for_human);

        orch.emergency_stop();
        assert!(!orch.handoff().can_emit_agent_updates());
        assert_eq!(
            orch.handoff().state(),
            HandoffState::WaitingForHuman {
                reason: HandoffReason::ManualEmergencyStop,
                previous_mode: ControlMode::AutonomousAgent,
                token_emissions_suspended: true,
            }
        );
        assert!(orch.subscriptions.iter().all(|s| s.paused_for_human));
        assert_eq!(
            orch.pending_elicitation().map(|req| req.reason),
            Some(HandoffReason::ManualEmergencyStop)
        );
        assert_eq!(
            orch.subscribe_resource("browser://session/after-stop"),
            Err(AgentError::ZeroTokenSleepActive)
        );
        assert_eq!(
            orch.handle_tool_call(McpToolCall {
                tool_name: "get_semantic_diff".to_owned(),
                arguments: json!({}),
                trust: TrustLevel::UserDirect,
                tab_id: None,
                actor: None,
                correlation_id: None,
            }),
            Err(AgentError::ZeroTokenSleepActive)
        );

        // Resuming restores AutonomousAgent and unpauses subscriptions
        let resumed = orch.resume_from_human(None).expect("resume should succeed");
        assert_eq!(resumed, ControlMode::AutonomousAgent);
        assert!(orch.handoff().can_emit_agent_updates());
        assert!(orch.subscriptions.iter().all(|s| !s.paused_for_human));
        assert!(orch.pending_elicitation().is_none());
    }

    #[test]
    fn per_tab_isolation_prevents_cross_tab_merkle_root_and_diff_leakage() {
        let mut orch =
            SharedStateOrchestrator::new(MockWebEngine::new(), ControlMode::AutonomousAgent);
        orch.register_tab(TabId(2));

        let bank_resp = orch
            .handle_tool_call(
                McpToolCall {
                    tool_name: "navigate".to_owned(),
                    arguments: json!({ "url": "https://bank.example" }),
                    trust: TrustLevel::UserDirect,
                    tab_id: None,
                    actor: None,
                    correlation_id: None,
                }
                .with_tab_id(TabId(1)),
            )
            .expect("tab 1 navigate should succeed");
        let bank_root_hash = bank_resp.payload["root_hash"].as_u64().unwrap();
        assert_ne!(bank_root_hash, 0);

        let grounding_resp = orch
            .ground(
                GroundingRequest {
                    url: "https://untrusted.example".to_owned(),
                    include_set_of_mark: false,
                    viewport_width: 1280,
                    viewport_height: 720,
                    trust: TrustLevel::UserDirect,
                    tab_id: None,
                }
                .with_tab_id(TabId(2)),
            )
            .expect("tab 2 grounding should succeed");

        assert_ne!(
            grounding_resp.semantic_diff.previous_root_hash,
            bank_root_hash
        );
        assert_eq!(
            grounding_resp.semantic_diff.previous_root_hash,
            SemanticGraph::default().merkle_root_hash()
        );
        assert!(!grounding_resp.semantic_diff.added.is_empty());
        let bundle = grounding_resp
            .normalized_bundle
            .expect("grounding should populate normalized_bundle");
        assert_eq!(bundle.raw.source_uri, "https://untrusted.example");
        assert!(bundle.markdown.contains("untrusted.example"));
    }

    #[test]
    fn cross_origin_navigation_within_same_tab_resets_diff_baseline() {
        let mut orch =
            SharedStateOrchestrator::new(MockWebEngine::new(), ControlMode::AutonomousAgent);

        let bank = orch
            .handle_tool_call(McpToolCall {
                tool_name: "navigate".to_owned(),
                arguments: json!({ "url": "https://bank.example/account" }),
                trust: TrustLevel::UserDirect,
                tab_id: Some(TabId(1)),
                actor: None,
                correlation_id: None,
            })
            .expect("initial bank navigation");
        let bank_hash = bank.payload["root_hash"].as_u64().unwrap();

        // Same origin (different path) diffs against previous bank graph
        let same_origin = orch
            .ground(GroundingRequest {
                url: "https://bank.example/settings".to_owned(),
                include_set_of_mark: false,
                viewport_width: 1280,
                viewport_height: 720,
                trust: TrustLevel::UserDirect,
                tab_id: Some(TabId(1)),
            })
            .expect("same-origin grounding");
        assert_eq!(same_origin.semantic_diff.previous_root_hash, bank_hash);
        let settings_hash = same_origin.semantic_diff.current_root_hash;

        // Cross-origin by port change resets baseline to empty graph
        let diff_port = orch
            .ground(GroundingRequest {
                url: "https://bank.example:8443/settings".to_owned(),
                include_set_of_mark: false,
                viewport_width: 1280,
                viewport_height: 720,
                trust: TrustLevel::UserDirect,
                tab_id: Some(TabId(1)),
            })
            .expect("cross-port grounding");
        assert_ne!(diff_port.semantic_diff.previous_root_hash, settings_hash);
        assert_eq!(
            diff_port.semantic_diff.previous_root_hash,
            SemanticGraph::default().merkle_root_hash()
        );
        assert!(!diff_port.semantic_diff.added.is_empty());

        // Cross-origin by scheme change resets baseline to empty graph
        let port_hash = diff_port.semantic_diff.current_root_hash;
        let diff_scheme = orch
            .ground(GroundingRequest {
                url: "http://bank.example:8443/settings".to_owned(),
                include_set_of_mark: false,
                viewport_width: 1280,
                viewport_height: 720,
                trust: TrustLevel::UserDirect,
                tab_id: Some(TabId(1)),
            })
            .expect("cross-scheme grounding");
        assert_ne!(diff_scheme.semantic_diff.previous_root_hash, port_hash);
        assert_eq!(
            diff_scheme.semantic_diff.previous_root_hash,
            SemanticGraph::default().merkle_root_hash()
        );
    }

    #[test]
    fn closed_or_unknown_tab_id_is_rejected_with_tab_not_found() {
        let mut orch =
            SharedStateOrchestrator::new(MockWebEngine::new(), ControlMode::AutonomousAgent);
        orch.register_tab(TabId(2));

        // Unknown tab rejected across MCP, CDP, and grounding
        assert_eq!(
            orch.handle_tool_call(McpToolCall {
                tool_name: "noop_probe".to_owned(),
                arguments: json!({}),
                trust: TrustLevel::UserDirect,
                tab_id: Some(TabId(99)),
                actor: None,
                correlation_id: None,
            }),
            Err(AgentError::Core(CoreError::TabNotFound(TabId(99))))
        );
        assert_eq!(
            orch.dispatch_cdp(CdpCommand {
                id: 1,
                method: "Page.navigate".to_owned(),
                params: json!({ "url": "https://example.org" }),
                trust: TrustLevel::UserDirect,
                tab_id: Some(TabId(99)),
                actor: None,
                correlation_id: None,
            }),
            Err(AgentError::Core(CoreError::TabNotFound(TabId(99))))
        );
        assert_eq!(
            orch.ground(GroundingRequest {
                url: "https://example.org".to_owned(),
                include_set_of_mark: false,
                viewport_width: 1280,
                viewport_height: 720,
                trust: TrustLevel::UserDirect,
                tab_id: Some(TabId(99)),
            }),
            Err(AgentError::Core(CoreError::TabNotFound(TabId(99))))
        );

        // Close Tab 2 and verify subsequent calls are rejected
        orch.close_tab(TabId(2)).expect("tab 2 should close");
        assert_eq!(
            orch.close_tab(TabId(2)),
            Err(AgentError::Core(CoreError::TabNotFound(TabId(2))))
        );
        assert_eq!(
            orch.handle_tool_call(McpToolCall {
                tool_name: "noop_probe".to_owned(),
                arguments: json!({}),
                trust: TrustLevel::UserDirect,
                tab_id: Some(TabId(2)),
                actor: None,
                correlation_id: None,
            }),
            Err(AgentError::Core(CoreError::TabNotFound(TabId(2))))
        );
    }

    #[test]
    fn circuit_breaker_on_tab_two_emits_elicitation_with_tab_two_id() {
        let mut orch =
            SharedStateOrchestrator::new(MockWebEngine::new(), ControlMode::AutonomousAgent);
        orch.register_tab(TabId(2));

        let probe_tab2 = McpToolCall {
            tool_name: "noop_probe".to_owned(),
            arguments: json!({}),
            trust: TrustLevel::UserDirect,
            tab_id: Some(TabId(2)),
            actor: None,
            correlation_id: None,
        };
        assert!(orch.handle_tool_call(probe_tab2.clone()).is_ok());
        assert!(orch.handle_tool_call(probe_tab2.clone()).is_ok());
        let tripped = orch
            .handle_tool_call(probe_tab2)
            .expect_err("3rd consecutive probe on Tab 2 must trip breaker");
        assert_eq!(tripped, AgentError::CircuitBreakerTripped);

        let elicitation = orch
            .pending_elicitation()
            .expect("elicitation should be recorded");
        assert_eq!(elicitation.tab_id, TabId(2));
        assert_eq!(elicitation.reason, HandoffReason::CircuitBreakerTripped);
    }

    #[test]
    fn extract_origin_normalizes_scheme_host_and_default_ports() {
        assert_eq!(
            extract_origin("https://Bank.Example:443/a"),
            "https://bank.example"
        );
        assert_eq!(
            extract_origin("https://bank.example:8443/a"),
            "https://bank.example:8443"
        );
        assert_eq!(
            extract_origin("http://example.org:80/x"),
            "http://example.org"
        );
        assert_eq!(
            extract_origin("http://example.org:8080/x"),
            "http://example.org:8080"
        );
        assert_eq!(
            extract_origin("https://[2001:db8::1]:443/path"),
            "https://[2001:db8::1]"
        );
        assert_eq!(
            extract_origin("https://[2001:db8::1]:8443/path"),
            "https://[2001:db8::1]:8443"
        );
        assert_eq!(extract_origin("about:blank"), "about:blank");
    }

    #[test]
    fn orchestrator_exposes_drm_diagnostics_in_accessor_mcp_navigate_and_grounding() {
        use web_engine::{
            CompatibilityDiagnostic, CompatibilitySeverity, PureRustWebEngine, WebFeatureCategory,
        };

        // 1. PureRustWebEngine populated with Widevine EME markup exposes DRM diagnostics via diagnostics().
        let mut pure_engine = PureRustWebEngine::new();
        pure_engine.load_html(
            "https://stream.example/watch",
            r#"<html><head><script>navigator.requestMediaKeySystemAccess("com.widevine.alpha", []);</script></head><body><main>Video</main></body></html>"#,
        );
        let pure_orch = SharedStateOrchestrator::new(pure_engine, ControlMode::AutonomousAgent);
        let pure_diags = pure_orch.diagnostics();
        assert!(pure_diags.iter().any(|d| {
            d.category == WebFeatureCategory::ProprietaryDrm
                && d.severity == CompatibilitySeverity::Unsupported
                && d.feature == "com.widevine.alpha"
        }));

        // 2. MockWebEngine with a DRM diagnostic surfaces it in diagnostics(), MCP navigate (both diff modes), and ground().
        let mut mock = MockWebEngine::new();
        mock.push_diagnostic(CompatibilityDiagnostic {
            category: WebFeatureCategory::ProprietaryDrm,
            severity: CompatibilitySeverity::Unsupported,
            feature: "com.widevine.alpha".to_owned(),
            message: "Proprietary Widevine DRM key system is unsupported.".to_owned(),
        });
        let mut orch = SharedStateOrchestrator::new(mock, ControlMode::AutonomousAgent);
        assert_eq!(orch.diagnostics().len(), 1);

        // MCP navigate with include_diff = true
        let nav_with_diff = orch
            .handle_tool_call(McpToolCall {
                tool_name: "navigate".to_owned(),
                arguments: json!({ "url": "https://stream.example/video-1", "include_diff": true }),
                trust: TrustLevel::UserDirect,
                tab_id: None,
                actor: None,
                correlation_id: None,
            })
            .expect("navigate with diff should succeed");
        let diags_with_diff: Vec<CompatibilityDiagnostic> =
            serde_json::from_value(nav_with_diff.payload["compatibility_diagnostics"].clone())
                .expect("compatibility_diagnostics should deserialize");
        assert_eq!(diags_with_diff.len(), 1);
        assert_eq!(
            diags_with_diff[0].category,
            WebFeatureCategory::ProprietaryDrm
        );
        assert_eq!(diags_with_diff[0].feature, "com.widevine.alpha");

        // MCP navigate with include_diff = false
        let nav_no_diff = orch
            .handle_tool_call(McpToolCall {
                tool_name: "navigate".to_owned(),
                arguments: json!({ "url": "https://stream.example/video-2", "include_diff": false }),
                trust: TrustLevel::UserDirect,
                tab_id: None,
                actor: None,
                correlation_id: None,
            })
            .expect("navigate without diff should succeed");
        let diags_no_diff: Vec<CompatibilityDiagnostic> =
            serde_json::from_value(nav_no_diff.payload["compatibility_diagnostics"].clone())
                .expect("compatibility_diagnostics should deserialize when include_diff is false");
        assert_eq!(diags_no_diff.len(), 1);
        assert_eq!(diags_no_diff[0].feature, "com.widevine.alpha");

        // GroundingEndpoint::ground populates GroundingResponse::compatibility_diagnostics
        let grounded = orch
            .ground(GroundingRequest {
                url: "https://stream.example/video-3".to_owned(),
                include_set_of_mark: false,
                viewport_width: 1280,
                viewport_height: 720,
                trust: TrustLevel::UserDirect,
                tab_id: None,
            })
            .expect("grounding should succeed");
        assert_eq!(grounded.compatibility_diagnostics.len(), 1);
        assert_eq!(
            grounded.compatibility_diagnostics[0].category,
            WebFeatureCategory::ProprietaryDrm
        );

        // 3. Clean page without DRM emits empty compatibility_diagnostics.
        let mut clean_orch =
            SharedStateOrchestrator::new(MockWebEngine::new(), ControlMode::AutonomousAgent);
        assert!(clean_orch.diagnostics().is_empty());
        let clean_nav = clean_orch
            .handle_tool_call(McpToolCall::navigate(
                "https://docs.example/plain",
                TrustLevel::UserDirect,
            ))
            .expect("clean navigate should succeed");
        assert_eq!(clean_nav.payload["compatibility_diagnostics"], json!([]));
        let clean_ground = clean_orch
            .ground(GroundingRequest {
                url: "https://docs.example/plain-2".to_owned(),
                include_set_of_mark: false,
                viewport_width: 1280,
                viewport_height: 720,
                trust: TrustLevel::UserDirect,
                tab_id: None,
            })
            .expect("clean grounding should succeed");
        assert!(clean_ground.compatibility_diagnostics.is_empty());
    }

    #[test]
    fn circuit_breaker_trips_despite_ticking_volatile_nodes_and_resets_on_semantic_mutation() {
        use web_engine::{AriaRole, DomMutation, NodeId, SemanticNode};

        let mut mock = MockWebEngine::new();
        mock.navigate("https://clock.example.org/app")
            .expect("nav should succeed");

        // Add a ticking timer node, a polite live region, and a volatile attribute on the button.
        let mut graph = mock.extract_semantic_graph();
        let mut root = graph.nodes[&NodeId(1)].clone();
        root.children.push(NodeId(3));
        root.children.push(NodeId(4));
        graph.upsert_node(root);

        let mut timer = SemanticNode::new(NodeId(3), AriaRole::Generic, "12:00:00");
        timer
            .attributes
            .insert("role".to_owned(), "timer".to_owned());
        graph.upsert_node(timer);

        let mut polite = SemanticNode::new(NodeId(4), AriaRole::Generic, "Active users: 10");
        polite
            .attributes
            .insert("aria-live".to_owned(), "polite".to_owned());
        graph.upsert_node(polite);
        graph.rebuild_hash_cache();
        mock.set_graph(graph);

        let mut orch = SharedStateOrchestrator::new(mock, ControlMode::AutonomousAgent);
        let probe = McpToolCall {
            tool_name: "noop_probe".to_owned(),
            arguments: json!({}),
            trust: TrustLevel::UserDirect,
            tab_id: None,
            actor: None,
            correlation_id: None,
        };

        // Tick 1: volatile timer + style + nonce + polite live region update (no semantic mutation).
        let _ = orch.engine.apply_mutations(vec![
            DomMutation::SetText {
                node_id: NodeId(3),
                text: "12:00:01".to_owned(),
            },
            DomMutation::SetText {
                node_id: NodeId(4),
                text: "Active users: 11".to_owned(),
            },
            DomMutation::SetAttribute {
                node_id: NodeId(2),
                name: "style".to_owned(),
                value: Some("opacity: 0.9".to_owned()),
            },
            DomMutation::SetAttribute {
                node_id: NodeId(2),
                name: "nonce".to_owned(),
                value: Some("nonce-1".to_owned()),
            },
        ]);
        assert!(orch.handle_tool_call(probe.clone()).is_ok());

        // Tick 2: volatile nodes tick again -> still same stability_root_hash (2 repeats).
        let _ = orch.engine.apply_mutations(vec![
            DomMutation::SetText {
                node_id: NodeId(3),
                text: "12:00:02".to_owned(),
            },
            DomMutation::SetAttribute {
                node_id: NodeId(2),
                name: "data-timestamp".to_owned(),
                value: Some("1700000002".to_owned()),
            },
        ]);
        assert!(orch.handle_tool_call(probe.clone()).is_ok());

        // Tick 3: volatile nodes tick again -> 3rd identical stability_root_hash trips breaker!
        let _ = orch.engine.apply_mutations(vec![
            DomMutation::SetText {
                node_id: NodeId(3),
                text: "12:00:03".to_owned(),
            },
            DomMutation::SetAttribute {
                node_id: NodeId(2),
                name: "data-request-id".to_owned(),
                value: Some("req-3".to_owned()),
            },
        ]);
        let tripped = orch
            .handle_tool_call(probe.clone())
            .expect_err("3rd action with only volatile updates must trip circuit breaker");
        assert_eq!(tripped, AgentError::CircuitBreakerTripped);
        assert_eq!(
            orch.pending_elicitation().map(|e| e.reason),
            Some(HandoffReason::CircuitBreakerTripped)
        );
        assert!(!orch.handoff().can_emit_agent_updates());

        // Resume from human and verify a real DomMutation resets the repeat counter.
        orch.resume_from_human(None).expect("resume should succeed");
        assert!(orch.handle_tool_call(probe.clone()).is_ok()); // 1 repeat
        assert!(orch.handle_tool_call(probe.clone()).is_ok()); // 2 repeats

        // Real semantic mutation resets the circuit breaker streak!
        let _ = orch.engine.apply_mutations(vec![DomMutation::SetText {
            node_id: NodeId(2),
            text: "Submitted!".to_owned(),
        }]);
        assert!(
            orch.handle_tool_call(probe.clone()).is_ok(),
            "real semantic DomMutation must reset the 3-action circuit breaker"
        );
        assert!(orch.pending_elicitation().is_none());
    }

    #[test]
    fn rights_policy_gate_blocks_robots_and_tdmrep_across_mcp_cdp_and_grounding() {
        use std::sync::Arc;

        use browser_core::{DEFAULT_RIGHTS_USER_AGENT, OfflineRightsFetcher, OriginRightsBundle};

        let fetcher = OfflineRightsFetcher::new()
            .with_origin(
                "https://blocked.example",
                OriginRightsBundle {
                    robots_txt: Some("User-agent: *\nDisallow: /private/\nAllow: /public/\n".to_owned()),
                    tdmrep_json: Some(
                        r#"[{"location":"/tdm-reserved/","tdm-reservation":1,"tdm-policy":"https://blocked.example/policy"}]"#
                            .to_owned(),
                    ),
                },
            );

        for mode in [
            ControlMode::AutonomousAgent,
            ControlMode::HeadlessGrounding,
            ControlMode::Collaborative,
        ] {
            let evaluator =
                RightsPolicyEvaluator::new(DEFAULT_RIGHTS_USER_AGENT, Arc::new(fetcher.clone()));
            let mut orch = SharedStateOrchestrator::new(MockWebEngine::new(), mode)
                .with_rights_evaluator(evaluator);
            let initial_url = orch.engine.current_url().to_owned();

            // 1. Disallowed robots.txt path blocked across MCP, CDP, and Grounding.
            let mcp_robots_err = orch
                .handle_tool_call(McpToolCall::navigate(
                    "https://blocked.example/private/secret",
                    TrustLevel::UserDirect,
                ))
                .expect_err("MCP navigate must block robots.txt-disallowed path");
            assert!(
                matches!(mcp_robots_err, AgentError::RightsOptOutBlocked { .. }),
                "expected RightsOptOutBlocked for MCP robots.txt in {mode:?}, got {mcp_robots_err:?}"
            );

            let cdp_robots_err = orch
                .dispatch_cdp(CdpCommand {
                    id: 10,
                    method: "Page.navigate".to_owned(),
                    params: json!({ "url": "https://blocked.example/private/secret" }),
                    trust: TrustLevel::UserDirect,
                    tab_id: None,
                    actor: None,
                    correlation_id: None,
                })
                .expect_err("CDP Page.navigate must block robots.txt-disallowed path");
            assert!(
                matches!(cdp_robots_err, AgentError::RightsOptOutBlocked { .. }),
                "expected RightsOptOutBlocked for CDP robots.txt in {mode:?}, got {cdp_robots_err:?}"
            );

            let ground_robots_err = orch
                .ground(GroundingRequest {
                    url: "https://blocked.example/private/secret".to_owned(),
                    include_set_of_mark: false,
                    viewport_width: 1280,
                    viewport_height: 720,
                    trust: TrustLevel::UserDirect,
                    tab_id: None,
                })
                .expect_err("GroundingEndpoint::ground must block robots.txt-disallowed path");
            assert!(
                matches!(ground_robots_err, AgentError::RightsOptOutBlocked { .. }),
                "expected RightsOptOutBlocked for ground robots.txt in {mode:?}, got {ground_robots_err:?}"
            );

            // 2. TDM-reserved path blocked across MCP, CDP, and Grounding.
            let mcp_tdm_err = orch
                .handle_tool_call(McpToolCall::navigate(
                    "https://blocked.example/tdm-reserved/article",
                    TrustLevel::UserDirect,
                ))
                .expect_err("MCP navigate must block tdmrep.json-reserved path");
            assert!(matches!(
                mcp_tdm_err,
                AgentError::RightsOptOutBlocked { .. }
            ));

            let cdp_tdm_err = orch
                .dispatch_cdp(CdpCommand {
                    id: 11,
                    method: "Page.navigate".to_owned(),
                    params: json!({ "url": "https://blocked.example/tdm-reserved/article" }),
                    trust: TrustLevel::UserDirect,
                    tab_id: None,
                    actor: None,
                    correlation_id: None,
                })
                .expect_err("CDP Page.navigate must block tdmrep.json-reserved path");
            assert!(matches!(
                cdp_tdm_err,
                AgentError::RightsOptOutBlocked { .. }
            ));

            let ground_tdm_err = orch
                .ground(GroundingRequest {
                    url: "https://blocked.example/tdm-reserved/article".to_owned(),
                    include_set_of_mark: false,
                    viewport_width: 1280,
                    viewport_height: 720,
                    trust: TrustLevel::UserDirect,
                    tab_id: None,
                })
                .expect_err("GroundingEndpoint::ground must block tdmrep.json-reserved path");
            assert!(matches!(
                ground_tdm_err,
                AgentError::RightsOptOutBlocked { .. }
            ));

            // Engine never navigated to any blocked URL.
            assert_eq!(orch.engine.current_url(), initial_url);

            // 3. Permitted path succeeds across MCP, CDP, and Grounding.
            let mcp_ok = orch
                .handle_tool_call(McpToolCall::navigate(
                    "https://blocked.example/public/docs",
                    TrustLevel::UserDirect,
                ))
                .expect("permitted path must succeed via MCP");
            assert!(mcp_ok.success);

            let cdp_ok = orch
                .dispatch_cdp(CdpCommand {
                    id: 12,
                    method: "Page.navigate".to_owned(),
                    params: json!({ "url": "https://blocked.example/public/api" }),
                    trust: TrustLevel::UserDirect,
                    tab_id: None,
                    actor: None,
                    correlation_id: None,
                })
                .expect("permitted path must succeed via CDP");
            assert_eq!(cdp_ok.result["url"], "https://blocked.example/public/api");

            let ground_ok = orch
                .ground(GroundingRequest {
                    url: "https://blocked.example/public/guide".to_owned(),
                    include_set_of_mark: false,
                    viewport_width: 1280,
                    viewport_height: 720,
                    trust: TrustLevel::UserDirect,
                    tab_id: None,
                })
                .expect("permitted path must succeed via GroundingEndpoint");
            assert_eq!(ground_ok.url, "https://blocked.example/public/guide");
        }
    }

    #[test]
    fn grounding_blocks_when_normalized_bundle_carries_noai_or_tdm_reservation() {
        use file_normalizer::{MediaManifestEntry, NormalizedBundle, NormalizerError};

        struct RightsInjectingNormalizer {
            rights: RightsMetadata,
        }

        impl DocumentNormalizer for RightsInjectingNormalizer {
            fn supports_mime(&self, mime_type: &str) -> bool {
                PlainTextNormalizer.supports_mime(mime_type)
            }

            fn normalize(
                &self,
                input: &NormalizationInput,
            ) -> Result<NormalizedBundle, NormalizerError> {
                let mut bundle = PlainTextNormalizer.normalize(input)?;
                bundle.images.push(MediaManifestEntry {
                    uri: "https://example.org/hero.png".to_owned(),
                    alt_text: Some("Hero".to_owned()),
                    mime_type: "image/png".to_owned(),
                });
                bundle.rights_metadata = Some(self.rights.clone());
                Ok(bundle)
            }
        }

        // 1. `noai` blocks GroundingResponse fail-closed.
        let mut noai_meta = RightsMetadata::default();
        noai_meta.apply_meta_tag("robots", "noai", browser_core::DEFAULT_RIGHTS_USER_AGENT);
        let mut orch =
            SharedStateOrchestrator::new(MockWebEngine::new(), ControlMode::HeadlessGrounding)
                .with_normalizer(RightsInjectingNormalizer { rights: noai_meta });
        let err = orch
            .ground(GroundingRequest {
                url: "https://publisher.example/noai-article".to_owned(),
                include_set_of_mark: false,
                viewport_width: 1280,
                viewport_height: 720,
                trust: TrustLevel::UserDirect,
                tab_id: None,
            })
            .expect_err("bundle with noai rights_metadata must fail closed");
        assert!(
            matches!(err, AgentError::RightsOptOutBlocked { ref reason } if reason.contains("noai")),
            "expected RightsOptOutBlocked mentioning noai, got {err:?}"
        );

        // 2. `tdm-reservation=1` blocks GroundingResponse fail-closed.
        let mut tdm_meta = RightsMetadata::default();
        tdm_meta.apply_meta_tag(
            "tdm-reservation",
            "1",
            browser_core::DEFAULT_RIGHTS_USER_AGENT,
        );
        let mut orch =
            SharedStateOrchestrator::new(MockWebEngine::new(), ControlMode::HeadlessGrounding)
                .with_normalizer(RightsInjectingNormalizer { rights: tdm_meta });
        let err = orch
            .ground(GroundingRequest {
                url: "https://publisher.example/tdm-article".to_owned(),
                include_set_of_mark: false,
                viewport_width: 1280,
                viewport_height: 720,
                trust: TrustLevel::UserDirect,
                tab_id: None,
            })
            .expect_err("bundle with tdm-reservation=1 rights_metadata must fail closed");
        assert!(
            matches!(err, AgentError::RightsOptOutBlocked { ref reason } if reason.contains("tdm-reservation=1")),
            "expected RightsOptOutBlocked mentioning tdm-reservation=1, got {err:?}"
        );

        // 3. `noimageai` permits text grounding but redacts bundle images.
        let mut noimageai_meta = RightsMetadata::default();
        noimageai_meta.apply_meta_tag(
            "robots",
            "noimageai",
            browser_core::DEFAULT_RIGHTS_USER_AGENT,
        );
        let mut orch =
            SharedStateOrchestrator::new(MockWebEngine::new(), ControlMode::HeadlessGrounding)
                .with_normalizer(RightsInjectingNormalizer {
                    rights: noimageai_meta,
                });
        let resp = orch
            .ground(GroundingRequest {
                url: "https://publisher.example/gallery".to_owned(),
                include_set_of_mark: false,
                viewport_width: 1280,
                viewport_height: 720,
                trust: TrustLevel::UserDirect,
                tab_id: None,
            })
            .expect("noimageai should allow textual grounding");
        let bundle = resp
            .normalized_bundle
            .expect("normalized_bundle should be present");
        assert!(
            bundle.images.is_empty(),
            "noimageai must redact normalized_bundle images"
        );
    }

    #[test]
    fn human_gui_mode_is_never_blocked_by_robots_or_tdm_opt_outs() {
        use std::sync::Arc;

        use browser_core::{DEFAULT_RIGHTS_USER_AGENT, OfflineRightsFetcher, OriginRightsBundle};

        let fetcher = OfflineRightsFetcher::new().with_origin(
            "https://publisher.example",
            OriginRightsBundle {
                robots_txt: Some("User-agent: *\nDisallow: /\n".to_owned()),
                tdmrep_json: Some(r#"[{"location":"/","tdm-reservation":1}]"#.to_owned()),
            },
        );
        let evaluator = RightsPolicyEvaluator::new(DEFAULT_RIGHTS_USER_AGENT, Arc::new(fetcher));
        let mut orch = SharedStateOrchestrator::new(MockWebEngine::new(), ControlMode::HumanGui);
        orch.set_rights_evaluator(evaluator);

        let mut noai_meta = RightsMetadata::default();
        noai_meta.apply_meta_tag("robots", "noai", DEFAULT_RIGHTS_USER_AGENT);
        assert_eq!(
            orch.evaluate_rights_for_url("https://publisher.example/article", Some(&noai_meta)),
            RightsDecision::Allow
        );

        let landed = orch
            .navigate_human("https://publisher.example/article", None)
            .expect(
                "interactive HumanGui navigation must not be blocked by robots.txt/tdmrep.json",
            );
        assert_eq!(landed, "https://publisher.example/article");
        assert_eq!(
            orch.engine.current_url(),
            "https://publisher.example/article"
        );

        // Switching to AutonomousAgent and attempting automated grounding of the same URL blocks.
        orch.switch_control_mode(ControlMode::AutonomousAgent);
        let err = orch
            .ground(GroundingRequest {
                url: "https://publisher.example/article".to_owned(),
                include_set_of_mark: false,
                viewport_width: 1280,
                viewport_height: 720,
                trust: TrustLevel::UserDirect,
                tab_id: None,
            })
            .expect_err("automated grounding must still block opted-out URL after HumanGui browse");
        assert!(matches!(err, AgentError::RightsOptOutBlocked { .. }));
    }

    #[test]
    fn byok_tool_classifications_and_default_vault_config() {
        assert_eq!(
            classify_mcp_tool("list_byok_providers"),
            ActionSensitivity::ReadOnly
        );
        assert_eq!(
            classify_mcp_tool("request_byok_credential"),
            ActionSensitivity::CredentialAccess
        );
        assert_eq!(
            classify_mcp_tool("use_byok_key"),
            ActionSensitivity::CredentialAccess
        );

        let orch = SharedStateOrchestrator::new(MockWebEngine::new(), ControlMode::AutonomousAgent);
        assert!(orch.vault_config().is_empty());
    }
}
