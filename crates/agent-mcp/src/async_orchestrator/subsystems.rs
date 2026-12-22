use std::sync::Arc;

use browser_core::{
    ActorIdentity, AgentConfig, AgentDisclosure, AuditEventKind, AuditOutcome, AuditRecord,
    AuditSink, BrowserActionLogStore, ByokProviderRef, ControlMode, CoreError, DeviceFormFactor,
    HandoffResolution, HandoffState, InMemoryHookBus, InMemorySkillRegistry, LifecycleHook,
    LlmProviderId, NavigationPolicy, PreAuthorizationStore, RightsDecision, RightsMetadata,
    RightsPolicyEvaluator, SandboxExecutionPolicy, SkillManifest, SkillRegistry,
    StoragePartitionId, TabId, TaintFirewall, TerminalBackend, TerminalCommandRequest,
    TerminalCommandResult, TrustLevel, VaultConfig, WasiSandbox, redact_sensitive_text,
};
use file_normalizer::DocumentNormalizer;
use web_engine::{AsyncWebEngineBackend, CompatibilityDiagnostic, WebEngineFactory};

use crate::governance_core::{
    GateOutcome, GovernanceCore, RollbackTarget, audit_outcome_for_error,
};
#[cfg(doc)]
use crate::handoff_gate::HandoffGateEvent;
use crate::handoff_gate::{BoxFuture, HandoffWaitGate};
use crate::multi_agent_bridge::{HumanInspectionPolicy, MultiAgentBridge};
use crate::protocol::{AgentError, McpElicitationRequest};
#[cfg(doc)]
use crate::rollback::ActionRollbackJournal;
use crate::rollback::{
    ActionCheckpoint, ActionCheckpointId, ActionCheckpointSummary, RollbackNotice, RollbackReceipt,
};
use crate::session_handoff::SessionHandoffWorkspace;

use super::{AsyncSharedStateOrchestrator, AsyncTabSession};

impl<F: WebEngineFactory> AsyncSharedStateOrchestrator<F> {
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
    pub fn pre_authorization_store(&self) -> &PreAuthorizationStore {
        self.services.pre_auth_store.as_ref()
    }

    /// Configures the bounded per-tab ring capacity of each tab's [`ActionRollbackJournal`].
    #[must_use]
    pub const fn with_rollback_capacity(mut self, max_checkpoints_per_tab: usize) -> Self {
        self.rollback_capacity_per_tab = if max_checkpoints_per_tab == 0 {
            1
        } else {
            max_checkpoints_per_tab
        };
        self
    }

    /// Sets the initial [`ControlMode`] assigned to newly registered tabs.
    #[must_use]
    pub const fn with_initial_mode(mut self, mode: ControlMode) -> Self {
        self.initial_mode = mode;
        self
    }

    /// Overrides the configured non-pausable compliance [`AuditSink`].
    #[must_use]
    pub fn with_audit_sink<S: AuditSink + 'static>(mut self, sink: S) -> Self {
        self.services.set_audit_sink(sink);
        self
    }

    /// Overrides the configured non-pausable compliance [`AuditSink`] with a shared `Arc` handle,
    /// keeping the internal [`MultiAgentBridge`] synchronized.
    #[must_use]
    pub fn with_audit_sink_arc(mut self, sink: Arc<dyn AuditSink>) -> Self {
        self.services.set_audit_sink_arc(sink);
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

    /// Overrides the configured non-secret BYOK [`VaultConfig`] metadata.
    #[must_use]
    pub fn with_vault_config(self, vault_config: VaultConfig) -> Self {
        self.set_vault_config(vault_config);
        self
    }

    /// Replaces the configured non-secret BYOK [`VaultConfig`] metadata at runtime.
    pub fn set_vault_config(&self, vault_config: VaultConfig) {
        self.write_core().vault_config = vault_config;
    }

    /// Overrides the configured [`TaintFirewall`].
    #[must_use]
    pub fn with_taint_firewall<T: TaintFirewall + 'static>(self, firewall: T) -> Self {
        self.set_taint_firewall(firewall);
        self
    }

    /// Replaces the configured [`TaintFirewall`] at runtime.
    pub fn set_taint_firewall<T: TaintFirewall + 'static>(&self, firewall: T) {
        self.write_core().taint_firewall = Arc::new(firewall);
    }

    /// Overrides the configured [`NavigationPolicy`].
    #[must_use]
    pub fn with_navigation_policy(self, policy: NavigationPolicy) -> Self {
        self.write_core().navigation_policy = policy;
        self
    }

    /// Overrides the configured [`RightsPolicyEvaluator`] used to enforce `robots.txt`,
    /// `tdmrep.json`, and page-level rights/TDM opt-outs.
    #[must_use]
    pub fn with_rights_evaluator(self, evaluator: RightsPolicyEvaluator) -> Self {
        self.set_rights_evaluator(evaluator);
        self
    }

    /// Replaces the configured [`RightsPolicyEvaluator`] at runtime.
    pub fn set_rights_evaluator(&self, evaluator: RightsPolicyEvaluator) {
        self.write_core().rights_evaluator = Arc::new(evaluator);
    }

    /// Overrides the configured [`DocumentNormalizer`] used during headless grounding.
    #[must_use]
    pub fn with_normalizer<N: DocumentNormalizer + 'static>(self, normalizer: N) -> Self {
        self.write_core().set_normalizer_arc(Arc::new(normalizer));
        self
    }

    /// Replaces the configured [`DocumentNormalizer`] at runtime with a boxed trait object.
    pub fn set_normalizer_boxed(&self, normalizer: Box<dyn DocumentNormalizer>) {
        self.write_core().set_normalizer_arc(Arc::from(normalizer));
    }

    /// Returns a cloned `Arc` handle to the configured [`DocumentNormalizer`].
    #[must_use]
    pub fn normalizer(&self) -> Arc<dyn DocumentNormalizer> {
        Arc::clone(&self.read_core().normalizer)
    }

    /// Overrides the configured lifecycle [`InMemoryHookBus`] (builder pattern).
    #[must_use]
    pub fn with_hook_bus(self, hook_bus: InMemoryHookBus) -> Self {
        self.write_core().hook_bus = hook_bus;
        self
    }

    /// Registers a [`LifecycleHook`] on the shared `GovernanceCore::hook_bus`.
    pub fn register_hook<H: LifecycleHook + 'static>(&self, hook: H) {
        self.read_core().hook_bus.register(hook);
    }

    /// Overrides the configured [`InMemorySkillRegistry`] (builder pattern).
    #[must_use]
    pub fn with_skill_registry(self, skill_registry: InMemorySkillRegistry) -> Self {
        self.write_core().skill_registry = skill_registry;
        self
    }

    /// Enables or disables agent skill discovery (`list_skills` / `get_skill`) on this
    /// orchestrator (builder pattern).
    #[must_use]
    pub fn with_skills_enabled(self, enabled: bool) -> Self {
        self.write_core().skills_enabled = enabled;
        self
    }

    /// Parses and registers a Markdown `SKILL.md` document in the orchestrator's
    /// [`InMemorySkillRegistry`], enforcing fail-closed [`TrustLevel`] provenance checks.
    ///
    /// # Errors
    /// - Returns [`AgentError::TaintDenied`] if `trust == TrustLevel::UntrustedWebContent`.
    /// - Returns [`AgentError::Core`] if the skill markdown fails frontmatter validation or
    ///   exceeds size limits.
    pub fn register_skill_markdown(
        &self,
        markdown: &str,
        trust: TrustLevel,
    ) -> Result<SkillManifest, AgentError> {
        let mut core = self.write_core();
        core.skill_registry
            .register_markdown(markdown, trust)
            .map_err(AgentError::Core)
    }

    /// Configures the active [`DeviceFormFactor`] used to evaluate WASI and desktop terminal
    /// sandbox boundaries (defaults to [`DeviceFormFactor::Desktop`]).
    #[must_use]
    pub fn with_device_form_factor(self, form_factor: DeviceFormFactor) -> Self {
        self.set_device_form_factor(form_factor);
        self
    }

    /// Updates the active [`DeviceFormFactor`] on this orchestrator.
    pub fn set_device_form_factor(&self, form_factor: DeviceFormFactor) {
        self.write_core().set_device_form_factor(form_factor);
    }

    /// Returns the configured [`DeviceFormFactor`].
    #[must_use]
    pub fn device_form_factor(&self) -> DeviceFormFactor {
        self.read_core().device_form_factor
    }

    /// Overrides the configured [`SandboxExecutionPolicy`].
    #[must_use]
    pub fn with_sandbox_policy(self, policy: SandboxExecutionPolicy) -> Self {
        self.set_sandbox_policy(policy);
        self
    }

    /// Replaces the configured [`SandboxExecutionPolicy`].
    pub fn set_sandbox_policy(&self, policy: SandboxExecutionPolicy) {
        self.write_core().set_sandbox_policy(policy);
    }

    /// Returns a snapshot of the configured [`SandboxExecutionPolicy`].
    #[must_use]
    pub fn sandbox_policy(&self) -> SandboxExecutionPolicy {
        self.read_core().sandbox_policy
    }

    /// Overrides the configured [`WasiSandbox`] implementation.
    #[must_use]
    pub fn with_wasi_sandbox<W: WasiSandbox + 'static>(self, sandbox: W) -> Self {
        self.set_wasi_sandbox(sandbox);
        self
    }

    /// Replaces the configured [`WasiSandbox`] implementation.
    pub fn set_wasi_sandbox<W: WasiSandbox + 'static>(&self, sandbox: W) {
        self.write_core().set_wasi_sandbox(sandbox);
    }

    /// Replaces the configured [`WasiSandbox`] implementation at runtime with a boxed trait
    /// object. Subsequent calls to [`Self::set_device_form_factor`] or
    /// [`Self::set_sandbox_policy`] preserve this custom sandbox instead of resetting it to
    /// defaults.
    pub fn set_wasi_sandbox_boxed(&self, sandbox: Box<dyn WasiSandbox>) {
        self.write_core().set_wasi_sandbox_arc(Arc::from(sandbox));
    }

    /// Returns a cloned `Arc` handle to the configured [`WasiSandbox`].
    #[must_use]
    pub fn wasi_sandbox(&self) -> Arc<dyn WasiSandbox> {
        Arc::clone(&self.read_core().wasi_sandbox)
    }

    /// Overrides the configured desktop [`TerminalBackend`] implementation (defaults to
    /// [`browser_core::DisabledTerminalBackend`]).
    #[must_use]
    pub fn with_terminal_backend<T: TerminalBackend + 'static>(self, backend: T) -> Self {
        self.set_terminal_backend(backend);
        self
    }

    /// Replaces the configured desktop [`TerminalBackend`] implementation.
    pub fn set_terminal_backend<T: TerminalBackend + 'static>(&self, backend: T) {
        self.write_core().set_terminal_backend(backend);
    }

    /// Replaces the configured desktop [`TerminalBackend`] implementation at runtime with a
    /// boxed trait object.
    pub fn set_terminal_backend_boxed(&self, backend: Box<dyn TerminalBackend>) {
        self.write_core()
            .set_terminal_backend_arc(Arc::from(backend));
    }

    /// Returns a cloned `Arc` handle to the configured [`TerminalBackend`].
    #[must_use]
    pub fn terminal_backend(&self) -> Arc<dyn TerminalBackend> {
        Arc::clone(&self.read_core().terminal_backend)
    }

    /// Returns the explicit [`AgentDisclosure`] metadata for the active tab (if any), returning
    /// `None` when the active tab is in [`ControlMode::HumanGui`] or paused in
    /// [`HandoffState::WaitingForHuman`].
    #[must_use]
    pub fn active_agent_disclosure(&self) -> Option<AgentDisclosure> {
        let state = {
            let reg = self.read_registry();
            reg.active_tab_id
                .and_then(|id| reg.tabs.get(&id).cloned())
                .map_or(
                    HandoffState::Active {
                        mode: self.initial_mode,
                    },
                    |session| session.handoff_state(),
                )
        };
        GovernanceCore::agent_disclosure_for_state(state)
    }

    /// Returns structured web platform compatibility diagnostics reported by the active tab's
    /// engine, or an empty vector if no tab is registered.
    pub fn diagnostics(&self) -> BoxFuture<'_, Vec<CompatibilityDiagnostic>> {
        let engine = {
            let reg = self.read_registry();
            reg.active_tab_id
                .and_then(|id| reg.tabs.get(&id).map(|s| s.engine()))
        };
        Box::pin(async move {
            match engine {
                Some(engine) => engine.diagnostics().await,
                None => Vec::new(),
            }
        })
    }

    /// Evaluates the configured [`RightsPolicyEvaluator`] for `url` and optional page-level
    /// [`RightsMetadata`] under the active tab's [`ControlMode`] (falling back to
    /// `initial_mode` if no tabs are registered).
    ///
    /// Interactive [`ControlMode::HumanGui`] is never blocked by crawler or TDM opt-outs.
    #[must_use]
    pub fn evaluate_rights_for_url(
        &self,
        url: &str,
        page_metadata: Option<&RightsMetadata>,
    ) -> RightsDecision {
        let mode = self.active_control_mode();
        self.read_core()
            .evaluate_rights_for_url(url, mode, page_metadata)
    }

    /// Evaluates BYOK vault access for `provider` under `trust` and `actor` without exposing
    /// raw secret bytes, recording an immutable compliance audit entry.
    ///
    /// # Errors
    /// - Returns [`AgentError::TaintDenied`] if the taint firewall denies credential access.
    /// - Returns [`AgentError::HumanApprovalRequired`] if human approval is required (and
    ///   triggers handoff on the active tab when one is registered).
    /// - Returns [`AgentError::Protocol`] or [`AgentError::Core`] if the provider is not
    ///   configured or fails validation.
    pub fn evaluate_vault_access(
        &self,
        trust: TrustLevel,
        provider: &LlmProviderId,
        actor: ActorIdentity,
    ) -> Result<ByokProviderRef, AgentError> {
        let active_session = {
            let reg = self.read_registry();
            reg.active_tab_id.and_then(|id| reg.tabs.get(&id).cloned())
        };
        let active_tab = active_session
            .as_ref()
            .map_or(TabId(0), |session| session.tab_id());
        let outcome = self.read_core().evaluate_vault_access(
            &self.services,
            active_tab,
            trust,
            provider,
            &actor,
        );
        match outcome {
            GateOutcome::Proceed(provider_ref) => Ok(provider_ref),
            GateOutcome::Reject {
                error,
                trigger_handoff,
            } => {
                if let (Some(session), Some(trigger)) = (active_session.as_ref(), trigger_handoff) {
                    self.apply_handoff_trigger(session, trigger);
                }
                Err(error)
            }
        }
    }

    /// Authorizes and executes a desktop [`TerminalCommandRequest`] for `tab_id` after an explicit
    /// human [`HandoffResolution`] (`Approved`, `Denied`, or `Cancelled`).
    ///
    /// # Errors
    /// - Returns [`AgentError::Core`] with [`CoreError::TabNotFound`] if `tab_id` is not registered.
    /// - Returns [`AgentError::Core`] with [`CoreError::ConfigError`] if `request` fails validation.
    /// - Returns [`AgentError::TaintDenied`] if policy, device form factor, trust provenance,
    ///   human resolution, or the underlying [`TerminalBackend`] denies execution.
    pub fn approve_and_run_terminal_command(
        &self,
        tab_id: TabId,
        request: &TerminalCommandRequest,
        resolution: HandoffResolution,
        actor: ActorIdentity,
    ) -> Result<TerminalCommandResult, AgentError> {
        let session = self.tab_session(tab_id)?;
        let (policy, form_factor, backend) = {
            let core = self.read_core();
            (
                core.sandbox_policy,
                core.device_form_factor,
                Arc::clone(&core.terminal_backend),
            )
        };
        // Temporarily authorize using GovernanceCore helper without holding any lock across
        // backend execution or resolve_handoff.
        let cmd_summary = crate::governance_core::redacted_terminal_command_summary(request);
        let token = match policy.authorize_terminal_with_human(
            form_factor,
            &resolution,
            tab_id,
            request,
        ) {
            Ok(token) => token,
            Err(err) => {
                if matches!(
                    session.handoff_state(),
                    HandoffState::WaitingForHuman { .. }
                ) && matches!(
                    resolution,
                    HandoffResolution::Denied { .. } | HandoffResolution::Cancelled
                ) {
                    let _ = self.write_core().take_pending_terminal_for_tab(tab_id);
                    let _ = self.resolve_handoff(tab_id, resolution, None);
                }
                let agent_err = match err {
                    CoreError::TaintBlocked(reason) => AgentError::TaintDenied(reason),
                    other => AgentError::Core(other),
                };
                self.services.record_audit(
                    actor,
                    request.trust,
                    None,
                    Some(tab_id),
                    AuditEventKind::SensitiveAction,
                    audit_outcome_for_error(&agent_err),
                    format!(
                        "desktop terminal command authorization rejected ({cmd_summary}): {agent_err}"
                    ),
                );
                return Err(agent_err);
            }
        };

        if matches!(
            session.handoff_state(),
            HandoffState::WaitingForHuman { .. }
        ) {
            let _ = self.write_core().take_pending_terminal_for_tab(tab_id);
            let _ = self.resolve_handoff(tab_id, HandoffResolution::Approved, None);
        }

        match backend.execute_command(tab_id, request, token) {
            Ok(result) => {
                self.services.record_audit(
                    actor,
                    request.trust,
                    None,
                    Some(tab_id),
                    AuditEventKind::SensitiveAction,
                    AuditOutcome::Allowed,
                    format!(
                        "desktop terminal command executed ({cmd_summary}): exit_code={}, truncated={}",
                        result.exit_code, result.truncated
                    ),
                );
                Ok(result)
            }
            Err(err) => {
                let agent_err = match err {
                    CoreError::TaintBlocked(reason) => AgentError::TaintDenied(reason),
                    other => AgentError::Core(other),
                };
                self.services.record_audit(
                    actor,
                    request.trust,
                    None,
                    Some(tab_id),
                    AuditEventKind::SensitiveAction,
                    audit_outcome_for_error(&agent_err),
                    format!(
                        "desktop terminal command execution failed ({cmd_summary}): {agent_err}"
                    ),
                );
                Err(agent_err)
            }
        }
    }

    /// Returns a shared reference to the configured [`AgentConfig`].
    #[must_use]
    pub const fn config(&self) -> &AgentConfig {
        &self.services.config
    }

    /// Returns a shared reference to the configured non-pausable [`AuditSink`].
    #[must_use]
    pub fn audit_sink(&self) -> &dyn AuditSink {
        self.services.audit_sink.as_ref()
    }

    /// Returns a point-in-time snapshot of all recorded compliance [`AuditRecord`] entries.
    #[must_use]
    pub fn audit_records(&self) -> Vec<AuditRecord> {
        self.services.audit_sink.snapshot()
    }

    /// Returns a snapshot of the configured non-secret BYOK [`VaultConfig`].
    #[must_use]
    pub fn vault_config(&self) -> VaultConfig {
        self.read_core().vault_config.clone()
    }

    /// Returns a cloned `Arc` handle to the configured [`RightsPolicyEvaluator`].
    #[must_use]
    pub fn rights_evaluator(&self) -> Arc<RightsPolicyEvaluator> {
        Arc::clone(&self.read_core().rights_evaluator)
    }

    /// Returns the number of currently registered tabs.
    #[must_use]
    pub fn tab_count(&self) -> usize {
        self.read_registry().tabs.len()
    }

    /// Returns the currently active [`TabId`], if any tabs are registered.
    #[must_use]
    pub fn active_tab_id(&self) -> Option<TabId> {
        self.read_registry().active_tab_id
    }

    pub(super) fn active_control_mode(&self) -> ControlMode {
        let reg = self.read_registry();
        reg.active_tab_id
            .and_then(|id| reg.tabs.get(&id).cloned())
            .map_or(self.initial_mode, |session| match session.handoff_state() {
                HandoffState::Active { mode } => mode,
                HandoffState::WaitingForHuman { previous_mode, .. } => previous_mode,
            })
    }

    /// Registers a new isolated [`AsyncTabSession`] for `tab_id` and `partition`, constructing
    /// its dedicated engine via [`WebEngineFactory::create_engine`].
    ///
    /// If no active tab is currently selected, `tab_id` becomes the active tab.
    ///
    /// # Errors
    /// Returns [`AgentError::Protocol`] if `tab_id` is already registered.
    pub fn register_tab(
        &self,
        tab_id: TabId,
        partition: StoragePartitionId,
    ) -> Result<(), AgentError> {
        {
            let reg = self.read_registry();
            if reg.tabs.contains_key(&tab_id) {
                return Err(AgentError::Protocol(format!(
                    "tab {} is already registered",
                    tab_id.0
                )));
            }
        }

        // Construct the per-tab engine outside the registry write lock.
        let engine = self.factory.create_engine(tab_id.0);
        let session = Arc::new(AsyncTabSession::new(
            tab_id,
            engine,
            partition,
            self.initial_mode,
            &self.services.config,
            self.rollback_capacity_per_tab,
        ));

        let mut reg = self.write_registry();
        if reg.tabs.contains_key(&tab_id) {
            return Err(AgentError::Protocol(format!(
                "tab {} is already registered",
                tab_id.0
            )));
        }
        reg.tabs.insert(tab_id, session);
        if reg.active_tab_id.is_none() {
            reg.active_tab_id = Some(tab_id);
        }
        drop(reg);
        let _ = self
            .services
            .tab_context_registry
            .ensure_tab_context(tab_id);
        self.services.notify_subscription_waiters();
        Ok(())
    }

    /// Closes and removes `tab_id`, permanently closing and waking its [`HandoffWaitGate`] so
    /// any parked [`crate::HandoffWaitFuture`] resolves immediately with
    /// [`HandoffGateEvent::TabClosed`].
    ///
    /// # Errors
    /// Returns [`AgentError::Core`] with [`CoreError::TabNotFound`] if `tab_id` is not registered.
    pub fn close_tab(&self, tab_id: TabId) -> Result<(), AgentError> {
        let removed = {
            let mut reg = self.write_registry();
            let Some(session) = reg.tabs.remove(&tab_id) else {
                return Err(AgentError::Core(CoreError::TabNotFound(tab_id)));
            };
            if reg.active_tab_id == Some(tab_id) {
                reg.active_tab_id = reg.tabs.keys().next().copied();
            }
            session
        };

        self.services.clear_subscription_events_for_tab(tab_id);
        let _ = self
            .services
            .tab_context_registry
            .remove_tab_context(tab_id);
        self.services
            .clear_agent_translation_override_for_tab(tab_id);

        // Remove any active handoff ticket for the closed tab under a short write lock before
        // waking parked waiters.
        {
            self.write_core().active_handoff_tickets.remove(&tab_id);
        }
        if !self.any_tab_waiting_for_human() {
            self.read_core().hook_bus.set_paused(false);
        }

        // Wake parked waiters strictly outside any registry or core lock.
        removed.handoff_gate.notify_closed();
        Ok(())
    }

    /// Sets the active [`TabId`] used when requests omit an explicit `tab_id`.
    ///
    /// # Errors
    /// Returns [`AgentError::Core`] with [`CoreError::TabNotFound`] if `tab_id` is not registered.
    pub fn set_active_tab(&self, tab_id: TabId) -> Result<(), AgentError> {
        let mut reg = self.write_registry();
        if !reg.tabs.contains_key(&tab_id) {
            return Err(AgentError::Core(CoreError::TabNotFound(tab_id)));
        }
        reg.active_tab_id = Some(tab_id);
        Ok(())
    }

    /// Returns a cloned `Arc` handle to the [`AsyncTabSession`] for `tab_id`.
    ///
    /// # Errors
    /// Returns [`AgentError::Core`] with [`CoreError::TabNotFound`] if `tab_id` is not registered.
    pub fn tab_session(
        &self,
        tab_id: TabId,
    ) -> Result<Arc<AsyncTabSession<F::Engine>>, AgentError> {
        self.read_registry()
            .tabs
            .get(&tab_id)
            .cloned()
            .ok_or(AgentError::Core(CoreError::TabNotFound(tab_id)))
    }

    /// Returns the per-tab [`HandoffWaitGate`] handle for `tab_id` so callers can await handoff
    /// resolution with zero polling and without holding any orchestrator lock.
    ///
    /// # Errors
    /// Returns [`AgentError::Core`] with [`CoreError::TabNotFound`] if `tab_id` is not registered.
    pub fn tab_handoff_gate(&self, tab_id: TabId) -> Result<Arc<HandoffWaitGate>, AgentError> {
        self.tab_session(tab_id).map(|s| s.handoff_gate())
    }

    /// Returns the current [`HandoffState`] for `tab_id`.
    ///
    /// # Errors
    /// Returns [`AgentError::Core`] with [`CoreError::TabNotFound`] if `tab_id` is not registered.
    pub fn tab_handoff_state(&self, tab_id: TabId) -> Result<HandoffState, AgentError> {
        Ok(self.tab_session(tab_id)?.handoff_state())
    }

    /// Returns the pending [`McpElicitationRequest`] for `tab_id`, if any.
    ///
    /// # Errors
    /// Returns [`AgentError::Core`] with [`CoreError::TabNotFound`] if `tab_id` is not registered.
    pub fn tab_pending_elicitation(
        &self,
        tab_id: TabId,
    ) -> Result<Option<McpElicitationRequest>, AgentError> {
        Ok(self.tab_session(tab_id)?.pending_elicitation())
    }

    /// Returns the [`StoragePartitionId`] assigned to `tab_id`.
    ///
    /// # Errors
    /// Returns [`AgentError::Core`] with [`CoreError::TabNotFound`] if `tab_id` is not registered.
    pub fn tab_storage_partition(&self, tab_id: TabId) -> Result<StoragePartitionId, AgentError> {
        Ok(self.tab_session(tab_id)?.storage_partition().clone())
    }

    /// Returns a cloned `Arc` handle to the isolated [`AsyncWebEngineBackend`] for `tab_id`.
    ///
    /// # Errors
    /// Returns [`AgentError::Core`] with [`CoreError::TabNotFound`] if `tab_id` is not registered.
    pub fn tab_engine(&self, tab_id: TabId) -> Result<Arc<F::Engine>, AgentError> {
        Ok(self.tab_session(tab_id)?.engine())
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
        Ok(self.tab_session(tab_id)?.action_checkpoints())
    }

    /// Returns a chronological (oldest-to-newest) metadata-only summary of recorded action
    /// checkpoints for `tab_id` without cloning embedded [`web_engine::SemanticGraph`] trees.
    ///
    /// # Errors
    /// Returns [`AgentError::Core`] with [`CoreError::TabNotFound`] if `tab_id` is not registered.
    pub fn list_action_checkpoint_summaries(
        &self,
        tab_id: TabId,
        limit: Option<usize>,
        offset: Option<usize>,
    ) -> Result<Vec<ActionCheckpointSummary>, AgentError> {
        Ok(self
            .tab_session(tab_id)?
            .action_checkpoint_summaries(limit, offset))
    }

    /// Returns a non-destructive snapshot of the pending [`RollbackNotice`] awaiting delivery to
    /// the agent on `tab_id`, if any.
    ///
    /// # Errors
    /// Returns [`AgentError::Core`] with [`CoreError::TabNotFound`] if `tab_id` is not registered.
    pub fn pending_rollback_notice(
        &self,
        tab_id: TabId,
    ) -> Result<Option<RollbackNotice>, AgentError> {
        Ok(self.tab_session(tab_id)?.pending_rollback_notice())
    }

    /// Rolls back `steps` (`>= 1`) recorded mutating actions on `tab_id` on behalf of a local
    /// human operator (`ActorIdentity::Human`, `TrustLevel::UserDirect`), even while an agent
    /// is actively running on `tab_id` or other concurrent tabs.
    ///
    /// # Errors
    /// - Returns [`AgentError::Core`] with [`CoreError::TabNotFound`] if `tab_id` is not registered.
    /// - Returns [`AgentError::Rollback`] if `steps == 0`, `human_reason` is empty/too long, or
    ///   `steps` exceeds retained history.
    pub fn rollback_agent_steps(
        &self,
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
    /// caller [`TrustLevel`] authorization (fail-closed: strictly denies non-`UserDirect`).
    ///
    /// # Errors
    /// - Returns [`AgentError::TaintDenied`] if `trust != TrustLevel::UserDirect`.
    /// - Returns [`AgentError::Core`] with [`CoreError::TabNotFound`] if `tab_id` is not registered.
    /// - Returns [`AgentError::Rollback`] on invalid step count, empty reason, or bounds errors.
    pub fn rollback_agent_steps_with_trust(
        &self,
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
        &self,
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
        &self,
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

    pub(super) async fn restore_engine_from_rollback_receipt(
        &self,
        tab_id: TabId,
        receipt: &RollbackReceipt,
    ) {
        let Ok(session) = self.tab_session(tab_id) else {
            return;
        };
        let engine = session.engine();
        let restored = match receipt.restored_snapshot.engine_state.as_deref() {
            Some(snapshot) => engine.restore_engine_state(snapshot).await.unwrap_or(false),
            None => false,
        };
        if !restored && !receipt.target_url.is_empty() {
            let _ = engine.navigate(&receipt.target_url).await;
        }
    }

    /// Asynchronously rolls back `steps` (`>= 1`) recorded mutating actions on `tab_id` on behalf
    /// of a local human operator and restores the tab's async engine state (or falls back to
    /// navigating to `receipt.target_url`) outside all locks.
    ///
    /// # Errors
    /// - Returns [`AgentError::Core`] with [`CoreError::TabNotFound`] if `tab_id` is not registered.
    /// - Returns [`AgentError::Rollback`] if `steps == 0`, `human_reason` is empty/too long, or
    ///   `steps` exceeds retained history.
    pub fn rollback_agent_steps_async<'a>(
        &'a self,
        tab_id: TabId,
        steps: usize,
        human_reason: &'a str,
    ) -> BoxFuture<'a, Result<RollbackReceipt, AgentError>> {
        Box::pin(async move {
            let receipt = self.rollback_agent_steps(tab_id, steps, human_reason)?;
            self.restore_engine_from_rollback_receipt(tab_id, &receipt)
                .await;
            Ok(receipt)
        })
    }

    /// Asynchronously restores `tab_id` to a specific retained [`ActionCheckpointId`] on behalf
    /// of a local human operator and restores the tab's async engine state (or falls back to
    /// navigating to `receipt.target_url`) outside all locks.
    ///
    /// # Errors
    /// - Returns [`AgentError::Core`] with [`CoreError::TabNotFound`] if `tab_id` is not registered.
    /// - Returns [`AgentError::Rollback`] if `human_reason` is invalid, `checkpoint_id` is not
    ///   found, or `tab_id` is already at `checkpoint_id`.
    pub fn restore_agent_to_checkpoint_async<'a>(
        &'a self,
        tab_id: TabId,
        checkpoint_id: ActionCheckpointId,
        human_reason: &'a str,
    ) -> BoxFuture<'a, Result<RollbackReceipt, AgentError>> {
        Box::pin(async move {
            let receipt = self.restore_agent_to_checkpoint(tab_id, checkpoint_id, human_reason)?;
            self.restore_engine_from_rollback_receipt(tab_id, &receipt)
                .await;
            Ok(receipt)
        })
    }

    pub(super) fn execute_rollback_inner(
        &self,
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

        let session = self.tab_session(tab_id)?;
        let receipt = {
            let mut state = session.lock_state();
            let receipt = match target {
                RollbackTarget::Steps(steps) => {
                    state
                        .rollback_journal
                        .rollback_steps(tab_id, steps, human_reason)?
                }
                RollbackTarget::Checkpoint(checkpoint_id) => state
                    .rollback_journal
                    .restore_to_checkpoint(tab_id, checkpoint_id, human_reason)?,
            };
            state.gov.apply_rollback_receipt(&receipt);
            receipt
        };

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
}
