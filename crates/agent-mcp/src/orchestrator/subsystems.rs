use std::sync::Arc;

#[cfg(doc)]
use browser_core::DefaultTaintFirewall;
use browser_core::{
    ActorIdentity, AgentConfig, AgentDisclosure, AntiLoopCircuitBreaker, AuditEventKind,
    AuditOutcome, AuditRecord, AuditSink, BrowserActionLogStore, ByokProviderRef,
    CircuitBreakerStatus, ControlMode, CoreError, DeviceFormFactor, HandoffResolution,
    HandoffState, InMemoryHookBus, InMemorySkillRegistry, LifecycleHook, LlmProviderId,
    NavigationPolicy, PreAuthorizationStore, RightsDecision, RightsMetadata, RightsPolicyEvaluator,
    SandboxExecutionPolicy, SkillManifest, SkillRegistry, TabId, TaintFirewall, TerminalBackend,
    TerminalCommandRequest, TerminalCommandResult, TrustLevel, VaultConfig, WasiResourceLimits,
    WasiSandbox, redact_sensitive_text,
};
use file_normalizer::DocumentNormalizer;
use web_engine::{CompatibilityDiagnostic, WebEngineBackend};

use crate::governance_core::{GovernanceCore, RollbackTarget};
use crate::handoff_gate::HandoffWaitGate;
use crate::multi_agent_bridge::{HumanInspectionPolicy, MultiAgentBridge};
use crate::protocol::AgentError;
#[cfg(doc)]
use crate::protocol::McpElicitationRequest;
use crate::rollback::{
    ActionCheckpoint, ActionCheckpointId, ActionCheckpointSummary, ActionRollbackJournal,
    RollbackNotice, RollbackReceipt,
};
use crate::session_handoff::SessionHandoffWorkspace;

use super::{SharedStateOrchestrator, TabRuntimeState};

impl<E: WebEngineBackend> SharedStateOrchestrator<E> {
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

    /// Returns a cloned `Arc` handle to the human [`PreAuthorizationStore`] so synchronous and
    /// asynchronous orchestrators can share one authoritative grant table.
    #[must_use]
    pub fn pre_authorization_store_arc(&self) -> Arc<PreAuthorizationStore> {
        Arc::clone(&self.services.pre_auth_store)
    }

    /// Returns a cloned `Arc` handle to the shared active session identifier cell so session
    /// rotations propagate immediately to any attached [`crate::AsyncSharedStateOrchestrator`].
    #[must_use]
    pub fn session_id_arc(&self) -> Arc<std::sync::RwLock<Option<String>>> {
        Arc::clone(&self.services.session_id)
    }

    /// Registers or clears a callback invoked when host runtime settings change so an attached
    /// [`crate::AsyncSharedStateOrchestrator`] can stay synchronized.
    pub fn set_runtime_settings_sync_hook(
        &self,
        hook: Option<crate::async_orchestrator::RuntimeSettingsSyncHook>,
    ) {
        *self
            .services
            .runtime_settings_sync_hook
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = hook;
    }

    /// Notifies any registered runtime-settings sync hook with the latest snapshot.
    pub fn notify_runtime_settings_sync(
        &self,
        settings: &crate::async_orchestrator::RuntimeSettingsSync,
    ) {
        let hook = self
            .services
            .runtime_settings_sync_hook
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .as_ref()
            .map(Arc::clone);
        if let Some(callback) = hook {
            callback(settings);
        }
    }

    /// Injects a live [`browser_core::ByokCredentialVerifier`] so `request_byok_credential` and
    /// `use_byok_key` verify real key presence against the active vault without exposing raw
    /// secrets.
    pub fn set_byok_vault(&self, vault: Arc<dyn browser_core::ByokCredentialVerifier>) {
        self.services.set_byok_vault(vault);
    }

    /// Builder variant of [`Self::set_byok_vault`].
    #[must_use]
    pub fn with_byok_vault(self, vault: Arc<dyn browser_core::ByokCredentialVerifier>) -> Self {
        self.set_byok_vault(vault);
        self
    }

    /// Sets the active session identifier used to match `AllowForSession` pre-authorization grants.
    pub fn set_session_id(&self, session_id: Option<String>) {
        self.services.set_session_id(session_id);
    }

    /// Builder variant of [`Self::set_session_id`].
    #[must_use]
    pub fn with_session_id(self, session_id: impl Into<String>) -> Self {
        self.set_session_id(Some(session_id.into()));
        self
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

    /// Returns a cloned `Arc` handle to the non-pausable compliance [`AuditSink`].
    #[must_use]
    pub fn audit_sink_arc(&self) -> Arc<dyn AuditSink> {
        Arc::clone(&self.services.audit_sink)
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

    /// Synchronizes the outbound `Agent-Disclosure` header on the active engine from
    /// [`Self::active_agent_disclosure`], clearing it in [`ControlMode::HumanGui`].
    pub(super) fn sync_outbound_disclosure_header(&mut self) {
        let header = self
            .active_agent_disclosure()
            .map(|disclosure| disclosure.disclosure_header_value());
        self.engine.set_outbound_disclosure_header(header);
    }

    /// Registers an isolated per-tab runtime context if not already present.
    pub fn register_tab(&mut self, tab_id: TabId) {
        let max_repeats = self.services.config.circuit_breaker_max_repeats;
        self.tabs
            .entry(tab_id)
            .or_insert_with(|| TabRuntimeState::blank(max_repeats));
        let _ = self
            .services
            .tab_context_registry
            .ensure_tab_context(tab_id);
        self.services.notify_subscription_waiters();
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
        let _ = self
            .services
            .tab_context_registry
            .remove_tab_context(tab_id);
        self.services
            .clear_agent_translation_override_for_tab(tab_id);
        if self.active_tab_id == tab_id
            && let Some(&next_id) = self.tabs.keys().next()
        {
            self.active_tab_id = next_id;
        }
        self.services.notify_subscription_waiters();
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

    /// Returns a read-only anti-loop [`CircuitBreakerStatus`] snapshot for `tab_id` (or the
    /// currently active tab when `tab_id` is `None`), or `None` if the tab is not registered.
    #[must_use]
    pub fn circuit_breaker_status(&self, tab_id: Option<TabId>) -> Option<CircuitBreakerStatus> {
        let target_id = tab_id.unwrap_or(self.active_tab_id);
        let tab = self.tabs.get(&target_id)?;
        if tab.gov.circuit_breaker.is_tripped() {
            Some(CircuitBreakerStatus::Tripped {
                consecutive_no_op_actions: self.services.config.circuit_breaker_max_repeats,
            })
        } else {
            Some(CircuitBreakerStatus::Closed {
                consecutive_no_op_actions: 0,
            })
        }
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
        if !self.tabs.contains_key(&tab_id) {
            return Err(AgentError::Core(CoreError::TabNotFound(tab_id)));
        }
        Ok(self
            .rollback_journal
            .peek_history_summaries(tab_id, limit, offset))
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

    pub(super) fn execute_rollback_inner(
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

        if tab_id == self.active_tab_id {
            let restored = receipt
                .restored_snapshot
                .engine_state
                .as_deref()
                .is_some_and(|snapshot| {
                    self.engine.restore_engine_state(snapshot).unwrap_or(false)
                });
            if !restored && !receipt.target_url.is_empty() {
                let _ = self.engine.navigate(&receipt.target_url);
            }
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

    pub(super) fn resolve_tab_id(&self, requested: Option<TabId>) -> Result<TabId, AgentError> {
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

    /// Configures host-enforced [`WasiResourceLimits`] ceilings for MCP `run_wasi_tool`.
    /// Callers can only narrow limits below these host ceilings.
    #[must_use]
    pub fn with_wasi_limits(mut self, limits: WasiResourceLimits) -> Self {
        self.set_wasi_limits(limits);
        self
    }

    /// Replaces host-enforced [`WasiResourceLimits`] ceilings at runtime.
    pub fn set_wasi_limits(&mut self, limits: WasiResourceLimits) {
        self.core.set_wasi_limits(limits);
    }

    /// Returns the host-enforced [`WasiResourceLimits`] ceilings.
    #[must_use]
    pub const fn wasi_limits(&self) -> &WasiResourceLimits {
        &self.core.wasi_limits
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

    /// Returns a cloned `Arc` handle to the configured [`TerminalBackend`].
    #[must_use]
    pub fn terminal_backend_arc(&self) -> Arc<dyn TerminalBackend> {
        Arc::clone(&self.core.terminal_backend)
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
            let _ = self.core.take_pending_terminal_for_tab(tab_id);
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

    pub(super) const fn current_control_mode(&self) -> ControlMode {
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
}
