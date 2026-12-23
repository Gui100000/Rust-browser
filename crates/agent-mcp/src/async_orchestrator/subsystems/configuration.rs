use std::sync::Arc;

use browser_core::{
    AgentConfig, AuditRecord, AuditSink, BrowserActionLogStore, ControlMode, InMemoryHookBus,
    InMemorySkillRegistry, LifecycleHook, NavigationPolicy, PreAuthorizationStore,
    RightsPolicyEvaluator, SkillManifest, SkillRegistry, TaintFirewall, TrustLevel, VaultConfig,
};
use file_normalizer::DocumentNormalizer;
use web_engine::WebEngineFactory;

use crate::multi_agent_bridge::{HumanInspectionPolicy, MultiAgentBridge};
use crate::protocol::AgentError;
#[cfg(doc)]
use crate::rollback::ActionRollbackJournal;
use crate::session_handoff::SessionHandoffWorkspace;

use super::super::AsyncSharedStateOrchestrator;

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
}
