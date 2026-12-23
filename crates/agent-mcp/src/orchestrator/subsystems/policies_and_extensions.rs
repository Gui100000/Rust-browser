use std::sync::Arc;

use browser_core::{
    ActorIdentity, ByokProviderRef, InMemoryHookBus, InMemorySkillRegistry, LifecycleHook,
    LlmProviderId, NavigationPolicy, RightsDecision, RightsMetadata, RightsPolicyEvaluator,
    SkillManifest, SkillRegistry, TaintFirewall, TrustLevel, VaultConfig,
};
#[cfg(doc)]
use browser_core::{AuditRecord, AuditSink, ControlMode, DefaultTaintFirewall, HandoffState};
use web_engine::WebEngineBackend;

#[cfg(doc)]
use crate::handoff_gate::HandoffWaitGate;
use crate::protocol::AgentError;
#[cfg(doc)]
use crate::protocol::McpElicitationRequest;

use super::super::SharedStateOrchestrator;

impl<E: WebEngineBackend> SharedStateOrchestrator<E> {
    /// Replaces the configured [`TaintFirewall`] at runtime.
    pub fn set_taint_firewall<F: TaintFirewall + 'static>(&mut self, taint_firewall: F) {
        self.core.taint_firewall = Arc::new(taint_firewall);
    }

    /// Returns a shared reference to the configured [`TaintFirewall`].
    #[must_use]
    pub fn taint_firewall(&self) -> &dyn TaintFirewall {
        self.core.taint_firewall.as_ref()
    }

    /// Overrides the configured [`NavigationPolicy`].
    #[must_use]
    pub fn with_navigation_policy(mut self, policy: NavigationPolicy) -> Self {
        self.core.navigation_policy = policy;
        self
    }

    /// Returns a shared reference to the configured [`NavigationPolicy`].
    #[must_use]
    pub const fn navigation_policy(&self) -> &NavigationPolicy {
        &self.core.navigation_policy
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
}
