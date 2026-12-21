use std::sync::Arc;

use browser_core::{
    AuditSink, InMemoryHookBus, InMemorySkillRegistry, NavigationPolicy, TaintFirewall,
};
use web_engine::WebEngineFactory;

use super::AsyncSharedStateOrchestrator;

impl<F: WebEngineFactory> AsyncSharedStateOrchestrator<F> {
    /// Returns a cloned handle to the shared [`InMemoryHookBus`] owned by `GovernanceCore`.
    ///
    /// Mutations such as [`InMemoryHookBus::set_paused`], [`InMemoryHookBus::set_enabled`],
    /// and [`InMemoryHookBus::register`] on the returned handle immediately apply to this
    /// orchestrator because [`InMemoryHookBus`] shares atomic state and its hook registry
    /// across clones.
    #[must_use]
    pub fn hook_bus(&self) -> InMemoryHookBus {
        self.read_core().hook_bus.clone()
    }

    /// Returns a point-in-time clone of the configured [`InMemorySkillRegistry`].
    #[must_use]
    pub fn skill_registry(&self) -> InMemorySkillRegistry {
        self.read_core().skill_registry.clone()
    }

    /// Returns a cloned `Arc` handle to the configured [`TaintFirewall`].
    #[must_use]
    pub fn taint_firewall(&self) -> Arc<dyn TaintFirewall> {
        Arc::clone(&self.read_core().taint_firewall)
    }

    /// Returns a cloned snapshot of the configured [`NavigationPolicy`].
    #[must_use]
    pub fn navigation_policy(&self) -> NavigationPolicy {
        self.read_core().navigation_policy.clone()
    }

    /// Returns a cloned `Arc` handle to the configured non-pausable compliance [`AuditSink`].
    #[must_use]
    pub fn audit_sink_arc(&self) -> Arc<dyn AuditSink> {
        Arc::clone(&self.services.audit_sink)
    }
}
