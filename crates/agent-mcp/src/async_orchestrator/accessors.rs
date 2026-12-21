use std::sync::Arc;

use browser_core::{
    AuditSink, HandoffResolution, InMemoryHookBus, InMemorySkillRegistry, NavigationPolicy, TabId,
    TaintFirewall, WasiResourceLimits,
};
use web_engine::WebEngineFactory;

use crate::governance_core::{GovernanceCore, PendingTerminalHandoff};
use crate::protocol::SubscriptionEvent;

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

    /// Configures host-enforced [`WasiResourceLimits`] ceilings for MCP `run_wasi_tool`.
    /// Callers can only narrow limits below these host ceilings.
    #[must_use]
    pub fn with_wasi_limits(self, limits: WasiResourceLimits) -> Self {
        self.set_wasi_limits(limits);
        self
    }

    /// Replaces host-enforced [`WasiResourceLimits`] ceilings at runtime.
    pub fn set_wasi_limits(&self, limits: WasiResourceLimits) {
        self.write_core().set_wasi_limits(limits);
    }

    /// Returns a cloned snapshot of the host-enforced [`WasiResourceLimits`] ceilings.
    #[must_use]
    pub fn wasi_limits(&self) -> WasiResourceLimits {
        self.read_core().wasi_limits.clone()
    }

    pub(super) fn execute_pending_terminal_after_handoff(
        &self,
        tab_id: TabId,
        handoff_id: String,
        pending: PendingTerminalHandoff,
        snapshot: GovernanceCore,
        resolution: HandoffResolution,
        can_emit: bool,
    ) {
        match snapshot.authorize_and_execute_terminal_command(
            &self.services,
            tab_id,
            &pending.request,
            resolution,
            pending.actor,
            false,
            |_| {},
        ) {
            Ok(result) => {
                self.write_core().record_completed_handoff_terminal_outcome(
                    &handoff_id,
                    Some(result.clone()),
                    None,
                );
                if can_emit {
                    self.services.enqueue_subscription_event(
                        SubscriptionEvent::TerminalCommandCompleted {
                            handoff_id,
                            tab_id,
                            result,
                        },
                    );
                }
            }
            Err(err) => {
                self.write_core().record_completed_handoff_terminal_outcome(
                    &handoff_id,
                    None,
                    Some(err.to_string()),
                );
            }
        }
    }
}
