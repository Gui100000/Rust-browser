//! Shared-state orchestrator coordinating MCP, CDP, headless grounding, per-tab isolation,
//! fail-closed taint policy enforcement, Zero-Token Sleep, and anti-loop circuit breaking.

mod cdp;
mod handoff;
mod media_and_metadata;
mod subsystems;
mod tab_context;
#[cfg(test)]
mod tests;
mod tools;
mod translation_and_copy;

use std::collections::BTreeMap;
use std::sync::Arc;

use browser_core::{
    AgentConfig, ControlMode, DefaultTaintFirewall, HandoffController, NavigationPolicy, TabId,
    TaintFirewall,
};
use web_engine::{SemanticGraph, WebEngineBackend};

pub use crate::governance_core::{
    DEFAULT_MAX_DIFF_NODES, HARD_MAX_DIFF_NODES, MAX_ACTIVE_HANDOFF_TICKETS, MAX_RESOURCE_URI_LEN,
    MAX_SUBSCRIPTION_EVENTS, MAX_SUBSCRIPTIONS,
};
use crate::governance_core::{GovernanceCore, GovernanceServices, TabGovernanceState};
use crate::handoff_gate::HandoffWaitGate;
use crate::protocol::{McpElicitationRequest, McpResourceSubscription};
use crate::rollback::ActionRollbackJournal;

/// Isolated per-tab runtime state tracked by [`SharedStateOrchestrator`].
pub(super) struct TabRuntimeState {
    pub(super) gov: TabGovernanceState,
    pub(super) handoff_gate: Arc<HandoffWaitGate>,
}

impl TabRuntimeState {
    fn new(url: String, graph: SemanticGraph, max_repeats: u32) -> Self {
        Self {
            gov: TabGovernanceState::with_initial(url, graph, max_repeats),
            handoff_gate: Arc::new(HandoffWaitGate::new()),
        }
    }

    pub(super) fn blank(max_repeats: u32) -> Self {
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
        let _ = services
            .tab_context_registry
            .ensure_tab_context(initial_tab);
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
}
