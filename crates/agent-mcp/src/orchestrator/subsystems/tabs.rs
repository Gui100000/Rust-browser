use std::sync::Arc;

use browser_core::{
    AgentDisclosure, AntiLoopCircuitBreaker, CircuitBreakerStatus, ControlMode, CoreError,
    HandoffState, TabId,
};
use web_engine::WebEngineBackend;

use crate::governance_core::GovernanceCore;
use crate::handoff_gate::HandoffWaitGate;
use crate::protocol::AgentError;

use super::super::{SharedStateOrchestrator, TabRuntimeState};

impl<E: WebEngineBackend> SharedStateOrchestrator<E> {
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
    pub(in crate::orchestrator) fn sync_outbound_disclosure_header(&mut self) {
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

    pub(in crate::orchestrator) fn resolve_tab_id(
        &self,
        requested: Option<TabId>,
    ) -> Result<TabId, AgentError> {
        let tab_id = requested.unwrap_or(self.active_tab_id);
        if self.tabs.contains_key(&tab_id) {
            Ok(tab_id)
        } else {
            Err(AgentError::Core(CoreError::TabNotFound(tab_id)))
        }
    }

    pub(in crate::orchestrator) const fn current_control_mode(&self) -> ControlMode {
        match self.handoff.state() {
            HandoffState::Active { mode } => mode,
            HandoffState::WaitingForHuman { previous_mode, .. } => previous_mode,
        }
    }
}
