use std::sync::Arc;

use browser_core::{CoreError, HandoffState, StoragePartitionId, TabId};
#[cfg(doc)]
use web_engine::AsyncWebEngineBackend;
use web_engine::WebEngineFactory;

#[cfg(doc)]
use crate::handoff_gate::HandoffGateEvent;
use crate::handoff_gate::HandoffWaitGate;
use crate::protocol::{AgentError, McpElicitationRequest};

use super::super::{AsyncSharedStateOrchestrator, AsyncTabSession};

impl<F: WebEngineFactory> AsyncSharedStateOrchestrator<F> {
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
        self.bump_reconciliation_epoch();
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
        self.bump_reconciliation_epoch();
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
        drop(reg);
        self.bump_reconciliation_epoch();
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
}
