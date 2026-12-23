use browser_core::CoreError;
#[cfg(doc)]
use browser_core::{ControlMode, HandoffController, HandoffState, TabId};
use web_engine::WebEngineBackend;

use crate::governance_core::validate_resource_uri_prefix;
use crate::protocol::{AgentError, SubscriptionEvent, SubscriptionFilter};

use super::SharedStateOrchestrator;

impl<E: WebEngineBackend> SharedStateOrchestrator<E> {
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
        self.services
            .drain_subscription_events_with(filter, |_| true)
    }

    /// Non-destructively reads matching [`SubscriptionEvent`] items whose sequence number is
    /// strictly greater than `*cursor`, advancing `*cursor` for the caller's session without
    /// consuming events from other concurrent sessions.
    ///
    /// Suppresses all delivery while Zero-Token Sleep is active.
    #[must_use]
    pub fn read_subscription_events_since(
        &self,
        cursor: &mut u64,
        filter: &SubscriptionFilter,
    ) -> Vec<SubscriptionEvent> {
        if !self.handoff.can_emit_agent_updates() {
            return Vec::new();
        }
        self.services
            .read_subscription_events_since_with(cursor, filter, |_| true)
    }

    /// Returns a shared handle to the event-driven [`crate::governance_core::SubscriptionEventNotifier`]
    /// woken whenever subscription events are enqueued or cleared.
    #[must_use]
    pub fn subscription_event_notifier(
        &self,
    ) -> std::sync::Arc<crate::governance_core::SubscriptionEventNotifier> {
        self.services.subscription_notifier()
    }
}
