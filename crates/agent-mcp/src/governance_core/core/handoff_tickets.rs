use browser_core::{
    ControlMode, CoreError, HandoffReason, HandoffResolution, HandoffState,
    HumanAuthorizationDecision, TabId, TerminalCommandResult,
};
use web_engine::SemanticGraph;

use crate::protocol::{
    HandoffTicket, InputRequestDescriptor, InputRequestMode, MAX_HANDOFF_WAIT_CAP_SECS,
    McpToolOutcome, SubscriptionEvent,
};

use super::super::{
    ActiveHandoffEntry, CompletedHandoffRecord, GovernanceCore, MAX_ACTIVE_HANDOFF_TICKETS,
    PendingTerminalHandoff, handoff_reason_slug,
};

/// Sans-I/O plan describing which queued subscription events should be cleared on handoff entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SubscriptionClearPlan {
    /// Clear queued subscription events belonging strictly to one tab.
    Tab(TabId),
    /// Clear all queued subscription events across every tab.
    All,
}

/// Sans-I/O transition plan computed by [`GovernanceCore::plan_handoff_entry`] for both sync and
/// async orchestrators.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct HandoffEntryPlan {
    /// `true` only when transitioning from an active state into `WaitingForHuman`.
    pub entering_waiting: bool,
    /// `true` when the shared lifecycle hook bus should be paused.
    pub pause_hooks: bool,
    /// `true` when per-tab / session subscription delivery should be paused for human control.
    pub pause_subscriptions: bool,
    /// Subscription event queue clearing directive for Zero-Token Sleep.
    pub subscription_clear: SubscriptionClearPlan,
}

/// Sans-I/O transition plan computed by [`GovernanceCore::plan_handoff_resolution`] for both sync
/// and async orchestrators.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct HandoffResolutionPlan {
    /// Resulting [`ControlMode`] after resolving the handoff.
    pub next_mode: ControlMode,
    /// `true` when no waiting tabs remain and the shared hook bus should be unpaused.
    pub unpause_hooks: bool,
    /// `true` when subscriptions should remain paused (e.g., `ControlMode::HumanGui`).
    pub pause_subscriptions: bool,
}

impl GovernanceCore {
    /// Computes the sans-I/O handoff entry plan (`entering_waiting`, hook pause flag, subscription
    /// pause flag, and subscription event clearing directive) shared by both
    /// [`crate::SharedStateOrchestrator`] and [`crate::AsyncSharedStateOrchestrator`].
    #[must_use]
    pub(crate) const fn plan_handoff_entry(
        previous_state: HandoffState,
        target_tab: Option<TabId>,
        any_other_tab_can_emit: bool,
    ) -> HandoffEntryPlan {
        let entering_waiting = !matches!(previous_state, HandoffState::WaitingForHuman { .. });
        let subscription_clear = match target_tab {
            Some(tab_id) => SubscriptionClearPlan::Tab(tab_id),
            None => SubscriptionClearPlan::All,
        };
        HandoffEntryPlan {
            entering_waiting,
            pause_hooks: !any_other_tab_can_emit,
            pause_subscriptions: true,
            subscription_clear,
        }
    }

    /// Computes the sans-I/O handoff resolution plan (`next_mode`, hook unpause flag, and
    /// subscription pause flag) shared by both sync and async orchestrators.
    pub(crate) fn plan_handoff_resolution(
        current_state: HandoffState,
        resolution: &HandoffResolution,
        override_mode: Option<ControlMode>,
        any_other_tab_waiting: bool,
    ) -> Result<HandoffResolutionPlan, CoreError> {
        let next_mode = match current_state {
            HandoffState::WaitingForHuman { previous_mode, .. } => {
                match (resolution, override_mode) {
                    (_, Some(explicit)) => explicit,
                    (HandoffResolution::Approved, None) => previous_mode,
                    (HandoffResolution::Denied { .. } | HandoffResolution::Cancelled, None) => {
                        ControlMode::HumanGui
                    }
                }
            }
            HandoffState::Active { .. } => {
                return Err(CoreError::InvalidTransition(
                    "cannot resolve_handoff when not in WaitingForHuman state".to_owned(),
                ));
            }
        };
        Ok(HandoffResolutionPlan {
            next_mode,
            unpause_hooks: !any_other_tab_waiting,
            pause_subscriptions: matches!(next_mode, ControlMode::HumanGui),
        })
    }

    /// Looks up the owning [`TabId`] for an active or recently completed `handoff_id`.
    #[must_use]
    pub(crate) fn handoff_tab_id(&self, handoff_id: &str) -> Option<TabId> {
        if let Some(entry) = self
            .active_handoff_tickets
            .values()
            .find(|entry| entry.ticket.handoff_id == handoff_id)
        {
            return Some(entry.ticket.tab_id);
        }
        self.completed_handoffs
            .get(handoff_id)
            .map(|record| record.ticket.tab_id)
    }

    pub(crate) fn issue_handoff_ticket(
        &mut self,
        tab_id: TabId,
        reason: HandoffReason,
        local_ui_notice: &str,
        fallback_origin: String,
        fallback_graph: SemanticGraph,
    ) -> HandoffTicket {
        self.issue_handoff_ticket_with_message(
            tab_id,
            reason,
            local_ui_notice,
            fallback_origin,
            fallback_graph,
            None,
        )
    }

    pub(crate) fn issue_handoff_ticket_with_message(
        &mut self,
        tab_id: TabId,
        reason: HandoffReason,
        local_ui_notice: &str,
        fallback_origin: String,
        fallback_graph: SemanticGraph,
        agent_message: Option<String>,
    ) -> HandoffTicket {
        self.issue_handoff_ticket_with_context(
            tab_id,
            reason,
            local_ui_notice,
            fallback_origin,
            fallback_graph,
            agent_message,
            None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn issue_handoff_ticket_with_context(
        &mut self,
        tab_id: TabId,
        reason: HandoffReason,
        local_ui_notice: &str,
        fallback_origin: String,
        fallback_graph: SemanticGraph,
        agent_message: Option<String>,
        pending_terminal: Option<PendingTerminalHandoff>,
    ) -> HandoffTicket {
        let id = self.next_handoff_id;
        self.next_handoff_id = self.next_handoff_id.saturating_add(1);

        let ticket = HandoffTicket {
            handoff_id: format!("handoff-{id}"),
            request_state: format!("rs-{id}-tab-{}-{}", tab_id.0, handoff_reason_slug(reason)),
            tab_id,
            reason,
            local_ui_notice: local_ui_notice.to_owned(),
            wait_cap_secs: MAX_HANDOFF_WAIT_CAP_SECS,
            agent_message,
        };

        let (pre_handoff_origin, pre_handoff_graph) =
            if let Some(existing) = self.active_handoff_tickets.get(&tab_id) {
                (
                    existing.pre_handoff_origin.clone(),
                    existing.pre_handoff_graph.clone(),
                )
            } else {
                (fallback_origin, fallback_graph)
            };

        if self.active_handoff_tickets.len() >= MAX_ACTIVE_HANDOFF_TICKETS
            && !self.active_handoff_tickets.contains_key(&tab_id)
            && let Some(&oldest_tab) = self.active_handoff_tickets.keys().next()
        {
            self.active_handoff_tickets.remove(&oldest_tab);
        }

        self.active_handoff_tickets.insert(
            tab_id,
            ActiveHandoffEntry {
                ticket: ticket.clone(),
                pre_handoff_origin,
                pre_handoff_graph,
                pending_terminal,
            },
        );
        ticket
    }

    pub(crate) fn take_pending_terminal_for_tab(
        &mut self,
        tab_id: TabId,
    ) -> Option<PendingTerminalHandoff> {
        self.active_handoff_tickets
            .get_mut(&tab_id)
            .and_then(|entry| entry.pending_terminal.take())
    }

    pub(crate) fn record_completed_handoff_terminal_outcome(
        &mut self,
        handoff_id: &str,
        terminal_result: Option<TerminalCommandResult>,
        terminal_error: Option<String>,
    ) {
        if let Some(record) = self.completed_handoffs.get_mut(handoff_id) {
            record.terminal_result = terminal_result;
            record.terminal_error = terminal_error;
        }
    }

    pub(crate) fn build_handoff_outcome(&self, ticket: HandoffTicket) -> McpToolOutcome {
        if self.client_capabilities.supports_input_required {
            let request_id = format!("input-{}", ticket.handoff_id);
            let prompt = ticket.local_ui_notice.clone();
            McpToolOutcome::InputRequired {
                ticket,
                input_requests: vec![InputRequestDescriptor {
                    request_id,
                    prompt,
                    mode: InputRequestMode::LocalUiHandoff,
                }],
            }
        } else {
            McpToolOutcome::WaitingForHumanFallback { ticket }
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn complete_handoff_ticket_with_response(
        &mut self,
        tab_id: TabId,
        post_url: String,
        post_origin: &str,
        post_graph: Option<&SemanticGraph>,
        can_emit: bool,
        human_decision: Option<HumanAuthorizationDecision>,
        human_message: Option<String>,
    ) -> Option<SubscriptionEvent> {
        let entry = self.active_handoff_tickets.remove(&tab_id)?;
        let post_diff = post_graph.map(|graph| {
            if entry.pre_handoff_origin.is_empty() || entry.pre_handoff_origin != post_origin {
                SemanticGraph::default().diff(graph)
            } else {
                entry.pre_handoff_graph.diff(graph)
            }
        });
        let handoff_id = entry.ticket.handoff_id.clone();
        if self.completed_handoffs.len() >= MAX_ACTIVE_HANDOFF_TICKETS
            && !self.completed_handoffs.contains_key(&handoff_id)
            && let Some(oldest_id) = self.completed_handoff_order.pop_front()
        {
            self.completed_handoffs.remove(&oldest_id);
        }
        self.completed_handoff_order.push_back(handoff_id.clone());
        self.completed_handoffs.insert(
            handoff_id.clone(),
            CompletedHandoffRecord {
                ticket: entry.ticket,
                url: if post_url.is_empty() {
                    "about:blank".to_owned()
                } else {
                    post_url
                },
                semantic_diff: post_diff.clone(),
                human_decision,
                human_message,
                terminal_result: None,
                terminal_error: None,
            },
        );
        can_emit.then_some(SubscriptionEvent::HandoffResumed {
            handoff_id,
            tab_id,
            semantic_diff: post_diff,
        })
    }
}
