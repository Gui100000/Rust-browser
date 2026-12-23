//! Handoff lifecycle, control-mode transitions, Zero-Token Sleep subscriptions, and
//! interactive human navigation for [`SharedStateOrchestrator`].

mod control;
mod navigation;
mod resolution;
mod subscriptions;
#[cfg(test)]
mod tests;

use browser_core::{HandoffController, HandoffReason, HandoffState, TabId};
use web_engine::{SemanticGraph, WebEngineBackend};

use crate::governance_core::{GateOutcome, HandoffTriggerRequest};
use crate::protocol::{AgentError, ClientCapabilities, HandoffTicket};

use super::SharedStateOrchestrator;

impl<E: WebEngineBackend> SharedStateOrchestrator<E> {
    pub(super) fn apply_handoff_trigger(&mut self, trigger: HandoffTriggerRequest) {
        let tab_id = trigger.tab_id;
        let pending_terminal = trigger.pending_terminal;
        self.trigger_human_handoff_with_context(
            tab_id,
            trigger.reason,
            &trigger.prompt,
            trigger.actor,
            trigger.correlation_id,
            trigger.agent_message,
        );
        if let Some(pending) = pending_terminal
            && let Some(entry) = self.core.active_handoff_tickets.get_mut(&tab_id)
        {
            entry.pending_terminal = Some(*pending);
        }
    }

    pub(super) fn unwrap_gate<T>(&mut self, outcome: GateOutcome<T>) -> Result<T, AgentError> {
        match outcome {
            GateOutcome::Proceed(val) => Ok(val),
            GateOutcome::Reject {
                error,
                trigger_handoff,
            } => {
                if let Some(trigger) = trigger_handoff {
                    self.apply_handoff_trigger(trigger);
                }
                Err(error)
            }
        }
    }

    /// Returns a shared reference to the [`HandoffController`].
    #[must_use]
    pub const fn handoff(&self) -> &HandoffController {
        &self.handoff
    }

    /// Configures negotiated MCP `2026-07-28` [`ClientCapabilities`] for this session.
    pub const fn set_client_capabilities(&mut self, capabilities: ClientCapabilities) {
        self.core.client_capabilities = capabilities;
    }

    /// Returns the currently negotiated MCP `2026-07-28` [`ClientCapabilities`].
    #[must_use]
    pub const fn client_capabilities(&self) -> ClientCapabilities {
        self.core.client_capabilities
    }

    /// Returns the currently active non-blocking [`HandoffTicket`] for `tab_id`, if any.
    #[must_use]
    pub fn active_handoff_ticket(&self, tab_id: TabId) -> Option<&HandoffTicket> {
        self.core
            .active_handoff_tickets
            .get(&tab_id)
            .map(|entry| &entry.ticket)
    }

    fn issue_handoff_ticket(
        &mut self,
        tab_id: TabId,
        reason: HandoffReason,
        local_ui_notice: &str,
        agent_message: Option<String>,
    ) -> HandoffTicket {
        let (origin, graph) = self.tabs.get(&tab_id).map_or_else(
            || (String::new(), SemanticGraph::default()),
            |tab| (tab.gov.origin_str().to_owned(), tab.gov.graph_or_default()),
        );
        self.core.issue_handoff_ticket_with_message(
            tab_id,
            reason,
            local_ui_notice,
            origin,
            graph,
            agent_message,
        )
    }

    pub(super) fn current_or_issued_ticket_for_waiting(
        &mut self,
        preferred_tab: TabId,
    ) -> HandoffTicket {
        if let Some(entry) = self.core.active_handoff_tickets.get(&preferred_tab) {
            return entry.ticket.clone();
        }
        if let Some(entry) = self.core.active_handoff_tickets.values().next() {
            return entry.ticket.clone();
        }
        let reason = match self.handoff.state() {
            HandoffState::WaitingForHuman { reason, .. } => reason,
            HandoffState::Active { .. } => HandoffReason::UserRequested,
        };
        let (notice, agent_message) = self.pending_elicitation.as_ref().map_or_else(
            || {
                (
                    "Human intervention required in local browser UI.".to_owned(),
                    None,
                )
            },
            |req| (req.prompt.clone(), req.agent_message.clone()),
        );
        self.issue_handoff_ticket(preferred_tab, reason, &notice, agent_message)
    }
}
