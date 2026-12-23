use browser_core::{TabId, TrustLevel};
use serde_json::json;

use crate::protocol::{AgentError, MAX_HANDOFF_WAIT_CAP_SECS, McpToolOutcome, McpToolResponse};

use super::super::{
    GovernanceCore, bounded_semantic_diff_json, parse_capped_wait_secs, parse_max_diff_nodes,
};

impl GovernanceCore {
    pub(crate) fn handle_handoff_status(
        &self,
        target_tab: TabId,
        is_waiting: bool,
        arguments: &serde_json::Value,
    ) -> Result<McpToolOutcome, AgentError> {
        let effective_wait_secs = parse_capped_wait_secs(arguments)?;

        if is_waiting {
            let ticket = self
                .active_handoff_tickets
                .get(&target_tab)
                .or_else(|| self.active_handoff_tickets.values().next())
                .map(|entry| &entry.ticket);
            return Ok(McpToolOutcome::Complete(McpToolResponse {
                success: true,
                payload: json!({
                    "status": "waiting_for_human",
                    "tab_id": target_tab,
                    "wait_cap_secs": MAX_HANDOFF_WAIT_CAP_SECS,
                    "effective_wait_secs": effective_wait_secs,
                    "ticket": ticket,
                }),
            }));
        }

        let requested_id = arguments
            .get("handoff_id")
            .and_then(serde_json::Value::as_str);
        let resumed_record = requested_id
            .and_then(|id| self.completed_handoffs.get(id))
            .or_else(|| {
                self.completed_handoffs
                    .values()
                    .find(|rec| rec.ticket.tab_id == target_tab)
            });

        if let Some(record) = resumed_record {
            Ok(McpToolOutcome::Complete(McpToolResponse {
                success: true,
                payload: json!({
                    "status": "resumed",
                    "tab_id": record.ticket.tab_id,
                    "handoff_id": record.ticket.handoff_id,
                    "wait_cap_secs": MAX_HANDOFF_WAIT_CAP_SECS,
                    "effective_wait_secs": effective_wait_secs,
                }),
            }))
        } else {
            Ok(McpToolOutcome::Complete(McpToolResponse {
                success: true,
                payload: json!({
                    "status": "active",
                    "tab_id": target_tab,
                    "wait_cap_secs": MAX_HANDOFF_WAIT_CAP_SECS,
                    "effective_wait_secs": effective_wait_secs,
                }),
            }))
        }
    }

    pub(crate) fn handle_resume_handoff(
        &mut self,
        is_waiting: bool,
        can_emit: bool,
        arguments: &serde_json::Value,
    ) -> Result<McpToolOutcome, AgentError> {
        let handoff_id = arguments
            .get("handoff_id")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| {
                AgentError::Protocol(
                    "resume_handoff requires string argument `handoff_id`".to_owned(),
                )
            })?;
        let request_state = arguments
            .get("request_state")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| {
                AgentError::Protocol(
                    "resume_handoff requires string argument `request_state`".to_owned(),
                )
            })?;
        let max_diff_nodes = parse_max_diff_nodes(arguments)?;

        if is_waiting {
            let matched_active = self
                .active_handoff_tickets
                .values()
                .find(|entry| entry.ticket.handoff_id == handoff_id)
                .map(|entry| entry.ticket.clone());
            return match matched_active {
                Some(ticket) if ticket.request_state == request_state => {
                    Ok(self.build_handoff_outcome(ticket))
                }
                Some(_) => Err(AgentError::Protocol(
                    "resume_handoff `request_state` does not match active handoff ticket"
                        .to_owned(),
                )),
                None => Err(AgentError::Protocol(format!(
                    "unknown active handoff_id `{handoff_id}`"
                ))),
            };
        }

        if !can_emit {
            return Err(AgentError::ZeroTokenSleepActive);
        }

        let Some(existing) = self.completed_handoffs.get(handoff_id) else {
            return Err(AgentError::Protocol(format!(
                "unknown or already consumed handoff_id `{handoff_id}`"
            )));
        };
        if existing.ticket.request_state != request_state {
            return Err(AgentError::Protocol(
                "resume_handoff `request_state` does not match completed handoff ticket".to_owned(),
            ));
        }

        let Some(record) = self.completed_handoffs.remove(handoff_id) else {
            return Err(AgentError::Protocol(format!(
                "unknown or already consumed handoff_id `{handoff_id}`"
            )));
        };
        self.completed_handoff_order.retain(|id| id != handoff_id);

        let (semantic_diff_json, truncated, total_changed_nodes) =
            if let Some(ref diff) = record.semantic_diff {
                bounded_semantic_diff_json(diff, max_diff_nodes)
            } else {
                (serde_json::Value::Null, false, 0)
            };

        Ok(McpToolOutcome::Complete(McpToolResponse {
            success: true,
            payload: json!({
                "status": "resumed",
                "handoff_id": record.ticket.handoff_id,
                "tab_id": record.ticket.tab_id,
                "url": record.url,
                "trust": TrustLevel::UntrustedWebContent,
                "content_tag": "UntrustedData",
                "semantic_diff": semantic_diff_json,
                "truncated": truncated,
                "total_changed_nodes": total_changed_nodes,
                "agent_message": record.ticket.agent_message,
                "human_decision": record.human_decision,
                "human_message": record.human_message,
                "terminal_result": record.terminal_result,
                "terminal_error": record.terminal_error,
            }),
        }))
    }

    /// Reads non-secret metadata for an active or recently completed handoff ticket URI
    /// (`browser://session/handoff/{handoff_id}`).
    pub(crate) fn read_handoff_ticket_resource(
        &self,
        handoff_id: &str,
    ) -> Result<serde_json::Value, AgentError> {
        if let Some(entry) = self
            .active_handoff_tickets
            .values()
            .find(|entry| entry.ticket.handoff_id == handoff_id)
        {
            return Ok(json!({
                "status": "waiting_for_human",
                "handoff_id": entry.ticket.handoff_id,
                "tab_id": entry.ticket.tab_id,
                "reason": entry.ticket.reason,
                "resource_uri": format!("browser://session/handoff/{}", entry.ticket.handoff_id),
                "local_ui_notice": entry.ticket.local_ui_notice,
                "agent_message": entry.ticket.agent_message,
                "wait_cap_secs": MAX_HANDOFF_WAIT_CAP_SECS,
            }));
        }
        if let Some(record) = self.completed_handoffs.get(handoff_id) {
            return Ok(json!({
                "status": "resumed",
                "handoff_id": record.ticket.handoff_id,
                "tab_id": record.ticket.tab_id,
                "reason": record.ticket.reason,
                "resource_uri": format!("browser://session/handoff/{}", record.ticket.handoff_id),
                "url": record.url,
                "agent_message": record.ticket.agent_message,
                "human_decision": record.human_decision,
                "human_message": record.human_message,
                "terminal_result": record.terminal_result,
                "terminal_error": record.terminal_error,
                "wait_cap_secs": MAX_HANDOFF_WAIT_CAP_SECS,
            }));
        }
        Err(AgentError::Protocol(format!(
            "unknown handoff ticket resource: {handoff_id}"
        )))
    }
}
