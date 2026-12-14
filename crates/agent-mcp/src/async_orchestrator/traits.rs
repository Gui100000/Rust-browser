use std::sync::Arc;
use std::sync::atomic::Ordering;

use browser_core::{AuditEventKind, AuditOutcome, HandoffState};
use web_engine::WebEngineFactory;

use crate::governance_core::{
    MAX_SUBSCRIPTIONS, attach_rollback_notice, audit_outcome_for_error, record_mcp_action_log,
    validate_resource_uri,
};
use crate::handoff_gate::BoxFuture;
use crate::protocol::{
    AgentError, AsyncCdpBridge, AsyncGroundingEndpoint, AsyncMcpServerInterface, CdpCommand,
    CdpResponse, GroundingRequest, GroundingResponse, McpElicitationRequest,
    McpResourceSubscription, McpToolCall, McpToolResponse,
};

use super::{AsyncSharedStateOrchestrator, AsyncTabSession};

impl<F: WebEngineFactory> AsyncMcpServerInterface for AsyncSharedStateOrchestrator<F> {
    fn handle_tool_call(
        &self,
        call: McpToolCall,
    ) -> BoxFuture<'_, Result<McpToolResponse, AgentError>> {
        Box::pin(async move {
            let actor = call.effective_actor();
            let trust = call.trust;
            let correlation_id = call.correlation_id.clone();
            let tool_name = call.tool_name.clone();
            let requested_tab = call.tab_id;
            let url_hint = call
                .arguments
                .get("url")
                .and_then(serde_json::Value::as_str)
                .map(str::to_owned);

            let mut result = self
                .handle_tool_call_inner(call, &actor, correlation_id.as_deref())
                .await;
            if let Ok((tab_id, ref mut response)) = result
                && !matches!(
                    tool_name.as_str(),
                    "rollback_agent_steps" | "list_action_checkpoints"
                )
                && let Ok(session) = self.tab_session(tab_id)
            {
                let notice = session.lock_state().gov.pending_rollback_notice.take();
                if let Some(notice) = notice {
                    attach_rollback_notice(response, &notice);
                }
            }
            let (audit_tab, outcome) = match &result {
                Ok((tab_id, _)) => (Some(*tab_id), AuditOutcome::Allowed),
                Err(err) => (
                    requested_tab.or_else(|| self.active_tab_id()),
                    audit_outcome_for_error(err),
                ),
            };
            let summary = match url_hint.as_deref() {
                Some(url) => format!("mcp tool `{tool_name}` ({url})"),
                None => format!("mcp tool `{tool_name}`"),
            };
            let active_mode = audit_tab.and_then(|tid| self.tab_session(tid).ok()).map_or(
                self.initial_mode,
                |session| match session.lock_state().handoff.state() {
                    HandoffState::Active { mode } => mode,
                    HandoffState::WaitingForHuman { previous_mode, .. } => previous_mode,
                },
            );
            record_mcp_action_log(
                &self.services.action_log,
                &actor,
                active_mode,
                trust,
                audit_tab,
                &tool_name,
                url_hint.as_deref(),
                summary.clone(),
                correlation_id.as_deref(),
                result.as_ref().err(),
            );
            self.services.record_audit(
                actor,
                trust,
                correlation_id.as_deref(),
                audit_tab,
                AuditEventKind::McpToolCall,
                outcome,
                summary,
            );
            result.map(|(_, response)| response)
        })
    }

    fn subscribe_resource<'a>(
        &'a self,
        resource_uri: &'a str,
    ) -> BoxFuture<'a, Result<McpResourceSubscription, AgentError>> {
        Box::pin(async move {
            let session = self.resolve_session(None)?;
            validate_resource_uri(resource_uri)?;
            let mut state = session.lock_state();
            if !state.handoff.can_emit_agent_updates() {
                return Err(AgentError::ZeroTokenSleepActive);
            }
            if let Some(existing) = state
                .subscriptions
                .iter()
                .find(|sub| sub.resource_uri == resource_uri)
            {
                return Ok(existing.clone());
            }
            if state.subscriptions.len() >= MAX_SUBSCRIPTIONS {
                return Err(AgentError::Protocol(format!(
                    "maximum active MCP resource subscriptions ({MAX_SUBSCRIPTIONS}) reached"
                )));
            }
            let id = self.next_subscription_id.fetch_add(1, Ordering::Relaxed);
            let sub = McpResourceSubscription {
                subscription_id: format!("sub-{id}"),
                resource_uri: resource_uri.to_owned(),
                paused_for_human: false,
            };
            state.subscriptions.push(sub.clone());
            Ok(sub)
        })
    }

    fn unsubscribe_resource<'a>(
        &'a self,
        subscription_id: &'a str,
    ) -> BoxFuture<'a, Result<bool, AgentError>> {
        Box::pin(async move {
            let sessions: Vec<Arc<AsyncTabSession<F::Engine>>> = {
                let reg = self.read_registry();
                reg.tabs.values().cloned().collect()
            };
            for session in sessions {
                let mut state = session.lock_state();
                let before = state.subscriptions.len();
                state
                    .subscriptions
                    .retain(|sub| sub.subscription_id != subscription_id);
                if state.subscriptions.len() < before {
                    return Ok(true);
                }
            }
            Ok(false)
        })
    }

    fn pending_elicitation(
        &self,
    ) -> BoxFuture<'_, Result<Option<McpElicitationRequest>, AgentError>> {
        Box::pin(async move {
            let (active_session, all_sessions) = {
                let reg = self.read_registry();
                let active = reg.active_tab_id.and_then(|id| reg.tabs.get(&id).cloned());
                let all: Vec<Arc<AsyncTabSession<F::Engine>>> =
                    reg.tabs.values().cloned().collect();
                (active, all)
            };
            if let Some(session) = active_session
                && let Some(req) = session.pending_elicitation()
            {
                return Ok(Some(req));
            }
            for session in all_sessions {
                if let Some(req) = session.pending_elicitation() {
                    return Ok(Some(req));
                }
            }
            Ok(None)
        })
    }
}

impl<F: WebEngineFactory> AsyncCdpBridge for AsyncSharedStateOrchestrator<F> {
    fn send_command(&self, command: CdpCommand) -> BoxFuture<'_, Result<CdpResponse, AgentError>> {
        Box::pin(async move {
            let actor = command.effective_actor();
            let trust = command.trust;
            let correlation_id = command.correlation_id.clone();
            let method = command.method.clone();
            let requested_tab = command.tab_id;
            let url_hint = command
                .params
                .get("url")
                .and_then(serde_json::Value::as_str)
                .map(str::to_owned);

            let result = self
                .send_cdp_inner(command, &actor, correlation_id.as_deref())
                .await;
            let (audit_tab, outcome) = match &result {
                Ok((tab_id, _)) => (Some(*tab_id), AuditOutcome::Allowed),
                Err(err) => (
                    requested_tab.or_else(|| self.active_tab_id()),
                    audit_outcome_for_error(err),
                ),
            };
            let summary = match url_hint {
                Some(url) => format!("cdp `{method}` ({url})"),
                None => format!("cdp `{method}`"),
            };
            self.services.record_audit(
                actor,
                trust,
                correlation_id.as_deref(),
                audit_tab,
                AuditEventKind::CdpCommand,
                outcome,
                summary,
            );
            result.map(|(_, resp)| resp)
        })
    }
}

impl<F: WebEngineFactory> AsyncGroundingEndpoint for AsyncSharedStateOrchestrator<F> {
    fn ground(
        &self,
        request: GroundingRequest,
    ) -> BoxFuture<'_, Result<GroundingResponse, AgentError>> {
        self.ground_with_attribution(request, None, None)
    }
}
