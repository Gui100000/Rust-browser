use browser_core::{AuditEventKind, AuditOutcome};
use web_engine::WebEngineBackend;

use crate::governance_core::{
    MAX_SUBSCRIPTIONS, attach_rollback_notice, audit_outcome_for_error, validate_resource_uri,
};
use crate::protocol::{
    AgentError, CdpBridge, CdpCommand, CdpResponse, ClientCapabilities, GroundingEndpoint,
    GroundingRequest, GroundingResponse, McpElicitationRequest, McpResourceSubscription,
    McpServerInterface, McpToolCall, McpToolOutcome, McpToolResponse,
};

use super::super::SharedStateOrchestrator;

impl<E: WebEngineBackend> McpServerInterface for SharedStateOrchestrator<E> {
    fn handle_tool_call(&mut self, call: McpToolCall) -> Result<McpToolResponse, AgentError> {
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

        let mut result = self.handle_tool_call_inner(call, &actor, correlation_id.as_deref());
        let resolved_tab = requested_tab.unwrap_or(self.active_tab_id);
        if let Ok(ref mut response) = result
            && !matches!(
                tool_name.as_str(),
                "rollback_agent_steps" | "list_action_checkpoints"
            )
            && let Some(tab) = self.tabs.get_mut(&resolved_tab)
            && let Some(notice) = tab.gov.pending_rollback_notice.take()
        {
            attach_rollback_notice(response, &notice);
        }
        let outcome = match &result {
            Ok(_) => AuditOutcome::Allowed,
            Err(err) => audit_outcome_for_error(err),
        };
        let summary = match url_hint.as_deref() {
            Some(url) => format!("mcp tool `{tool_name}` ({url})"),
            None => format!("mcp tool `{tool_name}`"),
        };
        let audit_tab = requested_tab.or(Some(self.active_tab_id));
        self.services.record_browser_action(
            "mcp",
            &actor,
            self.current_control_mode(),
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
        result
    }

    fn call_tool_v2(&mut self, call: McpToolCall) -> Result<McpToolOutcome, AgentError> {
        SharedStateOrchestrator::call_tool_v2(self, call)
    }

    fn set_client_capabilities(&mut self, capabilities: ClientCapabilities) {
        SharedStateOrchestrator::set_client_capabilities(self, capabilities);
    }

    fn subscribe_resource(
        &mut self,
        resource_uri: &str,
    ) -> Result<McpResourceSubscription, AgentError> {
        if !self.handoff.can_emit_agent_updates() {
            return Err(AgentError::ZeroTokenSleepActive);
        }
        validate_resource_uri(resource_uri)?;
        if let Some(existing) = self
            .subscriptions
            .iter()
            .find(|sub| sub.resource_uri == resource_uri)
        {
            return Ok(existing.clone());
        }
        if self.subscriptions.len() >= MAX_SUBSCRIPTIONS {
            return Err(AgentError::Protocol(format!(
                "maximum active MCP resource subscriptions ({MAX_SUBSCRIPTIONS}) reached"
            )));
        }

        let id = self.next_subscription_id;
        self.next_subscription_id = self
            .next_subscription_id
            .checked_add(1)
            .ok_or_else(|| AgentError::Protocol("subscription ID counter exhausted".to_owned()))?;

        let sub = McpResourceSubscription {
            subscription_id: format!("sub-{id}"),
            resource_uri: resource_uri.to_owned(),
            paused_for_human: false,
        };
        self.subscriptions.push(sub.clone());
        Ok(sub)
    }

    fn unsubscribe_resource(&mut self, subscription_id: &str) -> Result<bool, AgentError> {
        let before = self.subscriptions.len();
        self.subscriptions.retain(|sub| {
            sub.subscription_id != subscription_id && sub.resource_uri != subscription_id
        });
        Ok(self.subscriptions.len() < before)
    }

    fn pending_elicitation(&self) -> Option<&McpElicitationRequest> {
        self.pending_elicitation.as_ref()
    }

    fn can_emit_agent_updates(&self) -> bool {
        self.handoff.can_emit_agent_updates()
    }

    fn accepted_subscription_filter(
        &self,
        filter: &crate::protocol::SubscriptionFilter,
    ) -> Result<(), AgentError> {
        SharedStateOrchestrator::accepted_subscription_filter(self, filter)
    }

    fn drain_subscription_events(
        &mut self,
        filter: &crate::protocol::SubscriptionFilter,
    ) -> Result<Vec<crate::protocol::SubscriptionEvent>, AgentError> {
        Ok(SharedStateOrchestrator::drain_subscription_events(
            self, filter,
        ))
    }

    fn list_resources(&self) -> Vec<serde_json::Value> {
        self.list_mcp_resources()
    }

    fn read_resource(&mut self, resource_uri: &str) -> Result<serde_json::Value, AgentError> {
        self.read_mcp_resource(resource_uri)
    }
}

impl<E: WebEngineBackend> CdpBridge for SharedStateOrchestrator<E> {
    fn dispatch_cdp(&mut self, command: CdpCommand) -> Result<CdpResponse, AgentError> {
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

        let result = self.dispatch_cdp_inner(command, &actor, correlation_id.as_deref());
        let outcome = match &result {
            Ok(_) => AuditOutcome::Allowed,
            Err(err) => audit_outcome_for_error(err),
        };
        let summary = match url_hint.as_deref() {
            Some(url) => format!("cdp `{method}` ({url})"),
            None => format!("cdp `{method}`"),
        };
        let audit_tab = requested_tab.or(Some(self.active_tab_id));
        self.services.record_browser_action(
            "cdp",
            &actor,
            self.current_control_mode(),
            trust,
            audit_tab,
            &method,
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
            AuditEventKind::CdpCommand,
            outcome,
            summary,
        );
        result
    }
}

impl<E: WebEngineBackend> GroundingEndpoint for SharedStateOrchestrator<E> {
    fn ground(&mut self, request: GroundingRequest) -> Result<GroundingResponse, AgentError> {
        self.ground_with_attribution(request, None, None)
    }
}
