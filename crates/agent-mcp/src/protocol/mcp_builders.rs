//! Builder methods on [`McpToolCall`] for per-tab dual/secondary context isolation and
//! bidirectional authorization messages.

use browser_core::{
    ActionRiskLevel, HumanAuthorizationResponse, PreAuthorizationScope, SelectiveCopyItem,
    TabContextMode, TrustLevel,
};

use super::McpToolCall;

impl McpToolCall {
    /// Attaches an optional `agent_message` (Agent -> Human rationale, validated and sanitized to
    /// `<= 1,000` chars during dispatch) to this MCP tool call's arguments.
    #[must_use]
    pub fn with_agent_message(mut self, message: impl Into<String>) -> Self {
        if let Some(obj) = self.arguments.as_object_mut() {
            obj.insert(
                "agent_message".to_owned(),
                serde_json::Value::String(message.into()),
            );
        }
        self
    }

    /// Returns the raw `agent_message` argument string if present on this MCP tool call.
    #[must_use]
    pub fn agent_message(&self) -> Option<&str> {
        self.arguments
            .get("agent_message")
            .and_then(serde_json::Value::as_str)
    }

    /// Creates an MCP `tab_context_inspect` call inspecting per-tab context isolation metadata
    /// (mode, partition IDs, risk ack, copy counts, and redacted audit log) without exposing
    /// raw secrets.
    #[must_use]
    pub fn tab_context_inspect(trust: TrustLevel) -> Self {
        Self {
            tool_name: "tab_context_inspect".to_owned(),
            arguments: serde_json::json!({}),
            trust,
            tab_id: None,
            actor: None,
            correlation_id: None,
        }
    }

    /// Creates an MCP `tab_context_set_mode` call switching a tab's [`TabContextMode`] (strictly
    /// requires [`TrustLevel::UserDirect`] and an explicit `risk_acknowledgment` for
    /// [`TabContextMode::UnifiedShared`]).
    #[must_use]
    pub fn tab_context_set_mode(
        mode: TabContextMode,
        risk_acknowledgment: Option<String>,
        trust: TrustLevel,
    ) -> Self {
        let mut arguments = serde_json::json!({ "mode": mode });
        if let Some(ack) = risk_acknowledgment
            && let Some(obj) = arguments.as_object_mut()
        {
            obj.insert(
                "risk_acknowledgment".to_owned(),
                serde_json::Value::String(ack),
            );
        }
        Self {
            tool_name: "tab_context_set_mode".to_owned(),
            arguments,
            trust,
            tab_id: None,
            actor: None,
            correlation_id: None,
        }
    }

    /// Creates an MCP `tab_context_selective_copy` call copying a single [`SelectiveCopyItem`]
    /// from Human -> Agent (strictly requires [`TrustLevel::UserDirect`]).
    #[must_use]
    pub fn tab_context_selective_copy(item: &SelectiveCopyItem, trust: TrustLevel) -> Self {
        Self {
            tool_name: "tab_context_selective_copy".to_owned(),
            arguments: serde_json::json!({ "item": item }),
            trust,
            tab_id: None,
            actor: None,
            correlation_id: None,
        }
    }

    /// Creates an MCP `pre_auth_respond` call applying a [`HumanAuthorizationResponse`] (any of
    /// the 5 [`browser_core::HumanAuthorizationDecision`] variants plus optional `human_message`
    /// <= 1,000 chars; strictly requires [`TrustLevel::UserDirect`]).
    #[must_use]
    pub fn pre_auth_respond(
        scope: &PreAuthorizationScope,
        max_risk_level: ActionRiskLevel,
        human_rationale: impl Into<String>,
        response: &HumanAuthorizationResponse,
        trust: TrustLevel,
    ) -> Self {
        Self {
            tool_name: "pre_auth_respond".to_owned(),
            arguments: serde_json::json!({
                "scope": scope,
                "max_risk_level": max_risk_level,
                "human_rationale": human_rationale.into(),
                "response": response,
            }),
            trust,
            tab_id: None,
            actor: None,
            correlation_id: None,
        }
    }
}
