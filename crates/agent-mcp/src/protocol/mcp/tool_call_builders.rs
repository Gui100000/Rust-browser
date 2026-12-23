//! Domain-specific [`McpToolCall`] constructors for multi-agent bridge, session handoff workspace,
//! browser action logs, and pre-authorization governance tools.

use browser_core::{
    ActionLogFileFormat, ActionLogFilter, ActionRiskLevel, ActionSensitivity, GrantDuration,
    PreAuthorizationScope, TrustLevel,
};

use crate::multi_agent_bridge::{
    BridgeChannelId, BridgeMessageRequest, HumanInterventionAction, ParticipantDescriptor,
};
use crate::session_handoff::{HandoffPacket, SessionHandoffId};

use super::tool_call::McpToolCall;

impl McpToolCall {
    /// Creates an MCP `bridge_register_participant` call registering a participant on the
    /// [`crate::MultiAgentBridge`].
    #[must_use]
    pub fn bridge_register_participant(
        descriptor: &ParticipantDescriptor,
        trust: TrustLevel,
    ) -> Self {
        Self {
            tool_name: "bridge_register_participant".to_owned(),
            arguments: serde_json::to_value(descriptor).unwrap_or_else(|_| serde_json::json!({})),
            trust,
            tab_id: None,
            actor: None,
            correlation_id: None,
        }
    }

    /// Creates an MCP `bridge_send_message` call publishing a message over the
    /// [`crate::MultiAgentBridge`].
    #[must_use]
    pub fn bridge_send_message(request: &BridgeMessageRequest) -> Self {
        Self {
            tool_name: "bridge_send_message".to_owned(),
            arguments: serde_json::to_value(request).unwrap_or_else(|_| serde_json::json!({})),
            trust: request.trust_level,
            tab_id: None,
            actor: None,
            correlation_id: None,
        }
    }

    /// Creates an MCP `bridge_inspect_stream` call querying a bounded live transcript snapshot
    /// from [`crate::MultiAgentBridge::inspect_live_stream`].
    #[must_use]
    pub fn bridge_inspect_stream(since_seq: u64, limit: usize, trust: TrustLevel) -> Self {
        Self {
            tool_name: "bridge_inspect_stream".to_owned(),
            arguments: serde_json::json!({
                "since_seq": since_seq,
                "limit": limit,
            }),
            trust,
            tab_id: None,
            actor: None,
            correlation_id: None,
        }
    }

    /// Creates an MCP `bridge_human_intervene` call executing a real-time
    /// [`HumanInterventionAction`] on `channel_id`.
    #[must_use]
    pub fn bridge_human_intervene(
        channel_id: &BridgeChannelId,
        action: &HumanInterventionAction,
        trust: TrustLevel,
    ) -> Self {
        Self {
            tool_name: "bridge_human_intervene".to_owned(),
            arguments: serde_json::json!({
                "channel_id": channel_id,
                "intervention": action,
            }),
            trust,
            tab_id: None,
            actor: None,
            correlation_id: None,
        }
    }

    /// Creates an MCP `handoff_workspace_save` call persisting a [`HandoffPacket`] in the
    /// browser-hosted [`crate::SessionHandoffWorkspace`].
    #[must_use]
    pub fn handoff_workspace_save(packet: &HandoffPacket, trust: TrustLevel) -> Self {
        Self {
            tool_name: "handoff_workspace_save".to_owned(),
            arguments: serde_json::json!({
                "packet": packet,
            }),
            trust,
            tab_id: None,
            actor: None,
            correlation_id: None,
        }
    }

    /// Creates an MCP `handoff_workspace_load` call loading either a specific [`SessionHandoffId`]
    /// or the latest saved [`HandoffPacket`] when `handoff_id` is `None`.
    #[must_use]
    pub fn handoff_workspace_load(
        handoff_id: Option<&SessionHandoffId>,
        include_markdown: bool,
        trust: TrustLevel,
    ) -> Self {
        let mut arguments = serde_json::json!({
            "include_markdown": include_markdown,
        });
        if let Some(id) = handoff_id
            && let serde_json::Value::Object(ref mut map) = arguments
        {
            map.insert(
                "handoff_id".to_owned(),
                serde_json::Value::String(id.as_str().to_owned()),
            );
        }
        Self {
            tool_name: "handoff_workspace_load".to_owned(),
            arguments,
            trust,
            tab_id: None,
            actor: None,
            correlation_id: None,
        }
    }

    /// Creates an MCP `handoff_workspace_list` call listing retained handoff packets.
    #[must_use]
    pub fn handoff_workspace_list(limit: Option<usize>, trust: TrustLevel) -> Self {
        let arguments = match limit {
            Some(limit) => serde_json::json!({ "limit": limit }),
            None => serde_json::json!({}),
        };
        Self {
            tool_name: "handoff_workspace_list".to_owned(),
            arguments,
            trust,
            tab_id: None,
            actor: None,
            correlation_id: None,
        }
    }

    /// Creates an MCP `handoff_workspace_delete` call deleting `handoff_id` from the workspace.
    #[must_use]
    pub fn handoff_workspace_delete(handoff_id: &SessionHandoffId, trust: TrustLevel) -> Self {
        Self {
            tool_name: "handoff_workspace_delete".to_owned(),
            arguments: serde_json::json!({
                "handoff_id": handoff_id.as_str(),
            }),
            trust,
            tab_id: None,
            actor: None,
            correlation_id: None,
        }
    }

    /// Creates an MCP `action_log_query` call querying [`browser_core::BrowserActionLogStore`]
    /// entries matching `filter`.
    #[must_use]
    pub fn action_log_query(filter: &ActionLogFilter, trust: TrustLevel) -> Self {
        Self {
            tool_name: "action_log_query".to_owned(),
            arguments: serde_json::json!({ "filter": filter }),
            trust,
            tab_id: None,
            actor: None,
            correlation_id: None,
        }
    }

    /// Creates an MCP `action_log_analyze` call analyzing [`browser_core::BrowserActionLogStore`]
    /// entries matching `filter`.
    #[must_use]
    pub fn action_log_analyze(filter: &ActionLogFilter, trust: TrustLevel) -> Self {
        Self {
            tool_name: "action_log_analyze".to_owned(),
            arguments: serde_json::json!({ "filter": filter }),
            trust,
            tab_id: None,
            actor: None,
            correlation_id: None,
        }
    }

    /// Creates an MCP `action_log_export` call exporting filtered action log entries in `format`.
    #[must_use]
    pub fn action_log_export(
        format: ActionLogFileFormat,
        filter: &ActionLogFilter,
        trust: TrustLevel,
    ) -> Self {
        Self {
            tool_name: "action_log_export".to_owned(),
            arguments: serde_json::json!({
                "format": format,
                "filter": filter,
            }),
            trust,
            tab_id: None,
            actor: None,
            correlation_id: None,
        }
    }

    /// Creates an MCP `action_log_delete` call deleting specific entry IDs (strictly requires
    /// [`TrustLevel::UserDirect`]).
    #[must_use]
    pub fn action_log_delete_ids(entry_ids: Vec<u64>, trust: TrustLevel) -> Self {
        Self {
            tool_name: "action_log_delete".to_owned(),
            arguments: serde_json::json!({
                "entry_ids": entry_ids,
            }),
            trust,
            tab_id: None,
            actor: None,
            correlation_id: None,
        }
    }

    /// Creates an MCP `action_log_delete` call deleting all entries matching `filter` (strictly
    /// requires [`TrustLevel::UserDirect`]).
    #[must_use]
    pub fn action_log_delete_by_filter(filter: &ActionLogFilter, trust: TrustLevel) -> Self {
        Self {
            tool_name: "action_log_delete".to_owned(),
            arguments: serde_json::json!({
                "filter": filter,
            }),
            trust,
            tab_id: None,
            actor: None,
            correlation_id: None,
        }
    }

    /// Creates an MCP `action_log_delete` call clearing all entries in the action log store
    /// (strictly requires [`TrustLevel::UserDirect`]).
    #[must_use]
    pub fn action_log_clear_all(trust: TrustLevel) -> Self {
        Self {
            tool_name: "action_log_delete".to_owned(),
            arguments: serde_json::json!({
                "clear_all": true,
            }),
            trust,
            tab_id: None,
            actor: None,
            correlation_id: None,
        }
    }

    /// Creates an MCP `pre_auth_check` call evaluating a candidate action against
    /// [`browser_core::PreAuthorizationStore`].
    #[must_use]
    pub fn pre_auth_check(
        origin: impl Into<String>,
        action_kind: impl Into<String>,
        sensitivity: ActionSensitivity,
        actor: Option<String>,
        session_id: Option<String>,
        trust: TrustLevel,
    ) -> Self {
        let mut arguments = serde_json::json!({
            "origin": origin.into(),
            "action_kind": action_kind.into(),
            "sensitivity": sensitivity,
        });
        if let serde_json::Value::Object(ref mut map) = arguments {
            if let Some(a) = actor {
                map.insert("actor".to_owned(), serde_json::Value::String(a));
            }
            if let Some(s) = session_id {
                map.insert("session_id".to_owned(), serde_json::Value::String(s));
            }
        }
        Self {
            tool_name: "pre_auth_check".to_owned(),
            arguments,
            trust,
            tab_id: None,
            actor: None,
            correlation_id: None,
        }
    }

    /// Creates an MCP `pre_auth_grant` call minting a human pre-authorization grant (strictly
    /// requires [`TrustLevel::UserDirect`]).
    #[must_use]
    pub fn pre_auth_grant(
        scope: &PreAuthorizationScope,
        duration: &GrantDuration,
        max_risk_level: ActionRiskLevel,
        human_rationale: impl Into<String>,
        trust: TrustLevel,
    ) -> Self {
        Self {
            tool_name: "pre_auth_grant".to_owned(),
            arguments: serde_json::json!({
                "origin": scope.origin,
                "action_kind": scope.action_kind,
                "actor": scope.actor,
                "duration": duration,
                "max_risk_level": max_risk_level,
                "human_rationale": human_rationale.into(),
            }),
            trust,
            tab_id: None,
            actor: None,
            correlation_id: None,
        }
    }

    /// Creates an MCP `pre_auth_revoke` call revoking a single grant by `grant_id` (strictly
    /// requires [`TrustLevel::UserDirect`]).
    #[must_use]
    pub fn pre_auth_revoke(grant_id: impl Into<String>, trust: TrustLevel) -> Self {
        Self {
            tool_name: "pre_auth_revoke".to_owned(),
            arguments: serde_json::json!({
                "grant_id": grant_id.into(),
            }),
            trust,
            tab_id: None,
            actor: None,
            correlation_id: None,
        }
    }

    /// Creates an MCP `pre_auth_revoke` call revoking all session-scoped grants bound to
    /// `session_id` (strictly requires [`TrustLevel::UserDirect`]).
    #[must_use]
    pub fn pre_auth_revoke_session(session_id: impl Into<String>, trust: TrustLevel) -> Self {
        Self {
            tool_name: "pre_auth_revoke".to_owned(),
            arguments: serde_json::json!({
                "session_id": session_id.into(),
            }),
            trust,
            tab_id: None,
            actor: None,
            correlation_id: None,
        }
    }
}
