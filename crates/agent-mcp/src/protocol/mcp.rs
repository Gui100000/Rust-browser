use browser_core::{
    ActionLogFileFormat, ActionLogFilter, ActionRiskLevel, ActionSensitivity, ActorIdentity,
    ControlMode, GrantDuration, HandoffReason, HumanAuthorizationDecision, PreAuthorizationScope,
    TabId, TrustLevel,
};
use serde::{Deserialize, Serialize};
use web_engine::SemanticDiff;

use crate::handoff_gate::BoxFuture;
use crate::multi_agent_bridge::{
    BridgeChannelId, BridgeMessageRequest, HumanInterventionAction, ParticipantDescriptor,
};
use crate::session_handoff::{HandoffPacket, SessionHandoffId};

use super::{AgentError, default_untrusted_trust_level};

/// Negotiated MCP `2026-07-28` client capabilities governing non-blocking handoff
/// outcomes and event-driven `subscriptions/listen` wakeups.
///
/// Defaults to both capabilities disabled (`false`) so minimal MCP clients automatically
/// receive structured [`McpToolOutcome::WaitingForHumanFallback`] tickets instead of
/// encountering `CapabilityNotSupported` failures.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClientCapabilities {
    /// Whether the client advertises MCP `2026-07-28` `InputRequired` support.
    #[serde(default)]
    pub supports_input_required: bool,
    /// Whether the client advertises MCP `2026-07-28` `subscriptions/listen` wakeup support.
    #[serde(default)]
    pub supports_subscriptions_listen: bool,
}

impl ClientCapabilities {
    /// Returns minimal client capabilities with both `InputRequired` and `subscriptions/listen` disabled.
    #[must_use]
    pub const fn minimal() -> Self {
        Self {
            supports_input_required: false,
            supports_subscriptions_listen: false,
        }
    }

    /// Returns full MCP `2026-07-28` client capabilities with `InputRequired` and `subscriptions/listen` enabled.
    #[must_use]
    pub const fn mcp_2026_07_28() -> Self {
        Self {
            supports_input_required: true,
            supports_subscriptions_listen: true,
        }
    }
}

/// Non-blocking handoff ticket issued when the browser enters `WaitingForHuman`.
///
/// Tickets never contain credentials, 2FA codes, payment details, or MCP form-mode
/// credential schemas; sensitive input remains strictly inside the local browser UI.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HandoffTicket {
    /// Unique identifier for this human handoff session.
    pub handoff_id: String,
    /// Opaque correlation token passed to `resume_handoff` after human intervention completes.
    pub request_state: String,
    /// Tab that triggered or owns this human handoff pause.
    pub tab_id: TabId,
    /// Structured reason why autonomous execution paused for human intervention.
    pub reason: HandoffReason,
    /// Human-readable notice directing the operator to the local browser UI window.
    pub local_ui_notice: String,
    /// Maximum bounded wait duration in seconds (`<= 25`) for `handoff_status` fallback polling.
    pub wait_cap_secs: u64,
    /// Optional sanitized rationale from the agent (up to 1,000 chars) explaining why it is
    /// requesting human authorization or proposing fallback alternatives.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_message: Option<String>,
}

/// Structured receipt returned when a human operator resolves a pending handoff using a
/// [`browser_core::HumanAuthorizationResponse`] (all five [`HumanAuthorizationDecision`] variants
/// plus optional sanitized `human_message` up to 1,000 chars).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HandoffResolutionReceipt {
    /// Tab whose pending handoff was resolved.
    pub tab_id: TabId,
    /// Identifier of the completed [`HandoffTicket`], if one was active.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub handoff_id: Option<String>,
    /// Resulting active [`ControlMode`] after resolution.
    pub next_mode: ControlMode,
    /// Explicit human authorization decision (`AllowOnce`, `AllowTimes`, `AllowForSession`,
    /// `AllowPermanently`, or `Deny`).
    pub decision: HumanAuthorizationDecision,
    /// Optional sanitized message from the human operator back to the agent (up to 1,000 chars).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub human_message: Option<String>,
    /// Optional sanitized message originally provided by the agent when requesting approval.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_message: Option<String>,
}

/// Allowed non-credential input modes for MCP `2026-07-28` `InputRequired` descriptors.
///
/// Explicitly forbids MCP form-mode collection of credentials, 2FA codes, or payment
/// details; human operators complete sensitive flows exclusively in the local browser UI.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InputRequestMode {
    /// Directs the human operator to complete the intervention in the local browser UI window.
    LocalUiHandoff,
    /// Provides a non-credential URL-navigation notice; accepting the URL notice never implies
    /// task completion.
    UrlNavigationNotice,
}

/// Non-credential input descriptor attached to [`McpToolOutcome::InputRequired`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InputRequestDescriptor {
    /// Unique identifier for this input request within the handoff turn.
    pub request_id: String,
    /// Human-readable prompt explaining what action to complete in the local browser UI.
    pub prompt: String,
    /// Allowed non-credential handoff mode (local UI or URL-navigation notice only).
    pub mode: InputRequestMode,
}

/// Tagged MCP `2026-07-28` tool execution outcome supporting non-blocking human handoffs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum McpToolOutcome {
    /// Tool invocation completed synchronously with a structured [`McpToolResponse`].
    Complete(McpToolResponse),
    /// Non-blocking MCP `2026-07-28` `InputRequired` result returned to capable clients
    /// without invoking blocking server-to-client `elicit` calls.
    InputRequired {
        /// Non-blocking handoff ticket containing `handoff_id` and opaque `request_state`.
        ticket: HandoffTicket,
        /// Non-credential local-UI or URL-navigation input descriptors for the operator.
        input_requests: Vec<InputRequestDescriptor>,
    },
    /// Non-blocking structured fallback returned to minimal MCP clients that omit
    /// `InputRequired` capability, avoiding `CapabilityNotSupported` failures.
    WaitingForHumanFallback {
        /// Non-blocking handoff ticket for bounded `handoff_status` / `resume_handoff` flows.
        ticket: HandoffTicket,
    },
}

/// Category of event delivered over MCP `2026-07-28` `subscriptions/listen`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SubscriptionEventKind {
    /// Single wakeup event emitted when human intervention completes and agent control resumes.
    HandoffResumed,
    /// Incremental semantic diff update available while agent emissions are active.
    SemanticDiffAvailable,
}

/// Filter validated by MCP `2026-07-28` `subscriptions/listen` (`accepted_subscription_filter`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubscriptionFilter {
    /// Optional `browser://` resource URI prefix filter.
    #[serde(default)]
    pub resource_uri_prefix: Option<String>,
    /// Optional [`TabId`] filter restricting delivery to a single tab.
    #[serde(default)]
    pub tab_id: Option<TabId>,
    /// Optional list of allowed [`SubscriptionEventKind`] values; empty matches all event kinds.
    #[serde(default)]
    pub event_kinds: Vec<SubscriptionEventKind>,
}

impl SubscriptionFilter {
    /// Returns `true` if `event` satisfies all configured filter predicates.
    #[must_use]
    pub fn matches(&self, event: &SubscriptionEvent) -> bool {
        if let Some(tab_id) = self.tab_id
            && event.tab_id() != tab_id
        {
            return false;
        }
        if !self.event_kinds.is_empty() && !self.event_kinds.contains(&event.kind()) {
            return false;
        }
        if let Some(ref prefix) = self.resource_uri_prefix
            && !event.resource_uri().starts_with(prefix)
        {
            return false;
        }
        true
    }
}

/// Event emitted over MCP `2026-07-28` `subscriptions/listen`.
///
/// Under Zero-Token Sleep, no events are ever drained while
/// `HandoffController::can_emit_agent_updates()` is `false`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum SubscriptionEvent {
    /// Single wakeup event emitted when human intervention completes and agent control resumes.
    HandoffResumed {
        /// Identifier of the completed handoff ticket.
        handoff_id: String,
        /// Tab associated with the completed handoff.
        tab_id: TabId,
        /// Optional post-handoff [`SemanticDiff`] (untrusted web content provenance).
        semantic_diff: Option<SemanticDiff>,
    },
    /// Incremental [`SemanticDiff`] update available during active agent execution.
    SemanticDiffAvailable {
        /// Tab whose semantic graph changed.
        tab_id: TabId,
        /// Incremental semantic diff for the tab.
        diff: SemanticDiff,
    },
}

impl SubscriptionEvent {
    /// Returns the [`TabId`] associated with this subscription event.
    #[must_use]
    pub const fn tab_id(&self) -> TabId {
        match self {
            Self::HandoffResumed { tab_id, .. } | Self::SemanticDiffAvailable { tab_id, .. } => {
                *tab_id
            }
        }
    }

    /// Returns the [`SubscriptionEventKind`] for this event.
    #[must_use]
    pub const fn kind(&self) -> SubscriptionEventKind {
        match self {
            Self::HandoffResumed { .. } => SubscriptionEventKind::HandoffResumed,
            Self::SemanticDiffAvailable { .. } => SubscriptionEventKind::SemanticDiffAvailable,
        }
    }

    /// Returns the canonical `browser://` resource URI associated with this event.
    #[must_use]
    pub fn resource_uri(&self) -> String {
        match self {
            Self::HandoffResumed { handoff_id, .. } => {
                format!("browser://session/handoff/{handoff_id}")
            }
            Self::SemanticDiffAvailable { tab_id, .. } => {
                format!("browser://session/semantic-diff/tab-{}", tab_id.0)
            }
        }
    }
}

/// MCP Elicitation request emitted when the browser transitions into `WaitingForHuman`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct McpElicitationRequest {
    /// Tab that triggered the human-intervention pause.
    pub tab_id: TabId,
    /// Structured reason for pausing autonomous execution.
    pub reason: HandoffReason,
    /// Human-readable prompt explaining what action is requested from the operator.
    pub prompt: String,
    /// Optional [`ActorIdentity`] that triggered the handoff; defaults fail-closed to
    /// [`ActorIdentity::AnonymousUntrusted`] when omitted.
    #[serde(default)]
    pub actor: Option<ActorIdentity>,
    /// Optional correlation identifier linking this elicitation to the originating request.
    #[serde(default)]
    pub correlation_id: Option<String>,
    /// Optional sanitized rationale from the agent (up to 1,000 chars) explaining why it is
    /// requesting human authorization.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_message: Option<String>,
}

impl McpElicitationRequest {
    /// Returns the explicit [`ActorIdentity`] or fails closed to [`ActorIdentity::AnonymousUntrusted`].
    #[must_use]
    pub fn effective_actor(&self) -> ActorIdentity {
        self.actor.clone().unwrap_or_default()
    }
}

/// MCP Resource Subscription descriptor for semantic diff updates.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct McpResourceSubscription {
    /// Unique identifier assigned to the active subscription.
    pub subscription_id: String,
    /// Validated `browser://` resource URI being observed.
    pub resource_uri: String,
    /// Whether diff notifications are currently suspended under Zero-Token Sleep or human GUI mode.
    pub paused_for_human: bool,
}

/// Inbound MCP tool invocation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct McpToolCall {
    /// Name of the MCP tool to invoke (e.g., `"navigate"`, `"get_semantic_diff"`, `"noop_probe"`).
    pub tool_name: String,
    /// JSON arguments object passed to the tool handler.
    pub arguments: serde_json::Value,
    /// Data provenance trust level; deserializes fail-closed to [`TrustLevel::UntrustedWebContent`].
    #[serde(default = "default_untrusted_trust_level")]
    pub trust: TrustLevel,
    /// Optional target [`TabId`]; defaults to the orchestrator's active tab when `None`.
    #[serde(default)]
    pub tab_id: Option<TabId>,
    /// Optional [`ActorIdentity`] initiating this tool call; defaults fail-closed to
    /// [`ActorIdentity::AnonymousUntrusted`] when omitted.
    #[serde(default)]
    pub actor: Option<ActorIdentity>,
    /// Optional correlation identifier for compliance audit tracing.
    #[serde(default)]
    pub correlation_id: Option<String>,
}

impl McpToolCall {
    /// Creates an MCP `navigate` tool call targeting `url`.
    #[must_use]
    pub fn navigate(url: impl Into<String>, trust: TrustLevel) -> Self {
        Self {
            tool_name: "navigate".to_owned(),
            arguments: serde_json::json!({ "url": url.into() }),
            trust,
            tab_id: None,
            actor: None,
            correlation_id: None,
        }
    }

    /// Creates an MCP `noop_probe` tool call.
    #[must_use]
    pub fn noop_probe(trust: TrustLevel) -> Self {
        Self {
            tool_name: "noop_probe".to_owned(),
            arguments: serde_json::json!({}),
            trust,
            tab_id: None,
            actor: None,
            correlation_id: None,
        }
    }

    /// Creates an MCP `handoff_status` tool call with an optional requested wait cap in seconds.
    #[must_use]
    pub fn handoff_status(wait_secs: Option<u64>) -> Self {
        let arguments = match wait_secs {
            Some(secs) => serde_json::json!({ "wait_secs": secs }),
            None => serde_json::json!({}),
        };
        Self {
            tool_name: "handoff_status".to_owned(),
            arguments,
            trust: TrustLevel::UserDirect,
            tab_id: None,
            actor: None,
            correlation_id: None,
        }
    }

    /// Creates an MCP `resume_handoff` tool call correlating `handoff_id` and `request_state`.
    #[must_use]
    pub fn resume_handoff(handoff_id: impl Into<String>, request_state: impl Into<String>) -> Self {
        Self {
            tool_name: "resume_handoff".to_owned(),
            arguments: serde_json::json!({
                "handoff_id": handoff_id.into(),
                "request_state": request_state.into(),
            }),
            trust: TrustLevel::UserDirect,
            tab_id: None,
            actor: None,
            correlation_id: None,
        }
    }

    /// Creates an MCP `run_wasi_tool` call targeting `module_id` with explicit [`TrustLevel`].
    #[must_use]
    pub fn run_wasi_tool(module_id: impl Into<String>, trust: TrustLevel) -> Self {
        Self {
            tool_name: "run_wasi_tool".to_owned(),
            arguments: serde_json::json!({ "module_id": module_id.into() }),
            trust,
            tab_id: None,
            actor: None,
            correlation_id: None,
        }
    }

    /// Attaches a standard RFC 4648 base64-encoded WebAssembly `module_bytes` payload to a
    /// `run_wasi_tool` call.
    #[must_use]
    pub fn with_wasi_module_bytes_base64(mut self, module_bytes_base64: impl Into<String>) -> Self {
        if let Some(obj) = self.arguments.as_object_mut() {
            obj.insert(
                "module_bytes".to_owned(),
                serde_json::Value::String(module_bytes_base64.into()),
            );
        }
        self
    }

    /// Creates an MCP `run_terminal_command` call targeting `program` and `args` with explicit [`TrustLevel`].
    #[must_use]
    pub fn run_terminal_command(
        program: impl Into<String>,
        args: Vec<String>,
        trust: TrustLevel,
    ) -> Self {
        Self {
            tool_name: "run_terminal_command".to_owned(),
            arguments: serde_json::json!({
                "program": program.into(),
                "args": args,
            }),
            trust,
            tab_id: None,
            actor: None,
            correlation_id: None,
        }
    }

    /// Creates an MCP `list_action_checkpoints` read-only inspection call.
    #[must_use]
    pub fn list_action_checkpoints(trust: TrustLevel) -> Self {
        Self {
            tool_name: "list_action_checkpoints".to_owned(),
            arguments: serde_json::json!({}),
            trust,
            tab_id: None,
            actor: None,
            correlation_id: None,
        }
    }

    /// Creates an MCP `rollback_agent_steps` call requesting a human-authorized rollback of
    /// `steps` mutating actions with a mandatory `human_reason`.
    #[must_use]
    pub fn rollback_agent_steps(
        steps: usize,
        human_reason: impl Into<String>,
        trust: TrustLevel,
    ) -> Self {
        Self {
            tool_name: "rollback_agent_steps".to_owned(),
            arguments: serde_json::json!({
                "steps": steps,
                "human_reason": human_reason.into(),
            }),
            trust,
            tab_id: None,
            actor: None,
            correlation_id: None,
        }
    }

    /// Creates an MCP `rollback_agent_steps` call targeting a specific checkpoint ID with a
    /// mandatory `human_reason`.
    #[must_use]
    pub fn restore_to_checkpoint(
        checkpoint_id: u64,
        human_reason: impl Into<String>,
        trust: TrustLevel,
    ) -> Self {
        Self {
            tool_name: "rollback_agent_steps".to_owned(),
            arguments: serde_json::json!({
                "checkpoint_id": checkpoint_id,
                "human_reason": human_reason.into(),
            }),
            trust,
            tab_id: None,
            actor: None,
            correlation_id: None,
        }
    }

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

    /// Targets this MCP tool call at a specific registered [`TabId`].
    #[must_use]
    pub const fn with_tab_id(mut self, tab_id: TabId) -> Self {
        self.tab_id = Some(tab_id);
        self
    }

    /// Attaches an explicit [`ActorIdentity`] to this MCP tool call.
    #[must_use]
    pub fn with_actor(mut self, actor: ActorIdentity) -> Self {
        self.actor = Some(actor);
        self
    }

    /// Attaches an audit correlation identifier to this MCP tool call.
    #[must_use]
    pub fn with_correlation_id(mut self, correlation_id: impl Into<String>) -> Self {
        self.correlation_id = Some(correlation_id.into());
        self
    }

    /// Returns the explicit [`ActorIdentity`] or fails closed to [`ActorIdentity::AnonymousUntrusted`].
    #[must_use]
    pub fn effective_actor(&self) -> ActorIdentity {
        self.actor.clone().unwrap_or_default()
    }
}

/// Outbound MCP tool response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct McpToolResponse {
    /// Whether the tool invocation completed successfully.
    pub success: bool,
    /// Structured JSON payload returned to the MCP client.
    pub payload: serde_json::Value,
}

/// Trait boundary for `rmcp` v2.2+ MCP server integration (Elicitation + Subscriptions).
pub trait McpServerInterface: Send + Sync {
    /// Dispatches an inbound [`McpToolCall`] after enforcing Zero-Token Sleep, navigation policy,
    /// taint firewall rules, lifecycle hooks, and the anti-loop circuit breaker.
    fn handle_tool_call(&mut self, call: McpToolCall) -> Result<McpToolResponse, AgentError>;
    /// Dispatches an inbound [`McpToolCall`] using the non-blocking MCP `2026-07-28`
    /// [`McpToolOutcome`] contract.
    ///
    /// By default, delegates to [`Self::handle_tool_call`] and wraps successful responses in
    /// [`McpToolOutcome::Complete`]. Implementations supporting non-blocking handoff tickets
    /// (such as [`crate::SharedStateOrchestrator`]) override this method.
    fn call_tool_v2(&mut self, call: McpToolCall) -> Result<McpToolOutcome, AgentError> {
        self.handle_tool_call(call).map(McpToolOutcome::Complete)
    }
    /// Updates negotiated MCP `2026-07-28` [`ClientCapabilities`] after an `initialize` handshake.
    ///
    /// The default implementation is a no-op for minimal servers that do not track per-session
    /// client capability negotiation.
    fn set_client_capabilities(&mut self, _capabilities: ClientCapabilities) {}
    /// Registers a bounded `browser://` resource subscription for semantic diff notifications.
    fn subscribe_resource(
        &mut self,
        resource_uri: &str,
    ) -> Result<McpResourceSubscription, AgentError>;
    /// Removes an active subscription by ID, returning `true` if a subscription was removed.
    fn unsubscribe_resource(&mut self, subscription_id: &str) -> Result<bool, AgentError>;
    /// Returns the currently pending [`McpElicitationRequest`] while paused for human review, if any.
    fn pending_elicitation(&self) -> Option<&McpElicitationRequest>;

    /// Returns whether outbound agent updates (DOM diffs, resource reads, subscription events)
    /// are currently permitted (false during Zero-Token Sleep or `HumanGui` mode).
    fn can_emit_agent_updates(&self) -> bool {
        true
    }

    /// Validates a [`SubscriptionFilter`] for MCP `2026-07-28` `subscriptions/listen`.
    fn accepted_subscription_filter(&self, _filter: &SubscriptionFilter) -> Result<(), AgentError> {
        Ok(())
    }

    /// Drains queued [`SubscriptionEvent`] values matching `filter`, suppressing all events
    /// while Zero-Token Sleep is active.
    fn drain_subscription_events(
        &mut self,
        _filter: &SubscriptionFilter,
    ) -> Result<Vec<SubscriptionEvent>, AgentError> {
        Ok(Vec::new())
    }

    /// Lists available `browser://` resource descriptors for `resources/list`.
    fn list_resources(&self) -> Vec<serde_json::Value> {
        Vec::new()
    }

    /// Lists canonical `browser://` resource URI templates for `resources/templates/list`.
    fn list_resource_templates(&self) -> Vec<serde_json::Value> {
        super::jsonrpc_resources::default_resource_templates()
    }

    /// Reads a `browser://` resource URI for `resources/read`, enforcing Zero-Token Sleep.
    fn read_resource(&mut self, resource_uri: &str) -> Result<serde_json::Value, AgentError> {
        Err(AgentError::Protocol(format!(
            "resource not found: {resource_uri}"
        )))
    }
}

/// Runtime-agnostic async trait boundary for `rmcp` v2.2+ MCP server integration.
///
/// Uses `&self` receivers and [`BoxFuture`] so implementations can wrap
/// `Arc<std::sync::Mutex<SharedStateOrchestrator<E>>>` or future per-tab actor handles without
/// introducing any async runtime dependency into `agent-mcp`.
pub trait AsyncMcpServerInterface: Send + Sync {
    /// Asynchronously dispatches an inbound [`McpToolCall`] after enforcing Zero-Token Sleep,
    /// navigation policy, taint firewall rules, lifecycle hooks, and the anti-loop circuit breaker.
    fn handle_tool_call(
        &self,
        call: McpToolCall,
    ) -> BoxFuture<'_, Result<McpToolResponse, AgentError>>;

    /// Asynchronously dispatches an inbound [`McpToolCall`] using the non-blocking MCP `2026-07-28`
    /// [`McpToolOutcome`] contract.
    ///
    /// By default, delegates to [`Self::handle_tool_call`] and wraps successful responses in
    /// [`McpToolOutcome::Complete`].
    fn call_tool_v2(&self, call: McpToolCall) -> BoxFuture<'_, Result<McpToolOutcome, AgentError>> {
        Box::pin(async move {
            self.handle_tool_call(call)
                .await
                .map(McpToolOutcome::Complete)
        })
    }

    /// Asynchronously updates negotiated MCP `2026-07-28` [`ClientCapabilities`] after an
    /// `initialize` handshake.
    fn set_client_capabilities(
        &self,
        _capabilities: ClientCapabilities,
    ) -> BoxFuture<'_, Result<(), AgentError>> {
        Box::pin(async { Ok(()) })
    }

    /// Asynchronously registers a bounded `browser://` resource subscription for semantic diff
    /// notifications.
    fn subscribe_resource<'a>(
        &'a self,
        resource_uri: &'a str,
    ) -> BoxFuture<'a, Result<McpResourceSubscription, AgentError>>;

    /// Asynchronously removes an active subscription by ID, returning `true` if removed.
    fn unsubscribe_resource<'a>(
        &'a self,
        subscription_id: &'a str,
    ) -> BoxFuture<'a, Result<bool, AgentError>>;

    /// Asynchronously validates a [`SubscriptionFilter`] for MCP `2026-07-28`
    /// `subscriptions/listen`.
    fn accepted_subscription_filter<'a>(
        &'a self,
        _filter: &'a SubscriptionFilter,
    ) -> BoxFuture<'a, Result<(), AgentError>> {
        Box::pin(async { Ok(()) })
    }

    /// Asynchronously drains queued [`SubscriptionEvent`] values matching `filter`, suppressing
    /// events for tabs paused in Zero-Token Sleep.
    fn drain_subscription_events<'a>(
        &'a self,
        _filter: &'a SubscriptionFilter,
    ) -> BoxFuture<'a, Result<Vec<SubscriptionEvent>, AgentError>> {
        Box::pin(async { Ok(Vec::new()) })
    }

    /// Asynchronously returns the currently pending [`McpElicitationRequest`] while paused for
    /// human review, if any.
    fn pending_elicitation(
        &self,
    ) -> BoxFuture<'_, Result<Option<McpElicitationRequest>, AgentError>>;
}
