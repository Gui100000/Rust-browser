//! Protocol error types, message envelopes, and trait boundaries for MCP, CDP, and grounding.

use std::fmt;
use std::sync::{Arc, Mutex, MutexGuard};

use browser_core::{
    ActionLogFileFormat, ActionLogFilter, ActionRiskLevel, ActionSensitivity, ActorIdentity,
    CoreError, GrantDuration, HandoffReason, PreAuthorizationScope, TabId, TrustLevel,
};
use file_normalizer::NormalizedBundle;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use web_engine::{
    CompatibilityDiagnostic, EngineError, SemanticDiff, SetOfMarkOverlay, WebEngineBackend,
};

use crate::handoff_gate::{BoxFuture, HandoffGateEvent, HandoffWaitGate};
use crate::multi_agent_bridge::{
    BridgeChannelId, BridgeError, BridgeMessageRequest, HumanInterventionAction,
    ParticipantDescriptor,
};
use crate::orchestrator::SharedStateOrchestrator;
use crate::rollback::RollbackError;
use crate::session_handoff::{HandoffPacket, SessionHandoffError, SessionHandoffId};

const fn default_untrusted_trust_level() -> TrustLevel {
    TrustLevel::UntrustedWebContent
}

/// Errors produced by MCP, CDP, or headless grounding orchestration.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum AgentError {
    /// Propagated domain or session error from `browser-core`.
    #[error("core error: {0}")]
    Core(#[from] CoreError),

    /// Propagated rendering or navigation error from `web-engine`.
    #[error("web engine error: {0}")]
    Engine(#[from] EngineError),

    /// Outbound agent updates are suspended under Zero-Token Sleep while awaiting human action.
    #[error("emissions suspended under Zero-Token Sleep while waiting for human")]
    ZeroTokenSleepActive,

    /// Anti-loop circuit breaker tripped after consecutive non-mutating actions.
    #[error("circuit breaker tripped after repeated non-mutating actions")]
    CircuitBreakerTripped,

    /// Action was denied unconditionally by the taint firewall.
    #[error("action denied by taint firewall: {0}")]
    TaintDenied(String),

    /// Action was paused pending explicit human approval.
    #[error("human approval required by taint firewall: {0}")]
    HumanApprovalRequired(String),

    /// Target URL violated the configured [`browser_core::NavigationPolicy`].
    #[error("navigation blocked by policy: {0}")]
    NavigationBlocked(String),

    /// Target URL or normalized document was blocked by a publisher rights/TDM opt-out
    /// (`robots.txt`, `tdmrep.json`, `X-Robots-Tag`, `TDM-Reservation`, or `<meta>` directives).
    #[error("automated ingestion blocked by rights policy: {reason}")]
    RightsOptOutBlocked {
        /// Human-readable reason explaining which rights or TDM opt-out rule blocked the action.
        reason: String,
    },

    /// A registered [`browser_core::LifecycleHook`] blocked the action.
    #[error("lifecycle hook blocked action: {0}")]
    HookBlocked(String),

    /// Action checkpoint rollback or restore error.
    #[error("rollback error: {0}")]
    Rollback(#[from] RollbackError),

    /// Multi-agent collaboration bridge error (taint escalation, privilege boundary, circuit breaker, or inspection policy).
    #[error("multi-agent bridge error: {0}")]
    Bridge(#[from] BridgeError),

    /// Browser-hosted session handoff workspace validation or taint-monotonicity error.
    #[error("session handoff error: {0}")]
    SessionHandoff(#[from] SessionHandoffError),

    /// Malformed protocol request, unsupported method, or invalid subscription URI.
    #[error("protocol error: {0}")]
    Protocol(String),
}

/// Hard upper bound (in seconds) for bounded handoff wait intervals (`<= 25s`),
/// staying well below the standard 60-second MCP client request timeout.
pub const MAX_HANDOFF_WAIT_CAP_SECS: u64 = 25;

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
    /// Registers a bounded `browser://` resource subscription for semantic diff notifications.
    fn subscribe_resource(
        &mut self,
        resource_uri: &str,
    ) -> Result<McpResourceSubscription, AgentError>;
    /// Removes an active subscription by ID, returning `true` if a subscription was removed.
    fn unsubscribe_resource(&mut self, subscription_id: &str) -> Result<bool, AgentError>;
    /// Returns the currently pending [`McpElicitationRequest`] while paused for human review, if any.
    fn pending_elicitation(&self) -> Option<&McpElicitationRequest>;
}

/// Chrome DevTools Protocol (CDP) command envelope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CdpCommand {
    /// Client-supplied JSON-RPC request identifier echoed in [`CdpResponse::id`].
    pub id: u64,
    /// CDP domain and method name (e.g., `"Page.navigate"`, `"DOM.getDocument"`).
    pub method: String,
    /// JSON parameter object for the CDP method.
    pub params: serde_json::Value,
    /// Data provenance trust level; deserializes fail-closed to [`TrustLevel::UntrustedWebContent`].
    #[serde(default = "default_untrusted_trust_level")]
    pub trust: TrustLevel,
    /// Optional target [`TabId`]; defaults to the orchestrator's active tab when `None`.
    #[serde(default)]
    pub tab_id: Option<TabId>,
    /// Optional [`ActorIdentity`] initiating this CDP command; defaults fail-closed to
    /// [`ActorIdentity::AnonymousUntrusted`] when omitted.
    #[serde(default)]
    pub actor: Option<ActorIdentity>,
    /// Optional correlation identifier for compliance audit tracing.
    #[serde(default)]
    pub correlation_id: Option<String>,
}

impl CdpCommand {
    /// Targets this CDP command at a specific registered [`TabId`].
    #[must_use]
    pub const fn with_tab_id(mut self, tab_id: TabId) -> Self {
        self.tab_id = Some(tab_id);
        self
    }

    /// Attaches an explicit [`ActorIdentity`] to this CDP command.
    #[must_use]
    pub fn with_actor(mut self, actor: ActorIdentity) -> Self {
        self.actor = Some(actor);
        self
    }

    /// Attaches an audit correlation identifier to this CDP command.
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

/// Chrome DevTools Protocol (CDP) response envelope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CdpResponse {
    /// Request identifier echoed from [`CdpCommand::id`].
    pub id: u64,
    /// JSON result object returned by the CDP handler.
    pub result: serde_json::Value,
}

/// Trait boundary for CDP compatibility bridge.
pub trait CdpBridge: Send + Sync {
    /// Dispatches a [`CdpCommand`] through the shared-state orchestrator safety pipeline.
    fn dispatch_cdp(&mut self, command: CdpCommand) -> Result<CdpResponse, AgentError>;
}

/// Request sent to the headless LLM web grounding endpoint.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroundingRequest {
    /// Target URL to navigate to and ground.
    pub url: String,
    /// Whether to include a [`SetOfMarkOverlay`] alongside the semantic diff.
    pub include_set_of_mark: bool,
    /// Requested logical viewport width in pixels.
    pub viewport_width: u32,
    /// Requested logical viewport height in pixels.
    pub viewport_height: u32,
    /// Data provenance trust level; deserializes fail-closed to [`TrustLevel::UntrustedWebContent`].
    #[serde(default = "default_untrusted_trust_level")]
    pub trust: TrustLevel,
    /// Optional target [`TabId`]; defaults to the orchestrator's active tab when `None`.
    #[serde(default)]
    pub tab_id: Option<TabId>,
}

impl GroundingRequest {
    /// Targets this grounding request at a specific registered [`TabId`].
    #[must_use]
    pub const fn with_tab_id(mut self, tab_id: TabId) -> Self {
        self.tab_id = Some(tab_id);
        self
    }

    /// Wraps this grounding request with explicit audit attribution metadata.
    #[must_use]
    pub fn with_attribution(
        self,
        actor: Option<ActorIdentity>,
        correlation_id: Option<String>,
    ) -> AttributedGroundingRequest {
        AttributedGroundingRequest {
            request: self,
            actor,
            correlation_id,
        }
    }

    /// Wraps this grounding request with an explicit [`ActorIdentity`].
    #[must_use]
    pub fn with_actor(self, actor: ActorIdentity) -> AttributedGroundingRequest {
        AttributedGroundingRequest {
            request: self,
            actor: Some(actor),
            correlation_id: None,
        }
    }

    /// Wraps this grounding request with an audit correlation identifier.
    #[must_use]
    pub fn with_correlation_id(
        self,
        correlation_id: impl Into<String>,
    ) -> AttributedGroundingRequest {
        AttributedGroundingRequest {
            request: self,
            actor: None,
            correlation_id: Some(correlation_id.into()),
        }
    }
}

/// [`GroundingRequest`] envelope carrying optional [`ActorIdentity`] and audit correlation ID
/// while preserving backwards-compatible struct-literal construction on [`GroundingRequest`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttributedGroundingRequest {
    /// Underlying headless grounding request parameters.
    #[serde(flatten)]
    pub request: GroundingRequest,
    /// Optional [`ActorIdentity`] initiating this grounding request; defaults fail-closed to
    /// [`ActorIdentity::AnonymousUntrusted`] when omitted.
    #[serde(default)]
    pub actor: Option<ActorIdentity>,
    /// Optional correlation identifier for compliance audit tracing.
    #[serde(default)]
    pub correlation_id: Option<String>,
}

impl AttributedGroundingRequest {
    /// Attaches an explicit [`ActorIdentity`] to this attributed grounding request.
    #[must_use]
    pub fn with_actor(mut self, actor: ActorIdentity) -> Self {
        self.actor = Some(actor);
        self
    }

    /// Attaches an audit correlation identifier to this attributed grounding request.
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

/// Response returned by the headless LLM web grounding endpoint.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GroundingResponse {
    /// Final resolved URL after navigation.
    pub url: String,
    /// Incremental or origin-reset [`SemanticDiff`] of the page's semantic graph.
    pub semantic_diff: SemanticDiff,
    /// Optional [`SetOfMarkOverlay`] interactive element overlay when requested.
    pub set_of_mark: Option<SetOfMarkOverlay>,
    /// Optional 4-channel [`NormalizedBundle`] produced from the extracted page text.
    pub normalized_bundle: Option<NormalizedBundle>,
    /// Structured web platform compatibility diagnostics emitted by the engine for this page.
    #[serde(default)]
    pub compatibility_diagnostics: Vec<CompatibilityDiagnostic>,
}

/// Trait boundary for headless LLM web grounding endpoints.
pub trait GroundingEndpoint: Send + Sync {
    /// Navigates, extracts semantic diffs, and optionally computes Set-of-Mark and 4-channel normalization.
    fn ground(&mut self, request: GroundingRequest) -> Result<GroundingResponse, AgentError>;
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

    /// Asynchronously returns the currently pending [`McpElicitationRequest`] while paused for
    /// human review, if any.
    fn pending_elicitation(
        &self,
    ) -> BoxFuture<'_, Result<Option<McpElicitationRequest>, AgentError>>;
}

/// Runtime-agnostic async trait boundary for the Chrome DevTools Protocol (CDP) bridge.
pub trait AsyncCdpBridge: Send + Sync {
    /// Asynchronously dispatches a [`CdpCommand`] through the shared-state orchestrator safety
    /// pipeline.
    fn send_command(&self, command: CdpCommand) -> BoxFuture<'_, Result<CdpResponse, AgentError>>;
}

/// Runtime-agnostic async trait boundary for headless LLM web grounding endpoints.
pub trait AsyncGroundingEndpoint: Send + Sync {
    /// Asynchronously navigates, extracts semantic diffs, and optionally computes Set-of-Mark
    /// and 4-channel normalization.
    fn ground(
        &self,
        request: GroundingRequest,
    ) -> BoxFuture<'_, Result<GroundingResponse, AgentError>>;
}

/// Runtime-agnostic async adapter wrapping `Arc<std::sync::Mutex<SharedStateOrchestrator<E>>>`.
///
/// Implements [`AsyncMcpServerInterface`], [`AsyncCdpBridge`], and [`AsyncGroundingEndpoint`]
/// using [`BoxFuture`] and awaits per-tab [`HandoffWaitGate`] handles without ever holding a
/// [`MutexGuard`] across an `.await` point.
///
/// # Examples
///
/// ```rust
/// use std::task::{Context, Poll, Waker};
/// use agent_mcp::{
///     AsyncMcpServerInterface, McpToolCall, SharedStateOrchestrator, SyncOrchestratorAsyncAdapter,
/// };
/// use browser_core::{ControlMode, TrustLevel};
/// use web_engine::MockWebEngine;
///
/// let adapter = SyncOrchestratorAsyncAdapter::from_orchestrator(
///     SharedStateOrchestrator::new(MockWebEngine::new(), ControlMode::AutonomousAgent),
/// );
/// let mut fut = adapter.handle_tool_call(McpToolCall::navigate(
///     "https://www.rust-lang.org",
///     TrustLevel::UserDirect,
/// ));
/// let mut cx = Context::from_waker(Waker::noop());
/// match fut.as_mut().poll(&mut cx) {
///     Poll::Ready(Ok(resp)) => assert!(resp.success),
///     other => panic!("expected Ready(Ok(_)), got {other:?}"),
/// }
/// ```
pub struct SyncOrchestratorAsyncAdapter<E: WebEngineBackend> {
    orchestrator: Arc<Mutex<SharedStateOrchestrator<E>>>,
}

impl<E: WebEngineBackend> Clone for SyncOrchestratorAsyncAdapter<E> {
    fn clone(&self) -> Self {
        Self {
            orchestrator: Arc::clone(&self.orchestrator),
        }
    }
}

impl<E: WebEngineBackend> fmt::Debug for SyncOrchestratorAsyncAdapter<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SyncOrchestratorAsyncAdapter")
            .finish_non_exhaustive()
    }
}

impl<E: WebEngineBackend> SyncOrchestratorAsyncAdapter<E> {
    /// Wraps an existing `Arc<Mutex<SharedStateOrchestrator<E>>>` behind async protocol traits.
    #[must_use]
    pub const fn new(orchestrator: Arc<Mutex<SharedStateOrchestrator<E>>>) -> Self {
        Self { orchestrator }
    }

    /// Wraps a [`SharedStateOrchestrator`] in a fresh `Arc<Mutex<_>>` async adapter.
    #[must_use]
    pub fn from_orchestrator(orchestrator: SharedStateOrchestrator<E>) -> Self {
        Self::new(Arc::new(Mutex::new(orchestrator)))
    }

    /// Returns a shared reference to the underlying `Arc<Mutex<SharedStateOrchestrator<E>>>`.
    #[must_use]
    pub const fn orchestrator(&self) -> &Arc<Mutex<SharedStateOrchestrator<E>>> {
        &self.orchestrator
    }

    fn lock_orchestrator(&self) -> Result<MutexGuard<'_, SharedStateOrchestrator<E>>, AgentError> {
        self.orchestrator
            .lock()
            .map_err(|_| AgentError::Protocol("orchestrator state lock poisoned".to_owned()))
    }

    /// Retrieves the per-tab [`HandoffWaitGate`] handle for `tab_id` without holding the
    /// orchestrator mutex after returning.
    pub fn tab_handoff_gate(&self, tab_id: TabId) -> Result<Arc<HandoffWaitGate>, AgentError> {
        let guard = self.lock_orchestrator()?;
        guard.tab_handoff_gate(tab_id)
    }

    /// Awaits handoff resolution (or tab closure) for `tab_id` via its [`HandoffWaitGate`]
    /// with zero polling and without holding the orchestrator mutex across `.await`.
    pub fn wait_for_handoff_resolution(
        &self,
        tab_id: TabId,
    ) -> BoxFuture<'_, Result<HandoffGateEvent, AgentError>> {
        Box::pin(async move {
            let gate = {
                let guard = self.lock_orchestrator()?;
                guard.tab_handoff_gate(tab_id)?
            };
            Ok(gate.wait_until_resumed().await)
        })
    }
}

impl<E: WebEngineBackend> AsyncMcpServerInterface for SyncOrchestratorAsyncAdapter<E> {
    fn handle_tool_call(
        &self,
        call: McpToolCall,
    ) -> BoxFuture<'_, Result<McpToolResponse, AgentError>> {
        Box::pin(async move {
            let mut guard = self.lock_orchestrator()?;
            guard.handle_tool_call(call)
        })
    }

    fn subscribe_resource<'a>(
        &'a self,
        resource_uri: &'a str,
    ) -> BoxFuture<'a, Result<McpResourceSubscription, AgentError>> {
        Box::pin(async move {
            let mut guard = self.lock_orchestrator()?;
            guard.subscribe_resource(resource_uri)
        })
    }

    fn unsubscribe_resource<'a>(
        &'a self,
        subscription_id: &'a str,
    ) -> BoxFuture<'a, Result<bool, AgentError>> {
        Box::pin(async move {
            let mut guard = self.lock_orchestrator()?;
            guard.unsubscribe_resource(subscription_id)
        })
    }

    fn pending_elicitation(
        &self,
    ) -> BoxFuture<'_, Result<Option<McpElicitationRequest>, AgentError>> {
        Box::pin(async move {
            let guard = self.lock_orchestrator()?;
            Ok(guard.pending_elicitation().cloned())
        })
    }
}

impl<E: WebEngineBackend> AsyncCdpBridge for SyncOrchestratorAsyncAdapter<E> {
    fn send_command(&self, command: CdpCommand) -> BoxFuture<'_, Result<CdpResponse, AgentError>> {
        Box::pin(async move {
            let mut guard = self.lock_orchestrator()?;
            guard.dispatch_cdp(command)
        })
    }
}

impl<E: WebEngineBackend> AsyncGroundingEndpoint for SyncOrchestratorAsyncAdapter<E> {
    fn ground(
        &self,
        request: GroundingRequest,
    ) -> BoxFuture<'_, Result<GroundingResponse, AgentError>> {
        Box::pin(async move {
            let mut guard = self.lock_orchestrator()?;
            guard.ground(request)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn protocol_messages_default_fail_closed_to_untrusted_web_content() {
        let mcp: McpToolCall = serde_json::from_str(
            r#"{"tool_name":"navigate","arguments":{"url":"https://example.org"}}"#,
        )
        .expect("McpToolCall without trust should deserialize");
        assert_eq!(mcp.trust, TrustLevel::UntrustedWebContent);
        assert_eq!(mcp.tab_id, None);

        let cdp: CdpCommand = serde_json::from_str(
            r#"{"id":1,"method":"Page.navigate","params":{"url":"https://example.org"}}"#,
        )
        .expect("CdpCommand without trust should deserialize");
        assert_eq!(cdp.trust, TrustLevel::UntrustedWebContent);
        assert_eq!(cdp.tab_id, None);

        let ground: GroundingRequest = serde_json::from_str(
            r#"{"url":"https://example.org","include_set_of_mark":false,"viewport_width":800,"viewport_height":600}"#,
        )
        .expect("GroundingRequest without trust should deserialize");
        assert_eq!(ground.trust, TrustLevel::UntrustedWebContent);
        assert_eq!(ground.tab_id, None);

        let targeted: GroundingRequest = serde_json::from_str(
            r#"{"url":"https://example.org","include_set_of_mark":false,"viewport_width":800,"viewport_height":600,"tab_id":2}"#,
        )
        .expect("GroundingRequest with tab_id should deserialize");
        assert_eq!(targeted.tab_id, Some(TabId(2)));

        assert_eq!(mcp.actor, None);
        assert_eq!(mcp.correlation_id, None);
        assert_eq!(mcp.effective_actor(), ActorIdentity::AnonymousUntrusted);

        assert_eq!(cdp.actor, None);
        assert_eq!(cdp.correlation_id, None);
        assert_eq!(cdp.effective_actor(), ActorIdentity::AnonymousUntrusted);

        let attributed_ground: AttributedGroundingRequest = serde_json::from_str(
            r#"{"url":"https://example.org","include_set_of_mark":false,"viewport_width":800,"viewport_height":600}"#,
        )
        .expect("AttributedGroundingRequest without actor/correlation_id should deserialize");
        assert_eq!(
            attributed_ground.request.trust,
            TrustLevel::UntrustedWebContent
        );
        assert_eq!(attributed_ground.actor, None);
        assert_eq!(attributed_ground.correlation_id, None);
        assert_eq!(
            attributed_ground.effective_actor(),
            ActorIdentity::AnonymousUntrusted
        );

        let elicitation: McpElicitationRequest = serde_json::from_str(
            r#"{"tab_id":1,"reason":"captcha_detected","prompt":"Solve CAPTCHA"}"#,
        )
        .expect("McpElicitationRequest without actor/correlation_id should deserialize");
        assert_eq!(elicitation.actor, None);
        assert_eq!(elicitation.correlation_id, None);
        assert_eq!(
            elicitation.effective_actor(),
            ActorIdentity::AnonymousUntrusted
        );
    }

    #[test]
    fn protocol_messages_preserve_explicit_actor_and_correlation_id_in_json() {
        let mcp: McpToolCall = serde_json::from_str(
            r#"{"tool_name":"navigate","arguments":{"url":"https://example.org"},"trust":"user_direct","actor":{"kind":"autonomous_agent","agent_id":"planner-1"},"correlation_id":"corr-mcp-1"}"#,
        )
        .expect("McpToolCall with actor and correlation_id should deserialize");
        assert_eq!(
            mcp.effective_actor(),
            ActorIdentity::AutonomousAgent {
                agent_id: "planner-1".to_owned(),
            }
        );
        assert_eq!(mcp.correlation_id.as_deref(), Some("corr-mcp-1"));

        let cdp: CdpCommand = serde_json::from_str(
            r#"{"id":7,"method":"Page.navigate","params":{"url":"https://example.org"},"actor":{"kind":"autonomous_agent","agent_id":"cdp-agent"},"correlation_id":"corr-cdp-7"}"#,
        )
        .expect("CdpCommand with actor and correlation_id should deserialize");
        assert_eq!(
            cdp.effective_actor(),
            ActorIdentity::AutonomousAgent {
                agent_id: "cdp-agent".to_owned(),
            }
        );
        assert_eq!(cdp.correlation_id.as_deref(), Some("corr-cdp-7"));

        let ground: AttributedGroundingRequest = serde_json::from_str(
            r#"{"url":"https://example.org","include_set_of_mark":true,"viewport_width":1024,"viewport_height":768,"actor":{"kind":"headless_grounding","client_id":"llm-1"},"correlation_id":"corr-g-1"}"#,
        )
        .expect("AttributedGroundingRequest with actor and correlation_id should deserialize");
        assert_eq!(
            ground.effective_actor(),
            ActorIdentity::HeadlessGrounding {
                client_id: "llm-1".to_owned(),
            }
        );
        assert_eq!(ground.correlation_id.as_deref(), Some("corr-g-1"));

        let bad_actor = serde_json::from_str::<McpToolCall>(
            r#"{"tool_name":"navigate","arguments":{},"actor":{"kind":"superuser"}}"#,
        );
        assert!(
            bad_actor.is_err(),
            "unrecognized actor kind must be rejected fail-closed"
        );
    }

    #[test]
    fn protocol_messages_reject_unrecognized_trust_labels() {
        let mcp_err = serde_json::from_str::<McpToolCall>(
            r#"{"tool_name":"navigate","arguments":{},"trust":"superuser"}"#,
        );
        assert!(mcp_err.is_err());

        let cdp_err = serde_json::from_str::<CdpCommand>(
            r#"{"id":1,"method":"Page.navigate","params":{},"trust":"admin"}"#,
        );
        assert!(cdp_err.is_err());

        let ground_err = serde_json::from_str::<GroundingRequest>(
            r#"{"url":"https://example.org","include_set_of_mark":false,"viewport_width":800,"viewport_height":600,"trust":"root"}"#,
        );
        assert!(ground_err.is_err());
    }

    #[test]
    fn grounding_response_defaults_compatibility_diagnostics_when_omitted() {
        let legacy_json = r#"{
            "url": "https://example.org",
            "semantic_diff": {
                "previous_root_hash": 0,
                "current_root_hash": 42,
                "added": [],
                "modified": [],
                "removed": []
            },
            "set_of_mark": null,
            "normalized_bundle": null
        }"#;
        let parsed: GroundingResponse = serde_json::from_str(legacy_json).expect(
            "legacy GroundingResponse JSON without compatibility_diagnostics must deserialize",
        );
        assert_eq!(parsed.url, "https://example.org");
        assert!(parsed.compatibility_diagnostics.is_empty());
    }

    #[test]
    fn client_capabilities_default_to_minimal_false_flags() {
        let defaults = ClientCapabilities::default();
        assert!(!defaults.supports_input_required);
        assert!(!defaults.supports_subscriptions_listen);
        assert_eq!(defaults, ClientCapabilities::minimal());

        let parsed: ClientCapabilities =
            serde_json::from_str("{}").expect("empty capabilities JSON should default to false");
        assert_eq!(parsed, ClientCapabilities::minimal());

        let modern = ClientCapabilities::mcp_2026_07_28();
        assert!(modern.supports_input_required);
        assert!(modern.supports_subscriptions_listen);
    }

    #[test]
    fn input_request_mode_rejects_credential_form_modes() {
        for forbidden in ["form", "credential_form", "password_form", "payment_form"] {
            let payload = format!(r#"{{"request_id":"r1","prompt":"Login","mode":"{forbidden}"}}"#);
            assert!(
                serde_json::from_str::<InputRequestDescriptor>(&payload).is_err(),
                "InputRequestMode must reject forbidden mode `{forbidden}`"
            );
        }

        let local_ui: InputRequestDescriptor = serde_json::from_str(
            r#"{"request_id":"r1","prompt":"Complete 2FA in local browser window","mode":"local_ui_handoff"}"#,
        )
        .expect("local_ui_handoff mode must deserialize");
        assert_eq!(local_ui.mode, InputRequestMode::LocalUiHandoff);

        let url_notice: InputRequestDescriptor = serde_json::from_str(
            r#"{"request_id":"r2","prompt":"Open local handoff notice","mode":"url_navigation_notice"}"#,
        )
        .expect("url_navigation_notice mode must deserialize");
        assert_eq!(url_notice.mode, InputRequestMode::UrlNavigationNotice);
    }

    #[test]
    fn mcp_tool_outcome_and_subscription_event_json_round_trip() {
        let ticket = HandoffTicket {
            handoff_id: "handoff-1".to_owned(),
            request_state: "rs-1-tab-1-captcha".to_owned(),
            tab_id: TabId(1),
            reason: HandoffReason::CaptchaDetected,
            local_ui_notice: "Solve CAPTCHA in local browser UI.".to_owned(),
            wait_cap_secs: MAX_HANDOFF_WAIT_CAP_SECS,
        };

        let outcomes = [
            McpToolOutcome::Complete(McpToolResponse {
                success: true,
                payload: serde_json::json!({ "ok": true }),
            }),
            McpToolOutcome::InputRequired {
                ticket: ticket.clone(),
                input_requests: vec![InputRequestDescriptor {
                    request_id: "input-1".to_owned(),
                    prompt: "Solve CAPTCHA in local browser UI.".to_owned(),
                    mode: InputRequestMode::LocalUiHandoff,
                }],
            },
            McpToolOutcome::WaitingForHumanFallback { ticket },
        ];

        for outcome in outcomes {
            let encoded = serde_json::to_string(&outcome).expect("McpToolOutcome should serialize");
            let decoded: McpToolOutcome =
                serde_json::from_str(&encoded).expect("McpToolOutcome should deserialize");
            assert_eq!(decoded, outcome);
        }

        let event = SubscriptionEvent::HandoffResumed {
            handoff_id: "handoff-1".to_owned(),
            tab_id: TabId(1),
            semantic_diff: None,
        };
        let filter = SubscriptionFilter {
            resource_uri_prefix: Some("browser://session/handoff".to_owned()),
            tab_id: Some(TabId(1)),
            event_kinds: vec![SubscriptionEventKind::HandoffResumed],
        };
        assert!(filter.matches(&event));
        let encoded_ev = serde_json::to_string(&event).expect("SubscriptionEvent should serialize");
        let decoded_ev: SubscriptionEvent =
            serde_json::from_str(&encoded_ev).expect("SubscriptionEvent should deserialize");
        assert_eq!(decoded_ev, event);
    }
}
