//! MCP `2026-07-28` capability negotiation, non-blocking handoff tickets, elicitation requests,
//! and resource subscription descriptors.

use browser_core::{ActorIdentity, ControlMode, HandoffReason, HumanAuthorizationDecision, TabId};
use serde::{Deserialize, Serialize};

use super::tool_call::McpToolResponse;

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
