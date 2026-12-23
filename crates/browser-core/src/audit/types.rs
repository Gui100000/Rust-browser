//! Actor attribution, outbound AI disclosure, event classification, and outcome types.

use serde::{Deserialize, Serialize};

use super::redaction::redact_sensitive_text;
use crate::taint::TrustLevel;

/// Identity of the actor initiating or approving a browser operation.
///
/// Defaults fail-closed to [`ActorIdentity::AnonymousUntrusted`] so omitted or
/// unrecognized actor metadata can never escalate privileges.
///
/// # Examples
///
/// ```
/// use browser_core::{ActorIdentity, TrustLevel};
///
/// let actor = ActorIdentity::default();
/// assert_eq!(actor, ActorIdentity::AnonymousUntrusted);
/// assert_eq!(actor.default_trust_level(), TrustLevel::UntrustedWebContent);
/// ```
#[derive(Debug, Default, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ActorIdentity {
    /// Local interactive human operator.
    Human,
    /// Autonomous AI agent driving the browser via MCP or CDP.
    AutonomousAgent {
        /// Stable identifier for the autonomous agent instance.
        agent_id: String,
    },
    /// Headless LLM grounding client consuming normalized page state.
    HeadlessGrounding {
        /// Stable identifier for the grounding client.
        client_id: String,
    },
    /// Unauthenticated, omitted, or unrecognized actor (fail-closed default).
    #[default]
    AnonymousUntrusted,
}

impl ActorIdentity {
    /// Returns the fail-closed default [`TrustLevel`] associated with this actor identity.
    #[must_use]
    pub const fn default_trust_level(&self) -> TrustLevel {
        match self {
            Self::Human => TrustLevel::UserDirect,
            Self::AutonomousAgent { .. } | Self::HeadlessGrounding { .. } => {
                TrustLevel::ExternalToolOutput
            }
            Self::AnonymousUntrusted => TrustLevel::UntrustedWebContent,
        }
    }

    /// Returns the snake-case mode label used in disclosure headers and JSONL logs.
    #[must_use]
    pub const fn kind_str(&self) -> &'static str {
        match self {
            Self::Human => "human",
            Self::AutonomousAgent { .. } => "autonomous_agent",
            Self::HeadlessGrounding { .. } => "headless_grounding",
            Self::AnonymousUntrusted => "anonymous_untrusted",
        }
    }

    /// Returns a copy of this actor identity with sensitive values redacted from identifiers.
    #[must_use]
    pub fn redacted(&self) -> Self {
        match self {
            Self::Human => Self::Human,
            Self::AutonomousAgent { agent_id } => Self::AutonomousAgent {
                agent_id: redact_sensitive_text(agent_id),
            },
            Self::HeadlessGrounding { client_id } => Self::HeadlessGrounding {
                client_id: redact_sensitive_text(client_id),
            },
            Self::AnonymousUntrusted => Self::AnonymousUntrusted,
        }
    }
}

/// Outbound AI identity transparency metadata attached to autonomous navigations.
///
/// # Examples
///
/// ```
/// use browser_core::{ActorIdentity, AgentDisclosure};
///
/// let disclosure = AgentDisclosure::new(
///     "RustBrowserAgent",
///     "0.1.0",
///     ActorIdentity::AutonomousAgent {
///         agent_id: "planner-1".to_owned(),
///     },
/// );
/// assert_eq!(
///     disclosure.disclosure_header_value(),
///     "agent=RustBrowserAgent/0.1.0; mode=autonomous_agent; id=planner-1"
/// );
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentDisclosure {
    /// Human-readable product or agent name.
    pub agent_name: String,
    /// Semantic version string of the agent runtime.
    pub agent_version: String,
    /// Underlying [`ActorIdentity`] driving the request.
    pub actor: ActorIdentity,
}

impl AgentDisclosure {
    /// Constructs a new [`AgentDisclosure`] payload.
    #[must_use]
    pub fn new(
        agent_name: impl Into<String>,
        agent_version: impl Into<String>,
        actor: ActorIdentity,
    ) -> Self {
        Self {
            agent_name: agent_name.into(),
            agent_version: agent_version.into(),
            actor,
        }
    }

    /// Formats a sanitized, HTTP-header-safe disclosure value for outbound requests.
    ///
    /// Strips CR/LF, semicolons, and ASCII control characters from component values to
    /// prevent header injection.
    #[must_use]
    pub fn disclosure_header_value(&self) -> String {
        let name = sanitize_header_token(&self.agent_name);
        let version = sanitize_header_token(&self.agent_version);
        let agent_part = if version.is_empty() {
            name
        } else {
            format!("{name}/{version}")
        };

        match &self.actor {
            ActorIdentity::Human => format!("agent={agent_part}; mode=human"),
            ActorIdentity::AutonomousAgent { agent_id } => {
                let id = sanitize_header_token(agent_id);
                format!("agent={agent_part}; mode=autonomous_agent; id={id}")
            }
            ActorIdentity::HeadlessGrounding { client_id } => {
                let id = sanitize_header_token(client_id);
                format!("agent={agent_part}; mode=headless_grounding; id={id}")
            }
            ActorIdentity::AnonymousUntrusted => {
                format!("agent={agent_part}; mode=anonymous_untrusted")
            }
        }
    }
}

fn sanitize_header_token(value: &str) -> String {
    value
        .chars()
        .filter(|ch| !ch.is_control() && *ch != ';')
        .collect::<String>()
        .trim()
        .to_owned()
}

/// Classification of auditable browser and orchestration events.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditEventKind {
    /// Model Context Protocol (MCP) tool invocation.
    McpToolCall,
    /// Chrome DevTools Protocol (CDP) bridge command.
    CdpCommand,
    /// Headless LLM grounding extraction request.
    GroundingRequest,
    /// Tab or web engine navigation event.
    Navigation,
    /// Taint firewall policy evaluation.
    TaintDecision,
    /// Lifecycle hook blocked an attempted action.
    HookBlock,
    /// Anti-loop circuit breaker tripped after repeated non-mutating actions.
    CircuitBreakerTrip,
    /// Manual emergency stop halted autonomous execution.
    EmergencyStop,
    /// Control was handed off to the human operator under Zero-Token Sleep.
    HandoffTriggered,
    /// Human operator resolved a pending handoff (approved, denied, or cancelled).
    HandoffResolved,
    /// Direct sensitive action policy evaluation.
    SensitiveAction,
    /// Scoped browsing data erasure or session rotation completed.
    DataErased,
}

impl AuditEventKind {
    /// Returns the canonical snake-case string representation of this event kind.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::McpToolCall => "mcp_tool_call",
            Self::CdpCommand => "cdp_command",
            Self::GroundingRequest => "grounding_request",
            Self::Navigation => "navigation",
            Self::TaintDecision => "taint_decision",
            Self::HookBlock => "hook_block",
            Self::CircuitBreakerTrip => "circuit_breaker_trip",
            Self::EmergencyStop => "emergency_stop",
            Self::HandoffTriggered => "handoff_triggered",
            Self::HandoffResolved => "handoff_resolved",
            Self::SensitiveAction => "sensitive_action",
            Self::DataErased => "data_erased",
        }
    }
}

/// Outcome recorded for an auditable browser event.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum AuditOutcome {
    /// Operation was permitted to proceed.
    Allowed,
    /// Operation was denied by policy, hook, or human operator.
    Denied {
        /// Redacted explanation for why the operation was denied.
        reason: String,
    },
    /// Operation was paused awaiting explicit human-in-the-loop approval.
    HumanApprovalRequired,
    /// Operation was explicitly approved by a human operator.
    Approved,
    /// Operation failed with an execution or validation error.
    Error {
        /// Redacted diagnostic error message.
        message: String,
    },
}

impl AuditOutcome {
    /// Returns a copy of this outcome with sensitive values redacted.
    #[must_use]
    pub fn redacted(&self) -> Self {
        match self {
            Self::Allowed => Self::Allowed,
            Self::Denied { reason } => Self::Denied {
                reason: redact_sensitive_text(reason),
            },
            Self::HumanApprovalRequired => Self::HumanApprovalRequired,
            Self::Approved => Self::Approved,
            Self::Error { message } => Self::Error {
                message: redact_sensitive_text(message),
            },
        }
    }
}
