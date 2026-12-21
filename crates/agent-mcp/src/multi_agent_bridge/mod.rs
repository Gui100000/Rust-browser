//! Safe Multi-Agent & Agent-to-Non-Agentic-LLM Bridge with Real-Time Human Inspection.
//!
//! Enables multiple autonomous AI agents ([`ParticipantRole::AiAgent`]) and non-agentic LLMs
//! ([`ParticipantRole::NonAgenticLlm`]) to collaborate inside the browser while a local human
//! operator ([`ParticipantRole::Human`]) can inspect, pause, resume, approve, redact, inject
//! directives, or terminate participants in real time.
//!
//! # Security Invariants
//!
//! 1. **Strict Taint Monotonicity:** Messages carrying [`browser_core::TrustLevel::UntrustedWebContent`]
//!    or [`browser_core::TrustLevel::ExternalToolOutput`] can never be elevated to
//!    [`browser_core::TrustLevel::UserDirect`] or [`browser_core::TrustLevel::TrustedSystem`] (nor
//!    elevated above their source or channel taint watermark) when forwarded between
//!    [`ParticipantRole::AiAgent`] and [`ParticipantRole::NonAgenticLlm`].
//! 2. **Non-Agentic LLM Privilege Isolation:** [`ParticipantRole::NonAgenticLlm`] participants
//!    are strictly barred from registering or invoking privileged browser mutation tools; they
//!    may only exchange grounded text and analysis messages with agents or the human operator.
//! 3. **Real-Time Human Inspection & Non-Pausable Auditing:** Every message and intervention
//!    is captured in a bounded ring-buffer transcript queryable via
//!    [`MultiAgentBridge::inspect_live_stream`] and logged with automatic secret redaction to a
//!    non-pausable [`browser_core::AuditSink`].
//! 4. **Bounded Memory & Anti-Loop Circuit Breaker:** Hard caps on retained history, pending
//!    review queues, payload byte sizes, and consecutive non-human turns per channel prevent
//!    memory exhaustion and infinite agent-to-agent ping-pong loops.
//! 5. **Multi-Agent Text Chat Controls:** Inter-agent messages are restricted to plain UTF-8 text
//!    (no binary/media payloads or unsafe NUL/control characters), capped at
//!    [`MAX_BRIDGE_CHAT_MESSAGE_CHARS`] (`10,000`) characters, and strictly rate-limited to at
//!    most `1` message/second per non-human participant; violating the rate limit automatically
//!    evicts and permanently bans the spamming agent.

mod bridge;
mod chat_controls;
mod dispatch;
mod intervention;
mod moderation;
mod persistence;
#[cfg(test)]
mod tests;
mod types;

use std::time::{SystemTime, UNIX_EPOCH};

pub use bridge::MultiAgentBridge;
pub use persistence::BridgeBanPersistenceBackend;
pub use types::{
    BridgeChannelId, BridgeError, BridgeMessage, BridgeMessageRequest, HumanInspectionPolicy,
    HumanInterventionAction, HumanInterventionOutcome, LiveInspectionSnapshot,
    MessageInspectionState, ParticipantDescriptor, ParticipantRole,
};

/// Default maximum number of messages retained in the bounded transcript ring buffer.
pub const DEFAULT_MAX_HISTORY_MESSAGES: usize = 256;

/// Hard upper bound on messages retained in the transcript ring buffer.
pub const HARD_MAX_HISTORY_MESSAGES: usize = 4096;

/// Default maximum number of pending human-review messages allowed per channel.
pub const DEFAULT_MAX_PENDING_PER_CHANNEL: usize = 64;

/// Default maximum consecutive non-human turns on a channel before the ping-pong circuit breaker trips.
pub const DEFAULT_MAX_CONSECUTIVE_AGENT_TURNS: usize = 8;

/// Maximum number of Unicode characters allowed per inter-agent chat message.
pub const MAX_BRIDGE_CHAT_MESSAGE_CHARS: usize = 10_000;

/// Strict minimum interval in milliseconds between consecutive messages from the same non-human
/// participant (`1` message per second).
pub const MIN_AGENT_MESSAGE_INTERVAL_MS: u64 = 1_000;

/// Default maximum byte length allowed for a message's combined summary and body payload.
///
/// Sized at 64 KiB so a full [`MAX_BRIDGE_CHAT_MESSAGE_CHARS`] (`10,000`) multi-byte UTF-8
/// message body (up to 40,000 bytes) plus summary fits under the default policy.
pub const DEFAULT_MAX_PAYLOAD_BYTES: usize = 65_536;

/// Maximum byte length allowed for a participant identifier.
pub const MAX_PARTICIPANT_ID_LEN: usize = 128;

/// Maximum byte length allowed for a bridge channel identifier.
pub const MAX_CHANNEL_ID_LEN: usize = 128;

/// Maximum byte length allowed for a participant display name.
pub const MAX_DISPLAY_NAME_LEN: usize = 128;

/// Maximum number of capabilities allowed on a single [`ParticipantDescriptor`].
pub const MAX_CAPABILITIES_PER_PARTICIPANT: usize = 32;

pub(super) const MAX_DEBUG_TEXT_CHARS: usize = 160;

/// Allowlisted read-only grounded text/analysis capabilities permitted for
/// [`ParticipantRole::NonAgenticLlm`] participants.
pub(super) const NON_AGENTIC_ALLOWED_CAPABILITIES: &[&str] = &[
    "text_analysis",
    "summarize",
    "grounding_read",
    "read_dom",
    "extract_semantic_graph",
    "get_semantic_diff",
    "get_url",
    "list_skills",
    "get_skill",
    "bridge_inspect_stream",
];

pub(super) fn current_utc_timestamp_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

pub(super) fn truncate_for_debug(text: &str, max_chars: usize) -> String {
    let mut out = String::new();
    for (idx, ch) in text.chars().enumerate() {
        if idx >= max_chars {
            out.push_str("...");
            break;
        }
        out.push(ch);
    }
    out
}

pub(super) fn validate_identifier(
    kind: &str,
    value: &str,
    max_len: usize,
) -> Result<(), BridgeError> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Err(BridgeError::InvalidParticipant(format!(
            "{kind} must not be empty"
        )));
    }
    if value.len() > max_len {
        return Err(BridgeError::InvalidParticipant(format!(
            "{kind} exceeds maximum length of {max_len} bytes"
        )));
    }
    if value.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err(BridgeError::InvalidParticipant(format!(
            "{kind} must not contain whitespace or control characters"
        )));
    }
    Ok(())
}

/// Returns `true` if `capability` is a privileged browser mutation or sensitive capability
/// that a [`ParticipantRole::NonAgenticLlm`] participant is forbidden from registering or invoking.
///
/// Fails closed: any capability outside the explicit read-only grounded text/analysis allowlist
/// is treated as privileged.
#[must_use]
pub fn is_privileged_browser_capability(capability: &str) -> bool {
    let normalized = capability.trim().to_ascii_lowercase();
    !NON_AGENTIC_ALLOWED_CAPABILITIES.contains(&normalized.as_str())
}
