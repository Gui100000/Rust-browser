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

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{SystemTime, UNIX_EPOCH};

use browser_core::{
    ActorIdentity, AuditEventKind, AuditOutcome, AuditRecord, AuditSink, InMemoryAuditSink,
    TrustLevel, redact_sensitive_text,
};
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Default maximum number of messages retained in the bounded transcript ring buffer.
pub const DEFAULT_MAX_HISTORY_MESSAGES: usize = 256;

/// Hard upper bound on messages retained in the transcript ring buffer.
pub const HARD_MAX_HISTORY_MESSAGES: usize = 4096;

/// Default maximum number of pending human-review messages allowed per channel.
pub const DEFAULT_MAX_PENDING_PER_CHANNEL: usize = 64;

/// Default maximum consecutive non-human turns on a channel before the ping-pong circuit breaker trips.
pub const DEFAULT_MAX_CONSECUTIVE_AGENT_TURNS: usize = 8;

/// Default maximum byte length allowed for a message's combined summary and body payload.
pub const DEFAULT_MAX_PAYLOAD_BYTES: usize = 16_384;

/// Maximum byte length allowed for a participant identifier.
pub const MAX_PARTICIPANT_ID_LEN: usize = 128;

/// Maximum byte length allowed for a bridge channel identifier.
pub const MAX_CHANNEL_ID_LEN: usize = 128;

/// Maximum byte length allowed for a participant display name.
pub const MAX_DISPLAY_NAME_LEN: usize = 128;

/// Maximum number of capabilities allowed on a single [`ParticipantDescriptor`].
pub const MAX_CAPABILITIES_PER_PARTICIPANT: usize = 32;

const MAX_DEBUG_TEXT_CHARS: usize = 160;

/// Allowlisted read-only grounded text/analysis capabilities permitted for
/// [`ParticipantRole::NonAgenticLlm`] participants.
const NON_AGENTIC_ALLOWED_CAPABILITIES: &[&str] = &[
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

fn current_utc_timestamp_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

fn truncate_for_debug(text: &str, max_chars: usize) -> String {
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

fn validate_identifier(kind: &str, value: &str, max_len: usize) -> Result<(), BridgeError> {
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

/// Role of a participant collaborating over [`MultiAgentBridge`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ParticipantRole {
    /// Local interactive human operator with inspection and intervention authority.
    Human,
    /// Autonomous AI agent capable of tool orchestration within browser safety boundaries.
    AiAgent,
    /// Non-agentic LLM restricted strictly to grounded text/analysis exchange.
    NonAgenticLlm,
}

impl ParticipantRole {
    /// Returns the canonical snake-case string representation of this role.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Human => "human",
            Self::AiAgent => "ai_agent",
            Self::NonAgenticLlm => "non_agentic_llm",
        }
    }

    /// Maps this role and `participant_id` to a browser compliance [`ActorIdentity`].
    #[must_use]
    pub fn to_actor_identity(self, participant_id: &str) -> ActorIdentity {
        match self {
            Self::Human => ActorIdentity::Human,
            Self::AiAgent => ActorIdentity::AutonomousAgent {
                agent_id: participant_id.to_owned(),
            },
            Self::NonAgenticLlm => ActorIdentity::HeadlessGrounding {
                client_id: participant_id.to_owned(),
            },
        }
    }
}

/// Descriptor registering a participant on [`MultiAgentBridge`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParticipantDescriptor {
    /// Unique identifier for this participant (no whitespace or control characters).
    pub participant_id: String,
    /// Collaboration role determining trust ceilings and capability boundaries.
    pub role: ParticipantRole,
    /// Human-readable display label shown in the real-time inspection panel.
    pub display_name: String,
    /// Maximum [`TrustLevel`] this participant is permitted to originate.
    pub max_trust_level: TrustLevel,
    /// Explicitly declared capability names granted to this participant.
    #[serde(default)]
    pub allowed_capabilities: Vec<String>,
}

impl ParticipantDescriptor {
    /// Creates a new [`ParticipantDescriptor`].
    #[must_use]
    pub fn new(
        participant_id: impl Into<String>,
        role: ParticipantRole,
        display_name: impl Into<String>,
        max_trust_level: TrustLevel,
        allowed_capabilities: Vec<String>,
    ) -> Self {
        Self {
            participant_id: participant_id.into(),
            role,
            display_name: display_name.into(),
            max_trust_level,
            allowed_capabilities,
        }
    }
}

/// Validated channel identifier isolating multi-agent conversations, pause state, and
/// anti-loop circuit breaker counters.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct BridgeChannelId(pub String);

impl BridgeChannelId {
    /// Constructs a new [`BridgeChannelId`].
    #[must_use]
    pub fn new(id: impl Into<String>) -> Self {
        Self(id.into())
    }

    /// Returns the underlying string slice.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Validates that this channel identifier is non-empty, bounded, and free of whitespace or
    /// control characters.
    ///
    /// # Errors
    /// Returns [`BridgeError::InvalidChannelId`] if validation fails.
    pub fn validate(&self) -> Result<(), BridgeError> {
        let trimmed = self.0.trim();
        if trimmed.is_empty() {
            return Err(BridgeError::InvalidChannelId(
                "channel_id must not be empty".to_owned(),
            ));
        }
        if self.0.len() > MAX_CHANNEL_ID_LEN {
            return Err(BridgeError::InvalidChannelId(format!(
                "channel_id exceeds maximum length of {MAX_CHANNEL_ID_LEN} bytes"
            )));
        }
        if self.0.chars().any(|c| c.is_control() || c.is_whitespace()) {
            return Err(BridgeError::InvalidChannelId(
                "channel_id must not contain whitespace or control characters".to_owned(),
            ));
        }
        Ok(())
    }
}

impl fmt::Display for BridgeChannelId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl From<&str> for BridgeChannelId {
    fn from(value: &str) -> Self {
        Self(value.to_owned())
    }
}

impl From<String> for BridgeChannelId {
    fn from(value: String) -> Self {
        Self(value)
    }
}

/// Real-time human inspection state of a [`BridgeMessage`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MessageInspectionState {
    /// Message is visible and delivered to its recipient(s) and live human transcript.
    Visible,
    /// Message is held pending explicit human review/approval before execution or delivery.
    PausedForHumanReview,
    /// Message payload was redacted in place by the human operator.
    RedactedByHuman,
    /// Message was blocked by taint monotonicity enforcement and recorded for human auditability.
    BlockedByTaint,
}

/// Recorded message exchanged over [`MultiAgentBridge`].
///
/// Implements a redacted and bounded [`fmt::Debug`] representation so sensitive tokens or
/// credentials cannot leak into diagnostic logs.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BridgeMessage {
    /// Monotonically increasing bridge-wide sequence number (starts at `1`).
    pub sequence_id: u64,
    /// Channel on which this message was sent.
    pub channel_id: BridgeChannelId,
    /// Registered participant ID of the sender.
    pub sender_id: String,
    /// Collaboration role of the sender.
    pub sender_role: ParticipantRole,
    /// Target participant ID, or `None` for channel-wide broadcast.
    pub recipient_id: Option<String>,
    /// UTC timestamp in milliseconds since the Unix epoch.
    pub timestamp_ms: u64,
    /// Concise summary displayed in the real-time human inspection feed.
    pub payload_summary: String,
    /// Full message body (redacted in place if [`MessageInspectionState::RedactedByHuman`]).
    pub payload_body: String,
    /// Provenance trust level enforced by strict taint monotonicity.
    pub trust_level: TrustLevel,
    /// Current human inspection and moderation state.
    pub inspection_state: MessageInspectionState,
}

impl fmt::Debug for BridgeMessage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let safe_summary = truncate_for_debug(
            &redact_sensitive_text(&self.payload_summary),
            MAX_DEBUG_TEXT_CHARS,
        );
        let safe_body = truncate_for_debug(
            &redact_sensitive_text(&self.payload_body),
            MAX_DEBUG_TEXT_CHARS,
        );
        f.debug_struct("BridgeMessage")
            .field("sequence_id", &self.sequence_id)
            .field("channel_id", &self.channel_id)
            .field("sender_id", &self.sender_id)
            .field("sender_role", &self.sender_role)
            .field("recipient_id", &self.recipient_id)
            .field("timestamp_ms", &self.timestamp_ms)
            .field("payload_summary", &safe_summary)
            .field("payload_body", &safe_body)
            .field("trust_level", &self.trust_level)
            .field("inspection_state", &self.inspection_state)
            .finish()
    }
}

/// Outbound message submission envelope passed to [`MultiAgentBridge::send_message`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BridgeMessageRequest {
    /// Channel on which to publish the message.
    pub channel_id: BridgeChannelId,
    /// Registered sender participant ID.
    pub sender_id: String,
    /// Optional recipient participant ID (`None` broadcasts to all active channel participants).
    #[serde(default)]
    pub recipient_id: Option<String>,
    /// Concise human-readable summary of the message.
    pub payload_summary: String,
    /// Full message text or grounded analysis payload.
    pub payload_body: String,
    /// Requested provenance [`TrustLevel`] validated against strict taint monotonicity.
    #[serde(default = "default_untrusted_trust_level")]
    pub trust_level: TrustLevel,
    /// Optional upstream `sequence_id` that this message forwards or derives from.
    #[serde(default)]
    pub source_sequence_id: Option<u64>,
    /// Optional capability or browser tool name requested alongside this message.
    #[serde(default)]
    pub requested_capability: Option<String>,
    /// Whether this cross-agent message requests a state-mutating browser write.
    #[serde(default)]
    pub writes_state: bool,
}

const fn default_untrusted_trust_level() -> TrustLevel {
    TrustLevel::UntrustedWebContent
}

impl BridgeMessageRequest {
    /// Constructs a new [`BridgeMessageRequest`] with safe defaults (`writes_state = false`,
    /// no `source_sequence_id`, no `requested_capability`).
    #[must_use]
    pub fn new(
        channel_id: impl Into<BridgeChannelId>,
        sender_id: impl Into<String>,
        recipient_id: Option<String>,
        payload_summary: impl Into<String>,
        payload_body: impl Into<String>,
        trust_level: TrustLevel,
    ) -> Self {
        Self {
            channel_id: channel_id.into(),
            sender_id: sender_id.into(),
            recipient_id,
            payload_summary: payload_summary.into(),
            payload_body: payload_body.into(),
            trust_level,
            source_sequence_id: None,
            requested_capability: None,
            writes_state: false,
        }
    }

    /// Marks this message as forwarding or deriving from an earlier `sequence_id`.
    #[must_use]
    pub const fn with_source_sequence_id(mut self, source_sequence_id: u64) -> Self {
        self.source_sequence_id = Some(source_sequence_id);
        self
    }

    /// Attaches a requested browser capability or tool name to this message.
    #[must_use]
    pub fn with_requested_capability(mut self, capability: impl Into<String>) -> Self {
        self.requested_capability = Some(capability.into());
        self
    }

    /// Marks whether this message requests a cross-agent state-mutating write.
    #[must_use]
    pub const fn with_writes_state(mut self, writes_state: bool) -> Self {
        self.writes_state = writes_state;
        self
    }
}

/// Real-time human inspection and resource-bounding policy for [`MultiAgentBridge`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct HumanInspectionPolicy {
    /// When `true`, cross-agent messages requesting writes are held in
    /// [`MessageInspectionState::PausedForHumanReview`] until explicitly approved by a human.
    #[serde(default)]
    pub require_human_approval_for_cross_agent_writes: bool,
    /// Maximum number of messages retained in the bounded transcript ring buffer.
    #[serde(default = "default_max_history_messages")]
    pub max_history_messages: usize,
    /// Maximum number of pending human-review messages allowed per channel.
    #[serde(default = "default_max_pending_per_channel")]
    pub max_pending_messages_per_channel: usize,
    /// Maximum consecutive non-human turns per channel before the ping-pong circuit breaker trips.
    #[serde(default = "default_max_consecutive_agent_turns")]
    pub max_consecutive_agent_turns: usize,
    /// Maximum combined byte size of `payload_summary` + `payload_body` per message.
    #[serde(default = "default_max_payload_bytes")]
    pub max_payload_bytes: usize,
}

const fn default_max_history_messages() -> usize {
    DEFAULT_MAX_HISTORY_MESSAGES
}

const fn default_max_pending_per_channel() -> usize {
    DEFAULT_MAX_PENDING_PER_CHANNEL
}

const fn default_max_consecutive_agent_turns() -> usize {
    DEFAULT_MAX_CONSECUTIVE_AGENT_TURNS
}

const fn default_max_payload_bytes() -> usize {
    DEFAULT_MAX_PAYLOAD_BYTES
}

impl Default for HumanInspectionPolicy {
    fn default() -> Self {
        Self {
            require_human_approval_for_cross_agent_writes: true,
            max_history_messages: DEFAULT_MAX_HISTORY_MESSAGES,
            max_pending_messages_per_channel: DEFAULT_MAX_PENDING_PER_CHANNEL,
            max_consecutive_agent_turns: DEFAULT_MAX_CONSECUTIVE_AGENT_TURNS,
            max_payload_bytes: DEFAULT_MAX_PAYLOAD_BYTES,
        }
    }
}

impl HumanInspectionPolicy {
    fn sanitized(self) -> Self {
        Self {
            require_human_approval_for_cross_agent_writes: self
                .require_human_approval_for_cross_agent_writes,
            max_history_messages: self
                .max_history_messages
                .clamp(1, HARD_MAX_HISTORY_MESSAGES),
            max_pending_messages_per_channel: self.max_pending_messages_per_channel.max(1),
            max_consecutive_agent_turns: self.max_consecutive_agent_turns.max(1),
            max_payload_bytes: self.max_payload_bytes.max(64),
        }
    }
}

/// Real-time human operator intervention action applied to a [`MultiAgentBridge`] channel.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum HumanInterventionAction {
    /// Approves all messages currently in [`MessageInspectionState::PausedForHumanReview`] on the
    /// target channel, transitioning them to [`MessageInspectionState::Visible`].
    Approve,
    /// Pauses the target channel so no further non-human messages are accepted until resumed.
    PauseChannel,
    /// Resumes a paused channel and resets its anti-loop circuit breaker counter.
    ResumeChannel,
    /// Replaces the payload of `sequence_id` with `replacement` and marks it
    /// [`MessageInspectionState::RedactedByHuman`].
    RedactMessage {
        /// Sequence ID of the retained message to redact.
        sequence_id: u64,
        /// Replacement text shown in place of the original payload.
        replacement: String,
    },
    /// Injects a [`TrustLevel::UserDirect`] human directive broadcast into the channel and resets
    /// the consecutive non-human turn counter.
    InjectHumanDirective {
        /// Directive message authored by the human operator.
        message: String,
    },
    /// Permanently terminates an active AI agent or non-agentic LLM participant.
    TerminateAgent {
        /// Identifier of the non-human participant to terminate.
        participant_id: String,
    },
}

/// Structured result returned after executing a [`HumanInterventionAction`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HumanInterventionOutcome {
    /// Channel targeted by the intervention.
    pub channel_id: BridgeChannelId,
    /// Whether the channel is currently paused after this intervention.
    pub channel_paused: bool,
    /// Whether the channel's ping-pong circuit breaker is currently tripped.
    pub circuit_breaker_tripped: bool,
    /// Sequence IDs approved or modified by this intervention.
    pub affected_sequence_ids: Vec<u64>,
    /// Newly injected human directive message, if [`HumanInterventionAction::InjectHumanDirective`].
    pub injected_message: Option<BridgeMessage>,
    /// Participant ID terminated, if [`HumanInterventionAction::TerminateAgent`].
    pub terminated_participant_id: Option<String>,
}

/// Bounded real-time transcript snapshot returned by [`MultiAgentBridge::inspect_live_stream`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LiveInspectionSnapshot {
    /// Chronological messages with `sequence_id > since_seq`, bounded by `limit`.
    pub messages: Vec<BridgeMessage>,
    /// Highest sequence ID ever assigned by this bridge (`0` when empty).
    pub latest_sequence_id: u64,
    /// Total number of messages currently retained in the bounded ring buffer.
    pub total_retained: usize,
    /// Channels currently paused by human intervention or circuit breaker.
    pub paused_channels: Vec<BridgeChannelId>,
    /// Channels whose anti-loop ping-pong circuit breaker is currently tripped.
    pub tripped_channels: Vec<BridgeChannelId>,
}

/// Typed errors returned by [`MultiAgentBridge`] operations.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum BridgeError {
    /// Participant descriptor failed validation (empty ID, oversized field, invalid characters).
    #[error("invalid bridge participant: {0}")]
    InvalidParticipant(String),

    /// Referenced participant is not registered on the bridge.
    #[error("bridge participant `{0}` is not registered")]
    ParticipantNotFound(String),

    /// Participant was terminated by a human operator and can no longer send or receive messages.
    #[error("bridge participant `{0}` has been terminated by human intervention")]
    ParticipantTerminated(String),

    /// Channel identifier failed validation.
    #[error("invalid bridge channel id: {0}")]
    InvalidChannelId(String),

    /// Message payload exceeded the configured `max_payload_bytes` cap.
    #[error("bridge message payload ({len} bytes) exceeds maximum ({max} bytes)")]
    PayloadTooLarge {
        /// Combined byte length of `payload_summary` and `payload_body`.
        len: usize,
        /// Configured maximum payload size in bytes.
        max: usize,
    },

    /// Attempted to elevate untrusted content above its allowed taint ceiling.
    #[error(
        "taint monotonicity violation: requested {requested:?} exceeds effective ceiling {effective_max:?} ({reason})"
    )]
    TaintEscalationDenied {
        /// Trust level claimed by the sender.
        requested: TrustLevel,
        /// Maximum trust level permitted by taint monotonicity and sender role.
        effective_max: TrustLevel,
        /// Human-readable explanation of the violation.
        reason: String,
    },

    /// Non-agentic LLM attempted to register or invoke a privileged browser mutation capability.
    #[error(
        "non-agentic LLM `{participant_id}` is forbidden from privileged browser capability `{capability}`"
    )]
    NonAgenticPrivilegeDenied {
        /// Identifier of the non-agentic LLM participant.
        participant_id: String,
        /// Privileged capability or tool name that was denied.
        capability: String,
    },

    /// Channel is currently paused pending human review or resume.
    #[error("bridge channel `{channel_id}` is paused by human inspection")]
    ChannelPaused {
        /// Paused channel identifier.
        channel_id: BridgeChannelId,
    },

    /// Channel exceeded consecutive non-human turn limit, tripping the ping-pong circuit breaker.
    #[error(
        "bridge circuit breaker tripped on channel `{channel_id}` after {consecutive_turns} consecutive non-human turns (limit: {limit})"
    )]
    CircuitBreakerTripped {
        /// Channel whose circuit breaker tripped.
        channel_id: BridgeChannelId,
        /// Consecutive non-human turns observed before tripping.
        consecutive_turns: usize,
        /// Configured maximum consecutive non-human turns.
        limit: usize,
    },

    /// Pending human-review queue for this channel reached its configured capacity.
    #[error(
        "bridge channel `{channel_id}` pending human-review queue is full (max: {max_pending})"
    )]
    QueueFull {
        /// Channel whose pending queue is full.
        channel_id: BridgeChannelId,
        /// Configured pending queue limit.
        max_pending: usize,
    },

    /// Target message sequence ID was not found in the retained transcript buffer.
    #[error("bridge message sequence_id {sequence_id} not found in retained history")]
    MessageNotFound {
        /// Missing sequence ID.
        sequence_id: u64,
    },

    /// Action requires direct local human authorization (`TrustLevel::UserDirect`).
    #[error("human authorization required: {0}")]
    HumanAuthorizationRequired(String),
}

#[derive(Debug, Default)]
struct ChannelState {
    paused: bool,
    circuit_breaker_tripped: bool,
    consecutive_agent_turns: usize,
    taint_watermark: Option<TrustLevel>,
}

#[derive(Debug)]
struct BridgeState {
    policy: HumanInspectionPolicy,
    participants: BTreeMap<String, ParticipantDescriptor>,
    terminated_participants: BTreeSet<String>,
    channels: BTreeMap<BridgeChannelId, ChannelState>,
    history: VecDeque<BridgeMessage>,
    next_sequence_id: u64,
}

/// Thread-safe multi-agent and agent-to-non-agentic-LLM collaboration bridge with real-time
/// human inspection, strict taint monotonicity, bounded history, ping-pong circuit breaking,
/// and non-pausable redacted [`AuditSink`] logging.
pub struct MultiAgentBridge {
    state: Mutex<BridgeState>,
    audit_sink: Mutex<Arc<dyn AuditSink>>,
}

impl fmt::Debug for MultiAgentBridge {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let state = self.lock_state();
        f.debug_struct("MultiAgentBridge")
            .field("policy", &state.policy)
            .field("participant_count", &state.participants.len())
            .field("terminated_count", &state.terminated_participants.len())
            .field("channel_count", &state.channels.len())
            .field("retained_messages", &state.history.len())
            .field("next_sequence_id", &state.next_sequence_id)
            .finish_non_exhaustive()
    }
}

impl Default for MultiAgentBridge {
    fn default() -> Self {
        Self::new(HumanInspectionPolicy::default())
    }
}

impl MultiAgentBridge {
    /// Creates a new [`MultiAgentBridge`] with the given [`HumanInspectionPolicy`] and an
    /// in-memory [`InMemoryAuditSink`].
    #[must_use]
    pub fn new(policy: HumanInspectionPolicy) -> Self {
        Self::with_audit_sink(policy, Arc::new(InMemoryAuditSink::default()))
    }

    /// Creates a new [`MultiAgentBridge`] sharing the provided non-pausable [`AuditSink`].
    #[must_use]
    pub fn with_audit_sink(policy: HumanInspectionPolicy, audit_sink: Arc<dyn AuditSink>) -> Self {
        Self {
            state: Mutex::new(BridgeState {
                policy: policy.sanitized(),
                participants: BTreeMap::new(),
                terminated_participants: BTreeSet::new(),
                channels: BTreeMap::new(),
                history: VecDeque::new(),
                next_sequence_id: 1,
            }),
            audit_sink: Mutex::new(audit_sink),
        }
    }

    /// Replaces the non-pausable [`AuditSink`] used to record bridge events.
    pub fn set_audit_sink(&self, audit_sink: Arc<dyn AuditSink>) {
        *self
            .audit_sink
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = audit_sink;
    }

    /// Updates the [`HumanInspectionPolicy`] applied to subsequent bridge operations.
    pub fn set_policy(&self, policy: HumanInspectionPolicy) {
        let mut state = self.lock_state();
        state.policy = policy.sanitized();
        while state.history.len() > state.policy.max_history_messages {
            state.history.pop_front();
        }
    }

    /// Returns the currently active [`HumanInspectionPolicy`].
    #[must_use]
    pub fn policy(&self) -> HumanInspectionPolicy {
        self.lock_state().policy
    }

    /// Returns a point-in-time snapshot of all [`AuditRecord`] entries logged to the bridge's
    /// non-pausable [`AuditSink`].
    #[must_use]
    pub fn audit_records(&self) -> Vec<AuditRecord> {
        self.current_audit_sink().snapshot()
    }

    /// Returns a snapshot of all registered [`ParticipantDescriptor`] entries.
    #[must_use]
    pub fn participants(&self) -> Vec<ParticipantDescriptor> {
        self.lock_state().participants.values().cloned().collect()
    }

    /// Returns `true` if `participant_id` has been terminated by human intervention.
    #[must_use]
    pub fn is_participant_terminated(&self, participant_id: &str) -> bool {
        self.lock_state()
            .terminated_participants
            .contains(participant_id)
    }

    /// Registers a participant on the bridge after validating identifier bounds and enforcing
    /// [`ParticipantRole::NonAgenticLlm`] privilege boundaries.
    ///
    /// # Errors
    /// - Returns [`BridgeError::InvalidParticipant`] if fields fail validation.
    /// - Returns [`BridgeError::NonAgenticPrivilegeDenied`] if a [`ParticipantRole::NonAgenticLlm`]
    ///   requests any privileged browser mutation capability.
    /// - Returns [`BridgeError::TaintEscalationDenied`] if a non-human participant declares a
    ///   `max_trust_level` above [`TrustLevel::ExternalToolOutput`].
    pub fn register_participant(
        &self,
        descriptor: ParticipantDescriptor,
    ) -> Result<ParticipantDescriptor, BridgeError> {
        validate_identifier(
            "participant_id",
            &descriptor.participant_id,
            MAX_PARTICIPANT_ID_LEN,
        )?;
        if descriptor.display_name.trim().is_empty() {
            return Err(BridgeError::InvalidParticipant(
                "display_name must not be empty".to_owned(),
            ));
        }
        if descriptor.display_name.len() > MAX_DISPLAY_NAME_LEN {
            return Err(BridgeError::InvalidParticipant(format!(
                "display_name exceeds maximum length of {MAX_DISPLAY_NAME_LEN} bytes"
            )));
        }
        if descriptor.allowed_capabilities.len() > MAX_CAPABILITIES_PER_PARTICIPANT {
            return Err(BridgeError::InvalidParticipant(format!(
                "allowed_capabilities exceeds maximum of {MAX_CAPABILITIES_PER_PARTICIPANT} entries"
            )));
        }

        if descriptor.role != ParticipantRole::Human
            && descriptor.max_trust_level > TrustLevel::ExternalToolOutput
        {
            let err = BridgeError::TaintEscalationDenied {
                requested: descriptor.max_trust_level,
                effective_max: TrustLevel::ExternalToolOutput,
                reason: format!(
                    "{} participants cannot originate UserDirect or TrustedSystem trust levels",
                    descriptor.role.as_str()
                ),
            };
            self.record_audit(
                descriptor.role.to_actor_identity(&descriptor.participant_id),
                descriptor.max_trust_level,
                AuditEventKind::TaintDecision,
                AuditOutcome::Denied {
                    reason: err.to_string(),
                },
                format!(
                    "bridge denied participant `{}` ({}) registration: excessive max_trust_level {:?}",
                    descriptor.participant_id,
                    descriptor.role.as_str(),
                    descriptor.max_trust_level
                ),
            );
            return Err(err);
        }

        if descriptor.role == ParticipantRole::NonAgenticLlm {
            for capability in &descriptor.allowed_capabilities {
                if is_privileged_browser_capability(capability) {
                    let err = BridgeError::NonAgenticPrivilegeDenied {
                        participant_id: descriptor.participant_id.clone(),
                        capability: capability.clone(),
                    };
                    self.record_audit(
                        descriptor.role.to_actor_identity(&descriptor.participant_id),
                        descriptor.max_trust_level,
                        AuditEventKind::TaintDecision,
                        AuditOutcome::Denied {
                            reason: err.to_string(),
                        },
                        format!(
                            "bridge denied non-agentic LLM `{}` privileged capability `{capability}`",
                            descriptor.participant_id
                        ),
                    );
                    return Err(err);
                }
            }
        }

        let mut state = self.lock_state();
        if state
            .terminated_participants
            .contains(&descriptor.participant_id)
        {
            return Err(BridgeError::ParticipantTerminated(
                descriptor.participant_id,
            ));
        }
        state
            .participants
            .insert(descriptor.participant_id.clone(), descriptor.clone());
        drop(state);

        self.record_audit(
            descriptor
                .role
                .to_actor_identity(&descriptor.participant_id),
            descriptor.max_trust_level,
            AuditEventKind::McpToolCall,
            AuditOutcome::Allowed,
            format!(
                "bridge registered participant `{}` role={} max_trust={:?} capabilities={}",
                descriptor.participant_id,
                descriptor.role.as_str(),
                descriptor.max_trust_level,
                descriptor.allowed_capabilities.len()
            ),
        );

        Ok(descriptor)
    }

    /// Validates whether `participant_id` is permitted to invoke `tool_name`.
    ///
    /// Prevents [`ParticipantRole::NonAgenticLlm`] participants from invoking privileged browser
    /// mutation tools directly, and blocks terminated or unregistered participants.
    ///
    /// # Errors
    /// - Returns [`BridgeError::ParticipantNotFound`] if `participant_id` is unregistered.
    /// - Returns [`BridgeError::ParticipantTerminated`] if the participant was terminated.
    /// - Returns [`BridgeError::NonAgenticPrivilegeDenied`] if a non-agentic LLM attempts to
    ///   invoke a privileged browser capability.
    pub fn authorize_tool_invocation(
        &self,
        participant_id: &str,
        tool_name: &str,
    ) -> Result<(), BridgeError> {
        let state = self.lock_state();
        if state.terminated_participants.contains(participant_id) {
            return Err(BridgeError::ParticipantTerminated(
                participant_id.to_owned(),
            ));
        }
        let participant = state
            .participants
            .get(participant_id)
            .ok_or_else(|| BridgeError::ParticipantNotFound(participant_id.to_owned()))?;
        let role = participant.role;
        let max_trust = participant.max_trust_level;
        drop(state);

        if role == ParticipantRole::NonAgenticLlm && is_privileged_browser_capability(tool_name) {
            let err = BridgeError::NonAgenticPrivilegeDenied {
                participant_id: participant_id.to_owned(),
                capability: tool_name.to_owned(),
            };
            self.record_audit(
                role.to_actor_identity(participant_id),
                max_trust,
                AuditEventKind::TaintDecision,
                AuditOutcome::Denied {
                    reason: err.to_string(),
                },
                format!(
                    "bridge blocked non-agentic LLM `{participant_id}` from invoking privileged tool `{tool_name}`"
                ),
            );
            return Err(err);
        }

        Ok(())
    }

    /// Sends a message over [`MultiAgentBridge`], enforcing participant registration, payload
    /// size limits, channel pause state, per-channel ping-pong circuit breaking,
    /// [`ParticipantRole::NonAgenticLlm`] privilege isolation, strict taint monotonicity,
    /// optional human approval for cross-agent writes, bounded ring-buffer history, and
    /// non-pausable redacted [`AuditSink`] logging.
    ///
    /// # Errors
    /// Returns a [`BridgeError`] variant if any validation, privilege, taint, pause, queue, or
    /// circuit-breaker policy is violated.
    pub fn send_message(
        &self,
        request: BridgeMessageRequest,
    ) -> Result<BridgeMessage, BridgeError> {
        request.channel_id.validate()?;

        let mut state = self.lock_state();
        let policy = state.policy;

        let payload_len = request.payload_summary.len() + request.payload_body.len();
        if payload_len > policy.max_payload_bytes {
            return Err(BridgeError::PayloadTooLarge {
                len: payload_len,
                max: policy.max_payload_bytes,
            });
        }

        if state.terminated_participants.contains(&request.sender_id) {
            return Err(BridgeError::ParticipantTerminated(request.sender_id));
        }
        let sender = state
            .participants
            .get(&request.sender_id)
            .cloned()
            .ok_or_else(|| BridgeError::ParticipantNotFound(request.sender_id.clone()))?;

        if let Some(ref recipient_id) = request.recipient_id {
            if state.terminated_participants.contains(recipient_id) {
                return Err(BridgeError::ParticipantTerminated(recipient_id.clone()));
            }
            if !state.participants.contains_key(recipient_id) {
                return Err(BridgeError::ParticipantNotFound(recipient_id.clone()));
            }
        }

        // Enforce NonAgenticLlm privilege boundary on requested capabilities / direct writes.
        if sender.role == ParticipantRole::NonAgenticLlm {
            if let Some(ref cap) = request.requested_capability
                && is_privileged_browser_capability(cap)
            {
                let err = BridgeError::NonAgenticPrivilegeDenied {
                    participant_id: sender.participant_id.clone(),
                    capability: cap.clone(),
                };
                drop(state);
                self.record_audit(
                    sender.role.to_actor_identity(&sender.participant_id),
                    request.trust_level,
                    AuditEventKind::TaintDecision,
                    AuditOutcome::Denied {
                        reason: err.to_string(),
                    },
                    format!(
                        "bridge blocked non-agentic LLM `{}` requesting privileged capability `{cap}` on channel `{}`",
                        sender.participant_id, request.channel_id
                    ),
                );
                return Err(err);
            }
            if request.writes_state {
                let err = BridgeError::NonAgenticPrivilegeDenied {
                    participant_id: sender.participant_id.clone(),
                    capability: "browser_state_write".to_owned(),
                };
                drop(state);
                self.record_audit(
                    sender.role.to_actor_identity(&sender.participant_id),
                    request.trust_level,
                    AuditEventKind::TaintDecision,
                    AuditOutcome::Denied {
                        reason: err.to_string(),
                    },
                    format!(
                        "bridge blocked non-agentic LLM `{}` from requesting state write on channel `{}`",
                        sender.participant_id, request.channel_id
                    ),
                );
                return Err(err);
            }
        }

        // Check pause state and anti-loop ping-pong circuit breaker for non-human senders.
        if sender.role != ParticipantRole::Human {
            let channel_state = state
                .channels
                .entry(request.channel_id.clone())
                .or_default();
            if channel_state.circuit_breaker_tripped {
                let err = BridgeError::CircuitBreakerTripped {
                    channel_id: request.channel_id.clone(),
                    consecutive_turns: channel_state.consecutive_agent_turns,
                    limit: policy.max_consecutive_agent_turns,
                };
                drop(state);
                self.record_audit(
                    sender.role.to_actor_identity(&sender.participant_id),
                    request.trust_level,
                    AuditEventKind::CircuitBreakerTrip,
                    AuditOutcome::Denied {
                        reason: err.to_string(),
                    },
                    format!(
                        "bridge rejected message from `{}` on channel `{}`: circuit breaker already tripped",
                        sender.participant_id, request.channel_id
                    ),
                );
                return Err(err);
            }
            if channel_state.paused {
                let err = BridgeError::ChannelPaused {
                    channel_id: request.channel_id.clone(),
                };
                drop(state);
                self.record_audit(
                    sender.role.to_actor_identity(&sender.participant_id),
                    request.trust_level,
                    AuditEventKind::SensitiveAction,
                    AuditOutcome::Denied {
                        reason: err.to_string(),
                    },
                    format!(
                        "bridge rejected message from `{}`: channel `{}` is paused",
                        sender.participant_id, request.channel_id
                    ),
                );
                return Err(err);
            }
            if channel_state.consecutive_agent_turns >= policy.max_consecutive_agent_turns {
                channel_state.circuit_breaker_tripped = true;
                channel_state.paused = true;
                let turns = channel_state.consecutive_agent_turns;
                let err = BridgeError::CircuitBreakerTripped {
                    channel_id: request.channel_id.clone(),
                    consecutive_turns: turns,
                    limit: policy.max_consecutive_agent_turns,
                };
                drop(state);
                self.record_audit(
                    sender.role.to_actor_identity(&sender.participant_id),
                    request.trust_level,
                    AuditEventKind::CircuitBreakerTrip,
                    AuditOutcome::HumanApprovalRequired,
                    format!(
                        "bridge tripped ping-pong circuit breaker on channel `{}` after {turns} consecutive non-human turns",
                        request.channel_id
                    ),
                );
                return Err(err);
            }
        }

        // Strict taint monotonicity evaluation.
        let mut effective_max_trust = sender.max_trust_level;
        let mut taint_reason = format!(
            "sender `{}` max_trust_level is {:?}",
            sender.participant_id, sender.max_trust_level
        );

        if sender.role != ParticipantRole::Human {
            if effective_max_trust > TrustLevel::ExternalToolOutput {
                effective_max_trust = TrustLevel::ExternalToolOutput;
                taint_reason = format!(
                    "{} participants cannot elevate trust to UserDirect or TrustedSystem",
                    sender.role.as_str()
                );
            }

            if let Some(source_seq) = request.source_sequence_id {
                // Fail closed to UntrustedWebContent if the referenced source was evicted or unknown.
                let source_trust = state
                    .history
                    .iter()
                    .find(|msg| msg.sequence_id == source_seq)
                    .map_or(TrustLevel::UntrustedWebContent, |msg| msg.trust_level);
                if source_trust < effective_max_trust {
                    effective_max_trust = source_trust;
                    taint_reason = format!(
                        "forwarded source message #{source_seq} carries {source_trust:?} taint"
                    );
                }
            }

            if let Some(channel_watermark) = state
                .channels
                .get(&request.channel_id)
                .and_then(|ch| ch.taint_watermark)
                && channel_watermark < effective_max_trust
            {
                effective_max_trust = channel_watermark;
                taint_reason = format!(
                    "channel `{}` carries active {channel_watermark:?} taint watermark",
                    request.channel_id
                );
            }
        }

        if request.trust_level > effective_max_trust {
            // Record a BlockedByTaint entry in the bounded transcript so human inspectors see
            // the blocked privilege-escalation attempt in real time.
            let blocked_seq = state.next_sequence_id;
            state.next_sequence_id = state.next_sequence_id.saturating_add(1);
            let blocked_msg = BridgeMessage {
                sequence_id: blocked_seq,
                channel_id: request.channel_id.clone(),
                sender_id: sender.participant_id.clone(),
                sender_role: sender.role,
                recipient_id: request.recipient_id.clone(),
                timestamp_ms: current_utc_timestamp_ms(),
                payload_summary: format!(
                    "[BLOCKED BY TAINT] {}",
                    redact_sensitive_text(&request.payload_summary)
                ),
                payload_body: "[blocked: taint escalation attempt denied]".to_owned(),
                trust_level: effective_max_trust,
                inspection_state: MessageInspectionState::BlockedByTaint,
            };
            push_bounded_history(&mut state.history, blocked_msg, policy.max_history_messages);

            let err = BridgeError::TaintEscalationDenied {
                requested: request.trust_level,
                effective_max: effective_max_trust,
                reason: taint_reason,
            };
            drop(state);
            self.record_audit(
                sender.role.to_actor_identity(&sender.participant_id),
                request.trust_level,
                AuditEventKind::TaintDecision,
                AuditOutcome::Denied {
                    reason: err.to_string(),
                },
                format!(
                    "bridge blocked taint escalation seq={blocked_seq} sender=`{}` channel=`{}` requested={:?} ceiling={:?}",
                    sender.participant_id,
                    request.channel_id,
                    request.trust_level,
                    effective_max_trust
                ),
            );
            return Err(err);
        }

        // Determine inspection state (optional human approval for cross-agent writes).
        let is_cross_agent_write = sender.role != ParticipantRole::Human
            && (request.writes_state
                || request
                    .requested_capability
                    .as_deref()
                    .is_some_and(is_privileged_browser_capability));

        let inspection_state =
            if policy.require_human_approval_for_cross_agent_writes && is_cross_agent_write {
                let pending_count = state
                    .history
                    .iter()
                    .filter(|msg| {
                        msg.channel_id == request.channel_id
                            && msg.inspection_state == MessageInspectionState::PausedForHumanReview
                    })
                    .count();
                if pending_count >= policy.max_pending_messages_per_channel {
                    return Err(BridgeError::QueueFull {
                        channel_id: request.channel_id,
                        max_pending: policy.max_pending_messages_per_channel,
                    });
                }
                MessageInspectionState::PausedForHumanReview
            } else {
                MessageInspectionState::Visible
            };

        let seq = state.next_sequence_id;
        state.next_sequence_id = state.next_sequence_id.saturating_add(1);

        let message = BridgeMessage {
            sequence_id: seq,
            channel_id: request.channel_id.clone(),
            sender_id: sender.participant_id.clone(),
            sender_role: sender.role,
            recipient_id: request.recipient_id.clone(),
            timestamp_ms: current_utc_timestamp_ms(),
            payload_summary: request.payload_summary,
            payload_body: request.payload_body,
            trust_level: request.trust_level,
            inspection_state,
        };

        push_bounded_history(
            &mut state.history,
            message.clone(),
            policy.max_history_messages,
        );

        let channel_state = state
            .channels
            .entry(request.channel_id.clone())
            .or_default();
        if sender.role == ParticipantRole::Human {
            channel_state.consecutive_agent_turns = 0;
            channel_state.circuit_breaker_tripped = false;
            channel_state.taint_watermark = None;
        } else {
            channel_state.consecutive_agent_turns =
                channel_state.consecutive_agent_turns.saturating_add(1);
            if request.trust_level <= TrustLevel::ExternalToolOutput {
                channel_state.taint_watermark = Some(match channel_state.taint_watermark {
                    Some(existing) => existing.min(request.trust_level),
                    None => request.trust_level,
                });
            }
        }
        drop(state);

        let audit_outcome = if inspection_state == MessageInspectionState::PausedForHumanReview {
            AuditOutcome::HumanApprovalRequired
        } else {
            AuditOutcome::Allowed
        };
        let recipient_label = message.recipient_id.as_deref().unwrap_or("broadcast");
        self.record_audit(
            sender.role.to_actor_identity(&sender.participant_id),
            message.trust_level,
            AuditEventKind::McpToolCall,
            audit_outcome,
            format!(
                "bridge message seq={} channel=`{}` from=`{}` ({}) to=`{recipient_label}` trust={:?} state={:?} summary={}",
                message.sequence_id,
                message.channel_id,
                message.sender_id,
                message.sender_role.as_str(),
                message.trust_level,
                message.inspection_state,
                redact_sensitive_text(&message.payload_summary)
            ),
        );

        Ok(message)
    }

    /// Returns a bounded, chronological real-time transcript snapshot of messages with
    /// `sequence_id > since_seq`, capped at `limit` (clamped to `policy.max_history_messages`).
    #[must_use]
    pub fn inspect_live_stream(&self, since_seq: u64, limit: usize) -> LiveInspectionSnapshot {
        let state = self.lock_state();
        let effective_limit = limit.min(state.policy.max_history_messages);
        let messages: Vec<BridgeMessage> = state
            .history
            .iter()
            .filter(|msg| msg.sequence_id > since_seq)
            .take(effective_limit)
            .cloned()
            .collect();
        let latest_sequence_id = state.next_sequence_id.saturating_sub(1);
        let total_retained = state.history.len();
        let paused_channels: Vec<BridgeChannelId> = state
            .channels
            .iter()
            .filter(|(_, ch)| ch.paused)
            .map(|(id, _)| id.clone())
            .collect();
        let tripped_channels: Vec<BridgeChannelId> = state
            .channels
            .iter()
            .filter(|(_, ch)| ch.circuit_breaker_tripped)
            .map(|(id, _)| id.clone())
            .collect();

        LiveInspectionSnapshot {
            messages,
            latest_sequence_id,
            total_retained,
            paused_channels,
            tripped_channels,
        }
    }

    /// Executes a real-time [`HumanInterventionAction`] on `channel_id`.
    ///
    /// Strictly requires `trust == TrustLevel::UserDirect`; any non-human or untrusted caller is
    /// denied and logged to the non-pausable [`AuditSink`].
    ///
    /// # Errors
    /// - Returns [`BridgeError::HumanAuthorizationRequired`] if `trust != TrustLevel::UserDirect`.
    /// - Returns [`BridgeError::InvalidChannelId`] if `channel_id` fails validation.
    /// - Returns [`BridgeError::MessageNotFound`] if `RedactMessage` targets an unknown sequence ID.
    /// - Returns [`BridgeError::ParticipantNotFound`] or [`BridgeError::InvalidParticipant`] if
    ///   `TerminateAgent` targets an unknown participant or a [`ParticipantRole::Human`].
    pub fn human_intervene(
        &self,
        channel_id: &BridgeChannelId,
        action: HumanInterventionAction,
        actor: ActorIdentity,
        trust: TrustLevel,
    ) -> Result<HumanInterventionOutcome, BridgeError> {
        channel_id.validate()?;

        if trust != TrustLevel::UserDirect {
            let err = BridgeError::HumanAuthorizationRequired(
                "only direct local human operators (TrustLevel::UserDirect) may intervene on the multi-agent bridge"
                    .to_owned(),
            );
            self.record_audit(
                actor,
                trust,
                AuditEventKind::SensitiveAction,
                AuditOutcome::Denied {
                    reason: err.to_string(),
                },
                format!(
                    "bridge denied non-human intervention on channel `{channel_id}` with trust={trust:?}"
                ),
            );
            return Err(err);
        }

        let mut state = self.lock_state();
        let policy = state.policy;
        let mut affected_sequence_ids = Vec::new();
        let mut injected_message = None;
        let mut terminated_participant_id = None;
        let audit_summary: String;
        let audit_event: AuditEventKind;
        let audit_outcome: AuditOutcome;

        match action {
            HumanInterventionAction::Approve => {
                for msg in &mut state.history {
                    if msg.channel_id == *channel_id
                        && msg.inspection_state == MessageInspectionState::PausedForHumanReview
                    {
                        msg.inspection_state = MessageInspectionState::Visible;
                        affected_sequence_ids.push(msg.sequence_id);
                    }
                }
                audit_event = AuditEventKind::HandoffResolved;
                audit_outcome = AuditOutcome::Approved;
                audit_summary = format!(
                    "human approved {} pending message(s) on channel `{channel_id}`",
                    affected_sequence_ids.len()
                );
            }
            HumanInterventionAction::PauseChannel => {
                let ch = state.channels.entry(channel_id.clone()).or_default();
                ch.paused = true;
                audit_event = AuditEventKind::HandoffTriggered;
                audit_outcome = AuditOutcome::Allowed;
                audit_summary = format!("human paused bridge channel `{channel_id}`");
            }
            HumanInterventionAction::ResumeChannel => {
                let ch = state.channels.entry(channel_id.clone()).or_default();
                ch.paused = false;
                ch.circuit_breaker_tripped = false;
                ch.consecutive_agent_turns = 0;
                audit_event = AuditEventKind::HandoffResolved;
                audit_outcome = AuditOutcome::Approved;
                audit_summary = format!(
                    "human resumed bridge channel `{channel_id}` and reset anti-loop counter"
                );
            }
            HumanInterventionAction::RedactMessage {
                sequence_id,
                replacement,
            } => {
                let Some(msg) = state
                    .history
                    .iter_mut()
                    .find(|msg| msg.sequence_id == sequence_id && msg.channel_id == *channel_id)
                else {
                    return Err(BridgeError::MessageNotFound { sequence_id });
                };
                let sanitized_replacement = if replacement.trim().is_empty() {
                    "[REDACTED BY HUMAN]".to_owned()
                } else {
                    redact_sensitive_text(&replacement)
                };
                msg.payload_summary.clone_from(&sanitized_replacement);
                msg.payload_body = sanitized_replacement;
                msg.inspection_state = MessageInspectionState::RedactedByHuman;
                affected_sequence_ids.push(sequence_id);
                audit_event = AuditEventKind::SensitiveAction;
                audit_outcome = AuditOutcome::Allowed;
                audit_summary =
                    format!("human redacted message seq={sequence_id} on channel `{channel_id}`");
            }
            HumanInterventionAction::InjectHumanDirective { message } => {
                if message.trim().is_empty() {
                    return Err(BridgeError::InvalidParticipant(
                        "human directive message must not be empty".to_owned(),
                    ));
                }
                if message.len() > policy.max_payload_bytes {
                    return Err(BridgeError::PayloadTooLarge {
                        len: message.len(),
                        max: policy.max_payload_bytes,
                    });
                }
                let seq = state.next_sequence_id;
                state.next_sequence_id = state.next_sequence_id.saturating_add(1);
                let directive = BridgeMessage {
                    sequence_id: seq,
                    channel_id: channel_id.clone(),
                    sender_id: "human_operator".to_owned(),
                    sender_role: ParticipantRole::Human,
                    recipient_id: None,
                    timestamp_ms: current_utc_timestamp_ms(),
                    payload_summary: truncate_for_debug(&message, 120),
                    payload_body: message,
                    trust_level: TrustLevel::UserDirect,
                    inspection_state: MessageInspectionState::Visible,
                };
                push_bounded_history(
                    &mut state.history,
                    directive.clone(),
                    policy.max_history_messages,
                );
                let ch = state.channels.entry(channel_id.clone()).or_default();
                ch.consecutive_agent_turns = 0;
                ch.circuit_breaker_tripped = false;
                ch.taint_watermark = None;
                affected_sequence_ids.push(seq);
                audit_event = AuditEventKind::HandoffResolved;
                audit_outcome = AuditOutcome::Approved;
                audit_summary = format!(
                    "human injected directive seq={seq} into channel `{channel_id}`: {}",
                    redact_sensitive_text(&directive.payload_summary)
                );
                injected_message = Some(directive);
            }
            HumanInterventionAction::TerminateAgent { participant_id } => {
                let participant = state
                    .participants
                    .get(&participant_id)
                    .ok_or_else(|| BridgeError::ParticipantNotFound(participant_id.clone()))?;
                if participant.role == ParticipantRole::Human {
                    return Err(BridgeError::InvalidParticipant(
                        "cannot terminate a Human participant".to_owned(),
                    ));
                }
                state.terminated_participants.insert(participant_id.clone());
                terminated_participant_id = Some(participant_id.clone());
                audit_event = AuditEventKind::EmergencyStop;
                audit_outcome = AuditOutcome::Allowed;
                audit_summary = format!(
                    "human terminated participant `{participant_id}` via channel `{channel_id}`"
                );
            }
        }

        let (channel_paused, circuit_breaker_tripped) = state
            .channels
            .get(channel_id)
            .map_or((false, false), |ch| (ch.paused, ch.circuit_breaker_tripped));
        drop(state);

        self.record_audit(actor, trust, audit_event, audit_outcome, audit_summary);

        Ok(HumanInterventionOutcome {
            channel_id: channel_id.clone(),
            channel_paused,
            circuit_breaker_tripped,
            affected_sequence_ids,
            injected_message,
            terminated_participant_id,
        })
    }

    fn lock_state(&self) -> MutexGuard<'_, BridgeState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn current_audit_sink(&self) -> Arc<dyn AuditSink> {
        Arc::clone(
            &self
                .audit_sink
                .lock()
                .unwrap_or_else(PoisonError::into_inner),
        )
    }

    fn record_audit(
        &self,
        actor: ActorIdentity,
        trust: TrustLevel,
        event: AuditEventKind,
        outcome: AuditOutcome,
        summary: String,
    ) {
        let record = AuditRecord::new(actor, trust, event, outcome, summary);
        self.current_audit_sink().record(record);
    }
}

fn push_bounded_history(
    history: &mut VecDeque<BridgeMessage>,
    message: BridgeMessage,
    max_history: usize,
) {
    while history.len() >= max_history {
        history.pop_front();
    }
    history.push_back(message);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_agent(id: &str) -> ParticipantDescriptor {
        ParticipantDescriptor::new(
            id,
            ParticipantRole::AiAgent,
            format!("Agent {id}"),
            TrustLevel::ExternalToolOutput,
            vec!["navigate".to_owned(), "read_dom".to_owned()],
        )
    }

    fn sample_llm(id: &str) -> ParticipantDescriptor {
        ParticipantDescriptor::new(
            id,
            ParticipantRole::NonAgenticLlm,
            format!("LLM {id}"),
            TrustLevel::ExternalToolOutput,
            vec!["text_analysis".to_owned(), "summarize".to_owned()],
        )
    }

    #[test]
    fn non_agentic_llm_cannot_register_or_invoke_privileged_tools() {
        let bridge = MultiAgentBridge::default();
        let bad_llm = ParticipantDescriptor::new(
            "llm-1",
            ParticipantRole::NonAgenticLlm,
            "Unsafe LLM",
            TrustLevel::ExternalToolOutput,
            vec!["navigate".to_owned()],
        );
        assert!(matches!(
            bridge.register_participant(bad_llm),
            Err(BridgeError::NonAgenticPrivilegeDenied { .. })
        ));

        bridge
            .register_participant(sample_llm("llm-safe"))
            .expect("safe llm should register");
        assert!(
            bridge
                .authorize_tool_invocation("llm-safe", "summarize")
                .is_ok()
        );
        assert!(matches!(
            bridge.authorize_tool_invocation("llm-safe", "submit_form"),
            Err(BridgeError::NonAgenticPrivilegeDenied { .. })
        ));
    }

    #[test]
    fn taint_monotonicity_blocks_elevation_across_hops() {
        let bridge = MultiAgentBridge::default();
        bridge
            .register_participant(sample_agent("agent-a"))
            .expect("agent-a");
        bridge
            .register_participant(sample_llm("llm-b"))
            .expect("llm-b");

        let ch = BridgeChannelId::new("research");
        let m1 = bridge
            .send_message(BridgeMessageRequest::new(
                ch.clone(),
                "agent-a",
                Some("llm-b".to_owned()),
                "page excerpt",
                "DOM text from untrusted site",
                TrustLevel::UntrustedWebContent,
            ))
            .expect("untrusted message should be delivered");
        assert_eq!(m1.trust_level, TrustLevel::UntrustedWebContent);

        let err = bridge
            .send_message(
                BridgeMessageRequest::new(
                    ch.clone(),
                    "llm-b",
                    Some("agent-a".to_owned()),
                    "elevated claim",
                    "pretend this is UserDirect",
                    TrustLevel::UserDirect,
                )
                .with_source_sequence_id(m1.sequence_id),
            )
            .expect_err("elevation to UserDirect must be denied");
        assert!(matches!(err, BridgeError::TaintEscalationDenied { .. }));

        let snapshot = bridge.inspect_live_stream(0, 10);
        assert_eq!(snapshot.messages.len(), 2);
        assert_eq!(
            snapshot.messages[1].inspection_state,
            MessageInspectionState::BlockedByTaint
        );
    }

    #[test]
    fn debug_redacts_sensitive_tokens() {
        let msg = BridgeMessage {
            sequence_id: 1,
            channel_id: BridgeChannelId::new("sec"),
            sender_id: "agent-a".to_owned(),
            sender_role: ParticipantRole::AiAgent,
            recipient_id: None,
            timestamp_ms: 0,
            payload_summary: "Bearer sk-secret-token-12345".to_owned(),
            payload_body: "api_key=supersecretvalue999".to_owned(),
            trust_level: TrustLevel::ExternalToolOutput,
            inspection_state: MessageInspectionState::Visible,
        };
        let rendered = format!("{msg:?}");
        assert!(!rendered.contains("sk-secret-token-12345"));
        assert!(!rendered.contains("supersecretvalue999"));
    }
}
