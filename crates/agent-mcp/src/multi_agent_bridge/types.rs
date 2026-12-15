use std::fmt;

use browser_core::{ActorIdentity, TrustLevel, redact_action_log_text};
use serde::{Deserialize, Serialize};
use thiserror::Error;

#[cfg(doc)]
use super::MultiAgentBridge;
use super::{
    DEFAULT_MAX_CONSECUTIVE_AGENT_TURNS, DEFAULT_MAX_HISTORY_MESSAGES, DEFAULT_MAX_PAYLOAD_BYTES,
    DEFAULT_MAX_PENDING_PER_CHANNEL, HARD_MAX_HISTORY_MESSAGES, MAX_CHANNEL_ID_LEN,
    MAX_DEBUG_TEXT_CHARS, truncate_for_debug,
};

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
            &redact_action_log_text(&self.payload_summary),
            MAX_DEBUG_TEXT_CHARS,
        );
        let safe_body = truncate_for_debug(
            &redact_action_log_text(&self.payload_body),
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
    pub(super) fn sanitized(self) -> Self {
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
    /// Participant IDs permanently banned and evicted for violating chat rate limits or human moderation.
    #[serde(default)]
    pub banned_participants: Vec<String>,
    /// Participant IDs currently silenced from sending outbound chat messages by human moderation.
    #[serde(default)]
    pub silenced_participants: Vec<String>,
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

    /// Participant was automatically evicted and permanently banned from chat for spamming,
    /// or manually banned by human moderation.
    #[error("bridge participant `{participant_id}` is permanently banned from chat: {reason}")]
    ParticipantPermanentlyBanned {
        /// Identifier of the permanently banned participant.
        participant_id: String,
        /// Human-readable reason for the permanent ban.
        reason: String,
    },

    /// Participant is currently silenced by human moderation and cannot send outbound chat messages.
    #[error(
        "bridge participant `{0}` is silenced by human moderation and cannot send outbound messages"
    )]
    ParticipantSilenced(String),

    /// Channel identifier failed validation.
    #[error("invalid bridge channel id: {0}")]
    InvalidChannelId(String),

    /// Message payload contained non-text, binary, media, or unsafe control content.
    #[error("bridge message rejected as non-text payload: {0}")]
    NonTextPayload(String),

    /// Message text exceeded the maximum character limit ([`super::MAX_BRIDGE_CHAT_MESSAGE_CHARS`]).
    #[error("bridge message length ({chars} chars) exceeds maximum ({max} chars)")]
    MessageTooLong {
        /// Observed Unicode character count of the message field.
        chars: usize,
        /// Maximum permitted Unicode character count.
        max: usize,
    },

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
