//! Pure-Rust compliance audit sink, actor attribution, and outbound AI disclosure types.
//!
//! Provides a decoupled, synchronous [`AuditSink`] trait and bounded [`InMemoryAuditSink`]
//! ring buffer so autonomous actions, taint decisions, emergency stops, and human handoff
//! resolutions are recorded even while Zero-Token Sleep pauses agent hook emissions.
//!
//! All [`AuditRecord`] payloads pass through [`redact_sensitive_text`] before storage,
//! debug formatting, or JSONL export so raw tokens, passwords, cookies, and URL credentials
//! are never leaked.

use std::collections::VecDeque;
use std::fmt;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::error::CoreError;
use crate::tab::TabId;
use crate::taint::TrustLevel;

mod redaction;

pub use self::redaction::{redact_sensitive_text, redact_sensitive_text_cow};

/// Current supported schema version for persisted [`AuditRecord`] payloads.
pub const AUDIT_RECORD_SCHEMA_VERSION: u32 = 1;

/// Default maximum number of records retained by [`InMemoryAuditSink`].
pub const DEFAULT_AUDIT_SINK_CAPACITY: usize = 1024;

/// Maximum number of Unicode scalar values shown for [`AuditRecord::summary`] in [`fmt::Debug`].
pub const MAX_DEBUG_SUMMARY_CHARS: usize = 160;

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

/// Returns the current UTC wall-clock timestamp in milliseconds since the Unix epoch.
#[must_use]
pub fn current_utc_timestamp_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| u64::try_from(duration.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

/// Returns the current UTC wall-clock timestamp in milliseconds since the Unix epoch,
/// failing closed if the system clock precedes `UNIX_EPOCH` or overflows `u64`.
///
/// # Errors
/// Returns [`CoreError::ConfigError`] when the system clock is earlier than
/// `1970-01-01T00:00:00Z` or exceeds the `u64` millisecond range.
pub fn checked_current_utc_timestamp_ms() -> Result<u64, CoreError> {
    checked_utc_timestamp_ms_from_system_time(SystemTime::now())
}

fn checked_utc_timestamp_ms_from_system_time(now: SystemTime) -> Result<u64, CoreError> {
    let duration = now.duration_since(UNIX_EPOCH).map_err(|err| {
        CoreError::ConfigError(format!(
            "system clock precedes Unix epoch by {} ms; refusing to verify time-bounded security metadata",
            err.duration().as_millis()
        ))
    })?;
    u64::try_from(duration.as_millis()).map_err(|_| {
        CoreError::ConfigError("system clock timestamp overflowed u64 milliseconds".to_owned())
    })
}

fn truncate_for_debug(text: &str, max_chars: usize) -> String {
    let mut chars = text.chars();
    let truncated: String = chars.by_ref().take(max_chars).collect();
    if chars.next().is_some() {
        format!("{truncated}...")
    } else {
        truncated
    }
}

/// Immutable compliance audit entry emitted for browser and agent operations.
///
/// Implements a redacted and bounded [`fmt::Debug`] representation so sensitive tokens
/// or unbounded summaries cannot leak into diagnostic logs.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct AuditRecord {
    /// Persisted audit record schema version (`0` for legacy unversioned records; upgraded to
    /// [`AUDIT_RECORD_SCHEMA_VERSION`] on migration).
    #[serde(default)]
    pub schema_version: u32,
    /// Monotonic sequence number assigned by the [`AuditSink`].
    pub sequence: u64,
    /// UTC timestamp in milliseconds since the Unix epoch.
    pub timestamp_utc_ms: u64,
    /// Actor responsible for the audited operation.
    pub actor: ActorIdentity,
    /// Trust classification of the data or provenance driving the operation.
    pub trust: TrustLevel,
    /// Optional correlation identifier linking related requests or tool calls.
    pub correlation_id: Option<String>,
    /// Optional [`TabId`] associated with the operation.
    pub tab_id: Option<TabId>,
    /// Classification of the audited event.
    pub event: AuditEventKind,
    /// Policy or execution outcome of the event.
    pub outcome: AuditOutcome,
    /// Human-readable, redacted summary of the event.
    pub summary: String,
}

impl Default for AuditRecord {
    fn default() -> Self {
        Self {
            schema_version: AUDIT_RECORD_SCHEMA_VERSION,
            sequence: 0,
            timestamp_utc_ms: 0,
            actor: ActorIdentity::AnonymousUntrusted,
            trust: TrustLevel::UntrustedWebContent,
            correlation_id: None,
            tab_id: None,
            event: AuditEventKind::SensitiveAction,
            outcome: AuditOutcome::Denied {
                reason: "uninitialized".to_owned(),
            },
            summary: String::new(),
        }
    }
}

impl AuditRecord {
    /// Constructs a new [`AuditRecord`] stamped with the current UTC millisecond timestamp
    /// and with sensitive values redacted from `actor`, `summary`, and `outcome`.
    #[must_use]
    pub fn new(
        actor: ActorIdentity,
        trust: TrustLevel,
        event: AuditEventKind,
        outcome: AuditOutcome,
        summary: impl Into<String>,
    ) -> Self {
        Self {
            schema_version: AUDIT_RECORD_SCHEMA_VERSION,
            sequence: 0,
            timestamp_utc_ms: current_utc_timestamp_ms(),
            actor: actor.redacted(),
            trust,
            correlation_id: None,
            tab_id: None,
            event,
            outcome: outcome.redacted(),
            summary: redact_sensitive_text(&summary.into()),
        }
    }

    /// Attaches an optional correlation identifier to this record with sensitive values redacted.
    #[must_use]
    pub fn with_correlation_id(mut self, correlation_id: impl Into<String>) -> Self {
        self.correlation_id = Some(redact_sensitive_text(&correlation_id.into()));
        self
    }

    /// Attaches a [`TabId`] to this record.
    #[must_use]
    pub const fn with_tab_id(mut self, tab_id: TabId) -> Self {
        self.tab_id = Some(tab_id);
        self
    }

    /// Returns a copy of this record with sensitive values redacted from `actor`,
    /// `correlation_id`, `summary`, and `outcome`.
    #[must_use]
    pub fn redacted(mut self) -> Self {
        self.actor = self.actor.redacted();
        self.correlation_id = self.correlation_id.as_deref().map(redact_sensitive_text);
        self.summary = redact_sensitive_text(&self.summary);
        self.outcome = self.outcome.redacted();
        self
    }

    /// Serializes this record into a single-line RFC 8259 JSON object with sensitive values redacted.
    #[must_use]
    pub fn to_json_line(&self) -> String {
        let safe_correlation_id = self
            .correlation_id
            .as_deref()
            .map(redact_sensitive_text_cow);
        let safe_summary = redact_sensitive_text_cow(&self.summary);
        let safe_outcome = self.outcome.redacted();

        let mut out = String::with_capacity(256);
        out.push('{');

        out.push_str("\"schema_version\":");
        out.push_str(&self.schema_version.to_string());

        out.push_str(",\"sequence\":");
        out.push_str(&self.sequence.to_string());

        out.push_str(",\"timestamp_utc_ms\":");
        out.push_str(&self.timestamp_utc_ms.to_string());

        out.push_str(",\"actor\":");
        push_actor_json(&mut out, &self.actor);

        out.push_str(",\"trust\":");
        push_json_string(&mut out, trust_level_str(self.trust));

        out.push_str(",\"correlation_id\":");
        match safe_correlation_id.as_deref() {
            Some(id) => push_json_string(&mut out, id),
            None => out.push_str("null"),
        }

        out.push_str(",\"tab_id\":");
        match self.tab_id {
            Some(tab_id) => out.push_str(&tab_id.0.to_string()),
            None => out.push_str("null"),
        }

        out.push_str(",\"event\":");
        push_json_string(&mut out, self.event.as_str());

        out.push_str(",\"outcome\":");
        push_outcome_json(&mut out, &safe_outcome);

        out.push_str(",\"summary\":");
        push_json_string(&mut out, &safe_summary);

        out.push('}');
        out
    }
}

impl fmt::Debug for AuditRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let safe_actor = self.actor.redacted();
        let safe_correlation_id = self
            .correlation_id
            .as_deref()
            .map(redact_sensitive_text_cow);
        let safe_summary = truncate_for_debug(
            &redact_sensitive_text_cow(&self.summary),
            MAX_DEBUG_SUMMARY_CHARS,
        );
        let safe_outcome = self.outcome.redacted();
        f.debug_struct("AuditRecord")
            .field("sequence", &self.sequence)
            .field("timestamp_utc_ms", &self.timestamp_utc_ms)
            .field("actor", &safe_actor)
            .field("trust", &self.trust)
            .field("correlation_id", &safe_correlation_id)
            .field("tab_id", &self.tab_id)
            .field("event", &self.event)
            .field("outcome", &safe_outcome)
            .field("summary", &safe_summary)
            .finish()
    }
}

const fn trust_level_str(trust: TrustLevel) -> &'static str {
    match trust {
        TrustLevel::UntrustedWebContent => "untrusted_web_content",
        TrustLevel::ExternalToolOutput => "external_tool_output",
        TrustLevel::UserDirect => "user_direct",
        TrustLevel::TrustedSystem => "trusted_system",
    }
}

fn push_actor_json(out: &mut String, actor: &ActorIdentity) {
    out.push_str("{\"kind\":");
    push_json_string(out, actor.kind_str());
    match actor {
        ActorIdentity::Human | ActorIdentity::AnonymousUntrusted => {}
        ActorIdentity::AutonomousAgent { agent_id } => {
            let safe_id = redact_sensitive_text_cow(agent_id);
            out.push_str(",\"agent_id\":");
            push_json_string(out, &safe_id);
        }
        ActorIdentity::HeadlessGrounding { client_id } => {
            let safe_id = redact_sensitive_text_cow(client_id);
            out.push_str(",\"client_id\":");
            push_json_string(out, &safe_id);
        }
    }
    out.push('}');
}

fn push_outcome_json(out: &mut String, outcome: &AuditOutcome) {
    out.push_str("{\"status\":");
    match outcome {
        AuditOutcome::Allowed => {
            push_json_string(out, "allowed");
        }
        AuditOutcome::Denied { reason } => {
            push_json_string(out, "denied");
            out.push_str(",\"reason\":");
            push_json_string(out, reason);
        }
        AuditOutcome::HumanApprovalRequired => {
            push_json_string(out, "human_approval_required");
        }
        AuditOutcome::Approved => {
            push_json_string(out, "approved");
        }
        AuditOutcome::Error { message } => {
            push_json_string(out, "error");
            out.push_str(",\"message\":");
            push_json_string(out, message);
        }
    }
    out.push('}');
}

fn push_json_string(out: &mut String, value: &str) {
    out.push('"');
    for ch in value.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0C}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                use fmt::Write as _;
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

/// Synchronous compliance audit sink interface decoupled from pausable agent hooks.
pub trait AuditSink: Send + Sync {
    /// Appends an [`AuditRecord`] to the sink.
    fn record(&self, record: AuditRecord);

    /// Returns a point-in-time snapshot of retained [`AuditRecord`] entries in sequence order.
    fn snapshot(&self) -> Vec<AuditRecord>;
}

#[derive(Debug)]
struct InMemoryAuditState {
    records: VecDeque<AuditRecord>,
    max_records: usize,
    next_sequence: u64,
}

/// Thread-safe, bounded ring-buffer [`AuditSink`] suitable for all Desktop and Mobile targets.
///
/// # Examples
///
/// ```
/// use browser_core::{
///     ActorIdentity, AuditEventKind, AuditOutcome, AuditRecord, AuditSink, InMemoryAuditSink,
///     TrustLevel,
/// };
///
/// let sink = InMemoryAuditSink::with_capacity(2);
/// sink.record(AuditRecord::new(
///     ActorIdentity::Human,
///     TrustLevel::UserDirect,
///     AuditEventKind::Navigation,
///     AuditOutcome::Allowed,
///     "navigated to example.org",
/// ));
///
/// assert_eq!(sink.len(), 1);
/// let jsonl = sink.export_jsonl().expect("JSONL export succeeds");
/// assert!(jsonl.contains("\"event\":\"navigation\""));
/// ```
#[derive(Debug)]
pub struct InMemoryAuditSink {
    state: Mutex<InMemoryAuditState>,
}

impl Default for InMemoryAuditSink {
    fn default() -> Self {
        Self::new()
    }
}

impl InMemoryAuditSink {
    /// Creates a new [`InMemoryAuditSink`] with [`DEFAULT_AUDIT_SINK_CAPACITY`].
    #[must_use]
    pub fn new() -> Self {
        Self::with_capacity(DEFAULT_AUDIT_SINK_CAPACITY)
    }

    /// Creates a new [`InMemoryAuditSink`] bounded to at most `max_records` entries.
    ///
    /// When full, inserting a new record evicts the oldest entry (FIFO ring buffer).
    #[must_use]
    pub fn with_capacity(max_records: usize) -> Self {
        Self {
            state: Mutex::new(InMemoryAuditState {
                records: VecDeque::with_capacity(max_records.min(DEFAULT_AUDIT_SINK_CAPACITY)),
                max_records,
                next_sequence: 1,
            }),
        }
    }

    /// Returns the maximum number of records this ring buffer retains.
    #[must_use]
    pub fn capacity(&self) -> usize {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .max_records
    }

    /// Returns the number of records currently retained in memory.
    #[must_use]
    pub fn len(&self) -> usize {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .records
            .len()
    }

    /// Returns `true` when no audit records are currently stored.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Clears all retained records without resetting the monotonic sequence counter.
    pub fn clear(&self) {
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.records.clear();
    }

    /// Exports all retained records as newline-delimited JSON (JSONL).
    ///
    /// # Errors
    /// Returns [`CoreError`] if serialization fails (infallible for valid in-memory records).
    pub fn export_jsonl(&self) -> Result<String, CoreError> {
        let records = self.snapshot();
        let lines: Vec<String> = records.iter().map(AuditRecord::to_json_line).collect();
        Ok(lines.join("\n"))
    }
}

impl AuditSink for InMemoryAuditSink {
    fn record(&self, mut record: AuditRecord) {
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);

        if record.sequence == 0 {
            record.sequence = guard.next_sequence;
            guard.next_sequence = guard.next_sequence.saturating_add(1);
        } else {
            guard.next_sequence = guard.next_sequence.max(record.sequence.saturating_add(1));
        }

        if guard.max_records == 0 {
            return;
        }

        let safe_record = record.redacted();
        if guard.records.len() == guard.max_records {
            guard.records.pop_front();
        }
        guard.records.push_back(safe_record);
    }

    fn snapshot(&self) -> Vec<AuditRecord> {
        let guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.records.iter().cloned().collect()
    }
}

#[cfg(test)]
#[path = "audit_tests.rs"]
mod tests;
