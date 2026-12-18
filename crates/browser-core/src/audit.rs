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
mod tests {
    use std::borrow::Cow;

    use super::*;

    #[test]
    fn actor_identity_defaults_fail_closed_to_anonymous_untrusted() {
        let actor = ActorIdentity::default();
        assert_eq!(actor, ActorIdentity::AnonymousUntrusted);
        assert_eq!(actor.default_trust_level(), TrustLevel::UntrustedWebContent);
        assert_eq!(
            ActorIdentity::Human.default_trust_level(),
            TrustLevel::UserDirect
        );
        assert_eq!(
            ActorIdentity::AutonomousAgent {
                agent_id: "a1".to_owned(),
            }
            .default_trust_level(),
            TrustLevel::ExternalToolOutput
        );
        assert_eq!(
            ActorIdentity::HeadlessGrounding {
                client_id: "g1".to_owned(),
            }
            .default_trust_level(),
            TrustLevel::ExternalToolOutput
        );
    }

    #[test]
    fn agent_disclosure_formats_and_sanitizes_header_values() {
        let autonomous = AgentDisclosure::new(
            "RustBrowser\r\nInjected",
            "0.1.0;evil=1",
            ActorIdentity::AutonomousAgent {
                agent_id: "agent-42\nX-Test: 1".to_owned(),
            },
        );
        let header = autonomous.disclosure_header_value();
        assert!(!header.contains('\r'));
        assert!(!header.contains('\n'));
        assert_eq!(
            header,
            "agent=RustBrowserInjected/0.1.0evil=1; mode=autonomous_agent; id=agent-42X-Test: 1"
        );

        let grounding = AgentDisclosure::new(
            "GroundingBot",
            "1.2.3",
            ActorIdentity::HeadlessGrounding {
                client_id: "client-9".to_owned(),
            },
        );
        assert_eq!(
            grounding.disclosure_header_value(),
            "agent=GroundingBot/1.2.3; mode=headless_grounding; id=client-9"
        );

        let human = AgentDisclosure::new("RustBrowser", "0.1.0", ActorIdentity::Human);
        assert_eq!(
            human.disclosure_header_value(),
            "agent=RustBrowser/0.1.0; mode=human"
        );
    }

    #[test]
    fn redacts_tokens_passwords_cookies_and_url_userinfo() {
        let raw = "POST https://alice:supersecret@api.example/login?access_token=tok_999&keep=yes password=hunter2 Authorization: Bearer eyJabc.def.ghi\nCookie: sid=xyz123; prefs=dark";
        let redacted = redact_sensitive_text(raw);

        assert!(!redacted.contains("supersecret"));
        assert!(!redacted.contains("tok_999"));
        assert!(!redacted.contains("hunter2"));
        assert!(!redacted.contains("eyJabc"));
        assert!(!redacted.contains("xyz123"));
        assert!(redacted.contains("keep=yes"));
        assert!(redacted.contains("[REDACTED]"));
    }

    #[test]
    fn redact_sensitive_text_cow_borrows_clean_and_owns_redacted() {
        for clean in [
            "",
            "GET https://example.com/docs?page=2&lang=en",
            "ordinary status message without credentials",
            "token_count=42 authorization_mode=strict",
        ] {
            let res = redact_sensitive_text_cow(clean);
            assert!(
                matches!(res, Cow::Borrowed(s) if std::ptr::eq(s, clean)),
                "clean input `{clean}` must borrow without allocating"
            );
        }

        let cases = [
            (
                "https://alice:s3cr3t@example.com/path",
                "s3cr3t",
                "URL userinfo",
            ),
            (
                "Authorization: Bearer tok_bearer_secret",
                "tok_bearer_secret",
                "bearer header",
            ),
            (
                "Authorization: Basic dXNlcjpwYXNz",
                "dXNlcjpwYXNz",
                "basic header",
            ),
            ("password=hunter2&keep=1", "hunter2", "password assignment"),
            ("Cookie: sid=xyz123; prefs=dark", "xyz123", "cookie header"),
        ];
        for (raw, secret, label) in cases {
            let res = redact_sensitive_text_cow(raw);
            assert!(
                matches!(res, Cow::Owned(_)),
                "{label} must return Cow::Owned"
            );
            assert!(!res.contains(secret), "{label} leaked raw credential");
            assert!(res.contains("[REDACTED]"), "{label} missing [REDACTED]");
            assert_eq!(res.as_ref(), redact_sensitive_text(raw));
        }
    }

    #[test]
    fn audit_record_debug_is_bounded_and_redacted() {
        let mut record = AuditRecord::new(
            ActorIdentity::AutonomousAgent {
                agent_id: "agent-1".to_owned(),
            },
            TrustLevel::ExternalToolOutput,
            AuditEventKind::McpToolCall,
            AuditOutcome::Denied {
                reason: "blocked password=secret_value".to_owned(),
            },
            format!("token=my_secret {}", "a".repeat(300)),
        );
        // Even if mutated directly after construction, Debug must still redact and bound.
        record.summary = format!("password=late_secret {}", "x".repeat(300));
        let dbg = format!("{record:?}");
        assert!(!dbg.contains("late_secret"));
        assert!(!dbg.contains("secret_value"));
        assert!(dbg.contains("[REDACTED]"));
        assert!(dbg.contains("..."));
    }

    #[test]
    fn in_memory_audit_sink_enforces_ring_buffer_capacity_and_monotonic_sequence() {
        let sink = InMemoryAuditSink::with_capacity(3);
        assert_eq!(sink.capacity(), 3);
        assert!(sink.is_empty());

        for idx in 1..=5 {
            sink.record(
                AuditRecord::new(
                    ActorIdentity::AutonomousAgent {
                        agent_id: "bot".to_owned(),
                    },
                    TrustLevel::ExternalToolOutput,
                    AuditEventKind::McpToolCall,
                    AuditOutcome::Allowed,
                    format!("call-{idx}"),
                )
                .with_correlation_id(format!("corr-{idx}"))
                .with_tab_id(TabId(idx)),
            );
        }

        let snap = sink.snapshot();
        assert_eq!(snap.len(), 3);
        assert_eq!(snap[0].sequence, 3);
        assert_eq!(snap[1].sequence, 4);
        assert_eq!(snap[2].sequence, 5);
        assert_eq!(snap[0].summary, "call-3");
        assert_eq!(snap[2].summary, "call-5");
        assert_eq!(snap[2].tab_id, Some(TabId(5)));
    }

    #[test]
    fn zero_capacity_sink_does_not_panic_or_retain_records() {
        let sink = InMemoryAuditSink::with_capacity(0);
        sink.record(AuditRecord::new(
            ActorIdentity::default(),
            TrustLevel::UntrustedWebContent,
            AuditEventKind::HookBlock,
            AuditOutcome::Denied {
                reason: "blocked".to_owned(),
            },
            "zero-cap",
        ));
        assert!(sink.is_empty());
        assert_eq!(sink.export_jsonl().expect("export succeeds"), "");
    }

    #[test]
    fn export_jsonl_produces_valid_escaped_lines_with_redaction() {
        let sink = InMemoryAuditSink::new();
        sink.record(
            AuditRecord::new(
                ActorIdentity::AutonomousAgent {
                    agent_id: "agent-\"1\"".to_owned(),
                },
                TrustLevel::ExternalToolOutput,
                AuditEventKind::TaintDecision,
                AuditOutcome::HumanApprovalRequired,
                "line1\nline2 token=top_secret \"quoted\"",
            )
            .with_correlation_id("req-1")
            .with_tab_id(TabId(7)),
        );
        sink.record(AuditRecord::new(
            ActorIdentity::Human,
            TrustLevel::UserDirect,
            AuditEventKind::HandoffResolved,
            AuditOutcome::Approved,
            "human approved",
        ));

        let jsonl = sink.export_jsonl().expect("JSONL export should succeed");
        let lines: Vec<&str> = jsonl.lines().collect();
        assert_eq!(lines.len(), 2);
        assert!(!jsonl.contains("top_secret"));
        assert!(lines[0].contains("\"sequence\":1"));
        assert!(lines[0].contains("\"agent_id\":\"agent-\\\"1\\\"\""));
        assert!(lines[0].contains("\"event\":\"taint_decision\""));
        assert!(lines[0].contains("\"status\":\"human_approval_required\""));
        assert!(lines[0].contains("\"tab_id\":7"));
        assert!(lines[0].contains("\\n"));
        assert!(lines[0].contains("[REDACTED]"));
        assert!(lines[1].contains("\"sequence\":2"));
        assert!(lines[1].contains("\"event\":\"handoff_resolved\""));
        assert!(lines[1].contains("\"status\":\"approved\""));
    }

    #[test]
    fn checked_utc_timestamp_ms_succeeds_for_valid_clock_and_rejects_pre_epoch() {
        use std::time::Duration;

        let now_ms = checked_current_utc_timestamp_ms().expect("host clock should be after epoch");
        assert!(now_ms > 0);

        if let Some(pre_epoch) = UNIX_EPOCH.checked_sub(Duration::from_secs(60)) {
            let err = checked_utc_timestamp_ms_from_system_time(pre_epoch)
                .expect_err("pre-epoch system clock must fail closed");
            assert!(err.to_string().contains("precedes Unix epoch"));
        }

        // Verify u64 millisecond overflow fails closed when representable by SystemTime.
        let overflow_secs = (u64::MAX / 1000).saturating_add(10);
        if let Some(far_future) = UNIX_EPOCH.checked_add(Duration::from_secs(overflow_secs)) {
            let err = checked_utc_timestamp_ms_from_system_time(far_future)
                .expect_err("u64 millisecond overflow must fail closed");
            assert!(err.to_string().contains("overflowed"));
        }
    }

    #[test]
    fn redacts_json_escaped_quoted_assignments_and_preserves_json_escaping() {
        let json_payload =
            r#"{"text":"password=\"super_secret_pw_999\" api_key=\"opaque_key_777\" keep=ok"}"#;
        let redacted = redact_sensitive_text(json_payload);
        assert!(!redacted.contains("super_secret_pw_999"));
        assert!(!redacted.contains("opaque_key_777"));
        assert!(redacted.contains("keep=ok"));
        assert_eq!(
            redacted,
            r#"{"text":"password=[REDACTED] api_key=[REDACTED] keep=ok"}"#
        );

        // Single-quoted escaped assignment and inner escaped quote.
        let escaped_single = r#"password=\'single_val_123\' token=\"a\\\"b\" tail=1"#;
        let redacted_single = redact_sensitive_text(escaped_single);
        assert!(!redacted_single.contains("single_val_123"));
        assert!(!redacted_single.contains(r#"a\\\"b"#));
        assert_eq!(
            redacted_single,
            "password=[REDACTED] token=[REDACTED] tail=1"
        );

        // Unterminated escaped quote must stop before unescaped outer JSON quote.
        let unterminated = r#"{"text":"password=\"unterminated_val"}"#;
        let redacted_unterminated = redact_sensitive_text(unterminated);
        assert!(!redacted_unterminated.contains("unterminated_val"));
        assert_eq!(redacted_unterminated, r#"{"text":"password=[REDACTED]"}"#);
    }

    #[test]
    fn redaction_is_idempotent_and_borrows_already_redacted_markers() {
        let inputs = [
            "password=\"super_secret_pw_999\" api_key=\"opaque_key_777\"",
            "Bearer eyJabc.def.ghi",
            "https://alice:hunter2@example.com/path?token=tok_999&page=1",
            "Cookie: sid=xyz123; prefs=dark",
            "Set-Cookie: session=abc; HttpOnly",
            "Authorization: Bearer tok_123",
        ];
        for raw in inputs {
            let first = redact_sensitive_text(raw);
            let second = redact_sensitive_text_cow(&first);
            assert!(
                matches!(second, Cow::Borrowed(_)),
                "second redaction pass must borrow without allocating"
            );
            assert_eq!(second.as_ref(), first);
            assert!(!first.contains("[REDACTED]]"));
        }
    }

    #[test]
    fn redaction_never_weakens_headers_or_values_prefixed_with_redacted_marker() {
        let cases = [
            ("Cookie: [REDACTED] sid=xyz123; prefs=dark", "xyz123"),
            ("Set-Cookie: [REDACTED]; session=abc123", "abc123"),
            ("Authorization: [REDACTED] Bearer tok_123", "tok_123"),
            ("password=[REDACTED]real_pw_456&keep=1", "real_pw_456"),
            ("Bearer [REDACTED]real_bearer_789", "real_bearer_789"),
            ("https://[REDACTED]:real_pass@example.com/x", "real_pass"),
        ];
        for (raw, leaked_marker) in cases {
            let redacted = redact_sensitive_text(raw);
            assert!(
                !redacted.contains(leaked_marker),
                "prefixed marker must not bypass redaction"
            );
            assert!(redacted.contains("[REDACTED]"));
        }
    }

    #[test]
    fn audit_record_redacts_prefixes_jwts_and_oauth_keys_across_all_string_fields() {
        let jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0In0.sigValue999";
        let sk_key = "sk-live1234567890";
        let sk_ant = "sk-ant-secret1234567890";
        let sk_proj = "sk-proj-secret1234567890";
        let ghp_key = "ghp_abcdef1234567890";
        let gh_pat = "github_pat_abcdef1234567890";
        let xoxb_key = "xoxb-1234567890-abcdef";
        let aiza_key = "AIzaSyD1234567890abcdef";
        let oauth_val = "ot_secret_987";
        let aws_val = "wJalrXUtnFEMI_secret";
        let sess_val = "php_sess_12345";

        // Verify constructor + with_correlation_id redaction for AutonomousAgent.
        let constructed = AuditRecord::new(
            ActorIdentity::AutonomousAgent {
                agent_id: format!("agent {sk_key} oauth_token={oauth_val}"),
            },
            TrustLevel::ExternalToolOutput,
            AuditEventKind::McpToolCall,
            AuditOutcome::Denied {
                reason: format!("denied {ghp_key} aws_secret_access_key={aws_val}"),
            },
            format!("summary {xoxb_key} {sk_ant} {sk_proj} {gh_pat} {jwt}"),
        )
        .with_correlation_id(format!("corr {aiza_key} phpsessid={sess_val}"));

        let constructed_json = constructed.to_json_line();
        let constructed_dbg = format!("{constructed:?}");
        for (label, value) in [
            ("jwt", jwt),
            ("jwt_header", "eyJhbGciOiJIUzI1NiJ9"),
            ("sk_key", sk_key),
            ("sk_ant", sk_ant),
            ("sk_proj", sk_proj),
            ("ghp_key", ghp_key),
            ("gh_pat", gh_pat),
            ("xoxb_key", xoxb_key),
            ("aiza_key", aiza_key),
            ("oauth_val", oauth_val),
            ("aws_val", aws_val),
            ("sess_val", sess_val),
        ] {
            assert!(
                !constructed_json.contains(value),
                "to_json_line leaked {label}"
            );
            assert!(!constructed_dbg.contains(value), "Debug leaked {label}");
        }

        // Verify post-construction mutation is still scrubbed by redacted(), to_json_line(), and Debug
        // for both AutonomousAgent and HeadlessGrounding.
        let mut mutated_grounding = AuditRecord::new(
            ActorIdentity::HeadlessGrounding {
                client_id: "clean-client".to_owned(),
            },
            TrustLevel::ExternalToolOutput,
            AuditEventKind::GroundingRequest,
            AuditOutcome::Error {
                message: "clean".to_owned(),
            },
            "clean",
        );
        mutated_grounding.actor = ActorIdentity::HeadlessGrounding {
            client_id: format!("client {aiza_key} x-api-key={oauth_val}"),
        };
        mutated_grounding.correlation_id = Some(format!("req {jwt} jsessionid={sess_val}"));
        mutated_grounding.summary = format!("late {sk_key} {ghp_key} {xoxb_key}");
        mutated_grounding.outcome = AuditOutcome::Error {
            message: format!("err oauth_secret={oauth_val} csrf_token={aws_val}"),
        };

        let raw_json = mutated_grounding.to_json_line();
        let raw_dbg = format!("{mutated_grounding:?}");
        let scrubbed = mutated_grounding.redacted();
        let scrubbed_json = scrubbed.to_json_line();

        for (output_label, output) in [
            ("raw_json", &raw_json),
            ("raw_dbg", &raw_dbg),
            ("scrubbed_json", &scrubbed_json),
        ] {
            for (label, value) in [
                ("jwt", jwt),
                ("sk_key", sk_key),
                ("ghp_key", ghp_key),
                ("xoxb_key", xoxb_key),
                ("aiza_key", aiza_key),
                ("oauth_val", oauth_val),
                ("aws_val", aws_val),
                ("sess_val", sess_val),
            ] {
                assert!(
                    !output.contains(value),
                    "mutated record ({output_label}) leaked {label}"
                );
            }
            assert!(output.contains("[REDACTED]"));
        }

        // Verify idempotency and zero-allocation Cow::Borrowed on second pass for new secret classes.
        for sample in [
            format!("api {sk_key}"),
            format!("gh {ghp_key}"),
            format!("slack {xoxb_key}"),
            format!("gcp {aiza_key}"),
            format!("jwt {jwt}"),
            format!("oauth_token={oauth_val}&keep=1"),
        ] {
            let first = redact_sensitive_text(&sample);
            let second = redact_sensitive_text_cow(&first);
            assert!(
                matches!(second, Cow::Borrowed(_)),
                "second pass on `{first}` must borrow without allocating"
            );
        }
    }
}
