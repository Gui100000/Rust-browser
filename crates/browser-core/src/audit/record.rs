//! Immutable compliance [`AuditRecord`] representation, UTC timestamps, redacted
//! [`fmt::Debug`] formatting, and single-line JSONL serialization.

use std::borrow::Cow;
use std::fmt;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use super::redaction::{redact_sensitive_text, redact_sensitive_text_cow};
use super::types::{ActorIdentity, AuditEventKind, AuditOutcome};
use crate::error::CoreError;
use crate::tab::TabId;
use crate::taint::TrustLevel;

/// Current supported schema version for persisted [`AuditRecord`] payloads.
pub const AUDIT_RECORD_SCHEMA_VERSION: u32 = 1;

/// Maximum number of Unicode scalar values shown for [`AuditRecord::summary`] in [`fmt::Debug`].
pub const MAX_DEBUG_SUMMARY_CHARS: usize = 160;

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

pub(super) fn checked_utc_timestamp_ms_from_system_time(now: SystemTime) -> Result<u64, CoreError> {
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
    /// Monotonic sequence number assigned by the [`AuditSink`](super::AuditSink).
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
        let actor = match &self.actor {
            ActorIdentity::Human => ActorJsonLine::Human,
            ActorIdentity::AnonymousUntrusted => ActorJsonLine::AnonymousUntrusted,
            ActorIdentity::AutonomousAgent { agent_id } => ActorJsonLine::AutonomousAgent {
                agent_id: redact_sensitive_text_cow(agent_id),
            },
            ActorIdentity::HeadlessGrounding { client_id } => ActorJsonLine::HeadlessGrounding {
                client_id: redact_sensitive_text_cow(client_id),
            },
        };
        let outcome = match &self.outcome {
            AuditOutcome::Allowed => OutcomeJsonLine::Allowed,
            AuditOutcome::Denied { reason } => OutcomeJsonLine::Denied {
                reason: redact_sensitive_text_cow(reason),
            },
            AuditOutcome::HumanApprovalRequired => OutcomeJsonLine::HumanApprovalRequired,
            AuditOutcome::Approved => OutcomeJsonLine::Approved,
            AuditOutcome::Error { message } => OutcomeJsonLine::Error {
                message: redact_sensitive_text_cow(message),
            },
        };
        let wire = AuditRecordJsonLine {
            schema_version: self.schema_version,
            sequence: self.sequence,
            timestamp_utc_ms: self.timestamp_utc_ms,
            actor,
            trust: trust_level_str(self.trust),
            correlation_id: self
                .correlation_id
                .as_deref()
                .map(redact_sensitive_text_cow),
            tab_id: self.tab_id.map(|id| id.0),
            event: self.event.as_str(),
            outcome,
            summary: redact_sensitive_text_cow(&self.summary),
        };
        serde_json::to_string(&wire).unwrap_or_default()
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

#[derive(Serialize)]
struct AuditRecordJsonLine<'a> {
    schema_version: u32,
    sequence: u64,
    timestamp_utc_ms: u64,
    actor: ActorJsonLine<'a>,
    trust: &'static str,
    correlation_id: Option<Cow<'a, str>>,
    tab_id: Option<u64>,
    event: &'static str,
    outcome: OutcomeJsonLine<'a>,
    summary: Cow<'a, str>,
}

#[derive(Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
enum ActorJsonLine<'a> {
    Human,
    AnonymousUntrusted,
    AutonomousAgent { agent_id: Cow<'a, str> },
    HeadlessGrounding { client_id: Cow<'a, str> },
}

#[derive(Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
enum OutcomeJsonLine<'a> {
    Allowed,
    Denied { reason: Cow<'a, str> },
    HumanApprovalRequired,
    Approved,
    Error { message: Cow<'a, str> },
}
