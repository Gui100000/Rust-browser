//! Pure-Rust compliance audit sink, actor attribution, and outbound AI disclosure types.
//!
//! Provides a decoupled, synchronous [`AuditSink`] trait and bounded [`InMemoryAuditSink`]
//! ring buffer so autonomous actions, taint decisions, emergency stops, and human handoff
//! resolutions are recorded even while Zero-Token Sleep pauses agent hook emissions.
//!
//! All [`AuditRecord`] payloads pass through [`redact_sensitive_text`] before storage,
//! debug formatting, or JSONL export so raw tokens, passwords, cookies, and URL credentials
//! are never leaked.

mod record;
mod redaction;
mod sink;
mod types;

pub use self::record::{
    AUDIT_RECORD_SCHEMA_VERSION, AuditRecord, MAX_DEBUG_SUMMARY_CHARS,
    checked_current_utc_timestamp_ms, current_utc_timestamp_ms,
};
pub use self::redaction::{redact_sensitive_text, redact_sensitive_text_cow};
pub use self::sink::{AuditSink, DEFAULT_AUDIT_SINK_CAPACITY, InMemoryAuditSink};
pub use self::types::{ActorIdentity, AgentDisclosure, AuditEventKind, AuditOutcome};

#[cfg(test)]
use std::time::UNIX_EPOCH;

#[cfg(test)]
use self::record::checked_utc_timestamp_ms_from_system_time;
#[cfg(test)]
use crate::tab::TabId;
#[cfg(test)]
use crate::taint::TrustLevel;

#[cfg(test)]
#[path = "../audit_tests.rs"]
mod tests;
