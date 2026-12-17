//! Segmented, labeled browser action logs with privacy redaction, error-detection analysis,
//! partial/full deletion, and bounded JSON/NDJSON export and import.
//!
//! This module provides user-facing and agent-facing action logs segmented across three
//! actor classes:
//!
//! - [`ActionActorSegment::Human`] (`"Human"`)
//! - [`ActionActorSegment::AiAgent`] (`"AI Agent"`)
//! - [`ActionActorSegment::NonAgenticLlm`] (`"Non-Agentic LLM"`)
//!
//! # Separation from Compliance Audit Logs
//!
//! [`BrowserActionLogStore`] is intentionally distinct from [`crate::audit::AuditSink`].
//! Users and orchestration tooling may filter, partially delete, clear, export, or import
//! entries in [`BrowserActionLogStore`], whereas [`crate::audit::AuditSink`] remains the
//! non-pausable compliance audit trail.
//!
//! # Privacy & Redaction
//!
//! Every entry recorded into [`BrowserActionLogStore`], formatted via [`std::fmt::Debug`],
//! exported to JSON/NDJSON, or imported from external files is passed through
//! [`redact_action_log_text`] so raw API keys, OAuth secrets, bearer tokens, JWTs,
//! cookies, URL credentials, and auth query parameters are never stored or leaked.

mod analyzer;
mod serialization;
mod store;
mod types;

#[cfg(test)]
mod tests;

pub use self::analyzer::{
    ActionLogAnalysisReport, ActionLogAnalyzer, ActionLogAnalyzerConfig, ActionLogFinding,
    ActionLogFindingKind, ErrorCodeCount, SegmentActionStats,
};
pub use self::store::{ActionLogFileFormat, BrowserActionLogStore, ImportMode, ImportReport};
pub use self::types::{
    ACTION_LOG_SCHEMA_VERSION, ActionActorSegment, ActionLogError, ActionLogFilter, ActionOutcome,
    ActionSeverity, BrowserActionLogEntry, DEFAULT_ACTION_LOG_CAPACITY, DEFAULT_MAX_IMPORT_ENTRIES,
    DEFAULT_MAX_IMPORT_FILE_BYTES, redact_action_log_text, redact_action_log_text_cow,
};
