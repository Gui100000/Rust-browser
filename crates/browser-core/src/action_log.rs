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
//! Every entry recorded into [`BrowserActionLogStore`], formatted via [`fmt::Debug`],
//! exported to JSON/NDJSON, or imported from external files is passed through
//! [`redact_action_log_text`] so raw API keys, OAuth secrets, bearer tokens, JWTs,
//! cookies, URL credentials, and auth query parameters are never stored or leaked.

use std::collections::{BTreeMap, HashSet, VecDeque};
use std::fmt;
use std::fs::File;
use std::io::{Read as _, Write as _};
use std::path::Path;
use std::sync::{PoisonError, RwLock};

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::audit::{MAX_DEBUG_SUMMARY_CHARS, current_utc_timestamp_ms, redact_sensitive_text};
use crate::taint::TrustLevel;

/// Current schema version for JSON export/import bundles.
pub const ACTION_LOG_SCHEMA_VERSION: u32 = 1;

/// Default maximum number of entries retained by [`BrowserActionLogStore`].
pub const DEFAULT_ACTION_LOG_CAPACITY: usize = 4_096;

/// Default maximum number of entries accepted during a single JSON or NDJSON import.
pub const DEFAULT_MAX_IMPORT_ENTRIES: usize = 10_000;

/// Default maximum file size in bytes read by [`BrowserActionLogStore::import_from_file`].
pub const DEFAULT_MAX_IMPORT_FILE_BYTES: u64 = 16 * 1024 * 1024;

/// Maximum JSON nesting depth permitted by the built-in Pure-Rust JSON parser.
const MAX_JSON_NESTING_DEPTH: usize = 32;

/// Redaction placeholder inserted whenever a secret or credential is scrubbed.
const REDACTED_MARKER: &str = "[REDACTED]";

/// Errors returned by action log export, import, and file I/O operations.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum ActionLogError {
    /// Input JSON or NDJSON could not be parsed.
    #[error("invalid action log JSON: {0}")]
    InvalidJson(String),

    /// An entry object was missing a required field or had an invalid field value.
    #[error("invalid action log entry: {0}")]
    InvalidEntry(String),

    /// JSON bundle declared an unsupported `schema_version`.
    #[error("unsupported action log schema_version {found} (supported: {supported})")]
    UnsupportedSchemaVersion {
        /// Schema version found in the imported payload.
        found: u32,
        /// Schema version supported by this build.
        supported: u32,
    },

    /// Import payload contained more entries than the configured cap.
    #[error("action log import exceeded maximum entry cap of {max_entries}")]
    ImportLimitExceeded {
        /// Maximum number of entries allowed for the import operation.
        max_entries: usize,
    },

    /// Source file exceeded the bounded read limit before parsing.
    #[error("action log file exceeded maximum read size of {max_bytes} bytes")]
    FileTooLarge {
        /// Maximum number of bytes allowed when reading a file.
        max_bytes: u64,
    },

    /// Filesystem read or write operation failed.
    #[error("action log I/O error: {0}")]
    IoError(String),
}

/// High-level actor segment classifying who initiated a browser action.
///
/// # Examples
///
/// ```
/// use browser_core::ActionActorSegment;
///
/// assert_eq!(ActionActorSegment::Human.label(), "Human");
/// assert_eq!(ActionActorSegment::AiAgent.label(), "AI Agent");
/// assert_eq!(ActionActorSegment::NonAgenticLlm.label(), "Non-Agentic LLM");
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActionActorSegment {
    /// Interactive human user operating the browser directly.
    Human,
    /// Autonomous AI agent driving browser actions (e.g., via MCP or CDP).
    AiAgent,
    /// Non-agentic LLM integration (e.g., single-shot page grounding or summarization).
    NonAgenticLlm,
}

impl ActionActorSegment {
    /// All [`ActionActorSegment`] variants in canonical display order.
    pub const ALL: [Self; 3] = [Self::Human, Self::AiAgent, Self::NonAgenticLlm];

    /// Returns the human-readable display label for this segment.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Human => "Human",
            Self::AiAgent => "AI Agent",
            Self::NonAgenticLlm => "Non-Agentic LLM",
        }
    }

    /// Returns the canonical snake-case string identifier for serialization.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Human => "human",
            Self::AiAgent => "ai_agent",
            Self::NonAgenticLlm => "non_agentic_llm",
        }
    }

    /// Parses a segment from either its snake-case identifier or human-readable label.
    #[must_use]
    pub fn parse_str(value: &str) -> Option<Self> {
        let normalized = value.trim().to_ascii_lowercase();
        match normalized.as_str() {
            "human" => Some(Self::Human),
            "ai_agent" | "ai agent" | "ai-agent" => Some(Self::AiAgent),
            "non_agentic_llm" | "non-agentic llm" | "non_agentic llm" | "non-agentic-llm" => {
                Some(Self::NonAgenticLlm)
            }
            _ => None,
        }
    }
}

impl fmt::Display for ActionActorSegment {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.label())
    }
}

/// Diagnostic severity level for a logged browser action.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActionSeverity {
    /// Normal informational event.
    Info,
    /// Non-fatal anomaly, retry, or degraded condition.
    Warning,
    /// Action failed with an error.
    Error,
    /// Action was blocked by a security, taint, or user policy.
    Blocked,
}

impl ActionSeverity {
    /// Returns the human-readable label for this severity.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Info => "Info",
            Self::Warning => "Warning",
            Self::Error => "Error",
            Self::Blocked => "Blocked",
        }
    }

    /// Returns the canonical snake-case identifier for serialization.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Warning => "warning",
            Self::Error => "error",
            Self::Blocked => "blocked",
        }
    }

    /// Parses a severity from its snake-case or human-readable label.
    #[must_use]
    pub fn parse_str(value: &str) -> Option<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "info" => Some(Self::Info),
            "warning" => Some(Self::Warning),
            "error" => Some(Self::Error),
            "blocked" => Some(Self::Blocked),
            _ => None,
        }
    }
}

impl fmt::Display for ActionSeverity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.label())
    }
}

/// Execution outcome of a logged browser action.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActionOutcome {
    /// Action completed successfully.
    Succeeded,
    /// Action failed during execution.
    Failed,
    /// Action was denied by a security, taint, URL, or lifecycle hook policy.
    DeniedByPolicy,
    /// Action was rolled back or reverted after a failure or conflict.
    RolledBack,
    /// Action was paused awaiting human-in-the-loop approval.
    WaitingForHuman,
}

impl ActionOutcome {
    /// Returns the human-readable label for this outcome.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Succeeded => "Succeeded",
            Self::Failed => "Failed",
            Self::DeniedByPolicy => "Denied by Policy",
            Self::RolledBack => "Rolled Back",
            Self::WaitingForHuman => "Waiting for Human",
        }
    }

    /// Returns the canonical snake-case identifier for serialization.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Succeeded => "succeeded",
            Self::Failed => "failed",
            Self::DeniedByPolicy => "denied_by_policy",
            Self::RolledBack => "rolled_back",
            Self::WaitingForHuman => "waiting_for_human",
        }
    }

    /// Parses an outcome from its snake-case or human-readable label.
    #[must_use]
    pub fn parse_str(value: &str) -> Option<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "succeeded" => Some(Self::Succeeded),
            "failed" => Some(Self::Failed),
            "denied_by_policy" | "denied by policy" => Some(Self::DeniedByPolicy),
            "rolled_back" | "rolled back" => Some(Self::RolledBack),
            "waiting_for_human" | "waiting for human" => Some(Self::WaitingForHuman),
            _ => None,
        }
    }

    /// Returns `true` when this outcome represents an error, policy denial, or rollback.
    #[must_use]
    pub const fn is_error_like(self) -> bool {
        matches!(self, Self::Failed | Self::DeniedByPolicy | Self::RolledBack)
    }
}

impl fmt::Display for ActionOutcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.label())
    }
}

/// Redacts sensitive credentials, API keys, OAuth secrets, cookies, bearer tokens, JWTs,
/// URL userinfo, and auth query parameters from action log strings.
///
/// Builds on [`crate::audit::redact_sensitive_text`] and adds coverage for additional
/// OAuth/API-key assignments and well-known secret token prefixes (`sk-`, `ghp_`, `xoxb-`,
/// `AIza`, and 3-part `eyJ...` JWTs).
///
/// # Examples
///
/// ```
/// use browser_core::redact_action_log_text;
///
/// let safe = redact_action_log_text(
///     "https://user:pass@example.com/cb?oauth_token=ot_123&x-api-key=sk-secret99999999&tab=home",
/// );
/// assert!(!safe.contains("pass"));
/// assert!(!safe.contains("ot_123"));
/// assert!(!safe.contains("sk-secret99999999"));
/// assert!(safe.contains("[REDACTED]"));
/// assert!(safe.contains("tab=home"));
/// ```
#[must_use]
pub fn redact_action_log_text(input: &str) -> String {
    let base = redact_sensitive_text(input);
    let extra_keys = redact_extra_sensitive_assignments(&base);
    redact_known_secret_prefixes(&extra_keys)
}

fn redact_extra_sensitive_assignments(input: &str) -> String {
    const EXTRA_SENSITIVE_KEYS: &[&str] = &[
        "aws_secret_access_key",
        "aws_access_key_id",
        "oauth_verifier",
        "oauth_secret",
        "oauth_token",
        "session_secret",
        "private_key",
        "signing_key",
        "csrf_token",
        "xsrf_token",
        "x-api-key",
        "x_api_key",
        "auth_code",
        "jsessionid",
        "phpsessid",
        "jwt",
    ];

    let bytes = input.as_bytes();
    let mut output = String::with_capacity(input.len());
    let mut i = 0;

    while i < bytes.len() {
        let rest = &input[i..];
        let at_word_boundary = i == 0 || !is_key_char(bytes[i - 1]);

        if at_word_boundary
            && let Some((prefix_len, value_end)) = match_extra_key_value(rest, EXTRA_SENSITIVE_KEYS)
        {
            output.push_str(&rest[..prefix_len]);
            output.push_str(REDACTED_MARKER);
            i += value_end;
            continue;
        }

        let ch = rest.chars().next().unwrap_or('\0');
        output.push(ch);
        i += ch.len_utf8();
    }

    output
}

fn redact_known_secret_prefixes(input: &str) -> String {
    const SECRET_PREFIXES: &[&str] = &[
        "github_pat_",
        "sk-ant-",
        "sk-proj-",
        "sk-",
        "ghp_",
        "gho_",
        "ghu_",
        "ghs_",
        "xoxb-",
        "xoxp-",
        "xoxa-",
        "AIza",
    ];

    let bytes = input.as_bytes();
    let mut output = String::with_capacity(input.len());
    let mut i = 0;

    while i < bytes.len() {
        let rest = &input[i..];
        let at_boundary = i == 0 || !is_token_body_char(bytes[i - 1]);

        if at_boundary {
            if let Some(token_len) = match_jwt_token(rest) {
                output.push_str(REDACTED_MARKER);
                i += token_len;
                continue;
            }
            if let Some(token_len) = match_prefixed_secret(rest, SECRET_PREFIXES) {
                output.push_str(REDACTED_MARKER);
                i += token_len;
                continue;
            }
        }

        let ch = rest.chars().next().unwrap_or('\0');
        output.push(ch);
        i += ch.len_utf8();
    }

    output
}

fn is_key_char(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-'
}

fn is_token_body_char(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.')
}

fn starts_with_ascii_ignore_case(haystack: &str, needle: &str) -> bool {
    haystack
        .get(..needle.len())
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case(needle))
}

fn match_extra_key_value(rest: &str, keys: &[&str]) -> Option<(usize, usize)> {
    for key in keys {
        if !starts_with_ascii_ignore_case(rest, key) {
            continue;
        }
        let after_key = &rest[key.len()..];
        let mut sep_len = 0;
        for ch in after_key.chars() {
            if ch == ' ' || ch == '\t' {
                sep_len += ch.len_utf8();
            } else {
                break;
            }
        }
        let after_ws = &after_key[sep_len..];
        let sep = after_ws.chars().next()?;
        if sep != '=' && sep != ':' {
            continue;
        }
        let mut value_start = key.len() + sep_len + sep.len_utf8();
        while let Some(ch) = rest[value_start..].chars().next() {
            if ch == ' ' || ch == '\t' {
                value_start += ch.len_utf8();
            } else {
                break;
            }
        }
        let value_slice = &rest[value_start..];
        let value_len = find_assignment_value_end(value_slice);
        if value_len == 0 {
            return None;
        }
        return Some((value_start, value_start + value_len));
    }
    None
}

fn find_assignment_value_end(slice: &str) -> usize {
    if let Some(first) = slice.chars().next()
        && (first == '"' || first == '\'')
    {
        let mut idx = first.len_utf8();
        let mut escaped = false;
        for ch in slice[idx..].chars() {
            idx += ch.len_utf8();
            if escaped {
                escaped = false;
                continue;
            }
            if ch == '\\' {
                escaped = true;
                continue;
            }
            if ch == first {
                break;
            }
        }
        return idx;
    }

    slice
        .find(|ch: char| {
            ch.is_whitespace() || matches!(ch, '&' | ';' | ',' | '"' | '\'' | ')' | ']' | '}')
        })
        .unwrap_or(slice.len())
}

fn match_prefixed_secret(rest: &str, prefixes: &[&str]) -> Option<usize> {
    for prefix in prefixes {
        if rest.starts_with(prefix) {
            let token_len = rest
                .as_bytes()
                .iter()
                .take_while(|&&b| is_token_body_char(b))
                .count();
            if token_len >= prefix.len() + 6 {
                return Some(token_len);
            }
        }
    }
    None
}

fn match_jwt_token(rest: &str) -> Option<usize> {
    if !rest.starts_with("eyJ") {
        return None;
    }
    let token_len = rest
        .as_bytes()
        .iter()
        .take_while(|&&b| is_token_body_char(b))
        .count();
    let candidate = &rest[..token_len];
    let mut parts = candidate.split('.');
    let header = parts.next()?;
    let payload = parts.next()?;
    let signature = parts.next()?;
    if parts.next().is_none() && header.len() >= 4 && payload.len() >= 4 && !signature.is_empty() {
        Some(token_len)
    } else {
        None
    }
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

const fn trust_level_str(trust: TrustLevel) -> &'static str {
    match trust {
        TrustLevel::UntrustedWebContent => "untrusted_web_content",
        TrustLevel::ExternalToolOutput => "external_tool_output",
        TrustLevel::UserDirect => "user_direct",
        TrustLevel::TrustedSystem => "trusted_system",
    }
}

/// A single segmented browser action log entry.
///
/// Implements a redacted, bounded [`fmt::Debug`] representation so secrets cannot leak
/// into diagnostic logs even if fields are mutated after construction.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BrowserActionLogEntry {
    /// Monotonic identifier assigned by [`BrowserActionLogStore`].
    pub entry_id: u64,
    /// UTC timestamp in milliseconds since the Unix epoch.
    pub timestamp_ms: u64,
    /// Actor segment (`Human`, `AI Agent`, or `Non-Agentic LLM`).
    pub segment: ActionActorSegment,
    /// Optional stable identifier for the specific human profile, agent, or LLM client.
    pub actor_id: Option<String>,
    /// Optional browsing or orchestration session identifier.
    pub session_id: Option<String>,
    /// Optional tab identifier associated with the action.
    pub tab_id: Option<u64>,
    /// Machine-readable action kind (e.g., `"navigate"`, `"click"`, `"extract_dom"`).
    pub action_kind: String,
    /// Optional redacted target of the action (e.g., URL or DOM selector).
    pub target: Option<String>,
    /// Redacted human-readable summary of the action.
    pub summary: String,
    /// Diagnostic severity of the entry.
    pub severity: ActionSeverity,
    /// Outcome of the action.
    pub outcome: ActionOutcome,
    /// Optional structured error code (e.g., `"ERR_TIMEOUT"`, `"TAINT_DENIED"`).
    pub error_code: Option<String>,
    /// Optional taint provenance label (e.g., `"untrusted_web_content"`).
    pub taint_label: Option<String>,
    /// Optional classification tags attached to this entry.
    pub tags: Vec<String>,
}

impl BrowserActionLogEntry {
    /// Constructs a new redacted [`BrowserActionLogEntry`] stamped with the current UTC
    /// millisecond timestamp.
    ///
    /// `entry_id` starts at `0` and is assigned a monotonic ID when recorded into a
    /// [`BrowserActionLogStore`].
    #[must_use]
    pub fn new(
        segment: ActionActorSegment,
        action_kind: impl Into<String>,
        summary: impl Into<String>,
        severity: ActionSeverity,
        outcome: ActionOutcome,
    ) -> Self {
        Self {
            entry_id: 0,
            timestamp_ms: current_utc_timestamp_ms(),
            segment,
            actor_id: None,
            session_id: None,
            tab_id: None,
            action_kind: action_kind.into(),
            target: None,
            summary: redact_action_log_text(&summary.into()),
            severity,
            outcome,
            error_code: None,
            taint_label: None,
            tags: Vec::new(),
        }
    }

    /// Overrides the UTC millisecond timestamp on this entry.
    #[must_use]
    pub const fn with_timestamp_ms(mut self, timestamp_ms: u64) -> Self {
        self.timestamp_ms = timestamp_ms;
        self
    }

    /// Attaches an optional actor identifier (redacted if it contains secrets).
    #[must_use]
    pub fn with_actor_id(mut self, actor_id: impl Into<String>) -> Self {
        self.actor_id = Some(redact_action_log_text(&actor_id.into()));
        self
    }

    /// Attaches an optional session identifier.
    #[must_use]
    pub fn with_session_id(mut self, session_id: impl Into<String>) -> Self {
        self.session_id = Some(redact_action_log_text(&session_id.into()));
        self
    }

    /// Attaches an optional tab identifier.
    #[must_use]
    pub const fn with_tab_id(mut self, tab_id: u64) -> Self {
        self.tab_id = Some(tab_id);
        self
    }

    /// Attaches an optional action target (automatically redacted).
    #[must_use]
    pub fn with_target(mut self, target: impl Into<String>) -> Self {
        self.target = Some(redact_action_log_text(&target.into()));
        self
    }

    /// Attaches an optional structured error code (automatically redacted).
    #[must_use]
    pub fn with_error_code(mut self, error_code: impl Into<String>) -> Self {
        self.error_code = Some(redact_action_log_text(&error_code.into()));
        self
    }

    /// Attaches an optional taint label string.
    #[must_use]
    pub fn with_taint_label(mut self, taint_label: impl Into<String>) -> Self {
        self.taint_label = Some(redact_action_log_text(&taint_label.into()));
        self
    }

    /// Attaches a taint label derived from a [`TrustLevel`].
    #[must_use]
    pub fn with_trust_level(mut self, trust: TrustLevel) -> Self {
        self.taint_label = Some(trust_level_str(trust).to_owned());
        self
    }

    /// Appends a single redacted tag to this entry.
    #[must_use]
    pub fn with_tag(mut self, tag: impl Into<String>) -> Self {
        self.tags.push(redact_action_log_text(&tag.into()));
        self
    }

    /// Appends multiple redacted tags to this entry.
    #[must_use]
    pub fn with_tags<I, S>(mut self, tags: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        for tag in tags {
            self.tags.push(redact_action_log_text(&tag.into()));
        }
        self
    }

    /// Returns a copy of this entry with all free-form string fields re-redacted.
    #[must_use]
    pub fn redacted(mut self) -> Self {
        self.actor_id = self.actor_id.as_deref().map(redact_action_log_text);
        self.session_id = self.session_id.as_deref().map(redact_action_log_text);
        self.action_kind = redact_action_log_text(&self.action_kind);
        self.target = self.target.as_deref().map(redact_action_log_text);
        self.summary = redact_action_log_text(&self.summary);
        self.error_code = self.error_code.as_deref().map(redact_action_log_text);
        self.taint_label = self.taint_label.as_deref().map(redact_action_log_text);
        self.tags = self
            .tags
            .iter()
            .map(|tag| redact_action_log_text(tag))
            .collect();
        self
    }

    /// Serializes this entry into a single-line RFC 8259 JSON object with redaction applied.
    #[must_use]
    pub fn to_json_line(&self) -> String {
        let safe = self.clone().redacted();
        let mut out = String::with_capacity(256);
        push_entry_json(&mut out, &safe);
        out
    }
}

impl fmt::Debug for BrowserActionLogEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let safe = self.clone().redacted();
        let bounded_summary = truncate_for_debug(&safe.summary, MAX_DEBUG_SUMMARY_CHARS);
        let bounded_target = safe
            .target
            .as_deref()
            .map(|t| truncate_for_debug(t, MAX_DEBUG_SUMMARY_CHARS));

        f.debug_struct("BrowserActionLogEntry")
            .field("entry_id", &safe.entry_id)
            .field("timestamp_ms", &safe.timestamp_ms)
            .field("segment", &safe.segment)
            .field("actor_id", &safe.actor_id)
            .field("session_id", &safe.session_id)
            .field("tab_id", &safe.tab_id)
            .field("action_kind", &safe.action_kind)
            .field("target", &bounded_target)
            .field("summary", &bounded_summary)
            .field("severity", &safe.severity)
            .field("outcome", &safe.outcome)
            .field("error_code", &safe.error_code)
            .field("taint_label", &safe.taint_label)
            .field("tags", &safe.tags)
            .finish()
    }
}

/// Filter and pagination specification for querying, exporting, or deleting action logs.
///
/// Empty collection filters (`segments`, `severities`, `outcomes`, `required_tags`) match
/// all values. When used with [`BrowserActionLogStore::delete_by_filter`], pagination
/// fields (`offset`, `limit`) are ignored so all matching entries are deleted.
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActionLogFilter {
    /// Allowed actor segments (empty matches all segments).
    pub segments: Vec<ActionActorSegment>,
    /// Allowed severities (empty matches all severities).
    pub severities: Vec<ActionSeverity>,
    /// Allowed outcomes (empty matches all outcomes).
    pub outcomes: Vec<ActionOutcome>,
    /// Optional exact `actor_id` match.
    pub actor_id: Option<String>,
    /// Optional exact `session_id` match.
    pub session_id: Option<String>,
    /// Optional exact `tab_id` match.
    pub tab_id: Option<u64>,
    /// Optional inclusive lower bound on `timestamp_ms`.
    pub start_timestamp_ms: Option<u64>,
    /// Optional inclusive upper bound on `timestamp_ms`.
    pub end_timestamp_ms: Option<u64>,
    /// Optional case-insensitive substring match across text fields and tags.
    pub text_contains: Option<String>,
    /// Tags that must all be present on a matching entry.
    pub required_tags: Vec<String>,
    /// Number of matching entries to skip when paginating query results.
    pub offset: usize,
    /// Optional maximum number of matching entries to return when paginating.
    pub limit: Option<usize>,
}

impl ActionLogFilter {
    /// Creates a filter that matches all action log entries with no pagination limit.
    #[must_use]
    pub fn all() -> Self {
        Self::default()
    }

    /// Restricts the filter to include `segment` (may be called multiple times).
    #[must_use]
    pub fn with_segment(mut self, segment: ActionActorSegment) -> Self {
        if !self.segments.contains(&segment) {
            self.segments.push(segment);
        }
        self
    }

    /// Restricts the filter to include `severity` (may be called multiple times).
    #[must_use]
    pub fn with_severity(mut self, severity: ActionSeverity) -> Self {
        if !self.severities.contains(&severity) {
            self.severities.push(severity);
        }
        self
    }

    /// Restricts the filter to include `outcome` (may be called multiple times).
    #[must_use]
    pub fn with_outcome(mut self, outcome: ActionOutcome) -> Self {
        if !self.outcomes.contains(&outcome) {
            self.outcomes.push(outcome);
        }
        self
    }

    /// Restricts the filter to entries with the given `actor_id`.
    #[must_use]
    pub fn with_actor_id(mut self, actor_id: impl Into<String>) -> Self {
        self.actor_id = Some(actor_id.into());
        self
    }

    /// Restricts the filter to entries with the given `session_id`.
    #[must_use]
    pub fn with_session_id(mut self, session_id: impl Into<String>) -> Self {
        self.session_id = Some(session_id.into());
        self
    }

    /// Restricts the filter to entries with the given `tab_id`.
    #[must_use]
    pub const fn with_tab_id(mut self, tab_id: u64) -> Self {
        self.tab_id = Some(tab_id);
        self
    }

    /// Restricts the filter to entries within `[start_ms, end_ms]` (inclusive).
    #[must_use]
    pub const fn with_time_range(
        mut self,
        start_timestamp_ms: Option<u64>,
        end_timestamp_ms: Option<u64>,
    ) -> Self {
        self.start_timestamp_ms = start_timestamp_ms;
        self.end_timestamp_ms = end_timestamp_ms;
        self
    }

    /// Restricts the filter to entries containing `substring` (case-insensitive) in
    /// `action_kind`, `target`, `summary`, `error_code`, `actor_id`, `taint_label`, or `tags`.
    #[must_use]
    pub fn with_text_contains(mut self, substring: impl Into<String>) -> Self {
        self.text_contains = Some(substring.into());
        self
    }

    /// Requires entries to contain `tag` (may be called multiple times).
    #[must_use]
    pub fn with_tag(mut self, tag: impl Into<String>) -> Self {
        self.required_tags.push(tag.into());
        self
    }

    /// Sets the pagination offset for query results.
    #[must_use]
    pub const fn with_offset(mut self, offset: usize) -> Self {
        self.offset = offset;
        self
    }

    /// Sets the maximum number of entries returned for query results.
    #[must_use]
    pub const fn with_limit(mut self, limit: usize) -> Self {
        self.limit = Some(limit);
        self
    }

    /// Returns `true` if `entry` satisfies all non-pagination predicates of this filter.
    #[must_use]
    pub fn matches(&self, entry: &BrowserActionLogEntry) -> bool {
        if !self.segments.is_empty() && !self.segments.contains(&entry.segment) {
            return false;
        }
        if !self.severities.is_empty() && !self.severities.contains(&entry.severity) {
            return false;
        }
        if !self.outcomes.is_empty() && !self.outcomes.contains(&entry.outcome) {
            return false;
        }
        if let Some(actor_id) = &self.actor_id
            && entry.actor_id.as_deref() != Some(actor_id.as_str())
        {
            return false;
        }
        if let Some(session_id) = &self.session_id
            && entry.session_id.as_deref() != Some(session_id.as_str())
        {
            return false;
        }
        if let Some(tab_id) = self.tab_id
            && entry.tab_id != Some(tab_id)
        {
            return false;
        }
        if let Some(start_ms) = self.start_timestamp_ms
            && entry.timestamp_ms < start_ms
        {
            return false;
        }
        if let Some(end_ms) = self.end_timestamp_ms
            && entry.timestamp_ms > end_ms
        {
            return false;
        }
        for required_tag in &self.required_tags {
            if !entry.tags.iter().any(|t| t == required_tag) {
                return false;
            }
        }
        if let Some(needle) = &self.text_contains {
            let needle_lower = needle.to_ascii_lowercase();
            let haystacks = [
                Some(entry.action_kind.as_str()),
                entry.target.as_deref(),
                Some(entry.summary.as_str()),
                entry.error_code.as_deref(),
                entry.actor_id.as_deref(),
                entry.taint_label.as_deref(),
            ];
            let in_fields = haystacks
                .into_iter()
                .flatten()
                .any(|field| field.to_ascii_lowercase().contains(&needle_lower));
            let in_tags = entry
                .tags
                .iter()
                .any(|tag| tag.to_ascii_lowercase().contains(&needle_lower));
            if !in_fields && !in_tags {
                return false;
            }
        }
        true
    }
}

/// Strategy used when importing action log entries into [`BrowserActionLogStore`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ImportMode {
    /// Keep existing entries and append imported entries with fresh monotonic IDs.
    Append,
    /// Clear existing entries before importing the new entries.
    Replace,
}

/// File serialization format supported by [`BrowserActionLogStore`] file helpers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActionLogFileFormat {
    /// Structured JSON bundle containing `schema_version`, metadata, and `entries` array.
    Json,
    /// Newline-delimited JSON (one redacted entry object per line).
    Ndjson,
}

/// Summary returned after importing entries into [`BrowserActionLogStore`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImportReport {
    /// Total number of entries parsed and processed from the import payload.
    pub imported_count: usize,
    /// Number of previously stored entries cleared when [`ImportMode::Replace`] was used.
    pub replaced_count: usize,
    /// Number of entries evicted due to the store's bounded ring-buffer capacity.
    pub evicted_count: usize,
}

#[derive(Debug)]
struct ActionLogStoreState {
    entries: VecDeque<BrowserActionLogEntry>,
    max_entries: usize,
    next_entry_id: u64,
}

/// Thread-safe, bounded ring-buffer store for segmented browser action logs.
///
/// Supports concurrent reads/queries, automatic secret redaction, partial and full
/// deletion, error-detection analysis, and bounded JSON/NDJSON export and import.
///
/// Note: Deleting entries from [`BrowserActionLogStore`] only affects user-facing action
/// logs and does **not** alter or pause the compliance [`crate::audit::AuditSink`].
///
/// # Examples
///
/// ```
/// use browser_core::{
///     ActionActorSegment, ActionLogFilter, ActionOutcome, ActionSeverity,
///     BrowserActionLogEntry, BrowserActionLogStore,
/// };
///
/// let store = BrowserActionLogStore::with_capacity(100);
/// store.record(
///     BrowserActionLogEntry::new(
///         ActionActorSegment::AiAgent,
///         "navigate",
///         "Opened https://example.com?token=secret123",
///         ActionSeverity::Info,
///         ActionOutcome::Succeeded,
///     )
///     .with_session_id("sess-1")
///     .with_tab_id(1),
/// );
///
/// let results = store.query(&ActionLogFilter::all().with_segment(ActionActorSegment::AiAgent));
/// assert_eq!(results.len(), 1);
/// assert!(!results[0].summary.contains("secret123"));
/// assert!(results[0].summary.contains("[REDACTED]"));
/// ```
#[derive(Debug)]
pub struct BrowserActionLogStore {
    state: RwLock<ActionLogStoreState>,
}

impl Default for BrowserActionLogStore {
    fn default() -> Self {
        Self::new()
    }
}

impl BrowserActionLogStore {
    /// Creates a new [`BrowserActionLogStore`] with [`DEFAULT_ACTION_LOG_CAPACITY`].
    #[must_use]
    pub fn new() -> Self {
        Self::with_capacity(DEFAULT_ACTION_LOG_CAPACITY)
    }

    /// Creates a new [`BrowserActionLogStore`] bounded to at most `max_entries` entries.
    ///
    /// When full, recording a new entry evicts the oldest entry (FIFO ring buffer).
    #[must_use]
    pub fn with_capacity(max_entries: usize) -> Self {
        Self {
            state: RwLock::new(ActionLogStoreState {
                entries: VecDeque::with_capacity(max_entries.min(DEFAULT_ACTION_LOG_CAPACITY)),
                max_entries,
                next_entry_id: 1,
            }),
        }
    }

    /// Returns the maximum number of entries retained by this ring buffer.
    #[must_use]
    pub fn capacity(&self) -> usize {
        self.state
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .max_entries
    }

    /// Returns the number of entries currently stored.
    #[must_use]
    pub fn len(&self) -> usize {
        self.state
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .entries
            .len()
    }

    /// Returns `true` when no entries are currently stored.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Records a [`BrowserActionLogEntry`] after redacting all sensitive fields.
    ///
    /// Assigns a monotonic `entry_id` when `entry.entry_id == 0`. Returns the stored,
    /// redacted entry.
    pub fn record(&self, mut entry: BrowserActionLogEntry) -> BrowserActionLogEntry {
        let mut guard = self.state.write().unwrap_or_else(PoisonError::into_inner);

        if entry.entry_id == 0 {
            entry.entry_id = guard.next_entry_id;
            guard.next_entry_id = guard.next_entry_id.saturating_add(1);
        } else {
            guard.next_entry_id = guard.next_entry_id.max(entry.entry_id.saturating_add(1));
        }

        let safe_entry = entry.redacted();

        if guard.max_entries > 0 {
            if guard.entries.len() == guard.max_entries {
                guard.entries.pop_front();
            }
            guard.entries.push_back(safe_entry.clone());
        }

        safe_entry
    }

    /// Looks up a single entry by its `entry_id`.
    #[must_use]
    pub fn get(&self, entry_id: u64) -> Option<BrowserActionLogEntry> {
        let guard = self.state.read().unwrap_or_else(PoisonError::into_inner);
        guard
            .entries
            .iter()
            .find(|entry| entry.entry_id == entry_id)
            .cloned()
    }

    /// Returns a point-in-time snapshot of all retained entries in insertion order.
    #[must_use]
    pub fn snapshot(&self) -> Vec<BrowserActionLogEntry> {
        let guard = self.state.read().unwrap_or_else(PoisonError::into_inner);
        guard.entries.iter().cloned().collect()
    }

    /// Queries entries matching `filter`, applying `offset` and `limit` pagination.
    #[must_use]
    pub fn query(&self, filter: &ActionLogFilter) -> Vec<BrowserActionLogEntry> {
        let guard = self.state.read().unwrap_or_else(PoisonError::into_inner);
        let iter = guard
            .entries
            .iter()
            .filter(|entry| filter.matches(entry))
            .skip(filter.offset);

        match filter.limit {
            Some(limit) => iter.take(limit).cloned().collect(),
            None => iter.cloned().collect(),
        }
    }

    /// Counts all entries matching `filter` (ignoring `offset` and `limit`).
    #[must_use]
    pub fn count(&self, filter: &ActionLogFilter) -> usize {
        let guard = self.state.read().unwrap_or_else(PoisonError::into_inner);
        guard
            .entries
            .iter()
            .filter(|entry| filter.matches(entry))
            .count()
    }

    /// Deletes all entries whose `entry_id` appears in `ids`.
    ///
    /// Returns the number of entries actually removed.
    pub fn delete_by_ids(&self, ids: &[u64]) -> usize {
        if ids.is_empty() {
            return 0;
        }
        let id_set: HashSet<u64> = ids.iter().copied().collect();
        let mut guard = self.state.write().unwrap_or_else(PoisonError::into_inner);
        let before = guard.entries.len();
        guard
            .entries
            .retain(|entry| !id_set.contains(&entry.entry_id));
        before - guard.entries.len()
    }

    /// Deletes all entries matching `filter` (ignoring pagination `offset` and `limit`).
    ///
    /// Returns the number of entries removed.
    pub fn delete_by_filter(&self, filter: &ActionLogFilter) -> usize {
        let mut guard = self.state.write().unwrap_or_else(PoisonError::into_inner);
        let before = guard.entries.len();
        guard.entries.retain(|entry| !filter.matches(entry));
        before - guard.entries.len()
    }

    /// Deletes all retained entries without resetting the monotonic `entry_id` counter.
    ///
    /// Returns the number of entries removed.
    pub fn clear_all(&self) -> usize {
        let mut guard = self.state.write().unwrap_or_else(PoisonError::into_inner);
        let removed = guard.entries.len();
        guard.entries.clear();
        removed
    }

    /// Exports entries matching `filter` as a versioned RFC 8259 JSON bundle with redaction.
    ///
    /// # Errors
    /// Returns [`ActionLogError`] if serialization fails (infallible for valid in-memory entries).
    pub fn export_json(&self, filter: &ActionLogFilter) -> Result<String, ActionLogError> {
        let entries = self.query(filter);
        let exported_at_ms = current_utc_timestamp_ms();
        let mut out = String::with_capacity(entries.len().saturating_mul(256).saturating_add(128));
        out.push_str("{\"schema_version\":");
        out.push_str(&ACTION_LOG_SCHEMA_VERSION.to_string());
        out.push_str(",\"exported_at_ms\":");
        out.push_str(&exported_at_ms.to_string());
        out.push_str(",\"entry_count\":");
        out.push_str(&entries.len().to_string());
        out.push_str(",\"entries\":[");
        for (idx, entry) in entries.iter().enumerate() {
            if idx > 0 {
                out.push(',');
            }
            let safe = entry.clone().redacted();
            push_entry_json(&mut out, &safe);
        }
        out.push_str("]}");
        Ok(out)
    }

    /// Imports entries from a versioned JSON bundle using [`DEFAULT_MAX_IMPORT_ENTRIES`].
    ///
    /// All imported entries are automatically re-redacted before being stored.
    ///
    /// # Errors
    /// Returns [`ActionLogError`] if the JSON is malformed, uses an unsupported schema
    /// version, contains invalid entries, or exceeds [`DEFAULT_MAX_IMPORT_ENTRIES`].
    pub fn import_json(
        &self,
        json: &str,
        mode: ImportMode,
    ) -> Result<ImportReport, ActionLogError> {
        self.import_json_with_cap(json, mode, DEFAULT_MAX_IMPORT_ENTRIES)
    }

    /// Imports entries from a versioned JSON bundle enforcing an explicit `max_entries` cap.
    ///
    /// All imported entries are automatically re-redacted before being stored.
    ///
    /// # Errors
    /// Returns [`ActionLogError`] if the JSON is malformed, uses an unsupported schema
    /// version, contains invalid entries, or exceeds `max_entries`.
    pub fn import_json_with_cap(
        &self,
        json: &str,
        mode: ImportMode,
        max_entries: usize,
    ) -> Result<ImportReport, ActionLogError> {
        let parsed = parse_json_bundle(json, max_entries)?;
        Ok(self.apply_imported_entries(parsed, mode))
    }

    /// Exports entries matching `filter` as newline-delimited JSON (NDJSON) with redaction.
    ///
    /// # Errors
    /// Returns [`ActionLogError`] if serialization fails (infallible for valid in-memory entries).
    pub fn export_ndjson(&self, filter: &ActionLogFilter) -> Result<String, ActionLogError> {
        let entries = self.query(filter);
        let lines: Vec<String> = entries
            .iter()
            .map(BrowserActionLogEntry::to_json_line)
            .collect();
        Ok(lines.join("\n"))
    }

    /// Imports entries from newline-delimited JSON (NDJSON) using [`DEFAULT_MAX_IMPORT_ENTRIES`].
    ///
    /// Blank/whitespace-only lines are ignored, and every imported entry is automatically
    /// re-redacted before being stored.
    ///
    /// # Errors
    /// Returns [`ActionLogError`] if any line is invalid JSON, fails entry validation, or
    /// the payload exceeds [`DEFAULT_MAX_IMPORT_ENTRIES`].
    pub fn import_ndjson(
        &self,
        ndjson: &str,
        mode: ImportMode,
    ) -> Result<ImportReport, ActionLogError> {
        self.import_ndjson_with_cap(ndjson, mode, DEFAULT_MAX_IMPORT_ENTRIES)
    }

    /// Imports entries from NDJSON enforcing an explicit `max_entries` cap.
    ///
    /// # Errors
    /// Returns [`ActionLogError`] if any line is invalid JSON, fails entry validation, or
    /// the payload exceeds `max_entries`.
    pub fn import_ndjson_with_cap(
        &self,
        ndjson: &str,
        mode: ImportMode,
        max_entries: usize,
    ) -> Result<ImportReport, ActionLogError> {
        let mut parsed = Vec::new();
        for (line_idx, raw_line) in ndjson.lines().enumerate() {
            let trimmed = raw_line.trim();
            if trimmed.is_empty() {
                continue;
            }
            if parsed.len() >= max_entries {
                return Err(ActionLogError::ImportLimitExceeded { max_entries });
            }
            let entry = parse_single_entry_json(trimmed).map_err(|err| match err {
                ActionLogError::InvalidJson(msg) => {
                    ActionLogError::InvalidJson(format!("line {}: {msg}", line_idx + 1))
                }
                ActionLogError::InvalidEntry(msg) => {
                    ActionLogError::InvalidEntry(format!("line {}: {msg}", line_idx + 1))
                }
                other => other,
            })?;
            parsed.push(entry);
        }
        Ok(self.apply_imported_entries(parsed, mode))
    }

    /// Exports filtered entries to `path` in the requested [`ActionLogFileFormat`].
    ///
    /// Returns the number of bytes written.
    ///
    /// # Errors
    /// Returns [`ActionLogError::IoError`] if creating or writing the file fails.
    pub fn export_to_file(
        &self,
        path: &Path,
        format: ActionLogFileFormat,
        filter: &ActionLogFilter,
    ) -> Result<usize, ActionLogError> {
        let payload = match format {
            ActionLogFileFormat::Json => self.export_json(filter)?,
            ActionLogFileFormat::Ndjson => self.export_ndjson(filter)?,
        };
        let mut file = File::create(path)
            .map_err(|err| ActionLogError::IoError(format!("{}: {err}", path.display())))?;
        file.write_all(payload.as_bytes())
            .map_err(|err| ActionLogError::IoError(format!("{}: {err}", path.display())))?;
        Ok(payload.len())
    }

    /// Imports entries from `path` using [`DEFAULT_MAX_IMPORT_FILE_BYTES`] and
    /// [`DEFAULT_MAX_IMPORT_ENTRIES`].
    ///
    /// Uses a bounded read so untrusted or oversized files cannot exhaust memory.
    ///
    /// # Errors
    /// Returns [`ActionLogError`] if the file cannot be read, exceeds the byte limit,
    /// contains invalid data, or exceeds the entry cap.
    pub fn import_from_file(
        &self,
        path: &Path,
        format: ActionLogFileFormat,
        mode: ImportMode,
    ) -> Result<ImportReport, ActionLogError> {
        self.import_from_file_with_limits(
            path,
            format,
            mode,
            DEFAULT_MAX_IMPORT_FILE_BYTES,
            DEFAULT_MAX_IMPORT_ENTRIES,
        )
    }

    /// Imports entries from `path` enforcing explicit `max_file_bytes` and `max_entries` limits.
    ///
    /// # Errors
    /// Returns [`ActionLogError`] if the file cannot be read, exceeds `max_file_bytes`,
    /// contains invalid UTF-8/JSON, or exceeds `max_entries`.
    pub fn import_from_file_with_limits(
        &self,
        path: &Path,
        format: ActionLogFileFormat,
        mode: ImportMode,
        max_file_bytes: u64,
        max_entries: usize,
    ) -> Result<ImportReport, ActionLogError> {
        let file = File::open(path)
            .map_err(|err| ActionLogError::IoError(format!("{}: {err}", path.display())))?;
        let mut buffer = Vec::new();
        let read_limit = max_file_bytes.saturating_add(1);
        file.take(read_limit)
            .read_to_end(&mut buffer)
            .map_err(|err| ActionLogError::IoError(format!("{}: {err}", path.display())))?;

        if (buffer.len() as u64) > max_file_bytes {
            return Err(ActionLogError::FileTooLarge {
                max_bytes: max_file_bytes,
            });
        }

        let content = String::from_utf8(buffer).map_err(|err| {
            ActionLogError::InvalidJson(format!("file is not valid UTF-8: {err}"))
        })?;

        match format {
            ActionLogFileFormat::Json => self.import_json_with_cap(&content, mode, max_entries),
            ActionLogFileFormat::Ndjson => self.import_ndjson_with_cap(&content, mode, max_entries),
        }
    }

    fn apply_imported_entries(
        &self,
        entries: Vec<BrowserActionLogEntry>,
        mode: ImportMode,
    ) -> ImportReport {
        let mut guard = self.state.write().unwrap_or_else(PoisonError::into_inner);

        let replaced_count = match mode {
            ImportMode::Append => 0,
            ImportMode::Replace => {
                let removed = guard.entries.len();
                guard.entries.clear();
                removed
            }
        };

        let imported_count = entries.len();
        let mut evicted_count = 0usize;

        for entry in entries {
            let mut safe = entry.redacted();
            safe.entry_id = guard.next_entry_id;
            guard.next_entry_id = guard.next_entry_id.saturating_add(1);

            if guard.max_entries == 0 {
                evicted_count = evicted_count.saturating_add(1);
                continue;
            }
            if guard.entries.len() == guard.max_entries {
                guard.entries.pop_front();
                evicted_count = evicted_count.saturating_add(1);
            }
            guard.entries.push_back(safe);
        }

        ImportReport {
            imported_count,
            replaced_count,
            evicted_count,
        }
    }
}

/// Configurable thresholds for [`ActionLogAnalyzer`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActionLogAnalyzerConfig {
    /// Minimum repeated failures of the same `(action_kind, target)` within
    /// `repeat_window_ms` before emitting a [`ActionLogFindingKind::RepeatedFailureLoop`].
    pub repeat_failure_threshold: usize,
    /// Sliding time window in milliseconds for repeated failure loop detection.
    pub repeat_window_ms: u64,
    /// Error/denial/rollback percentage (0..=100) that triggers a
    /// [`ActionLogFindingKind::HighSegmentErrorRate`] alert.
    pub high_error_rate_threshold_percent: u8,
    /// Minimum entries for a segment before evaluating high error rate.
    pub min_entries_for_rate_alert: usize,
    /// Minimum rollbacks within `rollback_window_ms` before emitting a
    /// [`ActionLogFindingKind::RollbackCluster`].
    pub rollback_cluster_threshold: usize,
    /// Sliding time window in milliseconds for rollback cluster detection.
    pub rollback_window_ms: u64,
    /// Maximum number of top error codes included in [`ActionLogAnalysisReport`].
    pub top_error_codes_limit: usize,
}

impl Default for ActionLogAnalyzerConfig {
    fn default() -> Self {
        Self {
            repeat_failure_threshold: 3,
            repeat_window_ms: 60_000,
            high_error_rate_threshold_percent: 30,
            min_entries_for_rate_alert: 3,
            rollback_cluster_threshold: 2,
            rollback_window_ms: 60_000,
            top_error_codes_limit: 10,
        }
    }
}

/// Category of diagnostic finding produced by [`ActionLogAnalyzer`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActionLogFindingKind {
    /// Same action kind and target failed repeatedly inside the configured time window.
    RepeatedFailureLoop,
    /// A specific actor segment exhibited an elevated error/denial/rollback rate.
    HighSegmentErrorRate,
    /// One or more actions were denied by security, taint, or URL policies.
    SecurityPolicyDenial,
    /// Multiple rollbacks occurred in close temporal proximity.
    RollbackCluster,
}

/// Actionable diagnostic finding consumable by both humans and AI agents.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActionLogFinding {
    /// Classification of the detected anomaly.
    pub kind: ActionLogFindingKind,
    /// Diagnostic severity of the finding.
    pub severity: ActionSeverity,
    /// Primary actor segment involved, when specific to one segment.
    pub segment: Option<ActionActorSegment>,
    /// Short headline describing the issue.
    pub title: String,
    /// Detailed factual explanation of the detected pattern.
    pub detail: String,
    /// Actionable next-step guidance for humans or AI agents.
    pub recommendation: String,
    /// IDs of log entries contributing to this finding.
    pub related_entry_ids: Vec<u64>,
}

/// Aggregated action counts and error rate for a single [`ActionActorSegment`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SegmentActionStats {
    /// Actor segment represented by these counts.
    pub segment: ActionActorSegment,
    /// Total entries recorded for this segment.
    pub total_entries: usize,
    /// Entries with [`ActionOutcome::Succeeded`].
    pub succeeded_count: usize,
    /// Entries with [`ActionOutcome::Failed`].
    pub failed_count: usize,
    /// Entries with [`ActionOutcome::DeniedByPolicy`].
    pub denied_count: usize,
    /// Entries with [`ActionOutcome::RolledBack`].
    pub rolled_back_count: usize,
    /// Entries with [`ActionOutcome::WaitingForHuman`].
    pub waiting_for_human_count: usize,
    /// Integer percentage (`0..=100`) of entries whose outcome is error-like
    /// (`Failed`, `DeniedByPolicy`, or `RolledBack`).
    pub error_rate_percent: u8,
}

/// Frequency count for a structured `error_code` observed in analyzed logs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ErrorCodeCount {
    /// Structured error code string.
    pub error_code: String,
    /// Number of entries carrying this error code.
    pub count: usize,
}

/// Structured diagnostic report produced by [`ActionLogAnalyzer`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActionLogAnalysisReport {
    /// Total number of entries analyzed.
    pub total_entries_analyzed: usize,
    /// Per-segment breakdown in canonical [`ActionActorSegment::ALL`] order.
    pub segment_stats: Vec<SegmentActionStats>,
    /// Most frequent structured error codes sorted by descending count.
    pub top_error_codes: Vec<ErrorCodeCount>,
    /// Total number of entries with [`ActionOutcome::DeniedByPolicy`].
    pub policy_denial_count: usize,
    /// Total number of entries with [`ActionOutcome::RolledBack`].
    pub rollback_count: usize,
    /// Actionable diagnostic findings for humans and AI agents.
    pub findings: Vec<ActionLogFinding>,
}

impl ActionLogAnalysisReport {
    /// Formats a concise human- and LLM-readable diagnostic summary of this report.
    #[must_use]
    pub fn to_human_summary(&self) -> String {
        use fmt::Write as _;
        let mut out = String::new();
        let _ = writeln!(
            out,
            "Action Log Analysis: {} entries analyzed, {} findings ({} policy denials, {} rollbacks)",
            self.total_entries_analyzed,
            self.findings.len(),
            self.policy_denial_count,
            self.rollback_count
        );
        for stats in &self.segment_stats {
            let _ = writeln!(
                out,
                "  - {}: total={}, succeeded={}, failed={}, denied={}, rolled_back={}, waiting={}, error_rate={}%",
                stats.segment.label(),
                stats.total_entries,
                stats.succeeded_count,
                stats.failed_count,
                stats.denied_count,
                stats.rolled_back_count,
                stats.waiting_for_human_count,
                stats.error_rate_percent
            );
        }
        for finding in &self.findings {
            let _ = writeln!(
                out,
                "  [{}] {}: {} | Recommendation: {}",
                finding.severity.label(),
                finding.title,
                finding.detail,
                finding.recommendation
            );
        }
        out
    }
}

/// Deterministic, Pure-Rust error-detection analyzer for segmented browser action logs.
///
/// # Examples
///
/// ```
/// use browser_core::{
///     ActionActorSegment, ActionLogAnalyzer, ActionLogFindingKind, ActionOutcome,
///     ActionSeverity, BrowserActionLogEntry,
/// };
///
/// let entries = vec![
///     BrowserActionLogEntry::new(
///         ActionActorSegment::AiAgent,
///         "click",
///         "Timeout clicking submit",
///         ActionSeverity::Error,
///         ActionOutcome::Failed,
///     )
///     .with_timestamp_ms(1_000)
///     .with_target("#submit")
///     .with_error_code("ERR_TIMEOUT"),
///     BrowserActionLogEntry::new(
///         ActionActorSegment::AiAgent,
///         "click",
///         "Timeout clicking submit",
///         ActionSeverity::Error,
///         ActionOutcome::Failed,
///     )
///     .with_timestamp_ms(2_000)
///     .with_target("#submit")
///     .with_error_code("ERR_TIMEOUT"),
///     BrowserActionLogEntry::new(
///         ActionActorSegment::AiAgent,
///         "click",
///         "Timeout clicking submit",
///         ActionSeverity::Error,
///         ActionOutcome::Failed,
///     )
///     .with_timestamp_ms(3_000)
///     .with_target("#submit")
///     .with_error_code("ERR_TIMEOUT"),
/// ];
///
/// let report = ActionLogAnalyzer::new().analyze(&entries);
/// assert!(report
///     .findings
///     .iter()
///     .any(|f| f.kind == ActionLogFindingKind::RepeatedFailureLoop));
/// ```
#[derive(Debug, Default, Clone, Copy)]
pub struct ActionLogAnalyzer {
    config: ActionLogAnalyzerConfig,
}

impl ActionLogAnalyzer {
    /// Creates an analyzer with [`ActionLogAnalyzerConfig::default()`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates an analyzer with custom detection thresholds.
    #[must_use]
    pub const fn with_config(config: ActionLogAnalyzerConfig) -> Self {
        Self { config }
    }

    /// Returns the active analyzer configuration.
    #[must_use]
    pub const fn config(&self) -> ActionLogAnalyzerConfig {
        self.config
    }

    /// Queries `store` with `filter` and runs [`Self::analyze`] on the matching entries.
    #[must_use]
    pub fn analyze_store(
        &self,
        store: &BrowserActionLogStore,
        filter: &ActionLogFilter,
    ) -> ActionLogAnalysisReport {
        let entries = store.query(filter);
        self.analyze(&entries)
    }

    /// Deterministically analyzes `entries` and returns a structured [`ActionLogAnalysisReport`].
    #[must_use]
    pub fn analyze(&self, entries: &[BrowserActionLogEntry]) -> ActionLogAnalysisReport {
        let mut segment_stats = Vec::with_capacity(ActionActorSegment::ALL.len());
        let mut error_code_counts: BTreeMap<String, usize> = BTreeMap::new();
        let mut policy_denial_entries: Vec<&BrowserActionLogEntry> = Vec::new();
        let mut rollback_entries: Vec<&BrowserActionLogEntry> = Vec::new();
        let mut failed_by_key: BTreeMap<(String, String), Vec<&BrowserActionLogEntry>> =
            BTreeMap::new();

        for segment in ActionActorSegment::ALL {
            let mut total = 0usize;
            let mut succeeded = 0usize;
            let mut failed = 0usize;
            let mut denied = 0usize;
            let mut rolled_back = 0usize;
            let mut waiting = 0usize;

            for entry in entries.iter().filter(|e| e.segment == segment) {
                total += 1;
                match entry.outcome {
                    ActionOutcome::Succeeded => succeeded += 1,
                    ActionOutcome::Failed => failed += 1,
                    ActionOutcome::DeniedByPolicy => denied += 1,
                    ActionOutcome::RolledBack => rolled_back += 1,
                    ActionOutcome::WaitingForHuman => waiting += 1,
                }
            }

            let error_like = failed + denied + rolled_back;
            let error_rate_percent = error_like
                .saturating_mul(100)
                .checked_div(total)
                .map_or(0, |pct| u8::try_from(pct.min(100)).unwrap_or(100));

            segment_stats.push(SegmentActionStats {
                segment,
                total_entries: total,
                succeeded_count: succeeded,
                failed_count: failed,
                denied_count: denied,
                rolled_back_count: rolled_back,
                waiting_for_human_count: waiting,
                error_rate_percent,
            });
        }

        for entry in entries {
            if let Some(code) = &entry.error_code
                && !code.trim().is_empty()
            {
                *error_code_counts.entry(code.clone()).or_insert(0) += 1;
            }
            if entry.outcome == ActionOutcome::DeniedByPolicy {
                policy_denial_entries.push(entry);
            }
            if entry.outcome == ActionOutcome::RolledBack {
                rollback_entries.push(entry);
            }
            if entry.outcome == ActionOutcome::Failed {
                let key = (
                    entry.action_kind.clone(),
                    entry.target.clone().unwrap_or_default(),
                );
                failed_by_key.entry(key).or_default().push(entry);
            }
        }

        let mut top_error_codes: Vec<ErrorCodeCount> = error_code_counts
            .into_iter()
            .map(|(error_code, count)| ErrorCodeCount { error_code, count })
            .collect();
        top_error_codes.sort_by(|a, b| {
            b.count
                .cmp(&a.count)
                .then_with(|| a.error_code.cmp(&b.error_code))
        });
        top_error_codes.truncate(self.config.top_error_codes_limit);

        let mut findings = Vec::new();

        // 1. Detect repeated failure loops per (action_kind, target) within repeat_window_ms.
        let repeat_threshold = self.config.repeat_failure_threshold.max(2);
        for ((action_kind, target), mut group) in failed_by_key {
            group.sort_by_key(|e| (e.timestamp_ms, e.entry_id));
            if let Some(window) =
                find_largest_time_window(&group, self.config.repeat_window_ms, repeat_threshold)
            {
                let segment = single_segment_or_none(window);
                let target_display = if target.is_empty() {
                    "<unspecified target>"
                } else {
                    target.as_str()
                };
                findings.push(ActionLogFinding {
                    kind: ActionLogFindingKind::RepeatedFailureLoop,
                    severity: ActionSeverity::Error,
                    segment,
                    title: format!("Repeated failure loop on `{action_kind}`"),
                    detail: format!(
                        "`{action_kind}` against `{target_display}` failed {} times within {} ms",
                        window.len(),
                        self.config.repeat_window_ms
                    ),
                    recommendation: "Inspect the target selector/endpoint, break the retry loop, or hand off to a human operator."
                        .to_owned(),
                    related_entry_ids: window.iter().map(|e| e.entry_id).collect(),
                });
            }
        }

        // 2. Detect high error/denial rate per ActionActorSegment.
        for stats in &segment_stats {
            if stats.total_entries >= self.config.min_entries_for_rate_alert
                && stats.error_rate_percent >= self.config.high_error_rate_threshold_percent
            {
                let related_ids: Vec<u64> = entries
                    .iter()
                    .filter(|e| e.segment == stats.segment && e.outcome.is_error_like())
                    .map(|e| e.entry_id)
                    .collect();
                findings.push(ActionLogFinding {
                    kind: ActionLogFindingKind::HighSegmentErrorRate,
                    severity: ActionSeverity::Warning,
                    segment: Some(stats.segment),
                    title: format!("High error/denial rate for {}", stats.segment.label()),
                    detail: format!(
                        "{} experienced a {}% error/denial rate ({} failed, {} denied, {} rolled back out of {} actions)",
                        stats.segment.label(),
                        stats.error_rate_percent,
                        stats.failed_count,
                        stats.denied_count,
                        stats.rolled_back_count,
                        stats.total_entries
                    ),
                    recommendation: format!(
                        "Review top error codes and recent {} actions before continuing autonomous execution.",
                        stats.segment.label()
                    ),
                    related_entry_ids: related_ids,
                });
            }
        }

        // 3. Detect security/taint policy denials.
        if !policy_denial_entries.is_empty() {
            policy_denial_entries.sort_by_key(|e| (e.timestamp_ms, e.entry_id));
            let segment = single_segment_or_none(&policy_denial_entries);
            let taint_count = policy_denial_entries
                .iter()
                .filter(|e| e.taint_label.is_some())
                .count();
            findings.push(ActionLogFinding {
                kind: ActionLogFindingKind::SecurityPolicyDenial,
                severity: ActionSeverity::Blocked,
                segment,
                title: format!(
                    "{} security/policy denial(s) detected",
                    policy_denial_entries.len()
                ),
                detail: format!(
                    "{} action(s) were denied by policy ({taint_count} carrying explicit taint provenance)",
                    policy_denial_entries.len()
                ),
                recommendation: "Verify taint provenance, URL/SSRF policy rules, and whether explicit human approval is required."
                    .to_owned(),
                related_entry_ids: policy_denial_entries.iter().map(|e| e.entry_id).collect(),
            });
        }

        // 4. Detect rollback clusters within rollback_window_ms.
        let rollback_threshold = self.config.rollback_cluster_threshold.max(1);
        if rollback_entries.len() >= rollback_threshold {
            rollback_entries.sort_by_key(|e| (e.timestamp_ms, e.entry_id));
            if let Some(window) = find_largest_time_window(
                &rollback_entries,
                self.config.rollback_window_ms,
                rollback_threshold,
            ) {
                let segment = single_segment_or_none(window);
                findings.push(ActionLogFinding {
                    kind: ActionLogFindingKind::RollbackCluster,
                    severity: ActionSeverity::Warning,
                    segment,
                    title: format!("Rollback cluster detected ({} rollbacks)", window.len()),
                    detail: format!(
                        "{} action(s) were rolled back within {} ms",
                        window.len(),
                        self.config.rollback_window_ms
                    ),
                    recommendation: "Check for state drift, stale DOM references, or conflicting concurrent tab mutations."
                        .to_owned(),
                    related_entry_ids: window.iter().map(|e| e.entry_id).collect(),
                });
            }
        }

        ActionLogAnalysisReport {
            total_entries_analyzed: entries.len(),
            segment_stats,
            top_error_codes,
            policy_denial_count: policy_denial_entries.len(),
            rollback_count: rollback_entries.len(),
            findings,
        }
    }
}

fn find_largest_time_window<'a>(
    sorted_entries: &'a [&'a BrowserActionLogEntry],
    window_ms: u64,
    min_count: usize,
) -> Option<&'a [&'a BrowserActionLogEntry]> {
    if sorted_entries.len() < min_count {
        return None;
    }
    let mut left = 0usize;
    let mut best: Option<(usize, usize)> = None;

    for right in 0..sorted_entries.len() {
        while sorted_entries[right]
            .timestamp_ms
            .saturating_sub(sorted_entries[left].timestamp_ms)
            > window_ms
        {
            left += 1;
        }
        let len = right - left + 1;
        if len >= min_count {
            match best {
                Some((best_l, best_r)) if len <= (best_r - best_l + 1) => {}
                _ => best = Some((left, right)),
            }
        }
    }

    best.map(|(l, r)| &sorted_entries[l..=r])
}

fn single_segment_or_none(entries: &[&BrowserActionLogEntry]) -> Option<ActionActorSegment> {
    let first = entries.first()?.segment;
    if entries.iter().all(|e| e.segment == first) {
        Some(first)
    } else {
        None
    }
}

// ---------------------------------------------------------------------------
// Pure-Rust RFC 8259 JSON serializer & bounded recursive-descent parser
// ---------------------------------------------------------------------------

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

fn push_opt_json_string(out: &mut String, value: Option<&str>) {
    match value {
        Some(text) => push_json_string(out, text),
        None => out.push_str("null"),
    }
}

fn push_entry_json(out: &mut String, entry: &BrowserActionLogEntry) {
    out.push('{');

    out.push_str("\"entry_id\":");
    out.push_str(&entry.entry_id.to_string());

    out.push_str(",\"timestamp_ms\":");
    out.push_str(&entry.timestamp_ms.to_string());

    out.push_str(",\"segment\":");
    push_json_string(out, entry.segment.as_str());

    out.push_str(",\"actor_id\":");
    push_opt_json_string(out, entry.actor_id.as_deref());

    out.push_str(",\"session_id\":");
    push_opt_json_string(out, entry.session_id.as_deref());

    out.push_str(",\"tab_id\":");
    match entry.tab_id {
        Some(tab_id) => out.push_str(&tab_id.to_string()),
        None => out.push_str("null"),
    }

    out.push_str(",\"action_kind\":");
    push_json_string(out, &entry.action_kind);

    out.push_str(",\"target\":");
    push_opt_json_string(out, entry.target.as_deref());

    out.push_str(",\"summary\":");
    push_json_string(out, &entry.summary);

    out.push_str(",\"severity\":");
    push_json_string(out, entry.severity.as_str());

    out.push_str(",\"outcome\":");
    push_json_string(out, entry.outcome.as_str());

    out.push_str(",\"error_code\":");
    push_opt_json_string(out, entry.error_code.as_deref());

    out.push_str(",\"taint_label\":");
    push_opt_json_string(out, entry.taint_label.as_deref());

    out.push_str(",\"tags\":[");
    for (idx, tag) in entry.tags.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        push_json_string(out, tag);
    }
    out.push_str("]}");
}

struct JsonCursor<'a> {
    src: &'a str,
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> JsonCursor<'a> {
    const fn new(src: &'a str) -> Self {
        Self {
            src,
            bytes: src.as_bytes(),
            pos: 0,
        }
    }

    fn skip_ws(&mut self) {
        while let Some(&b) = self.bytes.get(self.pos) {
            if matches!(b, b' ' | b'\t' | b'\r' | b'\n') {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn expect_byte(&mut self, expected: u8) -> Result<(), ActionLogError> {
        self.skip_ws();
        match self.peek() {
            Some(b) if b == expected => {
                self.pos += 1;
                Ok(())
            }
            Some(other) => Err(ActionLogError::InvalidJson(format!(
                "expected '{}' at byte {}, found '{}'",
                expected as char, self.pos, other as char
            ))),
            None => Err(ActionLogError::InvalidJson(format!(
                "unexpected end of input while expecting '{}'",
                expected as char
            ))),
        }
    }

    fn consume_literal(&mut self, lit: &[u8]) -> bool {
        self.skip_ws();
        if self.bytes.get(self.pos..self.pos + lit.len()) == Some(lit) {
            self.pos += lit.len();
            true
        } else {
            false
        }
    }

    fn parse_u64(&mut self) -> Result<u64, ActionLogError> {
        self.skip_ws();
        let start = self.pos;
        while let Some(&b) = self.bytes.get(self.pos) {
            if b.is_ascii_digit() {
                self.pos += 1;
            } else {
                break;
            }
        }
        if self.pos == start {
            return Err(ActionLogError::InvalidJson(format!(
                "expected non-negative integer at byte {}",
                self.pos
            )));
        }
        let digits = &self.src[start..self.pos];
        digits.parse::<u64>().map_err(|err| {
            ActionLogError::InvalidJson(format!("invalid u64 `{digits}` at byte {start}: {err}"))
        })
    }

    fn parse_opt_u64(&mut self) -> Result<Option<u64>, ActionLogError> {
        self.skip_ws();
        if self.consume_literal(b"null") {
            Ok(None)
        } else {
            self.parse_u64().map(Some)
        }
    }

    fn parse_opt_string(&mut self) -> Result<Option<String>, ActionLogError> {
        self.skip_ws();
        if self.consume_literal(b"null") {
            Ok(None)
        } else {
            self.parse_string().map(Some)
        }
    }

    fn parse_string(&mut self) -> Result<String, ActionLogError> {
        self.expect_byte(b'"')?;
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            match b {
                b'"' => {
                    self.pos += 1;
                    return Ok(out);
                }
                b'\\' => {
                    self.pos += 1;
                    let esc = *self.bytes.get(self.pos).ok_or_else(|| {
                        ActionLogError::InvalidJson("unterminated string escape".to_owned())
                    })?;
                    self.pos += 1;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{08}'),
                        b'f' => out.push('\u{0C}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let code_unit = self.parse_hex4()?;
                            if (0xD800..=0xDBFF).contains(&code_unit) {
                                if !self
                                    .bytes
                                    .get(self.pos..self.pos + 2)
                                    .is_some_and(|s| s == b"\\u")
                                {
                                    return Err(ActionLogError::InvalidJson(
                                        "high UTF-16 surrogate missing low surrogate".to_owned(),
                                    ));
                                }
                                self.pos += 2;
                                let low = self.parse_hex4()?;
                                if !(0xDC00..=0xDFFF).contains(&low) {
                                    return Err(ActionLogError::InvalidJson(
                                        "invalid low UTF-16 surrogate".to_owned(),
                                    ));
                                }
                                let combined = 0x10000
                                    + ((u32::from(code_unit - 0xD800) << 10)
                                        | u32::from(low - 0xDC00));
                                let ch = char::from_u32(combined).ok_or_else(|| {
                                    ActionLogError::InvalidJson(
                                        "invalid Unicode scalar from surrogate pair".to_owned(),
                                    )
                                })?;
                                out.push(ch);
                            } else {
                                let ch = char::from_u32(u32::from(code_unit)).ok_or_else(|| {
                                    ActionLogError::InvalidJson(
                                        "invalid Unicode escape scalar".to_owned(),
                                    )
                                })?;
                                out.push(ch);
                            }
                        }
                        other => {
                            return Err(ActionLogError::InvalidJson(format!(
                                "invalid escape sequence `\\{}`",
                                other as char
                            )));
                        }
                    }
                }
                b if b < 0x20 => {
                    return Err(ActionLogError::InvalidJson(format!(
                        "unescaped control byte 0x{b:02x} in string"
                    )));
                }
                _ => {
                    let ch = self.src[self.pos..].chars().next().ok_or_else(|| {
                        ActionLogError::InvalidJson("unexpected end of string".to_owned())
                    })?;
                    out.push(ch);
                    self.pos += ch.len_utf8();
                }
            }
        }
        Err(ActionLogError::InvalidJson(
            "unterminated JSON string".to_owned(),
        ))
    }

    fn parse_hex4(&mut self) -> Result<u16, ActionLogError> {
        let slice = self.src.get(self.pos..self.pos + 4).ok_or_else(|| {
            ActionLogError::InvalidJson("incomplete \\uXXXX escape sequence".to_owned())
        })?;
        self.pos += 4;
        u16::from_str_radix(slice, 16)
            .map_err(|_| ActionLogError::InvalidJson(format!("invalid hex in \\u{slice}")))
    }

    fn parse_string_array(&mut self) -> Result<Vec<String>, ActionLogError> {
        self.expect_byte(b'[')?;
        self.skip_ws();
        let mut items = Vec::new();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(items);
        }
        loop {
            items.push(self.parse_string()?);
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b']') => {
                    self.pos += 1;
                    return Ok(items);
                }
                _ => {
                    return Err(ActionLogError::InvalidJson(format!(
                        "expected ',' or ']' in string array at byte {}",
                        self.pos
                    )));
                }
            }
        }
    }

    fn skip_value(&mut self, depth: usize) -> Result<(), ActionLogError> {
        if depth > MAX_JSON_NESTING_DEPTH {
            return Err(ActionLogError::InvalidJson(
                "JSON nesting depth limit exceeded".to_owned(),
            ));
        }
        self.skip_ws();
        match self.peek() {
            Some(b'"') => {
                let _ = self.parse_string()?;
                Ok(())
            }
            Some(b'{') => {
                self.pos += 1;
                self.skip_ws();
                if self.peek() == Some(b'}') {
                    self.pos += 1;
                    return Ok(());
                }
                loop {
                    let _ = self.parse_string()?;
                    self.expect_byte(b':')?;
                    self.skip_value(depth + 1)?;
                    self.skip_ws();
                    match self.peek() {
                        Some(b',') => self.pos += 1,
                        Some(b'}') => {
                            self.pos += 1;
                            return Ok(());
                        }
                        _ => {
                            return Err(ActionLogError::InvalidJson(format!(
                                "expected ',' or '}}' at byte {}",
                                self.pos
                            )));
                        }
                    }
                }
            }
            Some(b'[') => {
                self.pos += 1;
                self.skip_ws();
                if self.peek() == Some(b']') {
                    self.pos += 1;
                    return Ok(());
                }
                loop {
                    self.skip_value(depth + 1)?;
                    self.skip_ws();
                    match self.peek() {
                        Some(b',') => self.pos += 1,
                        Some(b']') => {
                            self.pos += 1;
                            return Ok(());
                        }
                        _ => {
                            return Err(ActionLogError::InvalidJson(format!(
                                "expected ',' or ']' at byte {}",
                                self.pos
                            )));
                        }
                    }
                }
            }
            Some(b't') if self.consume_literal(b"true") => Ok(()),
            Some(b'f') if self.consume_literal(b"false") => Ok(()),
            Some(b'n') if self.consume_literal(b"null") => Ok(()),
            Some(b'-' | b'0'..=b'9') => {
                if self.peek() == Some(b'-') {
                    self.pos += 1;
                }
                let start = self.pos;
                while let Some(&b) = self.bytes.get(self.pos) {
                    if b.is_ascii_digit() || matches!(b, b'.' | b'e' | b'E' | b'+' | b'-') {
                        self.pos += 1;
                    } else {
                        break;
                    }
                }
                if self.pos == start {
                    return Err(ActionLogError::InvalidJson(format!(
                        "invalid number at byte {}",
                        self.pos
                    )));
                }
                Ok(())
            }
            _ => Err(ActionLogError::InvalidJson(format!(
                "unexpected JSON token at byte {}",
                self.pos
            ))),
        }
    }

    fn expect_eof(&mut self) -> Result<(), ActionLogError> {
        self.skip_ws();
        if self.pos == self.bytes.len() {
            Ok(())
        } else {
            Err(ActionLogError::InvalidJson(format!(
                "trailing characters at byte {}",
                self.pos
            )))
        }
    }
}

fn parse_entry_object(
    cursor: &mut JsonCursor<'_>,
) -> Result<BrowserActionLogEntry, ActionLogError> {
    cursor.expect_byte(b'{')?;
    cursor.skip_ws();

    let mut entry_id: u64 = 0;
    let mut timestamp_ms: u64 = 0;
    let mut segment: Option<ActionActorSegment> = None;
    let mut actor_id: Option<String> = None;
    let mut session_id: Option<String> = None;
    let mut tab_id: Option<u64> = None;
    let mut action_kind: Option<String> = None;
    let mut target: Option<String> = None;
    let mut summary: Option<String> = None;
    let mut severity: Option<ActionSeverity> = None;
    let mut outcome: Option<ActionOutcome> = None;
    let mut error_code: Option<String> = None;
    let mut taint_label: Option<String> = None;
    let mut tags: Vec<String> = Vec::new();

    if cursor.peek() == Some(b'}') {
        cursor.pos += 1;
    } else {
        loop {
            let key = cursor.parse_string()?;
            cursor.expect_byte(b':')?;
            match key.as_str() {
                "entry_id" => entry_id = cursor.parse_u64()?,
                "timestamp_ms" => timestamp_ms = cursor.parse_u64()?,
                "segment" => {
                    let raw = cursor.parse_string()?;
                    segment = Some(ActionActorSegment::parse_str(&raw).ok_or_else(|| {
                        ActionLogError::InvalidEntry(format!("unknown segment `{raw}`"))
                    })?);
                }
                "actor_id" => actor_id = cursor.parse_opt_string()?,
                "session_id" => session_id = cursor.parse_opt_string()?,
                "tab_id" => tab_id = cursor.parse_opt_u64()?,
                "action_kind" => action_kind = Some(cursor.parse_string()?),
                "target" => target = cursor.parse_opt_string()?,
                "summary" => summary = Some(cursor.parse_string()?),
                "severity" => {
                    let raw = cursor.parse_string()?;
                    severity = Some(ActionSeverity::parse_str(&raw).ok_or_else(|| {
                        ActionLogError::InvalidEntry(format!("unknown severity `{raw}`"))
                    })?);
                }
                "outcome" => {
                    let raw = cursor.parse_string()?;
                    outcome = Some(ActionOutcome::parse_str(&raw).ok_or_else(|| {
                        ActionLogError::InvalidEntry(format!("unknown outcome `{raw}`"))
                    })?);
                }
                "error_code" => error_code = cursor.parse_opt_string()?,
                "taint_label" => taint_label = cursor.parse_opt_string()?,
                "tags" => tags = cursor.parse_string_array()?,
                _ => cursor.skip_value(1)?,
            }

            cursor.skip_ws();
            match cursor.peek() {
                Some(b',') => cursor.pos += 1,
                Some(b'}') => {
                    cursor.pos += 1;
                    break;
                }
                _ => {
                    return Err(ActionLogError::InvalidJson(format!(
                        "expected ',' or '}}' in entry object at byte {}",
                        cursor.pos
                    )));
                }
            }
        }
    }

    let segment = segment.ok_or_else(|| {
        ActionLogError::InvalidEntry("missing required field `segment`".to_owned())
    })?;
    let action_kind = action_kind.ok_or_else(|| {
        ActionLogError::InvalidEntry("missing required field `action_kind`".to_owned())
    })?;
    let summary = summary.ok_or_else(|| {
        ActionLogError::InvalidEntry("missing required field `summary`".to_owned())
    })?;
    let severity = severity.ok_or_else(|| {
        ActionLogError::InvalidEntry("missing required field `severity`".to_owned())
    })?;
    let outcome = outcome.ok_or_else(|| {
        ActionLogError::InvalidEntry("missing required field `outcome`".to_owned())
    })?;

    Ok(BrowserActionLogEntry {
        entry_id,
        timestamp_ms,
        segment,
        actor_id,
        session_id,
        tab_id,
        action_kind,
        target,
        summary,
        severity,
        outcome,
        error_code,
        taint_label,
        tags,
    }
    .redacted())
}

fn parse_single_entry_json(line: &str) -> Result<BrowserActionLogEntry, ActionLogError> {
    let mut cursor = JsonCursor::new(line);
    let entry = parse_entry_object(&mut cursor)?;
    cursor.expect_eof()?;
    Ok(entry)
}

fn parse_json_bundle(
    json: &str,
    max_entries: usize,
) -> Result<Vec<BrowserActionLogEntry>, ActionLogError> {
    let mut cursor = JsonCursor::new(json);
    cursor.expect_byte(b'{')?;
    cursor.skip_ws();

    let mut schema_version: Option<u32> = None;
    let mut entries: Option<Vec<BrowserActionLogEntry>> = None;

    if cursor.peek() == Some(b'}') {
        cursor.pos += 1;
    } else {
        loop {
            let key = cursor.parse_string()?;
            cursor.expect_byte(b':')?;
            match key.as_str() {
                "schema_version" => {
                    let raw = cursor.parse_u64()?;
                    let version = u32::try_from(raw).map_err(|_| {
                        ActionLogError::InvalidJson(format!(
                            "schema_version `{raw}` exceeds u32 range"
                        ))
                    })?;
                    schema_version = Some(version);
                }
                "entries" => {
                    cursor.expect_byte(b'[')?;
                    cursor.skip_ws();
                    let mut parsed = Vec::new();
                    if cursor.peek() == Some(b']') {
                        cursor.pos += 1;
                    } else {
                        loop {
                            if parsed.len() >= max_entries {
                                return Err(ActionLogError::ImportLimitExceeded { max_entries });
                            }
                            parsed.push(parse_entry_object(&mut cursor)?);
                            cursor.skip_ws();
                            match cursor.peek() {
                                Some(b',') => cursor.pos += 1,
                                Some(b']') => {
                                    cursor.pos += 1;
                                    break;
                                }
                                _ => {
                                    return Err(ActionLogError::InvalidJson(format!(
                                        "expected ',' or ']' in entries array at byte {}",
                                        cursor.pos
                                    )));
                                }
                            }
                        }
                    }
                    entries = Some(parsed);
                }
                _ => cursor.skip_value(1)?,
            }

            cursor.skip_ws();
            match cursor.peek() {
                Some(b',') => cursor.pos += 1,
                Some(b'}') => {
                    cursor.pos += 1;
                    break;
                }
                _ => {
                    return Err(ActionLogError::InvalidJson(format!(
                        "expected ',' or '}}' in bundle object at byte {}",
                        cursor.pos
                    )));
                }
            }
        }
    }

    cursor.expect_eof()?;

    let found_version = schema_version.ok_or_else(|| {
        ActionLogError::InvalidJson("missing required `schema_version` field".to_owned())
    })?;
    if found_version != ACTION_LOG_SCHEMA_VERSION {
        return Err(ActionLogError::UnsupportedSchemaVersion {
            found: found_version,
            supported: ACTION_LOG_SCHEMA_VERSION,
        });
    }

    entries
        .ok_or_else(|| ActionLogError::InvalidJson("missing required `entries` field".to_owned()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_file_path(suffix: &str) -> std::path::PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        std::env::temp_dir().join(format!(
            "rust_browser_action_log_{}_{}_{suffix}",
            std::process::id(),
            nanos
        ))
    }

    #[test]
    fn actor_segments_expose_labels_and_parse_round_trip() {
        assert_eq!(ActionActorSegment::Human.label(), "Human");
        assert_eq!(ActionActorSegment::AiAgent.label(), "AI Agent");
        assert_eq!(ActionActorSegment::NonAgenticLlm.label(), "Non-Agentic LLM");
        assert_eq!(format!("{}", ActionActorSegment::AiAgent), "AI Agent");

        for segment in ActionActorSegment::ALL {
            assert_eq!(
                ActionActorSegment::parse_str(segment.as_str()),
                Some(segment)
            );
            assert_eq!(
                ActionActorSegment::parse_str(segment.label()),
                Some(segment)
            );
        }
        assert_eq!(ActionActorSegment::parse_str("unknown"), None);
    }

    #[test]
    fn redacts_api_keys_oauth_secrets_cookies_jwts_and_auth_query_params() {
        let raw = "GET https://alice:s3cr3t@api.example/cb?access_token=at_123&oauth_secret=os_456&x-api-key=k_789&page=2 \
                   Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0In0.sigValue99 \
                   Cookie: sid=cookie_val_999; theme=dark \
                   sk-proj-abc123456789 ghp_abcdef1234567890";

        let safe = redact_action_log_text(raw);
        for secret in [
            "s3cr3t",
            "at_123",
            "os_456",
            "k_789",
            "eyJhbGciOiJIUzI1NiJ9",
            "sigValue99",
            "cookie_val_999",
            "sk-proj-abc123456789",
            "ghp_abcdef1234567890",
        ] {
            assert!(
                !safe.contains(secret),
                "secret `{secret}` leaked in `{safe}`"
            );
        }
        assert!(safe.contains("page=2"));
        assert!(safe.contains("[REDACTED]"));
    }

    #[test]
    fn debug_representation_is_redacted_and_bounded() {
        let mut entry = BrowserActionLogEntry::new(
            ActionActorSegment::AiAgent,
            "fetch",
            "initial",
            ActionSeverity::Info,
            ActionOutcome::Succeeded,
        );
        entry.summary = format!("oauth_token=late_leak {}", "x".repeat(300));
        entry.target = Some("https://bob:pw123@example.com/private".to_owned());

        let dbg = format!("{entry:?}");
        assert!(!dbg.contains("late_leak"));
        assert!(!dbg.contains("pw123"));
        assert!(dbg.contains("[REDACTED]"));
        assert!(dbg.contains("..."));
    }

    #[test]
    fn store_enforces_ring_buffer_capacity_and_monotonic_ids() {
        let store = BrowserActionLogStore::with_capacity(3);
        assert_eq!(store.capacity(), 3);
        assert!(store.is_empty());

        for idx in 1..=5u64 {
            let recorded = store.record(
                BrowserActionLogEntry::new(
                    ActionActorSegment::Human,
                    "navigate",
                    format!("step-{idx}"),
                    ActionSeverity::Info,
                    ActionOutcome::Succeeded,
                )
                .with_timestamp_ms(idx * 1_000),
            );
            assert_eq!(recorded.entry_id, idx);
        }

        let snap = store.snapshot();
        assert_eq!(snap.len(), 3);
        assert_eq!(snap[0].entry_id, 3);
        assert_eq!(snap[1].entry_id, 4);
        assert_eq!(snap[2].entry_id, 5);
        assert!(store.get(2).is_none());
        assert_eq!(store.get(4).map(|e| e.summary), Some("step-4".to_owned()));
    }

    #[test]
    fn zero_capacity_store_does_not_panic() {
        let store = BrowserActionLogStore::with_capacity(0);
        let entry = store.record(BrowserActionLogEntry::new(
            ActionActorSegment::NonAgenticLlm,
            "summarize",
            "summary",
            ActionSeverity::Info,
            ActionOutcome::Succeeded,
        ));
        assert_eq!(entry.entry_id, 1);
        assert!(store.is_empty());
    }

    #[test]
    fn filtering_and_pagination_cover_all_dimensions() {
        let store = BrowserActionLogStore::new();
        store.record(
            BrowserActionLogEntry::new(
                ActionActorSegment::Human,
                "navigate",
                "Opened dashboard",
                ActionSeverity::Info,
                ActionOutcome::Succeeded,
            )
            .with_timestamp_ms(1_000)
            .with_actor_id("user-1")
            .with_session_id("sess-a")
            .with_tab_id(10)
            .with_tag("nav"),
        );
        store.record(
            BrowserActionLogEntry::new(
                ActionActorSegment::AiAgent,
                "click",
                "Clicked checkout button",
                ActionSeverity::Blocked,
                ActionOutcome::DeniedByPolicy,
            )
            .with_timestamp_ms(2_000)
            .with_actor_id("agent-7")
            .with_session_id("sess-a")
            .with_tab_id(10)
            .with_target("#checkout")
            .with_trust_level(TrustLevel::UntrustedWebContent)
            .with_tags(["security", "taint"]),
        );
        store.record(
            BrowserActionLogEntry::new(
                ActionActorSegment::NonAgenticLlm,
                "ground",
                "Extracted checkout summary",
                ActionSeverity::Info,
                ActionOutcome::Succeeded,
            )
            .with_timestamp_ms(3_000)
            .with_actor_id("llm-2")
            .with_session_id("sess-b")
            .with_tab_id(20)
            .with_tag("grounding"),
        );

        let agent_blocked = store.query(
            &ActionLogFilter::all()
                .with_segment(ActionActorSegment::AiAgent)
                .with_severity(ActionSeverity::Blocked)
                .with_outcome(ActionOutcome::DeniedByPolicy)
                .with_session_id("sess-a")
                .with_tab_id(10)
                .with_tag("taint")
                .with_text_contains("checkout"),
        );
        assert_eq!(agent_blocked.len(), 1);
        assert_eq!(agent_blocked[0].actor_id.as_deref(), Some("agent-7"));

        let time_window =
            store.query(&ActionLogFilter::all().with_time_range(Some(1_500), Some(3_000)));
        assert_eq!(time_window.len(), 2);

        let paged = store.query(&ActionLogFilter::all().with_offset(1).with_limit(1));
        assert_eq!(paged.len(), 1);
        assert_eq!(paged[0].segment, ActionActorSegment::AiAgent);
        assert_eq!(store.count(&ActionLogFilter::all()), 3);
    }

    #[test]
    fn partial_and_full_deletion_preserve_monotonic_ids() {
        let store = BrowserActionLogStore::new();
        let e1 = store.record(
            BrowserActionLogEntry::new(
                ActionActorSegment::Human,
                "navigate",
                "human nav",
                ActionSeverity::Info,
                ActionOutcome::Succeeded,
            )
            .with_timestamp_ms(1_000)
            .with_session_id("s1"),
        );
        let e2 = store.record(
            BrowserActionLogEntry::new(
                ActionActorSegment::NonAgenticLlm,
                "ground",
                "llm 1",
                ActionSeverity::Info,
                ActionOutcome::Succeeded,
            )
            .with_timestamp_ms(2_000)
            .with_session_id("s1"),
        );
        let _e3 = store.record(
            BrowserActionLogEntry::new(
                ActionActorSegment::NonAgenticLlm,
                "ground",
                "llm 2",
                ActionSeverity::Warning,
                ActionOutcome::Failed,
            )
            .with_timestamp_ms(3_000)
            .with_session_id("s2"),
        );
        let e4 = store.record(
            BrowserActionLogEntry::new(
                ActionActorSegment::AiAgent,
                "click",
                "agent click",
                ActionSeverity::Info,
                ActionOutcome::Succeeded,
            )
            .with_timestamp_ms(4_000)
            .with_session_id("s2"),
        );

        // Delete by IDs.
        assert_eq!(store.delete_by_ids(&[e1.entry_id, 999]), 1);
        assert_eq!(store.len(), 3);

        // Delete by filter (all NonAgenticLlm entries).
        let deleted_llm = store.delete_by_filter(
            &ActionLogFilter::all().with_segment(ActionActorSegment::NonAgenticLlm),
        );
        assert_eq!(deleted_llm, 2);
        assert_eq!(store.len(), 1);
        assert_eq!(store.snapshot()[0].entry_id, e4.entry_id);
        assert!(store.get(e2.entry_id).is_none());

        // Full deletion.
        assert_eq!(store.clear_all(), 1);
        assert!(store.is_empty());

        // Monotonic ID continues after clear_all.
        let next = store.record(BrowserActionLogEntry::new(
            ActionActorSegment::Human,
            "reload",
            "reloaded",
            ActionSeverity::Info,
            ActionOutcome::Succeeded,
        ));
        assert_eq!(next.entry_id, 5);
    }

    #[test]
    fn analyzer_detects_failure_loops_high_error_rates_policy_denials_and_rollbacks() {
        let store = BrowserActionLogStore::new();

        // 3 repeated failures on AI Agent within 5s -> RepeatedFailureLoop + HighSegmentErrorRate.
        for offset in [1_000u64, 2_500, 4_000] {
            store.record(
                BrowserActionLogEntry::new(
                    ActionActorSegment::AiAgent,
                    "click",
                    "Element not interactable",
                    ActionSeverity::Error,
                    ActionOutcome::Failed,
                )
                .with_timestamp_ms(offset)
                .with_target("#pay-btn")
                .with_error_code("ERR_NOT_INTERACTABLE"),
            );
        }

        // Security policy denial with taint provenance.
        store.record(
            BrowserActionLogEntry::new(
                ActionActorSegment::AiAgent,
                "submit_form",
                "Blocked by taint firewall",
                ActionSeverity::Blocked,
                ActionOutcome::DeniedByPolicy,
            )
            .with_timestamp_ms(5_000)
            .with_error_code("TAINT_DENIED")
            .with_trust_level(TrustLevel::UntrustedWebContent),
        );

        // Rollback cluster (2 rollbacks within 3s).
        store.record(
            BrowserActionLogEntry::new(
                ActionActorSegment::NonAgenticLlm,
                "autofill",
                "Reverted stale autofill",
                ActionSeverity::Warning,
                ActionOutcome::RolledBack,
            )
            .with_timestamp_ms(6_000)
            .with_error_code("ERR_STALE_DOM"),
        );
        store.record(
            BrowserActionLogEntry::new(
                ActionActorSegment::NonAgenticLlm,
                "autofill",
                "Reverted second stale autofill",
                ActionSeverity::Warning,
                ActionOutcome::RolledBack,
            )
            .with_timestamp_ms(8_000)
            .with_error_code("ERR_STALE_DOM"),
        );

        // Healthy human actions.
        store.record(
            BrowserActionLogEntry::new(
                ActionActorSegment::Human,
                "navigate",
                "Visited docs",
                ActionSeverity::Info,
                ActionOutcome::Succeeded,
            )
            .with_timestamp_ms(9_000),
        );

        let analyzer = ActionLogAnalyzer::new();
        let report = analyzer.analyze_store(&store, &ActionLogFilter::all());

        assert_eq!(report.total_entries_analyzed, 7);
        assert_eq!(report.policy_denial_count, 1);
        assert_eq!(report.rollback_count, 2);
        assert_eq!(report.top_error_codes[0].error_code, "ERR_NOT_INTERACTABLE");
        assert_eq!(report.top_error_codes[0].count, 3);

        assert!(
            report
                .findings
                .iter()
                .any(|f| f.kind == ActionLogFindingKind::RepeatedFailureLoop)
        );
        assert!(report.findings.iter().any(|f| {
            f.kind == ActionLogFindingKind::HighSegmentErrorRate
                && f.segment == Some(ActionActorSegment::AiAgent)
        }));
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.kind == ActionLogFindingKind::SecurityPolicyDenial)
        );
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.kind == ActionLogFindingKind::RollbackCluster)
        );

        let summary = report.to_human_summary();
        assert!(summary.contains("AI Agent"));
        assert!(summary.contains("Repeated failure loop"));
    }

    #[test]
    fn json_and_ndjson_round_trip_with_append_replace_and_re_redaction() {
        let source = BrowserActionLogStore::new();
        source.record(
            BrowserActionLogEntry::new(
                ActionActorSegment::AiAgent,
                "navigate",
                "Line1\nLine2 \"quoted\" token=super_secret_1",
                ActionSeverity::Info,
                ActionOutcome::Succeeded,
            )
            .with_timestamp_ms(12_345)
            .with_actor_id("agent-alpha")
            .with_session_id("sess-1")
            .with_tab_id(42)
            .with_target("https://user:pw@example.com/path?api_key=raw_key&ok=1")
            .with_tags(["nav", "unicode-\u{2713}"]),
        );
        source.record(
            BrowserActionLogEntry::new(
                ActionActorSegment::Human,
                "click",
                "Clicked save",
                ActionSeverity::Info,
                ActionOutcome::Succeeded,
            )
            .with_timestamp_ms(12_500),
        );

        let json = source
            .export_json(&ActionLogFilter::all())
            .expect("JSON export succeeds");
        assert!(json.contains("\"schema_version\":1"));
        assert!(!json.contains("super_secret_1"));
        assert!(!json.contains("raw_key"));
        assert!(!json.contains("user:pw@"));

        let dest = BrowserActionLogStore::new();
        let first_import = dest
            .import_json(&json, ImportMode::Replace)
            .expect("JSON import succeeds");
        assert_eq!(first_import.imported_count, 2);
        assert_eq!(first_import.replaced_count, 0);
        assert_eq!(dest.len(), 2);

        let snap = dest.snapshot();
        assert_eq!(snap[0].actor_id.as_deref(), Some("agent-alpha"));
        assert_eq!(snap[0].tab_id, Some(42));
        assert!(snap[0].summary.contains("Line1\nLine2 \"quoted\""));
        assert_eq!(snap[0].tags, vec!["nav", "unicode-\u{2713}"]);

        // Export NDJSON and import in Append mode.
        let ndjson = dest
            .export_ndjson(&ActionLogFilter::all())
            .expect("NDJSON export succeeds");
        assert_eq!(ndjson.lines().count(), 2);

        let append_report = dest
            .import_ndjson(&ndjson, ImportMode::Append)
            .expect("NDJSON append succeeds");
        assert_eq!(append_report.imported_count, 2);
        assert_eq!(dest.len(), 4);

        // Import raw untrusted JSON containing unredacted secrets -> must be re-redacted.
        let untrusted_json = r#"{"schema_version":1,"entries":[{"entry_id":99,"timestamp_ms":500,"segment":"non_agentic_llm","actor_id":"llm-1","session_id":null,"tab_id":null,"action_kind":"prompt","target":"https://example.com?oauth_token=leak_me_now","summary":"Authorization: Bearer secret_jwt_token sk-live12345678","severity":"info","outcome":"succeeded","error_code":null,"taint_label":null,"tags":["password=rawpw"]}]}"#;
        let replace_report = dest
            .import_json(untrusted_json, ImportMode::Replace)
            .expect("untrusted JSON import succeeds");
        assert_eq!(replace_report.imported_count, 1);
        assert_eq!(replace_report.replaced_count, 4);

        let imported = &dest.snapshot()[0];
        assert!(!imported.summary.contains("secret_jwt_token"));
        assert!(!imported.summary.contains("sk-live12345678"));
        assert!(
            !imported
                .target
                .as_deref()
                .unwrap_or_default()
                .contains("leak_me_now")
        );
        assert!(!imported.tags[0].contains("rawpw"));
    }

    #[test]
    fn import_enforces_schema_version_and_entry_cap() {
        let store = BrowserActionLogStore::new();
        let bad_schema = r#"{"schema_version":99,"entries":[]}"#;
        assert_eq!(
            store.import_json(bad_schema, ImportMode::Append),
            Err(ActionLogError::UnsupportedSchemaVersion {
                found: 99,
                supported: ACTION_LOG_SCHEMA_VERSION,
            })
        );

        let two_lines = format!(
            "{}\n{}",
            BrowserActionLogEntry::new(
                ActionActorSegment::Human,
                "a",
                "one",
                ActionSeverity::Info,
                ActionOutcome::Succeeded
            )
            .to_json_line(),
            BrowserActionLogEntry::new(
                ActionActorSegment::Human,
                "b",
                "two",
                ActionSeverity::Info,
                ActionOutcome::Succeeded
            )
            .to_json_line()
        );
        assert_eq!(
            store.import_ndjson_with_cap(&two_lines, ImportMode::Append, 1),
            Err(ActionLogError::ImportLimitExceeded { max_entries: 1 })
        );
    }

    #[test]
    fn file_export_and_bounded_import_work_and_reject_oversized_files() {
        let store = BrowserActionLogStore::new();
        store.record(
            BrowserActionLogEntry::new(
                ActionActorSegment::AiAgent,
                "navigate",
                "Loaded https://example.com?token=secret_file_tok",
                ActionSeverity::Info,
                ActionOutcome::Succeeded,
            )
            .with_timestamp_ms(77_777),
        );

        let json_path = temp_file_path("bundle.json");
        let ndjson_path = temp_file_path("stream.ndjson");

        let written_json = store
            .export_to_file(
                &json_path,
                ActionLogFileFormat::Json,
                &ActionLogFilter::all(),
            )
            .expect("export json file succeeds");
        assert!(written_json > 0);

        let written_ndjson = store
            .export_to_file(
                &ndjson_path,
                ActionLogFileFormat::Ndjson,
                &ActionLogFilter::all(),
            )
            .expect("export ndjson file succeeds");
        assert!(written_ndjson > 0);

        // Oversized file rejection (cap smaller than file size).
        let dest = BrowserActionLogStore::new();
        assert_eq!(
            dest.import_from_file_with_limits(
                &json_path,
                ActionLogFileFormat::Json,
                ImportMode::Replace,
                16,
                100,
            ),
            Err(ActionLogError::FileTooLarge { max_bytes: 16 })
        );

        // Normal bounded file imports succeed.
        let r1 = dest
            .import_from_file(&json_path, ActionLogFileFormat::Json, ImportMode::Replace)
            .expect("import json file succeeds");
        assert_eq!(r1.imported_count, 1);

        let r2 = dest
            .import_from_file(
                &ndjson_path,
                ActionLogFileFormat::Ndjson,
                ImportMode::Append,
            )
            .expect("import ndjson file succeeds");
        assert_eq!(r2.imported_count, 1);
        assert_eq!(dest.len(), 2);
        assert!(!dest.snapshot()[0].summary.contains("secret_file_tok"));

        let _ = std::fs::remove_file(&json_path);
        let _ = std::fs::remove_file(&ndjson_path);
    }

    #[test]
    fn store_is_thread_safe_under_concurrent_writes_and_reads() {
        let store = BrowserActionLogStore::with_capacity(64);
        std::thread::scope(|scope| {
            for worker in 0..4u64 {
                let store_ref = &store;
                scope.spawn(move || {
                    for step in 0..10u64 {
                        store_ref.record(
                            BrowserActionLogEntry::new(
                                ActionActorSegment::AiAgent,
                                "click",
                                format!("worker-{worker}-step-{step}"),
                                ActionSeverity::Info,
                                ActionOutcome::Succeeded,
                            )
                            .with_tab_id(worker),
                        );
                        let _ = store_ref.query(&ActionLogFilter::all().with_tab_id(worker));
                    }
                });
            }
        });
        assert_eq!(store.len(), 40);
    }

    #[test]
    fn json_parser_handles_surrogate_pairs_unknown_fields_and_rejects_excessive_depth() {
        let store = BrowserActionLogStore::new();
        let payload = r#"{"schema_version":1,"future_meta":{"nested":[1,true,null]},"entries":[{"entry_id":1,"timestamp_ms":10,"segment":"human","action_kind":"note","summary":"Rocket \uD83D\uDE80 launched","severity":"info","outcome":"succeeded","unknown_extra":{"a":1},"tags":[]}]}"#;
        let report = store
            .import_json(payload, ImportMode::Replace)
            .expect("forward-compatible JSON with surrogate pair should parse");
        assert_eq!(report.imported_count, 1);
        assert_eq!(store.snapshot()[0].summary, "Rocket \u{1F680} launched");

        // Deeply nested unknown field exceeds MAX_JSON_NESTING_DEPTH.
        let deep_open = "[".repeat(MAX_JSON_NESTING_DEPTH + 4);
        let deep_close = "]".repeat(MAX_JSON_NESTING_DEPTH + 4);
        let deep_payload =
            format!(r#"{{"schema_version":1,"deep":{deep_open}1{deep_close},"entries":[]}}"#);
        assert!(matches!(
            store.import_json(&deep_payload, ImportMode::Append),
            Err(ActionLogError::InvalidJson(_))
        ));
    }

    #[test]
    fn analyzer_clean_baseline_and_out_of_order_window_detection() {
        let analyzer = ActionLogAnalyzer::new();
        let clean = vec![
            BrowserActionLogEntry::new(
                ActionActorSegment::Human,
                "navigate",
                "ok",
                ActionSeverity::Info,
                ActionOutcome::Succeeded,
            )
            .with_timestamp_ms(1_000),
            BrowserActionLogEntry::new(
                ActionActorSegment::AiAgent,
                "extract",
                "ok",
                ActionSeverity::Info,
                ActionOutcome::Succeeded,
            )
            .with_timestamp_ms(2_000),
        ];
        let clean_report = analyzer.analyze(&clean);
        assert!(clean_report.findings.is_empty());
        assert_eq!(clean_report.policy_denial_count, 0);
        assert_eq!(clean_report.rollback_count, 0);

        // Out-of-order failures within 60s window still trigger RepeatedFailureLoop.
        let out_of_order = vec![
            BrowserActionLogEntry::new(
                ActionActorSegment::AiAgent,
                "fill",
                "fail 3",
                ActionSeverity::Error,
                ActionOutcome::Failed,
            )
            .with_timestamp_ms(5_000)
            .with_target("#email"),
            BrowserActionLogEntry::new(
                ActionActorSegment::AiAgent,
                "fill",
                "fail 1",
                ActionSeverity::Error,
                ActionOutcome::Failed,
            )
            .with_timestamp_ms(1_000)
            .with_target("#email"),
            BrowserActionLogEntry::new(
                ActionActorSegment::AiAgent,
                "fill",
                "fail 2",
                ActionSeverity::Error,
                ActionOutcome::Failed,
            )
            .with_timestamp_ms(3_000)
            .with_target("#email"),
        ];
        let report = analyzer.analyze(&out_of_order);
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.kind == ActionLogFindingKind::RepeatedFailureLoop)
        );
    }

    #[test]
    fn delete_by_filter_supports_timestamp_and_tab_pruning() {
        let store = BrowserActionLogStore::new();
        for (ts, tab) in [(1_000u64, 1u64), (2_000, 1), (5_000, 2), (6_000, 2)] {
            store.record(
                BrowserActionLogEntry::new(
                    ActionActorSegment::Human,
                    "navigate",
                    format!("ts-{ts}"),
                    ActionSeverity::Info,
                    ActionOutcome::Succeeded,
                )
                .with_timestamp_ms(ts)
                .with_tab_id(tab),
            );
        }

        // Delete entries before or at timestamp 2_000.
        let removed_old =
            store.delete_by_filter(&ActionLogFilter::all().with_time_range(None, Some(2_000)));
        assert_eq!(removed_old, 2);
        assert_eq!(store.len(), 2);

        // Delete remaining entries for tab 2.
        let removed_tab = store.delete_by_filter(&ActionLogFilter::all().with_tab_id(2));
        assert_eq!(removed_tab, 2);
        assert!(store.is_empty());
    }
}
