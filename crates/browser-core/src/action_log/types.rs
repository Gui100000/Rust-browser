use std::borrow::Cow;
use std::fmt;

use serde::{Deserialize, Serialize};
use thiserror::Error;

use super::serialization::push_entry_json;
use crate::audit::{MAX_DEBUG_SUMMARY_CHARS, current_utc_timestamp_ms, redact_sensitive_text_cow};
use crate::taint::TrustLevel;

/// Current schema version for JSON export/import bundles.
pub const ACTION_LOG_SCHEMA_VERSION: u32 = 1;

/// Default maximum number of entries retained by [`super::BrowserActionLogStore`].
pub const DEFAULT_ACTION_LOG_CAPACITY: usize = 4_096;

/// Default maximum number of entries accepted during a single JSON or NDJSON import.
pub const DEFAULT_MAX_IMPORT_ENTRIES: usize = 10_000;

/// Default maximum file size in bytes read by [`super::BrowserActionLogStore::import_from_file`].
pub const DEFAULT_MAX_IMPORT_FILE_BYTES: u64 = 16 * 1024 * 1024;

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
/// URL userinfo, and auth query parameters from action log strings without allocating when
/// the input contains no secrets.
///
/// Returns [`Cow::Borrowed`] when `input` requires no redaction, and [`Cow::Owned`] when
/// one or more sensitive values were scrubbed.
///
/// # Examples
///
/// ```
/// use std::borrow::Cow;
/// use browser_core::action_log::redact_action_log_text_cow;
///
/// assert!(matches!(
///     redact_action_log_text_cow("https://example.com/docs?page=2"),
///     Cow::Borrowed("https://example.com/docs?page=2")
/// ));
/// let safe = redact_action_log_text_cow("api key sk-secret99999999");
/// assert!(matches!(safe, Cow::Owned(_)));
/// assert!(!safe.contains("sk-secret99999999"));
/// assert!(safe.contains("[REDACTED]"));
/// ```
#[must_use]
pub fn redact_action_log_text_cow(input: &str) -> Cow<'_, str> {
    let step1 = redact_sensitive_text_cow(input);
    let step2 = match step1 {
        Cow::Borrowed(s) => redact_extra_sensitive_assignments_cow(s),
        Cow::Owned(owned) => match redact_extra_sensitive_assignments_cow(&owned) {
            Cow::Borrowed(_) => Cow::Owned(owned),
            Cow::Owned(updated) => Cow::Owned(updated),
        },
    };
    match step2 {
        Cow::Borrowed(s) => redact_known_secret_prefixes_cow(s),
        Cow::Owned(owned) => match redact_known_secret_prefixes_cow(&owned) {
            Cow::Borrowed(_) => Cow::Owned(owned),
            Cow::Owned(updated) => Cow::Owned(updated),
        },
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
    redact_action_log_text_cow(input).into_owned()
}

fn redact_extra_sensitive_assignments_cow(input: &str) -> Cow<'_, str> {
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
    let mut output: Option<String> = None;
    let mut copied_up_to = 0;
    let mut i = 0;

    while i < bytes.len() {
        let rest = &input[i..];
        let at_word_boundary = i == 0 || !is_key_char(bytes[i - 1]);

        if at_word_boundary
            && let Some((prefix_len, value_end)) = match_extra_key_value(rest, EXTRA_SENSITIVE_KEYS)
        {
            let out = output.get_or_insert_with(|| String::with_capacity(input.len()));
            out.push_str(&input[copied_up_to..i + prefix_len]);
            out.push_str(REDACTED_MARKER);
            i += value_end;
            copied_up_to = i;
            continue;
        }

        let ch = rest.chars().next().unwrap_or('\0');
        i += ch.len_utf8();
    }

    match output {
        None => Cow::Borrowed(input),
        Some(mut out) => {
            out.push_str(&input[copied_up_to..]);
            Cow::Owned(out)
        }
    }
}

fn redact_known_secret_prefixes_cow(input: &str) -> Cow<'_, str> {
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
    let mut output: Option<String> = None;
    let mut copied_up_to = 0;
    let mut i = 0;

    while i < bytes.len() {
        let rest = &input[i..];
        let at_boundary = i == 0 || !is_token_body_char(bytes[i - 1]);

        if at_boundary {
            if let Some(token_len) = match_jwt_token(rest) {
                let out = output.get_or_insert_with(|| String::with_capacity(input.len()));
                out.push_str(&input[copied_up_to..i]);
                out.push_str(REDACTED_MARKER);
                i += token_len;
                copied_up_to = i;
                continue;
            }
            if let Some(token_len) = match_prefixed_secret(rest, SECRET_PREFIXES) {
                let out = output.get_or_insert_with(|| String::with_capacity(input.len()));
                out.push_str(&input[copied_up_to..i]);
                out.push_str(REDACTED_MARKER);
                i += token_len;
                copied_up_to = i;
                continue;
            }
        }

        let ch = rest.chars().next().unwrap_or('\0');
        i += ch.len_utf8();
    }

    match output {
        None => Cow::Borrowed(input),
        Some(mut out) => {
            out.push_str(&input[copied_up_to..]);
            Cow::Owned(out)
        }
    }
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
    /// Monotonic identifier assigned by [`super::BrowserActionLogStore`].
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
    /// [`super::BrowserActionLogStore`].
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
/// all values. When used with [`super::BrowserActionLogStore::delete_by_filter`], pagination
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
                .any(|field| contains_ascii_case_insensitive(field, needle));
            if !in_fields
                && !entry
                    .tags
                    .iter()
                    .any(|tag| contains_ascii_case_insensitive(tag, needle))
            {
                return false;
            }
        }
        true
    }
}

fn contains_ascii_case_insensitive(haystack: &str, needle: &str) -> bool {
    let needle_bytes = needle.as_bytes();
    if needle_bytes.is_empty() {
        return true;
    }
    let haystack_bytes = haystack.as_bytes();
    if needle_bytes.len() > haystack_bytes.len() {
        return false;
    }
    haystack_bytes
        .windows(needle_bytes.len())
        .any(|window| window.eq_ignore_ascii_case(needle_bytes))
}
