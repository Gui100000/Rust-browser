use std::fmt;

use serde::{Deserialize, Serialize};

use super::enums::{ActionActorSegment, ActionOutcome, ActionSeverity};
use super::redaction::redact_action_log_text;
use crate::action_log::serialization::push_entry_json;
use crate::audit::{MAX_DEBUG_SUMMARY_CHARS, current_utc_timestamp_ms};
use crate::taint::TrustLevel;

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
    /// Monotonic identifier assigned by [`crate::action_log::BrowserActionLogStore`].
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
    /// [`crate::action_log::BrowserActionLogStore`].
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
