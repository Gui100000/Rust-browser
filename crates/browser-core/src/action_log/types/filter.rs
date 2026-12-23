use serde::{Deserialize, Serialize};

use super::entry::BrowserActionLogEntry;
use super::enums::{ActionActorSegment, ActionOutcome, ActionSeverity};

/// Filter and pagination specification for querying, exporting, or deleting action logs.
///
/// Empty collection filters (`segments`, `severities`, `outcomes`, `required_tags`) match
/// all values. When used with [`crate::action_log::BrowserActionLogStore::delete_by_filter`],
/// pagination fields (`offset`, `limit`) are ignored so all matching entries are deleted.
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
