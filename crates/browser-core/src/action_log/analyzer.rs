use std::collections::BTreeMap;
use std::fmt;

use serde::{Deserialize, Serialize};

use super::store::BrowserActionLogStore;
use super::types::{
    ActionActorSegment, ActionLogFilter, ActionOutcome, ActionSeverity, BrowserActionLogEntry,
};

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
