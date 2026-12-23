use std::collections::{BTreeSet, HashSet};

use browser_core::{
    ActionLogAnalysisReport, ActionLogAnalyzer, ActionLogFileFormat, ActionLogFinding,
    ActionOutcome, ActionSeverity, BrowserActionLogEntry, default_ui_language,
};
use serde::{Deserialize, Serialize};

/// Toolkit-agnostic view model for the segmented Action Log viewer and export/import panel.
///
/// Displays [`BrowserActionLogEntry`] items segmented across
/// [`browser_core::ActionActorSegment::Human`], [`browser_core::ActionActorSegment::AiAgent`],
/// and [`browser_core::ActionActorSegment::NonAgenticLlm`], runs deterministic
/// [`ActionLogAnalyzer`] error analysis, and builds typed deletion/export/import commands.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActionLogViewerModel {
    /// Synchronized action log entries retained for viewing.
    pub entries: Vec<BrowserActionLogEntry>,
    /// Whether [`browser_core::ActionActorSegment::Human`] entries are visible.
    pub show_human: bool,
    /// Whether [`browser_core::ActionActorSegment::AiAgent`] entries are visible.
    pub show_ai_agent: bool,
    /// Whether [`browser_core::ActionActorSegment::NonAgenticLlm`] entries are visible.
    pub show_non_agentic_llm: bool,
    /// Optional severity filter (empty matches all severities).
    #[serde(default)]
    pub severity_filter: Vec<ActionSeverity>,
    /// Optional outcome filter (empty matches all outcomes).
    #[serde(default)]
    pub outcome_filter: Vec<ActionOutcome>,
    /// Optional case-insensitive text search query.
    #[serde(default)]
    pub search_query: String,
    /// Entry IDs currently selected by the user for partial deletion.
    #[serde(default)]
    pub selected_entry_ids: BTreeSet<u64>,
    /// Latest deterministic error-analysis report computed over [`Self::entries`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub analysis_report: Option<ActionLogAnalysisReport>,
    /// Most recent redacted export payload produced by [`super::ActionLogCommand::Export`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_export_payload: Option<String>,
    /// Serialization format of [`Self::last_export_payload`], if an export has completed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_export_format: Option<ActionLogFileFormat>,
    /// Concise status or redacted error message from the most recent export or disk save action.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_export_status: Option<String>,
    /// BCP 47 language tag for assistive technologies (WCAG 2.2 SC 3.1.1).
    #[serde(default = "browser_core::default_ui_language")]
    pub lang: String,
    /// Monotonic store revision reflected by [`Self::entries`].
    #[serde(default)]
    synced_revision: u64,
    /// Monotonic revision incremented whenever [`Self::last_export_payload`] or
    /// [`Self::last_export_format`] changes.
    #[serde(default)]
    pub(super) export_revision: u64,
}

impl Default for ActionLogViewerModel {
    fn default() -> Self {
        Self {
            entries: Vec::new(),
            show_human: true,
            show_ai_agent: true,
            show_non_agentic_llm: true,
            severity_filter: Vec::new(),
            outcome_filter: Vec::new(),
            search_query: String::new(),
            selected_entry_ids: BTreeSet::new(),
            analysis_report: None,
            last_export_payload: None,
            last_export_format: None,
            last_export_status: None,
            lang: default_ui_language(),
            synced_revision: 0,
            export_revision: 0,
        }
    }
}

impl ActionLogViewerModel {
    /// Returns the store revision currently reflected by [`Self::entries`].
    #[must_use]
    pub const fn synced_revision(&self) -> u64 {
        self.synced_revision
    }

    /// Replaces the displayed entries and immediately refreshes [`Self::analysis_report`].
    pub fn sync_entries(&mut self, entries: Vec<BrowserActionLogEntry>) {
        self.entries = entries;
        if !self.selected_entry_ids.is_empty() {
            let retained_ids: HashSet<u64> =
                self.entries.iter().map(|entry| entry.entry_id).collect();
            self.selected_entry_ids
                .retain(|id| retained_ids.contains(id));
        }
        self.analysis_report = Some(ActionLogAnalyzer::new().analyze(&self.entries));
    }

    /// Replaces the displayed entries and refreshes [`Self::analysis_report`] when `revision`
    /// differs from [`Self::synced_revision`] or no analysis report has been computed yet.
    pub fn sync_entries_with_revision(
        &mut self,
        revision: u64,
        entries: Vec<BrowserActionLogEntry>,
    ) {
        if revision == self.synced_revision && self.analysis_report.is_some() {
            return;
        }
        self.synced_revision = revision;
        self.sync_entries(entries);
    }

    /// Returns the diagnostic findings from the latest [`Self::analysis_report`].
    #[must_use]
    pub fn findings(&self) -> &[ActionLogFinding] {
        self.analysis_report
            .as_ref()
            .map_or(&[], |report| report.findings.as_slice())
    }

    /// Formats a concise error-analysis summary badge suitable for display in the viewer header.
    #[must_use]
    pub fn error_analysis_badge(&self) -> String {
        let Some(report) = &self.analysis_report else {
            return "No analysis yet".to_owned();
        };
        let finding_count = report.findings.len();
        if finding_count == 0 {
            format!("Healthy ({} entries)", report.total_entries_analyzed)
        } else {
            format!(
                "{finding_count} finding(s): {} denial(s), {} rollback(s)",
                report.policy_denial_count, report.rollback_count
            )
        }
    }
}
