//! Segmented Action Log viewer, error-analysis badge, and JSON/NDJSON export/import UI models.

use browser_core::{
    ActionActorSegment, ActionLogAnalysisReport, ActionLogAnalyzer, ActionLogFileFormat,
    ActionLogFilter, ActionLogFinding, ActionOutcome, ActionSeverity, BrowserActionLogEntry,
    ImportMode, default_ui_language,
};
use serde::{Deserialize, Serialize};

/// Typed commands emitted by [`ActionLogViewerModel`] for partial/full deletion and export/import.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "command", rename_all = "snake_case")]
pub enum ActionLogCommand {
    /// Deletes a specific subset of entries by their `entry_id` values.
    DeleteEntries {
        /// Identifiers of entries to remove from the user-facing action log store.
        entry_ids: Vec<u64>,
    },
    /// Deletes all entries matching the active [`ActionLogFilter`].
    DeleteByFilter {
        /// Filter specifying which entries to remove.
        filter: ActionLogFilter,
    },
    /// Clears all user-facing entries in the action log store.
    ClearAll,
    /// Exports filtered entries in the requested [`ActionLogFileFormat`] (`Json` or `Ndjson`).
    Export {
        /// Target serialization format.
        format: ActionLogFileFormat,
        /// Active filter applied to the export.
        filter: ActionLogFilter,
    },
    /// Imports entries from a JSON or NDJSON payload using the requested [`ImportMode`].
    Import {
        /// Source serialization format.
        format: ActionLogFileFormat,
        /// Serialized JSON or NDJSON payload.
        payload: String,
        /// Whether to append to or replace existing entries.
        mode: ImportMode,
    },
}

/// Toolkit-agnostic view model for the segmented Action Log viewer and export/import panel.
///
/// Displays [`BrowserActionLogEntry`] items segmented across [`ActionActorSegment::Human`],
/// [`ActionActorSegment::AiAgent`], and [`ActionActorSegment::NonAgenticLlm`], runs
/// deterministic [`ActionLogAnalyzer`] error analysis, and builds typed deletion/export/import
/// commands.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActionLogViewerModel {
    /// Synchronized action log entries retained for viewing.
    pub entries: Vec<BrowserActionLogEntry>,
    /// Whether [`ActionActorSegment::Human`] entries are visible.
    pub show_human: bool,
    /// Whether [`ActionActorSegment::AiAgent`] entries are visible.
    pub show_ai_agent: bool,
    /// Whether [`ActionActorSegment::NonAgenticLlm`] entries are visible.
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
    pub selected_entry_ids: Vec<u64>,
    /// Latest deterministic error-analysis report computed over [`Self::entries`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub analysis_report: Option<ActionLogAnalysisReport>,
    /// Most recent redacted export payload produced by [`ActionLogCommand::Export`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_export_payload: Option<String>,
    /// Serialization format of [`Self::last_export_payload`], if an export has completed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_export_format: Option<ActionLogFileFormat>,
    /// BCP 47 language tag for assistive technologies (WCAG 2.2 SC 3.1.1).
    #[serde(default = "browser_core::default_ui_language")]
    pub lang: String,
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
            selected_entry_ids: Vec::new(),
            analysis_report: None,
            last_export_payload: None,
            last_export_format: None,
            lang: default_ui_language(),
        }
    }
}

impl ActionLogViewerModel {
    /// Replaces the displayed entries and immediately refreshes [`Self::analysis_report`].
    pub fn sync_entries(&mut self, entries: Vec<BrowserActionLogEntry>) {
        self.entries = entries;
        self.selected_entry_ids
            .retain(|id| self.entries.iter().any(|entry| entry.entry_id == *id));
        self.analysis_report = Some(ActionLogAnalyzer::new().analyze(&self.entries));
    }

    /// Toggles visibility for `segment` and returns its new enabled state.
    pub fn toggle_segment(&mut self, segment: ActionActorSegment) -> bool {
        let target = match segment {
            ActionActorSegment::Human => &mut self.show_human,
            ActionActorSegment::AiAgent => &mut self.show_ai_agent,
            ActionActorSegment::NonAgenticLlm => &mut self.show_non_agentic_llm,
        };
        *target = !*target;
        *target
    }

    /// Explicitly sets visibility for `segment`.
    pub fn set_segment_enabled(&mut self, segment: ActionActorSegment, enabled: bool) {
        match segment {
            ActionActorSegment::Human => self.show_human = enabled,
            ActionActorSegment::AiAgent => self.show_ai_agent = enabled,
            ActionActorSegment::NonAgenticLlm => self.show_non_agentic_llm = enabled,
        }
    }

    /// Returns whether `segment` is currently enabled in the viewer filter.
    #[must_use]
    pub const fn is_segment_enabled(&self, segment: ActionActorSegment) -> bool {
        match segment {
            ActionActorSegment::Human => self.show_human,
            ActionActorSegment::AiAgent => self.show_ai_agent,
            ActionActorSegment::NonAgenticLlm => self.show_non_agentic_llm,
        }
    }

    /// Updates the case-insensitive search query.
    pub fn set_search_query(&mut self, query: impl Into<String>) {
        self.search_query = query.into();
    }

    /// Builds an [`ActionLogFilter`] representing the viewer's current segment, severity,
    /// outcome, and text filters.
    #[must_use]
    pub fn active_filter(&self) -> ActionLogFilter {
        let mut filter = ActionLogFilter::all();
        if self.show_human {
            filter = filter.with_segment(ActionActorSegment::Human);
        }
        if self.show_ai_agent {
            filter = filter.with_segment(ActionActorSegment::AiAgent);
        }
        if self.show_non_agentic_llm {
            filter = filter.with_segment(ActionActorSegment::NonAgenticLlm);
        }
        for &severity in &self.severity_filter {
            filter = filter.with_severity(severity);
        }
        for &outcome in &self.outcome_filter {
            filter = filter.with_outcome(outcome);
        }
        let trimmed = self.search_query.trim();
        if !trimmed.is_empty() {
            filter = filter.with_text_contains(trimmed);
        }
        filter
    }

    /// Returns all entries matching the current segment toggles and active filters.
    ///
    /// When all three actor segments are toggled off, returns an empty `Vec`.
    #[must_use]
    pub fn visible_entries(&self) -> Vec<&BrowserActionLogEntry> {
        if !self.show_human && !self.show_ai_agent && !self.show_non_agentic_llm {
            return Vec::new();
        }
        let filter = self.active_filter();
        self.entries
            .iter()
            .filter(|entry| filter.matches(entry))
            .collect()
    }

    /// Returns all currently stored entries belonging to `segment`.
    #[must_use]
    pub fn entries_for_segment(&self, segment: ActionActorSegment) -> Vec<&BrowserActionLogEntry> {
        self.entries
            .iter()
            .filter(|entry| entry.segment == segment)
            .collect()
    }

    /// Returns the total count of entries in `segment`.
    #[must_use]
    pub fn segment_count(&self, segment: ActionActorSegment) -> usize {
        self.entries
            .iter()
            .filter(|entry| entry.segment == segment)
            .count()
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

    /// Toggles selection state for `entry_id` (used for partial deletion).
    pub fn toggle_select_entry(&mut self, entry_id: u64) {
        if let Some(pos) = self
            .selected_entry_ids
            .iter()
            .position(|&id| id == entry_id)
        {
            self.selected_entry_ids.remove(pos);
        } else if self.entries.iter().any(|entry| entry.entry_id == entry_id) {
            self.selected_entry_ids.push(entry_id);
        }
    }

    /// Builds a partial deletion command for [`Self::selected_entry_ids`], returning `None` if no
    /// entries are selected.
    #[must_use]
    pub fn delete_selected_command(&self) -> Option<ActionLogCommand> {
        if self.selected_entry_ids.is_empty() {
            return None;
        }
        Some(ActionLogCommand::DeleteEntries {
            entry_ids: self.selected_entry_ids.clone(),
        })
    }

    /// Builds a partial deletion command targeting all entries matching [`Self::active_filter`].
    #[must_use]
    pub fn delete_filtered_command(&self) -> ActionLogCommand {
        ActionLogCommand::DeleteByFilter {
            filter: self.active_filter(),
        }
    }

    /// Builds a full-clear command for all user-facing action log entries.
    #[must_use]
    pub const fn clear_all_command(&self) -> ActionLogCommand {
        ActionLogCommand::ClearAll
    }

    /// Builds a JSON or NDJSON export command scoped to [`Self::active_filter`].
    #[must_use]
    pub fn export_command(&self, format: ActionLogFileFormat) -> ActionLogCommand {
        ActionLogCommand::Export {
            format,
            filter: self.active_filter(),
        }
    }

    /// Records the latest redacted export payload and format in the viewer model.
    pub fn record_export(&mut self, format: ActionLogFileFormat, payload: impl Into<String>) {
        self.last_export_format = Some(format);
        self.last_export_payload = Some(payload.into());
    }

    /// Clears any retained export payload preview from the viewer model.
    pub fn clear_last_export(&mut self) {
        self.last_export_format = None;
        self.last_export_payload = None;
    }

    /// Builds a JSON or NDJSON import command with the given `payload` and [`ImportMode`].
    #[must_use]
    pub fn import_command(
        &self,
        format: ActionLogFileFormat,
        payload: impl Into<String>,
        mode: ImportMode,
    ) -> ActionLogCommand {
        ActionLogCommand::Import {
            format,
            payload: payload.into(),
            mode,
        }
    }
}

#[cfg(test)]
mod tests {
    use browser_core::BrowserActionLogStore;

    use super::*;

    #[test]
    fn action_log_viewer_segments_filters_analyzes_and_builds_commands() {
        let store = BrowserActionLogStore::new();
        let e1 = store.record(BrowserActionLogEntry::new(
            ActionActorSegment::Human,
            "navigate",
            "Opened https://rust-lang.org",
            ActionSeverity::Info,
            ActionOutcome::Succeeded,
        ));
        let e2 = store.record(
            BrowserActionLogEntry::new(
                ActionActorSegment::AiAgent,
                "form.submit",
                "Blocked by taint firewall",
                ActionSeverity::Blocked,
                ActionOutcome::DeniedByPolicy,
            )
            .with_error_code("TAINT_DENIED"),
        );
        let e3 = store.record(BrowserActionLogEntry::new(
            ActionActorSegment::NonAgenticLlm,
            "summarize",
            "Generated page summary",
            ActionSeverity::Info,
            ActionOutcome::Succeeded,
        ));

        let mut viewer = ActionLogViewerModel::default();
        viewer.sync_entries(store.snapshot());

        assert_eq!(viewer.segment_count(ActionActorSegment::Human), 1);
        assert_eq!(viewer.segment_count(ActionActorSegment::AiAgent), 1);
        assert_eq!(viewer.segment_count(ActionActorSegment::NonAgenticLlm), 1);
        assert_eq!(viewer.visible_entries().len(), 3);
        assert!(!viewer.findings().is_empty());
        assert!(viewer.error_analysis_badge().contains("denial"));

        // Toggle Human and NonAgenticLlm off -> only AiAgent remains visible.
        assert!(!viewer.toggle_segment(ActionActorSegment::Human));
        assert!(!viewer.toggle_segment(ActionActorSegment::NonAgenticLlm));
        assert_eq!(viewer.visible_entries().len(), 1);
        assert_eq!(viewer.visible_entries()[0].entry_id, e2.entry_id);

        // Partial delete selection & export/import commands.
        viewer.toggle_select_entry(e1.entry_id);
        viewer.toggle_select_entry(e3.entry_id);
        assert_eq!(
            viewer.delete_selected_command(),
            Some(ActionLogCommand::DeleteEntries {
                entry_ids: vec![e1.entry_id, e3.entry_id]
            })
        );
        assert_eq!(
            viewer.export_command(ActionLogFileFormat::Ndjson),
            ActionLogCommand::Export {
                format: ActionLogFileFormat::Ndjson,
                filter: viewer.active_filter(),
            }
        );
        assert_eq!(
            viewer.import_command(ActionLogFileFormat::Json, "{}", ImportMode::Append),
            ActionLogCommand::Import {
                format: ActionLogFileFormat::Json,
                payload: "{}".to_owned(),
                mode: ImportMode::Append,
            }
        );
        assert_eq!(viewer.clear_all_command(), ActionLogCommand::ClearAll);
    }
}
