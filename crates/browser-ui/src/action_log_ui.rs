//! Segmented Action Log viewer, error-analysis badge, and JSON/NDJSON export/import UI models.

use std::collections::{BTreeSet, HashSet};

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
    pub selected_entry_ids: BTreeSet<u64>,
    /// Latest deterministic error-analysis report computed over [`Self::entries`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub analysis_report: Option<ActionLogAnalysisReport>,
    /// Most recent redacted export payload produced by [`ActionLogCommand::Export`].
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
    export_revision: u64,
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

    /// Returns the monotonic revision of [`Self::last_export_payload`] and
    /// [`Self::last_export_format`].
    #[must_use]
    pub const fn export_revision(&self) -> u64 {
        self.export_revision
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

    /// Toggles `severity` inside [`Self::severity_filter`] and returns whether it is now selected.
    pub fn toggle_severity(&mut self, severity: ActionSeverity) -> bool {
        if let Some(pos) = self.severity_filter.iter().position(|&s| s == severity) {
            self.severity_filter.remove(pos);
            false
        } else {
            self.severity_filter.push(severity);
            true
        }
    }

    /// Returns whether `severity` is currently selected in [`Self::severity_filter`].
    #[must_use]
    pub fn is_severity_selected(&self, severity: ActionSeverity) -> bool {
        self.severity_filter.contains(&severity)
    }

    /// Toggles `outcome` inside [`Self::outcome_filter`] and returns whether it is now selected.
    pub fn toggle_outcome(&mut self, outcome: ActionOutcome) -> bool {
        if let Some(pos) = self.outcome_filter.iter().position(|&o| o == outcome) {
            self.outcome_filter.remove(pos);
            false
        } else {
            self.outcome_filter.push(outcome);
            true
        }
    }

    /// Returns whether `outcome` is currently selected in [`Self::outcome_filter`].
    #[must_use]
    pub fn is_outcome_selected(&self, outcome: ActionOutcome) -> bool {
        self.outcome_filter.contains(&outcome)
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
        if !self.selected_entry_ids.remove(&entry_id)
            && self.entries.iter().any(|entry| entry.entry_id == entry_id)
        {
            self.selected_entry_ids.insert(entry_id);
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
            entry_ids: self.selected_entry_ids.iter().copied().collect(),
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

    /// Returns the latest export or disk-save status message, if any.
    #[must_use]
    pub fn last_export_status(&self) -> Option<&str> {
        self.last_export_status.as_deref()
    }

    /// Updates [`Self::last_export_status`] and bumps [`Self::export_revision`] when changed.
    pub fn set_last_export_status(&mut self, status: Option<String>) {
        if self.last_export_status != status {
            self.last_export_status = status;
            self.export_revision = self.export_revision.saturating_add(1);
        }
    }

    /// Records the latest redacted export payload and format in the viewer model.
    pub fn record_export(&mut self, format: ActionLogFileFormat, payload: impl Into<String>) {
        self.last_export_format = Some(format);
        self.last_export_payload = Some(payload.into());
        self.last_export_status = None;
        self.export_revision = self.export_revision.saturating_add(1);
    }

    /// Clears any retained export payload preview and status from the viewer model.
    pub fn clear_last_export(&mut self) {
        if self.last_export_format.is_some()
            || self.last_export_payload.is_some()
            || self.last_export_status.is_some()
        {
            self.last_export_format = None;
            self.last_export_payload = None;
            self.last_export_status = None;
            self.export_revision = self.export_revision.saturating_add(1);
        }
    }

    /// Synchronizes [`Self::last_export_payload`], [`Self::last_export_format`], and
    /// [`Self::last_export_status`] from `source` when its export revision differs from this
    /// model's.
    pub fn sync_export_from(&mut self, source: &Self) {
        if self.export_revision == source.export_revision {
            return;
        }
        self.last_export_payload
            .clone_from(&source.last_export_payload);
        self.last_export_format = source.last_export_format;
        self.last_export_status
            .clone_from(&source.last_export_status);
        self.export_revision = source.export_revision;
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

    #[test]
    fn revision_gated_sync_export_revision_serde_compat_and_selection_pruning() {
        let store = BrowserActionLogStore::new();
        let e1 = store.record(BrowserActionLogEntry::new(
            ActionActorSegment::Human,
            "navigate",
            "Opened page 1",
            ActionSeverity::Info,
            ActionOutcome::Succeeded,
        ));
        let e2 = store.record(BrowserActionLogEntry::new(
            ActionActorSegment::AiAgent,
            "click",
            "Clicked button",
            ActionSeverity::Info,
            ActionOutcome::Succeeded,
        ));

        let mut viewer = ActionLogViewerModel::default();
        assert_eq!(viewer.synced_revision(), 0);
        assert_eq!(viewer.export_revision(), 0);

        // Initial revision-gated sync populates entries and analysis_report.
        let (rev, entries) = store
            .snapshot_if_changed(viewer.synced_revision())
            .expect("initial snapshot");
        viewer.sync_entries_with_revision(rev, entries);
        assert_eq!(viewer.synced_revision(), rev);
        assert_eq!(viewer.entries.len(), 2);
        assert!(viewer.analysis_report.is_some());

        // Calling sync_entries_with_revision with the same revision skips replacing entries.
        viewer.sync_entries_with_revision(rev, Vec::new());
        assert_eq!(
            viewer.entries.len(),
            2,
            "unchanged revision with existing analysis_report must skip work"
        );

        // Selection pruning retains existing IDs and drops removed IDs in O(N + S).
        viewer.toggle_select_entry(e2.entry_id);
        viewer.toggle_select_entry(e1.entry_id);
        assert_eq!(
            viewer.selected_entry_ids,
            BTreeSet::from([e1.entry_id, e2.entry_id])
        );
        assert_eq!(
            viewer.delete_selected_command(),
            Some(ActionLogCommand::DeleteEntries {
                entry_ids: vec![e1.entry_id, e2.entry_id],
            }),
            "selected entry IDs must emit in deterministic ascending order"
        );
        store.delete_by_ids(&[e1.entry_id]);
        let (rev2, entries2) = store
            .snapshot_if_changed(viewer.synced_revision())
            .expect("post-delete snapshot");
        viewer.sync_entries_with_revision(rev2, entries2);
        assert_eq!(viewer.selected_entry_ids, BTreeSet::from([e2.entry_id]));

        // Export revision increments on record_export / clear_last_export and syncs via sync_export_from.
        let mut dst = ActionLogViewerModel::default();
        viewer.clear_last_export();
        assert_eq!(
            viewer.export_revision(),
            0,
            "no-op clear must not bump revision"
        );
        viewer.record_export(ActionLogFileFormat::Json, "{\"entries\":[]}");
        assert_eq!(viewer.export_revision(), 1);
        dst.sync_export_from(&viewer);
        assert_eq!(dst.export_revision(), 1);
        assert_eq!(dst.last_export_format, Some(ActionLogFileFormat::Json));
        assert_eq!(dst.last_export_payload.as_deref(), Some("{\"entries\":[]}"));

        viewer.clear_last_export();
        assert_eq!(viewer.export_revision(), 2);
        dst.sync_export_from(&viewer);
        assert_eq!(dst.export_revision(), 2);
        assert!(dst.last_export_payload.is_none());
        assert!(dst.last_export_format.is_none());

        // Backward-compatible deserialization when revision fields are absent.
        struct LegacyMapAccess(u8);
        impl<'de> serde::de::MapAccess<'de> for LegacyMapAccess {
            type Error = serde::de::value::Error;

            fn next_key_seed<K>(&mut self, seed: K) -> Result<Option<K::Value>, Self::Error>
            where
                K: serde::de::DeserializeSeed<'de>,
            {
                let key = match self.0 {
                    0 => "entries",
                    1 => "show_human",
                    2 => "show_ai_agent",
                    3 => "show_non_agentic_llm",
                    4 => "selected_entry_ids",
                    _ => return Ok(None),
                };
                self.0 += 1;
                seed.deserialize(serde::de::value::StrDeserializer::new(key))
                    .map(Some)
            }

            fn next_value_seed<V>(&mut self, seed: V) -> Result<V::Value, Self::Error>
            where
                V: serde::de::DeserializeSeed<'de>,
            {
                match self.0 {
                    1 => seed.deserialize(serde::de::value::SeqDeserializer::new(
                        std::iter::empty::<serde::de::value::BoolDeserializer<Self::Error>>(),
                    )),
                    2..=4 => seed.deserialize(serde::de::value::BoolDeserializer::new(true)),
                    5 => seed.deserialize(serde::de::value::SeqDeserializer::new(
                        [9_u64, 3_u64, 9_u64, 1_u64]
                            .into_iter()
                            .map(serde::de::value::U64Deserializer::new),
                    )),
                    _ => unreachable!(),
                }
            }
        }
        let deserialized = ActionLogViewerModel::deserialize(
            serde::de::value::MapAccessDeserializer::new(LegacyMapAccess(0)),
        )
        .expect("legacy serialized model without revision fields must deserialize cleanly");
        assert_eq!(deserialized.synced_revision(), 0);
        assert_eq!(deserialized.export_revision(), 0);
        assert_eq!(
            deserialized.selected_entry_ids,
            BTreeSet::from([1_u64, 3_u64, 9_u64]),
            "sequence-encoded selected_entry_ids must deserialize into deduplicated ascending BTreeSet"
        );
        assert_eq!(deserialized.last_export_status(), None);
    }

    #[test]
    fn severity_and_outcome_toggles_and_export_status_sync_work() {
        let store = BrowserActionLogStore::new();
        let e1 = store.record(BrowserActionLogEntry::new(
            ActionActorSegment::Human,
            "navigate",
            "Loaded home page",
            ActionSeverity::Info,
            ActionOutcome::Succeeded,
        ));
        let e2 = store.record(
            BrowserActionLogEntry::new(
                ActionActorSegment::AiAgent,
                "form.submit",
                "Denied by policy",
                ActionSeverity::Blocked,
                ActionOutcome::DeniedByPolicy,
            )
            .with_error_code("TAINT_DENIED"),
        );
        let e3 = store.record(BrowserActionLogEntry::new(
            ActionActorSegment::AiAgent,
            "click",
            "Element missing",
            ActionSeverity::Error,
            ActionOutcome::Failed,
        ));

        let mut viewer = ActionLogViewerModel::default();
        viewer.sync_entries(store.snapshot());
        assert_eq!(viewer.visible_entries().len(), 3);

        // Toggle severity filters on and off.
        assert!(!viewer.is_severity_selected(ActionSeverity::Blocked));
        assert!(viewer.toggle_severity(ActionSeverity::Blocked));
        assert!(viewer.is_severity_selected(ActionSeverity::Blocked));
        assert_eq!(viewer.visible_entries().len(), 1);
        assert_eq!(viewer.visible_entries()[0].entry_id, e2.entry_id);

        assert!(viewer.toggle_severity(ActionSeverity::Error));
        assert_eq!(viewer.visible_entries().len(), 2);
        assert!(!viewer.toggle_severity(ActionSeverity::Blocked));
        assert!(!viewer.is_severity_selected(ActionSeverity::Blocked));
        assert_eq!(viewer.visible_entries().len(), 1);
        assert_eq!(viewer.visible_entries()[0].entry_id, e3.entry_id);
        assert!(!viewer.toggle_severity(ActionSeverity::Error));
        assert_eq!(viewer.visible_entries().len(), 3);

        // Toggle outcome filters on and off.
        assert!(!viewer.is_outcome_selected(ActionOutcome::Succeeded));
        assert!(viewer.toggle_outcome(ActionOutcome::Succeeded));
        assert!(viewer.is_outcome_selected(ActionOutcome::Succeeded));
        assert_eq!(viewer.visible_entries().len(), 1);
        assert_eq!(viewer.visible_entries()[0].entry_id, e1.entry_id);
        assert!(!viewer.toggle_outcome(ActionOutcome::Succeeded));
        assert_eq!(viewer.visible_entries().len(), 3);

        // last_export_status getter/setter, sync_export_from, and clear_last_export reset.
        let mut dst = ActionLogViewerModel::default();
        viewer.record_export(ActionLogFileFormat::Json, "{\"entries\":[]}");
        let rev_after_record = viewer.export_revision();
        viewer.set_last_export_status(Some("Saved export to /tmp/log.json".to_owned()));
        assert_eq!(
            viewer.last_export_status(),
            Some("Saved export to /tmp/log.json")
        );
        assert_eq!(viewer.export_revision(), rev_after_record + 1);

        dst.sync_export_from(&viewer);
        assert_eq!(
            dst.last_export_status(),
            Some("Saved export to /tmp/log.json")
        );

        viewer.clear_last_export();
        assert_eq!(viewer.last_export_status(), None);
        assert!(viewer.last_export_payload.is_none());
        assert!(viewer.last_export_format.is_none());
        dst.sync_export_from(&viewer);
        assert_eq!(dst.last_export_status(), None);
        assert!(dst.last_export_payload.is_none());
    }
}
