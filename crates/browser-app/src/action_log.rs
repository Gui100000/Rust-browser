//! Segmented Action Log viewer, error-detection analysis, partial/full deletion, and
//! JSON/NDJSON export/import wiring for [`BrowserApp`].

use browser_core::action_log::{
    ActionActorSegment, ActionLogAnalysisReport, ActionLogAnalyzer, ActionLogAnalyzerConfig,
    ActionLogError, ActionLogFileFormat, ActionLogFilter, BrowserActionLogEntry,
    BrowserActionLogStore, ImportMode, ImportReport,
};
use browser_core::{
    ActorIdentity, AuditEventKind, AuditOutcome, AuditRecord, TabManager, TrustLevel,
};
use browser_ui::BrowserDrawerKind;
use browser_ui::action_log_ui::ActionLogCommand;
use serde::{Deserialize, Serialize};

use crate::BrowserApp;

/// Structured outcome produced when executing an [`ActionLogCommand`] from
/// [`browser_ui::action_log_ui::ActionLogViewerModel`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum ActionLogCommandOutcome {
    /// Partial deletion completed via `delete_by_ids` or `delete_by_filter`.
    Deleted {
        /// Number of user-facing action log entries removed.
        removed_count: usize,
    },
    /// Full action-log clear completed via `clear_all`.
    Cleared {
        /// Number of user-facing action log entries removed.
        removed_count: usize,
    },
    /// Filtered entries were exported to JSON or NDJSON.
    Exported {
        /// Target serialization format used.
        format: ActionLogFileFormat,
        /// Redacted JSON or NDJSON payload.
        payload: String,
    },
    /// Entries were imported from JSON or NDJSON.
    Imported {
        /// Source serialization format parsed.
        format: ActionLogFileFormat,
        /// Import summary report (counts of imported/replaced entries).
        report: ImportReport,
    },
}

impl BrowserApp {
    /// Returns a shared reference to the segmented [`BrowserActionLogStore`] shared between
    /// [`BrowserApp`] and [`agent_mcp::SharedStateOrchestrator`].
    #[must_use]
    pub const fn action_log_store(&self) -> &BrowserActionLogStore {
        self.orchestrator.action_log_store()
    }

    /// Records a redacted [`BrowserActionLogEntry`] into [`Self::action_log_store`] and
    /// synchronizes [`browser_ui::HeadlessUiShell::action_log_viewer`] when the Action Log
    /// drawer is open.
    pub fn record_action_log(&mut self, entry: BrowserActionLogEntry) -> BrowserActionLogEntry {
        let recorded = self.orchestrator.action_log_store().record(entry);
        self.sync_action_log_viewer_if_open();
        recorded
    }

    /// Synchronizes entries from [`Self::action_log_store`] into
    /// [`browser_ui::HeadlessUiShell::action_log_viewer`] when the store revision has changed,
    /// refreshing its error-analysis report.
    pub fn sync_action_log_viewer(&mut self) {
        let synced_revision = self.ui.action_log_viewer().synced_revision();
        if let Some((revision, entries)) = self
            .orchestrator
            .action_log_store()
            .snapshot_if_changed(synced_revision)
        {
            self.ui
                .action_log_viewer_mut()
                .sync_entries_with_revision(revision, entries);
        }
    }

    fn sync_action_log_viewer_if_open(&mut self) {
        if self.ui.active_drawer() == Some(BrowserDrawerKind::ActionLog) {
            self.sync_action_log_viewer();
        }
    }

    /// Queries [`Self::action_log_store`] using `filter`.
    #[must_use]
    pub fn query_action_logs(&self, filter: &ActionLogFilter) -> Vec<BrowserActionLogEntry> {
        self.orchestrator.action_log_store().query(filter)
    }

    /// Queries [`Self::action_log_store`] for entries belonging to a single
    /// [`ActionActorSegment`] (`Human`, `AiAgent`, or `NonAgenticLlm`).
    #[must_use]
    pub fn query_action_logs_by_segment(
        &self,
        segment: ActionActorSegment,
    ) -> Vec<BrowserActionLogEntry> {
        let filter = ActionLogFilter::all().with_segment(segment);
        self.orchestrator.action_log_store().query(&filter)
    }

    /// Runs automated error-detection analysis over [`Self::action_log_store`] with default
    /// [`ActionLogAnalyzer`] thresholds.
    #[must_use]
    pub fn analyze_action_logs(&self) -> ActionLogAnalysisReport {
        ActionLogAnalyzer::new().analyze_store(
            self.orchestrator.action_log_store(),
            &ActionLogFilter::all(),
        )
    }

    /// Runs automated error-detection analysis over [`Self::action_log_store`] with custom
    /// [`ActionLogAnalyzerConfig`] thresholds and an [`ActionLogFilter`].
    #[must_use]
    pub fn analyze_action_logs_with_config(
        &self,
        config: ActionLogAnalyzerConfig,
        filter: &ActionLogFilter,
    ) -> ActionLogAnalysisReport {
        ActionLogAnalyzer::with_config(config)
            .analyze_store(self.orchestrator.action_log_store(), filter)
    }

    /// Deletes specific action log entries by `ids`, resynchronizes the UI viewer, and records a
    /// compliance [`AuditEventKind::DataErased`] audit record.
    pub fn delete_action_logs_by_ids(&mut self, ids: &[u64]) -> usize {
        let removed = self.orchestrator.action_log_store().delete_by_ids(ids);
        self.sync_action_log_viewer_if_open();
        self.record_action_log_audit(format!(
            "action_log delete_by_ids requested={} removed={removed}",
            ids.len()
        ));
        removed
    }

    /// Deletes all action log entries matching `filter`, resynchronizes the UI viewer, and
    /// records a compliance [`AuditEventKind::DataErased`] audit record.
    pub fn delete_action_logs_by_filter(&mut self, filter: &ActionLogFilter) -> usize {
        let removed = self
            .orchestrator
            .action_log_store()
            .delete_by_filter(filter);
        self.sync_action_log_viewer_if_open();
        self.record_action_log_audit(format!("action_log delete_by_filter removed={removed}"));
        removed
    }

    /// Clears all user-facing entries from [`Self::action_log_store`], resynchronizes the UI
    /// viewer, and records a compliance [`AuditEventKind::DataErased`] audit record.
    ///
    /// Note: clearing user-facing action logs never clears the non-pausable compliance
    /// [`Self::audit_sink`].
    pub fn clear_all_action_logs(&mut self) -> usize {
        let removed = self.orchestrator.action_log_store().clear_all();
        self.sync_action_log_viewer_if_open();
        self.record_action_log_audit(format!("action_log clear_all removed={removed}"));
        removed
    }

    /// Exports filtered action log entries in either JSON or NDJSON format with automatic secret
    /// redaction.
    ///
    /// # Errors
    /// Returns [`ActionLogError`] if serialization fails.
    pub fn export_action_logs(
        &self,
        format: ActionLogFileFormat,
        filter: &ActionLogFilter,
    ) -> Result<String, ActionLogError> {
        match format {
            ActionLogFileFormat::Json => self.orchestrator.action_log_store().export_json(filter),
            ActionLogFileFormat::Ndjson => {
                self.orchestrator.action_log_store().export_ndjson(filter)
            }
        }
    }

    /// Imports action log entries from a JSON or NDJSON payload using `mode` (`Append` or
    /// `Replace`), resynchronizes the UI viewer, and records a compliance audit record.
    ///
    /// # Errors
    /// Returns [`ActionLogError`] if parsing, schema validation, or import caps fail.
    pub fn import_action_logs(
        &mut self,
        format: ActionLogFileFormat,
        payload: &str,
        mode: ImportMode,
    ) -> Result<ImportReport, ActionLogError> {
        let report = match format {
            ActionLogFileFormat::Json => self
                .orchestrator
                .action_log_store()
                .import_json(payload, mode)?,
            ActionLogFileFormat::Ndjson => self
                .orchestrator
                .action_log_store()
                .import_ndjson(payload, mode)?,
        };
        self.sync_action_log_viewer_if_open();
        let mut audit = AuditRecord::new(
            ActorIdentity::Human,
            TrustLevel::UserDirect,
            AuditEventKind::SensitiveAction,
            AuditOutcome::Allowed,
            format!(
                "action_log import format={format:?} mode={mode:?} imported={} replaced={}",
                report.imported_count, report.replaced_count
            ),
        );
        if let Some(tab_id) = self.tabs.active_tab().map(|tab| tab.id) {
            audit = audit.with_tab_id(tab_id);
        }
        self.orchestrator.audit_sink().record(audit);
        Ok(report)
    }

    /// Executes a typed [`ActionLogCommand`] emitted by
    /// [`browser_ui::action_log_ui::ActionLogViewerModel`].
    ///
    /// # Errors
    /// Returns [`ActionLogError`] if export or import fails.
    pub fn handle_action_log_command(
        &mut self,
        command: ActionLogCommand,
    ) -> Result<ActionLogCommandOutcome, ActionLogError> {
        match command {
            ActionLogCommand::DeleteEntries { entry_ids } => {
                let removed_count = self.delete_action_logs_by_ids(&entry_ids);
                Ok(ActionLogCommandOutcome::Deleted { removed_count })
            }
            ActionLogCommand::DeleteByFilter { filter } => {
                let removed_count = self.delete_action_logs_by_filter(&filter);
                Ok(ActionLogCommandOutcome::Deleted { removed_count })
            }
            ActionLogCommand::ClearAll => {
                let removed_count = self.clear_all_action_logs();
                Ok(ActionLogCommandOutcome::Cleared { removed_count })
            }
            ActionLogCommand::Export { format, filter } => {
                let payload = self.export_action_logs(format, &filter)?;
                self.ui
                    .action_log_viewer_mut()
                    .record_export(format, payload.clone());
                Ok(ActionLogCommandOutcome::Exported { format, payload })
            }
            ActionLogCommand::Import {
                format,
                payload,
                mode,
            } => {
                let report = self.import_action_logs(format, &payload, mode)?;
                Ok(ActionLogCommandOutcome::Imported { format, report })
            }
        }
    }

    fn record_action_log_audit(&self, summary: String) {
        let mut audit = AuditRecord::new(
            ActorIdentity::Human,
            TrustLevel::UserDirect,
            AuditEventKind::DataErased,
            AuditOutcome::Allowed,
            summary,
        );
        if let Some(tab_id) = self.tabs.active_tab().map(|tab| tab.id) {
            audit = audit.with_tab_id(tab_id);
        }
        self.orchestrator.audit_sink().record(audit);
    }
}

#[cfg(test)]
mod lazy_sync_tests {
    use std::time::Instant;

    use browser_core::action_log::{
        ActionActorSegment, ActionOutcome, ActionSeverity, BrowserActionLogEntry,
        DEFAULT_ACTION_LOG_CAPACITY,
    };
    use browser_core::{BrowserConfig, ExecutionMode, ViewportSize};
    use browser_ui::{BrowserControlCommand, BrowserDrawerKind};

    use crate::{AppHostTarget, BrowserApp};

    fn test_app() -> BrowserApp {
        BrowserApp::new(
            AppHostTarget::Desktop,
            BrowserConfig {
                execution_mode: ExecutionMode::Gui,
                ..BrowserConfig::default()
            },
            ViewportSize::new(1280, 720, 1.0),
        )
    }

    #[test]
    fn record_action_log_is_lazy_when_drawer_closed_and_syncs_on_open() {
        let mut app = test_app();
        assert_eq!(app.ui().active_drawer(), None);

        let e1 = app.record_action_log(BrowserActionLogEntry::new(
            ActionActorSegment::Human,
            "navigate",
            "Opened https://example.org",
            ActionSeverity::Info,
            ActionOutcome::Succeeded,
        ));
        app.record_action_log(
            BrowserActionLogEntry::new(
                ActionActorSegment::AiAgent,
                "form.submit",
                "Denied by policy",
                ActionSeverity::Blocked,
                ActionOutcome::DeniedByPolicy,
            )
            .with_error_code("TAINT_DENIED"),
        );

        // Drawer is closed: store has entries, viewer stays untouched.
        assert_eq!(app.action_log_store().len(), 2);
        assert_eq!(app.action_log_store().revision(), 2);
        assert!(app.ui().action_log_viewer().entries.is_empty());
        assert!(app.ui().action_log_viewer().analysis_report.is_none());
        assert_eq!(app.ui().action_log_viewer().synced_revision(), 0);

        // Opening the Action Log drawer refreshes entries and analysis report immediately.
        app.handle_browser_control_command(BrowserControlCommand::ToggleDrawer {
            drawer: BrowserDrawerKind::ActionLog,
            open: true,
        })
        .expect("opening Action Log drawer should succeed");
        assert_eq!(app.ui().active_drawer(), Some(BrowserDrawerKind::ActionLog));
        assert_eq!(app.ui().action_log_viewer().entries.len(), 2);
        assert_eq!(app.ui().action_log_viewer().synced_revision(), 2);
        assert!(app.ui().action_log_viewer().analysis_report.is_some());
        assert!(
            app.ui()
                .action_log_viewer()
                .error_analysis_badge()
                .contains("denial")
        );

        // While the drawer is open, mutations refresh immediately.
        assert_eq!(app.delete_action_logs_by_ids(&[e1.entry_id]), 1);
        assert_eq!(app.ui().action_log_viewer().entries.len(), 1);
        assert_eq!(app.ui().action_log_viewer().synced_revision(), 3);
    }

    #[cfg(all(
        feature = "gui-wgpu",
        not(any(target_os = "android", target_os = "ios"))
    ))]
    #[test]
    fn sync_shell_from_app_is_drawer_and_revision_gated() {
        use browser_ui::HeadlessUiShell;

        use crate::desktop_host::sync_shell_from_app;

        let mut app = test_app();
        let mut shell = HeadlessUiShell::new(
            ViewportSize::new(1280, 720, 1.0),
            app.orchestrator().handoff().state(),
        );

        app.record_action_log(BrowserActionLogEntry::new(
            ActionActorSegment::Human,
            "navigate",
            "Opened https://rust-lang.org",
            ActionSeverity::Info,
            ActionOutcome::Succeeded,
        ));

        // Closed drawer: sync_shell_from_app does not snapshot or populate viewer.
        sync_shell_from_app(&app, &mut shell);
        assert!(shell.action_log_viewer().entries.is_empty());
        assert_eq!(shell.action_log_viewer().synced_revision(), 0);

        // Open drawer: sync_shell_from_app populates entries once.
        shell.open_drawer(BrowserDrawerKind::ActionLog);
        sync_shell_from_app(&app, &mut shell);
        assert_eq!(shell.action_log_viewer().entries.len(), 1);
        assert_eq!(shell.action_log_viewer().synced_revision(), 1);
        assert!(shell.action_log_viewer().analysis_report.is_some());

        // Subsequent idle sync keeps synced_revision unchanged without re-syncing.
        sync_shell_from_app(&app, &mut shell);
        assert_eq!(shell.action_log_viewer().synced_revision(), 1);
    }

    #[test]
    fn record_1000_actions_at_full_capacity_with_drawer_closed_avoids_linear_sync_scaling() {
        let mut app = test_app();
        for i in 0..DEFAULT_ACTION_LOG_CAPACITY {
            app.action_log_store()
                .record_discard(BrowserActionLogEntry::new(
                    ActionActorSegment::AiAgent,
                    "prefill",
                    format!("Prefill action {i}"),
                    ActionSeverity::Info,
                    ActionOutcome::Succeeded,
                ));
        }
        assert_eq!(app.action_log_store().len(), DEFAULT_ACTION_LOG_CAPACITY);

        let store_only_start = Instant::now();
        for i in 0..1_000 {
            app.action_log_store()
                .record_discard(BrowserActionLogEntry::new(
                    ActionActorSegment::AiAgent,
                    "store_only",
                    format!("Store-only action {i}"),
                    ActionSeverity::Info,
                    ActionOutcome::Succeeded,
                ));
        }
        let store_only_elapsed = store_only_start.elapsed();

        let app_start = Instant::now();
        for i in 0..1_000 {
            app.record_action_log(BrowserActionLogEntry::new(
                ActionActorSegment::AiAgent,
                "app_record",
                format!("App action {i}"),
                ActionSeverity::Info,
                ActionOutcome::Succeeded,
            ));
        }
        let app_elapsed = app_start.elapsed();

        // Viewer must remain unsynced while drawer is closed.
        assert!(app.ui().action_log_viewer().entries.is_empty());
        assert_eq!(app.ui().action_log_viewer().synced_revision(), 0);
        // Even in unoptimized debug builds, avoiding 1,000 full 4,096-entry snapshots +
        // analyses keeps record_action_log well under 5x of store-only (and ~1x in release).
        let max_allowed = store_only_elapsed
            .saturating_mul(5)
            .max(std::time::Duration::from_millis(250));
        assert!(
            app_elapsed <= max_allowed,
            "1,000 closed-drawer record_action_log calls took {app_elapsed:?} vs store-only {store_only_elapsed:?}"
        );
    }
}
