use browser_core::{ActionLogFileFormat, ActionLogFilter, ImportMode};
use serde::{Deserialize, Serialize};

use super::model::ActionLogViewerModel;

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

impl ActionLogViewerModel {
    /// Returns the monotonic revision of [`Self::last_export_payload`] and
    /// [`Self::last_export_format`].
    #[must_use]
    pub const fn export_revision(&self) -> u64 {
        self.export_revision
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
