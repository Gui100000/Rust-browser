use std::fs::File;
use std::io::{Read as _, Write as _};
use std::path::Path;
use std::sync::PoisonError;

use super::{ActionLogFileFormat, BrowserActionLogStore, ImportMode, ImportReport};
use crate::action_log::serialization::{
    parse_json_bundle, parse_single_entry_json, push_entry_json,
};
use crate::action_log::types::{
    ACTION_LOG_SCHEMA_VERSION, ActionLogError, ActionLogFilter, BrowserActionLogEntry,
    DEFAULT_MAX_IMPORT_ENTRIES, DEFAULT_MAX_IMPORT_FILE_BYTES,
};
use crate::audit::current_utc_timestamp_ms;

impl BrowserActionLogStore {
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
            push_entry_json(&mut out, entry);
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
        let mut out = String::with_capacity(entries.len().saturating_mul(256));
        for (idx, entry) in entries.iter().enumerate() {
            if idx > 0 {
                out.push('\n');
            }
            push_entry_json(&mut out, entry);
        }
        Ok(out)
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
        crate::path_guard::validate_output_file_path(path, "action log export")
            .map_err(|err| ActionLogError::IoError(format!("{}: {err}", path.display())))?;
        let payload = match format {
            ActionLogFileFormat::Json => self.export_json(filter)?,
            ActionLogFileFormat::Ndjson => self.export_ndjson(filter)?,
        };
        let mut file = crate::path_guard::open_private_output_file(path, "action log export")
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
        let redacted_entries: Vec<BrowserActionLogEntry> = entries
            .into_iter()
            .map(BrowserActionLogEntry::redacted)
            .collect();
        let mut guard = self.state.write().unwrap_or_else(PoisonError::into_inner);

        let replaced_count = match mode {
            ImportMode::Append => 0,
            ImportMode::Replace => {
                let removed = guard.entries.len();
                guard.entries.clear();
                removed
            }
        };

        let imported_count = redacted_entries.len();
        let mut evicted_count = 0usize;
        #[cfg(feature = "persistence")]
        let mut persisted_batch = Vec::with_capacity(imported_count);

        for mut safe in redacted_entries {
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
            #[cfg(feature = "persistence")]
            persisted_batch.push(safe.clone());
            guard.entries.push_back(safe);
        }

        if imported_count > 0 || replaced_count > 0 {
            guard.revision = guard.revision.saturating_add(1);
        }
        drop(guard);

        #[cfg(feature = "persistence")]
        if (imported_count > 0 || replaced_count > 0)
            && let Some(store) = self.attached_profile_store()
        {
            if matches!(mode, ImportMode::Replace) && replaced_count > 0 {
                let _ = store.clear_action_logs();
            }
            for entry in &persisted_batch {
                let _ = store.put_action_log_entry(entry);
            }
        }

        ImportReport {
            imported_count,
            replaced_count,
            evicted_count,
        }
    }
}
