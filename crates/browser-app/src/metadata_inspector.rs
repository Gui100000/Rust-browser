//! Universal File Metadata & Properties Inspector wiring for [`BrowserApp`].
//!
//! Connects [`file_normalizer::FileMetadataInspector`] with
//! [`browser_ui::FileMetadataInspectorModel`] / [`browser_ui::FileMetadataInspectorCommand`],
//! detecting magic-byte extension spoofing, preserving monotonic [`browser_core::TrustLevel`],
//! surfacing redacted properties + warning badges into `browser-ui` and AccessKit announcements,
//! and managing recent inspected files.

use std::path::{Component, Path};

use agent_mcp::AgentError;
use browser_core::action_log::{
    ActionActorSegment, ActionOutcome, ActionSeverity, BrowserActionLogEntry,
};
use browser_core::{
    AuditEventKind, AuditOutcome, AuditRecord, TabId, TabManager, TrustLevel, redact_sensitive_text,
};
use browser_ui::{
    FileMetadataInspectorCommand, InspectedFileSummary, MAX_UI_EMBEDDED_METADATA_ENTRIES,
    MAX_UI_METADATA_PROPERTIES, MetadataPropertyEntry, SanitizedEmbeddedMetadataEntry,
};
use file_normalizer::{
    FileMetadataInspector, FileMetadataReport, MAX_CONVERSION_INPUT_BYTES, MediaFormat,
    MediaMetadata, MediaProperties, MetadataInspectionConfig,
};
use serde::{Deserialize, Serialize};

use crate::BrowserApp;

/// Maximum number of in-memory inspectable file payloads retained by [`BrowserApp`].
pub const MAX_INSPECTABLE_FILES: usize = 32;

/// Retained in-memory file payload registered for UI-triggered metadata inspection.
#[derive(Debug, Clone)]
pub(crate) struct InspectableFileRecord {
    pub(crate) file_name: String,
    pub(crate) bytes: Vec<u8>,
    pub(crate) trust: TrustLevel,
    pub(crate) provenance: String,
}

/// Structured outcome produced when executing a [`FileMetadataInspectorCommand`] in [`BrowserApp`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum MetadataInspectorCommandOutcome {
    /// File metadata inspection completed and synchronized into [`browser_ui::HeadlessUiShell`].
    Inspected {
        /// File reference or name that was inspected.
        file_ref: String,
        /// Full Pure-Rust [`FileMetadataReport`].
        report: Box<FileMetadataReport>,
    },
    /// Active inspection was cleared from [`browser_ui::FileMetadataInspectorModel`].
    Cleared,
}

/// Projects a Pure-Rust [`FileMetadataReport`] into a bounded, sanitized, toolkit-agnostic
/// [`InspectedFileSummary`] suitable for [`browser_ui::FileMetadataInspectorModel`] and AccessKit.
#[must_use]
pub fn project_metadata_report_to_ui_summary(
    file_name: &str,
    report: &FileMetadataReport,
) -> InspectedFileSummary {
    let detected_format = report
        .detected_format
        .as_ref()
        .map_or_else(|| "unknown".to_owned(), |fmt| fmt.extension().to_owned());

    let mut properties = Vec::new();
    match &report.properties {
        MediaProperties::Image(img) => {
            if let (Some(w), Some(h)) = (img.width, img.height) {
                properties.push(MetadataPropertyEntry::new("Resolution", format!("{w}x{h}")));
            }
            if let Some(model) = &img.color_model {
                properties.push(MetadataPropertyEntry::new("Color Model", model));
            }
            if let Some(depth) = img.bit_depth {
                properties.push(MetadataPropertyEntry::new(
                    "Bit Depth",
                    format!("{depth} bit"),
                ));
            }
            if let Some(alpha) = img.has_alpha {
                properties.push(MetadataPropertyEntry::new(
                    "Alpha Channel",
                    if alpha { "Yes" } else { "No" },
                ));
            }
            if let Some(frames) = img.frame_count {
                properties.push(MetadataPropertyEntry::new("Frames", frames.to_string()));
            }
            properties.push(MetadataPropertyEntry::new(
                "Format Detail",
                &img.format_detail,
            ));
        }
        MediaProperties::Video(vid) => {
            if let (Some(w), Some(h)) = (vid.width, vid.height) {
                properties.push(MetadataPropertyEntry::new("Resolution", format!("{w}x{h}")));
            }
            if let Some(fps) = vid.fps {
                properties.push(MetadataPropertyEntry::new(
                    "Frame Rate",
                    format!("{fps} fps"),
                ));
            }
            if let Some(frames) = vid.frame_count {
                properties.push(MetadataPropertyEntry::new("Frames", frames.to_string()));
            }
            if let Some(dur) = vid.estimated_duration_ms {
                properties.push(MetadataPropertyEntry::new(
                    "Estimated Duration",
                    format!("{dur} ms"),
                ));
            }
            properties.push(MetadataPropertyEntry::new("Container", &vid.container));
            if let Some(codec) = &vid.codec {
                properties.push(MetadataPropertyEntry::new("Codec", codec));
            }
            if let Some(has_audio) = vid.has_audio {
                properties.push(MetadataPropertyEntry::new(
                    "Audio Track",
                    if has_audio { "Yes" } else { "No" },
                ));
            }
        }
        MediaProperties::Audio(aud) => {
            if let Some(sr) = aud.sample_rate {
                properties.push(MetadataPropertyEntry::new(
                    "Sample Rate",
                    format!("{sr} Hz"),
                ));
            }
            if let Some(ch) = aud.channels {
                properties.push(MetadataPropertyEntry::new("Channels", ch.to_string()));
            }
            if let Some(bps) = aud.bits_per_sample {
                properties.push(MetadataPropertyEntry::new(
                    "Bits Per Sample",
                    format!("{bps} bit"),
                ));
            }
            if let Some(dur) = aud.estimated_duration_ms {
                properties.push(MetadataPropertyEntry::new(
                    "Estimated Duration",
                    format!("{dur} ms"),
                ));
            }
            properties.push(MetadataPropertyEntry::new("Container", &aud.container));
            if let Some(codec) = &aud.codec {
                properties.push(MetadataPropertyEntry::new("Codec", codec));
            }
        }
        MediaProperties::Document(doc) => {
            properties.push(MetadataPropertyEntry::new(
                "UTF-8 Valid",
                if doc.is_valid_utf8 { "Yes" } else { "No" },
            ));
            if let Some(lines) = doc.line_count {
                properties.push(MetadataPropertyEntry::new("Lines", lines.to_string()));
            }
            if let Some(words) = doc.word_count {
                properties.push(MetadataPropertyEntry::new("Words", words.to_string()));
            }
            if let Some(chars) = doc.char_count {
                properties.push(MetadataPropertyEntry::new("Characters", chars.to_string()));
            }
            if let Some(records) = doc.estimated_records {
                properties.push(MetadataPropertyEntry::new("Records", records.to_string()));
            }
            if let Some(pages) = doc.estimated_pages {
                properties.push(MetadataPropertyEntry::new("Pages", pages.to_string()));
            }
            properties.push(MetadataPropertyEntry::new(
                "Format Detail",
                &doc.format_detail,
            ));
        }
        MediaProperties::Archive(arch) => {
            properties.push(MetadataPropertyEntry::new("Container", &arch.container));
            if let Some(entries) = arch.entry_count {
                properties.push(MetadataPropertyEntry::new("Entries", entries.to_string()));
            }
            if let Some(uncompressed) = arch.estimated_uncompressed_bytes {
                properties.push(MetadataPropertyEntry::new(
                    "Estimated Uncompressed Bytes",
                    uncompressed.to_string(),
                ));
            }
        }
        MediaProperties::Unknown => {}
    }
    properties.truncate(MAX_UI_METADATA_PROPERTIES);

    let embedded_metadata = report
        .embedded_metadata
        .iter()
        .take(MAX_UI_EMBEDDED_METADATA_ENTRIES)
        .map(|entry| {
            let redacted_val = redact_sensitive_text(&entry.value);
            let was_redacted = entry.redacted || redacted_val != entry.value;
            SanitizedEmbeddedMetadataEntry::new(
                &entry.key,
                &redacted_val,
                &entry.source,
                was_redacted,
            )
        })
        .collect();

    let byte_size = u64::try_from(report.byte_size).unwrap_or(u64::MAX);
    InspectedFileSummary {
        file_name: redact_sensitive_text(file_name),
        detected_format,
        canonical_extension: report.canonical_extension.clone(),
        mime_type: report.mime_type.clone(),
        extension_mismatch: report.extension_mismatch,
        byte_size,
        sha256_hex: report.sha256_hex.clone(),
        trust_level: report.trust,
        provenance_label: redact_sensitive_text(&report.provenance),
        properties,
        embedded_metadata,
    }
    .sanitized()
}

fn has_parent_dir_traversal(path: &Path) -> bool {
    path.components()
        .any(|component| matches!(component, Component::ParentDir))
}

impl BrowserApp {
    /// Returns a shared reference to the wired Pure-Rust [`FileMetadataInspector`].
    #[must_use]
    pub const fn file_metadata_inspector(&self) -> &FileMetadataInspector {
        &self.file_metadata_inspector
    }

    /// Registers an in-memory file payload under `file_ref` so it can be inspected later via
    /// [`FileMetadataInspectorCommand::InspectFile`] (for example from a download or capture ID).
    pub fn register_inspectable_file(
        &mut self,
        file_ref: impl Into<String>,
        bytes: Vec<u8>,
        trust: TrustLevel,
        provenance: impl Into<String>,
    ) {
        let key = file_ref.into();
        if key.trim().is_empty() {
            return;
        }
        if self.inspectable_files.len() >= MAX_INSPECTABLE_FILES
            && !self.inspectable_files.contains_key(&key)
            && let Some(oldest) = self.inspectable_files.keys().next().cloned()
        {
            self.inspectable_files.remove(&oldest);
        }
        self.inspectable_files.insert(
            key.clone(),
            InspectableFileRecord {
                file_name: key,
                bytes,
                trust,
                provenance: redact_sensitive_text(&provenance.into()),
            },
        );
    }

    /// Inspects arbitrary file bytes using [`FileMetadataInspector`], detects magic-byte
    /// extension spoofing, preserves monotonic `trust`, surfaces redacted properties and warning
    /// badges into [`browser_ui::HeadlessUiShell::metadata_inspector`] (with assertive AccessKit
    /// announcement when `extension_mismatch == true`), and logs redacted audit/action-log entries.
    ///
    /// # Errors
    /// Returns [`AgentError::Protocol`] if `bytes` exceeds [`MAX_CONVERSION_INPUT_BYTES`].
    pub fn inspect_file_metadata(
        &mut self,
        bytes: &[u8],
        filename_hint: Option<&str>,
        trust: TrustLevel,
        provenance: impl Into<String>,
    ) -> Result<FileMetadataReport, AgentError> {
        self.inspect_file_metadata_with_config(
            bytes,
            None,
            filename_hint,
            None,
            None,
            trust,
            provenance,
        )
    }

    /// Inspects arbitrary file bytes with explicit optional format, media metadata hints, and
    /// custom sanitized [`MetadataInspectionConfig`], synchronizing results and AccessKit
    /// announcements into [`browser_ui::HeadlessUiShell`].
    ///
    /// # Errors
    /// Returns [`AgentError::Protocol`] if `bytes` exceeds [`MAX_CONVERSION_INPUT_BYTES`].
    #[allow(clippy::too_many_arguments)]
    pub fn inspect_file_metadata_with_config(
        &mut self,
        bytes: &[u8],
        declared_format: Option<&MediaFormat>,
        filename_hint: Option<&str>,
        media_hint: Option<&MediaMetadata>,
        config: Option<MetadataInspectionConfig>,
        trust: TrustLevel,
        provenance: impl Into<String>,
    ) -> Result<FileMetadataReport, AgentError> {
        let active_tab_id = self.tabs.active_tab().map(|tab| tab.id);
        let session_id = self.tabs.session_id().0.clone();

        if bytes.len() > MAX_CONVERSION_INPUT_BYTES {
            let msg = format!(
                "file payload ({} bytes) exceeds metadata inspection limit ({MAX_CONVERSION_INPUT_BYTES} bytes)",
                bytes.len()
            );
            self.ui.metadata_inspector_mut().last_error = Some(msg.clone());
            self.record_metadata_audit_and_log(
                active_tab_id,
                &session_id,
                trust,
                "metadata_inspector.inspect",
                ActionSeverity::Warning,
                ActionOutcome::Failed,
                AuditOutcome::Error {
                    message: msg.clone(),
                },
                msg.clone(),
            );
            return Err(AgentError::Protocol(msg));
        }

        let inspector = config.map_or(self.file_metadata_inspector, |cfg| {
            FileMetadataInspector::with_config(cfg)
        });
        let redacted_provenance = redact_sensitive_text(&provenance.into());
        let report = inspector.inspect_with_format(
            bytes,
            declared_format,
            filename_hint,
            media_hint,
            trust,
            redacted_provenance,
        );

        let display_name = filename_hint
            .filter(|name| !name.trim().is_empty())
            .unwrap_or("unnamed-file");
        let ui_summary = project_metadata_report_to_ui_summary(display_name, &report);
        self.ui.sync_inspected_file_metadata(ui_summary);

        let severity = if report.extension_mismatch {
            ActionSeverity::Warning
        } else {
            ActionSeverity::Info
        };
        let log_summary = format!(
            "metadata_inspector inspected file={} format={} mime={} bytes={} mismatch={} trust={:?}",
            redact_sensitive_text(display_name),
            report.canonical_extension,
            report.mime_type,
            report.byte_size,
            report.extension_mismatch,
            report.trust,
        );
        self.record_metadata_audit_and_log(
            active_tab_id,
            &session_id,
            trust,
            "metadata_inspector.inspect",
            severity,
            ActionOutcome::Succeeded,
            AuditOutcome::Allowed,
            log_summary,
        );

        Ok(report)
    }

    /// Clears the currently displayed file metadata inspection in [`browser_ui::HeadlessUiShell`]
    /// and logs a redacted audit/action-log entry.
    pub fn clear_file_metadata_inspection(&mut self) {
        self.ui.metadata_inspector_mut().active_file = None;
        self.ui.metadata_inspector_mut().last_error = None;
        let active_tab_id = self.tabs.active_tab().map(|tab| tab.id);
        let session_id = self.tabs.session_id().0.clone();
        self.record_metadata_audit_and_log(
            active_tab_id,
            &session_id,
            TrustLevel::UserDirect,
            "metadata_inspector.clear",
            ActionSeverity::Info,
            ActionOutcome::Succeeded,
            AuditOutcome::Allowed,
            "metadata_inspector cleared active file inspection".to_owned(),
        );
    }

    /// Selects a previously inspected file from [`browser_ui::FileMetadataInspectorModel::recent_files`]
    /// by index and republishes its summary (including assertive spoofing alert if applicable).
    pub fn select_recent_inspected_file(&mut self, index: usize) -> bool {
        let Some(selected) = self
            .ui
            .metadata_inspector()
            .recent_files
            .get(index)
            .cloned()
        else {
            return false;
        };
        self.ui.sync_inspected_file_metadata(selected);
        true
    }

    /// Clears all retained recent inspected file summaries from
    /// [`browser_ui::FileMetadataInspectorModel::recent_files`] and returns the count cleared.
    pub fn clear_recent_inspected_files(&mut self) -> usize {
        let cleared = self.ui.metadata_inspector().recent_files.len();
        self.ui.metadata_inspector_mut().recent_files.clear();
        self.ui.metadata_inspector_mut().active_file = None;
        self.ui.metadata_inspector_mut().last_error = None;
        let active_tab_id = self.tabs.active_tab().map(|tab| tab.id);
        let session_id = self.tabs.session_id().0.clone();
        self.record_metadata_audit_and_log(
            active_tab_id,
            &session_id,
            TrustLevel::UserDirect,
            "metadata_inspector.clear_recent",
            ActionSeverity::Info,
            ActionOutcome::Succeeded,
            AuditOutcome::Allowed,
            format!("metadata_inspector cleared recent_files count={cleared}"),
        );
        cleared
    }

    /// Executes a typed [`FileMetadataInspectorCommand`] emitted by
    /// [`browser_ui::FileMetadataInspectorModel`], strictly enforcing [`TrustLevel::UserDirect`],
    /// resolving registered or local files safely, and updating UI + AccessKit state.
    ///
    /// # Errors
    /// - Returns [`AgentError::TaintDenied`] if `operator_trust != TrustLevel::UserDirect` or
    ///   `intended_trust != TrustLevel::UserDirect`.
    /// - Returns [`AgentError::Protocol`] if the file reference cannot be resolved, contains
    ///   path traversal (`..`), or exceeds [`MAX_CONVERSION_INPUT_BYTES`].
    pub fn handle_metadata_inspector_command(
        &mut self,
        command: FileMetadataInspectorCommand,
        operator_trust: TrustLevel,
    ) -> Result<MetadataInspectorCommandOutcome, AgentError> {
        let active_tab_id = self.tabs.active_tab().map(|tab| tab.id);
        let session_id = self.tabs.session_id().0.clone();

        if operator_trust != TrustLevel::UserDirect {
            let reason = "only direct local human operators (TrustLevel::UserDirect) may dispatch metadata inspector commands".to_owned();
            self.ui.metadata_inspector_mut().last_error = Some(reason.clone());
            self.record_metadata_audit_and_log(
                active_tab_id,
                &session_id,
                operator_trust,
                "metadata_inspector.command",
                ActionSeverity::Blocked,
                ActionOutcome::DeniedByPolicy,
                AuditOutcome::Denied {
                    reason: reason.clone(),
                },
                format!("Denied metadata inspector command for trust={operator_trust:?}"),
            );
            return Err(AgentError::TaintDenied(reason));
        }

        match command {
            FileMetadataInspectorCommand::InspectFile {
                file_ref,
                intended_trust,
            } => {
                if intended_trust != TrustLevel::UserDirect {
                    let reason = "metadata inspector InspectFile command requires TrustLevel::UserDirect provenance".to_owned();
                    self.ui.metadata_inspector_mut().last_error = Some(reason.clone());
                    self.record_metadata_audit_and_log(
                        active_tab_id,
                        &session_id,
                        intended_trust,
                        "metadata_inspector.inspect_file",
                        ActionSeverity::Blocked,
                        ActionOutcome::DeniedByPolicy,
                        AuditOutcome::Denied {
                            reason: reason.clone(),
                        },
                        format!("Denied InspectFile with intended_trust={intended_trust:?}"),
                    );
                    return Err(AgentError::TaintDenied(reason));
                }

                if let Some(record) = self.inspectable_files.get(&file_ref).cloned() {
                    let report = self.inspect_file_metadata(
                        &record.bytes,
                        Some(&record.file_name),
                        record.trust,
                        record.provenance,
                    )?;
                    return Ok(MetadataInspectorCommandOutcome::Inspected {
                        file_ref,
                        report: Box::new(report),
                    });
                }

                let path = Path::new(&file_ref);
                if has_parent_dir_traversal(path) {
                    let msg =
                        "file path must not contain parent-directory traversal ('..')".to_owned();
                    self.ui.metadata_inspector_mut().last_error = Some(msg.clone());
                    return Err(AgentError::Protocol(msg));
                }

                let Ok(meta) = std::fs::metadata(path) else {
                    let msg = format!(
                        "file reference '{}' not found in inspectable registry or local filesystem",
                        redact_sensitive_text(&file_ref)
                    );
                    self.ui.metadata_inspector_mut().last_error = Some(msg.clone());
                    return Err(AgentError::Protocol(msg));
                };
                if !meta.is_file() {
                    let msg = "file reference does not point to a regular file".to_owned();
                    self.ui.metadata_inspector_mut().last_error = Some(msg.clone());
                    return Err(AgentError::Protocol(msg));
                }
                let max_bytes = u64::try_from(MAX_CONVERSION_INPUT_BYTES).unwrap_or(u64::MAX);
                if meta.len() > max_bytes {
                    let msg = format!(
                        "local file ({} bytes) exceeds metadata inspection limit ({MAX_CONVERSION_INPUT_BYTES} bytes)",
                        meta.len()
                    );
                    self.ui.metadata_inspector_mut().last_error = Some(msg.clone());
                    return Err(AgentError::Protocol(msg));
                }
                let bytes = std::fs::read(path).map_err(|err| {
                    let msg = format!("failed to read local file for metadata inspection: {err}");
                    self.ui.metadata_inspector_mut().last_error = Some(msg.clone());
                    AgentError::Protocol(msg)
                })?;
                let file_name = path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or(&file_ref);
                let report = self.inspect_file_metadata(
                    &bytes,
                    Some(file_name),
                    TrustLevel::UntrustedWebContent,
                    format!("local_file:{}", redact_sensitive_text(file_name)),
                )?;
                Ok(MetadataInspectorCommandOutcome::Inspected {
                    file_ref,
                    report: Box::new(report),
                })
            }
            FileMetadataInspectorCommand::ClearInspection => {
                self.clear_file_metadata_inspection();
                Ok(MetadataInspectorCommandOutcome::Cleared)
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn record_metadata_audit_and_log(
        &mut self,
        tab_id: Option<TabId>,
        session_id: &str,
        trust: TrustLevel,
        action_kind: &str,
        severity: ActionSeverity,
        action_outcome: ActionOutcome,
        audit_outcome: AuditOutcome,
        summary: String,
    ) {
        let mut audit = AuditRecord::new(
            self.actor_for_trust(trust),
            trust,
            AuditEventKind::SensitiveAction,
            audit_outcome,
            summary.clone(),
        );
        if let Some(id) = tab_id {
            audit = audit.with_tab_id(id);
        }
        self.orchestrator.audit_sink().record(audit);

        let segment = if trust == TrustLevel::UserDirect {
            ActionActorSegment::Human
        } else {
            ActionActorSegment::AiAgent
        };
        let mut entry =
            BrowserActionLogEntry::new(segment, action_kind, summary, severity, action_outcome)
                .with_session_id(session_id)
                .with_trust_level(trust)
                .with_tag("metadata_inspector");
        if let Some(id) = tab_id {
            entry = entry.with_tab_id(id.0);
        }
        self.record_action_log(entry);
    }
}
