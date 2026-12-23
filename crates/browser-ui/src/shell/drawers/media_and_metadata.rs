use browser_core::CoreError;

use crate::accessibility::StatusAnnouncement;
use crate::input::ShellActionCommand;
use crate::media_editor_ui::{
    LoadedMediaCaptureSummary, PostCaptureMediaEditCommand, PostCaptureMediaEditorModel,
};
use crate::metadata_inspector_ui::{
    FileMetadataInspectorCommand, FileMetadataInspectorModel, InspectedFileSummary,
};

use super::super::HeadlessUiShell;

impl HeadlessUiShell {
    /// Returns the Post-Capture Screenshot & Video Editor model.
    #[must_use]
    pub const fn media_editor(&self) -> &PostCaptureMediaEditorModel {
        &self.media_editor
    }

    /// Returns mutable access to the Post-Capture Screenshot & Video Editor model.
    pub fn media_editor_mut(&mut self) -> &mut PostCaptureMediaEditorModel {
        &mut self.media_editor
    }

    /// Loads a screenshot or video capture summary into [`Self::media_editor`], emits a polite
    /// live-region announcement, and publishes an updated accessibility snapshot.
    pub fn load_media_capture(&mut self, summary: LoadedMediaCaptureSummary) {
        let label = format!(
            "Loaded {} '{}' ({}x{}) into Post-Capture Media Editor",
            summary.kind.label(),
            summary.capture_id,
            summary.source_width,
            summary.source_height
        );
        self.media_editor.load_capture(summary);
        self.announcement_sequence = self.announcement_sequence.saturating_add(1);
        let lang = self.settings.sanitized_ui_language();
        self.latest_announcement =
            StatusAnnouncement::polite(label, self.announcement_sequence).with_lang(lang);
        self.publish_accessibility_snapshot();
    }

    /// Queues a [`PostCaptureMediaEditCommand`] onto the additive shell command queue and
    /// publishes an updated accessibility snapshot.
    pub fn push_media_edit_command(&mut self, command: PostCaptureMediaEditCommand) {
        self.pending_shell_commands
            .push(ShellActionCommand::PostCaptureMediaEdit(command));
        self.publish_accessibility_snapshot();
    }

    /// Validates current post-capture media edits, queues [`PostCaptureMediaEditCommand::ApplyAndExport`],
    /// emits a polite status announcement, and publishes an updated accessibility snapshot.
    ///
    /// # Errors
    /// Returns [`CoreError::ConfigError`] if no capture is loaded or any edit parameter is invalid.
    pub fn apply_and_export_media_edit(
        &mut self,
    ) -> Result<PostCaptureMediaEditCommand, CoreError> {
        let cmd = self.media_editor.apply_and_export()?;
        self.announcement_sequence = self.announcement_sequence.saturating_add(1);
        let lang = self.settings.sanitized_ui_language();
        let message = self
            .media_editor
            .last_export_status
            .clone()
            .unwrap_or_else(|| "Queued post-capture media export".to_owned());
        self.latest_announcement =
            StatusAnnouncement::polite(message, self.announcement_sequence).with_lang(lang);
        self.push_media_edit_command(cmd.clone());
        Ok(cmd)
    }

    /// Resets post-capture media edits to source defaults and queues
    /// [`PostCaptureMediaEditCommand::ResetEdits`] if a capture is loaded.
    pub fn reset_media_edits(&mut self) -> Option<PostCaptureMediaEditCommand> {
        let cmd = self.media_editor.reset_edits()?;
        self.announcement_sequence = self.announcement_sequence.saturating_add(1);
        let lang = self.settings.sanitized_ui_language();
        self.latest_announcement = StatusAnnouncement::polite(
            "Reset post-capture media edits to source defaults",
            self.announcement_sequence,
        )
        .with_lang(lang);
        self.push_media_edit_command(cmd.clone());
        Some(cmd)
    }

    /// Returns the Universal File Metadata & Properties Inspector model.
    #[must_use]
    pub const fn metadata_inspector(&self) -> &FileMetadataInspectorModel {
        &self.metadata_inspector
    }

    /// Returns mutable access to the Universal File Metadata & Properties Inspector model.
    pub fn metadata_inspector_mut(&mut self) -> &mut FileMetadataInspectorModel {
        &mut self.metadata_inspector
    }

    /// Queues a [`FileMetadataInspectorCommand`] onto the additive shell command queue and
    /// publishes an updated accessibility snapshot.
    pub fn push_metadata_inspector_command(&mut self, command: FileMetadataInspectorCommand) {
        self.pending_shell_commands
            .push(ShellActionCommand::FileMetadataInspect(command));
        self.publish_accessibility_snapshot();
    }

    /// Validates `file_ref`, queues a `UserDirect` [`FileMetadataInspectorCommand::InspectFile`],
    /// emits a polite announcement, and publishes an updated accessibility snapshot.
    ///
    /// # Errors
    /// Returns [`CoreError::ConfigError`] if `file_ref` is empty, too long, or contains control/bidi chars.
    pub fn request_file_metadata_inspection(
        &mut self,
        file_ref: &str,
    ) -> Result<FileMetadataInspectorCommand, CoreError> {
        let cmd = self.metadata_inspector.request_inspect_file(file_ref)?;
        self.announcement_sequence = self.announcement_sequence.saturating_add(1);
        let lang = self.settings.sanitized_ui_language();
        self.latest_announcement = StatusAnnouncement::polite(
            format!("Requested metadata inspection for {}", file_ref.trim()),
            self.announcement_sequence,
        )
        .with_lang(lang);
        self.push_metadata_inspector_command(cmd.clone());
        Ok(cmd)
    }

    /// Synchronizes an [`InspectedFileSummary`] into [`Self::metadata_inspector`], emitting an
    /// assertive alert announcement if `extension_mismatch == true` (possible format spoofing)
    /// or a polite status announcement otherwise.
    pub fn sync_inspected_file_metadata(&mut self, summary: InspectedFileSummary) {
        let mismatch = summary.extension_mismatch;
        self.metadata_inspector.set_active_inspection(summary);
        self.announcement_sequence = self.announcement_sequence.saturating_add(1);
        let lang = self.settings.sanitized_ui_language();
        let status = self
            .metadata_inspector
            .accessibility_summary()
            .status_summary;
        self.latest_announcement = if mismatch {
            StatusAnnouncement::assertive(status, self.announcement_sequence).with_lang(lang)
        } else {
            StatusAnnouncement::polite(status, self.announcement_sequence).with_lang(lang)
        };
        self.publish_accessibility_snapshot();
    }

    /// Clears the active inspected file summary and queues
    /// [`FileMetadataInspectorCommand::ClearInspection`].
    pub fn clear_file_metadata_inspection(&mut self) -> FileMetadataInspectorCommand {
        let cmd = self.metadata_inspector.clear_inspection();
        self.announcement_sequence = self.announcement_sequence.saturating_add(1);
        let lang = self.settings.sanitized_ui_language();
        self.latest_announcement = StatusAnnouncement::polite(
            "Cleared file metadata inspection",
            self.announcement_sequence,
        )
        .with_lang(lang);
        self.push_metadata_inspector_command(cmd.clone());
        cmd
    }
}
