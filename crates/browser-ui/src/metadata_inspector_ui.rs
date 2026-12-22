//! Toolkit-agnostic UI state, commands, accessibility summaries, and responsive WCAG 2.2
//! layout geometry for the **Universal File Metadata & Properties Inspector UI**.
//!
//! Mirrors the `file-normalizer` metadata inspector semantics without introducing any dependency
//! on `file-normalizer`, keeping `browser-ui` strictly decoupled and portable:
//! - Surfaces file name, detected format, canonical extension, MIME type, byte size, SHA-256
//!   digest, [`browser_core::TrustLevel`], and provenance label.
//! - Surfaces an explicit format-spoofing warning badge whenever `extension_mismatch == true`.
//! - Bounds and sanitizes format-specific property key-values and embedded metadata entries
//!   against control-character and Unicode bidi-override injection.
//! - Every inspection request command carries [`browser_core::TrustLevel::UserDirect`].

use browser_core::{CoreError, DeviceFormFactor, TrustLevel, default_ui_language};
use serde::{Deserialize, Serialize};

use crate::layout::{Rect, ResponsiveLayout};

/// Maximum number of recent inspected file summaries retained in [`FileMetadataInspectorModel`].
pub const MAX_RECENT_INSPECTED_FILES: usize = 16;

/// Maximum number of format-specific property key-value entries retained per inspected file.
pub const MAX_UI_METADATA_PROPERTIES: usize = 64;

/// Maximum number of sanitized embedded metadata entries retained per inspected file.
pub const MAX_UI_EMBEDDED_METADATA_ENTRIES: usize = 64;

/// Maximum character length of a single sanitized metadata text field displayed in the UI.
pub const MAX_UI_METADATA_FIELD_CHARS: usize = 512;

/// Maximum character length for a file reference submitted to [`FileMetadataInspectorCommand::InspectFile`].
pub const MAX_INSPECT_FILE_REF_CHARS: usize = 1024;

/// Warning badge text displayed when magic-byte format detection disagrees with the filename extension.
pub const EXTENSION_MISMATCH_WARNING_BADGE: &str =
    "Warning: File extension does not match detected content format (possible spoofing)";

const fn is_bidi_or_format_char(ch: char) -> bool {
    matches!(
        ch,
        '\u{061C}'
            | '\u{200E}'
            | '\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2066}'..='\u{2069}'
            | '\u{FEFF}'
    )
}

/// Strips control characters and Unicode bidi/format overrides and bounds output to `max_chars`.
#[must_use]
fn sanitize_ui_field(raw: &str, max_chars: usize) -> String {
    raw.chars()
        .filter(|c| !c.is_control() && !is_bidi_or_format_char(*c))
        .take(max_chars)
        .collect()
}

/// A single format-specific property key-value pair (image, video, audio, document, or archive).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MetadataPropertyEntry {
    /// Sanitized property name (e.g., `"Resolution"`, `"Frame Rate"`, `"Sample Rate"`, `"Pages"`).
    pub key: String,
    /// Sanitized property value (e.g., `"1920x1080"`, `"30 fps"`, `"48000 Hz"`, `"12"`).
    pub value: String,
}

impl MetadataPropertyEntry {
    /// Creates a sanitized, bounded [`MetadataPropertyEntry`].
    #[must_use]
    pub fn new(key: impl AsRef<str>, value: impl AsRef<str>) -> Self {
        Self {
            key: sanitize_ui_field(key.as_ref(), 128),
            value: sanitize_ui_field(value.as_ref(), MAX_UI_METADATA_FIELD_CHARS),
        }
    }
}

/// A bounded, sanitized embedded metadata entry extracted from a file header or container.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SanitizedEmbeddedMetadataEntry {
    /// Sanitized embedded metadata key (e.g., `"Author"`, `"title"`, `"description"`).
    pub key: String,
    /// Sanitized (and optionally redacted) embedded metadata value.
    pub value: String,
    /// Extractor source tag (e.g., `"png:tEXt"`, `"html:meta"`, `"pdf:Info"`).
    pub source: String,
    /// Whether secret/token redaction modified or masked this value.
    #[serde(default)]
    pub redacted: bool,
}

impl SanitizedEmbeddedMetadataEntry {
    /// Creates a sanitized, bounded [`SanitizedEmbeddedMetadataEntry`].
    #[must_use]
    pub fn new(
        key: impl AsRef<str>,
        value: impl AsRef<str>,
        source: impl AsRef<str>,
        redacted: bool,
    ) -> Self {
        Self {
            key: sanitize_ui_field(key.as_ref(), 128),
            value: sanitize_ui_field(value.as_ref(), MAX_UI_METADATA_FIELD_CHARS),
            source: sanitize_ui_field(source.as_ref(), 64),
            redacted,
        }
    }
}

/// Toolkit-agnostic summary of an inspected file's metadata, security posture, and properties.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InspectedFileSummary {
    /// Display file name (sanitized against bidi/control spoofing).
    pub file_name: String,
    /// Detected canonical format name (e.g., `"png"`, `"pdf"`, `"avi_png"`, `"zip"`).
    pub detected_format: String,
    /// Canonical file extension without leading dot (e.g., `"png"`, `"pdf"`).
    pub canonical_extension: String,
    /// Canonical MIME type (e.g., `"image/png"`, `"application/pdf"`).
    pub mime_type: String,
    /// `true` when the filename extension disagrees with the magic-byte detected format.
    #[serde(default)]
    pub extension_mismatch: bool,
    /// Exact payload size in bytes.
    pub byte_size: u64,
    /// Lowercase hexadecimal SHA-256 digest of the inspected file bytes.
    pub sha256_hex: String,
    /// Provenance trust level associated with this file.
    pub trust_level: TrustLevel,
    /// Human-readable provenance label (e.g., `"download:https://example.org/report.pdf"`).
    pub provenance_label: String,
    /// Optional image/video/audio/document/archive property key-value pairs (bounded).
    #[serde(default)]
    pub properties: Vec<MetadataPropertyEntry>,
    /// Bounded, sanitized embedded metadata entries extracted from file headers/containers.
    #[serde(default)]
    pub embedded_metadata: Vec<SanitizedEmbeddedMetadataEntry>,
}

impl InspectedFileSummary {
    /// Returns a sanitized and bounded copy of this [`InspectedFileSummary`].
    #[must_use]
    pub fn sanitized(self) -> Self {
        Self {
            file_name: sanitize_ui_field(&self.file_name, MAX_UI_METADATA_FIELD_CHARS),
            detected_format: sanitize_ui_field(&self.detected_format, 64),
            canonical_extension: sanitize_ui_field(&self.canonical_extension, 32),
            mime_type: sanitize_ui_field(&self.mime_type, 128),
            extension_mismatch: self.extension_mismatch,
            byte_size: self.byte_size,
            sha256_hex: sanitize_ui_field(&self.sha256_hex, 64),
            trust_level: self.trust_level,
            provenance_label: sanitize_ui_field(
                &self.provenance_label,
                MAX_UI_METADATA_FIELD_CHARS,
            ),
            properties: self
                .properties
                .into_iter()
                .take(MAX_UI_METADATA_PROPERTIES)
                .map(|entry| MetadataPropertyEntry::new(entry.key, entry.value))
                .collect(),
            embedded_metadata: self
                .embedded_metadata
                .into_iter()
                .take(MAX_UI_EMBEDDED_METADATA_ENTRIES)
                .map(|entry| {
                    SanitizedEmbeddedMetadataEntry::new(
                        entry.key,
                        entry.value,
                        entry.source,
                        entry.redacted,
                    )
                })
                .collect(),
        }
    }

    /// Returns the spoofing warning badge text when [`Self::extension_mismatch`] is `true`.
    #[must_use]
    pub const fn spoofing_warning_badge(&self) -> Option<&'static str> {
        if self.extension_mismatch {
            Some(EXTENSION_MISMATCH_WARNING_BADGE)
        } else {
            None
        }
    }
}

/// Typed `UserDirect`-intended UI command emitted by [`FileMetadataInspectorModel`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "command", rename_all = "snake_case")]
pub enum FileMetadataInspectorCommand {
    /// Requests metadata & properties inspection for `file_ref` with explicit human provenance.
    InspectFile {
        /// File identifier, download ID, or path reference to inspect.
        file_ref: String,
        /// Provenance trust level intended by the human UI (`TrustLevel::UserDirect`).
        intended_trust: TrustLevel,
    },
    /// Clears the active file metadata inspection from the inspector panel.
    ClearInspection,
}

/// Accessible summary of [`FileMetadataInspectorModel`] included in [`crate::AccessibilitySnapshot`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileMetadataInspectorAccessibilitySummary {
    /// Whether a file summary is currently displayed in the inspector.
    pub has_active_inspection: bool,
    /// Active inspected file name, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_file_name: Option<String>,
    /// Detected canonical format name for the active file, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detected_format: Option<String>,
    /// `true` when the active file exhibits a magic-byte vs filename extension mismatch.
    pub extension_mismatch_warning: bool,
    /// Concise screen-reader status summary describing the active file or spoofing warning.
    pub status_summary: String,
    /// Count of retained recent inspected files.
    pub recent_file_count: usize,
}

/// Deterministic screen-space bounds for the Universal File Metadata Inspector controls across
/// Desktop, Tablet, and Phone (Portrait & Landscape, 100%/200% zoom).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct FileMetadataInspectorLayout {
    /// Outer container rectangle clamped within `safe_area_rect`.
    pub panel_rect: Rect,
    /// File reference input box rectangle (`>= 24px`).
    pub file_ref_input_rect: Rect,
    /// `Inspect File` submit button rectangle (`>= 24px`).
    pub inspect_button_rect: Rect,
    /// `Clear` button rectangle (`>= 24px`).
    pub clear_button_rect: Rect,
    /// Properties & embedded metadata scrollable summary rectangle (`>= 24px`).
    pub details_region_rect: Rect,
}

/// Toolkit-agnostic view model for the Universal File Metadata & Properties Inspector UI.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileMetadataInspectorModel {
    /// Currently inspected file summary, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_file: Option<InspectedFileSummary>,
    /// Bounded history of recently inspected files (most recent first).
    #[serde(default)]
    pub recent_files: Vec<InspectedFileSummary>,
    /// Editable file reference draft for triggering a new inspection.
    #[serde(default)]
    pub file_ref_draft: String,
    /// Most recent inline validation error message, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
    /// BCP 47 language tag for assistive technologies (WCAG 2.2 SC 3.1.1).
    #[serde(default = "browser_core::default_ui_language")]
    pub lang: String,
}

impl Default for FileMetadataInspectorModel {
    fn default() -> Self {
        Self {
            active_file: None,
            recent_files: Vec::new(),
            file_ref_draft: String::new(),
            last_error: None,
            lang: default_ui_language(),
        }
    }
}

impl FileMetadataInspectorModel {
    /// Updates the editable file reference draft without submitting yet.
    pub fn set_file_ref_draft(&mut self, draft: impl Into<String>) {
        self.file_ref_draft = draft.into();
    }

    /// Returns `true` when the active inspected file has `extension_mismatch == true`.
    #[must_use]
    pub fn is_extension_mismatch_warning_active(&self) -> bool {
        self.active_file
            .as_ref()
            .is_some_and(|summary| summary.extension_mismatch)
    }

    /// Returns the spoofing warning badge text if the active inspected file has an extension mismatch.
    #[must_use]
    pub fn spoofing_warning_badge(&self) -> Option<&'static str> {
        self.active_file
            .as_ref()
            .and_then(InspectedFileSummary::spoofing_warning_badge)
    }

    /// Synchronizes a newly inspected [`InspectedFileSummary`] into the model, sanitizing and
    /// bounding all fields and updating the bounded [`Self::recent_files`] history.
    pub fn set_active_inspection(&mut self, summary: InspectedFileSummary) {
        let sanitized = summary.sanitized();
        self.recent_files.retain(|existing| {
            !(existing.file_name == sanitized.file_name
                && existing.sha256_hex == sanitized.sha256_hex)
        });
        self.recent_files.insert(0, sanitized.clone());
        self.recent_files.truncate(MAX_RECENT_INSPECTED_FILES);
        self.active_file = Some(sanitized);
        self.last_error = None;
    }

    /// Selects a previously inspected file from [`Self::recent_files`] by index.
    pub fn select_recent_file(&mut self, index: usize) -> bool {
        let Some(selected) = self.recent_files.get(index).cloned() else {
            return false;
        };
        self.active_file = Some(selected);
        self.last_error = None;
        true
    }

    /// Validates `file_ref` and emits a `UserDirect` [`FileMetadataInspectorCommand::InspectFile`].
    ///
    /// # Errors
    /// Returns [`CoreError::ConfigError`] if `file_ref` is empty, exceeds
    /// [`MAX_INSPECT_FILE_REF_CHARS`], or contains control/bidi characters.
    pub fn request_inspect_file(
        &mut self,
        file_ref: &str,
    ) -> Result<FileMetadataInspectorCommand, CoreError> {
        if file_ref
            .chars()
            .any(|c| c.is_control() || is_bidi_or_format_char(c))
        {
            let msg = "File reference must not contain control or bidi characters".to_owned();
            self.last_error = Some(msg.clone());
            return Err(CoreError::ConfigError(msg));
        }
        let trimmed = file_ref.trim();
        if trimmed.is_empty() {
            let msg = "File reference cannot be empty".to_owned();
            self.last_error = Some(msg.clone());
            return Err(CoreError::ConfigError(msg));
        }
        if trimmed.chars().count() > MAX_INSPECT_FILE_REF_CHARS {
            let msg = format!(
                "File reference exceeds maximum length of {MAX_INSPECT_FILE_REF_CHARS} characters"
            );
            self.last_error = Some(msg.clone());
            return Err(CoreError::ConfigError(msg));
        }
        self.file_ref_draft = trimmed.to_owned();
        self.last_error = None;
        Ok(FileMetadataInspectorCommand::InspectFile {
            file_ref: trimmed.to_owned(),
            intended_trust: TrustLevel::UserDirect,
        })
    }

    /// Validates and submits [`Self::file_ref_draft`].
    ///
    /// # Errors
    /// Returns [`CoreError::ConfigError`] if the draft is empty or invalid.
    pub fn submit_file_ref_draft(&mut self) -> Result<FileMetadataInspectorCommand, CoreError> {
        let draft = self.file_ref_draft.clone();
        self.request_inspect_file(&draft)
    }

    /// Clears the active inspected file summary and emits [`FileMetadataInspectorCommand::ClearInspection`].
    pub fn clear_inspection(&mut self) -> FileMetadataInspectorCommand {
        self.active_file = None;
        self.last_error = None;
        FileMetadataInspectorCommand::ClearInspection
    }

    /// Builds a [`FileMetadataInspectorAccessibilitySummary`] for [`crate::AccessibilitySnapshot`].
    #[must_use]
    pub fn accessibility_summary(&self) -> FileMetadataInspectorAccessibilitySummary {
        let status_summary = if let Some(active) = &self.active_file {
            if active.extension_mismatch {
                format!(
                    "{}: {} detected as {} ({}, {} bytes)",
                    EXTENSION_MISMATCH_WARNING_BADGE,
                    active.file_name,
                    active.detected_format,
                    active.mime_type,
                    active.byte_size
                )
            } else {
                format!(
                    "{} — {} ({}, {} bytes, trust {})",
                    active.file_name,
                    active.detected_format,
                    active.mime_type,
                    active.byte_size,
                    active.trust_level
                )
            }
        } else {
            "No file currently inspected".to_owned()
        };

        FileMetadataInspectorAccessibilitySummary {
            has_active_inspection: self.active_file.is_some(),
            active_file_name: self.active_file.as_ref().map(|f| f.file_name.clone()),
            detected_format: self.active_file.as_ref().map(|f| f.detected_format.clone()),
            extension_mismatch_warning: self.is_extension_mismatch_warning_active(),
            status_summary,
            recent_file_count: self.recent_files.len(),
        }
    }

    /// Computes responsive [`FileMetadataInspectorLayout`] bounds across Desktop, Tablet, and
    /// Phone (Portrait & Landscape, 100%/200% zoom), guaranteeing `>= 24px` WCAG 2.2 SC 2.5.8
    /// touch targets for every interactive control without overflowing `panel_rect`.
    #[must_use]
    pub fn compute_layout(&self, layout: &ResponsiveLayout) -> FileMetadataInspectorLayout {
        let safe = layout.safe_area_rect;
        if safe.is_empty() {
            return FileMetadataInspectorLayout::default();
        }

        let min_target = layout.min_touch_target_px.max(24);
        let panel_rect = match layout.form_factor {
            DeviceFormFactor::Phone => {
                let host = if !layout.web_viewport_rect.is_empty()
                    && layout.web_viewport_rect.height >= min_target.saturating_mul(3)
                {
                    layout.web_viewport_rect
                } else {
                    safe
                };
                let preferred_h = (host.height * 4) / 5;
                let panel_h = preferred_h
                    .max(min_target.saturating_mul(4))
                    .min(host.height);
                let panel_y = host.bottom().saturating_sub(panel_h);
                Rect::new(host.x, panel_y, host.width, panel_h)
            }
            DeviceFormFactor::Tablet | DeviceFormFactor::Desktop => {
                let preferred_w = match layout.form_factor {
                    DeviceFormFactor::Desktop => 380_u32,
                    DeviceFormFactor::Tablet | DeviceFormFactor::Phone => 340_u32,
                };
                let panel_w = preferred_w.min(safe.width);
                let panel_x = safe.right().saturating_sub(panel_w);
                Rect::new(panel_x, safe.y, panel_w, safe.height)
            }
        };

        let pad = 12_u32
            .min(panel_rect.width / 10)
            .min(panel_rect.height / 10);
        let gap = 8_u32.min(panel_rect.height / 20);
        let inner_x = panel_rect.x.saturating_add(pad);
        let inner_w = panel_rect
            .width
            .saturating_sub(pad.saturating_mul(2))
            .max(min_target.min(panel_rect.width));
        let inner_h = panel_rect.height.saturating_sub(pad.saturating_mul(2));

        let slot_h = min_target
            .min(inner_h.saturating_sub(gap.saturating_mul(2)) / 3)
            .max(24_u32.min(inner_h / 3).max(1));
        let row0_y = panel_rect.y.saturating_add(pad);
        let row1_y = row0_y.saturating_add(slot_h).saturating_add(gap);
        let row2_y = row1_y.saturating_add(slot_h).saturating_add(gap);

        let half_w = inner_w.saturating_sub(gap) / 2;
        let right_x = inner_x.saturating_add(half_w).saturating_add(gap);
        let right_w = inner_w.saturating_sub(half_w.saturating_add(gap));
        let details_h = panel_rect
            .bottom()
            .saturating_sub(pad)
            .saturating_sub(row2_y)
            .max(slot_h)
            .min(panel_rect.bottom().saturating_sub(row2_y));

        FileMetadataInspectorLayout {
            panel_rect,
            file_ref_input_rect: Rect::new(inner_x, row0_y, inner_w, slot_h),
            inspect_button_rect: Rect::new(inner_x, row1_y, half_w, slot_h),
            clear_button_rect: Rect::new(right_x, row1_y, right_w, slot_h),
            details_region_rect: Rect::new(inner_x, row2_y, inner_w, details_h),
        }
    }
}

#[cfg(test)]
mod tests {
    use browser_core::ViewportSize;

    use crate::layout::SafeAreaInsets;

    use super::*;

    fn sample_summary(name: &str, mismatch: bool) -> InspectedFileSummary {
        InspectedFileSummary {
            file_name: name.to_owned(),
            detected_format: "png".to_owned(),
            canonical_extension: "png".to_owned(),
            mime_type: "image/png".to_owned(),
            extension_mismatch: mismatch,
            byte_size: 4096,
            sha256_hex: "a".repeat(64),
            trust_level: TrustLevel::UntrustedWebContent,
            provenance_label: "download:https://example.org/file".to_owned(),
            properties: vec![MetadataPropertyEntry::new("Resolution", "640x480")],
            embedded_metadata: vec![SanitizedEmbeddedMetadataEntry::new(
                "Author", "Alice", "png:tEXt", false,
            )],
        }
    }

    #[test]
    fn metadata_inspector_tracks_spoofing_warning_recent_bounds_and_commands() {
        let mut model = FileMetadataInspectorModel::default();
        assert!(!model.is_extension_mismatch_warning_active());
        assert!(model.spoofing_warning_badge().is_none());

        model.set_file_ref_draft("  /tmp/invoice.pdf  ");
        let cmd = model
            .submit_file_ref_draft()
            .expect("valid file ref command");
        assert_eq!(
            cmd,
            FileMetadataInspectorCommand::InspectFile {
                file_ref: "/tmp/invoice.pdf".to_owned(),
                intended_trust: TrustLevel::UserDirect,
            }
        );

        // Reject bidi-spoofed file references fail-closed.
        assert!(model.request_inspect_file("report\u{202E}fdp.exe").is_err());
        assert!(model.last_error.is_some());

        // Set an extension-mismatched file and verify spoofing warning & sanitization.
        let mut spoofed = sample_summary("photo\u{202E}.jpg", true);
        spoofed.sha256_hex = "b".repeat(64);
        model.set_active_inspection(spoofed);
        assert!(model.is_extension_mismatch_warning_active());
        assert_eq!(
            model.spoofing_warning_badge(),
            Some(EXTENSION_MISMATCH_WARNING_BADGE)
        );
        assert_eq!(
            model.active_file.as_ref().map(|f| f.file_name.as_str()),
            Some("photo.jpg")
        );

        // Recent list is bounded to MAX_RECENT_INSPECTED_FILES.
        for idx in 0..(MAX_RECENT_INSPECTED_FILES + 5) {
            let mut s = sample_summary(&format!("file_{idx}.png"), false);
            s.sha256_hex = format!("{idx:064x}");
            model.set_active_inspection(s);
        }
        assert_eq!(model.recent_files.len(), MAX_RECENT_INSPECTED_FILES);

        let clear = model.clear_inspection();
        assert_eq!(clear, FileMetadataInspectorCommand::ClearInspection);
        assert!(model.active_file.is_none());
    }

    #[test]
    fn metadata_inspector_responsive_layout_enforces_24px_wcag_targets_across_matrix() {
        let model = FileMetadataInspectorModel::default();
        let matrix = [
            (ViewportSize::new(1440, 900, 1.0), 1.0_f32),
            (ViewportSize::new(1440, 900, 1.0), 2.0_f32),
            (ViewportSize::new(1024, 768, 2.0), 1.0_f32),
            (ViewportSize::new(1024, 768, 2.0), 2.0_f32),
            (ViewportSize::new(768, 1024, 2.0), 1.0_f32),
            (ViewportSize::new(768, 1024, 2.0), 2.0_f32),
            (ViewportSize::new(390, 844, 3.0), 1.0_f32),
            (ViewportSize::new(390, 844, 3.0), 2.0_f32),
            (ViewportSize::new(844, 390, 3.0), 1.0_f32),
            (ViewportSize::new(844, 390, 3.0), 2.0_f32),
        ];

        for (viewport, font_scale) in matrix {
            let responsive = ResponsiveLayout::from_viewport_and_font_scale(
                viewport,
                SafeAreaInsets::default(),
                None,
                font_scale,
            );
            let il = model.compute_layout(&responsive);
            for rect in [
                il.file_ref_input_rect,
                il.inspect_button_rect,
                il.clear_button_rect,
                il.details_region_rect,
            ] {
                assert!(
                    rect.width >= 24 && rect.height >= 24,
                    "WCAG 2.2 SC 2.5.8 target < 24px for {viewport:?} @ {font_scale}x: {rect:?}"
                );
                assert!(
                    rect.right() <= il.panel_rect.right()
                        && rect.bottom() <= il.panel_rect.bottom(),
                    "control overflows panel_rect for {viewport:?} @ {font_scale}x: {rect:?} vs {:?}",
                    il.panel_rect
                );
            }
        }
    }

    #[test]
    fn accessibility_summary_uses_plain_language_trust_label_for_all_variants() {
        let cases = [
            (
                TrustLevel::UntrustedWebContent,
                "trust untrusted web content",
                "UntrustedWebContent",
            ),
            (
                TrustLevel::ExternalToolOutput,
                "trust external tool output",
                "ExternalToolOutput",
            ),
            (TrustLevel::UserDirect, "trust user direct", "UserDirect"),
            (
                TrustLevel::TrustedSystem,
                "trust trusted system",
                "TrustedSystem",
            ),
        ];

        for (level, expected_fragment, debug_name) in cases {
            let mut model = FileMetadataInspectorModel::default();
            let mut file = sample_summary("report.png", false);
            file.trust_level = level;
            model.set_active_inspection(file);

            let summary = model.accessibility_summary();
            assert!(
                summary.status_summary.contains(expected_fragment),
                "expected plain-language trust fragment '{expected_fragment}' in '{}'",
                summary.status_summary
            );
            assert!(
                !summary.status_summary.contains(debug_name),
                "accessibility summary leaked raw Debug variant: {}",
                summary.status_summary
            );
        }

        // Preserve extension-mismatch warning branch unchanged.
        let mut mismatch_model = FileMetadataInspectorModel::default();
        mismatch_model.set_active_inspection(sample_summary("invoice.pdf", true));
        let mismatch_summary = mismatch_model.accessibility_summary();
        assert!(
            mismatch_summary
                .status_summary
                .starts_with(EXTENSION_MISMATCH_WARNING_BADGE)
        );
    }
}
