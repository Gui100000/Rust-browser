use browser_core::{ActorIdentity, TrustLevel};
use file_normalizer::{
    FileMetadataReport, MediaEditRequest, MediaEditResult, MediaFormat, MediaMetadata,
    MetadataInspectionConfig,
};
use web_engine::WebEngineFactory;

use crate::governance_core::{edit_captured_media_inner, inspect_file_metadata_inner};
use crate::protocol::AgentError;

use super::AsyncSharedStateOrchestrator;

impl<F: WebEngineFactory> AsyncSharedStateOrchestrator<F> {
    /// Applies post-capture screenshot/video edits (zoom/crop, dimension resize, video FPS
    /// retiming) and universal format export through [`file_normalizer::PostCaptureMediaEditor`].
    ///
    /// Enforces monotonic [`TrustLevel`] taint preservation (`request.trust.min(caller_trust)`),
    /// active [`browser_core::DeviceFormFactor`] -> [`file_normalizer::DeviceClass`] fallback
    /// policy (failing closed on `Phone`/`Tablet` for external codecs and returning shell-free
    /// `RequiresDesktopConverterFallback` descriptors on `Desktop`), bounded payload limits, and
    /// redacted non-pausable [`browser_core::AuditSink`] logging.
    ///
    /// # Errors
    /// - Returns [`AgentError::TaintDenied`] if an external codec export is attempted on a mobile
    ///   or tablet device form factor.
    /// - Returns [`AgentError::Protocol`] if payload decoding, dimension/FPS bounds, or format
    ///   conversion fails.
    pub fn edit_captured_media(
        &self,
        request: MediaEditRequest,
        actor: ActorIdentity,
        caller_trust: TrustLevel,
    ) -> Result<MediaEditResult, AgentError> {
        let form_factor = self.read_core().device_form_factor;
        edit_captured_media_inner(
            &self.services,
            form_factor,
            self.active_tab_id(),
            &actor,
            caller_trust,
            None,
            "edit_captured_media",
            request,
        )
    }

    /// Inspects arbitrary file bytes using [`file_normalizer::FileMetadataInspector`], returning
    /// a comprehensive [`FileMetadataReport`] with format detection, extension-spoofing detection,
    /// SHA-256 digest, monotonic [`TrustLevel`], format-specific properties, and bounded/redacted
    /// embedded metadata.
    ///
    /// # Errors
    /// Returns [`AgentError::Protocol`] if `bytes` exceeds
    /// [`file_normalizer::MAX_CONVERSION_INPUT_BYTES`].
    pub fn inspect_file_metadata(
        &self,
        bytes: &[u8],
        file_name: Option<&str>,
        source_label: Option<&str>,
        actor: ActorIdentity,
        caller_trust: TrustLevel,
    ) -> Result<FileMetadataReport, AgentError> {
        inspect_file_metadata_inner(
            &self.services,
            self.active_tab_id(),
            &actor,
            caller_trust,
            None,
            bytes,
            None,
            file_name,
            source_label,
            None,
            None,
        )
    }

    /// Inspects arbitrary file bytes with explicit optional format, media hints, and custom
    /// sanitized [`MetadataInspectionConfig`].
    ///
    /// # Errors
    /// Returns [`AgentError::Protocol`] if `bytes` exceeds
    /// [`file_normalizer::MAX_CONVERSION_INPUT_BYTES`].
    #[allow(clippy::too_many_arguments)]
    pub fn inspect_file_metadata_with_config(
        &self,
        bytes: &[u8],
        declared_format: Option<&MediaFormat>,
        file_name: Option<&str>,
        source_label: Option<&str>,
        media_hint: Option<&MediaMetadata>,
        config: Option<MetadataInspectionConfig>,
        actor: ActorIdentity,
        caller_trust: TrustLevel,
    ) -> Result<FileMetadataReport, AgentError> {
        inspect_file_metadata_inner(
            &self.services,
            self.active_tab_id(),
            &actor,
            caller_trust,
            None,
            bytes,
            declared_format,
            file_name,
            source_label,
            media_hint,
            config,
        )
    }
}
