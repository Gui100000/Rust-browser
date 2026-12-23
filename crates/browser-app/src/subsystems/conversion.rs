//! Exact Copy/Selection export and Bidirectional Media & File Format Converter integration
//! for [`BrowserApp`].

use std::path::Path;

#[cfg(doc)]
use browser_core::DeviceFormFactor;
use browser_core::TabManager;
use browser_ui::UiShell;
use file_normalizer::NormalizerError;
use file_normalizer::converter::{
    BidirectionalFormatConverter, ConversionError, ConversionRequest, ConversionResult,
    DeviceClass, ExtractedMediaFrame, MediaFormat,
};
use file_normalizer::exact_copy::{
    AgentCopyPayload, ExactCopyExportConfig, ExactCopyScope, build_exact_copy,
    prepare_agent_copy_payload,
};
use web_engine::{DomNodeId, WebEngineBackend};

use crate::{AppHostTarget, BrowserApp};

impl BrowserApp {
    // =========================================================================
    // Exact Copy/Selection + Non-Rendering Markers + >10k Auto-Export
    // =========================================================================

    /// Extracts full-page select-all text from the active [`web_engine::PureRustWebEngine`]
    /// preserving 100% exact whitespace and indentation, annotates non-rendering/invisible
    /// character markers, and automatically exports untruncated artifacts to `export_dir` whenever
    /// content exceeds `config.max_inline_chars` (default `10_000` chars).
    ///
    /// # Errors
    /// Returns [`NormalizerError`] if exporting an oversized artifact to `export_dir` fails.
    pub fn copy_active_tab_select_all_for_agent(
        &self,
        export_dir: &Path,
        config: &ExactCopyExportConfig,
    ) -> Result<AgentCopyPayload, NormalizerError> {
        self.copy_exact_text_for_agent(None, ExactCopyScope::FullPageSelectAll, export_dir, config)
    }

    /// Extracts exact text for either a selected DOM subtree (`Some(node_id)`) or full-page
    /// select-all (`None`) from [`web_engine::PureRustWebEngine`], preserving 100% whitespace and
    /// indentation, annotating non-rendering/invisible character markers, and automatically
    /// exporting untruncated artifacts to `export_dir` whenever content exceeds
    /// `config.max_inline_chars` (default `10_000` chars).
    ///
    /// # Errors
    /// Returns [`NormalizerError`] if exporting an oversized artifact to `export_dir` fails.
    pub fn copy_exact_text_for_agent(
        &self,
        selection_node: Option<DomNodeId>,
        scope: ExactCopyScope,
        export_dir: &Path,
        config: &ExactCopyExportConfig,
    ) -> Result<AgentCopyPayload, NormalizerError> {
        let engine = self.orchestrator.engine();
        let raw_text = match selection_node {
            Some(node_id) => engine
                .extract_selection_exact_text(node_id)
                .unwrap_or_default(),
            None => engine.extract_select_all_exact_text(),
        };
        let source_uri = self
            .tabs
            .active_tab()
            .map(|tab| tab.url.clone())
            .filter(|url| !url.is_empty())
            .or_else(|| {
                let engine_url = engine.current_url();
                (!engine_url.is_empty()).then(|| engine_url.to_owned())
            });
        let doc = build_exact_copy(raw_text, scope, source_uri);
        prepare_agent_copy_payload(doc, export_dir, config)
    }

    // =========================================================================
    // Bidirectional Media & File Format Converter
    // =========================================================================

    /// Returns a shared reference to the wired [`BidirectionalFormatConverter`].
    #[must_use]
    pub const fn format_converter(&self) -> &BidirectionalFormatConverter {
        &self.format_converter
    }

    /// Computes the fail-closed [`DeviceClass`] for format conversion from both
    /// [`AppHostTarget`] and the active [`DeviceFormFactor`].
    ///
    /// Mobile hosts ([`AppHostTarget::Android`] and [`AppHostTarget::Ios`]) never resolve to
    /// [`DeviceClass::Desktop`], ensuring external codec fallback descriptors fail closed on
    /// mobile/tablet targets.
    #[must_use]
    pub fn device_class(&self) -> DeviceClass {
        let layout_class = DeviceClass::from(self.ui.layout().form_factor);
        match self.host_target {
            AppHostTarget::Desktop => layout_class,
            AppHostTarget::Android | AppHostTarget::Ios => match layout_class {
                DeviceClass::Phone => DeviceClass::Phone,
                DeviceClass::Tablet | DeviceClass::Desktop => DeviceClass::Tablet,
            },
        }
    }

    /// Converts a document, tabular data, image, audio, or video payload via
    /// [`BidirectionalFormatConverter`] while enforcing this [`BrowserApp`]'s fail-closed
    /// [`DeviceClass`] policy.
    ///
    /// If the caller supplies [`DeviceClass::Desktop`] on a mobile/tablet host or form factor,
    /// `device_class` is downgraded fail-closed to [`Self::device_class`] before conversion.
    ///
    /// # Errors
    /// Returns [`ConversionError`] (including [`ConversionError::MobileFallbackDenied`] on mobile
    /// or tablet targets for external codecs).
    pub fn convert_format(
        &self,
        request: &ConversionRequest,
    ) -> Result<ConversionResult, ConversionError> {
        let app_device_class = self.device_class();
        let mut effective_request = request.clone();
        if app_device_class.is_mobile_or_tablet() {
            effective_request.device_class = app_device_class;
        }
        self.format_converter.convert(&effective_request)
    }

    /// Extracts validated frames from a `PFS1` or `RIFF/AVI MPNG` video container payload via
    /// [`BidirectionalFormatConverter::extract_frames`].
    ///
    /// # Errors
    /// Returns [`ConversionError`] if the container is malformed or exceeds resource limits.
    pub fn extract_media_frames(
        &self,
        format: &MediaFormat,
        payload: &[u8],
    ) -> Result<Vec<ExtractedMediaFrame>, ConversionError> {
        self.format_converter.extract_frames(format, payload)
    }
}
