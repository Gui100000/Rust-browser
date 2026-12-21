//! End-to-end integration of Functional & Visual Site Description, Web Page Translation,
//! Bidirectional Format Conversion, and Granular Screenshot/Video Capture into [`BrowserApp`].

use std::path::Path;
use std::sync::Arc;

use browser_core::{
    ActionSensitivity, ActorIdentity, AuditEventKind, AuditOutcome, AuditRecord, CoreError,
    DeviceFormFactor, TabManager, TaintDecision, TrustLevel, VaultKeyHandle,
};
use browser_ui::{UiShell, ViewportOrientation as UiViewportOrientation};
use file_normalizer::NormalizerError;
use file_normalizer::converter::{
    BidirectionalFormatConverter, ConversionError, ConversionRequest, ConversionResult,
    DeviceClass, ExtractedMediaFrame, MediaFormat,
};
use file_normalizer::exact_copy::{
    AgentCopyPayload, ExactCopyExportConfig, ExactCopyScope, build_exact_copy,
    prepare_agent_copy_payload,
};
use media_describer::site_description::{
    ControlKind, ControlState, FunctionalVisualSiteDescriber, InteractiveFeatureDescriptor,
    SiteDescriptionAudience, SiteDescriptionInput, SiteDescriptionOptions, SiteDescriptionReport,
    ViewportDimensions, VisualBounds, VisualSectionDescriptor,
};
use web_engine::capture::{
    CaptureDeviceProfile, CaptureError, GranularScreenshotRequest, GranularScreenshotResult,
    GranularVideoRequest, ResolvedCaptureGeometry, ViewportOrientation as CaptureOrientation,
};
use web_engine::recorder::{CaptureOutcome, RecordingError, ViewportRecording};
use web_engine::translation::{
    AgentTranslationOverride, ByokLlmPageTranslator, ByokLlmTranslatorConfig,
    FallbackPageTranslator, HttpTranslationApiConfig, HttpTranslationApiProvider, LlmApiProtocol,
    PageTranslator, TranslatedPageResult, TranslationApiFormat, TranslationAudience,
    TranslationOverrideProvenance, TranslationTargetLanguage, WebPageTranslationEngine,
};
use web_engine::{
    AriaRole, DomNodeId, HttpFetcher, SemanticGraph, WebEngineBackend, WebEngineError,
};

use crate::{AppHostTarget, BrowserApp};

/// Maps a [`browser_ui::ViewportOrientation`] to [`web_engine::capture::ViewportOrientation`].
#[must_use]
pub const fn map_ui_orientation_to_capture(
    orientation: UiViewportOrientation,
) -> CaptureOrientation {
    match orientation {
        UiViewportOrientation::Landscape => CaptureOrientation::Landscape,
        UiViewportOrientation::Portrait => CaptureOrientation::Portrait,
    }
}

/// Maps a [`DeviceFormFactor`] to the corresponding [`CaptureDeviceProfile`].
#[must_use]
pub const fn map_form_factor_to_capture_profile(
    form_factor: DeviceFormFactor,
) -> CaptureDeviceProfile {
    match form_factor {
        DeviceFormFactor::Desktop => CaptureDeviceProfile::Desktop,
        DeviceFormFactor::Tablet => CaptureDeviceProfile::Tablet,
        DeviceFormFactor::Phone => CaptureDeviceProfile::Phone,
    }
}

const fn map_aria_role_to_control_kind(role: &AriaRole) -> Option<ControlKind> {
    match role {
        AriaRole::Button => Some(ControlKind::Button),
        AriaRole::Link => Some(ControlKind::Link),
        AriaRole::TextBox => Some(ControlKind::TextInput),
        AriaRole::CheckBox => Some(ControlKind::Checkbox),
        AriaRole::Radio => Some(ControlKind::Radio),
        AriaRole::ComboBox => Some(ControlKind::Select),
        AriaRole::Tab => Some(ControlKind::Tab),
        AriaRole::Search => Some(ControlKind::SearchBox),
        AriaRole::Form => Some(ControlKind::Form),
        AriaRole::Navigation => Some(ControlKind::Navigation),
        AriaRole::Dialog | AriaRole::Alert => Some(ControlKind::Dialog),
        _ => None,
    }
}

fn project_semantic_graph_to_site_input(
    graph: &SemanticGraph,
    viewport: ViewportDimensions,
) -> SiteDescriptionInput {
    let mut features = Vec::new();
    let mut sections = Vec::new();
    let mut active_modal = None;

    for (&node_id, node) in &graph.nodes {
        let states = node.aria_states();
        if states.hidden {
            continue;
        }
        let bounds = node.bounds.map_or_else(
            || VisualBounds::new(0.0, 0.0, viewport.width as f32, 32.0),
            |b| VisualBounds::new(b.x, b.y, b.width, b.height),
        );
        let is_overlay = matches!(node.role, AriaRole::Dialog | AriaRole::Alert);
        let region = bounds.classify_region(viewport, is_overlay);

        if is_overlay && active_modal.is_none() && !node.text.trim().is_empty() {
            active_modal = Some(node.text.clone());
        }

        if matches!(
            node.role,
            AriaRole::Main
                | AriaRole::Banner
                | AriaRole::Navigation
                | AriaRole::Region
                | AriaRole::Article
                | AriaRole::ContentInfo
                | AriaRole::Dialog
        ) {
            sections.push(VisualSectionDescriptor {
                heading: if node.text.trim().is_empty() {
                    format!("{:?}", node.role)
                } else {
                    node.text.clone()
                },
                region,
                bounds,
                summary: node.text.clone(),
                visual_style: format!("{:?}", node.role),
                feature_node_ids: node.children.iter().map(|id| id.0).collect(),
            });
        }

        if let Some(kind) = map_aria_role_to_control_kind(&node.role) {
            let label = if node.text.trim().is_empty() {
                node.attributes
                    .get("aria-label")
                    .cloned()
                    .unwrap_or_else(|| kind.human_label().to_owned())
            } else {
                node.text.clone()
            };
            features.push(InteractiveFeatureDescriptor {
                node_id: node_id.0,
                som_id: None,
                kind,
                label: label.clone(),
                purpose: format!("Interact with {} ({label})", kind.human_label()),
                bounds,
                region,
                state: ControlState {
                    enabled: !states.disabled,
                    focused: graph.focused_id == Some(node_id),
                    checked: states.checked,
                    expanded: states.expanded,
                    required: node.attributes.contains_key("required"),
                    value_preview: states.value,
                },
                visual_cues: Vec::new(),
                shortcut_hint: node.attributes.get("accesskey").cloned(),
            });
        }
    }

    SiteDescriptionInput {
        url: graph.url.clone(),
        title: graph.title.clone(),
        viewport,
        layout_summary: format!(
            "{}x{} viewport with {} section(s) and {} interactive feature(s)",
            viewport.width,
            viewport.height,
            sections.len(),
            features.len()
        ),
        sections,
        features,
        active_modal,
    }
}

impl BrowserApp {
    // =========================================================================
    // 1. Functional & Visual Site Description
    // =========================================================================

    /// Generates a prompt-injection-sanitized functional and visual site description from a
    /// caller-supplied [`SiteDescriptionInput`] and [`SiteDescriptionOptions`].
    #[must_use]
    pub fn describe_site(
        &self,
        input: &SiteDescriptionInput,
        options: SiteDescriptionOptions,
    ) -> SiteDescriptionReport {
        FunctionalVisualSiteDescriber.describe(input, &options)
    }

    /// Projects `graph` using the active UI viewport dimensions and generates a tailored
    /// [`SiteDescriptionReport`] via [`FunctionalVisualSiteDescriber`].
    #[must_use]
    pub fn describe_semantic_graph(
        &self,
        graph: &SemanticGraph,
        options: SiteDescriptionOptions,
    ) -> SiteDescriptionReport {
        let layout = self.ui.layout();
        let viewport = ViewportDimensions::new(layout.viewport.width, layout.viewport.height);
        let input = project_semantic_graph_to_site_input(graph, viewport);
        FunctionalVisualSiteDescriber.describe(&input, &options)
    }

    /// Extracts the active [`SemanticGraph`] from [`Self::web_engine`] and generates a
    /// prompt-injection-sanitized [`SiteDescriptionReport`] tailored for `audience` (`Human`,
    /// `AiAgent`, or `NonAgenticLlm`).
    #[must_use]
    pub fn describe_current_page(
        &self,
        audience: SiteDescriptionAudience,
    ) -> SiteDescriptionReport {
        let graph = self.orchestrator.engine().extract_semantic_graph();
        self.describe_semantic_graph(&graph, SiteDescriptionOptions::for_audience(audience))
    }

    // =========================================================================
    // 2. Web Page Translation Engine
    // =========================================================================

    fn install_translation_engine(&mut self, engine: WebPageTranslationEngine) {
        let shared = Arc::new(engine);
        self.orchestrator
            .set_translation_engine(Arc::clone(&shared));
        self.translation_engine = shared;
    }

    /// Replaces the active [`WebPageTranslationEngine`] (defaults to
    /// [`WebPageTranslationEngine::with_default_dictionary`]) in both [`BrowserApp`] and the
    /// underlying [`agent_mcp::SharedStateOrchestrator`].
    #[must_use]
    pub fn with_translation_engine(mut self, engine: WebPageTranslationEngine) -> Self {
        self.install_translation_engine(engine);
        self
    }

    /// Returns a shared reference to the wired [`WebPageTranslationEngine`].
    #[must_use]
    pub fn translation_engine(&self) -> &WebPageTranslationEngine {
        self.translation_engine.as_ref()
    }

    /// Constructs and attaches a live [`ByokLlmPageTranslator`] backed by `fetcher` and a
    /// zeroizing [`crate::BrowserApp::byok_vault`] credential callback for `key_handle`.
    ///
    /// Wraps the live provider in [`FallbackPageTranslator`] so callers can choose fail-closed
    /// error propagation (`fallback_to_dictionary = false`) or local dictionary fallback
    /// (`fallback_to_dictionary = true`). Enforces fail-closed [`browser_core::TaintFirewall`] verification on
    /// `trust` before wiring credentials and records a redacted [`AuditRecord`].
    ///
    /// # Errors
    /// Returns [`CoreError::ConfigError`] if `key_handle` targets a reserved internal namespace
    /// (such as `profile/`), or [`CoreError::TaintBlocked`] if `trust` is not permitted for
    /// credential access.
    pub fn configure_byok_llm_translator(
        &mut self,
        trust: TrustLevel,
        config: ByokLlmTranslatorConfig,
        key_handle: VaultKeyHandle,
        fetcher: Arc<dyn HttpFetcher>,
        fallback_to_dictionary: bool,
    ) -> Result<(), CoreError> {
        self.ensure_user_byok_handle(trust, "configure_byok_llm_translator", &key_handle)?;
        match self
            .byok_vault
            .evaluate_taint(trust, ActionSensitivity::CredentialAccess)
        {
            TaintDecision::Allow => {}
            TaintDecision::RequireHumanApproval { reason } | TaintDecision::Deny { reason } => {
                self.orchestrator.audit_sink().record(AuditRecord::new(
                    ActorIdentity::AnonymousUntrusted,
                    trust,
                    AuditEventKind::TaintDecision,
                    AuditOutcome::Denied {
                        reason: reason.clone(),
                    },
                    format!(
                        "configure_byok_llm_translator denied for handle={} trust={trust:?}",
                        key_handle.as_str()
                    ),
                ));
                return Err(CoreError::TaintBlocked(reason));
            }
        }

        let (header_name, value_prefix) = match config.protocol {
            LlmApiProtocol::OpenAiCompatible => {
                ("Authorization".to_owned(), Some("Bearer ".to_owned()))
            }
            LlmApiProtocol::AnthropicCompatible => ("x-api-key".to_owned(), None),
        };
        let credentials = self.build_vault_credential_provider(
            trust,
            key_handle.clone(),
            header_name,
            value_prefix,
        )?;
        let protocol = config.protocol;
        let provider = ByokLlmPageTranslator::new(fetcher, config).with_credentials(credentials);
        let wrapped = FallbackPageTranslator::new(Box::new(provider), fallback_to_dictionary);
        let policy = self.translation_engine.policy().clone();
        self.install_translation_engine(
            WebPageTranslationEngine::new(Box::new(wrapped)).with_policy(policy),
        );
        self.orchestrator.audit_sink().record(AuditRecord::new(
            ActorIdentity::Human,
            trust,
            AuditEventKind::SensitiveAction,
            AuditOutcome::Allowed,
            format!(
                "configured ByokLlmPageTranslator protocol={protocol:?} handle={} fallback={fallback_to_dictionary}",
                key_handle.as_str()
            ),
        ));
        Ok(())
    }

    /// Constructs and attaches a live [`HttpTranslationApiProvider`] (LibreTranslate or
    /// DeepL-compatible) backed by `fetcher` and an optional zeroizing
    /// [`crate::BrowserApp::byok_vault`] credential callback.
    ///
    /// Wraps the live provider in [`FallbackPageTranslator`] and records a redacted
    /// [`AuditRecord`]. When `key_handle` is `Some(_)`, enforces fail-closed [`browser_core::TaintFirewall`]
    /// verification on `trust` before wiring credentials.
    ///
    /// # Errors
    /// Returns [`CoreError::ConfigError`] if `key_handle` targets a reserved internal namespace
    /// (such as `profile/`), or [`CoreError::TaintBlocked`] if `trust` is not permitted for
    /// credential access.
    pub fn configure_http_translation_api_provider(
        &mut self,
        trust: TrustLevel,
        config: HttpTranslationApiConfig,
        key_handle: Option<VaultKeyHandle>,
        fetcher: Arc<dyn HttpFetcher>,
        fallback_to_dictionary: bool,
    ) -> Result<(), CoreError> {
        let format = config.format;
        let mut provider = HttpTranslationApiProvider::new(fetcher, config);
        let handle_label = if let Some(handle) = key_handle {
            self.ensure_user_byok_handle(
                trust,
                "configure_http_translation_api_provider",
                &handle,
            )?;
            match self
                .byok_vault
                .evaluate_taint(trust, ActionSensitivity::CredentialAccess)
            {
                TaintDecision::Allow => {}
                TaintDecision::RequireHumanApproval { reason } | TaintDecision::Deny { reason } => {
                    self.orchestrator.audit_sink().record(AuditRecord::new(
                        ActorIdentity::AnonymousUntrusted,
                        trust,
                        AuditEventKind::TaintDecision,
                        AuditOutcome::Denied {
                            reason: reason.clone(),
                        },
                        format!(
                            "configure_http_translation_api_provider denied for handle={} trust={trust:?}",
                            handle.as_str()
                        ),
                    ));
                    return Err(CoreError::TaintBlocked(reason));
                }
            }
            let prefix = match format {
                TranslationApiFormat::DeepL => Some("DeepL-Auth-Key ".to_owned()),
                TranslationApiFormat::LibreTranslate => Some("Bearer ".to_owned()),
            };
            let label = handle.as_str().to_owned();
            let credentials = self.build_vault_credential_provider(
                trust,
                handle,
                "Authorization".to_owned(),
                prefix,
            )?;
            provider = provider.with_credentials(credentials);
            label
        } else {
            "none".to_owned()
        };

        let wrapped = FallbackPageTranslator::new(Box::new(provider), fallback_to_dictionary);
        let policy = self.translation_engine.policy().clone();
        self.install_translation_engine(
            WebPageTranslationEngine::new(Box::new(wrapped)).with_policy(policy),
        );
        self.orchestrator.audit_sink().record(AuditRecord::new(
            ActorIdentity::Human,
            trust,
            AuditEventKind::SensitiveAction,
            AuditOutcome::Allowed,
            format!(
                "configured HttpTranslationApiProvider format={format:?} handle={handle_label} fallback={fallback_to_dictionary}"
            ),
        ));
        Ok(())
    }

    /// Wraps a custom primary [`PageTranslator`] inside [`FallbackPageTranslator`] and installs it
    /// as the active [`WebPageTranslationEngine`] while preserving the current [`web_engine::TranslationPolicy`].
    pub fn configure_fallback_page_translator(
        &mut self,
        primary: Box<dyn PageTranslator>,
        fallback_enabled: bool,
    ) {
        let policy = self.translation_engine.policy().clone();
        let wrapped = FallbackPageTranslator::new(primary, fallback_enabled);
        self.install_translation_engine(
            WebPageTranslationEngine::new(Box::new(wrapped)).with_policy(policy),
        );
    }

    /// Resets the active [`WebPageTranslationEngine`] back to the safe offline
    /// [`web_engine::DictionaryPageTranslator`] default while preserving the current
    /// [`web_engine::TranslationPolicy`].
    pub fn reset_translation_engine_to_default_dictionary(&mut self) {
        let policy = self.translation_engine.policy().clone();
        self.install_translation_engine(
            WebPageTranslationEngine::with_default_dictionary().with_policy(policy),
        );
    }

    /// Translates `graph` for `audience` into the policy-resolved target language.
    ///
    /// - Headless AI agents ([`TranslationAudience::AiAgent`]) are always resolved to exact
    ///   English (`"en"`).
    /// - Human users ([`TranslationAudience::Human`]) receive any validated BCP-47 language.
    ///
    /// # Errors
    /// Returns [`WebEngineError`] if segment/byte policy limits or the backend translator fail.
    pub fn translate_semantic_graph(
        &self,
        graph: &SemanticGraph,
        audience: TranslationAudience,
        requested_target_language: &TranslationTargetLanguage,
        source_lang_hint: Option<&str>,
    ) -> Result<TranslatedPageResult, WebEngineError> {
        self.orchestrator.translation_engine().translate_graph(
            graph,
            audience,
            requested_target_language,
            source_lang_hint,
        )
    }

    /// Extracts the active [`SemanticGraph`] from [`Self::web_engine`] and translates it for
    /// `audience` into the validated BCP-47 `requested_target_language` (enforcing exact English
    /// `"en"` for [`TranslationAudience::AiAgent`]).
    ///
    /// # Errors
    /// Returns [`WebEngineError`] if `requested_target_language` is not a valid BCP-47 tag or if
    /// translation fails.
    pub fn translate_current_page(
        &self,
        audience: TranslationAudience,
        requested_target_language: &str,
        source_lang_hint: Option<&str>,
    ) -> Result<TranslatedPageResult, WebEngineError> {
        let parsed_target = TranslationTargetLanguage::parse(requested_target_language)?;
        let graph = self.orchestrator.engine().extract_semantic_graph();
        self.translate_semantic_graph(&graph, audience, &parsed_target, source_lang_hint)
    }

    /// Convenience helper translating the active page strictly into exact English (`"en"`) for
    /// headless AI agents ([`TranslationAudience::AiAgent`]).
    ///
    /// # Errors
    /// Returns [`WebEngineError`] if translation fails.
    pub fn translate_current_page_for_agent(
        &self,
        source_lang_hint: Option<&str>,
    ) -> Result<TranslatedPageResult, WebEngineError> {
        let graph = self.orchestrator.engine().extract_semantic_graph();
        self.translate_semantic_graph(
            &graph,
            TranslationAudience::AiAgent,
            &TranslationTargetLanguage::english(),
            source_lang_hint,
        )
    }

    /// Translates the active tab's [`SemanticGraph`] for [`TranslationAudience::AiAgent`] with an
    /// explicit [`AgentTranslationOverride`] and [`TranslationOverrideProvenance`].
    ///
    /// - Defaults AI agents to exact English (`"en"`) for [`AgentTranslationOverride::DefaultEnglish`]
    ///   or [`TranslationOverrideProvenance::PolicyDefault`].
    /// - Allows [`AgentTranslationOverride::OriginalLanguage`] or any validated BCP-47 language
    ///   when `provenance` is [`TranslationOverrideProvenance::ExplicitUserRequest`].
    /// - Fails closed with [`WebEngineError::TranslationError`] if `provenance` is
    ///   [`TranslationOverrideProvenance::UntrustedWebContent`] on any custom override.
    ///
    /// # Errors
    /// Returns [`WebEngineError`] if `provenance` is untrusted for a custom override or if
    /// translation policy limits fail.
    pub fn translate_active_tab_for_agent_with_override(
        &mut self,
        override_req: AgentTranslationOverride,
        provenance: TranslationOverrideProvenance,
        source_lang_hint: Option<&str>,
    ) -> Result<TranslatedPageResult, WebEngineError> {
        let graph = self.orchestrator.engine().extract_semantic_graph();
        self.orchestrator
            .translation_engine()
            .translate_graph_with_override(
                &graph,
                TranslationAudience::AiAgent,
                &TranslationTargetLanguage::english(),
                &override_req,
                provenance,
                source_lang_hint,
            )
    }

    // =========================================================================
    // 2b. Exact Copy/Selection + Non-Rendering Markers + >10k Auto-Export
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
    // 3. Bidirectional Media & File Format Converter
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
                DeviceClass::Tablet => DeviceClass::Tablet,
                DeviceClass::Desktop | DeviceClass::Phone => DeviceClass::Phone,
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

    // =========================================================================
    // 4. Granular Screenshot & Video Capture (Synced with UI Orientation)
    // =========================================================================

    /// Returns the active [`web_engine::capture::ViewportOrientation`] synchronized with
    /// [`browser_ui::ResponsiveLayout::orientation`] (`browser_ui::ViewportOrientation`).
    #[must_use]
    pub fn capture_orientation(&self) -> CaptureOrientation {
        map_ui_orientation_to_capture(self.ui.layout().orientation)
    }

    /// Builds a [`GranularScreenshotRequest`] pre-populated with the active
    /// [`CaptureDeviceProfile`], synchronized [`CaptureOrientation`], and logical viewport
    /// dimensions.
    #[must_use]
    pub fn default_granular_screenshot_request(&self) -> GranularScreenshotRequest {
        let layout = self.ui.layout();
        let profile = map_form_factor_to_capture_profile(layout.form_factor);
        let orientation = map_ui_orientation_to_capture(layout.orientation);
        GranularScreenshotRequest::for_device(profile)
            .with_orientation(orientation)
            .with_dimensions(layout.viewport.width, layout.viewport.height)
    }

    /// Builds a [`GranularVideoRequest`] pre-populated with the active
    /// [`CaptureDeviceProfile`], synchronized [`CaptureOrientation`], and logical viewport
    /// dimensions.
    #[must_use]
    pub fn default_granular_video_request(&self) -> GranularVideoRequest {
        let layout = self.ui.layout();
        let profile = map_form_factor_to_capture_profile(layout.form_factor);
        let orientation = map_ui_orientation_to_capture(layout.orientation);
        GranularVideoRequest::for_device(profile)
            .with_orientation(orientation)
            .with_dimensions(layout.viewport.width, layout.viewport.height)
    }

    /// Captures a granular Pure-Rust PNG screenshot with caller-specified device profile,
    /// orientation, aspect ratio, quality, Set-of-Mark overlay, and zoomed region crop.
    ///
    /// # Errors
    /// Returns [`CaptureError`] if geometry, aspect ratio, crop bounds, or zoom scale are invalid.
    pub fn capture_granular_screenshot(
        &self,
        request: &GranularScreenshotRequest,
    ) -> Result<GranularScreenshotResult, CaptureError> {
        self.orchestrator
            .engine()
            .capture_granular_screenshot(request)
    }

    /// Captures a Pure-Rust PNG screenshot matching the current UI device profile, orientation,
    /// and logical viewport dimensions.
    ///
    /// # Errors
    /// Returns [`CaptureError`] if the active viewport dimensions are invalid.
    pub fn capture_viewport_screenshot(&self) -> Result<GranularScreenshotResult, CaptureError> {
        let request = self.default_granular_screenshot_request();
        self.orchestrator
            .engine()
            .capture_granular_screenshot(&request)
    }

    /// Starts a granular Pure-Rust viewport video recording session (`FPS`, device profile,
    /// orientation, aspect ratio, quality, zoomed region crop, and container format).
    ///
    /// # Errors
    /// Returns [`CaptureError`] if the video request or recording configuration is invalid.
    pub fn start_granular_video_recording(
        &mut self,
        request: GranularVideoRequest,
    ) -> Result<ResolvedCaptureGeometry, CaptureError> {
        self.orchestrator
            .engine_mut()
            .start_granular_video_recording(request)
    }

    /// Captures a single video frame at `elapsed_ms` milliseconds into the active granular
    /// recording session.
    ///
    /// # Errors
    /// Returns [`CaptureError`] if no recording is active or frame capture fails.
    pub fn record_granular_video_frame(
        &mut self,
        elapsed_ms: u64,
    ) -> Result<CaptureOutcome, CaptureError> {
        self.orchestrator
            .engine_mut()
            .record_granular_video_frame(elapsed_ms)
    }

    /// Stops the active granular video recording session, stores non-empty recordings in the
    /// bounded capture buffer registry (and loads them into
    /// [`browser_ui::HeadlessUiShell::media_editor`]), and returns the finalized
    /// [`ViewportRecording`].
    ///
    /// # Errors
    /// Returns [`RecordingError`] if no recording session is active.
    pub fn stop_granular_video_recording(&mut self) -> Result<ViewportRecording, RecordingError> {
        let recording = self
            .orchestrator
            .engine_mut()
            .stop_granular_video_recording()?;
        if recording.frame_count > 0 && !recording.container_bytes.is_empty() {
            let _ = self.register_viewport_recording(&recording);
        }
        Ok(recording)
    }
}
