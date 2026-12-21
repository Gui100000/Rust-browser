//! Shared internal delegation macros eliminating wrapper duplication between
//! [`crate::SharedStateOrchestrator`] and [`crate::AsyncSharedStateOrchestrator`].

/// Implements `edit_captured_media`, `inspect_file_metadata`, and
/// `inspect_file_metadata_with_config` for an orchestrator type backed by `self.services`.
macro_rules! impl_media_and_metadata_wrappers {
    (
        impl<$gen:ident: $bound:path> $ty:ident<$gen_arg:ident> {
            device_form_factor: |$ff_self:ident| $device_form_factor:expr,
            active_tab: |$tab_self:ident| $active_tab:expr $(,)?
        }
    ) => {
        impl<$gen: $bound> $ty<$gen_arg> {
            /// Applies post-capture screenshot/video edits (zoom/crop, dimension resize, video FPS
            /// retiming) and universal format export through [`file_normalizer::PostCaptureMediaEditor`].
            ///
            /// Enforces monotonic [`browser_core::TrustLevel`] taint preservation (`request.trust.min(caller_trust)`),
            /// active [`browser_core::DeviceFormFactor`] -> [`file_normalizer::DeviceClass`] fallback
            /// policy (failing closed on `Phone`/`Tablet` for external codecs and returning shell-free
            /// `RequiresDesktopConverterFallback` descriptors on `Desktop`), bounded payload limits, and
            /// redacted non-pausable [`browser_core::AuditSink`] logging.
            ///
            /// # Errors
            /// - Returns [`crate::protocol::AgentError::TaintDenied`] if an external codec export is attempted on a mobile
            ///   or tablet device form factor.
            /// - Returns [`crate::protocol::AgentError::Protocol`] if payload decoding, dimension/FPS bounds, or format
            ///   conversion fails.
            pub fn edit_captured_media(
                &self,
                request: file_normalizer::MediaEditRequest,
                actor: browser_core::ActorIdentity,
                caller_trust: browser_core::TrustLevel,
            ) -> Result<file_normalizer::MediaEditResult, crate::protocol::AgentError> {
                let $ff_self = self;
                let form_factor = $device_form_factor;
                let $tab_self = self;
                let active_tab = $active_tab;
                crate::governance_core::edit_captured_media_inner(
                    &self.services,
                    form_factor,
                    active_tab,
                    &actor,
                    caller_trust,
                    None,
                    "edit_captured_media",
                    request,
                )
            }

            /// Inspects arbitrary file bytes using [`file_normalizer::FileMetadataInspector`], returning
            /// a comprehensive [`file_normalizer::FileMetadataReport`] with format detection, extension-spoofing detection,
            /// SHA-256 digest, monotonic [`browser_core::TrustLevel`], format-specific properties, and bounded/redacted
            /// embedded metadata.
            ///
            /// # Errors
            /// Returns [`crate::protocol::AgentError::Protocol`] if `bytes` exceeds
            /// [`file_normalizer::MAX_CONVERSION_INPUT_BYTES`].
            pub fn inspect_file_metadata(
                &self,
                bytes: &[u8],
                file_name: Option<&str>,
                source_label: Option<&str>,
                actor: browser_core::ActorIdentity,
                caller_trust: browser_core::TrustLevel,
            ) -> Result<file_normalizer::FileMetadataReport, crate::protocol::AgentError> {
                let $tab_self = self;
                let active_tab = $active_tab;
                crate::governance_core::inspect_file_metadata_inner(
                    &self.services,
                    active_tab,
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
            /// sanitized [`file_normalizer::MetadataInspectionConfig`].
            ///
            /// # Errors
            /// Returns [`crate::protocol::AgentError::Protocol`] if `bytes` exceeds
            /// [`file_normalizer::MAX_CONVERSION_INPUT_BYTES`].
            #[allow(clippy::too_many_arguments)]
            pub fn inspect_file_metadata_with_config(
                &self,
                bytes: &[u8],
                declared_format: Option<&file_normalizer::MediaFormat>,
                file_name: Option<&str>,
                source_label: Option<&str>,
                media_hint: Option<&file_normalizer::MediaMetadata>,
                config: Option<file_normalizer::MetadataInspectionConfig>,
                actor: browser_core::ActorIdentity,
                caller_trust: browser_core::TrustLevel,
            ) -> Result<file_normalizer::FileMetadataReport, crate::protocol::AgentError> {
                let $tab_self = self;
                let active_tab = $active_tab;
                crate::governance_core::inspect_file_metadata_inner(
                    &self.services,
                    active_tab,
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
    };
}

/// Implements tab-context isolation and pre-authorization wrapper methods for an orchestrator
/// type backed by `self.services`.
macro_rules! impl_tab_context_wrappers {
    (
        impl<$gen:ident: $bound:path> $ty:ident<$gen_arg:ident> {
            contains_tab: |$has_self:ident, $has_tab:ident| $contains_tab:expr,
            active_tab: |$tab_self:ident| $active_tab:expr $(,)?
        }
    ) => {
        impl<$gen: $bound> $ty<$gen_arg> {
            /// Returns a shared reference to the per-tab [`browser_core::TabContextRegistry`].
            #[must_use]
            pub const fn tab_context_registry(&self) -> &browser_core::TabContextRegistry {
                &self.services.tab_context_registry
            }

            /// Returns the active [`browser_core::TabContextMode`] for `tab_id` (defaults to
            /// [`browser_core::TabContextMode::DualIsolated`]).
            ///
            /// # Errors
            /// Returns [`crate::protocol::AgentError::Core`] with [`browser_core::CoreError::TabNotFound`] if `tab_id` is not registered.
            pub fn tab_context_mode(
                &self,
                tab_id: browser_core::TabId,
            ) -> Result<browser_core::TabContextMode, crate::protocol::AgentError> {
                let ($has_self, $has_tab) = (self, tab_id);
                if !$contains_tab {
                    return Err(crate::protocol::AgentError::Core(
                        browser_core::CoreError::TabNotFound(tab_id),
                    ));
                }
                self.services
                    .tab_context_registry
                    .tab_mode(tab_id)
                    .map_err(crate::governance_core::map_tab_context_error)
            }

            /// Returns a metadata-only, redacted [`crate::governance_core::TabContextInspection`] snapshot for `tab_id` without
            /// exposing raw secrets.
            ///
            /// # Errors
            /// Returns [`crate::protocol::AgentError::Core`] with [`browser_core::CoreError::TabNotFound`] if `tab_id` is not registered.
            pub fn inspect_tab_context(
                &self,
                tab_id: browser_core::TabId,
            ) -> Result<crate::governance_core::TabContextInspection, crate::protocol::AgentError>
            {
                let ($has_self, $has_tab) = (self, tab_id);
                if !$contains_tab {
                    return Err(crate::protocol::AgentError::Core(
                        browser_core::CoreError::TabNotFound(tab_id),
                    ));
                }
                crate::governance_core::inspect_tab_context_inner(&self.services, tab_id)
            }

            /// Switches `tab_id` to [`browser_core::TabContextMode::UnifiedShared`] with an explicit
            /// [`browser_core::UnifiedSharedRiskAck`].
            ///
            /// Strictly requires [`browser_core::TrustLevel::UserDirect`]; fails closed with
            /// [`crate::protocol::AgentError::TaintDenied`] for [`browser_core::TrustLevel::UntrustedWebContent`],
            /// [`browser_core::TrustLevel::ExternalToolOutput`], [`browser_core::TrustLevel::TrustedSystem`], or AI agents attempting
            /// self-escalation. Records a redacted, non-pausable audit entry.
            pub fn opt_in_unified_shared_context(
                &self,
                tab_id: browser_core::TabId,
                actor: browser_core::ActorIdentity,
                actor_trust: browser_core::TrustLevel,
                risk_acknowledgment: impl AsRef<str>,
            ) -> Result<browser_core::UnifiedSharedRiskAck, crate::protocol::AgentError> {
                let ($has_self, $has_tab) = (self, tab_id);
                if !$contains_tab {
                    return Err(crate::protocol::AgentError::Core(
                        browser_core::CoreError::TabNotFound(tab_id),
                    ));
                }
                crate::governance_core::opt_in_unified_shared_inner(
                    &self.services,
                    tab_id,
                    &actor,
                    actor_trust,
                    None,
                    risk_acknowledgment.as_ref(),
                )
            }

            /// Reverts `tab_id` back to [`browser_core::TabContextMode::DualIsolated`] and clears any prior
            /// [`browser_core::UnifiedSharedRiskAck`]. Records a redacted, non-pausable audit entry.
            pub fn restore_dual_isolated_context(
                &self,
                tab_id: browser_core::TabId,
                actor: browser_core::ActorIdentity,
                actor_trust: browser_core::TrustLevel,
            ) -> Result<(), crate::protocol::AgentError> {
                let ($has_self, $has_tab) = (self, tab_id);
                if !$contains_tab {
                    return Err(crate::protocol::AgentError::Core(
                        browser_core::CoreError::TabNotFound(tab_id),
                    ));
                }
                crate::governance_core::restore_dual_isolated_inner(
                    &self.services,
                    tab_id,
                    &actor,
                    actor_trust,
                    None,
                )
            }

            /// Selectively copies a single [`browser_core::SelectiveCopyItem`] from Human -> Agent for `tab_id`
            /// (strictly requires [`browser_core::TrustLevel::UserDirect`]) and records a redacted, non-pausable audit
            /// entry.
            pub fn selective_copy_human_to_agent(
                &self,
                tab_id: browser_core::TabId,
                actor: browser_core::ActorIdentity,
                actor_trust: browser_core::TrustLevel,
                item: browser_core::SelectiveCopyItem,
            ) -> Result<browser_core::SelectiveCopyRecord, crate::protocol::AgentError> {
                let ($has_self, $has_tab) = (self, tab_id);
                if !$contains_tab {
                    return Err(crate::protocol::AgentError::Core(
                        browser_core::CoreError::TabNotFound(tab_id),
                    ));
                }
                crate::governance_core::selective_copy_human_to_agent_inner(
                    &self.services,
                    tab_id,
                    &actor,
                    actor_trust,
                    None,
                    item,
                )
            }

            /// Unconditionally returns `true`: agent terminal sandboxing is always required for every tab
            /// regardless of [`browser_core::TabContextMode`].
            #[must_use]
            pub const fn is_terminal_sandbox_required(&self, tab_id: browser_core::TabId) -> bool {
                self.services
                    .tab_context_registry
                    .is_terminal_sandbox_required(tab_id)
            }

            /// Unconditionally returns `true`: HITL approval before real-terminal promotion is always
            /// required for every tab regardless of [`browser_core::TabContextMode`].
            #[must_use]
            pub const fn is_hitl_terminal_promotion_required(
                &self,
                tab_id: browser_core::TabId,
            ) -> bool {
                self.services
                    .tab_context_registry
                    .is_hitl_terminal_promotion_required(tab_id)
            }

            /// Evaluates a bidirectional [`browser_core::AuthorizationRequest`] (validating and sanitizing any attached
            /// `agent_message` <= 1,000 chars) against the orchestrator's [`browser_core::PreAuthorizationStore`]
            /// and records redacted audit metadata if `agent_message` is present.
            pub fn evaluate_authorization_request(
                &self,
                request: &browser_core::AuthorizationRequest,
            ) -> Result<browser_core::PreAuthorizationDecision, crate::protocol::AgentError> {
                let decision = self
                    .services
                    .pre_auth_store
                    .evaluate_request(request)
                    .map_err(crate::governance_core::map_tab_context_error)?;
                if let Some(msg) = request.agent_message()
                    && !msg.is_empty()
                {
                    let redacted = browser_core::redact_sensitive_text(msg);
                    let $tab_self = self;
                    let active_tab = $active_tab;
                    crate::governance_core::record_mcp_action_log(
                        &self.services.action_log,
                        &browser_core::ActorIdentity::AutonomousAgent {
                            agent_id: request.actor.clone().unwrap_or_else(|| "agent".to_owned()),
                        },
                        browser_core::ControlMode::AutonomousAgent,
                        request.source_trust,
                        active_tab,
                        "pre_auth_check",
                        Some(&request.origin),
                        format!(
                            "authorization request for {}::{} (agent_message={redacted})",
                            request.origin, request.action_kind
                        ),
                        None,
                        None,
                    );
                }
                Ok(decision)
            }

            /// Applies a [`browser_core::HumanAuthorizationResponse`] (any of the 5
            /// [`browser_core::HumanAuthorizationDecision`] variants plus optional sanitized
            /// `human_message` <= 1,000 chars) for `scope`, recording redacted audit and action-log
            /// entries.
            pub fn apply_human_authorization_response(
                &self,
                approver_trust: browser_core::TrustLevel,
                scope: browser_core::PreAuthorizationScope,
                max_risk_level: browser_core::ActionRiskLevel,
                human_rationale: impl AsRef<str>,
                response: &browser_core::HumanAuthorizationResponse,
            ) -> Result<Option<browser_core::PreAuthorizationGrant>, crate::protocol::AgentError>
            {
                let $tab_self = self;
                let active_tab = $active_tab;
                crate::governance_core::apply_human_authorization_response_inner(
                    &self.services,
                    active_tab,
                    &browser_core::ActorIdentity::Human,
                    approver_trust,
                    None,
                    scope,
                    max_risk_level,
                    human_rationale.as_ref(),
                    response,
                )
            }
        }
    };
}

/// Implements page translation and exact-copy artifact wrapper methods for an orchestrator
/// type backed by `self.services`.
macro_rules! impl_translation_and_copy_wrappers {
    (
        impl<$gen:ident: $bound:path> $ty:ident<$gen_arg:ident> {
            contains_tab: |$has_self:ident, $has_tab:ident| $contains_tab:expr,
            active_tab: |$tab_self:ident| $active_tab:expr,
            exact_copy_agent_id: $agent_id:expr $(,)?
        }
    ) => {
        impl<$gen: $bound> $ty<$gen_arg> {
            /// Returns a shared handle to the configured [`web_engine::WebPageTranslationEngine`] used by the MCP
            /// `translate_page` tool.
            #[must_use]
            pub fn translation_engine(
                &self,
            ) -> std::sync::Arc<web_engine::WebPageTranslationEngine> {
                self.services.translation_engine()
            }

            /// Replaces the shared [`web_engine::WebPageTranslationEngine`] at runtime (for example, to inject a live
            /// `ByokLlmPageTranslator` or `HttpTranslationApiProvider`).
            pub fn set_translation_engine(
                &self,
                engine: std::sync::Arc<web_engine::WebPageTranslationEngine>,
            ) {
                self.services.set_translation_engine(engine);
            }

            /// Configures the shared [`web_engine::WebPageTranslationEngine`] during orchestrator construction.
            #[must_use]
            pub fn with_translation_engine(
                self,
                engine: std::sync::Arc<web_engine::WebPageTranslationEngine>,
            ) -> Self {
                self.set_translation_engine(engine);
                self
            }

            /// Returns the active [`web_engine::AuthorizedAgentTranslationOverride`] for `tab_id` (defaults
            /// fail-closed to [`web_engine::AgentTranslationOverride::DefaultEnglish`] / exact English `"en"`).
            ///
            /// # Errors
            /// Returns [`crate::protocol::AgentError::Core`] with [`browser_core::CoreError::TabNotFound`] if `tab_id` is not registered.
            pub fn agent_translation_override(
                &self,
                tab_id: browser_core::TabId,
            ) -> Result<web_engine::AuthorizedAgentTranslationOverride, crate::protocol::AgentError>
            {
                let ($has_self, $has_tab) = (self, tab_id);
                if !$contains_tab {
                    return Err(crate::protocol::AgentError::Core(
                        browser_core::CoreError::TabNotFound(tab_id),
                    ));
                }
                Ok(crate::governance_core::agent_translation_override_inner(
                    &self.services,
                    tab_id,
                ))
            }

            /// Sets or updates the per-tab [`web_engine::AgentTranslationOverride`] for AI agents on `tab_id`.
            ///
            /// Strictly requires [`browser_core::TrustLevel::UserDirect`] provenance; fails closed with
            /// [`crate::protocol::AgentError::TaintDenied`] for [`browser_core::TrustLevel::UntrustedWebContent`],
            /// [`browser_core::TrustLevel::ExternalToolOutput`], or any non-`UserDirect` caller. Records redacted,
            /// non-pausable entries to both [`browser_core::AuditSink`] and
            /// [`browser_core::BrowserActionLogStore`].
            ///
            /// # Errors
            /// - Returns [`crate::protocol::AgentError::Core`] with [`browser_core::CoreError::TabNotFound`] if `tab_id` is not registered.
            /// - Returns [`crate::protocol::AgentError::TaintDenied`] if `actor_trust != TrustLevel::UserDirect`.
            pub fn set_agent_translation_override(
                &self,
                tab_id: browser_core::TabId,
                actor: browser_core::ActorIdentity,
                actor_trust: browser_core::TrustLevel,
                override_mode: web_engine::AgentTranslationOverride,
            ) -> Result<web_engine::AuthorizedAgentTranslationOverride, crate::protocol::AgentError>
            {
                let ($has_self, $has_tab) = (self, tab_id);
                if !$contains_tab {
                    return Err(crate::protocol::AgentError::Core(
                        browser_core::CoreError::TabNotFound(tab_id),
                    ));
                }
                crate::governance_core::set_agent_translation_override_inner(
                    &self.services,
                    tab_id,
                    &actor,
                    actor_trust,
                    None,
                    override_mode,
                )
            }

            /// Clears any custom per-tab agent translation override for `tab_id`, restoring the default
            /// fail-closed English (`"en"`) policy.
            ///
            /// Strictly requires [`browser_core::TrustLevel::UserDirect`] provenance; records redacted entries to
            /// [`browser_core::AuditSink`] and [`browser_core::BrowserActionLogStore`].
            ///
            /// # Errors
            /// - Returns [`crate::protocol::AgentError::Core`] with [`browser_core::CoreError::TabNotFound`] if `tab_id` is not registered.
            /// - Returns [`crate::protocol::AgentError::TaintDenied`] if `actor_trust != TrustLevel::UserDirect`.
            pub fn clear_agent_translation_override(
                &self,
                tab_id: browser_core::TabId,
                actor: browser_core::ActorIdentity,
                actor_trust: browser_core::TrustLevel,
            ) -> Result<web_engine::AuthorizedAgentTranslationOverride, crate::protocol::AgentError>
            {
                let ($has_self, $has_tab) = (self, tab_id);
                if !$contains_tab {
                    return Err(crate::protocol::AgentError::Core(
                        browser_core::CoreError::TabNotFound(tab_id),
                    ));
                }
                crate::governance_core::clear_agent_translation_override_inner(
                    &self.services,
                    tab_id,
                    &actor,
                    actor_trust,
                    None,
                )
            }

            /// Configures the default export directory used when exact-copy payloads exceed
            /// [`file_normalizer::exact_copy::MAX_INLINE_AGENT_COPY_CHARS`] (`10,000` chars).
            #[must_use]
            pub fn with_exact_copy_export_dir(self, dir: impl Into<std::path::PathBuf>) -> Self {
                self.set_exact_copy_export_dir(Some(dir.into()));
                self
            }

            /// Updates or clears the default exact-copy artifact export directory at runtime.
            pub fn set_exact_copy_export_dir(&self, dir: Option<std::path::PathBuf>) {
                *self
                    .services
                    .exact_copy_export_dir
                    .write()
                    .unwrap_or_else(std::sync::PoisonError::into_inner) = dir;
            }

            /// Returns the currently configured default exact-copy artifact export directory, if any.
            #[must_use]
            pub fn exact_copy_export_dir(&self) -> Option<std::path::PathBuf> {
                self.services
                    .exact_copy_export_dir
                    .read()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .clone()
            }

            /// Prepares a lossless exact-copy [`file_normalizer::exact_copy::AgentCopyPayload`] for an AI agent:
            ///
            /// - Preserves 100% exact whitespace and indentation and annotates all non-rendering,
            ///   invisible, and bidirectional control characters.
            /// - Returns [`file_normalizer::exact_copy::AgentCopyPayload::Inline`] when `char_count <= config.max_inline_chars`
            ///   (default `10,000`).
            /// - Automatically exports the full untruncated content (`truncated == false`) to
            ///   `export_dir` (or the orchestrator's configured export directory) and registers exported
            ///   [`crate::HandoffArtifactRef`] entries in [`crate::SessionHandoffWorkspace`] when
            ///   `char_count > config.max_inline_chars`.
            ///
            /// # Errors
            /// Returns [`crate::protocol::AgentError::Protocol`] if content exceeds `max_inline_chars` and no export
            /// directory is configured or if writing the exported artifact fails.
            pub fn prepare_exact_copy_for_agent(
                &self,
                raw_text: impl Into<String>,
                scope: file_normalizer::exact_copy::ExactCopyScope,
                source_uri: Option<String>,
                export_dir: Option<&std::path::Path>,
                config: Option<&file_normalizer::exact_copy::ExactCopyExportConfig>,
            ) -> Result<file_normalizer::exact_copy::AgentCopyPayload, crate::protocol::AgentError>
            {
                let doc =
                    file_normalizer::exact_copy::build_exact_copy(raw_text, scope, source_uri);
                let effective_config = config.cloned().unwrap_or_default();
                let $tab_self = self;
                let active_tab = $active_tab;
                let (payload, _refs) = crate::governance_core::prepare_exact_copy_document_inner(
                    &self.services,
                    active_tab,
                    &browser_core::ActorIdentity::AutonomousAgent {
                        agent_id: ($agent_id).to_owned(),
                    },
                    browser_core::TrustLevel::UserDirect,
                    None,
                    doc,
                    export_dir,
                    &effective_config,
                )?;
                Ok(payload)
            }
        }
    };
}

pub(crate) use {
    impl_media_and_metadata_wrappers, impl_tab_context_wrappers, impl_translation_and_copy_wrappers,
};
