//! Web Page Translation Engine integration for [`BrowserApp`].

use std::sync::Arc;

use browser_core::{
    ActionSensitivity, ActorIdentity, AuditEventKind, AuditOutcome, AuditRecord, CoreError,
    TaintDecision, TrustLevel, VaultKeyHandle,
};
use web_engine::translation::{
    AgentTranslationOverride, ByokLlmPageTranslator, ByokLlmTranslatorConfig,
    FallbackPageTranslator, HttpTranslationApiConfig, HttpTranslationApiProvider, LlmApiProtocol,
    PageTranslator, TranslatedPageResult, TranslationApiFormat, TranslationAudience,
    TranslationOverrideProvenance, TranslationTargetLanguage, WebPageTranslationEngine,
};
use web_engine::{HttpFetcher, SemanticGraph, WebEngineBackend, WebEngineError};

use crate::BrowserApp;

impl BrowserApp {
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
    /// Returns [`CoreError::ConfigError`] if `key_handle` targets a reserved internal namespace,
    /// or [`CoreError::TaintBlocked`] if `trust` is not permitted for credential access.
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
    /// Returns [`CoreError::ConfigError`] if `key_handle` targets a reserved internal namespace,
    /// or [`CoreError::TaintBlocked`] if `trust` is not permitted for credential access.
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
}
