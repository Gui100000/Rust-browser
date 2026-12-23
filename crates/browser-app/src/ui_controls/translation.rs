//! Agent Translation Override UI command dispatch and active-tab translation helpers for
//! [`BrowserApp`].

use agent_mcp::AgentError;
use browser_core::{ActorIdentity, TabManager, TrustLevel, redact_sensitive_text};
use browser_ui::{AgentTranslationOverrideMode, TranslationOverrideCommand};
use web_engine::WebEngineError;
use web_engine::translation::{
    AgentTranslationOverride, TranslatedPageResult, TranslationOverrideProvenance,
    TranslationTargetLanguage,
};

use super::TranslationOverrideOutcome;
use crate::BrowserApp;

impl BrowserApp {
    /// Returns the currently active [`AgentTranslationOverride`] configured by direct human UI
    /// control for the active tab (defaults to [`AgentTranslationOverride::DefaultEnglish`]).
    #[must_use]
    pub fn active_agent_translation_override(&self) -> AgentTranslationOverride {
        let tab_id = self
            .tabs
            .active_tab()
            .map_or_else(|| self.orchestrator.active_tab_id(), |tab| tab.id);
        self.orchestrator
            .agent_translation_override(tab_id)
            .map_or(AgentTranslationOverride::DefaultEnglish, |authorized| {
                authorized.override_mode().clone()
            })
    }

    /// Returns the UI-facing [`AgentTranslationOverrideMode`] for the active tab, matching
    /// [`Self::active_agent_translation_override`].
    #[must_use]
    pub fn active_agent_translation_override_mode(&self) -> AgentTranslationOverrideMode {
        match self.active_agent_translation_override() {
            AgentTranslationOverride::DefaultEnglish => {
                AgentTranslationOverrideMode::DefaultEnglish
            }
            AgentTranslationOverride::OriginalLanguage => {
                AgentTranslationOverrideMode::OriginalLanguage
            }
            AgentTranslationOverride::UserRequestedLanguage(lang) => {
                AgentTranslationOverrideMode::UserRequestedLanguage(lang.as_str().to_owned())
            }
        }
    }

    /// Translates the active tab's semantic graph for [`web_engine::translation::TranslationAudience::AiAgent`]
    /// using [`Self::active_agent_translation_override`].
    ///
    /// - Uses [`TranslationOverrideProvenance::PolicyDefault`] when the active override is
    ///   [`AgentTranslationOverride::DefaultEnglish`].
    /// - Uses [`TranslationOverrideProvenance::ExplicitUserRequest`] when the human operator
    ///   explicitly configured [`AgentTranslationOverride::OriginalLanguage`] or
    ///   [`AgentTranslationOverride::UserRequestedLanguage`] via [`TrustLevel::UserDirect`].
    ///
    /// # Errors
    /// Returns [`WebEngineError`] if translation policy limits or the translation backend fail.
    pub fn translate_active_tab_for_agent_with_active_override(
        &mut self,
        source_lang_hint: Option<&str>,
    ) -> Result<TranslatedPageResult, WebEngineError> {
        let override_req = self.active_agent_translation_override();
        let provenance = match override_req {
            AgentTranslationOverride::DefaultEnglish => {
                TranslationOverrideProvenance::PolicyDefault
            }
            AgentTranslationOverride::OriginalLanguage
            | AgentTranslationOverride::UserRequestedLanguage(_) => {
                TranslationOverrideProvenance::ExplicitUserRequest
            }
        };
        self.translate_active_tab_for_agent_with_override(
            override_req,
            provenance,
            source_lang_hint,
        )
    }

    /// Dispatches a [`TranslationOverrideCommand`] emitted by [`browser_ui::TranslationOverrideModel`],
    /// strictly enforcing [`TrustLevel::UserDirect`], updating [`Self::active_agent_translation_override`],
    /// synchronizing [`browser_ui::HeadlessUiShell`], and logging redacted audit/action-log entries.
    ///
    /// # Errors
    /// - Returns [`AgentError::TaintDenied`] if `operator_trust != TrustLevel::UserDirect` or
    ///   `intended_trust != TrustLevel::UserDirect`.
    /// - Returns [`AgentError::Protocol`] if a custom BCP-47 language tag fails validation.
    pub fn handle_translation_override_command(
        &mut self,
        command: TranslationOverrideCommand,
        operator_trust: TrustLevel,
    ) -> Result<TranslationOverrideOutcome, AgentError> {
        let active_tab_id = self.tabs.active_tab().map(|tab| tab.id);
        let session_id = self.tabs.session_id().0.clone();

        if operator_trust != TrustLevel::UserDirect {
            let reason = "only direct local human operators (TrustLevel::UserDirect) may modify agent translation override".to_owned();
            self.ui.translation_override_mut().last_error = Some(reason.clone());
            self.record_ui_control_denied(
                active_tab_id,
                &session_id,
                operator_trust,
                "translation_override.command",
                "translation_override",
                &reason,
            );
            return Err(AgentError::TaintDenied(reason));
        }

        match command {
            TranslationOverrideCommand::SetAgentTranslationOverride {
                override_mode,
                intended_trust,
            } => {
                if intended_trust != TrustLevel::UserDirect {
                    let reason =
                        "SetAgentTranslationOverride requires TrustLevel::UserDirect provenance"
                            .to_owned();
                    self.ui.translation_override_mut().last_error = Some(reason.clone());
                    self.record_ui_control_denied(
                        active_tab_id,
                        &session_id,
                        intended_trust,
                        "translation_override.set",
                        "translation_override",
                        &reason,
                    );
                    return Err(AgentError::TaintDenied(reason));
                }

                let (engine_override, canonical_mode) = match override_mode {
                    AgentTranslationOverrideMode::DefaultEnglish => (
                        AgentTranslationOverride::DefaultEnglish,
                        AgentTranslationOverrideMode::DefaultEnglish,
                    ),
                    AgentTranslationOverrideMode::OriginalLanguage => (
                        AgentTranslationOverride::OriginalLanguage,
                        AgentTranslationOverrideMode::OriginalLanguage,
                    ),
                    AgentTranslationOverrideMode::UserRequestedLanguage(raw_tag) => {
                        let parsed = TranslationTargetLanguage::parse(&raw_tag).map_err(|err| {
                            let msg = redact_sensitive_text(&err.to_string());
                            self.ui.translation_override_mut().last_error = Some(msg.clone());
                            AgentError::Protocol(msg)
                        })?;
                        let canonical_tag = parsed.as_str().to_owned();
                        (
                            AgentTranslationOverride::UserRequestedLanguage(parsed),
                            AgentTranslationOverrideMode::UserRequestedLanguage(canonical_tag),
                        )
                    }
                };

                let target_tab_id =
                    active_tab_id.unwrap_or_else(|| self.orchestrator.active_tab_id());
                if let Err(err) = self.orchestrator.set_agent_translation_override(
                    target_tab_id,
                    ActorIdentity::Human,
                    TrustLevel::UserDirect,
                    engine_override,
                ) {
                    self.ui.translation_override_mut().last_error = Some(err.to_string());
                    return Err(err);
                }
                self.ui
                    .sync_agent_translation_override(canonical_mode.clone());
                self.record_ui_control_allowed(
                    active_tab_id,
                    &session_id,
                    "translation_override.set",
                    "translation_override",
                    format!(
                        "translation_override updated mode={}",
                        canonical_mode.badge_label()
                    ),
                );
                Ok(TranslationOverrideOutcome::Updated {
                    mode: canonical_mode,
                })
            }
            TranslationOverrideCommand::ResetToDefaultEnglish => {
                let target_tab_id =
                    active_tab_id.unwrap_or_else(|| self.orchestrator.active_tab_id());
                if let Err(err) = self.orchestrator.clear_agent_translation_override(
                    target_tab_id,
                    ActorIdentity::Human,
                    TrustLevel::UserDirect,
                ) {
                    self.ui.translation_override_mut().last_error = Some(err.to_string());
                    return Err(err);
                }
                self.ui
                    .sync_agent_translation_override(AgentTranslationOverrideMode::DefaultEnglish);
                self.record_ui_control_allowed(
                    active_tab_id,
                    &session_id,
                    "translation_override.reset",
                    "translation_override",
                    "translation_override reset to Default English (en)".to_owned(),
                );
                Ok(TranslationOverrideOutcome::ResetToDefaultEnglish)
            }
        }
    }
}
