use std::path::{Path, PathBuf};
use std::sync::{Arc, PoisonError};

use browser_core::{ActorIdentity, CoreError, TabId, TrustLevel};
use file_normalizer::exact_copy::{
    AgentCopyPayload, ExactCopyExportConfig, ExactCopyScope, build_exact_copy,
};
use web_engine::{
    AgentTranslationOverride, AuthorizedAgentTranslationOverride, WebEngineFactory,
    WebPageTranslationEngine,
};

use crate::governance_core::{
    agent_translation_override_inner, clear_agent_translation_override_inner,
    prepare_exact_copy_document_inner, set_agent_translation_override_inner,
};
use crate::protocol::AgentError;

use super::AsyncSharedStateOrchestrator;

impl<F: WebEngineFactory> AsyncSharedStateOrchestrator<F> {
    /// Returns a shared handle to the configured [`WebPageTranslationEngine`] used by the MCP
    /// `translate_page` tool.
    #[must_use]
    pub fn translation_engine(&self) -> Arc<WebPageTranslationEngine> {
        self.services.translation_engine()
    }

    /// Replaces the shared [`WebPageTranslationEngine`] at runtime (for example, to inject a live
    /// `ByokLlmPageTranslator` or `HttpTranslationApiProvider`).
    pub fn set_translation_engine(&self, engine: Arc<WebPageTranslationEngine>) {
        self.services.set_translation_engine(engine);
    }

    /// Configures the shared [`WebPageTranslationEngine`] during orchestrator construction.
    #[must_use]
    pub fn with_translation_engine(self, engine: Arc<WebPageTranslationEngine>) -> Self {
        self.set_translation_engine(engine);
        self
    }

    /// Returns the active [`AuthorizedAgentTranslationOverride`] for `tab_id` (defaults
    /// fail-closed to [`AgentTranslationOverride::DefaultEnglish`] / exact English `"en"`).
    ///
    /// # Errors
    /// Returns [`AgentError::Core`] with [`CoreError::TabNotFound`] if `tab_id` is not registered.
    pub fn agent_translation_override(
        &self,
        tab_id: TabId,
    ) -> Result<AuthorizedAgentTranslationOverride, AgentError> {
        if !self.read_registry().tabs.contains_key(&tab_id) {
            return Err(AgentError::Core(CoreError::TabNotFound(tab_id)));
        }
        Ok(agent_translation_override_inner(&self.services, tab_id))
    }

    /// Sets or updates the per-tab [`AgentTranslationOverride`] for AI agents on `tab_id`.
    ///
    /// Strictly requires [`TrustLevel::UserDirect`] provenance; fails closed with
    /// [`AgentError::TaintDenied`] for [`TrustLevel::UntrustedWebContent`],
    /// [`TrustLevel::ExternalToolOutput`], or any non-`UserDirect` caller. Records redacted,
    /// non-pausable entries to both [`browser_core::AuditSink`] and
    /// [`browser_core::BrowserActionLogStore`].
    ///
    /// # Errors
    /// - Returns [`AgentError::Core`] with [`CoreError::TabNotFound`] if `tab_id` is not registered.
    /// - Returns [`AgentError::TaintDenied`] if `actor_trust != TrustLevel::UserDirect`.
    pub fn set_agent_translation_override(
        &self,
        tab_id: TabId,
        actor: ActorIdentity,
        actor_trust: TrustLevel,
        override_mode: AgentTranslationOverride,
    ) -> Result<AuthorizedAgentTranslationOverride, AgentError> {
        if !self.read_registry().tabs.contains_key(&tab_id) {
            return Err(AgentError::Core(CoreError::TabNotFound(tab_id)));
        }
        set_agent_translation_override_inner(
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
    /// Strictly requires [`TrustLevel::UserDirect`] provenance; records redacted entries to
    /// [`browser_core::AuditSink`] and [`browser_core::BrowserActionLogStore`].
    ///
    /// # Errors
    /// - Returns [`AgentError::Core`] with [`CoreError::TabNotFound`] if `tab_id` is not registered.
    /// - Returns [`AgentError::TaintDenied`] if `actor_trust != TrustLevel::UserDirect`.
    pub fn clear_agent_translation_override(
        &self,
        tab_id: TabId,
        actor: ActorIdentity,
        actor_trust: TrustLevel,
    ) -> Result<AuthorizedAgentTranslationOverride, AgentError> {
        if !self.read_registry().tabs.contains_key(&tab_id) {
            return Err(AgentError::Core(CoreError::TabNotFound(tab_id)));
        }
        clear_agent_translation_override_inner(&self.services, tab_id, &actor, actor_trust, None)
    }

    /// Configures the default export directory used when exact-copy payloads exceed
    /// [`file_normalizer::exact_copy::MAX_INLINE_AGENT_COPY_CHARS`] (`10,000` chars).
    #[must_use]
    pub fn with_exact_copy_export_dir(self, dir: impl Into<PathBuf>) -> Self {
        self.set_exact_copy_export_dir(Some(dir.into()));
        self
    }

    /// Updates or clears the default exact-copy artifact export directory at runtime.
    pub fn set_exact_copy_export_dir(&self, dir: Option<PathBuf>) {
        *self
            .services
            .exact_copy_export_dir
            .write()
            .unwrap_or_else(PoisonError::into_inner) = dir;
    }

    /// Returns the currently configured default exact-copy artifact export directory, if any.
    #[must_use]
    pub fn exact_copy_export_dir(&self) -> Option<PathBuf> {
        self.services
            .exact_copy_export_dir
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Prepares a lossless exact-copy [`AgentCopyPayload`] for an AI agent:
    ///
    /// - Preserves 100% exact whitespace and indentation and annotates all non-rendering,
    ///   invisible, and bidirectional control characters.
    /// - Returns [`AgentCopyPayload::Inline`] when `char_count <= config.max_inline_chars`
    ///   (default `10,000`).
    /// - Automatically exports the full untruncated content (`truncated == false`) to
    ///   `export_dir` (or the orchestrator's configured export directory) and registers exported
    ///   [`crate::HandoffArtifactRef`] entries in [`crate::SessionHandoffWorkspace`] when
    ///   `char_count > config.max_inline_chars`.
    ///
    /// # Errors
    /// Returns [`AgentError::Protocol`] if content exceeds `max_inline_chars` and no export
    /// directory is configured or if writing the exported artifact fails.
    pub fn prepare_exact_copy_for_agent(
        &self,
        raw_text: impl Into<String>,
        scope: ExactCopyScope,
        source_uri: Option<String>,
        export_dir: Option<&Path>,
        config: Option<&ExactCopyExportConfig>,
    ) -> Result<AgentCopyPayload, AgentError> {
        let doc = build_exact_copy(raw_text, scope, source_uri);
        let effective_config = config.cloned().unwrap_or_default();
        let (payload, _refs) = prepare_exact_copy_document_inner(
            &self.services,
            self.active_tab_id(),
            &ActorIdentity::AutonomousAgent {
                agent_id: "async-shared-state-orchestrator".to_owned(),
            },
            TrustLevel::UserDirect,
            None,
            doc,
            export_dir,
            &effective_config,
        )?;
        Ok(payload)
    }
}
