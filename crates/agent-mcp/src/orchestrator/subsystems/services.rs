use std::sync::Arc;

#[cfg(doc)]
use browser_core::InMemoryHookBus;
use browser_core::{
    AgentConfig, AuditRecord, AuditSink, BrowserActionLogStore, PreAuthorizationStore,
};
use file_normalizer::DocumentNormalizer;
use web_engine::{CompatibilityDiagnostic, WebEngineBackend};

use crate::multi_agent_bridge::{HumanInspectionPolicy, MultiAgentBridge};
use crate::session_handoff::SessionHandoffWorkspace;

use super::super::SharedStateOrchestrator;

impl<E: WebEngineBackend> SharedStateOrchestrator<E> {
    /// Configures the bounded capacity of this orchestrator's [`SessionHandoffWorkspace`].
    #[must_use]
    pub fn with_session_handoff_capacity(mut self, max_packets: usize) -> Self {
        self.services.session_handoff_workspace =
            SessionHandoffWorkspace::with_capacity(max_packets);
        self
    }

    /// Configures the bounded ring-buffer capacity of this orchestrator's
    /// [`BrowserActionLogStore`].
    #[must_use]
    pub fn with_action_log_capacity(mut self, max_entries: usize) -> Self {
        self.services.action_log = BrowserActionLogStore::with_capacity(max_entries);
        self
    }

    /// Returns a shared reference to the browser-hosted [`SessionHandoffWorkspace`].
    #[must_use]
    pub const fn session_handoff_workspace(&self) -> &SessionHandoffWorkspace {
        &self.services.session_handoff_workspace
    }

    /// Returns a shared reference to the segmented [`BrowserActionLogStore`].
    #[must_use]
    pub const fn action_log_store(&self) -> &BrowserActionLogStore {
        &self.services.action_log
    }

    /// Returns a shared reference to the human [`PreAuthorizationStore`].
    #[must_use]
    pub fn pre_authorization_store(&self) -> &PreAuthorizationStore {
        self.services.pre_auth_store.as_ref()
    }

    /// Returns a cloned `Arc` handle to the human [`PreAuthorizationStore`] so synchronous and
    /// asynchronous orchestrators can share one authoritative grant table.
    #[must_use]
    pub fn pre_authorization_store_arc(&self) -> Arc<PreAuthorizationStore> {
        Arc::clone(&self.services.pre_auth_store)
    }

    /// Returns a cloned `Arc` handle to the shared active session identifier cell so session
    /// rotations propagate immediately to any attached [`crate::AsyncSharedStateOrchestrator`].
    #[must_use]
    pub fn session_id_arc(&self) -> Arc<std::sync::RwLock<Option<String>>> {
        Arc::clone(&self.services.session_id)
    }

    /// Registers or clears a callback invoked when host runtime settings change so an attached
    /// [`crate::AsyncSharedStateOrchestrator`] can stay synchronized.
    pub fn set_runtime_settings_sync_hook(
        &self,
        hook: Option<crate::async_orchestrator::RuntimeSettingsSyncHook>,
    ) {
        *self
            .services
            .runtime_settings_sync_hook
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = hook;
    }

    /// Notifies any registered runtime-settings sync hook with the latest snapshot.
    pub fn notify_runtime_settings_sync(
        &self,
        settings: &crate::async_orchestrator::RuntimeSettingsSync,
    ) {
        let hook = self
            .services
            .runtime_settings_sync_hook
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .as_ref()
            .map(Arc::clone);
        if let Some(callback) = hook {
            callback(settings);
        }
    }

    /// Injects a live [`browser_core::ByokCredentialVerifier`] so `request_byok_credential` and
    /// `use_byok_key` verify real key presence against the active vault without exposing raw
    /// secrets.
    pub fn set_byok_vault(&self, vault: Arc<dyn browser_core::ByokCredentialVerifier>) {
        self.services.set_byok_vault(vault);
    }

    /// Builder variant of [`Self::set_byok_vault`].
    #[must_use]
    pub fn with_byok_vault(self, vault: Arc<dyn browser_core::ByokCredentialVerifier>) -> Self {
        self.set_byok_vault(vault);
        self
    }

    /// Sets the active session identifier used to match `AllowForSession` pre-authorization grants.
    pub fn set_session_id(&self, session_id: Option<String>) {
        self.services.set_session_id(session_id);
    }

    /// Builder variant of [`Self::set_session_id`].
    #[must_use]
    pub fn with_session_id(self, session_id: impl Into<String>) -> Self {
        self.set_session_id(Some(session_id.into()));
        self
    }

    /// Overrides the configured [`DocumentNormalizer`] used during headless grounding.
    #[must_use]
    pub fn with_normalizer<N: DocumentNormalizer + 'static>(mut self, normalizer: N) -> Self {
        self.core.set_normalizer_arc(Arc::new(normalizer));
        self
    }

    /// Replaces the configured [`DocumentNormalizer`] at runtime with a boxed trait object.
    pub fn set_normalizer_boxed(&mut self, normalizer: Box<dyn DocumentNormalizer>) {
        self.core.set_normalizer_arc(Arc::from(normalizer));
    }

    /// Returns a shared reference to the configured [`DocumentNormalizer`].
    #[must_use]
    pub fn normalizer(&self) -> &dyn DocumentNormalizer {
        self.core.normalizer.as_ref()
    }

    /// Overrides the configured non-pausable compliance [`AuditSink`].
    ///
    /// Unlike [`InMemoryHookBus`], the audit sink is never paused during Zero-Token Sleep.
    #[must_use]
    pub fn with_audit_sink<S: AuditSink + 'static>(mut self, sink: S) -> Self {
        self.services.set_audit_sink(sink);
        self
    }

    /// Replaces the configured non-pausable compliance [`AuditSink`] at runtime with a boxed
    /// trait object, keeping the internal [`MultiAgentBridge`] synchronized.
    pub fn set_audit_sink_boxed(&mut self, sink: Box<dyn AuditSink>) {
        self.services.set_audit_sink_arc(Arc::from(sink));
    }

    /// Configures the [`HumanInspectionPolicy`] used by this orchestrator's [`MultiAgentBridge`].
    #[must_use]
    pub fn with_multi_agent_bridge_policy(self, policy: HumanInspectionPolicy) -> Self {
        self.services.multi_agent_bridge.set_policy(policy);
        self
    }

    /// Returns a shared reference to the [`MultiAgentBridge`] coordinating multi-agent and
    /// non-agentic LLM collaboration with real-time human inspection.
    #[must_use]
    pub const fn multi_agent_bridge(&self) -> &MultiAgentBridge {
        &self.services.multi_agent_bridge
    }

    /// Returns a shared reference to the non-pausable compliance [`AuditSink`].
    #[must_use]
    pub fn audit_sink(&self) -> &dyn AuditSink {
        self.services.audit_sink.as_ref()
    }

    /// Returns a cloned `Arc` handle to the non-pausable compliance [`AuditSink`].
    #[must_use]
    pub fn audit_sink_arc(&self) -> Arc<dyn AuditSink> {
        Arc::clone(&self.services.audit_sink)
    }

    /// Returns a point-in-time snapshot of all recorded compliance [`AuditRecord`] entries.
    #[must_use]
    pub fn audit_records(&self) -> Vec<AuditRecord> {
        self.services.audit_sink.snapshot()
    }

    /// Returns a shared reference to the configured [`AgentConfig`].
    #[must_use]
    pub const fn config(&self) -> &AgentConfig {
        &self.services.config
    }

    /// Returns structured web platform compatibility diagnostics reported by the active engine.
    #[must_use]
    pub fn diagnostics(&self) -> Vec<CompatibilityDiagnostic> {
        self.engine.diagnostics()
    }
}
