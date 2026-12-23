use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, PoisonError, RwLock};

use browser_core::{
    ActorIdentity, AgentConfig, AuditEventKind, AuditOutcome, AuditRecord, AuditSink,
    BrowserActionLogStore, ByokCredentialVerifier, InMemoryAuditSink, PreAuthorizationStore,
    TabContextRegistry, TabId, TrustLevel,
};
use web_engine::{AuthorizedAgentTranslationOverride, WebPageTranslationEngine};

use crate::async_orchestrator::RuntimeSettingsSyncHook;
use crate::multi_agent_bridge::{HumanInspectionPolicy, MultiAgentBridge};
use crate::protocol::{SubscriptionEvent, SubscriptionFilter};
use crate::session_handoff::SessionHandoffWorkspace;

use super::subscription::{SubscriptionEventLog, SubscriptionEventNotifier};

/// Immutable or interior-mutable governance services shared without requiring a write lock.
pub(crate) struct GovernanceServices {
    pub config: AgentConfig,
    pub audit_sink: Arc<dyn AuditSink>,
    pub multi_agent_bridge: MultiAgentBridge,
    pub session_handoff_workspace: SessionHandoffWorkspace,
    pub action_log: BrowserActionLogStore,
    pub pre_auth_store: Arc<PreAuthorizationStore>,
    pub tab_context_registry: TabContextRegistry,
    pub agent_translation_overrides: RwLock<BTreeMap<TabId, AuthorizedAgentTranslationOverride>>,
    pub translation_engine: RwLock<Arc<WebPageTranslationEngine>>,
    pub exact_copy_export_dir: RwLock<Option<PathBuf>>,
    pub byok_vault: RwLock<Option<Arc<dyn ByokCredentialVerifier>>>,
    pub session_id: Arc<RwLock<Option<String>>>,
    pub runtime_settings_sync_hook: RwLock<Option<RuntimeSettingsSyncHook>>,
    pub subscription_events: Mutex<SubscriptionEventLog>,
    pub subscription_notifier: Arc<SubscriptionEventNotifier>,
}

impl GovernanceServices {
    pub(crate) fn new(config: AgentConfig) -> Self {
        let audit_sink: Arc<dyn AuditSink> = Arc::new(InMemoryAuditSink::default());
        let multi_agent_bridge = MultiAgentBridge::with_audit_sink(
            HumanInspectionPolicy::default(),
            Arc::clone(&audit_sink),
        );
        Self {
            config,
            audit_sink,
            multi_agent_bridge,
            session_handoff_workspace: SessionHandoffWorkspace::new(),
            action_log: BrowserActionLogStore::new(),
            pre_auth_store: Arc::new(PreAuthorizationStore::new()),
            tab_context_registry: TabContextRegistry::new(),
            agent_translation_overrides: RwLock::new(BTreeMap::new()),
            translation_engine: RwLock::new(Arc::new(
                WebPageTranslationEngine::with_default_dictionary(),
            )),
            exact_copy_export_dir: RwLock::new(None),
            byok_vault: RwLock::new(None),
            session_id: Arc::new(RwLock::new(None)),
            runtime_settings_sync_hook: RwLock::new(None),
            subscription_events: Mutex::new(SubscriptionEventLog::default()),
            subscription_notifier: Arc::new(SubscriptionEventNotifier::new()),
        }
    }

    pub(crate) fn set_byok_vault(&self, vault: Arc<dyn ByokCredentialVerifier>) {
        *self
            .byok_vault
            .write()
            .unwrap_or_else(PoisonError::into_inner) = Some(vault);
    }

    pub(crate) fn byok_vault(&self) -> Option<Arc<dyn ByokCredentialVerifier>> {
        self.byok_vault
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .as_ref()
            .map(Arc::clone)
    }

    pub(crate) fn set_session_id(&self, session_id: Option<String>) {
        *self
            .session_id
            .write()
            .unwrap_or_else(PoisonError::into_inner) = session_id;
    }

    pub(crate) fn active_session_id(&self) -> Option<String> {
        self.session_id
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    pub(crate) fn clear_agent_translation_override_for_tab(&self, tab_id: TabId) {
        self.agent_translation_overrides
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&tab_id);
    }

    pub(crate) fn translation_engine(&self) -> Arc<WebPageTranslationEngine> {
        Arc::clone(
            &self
                .translation_engine
                .read()
                .unwrap_or_else(PoisonError::into_inner),
        )
    }

    pub(crate) fn set_translation_engine(&self, engine: Arc<WebPageTranslationEngine>) {
        *self
            .translation_engine
            .write()
            .unwrap_or_else(PoisonError::into_inner) = engine;
    }

    pub(crate) fn enqueue_subscription_event(&self, event: SubscriptionEvent) {
        {
            let mut log = self
                .subscription_events
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            let _ = log.enqueue(event);
        }
        self.subscription_notifier.notify_all();
    }

    pub(crate) fn clear_subscription_events(&self) {
        {
            self.subscription_events
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .clear();
        }
        self.subscription_notifier.notify_all();
    }

    pub(crate) fn clear_subscription_events_for_tab(&self, tab_id: TabId) {
        {
            self.subscription_events
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .clear_for_tab(tab_id);
        }
        self.subscription_notifier.notify_all();
    }

    pub(crate) fn drain_subscription_events_with<F>(
        &self,
        filter: &SubscriptionFilter,
        can_emit_for_tab: F,
    ) -> Vec<SubscriptionEvent>
    where
        F: FnMut(TabId) -> bool,
    {
        self.subscription_events
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .drain_default_with(filter, can_emit_for_tab)
    }

    pub(crate) fn read_subscription_events_since_with<F>(
        &self,
        cursor: &mut u64,
        filter: &SubscriptionFilter,
        can_emit_for_tab: F,
    ) -> Vec<SubscriptionEvent>
    where
        F: FnMut(TabId) -> bool,
    {
        self.subscription_events
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .read_since(cursor, filter, can_emit_for_tab)
    }

    pub(crate) fn subscription_notifier(&self) -> Arc<SubscriptionEventNotifier> {
        Arc::clone(&self.subscription_notifier)
    }

    pub(crate) fn notify_subscription_waiters(&self) {
        self.subscription_notifier.notify_all();
    }

    pub(crate) fn set_audit_sink<S: AuditSink + 'static>(&mut self, sink: S) {
        self.set_audit_sink_arc(Arc::new(sink));
    }

    pub(crate) fn set_audit_sink_arc(&mut self, sink: Arc<dyn AuditSink>) {
        self.multi_agent_bridge.set_audit_sink(Arc::clone(&sink));
        self.audit_sink = sink;
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn record_audit(
        &self,
        actor: ActorIdentity,
        trust: TrustLevel,
        correlation_id: Option<&str>,
        tab_id: Option<TabId>,
        event: AuditEventKind,
        outcome: AuditOutcome,
        summary: impl Into<String>,
    ) {
        let mut record = AuditRecord::new(actor, trust, event, outcome, summary);
        if let Some(id) = correlation_id {
            record = record.with_correlation_id(id);
        }
        if let Some(tab) = tab_id {
            record = record.with_tab_id(tab);
        }
        self.audit_sink.record(record);
    }
}
