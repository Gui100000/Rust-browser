use std::sync::{Arc, PoisonError, RwLock};

use browser_core::{
    AuditSink, DeviceFormFactor, HandoffResolution, InMemoryHookBus, InMemorySkillRegistry,
    NavigationPolicy, PreAuthorizationStore, SandboxExecutionPolicy, TabId, TaintFirewall,
    TerminalBackend, WasiResourceLimits,
};
use web_engine::{
    PreferredColorScheme, PreferredContrast, PreferredReducedMotion, WebEngineFactory,
};

use crate::governance_core::{GovernanceCore, PendingTerminalHandoff};
use crate::protocol::SubscriptionEvent;

use super::AsyncSharedStateOrchestrator;

/// Snapshot of runtime browser settings synchronized from a host [`crate::SharedStateOrchestrator`]
/// into an attached [`AsyncSharedStateOrchestrator`] and its tab engine factory.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct RuntimeSettingsSync {
    /// Whether the strict taint firewall is enabled.
    pub strict_taint_firewall: bool,
    /// Active responsive [`DeviceFormFactor`].
    pub device_form_factor: DeviceFormFactor,
    /// Active [`SandboxExecutionPolicy`].
    pub sandbox_policy: SandboxExecutionPolicy,
    /// Whether ad and tracker blocking is enabled.
    pub adblock_enabled: bool,
    /// Logical viewport width in pixels.
    pub viewport_width: u32,
    /// Logical viewport height in pixels.
    pub viewport_height: u32,
    /// Display scale factor (`devicePixelRatio`).
    pub scale_factor: f32,
    /// Accessibility font scaling factor.
    pub font_scale: f32,
    /// Active WCAG 2.2 `prefers-color-scheme` preference.
    pub color_scheme: PreferredColorScheme,
    /// Active WCAG 2.2 `prefers-contrast` preference.
    pub contrast: PreferredContrast,
    /// Active WCAG 2.2 `prefers-reduced-motion` preference.
    pub reduced_motion: PreferredReducedMotion,
}

/// Callback invoked when host runtime settings change so an attached
/// [`AsyncSharedStateOrchestrator`] can stay synchronized.
pub type RuntimeSettingsSyncHook = Arc<dyn Fn(&RuntimeSettingsSync) + Send + Sync>;

impl<F: WebEngineFactory> AsyncSharedStateOrchestrator<F> {
    /// Replaces the human [`PreAuthorizationStore`] with a shared `Arc` handle so synchronous and
    /// asynchronous orchestrators evaluate and mutate one authoritative grant table.
    #[must_use]
    pub fn with_pre_authorization_store_arc(mut self, store: Arc<PreAuthorizationStore>) -> Self {
        self.services.pre_auth_store = store;
        self
    }

    /// Returns a cloned `Arc` handle to the human [`PreAuthorizationStore`].
    #[must_use]
    pub fn pre_authorization_store_arc(&self) -> Arc<PreAuthorizationStore> {
        Arc::clone(&self.services.pre_auth_store)
    }

    /// Replaces the active session identifier cell with a shared `Arc<RwLock<Option<String>>>`
    /// handle so session rotations on a host orchestrator immediately apply to this orchestrator.
    #[must_use]
    pub fn with_session_id_arc(mut self, session_id: Arc<RwLock<Option<String>>>) -> Self {
        self.services.session_id = session_id;
        self
    }

    /// Returns a cloned `Arc` handle to the shared active session identifier cell so session
    /// rotations propagate immediately to any attached orchestrator.
    #[must_use]
    pub fn session_id_arc(&self) -> Arc<RwLock<Option<String>>> {
        Arc::clone(&self.services.session_id)
    }

    /// Registers or clears a callback invoked when host runtime settings change so attached
    /// orchestrators can stay synchronized.
    pub fn set_runtime_settings_sync_hook(&self, hook: Option<RuntimeSettingsSyncHook>) {
        *self
            .services
            .runtime_settings_sync_hook
            .write()
            .unwrap_or_else(PoisonError::into_inner) = hook;
    }

    /// Notifies any registered runtime-settings sync hook with the latest snapshot.
    pub fn notify_runtime_settings_sync(&self, settings: &RuntimeSettingsSync) {
        let hook = self
            .services
            .runtime_settings_sync_hook
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .as_ref()
            .map(Arc::clone);
        if let Some(callback) = hook {
            callback(settings);
        }
    }

    /// Overrides the configured desktop [`TerminalBackend`] implementation with a shared `Arc`
    /// handle.
    #[must_use]
    pub fn with_terminal_backend_arc(self, backend: Arc<dyn TerminalBackend>) -> Self {
        self.set_terminal_backend_arc(backend);
        self
    }

    /// Replaces the configured desktop [`TerminalBackend`] implementation at runtime with a shared
    /// `Arc` handle.
    pub fn set_terminal_backend_arc(&self, backend: Arc<dyn TerminalBackend>) {
        self.write_core().set_terminal_backend_arc(backend);
    }

    /// Returns a cloned `Arc` handle to the configured [`TerminalBackend`].
    #[must_use]
    pub fn terminal_backend_arc(&self) -> Arc<dyn TerminalBackend> {
        Arc::clone(&self.read_core().terminal_backend)
    }

    /// Returns a shared reference to the underlying [`WebEngineFactory`].
    #[must_use]
    pub const fn factory(&self) -> &F {
        &self.factory
    }

    /// Invokes `f` for each currently registered tab's engine after releasing the tab registry
    /// read lock.
    pub fn for_each_tab_engine(&self, mut f: impl FnMut(&F::Engine)) {
        let engines: Vec<Arc<F::Engine>> = {
            let reg = self.read_registry();
            reg.tabs.values().map(|session| session.engine()).collect()
        };
        for engine in &engines {
            f(engine.as_ref());
        }
    }

    /// Returns a cloned handle to the shared [`InMemoryHookBus`] owned by `GovernanceCore`.
    ///
    /// Mutations such as [`InMemoryHookBus::set_paused`], [`InMemoryHookBus::set_enabled`],
    /// and [`InMemoryHookBus::register`] on the returned handle immediately apply to this
    /// orchestrator because [`InMemoryHookBus`] shares atomic state and its hook registry
    /// across clones.
    #[must_use]
    pub fn hook_bus(&self) -> InMemoryHookBus {
        self.read_core().hook_bus.clone()
    }

    /// Returns a mutable reference to the [`InMemoryHookBus`] owned by `GovernanceCore`.
    pub fn hook_bus_mut(&mut self) -> &mut InMemoryHookBus {
        &mut self
            .core
            .get_mut()
            .unwrap_or_else(PoisonError::into_inner)
            .hook_bus
    }

    /// Returns a point-in-time clone of the configured [`InMemorySkillRegistry`].
    #[must_use]
    pub fn skill_registry(&self) -> InMemorySkillRegistry {
        self.read_core().skill_registry.clone()
    }

    /// Returns a mutable reference to the [`InMemorySkillRegistry`] owned by `GovernanceCore`.
    pub fn skill_registry_mut(&mut self) -> &mut InMemorySkillRegistry {
        &mut self
            .core
            .get_mut()
            .unwrap_or_else(PoisonError::into_inner)
            .skill_registry
    }

    /// Returns a cloned `Arc` handle to the configured [`TaintFirewall`].
    #[must_use]
    pub fn taint_firewall(&self) -> Arc<dyn TaintFirewall> {
        Arc::clone(&self.read_core().taint_firewall)
    }

    /// Returns a cloned snapshot of the configured [`NavigationPolicy`].
    #[must_use]
    pub fn navigation_policy(&self) -> NavigationPolicy {
        self.read_core().navigation_policy.clone()
    }

    /// Returns a cloned `Arc` handle to the configured non-pausable compliance [`AuditSink`].
    #[must_use]
    pub fn audit_sink_arc(&self) -> Arc<dyn AuditSink> {
        Arc::clone(&self.services.audit_sink)
    }

    /// Configures host-enforced [`WasiResourceLimits`] ceilings for MCP `run_wasi_tool`.
    /// Callers can only narrow limits below these host ceilings.
    #[must_use]
    pub fn with_wasi_limits(self, limits: WasiResourceLimits) -> Self {
        self.set_wasi_limits(limits);
        self
    }

    /// Replaces host-enforced [`WasiResourceLimits`] ceilings at runtime.
    pub fn set_wasi_limits(&self, limits: WasiResourceLimits) {
        self.write_core().set_wasi_limits(limits);
    }

    /// Returns a cloned snapshot of the host-enforced [`WasiResourceLimits`] ceilings.
    #[must_use]
    pub fn wasi_limits(&self) -> WasiResourceLimits {
        self.read_core().wasi_limits.clone()
    }

    pub(super) fn execute_pending_terminal_after_handoff(
        &self,
        tab_id: TabId,
        handoff_id: String,
        pending: PendingTerminalHandoff,
        snapshot: GovernanceCore,
        resolution: HandoffResolution,
        can_emit: bool,
    ) {
        match snapshot.authorize_and_execute_terminal_command(
            &self.services,
            tab_id,
            &pending.request,
            resolution,
            pending.actor,
            false,
            |_| {},
        ) {
            Ok(result) => {
                self.write_core().record_completed_handoff_terminal_outcome(
                    &handoff_id,
                    Some(result.clone()),
                    None,
                );
                if can_emit {
                    self.services.enqueue_subscription_event(
                        SubscriptionEvent::TerminalCommandCompleted {
                            handoff_id,
                            tab_id,
                            result,
                        },
                    );
                }
            }
            Err(err) => {
                self.write_core().record_completed_handoff_terminal_outcome(
                    &handoff_id,
                    None,
                    Some(err.to_string()),
                );
            }
        }
    }
}
