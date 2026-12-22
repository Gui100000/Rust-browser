//! Shared [`BrowserAppSession`] boundary implementing [`agent_mcp::OrchestratorHost`] for live
//! loopback MCP HTTP, CDP, and MCP stdio transports.
//!
//! Hosts an isolated per-tab [`agent_mcp::AsyncSharedStateOrchestrator`] backed by
//! [`web_engine::AsyncPureRustWebEngineFactory`] alongside the full [`BrowserApp`] (including
//! `RedbTabManager`, vaults, bookmarks, history, and [`browser_ui::HeadlessUiShell`]) behind
//! `Arc<Mutex<BrowserApp>>`. Concurrent HTTP MCP and CDP requests on separate tabs execute in
//! parallel without holding the `BrowserApp` mutex; the mutex is acquired only briefly after
//! dispatch for metadata and UI reconciliation and never across blocking socket I/O, `.await`,
//! or GUI wake-up callbacks.

use std::collections::BTreeSet;
use std::io::{self, BufRead, Write};
#[cfg(feature = "js")]
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use agent_mcp::async_orchestrator::RuntimeSettingsSync;
use agent_mcp::{
    AgentError, AsyncOrchestratorHost, AsyncSharedStateOrchestrator, CdpCommand, CdpResponse,
    JsonRpcRequest, JsonRpcResponse, McpJsonRpcDispatcher, OrchestratorHost, StdioMcpServer,
    StdioTransportConfig, StdioTransportStats, SubscriptionEvent, SubscriptionFilter,
    TabTargetSnapshot, serve_stdio_with_handler,
};
use browser_core::{
    ActorIdentity, AuditEventKind, AuditOutcome, AuditRecord, ByokCredentialVerifier, ControlMode,
    DefaultTaintFirewall, HandoffReason, HandoffResolution, HandoffState,
    HumanAuthorizationDecision, HumanAuthorizationResponse, InMemoryHookBus, InMemorySkillRegistry,
    StoragePartitionId, TabId, TabManager, TabState, TrustLevel, ViewportSize,
    redact_sensitive_text, register_builtin_modern_web_guidance,
};
use browser_ui::{
    HeadlessUiShell, PreAuthDecisionCommand, PreAuthDecisionWithMessage, SafetyPromptModel, UiShell,
};
use file_normalizer::UniversalNormalizer;
use web_engine::{
    AsyncPureRustWebEngineFactory, PreferredContrast, PreferredReducedMotion, WebEngineBackend,
};

#[cfg(feature = "js")]
use crate::AppHostTarget;
use crate::BrowserApp;

/// Notification payload emitted after a background transport mutates [`BrowserAppSession`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SessionWakeupReason {
    /// `true` when the orchestrator is currently paused in [`HandoffState::WaitingForHuman`].
    pub waiting_for_human: bool,
}

/// Pending async orchestrator handoff resolution captured while handling a desktop GUI safety
/// prompt and executed strictly after releasing the [`BrowserApp`] mutex.
#[cfg_attr(
    not(all(
        feature = "gui-wgpu",
        not(any(target_os = "android", target_os = "ios"))
    )),
    allow(dead_code)
)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum AsyncHandoffResolutionRequest {
    /// Resolve the active async tab's `WaitingForHuman` pause using a granular pre-authorization
    /// decision (`Approve`/`AllowOnce`, `AllowTimes`, `AllowForSession`, `AllowPermanently`, or
    /// `Deny`).
    PreAuth {
        decision: PreAuthDecisionCommand,
        human_message: Option<String>,
        override_mode: Option<ControlMode>,
        rationale: String,
        session_id: String,
    },
    /// Resume the active async tab from `WaitingForHuman` (`TakeManualControl` with
    /// `Some(ControlMode::HumanGui)` or `ResumeAgent` with `None`).
    Resume {
        override_mode: Option<ControlMode>,
        rationale: String,
    },
}

/// Callback invoked after background transport mutations release the [`BrowserApp`] mutex.
pub type WakeupCallback = Arc<dyn Fn(SessionWakeupReason) + Send + Sync>;

/// Callback invoked by loopback `POST /control/attach` to request desktop surface re-attachment.
pub type AttachCallback = Arc<dyn Fn(ViewportSize) -> Result<(), String> + Send + Sync>;

/// Callback invoked when loopback `POST /control/shutdown` requests clean desktop host shutdown.
pub type ShutdownCallback = Arc<dyn Fn() + Send + Sync>;

/// Thread-safe session wrapper hosting an isolated per-tab
/// [`AsyncSharedStateOrchestrator<AsyncPureRustWebEngineFactory>`] alongside a full
/// [`BrowserApp`] behind `Arc<Mutex<BrowserApp>>` so live loopback MCP HTTP, CDP, MCP stdio,
/// and desktop GUI share one authoritative application state.
///
/// Implements [`agent_mcp::OrchestratorHost`]: live HTTP MCP and CDP requests execute concurrently
/// on per-tab async engines without holding the [`BrowserApp`] mutex, acquiring the mutex only
/// briefly after dispatch for metadata and UI reconciliation and never across blocking socket I/O,
/// `.await`, or GUI wake-ups.
#[derive(Clone)]
pub struct BrowserAppSession {
    app: Arc<Mutex<BrowserApp>>,
    async_orchestrator: Arc<AsyncSharedStateOrchestrator<AsyncPureRustWebEngineFactory>>,
    async_host: AsyncOrchestratorHost<AsyncPureRustWebEngineFactory>,
    wakeup_callback: Arc<Mutex<Option<WakeupCallback>>>,
    attach_callback: Arc<Mutex<Option<AttachCallback>>>,
    shutdown_callback: Arc<Mutex<Option<ShutdownCallback>>>,
}

#[cfg(feature = "js")]
fn resolve_default_desktop_js_worker_executable() -> Option<PathBuf> {
    let exe = std::env::current_exe().ok()?;
    let stem = exe.file_stem()?.to_str()?;
    (stem.eq_ignore_ascii_case("browser-app") && exe.is_file()).then_some(exe)
}

fn apply_runtime_settings_to_async_orchestrator(
    async_orchestrator: &AsyncSharedStateOrchestrator<AsyncPureRustWebEngineFactory>,
    settings: &RuntimeSettingsSync,
) {
    async_orchestrator
        .set_taint_firewall(DefaultTaintFirewall::new(settings.strict_taint_firewall));
    async_orchestrator.set_device_form_factor(settings.device_form_factor);
    async_orchestrator.set_sandbox_policy(settings.sandbox_policy);

    let factory = async_orchestrator.factory();
    factory.set_adblock(settings.adblock_enabled);
    factory.set_viewport_metrics(
        settings.viewport_width,
        settings.viewport_height,
        settings.scale_factor,
        settings.font_scale,
    );
    factory.set_media_preferences(
        settings.color_scheme,
        settings.contrast,
        settings.reduced_motion,
    );

    let snapshot = *settings;
    async_orchestrator.for_each_tab_engine(|engine| {
        engine.apply_inner_nonblocking(move |inner| {
            inner.set_adblock_enabled(snapshot.adblock_enabled);
            inner.set_viewport_metrics(
                snapshot.viewport_width,
                snapshot.viewport_height,
                snapshot.scale_factor,
                snapshot.font_scale,
            );
            inner.set_media_preferences(
                snapshot.color_scheme,
                snapshot.contrast,
                snapshot.reduced_motion,
            );
        });
    });
}

fn build_async_orchestrator_from_app(
    app: &BrowserApp,
) -> Arc<AsyncSharedStateOrchestrator<AsyncPureRustWebEngineFactory>> {
    let layout = app.ui.layout();
    let media = app.orchestrator.engine().media_query_context();
    let color_scheme = media.prefers_color_scheme;
    let contrast = if app.config.accessibility.high_contrast_mode {
        PreferredContrast::More
    } else {
        PreferredContrast::NoPreference
    };
    let reduced_motion = if app.config.accessibility.prefers_reduced_motion {
        PreferredReducedMotion::Reduce
    } else {
        PreferredReducedMotion::NoPreference
    };

    let mut factory = AsyncPureRustWebEngineFactory::new()
        .with_adblock(app.config.privacy.adblock_enabled)
        .with_navigation_policy(crate::bootstrap::to_engine_navigation_policy(
            &app.config.navigation,
        ))
        .with_viewport_metrics(
            layout.viewport.width,
            layout.viewport.height,
            layout.scale_metrics.scale_factor,
            layout.scale_metrics.font_scale,
        )
        .with_media_preferences(color_scheme, contrast, reduced_motion);

    if let Some(ref fetcher) = app.http_fetcher {
        factory = factory.with_http_fetcher(Arc::clone(fetcher));
    }

    #[cfg(feature = "js")]
    if app.host_target == AppHostTarget::Desktop {
        let worker_exe = app
            .js_worker_executable
            .clone()
            .or_else(resolve_default_desktop_js_worker_executable);
        factory = factory.with_js_worker_executable(worker_exe);
    }

    let initial_mode = match app.orchestrator.handoff().state() {
        HandoffState::Active { mode } => mode,
        HandoffState::WaitingForHuman { previous_mode, .. } => previous_mode,
    };

    let mut skill_registry = InMemorySkillRegistry::new();
    if app.config.agent.skills_enabled {
        let _ = register_builtin_modern_web_guidance(&mut skill_registry);
        #[cfg(feature = "desktop-profiles")]
        for dir in &app.config.agent.skill_directories {
            let path = std::path::Path::new(dir);
            if path.is_dir() {
                let _ = crate::privacy_migration::load_skills_from_dir_into(
                    &mut skill_registry,
                    path,
                    TrustLevel::UserDirect,
                );
            }
        }
    }

    let byok_vault: Arc<dyn ByokCredentialVerifier> =
        Arc::clone(&app.byok_vault) as Arc<dyn ByokCredentialVerifier>;
    let orchestrator = AsyncSharedStateOrchestrator::with_config(factory, app.config.agent.clone())
        .with_initial_mode(initial_mode)
        .with_navigation_policy(app.config.navigation.clone())
        .with_taint_firewall(DefaultTaintFirewall::new(
            app.config.privacy.strict_taint_firewall,
        ))
        .with_hook_bus(InMemoryHookBus::with_enabled(
            app.config.agent.hooks_enabled,
        ))
        .with_skills_enabled(app.config.agent.skills_enabled)
        .with_skill_registry(skill_registry)
        .with_normalizer(UniversalNormalizer::new())
        .with_audit_sink_arc(app.orchestrator.audit_sink_arc())
        .with_pre_authorization_store_arc(app.orchestrator.pre_authorization_store_arc())
        .with_session_id_arc(app.orchestrator.session_id_arc())
        .with_session_id(app.tabs.session_id().0.clone())
        .with_vault_config(app.config.vault.clone())
        .with_byok_vault(byok_vault)
        .with_terminal_backend_arc(app.orchestrator.terminal_backend_arc())
        .with_translation_engine(Arc::clone(&app.translation_engine))
        .with_device_form_factor(layout.form_factor)
        .with_sandbox_policy(*app.orchestrator.sandbox_policy());

    orchestrator.set_wasi_sandbox_boxed(agent_mcp::default_wasi_sandbox());

    for tab in app.tabs.list_tabs() {
        let partition = StoragePartitionId(format!("session:tab-{}", tab.id.0));
        let _ = orchestrator.register_tab(tab.id, partition);
    }
    if let Some(active) = app.tabs.active_tab() {
        let _ = orchestrator.set_active_tab(active.id);
    }

    let async_orchestrator = Arc::new(orchestrator);
    let weak_async = Arc::downgrade(&async_orchestrator);
    app.orchestrator
        .set_runtime_settings_sync_hook(Some(Arc::new(move |settings| {
            if let Some(target) = weak_async.upgrade() {
                apply_runtime_settings_to_async_orchestrator(&target, settings);
            }
        })));
    async_orchestrator
}

impl BrowserAppSession {
    /// Wraps an owned [`BrowserApp`] in a new shared [`BrowserAppSession`], seeding an isolated
    /// per-tab [`AsyncSharedStateOrchestrator`] with the app's open tabs, policies, hooks,
    /// skills, and shared compliance audit sink.
    #[must_use]
    pub fn new(app: BrowserApp) -> Self {
        let async_orchestrator = build_async_orchestrator_from_app(&app);
        let async_host = AsyncOrchestratorHost::new(Arc::clone(&async_orchestrator));
        Self {
            app: Arc::new(Mutex::new(app)),
            async_orchestrator,
            async_host,
            wakeup_callback: Arc::new(Mutex::new(None)),
            attach_callback: Arc::new(Mutex::new(None)),
            shutdown_callback: Arc::new(Mutex::new(None)),
        }
    }

    /// Wraps an existing `Arc<Mutex<BrowserApp>>` handle in a [`BrowserAppSession`], seeding an
    /// isolated per-tab [`AsyncSharedStateOrchestrator`] from the current app state.
    #[must_use]
    pub fn from_shared(app: Arc<Mutex<BrowserApp>>) -> Self {
        let async_orchestrator = app
            .lock()
            .map(|guard| build_async_orchestrator_from_app(&guard))
            .unwrap_or_else(|_| {
                Arc::new(AsyncSharedStateOrchestrator::new(
                    AsyncPureRustWebEngineFactory::new(),
                ))
            });
        let async_host = AsyncOrchestratorHost::new(Arc::clone(&async_orchestrator));
        Self {
            app,
            async_orchestrator,
            async_host,
            wakeup_callback: Arc::new(Mutex::new(None)),
            attach_callback: Arc::new(Mutex::new(None)),
            shutdown_callback: Arc::new(Mutex::new(None)),
        }
    }

    /// Returns a shared reference to the underlying `Arc<Mutex<BrowserApp>>`.
    #[must_use]
    pub const fn app(&self) -> &Arc<Mutex<BrowserApp>> {
        &self.app
    }

    /// Returns a shared reference to the live per-tab
    /// [`AsyncSharedStateOrchestrator<AsyncPureRustWebEngineFactory>`].
    #[must_use]
    pub const fn async_orchestrator(
        &self,
    ) -> &Arc<AsyncSharedStateOrchestrator<AsyncPureRustWebEngineFactory>> {
        &self.async_orchestrator
    }

    /// Snapshots runtime settings from [`BrowserApp`] under a brief lock, releases the mutex, and
    /// applies them to [`Self::async_orchestrator`] and its tab factory.
    pub fn sync_settings_from_app(&self) {
        let snapshot = self
            .app
            .lock()
            .ok()
            .map(|app| app.runtime_settings_sync_snapshot());
        if let Some(settings) = snapshot {
            apply_runtime_settings_to_async_orchestrator(&self.async_orchestrator, &settings);
        }
    }

    fn active_async_handoff_state(&self) -> HandoffState {
        self.async_orchestrator
            .active_tab_id()
            .and_then(|id| self.async_orchestrator.tab_handoff_state(id).ok())
            .unwrap_or(HandoffState::Active {
                mode: ControlMode::HeadlessGrounding,
            })
    }

    /// Snapshots tab targets and the active tab's [`HandoffState`] from
    /// [`Self::async_orchestrator`] and reconciles them into [`BrowserApp`] (including mirroring
    /// `WaitingForHuman` / `Active` transitions into `app.orchestrator`) without holding the
    /// [`BrowserApp`] mutex across async orchestrator locks or emitting a GUI wakeup callback.
    ///
    /// Returns `true` if tab, handoff, or viewport accessibility state changed.
    pub fn reconcile_from_async_orchestrator(&self) -> bool {
        let snapshots = self.async_orchestrator.tab_targets_snapshot();
        let handoff_state = self.active_async_handoff_state();
        self.app
            .lock()
            .map(|mut app| app.reconcile_from_snapshots(&snapshots, handoff_state))
            .unwrap_or(false)
    }

    fn reconcile_after_async_dispatch(&self) {
        let state_changed = self.reconcile_from_async_orchestrator();
        let waiting_for_human = matches!(
            self.active_async_handoff_state(),
            HandoffState::WaitingForHuman { .. }
        );
        if state_changed || waiting_for_human {
            self.notify_wakeup(waiting_for_human);
        }
    }

    /// Forwards a desktop GUI safety-prompt resolution to the active tab in
    /// [`Self::async_orchestrator`], waking its parked [`agent_mcp::HandoffWaitGate`] and
    /// recording a redacted [`AuditRecord`] on the shared audit sink.
    ///
    /// Callers MUST invoke this method strictly after releasing the [`BrowserApp`] mutex so
    /// lock-order deadlocks between `BrowserApp` and `AsyncSharedStateOrchestrator` cannot occur.
    #[cfg_attr(
        not(all(
            feature = "gui-wgpu",
            not(any(target_os = "android", target_os = "ios"))
        )),
        allow(dead_code)
    )]
    pub(crate) fn resolve_async_handoff_from_gui(
        &self,
        request: &AsyncHandoffResolutionRequest,
    ) -> Result<bool, String> {
        let Some(tab_id) = self.async_orchestrator.active_tab_id() else {
            return Ok(false);
        };
        if !matches!(
            self.async_orchestrator.tab_handoff_state(tab_id),
            Ok(HandoffState::WaitingForHuman { .. })
        ) {
            return Ok(false);
        }

        let (action_label, audit_outcome, redacted_rationale) = match request {
            AsyncHandoffResolutionRequest::PreAuth {
                decision,
                human_message,
                override_mode,
                rationale,
                session_id,
            } => {
                let payload = PreAuthDecisionWithMessage {
                    decision: *decision,
                    human_message: human_message.clone(),
                };
                let response = payload
                    .to_human_authorization_response(session_id.clone())
                    .map_err(|err| err.to_string())?;
                self.async_orchestrator
                    .resolve_handoff_with_response(tab_id, response, *override_mode)
                    .map_err(|err| err.to_string())?;
                let redacted = redact_sensitive_text(rationale.trim());
                let (label, outcome) = match decision {
                    PreAuthDecisionCommand::Deny => (
                        "deny",
                        AuditOutcome::Denied {
                            reason: if redacted.is_empty() {
                                "denied via desktop GUI".to_owned()
                            } else {
                                redacted.clone()
                            },
                        },
                    ),
                    PreAuthDecisionCommand::AllowOnce => ("approve_once", AuditOutcome::Approved),
                    PreAuthDecisionCommand::AllowTimes(_) => {
                        ("approve_times", AuditOutcome::Approved)
                    }
                    PreAuthDecisionCommand::AllowForSession => {
                        ("approve_session", AuditOutcome::Approved)
                    }
                    PreAuthDecisionCommand::AllowPermanently => {
                        ("approve_permanent", AuditOutcome::Approved)
                    }
                };
                (label, outcome, redacted)
            }
            AsyncHandoffResolutionRequest::Resume {
                override_mode,
                rationale,
            } => {
                let redacted = redact_sensitive_text(rationale.trim());
                if let Some(mode) = *override_mode {
                    self.async_orchestrator
                        .resolve_handoff_with_response(
                            tab_id,
                            HumanAuthorizationResponse {
                                decision: HumanAuthorizationDecision::AllowOnce,
                                human_message: None,
                            },
                            Some(mode),
                        )
                        .map_err(|err| err.to_string())?;
                    ("take_manual_control", AuditOutcome::Approved, redacted)
                } else {
                    self.async_orchestrator
                        .resolve_handoff(tab_id, HandoffResolution::Approved, None)
                        .map_err(|err| err.to_string())?;
                    ("resume_agent", AuditOutcome::Approved, redacted)
                }
            }
        };

        let summary = if redacted_rationale.is_empty() {
            format!(
                "desktop GUI safety prompt resolved async handoff ({action_label}) on tab {}",
                tab_id.0
            )
        } else {
            format!(
                "desktop GUI safety prompt resolved async handoff ({action_label}) on tab {}: {redacted_rationale}",
                tab_id.0
            )
        };
        let audit_record = AuditRecord::new(
            ActorIdentity::Human,
            TrustLevel::UserDirect,
            AuditEventKind::HandoffResolved,
            audit_outcome,
            summary,
        )
        .with_tab_id(tab_id);
        self.async_orchestrator.audit_sink().record(audit_record);

        Ok(true)
    }

    /// Registers or clears the event-driven GUI wake-up callback invoked after background
    /// transport mutations release the [`BrowserApp`] mutex.
    pub fn set_wakeup_callback(&self, callback: Option<WakeupCallback>) {
        if let Ok(mut slot) = self.wakeup_callback.lock() {
            *slot = callback;
        }
    }

    /// Registers or clears the callback used by loopback `POST /control/attach` to send
    /// `UiHostCommand::AttachSurface` to the persistent main-thread GUI event loop.
    pub fn set_attach_callback(&self, callback: Option<AttachCallback>) {
        if let Ok(mut slot) = self.attach_callback.lock() {
            *slot = callback;
        }
    }

    /// Registers or clears the callback used to forward loopback `POST /control/shutdown` to
    /// `UiHostCommand::Shutdown` when a desktop GUI host is active.
    pub fn set_shutdown_callback(&self, callback: Option<ShutdownCallback>) {
        if let Ok(mut slot) = self.shutdown_callback.lock() {
            *slot = callback;
        }
    }

    /// Invokes the registered desktop host shutdown callback (if any) without holding the
    /// [`BrowserApp`] mutex, returning `true` if a callback was active and invoked.
    #[must_use]
    pub fn request_host_shutdown(&self) -> bool {
        let cb = self
            .shutdown_callback
            .lock()
            .ok()
            .and_then(|slot| slot.as_ref().map(Arc::clone));
        if let Some(callback) = cb {
            callback();
            true
        } else {
            false
        }
    }

    /// Invokes the registered wake-up callback (if any) without holding the [`BrowserApp`] mutex.
    pub fn notify_wakeup(&self, waiting_for_human: bool) {
        let cb = self
            .wakeup_callback
            .lock()
            .ok()
            .and_then(|slot| slot.as_ref().map(Arc::clone));
        if let Some(callback) = cb {
            callback(SessionWakeupReason { waiting_for_human });
        }
    }

    /// Serves JSON-RPC 2.0 / MCP `2026-07-28` messages over `reader` and `writer` backed by this
    /// shared [`BrowserAppSession`] without holding the [`BrowserApp`] mutex across blocking I/O.
    ///
    /// # Errors
    /// Returns any underlying [`io::Error`] encountered while reading from `reader` or writing
    /// to `writer`.
    pub fn serve_mcp_stdio<R: BufRead, W: Write>(
        self: &Arc<Self>,
        reader: R,
        writer: W,
        config: StdioTransportConfig,
    ) -> Result<StdioTransportStats, io::Error> {
        serve_stdio_with_handler(reader, writer, config, |payload, cfg, stats| {
            let (response, waiting_for_human, should_wakeup) = {
                let Ok(mut app) = self.app.lock() else {
                    stats.errors_returned = stats.errors_returned.saturating_add(1);
                    return Some(
                        "{\"jsonrpc\":\"2.0\",\"id\":null,\"error\":{\"code\":-32603,\"message\":\"Internal error: session lock poisoned\"}}"
                            .to_owned(),
                    );
                };
                let frame_hash_before = app.orchestrator().engine().viewport_frame_hash();
                let mut server = StdioMcpServer::new(app.orchestrator_mut(), cfg.clone());
                let response = server.handle_json_line(payload);
                let frame_stats = server.stats();
                stats.requests_handled = stats
                    .requests_handled
                    .saturating_add(frame_stats.requests_handled);
                stats.notifications_handled = stats
                    .notifications_handled
                    .saturating_add(frame_stats.notifications_handled);
                stats.errors_returned = stats
                    .errors_returned
                    .saturating_add(frame_stats.errors_returned);
                stats.oversized_frames_rejected = stats
                    .oversized_frames_rejected
                    .saturating_add(frame_stats.oversized_frames_rejected);
                let frame_hash_after = app.orchestrator().engine().viewport_frame_hash();
                let reconciled = app.reconcile_from_orchestrator();
                let waiting = matches!(
                    app.orchestrator().handoff().state(),
                    HandoffState::WaitingForHuman { .. }
                );
                let should_wakeup = reconciled || frame_hash_after != frame_hash_before || waiting;
                (response, waiting, should_wakeup)
            };
            if should_wakeup {
                self.notify_wakeup(waiting_for_human);
            }
            response
        })
    }
}

impl OrchestratorHost for BrowserAppSession {
    fn dispatch_mcp_json_sync(
        &self,
        dispatcher: &McpJsonRpcDispatcher,
        raw_body: &str,
    ) -> Option<Option<JsonRpcResponse>> {
        let response = self
            .async_host
            .dispatch_mcp_json_sync(dispatcher, raw_body)?;
        self.reconcile_after_async_dispatch();
        Some(response)
    }

    fn dispatch_mcp_request_sync(
        &self,
        dispatcher: &McpJsonRpcDispatcher,
        req: JsonRpcRequest,
    ) -> Option<Option<JsonRpcResponse>> {
        let response = self.async_host.dispatch_mcp_request_sync(dispatcher, req)?;
        self.reconcile_after_async_dispatch();
        Some(response)
    }

    fn poll_subscription_events(
        &self,
        filter: &SubscriptionFilter,
    ) -> Option<(bool, Vec<SubscriptionEvent>)> {
        self.async_host.poll_subscription_events(filter)
    }

    fn poll_subscription_events_since(
        &self,
        cursor: &mut u64,
        filter: &SubscriptionFilter,
    ) -> Option<(bool, Vec<SubscriptionEvent>)> {
        self.async_host
            .poll_subscription_events_since(cursor, filter)
    }

    fn handoff_gate(&self, tab_id: Option<TabId>) -> Option<Arc<agent_mcp::HandoffWaitGate>> {
        self.async_host.handoff_gate(tab_id)
    }

    fn subscription_event_notifier(&self) -> Option<Arc<agent_mcp::SubscriptionEventNotifier>> {
        self.async_host.subscription_event_notifier()
    }

    fn tab_targets_snapshot(&self) -> Option<Vec<TabTargetSnapshot>> {
        self.async_host.tab_targets_snapshot()
    }

    fn dispatch_cdp(&self, command: CdpCommand) -> Option<Result<CdpResponse, AgentError>> {
        let result = self.async_host.dispatch_cdp(command)?;
        self.reconcile_after_async_dispatch();
        Some(result)
    }

    fn request_surface_attach(&self) -> Result<bool, String> {
        let attach_cb = self
            .attach_callback
            .lock()
            .map_err(|_| "attach callback lock poisoned".to_owned())?
            .as_ref()
            .map(Arc::clone);
        let Some(callback) = attach_cb else {
            return Ok(false);
        };
        let viewport = self
            .app
            .lock()
            .map_err(|_| "browser session lock poisoned".to_owned())?
            .ui()
            .layout()
            .viewport;
        callback(viewport)?;
        Ok(true)
    }

    fn resolve_operator_handoff(
        &self,
        approve: bool,
        rationale: Option<&str>,
    ) -> Result<String, String> {
        let decision = if approve {
            PreAuthDecisionCommand::AllowOnce
        } else {
            PreAuthDecisionCommand::Deny
        };
        let default_rationale = if approve {
            "approved via loopback operator control"
        } else {
            "denied via loopback operator control"
        };
        let effective_rationale = rationale
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(default_rationale);
        let human_message = rationale
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        let payload = PreAuthDecisionWithMessage {
            decision,
            human_message: human_message.clone(),
        };

        let async_decision = if approve {
            HumanAuthorizationDecision::AllowOnce
        } else {
            HumanAuthorizationDecision::Deny
        };
        let async_handoff_resolved = self
            .async_orchestrator
            .active_tab_id()
            .and_then(|tab_id| {
                self.async_orchestrator
                    .resolve_handoff_with_response(
                        tab_id,
                        HumanAuthorizationResponse {
                            decision: async_decision,
                            human_message: human_message.clone(),
                        },
                        None,
                    )
                    .ok()
            })
            .is_some();

        let (result_json, waiting_for_human) = {
            let mut app = self
                .app
                .lock()
                .map_err(|_| "browser session lock poisoned".to_owned())?;
            match app.handle_pre_auth_decision_with_message(
                payload,
                TrustLevel::UserDirect,
                effective_rationale,
            ) {
                Ok(outcome) => {
                    app.reconcile_from_orchestrator();
                    let waiting = matches!(
                        app.orchestrator().handoff().state(),
                        HandoffState::WaitingForHuman { .. }
                    ) || matches!(
                        self.active_async_handoff_state(),
                        HandoffState::WaitingForHuman { .. }
                    );
                    let json_payload = format!(
                        "{{\"approved\":{approve},\"decision\":\"{:?}\",\"handoff_resolved\":{},\"grant_minted\":{}}}",
                        outcome.decision,
                        outcome.handoff_receipt.is_some() || async_handoff_resolved,
                        outcome.grant.is_some(),
                    );
                    (json_payload, waiting)
                }
                Err(_) if async_handoff_resolved => {
                    let snapshots = self.async_orchestrator.tab_targets_snapshot();
                    let handoff_state = self.active_async_handoff_state();
                    app.reconcile_from_snapshots(&snapshots, handoff_state);
                    let waiting = matches!(handoff_state, HandoffState::WaitingForHuman { .. });
                    let json_payload = format!(
                        "{{\"approved\":{approve},\"decision\":\"{decision:?}\",\"handoff_resolved\":true,\"grant_minted\":false}}"
                    );
                    (json_payload, waiting)
                }
                Err(err) => return Err(err.to_string()),
            }
        };
        self.notify_wakeup(waiting_for_human);
        Ok(result_json)
    }
}

fn handoff_switch_matches_state(shell: &HeadlessUiShell, state: HandoffState) -> bool {
    let sw = shell.handoff_switch();
    match state {
        HandoffState::Active { mode } => !sw.waiting_for_human && sw.active_mode == mode,
        HandoffState::WaitingForHuman {
            reason,
            previous_mode,
            token_emissions_suspended,
        } => {
            sw.waiting_for_human
                && sw.waiting_reason == Some(reason)
                && sw.active_mode == previous_mode
                && sw.zero_token_sleep_active == token_emissions_suspended
        }
    }
}

impl BrowserApp {
    /// Consumes this [`BrowserApp`] and wraps it in an `Arc<BrowserAppSession>` suitable for
    /// sharing across live loopback MCP HTTP, CDP, MCP stdio, and desktop GUI without dropping
    /// persistence, vaults, bookmarks, history, or UI state.
    #[must_use]
    pub fn into_live_session(self) -> Arc<BrowserAppSession> {
        Arc::new(BrowserAppSession::new(self))
    }

    /// Reconciles tab, URL, active-tab, and handoff mutations performed on
    /// [`agent_mcp::SharedStateOrchestrator`] back into [`crate::BrowserTabManager`] (committing
    /// directly to `RedbTabManager` when attached) and [`browser_ui::HeadlessUiShell`].
    ///
    /// Returns `true` if tab, handoff, or viewport accessibility state changed.
    pub(crate) fn reconcile_from_orchestrator(&mut self) -> bool {
        let snapshots = self.orchestrator.tab_targets_snapshot();
        let handoff_state = self.orchestrator.handoff().state();
        self.reconcile_from_snapshots(&snapshots, handoff_state)
    }

    /// Reconciles a point-in-time slice of [`TabTargetSnapshot`] entries and active
    /// [`HandoffState`] (from either the sync or async orchestrator) back into
    /// [`crate::BrowserTabManager`] and [`browser_ui::HeadlessUiShell`].
    ///
    /// Reads `self.tabs.list_tabs()` at most once on steady-state no-op requests and skips
    /// redundant UI panel, handoff, and accessibility rebuilds when nothing changed.
    ///
    /// Returns `true` if tab, handoff, or viewport accessibility state changed.
    pub(crate) fn reconcile_from_snapshots(
        &mut self,
        snapshots: &[TabTargetSnapshot],
        handoff_state: HandoffState,
    ) -> bool {
        let current_tabs = self.tabs.list_tabs();
        let mut active_orch_tab: Option<TabId> = None;
        let mut orch_ids = BTreeSet::new();
        let mut tabs_changed = false;

        for snap in snapshots {
            orch_ids.insert(snap.tab_id);
            if snap.active {
                active_orch_tab = Some(snap.tab_id);
            }
            if let Some(existing) = current_tabs.iter().find(|tab| tab.id == snap.tab_id) {
                if !snap.url.is_empty() && existing.url != snap.url {
                    if self.tabs.navigate_tab(snap.tab_id, &snap.url).is_err() {
                        let _ = self.tabs.update_tab_url(snap.tab_id, &snap.url);
                    }
                    tabs_changed = true;
                }
            } else {
                let initial_url = if snap.url.is_empty() {
                    "about:blank"
                } else {
                    snap.url.as_str()
                };
                if let Ok(new_id) = self.tabs.create_tab(initial_url) {
                    if new_id != snap.tab_id {
                        self.orchestrator.register_tab(new_id);
                    }
                    tabs_changed = true;
                }
            }
        }

        for tab in &current_tabs {
            if !orch_ids.contains(&tab.id) && self.tabs.close_tab(tab.id).is_ok() {
                tabs_changed = true;
            }
        }

        if let Some(active_id) = active_orch_tab
            && self.tabs.active_tab().map(|t| t.id) != Some(active_id)
            && self.tabs.get_tab(active_id).is_some()
            && self.tabs.activate_tab(active_id).is_ok()
        {
            let _ = self.orchestrator.set_active_tab(active_id);
            tabs_changed = true;
        }

        let mut handoff_changed = false;
        let current_orch_state = self.orchestrator.handoff().state();
        if current_orch_state != handoff_state {
            match handoff_state {
                HandoffState::WaitingForHuman {
                    reason,
                    previous_mode,
                    ..
                } => {
                    let active_tab_id = self.tabs.active_tab().map_or(TabId(1), |tab| tab.id);
                    match current_orch_state {
                        HandoffState::Active { mode } => {
                            if mode != previous_mode {
                                self.orchestrator.switch_control_mode(previous_mode);
                            }
                            if reason == HandoffReason::ManualEmergencyStop {
                                self.orchestrator.emergency_stop();
                            } else {
                                self.orchestrator.trigger_human_handoff(
                                    active_tab_id,
                                    reason,
                                    "Human intervention required for async MCP session",
                                );
                            }
                            handoff_changed = true;
                        }
                        HandoffState::WaitingForHuman {
                            reason: cur_reason, ..
                        } => {
                            if cur_reason != reason {
                                if reason == HandoffReason::ManualEmergencyStop {
                                    self.orchestrator.emergency_stop();
                                } else {
                                    self.orchestrator.trigger_human_handoff(
                                        active_tab_id,
                                        reason,
                                        "Human intervention required for async MCP session",
                                    );
                                }
                                handoff_changed = true;
                            }
                        }
                    }
                }
                HandoffState::Active { mode } => {
                    if matches!(current_orch_state, HandoffState::WaitingForHuman { .. }) {
                        let _ = self.orchestrator.resume_from_human(Some(mode));
                        if self.pending_pre_auth.is_none()
                            && self.ui.active_safety_prompt().is_some()
                        {
                            self.ui.dismiss_safety_prompt();
                        }
                    } else {
                        self.orchestrator.switch_control_mode(mode);
                    }
                    handoff_changed = true;
                }
            }
        }
        if !handoff_switch_matches_state(&self.ui, handoff_state) {
            self.ui.sync_handoff(handoff_state);
            handoff_changed = true;
        }
        match handoff_state {
            HandoffState::WaitingForHuman { reason, .. } => {
                if let Some(active_tab) = self.tabs.active_tab()
                    && active_tab.state != TabState::WaitingForHuman
                {
                    let active_id = active_tab.id;
                    if self
                        .tabs
                        .set_tab_state(active_id, TabState::WaitingForHuman)
                        .is_ok()
                    {
                        tabs_changed = true;
                    }
                }
                if self.ui.active_safety_prompt().is_none() {
                    self.ui
                        .open_safety_prompt(SafetyPromptModel::from_handoff_reason(reason));
                    handoff_changed = true;
                }
            }
            HandoffState::Active { .. } => {
                if let Some(active_tab) = self.tabs.active_tab()
                    && active_tab.state == TabState::WaitingForHuman
                {
                    let active_id = active_tab.id;
                    if self.tabs.set_tab_state(active_id, TabState::Ready).is_ok() {
                        tabs_changed = true;
                    }
                }
            }
        }

        if tabs_changed {
            let updated_tabs = self.tabs.list_tabs();
            self.ui.sync_tabs(&updated_tabs);
            self.sync_active_tab_navigation_state();
            self.sync_active_tab_context_panel();
            self.sync_compatibility_notices();
        }

        let accessibility_changed = self.sync_viewport_accessibility_if_needed();
        tabs_changed || handoff_changed || accessibility_changed
    }
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use agent_mcp::{CdpCommand, JsonRpcFraming, McpJsonRpcDispatcher, OrchestratorHost};
    use browser_core::{
        BrowserConfig, ControlMode, ExecutionMode, HandoffReason, TabManager, TrustLevel,
        ViewportSize,
    };
    use browser_ui::RecordingAccessibilityBridge;

    use crate::{AppHostTarget, BrowserApp, default_mcp_stdio_config};

    #[test]
    fn read_only_mcp_stdio_http_and_cdp_calls_skip_rebuilds_announcements_and_wakeups() {
        let config = BrowserConfig {
            execution_mode: ExecutionMode::Gui,
            ..BrowserConfig::default()
        };
        let mut app = BrowserApp::new(
            AppHostTarget::Desktop,
            config,
            ViewportSize::new(1280, 800, 1.0),
        );
        app.orchestrator_mut()
            .switch_control_mode(ControlMode::Collaborative);
        app.reconcile_from_orchestrator();
        let bridge = RecordingAccessibilityBridge::new();
        app.ui_mut()
            .set_accessibility_bridge(Box::new(bridge.clone()));
        app.ui_mut().attach_accessibility_adapter();
        app.web_engine_mut().load_html(
            "https://steady.example/page",
            "<html><head><title>Steady</title></head><body><h1>Steady State</h1></body></html>",
        );
        app.sync_viewport_accessibility();

        // Ensure steady-state reconcile is a no-op before wrapping into a live session.
        assert!(!app.reconcile_from_orchestrator());
        let initial_publishes = bridge.snapshots().len();
        let initial_subtree = app.ui().viewport_accessibility().cloned();

        let session = app.into_live_session();
        let wakeups = Arc::new(AtomicUsize::new(0));
        let wakeups_cb = Arc::clone(&wakeups);
        let waiting_wakeups = Arc::new(AtomicUsize::new(0));
        let waiting_cb = Arc::clone(&waiting_wakeups);
        session.set_wakeup_callback(Some(Arc::new(move |reason| {
            wakeups_cb.fetch_add(1, Ordering::SeqCst);
            if reason.waiting_for_human {
                waiting_cb.fetch_add(1, Ordering::SeqCst);
            }
        })));

        // 1. Consecutive read-only MCP stdio calls (initialize, ping, tools/list).
        let stdio_input = concat!(
            "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{}}\n",
            "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"ping\",\"params\":{}}\n",
            "{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"tools/list\",\"params\":{}}\n"
        );
        let mut stdio_out = Vec::new();
        let stats = session
            .serve_mcp_stdio(
                Cursor::new(stdio_input.as_bytes()),
                &mut stdio_out,
                default_mcp_stdio_config(JsonRpcFraming::NewlineDelimited),
            )
            .expect("stdio read-only calls should succeed");
        assert_eq!(stats.requests_handled, 3);
        assert_eq!(
            bridge.snapshots().len(),
            initial_publishes,
            "read-only MCP stdio calls must not rebuild accessibility or emit duplicate handoff announcements"
        );
        assert_eq!(
            wakeups.load(Ordering::SeqCst),
            0,
            "read-only MCP stdio calls must not trigger needless GUI wakeups"
        );

        // 2. Consecutive read-only MCP HTTP calls via dispatch_mcp_json_sync.
        let dispatcher = McpJsonRpcDispatcher::new();
        let ping_resp = session
            .dispatch_mcp_json_sync(
                &dispatcher,
                r#"{"jsonrpc":"2.0","id":10,"method":"ping","params":{}}"#,
            )
            .expect("host should handle ping");
        assert!(ping_resp.is_some());
        let list_resp = session
            .dispatch_mcp_json_sync(
                &dispatcher,
                r#"{"jsonrpc":"2.0","id":11,"method":"tools/list","params":{}}"#,
            )
            .expect("host should handle tools/list");
        assert!(list_resp.is_some());
        assert_eq!(
            bridge.snapshots().len(),
            initial_publishes,
            "read-only MCP HTTP calls must not rebuild accessibility or emit duplicate announcements"
        );
        assert_eq!(
            wakeups.load(Ordering::SeqCst),
            0,
            "read-only MCP HTTP calls must not trigger needless GUI wakeups"
        );

        // 3. Consecutive read-only CDP calls via dispatch_cdp (DOM.getDocument).
        for id in [20, 21] {
            let cdp_resp = session
                .dispatch_cdp(CdpCommand {
                    id,
                    method: "DOM.getDocument".to_owned(),
                    params: Default::default(),
                    trust: TrustLevel::UserDirect,
                    tab_id: None,
                    actor: None,
                    correlation_id: None,
                })
                .expect("host should handle CDP command");
            assert!(cdp_resp.is_ok(), "DOM.getDocument should succeed");
        }
        assert_eq!(
            bridge.snapshots().len(),
            initial_publishes,
            "read-only CDP calls must not rebuild accessibility or emit duplicate announcements"
        );
        assert_eq!(
            wakeups.load(Ordering::SeqCst),
            0,
            "read-only CDP calls must not trigger needless GUI wakeups"
        );
        {
            let guard = session.app().lock().expect("lock app");
            assert_eq!(
                guard.ui().viewport_accessibility(),
                initial_subtree.as_ref(),
                "mounted ViewportAccessibilitySubtree must remain unchanged across read-only calls"
            );
        }

        // 4. Transitioning into WaitingForHuman must invalidate the fingerprint, update UI,
        //    and trigger a GUI wakeup with waiting_for_human = true.
        let active_tab = session
            .app()
            .lock()
            .expect("lock app")
            .tabs()
            .active_tab()
            .expect("active tab")
            .id;
        {
            let mut guard = session.app().lock().expect("lock app");
            guard.orchestrator_mut().trigger_human_handoff(
                active_tab,
                HandoffReason::ManualEmergencyStop,
                "operator approval needed",
            );
        }
        let mut stdio_out_after_handoff = Vec::new();
        let _ = session
            .serve_mcp_stdio(
                Cursor::new(b"{\"jsonrpc\":\"2.0\",\"id\":30,\"method\":\"ping\",\"params\":{}}\n"),
                &mut stdio_out_after_handoff,
                default_mcp_stdio_config(JsonRpcFraming::NewlineDelimited),
            )
            .expect("stdio ping during handoff should succeed");
        assert!(
            bridge.snapshots().len() > initial_publishes,
            "handoff transition must update UI and remount accessibility immediately"
        );
        assert!(
            waiting_wakeups.load(Ordering::SeqCst) >= 1,
            "WaitingForHuman must trigger GUI wakeup"
        );
    }
}
