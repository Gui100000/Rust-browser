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
use std::sync::{Arc, Mutex};

use agent_mcp::{
    AgentError, AsyncOrchestratorHost, AsyncSharedStateOrchestrator, CdpCommand, CdpResponse,
    JsonRpcRequest, JsonRpcResponse, McpJsonRpcDispatcher, OrchestratorHost, StdioMcpServer,
    StdioTransportConfig, StdioTransportStats, SubscriptionEvent, SubscriptionFilter,
    TabTargetSnapshot, serve_stdio_with_handler,
};
use browser_core::{
    ControlMode, DefaultTaintFirewall, HandoffState, HumanAuthorizationDecision,
    HumanAuthorizationResponse, InMemoryHookBus, InMemorySkillRegistry, SandboxExecutionPolicy,
    StoragePartitionId, TabId, TabManager, TabState, TrustLevel, ViewportSize,
    register_builtin_modern_web_guidance,
};
use browser_ui::{PreAuthDecisionCommand, PreAuthDecisionWithMessage, SafetyPromptModel, UiShell};
use file_normalizer::UniversalNormalizer;
use web_engine::{
    AsyncPureRustWebEngineFactory, PreferredColorScheme, PreferredContrast, PreferredReducedMotion,
};

use crate::{AppHostTarget, BrowserApp};

/// Notification payload emitted after a background transport mutates [`BrowserAppSession`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SessionWakeupReason {
    /// `true` when the orchestrator is currently paused in [`HandoffState::WaitingForHuman`].
    pub waiting_for_human: bool,
}

/// Callback invoked after background transport mutations release the [`BrowserApp`] mutex.
pub type WakeupCallback = Arc<dyn Fn(SessionWakeupReason) + Send + Sync>;

/// Callback invoked by loopback `POST /control/attach` to request desktop surface re-attachment.
pub type AttachCallback = Arc<dyn Fn(ViewportSize) -> Result<(), String> + Send + Sync>;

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
}

fn build_async_orchestrator_from_app(
    app: &BrowserApp,
) -> Arc<AsyncSharedStateOrchestrator<AsyncPureRustWebEngineFactory>> {
    let layout = app.ui.layout();
    let color_scheme = if app
        .config
        .accessibility
        .theme_preference
        .resolves_to_dark(None)
    {
        PreferredColorScheme::Dark
    } else {
        PreferredColorScheme::Light
    };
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

    let desktop_terminal_enabled =
        cfg!(feature = "desktop-profiles") && app.host_target == AppHostTarget::Desktop;
    let sandbox_policy = SandboxExecutionPolicy::new(app.config.privacy.strict_taint_firewall)
        .with_desktop_terminal(desktop_terminal_enabled);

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
        .with_device_form_factor(layout.form_factor)
        .with_sandbox_policy(sandbox_policy);

    orchestrator.set_wasi_sandbox_boxed(agent_mcp::default_wasi_sandbox());

    for tab in app.tabs.list_tabs() {
        let partition = StoragePartitionId(format!("session:tab-{}", tab.id.0));
        let _ = orchestrator.register_tab(tab.id, partition);
    }
    if let Some(active) = app.tabs.active_tab() {
        let _ = orchestrator.set_active_tab(active.id);
    }

    Arc::new(orchestrator)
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

    fn active_async_handoff_state(&self) -> HandoffState {
        self.async_orchestrator
            .active_tab_id()
            .and_then(|id| self.async_orchestrator.tab_handoff_state(id).ok())
            .unwrap_or(HandoffState::Active {
                mode: ControlMode::HeadlessGrounding,
            })
    }

    fn reconcile_after_async_dispatch(&self) {
        let snapshots = self.async_orchestrator.tab_targets_snapshot();
        let handoff_state = self.active_async_handoff_state();
        let waiting_for_human = matches!(handoff_state, HandoffState::WaitingForHuman { .. });
        if let Ok(mut app) = self.app.lock() {
            app.reconcile_from_snapshots(&snapshots, handoff_state);
        }
        self.notify_wakeup(waiting_for_human);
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
            let (response, waiting_for_human) = {
                let Ok(mut app) = self.app.lock() else {
                    stats.errors_returned = stats.errors_returned.saturating_add(1);
                    return Some(
                        "{\"jsonrpc\":\"2.0\",\"id\":null,\"error\":{\"code\":-32603,\"message\":\"Internal error: session lock poisoned\"}}"
                            .to_owned(),
                    );
                };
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
                app.reconcile_from_orchestrator();
                let waiting = matches!(
                    app.orchestrator().handoff().state(),
                    HandoffState::WaitingForHuman { .. }
                );
                (response, waiting)
            };
            self.notify_wakeup(waiting_for_human);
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
    pub(crate) fn reconcile_from_orchestrator(&mut self) {
        let snapshots = self.orchestrator.tab_targets_snapshot();
        let handoff_state = self.orchestrator.handoff().state();
        self.reconcile_from_snapshots(&snapshots, handoff_state);
    }

    /// Reconciles a point-in-time slice of [`TabTargetSnapshot`] entries and active
    /// [`HandoffState`] (from either the sync or async orchestrator) back into
    /// [`crate::BrowserTabManager`] and [`browser_ui::HeadlessUiShell`].
    pub(crate) fn reconcile_from_snapshots(
        &mut self,
        snapshots: &[TabTargetSnapshot],
        handoff_state: HandoffState,
    ) {
        let mut active_orch_tab: Option<TabId> = None;
        let mut orch_ids = BTreeSet::new();

        for snap in snapshots {
            orch_ids.insert(snap.tab_id);
            if snap.active {
                active_orch_tab = Some(snap.tab_id);
            }
            if let Some(existing) = self.tabs.get_tab(snap.tab_id) {
                if !snap.url.is_empty()
                    && existing.url != snap.url
                    && self.tabs.navigate_tab(snap.tab_id, &snap.url).is_err()
                {
                    let _ = self.tabs.update_tab_url(snap.tab_id, &snap.url);
                }
            } else {
                let initial_url = if snap.url.is_empty() {
                    "about:blank"
                } else {
                    snap.url.as_str()
                };
                if let Ok(new_id) = self.tabs.create_tab(initial_url)
                    && new_id != snap.tab_id
                {
                    self.orchestrator.register_tab(new_id);
                }
            }
        }

        let stale_ids: Vec<TabId> = self
            .tabs
            .list_tabs()
            .into_iter()
            .filter(|tab| !orch_ids.contains(&tab.id))
            .map(|tab| tab.id)
            .collect();
        for stale_id in stale_ids {
            let _ = self.tabs.close_tab(stale_id);
        }

        if let Some(active_id) = active_orch_tab
            && self.tabs.active_tab().map(|t| t.id) != Some(active_id)
            && self.tabs.get_tab(active_id).is_some()
        {
            let _ = self.tabs.activate_tab(active_id);
        }

        self.ui.sync_handoff(handoff_state);
        match handoff_state {
            HandoffState::WaitingForHuman { reason, .. } => {
                if let Some(active_id) = self.tabs.active_tab().map(|tab| tab.id) {
                    let _ = self
                        .tabs
                        .set_tab_state(active_id, TabState::WaitingForHuman);
                }
                if self.ui.active_safety_prompt().is_none() {
                    self.ui
                        .open_safety_prompt(SafetyPromptModel::from_handoff_reason(reason));
                }
            }
            HandoffState::Active { .. } => {
                if let Some(active_tab) = self.tabs.active_tab()
                    && active_tab.state == TabState::WaitingForHuman
                {
                    let active_id = active_tab.id;
                    let _ = self.tabs.set_tab_state(active_id, TabState::Ready);
                }
            }
        }

        self.ui.sync_tabs(&self.tabs.list_tabs());
        self.sync_active_tab_navigation_state();
        self.sync_active_tab_context_panel();
        self.sync_compatibility_notices();
        self.sync_viewport_accessibility_if_needed();
    }
}
