//! Shared [`BrowserAppSession`] boundary implementing [`agent_mcp::OrchestratorHost`] for live
//! loopback MCP HTTP, CDP, and MCP stdio transports.
//!
//! Retains the full [`BrowserApp`] (including `RedbTabManager`, vaults, bookmarks, history, and
//! [`browser_ui::HeadlessUiShell`]) behind `Arc<Mutex<BrowserApp>>` and reconciles orchestrator
//! tab, URL, and handoff mutations back into [`crate::BrowserTabManager`] and `HeadlessUiShell`
//! after each mutating transport call while never holding the mutex across blocking socket I/O
//! or GUI wake-up callbacks.

use std::collections::BTreeSet;
use std::io::{self, BufRead, Write};
use std::sync::{Arc, Mutex};

use agent_mcp::{
    AgentError, CdpBridge, CdpCommand, CdpResponse, JsonRpcResponse, McpJsonRpcDispatcher,
    OrchestratorHost, StdioMcpServer, StdioTransportConfig, StdioTransportStats, SubscriptionEvent,
    SubscriptionFilter, TabTargetSnapshot, serve_stdio_with_handler,
};
use browser_core::{HandoffState, TabId, TabManager, TabState, TrustLevel, ViewportSize};
use browser_ui::{PreAuthDecisionCommand, PreAuthDecisionWithMessage, SafetyPromptModel, UiShell};

use crate::BrowserApp;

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

/// Thread-safe session wrapper retaining a full [`BrowserApp`] behind `Arc<Mutex<BrowserApp>>`
/// so live loopback MCP HTTP, CDP, MCP stdio, and desktop GUI share one authoritative application
/// state.
///
/// Implements [`agent_mcp::OrchestratorHost`], acquiring the mutex strictly for the synchronous
/// dispatch and reconciliation step and never across blocking socket I/O or GUI wake-ups.
#[derive(Clone)]
pub struct BrowserAppSession {
    app: Arc<Mutex<BrowserApp>>,
    wakeup_callback: Arc<Mutex<Option<WakeupCallback>>>,
    attach_callback: Arc<Mutex<Option<AttachCallback>>>,
}

impl BrowserAppSession {
    /// Wraps an owned [`BrowserApp`] in a new shared [`BrowserAppSession`].
    #[must_use]
    pub fn new(app: BrowserApp) -> Self {
        Self {
            app: Arc::new(Mutex::new(app)),
            wakeup_callback: Arc::new(Mutex::new(None)),
            attach_callback: Arc::new(Mutex::new(None)),
        }
    }

    /// Wraps an existing `Arc<Mutex<BrowserApp>>` handle in a [`BrowserAppSession`].
    #[must_use]
    pub fn from_shared(app: Arc<Mutex<BrowserApp>>) -> Self {
        Self {
            app,
            wakeup_callback: Arc::new(Mutex::new(None)),
            attach_callback: Arc::new(Mutex::new(None)),
        }
    }

    /// Returns a shared reference to the underlying `Arc<Mutex<BrowserApp>>`.
    #[must_use]
    pub const fn app(&self) -> &Arc<Mutex<BrowserApp>> {
        &self.app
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
        let (response, waiting_for_human) = {
            let mut app = self.app.lock().ok()?;
            let response = dispatcher.handle_raw_json_sync(app.orchestrator_mut(), raw_body);
            app.reconcile_from_orchestrator();
            let waiting = matches!(
                app.orchestrator().handoff().state(),
                HandoffState::WaitingForHuman { .. }
            );
            (response, waiting)
        };
        self.notify_wakeup(waiting_for_human);
        Some(response)
    }

    fn poll_subscription_events(
        &self,
        filter: &SubscriptionFilter,
    ) -> Option<(bool, Vec<SubscriptionEvent>)> {
        let mut app = self.app.lock().ok()?;
        let orch = app.orchestrator_mut();
        if !orch.handoff().can_emit_agent_updates() {
            Some((true, Vec::new()))
        } else {
            let events = orch.drain_subscription_events(filter);
            Some((false, events))
        }
    }

    fn poll_subscription_events_since(
        &self,
        cursor: &mut u64,
        filter: &SubscriptionFilter,
    ) -> Option<(bool, Vec<SubscriptionEvent>)> {
        let app = self.app.lock().ok()?;
        let orch = app.orchestrator();
        if !orch.handoff().can_emit_agent_updates() {
            Some((true, Vec::new()))
        } else {
            let events = orch.read_subscription_events_since(cursor, filter);
            Some((false, events))
        }
    }

    fn handoff_gate(&self, tab_id: Option<TabId>) -> Option<Arc<agent_mcp::HandoffWaitGate>> {
        let app = self.app.lock().ok()?;
        let orch = app.orchestrator();
        let target = tab_id.unwrap_or_else(|| orch.active_tab_id());
        orch.tab_handoff_gate(target).ok()
    }

    fn subscription_event_notifier(&self) -> Option<Arc<agent_mcp::SubscriptionEventNotifier>> {
        let app = self.app.lock().ok()?;
        Some(app.orchestrator().subscription_event_notifier())
    }

    fn tab_targets_snapshot(&self) -> Option<Vec<TabTargetSnapshot>> {
        let app = self.app.lock().ok()?;
        Some(app.orchestrator().tab_targets_snapshot())
    }

    fn dispatch_cdp(&self, command: CdpCommand) -> Option<Result<CdpResponse, AgentError>> {
        let (result, waiting_for_human) = {
            let mut app = self.app.lock().ok()?;
            let result = app.orchestrator_mut().dispatch_cdp(command);
            app.reconcile_from_orchestrator();
            let waiting = matches!(
                app.orchestrator().handoff().state(),
                HandoffState::WaitingForHuman { .. }
            );
            (result, waiting)
        };
        self.notify_wakeup(waiting_for_human);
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
            human_message,
        };

        let (result_json, waiting_for_human) = {
            let mut app = self
                .app
                .lock()
                .map_err(|_| "browser session lock poisoned".to_owned())?;
            let outcome = app
                .handle_pre_auth_decision_with_message(
                    payload,
                    TrustLevel::UserDirect,
                    effective_rationale,
                )
                .map_err(|err| err.to_string())?;
            app.reconcile_from_orchestrator();
            let waiting = matches!(
                app.orchestrator().handoff().state(),
                HandoffState::WaitingForHuman { .. }
            );
            let json_payload = format!(
                "{{\"approved\":{approve},\"decision\":\"{:?}\",\"handoff_resolved\":{},\"grant_minted\":{}}}",
                outcome.decision,
                outcome.handoff_receipt.is_some(),
                outcome.grant.is_some(),
            );
            (json_payload, waiting)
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
        let mut active_orch_tab: Option<TabId> = None;
        let mut orch_ids = BTreeSet::new();

        for snap in &snapshots {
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

        let handoff_state = self.orchestrator.handoff().state();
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
