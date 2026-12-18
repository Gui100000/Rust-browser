//! Shared [`BrowserAppSession`] boundary implementing [`agent_mcp::OrchestratorHost`] for live
//! loopback MCP HTTP and CDP transports.
//!
//! Retains the full [`BrowserApp`] (including `RedbTabManager`, vaults, bookmarks, history, and
//! [`browser_ui::HeadlessUiShell`]) behind `Arc<Mutex<BrowserApp>>` and reconciles orchestrator
//! tab, URL, and handoff mutations back into [`crate::BrowserTabManager`] and `HeadlessUiShell`
//! after each mutating transport call while never holding the mutex across blocking socket I/O.

use std::collections::BTreeSet;
use std::sync::{Arc, Mutex};

use agent_mcp::{
    AgentError, CdpBridge, CdpCommand, CdpResponse, JsonRpcResponse, McpJsonRpcDispatcher,
    OrchestratorHost, SubscriptionEvent, SubscriptionFilter, TabTargetSnapshot,
};
use browser_core::{HandoffState, TabId, TabManager, TabState};
use browser_ui::{SafetyPromptModel, UiShell};

use crate::BrowserApp;

/// Thread-safe session wrapper retaining a full [`BrowserApp`] behind `Arc<Mutex<BrowserApp>>`
/// so live loopback MCP HTTP and CDP transports share one authoritative application state.
///
/// Implements [`agent_mcp::OrchestratorHost`], acquiring the mutex strictly for the synchronous
/// dispatch and reconciliation step and never across blocking socket I/O.
#[derive(Clone)]
pub struct BrowserAppSession {
    app: Arc<Mutex<BrowserApp>>,
}

impl BrowserAppSession {
    /// Wraps an owned [`BrowserApp`] in a new shared [`BrowserAppSession`].
    #[must_use]
    pub fn new(app: BrowserApp) -> Self {
        Self {
            app: Arc::new(Mutex::new(app)),
        }
    }

    /// Wraps an existing `Arc<Mutex<BrowserApp>>` handle in a [`BrowserAppSession`].
    #[must_use]
    pub const fn from_shared(app: Arc<Mutex<BrowserApp>>) -> Self {
        Self { app }
    }

    /// Returns a shared reference to the underlying `Arc<Mutex<BrowserApp>>`.
    #[must_use]
    pub const fn app(&self) -> &Arc<Mutex<BrowserApp>> {
        &self.app
    }
}

impl OrchestratorHost for BrowserAppSession {
    fn dispatch_mcp_json_sync(
        &self,
        dispatcher: &McpJsonRpcDispatcher,
        raw_body: &str,
    ) -> Option<Option<JsonRpcResponse>> {
        let mut app = self.app.lock().ok()?;
        let response = dispatcher.handle_raw_json_sync(app.orchestrator_mut(), raw_body);
        app.reconcile_from_orchestrator();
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

    fn tab_targets_snapshot(&self) -> Option<Vec<TabTargetSnapshot>> {
        let app = self.app.lock().ok()?;
        Some(app.orchestrator().tab_targets_snapshot())
    }

    fn dispatch_cdp(&self, command: CdpCommand) -> Option<Result<CdpResponse, AgentError>> {
        let mut app = self.app.lock().ok()?;
        let result = app.orchestrator_mut().dispatch_cdp(command);
        app.reconcile_from_orchestrator();
        Some(result)
    }
}

impl BrowserApp {
    /// Consumes this [`BrowserApp`] and wraps it in an `Arc<BrowserAppSession>` suitable for
    /// sharing across live loopback MCP HTTP and CDP listeners without dropping persistence,
    /// vaults, bookmarks, history, or UI state.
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
