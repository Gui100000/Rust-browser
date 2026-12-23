//! Linear-time snapshot reconciliation between orchestrators (`SharedStateOrchestrator` /
//! `AsyncSharedStateOrchestrator`) and [`BrowserApp`] tab, handoff, and accessibility state.

use std::collections::{HashMap, HashSet};

use agent_mcp::TabTargetSnapshot;
use browser_core::{HandoffReason, HandoffState, TabId, TabManager, TabState};
use browser_ui::{HeadlessUiShell, SafetyPromptModel, UiShell};

use crate::BrowserApp;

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
    /// Indexes open tabs once by [`TabId`] so reconciliation runs in `O(T)` time for `T` open
    /// tabs, reads `self.tabs.list_tabs()` at most once on steady-state no-op requests, and skips
    /// redundant UI panel, handoff, and accessibility rebuilds when nothing changed.
    ///
    /// Returns `true` if tab, handoff, or viewport accessibility state changed.
    pub(crate) fn reconcile_from_snapshots(
        &mut self,
        snapshots: &[TabTargetSnapshot],
        handoff_state: HandoffState,
    ) -> bool {
        let current_tabs = self.tabs.list_tabs();
        let current_tabs_by_id: HashMap<TabId, &str> = current_tabs
            .iter()
            .map(|tab| (tab.id, tab.url.as_str()))
            .collect();
        let mut active_orch_tab: Option<TabId> = None;
        let mut orch_ids = HashSet::with_capacity(snapshots.len());
        let mut tabs_changed = false;

        for snap in snapshots {
            orch_ids.insert(snap.tab_id);
            if snap.active {
                active_orch_tab = Some(snap.tab_id);
            }
            if let Some(&existing_url) = current_tabs_by_id.get(&snap.tab_id) {
                if !snap.url.is_empty() && existing_url != snap.url {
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
    use agent_mcp::TabTargetSnapshot;
    use browser_core::{
        BrowserConfig, ControlMode, ExecutionMode, HandoffReason, HandoffState, TabId, TabManager,
        TabState, ViewportSize,
    };
    use browser_ui::{RecordingAccessibilityBridge, UiShell};

    use crate::{AppHostTarget, BrowserApp};

    #[test]
    fn reconcile_from_snapshots_scales_linearly_across_64_plus_tabs_with_exact_state() {
        let config = BrowserConfig {
            execution_mode: ExecutionMode::Gui,
            ..BrowserConfig::default()
        };
        let mut app = BrowserApp::new(
            AppHostTarget::Desktop,
            config,
            ViewportSize::new(1280, 800, 1.0),
        );
        let bridge = RecordingAccessibilityBridge::new();
        app.ui_mut()
            .set_accessibility_bridge(Box::new(bridge.clone()));
        app.ui_mut().attach_accessibility_adapter();
        app.sync_viewport_accessibility();

        // Create 72 total tabs (initial tab + 71 additional tabs).
        let total_tabs = 72usize;
        while app.tabs().list_tabs().len() < total_tabs {
            let idx = app.tabs().list_tabs().len() + 1;
            let url = format!("https://tab-{idx}.example.org/start");
            app.tabs_mut()
                .create_tab(&url)
                .expect("should create scaling test tab");
        }
        let initial_tabs = app.tabs().list_tabs();
        assert_eq!(initial_tabs.len(), total_tabs);

        let initial_active = HandoffState::Active {
            mode: ControlMode::Collaborative,
        };
        let steady_snapshots: Vec<TabTargetSnapshot> = initial_tabs
            .iter()
            .enumerate()
            .map(|(i, tab)| TabTargetSnapshot {
                tab_id: tab.id,
                url: tab.url.clone(),
                title: tab.title.clone(),
                active: i == 0,
            })
            .collect();

        // First reconcile aligns handoff mode and active tab.
        assert!(app.reconcile_from_snapshots(&steady_snapshots, initial_active));
        // Second identical reconcile must be a clean no-op with zero accessibility rebuilds.
        let publishes_after_align = bridge.snapshots().len();
        assert!(!app.reconcile_from_snapshots(&steady_snapshots, initial_active));
        assert_eq!(bridge.snapshots().len(), publishes_after_align);

        // Mutate: update URLs on 8 tabs, close 2 tabs, add 1 new tab, switch active tab to #50,
        // and transition into WaitingForHuman.
        let closed_id_a = initial_tabs[3].id;
        let closed_id_b = initial_tabs[60].id;
        let new_active_id = initial_tabs[50].id;
        let mut mutated_snapshots: Vec<TabTargetSnapshot> = initial_tabs
            .iter()
            .enumerate()
            .filter(|(_, tab)| tab.id != closed_id_a && tab.id != closed_id_b)
            .map(|(i, tab)| {
                let url = if i % 9 == 0 {
                    format!("https://updated-{i}.example.org/next")
                } else {
                    tab.url.clone()
                };
                TabTargetSnapshot {
                    tab_id: tab.id,
                    url,
                    title: tab.title.clone(),
                    active: tab.id == new_active_id,
                }
            })
            .collect();
        let added_snapshot_id = TabId(9_999);
        mutated_snapshots.push(TabTargetSnapshot {
            tab_id: added_snapshot_id,
            url: "https://added-tab.example.org/new".to_owned(),
            title: "Added".to_owned(),
            active: false,
        });

        let waiting_state = HandoffState::WaitingForHuman {
            reason: HandoffReason::UserRequested,
            previous_mode: ControlMode::Collaborative,
            token_emissions_suspended: true,
        };

        assert!(app.reconcile_from_snapshots(&mutated_snapshots, waiting_state));

        // Verify tab count: 72 - 2 closed + 1 added = 71.
        let final_tabs = app.tabs().list_tabs();
        assert_eq!(final_tabs.len(), total_tabs - 2 + 1);
        assert!(app.tabs().get_tab(closed_id_a).is_none());
        assert!(app.tabs().get_tab(closed_id_b).is_none());
        assert!(
            final_tabs
                .iter()
                .any(|t| t.url == "https://added-tab.example.org/new"),
            "newly added tab must be present after reconciliation"
        );
        for (i, orig) in initial_tabs.iter().enumerate() {
            if i % 9 == 0 && orig.id != closed_id_a && orig.id != closed_id_b {
                let updated = app
                    .tabs()
                    .get_tab(orig.id)
                    .expect("updated tab must still exist");
                assert_eq!(updated.url, format!("https://updated-{i}.example.org/next"));
            }
        }

        // Verify active tab, tab state, handoff switch, safety prompt, and accessibility update.
        let active_tab = app.tabs().active_tab().expect("active tab must exist");
        assert_eq!(active_tab.id, new_active_id);
        assert_eq!(active_tab.state, TabState::WaitingForHuman);
        assert_eq!(app.orchestrator().handoff().state(), waiting_state);
        assert!(app.ui().handoff_switch().waiting_for_human);
        assert!(app.ui().active_safety_prompt().is_some());
        assert!(bridge.snapshots().len() > publishes_after_align);
    }
}
