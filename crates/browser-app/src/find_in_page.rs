//! Cross-platform Find-in-Page execution, wrap-around stepping, viewport scroll-to-match,
//! and polite live-region announcements for [`BrowserApp`].

use browser_core::{TabId, TabManager};
use browser_ui::{ChromeFocusTarget, FindInPageModel, FocusVisibleMode, UiShell};
use web_engine::{FindInPageMatch, FindInPageOptions, MAX_FIND_MATCHES, WebEngineBackend};

use crate::BrowserApp;
use crate::accessibility_bridge::compute_scroll_into_view_delta;

/// Internal cached Find-in-Page match list for the currently active tab/document.
#[derive(Debug, Default)]
pub(crate) struct FindInPageSessionState {
    pub(crate) matches: Vec<FindInPageMatch>,
    pub(crate) tab_id: Option<TabId>,
    pub(crate) document_url: Option<String>,
}

impl FindInPageSessionState {
    pub(crate) fn clear(&mut self) {
        self.matches.clear();
        self.tab_id = None;
        self.document_url = None;
    }
}

impl BrowserApp {
    /// Returns the current Find-in-Page search bar view model.
    #[must_use]
    pub const fn find_in_page_model(&self) -> &FindInPageModel {
        self.ui.find_in_page()
    }

    /// Opens the Find-in-Page bar and focuses [`ChromeFocusTarget::FindInPageInput`]
    /// (no-op if a blocking [`browser_ui::SafetyPromptModel`] is active).
    pub fn open_find_in_page(&mut self) -> FindInPageModel {
        if self.ui.active_safety_prompt().is_some() {
            return self.ui.find_in_page().clone();
        }
        let mut model = self.ui.find_in_page().clone();
        model.is_open = true;
        self.ui.set_find_in_page(model.clone());
        self.ui
            .focus_state_mut_for_find(ChromeFocusTarget::FindInPageInput);
        if !model.query.is_empty() {
            return self.find_in_page(&model.query, model.case_sensitive);
        }
        self.ui.announce_polite_status(model.polite_announcement());
        self.ui.find_in_page().clone()
    }

    /// Executes a bounded Pure-Rust Find-in-Page query against the active tab's
    /// [`web_engine::SemanticGraph`], scrolls the viewport to the first match, and emits a
    /// polite screen-reader announcement.
    pub fn find_in_page(&mut self, query: &str, case_sensitive: bool) -> FindInPageModel {
        let sanitized = FindInPageModel::sanitize_query(query);
        let active_tab_id = self.tabs.active_tab().map(|t| t.id);
        let active_url = self.orchestrator.engine().current_url().to_owned();

        if sanitized.is_empty() {
            self.find_in_page_state.clear();
            let model = FindInPageModel {
                is_open: true,
                query: String::new(),
                case_sensitive,
                total_matches: 0,
                active_match_index: None,
                active_match_node_id: None,
                active_match_bounds: None,
                truncated: false,
                lang: self.ui.settings().sanitized_ui_language(),
            };
            self.ui.set_find_in_page(model.clone());
            self.ui.announce_polite_status(model.polite_announcement());
            return model;
        }

        let result = self.orchestrator.engine().find_in_page(
            &sanitized,
            FindInPageOptions {
                case_sensitive,
                max_matches: MAX_FIND_MATCHES,
            },
        );
        self.find_in_page_state.matches = result.matches;
        self.find_in_page_state.tab_id = active_tab_id;
        self.find_in_page_state.document_url = Some(active_url);

        let total_matches = self.find_in_page_state.matches.len();
        let active_match_index = (total_matches > 0).then_some(0);
        let (active_match_node_id, active_match_bounds) =
            self.active_match_metadata(active_match_index);

        let model = FindInPageModel {
            is_open: true,
            query: result.query,
            case_sensitive: result.case_sensitive,
            total_matches,
            active_match_index,
            active_match_node_id,
            active_match_bounds,
            truncated: result.truncated,
            lang: self.ui.settings().sanitized_ui_language(),
        };

        self.scroll_active_find_match_into_view(active_match_index);
        self.ui.set_find_in_page(model.clone());
        self.ui.announce_polite_status(model.polite_announcement());
        model
    }

    /// Steps forward (`forward == true`) or backward (`forward == false`) through the active
    /// tab's Find-in-Page matches with wrap-around, scrolling the viewport to the active match.
    pub fn step_find_in_page(&mut self, forward: bool) -> FindInPageModel {
        let current = self.ui.find_in_page().clone();
        if !current.is_open || current.query.is_empty() {
            return current;
        }

        // Recompute if the active tab or document URL changed underneath us.
        let active_tab_id = self.tabs.active_tab().map(|t| t.id);
        let active_url = self.orchestrator.engine().current_url();
        if self.find_in_page_state.tab_id != active_tab_id
            || self.find_in_page_state.document_url.as_deref() != Some(active_url)
        {
            return self.find_in_page(&current.query, current.case_sensitive);
        }

        let total = self.find_in_page_state.matches.len();
        if total == 0 {
            self.ui
                .announce_polite_status(current.polite_announcement());
            return current;
        }

        let next_idx = match current.active_match_index {
            Some(idx) if idx < total => {
                if forward {
                    (idx + 1) % total
                } else if idx == 0 {
                    total - 1
                } else {
                    idx - 1
                }
            }
            _ => {
                if forward {
                    0
                } else {
                    total - 1
                }
            }
        };

        let (active_match_node_id, active_match_bounds) =
            self.active_match_metadata(Some(next_idx));
        let model = FindInPageModel {
            is_open: true,
            query: current.query,
            case_sensitive: current.case_sensitive,
            total_matches: total,
            active_match_index: Some(next_idx),
            active_match_node_id,
            active_match_bounds,
            truncated: current.truncated,
            lang: self.ui.settings().sanitized_ui_language(),
        };

        self.scroll_active_find_match_into_view(Some(next_idx));
        self.ui.set_find_in_page(model.clone());
        self.ui.announce_polite_status(model.polite_announcement());
        model
    }

    /// Closes the Find-in-Page bar, clears cached matches, and restores focus cleanly.
    pub fn close_find_in_page(&mut self) -> FindInPageModel {
        self.find_in_page_state.clear();
        let was_open = self.ui.find_in_page().is_open;
        let model = FindInPageModel {
            is_open: false,
            query: self.ui.find_in_page().query.clone(),
            case_sensitive: self.ui.find_in_page().case_sensitive,
            total_matches: 0,
            active_match_index: None,
            active_match_node_id: None,
            active_match_bounds: None,
            truncated: false,
            lang: self.ui.settings().sanitized_ui_language(),
        };
        self.ui.set_find_in_page(model.clone());
        if self.ui.focus_state().active_target == ChromeFocusTarget::FindInPageInput {
            self.ui.set_focus(ChromeFocusTarget::WebViewport);
        }
        if was_open {
            self.ui.announce_polite_status(model.polite_announcement());
        }
        model
    }

    /// Resets or recomputes Find-in-Page state cleanly after tab switches or page navigations
    /// so stale match indices from a previous document are never retained.
    pub(crate) fn refresh_find_in_page_after_page_change(&mut self) {
        self.find_in_page_state.clear();
        let current = self.ui.find_in_page().clone();
        if !current.is_open {
            return;
        }
        if current.query.is_empty() {
            let reset = FindInPageModel {
                is_open: true,
                query: String::new(),
                case_sensitive: current.case_sensitive,
                total_matches: 0,
                active_match_index: None,
                active_match_node_id: None,
                active_match_bounds: None,
                truncated: false,
                lang: self.ui.settings().sanitized_ui_language(),
            };
            self.ui.set_find_in_page(reset);
        } else {
            let _ = self.find_in_page(&current.query, current.case_sensitive);
        }
    }

    fn active_match_metadata(
        &self,
        active_index: Option<usize>,
    ) -> (Option<u64>, Option<[f32; 4]>) {
        let Some(idx) = active_index else {
            return (None, None);
        };
        let Some(matched) = self.find_in_page_state.matches.get(idx) else {
            return (None, None);
        };
        let bounds = matched.bounds.map(|b| [b.x, b.y, b.width, b.height]);
        (Some(matched.node_id.0), bounds)
    }

    fn scroll_active_find_match_into_view(&mut self, active_index: Option<usize>) {
        let Some(idx) = active_index else {
            return;
        };
        let Some(bbox) = self
            .find_in_page_state
            .matches
            .get(idx)
            .and_then(|m| m.bounds)
        else {
            return;
        };
        let engine = self.orchestrator.engine();
        let scroll_offset = engine.scroll_offset();
        let vp = engine.viewport_metrics();
        let zoom = engine.viewport_zoom();
        let (delta_x, delta_y) = compute_scroll_into_view_delta(
            bbox.x * zoom,
            bbox.y * zoom,
            bbox.width * zoom,
            bbox.height * zoom,
            scroll_offset,
            (vp.width as f32, vp.height as f32),
        );
        if delta_x.abs() > f32::EPSILON || delta_y.abs() > f32::EPSILON {
            let _ = self.orchestrator.engine_mut().scroll_by(delta_x, delta_y);
            self.sync_viewport_accessibility_if_needed();
        }
    }
}

trait UiFindFocusExt {
    fn focus_state_mut_for_find(&mut self, target: ChromeFocusTarget);
}

impl UiFindFocusExt for browser_ui::HeadlessUiShell {
    fn focus_state_mut_for_find(&mut self, target: ChromeFocusTarget) {
        let _ = FocusVisibleMode::Keyboard;
        self.set_focus(target);
    }
}

#[cfg(test)]
mod tests {
    use browser_core::{BrowserConfig, ExecutionMode, ViewportSize};
    use browser_ui::BrowserControlCommand;

    use crate::{AppHostTarget, BrowserApp};

    fn test_app() -> BrowserApp {
        let mut app = BrowserApp::new(
            AppHostTarget::Desktop,
            BrowserConfig {
                execution_mode: ExecutionMode::Gui,
                ..BrowserConfig::default()
            },
            ViewportSize::new(640, 240, 1.0),
        );
        app.open_tab("https://example.org/long")
            .expect("open test tab");
        app.orchestrator_mut().engine_mut().set_viewport(640, 240);
        app.orchestrator_mut().engine_mut().load_html(
            "https://example.org/long",
            r#"<html><body>
                <main style="height: 2000px;">
                    <h1 style="height: 40px;">Quantum Guide</h1>
                    <div style="height: 400px;">spacer one</div>
                    <p style="height: 40px;">Second quantum paragraph</p>
                    <div style="height: 600px;">spacer two</div>
                    <p style="height: 40px;">Third QUANTUM paragraph</p>
                </main>
            </body></html>"#,
        );
        app
    }

    #[test]
    fn find_in_page_steps_with_wraparound_scrolls_and_announces() {
        let mut app = test_app();
        let initial = app.find_in_page("quantum", false);
        assert!(initial.is_open);
        assert_eq!(initial.total_matches, 3);
        assert_eq!(initial.active_match_index, Some(0));
        assert_eq!(initial.counter_label(), "1 / 3");
        assert_eq!(app.ui().latest_announcement().message, "Match 1 of 3");

        let second = app.step_find_in_page(true);
        assert_eq!(second.active_match_index, Some(1));
        assert!(app.orchestrator().engine().scroll_offset().1 > 0.0);

        let third = app.step_find_in_page(true);
        assert_eq!(third.active_match_index, Some(2));
        let scroll_at_third = app.orchestrator().engine().scroll_offset().1;
        assert!(scroll_at_third > 200.0);

        // Wrap around forward -> index 0, scrolls back to top.
        let wrapped_fwd = app.step_find_in_page(true);
        assert_eq!(wrapped_fwd.active_match_index, Some(0));
        assert!(app.orchestrator().engine().scroll_offset().1 < scroll_at_third);

        // Wrap around backward -> index 2.
        let wrapped_back = app.step_find_in_page(false);
        assert_eq!(wrapped_back.active_match_index, Some(2));

        // Case-sensitive search narrows matches to 1 ("Quantum Guide").
        let cs = app.find_in_page("Quantum", true);
        assert_eq!(cs.total_matches, 1);
        assert_eq!(cs.active_match_index, Some(0));

        // Zero matches state.
        let none = app.find_in_page("does-not-exist", false);
        assert_eq!(none.total_matches, 0);
        assert_eq!(none.active_match_index, None);
        assert_eq!(none.counter_label(), "0 / 0");
        assert_eq!(app.ui().latest_announcement().message, "No matches found");
    }

    #[test]
    fn find_in_page_control_commands_and_tab_switch_reset_cleanly() {
        let mut app = test_app();
        app.handle_browser_control_command(BrowserControlCommand::OpenFindInPage)
            .expect("open find");
        assert!(app.find_in_page_model().is_open);

        app.handle_browser_control_command(BrowserControlCommand::UpdateFindQuery {
            query: "quantum".to_owned(),
            case_sensitive: false,
        })
        .expect("update query");
        assert_eq!(app.find_in_page_model().total_matches, 3);

        app.handle_browser_control_command(BrowserControlCommand::FindNextMatch)
            .expect("find next");
        assert_eq!(app.find_in_page_model().active_match_index, Some(1));

        // Switching to a new tab without "quantum" recomputes to 0 matches with no stale index.
        let tab2 = app
            .open_tab("https://example.org/other")
            .expect("open second tab");
        app.activate_tab(tab2).expect("activate second tab");
        assert!(app.find_in_page_model().is_open);
        assert_eq!(app.find_in_page_model().total_matches, 0);
        assert_eq!(app.find_in_page_model().active_match_index, None);

        app.handle_browser_control_command(BrowserControlCommand::CloseFindInPage)
            .expect("close find");
        assert!(!app.find_in_page_model().is_open);
    }
}
