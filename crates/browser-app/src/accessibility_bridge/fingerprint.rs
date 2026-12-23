//! Viewport accessibility state fingerprinting and subtree mounting for [`BrowserApp`].

use browser_core::{ControlMode, HandoffReason, HandoffState, TabId, TabManager};
use browser_ui::{Rect, UiShell};
use web_engine::{SemanticGraph, WebEngineBackend};

use super::projection::project_semantic_graph_to_viewport_subtree_with_scroll_and_zoom;
use crate::BrowserApp;

/// Authoritative snapshot of every input that affects the projected
/// [`browser_ui::ViewportAccessibilitySubtree`], used to skip redundant `SemanticGraph` clones and
/// subtree rebuilds when nothing has changed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ViewportAccessibilityFingerprint {
    viewport_frame_hash: u64,
    active_tab_id: Option<TabId>,
    viewport_width: u32,
    viewport_height: u32,
    viewport_scale_bits: u32,
    font_scale_bits: u32,
    web_viewport_rect: Rect,
    chrome_bar_rect: Rect,
    tab_sidebar_rect: Rect,
    drawer_panel_rect: Rect,
    safe_area_rect: Rect,
    max_scroll_x_bits: u32,
    max_scroll_y_bits: u32,
    ui_language: String,
    orchestrator_handoff_state: HandoffState,
    ui_handoff_waiting: bool,
    ui_handoff_reason: Option<HandoffReason>,
    ui_handoff_mode: ControlMode,
    ui_handoff_zero_token_sleep: bool,
}

fn normalized_f32_bits(value: f32) -> u32 {
    if value == 0.0 {
        0.0_f32.to_bits()
    } else {
        value.to_bits()
    }
}

impl BrowserApp {
    /// Computes the current [`ViewportAccessibilityFingerprint`] in O(1) without cloning
    /// [`SemanticGraph`].
    #[must_use]
    pub(crate) fn compute_viewport_accessibility_fingerprint(
        &self,
    ) -> ViewportAccessibilityFingerprint {
        let layout = self.ui.layout();
        let engine = self.orchestrator.engine();
        let max_scroll = engine.max_scroll_offset();
        let handoff_switch = self.ui.handoff_switch();
        ViewportAccessibilityFingerprint {
            viewport_frame_hash: engine.viewport_frame_hash(),
            active_tab_id: self.tabs.active_tab().map(|tab| tab.id),
            viewport_width: layout.viewport.width,
            viewport_height: layout.viewport.height,
            viewport_scale_bits: normalized_f32_bits(layout.scale_metrics.scale_factor),
            font_scale_bits: normalized_f32_bits(layout.scale_metrics.font_scale),
            web_viewport_rect: layout.web_viewport_rect,
            chrome_bar_rect: layout.chrome_bar_rect,
            tab_sidebar_rect: layout.tab_sidebar_rect,
            drawer_panel_rect: layout.drawer_panel_rect,
            safe_area_rect: layout.safe_area_rect,
            max_scroll_x_bits: normalized_f32_bits(max_scroll.0),
            max_scroll_y_bits: normalized_f32_bits(max_scroll.1),
            ui_language: self.ui.settings().sanitized_ui_language(),
            orchestrator_handoff_state: self.orchestrator.handoff().state(),
            ui_handoff_waiting: handoff_switch.waiting_for_human,
            ui_handoff_reason: handoff_switch.waiting_reason,
            ui_handoff_mode: handoff_switch.active_mode,
            ui_handoff_zero_token_sleep: handoff_switch.zero_token_sleep_active,
        }
    }

    /// Clears the cached [`ViewportAccessibilityFingerprint`] so the next accessibility sync
    /// unconditionally rebuilds the viewport subtree.
    pub(crate) fn clear_viewport_accessibility_fingerprint(&mut self) {
        self.viewport_accessibility_fingerprint = None;
    }

    /// Projects `graph` into a [`browser_ui::ViewportAccessibilitySubtree`] with scrolled
    /// viewport-relative and window-coordinate bounds translated for the active
    /// [`browser_ui::ResponsiveLayout`] and mounts it into [`browser_ui::HeadlessUiShell`].
    pub fn mount_semantic_graph_accessibility(&mut self, graph: &SemanticGraph) {
        let layout = self.ui.layout();
        let lang = self.ui.settings().sanitized_ui_language();
        let engine = self.orchestrator.engine();
        let scroll_offset = engine.scroll_offset();
        let max_scroll = engine.max_scroll_offset();
        let viewport_zoom = engine.viewport_zoom();
        let subtree = project_semantic_graph_to_viewport_subtree_with_scroll_and_zoom(
            graph,
            &layout,
            lang,
            scroll_offset,
            max_scroll,
            viewport_zoom,
        );
        self.ui.mount_viewport_accessibility(subtree);
        self.viewport_accessibility_fingerprint =
            Some(self.compute_viewport_accessibility_fingerprint());
    }

    /// Borrows (or extracts when borrowing is unavailable) the active [`SemanticGraph`] from
    /// [`web_engine::PureRustWebEngine`], projects it into a
    /// [`browser_ui::ViewportAccessibilitySubtree`] with window-translated bounds, and mounts it
    /// into [`browser_ui::HeadlessUiShell`].
    pub fn sync_viewport_accessibility(&mut self) {
        let subtree = {
            let layout = self.ui.layout();
            let lang = self.ui.settings().sanitized_ui_language();
            let engine = self.orchestrator.engine();
            let scroll_offset = engine.scroll_offset();
            let max_scroll = engine.max_scroll_offset();
            let viewport_zoom = engine.viewport_zoom();
            let owned_graph;
            let graph = match engine.semantic_graph_ref() {
                Some(graph) => graph,
                None => {
                    owned_graph = engine.extract_semantic_graph();
                    &owned_graph
                }
            };
            project_semantic_graph_to_viewport_subtree_with_scroll_and_zoom(
                graph,
                &layout,
                lang,
                scroll_offset,
                max_scroll,
                viewport_zoom,
            )
        };
        self.ui.mount_viewport_accessibility(subtree);
        self.viewport_accessibility_fingerprint =
            Some(self.compute_viewport_accessibility_fingerprint());
    }
}
