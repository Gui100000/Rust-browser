//! Assistive-technology viewport node activation and action dispatch for [`BrowserApp`].

use browser_ui::{AccessibilityActionKind, ChromeFocusTarget, ViewportAccessibilityNode};
use web_engine::{AriaRole, DomMutation, NodeId, WebEngineBackend};

use super::projection::compute_scroll_into_view_delta;
use crate::BrowserApp;

/// Outcome of classifying and applying the local portion of a viewport node activation or
/// accessibility action without executing blocking network I/O.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ViewportActivationOutcome {
    /// Target node was missing, disabled, hidden, or ineligible for the requested action.
    NoOp,
    /// Local DOM mutation, focus change, or scroll completed synchronously.
    LocalUpdate,
    /// Activated a link node targeting an `http://`, `https://`, or `about:` URL whose navigation
    /// should be dispatched by the caller.
    PendingLinkNavigation { url: String },
}

fn is_supported_viewport_link_href(trimmed: &str) -> bool {
    (trimmed.len() >= 7 && trimmed[..7].eq_ignore_ascii_case("http://"))
        || (trimmed.len() >= 8 && trimmed[..8].eq_ignore_ascii_case("https://"))
        || (trimmed.len() >= 6 && trimmed[..6].eq_ignore_ascii_case("about:"))
}

impl BrowserApp {
    /// Classifies a viewport node activation on `node_id` into a no-op, a synchronous local DOM
    /// mutation, or a deferred link navigation URL without performing blocking network I/O.
    pub(crate) fn activate_viewport_node_deferring_navigation(
        &mut self,
        node_id: u64,
    ) -> ViewportActivationOutcome {
        let mutation = {
            let engine = self.orchestrator.engine();
            let owned_graph;
            let graph = match engine.semantic_graph_ref() {
                Some(graph) => graph,
                None => {
                    owned_graph = engine.extract_semantic_graph();
                    &owned_graph
                }
            };
            let Some(node) = graph.nodes.get(&NodeId(node_id)) else {
                return ViewportActivationOutcome::NoOp;
            };
            let states = node.aria_states();
            if states.disabled || states.hidden {
                return ViewportActivationOutcome::NoOp;
            }
            let has_checked = node.attributes.contains_key("aria-checked");
            let has_expanded = node.attributes.contains_key("aria-expanded");
            let has_selected = node.attributes.contains_key("aria-selected");
            let has_pressed = node.attributes.contains_key("aria-pressed");
            let pressed_val = node.attributes.get("aria-pressed").map(String::as_str);

            if node.role == AriaRole::Link
                && let Some(raw_href) = node.attributes.get("href")
            {
                let trimmed = raw_href.trim();
                if is_supported_viewport_link_href(trimmed) {
                    return ViewportActivationOutcome::PendingLinkNavigation {
                        url: trimmed.to_owned(),
                    };
                }
            }

            let parent_details = if node.role == AriaRole::DisclosureTriangle {
                graph
                    .nodes
                    .values()
                    .find(|candidate| {
                        candidate.role == AriaRole::Details
                            && candidate.children.contains(&NodeId(node_id))
                    })
                    .map(|parent| (parent.id, parent.attributes.contains_key("open")))
            } else {
                None
            };

            if let Some((details_id, is_open)) = parent_details {
                DomMutation::SetAttribute {
                    node_id: details_id,
                    name: "open".to_owned(),
                    value: (!is_open).then(String::new),
                }
            } else if matches!(node.role, AriaRole::CheckBox | AriaRole::Radio) || has_checked {
                let next = if states.checked == Some(true) {
                    "false"
                } else {
                    "true"
                };
                DomMutation::SetAttribute {
                    node_id: NodeId(node_id),
                    name: "aria-checked".to_owned(),
                    value: Some(next.to_owned()),
                }
            } else if has_expanded {
                let next = if states.expanded == Some(true) {
                    "false"
                } else {
                    "true"
                };
                DomMutation::SetAttribute {
                    node_id: NodeId(node_id),
                    name: "aria-expanded".to_owned(),
                    value: Some(next.to_owned()),
                }
            } else if node.role == AriaRole::Tab || has_selected {
                let next = if states.selected == Some(true) {
                    "false"
                } else {
                    "true"
                };
                DomMutation::SetAttribute {
                    node_id: NodeId(node_id),
                    name: "aria-selected".to_owned(),
                    value: Some(next.to_owned()),
                }
            } else if has_pressed {
                let next = if pressed_val.is_some_and(|v| v.eq_ignore_ascii_case("true")) {
                    "false"
                } else {
                    "true"
                };
                DomMutation::SetAttribute {
                    node_id: NodeId(node_id),
                    name: "aria-pressed".to_owned(),
                    value: Some(next.to_owned()),
                }
            } else {
                DomMutation::SetAttribute {
                    node_id: NodeId(node_id),
                    name: "data-activated".to_owned(),
                    value: Some("true".to_owned()),
                }
            }
        };

        let _diff = self
            .orchestrator
            .engine_mut()
            .apply_mutations(vec![mutation]);
        self.sync_viewport_accessibility();
        ViewportActivationOutcome::LocalUpdate
    }

    /// Classifies and executes the local portion of an assistive-technology
    /// [`AccessibilityActionKind`] on `node_id`, deferring link navigation URLs to the caller.
    pub(crate) fn perform_viewport_accessibility_action_deferring_navigation(
        &mut self,
        node_id: u64,
        action: AccessibilityActionKind,
    ) -> ViewportActivationOutcome {
        match action {
            AccessibilityActionKind::Focus => {
                let can_focus = self
                    .ui
                    .viewport_accessibility()
                    .and_then(|sub| sub.nodes.get(&node_id))
                    .is_some_and(ViewportAccessibilityNode::can_receive_focus);
                if !can_focus {
                    return ViewportActivationOutcome::NoOp;
                }
                self.ui.set_focus(ChromeFocusTarget::ViewportNode(node_id));
                ViewportActivationOutcome::LocalUpdate
            }
            AccessibilityActionKind::Click => {
                self.activate_viewport_node_deferring_navigation(node_id)
            }
            AccessibilityActionKind::SetValue { value } => {
                let exists_and_enabled = {
                    let engine = self.orchestrator.engine();
                    let owned_graph;
                    let graph = match engine.semantic_graph_ref() {
                        Some(graph) => graph,
                        None => {
                            owned_graph = engine.extract_semantic_graph();
                            &owned_graph
                        }
                    };
                    graph.nodes.get(&NodeId(node_id)).is_some_and(|node| {
                        let st = node.aria_states();
                        !st.disabled && !st.hidden
                    })
                };
                if !exists_and_enabled {
                    return ViewportActivationOutcome::NoOp;
                }
                let _diff = self.orchestrator.engine_mut().apply_mutations(vec![
                    DomMutation::SetAttribute {
                        node_id: NodeId(node_id),
                        name: "value".to_owned(),
                        value: Some(value),
                    },
                ]);
                self.sync_viewport_accessibility();
                ViewportActivationOutcome::LocalUpdate
            }
            AccessibilityActionKind::ScrollIntoView => {
                let target_bounds = {
                    let engine = self.orchestrator.engine();
                    let owned_graph;
                    let graph = match engine.semantic_graph_ref() {
                        Some(graph) => graph,
                        None => {
                            owned_graph = engine.extract_semantic_graph();
                            &owned_graph
                        }
                    };
                    let Some(node) = graph.nodes.get(&NodeId(node_id)) else {
                        return ViewportActivationOutcome::NoOp;
                    };
                    node.bounds
                };
                if let Some(bbox) = target_bounds {
                    let engine = self.orchestrator.engine();
                    let scroll_offset = engine.scroll_offset();
                    let vp = engine.viewport_metrics();
                    let (delta_x, delta_y) = compute_scroll_into_view_delta(
                        bbox.x,
                        bbox.y,
                        bbox.width,
                        bbox.height,
                        scroll_offset,
                        (vp.width as f32, vp.height as f32),
                    );
                    if delta_x.abs() > f32::EPSILON || delta_y.abs() > f32::EPSILON {
                        let _ = self.orchestrator.engine_mut().scroll_by(delta_x, delta_y);
                    }
                }
                self.sync_viewport_accessibility();
                ViewportActivationOutcome::LocalUpdate
            }
        }
    }

    /// Executes an assistive-technology activation (`Click` / `ActivateViewportNode`) on the
    /// engine-local `node_id` inside [`web_engine::PureRustWebEngine`], then refreshes the
    /// projected [`browser_ui::ViewportAccessibilitySubtree`].
    ///
    /// - Links with an `http://`, `https://`, or `about:` `href` navigate the active tab.
    /// - Checkboxes/radios toggle `aria-checked`.
    /// - Expandable controls toggle `aria-expanded`; tabs toggle `aria-selected`.
    /// - Other interactive buttons toggle `aria-pressed` (or record `data-activated="true"`).
    ///
    /// Returns `true` when the node existed and was enabled/visible, or `false` otherwise.
    pub fn execute_viewport_node_activation(&mut self, node_id: u64) -> bool {
        match self.activate_viewport_node_deferring_navigation(node_id) {
            ViewportActivationOutcome::NoOp => false,
            ViewportActivationOutcome::LocalUpdate => true,
            ViewportActivationOutcome::PendingLinkNavigation { url } => {
                let _ = self.navigate_active_tab(&url);
                self.sync_viewport_accessibility();
                true
            }
        }
    }

    /// Executes an assistive-technology [`AccessibilityActionKind`] on the engine-local `node_id`
    /// inside [`web_engine::PureRustWebEngine`], then refreshes the projected
    /// [`browser_ui::ViewportAccessibilitySubtree`].
    pub fn execute_viewport_accessibility_action(
        &mut self,
        node_id: u64,
        action: AccessibilityActionKind,
    ) -> bool {
        match self.perform_viewport_accessibility_action_deferring_navigation(node_id, action) {
            ViewportActivationOutcome::NoOp => false,
            ViewportActivationOutcome::LocalUpdate => true,
            ViewportActivationOutcome::PendingLinkNavigation { url } => {
                let _ = self.navigate_active_tab(&url);
                self.sync_viewport_accessibility();
                true
            }
        }
    }
}
