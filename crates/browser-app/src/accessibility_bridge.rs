//! SemanticGraph-to-ViewportAccessibilitySubtree projection and mounting bridge for
//! [`BrowserApp`].

use std::collections::{BTreeMap, HashMap, HashSet};

use browser_core::{ControlMode, HandoffReason, HandoffState, TabId, TabManager};
use browser_ui::{
    AccessibilityActionKind, ChromeFocusTarget, LivePoliteness, Rect, ResponsiveLayout, UiShell,
    ViewportAccessibilityNode, ViewportAccessibilitySubtree, ViewportBounds, ViewportNodeRole,
};
use web_engine::{AriaLive, AriaRole, DomMutation, NodeId, SemanticGraph, WebEngineBackend};

use crate::BrowserApp;

/// Authoritative snapshot of every input that affects the projected
/// [`ViewportAccessibilitySubtree`], used to skip redundant `SemanticGraph` clones and subtree
/// rebuilds when nothing has changed.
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

    /// Projects `graph` into a [`ViewportAccessibilitySubtree`] with scrolled viewport-relative
    /// and window-coordinate bounds translated for the active [`ResponsiveLayout`] and mounts it
    /// into [`browser_ui::HeadlessUiShell`].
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
    /// [`web_engine::PureRustWebEngine`], projects it into a [`ViewportAccessibilitySubtree`] with
    /// window-translated bounds, and mounts it into [`browser_ui::HeadlessUiShell`].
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
    /// projected [`ViewportAccessibilitySubtree`].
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
    /// [`ViewportAccessibilitySubtree`].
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

/// Maps a [`web_engine::AriaRole`] to the decoupled [`ViewportNodeRole`] in `browser-ui`.
#[must_use]
pub const fn map_aria_role_to_viewport_role(role: &AriaRole) -> ViewportNodeRole {
    match role {
        AriaRole::Document => ViewportNodeRole::Document,
        AriaRole::Heading => ViewportNodeRole::Heading,
        AriaRole::Paragraph => ViewportNodeRole::Paragraph,
        AriaRole::Link => ViewportNodeRole::Link,
        AriaRole::Button => ViewportNodeRole::Button,
        AriaRole::TextBox => ViewportNodeRole::TextBox,
        AriaRole::CodeBlock => ViewportNodeRole::CodeBlock,
        AriaRole::Image => ViewportNodeRole::Image,
        AriaRole::Navigation => ViewportNodeRole::Navigation,
        AriaRole::Region => ViewportNodeRole::Region,
        AriaRole::Generic => ViewportNodeRole::Generic,
        AriaRole::List => ViewportNodeRole::List,
        AriaRole::ListItem => ViewportNodeRole::ListItem,
        AriaRole::CheckBox => ViewportNodeRole::CheckBox,
        AriaRole::Radio => ViewportNodeRole::Radio,
        AriaRole::ComboBox => ViewportNodeRole::ComboBox,
        AriaRole::Table => ViewportNodeRole::Table,
        AriaRole::Row => ViewportNodeRole::Row,
        AriaRole::Cell => ViewportNodeRole::Cell,
        AriaRole::Form => ViewportNodeRole::Form,
        AriaRole::Main => ViewportNodeRole::Main,
        AriaRole::Banner => ViewportNodeRole::Banner,
        AriaRole::ContentInfo => ViewportNodeRole::ContentInfo,
        AriaRole::Search => ViewportNodeRole::Search,
        AriaRole::Article => ViewportNodeRole::Article,
        AriaRole::Dialog => ViewportNodeRole::Dialog,
        AriaRole::Alert => ViewportNodeRole::Alert,
        AriaRole::Status => ViewportNodeRole::Status,
        AriaRole::Tab => ViewportNodeRole::Tab,
        AriaRole::TabList => ViewportNodeRole::TabList,
        AriaRole::TabPanel => ViewportNodeRole::TabPanel,
        AriaRole::Group => ViewportNodeRole::Group,
        AriaRole::Slider => ViewportNodeRole::Slider,
        AriaRole::SpinButton => ViewportNodeRole::SpinButton,
        AriaRole::ProgressBar => ViewportNodeRole::ProgressBar,
        AriaRole::Meter => ViewportNodeRole::Meter,
        AriaRole::Option => ViewportNodeRole::Option,
        AriaRole::ColumnHeader => ViewportNodeRole::ColumnHeader,
        AriaRole::RowHeader => ViewportNodeRole::RowHeader,
        AriaRole::DisclosureTriangle => ViewportNodeRole::DisclosureTriangle,
        AriaRole::Details => ViewportNodeRole::Details,
    }
}

/// Projects a [`web_engine::SemanticGraph`] into a toolkit-agnostic
/// [`ViewportAccessibilitySubtree`] with deterministic document-order keyboard focus traversal
/// and window-coordinate bounding boxes translated through `layout` at scroll offset `(0.0, 0.0)`.
#[must_use]
pub fn project_semantic_graph_to_viewport_subtree(
    graph: &SemanticGraph,
    layout: &ResponsiveLayout,
    lang: impl Into<String>,
) -> ViewportAccessibilitySubtree {
    let max_scroll = compute_graph_max_scroll(
        graph,
        layout.web_viewport_rect.width as f32,
        layout.web_viewport_rect.height as f32,
    );
    project_semantic_graph_to_viewport_subtree_with_scroll(
        graph,
        layout,
        lang,
        (0.0, 0.0),
        max_scroll,
    )
}

/// Projects a [`web_engine::SemanticGraph`] (whose node bounds are in canonical unscrolled
/// document coordinates) into a [`ViewportAccessibilitySubtree`], subtracting `scroll_offset`
/// `(scroll_x, scroll_y)` when computing `viewport_bounds` and `window_bounds` and recording
/// `max_scroll` `(max_scroll_x, max_scroll_y)` on the resulting subtree.
#[must_use]
pub fn project_semantic_graph_to_viewport_subtree_with_scroll(
    graph: &SemanticGraph,
    layout: &ResponsiveLayout,
    lang: impl Into<String>,
    scroll_offset: (f32, f32),
    max_scroll: (f32, f32),
) -> ViewportAccessibilitySubtree {
    project_semantic_graph_to_viewport_subtree_with_scroll_and_zoom(
        graph,
        layout,
        lang,
        scroll_offset,
        max_scroll,
        1.0,
    )
}

/// Projects a [`web_engine::SemanticGraph`] into a [`ViewportAccessibilitySubtree`], scaling
/// node bounds by `viewport_zoom` and subtracting `scroll_offset` `(scroll_x, scroll_y)` so
/// assistive technology hit-test rectangles stay aligned with zoomed and scrolled viewports.
#[must_use]
pub fn project_semantic_graph_to_viewport_subtree_with_scroll_and_zoom(
    graph: &SemanticGraph,
    layout: &ResponsiveLayout,
    lang: impl Into<String>,
    scroll_offset: (f32, f32),
    max_scroll: (f32, f32),
    viewport_zoom: f32,
) -> ViewportAccessibilitySubtree {
    let fallback_lang = lang.into();
    let subtree_lang = graph
        .root_id
        .and_then(|root_id| graph.nodes.get(&root_id))
        .and_then(|root| non_empty_trimmed_attr(&root.attributes, "lang"))
        .map_or_else(|| fallback_lang.clone(), str::to_owned);

    let zoom = if viewport_zoom.is_finite() && viewport_zoom > 0.0 {
        viewport_zoom.clamp(0.5, 4.0)
    } else {
        1.0
    };
    let max_scroll_x = sanitize_non_negative(max_scroll.0);
    let max_scroll_y = sanitize_non_negative(max_scroll.1);
    let scroll_x = sanitize_non_negative(scroll_offset.0).min(max_scroll_x);
    let scroll_y = sanitize_non_negative(scroll_offset.1).min(max_scroll_y);

    let mut referenced_children = HashSet::new();
    for (&node_id, semantic_node) in &graph.nodes {
        for child_id in &semantic_node.children {
            if *child_id != node_id && graph.nodes.contains_key(child_id) {
                referenced_children.insert(child_id.0);
            }
        }
    }

    let mut root_ids = Vec::new();
    let mut seen_roots = HashSet::new();
    if let Some(root) = graph.root_id
        && graph.nodes.contains_key(&root)
        && seen_roots.insert(root.0)
    {
        root_ids.push(root.0);
    }
    for &node_id in graph.nodes.keys() {
        if !referenced_children.contains(&node_id.0) && seen_roots.insert(node_id.0) {
            root_ids.push(node_id.0);
        }
    }

    let dom_id_to_node_id = build_dom_id_index(graph, &root_ids);

    let mut nodes = BTreeMap::new();
    let mut positive_tabindices = HashMap::new();
    for (&node_id, semantic_node) in &graph.nodes {
        let states = semantic_node.aria_states();
        let role = map_aria_role_to_viewport_role(&semantic_node.role);
        let tabindex = semantic_node
            .attributes
            .get("tabindex")
            .and_then(|value| value.trim().parse::<i32>().ok());
        if let Some(idx) = tabindex
            && idx > 0
        {
            positive_tabindices.insert(node_id.0, idx);
        }
        let focusable = !states.disabled
            && !states.hidden
            && match tabindex {
                Some(idx) if idx < 0 => false,
                Some(_) => true,
                None => semantic_node.role.is_interactive(),
            };
        let programmatically_focusable = !states.disabled
            && !states.hidden
            && (tabindex.is_some() || semantic_node.role.is_interactive());
        let viewport_bounds = semantic_node.bounds.map(|b| {
            ViewportBounds::new(
                b.x * zoom - scroll_x,
                b.y * zoom - scroll_y,
                b.width * zoom,
                b.height * zoom,
            )
        });
        let window_bounds = viewport_bounds.map(|b| b.translate_to_window(layout));
        let children: Vec<u64> = semantic_node
            .children
            .iter()
            .filter(|child_id| **child_id != node_id && graph.nodes.contains_key(child_id))
            .map(|child_id| child_id.0)
            .collect();
        let live = match states.live {
            AriaLive::Off => None,
            AriaLive::Polite => Some(LivePoliteness::Polite),
            AriaLive::Assertive => Some(LivePoliteness::Assertive),
        };
        let description = non_empty_trimmed_attr(&semantic_node.attributes, "aria-description")
            .map(str::to_owned);
        let active_descendant = states
            .active_descendant
            .as_deref()
            .and_then(|id| dom_id_to_node_id.get(id).copied());
        let controls = resolve_dom_idrefs(&states.controls, &dom_id_to_node_id);
        let owns = resolve_dom_idrefs(&states.owns, &dom_id_to_node_id);

        nodes.insert(
            node_id.0,
            ViewportAccessibilityNode {
                id: node_id.0,
                role,
                name: semantic_node.text.clone(),
                description,
                value: states.value,
                children,
                viewport_bounds,
                window_bounds,
                focusable,
                programmatically_focusable,
                disabled: states.disabled,
                hidden: states.hidden,
                checked: states.checked,
                checked_mixed: states.checked_mixed,
                pressed: states.pressed,
                pressed_mixed: states.pressed_mixed,
                required: states.required,
                expanded: states.expanded,
                selected: states.selected,
                level: states.level.map(usize::from),
                live,
                current: states.current,
                invalid: states.invalid,
                multiline: states.multiline,
                read_only: states.read_only,
                modal: states.modal,
                has_popup: states.has_popup,
                value_min: states.value_min,
                value_max: states.value_max,
                value_text: states.value_text,
                pos_in_set: states.pos_in_set,
                set_size: states.set_size,
                live_atomic: states.live_atomic,
                active_descendant,
                controls,
                owns,
                lang: subtree_lang.clone(),
            },
        );
    }

    // Inherit ancestor BCP 47 `lang` top-down while preserving inline `lang` overrides.
    let mut lang_visited = HashSet::with_capacity(nodes.len());
    for &root_id in &root_ids {
        propagate_inherited_lang(root_id, &subtree_lang, graph, &mut nodes, &mut lang_visited);
    }
    let all_ids: Vec<u64> = nodes.keys().copied().collect();
    for id in all_ids {
        if !lang_visited.contains(&id) {
            propagate_inherited_lang(id, &subtree_lang, graph, &mut nodes, &mut lang_visited);
        }
    }

    // Build deterministic sequential focus order (HTML §6.6.3 / WCAG 2.2 SC 2.4.3):
    // collect sequentially focusable nodes in document order, then stably order positive
    // `tabindex` values ascending ahead of `tabindex="0"` and naturally interactive nodes.
    let mut focus_order = Vec::new();
    let mut visited = HashSet::with_capacity(nodes.len());
    for &root_id in &root_ids {
        collect_focus_order(root_id, &nodes, &mut visited, &mut focus_order);
    }
    for &id in nodes.keys() {
        if !visited.contains(&id) {
            collect_focus_order(id, &nodes, &mut visited, &mut focus_order);
        }
    }
    if !positive_tabindices.is_empty() {
        focus_order.sort_by_key(|id| {
            positive_tabindices
                .get(id)
                .copied()
                .map_or((1u8, 0i32), |idx| (0u8, idx))
        });
    }

    let mut subtree = ViewportAccessibilitySubtree {
        url: graph.url.clone(),
        title: graph.title.clone(),
        root_ids,
        nodes,
        focus_order,
        focused_node_id: graph.focused_id.map(|id| id.0),
        viewport_rect: Some(layout.web_viewport_rect),
        scale_factor: layout.scale_metrics.scale_factor,
        scroll_x,
        scroll_y,
        max_scroll_x,
        max_scroll_y,
        lang: subtree_lang,
    };
    subtree.translate_bounds(layout);
    subtree
}

fn sanitize_non_negative(value: f32) -> f32 {
    if value.is_finite() {
        value.max(0.0)
    } else {
        0.0
    }
}

fn compute_graph_max_scroll(
    graph: &SemanticGraph,
    viewport_width: f32,
    viewport_height: f32,
) -> (f32, f32) {
    let vp_w = sanitize_non_negative(viewport_width);
    let vp_h = sanitize_non_negative(viewport_height);
    let mut max_right = vp_w;
    let mut max_bottom = vp_h;
    for node in graph.nodes.values() {
        if let Some(bbox) = node.bounds {
            let right = bbox.x + bbox.width;
            let bottom = bbox.y + bbox.height;
            if right.is_finite() && right > max_right {
                max_right = right;
            }
            if bottom.is_finite() && bottom > max_bottom {
                max_bottom = bottom;
            }
        }
    }
    ((max_right - vp_w).max(0.0), (max_bottom - vp_h).max(0.0))
}

pub(crate) fn compute_scroll_into_view_delta(
    x: f32,
    y: f32,
    width: f32,
    height: f32,
    scroll_offset: (f32, f32),
    viewport_size: (f32, f32),
) -> (f32, f32) {
    if !x.is_finite() || !y.is_finite() || !width.is_finite() || !height.is_finite() {
        return (0.0, 0.0);
    }
    let scroll_x = sanitize_non_negative(scroll_offset.0);
    let scroll_y = sanitize_non_negative(scroll_offset.1);
    let vp_w = sanitize_non_negative(viewport_size.0);
    let vp_h = sanitize_non_negative(viewport_size.1);
    if vp_w <= 0.0 || vp_h <= 0.0 {
        return (0.0, 0.0);
    }

    let node_left = x;
    let node_right = x + width.max(0.0);
    let node_top = y;
    let node_bottom = y + height.max(0.0);

    let delta_x = if node_left < scroll_x {
        node_left - scroll_x
    } else if node_right > scroll_x + vp_w {
        (node_right - (scroll_x + vp_w)).min(node_left - scroll_x)
    } else {
        0.0
    };

    let delta_y = if node_top < scroll_y {
        node_top - scroll_y
    } else if node_bottom > scroll_y + vp_h {
        (node_bottom - (scroll_y + vp_h)).min(node_top - scroll_y)
    } else {
        0.0
    };

    (delta_x, delta_y)
}

fn non_empty_trimmed_attr<'a>(attrs: &'a BTreeMap<String, String>, key: &str) -> Option<&'a str> {
    attrs
        .get(key)
        .map(String::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

fn build_dom_id_index<'a>(graph: &'a SemanticGraph, root_ids: &[u64]) -> HashMap<&'a str, u64> {
    let mut index = HashMap::new();
    let mut visited = HashSet::with_capacity(graph.nodes.len());
    let mut stack = Vec::new();

    for &root_id in root_ids.iter().rev() {
        stack.push(root_id);
    }
    while let Some(node_id) = stack.pop() {
        if !visited.insert(node_id) {
            continue;
        }
        let Some(node) = graph.nodes.get(&NodeId(node_id)) else {
            continue;
        };
        if let Some(dom_id) = non_empty_trimmed_attr(&node.attributes, "id") {
            index.entry(dom_id).or_insert(node_id);
        }
        for &child in node.children.iter().rev() {
            if !visited.contains(&child.0) {
                stack.push(child.0);
            }
        }
    }

    for (&node_id, node) in &graph.nodes {
        if visited.insert(node_id.0)
            && let Some(dom_id) = non_empty_trimmed_attr(&node.attributes, "id")
        {
            index.entry(dom_id).or_insert(node_id.0);
        }
    }

    index
}

fn resolve_dom_idrefs(idrefs: &[String], index: &HashMap<&str, u64>) -> Vec<u64> {
    let mut seen = HashSet::new();
    idrefs
        .iter()
        .filter_map(|raw| index.get(raw.trim()).copied())
        .filter(|node_id| seen.insert(*node_id))
        .collect()
}

fn propagate_inherited_lang(
    start_id: u64,
    initial_lang: &str,
    graph: &SemanticGraph,
    nodes: &mut BTreeMap<u64, ViewportAccessibilityNode>,
    visited: &mut HashSet<u64>,
) {
    let mut stack = vec![(start_id, initial_lang.to_owned())];
    while let Some((node_id, inherited_lang)) = stack.pop() {
        if !visited.insert(node_id) {
            continue;
        }
        let effective_lang = graph
            .nodes
            .get(&NodeId(node_id))
            .and_then(|semantic_node| non_empty_trimmed_attr(&semantic_node.attributes, "lang"))
            .map_or(inherited_lang, str::to_owned);
        let children = if let Some(vp_node) = nodes.get_mut(&node_id) {
            vp_node.lang.clone_from(&effective_lang);
            vp_node.children.clone()
        } else {
            continue;
        };
        for child_id in children.into_iter().rev() {
            if !visited.contains(&child_id) {
                stack.push((child_id, effective_lang.clone()));
            }
        }
    }
}

fn collect_focus_order(
    node_id: u64,
    nodes: &BTreeMap<u64, ViewportAccessibilityNode>,
    visited: &mut HashSet<u64>,
    out: &mut Vec<u64>,
) {
    if !visited.insert(node_id) {
        return;
    }
    let Some(node) = nodes.get(&node_id) else {
        return;
    };
    if node.hidden {
        return;
    }
    if node.can_receive_sequential_focus() {
        out.push(node_id);
    }
    for &child_id in &node.children {
        collect_focus_order(child_id, nodes, visited, out);
    }
}

#[cfg(test)]
mod tests {
    use browser_core::ViewportSize;
    use browser_ui::{ResponsiveLayout, SafeAreaInsets, ViewportNodeRole};
    use web_engine::{
        AriaRole, DomDocument, LayoutBoundsMap, NodeId, SemanticGraph, SemanticNode,
        extract_semantic_graph_from_dom,
    };

    use super::{map_aria_role_to_viewport_role, project_semantic_graph_to_viewport_subtree};

    #[test]
    fn maps_group_role_and_projects_lang_inheritance_and_descriptions_from_html() {
        assert_eq!(
            map_aria_role_to_viewport_role(&AriaRole::Group),
            ViewportNodeRole::Group
        );

        let html = r#"<html lang="fr-FR"><head><title>Formulaire</title></head><body>
            <p>Bienvenue <span lang="es-ES"><a href="https://example.org/hola">Hola</a></span></p>
            <fieldset>
                <legend>Préférences</legend>
                <span id="lbl-code">Code postal</span>
                <p id="desc-code">Cinq chiffres requis.</p>
                <input id="postal" type="text" aria-labelledby="lbl-code" aria-describedby="desc-code" />
            </fieldset>
            <table>
                <caption>Tarifs</caption>
                <tr><th>Zone</th><td>10 EUR</td></tr>
            </table>
        </body></html>"#;

        let doc = DomDocument::parse_html(html);
        let graph = extract_semantic_graph_from_dom(
            "https://a11y.example/fr",
            &doc,
            &LayoutBoundsMap::new(),
        );
        let layout = ResponsiveLayout::from_viewport(
            ViewportSize::new(1280, 800, 1.0),
            SafeAreaInsets::default(),
        );
        let subtree = project_semantic_graph_to_viewport_subtree(&graph, &layout, "en-US");

        // Subtree root language comes from `<html lang="fr-FR">`, not the shell fallback `"en-US"`.
        assert_eq!(subtree.lang, "fr-FR");

        // Inline `<span lang="es-ES">` overrides and propagates top-down to its descendant link.
        let hola_link = subtree
            .nodes
            .values()
            .find(|n| n.role == ViewportNodeRole::Link && n.name == "Hola")
            .expect("Hola link should be projected");
        assert_eq!(hola_link.lang, "es-ES");

        // `<fieldset><legend>` projects to `ViewportNodeRole::Group` with legend name and inherited `fr-FR`.
        let fieldset = subtree
            .nodes
            .values()
            .find(|n| n.role == ViewportNodeRole::Group && n.name == "Préférences")
            .expect("fieldset should project to ViewportNodeRole::Group with legend name");
        assert_eq!(fieldset.lang, "fr-FR");

        // `<table><caption>` projects to `ViewportNodeRole::Table` with caption name.
        let table = subtree
            .nodes
            .values()
            .find(|n| n.role == ViewportNodeRole::Table)
            .expect("table should be projected");
        assert_eq!(table.name, "Tarifs");
        assert_eq!(table.lang, "fr-FR");

        // `aria-labelledby` and `aria-describedby` project into `name` and `description`.
        let postal = subtree
            .nodes
            .values()
            .find(|n| n.role == ViewportNodeRole::TextBox && n.name == "Code postal")
            .expect("postal input should use aria-labelledby name");
        assert_eq!(postal.description.as_deref(), Some("Cinq chiffres requis."));
        assert_eq!(postal.lang, "fr-FR");
    }

    #[test]
    fn whitespace_only_lang_falls_back_to_ancestor_or_shell_language() {
        let mut graph = SemanticGraph::new("https://fallback.example", "Fallback Test");

        let mut root = SemanticNode::new(NodeId(1), AriaRole::Document, "Fallback Test");
        root.attributes.insert("lang".to_owned(), "   ".to_owned());
        root.children = vec![NodeId(2)];

        let mut de_group = SemanticNode::new(NodeId(2), AriaRole::Group, "Deutsch");
        de_group
            .attributes
            .insert("lang".to_owned(), " de-DE ".to_owned());
        de_group.children = vec![NodeId(3)];

        let mut ws_child = SemanticNode::new(NodeId(3), AriaRole::Paragraph, "Inner");
        ws_child
            .attributes
            .insert("lang".to_owned(), "\t \n".to_owned());
        ws_child
            .attributes
            .insert("aria-description".to_owned(), "   ".to_owned());

        graph.root_id = Some(NodeId(1));
        graph.upsert_node(root);
        graph.upsert_node(de_group);
        graph.upsert_node(ws_child);

        let layout = ResponsiveLayout::from_viewport(
            ViewportSize::new(1280, 800, 1.0),
            SafeAreaInsets::default(),
        );
        let subtree = project_semantic_graph_to_viewport_subtree(&graph, &layout, "en-GB");

        assert_eq!(subtree.lang, "en-GB");
        assert_eq!(subtree.nodes[&1].lang, "en-GB");
        assert_eq!(subtree.nodes[&2].role, ViewportNodeRole::Group);
        assert_eq!(subtree.nodes[&2].lang, "de-DE");
        assert_eq!(subtree.nodes[&3].lang, "de-DE");
        assert_eq!(subtree.nodes[&3].description, None);
    }

    #[cfg(any(feature = "accesskit", feature = "gui-wgpu"))]
    #[test]
    fn end_to_end_html_projects_group_lang_and_description_into_accesskit_tree() {
        use std::collections::BTreeMap;

        use browser_core::BrowserConfig;
        use browser_ui::AccessKitBridge;

        use crate::{AppHostTarget, BrowserApp};

        let mut app = BrowserApp::new(
            AppHostTarget::Desktop,
            BrowserConfig::default(),
            ViewportSize::new(1280, 800, 1.0),
        );
        let html = r#"<html lang="ja-JP"><head><title>設定</title></head><body>
            <fieldset>
                <legend>通知</legend>
                <span id="hint">メールで通知を受け取ります。</span>
                <input id="notify" type="checkbox" aria-label="メール通知" aria-describedby="hint" />
            </fieldset>
            <p><span lang="en-US"><a href="https://example.org/help">Help</a></span></p>
        </body></html>"#;
        let doc = DomDocument::parse_html(html);
        let graph = extract_semantic_graph_from_dom(
            "https://a11y.example/ja",
            &doc,
            &LayoutBoundsMap::new(),
        );
        app.mount_semantic_graph_accessibility(&graph);

        let snapshot = app.ui().accessibility_snapshot();
        let update = AccessKitBridge::build_tree_update(&snapshot);
        let by_id: BTreeMap<_, _> = update.nodes.iter().map(|(id, node)| (*id, node)).collect();

        let viewport_host = by_id[&AccessKitBridge::WEB_VIEWPORT_NODE_ID];
        assert_eq!(viewport_host.language(), Some("ja-JP"));

        let group_node = update
            .nodes
            .iter()
            .find(|(_, n)| n.label() == Some("通知"))
            .map(|(_, n)| n)
            .expect("fieldset group node should be emitted to AccessKit");
        assert_eq!(format!("{:?}", group_node.role()), "Group");
        assert_eq!(group_node.language(), Some("ja-JP"));

        let checkbox_node = update
            .nodes
            .iter()
            .find(|(_, n)| n.label() == Some("メール通知"))
            .map(|(_, n)| n)
            .expect("checkbox node should be emitted to AccessKit");
        assert_eq!(
            checkbox_node.description(),
            Some("メールで通知を受け取ります。")
        );
        assert_eq!(checkbox_node.language(), Some("ja-JP"));

        let help_paragraph = update
            .nodes
            .iter()
            .find(|(_, n)| format!("{:?}", n.role()) == "Paragraph" && n.label() == Some("Help"))
            .map(|(_, n)| n)
            .expect("outer paragraph should be emitted to AccessKit");
        assert_eq!(help_paragraph.language(), Some("ja-JP"));

        let help_link = update
            .nodes
            .iter()
            .find(|(_, n)| format!("{:?}", n.role()) == "Link" && n.label() == Some("Help"))
            .map(|(_, n)| n)
            .expect("inline en-US link should be emitted to AccessKit");
        assert_eq!(help_link.language(), Some("en-US"));
    }

    #[test]
    fn scrolled_projection_subtracts_scroll_offset_and_scroll_into_view_moves_offscreen_node() {
        use browser_core::{BrowserConfig, ExecutionMode};
        use browser_ui::AccessibilityActionKind;
        use web_engine::{
            PreferredColorScheme, PreferredContrast, PreferredReducedMotion, WebEngineBackend,
        };

        use crate::{AppHostTarget, BrowserApp};

        let config = BrowserConfig {
            execution_mode: ExecutionMode::Gui,
            ..BrowserConfig::default()
        };
        let mut app = BrowserApp::new(
            AppHostTarget::Desktop,
            config,
            ViewportSize::new(800, 300, 1.0),
        );

        let mut html = String::from("<html><head><title>Long Doc</title></head><body><main>");
        for i in 0..35 {
            html.push_str(&format!("<p style=\"height: 40px;\">Line {i}</p>"));
        }
        html.push_str("<button id=\"bottom-btn\" style=\"height: 40px;\">Reach Bottom</button>");
        html.push_str("</main></body></html>");

        app.web_engine_mut()
            .load_html("https://scroll.example/doc", &html);
        app.sync_viewport_accessibility();

        let canonical_graph = app.web_engine().extract_semantic_graph();
        let bottom_btn = canonical_graph
            .nodes
            .values()
            .find(|n| n.text.contains("Reach Bottom"))
            .expect("bottom button must exist");
        let canonical_bounds = bottom_btn.bounds.expect("bottom button must have bounds");
        let initial_vp_h = app.web_engine().viewport_metrics().height as f32;
        assert!(
            canonical_bounds.y > initial_vp_h,
            "bottom button should initially be below the visible viewport"
        );

        // Execute ScrollIntoView on the off-screen button.
        assert!(app.execute_viewport_accessibility_action(
            bottom_btn.id.0,
            AccessibilityActionKind::ScrollIntoView,
        ));
        let (_, scroll_y) = app.web_engine().scroll_offset();
        assert!(
            scroll_y > 0.0,
            "ScrollIntoView must scroll the viewport down (got scroll_y={scroll_y})"
        );
        // Canonical document coordinates remain unchanged.
        assert_eq!(
            app.web_engine().extract_semantic_graph().nodes[&bottom_btn.id].bounds,
            Some(canonical_bounds)
        );

        let subtree = app
            .ui()
            .viewport_accessibility()
            .expect("viewport subtree must be mounted");
        assert!((subtree.scroll_y - scroll_y).abs() < 0.01);
        assert!(subtree.max_scroll_y > 0.0);
        let projected_btn = &subtree.nodes[&bottom_btn.id.0];
        let vb = projected_btn
            .viewport_bounds
            .expect("projected viewport_bounds");
        let wb = projected_btn
            .window_bounds
            .expect("projected window_bounds");
        assert!((vb.y - (canonical_bounds.y - scroll_y)).abs() < 0.01);
        assert!(
            vb.y >= -0.01 && vb.y + vb.height <= initial_vp_h + 0.01,
            "ScrollIntoView must bring node inside visible viewport (vb={vb:?}, vp_h={initial_vp_h})"
        );
        let expected_wb_y = app.layout().web_viewport_rect.y as f32 + vb.y;
        assert!((wb.y - expected_wb_y).abs() < 0.01);

        // Resizing the viewport to be taller than the document re-clamps scroll_y and resyncs.
        app.handle_viewport_resize(ViewportSize::new(800, 4000, 1.0), SafeAreaInsets::default());
        let resized_subtree = app
            .ui()
            .viewport_accessibility()
            .expect("viewport subtree must stay mounted after resize");
        assert_eq!(resized_subtree.scroll_y, 0.0);
        assert_eq!(resized_subtree.max_scroll_y, 0.0);

        // Updating media preferences keeps the subtree mounted and synced.
        app.set_media_preferences(
            PreferredColorScheme::Dark,
            PreferredContrast::More,
            PreferredReducedMotion::Reduce,
        );
        assert!(app.ui().viewport_accessibility().is_some());
    }

    #[test]
    fn fingerprint_gates_idle_sync_and_invalidates_on_every_state_change() {
        use browser_core::{
            BrowserConfig, ClearBrowsingDataScope, ExecutionMode, HandoffReason, TabManager,
        };
        use browser_ui::RecordingAccessibilityBridge;
        use web_engine::{DomMutation, WebEngineBackend};

        use crate::{AppHostTarget, BrowserApp};

        let config = BrowserConfig {
            execution_mode: ExecutionMode::Gui,
            ..BrowserConfig::default()
        };
        let mut app = BrowserApp::new(
            AppHostTarget::Desktop,
            config,
            ViewportSize::new(1024, 300, 1.0),
        );
        let bridge = RecordingAccessibilityBridge::new();
        app.ui_mut()
            .set_accessibility_bridge(Box::new(bridge.clone()));
        app.ui_mut().attach_accessibility_adapter();

        let mut long_html = String::from("<html><head><title>Initial</title></head><body><main>");
        long_html.push_str("<button id=\"cta\">Click Me</button>");
        for i in 0..30 {
            long_html.push_str(&format!("<p style=\"height: 40px;\">Paragraph {i}</p>"));
        }
        long_html.push_str("</main></body></html>");

        app.web_engine_mut()
            .load_html("https://fp.example/start", &long_html);
        assert!(app.sync_viewport_accessibility_if_needed());
        let after_initial_sync = bridge.snapshots().len();

        // Repeated idle syncs must be no-ops: zero bridge publishes, identical subtree.
        let mounted_before = app.ui().viewport_accessibility().cloned();
        assert!(!app.sync_viewport_accessibility_if_needed());
        assert!(!app.sync_viewport_accessibility_if_needed());
        assert_eq!(bridge.snapshots().len(), after_initial_sync);
        assert_eq!(app.ui().viewport_accessibility(), mounted_before.as_ref());

        // 1. DOM mutation invalidates fingerprint and remounts immediately.
        let btn_id = app
            .web_engine()
            .extract_semantic_graph()
            .nodes
            .values()
            .find(|n| n.text.contains("Click Me"))
            .expect("button node must exist")
            .id;
        let _ = app
            .web_engine_mut()
            .apply_mutations(vec![DomMutation::SetText {
                node_id: btn_id,
                text: "Clicked Now".to_owned(),
            }]);
        assert!(app.sync_viewport_accessibility_if_needed());
        let after_dom = bridge.snapshots().len();
        assert!(after_dom > after_initial_sync);
        assert!(
            app.ui()
                .viewport_accessibility()
                .expect("mounted")
                .nodes
                .values()
                .any(|n| n.name.contains("Clicked Now"))
        );
        assert!(!app.sync_viewport_accessibility_if_needed());

        // 2. Scroll change invalidates fingerprint and remounts immediately.
        let _ = app.web_engine_mut().scroll_by(0.0, 120.0);
        assert!(app.sync_viewport_accessibility_if_needed());
        let after_scroll = bridge.snapshots().len();
        assert!(after_scroll > after_dom);
        assert!(app.ui().viewport_accessibility().expect("mounted").scroll_y > 0.0);
        assert!(!app.sync_viewport_accessibility_if_needed());

        // 3. Zoom change invalidates fingerprint and remounts immediately.
        app.web_engine_mut().set_viewport_zoom(1.5);
        assert!(app.sync_viewport_accessibility_if_needed());
        let after_zoom = bridge.snapshots().len();
        assert!(after_zoom > after_scroll);
        assert!(!app.sync_viewport_accessibility_if_needed());

        // 4. Viewport resize invalidates fingerprint and remounts immediately.
        app.handle_viewport_resize(ViewportSize::new(390, 844, 3.0), SafeAreaInsets::default());
        let after_resize = bridge.snapshots().len();
        assert!(after_resize > after_zoom);
        assert_eq!(
            app.ui()
                .viewport_accessibility()
                .expect("mounted")
                .viewport_rect,
            Some(app.layout().web_viewport_rect)
        );
        assert!(!app.sync_viewport_accessibility_if_needed());

        // 5. UI language change invalidates fingerprint and remounts immediately.
        let mut next_settings = app.settings().clone();
        next_settings.ui_language = "fr-FR".to_owned();
        app.update_settings(next_settings)
            .expect("valid language setting");
        let after_lang = bridge.snapshots().len();
        assert!(after_lang > after_resize);
        assert_eq!(
            app.ui().viewport_accessibility().expect("mounted").lang,
            "fr-FR"
        );
        #[cfg(any(feature = "accesskit", feature = "gui-wgpu"))]
        {
            let ak_update =
                browser_ui::AccessKitBridge::build_tree_update(&app.ui().accessibility_snapshot());
            let vp_host = ak_update
                .nodes
                .iter()
                .find(|(id, _)| *id == browser_ui::AccessKitBridge::WEB_VIEWPORT_NODE_ID)
                .map(|(_, node)| node)
                .expect("AccessKit viewport host must exist");
            assert_eq!(vp_host.language(), Some("fr-FR"));
        }
        assert!(!app.sync_viewport_accessibility_if_needed());

        // 6. Navigation invalidates fingerprint and remounts immediately.
        app.web_engine_mut().load_html(
            "https://fp.example/next",
            "<html><head><title>Next</title></head><body><h1>Next Page</h1></body></html>",
        );
        assert!(app.sync_viewport_accessibility_if_needed());
        let after_nav = bridge.snapshots().len();
        assert!(after_nav > after_lang);
        assert_eq!(
            app.ui().viewport_accessibility().expect("mounted").url,
            "https://fp.example/next"
        );
        assert!(!app.sync_viewport_accessibility_if_needed());

        // 7. Tab switch invalidates fingerprint and remounts immediately.
        let tab1_id = app.tabs().active_tab().expect("initial tab").id;
        let tab2_id = app.open_tab("about:blank").expect("open second tab");
        assert_ne!(tab1_id, tab2_id);
        let after_tab_open = bridge.snapshots().len();
        assert!(after_tab_open > after_nav);
        app.activate_tab(tab1_id).expect("switch back to tab1");
        let after_tab_switch = bridge.snapshots().len();
        assert!(after_tab_switch > after_tab_open);
        assert!(!app.sync_viewport_accessibility_if_needed());

        // 8. Handoff transition invalidates fingerprint and remounts immediately.
        app.orchestrator_mut().trigger_human_handoff(
            tab1_id,
            HandoffReason::ManualEmergencyStop,
            "human check",
        );
        assert!(app.sync_viewport_accessibility_if_needed());
        let after_handoff = bridge.snapshots().len();
        assert!(after_handoff > after_tab_switch);
        assert!(!app.sync_viewport_accessibility_if_needed());

        // 9. Clearing mounted viewport_accessibility to None must never skip rebuild.
        app.ui_mut().clear_viewport_accessibility();
        assert!(app.ui().viewport_accessibility().is_none());
        assert!(app.sync_viewport_accessibility_if_needed());
        assert!(app.ui().viewport_accessibility().is_some());

        // 10. Detaching accessibility adapter (hot-swap to Headless) clears fingerprint so
        //     re-entering GUI mode and syncing rebuilds unconditionally.
        app.hot_swap_mode(ExecutionMode::Headless);
        assert!(app.viewport_accessibility_fingerprint.is_none());
        app.hot_swap_mode(ExecutionMode::Gui);
        assert!(app.sync_viewport_accessibility_if_needed());
        assert!(app.viewport_accessibility_fingerprint.is_some());

        // 11. Clearing browsing data clears stored fingerprint so next sync rebuilds.
        let _ = app.clear_browsing_data(ClearBrowsingDataScope::session_only());
        assert!(app.viewport_accessibility_fingerprint.is_none());
        assert!(app.sync_viewport_accessibility_if_needed());
        assert!(app.viewport_accessibility_fingerprint.is_some());
    }

    #[test]
    fn projects_programmatic_focus_sorts_positive_tabindex_and_handles_focus_action() {
        let html = r##"<html><head><title>Tabindex Order</title></head><body>
            <a href="#main">Skip Link</a>
            <main id="main" tabindex="-1">
                <button tabindex="2">Second A</button>
                <button tabindex="1">First</button>
                <button tabindex="2">Second B</button>
                <button tabindex="0">Zero</button>
                <button>Natural</button>
                <div tabindex="-1" aria-disabled="true">Disabled Target</div>
                <div tabindex="-1" hidden>Hidden Target</div>
            </main>
        </body></html>"##;

        let doc = DomDocument::parse_html(html);
        let graph = extract_semantic_graph_from_dom(
            "https://a11y.example/tabindex",
            &doc,
            &LayoutBoundsMap::new(),
        );
        let layout = ResponsiveLayout::from_viewport(
            ViewportSize::new(1280, 800, 1.0),
            SafeAreaInsets::default(),
        );
        let subtree = project_semantic_graph_to_viewport_subtree(&graph, &layout, "en-US");

        let main_node = subtree
            .nodes
            .values()
            .find(|n| n.role == ViewportNodeRole::Main)
            .expect("main tabindex=-1 node must be projected");
        assert!(!main_node.focusable);
        assert!(main_node.programmatically_focusable);
        assert!(main_node.can_receive_focus());
        assert!(!main_node.can_receive_sequential_focus());
        assert!(!subtree.focus_order.contains(&main_node.id));

        let disabled_node = subtree
            .nodes
            .values()
            .find(|n| n.name.contains("Disabled Target"))
            .expect("disabled tabindex=-1 node must be projected");
        assert!(!disabled_node.focusable);
        assert!(!disabled_node.programmatically_focusable);
        assert!(!disabled_node.can_receive_focus());

        if let Some(hidden_node) = subtree
            .nodes
            .values()
            .find(|n| n.name.contains("Hidden Target"))
        {
            assert!(!hidden_node.focusable);
            assert!(!hidden_node.programmatically_focusable);
            assert!(!hidden_node.can_receive_focus());
        }

        // Positive tabindex values come first in ascending order (preserving document order on ties),
        // followed by tabindex="0" and naturally interactive elements in document order.
        let ordered_names: Vec<&str> = subtree
            .focus_order
            .iter()
            .filter_map(|id| subtree.nodes.get(id).map(|n| n.name.as_str()))
            .collect();
        assert_eq!(
            ordered_names,
            vec![
                "First",
                "Second A",
                "Second B",
                "Skip Link",
                "Zero",
                "Natural"
            ]
        );

        // Verify Focus action on tabindex="-1" succeeds instead of returning NoOp.
        let mut app = crate::BrowserApp::new(
            crate::AppHostTarget::Desktop,
            browser_core::BrowserConfig::default(),
            ViewportSize::new(1280, 800, 1.0),
        );
        app.web_engine_mut()
            .load_html("https://a11y.example/tabindex", html);
        app.sync_viewport_accessibility();
        let live_main_id = app
            .ui()
            .viewport_accessibility()
            .expect("mounted subtree")
            .nodes
            .values()
            .find(|n| n.role == ViewportNodeRole::Main)
            .expect("main node in mounted subtree")
            .id;
        let outcome = app.perform_viewport_accessibility_action_deferring_navigation(
            live_main_id,
            browser_ui::AccessibilityActionKind::Focus,
        );
        assert_eq!(outcome, super::ViewportActivationOutcome::LocalUpdate);
        assert_eq!(
            app.ui().focus_state().active_target,
            browser_ui::ChromeFocusTarget::ViewportNode(live_main_id)
        );
    }
}
