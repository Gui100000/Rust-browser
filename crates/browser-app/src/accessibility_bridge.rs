//! SemanticGraph-to-ViewportAccessibilitySubtree projection and mounting bridge for
//! [`BrowserApp`].

use std::collections::{BTreeMap, HashSet};

use browser_ui::{
    AccessibilityActionKind, ChromeFocusTarget, LivePoliteness, ResponsiveLayout, UiShell,
    ViewportAccessibilityNode, ViewportAccessibilitySubtree, ViewportBounds, ViewportNodeRole,
};
use web_engine::{AriaLive, AriaRole, DomMutation, NodeId, SemanticGraph, WebEngineBackend};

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
    }

    /// Extracts the active [`SemanticGraph`] from [`web_engine::PureRustWebEngine`], projects it
    /// into a [`ViewportAccessibilitySubtree`] with window-translated bounds, and mounts it into
    /// [`browser_ui::HeadlessUiShell`].
    pub fn sync_viewport_accessibility(&mut self) {
        let graph = self.orchestrator.engine().extract_semantic_graph();
        self.mount_semantic_graph_accessibility(&graph);
    }

    /// Classifies a viewport node activation on `node_id` into a no-op, a synchronous local DOM
    /// mutation, or a deferred link navigation URL without performing blocking network I/O.
    pub(crate) fn activate_viewport_node_deferring_navigation(
        &mut self,
        node_id: u64,
    ) -> ViewportActivationOutcome {
        let graph = self.orchestrator.engine().extract_semantic_graph();
        let Some(node) = graph.nodes.get(&NodeId(node_id)) else {
            return ViewportActivationOutcome::NoOp;
        };
        let states = node.aria_states();
        if states.disabled || states.hidden {
            return ViewportActivationOutcome::NoOp;
        }
        let role = node.role.clone();
        let href = node.attributes.get("href").cloned();
        let has_checked = node.attributes.contains_key("aria-checked");
        let has_expanded = node.attributes.contains_key("aria-expanded");
        let has_selected = node.attributes.contains_key("aria-selected");
        let has_pressed = node.attributes.contains_key("aria-pressed");
        let pressed_val = node.attributes.get("aria-pressed").cloned();

        if role == AriaRole::Link
            && let Some(raw_href) = href
        {
            let trimmed = raw_href.trim();
            if is_supported_viewport_link_href(trimmed) {
                return ViewportActivationOutcome::PendingLinkNavigation {
                    url: trimmed.to_owned(),
                };
            }
        }

        let mutation = if matches!(role, AriaRole::CheckBox | AriaRole::Radio) || has_checked {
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
        } else if role == AriaRole::Tab || has_selected {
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
            let next = if pressed_val
                .as_deref()
                .is_some_and(|v| v.eq_ignore_ascii_case("true"))
            {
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
                    let graph = self.orchestrator.engine().extract_semantic_graph();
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
                    let graph = self.orchestrator.engine().extract_semantic_graph();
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

    let mut nodes = BTreeMap::new();
    let mut referenced_children = HashSet::new();

    for (&node_id, semantic_node) in &graph.nodes {
        let states = semantic_node.aria_states();
        let role = map_aria_role_to_viewport_role(&semantic_node.role);
        let tabindex = semantic_node
            .attributes
            .get("tabindex")
            .and_then(|value| value.trim().parse::<i32>().ok());
        let focusable = !states.disabled
            && !states.hidden
            && match tabindex {
                Some(idx) if idx < 0 => false,
                Some(_) => true,
                None => semantic_node.role.is_interactive(),
            };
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
            .map(|child_id| {
                referenced_children.insert(child_id.0);
                child_id.0
            })
            .collect();
        let live = match states.live {
            AriaLive::Off => None,
            AriaLive::Polite => Some(LivePoliteness::Polite),
            AriaLive::Assertive => Some(LivePoliteness::Assertive),
        };
        let description = non_empty_trimmed_attr(&semantic_node.attributes, "aria-description")
            .map(str::to_owned);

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
                disabled: states.disabled,
                hidden: states.hidden,
                checked: states.checked,
                expanded: states.expanded,
                selected: states.selected,
                level: states.level.map(usize::from),
                live,
                lang: subtree_lang.clone(),
            },
        );
    }

    let mut root_ids = Vec::new();
    let mut seen_roots = HashSet::new();
    if let Some(root) = graph.root_id
        && nodes.contains_key(&root.0)
        && seen_roots.insert(root.0)
    {
        root_ids.push(root.0);
    }
    for &id in nodes.keys() {
        if !referenced_children.contains(&id) && seen_roots.insert(id) {
            root_ids.push(id);
        }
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

    // Build deterministic depth-first sequential focus order (WCAG 2.2 SC 2.4.3).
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

fn compute_scroll_into_view_delta(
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
    if node.can_receive_focus() {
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
}
