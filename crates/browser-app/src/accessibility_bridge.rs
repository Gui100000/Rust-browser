//! SemanticGraph-to-ViewportAccessibilitySubtree projection and mounting bridge for
//! [`BrowserApp`].

use std::collections::{BTreeMap, HashSet};

use browser_ui::{
    AccessibilityActionKind, ChromeFocusTarget, LivePoliteness, ResponsiveLayout, UiShell,
    ViewportAccessibilityNode, ViewportAccessibilitySubtree, ViewportBounds, ViewportNodeRole,
};
use web_engine::{AriaLive, AriaRole, DomMutation, NodeId, SemanticGraph, WebEngineBackend};

use crate::BrowserApp;

impl BrowserApp {
    /// Projects `graph` into a [`ViewportAccessibilitySubtree`] with window-coordinate bounds
    /// translated for the active [`ResponsiveLayout`] and mounts it into
    /// [`browser_ui::HeadlessUiShell`].
    pub fn mount_semantic_graph_accessibility(&mut self, graph: &SemanticGraph) {
        let layout = self.ui.layout();
        let lang = self.ui.settings().sanitized_ui_language();
        let subtree = project_semantic_graph_to_viewport_subtree(graph, &layout, lang);
        self.ui.mount_viewport_accessibility(subtree);
    }

    /// Extracts the active [`SemanticGraph`] from [`web_engine::PureRustWebEngine`], projects it
    /// into a [`ViewportAccessibilitySubtree`] with window-translated bounds, and mounts it into
    /// [`browser_ui::HeadlessUiShell`].
    pub fn sync_viewport_accessibility(&mut self) {
        let graph = self.orchestrator.engine().extract_semantic_graph();
        self.mount_semantic_graph_accessibility(&graph);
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
        let graph = self.orchestrator.engine().extract_semantic_graph();
        let Some(node) = graph.nodes.get(&NodeId(node_id)) else {
            return false;
        };
        let states = node.aria_states();
        if states.disabled || states.hidden {
            return false;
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
            if trimmed.starts_with("http://")
                || trimmed.starts_with("https://")
                || trimmed.starts_with("about:")
            {
                let _ = self.navigate_active_tab(trimmed);
                self.sync_viewport_accessibility();
                return true;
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
        true
    }

    /// Executes an assistive-technology [`AccessibilityActionKind`] on the engine-local `node_id`
    /// inside [`web_engine::PureRustWebEngine`], then refreshes the projected
    /// [`ViewportAccessibilitySubtree`].
    pub fn execute_viewport_accessibility_action(
        &mut self,
        node_id: u64,
        action: AccessibilityActionKind,
    ) -> bool {
        match action {
            AccessibilityActionKind::Focus => {
                let can_focus = self
                    .ui
                    .viewport_accessibility()
                    .and_then(|sub| sub.nodes.get(&node_id))
                    .is_some_and(ViewportAccessibilityNode::can_receive_focus);
                if !can_focus {
                    return false;
                }
                self.ui.set_focus(ChromeFocusTarget::ViewportNode(node_id));
                true
            }
            AccessibilityActionKind::Click => self.execute_viewport_node_activation(node_id),
            AccessibilityActionKind::SetValue { value } => {
                let exists_and_enabled = {
                    let graph = self.orchestrator.engine().extract_semantic_graph();
                    graph.nodes.get(&NodeId(node_id)).is_some_and(|node| {
                        let st = node.aria_states();
                        !st.disabled && !st.hidden
                    })
                };
                if !exists_and_enabled {
                    return false;
                }
                let _diff = self.orchestrator.engine_mut().apply_mutations(vec![
                    DomMutation::SetAttribute {
                        node_id: NodeId(node_id),
                        name: "value".to_owned(),
                        value: Some(value),
                    },
                ]);
                self.sync_viewport_accessibility();
                true
            }
            AccessibilityActionKind::ScrollIntoView => {
                let exists = self
                    .orchestrator
                    .engine()
                    .extract_semantic_graph()
                    .nodes
                    .contains_key(&NodeId(node_id));
                if !exists {
                    return false;
                }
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
    }
}

/// Projects a [`web_engine::SemanticGraph`] into a toolkit-agnostic
/// [`ViewportAccessibilitySubtree`] with deterministic document-order keyboard focus traversal
/// and window-coordinate bounding boxes translated through `layout`.
#[must_use]
pub fn project_semantic_graph_to_viewport_subtree(
    graph: &SemanticGraph,
    layout: &ResponsiveLayout,
    lang: impl Into<String>,
) -> ViewportAccessibilitySubtree {
    let lang = lang.into();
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
        let viewport_bounds = semantic_node
            .bounds
            .map(|b| ViewportBounds::new(b.x, b.y, b.width, b.height));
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
        let node_lang = semantic_node
            .attributes
            .get("lang")
            .filter(|l| !l.trim().is_empty())
            .cloned()
            .unwrap_or_else(|| lang.clone());

        nodes.insert(
            node_id.0,
            ViewportAccessibilityNode {
                id: node_id.0,
                role,
                name: semantic_node.text.clone(),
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
                lang: node_lang,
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
        lang,
    };
    subtree.translate_bounds(layout);
    subtree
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
