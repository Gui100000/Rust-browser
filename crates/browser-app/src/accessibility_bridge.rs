//! SemanticGraph-to-ViewportAccessibilitySubtree projection and mounting bridge for
//! [`BrowserApp`].

use std::collections::{BTreeMap, HashSet};

use browser_ui::{
    LivePoliteness, ResponsiveLayout, UiShell, ViewportAccessibilityNode,
    ViewportAccessibilitySubtree, ViewportBounds, ViewportNodeRole,
};
use web_engine::{AriaLive, AriaRole, SemanticGraph, WebEngineBackend};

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
