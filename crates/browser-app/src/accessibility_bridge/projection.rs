//! Pure projection from [`SemanticGraph`] to [`ViewportAccessibilitySubtree`], role mapping,
//! BCP 47 language inheritance, focus order collection, and scroll-into-view geometry.

use std::collections::{BTreeMap, HashMap, HashSet};

use browser_ui::{
    LivePoliteness, ResponsiveLayout, ViewportAccessibilityNode, ViewportAccessibilitySubtree,
    ViewportBounds, ViewportNodeRole,
};
use web_engine::{AriaLive, AriaRole, NodeId, SemanticGraph};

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
