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
        AriaRole::Group => ViewportNodeRole::Group,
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
    let fallback_lang = lang.into();
    let subtree_lang = graph
        .root_id
        .and_then(|root_id| graph.nodes.get(&root_id))
        .and_then(|root| non_empty_trimmed_attr(&root.attributes, "lang"))
        .map_or_else(|| fallback_lang.clone(), str::to_owned);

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
        lang: subtree_lang,
    };
    subtree.translate_bounds(layout);
    subtree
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
}
