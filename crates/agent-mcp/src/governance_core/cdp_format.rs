use std::collections::BTreeSet;

use browser_core::{TabId, redact_sensitive_text};
use serde_json::{Value, json};
use web_engine::{AriaRole, NodeId, RenderedFrame, SemanticGraph, SemanticNode};

use crate::protocol::CdpResponse;
use crate::wasi_runtime::encode_base64;

use super::{CDP_PROTOCOL_VERSION, GovernanceCore, TabTargetSnapshot};

/// Maximum bounded number of node IDs returned by `DOM.querySelectorAll`.
const MAX_CDP_QUERY_SELECTOR_ALL_RESULTS: usize = 256;

impl GovernanceCore {
    /// Formats an empty CDP `{}` acknowledgement response.
    pub(crate) fn format_cdp_empty(command_id: u64) -> CdpResponse {
        CdpResponse {
            id: command_id,
            result: json!({}),
        }
    }

    /// Formats a CDP `Page.captureScreenshot` response from a rendered PNG frame.
    pub(crate) fn format_cdp_screenshot(
        command_id: u64,
        tab_id: TabId,
        frame: &RenderedFrame,
    ) -> CdpResponse {
        let encoded = encode_base64(&frame.png_bytes);
        CdpResponse {
            id: command_id,
            result: json!({
                "data": encoded,
                "format": "png",
                "width": frame.width,
                "height": frame.height,
                "tabId": tab_id,
            }),
        }
    }

    /// Formats a CDP `DOM.getDocument` response from a tab's [`SemanticGraph`].
    pub(crate) fn format_cdp_document(
        command_id: u64,
        tab_id: TabId,
        graph: &SemanticGraph,
        depth: Option<i64>,
    ) -> CdpResponse {
        let max_nodes: usize = match depth {
            Some(0) => 0,
            Some(d) if d > 0 => usize::try_from(d).unwrap_or(64).saturating_mul(32).min(512),
            _ => 256,
        };
        let children: Vec<Value> = graph
            .nodes
            .values()
            .take(max_nodes)
            .map(|node| {
                json!({
                    "nodeId": node.id.0,
                    "nodeType": 1,
                    "nodeName": format!("{:?}", node.role),
                    "nodeValue": redact_sensitive_text(&node.text),
                    "childNodeCount": node.children.len(),
                })
            })
            .collect();
        CdpResponse {
            id: command_id,
            result: json!({
                "root": {
                    "nodeId": 1,
                    "backendNodeId": 1,
                    "nodeType": 9,
                    "nodeName": "#document",
                    "documentURL": redact_sensitive_text(&graph.url),
                    "title": redact_sensitive_text(&graph.title),
                    "tabId": tab_id,
                    "merkleRootHash": graph.merkle_root_hash(),
                    "childNodeCount": graph.nodes.len(),
                    "children": children,
                }
            }),
        }
    }

    /// Formats a CDP `DOM.querySelector` or `DOM.querySelectorAll` response over `graph`.
    pub(crate) fn format_cdp_query_selector(
        command_id: u64,
        graph: &SemanticGraph,
        root_node_id: u64,
        selector: &str,
        all: bool,
    ) -> CdpResponse {
        let limit = if all {
            MAX_CDP_QUERY_SELECTOR_ALL_RESULTS
        } else {
            1
        };
        let matches = query_semantic_graph(graph, root_node_id, selector, limit);
        if all {
            CdpResponse {
                id: command_id,
                result: json!({ "nodeIds": matches }),
            }
        } else {
            CdpResponse {
                id: command_id,
                result: json!({ "nodeId": matches.first().copied().unwrap_or(0) }),
            }
        }
    }

    /// Formats a CDP `Runtime.evaluate` or `Runtime.callFunctionOn` response with secret-redacted output.
    pub(crate) fn format_cdp_runtime_evaluate(
        command_id: u64,
        tab_id: TabId,
        output: &str,
    ) -> CdpResponse {
        CdpResponse {
            id: command_id,
            result: json!({
                "tabId": tab_id,
                "result": {
                    "type": "string",
                    "value": redact_sensitive_text(output),
                }
            }),
        }
    }

    /// Formats a CDP `Runtime.getProperties` response for a semantic node or runtime object ID.
    pub(crate) fn format_cdp_runtime_properties(
        command_id: u64,
        object_id: &str,
        graph: &SemanticGraph,
    ) -> CdpResponse {
        let mut props = Vec::new();
        let node_id = object_id
            .strip_prefix("node-")
            .unwrap_or(object_id)
            .parse::<u64>()
            .ok()
            .map(NodeId);
        if let Some(node) = node_id.and_then(|id| graph.nodes.get(&id)) {
            props.push(json!({
                "name": "role",
                "value": { "type": "string", "value": format!("{:?}", node.role) },
                "enumerable": true,
            }));
            props.push(json!({
                "name": "textContent",
                "value": { "type": "string", "value": redact_sensitive_text(&node.text) },
                "enumerable": true,
            }));
            for (k, v) in &node.attributes {
                props.push(json!({
                    "name": redact_sensitive_text(k),
                    "value": { "type": "string", "value": redact_sensitive_text(v) },
                    "enumerable": true,
                }));
            }
        }
        CdpResponse {
            id: command_id,
            result: json!({ "result": props }),
        }
    }

    /// Formats a CDP `Target.getTargets` response from registered tab snapshots.
    pub(crate) fn format_cdp_targets(command_id: u64, tabs: &[TabTargetSnapshot]) -> CdpResponse {
        let target_infos: Vec<Value> = tabs
            .iter()
            .map(|tab| {
                json!({
                    "targetId": format!("tab-{}", tab.tab_id.0),
                    "tabId": tab.tab_id.0,
                    "type": "page",
                    "title": redact_sensitive_text(&tab.title),
                    "url": redact_sensitive_text(&tab.url),
                    "attached": tab.active,
                })
            })
            .collect();
        CdpResponse {
            id: command_id,
            result: json!({ "targetInfos": target_infos }),
        }
    }

    /// Formats a CDP `Target.createTarget` response.
    pub(crate) fn format_cdp_target_created(command_id: u64, tab_id: TabId) -> CdpResponse {
        CdpResponse {
            id: command_id,
            result: json!({
                "targetId": format!("tab-{}", tab_id.0),
                "tabId": tab_id.0,
            }),
        }
    }

    /// Formats a CDP `Target.closeTarget` response.
    pub(crate) fn format_cdp_target_closed(command_id: u64, tab_id: TabId) -> CdpResponse {
        CdpResponse {
            id: command_id,
            result: json!({
                "success": true,
                "tabId": tab_id.0,
            }),
        }
    }

    /// Formats a CDP `Target.activateTarget` response.
    pub(crate) fn format_cdp_target_activated(command_id: u64, tab_id: TabId) -> CdpResponse {
        CdpResponse {
            id: command_id,
            result: json!({
                "targetId": format!("tab-{}", tab_id.0),
                "tabId": tab_id.0,
            }),
        }
    }

    /// Formats a CDP `Target.setDiscoverTargets` response.
    pub(crate) fn format_cdp_discover_targets(command_id: u64, discover: bool) -> CdpResponse {
        CdpResponse {
            id: command_id,
            result: json!({ "discover": discover }),
        }
    }

    /// Formats a CDP `Browser.getVersion` response.
    pub(crate) fn format_cdp_browser_version(command_id: u64) -> CdpResponse {
        let pkg_version = env!("CARGO_PKG_VERSION");
        CdpResponse {
            id: command_id,
            result: json!({
                "protocolVersion": CDP_PROTOCOL_VERSION,
                "product": format!("Rust-Browser/{pkg_version}"),
                "revision": pkg_version,
                "userAgent": format!("Rust-Browser/{pkg_version}"),
                "jsVersion": "boa",
            }),
        }
    }
}

fn collect_subtree_ids(graph: &SemanticGraph, root: NodeId, out: &mut BTreeSet<u64>) {
    let mut stack = vec![root];
    while let Some(id) = stack.pop() {
        if out.insert(id.0)
            && let Some(node) = graph.nodes.get(&id)
        {
            for &child in &node.children {
                stack.push(child);
            }
        }
    }
}

fn node_matches_tag_or_role(node: &SemanticNode, token: &str) -> bool {
    let lower = token.to_ascii_lowercase();
    if lower == "*" {
        return true;
    }
    if let Some(tag) = node
        .attributes
        .get("tag")
        .or_else(|| node.attributes.get("tagName"))
        && tag.eq_ignore_ascii_case(&lower)
    {
        return true;
    }
    let role_name = format!("{:?}", node.role).to_ascii_lowercase();
    if role_name == lower {
        return true;
    }
    match lower.as_str() {
        "a" | "link" => node.role == AriaRole::Link,
        "button" => node.role == AriaRole::Button,
        "h1" | "h2" | "h3" | "h4" | "h5" | "h6" | "heading" => node.role == AriaRole::Heading,
        "input" | "textarea" | "textbox" => node.role == AriaRole::TextBox,
        "main" => node.role == AriaRole::Main,
        "nav" | "navigation" => node.role == AriaRole::Navigation,
        "p" | "paragraph" => node.role == AriaRole::Paragraph,
        "img" | "image" => node.role == AriaRole::Image,
        "ul" | "ol" | "list" => node.role == AriaRole::List,
        "li" | "listitem" => node.role == AriaRole::ListItem,
        "form" => node.role == AriaRole::Form,
        "article" => node.role == AriaRole::Article,
        "section" | "region" => node.role == AriaRole::Region,
        "dialog" => node.role == AriaRole::Dialog,
        "table" => node.role == AriaRole::Table,
        "select" | "combobox" => node.role == AriaRole::ComboBox,
        _ => false,
    }
}

fn node_matches_simple_selector(node: &SemanticNode, simple: &str) -> bool {
    let rest = simple.trim();
    if rest.is_empty() {
        return false;
    }
    if let Some(bracket_start) = rest.find('[')
        && let Some(bracket_end_rel) = rest[bracket_start..].find(']')
    {
        let attr_expr = &rest[bracket_start + 1..bracket_start + bracket_end_rel];
        let attr_ok = if let Some((k, v)) = attr_expr.split_once('=') {
            let expected = v.trim().trim_matches('"').trim_matches('\'');
            node.attributes
                .get(k.trim())
                .is_some_and(|val| val == expected)
        } else {
            node.attributes.contains_key(attr_expr.trim())
        };
        if !attr_ok {
            return false;
        }
        let before = &rest[..bracket_start];
        let after = &rest[bracket_start + bracket_end_rel + 1..];
        let combined = format!("{before}{after}");
        if combined.trim().is_empty() {
            return true;
        }
        return node_matches_simple_selector(node, &combined);
    }

    let mut tag_part = None;
    let mut id_part = None;
    let mut classes = Vec::new();
    let mut current_kind = 't';
    let mut start = 0usize;
    for (idx, ch) in rest.char_indices() {
        if ch == '#' || ch == '.' {
            let seg = &rest[start..idx];
            if !seg.is_empty() {
                match current_kind {
                    't' => tag_part = Some(seg),
                    '#' => id_part = Some(seg),
                    '.' => classes.push(seg),
                    _ => {}
                }
            }
            current_kind = ch;
            start = idx + 1;
        }
    }
    let tail = &rest[start..];
    if !tail.is_empty() {
        match current_kind {
            't' => tag_part = Some(tail),
            '#' => id_part = Some(tail),
            '.' => classes.push(tail),
            _ => {}
        }
    }

    if let Some(tag) = tag_part
        && !node_matches_tag_or_role(node, tag)
    {
        return false;
    }
    if let Some(expected_id) = id_part {
        let has_id = node
            .attributes
            .get("id")
            .is_some_and(|id| id == expected_id);
        if !has_id {
            return false;
        }
    }
    for cls in classes {
        let has_cls = node
            .attributes
            .get("class")
            .is_some_and(|c| c.split_whitespace().any(|tok| tok == cls));
        if !has_cls {
            return false;
        }
    }
    true
}

fn query_semantic_graph(
    graph: &SemanticGraph,
    root_node_id: u64,
    selector: &str,
    max_results: usize,
) -> Vec<u64> {
    let scope: Option<BTreeSet<u64>> = if root_node_id > 1 {
        let root = NodeId(root_node_id);
        if graph.nodes.contains_key(&root) {
            let mut ids = BTreeSet::new();
            collect_subtree_ids(graph, root, &mut ids);
            Some(ids)
        } else {
            return Vec::new();
        }
    } else {
        None
    };

    let mut matched = Vec::new();
    let branches: Vec<Vec<&str>> = selector
        .split(',')
        .map(|part| part.split_whitespace().collect::<Vec<_>>())
        .filter(|parts| !parts.is_empty())
        .collect();

    for node in graph.nodes.values() {
        if let Some(ref allowed) = scope
            && !allowed.contains(&node.id.0)
        {
            continue;
        }
        let is_match = branches.iter().any(|chain| {
            let Some(&leaf) = chain.last() else {
                return false;
            };
            node_matches_simple_selector(node, leaf)
        });
        if is_match {
            matched.push(node.id.0);
            if matched.len() >= max_results {
                break;
            }
        }
    }
    matched
}
