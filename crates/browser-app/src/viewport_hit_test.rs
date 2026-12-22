//! Shared scroll-aware and zoom-aware `SemanticGraph` hit-testing, fail-closed relative
//! hyperlink resolution, and focused webpage form text-input helpers for [`BrowserApp`].
//!
//! Both the native desktop host (`desktop_host`) and the C-ABI FFI bridge (`browser-app-ffi`)
//! delegate to this module so pointer clicks, touch taps, and text edits behave identically
//! across Desktop, Android, and iOS without drift.

use browser_ui::{AccessibilityActionKind, ChromeFocusTarget};
use web_engine::{AriaRole, NodeId, WebEngineBackend};

use crate::BrowserApp;

/// Maximum ancestor traversal depth when resolving a hit non-interactive descendant inside an
/// interactive container (e.g., `<span>` inside `<a href="...">` or `<button>`).
const MAX_ANCESTOR_WALK_DEPTH: usize = 64;

/// Maximum UTF-8 byte length permitted for a single webpage form input value mutated via
/// keyboard or IME text entry (64 KiB).
pub const MAX_VIEWPORT_TEXT_INPUT_BYTES: usize = 64 * 1024;

/// Result of hit-testing a logical viewport point against the active page's `SemanticGraph`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ViewportHitTarget {
    /// Engine-local semantic node identifier.
    pub node_id: u64,
    /// Optional raw `href` attribute when the hit target is a hyperlink.
    pub href: Option<String>,
    /// Whether the hit target is an editable text input control (e.g., `<input>`, `<textarea>`).
    pub is_editable: bool,
}

/// Outcome of applying keyboard or IME text input to the currently focused webpage `ViewportNode`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ViewportTextInputOutcome {
    /// Whether an editable focused `ViewportNode` consumed the edit.
    pub consumed: bool,
    /// Engine-local semantic node identifier of the updated node, when consumed.
    pub node_id: Option<u64>,
    /// Updated input `value` after applying backspaces and inserted text, when consumed.
    pub value: Option<String>,
}

/// Returns `true` when an active Z-layer 1 modal safety prompt or Z-layer 2 phone overlay drawer
/// must block pointer/touch/keyboard input from reaching web page content.
#[must_use]
pub fn has_active_blocking_overlay(app: &BrowserApp) -> bool {
    let layout = app.layout();
    app.ui().active_safety_prompt().is_some()
        || (!layout.show_tab_sidebar
            && (app.ui().is_tab_drawer_open() || app.ui().active_drawer().is_some()))
}

/// Returns `true` when `role` represents a text-editable webpage form control.
#[must_use]
pub const fn is_editable_aria_role(role: &AriaRole) -> bool {
    matches!(
        role,
        AriaRole::TextBox | AriaRole::Search | AriaRole::ComboBox | AriaRole::SpinButton
    )
}

/// Returns `(Some(node_id), is_editable)` when `ChromeFocusTarget::ViewportNode(node_id)` is
/// currently focused in `app`'s UI shell, checking whether that node is enabled, visible,
/// non-read-only, and text-editable in the active `SemanticGraph`.
#[must_use]
pub fn focused_viewport_node_editability(app: &BrowserApp) -> (Option<u64>, bool) {
    let ChromeFocusTarget::ViewportNode(node_id) = app.ui().focus_state().active_target else {
        return (None, false);
    };
    let engine = app.web_engine();
    let owned_graph;
    let graph = match engine.semantic_graph_ref() {
        Some(graph) => graph,
        None => {
            owned_graph = engine.extract_semantic_graph();
            &owned_graph
        }
    };
    let editable = graph.nodes.get(&NodeId(node_id)).is_some_and(|node| {
        let states = node.aria_states();
        !states.disabled && !states.hidden && !states.read_only && is_editable_aria_role(&node.role)
    });
    (Some(node_id), editable)
}

/// Performs deterministic, scroll- and zoom-aware hit-testing against the active page's
/// `SemanticGraph` in viewport-local logical CSS pixels.
///
/// Mirrors the exact projection used by `CpuSoftwareRenderer` and `accessibility_bridge`:
/// `screen_x = bounds.x * zoom - scroll_x`, `screen_y = bounds.y * zoom - scroll_y`,
/// `screen_w = bounds.width * zoom`, `screen_h = bounds.height * zoom`.
#[must_use]
pub fn hit_test_viewport_interactive_node(
    app: &BrowserApp,
    local_x: f32,
    local_y: f32,
) -> Option<ViewportHitTarget> {
    if !local_x.is_finite() || !local_y.is_finite() || has_active_blocking_overlay(app) {
        return None;
    }

    let engine = app.web_engine();
    let owned_graph;
    let graph = match engine.semantic_graph_ref() {
        Some(graph) => graph,
        None => {
            owned_graph = engine.extract_semantic_graph();
            &owned_graph
        }
    };
    if graph.nodes.is_empty() {
        return None;
    }

    let (raw_scroll_x, raw_scroll_y) = engine.scroll_offset();
    let raw_zoom = engine.viewport_zoom();
    let scroll_x = if raw_scroll_x.is_finite() {
        raw_scroll_x.max(0.0)
    } else {
        0.0
    };
    let scroll_y = if raw_scroll_y.is_finite() {
        raw_scroll_y.max(0.0)
    } else {
        0.0
    };
    let zoom = if raw_zoom.is_finite() && raw_zoom > 0.0 {
        raw_zoom.clamp(0.5, 4.0)
    } else {
        1.0
    };

    let mut best: Option<(f32, u64, Option<&str>, bool)> = None;

    for (&node_id, node) in &graph.nodes {
        let Some(bounds) = node.bounds else {
            continue;
        };
        if !bounds.x.is_finite()
            || !bounds.y.is_finite()
            || !bounds.width.is_finite()
            || !bounds.height.is_finite()
            || bounds.width <= 0.0
            || bounds.height <= 0.0
        {
            continue;
        }

        let rx = bounds.x * zoom - scroll_x;
        let ry = bounds.y * zoom - scroll_y;
        let rw = bounds.width * zoom;
        let rh = bounds.height * zoom;
        if local_x < rx || local_x > rx + rw || local_y < ry || local_y > ry + rh {
            continue;
        }

        // Resolve either this node (if interactive) or the nearest interactive ancestor using the
        // graph's maintained parent index, failing closed if any node along the chain is disabled
        // or hidden.
        let mut cursor = Some(node_id);
        let mut resolved: Option<(u64, Option<&str>, bool)> = None;
        for _ in 0..MAX_ANCESTOR_WALK_DEPTH {
            let Some(cur_id) = cursor else {
                break;
            };
            let Some(cur_node) = graph.nodes.get(&cur_id) else {
                break;
            };
            let states = cur_node.aria_states();
            if states.disabled || states.hidden {
                resolved = None;
                break;
            }
            let href = cur_node
                .attributes
                .get("href")
                .map(|raw| raw.trim())
                .filter(|trimmed| !trimmed.is_empty());
            let tabindex_focusable = cur_node
                .attributes
                .get("tabindex")
                .and_then(|val| val.trim().parse::<i32>().ok())
                .is_some();
            let is_editable = !states.read_only && is_editable_aria_role(&cur_node.role);

            if cur_node.role.is_interactive() || href.is_some() || tabindex_focusable {
                resolved = Some((cur_id.0, href, is_editable));
                break;
            }
            cursor = graph
                .parent_of(cur_id)
                .filter(|&parent_id| parent_id != cur_id);
        }

        let Some((target_id, href, is_editable)) = resolved else {
            continue;
        };

        let area = rw * rh;
        let is_better = match best {
            None => true,
            Some((best_area, best_id, _, _)) => {
                area < best_area
                    || ((area - best_area).abs() <= f32::EPSILON && target_id > best_id)
            }
        };
        if is_better {
            best = Some((area, target_id, href, is_editable));
        }
    }

    best.map(|(_, node_id, href, is_editable)| ViewportHitTarget {
        node_id,
        href: href.map(str::to_owned),
        is_editable,
    })
}

/// Applies `backspace_count` trailing character deletions followed by inserting `text` into the
/// currently focused editable webpage `ViewportNode`, mutating its DOM `value` via
/// [`BrowserApp::execute_viewport_accessibility_action`].
///
/// Fails closed (returning `consumed: false`) when a Z-layer 1/2 overlay is active, no editable
/// `ViewportNode` is focused, or the target node is disabled, hidden, or read-only.
pub fn apply_focused_viewport_text_input(
    app: &mut BrowserApp,
    text: &str,
    backspace_count: u32,
) -> ViewportTextInputOutcome {
    if has_active_blocking_overlay(app) {
        return ViewportTextInputOutcome {
            consumed: false,
            node_id: None,
            value: None,
        };
    }

    let ChromeFocusTarget::ViewportNode(node_id) = app.ui().focus_state().active_target else {
        return ViewportTextInputOutcome {
            consumed: false,
            node_id: None,
            value: None,
        };
    };

    let (current_value, multiline) = {
        let engine = app.web_engine();
        let owned_graph;
        let graph = match engine.semantic_graph_ref() {
            Some(graph) => graph,
            None => {
                owned_graph = engine.extract_semantic_graph();
                &owned_graph
            }
        };
        let Some(node) = graph.nodes.get(&NodeId(node_id)) else {
            return ViewportTextInputOutcome {
                consumed: false,
                node_id: None,
                value: None,
            };
        };
        let states = node.aria_states();
        if states.disabled
            || states.hidden
            || states.read_only
            || !is_editable_aria_role(&node.role)
        {
            return ViewportTextInputOutcome {
                consumed: false,
                node_id: None,
                value: None,
            };
        }
        (states.value.unwrap_or_default(), states.multiline)
    };

    let filtered_text: String = text
        .chars()
        .filter(|ch| !ch.is_control() || (multiline && *ch == '\n'))
        .collect();

    if backspace_count == 0 && filtered_text.is_empty() {
        return ViewportTextInputOutcome {
            consumed: false,
            node_id: Some(node_id),
            value: Some(current_value),
        };
    }

    let mut updated = current_value;
    let deletes = usize::try_from(backspace_count).unwrap_or(usize::MAX);
    for _ in 0..deletes {
        if updated.pop().is_none() {
            break;
        }
    }
    for ch in filtered_text.chars() {
        if updated.len().saturating_add(ch.len_utf8()) > MAX_VIEWPORT_TEXT_INPUT_BYTES {
            break;
        }
        updated.push(ch);
    }

    let applied = app.execute_viewport_accessibility_action(
        node_id,
        AccessibilityActionKind::SetValue {
            value: updated.clone(),
        },
    );
    if applied {
        ViewportTextInputOutcome {
            consumed: true,
            node_id: Some(node_id),
            value: Some(updated),
        }
    } else {
        ViewportTextInputOutcome {
            consumed: false,
            node_id: None,
            value: None,
        }
    }
}

/// Resolves an HTML `href` attribute against `base_url` while failing closed on disallowed schemes
/// (`javascript:`, `data:`, `file:`, `vbscript:`, etc.).
///
/// Supports absolute `http://`, `https://`, and `about:` URLs, protocol-relative (`//host/...`),
/// fragment (`#...`), query (`?...`), origin-relative (`/path`), and path-relative (`next.html`,
/// `../up.html`) references.
#[must_use]
pub fn resolve_href_against_base(base_url: &str, raw_href: &str) -> Option<String> {
    let href = raw_href.trim();
    if href.is_empty() || href.chars().any(|c| c.is_control()) {
        return None;
    }

    let lower = href.to_ascii_lowercase();
    if lower.starts_with("http://") || lower.starts_with("https://") || lower.starts_with("about:")
    {
        return Some(href.to_owned());
    }

    // Protocol-relative URL (`//example.com/path`) inherits the base HTTP(S) scheme.
    if let Some(rest) = href.strip_prefix("//") {
        let base_scheme = extract_http_scheme(base_url)?;
        return Some(format!("{base_scheme}://{rest}"));
    }

    // Reject any other explicit scheme (`javascript:`, `data:`, `file:`, `mailto:`, etc.) fail-closed.
    if has_explicit_scheme(href) {
        return None;
    }

    let base_trimmed = base_url.trim();
    let (scheme, after_scheme) = split_http_base(base_trimmed)?;
    let (authority, base_path_query_frag) = match after_scheme.find(['/', '?', '#']) {
        Some(idx) => (&after_scheme[..idx], &after_scheme[idx..]),
        None => (after_scheme, ""),
    };
    if authority.is_empty() {
        return None;
    }

    if href.starts_with('#') {
        let without_frag = base_trimmed
            .split_once('#')
            .map_or(base_trimmed, |(prefix, _)| prefix);
        return Some(format!("{without_frag}{href}"));
    }

    if href.starts_with('?') {
        let base_path = base_path_query_frag.split(['?', '#']).next().unwrap_or("");
        let normalized_base_path = if base_path.is_empty() { "/" } else { base_path };
        return Some(format!(
            "{scheme}://{authority}{normalized_base_path}{href}"
        ));
    }

    let (href_path, href_suffix) = match href.find(['?', '#']) {
        Some(idx) => (&href[..idx], &href[idx..]),
        None => (href, ""),
    };

    let merged_path = if href_path.starts_with('/') {
        normalize_dot_segments(href_path)
    } else {
        let base_path = base_path_query_frag.split(['?', '#']).next().unwrap_or("/");
        let dir_prefix = match base_path.rfind('/') {
            Some(slash_idx) => &base_path[..=slash_idx],
            None => "/",
        };
        let combined = format!("{dir_prefix}{href_path}");
        normalize_dot_segments(&combined)
    };

    Some(format!("{scheme}://{authority}{merged_path}{href_suffix}"))
}

fn extract_http_scheme(url: &str) -> Option<&'static str> {
    let lower = url.trim().to_ascii_lowercase();
    if lower.starts_with("https://") {
        Some("https")
    } else if lower.starts_with("http://") {
        Some("http")
    } else {
        None
    }
}

fn split_http_base(url: &str) -> Option<(&'static str, &str)> {
    if url.len() >= 8 && url[..8].eq_ignore_ascii_case("https://") {
        Some(("https", &url[8..]))
    } else if url.len() >= 7 && url[..7].eq_ignore_ascii_case("http://") {
        Some(("http", &url[7..]))
    } else {
        None
    }
}

fn has_explicit_scheme(href: &str) -> bool {
    let mut chars = href.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    if !first.is_ascii_alphabetic() {
        return false;
    }
    for ch in chars {
        if ch == ':' {
            return true;
        }
        if !(ch.is_ascii_alphanumeric() || ch == '+' || ch == '-' || ch == '.') {
            return false;
        }
    }
    false
}

fn normalize_dot_segments(path: &str) -> String {
    let trailing_slash = path.ends_with('/') || path.ends_with("/.") || path.ends_with("/..");
    let mut stack: Vec<&str> = Vec::new();
    for seg in path.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                let _ = stack.pop();
            }
            other => stack.push(other),
        }
    }
    if stack.is_empty() {
        "/".to_owned()
    } else if trailing_slash {
        format!("/{}/", stack.join("/"))
    } else {
        format!("/{}", stack.join("/"))
    }
}
