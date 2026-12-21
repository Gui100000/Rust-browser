//! Viewport content hit-testing, relative hyperlink resolution, and mobile/desktop point
//! activation routing for `browser-app-ffi`.
//!
//! Ensures touch taps and primary pointer clicks delivered over the C-ABI accurately hit-test
//! rendered page elements (accounting for scroll offset, zoom factor, and viewport coordinate
//! space) and activate links/controls without being intercepted by phantom Rust desktop chrome
//! (such as Emergency Stop or the docked tab sidebar) on mobile host shells.

use browser_app::{AppHostTarget, WebEngineBackend};
use browser_core::CoreError;
use browser_ui::{InputEvent, InputOutcome, UiCommand};

use crate::types::BrowserAppHandle;

/// Maximum ancestor traversal depth when resolving a hit non-interactive descendant inside an
/// interactive container (e.g., `<span>` inside `<a href="...">` or `<button>`).
const MAX_ANCESTOR_WALK_DEPTH: usize = 64;

/// Result of hit-testing a logical viewport point against the rendered semantic graph.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ViewportHitTarget {
    /// Engine-local semantic node identifier.
    pub(crate) node_id: u64,
    /// Optional raw `href` attribute when the hit target is a hyperlink.
    pub(crate) href: Option<String>,
}

/// Routes a validated touch tap or pointer click at `(x, y)` through modal overlays, host-scoped
/// chrome, and rendered web-viewport hit-testing.
///
/// - **Z-layer 1 (modal safety prompt)** and **Z-layer 2 (open phone tab/browsing drawer)** are
///   always handled fail-closed across all host targets.
/// - On [`AppHostTarget::Android`], native Kotlin chrome owns the top omnibox and bottom bar, so
///   viewport taps are never intercepted by phantom Rust chrome (`emergency_stop_rect`,
///   `tab_sidebar_rect`, or `chrome_bar_rect`) and directly hit-test rendered page content in
///   viewport-local coordinates `(x, y)` (matching `browser_app_render_viewport_rgba`).
/// - On [`AppHostTarget::Ios`], phantom desktop chrome (`emergency_stop_rect` and
///   `tab_sidebar_rect`) never intercepts viewport taps, while existing iOS chrome controls
///   (`tab_drawer_toggle_rect`, `address_bar_rect`) continue to work; unhandled points inside the
///   viewport hit-test rendered page content.
/// - On [`AppHostTarget::Desktop`], shell chrome is tested first and unhandled points inside
///   `layout.web_viewport_rect` hit-test rendered page content in viewport-local coordinates.
pub(crate) fn dispatch_viewport_point_activation(
    handle_ref: &mut BrowserAppHandle,
    x: f32,
    y: f32,
    chrome_event: InputEvent,
    allow_web_hit_test: bool,
) -> InputOutcome {
    let host_target = handle_ref.app.status_summary().host_target;
    let layout = handle_ref.app.layout();

    // Z-layer 1 & Z-layer 2: Active modal safety prompts and open phone overlay drawers must
    // always capture pointer/touch input fail-closed on every host target.
    let has_active_overlay = handle_ref.app.ui().active_safety_prompt().is_some()
        || (!layout.show_tab_sidebar
            && (handle_ref.app.ui().is_tab_drawer_open()
                || handle_ref.app.ui().active_drawer().is_some()));
    if has_active_overlay {
        return handle_ref.app.handle_input_command(chrome_event);
    }

    match host_target {
        AppHostTarget::Android => {
            // Android hosts render native Kotlin chrome outside the RGBA viewport surface and
            // forward viewport-local logical dp coordinates `(x, y)` directly to FFI. Never let
            // phantom Rust desktop chrome (Emergency Stop / sidebar / toolbar) intercept page taps.
            if !allow_web_hit_test {
                return InputOutcome::Unhandled;
            }
            activate_web_viewport_point(handle_ref, x, y)
        }
        AppHostTarget::Ios => {
            // Prevent phantom desktop Emergency Stop and docked tab sidebar from intercepting
            // mobile viewport taps on iOS while keeping compact iOS drawer-toggle & address-bar
            // routing intact.
            let hits_phantom_desktop_chrome = layout.emergency_stop_rect.contains(x, y)
                || (layout.show_tab_sidebar && layout.tab_sidebar_rect.contains(x, y));
            if !hits_phantom_desktop_chrome {
                let chrome_outcome = handle_ref.app.handle_input_command(chrome_event);
                if !matches!(chrome_outcome, InputOutcome::Unhandled) {
                    return chrome_outcome;
                }
            }
            if !allow_web_hit_test {
                return InputOutcome::Unhandled;
            }
            if layout.web_viewport_rect.contains(x, y) {
                let local_x = x - layout.web_viewport_rect.x as f32;
                let local_y = y - layout.web_viewport_rect.y as f32;
                return activate_web_viewport_point(handle_ref, local_x, local_y);
            }
            activate_web_viewport_point(handle_ref, x, y)
        }
        AppHostTarget::Desktop => {
            let chrome_outcome = handle_ref.app.handle_input_command(chrome_event);
            if !matches!(chrome_outcome, InputOutcome::Unhandled) {
                return chrome_outcome;
            }
            if !allow_web_hit_test || !layout.web_viewport_rect.contains(x, y) {
                return InputOutcome::Unhandled;
            }
            let local_x = x - layout.web_viewport_rect.x as f32;
            let local_y = y - layout.web_viewport_rect.y as f32;
            activate_web_viewport_point(handle_ref, local_x, local_y)
        }
    }
}

/// Hit-tests `(local_x, local_y)` in viewport-local logical CSS coordinates (matching
/// `browser_app_render_viewport_rgba` and `ViewportAccessibilityNode::viewport_bounds`) and
/// activates the matched link or interactive control.
fn activate_web_viewport_point(
    handle_ref: &mut BrowserAppHandle,
    local_x: f32,
    local_y: f32,
) -> InputOutcome {
    let Some(target) = hit_test_viewport_interactive_node(handle_ref, local_x, local_y) else {
        return InputOutcome::Unhandled;
    };

    if let Some(raw_href) = target.href.as_deref() {
        let base_url = handle_ref.app.web_engine().current_url().to_owned();
        let Some(resolved_url) = resolve_href_against_base(&base_url, raw_href) else {
            return InputOutcome::Unhandled;
        };
        match handle_ref.app.navigate_active_tab(&resolved_url) {
            Ok(_) => {
                handle_ref.app.sync_viewport_accessibility();
                return InputOutcome::Command(UiCommand::ActivateViewportNode {
                    node_id: target.node_id,
                });
            }
            Err(CoreError::NavigationBlocked(_)) => {
                // Fail closed when a link points to a policy-blocked URL (e.g., SSRF / private IP).
                return InputOutcome::Unhandled;
            }
            Err(_) => {
                // Non-policy transport/DNS failure: still synchronize accessibility state and
                // report the tap as consumed against the clicked link node.
                handle_ref.app.sync_viewport_accessibility();
                return InputOutcome::Command(UiCommand::ActivateViewportNode {
                    node_id: target.node_id,
                });
            }
        }
    }

    if handle_ref
        .app
        .execute_viewport_node_activation(target.node_id)
    {
        InputOutcome::Command(UiCommand::ActivateViewportNode {
            node_id: target.node_id,
        })
    } else {
        InputOutcome::Unhandled
    }
}

/// Performs deterministic, scroll- and zoom-aware hit-testing against the active page's
/// `SemanticGraph` in viewport-local logical CSS pixels.
///
/// Mirrors the exact projection used by `CpuSoftwareRenderer` and `accessibility_bridge`:
/// `screen_x = bounds.x * zoom - scroll_x`, `screen_y = bounds.y * zoom - scroll_y`,
/// `screen_w = bounds.width * zoom`, `screen_h = bounds.height * zoom`.
pub(crate) fn hit_test_viewport_interactive_node(
    handle_ref: &BrowserAppHandle,
    local_x: f32,
    local_y: f32,
) -> Option<ViewportHitTarget> {
    if !local_x.is_finite() || !local_y.is_finite() {
        return None;
    }

    let engine = handle_ref.app.web_engine();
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

    let mut best: Option<(f32, u64, Option<&str>)> = None;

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
        let mut resolved: Option<(u64, Option<&str>)> = None;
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

            if cur_node.role.is_interactive() || href.is_some() || tabindex_focusable {
                resolved = Some((cur_id.0, href));
                break;
            }
            cursor = graph
                .parent_of(cur_id)
                .filter(|&parent_id| parent_id != cur_id);
        }

        let Some((target_id, href)) = resolved else {
            continue;
        };

        let area = rw * rh;
        let is_better = match best {
            None => true,
            Some((best_area, best_id, _)) => {
                area < best_area
                    || ((area - best_area).abs() <= f32::EPSILON && target_id > best_id)
            }
        };
        if is_better {
            best = Some((area, target_id, href));
        }
    }

    best.map(|(_, node_id, href)| ViewportHitTarget {
        node_id,
        href: href.map(str::to_owned),
    })
}

/// Resolves an HTML `href` attribute against `base_url` while failing closed on disallowed schemes
/// (`javascript:`, `data:`, `file:`, `vbscript:`, etc.).
///
/// Supports absolute `http://`, `https://`, and `about:` URLs, protocol-relative (`//host/...`),
/// fragment (`#...`), query (`?...`), origin-relative (`/path`), and path-relative (`next.html`,
/// `../up.html`) references.
pub(crate) fn resolve_href_against_base(base_url: &str, raw_href: &str) -> Option<String> {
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

#[cfg(test)]
mod tests {
    use std::ffi::{CStr, c_char};
    use std::ptr;

    use browser_core::HandoffReason;
    use browser_ui::{AccessibilitySnapshot, SafetyPromptModel, ViewportNodeRole};

    use super::resolve_href_against_base;
    use crate::{
        BROWSER_APP_HOST_ANDROID, BROWSER_APP_HOST_DESKTOP, BROWSER_APP_MODE_GUI,
        BROWSER_APP_POINTER_PRIMARY, BROWSER_APP_POINTER_SECONDARY, BrowserAppHandle, FfiStatus,
        browser_app_accessibility_snapshot_json, browser_app_active_tab_json, browser_app_create,
        browser_app_destroy, browser_app_dispatch_pointer_click, browser_app_dispatch_touch_tap,
        browser_app_string_free,
    };

    fn take_json(ptr: *mut c_char) -> serde_json::Value {
        assert!(!ptr.is_null());
        let text = unsafe { CStr::from_ptr(ptr) }
            .to_str()
            .expect("valid UTF-8")
            .to_owned();
        assert_eq!(
            unsafe { browser_app_string_free(ptr) },
            FfiStatus::Ok as i32
        );
        serde_json::from_str(&text).expect("valid JSON")
    }

    fn find_node_bounds(
        handle: *const BrowserAppHandle,
        role: ViewportNodeRole,
        label: &str,
        window_space: bool,
    ) -> (f32, f32) {
        let mut ptr: *mut c_char = ptr::null_mut();
        assert_eq!(
            unsafe { browser_app_accessibility_snapshot_json(handle, &mut ptr) },
            FfiStatus::Ok as i32
        );
        let snap: AccessibilitySnapshot =
            serde_json::from_value(take_json(ptr)).expect("deserialize AccessibilitySnapshot");
        let subtree = snap.viewport_subtree.expect("viewport subtree mounted");
        let node = subtree
            .nodes
            .values()
            .find(|n| n.role == role && n.name.contains(label))
            .unwrap_or_else(|| panic!("expected node {role:?} containing '{label}'"));
        let b = if window_space {
            node.window_bounds.expect("window_bounds")
        } else {
            node.viewport_bounds.expect("viewport_bounds")
        };
        (b.x + b.width * 0.5, b.y + b.height * 0.5)
    }

    #[test]
    fn resolves_absolute_relative_and_rejects_disallowed_schemes() {
        let base = "https://example.org/docs/v1/guide.html?lang=en#intro";

        assert_eq!(
            resolve_href_against_base(base, "https://rust-lang.org/learn").as_deref(),
            Some("https://rust-lang.org/learn")
        );
        assert_eq!(
            resolve_href_against_base(base, "//cdn.example.org/app").as_deref(),
            Some("https://cdn.example.org/app")
        );
        assert_eq!(
            resolve_href_against_base(base, "/api/reference").as_deref(),
            Some("https://example.org/api/reference")
        );
        assert_eq!(
            resolve_href_against_base(base, "next.html").as_deref(),
            Some("https://example.org/docs/v1/next.html")
        );
        assert_eq!(
            resolve_href_against_base(base, "../v2/index.html?x=1").as_deref(),
            Some("https://example.org/docs/v2/index.html?x=1")
        );
        assert_eq!(
            resolve_href_against_base(base, "?page=2").as_deref(),
            Some("https://example.org/docs/v1/guide.html?page=2")
        );
        assert_eq!(
            resolve_href_against_base(base, "#section-2").as_deref(),
            Some("https://example.org/docs/v1/guide.html?lang=en#section-2")
        );

        // Disallowed schemes must fail closed.
        assert_eq!(resolve_href_against_base(base, "javascript:alert(1)"), None);
        assert_eq!(
            resolve_href_against_base(base, "data:text/html,<h1>x</h1>"),
            None
        );
        assert_eq!(resolve_href_against_base(base, "file:///etc/passwd"), None);
        assert_eq!(resolve_href_against_base(base, ""), None);
    }

    #[test]
    fn touch_tap_activates_buttons_and_fails_closed_on_ssrf_and_safety_prompts() {
        let mut handle: *mut BrowserAppHandle = ptr::null_mut();
        assert_eq!(
            unsafe {
                browser_app_create(
                    BROWSER_APP_HOST_ANDROID,
                    BROWSER_APP_MODE_GUI,
                    390,
                    844,
                    3.0,
                    &mut handle,
                )
            },
            FfiStatus::Ok as i32
        );

        assert!(!handle.is_null());

        unsafe { handle.as_mut().expect("non-null BrowserAppHandle") }.load_html_for_testing(
            "https://controls.e2e.invalid/form",
            "<html><body>\
             <p><button aria-pressed=\"false\">Toggle Feature</button></p>\
             <p><a href=\"http://169.254.169.254/latest/meta-data/\">Blocked Metadata Link</a></p>\
             <p><a href=\"javascript:alert(1)\">Blocked Script Link</a></p>\
             </body></html>",
        );

        // 1) Tapping a button toggles `aria-pressed` and reports consumed == true.
        let (bx, by) = find_node_bounds(handle, ViewportNodeRole::Button, "Toggle Feature", false);
        let mut out_ptr: *mut c_char = ptr::null_mut();
        assert_eq!(
            unsafe { browser_app_dispatch_touch_tap(handle, bx, by, 0, &mut out_ptr) },
            FfiStatus::Ok as i32
        );
        let btn_outcome = take_json(out_ptr);
        assert_eq!(btn_outcome["consumed"], true);
        assert_eq!(btn_outcome["emergency_stop_triggered"], false);

        // 2) Tapping SSRF or javascript: links fails closed without changing active tab URL.
        for label in ["Blocked Metadata Link", "Blocked Script Link"] {
            let (lx, ly) = find_node_bounds(handle, ViewportNodeRole::Link, label, false);
            assert_eq!(
                unsafe { browser_app_dispatch_touch_tap(handle, lx, ly, 0, &mut out_ptr) },
                FfiStatus::Ok as i32
            );
            let outcome = take_json(out_ptr);
            assert_eq!(
                outcome["consumed"], false,
                "policy-blocked link '{label}' must fail closed"
            );
        }

        // 3) Active modal safety prompt blocks background button taps fail-closed.
        unsafe { handle.as_mut().expect("non-null BrowserAppHandle") }
            .app
            .ui_mut()
            .open_safety_prompt(SafetyPromptModel::from_handoff_reason(
                HandoffReason::PaymentConfirmation,
            ));
        assert_eq!(
            unsafe { browser_app_dispatch_touch_tap(handle, bx, by, 0, &mut out_ptr) },
            FfiStatus::Ok as i32
        );
        let gated_outcome = take_json(out_ptr);
        assert_ne!(
            gated_outcome["outcome"]["command"]["command"],
            "activate_viewport_node"
        );

        assert_eq!(unsafe { browser_app_destroy(handle) }, FfiStatus::Ok as i32);
    }

    #[test]
    fn desktop_primary_pointer_click_activates_viewport_link_and_secondary_does_not() {
        let mut handle: *mut BrowserAppHandle = ptr::null_mut();
        assert_eq!(
            unsafe {
                browser_app_create(
                    BROWSER_APP_HOST_DESKTOP,
                    BROWSER_APP_MODE_GUI,
                    1280,
                    800,
                    1.0,
                    &mut handle,
                )
            },
            FfiStatus::Ok as i32
        );

        assert!(!handle.is_null());

        unsafe { handle.as_mut().expect("non-null BrowserAppHandle") }.load_html_for_testing(
            "https://desktop.e2e.invalid/index",
            "<html><body>\
             <p><a href=\"about:blank\">Open Blank Target</a></p>\
             </body></html>",
        );

        let (wx, wy) = find_node_bounds(handle, ViewportNodeRole::Link, "Open Blank Target", true);
        let mut out_ptr: *mut c_char = ptr::null_mut();

        // Secondary click must not activate or navigate.
        assert_eq!(
            unsafe {
                browser_app_dispatch_pointer_click(
                    handle,
                    wx,
                    wy,
                    BROWSER_APP_POINTER_SECONDARY,
                    &mut out_ptr,
                )
            },
            FfiStatus::Ok as i32
        );
        assert_eq!(take_json(out_ptr)["consumed"], false);

        // Primary click activates the link inside `web_viewport_rect`.
        assert_eq!(
            unsafe {
                browser_app_dispatch_pointer_click(
                    handle,
                    wx,
                    wy,
                    BROWSER_APP_POINTER_PRIMARY,
                    &mut out_ptr,
                )
            },
            FfiStatus::Ok as i32
        );
        assert_eq!(take_json(out_ptr)["consumed"], true);

        let mut tab_ptr: *mut c_char = ptr::null_mut();
        assert_eq!(
            unsafe { browser_app_active_tab_json(handle, &mut tab_ptr) },
            FfiStatus::Ok as i32
        );
        assert_eq!(take_json(tab_ptr)["active_tab"]["url"], "about:blank");

        assert_eq!(unsafe { browser_app_destroy(handle) }, FfiStatus::Ok as i32);
    }

    #[test]
    fn unhandled_touch_tap_and_pointer_click_do_not_bump_accessibility_revision() {
        // 1) Android touch tap: miss leaves revision unchanged; button hit increments it.
        let mut android_handle: *mut BrowserAppHandle = ptr::null_mut();
        assert_eq!(
            unsafe {
                browser_app_create(
                    BROWSER_APP_HOST_ANDROID,
                    BROWSER_APP_MODE_GUI,
                    390,
                    844,
                    3.0,
                    &mut android_handle,
                )
            },
            FfiStatus::Ok as i32
        );
        assert!(!android_handle.is_null());
        unsafe { android_handle.as_mut().expect("non-null BrowserAppHandle") }
            .load_html_for_testing(
                "https://rev.e2e.invalid/mobile",
                "<html><body>\
                 <p><button aria-pressed=\"false\">Tap Target</button></p>\
                 </body></html>",
            );

        let rev_before_miss =
            unsafe { android_handle.as_ref().expect("non-null") }.accessibility_snapshot_revision;
        let mut out_ptr: *mut c_char = ptr::null_mut();
        // Tap bottom-right empty page background (well below the single button).
        assert_eq!(
            unsafe {
                browser_app_dispatch_touch_tap(android_handle, 380.0, 820.0, 0, &mut out_ptr)
            },
            FfiStatus::Ok as i32
        );
        assert_eq!(take_json(out_ptr)["consumed"], false);
        assert_eq!(
            unsafe { android_handle.as_ref().expect("non-null") }.accessibility_snapshot_revision,
            rev_before_miss,
            "unhandled touch tap must not increment accessibility_snapshot_revision"
        );

        let (bx, by) = find_node_bounds(
            android_handle,
            ViewportNodeRole::Button,
            "Tap Target",
            false,
        );
        assert_eq!(
            unsafe { browser_app_dispatch_touch_tap(android_handle, bx, by, 0, &mut out_ptr) },
            FfiStatus::Ok as i32
        );
        assert_eq!(take_json(out_ptr)["consumed"], true);
        assert_eq!(
            unsafe { android_handle.as_ref().expect("non-null") }.accessibility_snapshot_revision,
            rev_before_miss + 1,
            "handled touch tap must increment accessibility_snapshot_revision"
        );
        assert_eq!(
            unsafe { browser_app_destroy(android_handle) },
            FfiStatus::Ok as i32
        );

        // 2) Desktop pointer click: empty miss & secondary click leave revision unchanged.
        let mut desktop_handle: *mut BrowserAppHandle = ptr::null_mut();
        assert_eq!(
            unsafe {
                browser_app_create(
                    BROWSER_APP_HOST_DESKTOP,
                    BROWSER_APP_MODE_GUI,
                    1280,
                    800,
                    1.0,
                    &mut desktop_handle,
                )
            },
            FfiStatus::Ok as i32
        );
        assert!(!desktop_handle.is_null());
        unsafe { desktop_handle.as_mut().expect("non-null BrowserAppHandle") }
            .load_html_for_testing(
                "https://rev.e2e.invalid/desktop",
                "<html><body>\
                 <p><button aria-pressed=\"false\">Click Target</button></p>\
                 </body></html>",
            );

        let rev_before_click_miss =
            unsafe { desktop_handle.as_ref().expect("non-null") }.accessibility_snapshot_revision;
        let (wx, wy) = find_node_bounds(
            desktop_handle,
            ViewportNodeRole::Button,
            "Click Target",
            true,
        );

        // Secondary click on button is unhandled and must not bump revision.
        assert_eq!(
            unsafe {
                browser_app_dispatch_pointer_click(
                    desktop_handle,
                    wx,
                    wy,
                    BROWSER_APP_POINTER_SECONDARY,
                    &mut out_ptr,
                )
            },
            FfiStatus::Ok as i32
        );
        assert_eq!(take_json(out_ptr)["consumed"], false);
        assert_eq!(
            unsafe { desktop_handle.as_ref().expect("non-null") }.accessibility_snapshot_revision,
            rev_before_click_miss,
            "unhandled secondary click must not increment accessibility_snapshot_revision"
        );

        // Primary click on empty background inside web_viewport_rect must not bump revision.
        assert_eq!(
            unsafe {
                browser_app_dispatch_pointer_click(
                    desktop_handle,
                    1200.0,
                    750.0,
                    BROWSER_APP_POINTER_PRIMARY,
                    &mut out_ptr,
                )
            },
            FfiStatus::Ok as i32
        );
        assert_eq!(take_json(out_ptr)["consumed"], false);
        assert_eq!(
            unsafe { desktop_handle.as_ref().expect("non-null") }.accessibility_snapshot_revision,
            rev_before_click_miss,
            "unhandled primary click on empty background must not increment accessibility_snapshot_revision"
        );

        // Primary click on button is handled and bumps revision.
        assert_eq!(
            unsafe {
                browser_app_dispatch_pointer_click(
                    desktop_handle,
                    wx,
                    wy,
                    BROWSER_APP_POINTER_PRIMARY,
                    &mut out_ptr,
                )
            },
            FfiStatus::Ok as i32
        );
        assert_eq!(take_json(out_ptr)["consumed"], true);
        assert_eq!(
            unsafe { desktop_handle.as_ref().expect("non-null") }.accessibility_snapshot_revision,
            rev_before_click_miss + 1,
            "handled primary click must increment accessibility_snapshot_revision"
        );
        assert_eq!(
            unsafe { browser_app_destroy(desktop_handle) },
            FfiStatus::Ok as i32
        );
    }

    #[test]
    fn ios_missed_tap_inside_web_viewport_rect_does_not_run_second_hit_test_pass() {
        use crate::{BROWSER_APP_HOST_IOS, browser_app_handle_viewport_resize};

        let mut handle: *mut BrowserAppHandle = ptr::null_mut();
        assert_eq!(
            unsafe {
                browser_app_create(
                    BROWSER_APP_HOST_IOS,
                    BROWSER_APP_MODE_GUI,
                    390,
                    844,
                    3.0,
                    &mut handle,
                )
            },
            FfiStatus::Ok as i32
        );
        assert!(!handle.is_null());

        // Apply realistic iOS safe-area insets (status bar / Dynamic Island) so
        // `web_viewport_rect.y > 0`, making window-space and viewport-local Y distinct.
        assert_eq!(
            unsafe { browser_app_handle_viewport_resize(handle, 390, 844, 3.0, 59, 34, 0, 0) },
            FfiStatus::Ok as i32
        );

        let viewport_rect = unsafe { handle.as_ref().expect("non-null") }
            .app
            .layout()
            .web_viewport_rect;
        assert!(
            viewport_rect.y > 0,
            "expected non-zero iOS safe-area offset above web_viewport_rect"
        );

        // Place a tall spacer above a button so the button's viewport-local center `(lx, ly)`
        // falls inside `web_viewport_rect` in window coordinates, while `(lx, ly - viewport_rect.y)`
        // lands on empty spacer background. A buggy second pass using raw `(lx, ly)` would falsely
        // activate the button.
        unsafe { handle.as_mut().expect("non-null BrowserAppHandle") }.load_html_for_testing(
            "https://ios.e2e.invalid/single-pass",
            "<html><body>\
             <div style=\"height: 200px;\"></div>\
             <p><button aria-pressed=\"false\">Lower iOS Button</button></p>\
             </body></html>",
        );

        let (lx, ly) =
            find_node_bounds(handle, ViewportNodeRole::Button, "Lower iOS Button", false);
        let (wx, wy) = find_node_bounds(handle, ViewportNodeRole::Button, "Lower iOS Button", true);
        assert!(
            viewport_rect.contains(lx, ly),
            "test setup requires viewport-local button center ({lx}, {ly}) to lie inside web_viewport_rect ({viewport_rect:?})"
        );
        assert!(
            (wy - ly - viewport_rect.y as f32).abs() < 1.0,
            "window_bounds should be shifted by web_viewport_rect.y"
        );

        let rev_before =
            unsafe { handle.as_ref().expect("non-null") }.accessibility_snapshot_revision;
        let mut out_ptr: *mut c_char = ptr::null_mut();
        // Tap at `(lx, ly)` in window space: inside `web_viewport_rect`, misses the button in
        // viewport-local space `(lx - rect.x, ly - rect.y)`, and must return Unhandled in one pass
        // without falling through to a second hit-test at raw `(lx, ly)`.
        assert_eq!(
            unsafe { browser_app_dispatch_touch_tap(handle, lx, ly, 0, &mut out_ptr) },
            FfiStatus::Ok as i32
        );
        assert_eq!(
            take_json(out_ptr)["consumed"],
            false,
            "missed iOS tap inside web_viewport_rect must return Unhandled without a second pass"
        );
        assert_eq!(
            unsafe { handle.as_ref().expect("non-null") }.accessibility_snapshot_revision,
            rev_before,
            "missed iOS tap must not increment accessibility_snapshot_revision"
        );

        // Tapping the actual window-space button coordinates succeeds in one pass.
        assert_eq!(
            unsafe { browser_app_dispatch_touch_tap(handle, wx, wy, 0, &mut out_ptr) },
            FfiStatus::Ok as i32
        );
        assert_eq!(take_json(out_ptr)["consumed"], true);
        assert_eq!(
            unsafe { handle.as_ref().expect("non-null") }.accessibility_snapshot_revision,
            rev_before + 1
        );

        assert_eq!(unsafe { browser_app_destroy(handle) }, FfiStatus::Ok as i32);
    }

    #[test]
    fn large_dom_hit_test_resolves_nested_interactive_target_without_cloning_graph() {
        let mut handle: *mut BrowserAppHandle = ptr::null_mut();
        assert_eq!(
            unsafe {
                browser_app_create(
                    BROWSER_APP_HOST_ANDROID,
                    BROWSER_APP_MODE_GUI,
                    390,
                    844,
                    3.0,
                    &mut handle,
                )
            },
            FfiStatus::Ok as i32
        );
        assert!(!handle.is_null());

        let mut html = String::from(
            "<html><body>\
             <p><a href=\"about:blank\"><span>Nested Link Target</span></a></p>",
        );
        for i in 0..2000 {
            html.push_str(&format!("<p>Filler paragraph {i}</p>"));
        }
        html.push_str("</body></html>");

        unsafe { handle.as_mut().expect("non-null BrowserAppHandle") }
            .load_html_for_testing("https://large.e2e.invalid/page", &html);

        let (lx, ly) =
            find_node_bounds(handle, ViewportNodeRole::Link, "Nested Link Target", false);
        let handle_ref = unsafe { handle.as_ref().expect("non-null BrowserAppHandle") };
        let target = super::hit_test_viewport_interactive_node(handle_ref, lx, ly)
            .expect("nested link should be hit on large DOM");
        assert_eq!(target.href.as_deref(), Some("about:blank"));

        assert_eq!(unsafe { browser_app_destroy(handle) }, FfiStatus::Ok as i32);
    }

    #[test]
    fn hit_test_resolves_negative_tabindex_and_rejects_disabled_or_invalid() {
        let mut handle: *mut BrowserAppHandle = ptr::null_mut();
        assert_eq!(
            unsafe {
                browser_app_create(
                    BROWSER_APP_HOST_ANDROID,
                    BROWSER_APP_MODE_GUI,
                    390,
                    844,
                    3.0,
                    &mut handle,
                )
            },
            FfiStatus::Ok as i32
        );
        assert!(!handle.is_null());

        let html = "<html><body>\
            <div tabindex=\"-1\">Skip Target</div>\
            <div tabindex=\"-1\" aria-disabled=\"true\">Disabled Target</div>\
            <div tabindex=\"abc\">Invalid Tabindex</div>\
            </body></html>";
        unsafe { handle.as_mut().expect("non-null BrowserAppHandle") }
            .load_html_for_testing("https://tabindex.e2e.invalid/page", html);

        let (tx, ty) = find_node_bounds(handle, ViewportNodeRole::Generic, "Skip Target", false);
        let (dx, dy) =
            find_node_bounds(handle, ViewportNodeRole::Generic, "Disabled Target", false);
        let (ix, iy) =
            find_node_bounds(handle, ViewportNodeRole::Generic, "Invalid Tabindex", false);

        let handle_ref = unsafe { handle.as_ref().expect("non-null BrowserAppHandle") };
        let hit = super::hit_test_viewport_interactive_node(handle_ref, tx, ty)
            .expect("enabled visible tabindex=-1 node must be hit-testable");
        assert_eq!(hit.href, None);

        assert!(
            super::hit_test_viewport_interactive_node(handle_ref, dx, dy).is_none(),
            "disabled tabindex=-1 node must not be hit-testable"
        );
        assert!(
            super::hit_test_viewport_interactive_node(handle_ref, ix, iy).is_none(),
            "non-integer tabindex node must not be hit-testable"
        );

        // Verify backward-compatible JSON deserialization when `programmatically_focusable`
        // is omitted from legacy snapshots, and omission when `false`.
        let legacy_json = r#"{"id":99,"role":"generic","name":"Legacy","focusable":false}"#;
        let parsed: browser_ui::ViewportAccessibilityNode =
            serde_json::from_str(legacy_json).expect("legacy node JSON must deserialize");
        assert!(!parsed.focusable);
        assert!(!parsed.programmatically_focusable);
        let serialized_legacy = serde_json::to_string(&parsed).expect("legacy node must serialize");
        assert!(
            !serialized_legacy.contains("programmatically_focusable"),
            "false programmatically_focusable must be omitted from serialized JSON"
        );

        assert_eq!(unsafe { browser_app_destroy(handle) }, FfiStatus::Ok as i32);
    }
}
