//! Viewport content hit-testing, relative hyperlink resolution, and mobile/desktop point
//! activation routing for `browser-app-ffi`.
//!
//! Delegates scroll- and zoom-aware `SemanticGraph` hit-testing and fail-closed relative `href`
//! resolution to [`browser_app::viewport_hit_test`] so desktop and FFI share one authoritative
//! implementation without drift, while preserving mobile phantom-chrome isolation.

#[cfg(test)]
use browser_app::viewport_hit_test::resolve_href_against_base as shared_resolve_href_against_base;
use browser_app::viewport_hit_test::{
    has_active_blocking_overlay, hit_test_viewport_interactive_node as shared_hit_test,
    resolve_href_against_base,
};
use browser_app::{AppHostTarget, WebEngineBackend};
use browser_core::CoreError;
use browser_ui::{ChromeFocusTarget, InputEvent, InputOutcome, UiCommand};

use crate::types::BrowserAppHandle;

#[cfg(test)]
fn hit_test_viewport_interactive_node(
    handle_ref: &BrowserAppHandle,
    x_dp: f32,
    y_dp: f32,
) -> Option<browser_app::viewport_hit_test::ViewportHitTarget> {
    shared_hit_test(&handle_ref.app, x_dp, y_dp)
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
    if has_active_blocking_overlay(&handle_ref.app) {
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
/// activates the matched link, editable control, or interactive button/checkbox.
fn activate_web_viewport_point(
    handle_ref: &mut BrowserAppHandle,
    local_x: f32,
    local_y: f32,
) -> InputOutcome {
    let Some(target) = shared_hit_test(&handle_ref.app, local_x, local_y) else {
        if matches!(
            handle_ref.app.ui().focus_state().active_target,
            ChromeFocusTarget::ViewportNode(_)
        ) {
            handle_ref
                .app
                .ui_mut()
                .set_focus(ChromeFocusTarget::WebViewport);
        }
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

    handle_ref
        .app
        .ui_mut()
        .set_focus(ChromeFocusTarget::ViewportNode(target.node_id));

    if target.is_editable {
        handle_ref.app.sync_viewport_accessibility();
        return InputOutcome::Command(UiCommand::ActivateViewportNode {
            node_id: target.node_id,
        });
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

#[cfg(test)]
fn resolve_href_against_base_for_test(base_url: &str, raw_href: &str) -> Option<String> {
    shared_resolve_href_against_base(base_url, raw_href)
}

#[cfg(test)]
mod tests {
    use std::ffi::{CStr, c_char};
    use std::ptr;

    use browser_core::HandoffReason;
    use browser_ui::{AccessibilitySnapshot, SafetyPromptModel, ViewportNodeRole};

    use super::resolve_href_against_base_for_test as resolve_href_against_base;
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
