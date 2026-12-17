//! End-to-end **C-ABI / FFI Test Harness** for `browser-app-ffi` (Priority #2).
//!
//! Exercises the real exported `extern "C"` C-ABI entry points end-to-end across Phone (`390x844`),
//! Tablet (`800x1280`), and Desktop (`1280x800`) viewports:
//! - Handle creation (`browser_app_create`) and clean destruction (`browser_app_destroy`)
//! - Cross-viewport geometry & orientation updates (`browser_app_handle_viewport_resize`,
//!   `browser_app_update_viewport_geometry_json`)
//! - Multi-tab (>10 tabs) lifecycle, navigation, back/forward/reload, and active URL/state checks
//! - Touch tap, touch swipe, pointer click, and overlay dismissal at layout-reported coordinates
//! - Human / AI Agent / Headless mode transitions (`browser_app_hot_swap_mode`,
//!   `browser_app_handoff_mode`, `browser_app_handoff_state_json`, `browser_app_emergency_stop`,
//!   `browser_app_submit_preauth_decision`)
//! - Rendered RGBA8 viewport frame export (`browser_app_render_viewport_rgba` +
//!   `browser_app_bytes_free`) and assistive/semantic snapshot export
//!   (`browser_app_accessibility_snapshot_json` + `browser_app_ui_snapshot_json`)
//!
//! All `unsafe` blocks are strictly confined to direct `extern "C"` boundary invocations and
//! matching FFI buffer/string deallocation.

use std::collections::BTreeSet;
use std::ffi::{CStr, CString, c_char};
use std::ptr;
use std::slice;

use browser_app_ffi::{
    BROWSER_APP_HANDOFF_AI_AGENT, BROWSER_APP_HANDOFF_HUMAN, BROWSER_APP_HANDOFF_WAITING_FOR_HUMAN,
    BROWSER_APP_HOST_ANDROID, BROWSER_APP_HOST_DESKTOP, BROWSER_APP_HOST_IOS, BROWSER_APP_MODE_GUI,
    BROWSER_APP_MODE_HEADLESS, BROWSER_APP_ORIENTATION_LANDSCAPE, BROWSER_APP_ORIENTATION_PORTRAIT,
    BROWSER_APP_POINTER_PRIMARY, BROWSER_APP_PREAUTH_DENY, BROWSER_APP_RISK_CRITICAL,
    BROWSER_APP_SWIPE_LEFT, BROWSER_APP_SWIPE_RIGHT, BrowserAppHandle, FfiStatus,
    browser_app_accessibility_snapshot_json, browser_app_active_tab_json, browser_app_bytes_free,
    browser_app_close_tab, browser_app_create, browser_app_destroy, browser_app_dismiss_overlay,
    browser_app_dispatch_pointer_click, browser_app_dispatch_touch_swipe,
    browser_app_dispatch_touch_tap, browser_app_emergency_stop, browser_app_go_back,
    browser_app_go_forward, browser_app_handle_viewport_resize, browser_app_handoff_mode,
    browser_app_handoff_state_json, browser_app_hot_swap_mode, browser_app_navigate_tab,
    browser_app_open_tab, browser_app_reload_active_tab, browser_app_render_viewport_rgba,
    browser_app_scroll_viewport, browser_app_set_viewport_zoom, browser_app_status_summary_json,
    browser_app_string_free, browser_app_submit_omnibox_url, browser_app_submit_preauth_decision,
    browser_app_switch_tab, browser_app_tab_count, browser_app_ui_snapshot_json,
    browser_app_update_viewport_geometry_json,
};
use browser_ui::AccessibilitySnapshot;
use serde_json::Value;

// ---------------------------------------------------------------------------
// Scoped FFI Harness Helpers
// ---------------------------------------------------------------------------

struct FfiAppGuard {
    raw: *mut BrowserAppHandle,
}

impl FfiAppGuard {
    fn create(host: u32, mode: u32, width: u32, height: u32, dpr: f32) -> Self {
        let mut handle: *mut BrowserAppHandle = ptr::null_mut();
        // SAFETY: `out_handle` is a valid, aligned writable pointer to `*mut BrowserAppHandle`.
        let status = unsafe { browser_app_create(host, mode, width, height, dpr, &mut handle) };
        assert_eq!(status, FfiStatus::Ok as i32, "browser_app_create failed");
        assert!(!handle.is_null(), "browser_app_create returned null handle");
        Self { raw: handle }
    }

    fn as_ptr(&self) -> *const BrowserAppHandle {
        self.raw.cast_const()
    }

    fn as_mut_ptr(&mut self) -> *mut BrowserAppHandle {
        self.raw
    }

    fn destroy_explicit(mut self) {
        let ptr = self.raw;
        self.raw = ptr::null_mut();
        // SAFETY: `ptr` was created by `browser_app_create` and is destroyed once here.
        let status = unsafe { browser_app_destroy(ptr) };
        assert_eq!(status, FfiStatus::Ok as i32, "browser_app_destroy failed");
    }
}

impl Drop for FfiAppGuard {
    fn drop(&mut self) {
        if !self.raw.is_null() {
            // SAFETY: `self.raw` is a live handle owned by this guard and not yet destroyed.
            let _ = unsafe { browser_app_destroy(self.raw) };
            self.raw = ptr::null_mut();
        }
    }
}

fn take_ffi_json(ptr: *mut c_char) -> Value {
    assert!(!ptr.is_null(), "FFI returned null JSON pointer");
    // SAFETY: `ptr` is a valid NUL-terminated UTF-8 C string allocated by `browser-app-ffi`.
    let text = unsafe { CStr::from_ptr(ptr) }
        .to_str()
        .expect("FFI JSON string must be valid UTF-8")
        .to_owned();
    // SAFETY: `ptr` was allocated by `browser-app-ffi` and is freed exactly once here.
    let free_status = unsafe { browser_app_string_free(ptr) };
    assert_eq!(free_status, FfiStatus::Ok as i32);
    serde_json::from_str(&text).expect("FFI output must be valid JSON")
}

fn rect_center(rect: &Value) -> (f32, f32) {
    let x = rect["x"].as_f64().expect("rect.x") as f32;
    let y = rect["y"].as_f64().expect("rect.y") as f32;
    let w = rect["width"].as_f64().expect("rect.width") as f32;
    let h = rect["height"].as_f64().expect("rect.height") as f32;
    (x + w * 0.5, y + h * 0.5)
}

fn count_distinct_rgba_colors(rgba: &[u8]) -> usize {
    let mut colors = BTreeSet::new();
    for &px in rgba.as_chunks::<4>().0 {
        colors.insert(px);
    }
    colors.len()
}

fn assert_invalid_domain_nav_status(status: i32, context: &str) {
    #[cfg(not(feature = "net"))]
    assert_eq!(
        status,
        FfiStatus::Ok as i32,
        "{context} should succeed offline"
    );
    #[cfg(feature = "net")]
    assert!(
        status == FfiStatus::Ok as i32 || status == FfiStatus::NavigationFailed as i32,
        "{context} under feature=net should return Ok or NavigationFailed, got {status}"
    );
}

// ---------------------------------------------------------------------------
// 1. Multi-Tab (>10 Tabs) Navigation, Switching & Active State Verification
// ---------------------------------------------------------------------------

#[test]
fn e2e_ffi_more_than_ten_tabs_switch_navigate_and_verify_active_state() {
    let mut app = FfiAppGuard::create(
        BROWSER_APP_HOST_DESKTOP,
        BROWSER_APP_MODE_GUI,
        1280,
        800,
        1.0,
    );

    // Open 11 additional tabs (12 total, exceeding >10 tabs requirement) using RFC 2606 `.invalid`
    // HTTPS URLs so tests remain fast, offline-safe, and deterministic under both
    // `--no-default-features` and `--all-features`.
    let mut opened_tabs: Vec<(u64, String)> = Vec::new();
    for idx in 1..=11usize {
        let url = format!("https://tab-{idx}.e2e-harness.invalid/page/{idx}");
        let c_url = CString::new(url.as_str()).expect("valid C string");
        let mut tab_id: u64 = 0;
        // SAFETY: Valid handle, NUL-terminated UTF-8 URL, and writable `tab_id` pointer.
        let status = unsafe { browser_app_open_tab(app.as_mut_ptr(), c_url.as_ptr(), &mut tab_id) };
        assert_eq!(status, FfiStatus::Ok as i32, "open tab #{idx} failed");
        assert!(tab_id > 0, "tab #{idx} must return non-zero tab_id");
        opened_tabs.push((tab_id, url));
    }

    let mut count: u64 = 0;
    // SAFETY: Valid handle and writable `count` pointer.
    assert_eq!(
        unsafe { browser_app_tab_count(app.as_ptr(), &mut count) },
        FfiStatus::Ok as i32
    );
    assert_eq!(
        count, 12,
        "expected 1 initial tab + 11 opened tabs = 12 tabs"
    );

    // Switch across non-sequential tabs and verify active tab ID, URL, and coalesced UI snapshot.
    for &(tab_id, ref expected_url) in &[
        opened_tabs[0].clone(),
        opened_tabs[5].clone(),
        opened_tabs[10].clone(),
        opened_tabs[2].clone(),
    ] {
        // SAFETY: Valid handle and open `tab_id`.
        assert_eq!(
            unsafe { browser_app_switch_tab(app.as_mut_ptr(), tab_id) },
            FfiStatus::Ok as i32
        );

        let mut active_ptr: *mut c_char = ptr::null_mut();
        // SAFETY: Valid handle and writable output pointer.
        assert_eq!(
            unsafe { browser_app_active_tab_json(app.as_ptr(), &mut active_ptr) },
            FfiStatus::Ok as i32
        );
        let active_meta = take_ffi_json(active_ptr);
        assert_eq!(active_meta["tab_count"], 12);
        assert_eq!(active_meta["active_tab"]["id"], tab_id);
        assert_eq!(active_meta["active_tab"]["url"], expected_url.as_str());

        let mut ui_snap_ptr: *mut c_char = ptr::null_mut();
        // SAFETY: Valid handle and writable output pointer.
        assert_eq!(
            unsafe { browser_app_ui_snapshot_json(app.as_ptr(), 1, 0, 0, &mut ui_snap_ptr) },
            FfiStatus::Ok as i32
        );
        let ui_snap = take_ffi_json(ui_snap_ptr);
        assert_eq!(ui_snap["tab_count"], 12);
        assert_eq!(ui_snap["active_tab"]["id"], tab_id);
        assert_eq!(ui_snap["tabs"].as_array().expect("tabs array").len(), 12);
    }

    // Navigate the active tab via both `browser_app_navigate_tab` and `browser_app_submit_omnibox_url`,
    // then exercise back/forward/reload.
    let active_tab_id = opened_tabs[2].0;
    let nav_url = CString::new("https://navigated.e2e-harness.invalid/step-2").expect("CString");
    // SAFETY: Valid handle, open tab ID, and valid UTF-8 URL.
    assert_eq!(
        unsafe { browser_app_navigate_tab(app.as_mut_ptr(), active_tab_id, nav_url.as_ptr()) },
        FfiStatus::Ok as i32
    );

    let omnibox_url = CString::new("https://omnibox.e2e-harness.invalid/step-3").expect("CString");
    // SAFETY: Valid handle and valid UTF-8 URL.
    let omnibox_status =
        unsafe { browser_app_submit_omnibox_url(app.as_mut_ptr(), omnibox_url.as_ptr()) };
    assert_invalid_domain_nav_status(omnibox_status, "browser_app_submit_omnibox_url");

    // SAFETY: Valid handle.
    let back_status = unsafe { browser_app_go_back(app.as_mut_ptr()) };
    assert_invalid_domain_nav_status(back_status, "browser_app_go_back");
    // SAFETY: Valid handle.
    let fwd_status = unsafe { browser_app_go_forward(app.as_mut_ptr()) };
    assert_invalid_domain_nav_status(fwd_status, "browser_app_go_forward");
    // SAFETY: Valid handle.
    let reload_status = unsafe { browser_app_reload_active_tab(app.as_mut_ptr()) };
    assert_invalid_domain_nav_status(reload_status, "browser_app_reload_active_tab");

    // Close all 11 extra tabs cleanly and verify final count returns to 1.
    for (tab_id, _) in opened_tabs {
        // SAFETY: Valid handle and open `tab_id`.
        assert_eq!(
            unsafe { browser_app_close_tab(app.as_mut_ptr(), tab_id) },
            FfiStatus::Ok as i32
        );
    }
    // SAFETY: Valid handle and writable `count` pointer.
    assert_eq!(
        unsafe { browser_app_tab_count(app.as_ptr(), &mut count) },
        FfiStatus::Ok as i32
    );
    assert_eq!(count, 1);

    app.destroy_explicit();
}

// ---------------------------------------------------------------------------
// 2. Cross-Viewport Geometry, Touch/Tap Coordinates & Pointer Dispatch
// ---------------------------------------------------------------------------

#[test]
fn e2e_ffi_cross_viewport_phone_tablet_desktop_geometry_and_tap_coordinates() {
    let mut app = FfiAppGuard::create(BROWSER_APP_HOST_IOS, BROWSER_APP_MODE_GUI, 390, 844, 3.0);

    // 1) Phone Portrait (390x844)
    let mut geom_ptr: *mut c_char = ptr::null_mut();
    // SAFETY: Valid handle and writable JSON output pointer.
    assert_eq!(
        unsafe {
            browser_app_update_viewport_geometry_json(
                app.as_mut_ptr(),
                390,
                844,
                3.0,
                47,
                0,
                34,
                0,
                BROWSER_APP_ORIENTATION_PORTRAIT,
                &mut geom_ptr,
            )
        },
        FfiStatus::Ok as i32
    );
    let phone = take_ffi_json(geom_ptr);
    assert_eq!(phone["orientation"], "portrait");
    assert_eq!(phone["layout"]["mode"], "phone_compact_single_pane");
    assert_eq!(phone["sidebar_visible"], false);

    // Tap the exact center of the phone tab-drawer toggle button.
    let (tx, ty) = rect_center(&phone["layout"]["tab_drawer_toggle_rect"]);
    let mut outcome_ptr: *mut c_char = ptr::null_mut();
    // SAFETY: Valid handle and writable JSON output pointer.
    assert_eq!(
        unsafe { browser_app_dispatch_touch_tap(app.as_mut_ptr(), tx, ty, 1, &mut outcome_ptr) },
        FfiStatus::Ok as i32
    );
    let tap_open = take_ffi_json(outcome_ptr);
    assert_eq!(tap_open["consumed"], true);
    assert_eq!(tap_open["tab_drawer_open"], true);

    // Dismiss the drawer via overlay dismissal, then verify swipe open/close.
    // SAFETY: Valid handle and writable JSON output pointer.
    assert_eq!(
        unsafe { browser_app_dismiss_overlay(app.as_mut_ptr(), &mut outcome_ptr) },
        FfiStatus::Ok as i32
    );
    let dismissed = take_ffi_json(outcome_ptr);
    assert_eq!(dismissed["consumed"], true);
    assert_eq!(dismissed["tab_drawer_open"], false);

    // SAFETY: Valid handle and writable JSON output pointer.
    assert_eq!(
        unsafe {
            browser_app_dispatch_touch_swipe(
                app.as_mut_ptr(),
                BROWSER_APP_SWIPE_RIGHT,
                100.0,
                &mut outcome_ptr,
            )
        },
        FfiStatus::Ok as i32
    );
    assert_eq!(take_ffi_json(outcome_ptr)["tab_drawer_open"], true);

    // SAFETY: Valid handle and writable JSON output pointer.
    assert_eq!(
        unsafe {
            browser_app_dispatch_touch_swipe(
                app.as_mut_ptr(),
                BROWSER_APP_SWIPE_LEFT,
                100.0,
                &mut outcome_ptr,
            )
        },
        FfiStatus::Ok as i32
    );
    assert_eq!(take_ffi_json(outcome_ptr)["tab_drawer_open"], false);

    // 2) Tablet Portrait (800x1280)
    // SAFETY: Valid handle and writable JSON output pointer.
    assert_eq!(
        unsafe {
            browser_app_update_viewport_geometry_json(
                app.as_mut_ptr(),
                800,
                1280,
                2.0,
                24,
                0,
                20,
                0,
                BROWSER_APP_ORIENTATION_PORTRAIT,
                &mut geom_ptr,
            )
        },
        FfiStatus::Ok as i32
    );
    let tablet = take_ffi_json(geom_ptr);
    assert_eq!(tablet["layout"]["mode"], "tablet_split_view");
    assert_eq!(tablet["sidebar_visible"], true);

    // Tap the tablet address bar center.
    let (tax, tay) = rect_center(&tablet["layout"]["address_bar_rect"]);
    // SAFETY: Valid handle and writable JSON output pointer.
    assert_eq!(
        unsafe { browser_app_dispatch_touch_tap(app.as_mut_ptr(), tax, tay, 2, &mut outcome_ptr) },
        FfiStatus::Ok as i32
    );
    assert_eq!(take_ffi_json(outcome_ptr)["consumed"], true);

    // 3) Desktop Landscape (1280x800) via both resize and geometry endpoints
    // SAFETY: Valid handle.
    assert_eq!(
        unsafe { browser_app_handle_viewport_resize(app.as_mut_ptr(), 1280, 800, 1.0, 0, 0, 0, 0) },
        FfiStatus::Ok as i32
    );
    // SAFETY: Valid handle and writable JSON output pointer.
    assert_eq!(
        unsafe {
            browser_app_update_viewport_geometry_json(
                app.as_mut_ptr(),
                1280,
                800,
                1.0,
                0,
                0,
                0,
                0,
                BROWSER_APP_ORIENTATION_LANDSCAPE,
                &mut geom_ptr,
            )
        },
        FfiStatus::Ok as i32
    );
    let desktop = take_ffi_json(geom_ptr);
    assert_eq!(desktop["orientation"], "landscape");
    assert_eq!(desktop["sidebar_visible"], true);

    // Primary pointer click on desktop address bar center.
    let (dax, day) = rect_center(&desktop["layout"]["address_bar_rect"]);
    // SAFETY: Valid handle and writable JSON output pointer.
    assert_eq!(
        unsafe {
            browser_app_dispatch_pointer_click(
                app.as_mut_ptr(),
                dax,
                day,
                BROWSER_APP_POINTER_PRIMARY,
                &mut outcome_ptr,
            )
        },
        FfiStatus::Ok as i32
    );
    assert_eq!(take_ffi_json(outcome_ptr)["consumed"], true);

    // Out-of-bounds tap coordinates must fail closed with InvalidArgument.
    // SAFETY: Valid handle and writable JSON output pointer.
    assert_eq!(
        unsafe {
            browser_app_dispatch_touch_tap(app.as_mut_ptr(), 5000.0, 5000.0, 1, &mut outcome_ptr)
        },
        FfiStatus::InvalidArgument as i32
    );

    app.destroy_explicit();
}

// ---------------------------------------------------------------------------
// 3. Human / AI Agent / Headless Mode Transitions
// ---------------------------------------------------------------------------

#[test]
fn e2e_ffi_human_ai_agent_and_headless_mode_transitions_preserve_tabs() {
    let mut app = FfiAppGuard::create(
        BROWSER_APP_HOST_ANDROID,
        BROWSER_APP_MODE_HEADLESS,
        412,
        915,
        2.5,
    );

    // Open a tab while in Headless / AI Agent mode.
    let url = CString::new("https://session.e2e-harness.invalid/workspace").expect("CString");
    let mut tab_id: u64 = 0;
    // SAFETY: Valid handle, UTF-8 URL, and writable `tab_id` pointer.
    assert_eq!(
        unsafe { browser_app_open_tab(app.as_mut_ptr(), url.as_ptr(), &mut tab_id) },
        FfiStatus::Ok as i32
    );

    // Verify Headless starts in AI Agent handoff mode.
    let mut handoff_mode: u32 = 99;
    // SAFETY: Valid handle and writable `handoff_mode` pointer.
    assert_eq!(
        unsafe { browser_app_handoff_mode(app.as_ptr(), &mut handoff_mode) },
        FfiStatus::Ok as i32
    );
    assert_eq!(handoff_mode, BROWSER_APP_HANDOFF_AI_AGENT);

    // Hot-swap Headless -> GUI and verify status summary + tab retention.
    // SAFETY: Valid handle and valid execution mode discriminant.
    assert_eq!(
        unsafe { browser_app_hot_swap_mode(app.as_mut_ptr(), BROWSER_APP_MODE_GUI) },
        FfiStatus::Ok as i32
    );
    let mut summary_ptr: *mut c_char = ptr::null_mut();
    // SAFETY: Valid handle and writable output pointer.
    assert_eq!(
        unsafe { browser_app_status_summary_json(app.as_ptr(), &mut summary_ptr) },
        FfiStatus::Ok as i32
    );
    let summary_gui = take_ffi_json(summary_ptr);
    assert_eq!(summary_gui["execution_mode"], "gui");

    // Trigger Emergency Stop -> WaitingForHuman (Zero-Token Sleep: can_emit_agent_updates == false).
    // SAFETY: Valid handle.
    assert_eq!(
        unsafe { browser_app_emergency_stop(app.as_mut_ptr()) },
        FfiStatus::Ok as i32
    );
    // SAFETY: Valid handle and writable `handoff_mode` pointer.
    assert_eq!(
        unsafe { browser_app_handoff_mode(app.as_ptr(), &mut handoff_mode) },
        FfiStatus::Ok as i32
    );
    assert_eq!(handoff_mode, BROWSER_APP_HANDOFF_WAITING_FOR_HUMAN);

    let mut state_ptr: *mut c_char = ptr::null_mut();
    // SAFETY: Valid handle and writable output pointer.
    assert_eq!(
        unsafe { browser_app_handoff_state_json(app.as_ptr(), &mut state_ptr) },
        FfiStatus::Ok as i32
    );
    let waiting_state = take_ffi_json(state_ptr);
    assert_eq!(waiting_state["mode"], "waiting_for_human");
    assert_eq!(waiting_state["emergency_stop_triggered"], true);
    assert_eq!(waiting_state["can_emit_agent_updates"], false);

    // Resolve WaitingForHuman -> Human control via Deny pre-authorization decision.
    let origin = CString::new("https://session.e2e-harness.invalid").expect("CString");
    let action = CString::new("checkout.confirm").expect("CString");
    let rationale = CString::new("Human operator resumed direct control").expect("CString");
    let mut preauth_ptr: *mut c_char = ptr::null_mut();
    // SAFETY: Valid handle, valid NUL-terminated UTF-8 strings, and writable output pointer.
    assert_eq!(
        unsafe {
            browser_app_submit_preauth_decision(
                app.as_mut_ptr(),
                origin.as_ptr(),
                action.as_ptr(),
                BROWSER_APP_PREAUTH_DENY,
                0,
                BROWSER_APP_RISK_CRITICAL,
                rationale.as_ptr(),
                &mut preauth_ptr,
            )
        },
        FfiStatus::Ok as i32
    );
    let deny_json = take_ffi_json(preauth_ptr);
    assert_eq!(deny_json["granted"], false);

    // SAFETY: Valid handle and writable `handoff_mode` pointer.
    assert_eq!(
        unsafe { browser_app_handoff_mode(app.as_ptr(), &mut handoff_mode) },
        FfiStatus::Ok as i32
    );
    assert_eq!(handoff_mode, BROWSER_APP_HANDOFF_HUMAN);

    // Hot-swap GUI -> Headless and verify open tabs are still intact.
    // SAFETY: Valid handle and valid execution mode discriminant.
    assert_eq!(
        unsafe { browser_app_hot_swap_mode(app.as_mut_ptr(), BROWSER_APP_MODE_HEADLESS) },
        FfiStatus::Ok as i32
    );
    // SAFETY: Valid handle and writable output pointer.
    assert_eq!(
        unsafe { browser_app_status_summary_json(app.as_ptr(), &mut summary_ptr) },
        FfiStatus::Ok as i32
    );
    let summary_headless = take_ffi_json(summary_ptr);
    assert_eq!(summary_headless["execution_mode"], "headless");

    let mut count: u64 = 0;
    // SAFETY: Valid handle and writable `count` pointer.
    assert_eq!(
        unsafe { browser_app_tab_count(app.as_ptr(), &mut count) },
        FfiStatus::Ok as i32
    );
    assert_eq!(
        count, 2,
        "tabs must survive Headless <-> GUI <-> Human handoff transitions"
    );

    app.destroy_explicit();
}

// ---------------------------------------------------------------------------
// 4. Rendered RGBA Frame Export + Assistive / Semantic Snapshot Export
// ---------------------------------------------------------------------------

#[test]
fn e2e_ffi_exports_rgba_frame_and_assistive_semantic_snapshot_across_viewports() {
    let mut app = FfiAppGuard::create(
        BROWSER_APP_HOST_DESKTOP,
        BROWSER_APP_MODE_GUI,
        1280,
        800,
        1.0,
    );

    // Navigate the active tab so the web engine has a rendered document (offline/mock or
    // structured `about:error` page under `feature = "net"`) rather than an empty initial tab.
    let render_url = CString::new("https://render.e2e-harness.invalid/article").expect("CString");
    // SAFETY: Valid handle and valid NUL-terminated UTF-8 URL.
    let nav_status =
        unsafe { browser_app_submit_omnibox_url(app.as_mut_ptr(), render_url.as_ptr()) };
    assert_invalid_domain_nav_status(nav_status, "browser_app_submit_omnibox_url");

    // Exercise zoom and scroll FFI entry points prior to rasterization.
    let mut applied_zoom: f32 = 0.0;
    // SAFETY: Valid handle and writable `applied_zoom` pointer.
    assert_eq!(
        unsafe { browser_app_set_viewport_zoom(app.as_mut_ptr(), 1.25, &mut applied_zoom) },
        FfiStatus::Ok as i32
    );
    assert!((applied_zoom - 1.25).abs() < 0.01);

    let mut scroll_x: f32 = -1.0;
    let mut scroll_y: f32 = -1.0;
    // SAFETY: Valid handle and writable scroll output pointers.
    assert_eq!(
        unsafe {
            browser_app_scroll_viewport(app.as_mut_ptr(), 0.0, 40.0, &mut scroll_x, &mut scroll_y)
        },
        FfiStatus::Ok as i32
    );
    assert!(scroll_x >= 0.0 && scroll_y >= 0.0);

    // Export RGBA frames across Phone, Tablet, and Desktop dimensions and free every buffer cleanly.
    for (width, height) in [(390u32, 844u32), (800, 1280), (1280, 800)] {
        let mut rgba_ptr: *mut u8 = ptr::null_mut();
        let mut rgba_len: usize = 0;
        let mut out_w: u32 = 0;
        let mut out_h: u32 = 0;

        // SAFETY: Valid handle and four writable output pointers.
        let status = unsafe {
            browser_app_render_viewport_rgba(
                app.as_mut_ptr(),
                width,
                height,
                &mut rgba_ptr,
                &mut rgba_len,
                &mut out_w,
                &mut out_h,
            )
        };
        assert_eq!(status, FfiStatus::Ok as i32);
        assert!(
            !rgba_ptr.is_null(),
            "rendered RGBA pointer must be non-null"
        );
        assert_eq!(out_w, width);
        assert_eq!(out_h, height);
        assert_eq!(
            rgba_len,
            (width as usize) * (height as usize) * 4,
            "RGBA length must equal 4 * width * height"
        );

        // SAFETY: `rgba_ptr` is valid for `rgba_len` bytes until freed by `browser_app_bytes_free`.
        let rgba_slice = unsafe { slice::from_raw_parts(rgba_ptr, rgba_len) };
        let distinct_colors = count_distinct_rgba_colors(rgba_slice);
        assert!(
            distinct_colors >= 2,
            "FFI rendered RGBA frame ({width}x{height}) should be non-blank with >=2 distinct colors, got {distinct_colors}"
        );

        // SAFETY: `rgba_ptr` and `rgba_len` were returned by `browser_app_render_viewport_rgba`.
        let free_status = unsafe { browser_app_bytes_free(rgba_ptr, rgba_len) };
        assert_eq!(free_status, FfiStatus::Ok as i32);
    }

    // Export standalone assistive/semantic snapshot + coalesced UI snapshot with a11y included.
    let mut a11y_ptr: *mut c_char = ptr::null_mut();
    // SAFETY: Valid handle and writable output pointer.
    assert_eq!(
        unsafe { browser_app_accessibility_snapshot_json(app.as_ptr(), &mut a11y_ptr) },
        FfiStatus::Ok as i32
    );
    let a11y_json = take_ffi_json(a11y_ptr);
    let parsed_a11y: AccessibilitySnapshot = serde_json::from_value(a11y_json)
        .expect("assistive snapshot JSON must deserialize to AccessibilitySnapshot");
    assert!(
        !parsed_a11y.tab_tree.nodes.is_empty(),
        "assistive snapshot must expose open tabs for screen readers"
    );
    let subtree = parsed_a11y
        .viewport_subtree
        .as_ref()
        .expect("assistive snapshot must include mounted viewport semantic subtree");
    assert!(
        !subtree.nodes.is_empty(),
        "mounted viewport semantic subtree must contain semantic nodes"
    );

    let mut ui_snap_ptr: *mut c_char = ptr::null_mut();
    // SAFETY: Valid handle and writable output pointer.
    assert_eq!(
        unsafe { browser_app_ui_snapshot_json(app.as_ptr(), 1, 1, 0, &mut ui_snap_ptr) },
        FfiStatus::Ok as i32
    );
    let ui_snap = take_ffi_json(ui_snap_ptr);
    assert_eq!(ui_snap["a11y_unchanged"], false);
    assert!(
        ui_snap["accessibility"].is_object(),
        "coalesced UI snapshot must embed accessibility payload when include_a11y != 0"
    );

    app.destroy_explicit();
}

// ---------------------------------------------------------------------------
// 5. Priority #3 Real-Device Bug Reproducer (Encoded as #[ignore])
// ---------------------------------------------------------------------------

#[test]
#[ignore = "Priority #3 bug: tapping a web-content hyperlink inside the viewport via browser_app_dispatch_touch_tap does not yet hit-test and navigate the active tab"]
fn priority3_ffi_viewport_content_touch_tap_navigates_clicked_link() {
    let mut app = FfiAppGuard::create(
        BROWSER_APP_HOST_ANDROID,
        BROWSER_APP_MODE_GUI,
        390,
        844,
        3.0,
    );

    let mut geom_ptr: *mut c_char = ptr::null_mut();
    // SAFETY: Valid handle and writable output pointer.
    assert_eq!(
        unsafe {
            browser_app_update_viewport_geometry_json(
                app.as_mut_ptr(),
                390,
                844,
                3.0,
                24,
                0,
                24,
                0,
                BROWSER_APP_ORIENTATION_PORTRAIT,
                &mut geom_ptr,
            )
        },
        FfiStatus::Ok as i32
    );
    let geom = take_ffi_json(geom_ptr);
    let (vx, vy) = rect_center(&geom["layout"]["viewport_rect"]);

    let mut outcome_ptr: *mut c_char = ptr::null_mut();
    // SAFETY: Valid handle and writable output pointer.
    assert_eq!(
        unsafe { browser_app_dispatch_touch_tap(app.as_mut_ptr(), vx, vy, 1, &mut outcome_ptr) },
        FfiStatus::Ok as i32
    );
    let outcome = take_ffi_json(outcome_ptr);
    assert_eq!(
        outcome["consumed"], true,
        "tapping an interactive web-viewport element should be consumed and trigger web-engine hit-test navigation"
    );

    app.destroy_explicit();
}
