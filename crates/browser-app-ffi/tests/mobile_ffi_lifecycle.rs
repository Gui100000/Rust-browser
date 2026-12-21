//! Exhaustive integration tests for the expanded mobile C-ABI bridge in `browser-app-ffi`.
//!
//! Verifies fail-closed null pointer, invalid UTF-8, invalid handle/tab, NaN/Inf/negative/out-of-bounds
//! geometry, and full Android/iOS round-trip lifecycles across navigation, responsive viewport &
//! orientation geometry, touch/pointer/overlay dispatch, handoff & emergency stop, granular human
//! pre-authorization decisions, and TalkBack/VoiceOver accessibility snapshots.

use std::ffi::{CStr, CString, c_char};
use std::ptr;

use browser_app_ffi::{
    BROWSER_APP_COLOR_SCHEME_DARK, BROWSER_APP_COLOR_SCHEME_LIGHT,
    BROWSER_APP_COLOR_SCHEME_NO_PREFERENCE, BROWSER_APP_CONTRAST_LESS, BROWSER_APP_CONTRAST_MORE,
    BROWSER_APP_CONTRAST_NO_PREFERENCE, BROWSER_APP_HANDOFF_AI_AGENT, BROWSER_APP_HANDOFF_HUMAN,
    BROWSER_APP_HANDOFF_WAITING_FOR_HUMAN, BROWSER_APP_HOST_ANDROID, BROWSER_APP_HOST_DESKTOP,
    BROWSER_APP_HOST_IOS, BROWSER_APP_MODE_GUI, BROWSER_APP_MODE_HEADLESS,
    BROWSER_APP_ORIENTATION_LANDSCAPE, BROWSER_APP_ORIENTATION_PORTRAIT,
    BROWSER_APP_POINTER_PRIMARY, BROWSER_APP_POINTER_SECONDARY,
    BROWSER_APP_PREAUTH_ALLOW_FOR_SESSION, BROWSER_APP_PREAUTH_ALLOW_ONCE,
    BROWSER_APP_PREAUTH_ALLOW_PERMANENTLY, BROWSER_APP_PREAUTH_ALLOW_TIMES,
    BROWSER_APP_PREAUTH_DENY, BROWSER_APP_REDUCED_MOTION_NO_PREFERENCE,
    BROWSER_APP_REDUCED_MOTION_REDUCE, BROWSER_APP_RISK_CRITICAL, BROWSER_APP_RISK_HIGH,
    BROWSER_APP_RISK_LOW, BROWSER_APP_RISK_MEDIUM, BROWSER_APP_SWIPE_LEFT, BROWSER_APP_SWIPE_RIGHT,
    BrowserAppHandle, FfiStatus, browser_app_accessibility_snapshot_json,
    browser_app_active_tab_json, browser_app_close_tab, browser_app_create, browser_app_destroy,
    browser_app_dismiss_overlay, browser_app_dispatch_pointer_click,
    browser_app_dispatch_touch_swipe, browser_app_dispatch_touch_tap, browser_app_emergency_stop,
    browser_app_go_back, browser_app_go_forward, browser_app_handoff_mode,
    browser_app_handoff_state_json, browser_app_hot_swap_mode, browser_app_navigate_tab,
    browser_app_open_tab, browser_app_reload_active_tab, browser_app_set_media_preferences,
    browser_app_string_free, browser_app_submit_omnibox_url, browser_app_submit_preauth_decision,
    browser_app_switch_tab, browser_app_tab_count, browser_app_update_viewport_geometry_json,
};
use browser_ui::AccessibilitySnapshot;
use serde_json::Value;

fn take_json(ptr: *mut c_char) -> Value {
    assert!(!ptr.is_null(), "expected non-null JSON C string pointer");
    let text = unsafe { CStr::from_ptr(ptr) }
        .to_str()
        .expect("FFI JSON string must be valid UTF-8")
        .to_owned();
    assert_eq!(
        unsafe { browser_app_string_free(ptr) },
        FfiStatus::Ok as i32
    );
    serde_json::from_str(&text).expect("FFI output must be valid JSON")
}

fn create_mobile_handle(
    host: u32,
    mode: u32,
    width: u32,
    height: u32,
    dpr: f32,
) -> *mut BrowserAppHandle {
    let mut handle: *mut BrowserAppHandle = ptr::null_mut();
    let status = unsafe { browser_app_create(host, mode, width, height, dpr, &mut handle) };
    assert_eq!(status, FfiStatus::Ok as i32);
    assert!(!handle.is_null());
    handle
}

#[test]
fn null_pointer_and_invalid_utf8_and_invalid_argument_guards() {
    let valid_url = CString::new("https://www.rust-lang.org").expect("valid C string");
    let valid_origin = CString::new("https://api.example.com").expect("valid C string");
    let valid_action = CString::new("form.submit").expect("valid C string");
    let valid_rationale = CString::new("Approved by operator").expect("valid C string");
    let bad_utf8: [u8; 3] = [0xFF, 0xFE, 0x00];
    let bad_utf8_ptr = bad_utf8.as_ptr().cast::<c_char>();

    // Null handle guards across all new functions.
    let mut json_ptr: *mut c_char = ptr::null_mut();
    let mut count: u64 = 99;
    let mut mode: u32 = 99;

    assert_eq!(
        unsafe { browser_app_navigate_tab(ptr::null_mut(), 1, valid_url.as_ptr()) },
        FfiStatus::NullPointer as i32
    );
    assert_eq!(
        unsafe { browser_app_switch_tab(ptr::null_mut(), 1) },
        FfiStatus::NullPointer as i32
    );
    assert_eq!(
        unsafe { browser_app_tab_count(ptr::null(), &mut count) },
        FfiStatus::NullPointer as i32
    );
    assert_eq!(count, 0);
    assert_eq!(
        unsafe { browser_app_tab_count(ptr::null(), ptr::null_mut()) },
        FfiStatus::NullPointer as i32
    );
    assert_eq!(
        unsafe { browser_app_active_tab_json(ptr::null(), &mut json_ptr) },
        FfiStatus::NullPointer as i32
    );
    assert!(json_ptr.is_null());
    assert_eq!(
        unsafe {
            browser_app_update_viewport_geometry_json(
                ptr::null_mut(),
                390,
                844,
                3.0,
                47,
                0,
                34,
                0,
                BROWSER_APP_ORIENTATION_PORTRAIT,
                &mut json_ptr,
            )
        },
        FfiStatus::NullPointer as i32
    );
    assert_eq!(
        unsafe { browser_app_dispatch_touch_tap(ptr::null_mut(), 10.0, 10.0, 1, &mut json_ptr) },
        FfiStatus::NullPointer as i32
    );
    assert_eq!(
        unsafe {
            browser_app_dispatch_touch_swipe(
                ptr::null_mut(),
                BROWSER_APP_SWIPE_RIGHT,
                80.0,
                &mut json_ptr,
            )
        },
        FfiStatus::NullPointer as i32
    );
    assert_eq!(
        unsafe {
            browser_app_dispatch_pointer_click(
                ptr::null_mut(),
                10.0,
                10.0,
                BROWSER_APP_POINTER_PRIMARY,
                &mut json_ptr,
            )
        },
        FfiStatus::NullPointer as i32
    );
    assert_eq!(
        unsafe { browser_app_dismiss_overlay(ptr::null_mut(), &mut json_ptr) },
        FfiStatus::NullPointer as i32
    );
    assert_eq!(
        unsafe { browser_app_handoff_mode(ptr::null(), &mut mode) },
        FfiStatus::NullPointer as i32
    );
    assert_eq!(mode, 0);
    assert_eq!(
        unsafe { browser_app_handoff_state_json(ptr::null(), &mut json_ptr) },
        FfiStatus::NullPointer as i32
    );
    assert_eq!(
        unsafe { browser_app_emergency_stop(ptr::null_mut()) },
        FfiStatus::NullPointer as i32
    );
    assert_eq!(
        unsafe {
            browser_app_submit_preauth_decision(
                ptr::null_mut(),
                valid_origin.as_ptr(),
                valid_action.as_ptr(),
                BROWSER_APP_PREAUTH_ALLOW_ONCE,
                0,
                BROWSER_APP_RISK_MEDIUM,
                valid_rationale.as_ptr(),
                &mut json_ptr,
            )
        },
        FfiStatus::NullPointer as i32
    );
    assert_eq!(
        unsafe { browser_app_accessibility_snapshot_json(ptr::null(), &mut json_ptr) },
        FfiStatus::NullPointer as i32
    );

    // Valid handle: verify null out-pointers, invalid UTF-8, NaN/Inf/negative geometry, and invalid discriminants.
    let handle = create_mobile_handle(BROWSER_APP_HOST_IOS, BROWSER_APP_MODE_GUI, 390, 844, 3.0);

    assert_eq!(
        unsafe { browser_app_navigate_tab(handle, 1, ptr::null()) },
        FfiStatus::NullPointer as i32
    );
    assert_eq!(
        unsafe { browser_app_navigate_tab(handle, 1, bad_utf8_ptr) },
        FfiStatus::InvalidUtf8 as i32
    );
    assert_eq!(
        unsafe { browser_app_navigate_tab(handle, 999_999, valid_url.as_ptr()) },
        FfiStatus::TabNotFound as i32
    );
    assert_eq!(
        unsafe { browser_app_switch_tab(handle, 999_999) },
        FfiStatus::TabNotFound as i32
    );

    // Invalid viewport geometry: zero width/height, NaN/Inf/negative DPR, unknown orientation, null out-pointer.
    assert_eq!(
        unsafe {
            browser_app_update_viewport_geometry_json(
                handle,
                390,
                844,
                3.0,
                0,
                0,
                0,
                0,
                BROWSER_APP_ORIENTATION_PORTRAIT,
                ptr::null_mut(),
            )
        },
        FfiStatus::NullPointer as i32
    );
    for (w, h, dpr, orient) in [
        (0, 844, 3.0, BROWSER_APP_ORIENTATION_PORTRAIT),
        (390, 0, 3.0, BROWSER_APP_ORIENTATION_PORTRAIT),
        (390, 844, 0.0, BROWSER_APP_ORIENTATION_PORTRAIT),
        (390, 844, -2.0, BROWSER_APP_ORIENTATION_PORTRAIT),
        (390, 844, f32::NAN, BROWSER_APP_ORIENTATION_PORTRAIT),
        (390, 844, f32::INFINITY, BROWSER_APP_ORIENTATION_PORTRAIT),
        (
            390,
            844,
            f32::NEG_INFINITY,
            BROWSER_APP_ORIENTATION_PORTRAIT,
        ),
        (390, 844, 3.0, 99),
    ] {
        assert_eq!(
            unsafe {
                browser_app_update_viewport_geometry_json(
                    handle,
                    w,
                    h,
                    dpr,
                    0,
                    0,
                    0,
                    0,
                    orient,
                    &mut json_ptr,
                )
            },
            FfiStatus::InvalidArgument as i32
        );
        assert!(json_ptr.is_null());
    }

    // Invalid touch tap / pointer click coordinates: NaN, Inf, negative, out-of-viewport bounds.
    for (x, y) in [
        (f32::NAN, 10.0),
        (10.0, f32::NAN),
        (f32::INFINITY, 10.0),
        (10.0, f32::NEG_INFINITY),
        (-1.0, 10.0),
        (10.0, -0.5),
        (391.0, 10.0),
        (10.0, 845.0),
    ] {
        assert_eq!(
            unsafe { browser_app_dispatch_touch_tap(handle, x, y, 0, &mut json_ptr) },
            FfiStatus::InvalidArgument as i32
        );
        assert!(json_ptr.is_null());
        assert_eq!(
            unsafe {
                browser_app_dispatch_pointer_click(
                    handle,
                    x,
                    y,
                    BROWSER_APP_POINTER_PRIMARY,
                    &mut json_ptr,
                )
            },
            FfiStatus::InvalidArgument as i32
        );
        assert!(json_ptr.is_null());
    }

    // Invalid pointer button & swipe direction / distance.
    assert_eq!(
        unsafe { browser_app_dispatch_pointer_click(handle, 10.0, 10.0, 42, &mut json_ptr) },
        FfiStatus::InvalidArgument as i32
    );
    assert_eq!(
        unsafe { browser_app_dispatch_touch_swipe(handle, 99, 64.0, &mut json_ptr) },
        FfiStatus::InvalidArgument as i32
    );
    for bad_dist in [f32::NAN, f32::INFINITY, f32::NEG_INFINITY, -10.0] {
        assert_eq!(
            unsafe {
                browser_app_dispatch_touch_swipe(
                    handle,
                    BROWSER_APP_SWIPE_LEFT,
                    bad_dist,
                    &mut json_ptr,
                )
            },
            FfiStatus::InvalidArgument as i32
        );
    }

    // Invalid pre-authorization UTF-8, null strings, discriminants, and zero AllowTimes count.
    assert_eq!(
        unsafe {
            browser_app_submit_preauth_decision(
                handle,
                bad_utf8_ptr,
                valid_action.as_ptr(),
                BROWSER_APP_PREAUTH_ALLOW_ONCE,
                0,
                BROWSER_APP_RISK_LOW,
                valid_rationale.as_ptr(),
                &mut json_ptr,
            )
        },
        FfiStatus::InvalidUtf8 as i32
    );
    assert_eq!(
        unsafe {
            browser_app_submit_preauth_decision(
                handle,
                valid_origin.as_ptr(),
                bad_utf8_ptr,
                BROWSER_APP_PREAUTH_ALLOW_ONCE,
                0,
                BROWSER_APP_RISK_LOW,
                valid_rationale.as_ptr(),
                &mut json_ptr,
            )
        },
        FfiStatus::InvalidUtf8 as i32
    );
    assert_eq!(
        unsafe {
            browser_app_submit_preauth_decision(
                handle,
                valid_origin.as_ptr(),
                valid_action.as_ptr(),
                BROWSER_APP_PREAUTH_ALLOW_ONCE,
                0,
                BROWSER_APP_RISK_LOW,
                bad_utf8_ptr,
                &mut json_ptr,
            )
        },
        FfiStatus::InvalidUtf8 as i32
    );
    assert_eq!(
        unsafe {
            browser_app_submit_preauth_decision(
                handle,
                valid_origin.as_ptr(),
                valid_action.as_ptr(),
                BROWSER_APP_PREAUTH_ALLOW_TIMES,
                0,
                BROWSER_APP_RISK_MEDIUM,
                valid_rationale.as_ptr(),
                &mut json_ptr,
            )
        },
        FfiStatus::InvalidArgument as i32
    );
    assert_eq!(
        unsafe {
            browser_app_submit_preauth_decision(
                handle,
                valid_origin.as_ptr(),
                valid_action.as_ptr(),
                99,
                0,
                BROWSER_APP_RISK_MEDIUM,
                valid_rationale.as_ptr(),
                &mut json_ptr,
            )
        },
        FfiStatus::InvalidArgument as i32
    );
    assert_eq!(
        unsafe {
            browser_app_submit_preauth_decision(
                handle,
                valid_origin.as_ptr(),
                valid_action.as_ptr(),
                BROWSER_APP_PREAUTH_ALLOW_ONCE,
                0,
                99,
                valid_rationale.as_ptr(),
                &mut json_ptr,
            )
        },
        FfiStatus::InvalidArgument as i32
    );

    assert_eq!(unsafe { browser_app_destroy(handle) }, FfiStatus::Ok as i32);
}

#[test]
fn interactive_navigation_switching_closing_and_tab_metadata_roundtrip() {
    let handle = create_mobile_handle(
        BROWSER_APP_HOST_ANDROID,
        BROWSER_APP_MODE_GUI,
        412,
        915,
        2.75,
    );

    let mut count = 0u64;
    assert_eq!(
        unsafe { browser_app_tab_count(handle, &mut count) },
        FfiStatus::Ok as i32
    );
    assert_eq!(count, 1);

    // Open second tab and verify tab count & active tab metadata.
    let docs_url = CString::new("https://docs.rs").expect("valid C string");
    let mut tab2 = 0u64;
    assert_eq!(
        unsafe { browser_app_open_tab(handle, docs_url.as_ptr(), &mut tab2) },
        FfiStatus::Ok as i32
    );
    assert!(tab2 > 1);
    assert_eq!(
        unsafe { browser_app_tab_count(handle, &mut count) },
        FfiStatus::Ok as i32
    );
    assert_eq!(count, 2);

    // Navigate tab 2 to a new public HTTPS URL.
    let crates_url = CString::new("https://crates.io").expect("valid C string");
    assert_eq!(
        unsafe { browser_app_navigate_tab(handle, tab2, crates_url.as_ptr()) },
        FfiStatus::Ok as i32
    );

    // SSRF navigation attempt must be blocked without mutating tab 2's URL.
    let ssrf_url =
        CString::new("http://169.254.169.254/latest/meta-data/").expect("valid C string");
    assert_eq!(
        unsafe { browser_app_navigate_tab(handle, tab2, ssrf_url.as_ptr()) },
        FfiStatus::NavigationBlocked as i32
    );

    let mut tab_json_ptr: *mut c_char = ptr::null_mut();
    assert_eq!(
        unsafe { browser_app_active_tab_json(handle, &mut tab_json_ptr) },
        FfiStatus::Ok as i32
    );
    let tab_meta = take_json(tab_json_ptr);
    assert_eq!(tab_meta["tab_count"], 2);
    assert_eq!(tab_meta["active_tab"]["id"], tab2);
    let committed_crates_url = tab_meta["active_tab"]["url"]
        .as_str()
        .expect("active tab url must be a string")
        .to_owned();
    assert!(
        matches!(
            committed_crates_url.as_str(),
            "https://crates.io" | "https://crates.io/"
        ),
        "expected committed crates.io URL, got {committed_crates_url}"
    );
    assert_eq!(tab_meta["tabs"].as_array().expect("tabs array").len(), 2);

    // Switch back to initial tab (tab 1), then switch back to navigated tab 2 to verify
    // the navigated URL (and title fallback) is retained rather than reverting to `https://docs.rs`.
    assert_eq!(
        unsafe { browser_app_switch_tab(handle, 1) },
        FfiStatus::Ok as i32
    );
    assert_eq!(
        unsafe { browser_app_active_tab_json(handle, &mut tab_json_ptr) },
        FfiStatus::Ok as i32
    );
    let switched_meta = take_json(tab_json_ptr);
    assert_eq!(switched_meta["active_tab"]["id"], 1);

    assert_eq!(
        unsafe { browser_app_switch_tab(handle, tab2) },
        FfiStatus::Ok as i32
    );
    assert_eq!(
        unsafe { browser_app_active_tab_json(handle, &mut tab_json_ptr) },
        FfiStatus::Ok as i32
    );
    let roundtrip_meta = take_json(tab_json_ptr);
    assert_eq!(roundtrip_meta["active_tab"]["id"], tab2);
    assert_eq!(roundtrip_meta["active_tab"]["url"], committed_crates_url);
    assert_eq!(roundtrip_meta["active_tab"]["title"], committed_crates_url);

    let mut snap_ptr: *mut c_char = ptr::null_mut();
    assert_eq!(
        unsafe { browser_app_accessibility_snapshot_json(handle, &mut snap_ptr) },
        FfiStatus::Ok as i32
    );
    let roundtrip_snap = take_json(snap_ptr);
    let roundtrip_viewport_url = roundtrip_snap["viewport_subtree"]["url"]
        .as_str()
        .expect("viewport_subtree url must be a string");
    assert!(
        matches!(
            roundtrip_viewport_url,
            "https://crates.io" | "https://crates.io/"
        ),
        "round-trip tab switch must keep rendered viewport at the navigated URL, got {roundtrip_viewport_url}"
    );

    assert_eq!(
        unsafe { browser_app_close_tab(handle, tab2) },
        FfiStatus::Ok as i32
    );
    assert_eq!(
        unsafe { browser_app_tab_count(handle, &mut count) },
        FfiStatus::Ok as i32
    );
    assert_eq!(count, 1);

    assert_eq!(unsafe { browser_app_destroy(handle) }, FfiStatus::Ok as i32);
}

#[test]
fn viewport_orientation_geometry_and_touch_overlay_dispatch_roundtrip() {
    let handle = create_mobile_handle(BROWSER_APP_HOST_IOS, BROWSER_APP_MODE_GUI, 390, 844, 3.0);

    // Portrait phone geometry with notch/home-indicator safe-area insets.
    let mut geom_ptr: *mut c_char = ptr::null_mut();
    assert_eq!(
        unsafe {
            browser_app_update_viewport_geometry_json(
                handle,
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
    let portrait = take_json(geom_ptr);
    assert_eq!(portrait["orientation"], "portrait");
    assert_eq!(portrait["layout"]["mode"], "phone_compact_single_pane");
    assert_eq!(portrait["sidebar_visible"], false);
    assert_eq!(portrait["tab_drawer_open"], false);
    assert!(portrait["touch_target_min_px"].as_u64().unwrap() >= 44);

    // Tap the tab drawer toggle button in bottom chrome to open the phone slide-over tab drawer.
    let toggle = &portrait["layout"]["tab_drawer_toggle_rect"];
    let tx = toggle["x"].as_f64().unwrap() as f32 + toggle["width"].as_f64().unwrap() as f32 / 2.0;
    let ty = toggle["y"].as_f64().unwrap() as f32 + toggle["height"].as_f64().unwrap() as f32 / 2.0;
    let mut outcome_ptr: *mut c_char = ptr::null_mut();
    assert_eq!(
        unsafe { browser_app_dispatch_touch_tap(handle, tx, ty, 1, &mut outcome_ptr) },
        FfiStatus::Ok as i32
    );
    let tap_open = take_json(outcome_ptr);
    assert_eq!(tap_open["consumed"], true);
    assert_eq!(tap_open["tab_drawer_open"], true);

    // Dismiss the open phone tab drawer via overlay backdrop dismissal.
    assert_eq!(
        unsafe { browser_app_dismiss_overlay(handle, &mut outcome_ptr) },
        FfiStatus::Ok as i32
    );
    let dismissed = take_json(outcome_ptr);
    assert_eq!(dismissed["consumed"], true);
    assert_eq!(dismissed["dismissed_target"], "tab_drawer");
    assert_eq!(dismissed["tab_drawer_open"], false);

    // Touch swipe right opens the phone tab drawer; swipe left closes it.
    assert_eq!(
        unsafe {
            browser_app_dispatch_touch_swipe(
                handle,
                BROWSER_APP_SWIPE_RIGHT,
                96.0,
                &mut outcome_ptr,
            )
        },
        FfiStatus::Ok as i32
    );
    let swipe_open = take_json(outcome_ptr);
    assert_eq!(swipe_open["consumed"], true);
    assert_eq!(swipe_open["tab_drawer_open"], true);

    assert_eq!(
        unsafe {
            browser_app_dispatch_touch_swipe(handle, BROWSER_APP_SWIPE_LEFT, 96.0, &mut outcome_ptr)
        },
        FfiStatus::Ok as i32
    );
    let swipe_close = take_json(outcome_ptr);
    assert_eq!(swipe_close["consumed"], true);
    assert_eq!(swipe_close["tab_drawer_open"], false);

    // Pointer click on address bar focuses URL bar; secondary click is unhandled.
    let addr = &portrait["layout"]["address_bar_rect"];
    let ax = addr["x"].as_f64().unwrap() as f32 + addr["width"].as_f64().unwrap() as f32 / 2.0;
    let ay = addr["y"].as_f64().unwrap() as f32 + addr["height"].as_f64().unwrap() as f32 / 2.0;
    assert_eq!(
        unsafe {
            browser_app_dispatch_pointer_click(
                handle,
                ax,
                ay,
                BROWSER_APP_POINTER_PRIMARY,
                &mut outcome_ptr,
            )
        },
        FfiStatus::Ok as i32
    );
    let click_addr = take_json(outcome_ptr);
    assert_eq!(click_addr["consumed"], true);
    assert_eq!(click_addr["outcome"]["outcome"], "command");

    assert_eq!(
        unsafe {
            browser_app_dispatch_pointer_click(
                handle,
                ax,
                ay,
                BROWSER_APP_POINTER_SECONDARY,
                &mut outcome_ptr,
            )
        },
        FfiStatus::Ok as i32
    );
    let right_click = take_json(outcome_ptr);
    assert_eq!(right_click["consumed"], false);

    // Rotate to Landscape: 390x844 rotated -> 844x390 -> stays phone_compact_single_pane without docked sidebar.
    assert_eq!(
        unsafe {
            browser_app_update_viewport_geometry_json(
                handle,
                390,
                844,
                3.0,
                0,
                47,
                21,
                47,
                BROWSER_APP_ORIENTATION_LANDSCAPE,
                &mut geom_ptr,
            )
        },
        FfiStatus::Ok as i32
    );
    let landscape = take_json(geom_ptr);
    assert_eq!(landscape["orientation"], "landscape");
    assert_eq!(landscape["layout"]["viewport"]["width"], 844);
    assert_eq!(landscape["layout"]["viewport"]["height"], 390);
    assert_eq!(landscape["layout"]["mode"], "phone_compact_single_pane");
    assert_eq!(landscape["sidebar_visible"], false);

    assert_eq!(unsafe { browser_app_destroy(handle) }, FfiStatus::Ok as i32);
}

#[test]
fn handoff_emergency_stop_preauth_and_accessibility_snapshot_roundtrip() {
    let handle = create_mobile_handle(
        BROWSER_APP_HOST_ANDROID,
        BROWSER_APP_MODE_HEADLESS,
        412,
        915,
        2.5,
    );

    // Headless starts in AI/HeadlessGrounding mode.
    let mut mode = 99u32;
    assert_eq!(
        unsafe { browser_app_handoff_mode(handle, &mut mode) },
        FfiStatus::Ok as i32
    );
    assert_eq!(mode, BROWSER_APP_HANDOFF_AI_AGENT);

    // Trigger instant Emergency Stop ("Stop Agent / Take Control").
    assert_eq!(
        unsafe { browser_app_emergency_stop(handle) },
        FfiStatus::Ok as i32
    );
    assert_eq!(
        unsafe { browser_app_handoff_mode(handle, &mut mode) },
        FfiStatus::Ok as i32
    );
    assert_eq!(mode, BROWSER_APP_HANDOFF_WAITING_FOR_HUMAN);

    let mut json_ptr: *mut c_char = ptr::null_mut();
    assert_eq!(
        unsafe { browser_app_handoff_state_json(handle, &mut json_ptr) },
        FfiStatus::Ok as i32
    );
    let stopped_state = take_json(json_ptr);
    assert_eq!(stopped_state["mode"], "waiting_for_human");
    assert_eq!(stopped_state["emergency_stop_triggered"], true);
    assert_eq!(stopped_state["can_emit_agent_updates"], false);

    // Submit Deny decision while in WaitingForHuman -> resolves handoff back to Human control.
    let origin = CString::new("https://shop.example.com").expect("valid C string");
    let action = CString::new("payment.checkout").expect("valid C string");
    let deny_reason = CString::new("User denied checkout action").expect("valid C string");
    assert_eq!(
        unsafe {
            browser_app_submit_preauth_decision(
                handle,
                origin.as_ptr(),
                action.as_ptr(),
                BROWSER_APP_PREAUTH_DENY,
                0,
                BROWSER_APP_RISK_CRITICAL,
                deny_reason.as_ptr(),
                &mut json_ptr,
            )
        },
        FfiStatus::Ok as i32
    );
    let deny_res = take_json(json_ptr);
    assert_eq!(deny_res["decision"], "deny");
    assert_eq!(deny_res["granted"], false);

    assert_eq!(
        unsafe { browser_app_handoff_mode(handle, &mut mode) },
        FfiStatus::Ok as i32
    );
    assert_eq!(mode, BROWSER_APP_HANDOFF_HUMAN);

    // Submit all 4 granular Allow decisions: AllowOnce, AllowTimes(3), AllowForSession, AllowPermanently.
    let rationale = CString::new("Operator pre-authorized action").expect("valid C string");
    for (decision_const, expected_name, times, risk) in [
        (
            BROWSER_APP_PREAUTH_ALLOW_ONCE,
            "allow_once",
            0u32,
            BROWSER_APP_RISK_LOW,
        ),
        (
            BROWSER_APP_PREAUTH_ALLOW_TIMES,
            "allow_times",
            3u32,
            BROWSER_APP_RISK_MEDIUM,
        ),
        (
            BROWSER_APP_PREAUTH_ALLOW_FOR_SESSION,
            "allow_for_session",
            0u32,
            BROWSER_APP_RISK_HIGH,
        ),
        (
            BROWSER_APP_PREAUTH_ALLOW_PERMANENTLY,
            "allow_permanently",
            0u32,
            BROWSER_APP_RISK_CRITICAL,
        ),
    ] {
        assert_eq!(
            unsafe {
                browser_app_submit_preauth_decision(
                    handle,
                    origin.as_ptr(),
                    action.as_ptr(),
                    decision_const,
                    times,
                    risk,
                    rationale.as_ptr(),
                    &mut json_ptr,
                )
            },
            FfiStatus::Ok as i32
        );
        let res = take_json(json_ptr);
        assert_eq!(res["decision"], expected_name);
        assert_eq!(res["granted"], true);
        assert!(
            res["grant"]["grant_id"]
                .as_str()
                .unwrap()
                .starts_with("grant-")
        );
    }

    // Hot-swap to GUI so accessibility adapter attaches and viewport subtree mounts, then fetch snapshot.
    assert_eq!(
        unsafe { browser_app_hot_swap_mode(handle, BROWSER_APP_MODE_GUI) },
        FfiStatus::Ok as i32
    );
    assert_eq!(
        unsafe { browser_app_accessibility_snapshot_json(handle, &mut json_ptr) },
        FfiStatus::Ok as i32
    );
    let raw_snapshot = take_json(json_ptr);
    let parsed_snapshot: AccessibilitySnapshot =
        serde_json::from_value(raw_snapshot).expect("must deserialize as AccessibilitySnapshot");
    assert_eq!(parsed_snapshot.tab_tree.nodes.len(), 1);
    assert!(!parsed_snapshot.lang.is_empty());
    assert!(parsed_snapshot.viewport_subtree.is_some());

    assert_eq!(unsafe { browser_app_destroy(handle) }, FfiStatus::Ok as i32);
}

#[test]
fn media_preferences_ffi_round_trips_null_guards_and_invalid_discriminants() {
    // Null handle fails closed with NullPointer.
    assert_eq!(
        unsafe {
            browser_app_set_media_preferences(
                ptr::null_mut(),
                BROWSER_APP_COLOR_SCHEME_DARK,
                BROWSER_APP_CONTRAST_MORE,
                BROWSER_APP_REDUCED_MOTION_REDUCE,
            )
        },
        FfiStatus::NullPointer as i32
    );

    for host in [
        BROWSER_APP_HOST_DESKTOP,
        BROWSER_APP_HOST_ANDROID,
        BROWSER_APP_HOST_IOS,
    ] {
        let handle = create_mobile_handle(host, BROWSER_APP_MODE_GUI, 390, 844, 3.0);

        // Reject invalid discriminants for each parameter fail-closed with InvalidArgument.
        for (scheme, contrast, motion) in [
            (
                3,
                BROWSER_APP_CONTRAST_NO_PREFERENCE,
                BROWSER_APP_REDUCED_MOTION_NO_PREFERENCE,
            ),
            (
                u32::MAX,
                BROWSER_APP_CONTRAST_MORE,
                BROWSER_APP_REDUCED_MOTION_REDUCE,
            ),
            (
                BROWSER_APP_COLOR_SCHEME_DARK,
                3,
                BROWSER_APP_REDUCED_MOTION_NO_PREFERENCE,
            ),
            (
                BROWSER_APP_COLOR_SCHEME_LIGHT,
                u32::MAX,
                BROWSER_APP_REDUCED_MOTION_REDUCE,
            ),
            (
                BROWSER_APP_COLOR_SCHEME_NO_PREFERENCE,
                BROWSER_APP_CONTRAST_LESS,
                2,
            ),
            (
                BROWSER_APP_COLOR_SCHEME_DARK,
                BROWSER_APP_CONTRAST_MORE,
                u32::MAX,
            ),
        ] {
            assert_eq!(
                unsafe { browser_app_set_media_preferences(handle, scheme, contrast, motion) },
                FfiStatus::InvalidArgument as i32
            );
        }

        // Valid enum round-trips across all supported discriminants.
        for scheme in [
            BROWSER_APP_COLOR_SCHEME_NO_PREFERENCE,
            BROWSER_APP_COLOR_SCHEME_LIGHT,
            BROWSER_APP_COLOR_SCHEME_DARK,
        ] {
            for contrast in [
                BROWSER_APP_CONTRAST_NO_PREFERENCE,
                BROWSER_APP_CONTRAST_MORE,
                BROWSER_APP_CONTRAST_LESS,
            ] {
                for (motion, expected_reduced_motion) in [
                    (BROWSER_APP_REDUCED_MOTION_NO_PREFERENCE, false),
                    (BROWSER_APP_REDUCED_MOTION_REDUCE, true),
                ] {
                    assert_eq!(
                        unsafe {
                            browser_app_set_media_preferences(handle, scheme, contrast, motion)
                        },
                        FfiStatus::Ok as i32
                    );

                    let mut json_ptr: *mut c_char = ptr::null_mut();
                    assert_eq!(
                        unsafe { browser_app_accessibility_snapshot_json(handle, &mut json_ptr) },
                        FfiStatus::Ok as i32
                    );
                    let snapshot: AccessibilitySnapshot =
                        serde_json::from_value(take_json(json_ptr))
                            .expect("snapshot should deserialize");
                    assert_eq!(snapshot.prefers_reduced_motion, expected_reduced_motion);
                }
            }
        }

        assert_eq!(unsafe { browser_app_destroy(handle) }, FfiStatus::Ok as i32);
    }
}

#[test]
fn omnibox_submission_history_back_forward_reload_and_active_tab_flags() {
    // Null pointer guards on all four new navigation entrypoints.
    let valid_url = CString::new("example.com").expect("valid C string");
    assert_eq!(
        unsafe { browser_app_submit_omnibox_url(ptr::null_mut(), valid_url.as_ptr()) },
        FfiStatus::NullPointer as i32
    );
    assert_eq!(
        unsafe { browser_app_go_back(ptr::null_mut()) },
        FfiStatus::NullPointer as i32
    );
    assert_eq!(
        unsafe { browser_app_go_forward(ptr::null_mut()) },
        FfiStatus::NullPointer as i32
    );
    assert_eq!(
        unsafe { browser_app_reload_active_tab(ptr::null_mut()) },
        FfiStatus::NullPointer as i32
    );

    let handle = create_mobile_handle(
        BROWSER_APP_HOST_ANDROID,
        BROWSER_APP_MODE_GUI,
        412,
        915,
        2.6,
    );

    // Null URL and invalid UTF-8 fail closed on a live handle.
    assert_eq!(
        unsafe { browser_app_submit_omnibox_url(handle, ptr::null()) },
        FfiStatus::NullPointer as i32
    );
    let bad_utf8: [u8; 3] = [0xFF, 0xFE, 0x00];
    assert_eq!(
        unsafe { browser_app_submit_omnibox_url(handle, bad_utf8.as_ptr().cast::<c_char>()) },
        FfiStatus::InvalidUtf8 as i32
    );

    // Initial startup tab: count == 1, cannot go back/forward, not loading.
    let mut json_ptr: *mut c_char = ptr::null_mut();
    assert_eq!(
        unsafe { browser_app_active_tab_json(handle, &mut json_ptr) },
        FfiStatus::Ok as i32
    );
    let initial_meta = take_json(json_ptr);
    assert_eq!(initial_meta["tab_count"], 1);
    let initial_tab_id = initial_meta["active_tab"]["id"]
        .as_u64()
        .expect("initial active tab id");
    assert_eq!(initial_meta["can_go_back"], false);
    assert_eq!(initial_meta["can_go_forward"], false);
    assert_eq!(initial_meta["is_loading"], false);

    // Reusing the initial startup tab via omnibox keeps tab_count == 1 and normalizes bare domains.
    let bare_domain = CString::new("google.com").expect("valid C string");
    assert_eq!(
        unsafe { browser_app_submit_omnibox_url(handle, bare_domain.as_ptr()) },
        FfiStatus::Ok as i32
    );
    assert_eq!(
        unsafe { browser_app_active_tab_json(handle, &mut json_ptr) },
        FfiStatus::Ok as i32
    );
    let after_google = take_json(json_ptr);
    assert_eq!(after_google["tab_count"], 1);
    assert_eq!(after_google["active_tab"]["id"], initial_tab_id);
    let committed_google_url = after_google["active_tab"]["url"]
        .as_str()
        .expect("active tab url must be a string")
        .to_owned();
    assert!(
        matches!(
            committed_google_url.as_str(),
            "https://google.com" | "https://google.com/" | "https://www.google.com/"
        ),
        "expected normalized or post-redirect google.com HTTPS URL, got {committed_google_url}"
    );
    assert_eq!(after_google["can_go_back"], true);
    assert_eq!(after_google["can_go_forward"], false);
    assert_eq!(after_google["is_loading"], false);

    // Explicit about:blank is preserved without rewriting to https://about:blank.
    let about_blank = CString::new("about:blank").expect("valid C string");
    assert_eq!(
        unsafe { browser_app_submit_omnibox_url(handle, about_blank.as_ptr()) },
        FfiStatus::Ok as i32
    );
    assert_eq!(
        unsafe { browser_app_active_tab_json(handle, &mut json_ptr) },
        FfiStatus::Ok as i32
    );
    let after_blank = take_json(json_ptr);
    assert_eq!(after_blank["tab_count"], 1);
    assert_eq!(after_blank["active_tab"]["url"], "about:blank");
    assert_eq!(after_blank["can_go_back"], true);
    assert_eq!(after_blank["can_go_forward"], false);

    // Blocked SSRF and javascript: schemes fail closed and leave active tab unchanged.
    for blocked in [
        "javascript:alert(1)",
        "http://169.254.169.254/latest/meta-data/",
        "127.0.0.1/admin",
        "localhost",
    ] {
        let blocked_c = CString::new(blocked).expect("valid C string");
        assert_eq!(
            unsafe { browser_app_submit_omnibox_url(handle, blocked_c.as_ptr()) },
            FfiStatus::NavigationBlocked as i32,
            "expected '{blocked}' to be rejected with NavigationBlocked"
        );
    }
    assert_eq!(
        unsafe { browser_app_active_tab_json(handle, &mut json_ptr) },
        FfiStatus::Ok as i32
    );
    let after_blocked = take_json(json_ptr);
    assert_eq!(after_blocked["active_tab"]["url"], "about:blank");

    // Step backward -> returns to the committed google.com URL with can_go_forward == true.
    assert_eq!(unsafe { browser_app_go_back(handle) }, FfiStatus::Ok as i32);
    assert_eq!(
        unsafe { browser_app_active_tab_json(handle, &mut json_ptr) },
        FfiStatus::Ok as i32
    );
    let after_back = take_json(json_ptr);
    assert_eq!(after_back["active_tab"]["url"], committed_google_url);
    assert_eq!(after_back["can_go_back"], true);
    assert_eq!(after_back["can_go_forward"], true);

    // Step forward -> returns to about:blank with can_go_forward == false.
    assert_eq!(
        unsafe { browser_app_go_forward(handle) },
        FfiStatus::Ok as i32
    );
    assert_eq!(
        unsafe { browser_app_active_tab_json(handle, &mut json_ptr) },
        FfiStatus::Ok as i32
    );
    let after_forward = take_json(json_ptr);
    assert_eq!(after_forward["active_tab"]["url"], "about:blank");
    assert_eq!(after_forward["can_go_back"], true);
    assert_eq!(after_forward["can_go_forward"], false);

    // Reload active tab -> completes synchronously and clears is_loading while keeping URL intact.
    assert_eq!(
        unsafe { browser_app_reload_active_tab(handle) },
        FfiStatus::Ok as i32
    );
    assert_eq!(
        unsafe { browser_app_active_tab_json(handle, &mut json_ptr) },
        FfiStatus::Ok as i32
    );
    let after_reload = take_json(json_ptr);
    assert_eq!(after_reload["active_tab"]["url"], "about:blank");
    assert_eq!(after_reload["is_loading"], false);
    assert_eq!(after_reload["can_go_back"], true);
    assert_eq!(after_reload["can_go_forward"], false);

    assert_eq!(unsafe { browser_app_destroy(handle) }, FfiStatus::Ok as i32);
}
