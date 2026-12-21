//! Comprehensive black-box adversarial C-ABI safety, input-fuzzing, and cross-device regression
//! test suite for `browser-app-ffi`.
//!
//! Exercises all 22 public `extern "C"` entrypoints strictly from outside the crate boundary:
//! 1. Exhaustive null-pointer & handle/string lifecycle safety.
//! 2. Adversarial C-string, invalid UTF-8, control-character, oversized-payload, SSRF,
//!    embedded-credential, and Unicode bidi-override handling with zero secret leakage.
//! 3. Numeric, viewport/DPR/safe-area/touch geometry, and out-of-range enum-discriminant fuzzing
//!    across Desktop, Tablet, and Phone (Portrait & Landscape) profiles.
//! 4. Multi-instance concurrent isolation and WCAG 2.2 `AccessibilitySnapshot` JSON integrity.

use std::ffi::{CStr, CString, c_char};
use std::ptr;
use std::thread;

use browser_app_ffi::{
    BROWSER_APP_HANDOFF_AI_AGENT, BROWSER_APP_HANDOFF_HUMAN, BROWSER_APP_HOST_ANDROID,
    BROWSER_APP_HOST_DESKTOP, BROWSER_APP_HOST_IOS, BROWSER_APP_MODE_GUI,
    BROWSER_APP_MODE_HEADLESS, BROWSER_APP_ORIENTATION_LANDSCAPE, BROWSER_APP_ORIENTATION_PORTRAIT,
    BROWSER_APP_POINTER_MIDDLE, BROWSER_APP_POINTER_PRIMARY, BROWSER_APP_POINTER_SECONDARY,
    BROWSER_APP_PREAUTH_ALLOW_FOR_SESSION, BROWSER_APP_PREAUTH_ALLOW_ONCE,
    BROWSER_APP_PREAUTH_ALLOW_PERMANENTLY, BROWSER_APP_PREAUTH_ALLOW_TIMES,
    BROWSER_APP_PREAUTH_DENY, BROWSER_APP_RISK_CRITICAL, BROWSER_APP_RISK_HIGH,
    BROWSER_APP_RISK_LOW, BROWSER_APP_RISK_MEDIUM, BROWSER_APP_SWIPE_DOWN, BROWSER_APP_SWIPE_LEFT,
    BROWSER_APP_SWIPE_UP, BrowserAppHandle, FfiStatus, browser_app_accessibility_snapshot_json,
    browser_app_active_tab_json, browser_app_bytes_free, browser_app_close_tab, browser_app_create,
    browser_app_destroy, browser_app_dismiss_overlay, browser_app_dispatch_pointer_click,
    browser_app_dispatch_touch_swipe, browser_app_dispatch_touch_tap, browser_app_emergency_stop,
    browser_app_handle_viewport_resize, browser_app_handoff_mode, browser_app_handoff_state_json,
    browser_app_hot_swap_mode, browser_app_navigate_tab, browser_app_open_tab,
    browser_app_render_viewport_rgba, browser_app_scroll_viewport, browser_app_status_summary_json,
    browser_app_string_free, browser_app_submit_preauth_decision, browser_app_switch_tab,
    browser_app_tab_count, browser_app_update_viewport_geometry_json,
};
use browser_ui::AccessibilitySnapshot;
use serde_json::Value;

/// RAII wrapper ensuring every allocated `BrowserAppHandle` is cleanly destroyed even if a test
/// assertion fails mid-flight.
struct HandleGuard {
    ptr: *mut BrowserAppHandle,
}

impl HandleGuard {
    fn create(host: u32, mode: u32, width: u32, height: u32, dpr: f32) -> Self {
        let mut handle: *mut BrowserAppHandle = ptr::null_mut();
        let status = unsafe { browser_app_create(host, mode, width, height, dpr, &mut handle) };
        assert_eq!(status, FfiStatus::Ok as i32);
        assert!(!handle.is_null());
        Self { ptr: handle }
    }

    fn as_mut_ptr(&mut self) -> *mut BrowserAppHandle {
        self.ptr
    }

    fn as_ptr(&self) -> *const BrowserAppHandle {
        self.ptr.cast_const()
    }

    fn destroy(mut self) {
        let ptr = self.ptr;
        self.ptr = ptr::null_mut();
        assert_eq!(unsafe { browser_app_destroy(ptr) }, FfiStatus::Ok as i32);
    }
}

impl Drop for HandleGuard {
    fn drop(&mut self) {
        if !self.ptr.is_null() {
            let _ = unsafe { browser_app_destroy(self.ptr) };
            self.ptr = ptr::null_mut();
        }
    }
}

fn take_raw_string(ptr: *mut c_char) -> String {
    assert!(!ptr.is_null(), "expected non-null C string pointer");
    let text = unsafe { CStr::from_ptr(ptr) }
        .to_str()
        .expect("FFI C string must be valid UTF-8")
        .to_owned();
    assert_eq!(
        unsafe { browser_app_string_free(ptr) },
        FfiStatus::Ok as i32
    );
    text
}

fn take_json(ptr: *mut c_char) -> Value {
    let text = take_raw_string(ptr);
    serde_json::from_str(&text).expect("FFI output must be valid JSON")
}

fn fetch_all_json_snapshots(handle: *const BrowserAppHandle) -> [String; 4] {
    let mut active_ptr: *mut c_char = ptr::null_mut();
    assert_eq!(
        unsafe { browser_app_active_tab_json(handle, &mut active_ptr) },
        FfiStatus::Ok as i32
    );
    let active = take_raw_string(active_ptr);

    let mut status_ptr: *mut c_char = ptr::null_mut();
    assert_eq!(
        unsafe { browser_app_status_summary_json(handle, &mut status_ptr) },
        FfiStatus::Ok as i32
    );
    let status = take_raw_string(status_ptr);

    let mut handoff_ptr: *mut c_char = ptr::null_mut();
    assert_eq!(
        unsafe { browser_app_handoff_state_json(handle, &mut handoff_ptr) },
        FfiStatus::Ok as i32
    );
    let handoff = take_raw_string(handoff_ptr);

    let mut a11y_ptr: *mut c_char = ptr::null_mut();
    assert_eq!(
        unsafe { browser_app_accessibility_snapshot_json(handle, &mut a11y_ptr) },
        FfiStatus::Ok as i32
    );
    let a11y = take_raw_string(a11y_ptr);

    [active, status, handoff, a11y]
}

fn assert_valid_accessibility_snapshot(handle: *const BrowserAppHandle, expected_tabs: usize) {
    let mut a11y_ptr: *mut c_char = ptr::null_mut();
    assert_eq!(
        unsafe { browser_app_accessibility_snapshot_json(handle, &mut a11y_ptr) },
        FfiStatus::Ok as i32
    );
    let raw = take_json(a11y_ptr);
    let snapshot: AccessibilitySnapshot =
        serde_json::from_value(raw).expect("must deserialize into WCAG 2.2 AccessibilitySnapshot");
    assert!(
        !snapshot.lang.is_empty(),
        "AccessibilitySnapshot must have a non-empty lang attribute"
    );
    assert_eq!(snapshot.tab_tree.nodes.len(), expected_tabs);
}

// ================================================================================================
// 1. Null-pointer & lifecycle safety across all 22 extern "C" functions
// ================================================================================================

#[test]
fn exhaustive_null_pointer_and_lifecycle_safety() {
    let valid_url = CString::new("https://example.org").expect("valid CString");
    let valid_origin = CString::new("https://example.org").expect("valid CString");
    let valid_action = CString::new("form.submit").expect("valid CString");
    let valid_rationale = CString::new("Operator approved").expect("valid CString");

    // 1. browser_app_create(null out_handle)
    assert_eq!(
        unsafe {
            browser_app_create(
                BROWSER_APP_HOST_DESKTOP,
                BROWSER_APP_MODE_HEADLESS,
                1280,
                720,
                1.0,
                ptr::null_mut(),
            )
        },
        FfiStatus::NullPointer as i32
    );

    // 2. browser_app_destroy(null)
    assert_eq!(
        unsafe { browser_app_destroy(ptr::null_mut()) },
        FfiStatus::NullPointer as i32
    );

    // 3. browser_app_string_free(null)
    assert_eq!(
        unsafe { browser_app_string_free(ptr::null_mut()) },
        FfiStatus::NullPointer as i32
    );

    // 4-22. Null handle and null out-pointer combinations for every remaining extern "C" function.
    let mut json_ptr: *mut c_char = ptr::dangling_mut::<c_char>();
    let mut tab_id: u64 = 0xDEAD_BEEF;
    let mut count: u64 = 0xCAFE_BABE;
    let mut handoff_mode: u32 = 0x1234_5678;

    assert_eq!(
        unsafe { browser_app_hot_swap_mode(ptr::null_mut(), BROWSER_APP_MODE_GUI) },
        FfiStatus::NullPointer as i32
    );
    assert_eq!(
        unsafe { browser_app_handle_viewport_resize(ptr::null_mut(), 1280, 720, 1.0, 0, 0, 0, 0) },
        FfiStatus::NullPointer as i32
    );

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
                ptr::null_mut(),
            )
        },
        FfiStatus::NullPointer as i32
    );

    assert_eq!(
        unsafe { browser_app_open_tab(ptr::null_mut(), valid_url.as_ptr(), &mut tab_id) },
        FfiStatus::NullPointer as i32
    );
    assert_eq!(tab_id, 0);
    assert_eq!(
        unsafe { browser_app_open_tab(ptr::null_mut(), ptr::null(), ptr::null_mut()) },
        FfiStatus::NullPointer as i32
    );

    assert_eq!(
        unsafe { browser_app_navigate_tab(ptr::null_mut(), 1, valid_url.as_ptr()) },
        FfiStatus::NullPointer as i32
    );
    assert_eq!(
        unsafe { browser_app_navigate_tab(ptr::null_mut(), 1, ptr::null()) },
        FfiStatus::NullPointer as i32
    );

    assert_eq!(
        unsafe { browser_app_switch_tab(ptr::null_mut(), 1) },
        FfiStatus::NullPointer as i32
    );
    assert_eq!(
        unsafe { browser_app_close_tab(ptr::null_mut(), 1) },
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

    json_ptr = ptr::dangling_mut::<c_char>();
    assert_eq!(
        unsafe { browser_app_active_tab_json(ptr::null(), &mut json_ptr) },
        FfiStatus::NullPointer as i32
    );
    assert!(json_ptr.is_null());
    assert_eq!(
        unsafe { browser_app_active_tab_json(ptr::null(), ptr::null_mut()) },
        FfiStatus::NullPointer as i32
    );

    json_ptr = ptr::dangling_mut::<c_char>();
    assert_eq!(
        unsafe { browser_app_dispatch_touch_tap(ptr::null_mut(), 10.0, 10.0, 0, &mut json_ptr) },
        FfiStatus::NullPointer as i32
    );
    assert!(json_ptr.is_null());
    assert_eq!(
        unsafe { browser_app_dispatch_touch_tap(ptr::null_mut(), 10.0, 10.0, 0, ptr::null_mut()) },
        FfiStatus::NullPointer as i32
    );

    json_ptr = ptr::dangling_mut::<c_char>();
    assert_eq!(
        unsafe {
            browser_app_dispatch_touch_swipe(
                ptr::null_mut(),
                BROWSER_APP_SWIPE_LEFT,
                64.0,
                &mut json_ptr,
            )
        },
        FfiStatus::NullPointer as i32
    );
    assert!(json_ptr.is_null());
    assert_eq!(
        unsafe {
            browser_app_dispatch_touch_swipe(
                ptr::null_mut(),
                BROWSER_APP_SWIPE_LEFT,
                64.0,
                ptr::null_mut(),
            )
        },
        FfiStatus::NullPointer as i32
    );

    json_ptr = ptr::dangling_mut::<c_char>();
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
    assert!(json_ptr.is_null());
    assert_eq!(
        unsafe {
            browser_app_dispatch_pointer_click(
                ptr::null_mut(),
                10.0,
                10.0,
                BROWSER_APP_POINTER_PRIMARY,
                ptr::null_mut(),
            )
        },
        FfiStatus::NullPointer as i32
    );

    json_ptr = ptr::dangling_mut::<c_char>();
    assert_eq!(
        unsafe { browser_app_dismiss_overlay(ptr::null_mut(), &mut json_ptr) },
        FfiStatus::NullPointer as i32
    );
    assert!(json_ptr.is_null());
    assert_eq!(
        unsafe { browser_app_dismiss_overlay(ptr::null_mut(), ptr::null_mut()) },
        FfiStatus::NullPointer as i32
    );

    assert_eq!(
        unsafe { browser_app_handoff_mode(ptr::null(), &mut handoff_mode) },
        FfiStatus::NullPointer as i32
    );
    assert_eq!(handoff_mode, 0);
    assert_eq!(
        unsafe { browser_app_handoff_mode(ptr::null(), ptr::null_mut()) },
        FfiStatus::NullPointer as i32
    );

    json_ptr = ptr::dangling_mut::<c_char>();
    assert_eq!(
        unsafe { browser_app_handoff_state_json(ptr::null(), &mut json_ptr) },
        FfiStatus::NullPointer as i32
    );
    assert!(json_ptr.is_null());
    assert_eq!(
        unsafe { browser_app_handoff_state_json(ptr::null(), ptr::null_mut()) },
        FfiStatus::NullPointer as i32
    );

    assert_eq!(
        unsafe { browser_app_emergency_stop(ptr::null_mut()) },
        FfiStatus::NullPointer as i32
    );

    json_ptr = ptr::dangling_mut::<c_char>();
    assert_eq!(
        unsafe {
            browser_app_submit_preauth_decision(
                ptr::null_mut(),
                valid_origin.as_ptr(),
                valid_action.as_ptr(),
                BROWSER_APP_PREAUTH_ALLOW_ONCE,
                0,
                BROWSER_APP_RISK_LOW,
                valid_rationale.as_ptr(),
                &mut json_ptr,
            )
        },
        FfiStatus::NullPointer as i32
    );
    assert!(json_ptr.is_null());
    assert_eq!(
        unsafe {
            browser_app_submit_preauth_decision(
                ptr::null_mut(),
                ptr::null(),
                ptr::null(),
                BROWSER_APP_PREAUTH_ALLOW_ONCE,
                0,
                BROWSER_APP_RISK_LOW,
                ptr::null(),
                ptr::null_mut(),
            )
        },
        FfiStatus::NullPointer as i32
    );

    json_ptr = ptr::dangling_mut::<c_char>();
    assert_eq!(
        unsafe { browser_app_accessibility_snapshot_json(ptr::null(), &mut json_ptr) },
        FfiStatus::NullPointer as i32
    );
    assert!(json_ptr.is_null());
    assert_eq!(
        unsafe { browser_app_accessibility_snapshot_json(ptr::null(), ptr::null_mut()) },
        FfiStatus::NullPointer as i32
    );

    json_ptr = ptr::dangling_mut::<c_char>();
    assert_eq!(
        unsafe { browser_app_status_summary_json(ptr::null(), &mut json_ptr) },
        FfiStatus::NullPointer as i32
    );
    assert!(json_ptr.is_null());
    assert_eq!(
        unsafe { browser_app_status_summary_json(ptr::null(), ptr::null_mut()) },
        FfiStatus::NullPointer as i32
    );

    // Valid handle with null input/output pointers across every pointer-taking entrypoint.
    let mut guard = HandleGuard::create(
        BROWSER_APP_HOST_DESKTOP,
        BROWSER_APP_MODE_GUI,
        1280,
        720,
        1.0,
    );
    let h = guard.as_mut_ptr();
    let hc = guard.as_ptr();

    assert_eq!(
        unsafe {
            browser_app_update_viewport_geometry_json(
                h,
                1280,
                720,
                1.0,
                0,
                0,
                0,
                0,
                BROWSER_APP_ORIENTATION_LANDSCAPE,
                ptr::null_mut(),
            )
        },
        FfiStatus::NullPointer as i32
    );
    tab_id = 42;
    assert_eq!(
        unsafe { browser_app_open_tab(h, ptr::null(), &mut tab_id) },
        FfiStatus::NullPointer as i32
    );
    assert_eq!(tab_id, 0);
    assert_eq!(
        unsafe { browser_app_open_tab(h, valid_url.as_ptr(), ptr::null_mut()) },
        FfiStatus::NullPointer as i32
    );
    assert_eq!(
        unsafe { browser_app_navigate_tab(h, 1, ptr::null()) },
        FfiStatus::NullPointer as i32
    );
    assert_eq!(
        unsafe { browser_app_tab_count(hc, ptr::null_mut()) },
        FfiStatus::NullPointer as i32
    );
    assert_eq!(
        unsafe { browser_app_active_tab_json(hc, ptr::null_mut()) },
        FfiStatus::NullPointer as i32
    );
    assert_eq!(
        unsafe { browser_app_dispatch_touch_tap(h, 10.0, 10.0, 0, ptr::null_mut()) },
        FfiStatus::NullPointer as i32
    );
    assert_eq!(
        unsafe { browser_app_dispatch_touch_swipe(h, BROWSER_APP_SWIPE_UP, 50.0, ptr::null_mut()) },
        FfiStatus::NullPointer as i32
    );
    assert_eq!(
        unsafe {
            browser_app_dispatch_pointer_click(
                h,
                10.0,
                10.0,
                BROWSER_APP_POINTER_PRIMARY,
                ptr::null_mut(),
            )
        },
        FfiStatus::NullPointer as i32
    );
    assert_eq!(
        unsafe { browser_app_dismiss_overlay(h, ptr::null_mut()) },
        FfiStatus::NullPointer as i32
    );
    assert_eq!(
        unsafe { browser_app_handoff_mode(hc, ptr::null_mut()) },
        FfiStatus::NullPointer as i32
    );
    assert_eq!(
        unsafe { browser_app_handoff_state_json(hc, ptr::null_mut()) },
        FfiStatus::NullPointer as i32
    );
    assert_eq!(
        unsafe { browser_app_accessibility_snapshot_json(hc, ptr::null_mut()) },
        FfiStatus::NullPointer as i32
    );
    assert_eq!(
        unsafe { browser_app_status_summary_json(hc, ptr::null_mut()) },
        FfiStatus::NullPointer as i32
    );

    // Every individual null pointer in browser_app_submit_preauth_decision.
    for (origin, action, rationale, out_null) in [
        (
            ptr::null(),
            valid_action.as_ptr(),
            valid_rationale.as_ptr(),
            false,
        ),
        (
            valid_origin.as_ptr(),
            ptr::null(),
            valid_rationale.as_ptr(),
            false,
        ),
        (
            valid_origin.as_ptr(),
            valid_action.as_ptr(),
            ptr::null(),
            false,
        ),
        (
            valid_origin.as_ptr(),
            valid_action.as_ptr(),
            valid_rationale.as_ptr(),
            true,
        ),
    ] {
        let mut out_ptr: *mut c_char = ptr::dangling_mut::<c_char>();
        let out_arg = if out_null {
            ptr::null_mut()
        } else {
            &mut out_ptr
        };
        assert_eq!(
            unsafe {
                browser_app_submit_preauth_decision(
                    h,
                    origin,
                    action,
                    BROWSER_APP_PREAUTH_ALLOW_ONCE,
                    0,
                    BROWSER_APP_RISK_LOW,
                    rationale,
                    out_arg,
                )
            },
            FfiStatus::NullPointer as i32
        );
        if !out_null {
            assert!(out_ptr.is_null());
        }
    }

    // Non-existent tab IDs (0, u64::MAX, and already-closed tab) must return TabNotFound.
    for missing_tab_id in [0u64, 999_999u64, u64::MAX] {
        assert_eq!(
            unsafe { browser_app_navigate_tab(h, missing_tab_id, valid_url.as_ptr()) },
            FfiStatus::TabNotFound as i32
        );
        assert_eq!(
            unsafe { browser_app_switch_tab(h, missing_tab_id) },
            FfiStatus::TabNotFound as i32
        );
        assert_eq!(
            unsafe { browser_app_close_tab(h, missing_tab_id) },
            FfiStatus::TabNotFound as i32
        );
    }

    let mut opened_tab = 0u64;
    assert_eq!(
        unsafe { browser_app_open_tab(h, valid_url.as_ptr(), &mut opened_tab) },
        FfiStatus::Ok as i32
    );
    assert_eq!(
        unsafe { browser_app_close_tab(h, opened_tab) },
        FfiStatus::Ok as i32
    );
    assert_eq!(
        unsafe { browser_app_close_tab(h, opened_tab) },
        FfiStatus::TabNotFound as i32
    );
    assert_eq!(
        unsafe { browser_app_navigate_tab(h, opened_tab, valid_url.as_ptr()) },
        FfiStatus::TabNotFound as i32
    );

    guard.destroy();
}

// ================================================================================================
// 2. Adversarial C-string, invalid UTF-8, control-char, SSRF, secret redaction & bidi tests
// ================================================================================================

#[test]
fn adversarial_c_strings_utf8_control_chars_ssrf_and_secret_redaction() {
    let mut guard = HandleGuard::create(BROWSER_APP_HOST_IOS, BROWSER_APP_MODE_GUI, 390, 844, 3.0);
    let h = guard.as_mut_ptr();
    let hc = guard.as_ptr();

    let valid_origin = CString::new("https://example.org").expect("valid CString");
    let valid_action = CString::new("form.submit").expect("valid CString");
    let valid_rationale = CString::new("Operator approved").expect("valid CString");

    // 2a. Malformed NUL-terminated byte sequences (invalid UTF-8).
    let invalid_utf8_samples: [&[u8]; 5] = [
        &[0xFF, 0xFE, 0x00],
        &[0xC0, 0xAF, 0x00],       // overlong '/'
        &[0xED, 0xA0, 0x80, 0x00], // UTF-16 high surrogate
        &[0x80, 0x00],             // lone continuation byte
        b"https://example.org/\xFF\x00",
    ];

    for bytes in invalid_utf8_samples {
        let bad_ptr = bytes.as_ptr().cast::<c_char>();
        let mut tab_id = 777u64;
        assert_eq!(
            unsafe { browser_app_open_tab(h, bad_ptr, &mut tab_id) },
            FfiStatus::InvalidUtf8 as i32
        );
        assert_eq!(tab_id, 0);

        assert_eq!(
            unsafe { browser_app_navigate_tab(h, 1, bad_ptr) },
            FfiStatus::InvalidUtf8 as i32
        );

        let mut out_ptr: *mut c_char = ptr::dangling_mut::<c_char>();
        assert_eq!(
            unsafe {
                browser_app_submit_preauth_decision(
                    h,
                    bad_ptr,
                    valid_action.as_ptr(),
                    BROWSER_APP_PREAUTH_ALLOW_ONCE,
                    0,
                    BROWSER_APP_RISK_LOW,
                    valid_rationale.as_ptr(),
                    &mut out_ptr,
                )
            },
            FfiStatus::InvalidUtf8 as i32
        );
        assert!(out_ptr.is_null());

        out_ptr = ptr::dangling_mut::<c_char>();
        assert_eq!(
            unsafe {
                browser_app_submit_preauth_decision(
                    h,
                    valid_origin.as_ptr(),
                    bad_ptr,
                    BROWSER_APP_PREAUTH_ALLOW_ONCE,
                    0,
                    BROWSER_APP_RISK_LOW,
                    valid_rationale.as_ptr(),
                    &mut out_ptr,
                )
            },
            FfiStatus::InvalidUtf8 as i32
        );
        assert!(out_ptr.is_null());

        out_ptr = ptr::dangling_mut::<c_char>();
        assert_eq!(
            unsafe {
                browser_app_submit_preauth_decision(
                    h,
                    valid_origin.as_ptr(),
                    valid_action.as_ptr(),
                    BROWSER_APP_PREAUTH_ALLOW_ONCE,
                    0,
                    BROWSER_APP_RISK_LOW,
                    bad_ptr,
                    &mut out_ptr,
                )
            },
            FfiStatus::InvalidUtf8 as i32
        );
        assert!(out_ptr.is_null());
    }

    // 2b. Empty strings, whitespace-only strings, control characters, SSRF/internal URLs,
    // disallowed schemes, embedded credentials, and blocked bidi payloads.
    let blocked_urls = [
        "",
        "   \t  ",
        "https://example.org/\nSet-Cookie: evil=1",
        "https://example.org/\r\nX-Injected: 1",
        "https://example.org/\x07bell",
        "https://example.org/\x1b[31mred",
        "http://127.0.0.1",
        "http://127.0.0.1:8080/admin",
        "http://localhost/secret",
        "http://[::1]/internal",
        "http://169.254.169.254/latest/meta-data/",
        "http://10.0.0.1/router",
        "http://192.168.1.1/admin",
        "http://172.16.0.1/metrics",
        "http://127.1/loopback",
        "http://0177.0.0.1/octal",
        "http://0x7f000001/hex",
        "http://2130706433/decimal",
        "file:///etc/passwd",
        "javascript:alert(1)",
        "data:text/html,<script>alert(1)</script>",
        "ftp://example.org/archive.tar.gz",
        "https://user:secret@example.org/?api_key=sk-live-123&token=tok-999",
        "https://user:secret@example.org/\u{202E}txt.exe?api_key=sk-live-123&token=tok-999",
        "javascript:\u{202E}alert(1)",
        "file:///\u{202E}etc/passwd",
    ];

    for raw in blocked_urls {
        let c_url = CString::new(raw).expect("sample must not contain interior NUL");
        let mut tab_id = 555u64;
        assert_eq!(
            unsafe { browser_app_open_tab(h, c_url.as_ptr(), &mut tab_id) },
            FfiStatus::NavigationBlocked as i32,
            "open_tab must fail closed on blocked URL: {raw:?}"
        );
        assert_eq!(tab_id, 0);

        assert_eq!(
            unsafe { browser_app_navigate_tab(h, 1, c_url.as_ptr()) },
            FfiStatus::NavigationBlocked as i32,
            "navigate_tab must fail closed on blocked URL: {raw:?}"
        );
    }

    // Verify tab count remained 1 and zero secrets leaked into any JSON output.
    let mut tab_count = 0u64;
    assert_eq!(
        unsafe { browser_app_tab_count(hc, &mut tab_count) },
        FfiStatus::Ok as i32
    );
    assert_eq!(tab_count, 1);

    let snapshots = fetch_all_json_snapshots(hc);
    for secret in ["user:secret", "sk-live-123", "tok-999", "/etc/passwd"] {
        for json_blob in &snapshots {
            assert!(
                !json_blob.contains(secret),
                "FFI JSON output leaked blocked secret `{secret}`"
            );
        }
    }

    // 2c. Empty, whitespace-only, and control-character pre-auth strings must be rejected cleanly.
    let bad_preauth_strings = [
        "",
        "   ",
        "bad\nline",
        "bad\rvalue",
        "bad\x07ctrl",
        "bad\x7fdel",
    ];
    for bad in bad_preauth_strings {
        let c_bad = CString::new(bad).expect("no interior NUL");
        for (o, a, r) in [
            (
                c_bad.as_ptr(),
                valid_action.as_ptr(),
                valid_rationale.as_ptr(),
            ),
            (
                valid_origin.as_ptr(),
                c_bad.as_ptr(),
                valid_rationale.as_ptr(),
            ),
            (valid_origin.as_ptr(), valid_action.as_ptr(), c_bad.as_ptr()),
        ] {
            let mut out_ptr: *mut c_char = ptr::dangling_mut::<c_char>();
            assert_eq!(
                unsafe {
                    browser_app_submit_preauth_decision(
                        h,
                        o,
                        a,
                        BROWSER_APP_PREAUTH_ALLOW_ONCE,
                        0,
                        BROWSER_APP_RISK_LOW,
                        r,
                        &mut out_ptr,
                    )
                },
                FfiStatus::InvalidArgument as i32,
                "preauth must reject invalid string: {bad:?}"
            );
            assert!(out_ptr.is_null());
        }
    }

    // 2d. Oversized (64 KiB) URLs & pre-auth strings and Unicode bidi overrides (\u{202E}):
    // must never panic or corrupt JSON serialization.
    let long_segment = "a".repeat(64 * 1024);
    let long_blocked_url =
        CString::new(format!("https://user:secret@example.org/{long_segment}")).unwrap();
    let mut tab_id = 123u64;
    assert_eq!(
        unsafe { browser_app_open_tab(h, long_blocked_url.as_ptr(), &mut tab_id) },
        FfiStatus::NavigationBlocked as i32
    );
    assert_eq!(tab_id, 0);

    let long_public_url = CString::new(format!("https://example.org/{long_segment}")).unwrap();
    let open_status = unsafe { browser_app_open_tab(h, long_public_url.as_ptr(), &mut tab_id) };
    assert!(
        open_status == FfiStatus::Ok as i32 || open_status == FfiStatus::NavigationBlocked as i32,
        "oversized public URL must either succeed cleanly or be blocked without panic: {open_status}"
    );
    if open_status == FfiStatus::Ok as i32 {
        assert_eq!(
            unsafe { browser_app_close_tab(h, tab_id) },
            FfiStatus::Ok as i32
        );
    }

    let bidi_public_url = CString::new("https://example.org/file\u{202E}gpj.exe").unwrap();
    let bidi_status = unsafe { browser_app_open_tab(h, bidi_public_url.as_ptr(), &mut tab_id) };
    assert!(
        bidi_status == FfiStatus::Ok as i32 || bidi_status == FfiStatus::NavigationBlocked as i32,
        "bidi URL must not panic: {bidi_status}"
    );
    if bidi_status == FfiStatus::Ok as i32 {
        assert_eq!(
            unsafe { browser_app_close_tab(h, tab_id) },
            FfiStatus::Ok as i32
        );
    }

    let long_rationale = CString::new(format!("Approved \u{202E} {long_segment}")).unwrap();
    let mut preauth_out: *mut c_char = ptr::null_mut();
    assert_eq!(
        unsafe {
            browser_app_submit_preauth_decision(
                h,
                valid_origin.as_ptr(),
                valid_action.as_ptr(),
                BROWSER_APP_PREAUTH_ALLOW_ONCE,
                0,
                BROWSER_APP_RISK_LOW,
                long_rationale.as_ptr(),
                &mut preauth_out,
            )
        },
        FfiStatus::Ok as i32
    );
    let preauth_json = take_json(preauth_out);
    assert_eq!(preauth_json["granted"], true);

    assert_valid_accessibility_snapshot(hc, 1);
    guard.destroy();
}

// ================================================================================================
// 3. Numeric, geometry & enum-discriminant fuzzing across Desktop, Tablet, and Phone profiles
// ================================================================================================

#[test]
fn numeric_geometry_and_enum_discriminant_fuzzing_across_device_profiles() {
    let valid_origin = CString::new("https://example.org").expect("valid CString");
    let valid_action = CString::new("form.submit").expect("valid CString");
    let valid_rationale = CString::new("Fuzz test rationale").expect("valid CString");

    // 3a. Out-of-range enum discriminants on browser_app_create.
    for bad_host in [3u32, 4, 99, 10_000, u32::MAX] {
        let mut handle: *mut BrowserAppHandle = ptr::dangling_mut::<BrowserAppHandle>();
        assert_eq!(
            unsafe {
                browser_app_create(
                    bad_host,
                    BROWSER_APP_MODE_HEADLESS,
                    1280,
                    720,
                    1.0,
                    &mut handle,
                )
            },
            FfiStatus::InvalidArgument as i32
        );
        assert!(handle.is_null());
    }
    for bad_mode in [2u32, 3, 99, u32::MAX] {
        let mut handle: *mut BrowserAppHandle = ptr::dangling_mut::<BrowserAppHandle>();
        assert_eq!(
            unsafe {
                browser_app_create(
                    BROWSER_APP_HOST_DESKTOP,
                    bad_mode,
                    1280,
                    720,
                    1.0,
                    &mut handle,
                )
            },
            FfiStatus::InvalidArgument as i32
        );
        assert!(handle.is_null());
    }

    // 3b. Extreme viewport/DPR values on browser_app_create (must clamp cleanly without panic).
    for (w, h, dpr) in [
        (0, 0, 0.0),
        (0, 844, -3.0),
        (u32::MAX, u32::MAX, f32::NAN),
        (1440, 900, f32::INFINITY),
        (390, 844, f32::NEG_INFINITY),
        (820, 1180, f32::MAX),
        (1, 1, f32::MIN_POSITIVE),
    ] {
        let guard = HandleGuard::create(BROWSER_APP_HOST_ANDROID, BROWSER_APP_MODE_GUI, w, h, dpr);
        let mut status_ptr: *mut c_char = ptr::null_mut();
        assert_eq!(
            unsafe { browser_app_status_summary_json(guard.as_ptr(), &mut status_ptr) },
            FfiStatus::Ok as i32
        );
        let summary = take_json(status_ptr);
        assert_eq!(summary["host_target"], "android");
        assert_valid_accessibility_snapshot(guard.as_ptr(), 1);
        guard.destroy();
    }

    // 3c. Cross-device profile matrix: Desktop, Tablet (Portrait & Landscape), Phone (Portrait & Landscape)
    // across Desktop, Android, and iOS host targets.
    let device_profiles = [
        (
            "desktop_landscape",
            BROWSER_APP_HOST_DESKTOP,
            1440u32,
            900u32,
            1.0f32,
            BROWSER_APP_ORIENTATION_LANDSCAPE,
            "desktop_multi_pane",
        ),
        (
            "tablet_portrait",
            BROWSER_APP_HOST_IOS,
            820u32,
            1180u32,
            2.0f32,
            BROWSER_APP_ORIENTATION_PORTRAIT,
            "tablet_split_view",
        ),
        (
            "tablet_landscape",
            BROWSER_APP_HOST_ANDROID,
            1180u32,
            820u32,
            2.0f32,
            BROWSER_APP_ORIENTATION_LANDSCAPE,
            "tablet_split_view",
        ),
        (
            "phone_portrait",
            BROWSER_APP_HOST_IOS,
            390u32,
            844u32,
            3.0f32,
            BROWSER_APP_ORIENTATION_PORTRAIT,
            "phone_compact_single_pane",
        ),
        (
            "phone_landscape",
            BROWSER_APP_HOST_ANDROID,
            390u32,
            844u32,
            2.75f32,
            BROWSER_APP_ORIENTATION_LANDSCAPE,
            "phone_compact_single_pane",
        ),
    ];

    for (label, host, w, h, dpr, orient, expected_layout) in device_profiles {
        let mut guard = HandleGuard::create(host, BROWSER_APP_MODE_GUI, w, h, dpr);
        let handle = guard.as_mut_ptr();

        // Valid viewport geometry update.
        let mut geom_ptr: *mut c_char = ptr::null_mut();
        assert_eq!(
            unsafe {
                browser_app_update_viewport_geometry_json(
                    handle,
                    w,
                    h,
                    dpr,
                    24,
                    12,
                    34,
                    12,
                    orient,
                    &mut geom_ptr,
                )
            },
            FfiStatus::Ok as i32,
            "valid geometry update failed for profile {label}"
        );
        let geom = take_json(geom_ptr);
        assert_eq!(
            geom["layout"]["mode"], expected_layout,
            "unexpected layout mode for profile {label}"
        );
        let eff_w = geom["layout"]["viewport"]["width"].as_u64().unwrap() as f32;
        let eff_h = geom["layout"]["viewport"]["height"].as_u64().unwrap() as f32;

        // Out-of-range discriminants on hot_swap, geometry orientation, swipe direction, pointer
        // button, preauth decision, and risk level must all return InvalidArgument.
        for bad_disc in [99u32, 255, u32::MAX] {
            assert_eq!(
                unsafe { browser_app_hot_swap_mode(handle, bad_disc) },
                FfiStatus::InvalidArgument as i32
            );

            let mut out_ptr: *mut c_char = ptr::dangling_mut::<c_char>();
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
                        bad_disc,
                        &mut out_ptr,
                    )
                },
                FfiStatus::InvalidArgument as i32
            );
            assert!(out_ptr.is_null());

            out_ptr = ptr::dangling_mut::<c_char>();
            assert_eq!(
                unsafe { browser_app_dispatch_touch_swipe(handle, bad_disc, 48.0, &mut out_ptr) },
                FfiStatus::InvalidArgument as i32
            );
            assert!(out_ptr.is_null());

            out_ptr = ptr::dangling_mut::<c_char>();
            assert_eq!(
                unsafe {
                    browser_app_dispatch_pointer_click(handle, 1.0, 1.0, bad_disc, &mut out_ptr)
                },
                FfiStatus::InvalidArgument as i32
            );
            assert!(out_ptr.is_null());

            out_ptr = ptr::dangling_mut::<c_char>();
            assert_eq!(
                unsafe {
                    browser_app_submit_preauth_decision(
                        handle,
                        valid_origin.as_ptr(),
                        valid_action.as_ptr(),
                        bad_disc,
                        1,
                        BROWSER_APP_RISK_MEDIUM,
                        valid_rationale.as_ptr(),
                        &mut out_ptr,
                    )
                },
                FfiStatus::InvalidArgument as i32
            );
            assert!(out_ptr.is_null());

            out_ptr = ptr::dangling_mut::<c_char>();
            assert_eq!(
                unsafe {
                    browser_app_submit_preauth_decision(
                        handle,
                        valid_origin.as_ptr(),
                        valid_action.as_ptr(),
                        BROWSER_APP_PREAUTH_ALLOW_ONCE,
                        0,
                        bad_disc,
                        valid_rationale.as_ptr(),
                        &mut out_ptr,
                    )
                },
                FfiStatus::InvalidArgument as i32
            );
            assert!(out_ptr.is_null());
        }

        // Exact off-by-one discriminants just past each enum's upper bound.
        let mut out_ptr: *mut c_char = ptr::null_mut();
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
                    2,
                    &mut out_ptr,
                )
            },
            FfiStatus::InvalidArgument as i32
        );
        assert_eq!(
            unsafe { browser_app_dispatch_touch_swipe(handle, 4, 32.0, &mut out_ptr) },
            FfiStatus::InvalidArgument as i32
        );
        assert_eq!(
            unsafe { browser_app_dispatch_pointer_click(handle, 1.0, 1.0, 3, &mut out_ptr) },
            FfiStatus::InvalidArgument as i32
        );
        assert_eq!(
            unsafe {
                browser_app_submit_preauth_decision(
                    handle,
                    valid_origin.as_ptr(),
                    valid_action.as_ptr(),
                    5,
                    1,
                    BROWSER_APP_RISK_LOW,
                    valid_rationale.as_ptr(),
                    &mut out_ptr,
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
                    4,
                    valid_rationale.as_ptr(),
                    &mut out_ptr,
                )
            },
            FfiStatus::InvalidArgument as i32
        );

        // Extreme invalid viewport geometry inputs must be rejected with InvalidArgument.
        for (bw, bh, bdpr) in [
            (0, h, dpr),
            (w, 0, dpr),
            (0, 0, dpr),
            (w, h, 0.0),
            (w, h, -0.0),
            (w, h, -1.5),
            (w, h, f32::NAN),
            (w, h, f32::INFINITY),
            (w, h, f32::NEG_INFINITY),
        ] {
            let mut out: *mut c_char = ptr::dangling_mut::<c_char>();
            assert_eq!(
                unsafe {
                    browser_app_update_viewport_geometry_json(
                        handle, bw, bh, bdpr, 0, 0, 0, 0, orient, &mut out,
                    )
                },
                FfiStatus::InvalidArgument as i32
            );
            assert!(out.is_null());
        }

        // Extreme touch tap & pointer click coordinates: NaN, Inf, negative, out-of-bounds.
        for (x, y) in [
            (f32::NAN, 10.0),
            (10.0, f32::NAN),
            (f32::INFINITY, 10.0),
            (10.0, f32::NEG_INFINITY),
            (-0.001, 10.0),
            (10.0, -0.001),
            (eff_w + 1.0, 10.0),
            (10.0, eff_h + 1.0),
            (f32::MAX, f32::MAX),
        ] {
            let mut out: *mut c_char = ptr::dangling_mut::<c_char>();
            assert_eq!(
                unsafe { browser_app_dispatch_touch_tap(handle, x, y, u32::MAX, &mut out) },
                FfiStatus::InvalidArgument as i32
            );
            assert!(out.is_null());

            out = ptr::dangling_mut::<c_char>();
            assert_eq!(
                unsafe {
                    browser_app_dispatch_pointer_click(
                        handle,
                        x,
                        y,
                        BROWSER_APP_POINTER_MIDDLE,
                        &mut out,
                    )
                },
                FfiStatus::InvalidArgument as i32
            );
            assert!(out.is_null());
        }

        // Boundary valid coordinates (0.0, 0.0) and (eff_w, eff_h) must succeed without panic.
        for (x, y) in [(0.0, 0.0), (eff_w, eff_h)] {
            let mut out: *mut c_char = ptr::null_mut();
            assert_eq!(
                unsafe { browser_app_dispatch_touch_tap(handle, x, y, u32::MAX, &mut out) },
                FfiStatus::Ok as i32
            );
            let _ = take_json(out);

            assert_eq!(
                unsafe {
                    browser_app_dispatch_pointer_click(
                        handle,
                        x,
                        y,
                        BROWSER_APP_POINTER_SECONDARY,
                        &mut out,
                    )
                },
                FfiStatus::Ok as i32
            );
            let _ = take_json(out);
        }

        // Touch swipe extreme distances: invalid rejected, extreme finite accepted cleanly.
        for bad_dist in [-0.001, -100.0, f32::NAN, f32::INFINITY, f32::NEG_INFINITY] {
            let mut out: *mut c_char = ptr::dangling_mut::<c_char>();
            assert_eq!(
                unsafe {
                    browser_app_dispatch_touch_swipe(
                        handle,
                        BROWSER_APP_SWIPE_DOWN,
                        bad_dist,
                        &mut out,
                    )
                },
                FfiStatus::InvalidArgument as i32
            );
            assert!(out.is_null());
        }
        for valid_dist in [0.0, f32::MIN_POSITIVE, 10_000.0, f32::MAX] {
            let mut out: *mut c_char = ptr::null_mut();
            assert_eq!(
                unsafe {
                    browser_app_dispatch_touch_swipe(
                        handle,
                        BROWSER_APP_SWIPE_UP,
                        valid_dist,
                        &mut out,
                    )
                },
                FfiStatus::Ok as i32
            );
            let _ = take_json(out);
        }

        // Extreme clamping on browser_app_handle_viewport_resize (0, u32::MAX, NaN, ±Inf, u32::MAX safe area).
        for (rw, rh, rdpr, safe) in [
            (0, 0, f32::NAN, u32::MAX),
            (u32::MAX, u32::MAX, f32::INFINITY, u32::MAX),
            (1, 1, f32::NEG_INFINITY, 0),
            (w, h, -5.0, 500),
        ] {
            assert_eq!(
                unsafe {
                    browser_app_handle_viewport_resize(handle, rw, rh, rdpr, safe, safe, safe, safe)
                },
                FfiStatus::Ok as i32
            );
        }

        // Extreme valid positive finite geometry on update_viewport_geometry_json.
        let mut extreme_geom: *mut c_char = ptr::null_mut();
        assert_eq!(
            unsafe {
                browser_app_update_viewport_geometry_json(
                    handle,
                    u32::MAX,
                    u32::MAX,
                    f32::MAX,
                    u32::MAX,
                    u32::MAX,
                    u32::MAX,
                    u32::MAX,
                    orient,
                    &mut extreme_geom,
                )
            },
            FfiStatus::Ok as i32
        );
        let parsed_extreme = take_json(extreme_geom);
        assert!(parsed_extreme["layout"].is_object());

        // AllowTimes with count = 0 rejected; count = u32::MAX accepted cleanly without overflow.
        let mut preauth_ptr: *mut c_char = ptr::null_mut();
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
                    &mut preauth_ptr,
                )
            },
            FfiStatus::InvalidArgument as i32
        );
        assert!(preauth_ptr.is_null());

        assert_eq!(
            unsafe {
                browser_app_submit_preauth_decision(
                    handle,
                    valid_origin.as_ptr(),
                    valid_action.as_ptr(),
                    BROWSER_APP_PREAUTH_ALLOW_TIMES,
                    u32::MAX,
                    BROWSER_APP_RISK_CRITICAL,
                    valid_rationale.as_ptr(),
                    &mut preauth_ptr,
                )
            },
            FfiStatus::Ok as i32
        );
        let max_times = take_json(preauth_ptr);
        assert_eq!(max_times["granted"], true);

        assert_valid_accessibility_snapshot(guard.as_ptr(), 1);
        guard.destroy();
    }
}

// ================================================================================================
// 4. Multi-instance concurrent isolation & WCAG 2.2 accessibility snapshot integrity
// ================================================================================================

#[test]
fn multi_instance_concurrent_isolation_and_accessibility_integrity() {
    struct WorkerSpec {
        host: u32,
        expected_host_str: &'static str,
        initial_mode: u32,
        width: u32,
        height: u32,
        dpr: f32,
        orientation: u32,
        extra_urls: &'static [&'static str],
        trigger_emergency_stop: bool,
        preauth_decision: u32,
    }

    let specs = [
        WorkerSpec {
            host: BROWSER_APP_HOST_DESKTOP,
            expected_host_str: "desktop",
            initial_mode: BROWSER_APP_MODE_GUI,
            width: 1440,
            height: 900,
            dpr: 1.0,
            orientation: BROWSER_APP_ORIENTATION_LANDSCAPE,
            extra_urls: &["https://www.rust-lang.org", "https://crates.io"],
            trigger_emergency_stop: false,
            preauth_decision: BROWSER_APP_PREAUTH_ALLOW_FOR_SESSION,
        },
        WorkerSpec {
            host: BROWSER_APP_HOST_ANDROID,
            expected_host_str: "android",
            initial_mode: BROWSER_APP_MODE_HEADLESS,
            width: 412,
            height: 915,
            dpr: 2.75,
            orientation: BROWSER_APP_ORIENTATION_PORTRAIT,
            extra_urls: &["https://docs.rs"],
            trigger_emergency_stop: true,
            preauth_decision: BROWSER_APP_PREAUTH_ALLOW_ONCE,
        },
        WorkerSpec {
            host: BROWSER_APP_HOST_IOS,
            expected_host_str: "ios",
            initial_mode: BROWSER_APP_MODE_GUI,
            width: 820,
            height: 1180,
            dpr: 2.0,
            orientation: BROWSER_APP_ORIENTATION_PORTRAIT,
            extra_urls: &[
                "https://example.org",
                "https://example.com",
                "https://example.net",
            ],
            trigger_emergency_stop: false,
            preauth_decision: BROWSER_APP_PREAUTH_ALLOW_PERMANENTLY,
        },
        WorkerSpec {
            host: BROWSER_APP_HOST_IOS,
            expected_host_str: "ios",
            initial_mode: BROWSER_APP_MODE_HEADLESS,
            width: 390,
            height: 844,
            dpr: 3.0,
            orientation: BROWSER_APP_ORIENTATION_LANDSCAPE,
            extra_urls: &[],
            trigger_emergency_stop: true,
            preauth_decision: BROWSER_APP_PREAUTH_DENY,
        },
    ];

    let worker_count = specs.len();
    thread::scope(|scope| {
        let handles: Vec<_> = specs
            .iter()
            .enumerate()
            .map(|(idx, spec)| {
                scope.spawn(move || {
                    let mut guard = HandleGuard::create(
                        spec.host,
                        spec.initial_mode,
                        spec.width,
                        spec.height,
                        spec.dpr,
                    );
                    let h = guard.as_mut_ptr();
                    let hc = guard.as_ptr();

                    // Apply device geometry.
                    let mut geom_ptr: *mut c_char = ptr::null_mut();
                    assert_eq!(
                        unsafe {
                            browser_app_update_viewport_geometry_json(
                                h,
                                spec.width,
                                spec.height,
                                spec.dpr,
                                20,
                                0,
                                20,
                                0,
                                spec.orientation,
                                &mut geom_ptr,
                            )
                        },
                        FfiStatus::Ok as i32
                    );
                    let _ = take_json(geom_ptr);

                    // Open per-instance tabs.
                    for url in spec.extra_urls {
                        let c_url = CString::new(*url).expect("valid URL");
                        let mut tab_id = 0u64;
                        assert_eq!(
                            unsafe { browser_app_open_tab(h, c_url.as_ptr(), &mut tab_id) },
                            FfiStatus::Ok as i32
                        );
                        assert!(tab_id > 1);
                    }

                    // Interleave adversarial calls on this handle to ensure fault containment.
                    let bad_utf8: [u8; 3] = [0xFF, 0xFE, 0x00];
                    let mut bad_tab = 99u64;
                    assert_eq!(
                        unsafe {
                            browser_app_open_tab(
                                h,
                                bad_utf8.as_ptr().cast::<c_char>(),
                                &mut bad_tab,
                            )
                        },
                        FfiStatus::InvalidUtf8 as i32
                    );
                    let cred_url = CString::new(format!(
                        "https://worker{idx}:topsecret-{idx}@example.org/?api_key=sk-worker-{idx}"
                    ))
                    .unwrap();
                    assert_eq!(
                        unsafe { browser_app_open_tab(h, cred_url.as_ptr(), &mut bad_tab) },
                        FfiStatus::NavigationBlocked as i32
                    );
                    let mut out_ptr: *mut c_char = ptr::null_mut();
                    assert_eq!(
                        unsafe {
                            browser_app_dispatch_touch_tap(
                                h,
                                f32::NAN,
                                f32::INFINITY,
                                0,
                                &mut out_ptr,
                            )
                        },
                        FfiStatus::InvalidArgument as i32
                    );
                    assert!(out_ptr.is_null());

                    // Emergency stop on selected workers only.
                    if spec.trigger_emergency_stop {
                        assert_eq!(
                            unsafe { browser_app_emergency_stop(h) },
                            FfiStatus::Ok as i32
                        );
                    }

                    // Submit per-worker pre-auth decision.
                    let origin = CString::new(format!("https://worker-{idx}.example.org")).unwrap();
                    let action = CString::new("form.submit").unwrap();
                    let rationale = CString::new(format!("Worker {idx} decision")).unwrap();
                    let mut preauth_ptr: *mut c_char = ptr::null_mut();
                    assert_eq!(
                        unsafe {
                            browser_app_submit_preauth_decision(
                                h,
                                origin.as_ptr(),
                                action.as_ptr(),
                                spec.preauth_decision,
                                0,
                                BROWSER_APP_RISK_HIGH,
                                rationale.as_ptr(),
                                &mut preauth_ptr,
                            )
                        },
                        FfiStatus::Ok as i32
                    );
                    let preauth = take_json(preauth_ptr);
                    assert_eq!(
                        preauth["granted"],
                        spec.preauth_decision != BROWSER_APP_PREAUTH_DENY
                    );

                    // Verify isolated state: tab count, host target, handoff mode, and no cross-handle leakage.
                    let expected_tabs = 1 + spec.extra_urls.len();
                    let mut tab_count = 0u64;
                    assert_eq!(
                        unsafe { browser_app_tab_count(hc, &mut tab_count) },
                        FfiStatus::Ok as i32
                    );
                    assert_eq!(tab_count as usize, expected_tabs);

                    let mut handoff_mode = 99u32;
                    assert_eq!(
                        unsafe { browser_app_handoff_mode(hc, &mut handoff_mode) },
                        FfiStatus::Ok as i32
                    );
                    let expected_handoff = if spec.trigger_emergency_stop
                        && spec.preauth_decision == BROWSER_APP_PREAUTH_DENY
                    {
                        BROWSER_APP_HANDOFF_HUMAN
                    } else if spec.initial_mode == BROWSER_APP_MODE_HEADLESS {
                        BROWSER_APP_HANDOFF_AI_AGENT
                    } else {
                        BROWSER_APP_HANDOFF_HUMAN
                    };
                    assert_eq!(handoff_mode, expected_handoff);

                    let snapshots = fetch_all_json_snapshots(hc);
                    let status_val: Value = serde_json::from_str(&snapshots[1]).unwrap();
                    assert_eq!(status_val["host_target"], spec.expected_host_str);
                    assert_eq!(status_val["active_tab_count"], expected_tabs);

                    // Ensure no secrets from any worker leaked into this worker's JSON outputs.
                    for other_idx in 0..worker_count {
                        let secret_a = format!("topsecret-{other_idx}");
                        let secret_b = format!("sk-worker-{other_idx}");
                        for blob in &snapshots {
                            assert!(!blob.contains(&secret_a));
                            assert!(!blob.contains(&secret_b));
                        }
                    }

                    // Verify WCAG 2.2 AccessibilitySnapshot remains well-formed after adversarial stress.
                    assert_valid_accessibility_snapshot(hc, expected_tabs);

                    // Cleanly destroy handle.
                    guard.destroy();
                })
            })
            .collect();

        for handle in handles {
            handle.join().expect("worker thread must not panic");
        }
    });
}

// ================================================================================================
// 5. Viewport RGBA rendering, byte buffer deallocation & scroll viewport C-ABI safety
// ================================================================================================

#[test]
fn adversarial_viewport_rgba_render_bytes_free_and_scroll() {
    // 5a. browser_app_bytes_free(null, *) must fail closed with NullPointer.
    assert_eq!(
        unsafe { browser_app_bytes_free(ptr::null_mut(), 0) },
        FfiStatus::NullPointer as i32
    );
    assert_eq!(
        unsafe { browser_app_bytes_free(ptr::null_mut(), 4096) },
        FfiStatus::NullPointer as i32
    );

    // 5b. browser_app_render_viewport_rgba null handle and null out-pointer combinations.
    let mut rgba_ptr: *mut u8 = ptr::dangling_mut::<u8>();
    let mut rgba_len: usize = 0xDEAD_BEEF;
    let mut out_w: u32 = 1234;
    let mut out_h: u32 = 5678;
    assert_eq!(
        unsafe {
            browser_app_render_viewport_rgba(
                ptr::null_mut(),
                320,
                240,
                &mut rgba_ptr,
                &mut rgba_len,
                &mut out_w,
                &mut out_h,
            )
        },
        FfiStatus::NullPointer as i32
    );
    assert!(rgba_ptr.is_null());
    assert_eq!(rgba_len, 0);
    assert_eq!(out_w, 0);
    assert_eq!(out_h, 0);

    assert_eq!(
        unsafe {
            browser_app_render_viewport_rgba(
                ptr::null_mut(),
                320,
                240,
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null_mut(),
            )
        },
        FfiStatus::NullPointer as i32
    );

    // 5c. browser_app_scroll_viewport null handle with non-null and null optional outputs.
    let mut scroll_x: f32 = 42.0;
    let mut scroll_y: f32 = 84.0;
    assert_eq!(
        unsafe {
            browser_app_scroll_viewport(ptr::null_mut(), 0.0, 16.0, &mut scroll_x, &mut scroll_y)
        },
        FfiStatus::NullPointer as i32
    );
    assert_eq!(scroll_x, 0.0);
    assert_eq!(scroll_y, 0.0);
    assert_eq!(
        unsafe {
            browser_app_scroll_viewport(
                ptr::null_mut(),
                0.0,
                16.0,
                ptr::null_mut(),
                ptr::null_mut(),
            )
        },
        FfiStatus::NullPointer as i32
    );

    // Valid Android GUI handle for runtime viewport rendering and scroll tests.
    let mut guard = HandleGuard::create(
        BROWSER_APP_HOST_ANDROID,
        BROWSER_APP_MODE_GUI,
        360,
        640,
        2.0,
    );
    let h = guard.as_mut_ptr();

    // 5d. Each individual null output pointer on browser_app_render_viewport_rgba must fail closed
    // and zero all non-null sibling output pointers.
    for null_slot in 0..4 {
        rgba_ptr = ptr::dangling_mut::<u8>();
        rgba_len = 999;
        out_w = 111;
        out_h = 222;
        let status = unsafe {
            browser_app_render_viewport_rgba(
                h,
                128,
                96,
                if null_slot == 0 {
                    ptr::null_mut()
                } else {
                    &mut rgba_ptr
                },
                if null_slot == 1 {
                    ptr::null_mut()
                } else {
                    &mut rgba_len
                },
                if null_slot == 2 {
                    ptr::null_mut()
                } else {
                    &mut out_w
                },
                if null_slot == 3 {
                    ptr::null_mut()
                } else {
                    &mut out_h
                },
            )
        };
        assert_eq!(status, FfiStatus::NullPointer as i32);
        if null_slot != 0 {
            assert!(rgba_ptr.is_null());
        }
        if null_slot != 1 {
            assert_eq!(rgba_len, 0);
        }
        if null_slot != 2 {
            assert_eq!(out_w, 0);
        }
        if null_slot != 3 {
            assert_eq!(out_h, 0);
        }
    }

    // 5e. Zero dimensions on browser_app_render_viewport_rgba must return InvalidArgument.
    for (zw, zh) in [(0u32, 240u32), (320u32, 0u32), (0u32, 0u32)] {
        rgba_ptr = ptr::dangling_mut::<u8>();
        rgba_len = 777;
        out_w = 333;
        out_h = 444;
        assert_eq!(
            unsafe {
                browser_app_render_viewport_rgba(
                    h,
                    zw,
                    zh,
                    &mut rgba_ptr,
                    &mut rgba_len,
                    &mut out_w,
                    &mut out_h,
                )
            },
            FfiStatus::InvalidArgument as i32
        );
        assert!(rgba_ptr.is_null());
        assert_eq!(rgba_len, 0);
        assert_eq!(out_w, 0);
        assert_eq!(out_h, 0);
    }

    // 5f. Non-finite scroll deltas must return InvalidArgument and reset output offsets to 0.0.
    for (dx, dy) in [
        (f32::NAN, 0.0),
        (0.0, f32::NAN),
        (f32::INFINITY, 0.0),
        (0.0, f32::INFINITY),
        (f32::NEG_INFINITY, 0.0),
        (0.0, f32::NEG_INFINITY),
        (f32::NAN, f32::INFINITY),
    ] {
        scroll_x = 12.5;
        scroll_y = 34.5;
        assert_eq!(
            unsafe { browser_app_scroll_viewport(h, dx, dy, &mut scroll_x, &mut scroll_y) },
            FfiStatus::InvalidArgument as i32
        );
        assert_eq!(scroll_x, 0.0);
        assert_eq!(scroll_y, 0.0);
    }

    // 5g. Valid finite scroll deltas (including null optional outputs and clamping extremes).
    for (dx, dy) in [
        (0.0f32, 0.0f32),
        (0.0, 120.0),
        (0.0, -500.0),
        (16.0, 64.0),
        (f32::MAX, f32::MAX),
        (f32::MIN, f32::MIN),
    ] {
        scroll_x = -1.0;
        scroll_y = -1.0;
        assert_eq!(
            unsafe { browser_app_scroll_viewport(h, dx, dy, &mut scroll_x, &mut scroll_y) },
            FfiStatus::Ok as i32
        );
        assert!(scroll_x.is_finite() && scroll_x >= 0.0);
        assert!(scroll_y.is_finite() && scroll_y >= 0.0);

        assert_eq!(
            unsafe { browser_app_scroll_viewport(h, dx, dy, ptr::null_mut(), ptr::null_mut()) },
            FfiStatus::Ok as i32
        );
    }

    // 5h. Valid RGBA viewport frames across multiple sizes, followed by browser_app_bytes_free.
    for (req_w, req_h) in [(1u32, 1u32), (64u32, 48u32), (320u32, 240u32)] {
        rgba_ptr = ptr::null_mut();
        rgba_len = 0;
        out_w = 0;
        out_h = 0;
        assert_eq!(
            unsafe {
                browser_app_render_viewport_rgba(
                    h,
                    req_w,
                    req_h,
                    &mut rgba_ptr,
                    &mut rgba_len,
                    &mut out_w,
                    &mut out_h,
                )
            },
            FfiStatus::Ok as i32
        );
        assert!(!rgba_ptr.is_null());
        assert!(out_w > 0 && out_h > 0);
        let expected_len = (out_w as usize)
            .checked_mul(out_h as usize)
            .and_then(|pixels| pixels.checked_mul(4))
            .expect("RGBA byte length must not overflow");
        assert_eq!(rgba_len, expected_len);

        // Verify the returned pixel slice is readable across its full length.
        let pixels = unsafe { std::slice::from_raw_parts(rgba_ptr, rgba_len) };
        assert_eq!(pixels.len(), expected_len);

        assert_eq!(
            unsafe { browser_app_bytes_free(rgba_ptr, rgba_len) },
            FfiStatus::Ok as i32
        );
    }

    guard.destroy();
}
