//! Integration tests for `browser_app_dispatch_accessibility_action` C-ABI entrypoint.
//!
//! Verifies fail-closed pointer, discriminant, and UTF-8 validation, `SetValue` null/empty/valid
//! handling, tab-tree expand/collapse, and end-to-end JSON outcome serialization freed cleanly via
//! `browser_app_string_free`.

use std::ffi::{CStr, CString, c_char};
use std::ptr;

use browser_app_ffi::{
    BROWSER_APP_A11Y_ACTION_CLICK, BROWSER_APP_A11Y_ACTION_COLLAPSE,
    BROWSER_APP_A11Y_ACTION_EXPAND, BROWSER_APP_A11Y_ACTION_FOCUS,
    BROWSER_APP_A11Y_ACTION_SCROLL_INTO_VIEW, BROWSER_APP_A11Y_ACTION_SET_VALUE,
    BROWSER_APP_HOST_ANDROID, BROWSER_APP_MODE_GUI, BrowserAppHandle, FfiStatus,
    browser_app_accessibility_snapshot_json, browser_app_create, browser_app_destroy,
    browser_app_dispatch_accessibility_action, browser_app_open_tab, browser_app_string_free,
};
use browser_ui::{AccessibilitySnapshot, VIEWPORT_NODE_ID_BASE};
use serde_json::Value;

const TAB_NODE_BASE: u64 = 1_000_000;

fn create_android_handle() -> *mut BrowserAppHandle {
    let mut handle: *mut BrowserAppHandle = ptr::null_mut();
    let status = unsafe {
        browser_app_create(
            BROWSER_APP_HOST_ANDROID,
            BROWSER_APP_MODE_GUI,
            390,
            844,
            3.0,
            &mut handle,
        )
    };
    assert_eq!(status, FfiStatus::Ok as i32);
    assert!(!handle.is_null());
    handle
}

fn take_json(ptr: *mut c_char) -> Value {
    assert!(!ptr.is_null(), "expected non-null JSON C string pointer");
    let text = unsafe { CStr::from_ptr(ptr) }
        .to_str()
        .expect("FFI JSON output must be valid UTF-8")
        .to_owned();
    assert_eq!(
        unsafe { browser_app_string_free(ptr) },
        FfiStatus::Ok as i32
    );
    serde_json::from_str(&text).expect("FFI output must be valid JSON")
}

#[test]
fn fail_closed_null_pointers_invalid_discriminants_and_invalid_utf8() {
    let handle = create_android_handle();
    let mut out_json: *mut c_char = ptr::null_mut();
    let valid_text = CString::new("Rust Browser").expect("valid C string");
    let bad_utf8: [u8; 3] = [0xFF, 0xFE, 0x00];
    let bad_utf8_ptr = bad_utf8.as_ptr().cast::<c_char>();

    // Null out_outcome_json pointer (with valid or null handle).
    assert_eq!(
        unsafe {
            browser_app_dispatch_accessibility_action(
                ptr::null_mut(),
                1,
                BROWSER_APP_A11Y_ACTION_CLICK,
                ptr::null(),
                ptr::null_mut(),
            )
        },
        FfiStatus::NullPointer as i32
    );
    assert_eq!(
        unsafe {
            browser_app_dispatch_accessibility_action(
                handle,
                1,
                BROWSER_APP_A11Y_ACTION_CLICK,
                ptr::null(),
                ptr::null_mut(),
            )
        },
        FfiStatus::NullPointer as i32
    );

    // Null handle with valid out_outcome_json writes NULL and returns NullPointer.
    assert_eq!(
        unsafe {
            browser_app_dispatch_accessibility_action(
                ptr::null_mut(),
                1,
                BROWSER_APP_A11Y_ACTION_FOCUS,
                ptr::null(),
                &mut out_json,
            )
        },
        FfiStatus::NullPointer as i32
    );
    assert!(out_json.is_null());

    // Invalid action discriminants (negative and out-of-range) fail closed.
    for invalid_action in [-1, 6, 42, i32::MIN, i32::MAX] {
        assert_eq!(
            unsafe {
                browser_app_dispatch_accessibility_action(
                    handle,
                    1,
                    invalid_action,
                    ptr::null(),
                    &mut out_json,
                )
            },
            FfiStatus::InvalidArgument as i32
        );
        assert!(out_json.is_null());
    }

    // SetValue with null value_utf8 fails closed with NullPointer.
    assert_eq!(
        unsafe {
            browser_app_dispatch_accessibility_action(
                handle,
                VIEWPORT_NODE_ID_BASE + 1,
                BROWSER_APP_A11Y_ACTION_SET_VALUE,
                ptr::null(),
                &mut out_json,
            )
        },
        FfiStatus::NullPointer as i32
    );
    assert!(out_json.is_null());

    // Invalid UTF-8 value_utf8 fails closed with InvalidUtf8 on SetValue and non-SetValue actions.
    assert_eq!(
        unsafe {
            browser_app_dispatch_accessibility_action(
                handle,
                VIEWPORT_NODE_ID_BASE + 1,
                BROWSER_APP_A11Y_ACTION_SET_VALUE,
                bad_utf8_ptr,
                &mut out_json,
            )
        },
        FfiStatus::InvalidUtf8 as i32
    );
    assert!(out_json.is_null());

    assert_eq!(
        unsafe {
            browser_app_dispatch_accessibility_action(
                handle,
                VIEWPORT_NODE_ID_BASE + 1,
                BROWSER_APP_A11Y_ACTION_FOCUS,
                bad_utf8_ptr,
                &mut out_json,
            )
        },
        FfiStatus::InvalidUtf8 as i32
    );
    assert!(out_json.is_null());

    // Valid UTF-8 on SetValue succeeds and returns structured JSON.
    assert_eq!(
        unsafe {
            browser_app_dispatch_accessibility_action(
                handle,
                VIEWPORT_NODE_ID_BASE + 1,
                BROWSER_APP_A11Y_ACTION_SET_VALUE,
                valid_text.as_ptr(),
                &mut out_json,
            )
        },
        FfiStatus::Ok as i32
    );
    let parsed = take_json(out_json);
    assert_eq!(parsed["action"], "set_value");
    assert!(parsed["outcome"].is_object() || parsed["outcome"].is_string());
    assert!(parsed["focus_target"].is_object());
    assert!(parsed["latest_announcement"].is_object());
    assert_eq!(parsed["snapshot_revision"].as_u64(), Some(1));

    assert_eq!(unsafe { browser_app_destroy(handle) }, FfiStatus::Ok as i32);
}

#[test]
fn set_value_empty_and_valid_and_all_actions_return_monotonic_revision() {
    let handle = create_android_handle();
    let url = CString::new("https://example.com").expect("valid URL");
    let mut tab_id: u64 = 0;
    assert_eq!(
        unsafe { browser_app_open_tab(handle, url.as_ptr(), &mut tab_id) },
        FfiStatus::Ok as i32
    );
    assert!(tab_id > 0);

    let empty_text = CString::new("").expect("empty C string");
    let non_empty_text = CString::new("search query").expect("valid C string");

    let calls: &[(u64, i32, *const c_char, &str)] = &[
        (
            VIEWPORT_NODE_ID_BASE + 10,
            BROWSER_APP_A11Y_ACTION_FOCUS,
            ptr::null(),
            "focus",
        ),
        (
            VIEWPORT_NODE_ID_BASE + 10,
            BROWSER_APP_A11Y_ACTION_CLICK,
            ptr::null(),
            "click",
        ),
        (
            VIEWPORT_NODE_ID_BASE + 10,
            BROWSER_APP_A11Y_ACTION_SCROLL_INTO_VIEW,
            ptr::null(),
            "scroll_into_view",
        ),
        (
            VIEWPORT_NODE_ID_BASE + 10,
            BROWSER_APP_A11Y_ACTION_SET_VALUE,
            empty_text.as_ptr(),
            "set_value",
        ),
        (
            VIEWPORT_NODE_ID_BASE + 10,
            BROWSER_APP_A11Y_ACTION_SET_VALUE,
            non_empty_text.as_ptr(),
            "set_value",
        ),
        (
            TAB_NODE_BASE + tab_id,
            BROWSER_APP_A11Y_ACTION_COLLAPSE,
            ptr::null(),
            "collapse",
        ),
        (
            TAB_NODE_BASE + tab_id,
            BROWSER_APP_A11Y_ACTION_EXPAND,
            ptr::null(),
            "expand",
        ),
    ];

    let mut previous_revision = 0u64;
    for &(target_id, action, value_ptr, expected_name) in calls {
        let mut out_json: *mut c_char = ptr::null_mut();
        assert_eq!(
            unsafe {
                browser_app_dispatch_accessibility_action(
                    handle,
                    target_id,
                    action,
                    value_ptr,
                    &mut out_json,
                )
            },
            FfiStatus::Ok as i32
        );
        let payload = take_json(out_json);
        assert_eq!(payload["action"], expected_name);
        assert_eq!(payload["target_node_id"].as_u64(), Some(target_id));
        assert!(payload.get("outcome").is_some());
        assert!(payload.get("focus_target").is_some());
        assert!(payload.get("latest_announcement").is_some());
        let rev = payload["snapshot_revision"]
            .as_u64()
            .expect("snapshot_revision must be u64");
        assert!(
            rev > previous_revision,
            "snapshot_revision must increase monotonically: {rev} <= {previous_revision}"
        );
        previous_revision = rev;

        if target_id == TAB_NODE_BASE + tab_id {
            assert_eq!(payload["consumed"].as_bool(), Some(true));
        }
    }

    // Verify tab expanded state reflected in AccessibilitySnapshot after Expand.
    let mut snap_ptr: *mut c_char = ptr::null_mut();
    assert_eq!(
        unsafe { browser_app_accessibility_snapshot_json(handle, &mut snap_ptr) },
        FfiStatus::Ok as i32
    );
    let snap_val = take_json(snap_ptr);
    let snapshot: AccessibilitySnapshot =
        serde_json::from_value(snap_val).expect("snapshot should deserialize");
    let tab_node = snapshot
        .tab_tree
        .nodes
        .iter()
        .find(|n| n.tab_id.0 == tab_id)
        .expect("opened tab should appear in tab_tree");
    assert!(tab_node.expanded);

    assert_eq!(unsafe { browser_app_destroy(handle) }, FfiStatus::Ok as i32);
}
