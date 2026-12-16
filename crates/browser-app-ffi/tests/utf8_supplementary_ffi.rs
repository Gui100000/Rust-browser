//! Regression tests for four-byte supplementary Unicode (emoji) UTF-8 round-trips across
//! `browser-app-ffi` C-ABI entrypoints used by the Android JNI bridge.
//!
//! Verifies:
//! 1. Standard 4-byte UTF-8 emojis in URLs (`browser_app_open_tab`, `browser_app_navigate_tab`,
//!    `browser_app_active_tab_json`, and `browser_app_accessibility_snapshot_json`).
//! 2. Standard 4-byte UTF-8 emojis and empty-string clears in accessibility `SetValue` payloads
//!    (`browser_app_dispatch_accessibility_action` + `browser_app_accessibility_snapshot_json`).
//! 3. Fail-closed rejection (`FfiStatus::InvalidUtf8`) of JNI Modified UTF-8 six-byte surrogate
//!    pairs on inbound URLs and accessibility `SetValue` payloads.

use std::ffi::{CStr, CString, c_char};
use std::ptr;

use browser_app_ffi::{
    BROWSER_APP_A11Y_ACTION_SET_VALUE, BROWSER_APP_HOST_ANDROID, BROWSER_APP_MODE_GUI,
    BrowserAppHandle, FfiStatus, browser_app_accessibility_snapshot_json,
    browser_app_active_tab_json, browser_app_create, browser_app_destroy,
    browser_app_dispatch_accessibility_action, browser_app_navigate_tab, browser_app_open_tab,
    browser_app_string_free,
};
use browser_ui::{AccessibilitySnapshot, VIEWPORT_NODE_ID_BASE};
use serde_json::Value;

/// Deterministic URL bar accessibility node ID (`browser_ui::accessibility::node_ids::URL_BAR`).
const URL_BAR_NODE_ID: u64 = 2;

struct HandleGuard {
    ptr: *mut BrowserAppHandle,
}

impl HandleGuard {
    fn create_android() -> Self {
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
        Self { ptr: handle }
    }

    fn as_mut_ptr(&mut self) -> *mut BrowserAppHandle {
        self.ptr
    }

    fn as_ptr(&self) -> *const BrowserAppHandle {
        self.ptr.cast_const()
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

fn take_raw_utf8(ptr: *mut c_char) -> String {
    assert!(!ptr.is_null(), "expected non-null JSON C string pointer");
    let text = unsafe { CStr::from_ptr(ptr) }
        .to_str()
        .expect("FFI JSON output must be valid standard UTF-8")
        .to_owned();
    assert_eq!(
        unsafe { browser_app_string_free(ptr) },
        FfiStatus::Ok as i32
    );
    text
}

#[test]
fn four_byte_utf8_emojis_round_trip_through_urls_and_accessibility_snapshots() {
    let mut handle = HandleGuard::create_android();
    let initial_url = "https://example.com/search?q=🦀🚀";
    let initial_url_c = CString::new(initial_url).expect("valid C string");
    let mut tab_id: u64 = 0;

    assert_eq!(
        unsafe { browser_app_open_tab(handle.as_mut_ptr(), initial_url_c.as_ptr(), &mut tab_id) },
        FfiStatus::Ok as i32
    );
    assert!(tab_id > 0);

    // Active tab JSON must carry exact 4-byte standard UTF-8 emoji sequences.
    let mut active_ptr: *mut c_char = ptr::null_mut();
    assert_eq!(
        unsafe { browser_app_active_tab_json(handle.as_ptr(), &mut active_ptr) },
        FfiStatus::Ok as i32
    );
    let active_raw = take_raw_utf8(active_ptr);
    assert!(
        active_raw
            .as_bytes()
            .windows(4)
            .any(|w| w == "🦀".as_bytes()),
        "active tab JSON must contain standard 4-byte UTF-8 bytes for 🦀"
    );
    let active_json: Value = serde_json::from_str(&active_raw).expect("valid active tab JSON");
    assert_eq!(active_json["active_tab"]["url"].as_str(), Some(initial_url));

    // Accessibility snapshot JSON must contain the emoji URL as standard 4-byte UTF-8.
    let mut snap_ptr: *mut c_char = ptr::null_mut();
    assert_eq!(
        unsafe { browser_app_accessibility_snapshot_json(handle.as_ptr(), &mut snap_ptr) },
        FfiStatus::Ok as i32
    );
    let snap_raw = take_raw_utf8(snap_ptr);
    assert!(
        snap_raw.as_bytes().windows(4).any(|w| w == "🚀".as_bytes()),
        "accessibility snapshot JSON must contain standard 4-byte UTF-8 bytes for 🚀"
    );
    let snapshot: AccessibilitySnapshot =
        serde_json::from_str(&snap_raw).expect("AccessibilitySnapshot JSON must deserialize");
    assert!(
        snapshot
            .tab_tree
            .nodes
            .iter()
            .any(|node| node.tab_id.0 == tab_id && node.url.contains("🦀🚀")),
        "opened tab in AccessibilitySnapshot should preserve 4-byte UTF-8 emoji URL"
    );

    // Navigate the existing tab to another 4-byte UTF-8 emoji URL.
    let next_url = "https://example.com/docs/🎉🌟";
    let next_url_c = CString::new(next_url).expect("valid C string");
    assert_eq!(
        unsafe { browser_app_navigate_tab(handle.as_mut_ptr(), tab_id, next_url_c.as_ptr()) },
        FfiStatus::Ok as i32
    );

    let mut active_after_ptr: *mut c_char = ptr::null_mut();
    assert_eq!(
        unsafe { browser_app_active_tab_json(handle.as_ptr(), &mut active_after_ptr) },
        FfiStatus::Ok as i32
    );
    let active_after_json: Value =
        serde_json::from_str(&take_raw_utf8(active_after_ptr)).expect("valid active tab JSON");
    assert_eq!(
        active_after_json["active_tab"]["url"].as_str(),
        Some(next_url)
    );
}

#[test]
fn four_byte_utf8_emojis_and_empty_clear_in_accessibility_set_value() {
    let mut handle = HandleGuard::create_android();
    let base_url = CString::new("https://example.com").expect("valid C string");
    let mut tab_id: u64 = 0;
    assert_eq!(
        unsafe { browser_app_open_tab(handle.as_mut_ptr(), base_url.as_ptr(), &mut tab_id) },
        FfiStatus::Ok as i32
    );

    // SetValue with 4-byte UTF-8 emojis on the URL bar node.
    let emoji_value = "https://example.com/🌍🦀✨";
    let emoji_value_c = CString::new(emoji_value).expect("valid C string");
    let mut outcome_ptr: *mut c_char = ptr::null_mut();
    assert_eq!(
        unsafe {
            browser_app_dispatch_accessibility_action(
                handle.as_mut_ptr(),
                URL_BAR_NODE_ID,
                BROWSER_APP_A11Y_ACTION_SET_VALUE,
                emoji_value_c.as_ptr(),
                &mut outcome_ptr,
            )
        },
        FfiStatus::Ok as i32
    );
    let outcome_raw = take_raw_utf8(outcome_ptr);
    let outcome_json: Value = serde_json::from_str(&outcome_raw).expect("valid outcome JSON");
    assert_eq!(outcome_json["action"].as_str(), Some("set_value"));
    assert_eq!(
        outcome_json["target_node_id"].as_u64(),
        Some(URL_BAR_NODE_ID)
    );

    // Verify AccessibilitySnapshot contains the standard 4-byte UTF-8 emoji bytes.
    let mut snap_ptr: *mut c_char = ptr::null_mut();
    assert_eq!(
        unsafe { browser_app_accessibility_snapshot_json(handle.as_ptr(), &mut snap_ptr) },
        FfiStatus::Ok as i32
    );
    let snap_raw = take_raw_utf8(snap_ptr);
    assert!(
        snap_raw.as_bytes().windows(4).any(|w| w == "🌍".as_bytes()),
        "accessibility snapshot JSON must preserve 4-byte UTF-8 emoji from SetValue"
    );
    let snapshot: AccessibilitySnapshot =
        serde_json::from_str(&snap_raw).expect("AccessibilitySnapshot JSON must deserialize");
    assert_eq!(snapshot.url_bar.value, emoji_value);

    // SetValue with 4-byte UTF-8 emojis on a viewport node also succeeds cleanly.
    let viewport_emoji = CString::new("Hello 🦀 world 🎉").expect("valid C string");
    let mut viewport_outcome_ptr: *mut c_char = ptr::null_mut();
    assert_eq!(
        unsafe {
            browser_app_dispatch_accessibility_action(
                handle.as_mut_ptr(),
                VIEWPORT_NODE_ID_BASE + 1,
                BROWSER_APP_A11Y_ACTION_SET_VALUE,
                viewport_emoji.as_ptr(),
                &mut viewport_outcome_ptr,
            )
        },
        FfiStatus::Ok as i32
    );
    let viewport_outcome: Value =
        serde_json::from_str(&take_raw_utf8(viewport_outcome_ptr)).expect("valid outcome JSON");
    assert_eq!(viewport_outcome["action"].as_str(), Some("set_value"));

    // Clearing the URL bar via empty string "" (matching len == 0 jbyteArray) succeeds.
    let empty_c = CString::new("").expect("empty C string");
    let mut clear_outcome_ptr: *mut c_char = ptr::null_mut();
    assert_eq!(
        unsafe {
            browser_app_dispatch_accessibility_action(
                handle.as_mut_ptr(),
                URL_BAR_NODE_ID,
                BROWSER_APP_A11Y_ACTION_SET_VALUE,
                empty_c.as_ptr(),
                &mut clear_outcome_ptr,
            )
        },
        FfiStatus::Ok as i32
    );
    let _ = take_raw_utf8(clear_outcome_ptr);

    let mut cleared_snap_ptr: *mut c_char = ptr::null_mut();
    assert_eq!(
        unsafe { browser_app_accessibility_snapshot_json(handle.as_ptr(), &mut cleared_snap_ptr) },
        FfiStatus::Ok as i32
    );
    let cleared_snapshot: AccessibilitySnapshot =
        serde_json::from_str(&take_raw_utf8(cleared_snap_ptr))
            .expect("AccessibilitySnapshot JSON must deserialize after clear");
    assert_eq!(cleared_snapshot.url_bar.value, "");
}

#[test]
fn modified_utf8_surrogate_pairs_are_rejected_fail_closed() {
    let mut handle = HandleGuard::create_android();
    let valid_url = CString::new("https://example.com").expect("valid C string");
    let mut tab_id: u64 = 0;
    assert_eq!(
        unsafe { browser_app_open_tab(handle.as_mut_ptr(), valid_url.as_ptr(), &mut tab_id) },
        FfiStatus::Ok as i32
    );

    // Modified UTF-8 6-byte surrogate pair for U+1F980 (🦀):
    // high surrogate U+D83E -> ED A0 BE, low surrogate U+DD80 -> ED B6 80.
    let mut modified_utf8_url = b"https://example.com/".to_vec();
    modified_utf8_url.extend_from_slice(&[0xED, 0xA0, 0xBE, 0xED, 0xB6, 0x80, 0x00]);
    let modified_url_ptr = modified_utf8_url.as_ptr().cast::<c_char>();

    let mut rejected_tab_id: u64 = 999;
    assert_eq!(
        unsafe {
            browser_app_open_tab(handle.as_mut_ptr(), modified_url_ptr, &mut rejected_tab_id)
        },
        FfiStatus::InvalidUtf8 as i32
    );
    assert_eq!(rejected_tab_id, 0);

    assert_eq!(
        unsafe { browser_app_navigate_tab(handle.as_mut_ptr(), tab_id, modified_url_ptr) },
        FfiStatus::InvalidUtf8 as i32
    );

    let modified_utf8_value: [u8; 7] = [0xED, 0xA0, 0xBE, 0xED, 0xB6, 0x80, 0x00];
    let mut out_json: *mut c_char = ptr::null_mut();
    assert_eq!(
        unsafe {
            browser_app_dispatch_accessibility_action(
                handle.as_mut_ptr(),
                URL_BAR_NODE_ID,
                BROWSER_APP_A11Y_ACTION_SET_VALUE,
                modified_utf8_value.as_ptr().cast::<c_char>(),
                &mut out_json,
            )
        },
        FfiStatus::InvalidUtf8 as i32
    );
    assert!(out_json.is_null());
}
