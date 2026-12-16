//! Black-box adversarial FFI/ABI security and malformed-input regression tests for the PR #239
//! accessibility action dispatch surface (`browser_app_dispatch_accessibility_action` and
//! `BROWSER_APP_A11Y_ACTION_*`).
//!
//! Strictly exercises the public C-ABI boundary across four adversarial categories:
//! 1. Null / invalid pointer & ABI boundary safety (null handles, null `out_outcome_json`,
//!    stale/dangling out-pointers, null `value_utf8` for `SetValue`, unknown/out-of-range action
//!    discriminants, and zero/unknown/boundary/max `u64` node IDs).
//! 2. Malformed UTF-8 byte sequences, embedded-NUL truncation, Unicode bidirectional overrides &
//!    control characters, and oversized (`> 64 KiB` / `1 MiB`) `SetValue` payloads.
//! 3. Fail-closed safety-prompt / modal isolation across background chrome, tab-tree, and viewport
//!    nodes while a pre-authorization / emergency-stop safety prompt modal is active.
//! 4. Handoff & focus-boundary transitions across Headless <-> GUI hot-swap and mobile
//!    Portrait/Landscape orientations with zero secret leakage.

use std::ffi::{CStr, CString, c_char};
use std::ptr;

use browser_app_ffi::{
    BROWSER_APP_A11Y_ACTION_CLICK, BROWSER_APP_A11Y_ACTION_COLLAPSE,
    BROWSER_APP_A11Y_ACTION_EXPAND, BROWSER_APP_A11Y_ACTION_FOCUS,
    BROWSER_APP_A11Y_ACTION_SCROLL_INTO_VIEW, BROWSER_APP_A11Y_ACTION_SET_VALUE,
    BROWSER_APP_HANDOFF_WAITING_FOR_HUMAN, BROWSER_APP_HOST_ANDROID, BROWSER_APP_HOST_DESKTOP,
    BROWSER_APP_HOST_IOS, BROWSER_APP_MODE_GUI, BROWSER_APP_MODE_HEADLESS,
    BROWSER_APP_ORIENTATION_LANDSCAPE, BROWSER_APP_ORIENTATION_PORTRAIT,
    BROWSER_APP_SELECTIVE_COPY_STORAGE, BrowserAppHandle, FfiStatus,
    browser_app_accessibility_snapshot_json, browser_app_create, browser_app_destroy,
    browser_app_dispatch_accessibility_action, browser_app_emergency_stop,
    browser_app_handoff_mode, browser_app_handoff_state_json, browser_app_hot_swap_mode,
    browser_app_navigate_tab, browser_app_open_tab, browser_app_selective_copy_to_agent,
    browser_app_string_free, browser_app_update_viewport_geometry_json,
};
use browser_ui::{AccessibilitySnapshot, VIEWPORT_NODE_ID_BASE};
use serde_json::Value;

// Mirror deterministic chrome / modal / tab node IDs from `browser_ui::accessibility::node_ids`.
const URL_BAR_NODE_ID: u64 = 2;
const TAB_TREE_NODE_ID: u64 = 3;
const HANDOFF_SWITCH_NODE_ID: u64 = 4;
const EMERGENCY_STOP_NODE_ID: u64 = 5;
const WEB_VIEWPORT_NODE_ID: u64 = 7;
const BACK_BUTTON_NODE_ID: u64 = 10;
const FORWARD_BUTTON_NODE_ID: u64 = 11;
const RELOAD_STOP_BUTTON_NODE_ID: u64 = 12;
const NEW_TAB_BUTTON_NODE_ID: u64 = 13;
const SAFETY_PROMPT_HUMAN_MESSAGE_NODE_ID: u64 = 21;
const TRANSLATION_OVERRIDE_LANGUAGE_INPUT_NODE_ID: u64 = 26;
const SAFETY_PROMPT_ACTION_BASE: u64 = 1_000;
const TAB_NODE_BASE: u64 = 1_000_000;

const ALL_VALID_ACTIONS: [i32; 6] = [
    BROWSER_APP_A11Y_ACTION_FOCUS,
    BROWSER_APP_A11Y_ACTION_CLICK,
    BROWSER_APP_A11Y_ACTION_SCROLL_INTO_VIEW,
    BROWSER_APP_A11Y_ACTION_SET_VALUE,
    BROWSER_APP_A11Y_ACTION_EXPAND,
    BROWSER_APP_A11Y_ACTION_COLLAPSE,
];

/// RAII wrapper ensuring handles are destroyed cleanly even on assertion failure.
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

fn fetch_snapshot(handle: *const BrowserAppHandle) -> (String, AccessibilitySnapshot) {
    let mut ptr: *mut c_char = ptr::null_mut();
    assert_eq!(
        unsafe { browser_app_accessibility_snapshot_json(handle, &mut ptr) },
        FfiStatus::Ok as i32
    );
    let raw = take_raw_string(ptr);
    let snapshot: AccessibilitySnapshot =
        serde_json::from_str(&raw).expect("AccessibilitySnapshot JSON must deserialize cleanly");
    (raw, snapshot)
}

// ================================================================================================
// 1. Null / invalid pointer & ABI boundary safety
// ================================================================================================

#[test]
fn adversarial_null_pointers_invalid_actions_and_boundary_node_ids_fail_closed() {
    let mut guard = HandleGuard::create(
        BROWSER_APP_HOST_ANDROID,
        BROWSER_APP_MODE_GUI,
        390,
        844,
        3.0,
    );
    let h = guard.as_mut_ptr();
    let valid_text = CString::new("adversarial-check").expect("valid CString");

    // 1a. Null out_outcome_json with null or valid handle across all valid actions.
    for action in ALL_VALID_ACTIONS {
        let val_ptr = if action == BROWSER_APP_A11Y_ACTION_SET_VALUE {
            valid_text.as_ptr()
        } else {
            ptr::null()
        };
        assert_eq!(
            unsafe {
                browser_app_dispatch_accessibility_action(
                    ptr::null_mut(),
                    URL_BAR_NODE_ID,
                    action,
                    val_ptr,
                    ptr::null_mut(),
                )
            },
            FfiStatus::NullPointer as i32
        );
        assert_eq!(
            unsafe {
                browser_app_dispatch_accessibility_action(
                    h,
                    URL_BAR_NODE_ID,
                    action,
                    val_ptr,
                    ptr::null_mut(),
                )
            },
            FfiStatus::NullPointer as i32
        );
    }

    // 1b. Null handle with pre-populated dangling out_outcome_json must zero out_outcome_json.
    for action in ALL_VALID_ACTIONS {
        let mut out_ptr: *mut c_char = ptr::dangling_mut::<c_char>();
        let val_ptr = if action == BROWSER_APP_A11Y_ACTION_SET_VALUE {
            valid_text.as_ptr()
        } else {
            ptr::null()
        };
        assert_eq!(
            unsafe {
                browser_app_dispatch_accessibility_action(
                    ptr::null_mut(),
                    URL_BAR_NODE_ID,
                    action,
                    val_ptr,
                    &mut out_ptr,
                )
            },
            FfiStatus::NullPointer as i32
        );
        assert!(
            out_ptr.is_null(),
            "out_outcome_json must be reset to NULL on NullPointer"
        );
    }

    // 1c. SetValue with null value_utf8 must fail closed with NullPointer and NULL out-pointer.
    let mut out_ptr: *mut c_char = ptr::dangling_mut::<c_char>();
    assert_eq!(
        unsafe {
            browser_app_dispatch_accessibility_action(
                h,
                URL_BAR_NODE_ID,
                BROWSER_APP_A11Y_ACTION_SET_VALUE,
                ptr::null(),
                &mut out_ptr,
            )
        },
        FfiStatus::NullPointer as i32
    );
    assert!(out_ptr.is_null());

    // 1d. Unknown / out-of-range action discriminants with null and non-null value_utf8.
    for bad_action in [-1, -2, 6, 7, 999, i32::MIN, i32::MAX] {
        for val_ptr in [ptr::null(), valid_text.as_ptr()] {
            let mut out_ptr: *mut c_char = ptr::dangling_mut::<c_char>();
            assert_eq!(
                unsafe {
                    browser_app_dispatch_accessibility_action(
                        h,
                        URL_BAR_NODE_ID,
                        bad_action,
                        val_ptr,
                        &mut out_ptr,
                    )
                },
                FfiStatus::InvalidArgument as i32,
                "out-of-range action {bad_action} must fail closed with InvalidArgument"
            );
            assert!(out_ptr.is_null());
        }
    }

    // 1e. Unknown, zero, namespace-boundary, and u64::MAX node IDs across all 6 valid actions.
    let unknown_node_ids = [
        0u64,
        33,
        999,
        SAFETY_PROMPT_ACTION_BASE,
        SAFETY_PROMPT_ACTION_BASE + 999,
        TAB_NODE_BASE - 1,
        TAB_NODE_BASE,
        TAB_NODE_BASE + 999_999,
        VIEWPORT_NODE_ID_BASE - 1,
        VIEWPORT_NODE_ID_BASE,
        VIEWPORT_NODE_ID_BASE + 999_999,
        u64::MAX - 1,
        u64::MAX,
    ];

    let mut prev_rev = 0u64;
    for node_id in unknown_node_ids {
        for action in ALL_VALID_ACTIONS {
            let val_ptr = if action == BROWSER_APP_A11Y_ACTION_SET_VALUE {
                valid_text.as_ptr()
            } else {
                ptr::null()
            };
            let mut out_ptr: *mut c_char = ptr::null_mut();
            assert_eq!(
                unsafe {
                    browser_app_dispatch_accessibility_action(
                        h,
                        node_id,
                        action,
                        val_ptr,
                        &mut out_ptr,
                    )
                },
                FfiStatus::Ok as i32,
                "unknown node_id {node_id} with action {action} must not panic or error"
            );
            let payload = take_json(out_ptr);
            assert_eq!(
                payload["consumed"].as_bool(),
                Some(false),
                "unknown node_id {node_id} with action {action} must fail closed as unconsumed"
            );
            assert_eq!(payload["target_node_id"].as_u64(), Some(node_id));
            assert_eq!(payload["outcome"]["outcome"], "unhandled");
            let rev = payload["snapshot_revision"]
                .as_u64()
                .expect("snapshot_revision must be u64");
            assert!(rev > prev_rev);
            prev_rev = rev;
        }
    }
}

// ================================================================================================
// 2. Malformed UTF-8, embedded-NUL, bidi/control-char, and oversized SetValue payloads
// ================================================================================================

#[test]
fn adversarial_malformed_utf8_bidi_control_chars_and_oversized_set_value_payloads() {
    let mut guard = HandleGuard::create(BROWSER_APP_HOST_IOS, BROWSER_APP_MODE_GUI, 390, 844, 3.0);
    let h = guard.as_mut_ptr();
    let hc = guard.as_ptr();

    // 2a. Invalid UTF-8 byte sequences fail closed with InvalidUtf8 across ALL 6 action codes.
    let invalid_utf8_samples: [&[u8]; 6] = [
        &[0xFF, 0xFE, 0x00],
        &[0xC0, 0xAF, 0x00],       // overlong '/'
        &[0xED, 0xA0, 0x80, 0x00], // UTF-16 high surrogate
        &[0x80, 0x00],             // lone continuation byte
        &[0xE2, 0x82, 0x00],       // truncated 3-byte UTF-8 sequence
        b"https://example.org/\xFF\x00",
    ];
    for bytes in invalid_utf8_samples {
        let bad_ptr = bytes.as_ptr().cast::<c_char>();
        for action in ALL_VALID_ACTIONS {
            let mut out_ptr: *mut c_char = ptr::dangling_mut::<c_char>();
            assert_eq!(
                unsafe {
                    browser_app_dispatch_accessibility_action(
                        h,
                        URL_BAR_NODE_ID,
                        action,
                        bad_ptr,
                        &mut out_ptr,
                    )
                },
                FfiStatus::InvalidUtf8 as i32,
                "invalid UTF-8 must fail closed with InvalidUtf8 for action {action}"
            );
            assert!(out_ptr.is_null());
        }
    }

    // 2b. Embedded-NUL C-string stops at first NUL byte; trailing bytes never cross into state.
    let nul_embedded = b"https://example.org/safe\0SECRET_AFTER_NUL_9999\0";
    let mut out_ptr: *mut c_char = ptr::null_mut();
    assert_eq!(
        unsafe {
            browser_app_dispatch_accessibility_action(
                h,
                URL_BAR_NODE_ID,
                BROWSER_APP_A11Y_ACTION_SET_VALUE,
                nul_embedded.as_ptr().cast::<c_char>(),
                &mut out_ptr,
            )
        },
        FfiStatus::Ok as i32
    );
    let nul_outcome = take_raw_string(out_ptr);
    assert!(!nul_outcome.contains("SECRET_AFTER_NUL_9999"));
    let (snap_raw, snapshot) = fetch_snapshot(hc);
    assert_eq!(snapshot.url_bar.value, "https://example.org/safe");
    assert!(!snap_raw.contains("SECRET_AFTER_NUL_9999"));

    // 2c. Bidi-override, zero-width, and control-character payloads are stripped cleanly.
    let bidi_and_ctrl = CString::new(
        "https://example.org/\u{202E}gpj.exe\u{202A}\u{2066}\u{200B}\u{FEFF}\x07\x1b[31m\r\n\x7f",
    )
    .expect("no interior NUL");
    assert_eq!(
        unsafe {
            browser_app_dispatch_accessibility_action(
                h,
                URL_BAR_NODE_ID,
                BROWSER_APP_A11Y_ACTION_SET_VALUE,
                bidi_and_ctrl.as_ptr(),
                &mut out_ptr,
            )
        },
        FfiStatus::Ok as i32
    );
    let bidi_outcome = take_json(out_ptr);
    assert_eq!(bidi_outcome["consumed"], true);

    let (snap_raw, snapshot) = fetch_snapshot(hc);
    assert_eq!(snapshot.url_bar.value, "https://example.org/gpj.exe[31m");
    for forbidden in [
        '\u{202E}', '\u{202A}', '\u{2066}', '\u{200B}', '\u{FEFF}', '\x07', '\x1b', '\r', '\n',
        '\x7f',
    ] {
        assert!(
            !snapshot.url_bar.value.contains(forbidden),
            "url_bar.value leaked forbidden char {forbidden:?}"
        );
        assert!(
            !snap_raw.contains(forbidden),
            "AccessibilitySnapshot leaked forbidden char {forbidden:?}"
        );
    }

    // Also verify bidi/control sanitization on the translation language input chrome control.
    let bidi_lang = CString::new("pt\u{202E}-BR\x07\r\n").expect("valid CString");
    assert_eq!(
        unsafe {
            browser_app_dispatch_accessibility_action(
                h,
                TRANSLATION_OVERRIDE_LANGUAGE_INPUT_NODE_ID,
                BROWSER_APP_A11Y_ACTION_SET_VALUE,
                bidi_lang.as_ptr(),
                &mut out_ptr,
            )
        },
        FfiStatus::Ok as i32
    );
    let _ = take_json(out_ptr);
    let (lang_snap_raw, _) = fetch_snapshot(hc);
    assert!(!lang_snap_raw.contains('\u{202E}'));
    assert!(!lang_snap_raw.contains('\x07'));

    // 2d. Oversized SetValue payloads (64 KiB + 1 byte and 1 MiB) fail closed with InvalidArgument
    //     without mutating existing state or causing OOM/panic.
    let prior_url = fetch_snapshot(hc).1.url_bar.value;
    for oversized_len in [64 * 1024 + 1, 1024 * 1024] {
        let huge = CString::new("A".repeat(oversized_len)).expect("valid CString");
        for target_id in [URL_BAR_NODE_ID, VIEWPORT_NODE_ID_BASE + 1] {
            let mut out_ptr: *mut c_char = ptr::dangling_mut::<c_char>();
            assert_eq!(
                unsafe {
                    browser_app_dispatch_accessibility_action(
                        h,
                        target_id,
                        BROWSER_APP_A11Y_ACTION_SET_VALUE,
                        huge.as_ptr(),
                        &mut out_ptr,
                    )
                },
                FfiStatus::InvalidArgument as i32,
                "oversized {oversized_len}-byte SetValue on node {target_id} must fail closed"
            );
            assert!(out_ptr.is_null());
        }

        // Oversized value_utf8 on a non-SetValue action must also fail closed.
        let mut out_ptr: *mut c_char = ptr::dangling_mut::<c_char>();
        assert_eq!(
            unsafe {
                browser_app_dispatch_accessibility_action(
                    h,
                    URL_BAR_NODE_ID,
                    BROWSER_APP_A11Y_ACTION_FOCUS,
                    huge.as_ptr(),
                    &mut out_ptr,
                )
            },
            FfiStatus::InvalidArgument as i32
        );
        assert!(out_ptr.is_null());
    }
    assert_eq!(
        fetch_snapshot(hc).1.url_bar.value,
        prior_url,
        "rejected oversized SetValue must not mutate prior URL bar state"
    );

    // 2e. Exact 64 KiB boundary payload succeeds cleanly without panic.
    let exact_max = CString::new("b".repeat(64 * 1024)).expect("valid CString");
    assert_eq!(
        unsafe {
            browser_app_dispatch_accessibility_action(
                h,
                URL_BAR_NODE_ID,
                BROWSER_APP_A11Y_ACTION_SET_VALUE,
                exact_max.as_ptr(),
                &mut out_ptr,
            )
        },
        FfiStatus::Ok as i32
    );
    let boundary_payload = take_json(out_ptr);
    assert_eq!(boundary_payload["consumed"], true);
    assert_eq!(fetch_snapshot(hc).1.url_bar.value.len(), 64 * 1024);
}

// ================================================================================================
// 3. Fail-closed safety-prompt / modal isolation
// ================================================================================================

#[test]
fn adversarial_safety_prompt_modal_blocks_all_background_chrome_tab_and_viewport_actions() {
    let mut guard = HandleGuard::create(
        BROWSER_APP_HOST_ANDROID,
        BROWSER_APP_MODE_GUI,
        390,
        844,
        3.0,
    );
    let h = guard.as_mut_ptr();
    let hc = guard.as_ptr();

    // Open a second tab so tab-tree nodes exist.
    let url = CString::new("https://example.org").expect("valid URL");
    let mut tab_id = 0u64;
    assert_eq!(
        unsafe { browser_app_open_tab(h, url.as_ptr(), &mut tab_id) },
        FfiStatus::Ok as i32
    );
    assert!(tab_id > 0);

    // Trigger Emergency Stop -> enters WaitingForHuman (Zero-Token Sleep) and opens safety prompt.
    assert_eq!(
        unsafe { browser_app_emergency_stop(h) },
        FfiStatus::Ok as i32
    );
    let mut mode = 99u32;
    assert_eq!(
        unsafe { browser_app_handoff_mode(hc, &mut mode) },
        FfiStatus::Ok as i32
    );
    assert_eq!(mode, BROWSER_APP_HANDOFF_WAITING_FOR_HUMAN);
    let (_, snap_before_attacks) = fetch_snapshot(hc);
    assert!(
        snap_before_attacks.safety_prompt.is_some(),
        "safety prompt modal must be active after emergency stop"
    );
    let url_before_attacks = snap_before_attacks.url_bar.value;
    assert!(
        matches!(
            url_before_attacks.as_str(),
            "https://example.org" | "https://example.org/"
        ),
        "expected committed URL for example.org, got {url_before_attacks}"
    );

    // Attempt every action against background chrome, tab-tree, viewport, and invalid modal button IDs.
    let hijack_value = CString::new("https://evil.example/bypass").expect("valid CString");
    let blocked_targets = [
        URL_BAR_NODE_ID,
        TAB_TREE_NODE_ID,
        HANDOFF_SWITCH_NODE_ID,
        EMERGENCY_STOP_NODE_ID,
        WEB_VIEWPORT_NODE_ID,
        BACK_BUTTON_NODE_ID,
        FORWARD_BUTTON_NODE_ID,
        RELOAD_STOP_BUTTON_NODE_ID,
        NEW_TAB_BUTTON_NODE_ID,
        TRANSLATION_OVERRIDE_LANGUAGE_INPUT_NODE_ID,
        TAB_NODE_BASE + tab_id,
        VIEWPORT_NODE_ID_BASE + 1,
        SAFETY_PROMPT_ACTION_BASE + 99, // out-of-range modal action index
    ];

    for target_id in blocked_targets {
        for action in ALL_VALID_ACTIONS {
            let val_ptr = if action == BROWSER_APP_A11Y_ACTION_SET_VALUE {
                hijack_value.as_ptr()
            } else {
                ptr::null()
            };
            let mut out_ptr: *mut c_char = ptr::null_mut();
            assert_eq!(
                unsafe {
                    browser_app_dispatch_accessibility_action(
                        h,
                        target_id,
                        action,
                        val_ptr,
                        &mut out_ptr,
                    )
                },
                FfiStatus::Ok as i32
            );
            let outcome = take_json(out_ptr);
            assert_eq!(
                outcome["consumed"].as_bool(),
                Some(false),
                "active safety prompt must block background target {target_id} action {action}"
            );
            assert_eq!(outcome["outcome"]["outcome"], "unhandled");
        }
    }

    // Verify human authorization was NEVER bypassed: modal is still open, Zero-Token Sleep is
    // still enforced, and URL bar value is unchanged.
    let (_, snap_after) = fetch_snapshot(hc);
    assert!(
        snap_after.safety_prompt.is_some(),
        "safety prompt modal must remain active after blocked background actions"
    );
    assert_eq!(snap_after.url_bar.value, url_before_attacks);

    let mut handoff_ptr: *mut c_char = ptr::null_mut();
    assert_eq!(
        unsafe { browser_app_handoff_state_json(hc, &mut handoff_ptr) },
        FfiStatus::Ok as i32
    );
    let handoff = take_json(handoff_ptr);
    assert_eq!(handoff["mode"], "waiting_for_human");
    assert_eq!(handoff["can_emit_agent_updates"], false);

    // Updating the modal's own Human -> Agent message input is permitted and sanitized,
    // without dismissing the modal or bypassing authorization.
    let modal_msg = CString::new("Only allow read-only\u{202E}\x07").expect("valid CString");
    let mut out_ptr: *mut c_char = ptr::null_mut();
    assert_eq!(
        unsafe {
            browser_app_dispatch_accessibility_action(
                h,
                SAFETY_PROMPT_HUMAN_MESSAGE_NODE_ID,
                BROWSER_APP_A11Y_ACTION_SET_VALUE,
                modal_msg.as_ptr(),
                &mut out_ptr,
            )
        },
        FfiStatus::Ok as i32
    );
    let msg_outcome = take_json(out_ptr);
    assert_eq!(msg_outcome["consumed"], true);
    let (final_snap_raw, final_snap) = fetch_snapshot(hc);
    assert!(final_snap.safety_prompt.is_some());
    assert!(!final_snap_raw.contains('\u{202E}'));
    assert!(!final_snap_raw.contains('\x07'));
}

// ================================================================================================
// 4. Handoff & focus-boundary transitions across Headless <-> GUI hot-swap and orientations
// ================================================================================================

#[test]
fn adversarial_handoff_hot_swap_and_orientation_transitions_never_leak_secrets_or_panic() {
    let secret_markers = [
        "user:secret",
        "sk-live-999",
        "tok-secret-42",
        "SUPER_SECRET_SESSION_TOKEN_XYZ",
    ];

    for host in [
        BROWSER_APP_HOST_DESKTOP,
        BROWSER_APP_HOST_ANDROID,
        BROWSER_APP_HOST_IOS,
    ] {
        let mut guard = HandleGuard::create(host, BROWSER_APP_MODE_HEADLESS, 390, 844, 3.0);
        let h = guard.as_mut_ptr();
        let hc = guard.as_ptr();

        // Open a valid public tab and attempt blocked credential-bearing URLs + redacted copy.
        let valid_url = CString::new("https://www.rust-lang.org").expect("valid URL");
        let mut tab_id = 0u64;
        assert_eq!(
            unsafe { browser_app_open_tab(h, valid_url.as_ptr(), &mut tab_id) },
            FfiStatus::Ok as i32
        );
        assert!(tab_id > 0);

        let blocked_secret_url = CString::new(
            "https://user:secret@example.org/?api_key=sk-live-999&token=tok-secret-42",
        )
        .expect("valid CString");
        let mut blocked_tab_id = 999u64;
        assert_eq!(
            unsafe { browser_app_open_tab(h, blocked_secret_url.as_ptr(), &mut blocked_tab_id) },
            FfiStatus::NavigationBlocked as i32
        );
        assert_eq!(blocked_tab_id, 0);
        assert_eq!(
            unsafe { browser_app_navigate_tab(h, tab_id, blocked_secret_url.as_ptr()) },
            FfiStatus::NavigationBlocked as i32
        );

        // Selectively copy a storage entry containing a secret value (must stay redacted in JSON).
        let storage_origin = CString::new("https://www.rust-lang.org").expect("valid CString");
        let storage_key = CString::new("session_token").expect("valid CString");
        let storage_secret = CString::new("SUPER_SECRET_SESSION_TOKEN_XYZ").expect("valid CString");
        let mut copy_ptr: *mut c_char = ptr::null_mut();
        assert_eq!(
            unsafe {
                browser_app_selective_copy_to_agent(
                    h,
                    tab_id,
                    BROWSER_APP_SELECTIVE_COPY_STORAGE,
                    storage_origin.as_ptr(),
                    storage_key.as_ptr(),
                    storage_secret.as_ptr(),
                    &mut copy_ptr,
                )
            },
            FfiStatus::Ok as i32
        );
        let copy_raw = take_raw_string(copy_ptr);
        assert!(!copy_raw.contains("SUPER_SECRET_SESSION_TOKEN_XYZ"));

        // Cycle through Headless <-> GUI hot-swap and mobile Portrait / Landscape / Tablet profiles.
        let transitions = [
            (
                BROWSER_APP_MODE_GUI,
                390u32,
                844u32,
                3.0f32,
                BROWSER_APP_ORIENTATION_PORTRAIT,
            ),
            (
                BROWSER_APP_MODE_GUI,
                844,
                390,
                3.0,
                BROWSER_APP_ORIENTATION_LANDSCAPE,
            ),
            (
                BROWSER_APP_MODE_HEADLESS,
                820,
                1180,
                2.0,
                BROWSER_APP_ORIENTATION_PORTRAIT,
            ),
            (
                BROWSER_APP_MODE_GUI,
                1180,
                820,
                2.0,
                BROWSER_APP_ORIENTATION_LANDSCAPE,
            ),
        ];

        let mut prev_rev = 0u64;
        for (mode, width, height, dpr, orientation) in transitions {
            assert_eq!(
                unsafe { browser_app_hot_swap_mode(h, mode) },
                FfiStatus::Ok as i32
            );
            let mut geom_ptr: *mut c_char = ptr::null_mut();
            assert_eq!(
                unsafe {
                    browser_app_update_viewport_geometry_json(
                        h,
                        width,
                        height,
                        dpr,
                        24,
                        0,
                        20,
                        0,
                        orientation,
                        &mut geom_ptr,
                    )
                },
                FfiStatus::Ok as i32
            );
            let _ = take_json(geom_ptr);

            let sequence = [
                (URL_BAR_NODE_ID, BROWSER_APP_A11Y_ACTION_FOCUS),
                (HANDOFF_SWITCH_NODE_ID, BROWSER_APP_A11Y_ACTION_CLICK),
                (TAB_NODE_BASE + tab_id, BROWSER_APP_A11Y_ACTION_COLLAPSE),
                (TAB_NODE_BASE + tab_id, BROWSER_APP_A11Y_ACTION_EXPAND),
                (
                    VIEWPORT_NODE_ID_BASE + 1,
                    BROWSER_APP_A11Y_ACTION_SCROLL_INTO_VIEW,
                ),
            ];

            for (target_id, action) in sequence {
                let mut out_ptr: *mut c_char = ptr::null_mut();
                assert_eq!(
                    unsafe {
                        browser_app_dispatch_accessibility_action(
                            h,
                            target_id,
                            action,
                            ptr::null(),
                            &mut out_ptr,
                        )
                    },
                    FfiStatus::Ok as i32
                );
                let raw = take_raw_string(out_ptr);
                let parsed: Value =
                    serde_json::from_str(&raw).expect("action outcome must be valid JSON");
                let rev = parsed["snapshot_revision"]
                    .as_u64()
                    .expect("snapshot_revision must be u64");
                assert!(
                    rev > prev_rev,
                    "snapshot_revision must advance monotonically across hot-swap/orientation changes"
                );
                prev_rev = rev;

                for secret in secret_markers {
                    assert!(
                        !raw.contains(secret),
                        "accessibility action outcome leaked secret `{secret}`"
                    );
                }
            }

            let (snap_raw, _) = fetch_snapshot(hc);
            for secret in secret_markers {
                assert!(
                    !snap_raw.contains(secret),
                    "AccessibilitySnapshot leaked secret `{secret}` after transition"
                );
            }
        }
    }
}
