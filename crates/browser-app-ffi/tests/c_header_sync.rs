//! Integration tests verifying that the checked-in C99 header `include/browser_app_ffi.h`
//! matches the exported Rust C-ABI symbols, parameter types, and integer constants.

use std::ffi::c_char;
use std::path::PathBuf;

use browser_app_ffi::{
    BROWSER_APP_A11Y_ACTION_CLICK, BROWSER_APP_A11Y_ACTION_COLLAPSE,
    BROWSER_APP_A11Y_ACTION_EXPAND, BROWSER_APP_A11Y_ACTION_FOCUS,
    BROWSER_APP_A11Y_ACTION_SCROLL_INTO_VIEW, BROWSER_APP_A11Y_ACTION_SET_VALUE,
    BROWSER_APP_COLOR_SCHEME_DARK, BROWSER_APP_COLOR_SCHEME_LIGHT,
    BROWSER_APP_COLOR_SCHEME_NO_PREFERENCE, BROWSER_APP_CONTRAST_LESS, BROWSER_APP_CONTRAST_MORE,
    BROWSER_APP_CONTRAST_NO_PREFERENCE, BROWSER_APP_HANDOFF_AI_AGENT,
    BROWSER_APP_HANDOFF_COLLABORATIVE, BROWSER_APP_HANDOFF_HUMAN,
    BROWSER_APP_HANDOFF_WAITING_FOR_HUMAN, BROWSER_APP_HOST_ANDROID, BROWSER_APP_HOST_DESKTOP,
    BROWSER_APP_HOST_IOS, BROWSER_APP_MODE_GUI, BROWSER_APP_MODE_HEADLESS,
    BROWSER_APP_ORIENTATION_LANDSCAPE, BROWSER_APP_ORIENTATION_PORTRAIT,
    BROWSER_APP_POINTER_MIDDLE, BROWSER_APP_POINTER_PRIMARY, BROWSER_APP_POINTER_SECONDARY,
    BROWSER_APP_PREAUTH_ALLOW_FOR_SESSION, BROWSER_APP_PREAUTH_ALLOW_ONCE,
    BROWSER_APP_PREAUTH_ALLOW_PERMANENTLY, BROWSER_APP_PREAUTH_ALLOW_TIMES,
    BROWSER_APP_PREAUTH_DENY, BROWSER_APP_REDUCED_MOTION_NO_PREFERENCE,
    BROWSER_APP_REDUCED_MOTION_REDUCE, BROWSER_APP_RISK_CRITICAL, BROWSER_APP_RISK_HIGH,
    BROWSER_APP_RISK_LOW, BROWSER_APP_RISK_MEDIUM, BROWSER_APP_SELECTIVE_COPY_COOKIE,
    BROWSER_APP_SELECTIVE_COPY_OAUTH_HANDLE, BROWSER_APP_SELECTIVE_COPY_SETTING,
    BROWSER_APP_SELECTIVE_COPY_STORAGE, BROWSER_APP_SWIPE_DOWN, BROWSER_APP_SWIPE_LEFT,
    BROWSER_APP_SWIPE_RIGHT, BROWSER_APP_SWIPE_UP, BROWSER_APP_TAB_CONTEXT_DUAL_ISOLATED,
    BROWSER_APP_TAB_CONTEXT_UNIFIED_SHARED, BROWSER_APP_TRANSLATION_OVERRIDE_DEFAULT_ENGLISH,
    BROWSER_APP_TRANSLATION_OVERRIDE_ORIGINAL_LANGUAGE,
    BROWSER_APP_TRANSLATION_OVERRIDE_USER_REQUESTED, BrowserAppHandle, FfiStatus,
    browser_app_accessibility_snapshot_json, browser_app_active_tab_context_mode,
    browser_app_active_tab_json, browser_app_bytes_free, browser_app_close_tab, browser_app_create,
    browser_app_create_with_profile, browser_app_destroy, browser_app_dismiss_overlay,
    browser_app_dispatch_accessibility_action, browser_app_dispatch_pointer_click,
    browser_app_dispatch_touch_swipe, browser_app_dispatch_touch_tap,
    browser_app_edit_captured_media_json, browser_app_emergency_stop,
    browser_app_get_agent_translation_override_json, browser_app_go_back, browser_app_go_forward,
    browser_app_handle_viewport_resize, browser_app_handoff_mode, browser_app_handoff_state_json,
    browser_app_hot_swap_mode, browser_app_inspect_file_metadata_json, browser_app_navigate_tab,
    browser_app_open_tab, browser_app_reload_active_tab, browser_app_render_viewport_rgba,
    browser_app_scroll_viewport, browser_app_selective_copy_to_agent,
    browser_app_set_agent_translation_override, browser_app_set_font_scale,
    browser_app_set_media_preferences, browser_app_set_privacy_signals,
    browser_app_set_tab_context_mode, browser_app_status_summary_json, browser_app_string_free,
    browser_app_submit_omnibox_url, browser_app_submit_preauth_decision,
    browser_app_submit_preauth_decision_with_message, browser_app_switch_tab,
    browser_app_tab_context_summary_json, browser_app_tab_count,
    browser_app_update_viewport_geometry_json,
};

fn header_contents() -> String {
    let header_path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("include")
        .join("browser_app_ffi.h");
    std::fs::read_to_string(&header_path).expect("include/browser_app_ffi.h should be readable")
}

#[test]
fn c_header_declares_all_exported_symbols_and_constants() {
    let header = header_contents();

    // Compile-time function pointer type assertions verifying exact C-ABI signatures.
    let _create: unsafe extern "C" fn(u32, u32, u32, u32, f32, *mut *mut BrowserAppHandle) -> i32 =
        browser_app_create;
    let _create_with_profile: unsafe extern "C" fn(
        u32,
        u32,
        u32,
        u32,
        f32,
        *const c_char,
        *mut *mut BrowserAppHandle,
    ) -> i32 = browser_app_create_with_profile;
    let _destroy: unsafe extern "C" fn(*mut BrowserAppHandle) -> i32 = browser_app_destroy;
    let _hot_swap: unsafe extern "C" fn(*mut BrowserAppHandle, u32) -> i32 =
        browser_app_hot_swap_mode;
    let _set_privacy_signals: unsafe extern "C" fn(*mut BrowserAppHandle, u32, u32) -> i32 =
        browser_app_set_privacy_signals;
    let _resize: unsafe extern "C" fn(
        *mut BrowserAppHandle,
        u32,
        u32,
        f32,
        u32,
        u32,
        u32,
        u32,
    ) -> i32 = browser_app_handle_viewport_resize;
    let _update_geom: unsafe extern "C" fn(
        *mut BrowserAppHandle,
        u32,
        u32,
        f32,
        u32,
        u32,
        u32,
        u32,
        u32,
        *mut *mut c_char,
    ) -> i32 = browser_app_update_viewport_geometry_json;
    let _open_tab: unsafe extern "C" fn(*mut BrowserAppHandle, *const c_char, *mut u64) -> i32 =
        browser_app_open_tab;
    let _navigate_tab: unsafe extern "C" fn(*mut BrowserAppHandle, u64, *const c_char) -> i32 =
        browser_app_navigate_tab;
    let _switch_tab: unsafe extern "C" fn(*mut BrowserAppHandle, u64) -> i32 =
        browser_app_switch_tab;
    let _close_tab: unsafe extern "C" fn(*mut BrowserAppHandle, u64) -> i32 = browser_app_close_tab;
    let _tab_count: unsafe extern "C" fn(*const BrowserAppHandle, *mut u64) -> i32 =
        browser_app_tab_count;
    let _submit_omnibox: unsafe extern "C" fn(*mut BrowserAppHandle, *const c_char) -> i32 =
        browser_app_submit_omnibox_url;
    let _go_back: unsafe extern "C" fn(*mut BrowserAppHandle) -> i32 = browser_app_go_back;
    let _go_forward: unsafe extern "C" fn(*mut BrowserAppHandle) -> i32 = browser_app_go_forward;
    let _reload_active: unsafe extern "C" fn(*mut BrowserAppHandle) -> i32 =
        browser_app_reload_active_tab;
    let _active_tab: unsafe extern "C" fn(*const BrowserAppHandle, *mut *mut c_char) -> i32 =
        browser_app_active_tab_json;
    let _touch_tap: unsafe extern "C" fn(
        *mut BrowserAppHandle,
        f32,
        f32,
        u32,
        *mut *mut c_char,
    ) -> i32 = browser_app_dispatch_touch_tap;
    let _touch_swipe: unsafe extern "C" fn(
        *mut BrowserAppHandle,
        u32,
        f32,
        *mut *mut c_char,
    ) -> i32 = browser_app_dispatch_touch_swipe;
    let _pointer_click: unsafe extern "C" fn(
        *mut BrowserAppHandle,
        f32,
        f32,
        u32,
        *mut *mut c_char,
    ) -> i32 = browser_app_dispatch_pointer_click;
    let _dismiss_overlay: unsafe extern "C" fn(*mut BrowserAppHandle, *mut *mut c_char) -> i32 =
        browser_app_dismiss_overlay;
    let _handoff_mode: unsafe extern "C" fn(*const BrowserAppHandle, *mut u32) -> i32 =
        browser_app_handoff_mode;
    let _handoff_state: unsafe extern "C" fn(*const BrowserAppHandle, *mut *mut c_char) -> i32 =
        browser_app_handoff_state_json;
    let _emergency_stop: unsafe extern "C" fn(*mut BrowserAppHandle) -> i32 =
        browser_app_emergency_stop;
    let _preauth: unsafe extern "C" fn(
        *mut BrowserAppHandle,
        *const c_char,
        *const c_char,
        u32,
        u32,
        u32,
        *const c_char,
        *mut *mut c_char,
    ) -> i32 = browser_app_submit_preauth_decision;
    let _preauth_with_msg: unsafe extern "C" fn(
        *mut BrowserAppHandle,
        *const c_char,
        *const c_char,
        u32,
        u32,
        u32,
        *const c_char,
        *const c_char,
        *mut *mut c_char,
    ) -> i32 = browser_app_submit_preauth_decision_with_message;
    let _tab_ctx_mode: unsafe extern "C" fn(*const BrowserAppHandle, *mut u32) -> i32 =
        browser_app_active_tab_context_mode;
    let _tab_ctx_summary: unsafe extern "C" fn(*const BrowserAppHandle, *mut *mut c_char) -> i32 =
        browser_app_tab_context_summary_json;
    let _set_tab_ctx_mode: unsafe extern "C" fn(
        *mut BrowserAppHandle,
        u64,
        u32,
        *const c_char,
    ) -> i32 = browser_app_set_tab_context_mode;
    let _selective_copy: unsafe extern "C" fn(
        *mut BrowserAppHandle,
        u64,
        u32,
        *const c_char,
        *const c_char,
        *const c_char,
        *mut *mut c_char,
    ) -> i32 = browser_app_selective_copy_to_agent;
    let _set_translation_override: unsafe extern "C" fn(
        *mut BrowserAppHandle,
        u32,
        *const c_char,
    ) -> i32 = browser_app_set_agent_translation_override;
    let _get_translation_override: unsafe extern "C" fn(
        *const BrowserAppHandle,
        *mut u32,
        *mut *mut c_char,
    ) -> i32 = browser_app_get_agent_translation_override_json;
    let _a11y: unsafe extern "C" fn(*const BrowserAppHandle, *mut *mut c_char) -> i32 =
        browser_app_accessibility_snapshot_json;
    let _a11y_action: unsafe extern "C" fn(
        *mut BrowserAppHandle,
        u64,
        i32,
        *const c_char,
        *mut *mut c_char,
    ) -> i32 = browser_app_dispatch_accessibility_action;
    let _media_prefs: unsafe extern "C" fn(*mut BrowserAppHandle, u32, u32, u32) -> i32 =
        browser_app_set_media_preferences;
    let _font_scale: unsafe extern "C" fn(*mut BrowserAppHandle, f32) -> i32 =
        browser_app_set_font_scale;
    let _status: unsafe extern "C" fn(*const BrowserAppHandle, *mut *mut c_char) -> i32 =
        browser_app_status_summary_json;
    let _inspect_metadata: unsafe extern "C" fn(
        *mut BrowserAppHandle,
        *const u8,
        usize,
        *const c_char,
        *const c_char,
        *mut *mut c_char,
    ) -> i32 = browser_app_inspect_file_metadata_json;
    let _edit_media: unsafe extern "C" fn(
        *mut BrowserAppHandle,
        *const c_char,
        *mut *mut c_char,
    ) -> i32 = browser_app_edit_captured_media_json;
    let _render_rgba: unsafe extern "C" fn(
        *mut BrowserAppHandle,
        u32,
        u32,
        *mut *mut u8,
        *mut usize,
        *mut u32,
        *mut u32,
    ) -> i32 = browser_app_render_viewport_rgba;
    let _bytes_free: unsafe extern "C" fn(*mut u8, usize) -> i32 = browser_app_bytes_free;
    let _scroll_viewport: unsafe extern "C" fn(
        *mut BrowserAppHandle,
        f32,
        f32,
        *mut f32,
        *mut f32,
    ) -> i32 = browser_app_scroll_viewport;
    let _string_free: unsafe extern "C" fn(*mut c_char) -> i32 = browser_app_string_free;

    assert!(header.contains("typedef struct BrowserAppHandle BrowserAppHandle;"));
    assert!(header.contains("#include <stdint.h>"));
    assert!(header.contains("extern \"C\""));

    for expected_decl in [
        "int32_t browser_app_create(",
        "int32_t browser_app_create_with_profile(",
        "int32_t browser_app_destroy(BrowserAppHandle *handle);",
        "int32_t browser_app_hot_swap_mode(",
        "int32_t browser_app_handle_viewport_resize(",
        "int32_t browser_app_update_viewport_geometry_json(",
        "int32_t browser_app_open_tab(",
        "int32_t browser_app_navigate_tab(",
        "int32_t browser_app_switch_tab(",
        "int32_t browser_app_close_tab(",
        "int32_t browser_app_tab_count(",
        "int32_t browser_app_submit_omnibox_url(",
        "int32_t browser_app_go_back(BrowserAppHandle *handle);",
        "int32_t browser_app_go_forward(BrowserAppHandle *handle);",
        "int32_t browser_app_reload_active_tab(BrowserAppHandle *handle);",
        "int32_t browser_app_active_tab_json(",
        "int32_t browser_app_dispatch_touch_tap(",
        "int32_t browser_app_dispatch_touch_swipe(",
        "int32_t browser_app_dispatch_pointer_click(",
        "int32_t browser_app_dismiss_overlay(",
        "int32_t browser_app_handoff_mode(",
        "int32_t browser_app_handoff_state_json(",
        "int32_t browser_app_emergency_stop(BrowserAppHandle *handle);",
        "int32_t browser_app_submit_preauth_decision(",
        "int32_t browser_app_submit_preauth_decision_with_message(",
        "int32_t browser_app_active_tab_context_mode(",
        "int32_t browser_app_tab_context_summary_json(",
        "int32_t browser_app_set_tab_context_mode(",
        "int32_t browser_app_selective_copy_to_agent(",
        "int32_t browser_app_set_agent_translation_override(",
        "int32_t browser_app_get_agent_translation_override_json(",
        "int32_t browser_app_accessibility_snapshot_json(",
        "int32_t browser_app_dispatch_accessibility_action(",
        "int32_t browser_app_set_media_preferences(",
        "int32_t browser_app_set_font_scale(",
        "int32_t browser_app_status_summary_json(",
        "int32_t browser_app_inspect_file_metadata_json(",
        "int32_t browser_app_edit_captured_media_json(",
        "int32_t browser_app_render_viewport_rgba(",
        "int32_t browser_app_bytes_free(uint8_t *ptr, size_t len);",
        "int32_t browser_app_scroll_viewport(",
        "int32_t browser_app_set_privacy_signals(",
        "int32_t browser_app_string_free(char *ptr);",
    ] {
        assert!(
            header.contains(expected_decl),
            "C99 header missing expected declaration: {expected_decl}"
        );
    }

    for (macro_name, value) in [
        (
            "BROWSER_APP_HOST_DESKTOP",
            i64::from(BROWSER_APP_HOST_DESKTOP),
        ),
        (
            "BROWSER_APP_HOST_ANDROID",
            i64::from(BROWSER_APP_HOST_ANDROID),
        ),
        ("BROWSER_APP_HOST_IOS", i64::from(BROWSER_APP_HOST_IOS)),
        (
            "BROWSER_APP_MODE_HEADLESS",
            i64::from(BROWSER_APP_MODE_HEADLESS),
        ),
        ("BROWSER_APP_MODE_GUI", i64::from(BROWSER_APP_MODE_GUI)),
        (
            "BROWSER_APP_ORIENTATION_PORTRAIT",
            i64::from(BROWSER_APP_ORIENTATION_PORTRAIT),
        ),
        (
            "BROWSER_APP_ORIENTATION_LANDSCAPE",
            i64::from(BROWSER_APP_ORIENTATION_LANDSCAPE),
        ),
        ("BROWSER_APP_SWIPE_LEFT", i64::from(BROWSER_APP_SWIPE_LEFT)),
        (
            "BROWSER_APP_SWIPE_RIGHT",
            i64::from(BROWSER_APP_SWIPE_RIGHT),
        ),
        ("BROWSER_APP_SWIPE_UP", i64::from(BROWSER_APP_SWIPE_UP)),
        ("BROWSER_APP_SWIPE_DOWN", i64::from(BROWSER_APP_SWIPE_DOWN)),
        (
            "BROWSER_APP_POINTER_PRIMARY",
            i64::from(BROWSER_APP_POINTER_PRIMARY),
        ),
        (
            "BROWSER_APP_POINTER_SECONDARY",
            i64::from(BROWSER_APP_POINTER_SECONDARY),
        ),
        (
            "BROWSER_APP_POINTER_MIDDLE",
            i64::from(BROWSER_APP_POINTER_MIDDLE),
        ),
        (
            "BROWSER_APP_HANDOFF_HUMAN",
            i64::from(BROWSER_APP_HANDOFF_HUMAN),
        ),
        (
            "BROWSER_APP_HANDOFF_AI_AGENT",
            i64::from(BROWSER_APP_HANDOFF_AI_AGENT),
        ),
        (
            "BROWSER_APP_HANDOFF_COLLABORATIVE",
            i64::from(BROWSER_APP_HANDOFF_COLLABORATIVE),
        ),
        (
            "BROWSER_APP_HANDOFF_WAITING_FOR_HUMAN",
            i64::from(BROWSER_APP_HANDOFF_WAITING_FOR_HUMAN),
        ),
        (
            "BROWSER_APP_PREAUTH_DENY",
            i64::from(BROWSER_APP_PREAUTH_DENY),
        ),
        (
            "BROWSER_APP_PREAUTH_ALLOW_ONCE",
            i64::from(BROWSER_APP_PREAUTH_ALLOW_ONCE),
        ),
        (
            "BROWSER_APP_PREAUTH_ALLOW_TIMES",
            i64::from(BROWSER_APP_PREAUTH_ALLOW_TIMES),
        ),
        (
            "BROWSER_APP_PREAUTH_ALLOW_FOR_SESSION",
            i64::from(BROWSER_APP_PREAUTH_ALLOW_FOR_SESSION),
        ),
        (
            "BROWSER_APP_PREAUTH_ALLOW_PERMANENTLY",
            i64::from(BROWSER_APP_PREAUTH_ALLOW_PERMANENTLY),
        ),
        ("BROWSER_APP_RISK_LOW", i64::from(BROWSER_APP_RISK_LOW)),
        (
            "BROWSER_APP_RISK_MEDIUM",
            i64::from(BROWSER_APP_RISK_MEDIUM),
        ),
        ("BROWSER_APP_RISK_HIGH", i64::from(BROWSER_APP_RISK_HIGH)),
        (
            "BROWSER_APP_RISK_CRITICAL",
            i64::from(BROWSER_APP_RISK_CRITICAL),
        ),
        (
            "BROWSER_APP_COLOR_SCHEME_NO_PREFERENCE",
            i64::from(BROWSER_APP_COLOR_SCHEME_NO_PREFERENCE),
        ),
        (
            "BROWSER_APP_COLOR_SCHEME_LIGHT",
            i64::from(BROWSER_APP_COLOR_SCHEME_LIGHT),
        ),
        (
            "BROWSER_APP_COLOR_SCHEME_DARK",
            i64::from(BROWSER_APP_COLOR_SCHEME_DARK),
        ),
        (
            "BROWSER_APP_CONTRAST_NO_PREFERENCE",
            i64::from(BROWSER_APP_CONTRAST_NO_PREFERENCE),
        ),
        (
            "BROWSER_APP_CONTRAST_MORE",
            i64::from(BROWSER_APP_CONTRAST_MORE),
        ),
        (
            "BROWSER_APP_CONTRAST_LESS",
            i64::from(BROWSER_APP_CONTRAST_LESS),
        ),
        (
            "BROWSER_APP_REDUCED_MOTION_NO_PREFERENCE",
            i64::from(BROWSER_APP_REDUCED_MOTION_NO_PREFERENCE),
        ),
        (
            "BROWSER_APP_REDUCED_MOTION_REDUCE",
            i64::from(BROWSER_APP_REDUCED_MOTION_REDUCE),
        ),
        (
            "BROWSER_APP_TAB_CONTEXT_DUAL_ISOLATED",
            i64::from(BROWSER_APP_TAB_CONTEXT_DUAL_ISOLATED),
        ),
        (
            "BROWSER_APP_TAB_CONTEXT_UNIFIED_SHARED",
            i64::from(BROWSER_APP_TAB_CONTEXT_UNIFIED_SHARED),
        ),
        (
            "BROWSER_APP_SELECTIVE_COPY_SETTING",
            i64::from(BROWSER_APP_SELECTIVE_COPY_SETTING),
        ),
        (
            "BROWSER_APP_SELECTIVE_COPY_COOKIE",
            i64::from(BROWSER_APP_SELECTIVE_COPY_COOKIE),
        ),
        (
            "BROWSER_APP_SELECTIVE_COPY_OAUTH_HANDLE",
            i64::from(BROWSER_APP_SELECTIVE_COPY_OAUTH_HANDLE),
        ),
        (
            "BROWSER_APP_SELECTIVE_COPY_STORAGE",
            i64::from(BROWSER_APP_SELECTIVE_COPY_STORAGE),
        ),
        (
            "BROWSER_APP_TRANSLATION_OVERRIDE_DEFAULT_ENGLISH",
            i64::from(BROWSER_APP_TRANSLATION_OVERRIDE_DEFAULT_ENGLISH),
        ),
        (
            "BROWSER_APP_TRANSLATION_OVERRIDE_ORIGINAL_LANGUAGE",
            i64::from(BROWSER_APP_TRANSLATION_OVERRIDE_ORIGINAL_LANGUAGE),
        ),
        (
            "BROWSER_APP_TRANSLATION_OVERRIDE_USER_REQUESTED",
            i64::from(BROWSER_APP_TRANSLATION_OVERRIDE_USER_REQUESTED),
        ),
        (
            "BROWSER_APP_A11Y_ACTION_FOCUS",
            i64::from(BROWSER_APP_A11Y_ACTION_FOCUS),
        ),
        (
            "BROWSER_APP_A11Y_ACTION_CLICK",
            i64::from(BROWSER_APP_A11Y_ACTION_CLICK),
        ),
        (
            "BROWSER_APP_A11Y_ACTION_SCROLL_INTO_VIEW",
            i64::from(BROWSER_APP_A11Y_ACTION_SCROLL_INTO_VIEW),
        ),
        (
            "BROWSER_APP_A11Y_ACTION_SET_VALUE",
            i64::from(BROWSER_APP_A11Y_ACTION_SET_VALUE),
        ),
        (
            "BROWSER_APP_A11Y_ACTION_EXPAND",
            i64::from(BROWSER_APP_A11Y_ACTION_EXPAND),
        ),
        (
            "BROWSER_APP_A11Y_ACTION_COLLAPSE",
            i64::from(BROWSER_APP_A11Y_ACTION_COLLAPSE),
        ),
        ("BROWSER_APP_FFI_OK", i64::from(FfiStatus::Ok as i32)),
        (
            "BROWSER_APP_FFI_ERR_NULL_POINTER",
            i64::from(FfiStatus::NullPointer as i32),
        ),
        (
            "BROWSER_APP_FFI_ERR_INVALID_ARGUMENT",
            i64::from(FfiStatus::InvalidArgument as i32),
        ),
        (
            "BROWSER_APP_FFI_ERR_INVALID_UTF8",
            i64::from(FfiStatus::InvalidUtf8 as i32),
        ),
        (
            "BROWSER_APP_FFI_ERR_NAVIGATION_BLOCKED",
            i64::from(FfiStatus::NavigationBlocked as i32),
        ),
        (
            "BROWSER_APP_FFI_ERR_TAB_NOT_FOUND",
            i64::from(FfiStatus::TabNotFound as i32),
        ),
        (
            "BROWSER_APP_FFI_ERR_SERIALIZATION",
            i64::from(FfiStatus::SerializationError as i32),
        ),
        (
            "BROWSER_APP_FFI_ERR_INTERNAL",
            i64::from(FfiStatus::InternalError as i32),
        ),
        (
            "BROWSER_APP_FFI_ERR_NAVIGATION_FAILED",
            i64::from(FfiStatus::NavigationFailed as i32),
        ),
        (
            "BROWSER_APP_FFI_ERR_PANIC",
            i64::from(FfiStatus::Panic as i32),
        ),
    ] {
        let expected_suffix = format!("){value})");
        assert!(
            header
                .lines()
                .any(|line| line.contains(macro_name) && line.contains(&expected_suffix)),
            "C99 header missing constant `{macro_name}` with value `{value}`"
        );
    }
}
