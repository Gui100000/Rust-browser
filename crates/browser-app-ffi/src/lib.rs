//! Panic-safe C-ABI FFI bridge for embedding [`browser_app::BrowserApp`] in Desktop, Android, and iOS host shells.
//!
//! This crate exposes a minimal, stable C99 interface over an opaque [`BrowserAppHandle`] pointer.
//! Every `extern "C"` entrypoint:
//! - Validates all pointer arguments and integer enum discriminants before use.
//! - Catches Rust panics at the FFI boundary via [`std::panic::catch_unwind`] so panics never
//!   unwind across C, Swift, or Kotlin/JNI frames.
//! - Returns explicit [`i32`] status codes matching [`FfiStatus`].
//!
//! The matching C99 header is checked in at `crates/browser-app-ffi/include/browser_app_ffi.h`.
//!
//! # Example
//!
//! ```rust
//! use std::ffi::{CStr, CString};
//! use std::ptr;
//!
//! use browser_app_ffi::{
//!     browser_app_close_tab, browser_app_create, browser_app_destroy,
//!     browser_app_handle_viewport_resize, browser_app_hot_swap_mode, browser_app_open_tab,
//!     browser_app_status_summary_json, browser_app_string_free, BrowserAppHandle, FfiStatus,
//!     BROWSER_APP_HOST_IOS, BROWSER_APP_MODE_GUI, BROWSER_APP_MODE_HEADLESS,
//! };
//!
//! let mut handle: *mut BrowserAppHandle = ptr::null_mut();
//! let status = unsafe {
//!     browser_app_create(
//!         BROWSER_APP_HOST_IOS,
//!         BROWSER_APP_MODE_HEADLESS,
//!         390,
//!         844,
//!         3.0,
//!         &mut handle,
//!     )
//! };
//! assert_eq!(status, FfiStatus::Ok as i32);
//! assert!(!handle.is_null());
//!
//! let url = CString::new("https://www.rust-lang.org").expect("valid C string");
//! let mut tab_id: u64 = 0;
//! assert_eq!(
//!     unsafe { browser_app_open_tab(handle, url.as_ptr(), &mut tab_id) },
//!     FfiStatus::Ok as i32
//! );
//! assert!(tab_id > 0);
//!
//! assert_eq!(
//!     unsafe { browser_app_hot_swap_mode(handle, BROWSER_APP_MODE_GUI) },
//!     FfiStatus::Ok as i32
//! );
//! assert_eq!(
//!     unsafe { browser_app_handle_viewport_resize(handle, 820, 1180, 2.0, 24, 20, 0, 0) },
//!     FfiStatus::Ok as i32
//! );
//!
//! let mut json_ptr: *mut std::ffi::c_char = ptr::null_mut();
//! assert_eq!(
//!     unsafe { browser_app_status_summary_json(handle, &mut json_ptr) },
//!     FfiStatus::Ok as i32
//! );
//! let json_str = unsafe { CStr::from_ptr(json_ptr) }
//!     .to_str()
//!     .expect("valid UTF-8 JSON");
//! assert!(json_str.contains("\"host_target\":\"ios\""));
//! assert!(json_str.contains("\"execution_mode\":\"gui\""));
//! assert!(json_str.contains("\"layout_mode\":\"tablet_split_view\""));
//! assert_eq!(unsafe { browser_app_string_free(json_ptr) }, FfiStatus::Ok as i32);
//!
//! assert_eq!(unsafe { browser_app_close_tab(handle, tab_id) }, FfiStatus::Ok as i32);
//! assert_eq!(unsafe { browser_app_destroy(handle) }, FfiStatus::Ok as i32);
//! ```

#![deny(unsafe_op_in_unsafe_fn)]
#![warn(missing_docs)]
#![deny(rustdoc::broken_intra_doc_links)]

mod accessibility;
mod action_log;
mod ai_oversight;
mod browsing;
mod find_in_page;
mod handoff;
mod lifecycle;
mod media_and_metadata;
mod navigation;
mod string_ffi;
mod tab_context;
mod translation;
mod types;
mod updater;
mod viewport;
mod viewport_hit_test;

#[cfg(test)]
mod oversight_tests;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod updater_tests;

pub use accessibility::{
    browser_app_accessibility_snapshot_json, browser_app_dispatch_accessibility_action,
    browser_app_set_font_scale, browser_app_set_media_preferences,
};
pub use action_log::{
    browser_app_action_log_clear_all, browser_app_action_log_delete_ids,
    browser_app_action_log_export, browser_app_action_log_import,
    browser_app_action_log_query_json,
};
pub use ai_oversight::{
    browser_app_ai_inspector_inject_directive, browser_app_ai_inspector_pause,
    browser_app_ai_inspector_resume, browser_app_ai_inspector_snapshot_json,
    browser_app_list_preauth_grants_json, browser_app_pending_preauth_json,
    browser_app_restore_checkpoint, browser_app_revoke_preauth_grant,
    browser_app_rollback_agent_steps,
};
pub use browsing::{
    browser_app_browsing_drawers_json, browser_app_cancel_download, browser_app_clear_history,
    browser_app_remove_bookmark, browser_app_remove_download, browser_app_remove_history_entry,
    browser_app_toggle_bookmark,
};
pub use find_in_page::{
    browser_app_find_in_page_close, browser_app_find_in_page_json,
    browser_app_find_in_page_step_json,
};
pub use handoff::{
    browser_app_emergency_stop, browser_app_handoff_mode, browser_app_handoff_state_json,
    browser_app_submit_preauth_decision, browser_app_submit_preauth_decision_with_message,
};
pub use lifecycle::{
    browser_app_create, browser_app_create_with_profile, browser_app_destroy,
    browser_app_enable_experimental_tls, browser_app_hot_swap_mode,
    browser_app_set_adblock_enabled, browser_app_set_privacy_signals,
    browser_app_status_summary_json, browser_app_ui_snapshot_json,
};
pub use media_and_metadata::{
    browser_app_edit_captured_media_json, browser_app_inspect_file_metadata_json,
};
pub use navigation::{
    browser_app_active_tab_json, browser_app_close_tab, browser_app_go_back,
    browser_app_go_forward, browser_app_navigate_tab, browser_app_open_tab,
    browser_app_reload_active_tab, browser_app_submit_omnibox_url, browser_app_switch_tab,
    browser_app_tab_count,
};
pub use string_ffi::browser_app_string_free;
pub use tab_context::{
    browser_app_active_tab_context_mode, browser_app_selective_copy_to_agent,
    browser_app_set_tab_context_mode, browser_app_tab_context_summary_json,
};
pub use translation::{
    browser_app_get_agent_translation_override_json, browser_app_set_agent_translation_override,
};
pub use types::{
    BROWSER_APP_A11Y_ACTION_CLICK, BROWSER_APP_A11Y_ACTION_COLLAPSE,
    BROWSER_APP_A11Y_ACTION_EXPAND, BROWSER_APP_A11Y_ACTION_FOCUS,
    BROWSER_APP_A11Y_ACTION_SCROLL_INTO_VIEW, BROWSER_APP_A11Y_ACTION_SET_VALUE,
    BROWSER_APP_ACTION_LOG_FORMAT_JSON, BROWSER_APP_ACTION_LOG_FORMAT_NDJSON,
    BROWSER_APP_ACTION_LOG_IMPORT_APPEND, BROWSER_APP_ACTION_LOG_IMPORT_REPLACE,
    BROWSER_APP_ACTION_LOG_SEGMENT_AI_AGENT, BROWSER_APP_ACTION_LOG_SEGMENT_ALL,
    BROWSER_APP_ACTION_LOG_SEGMENT_HUMAN, BROWSER_APP_ACTION_LOG_SEGMENT_NON_AGENTIC_LLM,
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
    BROWSER_APP_TRANSLATION_OVERRIDE_USER_REQUESTED, BROWSER_APP_UPDATE_CHANNEL_PRERELEASE,
    BROWSER_APP_UPDATE_CHANNEL_STABLE, BrowserAppHandle, FfiStatus,
};
pub use updater::{browser_app_check_update_json, browser_app_download_verified_update_apk};
pub use viewport::{
    browser_app_bytes_free, browser_app_dismiss_overlay, browser_app_dispatch_pointer_click,
    browser_app_dispatch_touch_swipe, browser_app_dispatch_touch_tap,
    browser_app_dispatch_viewport_text_input, browser_app_handle_viewport_resize,
    browser_app_render_viewport_rgba, browser_app_scroll_viewport, browser_app_set_viewport_zoom,
    browser_app_update_viewport_geometry_json,
};
