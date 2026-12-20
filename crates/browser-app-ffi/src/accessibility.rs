//! Assistive accessibility snapshot and action-dispatch C-ABI entrypoints for mobile/desktop
//! screen readers.

use std::ffi::{CStr, c_char};
use std::ptr;

use browser_core::{TabId, TabManager, is_bidi_or_zero_width};
use browser_ui::{
    AccessibilityActionKind, InputEvent, InputOutcome, UiCommand, VIEWPORT_NODE_ID_BASE,
};
use serde_json::json;

use crate::string_ffi::write_json_string;
use crate::types::{
    BROWSER_APP_A11Y_ACTION_COLLAPSE, BROWSER_APP_A11Y_ACTION_EXPAND,
    BROWSER_APP_A11Y_ACTION_FOCUS, BROWSER_APP_A11Y_ACTION_SET_VALUE, BrowserAppHandle,
    FfiAccessibilityAction, FfiStatus, decode_accessibility_action, decode_color_scheme,
    decode_contrast, decode_reduced_motion, run_ffi_boundary,
};

/// Base offset matching `AccessKitBridge::TAB_NODE_BASE` for per-tab tree item node IDs.
const TAB_NODE_BASE: u64 = 1_000_000;

/// Maximum permitted raw UTF-8 byte length for `value_utf8` in
/// [`browser_app_dispatch_accessibility_action`].
const MAX_A11Y_SET_VALUE_BYTES: usize = 64 * 1024;

/// Decodes a non-null, NUL-terminated UTF-8 C string bounded to [`MAX_A11Y_SET_VALUE_BYTES`].
///
/// # Safety
///
/// `ptr` must be non-null and point to a valid NUL-terminated C string that remains valid for `'a`.
unsafe fn read_bounded_a11y_value_utf8<'a>(ptr: *const c_char) -> Result<&'a str, FfiStatus> {
    // SAFETY: Caller guarantees `ptr` is non-null and points to a valid NUL-terminated C string.
    let c_str = unsafe { CStr::from_ptr(ptr) };
    if c_str.to_bytes().len() > MAX_A11Y_SET_VALUE_BYTES {
        return Err(FfiStatus::InvalidArgument);
    }
    c_str.to_str().map_err(|_| FfiStatus::InvalidUtf8)
}

/// Strips ASCII/Unicode control characters and bidirectional/zero-width format characters from
/// assistive `SetValue` payloads before mutating UI or viewport state.
fn sanitize_a11y_set_value(raw: &str) -> String {
    raw.chars()
        .filter(|&ch| !ch.is_control() && !is_bidi_or_zero_width(ch))
        .collect()
}

/// Serializes the current [`browser_ui::AccessibilitySnapshot`] (chrome landmarks, tab tree,
/// URL bar, handoff switch, active safety prompt, live-region announcements, and mounted web
/// viewport semantic nodes) as a NUL-terminated UTF-8 JSON string for Android TalkBack and iOS
/// VoiceOver assistive bridges.
///
/// On success, writes a heap-allocated C string pointer into `out_json` that the caller must free
/// with [`browser_app_string_free`](crate::browser_app_string_free).
///
/// # Safety
///
/// - `handle` must be null or a valid shared pointer from
///   [`browser_app_create`](crate::browser_app_create).
/// - `out_json` must be null or a valid, writable pointer to a `*mut c_char`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn browser_app_accessibility_snapshot_json(
    handle: *const BrowserAppHandle,
    out_json: *mut *mut c_char,
) -> i32 {
    run_ffi_boundary(|| {
        if out_json.is_null() {
            return FfiStatus::NullPointer;
        }
        // SAFETY: `out_json` was verified non-null and writable per the safety contract.
        unsafe {
            *out_json = ptr::null_mut();
        }
        if handle.is_null() {
            return FfiStatus::NullPointer;
        }

        // SAFETY: `handle` is non-null and valid for shared reads per the safety contract.
        let handle_ref = unsafe { &*handle };
        let snapshot = handle_ref.app.ui().accessibility_snapshot();
        // SAFETY: `out_json` was verified non-null and writable.
        unsafe { write_json_string(serde_json::to_string(&snapshot), out_json) }
    })
}

/// Dispatches an assistive-technology action (`Focus`, `Click`, `ScrollIntoView`, `SetValue`,
/// `Expand`, or `Collapse`) against `target_node_id` in [`browser_app::BrowserApp`].
///
/// Validates all pointers, action discriminants (`BROWSER_APP_A11Y_ACTION_*`), and UTF-8 strings
/// fail-closed before mutating state:
/// - Returns [`FfiStatus::NullPointer`] if `handle` or `out_outcome_json` is null, or if
///   `action == BROWSER_APP_A11Y_ACTION_SET_VALUE` and `value_utf8` is null.
/// - Returns [`FfiStatus::InvalidArgument`] if `action` is not a known
///   `BROWSER_APP_A11Y_ACTION_*` discriminant or if `value_utf8` exceeds `64 KiB`.
/// - Returns [`FfiStatus::InvalidUtf8`] if `value_utf8` is non-null and not valid UTF-8.
///
/// For non-`SetValue` actions, `value_utf8` may be null. For `SetValue`, an empty NUL-terminated
/// string (`""`) is accepted to clear an editable control, and control / Unicode bidirectional /
/// zero-width format characters are stripped fail-closed before mutating state. Active modal safety
/// prompts continue to block background viewport and tab-tree actions fail-closed.
///
/// On success, writes a heap-allocated UTF-8 JSON outcome payload containing `consumed`, `action`,
/// `target_node_id`, `outcome`, `focus_target`, `latest_announcement`, and `snapshot_revision`
/// into `out_outcome_json` that the caller must free with
/// [`browser_app_string_free`](crate::browser_app_string_free).
///
/// # Safety
///
/// - `handle` must be null or a valid, exclusively borrowed pointer from
///   [`browser_app_create`](crate::browser_app_create).
/// - `value_utf8` must be null or point to a valid NUL-terminated C string.
/// - `out_outcome_json` must be null or a valid, writable pointer to a `*mut c_char`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn browser_app_dispatch_accessibility_action(
    handle: *mut BrowserAppHandle,
    target_node_id: u64,
    action: i32,
    value_utf8: *const c_char,
    out_outcome_json: *mut *mut c_char,
) -> i32 {
    run_ffi_boundary(|| {
        if out_outcome_json.is_null() {
            return FfiStatus::NullPointer;
        }
        // SAFETY: `out_outcome_json` was verified non-null and writable per the safety contract.
        unsafe {
            *out_outcome_json = ptr::null_mut();
        }
        if handle.is_null() {
            return FfiStatus::NullPointer;
        }

        if !(BROWSER_APP_A11Y_ACTION_FOCUS..=BROWSER_APP_A11Y_ACTION_COLLAPSE).contains(&action) {
            return FfiStatus::InvalidArgument;
        }

        let decoded_value = if action == BROWSER_APP_A11Y_ACTION_SET_VALUE {
            if value_utf8.is_null() {
                return FfiStatus::NullPointer;
            }
            // SAFETY: `value_utf8` was verified non-null and points to a NUL-terminated C string.
            let text = match unsafe { read_bounded_a11y_value_utf8(value_utf8) } {
                Ok(text) => sanitize_a11y_set_value(text),
                Err(status) => return status,
            };
            Some(text)
        } else if !value_utf8.is_null() {
            // Fail closed on oversized or corrupt non-UTF-8 strings even for actions that ignore
            // `value_utf8`.
            // SAFETY: `value_utf8` was verified non-null and points to a NUL-terminated C string.
            if let Err(status) = unsafe { read_bounded_a11y_value_utf8(value_utf8) } {
                return status;
            }
            None
        } else {
            None
        };

        let (decoded_action, action_name) = match decode_accessibility_action(action, decoded_value)
        {
            Ok(decoded) => decoded,
            Err(status) => return status,
        };

        // SAFETY: `handle` is non-null and exclusively accessible per the safety contract.
        let handle_ref = unsafe { &mut *handle };

        let outcome = match decoded_action {
            FfiAccessibilityAction::Focus => {
                handle_ref
                    .app
                    .handle_input_command(InputEvent::AccessibilityAction {
                        target_node_id,
                        action: AccessibilityActionKind::Focus,
                    })
            }
            FfiAccessibilityAction::Click => {
                handle_ref
                    .app
                    .handle_input_command(InputEvent::AccessibilityAction {
                        target_node_id,
                        action: AccessibilityActionKind::Click,
                    })
            }
            FfiAccessibilityAction::ScrollIntoView => {
                handle_ref
                    .app
                    .handle_input_command(InputEvent::AccessibilityAction {
                        target_node_id,
                        action: AccessibilityActionKind::ScrollIntoView,
                    })
            }
            FfiAccessibilityAction::SetValue(value) => {
                handle_ref
                    .app
                    .handle_input_command(InputEvent::AccessibilityAction {
                        target_node_id,
                        action: AccessibilityActionKind::SetValue { value },
                    })
            }
            FfiAccessibilityAction::Expand | FfiAccessibilityAction::Collapse => {
                let expand = action == BROWSER_APP_A11Y_ACTION_EXPAND;
                if handle_ref.app.ui().active_safety_prompt().is_some() {
                    InputOutcome::Unhandled
                } else if (TAB_NODE_BASE..VIEWPORT_NODE_ID_BASE).contains(&target_node_id) {
                    let tab_id = TabId(target_node_id - TAB_NODE_BASE);
                    if handle_ref.app.set_tab_expanded(tab_id, expand).is_ok() {
                        InputOutcome::Command(UiCommand::ToggleTabExpanded {
                            tab_id,
                            expanded: expand,
                        })
                    } else {
                        InputOutcome::Unhandled
                    }
                } else {
                    handle_ref
                        .app
                        .handle_input_command(InputEvent::AccessibilityAction {
                            target_node_id,
                            action: AccessibilityActionKind::Click,
                        })
                }
            }
        };

        if matches!(outcome, InputOutcome::Command(_)) {
            let tabs = handle_ref.app.tabs().list_tabs();
            handle_ref.app.ui_mut().sync_tabs(&tabs);
        }
        let snapshot = handle_ref.app.ui().accessibility_snapshot();
        let next_revision = handle_ref
            .bump_accessibility_revision()
            .max(snapshot.latest_announcement.sequence);
        handle_ref.accessibility_snapshot_revision = next_revision;

        let payload = json!({
            "consumed": !matches!(outcome, InputOutcome::Unhandled),
            "action": action_name,
            "target_node_id": target_node_id,
            "outcome": outcome,
            "focus_target": snapshot.focus.active_target,
            "latest_announcement": snapshot.latest_announcement,
            "snapshot_revision": next_revision,
        });

        // SAFETY: `out_outcome_json` was verified non-null and writable.
        unsafe { write_json_string(serde_json::to_string(&payload), out_outcome_json) }
    })
}

/// Synchronizes WCAG 2.2 user media preferences (`prefers-color-scheme`, `prefers-contrast`, and
/// `prefers-reduced-motion`) from a native Desktop, Android, or iOS host shell into the live
/// [`browser_app::BrowserApp`] web engine and accessibility model.
///
/// Rejects null handles with [`FfiStatus::NullPointer`] and any out-of-range enum discriminant
/// fail-closed with [`FfiStatus::InvalidArgument`] without mutating application state.
///
/// # Safety
///
/// - `handle` must be null or a valid mutable pointer from
///   [`browser_app_create`](crate::browser_app_create).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn browser_app_set_media_preferences(
    handle: *mut BrowserAppHandle,
    color_scheme: u32,
    contrast: u32,
    reduced_motion: u32,
) -> i32 {
    run_ffi_boundary(|| {
        if handle.is_null() {
            return FfiStatus::NullPointer;
        }
        let decoded_scheme = match decode_color_scheme(color_scheme) {
            Ok(value) => value,
            Err(status) => return status,
        };
        let decoded_contrast = match decode_contrast(contrast) {
            Ok(value) => value,
            Err(status) => return status,
        };
        let decoded_motion = match decode_reduced_motion(reduced_motion) {
            Ok(value) => value,
            Err(status) => return status,
        };

        // SAFETY: `handle` is non-null and exclusively owned by the caller for this call.
        let handle_ref = unsafe { &mut *handle };
        handle_ref
            .app
            .set_media_preferences(decoded_scheme, decoded_contrast, decoded_motion);
        handle_ref.app.sync_viewport_accessibility();
        handle_ref.bump_accessibility_revision();
        FfiStatus::Ok
    })
}

/// Synchronizes the host OS accessibility font-scale factor (e.g. Android
/// `Configuration.fontScale`) into [`browser_app::BrowserApp`] and recomputes web viewport
/// layout metrics and accessibility bounds.
///
/// Validates arguments fail-closed:
/// - Returns [`FfiStatus::NullPointer`] if `handle` is null.
/// - Returns [`FfiStatus::InvalidArgument`] if `font_scale` is non-finite (`NaN`, `±inf`) or
///   non-positive (`<= 0.0`) without mutating application state.
///
/// Positive finite values are clamped via [`browser_core::AccessibilityConfig::clamped_font_scale`]
/// (`0.5..=3.0`), applied through [`browser_app::BrowserApp::set_accessibility_config`], and
/// monotonically bump `accessibility_snapshot_revision`.
///
/// # Safety
///
/// - `handle` must be null or a valid mutable pointer from
///   [`browser_app_create`](crate::browser_app_create).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn browser_app_set_font_scale(
    handle: *mut BrowserAppHandle,
    font_scale: f32,
) -> i32 {
    run_ffi_boundary(|| {
        if handle.is_null() {
            return FfiStatus::NullPointer;
        }
        if !font_scale.is_finite() || font_scale <= 0.0 {
            return FfiStatus::InvalidArgument;
        }

        // SAFETY: `handle` is non-null and exclusively owned by the caller for this call.
        let handle_ref = unsafe { &mut *handle };
        let previous_media = handle_ref.app.media_query_context();
        let mut accessibility = handle_ref.app.config().accessibility.clone();
        accessibility.font_scale = font_scale;
        accessibility.font_scale = accessibility.clamped_font_scale();
        handle_ref.app.set_accessibility_config(accessibility);
        if handle_ref.app.media_query_context() != previous_media {
            handle_ref.app.set_media_preferences(
                previous_media.prefers_color_scheme,
                previous_media.prefers_contrast,
                previous_media.prefers_reduced_motion,
            );
        }
        handle_ref.app.sync_viewport_accessibility();
        handle_ref.bump_accessibility_revision();
        FfiStatus::Ok
    })
}
