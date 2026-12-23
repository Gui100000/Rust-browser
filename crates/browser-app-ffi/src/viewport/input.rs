//! Touch, pointer, text-input, and overlay dismissal C-ABI entrypoints.

use std::ffi::c_char;
use std::ptr;

use browser_app::viewport_hit_test::{
    apply_focused_viewport_text_input, focused_viewport_node_editability,
};
use browser_core::TabManager;
use browser_ui::{InputEvent, InputOutcome, PointerButton, UiCommand};
use serde_json::json;

use crate::string_ffi::{read_c_str_utf8, write_json_string};
use crate::types::{
    BrowserAppHandle, FfiStatus, decode_pointer_button, decode_swipe_direction, run_ffi_boundary,
};
use crate::viewport_hit_test::dispatch_viewport_point_activation;

fn validate_viewport_point(handle_ref: &BrowserAppHandle, x: f32, y: f32) -> Result<(), FfiStatus> {
    if !x.is_finite() || !y.is_finite() || x < 0.0 || y < 0.0 {
        return Err(FfiStatus::InvalidArgument);
    }
    let vp = handle_ref.app.layout().viewport;
    if f64::from(x) > f64::from(vp.width) || f64::from(y) > f64::from(vp.height) {
        return Err(FfiStatus::InvalidArgument);
    }
    Ok(())
}

/// Dispatches a touch tap gesture at logical viewport coordinates `(x, y)` with strict finiteness
/// and viewport-bounds validation.
///
/// Rejects `NaN`, infinite, negative, or out-of-viewport coordinates with
/// [`FfiStatus::InvalidArgument`]. On success, writes a heap-allocated JSON outcome C string into
/// `out_outcome_json` that the caller must free with
/// [`browser_app_string_free`](crate::browser_app_string_free).
///
/// # Safety
///
/// - `handle` must be null or a valid, exclusively borrowed pointer from
///   [`browser_app_create`](crate::browser_app_create).
/// - `out_outcome_json` must be null or a valid, writable pointer to a `*mut c_char`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn browser_app_dispatch_touch_tap(
    handle: *mut BrowserAppHandle,
    x: f32,
    y: f32,
    finger_id: u32,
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

        // SAFETY: `handle` is non-null and exclusively accessible per the safety contract.
        let handle_ref = unsafe { &mut *handle };
        if let Err(status) = validate_viewport_point(handle_ref, x, y) {
            return status;
        }

        let outcome = dispatch_viewport_point_activation(
            handle_ref,
            x,
            y,
            InputEvent::TouchTap { x, y, finger_id },
            true,
        );
        let consumed = !matches!(outcome, InputOutcome::Unhandled);
        if consumed {
            let tabs = handle_ref.app.tabs().list_tabs();
            handle_ref.app.ui_mut().sync_tabs(&tabs);
            handle_ref.bump_accessibility_revision();
        }

        let (focused_viewport_node_id, focused_node_editable) =
            focused_viewport_node_editability(&handle_ref.app);
        let payload = json!({
            "consumed": consumed,
            "outcome": outcome,
            "tab_drawer_open": handle_ref.app.ui().is_tab_drawer_open(),
            "emergency_stop_triggered": handle_ref.app.ui().emergency_stop_triggered(),
            "focused_viewport_node_id": focused_viewport_node_id,
            "focused_node_editable": focused_node_editable,
        });

        // SAFETY: `out_outcome_json` was verified non-null and writable.
        unsafe { write_json_string(serde_json::to_string(&payload), out_outcome_json) }
    })
}

/// Dispatches a directional touch swipe/scroll gesture with strict discriminant and finiteness
/// validation.
///
/// Rejects unknown `direction` discriminants as well as `NaN`, infinite, or negative
/// `distance_px` with [`FfiStatus::InvalidArgument`]. On success, writes a heap-allocated JSON
/// outcome C string into `out_outcome_json` that the caller must free with
/// [`browser_app_string_free`](crate::browser_app_string_free).
///
/// # Safety
///
/// - `handle` must be null or a valid, exclusively borrowed pointer from
///   [`browser_app_create`](crate::browser_app_create).
/// - `out_outcome_json` must be null or a valid, writable pointer to a `*mut c_char`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn browser_app_dispatch_touch_swipe(
    handle: *mut BrowserAppHandle,
    direction: u32,
    distance_px: f32,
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
        let dir = match decode_swipe_direction(direction) {
            Ok(dir) => dir,
            Err(status) => return status,
        };
        if !distance_px.is_finite() || distance_px < 0.0 {
            return FfiStatus::InvalidArgument;
        }

        // SAFETY: `handle` is non-null and exclusively accessible per the safety contract.
        let handle_ref = unsafe { &mut *handle };
        let outcome = handle_ref.app.handle_input_command(InputEvent::TouchSwipe {
            direction: dir,
            distance_px,
        });
        handle_ref.bump_accessibility_revision();

        let payload = json!({
            "consumed": !matches!(outcome, InputOutcome::Unhandled),
            "outcome": outcome,
            "tab_drawer_open": handle_ref.app.ui().is_tab_drawer_open(),
            "emergency_stop_triggered": handle_ref.app.ui().emergency_stop_triggered(),
        });

        // SAFETY: `out_outcome_json` was verified non-null and writable.
        unsafe { write_json_string(serde_json::to_string(&payload), out_outcome_json) }
    })
}

/// Dispatches a pointer click event at logical viewport coordinates `(x, y)` with strict
/// finiteness, bounds, and button discriminant validation.
///
/// On success, writes a heap-allocated JSON outcome C string into `out_outcome_json` that the
/// caller must free with [`browser_app_string_free`](crate::browser_app_string_free).
///
/// # Safety
///
/// - `handle` must be null or a valid, exclusively borrowed pointer from
///   [`browser_app_create`](crate::browser_app_create).
/// - `out_outcome_json` must be null or a valid, writable pointer to a `*mut c_char`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn browser_app_dispatch_pointer_click(
    handle: *mut BrowserAppHandle,
    x: f32,
    y: f32,
    button: u32,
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
        let pointer_button = match decode_pointer_button(button) {
            Ok(button) => button,
            Err(status) => return status,
        };

        // SAFETY: `handle` is non-null and exclusively accessible per the safety contract.
        let handle_ref = unsafe { &mut *handle };
        if let Err(status) = validate_viewport_point(handle_ref, x, y) {
            return status;
        }

        let outcome = dispatch_viewport_point_activation(
            handle_ref,
            x,
            y,
            InputEvent::PointerClick {
                x,
                y,
                button: pointer_button,
            },
            pointer_button == PointerButton::Primary,
        );
        let consumed = !matches!(outcome, InputOutcome::Unhandled);
        if consumed {
            let tabs = handle_ref.app.tabs().list_tabs();
            handle_ref.app.ui_mut().sync_tabs(&tabs);
            handle_ref.bump_accessibility_revision();
        }

        let payload = json!({
            "consumed": consumed,
            "outcome": outcome,
            "tab_drawer_open": handle_ref.app.ui().is_tab_drawer_open(),
            "emergency_stop_triggered": handle_ref.app.ui().emergency_stop_triggered(),
        });

        // SAFETY: `out_outcome_json` was verified non-null and writable.
        unsafe { write_json_string(serde_json::to_string(&payload), out_outcome_json) }
    })
}

/// Dismisses an active modal safety overlay or open phone slide-over tab drawer (backdrop
/// dismissal / Escape equivalent).
///
/// On success, writes a heap-allocated JSON outcome C string into `out_outcome_json` that the
/// caller must free with [`browser_app_string_free`](crate::browser_app_string_free).
///
/// # Safety
///
/// - `handle` must be null or a valid, exclusively borrowed pointer from
///   [`browser_app_create`](crate::browser_app_create).
/// - `out_outcome_json` must be null or a valid, writable pointer to a `*mut c_char`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn browser_app_dismiss_overlay(
    handle: *mut BrowserAppHandle,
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

        // SAFETY: `handle` is non-null and exclusively accessible per the safety contract.
        let handle_ref = unsafe { &mut *handle };
        let had_safety_prompt = handle_ref.app.ui().active_safety_prompt().is_some();
        let had_active_drawer = handle_ref.app.ui().active_drawer().is_some();
        let tab_drawer_open_before = handle_ref.app.ui().is_tab_drawer_open();

        let outcome = handle_ref
            .app
            .handle_input_command(InputEvent::DismissOverlay);

        let (consumed, dismissed_target) = match &outcome {
            InputOutcome::Command(UiCommand::DismissSafetyPrompt) => (true, Some("safety_prompt")),
            InputOutcome::Unhandled => {
                if handle_ref.app.ui().is_tab_drawer_open() {
                    handle_ref.app.ui_mut().set_tab_drawer_open(false);
                    (true, Some("tab_drawer"))
                } else {
                    (false, None)
                }
            }
            _ => {
                let target =
                    if had_safety_prompt && handle_ref.app.ui().active_safety_prompt().is_none() {
                        "safety_prompt"
                    } else if had_active_drawer && handle_ref.app.ui().active_drawer().is_none() {
                        "drawer"
                    } else if tab_drawer_open_before && !handle_ref.app.ui().is_tab_drawer_open() {
                        "tab_drawer"
                    } else {
                        "overlay"
                    };
                (true, Some(target))
            }
        };

        if consumed {
            handle_ref.bump_accessibility_revision();
        }

        let payload = json!({
            "consumed": consumed,
            "dismissed_target": dismissed_target,
            "outcome": outcome,
            "tab_drawer_open": handle_ref.app.ui().is_tab_drawer_open(),
        });

        // SAFETY: `out_outcome_json` was verified non-null and writable.
        unsafe { write_json_string(serde_json::to_string(&payload), out_outcome_json) }
    })
}

/// Dispatches UTF-8 text commit and/or trailing character deletions (`backspace_count`) to the
/// currently focused editable webpage `ViewportNode` via
/// [`browser_app::BrowserApp::execute_viewport_accessibility_action`].
///
/// `text_utf8` may be `NULL` (treated as an empty string for pure Backspace edits). When non-null,
/// invalid UTF-8 is rejected with [`FfiStatus::InvalidUtf8`]. On success, writes a heap-allocated
/// JSON outcome (`{"consumed": bool, "node_id": u64 | null, "value": string | null}`) into
/// `out_outcome_json` that the caller must free with
/// [`browser_app_string_free`](crate::browser_app_string_free).
///
/// # Safety
///
/// - `handle` must be null or a valid, exclusively borrowed pointer from
///   [`browser_app_create`](crate::browser_app_create).
/// - `text_utf8` must be null or a valid NUL-terminated C string.
/// - `out_outcome_json` must be null or a valid, writable pointer to a `*mut c_char`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn browser_app_dispatch_viewport_text_input(
    handle: *mut BrowserAppHandle,
    text_utf8: *const c_char,
    backspace_count: u32,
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
        let text = if text_utf8.is_null() {
            ""
        } else {
            // SAFETY: `text_utf8` was verified non-null and points to a NUL-terminated C string.
            match unsafe { read_c_str_utf8(text_utf8) } {
                Ok(text) => text,
                Err(status) => return status,
            }
        };

        // SAFETY: `handle` is non-null and exclusively accessible per the safety contract.
        let handle_ref = unsafe { &mut *handle };
        let outcome = apply_focused_viewport_text_input(&mut handle_ref.app, text, backspace_count);
        if outcome.consumed {
            handle_ref.bump_accessibility_revision();
        }

        let payload = json!({
            "consumed": outcome.consumed,
            "node_id": outcome.node_id,
            "value": outcome.value,
        });

        // SAFETY: `out_outcome_json` was verified non-null and writable.
        unsafe { write_json_string(serde_json::to_string(&payload), out_outcome_json) }
    })
}
