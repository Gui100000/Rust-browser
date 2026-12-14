//! Viewport geometry, orientation, DPR, safe-area insets, and touch/pointer/overlay input C-ABI entrypoints.

use std::ffi::c_char;
use std::ptr;

use browser_core::ViewportSize;
use browser_ui::{
    InputEvent, InputOutcome, PointerButton, SafeAreaInsets, SwipeDirection, UiCommand,
};
use serde_json::json;

use crate::handle::{BrowserAppHandle, FfiStatus, run_ffi_boundary, write_json_string};

/// Viewport orientation constant for Portrait (`height >= width`).
pub const BROWSER_APP_ORIENTATION_PORTRAIT: u32 = 0;
/// Viewport orientation constant for Landscape (`width >= height`).
pub const BROWSER_APP_ORIENTATION_LANDSCAPE: u32 = 1;

/// Touch swipe direction constant for [`SwipeDirection::Left`].
pub const BROWSER_APP_SWIPE_LEFT: u32 = 0;
/// Touch swipe direction constant for [`SwipeDirection::Right`].
pub const BROWSER_APP_SWIPE_RIGHT: u32 = 1;
/// Touch swipe direction constant for [`SwipeDirection::Up`].
pub const BROWSER_APP_SWIPE_UP: u32 = 2;
/// Touch swipe direction constant for [`SwipeDirection::Down`].
pub const BROWSER_APP_SWIPE_DOWN: u32 = 3;

/// Pointer button constant for [`PointerButton::Primary`].
pub const BROWSER_APP_POINTER_PRIMARY: u32 = 0;
/// Pointer button constant for [`PointerButton::Secondary`].
pub const BROWSER_APP_POINTER_SECONDARY: u32 = 1;
/// Pointer button constant for [`PointerButton::Middle`].
pub const BROWSER_APP_POINTER_MIDDLE: u32 = 2;

fn decode_orientation(raw: u32) -> Result<&'static str, FfiStatus> {
    match raw {
        BROWSER_APP_ORIENTATION_PORTRAIT => Ok("portrait"),
        BROWSER_APP_ORIENTATION_LANDSCAPE => Ok("landscape"),
        _ => Err(FfiStatus::InvalidArgument),
    }
}

fn decode_swipe_direction(raw: u32) -> Result<SwipeDirection, FfiStatus> {
    match raw {
        BROWSER_APP_SWIPE_LEFT => Ok(SwipeDirection::Left),
        BROWSER_APP_SWIPE_RIGHT => Ok(SwipeDirection::Right),
        BROWSER_APP_SWIPE_UP => Ok(SwipeDirection::Up),
        BROWSER_APP_SWIPE_DOWN => Ok(SwipeDirection::Down),
        _ => Err(FfiStatus::InvalidArgument),
    }
}

fn decode_pointer_button(raw: u32) -> Result<PointerButton, FfiStatus> {
    match raw {
        BROWSER_APP_POINTER_PRIMARY => Ok(PointerButton::Primary),
        BROWSER_APP_POINTER_SECONDARY => Ok(PointerButton::Secondary),
        BROWSER_APP_POINTER_MIDDLE => Ok(PointerButton::Middle),
        _ => Err(FfiStatus::InvalidArgument),
    }
}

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

/// Updates the logical viewport dimensions, display scale factor, and mobile safe-area insets.
///
/// # Safety
///
/// `handle` must be either null (rejected with [`FfiStatus::NullPointer`]) or a valid,
/// exclusively borrowed pointer returned by [`browser_app_create`](crate::browser_app_create).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn browser_app_handle_viewport_resize(
    handle: *mut BrowserAppHandle,
    width: u32,
    height: u32,
    scale_factor: f32,
    safe_top: u32,
    safe_bottom: u32,
    safe_left: u32,
    safe_right: u32,
) -> i32 {
    run_ffi_boundary(|| {
        if handle.is_null() {
            return FfiStatus::NullPointer;
        }
        let viewport = ViewportSize::new(width, height, scale_factor);
        let safe_area = SafeAreaInsets {
            top: safe_top,
            bottom: safe_bottom,
            left: safe_left,
            right: safe_right,
        };
        // SAFETY: `handle` is non-null and exclusively accessible per the safety contract.
        let handle_ref = unsafe { &mut *handle };
        handle_ref.orientation = if viewport.width >= viewport.height {
            BROWSER_APP_ORIENTATION_LANDSCAPE
        } else {
            BROWSER_APP_ORIENTATION_PORTRAIT
        };
        handle_ref.app.handle_viewport_resize(viewport, safe_area);
        FfiStatus::Ok
    })
}

/// Updates logical viewport dimensions, device pixel ratio, safe-area insets
/// (`top`, `right`, `bottom`, `left`), and orientation ([`BROWSER_APP_ORIENTATION_PORTRAIT`] or
/// [`BROWSER_APP_ORIENTATION_LANDSCAPE`]), returning the computed responsive layout geometry JSON.
///
/// Rejects zero dimensions, non-finite or non-positive `device_pixel_ratio`, and unknown
/// `orientation` discriminants with [`FfiStatus::InvalidArgument`].
///
/// On success, writes a heap-allocated UTF-8 JSON C string into `out_layout_json` that the caller
/// must free with [`browser_app_string_free`](crate::browser_app_string_free).
///
/// # Safety
///
/// - `handle` must be null or a valid, exclusively borrowed pointer from [`browser_app_create`](crate::browser_app_create).
/// - `out_layout_json` must be null or a valid, writable pointer to a `*mut c_char`.
#[allow(clippy::too_many_arguments)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn browser_app_update_viewport_geometry_json(
    handle: *mut BrowserAppHandle,
    width: u32,
    height: u32,
    device_pixel_ratio: f32,
    safe_top: u32,
    safe_right: u32,
    safe_bottom: u32,
    safe_left: u32,
    orientation: u32,
    out_layout_json: *mut *mut c_char,
) -> i32 {
    run_ffi_boundary(|| {
        if out_layout_json.is_null() {
            return FfiStatus::NullPointer;
        }
        // SAFETY: `out_layout_json` was verified non-null and writable per the safety contract.
        unsafe {
            *out_layout_json = ptr::null_mut();
        }
        if handle.is_null() {
            return FfiStatus::NullPointer;
        }
        if width == 0 || height == 0 || !device_pixel_ratio.is_finite() || device_pixel_ratio <= 0.0
        {
            return FfiStatus::InvalidArgument;
        }
        let orientation_name = match decode_orientation(orientation) {
            Ok(name) => name,
            Err(status) => return status,
        };

        let (effective_width, effective_height) = match orientation {
            BROWSER_APP_ORIENTATION_LANDSCAPE if width < height => (height, width),
            BROWSER_APP_ORIENTATION_PORTRAIT if width > height => (height, width),
            _ => (width, height),
        };

        let viewport = ViewportSize::new(effective_width, effective_height, device_pixel_ratio);
        let safe_area = SafeAreaInsets {
            top: safe_top,
            bottom: safe_bottom,
            left: safe_left,
            right: safe_right,
        };

        // SAFETY: `handle` is non-null and exclusively accessible per the safety contract.
        let handle_ref = unsafe { &mut *handle };
        handle_ref.orientation = orientation;
        handle_ref.app.handle_viewport_resize(viewport, safe_area);

        let layout = handle_ref.app.layout();
        let payload = json!({
            "orientation": orientation_name,
            "layout": layout,
            "tab_drawer_open": handle_ref.app.ui().is_tab_drawer_open(),
            "sidebar_visible": layout.show_tab_sidebar,
            "touch_target_min_px": layout.min_touch_target_px,
            "touch_target_physical_px": layout.scale_metrics.min_touch_target_physical_px,
            "breakpoints": {
                "phone_max_width_px": 599u32,
                "tablet_min_width_px": 600u32,
                "tablet_max_width_px": 1023u32,
                "desktop_min_width_px": 1024u32,
            }
        });

        // SAFETY: `out_layout_json` was verified non-null and writable.
        unsafe { write_json_string(serde_json::to_string(&payload), out_layout_json) }
    })
}

/// Dispatches a touch tap gesture at logical viewport coordinates `(x, y)` with strict finiteness
/// and viewport-bounds validation.
///
/// Rejects `NaN`, infinite, negative, or out-of-viewport coordinates with
/// [`FfiStatus::InvalidArgument`]. On success, writes a heap-allocated JSON outcome C string into
/// `out_outcome_json` that the caller must free with [`browser_app_string_free`](crate::browser_app_string_free).
///
/// # Safety
///
/// - `handle` must be null or a valid, exclusively borrowed pointer from [`browser_app_create`](crate::browser_app_create).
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

        let outcome = handle_ref
            .app
            .handle_input_command(InputEvent::TouchTap { x, y, finger_id });
        handle_ref.sync_ui_tabs_with_overrides();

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
/// - `handle` must be null or a valid, exclusively borrowed pointer from [`browser_app_create`](crate::browser_app_create).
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
/// - `handle` must be null or a valid, exclusively borrowed pointer from [`browser_app_create`](crate::browser_app_create).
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

        let outcome = handle_ref
            .app
            .handle_input_command(InputEvent::PointerClick {
                x,
                y,
                button: pointer_button,
            });
        handle_ref.sync_ui_tabs_with_overrides();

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

/// Dismisses an active modal safety overlay or open phone slide-over tab drawer (backdrop
/// dismissal / Escape equivalent).
///
/// On success, writes a heap-allocated JSON outcome C string into `out_outcome_json` that the
/// caller must free with [`browser_app_string_free`](crate::browser_app_string_free).
///
/// # Safety
///
/// - `handle` must be null or a valid, exclusively borrowed pointer from [`browser_app_create`](crate::browser_app_create).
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
