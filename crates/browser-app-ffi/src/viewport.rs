//! Viewport geometry, orientation, touch/pointer input, and overlay dismissal C-ABI entrypoints.

use std::cell::RefCell;
use std::ffi::c_char;
use std::ptr;

thread_local! {
    static FFI_VIEWPORT_RGBA_SCRATCH: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
}

fn prepare_viewport_for_rgba_render(
    handle_ref: &mut BrowserAppHandle,
    width: u32,
    height: u32,
) -> bool {
    let current_metrics = handle_ref.app.web_engine().viewport_metrics();
    if current_metrics.width != width || current_metrics.height != height {
        handle_ref.app.web_engine_mut().set_viewport_metrics(
            width,
            height,
            current_metrics.scale_factor,
            current_metrics.font_scale,
        );
        handle_ref.app.sync_viewport_accessibility();
        handle_ref.bump_accessibility_revision();
    }
    handle_ref.app.config().execution_mode == browser_core::ExecutionMode::Headless
        || handle_ref
            .app
            .orchestrator()
            .handoff()
            .can_emit_agent_updates()
}

use browser_app::viewport_hit_test::{
    apply_focused_viewport_text_input, focused_viewport_node_editability,
};
use browser_core::{TabManager, ViewportSize};
use browser_ui::{
    InputEvent, InputOutcome, PointerButton, ResponsiveLayout, SafeAreaInsets, UiCommand,
};
use serde_json::json;

use crate::string_ffi::{read_c_str_utf8, write_json_string};
use crate::types::{
    BROWSER_APP_ORIENTATION_LANDSCAPE, BROWSER_APP_ORIENTATION_PORTRAIT, BrowserAppHandle,
    FfiStatus, decode_orientation, decode_pointer_button, decode_swipe_direction, run_ffi_boundary,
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

fn is_viewport_geometry_unchanged(
    handle_ref: &BrowserAppHandle,
    orientation: u32,
    viewport: ViewportSize,
    safe_area: SafeAreaInsets,
) -> bool {
    let current_layout = handle_ref.app.layout();
    let clamped_safe_area = ResponsiveLayout::from_viewport(viewport, safe_area).safe_area;
    let current_engine = handle_ref.app.web_engine().viewport_metrics();
    handle_ref.orientation == orientation
        && current_layout.viewport.width == viewport.width
        && current_layout.viewport.height == viewport.height
        && current_layout.viewport.scale_factor.to_bits() == viewport.scale_factor.to_bits()
        && current_layout.safe_area == clamped_safe_area
        && current_engine.scale_factor.to_bits() == viewport.scale_factor.to_bits()
        && current_engine.font_scale.to_bits() == current_layout.scale_metrics.font_scale.to_bits()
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
        handle_ref.bump_accessibility_revision();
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
/// - `handle` must be null or a valid, exclusively borrowed pointer from
///   [`browser_app_create`](crate::browser_app_create).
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
        if !is_viewport_geometry_unchanged(handle_ref, orientation, viewport, safe_area) {
            handle_ref.orientation = orientation;
            handle_ref.app.handle_viewport_resize(viewport, safe_area);
            handle_ref.bump_accessibility_revision();
        }

        let layout = handle_ref.app.layout();
        let payload = json!({
            "orientation": orientation_name,
            "layout": layout,
            "tab_drawer_open": handle_ref.app.ui().is_tab_drawer_open(),
            "sidebar_visible": layout.show_tab_sidebar,
            "touch_target_min_px": layout.min_touch_target_px,
            "touch_target_physical_px": layout.scale_metrics.min_touch_target_physical_px,
            "breakpoints": {
                "classification_basis": "shortest_logical_side",
                "phone_max_shortest_side_px": 599u32,
                "tablet_min_shortest_side_px": 600u32,
                "tablet_max_shortest_side_px": 899u32,
                "desktop_min_shortest_side_px": 900u32,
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

/// Rasterizes the active tab's rendered viewport into tightly packed RGBA8 pixels
/// (`4 * out_width * out_height` bytes) suitable for direct presentation to an Android `Bitmap`
/// or iOS `CGImage`.
///
/// Rejects null pointers with [`FfiStatus::NullPointer`] and zero dimensions with
/// [`FfiStatus::InvalidArgument`]. Updates the web engine's logical viewport size to `(width,
/// height)` while preserving the active display scale and accessibility font scale, then
/// rasterizes via [`browser_app::BrowserApp::web_engine`].
///
/// On success, writes a heap-allocated pixel buffer pointer into `out_rgba_ptr`, its exact byte
/// length into `out_rgba_len`, and the rendered pixel dimensions into `out_width` / `out_height`.
/// The caller owns the buffer and must free it with [`browser_app_bytes_free`].
///
/// # Safety
///
/// - `handle` must be null or a valid, exclusively borrowed pointer from
///   [`browser_app_create`](crate::browser_app_create).
/// - `out_rgba_ptr`, `out_rgba_len`, `out_width`, and `out_height` must each be null (rejected
///   with [`FfiStatus::NullPointer`]) or valid, properly aligned writable pointers.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn browser_app_render_viewport_rgba(
    handle: *mut BrowserAppHandle,
    width: u32,
    height: u32,
    out_rgba_ptr: *mut *mut u8,
    out_rgba_len: *mut usize,
    out_width: *mut u32,
    out_height: *mut u32,
) -> i32 {
    run_ffi_boundary(|| {
        if !out_rgba_ptr.is_null() {
            // SAFETY: `out_rgba_ptr` was verified non-null and writable per the safety contract.
            unsafe {
                *out_rgba_ptr = ptr::null_mut();
            }
        }
        if !out_rgba_len.is_null() {
            // SAFETY: `out_rgba_len` was verified non-null and writable per the safety contract.
            unsafe {
                *out_rgba_len = 0;
            }
        }
        if !out_width.is_null() {
            // SAFETY: `out_width` was verified non-null and writable per the safety contract.
            unsafe {
                *out_width = 0;
            }
        }
        if !out_height.is_null() {
            // SAFETY: `out_height` was verified non-null and writable per the safety contract.
            unsafe {
                *out_height = 0;
            }
        }
        if handle.is_null()
            || out_rgba_ptr.is_null()
            || out_rgba_len.is_null()
            || out_width.is_null()
            || out_height.is_null()
        {
            return FfiStatus::NullPointer;
        }
        if width == 0 || height == 0 {
            return FfiStatus::InvalidArgument;
        }

        // SAFETY: `handle` is non-null and exclusively accessible per the safety contract.
        let handle_ref = unsafe { &mut *handle };
        let include_som = prepare_viewport_for_rgba_render(handle_ref, width, height);
        let (rendered_w, rendered_h, rgba) = handle_ref
            .app
            .web_engine()
            .render_viewport_rgba(include_som);
        let boxed = rgba.into_boxed_slice();
        let len = boxed.len();
        let raw_ptr = Box::into_raw(boxed).cast::<u8>();

        // SAFETY: All four output pointers were verified non-null and writable.
        unsafe {
            *out_rgba_ptr = raw_ptr;
            *out_rgba_len = len;
            *out_width = rendered_w;
            *out_height = rendered_h;
        }
        FfiStatus::Ok
    })
}

/// Rasterizes the active tab's rendered viewport directly into a caller-supplied RGBA8 pixel
/// buffer (`dst_rgba_ptr`, `dst_rgba_capacity`) without per-frame heap boxing or a follow-up
/// [`browser_app_bytes_free`] call.
///
/// Internally reuses a thread-local RGBA scratch buffer via
/// `PureRustWebEngine::render_viewport_rgba_into` across steady-size renders before copying
/// `4 * out_width * out_height` bytes into `dst_rgba_ptr`.
///
/// Rejects null pointers with [`FfiStatus::NullPointer`] and zero dimensions with
/// [`FfiStatus::InvalidArgument`]. If `dst_rgba_capacity` is smaller than the rendered frame's
/// required byte length, returns [`FfiStatus::InvalidArgument`] after writing the required byte
/// length into `*out_rgba_len` and pixel dimensions into `*out_width` / `*out_height` so the
/// caller can resize its buffer.
///
/// # Safety
///
/// - `handle` must be null or a valid, exclusively borrowed pointer from
///   [`browser_app_create`](crate::browser_app_create).
/// - `dst_rgba_ptr` must be null (rejected with [`FfiStatus::NullPointer`]) or point to at least
///   `dst_rgba_capacity` writable bytes that do not alias internal engine memory.
/// - `out_rgba_len`, `out_width`, and `out_height` must each be null (rejected with
///   [`FfiStatus::NullPointer`]) or valid, properly aligned writable pointers.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn browser_app_render_viewport_rgba_into(
    handle: *mut BrowserAppHandle,
    width: u32,
    height: u32,
    dst_rgba_ptr: *mut u8,
    dst_rgba_capacity: usize,
    out_rgba_len: *mut usize,
    out_width: *mut u32,
    out_height: *mut u32,
) -> i32 {
    run_ffi_boundary(|| {
        if !out_rgba_len.is_null() {
            // SAFETY: `out_rgba_len` was verified non-null and writable per the safety contract.
            unsafe {
                *out_rgba_len = 0;
            }
        }
        if !out_width.is_null() {
            // SAFETY: `out_width` was verified non-null and writable per the safety contract.
            unsafe {
                *out_width = 0;
            }
        }
        if !out_height.is_null() {
            // SAFETY: `out_height` was verified non-null and writable per the safety contract.
            unsafe {
                *out_height = 0;
            }
        }
        if handle.is_null()
            || dst_rgba_ptr.is_null()
            || out_rgba_len.is_null()
            || out_width.is_null()
            || out_height.is_null()
        {
            return FfiStatus::NullPointer;
        }
        if width == 0 || height == 0 {
            return FfiStatus::InvalidArgument;
        }

        // SAFETY: `handle` is non-null and exclusively accessible per the safety contract.
        let handle_ref = unsafe { &mut *handle };
        let include_som = prepare_viewport_for_rgba_render(handle_ref, width, height);

        FFI_VIEWPORT_RGBA_SCRATCH.with(|cell| {
            let mut scratch = cell.borrow_mut();
            let (rendered_w, rendered_h) = handle_ref
                .app
                .web_engine()
                .render_viewport_rgba_into(include_som, &mut scratch);
            let required_len = scratch.len();

            // SAFETY: Output pointers were verified non-null and writable.
            unsafe {
                *out_rgba_len = required_len;
                *out_width = rendered_w;
                *out_height = rendered_h;
            }

            if dst_rgba_capacity < required_len {
                return FfiStatus::InvalidArgument;
            }

            // SAFETY: `dst_rgba_ptr` is non-null with at least `dst_rgba_capacity >= required_len`
            // writable bytes and does not alias the thread-local `scratch` Vec.
            unsafe {
                ptr::copy_nonoverlapping(scratch.as_ptr(), dst_rgba_ptr, required_len);
            }
            FfiStatus::Ok
        })
    })
}

/// Frees a heap-allocated byte buffer previously returned by [`browser_app_render_viewport_rgba`].
///
/// Returns [`FfiStatus::NullPointer`] if `ptr` is null.
///
/// # Safety
///
/// `ptr` must be either null or a pointer previously returned by
/// [`browser_app_render_viewport_rgba`] paired with its exact `len`, and must not have already
/// been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn browser_app_bytes_free(ptr: *mut u8, len: usize) -> i32 {
    run_ffi_boundary(|| {
        if ptr.is_null() {
            return FfiStatus::NullPointer;
        }
        let slice_ptr = ptr::slice_from_raw_parts_mut(ptr, len);
        // SAFETY: `ptr` and `len` originated from `Box<[u8]>::into_raw` in this library.
        let owned = unsafe { Box::from_raw(slice_ptr) };
        drop(owned);
        FfiStatus::Ok
    })
}

/// Scrolls the active tab's rendered viewport by `(delta_x, delta_y)` in logical CSS pixels
/// (positive `delta_y` scrolls down the page), clamped to the document's laid-out bounds.
///
/// Rejects null `handle` with [`FfiStatus::NullPointer`] and non-finite `delta_x` or `delta_y`
/// with [`FfiStatus::InvalidArgument`]. `out_scroll_x` and `out_scroll_y` are optional: when
/// non-null, they receive the updated clamped scroll offsets.
///
/// # Safety
///
/// - `handle` must be null or a valid, exclusively borrowed pointer from
///   [`browser_app_create`](crate::browser_app_create).
/// - `out_scroll_x` and `out_scroll_y` must each be either null or a valid writable pointer to an
///   `f32`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn browser_app_scroll_viewport(
    handle: *mut BrowserAppHandle,
    delta_x: f32,
    delta_y: f32,
    out_scroll_x: *mut f32,
    out_scroll_y: *mut f32,
) -> i32 {
    run_ffi_boundary(|| {
        if !out_scroll_x.is_null() {
            // SAFETY: `out_scroll_x` was verified non-null and writable per the safety contract.
            unsafe {
                *out_scroll_x = 0.0;
            }
        }
        if !out_scroll_y.is_null() {
            // SAFETY: `out_scroll_y` was verified non-null and writable per the safety contract.
            unsafe {
                *out_scroll_y = 0.0;
            }
        }
        if handle.is_null() {
            return FfiStatus::NullPointer;
        }
        if !delta_x.is_finite() || !delta_y.is_finite() {
            return FfiStatus::InvalidArgument;
        }

        // SAFETY: `handle` is non-null and exclusively accessible per the safety contract.
        let handle_ref = unsafe { &mut *handle };
        let (scroll_x, scroll_y) = handle_ref.app.web_engine_mut().scroll_by(delta_x, delta_y);
        handle_ref.app.sync_viewport_accessibility();
        handle_ref.bump_accessibility_revision();

        if !out_scroll_x.is_null() {
            // SAFETY: `out_scroll_x` was verified non-null and writable.
            unsafe {
                *out_scroll_x = scroll_x;
            }
        }
        if !out_scroll_y.is_null() {
            // SAFETY: `out_scroll_y` was verified non-null and writable.
            unsafe {
                *out_scroll_y = scroll_y;
            }
        }
        FfiStatus::Ok
    })
}

/// Sets the active tab's viewport zoom factor, clamped to `[0.5, 4.0]`, and refreshes projected
/// viewport accessibility bounds.
///
/// Rejects null `handle` with [`FfiStatus::NullPointer`] and non-finite or non-positive
/// `zoom_factor` with [`FfiStatus::InvalidArgument`]. `out_zoom_factor` is optional: when
/// non-null, it receives the applied clamped zoom factor on success (or `0.0` on error).
///
/// # Safety
///
/// - `handle` must be null or a valid, exclusively borrowed pointer from
///   [`browser_app_create`](crate::browser_app_create).
/// - `out_zoom_factor` must be either null or a valid writable pointer to an `f32`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn browser_app_set_viewport_zoom(
    handle: *mut BrowserAppHandle,
    zoom_factor: f32,
    out_zoom_factor: *mut f32,
) -> i32 {
    run_ffi_boundary(|| {
        if !out_zoom_factor.is_null() {
            // SAFETY: `out_zoom_factor` was verified non-null and writable per the safety contract.
            unsafe {
                *out_zoom_factor = 0.0;
            }
        }
        if handle.is_null() {
            return FfiStatus::NullPointer;
        }
        if !zoom_factor.is_finite() || zoom_factor <= 0.0 {
            return FfiStatus::InvalidArgument;
        }

        // SAFETY: `handle` is non-null and exclusively accessible per the safety contract.
        let handle_ref = unsafe { &mut *handle };
        let applied = handle_ref
            .app
            .web_engine_mut()
            .set_viewport_zoom(zoom_factor);
        handle_ref.app.sync_viewport_accessibility();
        handle_ref.bump_accessibility_revision();

        if !out_zoom_factor.is_null() {
            // SAFETY: `out_zoom_factor` was verified non-null and writable.
            unsafe {
                *out_zoom_factor = applied;
            }
        }
        FfiStatus::Ok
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

#[cfg(test)]
mod tests {
    use std::ffi::CStr;
    use std::ptr;

    use browser_app::DeviceClass;

    use super::*;
    use crate::string_ffi::browser_app_string_free;
    use crate::types::{
        BROWSER_APP_HOST_ANDROID, BROWSER_APP_HOST_DESKTOP, BROWSER_APP_HOST_IOS,
        BROWSER_APP_MODE_GUI,
    };
    use crate::{browser_app_create, browser_app_destroy};

    fn take_json(ptr: *mut c_char) -> serde_json::Value {
        assert!(!ptr.is_null());
        // SAFETY: `ptr` was allocated by `write_json_string`.
        let text = unsafe { CStr::from_ptr(ptr) }
            .to_str()
            .expect("valid UTF-8 JSON")
            .to_owned();
        // SAFETY: `ptr` was allocated by this FFI library and has not been freed.
        assert_eq!(
            unsafe { browser_app_string_free(ptr) },
            FfiStatus::Ok as i32
        );
        serde_json::from_str(&text).expect("valid JSON payload")
    }

    #[test]
    fn viewport_geometry_reports_shortest_side_breakpoints_and_preserves_landscape_classes() {
        // 1. Android & iOS landscape tablet (820x1180 -> 1180x820) preserves Tablet + DeviceClass::Tablet.
        for host in [BROWSER_APP_HOST_ANDROID, BROWSER_APP_HOST_IOS] {
            let mut handle: *mut BrowserAppHandle = ptr::null_mut();
            assert_eq!(
                unsafe {
                    browser_app_create(host, BROWSER_APP_MODE_GUI, 820, 1180, 2.0, &mut handle)
                },
                FfiStatus::Ok as i32
            );
            assert!(!handle.is_null());
            let mut geom_ptr: *mut c_char = ptr::null_mut();
            assert_eq!(
                unsafe {
                    browser_app_update_viewport_geometry_json(
                        handle,
                        820,
                        1180,
                        2.0,
                        24,
                        0,
                        20,
                        0,
                        BROWSER_APP_ORIENTATION_LANDSCAPE,
                        &mut geom_ptr,
                    )
                },
                FfiStatus::Ok as i32
            );
            let geom = take_json(geom_ptr);
            assert_eq!(geom["orientation"], "landscape");
            assert_eq!(geom["layout"]["form_factor"], "tablet");
            assert_eq!(geom["layout"]["mode"], "tablet_split_view");
            assert!(geom["touch_target_min_px"].as_u64().unwrap_or(0) >= 44);
            assert_eq!(
                geom["breakpoints"]["classification_basis"],
                "shortest_logical_side"
            );
            assert_eq!(geom["breakpoints"]["phone_max_shortest_side_px"], 599);
            assert_eq!(geom["breakpoints"]["tablet_min_shortest_side_px"], 600);
            assert_eq!(geom["breakpoints"]["tablet_max_shortest_side_px"], 899);
            assert_eq!(geom["breakpoints"]["desktop_min_shortest_side_px"], 900);
            // Legacy width keys preserved for backward compatibility.
            assert_eq!(geom["breakpoints"]["phone_max_width_px"], 599);
            assert_eq!(geom["breakpoints"]["tablet_min_width_px"], 600);
            assert_eq!(geom["breakpoints"]["tablet_max_width_px"], 1023);
            assert_eq!(geom["breakpoints"]["desktop_min_width_px"], 1024);

            // SAFETY: `handle` is live and non-null.
            let handle_ref = unsafe { handle.as_ref() }.expect("non-null handle");
            assert_eq!(handle_ref.app.device_class(), DeviceClass::Tablet);

            assert_eq!(unsafe { browser_app_destroy(handle) }, FfiStatus::Ok as i32);
        }

        // 2. Landscape phone (844x390) stays PhoneCompactSinglePane with BottomReachableBar.
        let mut phone_handle: *mut BrowserAppHandle = ptr::null_mut();
        assert_eq!(
            unsafe {
                browser_app_create(
                    BROWSER_APP_HOST_ANDROID,
                    BROWSER_APP_MODE_GUI,
                    390,
                    844,
                    3.0,
                    &mut phone_handle,
                )
            },
            FfiStatus::Ok as i32
        );
        assert!(!phone_handle.is_null());
        let mut phone_geom_ptr: *mut c_char = ptr::null_mut();
        assert_eq!(
            unsafe {
                browser_app_update_viewport_geometry_json(
                    phone_handle,
                    390,
                    844,
                    3.0,
                    0,
                    44,
                    21,
                    44,
                    BROWSER_APP_ORIENTATION_LANDSCAPE,
                    &mut phone_geom_ptr,
                )
            },
            FfiStatus::Ok as i32
        );
        let phone_geom = take_json(phone_geom_ptr);
        assert_eq!(phone_geom["layout"]["form_factor"], "phone");
        assert_eq!(phone_geom["layout"]["mode"], "phone_compact_single_pane");
        assert_eq!(
            phone_geom["layout"]["chrome_placement"],
            "bottom_reachable_bar"
        );
        assert_eq!(phone_geom["sidebar_visible"], false);
        // SAFETY: `phone_handle` is live and non-null.
        let phone_handle_ref = unsafe { phone_handle.as_ref() }.expect("non-null phone handle");
        assert_eq!(phone_handle_ref.app.device_class(), DeviceClass::Phone);
        assert_eq!(
            unsafe { browser_app_destroy(phone_handle) },
            FfiStatus::Ok as i32
        );

        // 3. Desktop (1440x900) stays DesktopMultiPane.
        let mut desktop_handle: *mut BrowserAppHandle = ptr::null_mut();
        assert_eq!(
            unsafe {
                browser_app_create(
                    BROWSER_APP_HOST_DESKTOP,
                    BROWSER_APP_MODE_GUI,
                    1440,
                    900,
                    1.0,
                    &mut desktop_handle,
                )
            },
            FfiStatus::Ok as i32
        );
        let mut desktop_geom_ptr: *mut c_char = ptr::null_mut();
        assert_eq!(
            unsafe {
                browser_app_update_viewport_geometry_json(
                    desktop_handle,
                    1440,
                    900,
                    1.0,
                    0,
                    0,
                    0,
                    0,
                    BROWSER_APP_ORIENTATION_LANDSCAPE,
                    &mut desktop_geom_ptr,
                )
            },
            FfiStatus::Ok as i32
        );
        let desktop_geom = take_json(desktop_geom_ptr);
        assert_eq!(desktop_geom["layout"]["form_factor"], "desktop");
        assert_eq!(desktop_geom["layout"]["mode"], "desktop_multi_pane");
        assert_eq!(
            unsafe { browser_app_destroy(desktop_handle) },
            FfiStatus::Ok as i32
        );
    }

    #[test]
    fn dispatch_viewport_text_input_validates_pointers_and_updates_focused_input() {
        let mut out_ptr: *mut c_char = ptr::null_mut();
        assert_eq!(
            unsafe {
                browser_app_dispatch_viewport_text_input(
                    ptr::null_mut(),
                    ptr::null(),
                    0,
                    &mut out_ptr,
                )
            },
            FfiStatus::NullPointer as i32
        );

        let mut handle: *mut BrowserAppHandle = ptr::null_mut();
        assert_eq!(
            unsafe {
                browser_app_create(
                    BROWSER_APP_HOST_ANDROID,
                    BROWSER_APP_MODE_GUI,
                    412,
                    915,
                    2.0,
                    &mut handle,
                )
            },
            FfiStatus::Ok as i32
        );
        assert!(!handle.is_null());

        assert_eq!(
            unsafe {
                browser_app_dispatch_viewport_text_input(handle, ptr::null(), 0, ptr::null_mut())
            },
            FfiStatus::NullPointer as i32
        );

        // Invalid UTF-8 rejected fail-closed.
        let invalid_utf8: [u8; 3] = [0xFF, 0xFE, 0x00];
        let mut invalid_out: *mut c_char = ptr::null_mut();
        assert_eq!(
            unsafe {
                browser_app_dispatch_viewport_text_input(
                    handle,
                    invalid_utf8.as_ptr().cast::<c_char>(),
                    0,
                    &mut invalid_out,
                )
            },
            FfiStatus::InvalidUtf8 as i32
        );
        assert!(invalid_out.is_null());

        // Load a page with an editable <input> and focus it via touch tap.
        {
            // SAFETY: `handle` is live and exclusively borrowed in this single-threaded test.
            let handle_ref = unsafe { handle.as_mut() }
                .expect("browser_app_create should initialize non-null handle");
            handle_ref.app.web_engine_mut().load_html(
                "https://example.test/form",
                "<html><body><input id=\"q\" type=\"text\" value=\"ab\" aria-label=\"Search\"></body></html>",
            );
            handle_ref.app.sync_viewport_accessibility();
        }

        // Before tapping/focusing an input, text input is an unconsumed no-op.
        let noop_text = std::ffi::CString::new("x").expect("valid cstr");
        let mut noop_out: *mut c_char = ptr::null_mut();
        assert_eq!(
            unsafe {
                browser_app_dispatch_viewport_text_input(
                    handle,
                    noop_text.as_ptr(),
                    0,
                    &mut noop_out,
                )
            },
            FfiStatus::Ok as i32
        );
        let noop_json = take_json(noop_out);
        assert_eq!(noop_json["consumed"], false);

        // Find the input's center in viewport coordinates and tap it.
        let (tap_x, tap_y, input_node_id) = {
            use browser_app::WebEngineBackend;
            // SAFETY: `handle` is live and non-null.
            let handle_ref = unsafe { handle.as_ref() }
                .expect("browser_app_create should initialize non-null handle");
            let graph = handle_ref
                .app
                .web_engine()
                .semantic_graph_ref()
                .expect("semantic graph should exist");
            let input = graph
                .nodes
                .values()
                .find(|n| n.attributes.get("id").map(String::as_str) == Some("q"))
                .expect("input node should exist");
            let rect = input.bounds.expect("input should have bounds");
            (
                rect.x + rect.width / 2.0,
                rect.y + rect.height / 2.0,
                input.id.0,
            )
        };

        let mut tap_out: *mut c_char = ptr::null_mut();
        assert_eq!(
            unsafe { browser_app_dispatch_touch_tap(handle, tap_x, tap_y, 0, &mut tap_out) },
            FfiStatus::Ok as i32
        );
        let tap_json = take_json(tap_out);
        assert_eq!(tap_json["consumed"], true);
        assert_eq!(tap_json["focused_viewport_node_id"], input_node_id);
        assert_eq!(tap_json["focused_node_editable"], true);

        // Commit UTF-8 text "cd" -> value becomes "abcd".
        let rev_before = unsafe { handle.as_ref() }
            .expect("browser_app_create should initialize non-null handle")
            .accessibility_snapshot_revision;
        let commit_text = std::ffi::CString::new("cd").expect("valid cstr");
        let mut commit_out: *mut c_char = ptr::null_mut();
        assert_eq!(
            unsafe {
                browser_app_dispatch_viewport_text_input(
                    handle,
                    commit_text.as_ptr(),
                    0,
                    &mut commit_out,
                )
            },
            FfiStatus::Ok as i32
        );
        let commit_json = take_json(commit_out);
        assert_eq!(commit_json["consumed"], true);
        assert_eq!(commit_json["node_id"], input_node_id);
        assert_eq!(commit_json["value"], "abcd");
        assert!(
            unsafe { handle.as_ref() }
                .expect("browser_app_create should initialize non-null handle")
                .accessibility_snapshot_revision
                > rev_before
        );

        // Apply 1 backspace with NULL text_utf8 -> value becomes "abc".
        let mut del_out: *mut c_char = ptr::null_mut();
        assert_eq!(
            unsafe {
                browser_app_dispatch_viewport_text_input(handle, ptr::null(), 1, &mut del_out)
            },
            FfiStatus::Ok as i32
        );
        let del_json = take_json(del_out);
        assert_eq!(del_json["consumed"], true);
        assert_eq!(del_json["value"], "abc");

        assert_eq!(unsafe { browser_app_destroy(handle) }, FfiStatus::Ok as i32);
    }

    #[test]
    fn render_viewport_rgba_into_reuses_pooled_scratch_and_matches_legacy_ffi() {
        let mut handle: *mut BrowserAppHandle = ptr::null_mut();
        assert_eq!(
            unsafe {
                browser_app_create(
                    BROWSER_APP_HOST_ANDROID,
                    BROWSER_APP_MODE_GUI,
                    240,
                    160,
                    2.0,
                    &mut handle,
                )
            },
            FfiStatus::Ok as i32
        );
        assert!(!handle.is_null());
        {
            // SAFETY: `handle` is live and exclusively borrowed in this single-threaded test.
            let handle_ref = unsafe { handle.as_mut() }
                .expect("browser_app_create should initialize non-null handle");
            handle_ref.load_html_for_testing(
                "https://example.test/pooled-ffi",
                r#"<html><body><main style="height: 800px;"><button style="width: 100px; height: 32px;">Go</button></main></body></html>"#,
            );
        }

        // Null pointer and zero dimension validation fail closed.
        let mut out_len = 99usize;
        let mut out_w = 99u32;
        let mut out_h = 99u32;
        let mut small_buf = vec![0u8; 16];
        assert_eq!(
            unsafe {
                browser_app_render_viewport_rgba_into(
                    ptr::null_mut(),
                    240,
                    160,
                    small_buf.as_mut_ptr(),
                    small_buf.len(),
                    &mut out_len,
                    &mut out_w,
                    &mut out_h,
                )
            },
            FfiStatus::NullPointer as i32
        );
        assert_eq!((out_len, out_w, out_h), (0, 0, 0));

        assert_eq!(
            unsafe {
                browser_app_render_viewport_rgba_into(
                    handle,
                    0,
                    160,
                    small_buf.as_mut_ptr(),
                    small_buf.len(),
                    &mut out_len,
                    &mut out_w,
                    &mut out_h,
                )
            },
            FfiStatus::InvalidArgument as i32
        );

        // Insufficient destination capacity returns InvalidArgument and reports required size.
        assert_eq!(
            unsafe {
                browser_app_render_viewport_rgba_into(
                    handle,
                    240,
                    160,
                    small_buf.as_mut_ptr(),
                    small_buf.len(),
                    &mut out_len,
                    &mut out_w,
                    &mut out_h,
                )
            },
            FfiStatus::InvalidArgument as i32
        );
        assert_eq!(out_w, 240);
        assert_eq!(out_h, 160);
        assert_eq!(out_len, 240 * 160 * 4);

        // Caller-reused buffer renders cleanly across repeated steady-size frames and reuses
        // the thread-local scratch allocation without reallocating.
        let mut caller_buf = vec![0u8; out_len];
        assert_eq!(
            unsafe {
                browser_app_render_viewport_rgba_into(
                    handle,
                    240,
                    160,
                    caller_buf.as_mut_ptr(),
                    caller_buf.len(),
                    &mut out_len,
                    &mut out_w,
                    &mut out_h,
                )
            },
            FfiStatus::Ok as i32
        );
        let (scratch_ptr_1, scratch_cap_1) = FFI_VIEWPORT_RGBA_SCRATCH.with(|cell| {
            let buf = cell.borrow();
            (buf.as_ptr(), buf.capacity())
        });

        assert_eq!(
            unsafe {
                browser_app_render_viewport_rgba_into(
                    handle,
                    240,
                    160,
                    caller_buf.as_mut_ptr(),
                    caller_buf.len(),
                    &mut out_len,
                    &mut out_w,
                    &mut out_h,
                )
            },
            FfiStatus::Ok as i32
        );
        let (scratch_ptr_2, scratch_cap_2) = FFI_VIEWPORT_RGBA_SCRATCH.with(|cell| {
            let buf = cell.borrow();
            (buf.as_ptr(), buf.capacity())
        });
        assert_eq!(scratch_ptr_1, scratch_ptr_2);
        assert_eq!(scratch_cap_1, scratch_cap_2);

        // Legacy `browser_app_render_viewport_rgba` + `browser_app_bytes_free` remains 100%
        // compatible and produces byte-identical pixels.
        let mut legacy_ptr: *mut u8 = ptr::null_mut();
        let mut legacy_len = 0usize;
        let mut legacy_w = 0u32;
        let mut legacy_h = 0u32;
        assert_eq!(
            unsafe {
                browser_app_render_viewport_rgba(
                    handle,
                    240,
                    160,
                    &mut legacy_ptr,
                    &mut legacy_len,
                    &mut legacy_w,
                    &mut legacy_h,
                )
            },
            FfiStatus::Ok as i32
        );
        assert_eq!((legacy_w, legacy_h, legacy_len), (out_w, out_h, out_len));
        assert!(!legacy_ptr.is_null());
        let legacy_slice = unsafe { std::slice::from_raw_parts(legacy_ptr, legacy_len) };
        assert_eq!(caller_buf.as_slice(), legacy_slice);
        assert_eq!(
            unsafe { browser_app_bytes_free(legacy_ptr, legacy_len) },
            FfiStatus::Ok as i32
        );
        assert_eq!(unsafe { browser_app_destroy(handle) }, FfiStatus::Ok as i32);
    }
}
