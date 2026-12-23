//! Viewport geometry, orientation, safe-area insets, scroll, and zoom C-ABI entrypoints.

use std::ffi::c_char;
use std::ptr;

use browser_core::ViewportSize;
use browser_ui::{ResponsiveLayout, SafeAreaInsets};
use serde_json::json;

use crate::string_ffi::write_json_string;
use crate::types::{
    BROWSER_APP_ORIENTATION_LANDSCAPE, BROWSER_APP_ORIENTATION_PORTRAIT, BrowserAppHandle,
    FfiStatus, decode_orientation, run_ffi_boundary,
};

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
