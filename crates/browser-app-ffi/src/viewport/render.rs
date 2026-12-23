//! Viewport RGBA rasterization and owned byte-buffer C-ABI entrypoints.

use std::cell::RefCell;
use std::ptr;

use crate::types::{BrowserAppHandle, FfiStatus, run_ffi_boundary};

thread_local! {
    pub(super) static FFI_VIEWPORT_RGBA_SCRATCH: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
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
