//! C string marshaling helpers and heap string deallocation entrypoint.

use std::ffi::{CStr, CString, c_char};

use crate::types::{FfiStatus, run_ffi_boundary};

/// Writes a serialized JSON string into `out_json` as a heap-allocated NUL-terminated C string.
///
/// # Safety
///
/// `out_json` must be non-null and writable.
pub(crate) unsafe fn write_json_string(
    json_result: Result<String, serde_json::Error>,
    out_json: *mut *mut c_char,
) -> FfiStatus {
    let json = match json_result {
        Ok(json) => json,
        Err(_) => return FfiStatus::SerializationError,
    };
    let c_string = match CString::new(json) {
        Ok(c_string) => c_string,
        Err(_) => return FfiStatus::SerializationError,
    };
    // SAFETY: Caller guarantees `out_json` is non-null and writable.
    unsafe {
        *out_json = c_string.into_raw();
    }
    FfiStatus::Ok
}

/// Decodes a non-null, NUL-terminated UTF-8 C string into a borrowed Rust `&str`.
///
/// # Safety
///
/// `ptr` must be non-null and point to a valid NUL-terminated C string that remains valid for `'a`.
pub(crate) unsafe fn read_c_str_utf8<'a>(ptr: *const c_char) -> Result<&'a str, FfiStatus> {
    // SAFETY: Caller guarantees `ptr` is non-null and points to a valid NUL-terminated C string.
    unsafe { CStr::from_ptr(ptr) }
        .to_str()
        .map_err(|_| FfiStatus::InvalidUtf8)
}

/// Frees a heap-allocated UTF-8 JSON C string previously returned by any `browser_app_*` FFI
/// function (such as [`browser_app_status_summary_json`](crate::browser_app_status_summary_json),
/// [`browser_app_active_tab_json`](crate::browser_app_active_tab_json),
/// [`browser_app_update_viewport_geometry_json`](crate::browser_app_update_viewport_geometry_json),
/// [`browser_app_dispatch_touch_tap`](crate::browser_app_dispatch_touch_tap),
/// [`browser_app_dispatch_touch_swipe`](crate::browser_app_dispatch_touch_swipe),
/// [`browser_app_dispatch_pointer_click`](crate::browser_app_dispatch_pointer_click),
/// [`browser_app_dismiss_overlay`](crate::browser_app_dismiss_overlay),
/// [`browser_app_handoff_state_json`](crate::browser_app_handoff_state_json),
/// [`browser_app_submit_preauth_decision`](crate::browser_app_submit_preauth_decision),
/// [`browser_app_accessibility_snapshot_json`](crate::browser_app_accessibility_snapshot_json), or
/// [`browser_app_dispatch_accessibility_action`](crate::browser_app_dispatch_accessibility_action)).
///
/// Returns [`FfiStatus::NullPointer`] if `ptr` is null.
///
/// # Safety
///
/// `ptr` must be either null or a pointer previously allocated by this library's JSON-returning
/// C-ABI functions that has not already been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn browser_app_string_free(ptr: *mut c_char) -> i32 {
    run_ffi_boundary(|| {
        if ptr.is_null() {
            return FfiStatus::NullPointer;
        }
        // SAFETY: `ptr` was allocated by `CString::into_raw` and is uniquely owned here.
        let owned = unsafe { CString::from_raw(ptr) };
        drop(owned);
        FfiStatus::Ok
    })
}
