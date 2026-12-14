//! Assistive accessibility snapshot C-ABI entrypoint for mobile/desktop screen readers.

use std::ffi::c_char;
use std::ptr;

use crate::string_ffi::write_json_string;
use crate::types::{
    BrowserAppHandle, FfiStatus, decode_color_scheme, decode_contrast, decode_reduced_motion,
    run_ffi_boundary,
};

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
        FfiStatus::Ok
    })
}
