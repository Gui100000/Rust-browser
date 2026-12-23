//! Omnibox, history traversal, and active-tab reload C-ABI entrypoints.

use std::ffi::c_char;

use browser_core::CoreError;

use crate::string_ffi::read_c_str_utf8;
use crate::types::{BrowserAppHandle, FfiStatus, map_core_error, run_ffi_boundary};

/// Submits raw omnibox / address-bar input on the active tab, normalizing bare domains/hosts to
/// HTTPS while preserving explicit schemes (such as `about:blank`) and enforcing
/// [`browser_core::NavigationPolicy`] SSRF and scheme rules.
///
/// Returns [`FfiStatus::NullPointer`] if `handle` or `raw_url_utf8` is null,
/// [`FfiStatus::InvalidUtf8`] if `raw_url_utf8` is not valid UTF-8, or
/// [`FfiStatus::NavigationBlocked`] if the resolved URL is rejected by policy.
///
/// # Safety
///
/// - `handle` must be null or a valid, exclusively borrowed pointer from
///   [`browser_app_create`](crate::browser_app_create).
/// - `raw_url_utf8` must be null or a valid pointer to a NUL-terminated UTF-8 C string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn browser_app_submit_omnibox_url(
    handle: *mut BrowserAppHandle,
    raw_url_utf8: *const c_char,
) -> i32 {
    run_ffi_boundary(|| {
        if handle.is_null() || raw_url_utf8.is_null() {
            return FfiStatus::NullPointer;
        }

        // SAFETY: `raw_url_utf8` is non-null and points to a NUL-terminated C string per the safety contract.
        let raw_url = match unsafe { read_c_str_utf8(raw_url_utf8) } {
            Ok(url) => url,
            Err(status) => return status,
        };

        // SAFETY: `handle` is non-null and exclusively accessible per the safety contract.
        let handle_ref = unsafe { &mut *handle };
        match handle_ref.app.submit_omnibox_url(raw_url) {
            Ok(_validated) => {
                handle_ref.app.sync_viewport_accessibility();
                handle_ref.bump_accessibility_revision();
                FfiStatus::Ok
            }
            Err(ref err) => {
                if matches!(err, CoreError::NavigationFailed(_)) {
                    handle_ref.app.sync_viewport_accessibility();
                    handle_ref.bump_accessibility_revision();
                }
                map_core_error(err)
            }
        }
    })
}

/// Navigates the active tab one step backward in its per-tab history stack.
///
/// Returns [`FfiStatus::NullPointer`] if `handle` is null, or [`FfiStatus::Ok`] on success
/// (including when the active tab is already at the start of its history stack).
///
/// # Safety
///
/// `handle` must be either null (rejected with [`FfiStatus::NullPointer`]) or a valid,
/// exclusively borrowed pointer returned by [`browser_app_create`](crate::browser_app_create).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn browser_app_go_back(handle: *mut BrowserAppHandle) -> i32 {
    run_ffi_boundary(|| {
        if handle.is_null() {
            return FfiStatus::NullPointer;
        }
        // SAFETY: `handle` is non-null and exclusively accessible per the safety contract.
        let handle_ref = unsafe { &mut *handle };
        match handle_ref.app.go_back() {
            Ok(Some(_url)) => {
                handle_ref.app.sync_viewport_accessibility();
                handle_ref.bump_accessibility_revision();
                FfiStatus::Ok
            }
            Ok(None) => FfiStatus::Ok,
            Err(ref err) => {
                if matches!(err, CoreError::NavigationFailed(_)) {
                    handle_ref.app.sync_viewport_accessibility();
                    handle_ref.bump_accessibility_revision();
                }
                map_core_error(err)
            }
        }
    })
}

/// Navigates the active tab one step forward in its per-tab history stack.
///
/// Returns [`FfiStatus::NullPointer`] if `handle` is null, or [`FfiStatus::Ok`] on success
/// (including when the active tab is already at the end of its history stack).
///
/// # Safety
///
/// `handle` must be either null (rejected with [`FfiStatus::NullPointer`]) or a valid,
/// exclusively borrowed pointer returned by [`browser_app_create`](crate::browser_app_create).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn browser_app_go_forward(handle: *mut BrowserAppHandle) -> i32 {
    run_ffi_boundary(|| {
        if handle.is_null() {
            return FfiStatus::NullPointer;
        }
        // SAFETY: `handle` is non-null and exclusively accessible per the safety contract.
        let handle_ref = unsafe { &mut *handle };
        match handle_ref.app.go_forward() {
            Ok(Some(_url)) => {
                handle_ref.app.sync_viewport_accessibility();
                handle_ref.bump_accessibility_revision();
                FfiStatus::Ok
            }
            Ok(None) => FfiStatus::Ok,
            Err(ref err) => {
                if matches!(err, CoreError::NavigationFailed(_)) {
                    handle_ref.app.sync_viewport_accessibility();
                    handle_ref.bump_accessibility_revision();
                }
                map_core_error(err)
            }
        }
    })
}

/// Reloads the currently active tab, transitioning it to loading state and re-synchronizing the
/// web engine and UI shell.
///
/// Returns [`FfiStatus::NullPointer`] if `handle` is null, or [`FfiStatus::Ok`] on success.
///
/// # Safety
///
/// `handle` must be either null (rejected with [`FfiStatus::NullPointer`]) or a valid,
/// exclusively borrowed pointer returned by [`browser_app_create`](crate::browser_app_create).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn browser_app_reload_active_tab(handle: *mut BrowserAppHandle) -> i32 {
    run_ffi_boundary(|| {
        if handle.is_null() {
            return FfiStatus::NullPointer;
        }
        // SAFETY: `handle` is non-null and exclusively accessible per the safety contract.
        let handle_ref = unsafe { &mut *handle };
        match handle_ref.app.reload_active_tab() {
            Ok(Some(_url)) => {
                handle_ref.app.sync_viewport_accessibility();
                handle_ref.bump_accessibility_revision();
                FfiStatus::Ok
            }
            Ok(None) => FfiStatus::Ok,
            Err(ref err) => {
                if matches!(err, CoreError::NavigationFailed(_)) {
                    handle_ref.app.sync_viewport_accessibility();
                    handle_ref.bump_accessibility_revision();
                }
                map_core_error(err)
            }
        }
    })
}
