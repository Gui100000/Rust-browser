//! Tab lifecycle and URL navigation C-ABI entrypoints.

use std::ffi::c_char;
use std::ptr;

use browser_core::{TabId, TabManager};
use serde_json::json;

use crate::string_ffi::{read_c_str_utf8, write_json_string};
use crate::types::{BrowserAppHandle, FfiStatus, map_core_error, run_ffi_boundary};

/// Opens a new tab after validating `url_utf8` against the active navigation/SSRF policy.
///
/// On success, writes the newly created tab ID into `out_tab_id` and returns [`FfiStatus::Ok`].
/// On failure, writes `0` into `out_tab_id` (when non-null) and returns an error code such as
/// [`FfiStatus::InvalidUtf8`] or [`FfiStatus::NavigationBlocked`].
///
/// # Safety
///
/// - `handle` must be null or a valid, exclusively borrowed pointer from
///   [`browser_app_create`](crate::browser_app_create).
/// - `url_utf8` must be null or a valid pointer to a NUL-terminated UTF-8 C string.
/// - `out_tab_id` must be null or a valid, writable pointer to a `u64`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn browser_app_open_tab(
    handle: *mut BrowserAppHandle,
    url_utf8: *const c_char,
    out_tab_id: *mut u64,
) -> i32 {
    run_ffi_boundary(|| {
        if !out_tab_id.is_null() {
            // SAFETY: `out_tab_id` was verified non-null and is writable per the safety contract.
            unsafe {
                *out_tab_id = 0;
            }
        }
        if handle.is_null() || url_utf8.is_null() || out_tab_id.is_null() {
            return FfiStatus::NullPointer;
        }

        // SAFETY: `url_utf8` is non-null and points to a NUL-terminated C string per the safety contract.
        let url = match unsafe { read_c_str_utf8(url_utf8) } {
            Ok(url) => url,
            Err(status) => return status,
        };

        // SAFETY: `handle` is non-null and exclusively accessible per the safety contract.
        let handle_ref = unsafe { &mut *handle };
        match handle_ref.app.open_tab(url) {
            Ok(TabId(id)) => {
                handle_ref.sync_ui_tabs_with_overrides();
                // SAFETY: `out_tab_id` was verified non-null and writable.
                unsafe {
                    *out_tab_id = id;
                }
                FfiStatus::Ok
            }
            Err(ref err) => map_core_error(err),
        }
    })
}

/// Navigates an existing tab (`tab_id`) to `url_utf8` after fail-closed null, UTF-8, and
/// [`browser_core::NavigationPolicy`] validation.
///
/// Returns [`FfiStatus::TabNotFound`] if `tab_id` does not exist, [`FfiStatus::InvalidUtf8`] if
/// `url_utf8` is not valid UTF-8, or [`FfiStatus::NavigationBlocked`] if the URL violates the
/// active SSRF/scheme policy.
///
/// # Safety
///
/// - `handle` must be null or a valid, exclusively borrowed pointer from
///   [`browser_app_create`](crate::browser_app_create).
/// - `url_utf8` must be null or a valid pointer to a NUL-terminated UTF-8 C string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn browser_app_navigate_tab(
    handle: *mut BrowserAppHandle,
    tab_id: u64,
    url_utf8: *const c_char,
) -> i32 {
    run_ffi_boundary(|| {
        if handle.is_null() || url_utf8.is_null() {
            return FfiStatus::NullPointer;
        }

        // SAFETY: `url_utf8` is non-null and points to a NUL-terminated C string per the safety contract.
        let url = match unsafe { read_c_str_utf8(url_utf8) } {
            Ok(url) => url,
            Err(status) => return status,
        };

        // SAFETY: `handle` is non-null and exclusively accessible per the safety contract.
        let handle_ref = unsafe { &mut *handle };
        let target_id = TabId(tab_id);
        if handle_ref.app.tabs().get_tab(target_id).is_none() {
            return FfiStatus::TabNotFound;
        }

        let validated = match handle_ref.app.config().navigation.validate_url(url) {
            Ok(validated) => validated,
            Err(ref err) => return map_core_error(err),
        };

        if handle_ref
            .app
            .orchestrator_mut()
            .navigate_human(validated.as_str(), Some(target_id))
            .is_err()
        {
            return FfiStatus::NavigationBlocked;
        }

        handle_ref
            .tab_url_overrides
            .insert(target_id, validated.into_inner());
        handle_ref.sync_ui_tabs_with_overrides();
        FfiStatus::Ok
    })
}

/// Switches the active tab to `tab_id` across the tab manager, orchestrator, and UI shell.
///
/// Returns [`FfiStatus::TabNotFound`] if `tab_id` does not match an open tab.
///
/// # Safety
///
/// `handle` must be either null (rejected with [`FfiStatus::NullPointer`]) or a valid,
/// exclusively borrowed pointer returned by [`browser_app_create`](crate::browser_app_create).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn browser_app_switch_tab(handle: *mut BrowserAppHandle, tab_id: u64) -> i32 {
    run_ffi_boundary(|| {
        if handle.is_null() {
            return FfiStatus::NullPointer;
        }
        // SAFETY: `handle` is non-null and exclusively accessible per the safety contract.
        let handle_ref = unsafe { &mut *handle };
        match handle_ref.app.activate_tab(TabId(tab_id)) {
            Ok(()) => {
                handle_ref.sync_ui_tabs_with_overrides();
                FfiStatus::Ok
            }
            Err(ref err) => map_core_error(err),
        }
    })
}

/// Closes an existing tab by its numeric `tab_id`.
///
/// Returns [`FfiStatus::TabNotFound`] if `tab_id` does not match an open tab.
///
/// # Safety
///
/// `handle` must be either null (rejected with [`FfiStatus::NullPointer`]) or a valid,
/// exclusively borrowed pointer returned by [`browser_app_create`](crate::browser_app_create).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn browser_app_close_tab(handle: *mut BrowserAppHandle, tab_id: u64) -> i32 {
    run_ffi_boundary(|| {
        if handle.is_null() {
            return FfiStatus::NullPointer;
        }
        // SAFETY: `handle` is non-null and exclusively accessible per the safety contract.
        let handle_ref = unsafe { &mut *handle };
        match handle_ref.app.close_tab(TabId(tab_id)) {
            Ok(()) => {
                handle_ref.tab_url_overrides.remove(&TabId(tab_id));
                handle_ref.tab_translation_overrides.remove(&TabId(tab_id));
                handle_ref.sync_ui_tabs_with_overrides();
                FfiStatus::Ok
            }
            Err(ref err) => map_core_error(err),
        }
    })
}

/// Queries the current number of open tabs in the active session.
///
/// On success, writes the open tab count into `out_count` and returns [`FfiStatus::Ok`].
/// On failure, writes `0` into `out_count` (when non-null).
///
/// # Safety
///
/// - `handle` must be null or a valid shared pointer from
///   [`browser_app_create`](crate::browser_app_create).
/// - `out_count` must be null or a valid, writable pointer to a `u64`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn browser_app_tab_count(
    handle: *const BrowserAppHandle,
    out_count: *mut u64,
) -> i32 {
    run_ffi_boundary(|| {
        if !out_count.is_null() {
            // SAFETY: `out_count` was verified non-null and writable per the safety contract.
            unsafe {
                *out_count = 0;
            }
        }
        if handle.is_null() || out_count.is_null() {
            return FfiStatus::NullPointer;
        }
        // SAFETY: `handle` is non-null and valid for shared reads per the safety contract.
        let handle_ref = unsafe { &*handle };
        let count = handle_ref.app.tabs().list_tabs().len() as u64;
        // SAFETY: `out_count` was verified non-null and writable.
        unsafe {
            *out_count = count;
        }
        FfiStatus::Ok
    })
}

/// Serializes the active tab metadata, total tab count, and full open tab list as a UTF-8 JSON
/// C string.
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
pub unsafe extern "C" fn browser_app_active_tab_json(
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
        let tabs = handle_ref.effective_tabs();
        let active_tab = tabs.iter().find(|tab| tab.active).cloned();
        let payload = json!({
            "tab_count": tabs.len(),
            "active_tab": active_tab,
            "tabs": tabs,
        });

        // SAFETY: `out_json` was verified non-null and writable.
        unsafe { write_json_string(serde_json::to_string(&payload), out_json) }
    })
}
