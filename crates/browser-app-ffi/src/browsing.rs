//! Browsing drawers (Bookmarks, History, Downloads, Privacy status) C-ABI entrypoints.

use std::ffi::c_char;
use std::ptr;

use browser_core::{BookmarkId, DownloadId, HistoryEntryId, TabManager};
use serde_json::json;

use crate::string_ffi::{read_c_str_utf8, write_json_string};
use crate::types::{BrowserAppHandle, FfiStatus, map_core_error, run_ffi_boundary};

fn matches_query(query_lower: &str, fields: &[&str]) -> bool {
    if query_lower.is_empty() {
        return true;
    }
    fields
        .iter()
        .any(|field| field.to_ascii_lowercase().contains(query_lower))
}

/// Serializes the browsing drawers (bookmarks, history, downloads, active tab bookmark state, and
/// privacy adblock status), optionally filtered by `search_utf8` (`NULL` to omit), as a UTF-8 JSON
/// C string.
///
/// The caller must free `*out_json` with
/// [`browser_app_string_free`](crate::browser_app_string_free).
///
/// # Safety
///
/// - `handle` must be null or a valid shared pointer from
///   [`browser_app_create`](crate::browser_app_create).
/// - `search_utf8` must be null or a valid NUL-terminated UTF-8 C string.
/// - `out_json` must be null or a valid, writable pointer to a `*mut c_char`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn browser_app_browsing_drawers_json(
    handle: *const BrowserAppHandle,
    search_utf8: *const c_char,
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
        let query_lower = if search_utf8.is_null() {
            String::new()
        } else {
            // SAFETY: `search_utf8` was verified non-null and NUL-terminated.
            match unsafe { read_c_str_utf8(search_utf8) } {
                Ok(s) => s.trim().to_ascii_lowercase(),
                Err(status) => return status,
            }
        };

        // SAFETY: `handle` is non-null and valid for shared reads per the safety contract.
        let handle_ref = unsafe { &*handle };
        let bookmarks: Vec<_> = handle_ref
            .app
            .bookmark_store()
            .list()
            .into_iter()
            .filter(|entry| {
                matches_query(
                    &query_lower,
                    &[&entry.title, &entry.url, entry.folder.as_str()],
                )
            })
            .collect();
        let history: Vec<_> = handle_ref
            .app
            .browsing_history_store()
            .list()
            .into_iter()
            .filter(|entry| matches_query(&query_lower, &[&entry.title, &entry.url]))
            .collect();
        let downloads: Vec<_> = handle_ref
            .app
            .download_registry()
            .list()
            .into_iter()
            .filter(|item| matches_query(&query_lower, &[&item.filename, &item.url]))
            .collect();

        let active_tab_url = handle_ref
            .app
            .tabs()
            .active_tab()
            .map(|tab| tab.url.clone())
            .unwrap_or_default();
        let active_tab_bookmarked = !active_tab_url.is_empty()
            && handle_ref
                .app
                .bookmark_store()
                .get_by_url(&active_tab_url)
                .is_some();
        let status = handle_ref.app.status_summary();
        let payload = json!({
            "active_tab_url": active_tab_url,
            "active_tab_bookmarked": active_tab_bookmarked,
            "adblock_available": status.adblock_available,
            "adblock_enabled": status.adblock_enabled,
            "bookmarks": bookmarks,
            "history": history,
            "downloads": downloads,
        });

        // SAFETY: `out_json` was verified non-null and writable.
        unsafe { write_json_string(serde_json::to_string(&payload), out_json) }
    })
}

/// Toggles the bookmark state for the currently active tab's URL in optional `folder_utf8`
/// (`NULL` for root folder), writing the JSON result into `out_result_json`.
///
/// The caller must free `*out_result_json` with
/// [`browser_app_string_free`](crate::browser_app_string_free).
///
/// # Safety
///
/// - `handle` must be null or a valid, exclusively borrowed pointer from
///   [`browser_app_create`](crate::browser_app_create).
/// - `folder_utf8` must be null or a valid NUL-terminated UTF-8 C string.
/// - `out_result_json` must be null or a valid, writable pointer to a `*mut c_char`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn browser_app_toggle_bookmark(
    handle: *mut BrowserAppHandle,
    folder_utf8: *const c_char,
    out_result_json: *mut *mut c_char,
) -> i32 {
    run_ffi_boundary(|| {
        if out_result_json.is_null() {
            return FfiStatus::NullPointer;
        }
        // SAFETY: `out_result_json` was verified non-null and writable per the safety contract.
        unsafe {
            *out_result_json = ptr::null_mut();
        }
        if handle.is_null() {
            return FfiStatus::NullPointer;
        }
        let folder = if folder_utf8.is_null() {
            ""
        } else {
            // SAFETY: `folder_utf8` was verified non-null and NUL-terminated.
            match unsafe { read_c_str_utf8(folder_utf8) } {
                Ok(s) => s,
                Err(status) => return status,
            }
        };

        // SAFETY: `handle` is non-null and exclusively accessible per the safety contract.
        let handle_ref = unsafe { &mut *handle };
        let entry = match handle_ref.app.toggle_bookmark_for_active_tab(folder) {
            Ok(entry) => entry,
            Err(ref err) => return map_core_error(err),
        };
        handle_ref.bump_accessibility_revision();
        let payload = json!({
            "bookmarked": entry.is_some(),
            "bookmark": entry,
        });
        // SAFETY: `out_result_json` was verified non-null and writable.
        unsafe { write_json_string(serde_json::to_string(&payload), out_result_json) }
    })
}

/// Removes a bookmark by `bookmark_id`.
///
/// `out_removed` is optional (may be null) and receives `1` if a bookmark was removed or `0`
/// otherwise.
///
/// # Safety
///
/// - `handle` must be null or a valid, exclusively borrowed pointer from
///   [`browser_app_create`](crate::browser_app_create).
/// - `out_removed` must be null or a valid, writable pointer to a `u32`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn browser_app_remove_bookmark(
    handle: *mut BrowserAppHandle,
    bookmark_id: u64,
    out_removed: *mut u32,
) -> i32 {
    run_ffi_boundary(|| {
        if !out_removed.is_null() {
            // SAFETY: `out_removed` was verified non-null and writable per the safety contract.
            unsafe {
                *out_removed = 0;
            }
        }
        if handle.is_null() {
            return FfiStatus::NullPointer;
        }
        // SAFETY: `handle` is non-null and exclusively accessible per the safety contract.
        let handle_ref = unsafe { &mut *handle };
        let removed = handle_ref
            .app
            .remove_bookmark(BookmarkId(bookmark_id))
            .is_some();
        if removed {
            handle_ref.bump_accessibility_revision();
        }
        if !out_removed.is_null() {
            // SAFETY: `out_removed` was verified non-null and writable.
            unsafe {
                *out_removed = u32::from(removed);
            }
        }
        FfiStatus::Ok
    })
}

/// Removes a browsing history entry by `history_id`.
///
/// `out_removed` is optional (may be null) and receives `1` if an entry was removed or `0`
/// otherwise.
///
/// # Safety
///
/// - `handle` must be null or a valid, exclusively borrowed pointer from
///   [`browser_app_create`](crate::browser_app_create).
/// - `out_removed` must be null or a valid, writable pointer to a `u32`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn browser_app_remove_history_entry(
    handle: *mut BrowserAppHandle,
    history_id: u64,
    out_removed: *mut u32,
) -> i32 {
    run_ffi_boundary(|| {
        if !out_removed.is_null() {
            // SAFETY: `out_removed` was verified non-null and writable per the safety contract.
            unsafe {
                *out_removed = 0;
            }
        }
        if handle.is_null() {
            return FfiStatus::NullPointer;
        }
        // SAFETY: `handle` is non-null and exclusively accessible per the safety contract.
        let handle_ref = unsafe { &mut *handle };
        let removed = handle_ref
            .app
            .remove_history_entry(HistoryEntryId(history_id));
        if removed {
            handle_ref.bump_accessibility_revision();
        }
        if !out_removed.is_null() {
            // SAFETY: `out_removed` was verified non-null and writable.
            unsafe {
                *out_removed = u32::from(removed);
            }
        }
        FfiStatus::Ok
    })
}

/// Clears all browsing history entries.
///
/// `out_removed` is optional (may be null) and receives the number of cleared entries.
///
/// # Safety
///
/// - `handle` must be null or a valid, exclusively borrowed pointer from
///   [`browser_app_create`](crate::browser_app_create).
/// - `out_removed` must be null or a valid, writable pointer to a `u64`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn browser_app_clear_history(
    handle: *mut BrowserAppHandle,
    out_removed: *mut u64,
) -> i32 {
    run_ffi_boundary(|| {
        if !out_removed.is_null() {
            // SAFETY: `out_removed` was verified non-null and writable per the safety contract.
            unsafe {
                *out_removed = 0;
            }
        }
        if handle.is_null() {
            return FfiStatus::NullPointer;
        }
        // SAFETY: `handle` is non-null and exclusively accessible per the safety contract.
        let handle_ref = unsafe { &mut *handle };
        let removed = handle_ref.app.clear_browsing_history();
        handle_ref.bump_accessibility_revision();
        if !out_removed.is_null() {
            // SAFETY: `out_removed` was verified non-null and writable.
            unsafe {
                *out_removed = removed as u64;
            }
        }
        FfiStatus::Ok
    })
}

/// Cancels an active tracked download by `download_id` and writes the updated `DownloadItem` JSON
/// into `out_result_json`.
///
/// The caller must free `*out_result_json` with
/// [`browser_app_string_free`](crate::browser_app_string_free).
///
/// # Safety
///
/// - `handle` must be null or a valid, exclusively borrowed pointer from
///   [`browser_app_create`](crate::browser_app_create).
/// - `out_result_json` must be null or a valid, writable pointer to a `*mut c_char`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn browser_app_cancel_download(
    handle: *mut BrowserAppHandle,
    download_id: u64,
    out_result_json: *mut *mut c_char,
) -> i32 {
    run_ffi_boundary(|| {
        if out_result_json.is_null() {
            return FfiStatus::NullPointer;
        }
        // SAFETY: `out_result_json` was verified non-null and writable per the safety contract.
        unsafe {
            *out_result_json = ptr::null_mut();
        }
        if handle.is_null() {
            return FfiStatus::NullPointer;
        }
        // SAFETY: `handle` is non-null and exclusively accessible per the safety contract.
        let handle_ref = unsafe { &mut *handle };
        let item = match handle_ref.app.cancel_download(DownloadId(download_id)) {
            Ok(item) => item,
            Err(ref err) => return map_core_error(err),
        };
        handle_ref.bump_accessibility_revision();
        // SAFETY: `out_result_json` was verified non-null and writable.
        unsafe { write_json_string(serde_json::to_string(&item), out_result_json) }
    })
}

/// Removes a tracked download by `download_id`.
///
/// `out_removed` is optional (may be null) and receives `1` if a download was removed or `0`
/// otherwise.
///
/// # Safety
///
/// - `handle` must be null or a valid, exclusively borrowed pointer from
///   [`browser_app_create`](crate::browser_app_create).
/// - `out_removed` must be null or a valid, writable pointer to a `u32`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn browser_app_remove_download(
    handle: *mut BrowserAppHandle,
    download_id: u64,
    out_removed: *mut u32,
) -> i32 {
    run_ffi_boundary(|| {
        if !out_removed.is_null() {
            // SAFETY: `out_removed` was verified non-null and writable per the safety contract.
            unsafe {
                *out_removed = 0;
            }
        }
        if handle.is_null() {
            return FfiStatus::NullPointer;
        }
        // SAFETY: `handle` is non-null and exclusively accessible per the safety contract.
        let handle_ref = unsafe { &mut *handle };
        let removed = handle_ref
            .app
            .remove_download(DownloadId(download_id))
            .is_some();
        if removed {
            handle_ref.bump_accessibility_revision();
        }
        if !out_removed.is_null() {
            // SAFETY: `out_removed` was verified non-null and writable.
            unsafe {
                *out_removed = u32::from(removed);
            }
        }
        FfiStatus::Ok
    })
}
