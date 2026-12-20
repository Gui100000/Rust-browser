//! Segmented Action Log query, deletion, and JSON/NDJSON export/import C-ABI entrypoints.

use std::ffi::{CString, c_char};
use std::ptr;

use browser_core::{ActionLogAnalyzerConfig, ActionLogFilter};
use serde_json::json;

use crate::string_ffi::{read_c_str_utf8, write_json_string};
use crate::types::{
    BrowserAppHandle, FfiStatus, decode_action_log_format, decode_action_log_import_mode,
    decode_action_log_segment, run_ffi_boundary,
};

fn build_action_log_filter(
    segment_filter: u32,
    search: Option<&str>,
) -> Result<ActionLogFilter, FfiStatus> {
    let segment = decode_action_log_segment(segment_filter)?;
    let mut filter = ActionLogFilter::all();
    if let Some(seg) = segment {
        filter = filter.with_segment(seg);
    }
    if let Some(query) = search.map(str::trim).filter(|q| !q.is_empty()) {
        filter.text_contains = Some(query.to_owned());
    }
    Ok(filter)
}

/// Queries the segmented Action Log store filtered by `segment_filter`
/// (`BROWSER_APP_ACTION_LOG_SEGMENT_*`) and optional `search_utf8` (`NULL` to omit), writing
/// entries and automated error-analysis JSON into `out_json`.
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
pub unsafe extern "C" fn browser_app_action_log_query_json(
    handle: *const BrowserAppHandle,
    segment_filter: u32,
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
        let search = if search_utf8.is_null() {
            None
        } else {
            // SAFETY: `search_utf8` was verified non-null and NUL-terminated.
            match unsafe { read_c_str_utf8(search_utf8) } {
                Ok(s) => Some(s),
                Err(status) => return status,
            }
        };
        let filter = match build_action_log_filter(segment_filter, search) {
            Ok(f) => f,
            Err(status) => return status,
        };

        // SAFETY: `handle` is non-null and valid for shared reads per the safety contract.
        let handle_ref = unsafe { &*handle };
        let entries = handle_ref.app.query_action_logs(&filter);
        let analysis = handle_ref
            .app
            .analyze_action_logs_with_config(ActionLogAnalyzerConfig::default(), &filter);
        let payload = json!({
            "total_count": entries.len(),
            "entries": entries,
            "analysis_report": analysis,
        });

        // SAFETY: `out_json` was verified non-null and writable.
        unsafe { write_json_string(serde_json::to_string(&payload), out_json) }
    })
}

/// Deletes specific action log entries by their 64-bit entry IDs.
///
/// `out_removed` is optional (may be null) and receives the number of removed entries.
///
/// # Safety
///
/// - `handle` must be null or a valid, exclusively borrowed pointer from
///   [`browser_app_create`](crate::browser_app_create).
/// - If `ids_len > 0`, `ids_ptr` must be a valid pointer to `ids_len` readable `u64` values.
/// - `out_removed` must be null or a valid, writable pointer to a `u64`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn browser_app_action_log_delete_ids(
    handle: *mut BrowserAppHandle,
    ids_ptr: *const u64,
    ids_len: usize,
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
        if ids_len > 0 && ids_ptr.is_null() {
            return FfiStatus::NullPointer;
        }
        let ids: &[u64] = if ids_len == 0 {
            &[]
        } else {
            // SAFETY: `ids_ptr` is non-null and valid for `ids_len` elements per the safety contract.
            unsafe { std::slice::from_raw_parts(ids_ptr, ids_len) }
        };

        // SAFETY: `handle` is non-null and exclusively accessible per the safety contract.
        let handle_ref = unsafe { &mut *handle };
        let removed = handle_ref.app.delete_action_logs_by_ids(ids);
        if !out_removed.is_null() {
            // SAFETY: `out_removed` was verified non-null and writable.
            unsafe {
                *out_removed = removed as u64;
            }
        }
        FfiStatus::Ok
    })
}

/// Clears all user-facing action log entries (preserving the non-pausable compliance audit sink).
///
/// `out_removed` is optional (may be null) and receives the number of removed entries.
///
/// # Safety
///
/// - `handle` must be null or a valid, exclusively borrowed pointer from
///   [`browser_app_create`](crate::browser_app_create).
/// - `out_removed` must be null or a valid, writable pointer to a `u64`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn browser_app_action_log_clear_all(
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
        let removed = handle_ref.app.clear_all_action_logs();
        if !out_removed.is_null() {
            // SAFETY: `out_removed` was verified non-null and writable.
            unsafe {
                *out_removed = removed as u64;
            }
        }
        FfiStatus::Ok
    })
}

/// Exports filtered action log entries in JSON or NDJSON format
/// (`BROWSER_APP_ACTION_LOG_FORMAT_*`) into `out_payload`.
///
/// The caller must free `*out_payload` with
/// [`browser_app_string_free`](crate::browser_app_string_free).
///
/// # Safety
///
/// - `handle` must be null or a valid shared pointer from
///   [`browser_app_create`](crate::browser_app_create).
/// - `out_payload` must be null or a valid, writable pointer to a `*mut c_char`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn browser_app_action_log_export(
    handle: *const BrowserAppHandle,
    format: u32,
    segment_filter: u32,
    out_payload: *mut *mut c_char,
) -> i32 {
    run_ffi_boundary(|| {
        if out_payload.is_null() {
            return FfiStatus::NullPointer;
        }
        // SAFETY: `out_payload` was verified non-null and writable per the safety contract.
        unsafe {
            *out_payload = ptr::null_mut();
        }
        if handle.is_null() {
            return FfiStatus::NullPointer;
        }
        let file_format = match decode_action_log_format(format) {
            Ok(f) => f,
            Err(status) => return status,
        };
        let filter = match build_action_log_filter(segment_filter, None) {
            Ok(f) => f,
            Err(status) => return status,
        };

        // SAFETY: `handle` is non-null and valid for shared reads per the safety contract.
        let handle_ref = unsafe { &*handle };
        let exported = match handle_ref.app.export_action_logs(file_format, &filter) {
            Ok(payload) => payload,
            Err(_) => return FfiStatus::SerializationError,
        };
        let c_string = match CString::new(exported) {
            Ok(s) => s,
            Err(_) => return FfiStatus::SerializationError,
        };
        // SAFETY: `out_payload` was verified non-null and writable.
        unsafe {
            *out_payload = c_string.into_raw();
        }
        FfiStatus::Ok
    })
}

/// Imports action log entries from a JSON or NDJSON UTF-8 payload using `import_mode`
/// (`BROWSER_APP_ACTION_LOG_IMPORT_*`), writing the `ImportReport` JSON into `out_report_json`.
///
/// The caller must free `*out_report_json` with
/// [`browser_app_string_free`](crate::browser_app_string_free).
///
/// # Safety
///
/// - `handle` must be null or a valid, exclusively borrowed pointer from
///   [`browser_app_create`](crate::browser_app_create).
/// - `payload_utf8` must be null or a valid NUL-terminated UTF-8 C string.
/// - `out_report_json` must be null or a valid, writable pointer to a `*mut c_char`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn browser_app_action_log_import(
    handle: *mut BrowserAppHandle,
    format: u32,
    import_mode: u32,
    payload_utf8: *const c_char,
    out_report_json: *mut *mut c_char,
) -> i32 {
    run_ffi_boundary(|| {
        if out_report_json.is_null() {
            return FfiStatus::NullPointer;
        }
        // SAFETY: `out_report_json` was verified non-null and writable per the safety contract.
        unsafe {
            *out_report_json = ptr::null_mut();
        }
        if handle.is_null() || payload_utf8.is_null() {
            return FfiStatus::NullPointer;
        }
        let file_format = match decode_action_log_format(format) {
            Ok(f) => f,
            Err(status) => return status,
        };
        let mode = match decode_action_log_import_mode(import_mode) {
            Ok(m) => m,
            Err(status) => return status,
        };
        // SAFETY: `payload_utf8` was verified non-null and NUL-terminated.
        let payload = match unsafe { read_c_str_utf8(payload_utf8) } {
            Ok(s) => s,
            Err(status) => return status,
        };
        if payload.trim().is_empty() {
            return FfiStatus::InvalidArgument;
        }

        // SAFETY: `handle` is non-null and exclusively accessible per the safety contract.
        let handle_ref = unsafe { &mut *handle };
        let report = match handle_ref
            .app
            .import_action_logs(file_format, payload, mode)
        {
            Ok(report) => report,
            Err(_) => return FfiStatus::InvalidArgument,
        };
        // SAFETY: `out_report_json` was verified non-null and writable.
        unsafe { write_json_string(serde_json::to_string(&report), out_report_json) }
    })
}
