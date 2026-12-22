//! Fail-closed C-ABI Find-in-Page search entrypoints (`browser_app_find_in_page_*`).

use std::ffi::c_char;
use std::ptr;

use serde_json::json;

use crate::string_ffi::{read_c_str_utf8, write_json_string};
use crate::types::{BrowserAppHandle, FfiStatus, run_ffi_boundary};

fn serialize_find_state_json(
    handle_ref: &BrowserAppHandle,
    model: &browser_ui::FindInPageModel,
) -> serde_json::Value {
    let (scroll_x, scroll_y) = handle_ref.app.orchestrator().engine().scroll_offset();
    json!({
        "is_open": model.is_open,
        "query": model.query,
        "case_sensitive": model.case_sensitive,
        "total_matches": model.total_matches,
        "active_match_index": model.active_match_index,
        "active_match_node_id": model.active_match_node_id,
        "active_match_bounds": model.active_match_bounds,
        "truncated": model.truncated,
        "counter_label": model.counter_label(),
        "announcement": model.polite_announcement(),
        "scroll_x": scroll_x,
        "scroll_y": scroll_y,
    })
}

/// Executes a bounded Pure-Rust Find-in-Page query against the active tab, scrolls the viewport
/// to the first match when present, and writes the structured JSON result into `*out_json`.
///
/// `case_sensitive` must be `0` (case-insensitive) or `1` (case-sensitive); any other value fails
/// closed with [`FfiStatus::InvalidArgument`].
///
/// The caller must free `*out_json` with
/// [`browser_app_string_free`](crate::browser_app_string_free).
///
/// # Safety
///
/// - `handle` must be null or a valid mutable pointer from
///   [`browser_app_create`](crate::browser_app_create).
/// - `query_utf8` must be null or a valid NUL-terminated UTF-8 C string.
/// - `out_json` must be null or a valid, writable pointer to a `*mut c_char`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn browser_app_find_in_page_json(
    handle: *mut BrowserAppHandle,
    query_utf8: *const c_char,
    case_sensitive: u32,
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
        if handle.is_null() || query_utf8.is_null() {
            return FfiStatus::NullPointer;
        }
        if case_sensitive > 1 {
            return FfiStatus::InvalidArgument;
        }
        // SAFETY: `query_utf8` was verified non-null and NUL-terminated per the safety contract.
        let query = match unsafe { read_c_str_utf8(query_utf8) } {
            Ok(s) => s,
            Err(status) => return status,
        };

        // SAFETY: `handle` is non-null and exclusively borrowed per the safety contract.
        let handle_ref = unsafe { &mut *handle };
        let model = handle_ref.app.find_in_page(query, case_sensitive == 1);
        let payload = serialize_find_state_json(handle_ref, &model);
        // SAFETY: `out_json` was verified non-null and writable above.
        unsafe { write_json_string(serde_json::to_string(&payload), out_json) }
    })
}

/// Steps forward (`forward == 1`) or backward (`forward == 0`) through the active tab's
/// Find-in-Page matches with wrap-around, scrolls the viewport to the active match, and writes
/// the structured JSON result into `*out_json`.
///
/// Any `forward` value other than `0` or `1` fails closed with [`FfiStatus::InvalidArgument`].
///
/// The caller must free `*out_json` with
/// [`browser_app_string_free`](crate::browser_app_string_free).
///
/// # Safety
///
/// - `handle` must be null or a valid mutable pointer from
///   [`browser_app_create`](crate::browser_app_create).
/// - `out_json` must be null or a valid, writable pointer to a `*mut c_char`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn browser_app_find_in_page_step_json(
    handle: *mut BrowserAppHandle,
    forward: u32,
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
        if forward > 1 {
            return FfiStatus::InvalidArgument;
        }

        // SAFETY: `handle` is non-null and exclusively borrowed per the safety contract.
        let handle_ref = unsafe { &mut *handle };
        let model = handle_ref.app.step_find_in_page(forward == 1);
        let payload = serialize_find_state_json(handle_ref, &model);
        // SAFETY: `out_json` was verified non-null and writable above.
        unsafe { write_json_string(serde_json::to_string(&payload), out_json) }
    })
}

/// Closes the active Find-in-Page session and clears cached matches.
///
/// # Safety
///
/// - `handle` must be null or a valid mutable pointer from
///   [`browser_app_create`](crate::browser_app_create).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn browser_app_find_in_page_close(handle: *mut BrowserAppHandle) -> i32 {
    run_ffi_boundary(|| {
        if handle.is_null() {
            return FfiStatus::NullPointer;
        }
        // SAFETY: `handle` is non-null and exclusively borrowed per the safety contract.
        let handle_ref = unsafe { &mut *handle };
        let _ = handle_ref.app.close_find_in_page();
        FfiStatus::Ok
    })
}

#[cfg(test)]
mod tests {
    use std::ffi::{CStr, CString, c_char};
    use std::ptr;

    use crate::{
        BROWSER_APP_HOST_ANDROID, BROWSER_APP_MODE_GUI, BrowserAppHandle, FfiStatus,
        browser_app_create, browser_app_destroy, browser_app_find_in_page_close,
        browser_app_find_in_page_json, browser_app_find_in_page_step_json, browser_app_open_tab,
        browser_app_string_free,
    };

    #[test]
    fn find_in_page_ffi_validates_null_utf8_and_discriminants_fail_closed() {
        let mut handle: *mut BrowserAppHandle = ptr::null_mut();
        assert_eq!(
            unsafe {
                browser_app_create(
                    BROWSER_APP_HOST_ANDROID,
                    BROWSER_APP_MODE_GUI,
                    412,
                    915,
                    2.5,
                    &mut handle,
                )
            },
            FfiStatus::Ok as i32
        );

        let query = CString::new("rust").expect("valid c string");
        let mut out: *mut c_char = ptr::null_mut();

        // Null pointer guards
        assert_eq!(
            unsafe { browser_app_find_in_page_json(ptr::null_mut(), query.as_ptr(), 0, &mut out) },
            FfiStatus::NullPointer as i32
        );
        assert_eq!(
            unsafe { browser_app_find_in_page_json(handle, ptr::null(), 0, &mut out) },
            FfiStatus::NullPointer as i32
        );
        assert_eq!(
            unsafe { browser_app_find_in_page_json(handle, query.as_ptr(), 0, ptr::null_mut()) },
            FfiStatus::NullPointer as i32
        );
        assert_eq!(
            unsafe { browser_app_find_in_page_step_json(ptr::null_mut(), 1, &mut out) },
            FfiStatus::NullPointer as i32
        );
        assert_eq!(
            unsafe { browser_app_find_in_page_step_json(handle, 1, ptr::null_mut()) },
            FfiStatus::NullPointer as i32
        );
        assert_eq!(
            unsafe { browser_app_find_in_page_close(ptr::null_mut()) },
            FfiStatus::NullPointer as i32
        );

        // Invalid boolean discriminants
        assert_eq!(
            unsafe { browser_app_find_in_page_json(handle, query.as_ptr(), 2, &mut out) },
            FfiStatus::InvalidArgument as i32
        );
        assert_eq!(
            unsafe { browser_app_find_in_page_step_json(handle, 2, &mut out) },
            FfiStatus::InvalidArgument as i32
        );

        // Invalid UTF-8 bytes
        let invalid_utf8: [u8; 3] = [0xff, 0xfe, 0x00];
        assert_eq!(
            unsafe {
                browser_app_find_in_page_json(
                    handle,
                    invalid_utf8.as_ptr().cast::<c_char>(),
                    0,
                    &mut out,
                )
            },
            FfiStatus::InvalidUtf8 as i32
        );

        assert_eq!(unsafe { browser_app_destroy(handle) }, FfiStatus::Ok as i32);
    }

    #[test]
    fn find_in_page_ffi_round_trip_query_step_and_close() {
        let mut handle: *mut BrowserAppHandle = ptr::null_mut();
        assert_eq!(
            unsafe {
                browser_app_create(
                    BROWSER_APP_HOST_ANDROID,
                    BROWSER_APP_MODE_GUI,
                    412,
                    240,
                    2.0,
                    &mut handle,
                )
            },
            FfiStatus::Ok as i32
        );
        assert!(!handle.is_null(), "browser_app_create must populate handle");
        let url = CString::new("https://example.org/ffi-find").expect("url");
        let mut tab_id = 0u64;
        assert_eq!(
            unsafe { browser_app_open_tab(handle, url.as_ptr(), &mut tab_id) },
            FfiStatus::Ok as i32
        );
        // SAFETY: `handle` was created by `browser_app_create` and verified non-null above.
        let handle_ref = unsafe { handle.as_mut().expect("non-null BrowserAppHandle") };
        handle_ref
            .app
            .orchestrator_mut()
            .engine_mut()
            .load_html(
                "https://example.org/ffi-find",
                r#"<html><body><main style="height: 1500px;"><h1 style="height: 40px;">Alpha One</h1><div style="height: 500px;">gap</div><p style="height: 40px;">ALPHA Two</p></main></body></html>"#,
            );

        let query = CString::new("alpha").expect("query");
        let mut json_ptr: *mut c_char = ptr::null_mut();
        assert_eq!(
            unsafe { browser_app_find_in_page_json(handle, query.as_ptr(), 0, &mut json_ptr) },
            FfiStatus::Ok as i32
        );
        assert!(
            !json_ptr.is_null(),
            "browser_app_find_in_page_json must populate out_json"
        );
        let parsed: serde_json::Value = serde_json::from_str(
            unsafe { CStr::from_ptr(json_ptr) }
                .to_str()
                .expect("utf8 json"),
        )
        .expect("valid json");
        assert_eq!(parsed["is_open"], true);
        assert_eq!(parsed["total_matches"], 2);
        assert_eq!(parsed["active_match_index"], 0);
        assert_eq!(parsed["counter_label"], "1 / 2");
        assert_eq!(
            unsafe { browser_app_string_free(json_ptr) },
            FfiStatus::Ok as i32
        );

        let mut step_ptr: *mut c_char = ptr::null_mut();
        assert_eq!(
            unsafe { browser_app_find_in_page_step_json(handle, 1, &mut step_ptr) },
            FfiStatus::Ok as i32
        );
        assert!(
            !step_ptr.is_null(),
            "browser_app_find_in_page_step_json must populate out_json"
        );
        let stepped: serde_json::Value = serde_json::from_str(
            unsafe { CStr::from_ptr(step_ptr) }
                .to_str()
                .expect("utf8 json"),
        )
        .expect("valid json");
        assert_eq!(stepped["active_match_index"], 1);
        assert_eq!(stepped["counter_label"], "2 / 2");
        assert!(stepped["scroll_y"].as_f64().unwrap_or(0.0) > 0.0);
        assert_eq!(
            unsafe { browser_app_string_free(step_ptr) },
            FfiStatus::Ok as i32
        );

        assert_eq!(
            unsafe { browser_app_find_in_page_close(handle) },
            FfiStatus::Ok as i32
        );
        // SAFETY: `handle` is still alive and verified non-null above.
        let handle_ref = unsafe { handle.as_ref().expect("non-null BrowserAppHandle") };
        assert!(!handle_ref.app.find_in_page_model().is_open);

        assert_eq!(unsafe { browser_app_destroy(handle) }, FfiStatus::Ok as i32);
    }
}
