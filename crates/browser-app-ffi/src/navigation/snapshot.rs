//! Active tab metadata and navigation-state JSON snapshot C-ABI entrypoint.

use std::ffi::c_char;
use std::ptr;

use browser_core::TabManager;
use serde_json::json;

use crate::string_ffi::write_json_string;
use crate::types::{BrowserAppHandle, FfiStatus, run_ffi_boundary};

/// Serializes the active tab metadata, navigation state (`can_go_back`, `can_go_forward`,
/// `is_loading`), total tab count, and full open tab list as a UTF-8 JSON C string.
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
        let tabs = handle_ref.app.tabs().list_tabs();
        let active_tab = tabs.iter().find(|tab| tab.active).cloned();
        let (can_go_back, can_go_forward, is_loading) =
            active_tab.as_ref().map_or((false, false, false), |tab| {
                (
                    handle_ref.app.tabs().can_go_back(tab.id),
                    handle_ref.app.tabs().can_go_forward(tab.id),
                    handle_ref.app.tabs().is_tab_loading(tab.id),
                )
            });
        let payload = json!({
            "tab_count": tabs.len(),
            "active_tab": active_tab,
            "can_go_back": can_go_back,
            "can_go_forward": can_go_forward,
            "is_loading": is_loading,
            "tabs": tabs,
        });

        // SAFETY: `out_json` was verified non-null and writable.
        unsafe { write_json_string(serde_json::to_string(&payload), out_json) }
    })
}
