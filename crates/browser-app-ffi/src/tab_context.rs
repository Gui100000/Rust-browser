//! Per-tab Dual/Secondary Browser Context C-ABI entrypoints (`DualIsolated` default ON vs
//! `UnifiedShared` explicit opt-in, redacted inspection JSON, and selective Human -> Agent copy).

use std::ffi::c_char;
use std::ptr;

use browser_core::{SelectiveCopyItem, TabContextMode, TabId, TabManager, TrustLevel};

use crate::string_ffi::{read_c_str_utf8, write_json_string};
use crate::types::{
    BROWSER_APP_SELECTIVE_COPY_COOKIE, BROWSER_APP_SELECTIVE_COPY_OAUTH_HANDLE,
    BROWSER_APP_SELECTIVE_COPY_SETTING, BROWSER_APP_SELECTIVE_COPY_STORAGE,
    BROWSER_APP_TAB_CONTEXT_DUAL_ISOLATED, BrowserAppHandle, FfiStatus, decode_tab_context_mode,
    encode_tab_context_mode, run_ffi_boundary,
};

/// Queries the active tab's [`TabContextMode`] as an integer discriminant:
/// - [`BROWSER_APP_TAB_CONTEXT_DUAL_ISOLATED`](crate::BROWSER_APP_TAB_CONTEXT_DUAL_ISOLATED)
///   (`0`, default ON)
/// - [`BROWSER_APP_TAB_CONTEXT_UNIFIED_SHARED`](crate::BROWSER_APP_TAB_CONTEXT_UNIFIED_SHARED)
///   (`1`, explicit human opt-in)
///
/// On failure, writes `BROWSER_APP_TAB_CONTEXT_DUAL_ISOLATED` (`0`) into `out_mode` (when
/// non-null).
///
/// # Safety
///
/// - `handle` must be null or a valid shared pointer from
///   [`browser_app_create`](crate::browser_app_create).
/// - `out_mode` must be null or a valid, writable pointer to a `u32`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn browser_app_active_tab_context_mode(
    handle: *const BrowserAppHandle,
    out_mode: *mut u32,
) -> i32 {
    run_ffi_boundary(|| {
        if !out_mode.is_null() {
            // SAFETY: `out_mode` was verified non-null and writable per the safety contract.
            unsafe {
                *out_mode = BROWSER_APP_TAB_CONTEXT_DUAL_ISOLATED;
            }
        }
        if handle.is_null() || out_mode.is_null() {
            return FfiStatus::NullPointer;
        }

        // SAFETY: `handle` is non-null and valid for shared reads per the safety contract.
        let handle_ref = unsafe { &*handle };
        if handle_ref.app.tabs().active_tab().is_none() {
            return FfiStatus::TabNotFound;
        }
        match handle_ref.app.active_tab_context_mode() {
            Ok(mode) => {
                // SAFETY: `out_mode` was verified non-null and writable.
                unsafe {
                    *out_mode = encode_tab_context_mode(mode);
                }
                FfiStatus::Ok
            }
            Err(_) => FfiStatus::TabNotFound,
        }
    })
}

/// Serializes a redacted, metadata-only [`browser_app::TabContextInspection`] summary for the
/// currently active tab as a UTF-8 JSON C string safe for mobile UI display.
///
/// Never exposes raw secret values (`secret_exposed: false`) and always reflects the
/// un-bypassable terminal sandbox and HITL terminal promotion invariants.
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
pub unsafe extern "C" fn browser_app_tab_context_summary_json(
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
        if handle_ref.app.tabs().active_tab().is_none() {
            return FfiStatus::TabNotFound;
        }
        match handle_ref.app.inspect_active_tab_context() {
            Ok(inspection) => {
                // SAFETY: `out_json` was verified non-null and writable.
                unsafe { write_json_string(serde_json::to_string(&inspection), out_json) }
            }
            Err(_) => FfiStatus::TabNotFound,
        }
    })
}

/// Sets the [`TabContextMode`] for `tab_id` under [`TrustLevel::UserDirect`] provenance.
///
/// - `mode == BROWSER_APP_TAB_CONTEXT_DUAL_ISOLATED` (`0`): restores default isolated secondary
///   context for `tab_id` (clearing any prior `UnifiedShared` risk acknowledgment; `risk_ack_utf8`
///   may be null).
/// - `mode == BROWSER_APP_TAB_CONTEXT_UNIFIED_SHARED` (`1`): opts `tab_id` into `UnifiedShared`
///   at the human operator's explicit risk. Fails closed with [`FfiStatus::NullPointer`] if
///   `risk_ack_utf8` is null, [`FfiStatus::InvalidUtf8`] on invalid UTF-8, or
///   [`FfiStatus::InvalidArgument`] if `risk_ack_utf8` is empty, whitespace-only, contains
///   control characters, or exceeds policy length limits.
/// - Any other `mode` discriminant fails closed with [`FfiStatus::InvalidArgument`].
/// - Returns [`FfiStatus::TabNotFound`] if `tab_id` does not match an open tab.
///
/// # Safety
///
/// - `handle` must be null or a valid, exclusively borrowed pointer from
///   [`browser_app_create`](crate::browser_app_create).
/// - `risk_ack_utf8` must be null or a valid pointer to a NUL-terminated UTF-8 C string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn browser_app_set_tab_context_mode(
    handle: *mut BrowserAppHandle,
    tab_id: u64,
    mode: u32,
    risk_ack_utf8: *const c_char,
) -> i32 {
    run_ffi_boundary(|| {
        if handle.is_null() {
            return FfiStatus::NullPointer;
        }
        let target_mode = match decode_tab_context_mode(mode) {
            Ok(decoded) => decoded,
            Err(status) => return status,
        };

        let risk_ack = match target_mode {
            TabContextMode::DualIsolated => None,
            TabContextMode::UnifiedShared => {
                if risk_ack_utf8.is_null() {
                    return FfiStatus::NullPointer;
                }
                // SAFETY: `risk_ack_utf8` was verified non-null and points to a NUL-terminated C string.
                let text = match unsafe { read_c_str_utf8(risk_ack_utf8) } {
                    Ok(s) => s,
                    Err(status) => return status,
                };
                if text.trim().is_empty() {
                    return FfiStatus::InvalidArgument;
                }
                Some(text)
            }
        };

        // SAFETY: `handle` is non-null and exclusively accessible per the safety contract.
        let handle_ref = unsafe { &mut *handle };
        let target_id = TabId(tab_id);
        if handle_ref.app.tabs().get_tab(target_id).is_none() {
            return FfiStatus::TabNotFound;
        }

        match target_mode {
            TabContextMode::DualIsolated => {
                match handle_ref
                    .app
                    .restore_dual_isolated_tab_context(target_id, TrustLevel::UserDirect)
                {
                    Ok(()) => {
                        handle_ref.bump_accessibility_revision();
                        FfiStatus::Ok
                    }
                    Err(_) => FfiStatus::InternalError,
                }
            }
            TabContextMode::UnifiedShared => {
                let Some(ack) = risk_ack else {
                    return FfiStatus::NullPointer;
                };
                match handle_ref.app.opt_in_unified_shared_tab_context(
                    target_id,
                    TrustLevel::UserDirect,
                    ack,
                ) {
                    Ok(_) => {
                        handle_ref.bump_accessibility_revision();
                        FfiStatus::Ok
                    }
                    Err(_) => FfiStatus::InvalidArgument,
                }
            }
        }
    })
}

/// Selectively copies a single item from the human browser context into `tab_id`'s isolated agent
/// context under [`TrustLevel::UserDirect`] provenance and writes the redacted
/// [`browser_core::SelectiveCopyRecord`] JSON into `out_record_json`.
///
/// Field mapping by `item_kind`:
/// - [`BROWSER_APP_SELECTIVE_COPY_SETTING`](crate::BROWSER_APP_SELECTIVE_COPY_SETTING) (`0`):
///   `field1_utf8` = `key`, `field2_utf8` = `value`, `field3_utf8` = unused (may be null).
/// - [`BROWSER_APP_SELECTIVE_COPY_COOKIE`](crate::BROWSER_APP_SELECTIVE_COPY_COOKIE) (`1`):
///   `field1_utf8` = `domain`, `field2_utf8` = `name`, `field3_utf8` = `partition_id` (required).
/// - [`BROWSER_APP_SELECTIVE_COPY_OAUTH_HANDLE`](crate::BROWSER_APP_SELECTIVE_COPY_OAUTH_HANDLE)
///   (`2`): `field1_utf8` = `provider_id`, `field2_utf8` = `handle_id`, `field3_utf8` = optional
///   comma-separated `scopes` (may be null or empty).
/// - [`BROWSER_APP_SELECTIVE_COPY_STORAGE`](crate::BROWSER_APP_SELECTIVE_COPY_STORAGE) (`3`):
///   `field1_utf8` = `origin`, `field2_utf8` = `key`, `field3_utf8` = `value` (required).
///
/// On success, writes a heap-allocated redacted JSON C string pointer into `out_record_json` that
/// the caller must free with [`browser_app_string_free`](crate::browser_app_string_free).
///
/// # Safety
///
/// - `handle` must be null or a valid, exclusively borrowed pointer from
///   [`browser_app_create`](crate::browser_app_create).
/// - `field1_utf8`, `field2_utf8`, and `field3_utf8` must be null or valid pointers to
///   NUL-terminated UTF-8 C strings.
/// - `out_record_json` must be null or a valid, writable pointer to a `*mut c_char`.
#[allow(clippy::too_many_arguments)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn browser_app_selective_copy_to_agent(
    handle: *mut BrowserAppHandle,
    tab_id: u64,
    item_kind: u32,
    field1_utf8: *const c_char,
    field2_utf8: *const c_char,
    field3_utf8: *const c_char,
    out_record_json: *mut *mut c_char,
) -> i32 {
    run_ffi_boundary(|| {
        if out_record_json.is_null() {
            return FfiStatus::NullPointer;
        }
        // SAFETY: `out_record_json` was verified non-null and writable per the safety contract.
        unsafe {
            *out_record_json = ptr::null_mut();
        }
        if handle.is_null() || field1_utf8.is_null() || field2_utf8.is_null() {
            return FfiStatus::NullPointer;
        }

        // SAFETY: `field1_utf8` and `field2_utf8` were verified non-null and NUL-terminated.
        let field1 = match unsafe { read_c_str_utf8(field1_utf8) } {
            Ok(s) => s,
            Err(status) => return status,
        };
        // SAFETY: `field2_utf8` was verified non-null and NUL-terminated.
        let field2 = match unsafe { read_c_str_utf8(field2_utf8) } {
            Ok(s) => s,
            Err(status) => return status,
        };

        let item = match item_kind {
            BROWSER_APP_SELECTIVE_COPY_SETTING => SelectiveCopyItem::Setting {
                key: field1.to_owned(),
                value: field2.to_owned(),
            },
            BROWSER_APP_SELECTIVE_COPY_COOKIE => {
                if field3_utf8.is_null() {
                    return FfiStatus::NullPointer;
                }
                // SAFETY: `field3_utf8` was verified non-null and NUL-terminated.
                let partition_id = match unsafe { read_c_str_utf8(field3_utf8) } {
                    Ok(s) => s,
                    Err(status) => return status,
                };
                SelectiveCopyItem::CookiePartitionEntry {
                    domain: field1.to_owned(),
                    name: field2.to_owned(),
                    partition_id: partition_id.to_owned(),
                }
            }
            BROWSER_APP_SELECTIVE_COPY_OAUTH_HANDLE => {
                let scopes = if field3_utf8.is_null() {
                    Vec::new()
                } else {
                    // SAFETY: `field3_utf8` was verified non-null and NUL-terminated.
                    let raw_scopes = match unsafe { read_c_str_utf8(field3_utf8) } {
                        Ok(s) => s,
                        Err(status) => return status,
                    };
                    raw_scopes
                        .split(',')
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(str::to_owned)
                        .collect()
                };
                SelectiveCopyItem::OAuthHandleRef {
                    provider_id: field1.to_owned(),
                    handle_id: field2.to_owned(),
                    scopes,
                }
            }
            BROWSER_APP_SELECTIVE_COPY_STORAGE => {
                if field3_utf8.is_null() {
                    return FfiStatus::NullPointer;
                }
                // SAFETY: `field3_utf8` was verified non-null and NUL-terminated.
                let value = match unsafe { read_c_str_utf8(field3_utf8) } {
                    Ok(s) => s,
                    Err(status) => return status,
                };
                SelectiveCopyItem::StorageEntry {
                    origin: field1.to_owned(),
                    key: field2.to_owned(),
                    value: value.to_owned(),
                }
            }
            _ => return FfiStatus::InvalidArgument,
        };

        // SAFETY: `handle` is non-null and exclusively accessible per the safety contract.
        let handle_ref = unsafe { &mut *handle };
        let target_id = TabId(tab_id);
        if handle_ref.app.tabs().get_tab(target_id).is_none() {
            return FfiStatus::TabNotFound;
        }

        match handle_ref
            .app
            .selective_copy_to_agent(target_id, TrustLevel::UserDirect, item)
        {
            Ok(record) => {
                handle_ref.bump_accessibility_revision();
                // SAFETY: `out_record_json` was verified non-null and writable.
                unsafe { write_json_string(serde_json::to_string(&record), out_record_json) }
            }
            Err(_) => FfiStatus::InvalidArgument,
        }
    })
}
