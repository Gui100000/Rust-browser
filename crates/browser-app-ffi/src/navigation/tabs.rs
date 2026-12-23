//! Tab lifecycle and direct tab navigation C-ABI entrypoints.

use std::ffi::c_char;

use browser_app::{AgentError, build_navigation_error_html};
use browser_core::{CoreError, TabId, TabManager};

use crate::string_ffi::read_c_str_utf8;
use crate::types::{BrowserAppHandle, FfiStatus, map_core_error, run_ffi_boundary};

fn is_policy_block_agent_error(err: &AgentError) -> bool {
    match err {
        AgentError::NavigationBlocked(_)
        | AgentError::TaintDenied(_)
        | AgentError::HookBlocked(_)
        | AgentError::RightsOptOutBlocked { .. }
        | AgentError::Core(CoreError::NavigationBlocked(_)) => true,
        AgentError::Engine(engine_err) => engine_err.is_policy_block(),
        _ => false,
    }
}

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
        match handle_ref.app.open_tab_without_engine_sync(url) {
            Ok(tab_id @ TabId(id)) => {
                match handle_ref
                    .app
                    .orchestrator_mut()
                    .navigate_human(url, Some(tab_id))
                {
                    Ok(final_url) => {
                        if !final_url.is_empty()
                            && final_url != url
                            && let Err(ref err) =
                                handle_ref.app.update_tab_url_and_sync(tab_id, &final_url)
                        {
                            let _ = handle_ref.app.close_tab(tab_id);
                            handle_ref.app.sync_viewport_accessibility();
                            handle_ref.bump_accessibility_revision();
                            return map_core_error(err);
                        }
                    }
                    Err(err) => {
                        if is_policy_block_agent_error(&err) {
                            let _ = handle_ref.app.close_tab(tab_id);
                            handle_ref.app.sync_viewport_accessibility();
                            handle_ref.bump_accessibility_revision();
                            return FfiStatus::NavigationBlocked;
                        }
                        let err_msg = err.to_string();
                        let fallback_html = build_navigation_error_html(url, &err_msg);
                        handle_ref
                            .app
                            .web_engine_mut()
                            .load_html("about:error", &fallback_html);
                    }
                }
                handle_ref.app.sync_viewport_accessibility();
                handle_ref.bump_accessibility_revision();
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

        let is_active_tab = handle_ref
            .app
            .tabs()
            .active_tab()
            .is_some_and(|tab| tab.id == target_id);
        if !is_active_tab {
            return match handle_ref
                .app
                .navigate_tab(target_id, validated.into_inner())
            {
                Ok(_) => {
                    handle_ref.bump_accessibility_revision();
                    FfiStatus::Ok
                }
                Err(ref err) => map_core_error(err),
            };
        }

        let committed_url = match handle_ref
            .app
            .orchestrator_mut()
            .navigate_human(validated.as_str(), Some(target_id))
        {
            Ok(final_url) => {
                if final_url.is_empty() {
                    validated.into_inner()
                } else {
                    final_url
                }
            }
            Err(err) => {
                if is_policy_block_agent_error(&err) {
                    return FfiStatus::NavigationBlocked;
                }
                let err_msg = err.to_string();
                let error_html = build_navigation_error_html(validated.as_str(), &err_msg);
                handle_ref
                    .app
                    .web_engine_mut()
                    .load_html("about:error", &error_html);
                validated.into_inner()
            }
        };

        if let Err(ref err) = handle_ref.app.navigate_tab(target_id, committed_url) {
            return map_core_error(err);
        }
        handle_ref.app.sync_viewport_accessibility();
        handle_ref.bump_accessibility_revision();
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
        let target_id = TabId(tab_id);
        match handle_ref.app.activate_tab_with_engine_result(target_id) {
            Ok(engine_result) => {
                if let Err(err) = engine_result {
                    if err.is_policy_block() {
                        return FfiStatus::NavigationBlocked;
                    }
                    if let Some(url) = handle_ref
                        .app
                        .tabs()
                        .get_tab(target_id)
                        .map(|tab| tab.url.clone())
                    {
                        let err_msg = err.to_string();
                        let error_html = build_navigation_error_html(&url, &err_msg);
                        handle_ref
                            .app
                            .web_engine_mut()
                            .load_html("about:error", &error_html);
                    }
                }
                handle_ref.app.sync_viewport_accessibility();
                handle_ref.bump_accessibility_revision();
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
                handle_ref.app.sync_viewport_accessibility();
                handle_ref.bump_accessibility_revision();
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
