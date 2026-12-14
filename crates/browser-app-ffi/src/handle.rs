//! Opaque handle lifecycle, status codes, shared FFI boundary helpers, and string memory management.

use std::collections::BTreeMap;
use std::ffi::{CString, c_char};
use std::panic::{self, AssertUnwindSafe};
use std::ptr;

use browser_app::{AppHostTarget, BrowserApp};
use browser_core::{
    BrowserConfig, CoreError, ExecutionMode, PreAuthorizationStore, TabId, TabManager, TabSummary,
    ViewportSize,
};

use crate::viewport::{BROWSER_APP_ORIENTATION_LANDSCAPE, BROWSER_APP_ORIENTATION_PORTRAIT};

/// Host target constant for [`AppHostTarget::Desktop`].
pub const BROWSER_APP_HOST_DESKTOP: u32 = 0;
/// Host target constant for [`AppHostTarget::Android`].
pub const BROWSER_APP_HOST_ANDROID: u32 = 1;
/// Host target constant for [`AppHostTarget::Ios`].
pub const BROWSER_APP_HOST_IOS: u32 = 2;

/// Execution mode constant for [`ExecutionMode::Headless`].
pub const BROWSER_APP_MODE_HEADLESS: u32 = 0;
/// Execution mode constant for [`ExecutionMode::Gui`].
pub const BROWSER_APP_MODE_GUI: u32 = 1;

/// Explicit integer status codes returned by all `browser_app_*` C-ABI functions.
#[repr(i32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FfiStatus {
    /// Operation completed successfully.
    Ok = 0,
    /// A required pointer argument was null.
    NullPointer = 1,
    /// An integer enum discriminant or scalar parameter was out of range.
    InvalidArgument = 2,
    /// A C string argument was not valid UTF-8.
    InvalidUtf8 = 3,
    /// Navigation or tab creation was rejected by [`browser_core::NavigationPolicy`].
    NavigationBlocked = 4,
    /// The requested tab ID does not exist in the active session.
    TabNotFound = 5,
    /// Serializing a JSON payload or constructing a NUL-terminated C string failed.
    SerializationError = 6,
    /// A core domain operation returned another error.
    InternalError = 7,
    /// A Rust panic was caught at the FFI boundary.
    Panic = 255,
}

/// Opaque handle owning a heap-allocated [`BrowserApp`] instance across the C-ABI boundary.
///
/// Native host shells must treat this type as opaque and manage its lifetime exclusively
/// through [`browser_app_create`] and [`browser_app_destroy`].
pub struct BrowserAppHandle {
    pub(crate) app: BrowserApp,
    pub(crate) tab_url_overrides: BTreeMap<TabId, String>,
    pub(crate) orientation: u32,
    pub(crate) preauth_store: PreAuthorizationStore,
}

impl BrowserAppHandle {
    pub(crate) fn effective_tabs(&self) -> Vec<TabSummary> {
        self.app
            .tabs()
            .list_tabs()
            .into_iter()
            .map(|mut tab| {
                if let Some(override_url) = self.tab_url_overrides.get(&tab.id) {
                    if tab.title == tab.url {
                        tab.title = override_url.clone();
                    }
                    tab.url = override_url.clone();
                }
                tab
            })
            .collect()
    }

    pub(crate) fn sync_ui_tabs_with_overrides(&mut self) {
        let tabs = self.effective_tabs();
        self.app.ui_mut().sync_tabs(&tabs);
    }
}

fn decode_host_target(raw: u32) -> Result<AppHostTarget, FfiStatus> {
    match raw {
        BROWSER_APP_HOST_DESKTOP => Ok(AppHostTarget::Desktop),
        BROWSER_APP_HOST_ANDROID => Ok(AppHostTarget::Android),
        BROWSER_APP_HOST_IOS => Ok(AppHostTarget::Ios),
        _ => Err(FfiStatus::InvalidArgument),
    }
}

fn decode_execution_mode(raw: u32) -> Result<ExecutionMode, FfiStatus> {
    match raw {
        BROWSER_APP_MODE_HEADLESS => Ok(ExecutionMode::Headless),
        BROWSER_APP_MODE_GUI => Ok(ExecutionMode::Gui),
        _ => Err(FfiStatus::InvalidArgument),
    }
}

pub(crate) fn map_core_error(err: &CoreError) -> FfiStatus {
    match err {
        CoreError::NavigationBlocked(_) => FfiStatus::NavigationBlocked,
        CoreError::TabNotFound(_) => FfiStatus::TabNotFound,
        CoreError::ConfigError(_) => FfiStatus::InvalidArgument,
        _ => FfiStatus::InternalError,
    }
}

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

pub(crate) fn run_ffi_boundary<F>(f: F) -> i32
where
    F: FnOnce() -> FfiStatus,
{
    match panic::catch_unwind(AssertUnwindSafe(f)) {
        Ok(status) => status as i32,
        Err(_) => FfiStatus::Panic as i32,
    }
}

/// Creates a new [`BrowserAppHandle`] for the requested host target, execution mode, and viewport.
///
/// On success, writes a non-null handle pointer into `out_handle` and returns
/// [`FfiStatus::Ok`] (`0`). The caller owns the returned handle and must release it with
/// [`browser_app_destroy`]. On failure, writes `NULL` into `out_handle` (when non-null) and
/// returns a non-zero [`FfiStatus`] code.
///
/// # Safety
///
/// `out_handle` must be either null (rejected with [`FfiStatus::NullPointer`]) or a valid,
/// properly aligned writable pointer to a `*mut BrowserAppHandle`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn browser_app_create(
    host_target: u32,
    execution_mode: u32,
    viewport_width: u32,
    viewport_height: u32,
    scale_factor: f32,
    out_handle: *mut *mut BrowserAppHandle,
) -> i32 {
    run_ffi_boundary(|| {
        if out_handle.is_null() {
            return FfiStatus::NullPointer;
        }
        // SAFETY: `out_handle` was verified non-null and the caller guarantees it is writable.
        unsafe {
            *out_handle = ptr::null_mut();
        }

        let target = match decode_host_target(host_target) {
            Ok(target) => target,
            Err(status) => return status,
        };
        let mode = match decode_execution_mode(execution_mode) {
            Ok(mode) => mode,
            Err(status) => return status,
        };

        let config = BrowserConfig {
            execution_mode: mode,
            ..BrowserConfig::default()
        };
        let viewport = ViewportSize::new(viewport_width, viewport_height, scale_factor);
        let orientation = if viewport.width >= viewport.height {
            BROWSER_APP_ORIENTATION_LANDSCAPE
        } else {
            BROWSER_APP_ORIENTATION_PORTRAIT
        };
        let app = BrowserApp::new(target, config, viewport);
        let boxed = Box::new(BrowserAppHandle {
            app,
            tab_url_overrides: BTreeMap::new(),
            orientation,
            preauth_store: PreAuthorizationStore::new(),
        });

        // SAFETY: `out_handle` is non-null and writable per the safety contract.
        unsafe {
            *out_handle = Box::into_raw(boxed);
        }
        FfiStatus::Ok
    })
}

/// Destroys a [`BrowserAppHandle`] previously allocated by [`browser_app_create`].
///
/// Returns [`FfiStatus::NullPointer`] if `handle` is null.
///
/// # Safety
///
/// `handle` must be either null or a valid pointer previously returned by [`browser_app_create`]
/// that has not already been destroyed. The pointer must not be used after this call returns.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn browser_app_destroy(handle: *mut BrowserAppHandle) -> i32 {
    run_ffi_boundary(|| {
        if handle.is_null() {
            return FfiStatus::NullPointer;
        }
        // SAFETY: `handle` is non-null and uniquely owned by the caller per the safety contract.
        let boxed = unsafe { Box::from_raw(handle) };
        drop(boxed);
        FfiStatus::Ok
    })
}

/// Hot-swaps the execution mode (`Headless` or `Gui`) of a running [`BrowserAppHandle`]
/// without losing open tabs or session state.
///
/// # Safety
///
/// `handle` must be either null (rejected with [`FfiStatus::NullPointer`]) or a valid,
/// exclusively borrowed pointer returned by [`browser_app_create`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn browser_app_hot_swap_mode(
    handle: *mut BrowserAppHandle,
    execution_mode: u32,
) -> i32 {
    run_ffi_boundary(|| {
        if handle.is_null() {
            return FfiStatus::NullPointer;
        }
        let mode = match decode_execution_mode(execution_mode) {
            Ok(mode) => mode,
            Err(status) => return status,
        };
        // SAFETY: `handle` is non-null and exclusively accessible per the safety contract.
        let handle_ref = unsafe { &mut *handle };
        handle_ref.app.hot_swap_mode(mode);
        FfiStatus::Ok
    })
}

/// Serializes the current [`browser_app::AppStatusSummary`] snapshot as a NUL-terminated UTF-8 JSON string.
///
/// On success, writes a heap-allocated C string pointer into `out_json` and returns
/// [`FfiStatus::Ok`]. The caller must free the string with [`browser_app_string_free`].
/// On failure, writes `NULL` into `out_json` (when non-null).
///
/// # Safety
///
/// - `handle` must be null or a valid shared pointer from [`browser_app_create`].
/// - `out_json` must be null or a valid, writable pointer to a `*mut c_char`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn browser_app_status_summary_json(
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
        let summary = handle_ref.app.status_summary();
        // SAFETY: `out_json` was verified non-null and writable.
        unsafe { write_json_string(serde_json::to_string(&summary), out_json) }
    })
}

/// Frees a heap-allocated UTF-8 JSON C string previously returned by any `browser_app_*` FFI
/// function (such as [`browser_app_status_summary_json`], [`browser_app_active_tab_json`](crate::browser_app_active_tab_json),
/// [`browser_app_update_viewport_geometry_json`](crate::browser_app_update_viewport_geometry_json), [`browser_app_dispatch_touch_tap`](crate::browser_app_dispatch_touch_tap),
/// [`browser_app_dispatch_touch_swipe`](crate::browser_app_dispatch_touch_swipe), [`browser_app_dispatch_pointer_click`](crate::browser_app_dispatch_pointer_click),
/// [`browser_app_dismiss_overlay`](crate::browser_app_dismiss_overlay), [`browser_app_handoff_state_json`](crate::browser_app_handoff_state_json),
/// [`browser_app_submit_preauth_decision`](crate::browser_app_submit_preauth_decision), or [`browser_app_accessibility_snapshot_json`](crate::browser_app_accessibility_snapshot_json)).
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
