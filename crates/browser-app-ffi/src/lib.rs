//! Panic-safe C-ABI FFI bridge for embedding [`BrowserApp`] in Desktop, Android, and iOS host shells.
//!
//! This crate exposes a minimal, stable C99 interface over an opaque [`BrowserAppHandle`] pointer.
//! Every `extern "C"` entrypoint:
//! - Validates all pointer arguments and integer enum discriminants before use.
//! - Catches Rust panics at the FFI boundary via [`std::panic::catch_unwind`] so panics never
//!   unwind across C, Swift, or Kotlin/JNI frames.
//! - Returns explicit [`i32`] status codes matching [`FfiStatus`].
//!
//! The matching C99 header is checked in at `crates/browser-app-ffi/include/browser_app_ffi.h`.
//!
//! # Example
//!
//! ```rust
//! use std::ffi::{CStr, CString};
//! use std::ptr;
//!
//! use browser_app_ffi::{
//!     browser_app_close_tab, browser_app_create, browser_app_destroy,
//!     browser_app_handle_viewport_resize, browser_app_hot_swap_mode, browser_app_open_tab,
//!     browser_app_status_summary_json, browser_app_string_free, BrowserAppHandle, FfiStatus,
//!     BROWSER_APP_HOST_IOS, BROWSER_APP_MODE_GUI, BROWSER_APP_MODE_HEADLESS,
//! };
//!
//! let mut handle: *mut BrowserAppHandle = ptr::null_mut();
//! let status = unsafe {
//!     browser_app_create(
//!         BROWSER_APP_HOST_IOS,
//!         BROWSER_APP_MODE_HEADLESS,
//!         390,
//!         844,
//!         3.0,
//!         &mut handle,
//!     )
//! };
//! assert_eq!(status, FfiStatus::Ok as i32);
//! assert!(!handle.is_null());
//!
//! let url = CString::new("https://www.rust-lang.org").expect("valid C string");
//! let mut tab_id: u64 = 0;
//! assert_eq!(
//!     unsafe { browser_app_open_tab(handle, url.as_ptr(), &mut tab_id) },
//!     FfiStatus::Ok as i32
//! );
//! assert!(tab_id > 0);
//!
//! assert_eq!(
//!     unsafe { browser_app_hot_swap_mode(handle, BROWSER_APP_MODE_GUI) },
//!     FfiStatus::Ok as i32
//! );
//! assert_eq!(
//!     unsafe { browser_app_handle_viewport_resize(handle, 820, 1180, 2.0, 24, 20, 0, 0) },
//!     FfiStatus::Ok as i32
//! );
//!
//! let mut json_ptr: *mut std::ffi::c_char = ptr::null_mut();
//! assert_eq!(
//!     unsafe { browser_app_status_summary_json(handle, &mut json_ptr) },
//!     FfiStatus::Ok as i32
//! );
//! let json_str = unsafe { CStr::from_ptr(json_ptr) }
//!     .to_str()
//!     .expect("valid UTF-8 JSON");
//! assert!(json_str.contains("\"host_target\":\"ios\""));
//! assert!(json_str.contains("\"execution_mode\":\"gui\""));
//! assert!(json_str.contains("\"layout_mode\":\"tablet_split_view\""));
//! assert_eq!(unsafe { browser_app_string_free(json_ptr) }, FfiStatus::Ok as i32);
//!
//! assert_eq!(unsafe { browser_app_close_tab(handle, tab_id) }, FfiStatus::Ok as i32);
//! assert_eq!(unsafe { browser_app_destroy(handle) }, FfiStatus::Ok as i32);
//! ```

#![warn(missing_docs)]
#![deny(rustdoc::broken_intra_doc_links)]

use std::ffi::{CStr, CString, c_char};
use std::panic::{self, AssertUnwindSafe};
use std::ptr;

use browser_app::{AppHostTarget, BrowserApp};
use browser_core::{BrowserConfig, CoreError, ExecutionMode, TabId, ViewportSize};
use browser_ui::SafeAreaInsets;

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
    app: BrowserApp,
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

fn map_core_error(err: &CoreError) -> FfiStatus {
    match err {
        CoreError::NavigationBlocked(_) => FfiStatus::NavigationBlocked,
        CoreError::TabNotFound(_) => FfiStatus::TabNotFound,
        _ => FfiStatus::InternalError,
    }
}

fn run_ffi_boundary<F>(f: F) -> i32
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
        let app = BrowserApp::new(target, config, viewport);
        let boxed = Box::new(BrowserAppHandle { app });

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

/// Updates the logical viewport dimensions, display scale factor, and mobile safe-area insets.
///
/// # Safety
///
/// `handle` must be either null (rejected with [`FfiStatus::NullPointer`]) or a valid,
/// exclusively borrowed pointer returned by [`browser_app_create`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn browser_app_handle_viewport_resize(
    handle: *mut BrowserAppHandle,
    width: u32,
    height: u32,
    scale_factor: f32,
    safe_top: u32,
    safe_bottom: u32,
    safe_left: u32,
    safe_right: u32,
) -> i32 {
    run_ffi_boundary(|| {
        if handle.is_null() {
            return FfiStatus::NullPointer;
        }
        let viewport = ViewportSize::new(width, height, scale_factor);
        let safe_area = SafeAreaInsets {
            top: safe_top,
            bottom: safe_bottom,
            left: safe_left,
            right: safe_right,
        };
        // SAFETY: `handle` is non-null and exclusively accessible per the safety contract.
        let handle_ref = unsafe { &mut *handle };
        handle_ref.app.handle_viewport_resize(viewport, safe_area);
        FfiStatus::Ok
    })
}

/// Opens a new tab after validating `url_utf8` against the active navigation/SSRF policy.
///
/// On success, writes the newly created tab ID into `out_tab_id` and returns [`FfiStatus::Ok`].
/// On failure, writes `0` into `out_tab_id` (when non-null) and returns an error code such as
/// [`FfiStatus::InvalidUtf8`] or [`FfiStatus::NavigationBlocked`].
///
/// # Safety
///
/// - `handle` must be null or a valid, exclusively borrowed pointer from [`browser_app_create`].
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
        let url = match unsafe { CStr::from_ptr(url_utf8) }.to_str() {
            Ok(url) => url,
            Err(_) => return FfiStatus::InvalidUtf8,
        };

        // SAFETY: `handle` is non-null and exclusively accessible per the safety contract.
        let handle_ref = unsafe { &mut *handle };
        match handle_ref.app.open_tab(url) {
            Ok(TabId(id)) => {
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

/// Closes an existing tab by its numeric `tab_id`.
///
/// Returns [`FfiStatus::TabNotFound`] if `tab_id` does not match an open tab.
///
/// # Safety
///
/// `handle` must be either null (rejected with [`FfiStatus::NullPointer`]) or a valid,
/// exclusively borrowed pointer returned by [`browser_app_create`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn browser_app_close_tab(handle: *mut BrowserAppHandle, tab_id: u64) -> i32 {
    run_ffi_boundary(|| {
        if handle.is_null() {
            return FfiStatus::NullPointer;
        }
        // SAFETY: `handle` is non-null and exclusively accessible per the safety contract.
        let handle_ref = unsafe { &mut *handle };
        match handle_ref.app.close_tab(TabId(tab_id)) {
            Ok(()) => FfiStatus::Ok,
            Err(ref err) => map_core_error(err),
        }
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
        let json = match serde_json::to_string(&summary) {
            Ok(json) => json,
            Err(_) => return FfiStatus::SerializationError,
        };
        let c_string = match CString::new(json) {
            Ok(c_string) => c_string,
            Err(_) => return FfiStatus::SerializationError,
        };

        // SAFETY: `out_json` is non-null and writable per the safety contract.
        unsafe {
            *out_json = c_string.into_raw();
        }
        FfiStatus::Ok
    })
}

/// Frees a UTF-8 C string previously returned by [`browser_app_status_summary_json`].
///
/// Returns [`FfiStatus::NullPointer`] if `ptr` is null.
///
/// # Safety
///
/// `ptr` must be either null or a pointer previously returned by
/// [`browser_app_status_summary_json`] that has not already been freed.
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

#[cfg(test)]
mod tests {
    use super::*;
    use browser_app::AppStatusSummary;
    use browser_ui::LayoutMode;

    #[test]
    fn lifecycle_all_host_targets_and_json_status_summary() {
        for (raw_host, expected_host) in [
            (BROWSER_APP_HOST_DESKTOP, AppHostTarget::Desktop),
            (BROWSER_APP_HOST_ANDROID, AppHostTarget::Android),
            (BROWSER_APP_HOST_IOS, AppHostTarget::Ios),
        ] {
            let mut handle: *mut BrowserAppHandle = ptr::null_mut();
            let status = unsafe {
                browser_app_create(
                    raw_host,
                    BROWSER_APP_MODE_HEADLESS,
                    1440,
                    900,
                    1.0,
                    &mut handle,
                )
            };
            assert_eq!(status, FfiStatus::Ok as i32);
            assert!(!handle.is_null());

            let mut json_ptr: *mut c_char = ptr::null_mut();
            assert_eq!(
                unsafe { browser_app_status_summary_json(handle, &mut json_ptr) },
                FfiStatus::Ok as i32
            );
            assert!(!json_ptr.is_null());

            let json = unsafe { CStr::from_ptr(json_ptr) }
                .to_str()
                .expect("status summary must be valid UTF-8");
            let parsed: AppStatusSummary =
                serde_json::from_str(json).expect("status summary must parse as AppStatusSummary");
            assert_eq!(parsed.host_target, expected_host);
            assert_eq!(parsed.execution_mode, ExecutionMode::Headless);
            assert_eq!(parsed.layout_mode, LayoutMode::DesktopMultiPane);
            assert_eq!(parsed.active_tab_count, 1);
            let expected_desktop_profiles = BrowserApp::new(
                expected_host,
                BrowserConfig::default(),
                ViewportSize::new(1440, 900, 1.0),
            )
            .status_summary()
            .desktop_profiles_enabled;
            assert_eq!(parsed.desktop_profiles_enabled, expected_desktop_profiles);

            assert_eq!(
                unsafe { browser_app_string_free(json_ptr) },
                FfiStatus::Ok as i32
            );
            assert_eq!(unsafe { browser_app_destroy(handle) }, FfiStatus::Ok as i32);
        }
    }

    #[test]
    fn null_pointer_and_invalid_argument_guards() {
        assert_eq!(
            unsafe {
                browser_app_create(
                    BROWSER_APP_HOST_DESKTOP,
                    BROWSER_APP_MODE_HEADLESS,
                    1280,
                    720,
                    1.0,
                    ptr::null_mut(),
                )
            },
            FfiStatus::NullPointer as i32
        );

        let mut handle: *mut BrowserAppHandle = ptr::null_mut();
        assert_eq!(
            unsafe {
                browser_app_create(99, BROWSER_APP_MODE_HEADLESS, 1280, 720, 1.0, &mut handle)
            },
            FfiStatus::InvalidArgument as i32
        );
        assert!(handle.is_null());

        assert_eq!(
            unsafe { browser_app_create(BROWSER_APP_HOST_ANDROID, 42, 390, 844, 3.0, &mut handle) },
            FfiStatus::InvalidArgument as i32
        );
        assert!(handle.is_null());

        assert_eq!(
            unsafe { browser_app_destroy(ptr::null_mut()) },
            FfiStatus::NullPointer as i32
        );
        assert_eq!(
            unsafe { browser_app_hot_swap_mode(ptr::null_mut(), BROWSER_APP_MODE_GUI) },
            FfiStatus::NullPointer as i32
        );
        assert_eq!(
            unsafe {
                browser_app_handle_viewport_resize(ptr::null_mut(), 390, 844, 3.0, 0, 0, 0, 0)
            },
            FfiStatus::NullPointer as i32
        );

        let mut tab_id = 777u64;
        let url = CString::new("https://www.rust-lang.org").expect("valid C string");
        assert_eq!(
            unsafe { browser_app_open_tab(ptr::null_mut(), url.as_ptr(), &mut tab_id) },
            FfiStatus::NullPointer as i32
        );
        assert_eq!(tab_id, 0);

        assert_eq!(
            unsafe { browser_app_close_tab(ptr::null_mut(), 1) },
            FfiStatus::NullPointer as i32
        );

        let mut json_ptr: *mut c_char = ptr::null_mut();
        assert_eq!(
            unsafe { browser_app_status_summary_json(ptr::null(), &mut json_ptr) },
            FfiStatus::NullPointer as i32
        );
        assert!(json_ptr.is_null());

        assert_eq!(
            unsafe { browser_app_status_summary_json(ptr::null(), ptr::null_mut()) },
            FfiStatus::NullPointer as i32
        );
        assert_eq!(
            unsafe { browser_app_string_free(ptr::null_mut()) },
            FfiStatus::NullPointer as i32
        );
    }

    #[test]
    fn hot_swap_viewport_resize_and_tab_operations() {
        let mut handle: *mut BrowserAppHandle = ptr::null_mut();
        assert_eq!(
            unsafe {
                browser_app_create(
                    BROWSER_APP_HOST_ANDROID,
                    BROWSER_APP_MODE_HEADLESS,
                    1440,
                    900,
                    1.0,
                    &mut handle,
                )
            },
            FfiStatus::Ok as i32
        );

        // Invalid mode rejected without mutating state.
        assert_eq!(
            unsafe { browser_app_hot_swap_mode(handle, 7) },
            FfiStatus::InvalidArgument as i32
        );

        // Open valid public HTTPS tab.
        let valid_url = CString::new("https://www.rust-lang.org").expect("valid C string");
        let mut tab_id = 0u64;
        assert_eq!(
            unsafe { browser_app_open_tab(handle, valid_url.as_ptr(), &mut tab_id) },
            FfiStatus::Ok as i32
        );
        assert!(tab_id > 0);

        // Invalid UTF-8 URL rejected cleanly.
        let bad_utf8: [u8; 3] = [0xFF, 0xFE, 0x00];
        let mut bad_tab_id = 99u64;
        assert_eq!(
            unsafe {
                browser_app_open_tab(handle, bad_utf8.as_ptr().cast::<c_char>(), &mut bad_tab_id)
            },
            FfiStatus::InvalidUtf8 as i32
        );
        assert_eq!(bad_tab_id, 0);

        // SSRF / dangerous URL rejected by NavigationPolicy.
        let ssrf_url =
            CString::new("http://169.254.169.254/latest/meta-data/").expect("valid C string");
        assert_eq!(
            unsafe { browser_app_open_tab(handle, ssrf_url.as_ptr(), &mut bad_tab_id) },
            FfiStatus::NavigationBlocked as i32
        );
        assert_eq!(bad_tab_id, 0);

        // Hot-swap to GUI and resize to compact phone viewport.
        assert_eq!(
            unsafe { browser_app_hot_swap_mode(handle, BROWSER_APP_MODE_GUI) },
            FfiStatus::Ok as i32
        );
        assert_eq!(
            unsafe { browser_app_handle_viewport_resize(handle, 390, 844, 3.0, 47, 34, 0, 0) },
            FfiStatus::Ok as i32
        );

        let mut json_ptr: *mut c_char = ptr::null_mut();
        assert_eq!(
            unsafe { browser_app_status_summary_json(handle, &mut json_ptr) },
            FfiStatus::Ok as i32
        );
        let parsed: AppStatusSummary = serde_json::from_str(
            unsafe { CStr::from_ptr(json_ptr) }
                .to_str()
                .expect("valid UTF-8"),
        )
        .expect("valid JSON");
        assert_eq!(parsed.host_target, AppHostTarget::Android);
        assert_eq!(parsed.execution_mode, ExecutionMode::Gui);
        assert_eq!(parsed.layout_mode, LayoutMode::PhoneCompactSinglePane);
        assert_eq!(parsed.active_tab_count, 2);
        assert_eq!(parsed.handoff_badge, "Human Mode");
        assert_eq!(
            unsafe { browser_app_string_free(json_ptr) },
            FfiStatus::Ok as i32
        );

        // Close opened tab, then verify closing a missing tab returns TabNotFound.
        assert_eq!(
            unsafe { browser_app_close_tab(handle, tab_id) },
            FfiStatus::Ok as i32
        );
        assert_eq!(
            unsafe { browser_app_close_tab(handle, 999_999) },
            FfiStatus::TabNotFound as i32
        );

        assert_eq!(unsafe { browser_app_destroy(handle) }, FfiStatus::Ok as i32);
    }

    #[test]
    fn panic_containment_returns_panic_status_code() {
        let code = run_ffi_boundary(|| -> FfiStatus {
            panic!("simulated internal panic across FFI boundary");
        });
        assert_eq!(code, FfiStatus::Panic as i32);
    }
}
