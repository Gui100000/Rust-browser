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

use std::collections::BTreeMap;
use std::ffi::{CStr, CString, c_char};
use std::panic::{self, AssertUnwindSafe};
use std::ptr;

use browser_app::{AppHostTarget, BrowserApp};
use browser_core::{
    ActionRiskLevel, BrowserConfig, ControlMode, CoreError, ExecutionMode, GrantDuration,
    HandoffResolution, HandoffState, PreAuthorizationScope, PreAuthorizationStore, TabId,
    TabManager, TabSummary, TrustLevel, ViewportSize,
};
use browser_ui::{
    InputEvent, InputOutcome, PointerButton, SafeAreaInsets, SwipeDirection, UiCommand, UiShell,
};
use serde_json::json;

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

/// Viewport orientation constant for Portrait (`height >= width`).
pub const BROWSER_APP_ORIENTATION_PORTRAIT: u32 = 0;
/// Viewport orientation constant for Landscape (`width >= height`).
pub const BROWSER_APP_ORIENTATION_LANDSCAPE: u32 = 1;

/// Touch swipe direction constant for [`SwipeDirection::Left`].
pub const BROWSER_APP_SWIPE_LEFT: u32 = 0;
/// Touch swipe direction constant for [`SwipeDirection::Right`].
pub const BROWSER_APP_SWIPE_RIGHT: u32 = 1;
/// Touch swipe direction constant for [`SwipeDirection::Up`].
pub const BROWSER_APP_SWIPE_UP: u32 = 2;
/// Touch swipe direction constant for [`SwipeDirection::Down`].
pub const BROWSER_APP_SWIPE_DOWN: u32 = 3;

/// Pointer button constant for [`PointerButton::Primary`].
pub const BROWSER_APP_POINTER_PRIMARY: u32 = 0;
/// Pointer button constant for [`PointerButton::Secondary`].
pub const BROWSER_APP_POINTER_SECONDARY: u32 = 1;
/// Pointer button constant for [`PointerButton::Middle`].
pub const BROWSER_APP_POINTER_MIDDLE: u32 = 2;

/// Handoff mode constant for active Human control ([`ControlMode::HumanGui`]).
pub const BROWSER_APP_HANDOFF_HUMAN: u32 = 0;
/// Handoff mode constant for active AI Agent control ([`ControlMode::AutonomousAgent`] or
/// [`ControlMode::HeadlessGrounding`]).
pub const BROWSER_APP_HANDOFF_AI_AGENT: u32 = 1;
/// Handoff mode constant for active Collaborative control ([`ControlMode::Collaborative`]).
pub const BROWSER_APP_HANDOFF_COLLABORATIVE: u32 = 2;
/// Handoff mode constant for Zero-Token Sleep ([`HandoffState::WaitingForHuman`]).
pub const BROWSER_APP_HANDOFF_WAITING_FOR_HUMAN: u32 = 3;

/// Pre-authorization decision constant for denying an action (`Deny`).
pub const BROWSER_APP_PREAUTH_DENY: u32 = 0;
/// Pre-authorization decision constant for [`GrantDuration::AllowOnce`].
pub const BROWSER_APP_PREAUTH_ALLOW_ONCE: u32 = 1;
/// Pre-authorization decision constant for [`GrantDuration::AllowTimes`].
pub const BROWSER_APP_PREAUTH_ALLOW_TIMES: u32 = 2;
/// Pre-authorization decision constant for [`GrantDuration::AllowForSession`].
pub const BROWSER_APP_PREAUTH_ALLOW_FOR_SESSION: u32 = 3;
/// Pre-authorization decision constant for [`GrantDuration::AllowPermanently`].
pub const BROWSER_APP_PREAUTH_ALLOW_PERMANENTLY: u32 = 4;

/// Maximum risk tier constant for [`ActionRiskLevel::Low`].
pub const BROWSER_APP_RISK_LOW: u32 = 0;
/// Maximum risk tier constant for [`ActionRiskLevel::Medium`].
pub const BROWSER_APP_RISK_MEDIUM: u32 = 1;
/// Maximum risk tier constant for [`ActionRiskLevel::High`].
pub const BROWSER_APP_RISK_HIGH: u32 = 2;
/// Maximum risk tier constant for [`ActionRiskLevel::Critical`].
pub const BROWSER_APP_RISK_CRITICAL: u32 = 3;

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
    tab_url_overrides: BTreeMap<TabId, String>,
    orientation: u32,
    preauth_store: PreAuthorizationStore,
}

impl BrowserAppHandle {
    fn effective_tabs(&self) -> Vec<TabSummary> {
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

    fn sync_ui_tabs_with_overrides(&mut self) {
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

fn decode_orientation(raw: u32) -> Result<&'static str, FfiStatus> {
    match raw {
        BROWSER_APP_ORIENTATION_PORTRAIT => Ok("portrait"),
        BROWSER_APP_ORIENTATION_LANDSCAPE => Ok("landscape"),
        _ => Err(FfiStatus::InvalidArgument),
    }
}

fn decode_swipe_direction(raw: u32) -> Result<SwipeDirection, FfiStatus> {
    match raw {
        BROWSER_APP_SWIPE_LEFT => Ok(SwipeDirection::Left),
        BROWSER_APP_SWIPE_RIGHT => Ok(SwipeDirection::Right),
        BROWSER_APP_SWIPE_UP => Ok(SwipeDirection::Up),
        BROWSER_APP_SWIPE_DOWN => Ok(SwipeDirection::Down),
        _ => Err(FfiStatus::InvalidArgument),
    }
}

fn decode_pointer_button(raw: u32) -> Result<PointerButton, FfiStatus> {
    match raw {
        BROWSER_APP_POINTER_PRIMARY => Ok(PointerButton::Primary),
        BROWSER_APP_POINTER_SECONDARY => Ok(PointerButton::Secondary),
        BROWSER_APP_POINTER_MIDDLE => Ok(PointerButton::Middle),
        _ => Err(FfiStatus::InvalidArgument),
    }
}

fn decode_risk_level(raw: u32) -> Result<ActionRiskLevel, FfiStatus> {
    match raw {
        BROWSER_APP_RISK_LOW => Ok(ActionRiskLevel::Low),
        BROWSER_APP_RISK_MEDIUM => Ok(ActionRiskLevel::Medium),
        BROWSER_APP_RISK_HIGH => Ok(ActionRiskLevel::High),
        BROWSER_APP_RISK_CRITICAL => Ok(ActionRiskLevel::Critical),
        _ => Err(FfiStatus::InvalidArgument),
    }
}

fn encode_handoff_mode(state: HandoffState) -> (u32, &'static str) {
    match state {
        HandoffState::Active {
            mode: ControlMode::HumanGui,
        } => (BROWSER_APP_HANDOFF_HUMAN, "human"),
        HandoffState::Active {
            mode: ControlMode::AutonomousAgent | ControlMode::HeadlessGrounding,
        } => (BROWSER_APP_HANDOFF_AI_AGENT, "ai_agent"),
        HandoffState::Active {
            mode: ControlMode::Collaborative,
        } => (BROWSER_APP_HANDOFF_COLLABORATIVE, "collaborative"),
        HandoffState::WaitingForHuman { .. } => {
            (BROWSER_APP_HANDOFF_WAITING_FOR_HUMAN, "waiting_for_human")
        }
    }
}

fn map_core_error(err: &CoreError) -> FfiStatus {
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
unsafe fn write_json_string(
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

fn validate_viewport_point(handle_ref: &BrowserAppHandle, x: f32, y: f32) -> Result<(), FfiStatus> {
    if !x.is_finite() || !y.is_finite() || x < 0.0 || y < 0.0 {
        return Err(FfiStatus::InvalidArgument);
    }
    let vp = handle_ref.app.layout().viewport;
    if f64::from(x) > f64::from(vp.width) || f64::from(y) > f64::from(vp.height) {
        return Err(FfiStatus::InvalidArgument);
    }
    Ok(())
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
        handle_ref.orientation = if viewport.width >= viewport.height {
            BROWSER_APP_ORIENTATION_LANDSCAPE
        } else {
            BROWSER_APP_ORIENTATION_PORTRAIT
        };
        handle_ref.app.handle_viewport_resize(viewport, safe_area);
        FfiStatus::Ok
    })
}

/// Updates logical viewport dimensions, device pixel ratio, safe-area insets
/// (`top`, `right`, `bottom`, `left`), and orientation ([`BROWSER_APP_ORIENTATION_PORTRAIT`] or
/// [`BROWSER_APP_ORIENTATION_LANDSCAPE`]), returning the computed responsive layout geometry JSON.
///
/// Rejects zero dimensions, non-finite or non-positive `device_pixel_ratio`, and unknown
/// `orientation` discriminants with [`FfiStatus::InvalidArgument`].
///
/// On success, writes a heap-allocated UTF-8 JSON C string into `out_layout_json` that the caller
/// must free with [`browser_app_string_free`].
///
/// # Safety
///
/// - `handle` must be null or a valid, exclusively borrowed pointer from [`browser_app_create`].
/// - `out_layout_json` must be null or a valid, writable pointer to a `*mut c_char`.
#[allow(clippy::too_many_arguments)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn browser_app_update_viewport_geometry_json(
    handle: *mut BrowserAppHandle,
    width: u32,
    height: u32,
    device_pixel_ratio: f32,
    safe_top: u32,
    safe_right: u32,
    safe_bottom: u32,
    safe_left: u32,
    orientation: u32,
    out_layout_json: *mut *mut c_char,
) -> i32 {
    run_ffi_boundary(|| {
        if out_layout_json.is_null() {
            return FfiStatus::NullPointer;
        }
        // SAFETY: `out_layout_json` was verified non-null and writable per the safety contract.
        unsafe {
            *out_layout_json = ptr::null_mut();
        }
        if handle.is_null() {
            return FfiStatus::NullPointer;
        }
        if width == 0 || height == 0 || !device_pixel_ratio.is_finite() || device_pixel_ratio <= 0.0
        {
            return FfiStatus::InvalidArgument;
        }
        let orientation_name = match decode_orientation(orientation) {
            Ok(name) => name,
            Err(status) => return status,
        };

        let (effective_width, effective_height) = match orientation {
            BROWSER_APP_ORIENTATION_LANDSCAPE if width < height => (height, width),
            BROWSER_APP_ORIENTATION_PORTRAIT if width > height => (height, width),
            _ => (width, height),
        };

        let viewport = ViewportSize::new(effective_width, effective_height, device_pixel_ratio);
        let safe_area = SafeAreaInsets {
            top: safe_top,
            bottom: safe_bottom,
            left: safe_left,
            right: safe_right,
        };

        // SAFETY: `handle` is non-null and exclusively accessible per the safety contract.
        let handle_ref = unsafe { &mut *handle };
        handle_ref.orientation = orientation;
        handle_ref.app.handle_viewport_resize(viewport, safe_area);

        let layout = handle_ref.app.layout();
        let payload = json!({
            "orientation": orientation_name,
            "layout": layout,
            "tab_drawer_open": handle_ref.app.ui().is_tab_drawer_open(),
            "sidebar_visible": layout.show_tab_sidebar,
            "touch_target_min_px": layout.min_touch_target_px,
            "touch_target_physical_px": layout.scale_metrics.min_touch_target_physical_px,
            "breakpoints": {
                "phone_max_width_px": 599u32,
                "tablet_min_width_px": 600u32,
                "tablet_max_width_px": 1023u32,
                "desktop_min_width_px": 1024u32,
            }
        });

        // SAFETY: `out_layout_json` was verified non-null and writable.
        unsafe { write_json_string(serde_json::to_string(&payload), out_layout_json) }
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
/// - `handle` must be null or a valid, exclusively borrowed pointer from [`browser_app_create`].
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
        let url = match unsafe { CStr::from_ptr(url_utf8) }.to_str() {
            Ok(url) => url,
            Err(_) => return FfiStatus::InvalidUtf8,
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
/// exclusively borrowed pointer returned by [`browser_app_create`].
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
            Ok(()) => {
                handle_ref.tab_url_overrides.remove(&TabId(tab_id));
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
/// - `handle` must be null or a valid shared pointer from [`browser_app_create`].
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
/// with [`browser_app_string_free`].
///
/// # Safety
///
/// - `handle` must be null or a valid shared pointer from [`browser_app_create`].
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

/// Dispatches a touch tap gesture at logical viewport coordinates `(x, y)` with strict finiteness
/// and viewport-bounds validation.
///
/// Rejects `NaN`, infinite, negative, or out-of-viewport coordinates with
/// [`FfiStatus::InvalidArgument`]. On success, writes a heap-allocated JSON outcome C string into
/// `out_outcome_json` that the caller must free with [`browser_app_string_free`].
///
/// # Safety
///
/// - `handle` must be null or a valid, exclusively borrowed pointer from [`browser_app_create`].
/// - `out_outcome_json` must be null or a valid, writable pointer to a `*mut c_char`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn browser_app_dispatch_touch_tap(
    handle: *mut BrowserAppHandle,
    x: f32,
    y: f32,
    finger_id: u32,
    out_outcome_json: *mut *mut c_char,
) -> i32 {
    run_ffi_boundary(|| {
        if out_outcome_json.is_null() {
            return FfiStatus::NullPointer;
        }
        // SAFETY: `out_outcome_json` was verified non-null and writable per the safety contract.
        unsafe {
            *out_outcome_json = ptr::null_mut();
        }
        if handle.is_null() {
            return FfiStatus::NullPointer;
        }

        // SAFETY: `handle` is non-null and exclusively accessible per the safety contract.
        let handle_ref = unsafe { &mut *handle };
        if let Err(status) = validate_viewport_point(handle_ref, x, y) {
            return status;
        }

        let outcome = handle_ref
            .app
            .handle_input_command(InputEvent::TouchTap { x, y, finger_id });
        handle_ref.sync_ui_tabs_with_overrides();

        let payload = json!({
            "consumed": !matches!(outcome, InputOutcome::Unhandled),
            "outcome": outcome,
            "tab_drawer_open": handle_ref.app.ui().is_tab_drawer_open(),
            "emergency_stop_triggered": handle_ref.app.ui().emergency_stop_triggered(),
        });

        // SAFETY: `out_outcome_json` was verified non-null and writable.
        unsafe { write_json_string(serde_json::to_string(&payload), out_outcome_json) }
    })
}

/// Dispatches a directional touch swipe/scroll gesture with strict discriminant and finiteness
/// validation.
///
/// Rejects unknown `direction` discriminants as well as `NaN`, infinite, or negative
/// `distance_px` with [`FfiStatus::InvalidArgument`]. On success, writes a heap-allocated JSON
/// outcome C string into `out_outcome_json` that the caller must free with
/// [`browser_app_string_free`].
///
/// # Safety
///
/// - `handle` must be null or a valid, exclusively borrowed pointer from [`browser_app_create`].
/// - `out_outcome_json` must be null or a valid, writable pointer to a `*mut c_char`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn browser_app_dispatch_touch_swipe(
    handle: *mut BrowserAppHandle,
    direction: u32,
    distance_px: f32,
    out_outcome_json: *mut *mut c_char,
) -> i32 {
    run_ffi_boundary(|| {
        if out_outcome_json.is_null() {
            return FfiStatus::NullPointer;
        }
        // SAFETY: `out_outcome_json` was verified non-null and writable per the safety contract.
        unsafe {
            *out_outcome_json = ptr::null_mut();
        }
        if handle.is_null() {
            return FfiStatus::NullPointer;
        }
        let dir = match decode_swipe_direction(direction) {
            Ok(dir) => dir,
            Err(status) => return status,
        };
        if !distance_px.is_finite() || distance_px < 0.0 {
            return FfiStatus::InvalidArgument;
        }

        // SAFETY: `handle` is non-null and exclusively accessible per the safety contract.
        let handle_ref = unsafe { &mut *handle };
        let outcome = handle_ref.app.handle_input_command(InputEvent::TouchSwipe {
            direction: dir,
            distance_px,
        });

        let payload = json!({
            "consumed": !matches!(outcome, InputOutcome::Unhandled),
            "outcome": outcome,
            "tab_drawer_open": handle_ref.app.ui().is_tab_drawer_open(),
            "emergency_stop_triggered": handle_ref.app.ui().emergency_stop_triggered(),
        });

        // SAFETY: `out_outcome_json` was verified non-null and writable.
        unsafe { write_json_string(serde_json::to_string(&payload), out_outcome_json) }
    })
}

/// Dispatches a pointer click event at logical viewport coordinates `(x, y)` with strict
/// finiteness, bounds, and button discriminant validation.
///
/// On success, writes a heap-allocated JSON outcome C string into `out_outcome_json` that the
/// caller must free with [`browser_app_string_free`].
///
/// # Safety
///
/// - `handle` must be null or a valid, exclusively borrowed pointer from [`browser_app_create`].
/// - `out_outcome_json` must be null or a valid, writable pointer to a `*mut c_char`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn browser_app_dispatch_pointer_click(
    handle: *mut BrowserAppHandle,
    x: f32,
    y: f32,
    button: u32,
    out_outcome_json: *mut *mut c_char,
) -> i32 {
    run_ffi_boundary(|| {
        if out_outcome_json.is_null() {
            return FfiStatus::NullPointer;
        }
        // SAFETY: `out_outcome_json` was verified non-null and writable per the safety contract.
        unsafe {
            *out_outcome_json = ptr::null_mut();
        }
        if handle.is_null() {
            return FfiStatus::NullPointer;
        }
        let pointer_button = match decode_pointer_button(button) {
            Ok(button) => button,
            Err(status) => return status,
        };

        // SAFETY: `handle` is non-null and exclusively accessible per the safety contract.
        let handle_ref = unsafe { &mut *handle };
        if let Err(status) = validate_viewport_point(handle_ref, x, y) {
            return status;
        }

        let outcome = handle_ref
            .app
            .handle_input_command(InputEvent::PointerClick {
                x,
                y,
                button: pointer_button,
            });
        handle_ref.sync_ui_tabs_with_overrides();

        let payload = json!({
            "consumed": !matches!(outcome, InputOutcome::Unhandled),
            "outcome": outcome,
            "tab_drawer_open": handle_ref.app.ui().is_tab_drawer_open(),
            "emergency_stop_triggered": handle_ref.app.ui().emergency_stop_triggered(),
        });

        // SAFETY: `out_outcome_json` was verified non-null and writable.
        unsafe { write_json_string(serde_json::to_string(&payload), out_outcome_json) }
    })
}

/// Dismisses an active modal safety overlay or open phone slide-over tab drawer (backdrop
/// dismissal / Escape equivalent).
///
/// On success, writes a heap-allocated JSON outcome C string into `out_outcome_json` that the
/// caller must free with [`browser_app_string_free`].
///
/// # Safety
///
/// - `handle` must be null or a valid, exclusively borrowed pointer from [`browser_app_create`].
/// - `out_outcome_json` must be null or a valid, writable pointer to a `*mut c_char`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn browser_app_dismiss_overlay(
    handle: *mut BrowserAppHandle,
    out_outcome_json: *mut *mut c_char,
) -> i32 {
    run_ffi_boundary(|| {
        if out_outcome_json.is_null() {
            return FfiStatus::NullPointer;
        }
        // SAFETY: `out_outcome_json` was verified non-null and writable per the safety contract.
        unsafe {
            *out_outcome_json = ptr::null_mut();
        }
        if handle.is_null() {
            return FfiStatus::NullPointer;
        }

        // SAFETY: `handle` is non-null and exclusively accessible per the safety contract.
        let handle_ref = unsafe { &mut *handle };
        let had_safety_prompt = handle_ref.app.ui().active_safety_prompt().is_some();
        let had_active_drawer = handle_ref.app.ui().active_drawer().is_some();
        let tab_drawer_open_before = handle_ref.app.ui().is_tab_drawer_open();

        let outcome = handle_ref
            .app
            .handle_input_command(InputEvent::DismissOverlay);

        let (consumed, dismissed_target) = match &outcome {
            InputOutcome::Command(UiCommand::DismissSafetyPrompt) => (true, Some("safety_prompt")),
            InputOutcome::Unhandled => {
                if handle_ref.app.ui().is_tab_drawer_open() {
                    handle_ref.app.ui_mut().set_tab_drawer_open(false);
                    (true, Some("tab_drawer"))
                } else {
                    (false, None)
                }
            }
            _ => {
                let target =
                    if had_safety_prompt && handle_ref.app.ui().active_safety_prompt().is_none() {
                        "safety_prompt"
                    } else if had_active_drawer && handle_ref.app.ui().active_drawer().is_none() {
                        "drawer"
                    } else if tab_drawer_open_before && !handle_ref.app.ui().is_tab_drawer_open() {
                        "tab_drawer"
                    } else {
                        "overlay"
                    };
                (true, Some(target))
            }
        };

        let payload = json!({
            "consumed": consumed,
            "dismissed_target": dismissed_target,
            "outcome": outcome,
            "tab_drawer_open": handle_ref.app.ui().is_tab_drawer_open(),
        });

        // SAFETY: `out_outcome_json` was verified non-null and writable.
        unsafe { write_json_string(serde_json::to_string(&payload), out_outcome_json) }
    })
}

/// Queries the current handoff control mode as an integer constant:
/// - [`BROWSER_APP_HANDOFF_HUMAN`] (`0`)
/// - [`BROWSER_APP_HANDOFF_AI_AGENT`] (`1`)
/// - [`BROWSER_APP_HANDOFF_COLLABORATIVE`] (`2`)
/// - [`BROWSER_APP_HANDOFF_WAITING_FOR_HUMAN`] (`3`)
///
/// # Safety
///
/// - `handle` must be null or a valid shared pointer from [`browser_app_create`].
/// - `out_mode` must be null or a valid, writable pointer to a `u32`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn browser_app_handoff_mode(
    handle: *const BrowserAppHandle,
    out_mode: *mut u32,
) -> i32 {
    run_ffi_boundary(|| {
        if !out_mode.is_null() {
            // SAFETY: `out_mode` was verified non-null and writable per the safety contract.
            unsafe {
                *out_mode = 0;
            }
        }
        if handle.is_null() || out_mode.is_null() {
            return FfiStatus::NullPointer;
        }
        // SAFETY: `handle` is non-null and valid for shared reads per the safety contract.
        let handle_ref = unsafe { &*handle };
        let (mode_code, _) = encode_handoff_mode(handle_ref.app.orchestrator().handoff().state());
        // SAFETY: `out_mode` was verified non-null and writable.
        unsafe {
            *out_mode = mode_code;
        }
        FfiStatus::Ok
    })
}

/// Serializes the full handoff control state (mode, status badge, emergency-stop state, and
/// token-emission status) as a UTF-8 JSON C string.
///
/// On success, writes a heap-allocated C string pointer into `out_json` that the caller must free
/// with [`browser_app_string_free`].
///
/// # Safety
///
/// - `handle` must be null or a valid shared pointer from [`browser_app_create`].
/// - `out_json` must be null or a valid, writable pointer to a `*mut c_char`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn browser_app_handoff_state_json(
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
        let handoff = handle_ref.app.orchestrator().handoff();
        let state = handoff.state();
        let (mode_code, mode_name) = encode_handoff_mode(state);
        let payload = json!({
            "mode_code": mode_code,
            "mode": mode_name,
            "handoff_state": state,
            "status_badge": handle_ref.app.ui().handoff_switch().status_badge,
            "emergency_stop_triggered": handle_ref.app.ui().emergency_stop_triggered(),
            "can_emit_agent_updates": handoff.can_emit_agent_updates(),
        });

        // SAFETY: `out_json` was verified non-null and writable.
        unsafe { write_json_string(serde_json::to_string(&payload), out_json) }
    })
}

/// Triggers an instant Emergency Stop ("Stop Agent / Take Control"), halting autonomous agent
/// token emissions under Zero-Token Sleep and synchronizing the UI shell and active tab state.
///
/// # Safety
///
/// `handle` must be either null (rejected with [`FfiStatus::NullPointer`]) or a valid,
/// exclusively borrowed pointer returned by [`browser_app_create`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn browser_app_emergency_stop(handle: *mut BrowserAppHandle) -> i32 {
    run_ffi_boundary(|| {
        if handle.is_null() {
            return FfiStatus::NullPointer;
        }
        // SAFETY: `handle` is non-null and exclusively accessible per the safety contract.
        let handle_ref = unsafe { &mut *handle };
        let _ = handle_ref
            .app
            .handle_input_command(InputEvent::EmergencyStopHotkey);
        handle_ref.sync_ui_tabs_with_overrides();
        FfiStatus::Ok
    })
}

/// Submits a granular human safety/pre-authorization decision (`Deny`, `AllowOnce`,
/// `AllowTimes(n)`, `AllowForSession`, or `AllowPermanently`) for a target origin and action kind.
///
/// - `decision` must be one of `BROWSER_APP_PREAUTH_*` (`0..=4`).
/// - `allow_times_count` must be `>= 1` when `decision == BROWSER_APP_PREAUTH_ALLOW_TIMES`.
/// - `max_risk_level` must be one of `BROWSER_APP_RISK_*` (`0..=3`).
/// - On `Deny`, any active modal safety prompt is dismissed fail-closed and any pending
///   `WaitingForHuman` handoff is resolved with [`HandoffResolution::Denied`] back to human
///   control.
/// - On success, writes a heap-allocated UTF-8 JSON result C string into `out_result_json` that
///   the caller must free with [`browser_app_string_free`].
///
/// # Safety
///
/// - `handle` must be null or a valid, exclusively borrowed pointer from [`browser_app_create`].
/// - `origin_utf8`, `action_kind_utf8`, and `rationale_utf8` must be null or valid pointers to
///   NUL-terminated UTF-8 C strings.
/// - `out_result_json` must be null or a valid, writable pointer to a `*mut c_char`.
#[allow(clippy::too_many_arguments)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn browser_app_submit_preauth_decision(
    handle: *mut BrowserAppHandle,
    origin_utf8: *const c_char,
    action_kind_utf8: *const c_char,
    decision: u32,
    allow_times_count: u32,
    max_risk_level: u32,
    rationale_utf8: *const c_char,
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
        if handle.is_null()
            || origin_utf8.is_null()
            || action_kind_utf8.is_null()
            || rationale_utf8.is_null()
        {
            return FfiStatus::NullPointer;
        }

        // SAFETY: String pointers were verified non-null and point to NUL-terminated C strings.
        let origin = match unsafe { CStr::from_ptr(origin_utf8) }.to_str() {
            Ok(s) => s,
            Err(_) => return FfiStatus::InvalidUtf8,
        };
        // SAFETY: String pointer was verified non-null and points to a NUL-terminated C string.
        let action_kind = match unsafe { CStr::from_ptr(action_kind_utf8) }.to_str() {
            Ok(s) => s,
            Err(_) => return FfiStatus::InvalidUtf8,
        };
        // SAFETY: String pointer was verified non-null and points to a NUL-terminated C string.
        let rationale = match unsafe { CStr::from_ptr(rationale_utf8) }.to_str() {
            Ok(s) => s,
            Err(_) => return FfiStatus::InvalidUtf8,
        };

        let risk_level = match decode_risk_level(max_risk_level) {
            Ok(level) => level,
            Err(status) => return status,
        };

        let scope = match PreAuthorizationScope::new(origin, action_kind, None) {
            Ok(scope) => scope,
            Err(ref err) => return map_core_error(err),
        };
        let trimmed_rationale = rationale.trim();
        if trimmed_rationale.is_empty() || trimmed_rationale.chars().any(char::is_control) {
            return FfiStatus::InvalidArgument;
        }

        // SAFETY: `handle` is non-null and exclusively accessible per the safety contract.
        let handle_ref = unsafe { &mut *handle };

        if decision == BROWSER_APP_PREAUTH_DENY {
            if handle_ref.app.ui().active_safety_prompt().is_some() {
                handle_ref.app.ui_mut().dismiss_safety_prompt();
            }
            if matches!(
                handle_ref.app.orchestrator().handoff().state(),
                HandoffState::WaitingForHuman { .. }
            ) {
                let _ = handle_ref.app.orchestrator_mut().resolve_handoff(
                    HandoffResolution::Denied {
                        reason: Some(trimmed_rationale.to_owned()),
                    },
                    Some(ControlMode::HumanGui),
                );
                let handoff_state = handle_ref.app.orchestrator().handoff().state();
                handle_ref.app.ui_mut().sync_handoff(handoff_state);
            }
            let payload = json!({
                "decision": "deny",
                "granted": false,
                "origin": scope.origin,
                "action_kind": scope.action_kind,
                "rationale": trimmed_rationale,
            });
            // SAFETY: `out_result_json` was verified non-null and writable.
            return unsafe { write_json_string(serde_json::to_string(&payload), out_result_json) };
        }

        let (decision_name, duration) = match decision {
            BROWSER_APP_PREAUTH_ALLOW_ONCE => ("allow_once", GrantDuration::AllowOnce),
            BROWSER_APP_PREAUTH_ALLOW_TIMES => {
                if allow_times_count == 0 {
                    return FfiStatus::InvalidArgument;
                }
                (
                    "allow_times",
                    GrantDuration::AllowTimes {
                        remaining: allow_times_count,
                    },
                )
            }
            BROWSER_APP_PREAUTH_ALLOW_FOR_SESSION => (
                "allow_for_session",
                GrantDuration::AllowForSession {
                    session_id: handle_ref.app.tabs().session_id().0.clone(),
                },
            ),
            BROWSER_APP_PREAUTH_ALLOW_PERMANENTLY => {
                ("allow_permanently", GrantDuration::AllowPermanently)
            }
            _ => return FfiStatus::InvalidArgument,
        };

        let grant = match handle_ref.preauth_store.grant(
            TrustLevel::UserDirect,
            scope,
            duration,
            risk_level,
            trimmed_rationale,
        ) {
            Ok(grant) => grant,
            Err(ref err) => return map_core_error(err),
        };

        if handle_ref.app.ui().active_safety_prompt().is_some() {
            handle_ref.app.ui_mut().dismiss_safety_prompt();
        }
        let handoff_state = handle_ref.app.orchestrator().handoff().state();
        handle_ref.app.ui_mut().sync_handoff(handoff_state);

        let payload = json!({
            "decision": decision_name,
            "granted": true,
            "grant": grant,
        });
        // SAFETY: `out_result_json` was verified non-null and writable.
        unsafe { write_json_string(serde_json::to_string(&payload), out_result_json) }
    })
}

/// Serializes the current [`browser_ui::AccessibilitySnapshot`] (chrome landmarks, tab tree,
/// URL bar, handoff switch, active safety prompt, live-region announcements, and mounted web
/// viewport semantic nodes) as a NUL-terminated UTF-8 JSON string for Android TalkBack and iOS
/// VoiceOver assistive bridges.
///
/// On success, writes a heap-allocated C string pointer into `out_json` that the caller must free
/// with [`browser_app_string_free`].
///
/// # Safety
///
/// - `handle` must be null or a valid shared pointer from [`browser_app_create`].
/// - `out_json` must be null or a valid, writable pointer to a `*mut c_char`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn browser_app_accessibility_snapshot_json(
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
        let snapshot = handle_ref.app.ui().accessibility_snapshot();
        // SAFETY: `out_json` was verified non-null and writable.
        unsafe { write_json_string(serde_json::to_string(&snapshot), out_json) }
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
/// function (such as [`browser_app_status_summary_json`], [`browser_app_active_tab_json`],
/// [`browser_app_update_viewport_geometry_json`], [`browser_app_dispatch_touch_tap`],
/// [`browser_app_dispatch_touch_swipe`], [`browser_app_dispatch_pointer_click`],
/// [`browser_app_dismiss_overlay`], [`browser_app_handoff_state_json`],
/// [`browser_app_submit_preauth_decision`], or [`browser_app_accessibility_snapshot_json`]).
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
    fn dismiss_overlay_reports_accurate_target_for_prompt_drawer_and_tab_drawer() {
        use browser_core::HandoffReason;
        use browser_ui::{BrowserDrawerKind, SafetyPromptModel};

        let mut handle: *mut BrowserAppHandle = ptr::null_mut();
        assert_eq!(
            unsafe {
                browser_app_create(
                    BROWSER_APP_HOST_IOS,
                    BROWSER_APP_MODE_GUI,
                    390,
                    844,
                    3.0,
                    &mut handle,
                )
            },
            FfiStatus::Ok as i32
        );

        let take_dismiss_json = |handle: *mut BrowserAppHandle| -> serde_json::Value {
            let mut out_ptr: *mut c_char = ptr::null_mut();
            assert_eq!(
                unsafe { browser_app_dismiss_overlay(handle, &mut out_ptr) },
                FfiStatus::Ok as i32
            );
            let parsed: serde_json::Value = serde_json::from_str(
                unsafe { CStr::from_ptr(out_ptr) }
                    .to_str()
                    .expect("valid UTF-8"),
            )
            .expect("valid JSON");
            assert_eq!(
                unsafe { browser_app_string_free(out_ptr) },
                FfiStatus::Ok as i32
            );
            parsed
        };

        // Open a browsing drawer and a modal safety prompt simultaneously to verify priority.
        {
            let handle_ref = unsafe { &mut *handle };
            handle_ref
                .app
                .ui_mut()
                .open_drawer(BrowserDrawerKind::Bookmarks);
            handle_ref
                .app
                .ui_mut()
                .open_safety_prompt(SafetyPromptModel::from_handoff_reason(
                    HandoffReason::PaymentConfirmation,
                ));
        }

        let first = take_dismiss_json(handle);
        assert_eq!(first["consumed"], true);
        assert_eq!(first["dismissed_target"], "safety_prompt");
        assert_eq!(first["tab_drawer_open"], false);

        let second = take_dismiss_json(handle);
        assert_eq!(second["consumed"], true);
        assert_eq!(second["dismissed_target"], "drawer");
        assert_eq!(second["tab_drawer_open"], false);

        // Open the phone slide-over tab drawer and verify dismissal reports "tab_drawer".
        {
            let handle_ref = unsafe { &mut *handle };
            handle_ref.app.ui_mut().set_tab_drawer_open(true);
        }

        let third = take_dismiss_json(handle);
        assert_eq!(third["consumed"], true);
        assert_eq!(third["dismissed_target"], "tab_drawer");
        assert_eq!(third["tab_drawer_open"], false);

        let fourth = take_dismiss_json(handle);
        assert_eq!(fourth["consumed"], false);
        assert!(fourth["dismissed_target"].is_null());
        assert_eq!(fourth["tab_drawer_open"], false);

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
