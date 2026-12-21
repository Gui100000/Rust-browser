//! Lifecycle, execution-mode hot-swap, and status summary C-ABI entrypoints.

use std::ffi::{CStr, c_char};
use std::path::Path;
use std::ptr;

#[cfg(feature = "persistence")]
use browser_app::ProfileBootstrapOptions;
use browser_app::{
    BrowserApp, ExperimentalTlsOptIn, TlsGuardError, TlsProviderProfile, validate_profile_dir,
};
use browser_core::{BrowserConfig, TabManager, ViewportSize};
use browser_ui::UiShell;
use serde_json::{Map, Value, json};

use crate::string_ffi::write_json_string;
use crate::types::{
    BROWSER_APP_ORIENTATION_LANDSCAPE, BROWSER_APP_ORIENTATION_PORTRAIT, BrowserAppHandle,
    FfiStatus, decode_execution_mode, decode_host_target, encode_handoff_mode, run_ffi_boundary,
};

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
        let mut app = BrowserApp::new(target, config, viewport);
        app.sync_viewport_accessibility();
        let boxed = Box::new(BrowserAppHandle {
            app,
            orientation,
            accessibility_snapshot_revision: 0,
        });

        // SAFETY: `out_handle` is non-null and writable per the safety contract.
        unsafe {
            *out_handle = Box::into_raw(boxed);
        }
        FfiStatus::Ok
    })
}

/// Creates a new [`BrowserAppHandle`] backed by a persistent profile directory
/// (`config.toml`, `tabs.redb`, `audit.redb`, and `profile.redb`), or an in-memory instance when
/// `profile_dir_utf8` is `NULL`.
///
/// Fail-closed status codes:
/// - [`FfiStatus::NullPointer`] if `out_handle` is null.
/// - [`FfiStatus::InvalidArgument`] if `host_target` or `execution_mode` is invalid, or if a
///   non-null `profile_dir_utf8` is empty, whitespace-only, contains control/bidirectional
///   characters or `..` traversal, or points to a symlink or non-directory.
/// - [`FfiStatus::InvalidUtf8`] if a non-null `profile_dir_utf8` is not valid UTF-8.
/// - [`FfiStatus::FeatureDisabled`] if a non-null valid `profile_dir_utf8` is provided in a build
///   compiled without `feature = "persistence"`.
/// - [`FfiStatus::InternalError`] if opening or migrating the profile store fails unexpectedly.
/// - [`FfiStatus::Ok`] on success, writing a non-null handle into `*out_handle` that the caller
///   must release with [`browser_app_destroy`].
///
/// # Safety
///
/// - `out_handle` must be either null (rejected with [`FfiStatus::NullPointer`]) or a valid,
///   properly aligned writable pointer to a `*mut BrowserAppHandle`.
/// - `profile_dir_utf8` must be either null (in-memory mode) or a valid NUL-terminated C string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn browser_app_create_with_profile(
    host_target: u32,
    execution_mode: u32,
    viewport_width: u32,
    viewport_height: u32,
    scale_factor: f32,
    profile_dir_utf8: *const c_char,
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

        let viewport = ViewportSize::new(viewport_width, viewport_height, scale_factor);
        let orientation = if viewport.width >= viewport.height {
            BROWSER_APP_ORIENTATION_LANDSCAPE
        } else {
            BROWSER_APP_ORIENTATION_PORTRAIT
        };

        let mut app = if profile_dir_utf8.is_null() {
            let config = BrowserConfig {
                execution_mode: mode,
                ..BrowserConfig::default()
            };
            BrowserApp::new(target, config, viewport)
        } else {
            // SAFETY: `profile_dir_utf8` was verified non-null and NUL-terminated per contract.
            let Ok(raw_dir) = (unsafe { CStr::from_ptr(profile_dir_utf8) }).to_str() else {
                return FfiStatus::InvalidUtf8;
            };
            let profile_path = Path::new(raw_dir);
            if validate_profile_dir(profile_path).is_err() {
                return FfiStatus::InvalidArgument;
            }

            #[cfg(not(feature = "persistence"))]
            {
                let _ = (target, mode, viewport, orientation);
                return FfiStatus::FeatureDisabled;
            }

            #[cfg(feature = "persistence")]
            {
                let opts = ProfileBootstrapOptions {
                    strict_lock: false,
                    require_persistence: true,
                    execution_mode_override: Some(mode),
                    offline: false,
                    session_id: "ffi-profile".to_owned(),
                    ensure_initial_tab: false,
                    apply_desktop_homepage_default: false,
                    js_worker_executable: None,
                };
                match BrowserApp::open_with_profile(target, profile_path, viewport, &opts) {
                    Ok((opened_app, _report)) => opened_app,
                    Err(_) => return FfiStatus::InternalError,
                }
            }
        };

        app.sync_viewport_accessibility();
        let boxed = Box::new(BrowserAppHandle {
            app,
            orientation,
            accessibility_snapshot_revision: 0,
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

/// Explicitly opts a [`BrowserAppHandle`] into experimental Pure-Rust TLS (`rustls-rustcrypto`)
/// on non-production builds compiled with `feature = "net"` under ADR 0005.
///
/// Fail-closed status codes:
/// - [`FfiStatus::NullPointer`] if `handle` is null.
/// - [`FfiStatus::InvalidArgument`] if `explicit_non_production_opt_in` is not `0` or `1`.
/// - [`FfiStatus::PolicyDenied`] if `explicit_non_production_opt_in == 0` or the binary was
///   compiled for the production release channel (records a denied `AuditRecord` and keeps
///   `PureRustOfflineDefault` active).
/// - [`FfiStatus::FeatureDisabled`] if `feature = "net"` is not compiled into this binary
///   (records a denied `AuditRecord`).
/// - [`FfiStatus::Ok`] on success (attaches `PureRustHttpFetcher`, activates
///   `PureRustRustCryptoExperimental`, and records an allowed `AuditRecord`).
///
/// # Safety
///
/// `handle` must be either null (rejected with [`FfiStatus::NullPointer`]) or a valid,
/// exclusively borrowed pointer returned by [`browser_app_create`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn browser_app_enable_experimental_tls(
    handle: *mut BrowserAppHandle,
    explicit_non_production_opt_in: u32,
) -> i32 {
    run_ffi_boundary(|| {
        if handle.is_null() {
            return FfiStatus::NullPointer;
        }
        let explicit_opt_in = match explicit_non_production_opt_in {
            0 => false,
            1 => true,
            _ => return FfiStatus::InvalidArgument,
        };
        // SAFETY: `handle` is non-null and exclusively accessible per the safety contract.
        let handle_ref = unsafe { &mut *handle };
        let opt_in = ExperimentalTlsOptIn::new(
            TlsProviderProfile::PureRustRustCryptoExperimental,
            explicit_opt_in,
        );
        match handle_ref.app.try_enable_experimental_pure_rust_tls(opt_in) {
            Ok(_) => FfiStatus::Ok,
            Err(TlsGuardError::NetFeatureDisabled) => FfiStatus::FeatureDisabled,
            Err(
                TlsGuardError::OfflineProfileRequested
                | TlsGuardError::NonPureRustProfileDisallowed { .. }
                | TlsGuardError::MissingExplicitOptIn { .. }
                | TlsGuardError::ProductionReleaseDisallowed { .. },
            ) => FfiStatus::PolicyDenied,
        }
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
        handle_ref.bump_accessibility_revision();
        FfiStatus::Ok
    })
}

/// Enables or disables the live Pure-Rust Ad & Tracker Blocker (`enabled == 1` or `0`) and
/// persists the updated privacy setting when a profile directory is attached.
///
/// Fail-closed status codes:
/// - [`FfiStatus::NullPointer`] if `handle` is null.
/// - [`FfiStatus::InvalidArgument`] if `enabled` is not `0` or `1`, or if `enabled == 1` in a
///   build compiled without `feature = "adblock"` (records the existing audit denial and leaves
///   `adblock_enabled` set to `false`).
/// - [`FfiStatus::InternalError`] if persisting the updated `config.toml` fails.
/// - [`FfiStatus::Ok`] on success.
///
/// # Safety
///
/// `handle` must be either null (rejected with [`FfiStatus::NullPointer`]) or a valid,
/// exclusively borrowed pointer returned by [`browser_app_create`] or
/// [`browser_app_create_with_profile`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn browser_app_set_adblock_enabled(
    handle: *mut BrowserAppHandle,
    enabled: u32,
) -> i32 {
    run_ffi_boundary(|| {
        if handle.is_null() {
            return FfiStatus::NullPointer;
        }
        let requested_enabled = match enabled {
            0 => false,
            1 => true,
            _ => return FfiStatus::InvalidArgument,
        };
        // SAFETY: `handle` is non-null and exclusively accessible per the safety contract.
        let handle_ref = unsafe { &mut *handle };
        let mut settings = handle_ref.app.settings().clone();
        settings.adblock_enabled = requested_enabled;

        #[cfg(not(feature = "adblock"))]
        if requested_enabled {
            let _ = handle_ref.app.update_settings(settings);
            let mut reset_settings = handle_ref.app.settings().clone();
            reset_settings.adblock_enabled = false;
            let _ = handle_ref.app.update_settings(reset_settings);
            return FfiStatus::InvalidArgument;
        }

        match handle_ref.app.update_settings(settings) {
            Ok(()) => {
                handle_ref.bump_accessibility_revision();
                FfiStatus::Ok
            }
            Err(browser_core::CoreError::ConfigError(_)) => FfiStatus::InvalidArgument,
            Err(_) => FfiStatus::InternalError,
        }
    })
}

/// Updates the live Global Privacy Control (`Sec-GPC: 1` / `navigator.globalPrivacyControl`) and
/// Do Not Track (`DNT: 1` / `navigator.doNotTrack`) privacy signals in place without rebuilding
/// the HTTP fetcher or losing cookie/TLS state, and persists `config.toml` when a profile
/// directory is attached.
///
/// Fail-closed status codes:
/// - [`FfiStatus::NullPointer`] if `handle` is null.
/// - [`FfiStatus::InvalidArgument`] if `global_privacy_control` or `send_do_not_track` is not
///   `0` or `1`.
/// - [`FfiStatus::InternalError`] if persisting the updated `config.toml` fails.
/// - [`FfiStatus::Ok`] on success.
///
/// # Safety
///
/// `handle` must be either null (rejected with [`FfiStatus::NullPointer`]) or a valid,
/// exclusively borrowed pointer returned by [`browser_app_create`] or
/// [`browser_app_create_with_profile`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn browser_app_set_privacy_signals(
    handle: *mut BrowserAppHandle,
    global_privacy_control: u32,
    send_do_not_track: u32,
) -> i32 {
    run_ffi_boundary(|| {
        if handle.is_null() {
            return FfiStatus::NullPointer;
        }
        let gpc = match global_privacy_control {
            0 => false,
            1 => true,
            _ => return FfiStatus::InvalidArgument,
        };
        let dnt = match send_do_not_track {
            0 => false,
            1 => true,
            _ => return FfiStatus::InvalidArgument,
        };
        // SAFETY: `handle` is non-null and exclusively accessible per the safety contract.
        let handle_ref = unsafe { &mut *handle };
        let mut settings = handle_ref.app.settings().clone();
        settings.global_privacy_control = gpc;
        settings.send_do_not_track = dnt;
        match handle_ref.app.update_settings(settings) {
            Ok(()) => {
                handle_ref.bump_accessibility_revision();
                FfiStatus::Ok
            }
            Err(browser_core::CoreError::ConfigError(_)) => FfiStatus::InvalidArgument,
            Err(_) => FfiStatus::InternalError,
        }
    })
}

/// Serializes the current [`browser_app::AppStatusSummary`] snapshot as a NUL-terminated UTF-8 JSON string.
///
/// On success, writes a heap-allocated C string pointer into `out_json` and returns
/// [`FfiStatus::Ok`]. The caller must free the string with
/// [`browser_app_string_free`](crate::browser_app_string_free).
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

/// Serializes a coalesced UI chrome snapshot (open tab count, active tab metadata, navigation
/// flags, handoff state, accessibility revision metadata, and optional open tab list /
/// [`browser_ui::AccessibilitySnapshot`]) in a single C-ABI call.
///
/// - Reads open tab state in a single pass and includes the `"tabs"` array only when
///   `include_tabs != 0`.
/// - Always includes `"a11y_revision"` and `"a11y_unchanged"`. Builds and serializes
///   `"accessibility"` only when `include_a11y != 0` and either `last_a11y_revision == 0` or the
///   current revision differs from `last_a11y_revision`.
/// - On success, writes a heap-allocated NUL-terminated UTF-8 JSON C string into `out_json` that
///   the caller must free with [`browser_app_string_free`](crate::browser_app_string_free).
/// - On failure, writes `NULL` into `out_json` (when non-null) and returns an explicit
///   [`FfiStatus`] code such as [`FfiStatus::NullPointer`].
///
/// # Safety
///
/// - `handle` must be null or a valid shared pointer from [`browser_app_create`].
/// - `out_json` must be null or a valid, writable pointer to a `*mut c_char`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn browser_app_ui_snapshot_json(
    handle: *const BrowserAppHandle,
    include_tabs: u32,
    include_a11y: u32,
    last_a11y_revision: u64,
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
        let tab_count = tabs.len();
        let active_tab = tabs.iter().find(|tab| tab.active).cloned();
        let (can_go_back, can_go_forward, is_loading) =
            active_tab.as_ref().map_or((false, false, false), |tab| {
                (
                    handle_ref.app.tabs().can_go_back(tab.id),
                    handle_ref.app.tabs().can_go_forward(tab.id),
                    handle_ref.app.tabs().is_tab_loading(tab.id),
                )
            });

        let handoff = handle_ref.app.orchestrator().handoff();
        let handoff_state = handoff.state();
        let (mode_code, mode_name) = encode_handoff_mode(handoff_state);
        let handoff_payload = json!({
            "mode_code": mode_code,
            "mode": mode_name,
            "handoff_state": handoff_state,
            "status_badge": handle_ref.app.ui().handoff_switch().status_badge,
            "emergency_stop_triggered": handle_ref.app.ui().emergency_stop_triggered(),
            "can_emit_agent_updates": handoff.can_emit_agent_updates(),
        });

        let execution_mode = match handle_ref.app.config().execution_mode {
            browser_core::ExecutionMode::Headless => "headless",
            browser_core::ExecutionMode::Gui => "gui",
        };
        let tls_profile = handle_ref.app.tls_provider_profile();
        let network_payload = json!({
            "has_http_fetcher": handle_ref.app.has_http_fetcher(),
            "live_tls_active": tls_profile.live_tls_active(),
            "tls_provider_profile": tls_profile.provider_name(),
            "tls_build_channel": handle_ref.app.tls_build_channel().as_str(),
        });

        let current_revision = handle_ref.accessibility_snapshot_revision;
        let a11y_unchanged = last_a11y_revision != 0 && current_revision == last_a11y_revision;
        let should_serialize_a11y = include_a11y != 0 && !a11y_unchanged;

        let mut payload = Map::new();
        payload.insert("tab_count".to_owned(), json!(tab_count));
        payload.insert("active_tab".to_owned(), json!(active_tab));
        payload.insert("can_go_back".to_owned(), json!(can_go_back));
        payload.insert("can_go_forward".to_owned(), json!(can_go_forward));
        payload.insert("is_loading".to_owned(), json!(is_loading));
        payload.insert("execution_mode".to_owned(), json!(execution_mode));
        payload.insert("handoff".to_owned(), handoff_payload);
        payload.insert("network".to_owned(), network_payload);
        payload.insert("a11y_revision".to_owned(), json!(current_revision));
        payload.insert("a11y_unchanged".to_owned(), json!(a11y_unchanged));

        if include_tabs != 0 {
            payload.insert("tabs".to_owned(), json!(tabs));
        }
        if should_serialize_a11y {
            let snapshot = handle_ref.app.ui().accessibility_snapshot();
            payload.insert("accessibility".to_owned(), json!(snapshot));
        }

        // SAFETY: `out_json` was verified non-null and writable.
        unsafe { write_json_string(serde_json::to_string(&Value::Object(payload)), out_json) }
    })
}
