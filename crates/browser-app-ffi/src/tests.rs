//! Unit tests for the `browser-app-ffi` C-ABI boundary.

use std::ffi::{CStr, CString, c_char};
use std::ptr;

use browser_app::{
    AppHostTarget, AppStatusSummary, BrowserApp, PreferredColorScheme, PreferredContrast,
    PreferredReducedMotion,
};
use browser_core::{BrowserConfig, ExecutionMode, HandoffReason, ViewportSize};
use browser_ui::{BrowserDrawerKind, LayoutMode, SafetyPromptModel};

use crate::types::run_ffi_boundary;
use crate::{
    BROWSER_APP_COLOR_SCHEME_DARK, BROWSER_APP_COLOR_SCHEME_LIGHT,
    BROWSER_APP_COLOR_SCHEME_NO_PREFERENCE, BROWSER_APP_CONTRAST_LESS, BROWSER_APP_CONTRAST_MORE,
    BROWSER_APP_CONTRAST_NO_PREFERENCE, BROWSER_APP_HOST_ANDROID, BROWSER_APP_HOST_DESKTOP,
    BROWSER_APP_HOST_IOS, BROWSER_APP_MODE_GUI, BROWSER_APP_MODE_HEADLESS,
    BROWSER_APP_REDUCED_MOTION_NO_PREFERENCE, BROWSER_APP_REDUCED_MOTION_REDUCE, BrowserAppHandle,
    FfiStatus, browser_app_close_tab, browser_app_create, browser_app_destroy,
    browser_app_dismiss_overlay, browser_app_handle_viewport_resize, browser_app_hot_swap_mode,
    browser_app_open_tab, browser_app_set_media_preferences, browser_app_status_summary_json,
    browser_app_string_free,
};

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
        unsafe { browser_app_create(99, BROWSER_APP_MODE_HEADLESS, 1280, 720, 1.0, &mut handle) },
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
        unsafe { browser_app_handle_viewport_resize(ptr::null_mut(), 390, 844, 3.0, 0, 0, 0, 0) },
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
fn set_media_preferences_updates_engine_context_and_rejects_invalid_discriminants_atomically() {
    let mut handle: *mut BrowserAppHandle = ptr::null_mut();
    assert_eq!(
        unsafe {
            browser_app_create(
                BROWSER_APP_HOST_ANDROID,
                BROWSER_APP_MODE_GUI,
                390,
                844,
                3.0,
                &mut handle,
            )
        },
        FfiStatus::Ok as i32
    );

    assert_eq!(
        unsafe {
            browser_app_set_media_preferences(
                handle,
                BROWSER_APP_COLOR_SCHEME_DARK,
                BROWSER_APP_CONTRAST_MORE,
                BROWSER_APP_REDUCED_MOTION_REDUCE,
            )
        },
        FfiStatus::Ok as i32
    );
    {
        let ctx = unsafe { &*handle }.app.media_query_context();
        assert_eq!(ctx.prefers_color_scheme, PreferredColorScheme::Dark);
        assert_eq!(ctx.prefers_contrast, PreferredContrast::More);
        assert_eq!(ctx.prefers_reduced_motion, PreferredReducedMotion::Reduce);
    }

    // Invalid discriminants fail closed without altering existing preferences.
    assert_eq!(
        unsafe {
            browser_app_set_media_preferences(
                handle,
                99,
                BROWSER_APP_CONTRAST_NO_PREFERENCE,
                BROWSER_APP_REDUCED_MOTION_NO_PREFERENCE,
            )
        },
        FfiStatus::InvalidArgument as i32
    );
    assert_eq!(
        unsafe {
            browser_app_set_media_preferences(
                handle,
                BROWSER_APP_COLOR_SCHEME_LIGHT,
                99,
                BROWSER_APP_REDUCED_MOTION_NO_PREFERENCE,
            )
        },
        FfiStatus::InvalidArgument as i32
    );
    assert_eq!(
        unsafe {
            browser_app_set_media_preferences(
                handle,
                BROWSER_APP_COLOR_SCHEME_LIGHT,
                BROWSER_APP_CONTRAST_LESS,
                99,
            )
        },
        FfiStatus::InvalidArgument as i32
    );
    {
        let ctx = unsafe { &*handle }.app.media_query_context();
        assert_eq!(ctx.prefers_color_scheme, PreferredColorScheme::Dark);
        assert_eq!(ctx.prefers_contrast, PreferredContrast::More);
        assert_eq!(ctx.prefers_reduced_motion, PreferredReducedMotion::Reduce);
    }

    // NoPreference maps to default Light; Contrast::Less maps accurately.
    assert_eq!(
        unsafe {
            browser_app_set_media_preferences(
                handle,
                BROWSER_APP_COLOR_SCHEME_NO_PREFERENCE,
                BROWSER_APP_CONTRAST_LESS,
                BROWSER_APP_REDUCED_MOTION_NO_PREFERENCE,
            )
        },
        FfiStatus::Ok as i32
    );
    {
        let ctx = unsafe { &*handle }.app.media_query_context();
        assert_eq!(ctx.prefers_color_scheme, PreferredColorScheme::Light);
        assert_eq!(ctx.prefers_contrast, PreferredContrast::Less);
        assert_eq!(
            ctx.prefers_reduced_motion,
            PreferredReducedMotion::NoPreference
        );
    }

    assert_eq!(unsafe { browser_app_destroy(handle) }, FfiStatus::Ok as i32);
}

#[test]
fn panic_containment_returns_panic_status_code() {
    let code = run_ffi_boundary(|| -> FfiStatus {
        panic!("simulated internal panic across FFI boundary");
    });
    assert_eq!(code, FfiStatus::Panic as i32);
}
