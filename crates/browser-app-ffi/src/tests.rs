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
    browser_app_open_tab, browser_app_set_font_scale, browser_app_set_media_preferences,
    browser_app_status_summary_json, browser_app_string_free,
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
fn set_font_scale_updates_engine_metrics_clamps_and_rejects_invalid_inputs() {
    assert_eq!(
        unsafe { browser_app_set_font_scale(ptr::null_mut(), 1.5) },
        FfiStatus::NullPointer as i32
    );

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

    // Seed non-default media preferences (including Contrast::Less) to ensure font scale sync
    // preserves them cleanly.
    assert_eq!(
        unsafe {
            browser_app_set_media_preferences(
                handle,
                BROWSER_APP_COLOR_SCHEME_DARK,
                BROWSER_APP_CONTRAST_LESS,
                BROWSER_APP_REDUCED_MOTION_REDUCE,
            )
        },
        FfiStatus::Ok as i32
    );

    let rev_before = unsafe { &*handle }.accessibility_snapshot_revision;

    // Non-finite and non-positive values fail closed without mutating metrics or revision.
    for invalid in [f32::NAN, f32::INFINITY, f32::NEG_INFINITY, 0.0, -0.5] {
        assert_eq!(
            unsafe { browser_app_set_font_scale(handle, invalid) },
            FfiStatus::InvalidArgument as i32
        );
    }
    {
        let h = unsafe { &*handle };
        assert!((h.app.web_engine().viewport_metrics().font_scale - 1.0).abs() < f32::EPSILON);
        assert_eq!(h.accessibility_snapshot_revision, rev_before);
    }

    // Valid 200% font scale propagates to PureRustWebEngine viewport metrics and bumps revision.
    assert_eq!(
        unsafe { browser_app_set_font_scale(handle, 2.0) },
        FfiStatus::Ok as i32
    );
    let rev_after_valid = {
        let h = unsafe { &*handle };
        assert!((h.app.web_engine().viewport_metrics().font_scale - 2.0).abs() < f32::EPSILON);
        assert!((h.app.config().accessibility.font_scale - 2.0).abs() < f32::EPSILON);
        let ctx = h.app.media_query_context();
        assert_eq!(ctx.prefers_color_scheme, PreferredColorScheme::Dark);
        assert_eq!(ctx.prefers_contrast, PreferredContrast::Less);
        assert_eq!(ctx.prefers_reduced_motion, PreferredReducedMotion::Reduce);
        assert!(h.accessibility_snapshot_revision > rev_before);
        h.accessibility_snapshot_revision
    };

    // Out-of-range positive values clamp to AccessibilityConfig::clamped_font_scale (0.5..=3.0).
    assert_eq!(
        unsafe { browser_app_set_font_scale(handle, 0.1) },
        FfiStatus::Ok as i32
    );
    {
        let h = unsafe { &*handle };
        assert!((h.app.web_engine().viewport_metrics().font_scale - 0.5).abs() < f32::EPSILON);
        assert!(h.accessibility_snapshot_revision > rev_after_valid);
    }

    assert_eq!(
        unsafe { browser_app_set_font_scale(handle, 8.0) },
        FfiStatus::Ok as i32
    );
    {
        let h = unsafe { &*handle };
        assert!((h.app.web_engine().viewport_metrics().font_scale - 3.0).abs() < f32::EPSILON);
    }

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

#[test]
fn legacy_ffi_preauth_resolves_emergency_stop_and_persists_grant_in_unified_store() {
    use crate::{
        BROWSER_APP_HANDOFF_WAITING_FOR_HUMAN, BROWSER_APP_PREAUTH_ALLOW_PERMANENTLY,
        BROWSER_APP_RISK_MEDIUM, browser_app_emergency_stop, browser_app_handoff_mode,
        browser_app_submit_preauth_decision,
    };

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

    assert_eq!(
        unsafe { browser_app_emergency_stop(handle) },
        FfiStatus::Ok as i32
    );
    let mut mode = 99u32;
    assert_eq!(
        unsafe { browser_app_handoff_mode(handle, &mut mode) },
        FfiStatus::Ok as i32
    );
    assert_eq!(mode, BROWSER_APP_HANDOFF_WAITING_FOR_HUMAN);

    let origin = CString::new("https://docs.example").expect("valid C string");
    let action = CString::new("form.submit").expect("valid C string");
    let rationale = CString::new("Operator approved via legacy FFI").expect("valid C string");
    let mut out_ptr: *mut c_char = ptr::null_mut();
    assert_eq!(
        unsafe {
            browser_app_submit_preauth_decision(
                handle,
                origin.as_ptr(),
                action.as_ptr(),
                BROWSER_APP_PREAUTH_ALLOW_PERMANENTLY,
                0,
                BROWSER_APP_RISK_MEDIUM,
                rationale.as_ptr(),
                &mut out_ptr,
            )
        },
        FfiStatus::Ok as i32
    );
    assert!(!out_ptr.is_null());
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

    assert_eq!(parsed["decision"], "allow_permanently");
    assert_eq!(parsed["granted"], true);
    assert_eq!(parsed["origin"], "https://docs.example");
    assert_eq!(parsed["action_kind"], "form.submit");
    let grant_id = parsed["grant"]["grant_id"]
        .as_str()
        .expect("grant_id must be present");

    // Handoff mode must have transitioned out of WaitingForHuman.
    assert_eq!(
        unsafe { browser_app_handoff_mode(handle, &mut mode) },
        FfiStatus::Ok as i32
    );
    assert_ne!(mode, BROWSER_APP_HANDOFF_WAITING_FOR_HUMAN);

    // Grant must live inside BrowserApp::pre_authorization_store.
    {
        let handle_ref = unsafe { &*handle };
        let grants = handle_ref
            .app
            .pre_authorization_store()
            .list_grants()
            .expect("list grants");
        assert!(
            grants.iter().any(|g| {
                g.grant_id == grant_id
                    && g.scope.origin == "https://docs.example"
                    && g.scope.action_kind == "form.submit"
            }),
            "grant must be stored in BrowserApp::pre_authorization_store"
        );
    }

    assert_eq!(unsafe { browser_app_destroy(handle) }, FfiStatus::Ok as i32);
}

#[test]
fn ffi_prompt_replacement_attack_fails_closed_and_matching_approval_emits_stored_scope() {
    use browser_app::PreAuthRequest;
    use browser_core::{ActionRiskLevel, ActionSensitivity, PreAuthorizationDecision, TrustLevel};

    use crate::{
        BROWSER_APP_PREAUTH_ALLOW_PERMANENTLY, BROWSER_APP_RISK_CRITICAL, BROWSER_APP_RISK_LOW,
        browser_app_submit_preauth_decision, browser_app_submit_preauth_decision_with_message,
    };

    let mut handle: *mut BrowserAppHandle = ptr::null_mut();
    assert_eq!(
        unsafe {
            browser_app_create(
                BROWSER_APP_HOST_ANDROID,
                BROWSER_APP_MODE_GUI,
                412,
                915,
                2.75,
                &mut handle,
            )
        },
        FfiStatus::Ok as i32
    );

    // 1. Open Low-risk prompt for https://docs.example / read.page, then replace with
    //    Critical-risk prompt for https://bank.example / payment.confirm.
    {
        let handle_ref = unsafe { &mut *handle };
        let low = handle_ref
            .app
            .evaluate_agent_action_pre_auth(PreAuthRequest::new(
                "https://docs.example",
                "read.page",
                ActionSensitivity::ReadOnly,
                TrustLevel::ExternalToolOutput,
                "Read documentation",
            ))
            .expect("low evaluation");
        assert!(matches!(
            low,
            PreAuthorizationDecision::RequiresHumanApproval { ref assessment }
                if assessment.level == ActionRiskLevel::Low
        ));

        let critical = handle_ref
            .app
            .evaluate_agent_action_pre_auth(PreAuthRequest::new(
                "https://bank.example",
                "payment.confirm",
                ActionSensitivity::PaymentOrDestructive,
                TrustLevel::ExternalToolOutput,
                "Confirm wire transfer",
            ))
            .expect("critical evaluation");
        assert!(matches!(
            critical,
            PreAuthorizationDecision::RequiresHumanApproval { ref assessment }
                if assessment.level == ActionRiskLevel::Critical
        ));
    }

    // 2. Submitting AllowPermanently for the stale Low-risk prompt via BOTH FFI entrypoints
    //    must fail closed with InvalidArgument, mint zero grants, and keep payment.confirm pending.
    let docs_origin = CString::new("https://docs.example").expect("valid C string");
    let read_action = CString::new("read.page").expect("valid C string");
    let rationale = CString::new("Approve docs read").expect("valid C string");
    let mut out_ptr: *mut c_char = ptr::null_mut();

    assert_eq!(
        unsafe {
            browser_app_submit_preauth_decision(
                handle,
                docs_origin.as_ptr(),
                read_action.as_ptr(),
                BROWSER_APP_PREAUTH_ALLOW_PERMANENTLY,
                0,
                BROWSER_APP_RISK_LOW,
                rationale.as_ptr(),
                &mut out_ptr,
            )
        },
        FfiStatus::InvalidArgument as i32
    );
    assert!(out_ptr.is_null());

    assert_eq!(
        unsafe {
            browser_app_submit_preauth_decision_with_message(
                handle,
                docs_origin.as_ptr(),
                read_action.as_ptr(),
                BROWSER_APP_PREAUTH_ALLOW_PERMANENTLY,
                0,
                BROWSER_APP_RISK_LOW,
                rationale.as_ptr(),
                ptr::null(),
                &mut out_ptr,
            )
        },
        FfiStatus::InvalidArgument as i32
    );
    assert!(out_ptr.is_null());

    {
        let handle_ref = unsafe { &mut *handle };
        assert!(
            handle_ref
                .app
                .pre_authorization_store()
                .list_grants()
                .expect("list grants")
                .is_empty(),
            "zero grants may be minted for https://bank.example on mismatch"
        );
        let recheck = handle_ref
            .app
            .evaluate_agent_action_pre_auth(PreAuthRequest::new(
                "https://bank.example",
                "payment.confirm",
                ActionSensitivity::PaymentOrDestructive,
                TrustLevel::ExternalToolOutput,
                "Confirm wire transfer",
            ))
            .expect("recheck evaluation");
        assert!(matches!(
            recheck,
            PreAuthorizationDecision::RequiresHumanApproval { .. }
        ));
    }

    // 3. Submitting a matching approval (with ASCII case-insensitive casing) succeeds and
    //    emits the actual stored grant's canonical origin and action_kind in JSON.
    let bank_origin_upper = CString::new("https://BANK.EXAMPLE").expect("valid C string");
    let pay_action_upper = CString::new("PAYMENT.CONFIRM").expect("valid C string");
    let msg = CString::new("Verified transfer amount").expect("valid C string");
    assert_eq!(
        unsafe {
            browser_app_submit_preauth_decision_with_message(
                handle,
                bank_origin_upper.as_ptr(),
                pay_action_upper.as_ptr(),
                BROWSER_APP_PREAUTH_ALLOW_PERMANENTLY,
                0,
                BROWSER_APP_RISK_CRITICAL,
                rationale.as_ptr(),
                msg.as_ptr(),
                &mut out_ptr,
            )
        },
        FfiStatus::Ok as i32
    );
    assert!(!out_ptr.is_null());
    let approved: serde_json::Value = serde_json::from_str(
        unsafe { CStr::from_ptr(out_ptr) }
            .to_str()
            .expect("valid UTF-8"),
    )
    .expect("valid JSON");
    assert_eq!(
        unsafe { browser_app_string_free(out_ptr) },
        FfiStatus::Ok as i32
    );

    assert_eq!(approved["decision"], "allow_permanently");
    assert_eq!(approved["granted"], true);
    assert_eq!(approved["origin"], "https://bank.example");
    assert_eq!(approved["action_kind"], "payment.confirm");
    assert_eq!(approved["grant"]["scope"]["origin"], "https://bank.example");
    assert_eq!(approved["grant"]["scope"]["action_kind"], "payment.confirm");
    assert_eq!(approved["human_message"], "Verified transfer amount");

    assert_eq!(unsafe { browser_app_destroy(handle) }, FfiStatus::Ok as i32);
}

#[test]
fn dispatch_accessibility_action_on_mounted_viewport_subtree_and_safety_prompt_gate() {
    use std::collections::BTreeMap;

    use browser_ui::{
        VIEWPORT_NODE_ID_BASE, ViewportAccessibilityNode, ViewportAccessibilitySubtree,
        ViewportBounds, ViewportNodeRole,
    };

    use crate::{
        BROWSER_APP_A11Y_ACTION_CLICK, BROWSER_APP_A11Y_ACTION_COLLAPSE,
        BROWSER_APP_A11Y_ACTION_EXPAND, BROWSER_APP_A11Y_ACTION_FOCUS,
        BROWSER_APP_A11Y_ACTION_SCROLL_INTO_VIEW, BROWSER_APP_A11Y_ACTION_SET_VALUE,
        browser_app_dispatch_accessibility_action,
    };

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
    assert!(!handle.is_null());

    // Mount a synthetic web viewport accessibility subtree with interactive button & textbox.
    let mut nodes = BTreeMap::new();
    let mut btn = ViewportAccessibilityNode::new(10, ViewportNodeRole::Button, "Submit Order");
    btn.viewport_bounds = Some(ViewportBounds::new(12.0, 24.0, 160.0, 48.0));
    let mut input = ViewportAccessibilityNode::new(20, ViewportNodeRole::TextBox, "Search");
    input.viewport_bounds = Some(ViewportBounds::new(12.0, 96.0, 280.0, 48.0));
    nodes.insert(10, btn);
    nodes.insert(20, input);

    let subtree = ViewportAccessibilitySubtree {
        url: "https://example.com".to_owned(),
        title: "Example Shop".to_owned(),
        root_ids: vec![10, 20],
        nodes,
        focus_order: vec![10, 20],
        ..ViewportAccessibilitySubtree::default()
    };
    unsafe { &mut *handle }
        .app
        .ui_mut()
        .mount_viewport_accessibility(subtree);

    let take_json = |ptr: *mut c_char| -> serde_json::Value {
        assert!(!ptr.is_null());
        let text = unsafe { CStr::from_ptr(ptr) }
            .to_str()
            .expect("valid UTF-8")
            .to_owned();
        assert_eq!(
            unsafe { browser_app_string_free(ptr) },
            FfiStatus::Ok as i32
        );
        serde_json::from_str(&text).expect("valid JSON")
    };

    // 1. Focus moves active focus target to ViewportNode(10).
    let mut out_ptr: *mut c_char = ptr::null_mut();
    assert_eq!(
        unsafe {
            browser_app_dispatch_accessibility_action(
                handle,
                VIEWPORT_NODE_ID_BASE + 10,
                BROWSER_APP_A11Y_ACTION_FOCUS,
                ptr::null(),
                &mut out_ptr,
            )
        },
        FfiStatus::Ok as i32
    );
    let focused = take_json(out_ptr);
    assert_eq!(focused["consumed"], true);
    assert_eq!(focused["focus_target"]["target"], "viewport_node");
    assert_eq!(focused["focus_target"]["id"], 10);

    // 2. Click emits ActivateViewportNode { node_id: 10 }.
    assert_eq!(
        unsafe {
            browser_app_dispatch_accessibility_action(
                handle,
                VIEWPORT_NODE_ID_BASE + 10,
                BROWSER_APP_A11Y_ACTION_CLICK,
                ptr::null(),
                &mut out_ptr,
            )
        },
        FfiStatus::Ok as i32
    );
    let clicked = take_json(out_ptr);
    assert_eq!(clicked["consumed"], true);
    assert_eq!(clicked["outcome"]["outcome"], "command");
    assert_eq!(clicked["outcome"]["command"], "activate_viewport_node");
    assert_eq!(clicked["outcome"]["node_id"], 10);

    // 3. ScrollIntoView emits PerformViewportAccessibilityAction.
    assert_eq!(
        unsafe {
            browser_app_dispatch_accessibility_action(
                handle,
                VIEWPORT_NODE_ID_BASE + 20,
                BROWSER_APP_A11Y_ACTION_SCROLL_INTO_VIEW,
                ptr::null(),
                &mut out_ptr,
            )
        },
        FfiStatus::Ok as i32
    );
    let scrolled = take_json(out_ptr);
    assert_eq!(scrolled["consumed"], true);
    assert_eq!(
        scrolled["outcome"]["command"],
        "perform_viewport_accessibility_action"
    );
    assert_eq!(scrolled["outcome"]["action"]["action"], "scroll_into_view");

    // 4. SetValue forwards UTF-8 text into PerformViewportAccessibilityAction.
    let value = CString::new("Rust 2024").expect("valid C string");
    assert_eq!(
        unsafe {
            browser_app_dispatch_accessibility_action(
                handle,
                VIEWPORT_NODE_ID_BASE + 20,
                BROWSER_APP_A11Y_ACTION_SET_VALUE,
                value.as_ptr(),
                &mut out_ptr,
            )
        },
        FfiStatus::Ok as i32
    );
    let set_val = take_json(out_ptr);
    assert_eq!(set_val["consumed"], true);
    assert_eq!(set_val["outcome"]["action"]["action"], "set_value");
    assert_eq!(set_val["outcome"]["action"]["value"], "Rust 2024");

    // 5. Expand and Collapse toggle disclosure controls cleanly.
    for action in [
        BROWSER_APP_A11Y_ACTION_EXPAND,
        BROWSER_APP_A11Y_ACTION_COLLAPSE,
    ] {
        assert_eq!(
            unsafe {
                browser_app_dispatch_accessibility_action(
                    handle,
                    VIEWPORT_NODE_ID_BASE + 10,
                    action,
                    ptr::null(),
                    &mut out_ptr,
                )
            },
            FfiStatus::Ok as i32
        );
        let toggled = take_json(out_ptr);
        assert_eq!(toggled["consumed"], true);
    }

    // 6. Active modal safety prompt blocks background viewport actions fail-closed.
    unsafe { &mut *handle }.app.ui_mut().open_safety_prompt(
        SafetyPromptModel::from_handoff_reason(HandoffReason::UserRequested),
    );
    assert_eq!(
        unsafe {
            browser_app_dispatch_accessibility_action(
                handle,
                VIEWPORT_NODE_ID_BASE + 10,
                BROWSER_APP_A11Y_ACTION_CLICK,
                ptr::null(),
                &mut out_ptr,
            )
        },
        FfiStatus::Ok as i32
    );
    let blocked = take_json(out_ptr);
    assert_eq!(blocked["consumed"], false);
    assert_eq!(blocked["outcome"]["outcome"], "unhandled");

    assert_eq!(unsafe { browser_app_destroy(handle) }, FfiStatus::Ok as i32);
}

#[test]
fn navigate_tab_syncs_viewport_subtree_and_renders_scrollable_rgba_pixels() {
    use crate::{
        browser_app_accessibility_snapshot_json, browser_app_bytes_free, browser_app_navigate_tab,
        browser_app_render_viewport_rgba, browser_app_scroll_viewport, browser_app_switch_tab,
    };

    let mut handle: *mut BrowserAppHandle = ptr::null_mut();
    assert_eq!(
        unsafe {
            browser_app_create(
                BROWSER_APP_HOST_ANDROID,
                BROWSER_APP_MODE_GUI,
                360,
                640,
                2.0,
                &mut handle,
            )
        },
        FfiStatus::Ok as i32
    );
    assert!(!handle.is_null());

    // ADR 0005: browser_app_create stays strictly offline by default even when `net` is compiled.
    assert!(
        !unsafe { &*handle }.app.has_http_fetcher(),
        "browser_app_create must keep HttpFetcher detached by default even when `net` feature is enabled"
    );
    assert_eq!(
        unsafe { &*handle }.app.tls_provider_profile(),
        browser_app::TlsProviderProfile::PureRustOfflineDefault
    );

    let take_snapshot = |h: *const BrowserAppHandle| -> serde_json::Value {
        let mut snap_ptr: *mut c_char = ptr::null_mut();
        assert_eq!(
            unsafe { browser_app_accessibility_snapshot_json(h, &mut snap_ptr) },
            FfiStatus::Ok as i32
        );
        assert!(!snap_ptr.is_null());
        let text = unsafe { CStr::from_ptr(snap_ptr) }
            .to_str()
            .expect("valid UTF-8")
            .to_owned();
        assert_eq!(
            unsafe { browser_app_string_free(snap_ptr) },
            FfiStatus::Ok as i32
        );
        serde_json::from_str(&text).expect("valid JSON")
    };

    // 1. Initial create immediately populates viewport_subtree.
    let initial_snap = take_snapshot(handle);
    assert!(
        initial_snap["viewport_subtree"].is_object(),
        "browser_app_create must populate viewport_subtree"
    );

    // 2. Open tab + navigate tab + switch tab all keep viewport_subtree populated.
    let url_a = CString::new("https://example.com").expect("valid C string");
    let mut tab_id: u64 = 0;
    assert_eq!(
        unsafe { browser_app_open_tab(handle, url_a.as_ptr(), &mut tab_id) },
        FfiStatus::Ok as i32
    );
    assert!(tab_id > 0);
    assert!(take_snapshot(handle)["viewport_subtree"].is_object());

    let url_b = CString::new("https://www.rust-lang.org").expect("valid C string");
    assert_eq!(
        unsafe { browser_app_navigate_tab(handle, tab_id, url_b.as_ptr()) },
        FfiStatus::Ok as i32
    );
    let nav_snap = take_snapshot(handle);
    assert!(
        nav_snap["viewport_subtree"].is_object(),
        "browser_app_navigate_tab must populate viewport_subtree"
    );
    assert_eq!(
        nav_snap["viewport_subtree"]["url"],
        "https://www.rust-lang.org"
    );

    assert_eq!(
        unsafe { browser_app_switch_tab(handle, 1) },
        FfiStatus::Ok as i32
    );
    assert!(take_snapshot(handle)["viewport_subtree"].is_object());
    assert_eq!(
        unsafe { browser_app_switch_tab(handle, tab_id) },
        FfiStatus::Ok as i32
    );
    let post_switch_snap = take_snapshot(handle);
    assert!(
        post_switch_snap["viewport_subtree"].is_object(),
        "browser_app_switch_tab back to navigated tab must keep viewport_subtree populated"
    );
    assert_eq!(
        post_switch_snap["viewport_subtree"]["url"], "https://www.rust-lang.org",
        "switching away and back must retain the navigated URL instead of reverting to creation URL"
    );

    // 3. Load a tall HTML page so scrolling visibly moves content across the RGBA viewport.
    let mut tall_html = String::from(
        "<html><head><title>Tall Scroll Page</title></head><body>\
         <main><h1>Top Banner Heading</h1>",
    );
    for i in 0..40 {
        tall_html.push_str(&format!(
            "<p>Paragraph line {i}: Rust-browser Android live RGBA viewport rendering check.</p>"
        ));
    }
    tall_html.push_str("</main></body></html>");
    unsafe { &mut *handle }
        .app
        .web_engine_mut()
        .load_html("https://www.rust-lang.org", &tall_html);
    unsafe { &mut *handle }.app.sync_viewport_accessibility();

    // Fail-closed guards for render & scroll & bytes_free.
    let mut rgba_ptr: *mut u8 = ptr::null_mut();
    let mut rgba_len: usize = 0;
    let mut out_w: u32 = 0;
    let mut out_h: u32 = 0;
    assert_eq!(
        unsafe {
            browser_app_render_viewport_rgba(
                ptr::null_mut(),
                320,
                240,
                &mut rgba_ptr,
                &mut rgba_len,
                &mut out_w,
                &mut out_h,
            )
        },
        FfiStatus::NullPointer as i32
    );
    assert_eq!(
        unsafe {
            browser_app_render_viewport_rgba(
                handle,
                0,
                240,
                &mut rgba_ptr,
                &mut rgba_len,
                &mut out_w,
                &mut out_h,
            )
        },
        FfiStatus::InvalidArgument as i32
    );
    assert_eq!(
        unsafe { browser_app_bytes_free(ptr::null_mut(), 0) },
        FfiStatus::NullPointer as i32
    );
    assert_eq!(
        unsafe {
            browser_app_scroll_viewport(
                ptr::null_mut(),
                0.0,
                40.0,
                ptr::null_mut(),
                ptr::null_mut(),
            )
        },
        FfiStatus::NullPointer as i32
    );
    assert_eq!(
        unsafe {
            browser_app_scroll_viewport(handle, 0.0, f32::NAN, ptr::null_mut(), ptr::null_mut())
        },
        FfiStatus::InvalidArgument as i32
    );

    // 4. Render initial RGBA frame at 320x240.
    assert_eq!(
        unsafe {
            browser_app_render_viewport_rgba(
                handle,
                320,
                240,
                &mut rgba_ptr,
                &mut rgba_len,
                &mut out_w,
                &mut out_h,
            )
        },
        FfiStatus::Ok as i32
    );
    assert!(!rgba_ptr.is_null());
    assert!(out_w > 0 && out_h > 0);
    assert_eq!(rgba_len, (out_w as usize) * (out_h as usize) * 4);
    let before_bytes = unsafe { std::slice::from_raw_parts(rgba_ptr, rgba_len) }.to_vec();
    assert!(
        before_bytes.iter().any(|&b| b != 0),
        "rendered RGBA pixels must be non-empty"
    );
    assert_eq!(
        unsafe { browser_app_bytes_free(rgba_ptr, rgba_len) },
        FfiStatus::Ok as i32
    );

    // 5. Scroll down and verify scroll_y advances and RGBA pixels change.
    let mut scroll_x: f32 = -1.0;
    let mut scroll_y: f32 = -1.0;
    assert_eq!(
        unsafe { browser_app_scroll_viewport(handle, 0.0, 120.0, &mut scroll_x, &mut scroll_y) },
        FfiStatus::Ok as i32
    );
    assert!(
        scroll_y > 0.0,
        "scrolling down a tall page must advance scroll_y"
    );

    rgba_ptr = ptr::null_mut();
    rgba_len = 0;
    out_w = 0;
    out_h = 0;
    assert_eq!(
        unsafe {
            browser_app_render_viewport_rgba(
                handle,
                320,
                240,
                &mut rgba_ptr,
                &mut rgba_len,
                &mut out_w,
                &mut out_h,
            )
        },
        FfiStatus::Ok as i32
    );
    assert!(!rgba_ptr.is_null());
    let after_bytes = unsafe { std::slice::from_raw_parts(rgba_ptr, rgba_len) }.to_vec();
    assert_eq!(
        unsafe { browser_app_bytes_free(rgba_ptr, rgba_len) },
        FfiStatus::Ok as i32
    );
    assert_ne!(
        before_bytes, after_bytes,
        "scrolling must change the rendered RGBA viewport pixels"
    );

    assert_eq!(unsafe { browser_app_destroy(handle) }, FfiStatus::Ok as i32);
}

#[test]
fn ffi_scroll_render_resize_and_media_preferences_resync_accessibility_snapshot() {
    use crate::{
        browser_app_accessibility_snapshot_json, browser_app_bytes_free,
        browser_app_render_viewport_rgba, browser_app_scroll_viewport,
    };

    let mut handle: *mut BrowserAppHandle = ptr::null_mut();
    assert_eq!(
        unsafe {
            browser_app_create(
                BROWSER_APP_HOST_ANDROID,
                BROWSER_APP_MODE_GUI,
                360,
                240,
                2.0,
                &mut handle,
            )
        },
        FfiStatus::Ok as i32
    );
    assert!(!handle.is_null());

    let take_snapshot = |h: *mut BrowserAppHandle| -> serde_json::Value {
        let mut out_json: *mut c_char = ptr::null_mut();
        assert_eq!(
            unsafe { browser_app_accessibility_snapshot_json(h, &mut out_json) },
            FfiStatus::Ok as i32
        );
        assert!(!out_json.is_null());
        let text = unsafe { CStr::from_ptr(out_json) }
            .to_str()
            .expect("UTF-8 snapshot JSON")
            .to_owned();
        assert_eq!(
            unsafe { browser_app_string_free(out_json) },
            FfiStatus::Ok as i32
        );
        serde_json::from_str(&text).expect("valid JSON")
    };

    let mut html = String::from("<html><head><title>FFI Scroll</title></head><body><main>");
    for i in 0..30 {
        html.push_str(&format!("<p style=\"height: 40px;\">Row {i}</p>"));
    }
    html.push_str("<button style=\"height: 40px;\">Tail</button></main></body></html>");
    unsafe { &mut *handle }
        .app
        .web_engine_mut()
        .load_html("https://ffi-scroll.example", &html);
    unsafe { &mut *handle }.app.sync_viewport_accessibility();

    let snapshot_before = take_snapshot(handle);
    assert_eq!(snapshot_before["viewport_subtree"]["scroll_y"], 0.0);
    assert!(
        snapshot_before["viewport_subtree"]["max_scroll_y"]
            .as_f64()
            .unwrap_or(0.0)
            > 100.0
    );

    // 1. Scroll via FFI and verify snapshot reflects scroll_y without manual resync.
    let mut sx: f32 = 0.0;
    let mut sy: f32 = 0.0;
    assert_eq!(
        unsafe { browser_app_scroll_viewport(handle, 0.0, 120.0, &mut sx, &mut sy) },
        FfiStatus::Ok as i32
    );
    assert!((sy - 120.0).abs() < 0.01);

    let snapshot_scrolled = take_snapshot(handle);
    assert!(
        (snapshot_scrolled["viewport_subtree"]["scroll_y"]
            .as_f64()
            .unwrap_or(-1.0)
            - 120.0)
            .abs()
            < 0.01
    );

    // 2. Render at a taller size via FFI and verify scroll_y re-clamps in snapshot.
    let mut rgba_ptr: *mut u8 = ptr::null_mut();
    let mut rgba_len: usize = 0;
    let mut out_w: u32 = 0;
    let mut out_h: u32 = 0;
    assert_eq!(
        unsafe {
            browser_app_render_viewport_rgba(
                handle,
                360,
                3000,
                &mut rgba_ptr,
                &mut rgba_len,
                &mut out_w,
                &mut out_h,
            )
        },
        FfiStatus::Ok as i32
    );
    assert_eq!(
        unsafe { browser_app_bytes_free(rgba_ptr, rgba_len) },
        FfiStatus::Ok as i32
    );
    let snapshot_resized = take_snapshot(handle);
    assert_eq!(snapshot_resized["viewport_subtree"]["scroll_y"], 0.0);
    assert_eq!(snapshot_resized["viewport_subtree"]["max_scroll_y"], 0.0);

    // 3. Update media preferences via FFI and verify snapshot remains synced.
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
    let snapshot_media = take_snapshot(handle);
    assert_eq!(snapshot_media["prefers_reduced_motion"], true);
    assert!(snapshot_media["viewport_subtree"].is_object());

    assert_eq!(unsafe { browser_app_destroy(handle) }, FfiStatus::Ok as i32);
}

#[test]
fn viewport_zoom_ffi_clamps_validates_inputs_and_syncs_accessibility() {
    use crate::{
        browser_app_accessibility_snapshot_json, browser_app_scroll_viewport,
        browser_app_set_viewport_zoom,
    };

    // Null handle rejected with NullPointer and out-param zeroed.
    let mut applied: f32 = 9.0;
    assert_eq!(
        unsafe { browser_app_set_viewport_zoom(ptr::null_mut(), 2.0, &mut applied) },
        FfiStatus::NullPointer as i32
    );
    assert_eq!(applied, 0.0);

    let mut handle: *mut BrowserAppHandle = ptr::null_mut();
    assert_eq!(
        unsafe {
            browser_app_create(
                BROWSER_APP_HOST_ANDROID,
                BROWSER_APP_MODE_GUI,
                360,
                640,
                2.0,
                &mut handle,
            )
        },
        FfiStatus::Ok as i32
    );

    // Invalid non-finite and non-positive zoom values rejected with InvalidArgument.
    for invalid in [0.0f32, -1.0f32, f32::NAN, f32::INFINITY, f32::NEG_INFINITY] {
        applied = 9.0;
        assert_eq!(
            unsafe { browser_app_set_viewport_zoom(handle, invalid, &mut applied) },
            FfiStatus::InvalidArgument as i32
        );
        assert_eq!(applied, 0.0);
    }

    // Load a page with a button so we can verify scaled accessibility bounds and 2D scroll.
    unsafe { &mut *handle }.app.web_engine_mut().load_html(
        "https://zoom-ffi.example",
        r#"<html><body><main style="width: 360px; height: 640px;">
            <button style="width: 120px; height: 48px;">Action</button>
        </main></body></html>"#,
    );
    unsafe { &mut *handle }.app.sync_viewport_accessibility();

    // Clamping lower bound (0.1 -> 0.5) and upper bound (8.0 -> 4.0).
    assert_eq!(
        unsafe { browser_app_set_viewport_zoom(handle, 0.1, &mut applied) },
        FfiStatus::Ok as i32
    );
    assert!((applied - 0.5).abs() < f32::EPSILON);

    assert_eq!(
        unsafe { browser_app_set_viewport_zoom(handle, 8.0, &mut applied) },
        FfiStatus::Ok as i32
    );
    assert!((applied - 4.0).abs() < f32::EPSILON);

    // Optional NULL out_zoom_factor succeeds cleanly.
    assert_eq!(
        unsafe { browser_app_set_viewport_zoom(handle, 2.0, ptr::null_mut()) },
        FfiStatus::Ok as i32
    );

    // Horizontal scrolling works when zoomed to 2.0x.
    let mut sx: f32 = 0.0;
    let mut sy: f32 = 0.0;
    assert_eq!(
        unsafe { browser_app_scroll_viewport(handle, 50.0, 40.0, &mut sx, &mut sy) },
        FfiStatus::Ok as i32
    );
    assert!(sx > 0.0);
    assert!(sy > 0.0);

    // Accessibility snapshot reflects updated zoomed scroll offsets.
    let mut snap_ptr: *mut c_char = ptr::null_mut();
    assert_eq!(
        unsafe { browser_app_accessibility_snapshot_json(handle, &mut snap_ptr) },
        FfiStatus::Ok as i32
    );
    let snap_str = unsafe { CStr::from_ptr(snap_ptr) }
        .to_str()
        .expect("valid utf8 snapshot");
    let snap: serde_json::Value = serde_json::from_str(snap_str).expect("valid snapshot json");
    assert!(
        snap["viewport_subtree"]["max_scroll_x"]
            .as_f64()
            .unwrap_or(0.0)
            > 0.0
    );
    assert!(snap["viewport_subtree"]["scroll_x"].as_f64().unwrap_or(0.0) > 0.0);
    assert_eq!(
        unsafe { browser_app_string_free(snap_ptr) },
        FfiStatus::Ok as i32
    );
    assert_eq!(unsafe { browser_app_destroy(handle) }, FfiStatus::Ok as i32);
}

fn read_ui_snapshot_json(
    handle: *const BrowserAppHandle,
    include_tabs: u32,
    include_a11y: u32,
    last_a11y_revision: u64,
) -> serde_json::Value {
    let mut json_ptr: *mut c_char = ptr::null_mut();
    let status = unsafe {
        crate::browser_app_ui_snapshot_json(
            handle,
            include_tabs,
            include_a11y,
            last_a11y_revision,
            &mut json_ptr,
        )
    };
    assert_eq!(status, FfiStatus::Ok as i32);
    assert!(!json_ptr.is_null());
    let text = unsafe { CStr::from_ptr(json_ptr) }
        .to_str()
        .expect("ui snapshot must be valid UTF-8")
        .to_owned();
    assert_eq!(
        unsafe { browser_app_string_free(json_ptr) },
        FfiStatus::Ok as i32
    );
    serde_json::from_str(&text).expect("ui snapshot must be valid JSON")
}

#[test]
fn ui_snapshot_json_null_guards_and_conditional_payload_gating() {
    let mut out_json: *mut c_char = ptr::dangling_mut();
    assert_eq!(
        unsafe { crate::browser_app_ui_snapshot_json(ptr::null(), 0, 0, 0, &mut out_json) },
        FfiStatus::NullPointer as i32
    );
    assert!(out_json.is_null());
    assert_eq!(
        unsafe { crate::browser_app_ui_snapshot_json(ptr::null(), 1, 1, 0, ptr::null_mut()) },
        FfiStatus::NullPointer as i32
    );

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
    assert_eq!(
        unsafe { crate::browser_app_ui_snapshot_json(handle, 0, 0, 0, ptr::null_mut()) },
        FfiStatus::NullPointer as i32
    );

    // 1. Minimal refresh right after create (include_tabs = 0, include_a11y = 0, last_a11y_revision = 0).
    let minimal = read_ui_snapshot_json(handle, 0, 0, 0);
    assert_eq!(minimal["tab_count"].as_u64(), Some(1));
    assert!(minimal["active_tab"].is_object());
    assert_eq!(minimal["can_go_back"].as_bool(), Some(false));
    assert_eq!(minimal["can_go_forward"].as_bool(), Some(false));
    assert_eq!(minimal["is_loading"].as_bool(), Some(false));
    assert_eq!(minimal["handoff"]["mode"].as_str(), Some("human"));
    assert_eq!(
        minimal["handoff"]["mode_code"].as_u64(),
        Some(u64::from(crate::BROWSER_APP_HANDOFF_HUMAN))
    );
    assert_eq!(minimal["a11y_revision"].as_u64(), Some(0));
    assert_eq!(minimal["a11y_unchanged"].as_bool(), Some(false));
    assert!(minimal.get("tabs").is_none());
    assert!(minimal.get("accessibility").is_none());

    // Mutate state once so accessibility_snapshot_revision advances to >= 1.
    assert_eq!(
        unsafe { browser_app_handle_viewport_resize(handle, 412, 915, 2.5, 0, 0, 0, 0) },
        FfiStatus::Ok as i32
    );
    let rev1 = read_ui_snapshot_json(handle, 0, 0, 0)["a11y_revision"]
        .as_u64()
        .expect("a11y_revision present");
    assert!(rev1 >= 1);

    // 2. Include tabs only with matching revision -> "tabs" present, "accessibility" omitted, a11y_unchanged = true.
    let tabs_only = read_ui_snapshot_json(handle, 1, 0, rev1);
    assert_eq!(tabs_only["tabs"].as_array().map(Vec::len), Some(1));
    assert!(tabs_only.get("accessibility").is_none());
    assert_eq!(tabs_only["a11y_revision"].as_u64(), Some(rev1));
    assert_eq!(tabs_only["a11y_unchanged"].as_bool(), Some(true));

    // 3. Include a11y with last_a11y_revision = 0 -> "accessibility" serialized, "tabs" omitted.
    let with_a11y = read_ui_snapshot_json(handle, 0, 1, 0);
    assert!(with_a11y.get("tabs").is_none());
    assert!(with_a11y["accessibility"].is_object());
    assert_eq!(with_a11y["a11y_revision"].as_u64(), Some(rev1));
    assert_eq!(with_a11y["a11y_unchanged"].as_bool(), Some(false));

    // 4. Repeated read with matching revision -> a11y_unchanged = true and "accessibility" omitted.
    let unchanged = read_ui_snapshot_json(handle, 0, 1, rev1);
    assert!(unchanged.get("accessibility").is_none());
    assert_eq!(unchanged["a11y_revision"].as_u64(), Some(rev1));
    assert_eq!(unchanged["a11y_unchanged"].as_bool(), Some(true));

    assert_eq!(unsafe { browser_app_destroy(handle) }, FfiStatus::Ok as i32);
}

#[test]
fn ui_snapshot_json_bumps_revision_across_mutating_ffi_calls() {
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

    let mut prev_rev = read_ui_snapshot_json(handle, 0, 1, 0)["a11y_revision"]
        .as_u64()
        .expect("initial revision");

    let assert_bumped = |handle: *const BrowserAppHandle, prev: &mut u64, label: &str| {
        let snap = read_ui_snapshot_json(handle, 0, 1, *prev);
        let next_rev = snap["a11y_revision"].as_u64().expect("next revision");
        assert!(
            next_rev > *prev,
            "{label} should increment a11y_revision ({prev} -> {next_rev})"
        );
        assert_eq!(
            snap["a11y_unchanged"].as_bool(),
            Some(false),
            "{label} should mark a11y_unchanged=false"
        );
        assert!(
            snap["accessibility"].is_object(),
            "{label} should include updated accessibility snapshot"
        );
        *prev = next_rev;

        // Immediately re-reading with the new revision must report unchanged.
        let cached = read_ui_snapshot_json(handle, 0, 1, *prev);
        assert_eq!(cached["a11y_unchanged"].as_bool(), Some(true));
        assert!(cached.get("accessibility").is_none());
    };

    // Open tab
    let url = CString::new("https://example.com").expect("valid cstr");
    let mut new_tab_id = 0u64;
    assert_eq!(
        unsafe { browser_app_open_tab(handle, url.as_ptr(), &mut new_tab_id) },
        FfiStatus::Ok as i32
    );
    assert_bumped(handle, &mut prev_rev, "browser_app_open_tab");

    // Hot-swap execution mode
    assert_eq!(
        unsafe { browser_app_hot_swap_mode(handle, BROWSER_APP_MODE_HEADLESS) },
        FfiStatus::Ok as i32
    );
    assert_bumped(handle, &mut prev_rev, "browser_app_hot_swap_mode");

    // Emergency stop
    assert_eq!(
        unsafe { crate::browser_app_emergency_stop(handle) },
        FfiStatus::Ok as i32
    );
    assert_bumped(handle, &mut prev_rev, "browser_app_emergency_stop");

    // Media preferences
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
    assert_bumped(handle, &mut prev_rev, "browser_app_set_media_preferences");

    // Font scale
    assert_eq!(
        unsafe { browser_app_set_font_scale(handle, 1.5) },
        FfiStatus::Ok as i32
    );
    assert_bumped(handle, &mut prev_rev, "browser_app_set_font_scale");

    // Viewport resize
    assert_eq!(
        unsafe { browser_app_handle_viewport_resize(handle, 800, 1280, 2.0, 24, 16, 0, 0) },
        FfiStatus::Ok as i32
    );
    assert_bumped(handle, &mut prev_rev, "browser_app_handle_viewport_resize");

    // Scroll & zoom
    assert_eq!(
        unsafe {
            crate::browser_app_scroll_viewport(handle, 0.0, 10.0, ptr::null_mut(), ptr::null_mut())
        },
        FfiStatus::Ok as i32
    );
    assert_bumped(handle, &mut prev_rev, "browser_app_scroll_viewport");

    assert_eq!(
        unsafe { crate::browser_app_set_viewport_zoom(handle, 1.5, ptr::null_mut()) },
        FfiStatus::Ok as i32
    );
    assert_bumped(handle, &mut prev_rev, "browser_app_set_viewport_zoom");

    // Close tab
    assert_eq!(
        unsafe { browser_app_close_tab(handle, new_tab_id) },
        FfiStatus::Ok as i32
    );
    assert_bumped(handle, &mut prev_rev, "browser_app_close_tab");

    assert_eq!(unsafe { browser_app_destroy(handle) }, FfiStatus::Ok as i32);
}

#[test]
fn ui_snapshot_json_bumps_revision_for_media_edit_and_tab_context_calls() {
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

    let initial = read_ui_snapshot_json(handle, 0, 1, 0);
    let active_tab_id = initial["active_tab"]["id"]
        .as_u64()
        .expect("active tab id present");
    let mut prev_rev = initial["a11y_revision"].as_u64().expect("initial revision");

    let assert_bumped = |handle: *const BrowserAppHandle, prev: &mut u64, label: &str| {
        let snap = read_ui_snapshot_json(handle, 0, 1, *prev);
        let next_rev = snap["a11y_revision"].as_u64().expect("next revision");
        assert!(
            next_rev > *prev,
            "{label} should increment a11y_revision ({prev} -> {next_rev})"
        );
        assert_eq!(
            snap["a11y_unchanged"].as_bool(),
            Some(false),
            "{label} should mark a11y_unchanged=false"
        );
        assert!(
            snap["accessibility"].is_object(),
            "{label} should include updated accessibility snapshot"
        );
        *prev = next_rev;

        let cached = read_ui_snapshot_json(handle, 0, 1, *prev);
        assert_eq!(cached["a11y_unchanged"].as_bool(), Some(true));
        assert!(cached.get("accessibility").is_none());
    };

    // 1a. browser_app_edit_captured_media_json (Ok path: 1x1 raw RGBA -> PNG)
    let ok_req = CString::new(
        r#"{"payload_base64":"/wAA/w==","source_format":"raw_rgba","source_width":1,"source_height":1,"target_format":"png"}"#,
    )
    .expect("valid cstr");
    let mut out_json: *mut c_char = ptr::null_mut();
    assert_eq!(
        unsafe {
            crate::browser_app_edit_captured_media_json(handle, ok_req.as_ptr(), &mut out_json)
        },
        FfiStatus::Ok as i32
    );
    assert!(!out_json.is_null());
    assert_eq!(
        unsafe { browser_app_string_free(out_json) },
        FfiStatus::Ok as i32
    );
    assert_bumped(
        handle,
        &mut prev_rev,
        "browser_app_edit_captured_media_json (Ok)",
    );

    // 1b. browser_app_edit_captured_media_json (Err::TaintDenied path: mp4 on Android host)
    let denied_req = CString::new(
        r#"{"payload_base64":"/wAA/w==","source_format":"raw_rgba","source_width":1,"source_height":1,"target_format":"mp4"}"#,
    )
    .expect("valid cstr");
    let mut denied_json: *mut c_char = ptr::null_mut();
    assert_eq!(
        unsafe {
            crate::browser_app_edit_captured_media_json(
                handle,
                denied_req.as_ptr(),
                &mut denied_json,
            )
        },
        FfiStatus::Ok as i32
    );
    assert!(!denied_json.is_null());
    assert_eq!(
        unsafe { browser_app_string_free(denied_json) },
        FfiStatus::Ok as i32
    );
    assert_bumped(
        handle,
        &mut prev_rev,
        "browser_app_edit_captured_media_json (TaintDenied)",
    );

    // 1c. browser_app_edit_captured_media_json (Err::Protocol path: missing capture_id)
    let missing_capture_req =
        CString::new(r#"{"capture_id":"missing-capture","target_format":"png"}"#)
            .expect("valid cstr");
    let mut err_json: *mut c_char = ptr::null_mut();
    assert_eq!(
        unsafe {
            crate::browser_app_edit_captured_media_json(
                handle,
                missing_capture_req.as_ptr(),
                &mut err_json,
            )
        },
        FfiStatus::InvalidArgument as i32
    );
    assert!(err_json.is_null());
    assert_bumped(
        handle,
        &mut prev_rev,
        "browser_app_edit_captured_media_json (Protocol error)",
    );

    // 2a. browser_app_set_tab_context_mode -> UnifiedShared
    let risk_ack = CString::new("I acknowledge unified shared context risks").expect("valid cstr");
    assert_eq!(
        unsafe {
            crate::browser_app_set_tab_context_mode(
                handle,
                active_tab_id,
                crate::BROWSER_APP_TAB_CONTEXT_UNIFIED_SHARED,
                risk_ack.as_ptr(),
            )
        },
        FfiStatus::Ok as i32
    );
    assert_bumped(
        handle,
        &mut prev_rev,
        "browser_app_set_tab_context_mode (UnifiedShared)",
    );

    // 2b. browser_app_set_tab_context_mode -> DualIsolated
    assert_eq!(
        unsafe {
            crate::browser_app_set_tab_context_mode(
                handle,
                active_tab_id,
                crate::BROWSER_APP_TAB_CONTEXT_DUAL_ISOLATED,
                ptr::null(),
            )
        },
        FfiStatus::Ok as i32
    );
    assert_bumped(
        handle,
        &mut prev_rev,
        "browser_app_set_tab_context_mode (DualIsolated)",
    );

    // 3. browser_app_selective_copy_to_agent
    let setting_key = CString::new("theme").expect("valid cstr");
    let setting_val = CString::new("dark").expect("valid cstr");
    let mut record_json: *mut c_char = ptr::null_mut();
    assert_eq!(
        unsafe {
            crate::browser_app_selective_copy_to_agent(
                handle,
                active_tab_id,
                crate::BROWSER_APP_SELECTIVE_COPY_SETTING,
                setting_key.as_ptr(),
                setting_val.as_ptr(),
                ptr::null(),
                &mut record_json,
            )
        },
        FfiStatus::Ok as i32
    );
    assert!(!record_json.is_null());
    assert_eq!(
        unsafe { browser_app_string_free(record_json) },
        FfiStatus::Ok as i32
    );
    assert_bumped(handle, &mut prev_rev, "browser_app_selective_copy_to_agent");

    assert_eq!(unsafe { browser_app_destroy(handle) }, FfiStatus::Ok as i32);
}

#[test]
fn viewport_zoom_resets_to_1x_across_reload_same_url_tab_switch_and_offline_activation() {
    use std::collections::BTreeMap;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    use browser_app::{
        HttpFetchError, HttpFetcher, HttpRequest, HttpResponse, HttpResponseMetadata,
    };

    use crate::{
        browser_app_accessibility_snapshot_json, browser_app_reload_active_tab,
        browser_app_set_viewport_zoom, browser_app_switch_tab,
    };

    struct StaticHtmlFetcher {
        html: String,
        downgrade_to_http: AtomicBool,
    }

    impl HttpFetcher for StaticHtmlFetcher {
        fn fetch(&self, request: &HttpRequest) -> Result<HttpResponse, HttpFetchError> {
            let final_url = if self.downgrade_to_http.load(Ordering::SeqCst) {
                request.url.replacen("https://", "http://", 1)
            } else {
                request.url.clone()
            };
            Ok(HttpResponse {
                metadata: HttpResponseMetadata {
                    final_url,
                    status_code: 200,
                    content_type: Some("text/html; charset=utf-8".to_owned()),
                    content_language: None,
                    x_robots_tag: None,
                    tdm_reservation: None,
                    tdm_policy: None,
                    headers: BTreeMap::new(),
                    raw_headers: Vec::new(),
                },
                body: self.html.as_bytes().to_vec(),
            })
        }
    }

    let read_a11y_scroll_metrics = |handle: *mut BrowserAppHandle| -> (f64, f64) {
        let mut snap_ptr: *mut c_char = ptr::null_mut();
        assert_eq!(
            unsafe { browser_app_accessibility_snapshot_json(handle, &mut snap_ptr) },
            FfiStatus::Ok as i32
        );
        let snap_str = unsafe { CStr::from_ptr(snap_ptr) }
            .to_str()
            .expect("valid utf8 snapshot")
            .to_owned();
        assert_eq!(
            unsafe { browser_app_string_free(snap_ptr) },
            FfiStatus::Ok as i32
        );
        let snap: serde_json::Value = serde_json::from_str(&snap_str).expect("valid snapshot json");
        let viewport_width = snap["viewport_subtree"]["viewport_rect"]["width"]
            .as_f64()
            .unwrap_or(0.0);
        let max_scroll_x = snap["viewport_subtree"]["max_scroll_x"]
            .as_f64()
            .unwrap_or(0.0);
        let doc_width = viewport_width + max_scroll_x;
        (doc_width, max_scroll_x)
    };

    let page_url = "https://zoom-reset-ffi.example/article";
    let page_html = r#"<html><body><main style="width: 412px; height: 892px;">
        <button style="width: 180px; height: 48px;">Read</button>
    </main></body></html>"#;

    // 1. Online fetcher path: reload and same-URL tab switch both reset 3.0x zoom -> 1.0x.
    let mut handle: *mut BrowserAppHandle = ptr::null_mut();
    assert_eq!(
        unsafe {
            browser_app_create(
                BROWSER_APP_HOST_ANDROID,
                BROWSER_APP_MODE_GUI,
                412,
                892,
                2.0,
                &mut handle,
            )
        },
        FfiStatus::Ok as i32
    );
    let fetcher = Arc::new(StaticHtmlFetcher {
        html: page_html.to_owned(),
        downgrade_to_http: AtomicBool::new(false),
    });
    unsafe { &mut *handle }
        .app
        .with_http_fetcher(Arc::clone(&fetcher) as Arc<dyn HttpFetcher>);

    let c_url = CString::new(page_url).expect("valid url");
    let mut tab1: u64 = 0;
    let mut tab2: u64 = 0;
    assert_eq!(
        unsafe { browser_app_open_tab(handle, c_url.as_ptr(), &mut tab1) },
        FfiStatus::Ok as i32
    );
    assert_eq!(
        unsafe { browser_app_open_tab(handle, c_url.as_ptr(), &mut tab2) },
        FfiStatus::Ok as i32
    );

    let mut applied: f32 = 0.0;
    assert_eq!(
        unsafe { browser_app_set_viewport_zoom(handle, 3.0, &mut applied) },
        FfiStatus::Ok as i32
    );
    assert!((applied - 3.0).abs() < f32::EPSILON);
    let (doc_w_zoomed, max_sx_zoomed) = read_a11y_scroll_metrics(handle);
    assert!(
        (doc_w_zoomed - 1236.0).abs() < 1.0 && (max_sx_zoomed - 824.0).abs() < 1.0,
        "expected 3x zoomed doc_width~1236 and max_scroll_x~824, got ({doc_w_zoomed}, {max_sx_zoomed})"
    );

    // Reload active tab resets 3.0x zoom to 1.0x.
    assert_eq!(
        unsafe { browser_app_reload_active_tab(handle) },
        FfiStatus::Ok as i32
    );
    assert!(
        (unsafe { &*handle }.app.web_engine().viewport_zoom() - 1.0).abs() < f32::EPSILON,
        "reload_active_tab must reset viewport_zoom to 1.0"
    );
    let (doc_w_reloaded, max_sx_reloaded) = read_a11y_scroll_metrics(handle);
    assert!(
        (doc_w_reloaded - 412.0).abs() < 1.0 && max_sx_reloaded.abs() < 0.01,
        "reloaded 1x viewport should have doc_width=412 and max_scroll_x=0, got ({doc_w_reloaded}, {max_sx_reloaded})"
    );

    // Zoom to 3.0x again and switch to Tab 1 (same URL) -> resets to 1.0x.
    assert_eq!(
        unsafe { browser_app_set_viewport_zoom(handle, 3.0, &mut applied) },
        FfiStatus::Ok as i32
    );
    assert_eq!(
        unsafe { browser_app_switch_tab(handle, tab1) },
        FfiStatus::Ok as i32
    );
    assert!(
        (unsafe { &*handle }.app.web_engine().viewport_zoom() - 1.0).abs() < f32::EPSILON,
        "same-URL switch_tab must reset viewport_zoom to 1.0"
    );
    let (doc_w_switched, max_sx_switched) = read_a11y_scroll_metrics(handle);
    assert!(
        (doc_w_switched - 412.0).abs() < 1.0 && max_sx_switched.abs() < 0.01,
        "switched 1x viewport should have doc_width=412 and max_scroll_x=0, got ({doc_w_switched}, {max_sx_switched})"
    );

    // Policy-blocked tab switch (HTTPS->HTTP downgrade) keeps tab1 active and preserves 3.0x zoom.
    assert_eq!(
        unsafe { browser_app_set_viewport_zoom(handle, 3.0, &mut applied) },
        FfiStatus::Ok as i32
    );
    fetcher.downgrade_to_http.store(true, Ordering::SeqCst);
    assert_eq!(
        unsafe { browser_app_switch_tab(handle, tab2) },
        FfiStatus::NavigationBlocked as i32
    );
    assert!(
        (unsafe { &*handle }.app.web_engine().viewport_zoom() - 3.0).abs() < f32::EPSILON,
        "policy-blocked switch_tab must preserve active tab's 3.0x zoom"
    );
    assert_eq!(unsafe { browser_app_destroy(handle) }, FfiStatus::Ok as i32);

    // 2. Offline path (no HTTP fetcher): reload and offline tab activation reset 3.0x zoom -> 1.0x.
    let mut offline_handle: *mut BrowserAppHandle = ptr::null_mut();
    assert_eq!(
        unsafe {
            browser_app_create(
                BROWSER_APP_HOST_ANDROID,
                BROWSER_APP_MODE_GUI,
                412,
                892,
                2.0,
                &mut offline_handle,
            )
        },
        FfiStatus::Ok as i32
    );
    let mut off_tab1: u64 = 0;
    let mut off_tab2: u64 = 0;
    assert_eq!(
        unsafe { browser_app_open_tab(offline_handle, c_url.as_ptr(), &mut off_tab1) },
        FfiStatus::Ok as i32
    );
    assert_eq!(
        unsafe { browser_app_open_tab(offline_handle, c_url.as_ptr(), &mut off_tab2) },
        FfiStatus::Ok as i32
    );
    unsafe { &mut *offline_handle }
        .app
        .web_engine_mut()
        .load_html(page_url, page_html);
    assert_eq!(
        unsafe { browser_app_set_viewport_zoom(offline_handle, 3.0, &mut applied) },
        FfiStatus::Ok as i32
    );
    let reload_status = unsafe { browser_app_reload_active_tab(offline_handle) };
    assert!(
        reload_status == FfiStatus::Ok as i32
            || reload_status == FfiStatus::NavigationFailed as i32
    );
    assert!(
        (unsafe { &*offline_handle }.app.web_engine().viewport_zoom() - 1.0).abs() < f32::EPSILON,
        "offline reload_active_tab must reset viewport_zoom to 1.0"
    );

    assert_eq!(
        unsafe { browser_app_set_viewport_zoom(offline_handle, 3.0, &mut applied) },
        FfiStatus::Ok as i32
    );
    assert_eq!(
        unsafe { browser_app_switch_tab(offline_handle, off_tab1) },
        FfiStatus::Ok as i32
    );
    assert!(
        (unsafe { &*offline_handle }.app.web_engine().viewport_zoom() - 1.0).abs() < f32::EPSILON,
        "offline switch_tab must reset viewport_zoom to 1.0"
    );
    let (_, off_max_sx) = read_a11y_scroll_metrics(offline_handle);
    assert!(
        off_max_sx.abs() < 0.01,
        "offline switched tab should have max_scroll_x == 0.0, got {off_max_sx}"
    );
    assert_eq!(
        unsafe { browser_app_destroy(offline_handle) },
        FfiStatus::Ok as i32
    );
}

#[test]
fn browser_app_enable_experimental_tls_enforces_adr_0005_fail_closed_guard() {
    use browser_app::{TlsBuildChannel, TlsProviderProfile};
    use browser_core::{AuditEventKind, AuditOutcome};

    // Null handle fails closed.
    assert_eq!(
        unsafe { crate::browser_app_enable_experimental_tls(ptr::null_mut(), 1) },
        FfiStatus::NullPointer as i32
    );

    let mut handle: *mut BrowserAppHandle = ptr::null_mut();
    assert_eq!(
        unsafe {
            browser_app_create(
                BROWSER_APP_HOST_ANDROID,
                BROWSER_APP_MODE_HEADLESS,
                390,
                844,
                3.0,
                &mut handle,
            )
        },
        FfiStatus::Ok as i32
    );
    assert!(!handle.is_null());

    // Newly created handle stays offline by default even under `--features net`.
    assert!(!unsafe { &*handle }.app.has_http_fetcher());
    assert_eq!(
        unsafe { &*handle }.app.tls_provider_profile(),
        TlsProviderProfile::PureRustOfflineDefault
    );

    // Invalid opt-in discriminant fails closed.
    assert_eq!(
        unsafe { crate::browser_app_enable_experimental_tls(handle, 2) },
        FfiStatus::InvalidArgument as i32
    );

    // Missing explicit opt-in (0) returns PolicyDenied and records denied AuditRecord.
    assert_eq!(
        unsafe { crate::browser_app_enable_experimental_tls(handle, 0) },
        FfiStatus::PolicyDenied as i32
    );
    assert!(!unsafe { &*handle }.app.has_http_fetcher());

    // Production build channel rejects explicit opt-in with PolicyDenied and records denied AuditRecord.
    unsafe { &mut *handle }.set_tls_build_channel_for_testing(TlsBuildChannel::Production);
    assert_eq!(
        unsafe { crate::browser_app_enable_experimental_tls(handle, 1) },
        FfiStatus::PolicyDenied as i32
    );
    assert!(!unsafe { &*handle }.app.has_http_fetcher());
    assert_eq!(
        unsafe { &*handle }.app.tls_provider_profile(),
        TlsProviderProfile::PureRustOfflineDefault
    );

    // Non-production build channel with explicit opt-in succeeds iff `net` is compiled.
    unsafe { &mut *handle }.set_tls_build_channel_for_testing(TlsBuildChannel::NonProduction);
    let enable_status = unsafe { crate::browser_app_enable_experimental_tls(handle, 1) };
    #[cfg(feature = "net")]
    {
        assert_eq!(enable_status, FfiStatus::Ok as i32);
        assert!(unsafe { &*handle }.app.has_http_fetcher());
        assert_eq!(
            unsafe { &*handle }.app.tls_provider_profile(),
            TlsProviderProfile::PureRustRustCryptoExperimental
        );
        let records = unsafe { &*handle }.app.audit_sink().snapshot();
        assert!(records.iter().any(|rec| {
            rec.event == AuditEventKind::SensitiveAction
                && matches!(rec.outcome, AuditOutcome::Denied { .. })
                && rec.summary.contains("channel=production")
        }));
        assert!(records.iter().any(|rec| {
            rec.event == AuditEventKind::SensitiveAction
                && rec.outcome == AuditOutcome::Allowed
                && rec.summary.contains("enabled experimental Pure-Rust TLS")
        }));
    }
    #[cfg(not(feature = "net"))]
    {
        assert_eq!(enable_status, FfiStatus::FeatureDisabled as i32);
        assert!(!unsafe { &*handle }.app.has_http_fetcher());
        assert_eq!(
            unsafe { &*handle }.app.tls_provider_profile(),
            TlsProviderProfile::PureRustOfflineDefault
        );
        let records = unsafe { &*handle }.app.audit_sink().snapshot();
        assert!(records.iter().any(|rec| {
            rec.event == AuditEventKind::SensitiveAction
                && matches!(rec.outcome, AuditOutcome::Denied { .. })
        }));
    }

    assert_eq!(unsafe { browser_app_destroy(handle) }, FfiStatus::Ok as i32);
}

#[test]
fn ui_snapshot_exposes_network_tls_state_and_ai_mode_renders_distinct_som_frame() {
    use browser_app::TlsBuildChannel;

    let mut handle: *mut BrowserAppHandle = ptr::null_mut();
    assert_eq!(
        unsafe {
            browser_app_create(
                BROWSER_APP_HOST_ANDROID,
                BROWSER_APP_MODE_GUI,
                360,
                640,
                2.0,
                &mut handle,
            )
        },
        FfiStatus::Ok as i32
    );

    // Load a rich HTML page with interactive controls so Human GUI vs AI Agent Headless
    // rendering visibly differ when Set-of-Mark overlays are active in AI Agent mode.
    unsafe { &mut *handle }.app.web_engine_mut().load_html(
        "https://example.org/app",
        r#"<html>
            <head><title>Interactive App</title></head>
            <body style="background: #ffffff;">
                <main style="width: 360px; height: 480px;">
                    <h1>Welcome</h1>
                    <a href="https://example.org/docs" style="display: block; width: 160px; height: 44px;">Docs</a>
                    <button style="display: block; width: 160px; height: 48px;">Continue</button>
                </main>
            </body>
        </html>"#,
    );

    // Verify ui_snapshot_json exposes execution_mode and network TLS status before activation.
    let mut snapshot_ptr: *mut c_char = ptr::null_mut();
    assert_eq!(
        unsafe { crate::browser_app_ui_snapshot_json(handle, 0, 0, 0, &mut snapshot_ptr) },
        FfiStatus::Ok as i32
    );
    let snapshot_before: serde_json::Value = serde_json::from_str(
        unsafe { CStr::from_ptr(snapshot_ptr) }
            .to_str()
            .expect("valid utf8"),
    )
    .expect("valid json");
    assert_eq!(
        unsafe { browser_app_string_free(snapshot_ptr) },
        FfiStatus::Ok as i32
    );
    assert_eq!(snapshot_before["execution_mode"], "gui");
    assert_eq!(snapshot_before["network"]["live_tls_active"], false);
    assert_eq!(
        snapshot_before["network"]["tls_provider_profile"],
        "pure-rust-offline-default"
    );

    // Enable experimental TLS in NonProduction channel and verify snapshot updates under `--features net`.
    unsafe { &mut *handle }.set_tls_build_channel_for_testing(TlsBuildChannel::NonProduction);
    let tls_status = unsafe { crate::browser_app_enable_experimental_tls(handle, 1) };
    let mut snapshot_after_ptr: *mut c_char = ptr::null_mut();
    assert_eq!(
        unsafe { crate::browser_app_ui_snapshot_json(handle, 0, 0, 0, &mut snapshot_after_ptr) },
        FfiStatus::Ok as i32
    );
    let snapshot_after: serde_json::Value = serde_json::from_str(
        unsafe { CStr::from_ptr(snapshot_after_ptr) }
            .to_str()
            .expect("valid utf8"),
    )
    .expect("valid json");
    assert_eq!(
        unsafe { browser_app_string_free(snapshot_after_ptr) },
        FfiStatus::Ok as i32
    );
    #[cfg(feature = "net")]
    {
        assert_eq!(tls_status, FfiStatus::Ok as i32);
        assert_eq!(snapshot_after["network"]["live_tls_active"], true);
        assert_eq!(
            snapshot_after["network"]["tls_provider_profile"],
            "pure-rust-rustcrypto-experimental"
        );
    }
    #[cfg(not(feature = "net"))]
    {
        assert_eq!(tls_status, FfiStatus::FeatureDisabled as i32);
        assert_eq!(snapshot_after["network"]["live_tls_active"], false);
    }

    // Render RGBA frame in Human GUI mode.
    let mut human_ptr: *mut u8 = ptr::null_mut();
    let mut human_len: usize = 0;
    let mut human_w: u32 = 0;
    let mut human_h: u32 = 0;
    assert_eq!(
        unsafe {
            crate::browser_app_render_viewport_rgba(
                handle,
                320,
                320,
                &mut human_ptr,
                &mut human_len,
                &mut human_w,
                &mut human_h,
            )
        },
        FfiStatus::Ok as i32
    );
    let human_bytes = unsafe { std::slice::from_raw_parts(human_ptr, human_len) }.to_vec();
    assert_eq!(
        unsafe { crate::browser_app_bytes_free(human_ptr, human_len) },
        FfiStatus::Ok as i32
    );

    // Hot-swap to Headless AI Agent mode and render again.
    assert_eq!(
        unsafe { browser_app_hot_swap_mode(handle, BROWSER_APP_MODE_HEADLESS) },
        FfiStatus::Ok as i32
    );
    let mut ai_ptr: *mut u8 = ptr::null_mut();
    let mut ai_len: usize = 0;
    let mut ai_w: u32 = 0;
    let mut ai_h: u32 = 0;
    assert_eq!(
        unsafe {
            crate::browser_app_render_viewport_rgba(
                handle,
                320,
                320,
                &mut ai_ptr,
                &mut ai_len,
                &mut ai_w,
                &mut ai_h,
            )
        },
        FfiStatus::Ok as i32
    );
    let ai_bytes = unsafe { std::slice::from_raw_parts(ai_ptr, ai_len) }.to_vec();
    assert_eq!(
        unsafe { crate::browser_app_bytes_free(ai_ptr, ai_len) },
        FfiStatus::Ok as i32
    );

    assert_eq!((human_w, human_h), (ai_w, ai_h));
    assert_ne!(
        human_bytes, ai_bytes,
        "AI Agent Headless mode must render Set-of-Mark overlays distinct from Human GUI mode"
    );

    assert_eq!(unsafe { browser_app_destroy(handle) }, FfiStatus::Ok as i32);
}

#[test]
fn adblock_ffi_guards_status_summary_and_live_toggle() {
    use browser_app::WebEngineBackend;

    // Null handle rejected fail-closed.
    assert_eq!(
        unsafe { crate::browser_app_set_adblock_enabled(ptr::null_mut(), 0) },
        FfiStatus::NullPointer as i32
    );
    assert_eq!(
        unsafe { crate::browser_app_set_adblock_enabled(ptr::null_mut(), 1) },
        FfiStatus::NullPointer as i32
    );

    let mut handle: *mut BrowserAppHandle = ptr::null_mut();
    assert_eq!(
        unsafe {
            browser_app_create(
                BROWSER_APP_HOST_ANDROID,
                BROWSER_APP_MODE_GUI,
                412,
                915,
                2.625,
                &mut handle,
            )
        },
        FfiStatus::Ok as i32
    );
    assert!(!handle.is_null());

    // Invalid discriminants rejected fail-closed.
    assert_eq!(
        unsafe { crate::browser_app_set_adblock_enabled(handle, 2) },
        FfiStatus::InvalidArgument as i32
    );
    assert_eq!(
        unsafe { crate::browser_app_set_adblock_enabled(handle, u32::MAX) },
        FfiStatus::InvalidArgument as i32
    );

    let read_summary = |h: *const BrowserAppHandle| -> AppStatusSummary {
        let mut json_ptr: *mut c_char = ptr::null_mut();
        assert_eq!(
            unsafe { browser_app_status_summary_json(h, &mut json_ptr) },
            FfiStatus::Ok as i32
        );
        let parsed: AppStatusSummary = serde_json::from_str(
            unsafe { CStr::from_ptr(json_ptr) }
                .to_str()
                .expect("status summary must be valid UTF-8"),
        )
        .expect("status summary must parse as AppStatusSummary");
        assert_eq!(
            unsafe { browser_app_string_free(json_ptr) },
            FfiStatus::Ok as i32
        );
        parsed
    };

    let initial = read_summary(handle);
    assert_eq!(initial.adblock_available, cfg!(feature = "adblock"));
    assert!(!initial.adblock_enabled);
    assert!(!unsafe { &*handle }.app.web_engine().adblock_enabled());

    #[cfg(feature = "adblock")]
    {
        assert_eq!(
            unsafe { crate::browser_app_set_adblock_enabled(handle, 1) },
            FfiStatus::Ok as i32
        );
        let enabled_summary = read_summary(handle);
        assert!(enabled_summary.adblock_available);
        assert!(enabled_summary.adblock_enabled);
        assert!(unsafe { &*handle }.app.web_engine().adblock_enabled());

        // Live toggle off returns Ok and disables PureRustWebEngine blocking immediately.
        assert_eq!(
            unsafe { crate::browser_app_set_adblock_enabled(handle, 0) },
            FfiStatus::Ok as i32
        );
        let disabled_summary = read_summary(handle);
        assert!(disabled_summary.adblock_available);
        assert!(!disabled_summary.adblock_enabled);
        assert!(!unsafe { &*handle }.app.web_engine().adblock_enabled());
    }

    #[cfg(not(feature = "adblock"))]
    {
        let before_audit_len = unsafe { &*handle }.app.audit_sink().snapshot().len();
        assert_eq!(
            unsafe { crate::browser_app_set_adblock_enabled(handle, 1) },
            FfiStatus::InvalidArgument as i32
        );
        let after_denied = read_summary(handle);
        assert!(!after_denied.adblock_available);
        assert!(!after_denied.adblock_enabled);
        assert!(!unsafe { &*handle }.app.web_engine().adblock_enabled());
        assert!(
            unsafe { &*handle }.app.audit_sink().snapshot().len() > before_audit_len,
            "denying adblock enable without adblock feature must record an audit entry"
        );

        // Disabling adblock when already off remains idempotent and succeeds.
        assert_eq!(
            unsafe { crate::browser_app_set_adblock_enabled(handle, 0) },
            FfiStatus::Ok as i32
        );
        let still_disabled = read_summary(handle);
        assert!(!still_disabled.adblock_available);
        assert!(!still_disabled.adblock_enabled);
    }

    assert_eq!(unsafe { browser_app_destroy(handle) }, FfiStatus::Ok as i32);
}

#[cfg(all(feature = "adblock", feature = "persistence"))]
#[test]
fn adblock_ffi_toggle_persists_across_profile_restart() {
    let unique = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let profile_dir = std::env::temp_dir().join(format!(
        "rust_browser_ffi_adblock_profile_{}_{}",
        std::process::id(),
        unique
    ));
    std::fs::create_dir_all(&profile_dir).expect("temp profile dir should be created");
    let profile_cstr =
        CString::new(profile_dir.to_string_lossy().as_ref()).expect("valid UTF-8 path");

    let mut handle: *mut BrowserAppHandle = ptr::null_mut();
    assert_eq!(
        unsafe {
            crate::browser_app_create_with_profile(
                BROWSER_APP_HOST_ANDROID,
                BROWSER_APP_MODE_GUI,
                412,
                915,
                2.625,
                profile_cstr.as_ptr(),
                &mut handle,
            )
        },
        FfiStatus::Ok as i32
    );
    assert_eq!(
        unsafe { crate::browser_app_set_adblock_enabled(handle, 1) },
        FfiStatus::Ok as i32
    );
    assert_eq!(unsafe { browser_app_destroy(handle) }, FfiStatus::Ok as i32);

    // Reopen the same profile and verify adblock_enabled persisted in config.toml.
    let mut reopened: *mut BrowserAppHandle = ptr::null_mut();
    assert_eq!(
        unsafe {
            crate::browser_app_create_with_profile(
                BROWSER_APP_HOST_ANDROID,
                BROWSER_APP_MODE_GUI,
                412,
                915,
                2.625,
                profile_cstr.as_ptr(),
                &mut reopened,
            )
        },
        FfiStatus::Ok as i32
    );
    let mut json_ptr: *mut c_char = ptr::null_mut();
    assert_eq!(
        unsafe { browser_app_status_summary_json(reopened, &mut json_ptr) },
        FfiStatus::Ok as i32
    );
    let parsed: AppStatusSummary = serde_json::from_str(
        unsafe { CStr::from_ptr(json_ptr) }
            .to_str()
            .expect("valid UTF-8"),
    )
    .expect("valid AppStatusSummary JSON");
    assert!(parsed.adblock_available);
    assert!(parsed.adblock_enabled);
    assert_eq!(
        unsafe { browser_app_string_free(json_ptr) },
        FfiStatus::Ok as i32
    );
    assert_eq!(
        unsafe { browser_app_destroy(reopened) },
        FfiStatus::Ok as i32
    );
    let _ = std::fs::remove_dir_all(&profile_dir);
}

#[test]
fn update_viewport_geometry_json_is_idempotent_and_preserves_steady_state_a11y_revision() {
    use crate::{
        BROWSER_APP_ORIENTATION_LANDSCAPE, BROWSER_APP_ORIENTATION_PORTRAIT,
        browser_app_bytes_free, browser_app_render_viewport_rgba,
        browser_app_update_viewport_geometry_json,
    };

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
    assert!(!handle.is_null());

    let call_geometry = |handle: *mut BrowserAppHandle,
                         width: u32,
                         height: u32,
                         dpr: f32,
                         safe_top: u32,
                         safe_right: u32,
                         safe_bottom: u32,
                         safe_left: u32,
                         orientation: u32|
     -> serde_json::Value {
        let mut geom_ptr: *mut c_char = ptr::null_mut();
        assert_eq!(
            unsafe {
                browser_app_update_viewport_geometry_json(
                    handle,
                    width,
                    height,
                    dpr,
                    safe_top,
                    safe_right,
                    safe_bottom,
                    safe_left,
                    orientation,
                    &mut geom_ptr,
                )
            },
            FfiStatus::Ok as i32
        );
        assert!(!geom_ptr.is_null());
        let text = unsafe { CStr::from_ptr(geom_ptr) }
            .to_str()
            .expect("valid UTF-8 geometry JSON")
            .to_owned();
        assert_eq!(
            unsafe { browser_app_string_free(geom_ptr) },
            FfiStatus::Ok as i32
        );
        serde_json::from_str(&text).expect("valid geometry JSON")
    };

    let call_render = |handle: *mut BrowserAppHandle, width: u32, height: u32| -> (u32, u32) {
        let mut rgba_ptr: *mut u8 = ptr::null_mut();
        let mut rgba_len: usize = 0;
        let mut out_w: u32 = 0;
        let mut out_h: u32 = 0;
        assert_eq!(
            unsafe {
                browser_app_render_viewport_rgba(
                    handle,
                    width,
                    height,
                    &mut rgba_ptr,
                    &mut rgba_len,
                    &mut out_w,
                    &mut out_h,
                )
            },
            FfiStatus::Ok as i32
        );
        assert!(!rgba_ptr.is_null());
        assert_eq!(rgba_len, (out_w as usize) * (out_h as usize) * 4);
        assert_eq!(
            unsafe { browser_app_bytes_free(rgba_ptr, rgba_len) },
            FfiStatus::Ok as i32
        );
        (out_w, out_h)
    };

    // 1. Initial identical geometry call right after create is a no-op (a11y_revision stays 0).
    let initial_geom = call_geometry(
        handle,
        412,
        915,
        2.5,
        0,
        0,
        0,
        0,
        BROWSER_APP_ORIENTATION_PORTRAIT,
    );
    assert_eq!(initial_geom["orientation"], "portrait");
    assert_eq!(initial_geom["layout"]["viewport"]["width"], 412);
    assert_eq!(initial_geom["layout"]["viewport"]["height"], 915);
    let rev_after_initial = unsafe { handle.as_ref() }
        .expect("non-null handle")
        .accessibility_snapshot_revision;
    assert_eq!(rev_after_initial, 0);

    // 2. First real safe-area update + content-height render establishes steady state.
    let safe_geom = call_geometry(
        handle,
        412,
        915,
        2.5,
        24,
        0,
        16,
        0,
        BROWSER_APP_ORIENTATION_PORTRAIT,
    );
    assert_eq!(safe_geom["layout"]["safe_area"]["top"], 24);
    assert_eq!(safe_geom["layout"]["safe_area"]["bottom"], 16);
    let (rendered_w, rendered_h) = call_render(handle, 412, 740);
    assert_eq!((rendered_w, rendered_h), (412, 740));

    let steady_snap = read_ui_snapshot_json(handle, 0, 1, 0);
    let steady_rev = steady_snap["a11y_revision"]
        .as_u64()
        .expect("steady a11y_revision");
    assert!(steady_rev >= 2);
    assert_eq!(steady_snap["a11y_unchanged"].as_bool(), Some(false));

    // 3. Repeated Android refresh cycles (full-screen geometry 412x915 + content render 412x740)
    // must NOT oscillate engine height, must NOT bump a11y_revision, and must keep a11y_unchanged=true.
    for _ in 0..3 {
        let repeated_geom = call_geometry(
            handle,
            412,
            915,
            2.5,
            24,
            0,
            16,
            0,
            BROWSER_APP_ORIENTATION_PORTRAIT,
        );
        assert_eq!(repeated_geom["orientation"], "portrait");
        assert_eq!(repeated_geom["layout"]["viewport"]["height"], 915);
        let engine_after_geom = unsafe { handle.as_ref() }
            .expect("non-null handle")
            .app
            .web_engine()
            .viewport_metrics();
        assert_eq!(
            (engine_after_geom.width, engine_after_geom.height),
            (412, 740),
            "steady-state geometry update must not oscillate engine height back to full-screen height"
        );

        let (w, h) = call_render(handle, 412, 740);
        assert_eq!((w, h), (412, 740));

        let cached_snap = read_ui_snapshot_json(handle, 0, 1, steady_rev);
        assert_eq!(cached_snap["a11y_revision"].as_u64(), Some(steady_rev));
        assert_eq!(cached_snap["a11y_unchanged"].as_bool(), Some(true));
        assert!(cached_snap.get("accessibility").is_none());
    }

    // 4. Genuine content-height resize (e.g. soft keyboard) must bump a11y_revision.
    let (ime_w, ime_h) = call_render(handle, 412, 420);
    assert_eq!((ime_w, ime_h), (412, 420));
    let after_ime_snap = read_ui_snapshot_json(handle, 0, 1, steady_rev);
    let rev_after_ime = after_ime_snap["a11y_revision"]
        .as_u64()
        .expect("a11y_revision after content resize");
    assert!(rev_after_ime > steady_rev);
    assert_eq!(after_ime_snap["a11y_unchanged"].as_bool(), Some(false));

    // Steady state resumes at the new content height 412x420.
    let _ = call_geometry(
        handle,
        412,
        915,
        2.5,
        24,
        0,
        16,
        0,
        BROWSER_APP_ORIENTATION_PORTRAIT,
    );
    let _ = call_render(handle, 412, 420);
    let cached_after_ime = read_ui_snapshot_json(handle, 0, 1, rev_after_ime);
    assert_eq!(cached_after_ime["a11y_unchanged"].as_bool(), Some(true));

    // 5. Genuine safe-area inset change must bump a11y_revision.
    let _ = call_geometry(
        handle,
        412,
        915,
        2.5,
        24,
        0,
        32,
        0,
        BROWSER_APP_ORIENTATION_PORTRAIT,
    );
    let after_inset_snap = read_ui_snapshot_json(handle, 0, 1, rev_after_ime);
    let rev_after_inset = after_inset_snap["a11y_revision"]
        .as_u64()
        .expect("a11y_revision after safe-area change");
    assert!(rev_after_inset > rev_after_ime);
    assert_eq!(after_inset_snap["a11y_unchanged"].as_bool(), Some(false));

    // 6. Genuine DPR change must bump a11y_revision.
    let _ = call_geometry(
        handle,
        412,
        915,
        3.0,
        24,
        0,
        32,
        0,
        BROWSER_APP_ORIENTATION_PORTRAIT,
    );
    let after_dpr_snap = read_ui_snapshot_json(handle, 0, 1, rev_after_inset);
    let rev_after_dpr = after_dpr_snap["a11y_revision"]
        .as_u64()
        .expect("a11y_revision after DPR change");
    assert!(rev_after_dpr > rev_after_inset);
    assert_eq!(after_dpr_snap["a11y_unchanged"].as_bool(), Some(false));

    // 7. Genuine orientation change must bump a11y_revision, then stabilize on repeat.
    let landscape_geom = call_geometry(
        handle,
        412,
        915,
        3.0,
        0,
        24,
        16,
        24,
        BROWSER_APP_ORIENTATION_LANDSCAPE,
    );
    assert_eq!(landscape_geom["orientation"], "landscape");
    assert_eq!(landscape_geom["layout"]["viewport"]["width"], 915);
    assert_eq!(landscape_geom["layout"]["viewport"]["height"], 412);
    let after_orient_snap = read_ui_snapshot_json(handle, 0, 1, rev_after_dpr);
    let rev_after_orient = after_orient_snap["a11y_revision"]
        .as_u64()
        .expect("a11y_revision after orientation change");
    assert!(rev_after_orient > rev_after_dpr);
    assert_eq!(after_orient_snap["a11y_unchanged"].as_bool(), Some(false));

    // Repeat identical landscape geometry -> idempotent no-op.
    let _ = call_geometry(
        handle,
        412,
        915,
        3.0,
        0,
        24,
        16,
        24,
        BROWSER_APP_ORIENTATION_LANDSCAPE,
    );
    let cached_landscape = read_ui_snapshot_json(handle, 0, 1, rev_after_orient);
    assert_eq!(cached_landscape["a11y_unchanged"].as_bool(), Some(true));

    assert_eq!(unsafe { browser_app_destroy(handle) }, FfiStatus::Ok as i32);
}
