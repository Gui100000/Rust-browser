//! Integration tests for PR #172 `BrowserApp` features exposed through `browser-app-ffi`:
//! 1. Per-tab `TabContextMode::DualIsolated` (default ON) / `UnifiedShared` risk-ack gating,
//!    redacted `TabContextInspection` JSON, and selective Human -> Agent copy.
//! 2. Bidirectional 1,000-character `human_message` in `browser_app_submit_preauth_decision_with_message`
//!    (plus backwards compatibility of `browser_app_submit_preauth_decision`).
//! 3. Active-tab `AgentTranslationOverride` (`DefaultEnglish`, `OriginalLanguage`, and
//!    RFC 5646 BCP-47 validated `UserRequestedLanguage`) round-trips.

use std::ffi::{CStr, CString, c_char};
use std::ptr;

use browser_app::{AgentTranslationOverride, BrowserApp, TranslationTargetLanguage};
use browser_app_ffi::{
    BROWSER_APP_HANDOFF_HUMAN, BROWSER_APP_HANDOFF_WAITING_FOR_HUMAN, BROWSER_APP_HOST_ANDROID,
    BROWSER_APP_HOST_IOS, BROWSER_APP_MODE_GUI, BROWSER_APP_MODE_HEADLESS,
    BROWSER_APP_PREAUTH_ALLOW_FOR_SESSION, BROWSER_APP_PREAUTH_ALLOW_ONCE,
    BROWSER_APP_PREAUTH_ALLOW_PERMANENTLY, BROWSER_APP_PREAUTH_ALLOW_TIMES,
    BROWSER_APP_PREAUTH_DENY, BROWSER_APP_RISK_HIGH, BROWSER_APP_RISK_LOW, BROWSER_APP_RISK_MEDIUM,
    BROWSER_APP_SELECTIVE_COPY_COOKIE, BROWSER_APP_SELECTIVE_COPY_OAUTH_HANDLE,
    BROWSER_APP_SELECTIVE_COPY_SETTING, BROWSER_APP_SELECTIVE_COPY_STORAGE,
    BROWSER_APP_TAB_CONTEXT_DUAL_ISOLATED, BROWSER_APP_TAB_CONTEXT_UNIFIED_SHARED,
    BROWSER_APP_TRANSLATION_OVERRIDE_DEFAULT_ENGLISH,
    BROWSER_APP_TRANSLATION_OVERRIDE_ORIGINAL_LANGUAGE,
    BROWSER_APP_TRANSLATION_OVERRIDE_USER_REQUESTED, BrowserAppHandle, FfiStatus,
    browser_app_active_tab_context_mode, browser_app_close_tab, browser_app_create,
    browser_app_destroy, browser_app_emergency_stop,
    browser_app_get_agent_translation_override_json, browser_app_handoff_mode,
    browser_app_open_tab, browser_app_selective_copy_to_agent,
    browser_app_set_agent_translation_override, browser_app_set_tab_context_mode,
    browser_app_string_free, browser_app_submit_preauth_decision,
    browser_app_submit_preauth_decision_with_message, browser_app_switch_tab,
    browser_app_tab_context_summary_json,
};
use browser_core::TabId;
use browser_ui::AgentTranslationOverrideMode;
use serde_json::Value;

struct HandleGuard(*mut BrowserAppHandle);

impl HandleGuard {
    fn new(host: u32, mode: u32) -> Self {
        let mut handle: *mut BrowserAppHandle = ptr::null_mut();
        let status = unsafe { browser_app_create(host, mode, 390, 844, 3.0, &mut handle) };
        assert_eq!(status, FfiStatus::Ok as i32);
        assert!(!handle.is_null());
        Self(handle)
    }

    fn as_mut_ptr(&mut self) -> *mut BrowserAppHandle {
        self.0
    }

    fn as_ptr(&self) -> *const BrowserAppHandle {
        self.0.cast_const()
    }

    fn app(&self) -> &BrowserApp {
        let handle_ref = unsafe { self.0.as_ref() }.expect("non-null BrowserAppHandle");
        handle_ref.app_for_testing()
    }
}

impl Drop for HandleGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            let _ = unsafe { browser_app_destroy(self.0) };
            self.0 = ptr::null_mut();
        }
    }
}

fn take_json(ptr: *mut c_char) -> Value {
    assert!(!ptr.is_null(), "expected non-null JSON C string pointer");
    let text = unsafe { CStr::from_ptr(ptr) }
        .to_str()
        .expect("FFI JSON string must be valid UTF-8")
        .to_owned();
    assert_eq!(
        unsafe { browser_app_string_free(ptr) },
        FfiStatus::Ok as i32
    );
    serde_json::from_str(&text).expect("FFI output must be valid JSON")
}

#[test]
fn null_pointer_invalid_utf8_and_invalid_discriminant_guards() {
    let mut handle = HandleGuard::new(BROWSER_APP_HOST_IOS, BROWSER_APP_MODE_HEADLESS);
    let url = CString::new("https://www.rust-lang.org").expect("valid C string");
    let mut tab_id: u64 = 0;
    assert_eq!(
        unsafe { browser_app_open_tab(handle.as_mut_ptr(), url.as_ptr(), &mut tab_id) },
        FfiStatus::Ok as i32
    );

    let bad_utf8: [u8; 3] = [0xFF, 0xFE, 0x00];
    let bad_utf8_ptr = bad_utf8.as_ptr().cast::<c_char>();
    let valid = CString::new("valid-value").expect("valid C string");
    let origin = CString::new("https://shop.example").expect("valid C string");
    let action = CString::new("form.submit").expect("valid C string");
    let rationale = CString::new("Human operator verified").expect("valid C string");

    let mut out_mode: u32 = 99;
    let mut out_json: *mut c_char = ptr::null_mut();

    // 1. Tab context query null guards
    assert_eq!(
        unsafe { browser_app_active_tab_context_mode(ptr::null(), &mut out_mode) },
        FfiStatus::NullPointer as i32
    );
    assert_eq!(out_mode, BROWSER_APP_TAB_CONTEXT_DUAL_ISOLATED);
    assert_eq!(
        unsafe { browser_app_active_tab_context_mode(handle.as_ptr(), ptr::null_mut()) },
        FfiStatus::NullPointer as i32
    );
    assert_eq!(
        unsafe { browser_app_tab_context_summary_json(ptr::null(), &mut out_json) },
        FfiStatus::NullPointer as i32
    );
    assert!(out_json.is_null());
    assert_eq!(
        unsafe { browser_app_tab_context_summary_json(handle.as_ptr(), ptr::null_mut()) },
        FfiStatus::NullPointer as i32
    );

    // 2. Set tab context mode guards (null handle, invalid discriminant, null/invalid UTF-8/empty ack, missing tab)
    assert_eq!(
        unsafe {
            browser_app_set_tab_context_mode(
                ptr::null_mut(),
                tab_id,
                BROWSER_APP_TAB_CONTEXT_DUAL_ISOLATED,
                ptr::null(),
            )
        },
        FfiStatus::NullPointer as i32
    );
    assert_eq!(
        unsafe {
            browser_app_set_tab_context_mode(handle.as_mut_ptr(), tab_id, 99, valid.as_ptr())
        },
        FfiStatus::InvalidArgument as i32
    );
    assert_eq!(
        unsafe {
            browser_app_set_tab_context_mode(
                handle.as_mut_ptr(),
                tab_id,
                BROWSER_APP_TAB_CONTEXT_UNIFIED_SHARED,
                ptr::null(),
            )
        },
        FfiStatus::NullPointer as i32
    );
    assert_eq!(
        unsafe {
            browser_app_set_tab_context_mode(
                handle.as_mut_ptr(),
                tab_id,
                BROWSER_APP_TAB_CONTEXT_UNIFIED_SHARED,
                bad_utf8_ptr,
            )
        },
        FfiStatus::InvalidUtf8 as i32
    );
    let empty = CString::new("   ").expect("valid C string");
    assert_eq!(
        unsafe {
            browser_app_set_tab_context_mode(
                handle.as_mut_ptr(),
                tab_id,
                BROWSER_APP_TAB_CONTEXT_UNIFIED_SHARED,
                empty.as_ptr(),
            )
        },
        FfiStatus::InvalidArgument as i32
    );
    assert_eq!(
        unsafe {
            browser_app_set_tab_context_mode(
                handle.as_mut_ptr(),
                999_999,
                BROWSER_APP_TAB_CONTEXT_UNIFIED_SHARED,
                valid.as_ptr(),
            )
        },
        FfiStatus::TabNotFound as i32
    );

    // 3. Selective copy guards
    assert_eq!(
        unsafe {
            browser_app_selective_copy_to_agent(
                ptr::null_mut(),
                tab_id,
                BROWSER_APP_SELECTIVE_COPY_SETTING,
                valid.as_ptr(),
                valid.as_ptr(),
                ptr::null(),
                &mut out_json,
            )
        },
        FfiStatus::NullPointer as i32
    );
    assert_eq!(
        unsafe {
            browser_app_selective_copy_to_agent(
                handle.as_mut_ptr(),
                tab_id,
                BROWSER_APP_SELECTIVE_COPY_SETTING,
                ptr::null(),
                valid.as_ptr(),
                ptr::null(),
                &mut out_json,
            )
        },
        FfiStatus::NullPointer as i32
    );
    assert_eq!(
        unsafe {
            browser_app_selective_copy_to_agent(
                handle.as_mut_ptr(),
                tab_id,
                BROWSER_APP_SELECTIVE_COPY_COOKIE,
                valid.as_ptr(),
                valid.as_ptr(),
                ptr::null(),
                &mut out_json,
            )
        },
        FfiStatus::NullPointer as i32
    );
    assert_eq!(
        unsafe {
            browser_app_selective_copy_to_agent(
                handle.as_mut_ptr(),
                tab_id,
                BROWSER_APP_SELECTIVE_COPY_STORAGE,
                valid.as_ptr(),
                bad_utf8_ptr,
                valid.as_ptr(),
                &mut out_json,
            )
        },
        FfiStatus::InvalidUtf8 as i32
    );
    assert_eq!(
        unsafe {
            browser_app_selective_copy_to_agent(
                handle.as_mut_ptr(),
                tab_id,
                42,
                valid.as_ptr(),
                valid.as_ptr(),
                ptr::null(),
                &mut out_json,
            )
        },
        FfiStatus::InvalidArgument as i32
    );
    assert_eq!(
        unsafe {
            browser_app_selective_copy_to_agent(
                handle.as_mut_ptr(),
                999_999,
                BROWSER_APP_SELECTIVE_COPY_SETTING,
                valid.as_ptr(),
                valid.as_ptr(),
                ptr::null(),
                &mut out_json,
            )
        },
        FfiStatus::TabNotFound as i32
    );

    // 4. Pre-auth decision with message guards
    assert_eq!(
        unsafe {
            browser_app_submit_preauth_decision_with_message(
                ptr::null_mut(),
                origin.as_ptr(),
                action.as_ptr(),
                BROWSER_APP_PREAUTH_ALLOW_ONCE,
                0,
                BROWSER_APP_RISK_LOW,
                rationale.as_ptr(),
                ptr::null(),
                &mut out_json,
            )
        },
        FfiStatus::NullPointer as i32
    );
    assert_eq!(
        unsafe {
            browser_app_submit_preauth_decision_with_message(
                handle.as_mut_ptr(),
                origin.as_ptr(),
                action.as_ptr(),
                BROWSER_APP_PREAUTH_ALLOW_ONCE,
                0,
                BROWSER_APP_RISK_LOW,
                rationale.as_ptr(),
                bad_utf8_ptr,
                &mut out_json,
            )
        },
        FfiStatus::InvalidUtf8 as i32
    );
    assert_eq!(
        unsafe {
            browser_app_submit_preauth_decision_with_message(
                handle.as_mut_ptr(),
                origin.as_ptr(),
                action.as_ptr(),
                99,
                0,
                BROWSER_APP_RISK_LOW,
                rationale.as_ptr(),
                ptr::null(),
                &mut out_json,
            )
        },
        FfiStatus::InvalidArgument as i32
    );

    // 5. Agent translation override guards
    assert_eq!(
        unsafe {
            browser_app_set_agent_translation_override(
                ptr::null_mut(),
                BROWSER_APP_TRANSLATION_OVERRIDE_DEFAULT_ENGLISH,
                ptr::null(),
            )
        },
        FfiStatus::NullPointer as i32
    );
    assert_eq!(
        unsafe { browser_app_set_agent_translation_override(handle.as_mut_ptr(), 77, ptr::null()) },
        FfiStatus::InvalidArgument as i32
    );
    assert_eq!(
        unsafe {
            browser_app_set_agent_translation_override(
                handle.as_mut_ptr(),
                BROWSER_APP_TRANSLATION_OVERRIDE_USER_REQUESTED,
                ptr::null(),
            )
        },
        FfiStatus::NullPointer as i32
    );
    assert_eq!(
        unsafe {
            browser_app_set_agent_translation_override(
                handle.as_mut_ptr(),
                BROWSER_APP_TRANSLATION_OVERRIDE_USER_REQUESTED,
                bad_utf8_ptr,
            )
        },
        FfiStatus::InvalidUtf8 as i32
    );
    assert_eq!(
        unsafe {
            browser_app_get_agent_translation_override_json(
                ptr::null(),
                &mut out_mode,
                &mut out_json,
            )
        },
        FfiStatus::NullPointer as i32
    );
    assert_eq!(
        unsafe {
            browser_app_get_agent_translation_override_json(
                handle.as_ptr(),
                ptr::null_mut(),
                &mut out_json,
            )
        },
        FfiStatus::NullPointer as i32
    );
    assert_eq!(
        unsafe {
            browser_app_get_agent_translation_override_json(
                handle.as_ptr(),
                &mut out_mode,
                ptr::null_mut(),
            )
        },
        FfiStatus::NullPointer as i32
    );
}

#[test]
fn tab_context_dual_isolated_default_unified_shared_gating_and_selective_copy() {
    let mut handle = HandleGuard::new(BROWSER_APP_HOST_ANDROID, BROWSER_APP_MODE_GUI);
    let url = CString::new("https://example.org/dashboard").expect("valid C string");
    let mut tab_id: u64 = 0;
    assert_eq!(
        unsafe { browser_app_open_tab(handle.as_mut_ptr(), url.as_ptr(), &mut tab_id) },
        FfiStatus::Ok as i32
    );

    // Default ON: DualIsolated
    let mut mode: u32 = 99;
    assert_eq!(
        unsafe { browser_app_active_tab_context_mode(handle.as_ptr(), &mut mode) },
        FfiStatus::Ok as i32
    );
    assert_eq!(mode, BROWSER_APP_TAB_CONTEXT_DUAL_ISOLATED);

    let mut summary_ptr: *mut c_char = ptr::null_mut();
    assert_eq!(
        unsafe { browser_app_tab_context_summary_json(handle.as_ptr(), &mut summary_ptr) },
        FfiStatus::Ok as i32
    );
    let summary = take_json(summary_ptr);
    assert_eq!(summary["tab_id"], tab_id);
    assert_eq!(summary["mode"], "dual_isolated");
    assert_eq!(summary["is_dual_isolated"], true);
    assert_eq!(summary["terminal_sandbox_required"], true);
    assert_eq!(summary["hitl_terminal_promotion_required"], true);
    assert_eq!(summary["secret_exposed"], false);

    // Selective Human -> Agent copy across all 4 variants with secret redaction
    let key = CString::new("api_token").expect("valid C string");
    let secret_val = CString::new("Bearer super-secret-jwt-12345").expect("valid C string");
    let mut rec_ptr: *mut c_char = ptr::null_mut();
    assert_eq!(
        unsafe {
            browser_app_selective_copy_to_agent(
                handle.as_mut_ptr(),
                tab_id,
                BROWSER_APP_SELECTIVE_COPY_SETTING,
                key.as_ptr(),
                secret_val.as_ptr(),
                ptr::null(),
                &mut rec_ptr,
            )
        },
        FfiStatus::Ok as i32
    );
    let rec = take_json(rec_ptr);
    assert_eq!(rec["item_kind"], "setting");
    assert!(
        !rec.to_string().contains("super-secret-jwt-12345"),
        "selective copy record must redact raw secret values"
    );

    let domain = CString::new("api.example.org").expect("valid C string");
    let cookie_name = CString::new("session_hint").expect("valid C string");
    let partition = CString::new("human-partition-1").expect("valid C string");
    assert_eq!(
        unsafe {
            browser_app_selective_copy_to_agent(
                handle.as_mut_ptr(),
                tab_id,
                BROWSER_APP_SELECTIVE_COPY_COOKIE,
                domain.as_ptr(),
                cookie_name.as_ptr(),
                partition.as_ptr(),
                &mut rec_ptr,
            )
        },
        FfiStatus::Ok as i32
    );
    let rec = take_json(rec_ptr);
    assert_eq!(rec["item_kind"], "cookie_partition_entry");

    let provider = CString::new("github").expect("valid C string");
    let oauth_handle = CString::new("opaque-handle-secret-999").expect("valid C string");
    let scopes = CString::new("read:user, repo:status").expect("valid C string");
    assert_eq!(
        unsafe {
            browser_app_selective_copy_to_agent(
                handle.as_mut_ptr(),
                tab_id,
                BROWSER_APP_SELECTIVE_COPY_OAUTH_HANDLE,
                provider.as_ptr(),
                oauth_handle.as_ptr(),
                scopes.as_ptr(),
                &mut rec_ptr,
            )
        },
        FfiStatus::Ok as i32
    );
    let rec = take_json(rec_ptr);
    assert_eq!(rec["item_kind"], "oauth_handle_ref");
    assert!(!rec.to_string().contains("opaque-handle-secret-999"));

    let origin = CString::new("https://example.org").expect("valid C string");
    let storage_key = CString::new("theme").expect("valid C string");
    let storage_val = CString::new("dark-mode-secret-val").expect("valid C string");
    assert_eq!(
        unsafe {
            browser_app_selective_copy_to_agent(
                handle.as_mut_ptr(),
                tab_id,
                BROWSER_APP_SELECTIVE_COPY_STORAGE,
                origin.as_ptr(),
                storage_key.as_ptr(),
                storage_val.as_ptr(),
                &mut rec_ptr,
            )
        },
        FfiStatus::Ok as i32
    );
    let rec = take_json(rec_ptr);
    assert_eq!(rec["item_kind"], "storage_entry");
    assert!(!rec.to_string().contains("dark-mode-secret-val"));

    // Opt into UnifiedShared with explicit human risk acknowledgment
    let risk_ack = CString::new("I understand shared context risks for this tab").expect("valid");
    assert_eq!(
        unsafe {
            browser_app_set_tab_context_mode(
                handle.as_mut_ptr(),
                tab_id,
                BROWSER_APP_TAB_CONTEXT_UNIFIED_SHARED,
                risk_ack.as_ptr(),
            )
        },
        FfiStatus::Ok as i32
    );
    assert_eq!(
        unsafe { browser_app_active_tab_context_mode(handle.as_ptr(), &mut mode) },
        FfiStatus::Ok as i32
    );
    assert_eq!(mode, BROWSER_APP_TAB_CONTEXT_UNIFIED_SHARED);

    assert_eq!(
        unsafe { browser_app_tab_context_summary_json(handle.as_ptr(), &mut summary_ptr) },
        FfiStatus::Ok as i32
    );
    let summary = take_json(summary_ptr);
    assert_eq!(summary["mode"], "unified_shared");
    assert_eq!(summary["is_dual_isolated"], false);
    assert_eq!(summary["copied_cookies_count"], 1);
    assert_eq!(summary["copied_oauth_handles_count"], 1);
    assert_eq!(summary["copied_storage_entries_count"], 1);
    // Un-bypassable terminal invariants remain true even in UnifiedShared
    assert_eq!(summary["terminal_sandbox_required"], true);
    assert_eq!(summary["hitl_terminal_promotion_required"], true);
    assert_eq!(summary["secret_exposed"], false);

    // Restore back to DualIsolated (NULL risk_ack allowed)
    assert_eq!(
        unsafe {
            browser_app_set_tab_context_mode(
                handle.as_mut_ptr(),
                tab_id,
                BROWSER_APP_TAB_CONTEXT_DUAL_ISOLATED,
                ptr::null(),
            )
        },
        FfiStatus::Ok as i32
    );
    assert_eq!(
        unsafe { browser_app_active_tab_context_mode(handle.as_ptr(), &mut mode) },
        FfiStatus::Ok as i32
    );
    assert_eq!(mode, BROWSER_APP_TAB_CONTEXT_DUAL_ISOLATED);
}

#[test]
fn bidirectional_preauth_human_message_bounds_sanitization_and_backwards_compat() {
    let mut handle = HandleGuard::new(BROWSER_APP_HOST_IOS, BROWSER_APP_MODE_GUI);
    let origin = CString::new("https://checkout.example").expect("valid C string");
    let action = CString::new("form.submit").expect("valid C string");
    let rationale = CString::new("Verified by operator").expect("valid C string");

    // 1. Existing browser_app_submit_preauth_decision remains 100% backwards-compatible
    let mut out_ptr: *mut c_char = ptr::null_mut();
    assert_eq!(
        unsafe {
            browser_app_submit_preauth_decision(
                handle.as_mut_ptr(),
                origin.as_ptr(),
                action.as_ptr(),
                BROWSER_APP_PREAUTH_ALLOW_ONCE,
                0,
                BROWSER_APP_RISK_MEDIUM,
                rationale.as_ptr(),
                &mut out_ptr,
            )
        },
        FfiStatus::Ok as i32
    );
    let legacy = take_json(out_ptr);
    assert_eq!(legacy["decision"], "allow_once");
    assert_eq!(legacy["granted"], true);

    // 2. Reject 1,001-char human_message fail-closed
    let too_long = CString::new("a".repeat(1_001)).expect("valid C string");
    assert_eq!(
        unsafe {
            browser_app_submit_preauth_decision_with_message(
                handle.as_mut_ptr(),
                origin.as_ptr(),
                action.as_ptr(),
                BROWSER_APP_PREAUTH_ALLOW_ONCE,
                0,
                BROWSER_APP_RISK_MEDIUM,
                rationale.as_ptr(),
                too_long.as_ptr(),
                &mut out_ptr,
            )
        },
        FfiStatus::InvalidArgument as i32
    );
    assert!(out_ptr.is_null());

    // 3. Accept exact 1,000-char human_message + bidi/zero-width/control sanitization
    let exact_1000 = format!("\u{202E}\u{200B}{}\x07", "b".repeat(1_000));
    let exact_1000_c = CString::new(exact_1000).expect("valid C string");
    assert_eq!(
        unsafe {
            browser_app_submit_preauth_decision_with_message(
                handle.as_mut_ptr(),
                origin.as_ptr(),
                action.as_ptr(),
                BROWSER_APP_PREAUTH_ALLOW_TIMES,
                3,
                BROWSER_APP_RISK_HIGH,
                rationale.as_ptr(),
                exact_1000_c.as_ptr(),
                &mut out_ptr,
            )
        },
        FfiStatus::Ok as i32
    );
    let res = take_json(out_ptr);
    assert_eq!(res["decision"], "allow_times");
    assert_eq!(res["granted"], true);
    let sanitized_msg = res["human_message"]
        .as_str()
        .expect("human_message must be present");
    assert_eq!(sanitized_msg.chars().count(), 1_000);
    assert!(!sanitized_msg.contains('\u{202E}'));
    assert!(!sanitized_msg.contains('\u{200B}'));
    assert!(!sanitized_msg.contains('\x07'));

    // 4. NULL human_message works for AllowForSession & AllowPermanently
    for (decision, expected_name) in [
        (BROWSER_APP_PREAUTH_ALLOW_FOR_SESSION, "allow_for_session"),
        (BROWSER_APP_PREAUTH_ALLOW_PERMANENTLY, "allow_permanently"),
    ] {
        assert_eq!(
            unsafe {
                browser_app_submit_preauth_decision_with_message(
                    handle.as_mut_ptr(),
                    origin.as_ptr(),
                    action.as_ptr(),
                    decision,
                    0,
                    BROWSER_APP_RISK_LOW,
                    rationale.as_ptr(),
                    ptr::null(),
                    &mut out_ptr,
                )
            },
            FfiStatus::Ok as i32
        );
        let parsed = take_json(out_ptr);
        assert_eq!(parsed["decision"], expected_name);
        assert_eq!(parsed["granted"], true);
        assert!(parsed["human_message"].is_null());
    }

    // 5. Trigger WaitingForHuman via emergency stop and resolve with Deny + sanitized human_message
    assert_eq!(
        unsafe { browser_app_emergency_stop(handle.as_mut_ptr()) },
        FfiStatus::Ok as i32
    );
    let mut handoff_mode: u32 = 99;
    assert_eq!(
        unsafe { browser_app_handoff_mode(handle.as_ptr(), &mut handoff_mode) },
        FfiStatus::Ok as i32
    );
    assert_eq!(handoff_mode, BROWSER_APP_HANDOFF_WAITING_FOR_HUMAN);

    let deny_msg =
        CString::new("Please use read-only preview instead.\u{202E}").expect("valid C string");
    assert_eq!(
        unsafe {
            browser_app_submit_preauth_decision_with_message(
                handle.as_mut_ptr(),
                origin.as_ptr(),
                action.as_ptr(),
                BROWSER_APP_PREAUTH_DENY,
                0,
                BROWSER_APP_RISK_HIGH,
                rationale.as_ptr(),
                deny_msg.as_ptr(),
                &mut out_ptr,
            )
        },
        FfiStatus::Ok as i32
    );
    let deny_res = take_json(out_ptr);
    assert_eq!(deny_res["decision"], "deny");
    assert_eq!(deny_res["granted"], false);
    assert_eq!(
        deny_res["human_message"],
        "Please use read-only preview instead."
    );
    assert!(
        !deny_res["handoff_receipt"].is_null(),
        "resolving WaitingForHuman must return handoff_receipt"
    );
    assert_eq!(
        unsafe { browser_app_handoff_mode(handle.as_ptr(), &mut handoff_mode) },
        FfiStatus::Ok as i32
    );
    assert_eq!(handoff_mode, BROWSER_APP_HANDOFF_HUMAN);
}

#[test]
fn agent_translation_override_round_trips_and_bcp47_validation() {
    let mut handle = HandleGuard::new(BROWSER_APP_HOST_ANDROID, BROWSER_APP_MODE_HEADLESS);
    let url1 = CString::new("https://example.org/tab1").expect("valid C string");
    let url2 = CString::new("https://example.org/tab2").expect("valid C string");
    let mut tab1: u64 = 0;
    let mut tab2: u64 = 0;
    assert_eq!(
        unsafe { browser_app_open_tab(handle.as_mut_ptr(), url1.as_ptr(), &mut tab1) },
        FfiStatus::Ok as i32
    );

    // Default: DefaultEnglish ("en", policy_default)
    let mut mode: u32 = 99;
    let mut json_ptr: *mut c_char = ptr::null_mut();
    assert_eq!(
        unsafe {
            browser_app_get_agent_translation_override_json(
                handle.as_ptr(),
                &mut mode,
                &mut json_ptr,
            )
        },
        FfiStatus::Ok as i32
    );
    assert_eq!(mode, BROWSER_APP_TRANSLATION_OVERRIDE_DEFAULT_ENGLISH);
    let parsed = take_json(json_ptr);
    assert_eq!(parsed["tab_id"], tab1);
    assert_eq!(parsed["mode"], "default_english");
    assert_eq!(parsed["language"], "en");
    assert_eq!(parsed["provenance"], "policy_default");

    // Set OriginalLanguage on tab1
    assert_eq!(
        unsafe {
            browser_app_set_agent_translation_override(
                handle.as_mut_ptr(),
                BROWSER_APP_TRANSLATION_OVERRIDE_ORIGINAL_LANGUAGE,
                ptr::null(),
            )
        },
        FfiStatus::Ok as i32
    );
    assert_eq!(
        unsafe {
            browser_app_get_agent_translation_override_json(
                handle.as_ptr(),
                &mut mode,
                &mut json_ptr,
            )
        },
        FfiStatus::Ok as i32
    );
    assert_eq!(mode, BROWSER_APP_TRANSLATION_OVERRIDE_ORIGINAL_LANGUAGE);
    let parsed = take_json(json_ptr);
    assert_eq!(parsed["mode"], "original_language");
    assert!(parsed["language"].is_null());
    assert_eq!(parsed["provenance"], "explicit_user_request");

    // Set UserRequestedLanguage with canonicalization ("pt-br" -> "pt-BR", "zh-hans" -> "zh-Hans")
    for (raw, expected) in [("pt-br", "pt-BR"), ("zh-hans", "zh-Hans"), ("JA", "ja")] {
        let tag = CString::new(raw).expect("valid C string");
        assert_eq!(
            unsafe {
                browser_app_set_agent_translation_override(
                    handle.as_mut_ptr(),
                    BROWSER_APP_TRANSLATION_OVERRIDE_USER_REQUESTED,
                    tag.as_ptr(),
                )
            },
            FfiStatus::Ok as i32
        );
        assert_eq!(
            unsafe {
                browser_app_get_agent_translation_override_json(
                    handle.as_ptr(),
                    &mut mode,
                    &mut json_ptr,
                )
            },
            FfiStatus::Ok as i32
        );
        assert_eq!(mode, BROWSER_APP_TRANSLATION_OVERRIDE_USER_REQUESTED);
        let parsed = take_json(json_ptr);
        assert_eq!(parsed["mode"], "user_requested_language");
        assert_eq!(parsed["language"], expected);
        assert_eq!(parsed["provenance"], "explicit_user_request");
    }

    // Fail-closed on invalid BCP-47 tags
    for invalid_tag in [
        "",
        "en us",
        "en_US",
        "-en",
        "en-",
        "e",
        "english",
        "en--US",
        "en-x",
        "pt-BR\u{202E}",
        "fr\n",
        "français",
    ] {
        let tag = CString::new(invalid_tag).expect("valid C string");
        assert_eq!(
            unsafe {
                browser_app_set_agent_translation_override(
                    handle.as_mut_ptr(),
                    BROWSER_APP_TRANSLATION_OVERRIDE_USER_REQUESTED,
                    tag.as_ptr(),
                )
            },
            FfiStatus::InvalidArgument as i32,
            "invalid BCP-47 tag `{invalid_tag}` must fail closed"
        );
    }

    // Per-tab isolation: opening tab2 defaults to DefaultEnglish while tab1 stays UserRequestedLanguage("ja")
    assert_eq!(
        unsafe { browser_app_open_tab(handle.as_mut_ptr(), url2.as_ptr(), &mut tab2) },
        FfiStatus::Ok as i32
    );
    assert_eq!(
        unsafe {
            browser_app_get_agent_translation_override_json(
                handle.as_ptr(),
                &mut mode,
                &mut json_ptr,
            )
        },
        FfiStatus::Ok as i32
    );
    assert_eq!(mode, BROWSER_APP_TRANSLATION_OVERRIDE_DEFAULT_ENGLISH);
    let parsed = take_json(json_ptr);
    assert_eq!(parsed["tab_id"], tab2);

    assert_eq!(
        unsafe { browser_app_switch_tab(handle.as_mut_ptr(), tab1) },
        FfiStatus::Ok as i32
    );
    assert_eq!(
        unsafe {
            browser_app_get_agent_translation_override_json(
                handle.as_ptr(),
                &mut mode,
                &mut json_ptr,
            )
        },
        FfiStatus::Ok as i32
    );
    assert_eq!(mode, BROWSER_APP_TRANSLATION_OVERRIDE_USER_REQUESTED);
    let parsed = take_json(json_ptr);
    assert_eq!(parsed["tab_id"], tab1);
    assert_eq!(parsed["language"], "ja");

    // Reset tab1 back to DefaultEnglish and close tab2 cleanly
    assert_eq!(
        unsafe {
            browser_app_set_agent_translation_override(
                handle.as_mut_ptr(),
                BROWSER_APP_TRANSLATION_OVERRIDE_DEFAULT_ENGLISH,
                ptr::null(),
            )
        },
        FfiStatus::Ok as i32
    );
    assert_eq!(
        unsafe {
            browser_app_get_agent_translation_override_json(
                handle.as_ptr(),
                &mut mode,
                &mut json_ptr,
            )
        },
        FfiStatus::Ok as i32
    );
    assert_eq!(mode, BROWSER_APP_TRANSLATION_OVERRIDE_DEFAULT_ENGLISH);
    let _ = take_json(json_ptr);

    assert_eq!(
        unsafe { browser_app_close_tab(handle.as_mut_ptr(), tab2) },
        FfiStatus::Ok as i32
    );
}

#[test]
fn agent_translation_override_delegates_to_browser_app_and_clears_on_close_tab() {
    let mut handle = HandleGuard::new(BROWSER_APP_HOST_ANDROID, BROWSER_APP_MODE_HEADLESS);
    let url1 = CString::new("https://example.org/first").expect("valid C string");
    let url2 = CString::new("https://example.org/second").expect("valid C string");
    let mut tab1: u64 = 0;
    let mut tab2: u64 = 0;

    assert_eq!(
        unsafe { browser_app_open_tab(handle.as_mut_ptr(), url1.as_ptr(), &mut tab1) },
        FfiStatus::Ok as i32
    );
    assert_eq!(
        unsafe { browser_app_open_tab(handle.as_mut_ptr(), url2.as_ptr(), &mut tab2) },
        FfiStatus::Ok as i32
    );

    assert_eq!(
        handle.app().active_agent_translation_override(),
        AgentTranslationOverride::DefaultEnglish
    );
    assert_eq!(
        handle.app().active_agent_translation_override_mode(),
        AgentTranslationOverrideMode::DefaultEnglish
    );

    // Setting OriginalLanguage via C-ABI mutates live BrowserApp state directly.
    assert_eq!(
        unsafe {
            browser_app_set_agent_translation_override(
                handle.as_mut_ptr(),
                BROWSER_APP_TRANSLATION_OVERRIDE_ORIGINAL_LANGUAGE,
                ptr::null(),
            )
        },
        FfiStatus::Ok as i32
    );
    assert_eq!(
        handle.app().active_agent_translation_override(),
        AgentTranslationOverride::OriginalLanguage
    );
    assert_eq!(
        handle.app().active_agent_translation_override_mode(),
        AgentTranslationOverrideMode::OriginalLanguage
    );

    // Setting UserRequestedLanguage canonicalizes via BrowserApp + web_engine.
    let raw_tag = CString::new("pt-br").expect("valid C string");
    assert_eq!(
        unsafe {
            browser_app_set_agent_translation_override(
                handle.as_mut_ptr(),
                BROWSER_APP_TRANSLATION_OVERRIDE_USER_REQUESTED,
                raw_tag.as_ptr(),
            )
        },
        FfiStatus::Ok as i32
    );
    let expected_override = AgentTranslationOverride::UserRequestedLanguage(
        TranslationTargetLanguage::parse("pt-BR").expect("valid BCP-47 tag"),
    );
    assert_eq!(
        handle.app().active_agent_translation_override(),
        expected_override
    );
    assert_eq!(
        handle.app().active_agent_translation_override_mode(),
        AgentTranslationOverrideMode::UserRequestedLanguage("pt-BR".to_owned())
    );
    assert_eq!(
        handle
            .app()
            .orchestrator()
            .agent_translation_override(TabId(tab2))
            .expect("tab2 override lookup")
            .override_mode(),
        &expected_override
    );

    // Closing tab2 tears down its orchestrator context/override and restores tab1's default.
    assert_eq!(
        unsafe { browser_app_close_tab(handle.as_mut_ptr(), tab2) },
        FfiStatus::Ok as i32
    );
    assert!(
        matches!(
            handle
                .app()
                .orchestrator()
                .agent_translation_override(TabId(tab2)),
            Err(browser_app::AgentError::Core(
                browser_core::CoreError::TabNotFound(id)
            )) if id == TabId(tab2)
        ),
        "closed tab should no longer have an active orchestrator translation override"
    );
    assert_eq!(
        handle.app().active_agent_translation_override(),
        AgentTranslationOverride::DefaultEnglish
    );

    let mut mode: u32 = 99;
    let mut json_ptr: *mut c_char = ptr::null_mut();
    assert_eq!(
        unsafe {
            browser_app_get_agent_translation_override_json(
                handle.as_ptr(),
                &mut mode,
                &mut json_ptr,
            )
        },
        FfiStatus::Ok as i32
    );
    assert_eq!(mode, BROWSER_APP_TRANSLATION_OVERRIDE_DEFAULT_ENGLISH);
    let parsed = take_json(json_ptr);
    assert_ne!(parsed["tab_id"], tab2);
    assert_eq!(parsed["mode"], "default_english");
    assert_eq!(parsed["language"], "en");
    assert_eq!(parsed["provenance"], "policy_default");
}
