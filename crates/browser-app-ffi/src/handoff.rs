//! Human/AI handoff control, emergency stop, and pre-authorization C-ABI entrypoints.

use std::ffi::c_char;
use std::ptr;

use browser_core::{
    ControlMode, GrantDuration, HandoffResolution, HandoffState, PreAuthorizationScope, TabManager,
    TrustLevel,
};
use browser_ui::safety_prompt::{PreAuthDecisionCommand, PreAuthDecisionWithMessage};
use browser_ui::{InputEvent, UiShell};
use serde_json::json;

use crate::string_ffi::{read_c_str_utf8, write_json_string};
use crate::types::{
    BROWSER_APP_PREAUTH_ALLOW_FOR_SESSION, BROWSER_APP_PREAUTH_ALLOW_ONCE,
    BROWSER_APP_PREAUTH_ALLOW_PERMANENTLY, BROWSER_APP_PREAUTH_ALLOW_TIMES,
    BROWSER_APP_PREAUTH_DENY, BrowserAppHandle, FfiStatus, decode_preauth_decision_command,
    decode_risk_level, encode_handoff_mode, map_core_error, run_ffi_boundary,
};

/// Queries the current handoff control mode as an integer constant:
/// - [`BROWSER_APP_HANDOFF_HUMAN`](crate::BROWSER_APP_HANDOFF_HUMAN) (`0`)
/// - [`BROWSER_APP_HANDOFF_AI_AGENT`](crate::BROWSER_APP_HANDOFF_AI_AGENT) (`1`)
/// - [`BROWSER_APP_HANDOFF_COLLABORATIVE`](crate::BROWSER_APP_HANDOFF_COLLABORATIVE) (`2`)
/// - [`BROWSER_APP_HANDOFF_WAITING_FOR_HUMAN`](crate::BROWSER_APP_HANDOFF_WAITING_FOR_HUMAN) (`3`)
///
/// # Safety
///
/// - `handle` must be null or a valid shared pointer from
///   [`browser_app_create`](crate::browser_app_create).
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
/// with [`browser_app_string_free`](crate::browser_app_string_free).
///
/// # Safety
///
/// - `handle` must be null or a valid shared pointer from
///   [`browser_app_create`](crate::browser_app_create).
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
/// exclusively borrowed pointer returned by [`browser_app_create`](crate::browser_app_create).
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
///   the caller must free with [`browser_app_string_free`](crate::browser_app_string_free).
///
/// # Safety
///
/// - `handle` must be null or a valid, exclusively borrowed pointer from
///   [`browser_app_create`](crate::browser_app_create).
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
        let origin = match unsafe { read_c_str_utf8(origin_utf8) } {
            Ok(s) => s,
            Err(status) => return status,
        };
        // SAFETY: String pointer was verified non-null and points to a NUL-terminated C string.
        let action_kind = match unsafe { read_c_str_utf8(action_kind_utf8) } {
            Ok(s) => s,
            Err(status) => return status,
        };
        // SAFETY: String pointer was verified non-null and points to a NUL-terminated C string.
        let rationale = match unsafe { read_c_str_utf8(rationale_utf8) } {
            Ok(s) => s,
            Err(status) => return status,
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

/// Submits a granular human safety/pre-authorization decision (`Deny`, `AllowOnce`,
/// `AllowTimes(n)`, `AllowForSession`, or `AllowPermanently`) paired with an optional bidirectional
/// **Human -> Agent** UTF-8 `human_message_utf8` (up to `1,000` Unicode scalar values after
/// bidirectional/zero-width/control-character sanitization via [`browser_core::authorization`]).
///
/// - `human_message_utf8` is optional: pass `NULL` to omit a message, or a valid UTF-8 C string.
///   Messages exceeding `1,000` characters after sanitization fail closed with
///   [`FfiStatus::InvalidArgument`].
/// - Whenever a pre-authorization safety prompt or [`HandoffState::WaitingForHuman`] handoff is
///   active, routes directly through
///   [`browser_app::BrowserApp::handle_pre_auth_decision_with_message`] under
///   [`TrustLevel::UserDirect`] provenance.
/// - Preserves full backwards compatibility with [`browser_app_submit_preauth_decision`].
/// - On success, writes a heap-allocated UTF-8 JSON result C string into `out_result_json` that
///   the caller must free with [`browser_app_string_free`](crate::browser_app_string_free).
///
/// # Safety
///
/// - `handle` must be null or a valid, exclusively borrowed pointer from
///   [`browser_app_create`](crate::browser_app_create).
/// - `origin_utf8`, `action_kind_utf8`, `rationale_utf8`, and `human_message_utf8` (when
///   non-null) must be valid pointers to NUL-terminated UTF-8 C strings.
/// - `out_result_json` must be null or a valid, writable pointer to a `*mut c_char`.
#[allow(clippy::too_many_arguments)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn browser_app_submit_preauth_decision_with_message(
    handle: *mut BrowserAppHandle,
    origin_utf8: *const c_char,
    action_kind_utf8: *const c_char,
    decision: u32,
    allow_times_count: u32,
    max_risk_level: u32,
    rationale_utf8: *const c_char,
    human_message_utf8: *const c_char,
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

        // SAFETY: Required string pointers were verified non-null and NUL-terminated.
        let origin = match unsafe { read_c_str_utf8(origin_utf8) } {
            Ok(s) => s,
            Err(status) => return status,
        };
        // SAFETY: Required string pointer was verified non-null and NUL-terminated.
        let action_kind = match unsafe { read_c_str_utf8(action_kind_utf8) } {
            Ok(s) => s,
            Err(status) => return status,
        };
        // SAFETY: Required string pointer was verified non-null and NUL-terminated.
        let rationale = match unsafe { read_c_str_utf8(rationale_utf8) } {
            Ok(s) => s,
            Err(status) => return status,
        };
        let raw_human_message = if human_message_utf8.is_null() {
            None
        } else {
            // SAFETY: `human_message_utf8` was verified non-null and NUL-terminated.
            match unsafe { read_c_str_utf8(human_message_utf8) } {
                Ok(s) => Some(s),
                Err(status) => return status,
            }
        };

        let risk_level = match decode_risk_level(max_risk_level) {
            Ok(level) => level,
            Err(status) => return status,
        };
        let (decision_cmd, decision_name) =
            match decode_preauth_decision_command(decision, allow_times_count) {
                Ok(decoded) => decoded,
                Err(status) => return status,
            };

        let decision_payload =
            match PreAuthDecisionWithMessage::new(decision_cmd, raw_human_message) {
                Ok(payload) => payload,
                Err(ref err) => return map_core_error(err),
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
        let has_pending_pre_auth = handle_ref.app.pending_pre_auth_details().is_some();
        let in_handoff = matches!(
            handle_ref.app.orchestrator().handoff().state(),
            HandoffState::WaitingForHuman { .. }
        );

        let (sanitized_human_message, mut minted_grant, handoff_receipt) =
            if has_pending_pre_auth || in_handoff {
                match handle_ref.app.handle_pre_auth_decision_with_message(
                    decision_payload.clone(),
                    TrustLevel::UserDirect,
                    trimmed_rationale,
                ) {
                    Ok(outcome) => (
                        outcome.human_message,
                        outcome.grant,
                        outcome.handoff_receipt,
                    ),
                    Err(_) => return FfiStatus::InvalidArgument,
                }
            } else {
                (decision_payload.human_message.clone(), None, None)
            };

        if decision_cmd == PreAuthDecisionCommand::Deny {
            if handle_ref.app.ui().active_safety_prompt().is_some() {
                handle_ref.app.ui_mut().dismiss_safety_prompt();
            }
            let payload = json!({
                "decision": decision_name,
                "granted": false,
                "origin": scope.origin,
                "action_kind": scope.action_kind,
                "rationale": trimmed_rationale,
                "human_message": sanitized_human_message,
                "grant": null,
                "handoff_receipt": handoff_receipt,
            });
            // SAFETY: `out_result_json` was verified non-null and writable.
            return unsafe { write_json_string(serde_json::to_string(&payload), out_result_json) };
        }

        if minted_grant.is_none() {
            let session_id = handle_ref.app.tabs().session_id().0.clone();
            let Some(duration) = decision_cmd.to_grant_duration(session_id) else {
                return FfiStatus::InvalidArgument;
            };
            let grant = match handle_ref.app.pre_authorization_store().grant(
                TrustLevel::UserDirect,
                scope.clone(),
                duration,
                risk_level,
                trimmed_rationale,
            ) {
                Ok(grant) => grant,
                Err(ref err) => return map_core_error(err),
            };
            minted_grant = Some(grant);
        }

        if handle_ref.app.ui().active_safety_prompt().is_some() {
            handle_ref.app.ui_mut().dismiss_safety_prompt();
        }
        let handoff_state = handle_ref.app.orchestrator().handoff().state();
        handle_ref.app.ui_mut().sync_handoff(handoff_state);

        let payload = json!({
            "decision": decision_name,
            "granted": true,
            "origin": scope.origin,
            "action_kind": scope.action_kind,
            "rationale": trimmed_rationale,
            "human_message": sanitized_human_message,
            "grant": minted_grant,
            "handoff_receipt": handoff_receipt,
        });
        // SAFETY: `out_result_json` was verified non-null and writable.
        unsafe { write_json_string(serde_json::to_string(&payload), out_result_json) }
    })
}
