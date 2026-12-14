//! Handoff control mode, emergency stop, and granular human pre-authorization C-ABI entrypoints.

use std::ffi::{CStr, c_char};
use std::ptr;

use browser_core::{
    ActionRiskLevel, ControlMode, GrantDuration, HandoffResolution, HandoffState,
    PreAuthorizationScope, TabManager, TrustLevel,
};
use browser_ui::{InputEvent, UiShell};
use serde_json::json;

use crate::handle::{
    BrowserAppHandle, FfiStatus, map_core_error, run_ffi_boundary, write_json_string,
};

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

/// Queries the current handoff control mode as an integer constant:
/// - [`BROWSER_APP_HANDOFF_HUMAN`] (`0`)
/// - [`BROWSER_APP_HANDOFF_AI_AGENT`] (`1`)
/// - [`BROWSER_APP_HANDOFF_COLLABORATIVE`] (`2`)
/// - [`BROWSER_APP_HANDOFF_WAITING_FOR_HUMAN`] (`3`)
///
/// # Safety
///
/// - `handle` must be null or a valid shared pointer from [`browser_app_create`](crate::browser_app_create).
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
/// - `handle` must be null or a valid shared pointer from [`browser_app_create`](crate::browser_app_create).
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
/// - `handle` must be null or a valid, exclusively borrowed pointer from [`browser_app_create`](crate::browser_app_create).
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
