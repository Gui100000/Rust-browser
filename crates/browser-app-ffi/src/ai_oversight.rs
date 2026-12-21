//! Pre-authorization query/grants and Live AI Inspector / rollback C-ABI entrypoints.

use std::ffi::c_char;
use std::ptr;

use browser_core::{ExecutionMode, HandoffState, TabId, TabManager, TrustLevel};
use browser_ui::ai_inspector::AiInspectorCommand;
use serde_json::json;

use crate::string_ffi::{read_c_str_utf8, write_json_string};
use crate::types::{
    BrowserAppHandle, FfiStatus, encode_handoff_mode, map_agent_error, map_core_error,
    run_ffi_boundary,
};

fn active_tab_id_or_err(handle_ref: &BrowserAppHandle) -> Result<TabId, FfiStatus> {
    handle_ref
        .app
        .tabs()
        .active_tab()
        .map(|tab| tab.id)
        .ok_or(FfiStatus::TabNotFound)
}

fn validate_non_empty_reason(raw: &str) -> Result<&str, FfiStatus> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.chars().any(char::is_control) {
        return Err(FfiStatus::InvalidArgument);
    }
    Ok(trimmed)
}

/// Serializes the currently pending pre-authorization prompt details (if any) as a UTF-8 JSON C
/// string.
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
pub unsafe extern "C" fn browser_app_pending_preauth_json(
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
        let pending = handle_ref.app.pending_pre_auth_details();
        let active_prompt = handle_ref.app.ui().active_safety_prompt();
        let agent_message = active_prompt.and_then(|p| p.agent_message.as_deref());
        let handoff_waiting = matches!(
            handle_ref.app.orchestrator().handoff().state(),
            HandoffState::WaitingForHuman { .. }
        );
        let payload = json!({
            "has_pending": pending.is_some(),
            "pending": pending,
            "agent_message": agent_message,
            "handoff_waiting": handoff_waiting,
        });

        // SAFETY: `out_json` was verified non-null and writable.
        unsafe { write_json_string(serde_json::to_string(&payload), out_json) }
    })
}

/// Serializes all active pre-authorization grants as a UTF-8 JSON C string.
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
pub unsafe extern "C" fn browser_app_list_preauth_grants_json(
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
        let grants = match handle_ref.app.pre_authorization_store().list_grants() {
            Ok(list) => list,
            Err(ref err) => return map_core_error(err),
        };
        let payload = json!({
            "count": grants.len(),
            "grants": grants,
        });

        // SAFETY: `out_json` was verified non-null and writable.
        unsafe { write_json_string(serde_json::to_string(&payload), out_json) }
    })
}

/// Revokes an existing pre-authorization grant by `grant_id_utf8` and any bound cookies.
///
/// `out_revoked` is optional (may be null) and receives `1` if a matching grant existed or `0`
/// otherwise.
///
/// # Safety
///
/// - `handle` must be null or a valid, exclusively borrowed pointer from
///   [`browser_app_create`](crate::browser_app_create).
/// - `grant_id_utf8` must be null or a valid NUL-terminated UTF-8 C string.
/// - `out_revoked` must be null or a valid, writable pointer to a `u32`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn browser_app_revoke_preauth_grant(
    handle: *mut BrowserAppHandle,
    grant_id_utf8: *const c_char,
    out_revoked: *mut u32,
) -> i32 {
    run_ffi_boundary(|| {
        if !out_revoked.is_null() {
            // SAFETY: `out_revoked` was verified non-null and writable per the safety contract.
            unsafe {
                *out_revoked = 0;
            }
        }
        if handle.is_null() || grant_id_utf8.is_null() {
            return FfiStatus::NullPointer;
        }
        // SAFETY: `grant_id_utf8` was verified non-null and NUL-terminated.
        let grant_id = match unsafe { read_c_str_utf8(grant_id_utf8) } {
            Ok(s) => s,
            Err(status) => return status,
        };
        let trimmed_id = match validate_non_empty_reason(grant_id) {
            Ok(s) => s,
            Err(status) => return status,
        };

        // SAFETY: `handle` is non-null and exclusively accessible per the safety contract.
        let handle_ref = unsafe { &mut *handle };
        let revoked = match handle_ref.app.revoke_pre_authorization(trimmed_id) {
            Ok(existed) => existed,
            Err(ref err) => return map_core_error(err),
        };
        handle_ref.bump_accessibility_revision();
        if !out_revoked.is_null() {
            // SAFETY: `out_revoked` was verified non-null and writable.
            unsafe {
                *out_revoked = u32::from(revoked);
            }
        }
        FfiStatus::Ok
    })
}

/// Synchronizes checkpoints for the active tab and serializes the Live AI Inspector snapshot as a
/// UTF-8 JSON C string.
///
/// On success, writes a heap-allocated C string pointer into `out_json` that the caller must free
/// with [`browser_app_string_free`](crate::browser_app_string_free).
///
/// # Safety
///
/// - `handle` must be null or a valid, exclusively borrowed pointer from
///   [`browser_app_create`](crate::browser_app_create).
/// - `out_json` must be null or a valid, writable pointer to a `*mut c_char`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn browser_app_ai_inspector_snapshot_json(
    handle: *mut BrowserAppHandle,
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

        // SAFETY: `handle` is non-null and exclusively accessible per the safety contract.
        let handle_ref = unsafe { &mut *handle };
        let active_tab_id = handle_ref.app.tabs().active_tab().map(|tab| tab.id);
        if let Some(tab_id) = active_tab_id {
            let _ = handle_ref.app.sync_ai_inspector_checkpoints(tab_id);
        }

        let handoff = handle_ref.app.orchestrator().handoff();
        let (mode_code, mode_name) = encode_handoff_mode(handoff.state());
        let execution_mode = match handle_ref.app.config().execution_mode {
            ExecutionMode::Headless => "headless",
            ExecutionMode::Gui => "gui",
        };
        let inspector = handle_ref.app.ui().ai_inspector();
        let payload = json!({
            "active_tab_id": active_tab_id.map(|id| id.0),
            "execution_mode": execution_mode,
            "handoff_mode_code": mode_code,
            "handoff_mode": mode_name,
            "can_emit_agent_updates": handoff.can_emit_agent_updates(),
            "emergency_stop_triggered": handle_ref.app.ui().emergency_stop_triggered(),
            "is_paused": inspector.is_paused,
            "active_agent_id": inspector.active_agent_id,
            "activity_stream": inspector.activity_stream,
            "checkpoints": inspector.checkpoints,
            "chat_policy": inspector.chat_policy,
        });

        // SAFETY: `out_json` was verified non-null and writable.
        unsafe { write_json_string(serde_json::to_string(&payload), out_json) }
    })
}

/// Pauses autonomous agent execution with a mandatory non-empty UTF-8 `reason_utf8` and writes
/// the JSON outcome into `out_result_json`.
///
/// The caller must free `*out_result_json` with
/// [`browser_app_string_free`](crate::browser_app_string_free).
///
/// # Safety
///
/// - `handle` must be null or a valid, exclusively borrowed pointer from
///   [`browser_app_create`](crate::browser_app_create).
/// - `reason_utf8` must be null or a valid NUL-terminated UTF-8 C string.
/// - `out_result_json` must be null or a valid, writable pointer to a `*mut c_char`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn browser_app_ai_inspector_pause(
    handle: *mut BrowserAppHandle,
    reason_utf8: *const c_char,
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
        if handle.is_null() || reason_utf8.is_null() {
            return FfiStatus::NullPointer;
        }
        // SAFETY: `reason_utf8` was verified non-null and NUL-terminated.
        let reason = match unsafe { read_c_str_utf8(reason_utf8) } {
            Ok(s) => s,
            Err(status) => return status,
        };
        let trimmed = match validate_non_empty_reason(reason) {
            Ok(s) => s,
            Err(status) => return status,
        };

        // SAFETY: `handle` is non-null and exclusively accessible per the safety contract.
        let handle_ref = unsafe { &mut *handle };
        let tab_id = match active_tab_id_or_err(handle_ref) {
            Ok(id) => id,
            Err(status) => return status,
        };
        let outcome = match handle_ref.app.handle_ai_inspector_command(
            AiInspectorCommand::PauseAgent {
                reason: trimmed.to_owned(),
            },
            tab_id,
            None,
            TrustLevel::UserDirect,
        ) {
            Ok(outcome) => outcome,
            Err(ref err) => return map_agent_error(err),
        };
        handle_ref.bump_accessibility_revision();
        // SAFETY: `out_result_json` was verified non-null and writable.
        unsafe { write_json_string(serde_json::to_string(&outcome), out_result_json) }
    })
}

/// Resumes paused autonomous agent execution and writes the JSON outcome into `out_result_json`.
///
/// The caller must free `*out_result_json` with
/// [`browser_app_string_free`](crate::browser_app_string_free).
///
/// # Safety
///
/// - `handle` must be null or a valid, exclusively borrowed pointer from
///   [`browser_app_create`](crate::browser_app_create).
/// - `out_result_json` must be null or a valid, writable pointer to a `*mut c_char`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn browser_app_ai_inspector_resume(
    handle: *mut BrowserAppHandle,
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
        if handle.is_null() {
            return FfiStatus::NullPointer;
        }

        // SAFETY: `handle` is non-null and exclusively accessible per the safety contract.
        let handle_ref = unsafe { &mut *handle };
        let tab_id = match active_tab_id_or_err(handle_ref) {
            Ok(id) => id,
            Err(status) => return status,
        };
        let outcome = match handle_ref.app.handle_ai_inspector_command(
            AiInspectorCommand::ResumeAgent,
            tab_id,
            None,
            TrustLevel::UserDirect,
        ) {
            Ok(outcome) => outcome,
            Err(ref err) => return map_agent_error(err),
        };
        handle_ref.bump_accessibility_revision();
        // SAFETY: `out_result_json` was verified non-null and writable.
        unsafe { write_json_string(serde_json::to_string(&outcome), out_result_json) }
    })
}

/// Injects a human steering directive into the Live AI Inspector with a mandatory non-empty UTF-8
/// `directive_utf8` and writes the JSON outcome into `out_result_json`.
///
/// The caller must free `*out_result_json` with
/// [`browser_app_string_free`](crate::browser_app_string_free).
///
/// # Safety
///
/// - `handle` must be null or a valid, exclusively borrowed pointer from
///   [`browser_app_create`](crate::browser_app_create).
/// - `directive_utf8` must be null or a valid NUL-terminated UTF-8 C string.
/// - `out_result_json` must be null or a valid, writable pointer to a `*mut c_char`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn browser_app_ai_inspector_inject_directive(
    handle: *mut BrowserAppHandle,
    directive_utf8: *const c_char,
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
        if handle.is_null() || directive_utf8.is_null() {
            return FfiStatus::NullPointer;
        }
        // SAFETY: `directive_utf8` was verified non-null and NUL-terminated.
        let directive = match unsafe { read_c_str_utf8(directive_utf8) } {
            Ok(s) => s,
            Err(status) => return status,
        };
        let trimmed = match validate_non_empty_reason(directive) {
            Ok(s) => s,
            Err(status) => return status,
        };

        // SAFETY: `handle` is non-null and exclusively accessible per the safety contract.
        let handle_ref = unsafe { &mut *handle };
        let tab_id = match active_tab_id_or_err(handle_ref) {
            Ok(id) => id,
            Err(status) => return status,
        };
        let outcome = match handle_ref.app.handle_ai_inspector_command(
            AiInspectorCommand::InjectDirective {
                directive: trimmed.to_owned(),
            },
            tab_id,
            None,
            TrustLevel::UserDirect,
        ) {
            Ok(outcome) => outcome,
            Err(ref err) => return map_agent_error(err),
        };
        handle_ref.bump_accessibility_revision();
        // SAFETY: `out_result_json` was verified non-null and writable.
        unsafe { write_json_string(serde_json::to_string(&outcome), out_result_json) }
    })
}

/// Rolls back `steps` (`>= 1`) recorded agent steps on the active tab with a mandatory non-empty
/// human `reason_utf8`, failing closed with [`FfiStatus::InvalidArgument`] when `steps == 0` or
/// `reason_utf8` is blank.
///
/// Writes the JSON outcome into `out_result_json`. The caller must free `*out_result_json` with
/// [`browser_app_string_free`](crate::browser_app_string_free).
///
/// # Safety
///
/// - `handle` must be null or a valid, exclusively borrowed pointer from
///   [`browser_app_create`](crate::browser_app_create).
/// - `reason_utf8` must be null or a valid NUL-terminated UTF-8 C string.
/// - `out_result_json` must be null or a valid, writable pointer to a `*mut c_char`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn browser_app_rollback_agent_steps(
    handle: *mut BrowserAppHandle,
    steps: u32,
    reason_utf8: *const c_char,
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
        if handle.is_null() || reason_utf8.is_null() {
            return FfiStatus::NullPointer;
        }
        if steps == 0 {
            return FfiStatus::InvalidArgument;
        }
        // SAFETY: `reason_utf8` was verified non-null and NUL-terminated.
        let reason = match unsafe { read_c_str_utf8(reason_utf8) } {
            Ok(s) => s,
            Err(status) => return status,
        };
        let trimmed = match validate_non_empty_reason(reason) {
            Ok(s) => s,
            Err(status) => return status,
        };

        // SAFETY: `handle` is non-null and exclusively accessible per the safety contract.
        let handle_ref = unsafe { &mut *handle };
        let tab_id = match active_tab_id_or_err(handle_ref) {
            Ok(id) => id,
            Err(status) => return status,
        };
        let outcome = match handle_ref.app.handle_ai_inspector_command(
            AiInspectorCommand::RollbackAgentSteps {
                steps: steps as usize,
                reason: trimmed.to_owned(),
            },
            tab_id,
            None,
            TrustLevel::UserDirect,
        ) {
            Ok(outcome) => outcome,
            Err(ref err) => return map_agent_error(err),
        };
        handle_ref.bump_accessibility_revision();
        // SAFETY: `out_result_json` was verified non-null and writable.
        unsafe { write_json_string(serde_json::to_string(&outcome), out_result_json) }
    })
}

/// Restores the active tab to a specific `checkpoint_id` with a mandatory non-empty human
/// `reason_utf8`, failing closed with [`FfiStatus::InvalidArgument`] when `reason_utf8` is blank.
///
/// Writes the JSON outcome into `out_result_json`. The caller must free `*out_result_json` with
/// [`browser_app_string_free`](crate::browser_app_string_free).
///
/// # Safety
///
/// - `handle` must be null or a valid, exclusively borrowed pointer from
///   [`browser_app_create`](crate::browser_app_create).
/// - `reason_utf8` must be null or a valid NUL-terminated UTF-8 C string.
/// - `out_result_json` must be null or a valid, writable pointer to a `*mut c_char`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn browser_app_restore_checkpoint(
    handle: *mut BrowserAppHandle,
    checkpoint_id: u64,
    reason_utf8: *const c_char,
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
        if handle.is_null() || reason_utf8.is_null() {
            return FfiStatus::NullPointer;
        }
        // SAFETY: `reason_utf8` was verified non-null and NUL-terminated.
        let reason = match unsafe { read_c_str_utf8(reason_utf8) } {
            Ok(s) => s,
            Err(status) => return status,
        };
        let trimmed = match validate_non_empty_reason(reason) {
            Ok(s) => s,
            Err(status) => return status,
        };

        // SAFETY: `handle` is non-null and exclusively accessible per the safety contract.
        let handle_ref = unsafe { &mut *handle };
        let tab_id = match active_tab_id_or_err(handle_ref) {
            Ok(id) => id,
            Err(status) => return status,
        };
        let outcome = match handle_ref.app.handle_ai_inspector_command(
            AiInspectorCommand::RestoreCheckpoint {
                checkpoint_id,
                reason: trimmed.to_owned(),
            },
            tab_id,
            None,
            TrustLevel::UserDirect,
        ) {
            Ok(outcome) => outcome,
            Err(ref err) => return map_agent_error(err),
        };
        handle_ref.bump_accessibility_revision();
        // SAFETY: `out_result_json` was verified non-null and writable.
        unsafe { write_json_string(serde_json::to_string(&outcome), out_result_json) }
    })
}
