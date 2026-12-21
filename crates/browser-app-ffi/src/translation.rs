//! Active-tab `AgentTranslationOverride` C-ABI entrypoints (`DefaultEnglish`,
//! `OriginalLanguage`, and `UserRequestedLanguage` with RFC 5646 BCP-47 tag validation).

use std::ffi::c_char;
use std::ptr;

use browser_app::AgentError;
use browser_core::{TabManager, TrustLevel};
use browser_ui::{AgentTranslationOverrideMode, TranslationOverrideCommand};
use serde_json::json;

use crate::string_ffi::{read_c_str_utf8, write_json_string};
use crate::types::{
    BROWSER_APP_TRANSLATION_OVERRIDE_DEFAULT_ENGLISH,
    BROWSER_APP_TRANSLATION_OVERRIDE_ORIGINAL_LANGUAGE,
    BROWSER_APP_TRANSLATION_OVERRIDE_USER_REQUESTED, BrowserAppHandle, FfiStatus, map_agent_error,
    run_ffi_boundary,
};

/// Sets the active tab's `AgentTranslationOverride` mode under explicit user request provenance:
/// - [`BROWSER_APP_TRANSLATION_OVERRIDE_DEFAULT_ENGLISH`](crate::BROWSER_APP_TRANSLATION_OVERRIDE_DEFAULT_ENGLISH)
///   (`0`): resets to default fail-closed exact English (`"en"`); `bcp47_lang_utf8` may be null.
/// - [`BROWSER_APP_TRANSLATION_OVERRIDE_ORIGINAL_LANGUAGE`](crate::BROWSER_APP_TRANSLATION_OVERRIDE_ORIGINAL_LANGUAGE)
///   (`1`): allows the AI agent to view the page's original source language; `bcp47_lang_utf8` may
///   be null.
/// - [`BROWSER_APP_TRANSLATION_OVERRIDE_USER_REQUESTED`](crate::BROWSER_APP_TRANSLATION_OVERRIDE_USER_REQUESTED)
///   (`2`): translates the page for the AI agent into the validated RFC 5646 BCP-47 language tag
///   in `bcp47_lang_utf8`. Fails closed with [`FfiStatus::NullPointer`] if `bcp47_lang_utf8` is
///   null, [`FfiStatus::InvalidUtf8`] on invalid UTF-8, or [`FfiStatus::InvalidArgument`] on any
///   malformed BCP-47 tag.
///
/// Any other `mode` discriminant fails closed with [`FfiStatus::InvalidArgument`].
///
/// # Safety
///
/// - `handle` must be null or a valid, exclusively borrowed pointer from
///   [`browser_app_create`](crate::browser_app_create).
/// - `bcp47_lang_utf8` must be null or a valid pointer to a NUL-terminated UTF-8 C string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn browser_app_set_agent_translation_override(
    handle: *mut BrowserAppHandle,
    mode: u32,
    bcp47_lang_utf8: *const c_char,
) -> i32 {
    run_ffi_boundary(|| {
        if handle.is_null() {
            return FfiStatus::NullPointer;
        }

        let command = match mode {
            BROWSER_APP_TRANSLATION_OVERRIDE_DEFAULT_ENGLISH => {
                TranslationOverrideCommand::ResetToDefaultEnglish
            }
            BROWSER_APP_TRANSLATION_OVERRIDE_ORIGINAL_LANGUAGE => {
                TranslationOverrideCommand::SetAgentTranslationOverride {
                    override_mode: AgentTranslationOverrideMode::OriginalLanguage,
                    intended_trust: TrustLevel::UserDirect,
                }
            }
            BROWSER_APP_TRANSLATION_OVERRIDE_USER_REQUESTED => {
                if bcp47_lang_utf8.is_null() {
                    return FfiStatus::NullPointer;
                }
                // SAFETY: `bcp47_lang_utf8` was verified non-null and NUL-terminated.
                let raw_tag = match unsafe { read_c_str_utf8(bcp47_lang_utf8) } {
                    Ok(tag) => tag,
                    Err(status) => return status,
                };
                TranslationOverrideCommand::SetAgentTranslationOverride {
                    override_mode: AgentTranslationOverrideMode::UserRequestedLanguage(
                        raw_tag.to_owned(),
                    ),
                    intended_trust: TrustLevel::UserDirect,
                }
            }
            _ => return FfiStatus::InvalidArgument,
        };

        // SAFETY: `handle` is non-null and exclusively accessible per the safety contract.
        let handle_ref = unsafe { &mut *handle };
        if handle_ref.app.tabs().active_tab().is_none() {
            return FfiStatus::TabNotFound;
        }

        match handle_ref
            .app
            .handle_translation_override_command(command, TrustLevel::UserDirect)
        {
            Ok(_) => FfiStatus::Ok,
            Err(AgentError::Protocol(_)) => FfiStatus::InvalidArgument,
            Err(ref err) => map_agent_error(err),
        }
    })
}

/// Queries the active tab's `AgentTranslationOverride`, writing the mode discriminant into
/// `out_mode` (`BROWSER_APP_TRANSLATION_OVERRIDE_*`) and a structured UTF-8 JSON snapshot into
/// `out_json`.
///
/// On success, writes a heap-allocated C string pointer into `out_json` that the caller must free
/// with [`browser_app_string_free`](crate::browser_app_string_free).
///
/// # Safety
///
/// - `handle` must be null or a valid shared pointer from
///   [`browser_app_create`](crate::browser_app_create).
/// - `out_mode` must be null or a valid, writable pointer to a `u32`.
/// - `out_json` must be null or a valid, writable pointer to a `*mut c_char`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn browser_app_get_agent_translation_override_json(
    handle: *const BrowserAppHandle,
    out_mode: *mut u32,
    out_json: *mut *mut c_char,
) -> i32 {
    run_ffi_boundary(|| {
        if !out_mode.is_null() {
            // SAFETY: `out_mode` was verified non-null and writable per the safety contract.
            unsafe {
                *out_mode = BROWSER_APP_TRANSLATION_OVERRIDE_DEFAULT_ENGLISH;
            }
        }
        if !out_json.is_null() {
            // SAFETY: `out_json` was verified non-null and writable per the safety contract.
            unsafe {
                *out_json = ptr::null_mut();
            }
        }
        if handle.is_null() || out_mode.is_null() || out_json.is_null() {
            return FfiStatus::NullPointer;
        }

        // SAFETY: `handle` is non-null and valid for shared reads per the safety contract.
        let handle_ref = unsafe { &*handle };
        let Some(active_tab_id) = handle_ref.app.tabs().active_tab().map(|tab| tab.id) else {
            return FfiStatus::TabNotFound;
        };

        let active_override = handle_ref.app.active_agent_translation_override_mode();

        let (mode_code, mode_name, language, provenance) = match &active_override {
            AgentTranslationOverrideMode::DefaultEnglish => (
                BROWSER_APP_TRANSLATION_OVERRIDE_DEFAULT_ENGLISH,
                "default_english",
                Some("en"),
                "policy_default",
            ),
            AgentTranslationOverrideMode::OriginalLanguage => (
                BROWSER_APP_TRANSLATION_OVERRIDE_ORIGINAL_LANGUAGE,
                "original_language",
                None,
                "explicit_user_request",
            ),
            AgentTranslationOverrideMode::UserRequestedLanguage(tag) => (
                BROWSER_APP_TRANSLATION_OVERRIDE_USER_REQUESTED,
                "user_requested_language",
                Some(tag.as_str()),
                "explicit_user_request",
            ),
        };

        let payload = json!({
            "tab_id": active_tab_id.0,
            "mode_code": mode_code,
            "mode": mode_name,
            "language": language,
            "provenance": provenance,
        });

        // SAFETY: `out_json` was verified non-null and writable.
        let write_status = unsafe { write_json_string(serde_json::to_string(&payload), out_json) };
        if write_status == FfiStatus::Ok {
            // SAFETY: `out_mode` was verified non-null and writable.
            unsafe {
                *out_mode = mode_code;
            }
        }
        write_status
    })
}
