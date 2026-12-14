//! Active-tab `AgentTranslationOverride` C-ABI entrypoints (`DefaultEnglish`,
//! `OriginalLanguage`, and `UserRequestedLanguage` with RFC 5646 BCP-47 tag validation).

use std::ffi::c_char;
use std::ptr;

use browser_core::TabManager;
use serde_json::json;

use crate::string_ffi::{read_c_str_utf8, write_json_string};
use crate::types::{
    BROWSER_APP_TRANSLATION_OVERRIDE_DEFAULT_ENGLISH,
    BROWSER_APP_TRANSLATION_OVERRIDE_ORIGINAL_LANGUAGE,
    BROWSER_APP_TRANSLATION_OVERRIDE_USER_REQUESTED, BrowserAppHandle, FfiAgentTranslationOverride,
    FfiStatus, run_ffi_boundary,
};

/// Maximum permitted byte length of a BCP-47 language tag (matches `web-engine`).
const MAX_BCP47_TAG_LEN: usize = 64;

const fn is_bidi_or_format_char(ch: char) -> bool {
    matches!(
        ch,
        '\u{061C}'
            | '\u{200E}'
            | '\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2066}'..='\u{2069}'
            | '\u{00AD}'
            | '\u{200B}'..='\u{200D}'
            | '\u{2060}'
            | '\u{FEFF}'
    )
}

/// Validates and canonicalizes an RFC 5646 BCP-47 language tag (e.g. `"pt-br"` -> `"pt-BR"`,
/// `"zh-hans"` -> `"zh-Hans"`), mirroring `web_engine::TranslationTargetLanguage::parse`.
fn parse_canonical_bcp47(raw: &str) -> Result<String, FfiStatus> {
    if raw.is_empty() || raw.len() > MAX_BCP47_TAG_LEN {
        return Err(FfiStatus::InvalidArgument);
    }
    if raw
        .chars()
        .any(|c| c.is_control() || c.is_whitespace() || is_bidi_or_format_char(c))
    {
        return Err(FfiStatus::InvalidArgument);
    }
    if !raw.is_ascii() || raw.starts_with('-') || raw.ends_with('-') {
        return Err(FfiStatus::InvalidArgument);
    }

    let subtags: Vec<&str> = raw.split('-').collect();
    if subtags.iter().any(|s| s.is_empty()) {
        return Err(FfiStatus::InvalidArgument);
    }

    let Some(&primary) = subtags.first() else {
        return Err(FfiStatus::InvalidArgument);
    };
    if !(2..=3).contains(&primary.len()) || !primary.bytes().all(|b| b.is_ascii_alphabetic()) {
        return Err(FfiStatus::InvalidArgument);
    }

    let mut canonical = Vec::with_capacity(subtags.len());
    canonical.push(primary.to_ascii_lowercase());

    let mut in_extension_or_private = false;
    let mut expecting_ext_value = false;
    let mut seen_script = false;
    let mut seen_region = false;

    for &subtag in subtags.get(1..).unwrap_or(&[]) {
        if !(1..=8).contains(&subtag.len()) || !subtag.bytes().all(|b| b.is_ascii_alphanumeric()) {
            return Err(FfiStatus::InvalidArgument);
        }

        if expecting_ext_value {
            if subtag.len() < 2 {
                return Err(FfiStatus::InvalidArgument);
            }
            canonical.push(subtag.to_ascii_lowercase());
            expecting_ext_value = false;
            continue;
        }

        if subtag.len() == 1 {
            in_extension_or_private = true;
            expecting_ext_value = true;
            canonical.push(subtag.to_ascii_lowercase());
            continue;
        }

        if in_extension_or_private {
            canonical.push(subtag.to_ascii_lowercase());
            continue;
        }

        if !seen_script
            && !seen_region
            && subtag.len() == 4
            && subtag.bytes().all(|b| b.is_ascii_alphabetic())
        {
            seen_script = true;
            let mut chars = subtag.chars();
            let mut formatted = String::with_capacity(4);
            if let Some(first) = chars.next() {
                formatted.push(first.to_ascii_uppercase());
            }
            for ch in chars {
                formatted.push(ch.to_ascii_lowercase());
            }
            canonical.push(formatted);
            continue;
        }

        if !seen_region
            && ((subtag.len() == 2 && subtag.bytes().all(|b| b.is_ascii_alphabetic()))
                || (subtag.len() == 3 && subtag.bytes().all(|b| b.is_ascii_digit())))
        {
            seen_region = true;
            canonical.push(subtag.to_ascii_uppercase());
            continue;
        }

        let is_variant = (5..=8).contains(&subtag.len())
            || (subtag.len() == 4 && subtag.as_bytes().first().is_some_and(u8::is_ascii_digit));
        if is_variant {
            canonical.push(subtag.to_ascii_lowercase());
            continue;
        }

        return Err(FfiStatus::InvalidArgument);
    }

    if expecting_ext_value {
        return Err(FfiStatus::InvalidArgument);
    }

    Ok(canonical.join("-"))
}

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

        let next_override = match mode {
            BROWSER_APP_TRANSLATION_OVERRIDE_DEFAULT_ENGLISH => {
                FfiAgentTranslationOverride::DefaultEnglish
            }
            BROWSER_APP_TRANSLATION_OVERRIDE_ORIGINAL_LANGUAGE => {
                FfiAgentTranslationOverride::OriginalLanguage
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
                let canonical = match parse_canonical_bcp47(raw_tag) {
                    Ok(tag) => tag,
                    Err(status) => return status,
                };
                FfiAgentTranslationOverride::UserRequestedLanguage(canonical)
            }
            _ => return FfiStatus::InvalidArgument,
        };

        // SAFETY: `handle` is non-null and exclusively accessible per the safety contract.
        let handle_ref = unsafe { &mut *handle };
        let Some(active_tab_id) = handle_ref.app.tabs().active_tab().map(|tab| tab.id) else {
            return FfiStatus::TabNotFound;
        };

        match next_override {
            FfiAgentTranslationOverride::DefaultEnglish => {
                handle_ref.tab_translation_overrides.remove(&active_tab_id);
            }
            other => {
                handle_ref
                    .tab_translation_overrides
                    .insert(active_tab_id, other);
            }
        }
        FfiStatus::Ok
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

        let active_override = handle_ref
            .tab_translation_overrides
            .get(&active_tab_id)
            .cloned()
            .unwrap_or_default();

        let (mode_code, mode_name, language, provenance) = match &active_override {
            FfiAgentTranslationOverride::DefaultEnglish => (
                BROWSER_APP_TRANSLATION_OVERRIDE_DEFAULT_ENGLISH,
                "default_english",
                Some("en"),
                "policy_default",
            ),
            FfiAgentTranslationOverride::OriginalLanguage => (
                BROWSER_APP_TRANSLATION_OVERRIDE_ORIGINAL_LANGUAGE,
                "original_language",
                None,
                "explicit_user_request",
            ),
            FfiAgentTranslationOverride::UserRequestedLanguage(tag) => (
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
