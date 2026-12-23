//! Panic-safe `extern "C"` updater entrypoints (`browser_app_check_update_json` and
//! `browser_app_download_verified_update_apk`).

use std::ffi::c_char;
use std::ptr;

#[cfg(feature = "updater")]
use browser_core::{UpdateKeyRing, checked_current_utc_timestamp_ms};
#[cfg(feature = "updater")]
use serde_json::json;

use crate::string_ffi::read_c_str_utf8;
#[cfg(feature = "updater")]
use crate::string_ffi::write_json_string;
use crate::types::{BrowserAppHandle, FfiStatus, run_ffi_boundary};

use super::MAX_UPDATE_ARTIFACT_BYTES;
#[cfg(feature = "updater")]
use super::fetcher::with_isolated_updater_fetcher;
#[cfg(not(feature = "updater"))]
use super::verify::validate_update_channel_discriminant;
#[cfg(feature = "updater")]
use super::verify::{decode_update_channel, validate_apk_dest_path};
#[cfg(feature = "updater")]
use super::{
    check_update_with_fetcher_and_keyring, current_ffi_target_triple,
    download_and_verify_apk_with_fetcher, serialize_update_check_outcome,
};

/// Checks for a signed update manifest (`update-manifest.json` + `update-manifest.json.sig`)
/// against `browser_core::UpdateKeyRing::default_pinned` (enforcing Ed25519 signature,
/// expiration, anti-downgrade, and strict HTTPS checks) and writes a structured JSON outcome into
/// `*out_json`.
///
/// Returns [`FfiStatus::Unsupported`] when compiled without `feature = "updater"`.
///
/// # Safety
///
/// - `handle` must be a valid non-null [`BrowserAppHandle`] pointer.
/// - `current_version_utf8` must be a valid NUL-terminated UTF-8 C string.
/// - `out_json` must be a valid, non-null writable pointer. On [`FfiStatus::Ok`], the caller owns
///   `*out_json` and must free it with [`crate::browser_app_string_free`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn browser_app_check_update_json(
    handle: *const BrowserAppHandle,
    channel: u32,
    current_version_utf8: *const c_char,
    out_json: *mut *mut c_char,
) -> i32 {
    run_ffi_boundary(|| {
        if out_json.is_null() {
            return FfiStatus::NullPointer;
        }
        // SAFETY: `out_json` was verified non-null and writable per contract.
        unsafe {
            *out_json = ptr::null_mut();
        }
        if handle.is_null() || current_version_utf8.is_null() {
            return FfiStatus::NullPointer;
        }

        // SAFETY: `current_version_utf8` was verified non-null and NUL-terminated per contract.
        let current_version = match unsafe { read_c_str_utf8(current_version_utf8) } {
            Ok(version) if !version.trim().is_empty() => version.trim(),
            Ok(_) => return FfiStatus::InvalidArgument,
            Err(status) => return status,
        };

        #[cfg(not(feature = "updater"))]
        {
            let _ = current_version;
            if let Err(status) = validate_update_channel_discriminant(channel) {
                return status;
            }
            FfiStatus::Unsupported
        }

        #[cfg(feature = "updater")]
        {
            let parsed_channel = match decode_update_channel(channel) {
                Ok(parsed) => parsed,
                Err(status) => return status,
            };
            // SAFETY: `handle` was verified non-null and points to a live `BrowserAppHandle`.
            let Some(handle_ref) = (unsafe { handle.as_ref() }) else {
                return FfiStatus::NullPointer;
            };
            if !handle_ref.app.has_http_fetcher() {
                return FfiStatus::PolicyDenied;
            }
            let key_ring = match UpdateKeyRing::default_pinned() {
                Ok(ring) => ring,
                Err(_) => return FfiStatus::PolicyDenied,
            };
            let now_utc_ms = match checked_current_utc_timestamp_ms() {
                Ok(ts) => ts,
                Err(_) => return FfiStatus::InternalError,
            };
            let outcome = match with_isolated_updater_fetcher(|fetcher| {
                check_update_with_fetcher_and_keyring(
                    fetcher,
                    &key_ring,
                    parsed_channel,
                    current_version,
                    current_ffi_target_triple(),
                    now_utc_ms,
                )
            }) {
                Ok(outcome) => outcome,
                Err((status, _)) => return status,
            };
            let payload = serialize_update_check_outcome(&outcome);
            // SAFETY: `out_json` was verified non-null and writable.
            unsafe { write_json_string(serde_json::to_string(&payload), out_json) }
        }
    })
}

/// Downloads a verified update APK over strict HTTPS into an app-private destination path,
/// streaming-verifies its exact byte length and SHA-256 digest before committing the file, and
/// deletes any staged temporary bytes on mismatch or error.
///
/// Returns [`FfiStatus::Unsupported`] when compiled without `feature = "updater"`.
///
/// # Safety
///
/// - `handle` must be a valid non-null [`BrowserAppHandle`] pointer.
/// - `artifact_url_utf8`, `expected_sha256_utf8`, and `dest_path_utf8` must be valid
///   NUL-terminated UTF-8 C strings.
/// - `out_result_json` must be a valid, non-null writable pointer. On [`FfiStatus::Ok`], the
///   caller owns `*out_result_json` and must free it with [`crate::browser_app_string_free`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn browser_app_download_verified_update_apk(
    handle: *const BrowserAppHandle,
    artifact_url_utf8: *const c_char,
    expected_sha256_utf8: *const c_char,
    expected_size_bytes: u64,
    dest_path_utf8: *const c_char,
    out_result_json: *mut *mut c_char,
) -> i32 {
    run_ffi_boundary(|| {
        if out_result_json.is_null() {
            return FfiStatus::NullPointer;
        }
        // SAFETY: `out_result_json` was verified non-null and writable per contract.
        unsafe {
            *out_result_json = ptr::null_mut();
        }
        if handle.is_null()
            || artifact_url_utf8.is_null()
            || expected_sha256_utf8.is_null()
            || dest_path_utf8.is_null()
        {
            return FfiStatus::NullPointer;
        }
        if expected_size_bytes == 0 || expected_size_bytes > MAX_UPDATE_ARTIFACT_BYTES {
            return FfiStatus::InvalidArgument;
        }

        // SAFETY: All three C string pointers were verified non-null and NUL-terminated.
        let artifact_url = match unsafe { read_c_str_utf8(artifact_url_utf8) } {
            Ok(s) => s,
            Err(status) => return status,
        };
        let expected_sha256 = match unsafe { read_c_str_utf8(expected_sha256_utf8) } {
            Ok(s) => s,
            Err(status) => return status,
        };
        let dest_path_str = match unsafe { read_c_str_utf8(dest_path_utf8) } {
            Ok(s) => s,
            Err(status) => return status,
        };

        #[cfg(not(feature = "updater"))]
        {
            let _ = (artifact_url, expected_sha256, dest_path_str);
            FfiStatus::Unsupported
        }

        #[cfg(feature = "updater")]
        {
            let dest_path = match validate_apk_dest_path(dest_path_str) {
                Ok(path) => path,
                Err(status) => return status,
            };
            // SAFETY: `handle` was verified non-null and points to a live `BrowserAppHandle`.
            let Some(handle_ref) = (unsafe { handle.as_ref() }) else {
                return FfiStatus::NullPointer;
            };
            if !handle_ref.app.has_http_fetcher() {
                return FfiStatus::PolicyDenied;
            }
            let verified_bytes = match with_isolated_updater_fetcher(|fetcher| {
                download_and_verify_apk_with_fetcher(
                    fetcher,
                    artifact_url,
                    expected_sha256,
                    expected_size_bytes,
                    &dest_path,
                )
            }) {
                Ok(bytes) => bytes,
                Err((status, _)) => return status,
            };
            let payload = json!({
                "status": "verified",
                "path": dest_path.to_string_lossy(),
                "sha256": expected_sha256.trim().to_ascii_lowercase(),
                "size_bytes": verified_bytes,
            });
            // SAFETY: `out_result_json` was verified non-null and writable.
            unsafe { write_json_string(serde_json::to_string(&payload), out_result_json) }
        }
    })
}
