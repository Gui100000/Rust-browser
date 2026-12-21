//! Panic-safe C-ABI updater entrypoints for signed manifest verification and streaming SHA-256
//! verified APK staging on Android and desktop hosts.

use std::ffi::c_char;
use std::ptr;

#[cfg(feature = "updater")]
use std::fs::{self, File};
#[cfg(feature = "updater")]
use std::io::Write;
#[cfg(feature = "updater")]
use std::path::{Component, Path, PathBuf};
#[cfg(feature = "updater")]
use std::sync::atomic::{AtomicU64, Ordering};

#[cfg(feature = "updater")]
use browser_app::{HttpFetcher, HttpRequest};
#[cfg(feature = "updater")]
use browser_core::{
    MAX_UPDATE_MANIFEST_BYTES, MAX_UPDATE_SIGNATURE_BYTES, UpdateChannel, UpdateCheckOutcome,
    UpdateKeyRing, checked_current_utc_timestamp_ms, parse_and_verify_manifest,
    validate_https_update_url, verify_reader_sha256,
};
#[cfg(feature = "updater")]
use serde_json::json;

use crate::string_ffi::read_c_str_utf8;
#[cfg(feature = "updater")]
use crate::string_ffi::write_json_string;
use crate::types::{
    BROWSER_APP_UPDATE_CHANNEL_PRERELEASE, BROWSER_APP_UPDATE_CHANNEL_STABLE, BrowserAppHandle,
    FfiStatus, run_ffi_boundary,
};

#[cfg(feature = "updater")]
const DEFAULT_UPDATE_BASE_URL: &str =
    "https://github.com/Gui100000/Rust-browser/releases/latest/download";

#[cfg(feature = "updater")]
const DEFAULT_PRERELEASE_UPDATE_BASE_URL: &str =
    "https://github.com/Gui100000/Rust-browser/releases/download/prerelease";

#[cfg(feature = "updater")]
static STAGING_TEMP_SEQ: AtomicU64 = AtomicU64::new(1);

/// Returns the Rust target triple for this compiled `browser-app-ffi` binary.
#[cfg(feature = "updater")]
#[must_use]
pub(crate) const fn current_ffi_target_triple() -> &'static str {
    #[cfg(all(target_arch = "x86_64", target_os = "linux"))]
    {
        "x86_64-unknown-linux-gnu"
    }
    #[cfg(all(target_arch = "aarch64", target_os = "linux"))]
    {
        "aarch64-unknown-linux-gnu"
    }
    #[cfg(all(target_arch = "x86_64", target_os = "macos"))]
    {
        "x86_64-apple-darwin"
    }
    #[cfg(all(target_arch = "aarch64", target_os = "macos"))]
    {
        "aarch64-apple-darwin"
    }
    #[cfg(all(target_arch = "x86_64", target_os = "windows"))]
    {
        "x86_64-pc-windows-msvc"
    }
    #[cfg(all(target_arch = "aarch64", target_os = "windows"))]
    {
        "aarch64-pc-windows-msvc"
    }
    #[cfg(all(target_arch = "aarch64", target_os = "android"))]
    {
        "aarch64-linux-android"
    }
    #[cfg(not(any(
        all(target_arch = "x86_64", target_os = "linux"),
        all(target_arch = "aarch64", target_os = "linux"),
        all(target_arch = "x86_64", target_os = "macos"),
        all(target_arch = "aarch64", target_os = "macos"),
        all(target_arch = "x86_64", target_os = "windows"),
        all(target_arch = "aarch64", target_os = "windows"),
        all(target_arch = "aarch64", target_os = "android"),
    )))]
    {
        "unknown-target"
    }
}

#[cfg(feature = "updater")]
fn decode_update_channel(raw: u32) -> Result<UpdateChannel, FfiStatus> {
    match raw {
        BROWSER_APP_UPDATE_CHANNEL_STABLE => Ok(UpdateChannel::Stable),
        BROWSER_APP_UPDATE_CHANNEL_PRERELEASE => Ok(UpdateChannel::Prerelease),
        _ => Err(FfiStatus::InvalidArgument),
    }
}

#[cfg(not(feature = "updater"))]
fn validate_update_channel_discriminant(raw: u32) -> Result<(), FfiStatus> {
    match raw {
        BROWSER_APP_UPDATE_CHANNEL_STABLE | BROWSER_APP_UPDATE_CHANNEL_PRERELEASE => Ok(()),
        _ => Err(FfiStatus::InvalidArgument),
    }
}

#[cfg(feature = "updater")]
pub(crate) fn manifest_urls_for_channel(channel: UpdateChannel) -> (String, String) {
    let base = match channel {
        UpdateChannel::Stable => DEFAULT_UPDATE_BASE_URL,
        UpdateChannel::Prerelease => DEFAULT_PRERELEASE_UPDATE_BASE_URL,
    };
    (
        format!("{base}/update-manifest.json"),
        format!("{base}/update-manifest.json.sig"),
    )
}

#[cfg(feature = "updater")]
fn has_forbidden_path_chars(raw: &str) -> bool {
    raw.chars().any(|ch| {
        ch.is_control()
            || matches!(
                ch,
                '\u{200B}'..='\u{200F}'
                    | '\u{202A}'..='\u{202E}'
                    | '\u{2066}'..='\u{2069}'
                    | '\u{FEFF}'
            )
    })
}

#[cfg(feature = "updater")]
fn validate_apk_dest_path(raw_path: &str) -> Result<PathBuf, FfiStatus> {
    let trimmed = raw_path.trim();
    if trimmed.is_empty() || has_forbidden_path_chars(trimmed) {
        return Err(FfiStatus::InvalidArgument);
    }
    let path = PathBuf::from(trimmed);
    if path
        .components()
        .any(|component| matches!(component, Component::ParentDir))
    {
        return Err(FfiStatus::InvalidArgument);
    }
    if path.file_name().is_none() {
        return Err(FfiStatus::InvalidArgument);
    }
    let Some(parent) = path.parent() else {
        return Err(FfiStatus::InvalidArgument);
    };
    if parent.as_os_str().is_empty() {
        return Err(FfiStatus::InvalidArgument);
    }
    let parent_meta = fs::symlink_metadata(parent).map_err(|_| FfiStatus::InvalidArgument)?;
    if parent_meta.file_type().is_symlink() || !parent_meta.is_dir() {
        return Err(FfiStatus::InvalidArgument);
    }
    if let Ok(dest_meta) = fs::symlink_metadata(&path)
        && (dest_meta.file_type().is_symlink() || dest_meta.is_dir())
    {
        return Err(FfiStatus::InvalidArgument);
    }
    Ok(path)
}

#[cfg(feature = "updater")]
pub(crate) fn check_update_with_fetcher_and_keyring(
    fetcher: &dyn HttpFetcher,
    key_ring: &UpdateKeyRing,
    channel: UpdateChannel,
    current_version: &str,
    target_triple: &str,
    now_utc_ms: u64,
) -> Result<UpdateCheckOutcome, (FfiStatus, String)> {
    let (manifest_url, sig_url) = manifest_urls_for_channel(channel);
    validate_https_update_url(&manifest_url)
        .map_err(|err| (FfiStatus::PolicyDenied, err.to_string()))?;
    validate_https_update_url(&sig_url)
        .map_err(|err| (FfiStatus::PolicyDenied, err.to_string()))?;

    let manifest_resp = fetcher.fetch(&HttpRequest::get(&manifest_url)).map_err(|err| {
        (
            FfiStatus::NavigationFailed,
            format!("failed to fetch update manifest: {err}"),
        )
    })?;
    validate_https_update_url(&manifest_resp.metadata.final_url)
        .map_err(|err| (FfiStatus::PolicyDenied, err.to_string()))?;
    if manifest_resp.metadata.status_code != 200 {
        return Err((
            FfiStatus::NavigationFailed,
            format!(
                "update manifest request failed with HTTP status {}",
                manifest_resp.metadata.status_code
            ),
        ));
    }
    if manifest_resp.body.len() > MAX_UPDATE_MANIFEST_BYTES {
        return Err((
            FfiStatus::PolicyDenied,
            format!(
                "update manifest exceeded maximum size of {MAX_UPDATE_MANIFEST_BYTES} bytes"
            ),
        ));
    }

    let sig_resp = fetcher.fetch(&HttpRequest::get(&sig_url)).map_err(|err| {
        (
            FfiStatus::NavigationFailed,
            format!("failed to fetch update signature: {err}"),
        )
    })?;
    validate_https_update_url(&sig_resp.metadata.final_url)
        .map_err(|err| (FfiStatus::PolicyDenied, err.to_string()))?;
    if sig_resp.metadata.status_code != 200 {
        return Err((
            FfiStatus::NavigationFailed,
            format!(
                "update signature request failed with HTTP status {}",
                sig_resp.metadata.status_code
            ),
        ));
    }
    if sig_resp.body.len() > MAX_UPDATE_SIGNATURE_BYTES {
        return Err((
            FfiStatus::PolicyDenied,
            format!(
                "update signature exceeded maximum size of {MAX_UPDATE_SIGNATURE_BYTES} bytes"
            ),
        ));
    }

    parse_and_verify_manifest(
        &manifest_resp.body,
        &sig_resp.body,
        key_ring,
        channel,
        current_version,
        target_triple,
        now_utc_ms,
    )
    .map_err(|err| (FfiStatus::PolicyDenied, err.to_string()))
}

#[cfg(feature = "updater")]
pub(crate) fn download_and_verify_apk_with_fetcher(
    fetcher: &dyn HttpFetcher,
    artifact_url: &str,
    expected_sha256_hex: &str,
    expected_size_bytes: u64,
    dest_path: &Path,
) -> Result<u64, (FfiStatus, String)> {
    if expected_size_bytes == 0 {
        return Err((
            FfiStatus::InvalidArgument,
            "expected_size_bytes must be greater than zero".to_owned(),
        ));
    }
    let validated_url = validate_https_update_url(artifact_url)
        .map_err(|err| (FfiStatus::PolicyDenied, err.to_string()))?;

    let resp = fetcher
        .fetch(&HttpRequest::get(&validated_url))
        .map_err(|err| {
            (
                FfiStatus::NavigationFailed,
                format!("failed to download update APK: {err}"),
            )
        })?;
    validate_https_update_url(&resp.metadata.final_url)
        .map_err(|err| (FfiStatus::PolicyDenied, err.to_string()))?;
    if resp.metadata.status_code != 200 {
        return Err((
            FfiStatus::NavigationFailed,
            format!(
                "update APK download failed with HTTP status {}",
                resp.metadata.status_code
            ),
        ));
    }

    let Some(parent) = dest_path.parent() else {
        return Err((
            FfiStatus::InvalidArgument,
            "destination APK path must have a parent directory".to_owned(),
        ));
    };
    let seq = STAGING_TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let staging_path = parent.join(format!(
        ".rust-browser-update-{}-{seq}.apk.part",
        std::process::id()
    ));

    let write_result = (|| -> Result<u64, (FfiStatus, String)> {
        {
            let mut file = File::create(&staging_path).map_err(|err| {
                (
                    FfiStatus::InternalError,
                    format!("failed to create staging APK file: {err}"),
                )
            })?;
            file.write_all(&resp.body).map_err(|err| {
                (
                    FfiStatus::InternalError,
                    format!("failed to write staged APK bytes: {err}"),
                )
            })?;
            file.flush().map_err(|err| {
                (
                    FfiStatus::InternalError,
                    format!("failed to flush staged APK bytes: {err}"),
                )
            })?;
        }

        let staged_reader = File::open(&staging_path).map_err(|err| {
            (
                FfiStatus::InternalError,
                format!("failed to reopen staged APK for SHA-256 verification: {err}"),
            )
        })?;
        let verified_bytes =
            verify_reader_sha256(staged_reader, expected_sha256_hex, expected_size_bytes)
                .map_err(|err| (FfiStatus::PolicyDenied, err.to_string()))?;

        fs::rename(&staging_path, dest_path).map_err(|err| {
            (
                FfiStatus::InternalError,
                format!("failed to commit verified APK to destination path: {err}"),
            )
        })?;
        Ok(verified_bytes)
    })();

    if write_result.is_err() {
        let _ = fs::remove_file(&staging_path);
    }
    write_result
}

#[cfg(feature = "updater")]
pub(crate) fn serialize_update_check_outcome(outcome: &UpdateCheckOutcome) -> serde_json::Value {
    match outcome {
        UpdateCheckOutcome::UpToDate {
            current_version,
            key_id,
        } => json!({
            "status": "up_to_date",
            "current_version": current_version,
            "key_id": key_id,
        }),
        UpdateCheckOutcome::UpdateAvailable(update) => json!({
            "status": "update_available",
            "version": update.version.to_string(),
            "channel": update.channel.as_str(),
            "target": update.artifact.target,
            "url": update.artifact.url,
            "sha256": update.artifact.sha256,
            "size_bytes": update.artifact.size_bytes,
            "archive_format": update.artifact.archive_format,
            "key_id": update.key_id,
            "published_at_utc": update.published_at_utc,
        }),
    }
}

/// Checks for a signed update manifest (`update-manifest.json` + `update-manifest.json.sig`)
/// against [`browser_core::UpdateKeyRing::default_pinned`] (enforcing Ed25519 signature,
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
            let handle_ref = unsafe { &*handle };
            let Some(fetcher) = handle_ref.app.http_fetcher() else {
                return FfiStatus::PolicyDenied;
            };
            let key_ring = match UpdateKeyRing::default_pinned() {
                Ok(ring) => ring,
                Err(_) => return FfiStatus::PolicyDenied,
            };
            let now_utc_ms = match checked_current_utc_timestamp_ms() {
                Ok(ts) => ts,
                Err(_) => return FfiStatus::InternalError,
            };
            let outcome = match check_update_with_fetcher_and_keyring(
                fetcher.as_ref(),
                &key_ring,
                parsed_channel,
                current_version,
                current_ffi_target_triple(),
                now_utc_ms,
            ) {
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
        if expected_size_bytes == 0 {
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
            let handle_ref = unsafe { &*handle };
            let Some(fetcher) = handle_ref.app.http_fetcher() else {
                return FfiStatus::PolicyDenied;
            };
            let verified_bytes = match download_and_verify_apk_with_fetcher(
                fetcher.as_ref(),
                artifact_url,
                expected_sha256,
                expected_size_bytes,
                &dest_path,
            ) {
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
