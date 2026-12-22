//! Panic-safe C-ABI updater entrypoints for signed manifest verification and streaming SHA-256
//! verified APK staging on Android and desktop hosts.

#[cfg(all(test, feature = "updater"))]
use std::cell::RefCell;
use std::ffi::c_char;
use std::ptr;

#[cfg(feature = "updater")]
use std::fs;
#[cfg(feature = "updater")]
use std::io::{Cursor, ErrorKind};
#[cfg(feature = "updater")]
use std::path::{Component, Path, PathBuf};
#[cfg(all(test, feature = "updater"))]
use std::sync::Arc;
#[cfg(feature = "updater")]
use std::time::Duration;

#[cfg(feature = "updater")]
use browser_app::{
    EngineNavigationPolicy, HttpFetchError, HttpFetchLimits, HttpFetcher, HttpRequest,
    HttpResponse, PureRustHttpFetcher,
};
#[cfg(feature = "updater")]
use browser_core::secure_fs::write_file_atomic;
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

/// Maximum permitted byte length for a downloaded update artifact (256 MiB).
pub(crate) const MAX_UPDATE_ARTIFACT_BYTES: u64 = 256 * 1024 * 1024;

/// Socket read timeout configured for isolated FFI updater artifact downloads (120 seconds),
/// matching desktop `UpdaterHttpFetcher`.
#[cfg(feature = "updater")]
pub(crate) const UPDATER_READ_TIMEOUT: Duration = Duration::from_secs(120);

/// Returns the strict HTTPS-only [`EngineNavigationPolicy`] used by the isolated FFI updater.
///
/// Enforces `https_only(true)`, restricts `allowed_schemes` to `["https"]`, disallows
/// `about:blank`, and preserves fail-closed `block_private_networks` and
/// `block_https_downgrades` invariants.
#[cfg(feature = "updater")]
#[must_use]
pub(crate) fn updater_https_navigation_policy() -> EngineNavigationPolicy {
    let mut policy = EngineNavigationPolicy::default().with_https_only(true);
    policy.allowed_schemes = vec!["https".to_owned()];
    policy.allow_about_blank = false;
    policy
}

/// Returns tight [`HttpFetchLimits`] for `update-manifest.json` fetches (256 KiB).
#[cfg(feature = "updater")]
#[must_use]
pub(crate) fn updater_manifest_http_limits() -> HttpFetchLimits {
    HttpFetchLimits {
        max_body_bytes: MAX_UPDATE_MANIFEST_BYTES,
        read_timeout: UPDATER_READ_TIMEOUT,
        ..HttpFetchLimits::default()
    }
}

/// Returns tight [`HttpFetchLimits`] for `update-manifest.json.sig` fetches (16 KiB).
#[cfg(feature = "updater")]
#[must_use]
pub(crate) fn updater_signature_http_limits() -> HttpFetchLimits {
    HttpFetchLimits {
        max_body_bytes: MAX_UPDATE_SIGNATURE_BYTES,
        read_timeout: UPDATER_READ_TIMEOUT,
        ..HttpFetchLimits::default()
    }
}

/// Returns dedicated [`HttpFetchLimits`] for remote update APK artifact downloads (256 MiB / 120s).
#[cfg(feature = "updater")]
#[must_use]
pub(crate) fn updater_artifact_http_limits() -> HttpFetchLimits {
    HttpFetchLimits {
        max_body_bytes: MAX_UPDATE_ARTIFACT_BYTES as usize,
        read_timeout: UPDATER_READ_TIMEOUT,
        ..HttpFetchLimits::default()
    }
}

/// Constructs an isolated, cookie-free HTTPS-only [`PureRustHttpFetcher`] with custom `limits`.
#[cfg(feature = "updater")]
#[must_use]
pub(crate) fn build_updater_http_fetcher_with_limits(
    limits: HttpFetchLimits,
) -> PureRustHttpFetcher {
    PureRustHttpFetcher::new()
        .with_navigation_policy(updater_https_navigation_policy())
        .with_limits(limits)
}

/// Dedicated, cookie-free Pure-Rust HTTP fetcher for FFI updater manifest, signature, and APK
/// downloads. Never borrows the browsing session's shared `CookieJar` or navigation limits.
#[cfg(feature = "updater")]
pub(crate) struct FfiUpdaterHttpFetcher {
    pub(crate) manifest: PureRustHttpFetcher,
    pub(crate) signature: PureRustHttpFetcher,
    pub(crate) artifact: PureRustHttpFetcher,
}

#[cfg(feature = "updater")]
impl FfiUpdaterHttpFetcher {
    /// Creates a fresh isolated updater fetcher pair for manifest/signature JSON and APK downloads.
    #[must_use]
    pub(crate) fn new() -> Self {
        Self {
            manifest: build_updater_http_fetcher_with_limits(updater_manifest_http_limits()),
            signature: build_updater_http_fetcher_with_limits(updater_signature_http_limits()),
            artifact: build_updater_http_fetcher_with_limits(updater_artifact_http_limits()),
        }
    }

    /// Selects the appropriately bounded fetcher based on the target resource path.
    #[must_use]
    pub(crate) fn select_fetcher(&self, request: &HttpRequest) -> &PureRustHttpFetcher {
        if request.url.ends_with(".sig") {
            &self.signature
        } else if request.url.ends_with(".json") {
            &self.manifest
        } else {
            &self.artifact
        }
    }
}

#[cfg(feature = "updater")]
impl HttpFetcher for FfiUpdaterHttpFetcher {
    fn fetch(&self, request: &HttpRequest) -> Result<HttpResponse, HttpFetchError> {
        self.select_fetcher(request).fetch(request)
    }
}

#[cfg(all(test, feature = "updater"))]
thread_local! {
    static TEST_UPDATER_FETCHER_OVERRIDE: RefCell<Option<Arc<dyn HttpFetcher>>> =
        const { RefCell::new(None) };
}

#[cfg(all(test, feature = "updater"))]
pub(crate) struct ScopedTestUpdaterFetcher {
    previous: Option<Arc<dyn HttpFetcher>>,
}

#[cfg(all(test, feature = "updater"))]
impl Drop for ScopedTestUpdaterFetcher {
    fn drop(&mut self) {
        TEST_UPDATER_FETCHER_OVERRIDE.with(|slot| {
            *slot.borrow_mut() = self.previous.take();
        });
    }
}

/// Installs a thread-local updater [`HttpFetcher`] override for offline C-ABI unit tests.
#[cfg(all(test, feature = "updater"))]
pub(crate) fn install_test_updater_fetcher(
    fetcher: Arc<dyn HttpFetcher>,
) -> ScopedTestUpdaterFetcher {
    let previous = TEST_UPDATER_FETCHER_OVERRIDE.with(|slot| slot.borrow_mut().replace(fetcher));
    ScopedTestUpdaterFetcher { previous }
}

/// Executes `op` against the dedicated isolated [`FfiUpdaterHttpFetcher`] (or the thread-local
/// test override when installed in unit tests).
#[cfg(feature = "updater")]
fn with_isolated_updater_fetcher<T>(op: impl FnOnce(&dyn HttpFetcher) -> T) -> T {
    #[cfg(test)]
    if let Some(override_fetcher) =
        TEST_UPDATER_FETCHER_OVERRIDE.with(|slot| slot.borrow().as_ref().map(Arc::clone))
    {
        return op(override_fetcher.as_ref());
    }
    let isolated_fetcher = FfiUpdaterHttpFetcher::new();
    op(&isolated_fetcher)
}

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

    let manifest_resp = fetcher
        .fetch(&HttpRequest::get(&manifest_url))
        .map_err(|err| {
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
            format!("update manifest exceeded maximum size of {MAX_UPDATE_MANIFEST_BYTES} bytes"),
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
            format!("update signature exceeded maximum size of {MAX_UPDATE_SIGNATURE_BYTES} bytes"),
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
            "Update artifact size must be greater than zero bytes.".to_owned(),
        ));
    }
    if expected_size_bytes > MAX_UPDATE_ARTIFACT_BYTES {
        return Err((
            FfiStatus::InvalidArgument,
            format!(
                "Update artifact size ({expected_size_bytes} bytes) exceeds the maximum allowed size of {MAX_UPDATE_ARTIFACT_BYTES} bytes (256 MiB)."
            ),
        ));
    }
    if dest_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .is_none()
    {
        return Err((
            FfiStatus::InvalidArgument,
            "Destination APK path must have a parent directory.".to_owned(),
        ));
    }
    match fs::symlink_metadata(dest_path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err((
                    FfiStatus::InvalidArgument,
                    "Destination APK path must not be a symbolic link.".to_owned(),
                ));
            }
            if meta.is_dir() {
                return Err((
                    FfiStatus::InvalidArgument,
                    "Destination APK path must not be a directory.".to_owned(),
                ));
            }
        }
        Err(err) if err.kind() == ErrorKind::NotFound => {}
        Err(err) => {
            return Err((
                FfiStatus::InternalError,
                format!("Failed to inspect destination APK path: {err}"),
            ));
        }
    }

    let validated_url = validate_https_update_url(artifact_url)
        .map_err(|err| (FfiStatus::PolicyDenied, err.to_string()))?;

    let resp = fetcher
        .fetch(&HttpRequest::get(&validated_url))
        .map_err(|err| {
            (
                FfiStatus::NavigationFailed,
                format!("Failed to download update APK: {err}"),
            )
        })?;
    validate_https_update_url(&resp.metadata.final_url)
        .map_err(|err| (FfiStatus::PolicyDenied, err.to_string()))?;
    if resp.metadata.status_code != 200 {
        return Err((
            FfiStatus::NavigationFailed,
            format!(
                "Update APK download failed with HTTP status {}.",
                resp.metadata.status_code
            ),
        ));
    }

    let actual_size_bytes = resp.body.len() as u64;
    if actual_size_bytes != expected_size_bytes {
        return Err((
            FfiStatus::PolicyDenied,
            format!(
                "Downloaded update APK size ({actual_size_bytes} bytes) does not match expected size ({expected_size_bytes} bytes)."
            ),
        ));
    }

    // Verify SHA-256 directly in memory before creating any file on disk to eliminate
    // close-and-reopen TOCTOU windows and avoid writing unverified bytes to storage.
    let verified_bytes = verify_reader_sha256(
        Cursor::new(&resp.body),
        expected_sha256_hex,
        expected_size_bytes,
    )
    .map_err(|err| (FfiStatus::PolicyDenied, err.to_string()))?;

    // Stage exclusively with a randomized sibling name (`O_EXCL` + `0o600` on Unix),
    // `sync_all()`, and atomically rename into `dest_path` (rejecting symlinks and
    // cleaning up any temporary file on error).
    write_file_atomic(dest_path, &resp.body).map_err(|err| {
        let status = if err.kind() == ErrorKind::InvalidInput {
            FfiStatus::InvalidArgument
        } else {
            FfiStatus::InternalError
        };
        (
            status,
            format!("Failed to write verified update APK to destination path: {err}"),
        )
    })?;

    Ok(verified_bytes)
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

#[cfg(all(test, feature = "updater"))]
mod tests {
    use std::collections::BTreeMap;
    use std::fs;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

    use browser_app::{
        HttpFetchError, HttpFetcher, HttpRequest, HttpResponse, HttpResponseMetadata,
    };
    use browser_core::sha256_hex;

    use super::{MAX_UPDATE_ARTIFACT_BYTES, download_and_verify_apk_with_fetcher};
    use crate::types::FfiStatus;

    static TEST_DIR_SEQ: AtomicU64 = AtomicU64::new(0);

    fn unique_test_dir(label: &str) -> PathBuf {
        let seq = TEST_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "rust-browser-ffi-updater-{label}-{}-{seq}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp test directory");
        dir
    }

    struct CountingFetcher {
        calls: AtomicUsize,
        body: Vec<u8>,
    }

    impl CountingFetcher {
        fn new(body: Vec<u8>) -> Self {
            Self {
                calls: AtomicUsize::new(0),
                body,
            }
        }

        fn call_count(&self) -> usize {
            self.calls.load(Ordering::SeqCst)
        }
    }

    impl HttpFetcher for CountingFetcher {
        fn fetch(&self, request: &HttpRequest) -> Result<HttpResponse, HttpFetchError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            Ok(HttpResponse {
                metadata: HttpResponseMetadata::from_headers(
                    request.url.clone(),
                    200,
                    BTreeMap::new(),
                ),
                body: self.body.clone(),
            })
        }
    }

    const SAMPLE_APK_URL: &str =
        "https://github.com/Gui100000/Rust-browser/releases/download/v0.2.0/rust-browser.apk";

    #[test]
    fn rejects_zero_and_oversized_expected_size_before_fetching() {
        let dir = unique_test_dir("size-cap");
        let dest = dir.join("update.apk");
        let fetcher = CountingFetcher::new(b"PK\x03\x04apk".to_vec());
        let sha = sha256_hex(b"PK\x03\x04apk");

        let (zero_status, zero_msg) =
            download_and_verify_apk_with_fetcher(&fetcher, SAMPLE_APK_URL, &sha, 0, &dest)
                .expect_err("zero expected_size_bytes must be rejected");
        assert_eq!(zero_status, FfiStatus::InvalidArgument);
        assert!(zero_msg.contains("greater than zero"), "msg: {zero_msg}");
        assert_eq!(
            fetcher.call_count(),
            0,
            "fetcher must not be called for zero size"
        );

        let (over_status, over_msg) = download_and_verify_apk_with_fetcher(
            &fetcher,
            SAMPLE_APK_URL,
            &sha,
            MAX_UPDATE_ARTIFACT_BYTES + 1,
            &dest,
        )
        .expect_err("oversized expected_size_bytes must be rejected");
        assert_eq!(over_status, FfiStatus::InvalidArgument);
        assert!(
            over_msg.contains("exceeds the maximum allowed size"),
            "msg: {over_msg}"
        );
        assert_eq!(
            fetcher.call_count(),
            0,
            "fetcher must not be called for oversized artifact"
        );

        let entries: Vec<_> = fs::read_dir(&dir)
            .expect("read dir")
            .filter_map(Result::ok)
            .collect();
        assert!(entries.is_empty(), "no files should be created on disk");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn rejects_body_length_mismatch_and_sha256_mismatch_with_zero_files_on_disk() {
        let dir = unique_test_dir("mismatch");
        let dest = dir.join("update.apk");
        let payload = b"PK\x03\x04actual-apk-bytes";
        let fetcher = CountingFetcher::new(payload.to_vec());
        let valid_sha = sha256_hex(payload);
        let wrong_sha = sha256_hex(b"different-bytes");

        // Downloaded length mismatch must be rejected before disk I/O.
        let (len_status, len_msg) = download_and_verify_apk_with_fetcher(
            &fetcher,
            SAMPLE_APK_URL,
            &valid_sha,
            (payload.len() + 4) as u64,
            &dest,
        )
        .expect_err("body length mismatch must be rejected");
        assert_eq!(len_status, FfiStatus::PolicyDenied);
        assert!(len_msg.contains("does not match"), "msg: {len_msg}");

        // SHA-256 mismatch must be rejected in memory with zero files left on disk.
        let (sha_status, sha_msg) = download_and_verify_apk_with_fetcher(
            &fetcher,
            SAMPLE_APK_URL,
            &wrong_sha,
            payload.len() as u64,
            &dest,
        )
        .expect_err("SHA-256 mismatch must be rejected");
        assert_eq!(sha_status, FfiStatus::PolicyDenied);
        assert!(sha_msg.contains("SHA-256"), "msg: {sha_msg}");

        let entries: Vec<_> = fs::read_dir(&dir)
            .expect("read dir")
            .filter_map(Result::ok)
            .collect();
        assert!(
            entries.is_empty(),
            "zero staging or destination files may be left on disk: {entries:?}"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn rejects_preexisting_symlink_at_dest_path_without_overwriting_target() {
        use std::os::unix::fs::symlink;

        let dir = unique_test_dir("symlink-dest");
        let victim = dir.join("victim.txt");
        fs::write(&victim, b"untouched-victim").expect("seed victim file");
        let dest_link = dir.join("update.apk");
        symlink(&victim, &dest_link).expect("create destination symlink");

        let payload = b"PK\x03\x04verified-apk-payload";
        let sha = sha256_hex(payload);
        let fetcher = CountingFetcher::new(payload.to_vec());

        let (status, msg) = download_and_verify_apk_with_fetcher(
            &fetcher,
            SAMPLE_APK_URL,
            &sha,
            payload.len() as u64,
            &dest_link,
        )
        .expect_err("symlink destination must be rejected");
        assert_eq!(status, FfiStatus::InvalidArgument);
        assert!(msg.contains("symbolic link"), "msg: {msg}");
        assert_eq!(
            fs::read(&victim).expect("victim must remain readable"),
            b"untouched-victim",
            "symlink target must never be overwritten"
        );

        let entries: Vec<_> = fs::read_dir(&dir)
            .expect("read dir")
            .filter_map(Result::ok)
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(
            entries.len(),
            2,
            "no staging temp files may be left behind: {entries:?}"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn normal_download_and_atomic_replacement_of_existing_regular_apk_succeeds() {
        let dir = unique_test_dir("normal-replace");
        let dest = dir.join("rust-browser-update.apk");

        let first_payload = b"PK\x03\x04version-1-apk-bytes";
        let first_sha = sha256_hex(first_payload);
        let first_fetcher = CountingFetcher::new(first_payload.to_vec());

        let first_bytes = download_and_verify_apk_with_fetcher(
            &first_fetcher,
            SAMPLE_APK_URL,
            &first_sha,
            first_payload.len() as u64,
            &dest,
        )
        .expect("initial download should succeed");
        assert_eq!(first_bytes, first_payload.len() as u64);
        assert_eq!(fs::read(&dest).expect("read initial apk"), first_payload);

        // Replace existing regular APK atomically with a newer verified payload.
        let second_payload = b"PK\x03\x04version-2-verified-apk-payload-longer";
        let second_sha = sha256_hex(second_payload);
        let second_fetcher = CountingFetcher::new(second_payload.to_vec());

        let second_bytes = download_and_verify_apk_with_fetcher(
            &second_fetcher,
            SAMPLE_APK_URL,
            &second_sha,
            second_payload.len() as u64,
            &dest,
        )
        .expect("replacing existing regular APK should succeed");
        assert_eq!(second_bytes, second_payload.len() as u64);
        assert_eq!(fs::read(&dest).expect("read replaced apk"), second_payload);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = fs::symlink_metadata(&dest)
                .expect("metadata")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600, "staged APK must have owner-only 0o600 mode");
        }

        let entries: Vec<_> = fs::read_dir(&dir)
            .expect("read dir")
            .filter_map(Result::ok)
            .collect();
        assert_eq!(
            entries.len(),
            1,
            "only the final APK should remain in the destination directory"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn isolated_updater_fetcher_has_no_cookie_jar_and_enforces_256mib_120s_https_only_policy() {
        use std::time::Duration;

        use browser_core::{MAX_UPDATE_MANIFEST_BYTES, MAX_UPDATE_SIGNATURE_BYTES};

        use super::{
            FfiUpdaterHttpFetcher, UPDATER_READ_TIMEOUT, updater_artifact_http_limits,
            updater_https_navigation_policy, updater_manifest_http_limits,
            updater_signature_http_limits,
        };

        let policy = updater_https_navigation_policy();
        assert!(
            policy.https_only,
            "updater policy must enforce https_only(true)"
        );
        assert_eq!(
            policy.allowed_schemes,
            vec!["https".to_owned()],
            "updater policy must allow only https scheme"
        );
        assert!(
            !policy.allow_about_blank,
            "updater policy must disallow about:blank"
        );
        assert!(
            policy.block_private_networks,
            "updater policy must preserve SSRF private-network blocking"
        );
        assert!(
            policy.block_https_downgrades,
            "updater policy must reject HTTPS-to-HTTP downgrade redirects"
        );

        let artifact_limits = updater_artifact_http_limits();
        assert_eq!(
            artifact_limits.max_body_bytes,
            MAX_UPDATE_ARTIFACT_BYTES as usize
        );
        assert_eq!(artifact_limits.read_timeout, Duration::from_secs(120));
        assert_eq!(UPDATER_READ_TIMEOUT, Duration::from_secs(120));

        let manifest_limits = updater_manifest_http_limits();
        assert_eq!(manifest_limits.max_body_bytes, MAX_UPDATE_MANIFEST_BYTES);
        assert_eq!(manifest_limits.read_timeout, Duration::from_secs(120));

        let sig_limits = updater_signature_http_limits();
        assert_eq!(sig_limits.max_body_bytes, MAX_UPDATE_SIGNATURE_BYTES);
        assert_eq!(sig_limits.read_timeout, Duration::from_secs(120));

        let updater_fetcher = FfiUpdaterHttpFetcher::new();
        assert!(
            updater_fetcher.manifest.cookie_jar().is_none(),
            "manifest updater fetcher must not share a browsing CookieJar"
        );
        assert!(
            updater_fetcher.signature.cookie_jar().is_none(),
            "signature updater fetcher must not share a browsing CookieJar"
        );
        assert!(
            updater_fetcher.artifact.cookie_jar().is_none(),
            "artifact updater fetcher must not share a browsing CookieJar"
        );

        // Verify request routing by suffix.
        assert!(std::ptr::eq(
            updater_fetcher.select_fetcher(&HttpRequest::get(
                "https://github.com/Gui100000/Rust-browser/releases/latest/download/update-manifest.json"
            )),
            &updater_fetcher.manifest
        ));
        assert!(std::ptr::eq(
            updater_fetcher.select_fetcher(&HttpRequest::get(
                "https://github.com/Gui100000/Rust-browser/releases/latest/download/update-manifest.json.sig"
            )),
            &updater_fetcher.signature
        ));
        assert!(std::ptr::eq(
            updater_fetcher.select_fetcher(&HttpRequest::get(SAMPLE_APK_URL)),
            &updater_fetcher.artifact
        ));

        // Plaintext HTTP and private-network URLs must be rejected before any network I/O.
        let http_err = updater_fetcher
            .fetch(&HttpRequest::get(
                "http://github.com/Gui100000/Rust-browser/releases/download/v0.2.0/app.apk",
            ))
            .expect_err("isolated updater fetcher must reject non-HTTPS URLs");
        assert!(
            matches!(http_err, HttpFetchError::DisallowedScheme { .. }),
            "expected DisallowedScheme for plaintext HTTP, got: {http_err:?}"
        );

        let ssrf_err = updater_fetcher
            .fetch(&HttpRequest::get("https://127.0.0.1/update-manifest.json"))
            .expect_err("isolated updater fetcher must reject loopback/private SSRF URLs");
        assert!(
            matches!(ssrf_err, HttpFetchError::SsrfBlocked { .. }),
            "expected SsrfBlocked for loopback SSRF URL, got: {ssrf_err:?}"
        );
    }
}
