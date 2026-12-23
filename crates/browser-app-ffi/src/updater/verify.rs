//! Update channel decoding, destination path hardening, signed manifest verification,
//! streaming SHA-256 APK staging, and JSON outcome serialization.

#[cfg(feature = "updater")]
use std::fs;
#[cfg(feature = "updater")]
use std::io::{Cursor, ErrorKind};
#[cfg(feature = "updater")]
use std::path::{Component, Path, PathBuf};

#[cfg(feature = "updater")]
use browser_app::{HttpFetcher, HttpRequest};
#[cfg(feature = "updater")]
use browser_core::secure_fs::write_file_atomic;
#[cfg(feature = "updater")]
use browser_core::{
    MAX_UPDATE_MANIFEST_BYTES, MAX_UPDATE_SIGNATURE_BYTES, UpdateChannel, UpdateCheckOutcome,
    UpdateKeyRing, parse_and_verify_manifest, validate_https_update_url, verify_reader_sha256,
};
#[cfg(feature = "updater")]
use serde_json::json;

use crate::types::{
    BROWSER_APP_UPDATE_CHANNEL_PRERELEASE, BROWSER_APP_UPDATE_CHANNEL_STABLE, FfiStatus,
};

#[cfg(feature = "updater")]
use super::fetcher::MAX_UPDATE_ARTIFACT_BYTES;

#[cfg(feature = "updater")]
const DEFAULT_UPDATE_BASE_URL: &str =
    "https://github.com/Gui100000/Rust-browser/releases/latest/download";

#[cfg(feature = "updater")]
const DEFAULT_PRERELEASE_UPDATE_BASE_URL: &str =
    "https://github.com/Gui100000/Rust-browser/releases/download/prerelease";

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
pub(crate) fn decode_update_channel(raw: u32) -> Result<UpdateChannel, FfiStatus> {
    match raw {
        BROWSER_APP_UPDATE_CHANNEL_STABLE => Ok(UpdateChannel::Stable),
        BROWSER_APP_UPDATE_CHANNEL_PRERELEASE => Ok(UpdateChannel::Prerelease),
        _ => Err(FfiStatus::InvalidArgument),
    }
}

#[cfg(not(feature = "updater"))]
pub(crate) fn validate_update_channel_discriminant(raw: u32) -> Result<(), FfiStatus> {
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
pub(crate) fn validate_apk_dest_path(raw_path: &str) -> Result<PathBuf, FfiStatus> {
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
