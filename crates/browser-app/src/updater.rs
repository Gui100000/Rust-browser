//! Desktop CLI version reporting, Pure-Rust signed update verification, and staged atomic
//! binary replacement with rollback.

use std::fmt;
use std::str::FromStr;

#[cfg(all(feature = "updater", any(feature = "net", test)))]
use std::fs::{self, File};
#[cfg(all(feature = "updater", any(feature = "net", test)))]
use std::io::Write;
#[cfg(all(feature = "updater", any(feature = "net", test)))]
use std::path::{Component, Path, PathBuf};
#[cfg(all(feature = "updater", any(feature = "net", test)))]
use std::sync::atomic::{AtomicU64, Ordering};

#[cfg(all(feature = "updater", any(feature = "net", test)))]
use browser_core::{UpdateChannel, VerifiedUpdate, verify_reader_sha256};

#[cfg(all(feature = "updater", feature = "net"))]
use browser_core::{
    UpdateCheckOutcome, UpdateKeyRing, checked_current_utc_timestamp_ms, parse_and_verify_manifest,
    validate_https_update_url,
};

/// Crate semantic version compiled into this `browser-app` binary.
pub const APP_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Default GitHub Releases base URL for signed `update-manifest.json` payloads.
#[cfg(all(feature = "updater", feature = "net"))]
pub const DEFAULT_UPDATE_BASE_URL: &str =
    "https://github.com/Gui100000/Rust-browser/releases/latest/download";

/// Default GitHub Pre-releases base URL for signed prerelease `update-manifest.json` payloads.
#[cfg(all(feature = "updater", feature = "net"))]
pub const DEFAULT_PRERELEASE_UPDATE_BASE_URL: &str =
    "https://github.com/Gui100000/Rust-browser/releases/download/prerelease";

#[cfg(all(feature = "updater", any(feature = "net", test)))]
static STAGE_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Update release channel parsed from `--update-channel <stable|prerelease>`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum CliUpdateChannel {
    /// Production stable release channel.
    #[default]
    Stable,
    /// Pre-release channel.
    Prerelease,
}

impl CliUpdateChannel {
    /// Returns the canonical lowercase channel label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Stable => "stable",
            Self::Prerelease => "prerelease",
        }
    }

    /// Converts to [`browser_core::UpdateChannel`] when the `updater` and `net` features are active.
    #[cfg(all(feature = "updater", feature = "net"))]
    #[must_use]
    pub const fn to_core_channel(self) -> UpdateChannel {
        match self {
            Self::Stable => UpdateChannel::Stable,
            Self::Prerelease => UpdateChannel::Prerelease,
        }
    }
}

impl fmt::Display for CliUpdateChannel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for CliUpdateChannel {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "stable" => Ok(Self::Stable),
            "prerelease" => Ok(Self::Prerelease),
            other => Err(format!(
                "invalid value '{other}' for --update-channel; expected 'stable' or 'prerelease'"
            )),
        }
    }
}

/// Returns the Rust target triple for this compiled binary.
#[must_use]
pub const fn current_target_triple() -> &'static str {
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
    #[cfg(not(any(
        all(target_arch = "x86_64", target_os = "linux"),
        all(target_arch = "aarch64", target_os = "linux"),
        all(target_arch = "x86_64", target_os = "macos"),
        all(target_arch = "aarch64", target_os = "macos"),
        all(target_arch = "x86_64", target_os = "windows"),
        all(target_arch = "aarch64", target_os = "windows"),
    )))]
    {
        "unknown-target"
    }
}

/// Formats the plain-language `--version` / `-V` output line.
#[must_use]
pub fn format_version_banner() -> String {
    format!("browser-app {} ({})", APP_VERSION, current_target_triple())
}

/// Returns the default signed manifest and signature URLs for `channel`.
#[cfg(all(feature = "updater", feature = "net"))]
#[must_use]
pub fn default_manifest_urls(channel: CliUpdateChannel) -> (String, String) {
    let base = match channel {
        CliUpdateChannel::Stable => DEFAULT_UPDATE_BASE_URL,
        CliUpdateChannel::Prerelease => DEFAULT_PRERELEASE_UPDATE_BASE_URL,
    };
    (
        format!("{base}/update-manifest.json"),
        format!("{base}/update-manifest.json.sig"),
    )
}

/// Returns the strict HTTPS-only [`web_engine::EngineNavigationPolicy`] used by the self-updater.
#[cfg(all(feature = "updater", feature = "net"))]
#[must_use]
pub(crate) fn updater_https_navigation_policy() -> web_engine::EngineNavigationPolicy {
    web_engine::EngineNavigationPolicy {
        allowed_schemes: vec!["https".to_owned()],
        allow_about_blank: false,
        block_private_networks: true,
        block_https_downgrades: true,
        allowed_file_roots: Vec::new(),
    }
}

/// Constructs the HTTPS-only [`web_engine::PureRustHttpFetcher`] used by remote update checks
/// and verified artifact downloads.
#[cfg(all(feature = "updater", feature = "net"))]
#[must_use]
pub(crate) fn build_updater_http_fetcher() -> web_engine::PureRustHttpFetcher {
    web_engine::PureRustHttpFetcher::new().with_navigation_policy(updater_https_navigation_policy())
}

#[cfg(all(feature = "updater", feature = "net"))]
pub(crate) fn check_remote_update_with_fetcher(
    channel: CliUpdateChannel,
    fetcher: &dyn web_engine::HttpFetcher,
) -> Result<UpdateCheckOutcome, String> {
    use web_engine::HttpRequest;

    let (manifest_url, sig_url) = default_manifest_urls(channel);
    validate_https_update_url(&manifest_url).map_err(|err| err.to_string())?;
    validate_https_update_url(&sig_url).map_err(|err| err.to_string())?;

    let manifest_resp = fetcher
        .fetch(&HttpRequest::get(&manifest_url))
        .map_err(|err| format!("failed to fetch update manifest from '{manifest_url}': {err}"))?;
    validate_https_update_url(&manifest_resp.metadata.final_url)
        .map_err(|err| format!("update manifest redirect target rejected: {err}"))?;
    if manifest_resp.metadata.status_code != 200 {
        return Err(format!(
            "update manifest request failed with HTTP status {}",
            manifest_resp.metadata.status_code
        ));
    }

    let sig_resp = fetcher
        .fetch(&HttpRequest::get(&sig_url))
        .map_err(|err| format!("failed to fetch update signature from '{sig_url}': {err}"))?;
    validate_https_update_url(&sig_resp.metadata.final_url)
        .map_err(|err| format!("update signature redirect target rejected: {err}"))?;
    if sig_resp.metadata.status_code != 200 {
        return Err(format!(
            "update signature request failed with HTTP status {}",
            sig_resp.metadata.status_code
        ));
    }

    let key_ring = UpdateKeyRing::default_pinned().map_err(|err| err.to_string())?;
    let now_utc_ms = checked_current_utc_timestamp_ms().map_err(|err| err.to_string())?;
    parse_and_verify_manifest(
        &manifest_resp.body,
        &sig_resp.body,
        &key_ring,
        channel.to_core_channel(),
        APP_VERSION,
        current_target_triple(),
        now_utc_ms,
    )
    .map_err(|err| err.to_string())
}

#[cfg(all(feature = "updater", feature = "net"))]
pub(crate) fn download_verified_artifact_with_fetcher(
    verified: &VerifiedUpdate,
    fetcher: &dyn web_engine::HttpFetcher,
) -> Result<Vec<u8>, String> {
    use web_engine::HttpRequest;

    validate_https_update_url(&verified.artifact.url).map_err(|err| err.to_string())?;
    let artifact_resp = fetcher
        .fetch(&HttpRequest::get(&verified.artifact.url))
        .map_err(|err| {
            format!(
                "failed to download verified update artifact from '{}': {err}",
                verified.artifact.url
            )
        })?;
    validate_https_update_url(&artifact_resp.metadata.final_url)
        .map_err(|err| format!("update artifact redirect target rejected: {err}"))?;
    if artifact_resp.metadata.status_code != 200 {
        return Err(format!(
            "update artifact download failed with HTTP status {}",
            artifact_resp.metadata.status_code
        ));
    }
    Ok(artifact_resp.body)
}

/// Checks for an update against the remote signed manifest over Pure-Rust HTTPS.
#[cfg(all(feature = "updater", feature = "net"))]
pub fn check_remote_update(channel: CliUpdateChannel) -> Result<UpdateCheckOutcome, String> {
    let fetcher = build_updater_http_fetcher();
    check_remote_update_with_fetcher(channel, &fetcher)
}

/// Downloads, cryptographically verifies, stages, and atomically swaps the current desktop
/// binary using a verified update descriptor.
#[cfg(all(feature = "updater", feature = "net"))]
pub fn apply_remote_update(channel: CliUpdateChannel) -> Result<String, String> {
    if cfg!(any(target_os = "android", target_os = "ios")) {
        return Err(
            "in-place binary self-update is disabled on mobile targets; use the platform app store"
                .to_owned(),
        );
    }

    let fetcher = build_updater_http_fetcher();
    let outcome = check_remote_update_with_fetcher(channel, &fetcher)?;
    let verified = match outcome {
        UpdateCheckOutcome::UpToDate {
            current_version, ..
        } => {
            return Ok(format!(
                "browser-app {current_version} is already up to date on the {channel} channel"
            ));
        }
        UpdateCheckOutcome::UpdateAvailable(update) => update,
    };

    let artifact_bytes = download_verified_artifact_with_fetcher(&verified, &fetcher)?;
    let current_exe = std::env::current_exe()
        .map_err(|err| format!("failed to resolve current executable path: {err}"))?;
    let report = stage_and_swap_binary(&current_exe, &artifact_bytes, &verified)?;
    Ok(format!(
        "updated browser-app to {} (backup preserved at '{}')",
        verified.version,
        report.backup_exe.display()
    ))
}

/// Result of a staged desktop binary atomic replacement.
#[cfg(all(feature = "updater", any(feature = "net", test)))]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BinarySwapReport {
    /// Path to the newly installed executable.
    pub target_exe: PathBuf,
    /// Path to the previous executable moved to `<exe>.old` for rollback.
    pub backup_exe: PathBuf,
    /// Verified byte count written and swapped.
    pub verified_bytes: u64,
}

/// Computes the sibling `.old` rollback path for `target_exe` (compatible with Windows
/// running-executable rename semantics).
#[cfg(all(feature = "updater", any(feature = "net", test)))]
#[must_use]
pub fn rollback_backup_path(target_exe: &Path) -> PathBuf {
    let mut os = target_exe.as_os_str().to_os_string();
    os.push(".old");
    PathBuf::from(os)
}

#[cfg(all(feature = "updater", any(feature = "net", test)))]
fn validate_swap_path(path: &Path, label: &str) -> Result<(), String> {
    if path.as_os_str().is_empty() {
        return Err(format!("{label} path must not be empty"));
    }
    if path.as_os_str().as_encoded_bytes().contains(&0) {
        return Err(format!("{label} path must not contain NUL bytes"));
    }
    if path
        .components()
        .any(|component| matches!(component, Component::ParentDir))
    {
        return Err(format!(
            "{label} path must not contain '..' traversal components"
        ));
    }
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err(format!("{label} path must not be a symbolic link"));
        }
        if meta.is_dir() {
            return Err(format!("{label} path must not be a directory"));
        }
    }
    Ok(())
}

/// Verifies `payload_bytes` against `verified.artifact` (streaming SHA-256 + exact byte length),
/// writes it to a sibling staging file, moves `target_exe` to `<target_exe>.old` (supporting
/// Windows running-executable replacement), and atomically moves the staged binary into
/// `target_exe`. Automatically rolls back `<target_exe>.old` -> `target_exe` on any rename error.
#[cfg(all(feature = "updater", any(feature = "net", test)))]
pub fn stage_and_swap_binary(
    target_exe: &Path,
    payload_bytes: &[u8],
    verified: &VerifiedUpdate,
) -> Result<BinarySwapReport, String> {
    if cfg!(any(target_os = "android", target_os = "ios")) {
        return Err("in-place binary replacement is forbidden on mobile targets".to_owned());
    }

    validate_swap_path(target_exe, "target executable")?;
    if !target_exe.exists() {
        return Err(format!(
            "target executable '{}' does not exist",
            target_exe.display()
        ));
    }

    // 1. Verify exact byte length and SHA-256 digest before touching disk.
    let verified_bytes = verify_reader_sha256(
        payload_bytes,
        &verified.artifact.sha256,
        verified.artifact.size_bytes,
    )
    .map_err(|err| err.to_string())?;

    let backup_exe = rollback_backup_path(target_exe);
    validate_swap_path(&backup_exe, "rollback backup")?;

    let file_name = target_exe
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| "target executable path must include a file name".to_owned())?;
    let seq = STAGE_COUNTER.fetch_add(1, Ordering::Relaxed);
    let staged_name = format!(".{file_name}.staged.{}.{seq}.tmp", std::process::id());
    let staged_path = match target_exe.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent.join(staged_name),
        _ => PathBuf::from(staged_name),
    };
    validate_swap_path(&staged_path, "staged executable")?;

    // 2. Write and fsync the verified payload to the sibling staging file.
    let write_stage = (|| -> Result<(), String> {
        let mut file = File::create(&staged_path).map_err(|err| {
            format!(
                "failed to create staged binary '{}': {err}",
                staged_path.display()
            )
        })?;
        file.write_all(payload_bytes).map_err(|err| {
            format!(
                "failed to write staged binary '{}': {err}",
                staged_path.display()
            )
        })?;
        file.sync_all().map_err(|err| {
            format!(
                "failed to sync staged binary '{}': {err}",
                staged_path.display()
            )
        })?;
        drop(file);

        // Preserve executable permissions on Unix platforms.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let perms = fs::metadata(target_exe)
                .map(|m| m.permissions())
                .unwrap_or_else(|_| fs::Permissions::from_mode(0o755));
            let _ = fs::set_permissions(&staged_path, perms);
        }
        Ok(())
    })();

    if let Err(err) = write_stage {
        let _ = fs::remove_file(&staged_path);
        return Err(err);
    }

    // 3. Remove any stale `.old` backup before moving the active binary aside.
    if backup_exe.exists() {
        fs::remove_file(&backup_exe).map_err(|err| {
            let _ = fs::remove_file(&staged_path);
            format!(
                "failed to clear previous rollback backup '{}': {err}",
                backup_exe.display()
            )
        })?;
    }

    // 4. Rename active executable -> `.old` (works even for a running `.exe` on Windows).
    if let Err(err) = fs::rename(target_exe, &backup_exe) {
        let _ = fs::remove_file(&staged_path);
        return Err(format!(
            "failed to move current executable '{}' to '{}': {err}",
            target_exe.display(),
            backup_exe.display()
        ));
    }

    // 5. Atomically move staged verified binary into `target_exe`, rolling back on failure.
    if let Err(err) = fs::rename(&staged_path, target_exe) {
        let rollback_res = rollback_binary_swap(target_exe);
        let _ = fs::remove_file(&staged_path);
        return match rollback_res {
            Ok(()) => Err(format!(
                "failed to activate staged binary into '{}': {err}; rolled back cleanly to previous binary",
                target_exe.display()
            )),
            Err(rb_err) => Err(format!(
                "failed to activate staged binary into '{}': {err}; rollback from '{}' also failed: {rb_err}",
                target_exe.display(),
                backup_exe.display()
            )),
        };
    }

    Ok(BinarySwapReport {
        target_exe: target_exe.to_path_buf(),
        backup_exe,
        verified_bytes,
    })
}

/// Restores `<target_exe>.old` back to `target_exe` after a failed or unwanted upgrade.
#[cfg(all(feature = "updater", any(feature = "net", test)))]
pub fn rollback_binary_swap(target_exe: &Path) -> Result<(), String> {
    validate_swap_path(target_exe, "target executable")?;
    let backup_exe = rollback_backup_path(target_exe);
    validate_swap_path(&backup_exe, "rollback backup")?;

    if !backup_exe.exists() {
        return Err(format!(
            "no rollback backup found at '{}'",
            backup_exe.display()
        ));
    }

    if target_exe.exists() {
        fs::remove_file(target_exe).map_err(|err| {
            format!(
                "failed to remove target executable '{}' during rollback: {err}",
                target_exe.display()
            )
        })?;
    }
    fs::rename(&backup_exe, target_exe).map_err(|err| {
        format!(
            "failed to restore rollback backup '{}' to '{}': {err}",
            backup_exe.display(),
            target_exe.display()
        )
    })
}

/// Entrypoint for `--check-update` and `--apply-update` CLI commands.
pub fn handle_cli_update_command(apply: bool, channel: CliUpdateChannel) -> Result<String, String> {
    #[cfg(all(feature = "updater", feature = "net"))]
    {
        if apply {
            apply_remote_update(channel)
        } else {
            match check_remote_update(channel)? {
                UpdateCheckOutcome::UpToDate {
                    current_version,
                    key_id,
                } => Ok(format!(
                    "browser-app {current_version} is up to date (channel={channel}, verified_key={key_id})"
                )),
                UpdateCheckOutcome::UpdateAvailable(update) => Ok(format!(
                    "update available: browser-app {} -> {} (channel={}, target={}, size={} bytes, verified_key={})",
                    APP_VERSION,
                    update.version,
                    update.channel,
                    update.artifact.target,
                    update.artifact.size_bytes,
                    update.key_id
                )),
            }
        }
    }

    #[cfg(not(all(feature = "updater", feature = "net")))]
    {
        let flag = if apply {
            "--apply-update"
        } else {
            "--check-update"
        };
        let _ = channel;
        Err(format!(
            "{flag} requires both the `updater` and `net` Cargo features; rebuild with: cargo build -p browser-app --features \"updater,net\""
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn version_banner_and_channel_parsing_work_in_all_feature_builds() {
        let banner = format_version_banner();
        assert!(banner.starts_with("browser-app "));
        assert!(banner.contains(APP_VERSION));
        assert!(banner.contains(current_target_triple()));

        assert_eq!(
            "stable".parse::<CliUpdateChannel>(),
            Ok(CliUpdateChannel::Stable)
        );
        assert_eq!(
            "PRERELEASE".parse::<CliUpdateChannel>(),
            Ok(CliUpdateChannel::Prerelease)
        );
        assert!("nightly".parse::<CliUpdateChannel>().is_err());
    }

    #[cfg(feature = "updater")]
    #[test]
    fn staged_binary_swap_verifies_hash_creates_old_backup_and_rolls_back() {
        use browser_core::{UpdateTargetArtifact, sha256_hex};

        let dir = std::env::temp_dir().join(format!(
            "rust-browser-updater-swap-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp dir");

        let exe_path = dir.join("browser-app");
        let old_bytes = b"old-browser-app-v0.1.0";
        let new_bytes = b"new-browser-app-v0.2.0-verified";
        fs::write(&exe_path, old_bytes).expect("write initial exe");

        let verified = VerifiedUpdate {
            version: browser_core::UpdateVersion::new(0, 2, 0),
            channel: UpdateChannel::Stable,
            artifact: UpdateTargetArtifact {
                target: current_target_triple().to_owned(),
                url:
                    "https://github.com/Gui100000/Rust-browser/releases/download/v0.2.0/browser-app"
                        .to_owned(),
                sha256: sha256_hex(new_bytes),
                size_bytes: new_bytes.len() as u64,
                archive_format: "bin".to_owned(),
            },
            key_id: "test-key-v1".to_owned(),
            published_at_utc: "2026-12-15T00:00:00Z".to_owned(),
        };

        // Tampered payload must fail closed without touching the existing binary.
        let tampered_err =
            stage_and_swap_binary(&exe_path, b"corrupted-binary-payload-000000", &verified)
                .expect_err("hash mismatch must abort before touching live binary");
        assert!(tampered_err.contains("SHA-256") || tampered_err.contains("mismatch"));
        assert_eq!(fs::read(&exe_path).expect("read original"), old_bytes);
        assert!(!rollback_backup_path(&exe_path).exists());

        // Verified payload swaps atomically and leaves `.old` backup intact.
        let report =
            stage_and_swap_binary(&exe_path, new_bytes, &verified).expect("swap should succeed");
        assert_eq!(report.verified_bytes, new_bytes.len() as u64);
        assert_eq!(fs::read(&exe_path).expect("read swapped"), new_bytes);
        assert_eq!(
            fs::read(&report.backup_exe).expect("read .old backup"),
            old_bytes
        );

        // Explicit rollback restores the previous binary cleanly.
        rollback_binary_swap(&exe_path).expect("rollback should restore previous binary");
        assert_eq!(fs::read(&exe_path).expect("read restored"), old_bytes);
        assert!(!report.backup_exe.exists());

        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(all(feature = "updater", feature = "net"))]
    #[test]
    fn updater_enforces_https_only_policy_and_rejects_downgraded_final_url() {
        use std::collections::BTreeMap;

        use browser_core::{UpdateTargetArtifact, sha256_hex};
        use web_engine::{
            HttpFetchError, HttpFetcher, HttpResponse, HttpResponseMetadata, InMemoryHttpFetcher,
        };

        let fetcher = build_updater_http_fetcher();
        let policy = fetcher.navigation_policy();
        assert_eq!(policy.allowed_schemes, vec!["https".to_owned()]);
        assert!(!policy.allow_about_blank);
        assert!(policy.block_private_networks);
        assert!(policy.block_https_downgrades);

        let http_err = fetcher
            .get("http://example.org/update-manifest.json")
            .expect_err("updater fetcher must reject plaintext HTTP");
        assert!(matches!(http_err, HttpFetchError::DisallowedScheme { .. }));

        let (manifest_url, sig_url) = default_manifest_urls(CliUpdateChannel::Stable);

        // 1. Manifest response whose final_url downgraded to HTTP must be rejected.
        let downgraded_manifest_fetcher = InMemoryHttpFetcher::new().with_response(
            &manifest_url,
            HttpResponse {
                metadata: HttpResponseMetadata::from_headers(
                    "http://evil.example/update-manifest.json".to_owned(),
                    200,
                    BTreeMap::new(),
                ),
                body: b"{}".to_vec(),
            },
        );
        let manifest_err = check_remote_update_with_fetcher(
            CliUpdateChannel::Stable,
            &downgraded_manifest_fetcher,
        )
        .expect_err("HTTP final_url on manifest must fail closed");
        assert!(
            manifest_err.contains("manifest redirect target rejected"),
            "unexpected manifest error: {manifest_err}"
        );

        // 2. Signature response whose final_url downgraded to HTTP must be rejected.
        let downgraded_sig_fetcher = InMemoryHttpFetcher::new()
            .with_response(
                &manifest_url,
                HttpResponse {
                    metadata: HttpResponseMetadata::from_headers(
                        manifest_url.clone(),
                        200,
                        BTreeMap::new(),
                    ),
                    body: b"{}".to_vec(),
                },
            )
            .with_response(
                &sig_url,
                HttpResponse {
                    metadata: HttpResponseMetadata::from_headers(
                        "http://evil.example/update-manifest.json.sig".to_owned(),
                        200,
                        BTreeMap::new(),
                    ),
                    body: b"00".to_vec(),
                },
            );
        let sig_err =
            check_remote_update_with_fetcher(CliUpdateChannel::Stable, &downgraded_sig_fetcher)
                .expect_err("HTTP final_url on signature must fail closed");
        assert!(
            sig_err.contains("signature redirect target rejected"),
            "unexpected signature error: {sig_err}"
        );

        // 3. Artifact response whose final_url downgraded to HTTP must be rejected.
        let artifact_url =
            "https://github.com/Gui100000/Rust-browser/releases/download/v0.2.0/browser-app";
        let payload = b"fake-binary";
        let verified = VerifiedUpdate {
            version: browser_core::UpdateVersion::new(0, 2, 0),
            channel: UpdateChannel::Stable,
            artifact: UpdateTargetArtifact {
                target: current_target_triple().to_owned(),
                url: artifact_url.to_owned(),
                sha256: sha256_hex(payload),
                size_bytes: payload.len() as u64,
                archive_format: "bin".to_owned(),
            },
            key_id: "test-key-v1".to_owned(),
            published_at_utc: "2026-12-16T00:00:00Z".to_owned(),
        };
        let downgraded_artifact_fetcher = InMemoryHttpFetcher::new().with_response(
            artifact_url,
            HttpResponse {
                metadata: HttpResponseMetadata::from_headers(
                    "http://evil.example/browser-app".to_owned(),
                    200,
                    BTreeMap::new(),
                ),
                body: payload.to_vec(),
            },
        );
        let artifact_err =
            download_verified_artifact_with_fetcher(&verified, &downgraded_artifact_fetcher)
                .expect_err("HTTP final_url on artifact must fail closed");
        assert!(
            artifact_err.contains("artifact redirect target rejected"),
            "unexpected artifact error: {artifact_err}"
        );
    }
}
