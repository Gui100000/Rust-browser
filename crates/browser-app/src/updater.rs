//! Desktop CLI version reporting, Pure-Rust signed update verification, and staged atomic
//! binary replacement with rollback.

use std::fmt;
use std::str::FromStr;

#[cfg(any(feature = "updater", test))]
use std::fs;
#[cfg(any(feature = "updater", test))]
use std::path::{Component, Path, PathBuf};
#[cfg(any(feature = "updater", test))]
use std::sync::atomic::{AtomicU64, Ordering};
#[cfg(all(feature = "updater", feature = "net"))]
use std::time::Duration;

#[cfg(all(feature = "updater", any(feature = "net", test)))]
use browser_core::{VerifiedUpdate, verify_reader_sha256};

#[cfg(all(feature = "updater", feature = "net"))]
use browser_app::{
    ExperimentalTlsOptIn, TlsBuildChannel, TlsProviderProfile, evaluate_live_tls_guard,
};
#[cfg(all(feature = "updater", feature = "net"))]
use browser_core::{
    UpdateChannel, UpdateCheckOutcome, UpdateKeyRing, checked_current_utc_timestamp_ms,
    parse_and_verify_manifest, validate_https_update_url,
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

/// Maximum HTTP response body size allowed for updater artifact downloads (256 MiB).
#[cfg(all(feature = "updater", feature = "net"))]
pub const UPDATER_MAX_BODY_BYTES: usize = 256 * 1024 * 1024;

/// Socket read timeout configured for updater artifact downloads (120 seconds).
#[cfg(all(feature = "updater", feature = "net"))]
pub const UPDATER_READ_TIMEOUT: Duration = Duration::from_secs(120);

/// Maximum decompressed executable size allowed for `.bin.gz` update payloads (512 MiB).
#[cfg(all(feature = "updater", any(feature = "net", test)))]
pub const MAX_DECOMPRESSED_UPDATE_BYTES: usize = 512 * 1024 * 1024;

/// Sibling marker filename written before swapping binaries so failed boots roll back automatically.
#[cfg(feature = "updater")]
pub const PENDING_UPGRADE_MARKER_FILENAME: &str = ".browser-app.upgrade-pending.json";

/// Sibling manifest filename preserving migrated profile backup metadata alongside `<exe>.old`
/// after healthy startup so manual `--rollback-update` can also restore pre-upgrade profile files.
#[cfg(feature = "updater")]
pub const ROLLBACK_MANIFEST_FILENAME: &str = ".browser-app.rollback-manifest.json";

/// Sibling filename prefix used for Windows-safe rename-aside temporary files during rollback.
#[cfg(any(feature = "updater", test))]
const ROLLBACK_TEMP_PREFIX: &str = ".rollback-tmp.";

#[cfg(any(feature = "updater", test))]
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
    let mut policy = web_engine::EngineNavigationPolicy::default().with_https_only(true);
    policy.allowed_schemes = vec!["https".to_owned()];
    policy.allow_about_blank = false;
    policy
}

/// Returns tight [`web_engine::HttpFetchLimits`] for `update-manifest.json` fetches (256 KiB).
#[cfg(all(feature = "updater", feature = "net"))]
#[must_use]
pub(crate) fn updater_manifest_http_limits() -> web_engine::HttpFetchLimits {
    web_engine::HttpFetchLimits {
        max_body_bytes: browser_core::MAX_UPDATE_MANIFEST_BYTES,
        ..web_engine::HttpFetchLimits::default()
    }
}

/// Returns tight [`web_engine::HttpFetchLimits`] for `update-manifest.json.sig` fetches (16 KiB).
#[cfg(all(feature = "updater", feature = "net"))]
#[must_use]
pub(crate) fn updater_signature_http_limits() -> web_engine::HttpFetchLimits {
    web_engine::HttpFetchLimits {
        max_body_bytes: browser_core::MAX_UPDATE_SIGNATURE_BYTES,
        ..web_engine::HttpFetchLimits::default()
    }
}

/// Returns dedicated [`web_engine::HttpFetchLimits`] for remote update artifact downloads (256 MiB / 120s).
#[cfg(all(feature = "updater", feature = "net"))]
#[must_use]
pub(crate) fn updater_http_limits() -> web_engine::HttpFetchLimits {
    web_engine::HttpFetchLimits {
        max_body_bytes: UPDATER_MAX_BODY_BYTES,
        read_timeout: UPDATER_READ_TIMEOUT,
        ..web_engine::HttpFetchLimits::default()
    }
}

/// Constructs an HTTPS-only [`web_engine::PureRustHttpFetcher`] with custom `limits`.
#[cfg(all(feature = "updater", feature = "net"))]
#[must_use]
pub(crate) fn build_updater_http_fetcher_with_limits(
    limits: web_engine::HttpFetchLimits,
) -> web_engine::PureRustHttpFetcher {
    web_engine::PureRustHttpFetcher::new()
        .with_navigation_policy(updater_https_navigation_policy())
        .with_limits(limits)
}

/// Constructs the HTTPS-only [`web_engine::PureRustHttpFetcher`] for verified artifact downloads.
#[cfg(all(feature = "updater", feature = "net"))]
#[must_use]
pub(crate) fn build_updater_http_fetcher() -> web_engine::PureRustHttpFetcher {
    build_updater_http_fetcher_with_limits(updater_http_limits())
}

#[cfg(all(feature = "updater", feature = "net"))]
struct UpdaterHttpFetcher {
    manifest: web_engine::PureRustHttpFetcher,
    signature: web_engine::PureRustHttpFetcher,
    artifact: web_engine::PureRustHttpFetcher,
}

#[cfg(all(feature = "updater", feature = "net"))]
impl UpdaterHttpFetcher {
    fn try_new(experimental_tls_opt_in: bool) -> Result<Self, String> {
        let opt_in = ExperimentalTlsOptIn::new(
            TlsProviderProfile::PureRustRustCryptoExperimental,
            experimental_tls_opt_in,
        );
        evaluate_live_tls_guard(TlsBuildChannel::current(), opt_in)
            .map_err(|err| err.to_string())?;
        Ok(Self {
            manifest: build_updater_http_fetcher_with_limits(updater_manifest_http_limits()),
            signature: build_updater_http_fetcher_with_limits(updater_signature_http_limits()),
            artifact: build_updater_http_fetcher(),
        })
    }

    fn select_fetcher(
        &self,
        request: &web_engine::HttpRequest,
    ) -> &web_engine::PureRustHttpFetcher {
        if request.url.ends_with(".sig") {
            &self.signature
        } else if request.url.ends_with(".json") {
            &self.manifest
        } else {
            &self.artifact
        }
    }
}

#[cfg(all(feature = "updater", feature = "net"))]
impl web_engine::HttpFetcher for UpdaterHttpFetcher {
    fn fetch(
        &self,
        request: &web_engine::HttpRequest,
    ) -> Result<web_engine::HttpResponse, web_engine::HttpFetchError> {
        self.select_fetcher(request).fetch(request)
    }

    fn fetch_cancellable(
        &self,
        request: &web_engine::HttpRequest,
        cancellation: &web_engine::net::FetchCancellation,
    ) -> Result<web_engine::HttpResponse, web_engine::HttpFetchError> {
        self.select_fetcher(request)
            .fetch_cancellable(request, cancellation)
    }
}

/// Checks for an update using an injected [`web_engine::HttpFetcher`] and [`UpdateKeyRing`].
#[cfg(all(feature = "updater", feature = "net"))]
pub fn check_remote_update_with_fetcher(
    channel: CliUpdateChannel,
    fetcher: &dyn web_engine::HttpFetcher,
    key_ring: &UpdateKeyRing,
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
    if manifest_resp.body.len() > browser_core::MAX_UPDATE_MANIFEST_BYTES {
        return Err(format!(
            "update manifest response exceeded maximum allowed size of {} bytes",
            browser_core::MAX_UPDATE_MANIFEST_BYTES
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
    if sig_resp.body.len() > browser_core::MAX_UPDATE_SIGNATURE_BYTES {
        return Err(format!(
            "update signature response exceeded maximum allowed size of {} bytes",
            browser_core::MAX_UPDATE_SIGNATURE_BYTES
        ));
    }

    let now_utc_ms = checked_current_utc_timestamp_ms().map_err(|err| err.to_string())?;
    parse_and_verify_manifest(
        &manifest_resp.body,
        &sig_resp.body,
        key_ring,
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

/// Checks for an update against the remote signed manifest over Pure-Rust HTTPS after enforcing
/// the ADR 0005 fail-closed runtime TLS guard.
#[cfg(all(feature = "updater", feature = "net"))]
pub fn check_remote_update(
    channel: CliUpdateChannel,
    experimental_tls_opt_in: bool,
) -> Result<UpdateCheckOutcome, String> {
    let fetcher = UpdaterHttpFetcher::try_new(experimental_tls_opt_in)?;
    let key_ring = UpdateKeyRing::default_pinned().map_err(|err| err.to_string())?;
    check_remote_update_with_fetcher(channel, &fetcher, &key_ring)
}

/// Downloads, verifies, stages, and atomically swaps `target_exe` using an injected
/// [`web_engine::HttpFetcher`] and [`UpdateKeyRing`].
#[cfg(all(feature = "updater", feature = "net"))]
pub fn apply_remote_update_with_fetcher(
    channel: CliUpdateChannel,
    target_exe: &Path,
    fetcher: &dyn web_engine::HttpFetcher,
    key_ring: &UpdateKeyRing,
) -> Result<String, String> {
    if cfg!(any(target_os = "android", target_os = "ios")) {
        return Err(
            "in-place binary self-update is disabled on mobile targets; use the platform app store"
                .to_owned(),
        );
    }

    let outcome = check_remote_update_with_fetcher(channel, fetcher, key_ring)?;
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

    let artifact_bytes = download_verified_artifact_with_fetcher(&verified, fetcher)?;
    let report = stage_and_swap_binary(target_exe, &artifact_bytes, &verified)?;
    Ok(format!(
        "updated browser-app to {} (backup preserved at '{}')",
        verified.version,
        report.backup_exe.display()
    ))
}

/// Downloads, cryptographically verifies, stages, and atomically swaps the current desktop
/// binary using a verified update descriptor after enforcing the ADR 0005 runtime TLS guard.
#[cfg(all(feature = "updater", feature = "net"))]
pub fn apply_remote_update(
    channel: CliUpdateChannel,
    experimental_tls_opt_in: bool,
) -> Result<String, String> {
    let fetcher = UpdaterHttpFetcher::try_new(experimental_tls_opt_in)?;
    let key_ring = UpdateKeyRing::default_pinned().map_err(|err| err.to_string())?;
    let current_exe = std::env::current_exe()
        .map_err(|err| format!("failed to resolve current executable path: {err}"))?;
    apply_remote_update_with_fetcher(channel, &current_exe, &fetcher, &key_ring)
}

/// Result of a staged desktop binary atomic replacement.
#[cfg(all(feature = "updater", any(feature = "net", test)))]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BinarySwapReport {
    /// Path to the newly installed executable.
    pub target_exe: PathBuf,
    /// Path to the previous executable moved to `<exe>.old` for rollback.
    pub backup_exe: PathBuf,
    /// Verified artifact byte count checked against the manifest SHA-256 digest.
    pub verified_bytes: u64,
    /// Final executable byte count written to disk (after `.bin.gz` decompression if applicable).
    pub installed_bytes: u64,
}

/// A migrated profile state file and its sibling pre-upgrade `.bak` snapshot.
#[cfg(feature = "updater")]
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct MigratedStateBackup {
    /// Path to the migrated profile file (for example, `config.toml`, `tabs.redb`, or `audit.redb`).
    pub target_path: PathBuf,
    /// Path to the sibling `.bak` snapshot created before migration.
    pub backup_path: PathBuf,
}

/// Sibling marker persisted during an upgrade so startup can verify healthy boot or roll back.
#[cfg(feature = "updater")]
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct PendingUpgradeMarker {
    /// Semantic version of the newly installed binary.
    pub new_version: String,
    /// Semantic version of the previous binary preserved at `<exe>.old`.
    pub previous_version: String,
    /// Number of startup attempts observed since the upgrade was installed.
    pub boot_attempts: u32,
    /// Migrated profile files and their pre-upgrade `.bak` snapshots recorded during startup.
    #[serde(default)]
    pub migrated_backups: Vec<MigratedStateBackup>,
}

/// Sibling manifest preserved alongside `<exe>.old` after healthy startup so manual
/// `--rollback-update` can restore both the previous binary and migrated profile snapshots.
#[cfg(feature = "updater")]
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct RollbackManifest {
    /// Semantic version of the newly installed binary.
    pub new_version: String,
    /// Semantic version of the previous binary preserved at `<exe>.old`.
    pub previous_version: String,
    /// Migrated profile files and their pre-upgrade `.bak` snapshots.
    #[serde(default)]
    pub migrated_backups: Vec<MigratedStateBackup>,
}

/// Outcome of inspecting the sibling pending-upgrade marker during startup.
#[cfg(feature = "updater")]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UpgradeBootStatus {
    /// No pending upgrade marker was found; normal startup proceeds.
    None,
    /// First boot after an upgrade; marker `boot_attempts` was incremented and awaits healthy boot.
    PendingVerification(PendingUpgradeMarker),
    /// A prior boot failed before clearing the marker and `<exe>.old` (plus any recorded profile
    /// `.bak` snapshots) was restored automatically.
    RolledBack {
        /// Version that failed to complete healthy startup (if readable from the marker).
        failed_version: String,
        /// Previous version restored from `<exe>.old` (if readable from the marker).
        previous_version: String,
        /// Profile state files restored from their pre-upgrade `.bak` snapshots.
        restored_profile_files: Vec<PathBuf>,
    },
}

/// Computes the sibling `.old` rollback path for `target_exe` (compatible with Windows
/// running-executable rename semantics).
#[cfg(any(feature = "updater", test))]
#[must_use]
pub fn rollback_backup_path(target_exe: &Path) -> PathBuf {
    let mut os = target_exe.as_os_str().to_os_string();
    os.push(".old");
    PathBuf::from(os)
}

/// Computes the sibling `.browser-app.upgrade-pending.json` marker path for `target_exe`.
#[cfg(feature = "updater")]
#[must_use]
pub fn pending_upgrade_marker_path(target_exe: &Path) -> PathBuf {
    match target_exe.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => {
            parent.join(PENDING_UPGRADE_MARKER_FILENAME)
        }
        _ => PathBuf::from(PENDING_UPGRADE_MARKER_FILENAME),
    }
}

/// Computes the sibling `.browser-app.rollback-manifest.json` path for `target_exe`.
#[cfg(feature = "updater")]
#[must_use]
pub fn rollback_manifest_path(target_exe: &Path) -> PathBuf {
    match target_exe.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent.join(ROLLBACK_MANIFEST_FILENAME),
        _ => PathBuf::from(ROLLBACK_MANIFEST_FILENAME),
    }
}

#[cfg(feature = "updater")]
fn write_pending_upgrade_marker(
    marker_path: &Path,
    marker: &PendingUpgradeMarker,
) -> Result<(), String> {
    validate_swap_path(marker_path, "pending-upgrade marker")?;
    let json = serde_json::to_vec_pretty(marker)
        .map_err(|err| format!("failed to serialize pending-upgrade marker: {err}"))?;
    browser_core::secure_fs::write_file_atomic(marker_path, &json).map_err(|err| {
        format!(
            "failed to persist pending-upgrade marker '{}': {err}",
            marker_path.display()
        )
    })
}

#[cfg(feature = "updater")]
fn write_rollback_manifest(
    manifest_path: &Path,
    manifest: &RollbackManifest,
) -> Result<(), String> {
    validate_swap_path(manifest_path, "rollback manifest")?;
    let json = serde_json::to_vec_pretty(manifest)
        .map_err(|err| format!("failed to serialize rollback manifest: {err}"))?;
    browser_core::secure_fs::write_file_atomic(manifest_path, &json).map_err(|err| {
        format!(
            "failed to persist rollback manifest '{}': {err}",
            manifest_path.display()
        )
    })
}

#[cfg(feature = "updater")]
fn validate_migrated_backup_pair(record: &MigratedStateBackup) -> Result<(), String> {
    validate_swap_path(&record.target_path, "migrated profile target")?;
    validate_swap_path(&record.backup_path, "migrated profile backup")?;
    browser_core::path_guard::validate_output_file_path(
        &record.target_path,
        "migrated profile target",
    )
    .map_err(|err| err.to_string())?;
    browser_core::path_guard::validate_output_file_path(
        &record.backup_path,
        "migrated profile backup",
    )
    .map_err(|err| err.to_string())?;

    if !browser_core::is_valid_backup_path_for(&record.target_path, &record.backup_path) {
        let expected_backup = browser_core::backup_path_for(&record.target_path);
        return Err(format!(
            "migrated profile backup '{}' does not match expected sibling backup path '{}' or '<target>.v{{N}}.bak'",
            record.backup_path.display(),
            expected_backup.display()
        ));
    }
    Ok(())
}

#[cfg(feature = "updater")]
fn restore_migrated_state_backups(backups: &[MigratedStateBackup]) -> Result<Vec<PathBuf>, String> {
    for record in backups {
        validate_migrated_backup_pair(record)?;
        match fs::symlink_metadata(&record.backup_path) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.is_file() {
                    return Err(format!(
                        "migrated profile backup '{}' must be a regular file",
                        record.backup_path.display()
                    ));
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => {
                return Err(format!(
                    "failed to inspect migrated profile backup '{}': {err}",
                    record.backup_path.display()
                ));
            }
        }
    }

    let mut restored = Vec::new();
    for record in backups {
        match fs::symlink_metadata(&record.backup_path) {
            Ok(_) => {
                // Atomically copy `.bak` -> randomized sibling temp -> `sync_all` -> rename onto
                // `target_path` so `.bak` is never overwritten or deleted even if a restore fails.
                browser_core::secure_fs::create_atomic_backup(
                    &record.backup_path,
                    &record.target_path,
                )
                .map_err(|err| {
                    format!(
                        "failed to restore '{}' from '{}': {err}; pre-upgrade backup preserved intact",
                        record.target_path.display(),
                        record.backup_path.display()
                    )
                })?;
                restored.push(record.target_path.clone());
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => {
                return Err(format!(
                    "failed to inspect migrated profile backup '{}': {err}",
                    record.backup_path.display()
                ));
            }
        }
    }
    Ok(restored)
}

#[cfg(feature = "updater")]
fn append_unique_backups(
    dest: &mut Vec<MigratedStateBackup>,
    additions: &[MigratedStateBackup],
) -> bool {
    let mut changed = false;
    for item in additions {
        if !dest.contains(item) {
            dest.push(item.clone());
            changed = true;
        }
    }
    changed
}

/// Appends migrated profile `.bak` backup records to the active sibling pending-upgrade marker
/// on disk so both automatic rollback and manual `--rollback-update` can restore them.
#[cfg(feature = "updater")]
pub fn record_migrated_state_backups(
    target_exe: &Path,
    backups: &[MigratedStateBackup],
) -> Result<(), String> {
    if backups.is_empty() {
        return Ok(());
    }
    for record in backups {
        validate_migrated_backup_pair(record)?;
    }
    let marker_path = pending_upgrade_marker_path(target_exe);
    if !marker_path.exists() {
        return Ok(());
    }
    validate_swap_path(&marker_path, "pending-upgrade marker")?;
    let raw = fs::read(&marker_path).map_err(|err| {
        format!(
            "failed to read pending-upgrade marker '{}': {err}",
            marker_path.display()
        )
    })?;
    let mut marker: PendingUpgradeMarker = serde_json::from_slice(&raw).map_err(|err| {
        format!(
            "failed to parse pending-upgrade marker '{}': {err}",
            marker_path.display()
        )
    })?;
    if append_unique_backups(&mut marker.migrated_backups, backups) {
        write_pending_upgrade_marker(&marker_path, &marker)?;
    }
    Ok(())
}

#[cfg(feature = "updater")]
fn collect_rollback_backups(target_exe: &Path) -> Result<Vec<MigratedStateBackup>, String> {
    let mut backups = Vec::new();
    let marker_path = pending_upgrade_marker_path(target_exe);
    if marker_path.exists() {
        validate_swap_path(&marker_path, "pending-upgrade marker")?;
        if let Ok(raw) = fs::read(&marker_path)
            && let Ok(marker) = serde_json::from_slice::<PendingUpgradeMarker>(&raw)
        {
            append_unique_backups(&mut backups, &marker.migrated_backups);
        }
    }

    let manifest_path = rollback_manifest_path(target_exe);
    if manifest_path.exists() {
        validate_swap_path(&manifest_path, "rollback manifest")?;
        let raw = fs::read(&manifest_path).map_err(|err| {
            format!(
                "failed to read rollback manifest '{}': {err}",
                manifest_path.display()
            )
        })?;
        let manifest: RollbackManifest = serde_json::from_slice(&raw).map_err(|err| {
            format!(
                "failed to parse rollback manifest '{}': {err}",
                manifest_path.display()
            )
        })?;
        append_unique_backups(&mut backups, &manifest.migrated_backups);
    }

    Ok(backups)
}

#[cfg(any(feature = "updater", test))]
fn remove_file_if_exists(path: &Path) -> Result<(), String> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(format!("failed to remove '{}': {err}", path.display())),
    }
}

/// Pure-Rust RFC 1952 single- and multi-member gzip decompression using `miniz_oxide` with
/// strict cumulative output cap (blocking decompression bombs) and per-member CRC-32 / ISIZE
/// verification.
#[cfg(all(feature = "updater", any(feature = "net", test)))]
pub fn decompress_gzip_bounded(data: &[u8], max_output_bytes: usize) -> Result<Vec<u8>, String> {
    if data.len() < 18 {
        return Err("invalid gzip update payload: file is shorter than a gzip header".to_owned());
    }
    let mut output = Vec::new();
    let mut offset = 0usize;
    while offset < data.len() {
        let remaining_data = &data[offset..];
        let header_len = parse_gzip_member_header(remaining_data)?;
        let deflate_input = &remaining_data[header_len..];
        let remaining_budget = max_output_bytes.saturating_sub(output.len());
        let (member_out, in_consumed) =
            inflate_raw_deflate_member(deflate_input, remaining_budget, max_output_bytes)?;
        let trailer_start = header_len + in_consumed;
        if trailer_start + 8 > remaining_data.len() {
            return Err("invalid gzip update payload: truncated gzip trailer".to_owned());
        }
        let expected_crc = u32::from_le_bytes([
            remaining_data[trailer_start],
            remaining_data[trailer_start + 1],
            remaining_data[trailer_start + 2],
            remaining_data[trailer_start + 3],
        ]);
        let expected_isize = u32::from_le_bytes([
            remaining_data[trailer_start + 4],
            remaining_data[trailer_start + 5],
            remaining_data[trailer_start + 6],
            remaining_data[trailer_start + 7],
        ]);
        let actual_crc = crc32_ieee(&member_out);
        let actual_isize = (member_out.len() as u64 & 0xffff_ffff) as u32;
        if actual_crc != expected_crc || actual_isize != expected_isize {
            return Err(
                "invalid gzip update payload: CRC-32 or uncompressed size trailer mismatch"
                    .to_owned(),
            );
        }
        output.extend_from_slice(&member_out);
        offset += trailer_start + 8;
    }
    if output.is_empty() {
        return Err("invalid gzip update payload: decompressed executable is empty".to_owned());
    }
    Ok(output)
}

#[cfg(all(feature = "updater", any(feature = "net", test)))]
fn parse_gzip_member_header(data: &[u8]) -> Result<usize, String> {
    if data.len() < 18 || data[0] != 0x1f || data[1] != 0x8b || data[2] != 8 {
        return Err(
            "invalid gzip update payload: bad magic bytes or compression method".to_owned(),
        );
    }
    let flags = data[3];
    if (flags & 0xe0) != 0 {
        return Err("invalid gzip update payload: reserved header flags are set".to_owned());
    }
    let mut pos = 10usize;
    let max_header_end = data.len() - 8;
    if (flags & 0x04) != 0 {
        if pos + 2 > max_header_end {
            return Err("invalid gzip update payload: truncated FEXTRA length".to_owned());
        }
        let xlen = u16::from_le_bytes([data[pos], data[pos + 1]]) as usize;
        pos += 2;
        if pos + xlen > max_header_end {
            return Err("invalid gzip update payload: truncated FEXTRA field".to_owned());
        }
        pos += xlen;
    }
    if (flags & 0x08) != 0 {
        let Some(nul) = data[pos..max_header_end].iter().position(|&b| b == 0) else {
            return Err("invalid gzip update payload: unterminated FNAME field".to_owned());
        };
        pos += nul + 1;
    }
    if (flags & 0x10) != 0 {
        let Some(nul) = data[pos..max_header_end].iter().position(|&b| b == 0) else {
            return Err("invalid gzip update payload: unterminated FCOMMENT field".to_owned());
        };
        pos += nul + 1;
    }
    if (flags & 0x02) != 0 {
        if pos + 2 > max_header_end {
            return Err("invalid gzip update payload: truncated FHCRC field".to_owned());
        }
        pos += 2;
    }
    Ok(pos)
}

#[cfg(all(feature = "updater", any(feature = "net", test)))]
fn inflate_raw_deflate_member(
    deflate_input: &[u8],
    remaining_budget: usize,
    total_limit_bytes: usize,
) -> Result<(Vec<u8>, usize), String> {
    use miniz_oxide::inflate::TINFLStatus;
    use miniz_oxide::inflate::core::{DecompressorOxide, decompress, inflate_flags};

    let mut decompressor = DecompressorOxide::new();
    let mut out_buf = vec![0u8; remaining_budget.min(64 * 1024)];
    let (mut in_pos, mut out_pos) = (0usize, 0usize);
    loop {
        let (status, in_consumed, out_written) = decompress(
            &mut decompressor,
            &deflate_input[in_pos..],
            &mut out_buf,
            out_pos,
            inflate_flags::TINFL_FLAG_USING_NON_WRAPPING_OUTPUT_BUF,
        );
        in_pos += in_consumed;
        out_pos += out_written;
        match status {
            TINFLStatus::Done => {
                out_buf.truncate(out_pos);
                return Ok((out_buf, in_pos));
            }
            TINFLStatus::HasMoreOutput => {
                if out_buf.len() >= remaining_budget {
                    return Err(format!(
                        "decompressed update binary exceeded maximum allowed size of {total_limit_bytes} bytes"
                    ));
                }
                let next_len = out_buf
                    .len()
                    .saturating_mul(2)
                    .max(64 * 1024)
                    .min(remaining_budget);
                out_buf.resize(next_len, 0);
            }
            other => {
                let reason = match other {
                    TINFLStatus::FailedCannotMakeProgress => "stream cannot make progress",
                    TINFLStatus::BadParam => "invalid decompression parameters",
                    TINFLStatus::Adler32Mismatch => "checksum mismatch",
                    TINFLStatus::Failed => "corrupted compressed stream",
                    TINFLStatus::NeedsMoreInput => "truncated compressed stream",
                    _ => "decompression error",
                };
                return Err(format!("gzip update decompression failed: {reason}"));
            }
        }
    }
}

#[cfg(all(feature = "updater", any(feature = "net", test)))]
fn crc32_ieee(bytes: &[u8]) -> u32 {
    let mut crc = 0xffff_ffff_u32;
    for &byte in bytes {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xedb8_8320 & mask);
        }
    }
    !crc
}

#[cfg(all(feature = "updater", any(feature = "net", test)))]
fn decode_verified_update_payload(
    payload_bytes: &[u8],
    verified: &VerifiedUpdate,
    max_decompressed_bytes: usize,
) -> Result<(Vec<u8>, u64), String> {
    let verified_bytes = verify_reader_sha256(
        payload_bytes,
        &verified.artifact.sha256,
        verified.artifact.size_bytes,
    )
    .map_err(|err| err.to_string())?;
    let format = verified.artifact.archive_format.trim().to_ascii_lowercase();
    let executable_bytes = match format.as_str() {
        "bin" => {
            if payload_bytes.is_empty() {
                return Err("update executable payload must not be empty".to_owned());
            }
            payload_bytes.to_vec()
        }
        "bin.gz" => decompress_gzip_bounded(payload_bytes, max_decompressed_bytes)?,
        "tar.gz" | "zip" => {
            return Err(format!(
                "unsupported update archive format '{format}'; --apply-update requires a standalone 'bin.gz' or 'bin' executable asset"
            ));
        }
        other => {
            return Err(format!(
                "unsupported update archive format '{other}'; expected 'bin.gz' or 'bin'"
            ));
        }
    };
    Ok((executable_bytes, verified_bytes))
}

#[cfg(any(feature = "updater", test))]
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

/// Stages `executable_bytes` into an exclusive randomized sibling file next to `target_exe`,
/// syncing to disk and preserving Unix executable permissions on the open descriptor.
#[cfg(any(all(feature = "updater", feature = "net"), test))]
fn stage_executable_file(target_exe: &Path, executable_bytes: &[u8]) -> Result<PathBuf, String> {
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

    #[cfg(unix)]
    let staged_perms = {
        use std::os::unix::fs::PermissionsExt as _;
        let perms = match fs::metadata(target_exe) {
            Ok(meta) => meta.permissions(),
            Err(_) => fs::Permissions::from_mode(0o755),
        };
        Some(perms)
    };
    #[cfg(not(unix))]
    let staged_perms = None;

    browser_core::secure_fs::write_staged_file(target_exe, "staged", executable_bytes, staged_perms)
        .map_err(|err| {
            format!(
                "failed to stage verified binary next to '{}': {err}",
                target_exe.display()
            )
        })
}

/// Copies `target_exe` into `backup_exe` via [`browser_core::secure_fs::create_atomic_backup`]
/// (`O_NOFOLLOW`, exclusive sibling temp file, byte-length check, `sync_all()`, and atomic
/// rename) and preserves `target_exe`'s Unix executable permissions on `backup_exe`.
/// Used as the Unix fallback when `fs::hard_link` is unsupported (for example on FAT/exFAT/FUSE).
#[cfg(all(unix, any(all(feature = "updater", feature = "net"), test)))]
fn copy_executable_backup_with_fsync(target_exe: &Path, backup_exe: &Path) -> Result<(), String> {
    let source_meta = fs::symlink_metadata(target_exe).map_err(|err| {
        format!(
            "failed to inspect target executable '{}' for rollback backup: {err}",
            target_exe.display()
        )
    })?;
    if source_meta.file_type().is_symlink() || source_meta.is_dir() {
        return Err("target executable path must be a regular file".to_owned());
    }
    let target_perms = source_meta.permissions();

    browser_core::secure_fs::create_atomic_backup(target_exe, backup_exe).map_err(|err| {
        format!(
            "failed to copy target executable '{}' to rollback backup '{}': {err}",
            target_exe.display(),
            backup_exe.display()
        )
    })?;

    let backup_meta = fs::symlink_metadata(backup_exe).map_err(|err| {
        format!(
            "failed to inspect rollback backup '{}': {err}",
            backup_exe.display()
        )
    })?;
    if backup_meta.file_type().is_symlink() || backup_meta.is_dir() {
        let _ = fs::remove_file(backup_exe);
        return Err(format!(
            "rollback backup '{}' must be a regular file",
            backup_exe.display()
        ));
    }
    let backup_file = fs::File::open(backup_exe).map_err(|err| {
        let _ = fs::remove_file(backup_exe);
        format!(
            "failed to open rollback backup '{}' to apply permissions: {err}",
            backup_exe.display()
        )
    })?;
    backup_file.set_permissions(target_perms).map_err(|err| {
        let _ = fs::remove_file(backup_exe);
        format!(
            "failed to preserve executable permissions on rollback backup '{}': {err}",
            backup_exe.display()
        )
    })?;
    Ok(())
}

/// Creates `<target_exe>.old` on Unix via `link_fn` (`fs::hard_link`), falling back to an
/// fsynced permission-preserving copy if hard-linking fails (e.g. FAT/exFAT/FUSE mounts).
#[cfg(all(unix, any(all(feature = "updater", feature = "net"), test)))]
fn create_unix_rollback_backup_with_linker<L>(
    target_exe: &Path,
    backup_exe: &Path,
    mut link_fn: L,
) -> Result<(), String>
where
    L: FnMut(&Path, &Path) -> std::io::Result<()>,
{
    match link_fn(target_exe, backup_exe) {
        Ok(()) => Ok(()),
        Err(_) => copy_executable_backup_with_fsync(target_exe, backup_exe),
    }
}

/// Atomically swaps a staged executable into `target_exe` while preserving `<target_exe>.old`.
///
/// - On `#[cfg(unix)]`, creates `<target_exe>.old` via hard link (falling back to an fsynced copy)
///   and atomically replaces `target_exe` in a single `fs::rename(&staged_path, target_exe)` so
///   there is never a missing-executable window.
/// - On `#[cfg(not(unix))]` (Windows), moves `target_exe` to `<target_exe>.old` first (required
///   for locked running `.exe` files) and then renames `staged_path` into `target_exe`, rolling
///   back on error.
#[cfg(any(all(feature = "updater", feature = "net"), test))]
fn swap_staged_executable(target_exe: &Path, staged_path: &Path) -> Result<PathBuf, String> {
    swap_staged_executable_with_ops(
        target_exe,
        staged_path,
        |src, dst| fs::hard_link(src, dst),
        |src, dst| fs::rename(src, dst),
    )
}

#[cfg(any(all(feature = "updater", feature = "net"), test))]
fn swap_staged_executable_with_ops<L, R>(
    target_exe: &Path,
    staged_path: &Path,
    link_fn: L,
    mut rename_fn: R,
) -> Result<PathBuf, String>
where
    L: FnMut(&Path, &Path) -> std::io::Result<()>,
    R: FnMut(&Path, &Path) -> std::io::Result<()>,
{
    validate_swap_path(target_exe, "target executable")?;
    validate_swap_path(staged_path, "staged executable")?;
    let backup_exe = rollback_backup_path(target_exe);
    validate_swap_path(&backup_exe, "rollback backup")?;

    // Clear any stale `.old` backup before creating the new rollback backup.
    if let Err(err) = remove_file_if_exists(&backup_exe) {
        let _ = fs::remove_file(staged_path);
        return Err(format!(
            "failed to clear previous rollback backup '{}': {err}",
            backup_exe.display()
        ));
    }

    #[cfg(unix)]
    {
        if let Err(err) = create_unix_rollback_backup_with_linker(target_exe, &backup_exe, link_fn)
        {
            let _ = fs::remove_file(staged_path);
            return Err(format!(
                "failed to create rollback backup '{}' from '{}': {err}",
                backup_exe.display(),
                target_exe.display()
            ));
        }

        if let Err(err) = rename_fn(staged_path, target_exe) {
            let _ = fs::remove_file(staged_path);
            let _ = fs::remove_file(&backup_exe);
            return Err(format!(
                "failed to activate staged binary into '{}': {err}; previous executable left intact",
                target_exe.display()
            ));
        }

        Ok(backup_exe)
    }

    #[cfg(not(unix))]
    {
        let _ = link_fn;
        // Rename active executable -> `.old` (works even for a running `.exe` on Windows).
        if let Err(err) = rename_fn(target_exe, &backup_exe) {
            let _ = fs::remove_file(staged_path);
            return Err(format!(
                "failed to move current executable '{}' to '{}': {err}",
                target_exe.display(),
                backup_exe.display()
            ));
        }

        // Atomically move staged verified binary into `target_exe`, rolling back on failure.
        if let Err(err) = rename_fn(staged_path, target_exe) {
            let rollback_res = rollback_binary_swap(target_exe);
            let _ = fs::remove_file(staged_path);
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

        Ok(backup_exe)
    }
}

/// Verifies `payload_bytes` against `verified.artifact` (streaming SHA-256 + exact byte length),
/// dispatches on `archive_format` (`bin.gz` via Pure-Rust `miniz_oxide` with a 512 MiB cap, or raw
/// `bin`), writes a sibling pending-upgrade marker, writes the executable to a sibling staging
/// file, preserves `<target_exe>.old`, and atomically swaps the staged binary into `target_exe`.
#[cfg(all(feature = "updater", any(feature = "net", test)))]
pub fn stage_and_swap_binary(
    target_exe: &Path,
    payload_bytes: &[u8],
    verified: &VerifiedUpdate,
) -> Result<BinarySwapReport, String> {
    stage_and_swap_binary_with_limit(
        target_exe,
        payload_bytes,
        verified,
        MAX_DECOMPRESSED_UPDATE_BYTES,
    )
}

#[cfg(all(feature = "updater", any(feature = "net", test)))]
fn stage_and_swap_binary_with_limit(
    target_exe: &Path,
    payload_bytes: &[u8],
    verified: &VerifiedUpdate,
    max_decompressed_bytes: usize,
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

    // 1. Verify exact byte length + SHA-256 digest before decompression or touching disk.
    let (executable_bytes, verified_bytes) =
        decode_verified_update_payload(payload_bytes, verified, max_decompressed_bytes)?;
    let installed_bytes = executable_bytes.len() as u64;

    let backup_exe = rollback_backup_path(target_exe);
    validate_swap_path(&backup_exe, "rollback backup")?;
    let marker_path = pending_upgrade_marker_path(target_exe);
    validate_swap_path(&marker_path, "pending-upgrade marker")?;

    // 2. Write and fsync the verified (and decompressed) executable to an exclusive randomized
    // sibling staging file, applying Unix executable permissions directly on the open descriptor.
    let staged_path = stage_executable_file(target_exe, &executable_bytes)?;

    // 3. Persist the pending-upgrade marker before swapping binaries so a crash triggers rollback.
    let marker = PendingUpgradeMarker {
        new_version: verified.version.to_string(),
        previous_version: APP_VERSION.to_owned(),
        boot_attempts: 0,
        migrated_backups: Vec::new(),
    };
    if let Err(err) = write_pending_upgrade_marker(&marker_path, &marker) {
        let _ = fs::remove_file(&staged_path);
        return Err(err);
    }
    let manifest_path = rollback_manifest_path(target_exe);
    if validate_swap_path(&manifest_path, "rollback manifest").is_ok() {
        let _ = remove_file_if_exists(&manifest_path);
    }

    // 4. Preserve `<target_exe>.old` and atomically swap the staged binary into `target_exe`.
    let backup_exe = match swap_staged_executable(target_exe, &staged_path) {
        Ok(backup) => backup,
        Err(err) => {
            let _ = fs::remove_file(&marker_path);
            return Err(err);
        }
    };

    Ok(BinarySwapReport {
        target_exe: target_exe.to_path_buf(),
        backup_exe,
        verified_bytes,
        installed_bytes,
    })
}

/// Computes a validated sibling `.rollback-tmp.<pid>.<seq>` path for displacing `target_exe`
/// during Windows-safe rollback swaps.
#[cfg(any(feature = "updater", test))]
fn rollback_temp_path(target_exe: &Path, pid: u32, seq: u64) -> PathBuf {
    let name = format!("{ROLLBACK_TEMP_PREFIX}{pid}.{seq}");
    match target_exe.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent.join(name),
        _ => PathBuf::from(name),
    }
}

/// Best-effort startup cleanup that removes stale sibling `.rollback-tmp.*` files left behind
/// by Windows locked-file rollback swaps. Symlinks and directories are skipped.
#[cfg(any(feature = "updater", test))]
pub fn cleanup_stale_rollback_temp_files(target_exe: &Path) {
    let parent = match target_exe.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    };
    let Ok(entries) = fs::read_dir(parent) else {
        return;
    };
    for entry in entries.flatten() {
        let file_name = entry.file_name();
        let Some(name_str) = file_name.to_str() else {
            continue;
        };
        if !name_str.starts_with(ROLLBACK_TEMP_PREFIX) {
            continue;
        }
        let path = entry.path();
        if validate_swap_path(&path, "stale rollback temporary file").is_ok() {
            let _ = fs::remove_file(&path);
        }
    }
}

/// Restores `<target_exe>.old` back to `target_exe` after a failed or unwanted upgrade.
///
/// On Unix, atomically overwrites `target_exe` in a single rename so there is no missing-binary
/// window. On Windows, uses a rename-aside sequence (`target_exe` -> `.rollback-tmp.<pid>.<seq>`,
/// `<target_exe>.old` -> `target_exe`) so rollback succeeds even while `target_exe` is running.
#[cfg(any(feature = "updater", test))]
pub fn rollback_binary_swap(target_exe: &Path) -> Result<(), String> {
    let seq = STAGE_COUNTER.fetch_add(1, Ordering::Relaxed);
    let displaced_path = rollback_temp_path(target_exe, std::process::id(), seq);
    rollback_binary_swap_with_rename(target_exe, &displaced_path, |src, dst| fs::rename(src, dst))
}

#[cfg(any(feature = "updater", test))]
fn rollback_binary_swap_with_rename<F>(
    target_exe: &Path,
    displaced_path: &Path,
    mut rename_fn: F,
) -> Result<(), String>
where
    F: FnMut(&Path, &Path) -> std::io::Result<()>,
{
    validate_swap_path(target_exe, "target executable")?;
    let backup_exe = rollback_backup_path(target_exe);
    validate_swap_path(&backup_exe, "rollback backup")?;
    validate_swap_path(displaced_path, "rollback temporary executable")?;

    if !backup_exe.exists() {
        return Err(format!(
            "no rollback backup found at '{}'",
            backup_exe.display()
        ));
    }

    #[cfg(unix)]
    {
        rename_fn(&backup_exe, target_exe).map_err(|err| {
            format!(
                "failed to restore rollback backup '{}' to '{}': {err}",
                backup_exe.display(),
                target_exe.display()
            )
        })?;
        Ok(())
    }

    #[cfg(not(unix))]
    {
        let displaced = if target_exe.exists() {
            if fs::symlink_metadata(displaced_path).is_ok() {
                remove_file_if_exists(displaced_path)?;
            }
            rename_fn(target_exe, displaced_path).map_err(|err| {
                format!(
                    "failed to move active executable '{}' aside to '{}' during rollback: {err}",
                    target_exe.display(),
                    displaced_path.display()
                )
            })?;
            true
        } else {
            false
        };

        if let Err(err) = rename_fn(&backup_exe, target_exe) {
            if displaced {
                return match rename_fn(displaced_path, target_exe) {
                    Ok(()) => Err(format!(
                        "failed to restore rollback backup '{}' to '{}': {err}; restored previous executable cleanly",
                        backup_exe.display(),
                        target_exe.display()
                    )),
                    Err(restore_err) => Err(format!(
                        "failed to restore rollback backup '{}' to '{}': {err}; failed to restore displaced executable '{}': {restore_err}",
                        backup_exe.display(),
                        target_exe.display(),
                        displaced_path.display()
                    )),
                };
            }
            return Err(format!(
                "failed to restore rollback backup '{}' to '{}': {err}",
                backup_exe.display(),
                target_exe.display()
            ));
        }

        // Best-effort cleanup of the displaced executable; ignore locked-file errors on Windows.
        // Any remaining `.rollback-tmp.*` sibling file is cleaned up on the next healthy launch.
        if displaced {
            let _ = fs::remove_file(displaced_path);
        }

        Ok(())
    }
}

/// Checks the sibling pending-upgrade marker during startup.
///
/// - If no marker exists, returns [`UpgradeBootStatus::None`].
/// - If a marker exists with `boot_attempts == 0`, increments `boot_attempts` to `1` on disk and
///   returns [`UpgradeBootStatus::PendingVerification`].
/// - If a marker exists with `boot_attempts >= 1` (or cannot be parsed), assumes a prior launch
///   crashed before completing healthy initialization, atomically restores any recorded pre-upgrade
///   profile `.bak` snapshots, restores `<exe>.old`, removes the marker, and returns
///   [`UpgradeBootStatus::RolledBack`].
#[cfg(feature = "updater")]
pub fn begin_upgrade_boot_check(target_exe: &Path) -> Result<UpgradeBootStatus, String> {
    let marker_path = pending_upgrade_marker_path(target_exe);
    if !marker_path.exists() {
        return Ok(UpgradeBootStatus::None);
    }

    validate_swap_path(&marker_path, "pending-upgrade marker")?;
    let raw = fs::read(&marker_path).map_err(|err| {
        format!(
            "failed to read pending-upgrade marker '{}': {err}",
            marker_path.display()
        )
    })?;

    let manifest_path = rollback_manifest_path(target_exe);
    match serde_json::from_slice::<PendingUpgradeMarker>(&raw) {
        Ok(mut marker) if marker.boot_attempts == 0 => {
            marker.boot_attempts = 1;
            write_pending_upgrade_marker(&marker_path, &marker)?;
            Ok(UpgradeBootStatus::PendingVerification(marker))
        }
        Ok(marker) => {
            let backup_exe = rollback_backup_path(target_exe);
            validate_swap_path(target_exe, "target executable")?;
            validate_swap_path(&backup_exe, "rollback backup")?;
            if !backup_exe.exists() {
                return Err(format!(
                    "no rollback backup found at '{}'",
                    backup_exe.display()
                ));
            }
            let restored_profile_files = restore_migrated_state_backups(&marker.migrated_backups)?;
            rollback_binary_swap(target_exe)?;
            let _ = remove_file_if_exists(&marker_path);
            let _ = remove_file_if_exists(&manifest_path);
            Ok(UpgradeBootStatus::RolledBack {
                failed_version: marker.new_version,
                previous_version: marker.previous_version,
                restored_profile_files,
            })
        }
        Err(_) => {
            rollback_binary_swap(target_exe)?;
            let _ = remove_file_if_exists(&marker_path);
            let _ = remove_file_if_exists(&manifest_path);
            Ok(UpgradeBootStatus::RolledBack {
                failed_version: "unknown".to_owned(),
                previous_version: "previous".to_owned(),
                restored_profile_files: Vec::new(),
            })
        }
    }
}

/// Clears the pending-upgrade marker after healthy initialization while preserving
/// `<target_exe>.old` and any recorded migrated profile backup manifest so manual
/// `--rollback-update` remains available, and cleans up any stale `.rollback-tmp.*` sibling files.
#[cfg(feature = "updater")]
pub fn complete_upgrade_boot_check(target_exe: &Path) -> Result<(), String> {
    let marker_path = pending_upgrade_marker_path(target_exe);
    let manifest_path = rollback_manifest_path(target_exe);

    if marker_path.exists() {
        validate_swap_path(&marker_path, "pending-upgrade marker")?;
        if let Ok(raw) = fs::read(&marker_path)
            && let Ok(marker) = serde_json::from_slice::<PendingUpgradeMarker>(&raw)
        {
            if marker.migrated_backups.is_empty() {
                if validate_swap_path(&manifest_path, "rollback manifest").is_ok() {
                    let _ = remove_file_if_exists(&manifest_path);
                }
            } else {
                for record in &marker.migrated_backups {
                    validate_migrated_backup_pair(record)?;
                }
                let manifest = RollbackManifest {
                    new_version: marker.new_version,
                    previous_version: marker.previous_version,
                    migrated_backups: marker.migrated_backups,
                };
                write_rollback_manifest(&manifest_path, &manifest)?;
            }
        }
    }

    remove_file_if_exists(&marker_path)?;
    cleanup_stale_rollback_temp_files(target_exe);
    Ok(())
}

/// Restores `<target_exe>.old` alongside any recorded migrated profile `.bak` snapshots, then
/// removes the sibling pending-upgrade marker and rollback manifest.
#[cfg(feature = "updater")]
pub fn rollback_update_at(target_exe: &Path) -> Result<String, String> {
    if cfg!(any(target_os = "android", target_os = "ios")) {
        return Err(
            "in-place binary rollback is disabled on mobile targets; use the platform app store"
                .to_owned(),
        );
    }
    validate_swap_path(target_exe, "target executable")?;
    let backup_exe = rollback_backup_path(target_exe);
    validate_swap_path(&backup_exe, "rollback backup")?;
    if !backup_exe.exists() {
        return Err(format!(
            "no rollback backup found at '{}'",
            backup_exe.display()
        ));
    }

    let migrated_backups = collect_rollback_backups(target_exe)?;
    let restored_profile_files = restore_migrated_state_backups(&migrated_backups)?;

    rollback_binary_swap(target_exe)?;
    let marker_path = pending_upgrade_marker_path(target_exe);
    remove_file_if_exists(&marker_path)?;
    let manifest_path = rollback_manifest_path(target_exe);
    remove_file_if_exists(&manifest_path)?;

    if restored_profile_files.is_empty() {
        Ok(format!(
            "restored previous browser-app binary from '{}' and cleared any pending-upgrade marker",
            backup_exe.display()
        ))
    } else {
        let restored_list = restored_profile_files
            .iter()
            .map(|path| format!("'{}'", path.display()))
            .collect::<Vec<_>>()
            .join(", ");
        Ok(format!(
            "restored previous browser-app binary from '{}', restored pre-upgrade profile snapshots ({restored_list}), and cleared any pending-upgrade marker",
            backup_exe.display()
        ))
    }
}

/// Entrypoint for `--rollback-update` CLI command.
pub fn handle_cli_rollback_command() -> Result<String, String> {
    #[cfg(feature = "updater")]
    {
        let current_exe = std::env::current_exe()
            .map_err(|err| format!("failed to resolve current executable path: {err}"))?;
        rollback_update_at(&current_exe)
    }

    #[cfg(not(feature = "updater"))]
    {
        Err(
            "--rollback-update requires the `updater` Cargo feature; rebuild with: cargo build -p browser-app --features \"updater,net\""
                .to_owned(),
        )
    }
}

/// Entrypoint for `--check-update` and `--apply-update` CLI commands.
pub fn handle_cli_update_command(
    apply: bool,
    channel: CliUpdateChannel,
    experimental_tls_opt_in: bool,
) -> Result<String, String> {
    #[cfg(all(feature = "updater", feature = "net"))]
    {
        if apply {
            apply_remote_update(channel, experimental_tls_opt_in)
        } else {
            match check_remote_update(channel, experimental_tls_opt_in)? {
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
        let _ = (channel, experimental_tls_opt_in);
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
    fn gzip_compress_for_test(raw: &[u8]) -> Vec<u8> {
        let deflate = miniz_oxide::deflate::compress_to_vec(raw, 6);
        let mut out = Vec::with_capacity(10 + deflate.len() + 8);
        // RFC 1952 minimal 10-byte gzip header (ID1, ID2, CM=8, FLG=0, MTIME=0, XFL=0, OS=255)
        out.extend_from_slice(&[0x1f, 0x8b, 0x08, 0x00, 0, 0, 0, 0, 0x00, 0xff]);
        out.extend_from_slice(&deflate);
        out.extend_from_slice(&crc32_ieee(raw).to_le_bytes());
        out.extend_from_slice(&((raw.len() as u64 & 0xffff_ffff) as u32).to_le_bytes());
        out
    }

    #[cfg(feature = "updater")]
    #[test]
    fn staged_binary_swap_verifies_hash_creates_old_backup_and_rolls_back() {
        use browser_core::{UpdateChannel, UpdateTargetArtifact, sha256_hex};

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
        assert!(!pending_upgrade_marker_path(&exe_path).exists());

        // Verified payload swaps atomically, writes pending-upgrade marker, and leaves `.old` intact.
        let report =
            stage_and_swap_binary(&exe_path, new_bytes, &verified).expect("swap should succeed");
        assert_eq!(report.verified_bytes, new_bytes.len() as u64);
        assert_eq!(report.installed_bytes, new_bytes.len() as u64);
        assert_eq!(fs::read(&exe_path).expect("read swapped"), new_bytes);
        assert_eq!(
            fs::read(&report.backup_exe).expect("read .old backup"),
            old_bytes
        );
        assert!(pending_upgrade_marker_path(&exe_path).exists());

        // Explicit rollback restores the previous binary cleanly.
        rollback_binary_swap(&exe_path).expect("rollback should restore previous binary");
        assert_eq!(fs::read(&exe_path).expect("read restored"), old_bytes);
        assert!(!report.backup_exe.exists());

        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(feature = "updater")]
    #[test]
    fn bin_gz_decompresses_verifies_crc_rejects_bombs_and_unsupported_formats() {
        use browser_core::{UpdateChannel, UpdateTargetArtifact, sha256_hex};

        let dir = std::env::temp_dir().join(format!(
            "rust-browser-updater-bingz-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp dir");

        let exe_path = dir.join("browser-app");
        let old_bytes = b"old-binary-v0.1.0";
        let raw_new_binary = vec![0x7f, b'E', b'L', b'F']
            .into_iter()
            .chain(std::iter::repeat_n(0x42u8, 128 * 1024))
            .collect::<Vec<u8>>();
        let gz_payload = gzip_compress_for_test(&raw_new_binary);
        fs::write(&exe_path, old_bytes).expect("write original exe");

        // 1. Decompression bomb exceeding cap must fail closed before touching live binary.
        let bomb_verified = VerifiedUpdate {
            version: browser_core::UpdateVersion::new(0, 2, 0),
            channel: UpdateChannel::Stable,
            artifact: UpdateTargetArtifact {
                target: current_target_triple().to_owned(),
                url: "https://github.com/Gui100000/Rust-browser/releases/download/v0.2.0/rust-browser-v0.2.0.bin.gz".to_owned(),
                sha256: sha256_hex(&gz_payload),
                size_bytes: gz_payload.len() as u64,
                archive_format: "bin.gz".to_owned(),
            },
            key_id: "test-key-v1".to_owned(),
            published_at_utc: "2026-12-16T00:00:00Z".to_owned(),
        };
        let bomb_err =
            stage_and_swap_binary_with_limit(&exe_path, &gz_payload, &bomb_verified, 32 * 1024)
                .expect_err("oversized decompressed payload must be rejected");
        assert!(
            bomb_err.contains("exceeded maximum allowed size"),
            "unexpected bomb error: {bomb_err}"
        );
        assert_eq!(fs::read(&exe_path).expect("original intact"), old_bytes);
        assert!(!pending_upgrade_marker_path(&exe_path).exists());

        // 2. Corrupted gzip CRC-32 trailer must fail closed.
        let mut bad_crc_gz = gz_payload.clone();
        let trailer_idx = bad_crc_gz.len() - 6;
        bad_crc_gz[trailer_idx] ^= 0xff;
        let bad_crc_verified = VerifiedUpdate {
            artifact: UpdateTargetArtifact {
                sha256: sha256_hex(&bad_crc_gz),
                size_bytes: bad_crc_gz.len() as u64,
                ..bomb_verified.artifact.clone()
            },
            ..bomb_verified.clone()
        };
        let crc_err = stage_and_swap_binary(&exe_path, &bad_crc_gz, &bad_crc_verified)
            .expect_err("bad CRC-32 trailer must fail closed");
        assert!(
            crc_err.contains("CRC-32"),
            "unexpected CRC error: {crc_err}"
        );

        // 3. Unsupported archive formats (`tar.gz`, `zip`, unknown) must fail closed.
        for bad_fmt in ["tar.gz", "zip", "rar", ""] {
            let fmt_verified = VerifiedUpdate {
                artifact: UpdateTargetArtifact {
                    archive_format: bad_fmt.to_owned(),
                    ..bomb_verified.artifact.clone()
                },
                ..bomb_verified.clone()
            };
            let fmt_err = stage_and_swap_binary(&exe_path, &gz_payload, &fmt_verified)
                .expect_err("unsupported archive format must fail closed");
            assert!(
                fmt_err.contains("unsupported update archive format"),
                "unexpected format error for '{bad_fmt}': {fmt_err}"
            );
        }

        // 4. Valid `.bin.gz` payload decompresses cleanly and swaps atomically.
        let report = stage_and_swap_binary(&exe_path, &gz_payload, &bomb_verified)
            .expect("valid .bin.gz swap should succeed");
        assert_eq!(report.verified_bytes, gz_payload.len() as u64);
        assert_eq!(report.installed_bytes, raw_new_binary.len() as u64);
        assert_eq!(
            fs::read(&exe_path).expect("read decompressed exe"),
            raw_new_binary
        );
        assert_eq!(fs::read(&report.backup_exe).expect("read .old"), old_bytes);

        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(feature = "updater")]
    #[test]
    fn boot_check_clears_marker_on_healthy_startup_and_auto_rolls_back_on_crash() {
        use browser_core::{UpdateChannel, UpdateTargetArtifact, sha256_hex};

        let dir = std::env::temp_dir().join(format!(
            "rust-browser-updater-boot-rollback-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp dir");

        let exe_path = dir.join("browser-app");
        let old_bytes = b"stable-v0.1.0";
        let new_bytes = b"upgraded-v0.2.0";
        fs::write(&exe_path, old_bytes).expect("write v0.1.0");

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
            published_at_utc: "2026-12-16T00:00:00Z".to_owned(),
        };

        // Scenario A: Healthy startup clears marker, preserves `<exe>.old`, and cleans up stale
        // `.rollback-tmp.*` files so manual `--rollback-update` still works afterwards.
        stage_and_swap_binary(&exe_path, new_bytes, &verified).expect("swap v0.2.0");
        let stale_tmp = dir.join(".rollback-tmp.99999.0");
        fs::write(&stale_tmp, b"stale-windows-locked-exe").expect("write stale temp");
        let first_boot = begin_upgrade_boot_check(&exe_path).expect("first boot check");
        assert!(matches!(
            first_boot,
            UpgradeBootStatus::PendingVerification(ref m)
                if m.new_version == "0.2.0" && m.boot_attempts == 1
        ));
        complete_upgrade_boot_check(&exe_path).expect("complete healthy boot");
        assert!(!pending_upgrade_marker_path(&exe_path).exists());
        assert!(
            rollback_backup_path(&exe_path).exists(),
            "<exe>.old must be preserved after healthy boot for manual --rollback-update"
        );
        assert_eq!(
            fs::read(rollback_backup_path(&exe_path)).expect("read preserved .old"),
            old_bytes
        );
        assert!(
            !stale_tmp.exists(),
            "stale .rollback-tmp.* sibling file must be removed on healthy startup"
        );
        assert_eq!(fs::read(&exe_path).expect("v0.2.0 active"), new_bytes);
        assert_eq!(
            begin_upgrade_boot_check(&exe_path).expect("normal boot"),
            UpgradeBootStatus::None
        );

        // Manual `--rollback-update` still succeeds after one or more healthy launches.
        let post_boot_rollback =
            rollback_update_at(&exe_path).expect("manual rollback after healthy boot must succeed");
        assert!(post_boot_rollback.contains("restored previous browser-app binary"));
        assert_eq!(fs::read(&exe_path).expect("v0.1.0 restored"), old_bytes);
        assert!(!rollback_backup_path(&exe_path).exists());

        // A newer upgrade replaces any preserved `<exe>.old` cleanly.
        stage_and_swap_binary(&exe_path, new_bytes, &verified).expect("swap v0.2.0");
        complete_upgrade_boot_check(&exe_path).expect("complete healthy boot");
        let v3_bytes = b"upgraded-v0.3.0";
        let v3_verified = VerifiedUpdate {
            version: browser_core::UpdateVersion::new(0, 3, 0),
            artifact: UpdateTargetArtifact {
                sha256: sha256_hex(v3_bytes),
                size_bytes: v3_bytes.len() as u64,
                ..verified.artifact.clone()
            },
            ..verified.clone()
        };
        stage_and_swap_binary(&exe_path, v3_bytes, &v3_verified)
            .expect("newer upgrade replaces previous .old");
        assert_eq!(fs::read(&exe_path).expect("v0.3.0 active"), v3_bytes);
        assert_eq!(
            fs::read(rollback_backup_path(&exe_path)).expect(".old replaced with v0.2.0"),
            new_bytes
        );
        complete_upgrade_boot_check(&exe_path).expect("clear v0.3.0 pending marker");

        // Scenario B: Simulated crash during first boot triggers automatic rollback on next launch.
        fs::write(&exe_path, old_bytes).expect("reset to v0.1.0");
        let _ = fs::remove_file(rollback_backup_path(&exe_path));
        stage_and_swap_binary(&exe_path, new_bytes, &verified).expect("swap v0.2.0 again");
        let crashed_boot = begin_upgrade_boot_check(&exe_path).expect("first boot starts");
        assert!(matches!(
            crashed_boot,
            UpgradeBootStatus::PendingVerification(_)
        ));
        // Crash simulated by NOT calling `complete_upgrade_boot_check`.
        let recovery_boot = begin_upgrade_boot_check(&exe_path).expect("second boot rolls back");
        assert_eq!(
            recovery_boot,
            UpgradeBootStatus::RolledBack {
                failed_version: "0.2.0".to_owned(),
                previous_version: APP_VERSION.to_owned(),
                restored_profile_files: Vec::new(),
            }
        );
        assert_eq!(fs::read(&exe_path).expect("v0.1.0 restored"), old_bytes);
        assert!(!pending_upgrade_marker_path(&exe_path).exists());
        assert!(!rollback_backup_path(&exe_path).exists());

        // Scenario C: Manual `--rollback-update` restores backup and errors when no backup exists.
        stage_and_swap_binary(&exe_path, new_bytes, &verified).expect("swap for manual rollback");
        let msg = rollback_update_at(&exe_path).expect("manual rollback should succeed");
        assert!(msg.contains("restored previous browser-app binary"));
        assert_eq!(
            fs::read(&exe_path).expect("v0.1.0 restored manually"),
            old_bytes
        );
        assert!(!pending_upgrade_marker_path(&exe_path).exists());
        assert!(!rollback_backup_path(&exe_path).exists());

        let missing_err = rollback_update_at(&exe_path)
            .expect_err("manual rollback without .old backup must return an explicit error");
        assert!(missing_err.contains("no rollback backup found"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn rollback_binary_swap_uses_atomic_overwrite_on_unix_rename_aside_on_windows_and_rejects_symlinks()
     {
        let dir = std::env::temp_dir().join(format!(
            "rust-browser-updater-rename-aside-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp dir");

        let exe_path = dir.join("browser-app");
        let backup_path = rollback_backup_path(&exe_path);
        let displaced_path = rollback_temp_path(&exe_path, std::process::id(), 42);
        let current_bytes = b"current-v0.2.0";
        let old_bytes = b"backup-v0.1.0";

        // 1. On Unix, rollback overwrites target directly in a single atomic rename.
        //    On Windows, rollback uses rename-aside: target -> displaced_path, then backup -> target.
        fs::write(&exe_path, current_bytes).expect("write current");
        fs::write(&backup_path, old_bytes).expect("write backup");
        let mut ops: Vec<(PathBuf, PathBuf)> = Vec::new();
        rollback_binary_swap_with_rename(&exe_path, &displaced_path, |src, dst| {
            ops.push((src.to_path_buf(), dst.to_path_buf()));
            fs::rename(src, dst)
        })
        .expect("rollback should succeed");
        #[cfg(unix)]
        assert_eq!(ops, vec![(backup_path.clone(), exe_path.clone())]);
        #[cfg(not(unix))]
        assert_eq!(
            ops,
            vec![
                (exe_path.clone(), displaced_path.clone()),
                (backup_path.clone(), exe_path.clone()),
            ]
        );
        assert_eq!(fs::read(&exe_path).expect("restored exe"), old_bytes);
        assert!(!backup_path.exists());
        assert!(!displaced_path.exists());

        // 2. Rename error leaves current executable and backup intact cleanly.
        fs::write(&exe_path, current_bytes).expect("write current");
        fs::write(&backup_path, old_bytes).expect("write backup");
        #[cfg(unix)]
        {
            let err = rollback_binary_swap_with_rename(&exe_path, &displaced_path, |_src, _dst| {
                Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "simulated rename failure",
                ))
            })
            .expect_err("rename failure must return error");
            assert!(err.contains("failed to restore rollback backup"));
            assert_eq!(
                fs::read(&exe_path).expect("original current exe intact"),
                current_bytes
            );
            assert_eq!(fs::read(&backup_path).expect("backup intact"), old_bytes);
            assert!(!displaced_path.exists());
        }
        #[cfg(not(unix))]
        {
            let mut call_idx = 0usize;
            let err = rollback_binary_swap_with_rename(&exe_path, &displaced_path, |src, dst| {
                call_idx += 1;
                if call_idx == 2 {
                    Err(std::io::Error::new(
                        std::io::ErrorKind::PermissionDenied,
                        "simulated second rename failure",
                    ))
                } else {
                    fs::rename(src, dst)
                }
            })
            .expect_err("second rename failure must return error");
            assert!(err.contains("restored previous executable cleanly"));
            assert_eq!(
                fs::read(&exe_path).expect("original current exe restored"),
                current_bytes
            );
            assert_eq!(fs::read(&backup_path).expect("backup intact"), old_bytes);
            assert!(!displaced_path.exists());
        }

        // 3. Traversal components in displaced path are rejected before touching files.
        let traversal_displaced = dir.join("..").join(".rollback-tmp.1.0");
        let traversal_err =
            rollback_binary_swap_with_rename(&exe_path, &traversal_displaced, |src, dst| {
                fs::rename(src, dst)
            })
            .expect_err("traversal displaced path must be rejected");
        assert!(traversal_err.contains(".."));
        assert_eq!(fs::read(&exe_path).expect("exe untouched"), current_bytes);

        // 4. Startup cleanup removes regular stale `.rollback-tmp.*` files on all platforms.
        let regular_stale = dir.join(".rollback-tmp.1234.5");
        fs::write(&regular_stale, b"stale").expect("write regular stale");
        cleanup_stale_rollback_temp_files(&exe_path);
        assert!(
            !regular_stale.exists(),
            "regular stale temp must be removed"
        );

        // 5. Symlinked displaced path is rejected before touching files and skipped by cleanup (Unix).
        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let outside_target = dir.join("outside-file");
            fs::write(&outside_target, b"do-not-touch").expect("write outside");
            let symlink_displaced = dir.join(".rollback-tmp.symlink.0");
            symlink(&outside_target, &symlink_displaced).expect("create symlink");
            let sym_err =
                rollback_binary_swap_with_rename(&exe_path, &symlink_displaced, |src, dst| {
                    fs::rename(src, dst)
                })
                .expect_err("symlinked displaced path must be rejected");
            assert!(sym_err.contains("symbolic link"));
            assert_eq!(fs::read(&exe_path).expect("exe untouched"), current_bytes);
            assert_eq!(
                fs::read(&outside_target).expect("outside untouched"),
                b"do-not-touch"
            );

            cleanup_stale_rollback_temp_files(&exe_path);
            assert!(
                fs::symlink_metadata(&symlink_displaced).is_ok(),
                "symlink must not be removed by stale cleanup"
            );
            assert_eq!(
                fs::read(&outside_target).expect("outside still untouched"),
                b"do-not-touch"
            );
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn default_build_staging_atomic_swap_permission_preservation_and_rollback() {
        let dir = std::env::temp_dir().join(format!(
            "rust-browser-updater-default-swap-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp dir");

        let exe_path = dir.join("browser-app");
        let old_bytes = b"old-default-binary-v0.1.0";
        let new_bytes = b"new-default-binary-v0.2.0";
        fs::write(&exe_path, old_bytes).expect("write initial exe");

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            fs::set_permissions(&exe_path, fs::Permissions::from_mode(0o750))
                .expect("set initial 0o750 mode");
        }

        let staged_path =
            stage_executable_file(&exe_path, new_bytes).expect("staging should succeed");
        assert!(staged_path.exists());
        assert_eq!(fs::read(&staged_path).expect("read staged"), new_bytes);

        let mut rename_ops: Vec<(PathBuf, PathBuf)> = Vec::new();
        let backup_exe = swap_staged_executable_with_ops(
            &exe_path,
            &staged_path,
            |src, dst| fs::hard_link(src, dst),
            |src, dst| {
                rename_ops.push((src.to_path_buf(), dst.to_path_buf()));
                fs::rename(src, dst)
            },
        )
        .expect("atomic swap should succeed");

        #[cfg(unix)]
        assert_eq!(
            rename_ops,
            vec![(staged_path.clone(), exe_path.clone())],
            "Unix swap must replace target_exe in a single atomic rename"
        );
        #[cfg(not(unix))]
        assert_eq!(
            rename_ops,
            vec![
                (exe_path.clone(), backup_exe.clone()),
                (staged_path.clone(), exe_path.clone()),
            ]
        );

        assert_eq!(fs::read(&exe_path).expect("read swapped exe"), new_bytes);
        assert_eq!(fs::read(&backup_exe).expect("read backup exe"), old_bytes);
        assert!(!staged_path.exists());

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let swapped_mode = fs::symlink_metadata(&exe_path)
                .expect("stat swapped exe")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(swapped_mode, 0o750, "swapped exe must preserve 0o750 mode");
            let backup_mode = fs::symlink_metadata(&backup_exe)
                .expect("stat backup exe")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(backup_mode, 0o750, "backup exe must preserve 0o750 mode");
        }

        rollback_binary_swap(&exe_path).expect("rollback should restore old binary");
        assert_eq!(fs::read(&exe_path).expect("read restored exe"), old_bytes);
        assert!(!backup_exe.exists());

        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn unix_swap_falls_back_to_fsynced_copy_when_hard_link_fails() {
        use std::os::unix::fs::PermissionsExt as _;

        let dir = std::env::temp_dir().join(format!(
            "rust-browser-updater-hardlink-fallback-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp dir");

        let exe_path = dir.join("browser-app");
        let old_bytes = b"old-binary-on-exfat";
        let new_bytes = b"new-binary-on-exfat";
        fs::write(&exe_path, old_bytes).expect("write initial exe");
        fs::set_permissions(&exe_path, fs::Permissions::from_mode(0o750))
            .expect("set 0o750 on exe");

        let staged_path =
            stage_executable_file(&exe_path, new_bytes).expect("staging should succeed");
        let mut rename_ops: Vec<(PathBuf, PathBuf)> = Vec::new();
        let backup_exe = swap_staged_executable_with_ops(
            &exe_path,
            &staged_path,
            |_src, _dst| {
                Err(std::io::Error::new(
                    std::io::ErrorKind::Unsupported,
                    "hard links unsupported on filesystem",
                ))
            },
            |src, dst| {
                rename_ops.push((src.to_path_buf(), dst.to_path_buf()));
                fs::rename(src, dst)
            },
        )
        .expect("copy fallback swap should succeed");

        assert_eq!(rename_ops, vec![(staged_path.clone(), exe_path.clone())]);
        assert_eq!(fs::read(&exe_path).expect("read swapped exe"), new_bytes);
        assert_eq!(
            fs::read(&backup_exe).expect("read copied backup"),
            old_bytes
        );
        let backup_mode = fs::symlink_metadata(&backup_exe)
            .expect("stat copied backup")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(
            backup_mode, 0o750,
            "fallback copy backup must preserve executable mode 0o750"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn unix_swap_rename_error_leaves_target_intact_and_cleans_up_staged_and_backup() {
        let dir = std::env::temp_dir().join(format!(
            "rust-browser-updater-unix-rename-err-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp dir");

        let exe_path = dir.join("browser-app");
        let backup_exe = rollback_backup_path(&exe_path);
        let old_bytes = b"intact-original-binary";
        let new_bytes = b"failed-activation-binary";
        fs::write(&exe_path, old_bytes).expect("write initial exe");

        let staged_path =
            stage_executable_file(&exe_path, new_bytes).expect("staging should succeed");
        let err = swap_staged_executable_with_ops(
            &exe_path,
            &staged_path,
            |src, dst| fs::hard_link(src, dst),
            |_src, _dst| {
                Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "simulated atomic rename failure",
                ))
            },
        )
        .expect_err("rename error must fail closed");

        assert!(err.contains("previous executable left intact"));
        assert_eq!(
            fs::read(&exe_path).expect("original exe must remain intact"),
            old_bytes
        );
        assert!(
            !staged_path.exists(),
            "staged file must be removed on rename error"
        );
        assert!(
            !backup_exe.exists(),
            "newly created backup must be removed on rename error"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn staging_and_swap_reject_symlinks_directories_and_traversal_paths() {
        let dir = std::env::temp_dir().join(format!(
            "rust-browser-updater-path-guards-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp dir");

        // Directory target must be rejected.
        let dir_err =
            stage_executable_file(&dir, b"payload").expect_err("directory target must be rejected");
        assert!(dir_err.contains("directory"));

        // Traversal path must be rejected.
        let traversal = dir.join("..").join("browser-app");
        let trav_err = stage_executable_file(&traversal, b"payload")
            .expect_err("traversal target must be rejected");
        assert!(trav_err.contains(".."));
        let swap_trav_err = swap_staged_executable(&traversal, &traversal)
            .expect_err("traversal swap path must be rejected");
        assert!(swap_trav_err.contains(".."));

        // Symlinked target and symlinked `.old` backup must be rejected on Unix.
        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let outside = dir.join("outside-target");
            fs::write(&outside, b"do-not-overwrite").expect("write outside");

            let sym_exe = dir.join("browser-app-sym");
            symlink(&outside, &sym_exe).expect("create symlink exe");
            let sym_err = stage_executable_file(&sym_exe, b"payload")
                .expect_err("symlinked target exe must be rejected");
            assert!(sym_err.contains("symbolic link"));
            assert_eq!(
                fs::read(&outside).expect("outside untouched"),
                b"do-not-overwrite"
            );

            let real_exe = dir.join("browser-app-real");
            fs::write(&real_exe, b"real-v0.1.0").expect("write real exe");
            let sym_backup = rollback_backup_path(&real_exe);
            symlink(&outside, &sym_backup).expect("create symlink backup");
            let staged = stage_executable_file(&real_exe, b"real-v0.2.0").expect("stage");
            let backup_err = swap_staged_executable(&real_exe, &staged)
                .expect_err("symlinked .old backup must be rejected");
            assert!(backup_err.contains("symbolic link"));
            let _ = fs::remove_file(&staged);
            assert_eq!(
                fs::read(&real_exe).expect("real exe untouched"),
                b"real-v0.1.0"
            );
            assert_eq!(
                fs::read(&outside).expect("outside still untouched"),
                b"do-not-overwrite"
            );
        }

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
        assert!(policy.https_only);
        assert_eq!(policy.allowed_schemes, vec!["https".to_owned()]);
        assert!(!policy.allow_about_blank);
        assert!(policy.block_private_networks);
        assert!(policy.block_https_downgrades);
        assert_eq!(fetcher.limits().max_body_bytes, UPDATER_MAX_BODY_BYTES);
        assert_eq!(fetcher.limits().read_timeout, UPDATER_READ_TIMEOUT);
        assert_eq!(
            updater_manifest_http_limits().max_body_bytes,
            browser_core::MAX_UPDATE_MANIFEST_BYTES
        );
        assert_eq!(
            updater_signature_http_limits().max_body_bytes,
            browser_core::MAX_UPDATE_SIGNATURE_BYTES
        );
        assert_eq!(
            web_engine::DEFAULT_MAX_RESPONSE_BODY_BYTES,
            10 * 1024 * 1024
        );

        let (key_hex, _) = browser_core::updater::sign_manifest_bytes(&[7u8; 32], "k1", b"{}")
            .expect("derive test key");
        let test_ring = UpdateKeyRing::from_hex_keys([("k1", key_hex)]).expect("test ring");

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
            &test_ring,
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
        let sig_err = check_remote_update_with_fetcher(
            CliUpdateChannel::Stable,
            &downgraded_sig_fetcher,
            &test_ring,
        )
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

    #[cfg(all(feature = "updater", feature = "net"))]
    #[test]
    fn download_and_swap_handles_over_10_mib_bin_gz_payload() {
        use std::collections::BTreeMap;

        use browser_core::{UpdateTargetArtifact, sha256_hex};
        use web_engine::{HttpResponse, HttpResponseMetadata, InMemoryHttpFetcher};

        // Construct an >10 MiB compressed `.bin.gz` payload (11 MiB of pseudo-random incompressible bytes).
        let mut raw_binary = vec![0u8; 11 * 1024 * 1024];
        let mut state: u64 = 0x1234_5678_9abc_def0;
        for byte in &mut raw_binary {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            *byte = (state & 0xff) as u8;
        }
        let gz_payload = gzip_compress_for_test(&raw_binary);
        assert!(
            gz_payload.len() > web_engine::DEFAULT_MAX_RESPONSE_BODY_BYTES,
            "compressed payload ({} bytes) must exceed the 10 MiB default web cap",
            gz_payload.len()
        );

        let artifact_url = "https://github.com/Gui100000/Rust-browser/releases/download/v0.2.0/rust-browser-v0.2.0.bin.gz";
        let verified = VerifiedUpdate {
            version: browser_core::UpdateVersion::new(0, 2, 0),
            channel: UpdateChannel::Stable,
            artifact: UpdateTargetArtifact {
                target: current_target_triple().to_owned(),
                url: artifact_url.to_owned(),
                sha256: sha256_hex(&gz_payload),
                size_bytes: gz_payload.len() as u64,
                archive_format: "bin.gz".to_owned(),
            },
            key_id: "test-key-v1".to_owned(),
            published_at_utc: "2026-12-16T00:00:00Z".to_owned(),
        };

        let fetcher = InMemoryHttpFetcher::new().with_response(
            artifact_url,
            HttpResponse {
                metadata: HttpResponseMetadata::from_headers(
                    artifact_url.to_owned(),
                    200,
                    BTreeMap::new(),
                ),
                body: gz_payload.clone(),
            },
        );

        let downloaded = download_verified_artifact_with_fetcher(&verified, &fetcher)
            .expect("over-10-MiB artifact download should succeed");
        assert_eq!(downloaded.len(), gz_payload.len());

        let dir = std::env::temp_dir().join(format!(
            "rust-browser-updater-large-bingz-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp dir");
        let exe_path = dir.join("browser-app");
        fs::write(&exe_path, b"old-small-binary").expect("write old exe");

        let report = stage_and_swap_binary(&exe_path, &downloaded, &verified)
            .expect("large .bin.gz swap should succeed");
        assert_eq!(report.verified_bytes, gz_payload.len() as u64);
        assert_eq!(report.installed_bytes, raw_binary.len() as u64);
        assert_eq!(
            fs::read(&exe_path).expect("read swapped large exe"),
            raw_binary
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(all(feature = "updater", feature = "net"))]
    #[test]
    fn apply_remote_update_with_fetcher_end_to_end_and_adversarial_rejections() {
        use std::collections::BTreeMap;

        use browser_core::{
            UPDATE_MANIFEST_SCHEMA_VERSION, UpdateManifest, UpdateTargetArtifact, sha256_hex,
        };
        use web_engine::{HttpResponse, HttpResponseMetadata, InMemoryHttpFetcher};

        let (manifest_url, sig_url) = default_manifest_urls(CliUpdateChannel::Stable);
        let artifact_url = "https://github.com/Gui100000/Rust-browser/releases/download/v9.9.9/rust-browser.bin.gz";
        let now_ms = checked_current_utc_timestamp_ms().expect("utc timestamp");
        let expires_ms = now_ms + 30 * 24 * 60 * 60 * 1000;

        let make_signed = |seed: [u8; 32],
                           version: &str,
                           archive_format: &str,
                           payload: &[u8]|
         -> (Vec<u8>, Vec<u8>, UpdateKeyRing) {
            let mut artifacts = BTreeMap::new();
            artifacts.insert(
                current_target_triple().to_owned(),
                UpdateTargetArtifact {
                    target: current_target_triple().to_owned(),
                    url: artifact_url.to_owned(),
                    sha256: sha256_hex(payload),
                    size_bytes: payload.len() as u64,
                    archive_format: archive_format.to_owned(),
                },
            );
            let manifest_bytes = serde_json::to_vec(&UpdateManifest {
                schema_version: UPDATE_MANIFEST_SCHEMA_VERSION,
                channel: UpdateChannel::Stable,
                version: version.to_owned(),
                published_at_utc: "2026-12-16T00:00:00Z".to_owned(),
                expires_at_utc_ms: Some(expires_ms),
                min_supported_version: Some("0.1.0".to_owned()),
                artifacts,
            })
            .expect("serialize manifest");
            let (pub_hex, env) =
                browser_core::updater::sign_manifest_bytes(&seed, "release-v1", &manifest_bytes)
                    .expect("sign manifest");
            let sig_bytes = serde_json::to_vec(&env).expect("serialize signature");
            let ring = UpdateKeyRing::from_hex_keys([("release-v1", pub_hex)]).expect("ring");
            (manifest_bytes, sig_bytes, ring)
        };

        let dir = std::env::temp_dir().join(format!(
            "rust-browser-updater-e2e-fetcher-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp dir");
        let exe_path = dir.join("browser-app");
        let old_bytes = b"old-browser-app-binary";
        fs::write(&exe_path, old_bytes).expect("write old exe");

        // 1. Oversized manifest (> 256 KiB) and oversized signature (> 16 KiB) fail closed.
        let (_, _, dummy_ring) = make_signed([5u8; 32], "9.9.9", "bin", b"x");
        let oversized_manifest_fetcher = InMemoryHttpFetcher::new().with_response(
            &manifest_url,
            HttpResponse {
                metadata: HttpResponseMetadata::from_headers(
                    manifest_url.clone(),
                    200,
                    BTreeMap::new(),
                ),
                body: vec![b' '; browser_core::MAX_UPDATE_MANIFEST_BYTES + 1],
            },
        );
        let err = check_remote_update_with_fetcher(
            CliUpdateChannel::Stable,
            &oversized_manifest_fetcher,
            &dummy_ring,
        )
        .expect_err("oversized manifest must fail closed");
        assert!(err.contains("exceeded maximum allowed size"));

        let oversized_sig_fetcher = InMemoryHttpFetcher::new()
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
                        sig_url.clone(),
                        200,
                        BTreeMap::new(),
                    ),
                    body: vec![b' '; browser_core::MAX_UPDATE_SIGNATURE_BYTES + 1],
                },
            );
        let err = check_remote_update_with_fetcher(
            CliUpdateChannel::Stable,
            &oversized_sig_fetcher,
            &dummy_ring,
        )
        .expect_err("oversized signature must fail closed");
        assert!(err.contains("exceeded maximum allowed size"));

        // 2. Corrupted downloaded binary fails SHA-256 without touching live executable.
        let raw_new_binary = b"verified-new-browser-app-v9.9.9".to_vec();
        let gz_payload = gzip_compress_for_test(&raw_new_binary);
        let (manifest_bytes, sig_bytes, ring) =
            make_signed([13u8; 32], "9.9.9", "bin.gz", &gz_payload);
        let corrupted_fetcher = InMemoryHttpFetcher::new()
            .with_response(
                &manifest_url,
                HttpResponse {
                    metadata: HttpResponseMetadata::from_headers(
                        manifest_url.clone(),
                        200,
                        BTreeMap::new(),
                    ),
                    body: manifest_bytes.clone(),
                },
            )
            .with_response(
                &sig_url,
                HttpResponse {
                    metadata: HttpResponseMetadata::from_headers(
                        sig_url.clone(),
                        200,
                        BTreeMap::new(),
                    ),
                    body: sig_bytes.clone(),
                },
            )
            .with_response(
                artifact_url,
                HttpResponse {
                    metadata: HttpResponseMetadata::from_headers(
                        artifact_url.to_owned(),
                        200,
                        BTreeMap::new(),
                    ),
                    body: b"corrupted-payload".to_vec(),
                },
            );
        let err = apply_remote_update_with_fetcher(
            CliUpdateChannel::Stable,
            &exe_path,
            &corrupted_fetcher,
            &ring,
        )
        .expect_err("corrupted payload must fail closed");
        assert!(err.contains("mismatch") || err.contains("exceeded"));
        assert_eq!(fs::read(&exe_path).expect("original intact"), old_bytes);

        // 3. Happy-path end-to-end signed manifest + signature + .bin.gz download + atomic swap.
        let happy_fetcher = InMemoryHttpFetcher::new()
            .with_response(
                &manifest_url,
                HttpResponse {
                    metadata: HttpResponseMetadata::from_headers(
                        manifest_url.clone(),
                        200,
                        BTreeMap::new(),
                    ),
                    body: manifest_bytes,
                },
            )
            .with_response(
                &sig_url,
                HttpResponse {
                    metadata: HttpResponseMetadata::from_headers(
                        sig_url.clone(),
                        200,
                        BTreeMap::new(),
                    ),
                    body: sig_bytes,
                },
            )
            .with_response(
                artifact_url,
                HttpResponse {
                    metadata: HttpResponseMetadata::from_headers(
                        artifact_url.to_owned(),
                        200,
                        BTreeMap::new(),
                    ),
                    body: gz_payload,
                },
            );
        let msg = apply_remote_update_with_fetcher(
            CliUpdateChannel::Stable,
            &exe_path,
            &happy_fetcher,
            &ring,
        )
        .expect("happy-path end-to-end signed update should succeed");
        assert!(msg.contains("updated browser-app to 9.9.9"));
        assert_eq!(fs::read(&exe_path).expect("swapped exe"), raw_new_binary);
        assert_eq!(
            fs::read(rollback_backup_path(&exe_path)).expect("backup exe"),
            old_bytes
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(all(unix, feature = "updater"))]
    #[test]
    fn stage_and_swap_binary_preserves_unix_executable_mode_and_0600_marker() {
        use std::os::unix::fs::PermissionsExt as _;

        let dir = std::env::temp_dir().join(format!(
            "rust-browser-updater-unix-perms-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp dir");

        let exe_path = dir.join("browser-app");
        fs::write(&exe_path, b"old-bin-v0.1.0").expect("write old bin");
        fs::set_permissions(&exe_path, fs::Permissions::from_mode(0o750))
            .expect("set 0o750 on target exe");

        let new_bytes = b"new-bin-v0.2.0";
        let verified = VerifiedUpdate {
            version: browser_core::UpdateVersion::new(0, 2, 0),
            channel: browser_core::UpdateChannel::Stable,
            published_at_utc: "2026-12-16T00:00:00Z".to_owned(),
            key_id: "test-key".to_owned(),
            artifact: browser_core::UpdateTargetArtifact {
                target: current_target_triple().to_owned(),
                url: "https://example.org/browser-app.bin".to_owned(),
                sha256: browser_core::sha256_hex(new_bytes),
                size_bytes: new_bytes.len() as u64,
                archive_format: "bin".to_owned(),
            },
        };

        stage_and_swap_binary(&exe_path, new_bytes, &verified)
            .expect("stage_and_swap_binary should succeed");

        let new_mode = fs::symlink_metadata(&exe_path)
            .expect("stat swapped exe")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(
            new_mode, 0o750,
            "swapped executable must preserve 0o750 mode, got {new_mode:o}"
        );

        let marker_mode = fs::symlink_metadata(pending_upgrade_marker_path(&exe_path))
            .expect("stat pending marker")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(
            marker_mode, 0o600,
            "pending-upgrade marker must have 0o600 mode, got {marker_mode:o}"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(feature = "updater")]
    #[test]
    fn legacy_pending_marker_without_migrated_backups_deserializes_and_rolls_back_exe() {
        let dir = std::env::temp_dir().join(format!(
            "rust-browser-updater-legacy-marker-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp dir");

        let exe_path = dir.join("browser-app");
        let backup_exe = rollback_backup_path(&exe_path);
        let marker_path = pending_upgrade_marker_path(&exe_path);
        fs::write(&exe_path, b"new-v0.2.0").expect("write new exe");
        fs::write(&backup_exe, b"old-v0.1.0").expect("write old exe");

        // Legacy payload lacking `migrated_backups` must deserialize cleanly.
        let legacy_json = r#"{"new_version":"0.2.0","previous_version":"0.1.0","boot_attempts":1}"#;
        let parsed: PendingUpgradeMarker =
            serde_json::from_str(legacy_json).expect("legacy marker JSON must deserialize");
        assert!(parsed.migrated_backups.is_empty());
        fs::write(&marker_path, legacy_json).expect("write legacy marker");

        let status = begin_upgrade_boot_check(&exe_path).expect("legacy rollback should succeed");
        assert_eq!(
            status,
            UpgradeBootStatus::RolledBack {
                failed_version: "0.2.0".to_owned(),
                previous_version: "0.1.0".to_owned(),
                restored_profile_files: Vec::new(),
            }
        );
        assert_eq!(fs::read(&exe_path).expect("restored exe"), b"old-v0.1.0");
        assert!(!backup_exe.exists());
        assert!(!marker_path.exists());

        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(feature = "updater")]
    #[test]
    fn automatic_and_manual_rollback_restore_recorded_profile_backups_and_preserve_manifest() {
        let dir = std::env::temp_dir().join(format!(
            "rust-browser-updater-profile-rollback-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        let profile_dir = dir.join("profile");
        fs::create_dir_all(&profile_dir).expect("create profile dir");

        let exe_path = dir.join("browser-app");
        let backup_exe = rollback_backup_path(&exe_path);
        let marker_path = pending_upgrade_marker_path(&exe_path);
        let manifest_path = rollback_manifest_path(&exe_path);

        let config_path = profile_dir.join("config.toml");
        let tabs_path = profile_dir.join("tabs.redb");
        let audit_path = profile_dir.join("audit.redb");
        let backups = vec![
            MigratedStateBackup {
                target_path: config_path.clone(),
                backup_path: browser_core::backup_path_for(&config_path),
            },
            MigratedStateBackup {
                target_path: tabs_path.clone(),
                backup_path: browser_core::backup_path_for(&tabs_path),
            },
            MigratedStateBackup {
                target_path: audit_path.clone(),
                backup_path: browser_core::backup_path_for(&audit_path),
            },
        ];

        // 1. Automatic rollback after crash restores `<exe>.old` and all recorded `.bak` files.
        fs::write(&exe_path, b"new-v0.2.0").expect("write new exe");
        fs::write(&backup_exe, b"old-v0.1.0").expect("write old exe");
        fs::write(&config_path, b"schema_version = 2\n").expect("write migrated config");
        fs::write(
            browser_core::backup_path_for(&config_path),
            b"schema_version = 1\n",
        )
        .expect("write config bak");
        fs::write(&tabs_path, b"migrated-tabs-v2").expect("write migrated tabs");
        fs::write(
            browser_core::backup_path_for(&tabs_path),
            b"pre-upgrade-tabs-v1",
        )
        .expect("write tabs bak");
        fs::write(&audit_path, b"migrated-audit-v2").expect("write migrated audit");
        fs::write(
            browser_core::backup_path_for(&audit_path),
            b"pre-upgrade-audit-v1",
        )
        .expect("write audit bak");

        write_pending_upgrade_marker(
            &marker_path,
            &PendingUpgradeMarker {
                new_version: "0.2.0".to_owned(),
                previous_version: "0.1.0".to_owned(),
                boot_attempts: 0,
                migrated_backups: Vec::new(),
            },
        )
        .expect("write pending marker");

        assert!(matches!(
            begin_upgrade_boot_check(&exe_path).expect("first boot"),
            UpgradeBootStatus::PendingVerification(m) if m.boot_attempts == 1
        ));
        record_migrated_state_backups(&exe_path, &backups).expect("record profile backups");
        // Recording duplicates is idempotent.
        record_migrated_state_backups(&exe_path, &backups).expect("dedup profile backups");

        let status = begin_upgrade_boot_check(&exe_path).expect("automatic rollback");
        assert_eq!(
            status,
            UpgradeBootStatus::RolledBack {
                failed_version: "0.2.0".to_owned(),
                previous_version: "0.1.0".to_owned(),
                restored_profile_files: vec![
                    config_path.clone(),
                    tabs_path.clone(),
                    audit_path.clone(),
                ],
            }
        );
        assert_eq!(fs::read(&exe_path).expect("restored exe"), b"old-v0.1.0");
        assert_eq!(
            fs::read(&config_path).expect("restored config"),
            b"schema_version = 1\n"
        );
        assert_eq!(
            fs::read(&tabs_path).expect("restored tabs"),
            b"pre-upgrade-tabs-v1"
        );
        assert_eq!(
            fs::read(&audit_path).expect("restored audit"),
            b"pre-upgrade-audit-v1"
        );
        assert!(!marker_path.exists());
        assert!(!backup_exe.exists());

        // 2. Healthy boot preserves `.browser-app.rollback-manifest.json` alongside `<exe>.old`
        //    so manual `--rollback-update` restores both binary and profile snapshots.
        fs::write(&exe_path, b"new-v0.2.0").expect("write new exe");
        fs::write(&backup_exe, b"old-v0.1.0").expect("write old exe");
        fs::write(&config_path, b"schema_version = 2\n").expect("write migrated config");
        fs::write(&tabs_path, b"migrated-tabs-v2").expect("write migrated tabs");
        fs::write(&audit_path, b"migrated-audit-v2").expect("write migrated audit");
        write_pending_upgrade_marker(
            &marker_path,
            &PendingUpgradeMarker {
                new_version: "0.2.0".to_owned(),
                previous_version: "0.1.0".to_owned(),
                boot_attempts: 0,
                migrated_backups: Vec::new(),
            },
        )
        .expect("write pending marker");
        let _ = begin_upgrade_boot_check(&exe_path).expect("boot check");
        record_migrated_state_backups(&exe_path, &backups).expect("record backups");
        complete_upgrade_boot_check(&exe_path).expect("complete healthy boot");

        assert!(!marker_path.exists(), "pending marker must be cleared");
        assert!(backup_exe.exists(), ".old binary must be preserved");
        assert!(
            manifest_path.exists(),
            "rollback manifest must be preserved after healthy boot"
        );

        let msg = rollback_update_at(&exe_path).expect("manual rollback should restore all files");
        assert!(msg.contains("restored previous browser-app binary"));
        assert!(msg.contains("config.toml"));
        assert!(msg.contains("tabs.redb"));
        assert!(msg.contains("audit.redb"));
        assert_eq!(fs::read(&exe_path).expect("restored exe"), b"old-v0.1.0");
        assert_eq!(
            fs::read(&config_path).expect("restored config"),
            b"schema_version = 1\n"
        );
        assert_eq!(
            fs::read(&tabs_path).expect("restored tabs"),
            b"pre-upgrade-tabs-v1"
        );
        assert_eq!(
            fs::read(&audit_path).expect("restored audit"),
            b"pre-upgrade-audit-v1"
        );
        assert!(!manifest_path.exists());
        assert!(!backup_exe.exists());

        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(feature = "updater")]
    #[test]
    fn migrated_backup_validation_rejects_traversal_non_sibling_and_symlinks_without_deleting_bak()
    {
        let dir = std::env::temp_dir().join(format!(
            "rust-browser-updater-backup-validation-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp dir");

        let target = dir.join("config.toml");
        let backup = browser_core::backup_path_for(&target);
        fs::write(&target, b"migrated").expect("write target");
        fs::write(&backup, b"original-bak").expect("write bak");

        // 1. Traversal rejected.
        let traversal = MigratedStateBackup {
            target_path: dir.join("..").join("config.toml"),
            backup_path: dir.join("..").join("config.toml.bak"),
        };
        assert!(validate_migrated_backup_pair(&traversal).is_err());

        // 2. Non-sibling backup path rejected.
        let wrong_sibling = MigratedStateBackup {
            target_path: target.clone(),
            backup_path: dir.join("other.bak"),
        };
        assert!(validate_migrated_backup_pair(&wrong_sibling).is_err());

        // 3. Symlinked `.bak` rejected on Unix without modifying `.bak` or target.
        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let sym_target = dir.join("sym.toml");
            let sym_bak = browser_core::backup_path_for(&sym_target);
            fs::write(&sym_target, b"stay-untouched").expect("write sym target");
            symlink(&backup, &sym_bak).expect("create symlink bak");
            let pair = MigratedStateBackup {
                target_path: sym_target.clone(),
                backup_path: sym_bak,
            };
            assert!(restore_migrated_state_backups(&[pair]).is_err());
            assert_eq!(
                fs::read(&sym_target).expect("target untouched"),
                b"stay-untouched"
            );
            assert_eq!(fs::read(&backup).expect("bak untouched"), b"original-bak");
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(all(feature = "updater", feature = "net"))]
    #[test]
    fn updater_http_fetcher_forwards_midflight_cancellation_across_all_routes() {
        use std::io::{BufRead, BufReader};
        use std::net::TcpListener;
        use std::sync::mpsc;
        use std::thread;
        use std::time::Duration;
        use web_engine::HttpFetcher;
        use web_engine::net::FetchCancellation;

        let loopback_policy = web_engine::EngineNavigationPolicy {
            allowed_schemes: vec!["http".to_owned()],
            allow_about_blank: false,
            block_private_networks: false,
            block_https_downgrades: false,
            https_only: false,
            allowed_file_roots: Vec::new(),
        };
        let make_fetcher = |limits| {
            web_engine::PureRustHttpFetcher::new()
                .with_navigation_policy(loopback_policy.clone())
                .with_limits(limits)
        };
        let updater_fetcher = UpdaterHttpFetcher {
            manifest: make_fetcher(updater_manifest_http_limits()),
            signature: make_fetcher(updater_signature_http_limits()),
            artifact: make_fetcher(updater_http_limits()),
        };

        // Verify shared helper routes `.sig`, `.json`, and artifact URLs to their dedicated fetchers.
        assert!(std::ptr::eq(
            updater_fetcher.select_fetcher(&web_engine::HttpRequest::get(
                "https://updates.example.com/manifest.json.sig",
            )),
            &updater_fetcher.signature,
        ));
        assert!(std::ptr::eq(
            updater_fetcher.select_fetcher(&web_engine::HttpRequest::get(
                "https://updates.example.com/manifest.json",
            )),
            &updater_fetcher.manifest,
        ));
        assert!(std::ptr::eq(
            updater_fetcher.select_fetcher(&web_engine::HttpRequest::get(
                "https://updates.example.com/browser-app.bin",
            )),
            &updater_fetcher.artifact,
        ));

        let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
        let addr = listener.local_addr().expect("local addr");
        let (arrived_tx, arrived_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();

        let server = thread::spawn(move || {
            for _ in 0..3 {
                let (stream, _) = listener.accept().expect("accept");
                let mut reader = BufReader::new(stream);
                loop {
                    let mut line = String::new();
                    let n = reader.read_line(&mut line).unwrap_or(0);
                    if n == 0 || line == "\r\n" || line == "\n" {
                        break;
                    }
                }
                let _ = arrived_tx.send(());
                let _ = release_rx.recv_timeout(Duration::from_secs(3));
            }
        });

        let routes = ["/manifest.json.sig", "/manifest.json", "/browser-app.bin"];
        for path in routes {
            let cancel = FetchCancellation::new();
            let cancel_trigger = cancel.clone();
            let url = format!("http://127.0.0.1:{}{path}", addr.port());

            let req_result = thread::scope(|scope| {
                let fetch_handle = scope.spawn(|| {
                    updater_fetcher.fetch_cancellable(&web_engine::HttpRequest::get(&url), &cancel)
                });
                arrived_rx
                    .recv_timeout(Duration::from_secs(2))
                    .expect("server accepted updater request");
                cancel_trigger.cancel();
                let res = fetch_handle.join().expect("fetch thread");
                let _ = release_tx.send(());
                res
            });

            let err = req_result
                .expect_err("mid-flight cancel through UpdaterHttpFetcher must abort request");
            assert!(
                matches!(err, web_engine::HttpFetchError::Cancelled { .. }),
                "expected HttpFetchError::Cancelled for {path}, got {err:?}"
            );
        }

        server.join().expect("server thread");
    }
}
