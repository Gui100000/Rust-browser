//! Public configuration, report, error, and vault bootstrap types for profile initialization.

use std::path::{Path, PathBuf};

use browser_core::{CoreError, ExecutionMode, ViewportSize};

use super::bootstrap::open_with_profile_internal;
use crate::{AppHostTarget, BrowserApp};

/// Configuration options controlling [`BrowserApp::open_with_profile`].
#[derive(Debug, Clone)]
pub struct ProfileBootstrapOptions {
    /// Fail immediately on `redb` lock contention (used for explicit desktop `--profile-dir`),
    /// or retry briefly and fall back to in-memory stores with a warning (`false`, used for
    /// default desktop and mobile/FFI startup).
    pub strict_lock: bool,
    /// Fail closed with [`CoreError::ConfigError`] when `feature = "persistence"` is disabled.
    pub require_persistence: bool,
    /// Optional explicit [`ExecutionMode`] override applied on top of `config.toml`.
    pub execution_mode_override: Option<ExecutionMode>,
    /// Whether the host was launched in offline mode (preserves `about:blank` default homepage).
    pub offline: bool,
    /// Session identifier passed to `RedbTabManager::open` when creating a fresh `tabs.redb`.
    pub session_id: String,
    /// When `true` and `tabs.redb` opens with zero tabs, open an initial validated homepage tab.
    pub ensure_initial_tab: bool,
    /// When `true`, fresh online profiles with `default_homepage == "about:blank"` default to
    /// [`crate::DEFAULT_DESKTOP_STARTUP_URL`].
    pub apply_desktop_homepage_default: bool,
    /// Optional explicit desktop JS worker executable path override.
    pub js_worker_executable: Option<PathBuf>,
}

impl Default for ProfileBootstrapOptions {
    fn default() -> Self {
        Self {
            strict_lock: false,
            require_persistence: false,
            execution_mode_override: None,
            offline: false,
            session_id: "profile-session".to_owned(),
            ensure_initial_tab: true,
            apply_desktop_homepage_default: false,
            js_worker_executable: None,
        }
    }
}

impl ProfileBootstrapOptions {
    /// Opens a [`BrowserApp`] profile using these bootstrap options and an explicit zeroizing
    /// caller-provided or platform-keystore-backed OAuth vault master key (for mobile FFI
    /// keystores or deterministic tests).
    ///
    /// # Errors
    /// Returns [`ProfileBootstrapError`] if `profile_dir` fails validation, `config.toml` cannot
    /// be loaded or migrated, `vault_master_key` is empty, or a required persistent store fails to
    /// open.
    pub fn open_with_vault_master_key(
        &self,
        host_target: AppHostTarget,
        profile_dir: impl AsRef<Path>,
        viewport: ViewportSize,
        vault_master_key: browser_migrator::ZeroizingVaultPayload,
    ) -> Result<(BrowserApp, ProfileBootstrapReport), ProfileBootstrapError> {
        open_with_profile_internal(
            host_target,
            profile_dir.as_ref(),
            viewport,
            self,
            VaultKeyBootstrapMode::ExplicitMasterKey(vault_master_key),
        )
    }
}

impl BrowserApp {
    /// Bootstraps a [`BrowserApp`] backed by `profile_dir` using an explicit zeroizing
    /// caller-provided or platform-keystore-backed OAuth vault master key (for mobile FFI
    /// keystores or deterministic tests).
    ///
    /// # Errors
    /// Returns [`ProfileBootstrapError`] if `profile_dir` fails validation, `config.toml` cannot
    /// be loaded or migrated, `vault_master_key` is empty, or a required persistent store fails to
    /// open.
    pub fn open_with_profile_and_vault_key(
        host_target: AppHostTarget,
        profile_dir: impl AsRef<Path>,
        viewport: ViewportSize,
        options: &ProfileBootstrapOptions,
        vault_master_key: browser_migrator::ZeroizingVaultPayload,
    ) -> Result<(Self, ProfileBootstrapReport), ProfileBootstrapError> {
        options.open_with_vault_master_key(host_target, profile_dir, viewport, vault_master_key)
    }

    /// Bootstraps a desktop [`BrowserApp`] backed by `profile_dir`, attaching the default desktop
    /// OS keyring before hydrating `profile.redb` OAuth and cookie records.
    ///
    /// # Errors
    /// Returns [`ProfileBootstrapError`] if `host_target` is not [`AppHostTarget::Desktop`],
    /// `profile_dir` fails validation, `config.toml` cannot be loaded or migrated, a required
    /// persistent store fails to open, or reading/storing the OAuth vault master key in the OS
    /// keyring fails.
    #[cfg(feature = "desktop-keyring")]
    pub fn open_with_profile_and_os_keyring(
        host_target: AppHostTarget,
        profile_dir: impl AsRef<Path>,
        viewport: ViewportSize,
        options: &ProfileBootstrapOptions,
    ) -> Result<(Self, ProfileBootstrapReport), ProfileBootstrapError> {
        open_with_profile_internal(
            host_target,
            profile_dir.as_ref(),
            viewport,
            options,
            VaultKeyBootstrapMode::DesktopOsKeyring,
        )
    }
}

pub(super) enum VaultKeyBootstrapMode {
    None,
    ExplicitMasterKey(browser_migrator::ZeroizingVaultPayload),
    #[cfg(feature = "desktop-keyring")]
    DesktopOsKeyring,
}

/// Summary of files loaded, migrated, or warned about during [`BrowserApp::open_with_profile`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProfileBootstrapReport {
    /// Resolved `config.toml` path inside the profile directory.
    pub config_path: PathBuf,
    /// Whether `config.toml` was upgraded from an older schema version.
    pub config_migrated: bool,
    /// Schema version of the active [`browser_core::BrowserConfig`].
    pub config_schema_version: u32,
    /// Pre-upgrade backup path created if `config.toml` migrated.
    pub config_backup_path: Option<PathBuf>,
    /// Whether `config.toml` already existed on disk prior to bootstrap.
    pub config_file_existed: bool,
    /// Pre-upgrade `(target_path, backup_path)` pairs created by `redb` store migrations.
    pub store_backups: Vec<(PathBuf, PathBuf)>,
    /// Whether durable `redb` stores (`tabs.redb`, `audit.redb`, `profile.redb`) were attached.
    pub persistence_attached: bool,
    /// Non-fatal operational notices (for example, lock-contention fallback to RAM stores).
    pub warnings: Vec<String>,
}

/// Error returned by [`BrowserApp::open_with_profile`] when profile bootstrap fails.
///
/// Carries any pre-upgrade `(target_path, backup_path)` snapshots created before the failure
/// occurred (for example, `config.toml.v0.bak` or `audit.redb.v0.bak` when a later store fails
/// to open or migrate) so desktop upgrade recovery can roll back partial migrations.
#[derive(Debug)]
pub struct ProfileBootstrapError {
    /// Underlying failure encountered while validating, migrating, or opening profile state.
    pub error: CoreError,
    /// Pre-upgrade `(target_path, backup_path)` pairs created prior to the failure.
    pub migrated_backups: Vec<(PathBuf, PathBuf)>,
}

impl std::fmt::Display for ProfileBootstrapError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Display::fmt(&self.error, f)
    }
}

impl std::error::Error for ProfileBootstrapError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.error)
    }
}

impl From<CoreError> for ProfileBootstrapError {
    fn from(error: CoreError) -> Self {
        Self {
            error,
            migrated_backups: Vec::new(),
        }
    }
}
