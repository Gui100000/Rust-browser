//! Shared target-agnostic profile directory bootstrap for [`BrowserApp`].
//!
//! Used by both desktop startup (`crates/browser-app/src/main.rs`) and C-ABI/mobile hosts
//! (`crates/browser-app-ffi/src/lifecycle.rs`) so `config.toml`, `audit.redb`, `tabs.redb`, and
//! `profile.redb` share one validated, lock-resilient initialization path.

use std::fs;
use std::path::{Component, Path, PathBuf};
#[cfg(feature = "persistence")]
use std::thread;
#[cfg(feature = "persistence")]
use std::time::Duration;

use browser_core::{BrowserConfig, CoreError, ExecutionMode, ViewportSize};

use crate::{AppHostTarget, BrowserApp, DEFAULT_DESKTOP_STARTUP_URL};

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
    /// [`DEFAULT_DESKTOP_STARTUP_URL`].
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
    /// Replaces or clears the active [`web_engine::js::JsWebAuthnHost`] on the web engine.
    pub fn set_webauthn_host(
        &mut self,
        host: Option<std::sync::Arc<dyn web_engine::js::JsWebAuthnHost>>,
    ) {
        self.orchestrator.engine_mut().set_webauthn_host(host);
    }

    /// Returns `true` when a live WebAuthn / Passkeys host is active on the web engine.
    #[must_use]
    pub fn webauthn_available(&self) -> bool {
        self.orchestrator.engine().webauthn_available()
    }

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

enum VaultKeyBootstrapMode {
    None,
    ExplicitMasterKey(browser_migrator::ZeroizingVaultPayload),
    #[cfg(feature = "desktop-keyring")]
    DesktopOsKeyring,
}

#[cfg(feature = "webauthn")]
enum PasskeyBootstrapMode {
    EphemeralOnly,
    ExplicitMasterKey(browser_migrator::ZeroizingVaultPayload),
    #[cfg(feature = "desktop-keyring")]
    DesktopOsKeyring,
}

#[cfg(feature = "webauthn")]
const EPHEMERAL_PASSKEY_STORE_WARNING: &str = "WebAuthn passkey store is running in ephemeral memory mode because no persistent vault master key or desktop OS keyring was configured; saved passkeys will not persist across restarts";

#[cfg(all(feature = "webauthn", feature = "desktop-keyring"))]
const KEYRING_UNAVAILABLE_PASSKEY_WARNING: &str = "desktop OS keyring is unavailable for passkeys; continuing with ephemeral in-memory passkey store (passkeys will not persist across restarts)";

#[cfg(feature = "webauthn")]
fn attach_passkey_provider(
    app: &mut BrowserApp,
    provider: browser_core::authorization::PasskeyWebAuthnProvider,
) {
    let provider: std::sync::Arc<dyn browser_core::WebAuthnProvider> =
        std::sync::Arc::new(provider);
    let host: std::sync::Arc<dyn web_engine::js::JsWebAuthnHost> = std::sync::Arc::new(
        crate::BrowserWebAuthnHost::new(provider, browser_core::TrustLevel::UntrustedWebContent),
    );
    app.set_webauthn_host(Some(host));
}

#[cfg(feature = "webauthn")]
fn open_persistent_passkey_provider(
    passkeys_path: &Path,
    mode: &PasskeyBootstrapMode,
) -> Result<browser_core::authorization::PasskeyWebAuthnProvider, CoreError> {
    match mode {
        PasskeyBootstrapMode::ExplicitMasterKey(master_key) => {
            browser_core::authorization::PasskeyWebAuthnProvider::open_redb_with_master_key(
                passkeys_path,
                master_key.as_str().as_bytes(),
            )
            .map_err(|err| CoreError::ConfigError(err.to_string()))
        }
        #[cfg(feature = "desktop-keyring")]
        PasskeyBootstrapMode::DesktopOsKeyring => {
            browser_core::authorization::PasskeyWebAuthnProvider::open_redb_or_ephemeral(
                passkeys_path,
            )
            .map_err(|err| CoreError::ConfigError(err.to_string()))
        }
        PasskeyBootstrapMode::EphemeralOnly => {
            browser_core::authorization::PasskeyWebAuthnProvider::new_ephemeral()
                .map_err(|err| CoreError::ConfigError(err.to_string()))
        }
    }
}

/// Summary of files loaded, migrated, or warned about during [`BrowserApp::open_with_profile`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProfileBootstrapReport {
    /// Resolved `config.toml` path inside the profile directory.
    pub config_path: PathBuf,
    /// Whether `config.toml` was upgraded from an older schema version.
    pub config_migrated: bool,
    /// Schema version of the active [`BrowserConfig`].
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

const fn is_bidi_or_control_char(ch: char) -> bool {
    ch.is_control()
        || matches!(
            ch,
            '\u{061C}' | '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}'
        )
}

/// Validates that `path` is a safe profile directory path without traversal, NUL bytes,
/// control/bidirectional characters, symlinks, or non-directory targets.
///
/// # Errors
/// Returns [`CoreError::ConfigError`] if validation fails.
pub fn validate_profile_dir(path: &Path) -> Result<(), CoreError> {
    if path.as_os_str().is_empty() {
        return Err(CoreError::ConfigError(
            "profile directory path must not be empty".to_owned(),
        ));
    }
    if path.as_os_str().as_encoded_bytes().contains(&0) {
        return Err(CoreError::ConfigError(
            "profile directory path must not contain NUL bytes".to_owned(),
        ));
    }
    if let Some(as_str) = path.to_str() {
        if as_str.trim().is_empty() {
            return Err(CoreError::ConfigError(
                "profile directory path must not be whitespace-only".to_owned(),
            ));
        }
        if as_str.chars().any(is_bidi_or_control_char) {
            return Err(CoreError::ConfigError(
                "profile directory path must not contain control or bidirectional override characters"
                    .to_owned(),
            ));
        }
    }
    if path
        .components()
        .any(|component| matches!(component, Component::ParentDir))
    {
        return Err(CoreError::ConfigError(
            "profile directory path must not contain parent directory traversal ('..')".to_owned(),
        ));
    }
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err(CoreError::ConfigError(
                "profile directory path must not be a symbolic link".to_owned(),
            ));
        }
        if !meta.is_dir() {
            return Err(CoreError::ConfigError(format!(
                "profile directory '{}' exists and is not a directory",
                path.display()
            )));
        }
    }
    Ok(())
}

#[cfg(feature = "persistence")]
fn is_redb_lock_contention(err: &CoreError) -> bool {
    let msg = err.to_string().to_ascii_lowercase();
    msg.contains("already open")
        || msg.contains("locked")
        || msg.contains("sharing violation")
        || msg.contains("cannot access the file")
}

/// Shared profile bootstrap entrypoint used by desktop and FFI/mobile hosts.
pub(crate) fn open_with_profile(
    host_target: AppHostTarget,
    profile_dir: &Path,
    viewport: ViewportSize,
    options: &ProfileBootstrapOptions,
) -> Result<(BrowserApp, ProfileBootstrapReport), ProfileBootstrapError> {
    open_with_profile_internal(
        host_target,
        profile_dir,
        viewport,
        options,
        VaultKeyBootstrapMode::None,
    )
}

fn open_with_profile_internal(
    host_target: AppHostTarget,
    profile_dir: &Path,
    viewport: ViewportSize,
    options: &ProfileBootstrapOptions,
    vault_key_mode: VaultKeyBootstrapMode,
) -> Result<(BrowserApp, ProfileBootstrapReport), ProfileBootstrapError> {
    validate_profile_dir(profile_dir)?;

    if let VaultKeyBootstrapMode::ExplicitMasterKey(ref master_key) = vault_key_mode
        && master_key.as_str().trim().is_empty()
    {
        return Err(
            CoreError::ConfigError("OAuth vault master key must not be empty".to_owned()).into(),
        );
    }

    #[cfg(not(feature = "persistence"))]
    if options.require_persistence {
        return Err(CoreError::ConfigError(
            "durable profile persistence (tabs.redb, audit.redb, profile.redb) requires the `persistence` Cargo feature"
                .to_owned(),
        )
        .into());
    }

    browser_core::secure_fs::ensure_private_dir(profile_dir, "profile directory")
        .map_err(|err| CoreError::ConfigError(err.to_string()))?;

    let config_path = profile_dir.join("config.toml");
    let config_file_existed = config_path.exists();
    let cfg_report = BrowserConfig::load_or_migrate_file(&config_path)?;
    let mut config = cfg_report.config;
    if let Some(mode) = options.execution_mode_override {
        config.execution_mode = mode;
    }
    if options.apply_desktop_homepage_default
        && !options.offline
        && !config_file_existed
        && config.default_homepage == "about:blank"
    {
        config.default_homepage = DEFAULT_DESKTOP_STARTUP_URL.to_owned();
    }

    let mut app = BrowserApp::new(host_target, config.clone(), viewport)
        .with_config_path(config_path.clone());
    if let Some(ref worker_exe) = options.js_worker_executable {
        app = app.with_js_worker_executable(worker_exe.clone());
    }

    #[cfg(feature = "webauthn")]
    let passkey_bootstrap_mode = match &vault_key_mode {
        VaultKeyBootstrapMode::None => PasskeyBootstrapMode::EphemeralOnly,
        VaultKeyBootstrapMode::ExplicitMasterKey(master_key) => {
            PasskeyBootstrapMode::ExplicitMasterKey(browser_migrator::ZeroizingVaultPayload::new(
                master_key.as_str().to_owned(),
            ))
        }
        #[cfg(feature = "desktop-keyring")]
        VaultKeyBootstrapMode::DesktopOsKeyring => PasskeyBootstrapMode::DesktopOsKeyring,
    };

    match vault_key_mode {
        VaultKeyBootstrapMode::None => {}
        VaultKeyBootstrapMode::ExplicitMasterKey(master_key) => {
            #[cfg(feature = "persistence")]
            {
                app.configure_oauth_vault_master_key(master_key)?;
            }
            #[cfg(not(feature = "persistence"))]
            {
                drop(master_key);
            }
        }
        #[cfg(feature = "desktop-keyring")]
        VaultKeyBootstrapMode::DesktopOsKeyring => {
            app = app.with_default_os_keyring_vault()?;
        }
    }

    let mut warnings = Vec::new();

    #[cfg(feature = "persistence")]
    let (store_backups, persistence_attached) = {
        let mut earlier_backups: Vec<(PathBuf, PathBuf)> = Vec::new();
        if cfg_report.migrated
            && let Some(ref backup) = cfg_report.backup_path
        {
            earlier_backups.push((config_path.clone(), backup.clone()));
        }

        let audit_path = profile_dir.join("audit.redb");
        let tabs_path = profile_dir.join("tabs.redb");
        let profile_path = profile_dir.join("profile.redb");
        #[cfg(feature = "webauthn")]
        let passkeys_path = profile_dir.join("passkeys.redb");

        let (attach_res, captured_backups) =
            browser_core::persistence::capture_migration_backups(|| {
                attach_all_redb_stores(
                    app,
                    &config,
                    &audit_path,
                    &tabs_path,
                    &profile_path,
                    #[cfg(feature = "webauthn")]
                    &passkeys_path,
                    #[cfg(feature = "webauthn")]
                    &passkey_bootstrap_mode,
                    options,
                    &mut warnings,
                )
            });
        let backups: Vec<(PathBuf, PathBuf)> = captured_backups
            .into_iter()
            .map(|b| (b.target_path, b.backup_path))
            .collect();
        let (wired_app, attached) = match attach_res {
            Ok(wired) => wired,
            Err(error) => {
                earlier_backups.extend(backups);
                return Err(ProfileBootstrapError {
                    error,
                    migrated_backups: earlier_backups,
                });
            }
        };
        app = wired_app;
        (backups, attached)
    };

    #[cfg(not(feature = "persistence"))]
    let (store_backups, persistence_attached) = {
        #[cfg(feature = "webauthn")]
        {
            let passkeys_path = profile_dir.join("passkeys.redb");
            match &passkey_bootstrap_mode {
                PasskeyBootstrapMode::EphemeralOnly => {
                    warnings.push(EPHEMERAL_PASSKEY_STORE_WARNING.to_owned());
                }
                _ => {
                    match open_persistent_passkey_provider(&passkeys_path, &passkey_bootstrap_mode)
                    {
                        Ok(provider) => {
                            #[cfg(feature = "desktop-keyring")]
                            if !provider.is_persistent() {
                                warnings.push(KEYRING_UNAVAILABLE_PASSKEY_WARNING.to_owned());
                            }
                            attach_passkey_provider(&mut app, provider);
                        }
                        Err(error) => {
                            let mut earlier_backups = Vec::new();
                            if cfg_report.migrated
                                && let Some(ref backup) = cfg_report.backup_path
                            {
                                earlier_backups.push((config_path.clone(), backup.clone()));
                            }
                            return Err(ProfileBootstrapError {
                                error,
                                migrated_backups: earlier_backups,
                            });
                        }
                    }
                }
            }
        }
        warnings.push(
            "durable profile persistence (tabs.redb, audit.redb, profile.redb) is disabled because this build was compiled without the `persistence` feature"
                .to_owned(),
        );
        (Vec::new(), false)
    };

    let report = ProfileBootstrapReport {
        config_path,
        config_migrated: cfg_report.migrated,
        config_schema_version: config.schema_version,
        config_backup_path: cfg_report.backup_path,
        config_file_existed,
        store_backups,
        persistence_attached,
        warnings,
    };
    Ok((app, report))
}

#[cfg(feature = "persistence")]
fn open_store_with_retry<T, F>(
    label: &str,
    path: &Path,
    strict_lock: bool,
    warnings: &mut Vec<String>,
    mut open_fn: F,
) -> Result<Option<T>, CoreError>
where
    F: FnMut() -> Result<T, CoreError>,
{
    if strict_lock {
        return open_fn().map(Some).map_err(|err| {
            CoreError::ConfigError(format!(
                "failed to open {label} '{}': {err}",
                path.display()
            ))
        });
    }

    const MAX_ATTEMPTS: usize = 5;
    for attempt in 0..MAX_ATTEMPTS {
        match open_fn() {
            Ok(store) => return Ok(Some(store)),
            Err(err) if is_redb_lock_contention(&err) => {
                if attempt + 1 < MAX_ATTEMPTS {
                    thread::sleep(Duration::from_millis(25));
                    continue;
                }
                warnings.push(format!(
                    "{label} '{}' is locked by another instance; continuing with in-memory store",
                    path.display()
                ));
                return Ok(None);
            }
            Err(err) => {
                return Err(CoreError::ConfigError(format!(
                    "failed to open {label} '{}': {err}",
                    path.display()
                )));
            }
        }
    }
    Ok(None)
}

#[cfg(feature = "persistence")]
#[allow(clippy::too_many_arguments)]
fn attach_all_redb_stores(
    mut app: BrowserApp,
    config: &BrowserConfig,
    audit_path: &Path,
    tabs_path: &Path,
    profile_path: &Path,
    #[cfg(feature = "webauthn")] passkeys_path: &Path,
    #[cfg(feature = "webauthn")] passkey_bootstrap_mode: &PasskeyBootstrapMode,
    options: &ProfileBootstrapOptions,
    warnings: &mut Vec<String>,
) -> Result<(BrowserApp, bool), CoreError> {
    use browser_core::TabManager as _;

    let Some(audit_sink) = open_store_with_retry(
        "profile audit store",
        audit_path,
        options.strict_lock,
        warnings,
        || browser_core::RedbAuditSink::open(audit_path),
    )?
    else {
        return Ok((app, false));
    };

    let Some(tab_manager) = open_store_with_retry(
        "profile tab store",
        tabs_path,
        options.strict_lock,
        warnings,
        || browser_core::RedbTabManager::open(tabs_path, options.session_id.clone()),
    )?
    else {
        drop(audit_sink);
        return Ok((app, false));
    };

    let Some(profile_store) = open_store_with_retry(
        "profile browsing store",
        profile_path,
        options.strict_lock,
        warnings,
        || browser_core::RedbProfileStore::open(profile_path),
    )?
    else {
        drop(tab_manager);
        drop(audit_sink);
        return Ok((app, false));
    };

    #[cfg(feature = "webauthn")]
    match passkey_bootstrap_mode {
        PasskeyBootstrapMode::EphemeralOnly => {
            warnings.push(EPHEMERAL_PASSKEY_STORE_WARNING.to_owned());
        }
        _ => {
            if let Some(provider) = open_store_with_retry(
                "profile passkey store",
                passkeys_path,
                options.strict_lock,
                warnings,
                || open_persistent_passkey_provider(passkeys_path, passkey_bootstrap_mode),
            )? {
                #[cfg(feature = "desktop-keyring")]
                if !provider.is_persistent() {
                    warnings.push(KEYRING_UNAVAILABLE_PASSKEY_WARNING.to_owned());
                }
                attach_passkey_provider(&mut app, provider);
            }
        }
    }

    // Attach all three stores atomically only after every handle opened cleanly so partial
    // lock contention never leaves a split-brain disk/RAM persistence state.
    app = app.with_audit_sink(Box::new(audit_sink));
    app = app.with_attached_redb_tab_manager(tab_manager);
    if options.ensure_initial_tab && app.tabs().list_tabs().is_empty() {
        let startup_url = config
            .navigation
            .validate_url(&config.default_homepage)
            .map_or_else(|_| "about:blank".to_owned(), |v| v.into_inner());
        if app.open_tab_without_engine_sync(&startup_url).is_err() {
            let _ = app.open_tab_without_engine_sync("about:blank");
        }
    }
    app = app.with_attached_redb_profile_store(profile_store)?;
    if let Some(cipher) = app.oauth_vault_cipher.as_ref() {
        let skipped = cipher.skipped_unreadable_records();
        if skipped > 0 {
            warnings.push(crate::profile_vault::format_legacy_envelope_reauth_warning(
                skipped,
            ));
        }
    } else {
        warnings.push(crate::profile_vault::EPHEMERAL_OAUTH_VAULT_WARNING.to_owned());
    }

    Ok((app, true))
}
