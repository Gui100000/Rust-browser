//! Core profile bootstrap orchestration for [`BrowserApp`].

use std::path::Path;

use browser_core::{BrowserConfig, CoreError, ViewportSize};

#[cfg(feature = "webauthn")]
use super::passkeys::PasskeyBootstrapMode;
#[cfg(all(feature = "webauthn", not(feature = "persistence")))]
use super::passkeys::attach_passkeys_without_persistence;
#[cfg(feature = "persistence")]
use super::stores::attach_persistent_stores_with_backups;
use super::types::{
    ProfileBootstrapError, ProfileBootstrapOptions, ProfileBootstrapReport, VaultKeyBootstrapMode,
};
use super::validation::validate_profile_dir;
use crate::{AppHostTarget, BrowserApp, DEFAULT_DESKTOP_STARTUP_URL};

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

pub(super) fn open_with_profile_internal(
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
    let passkey_bootstrap_mode = PasskeyBootstrapMode::from_vault_mode(&vault_key_mode);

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
    #[cfg(any(feature = "persistence", feature = "webauthn"))]
    let config_backup = if cfg_report.migrated {
        cfg_report
            .backup_path
            .as_deref()
            .map(|backup| (config_path.as_path(), backup))
    } else {
        None
    };

    #[cfg(feature = "persistence")]
    let (store_backups, persistence_attached) = {
        let outcome = attach_persistent_stores_with_backups(
            app,
            &config,
            profile_dir,
            config_backup,
            #[cfg(feature = "webauthn")]
            &passkey_bootstrap_mode,
            options,
            &mut warnings,
        )?;
        app = outcome.app;
        (outcome.store_backups, outcome.persistence_attached)
    };

    #[cfg(not(feature = "persistence"))]
    let (store_backups, persistence_attached) = {
        #[cfg(feature = "webauthn")]
        attach_passkeys_without_persistence(
            &mut app,
            profile_dir,
            &passkey_bootstrap_mode,
            config_backup,
            &mut warnings,
        )?;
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
