//! Durable `redb` store opening, lock-contention retry, backup capture, and atomic attachment.

use std::path::{Path, PathBuf};
use std::thread;
use std::time::Duration;

use browser_core::{BrowserConfig, CoreError};

#[cfg(all(feature = "webauthn", feature = "desktop-keyring"))]
use super::passkeys::KEYRING_UNAVAILABLE_PASSKEY_WARNING;
#[cfg(feature = "webauthn")]
use super::passkeys::{
    EPHEMERAL_PASSKEY_STORE_WARNING, PasskeyBootstrapMode, attach_passkey_provider,
    open_persistent_passkey_provider,
};
use super::types::{ProfileBootstrapError, ProfileBootstrapOptions};
use crate::BrowserApp;

struct ProfileStorePaths {
    audit: PathBuf,
    tabs: PathBuf,
    profile: PathBuf,
    #[cfg(feature = "webauthn")]
    passkeys: PathBuf,
}

impl ProfileStorePaths {
    fn from_profile_dir(profile_dir: &Path) -> Self {
        Self {
            audit: profile_dir.join("audit.redb"),
            tabs: profile_dir.join("tabs.redb"),
            profile: profile_dir.join("profile.redb"),
            #[cfg(feature = "webauthn")]
            passkeys: profile_dir.join("passkeys.redb"),
        }
    }
}

fn is_redb_lock_contention(err: &CoreError) -> bool {
    let msg = err.to_string().to_ascii_lowercase();
    msg.contains("already open")
        || msg.contains("locked")
        || msg.contains("sharing violation")
        || msg.contains("cannot access the file")
}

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

pub(super) struct AttachedStoresOutcome {
    pub(super) app: BrowserApp,
    pub(super) store_backups: Vec<(PathBuf, PathBuf)>,
    pub(super) persistence_attached: bool,
}

pub(super) fn attach_persistent_stores_with_backups(
    app: BrowserApp,
    config: &BrowserConfig,
    profile_dir: &Path,
    config_backup: Option<(&Path, &Path)>,
    #[cfg(feature = "webauthn")] passkey_bootstrap_mode: &PasskeyBootstrapMode,
    options: &ProfileBootstrapOptions,
    warnings: &mut Vec<String>,
) -> Result<AttachedStoresOutcome, ProfileBootstrapError> {
    let mut earlier_backups: Vec<(PathBuf, PathBuf)> = Vec::new();
    if let Some((config_path, backup)) = config_backup {
        earlier_backups.push((config_path.to_path_buf(), backup.to_path_buf()));
    }

    let paths = ProfileStorePaths::from_profile_dir(profile_dir);

    let (attach_res, captured_backups) =
        browser_core::persistence::capture_migration_backups(|| {
            attach_all_redb_stores(
                app,
                config,
                &paths,
                #[cfg(feature = "webauthn")]
                passkey_bootstrap_mode,
                options,
                warnings,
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
    Ok(AttachedStoresOutcome {
        app: wired_app,
        store_backups: backups,
        persistence_attached: attached,
    })
}

fn attach_all_redb_stores(
    mut app: BrowserApp,
    config: &BrowserConfig,
    paths: &ProfileStorePaths,
    #[cfg(feature = "webauthn")] passkey_bootstrap_mode: &PasskeyBootstrapMode,
    options: &ProfileBootstrapOptions,
    warnings: &mut Vec<String>,
) -> Result<(BrowserApp, bool), CoreError> {
    use browser_core::TabManager as _;

    let Some(audit_sink) = open_store_with_retry(
        "profile audit store",
        &paths.audit,
        options.strict_lock,
        warnings,
        || browser_core::RedbAuditSink::open(&paths.audit),
    )?
    else {
        return Ok((app, false));
    };

    let Some(tab_manager) = open_store_with_retry(
        "profile tab store",
        &paths.tabs,
        options.strict_lock,
        warnings,
        || browser_core::RedbTabManager::open(&paths.tabs, options.session_id.clone()),
    )?
    else {
        drop(audit_sink);
        return Ok((app, false));
    };

    let Some(profile_store) = open_store_with_retry(
        "profile browsing store",
        &paths.profile,
        options.strict_lock,
        warnings,
        || browser_core::RedbProfileStore::open(&paths.profile),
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
                &paths.passkeys,
                options.strict_lock,
                warnings,
                || open_persistent_passkey_provider(&paths.passkeys, passkey_bootstrap_mode),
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
