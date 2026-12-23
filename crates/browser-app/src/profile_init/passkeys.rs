//! WebAuthn / Passkey host and store wiring during profile bootstrap.

#[cfg(feature = "webauthn")]
use std::path::Path;
#[cfg(all(feature = "webauthn", not(feature = "persistence")))]
use std::path::PathBuf;

#[cfg(feature = "webauthn")]
use browser_core::CoreError;

#[cfg(all(feature = "webauthn", not(feature = "persistence")))]
use super::types::ProfileBootstrapError;
#[cfg(feature = "webauthn")]
use super::types::VaultKeyBootstrapMode;
use crate::BrowserApp;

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
}

#[cfg(feature = "webauthn")]
pub(super) enum PasskeyBootstrapMode {
    EphemeralOnly,
    ExplicitMasterKey(browser_migrator::ZeroizingVaultPayload),
    #[cfg(feature = "desktop-keyring")]
    DesktopOsKeyring,
}

#[cfg(feature = "webauthn")]
impl PasskeyBootstrapMode {
    pub(super) fn from_vault_mode(vault_key_mode: &VaultKeyBootstrapMode) -> Self {
        match vault_key_mode {
            VaultKeyBootstrapMode::None => Self::EphemeralOnly,
            VaultKeyBootstrapMode::ExplicitMasterKey(master_key) => Self::ExplicitMasterKey(
                browser_migrator::ZeroizingVaultPayload::new(master_key.as_str().to_owned()),
            ),
            #[cfg(feature = "desktop-keyring")]
            VaultKeyBootstrapMode::DesktopOsKeyring => Self::DesktopOsKeyring,
        }
    }
}

#[cfg(feature = "webauthn")]
pub(super) const EPHEMERAL_PASSKEY_STORE_WARNING: &str = "WebAuthn passkey store is running in ephemeral memory mode because no persistent vault master key or desktop OS keyring was configured; saved passkeys will not persist across restarts";

#[cfg(all(feature = "webauthn", feature = "desktop-keyring"))]
pub(super) const KEYRING_UNAVAILABLE_PASSKEY_WARNING: &str = "desktop OS keyring is unavailable for passkeys; continuing with ephemeral in-memory passkey store (passkeys will not persist across restarts)";

#[cfg(feature = "webauthn")]
pub(super) fn attach_passkey_provider(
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
pub(super) fn open_persistent_passkey_provider(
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

#[cfg(all(feature = "webauthn", not(feature = "persistence")))]
pub(super) fn attach_passkeys_without_persistence(
    app: &mut BrowserApp,
    profile_dir: &Path,
    passkey_bootstrap_mode: &PasskeyBootstrapMode,
    config_backup: Option<(&Path, &Path)>,
    warnings: &mut Vec<String>,
) -> Result<(), ProfileBootstrapError> {
    let passkeys_path = profile_dir.join("passkeys.redb");
    match passkey_bootstrap_mode {
        PasskeyBootstrapMode::EphemeralOnly => {
            warnings.push(EPHEMERAL_PASSKEY_STORE_WARNING.to_owned());
        }
        _ => match open_persistent_passkey_provider(&passkeys_path, passkey_bootstrap_mode) {
            Ok(provider) => {
                #[cfg(feature = "desktop-keyring")]
                if !provider.is_persistent() {
                    warnings.push(KEYRING_UNAVAILABLE_PASSKEY_WARNING.to_owned());
                }
                attach_passkey_provider(app, provider);
            }
            Err(error) => {
                let mut earlier_backups: Vec<(PathBuf, PathBuf)> = Vec::new();
                if let Some((config_path, backup)) = config_backup {
                    earlier_backups.push((config_path.to_path_buf(), backup.to_path_buf()));
                }
                return Err(ProfileBootstrapError {
                    error,
                    migrated_backups: earlier_backups,
                });
            }
        },
    }
    Ok(())
}
