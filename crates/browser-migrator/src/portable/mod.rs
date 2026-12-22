//! Cross-platform portable JSON migration bundles and validation boundaries.
//!
//! Available on all targets (Desktop, Tablet, and Phone) without desktop filesystem
//! or OS keyring assumptions.

mod crypto;
mod types;

#[cfg(test)]
mod tests;

use browser_core::config::{AgentAutonomyLevel, validate_safe_url};
use browser_core::redact_url_query_secrets;

use self::crypto::{ZeroizingString, decrypt_envelope_to_json, encrypt_plaintext_json};

pub use self::crypto::{
    ZeroizingVaultPayload, generate_vault_master_secret_hex, seal_authorized_cookie_record,
    seal_oauth_client_record, seal_vault_payload, unseal_authorized_cookie_record,
    unseal_oauth_client_record, unseal_vault_payload,
};
pub use self::types::{
    EncryptedPortableBundle, ExportSelection, MigrationError, PortableBookmark,
    PortableHistoryEntry, PortableMigrationBundle, PortableSettings,
};

/// Maximum accepted byte length for an encoded portable migration bundle (10 MiB).
pub const MAX_PORTABLE_BUNDLE_BYTES: usize = 10 * 1024 * 1024;

/// Format version for [`EncryptedPortableBundle`] envelopes.
pub const ENCRYPTED_BUNDLE_VERSION: u32 = 1;

/// Cross-platform portable import/export trait requiring zero desktop FS or OS keyring APIs.
pub trait PortableMigrator: Send + Sync {
    /// Serializes `bundle` into a portable string representation.
    fn export_bundle(&self, bundle: &PortableMigrationBundle) -> Result<String, MigrationError>;
    /// Parses and validates an encoded portable migration bundle.
    fn import_bundle(&self, encoded: &str) -> Result<PortableMigrationBundle, MigrationError>;

    /// Filters `bundle` according to `selection` and encrypts it with `passphrase`
    /// into a versioned [`EncryptedPortableBundle`] JSON envelope.
    fn export_encrypted_bundle(
        &self,
        bundle: &PortableMigrationBundle,
        passphrase: &str,
        selection: ExportSelection,
    ) -> Result<String, MigrationError> {
        if passphrase.is_empty() {
            return Err(MigrationError::Decryption(
                "passphrase must not be empty".to_owned(),
            ));
        }
        let filtered = selection.apply(bundle);
        let plaintext_json = ZeroizingString(self.export_bundle(&filtered)?);
        encrypt_plaintext_json(plaintext_json, passphrase)
    }

    /// Decrypts and validates a versioned [`EncryptedPortableBundle`] JSON envelope
    /// using `passphrase`.
    fn import_encrypted_bundle(
        &self,
        encoded: &str,
        passphrase: &str,
    ) -> Result<PortableMigrationBundle, MigrationError> {
        let plaintext = decrypt_envelope_to_json(encoded, passphrase)?;
        let plaintext_str = std::str::from_utf8(&plaintext.0).map_err(|_| {
            MigrationError::Decryption("decrypted payload is not valid UTF-8".to_owned())
        })?;
        self.import_bundle(plaintext_str)
    }
}

/// Pure-Rust JSON implementation of [`PortableMigrator`].
///
/// # Examples
///
/// ```
/// use browser_migrator::{
///     JsonPortableMigrator, PortableBookmark, PortableMigrationBundle, PortableMigrator,
/// };
///
/// let migrator = JsonPortableMigrator;
/// let mut bundle = PortableMigrationBundle::default();
/// bundle.bookmarks.push(PortableBookmark {
///     title: "Rust".to_owned(),
///     url: "https://www.rust-lang.org".to_owned(),
///     folder: Some("Dev".to_owned()),
/// });
///
/// let encoded = migrator.export_bundle(&bundle).expect("export should succeed");
/// let decoded = migrator.import_bundle(&encoded).expect("import should succeed");
/// assert_eq!(decoded, bundle);
/// ```
#[derive(Debug, Default, Clone, Copy)]
pub struct JsonPortableMigrator;

impl PortableMigrator for JsonPortableMigrator {
    fn export_bundle(&self, bundle: &PortableMigrationBundle) -> Result<String, MigrationError> {
        let mut sanitized = bundle.clone();
        // Local OS-keyring BYOK provider entries are host-bound and must not be
        // carried in portable bundles; strip them so legitimate profiles round-trip cleanly.
        sanitized.settings.config.vault.providers.clear();

        validate_safe_url(&sanitized.settings.config.default_homepage).map_err(|err| {
            MigrationError::Validation(format!("disallowed default_homepage URL: {err}"))
        })?;
        sanitized.settings.config.default_homepage =
            redact_url_query_secrets(&sanitized.settings.config.default_homepage);

        for (index, bookmark) in sanitized.bookmarks.iter_mut().enumerate() {
            validate_safe_url(&bookmark.url).map_err(|err| {
                MigrationError::Validation(format!(
                    "disallowed bookmark URL at index {index}: {err}"
                ))
            })?;
            bookmark.url = redact_url_query_secrets(&bookmark.url);
        }

        for (index, entry) in sanitized.history.iter_mut().enumerate() {
            validate_safe_url(&entry.url).map_err(|err| {
                MigrationError::Validation(format!(
                    "disallowed history URL at index {index}: {err}"
                ))
            })?;
            entry.url = redact_url_query_secrets(&entry.url);
        }

        let encoded = serde_json::to_string_pretty(&sanitized)?;
        if encoded.len() > MAX_PORTABLE_BUNDLE_BYTES {
            return Err(MigrationError::PayloadTooLarge {
                actual_bytes: encoded.len(),
                max_bytes: MAX_PORTABLE_BUNDLE_BYTES,
            });
        }

        Ok(encoded)
    }

    fn import_bundle(&self, encoded: &str) -> Result<PortableMigrationBundle, MigrationError> {
        if encoded.len() > MAX_PORTABLE_BUNDLE_BYTES {
            return Err(MigrationError::PayloadTooLarge {
                actual_bytes: encoded.len(),
                max_bytes: MAX_PORTABLE_BUNDLE_BYTES,
            });
        }

        let bundle: PortableMigrationBundle = serde_json::from_str(encoded)?;
        if bundle.schema_version != 1 {
            return Err(MigrationError::UnsupportedVersion(bundle.schema_version));
        }

        bundle
            .settings
            .config
            .validate()
            .map_err(|err| MigrationError::Validation(err.to_string()))?;

        if !bundle.settings.config.privacy.strict_taint_firewall {
            return Err(MigrationError::Validation(
                "migration bundle cannot disable strict_taint_firewall".to_owned(),
            ));
        }

        if !bundle.settings.config.agent.zero_token_sleep_enabled {
            return Err(MigrationError::Validation(
                "migration bundle cannot disable zero_token_sleep_enabled".to_owned(),
            ));
        }

        if !bundle.settings.config.navigation.block_private_networks {
            return Err(MigrationError::Validation(
                "migration bundle cannot disable navigation.block_private_networks".to_owned(),
            ));
        }

        if !bundle.settings.config.navigation.block_https_downgrades {
            return Err(MigrationError::Validation(
                "migration bundle cannot disable HTTPS downgrade protection (navigation.block_https_downgrades)"
                    .to_owned(),
            ));
        }

        if bundle.settings.config.agent.autonomy_level == AgentAutonomyLevel::Autonomous {
            return Err(MigrationError::Validation(
                "migration bundle cannot enable autonomous agent mode; select autonomous mode manually in local settings"
                    .to_owned(),
            ));
        }

        if !bundle.settings.config.vault.providers.is_empty() {
            return Err(MigrationError::Validation(
                "migration bundle must not include BYOK vault providers; configure AI provider endpoints and key handles locally instead"
                    .to_owned(),
            ));
        }

        if !bundle
            .settings
            .config
            .navigation
            .allowed_file_roots
            .is_empty()
        {
            return Err(MigrationError::Validation(
                "migration bundle must not include host-local navigation.allowed_file_roots"
                    .to_owned(),
            ));
        }

        if !bundle.settings.config.agent.skill_directories.is_empty() {
            return Err(MigrationError::Validation(
                "migration bundle must not include host-local agent.skill_directories".to_owned(),
            ));
        }

        for (index, bookmark) in bundle.bookmarks.iter().enumerate() {
            validate_safe_url(&bookmark.url).map_err(|err| {
                MigrationError::Validation(format!(
                    "disallowed bookmark URL at index {index}: {err}"
                ))
            })?;
        }

        for (index, entry) in bundle.history.iter().enumerate() {
            validate_safe_url(&entry.url).map_err(|err| {
                MigrationError::Validation(format!(
                    "disallowed history URL at index {index}: {err}"
                ))
            })?;
        }

        Ok(bundle)
    }
}
