use browser_core::{BrowserConfig, config::validate_safe_url};
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Maximum accepted byte length for an encoded portable migration bundle (10 MiB).
pub const MAX_PORTABLE_BUNDLE_BYTES: usize = 10 * 1024 * 1024;

/// Errors returned during portable or desktop browser migration.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum MigrationError {
    #[error("serialization error: {0}")]
    Serialization(String),

    #[error("unsupported bundle version: {0}")]
    UnsupportedVersion(u32),

    #[error("desktop profile not found: {0}")]
    ProfileNotFound(String),

    #[error("validation error: {0}")]
    Validation(String),

    #[error("unauthorized desktop profile access: {0}")]
    Unauthorized(String),

    #[error("invalid desktop profile path: {0}")]
    InvalidProfilePath(String),

    #[error(
        "portable migration bundle exceeds maximum size of {max_bytes} bytes (got {actual_bytes} bytes)"
    )]
    PayloadTooLarge {
        actual_bytes: usize,
        max_bytes: usize,
    },
}

/// Cross-platform portable bookmark record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PortableBookmark {
    pub title: String,
    pub url: String,
    pub folder: Option<String>,
}

/// Cross-platform portable browsing history record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PortableHistoryEntry {
    pub url: String,
    pub title: String,
    pub visit_count: u64,
}

/// Cross-platform portable settings snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PortableSettings {
    pub config: BrowserConfig,
}

/// Self-contained portable migration bundle safe for Desktop, Android, and iOS.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PortableMigrationBundle {
    pub schema_version: u32,
    pub bookmarks: Vec<PortableBookmark>,
    pub history: Vec<PortableHistoryEntry>,
    pub settings: PortableSettings,
}

impl Default for PortableMigrationBundle {
    fn default() -> Self {
        Self {
            schema_version: 1,
            bookmarks: Vec::new(),
            history: Vec::new(),
            settings: PortableSettings {
                config: BrowserConfig::default(),
            },
        }
    }
}

/// Cross-platform portable import/export trait requiring zero desktop FS or OS keyring APIs.
pub trait PortableMigrator: Send + Sync {
    fn export_bundle(&self, bundle: &PortableMigrationBundle) -> Result<String, MigrationError>;
    fn import_bundle(&self, encoded: &str) -> Result<PortableMigrationBundle, MigrationError>;
}

/// Pure-Rust JSON implementation of [`PortableMigrator`].
#[derive(Debug, Default, Clone, Copy)]
pub struct JsonPortableMigrator;

impl PortableMigrator for JsonPortableMigrator {
    fn export_bundle(&self, bundle: &PortableMigrationBundle) -> Result<String, MigrationError> {
        serde_json::to_string_pretty(bundle)
            .map_err(|err| MigrationError::Serialization(err.to_string()))
    }

    fn import_bundle(&self, encoded: &str) -> Result<PortableMigrationBundle, MigrationError> {
        if encoded.len() > MAX_PORTABLE_BUNDLE_BYTES {
            return Err(MigrationError::PayloadTooLarge {
                actual_bytes: encoded.len(),
                max_bytes: MAX_PORTABLE_BUNDLE_BYTES,
            });
        }

        let bundle: PortableMigrationBundle = serde_json::from_str(encoded)
            .map_err(|err| MigrationError::Serialization(err.to_string()))?;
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

        for bookmark in &bundle.bookmarks {
            validate_safe_url(&bookmark.url).map_err(|err| {
                MigrationError::Validation(format!(
                    "disallowed bookmark URL '{}': {err}",
                    bookmark.url
                ))
            })?;
        }

        for entry in &bundle.history {
            validate_safe_url(&entry.url).map_err(|err| {
                MigrationError::Validation(format!(
                    "disallowed history URL '{}': {err}",
                    entry.url
                ))
            })?;
        }

        Ok(bundle)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn portable_bundle_round_trips_without_desktop_assumptions() {
        let migrator = JsonPortableMigrator;
        let mut bundle = PortableMigrationBundle::default();
        bundle.bookmarks.push(PortableBookmark {
            title: "Rust".to_owned(),
            url: "https://www.rust-lang.org".to_owned(),
            folder: Some("Dev".to_owned()),
        });
        bundle.history.push(PortableHistoryEntry {
            url: "https://docs.rs".to_owned(),
            title: "Docs.rs".to_owned(),
            visit_count: 5,
        });

        let encoded = migrator
            .export_bundle(&bundle)
            .expect("portable export should succeed");
        let decoded = migrator
            .import_bundle(&encoded)
            .expect("portable import should succeed");
        assert_eq!(decoded, bundle);
    }

    #[test]
    fn import_bundle_rejects_security_downgrades_and_unbounded_circuit_breaker() {
        let migrator = JsonPortableMigrator;

        let mut no_taint = PortableMigrationBundle::default();
        no_taint.settings.config.privacy.strict_taint_firewall = false;
        let encoded = migrator.export_bundle(&no_taint).expect("export");
        assert!(matches!(
            migrator.import_bundle(&encoded),
            Err(MigrationError::Validation(_))
        ));

        let mut no_sleep = PortableMigrationBundle::default();
        no_sleep.settings.config.agent.zero_token_sleep_enabled = false;
        let encoded = migrator.export_bundle(&no_sleep).expect("export");
        assert!(matches!(
            migrator.import_bundle(&encoded),
            Err(MigrationError::Validation(_))
        ));

        for bad_repeats in [0, u32::MAX] {
            let mut bad_cb = PortableMigrationBundle::default();
            bad_cb.settings.config.agent.circuit_breaker_max_repeats = bad_repeats;
            let encoded = migrator.export_bundle(&bad_cb).expect("export");
            assert!(matches!(
                migrator.import_bundle(&encoded),
                Err(MigrationError::Validation(_))
            ));
        }
    }

    #[test]
    fn import_bundle_rejects_unsafe_homepage_bookmark_and_history_urls() {
        let migrator = JsonPortableMigrator;
        let unsafe_urls = [
            "file:///etc/passwd",
            "FILE:///etc/passwd",
            "  file:///etc/passwd  ",
            "javascript:alert(1)",
            "JavaScript:alert(1)",
            "data:text/html,<script>alert(1)</script>",
            "http://localhost:8080/",
            "http://127.0.0.1/admin",
            "http://169.254.169.254/latest/meta-data/",
            "http://10.0.0.1/",
            "http://192.168.1.1/",
            "http://[::1]/",
        ];

        for bad_url in unsafe_urls {
            let mut bad_homepage = PortableMigrationBundle::default();
            bad_homepage.settings.config.default_homepage = bad_url.to_owned();
            let encoded = migrator.export_bundle(&bad_homepage).expect("export");
            assert!(
                matches!(
                    migrator.import_bundle(&encoded),
                    Err(MigrationError::Validation(_))
                ),
                "expected homepage '{bad_url}' to be rejected"
            );

            let mut bad_bookmark = PortableMigrationBundle::default();
            bad_bookmark.bookmarks.push(PortableBookmark {
                title: "Bad".to_owned(),
                url: bad_url.to_owned(),
                folder: None,
            });
            let encoded = migrator.export_bundle(&bad_bookmark).expect("export");
            assert!(
                matches!(
                    migrator.import_bundle(&encoded),
                    Err(MigrationError::Validation(_))
                ),
                "expected bookmark '{bad_url}' to be rejected"
            );

            let mut bad_history = PortableMigrationBundle::default();
            bad_history.history.push(PortableHistoryEntry {
                url: bad_url.to_owned(),
                title: "Bad".to_owned(),
                visit_count: 1,
            });
            let encoded = migrator.export_bundle(&bad_history).expect("export");
            assert!(
                matches!(
                    migrator.import_bundle(&encoded),
                    Err(MigrationError::Validation(_))
                ),
                "expected history '{bad_url}' to be rejected"
            );
        }
    }

    #[test]
    fn import_bundle_rejects_oversized_payload_before_deserialization() {
        let migrator = JsonPortableMigrator;
        let oversized = " ".repeat(MAX_PORTABLE_BUNDLE_BYTES + 1);
        assert_eq!(
            migrator.import_bundle(&oversized),
            Err(MigrationError::PayloadTooLarge {
                actual_bytes: MAX_PORTABLE_BUNDLE_BYTES + 1,
                max_bytes: MAX_PORTABLE_BUNDLE_BYTES,
            })
        );
    }

    #[test]
    fn import_bundle_rejects_unsupported_version_and_malformed_json() {
        let migrator = JsonPortableMigrator;

        for bad_version in [0, 2, u32::MAX] {
            let bundle = PortableMigrationBundle {
                schema_version: bad_version,
                ..PortableMigrationBundle::default()
            };
            let encoded = migrator.export_bundle(&bundle).expect("export");
            assert_eq!(
                migrator.import_bundle(&encoded),
                Err(MigrationError::UnsupportedVersion(bad_version))
            );
        }

        assert!(matches!(
            migrator.import_bundle("{not valid json"),
            Err(MigrationError::Serialization(_))
        ));
    }
}
