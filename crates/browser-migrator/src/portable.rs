use std::fmt;

use browser_core::{BrowserConfig, config::validate_safe_url};
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Maximum accepted byte length for an encoded portable migration bundle (10 MiB).
pub const MAX_PORTABLE_BUNDLE_BYTES: usize = 10 * 1024 * 1024;

/// Errors returned during portable or desktop browser migration.
#[derive(Debug, Error)]
pub enum MigrationError {
    /// Failed to serialize or deserialize a portable migration bundle as JSON.
    #[error("serialization error: {0}")]
    Serialization(#[from] serde_json::Error),

    /// The decoded migration bundle uses an unsupported schema version.
    #[error("unsupported bundle version: {0}")]
    UnsupportedVersion(u32),

    /// A requested desktop browser profile could not be located on disk.
    #[error("desktop profile not found: {0}")]
    ProfileNotFound(String),

    /// A migration bundle failed security or schema validation rules.
    #[error("validation error: {0}")]
    Validation(String),

    /// Desktop profile scraping was attempted without valid explicit user consent.
    #[error("unauthorized desktop profile access: {0}")]
    Unauthorized(String),

    /// A desktop profile path failed traversal, tilde, root-containment, or symlink checks.
    #[error("invalid desktop profile path: {0}")]
    InvalidProfilePath(String),

    /// An encoded portable migration bundle exceeded [`MAX_PORTABLE_BUNDLE_BYTES`].
    #[error(
        "portable migration bundle exceeds maximum size of {max_bytes} bytes (got {actual_bytes} bytes)"
    )]
    PayloadTooLarge {
        /// Actual byte length of the rejected payload.
        actual_bytes: usize,
        /// Maximum permitted byte length.
        max_bytes: usize,
    },
}

/// Cross-platform portable bookmark record.
///
/// Implements a redacted [`fmt::Debug`] representation so bookmark titles,
/// URLs, and folder names are not leaked into debug logs.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PortableBookmark {
    /// Human-readable title of the bookmark.
    pub title: String,
    /// Destination URL of the bookmark.
    pub url: String,
    /// Optional bookmark folder or collection name.
    pub folder: Option<String>,
}

impl fmt::Debug for PortableBookmark {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PortableBookmark")
            .field("title", &"[REDACTED]")
            .field("url", &"[REDACTED]")
            .field("folder", &self.folder.as_ref().map(|_| "[REDACTED]"))
            .finish()
    }
}

/// Cross-platform portable browsing history record.
///
/// Implements a redacted [`fmt::Debug`] representation so visited URLs and
/// page titles are not leaked into debug logs.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PortableHistoryEntry {
    /// Visited page URL.
    pub url: String,
    /// Recorded page title.
    pub title: String,
    /// Number of recorded visits to this URL.
    pub visit_count: u64,
}

impl fmt::Debug for PortableHistoryEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PortableHistoryEntry")
            .field("url", &"[REDACTED]")
            .field("title", &"[REDACTED]")
            .field("visit_count", &self.visit_count)
            .finish()
    }
}

/// Cross-platform portable settings snapshot.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PortableSettings {
    /// Serialized browser configuration snapshot.
    pub config: BrowserConfig,
}

/// Self-contained portable migration bundle safe for Desktop, Android, and iOS.
///
/// Implements a redacted [`fmt::Debug`] representation that exposes only the
/// schema version and item counts so bookmark URLs, history entries, and
/// settings URLs are never leaked into debug logs.
#[derive(Clone, PartialEq, Serialize, Deserialize)]
pub struct PortableMigrationBundle {
    /// Schema format version (currently `1`).
    pub schema_version: u32,
    /// Portable bookmark entries included in the bundle.
    pub bookmarks: Vec<PortableBookmark>,
    /// Portable browsing history entries included in the bundle.
    pub history: Vec<PortableHistoryEntry>,
    /// Portable browser configuration snapshot.
    pub settings: PortableSettings,
}

impl fmt::Debug for PortableMigrationBundle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PortableMigrationBundle")
            .field("schema_version", &self.schema_version)
            .field("bookmarks_count", &self.bookmarks.len())
            .field("history_count", &self.history.len())
            .finish_non_exhaustive()
    }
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
    /// Serializes `bundle` into a portable string representation.
    fn export_bundle(&self, bundle: &PortableMigrationBundle) -> Result<String, MigrationError>;
    /// Parses and validates an encoded portable migration bundle.
    fn import_bundle(&self, encoded: &str) -> Result<PortableMigrationBundle, MigrationError>;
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
        Ok(serde_json::to_string_pretty(bundle)?)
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
        assert!(matches!(
            migrator.import_bundle(&oversized),
            Err(MigrationError::PayloadTooLarge {
                actual_bytes,
                max_bytes,
            }) if actual_bytes == MAX_PORTABLE_BUNDLE_BYTES + 1
                && max_bytes == MAX_PORTABLE_BUNDLE_BYTES
        ));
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
            assert!(matches!(
                migrator.import_bundle(&encoded),
                Err(MigrationError::UnsupportedVersion(version)) if version == bad_version
            ));
        }

        let err = migrator
            .import_bundle("{not valid json")
            .expect_err("malformed JSON must fail");
        assert!(matches!(err, MigrationError::Serialization(_)));
    }

    #[test]
    fn serialization_error_preserves_serde_json_error_source() {
        use std::error::Error;

        let migrator = JsonPortableMigrator;
        let err = migrator
            .import_bundle("{invalid json")
            .expect_err("invalid JSON should return MigrationError::Serialization");

        assert!(matches!(err, MigrationError::Serialization(_)));
        let source = err
            .source()
            .expect("MigrationError::Serialization must expose underlying error source");
        assert!(source.downcast_ref::<serde_json::Error>().is_some());
    }

    #[test]
    fn portable_types_redact_sensitive_fields_in_debug_output() {
        let bookmark = PortableBookmark {
            title: "Secret Banking Portal".to_owned(),
            url: "https://bank.example.org/account?token=secret123".to_owned(),
            folder: Some("Private Finance".to_owned()),
        };
        let bookmark_debug = format!("{bookmark:?}");
        assert!(bookmark_debug.contains("PortableBookmark"));
        assert!(!bookmark_debug.contains("Secret Banking Portal"));
        assert!(!bookmark_debug.contains("bank.example.org"));
        assert!(!bookmark_debug.contains("secret123"));
        assert!(!bookmark_debug.contains("Private Finance"));

        let history = PortableHistoryEntry {
            url: "https://medical.example.org/records/42".to_owned(),
            title: "Confidential Lab Results".to_owned(),
            visit_count: 7,
        };
        let history_debug = format!("{history:?}");
        assert!(history_debug.contains("PortableHistoryEntry"));
        assert!(history_debug.contains("7"));
        assert!(!history_debug.contains("medical.example.org"));
        assert!(!history_debug.contains("Confidential Lab Results"));

        let mut bundle = PortableMigrationBundle::default();
        bundle.settings.config.default_homepage = "https://private-home.example.org".to_owned();
        bundle.bookmarks.push(bookmark);
        bundle.history.push(history);
        let bundle_debug = format!("{bundle:?}");
        assert!(bundle_debug.contains("PortableMigrationBundle"));
        assert!(bundle_debug.contains("bookmarks_count: 1"));
        assert!(bundle_debug.contains("history_count: 1"));
        assert!(!bundle_debug.contains("bank.example.org"));
        assert!(!bundle_debug.contains("medical.example.org"));
        assert!(!bundle_debug.contains("private-home.example.org"));
    }
}
