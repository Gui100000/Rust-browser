use browser_core::BrowserConfig;
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Errors returned during portable or desktop browser migration.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum MigrationError {
    #[error("serialization error: {0}")]
    Serialization(String),

    #[error("unsupported bundle version: {0}")]
    UnsupportedVersion(u32),

    #[error("desktop profile not found: {0}")]
    ProfileNotFound(String),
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
        let bundle: PortableMigrationBundle = serde_json::from_str(encoded)
            .map_err(|err| MigrationError::Serialization(err.to_string()))?;
        if bundle.schema_version != 1 {
            return Err(MigrationError::UnsupportedVersion(bundle.schema_version));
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
}
