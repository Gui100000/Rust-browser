use serde::{Deserialize, Serialize};

use crate::portable::{MigrationError, PortableMigrationBundle};

/// Supported desktop browsers for local profile scraping (Linux, Windows, macOS).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DesktopBrowserKind {
    Chrome,
    Chromium,
    Firefox,
    Edge,
    Brave,
    Safari,
    Arc,
}

/// Discovered desktop browser profile directory descriptor.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DesktopProfileLocation {
    pub browser: DesktopBrowserKind,
    pub profile_name: String,
    pub profile_path: String,
}

/// Desktop-only trait for discovering and scraping local browser profiles.
///
/// Only compiled when `feature = "desktop-profiles"` is enabled.
pub trait DesktopProfileScraper: Send + Sync {
    fn discover_profiles(&self) -> Vec<DesktopProfileLocation>;
    fn scrape_profile(
        &self,
        location: &DesktopProfileLocation,
    ) -> Result<PortableMigrationBundle, MigrationError>;
}

/// Phase 1 stub implementation of [`DesktopProfileScraper`] for verifying feature-gated boundaries.
#[derive(Debug, Default, Clone, Copy)]
pub struct StubDesktopProfileScraper;

impl DesktopProfileScraper for StubDesktopProfileScraper {
    fn discover_profiles(&self) -> Vec<DesktopProfileLocation> {
        vec![DesktopProfileLocation {
            browser: DesktopBrowserKind::Firefox,
            profile_name: "default-release".to_owned(),
            profile_path: "~/.mozilla/firefox/default-release".to_owned(),
        }]
    }

    fn scrape_profile(
        &self,
        location: &DesktopProfileLocation,
    ) -> Result<PortableMigrationBundle, MigrationError> {
        if location.profile_path.trim().is_empty() {
            return Err(MigrationError::ProfileNotFound(
                location.profile_name.clone(),
            ));
        }
        Ok(PortableMigrationBundle::default())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::DESKTOP_PROFILES_ENABLED;

    #[test]
    fn desktop_profile_scraper_compiles_and_runs_when_feature_enabled() {
        const { assert!(DESKTOP_PROFILES_ENABLED) };
        let scraper = StubDesktopProfileScraper;
        let profiles = scraper.discover_profiles();
        assert_eq!(profiles.len(), 1);
        let bundle = scraper
            .scrape_profile(&profiles[0])
            .expect("stub scrape should return empty portable bundle");
        assert_eq!(bundle.schema_version, 1);
    }
}
