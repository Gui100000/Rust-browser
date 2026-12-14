use std::path::PathBuf;

use crate::portable::{MigrationError, PortableMigrationBundle};
use crate::sqlite_reader::MAX_SQLITE_DB_BYTES;

use super::authorization::{
    DesktopBrowserKind, DesktopProfileLocation, ProfileScrapeAuthorization, SensitiveProfileBuffer,
    validate_scrape_authorization,
};
use super::path_policy::{
    allowed_profile_roots, resolve_with_existing_ancestor, validate_profile_path,
};

/// Reads a bounded, read-only snapshot of a SQLite database file (for example,
/// `"History"`, `"places.sqlite"`, or `"History.db"`) from a validated desktop
/// browser profile directory into a zeroizing [`SensitiveProfileBuffer`].
///
/// Enforces:
/// - Explicit, active, browser-matching [`ProfileScrapeAuthorization`]
/// - Strict profile directory containment via [`validate_profile_path`]
/// - Single-component `file_name` without path separators, NUL bytes, or traversal
/// - Symlink containment within the validated profile directory
/// - Maximum file size cap of [`MAX_SQLITE_DB_BYTES`]
pub fn read_profile_sqlite_snapshot(
    location: &DesktopProfileLocation,
    file_name: &str,
    authorization: Option<&ProfileScrapeAuthorization>,
) -> Result<SensitiveProfileBuffer, MigrationError> {
    use std::io::Read as _;

    validate_scrape_authorization(location, authorization)?;

    if file_name.is_empty()
        || file_name == "."
        || file_name == ".."
        || file_name.contains(['/', '\\', '\0'])
    {
        return Err(MigrationError::InvalidProfilePath(
            "SQLite snapshot file_name must be a single safe filename".to_owned(),
        ));
    }

    let profile_dir = validate_profile_path(location.browser, &location.profile_path)?;
    let candidate = profile_dir.join(file_name);
    let resolved_file = resolve_with_existing_ancestor(&candidate)?;
    if !resolved_file.starts_with(&profile_dir) {
        return Err(MigrationError::InvalidProfilePath(
            "SQLite snapshot file escapes validated profile directory via symlink".to_owned(),
        ));
    }

    let file = std::fs::File::open(&resolved_file).map_err(|err| {
        if err.kind() == std::io::ErrorKind::NotFound {
            MigrationError::ProfileNotFound(format!(
                "SQLite file '{file_name}' not found in profile directory"
            ))
        } else {
            MigrationError::Validation(format!(
                "failed to open SQLite snapshot '{file_name}': {err}"
            ))
        }
    })?;

    if let Ok(meta) = file.metadata() {
        let len = usize::try_from(meta.len()).unwrap_or(usize::MAX);
        if len > MAX_SQLITE_DB_BYTES {
            return Err(MigrationError::PayloadTooLarge {
                actual_bytes: len,
                max_bytes: MAX_SQLITE_DB_BYTES,
            });
        }
    }

    let limit = u64::try_from(MAX_SQLITE_DB_BYTES + 1).unwrap_or(u64::MAX);
    let mut buf = Vec::new();
    file.take(limit).read_to_end(&mut buf).map_err(|err| {
        MigrationError::Validation(format!(
            "failed to read SQLite snapshot '{file_name}': {err}"
        ))
    })?;

    if buf.len() > MAX_SQLITE_DB_BYTES {
        return Err(MigrationError::PayloadTooLarge {
            actual_bytes: buf.len(),
            max_bytes: MAX_SQLITE_DB_BYTES,
        });
    }

    Ok(SensitiveProfileBuffer::new(buf))
}

/// Desktop-only trait for discovering and scraping local browser profiles.
///
/// Only compiled when `feature = "desktop-profiles"` is enabled.
pub trait DesktopProfileScraper: Send + Sync {
    /// Discovers candidate local desktop browser profiles on the host machine.
    fn discover_profiles(&self) -> Vec<DesktopProfileLocation>;
    /// Scrapes a validated desktop profile into a [`PortableMigrationBundle`] after
    /// verifying explicit user `authorization`.
    fn scrape_profile(
        &self,
        location: &DesktopProfileLocation,
        authorization: Option<&ProfileScrapeAuthorization>,
    ) -> Result<PortableMigrationBundle, MigrationError>;
}

/// Phase 1 stub implementation of [`DesktopProfileScraper`] for verifying feature-gated boundaries.
#[derive(Debug, Default, Clone, Copy)]
pub struct StubDesktopProfileScraper;

pub(super) fn discover_stub_profiles_from_roots(
    roots: Vec<PathBuf>,
) -> Vec<DesktopProfileLocation> {
    let Some(firefox_root) = roots.into_iter().next() else {
        return Vec::new();
    };
    let Some(profile_path) = firefox_root
        .join("default-release")
        .to_str()
        .map(str::to_owned)
    else {
        return Vec::new();
    };

    vec![DesktopProfileLocation {
        browser: DesktopBrowserKind::Firefox,
        profile_name: "default-release".to_owned(),
        profile_path,
    }]
}

impl DesktopProfileScraper for StubDesktopProfileScraper {
    fn discover_profiles(&self) -> Vec<DesktopProfileLocation> {
        discover_stub_profiles_from_roots(allowed_profile_roots(DesktopBrowserKind::Firefox))
    }

    fn scrape_profile(
        &self,
        location: &DesktopProfileLocation,
        authorization: Option<&ProfileScrapeAuthorization>,
    ) -> Result<PortableMigrationBundle, MigrationError> {
        validate_scrape_authorization(location, authorization)?;
        let _validated_path = validate_profile_path(location.browser, &location.profile_path)?;

        // Allocate a zeroized scratch buffer to establish the memory-wiping
        // boundary for future profile and OS keyring scraping implementations.
        let _scratch = SensitiveProfileBuffer::new(Vec::new());

        Ok(PortableMigrationBundle::default())
    }
}
