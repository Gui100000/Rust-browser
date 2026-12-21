use std::path::{Path, PathBuf};

use browser_core::config::validate_safe_url;
use browser_core::redact_url_query_secrets;

use crate::bookmark_budget::ExtractedBookmarkBudget;
use crate::portable::{MigrationError, PortableBookmark, PortableMigrationBundle};
use crate::sqlite_reader::{MAX_SQLITE_DB_BYTES, SqliteReader};

use super::authorization::{
    DesktopBrowserKind, DesktopProfileLocation, ProfileScrapeAuthorization, SensitiveProfileBuffer,
    validate_scrape_authorization,
};
use super::path_policy::{
    ProfileEnv, allowed_profile_roots, anchored_profile_roots_in_env,
    resolve_with_existing_ancestor, validate_profile_path, validate_profile_path_in_env,
};

const MAX_BOOKMARK_TREE_DEPTH: usize = 64;

const ALL_DESKTOP_BROWSERS: [DesktopBrowserKind; 7] = [
    DesktopBrowserKind::Chrome,
    DesktopBrowserKind::Chromium,
    DesktopBrowserKind::Edge,
    DesktopBrowserKind::Brave,
    DesktopBrowserKind::Arc,
    DesktopBrowserKind::Firefox,
    DesktopBrowserKind::Safari,
];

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
    validate_scrape_authorization(location, authorization)?;
    let profile_dir = validate_profile_path(location.browser, &location.profile_path)?;
    read_confined_profile_file(&profile_dir, file_name)
}

fn read_confined_profile_file(
    profile_dir: &Path,
    file_name: &str,
) -> Result<SensitiveProfileBuffer, MigrationError> {
    use std::io::Read as _;

    if file_name.is_empty()
        || file_name == "."
        || file_name == ".."
        || file_name.contains(['/', '\\', '\0'])
        || file_name.chars().any(char::is_control)
    {
        return Err(MigrationError::InvalidProfilePath(
            "SQLite snapshot file_name must be a single safe filename".to_owned(),
        ));
    }

    let candidate = profile_dir.join(file_name);
    let resolved_file = resolve_with_existing_ancestor(&candidate)?;
    if !resolved_file.starts_with(profile_dir) {
        return Err(MigrationError::InvalidProfilePath(
            "SQLite snapshot file escapes validated profile directory via symlink".to_owned(),
        ));
    }

    let pre_open_meta = std::fs::symlink_metadata(&resolved_file).map_err(|err| {
        if err.kind() == std::io::ErrorKind::NotFound {
            MigrationError::ProfileNotFound(format!(
                "SQLite file '{file_name}' not found in profile directory"
            ))
        } else {
            MigrationError::Validation(format!(
                "failed to inspect SQLite snapshot '{file_name}': {err}"
            ))
        }
    })?;
    if !pre_open_meta.file_type().is_file() {
        return Err(MigrationError::InvalidProfilePath(format!(
            "SQLite snapshot '{file_name}' must be a regular file"
        )));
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

    let post_open_meta = file.metadata().map_err(|err| {
        MigrationError::Validation(format!(
            "failed to inspect opened SQLite snapshot '{file_name}': {err}"
        ))
    })?;
    if !post_open_meta.file_type().is_file() {
        return Err(MigrationError::InvalidProfilePath(format!(
            "SQLite snapshot '{file_name}' must be a regular file"
        )));
    }
    let len = usize::try_from(post_open_meta.len()).unwrap_or(usize::MAX);
    if len > MAX_SQLITE_DB_BYTES {
        return Err(MigrationError::PayloadTooLarge {
            actual_bytes: len,
            max_bytes: MAX_SQLITE_DB_BYTES,
        });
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

fn read_optional_wal_companion(
    profile_dir: &Path,
    db_file_name: &str,
) -> Result<Option<SensitiveProfileBuffer>, MigrationError> {
    let wal_name = format!("{db_file_name}-wal");
    match read_confined_profile_file(profile_dir, &wal_name) {
        Ok(buf) => Ok(Some(buf)),
        Err(MigrationError::ProfileNotFound(_)) => Ok(None),
        Err(err) => Err(err),
    }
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

/// Real local desktop browser profile scraper enforcing `allowed_profile_roots`,
/// symlink confinement, explicit [`ProfileScrapeAuthorization`], zeroizing
/// [`SensitiveProfileBuffer`] snapshots, and `-wal`-aware Pure-Rust SQLite extraction.
#[derive(Debug, Clone)]
pub struct LocalDesktopProfileScraper {
    env: ProfileEnv,
}

impl Default for LocalDesktopProfileScraper {
    fn default() -> Self {
        Self::new()
    }
}

impl LocalDesktopProfileScraper {
    /// Creates a [`LocalDesktopProfileScraper`] anchored to the current OS environment.
    #[must_use]
    pub fn new() -> Self {
        Self {
            env: ProfileEnv::from_env(),
        }
    }

    #[cfg(test)]
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub(super) fn with_env(env: ProfileEnv) -> Self {
        Self { env }
    }

    fn is_browser_profile_dir(browser: DesktopBrowserKind, dir: &Path) -> bool {
        match browser {
            DesktopBrowserKind::Firefox => dir.join("places.sqlite").is_file(),
            DesktopBrowserKind::Safari => {
                dir.join("History.db").is_file() || dir.join("Bookmarks.plist").is_file()
            }
            DesktopBrowserKind::Chrome
            | DesktopBrowserKind::Chromium
            | DesktopBrowserKind::Edge
            | DesktopBrowserKind::Brave
            | DesktopBrowserKind::Arc => {
                dir.join("History").is_file() || dir.join("Bookmarks").is_file()
            }
        }
    }

    pub(super) fn parse_chromium_bookmarks_json(
        raw: &[u8],
    ) -> Result<Vec<PortableBookmark>, MigrationError> {
        let value: serde_json::Value = serde_json::from_slice(raw).map_err(|err| {
            MigrationError::Validation(format!("failed to parse Chromium Bookmarks JSON: {err}"))
        })?;
        let mut bookmarks = Vec::new();
        let mut budget = ExtractedBookmarkBudget::new();
        if let Some(roots) = value.get("roots").and_then(serde_json::Value::as_object) {
            for (root_name, node) in roots {
                collect_chromium_bookmark_nodes(
                    node,
                    Some(root_name),
                    0,
                    &mut budget,
                    &mut bookmarks,
                )?;
            }
        }
        Ok(bookmarks)
    }
}

fn collect_chromium_bookmark_nodes(
    node: &serde_json::Value,
    folder: Option<&str>,
    depth: usize,
    budget: &mut ExtractedBookmarkBudget,
    out: &mut Vec<PortableBookmark>,
) -> Result<(), MigrationError> {
    if depth > MAX_BOOKMARK_TREE_DEPTH {
        return Err(MigrationError::Validation(format!(
            "Chromium Bookmarks tree exceeds maximum nesting depth of {MAX_BOOKMARK_TREE_DEPTH}"
        )));
    }
    let Some(obj) = node.as_object() else {
        return Ok(());
    };
    let node_type = obj.get("type").and_then(serde_json::Value::as_str);
    let name = obj
        .get("name")
        .and_then(serde_json::Value::as_str)
        .unwrap_or_default();

    match node_type {
        Some("url") => {
            if let Some(url) = obj.get("url").and_then(serde_json::Value::as_str) {
                validate_safe_url(url).map_err(|err| {
                    MigrationError::Validation(format!("disallowed Chromium bookmark URL: {err}"))
                })?;
                let safe_url = redact_url_query_secrets(url);
                let title_str = if name.is_empty() {
                    safe_url.as_str()
                } else {
                    name
                };
                budget.reserve(
                    "Chromium Bookmarks",
                    title_str.len(),
                    safe_url.len(),
                    folder.map_or(0, str::len),
                )?;
                out.push(PortableBookmark {
                    title: title_str.to_owned(),
                    url: safe_url,
                    folder: folder.map(str::to_owned),
                });
            }
        }
        Some("folder") | None => {
            let next_folder = if name.is_empty() { folder } else { Some(name) };
            if let Some(folder_name) = next_folder {
                budget.check_folder_len("Chromium Bookmarks", folder_name.len())?;
            }
            if let Some(children) = obj.get("children").and_then(serde_json::Value::as_array) {
                for child in children {
                    collect_chromium_bookmark_nodes(child, next_folder, depth + 1, budget, out)?;
                }
            }
        }
        Some(_) => {}
    }

    Ok(())
}

impl DesktopProfileScraper for LocalDesktopProfileScraper {
    fn discover_profiles(&self) -> Vec<DesktopProfileLocation> {
        let mut discovered = Vec::new();

        for browser in ALL_DESKTOP_BROWSERS {
            for anchored in anchored_profile_roots_in_env(browser, &self.env) {
                let root = &anchored.root;
                if !root.is_dir() {
                    continue;
                }

                // Safari stores History.db directly under the root directory.
                if browser == DesktopBrowserKind::Safari
                    && Self::is_browser_profile_dir(browser, root)
                    && let Some(path_str) = root.to_str()
                    && validate_profile_path_in_env(browser, path_str, &self.env).is_ok()
                {
                    discovered.push(DesktopProfileLocation {
                        browser,
                        profile_name: "Safari".to_owned(),
                        profile_path: path_str.to_owned(),
                    });
                    continue;
                }

                let Ok(entries) = std::fs::read_dir(root) else {
                    continue;
                };
                for entry in entries.flatten() {
                    let candidate = entry.path();
                    if !candidate.is_dir() || !Self::is_browser_profile_dir(browser, &candidate) {
                        continue;
                    }
                    let Some(path_str) = candidate.to_str() else {
                        continue;
                    };
                    if validate_profile_path_in_env(browser, path_str, &self.env).is_err() {
                        continue;
                    }
                    let profile_name = entry.file_name().to_string_lossy().into_owned();
                    discovered.push(DesktopProfileLocation {
                        browser,
                        profile_name,
                        profile_path: path_str.to_owned(),
                    });
                }
            }
        }

        discovered.sort_by(|a, b| a.profile_path.cmp(&b.profile_path));
        discovered
    }

    fn scrape_profile(
        &self,
        location: &DesktopProfileLocation,
        authorization: Option<&ProfileScrapeAuthorization>,
    ) -> Result<PortableMigrationBundle, MigrationError> {
        validate_scrape_authorization(location, authorization)?;
        let profile_dir =
            validate_profile_path_in_env(location.browser, &location.profile_path, &self.env)?;

        // Establish zeroized scratch boundary when OS keyring decryption is explicitly authorized.
        if authorization.is_some_and(ProfileScrapeAuthorization::allows_keyring_access) {
            let _keyring_scratch = SensitiveProfileBuffer::new(Vec::new());
        }

        let mut bundle = PortableMigrationBundle::default();

        match location.browser {
            DesktopBrowserKind::Firefox => {
                let db_buf = read_confined_profile_file(&profile_dir, "places.sqlite")?;
                let wal_buf = read_optional_wal_companion(&profile_dir, "places.sqlite")?;
                let reader = SqliteReader::open_bytes_with_wal(
                    db_buf.as_bytes(),
                    wal_buf.as_ref().map(SensitiveProfileBuffer::as_bytes),
                )?;
                bundle.history = reader.extract_gecko_history()?;
                match reader.extract_gecko_bookmarks() {
                    Ok(bookmarks) => bundle.bookmarks = bookmarks,
                    Err(MigrationError::Validation(msg))
                        if msg.contains("table 'moz_bookmarks' not found") => {}
                    Err(err) => return Err(err),
                }
            }
            DesktopBrowserKind::Safari => {
                let db_buf = read_confined_profile_file(&profile_dir, "History.db")?;
                let wal_buf = read_optional_wal_companion(&profile_dir, "History.db")?;
                let reader = SqliteReader::open_bytes_with_wal(
                    db_buf.as_bytes(),
                    wal_buf.as_ref().map(SensitiveProfileBuffer::as_bytes),
                )?;
                bundle.history = reader.extract_webkit_history()?;
            }
            DesktopBrowserKind::Chrome
            | DesktopBrowserKind::Chromium
            | DesktopBrowserKind::Edge
            | DesktopBrowserKind::Brave
            | DesktopBrowserKind::Arc => {
                let mut extracted_any = false;
                match read_confined_profile_file(&profile_dir, "History") {
                    Ok(db_buf) => {
                        let wal_buf = read_optional_wal_companion(&profile_dir, "History")?;
                        let reader = SqliteReader::open_bytes_with_wal(
                            db_buf.as_bytes(),
                            wal_buf.as_ref().map(SensitiveProfileBuffer::as_bytes),
                        )?;
                        bundle.history = reader.extract_chromium_history()?;
                        extracted_any = true;
                    }
                    Err(MigrationError::ProfileNotFound(_)) => {}
                    Err(err) => return Err(err),
                }

                match read_confined_profile_file(&profile_dir, "Bookmarks") {
                    Ok(bm_buf) => {
                        bundle.bookmarks = Self::parse_chromium_bookmarks_json(bm_buf.as_bytes())?;
                        extracted_any = true;
                    }
                    Err(MigrationError::ProfileNotFound(_)) => {}
                    Err(err) => return Err(err),
                }

                if !extracted_any {
                    return Err(MigrationError::ProfileNotFound(
                        "neither 'History' nor 'Bookmarks' found in Chromium profile directory"
                            .to_owned(),
                    ));
                }
            }
        }

        bundle
            .settings
            .config
            .validate()
            .map_err(|err| MigrationError::Validation(err.to_string()))?;
        Ok(bundle)
    }
}

/// Phase 1 stub implementation of [`DesktopProfileScraper`] retained for compatibility with
/// feature-gate boundary tests. Prefer [`LocalDesktopProfileScraper`] for real profile migration.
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

        let _scratch = SensitiveProfileBuffer::new(Vec::new());

        Ok(PortableMigrationBundle::default())
    }
}
