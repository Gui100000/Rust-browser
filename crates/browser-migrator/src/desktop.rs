use std::fmt;
use std::path::{Component, Path, PathBuf};

use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::portable::{MigrationError, PortableMigrationBundle};

/// Supported desktop browsers for local profile scraping (Linux, Windows, macOS).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DesktopBrowserKind {
    /// Google Chrome desktop browser.
    Chrome,
    /// Open-source Chromium desktop browser.
    Chromium,
    /// Mozilla Firefox desktop browser.
    Firefox,
    /// Microsoft Edge desktop browser.
    Edge,
    /// Brave desktop browser.
    Brave,
    /// Apple Safari desktop browser.
    Safari,
    /// The Browser Company's Arc desktop browser.
    Arc,
}

/// Discovered desktop browser profile directory descriptor.
///
/// Implements a redacted [`fmt::Debug`] representation so local filesystem
/// profile paths and profile names are not leaked into debug logs.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DesktopProfileLocation {
    /// Browser vendor/family that owns this profile.
    pub browser: DesktopBrowserKind,
    /// Local display or directory name of the browser profile.
    pub profile_name: String,
    /// Local filesystem path to the profile directory.
    pub profile_path: String,
}

impl fmt::Debug for DesktopProfileLocation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DesktopProfileLocation")
            .field("browser", &self.browser)
            .field("profile_name", &"[REDACTED]")
            .field("profile_path", &"[REDACTED]")
            .finish()
    }
}

/// Non-forgeable user consent token authorizing local desktop profile (and
/// optionally OS keyring) scraping for a specific [`DesktopBrowserKind`].
///
/// This type intentionally does not implement [`Default`] or
/// `serde::Deserialize` and keeps all fields private so untrusted JSON or
/// configuration payloads cannot forge user consent.
#[derive(Debug, PartialEq, Eq)]
pub struct ProfileScrapeAuthorization {
    browser: DesktopBrowserKind,
    allow_keyring_access: bool,
    revoked: bool,
    consent_reason: String,
}

impl ProfileScrapeAuthorization {
    /// Creates a new authorization token representing explicit user consent.
    ///
    /// Returns [`MigrationError::Unauthorized`] if `consent_reason` is empty or
    /// whitespace-only.
    pub fn grant_explicit_user_consent(
        browser: DesktopBrowserKind,
        allow_keyring_access: bool,
        consent_reason: impl Into<String>,
    ) -> Result<Self, MigrationError> {
        let reason = consent_reason.into();
        if reason.trim().is_empty() {
            return Err(MigrationError::Unauthorized(
                "explicit user consent reason must not be empty".to_owned(),
            ));
        }

        Ok(Self {
            browser,
            allow_keyring_access,
            revoked: false,
            consent_reason: reason,
        })
    }

    /// Returns the browser kind this authorization applies to.
    pub fn browser(&self) -> DesktopBrowserKind {
        self.browser
    }

    /// Returns whether the user explicitly authorized OS keyring access.
    pub fn allows_keyring_access(&self) -> bool {
        self.allow_keyring_access
    }

    /// Returns whether this authorization token is currently active (not revoked).
    pub fn is_active(&self) -> bool {
        !self.revoked
    }

    /// Revokes this authorization token so subsequent scrape attempts fail.
    pub fn revoke(&mut self) {
        self.revoked = true;
    }

    /// Validates that this token is active and matches the requested browser.
    pub fn validate_for(&self, browser: DesktopBrowserKind) -> Result<(), MigrationError> {
        if self.revoked {
            return Err(MigrationError::Unauthorized(
                "profile scrape authorization has been revoked".to_owned(),
            ));
        }
        if self.browser != browser {
            return Err(MigrationError::Unauthorized(format!(
                "authorization granted for {:?} cannot be used to scrape {:?}",
                self.browser, browser
            )));
        }
        Ok(())
    }
}

/// Sensitive desktop profile or OS keyring buffer automatically wiped from
/// memory on drop via [`ZeroizeOnDrop`].
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct SensitiveProfileBuffer {
    bytes: Vec<u8>,
}

impl SensitiveProfileBuffer {
    /// Wraps sensitive bytes in a buffer that is zeroized when dropped.
    pub fn new(bytes: Vec<u8>) -> Self {
        Self { bytes }
    }

    /// Returns a read-only view of the buffered bytes.
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Returns the number of buffered bytes.
    pub fn len(&self) -> usize {
        self.bytes.len()
    }

    /// Returns `true` if the buffer contains no bytes.
    pub fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }

    /// Immediately wipes and clears the buffered bytes.
    pub fn clear(&mut self) {
        self.bytes.zeroize();
    }
}

impl fmt::Debug for SensitiveProfileBuffer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SensitiveProfileBuffer")
            .field("len", &self.bytes.len())
            .finish_non_exhaustive()
    }
}

/// Validates that a desktop profile scrape request carries an active,
/// browser-matching [`ProfileScrapeAuthorization`] token.
pub fn validate_scrape_authorization(
    location: &DesktopProfileLocation,
    authorization: Option<&ProfileScrapeAuthorization>,
) -> Result<(), MigrationError> {
    let token = authorization.ok_or_else(|| {
        MigrationError::Unauthorized(
            "explicit user authorization is required to scrape desktop profiles".to_owned(),
        )
    })?;
    token.validate_for(location.browser)
}

/// Returns the known desktop profile root directories for `browser` relative to
/// the user's home directory.
fn relative_profile_roots(browser: DesktopBrowserKind) -> &'static [&'static str] {
    match browser {
        DesktopBrowserKind::Firefox => &[
            ".mozilla/firefox",
            "snap/firefox/common/.mozilla/firefox",
            ".var/app/org.mozilla.firefox/.mozilla/firefox",
            "Library/Application Support/Firefox/Profiles",
            "AppData/Roaming/Mozilla/Firefox/Profiles",
        ],
        DesktopBrowserKind::Chrome => &[
            ".config/google-chrome",
            "Library/Application Support/Google/Chrome",
            "AppData/Local/Google/Chrome/User Data",
        ],
        DesktopBrowserKind::Chromium => &[
            ".config/chromium",
            "Library/Application Support/Chromium",
            "AppData/Local/Chromium/User Data",
        ],
        DesktopBrowserKind::Edge => &[
            ".config/microsoft-edge",
            "Library/Application Support/Microsoft Edge",
            "AppData/Local/Microsoft/Edge/User Data",
        ],
        DesktopBrowserKind::Brave => &[
            ".config/BraveSoftware/Brave-Browser",
            "Library/Application Support/BraveSoftware/Brave-Browser",
            "AppData/Local/BraveSoftware/Brave-Browser/User Data",
        ],
        DesktopBrowserKind::Safari => &[
            "Library/Safari",
            "Library/Containers/com.apple.Safari/Data/Library/Safari",
        ],
        DesktopBrowserKind::Arc => &[
            "Library/Application Support/Arc/User Data",
            "AppData/Local/Packages/TheBrowserCompany.Arc_ttt1ap7akyb4t/LocalCache/Local/Arc/User Data",
        ],
    }
}

fn resolve_home_dir() -> Result<PathBuf, MigrationError> {
    if let Some(home) = std::env::var_os("HOME").filter(|v| !v.is_empty()) {
        return Ok(PathBuf::from(home));
    }
    if let Some(userprofile) = std::env::var_os("USERPROFILE").filter(|v| !v.is_empty()) {
        return Ok(PathBuf::from(userprofile));
    }
    Err(MigrationError::InvalidProfilePath(
        "unable to resolve user home directory for profile root validation".to_owned(),
    ))
}

/// Returns the allowed desktop profile root directories for `browser` under the
/// current user's home directory.
pub fn allowed_profile_roots(browser: DesktopBrowserKind) -> Vec<PathBuf> {
    let Ok(home) = resolve_home_dir() else {
        return Vec::new();
    };
    allowed_profile_roots_in_home(browser, &home)
}

fn allowed_profile_roots_in_home(browser: DesktopBrowserKind, home: &Path) -> Vec<PathBuf> {
    let normalized_home = normalize_lexical_path(home);
    relative_profile_roots(browser)
        .iter()
        .map(|rel| normalize_lexical_path(&normalized_home.join(rel)))
        .collect()
}

fn normalize_lexical_path(path: &Path) -> PathBuf {
    let mut normalized = PathBuf::new();
    for component in path.components() {
        if !matches!(component, Component::CurDir) {
            normalized.push(component.as_os_str());
        }
    }
    normalized
}

/// Resolves symlinks for the deepest existing ancestor of `path` and reattaches
/// any non-existent trailing components. Rejects broken symlinks.
fn resolve_with_existing_ancestor(path: &Path) -> Result<PathBuf, MigrationError> {
    let mut current = path;
    let mut tail: Vec<&std::ffi::OsStr> = Vec::new();

    loop {
        match std::fs::symlink_metadata(current) {
            Ok(meta) => {
                let canonical = std::fs::canonicalize(current).map_err(|err| {
                    if meta.file_type().is_symlink() {
                        MigrationError::InvalidProfilePath(format!(
                            "broken or unresolvable symlink in profile path '{}': {err}",
                            current.display()
                        ))
                    } else {
                        MigrationError::InvalidProfilePath(format!(
                            "failed to canonicalize profile path '{}': {err}",
                            current.display()
                        ))
                    }
                })?;

                let mut resolved = canonical;
                for segment in tail.into_iter().rev() {
                    resolved.push(segment);
                }
                return Ok(resolved);
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                let Some(name) = current.file_name() else {
                    return Ok(normalize_lexical_path(path));
                };
                tail.push(name);
                let Some(parent) = current.parent() else {
                    return Ok(normalize_lexical_path(path));
                };
                current = parent;
            }
            Err(err) => {
                return Err(MigrationError::InvalidProfilePath(format!(
                    "failed to inspect profile path '{}': {err}",
                    current.display()
                )));
            }
        }
    }
}

/// Validates and normalizes a desktop browser profile path, enforcing:
/// - Non-empty, non-whitespace input without NUL bytes
/// - No parent directory (`..`) traversal components
/// - Safe tilde (`~/`) expansion anchored to the current user's home directory
/// - Strict containment within a known profile root for `browser`
/// - No symlink escape outside the allowed browser profile root (or home directory)
pub fn validate_profile_path(
    browser: DesktopBrowserKind,
    profile_path: &str,
) -> Result<PathBuf, MigrationError> {
    let home = resolve_home_dir()?;
    validate_profile_path_in_home(browser, profile_path, &home)
}

fn validate_profile_path_in_home(
    browser: DesktopBrowserKind,
    profile_path: &str,
    home: &Path,
) -> Result<PathBuf, MigrationError> {
    if profile_path.trim().is_empty() {
        return Err(MigrationError::InvalidProfilePath(
            "profile path must not be empty".to_owned(),
        ));
    }

    if profile_path.contains('\0') {
        return Err(MigrationError::InvalidProfilePath(
            "profile path must not contain NUL bytes".to_owned(),
        ));
    }

    if profile_path.split(['/', '\\']).any(|seg| seg == "..") {
        return Err(MigrationError::InvalidProfilePath(format!(
            "profile path '{profile_path}' must not contain parent directory traversal ('..')"
        )));
    }

    let expanded = if let Some(rest) = profile_path
        .strip_prefix("~/")
        .or_else(|| profile_path.strip_prefix("~\\"))
    {
        if rest.is_empty()
            || rest.starts_with('/')
            || rest.starts_with('\\')
            || Path::new(rest).is_absolute()
        {
            return Err(MigrationError::InvalidProfilePath(format!(
                "invalid tilde-expanded profile path '{profile_path}'"
            )));
        }
        home.join(rest)
    } else if profile_path.starts_with('~') {
        return Err(MigrationError::InvalidProfilePath(format!(
            "unsupported tilde prefix in profile path '{profile_path}'"
        )));
    } else {
        let candidate = PathBuf::from(profile_path);
        if !candidate.is_absolute() {
            return Err(MigrationError::InvalidProfilePath(format!(
                "profile path '{profile_path}' must be absolute or start with '~/'"
            )));
        }
        candidate
    };

    if expanded
        .components()
        .any(|component| matches!(component, Component::ParentDir))
    {
        return Err(MigrationError::InvalidProfilePath(format!(
            "profile path '{profile_path}' must not contain parent directory traversal ('..')"
        )));
    }

    let lexical_path = normalize_lexical_path(&expanded);
    let allowed_roots = allowed_profile_roots_in_home(browser, home);
    let matched_root = allowed_roots
        .iter()
        .find(|root| lexical_path.starts_with(root))
        .ok_or_else(|| {
            MigrationError::InvalidProfilePath(format!(
                "profile path '{profile_path}' is outside allowed {:?} profile roots",
                browser
            ))
        })?;

    let resolved_home = resolve_with_existing_ancestor(home)?;
    let resolved_root = resolve_with_existing_ancestor(matched_root)?;
    if !resolved_root.starts_with(&resolved_home) {
        return Err(MigrationError::InvalidProfilePath(format!(
            "allowed {:?} profile root escapes home directory via symlink",
            browser
        )));
    }

    let resolved_target = resolve_with_existing_ancestor(&lexical_path)?;
    if !resolved_target.starts_with(&resolved_root) {
        return Err(MigrationError::InvalidProfilePath(format!(
            "profile path '{profile_path}' escapes allowed {:?} profile root via symlink",
            browser
        )));
    }

    Ok(resolved_target)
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::DESKTOP_PROFILES_ENABLED;

    fn firefox_auth() -> ProfileScrapeAuthorization {
        ProfileScrapeAuthorization::grant_explicit_user_consent(
            DesktopBrowserKind::Firefox,
            false,
            "User confirmed Firefox profile migration in UI",
        )
        .expect("valid consent should create authorization token")
    }

    #[test]
    fn desktop_profile_scraper_compiles_and_runs_when_feature_enabled() {
        const { assert!(DESKTOP_PROFILES_ENABLED) };
        let scraper = StubDesktopProfileScraper;
        let profiles = scraper.discover_profiles();
        assert_eq!(profiles.len(), 1);
        let auth = firefox_auth();
        let bundle = scraper
            .scrape_profile(&profiles[0], Some(&auth))
            .expect("authorized stub scrape within Firefox root should succeed");
        assert_eq!(bundle.schema_version, 1);
    }

    #[test]
    fn scrape_profile_rejects_missing_revoked_and_mismatched_authorization() {
        let scraper = StubDesktopProfileScraper;
        let profile = scraper.discover_profiles().pop().expect("default profile");

        // Missing authorization token
        assert!(matches!(
            scraper.scrape_profile(&profile, None),
            Err(MigrationError::Unauthorized(_))
        ));

        // Empty consent reason rejected at construction
        assert!(matches!(
            ProfileScrapeAuthorization::grant_explicit_user_consent(
                DesktopBrowserKind::Firefox,
                true,
                "   "
            ),
            Err(MigrationError::Unauthorized(_))
        ));

        // Revoked authorization token
        let mut revoked = firefox_auth();
        assert!(revoked.is_active());
        revoked.revoke();
        assert!(!revoked.is_active());
        assert!(matches!(
            scraper.scrape_profile(&profile, Some(&revoked)),
            Err(MigrationError::Unauthorized(_))
        ));

        // Browser-mismatched authorization token
        let chrome_auth = ProfileScrapeAuthorization::grant_explicit_user_consent(
            DesktopBrowserKind::Chrome,
            false,
            "User confirmed Chrome migration",
        )
        .expect("valid Chrome consent");
        assert!(matches!(
            scraper.scrape_profile(&profile, Some(&chrome_auth)),
            Err(MigrationError::Unauthorized(_))
        ));
    }

    #[test]
    fn scrape_profile_rejects_traversal_empty_nul_and_out_of_root_paths() {
        let scraper = StubDesktopProfileScraper;
        let auth = firefox_auth();

        let invalid_paths = [
            "",
            "   ",
            "~/.mozilla/firefox/default\0-release",
            "../../../tmp/marker",
            "~/.mozilla/firefox/../../../tmp/marker",
            "~/.mozilla/firefox/default/../../outside",
            "~/.mozilla/firefox\\..\\..\\outside",
            "/etc/passwd",
            "/tmp/marker",
            "~",
            "~otheruser/.mozilla/firefox/default",
            "~//etc/passwd",
            ".mozilla/firefox/default-release",
            "~/.config/google-chrome/Default",
        ];

        for bad_path in invalid_paths {
            let location = DesktopProfileLocation {
                browser: DesktopBrowserKind::Firefox,
                profile_name: "marker-profile".to_owned(),
                profile_path: bad_path.to_owned(),
            };
            let result = scraper.scrape_profile(&location, Some(&auth));
            assert!(
                matches!(result, Err(MigrationError::InvalidProfilePath(_))),
                "expected path '{bad_path}' to be rejected with InvalidProfilePath, got {result:?}"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn validate_profile_path_rejects_symlink_escapes_and_accepts_contained_profile() {
        use std::os::unix::fs::symlink;
        use std::time::{SystemTime, UNIX_EPOCH};

        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let base_dir = std::env::temp_dir().join(format!(
            "browser_migrator_test_{}_{}",
            std::process::id(),
            unique
        ));
        let fake_home = base_dir.join("home");
        let outside_dir = base_dir.join("outside");
        let firefox_root = fake_home.join(".mozilla/firefox");
        let valid_profile = firefox_root.join("default-release");

        std::fs::create_dir_all(&valid_profile).expect("create valid profile dir");
        std::fs::create_dir_all(&outside_dir).expect("create outside dir");

        let escape_link = firefox_root.join("escape-profile");
        symlink(&outside_dir, &escape_link).expect("create escape symlink");

        let broken_link = firefox_root.join("broken-profile");
        symlink(base_dir.join("does-not-exist"), &broken_link).expect("create broken symlink");

        // Contained profile via tilde succeeds
        let ok_tilde = validate_profile_path_in_home(
            DesktopBrowserKind::Firefox,
            "~/.mozilla/firefox/default-release",
            &fake_home,
        );
        assert!(ok_tilde.is_ok(), "expected valid tilde path to succeed: {ok_tilde:?}");

        // Contained profile via absolute path succeeds
        let ok_abs = validate_profile_path_in_home(
            DesktopBrowserKind::Firefox,
            valid_profile.to_str().expect("utf8 path"),
            &fake_home,
        );
        assert!(ok_abs.is_ok(), "expected valid absolute path to succeed: {ok_abs:?}");

        // Symlink pointing outside allowed root is rejected
        let escape_res = validate_profile_path_in_home(
            DesktopBrowserKind::Firefox,
            "~/.mozilla/firefox/escape-profile",
            &fake_home,
        );
        assert!(
            matches!(escape_res, Err(MigrationError::InvalidProfilePath(_))),
            "expected symlink escape to be rejected, got {escape_res:?}"
        );

        // Nested path beneath an escaping symlink is also rejected
        let nested_escape_res = validate_profile_path_in_home(
            DesktopBrowserKind::Firefox,
            "~/.mozilla/firefox/escape-profile/nested-nonexistent",
            &fake_home,
        );
        assert!(
            matches!(nested_escape_res, Err(MigrationError::InvalidProfilePath(_))),
            "expected nested symlink escape to be rejected, got {nested_escape_res:?}"
        );

        // Broken symlink inside root is rejected
        let broken_res = validate_profile_path_in_home(
            DesktopBrowserKind::Firefox,
            "~/.mozilla/firefox/broken-profile",
            &fake_home,
        );
        assert!(
            matches!(broken_res, Err(MigrationError::InvalidProfilePath(_))),
            "expected broken symlink to be rejected, got {broken_res:?}"
        );

        let _ = std::fs::remove_dir_all(&base_dir);
    }

    #[test]
    fn sensitive_profile_buffer_zeroizes_and_redacts_debug_output() {
        fn assert_zeroize_on_drop<T: ZeroizeOnDrop>() {}
        assert_zeroize_on_drop::<SensitiveProfileBuffer>();

        let mut buffer = SensitiveProfileBuffer::new(b"super-secret-keyring-token".to_vec());
        assert_eq!(buffer.len(), 26);
        assert!(!buffer.is_empty());
        assert_eq!(buffer.as_bytes(), b"super-secret-keyring-token");

        let debug_output = format!("{buffer:?}");
        assert!(!debug_output.contains("super-secret-keyring-token"));
        assert!(debug_output.contains("SensitiveProfileBuffer"));

        buffer.clear();
        assert!(buffer.is_empty());
        assert_eq!(buffer.len(), 0);
    }

    #[test]
    fn desktop_profile_location_redacts_profile_path_and_name_in_debug_output() {
        let location = DesktopProfileLocation {
            browser: DesktopBrowserKind::Firefox,
            profile_name: "alice-personal-work".to_owned(),
            profile_path: "/home/alice/.mozilla/firefox/x9y8z7.alice-personal".to_owned(),
        };

        let debug_output = format!("{location:?}");
        assert!(debug_output.contains("DesktopProfileLocation"));
        assert!(debug_output.contains("Firefox"));
        assert!(!debug_output.contains("alice-personal-work"));
        assert!(!debug_output.contains("/home/alice"));
        assert!(!debug_output.contains("x9y8z7"));
    }
}
