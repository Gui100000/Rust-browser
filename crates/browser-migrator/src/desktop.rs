use std::ffi::OsString;
use std::fmt;
use std::path::{Component, Path, PathBuf};

use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::portable::{MigrationError, PortableMigrationBundle};
use crate::sqlite_reader::MAX_SQLITE_DB_BYTES;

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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(dead_code)]
enum ProfileRootAnchor {
    Home,
    XdgConfigHome,
    AppData,
    LocalAppData,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct RelativeProfileRoot {
    anchor: ProfileRootAnchor,
    /// Relative path under the anchor override (or under `Home` when `anchor == Home`).
    relative_path: &'static str,
    /// Fallback relative path under `Home` when the OS override env var is unset or invalid.
    home_fallback_path: &'static str,
}

impl RelativeProfileRoot {
    #[cfg_attr(not(any(target_os = "linux", target_os = "macos")), allow(dead_code))]
    const fn home(path: &'static str) -> Self {
        Self {
            anchor: ProfileRootAnchor::Home,
            relative_path: path,
            home_fallback_path: path,
        }
    }

    #[cfg(target_os = "linux")]
    const fn xdg_config(relative_path: &'static str, home_fallback_path: &'static str) -> Self {
        Self {
            anchor: ProfileRootAnchor::XdgConfigHome,
            relative_path,
            home_fallback_path,
        }
    }

    #[cfg(target_os = "windows")]
    const fn appdata(relative_path: &'static str, home_fallback_path: &'static str) -> Self {
        Self {
            anchor: ProfileRootAnchor::AppData,
            relative_path,
            home_fallback_path,
        }
    }

    #[cfg(target_os = "windows")]
    const fn local_appdata(relative_path: &'static str, home_fallback_path: &'static str) -> Self {
        Self {
            anchor: ProfileRootAnchor::LocalAppData,
            relative_path,
            home_fallback_path,
        }
    }
}

/// Returns the known desktop profile root specifications for `browser` on the
/// compiled target operating system.
#[cfg(target_os = "linux")]
fn relative_profile_roots(browser: DesktopBrowserKind) -> &'static [RelativeProfileRoot] {
    match browser {
        DesktopBrowserKind::Firefox => {
            const {
                &[
                    RelativeProfileRoot::home(".mozilla/firefox"),
                    RelativeProfileRoot::home("snap/firefox/common/.mozilla/firefox"),
                    RelativeProfileRoot::home(".var/app/org.mozilla.firefox/.mozilla/firefox"),
                ]
            }
        }
        DesktopBrowserKind::Chrome => {
            const {
                &[RelativeProfileRoot::xdg_config(
                    "google-chrome",
                    ".config/google-chrome",
                )]
            }
        }
        DesktopBrowserKind::Chromium => {
            const {
                &[RelativeProfileRoot::xdg_config(
                    "chromium",
                    ".config/chromium",
                )]
            }
        }
        DesktopBrowserKind::Edge => {
            const {
                &[RelativeProfileRoot::xdg_config(
                    "microsoft-edge",
                    ".config/microsoft-edge",
                )]
            }
        }
        DesktopBrowserKind::Brave => {
            const {
                &[RelativeProfileRoot::xdg_config(
                    "BraveSoftware/Brave-Browser",
                    ".config/BraveSoftware/Brave-Browser",
                )]
            }
        }
        DesktopBrowserKind::Safari | DesktopBrowserKind::Arc => &[],
    }
}

/// Returns the known desktop profile root specifications for `browser` on the
/// compiled target operating system.
#[cfg(target_os = "macos")]
fn relative_profile_roots(browser: DesktopBrowserKind) -> &'static [RelativeProfileRoot] {
    match browser {
        DesktopBrowserKind::Firefox => {
            const {
                &[RelativeProfileRoot::home(
                    "Library/Application Support/Firefox/Profiles",
                )]
            }
        }
        DesktopBrowserKind::Chrome => {
            const {
                &[RelativeProfileRoot::home(
                    "Library/Application Support/Google/Chrome",
                )]
            }
        }
        DesktopBrowserKind::Chromium => {
            const {
                &[RelativeProfileRoot::home(
                    "Library/Application Support/Chromium",
                )]
            }
        }
        DesktopBrowserKind::Edge => {
            const {
                &[RelativeProfileRoot::home(
                    "Library/Application Support/Microsoft Edge",
                )]
            }
        }
        DesktopBrowserKind::Brave => {
            const {
                &[RelativeProfileRoot::home(
                    "Library/Application Support/BraveSoftware/Brave-Browser",
                )]
            }
        }
        DesktopBrowserKind::Safari => {
            const {
                &[
                    RelativeProfileRoot::home("Library/Safari"),
                    RelativeProfileRoot::home(
                        "Library/Containers/com.apple.Safari/Data/Library/Safari",
                    ),
                ]
            }
        }
        DesktopBrowserKind::Arc => {
            const {
                &[RelativeProfileRoot::home(
                    "Library/Application Support/Arc/User Data",
                )]
            }
        }
    }
}

/// Returns the known desktop profile root specifications for `browser` on the
/// compiled target operating system.
#[cfg(target_os = "windows")]
fn relative_profile_roots(browser: DesktopBrowserKind) -> &'static [RelativeProfileRoot] {
    match browser {
        DesktopBrowserKind::Firefox => {
            const {
                &[RelativeProfileRoot::appdata(
                    "Mozilla/Firefox/Profiles",
                    "AppData/Roaming/Mozilla/Firefox/Profiles",
                )]
            }
        }
        DesktopBrowserKind::Chrome => {
            const {
                &[RelativeProfileRoot::local_appdata(
                    "Google/Chrome/User Data",
                    "AppData/Local/Google/Chrome/User Data",
                )]
            }
        }
        DesktopBrowserKind::Chromium => {
            const {
                &[RelativeProfileRoot::local_appdata(
                    "Chromium/User Data",
                    "AppData/Local/Chromium/User Data",
                )]
            }
        }
        DesktopBrowserKind::Edge => {
            const {
                &[RelativeProfileRoot::local_appdata(
                    "Microsoft/Edge/User Data",
                    "AppData/Local/Microsoft/Edge/User Data",
                )]
            }
        }
        DesktopBrowserKind::Brave => {
            const {
                &[RelativeProfileRoot::local_appdata(
                    "BraveSoftware/Brave-Browser/User Data",
                    "AppData/Local/BraveSoftware/Brave-Browser/User Data",
                )]
            }
        }
        DesktopBrowserKind::Safari => &[],
        DesktopBrowserKind::Arc => {
            const {
                &[RelativeProfileRoot::local_appdata(
                    "Packages/TheBrowserCompany.Arc_ttt1ap7akyb4t/LocalCache/Local/Arc/User Data",
                    "AppData/Local/Packages/TheBrowserCompany.Arc_ttt1ap7akyb4t/LocalCache/Local/Arc/User Data",
                )]
            }
        }
    }
}

/// Returns an empty slice on unsupported target operating systems.
#[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
fn relative_profile_roots(_browser: DesktopBrowserKind) -> &'static [RelativeProfileRoot] {
    &[]
}

/// Validated environment directories used to anchor desktop browser profile roots.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct ProfileEnv {
    home: Option<PathBuf>,
    xdg_config_home: Option<PathBuf>,
    appdata: Option<PathBuf>,
    local_appdata: Option<PathBuf>,
}

impl ProfileEnv {
    fn from_env() -> Self {
        Self::from_raw(
            std::env::var_os("HOME"),
            std::env::var_os("USERPROFILE"),
            std::env::var_os("XDG_CONFIG_HOME"),
            std::env::var_os("APPDATA"),
            std::env::var_os("LOCALAPPDATA"),
        )
    }

    fn from_raw(
        home: Option<OsString>,
        userprofile: Option<OsString>,
        xdg_config_home: Option<OsString>,
        appdata: Option<OsString>,
        local_appdata: Option<OsString>,
    ) -> Self {
        let resolved_home = sanitize_env_path(home).or_else(|| sanitize_env_path(userprofile));
        Self {
            home: resolved_home,
            xdg_config_home: sanitize_env_path(xdg_config_home),
            appdata: sanitize_env_path(appdata),
            local_appdata: sanitize_env_path(local_appdata),
        }
    }

    #[cfg(test)]
    fn with_home(home: &Path) -> Self {
        Self {
            home: sanitize_env_path(Some(home.as_os_str().to_os_string())),
            ..Self::default()
        }
    }
}

/// Accepts an environment directory override only when it is non-empty,
/// NUL-free, absolute, and free of parent directory (`..`) components.
fn sanitize_env_path(raw: Option<OsString>) -> Option<PathBuf> {
    let val = raw?;
    if val.is_empty() || val.as_encoded_bytes().contains(&0) {
        return None;
    }

    let path = PathBuf::from(val);
    if !path.is_absolute() {
        return None;
    }

    if path
        .components()
        .any(|component| matches!(component, Component::ParentDir))
    {
        return None;
    }

    if path
        .to_str()
        .is_some_and(|s| s.split(['/', '\\']).any(|seg| seg == ".."))
    {
        return None;
    }

    Some(normalize_lexical_path(&path))
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct AnchoredProfileRoot {
    base: PathBuf,
    root: PathBuf,
}

fn anchored_profile_roots_in_env(
    browser: DesktopBrowserKind,
    env: &ProfileEnv,
) -> Vec<AnchoredProfileRoot> {
    relative_profile_roots(browser)
        .iter()
        .filter_map(|spec| {
            let (base, rel) = match spec.anchor {
                ProfileRootAnchor::Home => (env.home.as_ref()?, spec.relative_path),
                ProfileRootAnchor::XdgConfigHome => {
                    if let Some(xdg) = env.xdg_config_home.as_ref() {
                        (xdg, spec.relative_path)
                    } else {
                        (env.home.as_ref()?, spec.home_fallback_path)
                    }
                }
                ProfileRootAnchor::AppData => {
                    if let Some(appdata) = env.appdata.as_ref() {
                        (appdata, spec.relative_path)
                    } else {
                        (env.home.as_ref()?, spec.home_fallback_path)
                    }
                }
                ProfileRootAnchor::LocalAppData => {
                    if let Some(local_appdata) = env.local_appdata.as_ref() {
                        (local_appdata, spec.relative_path)
                    } else {
                        (env.home.as_ref()?, spec.home_fallback_path)
                    }
                }
            };

            let normalized_base = normalize_lexical_path(base);
            let normalized_root = normalize_lexical_path(&normalized_base.join(rel));
            Some(AnchoredProfileRoot {
                base: normalized_base,
                root: normalized_root,
            })
        })
        .collect()
}

/// Returns the allowed desktop profile root directories for `browser` on the
/// current target OS, honoring validated OS directory overrides
/// (`XDG_CONFIG_HOME`, `APPDATA`, `LOCALAPPDATA`) with fallback to the user's
/// home directory.
pub fn allowed_profile_roots(browser: DesktopBrowserKind) -> Vec<PathBuf> {
    let env = ProfileEnv::from_env();
    anchored_profile_roots_in_env(browser, &env)
        .into_iter()
        .map(|anchored| anchored.root)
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
/// - Strict containment within a target-OS-scoped profile root for `browser`
/// - No symlink escape outside the matched browser profile root or its anchor base directory
pub fn validate_profile_path(
    browser: DesktopBrowserKind,
    profile_path: &str,
) -> Result<PathBuf, MigrationError> {
    let env = ProfileEnv::from_env();
    validate_profile_path_in_env(browser, profile_path, &env)
}

#[cfg(test)]
fn validate_profile_path_in_home(
    browser: DesktopBrowserKind,
    profile_path: &str,
    home: &Path,
) -> Result<PathBuf, MigrationError> {
    validate_profile_path_in_env(browser, profile_path, &ProfileEnv::with_home(home))
}

fn validate_profile_path_in_env(
    browser: DesktopBrowserKind,
    profile_path: &str,
    env: &ProfileEnv,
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
        let home = env.home.as_ref().ok_or_else(|| {
            MigrationError::InvalidProfilePath(
                "unable to resolve user home directory for tilde profile path expansion".to_owned(),
            )
        })?;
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
    let allowed_roots = anchored_profile_roots_in_env(browser, env);
    let matched = allowed_roots
        .iter()
        .find(|anchored| lexical_path.starts_with(&anchored.root))
        .ok_or_else(|| {
            MigrationError::InvalidProfilePath(format!(
                "profile path '{profile_path}' is outside allowed {:?} profile roots",
                browser
            ))
        })?;

    let resolved_base = resolve_with_existing_ancestor(&matched.base)?;
    let resolved_root = resolve_with_existing_ancestor(&matched.root)?;
    if !resolved_root.starts_with(&resolved_base) {
        return Err(MigrationError::InvalidProfilePath(format!(
            "allowed {:?} profile root escapes base directory via symlink",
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

fn discover_stub_profiles_from_roots(roots: Vec<PathBuf>) -> Vec<DesktopProfileLocation> {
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

        #[cfg(target_os = "linux")]
        let firefox_rel = ".mozilla/firefox";
        #[cfg(target_os = "macos")]
        let firefox_rel = "Library/Application Support/Firefox/Profiles";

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
        let firefox_root = fake_home.join(firefox_rel);
        let valid_profile = firefox_root.join("default-release");

        std::fs::create_dir_all(&valid_profile).expect("create valid profile dir");
        std::fs::create_dir_all(&outside_dir).expect("create outside dir");

        let escape_link = firefox_root.join("escape-profile");
        symlink(&outside_dir, &escape_link).expect("create escape symlink");

        let broken_link = firefox_root.join("broken-profile");
        symlink(base_dir.join("does-not-exist"), &broken_link).expect("create broken symlink");

        // Contained profile via tilde succeeds
        let tilde_valid = format!("~/{firefox_rel}/default-release");
        let ok_tilde =
            validate_profile_path_in_home(DesktopBrowserKind::Firefox, &tilde_valid, &fake_home);
        assert!(
            ok_tilde.is_ok(),
            "expected valid tilde path to succeed: {ok_tilde:?}"
        );

        // Contained profile via absolute path succeeds
        let ok_abs = validate_profile_path_in_home(
            DesktopBrowserKind::Firefox,
            valid_profile.to_str().expect("utf8 path"),
            &fake_home,
        );
        assert!(
            ok_abs.is_ok(),
            "expected valid absolute path to succeed: {ok_abs:?}"
        );

        // Symlink pointing outside allowed root is rejected
        let tilde_escape = format!("~/{firefox_rel}/escape-profile");
        let escape_res =
            validate_profile_path_in_home(DesktopBrowserKind::Firefox, &tilde_escape, &fake_home);
        assert!(
            matches!(escape_res, Err(MigrationError::InvalidProfilePath(_))),
            "expected symlink escape to be rejected, got {escape_res:?}"
        );

        // Nested path beneath an escaping symlink is also rejected
        let tilde_nested_escape = format!("~/{firefox_rel}/escape-profile/nested-nonexistent");
        let nested_escape_res = validate_profile_path_in_home(
            DesktopBrowserKind::Firefox,
            &tilde_nested_escape,
            &fake_home,
        );
        assert!(
            matches!(
                nested_escape_res,
                Err(MigrationError::InvalidProfilePath(_))
            ),
            "expected nested symlink escape to be rejected, got {nested_escape_res:?}"
        );

        // Broken symlink inside root is rejected
        let tilde_broken = format!("~/{firefox_rel}/broken-profile");
        let broken_res =
            validate_profile_path_in_home(DesktopBrowserKind::Firefox, &tilde_broken, &fake_home);
        assert!(
            matches!(broken_res, Err(MigrationError::InvalidProfilePath(_))),
            "expected broken symlink to be rejected, got {broken_res:?}"
        );

        let _ = std::fs::remove_dir_all(&base_dir);
    }

    #[test]
    fn profile_env_validates_and_sanitizes_os_directory_overrides() {
        let base = std::env::temp_dir().join("browser_migrator_profile_env_test");
        let home_dir = base.join("home");
        let userprofile_dir = base.join("userprofile");
        let xdg_dir = base.join("xdg");
        let appdata_dir = base.join("appdata");
        let local_appdata_dir = base.join("local_appdata");

        let valid_env = ProfileEnv::from_raw(
            Some(home_dir.as_os_str().to_os_string()),
            Some(userprofile_dir.as_os_str().to_os_string()),
            Some(xdg_dir.as_os_str().to_os_string()),
            Some(appdata_dir.as_os_str().to_os_string()),
            Some(local_appdata_dir.as_os_str().to_os_string()),
        );
        assert_eq!(valid_env.home, Some(normalize_lexical_path(&home_dir)));
        assert_eq!(
            valid_env.xdg_config_home,
            Some(normalize_lexical_path(&xdg_dir))
        );
        assert_eq!(
            valid_env.appdata,
            Some(normalize_lexical_path(&appdata_dir))
        );
        assert_eq!(
            valid_env.local_appdata,
            Some(normalize_lexical_path(&local_appdata_dir))
        );

        // Falls back to USERPROFILE when HOME is empty or invalid
        let fallback_home = ProfileEnv::from_raw(
            Some(OsString::from("")),
            Some(userprofile_dir.as_os_str().to_os_string()),
            None,
            None,
            None,
        );
        assert_eq!(
            fallback_home.home,
            Some(normalize_lexical_path(&userprofile_dir))
        );

        // Rejects relative, empty, NUL-containing, and `..`-containing overrides
        let traversal_path = format!("{}/../escape", base.display());
        let nul_path = format!("{}/bad\0dir", base.display());
        let sanitized = ProfileEnv::from_raw(
            Some(home_dir.as_os_str().to_os_string()),
            None,
            Some(OsString::from("relative/xdg")),
            Some(OsString::from(traversal_path)),
            Some(OsString::from(nul_path)),
        );
        assert_eq!(sanitized.home, Some(normalize_lexical_path(&home_dir)));
        assert_eq!(sanitized.xdg_config_home, None);
        assert_eq!(sanitized.appdata, None);
        assert_eq!(sanitized.local_appdata, None);
    }

    #[test]
    fn discover_stub_profiles_returns_empty_when_no_firefox_root_resolves() {
        assert!(discover_stub_profiles_from_roots(Vec::new()).is_empty());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_xdg_config_home_override_and_symlink_containment() {
        use std::os::unix::fs::symlink;
        use std::time::{SystemTime, UNIX_EPOCH};

        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let base_dir = std::env::temp_dir().join(format!(
            "browser_migrator_xdg_test_{}_{}",
            std::process::id(),
            unique
        ));
        let fake_home = base_dir.join("home");
        let custom_xdg = base_dir.join("custom-xdg");
        let outside_dir = base_dir.join("outside");
        let chrome_root = custom_xdg.join("google-chrome");
        let valid_profile = chrome_root.join("Default");

        std::fs::create_dir_all(&fake_home).expect("create fake home");
        std::fs::create_dir_all(&valid_profile).expect("create valid chrome profile");
        std::fs::create_dir_all(&outside_dir).expect("create outside dir");

        let profile_escape = chrome_root.join("EscapeProfile");
        symlink(&outside_dir, &profile_escape).expect("create escaping profile symlink");

        let escaped_chromium_root = custom_xdg.join("chromium");
        symlink(&outside_dir, &escaped_chromium_root).expect("create escaping root symlink");

        // Valid XDG_CONFIG_HOME works even when HOME is unset
        let xdg_only_env = ProfileEnv::from_raw(
            None,
            None,
            Some(custom_xdg.as_os_str().to_os_string()),
            None,
            None,
        );
        let ok = validate_profile_path_in_env(
            DesktopBrowserKind::Chrome,
            valid_profile.to_str().expect("utf8 path"),
            &xdg_only_env,
        );
        assert!(
            ok.is_ok(),
            "expected valid XDG_CONFIG_HOME Chrome profile to succeed without HOME: {ok:?}"
        );

        // Tilde expansion still requires HOME
        let tilde_without_home = validate_profile_path_in_env(
            DesktopBrowserKind::Chrome,
            "~/.config/google-chrome/Default",
            &xdg_only_env,
        );
        assert!(matches!(
            tilde_without_home,
            Err(MigrationError::InvalidProfilePath(_))
        ));

        // Symlink escaping the redirected profile root is rejected
        let escape_res = validate_profile_path_in_env(
            DesktopBrowserKind::Chrome,
            profile_escape.to_str().expect("utf8 path"),
            &xdg_only_env,
        );
        assert!(
            matches!(escape_res, Err(MigrationError::InvalidProfilePath(_))),
            "expected symlink escape under XDG_CONFIG_HOME to be rejected, got {escape_res:?}"
        );

        // Root directory itself escaping the XDG_CONFIG_HOME anchor base via symlink is rejected
        let root_escape_profile = escaped_chromium_root.join("Default");
        let root_escape_res = validate_profile_path_in_env(
            DesktopBrowserKind::Chromium,
            root_escape_profile.to_str().expect("utf8 path"),
            &xdg_only_env,
        );
        assert!(
            matches!(root_escape_res, Err(MigrationError::InvalidProfilePath(_))),
            "expected root symlink escape under XDG_CONFIG_HOME to be rejected, got {root_escape_res:?}"
        );

        // Invalid relative XDG_CONFIG_HOME falls back to HOME/.config
        let fallback_env = ProfileEnv::from_raw(
            Some(fake_home.as_os_str().to_os_string()),
            None,
            Some(OsString::from("relative/xdg")),
            None,
            None,
        );
        let fallback_res = validate_profile_path_in_env(
            DesktopBrowserKind::Chrome,
            "~/.config/google-chrome/Default",
            &fallback_env,
        );
        assert!(
            fallback_res.is_ok(),
            "expected fallback to HOME/.config when XDG_CONFIG_HOME is invalid: {fallback_res:?}"
        );

        let _ = std::fs::remove_dir_all(&base_dir);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_rejects_non_native_os_profile_roots() {
        let fake_home = std::env::temp_dir().join("browser_migrator_linux_non_native");
        let env = ProfileEnv::with_home(&fake_home);

        assert!(anchored_profile_roots_in_env(DesktopBrowserKind::Safari, &env).is_empty());
        assert!(anchored_profile_roots_in_env(DesktopBrowserKind::Arc, &env).is_empty());

        for (browser, bad_path) in [
            (
                DesktopBrowserKind::Firefox,
                "~/Library/Application Support/Firefox/Profiles/default-release",
            ),
            (
                DesktopBrowserKind::Firefox,
                "~/AppData/Roaming/Mozilla/Firefox/Profiles/default-release",
            ),
            (
                DesktopBrowserKind::Chrome,
                "~/Library/Application Support/Google/Chrome/Default",
            ),
            (
                DesktopBrowserKind::Chrome,
                "~/AppData/Local/Google/Chrome/User Data/Default",
            ),
            (DesktopBrowserKind::Safari, "~/Library/Safari/Bookmarks"),
            (
                DesktopBrowserKind::Arc,
                "~/Library/Application Support/Arc/User Data/Default",
            ),
        ] {
            let res = validate_profile_path_in_env(browser, bad_path, &env);
            assert!(
                matches!(res, Err(MigrationError::InvalidProfilePath(_))),
                "expected non-native path '{bad_path}' for {browser:?} to be rejected on Linux, got {res:?}"
            );
        }
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn macos_scopes_roots_and_rejects_non_native_paths() {
        let fake_home = std::env::temp_dir().join("browser_migrator_macos_non_native");
        let env = ProfileEnv::with_home(&fake_home);

        assert!(
            validate_profile_path_in_env(
                DesktopBrowserKind::Safari,
                "~/Library/Safari/Bookmarks",
                &env
            )
            .is_ok()
        );
        assert!(
            validate_profile_path_in_env(
                DesktopBrowserKind::Firefox,
                "~/Library/Application Support/Firefox/Profiles/default-release",
                &env
            )
            .is_ok()
        );

        for (browser, bad_path) in [
            (
                DesktopBrowserKind::Firefox,
                "~/.mozilla/firefox/default-release",
            ),
            (
                DesktopBrowserKind::Firefox,
                "~/AppData/Roaming/Mozilla/Firefox/Profiles/default-release",
            ),
            (
                DesktopBrowserKind::Chrome,
                "~/.config/google-chrome/Default",
            ),
            (
                DesktopBrowserKind::Chrome,
                "~/AppData/Local/Google/Chrome/User Data/Default",
            ),
        ] {
            let res = validate_profile_path_in_env(browser, bad_path, &env);
            assert!(
                matches!(res, Err(MigrationError::InvalidProfilePath(_))),
                "expected non-native path '{bad_path}' for {browser:?} to be rejected on macOS, got {res:?}"
            );
        }
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn windows_appdata_and_local_appdata_overrides_and_non_native_rejection() {
        let base_dir = std::env::temp_dir().join("browser_migrator_windows_overrides");
        let fake_home = base_dir.join("home");
        let custom_appdata = base_dir.join("custom-roaming");
        let custom_local = base_dir.join("custom-local");

        // Valid APPDATA / LOCALAPPDATA work even when USERPROFILE/HOME are unset
        let overrides_only = ProfileEnv::from_raw(
            None,
            None,
            None,
            Some(custom_appdata.as_os_str().to_os_string()),
            Some(custom_local.as_os_str().to_os_string()),
        );
        let firefox_profile = custom_appdata.join("Mozilla/Firefox/Profiles/default-release");
        let chrome_profile = custom_local.join("Google/Chrome/User Data/Default");

        assert!(
            validate_profile_path_in_env(
                DesktopBrowserKind::Firefox,
                firefox_profile.to_str().expect("utf8 path"),
                &overrides_only,
            )
            .is_ok()
        );
        assert!(
            validate_profile_path_in_env(
                DesktopBrowserKind::Chrome,
                chrome_profile.to_str().expect("utf8 path"),
                &overrides_only,
            )
            .is_ok()
        );

        // Invalid APPDATA / LOCALAPPDATA fall back to USERPROFILE
        let fallback_env = ProfileEnv::from_raw(
            None,
            Some(fake_home.as_os_str().to_os_string()),
            None,
            Some(OsString::from("relative\\roaming")),
            Some(OsString::from("relative\\local")),
        );
        assert!(
            validate_profile_path_in_env(
                DesktopBrowserKind::Firefox,
                "~/AppData/Roaming/Mozilla/Firefox/Profiles/default-release",
                &fallback_env,
            )
            .is_ok()
        );
        assert!(
            validate_profile_path_in_env(
                DesktopBrowserKind::Chrome,
                "~/AppData/Local/Google/Chrome/User Data/Default",
                &fallback_env,
            )
            .is_ok()
        );

        // Non-native OS roots and Safari are rejected
        assert!(
            anchored_profile_roots_in_env(DesktopBrowserKind::Safari, &fallback_env).is_empty()
        );
        for (browser, bad_path) in [
            (
                DesktopBrowserKind::Firefox,
                "~/.mozilla/firefox/default-release",
            ),
            (
                DesktopBrowserKind::Firefox,
                "~/Library/Application Support/Firefox/Profiles/default-release",
            ),
            (DesktopBrowserKind::Safari, "~/Library/Safari/Bookmarks"),
        ] {
            let res = validate_profile_path_in_env(browser, bad_path, &fallback_env);
            assert!(
                matches!(res, Err(MigrationError::InvalidProfilePath(_))),
                "expected non-native path '{bad_path}' for {browser:?} to be rejected on Windows, got {res:?}"
            );
        }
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
