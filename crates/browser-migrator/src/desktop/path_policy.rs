use std::ffi::OsString;
use std::path::{Component, Path, PathBuf};

use crate::portable::MigrationError;

use super::authorization::DesktopBrowserKind;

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
pub(super) struct ProfileEnv {
    pub(super) home: Option<PathBuf>,
    pub(super) xdg_config_home: Option<PathBuf>,
    pub(super) appdata: Option<PathBuf>,
    pub(super) local_appdata: Option<PathBuf>,
}

impl ProfileEnv {
    pub(super) fn from_env() -> Self {
        Self::from_raw(
            std::env::var_os("HOME"),
            std::env::var_os("USERPROFILE"),
            std::env::var_os("XDG_CONFIG_HOME"),
            std::env::var_os("APPDATA"),
            std::env::var_os("LOCALAPPDATA"),
        )
    }

    pub(super) fn from_raw(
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

    #[cfg(all(test, unix))]
    pub(super) fn with_home(home: &Path) -> Self {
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
    if val.is_empty()
        || val
            .as_encoded_bytes()
            .iter()
            .any(|&b| b < 0x20 || b == 0x7F)
    {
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
pub(super) struct AnchoredProfileRoot {
    base: PathBuf,
    pub(super) root: PathBuf,
}

pub(super) fn anchored_profile_roots_in_env(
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

pub(super) fn normalize_lexical_path(path: &Path) -> PathBuf {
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
pub(super) fn resolve_with_existing_ancestor(path: &Path) -> Result<PathBuf, MigrationError> {
    let mut current = path;
    let mut tail: Vec<&std::ffi::OsStr> = Vec::new();

    loop {
        match std::fs::symlink_metadata(current) {
            Ok(meta) => match std::fs::canonicalize(current) {
                Ok(canonical) => {
                    let mut resolved = canonical;
                    for segment in tail.into_iter().rev() {
                        resolved.push(segment);
                    }
                    return Ok(resolved);
                }
                Err(err)
                    if !meta.file_type().is_symlink()
                        && err.kind() == std::io::ErrorKind::NotFound =>
                {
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
                    return Err(if meta.file_type().is_symlink() {
                        MigrationError::InvalidProfilePath(format!(
                            "broken or unresolvable symlink in profile path '{}': {err}",
                            current.display()
                        ))
                    } else {
                        MigrationError::InvalidProfilePath(format!(
                            "failed to canonicalize profile path '{}': {err}",
                            current.display()
                        ))
                    });
                }
            },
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

#[cfg(all(test, unix))]
pub(super) fn validate_profile_path_in_home(
    browser: DesktopBrowserKind,
    profile_path: &str,
    home: &Path,
) -> Result<PathBuf, MigrationError> {
    validate_profile_path_in_env(browser, profile_path, &ProfileEnv::with_home(home))
}

pub(super) fn validate_profile_path_in_env(
    browser: DesktopBrowserKind,
    profile_path: &str,
    env: &ProfileEnv,
) -> Result<PathBuf, MigrationError> {
    if profile_path.trim().is_empty() {
        return Err(MigrationError::InvalidProfilePath(
            "profile path must not be empty".to_owned(),
        ));
    }

    if profile_path.contains('\0') || profile_path.chars().any(char::is_control) {
        return Err(MigrationError::InvalidProfilePath(
            "profile path must not contain NUL or control characters".to_owned(),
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
                "profile path '{profile_path}' is outside allowed {browser} profile roots"
            ))
        })?;

    let resolved_base = resolve_with_existing_ancestor(&matched.base)?;
    let resolved_root = resolve_with_existing_ancestor(&matched.root)?;
    if !resolved_root.starts_with(&resolved_base) {
        return Err(MigrationError::InvalidProfilePath(format!(
            "allowed {browser} profile root escapes base directory via symlink"
        )));
    }

    let resolved_target = resolve_with_existing_ancestor(&lexical_path)?;
    if !resolved_target.starts_with(&resolved_root) {
        return Err(MigrationError::InvalidProfilePath(format!(
            "profile path '{profile_path}' escapes allowed {browser} profile root via symlink"
        )));
    }

    Ok(resolved_target)
}
