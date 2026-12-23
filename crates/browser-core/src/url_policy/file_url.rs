use std::io::ErrorKind;
use std::path::{Component, Path, PathBuf};

use super::ValidatedUrl;
use crate::error::CoreError;

/// Validates a `file:` URL suffix against allowlisted canonical local directories.
pub(super) fn validate_file_url(
    allowed_file_roots: &[PathBuf],
    after_scheme: &str,
) -> Result<ValidatedUrl, CoreError> {
    if allowed_file_roots.is_empty() {
        return Err(CoreError::NavigationBlocked(
            "file:// navigation is disabled by policy".to_owned(),
        ));
    }

    let parsed_path = parse_file_url_path(after_scheme, cfg!(windows))?;
    let canonical_target = std::fs::canonicalize(Path::new(&parsed_path)).map_err(|_| {
        CoreError::NavigationBlocked(
            "file:// target does not exist or cannot be canonicalized".to_owned(),
        )
    })?;
    let normalized_target = normalize_canonical_path(&canonical_target, cfg!(windows))?;

    let contained = allowed_file_roots.iter().any(|root| {
        validate_allowed_file_root(root).is_ok()
            && std::fs::canonicalize(root)
                .ok()
                .and_then(|canonical_root| {
                    normalize_canonical_path(&canonical_root, cfg!(windows)).ok()
                })
                .is_some_and(|normalized_root| {
                    !is_broad_filesystem_root(&normalized_root)
                        && !is_home_directory(&normalized_root)
                        && normalized_target.starts_with(&normalized_root)
                })
    });

    if !contained {
        return Err(CoreError::NavigationBlocked(
            "file:// target escapes allowlisted directories".to_owned(),
        ));
    }

    let canonical_url = format_canonical_file_url(&normalized_target, cfg!(windows))?;
    Ok(ValidatedUrl(canonical_url))
}

/// Returns `true` if `raw` represents a Windows drive root such as `C:`, `C:/`, `C:\`, or `\\?\C:\`.
fn is_windows_drive_root_str(raw: &str) -> bool {
    let trimmed = raw.trim();
    let without_verbatim = trimmed.strip_prefix(r"\\?\").unwrap_or(trimmed);
    let stripped = without_verbatim.trim_end_matches(['/', '\\']);
    let bytes = stripped.as_bytes();
    bytes.len() == 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':'
}

/// Returns `true` if `path` refers to a filesystem root (`/` or Windows drive root).
pub(crate) fn is_broad_filesystem_root(path: &Path) -> bool {
    if let Some(raw) = path.to_str() {
        let trimmed = raw.trim();
        if trimmed == "~" || trimmed == "~/" || trimmed == r"~\" {
            return true;
        }
        if is_windows_drive_root_str(trimmed) {
            return true;
        }
    }

    let mut has_root_or_prefix = false;
    let mut has_normal = false;
    for component in path.components() {
        match component {
            Component::RootDir | Component::Prefix(_) => has_root_or_prefix = true,
            Component::Normal(_) => has_normal = true,
            Component::CurDir | Component::ParentDir => {}
        }
    }

    has_root_or_prefix && !has_normal
}

/// Returns `true` if `raw` targets a UNC share or Windows device namespace path.
fn is_unc_or_device_path(path: &Path) -> bool {
    path.to_str().is_some_and(|raw| {
        let trimmed = raw.trim();
        trimmed.starts_with(r"\\") || trimmed.starts_with("//")
    })
}

/// Normalizes a path lexically by stripping trailing separators and `.` components for equality checks.
fn normalize_lexical_for_compare(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for component in path.components() {
        if !matches!(component, Component::CurDir) {
            out.push(component.as_os_str());
        }
    }
    out
}

/// Collects candidate current-user home directory paths from standard environment variables.
fn current_user_home_dirs() -> Vec<PathBuf> {
    let mut homes = Vec::new();
    for key in ["HOME", "USERPROFILE"] {
        if let Some(val) = std::env::var_os(key)
            && !val.is_empty()
        {
            homes.push(PathBuf::from(val));
        }
    }
    if let (Some(drive), Some(home_path)) =
        (std::env::var_os("HOMEDRIVE"), std::env::var_os("HOMEPATH"))
        && !drive.is_empty()
        && !home_path.is_empty()
    {
        let mut combined = drive;
        combined.push(home_path);
        homes.push(PathBuf::from(combined));
    }
    homes
}

/// Returns `true` if `path` matches the current user's home directory (lexically or canonically).
fn is_home_directory(path: &Path) -> bool {
    let normalized = normalize_lexical_for_compare(path);
    let canonical = std::fs::canonicalize(path).ok();

    for home in current_user_home_dirs() {
        if normalize_lexical_for_compare(&home) == normalized {
            return true;
        }
        if let (Some(canon_path), Ok(canon_home)) = (&canonical, std::fs::canonicalize(&home))
            && canon_path == &canon_home
        {
            return true;
        }
    }
    false
}

/// Validates a single `navigation.allowed_file_roots` path fail-closed with redacted error messages.
pub(crate) fn validate_allowed_file_root(path: &Path) -> Result<(), CoreError> {
    if path.as_os_str().is_empty() || path.to_str().is_some_and(|s| s.trim().is_empty()) {
        return Err(CoreError::ConfigError(
            "navigation.allowed_file_roots must not contain empty paths".to_owned(),
        ));
    }

    if path.as_os_str().as_encoded_bytes().contains(&0) {
        return Err(CoreError::ConfigError(
            "navigation.allowed_file_roots must not contain NUL bytes".to_owned(),
        ));
    }

    if path
        .components()
        .any(|component| matches!(component, Component::ParentDir))
    {
        return Err(CoreError::ConfigError(
            "navigation.allowed_file_roots must not contain '..' traversal components".to_owned(),
        ));
    }

    if is_unc_or_device_path(path) {
        return Err(CoreError::ConfigError(
            "navigation.allowed_file_roots must not target UNC or device namespace paths"
                .to_owned(),
        ));
    }

    if is_broad_filesystem_root(path) || is_home_directory(path) {
        return Err(CoreError::ConfigError(
            "navigation.allowed_file_roots must not allow a filesystem root or home directory"
                .to_owned(),
        ));
    }

    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
        && let Ok(meta) = std::fs::symlink_metadata(parent)
        && meta.file_type().is_symlink()
    {
        return Err(CoreError::ConfigError(
            "navigation.allowed_file_roots parent directory must not be a symbolic link".to_owned(),
        ));
    }

    match std::fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(CoreError::ConfigError(
                    "navigation.allowed_file_roots must not contain symbolic links".to_owned(),
                ));
            }
            if !meta.is_dir() {
                return Err(CoreError::ConfigError(
                    "navigation.allowed_file_roots entries must reference directories".to_owned(),
                ));
            }
            if let Ok(canonical) = std::fs::canonicalize(path) {
                let normalized = normalize_canonical_path(&canonical, cfg!(windows))
                    .unwrap_or_else(|_| canonical.clone());
                if is_broad_filesystem_root(&normalized) || is_home_directory(&normalized) {
                    return Err(CoreError::ConfigError(
                        "navigation.allowed_file_roots must not resolve to a filesystem root or home directory"
                            .to_owned(),
                    ));
                }
            }
        }
        Err(err) if err.kind() == ErrorKind::NotFound => {}
        Err(_) => {
            return Err(CoreError::ConfigError(
                "navigation.allowed_file_roots entry could not be inspected safely".to_owned(),
            ));
        }
    }

    Ok(())
}

/// Returns `true` if `s` starts with an ASCII Windows drive prefix (`<letter>:/` or `<letter>:\`).
fn is_windows_drive_prefix(s: &str) -> bool {
    let bytes = s.as_bytes();
    bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && (bytes[2] == b'/' || bytes[2] == b'\\')
}

/// Parses the portion of a `file:` URL after the `file:` scheme into a local filesystem path.
///
/// Enforces fail-closed authority checks (only empty authority `file:///...` or exact
/// `file://localhost/...` are permitted), blocks UNC/network share and device namespace forms
/// (`file://server/share`, `file:////server/share`, `file://localhost//server/share`), and when
/// `windows_semantics` is `true`, enforces RFC 8089 Windows drive-letter paths (`/C:/...`).
pub(super) fn parse_file_url_path(
    after_scheme: &str,
    windows_semantics: bool,
) -> Result<String, CoreError> {
    let Some(rest) = after_scheme.strip_prefix("//") else {
        return Err(CoreError::NavigationBlocked(
            "file:// URL must use standard file:///path syntax".to_owned(),
        ));
    };

    let path_part = if rest.starts_with('/') {
        rest
    } else {
        let Some((authority, _)) = rest.split_once('/') else {
            return Err(CoreError::NavigationBlocked(
                "file:// URL must not specify a remote host".to_owned(),
            ));
        };
        if !authority.eq_ignore_ascii_case("localhost") {
            return Err(CoreError::NavigationBlocked(
                "file:// URL must not specify a remote host".to_owned(),
            ));
        }
        &rest[authority.len()..]
    };

    if path_part.starts_with("//") {
        return Err(CoreError::NavigationBlocked(
            "file:// URL must not target a UNC or network share path".to_owned(),
        ));
    }
    if path_part.contains(['?', '#', '\\', '\0']) {
        return Err(CoreError::NavigationBlocked(
            "file:// URL contains invalid path characters".to_owned(),
        ));
    }

    if windows_semantics {
        let stripped = path_part.strip_prefix('/').ok_or_else(|| {
            CoreError::NavigationBlocked(
                "file:// URL must use standard file:///C:/path syntax on Windows".to_owned(),
            )
        })?;
        if !is_windows_drive_prefix(stripped) {
            return Err(CoreError::NavigationBlocked(
                "file:// URL must specify an absolute Windows drive path".to_owned(),
            ));
        }
        // Reject additional colons after `<drive>:` to block NTFS Alternate Data Streams (ADS).
        if stripped[2..].contains(':') {
            return Err(CoreError::NavigationBlocked(
                "file:// URL contains invalid path characters".to_owned(),
            ));
        }
        return Ok(stripped.replace('/', "\\"));
    }

    Ok(path_part.to_owned())
}

/// Strips the Windows `\\?\` verbatim drive prefix while rejecting UNC and device namespace paths.
pub(super) fn strip_windows_verbatim_prefix(path: &str) -> Result<&str, CoreError> {
    if let Some(stripped) = path.strip_prefix(r"\\?\") {
        if stripped.len() >= 4 && stripped[..4].eq_ignore_ascii_case(r"UNC\") {
            return Err(CoreError::NavigationBlocked(
                "file:// target must not resolve to a UNC network path".to_owned(),
            ));
        }
        if !is_windows_drive_prefix(stripped) {
            return Err(CoreError::NavigationBlocked(
                "file:// target must resolve to a local drive path".to_owned(),
            ));
        }
        return Ok(stripped);
    }

    if path.starts_with(r"\\") || path.starts_with("//") {
        return Err(CoreError::NavigationBlocked(
            "file:// target must not resolve to a UNC network path".to_owned(),
        ));
    }

    Ok(path)
}

/// Normalizes a canonicalized filesystem path for consistent root containment checks.
fn normalize_canonical_path(path: &Path, windows_semantics: bool) -> Result<PathBuf, CoreError> {
    if !windows_semantics {
        return Ok(path.to_path_buf());
    }
    let path_str = path.to_str().ok_or_else(|| {
        CoreError::NavigationBlocked("file:// target path is not valid UTF-8".to_owned())
    })?;
    let stripped = strip_windows_verbatim_prefix(path_str)?;
    Ok(PathBuf::from(stripped))
}

/// Formats a normalized canonical filesystem path as a valid RFC 8089 `file:///` URL.
pub(super) fn format_canonical_file_url(
    path: &Path,
    windows_semantics: bool,
) -> Result<String, CoreError> {
    if !windows_semantics {
        return Ok(format!("file://{}", path.display()));
    }
    let path_str = path.to_str().ok_or_else(|| {
        CoreError::NavigationBlocked("file:// target path is not valid UTF-8".to_owned())
    })?;
    let stripped = strip_windows_verbatim_prefix(path_str)?;
    let normalized = stripped.replace('\\', "/");
    Ok(format!("file:///{normalized}"))
}
