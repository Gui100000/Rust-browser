//! Profile directory path safety validation.

use std::fs;
use std::path::{Component, Path};

use browser_core::CoreError;

const fn is_bidi_or_control_char(ch: char) -> bool {
    ch.is_control()
        || matches!(
            ch,
            '\u{061C}' | '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}'
        )
}

/// Validates that `path` is a safe profile directory path without traversal, NUL bytes,
/// control/bidirectional characters, symlinks, or non-directory targets.
///
/// # Errors
/// Returns [`CoreError::ConfigError`] if validation fails.
pub fn validate_profile_dir(path: &Path) -> Result<(), CoreError> {
    if path.as_os_str().is_empty() {
        return Err(CoreError::ConfigError(
            "profile directory path must not be empty".to_owned(),
        ));
    }
    if path.as_os_str().as_encoded_bytes().contains(&0) {
        return Err(CoreError::ConfigError(
            "profile directory path must not contain NUL bytes".to_owned(),
        ));
    }
    if let Some(as_str) = path.to_str() {
        if as_str.trim().is_empty() {
            return Err(CoreError::ConfigError(
                "profile directory path must not be whitespace-only".to_owned(),
            ));
        }
        if as_str.chars().any(is_bidi_or_control_char) {
            return Err(CoreError::ConfigError(
                "profile directory path must not contain control or bidirectional override characters"
                    .to_owned(),
            ));
        }
    }
    if path
        .components()
        .any(|component| matches!(component, Component::ParentDir))
    {
        return Err(CoreError::ConfigError(
            "profile directory path must not contain parent directory traversal ('..')".to_owned(),
        ));
    }
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err(CoreError::ConfigError(
                "profile directory path must not be a symbolic link".to_owned(),
            ));
        }
        if !meta.is_dir() {
            return Err(CoreError::ConfigError(format!(
                "profile directory '{}' exists and is not a directory",
                path.display()
            )));
        }
    }
    Ok(())
}
