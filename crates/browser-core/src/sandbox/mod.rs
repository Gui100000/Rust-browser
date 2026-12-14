//! Pure-Rust WASI sandbox and desktop-gated terminal boundary abstractions.
//!
//! This module defines the cross-device execution boundaries for `browser-core` without
//! depending on concrete Wasm runtimes, OS process APIs, or GUI toolkits:
//!
//! - [`WasiResourceLimits`], [`WasiExecutionRequest`], [`WasiExecutionResult`], and
//!   [`WasiSandbox`] provide deterministic fuel-, memory-, timeout-, and virtual-directory-scoped
//!   WASI execution contracts that run uniformly across Desktop, Tablet, and Phone targets.
//! - [`NoopWasiSandbox`] and [`PolicyCheckingWasiSandbox`] provide deterministic reference
//!   implementations for testing and policy enforcement.
//! - [`TerminalCommandRequest`], [`TerminalCommandResult`], [`TerminalApprovalToken`], and
//!   [`TerminalBackend`] define the desktop-only native terminal boundary guarded by a
//!   non-forgeable human approval token.
//! - [`SandboxExecutionPolicy`] fails closed across device form factors and [`TrustLevel`]
//!   taint boundaries: [`SandboxTarget::TerminalCommand`] is unconditionally denied on
//!   [`crate::device::DeviceFormFactor::Tablet`] and [`crate::device::DeviceFormFactor::Phone`] (directing callers to
//!   [`SandboxTarget::WasiSandbox`]), [`TrustLevel::UntrustedWebContent`] is always denied
//!   from terminal execution even when strict mode is disabled, and
//!   [`TrustLevel::ExternalToolOutput`] always requires explicit human approval
//!   (`WaitingForHuman` + Zero-Token Sleep) before minting a [`TerminalApprovalToken`].

mod policy;
mod terminal;
mod wasi;

#[cfg(test)]
mod tests;

use crate::error::CoreError;
use crate::taint::TrustLevel;

pub use self::policy::{SandboxDecision, SandboxExecutionPolicy, SandboxTarget};
pub use self::terminal::{
    DEFAULT_TERMINAL_OUTPUT_CAP_BYTES, DEFAULT_TERMINAL_TIMEOUT_MS, DisabledTerminalBackend,
    MAX_TERMINAL_OUTPUT_CAP_BYTES, MAX_TERMINAL_TIMEOUT_MS, PolicyCheckingTerminalBackend,
    TerminalApprovalToken, TerminalBackend, TerminalCommandRequest, TerminalCommandResult,
    mint_terminal_approval_from_human,
};
pub use self::wasi::{
    DEFAULT_WASI_FUEL_BUDGET, DEFAULT_WASI_MEMORY_BYTES, DEFAULT_WASI_TIMEOUT_MS,
    MAX_WASI_FUEL_BUDGET, MAX_WASI_MEMORY_BYTES, MAX_WASI_TIMEOUT_MS, MAX_WASI_VIRTUAL_DIRS,
    NoopWasiSandbox, PolicyCheckingWasiSandbox, WasiExecutionRequest, WasiExecutionResult,
    WasiResourceLimits, WasiSandbox,
};

/// Sensitive host OS root prefixes that must never be exposed as WASI virtual directories.
const FORBIDDEN_HOST_ROOTS: &[&str] = &[
    "/etc",
    "/proc",
    "/sys",
    "/dev",
    "/root",
    "/boot",
    "/bin",
    "/sbin",
    "/usr",
    "/lib",
    "/lib64",
    "/var",
    "/home",
    "/users",
    "/windows",
    "/system",
    "/library",
    "/applications",
    "/volumes",
];

const fn default_untrusted_trust() -> TrustLevel {
    TrustLevel::UntrustedWebContent
}

/// Validates a single capability-scoped virtual directory path.
///
/// Rejects empty paths, NUL bytes, ASCII control characters, `..` traversal segments,
/// backslashes, `~` home expansion, `:` drive/scheme prefixes, bare `"/"`, and sensitive
/// host OS root prefixes.
fn validate_virtual_dir(dir: &str) -> Result<(), CoreError> {
    let trimmed = dir.trim();
    if trimmed.is_empty() {
        return Err(CoreError::ConfigError(
            "WASI allowed_virtual_dirs entry must not be empty".to_owned(),
        ));
    }
    if dir.contains('\0') {
        return Err(CoreError::ConfigError(
            "WASI allowed_virtual_dirs entry must not contain NUL bytes".to_owned(),
        ));
    }
    if dir.chars().any(char::is_control) {
        return Err(CoreError::ConfigError(
            "WASI allowed_virtual_dirs entry must not contain control characters".to_owned(),
        ));
    }
    if dir.contains("..") {
        return Err(CoreError::ConfigError(
            "WASI allowed_virtual_dirs entry must not contain '..' traversal sequences".to_owned(),
        ));
    }
    if dir.contains('\\') {
        return Err(CoreError::ConfigError(
            "WASI allowed_virtual_dirs entry must use POSIX '/' separators without backslashes"
                .to_owned(),
        ));
    }
    if dir.contains('~') {
        return Err(CoreError::ConfigError(
            "WASI allowed_virtual_dirs entry must not contain '~' host home expansion".to_owned(),
        ));
    }
    if dir.contains(':') {
        return Err(CoreError::ConfigError(
            "WASI allowed_virtual_dirs entry must not contain ':' drive letters or URI schemes"
                .to_owned(),
        ));
    }
    if trimmed == "/" || trimmed.starts_with("//") {
        return Err(CoreError::ConfigError(
            "WASI allowed_virtual_dirs entry must not grant host root '/' or UNC paths".to_owned(),
        ));
    }

    let is_absolute = trimmed.starts_with('/');
    let segments: Vec<&str> = trimmed
        .split('/')
        .filter(|seg| !seg.is_empty() && *seg != ".")
        .collect();

    if segments.is_empty() {
        return Err(CoreError::ConfigError(if is_absolute {
            "WASI allowed_virtual_dirs entry must not grant host root '/' or UNC paths".to_owned()
        } else {
            "WASI allowed_virtual_dirs entry must not resolve to current directory '.'".to_owned()
        }));
    }

    if is_absolute {
        let normalized = format!("/{}", segments.join("/"));
        let lower = normalized.to_ascii_lowercase();
        for forbidden in FORBIDDEN_HOST_ROOTS {
            if lower == *forbidden
                || lower
                    .strip_prefix(forbidden)
                    .is_some_and(|rest| rest.starts_with('/'))
            {
                return Err(CoreError::ConfigError(format!(
                    "WASI allowed_virtual_dirs entry escapes into forbidden host path '{forbidden}'"
                )));
            }
        }
    }

    Ok(())
}

/// Validates that a string contains no NUL bytes.
fn reject_nul_bytes(value: &str, field_name: &str) -> Result<(), CoreError> {
    if value.contains('\0') {
        return Err(CoreError::ConfigError(format!(
            "{field_name} must not contain NUL bytes"
        )));
    }
    Ok(())
}

/// Truncates a string to at most `max_bytes` along a valid UTF-8 character boundary.
///
/// Returns `(truncated_string, was_truncated)`.
fn truncate_utf8_bytes(s: String, max_bytes: usize) -> (String, bool) {
    if s.len() <= max_bytes {
        return (s, false);
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    let mut out = s;
    out.truncate(end);
    (out, true)
}
