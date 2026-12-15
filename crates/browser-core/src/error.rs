//! Structured error types returned by core browser domain operations.

use thiserror::Error;

use crate::tab::TabId;

/// Errors returned by core browser domain operations.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum CoreError {
    /// Requested tab does not exist in the active session.
    #[error("tab {0} not found")]
    TabNotFound(TabId),

    /// Failed to parse or serialize TOML configuration.
    #[error("configuration error: {0}")]
    ConfigError(String),

    /// Action was rejected because the handoff controller is waiting for human input.
    #[error("agent action blocked: browser is waiting for human intervention")]
    WaitingForHuman,

    /// Action was rejected by the taint firewall.
    #[error("taint firewall blocked action: {0}")]
    TaintBlocked(String),

    /// Invalid state transition requested.
    #[error("invalid state transition: {0}")]
    InvalidTransition(String),

    /// Navigation target was rejected by the URL/SSRF security policy.
    #[error("navigation blocked by policy: {0}")]
    NavigationBlocked(String),

    /// Failed to parse a `SKILL.md` manifest or frontmatter block.
    #[error("skill parse error: {0}")]
    SkillParseError(String),

    /// Action was blocked by a registered lifecycle hook.
    #[error("lifecycle hook blocked action: {0}")]
    HookBlocked(String),
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tab_id_display_writes_inner_u64() {
        assert_eq!(TabId(0).to_string(), "0");
        assert_eq!(TabId(42).to_string(), "42");
    }

    #[test]
    fn tab_not_found_error_omits_debug_wrapper_syntax() {
        for id in [TabId(0), TabId(42)] {
            let formatted = CoreError::TabNotFound(id).to_string();
            assert_eq!(formatted, format!("tab {} not found", id.0));
            assert!(!formatted.contains("TabId("));
        }
    }
}
