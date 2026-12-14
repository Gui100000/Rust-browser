use serde::{Deserialize, Serialize};

use super::terminal::{
    TerminalApprovalToken, TerminalCommandRequest, mint_terminal_approval_from_human,
};
use super::wasi::{WasiExecutionRequest, WasiResourceLimits};
use crate::device::DeviceFormFactor;
use crate::error::CoreError;
use crate::handoff::HandoffResolution;
use crate::tab::TabId;
use crate::taint::TrustLevel;

/// Execution boundary target evaluated by [`SandboxExecutionPolicy`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SandboxTarget {
    /// Cross-device Pure-Rust WASI/WebAssembly sandbox (Desktop, Tablet, Phone).
    WasiSandbox,
    /// Desktop-only native terminal command boundary (denied on Tablet and Phone).
    TerminalCommand,
}

/// Decision returned by [`SandboxExecutionPolicy`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "decision", rename_all = "snake_case")]
pub enum SandboxDecision {
    /// Execution is permitted under the evaluated policy.
    Allow,
    /// Execution must pause for explicit human approval (`WaitingForHuman` + Zero-Token Sleep).
    RequireHumanApproval {
        /// Explanation for why human approval is required.
        reason: String,
    },
    /// Execution is unconditionally denied by policy.
    Deny {
        /// Explanation for why execution was denied.
        reason: String,
    },
}

/// Fail-closed Pure-Rust policy evaluator governing [`SandboxTarget::WasiSandbox`] and
/// desktop-gated [`SandboxTarget::TerminalCommand`] boundaries.
///
/// # Security Invariants
///
/// - [`SandboxTarget::WasiSandbox`] is permitted across [`DeviceFormFactor::Desktop`],
///   [`DeviceFormFactor::Tablet`], and [`DeviceFormFactor::Phone`].
/// - [`SandboxTarget::TerminalCommand`] is **unconditionally denied** on
///   [`DeviceFormFactor::Tablet`] and [`DeviceFormFactor::Phone`], directing callers to
///   [`SandboxTarget::WasiSandbox`].
/// - [`TrustLevel::UntrustedWebContent`] is **always denied** for
///   [`SandboxTarget::TerminalCommand`], even when `strict == false`.
/// - [`TrustLevel::ExternalToolOutput`] **always requires human approval**
///   (`WaitingForHuman` + Zero-Token Sleep) before minting a [`TerminalApprovalToken`].
///
/// # Examples
///
/// ```
/// use browser_core::{
///     DeviceFormFactor, SandboxDecision, SandboxExecutionPolicy, SandboxTarget, TrustLevel,
/// };
///
/// let policy = SandboxExecutionPolicy::default();
/// assert_eq!(
///     policy.evaluate(
///         DeviceFormFactor::Phone,
///         SandboxTarget::WasiSandbox,
///         TrustLevel::ExternalToolOutput,
///     ),
///     SandboxDecision::Allow
/// );
/// assert!(matches!(
///     policy.evaluate(
///         DeviceFormFactor::Phone,
///         SandboxTarget::TerminalCommand,
///         TrustLevel::UserDirect,
///     ),
///     SandboxDecision::Deny { .. }
/// ));
/// assert!(matches!(
///     policy.evaluate(
///         DeviceFormFactor::Desktop,
///         SandboxTarget::TerminalCommand,
///         TrustLevel::UntrustedWebContent,
///     ),
///     SandboxDecision::Deny { .. }
/// ));
/// assert!(matches!(
///     policy.evaluate(
///         DeviceFormFactor::Desktop,
///         SandboxTarget::TerminalCommand,
///         TrustLevel::ExternalToolOutput,
///     ),
///     SandboxDecision::RequireHumanApproval { .. }
/// ));
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SandboxExecutionPolicy {
    strict: bool,
    allow_desktop_terminal: bool,
}

impl Default for SandboxExecutionPolicy {
    fn default() -> Self {
        Self {
            strict: true,
            allow_desktop_terminal: true,
        }
    }
}

impl SandboxExecutionPolicy {
    /// Creates a new [`SandboxExecutionPolicy`].
    ///
    /// Even with `strict = false`, fail-closed invariants remain enforced:
    /// `TerminalCommand` is unconditionally denied on Tablet/Phone and for
    /// [`TrustLevel::UntrustedWebContent`], and [`TrustLevel::ExternalToolOutput`] still
    /// requires human approval.
    #[must_use]
    pub const fn new(strict: bool) -> Self {
        Self {
            strict,
            allow_desktop_terminal: true,
        }
    }

    /// Configures whether native terminal commands are permitted on [`DeviceFormFactor::Desktop`].
    #[must_use]
    pub const fn with_desktop_terminal(mut self, enabled: bool) -> Self {
        self.allow_desktop_terminal = enabled;
        self
    }

    /// Returns whether the policy is operating in strict mode.
    #[must_use]
    pub const fn is_strict(&self) -> bool {
        self.strict
    }

    /// Returns whether desktop terminal execution is enabled by policy.
    #[must_use]
    pub const fn allows_desktop_terminal(&self) -> bool {
        self.allow_desktop_terminal
    }

    /// Evaluates whether `trust` may invoke `target` on `form_factor`.
    #[must_use]
    pub fn evaluate(
        &self,
        form_factor: DeviceFormFactor,
        target: SandboxTarget,
        trust: TrustLevel,
    ) -> SandboxDecision {
        match target {
            SandboxTarget::WasiSandbox => match form_factor {
                DeviceFormFactor::Desktop | DeviceFormFactor::Tablet | DeviceFormFactor::Phone => {
                    SandboxDecision::Allow
                }
            },
            SandboxTarget::TerminalCommand => {
                match form_factor {
                    DeviceFormFactor::Tablet | DeviceFormFactor::Phone => {
                        return SandboxDecision::Deny {
                            reason: "native terminal execution is unconditionally denied on tablet and phone devices; use WasiSandbox instead"
                                .to_owned(),
                        };
                    }
                    DeviceFormFactor::Desktop => {}
                }

                if !self.allow_desktop_terminal {
                    return SandboxDecision::Deny {
                        reason: "native terminal execution is disabled by policy; use WasiSandbox instead"
                            .to_owned(),
                    };
                }

                match trust {
                    TrustLevel::UntrustedWebContent => SandboxDecision::Deny {
                        reason: "untrusted web content is unconditionally denied from executing terminal commands"
                            .to_owned(),
                    },
                    TrustLevel::ExternalToolOutput => SandboxDecision::RequireHumanApproval {
                        reason: if self.strict {
                            "strict sandbox policy requires explicit human approval (WaitingForHuman / Zero-Token Sleep) before minting a TerminalApprovalToken for external tool output"
                                .to_owned()
                        } else {
                            "sandbox policy requires explicit human approval (WaitingForHuman / Zero-Token Sleep) before minting a TerminalApprovalToken for external tool output"
                                .to_owned()
                        },
                    },
                    TrustLevel::UserDirect | TrustLevel::TrustedSystem => SandboxDecision::Allow,
                }
            }
        }
    }

    /// Validates and evaluates a [`WasiExecutionRequest`] with its [`WasiResourceLimits`].
    ///
    /// Untrusted web content requesting capability-scoped virtual directory mounts requires
    /// human approval even inside WASI; pure compute WASI modules with no virtual directory
    /// mounts are allowed across Desktop, Tablet, and Phone.
    ///
    /// # Errors
    /// Returns [`CoreError::ConfigError`] if `limits` or `request` fail validation.
    pub fn evaluate_wasi(
        &self,
        form_factor: DeviceFormFactor,
        request: &WasiExecutionRequest,
        limits: &WasiResourceLimits,
    ) -> Result<SandboxDecision, CoreError> {
        limits.validate()?;
        request.validate()?;
        if request.trust == TrustLevel::UntrustedWebContent
            && !limits.allowed_virtual_dirs.is_empty()
        {
            return Ok(SandboxDecision::RequireHumanApproval {
                reason: "untrusted web content requesting WASI virtual directory access requires human approval"
                    .to_owned(),
            });
        }
        Ok(self.evaluate(form_factor, SandboxTarget::WasiSandbox, request.trust))
    }

    /// Validates and evaluates a [`TerminalCommandRequest`] on `form_factor`.
    ///
    /// # Errors
    /// Returns [`CoreError::ConfigError`] if `request` fails validation.
    pub fn evaluate_terminal(
        &self,
        form_factor: DeviceFormFactor,
        request: &TerminalCommandRequest,
    ) -> Result<SandboxDecision, CoreError> {
        request.validate()?;
        Ok(self.evaluate(form_factor, SandboxTarget::TerminalCommand, request.trust))
    }

    /// Mints a non-forgeable [`TerminalApprovalToken`] from an explicit [`HandoffResolution`].
    ///
    /// Delegates to [`mint_terminal_approval_from_human`].
    ///
    /// # Errors
    /// Returns [`CoreError::ConfigError`] if `request` is invalid, or [`CoreError::TaintBlocked`]
    /// if `request.trust` is [`TrustLevel::UntrustedWebContent`] or `resolution` is not
    /// [`HandoffResolution::Approved`].
    pub fn mint_terminal_approval_from_human(
        resolution: &HandoffResolution,
        tab_id: TabId,
        request: &TerminalCommandRequest,
    ) -> Result<TerminalApprovalToken, CoreError> {
        mint_terminal_approval_from_human(resolution, tab_id, request)
    }

    /// Enforces `form_factor` and desktop terminal policy before minting a
    /// [`TerminalApprovalToken`] from `resolution`.
    ///
    /// # Errors
    /// Returns [`CoreError::TaintBlocked`] if `form_factor` is not [`DeviceFormFactor::Desktop`],
    /// desktop terminal is disabled, `request.trust` is [`TrustLevel::UntrustedWebContent`], or
    /// `resolution` is not [`HandoffResolution::Approved`]. Returns [`CoreError::ConfigError`]
    /// if `request` is invalid.
    pub fn authorize_terminal_with_human(
        &self,
        form_factor: DeviceFormFactor,
        resolution: &HandoffResolution,
        tab_id: TabId,
        request: &TerminalCommandRequest,
    ) -> Result<TerminalApprovalToken, CoreError> {
        if let SandboxDecision::Deny { reason } = self.evaluate_terminal(form_factor, request)? {
            return Err(CoreError::TaintBlocked(reason));
        }
        mint_terminal_approval_from_human(resolution, tab_id, request)
    }
}
