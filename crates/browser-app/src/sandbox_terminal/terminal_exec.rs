//! Desktop-gated native terminal command execution workflow for [`BrowserApp`].

use browser_core::{
    AuditEventKind, AuditOutcome, AuditRecord, CoreError, TabManager, TerminalApprovalToken,
    TerminalCommandRequest, TerminalCommandResult, redact_sensitive_text,
};
use browser_ui::UiShell;

#[cfg(doc)]
use crate::AppHostTarget;
use crate::BrowserApp;
#[cfg(doc)]
use browser_core::{HandoffResolution, HandoffState, TrustLevel};

impl BrowserApp {
    /// Executes a desktop-gated native terminal command through [`browser_core::TerminalBackend`]
    /// after enforcing host target, compile-time feature gate, form factor, taint isolation, and a
    /// non-forgeable [`TerminalApprovalToken`] minted from [`HandoffResolution::Approved`].
    ///
    /// - Unconditionally denies [`AppHostTarget::Android`] / [`AppHostTarget::Ios`],
    ///   `--no-default-features` builds without `desktop-profiles`, and
    ///   [`browser_core::DeviceFormFactor::Tablet`] / [`browser_core::DeviceFormFactor::Phone`]
    ///   (directing callers to `WasiSandbox`).
    /// - Unconditionally denies [`TrustLevel::UntrustedWebContent`].
    /// - When `approval` is `None` on a permitted Desktop target, enters
    ///   [`HandoffState::WaitingForHuman`] via [`Self::request_terminal_approval`] and returns
    ///   [`CoreError::WaitingForHuman`].
    /// - Always logs a redacted [`AuditRecord`] to the non-pausable [`browser_core::AuditSink`].
    ///
    /// # Errors
    /// Returns [`CoreError::ConfigError`] if `request` is invalid, [`CoreError::WaitingForHuman`]
    /// if `approval` is `None`, or [`CoreError::TaintBlocked`] if policy denies execution or
    /// `approval` fails verification.
    pub fn run_terminal_command(
        &mut self,
        request: TerminalCommandRequest,
        approval: Option<TerminalApprovalToken>,
    ) -> Result<TerminalCommandResult, CoreError> {
        let actor = self.actor_for_trust(request.trust);
        let active_tab_id = self.tabs.active_tab().map(|tab| tab.id);

        if let Err(err) = request.validate() {
            let mut audit = AuditRecord::new(
                actor,
                request.trust,
                AuditEventKind::SensitiveAction,
                AuditOutcome::Error {
                    message: err.to_string(),
                },
                format!(
                    "terminal_command invalid program={} host={:?}",
                    request.program, self.host_target
                ),
            );
            if let Some(tab_id) = active_tab_id {
                audit = audit.with_tab_id(tab_id);
            }
            self.orchestrator.audit_sink().record(audit);
            return Err(err);
        }

        if let Err(reason) = self.check_terminal_boundary_allowed(&request) {
            let mut audit = AuditRecord::new(
                actor,
                request.trust,
                AuditEventKind::SensitiveAction,
                AuditOutcome::Denied {
                    reason: reason.clone(),
                },
                format!(
                    "terminal_command denied program={} host={:?} form_factor={:?}",
                    request.program,
                    self.host_target,
                    self.ui.layout().form_factor
                ),
            );
            if let Some(tab_id) = active_tab_id {
                audit = audit.with_tab_id(tab_id);
            }
            self.orchestrator.audit_sink().record(audit);
            return Err(CoreError::TaintBlocked(reason));
        }

        let Some(active_tab_id) = active_tab_id else {
            let reason = "cannot execute terminal command without an active tab".to_owned();
            let audit = AuditRecord::new(
                actor,
                request.trust,
                AuditEventKind::SensitiveAction,
                AuditOutcome::Denied {
                    reason: reason.clone(),
                },
                format!(
                    "terminal_command denied program={} reason=no_active_tab",
                    request.program
                ),
            );
            self.orchestrator.audit_sink().record(audit);
            return Err(CoreError::TaintBlocked(reason));
        };

        let Some(token) = approval else {
            self.request_terminal_approval(active_tab_id, &request)?;
            return Err(CoreError::WaitingForHuman);
        };

        let command_digest_hex = request.normalized_command_digest_hex();
        let redacted_args: Vec<String> = request
            .args
            .iter()
            .map(|arg| redact_sensitive_text(arg))
            .collect();

        let result = token.verify(active_tab_id, &request).and_then(|()| {
            self.orchestrator
                .terminal_backend()
                .execute_command(active_tab_id, &request, token)
        });

        let (outcome, summary) = match &result {
            Ok(res) => (
                AuditOutcome::Allowed,
                format!(
                    "terminal_command program={} args={redacted_args:?} sha256={command_digest_hex} exit_code={} truncated={}",
                    request.program, res.exit_code, res.truncated
                ),
            ),
            Err(CoreError::TaintBlocked(reason)) => (
                AuditOutcome::Denied {
                    reason: reason.clone(),
                },
                format!(
                    "terminal_command denied program={} args={redacted_args:?} sha256={command_digest_hex}",
                    request.program
                ),
            ),
            Err(CoreError::WaitingForHuman) => (
                AuditOutcome::HumanApprovalRequired,
                format!(
                    "terminal_command awaiting_human program={} sha256={command_digest_hex}",
                    request.program
                ),
            ),
            Err(err) => (
                AuditOutcome::Error {
                    message: err.to_string(),
                },
                format!(
                    "terminal_command error program={} sha256={command_digest_hex}",
                    request.program
                ),
            ),
        };

        let audit = AuditRecord::new(
            actor,
            request.trust,
            AuditEventKind::SensitiveAction,
            outcome,
            summary,
        )
        .with_tab_id(active_tab_id);
        self.orchestrator.audit_sink().record(audit);

        result
    }
}
