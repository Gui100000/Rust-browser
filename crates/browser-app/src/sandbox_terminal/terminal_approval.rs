//! Desktop-gated HITL terminal approval request and resolution workflows for [`BrowserApp`].

use browser_core::{
    ActorIdentity, AuditEventKind, AuditOutcome, AuditRecord, CoreError, HandoffReason,
    HandoffResolution, HandoffState, TabId, TabManager, TabState, TerminalApprovalToken,
    TerminalCommandRequest, mint_terminal_approval_from_human, redact_sensitive_text,
};
use browser_ui::UiShell;

#[cfg(doc)]
use crate::AppHostTarget;
use crate::BrowserApp;
#[cfg(doc)]
use browser_core::TrustLevel;

use super::{PendingTerminalApproval, format_terminal_approval_prompt};

impl BrowserApp {
    /// Evaluates desktop terminal policy for `request` and, when permitted on Desktop,
    /// transitions [`agent_mcp::SharedStateOrchestrator`] into [`HandoffState::WaitingForHuman`]
    /// (Zero-Token Sleep) so the human operator can approve or deny execution before minting a
    /// [`TerminalApprovalToken`].
    ///
    /// Unconditionally denies execution on:
    /// - [`AppHostTarget::Android`] and [`AppHostTarget::Ios`] (directing callers to `WasiSandbox`),
    /// - `--no-default-features` builds without `desktop-profiles` (directing callers to `WasiSandbox`),
    /// - [`browser_core::DeviceFormFactor::Tablet`] and [`browser_core::DeviceFormFactor::Phone`]
    ///   (directing callers to `WasiSandbox`), and
    /// - [`TrustLevel::UntrustedWebContent`].
    ///
    /// Always records a redacted [`AuditRecord`] to the non-pausable [`browser_core::AuditSink`].
    ///
    /// # Errors
    /// Returns [`CoreError::ConfigError`] if `request` fails validation, or
    /// [`CoreError::TaintBlocked`] if host target, feature gate, form factor, or trust level
    /// unconditionally denies terminal execution.
    pub fn request_terminal_approval(
        &mut self,
        tab_id: TabId,
        request: &TerminalCommandRequest,
    ) -> Result<(), CoreError> {
        let actor = self.actor_for_trust(request.trust);
        if let Err(err) = request.validate() {
            let audit = AuditRecord::new(
                actor,
                request.trust,
                AuditEventKind::SensitiveAction,
                AuditOutcome::Error {
                    message: err.to_string(),
                },
                format!(
                    "terminal_approval_request invalid program={} host={:?}",
                    request.program, self.host_target
                ),
            )
            .with_tab_id(tab_id);
            self.orchestrator.audit_sink().record(audit);
            return Err(err);
        }

        if let Err(reason) = self.check_terminal_boundary_allowed(request) {
            let audit = AuditRecord::new(
                actor,
                request.trust,
                AuditEventKind::SensitiveAction,
                AuditOutcome::Denied {
                    reason: reason.clone(),
                },
                format!(
                    "terminal_approval_request denied program={} host={:?} form_factor={:?}",
                    request.program,
                    self.host_target,
                    self.ui.layout().form_factor
                ),
            )
            .with_tab_id(tab_id);
            self.orchestrator.audit_sink().record(audit);
            return Err(CoreError::TaintBlocked(reason));
        }

        let redacted_args: Vec<String> = request
            .args
            .iter()
            .map(|arg| redact_sensitive_text(arg))
            .collect();
        let command_digest = request.normalized_command_digest();
        let command_digest_hex = request.normalized_command_digest_hex();
        let prompt = format_terminal_approval_prompt(
            &request.program,
            &redacted_args,
            request.env.len(),
            &command_digest_hex,
        );

        self.pending_terminal_approval = Some(PendingTerminalApproval {
            tab_id,
            command_digest,
        });
        self.orchestrator
            .trigger_human_handoff(tab_id, HandoffReason::UserRequested, &prompt);
        let _ = self.tabs.set_tab_state(tab_id, TabState::WaitingForHuman);
        self.ui.sync_handoff(self.orchestrator.handoff().state());
        self.ui.sync_tabs(&self.tabs.list_tabs());

        let audit = AuditRecord::new(
            actor,
            request.trust,
            AuditEventKind::HandoffTriggered,
            AuditOutcome::HumanApprovalRequired,
            format!(
                "terminal_approval_requested program={} args={redacted_args:?} sha256={command_digest_hex}",
                request.program
            ),
        )
        .with_tab_id(tab_id);
        self.orchestrator.audit_sink().record(audit);

        Ok(())
    }

    /// Resolves a pending human terminal approval decision with `resolution`, synchronizing
    /// [`agent_mcp::SharedStateOrchestrator`] and [`browser_ui::HeadlessUiShell`], recording a
    /// non-pausable redacted [`AuditEventKind::HandoffResolved`] record, and minting a
    /// non-forgeable [`TerminalApprovalToken`] via [`mint_terminal_approval_from_human`] only when
    /// the orchestrator is in [`HandoffState::WaitingForHuman`], a matching pending terminal
    /// approval exists for `(tab_id, request)`, `resolution` is [`HandoffResolution::Approved`],
    /// and all boundary checks pass.
    ///
    /// Clears any recorded pending terminal approval on every resolution path.
    ///
    /// # Errors
    /// Returns [`CoreError::ConfigError`] if `request` fails validation, or
    /// [`CoreError::TaintBlocked`] if handoff is not waiting for human approval, no matching
    /// pending terminal approval exists for `(tab_id, request)`, policy denies terminal execution,
    /// or `resolution` is not [`HandoffResolution::Approved`].
    pub fn resolve_terminal_approval(
        &mut self,
        resolution: HandoffResolution,
        tab_id: TabId,
        request: &TerminalCommandRequest,
    ) -> Result<TerminalApprovalToken, CoreError> {
        let pending = self.pending_terminal_approval.take();
        let is_waiting = matches!(
            self.orchestrator.handoff().state(),
            HandoffState::WaitingForHuman { .. }
        );

        if !is_waiting {
            let reason =
                "cannot resolve terminal approval when handoff is not WaitingForHuman".to_owned();
            let audit = AuditRecord::new(
                ActorIdentity::Human,
                request.trust,
                AuditEventKind::HandoffResolved,
                AuditOutcome::Denied {
                    reason: reason.clone(),
                },
                format!(
                    "terminal_approval_resolved denied program={} reason=not_waiting_for_human",
                    request.program
                ),
            )
            .with_tab_id(tab_id);
            self.orchestrator.audit_sink().record(audit);
            return Err(CoreError::TaintBlocked(reason));
        }

        let Some(pending) = pending else {
            let reason = "no pending terminal approval request to resolve".to_owned();
            let audit = AuditRecord::new(
                ActorIdentity::Human,
                request.trust,
                AuditEventKind::HandoffResolved,
                AuditOutcome::Denied {
                    reason: reason.clone(),
                },
                format!(
                    "terminal_approval_resolved denied program={} reason=no_pending_approval",
                    request.program
                ),
            )
            .with_tab_id(tab_id);
            self.orchestrator.audit_sink().record(audit);
            return Err(CoreError::TaintBlocked(reason));
        };

        if let Err(err) = request.validate() {
            let _ = self
                .orchestrator
                .resolve_handoff(HandoffResolution::Cancelled, None);
            let _ = self.tabs.set_tab_state(pending.tab_id, TabState::Ready);
            self.ui.sync_handoff(self.orchestrator.handoff().state());
            self.ui.sync_tabs(&self.tabs.list_tabs());
            return Err(err);
        }

        let actual_digest = request.normalized_command_digest();
        let actual_digest_hex = request.normalized_command_digest_hex();
        if pending.tab_id != tab_id || pending.command_digest != actual_digest {
            let reason = if pending.tab_id != tab_id {
                format!(
                    "pending terminal approval is bound to {:?}, not {:?}",
                    pending.tab_id, tab_id
                )
            } else {
                "terminal approval request does not match pending prompted command digest"
                    .to_owned()
            };
            let _ = self.orchestrator.resolve_handoff(
                HandoffResolution::Denied {
                    reason: Some(reason.clone()),
                },
                None,
            );
            let _ = self.tabs.set_tab_state(pending.tab_id, TabState::Ready);
            self.ui.sync_handoff(self.orchestrator.handoff().state());
            self.ui.sync_tabs(&self.tabs.list_tabs());
            let audit = AuditRecord::new(
                ActorIdentity::Human,
                request.trust,
                AuditEventKind::HandoffResolved,
                AuditOutcome::Denied {
                    reason: reason.clone(),
                },
                format!(
                    "terminal_approval_resolved denied program={} sha256={actual_digest_hex} reason=pending_mismatch",
                    request.program
                ),
            )
            .with_tab_id(tab_id);
            self.orchestrator.audit_sink().record(audit);
            return Err(CoreError::TaintBlocked(reason));
        }

        let _ = self.orchestrator.resolve_handoff(resolution.clone(), None);
        let _ = self.tabs.set_tab_state(tab_id, TabState::Ready);
        self.ui.sync_handoff(self.orchestrator.handoff().state());
        self.ui.sync_tabs(&self.tabs.list_tabs());

        if let Err(reason) = self.check_terminal_boundary_allowed(request) {
            let audit = AuditRecord::new(
                ActorIdentity::Human,
                request.trust,
                AuditEventKind::HandoffResolved,
                AuditOutcome::Denied {
                    reason: reason.clone(),
                },
                format!(
                    "terminal_approval_resolved denied program={} host={:?} form_factor={:?}",
                    request.program,
                    self.host_target,
                    self.ui.layout().form_factor
                ),
            )
            .with_tab_id(tab_id);
            self.orchestrator.audit_sink().record(audit);
            return Err(CoreError::TaintBlocked(reason));
        }

        let minted = mint_terminal_approval_from_human(&resolution, tab_id, request);
        let outcome = match &minted {
            Ok(_) => AuditOutcome::Allowed,
            Err(CoreError::TaintBlocked(reason)) => AuditOutcome::Denied {
                reason: reason.clone(),
            },
            Err(err) => AuditOutcome::Error {
                message: err.to_string(),
            },
        };
        let audit = AuditRecord::new(
            ActorIdentity::Human,
            request.trust,
            AuditEventKind::HandoffResolved,
            outcome,
            format!(
                "terminal_approval_resolved program={} sha256={actual_digest_hex} approved={}",
                request.program,
                minted.is_ok()
            ),
        )
        .with_tab_id(tab_id);
        self.orchestrator.audit_sink().record(audit);

        minted
    }
}
