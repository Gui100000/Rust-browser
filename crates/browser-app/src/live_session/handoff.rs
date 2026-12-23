//! Desktop GUI safety-prompt handoff resolution bridge for [`super::BrowserAppSession`].

use browser_core::{
    ActorIdentity, AuditEventKind, AuditOutcome, AuditRecord, ControlMode, HandoffResolution,
    HandoffState, HumanAuthorizationDecision, HumanAuthorizationResponse, TrustLevel,
    redact_sensitive_text,
};
use browser_ui::{PreAuthDecisionCommand, PreAuthDecisionWithMessage};

use super::BrowserAppSession;

/// Pending async orchestrator handoff resolution captured while handling a desktop GUI safety
/// prompt and executed strictly after releasing the [`crate::BrowserApp`] mutex.
#[cfg_attr(
    not(all(
        feature = "gui-wgpu",
        not(any(target_os = "android", target_os = "ios"))
    )),
    allow(dead_code)
)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum AsyncHandoffResolutionRequest {
    /// Resolve the active async tab's `WaitingForHuman` pause using a granular pre-authorization
    /// decision (`Approve`/`AllowOnce`, `AllowTimes`, `AllowForSession`, `AllowPermanently`, or
    /// `Deny`).
    PreAuth {
        decision: PreAuthDecisionCommand,
        human_message: Option<String>,
        override_mode: Option<ControlMode>,
        rationale: String,
        session_id: String,
    },
    /// Resume the active async tab from `WaitingForHuman` (`TakeManualControl` with
    /// `Some(ControlMode::HumanGui)` or `ResumeAgent` with `None`).
    Resume {
        override_mode: Option<ControlMode>,
        rationale: String,
    },
}

impl BrowserAppSession {
    /// Forwards a desktop GUI safety-prompt resolution to the active tab in
    /// [`Self::async_orchestrator`], waking its parked [`agent_mcp::HandoffWaitGate`] and
    /// recording a redacted [`AuditRecord`] on the shared audit sink.
    ///
    /// Callers MUST invoke this method strictly after releasing the [`crate::BrowserApp`] mutex so
    /// lock-order deadlocks between `BrowserApp` and `AsyncSharedStateOrchestrator` cannot occur.
    #[cfg_attr(
        not(all(
            feature = "gui-wgpu",
            not(any(target_os = "android", target_os = "ios"))
        )),
        allow(dead_code)
    )]
    pub(crate) fn resolve_async_handoff_from_gui(
        &self,
        request: &AsyncHandoffResolutionRequest,
    ) -> Result<bool, String> {
        let Some(tab_id) = self.async_orchestrator.active_tab_id() else {
            return Ok(false);
        };
        if !matches!(
            self.async_orchestrator.tab_handoff_state(tab_id),
            Ok(HandoffState::WaitingForHuman { .. })
        ) {
            return Ok(false);
        }

        let (action_label, audit_outcome, redacted_rationale) = match request {
            AsyncHandoffResolutionRequest::PreAuth {
                decision,
                human_message,
                override_mode,
                rationale,
                session_id,
            } => {
                let payload = PreAuthDecisionWithMessage {
                    decision: *decision,
                    human_message: human_message.clone(),
                };
                let response = payload
                    .to_human_authorization_response(session_id.clone())
                    .map_err(|err| err.to_string())?;
                self.async_orchestrator
                    .resolve_handoff_with_response(tab_id, response, *override_mode)
                    .map_err(|err| err.to_string())?;
                let redacted = redact_sensitive_text(rationale.trim());
                let (label, outcome) = match decision {
                    PreAuthDecisionCommand::Deny => (
                        "deny",
                        AuditOutcome::Denied {
                            reason: if redacted.is_empty() {
                                "denied via desktop GUI".to_owned()
                            } else {
                                redacted.clone()
                            },
                        },
                    ),
                    PreAuthDecisionCommand::AllowOnce => ("approve_once", AuditOutcome::Approved),
                    PreAuthDecisionCommand::AllowTimes(_) => {
                        ("approve_times", AuditOutcome::Approved)
                    }
                    PreAuthDecisionCommand::AllowForSession => {
                        ("approve_session", AuditOutcome::Approved)
                    }
                    PreAuthDecisionCommand::AllowPermanently => {
                        ("approve_permanent", AuditOutcome::Approved)
                    }
                };
                (label, outcome, redacted)
            }
            AsyncHandoffResolutionRequest::Resume {
                override_mode,
                rationale,
            } => {
                let redacted = redact_sensitive_text(rationale.trim());
                if let Some(mode) = *override_mode {
                    self.async_orchestrator
                        .resolve_handoff_with_response(
                            tab_id,
                            HumanAuthorizationResponse {
                                decision: HumanAuthorizationDecision::AllowOnce,
                                human_message: None,
                            },
                            Some(mode),
                        )
                        .map_err(|err| err.to_string())?;
                    ("take_manual_control", AuditOutcome::Approved, redacted)
                } else {
                    self.async_orchestrator
                        .resolve_handoff(tab_id, HandoffResolution::Approved, None)
                        .map_err(|err| err.to_string())?;
                    ("resume_agent", AuditOutcome::Approved, redacted)
                }
            }
        };

        let summary = if redacted_rationale.is_empty() {
            format!(
                "desktop GUI safety prompt resolved async handoff ({action_label}) on tab {}",
                tab_id.0
            )
        } else {
            format!(
                "desktop GUI safety prompt resolved async handoff ({action_label}) on tab {}: {redacted_rationale}",
                tab_id.0
            )
        };
        let audit_record = AuditRecord::new(
            ActorIdentity::Human,
            TrustLevel::UserDirect,
            AuditEventKind::HandoffResolved,
            audit_outcome,
            summary,
        )
        .with_tab_id(tab_id);
        self.async_orchestrator.audit_sink().record(audit_record);

        Ok(true)
    }
}
