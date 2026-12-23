//! Deterministic risk assessment, pre-authorization evaluation, direct human prompt resolution,
//! and grant revocation for [`BrowserApp`].

use std::collections::BTreeSet;

use browser_core::action_log::{
    ActionActorSegment, ActionOutcome, ActionSeverity, BrowserActionLogEntry,
};
use browser_core::authorization::{
    ActionRiskLevel, AgentOAuthCookieVault, AuthorizationRiskAssessment, PreAuthorizationDecision,
    PreAuthorizationScope, assess_action_risk,
};
use browser_core::{
    ActionSensitivity, ActorIdentity, AuditEventKind, AuditOutcome, AuditRecord, CoreError,
    TabManager, TrustLevel, redact_sensitive_text,
};
use browser_ui::safety_prompt::{PreAuthDecisionCommand, PreAuthRiskDetails, SafetyPromptModel};

#[cfg(doc)]
use browser_core::authorization::PreAuthorizationStore;

use super::{PendingPreAuthRequest, PreAuthRequest, PreAuthResolutionOutcome};
use crate::BrowserApp;

impl BrowserApp {
    /// Deterministically scores a candidate browser or agent action (`0..=100`) using
    /// [`browser_core::authorization::assess_action_risk`].
    #[must_use]
    pub fn assess_action_risk(
        &self,
        origin: &str,
        action_kind: &str,
        sensitivity: ActionSensitivity,
        source_trust: TrustLevel,
    ) -> AuthorizationRiskAssessment {
        assess_action_risk(origin, action_kind, sensitivity, source_trust)
    }

    /// Returns `true` when a pending pre-authorization request is currently awaiting human
    /// resolution.
    #[must_use]
    pub const fn has_pending_pre_auth(&self) -> bool {
        self.pending_pre_auth.is_some()
    }

    /// Returns the structured [`PreAuthRiskDetails`] from the active pre-authorization safety
    /// prompt in [`browser_ui::HeadlessUiShell`], if one is currently open.
    #[must_use]
    pub fn pending_pre_auth_details(&self) -> Option<&PreAuthRiskDetails> {
        self.ui
            .active_safety_prompt()
            .and_then(|prompt| prompt.pre_auth_details.as_ref())
    }

    /// Evaluates a proposed agent action against [`PreAuthorizationStore`] using the active
    /// browser session ID.
    ///
    /// - When [`PreAuthorizationDecision::RequiresHumanApproval`] is returned, constructs a
    ///   [`SafetyPromptModel::from_pre_authorization`] populated with structured
    ///   [`PreAuthRiskDetails`], opens it in [`browser_ui::HeadlessUiShell`], and stores the
    ///   pending context for [`Self::resolve_pre_auth_decision`].
    /// - Records redacted entries to both the non-pausable [`browser_core::AuditSink`] and the
    ///   user-facing [`browser_core::action_log::BrowserActionLogStore`].
    ///
    /// # Errors
    /// Returns [`CoreError`] if the underlying [`PreAuthorizationStore`] lock is poisoned.
    pub fn evaluate_agent_action_pre_auth(
        &mut self,
        request: PreAuthRequest,
    ) -> Result<PreAuthorizationDecision, CoreError> {
        let session_id = self.tabs.session_id().0.clone();
        let active_tab_id = self.tabs.active_tab().map(|tab| tab.id);
        let decision = self
            .orchestrator
            .pre_authorization_store()
            .evaluate_and_consume(
                &request.origin,
                &request.action_kind,
                request.sensitivity,
                request.source_trust,
                request.actor.as_deref(),
                Some(session_id.as_str()),
            )?;

        let redacted_origin = redact_sensitive_text(&request.origin);
        let redacted_action = redact_sensitive_text(&request.action_kind);
        let actor = self.actor_for_trust(request.source_trust);
        let log_segment = match request.source_trust {
            TrustLevel::UserDirect | TrustLevel::TrustedSystem => ActionActorSegment::Human,
            TrustLevel::ExternalToolOutput | TrustLevel::UntrustedWebContent => {
                ActionActorSegment::AiAgent
            }
        };

        let (audit_outcome, severity, log_outcome, error_code, summary) = match &decision {
            PreAuthorizationDecision::Allowed {
                grant_id,
                remaining_uses,
            } => (
                AuditOutcome::Allowed,
                ActionSeverity::Info,
                ActionOutcome::Succeeded,
                None,
                format!(
                    "pre_auth allowed action={redacted_action} origin={redacted_origin} grant_id={grant_id} remaining_uses={remaining_uses:?}"
                ),
            ),
            PreAuthorizationDecision::RequiresHumanApproval { assessment } => {
                let prompt = SafetyPromptModel::from_pre_authorization_with_agent_message(
                    assessment,
                    request.action_summary.clone(),
                    request.taint_source.clone(),
                    request.allow_times_count,
                    request.agent_message.as_deref(),
                )?;
                self.pending_pre_auth = Some(PendingPreAuthRequest {
                    request: request.clone(),
                    assessment: assessment.clone(),
                });
                self.ui.open_safety_prompt(prompt);
                (
                    AuditOutcome::HumanApprovalRequired,
                    ActionSeverity::Warning,
                    ActionOutcome::WaitingForHuman,
                    None,
                    format!(
                        "pre_auth approval required action={redacted_action} origin={redacted_origin} risk={} score={} sensitivity={:?}",
                        assessment.level, assessment.score, request.sensitivity
                    ),
                )
            }
            PreAuthorizationDecision::Denied { reason } => {
                let redacted_reason = redact_sensitive_text(reason);
                (
                    AuditOutcome::Denied {
                        reason: redacted_reason.clone(),
                    },
                    ActionSeverity::Blocked,
                    ActionOutcome::DeniedByPolicy,
                    Some("PRE_AUTH_DENIED"),
                    format!(
                        "pre_auth denied action={redacted_action} origin={redacted_origin} reason={redacted_reason}"
                    ),
                )
            }
        };

        let mut audit = AuditRecord::new(
            actor,
            request.source_trust,
            AuditEventKind::SensitiveAction,
            audit_outcome,
            summary.clone(),
        );
        if let Some(tab_id) = active_tab_id {
            audit = audit.with_tab_id(tab_id);
        }
        self.orchestrator.audit_sink().record(audit);

        let mut entry = BrowserActionLogEntry::new(
            log_segment,
            format!("pre_auth.{}", request.action_kind),
            summary,
            severity,
            log_outcome,
        )
        .with_session_id(&session_id)
        .with_target(&request.origin)
        .with_trust_level(request.source_trust)
        .with_tag("pre_auth");
        if let Some(code) = error_code {
            entry = entry.with_error_code(code);
        }
        if let Some(actor_id) = &request.actor {
            entry = entry.with_actor_id(actor_id);
        }
        if let Some(tab_id) = active_tab_id {
            entry = entry.with_tab_id(tab_id.0);
        }
        self.record_action_log(entry);

        Ok(decision)
    }

    /// Resolves the currently active granular pre-authorization safety prompt with `decision`
    /// (`Deny`, `AllowOnce`, `AllowTimes(n)`, `AllowForSession`, or `AllowPermanently`).
    ///
    /// Strictly enforces [`TrustLevel::UserDirect`]: any non-human caller fails closed with
    /// [`CoreError::TaintBlocked`] without dismissing the prompt or minting a grant.
    /// Records redacted entries to both [`browser_core::AuditSink`] and
    /// [`browser_core::action_log::BrowserActionLogStore`].
    ///
    /// # Errors
    /// - Returns [`CoreError::TaintBlocked`] if `approver_trust != TrustLevel::UserDirect`.
    /// - Returns [`CoreError::ConfigError`] if no pre-authorization prompt is pending or if
    ///   `human_rationale` is empty when minting a grant.
    pub fn resolve_pre_auth_decision(
        &mut self,
        decision: PreAuthDecisionCommand,
        approver_trust: TrustLevel,
        human_rationale: &str,
    ) -> Result<PreAuthResolutionOutcome, CoreError> {
        let active_tab_id = self.tabs.active_tab().map(|tab| tab.id);
        let session_id = self.tabs.session_id().0.clone();

        if approver_trust != TrustLevel::UserDirect {
            let reason =
                "only direct local human users (TrustLevel::UserDirect) may resolve pre-authorization prompts"
                    .to_owned();
            let mut audit = AuditRecord::new(
                self.actor_for_trust(approver_trust),
                approver_trust,
                AuditEventKind::SensitiveAction,
                AuditOutcome::Denied {
                    reason: reason.clone(),
                },
                format!("pre_auth resolution blocked: trust={approver_trust:?}"),
            );
            if let Some(tab_id) = active_tab_id {
                audit = audit.with_tab_id(tab_id);
            }
            self.orchestrator.audit_sink().record(audit);

            let mut entry = BrowserActionLogEntry::new(
                ActionActorSegment::AiAgent,
                "pre_auth.resolve",
                format!("Blocked non-human pre-auth resolution (trust={approver_trust:?})"),
                ActionSeverity::Blocked,
                ActionOutcome::DeniedByPolicy,
            )
            .with_session_id(&session_id)
            .with_error_code("PRE_AUTH_TAINT_BLOCKED")
            .with_trust_level(approver_trust)
            .with_tag("pre_auth");
            if let Some(tab_id) = active_tab_id {
                entry = entry.with_tab_id(tab_id.0);
            }
            self.record_action_log(entry);
            return Err(CoreError::TaintBlocked(reason));
        }

        let Some(pending) = self.pending_pre_auth.clone() else {
            return Err(CoreError::ConfigError(
                "no active pre-authorization prompt is pending".to_owned(),
            ));
        };

        let redacted_origin = redact_sensitive_text(&pending.request.origin);
        let redacted_action = redact_sensitive_text(&pending.request.action_kind);
        let redacted_rationale = redact_sensitive_text(human_rationale.trim());

        match decision.to_grant_duration(session_id.clone()) {
            None => {
                // PreAuthDecisionCommand::Deny
                self.pending_pre_auth = None;
                let _ = self.ui.resolve_pre_auth_prompt(decision);
                let reason = if redacted_rationale.is_empty() {
                    "Denied by human operator".to_owned()
                } else {
                    redacted_rationale
                };
                let summary = format!(
                    "pre_auth human decision=deny action={redacted_action} origin={redacted_origin} reason={reason}"
                );
                let mut audit = AuditRecord::new(
                    ActorIdentity::Human,
                    TrustLevel::UserDirect,
                    AuditEventKind::SensitiveAction,
                    AuditOutcome::Denied {
                        reason: reason.clone(),
                    },
                    summary.clone(),
                );
                if let Some(tab_id) = active_tab_id {
                    audit = audit.with_tab_id(tab_id);
                }
                self.orchestrator.audit_sink().record(audit);

                let mut entry = BrowserActionLogEntry::new(
                    ActionActorSegment::Human,
                    "pre_auth.deny",
                    summary,
                    ActionSeverity::Info,
                    ActionOutcome::DeniedByPolicy,
                )
                .with_session_id(&session_id)
                .with_target(&pending.request.origin)
                .with_trust_level(TrustLevel::UserDirect)
                .with_tag("pre_auth");
                if let Some(tab_id) = active_tab_id {
                    entry = entry.with_tab_id(tab_id.0);
                }
                self.record_action_log(entry);

                Ok(PreAuthResolutionOutcome::Denied { reason })
            }
            Some(duration) => {
                let scope = PreAuthorizationScope::new(
                    pending.request.origin.clone(),
                    pending.request.action_kind.clone(),
                    pending.request.actor.clone(),
                )?;
                let max_risk_level: ActionRiskLevel = pending.assessment.level;
                let grant = self.orchestrator.pre_authorization_store().grant(
                    TrustLevel::UserDirect,
                    scope,
                    duration,
                    max_risk_level,
                    human_rationale,
                )?;
                self.pending_pre_auth = None;
                let _ = self.ui.resolve_pre_auth_prompt(decision);

                let summary = format!(
                    "pre_auth human decision={decision:?} grant_id={} action={redacted_action} origin={redacted_origin} max_risk={} rationale={redacted_rationale}",
                    grant.grant_id, grant.max_risk_level
                );
                let mut audit = AuditRecord::new(
                    ActorIdentity::Human,
                    TrustLevel::UserDirect,
                    AuditEventKind::SensitiveAction,
                    AuditOutcome::Allowed,
                    summary.clone(),
                );
                if let Some(tab_id) = active_tab_id {
                    audit = audit.with_tab_id(tab_id);
                }
                self.orchestrator.audit_sink().record(audit);

                let mut entry = BrowserActionLogEntry::new(
                    ActionActorSegment::Human,
                    "pre_auth.grant",
                    summary,
                    ActionSeverity::Info,
                    ActionOutcome::Succeeded,
                )
                .with_session_id(&session_id)
                .with_target(&pending.request.origin)
                .with_trust_level(TrustLevel::UserDirect)
                .with_tag("pre_auth");
                if let Some(tab_id) = active_tab_id {
                    entry = entry.with_tab_id(tab_id.0);
                }
                self.record_action_log(entry);

                Ok(PreAuthResolutionOutcome::Granted { grant })
            }
        }
    }

    fn record_human_pre_auth_revocation(&mut self, action_name: &str, summary: String) {
        let active_tab_id = self.tabs.active_tab().map(|tab| tab.id);
        let mut audit = AuditRecord::new(
            ActorIdentity::Human,
            TrustLevel::UserDirect,
            AuditEventKind::SensitiveAction,
            AuditOutcome::Allowed,
            summary.clone(),
        );
        if let Some(tab_id) = active_tab_id {
            audit = audit.with_tab_id(tab_id);
        }
        self.orchestrator.audit_sink().record(audit);

        let mut entry = BrowserActionLogEntry::new(
            ActionActorSegment::Human,
            action_name,
            summary,
            ActionSeverity::Info,
            ActionOutcome::Succeeded,
        )
        .with_session_id(self.tabs.session_id().0.clone())
        .with_trust_level(TrustLevel::UserDirect)
        .with_tag("pre_auth");
        if let Some(tab_id) = active_tab_id {
            entry = entry.with_tab_id(tab_id.0);
        }
        self.record_action_log(entry);
    }

    /// Revokes an existing pre-authorization grant by `grant_id`, wipes any cookies bound to that
    /// grant in [`Self::oauth_cookie_vault`], and records redacted audit and action log entries.
    ///
    /// # Errors
    /// Returns [`CoreError`] if the store or vault lock is poisoned.
    pub fn revoke_pre_authorization(&mut self, grant_id: &str) -> Result<bool, CoreError> {
        let revoked = self
            .orchestrator
            .pre_authorization_store()
            .revoke(grant_id)?;
        let revoked_cookies = self.oauth_cookie_vault.revoke_cookies_for_grant(grant_id)?;

        let redacted_id = redact_sensitive_text(grant_id);
        let summary = format!(
            "pre_auth revoked grant_id={redacted_id} existed={revoked} cookies_revoked={revoked_cookies}"
        );
        self.record_human_pre_auth_revocation("pre_auth.revoke", summary);
        Ok(revoked)
    }

    /// Revokes every active pre-authorization grant, wipes all grant-bound cookies in
    /// [`Self::oauth_cookie_vault`] without clearing registered OAuth clients, and records
    /// redacted audit and action log entries. Returns `(revoked_grants, revoked_cookies)`.
    ///
    /// # Errors
    /// Returns [`CoreError`] if the store or vault lock is poisoned.
    pub fn revoke_all_pre_authorizations(&mut self) -> Result<(usize, usize), CoreError> {
        let grants = self.orchestrator.pre_authorization_store().list_grants()?;
        let mut revoked_grants = 0usize;
        let mut cookie_grant_ids: BTreeSet<String> = BTreeSet::new();

        for grant in &grants {
            if grant.is_active()
                && self
                    .orchestrator
                    .pre_authorization_store()
                    .revoke(&grant.grant_id)?
            {
                revoked_grants += 1;
            }
            cookie_grant_ids.insert(grant.grant_id.clone());
        }
        for cookie in self.oauth_cookie_vault.list_authorized_cookies()? {
            cookie_grant_ids.insert(cookie.bound_grant_id);
        }

        let mut revoked_cookies = 0usize;
        for grant_id in cookie_grant_ids {
            revoked_cookies += self
                .oauth_cookie_vault
                .revoke_cookies_for_grant(&grant_id)?;
        }

        let summary = format!(
            "pre_auth revoked_all grants_revoked={revoked_grants} cookies_revoked={revoked_cookies}"
        );
        self.record_human_pre_auth_revocation("pre_auth.revoke_all", summary);
        Ok((revoked_grants, revoked_cookies))
    }
}
