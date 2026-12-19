//! Granular pre-authorization, deterministic risk safety prompts, and zeroizing agent
//! OAuth/cookie vault wiring for [`BrowserApp`].

use agent_mcp::{AgentError, HandoffResolutionReceipt, McpServerInterface};
use browser_core::action_log::{
    ActionActorSegment, ActionOutcome, ActionSeverity, BrowserActionLogEntry,
};
use browser_core::authorization::{
    ActionRiskLevel, AgentOAuthCookieVault, AuthorizationRequest, AuthorizationRiskAssessment,
    AuthorizedCookieMetadata, OAuthClientRegistration, OAuthClientSummary,
    PreAuthorizationDecision, PreAuthorizationGrant, PreAuthorizationScope, PreAuthorizationStore,
    SecretCookieValue, SecretOAuthClientSecret, ZeroizingOAuthCookieVault, assess_action_risk,
    sanitize_auth_message,
};
use browser_core::{
    ActionSensitivity, ActorIdentity, AuditEventKind, AuditOutcome, AuditRecord, CoreError,
    HandoffState, TabManager, TabState, TaintDecision, TrustLevel, VaultAccessOutcome,
    redact_sensitive_text,
};
use browser_ui::UiShell;
use browser_ui::safety_prompt::{
    PreAuthDecisionCommand, PreAuthDecisionWithMessage, PreAuthRiskDetails, SafetyPromptModel,
};
use serde::{Deserialize, Serialize};

use crate::BrowserApp;

/// Structured candidate action submitted for granular pre-authorization evaluation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PreAuthRequest {
    /// Target origin or domain associated with the action (e.g., `"https://shop.example"`).
    pub origin: String,
    /// Canonical action kind (e.g., `"form.submit"`, `"oauth.token_exchange"`).
    pub action_kind: String,
    /// Security sensitivity category of the proposed action.
    pub sensitivity: ActionSensitivity,
    /// Provenance [`TrustLevel`] of the entity initiating the action.
    pub source_trust: TrustLevel,
    /// Optional actor identifier (e.g., `"planner-agent-1"`).
    pub actor: Option<String>,
    /// Human-readable description displayed in the modal pre-authorization prompt.
    pub action_summary: String,
    /// Optional taint provenance source label (e.g., `"dom:form#checkout"`).
    pub taint_source: Option<String>,
    /// Default count offered by the `Allow N Times` button (clamped to `>= 1`).
    pub allow_times_count: u32,
    /// Optional sanitized **Agent -> Human** message (up to 1,000 chars) explaining context or
    /// proposed alternatives if denied.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_message: Option<String>,
}

impl PreAuthRequest {
    /// Creates a new [`PreAuthRequest`] with a default `allow_times_count` of `5`.
    #[must_use]
    pub fn new(
        origin: impl Into<String>,
        action_kind: impl Into<String>,
        sensitivity: ActionSensitivity,
        source_trust: TrustLevel,
        action_summary: impl Into<String>,
    ) -> Self {
        Self {
            origin: origin.into(),
            action_kind: action_kind.into(),
            sensitivity,
            source_trust,
            actor: None,
            action_summary: action_summary.into(),
            taint_source: None,
            allow_times_count: 5,
            agent_message: None,
        }
    }

    /// Attaches an optional actor identifier scoped to this authorization request.
    #[must_use]
    pub fn with_actor(mut self, actor: impl Into<String>) -> Self {
        self.actor = Some(actor.into());
        self
    }

    /// Attaches an optional taint provenance source label.
    #[must_use]
    pub fn with_taint_source(mut self, taint_source: impl Into<String>) -> Self {
        self.taint_source = Some(taint_source.into());
        self
    }

    /// Overrides the default count offered by the `Allow N Times` prompt button.
    #[must_use]
    pub const fn with_allow_times_count(mut self, count: u32) -> Self {
        self.allow_times_count = count;
        self
    }

    /// Sanitizes and attaches an optional **Agent -> Human** message (up to
    /// [`browser_core::MAX_AUTH_MESSAGE_CHARS`] chars).
    ///
    /// # Errors
    /// Returns [`CoreError::ConfigError`] if `message` exceeds 1,000 chars after sanitization.
    pub fn with_agent_message(mut self, message: impl AsRef<str>) -> Result<Self, CoreError> {
        self.agent_message = Some(sanitize_auth_message(message.as_ref())?);
        Ok(self)
    }
}

/// Structured outcome produced when resolving a pre-authorization prompt and/or active human
/// handoff with a [`PreAuthDecisionWithMessage`] (all 5 decision variants + optional 1,000-char
/// Human -> Agent message).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PreAuthWithMessageResolutionOutcome {
    /// Granular human decision applied (`Deny`, `AllowOnce`, `AllowTimes`, `AllowForSession`,
    /// or `AllowPermanently`).
    pub decision: PreAuthDecisionCommand,
    /// Optional validated & sanitized **Human -> Agent** message (up to 1,000 chars).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub human_message: Option<String>,
    /// Newly minted [`PreAuthorizationGrant`] when a pending pre-authorization request was
    /// approved (`None` when denied or when only resolving a handoff pause).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grant: Option<PreAuthorizationGrant>,
    /// Completed [`HandoffResolutionReceipt`] when the orchestrator was paused in
    /// [`HandoffState::WaitingForHuman`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub handoff_receipt: Option<HandoffResolutionReceipt>,
}

/// Outcome returned when a human operator resolves an active pre-authorization safety prompt.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum PreAuthResolutionOutcome {
    /// Operator denied the proposed action (fail-closed default).
    Denied {
        /// Redacted human reason or default denial explanation.
        reason: String,
    },
    /// Operator minted a granular [`PreAuthorizationGrant`] stored in [`PreAuthorizationStore`].
    Granted {
        /// Newly created human pre-authorization grant.
        grant: PreAuthorizationGrant,
    },
}

/// Internal context retained while a granular pre-authorization [`SafetyPromptModel`] is open.
#[derive(Debug, Clone)]
pub(crate) struct PendingPreAuthRequest {
    pub request: PreAuthRequest,
    pub assessment: AuthorizationRiskAssessment,
}

impl BrowserApp {
    /// Returns a shared reference to the unified [`PreAuthorizationStore`] shared between
    /// [`BrowserApp`] and [`agent_mcp::SharedStateOrchestrator`].
    #[must_use]
    pub const fn pre_authorization_store(&self) -> &PreAuthorizationStore {
        self.orchestrator.pre_authorization_store()
    }

    /// Returns a shared reference to the dedicated zero-on-drop [`ZeroizingOAuthCookieVault`].
    #[must_use]
    pub const fn oauth_cookie_vault(&self) -> &ZeroizingOAuthCookieVault {
        &self.oauth_cookie_vault
    }

    fn guard_oauth_vault<T, Op>(
        &self,
        trust: TrustLevel,
        op: Op,
    ) -> Result<VaultAccessOutcome<T>, CoreError>
    where
        Op: FnOnce(&ZeroizingOAuthCookieVault) -> Result<T, CoreError>,
    {
        if trust == TrustLevel::UntrustedWebContent {
            return Err(CoreError::TaintBlocked(
                "untrusted web content is unconditionally denied access to OAuth secrets and authorized cookies"
                    .to_owned(),
            ));
        }

        match self
            .orchestrator
            .taint_firewall()
            .evaluate(trust, ActionSensitivity::CredentialAccess)
        {
            TaintDecision::Allow => op(&self.oauth_cookie_vault).map(VaultAccessOutcome::Allowed),
            TaintDecision::RequireHumanApproval { reason } => {
                Ok(VaultAccessOutcome::RequireHumanApproval { reason })
            }
            TaintDecision::Deny { reason } => Err(CoreError::TaintBlocked(reason)),
        }
    }

    /// Registers an OAuth client and its zeroizing `client_secret` in [`Self::oauth_cookie_vault`]
    /// behind fail-closed [`Self::taint_firewall`] enforcement.
    ///
    /// # Errors
    /// Returns [`CoreError::TaintBlocked`] if `trust` is denied credential access, or
    /// [`CoreError::ConfigError`] if registration validation fails.
    pub fn register_oauth_client(
        &self,
        trust: TrustLevel,
        registration: OAuthClientRegistration,
        client_secret: SecretOAuthClientSecret,
    ) -> Result<VaultAccessOutcome<()>, CoreError> {
        self.guard_oauth_vault(trust, |vault| {
            #[cfg(feature = "persistence")]
            self.persist_oauth_client_if_attached(&registration, &client_secret)?;
            vault.register_oauth_client(registration, client_secret)
        })
    }

    /// Stores a grant-bound authorized cookie in [`Self::oauth_cookie_vault`] behind fail-closed
    /// [`Self::taint_firewall`] enforcement.
    ///
    /// # Errors
    /// Returns [`CoreError::TaintBlocked`] if `trust` is denied credential access, or
    /// [`CoreError::ConfigError`] if cookie metadata fails validation.
    pub fn store_authorized_cookie(
        &self,
        trust: TrustLevel,
        metadata: AuthorizedCookieMetadata,
        value: SecretCookieValue,
    ) -> Result<VaultAccessOutcome<()>, CoreError> {
        self.guard_oauth_vault(trust, |vault| {
            #[cfg(feature = "persistence")]
            self.persist_authorized_cookie_if_attached(&metadata, &value)?;
            vault.store_authorized_cookie(metadata, value)
        })
    }

    /// Retrieves a grant-bound authorized cookie value only if `trust` passes
    /// [`Self::taint_firewall`] AND its associated grant in [`Self::pre_authorization_store`] is
    /// still active.
    ///
    /// # Errors
    /// Returns [`CoreError::TaintBlocked`] if `trust` is denied credential access or the bound
    /// grant is no longer active.
    pub fn get_authorized_cookie_if_grant_active(
        &self,
        trust: TrustLevel,
        cookie_id: &str,
    ) -> Result<VaultAccessOutcome<Option<SecretCookieValue>>, CoreError> {
        self.guard_oauth_vault(trust, |vault| {
            let Some(meta) = vault
                .list_authorized_cookies()?
                .into_iter()
                .find(|entry| entry.cookie_id == cookie_id)
            else {
                return Ok(None);
            };
            if !self
                .orchestrator
                .pre_authorization_store()
                .is_grant_active(&meta.bound_grant_id)?
            {
                return Err(CoreError::TaintBlocked(format!(
                    "authorized cookie '{cookie_id}' is bound to inactive or revoked grant '{}'",
                    meta.bound_grant_id
                )));
            }
            vault.get_authorized_cookie_value(cookie_id)
        })
    }

    /// Lists metadata-only [`OAuthClientSummary`] entries from [`Self::oauth_cookie_vault`]
    /// without exposing raw `client_secret` bytes.
    ///
    /// # Errors
    /// Returns [`CoreError`] if the vault lock is poisoned.
    pub fn list_oauth_clients(&self) -> Result<Vec<OAuthClientSummary>, CoreError> {
        self.oauth_cookie_vault.list_oauth_clients()
    }

    /// Lists metadata-only [`AuthorizedCookieMetadata`] entries from [`Self::oauth_cookie_vault`]
    /// without exposing raw cookie value bytes.
    ///
    /// # Errors
    /// Returns [`CoreError`] if the vault lock is poisoned.
    pub fn list_authorized_cookies(&self) -> Result<Vec<AuthorizedCookieMetadata>, CoreError> {
        self.oauth_cookie_vault.list_authorized_cookies()
    }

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

        match &decision {
            PreAuthorizationDecision::Allowed {
                grant_id,
                remaining_uses,
            } => {
                let summary = format!(
                    "pre_auth allowed action={redacted_action} origin={redacted_origin} grant_id={grant_id} remaining_uses={remaining_uses:?}"
                );
                let mut audit = AuditRecord::new(
                    actor,
                    request.source_trust,
                    AuditEventKind::SensitiveAction,
                    AuditOutcome::Allowed,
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
                    ActionSeverity::Info,
                    ActionOutcome::Succeeded,
                )
                .with_session_id(&session_id)
                .with_target(&request.origin)
                .with_trust_level(request.source_trust)
                .with_tag("pre_auth");
                if let Some(actor_id) = &request.actor {
                    entry = entry.with_actor_id(actor_id);
                }
                if let Some(tab_id) = active_tab_id {
                    entry = entry.with_tab_id(tab_id.0);
                }
                self.record_action_log(entry);
            }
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

                let summary = format!(
                    "pre_auth approval required action={redacted_action} origin={redacted_origin} risk={} score={} sensitivity={:?}",
                    assessment.level, assessment.score, request.sensitivity
                );
                let mut audit = AuditRecord::new(
                    actor,
                    request.source_trust,
                    AuditEventKind::SensitiveAction,
                    AuditOutcome::HumanApprovalRequired,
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
                    ActionSeverity::Warning,
                    ActionOutcome::WaitingForHuman,
                )
                .with_session_id(&session_id)
                .with_target(&request.origin)
                .with_trust_level(request.source_trust)
                .with_tag("pre_auth");
                if let Some(actor_id) = &request.actor {
                    entry = entry.with_actor_id(actor_id);
                }
                if let Some(tab_id) = active_tab_id {
                    entry = entry.with_tab_id(tab_id.0);
                }
                self.record_action_log(entry);
            }
            PreAuthorizationDecision::Denied { reason } => {
                let redacted_reason = redact_sensitive_text(reason);
                let summary = format!(
                    "pre_auth denied action={redacted_action} origin={redacted_origin} reason={redacted_reason}"
                );
                let mut audit = AuditRecord::new(
                    actor,
                    request.source_trust,
                    AuditEventKind::SensitiveAction,
                    AuditOutcome::Denied {
                        reason: redacted_reason,
                    },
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
                    ActionSeverity::Blocked,
                    ActionOutcome::DeniedByPolicy,
                )
                .with_session_id(&session_id)
                .with_target(&request.origin)
                .with_error_code("PRE_AUTH_DENIED")
                .with_trust_level(request.source_trust)
                .with_tag("pre_auth");
                if let Some(actor_id) = &request.actor {
                    entry = entry.with_actor_id(actor_id);
                }
                if let Some(tab_id) = active_tab_id {
                    entry = entry.with_tab_id(tab_id.0);
                }
                self.record_action_log(entry);
            }
        }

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
        let mut audit = AuditRecord::new(
            ActorIdentity::Human,
            TrustLevel::UserDirect,
            AuditEventKind::SensitiveAction,
            AuditOutcome::Allowed,
            summary.clone(),
        );
        if let Some(tab_id) = self.tabs.active_tab().map(|tab| tab.id) {
            audit = audit.with_tab_id(tab_id);
        }
        self.orchestrator.audit_sink().record(audit);

        let mut entry = BrowserActionLogEntry::new(
            ActionActorSegment::Human,
            "pre_auth.revoke",
            summary,
            ActionSeverity::Info,
            ActionOutcome::Succeeded,
        )
        .with_session_id(self.tabs.session_id().0.clone())
        .with_trust_level(TrustLevel::UserDirect)
        .with_tag("pre_auth");
        if let Some(tab_id) = self.tabs.active_tab().map(|tab| tab.id) {
            entry = entry.with_tab_id(tab_id.0);
        }
        self.record_action_log(entry);

        Ok(revoked)
    }

    /// Evaluates a bidirectional [`AuthorizationRequest`] (carrying an optional 1,000-char
    /// `agent_message`) through [`agent_mcp::SharedStateOrchestrator::evaluate_authorization_request`].
    ///
    /// When [`PreAuthorizationDecision::RequiresHumanApproval`] is returned, opens a
    /// [`SafetyPromptModel`] populated with the sanitized `agent_message` and retains pending
    /// context for [`Self::handle_pre_auth_decision_with_message`].
    ///
    /// # Errors
    /// Returns [`AgentError`] if authorization evaluation or `agent_message` validation fails.
    pub fn evaluate_authorization_request(
        &mut self,
        request: &AuthorizationRequest,
        action_summary: impl Into<String>,
        taint_source: Option<String>,
        allow_times_count: u32,
    ) -> Result<PreAuthorizationDecision, AgentError> {
        let mut scoped_request = request.clone();
        if scoped_request.session_id.is_none() {
            scoped_request.session_id = Some(self.tabs.session_id().0.clone());
        }
        let decision = self
            .orchestrator
            .evaluate_authorization_request(&scoped_request)?;

        if let PreAuthorizationDecision::RequiresHumanApproval { assessment } = &decision {
            let summary = action_summary.into();
            let prompt = SafetyPromptModel::from_pre_authorization_with_agent_message(
                assessment,
                summary.clone(),
                taint_source.clone(),
                allow_times_count,
                scoped_request.agent_message(),
            )
            .map_err(AgentError::Core)?;
            let mut pre_auth_req = PreAuthRequest::new(
                scoped_request.origin.clone(),
                scoped_request.action_kind.clone(),
                scoped_request.sensitivity,
                scoped_request.source_trust,
                summary,
            )
            .with_allow_times_count(allow_times_count);
            if let Some(actor) = scoped_request.actor.clone() {
                pre_auth_req = pre_auth_req.with_actor(actor);
            }
            if let Some(taint) = taint_source {
                pre_auth_req = pre_auth_req.with_taint_source(taint);
            }
            pre_auth_req.agent_message = scoped_request.agent_message.clone();
            self.pending_pre_auth = Some(PendingPreAuthRequest {
                request: pre_auth_req,
                assessment: assessment.clone(),
            });
            self.ui.open_safety_prompt(prompt);
        }

        self.sync_action_log_viewer();
        Ok(decision)
    }

    /// Opens a [`SafetyPromptModel`] in [`browser_ui::HeadlessUiShell`] for the active tab's
    /// pending [`agent_mcp::HandoffTicket`] (or pending MCP elicitation), surfacing any incoming
    /// sanitized `agent_message` (up to 1,000 chars) onto the safety prompt.
    ///
    /// Returns `None` if no active handoff ticket or pending elicitation exists.
    pub fn open_handoff_safety_prompt_for_active_tab(&mut self) -> Option<&SafetyPromptModel> {
        let active_tab_id = self.tabs.active_tab().map(|tab| tab.id);
        let (reason, agent_message) = active_tab_id
            .and_then(|tab_id| self.orchestrator.active_handoff_ticket(tab_id))
            .map(|ticket| (ticket.reason, ticket.agent_message.clone()))
            .or_else(|| {
                self.orchestrator
                    .pending_elicitation()
                    .map(|req| (req.reason, req.agent_message.clone()))
            })?;

        let mut prompt = SafetyPromptModel::from_handoff_reason(reason);
        let _ = prompt.set_agent_message(agent_message.as_deref());
        self.ui.open_safety_prompt(prompt);
        self.ui.active_safety_prompt()
    }

    /// Resolves a pending pre-authorization prompt and/or an active
    /// [`HandoffState::WaitingForHuman`] pause with a [`PreAuthDecisionWithMessage`] covering all
    /// 5 decision variants (`AllowOnce`, `AllowTimes`, `AllowForSession`, `AllowPermanently`,
    /// `Deny`) plus an optional sanitized 1,000-char **Human -> Agent** message.
    ///
    /// Strictly enforces [`TrustLevel::UserDirect`]: any non-human caller fails closed with
    /// [`AgentError::TaintDenied`].
    ///
    /// # Errors
    /// - Returns [`AgentError::TaintDenied`] if `approver_trust != TrustLevel::UserDirect`.
    /// - Returns [`AgentError::Core`] if message validation fails or neither a pre-authorization
    ///   prompt nor a human handoff is pending.
    pub fn handle_pre_auth_decision_with_message(
        &mut self,
        payload: PreAuthDecisionWithMessage,
        approver_trust: TrustLevel,
        human_rationale: &str,
    ) -> Result<PreAuthWithMessageResolutionOutcome, AgentError> {
        self.resolve_pre_auth_decision_with_message_inner(
            payload,
            approver_trust,
            None,
            human_rationale,
        )
    }

    /// Resolves a pending pre-authorization prompt and/or an active
    /// [`HandoffState::WaitingForHuman`] pause with a [`PreAuthDecisionWithMessage`] after
    /// verifying that any active pending pre-authorization request matches `expected_origin`,
    /// `expected_action_kind`, and `max_risk_level`.
    ///
    /// - Enforces [`TrustLevel::UserDirect`] provenance first.
    /// - Enforces ASCII case-insensitive equality on `origin` and `action_kind` and requires
    ///   `pending.assessment.level <= max_risk_level`.
    /// - Fails closed with [`AgentError::Core`] (`CoreError::ConfigError`) and records a redacted
    ///   audit entry when any scope or risk mismatch is detected, leaving `pending_pre_auth`
    ///   intact and minting zero grants.
    ///
    /// # Errors
    /// - Returns [`AgentError::TaintDenied`] if `approver_trust != TrustLevel::UserDirect`.
    /// - Returns [`AgentError::Core`] if message validation fails, neither a pre-authorization
    ///   prompt nor a human handoff is pending, or the pending prompt mismatches the expected
    ///   scope or risk cap.
    pub fn handle_pre_auth_decision_with_message_checked(
        &mut self,
        payload: PreAuthDecisionWithMessage,
        approver_trust: TrustLevel,
        expected_origin: &str,
        expected_action_kind: &str,
        max_risk_level: ActionRiskLevel,
        human_rationale: &str,
    ) -> Result<PreAuthWithMessageResolutionOutcome, AgentError> {
        self.resolve_pre_auth_decision_with_message_inner(
            payload,
            approver_trust,
            Some((expected_origin, expected_action_kind, max_risk_level)),
            human_rationale,
        )
    }

    fn resolve_pre_auth_decision_with_message_inner(
        &mut self,
        payload: PreAuthDecisionWithMessage,
        approver_trust: TrustLevel,
        expected_scope: Option<(&str, &str, ActionRiskLevel)>,
        human_rationale: &str,
    ) -> Result<PreAuthWithMessageResolutionOutcome, AgentError> {
        if approver_trust != TrustLevel::UserDirect {
            let reason = "only direct local human users (TrustLevel::UserDirect) may resolve authorization prompts with messages".to_owned();
            let mut audit = AuditRecord::new(
                self.actor_for_trust(approver_trust),
                approver_trust,
                AuditEventKind::SensitiveAction,
                AuditOutcome::Denied {
                    reason: reason.clone(),
                },
                format!("pre_auth_with_message resolution blocked: trust={approver_trust:?}"),
            );
            if let Some(tab_id) = self.tabs.active_tab().map(|tab| tab.id) {
                audit = audit.with_tab_id(tab_id);
            }
            self.orchestrator.audit_sink().record(audit);
            return Err(AgentError::TaintDenied(reason));
        }

        let session_id = self.tabs.session_id().0.clone();
        let response = payload
            .to_human_authorization_response(session_id)
            .map_err(AgentError::Core)?;
        let effective_rationale = if human_rationale.trim().is_empty() {
            response
                .human_message
                .as_deref()
                .filter(|msg| !msg.trim().is_empty())
                .unwrap_or(match payload.decision {
                    PreAuthDecisionCommand::Deny => "Denied by human operator",
                    _ => "Approved by human operator",
                })
        } else {
            human_rationale
        };

        let pending = self.pending_pre_auth.clone();
        let in_handoff = matches!(
            self.orchestrator.handoff().state(),
            HandoffState::WaitingForHuman { .. }
        );
        if pending.is_none() && !in_handoff {
            return Err(AgentError::Core(CoreError::ConfigError(
                "no active pre-authorization prompt or human handoff is pending".to_owned(),
            )));
        }

        if let (Some(pending_req), Some((expected_origin, expected_action_kind, max_risk_level))) =
            (pending.as_ref(), expected_scope)
        {
            let caller_origin = expected_origin.trim();
            let caller_action = expected_action_kind.trim();
            let pending_origin = pending_req.request.origin.trim();
            let pending_action = pending_req.request.action_kind.trim();
            let origin_matches =
                !caller_origin.is_empty() && pending_origin.eq_ignore_ascii_case(caller_origin);
            let action_matches =
                !caller_action.is_empty() && pending_action.eq_ignore_ascii_case(caller_action);
            let risk_allowed = pending_req.assessment.level <= max_risk_level;
            if !origin_matches || !action_matches || !risk_allowed {
                let redacted_expected_origin = redact_sensitive_text(caller_origin);
                let redacted_expected_action = redact_sensitive_text(caller_action);
                let redacted_pending_origin = redact_sensitive_text(pending_origin);
                let redacted_pending_action = redact_sensitive_text(pending_action);
                let reason = format!(
                    "pending pre-authorization scope or risk mismatch (expected origin={redacted_expected_origin} action={redacted_expected_action} max_risk={max_risk_level}, pending origin={redacted_pending_origin} action={redacted_pending_action} risk={})",
                    pending_req.assessment.level
                );
                let mut audit = AuditRecord::new(
                    ActorIdentity::Human,
                    TrustLevel::UserDirect,
                    AuditEventKind::SensitiveAction,
                    AuditOutcome::Denied {
                        reason: reason.clone(),
                    },
                    format!("pre_auth scope/risk verification blocked: {reason}"),
                );
                if let Some(tab_id) = self.tabs.active_tab().map(|tab| tab.id) {
                    audit = audit.with_tab_id(tab_id);
                }
                self.orchestrator.audit_sink().record(audit);
                return Err(AgentError::Core(CoreError::ConfigError(reason)));
            }
        }

        let grant = if let Some(pending_req) = pending {
            let scope = PreAuthorizationScope::new(
                pending_req.request.origin.clone(),
                pending_req.request.action_kind.clone(),
                pending_req.request.actor.clone(),
            )
            .map_err(AgentError::Core)?;
            let minted = self.orchestrator.apply_human_authorization_response(
                approver_trust,
                scope,
                pending_req.assessment.level,
                effective_rationale,
                &response,
            )?;
            self.pending_pre_auth = None;
            minted
        } else {
            None
        };

        let handoff_receipt = if in_handoff {
            let receipt = self
                .orchestrator
                .resolve_handoff_with_response(response.clone(), None)?;
            if let Some(active_tab) = self.tabs.active_tab()
                && active_tab.state == TabState::WaitingForHuman
            {
                let active_id = active_tab.id;
                let _ = self.tabs.set_tab_state(active_id, TabState::Ready);
            }
            self.ui.reset_emergency_stop();
            self.ui.sync_handoff(self.orchestrator.handoff().state());
            self.ui.sync_tabs(&self.tabs.list_tabs());
            Some(receipt)
        } else {
            None
        };

        if self.ui.active_safety_prompt().is_some() {
            self.ui.dismiss_safety_prompt();
        }
        self.sync_action_log_viewer();

        Ok(PreAuthWithMessageResolutionOutcome {
            decision: payload.decision,
            human_message: response.human_message,
            grant,
            handoff_receipt,
        })
    }
}
