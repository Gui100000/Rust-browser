//! Granular pre-authorization, deterministic risk safety prompts, and zeroizing agent
//! OAuth/cookie vault wiring for [`BrowserApp`].

mod bidirectional;
mod evaluation;
mod vault;

use agent_mcp::HandoffResolutionReceipt;
use browser_core::authorization::{
    AuthorizationRiskAssessment, PreAuthorizationGrant, sanitize_auth_message,
};
use browser_core::{ActionSensitivity, CoreError, TrustLevel};
use browser_ui::safety_prompt::PreAuthDecisionCommand;
use serde::{Deserialize, Serialize};

#[cfg(doc)]
use crate::BrowserApp;
#[cfg(doc)]
use browser_core::HandoffState;
#[cfg(doc)]
use browser_core::authorization::PreAuthorizationStore;
#[cfg(doc)]
use browser_ui::safety_prompt::{PreAuthDecisionWithMessage, SafetyPromptModel};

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
