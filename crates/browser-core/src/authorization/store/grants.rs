use std::sync::atomic::Ordering;

use super::{GrantDuration, PreAuthorizationGrant, PreAuthorizationScope, PreAuthorizationStore};
use crate::audit::current_utc_timestamp_ms;
use crate::authorization::messages::{HumanAuthorizationResponse, sanitize_optional_auth_message};
use crate::authorization::risk::ActionRiskLevel;
use crate::error::CoreError;
use crate::taint::TrustLevel;

impl PreAuthorizationStore {
    /// Mints and stores a new human-approved [`PreAuthorizationGrant`].
    ///
    /// Fails closed with [`CoreError::TaintBlocked`] if `approver_trust` is not
    /// [`TrustLevel::UserDirect`] or [`TrustLevel::TrustedSystem`].
    pub fn grant(
        &self,
        approver_trust: TrustLevel,
        scope: PreAuthorizationScope,
        duration: GrantDuration,
        max_risk_level: ActionRiskLevel,
        human_rationale: impl Into<String>,
    ) -> Result<PreAuthorizationGrant, CoreError> {
        self.grant_with_message(
            approver_trust,
            scope,
            duration,
            max_risk_level,
            human_rationale,
            None,
        )
    }

    /// Mints and stores a new human-approved [`PreAuthorizationGrant`] with an optional
    /// sanitized `human_message` (Human -> Agent, up to
    /// [`crate::authorization::MAX_AUTH_MESSAGE_CHARS`] chars).
    ///
    /// Fails closed with [`CoreError::TaintBlocked`] if `approver_trust` is not
    /// [`TrustLevel::UserDirect`] or [`TrustLevel::TrustedSystem`].
    pub fn grant_with_message(
        &self,
        approver_trust: TrustLevel,
        scope: PreAuthorizationScope,
        duration: GrantDuration,
        max_risk_level: ActionRiskLevel,
        human_rationale: impl Into<String>,
        human_message: Option<&str>,
    ) -> Result<PreAuthorizationGrant, CoreError> {
        if !matches!(
            approver_trust,
            TrustLevel::UserDirect | TrustLevel::TrustedSystem
        ) {
            return Err(CoreError::TaintBlocked(
                "only direct human user or trusted system may mint pre-authorization grants"
                    .to_owned(),
            ));
        }

        // Re-validate scope in case fields were mutated directly after construction.
        let validated_scope =
            PreAuthorizationScope::new(scope.origin, scope.action_kind, scope.actor)?;
        duration.validate()?;

        let rationale = human_rationale.into().trim().to_owned();
        if rationale.is_empty() {
            return Err(CoreError::ConfigError(
                "human_rationale must not be empty".to_owned(),
            ));
        }
        let sanitized_human_message = sanitize_optional_auth_message(human_message)?;

        let seq = self.next_id.fetch_add(1, Ordering::SeqCst);
        let grant = PreAuthorizationGrant {
            grant_id: format!("grant-{seq}"),
            scope: validated_scope,
            duration,
            max_risk_level,
            human_rationale: rationale,
            human_message: sanitized_human_message,
            created_at_ms: current_utc_timestamp_ms(),
            revoked: false,
            consumed_uses: 0,
        };

        let mut guard = self.grants.write().map_err(|_| {
            CoreError::ConfigError("pre-authorization store lock poisoned".to_owned())
        })?;
        guard.push(grant.clone());
        drop(guard);

        #[cfg(feature = "persistence")]
        if let Some(store) = self.attached_profile_store() {
            let next_id = self.next_id.load(Ordering::SeqCst);
            store.put_pre_auth_grant(&grant, next_id)?;
        }

        Ok(grant)
    }

    /// Applies a [`HumanAuthorizationResponse`] (Human -> Agent) for `scope`.
    ///
    /// For approval variants (`AllowOnce`, `AllowTimes`, `AllowForSession`, `AllowPermanently`),
    /// mints and returns `Ok(Some(PreAuthorizationGrant))` carrying the sanitized
    /// `human_message`. For [`crate::authorization::HumanAuthorizationDecision::Deny`], validates
    /// `approver_trust` and `human_message` and returns `Ok(None)` without minting a grant.
    pub fn apply_human_response(
        &self,
        approver_trust: TrustLevel,
        scope: PreAuthorizationScope,
        max_risk_level: ActionRiskLevel,
        human_rationale: impl Into<String>,
        response: &HumanAuthorizationResponse,
    ) -> Result<Option<PreAuthorizationGrant>, CoreError> {
        if !matches!(
            approver_trust,
            TrustLevel::UserDirect | TrustLevel::TrustedSystem
        ) {
            return Err(CoreError::TaintBlocked(
                "only direct human user or trusted system may apply human authorization responses"
                    .to_owned(),
            ));
        }
        response.decision.validate()?;
        let validated_msg = sanitize_optional_auth_message(response.human_message.as_deref())?;

        match response.to_grant_duration() {
            Some(duration) => self
                .grant_with_message(
                    approver_trust,
                    scope,
                    duration,
                    max_risk_level,
                    human_rationale,
                    validated_msg.as_deref(),
                )
                .map(Some),
            None => Ok(None),
        }
    }

    /// Revokes a grant by `grant_id`, returning `Ok(true)` if an active grant was revoked.
    pub fn revoke(&self, grant_id: &str) -> Result<bool, CoreError> {
        let mut guard = self.grants.write().map_err(|_| {
            CoreError::ConfigError("pre-authorization store lock poisoned".to_owned())
        })?;
        for grant in guard.iter_mut() {
            if grant.grant_id == grant_id {
                if grant.revoked {
                    return Ok(false);
                }
                grant.revoked = true;
                #[cfg(feature = "persistence")]
                let updated = grant.clone();
                drop(guard);

                #[cfg(feature = "persistence")]
                if let Some(store) = self.attached_profile_store() {
                    let next_id = self.next_id.load(Ordering::SeqCst);
                    store.put_pre_auth_grant(&updated, next_id)?;
                }

                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Revokes all active [`GrantDuration::AllowForSession`] grants bound to `session_id`,
    /// returning the number of grants revoked.
    pub fn revoke_session(&self, session_id: &str) -> Result<usize, CoreError> {
        let mut guard = self.grants.write().map_err(|_| {
            CoreError::ConfigError("pre-authorization store lock poisoned".to_owned())
        })?;
        let mut count = 0;
        #[cfg(feature = "persistence")]
        let mut updated_grants = Vec::new();
        for grant in guard.iter_mut() {
            if !grant.revoked
                && matches!(
                    &grant.duration,
                    GrantDuration::AllowForSession { session_id: sid } if sid == session_id
                )
            {
                grant.revoked = true;
                count += 1;
                #[cfg(feature = "persistence")]
                updated_grants.push(grant.clone());
            }
        }
        drop(guard);

        #[cfg(feature = "persistence")]
        if !updated_grants.is_empty()
            && let Some(store) = self.attached_profile_store()
        {
            let next_id = self.next_id.load(Ordering::SeqCst);
            for grant in &updated_grants {
                store.put_pre_auth_grant(grant, next_id)?;
            }
        }

        Ok(count)
    }
}
