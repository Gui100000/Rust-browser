#[cfg(feature = "persistence")]
use std::sync::atomic::Ordering;

use super::{
    GrantDuration, PreAuthorizationDecision, PreAuthorizationGrant, PreAuthorizationStore,
};
use crate::authorization::messages::{AuthorizationRequest, sanitize_optional_auth_message};
use crate::authorization::risk::{
    ActionRiskLevel, AuthorizationRiskAssessment, assess_action_risk,
};
use crate::error::CoreError;
use crate::taint::{ActionSensitivity, TrustLevel};

impl PreAuthorizationStore {
    /// Evaluates an [`AuthorizationRequest`] (including validating any attached
    /// `agent_message`) against active grants, atomically consuming finite grants when
    /// authorized.
    pub fn evaluate_request(
        &self,
        request: &AuthorizationRequest,
    ) -> Result<PreAuthorizationDecision, CoreError> {
        let _ = sanitize_optional_auth_message(request.agent_message.as_deref())?;
        self.evaluate_and_consume(
            &request.origin,
            &request.action_kind,
            request.sensitivity,
            request.source_trust,
            request.actor.as_deref(),
            request.session_id.as_deref(),
        )
    }

    fn pre_check_evaluation(
        origin: &str,
        action_kind: &str,
        sensitivity: ActionSensitivity,
        source_trust: TrustLevel,
    ) -> Result<AuthorizationRiskAssessment, PreAuthorizationDecision> {
        let assessment = assess_action_risk(origin, action_kind, sensitivity, source_trust);

        if assessment.origin.is_empty() || assessment.action_kind.is_empty() {
            return Err(PreAuthorizationDecision::Denied {
                reason: "origin and action_kind must be non-empty".to_owned(),
            });
        }

        // Fail-closed invariant: untrusted web content can never match or consume
        // pre-authorization grants regardless of claimed sensitivity.
        if source_trust == TrustLevel::UntrustedWebContent {
            return Err(PreAuthorizationDecision::Denied {
                reason: "untrusted web content cannot match or consume pre-authorization grants"
                    .to_owned(),
            });
        }

        Ok(assessment)
    }

    fn find_matching_grant(
        grants: &[PreAuthorizationGrant],
        origin: &str,
        action_kind: &str,
        actor: Option<&str>,
        session_id: Option<&str>,
        assessment_level: ActionRiskLevel,
    ) -> Option<Result<usize, ()>> {
        let mut matched_scope_but_exceeded_ceiling = false;

        for (index, grant) in grants.iter().enumerate() {
            if !grant.is_active() {
                continue;
            }
            if !grant.scope.matches(origin, action_kind, actor) {
                continue;
            }
            if let GrantDuration::AllowForSession {
                session_id: grant_session,
            } = &grant.duration
                && session_id != Some(grant_session.as_str())
            {
                continue;
            }

            if assessment_level > grant.max_risk_level {
                matched_scope_but_exceeded_ceiling = true;
                continue;
            }

            return Some(Ok(index));
        }

        if matched_scope_but_exceeded_ceiling {
            Some(Err(()))
        } else {
            None
        }
    }

    fn ceiling_exceeded_decision(
        assessment: &AuthorizationRiskAssessment,
    ) -> PreAuthorizationDecision {
        PreAuthorizationDecision::Denied {
            reason: format!(
                "assessed risk level '{}' (score {}) exceeds the human-approved grant ceiling",
                assessment.level, assessment.score
            ),
        }
    }

    /// Evaluates a candidate action against active grants in read-only mode without mutating
    /// `consumed_uses`, decrementing finite grant budgets, or persisting store updates.
    pub fn evaluate_without_consuming(
        &self,
        origin: &str,
        action_kind: &str,
        sensitivity: ActionSensitivity,
        source_trust: TrustLevel,
        actor: Option<&str>,
        session_id: Option<&str>,
    ) -> Result<PreAuthorizationDecision, CoreError> {
        let assessment =
            match Self::pre_check_evaluation(origin, action_kind, sensitivity, source_trust) {
                Ok(assessment) => assessment,
                Err(decision) => return Ok(decision),
            };

        let guard = self.grants.read().map_err(|_| {
            CoreError::ConfigError("pre-authorization store lock poisoned".to_owned())
        })?;

        match Self::find_matching_grant(
            &guard,
            origin,
            action_kind,
            actor,
            session_id,
            assessment.level,
        ) {
            Some(Ok(index)) => {
                if let Some(grant) = guard.get(index) {
                    let remaining_uses = match &grant.duration {
                        GrantDuration::AllowOnce => Some(1),
                        GrantDuration::AllowTimes { remaining } => Some(*remaining),
                        GrantDuration::AllowForSession { .. } | GrantDuration::AllowPermanently => {
                            None
                        }
                    };
                    return Ok(PreAuthorizationDecision::Allowed {
                        grant_id: grant.grant_id.clone(),
                        remaining_uses,
                    });
                }
                Ok(PreAuthorizationDecision::RequiresHumanApproval { assessment })
            }
            Some(Err(())) => Ok(Self::ceiling_exceeded_decision(&assessment)),
            None => Ok(PreAuthorizationDecision::RequiresHumanApproval { assessment }),
        }
    }

    /// Evaluates a candidate action against active grants, atomically consuming finite grants when
    /// authorized.
    pub fn evaluate_and_consume(
        &self,
        origin: &str,
        action_kind: &str,
        sensitivity: ActionSensitivity,
        source_trust: TrustLevel,
        actor: Option<&str>,
        session_id: Option<&str>,
    ) -> Result<PreAuthorizationDecision, CoreError> {
        let assessment =
            match Self::pre_check_evaluation(origin, action_kind, sensitivity, source_trust) {
                Ok(assessment) => assessment,
                Err(decision) => return Ok(decision),
            };

        let mut guard = self.grants.write().map_err(|_| {
            CoreError::ConfigError("pre-authorization store lock poisoned".to_owned())
        })?;

        match Self::find_matching_grant(
            &guard,
            origin,
            action_kind,
            actor,
            session_id,
            assessment.level,
        ) {
            Some(Ok(index)) => {
                if let Some(grant) = guard.get_mut(index) {
                    let remaining_uses = match &mut grant.duration {
                        GrantDuration::AllowOnce => {
                            grant.consumed_uses += 1;
                            Some(0)
                        }
                        GrantDuration::AllowTimes { remaining } => {
                            *remaining = remaining.saturating_sub(1);
                            grant.consumed_uses += 1;
                            Some(*remaining)
                        }
                        GrantDuration::AllowForSession { .. } | GrantDuration::AllowPermanently => {
                            grant.consumed_uses += 1;
                            None
                        }
                    };

                    let decision = PreAuthorizationDecision::Allowed {
                        grant_id: grant.grant_id.clone(),
                        remaining_uses,
                    };
                    #[cfg(feature = "persistence")]
                    let updated_grant = grant.clone();
                    drop(guard);

                    #[cfg(feature = "persistence")]
                    if let Some(store) = self.attached_profile_store() {
                        let next_id = self.next_id.load(Ordering::SeqCst);
                        store.put_pre_auth_grant(&updated_grant, next_id)?;
                    }

                    return Ok(decision);
                }
                Ok(PreAuthorizationDecision::RequiresHumanApproval { assessment })
            }
            Some(Err(())) => Ok(Self::ceiling_exceeded_decision(&assessment)),
            None => Ok(PreAuthorizationDecision::RequiresHumanApproval { assessment }),
        }
    }
}
