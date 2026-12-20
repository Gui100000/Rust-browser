#[cfg(feature = "persistence")]
use std::sync::Arc;
use std::sync::RwLock;
use std::sync::atomic::{AtomicU64, Ordering};

use serde::{Deserialize, Serialize};

use super::messages::{
    AuthorizationRequest, HumanAuthorizationResponse, sanitize_optional_auth_message,
};
use super::risk::{ActionRiskLevel, AuthorizationRiskAssessment, assess_action_risk};
use crate::audit::current_utc_timestamp_ms;
use crate::error::CoreError;
use crate::taint::{ActionSensitivity, TrustLevel};

// ============================================================================
// 2. Granular Human Pre-Authorizations
// ============================================================================

/// Lifetime and usage budget of a human [`PreAuthorizationGrant`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum GrantDuration {
    /// Permits exactly one matching action, then expires immediately.
    AllowOnce,
    /// Permits up to `remaining` matching actions, decrementing on each use.
    AllowTimes {
        /// Number of permitted uses remaining.
        remaining: u32,
    },
    /// Permits matching actions only while bound to the specified active `session_id`.
    AllowForSession {
        /// Session identifier this grant is scoped to.
        session_id: String,
    },
    /// Permits matching actions until explicitly revoked by the human operator.
    AllowPermanently,
}

impl GrantDuration {
    /// Validates that the grant duration is well-formed at creation time.
    pub fn validate(&self) -> Result<(), CoreError> {
        match self {
            Self::AllowOnce | Self::AllowPermanently => Ok(()),
            Self::AllowTimes { remaining } => {
                if *remaining == 0 {
                    return Err(CoreError::ConfigError(
                        "AllowTimes grant must specify remaining >= 1".to_owned(),
                    ));
                }
                Ok(())
            }
            Self::AllowForSession { session_id } => {
                if session_id.trim().is_empty()
                    || session_id
                        .chars()
                        .any(|c| c.is_control() || c.is_whitespace())
                {
                    return Err(CoreError::ConfigError(
                        "AllowForSession grant requires a non-empty session_id without whitespace or control characters"
                            .to_owned(),
                    ));
                }
                Ok(())
            }
        }
    }
}

/// Scope constraining which origin, action kind, and optional actor a [`PreAuthorizationGrant`]
/// applies to.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct PreAuthorizationScope {
    /// Normalized target origin or domain (e.g., `"https://api.example.com"` or `"example.com"`).
    pub origin: String,
    /// Action kind permitted by this scope (exact match or `"*"` wildcard).
    pub action_kind: String,
    /// Optional actor or audience identifier (e.g., `"planner-agent-1"`). When `Some`, only
    /// requests presenting the matching actor are covered.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub actor: Option<String>,
}

impl PreAuthorizationScope {
    /// Constructs and validates a [`PreAuthorizationScope`].
    pub fn new(
        origin: impl Into<String>,
        action_kind: impl Into<String>,
        actor: Option<String>,
    ) -> Result<Self, CoreError> {
        let origin = origin.into().trim().to_owned();
        let action_kind = action_kind.into().trim().to_owned();
        if origin.is_empty() || origin.chars().any(char::is_control) {
            return Err(CoreError::ConfigError(
                "pre-authorization scope origin must be non-empty and free of control characters"
                    .to_owned(),
            ));
        }
        if action_kind.is_empty() || action_kind.chars().any(char::is_control) {
            return Err(CoreError::ConfigError(
                "pre-authorization scope action_kind must be non-empty and free of control characters"
                    .to_owned(),
            ));
        }
        let normalized_actor = match actor {
            Some(a) => {
                let trimmed = a.trim().to_owned();
                if trimmed.is_empty() || trimmed.chars().any(char::is_control) {
                    return Err(CoreError::ConfigError(
                        "pre-authorization scope actor must be non-empty when specified".to_owned(),
                    ));
                }
                Some(trimmed)
            }
            None => None,
        };
        Ok(Self {
            origin,
            action_kind,
            actor: normalized_actor,
        })
    }

    /// Returns `true` if this scope covers the requested `origin`, `action_kind`, and `actor`.
    #[must_use]
    pub fn matches(&self, origin: &str, action_kind: &str, actor: Option<&str>) -> bool {
        let req_origin = origin.trim();
        let req_action = action_kind.trim();
        if req_origin.is_empty() || req_action.is_empty() {
            return false;
        }
        if !self.origin.eq_ignore_ascii_case(req_origin) {
            return false;
        }
        if self.action_kind != "*" && !self.action_kind.eq_ignore_ascii_case(req_action) {
            return false;
        }
        if let Some(expected_actor) = &self.actor {
            return actor.is_some_and(|actual| actual.trim() == expected_actor);
        }
        true
    }
}

/// A human-approved pre-authorization grant stored in a [`PreAuthorizationStore`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PreAuthorizationGrant {
    /// Unique identifier for this grant (e.g., `"grant-1"`).
    pub grant_id: String,
    /// Origin, action kind, and optional actor covered by this grant.
    pub scope: PreAuthorizationScope,
    /// Usage lifetime / budget of this grant.
    pub duration: GrantDuration,
    /// Maximum [`ActionRiskLevel`] this grant is permitted to authorize.
    pub max_risk_level: ActionRiskLevel,
    /// Human operator rationale recorded at approval time.
    pub human_rationale: String,
    /// Optional sanitized message from the human operator back to the agent (up to 1,000 chars).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub human_message: Option<String>,
    /// UTC creation timestamp in milliseconds since Unix epoch.
    pub created_at_ms: u64,
    /// Whether this grant has been explicitly revoked.
    pub revoked: bool,
    /// Number of times this grant has been consumed.
    pub consumed_uses: u64,
}

impl PreAuthorizationGrant {
    /// Returns `true` if this grant has neither been revoked nor exhausted its usage budget.
    #[must_use]
    pub fn is_active(&self) -> bool {
        if self.revoked {
            return false;
        }
        match &self.duration {
            GrantDuration::AllowOnce => self.consumed_uses == 0,
            GrantDuration::AllowTimes { remaining } => *remaining > 0,
            GrantDuration::AllowForSession { .. } | GrantDuration::AllowPermanently => true,
        }
    }
}

/// Fail-closed authorization outcome returned by [`PreAuthorizationStore::evaluate_and_consume`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "decision", rename_all = "snake_case")]
pub enum PreAuthorizationDecision {
    /// Action matched an active human grant within its risk ceiling.
    Allowed {
        /// Identifier of the grant that authorized the action.
        grant_id: String,
        /// Remaining uses for finite grants (`Some(0)` after `AllowOnce` or final `AllowTimes`),
        /// or `None` for session/permanent grants.
        remaining_uses: Option<u32>,
    },
    /// No active grant matched; human-in-the-loop approval is required.
    RequiresHumanApproval {
        /// Deterministic risk assessment to display in the human approval prompt.
        assessment: AuthorizationRiskAssessment,
    },
    /// Action was fail-closed denied (e.g., risk exceeded the grant ceiling or untrusted content
    /// attempted privilege escalation).
    Denied {
        /// Human-readable reason explaining the denial.
        reason: String,
    },
}

/// Thread-safe in-memory store for granular human pre-authorization grants.
///
/// Enforces fail-closed invariants:
/// - Only [`TrustLevel::UserDirect`] or [`TrustLevel::TrustedSystem`] may mint grants; attempts
///   from [`TrustLevel::UntrustedWebContent`] or [`TrustLevel::ExternalToolOutput`] fail with
///   [`CoreError::TaintBlocked`].
/// - [`TrustLevel::UntrustedWebContent`] is unconditionally denied before grant lookup so it can
///   never match or consume any pre-authorization grant regardless of claimed sensitivity.
/// - Finite grants (`AllowOnce`, `AllowTimes`) are atomically decremented under a write lock.
///
/// # Examples
///
/// ```
/// use browser_core::{
///     ActionRiskLevel, ActionSensitivity, GrantDuration, PreAuthorizationDecision,
///     PreAuthorizationScope, PreAuthorizationStore, TrustLevel,
/// };
///
/// let store = PreAuthorizationStore::new();
/// let scope = PreAuthorizationScope::new("https://api.example.com", "form.submit", None)
///     .expect("valid scope");
/// let grant = store
///     .grant(
///         TrustLevel::UserDirect,
///         scope,
///         GrantDuration::AllowOnce,
///         ActionRiskLevel::High,
///         "Allow single checkout form submission",
///     )
///     .expect("human grant succeeds");
///
/// let first = store
///     .evaluate_and_consume(
///         "https://api.example.com",
///         "form.submit",
///         ActionSensitivity::FormSubmission,
///         TrustLevel::ExternalToolOutput,
///         None,
///         None,
///     )
///     .expect("evaluation succeeds");
/// assert_eq!(
///     first,
///     PreAuthorizationDecision::Allowed {
///         grant_id: grant.grant_id,
///         remaining_uses: Some(0),
///     }
/// );
///
/// // Second invocation requires fresh human approval because AllowOnce is exhausted.
/// let second = store
///     .evaluate_and_consume(
///         "https://api.example.com",
///         "form.submit",
///         ActionSensitivity::FormSubmission,
///         TrustLevel::ExternalToolOutput,
///         None,
///         None,
///     )
///     .expect("evaluation succeeds");
/// assert!(matches!(
///     second,
///     PreAuthorizationDecision::RequiresHumanApproval { .. }
/// ));
/// ```
#[derive(Debug, Default)]
pub struct PreAuthorizationStore {
    grants: RwLock<Vec<PreAuthorizationGrant>>,
    next_id: AtomicU64,
    #[cfg(feature = "persistence")]
    profile_store: RwLock<Option<Arc<crate::persistence::RedbProfileStore>>>,
}

impl PreAuthorizationStore {
    /// Creates an empty [`PreAuthorizationStore`].
    #[must_use]
    pub fn new() -> Self {
        Self {
            grants: RwLock::new(Vec::new()),
            next_id: AtomicU64::new(1),
            #[cfg(feature = "persistence")]
            profile_store: RwLock::new(None),
        }
    }

    /// Attaches a unified [`crate::persistence::RedbProfileStore`] (`profile.redb`), pruning any
    /// stale [`GrantDuration::AllowForSession`] grants on startup, hydrating durable grants and
    /// `next_id`, and enabling write-through persistence on subsequent mutations.
    ///
    /// Returns `(hydrated_count, pruned_session_grant_count)`.
    #[cfg(feature = "persistence")]
    pub fn attach_profile_store(
        &self,
        store: Arc<crate::persistence::RedbProfileStore>,
    ) -> Result<(usize, usize), CoreError> {
        let (persisted_grants, persisted_next_id, pruned_count) =
            store.load_and_prune_pre_auth_grants()?;
        let hydrated_count = persisted_grants.len();
        let pre_existing: Vec<PreAuthorizationGrant> = {
            let mut guard = self.grants.write().map_err(|_| {
                CoreError::ConfigError("pre-authorization store lock poisoned".to_owned())
            })?;
            let existing = std::mem::take(&mut *guard);
            let mut max_seen_seq = persisted_next_id.saturating_sub(1);
            for grant in persisted_grants {
                if let Some(seq) = grant
                    .grant_id
                    .strip_prefix("grant-")
                    .and_then(|s| s.parse::<u64>().ok())
                {
                    max_seen_seq = max_seen_seq.max(seq);
                }
                guard.push(grant);
            }
            let mut to_persist = Vec::new();
            for grant in existing {
                if !guard.iter().any(|g| g.grant_id == grant.grant_id) {
                    if let Some(seq) = grant
                        .grant_id
                        .strip_prefix("grant-")
                        .and_then(|s| s.parse::<u64>().ok())
                    {
                        max_seen_seq = max_seen_seq.max(seq);
                    }
                    to_persist.push(grant.clone());
                    guard.push(grant);
                }
            }
            let next_floor = max_seen_seq.saturating_add(1).max(1);
            self.next_id.fetch_max(next_floor, Ordering::SeqCst);
            to_persist
        };

        let next_id_snapshot = self.next_id.load(Ordering::SeqCst);
        for grant in &pre_existing {
            store.put_pre_auth_grant(grant, next_id_snapshot)?;
        }

        let mut store_guard = self.profile_store.write().map_err(|_| {
            CoreError::ConfigError("pre-authorization profile store lock poisoned".to_owned())
        })?;
        *store_guard = Some(store);
        Ok((hydrated_count, pruned_count))
    }

    #[cfg(feature = "persistence")]
    fn attached_profile_store(&self) -> Option<Arc<crate::persistence::RedbProfileStore>> {
        self.profile_store
            .read()
            .ok()
            .and_then(|guard| guard.clone())
    }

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
    /// [`super::MAX_AUTH_MESSAGE_CHARS`] chars).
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

    /// Applies a [`HumanAuthorizationResponse`] (Human -> Agent) for `scope`.
    ///
    /// For approval variants (`AllowOnce`, `AllowTimes`, `AllowForSession`, `AllowPermanently`),
    /// mints and returns `Ok(Some(PreAuthorizationGrant))` carrying the sanitized
    /// `human_message`. For [`super::HumanAuthorizationDecision::Deny`], validates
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

    /// Returns a cloned snapshot of all grants (active, exhausted, and revoked).
    pub fn list_grants(&self) -> Result<Vec<PreAuthorizationGrant>, CoreError> {
        let guard = self.grants.read().map_err(|_| {
            CoreError::ConfigError("pre-authorization store lock poisoned".to_owned())
        })?;
        Ok(guard.clone())
    }

    /// Returns `Ok(true)` if `grant_id` exists in this store and is currently active (not revoked
    /// and not exhausted).
    pub fn is_grant_active(&self, grant_id: &str) -> Result<bool, CoreError> {
        let guard = self.grants.read().map_err(|_| {
            CoreError::ConfigError("pre-authorization store lock poisoned".to_owned())
        })?;
        Ok(guard
            .iter()
            .any(|g| g.grant_id == grant_id && g.is_active()))
    }
}
