use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use browser_core::{
    ActorIdentity, AuditEventKind, AuditOutcome, AuditRecord, AuditSink, InMemoryAuditSink,
    TrustLevel, redact_sensitive_text,
};

use super::chat_controls::validate_participant_descriptor;
use super::{
    BridgeChannelId, BridgeError, BridgeMessage, HumanInspectionPolicy, LiveInspectionSnapshot,
    ParticipantDescriptor, ParticipantRole, is_privileged_browser_capability,
};

/// Hard upper bound on active participants registered on a single [`MultiAgentBridge`].
pub const MAX_BRIDGE_PARTICIPANTS: usize = 64;

/// Hard upper bound on active channels tracked by a single [`MultiAgentBridge`].
pub const MAX_BRIDGE_CHANNELS: usize = 64;

#[derive(Debug, Default)]
pub(super) struct ChannelState {
    pub(super) paused: bool,
    pub(super) circuit_breaker_tripped: bool,
    pub(super) consecutive_agent_turns: usize,
    pub(super) taint_watermark: Option<TrustLevel>,
}

#[derive(Debug)]
pub(super) struct BridgeState {
    pub(super) policy: HumanInspectionPolicy,
    pub(super) participants: BTreeMap<String, ParticipantDescriptor>,
    pub(super) terminated_participants: BTreeSet<String>,
    pub(super) banned_participants: BTreeMap<String, String>,
    pub(super) silenced_participants: BTreeSet<String>,
    pub(super) last_message_timestamp_ms: BTreeMap<String, u64>,
    pub(super) channels: BTreeMap<BridgeChannelId, ChannelState>,
    pub(super) history: VecDeque<BridgeMessage>,
    pub(super) next_sequence_id: u64,
}

/// Thread-safe multi-agent and agent-to-non-agentic-LLM collaboration bridge with real-time
/// human inspection, strict taint monotonicity, bounded history, ping-pong circuit breaking,
/// and non-pausable redacted [`AuditSink`] logging.
pub struct MultiAgentBridge {
    state: Mutex<BridgeState>,
    audit_sink: Mutex<Arc<dyn AuditSink>>,
    pub(super) ban_persistence: Mutex<Option<Arc<dyn super::BridgeBanPersistenceBackend>>>,
}

impl fmt::Debug for MultiAgentBridge {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let state = self.lock_state();
        f.debug_struct("MultiAgentBridge")
            .field("policy", &state.policy)
            .field("participant_count", &state.participants.len())
            .field("terminated_count", &state.terminated_participants.len())
            .field("banned_count", &state.banned_participants.len())
            .field("silenced_count", &state.silenced_participants.len())
            .field("channel_count", &state.channels.len())
            .field("retained_messages", &state.history.len())
            .field("next_sequence_id", &state.next_sequence_id)
            .finish_non_exhaustive()
    }
}

impl Default for MultiAgentBridge {
    fn default() -> Self {
        Self::new(HumanInspectionPolicy::default())
    }
}

impl MultiAgentBridge {
    /// Hard upper bound on active participants registered on a single [`MultiAgentBridge`].
    pub const MAX_BRIDGE_PARTICIPANTS: usize = MAX_BRIDGE_PARTICIPANTS;

    /// Hard upper bound on active channels tracked by a single [`MultiAgentBridge`].
    pub const MAX_BRIDGE_CHANNELS: usize = MAX_BRIDGE_CHANNELS;

    /// Creates a new [`MultiAgentBridge`] with the given [`HumanInspectionPolicy`] and an
    /// in-memory [`InMemoryAuditSink`].
    #[must_use]
    pub fn new(policy: HumanInspectionPolicy) -> Self {
        Self::with_audit_sink(policy, Arc::new(InMemoryAuditSink::default()))
    }

    /// Creates a new [`MultiAgentBridge`] sharing the provided non-pausable [`AuditSink`].
    #[must_use]
    pub fn with_audit_sink(policy: HumanInspectionPolicy, audit_sink: Arc<dyn AuditSink>) -> Self {
        Self {
            state: Mutex::new(BridgeState {
                policy: policy.sanitized(),
                participants: BTreeMap::new(),
                terminated_participants: BTreeSet::new(),
                banned_participants: BTreeMap::new(),
                silenced_participants: BTreeSet::new(),
                last_message_timestamp_ms: BTreeMap::new(),
                channels: BTreeMap::new(),
                history: VecDeque::new(),
                next_sequence_id: 1,
            }),
            audit_sink: Mutex::new(audit_sink),
            ban_persistence: Mutex::new(None),
        }
    }

    /// Replaces the non-pausable [`AuditSink`] used to record bridge events.
    pub fn set_audit_sink(&self, audit_sink: Arc<dyn AuditSink>) {
        *self
            .audit_sink
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = audit_sink;
    }

    /// Updates the [`HumanInspectionPolicy`] applied to subsequent bridge operations.
    pub fn set_policy(&self, policy: HumanInspectionPolicy) {
        let mut state = self.lock_state();
        state.policy = policy.sanitized();
        while state.history.len() > state.policy.max_history_messages {
            state.history.pop_front();
        }
    }

    /// Returns the currently active [`HumanInspectionPolicy`].
    #[must_use]
    pub fn policy(&self) -> HumanInspectionPolicy {
        self.lock_state().policy
    }

    /// Returns a point-in-time snapshot of all [`AuditRecord`] entries logged to the bridge's
    /// non-pausable [`AuditSink`].
    #[must_use]
    pub fn audit_records(&self) -> Vec<AuditRecord> {
        self.current_audit_sink().snapshot()
    }

    /// Returns a snapshot of all registered [`ParticipantDescriptor`] entries.
    #[must_use]
    pub fn participants(&self) -> Vec<ParticipantDescriptor> {
        self.lock_state().participants.values().cloned().collect()
    }

    /// Returns `true` if `participant_id` has been terminated by human intervention.
    #[must_use]
    pub fn is_participant_terminated(&self, participant_id: &str) -> bool {
        self.lock_state()
            .terminated_participants
            .contains(participant_id)
    }

    /// Returns the registered [`ParticipantRole`] for `participant_id`, if active.
    #[must_use]
    pub fn participant_role(&self, participant_id: &str) -> Option<ParticipantRole> {
        self.lock_state()
            .participants
            .get(participant_id)
            .map(|p| p.role)
    }

    /// Returns the number of active channels currently tracked on the bridge.
    #[must_use]
    pub fn channel_count(&self) -> usize {
        self.lock_state().channels.len()
    }

    /// Ensures `channel_id` is either already tracked or can be created without exceeding
    /// [`Self::MAX_BRIDGE_CHANNELS`], failing closed with a plain-language error if full.
    ///
    /// # Errors
    /// Returns [`BridgeError::InvalidChannelId`] if `channel_id` is invalid or if creating a new
    /// channel would exceed [`Self::MAX_BRIDGE_CHANNELS`].
    pub fn ensure_channel_capacity(
        &self,
        channel_id: &BridgeChannelId,
        actor: &ActorIdentity,
        caller_trust: TrustLevel,
    ) -> Result<(), BridgeError> {
        channel_id.validate()?;
        let state = self.lock_state();
        if !state.channels.contains_key(channel_id)
            && state.channels.len() >= Self::MAX_BRIDGE_CHANNELS
        {
            let err = BridgeError::InvalidChannelId(format!(
                "Bridge channel limit of {} has been reached; cannot open channel `{}`.",
                Self::MAX_BRIDGE_CHANNELS,
                redact_sensitive_text(channel_id.as_str())
            ));
            drop(state);
            let summary = format!(
                "bridge rejected new channel `{}`: channel limit ({}) reached",
                redact_sensitive_text(channel_id.as_str()),
                Self::MAX_BRIDGE_CHANNELS
            );
            self.record_denied(
                actor.clone(),
                caller_trust,
                AuditEventKind::SensitiveAction,
                &err,
                summary,
            );
            return Err(err);
        }
        Ok(())
    }

    /// Registers a participant on the bridge as a local [`TrustLevel::UserDirect`] caller.
    ///
    /// # Errors
    /// Returns a [`BridgeError`] if validation, privilege isolation, trust ceiling, ban,
    /// termination, anti-overwrite, or capacity checks fail.
    pub fn register_participant(
        &self,
        descriptor: ParticipantDescriptor,
    ) -> Result<ParticipantDescriptor, BridgeError> {
        self.register_participant_with_actor(
            descriptor,
            TrustLevel::UserDirect,
            ActorIdentity::Human,
        )
    }

    /// Registers a participant under an explicit `caller_trust` ceiling, enforcing
    /// `UserDirect`-only [`ParticipantRole::Human`] registration, `max_trust_level <= caller_trust`,
    /// anti-overwrite protection for active, banned, or terminated IDs, and
    /// [`Self::MAX_BRIDGE_PARTICIPANTS`] capacity bounds.
    ///
    /// # Errors
    /// Returns [`BridgeError::HumanAuthorizationRequired`], [`BridgeError::TaintEscalationDenied`],
    /// [`BridgeError::NonAgenticPrivilegeDenied`], [`BridgeError::ParticipantPermanentlyBanned`],
    /// [`BridgeError::ParticipantTerminated`], or [`BridgeError::InvalidParticipant`].
    pub fn register_participant_with_trust(
        &self,
        descriptor: ParticipantDescriptor,
        caller_trust: TrustLevel,
    ) -> Result<ParticipantDescriptor, BridgeError> {
        let verified_actor = if caller_trust == TrustLevel::UserDirect {
            ActorIdentity::Human
        } else {
            ActorIdentity::AnonymousUntrusted
        };
        self.register_participant_with_actor(descriptor, caller_trust, verified_actor)
    }

    /// Registers a participant under an explicit `caller_trust` ceiling and server-verified
    /// `actor`, attributing all bridge audit events to `actor` rather than the self-declared
    /// `participant_id` and enforcing [`Self::MAX_BRIDGE_PARTICIPANTS`].
    ///
    /// # Errors
    /// Returns [`BridgeError::HumanAuthorizationRequired`], [`BridgeError::TaintEscalationDenied`],
    /// [`BridgeError::NonAgenticPrivilegeDenied`], [`BridgeError::ParticipantPermanentlyBanned`],
    /// [`BridgeError::ParticipantTerminated`], or [`BridgeError::InvalidParticipant`].
    pub fn register_participant_with_actor(
        &self,
        mut descriptor: ParticipantDescriptor,
        caller_trust: TrustLevel,
        actor: ActorIdentity,
    ) -> Result<ParticipantDescriptor, BridgeError> {
        validate_participant_descriptor(&descriptor)?;

        if descriptor.role == ParticipantRole::Human && caller_trust != TrustLevel::UserDirect {
            let err = BridgeError::HumanAuthorizationRequired(
                "only TrustLevel::UserDirect callers may register Human bridge participants"
                    .to_owned(),
            );
            let summary = format!(
                "bridge denied non-UserDirect Human registration `{}` ({caller_trust})",
                redact_sensitive_text(&descriptor.participant_id)
            );
            self.record_denied(
                actor,
                caller_trust,
                AuditEventKind::TaintDecision,
                &err,
                summary,
            );
            return Err(err);
        }

        if (descriptor.role != ParticipantRole::Human || caller_trust != TrustLevel::UserDirect)
            && descriptor.max_trust_level > TrustLevel::ExternalToolOutput
        {
            let err = BridgeError::TaintEscalationDenied {
                requested: descriptor.max_trust_level,
                effective_max: TrustLevel::ExternalToolOutput.min(caller_trust),
                reason: format!(
                    "{} participants cannot originate UserDirect or TrustedSystem trust levels",
                    descriptor.role.as_str()
                ),
            };
            let summary = format!(
                "bridge denied `{}` ({}) excessive max_trust_level {} ({caller_trust})",
                redact_sensitive_text(&descriptor.participant_id),
                descriptor.role.as_str(),
                descriptor.max_trust_level
            );
            self.record_denied(
                actor,
                caller_trust,
                AuditEventKind::TaintDecision,
                &err,
                summary,
            );
            return Err(err);
        }

        descriptor.max_trust_level = descriptor.max_trust_level.min(caller_trust);

        if descriptor.role == ParticipantRole::NonAgenticLlm {
            for capability in &descriptor.allowed_capabilities {
                if is_privileged_browser_capability(capability) {
                    let err = BridgeError::NonAgenticPrivilegeDenied {
                        participant_id: descriptor.participant_id.clone(),
                        capability: capability.clone(),
                    };
                    self.record_audit(
                        actor,
                        descriptor.max_trust_level,
                        AuditEventKind::TaintDecision,
                        AuditOutcome::Denied {
                            reason: err.to_string(),
                        },
                        format!(
                            "bridge denied non-agentic LLM `{}` privileged capability `{capability}`",
                            descriptor.participant_id
                        ),
                    );
                    return Err(err);
                }
            }
        }

        let mut state = self.lock_state();
        if let Some(reason) = state.banned_participants.get(&descriptor.participant_id) {
            let err = BridgeError::ParticipantPermanentlyBanned {
                participant_id: descriptor.participant_id.clone(),
                reason: reason.clone(),
            };
            drop(state);
            let summary = format!(
                "bridge blocked re-registration of permanently banned participant `{}`",
                descriptor.participant_id
            );
            self.record_denied(
                actor,
                descriptor.max_trust_level,
                AuditEventKind::SensitiveAction,
                &err,
                summary,
            );
            return Err(err);
        }
        if state
            .terminated_participants
            .contains(&descriptor.participant_id)
        {
            return Err(BridgeError::ParticipantTerminated(
                descriptor.participant_id,
            ));
        }
        if let Some(existing) = state.participants.get(&descriptor.participant_id) {
            let err = if existing.role == ParticipantRole::Human
                || existing.max_trust_level > caller_trust
            {
                BridgeError::TaintEscalationDenied {
                    requested: existing.max_trust_level,
                    effective_max: caller_trust,
                    reason: format!(
                        "cannot overwrite existing {} participant `{}`",
                        existing.role.as_str(),
                        descriptor.participant_id
                    ),
                }
            } else {
                BridgeError::InvalidParticipant(format!(
                    "participant `{}` is already registered and cannot be overwritten",
                    descriptor.participant_id
                ))
            };
            drop(state);
            let summary = format!(
                "bridge blocked overwrite of existing participant `{}` ({caller_trust})",
                redact_sensitive_text(&descriptor.participant_id)
            );
            self.record_denied(
                actor,
                caller_trust,
                AuditEventKind::SensitiveAction,
                &err,
                summary,
            );
            return Err(err);
        }
        if state.participants.len() >= Self::MAX_BRIDGE_PARTICIPANTS {
            let err = BridgeError::InvalidParticipant(format!(
                "Bridge participant limit of {} has been reached; cannot register `{}`.",
                Self::MAX_BRIDGE_PARTICIPANTS,
                redact_sensitive_text(&descriptor.participant_id)
            ));
            drop(state);
            let summary = format!(
                "bridge rejected registration of `{}`: participant limit ({}) reached",
                redact_sensitive_text(&descriptor.participant_id),
                Self::MAX_BRIDGE_PARTICIPANTS
            );
            self.record_denied(
                actor,
                caller_trust,
                AuditEventKind::SensitiveAction,
                &err,
                summary,
            );
            return Err(err);
        }
        state
            .participants
            .insert(descriptor.participant_id.clone(), descriptor.clone());
        drop(state);

        self.record_audit(
            actor,
            descriptor.max_trust_level,
            AuditEventKind::McpToolCall,
            AuditOutcome::Allowed,
            format!(
                "bridge registered participant `{}` role={} max_trust={} capabilities={}",
                descriptor.participant_id,
                descriptor.role.as_str(),
                descriptor.max_trust_level,
                descriptor.allowed_capabilities.len()
            ),
        );

        Ok(descriptor)
    }

    /// Validates whether `participant_id` is permitted to invoke `tool_name`.
    ///
    /// Prevents [`ParticipantRole::NonAgenticLlm`] participants from invoking privileged browser
    /// mutation tools directly, and blocks terminated or unregistered participants.
    ///
    /// # Errors
    /// - Returns [`BridgeError::ParticipantNotFound`] if `participant_id` is unregistered.
    /// - Returns [`BridgeError::ParticipantTerminated`] if the participant was terminated.
    /// - Returns [`BridgeError::NonAgenticPrivilegeDenied`] if a non-agentic LLM attempts to
    ///   invoke a privileged browser capability.
    pub fn authorize_tool_invocation(
        &self,
        participant_id: &str,
        tool_name: &str,
    ) -> Result<(), BridgeError> {
        let state = self.lock_state();
        if let Some(reason) = state.banned_participants.get(participant_id) {
            return Err(BridgeError::ParticipantPermanentlyBanned {
                participant_id: participant_id.to_owned(),
                reason: reason.clone(),
            });
        }
        if state.terminated_participants.contains(participant_id) {
            return Err(BridgeError::ParticipantTerminated(
                participant_id.to_owned(),
            ));
        }
        let participant = state
            .participants
            .get(participant_id)
            .ok_or_else(|| BridgeError::ParticipantNotFound(participant_id.to_owned()))?;
        let role = participant.role;
        let max_trust = participant.max_trust_level;
        drop(state);

        if role == ParticipantRole::NonAgenticLlm && is_privileged_browser_capability(tool_name) {
            let err = BridgeError::NonAgenticPrivilegeDenied {
                participant_id: participant_id.to_owned(),
                capability: tool_name.to_owned(),
            };
            let summary = format!(
                "bridge blocked non-agentic LLM `{participant_id}` from invoking privileged tool `{tool_name}`"
            );
            self.record_denied(
                role.to_actor_identity(participant_id),
                max_trust,
                AuditEventKind::TaintDecision,
                &err,
                summary,
            );
            return Err(err);
        }

        Ok(())
    }

    /// Returns a bounded, chronological real-time transcript snapshot of messages with
    /// `sequence_id > since_seq`, capped at `limit` (clamped to `policy.max_history_messages`).
    #[must_use]
    pub fn inspect_live_stream(&self, since_seq: u64, limit: usize) -> LiveInspectionSnapshot {
        let state = self.lock_state();
        let cap = limit.min(state.policy.max_history_messages);
        let messages = state
            .history
            .iter()
            .filter(|m| m.sequence_id > since_seq)
            .take(cap)
            .cloned()
            .collect();
        let paused_channels = state
            .channels
            .iter()
            .filter(|(_, ch)| ch.paused)
            .map(|(id, _)| id.clone())
            .collect();
        let tripped_channels = state
            .channels
            .iter()
            .filter(|(_, ch)| ch.circuit_breaker_tripped)
            .map(|(id, _)| id.clone())
            .collect();
        LiveInspectionSnapshot {
            messages,
            latest_sequence_id: state.next_sequence_id.saturating_sub(1),
            total_retained: state.history.len(),
            paused_channels,
            tripped_channels,
            banned_participants: state.banned_participants.keys().cloned().collect(),
            silenced_participants: state.silenced_participants.iter().cloned().collect(),
        }
    }

    pub(super) fn lock_state(&self) -> MutexGuard<'_, BridgeState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn current_audit_sink(&self) -> Arc<dyn AuditSink> {
        Arc::clone(
            &self
                .audit_sink
                .lock()
                .unwrap_or_else(PoisonError::into_inner),
        )
    }

    pub(super) fn record_denied(
        &self,
        actor: ActorIdentity,
        trust: TrustLevel,
        event: AuditEventKind,
        err: &BridgeError,
        summary: String,
    ) {
        self.record_audit(
            actor,
            trust,
            event,
            AuditOutcome::Denied {
                reason: err.to_string(),
            },
            summary,
        );
    }

    pub(super) fn record_audit(
        &self,
        actor: ActorIdentity,
        trust: TrustLevel,
        event: AuditEventKind,
        outcome: AuditOutcome,
        summary: String,
    ) {
        let record = AuditRecord::new(actor, trust, event, outcome, summary);
        self.current_audit_sink().record(record);
    }
}
