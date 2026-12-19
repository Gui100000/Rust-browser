use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use browser_core::{
    ActorIdentity, AuditEventKind, AuditOutcome, AuditRecord, AuditSink, InMemoryAuditSink,
    TrustLevel, redact_sensitive_text,
};

use super::chat_controls::{
    check_rate_limit_interval, push_bounded_history, scrub_bridge_text,
    validate_message_char_length, validate_message_payloads, validate_participant_descriptor,
    validate_payload_byte_budget,
};
use super::{
    BridgeChannelId, BridgeError, BridgeMessage, BridgeMessageRequest, HumanInspectionPolicy,
    LiveInspectionSnapshot, MIN_AGENT_MESSAGE_INTERVAL_MS, MessageInspectionState,
    ParticipantDescriptor, ParticipantRole, current_utc_timestamp_ms,
    is_privileged_browser_capability,
};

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

    /// Registers a participant on the bridge as a local [`TrustLevel::UserDirect`] caller.
    ///
    /// # Errors
    /// Returns a [`BridgeError`] if validation, privilege isolation, trust ceiling, ban,
    /// termination, or anti-overwrite checks fail.
    pub fn register_participant(
        &self,
        descriptor: ParticipantDescriptor,
    ) -> Result<ParticipantDescriptor, BridgeError> {
        self.register_participant_with_trust(descriptor, TrustLevel::UserDirect)
    }

    /// Registers a participant under an explicit `caller_trust` ceiling, enforcing
    /// `UserDirect`-only [`ParticipantRole::Human`] registration, `max_trust_level <= caller_trust`,
    /// and anti-overwrite protection for active, banned, or terminated IDs.
    ///
    /// # Errors
    /// Returns [`BridgeError::HumanAuthorizationRequired`], [`BridgeError::TaintEscalationDenied`],
    /// [`BridgeError::NonAgenticPrivilegeDenied`], [`BridgeError::ParticipantPermanentlyBanned`],
    /// [`BridgeError::ParticipantTerminated`], or [`BridgeError::InvalidParticipant`].
    pub fn register_participant_with_trust(
        &self,
        mut descriptor: ParticipantDescriptor,
        caller_trust: TrustLevel,
    ) -> Result<ParticipantDescriptor, BridgeError> {
        validate_participant_descriptor(&descriptor)?;

        if descriptor.role == ParticipantRole::Human && caller_trust != TrustLevel::UserDirect {
            let err = BridgeError::HumanAuthorizationRequired(
                "only TrustLevel::UserDirect callers may register Human bridge participants"
                    .to_owned(),
            );
            let summary = format!(
                "bridge denied non-UserDirect Human registration `{}` ({caller_trust:?})",
                redact_sensitive_text(&descriptor.participant_id)
            );
            self.record_denied(
                ActorIdentity::AnonymousUntrusted,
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
                "bridge denied `{}` ({}) excessive max_trust_level {:?} ({caller_trust:?})",
                redact_sensitive_text(&descriptor.participant_id),
                descriptor.role.as_str(),
                descriptor.max_trust_level
            );
            self.record_denied(
                descriptor
                    .role
                    .to_actor_identity(&descriptor.participant_id),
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
                        descriptor.role.to_actor_identity(&descriptor.participant_id),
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
                descriptor
                    .role
                    .to_actor_identity(&descriptor.participant_id),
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
                "bridge blocked overwrite of existing participant `{}` ({caller_trust:?})",
                redact_sensitive_text(&descriptor.participant_id)
            );
            self.record_denied(
                descriptor
                    .role
                    .to_actor_identity(&descriptor.participant_id),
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
            descriptor
                .role
                .to_actor_identity(&descriptor.participant_id),
            descriptor.max_trust_level,
            AuditEventKind::McpToolCall,
            AuditOutcome::Allowed,
            format!(
                "bridge registered participant `{}` role={} max_trust={:?} capabilities={}",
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

    /// Sends a message using the current UTC clock as a local [`TrustLevel::UserDirect`] caller.
    ///
    /// # Errors
    /// Returns a [`BridgeError`] if validation, rate-limit, ban, privilege, taint, pause, queue,
    /// or circuit-breaker policy is violated.
    pub fn send_message(
        &self,
        request: BridgeMessageRequest,
    ) -> Result<BridgeMessage, BridgeError> {
        self.send_message_at_with_trust(request, TrustLevel::UserDirect, current_utc_timestamp_ms())
    }

    /// Sends a message using the current UTC clock under an explicit `caller_trust` ceiling.
    ///
    /// # Errors
    /// Returns [`BridgeError::HumanAuthorizationRequired`] if a non-`UserDirect` caller sends as a
    /// [`ParticipantRole::Human`], or another [`BridgeError`] on policy violation.
    pub fn send_message_with_trust(
        &self,
        request: BridgeMessageRequest,
        caller_trust: TrustLevel,
    ) -> Result<BridgeMessage, BridgeError> {
        self.send_message_at_with_trust(request, caller_trust, current_utc_timestamp_ms())
    }

    /// Sends a message at an explicit deterministic timestamp `now_ms` as a local
    /// [`TrustLevel::UserDirect`] caller.
    ///
    /// # Errors
    /// Returns a [`BridgeError`] if validation, rate-limit, ban, privilege, taint, pause, queue,
    /// or circuit-breaker policy is violated.
    pub fn send_message_at(
        &self,
        request: BridgeMessageRequest,
        now_ms: u64,
    ) -> Result<BridgeMessage, BridgeError> {
        self.send_message_at_with_trust(request, TrustLevel::UserDirect, now_ms)
    }

    /// Sends a message at an explicit deterministic timestamp `now_ms` under `caller_trust`.
    ///
    /// # Errors
    /// Returns [`BridgeError::HumanAuthorizationRequired`] if a non-`UserDirect` caller sends as a
    /// [`ParticipantRole::Human`], or another [`BridgeError`] on policy violation.
    pub fn send_message_at_with_trust(
        &self,
        request: BridgeMessageRequest,
        caller_trust: TrustLevel,
        now_ms: u64,
    ) -> Result<BridgeMessage, BridgeError> {
        request.channel_id.validate()?;
        if let Err(err) = validate_message_payloads(&request.payload_summary, &request.payload_body)
        {
            let safe_sender = scrub_bridge_text(&request.sender_id);
            let safe_channel = scrub_bridge_text(request.channel_id.as_str());
            self.record_denied(
                ActorIdentity::AutonomousAgent {
                    agent_id: safe_sender.clone(),
                },
                request.trust_level.min(caller_trust),
                AuditEventKind::TaintDecision,
                &err,
                format!(
                    "bridge rejected invalid plain-text payload from `{safe_sender}` on channel `{safe_channel}`: {err}"
                ),
            );
            return Err(err);
        }
        validate_message_char_length(&request.payload_summary)?;
        validate_message_char_length(&request.payload_body)?;

        let mut state = self.lock_state();
        let policy = state.policy;
        validate_payload_byte_budget(
            &request.payload_summary,
            &request.payload_body,
            policy.max_payload_bytes,
        )?;

        if let Some(reason) = state.banned_participants.get(&request.sender_id) {
            let err = BridgeError::ParticipantPermanentlyBanned {
                participant_id: request.sender_id.clone(),
                reason: reason.clone(),
            };
            drop(state);
            self.record_denied(
                ActorIdentity::AutonomousAgent {
                    agent_id: request.sender_id.clone(),
                },
                request.trust_level,
                AuditEventKind::SensitiveAction,
                &err,
                format!(
                    "bridge rejected message from permanently banned participant `{}` on channel `{}`",
                    request.sender_id, request.channel_id
                ),
            );
            return Err(err);
        }
        if state.terminated_participants.contains(&request.sender_id) {
            return Err(BridgeError::ParticipantTerminated(request.sender_id));
        }
        let sender = state
            .participants
            .get(&request.sender_id)
            .cloned()
            .ok_or_else(|| BridgeError::ParticipantNotFound(request.sender_id.clone()))?;

        if sender.role == ParticipantRole::Human && caller_trust != TrustLevel::UserDirect {
            let err = BridgeError::HumanAuthorizationRequired(
                "only TrustLevel::UserDirect callers may send messages as a Human participant"
                    .to_owned(),
            );
            drop(state);
            self.record_denied(
                ActorIdentity::AnonymousUntrusted,
                caller_trust,
                AuditEventKind::TaintDecision,
                &err,
                format!(
                    "bridge denied non-UserDirect send as Human `{}` on `{}` ({caller_trust:?})",
                    redact_sensitive_text(&sender.participant_id),
                    request.channel_id
                ),
            );
            return Err(err);
        }

        if let Some(ref recipient_id) = request.recipient_id {
            if let Some(reason) = state.banned_participants.get(recipient_id) {
                return Err(BridgeError::ParticipantPermanentlyBanned {
                    participant_id: recipient_id.clone(),
                    reason: reason.clone(),
                });
            }
            if state.terminated_participants.contains(recipient_id) {
                return Err(BridgeError::ParticipantTerminated(recipient_id.clone()));
            }
            if !state.participants.contains_key(recipient_id) {
                return Err(BridgeError::ParticipantNotFound(recipient_id.clone()));
            }
        }

        // Enforce NonAgenticLlm privilege boundary on requested capabilities / direct writes.
        if sender.role == ParticipantRole::NonAgenticLlm {
            if let Some(ref cap) = request.requested_capability
                && is_privileged_browser_capability(cap)
            {
                let err = BridgeError::NonAgenticPrivilegeDenied {
                    participant_id: sender.participant_id.clone(),
                    capability: cap.clone(),
                };
                drop(state);
                let summary = format!(
                    "bridge blocked non-agentic LLM `{}` requesting privileged capability `{cap}` on channel `{}`",
                    sender.participant_id, request.channel_id
                );
                self.record_denied(
                    sender.role.to_actor_identity(&sender.participant_id),
                    request.trust_level,
                    AuditEventKind::TaintDecision,
                    &err,
                    summary,
                );
                return Err(err);
            }
            if request.writes_state {
                let err = BridgeError::NonAgenticPrivilegeDenied {
                    participant_id: sender.participant_id.clone(),
                    capability: "browser_state_write".to_owned(),
                };
                drop(state);
                let summary = format!(
                    "bridge blocked non-agentic LLM `{}` from requesting state write on channel `{}`",
                    sender.participant_id, request.channel_id
                );
                self.record_denied(
                    sender.role.to_actor_identity(&sender.participant_id),
                    request.trust_level,
                    AuditEventKind::TaintDecision,
                    &err,
                    summary,
                );
                return Err(err);
            }
        }

        // Check pause state, human silencing, and anti-loop ping-pong circuit breaker for non-human senders.
        if sender.role != ParticipantRole::Human {
            if state.silenced_participants.contains(&sender.participant_id) {
                let err = BridgeError::ParticipantSilenced(sender.participant_id.clone());
                drop(state);
                let summary = format!(
                    "bridge rejected message from silenced participant `{}` on channel `{}`",
                    redact_sensitive_text(&sender.participant_id),
                    request.channel_id
                );
                self.record_denied(
                    sender.role.to_actor_identity(&sender.participant_id),
                    request.trust_level,
                    AuditEventKind::SensitiveAction,
                    &err,
                    summary,
                );
                return Err(err);
            }
            let channel_state = state
                .channels
                .entry(request.channel_id.clone())
                .or_default();
            if channel_state.circuit_breaker_tripped {
                let err = BridgeError::CircuitBreakerTripped {
                    channel_id: request.channel_id.clone(),
                    consecutive_turns: channel_state.consecutive_agent_turns,
                    limit: policy.max_consecutive_agent_turns,
                };
                drop(state);
                let summary = format!(
                    "bridge rejected message from `{}` on channel `{}`: circuit breaker already tripped",
                    sender.participant_id, request.channel_id
                );
                self.record_denied(
                    sender.role.to_actor_identity(&sender.participant_id),
                    request.trust_level,
                    AuditEventKind::CircuitBreakerTrip,
                    &err,
                    summary,
                );
                return Err(err);
            }
            if channel_state.paused {
                let err = BridgeError::ChannelPaused {
                    channel_id: request.channel_id.clone(),
                };
                drop(state);
                let summary = format!(
                    "bridge rejected message from `{}`: channel `{}` is paused",
                    sender.participant_id, request.channel_id
                );
                self.record_denied(
                    sender.role.to_actor_identity(&sender.participant_id),
                    request.trust_level,
                    AuditEventKind::SensitiveAction,
                    &err,
                    summary,
                );
                return Err(err);
            }
            if channel_state.consecutive_agent_turns >= policy.max_consecutive_agent_turns {
                channel_state.circuit_breaker_tripped = true;
                channel_state.paused = true;
                let turns = channel_state.consecutive_agent_turns;
                let err = BridgeError::CircuitBreakerTripped {
                    channel_id: request.channel_id.clone(),
                    consecutive_turns: turns,
                    limit: policy.max_consecutive_agent_turns,
                };
                drop(state);
                self.record_audit(
                    sender.role.to_actor_identity(&sender.participant_id),
                    request.trust_level,
                    AuditEventKind::CircuitBreakerTrip,
                    AuditOutcome::HumanApprovalRequired,
                    format!(
                        "bridge tripped ping-pong circuit breaker on channel `{}` after {turns} consecutive non-human turns",
                        request.channel_id
                    ),
                );
                return Err(err);
            }

            // Enforce strict 1 message/second per-agent rate limit; spamming triggers
            // automatic permanent ban and immediate eviction.
            if let Some(&prev_ms) = state.last_message_timestamp_ms.get(&sender.participant_id)
                && let Err(elapsed_ms) = check_rate_limit_interval(prev_ms, now_ms)
            {
                let reason = format!(
                    "spam rate limit violation: sent message {elapsed_ms}ms after previous message (minimum interval: {MIN_AGENT_MESSAGE_INTERVAL_MS}ms)"
                );
                state.participants.remove(&sender.participant_id);
                state
                    .last_message_timestamp_ms
                    .remove(&sender.participant_id);
                state
                    .banned_participants
                    .insert(sender.participant_id.clone(), reason.clone());
                let err = BridgeError::ParticipantPermanentlyBanned {
                    participant_id: sender.participant_id.clone(),
                    reason: reason.clone(),
                };
                drop(state);
                self.persist_ban(&sender.participant_id, &reason);
                let summary = format!(
                    "bridge permanently banned and evicted spamming participant `{}` ({}) on channel `{}`",
                    sender.participant_id,
                    sender.role.as_str(),
                    request.channel_id
                );
                self.record_denied(
                    sender.role.to_actor_identity(&sender.participant_id),
                    request.trust_level,
                    AuditEventKind::EmergencyStop,
                    &err,
                    summary,
                );
                return Err(err);
            }
        }

        // Strict taint monotonicity evaluation.
        let mut effective_max_trust = sender.max_trust_level.min(caller_trust);
        let mut taint_reason = if caller_trust < sender.max_trust_level {
            format!("caller trust ceiling is {caller_trust:?}")
        } else {
            format!(
                "sender `{}` max_trust_level is {:?}",
                sender.participant_id, sender.max_trust_level
            )
        };

        if sender.role != ParticipantRole::Human {
            if effective_max_trust > TrustLevel::ExternalToolOutput {
                effective_max_trust = TrustLevel::ExternalToolOutput;
                taint_reason = format!(
                    "{} participants cannot elevate trust to UserDirect or TrustedSystem",
                    sender.role.as_str()
                );
            }

            if let Some(source_seq) = request.source_sequence_id {
                // Fail closed to UntrustedWebContent if the referenced source was evicted or unknown.
                let source_trust = state
                    .history
                    .iter()
                    .find(|msg| msg.sequence_id == source_seq)
                    .map_or(TrustLevel::UntrustedWebContent, |msg| msg.trust_level);
                if source_trust < effective_max_trust {
                    effective_max_trust = source_trust;
                    taint_reason = format!(
                        "forwarded source message #{source_seq} carries {source_trust:?} taint"
                    );
                }
            }

            if let Some(channel_watermark) = state
                .channels
                .get(&request.channel_id)
                .and_then(|ch| ch.taint_watermark)
                && channel_watermark < effective_max_trust
            {
                effective_max_trust = channel_watermark;
                taint_reason = format!(
                    "channel `{}` carries active {channel_watermark:?} taint watermark",
                    request.channel_id
                );
            }
        }

        if request.trust_level > effective_max_trust {
            // Record a BlockedByTaint entry in the bounded transcript so human inspectors see
            // the blocked privilege-escalation attempt in real time.
            let blocked_seq = state.next_sequence_id;
            state.next_sequence_id = state.next_sequence_id.saturating_add(1);
            let blocked_msg = BridgeMessage {
                sequence_id: blocked_seq,
                channel_id: request.channel_id.clone(),
                sender_id: sender.participant_id.clone(),
                sender_role: sender.role,
                recipient_id: request.recipient_id.clone(),
                timestamp_ms: now_ms,
                payload_summary: format!(
                    "[BLOCKED BY TAINT] {}",
                    scrub_bridge_text(&request.payload_summary)
                ),
                payload_body: "[blocked: taint escalation attempt denied]".to_owned(),
                trust_level: effective_max_trust,
                inspection_state: MessageInspectionState::BlockedByTaint,
            };
            push_bounded_history(&mut state.history, blocked_msg, policy.max_history_messages);
            if sender.role != ParticipantRole::Human {
                state
                    .last_message_timestamp_ms
                    .insert(sender.participant_id.clone(), now_ms);
            }

            let err = BridgeError::TaintEscalationDenied {
                requested: request.trust_level,
                effective_max: effective_max_trust,
                reason: taint_reason,
            };
            drop(state);
            let summary = format!(
                "bridge blocked taint escalation seq={blocked_seq} sender=`{}` channel=`{}` requested={:?} ceiling={:?}",
                sender.participant_id, request.channel_id, request.trust_level, effective_max_trust
            );
            self.record_denied(
                sender.role.to_actor_identity(&sender.participant_id),
                request.trust_level,
                AuditEventKind::TaintDecision,
                &err,
                summary,
            );
            return Err(err);
        }

        // Determine inspection state (optional human approval for cross-agent writes).
        let is_cross_agent_write = sender.role != ParticipantRole::Human
            && (request.writes_state
                || request
                    .requested_capability
                    .as_deref()
                    .is_some_and(is_privileged_browser_capability));

        let inspection_state =
            if policy.require_human_approval_for_cross_agent_writes && is_cross_agent_write {
                let pending_count = state
                    .history
                    .iter()
                    .filter(|msg| {
                        msg.channel_id == request.channel_id
                            && msg.inspection_state == MessageInspectionState::PausedForHumanReview
                    })
                    .count();
                if pending_count >= policy.max_pending_messages_per_channel {
                    return Err(BridgeError::QueueFull {
                        channel_id: request.channel_id,
                        max_pending: policy.max_pending_messages_per_channel,
                    });
                }
                MessageInspectionState::PausedForHumanReview
            } else {
                MessageInspectionState::Visible
            };

        let seq = state.next_sequence_id;
        state.next_sequence_id = state.next_sequence_id.saturating_add(1);

        let scrubbed_summary = scrub_bridge_text(&request.payload_summary);
        let scrubbed_body = scrub_bridge_text(&request.payload_body);

        let message = BridgeMessage {
            sequence_id: seq,
            channel_id: request.channel_id.clone(),
            sender_id: sender.participant_id.clone(),
            sender_role: sender.role,
            recipient_id: request.recipient_id.clone(),
            timestamp_ms: now_ms,
            payload_summary: scrubbed_summary,
            payload_body: scrubbed_body,
            trust_level: request.trust_level,
            inspection_state,
        };

        push_bounded_history(
            &mut state.history,
            message.clone(),
            policy.max_history_messages,
        );

        if sender.role != ParticipantRole::Human {
            state
                .last_message_timestamp_ms
                .insert(sender.participant_id.clone(), now_ms);
        }

        let channel_state = state
            .channels
            .entry(request.channel_id.clone())
            .or_default();
        if sender.role == ParticipantRole::Human {
            channel_state.consecutive_agent_turns = 0;
            channel_state.circuit_breaker_tripped = false;
            channel_state.taint_watermark = None;
        } else {
            channel_state.consecutive_agent_turns =
                channel_state.consecutive_agent_turns.saturating_add(1);
            if request.trust_level <= TrustLevel::ExternalToolOutput {
                channel_state.taint_watermark = Some(match channel_state.taint_watermark {
                    Some(existing) => existing.min(request.trust_level),
                    None => request.trust_level,
                });
            }
        }
        drop(state);

        let audit_outcome = if inspection_state == MessageInspectionState::PausedForHumanReview {
            AuditOutcome::HumanApprovalRequired
        } else {
            AuditOutcome::Allowed
        };
        let recipient_label = message.recipient_id.as_deref().unwrap_or("broadcast");
        self.record_audit(
            sender.role.to_actor_identity(&sender.participant_id),
            message.trust_level,
            AuditEventKind::McpToolCall,
            audit_outcome,
            format!(
                "bridge message seq={} channel=`{}` from=`{}` ({}) to=`{recipient_label}` trust={:?} state={:?} summary={}",
                message.sequence_id,
                message.channel_id,
                message.sender_id,
                message.sender_role.as_str(),
                message.trust_level,
                message.inspection_state,
                scrub_bridge_text(&message.payload_summary)
            ),
        );

        Ok(message)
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
