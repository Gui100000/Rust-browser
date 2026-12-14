use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use browser_core::{
    ActorIdentity, AuditEventKind, AuditOutcome, AuditRecord, AuditSink, InMemoryAuditSink,
    TrustLevel, redact_sensitive_text,
};

use super::{
    BridgeChannelId, BridgeError, BridgeMessage, BridgeMessageRequest, HumanInspectionPolicy,
    HumanInterventionAction, HumanInterventionOutcome, LiveInspectionSnapshot,
    MAX_CAPABILITIES_PER_PARTICIPANT, MAX_DISPLAY_NAME_LEN, MAX_PARTICIPANT_ID_LEN,
    MessageInspectionState, ParticipantDescriptor, ParticipantRole, current_utc_timestamp_ms,
    is_privileged_browser_capability, truncate_for_debug, validate_identifier,
};

#[derive(Debug, Default)]
struct ChannelState {
    paused: bool,
    circuit_breaker_tripped: bool,
    consecutive_agent_turns: usize,
    taint_watermark: Option<TrustLevel>,
}

#[derive(Debug)]
struct BridgeState {
    policy: HumanInspectionPolicy,
    participants: BTreeMap<String, ParticipantDescriptor>,
    terminated_participants: BTreeSet<String>,
    channels: BTreeMap<BridgeChannelId, ChannelState>,
    history: VecDeque<BridgeMessage>,
    next_sequence_id: u64,
}

/// Thread-safe multi-agent and agent-to-non-agentic-LLM collaboration bridge with real-time
/// human inspection, strict taint monotonicity, bounded history, ping-pong circuit breaking,
/// and non-pausable redacted [`AuditSink`] logging.
pub struct MultiAgentBridge {
    state: Mutex<BridgeState>,
    audit_sink: Mutex<Arc<dyn AuditSink>>,
}

impl fmt::Debug for MultiAgentBridge {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let state = self.lock_state();
        f.debug_struct("MultiAgentBridge")
            .field("policy", &state.policy)
            .field("participant_count", &state.participants.len())
            .field("terminated_count", &state.terminated_participants.len())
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
                channels: BTreeMap::new(),
                history: VecDeque::new(),
                next_sequence_id: 1,
            }),
            audit_sink: Mutex::new(audit_sink),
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

    /// Registers a participant on the bridge after validating identifier bounds and enforcing
    /// [`ParticipantRole::NonAgenticLlm`] privilege boundaries.
    ///
    /// # Errors
    /// - Returns [`BridgeError::InvalidParticipant`] if fields fail validation.
    /// - Returns [`BridgeError::NonAgenticPrivilegeDenied`] if a [`ParticipantRole::NonAgenticLlm`]
    ///   requests any privileged browser mutation capability.
    /// - Returns [`BridgeError::TaintEscalationDenied`] if a non-human participant declares a
    ///   `max_trust_level` above [`TrustLevel::ExternalToolOutput`].
    pub fn register_participant(
        &self,
        descriptor: ParticipantDescriptor,
    ) -> Result<ParticipantDescriptor, BridgeError> {
        validate_identifier(
            "participant_id",
            &descriptor.participant_id,
            MAX_PARTICIPANT_ID_LEN,
        )?;
        if descriptor.display_name.trim().is_empty() {
            return Err(BridgeError::InvalidParticipant(
                "display_name must not be empty".to_owned(),
            ));
        }
        if descriptor.display_name.len() > MAX_DISPLAY_NAME_LEN {
            return Err(BridgeError::InvalidParticipant(format!(
                "display_name exceeds maximum length of {MAX_DISPLAY_NAME_LEN} bytes"
            )));
        }
        if descriptor.allowed_capabilities.len() > MAX_CAPABILITIES_PER_PARTICIPANT {
            return Err(BridgeError::InvalidParticipant(format!(
                "allowed_capabilities exceeds maximum of {MAX_CAPABILITIES_PER_PARTICIPANT} entries"
            )));
        }

        if descriptor.role != ParticipantRole::Human
            && descriptor.max_trust_level > TrustLevel::ExternalToolOutput
        {
            let err = BridgeError::TaintEscalationDenied {
                requested: descriptor.max_trust_level,
                effective_max: TrustLevel::ExternalToolOutput,
                reason: format!(
                    "{} participants cannot originate UserDirect or TrustedSystem trust levels",
                    descriptor.role.as_str()
                ),
            };
            self.record_audit(
                descriptor.role.to_actor_identity(&descriptor.participant_id),
                descriptor.max_trust_level,
                AuditEventKind::TaintDecision,
                AuditOutcome::Denied {
                    reason: err.to_string(),
                },
                format!(
                    "bridge denied participant `{}` ({}) registration: excessive max_trust_level {:?}",
                    descriptor.participant_id,
                    descriptor.role.as_str(),
                    descriptor.max_trust_level
                ),
            );
            return Err(err);
        }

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
        if state
            .terminated_participants
            .contains(&descriptor.participant_id)
        {
            return Err(BridgeError::ParticipantTerminated(
                descriptor.participant_id,
            ));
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
            self.record_audit(
                role.to_actor_identity(participant_id),
                max_trust,
                AuditEventKind::TaintDecision,
                AuditOutcome::Denied {
                    reason: err.to_string(),
                },
                format!(
                    "bridge blocked non-agentic LLM `{participant_id}` from invoking privileged tool `{tool_name}`"
                ),
            );
            return Err(err);
        }

        Ok(())
    }

    /// Sends a message over [`MultiAgentBridge`], enforcing participant registration, payload
    /// size limits, channel pause state, per-channel ping-pong circuit breaking,
    /// [`ParticipantRole::NonAgenticLlm`] privilege isolation, strict taint monotonicity,
    /// optional human approval for cross-agent writes, bounded ring-buffer history, and
    /// non-pausable redacted [`AuditSink`] logging.
    ///
    /// # Errors
    /// Returns a [`BridgeError`] variant if any validation, privilege, taint, pause, queue, or
    /// circuit-breaker policy is violated.
    pub fn send_message(
        &self,
        request: BridgeMessageRequest,
    ) -> Result<BridgeMessage, BridgeError> {
        request.channel_id.validate()?;

        let mut state = self.lock_state();
        let policy = state.policy;

        let payload_len = request.payload_summary.len() + request.payload_body.len();
        if payload_len > policy.max_payload_bytes {
            return Err(BridgeError::PayloadTooLarge {
                len: payload_len,
                max: policy.max_payload_bytes,
            });
        }

        if state.terminated_participants.contains(&request.sender_id) {
            return Err(BridgeError::ParticipantTerminated(request.sender_id));
        }
        let sender = state
            .participants
            .get(&request.sender_id)
            .cloned()
            .ok_or_else(|| BridgeError::ParticipantNotFound(request.sender_id.clone()))?;

        if let Some(ref recipient_id) = request.recipient_id {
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
                self.record_audit(
                    sender.role.to_actor_identity(&sender.participant_id),
                    request.trust_level,
                    AuditEventKind::TaintDecision,
                    AuditOutcome::Denied {
                        reason: err.to_string(),
                    },
                    format!(
                        "bridge blocked non-agentic LLM `{}` requesting privileged capability `{cap}` on channel `{}`",
                        sender.participant_id, request.channel_id
                    ),
                );
                return Err(err);
            }
            if request.writes_state {
                let err = BridgeError::NonAgenticPrivilegeDenied {
                    participant_id: sender.participant_id.clone(),
                    capability: "browser_state_write".to_owned(),
                };
                drop(state);
                self.record_audit(
                    sender.role.to_actor_identity(&sender.participant_id),
                    request.trust_level,
                    AuditEventKind::TaintDecision,
                    AuditOutcome::Denied {
                        reason: err.to_string(),
                    },
                    format!(
                        "bridge blocked non-agentic LLM `{}` from requesting state write on channel `{}`",
                        sender.participant_id, request.channel_id
                    ),
                );
                return Err(err);
            }
        }

        // Check pause state and anti-loop ping-pong circuit breaker for non-human senders.
        if sender.role != ParticipantRole::Human {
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
                self.record_audit(
                    sender.role.to_actor_identity(&sender.participant_id),
                    request.trust_level,
                    AuditEventKind::CircuitBreakerTrip,
                    AuditOutcome::Denied {
                        reason: err.to_string(),
                    },
                    format!(
                        "bridge rejected message from `{}` on channel `{}`: circuit breaker already tripped",
                        sender.participant_id, request.channel_id
                    ),
                );
                return Err(err);
            }
            if channel_state.paused {
                let err = BridgeError::ChannelPaused {
                    channel_id: request.channel_id.clone(),
                };
                drop(state);
                self.record_audit(
                    sender.role.to_actor_identity(&sender.participant_id),
                    request.trust_level,
                    AuditEventKind::SensitiveAction,
                    AuditOutcome::Denied {
                        reason: err.to_string(),
                    },
                    format!(
                        "bridge rejected message from `{}`: channel `{}` is paused",
                        sender.participant_id, request.channel_id
                    ),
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
        }

        // Strict taint monotonicity evaluation.
        let mut effective_max_trust = sender.max_trust_level;
        let mut taint_reason = format!(
            "sender `{}` max_trust_level is {:?}",
            sender.participant_id, sender.max_trust_level
        );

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
                timestamp_ms: current_utc_timestamp_ms(),
                payload_summary: format!(
                    "[BLOCKED BY TAINT] {}",
                    redact_sensitive_text(&request.payload_summary)
                ),
                payload_body: "[blocked: taint escalation attempt denied]".to_owned(),
                trust_level: effective_max_trust,
                inspection_state: MessageInspectionState::BlockedByTaint,
            };
            push_bounded_history(&mut state.history, blocked_msg, policy.max_history_messages);

            let err = BridgeError::TaintEscalationDenied {
                requested: request.trust_level,
                effective_max: effective_max_trust,
                reason: taint_reason,
            };
            drop(state);
            self.record_audit(
                sender.role.to_actor_identity(&sender.participant_id),
                request.trust_level,
                AuditEventKind::TaintDecision,
                AuditOutcome::Denied {
                    reason: err.to_string(),
                },
                format!(
                    "bridge blocked taint escalation seq={blocked_seq} sender=`{}` channel=`{}` requested={:?} ceiling={:?}",
                    sender.participant_id,
                    request.channel_id,
                    request.trust_level,
                    effective_max_trust
                ),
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

        let message = BridgeMessage {
            sequence_id: seq,
            channel_id: request.channel_id.clone(),
            sender_id: sender.participant_id.clone(),
            sender_role: sender.role,
            recipient_id: request.recipient_id.clone(),
            timestamp_ms: current_utc_timestamp_ms(),
            payload_summary: request.payload_summary,
            payload_body: request.payload_body,
            trust_level: request.trust_level,
            inspection_state,
        };

        push_bounded_history(
            &mut state.history,
            message.clone(),
            policy.max_history_messages,
        );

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
                redact_sensitive_text(&message.payload_summary)
            ),
        );

        Ok(message)
    }

    /// Returns a bounded, chronological real-time transcript snapshot of messages with
    /// `sequence_id > since_seq`, capped at `limit` (clamped to `policy.max_history_messages`).
    #[must_use]
    pub fn inspect_live_stream(&self, since_seq: u64, limit: usize) -> LiveInspectionSnapshot {
        let state = self.lock_state();
        let effective_limit = limit.min(state.policy.max_history_messages);
        let messages: Vec<BridgeMessage> = state
            .history
            .iter()
            .filter(|msg| msg.sequence_id > since_seq)
            .take(effective_limit)
            .cloned()
            .collect();
        let latest_sequence_id = state.next_sequence_id.saturating_sub(1);
        let total_retained = state.history.len();
        let paused_channels: Vec<BridgeChannelId> = state
            .channels
            .iter()
            .filter(|(_, ch)| ch.paused)
            .map(|(id, _)| id.clone())
            .collect();
        let tripped_channels: Vec<BridgeChannelId> = state
            .channels
            .iter()
            .filter(|(_, ch)| ch.circuit_breaker_tripped)
            .map(|(id, _)| id.clone())
            .collect();

        LiveInspectionSnapshot {
            messages,
            latest_sequence_id,
            total_retained,
            paused_channels,
            tripped_channels,
        }
    }

    /// Executes a real-time [`HumanInterventionAction`] on `channel_id`.
    ///
    /// Strictly requires `trust == TrustLevel::UserDirect`; any non-human or untrusted caller is
    /// denied and logged to the non-pausable [`AuditSink`].
    ///
    /// # Errors
    /// - Returns [`BridgeError::HumanAuthorizationRequired`] if `trust != TrustLevel::UserDirect`.
    /// - Returns [`BridgeError::InvalidChannelId`] if `channel_id` fails validation.
    /// - Returns [`BridgeError::MessageNotFound`] if `RedactMessage` targets an unknown sequence ID.
    /// - Returns [`BridgeError::ParticipantNotFound`] or [`BridgeError::InvalidParticipant`] if
    ///   `TerminateAgent` targets an unknown participant or a [`ParticipantRole::Human`].
    pub fn human_intervene(
        &self,
        channel_id: &BridgeChannelId,
        action: HumanInterventionAction,
        actor: ActorIdentity,
        trust: TrustLevel,
    ) -> Result<HumanInterventionOutcome, BridgeError> {
        channel_id.validate()?;

        if trust != TrustLevel::UserDirect {
            let err = BridgeError::HumanAuthorizationRequired(
                "only direct local human operators (TrustLevel::UserDirect) may intervene on the multi-agent bridge"
                    .to_owned(),
            );
            self.record_audit(
                actor,
                trust,
                AuditEventKind::SensitiveAction,
                AuditOutcome::Denied {
                    reason: err.to_string(),
                },
                format!(
                    "bridge denied non-human intervention on channel `{channel_id}` with trust={trust:?}"
                ),
            );
            return Err(err);
        }

        let mut state = self.lock_state();
        let policy = state.policy;
        let mut affected_sequence_ids = Vec::new();
        let mut injected_message = None;
        let mut terminated_participant_id = None;
        let audit_summary: String;
        let audit_event: AuditEventKind;
        let audit_outcome: AuditOutcome;

        match action {
            HumanInterventionAction::Approve => {
                for msg in &mut state.history {
                    if msg.channel_id == *channel_id
                        && msg.inspection_state == MessageInspectionState::PausedForHumanReview
                    {
                        msg.inspection_state = MessageInspectionState::Visible;
                        affected_sequence_ids.push(msg.sequence_id);
                    }
                }
                audit_event = AuditEventKind::HandoffResolved;
                audit_outcome = AuditOutcome::Approved;
                audit_summary = format!(
                    "human approved {} pending message(s) on channel `{channel_id}`",
                    affected_sequence_ids.len()
                );
            }
            HumanInterventionAction::PauseChannel => {
                let ch = state.channels.entry(channel_id.clone()).or_default();
                ch.paused = true;
                audit_event = AuditEventKind::HandoffTriggered;
                audit_outcome = AuditOutcome::Allowed;
                audit_summary = format!("human paused bridge channel `{channel_id}`");
            }
            HumanInterventionAction::ResumeChannel => {
                let ch = state.channels.entry(channel_id.clone()).or_default();
                ch.paused = false;
                ch.circuit_breaker_tripped = false;
                ch.consecutive_agent_turns = 0;
                audit_event = AuditEventKind::HandoffResolved;
                audit_outcome = AuditOutcome::Approved;
                audit_summary = format!(
                    "human resumed bridge channel `{channel_id}` and reset anti-loop counter"
                );
            }
            HumanInterventionAction::RedactMessage {
                sequence_id,
                replacement,
            } => {
                let Some(msg) = state
                    .history
                    .iter_mut()
                    .find(|msg| msg.sequence_id == sequence_id && msg.channel_id == *channel_id)
                else {
                    return Err(BridgeError::MessageNotFound { sequence_id });
                };
                let sanitized_replacement = if replacement.trim().is_empty() {
                    "[REDACTED BY HUMAN]".to_owned()
                } else {
                    redact_sensitive_text(&replacement)
                };
                msg.payload_summary.clone_from(&sanitized_replacement);
                msg.payload_body = sanitized_replacement;
                msg.inspection_state = MessageInspectionState::RedactedByHuman;
                affected_sequence_ids.push(sequence_id);
                audit_event = AuditEventKind::SensitiveAction;
                audit_outcome = AuditOutcome::Allowed;
                audit_summary =
                    format!("human redacted message seq={sequence_id} on channel `{channel_id}`");
            }
            HumanInterventionAction::InjectHumanDirective { message } => {
                if message.trim().is_empty() {
                    return Err(BridgeError::InvalidParticipant(
                        "human directive message must not be empty".to_owned(),
                    ));
                }
                if message.len() > policy.max_payload_bytes {
                    return Err(BridgeError::PayloadTooLarge {
                        len: message.len(),
                        max: policy.max_payload_bytes,
                    });
                }
                let seq = state.next_sequence_id;
                state.next_sequence_id = state.next_sequence_id.saturating_add(1);
                let directive = BridgeMessage {
                    sequence_id: seq,
                    channel_id: channel_id.clone(),
                    sender_id: "human_operator".to_owned(),
                    sender_role: ParticipantRole::Human,
                    recipient_id: None,
                    timestamp_ms: current_utc_timestamp_ms(),
                    payload_summary: truncate_for_debug(&message, 120),
                    payload_body: message,
                    trust_level: TrustLevel::UserDirect,
                    inspection_state: MessageInspectionState::Visible,
                };
                push_bounded_history(
                    &mut state.history,
                    directive.clone(),
                    policy.max_history_messages,
                );
                let ch = state.channels.entry(channel_id.clone()).or_default();
                ch.consecutive_agent_turns = 0;
                ch.circuit_breaker_tripped = false;
                ch.taint_watermark = None;
                affected_sequence_ids.push(seq);
                audit_event = AuditEventKind::HandoffResolved;
                audit_outcome = AuditOutcome::Approved;
                audit_summary = format!(
                    "human injected directive seq={seq} into channel `{channel_id}`: {}",
                    redact_sensitive_text(&directive.payload_summary)
                );
                injected_message = Some(directive);
            }
            HumanInterventionAction::TerminateAgent { participant_id } => {
                let participant = state
                    .participants
                    .get(&participant_id)
                    .ok_or_else(|| BridgeError::ParticipantNotFound(participant_id.clone()))?;
                if participant.role == ParticipantRole::Human {
                    return Err(BridgeError::InvalidParticipant(
                        "cannot terminate a Human participant".to_owned(),
                    ));
                }
                state.terminated_participants.insert(participant_id.clone());
                terminated_participant_id = Some(participant_id.clone());
                audit_event = AuditEventKind::EmergencyStop;
                audit_outcome = AuditOutcome::Allowed;
                audit_summary = format!(
                    "human terminated participant `{participant_id}` via channel `{channel_id}`"
                );
            }
        }

        let (channel_paused, circuit_breaker_tripped) = state
            .channels
            .get(channel_id)
            .map_or((false, false), |ch| (ch.paused, ch.circuit_breaker_tripped));
        drop(state);

        self.record_audit(actor, trust, audit_event, audit_outcome, audit_summary);

        Ok(HumanInterventionOutcome {
            channel_id: channel_id.clone(),
            channel_paused,
            circuit_breaker_tripped,
            affected_sequence_ids,
            injected_message,
            terminated_participant_id,
        })
    }

    fn lock_state(&self) -> MutexGuard<'_, BridgeState> {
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

    fn record_audit(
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

fn push_bounded_history(
    history: &mut VecDeque<BridgeMessage>,
    message: BridgeMessage,
    max_history: usize,
) {
    while history.len() >= max_history {
        history.pop_front();
    }
    history.push_back(message);
}
