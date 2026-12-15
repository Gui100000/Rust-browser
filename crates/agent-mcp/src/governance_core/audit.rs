use browser_core::{
    ActionActorSegment, ActionOutcome, ActionSeverity, ActorIdentity, AuditOutcome,
    BrowserActionLogEntry, BrowserActionLogStore, ControlMode, TabId, TrustLevel,
};

use crate::multi_agent_bridge::BridgeError;
use crate::protocol::AgentError;
use crate::session_handoff::SessionHandoffError;

/// Maps an [`AgentError`] to its corresponding compliance [`AuditOutcome`].
pub(crate) fn audit_outcome_for_error(err: &AgentError) -> AuditOutcome {
    match err {
        AgentError::HumanApprovalRequired(_) | AgentError::CircuitBreakerTripped => {
            AuditOutcome::HumanApprovalRequired
        }
        AgentError::TaintDenied(reason)
        | AgentError::NavigationBlocked(reason)
        | AgentError::HookBlocked(reason)
        | AgentError::RightsOptOutBlocked { reason } => AuditOutcome::Denied {
            reason: reason.clone(),
        },
        AgentError::ZeroTokenSleepActive => AuditOutcome::Denied {
            reason: "zero-token sleep active".to_owned(),
        },
        AgentError::Bridge(err) => match err {
            BridgeError::TaintEscalationDenied { .. }
            | BridgeError::NonAgenticPrivilegeDenied { .. }
            | BridgeError::HumanAuthorizationRequired(_)
            | BridgeError::ChannelPaused { .. }
            | BridgeError::ParticipantTerminated(_)
            | BridgeError::ParticipantPermanentlyBanned { .. }
            | BridgeError::ParticipantSilenced(_)
            | BridgeError::NonTextPayload(_) => AuditOutcome::Denied {
                reason: err.to_string(),
            },
            BridgeError::CircuitBreakerTripped { .. } => AuditOutcome::HumanApprovalRequired,
            BridgeError::InvalidParticipant(_)
            | BridgeError::ParticipantNotFound(_)
            | BridgeError::InvalidChannelId(_)
            | BridgeError::MessageTooLong { .. }
            | BridgeError::PayloadTooLarge { .. }
            | BridgeError::QueueFull { .. }
            | BridgeError::MessageNotFound { .. } => AuditOutcome::Error {
                message: err.to_string(),
            },
        },
        AgentError::SessionHandoff(err) => match err {
            SessionHandoffError::TaintEscalationDenied { .. }
            | SessionHandoffError::TrustDowngradeOverwriteDenied { .. }
            | SessionHandoffError::TrustBoundaryDeleteDenied { .. }
            | SessionHandoffError::EvictionTrustBoundaryDenied { .. } => AuditOutcome::Denied {
                reason: err.to_string(),
            },
            SessionHandoffError::InvalidHandoffId(_)
            | SessionHandoffError::EmptyField(_)
            | SessionHandoffError::LimitExceeded { .. }
            | SessionHandoffError::UnsupportedSchemaVersion { .. }
            | SessionHandoffError::PacketNotFound(_) => AuditOutcome::Error {
                message: err.to_string(),
            },
        },
        AgentError::Core(_)
        | AgentError::Engine(_)
        | AgentError::Rollback(_)
        | AgentError::Protocol(_) => AuditOutcome::Error {
            message: err.to_string(),
        },
    }
}

pub(crate) const fn action_log_segment_for_actor(
    actor: &ActorIdentity,
    mode: ControlMode,
) -> ActionActorSegment {
    match actor {
        ActorIdentity::Human => ActionActorSegment::Human,
        ActorIdentity::AutonomousAgent { .. } => ActionActorSegment::AiAgent,
        ActorIdentity::HeadlessGrounding { .. } => ActionActorSegment::NonAgenticLlm,
        ActorIdentity::AnonymousUntrusted => match mode {
            ControlMode::HumanGui => ActionActorSegment::Human,
            ControlMode::HeadlessGrounding => ActionActorSegment::NonAgenticLlm,
            ControlMode::AutonomousAgent | ControlMode::Collaborative => {
                ActionActorSegment::AiAgent
            }
        },
    }
}

pub(crate) fn action_log_actor_id(actor: &ActorIdentity) -> String {
    match actor {
        ActorIdentity::Human => "human".to_owned(),
        ActorIdentity::AutonomousAgent { agent_id } => agent_id.clone(),
        ActorIdentity::HeadlessGrounding { client_id } => client_id.clone(),
        ActorIdentity::AnonymousUntrusted => "anonymous_untrusted".to_owned(),
    }
}

pub(crate) fn action_log_classification_for_error(
    err: &AgentError,
) -> (ActionSeverity, ActionOutcome, &'static str) {
    match err {
        AgentError::HumanApprovalRequired(_) => (
            ActionSeverity::Warning,
            ActionOutcome::WaitingForHuman,
            "HUMAN_APPROVAL_REQUIRED",
        ),
        AgentError::CircuitBreakerTripped => (
            ActionSeverity::Warning,
            ActionOutcome::WaitingForHuman,
            "CIRCUIT_BREAKER_TRIPPED",
        ),
        AgentError::TaintDenied(_) => (
            ActionSeverity::Blocked,
            ActionOutcome::DeniedByPolicy,
            "TAINT_DENIED",
        ),
        AgentError::NavigationBlocked(_) => (
            ActionSeverity::Blocked,
            ActionOutcome::DeniedByPolicy,
            "NAVIGATION_BLOCKED",
        ),
        AgentError::HookBlocked(_) => (
            ActionSeverity::Blocked,
            ActionOutcome::DeniedByPolicy,
            "HOOK_BLOCKED",
        ),
        AgentError::RightsOptOutBlocked { .. } => (
            ActionSeverity::Blocked,
            ActionOutcome::DeniedByPolicy,
            "RIGHTS_OPT_OUT_BLOCKED",
        ),
        AgentError::ZeroTokenSleepActive => (
            ActionSeverity::Blocked,
            ActionOutcome::DeniedByPolicy,
            "ZERO_TOKEN_SLEEP",
        ),
        AgentError::SessionHandoff(SessionHandoffError::TaintEscalationDenied { .. }) => (
            ActionSeverity::Blocked,
            ActionOutcome::DeniedByPolicy,
            "HANDOFF_TAINT_ESCALATION",
        ),
        AgentError::SessionHandoff(
            SessionHandoffError::TrustDowngradeOverwriteDenied { .. }
            | SessionHandoffError::TrustBoundaryDeleteDenied { .. }
            | SessionHandoffError::EvictionTrustBoundaryDenied { .. },
        ) => (
            ActionSeverity::Blocked,
            ActionOutcome::DeniedByPolicy,
            "HANDOFF_TRUST_BOUNDARY_DENIED",
        ),
        AgentError::SessionHandoff(_) => (
            ActionSeverity::Error,
            ActionOutcome::Failed,
            "SESSION_HANDOFF_ERROR",
        ),
        AgentError::Bridge(bridge_err) => match bridge_err {
            BridgeError::TaintEscalationDenied { .. }
            | BridgeError::NonAgenticPrivilegeDenied { .. }
            | BridgeError::HumanAuthorizationRequired(_)
            | BridgeError::ChannelPaused { .. }
            | BridgeError::ParticipantTerminated(_)
            | BridgeError::ParticipantPermanentlyBanned { .. }
            | BridgeError::ParticipantSilenced(_)
            | BridgeError::NonTextPayload(_) => (
                ActionSeverity::Blocked,
                ActionOutcome::DeniedByPolicy,
                "BRIDGE_POLICY_DENIED",
            ),
            BridgeError::CircuitBreakerTripped { .. } => (
                ActionSeverity::Warning,
                ActionOutcome::WaitingForHuman,
                "BRIDGE_CIRCUIT_BREAKER",
            ),
            BridgeError::InvalidParticipant(_)
            | BridgeError::ParticipantNotFound(_)
            | BridgeError::InvalidChannelId(_)
            | BridgeError::MessageTooLong { .. }
            | BridgeError::PayloadTooLarge { .. }
            | BridgeError::QueueFull { .. }
            | BridgeError::MessageNotFound { .. } => {
                (ActionSeverity::Error, ActionOutcome::Failed, "BRIDGE_ERROR")
            }
        },
        AgentError::Rollback(_) => (
            ActionSeverity::Error,
            ActionOutcome::Failed,
            "ROLLBACK_ERROR",
        ),
        AgentError::Core(_) => (ActionSeverity::Error, ActionOutcome::Failed, "CORE_ERROR"),
        AgentError::Engine(_) => (ActionSeverity::Error, ActionOutcome::Failed, "ENGINE_ERROR"),
        AgentError::Protocol(_) => (
            ActionSeverity::Error,
            ActionOutcome::Failed,
            "PROTOCOL_ERROR",
        ),
    }
}

use super::GovernanceServices;

impl GovernanceServices {
    /// Records a segmented [`BrowserActionLogEntry`] into [`BrowserActionLogStore`] with an
    /// explicit source tag (`"mcp"`, `"cdp"`, `"grounding"`, `"human"`), accurate actor segment,
    /// severity/outcome classification, optional target, and correlation tag.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn record_browser_action(
        &self,
        source_tag: &str,
        actor: &ActorIdentity,
        mode: ControlMode,
        trust: TrustLevel,
        tab_id: Option<TabId>,
        action_name: &str,
        target: Option<&str>,
        summary: impl Into<String>,
        correlation_id: Option<&str>,
        error: Option<&AgentError>,
    ) {
        let (severity, outcome, error_code) = match error {
            None => (ActionSeverity::Info, ActionOutcome::Succeeded, None),
            Some(err) => {
                let (sev, out, code) = action_log_classification_for_error(err);
                (sev, out, Some(code))
            }
        };
        self.record_browser_action_classified(
            source_tag,
            actor,
            mode,
            trust,
            tab_id,
            action_name,
            target,
            summary.into(),
            correlation_id,
            severity,
            outcome,
            error_code,
        );
    }

    /// Records a segmented [`BrowserActionLogEntry`] for an action paused under
    /// [`browser_core::HandoffState::WaitingForHuman`] (e.g., MCP `call_tool_v2` waiting early returns).
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn record_browser_action_waiting(
        &self,
        source_tag: &str,
        actor: &ActorIdentity,
        mode: ControlMode,
        trust: TrustLevel,
        tab_id: Option<TabId>,
        action_name: &str,
        target: Option<&str>,
        summary: impl Into<String>,
        correlation_id: Option<&str>,
    ) {
        self.record_browser_action_classified(
            source_tag,
            actor,
            mode,
            trust,
            tab_id,
            action_name,
            target,
            summary.into(),
            correlation_id,
            ActionSeverity::Warning,
            ActionOutcome::WaitingForHuman,
            Some("WAITING_FOR_HUMAN"),
        );
    }

    #[allow(clippy::too_many_arguments)]
    fn record_browser_action_classified(
        &self,
        source_tag: &str,
        actor: &ActorIdentity,
        mode: ControlMode,
        trust: TrustLevel,
        tab_id: Option<TabId>,
        action_name: &str,
        target: Option<&str>,
        summary: String,
        correlation_id: Option<&str>,
        severity: ActionSeverity,
        outcome: ActionOutcome,
        error_code: Option<&str>,
    ) {
        let segment = action_log_segment_for_actor(actor, mode);
        let mut entry =
            BrowserActionLogEntry::new(segment, action_name, summary, severity, outcome)
                .with_actor_id(action_log_actor_id(actor))
                .with_trust_level(trust)
                .with_tag(source_tag);
        if let Some(tid) = tab_id {
            entry = entry.with_tab_id(tid.0);
        }
        if let Some(t) = target {
            entry = entry.with_target(t);
        }
        if let Some(code) = error_code {
            entry = entry.with_error_code(code);
        }
        if let Some(corr) = correlation_id {
            entry = entry.with_tag(format!("correlation:{corr}"));
        }
        self.action_log.record_discard(entry);
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn record_mcp_action_log(
    store: &BrowserActionLogStore,
    actor: &ActorIdentity,
    mode: ControlMode,
    trust: TrustLevel,
    tab_id: Option<TabId>,
    tool_name: &str,
    target: Option<&str>,
    summary: String,
    correlation_id: Option<&str>,
    error: Option<&AgentError>,
) {
    let segment = action_log_segment_for_actor(actor, mode);
    let (severity, outcome, error_code) = match error {
        None => (ActionSeverity::Info, ActionOutcome::Succeeded, None),
        Some(err) => {
            let (sev, out, code) = action_log_classification_for_error(err);
            (sev, out, Some(code))
        }
    };
    let mut entry = BrowserActionLogEntry::new(segment, tool_name, summary, severity, outcome)
        .with_actor_id(action_log_actor_id(actor))
        .with_trust_level(trust)
        .with_tag("mcp");
    if let Some(tid) = tab_id {
        entry = entry.with_tab_id(tid.0);
    }
    if let Some(t) = target {
        entry = entry.with_target(t);
    }
    if let Some(code) = error_code {
        entry = entry.with_error_code(code);
    }
    if let Some(corr) = correlation_id {
        entry = entry.with_tag(format!("correlation:{corr}"));
    }
    store.record_discard(entry);
}
