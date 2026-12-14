//! Shared-state orchestrator coordinating MCP, CDP, headless grounding, per-tab isolation,
//! fail-closed taint policy enforcement, Zero-Token Sleep, and anti-loop circuit breaking.

use std::collections::{BTreeMap, VecDeque};
use std::sync::Arc;

use browser_core::{
    ActionActorSegment, ActionLogAnalyzer, ActionLogAnalyzerConfig, ActionLogFileFormat,
    ActionLogFilter, ActionOutcome, ActionRiskLevel, ActionSensitivity, ActionSeverity,
    ActorIdentity, AgentConfig, AgentDisclosure, AntiLoopCircuitBreaker, AuditEventKind,
    AuditOutcome, AuditRecord, AuditSink, BrowserActionLogEntry, BrowserActionLogStore,
    ByokProviderRef, CircuitBreakerStatus, ControlMode, CoreError,
    DEFAULT_TERMINAL_OUTPUT_CAP_BYTES, DEFAULT_TERMINAL_TIMEOUT_MS, DefaultTaintFirewall,
    DeviceFormFactor, DisabledTerminalBackend, GrantDuration, HandoffController, HandoffReason,
    HandoffResolution, HandoffState, HookDecision, InMemoryAuditSink, InMemoryHookBus,
    InMemorySkillRegistry, LifecycleEvent, LifecycleHook, LlmProviderId, MerkleCircuitBreaker,
    NavigationPolicy, PolicyCheckingWasiSandbox, PreAuthorizationScope, PreAuthorizationStore,
    RightsDecision, RightsMetadata, RightsPolicyEvaluator, SandboxDecision, SandboxExecutionPolicy,
    SkillManifest, SkillRegistry, TabId, TaintDecision, TaintFirewall, TerminalBackend,
    TerminalCommandRequest, TerminalCommandResult, TrustLevel, ValidatedUrl, VaultConfig,
    WasiExecutionRequest, WasiResourceLimits, WasiSandbox, redact_sensitive_text,
};
use file_normalizer::{DocumentNormalizer, NormalizationInput, PlainTextNormalizer};
use serde_json::json;
use web_engine::{CompatibilityDiagnostic, SemanticDiff, SemanticGraph, WebEngineBackend};

use crate::handoff_gate::HandoffWaitGate;
use crate::multi_agent_bridge::{
    BridgeChannelId, BridgeError, BridgeMessageRequest, DEFAULT_MAX_HISTORY_MESSAGES,
    HumanInspectionPolicy, HumanInterventionAction, MultiAgentBridge, ParticipantDescriptor,
};
use crate::protocol::{
    AgentError, AttributedGroundingRequest, CdpBridge, CdpCommand, CdpResponse, ClientCapabilities,
    GroundingEndpoint, GroundingRequest, GroundingResponse, HandoffTicket, InputRequestDescriptor,
    InputRequestMode, MAX_HANDOFF_WAIT_CAP_SECS, McpElicitationRequest, McpResourceSubscription,
    McpServerInterface, McpToolCall, McpToolOutcome, McpToolResponse, SubscriptionEvent,
    SubscriptionFilter,
};
use crate::rollback::{
    ActionActor, ActionCheckpoint, ActionCheckpointId, ActionRollbackJournal, ActionSnapshot,
    RollbackError, RollbackNotice, RollbackReceipt,
};
use crate::session_handoff::{
    HandoffPacket, SessionHandoffError, SessionHandoffId, SessionHandoffWorkspace,
};

/// Maximum number of concurrent active MCP resource subscriptions per orchestrator.
pub const MAX_SUBSCRIPTIONS: usize = 64;

/// Maximum number of tracked active or recently completed non-blocking handoff tickets.
pub const MAX_ACTIVE_HANDOFF_TICKETS: usize = 64;

/// Maximum number of queued `subscriptions/listen` events retained in memory.
pub const MAX_SUBSCRIPTION_EVENTS: usize = 256;

/// Maximum byte length allowed for an MCP resource URI.
pub const MAX_RESOURCE_URI_LEN: usize = 256;

/// Default maximum number of changed nodes emitted in an MCP `semantic_diff` payload.
pub const DEFAULT_MAX_DIFF_NODES: usize = 256;

/// Hard upper bound on changed nodes emitted in an MCP `semantic_diff` payload.
pub const HARD_MAX_DIFF_NODES: usize = 2048;

const ALLOWED_RESOURCE_SCHEME: &str = "browser://";

const DEFAULT_AGENT_DISCLOSURE_NAME: &str = "RustBrowserAgent";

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
            | BridgeError::ParticipantTerminated(_) => AuditOutcome::Denied {
                reason: err.to_string(),
            },
            BridgeError::CircuitBreakerTripped { .. } => AuditOutcome::HumanApprovalRequired,
            BridgeError::InvalidParticipant(_)
            | BridgeError::ParticipantNotFound(_)
            | BridgeError::InvalidChannelId(_)
            | BridgeError::PayloadTooLarge { .. }
            | BridgeError::QueueFull { .. }
            | BridgeError::MessageNotFound { .. } => AuditOutcome::Error {
                message: err.to_string(),
            },
        },
        AgentError::SessionHandoff(err) => match err {
            SessionHandoffError::TaintEscalationDenied { .. } => AuditOutcome::Denied {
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
            | BridgeError::ParticipantTerminated(_) => (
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
    let _ = store.record(entry);
}

pub(crate) enum ActionLogDeleteTarget {
    Ids(Vec<u64>),
    Filter(Box<ActionLogFilter>),
    ClearAll,
}

pub(crate) struct PreAuthCheckRequest {
    pub origin: String,
    pub action_kind: String,
    pub sensitivity: ActionSensitivity,
    pub actor: Option<String>,
    pub session_id: Option<String>,
}

pub(crate) struct PreAuthGrantRequest {
    pub scope: PreAuthorizationScope,
    pub duration: GrantDuration,
    pub max_risk_level: ActionRiskLevel,
    pub human_rationale: String,
}

pub(crate) enum PreAuthRevokeTarget {
    GrantId(String),
    SessionId(String),
}

pub(crate) fn parse_handoff_save_arguments(
    arguments: &serde_json::Value,
) -> Result<(HandoffPacket, bool), AgentError> {
    let include_markdown = parse_optional_bool(arguments, "include_markdown", true)?;
    let packet_val = arguments.get("packet").unwrap_or(arguments);
    let packet = serde_json::from_value::<HandoffPacket>(packet_val.clone()).map_err(|err| {
        AgentError::Protocol(format!("invalid handoff_workspace_save arguments: {err}"))
    })?;
    Ok((packet, include_markdown))
}

pub(crate) fn parse_handoff_load_arguments(
    arguments: &serde_json::Value,
) -> Result<(Option<SessionHandoffId>, bool), AgentError> {
    let include_markdown = parse_optional_bool(arguments, "include_markdown", true)?;
    let handoff_id = match arguments.get("handoff_id") {
        None | Some(serde_json::Value::Null) => None,
        Some(value) => Some(SessionHandoffId::new(
            value
                .as_str()
                .ok_or_else(|| AgentError::Protocol("`handoff_id` must be a string".to_owned()))?
                .to_owned(),
        )),
    };
    Ok((handoff_id, include_markdown))
}

pub(crate) fn parse_handoff_list_arguments(
    arguments: &serde_json::Value,
) -> Result<Option<usize>, AgentError> {
    match arguments.get("limit") {
        None | Some(serde_json::Value::Null) => Ok(None),
        Some(value) => {
            let raw = value.as_u64().ok_or_else(|| {
                AgentError::Protocol("`limit` must be a non-negative integer".to_owned())
            })?;
            Ok(Some(usize::try_from(raw).unwrap_or(usize::MAX)))
        }
    }
}

pub(crate) fn parse_handoff_delete_arguments(
    arguments: &serde_json::Value,
) -> Result<(Option<SessionHandoffId>, bool), AgentError> {
    let clear_all = parse_optional_bool(arguments, "clear_all", false)?;
    let handoff_id = match arguments.get("handoff_id") {
        None | Some(serde_json::Value::Null) => None,
        Some(value) => Some(SessionHandoffId::new(
            value
                .as_str()
                .ok_or_else(|| AgentError::Protocol("`handoff_id` must be a string".to_owned()))?
                .to_owned(),
        )),
    };
    if !clear_all && handoff_id.is_none() {
        return Err(AgentError::Protocol(
            "handoff_workspace_delete requires `handoff_id` or `clear_all: true`".to_owned(),
        ));
    }
    Ok((handoff_id, clear_all))
}

pub(crate) fn parse_action_log_filter(
    arguments: &serde_json::Value,
) -> Result<ActionLogFilter, AgentError> {
    let filter_val = arguments.get("filter").unwrap_or(arguments);
    if filter_val.is_null() {
        return Ok(ActionLogFilter::all());
    }
    let Some(obj) = filter_val.as_object() else {
        return Err(AgentError::Protocol(
            "action log `filter` must be a JSON object".to_owned(),
        ));
    };
    if obj.is_empty() {
        return Ok(ActionLogFilter::all());
    }
    if let Ok(full) = serde_json::from_value::<ActionLogFilter>(filter_val.clone()) {
        return Ok(full);
    }

    let mut filter = ActionLogFilter::all();
    if let Some(val) = obj.get("segments")
        && !val.is_null()
    {
        filter.segments = serde_json::from_value(val.clone())
            .map_err(|err| AgentError::Protocol(format!("invalid `segments`: {err}")))?;
    }
    if let Some(val) = obj.get("severities")
        && !val.is_null()
    {
        filter.severities = serde_json::from_value(val.clone())
            .map_err(|err| AgentError::Protocol(format!("invalid `severities`: {err}")))?;
    }
    if let Some(val) = obj.get("outcomes")
        && !val.is_null()
    {
        filter.outcomes = serde_json::from_value(val.clone())
            .map_err(|err| AgentError::Protocol(format!("invalid `outcomes`: {err}")))?;
    }
    if let Some(val) = obj.get("actor_id")
        && !val.is_null()
    {
        filter.actor_id = Some(
            val.as_str()
                .ok_or_else(|| AgentError::Protocol("`actor_id` must be a string".to_owned()))?
                .to_owned(),
        );
    }
    if let Some(val) = obj.get("session_id")
        && !val.is_null()
    {
        filter.session_id = Some(
            val.as_str()
                .ok_or_else(|| AgentError::Protocol("`session_id` must be a string".to_owned()))?
                .to_owned(),
        );
    }
    if let Some(val) = obj.get("tab_id")
        && !val.is_null()
    {
        filter.tab_id = Some(
            val.as_u64()
                .ok_or_else(|| AgentError::Protocol("`tab_id` must be an integer".to_owned()))?,
        );
    }
    if let Some(val) = obj.get("start_timestamp_ms")
        && !val.is_null()
    {
        filter.start_timestamp_ms = Some(val.as_u64().ok_or_else(|| {
            AgentError::Protocol("`start_timestamp_ms` must be an integer".to_owned())
        })?);
    }
    if let Some(val) = obj.get("end_timestamp_ms")
        && !val.is_null()
    {
        filter.end_timestamp_ms = Some(val.as_u64().ok_or_else(|| {
            AgentError::Protocol("`end_timestamp_ms` must be an integer".to_owned())
        })?);
    }
    if let Some(val) = obj.get("text_contains")
        && !val.is_null()
    {
        filter.text_contains = Some(
            val.as_str()
                .ok_or_else(|| AgentError::Protocol("`text_contains` must be a string".to_owned()))?
                .to_owned(),
        );
    }
    if let Some(val) = obj.get("required_tags")
        && !val.is_null()
    {
        filter.required_tags = parse_optional_string_vec(filter_val, "required_tags")?;
    }
    if let Some(val) = obj.get("offset")
        && !val.is_null()
    {
        let raw = val
            .as_u64()
            .ok_or_else(|| AgentError::Protocol("`offset` must be an integer".to_owned()))?;
        filter.offset = usize::try_from(raw).unwrap_or(usize::MAX);
    }
    if let Some(val) = obj.get("limit")
        && !val.is_null()
    {
        let raw = val
            .as_u64()
            .ok_or_else(|| AgentError::Protocol("`limit` must be an integer".to_owned()))?;
        filter.limit = Some(usize::try_from(raw).unwrap_or(usize::MAX));
    }
    Ok(filter)
}

pub(crate) fn parse_action_log_analyze_arguments(
    arguments: &serde_json::Value,
) -> Result<(ActionLogFilter, ActionLogAnalyzerConfig), AgentError> {
    let filter = parse_action_log_filter(arguments)?;
    let config = match arguments.get("config") {
        None | Some(serde_json::Value::Null) => ActionLogAnalyzerConfig::default(),
        Some(val) => serde_json::from_value::<ActionLogAnalyzerConfig>(val.clone())
            .map_err(|err| AgentError::Protocol(format!("invalid analyzer `config`: {err}")))?,
    };
    Ok((filter, config))
}

pub(crate) fn parse_action_log_export_arguments(
    arguments: &serde_json::Value,
) -> Result<(ActionLogFileFormat, ActionLogFilter), AgentError> {
    let format = match arguments.get("format") {
        None | Some(serde_json::Value::Null) => ActionLogFileFormat::Json,
        Some(val) => serde_json::from_value::<ActionLogFileFormat>(val.clone()).map_err(|err| {
            AgentError::Protocol(format!("invalid action_log_export `format`: {err}"))
        })?,
    };
    let filter = parse_action_log_filter(arguments)?;
    Ok((format, filter))
}

pub(crate) fn parse_action_log_delete_arguments(
    arguments: &serde_json::Value,
) -> Result<ActionLogDeleteTarget, AgentError> {
    if parse_optional_bool(arguments, "clear_all", false)? {
        return Ok(ActionLogDeleteTarget::ClearAll);
    }
    if let Some(ids_val) = arguments.get("entry_ids")
        && !ids_val.is_null()
    {
        let ids: Vec<u64> = serde_json::from_value(ids_val.clone())
            .map_err(|err| AgentError::Protocol(format!("invalid `entry_ids` array: {err}")))?;
        return Ok(ActionLogDeleteTarget::Ids(ids));
    }
    if arguments.get("filter").is_some_and(|v| !v.is_null()) {
        let filter = parse_action_log_filter(arguments)?;
        return Ok(ActionLogDeleteTarget::Filter(Box::new(filter)));
    }
    Err(AgentError::Protocol(
        "action_log_delete requires `entry_ids`, `filter`, or `clear_all: true`".to_owned(),
    ))
}

pub(crate) fn parse_pre_auth_check_arguments(
    arguments: &serde_json::Value,
) -> Result<PreAuthCheckRequest, AgentError> {
    let origin = arguments
        .get("origin")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| {
            AgentError::Protocol("pre_auth_check requires string argument `origin`".to_owned())
        })?
        .to_owned();
    let action_kind = arguments
        .get("action_kind")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| {
            AgentError::Protocol("pre_auth_check requires string argument `action_kind`".to_owned())
        })?
        .to_owned();
    let sensitivity = match arguments.get("sensitivity") {
        Some(val) if !val.is_null() => serde_json::from_value::<ActionSensitivity>(val.clone())
            .map_err(|err| {
                AgentError::Protocol(format!("invalid pre_auth_check `sensitivity`: {err}"))
            })?,
        _ => {
            return Err(AgentError::Protocol(
                "pre_auth_check requires `sensitivity`".to_owned(),
            ));
        }
    };
    let actor = match arguments.get("actor") {
        None | Some(serde_json::Value::Null) => None,
        Some(val) => Some(
            val.as_str()
                .ok_or_else(|| AgentError::Protocol("`actor` must be a string".to_owned()))?
                .to_owned(),
        ),
    };
    let session_id = match arguments.get("session_id") {
        None | Some(serde_json::Value::Null) => None,
        Some(val) => Some(
            val.as_str()
                .ok_or_else(|| AgentError::Protocol("`session_id` must be a string".to_owned()))?
                .to_owned(),
        ),
    };
    Ok(PreAuthCheckRequest {
        origin,
        action_kind,
        sensitivity,
        actor,
        session_id,
    })
}

pub(crate) fn parse_pre_auth_grant_arguments(
    arguments: &serde_json::Value,
) -> Result<PreAuthGrantRequest, AgentError> {
    let scope = if let Some(scope_val) = arguments.get("scope")
        && !scope_val.is_null()
    {
        serde_json::from_value::<PreAuthorizationScope>(scope_val.clone())
            .map_err(|err| AgentError::Protocol(format!("invalid pre_auth_grant `scope`: {err}")))?
    } else {
        let origin = arguments
            .get("origin")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| {
                AgentError::Protocol(
                    "pre_auth_grant requires string argument `origin` (or `scope`)".to_owned(),
                )
            })?;
        let action_kind = arguments
            .get("action_kind")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| {
                AgentError::Protocol(
                    "pre_auth_grant requires string argument `action_kind` (or `scope`)".to_owned(),
                )
            })?;
        let actor = match arguments.get("actor") {
            None | Some(serde_json::Value::Null) => None,
            Some(val) => Some(
                val.as_str()
                    .ok_or_else(|| AgentError::Protocol("`actor` must be a string".to_owned()))?
                    .to_owned(),
            ),
        };
        PreAuthorizationScope::new(origin, action_kind, actor)?
    };
    let duration = match arguments.get("duration") {
        Some(val) if !val.is_null() => serde_json::from_value::<GrantDuration>(val.clone())
            .map_err(|err| {
                AgentError::Protocol(format!("invalid pre_auth_grant `duration`: {err}"))
            })?,
        _ => {
            return Err(AgentError::Protocol(
                "pre_auth_grant requires `duration`".to_owned(),
            ));
        }
    };
    let max_risk_level = match arguments.get("max_risk_level") {
        Some(val) if !val.is_null() => serde_json::from_value::<ActionRiskLevel>(val.clone())
            .map_err(|err| {
                AgentError::Protocol(format!("invalid pre_auth_grant `max_risk_level`: {err}"))
            })?,
        _ => {
            return Err(AgentError::Protocol(
                "pre_auth_grant requires `max_risk_level`".to_owned(),
            ));
        }
    };
    let human_rationale = arguments
        .get("human_rationale")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| {
            AgentError::Protocol(
                "pre_auth_grant requires string argument `human_rationale`".to_owned(),
            )
        })?
        .to_owned();
    Ok(PreAuthGrantRequest {
        scope,
        duration,
        max_risk_level,
        human_rationale,
    })
}

pub(crate) fn parse_pre_auth_revoke_arguments(
    arguments: &serde_json::Value,
) -> Result<PreAuthRevokeTarget, AgentError> {
    if let Some(grant_id) = arguments
        .get("grant_id")
        .and_then(serde_json::Value::as_str)
    {
        return Ok(PreAuthRevokeTarget::GrantId(grant_id.to_owned()));
    }
    if let Some(session_id) = arguments
        .get("session_id")
        .and_then(serde_json::Value::as_str)
    {
        return Ok(PreAuthRevokeTarget::SessionId(session_id.to_owned()));
    }
    Err(AgentError::Protocol(
        "pre_auth_revoke requires string argument `grant_id` or `session_id`".to_owned(),
    ))
}

pub(crate) fn execute_handoff_save(
    workspace: &SessionHandoffWorkspace,
    arguments: &serde_json::Value,
    caller_trust: TrustLevel,
) -> Result<McpToolResponse, AgentError> {
    let (packet, include_markdown) = parse_handoff_save_arguments(arguments)?;
    let saved = workspace.save_packet_with_trust(packet, caller_trust)?;
    let markdown = if include_markdown {
        Some(workspace.render_handoff_markdown(&saved))
    } else {
        None
    };
    Ok(McpToolResponse {
        success: true,
        payload: json!({
            "packet": saved,
            "effective_trust": saved.taint_watermark,
            "markdown": markdown,
        }),
    })
}

pub(crate) fn execute_handoff_load(
    workspace: &SessionHandoffWorkspace,
    arguments: &serde_json::Value,
    caller_trust: TrustLevel,
) -> Result<McpToolResponse, AgentError> {
    let (handoff_id, include_markdown) = parse_handoff_load_arguments(arguments)?;
    let loaded = match handoff_id {
        Some(ref id) => workspace.load_by_id(id),
        None => workspace.load_latest(),
    };
    match loaded {
        Some(packet) => {
            let effective_trust = packet.effective_load_trust(caller_trust);
            let markdown = if include_markdown {
                Some(workspace.render_handoff_markdown(&packet))
            } else {
                None
            };
            Ok(McpToolResponse {
                success: true,
                payload: json!({
                    "found": true,
                    "packet": packet,
                    "effective_trust": effective_trust,
                    "markdown": markdown,
                }),
            })
        }
        None => Ok(McpToolResponse {
            success: true,
            payload: json!({
                "found": false,
                "packet": null,
                "effective_trust": null,
                "markdown": null,
            }),
        }),
    }
}

pub(crate) fn execute_handoff_list(
    workspace: &SessionHandoffWorkspace,
    arguments: &serde_json::Value,
) -> Result<McpToolResponse, AgentError> {
    let limit = parse_handoff_list_arguments(arguments)?;
    let mut packets = workspace.list_packets();
    let total_count = packets.len();
    if let Some(max) = limit {
        packets.truncate(max);
    }
    Ok(McpToolResponse {
        success: true,
        payload: json!({
            "total_count": total_count,
            "count": packets.len(),
            "packets": packets,
        }),
    })
}

pub(crate) fn execute_handoff_delete(
    workspace: &SessionHandoffWorkspace,
    arguments: &serde_json::Value,
    caller_trust: TrustLevel,
) -> Result<McpToolResponse, AgentError> {
    if caller_trust == TrustLevel::UntrustedWebContent {
        return Err(AgentError::TaintDenied(
            "untrusted web content cannot delete session handoff packets".to_owned(),
        ));
    }
    let (handoff_id, clear_all) = parse_handoff_delete_arguments(arguments)?;
    if clear_all {
        let removed = workspace.clear();
        return Ok(McpToolResponse {
            success: true,
            payload: json!({
                "deleted": removed > 0,
                "deleted_count": removed,
                "remaining_count": workspace.len(),
            }),
        });
    }
    let id = handoff_id.expect("validated non-None when clear_all is false");
    let deleted = workspace.delete_packet(&id);
    Ok(McpToolResponse {
        success: true,
        payload: json!({
            "deleted": deleted,
            "deleted_count": usize::from(deleted),
            "handoff_id": id,
            "remaining_count": workspace.len(),
        }),
    })
}

pub(crate) fn execute_action_log_query(
    store: &BrowserActionLogStore,
    arguments: &serde_json::Value,
) -> Result<McpToolResponse, AgentError> {
    let filter = parse_action_log_filter(arguments)?;
    let total_matching = store.count(&filter);
    let entries = store.query(&filter);
    Ok(McpToolResponse {
        success: true,
        payload: json!({
            "total_matching": total_matching,
            "count": entries.len(),
            "entries": entries,
        }),
    })
}

pub(crate) fn execute_action_log_analyze(
    store: &BrowserActionLogStore,
    arguments: &serde_json::Value,
) -> Result<McpToolResponse, AgentError> {
    let (filter, config) = parse_action_log_analyze_arguments(arguments)?;
    let report = ActionLogAnalyzer::with_config(config).analyze_store(store, &filter);
    let human_summary = report.to_human_summary();
    Ok(McpToolResponse {
        success: true,
        payload: json!({
            "report": report,
            "human_summary": human_summary,
        }),
    })
}

pub(crate) fn execute_action_log_export(
    store: &BrowserActionLogStore,
    arguments: &serde_json::Value,
) -> Result<McpToolResponse, AgentError> {
    let (format, filter) = parse_action_log_export_arguments(arguments)?;
    let payload = match format {
        ActionLogFileFormat::Json => store
            .export_json(&filter)
            .map_err(|err| AgentError::Protocol(format!("action log export failed: {err}")))?,
        ActionLogFileFormat::Ndjson => store
            .export_ndjson(&filter)
            .map_err(|err| AgentError::Protocol(format!("action log export failed: {err}")))?,
    };
    Ok(McpToolResponse {
        success: true,
        payload: json!({
            "format": format,
            "payload": payload,
        }),
    })
}

pub(crate) fn execute_action_log_delete(
    store: &BrowserActionLogStore,
    arguments: &serde_json::Value,
) -> Result<McpToolResponse, AgentError> {
    let target = parse_action_log_delete_arguments(arguments)?;
    let deleted_count = match target {
        ActionLogDeleteTarget::Ids(ids) => store.delete_by_ids(&ids),
        ActionLogDeleteTarget::Filter(filter) => store.delete_by_filter(&filter),
        ActionLogDeleteTarget::ClearAll => store.clear_all(),
    };
    Ok(McpToolResponse {
        success: true,
        payload: json!({
            "deleted_count": deleted_count,
            "remaining_count": store.len(),
        }),
    })
}

pub(crate) fn execute_pre_auth_check(
    store: &PreAuthorizationStore,
    arguments: &serde_json::Value,
    caller_trust: TrustLevel,
) -> Result<McpToolResponse, AgentError> {
    let req = parse_pre_auth_check_arguments(arguments)?;
    let decision = store.evaluate_and_consume(
        &req.origin,
        &req.action_kind,
        req.sensitivity,
        caller_trust,
        req.actor.as_deref(),
        req.session_id.as_deref(),
    )?;
    Ok(McpToolResponse {
        success: true,
        payload: json!({ "decision": decision }),
    })
}

pub(crate) fn execute_pre_auth_grant(
    store: &PreAuthorizationStore,
    arguments: &serde_json::Value,
    caller_trust: TrustLevel,
) -> Result<McpToolResponse, AgentError> {
    let req = parse_pre_auth_grant_arguments(arguments)?;
    let grant = store.grant(
        caller_trust,
        req.scope,
        req.duration,
        req.max_risk_level,
        req.human_rationale,
    )?;
    Ok(McpToolResponse {
        success: true,
        payload: json!({ "grant": grant }),
    })
}

pub(crate) fn execute_pre_auth_revoke(
    store: &PreAuthorizationStore,
    arguments: &serde_json::Value,
) -> Result<McpToolResponse, AgentError> {
    match parse_pre_auth_revoke_arguments(arguments)? {
        PreAuthRevokeTarget::GrantId(grant_id) => {
            let revoked = store.revoke(&grant_id)?;
            Ok(McpToolResponse {
                success: true,
                payload: json!({
                    "revoked": revoked,
                    "revoked_count": usize::from(revoked),
                    "grant_id": grant_id,
                }),
            })
        }
        PreAuthRevokeTarget::SessionId(session_id) => {
            let revoked_count = store.revoke_session(&session_id)?;
            Ok(McpToolResponse {
                success: true,
                payload: json!({
                    "revoked": revoked_count > 0,
                    "revoked_count": revoked_count,
                    "session_id": session_id,
                }),
            })
        }
    }
}

pub(crate) enum RollbackTarget {
    Steps(usize),
    Checkpoint(ActionCheckpointId),
}

pub(crate) fn parse_rollback_arguments(
    arguments: &serde_json::Value,
) -> Result<(RollbackTarget, String), AgentError> {
    let reason = match arguments
        .get("human_reason")
        .or_else(|| arguments.get("reason"))
    {
        None | Some(serde_json::Value::Null) => {
            return Err(AgentError::Rollback(RollbackError::EmptyReason));
        }
        Some(value) => value
            .as_str()
            .ok_or_else(|| {
                AgentError::Protocol("`human_reason` must be a non-empty string".to_owned())
            })?
            .to_owned(),
    };

    if let Some(cp_val) = arguments.get("checkpoint_id")
        && !cp_val.is_null()
    {
        let raw_id = cp_val.as_u64().ok_or_else(|| {
            AgentError::Protocol("`checkpoint_id` must be a non-negative integer".to_owned())
        })?;
        return Ok((
            RollbackTarget::Checkpoint(ActionCheckpointId(raw_id)),
            reason,
        ));
    }

    let raw_steps = arguments
        .get("steps")
        .and_then(serde_json::Value::as_u64)
        .ok_or_else(|| {
            AgentError::Protocol(
                "rollback_agent_steps requires integer argument `steps` or `checkpoint_id`"
                    .to_owned(),
            )
        })?;
    let steps = usize::try_from(raw_steps)
        .map_err(|_| AgentError::Protocol("`steps` exceeds platform usize".to_owned()))?;
    Ok((RollbackTarget::Steps(steps), reason))
}

pub(crate) fn attach_rollback_notice(response: &mut McpToolResponse, notice: &RollbackNotice) {
    if let serde_json::Value::Object(ref mut map) = response.payload
        && let Ok(val) = serde_json::to_value(notice)
    {
        map.insert("rollback_notice".to_owned(), val);
    }
}

pub(crate) fn parse_optional_bool(
    arguments: &serde_json::Value,
    key: &str,
    default: bool,
) -> Result<bool, AgentError> {
    match arguments.get(key) {
        None | Some(serde_json::Value::Null) => Ok(default),
        Some(value) => value
            .as_bool()
            .ok_or_else(|| AgentError::Protocol(format!("`{key}` must be a boolean"))),
    }
}

pub(crate) fn parse_max_diff_nodes(arguments: &serde_json::Value) -> Result<usize, AgentError> {
    match arguments.get("max_diff_nodes") {
        None | Some(serde_json::Value::Null) => Ok(DEFAULT_MAX_DIFF_NODES),
        Some(value) => {
            let raw = value.as_u64().ok_or_else(|| {
                AgentError::Protocol("`max_diff_nodes` must be a non-negative integer".to_owned())
            })?;
            let clamped = usize::try_from(raw)
                .unwrap_or(HARD_MAX_DIFF_NODES)
                .min(HARD_MAX_DIFF_NODES);
            Ok(clamped)
        }
    }
}

pub(crate) fn bounded_semantic_diff_json(
    diff: &SemanticDiff,
    max_diff_nodes: usize,
) -> (serde_json::Value, bool, usize) {
    let total_changed_nodes = diff.added.len() + diff.modified.len() + diff.removed.len();
    let mut remaining = max_diff_nodes;

    let added_take = diff.added.len().min(remaining);
    remaining -= added_take;
    let modified_take = diff.modified.len().min(remaining);
    remaining -= modified_take;
    let removed_take = diff.removed.len().min(remaining);

    let truncated = total_changed_nodes > max_diff_nodes;
    let diff_json = json!({
        "previous_root_hash": diff.previous_root_hash,
        "current_root_hash": diff.current_root_hash,
        "added": &diff.added[..added_take],
        "modified": &diff.modified[..modified_take],
        "removed": &diff.removed[..removed_take],
    });
    (diff_json, truncated, total_changed_nodes)
}

pub(crate) fn validate_resource_uri(resource_uri: &str) -> Result<(), AgentError> {
    if resource_uri.is_empty() {
        return Err(AgentError::Protocol(
            "resource URI must not be empty".to_owned(),
        ));
    }
    if resource_uri.len() > MAX_RESOURCE_URI_LEN {
        return Err(AgentError::Protocol(format!(
            "resource URI exceeds maximum length of {MAX_RESOURCE_URI_LEN} bytes"
        )));
    }
    if resource_uri
        .chars()
        .any(|c| c.is_whitespace() || c.is_control())
    {
        return Err(AgentError::Protocol(
            "resource URI must not contain whitespace or control characters".to_owned(),
        ));
    }
    let Some(path) = resource_uri.strip_prefix(ALLOWED_RESOURCE_SCHEME) else {
        return Err(AgentError::Protocol(format!(
            "resource URI must use the `{ALLOWED_RESOURCE_SCHEME}` scheme"
        )));
    };
    if path.is_empty() || path.trim_matches('/').is_empty() {
        return Err(AgentError::Protocol(format!(
            "resource URI must include a non-empty path after `{ALLOWED_RESOURCE_SCHEME}`"
        )));
    }
    Ok(())
}

fn validate_resource_uri_prefix(prefix: &str) -> Result<(), AgentError> {
    if prefix.is_empty() {
        return Err(AgentError::Protocol(
            "subscription resource URI prefix must not be empty".to_owned(),
        ));
    }
    if prefix.len() > MAX_RESOURCE_URI_LEN {
        return Err(AgentError::Protocol(format!(
            "subscription resource URI prefix exceeds maximum length of {MAX_RESOURCE_URI_LEN} bytes"
        )));
    }
    if prefix.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(AgentError::Protocol(
            "subscription resource URI prefix must not contain whitespace or control characters"
                .to_owned(),
        ));
    }
    if !prefix.starts_with(ALLOWED_RESOURCE_SCHEME) {
        return Err(AgentError::Protocol(format!(
            "subscription resource URI prefix must use the `{ALLOWED_RESOURCE_SCHEME}` scheme"
        )));
    }
    Ok(())
}

fn parse_capped_wait_secs(arguments: &serde_json::Value) -> Result<u64, AgentError> {
    match arguments.get("wait_secs") {
        None | Some(serde_json::Value::Null) => Ok(0),
        Some(value) => {
            let raw = value.as_u64().ok_or_else(|| {
                AgentError::Protocol("`wait_secs` must be a non-negative integer".to_owned())
            })?;
            Ok(raw.min(MAX_HANDOFF_WAIT_CAP_SECS))
        }
    }
}

const fn handoff_reason_slug(reason: HandoffReason) -> &'static str {
    match reason {
        HandoffReason::CaptchaDetected => "captcha",
        HandoffReason::TwoFactorAuth => "two_factor_auth",
        HandoffReason::PaymentConfirmation => "payment_confirmation",
        HandoffReason::CircuitBreakerTripped => "circuit_breaker",
        HandoffReason::ManualEmergencyStop => "emergency_stop",
        HandoffReason::UserRequested => "user_requested",
    }
}

/// Internal active handoff ticket paired with the pre-handoff semantic baseline.
struct ActiveHandoffEntry {
    ticket: HandoffTicket,
    pre_handoff_origin: String,
    pre_handoff_graph: SemanticGraph,
}

/// Completed handoff record awaiting one-time `resume_handoff` correlation.
struct CompletedHandoffRecord {
    ticket: HandoffTicket,
    url: String,
    semantic_diff: Option<SemanticDiff>,
}

fn parse_optional_string_vec(
    arguments: &serde_json::Value,
    key: &str,
) -> Result<Vec<String>, AgentError> {
    match arguments.get(key) {
        None | Some(serde_json::Value::Null) => Ok(Vec::new()),
        Some(value) => {
            let items = value.as_array().ok_or_else(|| {
                AgentError::Protocol(format!("`{key}` must be an array of strings"))
            })?;
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                let text = item.as_str().ok_or_else(|| {
                    AgentError::Protocol(format!("`{key}` must contain only string elements"))
                })?;
                out.push(text.to_owned());
            }
            Ok(out)
        }
    }
}

fn parse_optional_string_map(
    arguments: &serde_json::Value,
    key: &str,
) -> Result<BTreeMap<String, String>, AgentError> {
    match arguments.get(key) {
        None | Some(serde_json::Value::Null) => Ok(BTreeMap::new()),
        Some(value) => {
            let obj = value.as_object().ok_or_else(|| {
                AgentError::Protocol(format!(
                    "`{key}` must be a JSON object mapping strings to strings"
                ))
            })?;
            let mut out = BTreeMap::new();
            for (k, v) in obj {
                let val_str = v
                    .as_str()
                    .ok_or_else(|| AgentError::Protocol(format!("`{key}.{k}` must be a string")))?;
                out.insert(k.clone(), val_str.to_owned());
            }
            Ok(out)
        }
    }
}

pub(crate) fn parse_wasi_tool_arguments(
    arguments: &serde_json::Value,
    trust: TrustLevel,
) -> Result<(WasiExecutionRequest, WasiResourceLimits), AgentError> {
    let module_id = arguments
        .get("module_id")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| {
            AgentError::Protocol("run_wasi_tool requires string argument `module_id`".to_owned())
        })?;
    let args = parse_optional_string_vec(arguments, "args")?;
    let env = parse_optional_string_map(arguments, "env")?;
    let module_sha256 = match arguments.get("module_sha256") {
        None | Some(serde_json::Value::Null) => None,
        Some(value) => Some(
            value
                .as_str()
                .ok_or_else(|| AgentError::Protocol("`module_sha256` must be a string".to_owned()))?
                .to_owned(),
        ),
    };
    let limits = match arguments.get("limits") {
        None | Some(serde_json::Value::Null) => WasiResourceLimits::default(),
        Some(value) => serde_json::from_value::<WasiResourceLimits>(value.clone())
            .map_err(|err| AgentError::Protocol(format!("invalid WASI `limits`: {err}")))?,
    };

    let mut request = WasiExecutionRequest::new(module_id, trust);
    request.args = args;
    request.env = env;
    request.module_sha256 = module_sha256;
    Ok((request, limits))
}

pub(crate) fn parse_terminal_command_arguments(
    arguments: &serde_json::Value,
    trust: TrustLevel,
) -> Result<TerminalCommandRequest, AgentError> {
    let program = arguments
        .get("program")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| {
            AgentError::Protocol(
                "run_terminal_command requires string argument `program`".to_owned(),
            )
        })?;
    let args = parse_optional_string_vec(arguments, "args")?;
    let working_dir = match arguments.get("working_dir") {
        None | Some(serde_json::Value::Null) => None,
        Some(value) => Some(
            value
                .as_str()
                .ok_or_else(|| AgentError::Protocol("`working_dir` must be a string".to_owned()))?
                .to_owned(),
        ),
    };
    let env = parse_optional_string_map(arguments, "env")?;
    let timeout_ms = match arguments.get("timeout_ms") {
        None | Some(serde_json::Value::Null) => DEFAULT_TERMINAL_TIMEOUT_MS,
        Some(value) => value.as_u64().ok_or_else(|| {
            AgentError::Protocol("`timeout_ms` must be a non-negative integer".to_owned())
        })?,
    };
    let max_output_bytes = match arguments.get("max_output_bytes") {
        None | Some(serde_json::Value::Null) => DEFAULT_TERMINAL_OUTPUT_CAP_BYTES,
        Some(value) => {
            let raw = value.as_u64().ok_or_else(|| {
                AgentError::Protocol("`max_output_bytes` must be a non-negative integer".to_owned())
            })?;
            usize::try_from(raw).map_err(|_| {
                AgentError::Protocol("`max_output_bytes` exceeds platform usize".to_owned())
            })?
        }
    };

    Ok(TerminalCommandRequest {
        program: program.to_owned(),
        args,
        working_dir,
        env,
        timeout_ms,
        max_output_bytes,
        trust,
    })
}

pub(crate) fn redacted_terminal_command_summary(request: &TerminalCommandRequest) -> String {
    let program = redact_sensitive_text(request.program.trim());
    let redacted_args: Vec<String> = request
        .args
        .iter()
        .map(|arg| redact_sensitive_text(arg))
        .collect();
    let mut parts = vec![format!("terminal command `{program}`")];
    if !redacted_args.is_empty() {
        parts.push(format!("args={redacted_args:?}"));
    }
    if let Some(ref cwd) = request.working_dir {
        parts.push(format!("cwd={:?}", redact_sensitive_text(cwd)));
    }
    if !request.env.is_empty() {
        parts.push(format!("env_vars=[REDACTED ({} vars)]", request.env.len()));
    }
    parts.join(" ")
}

pub(crate) fn parse_bridge_register_arguments(
    arguments: &serde_json::Value,
) -> Result<ParticipantDescriptor, AgentError> {
    serde_json::from_value::<ParticipantDescriptor>(arguments.clone()).map_err(|err| {
        AgentError::Protocol(format!(
            "invalid bridge_register_participant arguments: {err}"
        ))
    })
}

pub(crate) fn parse_bridge_send_arguments(
    arguments: &serde_json::Value,
    fallback_trust: TrustLevel,
) -> Result<BridgeMessageRequest, AgentError> {
    let has_explicit_trust = arguments.get("trust_level").is_some_and(|v| !v.is_null());
    let mut request =
        serde_json::from_value::<BridgeMessageRequest>(arguments.clone()).map_err(|err| {
            AgentError::Protocol(format!("invalid bridge_send_message arguments: {err}"))
        })?;
    if !has_explicit_trust {
        request.trust_level = fallback_trust;
    }
    Ok(request)
}

pub(crate) fn parse_bridge_inspect_arguments(
    arguments: &serde_json::Value,
) -> Result<(u64, usize), AgentError> {
    let since_seq = match arguments.get("since_seq") {
        None | Some(serde_json::Value::Null) => 0,
        Some(value) => value.as_u64().ok_or_else(|| {
            AgentError::Protocol("`since_seq` must be a non-negative integer".to_owned())
        })?,
    };
    let limit = match arguments.get("limit") {
        None | Some(serde_json::Value::Null) => DEFAULT_MAX_HISTORY_MESSAGES,
        Some(value) => {
            let raw = value.as_u64().ok_or_else(|| {
                AgentError::Protocol("`limit` must be a non-negative integer".to_owned())
            })?;
            usize::try_from(raw).unwrap_or(usize::MAX)
        }
    };
    Ok((since_seq, limit))
}

pub(crate) fn parse_bridge_intervene_arguments(
    arguments: &serde_json::Value,
) -> Result<(BridgeChannelId, HumanInterventionAction), AgentError> {
    let channel_id = arguments
        .get("channel_id")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| {
            AgentError::Protocol(
                "bridge_human_intervene requires string argument `channel_id`".to_owned(),
            )
        })?;
    let action_value = arguments.get("intervention").unwrap_or(arguments);
    let action =
        serde_json::from_value::<HumanInterventionAction>(action_value.clone()).map_err(|err| {
            AgentError::Protocol(format!("invalid bridge_human_intervene action: {err}"))
        })?;
    Ok((BridgeChannelId::new(channel_id), action))
}

/// Classifies an MCP tool name into its [`ActionSensitivity`] tier, failing closed to
/// [`ActionSensitivity::PaymentOrDestructive`] for unrecognized tools.
pub(crate) fn classify_mcp_tool(tool_name: &str) -> ActionSensitivity {
    match tool_name {
        "noop_probe"
        | "read_dom"
        | "extract_semantic_graph"
        | "get_semantic_diff"
        | "get_url"
        | "screenshot"
        | "list_skills"
        | "get_skill"
        | "list_byok_providers"
        | "list_action_checkpoints"
        | "run_wasi_tool"
        | "bridge_register_participant"
        | "bridge_send_message"
        | "bridge_inspect_stream"
        | "handoff_workspace_save"
        | "handoff_workspace_load"
        | "handoff_workspace_list"
        | "handoff_workspace_delete"
        | "action_log_query"
        | "action_log_analyze"
        | "action_log_export"
        | "pre_auth_check" => ActionSensitivity::ReadOnly,
        "navigate" | "go_back" | "go_forward" | "reload" | "download" => {
            ActionSensitivity::Navigation
        }
        "submit_form" | "click_submit" | "fill_form" | "type_text" => {
            ActionSensitivity::FormSubmission
        }
        "upload_file" | "attach_file" | "select_file" => ActionSensitivity::LocalFileUpload,
        "read_cookies"
        | "get_credentials"
        | "autofill_password"
        | "read_vault"
        | "access_credentials"
        | "request_byok_credential"
        | "use_byok_key" => ActionSensitivity::CredentialAccess,
        "submit_payment"
        | "checkout"
        | "purchase"
        | "delete_account"
        | "execute_payment"
        | "run_terminal_command" => ActionSensitivity::PaymentOrDestructive,
        _ => ActionSensitivity::PaymentOrDestructive,
    }
}

/// Classifies a CDP method name into its [`ActionSensitivity`] tier, failing closed to
/// [`ActionSensitivity::PaymentOrDestructive`] for unrecognized methods.
pub(crate) fn classify_cdp_method(method: &str) -> ActionSensitivity {
    match method {
        "DOM.getDocument"
        | "DOM.querySelector"
        | "Page.captureScreenshot"
        | "Runtime.getProperties" => ActionSensitivity::ReadOnly,
        "Page.navigate" | "Page.reload" | "Page.navigateToHistoryEntry" => {
            ActionSensitivity::Navigation
        }
        "Input.dispatchMouseEvent" | "Input.dispatchKeyEvent" | "Input.insertText" => {
            ActionSensitivity::FormSubmission
        }
        "DOM.setFileInputFiles" => ActionSensitivity::LocalFileUpload,
        "Network.getCookies"
        | "Network.getAllCookies"
        | "Storage.getCookies"
        | "Browser.getWindowForTarget" => ActionSensitivity::CredentialAccess,
        "Runtime.evaluate"
        | "Runtime.callFunctionOn"
        | "Page.addScriptToEvaluateOnNewDocument"
        | "Network.setCookie"
        | "Network.deleteCookies" => ActionSensitivity::PaymentOrDestructive,
        _ => ActionSensitivity::PaymentOrDestructive,
    }
}

/// Classifies a [`GroundingRequest`] into its [`ActionSensitivity`] tier.
pub(crate) const fn classify_grounding_request(_request: &GroundingRequest) -> ActionSensitivity {
    ActionSensitivity::Navigation
}

/// Extracts a canonical `(scheme, host, port)` origin key from a URL so cross-origin
/// navigations reset incremental [`SemanticDiff`] baselines.
pub(crate) fn extract_origin(url: &str) -> String {
    let trimmed = url.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    if trimmed.eq_ignore_ascii_case("about:blank") {
        return "about:blank".to_owned();
    }
    let Some((scheme_raw, after_scheme)) = trimmed.split_once(':') else {
        return trimmed.to_ascii_lowercase();
    };
    let scheme = scheme_raw.to_ascii_lowercase();
    let Some(rest) = after_scheme.strip_prefix("//") else {
        return trimmed.to_ascii_lowercase();
    };
    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = rest[..authority_end].to_ascii_lowercase();
    if authority.is_empty() {
        return format!("{scheme}://");
    }

    let default_port = match scheme.as_str() {
        "http" => Some("80"),
        "https" => Some("443"),
        _ => None,
    };

    if let Some(after_open) = authority.strip_prefix('[')
        && let Some((ipv6, remainder)) = after_open.split_once(']')
    {
        let port_part = remainder.strip_prefix(':');
        return match (port_part, default_port) {
            (Some(port), Some(def)) if port == def => format!("{scheme}://[{ipv6}]"),
            (Some(port), _) if !port.is_empty() => format!("{scheme}://[{ipv6}]:{port}"),
            _ => format!("{scheme}://[{ipv6}]"),
        };
    }

    if let Some((host, port)) = authority.rsplit_once(':') {
        let host = host.trim_end_matches('.');
        return match default_port {
            Some(def) if port == def => format!("{scheme}://{host}"),
            _ => format!("{scheme}://{host}:{port}"),
        };
    }

    let host = authority.trim_end_matches('.');
    format!("{scheme}://{host}")
}

/// Builds plain-text/Markdown content from a [`SemanticGraph`] for [`DocumentNormalizer`].
pub(crate) fn build_page_text_for_normalization(graph: &SemanticGraph) -> Option<String> {
    let mut parts = Vec::new();
    let title = graph.title.trim();
    if !title.is_empty() {
        parts.push(format!("# {title}"));
    }
    for node in graph.nodes.values() {
        let text = node.text.trim();
        if !text.is_empty() {
            parts.push(text.to_owned());
        }
    }
    if parts.is_empty() {
        None
    } else {
        Some(parts.join("\n\n"))
    }
}

/// Isolated per-tab runtime state tracked by [`SharedStateOrchestrator`].
struct TabRuntimeState {
    last_url: String,
    last_origin: String,
    last_graph: SemanticGraph,
    last_diff: Option<SemanticDiff>,
    circuit_breaker: MerkleCircuitBreaker,
    handoff_gate: Arc<HandoffWaitGate>,
    pending_rollback_notice: Option<RollbackNotice>,
}

impl TabRuntimeState {
    fn new(url: String, graph: SemanticGraph, max_repeats: u32) -> Self {
        let origin = extract_origin(&url);
        let mut circuit_breaker = MerkleCircuitBreaker::new(max_repeats);
        let _ = circuit_breaker.record_action_hash(graph.stability_root_hash());
        Self {
            last_url: url,
            last_origin: origin,
            last_graph: graph,
            last_diff: None,
            circuit_breaker,
            handoff_gate: Arc::new(HandoffWaitGate::new()),
            pending_rollback_notice: None,
        }
    }

    fn blank(max_repeats: u32) -> Self {
        Self::new(String::new(), SemanticGraph::default(), max_repeats)
    }
}

/// Coordinates shared browser state across MCP, CDP, and headless grounding while enforcing
/// per-tab isolation, navigation policy, taint firewall boundaries, Zero-Token Sleep, and
/// the 3-action anti-loop circuit breaker.
pub struct SharedStateOrchestrator<E: WebEngineBackend> {
    engine: E,
    config: AgentConfig,
    handoff: HandoffController,
    taint_firewall: Box<dyn TaintFirewall>,
    navigation_policy: NavigationPolicy,
    rights_evaluator: RightsPolicyEvaluator,
    normalizer: Box<dyn DocumentNormalizer>,
    audit_sink: Arc<dyn AuditSink>,
    multi_agent_bridge: MultiAgentBridge,
    hook_bus: InMemoryHookBus,
    skill_registry: InMemorySkillRegistry,
    skills_enabled: bool,
    vault_config: VaultConfig,
    device_form_factor: DeviceFormFactor,
    sandbox_policy: SandboxExecutionPolicy,
    wasi_sandbox: Box<dyn WasiSandbox>,
    custom_wasi_sandbox: bool,
    terminal_backend: Box<dyn TerminalBackend>,
    tabs: BTreeMap<TabId, TabRuntimeState>,
    active_tab_id: TabId,
    subscriptions: Vec<McpResourceSubscription>,
    next_subscription_id: u64,
    pending_elicitation: Option<McpElicitationRequest>,
    client_capabilities: ClientCapabilities,
    active_handoff_tickets: BTreeMap<TabId, ActiveHandoffEntry>,
    completed_handoffs: BTreeMap<String, CompletedHandoffRecord>,
    completed_handoff_order: VecDeque<String>,
    next_handoff_id: u64,
    subscription_events: VecDeque<SubscriptionEvent>,
    rollback_journal: ActionRollbackJournal,
    session_handoff_workspace: SessionHandoffWorkspace,
    action_log: BrowserActionLogStore,
    pre_auth_store: PreAuthorizationStore,
}

impl<E: WebEngineBackend> SharedStateOrchestrator<E> {
    /// Creates a new shared-state orchestrator wrapping a [`WebEngineBackend`] with a strict
    /// [`DefaultTaintFirewall`], default [`NavigationPolicy`], and default [`AgentConfig`].
    #[must_use]
    pub fn new(engine: E, initial_mode: ControlMode) -> Self {
        Self::with_config(engine, initial_mode, AgentConfig::default())
    }

    /// Creates a new shared-state orchestrator configured with an explicit [`AgentConfig`],
    /// strict [`DefaultTaintFirewall`], and default [`NavigationPolicy`].
    #[must_use]
    pub fn with_config(engine: E, initial_mode: ControlMode, config: AgentConfig) -> Self {
        Self::with_policies_and_config(
            engine,
            initial_mode,
            DefaultTaintFirewall::new(true),
            NavigationPolicy::default(),
            config,
        )
    }

    /// Creates a new shared-state orchestrator with an explicitly injected [`TaintFirewall`]
    /// and default [`NavigationPolicy`].
    #[must_use]
    pub fn with_taint_firewall<F: TaintFirewall + 'static>(
        engine: E,
        initial_mode: ControlMode,
        taint_firewall: F,
    ) -> Self {
        Self::with_policies(
            engine,
            initial_mode,
            taint_firewall,
            NavigationPolicy::default(),
        )
    }

    /// Creates a new shared-state orchestrator with explicit [`TaintFirewall`] and [`NavigationPolicy`].
    #[must_use]
    pub fn with_policies<F: TaintFirewall + 'static>(
        engine: E,
        initial_mode: ControlMode,
        taint_firewall: F,
        navigation_policy: NavigationPolicy,
    ) -> Self {
        Self::with_policies_and_config(
            engine,
            initial_mode,
            taint_firewall,
            navigation_policy,
            AgentConfig::default(),
        )
    }

    /// Creates a new shared-state orchestrator with explicit [`TaintFirewall`],
    /// [`NavigationPolicy`], and [`AgentConfig`].
    #[must_use]
    pub fn with_policies_and_config<F: TaintFirewall + 'static>(
        engine: E,
        initial_mode: ControlMode,
        taint_firewall: F,
        navigation_policy: NavigationPolicy,
        config: AgentConfig,
    ) -> Self {
        let initial_url = engine.current_url().to_owned();
        let initial_graph = engine.extract_semantic_graph();
        let initial_tab = TabId(1);
        let mut tabs = BTreeMap::new();
        tabs.insert(
            initial_tab,
            TabRuntimeState::new(
                initial_url,
                initial_graph,
                config.circuit_breaker_max_repeats,
            ),
        );
        let zero_token_sleep = config.zero_token_sleep_enabled;
        let hooks_enabled = config.hooks_enabled;
        let skills_enabled = config.skills_enabled;
        let audit_sink: Arc<dyn AuditSink> = Arc::new(InMemoryAuditSink::default());
        let multi_agent_bridge = MultiAgentBridge::with_audit_sink(
            HumanInspectionPolicy::default(),
            Arc::clone(&audit_sink),
        );
        Self {
            engine,
            config,
            handoff: HandoffController::new(initial_mode, zero_token_sleep),
            taint_firewall: Box::new(taint_firewall),
            navigation_policy,
            rights_evaluator: RightsPolicyEvaluator::default(),
            normalizer: Box::new(PlainTextNormalizer),
            audit_sink,
            multi_agent_bridge,
            hook_bus: InMemoryHookBus::with_enabled(hooks_enabled),
            skill_registry: InMemorySkillRegistry::new(),
            skills_enabled,
            vault_config: VaultConfig::default(),
            device_form_factor: DeviceFormFactor::Desktop,
            sandbox_policy: SandboxExecutionPolicy::default(),
            wasi_sandbox: Box::new(PolicyCheckingWasiSandbox::with_noop(
                DeviceFormFactor::Desktop,
                SandboxExecutionPolicy::default(),
            )),
            custom_wasi_sandbox: false,
            terminal_backend: Box::new(DisabledTerminalBackend),
            tabs,
            active_tab_id: initial_tab,
            subscriptions: Vec::new(),
            next_subscription_id: 1,
            pending_elicitation: None,
            client_capabilities: ClientCapabilities::default(),
            active_handoff_tickets: BTreeMap::new(),
            completed_handoffs: BTreeMap::new(),
            completed_handoff_order: VecDeque::new(),
            next_handoff_id: 1,
            subscription_events: VecDeque::new(),
            rollback_journal: ActionRollbackJournal::new(),
            session_handoff_workspace: SessionHandoffWorkspace::new(),
            action_log: BrowserActionLogStore::new(),
            pre_auth_store: PreAuthorizationStore::new(),
        }
    }

    /// Configures the bounded capacity of this orchestrator's [`SessionHandoffWorkspace`].
    #[must_use]
    pub fn with_session_handoff_capacity(mut self, max_packets: usize) -> Self {
        self.session_handoff_workspace = SessionHandoffWorkspace::with_capacity(max_packets);
        self
    }

    /// Configures the bounded ring-buffer capacity of this orchestrator's
    /// [`BrowserActionLogStore`].
    #[must_use]
    pub fn with_action_log_capacity(mut self, max_entries: usize) -> Self {
        self.action_log = BrowserActionLogStore::with_capacity(max_entries);
        self
    }

    /// Returns a shared reference to the browser-hosted [`SessionHandoffWorkspace`].
    #[must_use]
    pub const fn session_handoff_workspace(&self) -> &SessionHandoffWorkspace {
        &self.session_handoff_workspace
    }

    /// Returns a shared reference to the segmented [`BrowserActionLogStore`].
    #[must_use]
    pub const fn action_log_store(&self) -> &BrowserActionLogStore {
        &self.action_log
    }

    /// Returns a shared reference to the human [`PreAuthorizationStore`].
    #[must_use]
    pub const fn pre_authorization_store(&self) -> &PreAuthorizationStore {
        &self.pre_auth_store
    }

    /// Configures the bounded per-tab ring capacity of the [`ActionRollbackJournal`].
    #[must_use]
    pub fn with_rollback_capacity(mut self, max_checkpoints_per_tab: usize) -> Self {
        self.rollback_journal = ActionRollbackJournal::with_capacity(max_checkpoints_per_tab);
        self
    }

    /// Overrides the configured [`DocumentNormalizer`] used during headless grounding.
    #[must_use]
    pub fn with_normalizer<N: DocumentNormalizer + 'static>(mut self, normalizer: N) -> Self {
        self.normalizer = Box::new(normalizer);
        self
    }

    /// Overrides the configured non-pausable compliance [`AuditSink`].
    ///
    /// Unlike [`InMemoryHookBus`], the audit sink is never paused during Zero-Token Sleep.
    #[must_use]
    pub fn with_audit_sink<S: AuditSink + 'static>(mut self, sink: S) -> Self {
        let shared: Arc<dyn AuditSink> = Arc::new(sink);
        self.multi_agent_bridge.set_audit_sink(Arc::clone(&shared));
        self.audit_sink = shared;
        self
    }

    /// Configures the [`HumanInspectionPolicy`] used by this orchestrator's [`MultiAgentBridge`].
    #[must_use]
    pub fn with_multi_agent_bridge_policy(self, policy: HumanInspectionPolicy) -> Self {
        self.multi_agent_bridge.set_policy(policy);
        self
    }

    /// Returns a shared reference to the [`MultiAgentBridge`] coordinating multi-agent and
    /// non-agentic LLM collaboration with real-time human inspection.
    #[must_use]
    pub const fn multi_agent_bridge(&self) -> &MultiAgentBridge {
        &self.multi_agent_bridge
    }

    /// Returns a shared reference to the non-pausable compliance [`AuditSink`].
    #[must_use]
    pub fn audit_sink(&self) -> &dyn AuditSink {
        self.audit_sink.as_ref()
    }

    /// Returns a point-in-time snapshot of all recorded compliance [`AuditRecord`] entries.
    #[must_use]
    pub fn audit_records(&self) -> Vec<AuditRecord> {
        self.audit_sink.snapshot()
    }

    /// Returns structured outbound AI [`AgentDisclosure`] metadata when the orchestrator is
    /// actively operating in an autonomous or collaborative mode (`AutonomousAgent`,
    /// `HeadlessGrounding`, or `Collaborative`), and `None` in [`ControlMode::HumanGui`] or
    /// while paused in [`HandoffState::WaitingForHuman`].
    #[must_use]
    pub fn active_agent_disclosure(&self) -> Option<AgentDisclosure> {
        match self.handoff.state() {
            HandoffState::Active {
                mode: ControlMode::AutonomousAgent,
            } => Some(AgentDisclosure::new(
                DEFAULT_AGENT_DISCLOSURE_NAME,
                env!("CARGO_PKG_VERSION"),
                ActorIdentity::AutonomousAgent {
                    agent_id: "shared-state-orchestrator".to_owned(),
                },
            )),
            HandoffState::Active {
                mode: ControlMode::HeadlessGrounding,
            } => Some(AgentDisclosure::new(
                DEFAULT_AGENT_DISCLOSURE_NAME,
                env!("CARGO_PKG_VERSION"),
                ActorIdentity::HeadlessGrounding {
                    client_id: "headless-grounding".to_owned(),
                },
            )),
            HandoffState::Active {
                mode: ControlMode::Collaborative,
            } => Some(AgentDisclosure::new(
                DEFAULT_AGENT_DISCLOSURE_NAME,
                env!("CARGO_PKG_VERSION"),
                ActorIdentity::AutonomousAgent {
                    agent_id: "collaborative-agent".to_owned(),
                },
            )),
            HandoffState::Active {
                mode: ControlMode::HumanGui,
            }
            | HandoffState::WaitingForHuman { .. } => None,
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn record_audit(
        &self,
        actor: ActorIdentity,
        trust: TrustLevel,
        correlation_id: Option<&str>,
        tab_id: Option<TabId>,
        event: AuditEventKind,
        outcome: AuditOutcome,
        summary: impl Into<String>,
    ) {
        let mut record = AuditRecord::new(actor, trust, event, outcome, summary);
        if let Some(id) = correlation_id {
            record = record.with_correlation_id(id);
        }
        if let Some(tab) = tab_id {
            record = record.with_tab_id(tab);
        }
        self.audit_sink.record(record);
    }

    /// Registers an isolated per-tab runtime context if not already present.
    pub fn register_tab(&mut self, tab_id: TabId) {
        let max_repeats = self.config.circuit_breaker_max_repeats;
        self.tabs
            .entry(tab_id)
            .or_insert_with(|| TabRuntimeState::blank(max_repeats));
    }

    /// Tears down and removes a tab's isolated runtime context, waking any pending
    /// [`HandoffWaitGate`] waiters for `tab_id` with [`crate::HandoffGateEvent::TabClosed`].
    pub fn close_tab(&mut self, tab_id: TabId) -> Result<(), AgentError> {
        let Some(removed_tab) = self.tabs.remove(&tab_id) else {
            return Err(AgentError::Core(CoreError::TabNotFound(tab_id)));
        };
        removed_tab.handoff_gate.notify_closed();
        self.active_handoff_tickets.remove(&tab_id);
        self.rollback_journal.clear_tab(tab_id);
        if self.active_tab_id == tab_id
            && let Some(&next_id) = self.tabs.keys().next()
        {
            self.active_tab_id = next_id;
        }
        Ok(())
    }

    /// Returns the per-tab [`HandoffWaitGate`] for `tab_id` so async hosts can await handoff
    /// resolution with zero polling and without holding a mutable borrow or lock on
    /// [`SharedStateOrchestrator`].
    pub fn tab_handoff_gate(&self, tab_id: TabId) -> Result<Arc<HandoffWaitGate>, AgentError> {
        self.tabs
            .get(&tab_id)
            .map(|tab| Arc::clone(&tab.handoff_gate))
            .ok_or(AgentError::Core(CoreError::TabNotFound(tab_id)))
    }

    /// Sets the active target [`TabId`] used when requests omit an explicit `tab_id`.
    pub fn set_active_tab(&mut self, tab_id: TabId) -> Result<(), AgentError> {
        if !self.tabs.contains_key(&tab_id) {
            return Err(AgentError::Core(CoreError::TabNotFound(tab_id)));
        }
        self.active_tab_id = tab_id;
        Ok(())
    }

    /// Returns the currently active [`TabId`].
    #[must_use]
    pub const fn active_tab_id(&self) -> TabId {
        self.active_tab_id
    }

    /// Returns a chronological (oldest-to-newest) read-only snapshot of recorded action
    /// checkpoints for `tab_id`.
    ///
    /// # Errors
    /// Returns [`AgentError::Core`] with [`CoreError::TabNotFound`] if `tab_id` is not registered.
    pub fn list_action_checkpoints(
        &self,
        tab_id: TabId,
    ) -> Result<Vec<ActionCheckpoint>, AgentError> {
        if !self.tabs.contains_key(&tab_id) {
            return Err(AgentError::Core(CoreError::TabNotFound(tab_id)));
        }
        Ok(self.rollback_journal.peek_history(tab_id))
    }

    /// Returns a non-destructive reference to the pending [`RollbackNotice`] awaiting delivery to
    /// the agent on `tab_id`, if any.
    ///
    /// # Errors
    /// Returns [`AgentError::Core`] with [`CoreError::TabNotFound`] if `tab_id` is not registered.
    pub fn pending_rollback_notice(
        &self,
        tab_id: TabId,
    ) -> Result<Option<&RollbackNotice>, AgentError> {
        let tab = self
            .tabs
            .get(&tab_id)
            .ok_or(AgentError::Core(CoreError::TabNotFound(tab_id)))?;
        Ok(tab.pending_rollback_notice.as_ref())
    }

    /// Rolls back `steps` (`>= 1`) recorded mutating actions on `tab_id` on behalf of a local
    /// human operator (`ActorIdentity::Human`, `TrustLevel::UserDirect`), even while an agent
    /// is actively running.
    ///
    /// Restores the target snapshot state, resets the tab's [`MerkleCircuitBreaker`] oscillation
    /// counters, queues a [`RollbackNotice`] containing `human_reason` for the agent's next tool
    /// response, and emits an immutable non-pausable [`AuditSink`] record.
    ///
    /// # Errors
    /// - Returns [`AgentError::Core`] with [`CoreError::TabNotFound`] if `tab_id` is not registered.
    /// - Returns [`AgentError::Rollback`] if `steps == 0`, `human_reason` is empty/too long, or
    ///   `steps` exceeds retained history.
    pub fn rollback_agent_steps(
        &mut self,
        tab_id: TabId,
        steps: usize,
        human_reason: &str,
    ) -> Result<RollbackReceipt, AgentError> {
        self.rollback_agent_steps_with_trust(
            tab_id,
            steps,
            human_reason,
            TrustLevel::UserDirect,
            ActorIdentity::Human,
        )
    }

    /// Rolls back `steps` (`>= 1`) recorded mutating actions on `tab_id` while enforcing explicit
    /// caller [`TrustLevel`] authorization (fail-closed: strictly denies
    /// [`TrustLevel::UntrustedWebContent`] and any non-[`TrustLevel::UserDirect`] caller).
    ///
    /// # Errors
    /// - Returns [`AgentError::TaintDenied`] if `trust != TrustLevel::UserDirect`.
    /// - Returns [`AgentError::Core`] with [`CoreError::TabNotFound`] if `tab_id` is not registered.
    /// - Returns [`AgentError::Rollback`] on invalid step count, empty reason, or bounds errors.
    pub fn rollback_agent_steps_with_trust(
        &mut self,
        tab_id: TabId,
        steps: usize,
        human_reason: &str,
        trust: TrustLevel,
        actor: ActorIdentity,
    ) -> Result<RollbackReceipt, AgentError> {
        self.execute_rollback_inner(
            tab_id,
            RollbackTarget::Steps(steps),
            human_reason,
            trust,
            actor,
            None,
        )
    }

    /// Restores `tab_id` to a specific retained [`ActionCheckpointId`] on behalf of a local human
    /// operator (`ActorIdentity::Human`, `TrustLevel::UserDirect`).
    ///
    /// # Errors
    /// - Returns [`AgentError::Core`] with [`CoreError::TabNotFound`] if `tab_id` is not registered.
    /// - Returns [`AgentError::Rollback`] if `human_reason` is invalid, `checkpoint_id` is not
    ///   found, or `tab_id` is already at `checkpoint_id`.
    pub fn restore_agent_to_checkpoint(
        &mut self,
        tab_id: TabId,
        checkpoint_id: ActionCheckpointId,
        human_reason: &str,
    ) -> Result<RollbackReceipt, AgentError> {
        self.restore_agent_to_checkpoint_with_trust(
            tab_id,
            checkpoint_id,
            human_reason,
            TrustLevel::UserDirect,
            ActorIdentity::Human,
        )
    }

    /// Restores `tab_id` to a specific retained [`ActionCheckpointId`] while enforcing explicit
    /// caller [`TrustLevel`] authorization (fail-closed for non-[`TrustLevel::UserDirect`]).
    ///
    /// # Errors
    /// - Returns [`AgentError::TaintDenied`] if `trust != TrustLevel::UserDirect`.
    /// - Returns [`AgentError::Core`] with [`CoreError::TabNotFound`] if `tab_id` is not registered.
    /// - Returns [`AgentError::Rollback`] on invalid reason or checkpoint lookup errors.
    pub fn restore_agent_to_checkpoint_with_trust(
        &mut self,
        tab_id: TabId,
        checkpoint_id: ActionCheckpointId,
        human_reason: &str,
        trust: TrustLevel,
        actor: ActorIdentity,
    ) -> Result<RollbackReceipt, AgentError> {
        self.execute_rollback_inner(
            tab_id,
            RollbackTarget::Checkpoint(checkpoint_id),
            human_reason,
            trust,
            actor,
            None,
        )
    }

    fn execute_rollback_inner(
        &mut self,
        tab_id: TabId,
        target: RollbackTarget,
        human_reason: &str,
        trust: TrustLevel,
        actor: ActorIdentity,
        correlation_id: Option<&str>,
    ) -> Result<RollbackReceipt, AgentError> {
        if trust != TrustLevel::UserDirect {
            let deny_reason =
                "untrusted or non-human caller cannot trigger action rollback".to_owned();
            self.record_audit(
                actor,
                trust,
                correlation_id,
                Some(tab_id),
                AuditEventKind::SensitiveAction,
                AuditOutcome::Denied {
                    reason: deny_reason.clone(),
                },
                format!(
                    "denied action rollback on tab {}: caller trust {:?} is not UserDirect",
                    tab_id.0, trust
                ),
            );
            return Err(AgentError::TaintDenied(deny_reason));
        }

        if !self.tabs.contains_key(&tab_id) {
            return Err(AgentError::Core(CoreError::TabNotFound(tab_id)));
        }

        let receipt = match target {
            RollbackTarget::Steps(steps) => {
                self.rollback_journal
                    .rollback_steps(tab_id, steps, human_reason)?
            }
            RollbackTarget::Checkpoint(checkpoint_id) => self
                .rollback_journal
                .restore_to_checkpoint(tab_id, checkpoint_id, human_reason)?,
        };

        if tab_id == self.active_tab_id && !receipt.target_url.is_empty() {
            let _ = self.engine.navigate(&receipt.target_url);
        }

        let restored_graph = receipt
            .restored_snapshot
            .semantic_graph
            .clone()
            .unwrap_or_else(|| SemanticGraph::new(&receipt.target_url, ""));
        let restored_stability_hash = receipt.restored_snapshot.stability_root_hash;
        let notice = RollbackNotice::from_receipt(&receipt);

        let tab = self
            .tabs
            .get_mut(&tab_id)
            .expect("tab existence verified above");
        tab.last_url = receipt.target_url.clone();
        tab.last_origin = receipt.restored_snapshot.origin.clone();
        tab.last_graph = restored_graph;
        tab.last_diff = None;
        tab.circuit_breaker.reset();
        let _ = tab
            .circuit_breaker
            .record_action_hash(restored_stability_hash);
        tab.pending_rollback_notice = Some(notice);

        self.record_audit(
            actor,
            trust,
            correlation_id,
            Some(tab_id),
            AuditEventKind::SensitiveAction,
            AuditOutcome::Allowed,
            format!(
                "human action rollback on tab {}: rolled back {} step(s) to {} (reason: {})",
                tab_id.0,
                receipt.rolled_back_steps,
                redact_sensitive_text(&receipt.target_url),
                receipt.human_reason.redacted()
            ),
        );

        Ok(receipt)
    }

    /// Replaces the configured [`TaintFirewall`] at runtime.
    pub fn set_taint_firewall<F: TaintFirewall + 'static>(&mut self, taint_firewall: F) {
        self.taint_firewall = Box::new(taint_firewall);
    }

    fn resolve_tab_id(&self, requested: Option<TabId>) -> Result<TabId, AgentError> {
        let tab_id = requested.unwrap_or(self.active_tab_id);
        if self.tabs.contains_key(&tab_id) {
            Ok(tab_id)
        } else {
            Err(AgentError::Core(CoreError::TabNotFound(tab_id)))
        }
    }

    /// Returns a shared reference to the configured [`AgentConfig`].
    #[must_use]
    pub const fn config(&self) -> &AgentConfig {
        &self.config
    }

    /// Overrides the configured [`NavigationPolicy`].
    #[must_use]
    pub fn with_navigation_policy(mut self, policy: NavigationPolicy) -> Self {
        self.navigation_policy = policy;
        self
    }

    /// Overrides the configured [`RightsPolicyEvaluator`] used to enforce `robots.txt`,
    /// `tdmrep.json`, and page-level rights/TDM opt-outs.
    #[must_use]
    pub fn with_rights_evaluator(mut self, evaluator: RightsPolicyEvaluator) -> Self {
        self.rights_evaluator = evaluator;
        self
    }

    /// Replaces the configured [`RightsPolicyEvaluator`] at runtime.
    pub fn set_rights_evaluator(&mut self, evaluator: RightsPolicyEvaluator) {
        self.rights_evaluator = evaluator;
    }

    /// Returns a shared reference to the configured [`RightsPolicyEvaluator`].
    #[must_use]
    pub const fn rights_evaluator(&self) -> &RightsPolicyEvaluator {
        &self.rights_evaluator
    }

    /// Overrides the configured non-secret BYOK [`VaultConfig`] metadata.
    ///
    /// [`VaultConfig`] stores only opaque [`browser_core::VaultKeyHandle`] references and
    /// validated HTTPS endpoints — never raw [`browser_core::SecretApiKey`] bytes.
    #[must_use]
    pub fn with_vault_config(mut self, vault_config: VaultConfig) -> Self {
        self.vault_config = vault_config;
        self
    }

    /// Replaces the configured non-secret BYOK [`VaultConfig`] metadata at runtime.
    pub fn set_vault_config(&mut self, vault_config: VaultConfig) {
        self.vault_config = vault_config;
    }

    /// Returns a shared reference to the configured non-secret BYOK [`VaultConfig`] metadata.
    #[must_use]
    pub const fn vault_config(&self) -> &VaultConfig {
        &self.vault_config
    }

    /// Configures the active [`DeviceFormFactor`] used to evaluate WASI and desktop terminal
    /// sandbox boundaries (defaults to [`DeviceFormFactor::Desktop`]).
    #[must_use]
    pub fn with_device_form_factor(mut self, form_factor: DeviceFormFactor) -> Self {
        self.set_device_form_factor(form_factor);
        self
    }

    /// Updates the active [`DeviceFormFactor`] at runtime.
    pub fn set_device_form_factor(&mut self, form_factor: DeviceFormFactor) {
        self.device_form_factor = form_factor;
        if !self.custom_wasi_sandbox {
            self.wasi_sandbox = Box::new(PolicyCheckingWasiSandbox::with_noop(
                self.device_form_factor,
                self.sandbox_policy,
            ));
        }
    }

    /// Returns the configured [`DeviceFormFactor`].
    #[must_use]
    pub const fn device_form_factor(&self) -> DeviceFormFactor {
        self.device_form_factor
    }

    /// Overrides the configured [`SandboxExecutionPolicy`].
    #[must_use]
    pub fn with_sandbox_policy(mut self, policy: SandboxExecutionPolicy) -> Self {
        self.set_sandbox_policy(policy);
        self
    }

    /// Replaces the configured [`SandboxExecutionPolicy`] at runtime.
    pub fn set_sandbox_policy(&mut self, policy: SandboxExecutionPolicy) {
        self.sandbox_policy = policy;
        if !self.custom_wasi_sandbox {
            self.wasi_sandbox = Box::new(PolicyCheckingWasiSandbox::with_noop(
                self.device_form_factor,
                self.sandbox_policy,
            ));
        }
    }

    /// Returns a shared reference to the configured [`SandboxExecutionPolicy`].
    #[must_use]
    pub const fn sandbox_policy(&self) -> &SandboxExecutionPolicy {
        &self.sandbox_policy
    }

    /// Overrides the configured [`WasiSandbox`] implementation.
    #[must_use]
    pub fn with_wasi_sandbox<W: WasiSandbox + 'static>(mut self, sandbox: W) -> Self {
        self.set_wasi_sandbox(sandbox);
        self
    }

    /// Replaces the configured [`WasiSandbox`] implementation at runtime.
    pub fn set_wasi_sandbox<W: WasiSandbox + 'static>(&mut self, sandbox: W) {
        self.wasi_sandbox = Box::new(sandbox);
        self.custom_wasi_sandbox = true;
    }

    /// Returns a shared reference to the configured [`WasiSandbox`].
    #[must_use]
    pub fn wasi_sandbox(&self) -> &dyn WasiSandbox {
        self.wasi_sandbox.as_ref()
    }

    /// Overrides the configured desktop [`TerminalBackend`] implementation (defaults to
    /// [`DisabledTerminalBackend`]).
    #[must_use]
    pub fn with_terminal_backend<T: TerminalBackend + 'static>(mut self, backend: T) -> Self {
        self.set_terminal_backend(backend);
        self
    }

    /// Replaces the configured desktop [`TerminalBackend`] implementation at runtime.
    pub fn set_terminal_backend<T: TerminalBackend + 'static>(&mut self, backend: T) {
        self.terminal_backend = Box::new(backend);
    }

    /// Returns a shared reference to the configured [`TerminalBackend`].
    #[must_use]
    pub fn terminal_backend(&self) -> &dyn TerminalBackend {
        self.terminal_backend.as_ref()
    }

    /// Authorizes and executes a desktop [`TerminalCommandRequest`] after an explicit human
    /// [`HandoffResolution`] (`Approved`, `Denied`, or `Cancelled`).
    ///
    /// Mints the non-forgeable [`browser_core::TerminalApprovalToken`] via
    /// [`SandboxExecutionPolicy::authorize_terminal_with_human`] **only** when:
    /// - `tab_id` is registered,
    /// - [`Self::device_form_factor`] is [`DeviceFormFactor::Desktop`] and desktop terminal
    ///   execution is permitted by [`SandboxExecutionPolicy`],
    /// - `request.trust` is not [`TrustLevel::UntrustedWebContent`], and
    /// - `resolution` is [`HandoffResolution::Approved`].
    ///
    /// If the orchestrator is currently paused in [`HandoffState::WaitingForHuman`], this method
    /// resolves the pending handoff cleanly (restoring the previous mode on approval, or
    /// fail-closed to [`ControlMode::HumanGui`] on denial/cancellation) and records redacted
    /// compliance events on the non-pausable [`AuditSink`].
    ///
    /// # Errors
    /// - Returns [`AgentError::Core`] with [`CoreError::TabNotFound`] if `tab_id` is not registered.
    /// - Returns [`AgentError::Core`] with [`CoreError::ConfigError`] if `request` fails validation.
    /// - Returns [`AgentError::TaintDenied`] if policy, device form factor, trust provenance,
    ///   human resolution, or the underlying [`TerminalBackend`] denies execution.
    pub fn approve_and_run_terminal_command(
        &mut self,
        tab_id: TabId,
        request: &TerminalCommandRequest,
        resolution: HandoffResolution,
        actor: ActorIdentity,
    ) -> Result<TerminalCommandResult, AgentError> {
        let _ = self.resolve_tab_id(Some(tab_id))?;
        let cmd_summary = redacted_terminal_command_summary(request);

        let token = match self.sandbox_policy.authorize_terminal_with_human(
            self.device_form_factor,
            &resolution,
            tab_id,
            request,
        ) {
            Ok(token) => token,
            Err(err) => {
                if matches!(self.handoff.state(), HandoffState::WaitingForHuman { .. })
                    && matches!(
                        resolution,
                        HandoffResolution::Denied { .. } | HandoffResolution::Cancelled
                    )
                {
                    let _ = self.resolve_handoff(resolution, None);
                }
                let agent_err = match err {
                    CoreError::TaintBlocked(reason) => AgentError::TaintDenied(reason),
                    other => AgentError::Core(other),
                };
                self.record_audit(
                    actor,
                    request.trust,
                    None,
                    Some(tab_id),
                    AuditEventKind::SensitiveAction,
                    audit_outcome_for_error(&agent_err),
                    format!("desktop terminal command authorization rejected ({cmd_summary}): {agent_err}"),
                );
                return Err(agent_err);
            }
        };

        if matches!(self.handoff.state(), HandoffState::WaitingForHuman { .. }) {
            let _ = self.resolve_handoff(HandoffResolution::Approved, None);
        }

        match self.terminal_backend.execute_command(request, &token) {
            Ok(result) => {
                self.record_audit(
                    actor,
                    request.trust,
                    None,
                    Some(tab_id),
                    AuditEventKind::SensitiveAction,
                    AuditOutcome::Allowed,
                    format!(
                        "desktop terminal command executed ({cmd_summary}): exit_code={}, truncated={}",
                        result.exit_code, result.truncated
                    ),
                );
                Ok(result)
            }
            Err(err) => {
                let agent_err = match err {
                    CoreError::TaintBlocked(reason) => AgentError::TaintDenied(reason),
                    other => AgentError::Core(other),
                };
                self.record_audit(
                    actor,
                    request.trust,
                    None,
                    Some(tab_id),
                    AuditEventKind::SensitiveAction,
                    audit_outcome_for_error(&agent_err),
                    format!(
                        "desktop terminal command execution failed ({cmd_summary}): {agent_err}"
                    ),
                );
                Err(agent_err)
            }
        }
    }

    fn resolve_byok_provider(
        &self,
        provider: &LlmProviderId,
    ) -> Result<ByokProviderRef, AgentError> {
        let entry = self
            .vault_config
            .find_by_provider(provider)
            .ok_or_else(|| {
                AgentError::Protocol(format!("BYOK provider `{provider}` is not configured"))
            })?;
        entry.validate()?;
        Ok(entry.clone())
    }

    /// Evaluates fail-closed BYOK vault credential access for `provider` under `trust` and `actor`.
    ///
    /// Enforces the configured [`TaintFirewall`] (defaulting to strict [`DefaultTaintFirewall`])
    /// with [`ActionSensitivity::CredentialAccess`]:
    /// - [`TrustLevel::UntrustedWebContent`] is unconditionally denied fail-closed with
    ///   [`AgentError::TaintDenied`] and recorded as a redacted [`AuditRecord`] on the
    ///   non-pausable [`AuditSink`].
    /// - [`TrustLevel::ExternalToolOutput`] transitions the orchestrator into
    ///   [`HandoffState::WaitingForHuman`] (Zero-Token Sleep, per-tab
    ///   [`HandoffWaitGate::suspend`], [`McpElicitationRequest`], and compliance [`AuditRecord`])
    ///   and returns [`AgentError::HumanApprovalRequired`].
    /// - [`TrustLevel::UserDirect`] and [`TrustLevel::TrustedSystem`] return the validated
    ///   non-secret [`ByokProviderRef`] metadata entry if configured, never exposing raw
    ///   [`browser_core::SecretApiKey`] bytes.
    pub fn evaluate_vault_access(
        &mut self,
        trust: TrustLevel,
        provider: &LlmProviderId,
        actor: ActorIdentity,
    ) -> Result<ByokProviderRef, AgentError> {
        let tab_id = self.active_tab_id;
        if let Err(err) = self.enforce_taint_policy(
            trust,
            ActionSensitivity::CredentialAccess,
            tab_id,
            &actor,
            None,
        ) {
            self.record_audit(
                actor,
                trust,
                None,
                Some(tab_id),
                AuditEventKind::SensitiveAction,
                audit_outcome_for_error(&err),
                format!("BYOK vault credential access blocked for provider `{provider}`"),
            );
            return Err(err);
        }

        match self.resolve_byok_provider(provider) {
            Ok(provider_ref) => {
                self.record_audit(
                    actor,
                    trust,
                    None,
                    Some(tab_id),
                    AuditEventKind::SensitiveAction,
                    AuditOutcome::Allowed,
                    format!(
                        "BYOK vault credential access authorized for provider `{}` (handle={})",
                        provider_ref.provider, provider_ref.key_handle
                    ),
                );
                Ok(provider_ref)
            }
            Err(err) => {
                self.record_audit(
                    actor,
                    trust,
                    None,
                    Some(tab_id),
                    AuditEventKind::SensitiveAction,
                    audit_outcome_for_error(&err),
                    format!("BYOK vault credential access failed for provider `{provider}`"),
                );
                Err(err)
            }
        }
    }

    /// Overrides the configured [`InMemoryHookBus`].
    #[must_use]
    pub fn with_hook_bus(mut self, hook_bus: InMemoryHookBus) -> Self {
        self.hook_bus = hook_bus;
        self
    }

    /// Overrides the configured [`InMemorySkillRegistry`].
    #[must_use]
    pub fn with_skill_registry(mut self, skill_registry: InMemorySkillRegistry) -> Self {
        self.skill_registry = skill_registry;
        self
    }

    /// Enables or disables MCP `list_skills` / `get_skill` invocation.
    #[must_use]
    pub const fn with_skills_enabled(mut self, enabled: bool) -> Self {
        self.skills_enabled = enabled;
        self
    }

    /// Returns a shared reference to the [`InMemoryHookBus`].
    #[must_use]
    pub const fn hook_bus(&self) -> &InMemoryHookBus {
        &self.hook_bus
    }

    /// Returns a mutable reference to the [`InMemoryHookBus`].
    pub fn hook_bus_mut(&mut self) -> &mut InMemoryHookBus {
        &mut self.hook_bus
    }

    /// Registers a [`LifecycleHook`] on the orchestrator's hook bus.
    pub fn register_hook<H: LifecycleHook + 'static>(&mut self, hook: H) {
        self.hook_bus.register(hook);
    }

    /// Returns a shared reference to the [`InMemorySkillRegistry`].
    #[must_use]
    pub const fn skill_registry(&self) -> &InMemorySkillRegistry {
        &self.skill_registry
    }

    /// Returns a mutable reference to the [`InMemorySkillRegistry`].
    pub fn skill_registry_mut(&mut self) -> &mut InMemorySkillRegistry {
        &mut self.skill_registry
    }

    /// Parses and registers a `SKILL.md` workflow in the orchestrator's skill registry.
    pub fn register_skill_markdown(
        &mut self,
        markdown: &str,
        trust: TrustLevel,
    ) -> Result<SkillManifest, AgentError> {
        self.skill_registry
            .register_markdown(markdown, trust)
            .map_err(AgentError::Core)
    }

    /// Returns a shared reference to the [`HandoffController`].
    #[must_use]
    pub const fn handoff(&self) -> &HandoffController {
        &self.handoff
    }

    /// Configures negotiated MCP `2026-07-28` [`ClientCapabilities`] for this session.
    pub const fn set_client_capabilities(&mut self, capabilities: ClientCapabilities) {
        self.client_capabilities = capabilities;
    }

    /// Returns the currently negotiated MCP `2026-07-28` [`ClientCapabilities`].
    #[must_use]
    pub const fn client_capabilities(&self) -> ClientCapabilities {
        self.client_capabilities
    }

    /// Returns the currently active non-blocking [`HandoffTicket`] for `tab_id`, if any.
    #[must_use]
    pub fn active_handoff_ticket(&self, tab_id: TabId) -> Option<&HandoffTicket> {
        self.active_handoff_tickets
            .get(&tab_id)
            .map(|entry| &entry.ticket)
    }

    fn enqueue_subscription_event(&mut self, event: SubscriptionEvent) {
        if self.subscription_events.len() >= MAX_SUBSCRIPTION_EVENTS {
            let _ = self.subscription_events.pop_front();
        }
        self.subscription_events.push_back(event);
    }

    fn issue_handoff_ticket(
        &mut self,
        tab_id: TabId,
        reason: HandoffReason,
        local_ui_notice: &str,
    ) -> HandoffTicket {
        let id = self.next_handoff_id;
        self.next_handoff_id = self.next_handoff_id.saturating_add(1);

        let ticket = HandoffTicket {
            handoff_id: format!("handoff-{id}"),
            request_state: format!("rs-{id}-tab-{}-{}", tab_id.0, handoff_reason_slug(reason)),
            tab_id,
            reason,
            local_ui_notice: local_ui_notice.to_owned(),
            wait_cap_secs: MAX_HANDOFF_WAIT_CAP_SECS,
        };

        let (pre_handoff_origin, pre_handoff_graph) =
            if let Some(existing) = self.active_handoff_tickets.get(&tab_id) {
                (
                    existing.pre_handoff_origin.clone(),
                    existing.pre_handoff_graph.clone(),
                )
            } else if let Some(tab) = self.tabs.get(&tab_id) {
                (tab.last_origin.clone(), tab.last_graph.clone())
            } else {
                (String::new(), SemanticGraph::default())
            };

        if self.active_handoff_tickets.len() >= MAX_ACTIVE_HANDOFF_TICKETS
            && !self.active_handoff_tickets.contains_key(&tab_id)
            && let Some(&oldest_tab) = self.active_handoff_tickets.keys().next()
        {
            self.active_handoff_tickets.remove(&oldest_tab);
        }

        self.active_handoff_tickets.insert(
            tab_id,
            ActiveHandoffEntry {
                ticket: ticket.clone(),
                pre_handoff_origin,
                pre_handoff_graph,
            },
        );
        ticket
    }

    fn build_handoff_outcome(&self, ticket: HandoffTicket) -> McpToolOutcome {
        if self.client_capabilities.supports_input_required {
            let request_id = format!("input-{}", ticket.handoff_id);
            let prompt = ticket.local_ui_notice.clone();
            McpToolOutcome::InputRequired {
                ticket,
                input_requests: vec![InputRequestDescriptor {
                    request_id,
                    prompt,
                    mode: InputRequestMode::LocalUiHandoff,
                }],
            }
        } else {
            McpToolOutcome::WaitingForHumanFallback { ticket }
        }
    }

    fn current_or_issued_ticket_for_waiting(&mut self, preferred_tab: TabId) -> HandoffTicket {
        if let Some(entry) = self.active_handoff_tickets.get(&preferred_tab) {
            return entry.ticket.clone();
        }
        if let Some(entry) = self.active_handoff_tickets.values().next() {
            return entry.ticket.clone();
        }
        let reason = match self.handoff.state() {
            HandoffState::WaitingForHuman { reason, .. } => reason,
            HandoffState::Active { .. } => HandoffReason::UserRequested,
        };
        let notice = self
            .pending_elicitation
            .as_ref()
            .map_or("Human intervention required in local browser UI.", |req| {
                req.prompt.as_str()
            })
            .to_owned();
        self.issue_handoff_ticket(preferred_tab, reason, &notice)
    }

    /// Validates a [`SubscriptionFilter`] for MCP `2026-07-28` `subscriptions/listen`.
    ///
    /// Enforces the `browser://` URI prefix scheme, byte-length and character bounds, and
    /// ensures any targeted [`TabId`] refers to a registered tab.
    pub fn accepted_subscription_filter(
        &self,
        filter: &SubscriptionFilter,
    ) -> Result<(), AgentError> {
        if let Some(ref prefix) = filter.resource_uri_prefix {
            validate_resource_uri_prefix(prefix)?;
        }
        if let Some(tab_id) = filter.tab_id
            && !self.tabs.contains_key(&tab_id)
        {
            return Err(AgentError::Core(CoreError::TabNotFound(tab_id)));
        }
        Ok(())
    }

    /// Drains queued [`SubscriptionEvent`] values matching `filter` in FIFO order.
    ///
    /// Strictly enforces **Zero-Token Sleep**: while [`HandoffController::can_emit_agent_updates`]
    /// is `false` (including [`HandoffState::WaitingForHuman`] and [`ControlMode::HumanGui`]),
    /// this method unconditionally returns an empty `Vec` so zero screenshots, semantic graphs,
    /// or DOM diffs leave the orchestrator.
    pub fn drain_subscription_events(
        &mut self,
        filter: &SubscriptionFilter,
    ) -> Vec<SubscriptionEvent> {
        if !self.handoff.can_emit_agent_updates() {
            return Vec::new();
        }
        let mut matched = Vec::new();
        let mut remaining = VecDeque::with_capacity(self.subscription_events.len());
        while let Some(event) = self.subscription_events.pop_front() {
            if filter.matches(&event) {
                matched.push(event);
            } else {
                remaining.push_back(event);
            }
        }
        self.subscription_events = remaining;
        matched
    }

    /// Dispatches an inbound [`McpToolCall`] using the non-blocking MCP `2026-07-28`
    /// [`McpToolOutcome`] contract.
    ///
    /// - Supports built-in `handoff_status` (with `wait_secs` strictly capped to `<= 25` seconds)
    ///   and `resume_handoff` (correlating `handoff_id` + opaque `request_state` after human
    ///   completion and returning the post-handoff semantic diff tagged untrusted).
    /// - Never blocks on server-to-client `elicit` calls: when [`HandoffState::WaitingForHuman`]
    ///   is active or triggered (circuit breaker trip, taint `HumanApprovalRequired`, or active
    ///   handoff), immediately returns [`McpToolOutcome::InputRequired`] (if
    ///   `supports_input_required == true`) or [`McpToolOutcome::WaitingForHumanFallback`]
    ///   (for minimal clients).
    pub fn call_tool_v2(&mut self, call: McpToolCall) -> Result<McpToolOutcome, AgentError> {
        let actor = call.effective_actor();
        let trust = call.trust;
        let correlation_id = call.correlation_id.clone();
        let tool_name = call.tool_name.clone();
        let requested_tab = call.tab_id;

        match call.tool_name.as_str() {
            "handoff_status" => {
                let result = self.handle_handoff_status(call);
                let outcome = match &result {
                    Ok(_) => AuditOutcome::Allowed,
                    Err(err) => audit_outcome_for_error(err),
                };
                self.record_audit(
                    actor,
                    trust,
                    correlation_id.as_deref(),
                    requested_tab.or(Some(self.active_tab_id)),
                    AuditEventKind::McpToolCall,
                    outcome,
                    "mcp v2 tool `handoff_status`",
                );
                return result;
            }
            "resume_handoff" => {
                let result = self.handle_resume_handoff(call);
                let outcome = match &result {
                    Ok(McpToolOutcome::Complete(_)) => AuditOutcome::Allowed,
                    Ok(
                        McpToolOutcome::InputRequired { .. }
                        | McpToolOutcome::WaitingForHumanFallback { .. },
                    ) => AuditOutcome::HumanApprovalRequired,
                    Err(err) => audit_outcome_for_error(err),
                };
                self.record_audit(
                    actor,
                    trust,
                    correlation_id.as_deref(),
                    requested_tab.or(Some(self.active_tab_id)),
                    AuditEventKind::McpToolCall,
                    outcome,
                    "mcp v2 tool `resume_handoff`",
                );
                return result;
            }
            _ => {}
        }

        let target_tab = match self.resolve_tab_id(call.tab_id) {
            Ok(tab) => tab,
            Err(err) => {
                self.record_audit(
                    actor,
                    trust,
                    correlation_id.as_deref(),
                    requested_tab,
                    AuditEventKind::McpToolCall,
                    audit_outcome_for_error(&err),
                    format!("mcp v2 tool `{tool_name}` failed tab resolution"),
                );
                return Err(err);
            }
        };

        if matches!(self.handoff.state(), HandoffState::WaitingForHuman { .. }) {
            let ticket = self.current_or_issued_ticket_for_waiting(target_tab);
            self.record_audit(
                actor,
                trust,
                correlation_id.as_deref(),
                Some(target_tab),
                AuditEventKind::McpToolCall,
                AuditOutcome::HumanApprovalRequired,
                format!(
                    "mcp v2 tool `{tool_name}` paused under WaitingForHuman (ticket={})",
                    ticket.handoff_id
                ),
            );
            return Ok(self.build_handoff_outcome(ticket));
        }

        match self.handle_tool_call(call) {
            Ok(response) => Ok(McpToolOutcome::Complete(response)),
            Err(AgentError::CircuitBreakerTripped | AgentError::HumanApprovalRequired(_)) => {
                let ticket = self.current_or_issued_ticket_for_waiting(target_tab);
                Ok(self.build_handoff_outcome(ticket))
            }
            Err(other) => Err(other),
        }
    }

    fn handle_handoff_status(&self, call: McpToolCall) -> Result<McpToolOutcome, AgentError> {
        let target_tab = self.resolve_tab_id(call.tab_id)?;
        let effective_wait_secs = parse_capped_wait_secs(&call.arguments)?;

        if matches!(self.handoff.state(), HandoffState::WaitingForHuman { .. }) {
            let ticket = self
                .active_handoff_tickets
                .get(&target_tab)
                .or_else(|| self.active_handoff_tickets.values().next())
                .map(|entry| &entry.ticket);
            return Ok(McpToolOutcome::Complete(McpToolResponse {
                success: true,
                payload: json!({
                    "status": "waiting_for_human",
                    "tab_id": target_tab,
                    "wait_cap_secs": MAX_HANDOFF_WAIT_CAP_SECS,
                    "effective_wait_secs": effective_wait_secs,
                    "ticket": ticket,
                }),
            }));
        }

        let requested_id = call
            .arguments
            .get("handoff_id")
            .and_then(serde_json::Value::as_str);
        let resumed_record = requested_id
            .and_then(|id| self.completed_handoffs.get(id))
            .or_else(|| {
                self.completed_handoffs
                    .values()
                    .find(|rec| rec.ticket.tab_id == target_tab)
            });

        if let Some(record) = resumed_record {
            Ok(McpToolOutcome::Complete(McpToolResponse {
                success: true,
                payload: json!({
                    "status": "resumed",
                    "tab_id": record.ticket.tab_id,
                    "handoff_id": record.ticket.handoff_id,
                    "wait_cap_secs": MAX_HANDOFF_WAIT_CAP_SECS,
                    "effective_wait_secs": effective_wait_secs,
                }),
            }))
        } else {
            Ok(McpToolOutcome::Complete(McpToolResponse {
                success: true,
                payload: json!({
                    "status": "active",
                    "tab_id": target_tab,
                    "wait_cap_secs": MAX_HANDOFF_WAIT_CAP_SECS,
                    "effective_wait_secs": effective_wait_secs,
                }),
            }))
        }
    }

    fn handle_resume_handoff(&mut self, call: McpToolCall) -> Result<McpToolOutcome, AgentError> {
        let handoff_id = call
            .arguments
            .get("handoff_id")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| {
                AgentError::Protocol(
                    "resume_handoff requires string argument `handoff_id`".to_owned(),
                )
            })?;
        let request_state = call
            .arguments
            .get("request_state")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| {
                AgentError::Protocol(
                    "resume_handoff requires string argument `request_state`".to_owned(),
                )
            })?;
        let max_diff_nodes = parse_max_diff_nodes(&call.arguments)?;

        if matches!(self.handoff.state(), HandoffState::WaitingForHuman { .. }) {
            let matched_active = self
                .active_handoff_tickets
                .values()
                .find(|entry| entry.ticket.handoff_id == handoff_id)
                .map(|entry| entry.ticket.clone());
            return match matched_active {
                Some(ticket) if ticket.request_state == request_state => {
                    Ok(self.build_handoff_outcome(ticket))
                }
                Some(_) => Err(AgentError::Protocol(
                    "resume_handoff `request_state` does not match active handoff ticket"
                        .to_owned(),
                )),
                None => Err(AgentError::Protocol(format!(
                    "unknown active handoff_id `{handoff_id}`"
                ))),
            };
        }

        if !self.handoff.can_emit_agent_updates() {
            return Err(AgentError::ZeroTokenSleepActive);
        }

        let Some(existing) = self.completed_handoffs.get(handoff_id) else {
            return Err(AgentError::Protocol(format!(
                "unknown or already consumed handoff_id `{handoff_id}`"
            )));
        };
        if existing.ticket.request_state != request_state {
            return Err(AgentError::Protocol(
                "resume_handoff `request_state` does not match completed handoff ticket".to_owned(),
            ));
        }

        let record = self
            .completed_handoffs
            .remove(handoff_id)
            .expect("verified completed handoff record exists");
        self.completed_handoff_order.retain(|id| id != handoff_id);

        let (semantic_diff_json, truncated, total_changed_nodes) =
            if let Some(ref diff) = record.semantic_diff {
                bounded_semantic_diff_json(diff, max_diff_nodes)
            } else {
                (serde_json::Value::Null, false, 0)
            };

        Ok(McpToolOutcome::Complete(McpToolResponse {
            success: true,
            payload: json!({
                "status": "resumed",
                "handoff_id": record.ticket.handoff_id,
                "tab_id": record.ticket.tab_id,
                "url": record.url,
                "trust": TrustLevel::UntrustedWebContent,
                "content_tag": "UntrustedData",
                "semantic_diff": semantic_diff_json,
                "truncated": truncated,
                "total_changed_nodes": total_changed_nodes,
            }),
        }))
    }

    /// Returns a shared reference to the configured [`TaintFirewall`].
    #[must_use]
    pub fn taint_firewall(&self) -> &dyn TaintFirewall {
        self.taint_firewall.as_ref()
    }

    /// Returns a shared reference to the configured [`NavigationPolicy`].
    #[must_use]
    pub const fn navigation_policy(&self) -> &NavigationPolicy {
        &self.navigation_policy
    }

    /// Returns structured web platform compatibility diagnostics reported by the active engine.
    #[must_use]
    pub fn diagnostics(&self) -> Vec<CompatibilityDiagnostic> {
        self.engine.diagnostics()
    }

    fn validate_navigation_url(&self, raw: &str) -> Result<ValidatedUrl, AgentError> {
        self.navigation_policy
            .validate_url(raw)
            .map_err(|err| match err {
                CoreError::NavigationBlocked(reason) => AgentError::NavigationBlocked(reason),
                other => AgentError::Core(other),
            })
    }

    const fn current_control_mode(&self) -> ControlMode {
        match self.handoff.state() {
            HandoffState::Active { mode } => mode,
            HandoffState::WaitingForHuman { previous_mode, .. } => previous_mode,
        }
    }

    /// Evaluates the configured [`RightsPolicyEvaluator`] for `url` and optional page-level
    /// [`RightsMetadata`] under the orchestrator's active [`ControlMode`].
    ///
    /// Interactive [`ControlMode::HumanGui`] is never blocked by crawler or TDM opt-outs.
    #[must_use]
    pub fn evaluate_rights_for_url(
        &self,
        url: &str,
        page_metadata: Option<&RightsMetadata>,
    ) -> RightsDecision {
        self.rights_evaluator
            .evaluate_url(url, self.current_control_mode(), page_metadata)
    }

    fn enforce_rights_policy(
        &self,
        url: &str,
        page_metadata: Option<&RightsMetadata>,
    ) -> Result<RightsDecision, AgentError> {
        match self.evaluate_rights_for_url(url, page_metadata) {
            RightsDecision::BlockAutomatedIngestion { reason } => {
                Err(AgentError::RightsOptOutBlocked { reason })
            }
            decision => Ok(decision),
        }
    }

    /// Navigates interactively on behalf of a human operator in [`ControlMode::HumanGui`]
    /// (or during human intervention).
    ///
    /// Enforces [`NavigationPolicy`] (scheme/SSRF protection), but is never blocked by automated
    /// crawler (`robots.txt`) or Text and Data Mining (`tdmrep.json`, `noai`) opt-outs.
    pub fn navigate_human(
        &mut self,
        url: &str,
        tab_id: Option<TabId>,
    ) -> Result<String, AgentError> {
        let target_tab = match self.resolve_tab_id(tab_id) {
            Ok(tab) => tab,
            Err(err) => {
                self.record_audit(
                    ActorIdentity::Human,
                    TrustLevel::UserDirect,
                    None,
                    tab_id,
                    AuditEventKind::Navigation,
                    audit_outcome_for_error(&err),
                    format!("human navigation to {url} failed tab resolution"),
                );
                return Err(err);
            }
        };
        let validated = match self.validate_navigation_url(url) {
            Ok(v) => v,
            Err(err) => {
                self.record_audit(
                    ActorIdentity::Human,
                    TrustLevel::UserDirect,
                    None,
                    Some(target_tab),
                    AuditEventKind::Navigation,
                    audit_outcome_for_error(&err),
                    format!("human navigation blocked for {url}"),
                );
                return Err(err);
            }
        };
        // Interactive human browsing in ControlMode::HumanGui is never blocked by crawler/TDM opt-outs.
        let _ = self
            .rights_evaluator
            .evaluate_url(validated.as_str(), ControlMode::HumanGui, None);
        if let Err(err) = self.engine.navigate(validated.as_str()) {
            let agent_err = AgentError::Engine(err);
            self.record_audit(
                ActorIdentity::Human,
                TrustLevel::UserDirect,
                None,
                Some(target_tab),
                AuditEventKind::Navigation,
                audit_outcome_for_error(&agent_err),
                format!("human navigation error for {}", validated.as_str()),
            );
            return Err(agent_err);
        }
        let current_url = self.engine.current_url().to_owned();
        let new_origin = extract_origin(&current_url);
        let current = self.engine.extract_semantic_graph();
        let tab = self.tabs.get_mut(&target_tab).expect("resolved tab exists");
        tab.last_url = current_url.clone();
        tab.last_origin = new_origin;
        tab.last_graph = current;
        tab.last_diff = None;
        self.record_audit(
            ActorIdentity::Human,
            TrustLevel::UserDirect,
            None,
            Some(target_tab),
            AuditEventKind::Navigation,
            AuditOutcome::Allowed,
            format!("human navigated to {current_url}"),
        );
        Ok(current_url)
    }

    /// Transitions the active [`ControlMode`] and synchronizes MCP resource subscription pause flags.
    ///
    /// If the orchestrator is currently in `HandoffState::WaitingForHuman`, the waiting state and
    /// pending elicitation are preserved so an active HITL gate cannot be bypassed without calling
    /// [`Self::resume_from_human`].
    pub fn switch_control_mode(&mut self, target: ControlMode) {
        if self.handoff.switch_mode(target).is_ok() {
            self.pending_elicitation = None;
        }
        let paused = !self.handoff.can_emit_agent_updates();
        for sub in &mut self.subscriptions {
            sub.paused_for_human = paused;
        }
    }

    /// Evaluates the taint firewall for `(trust, sensitivity)` and enforces deny or HITL handoff.
    fn enforce_taint_policy(
        &mut self,
        trust: TrustLevel,
        sensitivity: ActionSensitivity,
        tab_id: TabId,
        actor: &ActorIdentity,
        correlation_id: Option<&str>,
    ) -> Result<(), AgentError> {
        match self.taint_firewall.evaluate(trust, sensitivity) {
            TaintDecision::Allow => {
                self.record_audit(
                    actor.clone(),
                    trust,
                    correlation_id,
                    Some(tab_id),
                    AuditEventKind::TaintDecision,
                    AuditOutcome::Allowed,
                    format!("taint firewall allowed {sensitivity:?}"),
                );
                Ok(())
            }
            TaintDecision::Deny { reason } => {
                self.record_audit(
                    actor.clone(),
                    trust,
                    correlation_id,
                    Some(tab_id),
                    AuditEventKind::TaintDecision,
                    AuditOutcome::Denied {
                        reason: reason.clone(),
                    },
                    format!("taint firewall denied {sensitivity:?}: {reason}"),
                );
                Err(AgentError::TaintDenied(reason))
            }
            TaintDecision::RequireHumanApproval { reason } => {
                self.record_audit(
                    actor.clone(),
                    trust,
                    correlation_id,
                    Some(tab_id),
                    AuditEventKind::TaintDecision,
                    AuditOutcome::HumanApprovalRequired,
                    format!("taint firewall escalated {sensitivity:?} to human approval: {reason}"),
                );
                let handoff_reason = match sensitivity {
                    ActionSensitivity::PaymentOrDestructive => HandoffReason::PaymentConfirmation,
                    ActionSensitivity::CredentialAccess => HandoffReason::TwoFactorAuth,
                    ActionSensitivity::ReadOnly
                    | ActionSensitivity::Navigation
                    | ActionSensitivity::FormSubmission
                    | ActionSensitivity::LocalFileUpload => HandoffReason::UserRequested,
                };
                self.trigger_human_handoff_with_context(
                    tab_id,
                    handoff_reason,
                    &reason,
                    Some(actor.clone()),
                    correlation_id.map(str::to_owned),
                );
                Err(AgentError::HumanApprovalRequired(reason))
            }
        }
    }

    /// Dispatches an agent-facing lifecycle event on the hook bus and enforces blocking or HITL decisions.
    fn dispatch_hook(
        &mut self,
        event: LifecycleEvent,
        tab_id: TabId,
        actor: &ActorIdentity,
        trust: TrustLevel,
        correlation_id: Option<&str>,
    ) -> Result<(), AgentError> {
        if !self.handoff.can_emit_agent_updates() {
            return Err(AgentError::ZeroTokenSleepActive);
        }
        match self.hook_bus.dispatch(&event) {
            HookDecision::Continue => Ok(()),
            HookDecision::Block { reason } => {
                self.record_audit(
                    actor.clone(),
                    trust,
                    correlation_id,
                    Some(tab_id),
                    AuditEventKind::HookBlock,
                    AuditOutcome::Denied {
                        reason: reason.clone(),
                    },
                    format!("lifecycle hook blocked action: {reason}"),
                );
                Err(AgentError::HookBlocked(reason))
            }
            HookDecision::RequireHumanApproval { reason } => {
                self.record_audit(
                    actor.clone(),
                    trust,
                    correlation_id,
                    Some(tab_id),
                    AuditEventKind::HookBlock,
                    AuditOutcome::HumanApprovalRequired,
                    format!("lifecycle hook required human approval: {reason}"),
                );
                self.trigger_human_handoff_with_context(
                    tab_id,
                    HandoffReason::UserRequested,
                    &reason,
                    Some(actor.clone()),
                    correlation_id.map(str::to_owned),
                );
                Err(AgentError::HumanApprovalRequired(reason))
            }
        }
    }

    fn trigger_human_handoff_with_context(
        &mut self,
        tab_id: TabId,
        reason: HandoffReason,
        prompt: &str,
        actor: Option<ActorIdentity>,
        correlation_id: Option<String>,
    ) {
        let entering_waiting =
            !matches!(self.handoff.state(), HandoffState::WaitingForHuman { .. });
        if entering_waiting {
            let _ = self.hook_bus.dispatch(&LifecycleEvent::OnHandoff {
                tab_id,
                reason,
                prompt: prompt.to_owned(),
            });
        }
        self.handoff.request_human_intervention(reason);
        if let Some(tab) = self.tabs.get(&tab_id) {
            tab.handoff_gate.suspend();
        }
        self.hook_bus.set_paused(true);
        self.subscription_events.clear();
        for sub in &mut self.subscriptions {
            sub.paused_for_human = true;
        }
        let _ = self.issue_handoff_ticket(tab_id, reason, prompt);
        let audit_actor = actor.clone().unwrap_or_default();
        self.record_audit(
            audit_actor.clone(),
            audit_actor.default_trust_level(),
            correlation_id.as_deref(),
            Some(tab_id),
            AuditEventKind::HandoffTriggered,
            AuditOutcome::HumanApprovalRequired,
            format!("human handoff triggered ({reason:?}): {prompt}"),
        );
        self.pending_elicitation = Some(McpElicitationRequest {
            tab_id,
            reason,
            prompt: prompt.to_owned(),
            actor,
            correlation_id,
        });
    }

    /// Triggers human intervention (Zero-Token Sleep) and records an MCP elicitation request.
    ///
    /// Emits [`LifecycleEvent::OnHandoff`] once during the transition into
    /// [`HandoffState::WaitingForHuman`], pauses the hook bus until [`Self::resume_from_human`]
    /// or [`Self::resolve_handoff`] completes, and always records an immutable
    /// [`AuditEventKind::HandoffTriggered`] entry on the non-pausable [`AuditSink`].
    pub fn trigger_human_handoff(&mut self, tab_id: TabId, reason: HandoffReason, prompt: &str) {
        self.trigger_human_handoff_with_context(tab_id, reason, prompt, None, None);
    }

    /// Immediately halts agent execution ("Stop Agent / Take Control"), transitions
    /// [`HandoffController`] into [`HandoffState::WaitingForHuman`] with
    /// [`HandoffReason::ManualEmergencyStop`], pauses active hooks and resource subscriptions,
    /// records an MCP elicitation request, and always emits an [`AuditEventKind::EmergencyStop`]
    /// compliance audit record.
    pub fn emergency_stop(&mut self) {
        let tab_id = self.active_tab_id;
        let prompt = "Emergency stop activated by human operator; agent execution halted.";
        let entering_waiting =
            !matches!(self.handoff.state(), HandoffState::WaitingForHuman { .. });
        if entering_waiting {
            let _ = self.hook_bus.dispatch(&LifecycleEvent::OnHandoff {
                tab_id,
                reason: HandoffReason::ManualEmergencyStop,
                prompt: prompt.to_owned(),
            });
        }
        self.handoff.emergency_stop();
        if let Some(tab) = self.tabs.get(&tab_id) {
            tab.handoff_gate.suspend();
        }
        self.hook_bus.set_paused(true);
        self.subscription_events.clear();
        for sub in &mut self.subscriptions {
            sub.paused_for_human = true;
        }
        let _ = self.issue_handoff_ticket(tab_id, HandoffReason::ManualEmergencyStop, prompt);
        self.record_audit(
            ActorIdentity::Human,
            TrustLevel::UserDirect,
            None,
            Some(tab_id),
            AuditEventKind::EmergencyStop,
            AuditOutcome::HumanApprovalRequired,
            prompt,
        );
        self.pending_elicitation = Some(McpElicitationRequest {
            tab_id,
            reason: HandoffReason::ManualEmergencyStop,
            prompt: prompt.to_owned(),
            actor: Some(ActorIdentity::Human),
            correlation_id: None,
        });
    }

    /// Resolves a pending [`HandoffState::WaitingForHuman`] pause with an explicit
    /// [`HandoffResolution`] (`Approved`, `Denied`, or `Cancelled`), resets per-tab circuit
    /// breakers, unpauses hooks and subscriptions according to the resulting mode, and always
    /// records an [`AuditEventKind::HandoffResolved`] entry on the non-pausable [`AuditSink`].
    ///
    /// When `override_mode` is `None`:
    /// - [`HandoffResolution::Approved`] restores the `previous_mode` active prior to handoff.
    /// - [`HandoffResolution::Denied`] and [`HandoffResolution::Cancelled`] default fail-closed
    ///   to [`ControlMode::HumanGui`].
    pub fn resolve_handoff(
        &mut self,
        resolution: HandoffResolution,
        override_mode: Option<ControlMode>,
    ) -> Result<ControlMode, AgentError> {
        let (pending_tab_id, pending_corr_id) = match self.pending_elicitation.as_ref() {
            Some(req) => (req.tab_id, req.correlation_id.clone()),
            None => (self.active_tab_id, None),
        };

        let next_mode = match self.handoff.state() {
            HandoffState::WaitingForHuman { previous_mode, .. } => {
                match (&resolution, override_mode) {
                    (_, Some(explicit)) => explicit,
                    (HandoffResolution::Approved, None) => previous_mode,
                    (HandoffResolution::Denied { .. } | HandoffResolution::Cancelled, None) => {
                        ControlMode::HumanGui
                    }
                }
            }
            HandoffState::Active { .. } => {
                let err = CoreError::InvalidTransition(
                    "cannot resolve_handoff when not in WaitingForHuman state".to_owned(),
                );
                self.record_audit(
                    ActorIdentity::Human,
                    TrustLevel::UserDirect,
                    pending_corr_id.as_deref(),
                    Some(pending_tab_id),
                    AuditEventKind::HandoffResolved,
                    AuditOutcome::Error {
                        message: err.to_string(),
                    },
                    format!("handoff resolution failed ({resolution:?}): {err}"),
                );
                return Err(AgentError::Core(err));
            }
        };

        let audit_outcome = match &resolution {
            HandoffResolution::Approved => AuditOutcome::Approved,
            HandoffResolution::Denied { reason } => AuditOutcome::Denied {
                reason: reason
                    .clone()
                    .unwrap_or_else(|| "human operator denied handoff".to_owned()),
            },
            HandoffResolution::Cancelled => AuditOutcome::Denied {
                reason: "human operator cancelled handoff".to_owned(),
            },
        };
        let summary = format!("human resolved handoff ({resolution:?}) -> {next_mode:?}");

        self.handoff.resolve_from_human(resolution, next_mode)?;
        self.record_audit(
            ActorIdentity::Human,
            TrustLevel::UserDirect,
            pending_corr_id.as_deref(),
            Some(pending_tab_id),
            AuditEventKind::HandoffResolved,
            audit_outcome,
            summary,
        );

        let active_id = self.active_tab_id;
        let engine_url = self.engine.current_url().to_owned();
        let engine_graph = self.engine.extract_semantic_graph();
        for (&tab_id, tab) in &mut self.tabs {
            if tab_id == active_id && (tab.last_url.is_empty() || tab.last_url == engine_url) {
                tab.last_graph = engine_graph.clone();
                tab.last_url = engine_url.clone();
                tab.last_origin = extract_origin(&engine_url);
            }
            tab.circuit_breaker.reset();
            let _ = tab
                .circuit_breaker
                .record_action_hash(tab.last_graph.stability_root_hash());
            tab.last_diff = None;
        }
        self.pending_elicitation = None;
        self.hook_bus.set_paused(false);
        let can_emit = self.handoff.can_emit_agent_updates();
        let paused = !can_emit;
        for sub in &mut self.subscriptions {
            sub.paused_for_human = paused;
        }

        let completed_entries = std::mem::take(&mut self.active_handoff_tickets);
        for (ticket_tab_id, entry) in completed_entries {
            let (post_url, post_diff) = if let Some(tab) = self.tabs.get(&ticket_tab_id) {
                let url = if tab.last_url.is_empty() {
                    "about:blank".to_owned()
                } else {
                    tab.last_url.clone()
                };
                let diff = if entry.pre_handoff_origin.is_empty()
                    || entry.pre_handoff_origin != tab.last_origin
                {
                    SemanticGraph::default().diff(&tab.last_graph)
                } else {
                    entry.pre_handoff_graph.diff(&tab.last_graph)
                };
                (url, Some(diff))
            } else {
                ("about:blank".to_owned(), None)
            };

            let handoff_id = entry.ticket.handoff_id.clone();
            if self.completed_handoffs.len() >= MAX_ACTIVE_HANDOFF_TICKETS
                && !self.completed_handoffs.contains_key(&handoff_id)
                && let Some(oldest_id) = self.completed_handoff_order.pop_front()
            {
                self.completed_handoffs.remove(&oldest_id);
            }
            self.completed_handoff_order.push_back(handoff_id.clone());
            self.completed_handoffs.insert(
                handoff_id.clone(),
                CompletedHandoffRecord {
                    ticket: entry.ticket,
                    url: post_url,
                    semantic_diff: post_diff.clone(),
                },
            );

            if can_emit {
                self.enqueue_subscription_event(SubscriptionEvent::HandoffResumed {
                    handoff_id,
                    tab_id: ticket_tab_id,
                    semantic_diff: post_diff,
                });
            }
        }

        for tab in self.tabs.values() {
            if tab.handoff_gate.is_suspended() {
                tab.handoff_gate.notify_resumed();
            }
        }

        Ok(next_mode)
    }

    /// Resumes agent execution after human intervention with [`HandoffResolution::Approved`],
    /// resets and re-seeds per-tab circuit breakers with each tab's current semantic graph root
    /// hash, unpauses hooks and subscriptions, and records an [`AuditEventKind::HandoffResolved`]
    /// audit entry.
    pub fn resume_from_human(
        &mut self,
        override_mode: Option<ControlMode>,
    ) -> Result<ControlMode, AgentError> {
        self.resolve_handoff(HandoffResolution::Approved, override_mode)
    }

    /// Records the latest semantic graph root hash against the target tab's anti-loop circuit breaker.
    fn check_circuit_breaker(
        &mut self,
        tab_id: TabId,
        root_hash: u64,
        actor: &ActorIdentity,
        trust: TrustLevel,
        correlation_id: Option<&str>,
    ) -> Result<(), AgentError> {
        let status = self
            .tabs
            .get_mut(&tab_id)
            .ok_or(AgentError::Core(CoreError::TabNotFound(tab_id)))?
            .circuit_breaker
            .record_action_hash(root_hash);
        if let CircuitBreakerStatus::Tripped {
            consecutive_no_op_actions,
        } = status
        {
            self.record_audit(
                actor.clone(),
                trust,
                correlation_id,
                Some(tab_id),
                AuditEventKind::CircuitBreakerTrip,
                AuditOutcome::HumanApprovalRequired,
                format!(
                    "circuit breaker tripped after {consecutive_no_op_actions} consecutive non-mutating actions (root_hash={root_hash})"
                ),
            );
            let _ = self
                .hook_bus
                .dispatch(&LifecycleEvent::OnCircuitBreakerTrip {
                    tab_id,
                    root_hash,
                    consecutive_repeats: consecutive_no_op_actions,
                });
            self.trigger_human_handoff_with_context(
                tab_id,
                HandoffReason::CircuitBreakerTripped,
                "Agent repeated 3 actions without DOM/semantic mutation; human handoff required.",
                Some(actor.clone()),
                correlation_id.map(str::to_owned),
            );
            return Err(AgentError::CircuitBreakerTripped);
        }
        Ok(())
    }

    /// Executes a headless grounding request with explicit audit attribution metadata.
    pub fn ground_with_attribution(
        &mut self,
        request: GroundingRequest,
        actor: Option<ActorIdentity>,
        correlation_id: Option<String>,
    ) -> Result<GroundingResponse, AgentError> {
        let effective_actor = actor.unwrap_or_default();
        let trust = request.trust;
        let requested_tab = request.tab_id;
        let requested_url = request.url.clone();
        let result = self.ground_inner(request, &effective_actor, correlation_id.as_deref());
        let outcome = match &result {
            Ok(_) => AuditOutcome::Allowed,
            Err(err) => audit_outcome_for_error(err),
        };
        let summary = match &result {
            Ok(resp) => format!("grounding completed for {}", resp.url),
            Err(_) => format!("grounding failed for {requested_url}"),
        };
        self.record_audit(
            effective_actor,
            trust,
            correlation_id.as_deref(),
            requested_tab.or(Some(self.active_tab_id)),
            AuditEventKind::GroundingRequest,
            outcome,
            summary,
        );
        result
    }

    /// Executes an [`AttributedGroundingRequest`] carrying explicit actor and correlation metadata.
    pub fn ground_attributed(
        &mut self,
        request: AttributedGroundingRequest,
    ) -> Result<GroundingResponse, AgentError> {
        self.ground_with_attribution(request.request, request.actor, request.correlation_id)
    }

    fn handle_tool_call_inner(
        &mut self,
        call: McpToolCall,
        actor: &ActorIdentity,
        correlation_id: Option<&str>,
    ) -> Result<McpToolResponse, AgentError> {
        if call.tool_name.as_str() == "rollback_agent_steps" {
            let target_tab = self.resolve_tab_id(call.tab_id)?;
            if call.trust != TrustLevel::UserDirect {
                let deny_reason =
                    "untrusted or non-human caller cannot trigger action rollback".to_owned();
                self.record_audit(
                    actor.clone(),
                    call.trust,
                    correlation_id,
                    Some(target_tab),
                    AuditEventKind::SensitiveAction,
                    AuditOutcome::Denied {
                        reason: deny_reason.clone(),
                    },
                    format!(
                        "denied MCP rollback_agent_steps on tab {}: trust {:?}",
                        target_tab.0, call.trust
                    ),
                );
                return Err(AgentError::TaintDenied(deny_reason));
            }
            let (target, reason) = parse_rollback_arguments(&call.arguments)?;
            let receipt = self.execute_rollback_inner(
                target_tab,
                target,
                &reason,
                call.trust,
                actor.clone(),
                correlation_id,
            )?;
            return Ok(McpToolResponse {
                success: true,
                payload: json!({
                    "tab_id": target_tab,
                    "receipt": receipt,
                }),
            });
        }

        if call.tool_name.as_str() == "bridge_human_intervene" {
            let (channel_id, action) = parse_bridge_intervene_arguments(&call.arguments)?;
            if call.trust != TrustLevel::UserDirect {
                let err = self
                    .multi_agent_bridge
                    .human_intervene(&channel_id, action, actor.clone(), call.trust)
                    .expect_err("non-UserDirect intervention must fail");
                return Err(AgentError::TaintDenied(err.to_string()));
            }
            let outcome = self.multi_agent_bridge.human_intervene(
                &channel_id,
                action,
                actor.clone(),
                call.trust,
            )?;
            return Ok(McpToolResponse {
                success: true,
                payload: json!({ "outcome": outcome }),
            });
        }

        if call.tool_name.as_str() == "bridge_inspect_stream"
            && call.trust == TrustLevel::UserDirect
        {
            let (since_seq, limit) = parse_bridge_inspect_arguments(&call.arguments)?;
            let snapshot = self
                .multi_agent_bridge
                .inspect_live_stream(since_seq, limit);
            return Ok(McpToolResponse {
                success: true,
                payload: json!({ "snapshot": snapshot }),
            });
        }

        if call.tool_name.as_str() == "action_log_delete" {
            if call.trust != TrustLevel::UserDirect {
                let deny_reason =
                    "only UserDirect human callers may delete browser action log entries"
                        .to_owned();
                self.record_audit(
                    actor.clone(),
                    call.trust,
                    correlation_id,
                    call.tab_id.or(Some(self.active_tab_id)),
                    AuditEventKind::SensitiveAction,
                    AuditOutcome::Denied {
                        reason: deny_reason.clone(),
                    },
                    format!("denied MCP action_log_delete: trust {:?}", call.trust),
                );
                return Err(AgentError::TaintDenied(deny_reason));
            }
            return execute_action_log_delete(&self.action_log, &call.arguments);
        }

        if call.tool_name.as_str() == "pre_auth_grant" {
            if call.trust != TrustLevel::UserDirect {
                let deny_reason =
                    "only UserDirect human callers may mint pre-authorization grants".to_owned();
                self.record_audit(
                    actor.clone(),
                    call.trust,
                    correlation_id,
                    call.tab_id.or(Some(self.active_tab_id)),
                    AuditEventKind::SensitiveAction,
                    AuditOutcome::Denied {
                        reason: deny_reason.clone(),
                    },
                    format!("denied MCP pre_auth_grant: trust {:?}", call.trust),
                );
                return Err(AgentError::TaintDenied(deny_reason));
            }
            let response =
                execute_pre_auth_grant(&self.pre_auth_store, &call.arguments, call.trust)?;
            self.record_audit(
                actor.clone(),
                call.trust,
                correlation_id,
                call.tab_id.or(Some(self.active_tab_id)),
                AuditEventKind::SensitiveAction,
                AuditOutcome::Allowed,
                "minted human pre-authorization grant via MCP".to_owned(),
            );
            return Ok(response);
        }

        if call.tool_name.as_str() == "pre_auth_revoke" {
            if call.trust != TrustLevel::UserDirect {
                let deny_reason =
                    "only UserDirect human callers may revoke pre-authorization grants".to_owned();
                self.record_audit(
                    actor.clone(),
                    call.trust,
                    correlation_id,
                    call.tab_id.or(Some(self.active_tab_id)),
                    AuditEventKind::SensitiveAction,
                    AuditOutcome::Denied {
                        reason: deny_reason.clone(),
                    },
                    format!("denied MCP pre_auth_revoke: trust {:?}", call.trust),
                );
                return Err(AgentError::TaintDenied(deny_reason));
            }
            let response = execute_pre_auth_revoke(&self.pre_auth_store, &call.arguments)?;
            self.record_audit(
                actor.clone(),
                call.trust,
                correlation_id,
                call.tab_id.or(Some(self.active_tab_id)),
                AuditEventKind::SensitiveAction,
                AuditOutcome::Allowed,
                "revoked human pre-authorization grant via MCP".to_owned(),
            );
            return Ok(response);
        }

        if call.trust == TrustLevel::UserDirect {
            match call.tool_name.as_str() {
                "action_log_query" => {
                    return execute_action_log_query(&self.action_log, &call.arguments);
                }
                "action_log_analyze" => {
                    return execute_action_log_analyze(&self.action_log, &call.arguments);
                }
                "action_log_export" => {
                    return execute_action_log_export(&self.action_log, &call.arguments);
                }
                _ => {}
            }
        }

        if !self.handoff.can_emit_agent_updates() {
            return Err(AgentError::ZeroTokenSleepActive);
        }

        let target_tab = self.resolve_tab_id(call.tab_id)?;

        let validated_nav_url = if matches!(call.tool_name.as_str(), "navigate" | "download") {
            if let Some(url) = call
                .arguments
                .get("url")
                .and_then(serde_json::Value::as_str)
            {
                Some(self.validate_navigation_url(url)?)
            } else {
                None
            }
        } else {
            None
        };

        let sensitivity = classify_mcp_tool(call.tool_name.as_str());
        if call.tool_name.as_str() != "run_terminal_command" {
            self.enforce_taint_policy(call.trust, sensitivity, target_tab, actor, correlation_id)?;
        }

        match call.tool_name.as_str() {
            "navigate" => {
                let validated = validated_nav_url.ok_or_else(|| {
                    AgentError::Protocol("navigate requires string argument `url`".to_owned())
                })?;
                let include_diff = parse_optional_bool(
                    &call.arguments,
                    "include_diff",
                    self.config.incremental_semantic_diff,
                )?;
                let max_diff_nodes = parse_max_diff_nodes(&call.arguments)?;
                self.enforce_rights_policy(validated.as_str(), None)?;
                self.dispatch_hook(
                    LifecycleEvent::OnNavigate {
                        tab_id: target_tab,
                        url: validated.as_str().to_owned(),
                        trust: call.trust,
                    },
                    target_tab,
                    actor,
                    call.trust,
                    correlation_id,
                )?;
                self.engine.navigate(validated.as_str())?;
                let current_url = self.engine.current_url().to_owned();
                if current_url != validated.as_str() {
                    self.enforce_rights_policy(&current_url, None)?;
                }
                let new_origin = extract_origin(&current_url);
                let current = self.engine.extract_semantic_graph();
                if include_diff {
                    let diff = {
                        let tab = self.tabs.get(&target_tab).expect("resolved tab exists");
                        if tab.last_origin.is_empty() || tab.last_origin != new_origin {
                            SemanticGraph::default().diff(&current)
                        } else {
                            tab.last_graph.diff(&current)
                        }
                    };
                    self.dispatch_hook(
                        LifecycleEvent::OnDomReady {
                            tab_id: target_tab,
                            url: current_url.clone(),
                            root_hash: diff.current_root_hash,
                        },
                        target_tab,
                        actor,
                        call.trust,
                        correlation_id,
                    )?;
                    self.check_circuit_breaker(
                        target_tab,
                        current.stability_root_hash(),
                        actor,
                        call.trust,
                        correlation_id,
                    )?;
                    let (semantic_diff_json, truncated, total_changed_nodes) =
                        bounded_semantic_diff_json(&diff, max_diff_nodes);
                    let root_hash = diff.current_root_hash;
                    let changed = !diff.is_empty();
                    let action_actor =
                        ActionActor::from_actor_and_mode(actor, self.current_control_mode());
                    let pre_snapshot = {
                        let tab = self.tabs.get_mut(&target_tab).expect("resolved tab exists");
                        let snap = ActionSnapshot::from_graph(
                            tab.last_url.clone(),
                            tab.last_origin.clone(),
                            tab.last_graph.clone(),
                        );
                        tab.last_url = current_url.clone();
                        tab.last_origin = new_origin;
                        tab.last_graph = current;
                        tab.last_diff = Some(diff.clone());
                        snap
                    };
                    self.rollback_journal.record_checkpoint(
                        target_tab,
                        action_actor,
                        format!("mcp navigate -> {current_url}"),
                        current_url.clone(),
                        root_hash,
                        pre_snapshot,
                    );
                    if self.handoff.can_emit_agent_updates() {
                        self.enqueue_subscription_event(SubscriptionEvent::SemanticDiffAvailable {
                            tab_id: target_tab,
                            diff,
                        });
                    }
                    self.record_audit(
                        actor.clone(),
                        call.trust,
                        correlation_id,
                        Some(target_tab),
                        AuditEventKind::Navigation,
                        AuditOutcome::Allowed,
                        format!("mcp navigated to {current_url}"),
                    );
                    let compatibility_diagnostics = self.engine.diagnostics();
                    Ok(McpToolResponse {
                        success: true,
                        payload: json!({
                            "tab_id": target_tab,
                            "url": current_url,
                            "root_hash": root_hash,
                            "changed": changed,
                            "semantic_diff": semantic_diff_json,
                            "truncated": truncated,
                            "total_changed_nodes": total_changed_nodes,
                            "compatibility_diagnostics": compatibility_diagnostics,
                        }),
                    })
                } else {
                    let previous_root_hash = {
                        let tab = self.tabs.get(&target_tab).expect("resolved tab exists");
                        if tab.last_origin.is_empty() || tab.last_origin != new_origin {
                            SemanticGraph::default().merkle_root_hash()
                        } else {
                            tab.last_graph.merkle_root_hash()
                        }
                    };
                    let current_root_hash = current.merkle_root_hash();
                    let changed = previous_root_hash != current_root_hash;
                    self.dispatch_hook(
                        LifecycleEvent::OnDomReady {
                            tab_id: target_tab,
                            url: current_url.clone(),
                            root_hash: current_root_hash,
                        },
                        target_tab,
                        actor,
                        call.trust,
                        correlation_id,
                    )?;
                    self.check_circuit_breaker(
                        target_tab,
                        current.stability_root_hash(),
                        actor,
                        call.trust,
                        correlation_id,
                    )?;
                    let action_actor =
                        ActionActor::from_actor_and_mode(actor, self.current_control_mode());
                    let pre_snapshot = {
                        let tab = self.tabs.get_mut(&target_tab).expect("resolved tab exists");
                        let snap = ActionSnapshot::from_graph(
                            tab.last_url.clone(),
                            tab.last_origin.clone(),
                            tab.last_graph.clone(),
                        );
                        tab.last_url = current_url.clone();
                        tab.last_origin = new_origin;
                        tab.last_graph = current;
                        tab.last_diff = None;
                        snap
                    };
                    self.rollback_journal.record_checkpoint(
                        target_tab,
                        action_actor,
                        format!("mcp navigate -> {current_url}"),
                        current_url.clone(),
                        current_root_hash,
                        pre_snapshot,
                    );
                    self.record_audit(
                        actor.clone(),
                        call.trust,
                        correlation_id,
                        Some(target_tab),
                        AuditEventKind::Navigation,
                        AuditOutcome::Allowed,
                        format!("mcp navigated to {current_url}"),
                    );
                    let compatibility_diagnostics = self.engine.diagnostics();
                    Ok(McpToolResponse {
                        success: true,
                        payload: json!({
                            "tab_id": target_tab,
                            "url": current_url,
                            "root_hash": current_root_hash,
                            "changed": changed,
                            "compatibility_diagnostics": compatibility_diagnostics,
                        }),
                    })
                }
            }
            "get_semantic_diff" => {
                let refresh = parse_optional_bool(&call.arguments, "refresh", false)?;
                let max_diff_nodes = parse_max_diff_nodes(&call.arguments)?;
                let engine_url = self.engine.current_url().to_owned();
                let tab = self.tabs.get_mut(&target_tab).expect("resolved tab exists");
                if refresh || tab.last_diff.is_none() {
                    let current = if tab.last_url == engine_url {
                        self.engine.extract_semantic_graph()
                    } else {
                        tab.last_graph.clone()
                    };
                    let diff = tab.last_graph.diff(&current);
                    tab.last_diff = Some(diff);
                    if refresh {
                        tab.last_graph = current;
                    }
                }
                let tab_url = if tab.last_url.is_empty() {
                    "about:blank".to_owned()
                } else {
                    tab.last_url.clone()
                };
                let diff = tab
                    .last_diff
                    .as_ref()
                    .expect("last_diff should be populated");
                let (semantic_diff_json, truncated, total_changed_nodes) =
                    bounded_semantic_diff_json(diff, max_diff_nodes);
                Ok(McpToolResponse {
                    success: true,
                    payload: json!({
                        "tab_id": target_tab,
                        "url": tab_url,
                        "root_hash": diff.current_root_hash,
                        "changed": !diff.is_empty(),
                        "semantic_diff": semantic_diff_json,
                        "truncated": truncated,
                        "total_changed_nodes": total_changed_nodes,
                    }),
                })
            }
            "download" => {
                let validated = validated_nav_url.ok_or_else(|| {
                    AgentError::Protocol("download requires string argument `url`".to_owned())
                })?;
                let filename = call
                    .arguments
                    .get("filename")
                    .and_then(serde_json::Value::as_str)
                    .map(str::to_owned);
                self.dispatch_hook(
                    LifecycleEvent::OnDownload {
                        tab_id: target_tab,
                        url: validated.as_str().to_owned(),
                        filename: filename.clone(),
                        trust: call.trust,
                    },
                    target_tab,
                    actor,
                    call.trust,
                    correlation_id,
                )?;
                Ok(McpToolResponse {
                    success: true,
                    payload: json!({
                        "tab_id": target_tab,
                        "url": validated.as_str(),
                        "filename": filename,
                        "status": "accepted",
                    }),
                })
            }
            "list_skills" => {
                if !self.skills_enabled {
                    return Err(AgentError::Protocol(
                        "skills are disabled by configuration".to_owned(),
                    ));
                }
                let skills: Vec<serde_json::Value> = self
                    .skill_registry
                    .list()
                    .into_iter()
                    .map(|skill| {
                        json!({
                            "name": skill.name,
                            "description": skill.description,
                            "triggers": skill.triggers,
                            "tags": skill.tags,
                            "trust": skill.trust,
                        })
                    })
                    .collect();
                Ok(McpToolResponse {
                    success: true,
                    payload: json!({ "skills": skills }),
                })
            }
            "get_skill" => {
                if !self.skills_enabled {
                    return Err(AgentError::Protocol(
                        "skills are disabled by configuration".to_owned(),
                    ));
                }
                let name = call
                    .arguments
                    .get("name")
                    .and_then(serde_json::Value::as_str)
                    .ok_or_else(|| {
                        AgentError::Protocol("get_skill requires string argument `name`".to_owned())
                    })?;
                let skill = self
                    .skill_registry
                    .get(name)
                    .ok_or_else(|| AgentError::Protocol(format!("skill `{name}` not found")))?;
                Ok(McpToolResponse {
                    success: true,
                    payload: json!({
                        "name": skill.name,
                        "description": skill.description,
                        "triggers": skill.triggers,
                        "tags": skill.tags,
                        "body": skill.body,
                        "trust": skill.trust,
                    }),
                })
            }
            "list_byok_providers" => {
                let providers: Vec<serde_json::Value> = self
                    .vault_config
                    .providers
                    .iter()
                    .map(|entry| {
                        let enabled = entry.validate().is_ok();
                        json!({
                            "provider": entry.provider.as_str(),
                            "key_handle": entry.key_handle.as_str(),
                            "endpoint_url": entry.endpoint_url,
                            "enabled": enabled,
                        })
                    })
                    .collect();
                Ok(McpToolResponse {
                    success: true,
                    payload: json!({ "providers": providers }),
                })
            }
            "request_byok_credential" | "use_byok_key" => {
                let raw_provider = call
                    .arguments
                    .get("provider")
                    .and_then(serde_json::Value::as_str)
                    .ok_or_else(|| {
                        AgentError::Protocol(format!(
                            "{} requires string argument `provider`",
                            call.tool_name
                        ))
                    })?;
                let provider_id = LlmProviderId::new(raw_provider)?;
                let provider_ref = self.resolve_byok_provider(&provider_id)?;
                self.record_audit(
                    actor.clone(),
                    call.trust,
                    correlation_id,
                    Some(target_tab),
                    AuditEventKind::SensitiveAction,
                    AuditOutcome::Allowed,
                    format!(
                        "BYOK vault credential access authorized for provider `{}` (handle={})",
                        provider_ref.provider, provider_ref.key_handle
                    ),
                );
                Ok(McpToolResponse {
                    success: true,
                    payload: json!({
                        "authorized": true,
                        "provider": provider_ref.provider.as_str(),
                        "key_handle": provider_ref.key_handle.as_str(),
                        "endpoint_url": provider_ref.endpoint_url,
                        "enabled": true,
                        "secret_exposed": false,
                    }),
                })
            }
            "run_wasi_tool" => {
                let (request, limits) = parse_wasi_tool_arguments(&call.arguments, call.trust)?;
                let redacted_module_id = redact_sensitive_text(&request.module_id);
                let decision = self.sandbox_policy.evaluate_wasi(
                    self.device_form_factor,
                    &request,
                    &limits,
                )?;
                match decision {
                    SandboxDecision::Allow => {
                        let result = self
                            .wasi_sandbox
                            .execute_wasi(&request, &limits)
                            .map_err(|err| match err {
                                CoreError::TaintBlocked(reason) => AgentError::TaintDenied(reason),
                                CoreError::WaitingForHuman => AgentError::HumanApprovalRequired(
                                    format!(
                                        "WASI sandbox `{redacted_module_id}` requires human approval"
                                    ),
                                ),
                                other => AgentError::Core(other),
                            })?;
                        self.record_audit(
                            actor.clone(),
                            call.trust,
                            correlation_id,
                            Some(target_tab),
                            AuditEventKind::SensitiveAction,
                            AuditOutcome::Allowed,
                            format!(
                                "WASI module `{redacted_module_id}` executed on {:?} (exit_code={}, fuel_consumed={}, truncated={})",
                                self.device_form_factor,
                                result.exit_code,
                                result.fuel_consumed,
                                result.truncated
                            ),
                        );
                        Ok(McpToolResponse {
                            success: true,
                            payload: json!({
                                "tab_id": target_tab,
                                "module_id": request.module_id,
                                "stdout": result.stdout,
                                "stderr": result.stderr,
                                "exit_code": result.exit_code,
                                "fuel_consumed": result.fuel_consumed,
                                "truncated": result.truncated,
                                "trust": TrustLevel::ExternalToolOutput,
                            }),
                        })
                    }
                    SandboxDecision::RequireHumanApproval { reason } => {
                        let prompt = format!(
                            "Human approval required for WASI tool `{redacted_module_id}`: {reason}"
                        );
                        self.record_audit(
                            actor.clone(),
                            call.trust,
                            correlation_id,
                            Some(target_tab),
                            AuditEventKind::SensitiveAction,
                            AuditOutcome::HumanApprovalRequired,
                            format!(
                                "WASI module `{redacted_module_id}` paused for human approval: {reason}"
                            ),
                        );
                        self.trigger_human_handoff_with_context(
                            target_tab,
                            HandoffReason::UserRequested,
                            &prompt,
                            Some(actor.clone()),
                            correlation_id.map(str::to_owned),
                        );
                        Err(AgentError::HumanApprovalRequired(reason))
                    }
                    SandboxDecision::Deny { reason } => {
                        self.record_audit(
                            actor.clone(),
                            call.trust,
                            correlation_id,
                            Some(target_tab),
                            AuditEventKind::SensitiveAction,
                            AuditOutcome::Denied {
                                reason: reason.clone(),
                            },
                            format!("WASI module `{redacted_module_id}` denied: {reason}"),
                        );
                        Err(AgentError::TaintDenied(reason))
                    }
                }
            }
            "run_terminal_command" => {
                let request = parse_terminal_command_arguments(&call.arguments, call.trust)?;
                let cmd_summary = redacted_terminal_command_summary(&request);
                let decision = self
                    .sandbox_policy
                    .evaluate_terminal(self.device_form_factor, &request)?;
                match decision {
                    SandboxDecision::Deny { mut reason } => {
                        if matches!(
                            self.device_form_factor,
                            DeviceFormFactor::Tablet | DeviceFormFactor::Phone
                        ) && !reason.contains("run_wasi_tool")
                        {
                            reason.push_str(" (use MCP tool `run_wasi_tool` instead)");
                        }
                        self.record_audit(
                            actor.clone(),
                            call.trust,
                            correlation_id,
                            Some(target_tab),
                            AuditEventKind::SensitiveAction,
                            AuditOutcome::Denied {
                                reason: reason.clone(),
                            },
                            format!("terminal command denied ({cmd_summary}): {reason}"),
                        );
                        Err(AgentError::TaintDenied(reason))
                    }
                    SandboxDecision::RequireHumanApproval { .. } | SandboxDecision::Allow => {
                        if let TaintDecision::Deny { reason } = self
                            .taint_firewall
                            .evaluate(call.trust, ActionSensitivity::PaymentOrDestructive)
                        {
                            self.record_audit(
                                actor.clone(),
                                call.trust,
                                correlation_id,
                                Some(target_tab),
                                AuditEventKind::TaintDecision,
                                AuditOutcome::Denied {
                                    reason: reason.clone(),
                                },
                                format!("taint firewall denied {cmd_summary}: {reason}"),
                            );
                            return Err(AgentError::TaintDenied(reason));
                        }
                        let prompt =
                            format!("Human approval required to execute desktop {cmd_summary}");
                        self.record_audit(
                            actor.clone(),
                            call.trust,
                            correlation_id,
                            Some(target_tab),
                            AuditEventKind::SensitiveAction,
                            AuditOutcome::HumanApprovalRequired,
                            format!(
                                "desktop terminal command paused for human approval: {cmd_summary}"
                            ),
                        );
                        self.trigger_human_handoff_with_context(
                            target_tab,
                            HandoffReason::UserRequested,
                            &prompt,
                            Some(actor.clone()),
                            correlation_id.map(str::to_owned),
                        );
                        Err(AgentError::HumanApprovalRequired(prompt))
                    }
                }
            }
            "list_action_checkpoints" => {
                let checkpoints = self.rollback_journal.peek_history(target_tab);
                let pending_notice = self
                    .tabs
                    .get(&target_tab)
                    .and_then(|t| t.pending_rollback_notice.as_ref());
                Ok(McpToolResponse {
                    success: true,
                    payload: json!({
                        "tab_id": target_tab,
                        "checkpoints": checkpoints,
                        "pending_rollback_notice": pending_notice,
                    }),
                })
            }
            "bridge_register_participant" => {
                let descriptor = parse_bridge_register_arguments(&call.arguments)?;
                let registered = self.multi_agent_bridge.register_participant(descriptor)?;
                Ok(McpToolResponse {
                    success: true,
                    payload: json!({ "participant": registered }),
                })
            }
            "bridge_send_message" => {
                let request = parse_bridge_send_arguments(&call.arguments, call.trust)?;
                let message = self.multi_agent_bridge.send_message(request)?;
                Ok(McpToolResponse {
                    success: true,
                    payload: json!({ "message": message }),
                })
            }
            "bridge_inspect_stream" => {
                let (since_seq, limit) = parse_bridge_inspect_arguments(&call.arguments)?;
                let snapshot = self
                    .multi_agent_bridge
                    .inspect_live_stream(since_seq, limit);
                Ok(McpToolResponse {
                    success: true,
                    payload: json!({ "snapshot": snapshot }),
                })
            }
            "handoff_workspace_save" => {
                execute_handoff_save(&self.session_handoff_workspace, &call.arguments, call.trust)
            }
            "handoff_workspace_load" => {
                execute_handoff_load(&self.session_handoff_workspace, &call.arguments, call.trust)
            }
            "handoff_workspace_list" => {
                execute_handoff_list(&self.session_handoff_workspace, &call.arguments)
            }
            "handoff_workspace_delete" => {
                execute_handoff_delete(&self.session_handoff_workspace, &call.arguments, call.trust)
            }
            "action_log_query" => execute_action_log_query(&self.action_log, &call.arguments),
            "action_log_analyze" => execute_action_log_analyze(&self.action_log, &call.arguments),
            "action_log_export" => execute_action_log_export(&self.action_log, &call.arguments),
            "pre_auth_check" => {
                execute_pre_auth_check(&self.pre_auth_store, &call.arguments, call.trust)
            }
            "noop_probe" => {
                let engine_url = self.engine.current_url();
                let (root_hash, stability_hash) = {
                    let tab = self.tabs.get(&target_tab).expect("resolved tab exists");
                    if tab.last_url == engine_url {
                        let current = self.engine.extract_semantic_graph();
                        (current.merkle_root_hash(), current.stability_root_hash())
                    } else {
                        (
                            tab.last_graph.merkle_root_hash(),
                            tab.last_graph.stability_root_hash(),
                        )
                    }
                };
                self.check_circuit_breaker(
                    target_tab,
                    stability_hash,
                    actor,
                    call.trust,
                    correlation_id,
                )?;
                Ok(McpToolResponse {
                    success: true,
                    payload: json!({ "tab_id": target_tab, "root_hash": root_hash }),
                })
            }
            other => Err(AgentError::Protocol(format!("unknown MCP tool: {other}"))),
        }
    }

    fn dispatch_cdp_inner(
        &mut self,
        command: CdpCommand,
        actor: &ActorIdentity,
        correlation_id: Option<&str>,
    ) -> Result<CdpResponse, AgentError> {
        if !self.handoff.can_emit_agent_updates() {
            return Err(AgentError::ZeroTokenSleepActive);
        }

        let target_tab = self.resolve_tab_id(command.tab_id)?;

        let validated_nav_url = if command.method == "Page.navigate" {
            if let Some(url) = command
                .params
                .get("url")
                .and_then(serde_json::Value::as_str)
            {
                Some(self.validate_navigation_url(url)?)
            } else {
                None
            }
        } else {
            None
        };

        let sensitivity = classify_cdp_method(command.method.as_str());
        self.enforce_taint_policy(
            command.trust,
            sensitivity,
            target_tab,
            actor,
            correlation_id,
        )?;

        match command.method.as_str() {
            "Page.navigate" => {
                let validated = validated_nav_url.ok_or_else(|| {
                    AgentError::Protocol("Page.navigate requires `url`".to_owned())
                })?;
                self.enforce_rights_policy(validated.as_str(), None)?;
                self.dispatch_hook(
                    LifecycleEvent::OnNavigate {
                        tab_id: target_tab,
                        url: validated.as_str().to_owned(),
                        trust: command.trust,
                    },
                    target_tab,
                    actor,
                    command.trust,
                    correlation_id,
                )?;
                self.engine.navigate(validated.as_str())?;
                let current_url = self.engine.current_url().to_owned();
                if current_url != validated.as_str() {
                    self.enforce_rights_policy(&current_url, None)?;
                }
                let new_origin = extract_origin(&current_url);
                let current = self.engine.extract_semantic_graph();
                let root_hash = current.merkle_root_hash();
                self.dispatch_hook(
                    LifecycleEvent::OnDomReady {
                        tab_id: target_tab,
                        url: current_url.clone(),
                        root_hash,
                    },
                    target_tab,
                    actor,
                    command.trust,
                    correlation_id,
                )?;
                self.check_circuit_breaker(
                    target_tab,
                    current.stability_root_hash(),
                    actor,
                    command.trust,
                    correlation_id,
                )?;
                let action_actor =
                    ActionActor::from_actor_and_mode(actor, self.current_control_mode());
                let pre_snapshot = {
                    let tab = self.tabs.get_mut(&target_tab).expect("resolved tab exists");
                    let snap = ActionSnapshot::from_graph(
                        tab.last_url.clone(),
                        tab.last_origin.clone(),
                        tab.last_graph.clone(),
                    );
                    tab.last_url = current_url.clone();
                    tab.last_origin = new_origin;
                    tab.last_graph = current;
                    tab.last_diff = None;
                    snap
                };
                self.rollback_journal.record_checkpoint(
                    target_tab,
                    action_actor,
                    format!("cdp Page.navigate -> {current_url}"),
                    current_url.clone(),
                    root_hash,
                    pre_snapshot,
                );
                self.record_audit(
                    actor.clone(),
                    command.trust,
                    correlation_id,
                    Some(target_tab),
                    AuditEventKind::Navigation,
                    AuditOutcome::Allowed,
                    format!("cdp Page.navigate to {current_url}"),
                );
                Ok(CdpResponse {
                    id: command.id,
                    result: json!({ "frameId": "main", "tabId": target_tab, "url": current_url }),
                })
            }
            other => Err(AgentError::Protocol(format!(
                "unsupported CDP method: {other}"
            ))),
        }
    }

    fn ground_inner(
        &mut self,
        request: GroundingRequest,
        actor: &ActorIdentity,
        correlation_id: Option<&str>,
    ) -> Result<GroundingResponse, AgentError> {
        if !self.handoff.can_emit_agent_updates() {
            return Err(AgentError::ZeroTokenSleepActive);
        }

        let target_tab = self.resolve_tab_id(request.tab_id)?;
        let validated = self.validate_navigation_url(&request.url)?;

        let sensitivity = classify_grounding_request(&request);
        self.enforce_taint_policy(
            request.trust,
            sensitivity,
            target_tab,
            actor,
            correlation_id,
        )?;
        self.enforce_rights_policy(validated.as_str(), None)?;

        self.dispatch_hook(
            LifecycleEvent::OnNavigate {
                tab_id: target_tab,
                url: validated.as_str().to_owned(),
                trust: request.trust,
            },
            target_tab,
            actor,
            request.trust,
            correlation_id,
        )?;
        self.engine.navigate(validated.as_str())?;
        let current_url = self.engine.current_url().to_owned();
        let new_origin = extract_origin(&current_url);
        let current = self.engine.extract_semantic_graph();
        let diff = {
            let tab = self.tabs.get(&target_tab).expect("resolved tab exists");
            if tab.last_origin.is_empty() || tab.last_origin != new_origin {
                SemanticGraph::default().diff(&current)
            } else {
                tab.last_graph.diff(&current)
            }
        };
        self.dispatch_hook(
            LifecycleEvent::OnDomReady {
                tab_id: target_tab,
                url: current_url.clone(),
                root_hash: diff.current_root_hash,
            },
            target_tab,
            actor,
            request.trust,
            correlation_id,
        )?;
        self.check_circuit_breaker(
            target_tab,
            current.stability_root_hash(),
            actor,
            request.trust,
            correlation_id,
        )?;

        let mut normalized_bundle =
            build_page_text_for_normalization(&current).and_then(|content| {
                self.normalizer
                    .normalize(&NormalizationInput {
                        source_uri: current_url.clone(),
                        mime_type: "text/markdown".to_owned(),
                        content,
                    })
                    .ok()
            });

        let page_rights = normalized_bundle
            .as_ref()
            .and_then(|bundle| bundle.rights_metadata.as_ref());
        if current_url != validated.as_str() || page_rights.is_some() {
            let decision = self.enforce_rights_policy(&current_url, page_rights)?;
            if decision == RightsDecision::DisallowImageAi
                && let Some(bundle) = normalized_bundle.as_mut()
            {
                bundle.images.clear();
            }
        }

        let grounding_actor = match actor {
            ActorIdentity::Human => ActionActor::Human,
            ActorIdentity::AutonomousAgent { .. } => ActionActor::AiAgent,
            ActorIdentity::HeadlessGrounding { .. } | ActorIdentity::AnonymousUntrusted => {
                ActionActor::NonAgenticLlm
            }
        };
        let pre_snapshot = {
            let tab = self.tabs.get_mut(&target_tab).expect("resolved tab exists");
            let snap = ActionSnapshot::from_graph(
                tab.last_url.clone(),
                tab.last_origin.clone(),
                tab.last_graph.clone(),
            );
            tab.last_url = current_url.clone();
            tab.last_origin = new_origin;
            tab.last_graph = current;
            tab.last_diff = None;
            snap
        };
        self.rollback_journal.record_checkpoint(
            target_tab,
            grounding_actor,
            format!("ground -> {current_url}"),
            current_url.clone(),
            diff.current_root_hash,
            pre_snapshot,
        );

        let set_of_mark = if request.include_set_of_mark {
            Some(
                self.engine
                    .capture_set_of_mark(request.viewport_width, request.viewport_height),
            )
        } else {
            None
        };

        let compatibility_diagnostics = self.engine.diagnostics();
        self.record_audit(
            actor.clone(),
            request.trust,
            correlation_id,
            Some(target_tab),
            AuditEventKind::Navigation,
            AuditOutcome::Allowed,
            format!("grounding navigated to {current_url}"),
        );

        Ok(GroundingResponse {
            url: current_url,
            semantic_diff: diff,
            set_of_mark,
            normalized_bundle,
            compatibility_diagnostics,
        })
    }
}

impl<E: WebEngineBackend> McpServerInterface for SharedStateOrchestrator<E> {
    fn handle_tool_call(&mut self, call: McpToolCall) -> Result<McpToolResponse, AgentError> {
        let actor = call.effective_actor();
        let trust = call.trust;
        let correlation_id = call.correlation_id.clone();
        let tool_name = call.tool_name.clone();
        let requested_tab = call.tab_id;
        let url_hint = call
            .arguments
            .get("url")
            .and_then(serde_json::Value::as_str)
            .map(str::to_owned);

        let mut result = self.handle_tool_call_inner(call, &actor, correlation_id.as_deref());
        let resolved_tab = requested_tab.unwrap_or(self.active_tab_id);
        if let Ok(ref mut response) = result
            && !matches!(
                tool_name.as_str(),
                "rollback_agent_steps" | "list_action_checkpoints"
            )
            && let Some(tab) = self.tabs.get_mut(&resolved_tab)
            && let Some(notice) = tab.pending_rollback_notice.take()
        {
            attach_rollback_notice(response, &notice);
        }
        let outcome = match &result {
            Ok(_) => AuditOutcome::Allowed,
            Err(err) => audit_outcome_for_error(err),
        };
        let summary = match url_hint.as_deref() {
            Some(url) => format!("mcp tool `{tool_name}` ({url})"),
            None => format!("mcp tool `{tool_name}`"),
        };
        let audit_tab = requested_tab.or(Some(self.active_tab_id));
        record_mcp_action_log(
            &self.action_log,
            &actor,
            self.current_control_mode(),
            trust,
            audit_tab,
            &tool_name,
            url_hint.as_deref(),
            summary.clone(),
            correlation_id.as_deref(),
            result.as_ref().err(),
        );
        self.record_audit(
            actor,
            trust,
            correlation_id.as_deref(),
            audit_tab,
            AuditEventKind::McpToolCall,
            outcome,
            summary,
        );
        result
    }

    fn subscribe_resource(
        &mut self,
        resource_uri: &str,
    ) -> Result<McpResourceSubscription, AgentError> {
        if !self.handoff.can_emit_agent_updates() {
            return Err(AgentError::ZeroTokenSleepActive);
        }
        validate_resource_uri(resource_uri)?;
        if let Some(existing) = self
            .subscriptions
            .iter()
            .find(|sub| sub.resource_uri == resource_uri)
        {
            return Ok(existing.clone());
        }
        if self.subscriptions.len() >= MAX_SUBSCRIPTIONS {
            return Err(AgentError::Protocol(format!(
                "maximum active MCP resource subscriptions ({MAX_SUBSCRIPTIONS}) reached"
            )));
        }

        let id = self.next_subscription_id;
        self.next_subscription_id = self
            .next_subscription_id
            .checked_add(1)
            .ok_or_else(|| AgentError::Protocol("subscription ID counter exhausted".to_owned()))?;

        let sub = McpResourceSubscription {
            subscription_id: format!("sub-{id}"),
            resource_uri: resource_uri.to_owned(),
            paused_for_human: false,
        };
        self.subscriptions.push(sub.clone());
        Ok(sub)
    }

    fn unsubscribe_resource(&mut self, subscription_id: &str) -> Result<bool, AgentError> {
        let before = self.subscriptions.len();
        self.subscriptions
            .retain(|sub| sub.subscription_id != subscription_id);
        Ok(self.subscriptions.len() < before)
    }

    fn pending_elicitation(&self) -> Option<&McpElicitationRequest> {
        self.pending_elicitation.as_ref()
    }
}

impl<E: WebEngineBackend> CdpBridge for SharedStateOrchestrator<E> {
    fn dispatch_cdp(&mut self, command: CdpCommand) -> Result<CdpResponse, AgentError> {
        let actor = command.effective_actor();
        let trust = command.trust;
        let correlation_id = command.correlation_id.clone();
        let method = command.method.clone();
        let requested_tab = command.tab_id;
        let url_hint = command
            .params
            .get("url")
            .and_then(serde_json::Value::as_str)
            .map(str::to_owned);

        let result = self.dispatch_cdp_inner(command, &actor, correlation_id.as_deref());
        let outcome = match &result {
            Ok(_) => AuditOutcome::Allowed,
            Err(err) => audit_outcome_for_error(err),
        };
        let summary = match url_hint {
            Some(url) => format!("cdp `{method}` ({url})"),
            None => format!("cdp `{method}`"),
        };
        self.record_audit(
            actor,
            trust,
            correlation_id.as_deref(),
            requested_tab.or(Some(self.active_tab_id)),
            AuditEventKind::CdpCommand,
            outcome,
            summary,
        );
        result
    }
}

impl<E: WebEngineBackend> GroundingEndpoint for SharedStateOrchestrator<E> {
    fn ground(&mut self, request: GroundingRequest) -> Result<GroundingResponse, AgentError> {
        self.ground_with_attribution(request, None, None)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use web_engine::MockWebEngine;

    #[test]
    fn zero_token_sleep_blocks_mcp_and_grounding_until_resumed() {
        let mut orch =
            SharedStateOrchestrator::new(MockWebEngine::new(), ControlMode::AutonomousAgent);
        let sub = orch
            .subscribe_resource("browser://session/semantic-diff")
            .expect("subscription should succeed");
        assert!(!sub.paused_for_human);

        orch.trigger_human_handoff(TabId(1), HandoffReason::CaptchaDetected, "Solve CAPTCHA");
        assert!(orch.pending_elicitation().is_some());

        let err = orch
            .handle_tool_call(McpToolCall {
                tool_name: "navigate".to_owned(),
                arguments: json!({ "url": "https://example.org" }),
                trust: TrustLevel::UserDirect,
                tab_id: None,
                actor: None,
                correlation_id: None,
            })
            .expect_err("MCP must reject tool calls during Zero-Token Sleep");
        assert_eq!(err, AgentError::ZeroTokenSleepActive);

        orch.resume_from_human(None).expect("resume should succeed");
        let resp = orch
            .handle_tool_call(McpToolCall {
                tool_name: "navigate".to_owned(),
                arguments: json!({ "url": "https://example.org" }),
                trust: TrustLevel::UserDirect,
                tab_id: None,
                actor: None,
                correlation_id: None,
            })
            .expect("MCP should work after resume");
        assert!(resp.success);
    }

    #[test]
    fn circuit_breaker_trips_and_requests_human_handoff() {
        let mut orch =
            SharedStateOrchestrator::new(MockWebEngine::new(), ControlMode::AutonomousAgent);
        let probe = McpToolCall {
            tool_name: "noop_probe".to_owned(),
            arguments: json!({}),
            trust: TrustLevel::UserDirect,
            tab_id: None,
            actor: None,
            correlation_id: None,
        };

        // Initial graph hash is seeded as baseline; 2 repeats stay closed, 3rd repeat trips breaker
        assert!(orch.handle_tool_call(probe.clone()).is_ok());
        assert!(orch.handle_tool_call(probe.clone()).is_ok());
        let tripped = orch
            .handle_tool_call(probe)
            .expect_err("3rd consecutive identical hash must trip breaker");
        assert_eq!(tripped, AgentError::CircuitBreakerTripped);
        assert!(orch.pending_elicitation().is_some());
    }

    #[test]
    fn cdp_navigate_trips_circuit_breaker_and_requests_human_handoff() {
        let mut orch =
            SharedStateOrchestrator::new(MockWebEngine::new(), ControlMode::AutonomousAgent);

        for id in 1..=3 {
            let cmd = CdpCommand {
                id,
                method: "Page.navigate".to_owned(),
                params: json!({ "url": "https://example.org" }),
                trust: TrustLevel::UserDirect,
                tab_id: None,
                actor: None,
                correlation_id: None,
            };
            assert!(orch.dispatch_cdp(cmd).is_ok());
        }

        let tripped = orch
            .dispatch_cdp(CdpCommand {
                id: 4,
                method: "Page.navigate".to_owned(),
                params: json!({ "url": "https://example.org" }),
                trust: TrustLevel::UserDirect,
                tab_id: None,
                actor: None,
                correlation_id: None,
            })
            .expect_err("4th consecutive identical Page.navigate call must trip breaker");
        assert_eq!(tripped, AgentError::CircuitBreakerTripped);
        assert_eq!(
            orch.pending_elicitation().map(|req| req.reason),
            Some(HandoffReason::CircuitBreakerTripped)
        );
        assert!(!orch.handoff().can_emit_agent_updates());
    }

    #[test]
    fn grounding_trips_circuit_breaker_and_requests_human_handoff() {
        let mut orch =
            SharedStateOrchestrator::new(MockWebEngine::new(), ControlMode::AutonomousAgent);

        for _ in 1..=3 {
            let req = GroundingRequest {
                url: "https://example.org".to_owned(),
                include_set_of_mark: false,
                viewport_width: 1280,
                viewport_height: 720,
                trust: TrustLevel::UserDirect,
                tab_id: None,
            };
            assert!(orch.ground(req).is_ok());
        }

        let tripped = orch
            .ground(GroundingRequest {
                url: "https://example.org".to_owned(),
                include_set_of_mark: true,
                viewport_width: 1280,
                viewport_height: 720,
                trust: TrustLevel::UserDirect,
                tab_id: None,
            })
            .expect_err("4th consecutive identical ground call must trip breaker");
        assert_eq!(tripped, AgentError::CircuitBreakerTripped);
        assert_eq!(
            orch.pending_elicitation().map(|req| req.reason),
            Some(HandoffReason::CircuitBreakerTripped)
        );
        assert!(!orch.handoff().can_emit_agent_updates());
    }

    #[test]
    fn navigate_circuit_breaker_trip_preserves_last_graph_and_triggers_handoff() {
        let mut orch =
            SharedStateOrchestrator::new(MockWebEngine::new(), ControlMode::AutonomousAgent);

        let nav = McpToolCall {
            tool_name: "navigate".to_owned(),
            arguments: json!({ "url": "https://example.org" }),
            trust: TrustLevel::UserDirect,
            tab_id: None,
            actor: None,
            correlation_id: None,
        };
        for _ in 0..3 {
            assert!(orch.handle_tool_call(nav.clone()).is_ok());
        }

        // Tag `last_graph` with a sentinel title so we can verify a tripped breaker
        // does not overwrite the tab's `last_graph`.
        orch.tabs.get_mut(&TabId(1)).unwrap().last_graph.title = "sentinel-before-trip".to_owned();
        let snapshot_before_trip = orch.tabs[&TabId(1)].last_graph.clone();

        let err = orch
            .handle_tool_call(nav)
            .expect_err("4th consecutive identical hash on navigate must trip breaker");
        assert_eq!(err, AgentError::CircuitBreakerTripped);
        assert_eq!(orch.tabs[&TabId(1)].last_graph, snapshot_before_trip);
        assert_eq!(
            orch.pending_elicitation().map(|req| req.reason),
            Some(HandoffReason::CircuitBreakerTripped)
        );
        assert!(!orch.handoff().can_emit_agent_updates());
    }

    #[test]
    fn ground_circuit_breaker_trip_preserves_last_graph_and_triggers_handoff() {
        let mut orch =
            SharedStateOrchestrator::new(MockWebEngine::new(), ControlMode::AutonomousAgent);

        let first = orch
            .ground(GroundingRequest {
                url: "https://example.org".to_owned(),
                include_set_of_mark: false,
                viewport_width: 1280,
                viewport_height: 720,
                trust: TrustLevel::UserDirect,
                tab_id: None,
            })
            .expect("initial ground should succeed");
        assert_eq!(
            first.semantic_diff.current_root_hash,
            orch.tabs[&TabId(1)].last_graph.merkle_root_hash()
        );

        for _ in 0..2 {
            assert!(
                orch.ground(GroundingRequest {
                    url: "https://example.org".to_owned(),
                    include_set_of_mark: false,
                    viewport_width: 1280,
                    viewport_height: 720,
                    trust: TrustLevel::UserDirect,
                    tab_id: None,
                })
                .is_ok()
            );
        }

        orch.tabs.get_mut(&TabId(1)).unwrap().last_graph.title = "sentinel-before-trip".to_owned();
        let snapshot_before_trip = orch.tabs[&TabId(1)].last_graph.clone();

        let err = orch
            .ground(GroundingRequest {
                url: "https://example.org".to_owned(),
                include_set_of_mark: true,
                viewport_width: 1280,
                viewport_height: 720,
                trust: TrustLevel::UserDirect,
                tab_id: None,
            })
            .expect_err("4th consecutive identical ground call must trip breaker");
        assert_eq!(err, AgentError::CircuitBreakerTripped);
        assert_eq!(orch.tabs[&TabId(1)].last_graph, snapshot_before_trip);
        assert_eq!(
            orch.pending_elicitation().map(|req| req.reason),
            Some(HandoffReason::CircuitBreakerTripped)
        );
        assert!(!orch.handoff().can_emit_agent_updates());
    }

    #[test]
    fn subscribe_resource_rejected_during_waiting_for_human_and_human_gui() {
        let mut orch =
            SharedStateOrchestrator::new(MockWebEngine::new(), ControlMode::AutonomousAgent);
        let active_sub = orch
            .subscribe_resource("browser://session/semantic-diff")
            .expect("valid browser:// subscription should succeed in active mode");
        assert!(!active_sub.paused_for_human);

        orch.trigger_human_handoff(TabId(1), HandoffReason::CaptchaDetected, "Solve CAPTCHA");
        assert!(orch.subscriptions.iter().all(|s| s.paused_for_human));

        assert_eq!(
            orch.subscribe_resource("browser://session/dom-events"),
            Err(AgentError::ZeroTokenSleepActive)
        );
        assert_eq!(
            orch.subscribe_resource("file:///tmp/marker"),
            Err(AgentError::ZeroTokenSleepActive)
        );
        assert_eq!(
            orch.subscribe_resource(""),
            Err(AgentError::ZeroTokenSleepActive)
        );

        let mut human_orch =
            SharedStateOrchestrator::new(MockWebEngine::new(), ControlMode::HumanGui);
        assert_eq!(
            human_orch.subscribe_resource("browser://session/semantic-diff"),
            Err(AgentError::ZeroTokenSleepActive)
        );
        assert_eq!(
            human_orch.subscribe_resource("file:///tmp/marker"),
            Err(AgentError::ZeroTokenSleepActive)
        );

        orch.resume_from_human(None).expect("resume should succeed");
        assert!(orch.subscriptions.iter().all(|s| !s.paused_for_human));
        assert!(
            orch.subscribe_resource("browser://session/dom-events")
                .is_ok()
        );
    }

    #[test]
    fn subscribe_resource_validates_scheme_length_and_characters() {
        let mut orch =
            SharedStateOrchestrator::new(MockWebEngine::new(), ControlMode::AutonomousAgent);

        let overlong = format!(
            "browser://{}",
            "a".repeat(MAX_RESOURCE_URI_LEN - "browser://".len() + 1)
        );
        let invalid_uris = [
            "",
            "browser://",
            "browser:///",
            "file:///tmp/marker",
            "https://example.org/resource",
            "BROWSER://session/semantic-diff",
            "browser://session/has space",
            "browser://session/has\nnewline",
            "browser://session/has\0null",
            overlong.as_str(),
        ];

        for uri in invalid_uris {
            let err = orch
                .subscribe_resource(uri)
                .expect_err(&format!("expected invalid URI `{uri}` to fail"));
            assert!(
                matches!(err, AgentError::Protocol(_)),
                "expected Protocol error for `{uri}`, got {err:?}"
            );
        }
        assert!(orch.subscriptions.is_empty());

        let exact_max = format!(
            "browser://{}",
            "a".repeat(MAX_RESOURCE_URI_LEN - "browser://".len())
        );
        assert_eq!(exact_max.len(), MAX_RESOURCE_URI_LEN);
        assert!(orch.subscribe_resource(&exact_max).is_ok());
    }

    #[test]
    fn subscribe_resource_caps_active_subscriptions_and_unsubscribe_uses_monotonic_ids() {
        let mut orch =
            SharedStateOrchestrator::new(MockWebEngine::new(), ControlMode::AutonomousAgent);

        let mut ids = Vec::with_capacity(MAX_SUBSCRIPTIONS);
        for i in 0..MAX_SUBSCRIPTIONS {
            let sub = orch
                .subscribe_resource(&format!("browser://session/topic-{i}"))
                .expect("subscription within cap should succeed");
            assert_eq!(sub.subscription_id, format!("sub-{}", i + 1));
            ids.push(sub.subscription_id);
        }

        let err = orch
            .subscribe_resource("browser://session/overflow")
            .expect_err("subscribing past MAX_SUBSCRIPTIONS must fail");
        assert!(matches!(err, AgentError::Protocol(_)));

        assert_eq!(orch.unsubscribe_resource("sub-unknown"), Ok(false));
        assert_eq!(orch.unsubscribe_resource(&ids[0]), Ok(true));
        assert_eq!(orch.unsubscribe_resource(&ids[0]), Ok(false));

        let next_sub = orch
            .subscribe_resource("browser://session/replacement")
            .expect("unsubscribing should free a slot");
        assert_eq!(
            next_sub.subscription_id,
            format!("sub-{}", MAX_SUBSCRIPTIONS + 1)
        );
        assert!(!ids.contains(&next_sub.subscription_id));
    }

    #[test]
    fn taint_firewall_denies_untrusted_credentials_payments_and_unknown_actions() {
        let mut orch =
            SharedStateOrchestrator::new(MockWebEngine::new(), ControlMode::AutonomousAgent);
        let initial_url = orch.engine.current_url().to_owned();

        for tool in ["get_credentials", "submit_payment", "unknown_exfil_tool"] {
            let err = orch
                .handle_tool_call(McpToolCall {
                    tool_name: tool.to_owned(),
                    arguments: json!({}),
                    trust: TrustLevel::UntrustedWebContent,
                    tab_id: None,
                    actor: None,
                    correlation_id: None,
                })
                .expect_err("untrusted sensitive/unknown MCP tool must be denied");
            assert!(
                matches!(err, AgentError::TaintDenied(_)),
                "expected TaintDenied for MCP `{tool}`, got {err:?}"
            );
        }

        for method in ["Network.getCookies", "Runtime.evaluate", "Unknown.danger"] {
            let err = orch
                .dispatch_cdp(CdpCommand {
                    id: 99,
                    method: method.to_owned(),
                    params: json!({}),
                    trust: TrustLevel::UntrustedWebContent,
                    tab_id: None,
                    actor: None,
                    correlation_id: None,
                })
                .expect_err("untrusted sensitive/unknown CDP method must be denied");
            assert!(
                matches!(err, AgentError::TaintDenied(_)),
                "expected TaintDenied for CDP `{method}`, got {err:?}"
            );
        }

        assert_eq!(orch.engine.current_url(), initial_url);
        assert!(orch.pending_elicitation().is_none());
        assert!(orch.handoff().can_emit_agent_updates());
    }

    #[test]
    fn taint_firewall_triggers_hitl_and_zero_token_sleep_across_mcp_cdp_and_grounding() {
        let mut orch =
            SharedStateOrchestrator::new(MockWebEngine::new(), ControlMode::AutonomousAgent);
        let initial_url = orch.engine.current_url().to_owned();
        let _sub = orch
            .subscribe_resource("browser://session/semantic-diff")
            .expect("subscription should succeed");

        // 1. MCP FormSubmission under UntrustedWebContent -> RequireHumanApproval + Zero-Token Sleep
        let mcp_form_err = orch
            .handle_tool_call(McpToolCall {
                tool_name: "submit_form".to_owned(),
                arguments: json!({ "selector": "#checkout" }),
                trust: TrustLevel::UntrustedWebContent,
                tab_id: None,
                actor: None,
                correlation_id: None,
            })
            .expect_err("untrusted form submission must require human approval");
        assert!(matches!(mcp_form_err, AgentError::HumanApprovalRequired(_)));
        assert!(orch.pending_elicitation().is_some());
        assert!(!orch.handoff().can_emit_agent_updates());
        assert!(orch.subscriptions.iter().all(|s| s.paused_for_human));
        assert_eq!(orch.engine.current_url(), initial_url);

        // Subsequent calls while WaitingForHuman fail with ZeroTokenSleepActive
        let sleep_err = orch
            .handle_tool_call(McpToolCall {
                tool_name: "noop_probe".to_owned(),
                arguments: json!({}),
                trust: TrustLevel::UserDirect,
                tab_id: None,
                actor: None,
                correlation_id: None,
            })
            .expect_err("Zero-Token Sleep must block subsequent calls");
        assert_eq!(sleep_err, AgentError::ZeroTokenSleepActive);

        // Resume and test MCP navigate with UntrustedWebContent
        orch.resume_from_human(None).expect("resume should succeed");
        assert!(orch.subscriptions.iter().all(|s| !s.paused_for_human));

        let mcp_nav_err = orch
            .handle_tool_call(McpToolCall {
                tool_name: "navigate".to_owned(),
                arguments: json!({ "url": "https://untrusted.invalid/marker-mcp" }),
                trust: TrustLevel::UntrustedWebContent,
                tab_id: None,
                actor: None,
                correlation_id: None,
            })
            .expect_err("untrusted MCP navigate must require human approval");
        assert!(matches!(mcp_nav_err, AgentError::HumanApprovalRequired(_)));
        assert!(orch.pending_elicitation().is_some());
        assert_eq!(orch.engine.current_url(), initial_url);

        // Resume and test CDP Page.navigate with UntrustedWebContent
        orch.resume_from_human(None).expect("resume should succeed");
        let cdp_err = orch
            .dispatch_cdp(CdpCommand {
                id: 1,
                method: "Page.navigate".to_owned(),
                params: json!({ "url": "https://untrusted.invalid/marker-cdp" }),
                trust: TrustLevel::UntrustedWebContent,
                tab_id: None,
                actor: None,
                correlation_id: None,
            })
            .expect_err("untrusted CDP navigate must require human approval");
        assert!(matches!(cdp_err, AgentError::HumanApprovalRequired(_)));
        assert!(orch.pending_elicitation().is_some());
        assert_eq!(orch.engine.current_url(), initial_url);

        // Resume and test GroundingRequest with UntrustedWebContent
        orch.resume_from_human(None).expect("resume should succeed");
        let ground_err = orch
            .ground(GroundingRequest {
                url: "https://untrusted.invalid/marker-grounding".to_owned(),
                include_set_of_mark: false,
                viewport_width: 800,
                viewport_height: 600,
                trust: TrustLevel::UntrustedWebContent,
                tab_id: None,
            })
            .expect_err("untrusted grounding must require human approval");
        assert!(matches!(ground_err, AgentError::HumanApprovalRequired(_)));
        assert!(orch.pending_elicitation().is_some());
        assert_eq!(orch.engine.current_url(), initial_url);
    }

    #[test]
    fn taint_firewall_allows_trusted_and_readonly_actions() {
        let mut orch =
            SharedStateOrchestrator::new(MockWebEngine::new(), ControlMode::AutonomousAgent);

        // Untrusted ReadOnly probe is allowed
        assert!(
            orch.handle_tool_call(McpToolCall {
                tool_name: "noop_probe".to_owned(),
                arguments: json!({}),
                trust: TrustLevel::UntrustedWebContent,
                tab_id: None,
                actor: None,
                correlation_id: None,
            })
            .is_ok()
        );

        // TrustedSystem navigation succeeds
        assert!(
            orch.handle_tool_call(McpToolCall {
                tool_name: "navigate".to_owned(),
                arguments: json!({ "url": "https://trusted.example" }),
                trust: TrustLevel::TrustedSystem,
                tab_id: None,
                actor: None,
                correlation_id: None,
            })
            .is_ok()
        );
        assert_eq!(orch.engine.current_url(), "https://trusted.example");
    }

    #[test]
    fn switch_control_mode_syncs_subscriptions_and_preserves_waiting_for_human() {
        let mut orch =
            SharedStateOrchestrator::new(MockWebEngine::new(), ControlMode::HeadlessGrounding);
        let _sub = orch
            .subscribe_resource("browser://session/semantic-diff")
            .expect("subscription should succeed in HeadlessGrounding");
        assert!(orch.subscriptions.iter().all(|s| !s.paused_for_human));

        // Switch to HumanGui -> disables emissions, pauses subscriptions, rejects MCP/CDP/grounding
        orch.switch_control_mode(ControlMode::HumanGui);
        assert!(!orch.handoff().can_emit_agent_updates());
        assert!(orch.subscriptions.iter().all(|s| s.paused_for_human));

        assert_eq!(
            orch.handle_tool_call(McpToolCall {
                tool_name: "navigate".to_owned(),
                arguments: json!({ "url": "https://example.org" }),
                trust: TrustLevel::UserDirect,
                tab_id: None,
                actor: None,
                correlation_id: None,
            }),
            Err(AgentError::ZeroTokenSleepActive)
        );
        assert_eq!(
            orch.dispatch_cdp(CdpCommand {
                id: 1,
                method: "Page.navigate".to_owned(),
                params: json!({ "url": "https://example.org" }),
                trust: TrustLevel::UserDirect,
                tab_id: None,
                actor: None,
                correlation_id: None,
            }),
            Err(AgentError::ZeroTokenSleepActive)
        );
        assert_eq!(
            orch.ground(GroundingRequest {
                url: "https://example.org".to_owned(),
                include_set_of_mark: false,
                viewport_width: 800,
                viewport_height: 600,
                trust: TrustLevel::UserDirect,
                tab_id: None,
            }),
            Err(AgentError::ZeroTokenSleepActive)
        );

        // Switch back to HeadlessGrounding -> re-enables emissions and unpauses subscriptions
        orch.switch_control_mode(ControlMode::HeadlessGrounding);
        assert!(orch.handoff().can_emit_agent_updates());
        assert!(orch.subscriptions.iter().all(|s| !s.paused_for_human));

        // Trigger WaitingForHuman HITL gate; switch_control_mode must NOT bypass it
        orch.trigger_human_handoff(TabId(1), HandoffReason::CaptchaDetected, "Solve CAPTCHA");
        assert!(!orch.handoff().can_emit_agent_updates());
        assert!(orch.pending_elicitation().is_some());
        assert!(orch.subscriptions.iter().all(|s| s.paused_for_human));

        orch.switch_control_mode(ControlMode::HeadlessGrounding);
        assert!(!orch.handoff().can_emit_agent_updates());
        assert!(orch.pending_elicitation().is_some());
        assert!(orch.subscriptions.iter().all(|s| s.paused_for_human));

        orch.switch_control_mode(ControlMode::HumanGui);
        assert!(!orch.handoff().can_emit_agent_updates());
        assert!(orch.pending_elicitation().is_some());
        assert!(orch.subscriptions.iter().all(|s| s.paused_for_human));

        // Explicit human resume exits WaitingForHuman
        orch.resume_from_human(None).expect("resume should succeed");
        assert!(orch.handoff().can_emit_agent_updates());
        assert!(orch.pending_elicitation().is_none());
        assert!(orch.subscriptions.iter().all(|s| !s.paused_for_human));
    }

    #[test]
    fn navigation_policy_blocks_ssrf_and_dangerous_schemes_across_mcp_cdp_and_grounding() {
        let mut orch =
            SharedStateOrchestrator::new(MockWebEngine::new(), ControlMode::AutonomousAgent);
        let initial_url = orch.engine.current_url().to_owned();

        let forbidden_urls = [
            "file:///tmp/ssrf-marker",
            "data:text/html,test",
            "javascript:void(0)",
            "http://127.0.0.1:1/ssrf-marker",
            "http://[::1]/ssrf-marker",
            "http://[::ffff:127.0.0.1]/ssrf-marker",
            "http://169.254.169.254/ssrf-marker",
            "http://10.0.0.1/ssrf-marker",
            "http://192.168.1.1/ssrf-marker",
            "http://localhost/admin",
            "http://service.local/",
            "http://metadata.google.internal/",
        ];

        for trust in [TrustLevel::UserDirect, TrustLevel::UntrustedWebContent] {
            for bad_url in forbidden_urls {
                let mcp_err = orch
                    .handle_tool_call(McpToolCall {
                        tool_name: "navigate".to_owned(),
                        arguments: json!({ "url": bad_url }),
                        trust,
                        tab_id: None,
                        actor: None,
                        correlation_id: None,
                    })
                    .expect_err(&format!("MCP navigate must block '{bad_url}'"));
                assert!(
                    matches!(mcp_err, AgentError::NavigationBlocked(_)),
                    "expected NavigationBlocked for MCP '{bad_url}', got {mcp_err:?}"
                );

                let cdp_err = orch
                    .dispatch_cdp(CdpCommand {
                        id: 1,
                        method: "Page.navigate".to_owned(),
                        params: json!({ "url": bad_url }),
                        trust,
                        tab_id: None,
                        actor: None,
                        correlation_id: None,
                    })
                    .expect_err(&format!("CDP Page.navigate must block '{bad_url}'"));
                assert!(
                    matches!(cdp_err, AgentError::NavigationBlocked(_)),
                    "expected NavigationBlocked for CDP '{bad_url}', got {cdp_err:?}"
                );

                let ground_err = orch
                    .ground(GroundingRequest {
                        url: bad_url.to_owned(),
                        include_set_of_mark: false,
                        viewport_width: 1280,
                        viewport_height: 720,
                        trust,
                        tab_id: None,
                    })
                    .expect_err(&format!("ground must block '{bad_url}'"));
                assert!(
                    matches!(ground_err, AgentError::NavigationBlocked(_)),
                    "expected NavigationBlocked for ground '{bad_url}', got {ground_err:?}"
                );
            }
        }

        // Engine URL and handoff state must remain untouched
        assert_eq!(orch.engine.current_url(), initial_url);
        assert!(orch.pending_elicitation().is_none());
        assert!(orch.handoff().can_emit_agent_updates());
    }

    #[test]
    fn lifecycle_hooks_fire_for_navigate_dom_ready_download_handoff_and_circuit_breaker() {
        use std::sync::{Arc, Mutex};

        struct EventRecorder {
            events: Arc<Mutex<Vec<LifecycleEvent>>>,
        }

        impl LifecycleHook for EventRecorder {
            fn name(&self) -> &str {
                "event-recorder"
            }

            fn on_event(&self, event: &LifecycleEvent) -> HookDecision {
                self.events
                    .lock()
                    .expect("mutex should not be poisoned")
                    .push(event.clone());
                HookDecision::Continue
            }
        }

        let events = Arc::new(Mutex::new(Vec::new()));
        let mut orch =
            SharedStateOrchestrator::new(MockWebEngine::new(), ControlMode::AutonomousAgent);
        orch.register_hook(EventRecorder {
            events: Arc::clone(&events),
        });

        // 1. MCP navigate -> OnNavigate + OnDomReady
        orch.handle_tool_call(McpToolCall {
            tool_name: "navigate".to_owned(),
            arguments: json!({ "url": "https://example.org/page1" }),
            trust: TrustLevel::UserDirect,
            tab_id: None,
            actor: None,
            correlation_id: None,
        })
        .expect("MCP navigate should succeed");

        // 2. CDP Page.navigate -> OnNavigate + OnDomReady
        orch.dispatch_cdp(CdpCommand {
            id: 1,
            method: "Page.navigate".to_owned(),
            params: json!({ "url": "https://example.org/page2" }),
            trust: TrustLevel::UserDirect,
            tab_id: None,
            actor: None,
            correlation_id: None,
        })
        .expect("CDP Page.navigate should succeed");

        // 3. Grounding -> OnNavigate + OnDomReady
        orch.ground(GroundingRequest {
            url: "https://example.org/page3".to_owned(),
            include_set_of_mark: false,
            viewport_width: 1280,
            viewport_height: 720,
            trust: TrustLevel::UserDirect,
            tab_id: None,
        })
        .expect("grounding should succeed");

        // 4. MCP download -> OnDownload
        let dl_resp = orch
            .handle_tool_call(McpToolCall {
                tool_name: "download".to_owned(),
                arguments: json!({
                    "url": "https://example.org/report.pdf",
                    "filename": "report.pdf"
                }),
                trust: TrustLevel::UserDirect,
                tab_id: None,
                actor: None,
                correlation_id: None,
            })
            .expect("MCP download should succeed");
        assert!(dl_resp.success);
        assert_eq!(dl_resp.payload["filename"], "report.pdf");

        // 5. Circuit breaker trip -> OnCircuitBreakerTrip + OnHandoff (once)
        let probe = McpToolCall {
            tool_name: "noop_probe".to_owned(),
            arguments: json!({}),
            trust: TrustLevel::UserDirect,
            tab_id: None,
            actor: None,
            correlation_id: None,
        };
        assert!(orch.handle_tool_call(probe.clone()).is_ok());
        assert!(orch.handle_tool_call(probe.clone()).is_ok());
        let tripped = orch
            .handle_tool_call(probe)
            .expect_err("3rd repeat after page3 must trip circuit breaker");
        assert_eq!(tripped, AgentError::CircuitBreakerTripped);

        // Zero-Token Sleep now active: repeated trigger_human_handoff and direct bus dispatch emit zero hooks
        let count_at_handoff = events.lock().expect("mutex").len();
        orch.trigger_human_handoff(TabId(1), HandoffReason::UserRequested, "duplicate handoff");
        assert_eq!(
            orch.hook_bus().dispatch(&LifecycleEvent::OnNavigate {
                tab_id: TabId(1),
                url: "https://example.org/ignored".to_owned(),
                trust: TrustLevel::UserDirect,
            }),
            HookDecision::Continue
        );
        assert_eq!(
            events.lock().expect("mutex").len(),
            count_at_handoff,
            "zero hooks may fire while WaitingForHuman / Zero-Token Sleep is active"
        );

        let recorded = events.lock().expect("mutex").clone();
        let kinds: Vec<&str> = recorded.iter().map(LifecycleEvent::kind_name).collect();
        assert_eq!(
            kinds,
            vec![
                "on_navigate",
                "on_dom_ready",
                "on_navigate",
                "on_dom_ready",
                "on_navigate",
                "on_dom_ready",
                "on_download",
                "on_circuit_breaker_trip",
                "on_handoff",
            ]
        );
        assert!(matches!(
            &recorded[6],
            LifecycleEvent::OnDownload {
                url,
                filename: Some(name),
                ..
            } if url == "https://example.org/report.pdf" && name == "report.pdf"
        ));
        assert!(matches!(
            &recorded[7],
            LifecycleEvent::OnCircuitBreakerTrip {
                consecutive_repeats: 3,
                ..
            }
        ));
        assert!(matches!(
            &recorded[8],
            LifecycleEvent::OnHandoff {
                reason: HandoffReason::CircuitBreakerTripped,
                ..
            }
        ));

        // After resume_from_human, hook bus resumes dispatching
        orch.resume_from_human(None).expect("resume should succeed");
        assert!(!orch.hook_bus().is_paused());
        orch.handle_tool_call(McpToolCall {
            tool_name: "navigate".to_owned(),
            arguments: json!({ "url": "https://example.org/resumed" }),
            trust: TrustLevel::UserDirect,
            tab_id: None,
            actor: None,
            correlation_id: None,
        })
        .expect("navigate after resume should succeed");
        assert_eq!(events.lock().expect("mutex").len(), count_at_handoff + 2);
    }

    #[test]
    fn blocking_and_hitl_hooks_gate_navigation_and_download() {
        struct BlockDomainHook;
        impl LifecycleHook for BlockDomainHook {
            fn name(&self) -> &str {
                "block-domain"
            }

            fn on_event(&self, event: &LifecycleEvent) -> HookDecision {
                match event {
                    LifecycleEvent::OnNavigate { url, .. } if url.contains("blocked.example") => {
                        HookDecision::Block {
                            reason: "domain blocked by hook".to_owned(),
                        }
                    }
                    LifecycleEvent::OnDownload { url, .. } if url.ends_with(".exe") => {
                        HookDecision::RequireHumanApproval {
                            reason: "executable download requires approval".to_owned(),
                        }
                    }
                    _ => HookDecision::Continue,
                }
            }
        }

        let mut orch =
            SharedStateOrchestrator::new(MockWebEngine::new(), ControlMode::AutonomousAgent);
        orch.register_hook(BlockDomainHook);

        let nav_err = orch
            .handle_tool_call(McpToolCall {
                tool_name: "navigate".to_owned(),
                arguments: json!({ "url": "https://blocked.example/secret" }),
                trust: TrustLevel::UserDirect,
                tab_id: None,
                actor: None,
                correlation_id: None,
            })
            .expect_err("blocking hook must prevent navigation");
        assert_eq!(
            nav_err,
            AgentError::HookBlocked("domain blocked by hook".to_owned())
        );
        assert_eq!(orch.engine.current_url(), "about:blank");

        let dl_err = orch
            .handle_tool_call(McpToolCall {
                tool_name: "download".to_owned(),
                arguments: json!({ "url": "https://example.org/setup.exe" }),
                trust: TrustLevel::UserDirect,
                tab_id: None,
                actor: None,
                correlation_id: None,
            })
            .expect_err("HITL hook must pause and require human approval");
        assert_eq!(
            dl_err,
            AgentError::HumanApprovalRequired("executable download requires approval".to_owned())
        );
        assert!(orch.pending_elicitation().is_some());
        assert!(!orch.handoff().can_emit_agent_updates());
    }

    #[test]
    fn mcp_list_skills_and_get_skill_work_and_respect_zero_token_sleep() {
        let mut orch =
            SharedStateOrchestrator::new(MockWebEngine::new(), ControlMode::AutonomousAgent);
        orch.register_skill_markdown(
            "---\nname: extract-invoice\ndescription: Extract invoice totals\ntriggers: [on_dom_ready]\ntags: [finance, ocr]\n---\n\n# Invoice Steps\n1. Read totals.",
            TrustLevel::TrustedSystem,
        )
        .expect("valid skill should register");

        let list_resp = orch
            .handle_tool_call(McpToolCall {
                tool_name: "list_skills".to_owned(),
                arguments: json!({}),
                trust: TrustLevel::UntrustedWebContent,
                tab_id: None,
                actor: None,
                correlation_id: None,
            })
            .expect("list_skills is ReadOnly and should succeed");
        assert!(list_resp.success);
        let skills = list_resp.payload["skills"]
            .as_array()
            .expect("skills array expected");
        assert_eq!(skills.len(), 1);
        assert_eq!(skills[0]["name"], "extract-invoice");
        assert_eq!(skills[0]["description"], "Extract invoice totals");

        let get_resp = orch
            .handle_tool_call(McpToolCall {
                tool_name: "get_skill".to_owned(),
                arguments: json!({ "name": "extract-invoice" }),
                trust: TrustLevel::UserDirect,
                tab_id: None,
                actor: None,
                correlation_id: None,
            })
            .expect("get_skill should return registered skill");
        assert!(get_resp.success);
        assert_eq!(get_resp.payload["name"], "extract-invoice");
        assert_eq!(get_resp.payload["body"], "# Invoice Steps\n1. Read totals.");

        let missing = orch
            .handle_tool_call(McpToolCall {
                tool_name: "get_skill".to_owned(),
                arguments: json!({ "name": "does-not-exist" }),
                trust: TrustLevel::UserDirect,
                tab_id: None,
                actor: None,
                correlation_id: None,
            })
            .expect_err("unknown skill must return Protocol error");
        assert!(matches!(missing, AgentError::Protocol(_)));

        // Zero-Token Sleep blocks list_skills and get_skill while WaitingForHuman
        orch.trigger_human_handoff(TabId(1), HandoffReason::CaptchaDetected, "Solve CAPTCHA");
        assert_eq!(
            orch.handle_tool_call(McpToolCall {
                tool_name: "list_skills".to_owned(),
                arguments: json!({}),
                trust: TrustLevel::UserDirect,
                tab_id: None,
                actor: None,
                correlation_id: None,
            }),
            Err(AgentError::ZeroTokenSleepActive)
        );
        assert_eq!(
            orch.handle_tool_call(McpToolCall {
                tool_name: "get_skill".to_owned(),
                arguments: json!({ "name": "extract-invoice" }),
                trust: TrustLevel::UserDirect,
                tab_id: None,
                actor: None,
                correlation_id: None,
            }),
            Err(AgentError::ZeroTokenSleepActive)
        );
    }

    #[test]
    fn navigate_emits_bounded_semantic_diff_and_honors_include_diff_flag() {
        let mut orch =
            SharedStateOrchestrator::new(MockWebEngine::new(), ControlMode::AutonomousAgent);

        let resp = orch
            .handle_tool_call(McpToolCall {
                tool_name: "navigate".to_owned(),
                arguments: json!({ "url": "https://example.org/docs" }),
                trust: TrustLevel::UserDirect,
                tab_id: None,
                actor: None,
                correlation_id: None,
            })
            .expect("navigate with default AgentConfig should emit semantic_diff");
        assert!(resp.success);
        assert_eq!(resp.payload["url"], "https://example.org/docs");
        assert_eq!(resp.payload["changed"], true);
        assert_eq!(resp.payload["truncated"], false);
        assert!(resp.payload["semantic_diff"].is_object());
        assert_eq!(
            resp.payload["semantic_diff"]["current_root_hash"],
            resp.payload["root_hash"]
        );
        let total = resp.payload["total_changed_nodes"]
            .as_u64()
            .expect("total_changed_nodes should be u64");
        assert!(total > 0);
        let emitted = resp.payload["semantic_diff"]["added"]
            .as_array()
            .expect("added array")
            .len()
            + resp.payload["semantic_diff"]["modified"]
                .as_array()
                .expect("modified array")
                .len()
            + resp.payload["semantic_diff"]["removed"]
                .as_array()
                .expect("removed array")
                .len();
        assert_eq!(emitted as u64, total);

        // Explicit include_diff: false omits semantic_diff and clears cached diff
        let minimal = orch
            .handle_tool_call(McpToolCall {
                tool_name: "navigate".to_owned(),
                arguments: json!({
                    "url": "https://example.org/next",
                    "include_diff": false
                }),
                trust: TrustLevel::UserDirect,
                tab_id: None,
                actor: None,
                correlation_id: None,
            })
            .expect("navigate with include_diff: false should succeed");
        assert!(minimal.success);
        assert_eq!(minimal.payload["url"], "https://example.org/next");
        assert_eq!(minimal.payload["changed"], true);
        assert!(minimal.payload.get("semantic_diff").is_none());
        assert!(minimal.payload.get("truncated").is_none());
        assert!(minimal.payload.get("total_changed_nodes").is_none());

        // AgentConfig { incremental_semantic_diff: false } defaults navigate to minimal payload
        let cfg = AgentConfig {
            incremental_semantic_diff: false,
            ..AgentConfig::default()
        };
        let mut cfg_orch = SharedStateOrchestrator::with_config(
            MockWebEngine::new(),
            ControlMode::AutonomousAgent,
            cfg,
        );
        assert!(!cfg_orch.config().incremental_semantic_diff);
        let cfg_resp = cfg_orch
            .handle_tool_call(McpToolCall {
                tool_name: "navigate".to_owned(),
                arguments: json!({ "url": "https://example.org/minimal" }),
                trust: TrustLevel::UserDirect,
                tab_id: None,
                actor: None,
                correlation_id: None,
            })
            .expect("navigate with incremental_semantic_diff=false should succeed");
        assert!(cfg_resp.payload.get("semantic_diff").is_none());
        assert_eq!(cfg_resp.payload["changed"], true);
    }

    #[test]
    fn navigate_and_get_semantic_diff_truncate_deterministically_and_enforce_sleep() {
        use std::collections::BTreeMap;
        use web_engine::{AriaRole, NodeId, SemanticNode};

        let mut engine = MockWebEngine::new();
        let mut graph = SemanticGraph::new("https://example.org/big", "Big Page");
        for id in 1..=10_u64 {
            graph.upsert_node(SemanticNode {
                id: NodeId(id),
                role: AriaRole::Paragraph,
                text: format!("Paragraph {id}"),
                attributes: BTreeMap::new(),
                children: Vec::new(),
                bounds: None,
            });
        }
        engine.set_graph(graph);

        let mut orch = SharedStateOrchestrator::new(engine, ControlMode::AutonomousAgent);

        // Navigate to a fresh page: 10 nodes removed + MockWebEngine's new nodes added -> > 3 total changes
        let nav = orch
            .handle_tool_call(McpToolCall {
                tool_name: "navigate".to_owned(),
                arguments: json!({
                    "url": "https://example.org/small",
                    "include_diff": true,
                    "max_diff_nodes": 3
                }),
                trust: TrustLevel::UserDirect,
                tab_id: None,
                actor: None,
                correlation_id: None,
            })
            .expect("bounded navigate should succeed");
        assert_eq!(nav.payload["truncated"], true);
        let total = nav.payload["total_changed_nodes"]
            .as_u64()
            .expect("total_changed_nodes should be u64");
        assert!(total > 3);
        let emitted = nav.payload["semantic_diff"]["added"]
            .as_array()
            .expect("added")
            .len()
            + nav.payload["semantic_diff"]["modified"]
                .as_array()
                .expect("modified")
                .len()
            + nav.payload["semantic_diff"]["removed"]
                .as_array()
                .expect("removed")
                .len();
        assert_eq!(emitted, 3);

        // get_semantic_diff returns cached diff with caller-specified max_diff_nodes
        let cached = orch
            .handle_tool_call(McpToolCall {
                tool_name: "get_semantic_diff".to_owned(),
                arguments: json!({ "max_diff_nodes": 5000 }),
                trust: TrustLevel::UntrustedWebContent,
                tab_id: None,
                actor: None,
                correlation_id: None,
            })
            .expect("get_semantic_diff is ReadOnly and should return cached diff");
        assert_eq!(cached.payload["truncated"], false);
        assert_eq!(cached.payload["total_changed_nodes"], total);

        // get_semantic_diff with refresh: true computes fresh diff against last_graph (now empty)
        let refreshed = orch
            .handle_tool_call(McpToolCall {
                tool_name: "get_semantic_diff".to_owned(),
                arguments: json!({ "refresh": true }),
                trust: TrustLevel::UserDirect,
                tab_id: None,
                actor: None,
                correlation_id: None,
            })
            .expect("get_semantic_diff refresh should succeed");
        assert_eq!(refreshed.payload["changed"], false);
        assert_eq!(refreshed.payload["total_changed_nodes"], 0);
        assert_eq!(refreshed.payload["truncated"], false);

        // Zero-Token Sleep blocks get_semantic_diff
        orch.trigger_human_handoff(TabId(1), HandoffReason::CaptchaDetected, "Solve CAPTCHA");
        assert_eq!(
            orch.handle_tool_call(McpToolCall {
                tool_name: "get_semantic_diff".to_owned(),
                arguments: json!({}),
                trust: TrustLevel::UserDirect,
                tab_id: None,
                actor: None,
                correlation_id: None,
            }),
            Err(AgentError::ZeroTokenSleepActive)
        );
    }

    #[test]
    fn circuit_breaker_detects_two_state_oscillation_and_reseeds_after_resume() {
        let mut orch =
            SharedStateOrchestrator::new(MockWebEngine::new(), ControlMode::AutonomousAgent);

        // Oscillating navigation A -> B -> A -> B trips breaker on the 4th call
        let nav_a = McpToolCall {
            tool_name: "navigate".to_owned(),
            arguments: json!({ "url": "https://example.org/a", "include_diff": false }),
            trust: TrustLevel::UserDirect,
            tab_id: None,
            actor: None,
            correlation_id: None,
        };
        let nav_b = McpToolCall {
            tool_name: "navigate".to_owned(),
            arguments: json!({ "url": "https://example.org/b", "include_diff": false }),
            trust: TrustLevel::UserDirect,
            tab_id: None,
            actor: None,
            correlation_id: None,
        };

        assert!(orch.handle_tool_call(nav_a.clone()).is_ok());
        assert!(orch.handle_tool_call(nav_b.clone()).is_ok());
        assert!(orch.handle_tool_call(nav_a).is_ok());
        let tripped = orch
            .handle_tool_call(nav_b)
            .expect_err("repeating A -> B -> A -> B oscillation must trip breaker");
        assert_eq!(tripped, AgentError::CircuitBreakerTripped);
        assert_eq!(
            orch.pending_elicitation().map(|req| req.reason),
            Some(HandoffReason::CircuitBreakerTripped)
        );

        // After resume_from_human, breaker is re-seeded with current graph so 3 noop_probes trip it
        orch.resume_from_human(None).expect("resume should succeed");
        let probe = McpToolCall {
            tool_name: "noop_probe".to_owned(),
            arguments: json!({}),
            trust: TrustLevel::UserDirect,
            tab_id: None,
            actor: None,
            correlation_id: None,
        };
        assert!(orch.handle_tool_call(probe.clone()).is_ok());
        assert!(orch.handle_tool_call(probe.clone()).is_ok());
        assert_eq!(
            orch.handle_tool_call(probe),
            Err(AgentError::CircuitBreakerTripped)
        );
    }

    #[test]
    fn subscribe_resource_deduplicates_by_uri_even_at_capacity() {
        let mut orch =
            SharedStateOrchestrator::new(MockWebEngine::new(), ControlMode::AutonomousAgent);

        let first = orch
            .subscribe_resource("browser://session/semantic-diff")
            .expect("first subscription should succeed");
        let dup = orch
            .subscribe_resource("browser://session/semantic-diff")
            .expect("duplicate subscription should return existing entry");
        assert_eq!(dup, first);
        assert_eq!(orch.subscriptions.len(), 1);

        // Fill up to MAX_SUBSCRIPTIONS
        for i in 1..MAX_SUBSCRIPTIONS {
            orch.subscribe_resource(&format!("browser://session/topic-{i}"))
                .expect("subscription within cap should succeed");
        }
        assert_eq!(orch.subscriptions.len(), MAX_SUBSCRIPTIONS);

        // Re-subscribing to an existing URI at capacity still succeeds via deduplication
        let dup_at_cap = orch
            .subscribe_resource("browser://session/semantic-diff")
            .expect("duplicate URI at cap should return existing subscription");
        assert_eq!(dup_at_cap, first);
        assert_eq!(orch.subscriptions.len(), MAX_SUBSCRIPTIONS);

        // A genuinely new URI beyond cap is rejected
        assert!(matches!(
            orch.subscribe_resource("browser://session/new-overflow"),
            Err(AgentError::Protocol(_))
        ));
    }

    #[test]
    fn emergency_stop_halts_agent_pauses_subscriptions_and_blocks_calls() {
        let mut orch =
            SharedStateOrchestrator::new(MockWebEngine::new(), ControlMode::AutonomousAgent);
        let sub = orch
            .subscribe_resource("browser://session/semantic-diff")
            .expect("subscription should succeed");
        assert!(!sub.paused_for_human);

        orch.emergency_stop();
        assert!(!orch.handoff().can_emit_agent_updates());
        assert_eq!(
            orch.handoff().state(),
            HandoffState::WaitingForHuman {
                reason: HandoffReason::ManualEmergencyStop,
                previous_mode: ControlMode::AutonomousAgent,
                token_emissions_suspended: true,
            }
        );
        assert!(orch.subscriptions.iter().all(|s| s.paused_for_human));
        assert_eq!(
            orch.pending_elicitation().map(|req| req.reason),
            Some(HandoffReason::ManualEmergencyStop)
        );
        assert_eq!(
            orch.subscribe_resource("browser://session/after-stop"),
            Err(AgentError::ZeroTokenSleepActive)
        );
        assert_eq!(
            orch.handle_tool_call(McpToolCall {
                tool_name: "get_semantic_diff".to_owned(),
                arguments: json!({}),
                trust: TrustLevel::UserDirect,
                tab_id: None,
                actor: None,
                correlation_id: None,
            }),
            Err(AgentError::ZeroTokenSleepActive)
        );

        // Resuming restores AutonomousAgent and unpauses subscriptions
        let resumed = orch.resume_from_human(None).expect("resume should succeed");
        assert_eq!(resumed, ControlMode::AutonomousAgent);
        assert!(orch.handoff().can_emit_agent_updates());
        assert!(orch.subscriptions.iter().all(|s| !s.paused_for_human));
        assert!(orch.pending_elicitation().is_none());
    }

    #[test]
    fn per_tab_isolation_prevents_cross_tab_merkle_root_and_diff_leakage() {
        let mut orch =
            SharedStateOrchestrator::new(MockWebEngine::new(), ControlMode::AutonomousAgent);
        orch.register_tab(TabId(2));

        let bank_resp = orch
            .handle_tool_call(
                McpToolCall {
                    tool_name: "navigate".to_owned(),
                    arguments: json!({ "url": "https://bank.example" }),
                    trust: TrustLevel::UserDirect,
                    tab_id: None,
                    actor: None,
                    correlation_id: None,
                }
                .with_tab_id(TabId(1)),
            )
            .expect("tab 1 navigate should succeed");
        let bank_root_hash = bank_resp.payload["root_hash"].as_u64().unwrap();
        assert_ne!(bank_root_hash, 0);

        let grounding_resp = orch
            .ground(
                GroundingRequest {
                    url: "https://untrusted.example".to_owned(),
                    include_set_of_mark: false,
                    viewport_width: 1280,
                    viewport_height: 720,
                    trust: TrustLevel::UserDirect,
                    tab_id: None,
                }
                .with_tab_id(TabId(2)),
            )
            .expect("tab 2 grounding should succeed");

        assert_ne!(
            grounding_resp.semantic_diff.previous_root_hash,
            bank_root_hash
        );
        assert_eq!(
            grounding_resp.semantic_diff.previous_root_hash,
            SemanticGraph::default().merkle_root_hash()
        );
        assert!(!grounding_resp.semantic_diff.added.is_empty());
        let bundle = grounding_resp
            .normalized_bundle
            .expect("grounding should populate normalized_bundle");
        assert_eq!(bundle.raw.source_uri, "https://untrusted.example");
        assert!(bundle.markdown.contains("untrusted.example"));
    }

    #[test]
    fn cross_origin_navigation_within_same_tab_resets_diff_baseline() {
        let mut orch =
            SharedStateOrchestrator::new(MockWebEngine::new(), ControlMode::AutonomousAgent);

        let bank = orch
            .handle_tool_call(McpToolCall {
                tool_name: "navigate".to_owned(),
                arguments: json!({ "url": "https://bank.example/account" }),
                trust: TrustLevel::UserDirect,
                tab_id: Some(TabId(1)),
                actor: None,
                correlation_id: None,
            })
            .expect("initial bank navigation");
        let bank_hash = bank.payload["root_hash"].as_u64().unwrap();

        // Same origin (different path) diffs against previous bank graph
        let same_origin = orch
            .ground(GroundingRequest {
                url: "https://bank.example/settings".to_owned(),
                include_set_of_mark: false,
                viewport_width: 1280,
                viewport_height: 720,
                trust: TrustLevel::UserDirect,
                tab_id: Some(TabId(1)),
            })
            .expect("same-origin grounding");
        assert_eq!(same_origin.semantic_diff.previous_root_hash, bank_hash);
        let settings_hash = same_origin.semantic_diff.current_root_hash;

        // Cross-origin by port change resets baseline to empty graph
        let diff_port = orch
            .ground(GroundingRequest {
                url: "https://bank.example:8443/settings".to_owned(),
                include_set_of_mark: false,
                viewport_width: 1280,
                viewport_height: 720,
                trust: TrustLevel::UserDirect,
                tab_id: Some(TabId(1)),
            })
            .expect("cross-port grounding");
        assert_ne!(diff_port.semantic_diff.previous_root_hash, settings_hash);
        assert_eq!(
            diff_port.semantic_diff.previous_root_hash,
            SemanticGraph::default().merkle_root_hash()
        );
        assert!(!diff_port.semantic_diff.added.is_empty());

        // Cross-origin by scheme change resets baseline to empty graph
        let port_hash = diff_port.semantic_diff.current_root_hash;
        let diff_scheme = orch
            .ground(GroundingRequest {
                url: "http://bank.example:8443/settings".to_owned(),
                include_set_of_mark: false,
                viewport_width: 1280,
                viewport_height: 720,
                trust: TrustLevel::UserDirect,
                tab_id: Some(TabId(1)),
            })
            .expect("cross-scheme grounding");
        assert_ne!(diff_scheme.semantic_diff.previous_root_hash, port_hash);
        assert_eq!(
            diff_scheme.semantic_diff.previous_root_hash,
            SemanticGraph::default().merkle_root_hash()
        );
    }

    #[test]
    fn closed_or_unknown_tab_id_is_rejected_with_tab_not_found() {
        let mut orch =
            SharedStateOrchestrator::new(MockWebEngine::new(), ControlMode::AutonomousAgent);
        orch.register_tab(TabId(2));

        // Unknown tab rejected across MCP, CDP, and grounding
        assert_eq!(
            orch.handle_tool_call(McpToolCall {
                tool_name: "noop_probe".to_owned(),
                arguments: json!({}),
                trust: TrustLevel::UserDirect,
                tab_id: Some(TabId(99)),
                actor: None,
                correlation_id: None,
            }),
            Err(AgentError::Core(CoreError::TabNotFound(TabId(99))))
        );
        assert_eq!(
            orch.dispatch_cdp(CdpCommand {
                id: 1,
                method: "Page.navigate".to_owned(),
                params: json!({ "url": "https://example.org" }),
                trust: TrustLevel::UserDirect,
                tab_id: Some(TabId(99)),
                actor: None,
                correlation_id: None,
            }),
            Err(AgentError::Core(CoreError::TabNotFound(TabId(99))))
        );
        assert_eq!(
            orch.ground(GroundingRequest {
                url: "https://example.org".to_owned(),
                include_set_of_mark: false,
                viewport_width: 1280,
                viewport_height: 720,
                trust: TrustLevel::UserDirect,
                tab_id: Some(TabId(99)),
            }),
            Err(AgentError::Core(CoreError::TabNotFound(TabId(99))))
        );

        // Close Tab 2 and verify subsequent calls are rejected
        orch.close_tab(TabId(2)).expect("tab 2 should close");
        assert_eq!(
            orch.close_tab(TabId(2)),
            Err(AgentError::Core(CoreError::TabNotFound(TabId(2))))
        );
        assert_eq!(
            orch.handle_tool_call(McpToolCall {
                tool_name: "noop_probe".to_owned(),
                arguments: json!({}),
                trust: TrustLevel::UserDirect,
                tab_id: Some(TabId(2)),
                actor: None,
                correlation_id: None,
            }),
            Err(AgentError::Core(CoreError::TabNotFound(TabId(2))))
        );
    }

    #[test]
    fn circuit_breaker_on_tab_two_emits_elicitation_with_tab_two_id() {
        let mut orch =
            SharedStateOrchestrator::new(MockWebEngine::new(), ControlMode::AutonomousAgent);
        orch.register_tab(TabId(2));

        let probe_tab2 = McpToolCall {
            tool_name: "noop_probe".to_owned(),
            arguments: json!({}),
            trust: TrustLevel::UserDirect,
            tab_id: Some(TabId(2)),
            actor: None,
            correlation_id: None,
        };
        assert!(orch.handle_tool_call(probe_tab2.clone()).is_ok());
        assert!(orch.handle_tool_call(probe_tab2.clone()).is_ok());
        let tripped = orch
            .handle_tool_call(probe_tab2)
            .expect_err("3rd consecutive probe on Tab 2 must trip breaker");
        assert_eq!(tripped, AgentError::CircuitBreakerTripped);

        let elicitation = orch
            .pending_elicitation()
            .expect("elicitation should be recorded");
        assert_eq!(elicitation.tab_id, TabId(2));
        assert_eq!(elicitation.reason, HandoffReason::CircuitBreakerTripped);
    }

    #[test]
    fn extract_origin_normalizes_scheme_host_and_default_ports() {
        assert_eq!(
            extract_origin("https://Bank.Example:443/a"),
            "https://bank.example"
        );
        assert_eq!(
            extract_origin("https://bank.example:8443/a"),
            "https://bank.example:8443"
        );
        assert_eq!(
            extract_origin("http://example.org:80/x"),
            "http://example.org"
        );
        assert_eq!(
            extract_origin("http://example.org:8080/x"),
            "http://example.org:8080"
        );
        assert_eq!(
            extract_origin("https://[2001:db8::1]:443/path"),
            "https://[2001:db8::1]"
        );
        assert_eq!(
            extract_origin("https://[2001:db8::1]:8443/path"),
            "https://[2001:db8::1]:8443"
        );
        assert_eq!(extract_origin("about:blank"), "about:blank");
    }

    #[test]
    fn orchestrator_exposes_drm_diagnostics_in_accessor_mcp_navigate_and_grounding() {
        use web_engine::{
            CompatibilityDiagnostic, CompatibilitySeverity, PureRustWebEngine, WebFeatureCategory,
        };

        // 1. PureRustWebEngine populated with Widevine EME markup exposes DRM diagnostics via diagnostics().
        let mut pure_engine = PureRustWebEngine::new();
        pure_engine.load_html(
            "https://stream.example/watch",
            r#"<html><head><script>navigator.requestMediaKeySystemAccess("com.widevine.alpha", []);</script></head><body><main>Video</main></body></html>"#,
        );
        let pure_orch = SharedStateOrchestrator::new(pure_engine, ControlMode::AutonomousAgent);
        let pure_diags = pure_orch.diagnostics();
        assert!(pure_diags.iter().any(|d| {
            d.category == WebFeatureCategory::ProprietaryDrm
                && d.severity == CompatibilitySeverity::Unsupported
                && d.feature == "com.widevine.alpha"
        }));

        // 2. MockWebEngine with a DRM diagnostic surfaces it in diagnostics(), MCP navigate (both diff modes), and ground().
        let mut mock = MockWebEngine::new();
        mock.push_diagnostic(CompatibilityDiagnostic {
            category: WebFeatureCategory::ProprietaryDrm,
            severity: CompatibilitySeverity::Unsupported,
            feature: "com.widevine.alpha".to_owned(),
            message: "Proprietary Widevine DRM key system is unsupported.".to_owned(),
        });
        let mut orch = SharedStateOrchestrator::new(mock, ControlMode::AutonomousAgent);
        assert_eq!(orch.diagnostics().len(), 1);

        // MCP navigate with include_diff = true
        let nav_with_diff = orch
            .handle_tool_call(McpToolCall {
                tool_name: "navigate".to_owned(),
                arguments: json!({ "url": "https://stream.example/video-1", "include_diff": true }),
                trust: TrustLevel::UserDirect,
                tab_id: None,
                actor: None,
                correlation_id: None,
            })
            .expect("navigate with diff should succeed");
        let diags_with_diff: Vec<CompatibilityDiagnostic> =
            serde_json::from_value(nav_with_diff.payload["compatibility_diagnostics"].clone())
                .expect("compatibility_diagnostics should deserialize");
        assert_eq!(diags_with_diff.len(), 1);
        assert_eq!(
            diags_with_diff[0].category,
            WebFeatureCategory::ProprietaryDrm
        );
        assert_eq!(diags_with_diff[0].feature, "com.widevine.alpha");

        // MCP navigate with include_diff = false
        let nav_no_diff = orch
            .handle_tool_call(McpToolCall {
                tool_name: "navigate".to_owned(),
                arguments: json!({ "url": "https://stream.example/video-2", "include_diff": false }),
                trust: TrustLevel::UserDirect,
                tab_id: None,
                actor: None,
                correlation_id: None,
            })
            .expect("navigate without diff should succeed");
        let diags_no_diff: Vec<CompatibilityDiagnostic> =
            serde_json::from_value(nav_no_diff.payload["compatibility_diagnostics"].clone())
                .expect("compatibility_diagnostics should deserialize when include_diff is false");
        assert_eq!(diags_no_diff.len(), 1);
        assert_eq!(diags_no_diff[0].feature, "com.widevine.alpha");

        // GroundingEndpoint::ground populates GroundingResponse::compatibility_diagnostics
        let grounded = orch
            .ground(GroundingRequest {
                url: "https://stream.example/video-3".to_owned(),
                include_set_of_mark: false,
                viewport_width: 1280,
                viewport_height: 720,
                trust: TrustLevel::UserDirect,
                tab_id: None,
            })
            .expect("grounding should succeed");
        assert_eq!(grounded.compatibility_diagnostics.len(), 1);
        assert_eq!(
            grounded.compatibility_diagnostics[0].category,
            WebFeatureCategory::ProprietaryDrm
        );

        // 3. Clean page without DRM emits empty compatibility_diagnostics.
        let mut clean_orch =
            SharedStateOrchestrator::new(MockWebEngine::new(), ControlMode::AutonomousAgent);
        assert!(clean_orch.diagnostics().is_empty());
        let clean_nav = clean_orch
            .handle_tool_call(McpToolCall::navigate(
                "https://docs.example/plain",
                TrustLevel::UserDirect,
            ))
            .expect("clean navigate should succeed");
        assert_eq!(clean_nav.payload["compatibility_diagnostics"], json!([]));
        let clean_ground = clean_orch
            .ground(GroundingRequest {
                url: "https://docs.example/plain-2".to_owned(),
                include_set_of_mark: false,
                viewport_width: 1280,
                viewport_height: 720,
                trust: TrustLevel::UserDirect,
                tab_id: None,
            })
            .expect("clean grounding should succeed");
        assert!(clean_ground.compatibility_diagnostics.is_empty());
    }

    #[test]
    fn circuit_breaker_trips_despite_ticking_volatile_nodes_and_resets_on_semantic_mutation() {
        use web_engine::{AriaRole, DomMutation, NodeId, SemanticNode};

        let mut mock = MockWebEngine::new();
        mock.navigate("https://clock.example.org/app")
            .expect("nav should succeed");

        // Add a ticking timer node, a polite live region, and a volatile attribute on the button.
        let mut graph = mock.extract_semantic_graph();
        let mut root = graph.nodes[&NodeId(1)].clone();
        root.children.push(NodeId(3));
        root.children.push(NodeId(4));
        graph.upsert_node(root);

        let mut timer = SemanticNode::new(NodeId(3), AriaRole::Generic, "12:00:00");
        timer
            .attributes
            .insert("role".to_owned(), "timer".to_owned());
        graph.upsert_node(timer);

        let mut polite = SemanticNode::new(NodeId(4), AriaRole::Generic, "Active users: 10");
        polite
            .attributes
            .insert("aria-live".to_owned(), "polite".to_owned());
        graph.upsert_node(polite);
        graph.rebuild_hash_cache();
        mock.set_graph(graph);

        let mut orch = SharedStateOrchestrator::new(mock, ControlMode::AutonomousAgent);
        let probe = McpToolCall {
            tool_name: "noop_probe".to_owned(),
            arguments: json!({}),
            trust: TrustLevel::UserDirect,
            tab_id: None,
            actor: None,
            correlation_id: None,
        };

        // Tick 1: volatile timer + style + nonce + polite live region update (no semantic mutation).
        let _ = orch.engine.apply_mutations(vec![
            DomMutation::SetText {
                node_id: NodeId(3),
                text: "12:00:01".to_owned(),
            },
            DomMutation::SetText {
                node_id: NodeId(4),
                text: "Active users: 11".to_owned(),
            },
            DomMutation::SetAttribute {
                node_id: NodeId(2),
                name: "style".to_owned(),
                value: Some("opacity: 0.9".to_owned()),
            },
            DomMutation::SetAttribute {
                node_id: NodeId(2),
                name: "nonce".to_owned(),
                value: Some("nonce-1".to_owned()),
            },
        ]);
        assert!(orch.handle_tool_call(probe.clone()).is_ok());

        // Tick 2: volatile nodes tick again -> still same stability_root_hash (2 repeats).
        let _ = orch.engine.apply_mutations(vec![
            DomMutation::SetText {
                node_id: NodeId(3),
                text: "12:00:02".to_owned(),
            },
            DomMutation::SetAttribute {
                node_id: NodeId(2),
                name: "data-timestamp".to_owned(),
                value: Some("1700000002".to_owned()),
            },
        ]);
        assert!(orch.handle_tool_call(probe.clone()).is_ok());

        // Tick 3: volatile nodes tick again -> 3rd identical stability_root_hash trips breaker!
        let _ = orch.engine.apply_mutations(vec![
            DomMutation::SetText {
                node_id: NodeId(3),
                text: "12:00:03".to_owned(),
            },
            DomMutation::SetAttribute {
                node_id: NodeId(2),
                name: "data-request-id".to_owned(),
                value: Some("req-3".to_owned()),
            },
        ]);
        let tripped = orch
            .handle_tool_call(probe.clone())
            .expect_err("3rd action with only volatile updates must trip circuit breaker");
        assert_eq!(tripped, AgentError::CircuitBreakerTripped);
        assert_eq!(
            orch.pending_elicitation().map(|e| e.reason),
            Some(HandoffReason::CircuitBreakerTripped)
        );
        assert!(!orch.handoff().can_emit_agent_updates());

        // Resume from human and verify a real DomMutation resets the repeat counter.
        orch.resume_from_human(None).expect("resume should succeed");
        assert!(orch.handle_tool_call(probe.clone()).is_ok()); // 1 repeat
        assert!(orch.handle_tool_call(probe.clone()).is_ok()); // 2 repeats

        // Real semantic mutation resets the circuit breaker streak!
        let _ = orch.engine.apply_mutations(vec![DomMutation::SetText {
            node_id: NodeId(2),
            text: "Submitted!".to_owned(),
        }]);
        assert!(
            orch.handle_tool_call(probe.clone()).is_ok(),
            "real semantic DomMutation must reset the 3-action circuit breaker"
        );
        assert!(orch.pending_elicitation().is_none());
    }

    #[test]
    fn rights_policy_gate_blocks_robots_and_tdmrep_across_mcp_cdp_and_grounding() {
        use std::sync::Arc;

        use browser_core::{DEFAULT_RIGHTS_USER_AGENT, OfflineRightsFetcher, OriginRightsBundle};

        let fetcher = OfflineRightsFetcher::new()
            .with_origin(
                "https://blocked.example",
                OriginRightsBundle {
                    robots_txt: Some("User-agent: *\nDisallow: /private/\nAllow: /public/\n".to_owned()),
                    tdmrep_json: Some(
                        r#"[{"location":"/tdm-reserved/","tdm-reservation":1,"tdm-policy":"https://blocked.example/policy"}]"#
                            .to_owned(),
                    ),
                },
            );

        for mode in [
            ControlMode::AutonomousAgent,
            ControlMode::HeadlessGrounding,
            ControlMode::Collaborative,
        ] {
            let evaluator =
                RightsPolicyEvaluator::new(DEFAULT_RIGHTS_USER_AGENT, Arc::new(fetcher.clone()));
            let mut orch = SharedStateOrchestrator::new(MockWebEngine::new(), mode)
                .with_rights_evaluator(evaluator);
            let initial_url = orch.engine.current_url().to_owned();

            // 1. Disallowed robots.txt path blocked across MCP, CDP, and Grounding.
            let mcp_robots_err = orch
                .handle_tool_call(McpToolCall::navigate(
                    "https://blocked.example/private/secret",
                    TrustLevel::UserDirect,
                ))
                .expect_err("MCP navigate must block robots.txt-disallowed path");
            assert!(
                matches!(mcp_robots_err, AgentError::RightsOptOutBlocked { .. }),
                "expected RightsOptOutBlocked for MCP robots.txt in {mode:?}, got {mcp_robots_err:?}"
            );

            let cdp_robots_err = orch
                .dispatch_cdp(CdpCommand {
                    id: 10,
                    method: "Page.navigate".to_owned(),
                    params: json!({ "url": "https://blocked.example/private/secret" }),
                    trust: TrustLevel::UserDirect,
                    tab_id: None,
                    actor: None,
                    correlation_id: None,
                })
                .expect_err("CDP Page.navigate must block robots.txt-disallowed path");
            assert!(
                matches!(cdp_robots_err, AgentError::RightsOptOutBlocked { .. }),
                "expected RightsOptOutBlocked for CDP robots.txt in {mode:?}, got {cdp_robots_err:?}"
            );

            let ground_robots_err = orch
                .ground(GroundingRequest {
                    url: "https://blocked.example/private/secret".to_owned(),
                    include_set_of_mark: false,
                    viewport_width: 1280,
                    viewport_height: 720,
                    trust: TrustLevel::UserDirect,
                    tab_id: None,
                })
                .expect_err("GroundingEndpoint::ground must block robots.txt-disallowed path");
            assert!(
                matches!(ground_robots_err, AgentError::RightsOptOutBlocked { .. }),
                "expected RightsOptOutBlocked for ground robots.txt in {mode:?}, got {ground_robots_err:?}"
            );

            // 2. TDM-reserved path blocked across MCP, CDP, and Grounding.
            let mcp_tdm_err = orch
                .handle_tool_call(McpToolCall::navigate(
                    "https://blocked.example/tdm-reserved/article",
                    TrustLevel::UserDirect,
                ))
                .expect_err("MCP navigate must block tdmrep.json-reserved path");
            assert!(matches!(
                mcp_tdm_err,
                AgentError::RightsOptOutBlocked { .. }
            ));

            let cdp_tdm_err = orch
                .dispatch_cdp(CdpCommand {
                    id: 11,
                    method: "Page.navigate".to_owned(),
                    params: json!({ "url": "https://blocked.example/tdm-reserved/article" }),
                    trust: TrustLevel::UserDirect,
                    tab_id: None,
                    actor: None,
                    correlation_id: None,
                })
                .expect_err("CDP Page.navigate must block tdmrep.json-reserved path");
            assert!(matches!(
                cdp_tdm_err,
                AgentError::RightsOptOutBlocked { .. }
            ));

            let ground_tdm_err = orch
                .ground(GroundingRequest {
                    url: "https://blocked.example/tdm-reserved/article".to_owned(),
                    include_set_of_mark: false,
                    viewport_width: 1280,
                    viewport_height: 720,
                    trust: TrustLevel::UserDirect,
                    tab_id: None,
                })
                .expect_err("GroundingEndpoint::ground must block tdmrep.json-reserved path");
            assert!(matches!(
                ground_tdm_err,
                AgentError::RightsOptOutBlocked { .. }
            ));

            // Engine never navigated to any blocked URL.
            assert_eq!(orch.engine.current_url(), initial_url);

            // 3. Permitted path succeeds across MCP, CDP, and Grounding.
            let mcp_ok = orch
                .handle_tool_call(McpToolCall::navigate(
                    "https://blocked.example/public/docs",
                    TrustLevel::UserDirect,
                ))
                .expect("permitted path must succeed via MCP");
            assert!(mcp_ok.success);

            let cdp_ok = orch
                .dispatch_cdp(CdpCommand {
                    id: 12,
                    method: "Page.navigate".to_owned(),
                    params: json!({ "url": "https://blocked.example/public/api" }),
                    trust: TrustLevel::UserDirect,
                    tab_id: None,
                    actor: None,
                    correlation_id: None,
                })
                .expect("permitted path must succeed via CDP");
            assert_eq!(cdp_ok.result["url"], "https://blocked.example/public/api");

            let ground_ok = orch
                .ground(GroundingRequest {
                    url: "https://blocked.example/public/guide".to_owned(),
                    include_set_of_mark: false,
                    viewport_width: 1280,
                    viewport_height: 720,
                    trust: TrustLevel::UserDirect,
                    tab_id: None,
                })
                .expect("permitted path must succeed via GroundingEndpoint");
            assert_eq!(ground_ok.url, "https://blocked.example/public/guide");
        }
    }

    #[test]
    fn grounding_blocks_when_normalized_bundle_carries_noai_or_tdm_reservation() {
        use file_normalizer::{MediaManifestEntry, NormalizedBundle, NormalizerError};

        struct RightsInjectingNormalizer {
            rights: RightsMetadata,
        }

        impl DocumentNormalizer for RightsInjectingNormalizer {
            fn supports_mime(&self, mime_type: &str) -> bool {
                PlainTextNormalizer.supports_mime(mime_type)
            }

            fn normalize(
                &self,
                input: &NormalizationInput,
            ) -> Result<NormalizedBundle, NormalizerError> {
                let mut bundle = PlainTextNormalizer.normalize(input)?;
                bundle.images.push(MediaManifestEntry {
                    uri: "https://example.org/hero.png".to_owned(),
                    alt_text: Some("Hero".to_owned()),
                    mime_type: "image/png".to_owned(),
                });
                bundle.rights_metadata = Some(self.rights.clone());
                Ok(bundle)
            }
        }

        // 1. `noai` blocks GroundingResponse fail-closed.
        let mut noai_meta = RightsMetadata::default();
        noai_meta.apply_meta_tag("robots", "noai", browser_core::DEFAULT_RIGHTS_USER_AGENT);
        let mut orch =
            SharedStateOrchestrator::new(MockWebEngine::new(), ControlMode::HeadlessGrounding)
                .with_normalizer(RightsInjectingNormalizer { rights: noai_meta });
        let err = orch
            .ground(GroundingRequest {
                url: "https://publisher.example/noai-article".to_owned(),
                include_set_of_mark: false,
                viewport_width: 1280,
                viewport_height: 720,
                trust: TrustLevel::UserDirect,
                tab_id: None,
            })
            .expect_err("bundle with noai rights_metadata must fail closed");
        assert!(
            matches!(err, AgentError::RightsOptOutBlocked { ref reason } if reason.contains("noai")),
            "expected RightsOptOutBlocked mentioning noai, got {err:?}"
        );

        // 2. `tdm-reservation=1` blocks GroundingResponse fail-closed.
        let mut tdm_meta = RightsMetadata::default();
        tdm_meta.apply_meta_tag(
            "tdm-reservation",
            "1",
            browser_core::DEFAULT_RIGHTS_USER_AGENT,
        );
        let mut orch =
            SharedStateOrchestrator::new(MockWebEngine::new(), ControlMode::HeadlessGrounding)
                .with_normalizer(RightsInjectingNormalizer { rights: tdm_meta });
        let err = orch
            .ground(GroundingRequest {
                url: "https://publisher.example/tdm-article".to_owned(),
                include_set_of_mark: false,
                viewport_width: 1280,
                viewport_height: 720,
                trust: TrustLevel::UserDirect,
                tab_id: None,
            })
            .expect_err("bundle with tdm-reservation=1 rights_metadata must fail closed");
        assert!(
            matches!(err, AgentError::RightsOptOutBlocked { ref reason } if reason.contains("tdm-reservation=1")),
            "expected RightsOptOutBlocked mentioning tdm-reservation=1, got {err:?}"
        );

        // 3. `noimageai` permits text grounding but redacts bundle images.
        let mut noimageai_meta = RightsMetadata::default();
        noimageai_meta.apply_meta_tag(
            "robots",
            "noimageai",
            browser_core::DEFAULT_RIGHTS_USER_AGENT,
        );
        let mut orch =
            SharedStateOrchestrator::new(MockWebEngine::new(), ControlMode::HeadlessGrounding)
                .with_normalizer(RightsInjectingNormalizer {
                    rights: noimageai_meta,
                });
        let resp = orch
            .ground(GroundingRequest {
                url: "https://publisher.example/gallery".to_owned(),
                include_set_of_mark: false,
                viewport_width: 1280,
                viewport_height: 720,
                trust: TrustLevel::UserDirect,
                tab_id: None,
            })
            .expect("noimageai should allow textual grounding");
        let bundle = resp
            .normalized_bundle
            .expect("normalized_bundle should be present");
        assert!(
            bundle.images.is_empty(),
            "noimageai must redact normalized_bundle images"
        );
    }

    #[test]
    fn human_gui_mode_is_never_blocked_by_robots_or_tdm_opt_outs() {
        use std::sync::Arc;

        use browser_core::{DEFAULT_RIGHTS_USER_AGENT, OfflineRightsFetcher, OriginRightsBundle};

        let fetcher = OfflineRightsFetcher::new().with_origin(
            "https://publisher.example",
            OriginRightsBundle {
                robots_txt: Some("User-agent: *\nDisallow: /\n".to_owned()),
                tdmrep_json: Some(r#"[{"location":"/","tdm-reservation":1}]"#.to_owned()),
            },
        );
        let evaluator = RightsPolicyEvaluator::new(DEFAULT_RIGHTS_USER_AGENT, Arc::new(fetcher));
        let mut orch = SharedStateOrchestrator::new(MockWebEngine::new(), ControlMode::HumanGui);
        orch.set_rights_evaluator(evaluator);

        let mut noai_meta = RightsMetadata::default();
        noai_meta.apply_meta_tag("robots", "noai", DEFAULT_RIGHTS_USER_AGENT);
        assert_eq!(
            orch.evaluate_rights_for_url("https://publisher.example/article", Some(&noai_meta)),
            RightsDecision::Allow
        );

        let landed = orch
            .navigate_human("https://publisher.example/article", None)
            .expect(
                "interactive HumanGui navigation must not be blocked by robots.txt/tdmrep.json",
            );
        assert_eq!(landed, "https://publisher.example/article");
        assert_eq!(
            orch.engine.current_url(),
            "https://publisher.example/article"
        );

        // Switching to AutonomousAgent and attempting automated grounding of the same URL blocks.
        orch.switch_control_mode(ControlMode::AutonomousAgent);
        let err = orch
            .ground(GroundingRequest {
                url: "https://publisher.example/article".to_owned(),
                include_set_of_mark: false,
                viewport_width: 1280,
                viewport_height: 720,
                trust: TrustLevel::UserDirect,
                tab_id: None,
            })
            .expect_err("automated grounding must still block opted-out URL after HumanGui browse");
        assert!(matches!(err, AgentError::RightsOptOutBlocked { .. }));
    }

    #[test]
    fn byok_tool_classifications_and_default_vault_config() {
        assert_eq!(
            classify_mcp_tool("list_byok_providers"),
            ActionSensitivity::ReadOnly
        );
        assert_eq!(
            classify_mcp_tool("request_byok_credential"),
            ActionSensitivity::CredentialAccess
        );
        assert_eq!(
            classify_mcp_tool("use_byok_key"),
            ActionSensitivity::CredentialAccess
        );

        let orch = SharedStateOrchestrator::new(MockWebEngine::new(), ControlMode::AutonomousAgent);
        assert!(orch.vault_config().is_empty());
    }
}
