//! Runtime-agnostic, sans-I/O governance core shared by [`crate::SharedStateOrchestrator`]
//! and [`crate::AsyncSharedStateOrchestrator`].
//!
//! All policy evaluation, AI disclosure resolution, lifecycle hook dispatch, `SKILL.md`
//! registry lookup, MCP `2026-07-28` handoff ticket and subscription event ledgers,
//! taint-firewall gating, rights evaluation, WASI/terminal sandbox mediation, semantic diff
//! computation, and anti-loop circuit-breaker transitions live here so sync and async
//! orchestrators share a single source of truth with zero duplicated pipelines.

use std::collections::{BTreeMap, VecDeque};
use std::sync::Arc;

use browser_core::{
    ActionActorSegment, ActionLogAnalyzer, ActionLogAnalyzerConfig, ActionLogFileFormat,
    ActionLogFilter, ActionOutcome, ActionRiskLevel, ActionSensitivity, ActionSeverity,
    ActorIdentity, AgentConfig, AgentDisclosure, AntiLoopCircuitBreaker, AuditEventKind,
    AuditOutcome, AuditRecord, AuditSink, BrowserActionLogEntry, BrowserActionLogStore,
    ByokProviderRef, CircuitBreakerStatus, ControlMode, CoreError,
    DEFAULT_TERMINAL_OUTPUT_CAP_BYTES, DEFAULT_TERMINAL_TIMEOUT_MS, DefaultTaintFirewall,
    DeviceFormFactor, DisabledTerminalBackend, GrantDuration, HandoffReason, HandoffResolution,
    HandoffState, HookDecision, InMemoryAuditSink, InMemoryHookBus, InMemorySkillRegistry,
    LifecycleEvent, LlmProviderId, MerkleCircuitBreaker, NavigationPolicy,
    PolicyCheckingWasiSandbox, PreAuthorizationScope, PreAuthorizationStore, RightsDecision,
    RightsMetadata, RightsPolicyEvaluator, SandboxDecision, SandboxExecutionPolicy, SkillRegistry,
    TabId, TaintDecision, TaintFirewall, TerminalBackend, TerminalCommandRequest,
    TerminalCommandResult, TrustLevel, ValidatedUrl, VaultConfig, WasiExecutionRequest,
    WasiResourceLimits, WasiSandbox, redact_sensitive_text,
};
use file_normalizer::{
    DocumentNormalizer, NormalizationInput, NormalizedBundle, PlainTextNormalizer,
};
use serde_json::json;
use web_engine::{CompatibilityDiagnostic, SemanticDiff, SemanticGraph, SetOfMarkOverlay};

use crate::multi_agent_bridge::{
    BridgeChannelId, BridgeError, BridgeMessageRequest, DEFAULT_MAX_HISTORY_MESSAGES,
    HumanInspectionPolicy, HumanInterventionAction, MultiAgentBridge, ParticipantDescriptor,
};
use crate::protocol::{
    AgentError, CdpCommand, CdpResponse, ClientCapabilities, GroundingRequest, GroundingResponse,
    HandoffTicket, InputRequestDescriptor, InputRequestMode, MAX_HANDOFF_WAIT_CAP_SECS,
    McpToolCall, McpToolOutcome, McpToolResponse, SubscriptionEvent, SubscriptionFilter,
};
use crate::rollback::{
    ActionActor, ActionCheckpointId, ActionRollbackJournal, ActionSnapshot, RollbackError,
    RollbackNotice, RollbackReceipt,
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
    let Some(id) = handoff_id else {
        return Err(AgentError::Protocol(
            "handoff_workspace_delete requires `handoff_id` or `clear_all: true`".to_owned(),
        ));
    };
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

pub(crate) fn validate_resource_uri_prefix(prefix: &str) -> Result<(), AgentError> {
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

pub(crate) fn parse_capped_wait_secs(arguments: &serde_json::Value) -> Result<u64, AgentError> {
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

pub(crate) const fn handoff_reason_slug(reason: HandoffReason) -> &'static str {
    match reason {
        HandoffReason::CaptchaDetected => "captcha",
        HandoffReason::TwoFactorAuth => "two_factor_auth",
        HandoffReason::PaymentConfirmation => "payment_confirmation",
        HandoffReason::CircuitBreakerTripped => "circuit_breaker",
        HandoffReason::ManualEmergencyStop => "emergency_stop",
        HandoffReason::UserRequested => "user_requested",
    }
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
    let module_bytes = match arguments.get("module_bytes") {
        None | Some(serde_json::Value::Null) => Vec::new(),
        Some(value) => {
            let encoded = value.as_str().ok_or_else(|| {
                AgentError::Protocol("`module_bytes` must be a base64-encoded string".to_owned())
            })?;
            crate::wasi_runtime::decode_base64_bounded(
                encoded,
                crate::wasi_runtime::DEFAULT_MAX_WASM_MODULE_BYTES,
            )
            .map_err(|err| AgentError::Protocol(format!("invalid base64 `module_bytes`: {err}")))?
        }
    };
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
    request.module_bytes = module_bytes;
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
        | "pre_auth_check"
        | "handoff_status"
        | "resume_handoff" => ActionSensitivity::ReadOnly,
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

/// Immutable or interior-mutable governance services shared without requiring a write lock.
pub(crate) struct GovernanceServices {
    pub config: AgentConfig,
    pub audit_sink: Arc<dyn AuditSink>,
    pub multi_agent_bridge: MultiAgentBridge,
    pub session_handoff_workspace: SessionHandoffWorkspace,
    pub action_log: BrowserActionLogStore,
    pub pre_auth_store: PreAuthorizationStore,
}

impl GovernanceServices {
    pub(crate) fn new(config: AgentConfig) -> Self {
        let audit_sink: Arc<dyn AuditSink> = Arc::new(InMemoryAuditSink::default());
        let multi_agent_bridge = MultiAgentBridge::with_audit_sink(
            HumanInspectionPolicy::default(),
            Arc::clone(&audit_sink),
        );
        Self {
            config,
            audit_sink,
            multi_agent_bridge,
            session_handoff_workspace: SessionHandoffWorkspace::new(),
            action_log: BrowserActionLogStore::new(),
            pre_auth_store: PreAuthorizationStore::new(),
        }
    }

    pub(crate) fn set_audit_sink<S: AuditSink + 'static>(&mut self, sink: S) {
        self.set_audit_sink_arc(Arc::new(sink));
    }

    pub(crate) fn set_audit_sink_arc(&mut self, sink: Arc<dyn AuditSink>) {
        self.multi_agent_bridge.set_audit_sink(Arc::clone(&sink));
        self.audit_sink = sink;
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn record_audit(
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
}

/// Per-tab semantic baseline, circuit breaker, and rollback notice state shared by both
/// synchronous and asynchronous orchestrators.
pub(crate) struct TabGovernanceState {
    pub last_url: Option<String>,
    pub last_origin: Option<String>,
    pub last_graph: Option<SemanticGraph>,
    pub last_diff: Option<SemanticDiff>,
    pub circuit_breaker: MerkleCircuitBreaker,
    pub pending_rollback_notice: Option<RollbackNotice>,
}

impl TabGovernanceState {
    pub(crate) fn new_blank(max_repeats: u32) -> Self {
        let mut circuit_breaker = MerkleCircuitBreaker::new(max_repeats);
        let _ = circuit_breaker.record_action_hash(SemanticGraph::default().stability_root_hash());
        Self {
            last_url: None,
            last_origin: None,
            last_graph: None,
            last_diff: None,
            circuit_breaker,
            pending_rollback_notice: None,
        }
    }

    pub(crate) fn with_initial(url: String, graph: SemanticGraph, max_repeats: u32) -> Self {
        let origin = extract_origin(&url);
        let mut circuit_breaker = MerkleCircuitBreaker::new(max_repeats);
        let _ = circuit_breaker.record_action_hash(graph.stability_root_hash());
        Self {
            last_url: if url.is_empty() { None } else { Some(url) },
            last_origin: if origin.is_empty() {
                None
            } else {
                Some(origin)
            },
            last_graph: Some(graph),
            last_diff: None,
            circuit_breaker,
            pending_rollback_notice: None,
        }
    }

    pub(crate) fn url_str(&self) -> &str {
        self.last_url.as_deref().unwrap_or("")
    }

    pub(crate) fn origin_str(&self) -> &str {
        self.last_origin.as_deref().unwrap_or("")
    }

    pub(crate) fn graph_or_default(&self) -> SemanticGraph {
        self.last_graph.clone().unwrap_or_default()
    }

    pub(crate) fn snapshot_current(&self) -> ActionSnapshot {
        ActionSnapshot::from_graph(
            self.last_url.clone().unwrap_or_default(),
            self.last_origin.clone().unwrap_or_default(),
            self.last_graph.clone().unwrap_or_default(),
        )
    }

    pub(crate) fn compute_diff(&self, new_origin: &str, current: &SemanticGraph) -> SemanticDiff {
        let reset_baseline = self.last_origin.as_deref() != Some(new_origin)
            || self.last_origin.as_deref().is_none_or(str::is_empty);
        if reset_baseline {
            SemanticGraph::default().diff(current)
        } else {
            self.last_graph.as_ref().map_or_else(
                || SemanticGraph::default().diff(current),
                |g| g.diff(current),
            )
        }
    }

    pub(crate) fn compute_root_hash_change(
        &self,
        new_origin: &str,
        current: &SemanticGraph,
    ) -> (u64, bool) {
        let reset_baseline = self.last_origin.as_deref() != Some(new_origin)
            || self.last_origin.as_deref().is_none_or(str::is_empty);
        let previous_root_hash = if reset_baseline {
            SemanticGraph::default().merkle_root_hash()
        } else {
            self.last_graph.as_ref().map_or_else(
                || SemanticGraph::default().merkle_root_hash(),
                SemanticGraph::merkle_root_hash,
            )
        };
        let current_root_hash = current.merkle_root_hash();
        (current_root_hash, previous_root_hash != current_root_hash)
    }

    pub(crate) fn commit_navigation(
        &mut self,
        current_url: String,
        new_origin: String,
        current_graph: SemanticGraph,
        diff: Option<SemanticDiff>,
    ) -> ActionSnapshot {
        let pre_snapshot = self.snapshot_current();
        self.last_url = if current_url.is_empty() {
            None
        } else {
            Some(current_url)
        };
        self.last_origin = if new_origin.is_empty() {
            None
        } else {
            Some(new_origin)
        };
        self.last_graph = Some(current_graph);
        self.last_diff = diff;
        pre_snapshot
    }

    pub(crate) fn apply_rollback_receipt(&mut self, receipt: &RollbackReceipt) {
        let restored_graph = receipt
            .restored_snapshot
            .semantic_graph
            .clone()
            .unwrap_or_else(|| SemanticGraph::new(&receipt.target_url, ""));
        let restored_stability_hash = receipt.restored_snapshot.stability_root_hash;
        let notice = RollbackNotice::from_receipt(receipt);

        self.last_url = if receipt.target_url.is_empty() {
            None
        } else {
            Some(receipt.target_url.clone())
        };
        self.last_origin = if receipt.restored_snapshot.origin.is_empty() {
            None
        } else {
            Some(receipt.restored_snapshot.origin.clone())
        };
        self.last_graph = Some(restored_graph);
        self.last_diff = None;
        self.circuit_breaker.reset();
        let _ = self
            .circuit_breaker
            .record_action_hash(restored_stability_hash);
        self.pending_rollback_notice = Some(notice);
    }

    pub(crate) fn reset_circuit_breaker(&mut self) {
        let seed_hash = self.last_graph.as_ref().map_or_else(
            || SemanticGraph::default().stability_root_hash(),
            SemanticGraph::stability_root_hash,
        );
        self.circuit_breaker.reset();
        let _ = self.circuit_breaker.record_action_hash(seed_hash);
        self.last_diff = None;
    }
}

/// Internal active handoff ticket paired with the pre-handoff semantic baseline.
pub(crate) struct ActiveHandoffEntry {
    pub ticket: HandoffTicket,
    pub pre_handoff_origin: String,
    pub pre_handoff_graph: SemanticGraph,
}

/// Completed handoff record awaiting one-time `resume_handoff` correlation.
pub(crate) struct CompletedHandoffRecord {
    pub ticket: HandoffTicket,
    pub url: String,
    pub semantic_diff: Option<SemanticDiff>,
}

/// Instruction emitted by [`GovernanceCore`] when a policy gate, lifecycle hook, sandbox rule,
/// or circuit breaker requires the orchestrator to transition into [`HandoffState::WaitingForHuman`].
pub(crate) struct HandoffTriggerRequest {
    pub tab_id: TabId,
    pub reason: HandoffReason,
    pub prompt: String,
    pub actor: Option<ActorIdentity>,
    pub correlation_id: Option<String>,
}

/// Result of a sans-I/O governance check that may either succeed, fail directly, or require a
/// human handoff transition before returning an [`AgentError`].
pub(crate) enum GateOutcome<T> {
    Proceed(T),
    Reject {
        error: AgentError,
        trigger_handoff: Option<HandoffTriggerRequest>,
    },
}

/// Validated pre-I/O state for an MCP `navigate` call.
pub(crate) struct PreparedNavigate {
    pub validated_url: ValidatedUrl,
    pub include_diff: bool,
    pub max_diff_nodes: usize,
    pub mode: ControlMode,
}

/// Validated pre-I/O state for an MCP `get_semantic_diff` call.
pub(crate) struct PreparedSemanticDiff {
    pub refresh: bool,
    pub max_diff_nodes: usize,
}

/// Validated pre-I/O state for a CDP `Page.navigate` command.
pub(crate) struct PreparedCdpNavigate {
    pub command_id: u64,
    pub validated_url: ValidatedUrl,
    pub mode: ControlMode,
}

/// Validated pre-I/O state for a headless grounding request.
pub(crate) struct PreparedGround {
    pub validated_url: ValidatedUrl,
    pub include_set_of_mark: bool,
    pub viewport_width: u32,
    pub viewport_height: u32,
    pub mode: ControlMode,
}

/// Post-navigation state computed during grounding before optional SoM/diagnostics capture.
pub(crate) struct CommittedGroundNav {
    pub current_url: String,
    pub diff: SemanticDiff,
    pub normalized_bundle: Option<NormalizedBundle>,
}

/// Outcome of executing a sans-I/O MCP tool through [`GovernanceCore`].
pub(crate) enum SansIoToolOutcome {
    /// Tool completed with a response.
    Response(McpToolResponse),
    /// Tool was rejected, optionally requesting a human handoff transition.
    Reject {
        error: AgentError,
        trigger_handoff: Option<HandoffTriggerRequest>,
    },
    /// Tool requires engine I/O (`navigate`, `get_semantic_diff`, `noop_probe`) or tab-specific
    /// orchestrator handling (`list_action_checkpoints`, `rollback_agent_steps`).
    NeedsEngineOrTab,
}

/// Runtime-agnostic sans-I/O governance state shared by synchronous and asynchronous orchestrators.
pub(crate) struct GovernanceCore {
    pub taint_firewall: Arc<dyn TaintFirewall>,
    pub navigation_policy: NavigationPolicy,
    pub rights_evaluator: Arc<RightsPolicyEvaluator>,
    pub normalizer: Arc<dyn DocumentNormalizer>,
    pub hook_bus: InMemoryHookBus,
    pub skill_registry: InMemorySkillRegistry,
    pub skills_enabled: bool,
    pub vault_config: VaultConfig,
    pub device_form_factor: DeviceFormFactor,
    pub sandbox_policy: SandboxExecutionPolicy,
    pub wasi_sandbox: Arc<dyn WasiSandbox>,
    pub custom_wasi_sandbox: bool,
    pub terminal_backend: Arc<dyn TerminalBackend>,
    pub client_capabilities: ClientCapabilities,
    pub active_handoff_tickets: BTreeMap<TabId, ActiveHandoffEntry>,
    pub completed_handoffs: BTreeMap<String, CompletedHandoffRecord>,
    pub completed_handoff_order: VecDeque<String>,
    pub next_handoff_id: u64,
    pub subscription_events: VecDeque<SubscriptionEvent>,
}

impl GovernanceCore {
    pub(crate) fn new<F: TaintFirewall + 'static>(
        taint_firewall: F,
        navigation_policy: NavigationPolicy,
        config: &AgentConfig,
    ) -> Self {
        let mut skill_registry = InMemorySkillRegistry::new();
        if config.skills_enabled {
            let _ = browser_core::register_builtin_modern_web_guidance(&mut skill_registry);
        }
        Self {
            taint_firewall: Arc::new(taint_firewall),
            navigation_policy,
            rights_evaluator: Arc::new(RightsPolicyEvaluator::default()),
            normalizer: Arc::new(PlainTextNormalizer),
            hook_bus: InMemoryHookBus::with_enabled(config.hooks_enabled),
            skill_registry,
            skills_enabled: config.skills_enabled,
            vault_config: VaultConfig::default(),
            device_form_factor: DeviceFormFactor::Desktop,
            sandbox_policy: SandboxExecutionPolicy::default(),
            wasi_sandbox: Arc::new(PolicyCheckingWasiSandbox::with_noop(
                DeviceFormFactor::Desktop,
                SandboxExecutionPolicy::default(),
            )),
            custom_wasi_sandbox: false,
            terminal_backend: Arc::new(DisabledTerminalBackend),
            client_capabilities: ClientCapabilities::default(),
            active_handoff_tickets: BTreeMap::new(),
            completed_handoffs: BTreeMap::new(),
            completed_handoff_order: VecDeque::new(),
            next_handoff_id: 1,
            subscription_events: VecDeque::new(),
        }
    }

    pub(crate) fn with_default_policies(config: &AgentConfig) -> Self {
        Self::new(
            DefaultTaintFirewall::new(true),
            NavigationPolicy::default(),
            config,
        )
    }

    pub(crate) fn set_device_form_factor(&mut self, form_factor: DeviceFormFactor) {
        self.device_form_factor = form_factor;
        if !self.custom_wasi_sandbox {
            self.wasi_sandbox = Arc::new(PolicyCheckingWasiSandbox::with_noop(
                self.device_form_factor,
                self.sandbox_policy,
            ));
        }
    }

    pub(crate) fn set_sandbox_policy(&mut self, policy: SandboxExecutionPolicy) {
        self.sandbox_policy = policy;
        if !self.custom_wasi_sandbox {
            self.wasi_sandbox = Arc::new(PolicyCheckingWasiSandbox::with_noop(
                self.device_form_factor,
                self.sandbox_policy,
            ));
        }
    }

    pub(crate) fn set_normalizer_arc(&mut self, normalizer: Arc<dyn DocumentNormalizer>) {
        self.normalizer = normalizer;
    }

    pub(crate) fn set_wasi_sandbox<W: WasiSandbox + 'static>(&mut self, sandbox: W) {
        self.set_wasi_sandbox_arc(Arc::new(sandbox));
    }

    pub(crate) fn set_wasi_sandbox_arc(&mut self, sandbox: Arc<dyn WasiSandbox>) {
        self.wasi_sandbox = sandbox;
        self.custom_wasi_sandbox = true;
    }

    pub(crate) fn set_terminal_backend<T: TerminalBackend + 'static>(&mut self, backend: T) {
        self.set_terminal_backend_arc(Arc::new(backend));
    }

    pub(crate) fn set_terminal_backend_arc(&mut self, backend: Arc<dyn TerminalBackend>) {
        self.terminal_backend = backend;
    }

    /// Resolves outbound AI [`AgentDisclosure`] metadata for a [`HandoffState`].
    #[must_use]
    pub(crate) fn agent_disclosure_for_state(state: HandoffState) -> Option<AgentDisclosure> {
        match state {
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

    pub(crate) fn validate_navigation_url(&self, raw: &str) -> Result<ValidatedUrl, AgentError> {
        self.navigation_policy
            .validate_url(raw)
            .map_err(|err| match err {
                CoreError::NavigationBlocked(reason) => AgentError::NavigationBlocked(reason),
                other => AgentError::Core(other),
            })
    }

    pub(crate) fn evaluate_rights_for_url(
        &self,
        url: &str,
        mode: ControlMode,
        page_metadata: Option<&RightsMetadata>,
    ) -> RightsDecision {
        self.rights_evaluator.evaluate_url(url, mode, page_metadata)
    }

    pub(crate) fn enforce_rights_policy(
        &self,
        url: &str,
        mode: ControlMode,
        page_metadata: Option<&RightsMetadata>,
    ) -> Result<RightsDecision, AgentError> {
        match self.evaluate_rights_for_url(url, mode, page_metadata) {
            RightsDecision::BlockAutomatedIngestion { reason } => {
                Err(AgentError::RightsOptOutBlocked { reason })
            }
            decision => Ok(decision),
        }
    }

    pub(crate) fn resolve_byok_provider(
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

    pub(crate) fn evaluate_taint_policy(
        &self,
        services: &GovernanceServices,
        trust: TrustLevel,
        sensitivity: ActionSensitivity,
        tab_id: TabId,
        actor: &ActorIdentity,
        correlation_id: Option<&str>,
    ) -> GateOutcome<()> {
        match self.taint_firewall.evaluate(trust, sensitivity) {
            TaintDecision::Allow => {
                services.record_audit(
                    actor.clone(),
                    trust,
                    correlation_id,
                    Some(tab_id),
                    AuditEventKind::TaintDecision,
                    AuditOutcome::Allowed,
                    format!("taint firewall allowed {sensitivity:?}"),
                );
                GateOutcome::Proceed(())
            }
            TaintDecision::Deny { reason } => {
                services.record_audit(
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
                GateOutcome::Reject {
                    error: AgentError::TaintDenied(reason),
                    trigger_handoff: None,
                }
            }
            TaintDecision::RequireHumanApproval { reason } => {
                services.record_audit(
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
                GateOutcome::Reject {
                    error: AgentError::HumanApprovalRequired(reason.clone()),
                    trigger_handoff: Some(HandoffTriggerRequest {
                        tab_id,
                        reason: handoff_reason,
                        prompt: reason,
                        actor: Some(actor.clone()),
                        correlation_id: correlation_id.map(str::to_owned),
                    }),
                }
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn dispatch_hook(
        &self,
        services: &GovernanceServices,
        can_emit: bool,
        event: LifecycleEvent,
        tab_id: TabId,
        actor: &ActorIdentity,
        trust: TrustLevel,
        correlation_id: Option<&str>,
    ) -> GateOutcome<()> {
        if !can_emit {
            return GateOutcome::Reject {
                error: AgentError::ZeroTokenSleepActive,
                trigger_handoff: None,
            };
        }
        match self.hook_bus.dispatch(&event) {
            HookDecision::Continue => GateOutcome::Proceed(()),
            HookDecision::Block { reason } => {
                services.record_audit(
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
                GateOutcome::Reject {
                    error: AgentError::HookBlocked(reason),
                    trigger_handoff: None,
                }
            }
            HookDecision::RequireHumanApproval { reason } => {
                services.record_audit(
                    actor.clone(),
                    trust,
                    correlation_id,
                    Some(tab_id),
                    AuditEventKind::HookBlock,
                    AuditOutcome::HumanApprovalRequired,
                    format!("lifecycle hook required human approval: {reason}"),
                );
                GateOutcome::Reject {
                    error: AgentError::HumanApprovalRequired(reason.clone()),
                    trigger_handoff: Some(HandoffTriggerRequest {
                        tab_id,
                        reason: HandoffReason::UserRequested,
                        prompt: reason,
                        actor: Some(actor.clone()),
                        correlation_id: correlation_id.map(str::to_owned),
                    }),
                }
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn record_circuit_breaker(
        &self,
        services: &GovernanceServices,
        tab_id: TabId,
        tab_state: &mut TabGovernanceState,
        stability_hash: u64,
        actor: &ActorIdentity,
        trust: TrustLevel,
        correlation_id: Option<&str>,
    ) -> GateOutcome<()> {
        let status = tab_state.circuit_breaker.record_action_hash(stability_hash);
        if let CircuitBreakerStatus::Tripped {
            consecutive_no_op_actions,
        } = status
        {
            services.record_audit(
                actor.clone(),
                trust,
                correlation_id,
                Some(tab_id),
                AuditEventKind::CircuitBreakerTrip,
                AuditOutcome::HumanApprovalRequired,
                format!(
                    "circuit breaker tripped after {consecutive_no_op_actions} consecutive non-mutating actions (root_hash={stability_hash})"
                ),
            );
            let _ = self
                .hook_bus
                .dispatch(&LifecycleEvent::OnCircuitBreakerTrip {
                    tab_id,
                    root_hash: stability_hash,
                    consecutive_repeats: consecutive_no_op_actions,
                });
            return GateOutcome::Reject {
                error: AgentError::CircuitBreakerTripped,
                trigger_handoff: Some(HandoffTriggerRequest {
                    tab_id,
                    reason: HandoffReason::CircuitBreakerTripped,
                    prompt: "Agent repeated 3 actions without DOM/semantic mutation; human handoff required.".to_owned(),
                    actor: Some(actor.clone()),
                    correlation_id: correlation_id.map(str::to_owned),
                }),
            };
        }
        GateOutcome::Proceed(())
    }

    pub(crate) fn enqueue_subscription_event(&mut self, event: SubscriptionEvent) {
        if self.subscription_events.len() >= MAX_SUBSCRIPTION_EVENTS {
            let _ = self.subscription_events.pop_front();
        }
        self.subscription_events.push_back(event);
    }

    pub(crate) fn clear_subscription_events_for_tab(&mut self, tab_id: TabId) {
        self.subscription_events
            .retain(|event| event.tab_id() != tab_id);
    }

    pub(crate) fn issue_handoff_ticket(
        &mut self,
        tab_id: TabId,
        reason: HandoffReason,
        local_ui_notice: &str,
        fallback_origin: String,
        fallback_graph: SemanticGraph,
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
            } else {
                (fallback_origin, fallback_graph)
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

    pub(crate) fn build_handoff_outcome(&self, ticket: HandoffTicket) -> McpToolOutcome {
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

    pub(crate) fn complete_handoff_ticket_for_tab(
        &mut self,
        tab_id: TabId,
        post_url: String,
        post_origin: &str,
        post_graph: Option<&SemanticGraph>,
        can_emit: bool,
    ) {
        let Some(entry) = self.active_handoff_tickets.remove(&tab_id) else {
            return;
        };
        let post_diff = post_graph.map(|graph| {
            if entry.pre_handoff_origin.is_empty() || entry.pre_handoff_origin != post_origin {
                SemanticGraph::default().diff(graph)
            } else {
                entry.pre_handoff_graph.diff(graph)
            }
        });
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
                url: if post_url.is_empty() {
                    "about:blank".to_owned()
                } else {
                    post_url
                },
                semantic_diff: post_diff.clone(),
            },
        );
        if can_emit {
            self.enqueue_subscription_event(SubscriptionEvent::HandoffResumed {
                handoff_id,
                tab_id,
                semantic_diff: post_diff,
            });
        }
    }

    pub(crate) fn drain_subscription_events_with<F>(
        &mut self,
        filter: &SubscriptionFilter,
        mut can_emit_for_tab: F,
    ) -> Vec<SubscriptionEvent>
    where
        F: FnMut(TabId) -> bool,
    {
        let mut matched = Vec::new();
        let mut remaining = VecDeque::with_capacity(self.subscription_events.len());
        while let Some(event) = self.subscription_events.pop_front() {
            if can_emit_for_tab(event.tab_id()) && filter.matches(&event) {
                matched.push(event);
            } else {
                remaining.push_back(event);
            }
        }
        self.subscription_events = remaining;
        matched
    }

    pub(crate) fn handle_handoff_status(
        &self,
        target_tab: TabId,
        is_waiting: bool,
        arguments: &serde_json::Value,
    ) -> Result<McpToolOutcome, AgentError> {
        let effective_wait_secs = parse_capped_wait_secs(arguments)?;

        if is_waiting {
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

        let requested_id = arguments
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

    pub(crate) fn handle_resume_handoff(
        &mut self,
        is_waiting: bool,
        can_emit: bool,
        arguments: &serde_json::Value,
    ) -> Result<McpToolOutcome, AgentError> {
        let handoff_id = arguments
            .get("handoff_id")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| {
                AgentError::Protocol(
                    "resume_handoff requires string argument `handoff_id`".to_owned(),
                )
            })?;
        let request_state = arguments
            .get("request_state")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| {
                AgentError::Protocol(
                    "resume_handoff requires string argument `request_state`".to_owned(),
                )
            })?;
        let max_diff_nodes = parse_max_diff_nodes(arguments)?;

        if is_waiting {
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

        if !can_emit {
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

        let Some(record) = self.completed_handoffs.remove(handoff_id) else {
            return Err(AgentError::Protocol(format!(
                "unknown or already consumed handoff_id `{handoff_id}`"
            )));
        };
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

    /// Evaluates pre-I/O checks for an MCP `navigate` call (URL validation, rights check,
    /// `OnNavigate` hook). Caller must already have checked Zero-Token Sleep and taint policy.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn prepare_navigate(
        &self,
        services: &GovernanceServices,
        tab_id: TabId,
        mode: ControlMode,
        can_emit: bool,
        validated_nav_url: Option<ValidatedUrl>,
        arguments: &serde_json::Value,
        trust: TrustLevel,
        actor: &ActorIdentity,
        correlation_id: Option<&str>,
    ) -> GateOutcome<PreparedNavigate> {
        let validated = match validated_nav_url {
            Some(v) => v,
            None => {
                return GateOutcome::Reject {
                    error: AgentError::Protocol(
                        "navigate requires string argument `url`".to_owned(),
                    ),
                    trigger_handoff: None,
                };
            }
        };
        let include_diff = match parse_optional_bool(
            arguments,
            "include_diff",
            services.config.incremental_semantic_diff,
        ) {
            Ok(v) => v,
            Err(error) => {
                return GateOutcome::Reject {
                    error,
                    trigger_handoff: None,
                };
            }
        };
        let max_diff_nodes = match parse_max_diff_nodes(arguments) {
            Ok(v) => v,
            Err(error) => {
                return GateOutcome::Reject {
                    error,
                    trigger_handoff: None,
                };
            }
        };
        if let Err(error) = self.enforce_rights_policy(validated.as_str(), mode, None) {
            return GateOutcome::Reject {
                error,
                trigger_handoff: None,
            };
        }
        if let GateOutcome::Reject {
            error,
            trigger_handoff,
        } = self.dispatch_hook(
            services,
            can_emit,
            LifecycleEvent::OnNavigate {
                tab_id,
                url: validated.as_str().to_owned(),
                trust,
            },
            tab_id,
            actor,
            trust,
            correlation_id,
        ) {
            return GateOutcome::Reject {
                error,
                trigger_handoff,
            };
        }
        GateOutcome::Proceed(PreparedNavigate {
            validated_url: validated,
            include_diff,
            max_diff_nodes,
            mode,
        })
    }

    /// Commits post-I/O state transitions for an MCP `navigate` call (post-redirect rights check,
    /// `OnDomReady` hook, circuit breaker, rollback checkpoint, subscription event, and audit).
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn commit_navigate(
        &mut self,
        services: &GovernanceServices,
        prepared: &PreparedNavigate,
        tab_id: TabId,
        tab_state: &mut TabGovernanceState,
        rollback_journal: &mut ActionRollbackJournal,
        can_emit: bool,
        current_url: String,
        current_graph: SemanticGraph,
        compatibility_diagnostics: Vec<CompatibilityDiagnostic>,
        actor: &ActorIdentity,
        trust: TrustLevel,
        correlation_id: Option<&str>,
    ) -> GateOutcome<McpToolResponse> {
        if current_url != prepared.validated_url.as_str()
            && let Err(error) = self.enforce_rights_policy(&current_url, prepared.mode, None)
        {
            return GateOutcome::Reject {
                error,
                trigger_handoff: None,
            };
        }
        let new_origin = extract_origin(&current_url);

        if prepared.include_diff {
            let diff = tab_state.compute_diff(&new_origin, &current_graph);
            if let GateOutcome::Reject {
                error,
                trigger_handoff,
            } = self.dispatch_hook(
                services,
                can_emit,
                LifecycleEvent::OnDomReady {
                    tab_id,
                    url: current_url.clone(),
                    root_hash: diff.current_root_hash,
                },
                tab_id,
                actor,
                trust,
                correlation_id,
            ) {
                return GateOutcome::Reject {
                    error,
                    trigger_handoff,
                };
            }
            if let GateOutcome::Reject {
                error,
                trigger_handoff,
            } = self.record_circuit_breaker(
                services,
                tab_id,
                tab_state,
                current_graph.stability_root_hash(),
                actor,
                trust,
                correlation_id,
            ) {
                return GateOutcome::Reject {
                    error,
                    trigger_handoff,
                };
            }
            let (semantic_diff_json, truncated, total_changed_nodes) =
                bounded_semantic_diff_json(&diff, prepared.max_diff_nodes);
            let root_hash = diff.current_root_hash;
            let changed = !diff.is_empty();
            let action_actor = ActionActor::from_actor_and_mode(actor, prepared.mode);
            let pre_snapshot = tab_state.commit_navigation(
                current_url.clone(),
                new_origin,
                current_graph,
                Some(diff.clone()),
            );
            rollback_journal.record_checkpoint(
                tab_id,
                action_actor,
                format!("mcp navigate -> {current_url}"),
                current_url.clone(),
                root_hash,
                pre_snapshot,
            );
            if can_emit {
                self.enqueue_subscription_event(SubscriptionEvent::SemanticDiffAvailable {
                    tab_id,
                    diff,
                });
            }
            services.record_audit(
                actor.clone(),
                trust,
                correlation_id,
                Some(tab_id),
                AuditEventKind::Navigation,
                AuditOutcome::Allowed,
                format!("mcp navigated to {current_url}"),
            );
            GateOutcome::Proceed(McpToolResponse {
                success: true,
                payload: json!({
                    "tab_id": tab_id,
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
            let (current_root_hash, changed) =
                tab_state.compute_root_hash_change(&new_origin, &current_graph);
            if let GateOutcome::Reject {
                error,
                trigger_handoff,
            } = self.dispatch_hook(
                services,
                can_emit,
                LifecycleEvent::OnDomReady {
                    tab_id,
                    url: current_url.clone(),
                    root_hash: current_root_hash,
                },
                tab_id,
                actor,
                trust,
                correlation_id,
            ) {
                return GateOutcome::Reject {
                    error,
                    trigger_handoff,
                };
            }
            if let GateOutcome::Reject {
                error,
                trigger_handoff,
            } = self.record_circuit_breaker(
                services,
                tab_id,
                tab_state,
                current_graph.stability_root_hash(),
                actor,
                trust,
                correlation_id,
            ) {
                return GateOutcome::Reject {
                    error,
                    trigger_handoff,
                };
            }
            let action_actor = ActionActor::from_actor_and_mode(actor, prepared.mode);
            let pre_snapshot =
                tab_state.commit_navigation(current_url.clone(), new_origin, current_graph, None);
            rollback_journal.record_checkpoint(
                tab_id,
                action_actor,
                format!("mcp navigate -> {current_url}"),
                current_url.clone(),
                current_root_hash,
                pre_snapshot,
            );
            services.record_audit(
                actor.clone(),
                trust,
                correlation_id,
                Some(tab_id),
                AuditEventKind::Navigation,
                AuditOutcome::Allowed,
                format!("mcp navigated to {current_url}"),
            );
            GateOutcome::Proceed(McpToolResponse {
                success: true,
                payload: json!({
                    "tab_id": tab_id,
                    "url": current_url,
                    "root_hash": current_root_hash,
                    "changed": changed,
                    "compatibility_diagnostics": compatibility_diagnostics,
                }),
            })
        }
    }

    pub(crate) fn prepare_get_semantic_diff(
        arguments: &serde_json::Value,
    ) -> Result<PreparedSemanticDiff, AgentError> {
        let refresh = parse_optional_bool(arguments, "refresh", false)?;
        let max_diff_nodes = parse_max_diff_nodes(arguments)?;
        Ok(PreparedSemanticDiff {
            refresh,
            max_diff_nodes,
        })
    }

    pub(crate) fn commit_get_semantic_diff(
        tab_id: TabId,
        tab_state: &mut TabGovernanceState,
        extracted: Option<SemanticGraph>,
        prepared: &PreparedSemanticDiff,
    ) -> McpToolResponse {
        if let Some(current) = extracted {
            let diff = tab_state.last_graph.as_ref().map_or_else(
                || SemanticGraph::default().diff(&current),
                |g| g.diff(&current),
            );
            tab_state.last_diff = Some(diff);
            if prepared.refresh {
                tab_state.last_graph = Some(current);
            }
        }
        let tab_url = tab_state
            .last_url
            .clone()
            .filter(|u| !u.is_empty())
            .unwrap_or_else(|| "about:blank".to_owned());
        let diff = tab_state
            .last_diff
            .clone()
            .unwrap_or_else(|| SemanticGraph::default().diff(&SemanticGraph::default()));
        let (semantic_diff_json, truncated, total_changed_nodes) =
            bounded_semantic_diff_json(&diff, prepared.max_diff_nodes);
        McpToolResponse {
            success: true,
            payload: json!({
                "tab_id": tab_id,
                "url": tab_url,
                "root_hash": diff.current_root_hash,
                "changed": !diff.is_empty(),
                "semantic_diff": semantic_diff_json,
                "truncated": truncated,
                "total_changed_nodes": total_changed_nodes,
            }),
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn prepare_cdp(
        &self,
        services: &GovernanceServices,
        tab_id: TabId,
        mode: ControlMode,
        can_emit: bool,
        command: &CdpCommand,
        actor: &ActorIdentity,
        correlation_id: Option<&str>,
    ) -> GateOutcome<PreparedCdpNavigate> {
        if !can_emit {
            return GateOutcome::Reject {
                error: AgentError::ZeroTokenSleepActive,
                trigger_handoff: None,
            };
        }

        let validated_nav_url = if command.method == "Page.navigate" {
            if let Some(url) = command
                .params
                .get("url")
                .and_then(serde_json::Value::as_str)
            {
                match self.validate_navigation_url(url) {
                    Ok(v) => Some(v),
                    Err(error) => {
                        return GateOutcome::Reject {
                            error,
                            trigger_handoff: None,
                        };
                    }
                }
            } else {
                None
            }
        } else {
            None
        };

        let sensitivity = classify_cdp_method(command.method.as_str());
        if let GateOutcome::Reject {
            error,
            trigger_handoff,
        } = self.evaluate_taint_policy(
            services,
            command.trust,
            sensitivity,
            tab_id,
            actor,
            correlation_id,
        ) {
            return GateOutcome::Reject {
                error,
                trigger_handoff,
            };
        }

        match command.method.as_str() {
            "Page.navigate" => {
                let Some(validated) = validated_nav_url else {
                    return GateOutcome::Reject {
                        error: AgentError::Protocol("Page.navigate requires `url`".to_owned()),
                        trigger_handoff: None,
                    };
                };
                if let Err(error) = self.enforce_rights_policy(validated.as_str(), mode, None) {
                    return GateOutcome::Reject {
                        error,
                        trigger_handoff: None,
                    };
                }
                if let GateOutcome::Reject {
                    error,
                    trigger_handoff,
                } = self.dispatch_hook(
                    services,
                    can_emit,
                    LifecycleEvent::OnNavigate {
                        tab_id,
                        url: validated.as_str().to_owned(),
                        trust: command.trust,
                    },
                    tab_id,
                    actor,
                    command.trust,
                    correlation_id,
                ) {
                    return GateOutcome::Reject {
                        error,
                        trigger_handoff,
                    };
                }
                GateOutcome::Proceed(PreparedCdpNavigate {
                    command_id: command.id,
                    validated_url: validated,
                    mode,
                })
            }
            other => GateOutcome::Reject {
                error: AgentError::Protocol(format!("unsupported CDP method: {other}")),
                trigger_handoff: None,
            },
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn commit_cdp_navigate(
        &self,
        services: &GovernanceServices,
        prepared: &PreparedCdpNavigate,
        tab_id: TabId,
        tab_state: &mut TabGovernanceState,
        rollback_journal: &mut ActionRollbackJournal,
        can_emit: bool,
        current_url: String,
        current_graph: SemanticGraph,
        actor: &ActorIdentity,
        trust: TrustLevel,
        correlation_id: Option<&str>,
    ) -> GateOutcome<CdpResponse> {
        if current_url != prepared.validated_url.as_str()
            && let Err(error) = self.enforce_rights_policy(&current_url, prepared.mode, None)
        {
            return GateOutcome::Reject {
                error,
                trigger_handoff: None,
            };
        }
        let new_origin = extract_origin(&current_url);
        let root_hash = current_graph.merkle_root_hash();
        if let GateOutcome::Reject {
            error,
            trigger_handoff,
        } = self.dispatch_hook(
            services,
            can_emit,
            LifecycleEvent::OnDomReady {
                tab_id,
                url: current_url.clone(),
                root_hash,
            },
            tab_id,
            actor,
            trust,
            correlation_id,
        ) {
            return GateOutcome::Reject {
                error,
                trigger_handoff,
            };
        }
        if let GateOutcome::Reject {
            error,
            trigger_handoff,
        } = self.record_circuit_breaker(
            services,
            tab_id,
            tab_state,
            current_graph.stability_root_hash(),
            actor,
            trust,
            correlation_id,
        ) {
            return GateOutcome::Reject {
                error,
                trigger_handoff,
            };
        }
        let action_actor = ActionActor::from_actor_and_mode(actor, prepared.mode);
        let pre_snapshot =
            tab_state.commit_navigation(current_url.clone(), new_origin, current_graph, None);
        rollback_journal.record_checkpoint(
            tab_id,
            action_actor,
            format!("cdp Page.navigate -> {current_url}"),
            current_url.clone(),
            root_hash,
            pre_snapshot,
        );
        services.record_audit(
            actor.clone(),
            trust,
            correlation_id,
            Some(tab_id),
            AuditEventKind::Navigation,
            AuditOutcome::Allowed,
            format!("cdp Page.navigate to {current_url}"),
        );
        GateOutcome::Proceed(CdpResponse {
            id: prepared.command_id,
            result: json!({
                "frameId": "main",
                "tabId": tab_id,
                "url": current_url,
            }),
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn prepare_ground(
        &self,
        services: &GovernanceServices,
        tab_id: TabId,
        mode: ControlMode,
        can_emit: bool,
        request: &GroundingRequest,
        actor: &ActorIdentity,
        correlation_id: Option<&str>,
    ) -> GateOutcome<PreparedGround> {
        if !can_emit {
            return GateOutcome::Reject {
                error: AgentError::ZeroTokenSleepActive,
                trigger_handoff: None,
            };
        }
        let validated = match self.validate_navigation_url(&request.url) {
            Ok(v) => v,
            Err(error) => {
                return GateOutcome::Reject {
                    error,
                    trigger_handoff: None,
                };
            }
        };
        let sensitivity = classify_grounding_request(request);
        if let GateOutcome::Reject {
            error,
            trigger_handoff,
        } = self.evaluate_taint_policy(
            services,
            request.trust,
            sensitivity,
            tab_id,
            actor,
            correlation_id,
        ) {
            return GateOutcome::Reject {
                error,
                trigger_handoff,
            };
        }
        if let Err(error) = self.enforce_rights_policy(validated.as_str(), mode, None) {
            return GateOutcome::Reject {
                error,
                trigger_handoff: None,
            };
        }
        if let GateOutcome::Reject {
            error,
            trigger_handoff,
        } = self.dispatch_hook(
            services,
            can_emit,
            LifecycleEvent::OnNavigate {
                tab_id,
                url: validated.as_str().to_owned(),
                trust: request.trust,
            },
            tab_id,
            actor,
            request.trust,
            correlation_id,
        ) {
            return GateOutcome::Reject {
                error,
                trigger_handoff,
            };
        }
        GateOutcome::Proceed(PreparedGround {
            validated_url: validated,
            include_set_of_mark: request.include_set_of_mark,
            viewport_width: request.viewport_width,
            viewport_height: request.viewport_height,
            mode,
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn commit_ground_navigation(
        &self,
        services: &GovernanceServices,
        prepared: &PreparedGround,
        tab_id: TabId,
        tab_state: &mut TabGovernanceState,
        rollback_journal: &mut ActionRollbackJournal,
        can_emit: bool,
        current_url: String,
        current_graph: SemanticGraph,
        actor: &ActorIdentity,
        trust: TrustLevel,
        correlation_id: Option<&str>,
    ) -> GateOutcome<CommittedGroundNav> {
        let new_origin = extract_origin(&current_url);
        let diff = tab_state.compute_diff(&new_origin, &current_graph);

        if let GateOutcome::Reject {
            error,
            trigger_handoff,
        } = self.dispatch_hook(
            services,
            can_emit,
            LifecycleEvent::OnDomReady {
                tab_id,
                url: current_url.clone(),
                root_hash: diff.current_root_hash,
            },
            tab_id,
            actor,
            trust,
            correlation_id,
        ) {
            return GateOutcome::Reject {
                error,
                trigger_handoff,
            };
        }
        if let GateOutcome::Reject {
            error,
            trigger_handoff,
        } = self.record_circuit_breaker(
            services,
            tab_id,
            tab_state,
            current_graph.stability_root_hash(),
            actor,
            trust,
            correlation_id,
        ) {
            return GateOutcome::Reject {
                error,
                trigger_handoff,
            };
        }

        let mut normalized_bundle =
            build_page_text_for_normalization(&current_graph).and_then(|content| {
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
        if current_url != prepared.validated_url.as_str() || page_rights.is_some() {
            match self.enforce_rights_policy(&current_url, prepared.mode, page_rights) {
                Ok(decision) => {
                    if decision == RightsDecision::DisallowImageAi
                        && let Some(bundle) = normalized_bundle.as_mut()
                    {
                        bundle.images.clear();
                    }
                }
                Err(error) => {
                    return GateOutcome::Reject {
                        error,
                        trigger_handoff: None,
                    };
                }
            }
        }

        let grounding_actor = match actor {
            ActorIdentity::Human => ActionActor::Human,
            ActorIdentity::AutonomousAgent { .. } => ActionActor::AiAgent,
            ActorIdentity::HeadlessGrounding { .. } | ActorIdentity::AnonymousUntrusted => {
                ActionActor::NonAgenticLlm
            }
        };
        let pre_snapshot =
            tab_state.commit_navigation(current_url.clone(), new_origin, current_graph, None);
        rollback_journal.record_checkpoint(
            tab_id,
            grounding_actor,
            format!("ground -> {current_url}"),
            current_url.clone(),
            diff.current_root_hash,
            pre_snapshot,
        );

        GateOutcome::Proceed(CommittedGroundNav {
            current_url,
            diff,
            normalized_bundle,
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn finalize_ground(
        services: &GovernanceServices,
        tab_id: TabId,
        committed: CommittedGroundNav,
        set_of_mark: Option<SetOfMarkOverlay>,
        compatibility_diagnostics: Vec<CompatibilityDiagnostic>,
        actor: &ActorIdentity,
        trust: TrustLevel,
        correlation_id: Option<&str>,
    ) -> GroundingResponse {
        services.record_audit(
            actor.clone(),
            trust,
            correlation_id,
            Some(tab_id),
            AuditEventKind::Navigation,
            AuditOutcome::Allowed,
            format!("grounding navigated to {}", committed.current_url),
        );
        GroundingResponse {
            url: committed.current_url,
            semantic_diff: committed.diff,
            set_of_mark,
            normalized_bundle: committed.normalized_bundle,
            compatibility_diagnostics,
        }
    }

    /// Executes all pure sans-I/O MCP tools (everything except engine-backed `navigate`,
    /// `get_semantic_diff`, `noop_probe`, and tab-specific `list_action_checkpoints` /
    /// `rollback_agent_steps`).
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn execute_sans_io_mcp_tool(
        &self,
        services: &GovernanceServices,
        tab_id: TabId,
        can_emit: bool,
        validated_nav_url: Option<ValidatedUrl>,
        call: &McpToolCall,
        actor: &ActorIdentity,
        correlation_id: Option<&str>,
    ) -> SansIoToolOutcome {
        match call.tool_name.as_str() {
            "navigate" | "get_semantic_diff" | "noop_probe" | "list_action_checkpoints" => {
                SansIoToolOutcome::NeedsEngineOrTab
            }
            "download" => {
                let Some(validated) = validated_nav_url else {
                    return SansIoToolOutcome::Reject {
                        error: AgentError::Protocol(
                            "download requires string argument `url`".to_owned(),
                        ),
                        trigger_handoff: None,
                    };
                };
                let filename = call
                    .arguments
                    .get("filename")
                    .and_then(serde_json::Value::as_str)
                    .map(str::to_owned);
                if let GateOutcome::Reject {
                    error,
                    trigger_handoff,
                } = self.dispatch_hook(
                    services,
                    can_emit,
                    LifecycleEvent::OnDownload {
                        tab_id,
                        url: validated.as_str().to_owned(),
                        filename: filename.clone(),
                        trust: call.trust,
                    },
                    tab_id,
                    actor,
                    call.trust,
                    correlation_id,
                ) {
                    return SansIoToolOutcome::Reject {
                        error,
                        trigger_handoff,
                    };
                }
                SansIoToolOutcome::Response(McpToolResponse {
                    success: true,
                    payload: json!({
                        "tab_id": tab_id,
                        "url": validated.as_str(),
                        "filename": filename,
                        "status": "accepted",
                    }),
                })
            }
            "list_skills" => {
                if !self.skills_enabled {
                    return SansIoToolOutcome::Reject {
                        error: AgentError::Protocol(
                            "skills are disabled by configuration".to_owned(),
                        ),
                        trigger_handoff: None,
                    };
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
                SansIoToolOutcome::Response(McpToolResponse {
                    success: true,
                    payload: json!({ "skills": skills }),
                })
            }
            "get_skill" => {
                if !self.skills_enabled {
                    return SansIoToolOutcome::Reject {
                        error: AgentError::Protocol(
                            "skills are disabled by configuration".to_owned(),
                        ),
                        trigger_handoff: None,
                    };
                }
                let Some(name) = call
                    .arguments
                    .get("name")
                    .and_then(serde_json::Value::as_str)
                else {
                    return SansIoToolOutcome::Reject {
                        error: AgentError::Protocol(
                            "get_skill requires string argument `name`".to_owned(),
                        ),
                        trigger_handoff: None,
                    };
                };
                let Some(skill) = self.skill_registry.get(name) else {
                    return SansIoToolOutcome::Reject {
                        error: AgentError::Protocol(format!("skill `{name}` not found")),
                        trigger_handoff: None,
                    };
                };
                SansIoToolOutcome::Response(McpToolResponse {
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
                SansIoToolOutcome::Response(McpToolResponse {
                    success: true,
                    payload: json!({ "providers": providers }),
                })
            }
            "request_byok_credential" | "use_byok_key" => {
                let Some(raw_provider) = call
                    .arguments
                    .get("provider")
                    .and_then(serde_json::Value::as_str)
                else {
                    return SansIoToolOutcome::Reject {
                        error: AgentError::Protocol(format!(
                            "{} requires string argument `provider`",
                            call.tool_name
                        )),
                        trigger_handoff: None,
                    };
                };
                let provider_id = match LlmProviderId::new(raw_provider) {
                    Ok(id) => id,
                    Err(err) => {
                        return SansIoToolOutcome::Reject {
                            error: AgentError::Core(err),
                            trigger_handoff: None,
                        };
                    }
                };
                let provider_ref = match self.resolve_byok_provider(&provider_id) {
                    Ok(r) => r,
                    Err(error) => {
                        return SansIoToolOutcome::Reject {
                            error,
                            trigger_handoff: None,
                        };
                    }
                };
                services.record_audit(
                    actor.clone(),
                    call.trust,
                    correlation_id,
                    Some(tab_id),
                    AuditEventKind::SensitiveAction,
                    AuditOutcome::Allowed,
                    format!(
                        "BYOK vault credential access authorized for provider `{}` (handle={})",
                        provider_ref.provider, provider_ref.key_handle
                    ),
                );
                SansIoToolOutcome::Response(McpToolResponse {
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
                let (request, limits) = match parse_wasi_tool_arguments(&call.arguments, call.trust)
                {
                    Ok(v) => v,
                    Err(error) => {
                        return SansIoToolOutcome::Reject {
                            error,
                            trigger_handoff: None,
                        };
                    }
                };
                let redacted_module_id = redact_sensitive_text(&request.module_id);
                let decision = match self.sandbox_policy.evaluate_wasi(
                    self.device_form_factor,
                    &request,
                    &limits,
                ) {
                    Ok(d) => d,
                    Err(err) => {
                        return SansIoToolOutcome::Reject {
                            error: AgentError::Core(err),
                            trigger_handoff: None,
                        };
                    }
                };
                match decision {
                    SandboxDecision::Allow => {
                        let result =
                            match self.wasi_sandbox.execute_wasi(&request, &limits).map_err(
                                |err| match err {
                                    CoreError::TaintBlocked(reason) => {
                                        AgentError::TaintDenied(reason)
                                    }
                                    CoreError::WaitingForHuman => AgentError::HumanApprovalRequired(
                                        format!(
                                            "WASI sandbox `{redacted_module_id}` requires human approval"
                                        ),
                                    ),
                                    other => AgentError::Core(other),
                                },
                            ) {
                                Ok(res) => res,
                                Err(error) => {
                                    return SansIoToolOutcome::Reject {
                                        error,
                                        trigger_handoff: None,
                                    };
                                }
                            };
                        services.record_audit(
                            actor.clone(),
                            call.trust,
                            correlation_id,
                            Some(tab_id),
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
                        SansIoToolOutcome::Response(McpToolResponse {
                            success: true,
                            payload: json!({
                                "tab_id": tab_id,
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
                        services.record_audit(
                            actor.clone(),
                            call.trust,
                            correlation_id,
                            Some(tab_id),
                            AuditEventKind::SensitiveAction,
                            AuditOutcome::HumanApprovalRequired,
                            format!(
                                "WASI module `{redacted_module_id}` paused for human approval: {reason}"
                            ),
                        );
                        SansIoToolOutcome::Reject {
                            error: AgentError::HumanApprovalRequired(reason),
                            trigger_handoff: Some(HandoffTriggerRequest {
                                tab_id,
                                reason: HandoffReason::UserRequested,
                                prompt,
                                actor: Some(actor.clone()),
                                correlation_id: correlation_id.map(str::to_owned),
                            }),
                        }
                    }
                    SandboxDecision::Deny { reason } => {
                        services.record_audit(
                            actor.clone(),
                            call.trust,
                            correlation_id,
                            Some(tab_id),
                            AuditEventKind::SensitiveAction,
                            AuditOutcome::Denied {
                                reason: reason.clone(),
                            },
                            format!("WASI module `{redacted_module_id}` denied: {reason}"),
                        );
                        SansIoToolOutcome::Reject {
                            error: AgentError::TaintDenied(reason),
                            trigger_handoff: None,
                        }
                    }
                }
            }
            "run_terminal_command" => {
                let request = match parse_terminal_command_arguments(&call.arguments, call.trust) {
                    Ok(r) => r,
                    Err(error) => {
                        return SansIoToolOutcome::Reject {
                            error,
                            trigger_handoff: None,
                        };
                    }
                };
                let cmd_summary = redacted_terminal_command_summary(&request);
                let decision = match self
                    .sandbox_policy
                    .evaluate_terminal(self.device_form_factor, &request)
                {
                    Ok(d) => d,
                    Err(err) => {
                        return SansIoToolOutcome::Reject {
                            error: AgentError::Core(err),
                            trigger_handoff: None,
                        };
                    }
                };
                match decision {
                    SandboxDecision::Deny { mut reason } => {
                        if matches!(
                            self.device_form_factor,
                            DeviceFormFactor::Tablet | DeviceFormFactor::Phone
                        ) && !reason.contains("run_wasi_tool")
                        {
                            reason.push_str(" (use MCP tool `run_wasi_tool` instead)");
                        }
                        services.record_audit(
                            actor.clone(),
                            call.trust,
                            correlation_id,
                            Some(tab_id),
                            AuditEventKind::SensitiveAction,
                            AuditOutcome::Denied {
                                reason: reason.clone(),
                            },
                            format!("terminal command denied ({cmd_summary}): {reason}"),
                        );
                        SansIoToolOutcome::Reject {
                            error: AgentError::TaintDenied(reason),
                            trigger_handoff: None,
                        }
                    }
                    SandboxDecision::RequireHumanApproval { .. } | SandboxDecision::Allow => {
                        if let TaintDecision::Deny { reason } = self
                            .taint_firewall
                            .evaluate(call.trust, ActionSensitivity::PaymentOrDestructive)
                        {
                            services.record_audit(
                                actor.clone(),
                                call.trust,
                                correlation_id,
                                Some(tab_id),
                                AuditEventKind::TaintDecision,
                                AuditOutcome::Denied {
                                    reason: reason.clone(),
                                },
                                format!("taint firewall denied {cmd_summary}: {reason}"),
                            );
                            return SansIoToolOutcome::Reject {
                                error: AgentError::TaintDenied(reason),
                                trigger_handoff: None,
                            };
                        }
                        let prompt =
                            format!("Human approval required to execute desktop {cmd_summary}");
                        services.record_audit(
                            actor.clone(),
                            call.trust,
                            correlation_id,
                            Some(tab_id),
                            AuditEventKind::SensitiveAction,
                            AuditOutcome::HumanApprovalRequired,
                            format!(
                                "desktop terminal command paused for human approval: {cmd_summary}"
                            ),
                        );
                        SansIoToolOutcome::Reject {
                            error: AgentError::HumanApprovalRequired(prompt.clone()),
                            trigger_handoff: Some(HandoffTriggerRequest {
                                tab_id,
                                reason: HandoffReason::UserRequested,
                                prompt,
                                actor: Some(actor.clone()),
                                correlation_id: correlation_id.map(str::to_owned),
                            }),
                        }
                    }
                }
            }
            "bridge_register_participant" => {
                match parse_bridge_register_arguments(&call.arguments)
                    .and_then(|d| Ok(services.multi_agent_bridge.register_participant(d)?))
                {
                    Ok(registered) => SansIoToolOutcome::Response(McpToolResponse {
                        success: true,
                        payload: json!({ "participant": registered }),
                    }),
                    Err(error) => SansIoToolOutcome::Reject {
                        error,
                        trigger_handoff: None,
                    },
                }
            }
            "bridge_send_message" => {
                match parse_bridge_send_arguments(&call.arguments, call.trust)
                    .and_then(|r| Ok(services.multi_agent_bridge.send_message(r)?))
                {
                    Ok(message) => SansIoToolOutcome::Response(McpToolResponse {
                        success: true,
                        payload: json!({ "message": message }),
                    }),
                    Err(error) => SansIoToolOutcome::Reject {
                        error,
                        trigger_handoff: None,
                    },
                }
            }
            "bridge_inspect_stream" => match parse_bridge_inspect_arguments(&call.arguments) {
                Ok((since_seq, limit)) => {
                    let snapshot = services
                        .multi_agent_bridge
                        .inspect_live_stream(since_seq, limit);
                    SansIoToolOutcome::Response(McpToolResponse {
                        success: true,
                        payload: json!({ "snapshot": snapshot }),
                    })
                }
                Err(error) => SansIoToolOutcome::Reject {
                    error,
                    trigger_handoff: None,
                },
            },
            "handoff_workspace_save" => match execute_handoff_save(
                &services.session_handoff_workspace,
                &call.arguments,
                call.trust,
            ) {
                Ok(resp) => SansIoToolOutcome::Response(resp),
                Err(error) => SansIoToolOutcome::Reject {
                    error,
                    trigger_handoff: None,
                },
            },
            "handoff_workspace_load" => match execute_handoff_load(
                &services.session_handoff_workspace,
                &call.arguments,
                call.trust,
            ) {
                Ok(resp) => SansIoToolOutcome::Response(resp),
                Err(error) => SansIoToolOutcome::Reject {
                    error,
                    trigger_handoff: None,
                },
            },
            "handoff_workspace_list" => {
                match execute_handoff_list(&services.session_handoff_workspace, &call.arguments) {
                    Ok(resp) => SansIoToolOutcome::Response(resp),
                    Err(error) => SansIoToolOutcome::Reject {
                        error,
                        trigger_handoff: None,
                    },
                }
            }
            "handoff_workspace_delete" => match execute_handoff_delete(
                &services.session_handoff_workspace,
                &call.arguments,
                call.trust,
            ) {
                Ok(resp) => SansIoToolOutcome::Response(resp),
                Err(error) => SansIoToolOutcome::Reject {
                    error,
                    trigger_handoff: None,
                },
            },
            "action_log_query" => {
                match execute_action_log_query(&services.action_log, &call.arguments) {
                    Ok(resp) => SansIoToolOutcome::Response(resp),
                    Err(error) => SansIoToolOutcome::Reject {
                        error,
                        trigger_handoff: None,
                    },
                }
            }
            "action_log_analyze" => {
                match execute_action_log_analyze(&services.action_log, &call.arguments) {
                    Ok(resp) => SansIoToolOutcome::Response(resp),
                    Err(error) => SansIoToolOutcome::Reject {
                        error,
                        trigger_handoff: None,
                    },
                }
            }
            "action_log_export" => {
                match execute_action_log_export(&services.action_log, &call.arguments) {
                    Ok(resp) => SansIoToolOutcome::Response(resp),
                    Err(error) => SansIoToolOutcome::Reject {
                        error,
                        trigger_handoff: None,
                    },
                }
            }
            "pre_auth_check" => {
                match execute_pre_auth_check(&services.pre_auth_store, &call.arguments, call.trust)
                {
                    Ok(resp) => SansIoToolOutcome::Response(resp),
                    Err(error) => SansIoToolOutcome::Reject {
                        error,
                        trigger_handoff: None,
                    },
                }
            }
            other => SansIoToolOutcome::Reject {
                error: AgentError::Protocol(format!("unknown MCP tool: {other}")),
                trigger_handoff: None,
            },
        }
    }

    /// Evaluates human-authorized desktop terminal execution through [`SandboxExecutionPolicy`]
    /// and [`TerminalBackend`], returning the [`TerminalCommandResult`] or mapped [`AgentError`].
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn authorize_and_execute_terminal_command<F>(
        &self,
        services: &GovernanceServices,
        tab_id: TabId,
        request: &TerminalCommandRequest,
        resolution: HandoffResolution,
        actor: ActorIdentity,
        is_waiting: bool,
        mut resolve_waiting: F,
    ) -> Result<TerminalCommandResult, AgentError>
    where
        F: FnMut(HandoffResolution),
    {
        let cmd_summary = redacted_terminal_command_summary(request);

        let token = match self.sandbox_policy.authorize_terminal_with_human(
            self.device_form_factor,
            &resolution,
            tab_id,
            request,
        ) {
            Ok(token) => token,
            Err(err) => {
                if is_waiting
                    && matches!(
                        resolution,
                        HandoffResolution::Denied { .. } | HandoffResolution::Cancelled
                    )
                {
                    resolve_waiting(resolution);
                }
                let agent_err = match err {
                    CoreError::TaintBlocked(reason) => AgentError::TaintDenied(reason),
                    other => AgentError::Core(other),
                };
                services.record_audit(
                    actor,
                    request.trust,
                    None,
                    Some(tab_id),
                    AuditEventKind::SensitiveAction,
                    audit_outcome_for_error(&agent_err),
                    format!(
                        "desktop terminal command authorization rejected ({cmd_summary}): {agent_err}"
                    ),
                );
                return Err(agent_err);
            }
        };

        if is_waiting {
            resolve_waiting(HandoffResolution::Approved);
        }

        match self.terminal_backend.execute_command(request, &token) {
            Ok(result) => {
                services.record_audit(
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
                services.record_audit(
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

    /// Evaluates fail-closed BYOK vault credential access for `provider` under `trust` and `actor`.
    pub(crate) fn evaluate_vault_access(
        &self,
        services: &GovernanceServices,
        tab_id: TabId,
        trust: TrustLevel,
        provider: &LlmProviderId,
        actor: &ActorIdentity,
    ) -> GateOutcome<ByokProviderRef> {
        if let GateOutcome::Reject {
            error,
            trigger_handoff,
        } = self.evaluate_taint_policy(
            services,
            trust,
            ActionSensitivity::CredentialAccess,
            tab_id,
            actor,
            None,
        ) {
            services.record_audit(
                actor.clone(),
                trust,
                None,
                Some(tab_id),
                AuditEventKind::SensitiveAction,
                audit_outcome_for_error(&error),
                format!("BYOK vault credential access blocked for provider `{provider}`"),
            );
            return GateOutcome::Reject {
                error,
                trigger_handoff,
            };
        }

        match self.resolve_byok_provider(provider) {
            Ok(provider_ref) => {
                services.record_audit(
                    actor.clone(),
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
                GateOutcome::Proceed(provider_ref)
            }
            Err(error) => {
                services.record_audit(
                    actor.clone(),
                    trust,
                    None,
                    Some(tab_id),
                    AuditEventKind::SensitiveAction,
                    audit_outcome_for_error(&error),
                    format!("BYOK vault credential access failed for provider `{provider}`"),
                );
                GateOutcome::Reject {
                    error,
                    trigger_handoff: None,
                }
            }
        }
    }
}

/// Evaluates human-privileged MCP tools that bypass Zero-Token Sleep (`bridge_human_intervene`,
/// `bridge_inspect_stream` for `UserDirect`, `action_log_delete`, `pre_auth_grant`,
/// `pre_auth_revoke`, and `UserDirect` `action_log_*` read/export tools).
pub(crate) fn try_execute_privileged_mcp_tool(
    services: &GovernanceServices,
    target_tab: Option<TabId>,
    call: &McpToolCall,
    actor: &ActorIdentity,
    correlation_id: Option<&str>,
) -> Option<Result<McpToolResponse, AgentError>> {
    match call.tool_name.as_str() {
        "bridge_human_intervene" => {
            let (channel_id, action) = match parse_bridge_intervene_arguments(&call.arguments) {
                Ok(v) => v,
                Err(err) => return Some(Err(err)),
            };
            if call.trust != TrustLevel::UserDirect {
                let reason = match services.multi_agent_bridge.human_intervene(
                    &channel_id,
                    action,
                    actor.clone(),
                    call.trust,
                ) {
                    Err(err) => err.to_string(),
                    Ok(_) => {
                        "non-UserDirect caller cannot perform human bridge intervention".to_owned()
                    }
                };
                return Some(Err(AgentError::TaintDenied(reason)));
            }
            let outcome = match services.multi_agent_bridge.human_intervene(
                &channel_id,
                action,
                actor.clone(),
                call.trust,
            ) {
                Ok(o) => o,
                Err(err) => return Some(Err(AgentError::Bridge(err))),
            };
            Some(Ok(McpToolResponse {
                success: true,
                payload: json!({ "outcome": outcome }),
            }))
        }
        "bridge_inspect_stream" if call.trust == TrustLevel::UserDirect => {
            let (since_seq, limit) = match parse_bridge_inspect_arguments(&call.arguments) {
                Ok(v) => v,
                Err(err) => return Some(Err(err)),
            };
            let snapshot = services
                .multi_agent_bridge
                .inspect_live_stream(since_seq, limit);
            Some(Ok(McpToolResponse {
                success: true,
                payload: json!({ "snapshot": snapshot }),
            }))
        }
        "action_log_delete" => {
            if call.trust != TrustLevel::UserDirect {
                let deny_reason =
                    "only UserDirect human callers may delete browser action log entries"
                        .to_owned();
                services.record_audit(
                    actor.clone(),
                    call.trust,
                    correlation_id,
                    target_tab,
                    AuditEventKind::SensitiveAction,
                    AuditOutcome::Denied {
                        reason: deny_reason.clone(),
                    },
                    format!("denied MCP action_log_delete: trust {:?}", call.trust),
                );
                return Some(Err(AgentError::TaintDenied(deny_reason)));
            }
            Some(execute_action_log_delete(
                &services.action_log,
                &call.arguments,
            ))
        }
        "pre_auth_grant" => {
            if call.trust != TrustLevel::UserDirect {
                let deny_reason =
                    "only UserDirect human callers may mint pre-authorization grants".to_owned();
                services.record_audit(
                    actor.clone(),
                    call.trust,
                    correlation_id,
                    target_tab,
                    AuditEventKind::SensitiveAction,
                    AuditOutcome::Denied {
                        reason: deny_reason.clone(),
                    },
                    format!("denied MCP pre_auth_grant: trust {:?}", call.trust),
                );
                return Some(Err(AgentError::TaintDenied(deny_reason)));
            }
            let response =
                match execute_pre_auth_grant(&services.pre_auth_store, &call.arguments, call.trust)
                {
                    Ok(r) => r,
                    Err(err) => return Some(Err(err)),
                };
            services.record_audit(
                actor.clone(),
                call.trust,
                correlation_id,
                target_tab,
                AuditEventKind::SensitiveAction,
                AuditOutcome::Allowed,
                "minted human pre-authorization grant via MCP".to_owned(),
            );
            Some(Ok(response))
        }
        "pre_auth_revoke" => {
            if call.trust != TrustLevel::UserDirect {
                let deny_reason =
                    "only UserDirect human callers may revoke pre-authorization grants".to_owned();
                services.record_audit(
                    actor.clone(),
                    call.trust,
                    correlation_id,
                    target_tab,
                    AuditEventKind::SensitiveAction,
                    AuditOutcome::Denied {
                        reason: deny_reason.clone(),
                    },
                    format!("denied MCP pre_auth_revoke: trust {:?}", call.trust),
                );
                return Some(Err(AgentError::TaintDenied(deny_reason)));
            }
            let response = match execute_pre_auth_revoke(&services.pre_auth_store, &call.arguments)
            {
                Ok(r) => r,
                Err(err) => return Some(Err(err)),
            };
            services.record_audit(
                actor.clone(),
                call.trust,
                correlation_id,
                target_tab,
                AuditEventKind::SensitiveAction,
                AuditOutcome::Allowed,
                "revoked human pre-authorization grant via MCP".to_owned(),
            );
            Some(Ok(response))
        }
        "action_log_query" if call.trust == TrustLevel::UserDirect => Some(
            execute_action_log_query(&services.action_log, &call.arguments),
        ),
        "action_log_analyze" if call.trust == TrustLevel::UserDirect => Some(
            execute_action_log_analyze(&services.action_log, &call.arguments),
        ),
        "action_log_export" if call.trust == TrustLevel::UserDirect => Some(
            execute_action_log_export(&services.action_log, &call.arguments),
        ),
        _ => None,
    }
}
