use std::collections::{BTreeMap, VecDeque};
use std::sync::Arc;

use browser_core::{
    ActorIdentity, ControlMode, DeviceFormFactor, HandoffReason, HumanAuthorizationDecision,
    InMemoryHookBus, InMemorySkillRegistry, NavigationPolicy, RightsPolicyEvaluator,
    SandboxExecutionPolicy, TabId, TaintFirewall, TerminalBackend, TerminalCommandRequest,
    TerminalCommandResult, ValidatedUrl, VaultConfig, WasiResourceLimits, WasiSandbox,
};
use file_normalizer::{
    ChannelSelection, DocumentNormalizer, NormalizedBundle, ProjectedNormalizedBundle,
};
use web_engine::{SemanticDiff, SemanticGraph};

use crate::protocol::{AgentError, ClientCapabilities, HandoffTicket, McpToolResponse};

/// Pending desktop terminal execution request bound to an active human-handoff ticket.
#[derive(Debug, Clone)]
pub(crate) struct PendingTerminalHandoff {
    pub request: TerminalCommandRequest,
    pub actor: ActorIdentity,
}

/// Internal active handoff ticket paired with the pre-handoff semantic baseline.
pub(crate) struct ActiveHandoffEntry {
    pub ticket: HandoffTicket,
    pub pre_handoff_origin: String,
    pub pre_handoff_graph: SemanticGraph,
    pub pending_terminal: Option<PendingTerminalHandoff>,
}

/// Completed handoff record awaiting one-time `resume_handoff` correlation.
pub(crate) struct CompletedHandoffRecord {
    pub ticket: HandoffTicket,
    pub url: String,
    pub semantic_diff: Option<SemanticDiff>,
    pub human_decision: Option<HumanAuthorizationDecision>,
    pub human_message: Option<String>,
    pub terminal_result: Option<TerminalCommandResult>,
    pub terminal_error: Option<String>,
}

/// Instruction emitted by [`GovernanceCore`] when a policy gate, lifecycle hook, sandbox rule,
/// or circuit breaker requires the orchestrator to transition into [`HandoffState::WaitingForHuman`].
pub(crate) struct HandoffTriggerRequest {
    pub tab_id: TabId,
    pub reason: HandoffReason,
    pub prompt: String,
    pub actor: Option<ActorIdentity>,
    pub correlation_id: Option<String>,
    pub agent_message: Option<String>,
    pub pending_terminal: Option<Box<PendingTerminalHandoff>>,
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

/// Metadata describing an open browser tab for CDP `Target.getTargets`, `/json/list`,
/// and MCP `resources/list`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TabTargetSnapshot {
    /// Registered tab identifier.
    pub tab_id: TabId,
    /// Current URL loaded in the tab (or `"about:blank"`).
    pub url: String,
    /// Current page title (or empty string).
    pub title: String,
    /// Whether this tab is currently the active tab.
    pub active: bool,
}

/// Validated pre-I/O state for a headless grounding request.
pub(crate) struct PreparedGround {
    pub validated_url: ValidatedUrl,
    pub include_set_of_mark: bool,
    pub viewport_width: u32,
    pub viewport_height: u32,
    pub mode: ControlMode,
    pub channel_selection: Option<ChannelSelection>,
    pub include_full_bundle: bool,
}

/// Post-navigation state computed during grounding before optional SoM/diagnostics capture.
pub(crate) struct CommittedGroundNav {
    pub current_url: String,
    pub diff: SemanticDiff,
    pub normalized_bundle: Option<NormalizedBundle>,
    pub projected_bundle: Option<ProjectedNormalizedBundle>,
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
    pub wasi_limits: WasiResourceLimits,
    pub wasi_sandbox: Arc<dyn WasiSandbox>,
    pub custom_wasi_sandbox: bool,
    pub terminal_backend: Arc<dyn TerminalBackend>,
    pub client_capabilities: ClientCapabilities,
    pub active_handoff_tickets: BTreeMap<TabId, ActiveHandoffEntry>,
    pub completed_handoffs: BTreeMap<String, CompletedHandoffRecord>,
    pub completed_handoff_order: VecDeque<String>,
    pub next_handoff_id: u64,
}
