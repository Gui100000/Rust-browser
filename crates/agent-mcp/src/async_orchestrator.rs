//! Runtime-agnostic asynchronous per-tab orchestrator for MCP, CDP, and headless grounding.
//!
//! [`AsyncSharedStateOrchestrator`] pairs a [`web_engine::WebEngineFactory`] with an isolated
//! per-tab [`AsyncTabSession`] registry so every open [`browser_core::TabId`] owns its own
//! [`web_engine::AsyncWebEngineBackend`], [`browser_core::StoragePartitionId`],
//! [`browser_core::HandoffController`], [`HandoffWaitGate`],
//! [`browser_core::MerkleCircuitBreaker`], semantic graph baseline, and resource
//! subscriptions.
//!
//! # Lock Discipline
//!
//! Internal `std::sync::RwLock` and `std::sync::Mutex` guards are acquired strictly around
//! short in-memory lookups and state updates, then dropped **before** any `.await` point.
//! Because [`BoxFuture`] requires `Send`, Rust enforces at compile time that no synchronous
//! lock guard is ever held across an `.await`.

use std::collections::BTreeMap;
use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, RwLock, RwLockReadGuard, RwLockWriteGuard};

use browser_core::{
    ActionSensitivity, ActorIdentity, AgentConfig, AntiLoopCircuitBreaker, AuditEventKind,
    AuditOutcome, AuditRecord, AuditSink, BrowserActionLogStore, ByokProviderRef,
    CircuitBreakerStatus, ControlMode, CoreError, DefaultTaintFirewall, DeviceFormFactor,
    DisabledTerminalBackend, HandoffController, HandoffReason, HandoffResolution, HandoffState,
    InMemoryAuditSink, LlmProviderId, MerkleCircuitBreaker, NavigationPolicy,
    PolicyCheckingWasiSandbox, PreAuthorizationStore, RightsDecision, RightsMetadata,
    RightsPolicyEvaluator, SandboxDecision, SandboxExecutionPolicy, StoragePartitionId, TabId,
    TaintDecision, TaintFirewall, TerminalBackend, TerminalCommandRequest, TerminalCommandResult,
    TrustLevel, ValidatedUrl, VaultConfig, WasiSandbox, redact_sensitive_text,
};
use file_normalizer::{DocumentNormalizer, NormalizationInput, PlainTextNormalizer};
use serde_json::json;
use web_engine::{AsyncWebEngineBackend, SemanticDiff, SemanticGraph, WebEngineFactory};

use crate::handoff_gate::{BoxFuture, HandoffGateEvent, HandoffWaitGate};
use crate::multi_agent_bridge::{HumanInspectionPolicy, MultiAgentBridge};
use crate::orchestrator::{
    MAX_SUBSCRIPTIONS, RollbackTarget, attach_rollback_notice, audit_outcome_for_error,
    bounded_semantic_diff_json, build_page_text_for_normalization, classify_cdp_method,
    classify_grounding_request, classify_mcp_tool, execute_action_log_analyze,
    execute_action_log_delete, execute_action_log_export, execute_action_log_query,
    execute_handoff_delete, execute_handoff_list, execute_handoff_load, execute_handoff_save,
    execute_pre_auth_check, execute_pre_auth_grant, execute_pre_auth_revoke, extract_origin,
    parse_bridge_inspect_arguments, parse_bridge_intervene_arguments,
    parse_bridge_register_arguments, parse_bridge_send_arguments, parse_max_diff_nodes,
    parse_optional_bool, parse_rollback_arguments, parse_terminal_command_arguments,
    parse_wasi_tool_arguments, record_mcp_action_log, redacted_terminal_command_summary,
    validate_resource_uri,
};
use crate::protocol::{
    AgentError, AsyncCdpBridge, AsyncGroundingEndpoint, AsyncMcpServerInterface, CdpCommand,
    CdpResponse, GroundingRequest, GroundingResponse, McpElicitationRequest,
    McpResourceSubscription, McpToolCall, McpToolResponse,
};
use crate::rollback::{
    ActionActor, ActionCheckpoint, ActionCheckpointId, ActionRollbackJournal, ActionSnapshot,
    DEFAULT_CHECKPOINT_CAPACITY_PER_TAB, RollbackNotice, RollbackReceipt,
};
use crate::session_handoff::SessionHandoffWorkspace;

/// Mutable per-tab governance and semantic baseline state protected by a per-tab [`Mutex`].
struct TabSessionState {
    handoff: HandoffController,
    circuit_breaker: MerkleCircuitBreaker,
    last_url: Option<String>,
    last_origin: Option<String>,
    last_graph: Option<SemanticGraph>,
    last_diff: Option<SemanticDiff>,
    subscriptions: Vec<McpResourceSubscription>,
    pending_elicitation: Option<McpElicitationRequest>,
    rollback_journal: ActionRollbackJournal,
    pending_rollback_notice: Option<RollbackNotice>,
}

impl TabSessionState {
    fn snapshot_current(&self) -> ActionSnapshot {
        let url = self.last_url.clone().unwrap_or_default();
        let origin = self.last_origin.clone().unwrap_or_default();
        let graph = self.last_graph.clone().unwrap_or_default();
        ActionSnapshot::from_graph(url, origin, graph)
    }
}

/// Isolated per-tab async execution session owned by [`AsyncSharedStateOrchestrator`].
///
/// Each open [`TabId`] receives its own `Arc<E>` engine instance, [`StoragePartitionId`],
/// [`HandoffWaitGate`], [`HandoffController`], [`MerkleCircuitBreaker`], semantic graph
/// baseline, and MCP resource subscription list so concurrent tabs never contend on a shared
/// engine lock or leak state across tabs.
pub struct AsyncTabSession<E: AsyncWebEngineBackend> {
    tab_id: TabId,
    engine: Arc<E>,
    storage_partition: StoragePartitionId,
    handoff_gate: Arc<HandoffWaitGate>,
    state: Mutex<TabSessionState>,
}

impl<E: AsyncWebEngineBackend> fmt::Debug for AsyncTabSession<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AsyncTabSession")
            .field("tab_id", &self.tab_id)
            .field("storage_partition", &self.storage_partition)
            .field("handoff_gate", &self.handoff_gate)
            .finish_non_exhaustive()
    }
}

impl<E: AsyncWebEngineBackend> AsyncTabSession<E> {
    fn new(
        tab_id: TabId,
        engine: E,
        storage_partition: StoragePartitionId,
        initial_mode: ControlMode,
        config: &AgentConfig,
        rollback_capacity_per_tab: usize,
    ) -> Self {
        let mut circuit_breaker = MerkleCircuitBreaker::new(config.circuit_breaker_max_repeats);
        let _ = circuit_breaker.record_action_hash(SemanticGraph::default().stability_root_hash());
        Self {
            tab_id,
            engine: Arc::new(engine),
            storage_partition,
            handoff_gate: Arc::new(HandoffWaitGate::new()),
            state: Mutex::new(TabSessionState {
                handoff: HandoffController::new(initial_mode, config.zero_token_sleep_enabled),
                circuit_breaker,
                last_url: None,
                last_origin: None,
                last_graph: None,
                last_diff: None,
                subscriptions: Vec::new(),
                pending_elicitation: None,
                rollback_journal: ActionRollbackJournal::with_capacity(rollback_capacity_per_tab),
                pending_rollback_notice: None,
            }),
        }
    }

    fn lock_state(&self) -> MutexGuard<'_, TabSessionState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Returns the [`TabId`] owned by this session.
    #[must_use]
    pub const fn tab_id(&self) -> TabId {
        self.tab_id
    }

    /// Returns a cloned `Arc` handle to this tab's isolated [`AsyncWebEngineBackend`].
    #[must_use]
    pub fn engine(&self) -> Arc<E> {
        Arc::clone(&self.engine)
    }

    /// Returns the [`StoragePartitionId`] assigned to this tab.
    #[must_use]
    pub const fn storage_partition(&self) -> &StoragePartitionId {
        &self.storage_partition
    }

    /// Returns a cloned `Arc` handle to this tab's [`HandoffWaitGate`].
    #[must_use]
    pub fn handoff_gate(&self) -> Arc<HandoffWaitGate> {
        Arc::clone(&self.handoff_gate)
    }

    /// Returns the current [`HandoffState`] of this tab.
    #[must_use]
    pub fn handoff_state(&self) -> HandoffState {
        self.lock_state().handoff.state()
    }

    /// Returns a snapshot of this tab's last recorded origin, if any.
    #[must_use]
    pub fn last_origin(&self) -> Option<String> {
        self.lock_state().last_origin.clone()
    }

    /// Returns a snapshot of this tab's last extracted [`SemanticGraph`], if any.
    #[must_use]
    pub fn last_graph(&self) -> Option<SemanticGraph> {
        self.lock_state().last_graph.clone()
    }

    /// Returns a snapshot of active [`McpResourceSubscription`] entries registered on this tab.
    #[must_use]
    pub fn subscriptions(&self) -> Vec<McpResourceSubscription> {
        self.lock_state().subscriptions.clone()
    }

    /// Returns a snapshot of the pending [`McpElicitationRequest`] on this tab, if any.
    #[must_use]
    pub fn pending_elicitation(&self) -> Option<McpElicitationRequest> {
        self.lock_state().pending_elicitation.clone()
    }

    /// Returns a chronological (oldest-to-newest) snapshot of action checkpoints recorded on this tab.
    #[must_use]
    pub fn action_checkpoints(&self) -> Vec<ActionCheckpoint> {
        self.lock_state().rollback_journal.peek_history(self.tab_id)
    }

    /// Returns a snapshot of the pending [`RollbackNotice`] awaiting delivery to the agent on this
    /// tab, if any.
    #[must_use]
    pub fn pending_rollback_notice(&self) -> Option<RollbackNotice> {
        self.lock_state().pending_rollback_notice.clone()
    }
}

struct TabRegistry<E: AsyncWebEngineBackend> {
    tabs: BTreeMap<TabId, Arc<AsyncTabSession<E>>>,
    active_tab_id: Option<TabId>,
}

/// Runtime-agnostic asynchronous per-tab orchestrator for MCP, CDP, and headless grounding.
///
/// Constructs an isolated [`AsyncTabSession`] via `F: WebEngineFactory` for every registered
/// [`TabId`] and enforces per-tab Zero-Token Sleep, fail-closed [`TaintFirewall`] checks,
/// [`NavigationPolicy`], [`RightsPolicyEvaluator`], bounded [`SemanticDiff`] with cross-origin
/// baseline resets, [`MerkleCircuitBreaker`], BYOK [`VaultConfig`] governance, and non-pausable
/// [`AuditSink`] logging.
///
/// # Examples
///
/// ```rust
/// use std::task::{Context, Poll, Waker};
/// use agent_mcp::{
///     AsyncMcpServerInterface, AsyncSharedStateOrchestrator, HandoffGateEvent, McpToolCall,
/// };
/// use browser_core::{HandoffResolution, StoragePartitionId, TabId, TrustLevel};
/// use web_engine::AsyncMockWebEngineFactory;
///
/// let orchestrator = AsyncSharedStateOrchestrator::new(AsyncMockWebEngineFactory::new());
/// orchestrator
///     .register_tab(TabId(1), StoragePartitionId("session:tab-1".to_owned()))
///     .expect("tab 1 should register");
///
/// let mut cx = Context::from_waker(Waker::noop());
/// let mut nav = orchestrator.handle_tool_call(
///     McpToolCall::navigate("https://www.rust-lang.org", TrustLevel::UserDirect)
///         .with_tab_id(TabId(1)),
/// );
/// match nav.as_mut().poll(&mut cx) {
///     Poll::Ready(Ok(resp)) => assert!(resp.success),
///     other => panic!("expected Ready(Ok(_)), got {other:?}"),
/// }
///
/// // Emergency stop suspends Tab 1's HandoffWaitGate; resolve_handoff wakes it cleanly.
/// orchestrator.emergency_stop(TabId(1));
/// let mut wait_fut = orchestrator.await_handoff_resume(TabId(1));
/// assert_eq!(wait_fut.as_mut().poll(&mut cx), Poll::Pending);
///
/// orchestrator
///     .resolve_handoff(TabId(1), HandoffResolution::Approved, Some("operator approved".to_owned()))
///     .expect("resolve_handoff should succeed");
/// assert_eq!(
///     wait_fut.as_mut().poll(&mut cx),
///     Poll::Ready(HandoffGateEvent::Resumed)
/// );
/// ```
pub struct AsyncSharedStateOrchestrator<F: WebEngineFactory> {
    factory: F,
    config: AgentConfig,
    initial_mode: ControlMode,
    taint_firewall: Arc<dyn TaintFirewall>,
    navigation_policy: NavigationPolicy,
    rights_evaluator: RightsPolicyEvaluator,
    normalizer: Arc<dyn DocumentNormalizer>,
    audit_sink: Arc<dyn AuditSink>,
    multi_agent_bridge: MultiAgentBridge,
    vault_config: VaultConfig,
    device_form_factor: DeviceFormFactor,
    sandbox_policy: SandboxExecutionPolicy,
    wasi_sandbox: Arc<dyn WasiSandbox>,
    custom_wasi_sandbox: bool,
    terminal_backend: Arc<dyn TerminalBackend>,
    registry: RwLock<TabRegistry<F::Engine>>,
    next_subscription_id: AtomicU64,
    rollback_capacity_per_tab: usize,
    session_handoff_workspace: SessionHandoffWorkspace,
    action_log: BrowserActionLogStore,
    pre_auth_store: PreAuthorizationStore,
}

impl<F: WebEngineFactory> fmt::Debug for AsyncSharedStateOrchestrator<F> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let reg = self.read_registry();
        f.debug_struct("AsyncSharedStateOrchestrator")
            .field("active_tab_id", &reg.active_tab_id)
            .field("tab_count", &reg.tabs.len())
            .field("initial_mode", &self.initial_mode)
            .finish_non_exhaustive()
    }
}

impl<F: WebEngineFactory> AsyncSharedStateOrchestrator<F> {
    /// Creates a new [`AsyncSharedStateOrchestrator`] using `factory` with default
    /// [`AgentConfig`], [`ControlMode::AutonomousAgent`], strict [`DefaultTaintFirewall`],
    /// default [`NavigationPolicy`], default [`RightsPolicyEvaluator`], and an
    /// [`InMemoryAuditSink`].
    #[must_use]
    pub fn new(factory: F) -> Self {
        Self::with_config(factory, AgentConfig::default())
    }

    /// Creates a new [`AsyncSharedStateOrchestrator`] using `factory` and an explicit
    /// [`AgentConfig`].
    #[must_use]
    pub fn with_config(factory: F, config: AgentConfig) -> Self {
        let audit_sink: Arc<dyn AuditSink> = Arc::new(InMemoryAuditSink::default());
        let multi_agent_bridge = MultiAgentBridge::with_audit_sink(
            HumanInspectionPolicy::default(),
            Arc::clone(&audit_sink),
        );
        Self {
            factory,
            config,
            initial_mode: ControlMode::AutonomousAgent,
            taint_firewall: Arc::new(DefaultTaintFirewall::new(true)),
            navigation_policy: NavigationPolicy::default(),
            rights_evaluator: RightsPolicyEvaluator::default(),
            normalizer: Arc::new(PlainTextNormalizer),
            audit_sink,
            multi_agent_bridge,
            vault_config: VaultConfig::default(),
            device_form_factor: DeviceFormFactor::Desktop,
            sandbox_policy: SandboxExecutionPolicy::default(),
            wasi_sandbox: Arc::new(PolicyCheckingWasiSandbox::with_noop(
                DeviceFormFactor::Desktop,
                SandboxExecutionPolicy::default(),
            )),
            custom_wasi_sandbox: false,
            terminal_backend: Arc::new(DisabledTerminalBackend),
            registry: RwLock::new(TabRegistry {
                tabs: BTreeMap::new(),
                active_tab_id: None,
            }),
            next_subscription_id: AtomicU64::new(1),
            rollback_capacity_per_tab: DEFAULT_CHECKPOINT_CAPACITY_PER_TAB,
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

    /// Configures the bounded per-tab ring capacity of each tab's [`ActionRollbackJournal`].
    #[must_use]
    pub const fn with_rollback_capacity(mut self, max_checkpoints_per_tab: usize) -> Self {
        self.rollback_capacity_per_tab = if max_checkpoints_per_tab == 0 {
            1
        } else {
            max_checkpoints_per_tab
        };
        self
    }

    /// Sets the initial [`ControlMode`] assigned to newly registered tabs.
    #[must_use]
    pub const fn with_initial_mode(mut self, mode: ControlMode) -> Self {
        self.initial_mode = mode;
        self
    }

    /// Overrides the configured non-pausable compliance [`AuditSink`].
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

    /// Overrides the configured non-secret BYOK [`VaultConfig`] metadata.
    #[must_use]
    pub fn with_vault_config(mut self, vault_config: VaultConfig) -> Self {
        self.vault_config = vault_config;
        self
    }

    /// Overrides the configured [`TaintFirewall`].
    #[must_use]
    pub fn with_taint_firewall<T: TaintFirewall + 'static>(mut self, firewall: T) -> Self {
        self.taint_firewall = Arc::new(firewall);
        self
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

    /// Overrides the configured [`DocumentNormalizer`] used during headless grounding.
    #[must_use]
    pub fn with_normalizer<N: DocumentNormalizer + 'static>(mut self, normalizer: N) -> Self {
        self.normalizer = Arc::new(normalizer);
        self
    }

    /// Configures the active [`DeviceFormFactor`] used to evaluate WASI and desktop terminal
    /// sandbox boundaries (defaults to [`DeviceFormFactor::Desktop`]).
    #[must_use]
    pub fn with_device_form_factor(mut self, form_factor: DeviceFormFactor) -> Self {
        self.set_device_form_factor(form_factor);
        self
    }

    /// Updates the active [`DeviceFormFactor`] on this orchestrator.
    pub fn set_device_form_factor(&mut self, form_factor: DeviceFormFactor) {
        self.device_form_factor = form_factor;
        if !self.custom_wasi_sandbox {
            self.wasi_sandbox = Arc::new(PolicyCheckingWasiSandbox::with_noop(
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

    /// Replaces the configured [`SandboxExecutionPolicy`].
    pub fn set_sandbox_policy(&mut self, policy: SandboxExecutionPolicy) {
        self.sandbox_policy = policy;
        if !self.custom_wasi_sandbox {
            self.wasi_sandbox = Arc::new(PolicyCheckingWasiSandbox::with_noop(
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

    /// Replaces the configured [`WasiSandbox`] implementation.
    pub fn set_wasi_sandbox<W: WasiSandbox + 'static>(&mut self, sandbox: W) {
        self.wasi_sandbox = Arc::new(sandbox);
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

    /// Replaces the configured desktop [`TerminalBackend`] implementation.
    pub fn set_terminal_backend<T: TerminalBackend + 'static>(&mut self, backend: T) {
        self.terminal_backend = Arc::new(backend);
    }

    /// Returns a shared reference to the configured [`TerminalBackend`].
    #[must_use]
    pub fn terminal_backend(&self) -> &dyn TerminalBackend {
        self.terminal_backend.as_ref()
    }

    /// Authorizes and executes a desktop [`TerminalCommandRequest`] for `tab_id` after an explicit
    /// human [`HandoffResolution`] (`Approved`, `Denied`, or `Cancelled`).
    ///
    /// Mints the non-forgeable [`browser_core::TerminalApprovalToken`] via
    /// [`SandboxExecutionPolicy::authorize_terminal_with_human`] **only** when `resolution` is
    /// [`HandoffResolution::Approved`] on [`DeviceFormFactor::Desktop`] for non-untrusted requests,
    /// resolves any pending [`HandoffState::WaitingForHuman`] state on `tab_id`, and records
    /// redacted compliance events on the non-pausable [`AuditSink`].
    ///
    /// # Errors
    /// - Returns [`AgentError::Core`] with [`CoreError::TabNotFound`] if `tab_id` is not registered.
    /// - Returns [`AgentError::Core`] with [`CoreError::ConfigError`] if `request` fails validation.
    /// - Returns [`AgentError::TaintDenied`] if policy, device form factor, trust provenance,
    ///   human resolution, or the underlying [`TerminalBackend`] denies execution.
    pub fn approve_and_run_terminal_command(
        &self,
        tab_id: TabId,
        request: &TerminalCommandRequest,
        resolution: HandoffResolution,
        actor: ActorIdentity,
    ) -> Result<TerminalCommandResult, AgentError> {
        let session = self.tab_session(tab_id)?;
        let cmd_summary = redacted_terminal_command_summary(request);

        let token = match self.sandbox_policy.authorize_terminal_with_human(
            self.device_form_factor,
            &resolution,
            tab_id,
            request,
        ) {
            Ok(token) => token,
            Err(err) => {
                if matches!(
                    session.handoff_state(),
                    HandoffState::WaitingForHuman { .. }
                ) && matches!(
                    resolution,
                    HandoffResolution::Denied { .. } | HandoffResolution::Cancelled
                ) {
                    let _ = self.resolve_handoff(tab_id, resolution, None);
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
                    format!(
                        "desktop terminal command authorization rejected ({cmd_summary}): {agent_err}"
                    ),
                );
                return Err(agent_err);
            }
        };

        if matches!(
            session.handoff_state(),
            HandoffState::WaitingForHuman { .. }
        ) {
            let _ = self.resolve_handoff(tab_id, HandoffResolution::Approved, None);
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

    fn read_registry(&self) -> RwLockReadGuard<'_, TabRegistry<F::Engine>> {
        self.registry.read().unwrap_or_else(PoisonError::into_inner)
    }

    fn write_registry(&self) -> RwLockWriteGuard<'_, TabRegistry<F::Engine>> {
        self.registry
            .write()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// Returns a shared reference to the configured [`AgentConfig`].
    #[must_use]
    pub const fn config(&self) -> &AgentConfig {
        &self.config
    }

    /// Returns a shared reference to the configured non-pausable [`AuditSink`].
    #[must_use]
    pub fn audit_sink(&self) -> &dyn AuditSink {
        self.audit_sink.as_ref()
    }

    /// Returns a point-in-time snapshot of all recorded compliance [`AuditRecord`] entries.
    #[must_use]
    pub fn audit_records(&self) -> Vec<AuditRecord> {
        self.audit_sink.snapshot()
    }

    /// Returns a shared reference to the configured non-secret BYOK [`VaultConfig`].
    #[must_use]
    pub const fn vault_config(&self) -> &VaultConfig {
        &self.vault_config
    }

    /// Returns a shared reference to the configured [`RightsPolicyEvaluator`].
    #[must_use]
    pub const fn rights_evaluator(&self) -> &RightsPolicyEvaluator {
        &self.rights_evaluator
    }

    /// Returns the number of currently registered tabs.
    #[must_use]
    pub fn tab_count(&self) -> usize {
        self.read_registry().tabs.len()
    }

    /// Returns the currently active [`TabId`], if any tabs are registered.
    #[must_use]
    pub fn active_tab_id(&self) -> Option<TabId> {
        self.read_registry().active_tab_id
    }

    /// Registers a new isolated [`AsyncTabSession`] for `tab_id` and `partition`, constructing
    /// its dedicated engine via [`WebEngineFactory::create_engine`].
    ///
    /// If no active tab is currently selected, `tab_id` becomes the active tab.
    ///
    /// # Errors
    /// Returns [`AgentError::Protocol`] if `tab_id` is already registered.
    pub fn register_tab(
        &self,
        tab_id: TabId,
        partition: StoragePartitionId,
    ) -> Result<(), AgentError> {
        {
            let reg = self.read_registry();
            if reg.tabs.contains_key(&tab_id) {
                return Err(AgentError::Protocol(format!(
                    "tab {} is already registered",
                    tab_id.0
                )));
            }
        }

        // Construct the per-tab engine outside the registry write lock.
        let engine = self.factory.create_engine(tab_id.0);
        let session = Arc::new(AsyncTabSession::new(
            tab_id,
            engine,
            partition,
            self.initial_mode,
            &self.config,
            self.rollback_capacity_per_tab,
        ));

        let mut reg = self.write_registry();
        if reg.tabs.contains_key(&tab_id) {
            return Err(AgentError::Protocol(format!(
                "tab {} is already registered",
                tab_id.0
            )));
        }
        reg.tabs.insert(tab_id, session);
        if reg.active_tab_id.is_none() {
            reg.active_tab_id = Some(tab_id);
        }
        Ok(())
    }

    /// Closes and removes `tab_id`, permanently closing and waking its [`HandoffWaitGate`] so
    /// any parked [`crate::HandoffWaitFuture`] resolves immediately with
    /// [`HandoffGateEvent::TabClosed`].
    ///
    /// # Errors
    /// Returns [`AgentError::Core`] with [`CoreError::TabNotFound`] if `tab_id` is not registered.
    pub fn close_tab(&self, tab_id: TabId) -> Result<(), AgentError> {
        let removed = {
            let mut reg = self.write_registry();
            let Some(session) = reg.tabs.remove(&tab_id) else {
                return Err(AgentError::Core(CoreError::TabNotFound(tab_id)));
            };
            if reg.active_tab_id == Some(tab_id) {
                reg.active_tab_id = reg.tabs.keys().next().copied();
            }
            session
        };

        // Wake parked waiters strictly outside any registry lock.
        removed.handoff_gate.notify_closed();
        Ok(())
    }

    /// Sets the active [`TabId`] used when requests omit an explicit `tab_id`.
    ///
    /// # Errors
    /// Returns [`AgentError::Core`] with [`CoreError::TabNotFound`] if `tab_id` is not registered.
    pub fn set_active_tab(&self, tab_id: TabId) -> Result<(), AgentError> {
        let mut reg = self.write_registry();
        if !reg.tabs.contains_key(&tab_id) {
            return Err(AgentError::Core(CoreError::TabNotFound(tab_id)));
        }
        reg.active_tab_id = Some(tab_id);
        Ok(())
    }

    /// Returns a cloned `Arc` handle to the [`AsyncTabSession`] for `tab_id`.
    ///
    /// # Errors
    /// Returns [`AgentError::Core`] with [`CoreError::TabNotFound`] if `tab_id` is not registered.
    pub fn tab_session(
        &self,
        tab_id: TabId,
    ) -> Result<Arc<AsyncTabSession<F::Engine>>, AgentError> {
        self.read_registry()
            .tabs
            .get(&tab_id)
            .cloned()
            .ok_or(AgentError::Core(CoreError::TabNotFound(tab_id)))
    }

    /// Returns the per-tab [`HandoffWaitGate`] handle for `tab_id` so callers can await handoff
    /// resolution with zero polling and without holding any orchestrator lock.
    ///
    /// # Errors
    /// Returns [`AgentError::Core`] with [`CoreError::TabNotFound`] if `tab_id` is not registered.
    pub fn tab_handoff_gate(&self, tab_id: TabId) -> Result<Arc<HandoffWaitGate>, AgentError> {
        self.tab_session(tab_id).map(|s| s.handoff_gate())
    }

    /// Returns the current [`HandoffState`] for `tab_id`.
    ///
    /// # Errors
    /// Returns [`AgentError::Core`] with [`CoreError::TabNotFound`] if `tab_id` is not registered.
    pub fn tab_handoff_state(&self, tab_id: TabId) -> Result<HandoffState, AgentError> {
        Ok(self.tab_session(tab_id)?.handoff_state())
    }

    /// Returns the pending [`McpElicitationRequest`] for `tab_id`, if any.
    ///
    /// # Errors
    /// Returns [`AgentError::Core`] with [`CoreError::TabNotFound`] if `tab_id` is not registered.
    pub fn tab_pending_elicitation(
        &self,
        tab_id: TabId,
    ) -> Result<Option<McpElicitationRequest>, AgentError> {
        Ok(self.tab_session(tab_id)?.pending_elicitation())
    }

    /// Returns the [`StoragePartitionId`] assigned to `tab_id`.
    ///
    /// # Errors
    /// Returns [`AgentError::Core`] with [`CoreError::TabNotFound`] if `tab_id` is not registered.
    pub fn tab_storage_partition(&self, tab_id: TabId) -> Result<StoragePartitionId, AgentError> {
        Ok(self.tab_session(tab_id)?.storage_partition().clone())
    }

    /// Returns a cloned `Arc` handle to the isolated [`AsyncWebEngineBackend`] for `tab_id`.
    ///
    /// # Errors
    /// Returns [`AgentError::Core`] with [`CoreError::TabNotFound`] if `tab_id` is not registered.
    pub fn tab_engine(&self, tab_id: TabId) -> Result<Arc<F::Engine>, AgentError> {
        Ok(self.tab_session(tab_id)?.engine())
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
        Ok(self.tab_session(tab_id)?.action_checkpoints())
    }

    /// Returns a non-destructive snapshot of the pending [`RollbackNotice`] awaiting delivery to
    /// the agent on `tab_id`, if any.
    ///
    /// # Errors
    /// Returns [`AgentError::Core`] with [`CoreError::TabNotFound`] if `tab_id` is not registered.
    pub fn pending_rollback_notice(
        &self,
        tab_id: TabId,
    ) -> Result<Option<RollbackNotice>, AgentError> {
        Ok(self.tab_session(tab_id)?.pending_rollback_notice())
    }

    /// Rolls back `steps` (`>= 1`) recorded mutating actions on `tab_id` on behalf of a local
    /// human operator (`ActorIdentity::Human`, `TrustLevel::UserDirect`), even while an agent
    /// is actively running on `tab_id` or other concurrent tabs.
    ///
    /// Restores the tab's snapshot baseline, resets `tab_id`'s [`MerkleCircuitBreaker`], queues
    /// a [`RollbackNotice`] with `human_reason` for the agent's next tool response, and records
    /// an immutable non-pausable [`AuditSink`] entry without affecting any other tab.
    ///
    /// # Errors
    /// - Returns [`AgentError::Core`] with [`CoreError::TabNotFound`] if `tab_id` is not registered.
    /// - Returns [`AgentError::Rollback`] if `steps == 0`, `human_reason` is empty/too long, or
    ///   `steps` exceeds retained history.
    pub fn rollback_agent_steps(
        &self,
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
        &self,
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
        &self,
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
        &self,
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
        &self,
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

        let session = self.tab_session(tab_id)?;
        let receipt = {
            let mut state = session.lock_state();
            let receipt = match target {
                RollbackTarget::Steps(steps) => {
                    state
                        .rollback_journal
                        .rollback_steps(tab_id, steps, human_reason)?
                }
                RollbackTarget::Checkpoint(checkpoint_id) => state
                    .rollback_journal
                    .restore_to_checkpoint(tab_id, checkpoint_id, human_reason)?,
            };

            let restored_graph = receipt
                .restored_snapshot
                .semantic_graph
                .clone()
                .unwrap_or_else(|| SemanticGraph::new(&receipt.target_url, ""));
            let restored_stability_hash = receipt.restored_snapshot.stability_root_hash;
            let notice = RollbackNotice::from_receipt(&receipt);

            state.last_url = if receipt.target_url.is_empty() {
                None
            } else {
                Some(receipt.target_url.clone())
            };
            state.last_origin = if receipt.restored_snapshot.origin.is_empty() {
                None
            } else {
                Some(receipt.restored_snapshot.origin.clone())
            };
            state.last_graph = Some(restored_graph);
            state.last_diff = None;
            state.circuit_breaker.reset();
            let _ = state
                .circuit_breaker
                .record_action_hash(restored_stability_hash);
            state.pending_rollback_notice = Some(notice);
            receipt
        };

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

    /// Awaits handoff resolution (or tab closure) for `tab_id` via its [`HandoffWaitGate`] with
    /// zero polling loops and zero locks held across `.await`.
    ///
    /// If `tab_id` is not registered or was already closed, the returned future resolves
    /// immediately with [`HandoffGateEvent::TabClosed`].
    pub fn await_handoff_resume(&self, tab_id: TabId) -> BoxFuture<'_, HandoffGateEvent> {
        let gate = self.tab_handoff_gate(tab_id).ok();
        Box::pin(async move {
            match gate {
                Some(gate) => gate.wait_until_resumed().await,
                None => HandoffGateEvent::TabClosed,
            }
        })
    }

    /// Transitions `tab_id` into [`HandoffState::WaitingForHuman`] (Zero-Token Sleep), suspends
    /// its [`HandoffWaitGate`], pauses its subscriptions, records a pending
    /// [`McpElicitationRequest`], and emits a compliance [`AuditEventKind::HandoffTriggered`]
    /// record on the non-pausable [`AuditSink`].
    ///
    /// Other tabs remain completely unaffected.
    ///
    /// # Errors
    /// Returns [`AgentError::Core`] with [`CoreError::TabNotFound`] if `tab_id` is not registered.
    pub fn trigger_human_handoff(
        &self,
        tab_id: TabId,
        reason: HandoffReason,
        prompt: &str,
    ) -> Result<(), AgentError> {
        let session = self.tab_session(tab_id)?;
        self.trigger_tab_handoff_inner(&session, reason, prompt, None, None);
        Ok(())
    }

    /// Immediately halts agent execution on `tab_id` ("Stop Agent / Take Control"), transitions
    /// that tab's [`HandoffController`] into [`HandoffState::WaitingForHuman`] with
    /// [`HandoffReason::ManualEmergencyStop`], suspends its [`HandoffWaitGate`], pauses its
    /// subscriptions, records an [`McpElicitationRequest`], and logs an
    /// [`AuditEventKind::EmergencyStop`] compliance audit entry.
    ///
    /// Other tabs remain completely unaffected. If `tab_id` is not registered, this is a no-op
    /// after recording an error audit entry.
    pub fn emergency_stop(&self, tab_id: TabId) {
        let prompt = "Emergency stop activated by human operator; agent execution halted.";
        let Ok(session) = self.tab_session(tab_id) else {
            self.record_audit(
                ActorIdentity::Human,
                TrustLevel::UserDirect,
                None,
                Some(tab_id),
                AuditEventKind::EmergencyStop,
                AuditOutcome::Error {
                    message: CoreError::TabNotFound(tab_id).to_string(),
                },
                "emergency stop targeted unregistered tab",
            );
            return;
        };

        {
            let mut state = session.lock_state();
            state.handoff.emergency_stop();
            for sub in &mut state.subscriptions {
                sub.paused_for_human = true;
            }
            state.pending_elicitation = Some(McpElicitationRequest {
                tab_id,
                reason: HandoffReason::ManualEmergencyStop,
                prompt: prompt.to_owned(),
                actor: Some(ActorIdentity::Human),
                correlation_id: None,
            });
        }
        session.handoff_gate.suspend();
        self.record_audit(
            ActorIdentity::Human,
            TrustLevel::UserDirect,
            None,
            Some(tab_id),
            AuditEventKind::EmergencyStop,
            AuditOutcome::HumanApprovalRequired,
            prompt,
        );
    }

    /// Resolves a pending [`HandoffState::WaitingForHuman`] pause on `tab_id` with an explicit
    /// [`HandoffResolution`] (`Approved`, `Denied`, or `Cancelled`), resets that tab's
    /// [`MerkleCircuitBreaker`], unpauses its subscriptions when active, records an
    /// [`AuditEventKind::HandoffResolved`] compliance audit entry, and wakes all parked
    /// [`HandoffWaitGate`] waiters on `tab_id` exactly once with zero polling.
    ///
    /// - [`HandoffResolution::Approved`] restores the `previous_mode` active before handoff.
    /// - [`HandoffResolution::Denied`] and [`HandoffResolution::Cancelled`] default fail-closed
    ///   to [`ControlMode::HumanGui`].
    ///
    /// # Errors
    /// - Returns [`AgentError::Core`] with [`CoreError::TabNotFound`] if `tab_id` is not registered.
    /// - Returns [`AgentError::Core`] with [`CoreError::InvalidTransition`] if `tab_id` is not
    ///   currently in [`HandoffState::WaitingForHuman`].
    pub fn resolve_handoff(
        &self,
        tab_id: TabId,
        resolution: HandoffResolution,
        audit_reason: Option<String>,
    ) -> Result<HandoffState, AgentError> {
        let session = self.tab_session(tab_id)?;

        let (new_state, pending_corr_id, audit_outcome, summary) = {
            let mut state = session.lock_state();
            let pending_corr_id = state
                .pending_elicitation
                .as_ref()
                .and_then(|req| req.correlation_id.clone());

            let next_mode = match state.handoff.state() {
                HandoffState::WaitingForHuman { previous_mode, .. } => match &resolution {
                    HandoffResolution::Approved => previous_mode,
                    HandoffResolution::Denied { .. } | HandoffResolution::Cancelled => {
                        ControlMode::HumanGui
                    }
                },
                HandoffState::Active { .. } => {
                    let err = CoreError::InvalidTransition(
                        "cannot resolve_handoff when not in WaitingForHuman state".to_owned(),
                    );
                    drop(state);
                    self.record_audit(
                        ActorIdentity::Human,
                        TrustLevel::UserDirect,
                        pending_corr_id.as_deref(),
                        Some(tab_id),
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
                        .or_else(|| audit_reason.clone())
                        .unwrap_or_else(|| "human operator denied handoff".to_owned()),
                },
                HandoffResolution::Cancelled => AuditOutcome::Denied {
                    reason: audit_reason
                        .clone()
                        .unwrap_or_else(|| "human operator cancelled handoff".to_owned()),
                },
            };

            let summary = match audit_reason {
                Some(ref reason) if !reason.trim().is_empty() => {
                    format!("human resolved handoff ({resolution:?}) -> {next_mode:?}: {reason}")
                }
                _ => format!("human resolved handoff ({resolution:?}) -> {next_mode:?}"),
            };

            state.handoff.resolve_from_human(resolution, next_mode)?;
            let seed_hash = state.last_graph.as_ref().map_or_else(
                || SemanticGraph::default().stability_root_hash(),
                SemanticGraph::stability_root_hash,
            );
            state.circuit_breaker.reset();
            let _ = state.circuit_breaker.record_action_hash(seed_hash);
            state.last_diff = None;
            state.pending_elicitation = None;

            let paused = !state.handoff.can_emit_agent_updates();
            for sub in &mut state.subscriptions {
                sub.paused_for_human = paused;
            }
            let new_state = state.handoff.state();
            (new_state, pending_corr_id, audit_outcome, summary)
        };

        self.record_audit(
            ActorIdentity::Human,
            TrustLevel::UserDirect,
            pending_corr_id.as_deref(),
            Some(tab_id),
            AuditEventKind::HandoffResolved,
            audit_outcome,
            summary,
        );

        // Wake parked waiters strictly outside any state mutex.
        session.handoff_gate.notify_resumed();
        Ok(new_state)
    }

    fn resolve_session(
        &self,
        requested: Option<TabId>,
    ) -> Result<Arc<AsyncTabSession<F::Engine>>, AgentError> {
        let reg = self.read_registry();
        let tab_id = requested
            .or(reg.active_tab_id)
            .ok_or(AgentError::Core(CoreError::TabNotFound(TabId(0))))?;
        reg.tabs
            .get(&tab_id)
            .cloned()
            .ok_or(AgentError::Core(CoreError::TabNotFound(tab_id)))
    }

    fn validate_navigation_url(&self, raw: &str) -> Result<ValidatedUrl, AgentError> {
        self.navigation_policy
            .validate_url(raw)
            .map_err(|err| match err {
                CoreError::NavigationBlocked(reason) => AgentError::NavigationBlocked(reason),
                other => AgentError::Core(other),
            })
    }

    fn enforce_rights_policy(
        &self,
        url: &str,
        mode: ControlMode,
        page_metadata: Option<&RightsMetadata>,
    ) -> Result<RightsDecision, AgentError> {
        match self.rights_evaluator.evaluate_url(url, mode, page_metadata) {
            RightsDecision::BlockAutomatedIngestion { reason } => {
                Err(AgentError::RightsOptOutBlocked { reason })
            }
            decision => Ok(decision),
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

    fn trigger_tab_handoff_inner(
        &self,
        session: &AsyncTabSession<F::Engine>,
        reason: HandoffReason,
        prompt: &str,
        actor: Option<ActorIdentity>,
        correlation_id: Option<String>,
    ) {
        let tab_id = session.tab_id;
        {
            let mut state = session.lock_state();
            state.handoff.request_human_intervention(reason);
            for sub in &mut state.subscriptions {
                sub.paused_for_human = true;
            }
            state.pending_elicitation = Some(McpElicitationRequest {
                tab_id,
                reason,
                prompt: prompt.to_owned(),
                actor: actor.clone(),
                correlation_id: correlation_id.clone(),
            });
        }
        session.handoff_gate.suspend();
        let audit_actor = actor.unwrap_or_default();
        self.record_audit(
            audit_actor.clone(),
            audit_actor.default_trust_level(),
            correlation_id.as_deref(),
            Some(tab_id),
            AuditEventKind::HandoffTriggered,
            AuditOutcome::HumanApprovalRequired,
            format!("human handoff triggered ({reason:?}): {prompt}"),
        );
    }

    fn enforce_taint_policy(
        &self,
        session: &AsyncTabSession<F::Engine>,
        trust: TrustLevel,
        sensitivity: ActionSensitivity,
        actor: &ActorIdentity,
        correlation_id: Option<&str>,
    ) -> Result<(), AgentError> {
        let tab_id = session.tab_id;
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
                self.trigger_tab_handoff_inner(
                    session,
                    handoff_reason,
                    &reason,
                    Some(actor.clone()),
                    correlation_id.map(str::to_owned),
                );
                Err(AgentError::HumanApprovalRequired(reason))
            }
        }
    }

    fn check_tab_active_and_mode(
        session: &AsyncTabSession<F::Engine>,
    ) -> Result<ControlMode, AgentError> {
        let state = session.lock_state();
        if !state.handoff.can_emit_agent_updates() {
            return Err(AgentError::ZeroTokenSleepActive);
        }
        let mode = match state.handoff.state() {
            HandoffState::Active { mode } => mode,
            HandoffState::WaitingForHuman { previous_mode, .. } => previous_mode,
        };
        Ok(mode)
    }

    fn record_circuit_breaker_and_maybe_trip(
        &self,
        session: &AsyncTabSession<F::Engine>,
        stability_hash: u64,
        actor: &ActorIdentity,
        trust: TrustLevel,
        correlation_id: Option<&str>,
    ) -> Result<(), AgentError> {
        let status = {
            let mut state = session.lock_state();
            state.circuit_breaker.record_action_hash(stability_hash)
        };
        if let CircuitBreakerStatus::Tripped {
            consecutive_no_op_actions,
        } = status
        {
            let tab_id = session.tab_id;
            self.record_audit(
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
            self.trigger_tab_handoff_inner(
                session,
                HandoffReason::CircuitBreakerTripped,
                "Agent repeated 3 actions without DOM/semantic mutation; human handoff required.",
                Some(actor.clone()),
                correlation_id.map(str::to_owned),
            );
            return Err(AgentError::CircuitBreakerTripped);
        }
        Ok(())
    }

    async fn handle_tool_call_inner(
        &self,
        call: McpToolCall,
        actor: &ActorIdentity,
        correlation_id: Option<&str>,
    ) -> Result<(TabId, McpToolResponse), AgentError> {
        let session = self.resolve_session(call.tab_id)?;
        let target_tab = session.tab_id;

        if call.tool_name.as_str() == "rollback_agent_steps" {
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
            if !receipt.target_url.is_empty() {
                let engine = session.engine();
                let _ = engine.navigate(&receipt.target_url).await;
            }
            return Ok((
                target_tab,
                McpToolResponse {
                    success: true,
                    payload: json!({
                        "tab_id": target_tab,
                        "receipt": receipt,
                    }),
                },
            ));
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
            return Ok((
                target_tab,
                McpToolResponse {
                    success: true,
                    payload: json!({ "outcome": outcome }),
                },
            ));
        }

        if call.tool_name.as_str() == "bridge_inspect_stream"
            && call.trust == TrustLevel::UserDirect
        {
            let (since_seq, limit) = parse_bridge_inspect_arguments(&call.arguments)?;
            let snapshot = self
                .multi_agent_bridge
                .inspect_live_stream(since_seq, limit);
            return Ok((
                target_tab,
                McpToolResponse {
                    success: true,
                    payload: json!({ "snapshot": snapshot }),
                },
            ));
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
                    Some(target_tab),
                    AuditEventKind::SensitiveAction,
                    AuditOutcome::Denied {
                        reason: deny_reason.clone(),
                    },
                    format!("denied MCP action_log_delete: trust {:?}", call.trust),
                );
                return Err(AgentError::TaintDenied(deny_reason));
            }
            let response = execute_action_log_delete(&self.action_log, &call.arguments)?;
            return Ok((target_tab, response));
        }

        if call.tool_name.as_str() == "pre_auth_grant" {
            if call.trust != TrustLevel::UserDirect {
                let deny_reason =
                    "only UserDirect human callers may mint pre-authorization grants".to_owned();
                self.record_audit(
                    actor.clone(),
                    call.trust,
                    correlation_id,
                    Some(target_tab),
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
                Some(target_tab),
                AuditEventKind::SensitiveAction,
                AuditOutcome::Allowed,
                "minted human pre-authorization grant via MCP".to_owned(),
            );
            return Ok((target_tab, response));
        }

        if call.tool_name.as_str() == "pre_auth_revoke" {
            if call.trust != TrustLevel::UserDirect {
                let deny_reason =
                    "only UserDirect human callers may revoke pre-authorization grants".to_owned();
                self.record_audit(
                    actor.clone(),
                    call.trust,
                    correlation_id,
                    Some(target_tab),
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
                Some(target_tab),
                AuditEventKind::SensitiveAction,
                AuditOutcome::Allowed,
                "revoked human pre-authorization grant via MCP".to_owned(),
            );
            return Ok((target_tab, response));
        }

        if call.trust == TrustLevel::UserDirect {
            match call.tool_name.as_str() {
                "action_log_query" => {
                    return Ok((
                        target_tab,
                        execute_action_log_query(&self.action_log, &call.arguments)?,
                    ));
                }
                "action_log_analyze" => {
                    return Ok((
                        target_tab,
                        execute_action_log_analyze(&self.action_log, &call.arguments)?,
                    ));
                }
                "action_log_export" => {
                    return Ok((
                        target_tab,
                        execute_action_log_export(&self.action_log, &call.arguments)?,
                    ));
                }
                _ => {}
            }
        }

        let mode = Self::check_tab_active_and_mode(&session)?;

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
            self.enforce_taint_policy(&session, call.trust, sensitivity, actor, correlation_id)?;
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
                self.enforce_rights_policy(validated.as_str(), mode, None)?;

                // Strictly zero locks held across all engine `.await` calls.
                let engine = session.engine();
                engine.navigate(validated.as_str()).await?;
                let current_url = engine
                    .current_url()
                    .await
                    .unwrap_or_else(|| validated.as_str().to_owned());
                if current_url != validated.as_str() {
                    self.enforce_rights_policy(&current_url, mode, None)?;
                }
                let new_origin = extract_origin(&current_url);
                let current = engine.extract_semantic_graph().await;
                let compatibility_diagnostics = engine.diagnostics().await;

                self.record_circuit_breaker_and_maybe_trip(
                    &session,
                    current.stability_root_hash(),
                    actor,
                    call.trust,
                    correlation_id,
                )?;

                if include_diff {
                    let (diff, root_hash, changed) = {
                        let mut state = session.lock_state();
                        let reset_baseline = state.last_origin.as_deref()
                            != Some(new_origin.as_str())
                            || state.last_origin.as_deref().is_none_or(str::is_empty);
                        let diff = if reset_baseline {
                            SemanticGraph::default().diff(&current)
                        } else {
                            state.last_graph.as_ref().map_or_else(
                                || SemanticGraph::default().diff(&current),
                                |g| g.diff(&current),
                            )
                        };
                        let root_hash = diff.current_root_hash;
                        let changed = !diff.is_empty();
                        let pre_snapshot = state.snapshot_current();
                        state.last_url = Some(current_url.clone());
                        state.last_origin = Some(new_origin);
                        state.last_graph = Some(current);
                        state.last_diff = Some(diff.clone());
                        let action_actor = ActionActor::from_actor_and_mode(actor, mode);
                        state.rollback_journal.record_checkpoint(
                            target_tab,
                            action_actor,
                            format!("mcp navigate -> {current_url}"),
                            current_url.clone(),
                            root_hash,
                            pre_snapshot,
                        );
                        (diff, root_hash, changed)
                    };
                    let (semantic_diff_json, truncated, total_changed_nodes) =
                        bounded_semantic_diff_json(&diff, max_diff_nodes);
                    self.record_audit(
                        actor.clone(),
                        call.trust,
                        correlation_id,
                        Some(target_tab),
                        AuditEventKind::Navigation,
                        AuditOutcome::Allowed,
                        format!("mcp navigated to {current_url}"),
                    );
                    Ok((
                        target_tab,
                        McpToolResponse {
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
                        },
                    ))
                } else {
                    let current_root_hash = current.merkle_root_hash();
                    let changed = {
                        let mut state = session.lock_state();
                        let reset_baseline = state.last_origin.as_deref()
                            != Some(new_origin.as_str())
                            || state.last_origin.as_deref().is_none_or(str::is_empty);
                        let previous_root_hash = if reset_baseline {
                            SemanticGraph::default().merkle_root_hash()
                        } else {
                            state.last_graph.as_ref().map_or_else(
                                || SemanticGraph::default().merkle_root_hash(),
                                SemanticGraph::merkle_root_hash,
                            )
                        };
                        let pre_snapshot = state.snapshot_current();
                        state.last_url = Some(current_url.clone());
                        state.last_origin = Some(new_origin);
                        state.last_graph = Some(current);
                        state.last_diff = None;
                        let action_actor = ActionActor::from_actor_and_mode(actor, mode);
                        state.rollback_journal.record_checkpoint(
                            target_tab,
                            action_actor,
                            format!("mcp navigate -> {current_url}"),
                            current_url.clone(),
                            current_root_hash,
                            pre_snapshot,
                        );
                        previous_root_hash != current_root_hash
                    };
                    self.record_audit(
                        actor.clone(),
                        call.trust,
                        correlation_id,
                        Some(target_tab),
                        AuditEventKind::Navigation,
                        AuditOutcome::Allowed,
                        format!("mcp navigated to {current_url}"),
                    );
                    Ok((
                        target_tab,
                        McpToolResponse {
                            success: true,
                            payload: json!({
                                "tab_id": target_tab,
                                "url": current_url,
                                "root_hash": current_root_hash,
                                "changed": changed,
                                "compatibility_diagnostics": compatibility_diagnostics,
                            }),
                        },
                    ))
                }
            }
            "get_semantic_diff" => {
                let refresh = parse_optional_bool(&call.arguments, "refresh", false)?;
                let max_diff_nodes = parse_max_diff_nodes(&call.arguments)?;
                let needs_extract = {
                    let state = session.lock_state();
                    refresh || state.last_diff.is_none()
                };
                let extracted = if needs_extract {
                    let engine = session.engine();
                    Some(engine.extract_semantic_graph().await)
                } else {
                    None
                };
                let (tab_url, diff) = {
                    let mut state = session.lock_state();
                    if let Some(current) = extracted {
                        let diff = state.last_graph.as_ref().map_or_else(
                            || SemanticGraph::default().diff(&current),
                            |g| g.diff(&current),
                        );
                        state.last_diff = Some(diff);
                        if refresh {
                            state.last_graph = Some(current);
                        }
                    }
                    let tab_url = state
                        .last_url
                        .clone()
                        .unwrap_or_else(|| "about:blank".to_owned());
                    let diff = state.last_diff.clone().unwrap_or_else(|| {
                        SemanticGraph::default().diff(&SemanticGraph::default())
                    });
                    (tab_url, diff)
                };
                let (semantic_diff_json, truncated, total_changed_nodes) =
                    bounded_semantic_diff_json(&diff, max_diff_nodes);
                Ok((
                    target_tab,
                    McpToolResponse {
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
                    },
                ))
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
                        Ok((
                            target_tab,
                            McpToolResponse {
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
                            },
                        ))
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
                        self.trigger_tab_handoff_inner(
                            &session,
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
                        self.trigger_tab_handoff_inner(
                            &session,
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
                let (checkpoints, pending_notice) = {
                    let state = session.lock_state();
                    (
                        state.rollback_journal.peek_history(target_tab),
                        state.pending_rollback_notice.clone(),
                    )
                };
                Ok((
                    target_tab,
                    McpToolResponse {
                        success: true,
                        payload: json!({
                            "tab_id": target_tab,
                            "checkpoints": checkpoints,
                            "pending_rollback_notice": pending_notice,
                        }),
                    },
                ))
            }
            "bridge_register_participant" => {
                let descriptor = parse_bridge_register_arguments(&call.arguments)?;
                let registered = self.multi_agent_bridge.register_participant(descriptor)?;
                Ok((
                    target_tab,
                    McpToolResponse {
                        success: true,
                        payload: json!({ "participant": registered }),
                    },
                ))
            }
            "bridge_send_message" => {
                let request = parse_bridge_send_arguments(&call.arguments, call.trust)?;
                let message = self.multi_agent_bridge.send_message(request)?;
                Ok((
                    target_tab,
                    McpToolResponse {
                        success: true,
                        payload: json!({ "message": message }),
                    },
                ))
            }
            "bridge_inspect_stream" => {
                let (since_seq, limit) = parse_bridge_inspect_arguments(&call.arguments)?;
                let snapshot = self
                    .multi_agent_bridge
                    .inspect_live_stream(since_seq, limit);
                Ok((
                    target_tab,
                    McpToolResponse {
                        success: true,
                        payload: json!({ "snapshot": snapshot }),
                    },
                ))
            }
            "handoff_workspace_save" => Ok((
                target_tab,
                execute_handoff_save(&self.session_handoff_workspace, &call.arguments, call.trust)?,
            )),
            "handoff_workspace_load" => Ok((
                target_tab,
                execute_handoff_load(&self.session_handoff_workspace, &call.arguments, call.trust)?,
            )),
            "handoff_workspace_list" => Ok((
                target_tab,
                execute_handoff_list(&self.session_handoff_workspace, &call.arguments)?,
            )),
            "handoff_workspace_delete" => Ok((
                target_tab,
                execute_handoff_delete(
                    &self.session_handoff_workspace,
                    &call.arguments,
                    call.trust,
                )?,
            )),
            "action_log_query" => Ok((
                target_tab,
                execute_action_log_query(&self.action_log, &call.arguments)?,
            )),
            "action_log_analyze" => Ok((
                target_tab,
                execute_action_log_analyze(&self.action_log, &call.arguments)?,
            )),
            "action_log_export" => Ok((
                target_tab,
                execute_action_log_export(&self.action_log, &call.arguments)?,
            )),
            "pre_auth_check" => Ok((
                target_tab,
                execute_pre_auth_check(&self.pre_auth_store, &call.arguments, call.trust)?,
            )),
            "noop_probe" => {
                let engine = session.engine();
                let current = engine.extract_semantic_graph().await;
                let root_hash = current.merkle_root_hash();
                let stability_hash = current.stability_root_hash();
                self.record_circuit_breaker_and_maybe_trip(
                    &session,
                    stability_hash,
                    actor,
                    call.trust,
                    correlation_id,
                )?;
                Ok((
                    target_tab,
                    McpToolResponse {
                        success: true,
                        payload: json!({ "tab_id": target_tab, "root_hash": root_hash }),
                    },
                ))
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
                Ok((
                    target_tab,
                    McpToolResponse {
                        success: true,
                        payload: json!({ "providers": providers }),
                    },
                ))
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
                Ok((
                    target_tab,
                    McpToolResponse {
                        success: true,
                        payload: json!({
                            "authorized": true,
                            "provider": provider_ref.provider.as_str(),
                            "key_handle": provider_ref.key_handle.as_str(),
                            "endpoint_url": provider_ref.endpoint_url,
                            "enabled": true,
                            "secret_exposed": false,
                        }),
                    },
                ))
            }
            other => Err(AgentError::Protocol(format!("unknown MCP tool: {other}"))),
        }
    }

    async fn send_cdp_inner(
        &self,
        command: CdpCommand,
        actor: &ActorIdentity,
        correlation_id: Option<&str>,
    ) -> Result<(TabId, CdpResponse), AgentError> {
        let session = self.resolve_session(command.tab_id)?;
        let target_tab = session.tab_id;
        let mode = Self::check_tab_active_and_mode(&session)?;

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
        self.enforce_taint_policy(&session, command.trust, sensitivity, actor, correlation_id)?;

        match command.method.as_str() {
            "Page.navigate" => {
                let validated = validated_nav_url.ok_or_else(|| {
                    AgentError::Protocol("Page.navigate requires `url`".to_owned())
                })?;
                self.enforce_rights_policy(validated.as_str(), mode, None)?;

                let engine = session.engine();
                engine.navigate(validated.as_str()).await?;
                let current_url = engine
                    .current_url()
                    .await
                    .unwrap_or_else(|| validated.as_str().to_owned());
                if current_url != validated.as_str() {
                    self.enforce_rights_policy(&current_url, mode, None)?;
                }
                let new_origin = extract_origin(&current_url);
                let current = engine.extract_semantic_graph().await;

                self.record_circuit_breaker_and_maybe_trip(
                    &session,
                    current.stability_root_hash(),
                    actor,
                    command.trust,
                    correlation_id,
                )?;

                let root_hash = current.merkle_root_hash();
                {
                    let mut state = session.lock_state();
                    let pre_snapshot = state.snapshot_current();
                    state.last_url = Some(current_url.clone());
                    state.last_origin = Some(new_origin);
                    state.last_graph = Some(current);
                    state.last_diff = None;
                    let action_actor = ActionActor::from_actor_and_mode(actor, mode);
                    state.rollback_journal.record_checkpoint(
                        target_tab,
                        action_actor,
                        format!("cdp Page.navigate -> {current_url}"),
                        current_url.clone(),
                        root_hash,
                        pre_snapshot,
                    );
                }

                self.record_audit(
                    actor.clone(),
                    command.trust,
                    correlation_id,
                    Some(target_tab),
                    AuditEventKind::Navigation,
                    AuditOutcome::Allowed,
                    format!("cdp Page.navigate to {current_url}"),
                );
                Ok((
                    target_tab,
                    CdpResponse {
                        id: command.id,
                        result: json!({
                            "frameId": "main",
                            "tabId": target_tab,
                            "url": current_url,
                        }),
                    },
                ))
            }
            other => Err(AgentError::Protocol(format!(
                "unsupported CDP method: {other}"
            ))),
        }
    }

    async fn ground_inner(
        &self,
        request: GroundingRequest,
        actor: &ActorIdentity,
        correlation_id: Option<&str>,
    ) -> Result<(TabId, GroundingResponse), AgentError> {
        let session = self.resolve_session(request.tab_id)?;
        let target_tab = session.tab_id;
        let mode = Self::check_tab_active_and_mode(&session)?;

        let validated = self.validate_navigation_url(&request.url)?;
        let sensitivity = classify_grounding_request(&request);
        self.enforce_taint_policy(&session, request.trust, sensitivity, actor, correlation_id)?;
        self.enforce_rights_policy(validated.as_str(), mode, None)?;

        let engine = session.engine();
        engine.navigate(validated.as_str()).await?;
        let current_url = engine
            .current_url()
            .await
            .unwrap_or_else(|| validated.as_str().to_owned());
        let new_origin = extract_origin(&current_url);
        let current = engine.extract_semantic_graph().await;

        let diff = {
            let state = session.lock_state();
            let reset_baseline = state.last_origin.as_deref() != Some(new_origin.as_str())
                || state.last_origin.as_deref().is_none_or(str::is_empty);
            if reset_baseline {
                SemanticGraph::default().diff(&current)
            } else {
                state.last_graph.as_ref().map_or_else(
                    || SemanticGraph::default().diff(&current),
                    |g| g.diff(&current),
                )
            }
        };

        self.record_circuit_breaker_and_maybe_trip(
            &session,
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
            let decision = self.enforce_rights_policy(&current_url, mode, page_rights)?;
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
        {
            let mut state = session.lock_state();
            let pre_snapshot = state.snapshot_current();
            state.last_url = Some(current_url.clone());
            state.last_origin = Some(new_origin);
            state.last_graph = Some(current);
            state.last_diff = None;
            state.rollback_journal.record_checkpoint(
                target_tab,
                grounding_actor,
                format!("ground -> {current_url}"),
                current_url.clone(),
                diff.current_root_hash,
                pre_snapshot,
            );
        }

        let set_of_mark = if request.include_set_of_mark {
            Some(engine.capture_set_of_mark().await)
        } else {
            None
        };
        let compatibility_diagnostics = engine.diagnostics().await;

        self.record_audit(
            actor.clone(),
            request.trust,
            correlation_id,
            Some(target_tab),
            AuditEventKind::Navigation,
            AuditOutcome::Allowed,
            format!("grounding navigated to {current_url}"),
        );

        Ok((
            target_tab,
            GroundingResponse {
                url: current_url,
                semantic_diff: diff,
                set_of_mark,
                normalized_bundle,
                compatibility_diagnostics,
            },
        ))
    }
}

impl<F: WebEngineFactory> AsyncMcpServerInterface for AsyncSharedStateOrchestrator<F> {
    fn handle_tool_call(
        &self,
        call: McpToolCall,
    ) -> BoxFuture<'_, Result<McpToolResponse, AgentError>> {
        Box::pin(async move {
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

            let mut result = self
                .handle_tool_call_inner(call, &actor, correlation_id.as_deref())
                .await;
            if let Ok((tab_id, ref mut response)) = result
                && !matches!(
                    tool_name.as_str(),
                    "rollback_agent_steps" | "list_action_checkpoints"
                )
                && let Ok(session) = self.tab_session(tab_id)
            {
                let notice = session.lock_state().pending_rollback_notice.take();
                if let Some(notice) = notice {
                    attach_rollback_notice(response, &notice);
                }
            }
            let (audit_tab, outcome) = match &result {
                Ok((tab_id, _)) => (Some(*tab_id), AuditOutcome::Allowed),
                Err(err) => (
                    requested_tab.or_else(|| self.active_tab_id()),
                    audit_outcome_for_error(err),
                ),
            };
            let summary = match url_hint.as_deref() {
                Some(url) => format!("mcp tool `{tool_name}` ({url})"),
                None => format!("mcp tool `{tool_name}`"),
            };
            let active_mode = audit_tab.and_then(|tid| self.tab_session(tid).ok()).map_or(
                self.initial_mode,
                |session| match session.lock_state().handoff.state() {
                    HandoffState::Active { mode } => mode,
                    HandoffState::WaitingForHuman { previous_mode, .. } => previous_mode,
                },
            );
            record_mcp_action_log(
                &self.action_log,
                &actor,
                active_mode,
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
            result.map(|(_, response)| response)
        })
    }

    fn subscribe_resource<'a>(
        &'a self,
        resource_uri: &'a str,
    ) -> BoxFuture<'a, Result<McpResourceSubscription, AgentError>> {
        Box::pin(async move {
            let session = self.resolve_session(None)?;
            validate_resource_uri(resource_uri)?;
            let mut state = session.lock_state();
            if !state.handoff.can_emit_agent_updates() {
                return Err(AgentError::ZeroTokenSleepActive);
            }
            if let Some(existing) = state
                .subscriptions
                .iter()
                .find(|sub| sub.resource_uri == resource_uri)
            {
                return Ok(existing.clone());
            }
            if state.subscriptions.len() >= MAX_SUBSCRIPTIONS {
                return Err(AgentError::Protocol(format!(
                    "maximum active MCP resource subscriptions ({MAX_SUBSCRIPTIONS}) reached"
                )));
            }
            let id = self.next_subscription_id.fetch_add(1, Ordering::Relaxed);
            let sub = McpResourceSubscription {
                subscription_id: format!("sub-{id}"),
                resource_uri: resource_uri.to_owned(),
                paused_for_human: false,
            };
            state.subscriptions.push(sub.clone());
            Ok(sub)
        })
    }

    fn unsubscribe_resource<'a>(
        &'a self,
        subscription_id: &'a str,
    ) -> BoxFuture<'a, Result<bool, AgentError>> {
        Box::pin(async move {
            let sessions: Vec<Arc<AsyncTabSession<F::Engine>>> = {
                let reg = self.read_registry();
                reg.tabs.values().cloned().collect()
            };
            for session in sessions {
                let mut state = session.lock_state();
                let before = state.subscriptions.len();
                state
                    .subscriptions
                    .retain(|sub| sub.subscription_id != subscription_id);
                if state.subscriptions.len() < before {
                    return Ok(true);
                }
            }
            Ok(false)
        })
    }

    fn pending_elicitation(
        &self,
    ) -> BoxFuture<'_, Result<Option<McpElicitationRequest>, AgentError>> {
        Box::pin(async move {
            let (active_session, all_sessions) = {
                let reg = self.read_registry();
                let active = reg.active_tab_id.and_then(|id| reg.tabs.get(&id).cloned());
                let all: Vec<Arc<AsyncTabSession<F::Engine>>> =
                    reg.tabs.values().cloned().collect();
                (active, all)
            };
            if let Some(session) = active_session
                && let Some(req) = session.pending_elicitation()
            {
                return Ok(Some(req));
            }
            for session in all_sessions {
                if let Some(req) = session.pending_elicitation() {
                    return Ok(Some(req));
                }
            }
            Ok(None)
        })
    }
}

impl<F: WebEngineFactory> AsyncCdpBridge for AsyncSharedStateOrchestrator<F> {
    fn send_command(&self, command: CdpCommand) -> BoxFuture<'_, Result<CdpResponse, AgentError>> {
        Box::pin(async move {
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

            let result = self
                .send_cdp_inner(command, &actor, correlation_id.as_deref())
                .await;
            let (audit_tab, outcome) = match &result {
                Ok((tab_id, _)) => (Some(*tab_id), AuditOutcome::Allowed),
                Err(err) => (
                    requested_tab.or_else(|| self.active_tab_id()),
                    audit_outcome_for_error(err),
                ),
            };
            let summary = match url_hint {
                Some(url) => format!("cdp `{method}` ({url})"),
                None => format!("cdp `{method}`"),
            };
            self.record_audit(
                actor,
                trust,
                correlation_id.as_deref(),
                audit_tab,
                AuditEventKind::CdpCommand,
                outcome,
                summary,
            );
            result.map(|(_, resp)| resp)
        })
    }
}

impl<F: WebEngineFactory> AsyncGroundingEndpoint for AsyncSharedStateOrchestrator<F> {
    fn ground(
        &self,
        request: GroundingRequest,
    ) -> BoxFuture<'_, Result<GroundingResponse, AgentError>> {
        Box::pin(async move {
            let actor = ActorIdentity::AnonymousUntrusted;
            let trust = request.trust;
            let requested_tab = request.tab_id;
            let requested_url = request.url.clone();

            let result = self.ground_inner(request, &actor, None).await;
            let (audit_tab, outcome, summary) = match &result {
                Ok((tab_id, resp)) => (
                    Some(*tab_id),
                    AuditOutcome::Allowed,
                    format!("grounding completed for {}", resp.url),
                ),
                Err(err) => (
                    requested_tab.or_else(|| self.active_tab_id()),
                    audit_outcome_for_error(err),
                    format!("grounding failed for {requested_url}"),
                ),
            };
            self.record_audit(
                actor,
                trust,
                None,
                audit_tab,
                AuditEventKind::GroundingRequest,
                outcome,
                summary,
            );
            result.map(|(_, resp)| resp)
        })
    }
}

#[cfg(test)]
mod tests {
    use std::future::Future;
    use std::pin::Pin;
    use std::sync::atomic::{AtomicUsize, Ordering as AtomicOrdering};
    use std::task::{Context, Poll, Wake, Waker};
    use std::thread;

    use browser_core::{
        ByokProviderRef, DEFAULT_RIGHTS_USER_AGENT, OfflineRightsFetcher, OriginRightsBundle,
        RightsPolicyEvaluator, VaultKeyHandle,
    };
    use web_engine::{
        AsyncMockWebEngineFactory, AsyncPureRustWebEngineFactory, CompatibilityDiagnostic,
        EngineError, SemanticGraph, SetOfMarkOverlay,
    };

    use super::*;

    struct CountingWake {
        wakes: AtomicUsize,
    }

    impl CountingWake {
        fn new() -> Arc<Self> {
            Arc::new(Self {
                wakes: AtomicUsize::new(0),
            })
        }

        fn count(&self) -> usize {
            self.wakes.load(AtomicOrdering::SeqCst)
        }
    }

    impl Wake for CountingWake {
        fn wake(self: Arc<Self>) {
            self.wakes.fetch_add(1, AtomicOrdering::SeqCst);
        }

        fn wake_by_ref(self: &Arc<Self>) {
            self.wakes.fetch_add(1, AtomicOrdering::SeqCst);
        }
    }

    fn poll_ready<F: Future>(fut: F) -> F::Output {
        let mut fut = Box::pin(fut);
        let mut cx = Context::from_waker(Waker::noop());
        match fut.as_mut().poll(&mut cx) {
            Poll::Ready(out) => out,
            Poll::Pending => panic!("expected future to complete immediately"),
        }
    }

    #[test]
    fn sixteen_concurrent_mock_tabs_navigate_and_extract_with_full_isolation() {
        let orch = Arc::new(AsyncSharedStateOrchestrator::new(
            AsyncMockWebEngineFactory::new(),
        ));
        for i in 1..=16u64 {
            orch.register_tab(TabId(i), StoragePartitionId(format!("session-16:tab-{i}")))
                .expect("tab should register");
        }
        assert_eq!(orch.tab_count(), 16);
        assert_eq!(orch.active_tab_id(), Some(TabId(1)));

        thread::scope(|scope| {
            let mut handles = Vec::with_capacity(16);
            for i in 1..=16u64 {
                let orch = Arc::clone(&orch);
                handles.push(scope.spawn(move || {
                    let url = format!("https://tab-{i}.example.org/page-{i}");
                    let resp = poll_ready(
                        orch.handle_tool_call(
                            McpToolCall::navigate(url.clone(), TrustLevel::UserDirect)
                                .with_tab_id(TabId(i)),
                        ),
                    )
                    .expect("concurrent tab navigation should succeed");
                    assert!(resp.success);
                    assert_eq!(resp.payload["tab_id"], json!(i));
                    assert_eq!(resp.payload["url"], json!(url));

                    let diff_resp = poll_ready(orch.handle_tool_call(McpToolCall {
                        tool_name: "get_semantic_diff".to_owned(),
                        arguments: json!({ "refresh": true }),
                        trust: TrustLevel::UserDirect,
                        tab_id: Some(TabId(i)),
                        actor: None,
                        correlation_id: None,
                    }))
                    .expect("semantic diff extraction should succeed");
                    assert!(diff_resp.success);
                    assert_eq!(diff_resp.payload["url"], json!(url));
                }));
            }
            for h in handles {
                h.join().expect("worker thread must not panic");
            }
        });

        // Verify every tab retained its own isolated origin, semantic graph, and partition.
        for i in 1..=16u64 {
            let session = orch.tab_session(TabId(i)).expect("tab exists");
            assert_eq!(
                session.last_origin().as_deref(),
                Some(format!("https://tab-{i}.example.org").as_str())
            );
            assert_eq!(
                session.storage_partition(),
                &StoragePartitionId(format!("session-16:tab-{i}"))
            );
            let graph = session.last_graph().expect("graph populated");
            assert!(!graph.nodes.is_empty());
            assert_eq!(
                session.handoff_state(),
                HandoffState::Active {
                    mode: ControlMode::AutonomousAgent,
                }
            );
        }
    }

    #[test]
    fn sixteen_concurrent_pure_rust_engine_tabs_run_in_parallel() {
        let orch = Arc::new(AsyncSharedStateOrchestrator::new(
            AsyncPureRustWebEngineFactory::new(),
        ));
        for i in 1..=16u64 {
            orch.register_tab(TabId(i), StoragePartitionId(format!("pure-rust:tab-{i}")))
                .expect("tab should register");
        }

        thread::scope(|scope| {
            let mut handles = Vec::with_capacity(16);
            for i in 1..=16u64 {
                let orch = Arc::clone(&orch);
                handles.push(scope.spawn(move || {
                    let url = format!("https://pure-{i}.example.org/doc");
                    let grounded = poll_ready(orch.ground(GroundingRequest {
                        url: url.clone(),
                        include_set_of_mark: true,
                        viewport_width: 1280,
                        viewport_height: 720,
                        trust: TrustLevel::UserDirect,
                        tab_id: Some(TabId(i)),
                    }))
                    .expect("grounding should succeed on isolated PureRustWebEngine");
                    assert_eq!(grounded.url, url);
                    assert!(grounded.set_of_mark.is_some());
                }));
            }
            for h in handles {
                h.join().expect("worker thread must not panic");
            }
        });

        for i in 1..=16u64 {
            let session = orch.tab_session(TabId(i)).expect("tab exists");
            assert_eq!(
                session.last_origin().as_deref(),
                Some(format!("https://pure-{i}.example.org").as_str())
            );
        }
    }

    #[test]
    fn circuit_breaker_on_tab_2_suspends_only_tab_2_and_wakes_exactly_once_on_resolve() {
        let orch = AsyncSharedStateOrchestrator::new(AsyncMockWebEngineFactory::new());
        orch.register_tab(TabId(1), StoragePartitionId("p1".to_owned()))
            .expect("tab 1 registers");
        orch.register_tab(TabId(2), StoragePartitionId("p2".to_owned()))
            .expect("tab 2 registers");

        // Navigate both tabs initially.
        poll_ready(
            orch.handle_tool_call(
                McpToolCall::navigate("https://tab1.example.org", TrustLevel::UserDirect)
                    .with_tab_id(TabId(1)),
            ),
        )
        .expect("tab 1 navigate");
        poll_ready(
            orch.handle_tool_call(
                McpToolCall::navigate("https://tab2.example.org", TrustLevel::UserDirect)
                    .with_tab_id(TabId(2)),
            ),
        )
        .expect("tab 2 navigate");

        // Trip MerkleCircuitBreaker on Tab 2 via 3 consecutive noop_probe calls.
        for _ in 0..2 {
            poll_ready(orch.handle_tool_call(
                McpToolCall::noop_probe(TrustLevel::UserDirect).with_tab_id(TabId(2)),
            ))
            .expect("first 2 probes should succeed");
        }
        let trip_err = poll_ready(orch.handle_tool_call(
            McpToolCall::noop_probe(TrustLevel::UserDirect).with_tab_id(TabId(2)),
        ))
        .expect_err("3rd probe on Tab 2 must trip circuit breaker");
        assert_eq!(trip_err, AgentError::CircuitBreakerTripped);

        // Tab 2 is now in WaitingForHuman with a pending elicitation for TabId(2).
        assert!(matches!(
            orch.tab_handoff_state(TabId(2)).expect("tab 2 state"),
            HandoffState::WaitingForHuman {
                reason: HandoffReason::CircuitBreakerTripped,
                ..
            }
        ));
        let elicitation = orch
            .tab_pending_elicitation(TabId(2))
            .expect("tab 2 exists")
            .expect("tab 2 has pending elicitation");
        assert_eq!(elicitation.tab_id, TabId(2));
        assert_eq!(elicitation.reason, HandoffReason::CircuitBreakerTripped);

        // Park a waiter on Tab 2's HandoffWaitGate using a custom counting Waker.
        let wake_counter = CountingWake::new();
        let waker = Waker::from(Arc::clone(&wake_counter));
        let mut cx = Context::from_waker(&waker);
        let mut tab2_wait = orch.await_handoff_resume(TabId(2));
        assert_eq!(tab2_wait.as_mut().poll(&mut cx), Poll::Pending);
        assert_eq!(wake_counter.count(), 0);
        let gate2 = orch.tab_handoff_gate(TabId(2)).expect("tab 2 gate");
        assert_eq!(gate2.active_waiter_count(), 1);

        // Tab 2 rejects further MCP calls under Zero-Token Sleep.
        let sleep_err = poll_ready(
            orch.handle_tool_call(
                McpToolCall::navigate("https://tab2.example.org/next", TrustLevel::UserDirect)
                    .with_tab_id(TabId(2)),
            ),
        )
        .expect_err("Tab 2 must enforce Zero-Token Sleep");
        assert_eq!(sleep_err, AgentError::ZeroTokenSleepActive);

        // Meanwhile, Tab 1 continues serving async MCP, CDP, and grounding calls unimpeded!
        let tab1_mcp = poll_ready(
            orch.handle_tool_call(
                McpToolCall::navigate("https://tab1.example.org/step-2", TrustLevel::UserDirect)
                    .with_tab_id(TabId(1)),
            ),
        )
        .expect("Tab 1 MCP must remain unimpeded");
        assert!(tab1_mcp.success);

        let tab1_cdp = poll_ready(orch.send_command(CdpCommand {
            id: 7,
            method: "Page.navigate".to_owned(),
            params: json!({ "url": "https://tab1.example.org/step-3" }),
            trust: TrustLevel::UserDirect,
            tab_id: Some(TabId(1)),
            actor: None,
            correlation_id: None,
        }))
        .expect("Tab 1 CDP must remain unimpeded");
        assert_eq!(tab1_cdp.id, 7);

        let tab1_ground = poll_ready(orch.ground(GroundingRequest {
            url: "https://tab1.example.org/step-4".to_owned(),
            include_set_of_mark: true,
            viewport_width: 1024,
            viewport_height: 768,
            trust: TrustLevel::UserDirect,
            tab_id: Some(TabId(1)),
        }))
        .expect("Tab 1 grounding must remain unimpeded");
        assert_eq!(tab1_ground.url, "https://tab1.example.org/step-4");
        assert_eq!(
            wake_counter.count(),
            0,
            "Tab 1 traffic must cause 0 spurious wakeups on Tab 2"
        );

        // Resolving Tab 2's handoff wakes its parked future exactly once.
        let resumed_state = orch
            .resolve_handoff(
                TabId(2),
                HandoffResolution::Approved,
                Some("human verified state".to_owned()),
            )
            .expect("resolve_handoff should succeed");
        assert_eq!(
            resumed_state,
            HandoffState::Active {
                mode: ControlMode::AutonomousAgent,
            }
        );
        assert_eq!(wake_counter.count(), 1, "must wake exactly once");
        assert_eq!(gate2.active_waiter_count(), 0);
        assert_eq!(
            tab2_wait.as_mut().poll(&mut cx),
            Poll::Ready(HandoffGateEvent::Resumed)
        );
        assert_eq!(wake_counter.count(), 1, "0 extra wakeups after poll");
    }

    #[test]
    fn dropping_parked_waiters_leaks_zero_wakers_and_close_tab_wakes_with_tab_closed() {
        let orch = AsyncSharedStateOrchestrator::new(AsyncMockWebEngineFactory::new());
        orch.register_tab(TabId(10), StoragePartitionId("p10".to_owned()))
            .expect("tab 10 registers");
        orch.emergency_stop(TabId(10));

        let gate = orch.tab_handoff_gate(TabId(10)).expect("tab 10 gate");
        let counter = CountingWake::new();
        let waker = Waker::from(Arc::clone(&counter));
        let mut cx = Context::from_waker(&waker);

        // Drop 500 parked futures and confirm 0 leaked wakers.
        {
            let mut parked = Vec::with_capacity(500);
            for _ in 0..500 {
                let mut f = orch.await_handoff_resume(TabId(10));
                assert_eq!(f.as_mut().poll(&mut cx), Poll::Pending);
                parked.push(f);
            }
            assert_eq!(gate.active_waiter_count(), 500);
        }
        assert_eq!(gate.active_waiter_count(), 0);
        assert_eq!(counter.count(), 0);

        // Park one waiter, then close the tab -> wakes once with HandoffGateEvent::TabClosed.
        let mut wait_fut = orch.await_handoff_resume(TabId(10));
        assert_eq!(wait_fut.as_mut().poll(&mut cx), Poll::Pending);
        assert_eq!(gate.active_waiter_count(), 1);

        orch.close_tab(TabId(10)).expect("close_tab should succeed");
        assert_eq!(counter.count(), 1);
        assert_eq!(gate.active_waiter_count(), 0);
        assert_eq!(
            wait_fut.as_mut().poll(&mut cx),
            Poll::Ready(HandoffGateEvent::TabClosed)
        );

        // Closed tab rejects subsequent requests with CoreError::TabNotFound.
        let err = poll_ready(
            orch.handle_tool_call(
                McpToolCall::navigate("https://example.org", TrustLevel::UserDirect)
                    .with_tab_id(TabId(10)),
            ),
        )
        .expect_err("closed tab must be rejected");
        assert_eq!(err, AgentError::Core(CoreError::TabNotFound(TabId(10))));
    }

    #[test]
    fn enforces_taint_firewall_rights_policy_cross_origin_reset_vault_and_audit_sink() {
        let fetcher = OfflineRightsFetcher::new().with_origin(
            "https://blocked.example.org",
            OriginRightsBundle {
                robots_txt: Some("User-agent: *\nDisallow: /private/\n".to_owned()),
                tdmrep_json: None,
            },
        );
        let rights = RightsPolicyEvaluator::new(DEFAULT_RIGHTS_USER_AGENT, Arc::new(fetcher));

        let vault = VaultConfig {
            providers: vec![
                ByokProviderRef::new(
                    LlmProviderId::new("openai").expect("valid provider"),
                    Some("https://api.openai.com/v1".to_owned()),
                    VaultKeyHandle::new("keyring-openai-prod").expect("valid handle"),
                )
                .expect("valid provider ref"),
            ],
        };

        let orch = AsyncSharedStateOrchestrator::new(AsyncMockWebEngineFactory::new())
            .with_rights_evaluator(rights)
            .with_vault_config(vault);

        orch.register_tab(TabId(1), StoragePartitionId("p1".to_owned()))
            .expect("tab 1 registers");

        // 1. Fail-closed taint firewall: UntrustedWebContent navigation escalates to HITL.
        let taint_err = poll_ready(
            orch.handle_tool_call(
                McpToolCall::navigate("https://example.org", TrustLevel::UntrustedWebContent)
                    .with_tab_id(TabId(1)),
            ),
        )
        .expect_err("untrusted navigation must require human approval");
        assert!(matches!(taint_err, AgentError::HumanApprovalRequired(_)));

        // Resolve handoff so Tab 1 resumes.
        orch.resolve_handoff(TabId(1), HandoffResolution::Approved, None)
            .expect("resolve handoff");

        // 2. RightsPolicyEvaluator blocks robots.txt-disallowed path in autonomous mode.
        let rights_err = poll_ready(
            orch.handle_tool_call(
                McpToolCall::navigate(
                    "https://blocked.example.org/private/secret",
                    TrustLevel::UserDirect,
                )
                .with_tab_id(TabId(1)),
            ),
        )
        .expect_err("robots.txt opt-out must block autonomous navigation");
        assert!(matches!(rights_err, AgentError::RightsOptOutBlocked { .. }));

        // 3. Cross-origin navigation resets semantic_diff baseline.
        let nav_a = poll_ready(
            orch.handle_tool_call(
                McpToolCall::navigate("https://origin-a.example.org/home", TrustLevel::UserDirect)
                    .with_tab_id(TabId(1)),
            ),
        )
        .expect("origin A navigation");
        assert!(
            nav_a.payload["semantic_diff"]["previous_root_hash"]
                .as_u64()
                .is_some()
        );

        let nav_b = poll_ready(
            orch.handle_tool_call(
                McpToolCall::navigate("https://origin-b.example.org/home", TrustLevel::UserDirect)
                    .with_tab_id(TabId(1)),
            ),
        )
        .expect("origin B navigation");
        assert_eq!(
            nav_b.payload["semantic_diff"]["previous_root_hash"],
            json!(SemanticGraph::default().merkle_root_hash()),
            "cross-origin navigation must reset semantic_diff baseline to empty graph"
        );

        // 4. BYOK vault metadata access: UserDirect allowed, UntrustedWebContent denied fail-closed.
        let byok_ok = poll_ready(orch.handle_tool_call(McpToolCall {
            tool_name: "request_byok_credential".to_owned(),
            arguments: json!({ "provider": "openai" }),
            trust: TrustLevel::UserDirect,
            tab_id: Some(TabId(1)),
            actor: None,
            correlation_id: None,
        }))
        .expect("trusted BYOK metadata lookup should succeed");
        assert_eq!(byok_ok.payload["authorized"], json!(true));
        assert_eq!(byok_ok.payload["secret_exposed"], json!(false));

        let byok_denied = poll_ready(orch.handle_tool_call(McpToolCall {
            tool_name: "request_byok_credential".to_owned(),
            arguments: json!({ "provider": "openai" }),
            trust: TrustLevel::UntrustedWebContent,
            tab_id: Some(TabId(1)),
            actor: None,
            correlation_id: None,
        }))
        .expect_err("untrusted BYOK credential access must be denied fail-closed");
        assert!(matches!(byok_denied, AgentError::TaintDenied(_)));

        // 5. Non-pausable AuditSink recorded all events including during handoff.
        let records = orch.audit_records();
        assert!(
            records
                .iter()
                .any(|r| r.event == AuditEventKind::HandoffTriggered)
        );
        assert!(
            records
                .iter()
                .any(|r| r.event == AuditEventKind::HandoffResolved)
        );
        assert!(
            records
                .iter()
                .any(|r| r.event == AuditEventKind::TaintDecision)
        );
    }

    /// Custom engine whose Tab 2 navigation suspends on an external gate, proving that
    /// `AsyncSharedStateOrchestrator` holds zero locks across `.await` and Tab 1 completes
    /// while Tab 2's navigation future is suspended mid-flight.
    struct GatedTestEngine {
        tab_key: u64,
        gate: Arc<HandoffWaitGate>,
        url: Mutex<Option<String>>,
    }

    impl AsyncWebEngineBackend for GatedTestEngine {
        fn navigate(&self, url: &str) -> web_engine::BoxFuture<'_, Result<(), EngineError>> {
            let url = url.to_owned();
            let gate = Arc::clone(&self.gate);
            Box::pin(async move {
                if self.tab_key == 2 {
                    let _ = gate.wait_until_resumed().await;
                }
                *self.url.lock().unwrap_or_else(PoisonError::into_inner) = Some(url);
                Ok(())
            })
        }

        fn current_url(&self) -> web_engine::BoxFuture<'_, Option<String>> {
            Box::pin(async move {
                self.url
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .clone()
            })
        }

        fn extract_semantic_graph(&self) -> web_engine::BoxFuture<'_, SemanticGraph> {
            Box::pin(async move {
                let mut g = SemanticGraph::default();
                g.title = format!("Tab {}", self.tab_key);
                g
            })
        }

        fn evaluate_script(
            &self,
            _script: &str,
        ) -> web_engine::BoxFuture<'_, Result<String, EngineError>> {
            Box::pin(async move { Ok("ok".to_owned()) })
        }

        fn capture_set_of_mark(&self) -> web_engine::BoxFuture<'_, SetOfMarkOverlay> {
            Box::pin(async move { SetOfMarkOverlay::default() })
        }

        fn diagnostics(&self) -> web_engine::BoxFuture<'_, Vec<CompatibilityDiagnostic>> {
            Box::pin(async move { Vec::new() })
        }
    }

    struct GatedTestEngineFactory {
        tab2_nav_gate: Arc<HandoffWaitGate>,
    }

    impl WebEngineFactory for GatedTestEngineFactory {
        type Engine = GatedTestEngine;

        fn create_engine(&self, tab_key: u64) -> Self::Engine {
            GatedTestEngine {
                tab_key,
                gate: Arc::clone(&self.tab2_nav_gate),
                url: Mutex::new(None),
            }
        }
    }

    #[test]
    fn suspended_tab_2_engine_future_does_not_block_tab_1_or_registry() {
        let nav_gate = Arc::new(HandoffWaitGate::new_suspended());
        let orch = AsyncSharedStateOrchestrator::new(GatedTestEngineFactory {
            tab2_nav_gate: Arc::clone(&nav_gate),
        });
        orch.register_tab(TabId(1), StoragePartitionId("p1".to_owned()))
            .expect("tab 1");
        orch.register_tab(TabId(2), StoragePartitionId("p2".to_owned()))
            .expect("tab 2");

        let mut cx = Context::from_waker(Waker::noop());

        // Start Tab 2 navigation; it parks mid-flight inside `engine.navigate().await`.
        let mut tab2_nav = orch.handle_tool_call(
            McpToolCall::navigate("https://slow-tab2.example.org", TrustLevel::UserDirect)
                .with_tab_id(TabId(2)),
        );
        assert!(matches!(
            Pin::new(&mut tab2_nav).poll(&mut cx),
            Poll::Pending
        ));

        // While Tab 2 is suspended inside `.await`, Tab 1 navigates and registers a new Tab 3
        // with zero deadlock or cross-tab contention.
        let tab1_resp = poll_ready(
            orch.handle_tool_call(
                McpToolCall::navigate("https://fast-tab1.example.org", TrustLevel::UserDirect)
                    .with_tab_id(TabId(1)),
            ),
        )
        .expect("Tab 1 must complete while Tab 2 is suspended mid-await");
        assert!(tab1_resp.success);

        orch.register_tab(TabId(3), StoragePartitionId("p3".to_owned()))
            .expect("registry write lock must remain unblocked while Tab 2 awaits");

        // Release Tab 2's engine gate and complete Tab 2's navigation.
        nav_gate.notify_resumed();
        match Pin::new(&mut tab2_nav).poll(&mut cx) {
            Poll::Ready(Ok(resp)) => {
                assert!(resp.success);
                assert_eq!(resp.payload["url"], json!("https://slow-tab2.example.org"));
            }
            other => panic!("expected Tab 2 navigation to finish, got {other:?}"),
        }
    }
}
