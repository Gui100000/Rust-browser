//! Runtime-agnostic asynchronous per-tab orchestrator for MCP, CDP, and headless grounding.
//!
//! [`AsyncSharedStateOrchestrator`] pairs a [`web_engine::WebEngineFactory`] with an isolated
//! per-tab [`AsyncTabSession`] registry so every open [`browser_core::TabId`] owns its own
//! [`web_engine::AsyncWebEngineBackend`], [`browser_core::StoragePartitionId`],
//! [`browser_core::HandoffController`], [`HandoffWaitGate`],
//! [`browser_core::MerkleCircuitBreaker`], semantic graph baseline, and resource
//! subscriptions, while delegating all shared governance, lifecycle hooks, skills, taint
//! firewall, rights evaluation, sandbox boundaries, and MCP `2026-07-28` handoff/subscription
//! state to the sans-I/O `GovernanceCore`.
//!
//! # Lock Discipline
//!
//! Internal `std::sync::RwLock` and `std::sync::Mutex` guards are acquired strictly around
//! short in-memory lookups and state updates, then dropped **before** any `.await` point.
//! Because [`BoxFuture`] requires `Send`, Rust enforces at compile time that no synchronous
//! lock guard is ever held across an `.await`. When both the shared `core` lock and a per-tab
//! `session.state` lock are needed, `core` is always acquired before `session.state` and never
//! in reverse order.

use std::collections::BTreeMap;
use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, RwLock, RwLockReadGuard, RwLockWriteGuard};

use browser_core::{
    ActorIdentity, AgentConfig, AgentDisclosure, AuditEventKind, AuditOutcome, AuditRecord,
    AuditSink, BrowserActionLogStore, ByokProviderRef, ControlMode, CoreError, DeviceFormFactor,
    HandoffController, HandoffReason, HandoffResolution, HandoffState, InMemoryHookBus,
    InMemorySkillRegistry, LifecycleEvent, LifecycleHook, LlmProviderId, NavigationPolicy,
    PreAuthorizationStore, RightsDecision, RightsMetadata, RightsPolicyEvaluator,
    SandboxExecutionPolicy, SkillManifest, SkillRegistry, StoragePartitionId, TabId, TaintFirewall,
    TerminalBackend, TerminalCommandRequest, TerminalCommandResult, TrustLevel, VaultConfig,
    WasiSandbox, redact_sensitive_text,
};
use file_normalizer::DocumentNormalizer;
use serde_json::json;
use web_engine::{AsyncWebEngineBackend, CompatibilityDiagnostic, SemanticGraph, WebEngineFactory};

use crate::governance_core::{
    GateOutcome, GovernanceCore, GovernanceServices, HandoffTriggerRequest, MAX_SUBSCRIPTIONS,
    RollbackTarget, SansIoToolOutcome, TabGovernanceState, attach_rollback_notice,
    audit_outcome_for_error, classify_mcp_tool, parse_rollback_arguments, record_mcp_action_log,
    try_execute_privileged_mcp_tool, validate_resource_uri,
};
use crate::handoff_gate::{BoxFuture, HandoffGateEvent, HandoffWaitGate};
use crate::multi_agent_bridge::{HumanInspectionPolicy, MultiAgentBridge};
use crate::protocol::{
    AgentError, AsyncCdpBridge, AsyncGroundingEndpoint, AsyncMcpServerInterface,
    AttributedGroundingRequest, CdpCommand, CdpResponse, ClientCapabilities, GroundingRequest,
    GroundingResponse, HandoffTicket, McpElicitationRequest, McpResourceSubscription, McpToolCall,
    McpToolOutcome, McpToolResponse, SubscriptionEvent, SubscriptionFilter,
};
use crate::rollback::{
    ActionCheckpoint, ActionCheckpointId, ActionRollbackJournal,
    DEFAULT_CHECKPOINT_CAPACITY_PER_TAB, RollbackNotice, RollbackReceipt,
};
use crate::session_handoff::SessionHandoffWorkspace;

/// Mutable per-tab governance and semantic baseline state protected by a per-tab [`Mutex`].
struct TabSessionState {
    handoff: HandoffController,
    gov: TabGovernanceState,
    subscriptions: Vec<McpResourceSubscription>,
    pending_elicitation: Option<McpElicitationRequest>,
    rollback_journal: ActionRollbackJournal,
}

/// Isolated per-tab async execution session owned by [`AsyncSharedStateOrchestrator`].
///
/// Each open [`TabId`] receives its own `Arc<E>` engine instance, [`StoragePartitionId`],
/// [`HandoffWaitGate`], [`HandoffController`], [`browser_core::MerkleCircuitBreaker`], semantic
/// graph baseline, and MCP resource subscription list so concurrent tabs never contend on a
/// shared engine lock or leak state across tabs.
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
        Self {
            tab_id,
            engine: Arc::new(engine),
            storage_partition,
            handoff_gate: Arc::new(HandoffWaitGate::new()),
            state: Mutex::new(TabSessionState {
                handoff: HandoffController::new(initial_mode, config.zero_token_sleep_enabled),
                gov: TabGovernanceState::new_blank(config.circuit_breaker_max_repeats),
                subscriptions: Vec::new(),
                pending_elicitation: None,
                rollback_journal: ActionRollbackJournal::with_capacity(rollback_capacity_per_tab),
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
        self.lock_state().gov.last_origin.clone()
    }

    /// Returns a snapshot of this tab's last extracted [`SemanticGraph`], if any.
    #[must_use]
    pub fn last_graph(&self) -> Option<SemanticGraph> {
        self.lock_state().gov.last_graph.clone()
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
        self.lock_state().gov.pending_rollback_notice.clone()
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
/// [`NavigationPolicy`], [`RightsPolicyEvaluator`], lifecycle [`InMemoryHookBus`] hooks,
/// [`InMemorySkillRegistry`] discovery, MCP `2026-07-28` handoff tickets and subscription
/// notifications, bounded [`web_engine::SemanticDiff`] with cross-origin baseline resets,
/// [`browser_core::MerkleCircuitBreaker`], BYOK [`VaultConfig`] governance, and non-pausable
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
    services: GovernanceServices,
    core: RwLock<GovernanceCore>,
    initial_mode: ControlMode,
    registry: RwLock<TabRegistry<F::Engine>>,
    next_subscription_id: AtomicU64,
    rollback_capacity_per_tab: usize,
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
    /// [`AgentConfig`], [`ControlMode::AutonomousAgent`], strict
    /// [`browser_core::DefaultTaintFirewall`], default [`NavigationPolicy`], default
    /// [`RightsPolicyEvaluator`], and an [`browser_core::InMemoryAuditSink`].
    #[must_use]
    pub fn new(factory: F) -> Self {
        Self::with_config(factory, AgentConfig::default())
    }

    /// Creates a new [`AsyncSharedStateOrchestrator`] using `factory` and an explicit
    /// [`AgentConfig`], honoring [`AgentConfig::hooks_enabled`] and
    /// [`AgentConfig::skills_enabled`].
    #[must_use]
    pub fn with_config(factory: F, config: AgentConfig) -> Self {
        let core = GovernanceCore::with_default_policies(&config);
        let services = GovernanceServices::new(config);
        Self {
            factory,
            services,
            core: RwLock::new(core),
            initial_mode: ControlMode::AutonomousAgent,
            registry: RwLock::new(TabRegistry {
                tabs: BTreeMap::new(),
                active_tab_id: None,
            }),
            next_subscription_id: AtomicU64::new(1),
            rollback_capacity_per_tab: DEFAULT_CHECKPOINT_CAPACITY_PER_TAB,
        }
    }

    fn read_core(&self) -> RwLockReadGuard<'_, GovernanceCore> {
        self.core.read().unwrap_or_else(PoisonError::into_inner)
    }

    fn write_core(&self) -> RwLockWriteGuard<'_, GovernanceCore> {
        self.core.write().unwrap_or_else(PoisonError::into_inner)
    }

    fn read_registry(&self) -> RwLockReadGuard<'_, TabRegistry<F::Engine>> {
        self.registry.read().unwrap_or_else(PoisonError::into_inner)
    }

    fn write_registry(&self) -> RwLockWriteGuard<'_, TabRegistry<F::Engine>> {
        self.registry
            .write()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// Configures the bounded capacity of this orchestrator's [`SessionHandoffWorkspace`].
    #[must_use]
    pub fn with_session_handoff_capacity(mut self, max_packets: usize) -> Self {
        self.services.session_handoff_workspace =
            SessionHandoffWorkspace::with_capacity(max_packets);
        self
    }

    /// Configures the bounded ring-buffer capacity of this orchestrator's
    /// [`BrowserActionLogStore`].
    #[must_use]
    pub fn with_action_log_capacity(mut self, max_entries: usize) -> Self {
        self.services.action_log = BrowserActionLogStore::with_capacity(max_entries);
        self
    }

    /// Returns a shared reference to the browser-hosted [`SessionHandoffWorkspace`].
    #[must_use]
    pub const fn session_handoff_workspace(&self) -> &SessionHandoffWorkspace {
        &self.services.session_handoff_workspace
    }

    /// Returns a shared reference to the segmented [`BrowserActionLogStore`].
    #[must_use]
    pub const fn action_log_store(&self) -> &BrowserActionLogStore {
        &self.services.action_log
    }

    /// Returns a shared reference to the human [`PreAuthorizationStore`].
    #[must_use]
    pub const fn pre_authorization_store(&self) -> &PreAuthorizationStore {
        &self.services.pre_auth_store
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
        self.services.set_audit_sink(sink);
        self
    }

    /// Replaces the configured non-pausable compliance [`AuditSink`] at runtime with a boxed
    /// trait object, keeping the internal [`MultiAgentBridge`] synchronized.
    pub fn set_audit_sink_boxed(&mut self, sink: Box<dyn AuditSink>) {
        self.services.set_audit_sink_arc(Arc::from(sink));
    }

    /// Configures the [`HumanInspectionPolicy`] used by this orchestrator's [`MultiAgentBridge`].
    #[must_use]
    pub fn with_multi_agent_bridge_policy(self, policy: HumanInspectionPolicy) -> Self {
        self.services.multi_agent_bridge.set_policy(policy);
        self
    }

    /// Returns a shared reference to the [`MultiAgentBridge`] coordinating multi-agent and
    /// non-agentic LLM collaboration with real-time human inspection.
    #[must_use]
    pub const fn multi_agent_bridge(&self) -> &MultiAgentBridge {
        &self.services.multi_agent_bridge
    }

    /// Overrides the configured non-secret BYOK [`VaultConfig`] metadata.
    #[must_use]
    pub fn with_vault_config(self, vault_config: VaultConfig) -> Self {
        self.set_vault_config(vault_config);
        self
    }

    /// Replaces the configured non-secret BYOK [`VaultConfig`] metadata at runtime.
    pub fn set_vault_config(&self, vault_config: VaultConfig) {
        self.write_core().vault_config = vault_config;
    }

    /// Overrides the configured [`TaintFirewall`].
    #[must_use]
    pub fn with_taint_firewall<T: TaintFirewall + 'static>(self, firewall: T) -> Self {
        self.set_taint_firewall(firewall);
        self
    }

    /// Replaces the configured [`TaintFirewall`] at runtime.
    pub fn set_taint_firewall<T: TaintFirewall + 'static>(&self, firewall: T) {
        self.write_core().taint_firewall = Arc::new(firewall);
    }

    /// Overrides the configured [`NavigationPolicy`].
    #[must_use]
    pub fn with_navigation_policy(self, policy: NavigationPolicy) -> Self {
        self.write_core().navigation_policy = policy;
        self
    }

    /// Overrides the configured [`RightsPolicyEvaluator`] used to enforce `robots.txt`,
    /// `tdmrep.json`, and page-level rights/TDM opt-outs.
    #[must_use]
    pub fn with_rights_evaluator(self, evaluator: RightsPolicyEvaluator) -> Self {
        self.set_rights_evaluator(evaluator);
        self
    }

    /// Replaces the configured [`RightsPolicyEvaluator`] at runtime.
    pub fn set_rights_evaluator(&self, evaluator: RightsPolicyEvaluator) {
        self.write_core().rights_evaluator = Arc::new(evaluator);
    }

    /// Overrides the configured [`DocumentNormalizer`] used during headless grounding.
    #[must_use]
    pub fn with_normalizer<N: DocumentNormalizer + 'static>(self, normalizer: N) -> Self {
        self.write_core().set_normalizer_arc(Arc::new(normalizer));
        self
    }

    /// Replaces the configured [`DocumentNormalizer`] at runtime with a boxed trait object.
    pub fn set_normalizer_boxed(&self, normalizer: Box<dyn DocumentNormalizer>) {
        self.write_core().set_normalizer_arc(Arc::from(normalizer));
    }

    /// Returns a cloned `Arc` handle to the configured [`DocumentNormalizer`].
    #[must_use]
    pub fn normalizer(&self) -> Arc<dyn DocumentNormalizer> {
        Arc::clone(&self.read_core().normalizer)
    }

    /// Overrides the configured lifecycle [`InMemoryHookBus`] (builder pattern).
    #[must_use]
    pub fn with_hook_bus(self, hook_bus: InMemoryHookBus) -> Self {
        self.write_core().hook_bus = hook_bus;
        self
    }

    /// Registers a [`LifecycleHook`] on the orchestrator's [`InMemoryHookBus`].
    pub fn register_hook<H: LifecycleHook + 'static>(&self, hook: H) {
        self.write_core().hook_bus.register(hook);
    }

    /// Overrides the configured [`InMemorySkillRegistry`] (builder pattern).
    #[must_use]
    pub fn with_skill_registry(self, skill_registry: InMemorySkillRegistry) -> Self {
        self.write_core().skill_registry = skill_registry;
        self
    }

    /// Enables or disables agent skill discovery (`list_skills` / `get_skill`) on this
    /// orchestrator (builder pattern).
    #[must_use]
    pub fn with_skills_enabled(self, enabled: bool) -> Self {
        self.write_core().skills_enabled = enabled;
        self
    }

    /// Parses and registers a Markdown `SKILL.md` document in the orchestrator's
    /// [`InMemorySkillRegistry`], enforcing fail-closed [`TrustLevel`] provenance checks.
    ///
    /// # Errors
    /// - Returns [`AgentError::TaintDenied`] if `trust == TrustLevel::UntrustedWebContent`.
    /// - Returns [`AgentError::Core`] if the skill markdown fails frontmatter validation or
    ///   exceeds size limits.
    pub fn register_skill_markdown(
        &self,
        markdown: &str,
        trust: TrustLevel,
    ) -> Result<SkillManifest, AgentError> {
        let mut core = self.write_core();
        core.skill_registry
            .register_markdown(markdown, trust)
            .map_err(AgentError::Core)
    }

    /// Configures the active [`DeviceFormFactor`] used to evaluate WASI and desktop terminal
    /// sandbox boundaries (defaults to [`DeviceFormFactor::Desktop`]).
    #[must_use]
    pub fn with_device_form_factor(self, form_factor: DeviceFormFactor) -> Self {
        self.set_device_form_factor(form_factor);
        self
    }

    /// Updates the active [`DeviceFormFactor`] on this orchestrator.
    pub fn set_device_form_factor(&self, form_factor: DeviceFormFactor) {
        self.write_core().set_device_form_factor(form_factor);
    }

    /// Returns the configured [`DeviceFormFactor`].
    #[must_use]
    pub fn device_form_factor(&self) -> DeviceFormFactor {
        self.read_core().device_form_factor
    }

    /// Overrides the configured [`SandboxExecutionPolicy`].
    #[must_use]
    pub fn with_sandbox_policy(self, policy: SandboxExecutionPolicy) -> Self {
        self.set_sandbox_policy(policy);
        self
    }

    /// Replaces the configured [`SandboxExecutionPolicy`].
    pub fn set_sandbox_policy(&self, policy: SandboxExecutionPolicy) {
        self.write_core().set_sandbox_policy(policy);
    }

    /// Returns a snapshot of the configured [`SandboxExecutionPolicy`].
    #[must_use]
    pub fn sandbox_policy(&self) -> SandboxExecutionPolicy {
        self.read_core().sandbox_policy
    }

    /// Overrides the configured [`WasiSandbox`] implementation.
    #[must_use]
    pub fn with_wasi_sandbox<W: WasiSandbox + 'static>(self, sandbox: W) -> Self {
        self.set_wasi_sandbox(sandbox);
        self
    }

    /// Replaces the configured [`WasiSandbox`] implementation.
    pub fn set_wasi_sandbox<W: WasiSandbox + 'static>(&self, sandbox: W) {
        self.write_core().set_wasi_sandbox(sandbox);
    }

    /// Replaces the configured [`WasiSandbox`] implementation at runtime with a boxed trait
    /// object. Subsequent calls to [`Self::set_device_form_factor`] or
    /// [`Self::set_sandbox_policy`] preserve this custom sandbox instead of resetting it to
    /// defaults.
    pub fn set_wasi_sandbox_boxed(&self, sandbox: Box<dyn WasiSandbox>) {
        self.write_core().set_wasi_sandbox_arc(Arc::from(sandbox));
    }

    /// Returns a cloned `Arc` handle to the configured [`WasiSandbox`].
    #[must_use]
    pub fn wasi_sandbox(&self) -> Arc<dyn WasiSandbox> {
        Arc::clone(&self.read_core().wasi_sandbox)
    }

    /// Overrides the configured desktop [`TerminalBackend`] implementation (defaults to
    /// [`browser_core::DisabledTerminalBackend`]).
    #[must_use]
    pub fn with_terminal_backend<T: TerminalBackend + 'static>(self, backend: T) -> Self {
        self.set_terminal_backend(backend);
        self
    }

    /// Replaces the configured desktop [`TerminalBackend`] implementation.
    pub fn set_terminal_backend<T: TerminalBackend + 'static>(&self, backend: T) {
        self.write_core().set_terminal_backend(backend);
    }

    /// Replaces the configured desktop [`TerminalBackend`] implementation at runtime with a
    /// boxed trait object.
    pub fn set_terminal_backend_boxed(&self, backend: Box<dyn TerminalBackend>) {
        self.write_core()
            .set_terminal_backend_arc(Arc::from(backend));
    }

    /// Returns a cloned `Arc` handle to the configured [`TerminalBackend`].
    #[must_use]
    pub fn terminal_backend(&self) -> Arc<dyn TerminalBackend> {
        Arc::clone(&self.read_core().terminal_backend)
    }

    /// Returns the negotiated MCP client capabilities (defaults to minimal capabilities so
    /// minimal clients receive [`McpToolOutcome::WaitingForHumanFallback`]).
    #[must_use]
    pub fn client_capabilities(&self) -> ClientCapabilities {
        self.read_core().client_capabilities
    }

    /// Updates the negotiated MCP client capabilities used by [`Self::call_tool_v2`].
    pub fn set_client_capabilities(&self, capabilities: ClientCapabilities) {
        self.write_core().client_capabilities = capabilities;
    }

    /// Returns the active [`HandoffTicket`] for `tab_id`, if a handoff pause is currently open.
    #[must_use]
    pub fn active_handoff_ticket(&self, tab_id: TabId) -> Option<HandoffTicket> {
        self.read_core()
            .active_handoff_tickets
            .get(&tab_id)
            .map(|entry| entry.ticket.clone())
    }

    /// Validates an MCP `2026-07-28` [`SubscriptionFilter`] without queuing events.
    ///
    /// # Errors
    /// - Returns [`AgentError::Protocol`] if `filter.resource_uri_prefix` is not a valid
    ///   `browser://` URI prefix.
    /// - Returns [`AgentError::Core`] with [`CoreError::TabNotFound`] if `filter.tab_id`
    ///   targets an unregistered tab.
    pub fn accepted_subscription_filter(
        &self,
        filter: &SubscriptionFilter,
    ) -> Result<(), AgentError> {
        if let Some(ref prefix) = filter.resource_uri_prefix {
            crate::governance_core::validate_resource_uri_prefix(prefix)?;
        }
        if let Some(tab_id) = filter.tab_id
            && !self.read_registry().tabs.contains_key(&tab_id)
        {
            return Err(AgentError::Core(CoreError::TabNotFound(tab_id)));
        }
        Ok(())
    }

    /// Drains matching [`SubscriptionEvent`] notifications that are eligible for delivery under
    /// `filter`, suppressing all events for tabs currently paused in Zero-Token Sleep
    /// ([`HandoffState::WaitingForHuman`]).
    #[must_use]
    pub fn drain_subscription_events(&self, filter: &SubscriptionFilter) -> Vec<SubscriptionEvent> {
        // Snapshot per-tab Zero-Token Sleep eligibility before locking `core` so we never
        // nest `registry` or `session.state` locks inside `core`.
        let tab_can_emit: BTreeMap<TabId, bool> = {
            let sessions: Vec<(TabId, Arc<AsyncTabSession<F::Engine>>)> = {
                let reg = self.read_registry();
                reg.tabs
                    .iter()
                    .map(|(&id, s)| (id, Arc::clone(s)))
                    .collect()
            };
            sessions
                .into_iter()
                .map(|(id, session)| (id, session.lock_state().handoff.can_emit_agent_updates()))
                .collect()
        };

        self.write_core()
            .drain_subscription_events_with(filter, |tab_id| {
                tab_can_emit.get(&tab_id).copied().unwrap_or(false)
            })
    }

    /// Returns the explicit [`AgentDisclosure`] metadata for the active tab (if any), returning
    /// `None` when the active tab is in [`ControlMode::HumanGui`] or paused in
    /// [`HandoffState::WaitingForHuman`].
    #[must_use]
    pub fn active_agent_disclosure(&self) -> Option<AgentDisclosure> {
        let state = {
            let reg = self.read_registry();
            reg.active_tab_id
                .and_then(|id| reg.tabs.get(&id).cloned())
                .map_or(
                    HandoffState::Active {
                        mode: self.initial_mode,
                    },
                    |session| session.handoff_state(),
                )
        };
        GovernanceCore::agent_disclosure_for_state(state)
    }

    /// Returns structured web platform compatibility diagnostics reported by the active tab's
    /// engine, or an empty vector if no tab is registered.
    pub fn diagnostics(&self) -> BoxFuture<'_, Vec<CompatibilityDiagnostic>> {
        let engine = {
            let reg = self.read_registry();
            reg.active_tab_id
                .and_then(|id| reg.tabs.get(&id).map(|s| s.engine()))
        };
        Box::pin(async move {
            match engine {
                Some(engine) => engine.diagnostics().await,
                None => Vec::new(),
            }
        })
    }

    /// Evaluates the configured [`RightsPolicyEvaluator`] for `url` and optional page-level
    /// [`RightsMetadata`] under the active tab's [`ControlMode`] (falling back to
    /// `initial_mode` if no tabs are registered).
    ///
    /// Interactive [`ControlMode::HumanGui`] is never blocked by crawler or TDM opt-outs.
    #[must_use]
    pub fn evaluate_rights_for_url(
        &self,
        url: &str,
        page_metadata: Option<&RightsMetadata>,
    ) -> RightsDecision {
        let mode = self.active_control_mode();
        self.read_core()
            .evaluate_rights_for_url(url, mode, page_metadata)
    }

    /// Evaluates BYOK vault access for `provider` under `trust` and `actor` without exposing
    /// raw secret bytes, recording an immutable compliance audit entry.
    ///
    /// # Errors
    /// - Returns [`AgentError::TaintDenied`] if the taint firewall denies credential access.
    /// - Returns [`AgentError::HumanApprovalRequired`] if human approval is required (and
    ///   triggers handoff on the active tab when one is registered).
    /// - Returns [`AgentError::Protocol`] or [`AgentError::Core`] if the provider is not
    ///   configured or fails validation.
    pub fn evaluate_vault_access(
        &self,
        trust: TrustLevel,
        provider: &LlmProviderId,
        actor: ActorIdentity,
    ) -> Result<ByokProviderRef, AgentError> {
        let active_session = {
            let reg = self.read_registry();
            reg.active_tab_id.and_then(|id| reg.tabs.get(&id).cloned())
        };
        let active_tab = active_session
            .as_ref()
            .map_or(TabId(0), |session| session.tab_id());
        let outcome = self.read_core().evaluate_vault_access(
            &self.services,
            active_tab,
            trust,
            provider,
            &actor,
        );
        match outcome {
            GateOutcome::Proceed(provider_ref) => Ok(provider_ref),
            GateOutcome::Reject {
                error,
                trigger_handoff,
            } => {
                if let (Some(session), Some(trigger)) = (active_session.as_ref(), trigger_handoff) {
                    self.apply_handoff_trigger(session, trigger);
                }
                Err(error)
            }
        }
    }

    /// Authorizes and executes a desktop [`TerminalCommandRequest`] for `tab_id` after an explicit
    /// human [`HandoffResolution`] (`Approved`, `Denied`, or `Cancelled`).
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
        let (policy, form_factor, backend) = {
            let core = self.read_core();
            (
                core.sandbox_policy,
                core.device_form_factor,
                Arc::clone(&core.terminal_backend),
            )
        };
        // Temporarily authorize using GovernanceCore helper without holding any lock across
        // backend execution or resolve_handoff.
        let cmd_summary = crate::governance_core::redacted_terminal_command_summary(request);
        let token = match policy.authorize_terminal_with_human(
            form_factor,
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
                self.services.record_audit(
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

        match backend.execute_command(request, &token) {
            Ok(result) => {
                self.services.record_audit(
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
                self.services.record_audit(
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

    /// Returns a shared reference to the configured [`AgentConfig`].
    #[must_use]
    pub const fn config(&self) -> &AgentConfig {
        &self.services.config
    }

    /// Returns a shared reference to the configured non-pausable [`AuditSink`].
    #[must_use]
    pub fn audit_sink(&self) -> &dyn AuditSink {
        self.services.audit_sink.as_ref()
    }

    /// Returns a point-in-time snapshot of all recorded compliance [`AuditRecord`] entries.
    #[must_use]
    pub fn audit_records(&self) -> Vec<AuditRecord> {
        self.services.audit_sink.snapshot()
    }

    /// Returns a snapshot of the configured non-secret BYOK [`VaultConfig`].
    #[must_use]
    pub fn vault_config(&self) -> VaultConfig {
        self.read_core().vault_config.clone()
    }

    /// Returns a cloned `Arc` handle to the configured [`RightsPolicyEvaluator`].
    #[must_use]
    pub fn rights_evaluator(&self) -> Arc<RightsPolicyEvaluator> {
        Arc::clone(&self.read_core().rights_evaluator)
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

    fn active_control_mode(&self) -> ControlMode {
        let reg = self.read_registry();
        reg.active_tab_id
            .and_then(|id| reg.tabs.get(&id).cloned())
            .map_or(self.initial_mode, |session| match session.handoff_state() {
                HandoffState::Active { mode } => mode,
                HandoffState::WaitingForHuman { previous_mode, .. } => previous_mode,
            })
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
            &self.services.config,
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

        self.write_core().clear_subscription_events_for_tab(tab_id);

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
    /// caller [`TrustLevel`] authorization (fail-closed: strictly denies non-`UserDirect`).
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
            self.services.record_audit(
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
            state.gov.apply_rollback_receipt(&receipt);
            receipt
        };

        self.services.record_audit(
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
    /// its [`HandoffWaitGate`], pauses its subscriptions, issues an MCP `2026-07-28`
    /// [`HandoffTicket`], records a pending [`McpElicitationRequest`], dispatches
    /// [`LifecycleEvent::OnHandoff`], and emits a compliance [`AuditEventKind::HandoffTriggered`]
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
        let _ = self.trigger_tab_handoff_inner(&session, reason, prompt, None, None, true);
        Ok(())
    }

    /// Immediately halts agent execution on `tab_id` ("Stop Agent / Take Control"), transitions
    /// that tab's [`HandoffController`] into [`HandoffState::WaitingForHuman`] with
    /// [`HandoffReason::ManualEmergencyStop`], suspends its [`HandoffWaitGate`], pauses its
    /// subscriptions, issues an MCP `2026-07-28` [`HandoffTicket`], records an
    /// [`McpElicitationRequest`], dispatches [`LifecycleEvent::OnHandoff`], and logs an
    /// [`AuditEventKind::EmergencyStop`] compliance audit entry.
    ///
    /// Other tabs remain completely unaffected. If `tab_id` is not registered, this is a no-op
    /// after recording an error audit entry.
    pub fn emergency_stop(&self, tab_id: TabId) {
        let prompt = "Emergency stop activated by human operator; agent execution halted.";
        let Ok(session) = self.tab_session(tab_id) else {
            self.services.record_audit(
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
            let mut core = self.write_core();
            let (fallback_origin, fallback_graph) = {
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
                (
                    state.gov.origin_str().to_owned(),
                    state.gov.graph_or_default(),
                )
            };
            let _ = core.issue_handoff_ticket(
                tab_id,
                HandoffReason::ManualEmergencyStop,
                prompt,
                fallback_origin,
                fallback_graph,
            );
            let _ = core.dispatch_hook(
                &self.services,
                true,
                LifecycleEvent::OnHandoff {
                    tab_id,
                    reason: HandoffReason::ManualEmergencyStop,
                    prompt: prompt.to_owned(),
                },
                tab_id,
                &ActorIdentity::Human,
                TrustLevel::UserDirect,
                None,
            );
        }
        session.handoff_gate.suspend();
        self.services.record_audit(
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
    /// [`browser_core::MerkleCircuitBreaker`], completes the active [`HandoffTicket`] and queues
    /// a [`SubscriptionEvent::HandoffResumed`] wakeup event, unpauses its subscriptions when
    /// active, records an [`AuditEventKind::HandoffResolved`] compliance audit entry, and wakes
    /// all parked [`HandoffWaitGate`] waiters on `tab_id` exactly once with zero polling.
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
            let mut core = self.write_core();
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
                    drop(core);
                    self.services.record_audit(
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

            state
                .handoff
                .resolve_from_human(resolution.clone(), next_mode)?;
            state.gov.reset_circuit_breaker();
            state.gov.last_diff = None;
            state.pending_elicitation = None;

            let can_emit = state.handoff.can_emit_agent_updates();
            let paused = !can_emit;
            for sub in &mut state.subscriptions {
                sub.paused_for_human = paused;
            }
            let new_state = state.handoff.state();
            let post_url = state.gov.url_str().to_owned();
            let post_origin = state.gov.origin_str().to_owned();
            let post_graph = state.gov.last_graph.clone();
            drop(state);

            core.complete_handoff_ticket_for_tab(
                tab_id,
                post_url,
                &post_origin,
                post_graph.as_ref(),
                can_emit,
            );
            (new_state, pending_corr_id, audit_outcome, summary)
        };

        self.services.record_audit(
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

    /// MCP `2026-07-28` asynchronous tool dispatch returning a typed [`McpToolOutcome`].
    ///
    /// - Supports built-in `handoff_status` (with `wait_secs` strictly capped to `<= 25` seconds)
    ///   and `resume_handoff` (correlating `handoff_id` + opaque `request_state` after human
    ///   completion and returning the post-handoff semantic diff tagged untrusted).
    /// - Never blocks on server-to-client `elicit` calls: when [`HandoffState::WaitingForHuman`]
    ///   is active or triggered (circuit breaker trip, taint `HumanApprovalRequired`, hook
    ///   escalation, or active handoff), immediately returns [`McpToolOutcome::InputRequired`]
    ///   (if `supports_input_required == true`) or [`McpToolOutcome::WaitingForHumanFallback`]
    ///   (for minimal clients).
    pub fn call_tool_v2(
        &self,
        call: McpToolCall,
    ) -> BoxFuture<'_, Result<McpToolOutcome, AgentError>> {
        Box::pin(async move {
            let actor = call.effective_actor();
            let trust = call.trust;
            let correlation_id = call.correlation_id.clone();
            let tool_name = call.tool_name.clone();
            let requested_tab = call.tab_id;

            match call.tool_name.as_str() {
                "handoff_status" => {
                    let result = self.resolve_session(call.tab_id).and_then(|session| {
                        let target_tab = session.tab_id;
                        let is_waiting = matches!(
                            session.handoff_state(),
                            HandoffState::WaitingForHuman { .. }
                        );
                        self.read_core().handle_handoff_status(
                            target_tab,
                            is_waiting,
                            &call.arguments,
                        )
                    });
                    let outcome = match &result {
                        Ok(_) => AuditOutcome::Allowed,
                        Err(err) => audit_outcome_for_error(err),
                    };
                    self.services.record_audit(
                        actor,
                        trust,
                        correlation_id.as_deref(),
                        requested_tab.or_else(|| self.active_tab_id()),
                        AuditEventKind::McpToolCall,
                        outcome,
                        "mcp v2 tool `handoff_status`",
                    );
                    return result;
                }
                "resume_handoff" => {
                    let ticket_tab = call
                        .arguments
                        .get("handoff_id")
                        .and_then(serde_json::Value::as_str)
                        .and_then(|id| {
                            let core = self.read_core();
                            core.active_handoff_tickets
                                .values()
                                .find(|e| e.ticket.handoff_id == id)
                                .map(|e| e.ticket.tab_id)
                                .or_else(|| {
                                    core.completed_handoffs.get(id).map(|r| r.ticket.tab_id)
                                })
                        });
                    let session_opt = ticket_tab
                        .and_then(|tid| self.tab_session(tid).ok())
                        .or_else(|| self.resolve_session(call.tab_id).ok());
                    let (is_waiting, can_emit) = session_opt.as_ref().map_or((false, true), |s| {
                        let st = s.lock_state();
                        (
                            matches!(st.handoff.state(), HandoffState::WaitingForHuman { .. }),
                            st.handoff.can_emit_agent_updates(),
                        )
                    });
                    let result = self.write_core().handle_resume_handoff(
                        is_waiting,
                        can_emit,
                        &call.arguments,
                    );
                    let outcome = match &result {
                        Ok(McpToolOutcome::Complete(_)) => AuditOutcome::Allowed,
                        Ok(
                            McpToolOutcome::InputRequired { .. }
                            | McpToolOutcome::WaitingForHumanFallback { .. },
                        ) => AuditOutcome::HumanApprovalRequired,
                        Err(err) => audit_outcome_for_error(err),
                    };
                    self.services.record_audit(
                        actor,
                        trust,
                        correlation_id.as_deref(),
                        requested_tab.or_else(|| self.active_tab_id()),
                        AuditEventKind::McpToolCall,
                        outcome,
                        "mcp v2 tool `resume_handoff`",
                    );
                    return result;
                }
                _ => {}
            }

            let session = match self.resolve_session(call.tab_id) {
                Ok(session) => session,
                Err(err) => {
                    self.services.record_audit(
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
            let target_tab = session.tab_id;
            let is_waiting = matches!(
                session.handoff_state(),
                HandoffState::WaitingForHuman { .. }
            );

            if is_waiting {
                let ticket = self.current_or_issued_ticket_for_waiting(&session);
                self.services.record_audit(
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
                return Ok(self.read_core().build_handoff_outcome(ticket));
            }

            match self.handle_tool_call(call).await {
                Ok(response) => Ok(McpToolOutcome::Complete(response)),
                Err(AgentError::CircuitBreakerTripped | AgentError::HumanApprovalRequired(_)) => {
                    let ticket = self.current_or_issued_ticket_for_waiting(&session);
                    Ok(self.read_core().build_handoff_outcome(ticket))
                }
                Err(other) => Err(other),
            }
        })
    }

    /// Executes a headless grounding request with explicit caller attribution and optional
    /// correlation ID for compliance audit logging.
    pub fn ground_with_attribution(
        &self,
        request: GroundingRequest,
        actor: Option<ActorIdentity>,
        correlation_id: Option<String>,
    ) -> BoxFuture<'_, Result<GroundingResponse, AgentError>> {
        Box::pin(async move {
            let effective_actor = actor.unwrap_or(ActorIdentity::AnonymousUntrusted);
            let trust = request.trust;
            let requested_tab = request.tab_id;
            let requested_url = request.url.clone();

            let result = self
                .ground_inner(request, &effective_actor, correlation_id.as_deref())
                .await;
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
            self.services.record_audit(
                effective_actor,
                trust,
                correlation_id.as_deref(),
                audit_tab,
                AuditEventKind::GroundingRequest,
                outcome,
                summary,
            );
            result.map(|(_, resp)| resp)
        })
    }

    /// Executes an [`AttributedGroundingRequest`] carrying explicit caller actor identity and
    /// correlation metadata.
    pub fn ground_attributed(
        &self,
        request: AttributedGroundingRequest,
    ) -> BoxFuture<'_, Result<GroundingResponse, AgentError>> {
        self.ground_with_attribution(request.request, request.actor, request.correlation_id)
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

    fn current_or_issued_ticket_for_waiting(
        &self,
        session: &AsyncTabSession<F::Engine>,
    ) -> HandoffTicket {
        let tab_id = session.tab_id;
        let mut core = self.write_core();
        if let Some(existing) = core.active_handoff_tickets.get(&tab_id) {
            return existing.ticket.clone();
        }
        let (reason, prompt, fallback_origin, fallback_graph) = {
            let state = session.lock_state();
            let reason = match state.handoff.state() {
                HandoffState::WaitingForHuman { reason, .. } => reason,
                HandoffState::Active { .. } => HandoffReason::UserRequested,
            };
            let prompt = state.pending_elicitation.as_ref().map_or_else(
                || format!("Human intervention required ({reason:?})."),
                |req| req.prompt.clone(),
            );
            (
                reason,
                prompt,
                state.gov.origin_str().to_owned(),
                state.gov.graph_or_default(),
            )
        };
        core.issue_handoff_ticket(tab_id, reason, &prompt, fallback_origin, fallback_graph)
    }

    fn apply_handoff_trigger(
        &self,
        session: &AsyncTabSession<F::Engine>,
        trigger: HandoffTriggerRequest,
    ) -> HandoffTicket {
        self.trigger_tab_handoff_inner(
            session,
            trigger.reason,
            &trigger.prompt,
            trigger.actor,
            trigger.correlation_id,
            true,
        )
    }

    fn trigger_tab_handoff_inner(
        &self,
        session: &AsyncTabSession<F::Engine>,
        reason: HandoffReason,
        prompt: &str,
        actor: Option<ActorIdentity>,
        correlation_id: Option<String>,
        fire_on_handoff: bool,
    ) -> HandoffTicket {
        let tab_id = session.tab_id;
        let audit_actor = actor.clone().unwrap_or_default();
        let ticket = {
            let mut core = self.write_core();
            let (fallback_origin, fallback_graph) = {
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
                (
                    state.gov.origin_str().to_owned(),
                    state.gov.graph_or_default(),
                )
            };
            let ticket =
                core.issue_handoff_ticket(tab_id, reason, prompt, fallback_origin, fallback_graph);
            if fire_on_handoff {
                let _ = core.dispatch_hook(
                    &self.services,
                    true,
                    LifecycleEvent::OnHandoff {
                        tab_id,
                        reason,
                        prompt: prompt.to_owned(),
                    },
                    tab_id,
                    &audit_actor,
                    audit_actor.default_trust_level(),
                    correlation_id.as_deref(),
                );
            }
            ticket
        };
        session.handoff_gate.suspend();
        self.services.record_audit(
            audit_actor.clone(),
            audit_actor.default_trust_level(),
            correlation_id.as_deref(),
            Some(tab_id),
            AuditEventKind::HandoffTriggered,
            AuditOutcome::HumanApprovalRequired,
            format!("human handoff triggered ({reason:?}): {prompt}"),
        );
        ticket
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
                self.services.record_audit(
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

        if let Some(privileged_res) = try_execute_privileged_mcp_tool(
            &self.services,
            Some(target_tab),
            &call,
            actor,
            correlation_id,
        ) {
            return privileged_res.map(|resp| (target_tab, resp));
        }

        let mode = Self::check_tab_active_and_mode(&session)?;

        let validated_nav_url = if matches!(call.tool_name.as_str(), "navigate" | "download") {
            if let Some(url) = call
                .arguments
                .get("url")
                .and_then(serde_json::Value::as_str)
            {
                Some(self.read_core().validate_navigation_url(url)?)
            } else {
                None
            }
        } else {
            None
        };

        let sensitivity = classify_mcp_tool(call.tool_name.as_str());
        if call.tool_name.as_str() != "run_terminal_command" {
            let taint_outcome = self.read_core().evaluate_taint_policy(
                &self.services,
                call.trust,
                sensitivity,
                target_tab,
                actor,
                correlation_id,
            );
            if let GateOutcome::Reject {
                error,
                trigger_handoff,
            } = taint_outcome
            {
                if let Some(trigger) = trigger_handoff {
                    self.apply_handoff_trigger(&session, trigger);
                }
                return Err(error);
            }
        }

        match call.tool_name.as_str() {
            "navigate" => {
                let prepared = {
                    let core = self.read_core();
                    core.prepare_navigate(
                        &self.services,
                        target_tab,
                        mode,
                        true,
                        validated_nav_url,
                        &call.arguments,
                        call.trust,
                        actor,
                        correlation_id,
                    )
                };
                let prepared = match prepared {
                    GateOutcome::Proceed(p) => p,
                    GateOutcome::Reject {
                        error,
                        trigger_handoff,
                    } => {
                        if let Some(trigger) = trigger_handoff {
                            self.apply_handoff_trigger(&session, trigger);
                        }
                        return Err(error);
                    }
                };

                // Strictly zero locks held across all engine `.await` calls.
                let engine = session.engine();
                engine.navigate(prepared.validated_url.as_str()).await?;
                let current_url = engine
                    .current_url()
                    .await
                    .unwrap_or_else(|| prepared.validated_url.as_str().to_owned());
                let current = engine.extract_semantic_graph().await;
                let compatibility_diagnostics = engine.diagnostics().await;

                let commit_res = {
                    let mut core = self.write_core();
                    let mut state = session.lock_state();
                    let can_emit = state.handoff.can_emit_agent_updates();
                    let TabSessionState {
                        gov,
                        rollback_journal,
                        ..
                    } = &mut *state;
                    core.commit_navigate(
                        &self.services,
                        &prepared,
                        target_tab,
                        gov,
                        rollback_journal,
                        can_emit,
                        current_url,
                        current,
                        compatibility_diagnostics,
                        actor,
                        call.trust,
                        correlation_id,
                    )
                };
                match commit_res {
                    GateOutcome::Proceed(resp) => Ok((target_tab, resp)),
                    GateOutcome::Reject {
                        error,
                        trigger_handoff,
                    } => {
                        if let Some(trigger) = trigger_handoff {
                            self.apply_handoff_trigger(&session, trigger);
                        }
                        Err(error)
                    }
                }
            }
            "get_semantic_diff" => {
                let prepared = GovernanceCore::prepare_get_semantic_diff(&call.arguments)?;
                let needs_extract = {
                    let state = session.lock_state();
                    prepared.refresh || state.gov.last_diff.is_none()
                };

                let extracted = if needs_extract {
                    let engine = session.engine();
                    Some(engine.extract_semantic_graph().await)
                } else {
                    None
                };

                let resp = {
                    let mut state = session.lock_state();
                    GovernanceCore::commit_get_semantic_diff(
                        target_tab,
                        &mut state.gov,
                        extracted,
                        &prepared,
                    )
                };
                Ok((target_tab, resp))
            }
            "noop_probe" => {
                let engine = session.engine();
                let current = engine.extract_semantic_graph().await;
                let root_hash = current.merkle_root_hash();
                let stability_hash = current.stability_root_hash();

                let cb_res = {
                    let core = self.read_core();
                    let mut state = session.lock_state();
                    core.record_circuit_breaker(
                        &self.services,
                        target_tab,
                        &mut state.gov,
                        stability_hash,
                        actor,
                        call.trust,
                        correlation_id,
                    )
                };
                if let GateOutcome::Reject {
                    error,
                    trigger_handoff,
                } = cb_res
                {
                    if let Some(trigger) = trigger_handoff {
                        self.apply_handoff_trigger(&session, trigger);
                    }
                    return Err(error);
                }

                Ok((
                    target_tab,
                    McpToolResponse {
                        success: true,
                        payload: json!({ "tab_id": target_tab, "root_hash": root_hash }),
                    },
                ))
            }
            "list_action_checkpoints" => {
                let (checkpoints, pending_notice) = {
                    let state = session.lock_state();
                    (
                        state.rollback_journal.peek_history(target_tab),
                        state.gov.pending_rollback_notice.clone(),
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
            "handoff_status" => {
                let is_waiting = matches!(
                    session.handoff_state(),
                    HandoffState::WaitingForHuman { .. }
                );
                let outcome = self.read_core().handle_handoff_status(
                    target_tab,
                    is_waiting,
                    &call.arguments,
                )?;
                match outcome {
                    McpToolOutcome::Complete(resp) => Ok((target_tab, resp)),
                    McpToolOutcome::InputRequired { ticket, .. }
                    | McpToolOutcome::WaitingForHumanFallback { ticket } => Ok((
                        target_tab,
                        McpToolResponse {
                            success: true,
                            payload: json!({ "ticket": ticket }),
                        },
                    )),
                }
            }
            "resume_handoff" => {
                let (is_waiting, can_emit) = {
                    let state = session.lock_state();
                    (
                        matches!(state.handoff.state(), HandoffState::WaitingForHuman { .. }),
                        state.handoff.can_emit_agent_updates(),
                    )
                };
                let outcome = self.write_core().handle_resume_handoff(
                    is_waiting,
                    can_emit,
                    &call.arguments,
                )?;
                match outcome {
                    McpToolOutcome::Complete(resp) => Ok((target_tab, resp)),
                    McpToolOutcome::InputRequired { ticket, .. }
                    | McpToolOutcome::WaitingForHumanFallback { ticket } => {
                        Err(AgentError::HumanApprovalRequired(ticket.local_ui_notice))
                    }
                }
            }
            _ => {
                let can_emit = session.lock_state().handoff.can_emit_agent_updates();
                let outcome = {
                    let core = self.read_core();
                    core.execute_sans_io_mcp_tool(
                        &self.services,
                        target_tab,
                        can_emit,
                        validated_nav_url,
                        &call,
                        actor,
                        correlation_id,
                    )
                };
                match outcome {
                    SansIoToolOutcome::Response(resp) => Ok((target_tab, resp)),
                    SansIoToolOutcome::Reject {
                        error,
                        trigger_handoff,
                    } => {
                        if let Some(trigger) = trigger_handoff {
                            self.apply_handoff_trigger(&session, trigger);
                        }
                        Err(error)
                    }
                    SansIoToolOutcome::NeedsEngineOrTab => Err(AgentError::Protocol(format!(
                        "unhandled MCP tool: {}",
                        call.tool_name
                    ))),
                }
            }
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

        let prepared = {
            let core = self.read_core();
            core.prepare_cdp(
                &self.services,
                target_tab,
                mode,
                true,
                &command,
                actor,
                correlation_id,
            )
        };
        let prepared = match prepared {
            GateOutcome::Proceed(p) => p,
            GateOutcome::Reject {
                error,
                trigger_handoff,
            } => {
                if let Some(trigger) = trigger_handoff {
                    self.apply_handoff_trigger(&session, trigger);
                }
                return Err(error);
            }
        };

        let engine = session.engine();
        engine.navigate(prepared.validated_url.as_str()).await?;
        let current_url = engine
            .current_url()
            .await
            .unwrap_or_else(|| prepared.validated_url.as_str().to_owned());
        let current = engine.extract_semantic_graph().await;

        let commit_res = {
            let core = self.read_core();
            let mut state = session.lock_state();
            let can_emit = state.handoff.can_emit_agent_updates();
            let TabSessionState {
                gov,
                rollback_journal,
                ..
            } = &mut *state;
            core.commit_cdp_navigate(
                &self.services,
                &prepared,
                target_tab,
                gov,
                rollback_journal,
                can_emit,
                current_url,
                current,
                actor,
                command.trust,
                correlation_id,
            )
        };
        match commit_res {
            GateOutcome::Proceed(resp) => Ok((target_tab, resp)),
            GateOutcome::Reject {
                error,
                trigger_handoff,
            } => {
                if let Some(trigger) = trigger_handoff {
                    self.apply_handoff_trigger(&session, trigger);
                }
                Err(error)
            }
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

        let prepared = {
            let core = self.read_core();
            core.prepare_ground(
                &self.services,
                target_tab,
                mode,
                true,
                &request,
                actor,
                correlation_id,
            )
        };
        let prepared = match prepared {
            GateOutcome::Proceed(p) => p,
            GateOutcome::Reject {
                error,
                trigger_handoff,
            } => {
                if let Some(trigger) = trigger_handoff {
                    self.apply_handoff_trigger(&session, trigger);
                }
                return Err(error);
            }
        };

        let engine = session.engine();
        engine.navigate(prepared.validated_url.as_str()).await?;
        let current_url = engine
            .current_url()
            .await
            .unwrap_or_else(|| prepared.validated_url.as_str().to_owned());
        let current = engine.extract_semantic_graph().await;

        let committed = {
            let core = self.read_core();
            let mut state = session.lock_state();
            let can_emit = state.handoff.can_emit_agent_updates();
            let TabSessionState {
                gov,
                rollback_journal,
                ..
            } = &mut *state;
            core.commit_ground_navigation(
                &self.services,
                &prepared,
                target_tab,
                gov,
                rollback_journal,
                can_emit,
                current_url,
                current,
                actor,
                request.trust,
                correlation_id,
            )
        };
        let committed = match committed {
            GateOutcome::Proceed(c) => c,
            GateOutcome::Reject {
                error,
                trigger_handoff,
            } => {
                if let Some(trigger) = trigger_handoff {
                    self.apply_handoff_trigger(&session, trigger);
                }
                return Err(error);
            }
        };

        let set_of_mark = if request.include_set_of_mark {
            Some(engine.capture_set_of_mark().await)
        } else {
            None
        };
        let compatibility_diagnostics = engine.diagnostics().await;

        let resp = GovernanceCore::finalize_ground(
            &self.services,
            target_tab,
            committed,
            set_of_mark,
            compatibility_diagnostics,
            actor,
            request.trust,
            correlation_id,
        );
        Ok((target_tab, resp))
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
                let notice = session.lock_state().gov.pending_rollback_notice.take();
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
                &self.services.action_log,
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
            self.services.record_audit(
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
            self.services.record_audit(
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
        self.ground_with_attribution(request, None, None)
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
