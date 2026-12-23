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
//! in reverse order. The `services.subscription_events` mutex is strictly a non-nested leaf lock
//! and is never acquired while holding `core`, `registry`, or `session.state`.

mod accessors;
mod cdp_grounding;
mod handoff;
mod handoff_resolution;
mod human_control;
mod media_and_metadata;
mod rollback;
pub(crate) mod shared_wrappers;
mod subsystems;
mod tab_context;
#[cfg(test)]
mod tests;
mod tools;
mod traits;
mod translation_and_copy;

pub use accessors::{RuntimeSettingsSync, RuntimeSettingsSyncHook};

use std::collections::BTreeMap;
use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, RwLock, RwLockReadGuard, RwLockWriteGuard};

use browser_core::{
    ActorIdentity, AgentConfig, AuditEventKind, AuditOutcome, ControlMode, DefaultTaintFirewall,
    HandoffController, HandoffReason, HandoffState, HookDecision, LifecycleEvent, NavigationPolicy,
    StoragePartitionId, TabId, TaintFirewall, TrustLevel,
};
#[cfg(doc)]
use browser_core::{
    AuditSink, InMemoryHookBus, InMemorySkillRegistry, RightsPolicyEvaluator, VaultConfig,
};
use web_engine::{AsyncWebEngineBackend, SemanticGraph, WebEngineFactory};

use crate::governance_core::{
    GateOutcome, GovernanceCore, GovernanceServices, HandoffTriggerRequest, TabGovernanceState,
};
use crate::handoff_gate::HandoffWaitGate;
use crate::protocol::{AgentError, McpElicitationRequest, McpResourceSubscription};
use crate::rollback::{
    ActionCheckpoint, ActionCheckpointSummary, ActionRollbackJournal,
    DEFAULT_CHECKPOINT_CAPACITY_PER_TAB, RollbackNotice,
};

/// Mutable per-tab governance and semantic baseline state protected by a per-tab [`Mutex`].
pub(super) struct TabSessionState {
    pub(super) handoff: HandoffController,
    pub(super) gov: TabGovernanceState,
    pub(super) subscriptions: Vec<McpResourceSubscription>,
    pub(super) pending_elicitation: Option<McpElicitationRequest>,
    pub(super) rollback_journal: ActionRollbackJournal,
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
    pub(super) fn new(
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

    pub(super) fn lock_state(&self) -> MutexGuard<'_, TabSessionState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub(crate) fn clear_document_state_to_blank(&self) {
        self.lock_state().gov.clear_document_state_to_blank();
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
        self.lock_state().gov.last_graph.as_deref().cloned()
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

    /// Returns a chronological (oldest-to-newest) metadata-only projection of action checkpoints
    /// recorded on this tab without cloning embedded [`SemanticGraph`] trees.
    #[must_use]
    pub fn action_checkpoint_summaries(
        &self,
        limit: Option<usize>,
        offset: Option<usize>,
    ) -> Vec<ActionCheckpointSummary> {
        self.lock_state()
            .rollback_journal
            .peek_history_summaries(self.tab_id, limit, offset)
    }

    /// Returns a snapshot of the pending [`RollbackNotice`] awaiting delivery to the agent on this
    /// tab, if any.
    #[must_use]
    pub fn pending_rollback_notice(&self) -> Option<RollbackNotice> {
        self.lock_state().gov.pending_rollback_notice.clone()
    }
}

pub(super) struct TabRegistry<E: AsyncWebEngineBackend> {
    pub(super) tabs: BTreeMap<TabId, Arc<AsyncTabSession<E>>>,
    pub(super) active_tab_id: Option<TabId>,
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
/// // Emergency stop halts all tabs and suspends Tab 1's HandoffWaitGate; resolve_handoff wakes it cleanly.
/// orchestrator.emergency_stop();
/// let mut wait_fut = orchestrator.await_handoff_resume(TabId(1));
/// assert_eq!(wait_fut.as_mut().poll(&mut cx), Poll::Pending);
///
/// orchestrator
///     .resolve_handoff(TabId(1), HandoffResolution::Approved, None)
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
    reconciliation_epoch: AtomicU64,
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
        Self::with_policies_and_config(
            factory,
            DefaultTaintFirewall::new(true),
            NavigationPolicy::default(),
            config,
        )
    }

    /// Creates a new [`AsyncSharedStateOrchestrator`] with explicit [`TaintFirewall`] and
    /// [`NavigationPolicy`] and default [`AgentConfig`].
    #[must_use]
    pub fn with_policies<T: TaintFirewall + 'static>(
        factory: F,
        taint_firewall: T,
        navigation_policy: NavigationPolicy,
    ) -> Self {
        Self::with_policies_and_config(
            factory,
            taint_firewall,
            navigation_policy,
            AgentConfig::default(),
        )
    }

    /// Creates a new [`AsyncSharedStateOrchestrator`] with explicit [`TaintFirewall`],
    /// [`NavigationPolicy`], and [`AgentConfig`].
    #[must_use]
    pub fn with_policies_and_config<T: TaintFirewall + 'static>(
        factory: F,
        taint_firewall: T,
        navigation_policy: NavigationPolicy,
        config: AgentConfig,
    ) -> Self {
        let core = GovernanceCore::new(taint_firewall, navigation_policy, &config);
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
            reconciliation_epoch: AtomicU64::new(0),
            rollback_capacity_per_tab: DEFAULT_CHECKPOINT_CAPACITY_PER_TAB,
        }
    }

    /// Returns the monotonically increasing state reconciliation epoch for this orchestrator.
    ///
    /// Incremented with `Ordering::Release` on every mutation that changes tab membership,
    /// active tab selection, tab URL or title, rollback state, or handoff/control mode state.
    /// Callers can compare this value against a previously reconciled epoch to skip redundant
    /// snapshots and synchronization on read-only RPC calls.
    #[must_use]
    pub fn reconciliation_epoch(&self) -> u64 {
        self.reconciliation_epoch.load(Ordering::Acquire)
    }

    pub(super) fn bump_reconciliation_epoch(&self) {
        self.reconciliation_epoch.fetch_add(1, Ordering::Release);
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn dispatch_hook_unlocked(
        &self,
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
        // Clone the shared GovernanceCore::hook_bus handle under a short read lock, drop the
        // core lock guard immediately, then dispatch outside all locks.
        let hook_bus = self.read_core().hook_bus.clone();
        let decision = hook_bus.dispatch(&event);
        match decision {
            HookDecision::Continue => GateOutcome::Proceed(()),
            HookDecision::Block { reason } => {
                self.services.record_audit(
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
                self.services.record_audit(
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
                        agent_message: None,
                        pending_terminal: None,
                    }),
                }
            }
        }
    }

    pub(super) fn read_core(&self) -> RwLockReadGuard<'_, GovernanceCore> {
        self.core.read().unwrap_or_else(PoisonError::into_inner)
    }

    /// Injects a live [`browser_core::ByokCredentialVerifier`] so `request_byok_credential` and
    /// `use_byok_key` verify real key presence against the active vault without exposing raw
    /// secrets.
    pub fn set_byok_vault(&self, vault: Arc<dyn browser_core::ByokCredentialVerifier>) {
        self.services.set_byok_vault(vault);
    }

    /// Builder variant of [`Self::set_byok_vault`].
    #[must_use]
    pub fn with_byok_vault(self, vault: Arc<dyn browser_core::ByokCredentialVerifier>) -> Self {
        self.set_byok_vault(vault);
        self
    }

    /// Sets the active session identifier used to match `AllowForSession` pre-authorization grants.
    pub fn set_session_id(&self, session_id: Option<String>) {
        self.services.set_session_id(session_id);
    }

    /// Builder variant of [`Self::set_session_id`].
    #[must_use]
    pub fn with_session_id(self, session_id: impl Into<String>) -> Self {
        self.set_session_id(Some(session_id.into()));
        self
    }

    pub(super) fn write_core(&self) -> RwLockWriteGuard<'_, GovernanceCore> {
        self.core.write().unwrap_or_else(PoisonError::into_inner)
    }

    pub(super) fn read_registry(&self) -> RwLockReadGuard<'_, TabRegistry<F::Engine>> {
        self.registry.read().unwrap_or_else(PoisonError::into_inner)
    }

    pub(super) fn write_registry(&self) -> RwLockWriteGuard<'_, TabRegistry<F::Engine>> {
        self.registry
            .write()
            .unwrap_or_else(PoisonError::into_inner)
    }
}
