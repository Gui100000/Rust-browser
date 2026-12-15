use std::collections::{BTreeMap, VecDeque};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, PoisonError, RwLock};

use browser_core::{
    ActorIdentity, AgentConfig, AntiLoopCircuitBreaker, AuditEventKind, AuditOutcome, AuditRecord,
    AuditSink, BrowserActionLogStore, ControlMode, DeviceFormFactor, HandoffReason,
    HumanAuthorizationDecision, InMemoryAuditSink, InMemoryHookBus, InMemorySkillRegistry,
    MerkleCircuitBreaker, NavigationPolicy, PreAuthorizationStore, RightsPolicyEvaluator,
    SandboxExecutionPolicy, TabContextRegistry, TabId, TaintFirewall, TerminalBackend, TrustLevel,
    ValidatedUrl, VaultConfig, WasiSandbox,
};
use file_normalizer::{DocumentNormalizer, NormalizedBundle};
use web_engine::{
    AuthorizedAgentTranslationOverride, SemanticDiff, SemanticGraph, WebPageTranslationEngine,
};

use crate::multi_agent_bridge::{HumanInspectionPolicy, MultiAgentBridge};
use crate::protocol::{
    AgentError, ClientCapabilities, HandoffTicket, McpToolResponse, SubscriptionEvent,
    SubscriptionFilter,
};
use crate::rollback::{ActionSnapshot, RollbackNotice, RollbackReceipt};
use crate::session_handoff::SessionHandoffWorkspace;

use super::{MAX_SUBSCRIPTION_EVENTS, extract_origin};

/// Immutable or interior-mutable governance services shared without requiring a write lock.
pub(crate) struct GovernanceServices {
    pub config: AgentConfig,
    pub audit_sink: Arc<dyn AuditSink>,
    pub multi_agent_bridge: MultiAgentBridge,
    pub session_handoff_workspace: SessionHandoffWorkspace,
    pub action_log: BrowserActionLogStore,
    pub pre_auth_store: PreAuthorizationStore,
    pub tab_context_registry: TabContextRegistry,
    pub agent_translation_overrides: RwLock<BTreeMap<TabId, AuthorizedAgentTranslationOverride>>,
    pub translation_engine: RwLock<Arc<WebPageTranslationEngine>>,
    pub exact_copy_export_dir: RwLock<Option<PathBuf>>,
    pub subscription_events: Mutex<VecDeque<SubscriptionEvent>>,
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
            tab_context_registry: TabContextRegistry::new(),
            agent_translation_overrides: RwLock::new(BTreeMap::new()),
            translation_engine: RwLock::new(Arc::new(
                WebPageTranslationEngine::with_default_dictionary(),
            )),
            exact_copy_export_dir: RwLock::new(None),
            subscription_events: Mutex::new(VecDeque::new()),
        }
    }

    pub(crate) fn clear_agent_translation_override_for_tab(&self, tab_id: TabId) {
        self.agent_translation_overrides
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&tab_id);
    }

    pub(crate) fn translation_engine(&self) -> Arc<WebPageTranslationEngine> {
        Arc::clone(
            &self
                .translation_engine
                .read()
                .unwrap_or_else(PoisonError::into_inner),
        )
    }

    pub(crate) fn set_translation_engine(&self, engine: Arc<WebPageTranslationEngine>) {
        *self
            .translation_engine
            .write()
            .unwrap_or_else(PoisonError::into_inner) = engine;
    }

    pub(crate) fn enqueue_subscription_event(&self, event: SubscriptionEvent) {
        let mut queue = self
            .subscription_events
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if queue.len() >= MAX_SUBSCRIPTION_EVENTS {
            let _ = queue.pop_front();
        }
        queue.push_back(event);
    }

    pub(crate) fn clear_subscription_events(&self) {
        self.subscription_events
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clear();
    }

    pub(crate) fn clear_subscription_events_for_tab(&self, tab_id: TabId) {
        self.subscription_events
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .retain(|event| event.tab_id() != tab_id);
    }

    pub(crate) fn drain_subscription_events_with<F>(
        &self,
        filter: &SubscriptionFilter,
        mut can_emit_for_tab: F,
    ) -> Vec<SubscriptionEvent>
    where
        F: FnMut(TabId) -> bool,
    {
        let mut queue = self
            .subscription_events
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let mut matched = Vec::new();
        let mut remaining = VecDeque::with_capacity(queue.len());
        while let Some(event) = queue.pop_front() {
            if can_emit_for_tab(event.tab_id()) && filter.matches(&event) {
                matched.push(event);
            } else {
                remaining.push_back(event);
            }
        }
        *queue = remaining;
        matched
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
    pub last_graph: Option<Arc<SemanticGraph>>,
    pub last_merkle_root_hash: Option<u64>,
    pub last_stability_root_hash: Option<u64>,
    pub last_diff: Option<SemanticDiff>,
    pub circuit_breaker: MerkleCircuitBreaker,
    pub pending_rollback_notice: Option<RollbackNotice>,
}

impl TabGovernanceState {
    pub(crate) fn new_blank(max_repeats: u32) -> Self {
        let default_graph = SemanticGraph::default();
        let default_merkle = default_graph.merkle_root_hash();
        let default_stability = default_graph.stability_root_hash();
        let mut circuit_breaker = MerkleCircuitBreaker::new(max_repeats);
        let _ = circuit_breaker.record_action_hash(default_stability);
        Self {
            last_url: None,
            last_origin: None,
            last_graph: None,
            last_merkle_root_hash: Some(default_merkle),
            last_stability_root_hash: Some(default_stability),
            last_diff: None,
            circuit_breaker,
            pending_rollback_notice: None,
        }
    }

    pub(crate) fn with_initial(url: String, graph: SemanticGraph, max_repeats: u32) -> Self {
        let origin = extract_origin(&url);
        let merkle_hash = graph.merkle_root_hash();
        let stability_hash = graph.stability_root_hash();
        let mut circuit_breaker = MerkleCircuitBreaker::new(max_repeats);
        let _ = circuit_breaker.record_action_hash(stability_hash);
        Self {
            last_url: if url.is_empty() { None } else { Some(url) },
            last_origin: if origin.is_empty() {
                None
            } else {
                Some(origin)
            },
            last_graph: Some(Arc::new(graph)),
            last_merkle_root_hash: Some(merkle_hash),
            last_stability_root_hash: Some(stability_hash),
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
        self.last_graph.as_deref().cloned().unwrap_or_default()
    }

    pub(crate) fn set_graph(&mut self, graph: SemanticGraph) {
        let merkle_hash = graph.merkle_root_hash();
        let stability_hash = graph.stability_root_hash();
        self.last_graph = Some(Arc::new(graph));
        self.last_merkle_root_hash = Some(merkle_hash);
        self.last_stability_root_hash = Some(stability_hash);
    }

    pub(crate) fn compute_diff(&self, new_origin: &str, current: &SemanticGraph) -> SemanticDiff {
        let reset_baseline = self.last_origin.as_deref() != Some(new_origin)
            || self.last_origin.as_deref().is_none_or(str::is_empty);
        if reset_baseline {
            SemanticGraph::default().diff(current)
        } else {
            self.last_graph.as_deref().map_or_else(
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
            self.last_merkle_root_hash.unwrap_or_else(|| {
                self.last_graph.as_deref().map_or_else(
                    || SemanticGraph::default().merkle_root_hash(),
                    SemanticGraph::merkle_root_hash,
                )
            })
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
        let current_merkle_hash = current_graph.merkle_root_hash();
        let current_stability_hash = current_graph.stability_root_hash();
        self.commit_navigation_with_hashes(
            current_url,
            new_origin,
            current_graph,
            current_merkle_hash,
            current_stability_hash,
            diff,
        )
    }

    pub(crate) fn commit_navigation_with_hashes(
        &mut self,
        current_url: String,
        new_origin: String,
        current_graph: SemanticGraph,
        current_merkle_hash: u64,
        current_stability_hash: u64,
        diff: Option<SemanticDiff>,
    ) -> ActionSnapshot {
        let prev_url = self.last_url.take().unwrap_or_default();
        let prev_origin = self.last_origin.take().unwrap_or_default();
        let prev_graph = self.last_graph.take();
        let prev_merkle_hash = self.last_merkle_root_hash.take().unwrap_or_else(|| {
            prev_graph.as_deref().map_or_else(
                || SemanticGraph::default().merkle_root_hash(),
                SemanticGraph::merkle_root_hash,
            )
        });
        let prev_stability_hash = self.last_stability_root_hash.take().unwrap_or_else(|| {
            prev_graph.as_deref().map_or_else(
                || SemanticGraph::default().stability_root_hash(),
                SemanticGraph::stability_root_hash,
            )
        });
        let pre_snapshot = ActionSnapshot::from_arc_graph_with_hashes(
            prev_url,
            prev_origin,
            prev_merkle_hash,
            prev_stability_hash,
            prev_graph,
        );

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
        self.last_graph = Some(Arc::new(current_graph));
        self.last_merkle_root_hash = Some(current_merkle_hash);
        self.last_stability_root_hash = Some(current_stability_hash);
        self.last_diff = diff;
        pre_snapshot
    }

    pub(crate) fn apply_rollback_receipt(&mut self, receipt: &RollbackReceipt) {
        let restored_graph = receipt
            .restored_snapshot
            .semantic_graph
            .as_ref()
            .map(Arc::clone)
            .unwrap_or_else(|| Arc::new(SemanticGraph::new(&receipt.target_url, "")));
        let restored_merkle_hash = receipt.restored_snapshot.semantic_root_hash;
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
        self.last_merkle_root_hash = Some(restored_merkle_hash);
        self.last_stability_root_hash = Some(restored_stability_hash);
        self.last_diff = None;
        self.circuit_breaker.reset();
        let _ = self
            .circuit_breaker
            .record_action_hash(restored_stability_hash);
        self.pending_rollback_notice = Some(notice);
    }

    pub(crate) fn reset_circuit_breaker(&mut self) {
        let seed_hash = self.last_stability_root_hash.unwrap_or_else(|| {
            self.last_graph.as_deref().map_or_else(
                || SemanticGraph::default().stability_root_hash(),
                SemanticGraph::stability_root_hash,
            )
        });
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
    pub human_decision: Option<HumanAuthorizationDecision>,
    pub human_message: Option<String>,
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

/// Validated pre-I/O state for a governed CDP command.
pub(crate) enum PreparedCdpCommand {
    /// `Page.navigate` targeting a validated URL.
    Navigate {
        command_id: u64,
        validated_url: ValidatedUrl,
        mode: ControlMode,
    },
    /// `Page.reload` targeting the tab's validated current URL.
    Reload {
        command_id: u64,
        validated_url: ValidatedUrl,
        mode: ControlMode,
    },
    /// `Page.captureScreenshot` capturing a PNG viewport screenshot.
    CaptureScreenshot { command_id: u64, include_som: bool },
    /// `DOM.getDocument` returning the tab's semantic document representation.
    GetDocument { command_id: u64, depth: Option<i64> },
    /// `Runtime.evaluate` evaluating a JavaScript expression.
    RuntimeEvaluate { command_id: u64, expression: String },
    /// `Target.getTargets` enumerating registered browser tabs.
    GetTargets { command_id: u64 },
    /// `Browser.getVersion` returning browser and CDP protocol version metadata.
    BrowserGetVersion { command_id: u64 },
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
}

#[cfg(test)]
mod tab_governance_arc_tests {
    use super::*;
    use crate::rollback::{ActionActor, ActionRollbackJournal};

    #[test]
    fn commit_navigation_moves_arc_and_apply_rollback_restores_exact_arc_in_o1() {
        let mut state = TabGovernanceState::new_blank(3);
        let mut journal = ActionRollbackJournal::new();
        let tab = TabId(1);

        let mut g1 = SemanticGraph::new("https://example.com/1", "Page 1");
        g1.upsert_node(web_engine::SemanticNode::new(
            web_engine::NodeId(1),
            web_engine::AriaRole::Main,
            "One",
        ));
        let h1_merkle = g1.merkle_root_hash();
        let h1_stab = g1.stability_root_hash();

        let pre1 = state.commit_navigation_with_hashes(
            "https://example.com/1".to_owned(),
            "https://example.com".to_owned(),
            g1,
            h1_merkle,
            h1_stab,
            None,
        );
        let g1_ptr = state
            .last_graph
            .as_ref()
            .map(Arc::as_ptr)
            .expect("g1 arc must exist");
        journal.record_checkpoint(
            tab,
            ActionActor::AiAgent,
            "nav 1",
            "https://example.com/1",
            h1_merkle,
            pre1,
        );

        let mut g2 = SemanticGraph::new("https://example.com/2", "Page 2");
        g2.upsert_node(web_engine::SemanticNode::new(
            web_engine::NodeId(2),
            web_engine::AriaRole::Main,
            "Two",
        ));
        let h2_merkle = g2.merkle_root_hash();
        let h2_stab = g2.stability_root_hash();

        let pre2 = state.commit_navigation_with_hashes(
            "https://example.com/2".to_owned(),
            "https://example.com".to_owned(),
            g2,
            h2_merkle,
            h2_stab,
            None,
        );
        // Moving last_graph via Option::take preserves the exact Arc allocation.
        assert_eq!(pre2.semantic_graph.as_ref().map(Arc::as_ptr), Some(g1_ptr));
        assert_eq!(pre2.semantic_root_hash, h1_merkle);
        assert_eq!(pre2.stability_root_hash, h1_stab);
        journal.record_checkpoint(
            tab,
            ActionActor::AiAgent,
            "nav 2",
            "https://example.com/2",
            h2_merkle,
            pre2,
        );

        let receipt = journal
            .rollback_steps(tab, 1, "restore g1")
            .expect("rollback should succeed");
        state.apply_rollback_receipt(&receipt);

        // apply_rollback_receipt clones the Arc handle in O(1), preserving pointer identity.
        assert_eq!(state.last_graph.as_ref().map(Arc::as_ptr), Some(g1_ptr));
        assert_eq!(state.last_merkle_root_hash, Some(h1_merkle));
        assert_eq!(state.last_stability_root_hash, Some(h1_stab));
    }
}
