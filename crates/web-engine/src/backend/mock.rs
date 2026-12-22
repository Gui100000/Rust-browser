use std::collections::BTreeMap;
use std::sync::Arc;

use crate::diagnostics::CompatibilityDiagnostic;
use crate::net::CookieJar;
use crate::semantic::{AriaRole, BoundingBox, NodeId, SemanticDiff, SemanticGraph, SemanticNode};

use super::policy::ValidatedTarget;
use super::{
    DomMutation, EngineError, EngineNavigationPolicy, EngineStateSnapshot, InMemoryMutationJournal,
    MAX_ENGINE_SNAPSHOT_COOKIES, MutationJournal, SetOfMarkOverlay, WasmExecutionResult,
    WebEngineBackend, build_set_of_mark_overlay, push_diagnostic_dedup,
    unsupported_wasm_diagnostic, validate_wasm_magic,
};

/// Lightweight in-memory Pure-Rust [`WebEngineBackend`] used for deterministic boundary tests.
#[derive(Debug, Clone)]
pub struct MockWebEngine {
    url: String,
    graph: SemanticGraph,
    last_snapshot: Option<SemanticGraph>,
    mutation_journal: InMemoryMutationJournal,
    script_mutation_queue: Vec<Vec<DomMutation>>,
    diagnostics: Vec<CompatibilityDiagnostic>,
    adblock_enabled: bool,
    adblock_rules: Vec<String>,
    navigation_policy: EngineNavigationPolicy,
    cookie_jar: Option<Arc<CookieJar>>,
}

impl Default for MockWebEngine {
    fn default() -> Self {
        Self::new()
    }
}

impl MockWebEngine {
    /// Creates a new [`MockWebEngine`] positioned at `about:blank`.
    #[must_use]
    pub fn new() -> Self {
        Self {
            url: "about:blank".to_owned(),
            graph: SemanticGraph::new("about:blank", "Blank"),
            last_snapshot: None,
            mutation_journal: InMemoryMutationJournal::new(),
            script_mutation_queue: Vec::new(),
            diagnostics: Vec::new(),
            adblock_enabled: true,
            adblock_rules: Vec::new(),
            navigation_policy: EngineNavigationPolicy::default(),
            cookie_jar: None,
        }
    }

    /// Queues a batch of [`DomMutation`] entries to be played back on the next
    /// [`WebEngineBackend::evaluate_script`] invocation.
    pub fn queue_script_mutations(&mut self, mutations: Vec<DomMutation>) {
        self.script_mutation_queue.push(mutations);
    }

    /// Flushes all pending [`DomMutation`] entries from the internal journal into the mock graph.
    pub fn flush_mutations(&mut self) -> usize {
        let pending = self.mutation_journal.drain();
        if pending.is_empty() {
            return 0;
        }
        self.graph.apply_mutations(&pending)
    }

    /// Returns the number of unflushed [`DomMutation`] entries currently queued in the journal.
    #[must_use]
    pub fn pending_mutations_len(&self) -> usize {
        self.mutation_journal.pending_len()
    }

    /// Configures whether adblock request filtering is enabled.
    #[must_use]
    pub fn with_adblock(mut self, enabled: bool) -> Self {
        self.adblock_enabled = enabled;
        self
    }

    /// Configures substring URL block rules evaluated when adblock is enabled.
    #[must_use]
    pub fn with_adblock_rules(mut self, rules: Vec<String>) -> Self {
        self.adblock_rules = rules;
        self
    }

    /// Configures the engine-level [`EngineNavigationPolicy`].
    #[must_use]
    pub fn with_navigation_policy(mut self, policy: EngineNavigationPolicy) -> Self {
        self.navigation_policy = policy;
        self
    }

    /// Attaches an optional [`CookieJar`] for deterministic cookie snapshot and rollback testing.
    #[must_use]
    pub fn with_cookie_jar(mut self, cookie_jar: Arc<CookieJar>) -> Self {
        self.cookie_jar = Some(cookie_jar);
        self
    }

    /// Returns a reference to the attached [`CookieJar`], if configured.
    #[must_use]
    pub fn cookie_jar(&self) -> Option<&Arc<CookieJar>> {
        self.cookie_jar.as_ref()
    }

    /// Replaces the current mock semantic graph (useful for deterministic testing).
    pub fn set_graph(&mut self, graph: SemanticGraph) {
        self.url = graph.url.clone();
        self.graph = graph;
    }

    /// Appends a structured compatibility diagnostic.
    pub fn push_diagnostic(&mut self, diagnostic: CompatibilityDiagnostic) {
        self.diagnostics.push(diagnostic);
    }
}

impl WebEngineBackend for MockWebEngine {
    fn navigate(&mut self, url: &str) -> Result<(), EngineError> {
        let validated_url = match self.navigation_policy.validate_url(url)? {
            ValidatedTarget::AboutBlank => "about:blank".to_owned(),
            ValidatedTarget::Network(u) | ValidatedTarget::LocalFile { url: u, .. } => u,
        };
        if self.adblock_enabled
            && let Some(rule) = self
                .adblock_rules
                .iter()
                .find(|rule| !rule.is_empty() && validated_url.contains(rule.as_str()))
        {
            return Err(EngineError::RequestBlocked {
                url: validated_url,
                rule: rule.clone(),
            });
        }
        self.url = validated_url.clone();
        let mut graph = SemanticGraph::new(validated_url.clone(), format!("Page: {validated_url}"));
        graph.upsert_node(SemanticNode {
            id: NodeId(1),
            role: AriaRole::Document,
            text: format!("Loaded {validated_url}"),
            attributes: BTreeMap::new(),
            children: vec![NodeId(2)],
            bounds: Some(BoundingBox {
                x: 0.0,
                y: 0.0,
                width: 1280.0,
                height: 720.0,
            }),
        });
        graph.upsert_node(SemanticNode {
            id: NodeId(2),
            role: AriaRole::Button,
            text: "Continue".to_owned(),
            attributes: BTreeMap::new(),
            children: Vec::new(),
            bounds: Some(BoundingBox {
                x: 24.0,
                y: 64.0,
                width: 120.0,
                height: 40.0,
            }),
        });
        graph.root_id = Some(NodeId(1));
        graph.rebuild_hash_cache();
        self.graph = graph;
        let _ = self.mutation_journal.drain();
        Ok(())
    }

    fn current_url(&self) -> &str {
        &self.url
    }

    fn extract_semantic_graph(&self) -> SemanticGraph {
        self.graph.clone()
    }

    fn evaluate_script(&mut self, script: &str) -> Result<String, EngineError> {
        if script.trim().is_empty() {
            return Err(EngineError::ScriptError(
                "script cannot be empty".to_owned(),
            ));
        }
        if !self.script_mutation_queue.is_empty() {
            let batch = self.script_mutation_queue.remove(0);
            for mutation in batch {
                self.mutation_journal.record(mutation);
            }
        }
        let _ = self.flush_mutations();
        Ok(format!("mock_eval({script})"))
    }

    fn capture_set_of_mark(&self, viewport_width: u32, viewport_height: u32) -> SetOfMarkOverlay {
        build_set_of_mark_overlay(&self.graph, viewport_width, viewport_height)
    }

    fn diagnostics(&self) -> Vec<CompatibilityDiagnostic> {
        self.diagnostics.clone()
    }

    fn sync_mutations(&mut self) -> SemanticDiff {
        let _ = self.flush_mutations();
        let prev = self
            .last_snapshot
            .replace(self.graph.clone())
            .unwrap_or_else(|| SemanticGraph::new(&self.url, &self.graph.title));
        prev.diff(&self.graph)
    }

    fn record_mutation(&mut self, mutation: DomMutation) {
        self.mutation_journal.record(mutation);
    }

    fn set_adblock_enabled(&mut self, enabled: bool) {
        self.adblock_enabled = enabled;
    }

    fn adblock_enabled(&self) -> bool {
        self.adblock_enabled
    }

    fn execute_wasm(&mut self, module_bytes: &[u8]) -> Result<WasmExecutionResult, EngineError> {
        validate_wasm_magic(module_bytes)?;
        let diag = unsupported_wasm_diagnostic();
        push_diagnostic_dedup(&mut self.diagnostics, diag.clone());
        Ok(WasmExecutionResult {
            executed: false,
            module_size_bytes: module_bytes.len(),
            output: None,
            diagnostic: Some(diag),
        })
    }

    fn capture_engine_state(&self) -> Option<EngineStateSnapshot> {
        let cookies = self
            .cookie_jar
            .as_deref()
            .map(|jar| jar.snapshot_bounded(MAX_ENGINE_SNAPSHOT_COOKIES));
        Some(EngineStateSnapshot::bounded(
            self.url.clone(),
            self.graph.clone(),
            None,
            (0.0, 0.0, 1.0),
            cookies,
        ))
    }

    fn restore_engine_state(
        &mut self,
        snapshot: &EngineStateSnapshot,
    ) -> Result<bool, EngineError> {
        self.url = if snapshot.url.is_empty() {
            "about:blank".to_owned()
        } else {
            snapshot.url.clone()
        };
        self.graph = snapshot.semantic_graph.clone();
        self.last_snapshot = None;
        let _ = self.mutation_journal.drain();
        if let (Some(jar), Some(cookies)) = (self.cookie_jar.as_deref(), snapshot.cookies.as_ref())
        {
            jar.restore_snapshot(cookies);
        }
        Ok(true)
    }
}
