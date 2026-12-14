use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::adblock::{BlockDecision, ContentBlocker, NoopContentBlocker};
use crate::diagnostics::{CompatibilityAnalyzer, CompatibilityDiagnostic};
use crate::dom::DomDocument;
use crate::js::{JsPageContext, JsRuntime};
use crate::layout::compute_layout;
use crate::semantic::{
    AriaRole, BoundingBox, NodeId, SemanticDiff, SemanticGraph, SemanticNode,
    extract_semantic_graph_from_dom,
};

/// Errors produced by a [`WebEngineBackend`] implementation.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum EngineError {
    #[error("navigation failed for {url}: {reason}")]
    NavigationFailed { url: String, reason: String },

    #[error("script evaluation failed: {0}")]
    ScriptError(String),
}

/// Single Set-of-Mark visual grounding label linking a numeric mark ID to a semantic node.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SetOfMarkItem {
    pub mark_id: u32,
    pub node_id: NodeId,
    pub bounds: BoundingBox,
    #[serde(default)]
    pub role: AriaRole,
    #[serde(default)]
    pub label: String,
}

/// Visual grounding overlay containing indexed bounding boxes for interactive elements.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
pub struct SetOfMarkOverlay {
    pub viewport_width: u32,
    pub viewport_height: u32,
    pub items: Vec<SetOfMarkItem>,
}

/// Modular trait encapsulating concrete Pure-Rust web engines (`html5ever` + `taffy` + `boa_engine`).
pub trait WebEngineBackend: Send + Sync {
    /// Navigates the active engine instance to `url`.
    fn navigate(&mut self, url: &str) -> Result<(), EngineError>;

    /// Returns the currently loaded URL.
    fn current_url(&self) -> &str;

    /// Extracts the current DOM/ARIA [`SemanticGraph`].
    fn extract_semantic_graph(&self) -> SemanticGraph;

    /// Evaluates a script snippet and returns a stringified result.
    fn evaluate_script(&mut self, script: &str) -> Result<String, EngineError>;

    /// Generates a Set-of-Mark overlay for interactive elements within the current viewport.
    fn capture_set_of_mark(&self, viewport_width: u32, viewport_height: u32) -> SetOfMarkOverlay;

    /// Returns any structured compatibility diagnostics collected during page load.
    fn diagnostics(&self) -> Vec<CompatibilityDiagnostic>;
}

/// Concrete 100% Pure-Rust [`WebEngineBackend`] combining `html5ever` DOM/CSS parsing,
/// `taffy` layout bounding boxes, `boa_engine` JavaScript execution, optional `adblock`
/// filtering, recursive Merkle `SemanticDiff` tracking, and explicit compatibility diagnostics.
pub struct PureRustWebEngine {
    url: String,
    viewport_width: u32,
    viewport_height: u32,
    dom: DomDocument,
    graph: SemanticGraph,
    last_snapshot: Option<SemanticGraph>,
    diagnostics: Vec<CompatibilityDiagnostic>,
    js_runtime: Box<dyn JsRuntime>,
    content_blocker: Box<dyn ContentBlocker>,
}

impl Default for PureRustWebEngine {
    fn default() -> Self {
        Self::new()
    }
}

impl PureRustWebEngine {
    /// Creates a new [`PureRustWebEngine`] positioned at `about:blank` with a 1280x720 viewport.
    #[must_use]
    pub fn new() -> Self {
        #[cfg(feature = "js")]
        let js_runtime: Box<dyn JsRuntime> = Box::new(crate::js::BoaJsRuntime::new());
        #[cfg(not(feature = "js"))]
        let js_runtime: Box<dyn JsRuntime> = Box::new(crate::js::DisabledJsRuntime);

        let dom = DomDocument::parse_html("<html><head><title>Blank</title></head><body></body></html>");
        let bounds = compute_layout(&dom, 1280, 720);
        let graph = extract_semantic_graph_from_dom("about:blank", &dom, &bounds);

        Self {
            url: "about:blank".to_owned(),
            viewport_width: 1280,
            viewport_height: 720,
            dom,
            graph,
            last_snapshot: None,
            diagnostics: Vec::new(),
            js_runtime,
            content_blocker: Box::new(NoopContentBlocker),
        }
    }

    /// Configures a custom [`ContentBlocker`] (e.g., `AdblockContentBlocker` when `adblock` feature is enabled).
    #[must_use]
    pub fn with_content_blocker(mut self, blocker: Box<dyn ContentBlocker>) -> Self {
        self.content_blocker = blocker;
        self
    }

    /// Configures a custom [`JsRuntime`].
    #[must_use]
    pub fn with_js_runtime(mut self, runtime: Box<dyn JsRuntime>) -> Self {
        self.js_runtime = runtime;
        self
    }

    /// Updates the logical viewport dimensions and recomputes layout bounding boxes.
    pub fn set_viewport(&mut self, width: u32, height: u32) {
        self.viewport_width = width;
        self.viewport_height = height;
        let bounds = compute_layout(&self.dom, width, height);
        self.graph = extract_semantic_graph_from_dom(&self.url, &self.dom, &bounds);
    }

    /// Checks whether a subresource request should be blocked by the configured [`ContentBlocker`].
    #[must_use]
    pub fn check_request(&self, request_url: &str, request_type: &str) -> BlockDecision {
        self.content_blocker
            .check_request(request_url, &self.url, request_type)
    }

    /// Loads raw HTML directly for `url`, updating DOM, computed styles, layout bounds,
    /// semantic graph, and compatibility diagnostics.
    pub fn load_html(&mut self, url: &str, html: &str) {
        self.url = url.to_owned();
        let dom = DomDocument::parse_html(html);
        let diagnostics = CompatibilityAnalyzer::analyze_document(&dom);
        let bounds = compute_layout(&dom, self.viewport_width, self.viewport_height);
        let graph = extract_semantic_graph_from_dom(url, &dom, &bounds);

        self.dom = dom;
        self.graph = graph;
        self.diagnostics = diagnostics;
    }

    /// Returns a reference to the parsed [`DomDocument`].
    #[must_use]
    pub fn dom(&self) -> &DomDocument {
        &self.dom
    }

    /// Computes an incremental [`SemanticDiff`] relative to the previous snapshot and advances
    /// the stored snapshot watermark. Returns `None` on the very first call (when no baseline
    /// snapshot existed yet; callers should fetch the full [`SemanticGraph`] first).
    pub fn take_semantic_diff(&mut self) -> Option<SemanticDiff> {
        let prev = self.last_snapshot.replace(self.graph.clone())?;
        Some(prev.diff(&self.graph))
    }
}

impl WebEngineBackend for PureRustWebEngine {
    fn navigate(&mut self, url: &str) -> Result<(), EngineError> {
        let trimmed = url.trim();
        if trimmed.is_empty() {
            return Err(EngineError::NavigationFailed {
                url: url.to_owned(),
                reason: "URL cannot be empty".to_owned(),
            });
        }

        let decision = self
            .content_blocker
            .check_request(trimmed, &self.url, "document");
        if decision.blocked {
            return Err(EngineError::NavigationFailed {
                url: trimmed.to_owned(),
                reason: format!(
                    "blocked by content blocker ({})",
                    decision.matched_filter.unwrap_or_else(|| "rule".to_owned())
                ),
            });
        }

        if trimmed == "about:blank" {
            self.load_html(
                "about:blank",
                "<html><head><title>Blank</title></head><body></body></html>",
            );
            return Ok(());
        }

        if let Some(html_payload) = trimmed.strip_prefix("data:text/html,") {
            self.load_html(trimmed, html_payload);
            return Ok(());
        }

        if let Some(file_path) = trimmed.strip_prefix("file://") {
            let content = std::fs::read_to_string(file_path).map_err(|e| {
                EngineError::NavigationFailed {
                    url: trimmed.to_owned(),
                    reason: format!("failed to read local file: {e}"),
                }
            })?;
            self.load_html(trimmed, &content);
            return Ok(());
        }

        // For remote URLs when no network fetcher is injected yet, initialize a minimal
        // document shell at `url` so callers can subsequently feed fetched HTML via `load_html`.
        let fallback_html = format!(
            "<html><head><title>Page: {trimmed}</title></head><body><main><h1>{trimmed}</h1></main></body></html>"
        );
        self.load_html(trimmed, &fallback_html);
        Ok(())
    }

    fn current_url(&self) -> &str {
        &self.url
    }

    fn extract_semantic_graph(&self) -> SemanticGraph {
        self.graph.clone()
    }

    fn evaluate_script(&mut self, script: &str) -> Result<String, EngineError> {
        let ctx = JsPageContext {
            url: self.url.clone(),
            title: self.graph.title.clone(),
        };
        let extra_diags = CompatibilityAnalyzer::analyze_script(script);
        for diag in extra_diags {
            if !self
                .diagnostics
                .iter()
                .any(|d| d.category == diag.category && d.feature == diag.feature)
            {
                self.diagnostics.push(diag);
            }
        }
        self.js_runtime.eval(script, &ctx)
    }

    fn capture_set_of_mark(&self, viewport_width: u32, viewport_height: u32) -> SetOfMarkOverlay {
        let bounds = compute_layout(&self.dom, viewport_width, viewport_height);
        let graph = extract_semantic_graph_from_dom(&self.url, &self.dom, &bounds);
        build_set_of_mark_overlay(&graph, viewport_width, viewport_height)
    }

    fn diagnostics(&self) -> Vec<CompatibilityDiagnostic> {
        self.diagnostics.clone()
    }
}

fn build_set_of_mark_overlay(
    graph: &SemanticGraph,
    viewport_width: u32,
    viewport_height: u32,
) -> SetOfMarkOverlay {
    let mut items = Vec::new();
    let mut mark_id = 1;
    let vw = viewport_width as f32;
    let vh = viewport_height as f32;

    for node in graph.nodes.values() {
        if node.role.is_interactive() {
            if let Some(bounds) = node.bounds {
                if bounds.width > 0.0
                    && bounds.height > 0.0
                    && bounds.x < vw
                    && bounds.y < vh
                {
                    items.push(SetOfMarkItem {
                        mark_id,
                        node_id: node.id,
                        bounds,
                        role: node.role.clone(),
                        label: node.text.clone(),
                    });
                    mark_id += 1;
                }
            }
        }
    }

    SetOfMarkOverlay {
        viewport_width,
        viewport_height,
        items,
    }
}

/// Lightweight in-memory Pure-Rust [`WebEngineBackend`] used for deterministic boundary tests.
#[derive(Debug, Clone)]
pub struct MockWebEngine {
    url: String,
    graph: SemanticGraph,
    diagnostics: Vec<CompatibilityDiagnostic>,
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
            diagnostics: Vec::new(),
        }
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
        if url.trim().is_empty() {
            return Err(EngineError::NavigationFailed {
                url: url.to_owned(),
                reason: "URL cannot be empty".to_owned(),
            });
        }
        self.url = url.to_owned();
        let mut graph = SemanticGraph::new(url, format!("Page: {url}"));
        graph.upsert_node(SemanticNode {
            id: NodeId(1),
            role: AriaRole::Document,
            text: format!("Loaded {url}"),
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
        self.graph = graph;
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
        Ok(format!("mock_eval({script})"))
    }

    fn capture_set_of_mark(&self, viewport_width: u32, viewport_height: u32) -> SetOfMarkOverlay {
        build_set_of_mark_overlay(&self.graph, viewport_width, viewport_height)
    }

    fn diagnostics(&self) -> Vec<CompatibilityDiagnostic> {
        self.diagnostics.clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::diagnostics::WebFeatureCategory;

    #[test]
    fn mock_engine_navigates_and_builds_set_of_mark() {
        let mut engine = MockWebEngine::new();
        engine
            .navigate("https://rust-lang.org")
            .expect("navigation should succeed");

        assert_eq!(engine.current_url(), "https://rust-lang.org");
        let graph = engine.extract_semantic_graph();
        assert_eq!(graph.nodes.len(), 2);

        let som = engine.capture_set_of_mark(1280, 720);
        assert_eq!(som.items.len(), 1);
        assert_eq!(som.items[0].mark_id, 1);
        assert_eq!(som.items[0].node_id, NodeId(2));
        assert_eq!(som.items[0].role, AriaRole::Button);
        assert_eq!(som.items[0].label, "Continue");
    }

    #[test]
    fn pure_rust_engine_parses_html_emits_som_diffs_and_diagnostics() {
        let mut engine = PureRustWebEngine::new();
        let html_v1 = r#"<!doctype html>
        <html>
          <head>
            <title>Checkout</title>
            <style>.legacy { display: -webkit-box; }</style>
          </head>
          <body>
            <main>
              <h1>Order Summary</h1>
              <a href="/cart">Back to Cart</a>
              <button style="width: 160px; height: 44px;">Pay Now</button>
            </main>
          </body>
        </html>"#;

        engine.load_html("https://shop.example.org/checkout", html_v1);
        assert!(engine.take_semantic_diff().is_none());

        let som = engine.capture_set_of_mark(1280, 720);
        assert_eq!(som.items.len(), 2);
        assert!(som.items.iter().any(|i| i.role == AriaRole::Button && i.label == "Pay Now"));
        assert!(som.items.iter().any(|i| i.role == AriaRole::Link && i.label == "Back to Cart"));

        let diags = engine.diagnostics();
        assert!(diags
            .iter()
            .any(|d| d.category == WebFeatureCategory::NonStandardCss));

        let html_v2 = html_v1.replace("Pay Now", "Processing...");
        engine.load_html("https://shop.example.org/checkout", &html_v2);
        let diff = engine
            .take_semantic_diff()
            .expect("second snapshot should emit incremental diff");
        assert!(!diff.is_empty());
        assert!(diff.modified.iter().any(|n| n.text == "Processing..."));
    }

    #[cfg(feature = "js")]
    #[test]
    fn pure_rust_engine_evaluates_js_with_boa() {
        let mut engine = PureRustWebEngine::new();
        engine.load_html(
            "https://example.org",
            "<html><head><title>JS Page</title></head><body></body></html>",
        );
        let res = engine
            .evaluate_script("document.title + ':' + (6 * 7)")
            .expect("boa eval should succeed");
        assert_eq!(res, "JS Page:42");
    }

    #[cfg(feature = "js")]
    #[test]
    fn pure_rust_engine_enforces_default_js_limits_on_adversarial_scripts() {
        let mut engine = PureRustWebEngine::new();
        engine.load_html(
            "https://example.org/\"quoted\"'single'\\\u{2028}\u{2029}",
            "<html><head><title>Adversarial</title></head><body></body></html>",
        );

        assert!(matches!(
            engine.evaluate_script("while (true) {}"),
            Err(EngineError::ScriptError(_))
        ));
        assert!(matches!(
            engine.evaluate_script("(function f() { return f(); })()"),
            Err(EngineError::ScriptError(_))
        ));
        assert!(matches!(
            engine.evaluate_script("({ toString() { while (true) {} } })"),
            Err(EngineError::ScriptError(_))
        ));
        assert!(matches!(
            engine.evaluate_script("({ [Symbol.toPrimitive]() { while (true) {} } })"),
            Err(EngineError::ScriptError(_))
        ));

        let oversized = "1+".repeat(crate::js::JsExecutionLimits::DEFAULT_MAX_SCRIPT_BYTES);
        assert!(matches!(
            engine.evaluate_script(&oversized),
            Err(EngineError::ScriptError(_))
        ));
    }

    #[cfg(not(feature = "js"))]
    #[test]
    fn pure_rust_engine_uses_disabled_js_runtime_without_js_feature() {
        let mut engine = PureRustWebEngine::new();
        let err = engine.evaluate_script("1 + 1").unwrap_err();
        assert!(matches!(err, EngineError::ScriptError(_)));
    }

    #[test]
    fn pure_rust_engine_supports_custom_disabled_js_runtime() {
        let mut engine =
            PureRustWebEngine::new().with_js_runtime(Box::new(crate::js::DisabledJsRuntime));
        let err = engine.evaluate_script("1 + 1").unwrap_err();
        assert!(matches!(err, EngineError::ScriptError(_)));
    }
}
