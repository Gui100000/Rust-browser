use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::diagnostics::CompatibilityDiagnostic;
use crate::semantic::{AriaRole, BoundingBox, NodeId, SemanticGraph, SemanticNode};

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
}

/// Visual grounding overlay containing indexed bounding boxes for interactive elements.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
pub struct SetOfMarkOverlay {
    pub viewport_width: u32,
    pub viewport_height: u32,
    pub items: Vec<SetOfMarkItem>,
}

/// Modular trait encapsulating concrete Pure-Rust web engines (`blitz` + `boa_engine` in Phase 2+).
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

/// Lightweight in-memory Pure-Rust [`WebEngineBackend`] used for Phase 1 boundary verification.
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
        let mut items = Vec::new();
        let mut mark_id = 1;
        for node in self.graph.nodes.values() {
            if matches!(
                node.role,
                AriaRole::Button | AriaRole::Link | AriaRole::TextBox
            ) {
                if let Some(bounds) = node.bounds {
                    items.push(SetOfMarkItem {
                        mark_id,
                        node_id: node.id,
                        bounds,
                    });
                    mark_id += 1;
                }
            }
        }
        SetOfMarkOverlay {
            viewport_width,
            viewport_height,
            items,
        }
    }

    fn diagnostics(&self) -> Vec<CompatibilityDiagnostic> {
        self.diagnostics.clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
    }
}
