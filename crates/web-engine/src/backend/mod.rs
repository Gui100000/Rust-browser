//! Pure-Rust web engine backend traits ([`WebEngineBackend`], [`AsyncWebEngineBackend`],
//! [`WebEngineFactory`]), concrete implementations ([`PureRustWebEngine`],
//! [`AsyncPureRustWebEngine`], [`SyncToAsyncEngine`]), deterministic test doubles
//! ([`MockWebEngine`], [`AsyncMockWebEngine`]), SSRF-hardened [`EngineNavigationPolicy`], and
//! viewport-clipped [`SetOfMarkOverlay`] visual grounding.

mod async_adapter;
mod async_factory;
mod async_mock;
mod capture_helpers;
mod mock;
mod offload_pool;
mod page_load;
pub(crate) mod policy;
mod pure_rust;
mod pure_rust_capture;
mod pure_rust_viewport;
mod robots_cache;
mod snapshot;
mod subresources;

#[cfg(test)]
mod tests;

use std::collections::{BTreeMap, HashSet};

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::capture::{CaptureError, PixelCropRect};
use crate::diagnostics::{CompatibilityDiagnostic, CompatibilitySeverity, WebFeatureCategory};
use crate::dom::MAX_DOM_DEPTH;
use crate::layout::LayoutViewport;
use crate::recorder::{CaptureOutcome, RecordingError, ViewportRecorder};
use crate::render::{CpuSoftwareRenderer, RenderedFrame};
use crate::semantic::{AriaRole, BoundingBox, NodeId, SemanticDiff, SemanticGraph, SemanticNode};

pub use self::async_adapter::{
    AsyncWebEngineBackend, BoxFuture, SyncToAsyncEngine, WebEngineFactory,
};
pub use self::async_factory::{AsyncPureRustWebEngine, AsyncPureRustWebEngineFactory};
pub use self::async_mock::{AsyncMockWebEngine, AsyncMockWebEngineFactory};
pub use self::mock::MockWebEngine;
pub use self::offload_pool::{BlockingOffloadPool, BlockingSpawner, default_blocking_pool};
pub use self::page_load::PreparedDocument;
pub use self::policy::EngineNavigationPolicy;
pub use self::pure_rust::PureRustWebEngine;
pub use self::snapshot::{
    EngineStateSnapshot, MAX_ENGINE_SNAPSHOT_BYTES, MAX_ENGINE_SNAPSHOT_COOKIES,
    MAX_ENGINE_SNAPSHOT_HTML_BYTES,
};
pub use self::subresources::{
    DEFAULT_MAX_SUBRESOURCE_BYTES, DEFAULT_MAX_SUBRESOURCES, DEFAULT_MAX_TOTAL_SUBRESOURCE_BYTES,
    FetchedImageAsset, FetchedSubresourceBundle, SubresourceBudget, SubresourceKind,
};

/// Errors produced by a [`WebEngineBackend`] implementation.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum EngineError {
    /// Navigation to a target URL was rejected by policy, blocked, or failed to load.
    #[error("navigation failed for {url}: {reason}")]
    NavigationFailed {
        /// Target URL (or `"<redacted>"` when blocked by SSRF/navigation policy).
        url: String,
        /// Human-readable reason explaining why navigation failed.
        reason: String,
    },

    /// A network or document request was blocked by an active content-blocking rule.
    #[error("request blocked for {url} by rule {rule}")]
    RequestBlocked {
        /// Request URL that matched the blocking rule.
        url: String,
        /// Filter rule or identifier that blocked the request.
        rule: String,
    },

    /// JavaScript evaluation failed due to a syntax error, runtime exception, limit breach, or disabled runtime.
    #[error("script evaluation failed: {0}")]
    ScriptError(String),

    /// WebAssembly module validation or execution failed.
    #[error("WebAssembly execution failed: {0}")]
    WasmError(String),

    /// Web page translation failed due to an invalid language tag, policy limit breach, or translator error.
    #[error("translation failed: {0}")]
    TranslationError(String),
}

impl EngineError {
    /// Returns `true` when this error represents a security policy, SSRF, HTTPS-downgrade,
    /// scheme, or content-blocker denial rather than a transport or rendering failure.
    #[must_use]
    pub fn is_policy_block(&self) -> bool {
        match self {
            Self::RequestBlocked { .. } => true,
            Self::NavigationFailed { url, reason } => {
                let lower = reason.to_ascii_lowercase();
                if url == "<redacted>" && !lower.starts_with("failed to read local file") {
                    return true;
                }
                lower.contains("navigation policy")
                    || lower.contains("content blocker")
                    || lower.contains("blocked by policy")
                    || lower.contains("disabled by policy")
                    || lower.contains("forbidden")
                    || lower.contains("disallowed scheme")
                    || lower.contains("ssrf")
                    || lower.contains("downgrade redirect")
                    || lower.contains("must remain an allowed http:// or https://")
            }
            Self::ScriptError(_) | Self::WasmError(_) | Self::TranslationError(_) => false,
        }
    }
}

#[cfg(test)]
mod error_classification_tests {
    use super::EngineError;

    #[test]
    fn classifies_policy_blocks_distinct_from_transport_failures() {
        assert!(
            EngineError::RequestBlocked {
                url: "https://ads.example".to_owned(),
                rule: "||ads.example^".to_owned(),
            }
            .is_policy_block()
        );
        assert!(
            EngineError::NavigationFailed {
                url: "<redacted>".to_owned(),
                reason: "URL targets a forbidden private, loopback, or link-local IP address"
                    .to_owned(),
            }
            .is_policy_block()
        );
        assert!(
            EngineError::NavigationFailed {
                url: "http://downgraded.example".to_owned(),
                reason: "HTTPS-to-HTTP downgrade redirect is blocked by navigation policy"
                    .to_owned(),
            }
            .is_policy_block()
        );
        assert!(
            EngineError::NavigationFailed {
                url: "https://tracker.example".to_owned(),
                reason: "blocked by content blocker (||tracker.example^)".to_owned(),
            }
            .is_policy_block()
        );

        assert!(
            !EngineError::NavigationFailed {
                url: "https://unreachable.example".to_owned(),
                reason: "connection timed out".to_owned(),
            }
            .is_policy_block()
        );
        assert!(
            !EngineError::NavigationFailed {
                url: "<redacted>".to_owned(),
                reason: "failed to read local file: permission denied".to_owned(),
            }
            .is_policy_block()
        );
        assert!(!EngineError::ScriptError("syntax error".to_owned()).is_policy_block());
        assert!(!EngineError::WasmError("invalid magic".to_owned()).is_policy_block());
        assert!(!EngineError::TranslationError("timeout".to_owned()).is_policy_block());
    }
}

/// Canonical error type alias for the `web-engine` crate.
pub type WebEngineError = EngineError;

/// Result of attempting to validate or execute a WebAssembly module via [`WebEngineBackend::execute_wasm`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WasmExecutionResult {
    /// `true` when a Wasm runtime backend executed the module; `false` when only validated.
    pub executed: bool,
    /// Size of the validated WebAssembly binary in bytes.
    pub module_size_bytes: usize,
    /// Optional stringified output from module execution.
    pub output: Option<String>,
    /// Optional structured compatibility diagnostic emitted when no Wasm runtime is attached.
    pub diagnostic: Option<CompatibilityDiagnostic>,
}

fn validate_wasm_magic(module_bytes: &[u8]) -> Result<(), EngineError> {
    if module_bytes.len() < 4 || &module_bytes[..4] != b"\0asm" {
        return Err(EngineError::WasmError(
            "invalid WebAssembly module: missing \\0asm magic header".to_owned(),
        ));
    }
    Ok(())
}

fn unsupported_wasm_diagnostic() -> CompatibilityDiagnostic {
    CompatibilityDiagnostic {
        category: WebFeatureCategory::WebAssembly,
        severity: CompatibilitySeverity::Unsupported,
        feature: "WebAssembly.instantiate".to_owned(),
        message: "WebAssembly module validated (\\0asm), but no Pure-Rust Wasm runtime backend is attached yet."
            .to_owned(),
    }
}

fn push_diagnostic_dedup(
    diagnostics: &mut Vec<CompatibilityDiagnostic>,
    diag: CompatibilityDiagnostic,
) {
    if !diagnostics.iter().any(|d| {
        d.category == diag.category && d.severity == diag.severity && d.feature == diag.feature
    }) {
        diagnostics.push(diag);
    }
}

/// Single Set-of-Mark visual grounding label linking a numeric mark ID to a semantic node.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SetOfMarkItem {
    /// 1-based sequential overlay badge index rendered for visual grounding.
    pub mark_id: u32,
    /// Stable [`NodeId`] of the corresponding node in the active [`SemanticGraph`].
    pub node_id: NodeId,
    /// Viewport-clipped logical bounding box of the interactive element.
    pub bounds: BoundingBox,
    /// Canonical [`AriaRole`] of the interactive element.
    #[serde(default)]
    pub role: AriaRole,
    /// Accessible label or text content associated with the element.
    #[serde(default)]
    pub label: String,
}

/// Visual grounding overlay containing indexed, viewport-clipped bounding boxes for interactive elements.
///
/// # Examples
///
/// ```rust
/// use web_engine::{AriaRole, PureRustWebEngine, WebEngineBackend};
///
/// let mut engine = PureRustWebEngine::new();
/// engine.load_html(
///     "https://example.org",
///     r#"<html><body>
///         <button style="width: 140px; height: 40px;">Continue</button>
///         <a href="/docs">Docs</a>
///     </body></html>"#,
/// );
///
/// let overlay = engine.capture_set_of_mark(1280, 720);
/// assert_eq!(overlay.viewport_width, 1280);
/// assert_eq!(overlay.viewport_height, 720);
/// assert_eq!(overlay.items.len(), 2);
/// assert!(overlay.items.iter().any(|item| item.role == AriaRole::Button && item.label == "Continue"));
/// ```
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
pub struct SetOfMarkOverlay {
    /// Logical viewport width in CSS pixels used when clipping mark boxes.
    pub viewport_width: u32,
    /// Logical viewport height in CSS pixels used when clipping mark boxes.
    pub viewport_height: u32,
    /// Ordered list of visible interactive [`SetOfMarkItem`] entries within the viewport.
    pub items: Vec<SetOfMarkItem>,
}

/// Typed DOM/semantic mutation recorded during script execution or host updates.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum DomMutation {
    /// Inserts a new [`SemanticNode`] under `parent_id` at an optional 0-based child `index`.
    InsertNode {
        /// Parent [`NodeId`], or `None` to insert as a top-level/root node.
        parent_id: Option<NodeId>,
        /// Optional insertion position in `parent.children` (appends if `None` or out of bounds).
        index: Option<usize>,
        /// New [`SemanticNode`] to insert.
        node: SemanticNode,
    },
    /// Removes `node_id` (and its unreferenced descendants) and detaches it from its parent.
    RemoveNode {
        /// Identifier of the node to remove.
        node_id: NodeId,
    },
    /// Sets or removes (`value: None`) an attribute on `node_id`.
    SetAttribute {
        /// Identifier of the target node.
        node_id: NodeId,
        /// Attribute name (e.g. `"aria-expanded"`, `"disabled"`, `"style"`).
        name: String,
        /// Attribute value, or `None` to remove the attribute.
        value: Option<String>,
    },
    /// Replaces the accessible text content of `node_id`.
    SetText {
        /// Identifier of the target node.
        node_id: NodeId,
        /// Updated accessible text content.
        text: String,
    },
    /// Moves an existing node `node_id` under `new_parent_id` at an optional 0-based `index`.
    MoveNode {
        /// Identifier of the node to move.
        node_id: NodeId,
        /// Destination parent [`NodeId`].
        new_parent_id: NodeId,
        /// Optional insertion position in `new_parent.children` (appends if `None` or out of bounds).
        index: Option<usize>,
    },
}

/// Synchronous mutation journal recording [`DomMutation`] entries for incremental [`SemanticGraph`] sync.
pub trait MutationJournal: Send + Sync {
    /// Appends a [`DomMutation`] to the pending journal queue.
    fn record(&mut self, mutation: DomMutation);

    /// Drains and returns all pending [`DomMutation`] entries in FIFO order.
    fn drain(&mut self) -> Vec<DomMutation>;

    /// Returns the number of pending unflushed mutations.
    fn pending_len(&self) -> usize;

    /// Returns `true` when no pending mutations are queued.
    fn is_empty(&self) -> bool {
        self.pending_len() == 0
    }
}

/// Default in-memory FIFO [`MutationJournal`] implementation.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct InMemoryMutationJournal {
    entries: Vec<DomMutation>,
}

impl InMemoryMutationJournal {
    /// Creates an empty [`InMemoryMutationJournal`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }
}

impl MutationJournal for InMemoryMutationJournal {
    fn record(&mut self, mutation: DomMutation) {
        self.entries.push(mutation);
    }

    fn drain(&mut self) -> Vec<DomMutation> {
        std::mem::take(&mut self.entries)
    }

    fn pending_len(&self) -> usize {
        self.entries.len()
    }
}

impl SemanticGraph {
    /// Applies a single [`DomMutation`] directly to this [`SemanticGraph`], marking only affected
    /// nodes and their ancestor chains dirty and recomputing those ancestor Merkle hashes.
    ///
    /// Returns `true` if the mutation modified the graph, or `false` if the target node was absent
    /// or the move would create a cycle.
    pub fn apply_mutation(&mut self, mutation: &DomMutation) -> bool {
        let changed = self.apply_mutation_no_flush(mutation);
        if changed {
            let _ = self.recompute_dirty_hashes();
        }
        changed
    }

    /// Applies a batch of [`DomMutation`] entries in order and recomputes dirty ancestor Merkle
    /// hashes once at the end, returning the number of mutations that modified the graph.
    pub fn apply_mutations(&mut self, mutations: &[DomMutation]) -> usize {
        let mut applied = 0usize;
        for mutation in mutations {
            if self.apply_mutation_no_flush(mutation) {
                applied += 1;
            }
        }
        if applied > 0 {
            let _ = self.recompute_dirty_hashes();
        }
        applied
    }

    fn is_ancestor_of(&self, potential_ancestor: NodeId, target: NodeId) -> bool {
        let mut cursor = Some(target);
        let mut steps = 0usize;
        let mut visited = HashSet::new();
        while let Some(curr) = cursor {
            if curr == potential_ancestor {
                return true;
            }
            if steps > MAX_DOM_DEPTH || !visited.insert(curr) {
                break;
            }
            cursor = self.parent_of(curr);
            steps += 1;
        }
        false
    }

    fn apply_mutation_no_flush(&mut self, mutation: &DomMutation) -> bool {
        match mutation {
            DomMutation::InsertNode {
                parent_id,
                index,
                node,
            } => {
                let inserted_id = node.id;
                if let Some(pid) = parent_id
                    && !self.nodes.contains_key(pid)
                {
                    return false;
                }
                self.upsert_node(node.clone());
                if let Some(pid) = *parent_id {
                    if let Some(mut parent) = self.nodes.get(&pid).cloned() {
                        parent.children.retain(|&c| c != inserted_id);
                        let pos = index
                            .map(|i| i.min(parent.children.len()))
                            .unwrap_or(parent.children.len());
                        parent.children.insert(pos, inserted_id);
                        self.upsert_node(parent);
                    }
                } else if self.root_id.is_none() {
                    self.root_id = Some(inserted_id);
                }
                true
            }
            DomMutation::RemoveNode { node_id } => {
                if !self.nodes.contains_key(node_id) {
                    return false;
                }
                if let Some(pid) = self.parent_of(*node_id)
                    && let Some(mut parent) = self.nodes.get(&pid).cloned()
                {
                    parent.children.retain(|&c| c != *node_id);
                    self.upsert_node(parent);
                }
                let mut stack = vec![(*node_id, 0usize)];
                let mut visited = HashSet::new();
                while let Some((curr, depth)) = stack.pop() {
                    if depth > MAX_DOM_DEPTH || !visited.insert(curr) {
                        continue;
                    }
                    if let Some(removed) = self.remove_node(curr) {
                        for child_id in removed.children {
                            stack.push((child_id, depth + 1));
                        }
                    }
                }
                if self.root_id == Some(*node_id) {
                    self.root_id = None;
                }
                if self.focused_id == Some(*node_id) {
                    self.focused_id = None;
                }
                true
            }
            DomMutation::SetAttribute {
                node_id,
                name,
                value,
            } => {
                let Some(mut node) = self.nodes.get(node_id).cloned() else {
                    return false;
                };
                match value {
                    Some(v) => {
                        node.attributes.insert(name.clone(), v.clone());
                    }
                    None => {
                        node.attributes.remove(name);
                    }
                }
                self.upsert_node(node);
                true
            }
            DomMutation::SetText { node_id, text } => {
                let Some(mut node) = self.nodes.get(node_id).cloned() else {
                    return false;
                };
                node.text = text.clone();
                self.upsert_node(node);
                true
            }
            DomMutation::MoveNode {
                node_id,
                new_parent_id,
                index,
            } => {
                if !self.nodes.contains_key(node_id) || !self.nodes.contains_key(new_parent_id) {
                    return false;
                }
                if node_id == new_parent_id || self.is_ancestor_of(*node_id, *new_parent_id) {
                    return false;
                }
                if let Some(old_pid) = self.parent_of(*node_id)
                    && old_pid != *new_parent_id
                    && let Some(mut old_parent) = self.nodes.get(&old_pid).cloned()
                {
                    old_parent.children.retain(|&c| c != *node_id);
                    self.upsert_node(old_parent);
                }
                if let Some(mut new_parent) = self.nodes.get(new_parent_id).cloned() {
                    new_parent.children.retain(|&c| c != *node_id);
                    let pos = index
                        .map(|i| i.min(new_parent.children.len()))
                        .unwrap_or(new_parent.children.len());
                    new_parent.children.insert(pos, *node_id);
                    self.upsert_node(new_parent);
                }
                true
            }
        }
    }
}

/// Bounded snapshot of the most recently loaded document and its HTTP response headers,
/// retained for page-level rights evaluation and HTML grounding normalization.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LoadedDocumentSnapshot {
    /// Final canonical URL of the loaded document.
    pub final_url: String,
    /// Captured `Content-Type` header value, if present.
    pub content_type: Option<String>,
    /// Lowercase HTTP response headers captured for the document.
    pub headers: BTreeMap<String, String>,
    /// Raw HTML document text, bounded by [`crate::net::HttpFetchLimits::max_body_bytes`].
    pub raw_html: String,
}

impl LoadedDocumentSnapshot {
    /// Constructs a [`LoadedDocumentSnapshot`] with `raw_html` truncated cleanly on a UTF-8
    /// character boundary to at most `max_body_bytes`.
    #[must_use]
    pub fn bounded(
        final_url: String,
        content_type: Option<String>,
        headers: BTreeMap<String, String>,
        raw_html: &str,
        max_body_bytes: usize,
    ) -> Self {
        let mut end = raw_html.len().min(max_body_bytes);
        while end > 0 && !raw_html.is_char_boundary(end) {
            end -= 1;
        }
        Self {
            final_url,
            content_type,
            headers,
            raw_html: raw_html[..end].to_owned(),
        }
    }
}

/// Modular trait encapsulating concrete Pure-Rust web engines (`html5ever` + `taffy` + `boa_engine`).
///
/// # Examples
///
/// ```rust
/// use web_engine::{PureRustWebEngine, WebEngineBackend};
///
/// let mut engine = PureRustWebEngine::new();
/// engine.load_html(
///     "https://example.org/app",
///     r#"<html><head><title>Demo</title></head><body><button>Save</button></body></html>"#,
/// );
///
/// // Synchronize initial snapshot and verify adblock toggle & Wasm magic validation.
/// let initial_diff = engine.sync_mutations();
/// assert!(!initial_diff.is_empty());
///
/// engine.set_adblock_enabled(false);
/// assert!(!engine.adblock_enabled());
///
/// let wasm = engine.execute_wasm(b"\0asm\x01\x00\x00\x00").expect("valid wasm header");
/// assert_eq!(wasm.executed, cfg!(feature = "wasmi"));
/// assert_eq!(wasm.module_size_bytes, 8);
/// ```
pub trait WebEngineBackend: Send + Sync {
    /// Navigates the active engine instance to `url`.
    fn navigate(&mut self, url: &str) -> Result<(), EngineError>;

    /// Returns the currently loaded URL.
    fn current_url(&self) -> &str;

    /// Extracts the current DOM/ARIA [`SemanticGraph`].
    fn extract_semantic_graph(&self) -> SemanticGraph;

    /// Borrows the current DOM/ARIA [`SemanticGraph`] without cloning when the backend stores it
    /// directly in memory.
    ///
    /// Defaults to `None` so external and mock backends remain source-compatible; callers should
    /// fall back to [`Self::extract_semantic_graph`] when this returns `None`.
    fn semantic_graph_ref(&self) -> Option<&SemanticGraph> {
        None
    }

    /// Evaluates a script snippet and returns a stringified result.
    fn evaluate_script(&mut self, script: &str) -> Result<String, EngineError>;

    /// Generates a Set-of-Mark overlay for interactive elements within the current viewport.
    fn capture_set_of_mark(&self, viewport_width: u32, viewport_height: u32) -> SetOfMarkOverlay;

    /// Generates a Set-of-Mark overlay for interactive elements at an explicit
    /// `(viewport_width, viewport_height)` size.
    ///
    /// Defaults to delegating to [`Self::capture_set_of_mark`].
    fn capture_set_of_mark_for_size(
        &self,
        viewport_width: u32,
        viewport_height: u32,
    ) -> SetOfMarkOverlay {
        self.capture_set_of_mark(viewport_width, viewport_height)
    }

    /// Returns any structured compatibility diagnostics collected during page load.
    fn diagnostics(&self) -> Vec<CompatibilityDiagnostic>;

    /// Synchronizes pending DOM/layout mutations and returns an incremental [`SemanticDiff`].
    fn sync_mutations(&mut self) -> SemanticDiff {
        let current = self.extract_semantic_graph();
        let empty = SemanticGraph::new(&current.url, &current.title);
        empty.diff(&current)
    }

    /// Records a [`DomMutation`] into the backend's mutation journal for incremental playback.
    fn record_mutation(&mut self, _mutation: DomMutation) {}

    /// Applies a batch of [`DomMutation`] entries to the backend and returns the resulting
    /// incremental [`SemanticDiff`].
    fn apply_mutations(&mut self, mutations: Vec<DomMutation>) -> SemanticDiff {
        for mutation in mutations {
            self.record_mutation(mutation);
        }
        self.sync_mutations()
    }

    /// Enables or disables runtime adblock / content-blocking enforcement.
    fn set_adblock_enabled(&mut self, _enabled: bool) {}

    /// Returns whether runtime adblock / content-blocking is currently enabled.
    fn adblock_enabled(&self) -> bool {
        false
    }

    /// Validates and executes a WebAssembly binary module (`\0asm` magic header required).
    fn execute_wasm(&mut self, module_bytes: &[u8]) -> Result<WasmExecutionResult, EngineError> {
        validate_wasm_magic(module_bytes)?;
        Ok(WasmExecutionResult {
            executed: false,
            module_size_bytes: module_bytes.len(),
            output: None,
            diagnostic: Some(unsupported_wasm_diagnostic()),
        })
    }

    /// Returns the logical `(width, height)` pixel dimensions of the current viewport.
    fn viewport_dimensions(&self) -> (u32, u32) {
        let default = LayoutViewport::default();
        (default.width, default.height)
    }

    /// Returns the active [`LayoutViewport`] metrics (logical dimensions, display DPI scale
    /// factor, and accessibility font scale).
    fn viewport_metrics(&self) -> LayoutViewport {
        let (width, height) = self.viewport_dimensions();
        LayoutViewport::from_dimensions(width, height)
    }

    /// Returns `true` when navigating to `url` may perform blocking I/O (such as a network HTTP
    /// fetch or local filesystem read) and should be offloaded off the async executor thread.
    fn may_block_on_navigate(&self, _url: &str) -> bool {
        true
    }

    /// Returns the deterministic Merkle root hash of the current [`SemanticGraph`].
    fn semantic_root_hash(&self) -> u64 {
        self.extract_semantic_graph().merkle_root_hash()
    }

    /// Returns the active `(scroll_x, scroll_y, viewport_zoom)` viewport transform state.
    ///
    /// Backends that do not track scroll or zoom default to `(0.0, 0.0, 1.0)`.
    fn viewport_scroll_and_zoom(&self) -> (f32, f32, f32) {
        (0.0, 0.0, 1.0)
    }

    /// Returns a deterministic hash of the visible viewport frame combining
    /// [`Self::semantic_root_hash`] with active scroll and zoom state.
    ///
    /// Backends that do not track scroll or zoom default to [`Self::semantic_root_hash`].
    fn viewport_frame_hash(&self) -> u64 {
        self.semantic_root_hash()
    }

    /// Renders the current viewport to a PNG [`RenderedFrame`] using the GPU-free
    /// [`CpuSoftwareRenderer`], optionally overlaying Set-of-Mark visual grounding badges.
    fn render_viewport_png(&self, include_som: bool) -> Result<RenderedFrame, EngineError> {
        let viewport = self.viewport_metrics();
        self.render_viewport_png_for_size(viewport.width, viewport.height, include_som)
    }

    /// Renders the page at an explicit `(viewport_width, viewport_height)` size to a PNG
    /// [`RenderedFrame`], optionally overlaying Set-of-Mark visual grounding badges.
    fn render_viewport_png_for_size(
        &self,
        viewport_width: u32,
        viewport_height: u32,
        include_som: bool,
    ) -> Result<RenderedFrame, EngineError> {
        let metrics = self.viewport_metrics();
        let viewport = LayoutViewport::new(
            viewport_width,
            viewport_height,
            metrics.scale_factor,
            metrics.font_scale,
        );
        let graph = self.extract_semantic_graph();
        let som =
            include_som.then(|| self.capture_set_of_mark_for_size(viewport.width, viewport.height));
        let (scroll_x, scroll_y, viewport_zoom) = self.viewport_scroll_and_zoom();
        CpuSoftwareRenderer::new().render_png_with_scroll(
            &graph,
            som.as_ref(),
            viewport,
            scroll_x,
            scroll_y,
            viewport_zoom,
        )
    }

    /// Renders the page at `(viewport_width, viewport_height)` and crops the resulting RGBA8
    /// framebuffer to `crop_rect` before encoding a PNG [`RenderedFrame`].
    fn render_region_png_for_size(
        &self,
        viewport_width: u32,
        viewport_height: u32,
        crop_rect: PixelCropRect,
        include_som: bool,
    ) -> Result<RenderedFrame, CaptureError> {
        let metrics = self.viewport_metrics();
        let viewport = LayoutViewport::new(
            viewport_width,
            viewport_height,
            metrics.scale_factor,
            metrics.font_scale,
        );
        let graph = self.extract_semantic_graph();
        let som =
            include_som.then(|| self.capture_set_of_mark_for_size(viewport.width, viewport.height));
        let (scroll_x, scroll_y, viewport_zoom) = self.viewport_scroll_and_zoom();
        capture_helpers::render_region_png_with_scroll(
            &graph,
            som.as_ref(),
            viewport,
            crop_rect,
            scroll_x,
            scroll_y,
            viewport_zoom,
        )
    }

    /// Computes a bounded full-page height in pixels for `viewport_width`, expanding to cover
    /// semantic content bounds while clamping to `min_height.clamp(1, 4096)..=4096`.
    fn full_page_height_for_width(&self, _viewport_width: u32, min_height: u32) -> u32 {
        let graph = self.extract_semantic_graph();
        let (_, _, viewport_zoom) = self.viewport_scroll_and_zoom();
        capture_helpers::compute_full_page_height(&graph, min_height, viewport_zoom)
    }

    /// Captures the current viewport as a video frame into an active [`ViewportRecorder`] at
    /// `elapsed_ms` milliseconds since recording start.
    fn record_viewport_frame_into(
        &mut self,
        recorder: &mut ViewportRecorder,
        elapsed_ms: u64,
    ) -> Result<CaptureOutcome, RecordingError> {
        recorder.capture_frame(self, elapsed_ms)
    }

    /// Returns a bounded snapshot of the most recently loaded live document (final URL, content
    /// type, HTTP response headers, and raw HTML), if available.
    fn last_loaded_document(&self) -> Option<LoadedDocumentSnapshot> {
        None
    }

    /// Configures the optional outbound `Agent-Disclosure` HTTP header value attached to
    /// subsequent live network navigations (`None` omits the header).
    fn set_outbound_disclosure_header(&mut self, _header: Option<String>) {}

    /// Configures the optional [`crate::net::CookiePartitionKey`] attached to subsequent live
    /// network navigations (`None` uses the default unpartitioned jar).
    fn set_cookie_partition(&mut self, _partition: Option<crate::net::CookiePartitionKey>) {}

    /// Navigates to `url` using an explicit [`crate::net::CookiePartitionKey`], resetting the
    /// active partition afterward.
    fn navigate_in_partition(
        &mut self,
        url: &str,
        partition: Option<crate::net::CookiePartitionKey>,
    ) -> Result<(), EngineError> {
        self.set_cookie_partition(partition);
        let result = self.navigate(url);
        self.set_cookie_partition(None);
        result
    }

    /// Captures a bounded, redacted [`EngineStateSnapshot`] for deterministic rollback (default `None`).
    fn capture_engine_state(&self) -> Option<EngineStateSnapshot> {
        None
    }
    /// Restores DOM and cookie-jar state from `snapshot`; returns `Ok(false)` by default so callers fall back to `navigate`.
    fn restore_engine_state(
        &mut self,
        _snapshot: &EngineStateSnapshot,
    ) -> Result<bool, EngineError> {
        Ok(false)
    }
}

fn build_set_of_mark_overlay(
    graph: &SemanticGraph,
    viewport_width: u32,
    viewport_height: u32,
) -> SetOfMarkOverlay {
    build_set_of_mark_overlay_with_scroll(graph, viewport_width, viewport_height, 0.0, 0.0, 1.0)
}

pub(super) fn build_set_of_mark_overlay_with_scroll(
    graph: &SemanticGraph,
    viewport_width: u32,
    viewport_height: u32,
    scroll_x: f32,
    scroll_y: f32,
    viewport_zoom: f32,
) -> SetOfMarkOverlay {
    let mut items = Vec::new();
    let mut mark_id = 1;
    let vw = viewport_width as f32;
    let vh = viewport_height as f32;
    let sx = if scroll_x.is_finite() { scroll_x } else { 0.0 };
    let sy = if scroll_y.is_finite() { scroll_y } else { 0.0 };
    let zoom = if viewport_zoom.is_finite() && viewport_zoom > 0.0 {
        viewport_zoom
    } else {
        1.0
    };

    for node in graph.nodes.values() {
        if !node.role.is_interactive() || node.is_hidden() {
            continue;
        }
        let Some(raw_bounds) = node.bounds else {
            continue;
        };
        if !raw_bounds.x.is_finite()
            || !raw_bounds.y.is_finite()
            || !raw_bounds.width.is_finite()
            || !raw_bounds.height.is_finite()
            || raw_bounds.width <= 0.0
            || raw_bounds.height <= 0.0
        {
            continue;
        }
        let bounds = BoundingBox {
            x: raw_bounds.x * zoom - sx,
            y: raw_bounds.y * zoom - sy,
            width: raw_bounds.width * zoom,
            height: raw_bounds.height * zoom,
        };
        if !bounds.x.is_finite()
            || !bounds.y.is_finite()
            || !bounds.width.is_finite()
            || !bounds.height.is_finite()
            || bounds.width <= 0.0
            || bounds.height <= 0.0
        {
            continue;
        }
        let x1 = bounds.x.max(0.0);
        let y1 = bounds.y.max(0.0);
        let x2 = (bounds.x + bounds.width).min(vw);
        let y2 = (bounds.y + bounds.height).min(vh);
        if x2 > x1 && y2 > y1 {
            items.push(SetOfMarkItem {
                mark_id,
                node_id: node.id,
                bounds: BoundingBox {
                    x: x1,
                    y: y1,
                    width: x2 - x1,
                    height: y2 - y1,
                },
                role: node.role.clone(),
                label: node.text.clone(),
            });
            mark_id += 1;
        }
    }

    SetOfMarkOverlay {
        viewport_width,
        viewport_height,
        items,
    }
}

/// Minimum supported viewport zoom factor (50%).
pub const MIN_VIEWPORT_ZOOM: f32 = 0.5;

/// Maximum supported viewport zoom factor (400%).
pub const MAX_VIEWPORT_ZOOM: f32 = 4.0;

/// Computes maximum `(max_scroll_x, max_scroll_y)` scroll extents in logical CSS pixels for
/// `graph` relative to `(viewport_width, viewport_height)` at `viewport_zoom`.
pub(super) fn compute_max_scroll_offset_with_zoom(
    graph: &SemanticGraph,
    viewport_width: u32,
    viewport_height: u32,
    viewport_zoom: f32,
) -> (f32, f32) {
    let zoom = if viewport_zoom.is_finite() && viewport_zoom > 0.0 {
        viewport_zoom.clamp(MIN_VIEWPORT_ZOOM, MAX_VIEWPORT_ZOOM)
    } else {
        1.0
    };
    let (mut max_right, mut max_bottom) = (viewport_width as f32, viewport_height as f32);
    for node in graph.nodes.values() {
        if let Some(bbox) = node.bounds {
            let right = (bbox.x + bbox.width) * zoom;
            let bottom = (bbox.y + bbox.height) * zoom;
            if right.is_finite() && right > max_right {
                max_right = right;
            }
            if bottom.is_finite() && bottom > max_bottom {
                max_bottom = bottom;
            }
        }
    }
    (
        (max_right - viewport_width as f32).max(0.0),
        (max_bottom - viewport_height as f32).max(0.0),
    )
}

/// Converts a viewport scroll offset into canonical IEEE-754 `u32` bits, normalizing `-0.0` and
/// non-finite values (`NaN`, `±inf`) to `0.0`.
#[must_use]
pub(super) fn canonical_scroll_bits(offset: f32) -> u32 {
    if !offset.is_finite() || offset == 0.0 {
        0.0_f32.to_bits()
    } else {
        offset.to_bits()
    }
}

/// Converts a viewport zoom factor into canonical IEEE-754 `u32` bits, normalizing non-finite or
/// non-positive values to `1.0` and clamping finite positive values to
/// `[MIN_VIEWPORT_ZOOM, MAX_VIEWPORT_ZOOM]`.
#[must_use]
pub(super) fn canonical_zoom_bits(zoom: f32) -> u32 {
    let normalized = if zoom.is_finite() && zoom > 0.0 {
        zoom.clamp(MIN_VIEWPORT_ZOOM, MAX_VIEWPORT_ZOOM)
    } else {
        1.0
    };
    normalized.to_bits()
}

/// Folds canonical `scroll_x`, `scroll_y`, and `viewport_zoom` bits into `semantic_root_hash`
/// using deterministic FNV-1a mixing so scrolled or zoomed static pages produce distinct viewport
/// frame hashes while stationary (including `-0.0` / non-finite normalized) frames stay identical.
#[must_use]
pub(super) fn fold_viewport_frame_hash(
    semantic_root_hash: u64,
    scroll_x: f32,
    scroll_y: f32,
    viewport_zoom: f32,
) -> u64 {
    let sx = canonical_scroll_bits(scroll_x);
    let sy = canonical_scroll_bits(scroll_y);
    let zoom = canonical_zoom_bits(viewport_zoom);
    if sx == 0.0_f32.to_bits() && sy == 0.0_f32.to_bits() && zoom == 1.0_f32.to_bits() {
        return semantic_root_hash;
    }
    let mut hash = semantic_root_hash ^ 0x9E37_79B9_7F4A_7C15_u64;
    for bytes in [sx.to_le_bytes(), sy.to_le_bytes(), zoom.to_le_bytes()] {
        for byte in bytes {
            hash ^= u64::from(byte);
            hash = hash.wrapping_mul(0x0000_0100_0000_01B3_u64);
        }
    }
    hash
}
