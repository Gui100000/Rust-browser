//! Pure-Rust web engine abstraction (`WebEngineBackend`), DOM/ARIA semantic graph,
//! deterministic Merkle diffing, Set-of-Mark overlays, and structured diagnostics.
//!
//! Concrete rendering/JS backends (`blitz`, `boa_engine`, `wasmtime`/`wasmi`) are
//! wired behind [`WebEngineBackend`] in Phase 2+.

pub mod backend;
pub mod diagnostics;
pub mod semantic;

pub use backend::{EngineError, MockWebEngine, SetOfMarkItem, SetOfMarkOverlay, WebEngineBackend};
pub use diagnostics::{CompatibilityDiagnostic, CompatibilitySeverity, WebFeatureCategory};
pub use semantic::{AriaRole, BoundingBox, NodeId, SemanticDiff, SemanticGraph, SemanticNode};
