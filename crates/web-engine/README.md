# `web-engine`

Pure-Rust web engine abstraction (`WebEngineBackend`), `PureRustWebEngine` (`html5ever` DOM + CSS computed-style cascade, `taffy` layout, `boa_engine` JS runtime, optional `adblock`), `MockWebEngine`, DOM/ARIA `SemanticGraph`, deterministic recursive Merkle diffing (`SemanticDiff`), `SetOfMarkOverlay`, and structured `CompatibilityAnalyzer` diagnostics.

## Allowed Internal Workspace Dependencies

- `none` (leaf crate in the workspace DAG — see [`docs/architecture.md`](../../docs/architecture.md))

## Cargo Features

| Feature | Default | Description |
| --- | --- | --- |
| `js` | Yes | Enables `BoaJsRuntime` (`boa_engine` Pure-Rust JavaScript engine). Falls back to `DisabledJsRuntime` when disabled. |
| `layout` | Yes | Enables `taffy` flexbox/block layout computation (`compute_layout`, `LayoutBoundsMap`). |
| `wasmi` | Yes | Enables `WasmiRuntime` (`wasmi` 100% Pure-Rust, MIT/Apache-2.0, zero-JIT, iOS W^X-safe WebAssembly interpreter). Falls back to `ValidatingWasmRuntime` when disabled. |
| `adblock` | No | Enables `AdblockContentBlocker` (`adblock-rust`, `MPL-2.0` strictly isolated in [`deny.toml`](../../deny.toml)). Falls back to `NoopContentBlocker` when disabled. |

## Key Public Modules, Traits & Types

| Module | Key Exports | Responsibility |
| --- | --- | --- |
| `backend` | `WebEngineBackend`, `PureRustWebEngine`, `MockWebEngine`, `SetOfMarkOverlay`, `SetOfMarkItem`, `EngineError` | Engine trait, Phase 2 Pure-Rust implementation, mock engine, and visual grounding overlays. |
| `dom` | `DomDocument`, `DomNode`, `DomNodeData`, `DomNodeId`, `ElementData`, `ComputedStyle`, `CssRule`, `CssDisplay`, `CssWhiteSpace` | `html5ever` DOM tree and CSS computed-style cascade. |
| `layout` | `compute_layout`, `LayoutBoundsMap` | `taffy`-backed viewport bounding box layout. |
| `js` | `JsRuntime`, `BoaJsRuntime` (`js`), `DisabledJsRuntime`, `JsPageContext` | Pure-Rust JavaScript execution boundary. |
| `wasm` | `WasmRuntime`, `WasmiRuntime` (`wasmi`), `ValidatingWasmRuntime`, `WasmExecutionLimits`, `WasmExecutionReport`, `WasmBinaryKind`, `WasmRuntimeKind` | Pure-Rust iOS W^X-safe WebAssembly interpreter (`wasmi`) and validation boundary. |
| `adblock` | `ContentBlocker`, `AdblockContentBlocker` (`adblock`), `NoopContentBlocker`, `BlockDecision` | Network/content blocking boundary with isolated `MPL-2.0` feature gate. |
| `semantic` | `SemanticGraph`, `SemanticNode`, `SemanticDiff`, `AriaRole`, `BoundingBox`, `NavigationLink`, `NodeId`, `TokenBudgetFilter`, `extract_semantic_graph_from_dom` | Compact ARIA/DOM semantic graph, deterministic Merkle hashing, incremental diffing, and token budgeting. |
| `diagnostics` | `CompatibilityAnalyzer`, `CompatibilityDiagnostic`, `CompatibilitySeverity`, `WebFeatureCategory` | Structured diagnostics for unsupported legacy or proprietary web features (e.g., DRM). |

## Verification Commands

```bash
cargo check -p web-engine
cargo test -p web-engine
cargo test -p web-engine --features adblock
cargo check -p web-engine --no-default-features
cargo test -p web-engine --no-default-features
cargo clippy -p web-engine --all-targets -- -D warnings
RUSTDOCFLAGS="-D warnings" cargo doc -p web-engine --no-deps
```

## Related Documentation

- [`docs/architecture.md`](../../docs/architecture.md)
- [`docs/roadmap.md`](../../docs/roadmap.md)
- [`docs/cross-device.md`](../../docs/cross-device.md)
