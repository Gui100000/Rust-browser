# `web-engine`

Pure-Rust web engine (`WebEngineBackend`, `AsyncWebEngineBackend`, `PureRustWebEngine`) combining `html5ever` DOM + CSS `@media` cascade, `taffy` layout, `boa_engine` JS, `wasmi 2.0` Wasm, optional `net` HTTP/HTTPS and `adblock`, CPU/vector screenshot capture, viewport recording, page translation, DOM/ARIA `SemanticGraph`, Merkle `SemanticDiff`, `SetOfMarkOverlay`, and `CompatibilityAnalyzer` diagnostics.

## Allowed Internal Workspace Dependencies

- `none` (leaf crate in the workspace DAG — see [`docs/architecture.md`](../../docs/architecture.md))

## Cargo Features

`default = ["js", "layout", "wasmi", "vector-render"]`. Disable all default features with `--no-default-features` for minimal or mobile builds.

| Feature | Default | Description |
| --- | --- | --- |
| `js` | Yes | Enables `BoaJsRuntime` and `SubprocessJsRuntime` (`boa_engine` + `serde_json`). Falls back to `DisabledJsRuntime` when disabled. |
| `layout` | Yes | Enables `taffy` flexbox/block layout computation (`compute_layout`, `LayoutBoundsMap`). |
| `wasmi` | Yes | Enables `WasmiRuntime` (`wasmi 2.0` 100% Pure-Rust, MIT/Apache-2.0, zero-JIT, iOS W^X-safe WebAssembly interpreter). Falls back to `ValidatingWasmRuntime` when disabled. |
| `vector-render` | Yes | Enables `anyrender 0.15.1` scene recording + `anyrender_vello_cpu 0.19.0` (`vello_cpu 0.4.0`) + `parley 0.13.0` anti-aliased vector and text rasterization for screenshots and viewports. |
| `gpu-vello` | No | Opt-in GPU scene backend (`vector-render`, `anyrender_vello 0.16.1`, `vello 0.12.0`, `wgpu 30.0`) exposing `GpuVelloRenderer` and `AutoFallbackRenderer::render_to_wgpu_texture` onto offscreen GPU textures. |
| `net` | No | Enables live Pure-Rust HTTP/HTTPS fetching (`rustls`, `rustls-rustcrypto`, `webpki-roots`, `brotli-decompressor`, `encoding_rs`). |
| `adblock` | No | Enables `AdblockContentBlocker` (`adblock-rust`, `MPL-2.0` strictly isolated in [`deny.toml`](../../deny.toml)). Falls back to `NoopContentBlocker` when disabled. |

## Key Public Modules, Traits & Types

| Module | Key Exports | Responsibility |
| --- | --- | --- |
| `adblock` | `ContentBlocker`, `AdblockContentBlocker` (`adblock`), `NoopContentBlocker`, `BlockDecision` | Network/content blocking boundary with isolated `MPL-2.0` feature gate. |
| `backend` | `WebEngineBackend`, `AsyncWebEngineBackend`, `PureRustWebEngine`, `MockWebEngine`, `SetOfMarkOverlay`, `EngineError` | Sync/async engine traits, Pure-Rust and mock implementations, blocking offload pool, and mutation journal. |
| `capture` | `GranularScreenshotRequest`, `GranularScreenshotResult`, `CaptureCropSpec`, `render_granular_screenshot`, `crop_and_zoom_rgba` | Granular crop, zoom, device-profile, and orientation-aware RGBA/PNG screenshot capture. |
| `diagnostics` | `CompatibilityAnalyzer`, `CompatibilityDiagnostic`, `CompatibilitySeverity`, `WebFeatureCategory` | Structured diagnostics for unsupported legacy or proprietary web features (e.g., DRM). |
| `dom` | `DomDocument`, `DomNode`, `ComputedStyle`, `CssRule`, `MediaQueryContext`, `parse_stylesheet_for_media` | `html5ever` DOM tree, CSS `@media` evaluation, and computed-style cascade. |
| `js` | `JsRuntime`, `BoaJsRuntime` (`js`), `SubprocessJsRuntime` (`js`), `DisabledJsRuntime`, `JsPageContext` | Pure-Rust JavaScript execution and isolated stdio JS worker boundary. |
| `layout` | `compute_layout`, `compute_layout_with_scale`, `LayoutBoundsMap`, `LayoutViewport` | `taffy`-backed viewport bounding box layout with DPR scaling. |
| `net` | `HttpFetcher`, `PureRustHttpFetcher`, `InMemoryHttpFetcher`, `DisabledHttpFetcher`, `CookieJar`, `HttpFetchLimits` | SSRF-hardened Pure-Rust HTTP/HTTPS client, cookie jar, and redirect/decompression caps. |
| `recorder` | `ViewportRecorder`, `ViewportRecording`, `VideoRecordingConfig`, `VideoContainerFormat`, `RecordedFrame` | Bounded viewport frame recording with frame-count, duration, and byte caps. |
| `render` | `ScreenshotRenderer`, `CpuSoftwareRenderer`, `AutoFallbackRenderer`, `GpuVelloRenderer` (`gpu-vello`), `paint_scene_vector` (`vector-render`), `RenderedFrame`, `RenderMode` | `anyrender`-backed CPU (`anyrender_vello_cpu`) and opt-in GPU (`anyrender_vello`) frame rendering with automatic CPU fallback. |
| `semantic` | `SemanticGraph`, `SemanticNode`, `SemanticDiff`, `AriaRole`, `BoundingBox`, `TokenBudgetFilter`, `extract_semantic_graph_from_dom` | Compact ARIA/DOM semantic graph, deterministic Merkle hashing, incremental diffing, and token budgeting. |
| `translation` | `WebPageTranslationEngine`, `PageTranslator`, `ByokLlmPageTranslator`, `AgentTranslationOverride`, `TranslationPolicy` | Page translation pipeline with human/agent language overrides and zeroizing BYOK credentials. |
| `wasm` | `WasmRuntime`, `WasmiRuntime` (`wasmi`), `ValidatingWasmRuntime`, `WasmExecutionLimits`, `WasmExecutionReport` | Pure-Rust iOS W^X-safe WebAssembly interpreter (`wasmi`) and validation boundary. |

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
