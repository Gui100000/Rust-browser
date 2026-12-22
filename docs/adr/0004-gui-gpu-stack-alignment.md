# ADR 0004: GPU/GUI Stack Alignment (`wgpu 30`, `winit 0.30`, `egui 0.38`, `blitz-dom`) & Main-Thread `UiHost` Boundary

- **Status:** Accepted
- **Date:** 2026-12-14
- **Deciders:** Gui100000 / Rust-browser Architecture Team

---

## Context

During the December 2026 Phase 2–4 dependency audit, core Pure-Rust graphics and GUI crates diverged across incompatible major versions of `wgpu` and `winit`:

| Crate / Candidate | `wgpu` Version | `winit` Version | `accesskit` Version | Notes |
| --- | --- | --- | --- | --- |
| `egui 0.38.0` (`egui-wgpu 0.38.0`, `egui-winit 0.38.0`) | `30.0` | `0.30.13` | `0.25.2` | Permissive (`MIT OR Apache-2.0`), active AccessKit integration |
| `blitz-dom 0.3.0-beta.7` + `anyrender_vello 0.17.0` (`vello 0.12.1`) | `30` | _(none — headless/embedded)_ | _(via host chrome)_ | Replaces obsolete `blitz-renderer-vello 0.1.0-alpha.1`; pairs with `anyrender_vello_cpu 0.20.0` for headless CPU rendering |
| `blitz-shell` | `30` | `=0.31.0-beta.5` | — | Incompatible with `egui-winit 0.38.0` (`winit 0.30.13`) |
| `iced 0.14.0` | `27.0` | `0.30` | — | Cannot share a `wgpu 30` device with `anyrender_vello 0.17.0` |
| `wgpu 31.0.1` | `31.0.1` | — | — | Ahead of both `vello 0.12.1` and `egui-wgpu 0.38.0` |

In addition to the crate-version divergence, `winit::EventLoop` (across both `0.30` and `0.31-beta`) enforces two strict OS constraints:

1. **`!Send + !Sync` and Main-Thread-Only:** `EventLoop` cannot be moved across threads or shared behind `Arc`/`Mutex`.
2. **Single-Use Per Process:** Constructing `EventLoop` more than once per process panics on desktop/mobile windowing systems.

This conflicts directly with `pub trait UiShell: Send + Sync` in [`crates/browser-ui/src/shell/mod.rs`](../../crates/browser-ui/src/shell/mod.rs) and with in-place mode switching in `BrowserApp::hot_swap_mode` ([`crates/browser-app/src/lib.rs`](../../crates/browser-app/src/lib.rs)) if `ExecutionMode::Headless <-> ExecutionMode::Gui` attempts to create or destroy a `winit::EventLoop` on each transition.

Finally, all graphics decisions must preserve the workspace's 100% Pure-Rust and permissive-licensing invariants established in [ADR 0001](./0001-pure-rust-workspace-boundaries.md) and [ADR 0003](./0003-pure-rust-policy-and-exception-registry.md), while keeping `browser-core` and `--no-default-features` mobile/headless builds completely free of GPU or windowing dependencies.

## Decision

### 1. Standardize GPU/GUI Stack on `wgpu 30` + `winit 0.30` + `egui 0.38` + Planned `blitz-dom`

Across root [`Cargo.toml`](../../Cargo.toml) (`[workspace.package]` and `[workspace.dependencies]`) and opt-in `browser-ui/gui-wgpu`:

1. **Browser Chrome (`browser-ui` optional `gui-wgpu` feature — Wired Now):** Standardized on `egui 0.38`, `egui-wgpu 0.38` (`wgpu 30.0`), and `egui-winit 0.38` (`winit 0.30.13`, `accesskit 0.25.2`). `iced 0.14.0` (`wgpu 27.0`) is retired from the stack, and `wgpu 31.0.1` remains deferred until both `vello` and `egui-wgpu` publish aligned releases.
2. **CPU Vector & Font Stack Alignment (`web-engine` optional `vector-render` feature — Wired Now):** Pin workspace `vello_cpu` to `0.4.0` (`default-features = false`, `features = ["std", "text", "u8_pipeline"]`) to match `epaint 0.38.0` and `parley 0.13.0`, unifying `vello_cpu 0.4.0`, `vello_common 0.4.0`, `skrifa 0.49.0`, and `read-fonts 0.46.0` in desktop builds. Upgrading `vello_cpu` to `0.5.0+` is deferred until `egui`/`epaint` and `parley` publish aligned releases.
3. **Web Rendering (`web-engine` — Planned Phase 4):** Replace the obsolete `blitz-renderer-vello 0.1.0-alpha.1` plan with embedded `blitz-dom 0.3.0-beta.7`, `anyrender_vello 0.17.0` (`wgpu 30` GPU path), and `anyrender_vello_cpu 0.20.0` (headless CPU path), omitting `blitz-shell`.
4. **Zero-Copy Texture Composition (Planned Phase 4):** Paint web viewport content from `anyrender_vello` onto an offscreen `wgpu 30` texture and register that texture directly with `egui-wgpu` via an opaque `TextureHandleId` rather than copying pixels through CPU RAM.
5. **Pure-Rust & MSRV Discipline (Active Now):** Workspace MSRV is pinned at `rust-version = "1.100.1"` in [`Cargo.toml`](../../Cargo.toml) (exceeding the earlier `1.96.0` minimum for `egui 0.38`). `browser-core` stays free of `wgpu`, `winit`, `egui`, and `blitz`, and default / `--no-default-features` mobile builds stay GPU-free and 100% Pure Rust under [`deny.toml`](../../deny.toml).

### 2. Split `Send + Sync` State (`UiShell` / `HostBridgeState`) from Main-Thread `!Send + !Sync` `UiHost`

To reconcile `winit::EventLoop` with `Headless <-> Gui` hot-swap without introducing any new Cargo dependencies in default builds, [`crates/browser-ui/src/host/mod.rs`](../../crates/browser-ui/src/host/mod.rs) establishes a zero-dependency, `#![forbid(unsafe_code)]` architectural boundary:

- **`HostBridgeState` (`Send + Sync`):** Lives alongside `UiShell` / `BrowserApp`, tracks `SurfaceAttachmentState` (`Detached` vs. `Attached`), maintains a bounded FIFO queue of `UiHostCommand`s (`AttachSurface`, `DetachSurface`, `RequestRedraw`, `UpdateViewport`, `Shutdown`), and counts repeated `Headless <-> Gui` transitions.
- **`UiHost` (main-thread-only, explicitly NOT `Send + Sync`):** Owns the single-use OS event loop and GPU surface, exposing `attach_surface`, `detach_surface`, `present_frame`, `attachment_state`, and `graphics_profile`.
- **`FrameSurfaceUpdate` & `FramePayloadRef`:** Supports both zero-copy GPU texture handles (`TextureHandleId(u64)`) and borrowed CPU RGBA8 pixel buffers (`CpuRgba`) with bounded `Debug` formatting that never dumps raw pixel data.
- **`GraphicsStackProfile`:** Classifies `HeadlessCpu`, `UnifiedWgpu30Egui`, and `MobileNativeHost` with `uses_wgpu()` and `requires_main_thread_event_loop()` metadata.
- **`HeadlessStubUiHost`:** Provides a deterministic, `!Send + !Sync`, zero-GPU reference implementation that verifies repeated `Attach -> Detach -> Attach` cycles while keeping `event_loop_generation() == 1`.

### 3. Implementation Status (Truthfulness Separation)

- **Implemented Now:** Zero-dependency `UiHost` / `HostBridgeState` / `HeadlessStubUiHost` boundary in [`crates/browser-ui/src/host/mod.rs`](../../crates/browser-ui/src/host/mod.rs) (default build remains GPU-free), plus opt-in `gui-wgpu` `WgpuEguiUiHost` (`egui 0.38`, `wgpu 30`, `winit 0.30`, `AccessKit 0.25.2`) in `browser-ui` (PR #125) and the persistent main-thread desktop event loop in `crates/browser-app/src/main.rs` (PR #135).
- **Planned (Phase 4):** Wiring `blitz-dom 0.3.0-beta.7` / `anyrender_vello 0.17.0` / `anyrender_vello_cpu 0.20.0` zero-copy `TextureHandleId` web viewport rendering and live `Headless <-> Gui` window attach/detach inside the persistent `WgpuEguiUiHost` loop.

## Consequences

### Positive
- Guarantees a single major version of `wgpu` (`30`), `winit` (`0.30`), and `accesskit` (`0.25`) across the workspace when Phase 4 GPU features are enabled.
- Eliminates duplicate `vello_cpu`, `vello_common`, `skrifa`, and `read-fonts` crates across `epaint 0.38.0`, `parley 0.13.0`, and `web-engine` in desktop builds (`gui-wgpu` + `vector-render`).
- Enables zero-copy offscreen `wgpu 30` texture composition between `anyrender_vello` and `egui-wgpu`.
- Prevents main-thread / double-`EventLoop` panics during repeated `ExecutionMode::Headless <-> ExecutionMode::Gui` hot-swaps on Desktop, Android, and iOS.
- Preserves 100% Pure Rust, `#![forbid(unsafe_code)]`, and zero GPU overhead for default and `--no-default-features` mobile/headless builds.

### Negative / Trade-offs
- Defers `wgpu 31.x` adoption until both `vello` and `egui-wgpu` publish compatible releases.
- Defers `vello_cpu 0.5.0+` APIs (`HintCacheConfig`, `Resources::with_hint_cache_config`, `RenderContext::reset_with`) until `epaint` and `parley` publish aligned releases.
- Requires Phase 4 `BrowserApp::hot_swap_mode` to become a surface attach/detach coordinator driven by a persistent main-thread host loop rather than constructing windows inline.
- Any future `blitz-dom` / Servo transitive crates that require crate-scoped `MPL-2.0` exceptions must still pass the formal [ADR 0003](./0003-pure-rust-policy-and-exception-registry.md) admission process before merging into `deny.toml`.

## Verification

- `cargo test -p browser-ui`
- `cargo test -p browser-ui --no-default-features`
- `cargo test -p browser-ui --all-features`
- `RUSTDOCFLAGS="-D warnings" cargo doc -p browser-ui --no-deps`
- `cargo clippy --workspace --all-targets -- -D warnings`
- `cargo run --quiet --manifest-path tools/repo-tool/Cargo.toml -- check-docs-sync`
