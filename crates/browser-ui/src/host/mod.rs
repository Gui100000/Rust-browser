//! Main-thread UI host boundary vs. thread-safe (`Send + Sync`) host bridge state.
//!
//! Windowing toolkits such as `winit` enforce that their `EventLoop` is `!Send + !Sync`,
//! must live exclusively on the process main thread, and may only be constructed **once**
//! per process. Meanwhile, [`crate::UiShell`] and core browser state remain `Send + Sync`
//! so background agents, MCP servers, and headless sessions can update UI models safely.
//!
//! This module separates those two responsibilities:
//!
//! - [`HostBridgeState`] is `Send + Sync` and tracks the logical [`SurfaceAttachmentState`],
//!   bounded pending [`UiHostCommand`] queue, and repeated `Headless <-> Gui` transition counters.
//! - [`UiHost`] is intentionally **not** `Send + Sync` so concrete desktop (`winit 0.30` +
//!   `wgpu 30` + `egui 0.38`) and mobile native hosts can own single-use main-thread event loops
//!   and GPU surfaces while hot-swapping between `Headless` and `Gui` via surface attach/detach.
//! - [`HeadlessStubUiHost`] is a deterministic, zero-GPU reference implementation for testing
//!   repeated `Attach -> Detach -> Attach` cycles without recreating an event loop.
//!
//! # Example
//!
//! ```rust
//! use browser_core::{ExecutionMode, ViewportSize};
//! use browser_ui::{
//!     DirtyRect, FrameSurfaceUpdate, GraphicsStackProfile, HeadlessStubUiHost, HostBridgeState,
//!     SurfaceAttachmentState, TextureHandleId, UiHost, UiHostCommand,
//! };
//!
//! let mut bridge = HostBridgeState::new(GraphicsStackProfile::UnifiedWgpu30Egui);
//! let mut host = HeadlessStubUiHost::with_profile(GraphicsStackProfile::UnifiedWgpu30Egui);
//!
//! let viewport = ViewportSize::new(1280, 800, 2.0);
//! assert!(bridge.request_mode_transition(ExecutionMode::Gui, viewport).unwrap());
//!
//! for cmd in bridge.drain_commands() {
//!     if let Some(event) = host.apply_command(cmd).unwrap() {
//!         bridge.apply_event(event);
//!     }
//! }
//!
//! assert!(matches!(
//!     host.attachment_state(),
//!     SurfaceAttachmentState::Attached {
//!         stack: GraphicsStackProfile::UnifiedWgpu30Egui,
//!         ..
//!     }
//! ));
//! assert_eq!(bridge.headless_to_gui_transitions(), 1);
//!
//! // Present a zero-copy GPU texture handle onto the attached surface.
//! let frame = FrameSurfaceUpdate::gpu_texture(
//!     viewport,
//!     TextureHandleId::new(42),
//!     vec![DirtyRect::new(0, 0, 640, 400)],
//!     Some(1),
//! );
//! host.present_frame(&frame).unwrap();
//! assert_eq!(host.presented_frames(), 1);
//!
//! // Detach back to Headless without recreating the single-use event loop.
//! assert!(bridge.request_mode_transition(ExecutionMode::Headless, viewport).unwrap());
//! for cmd in bridge.drain_commands() {
//!     if let Some(event) = host.apply_command(cmd).unwrap() {
//!         bridge.apply_event(event);
//!     }
//! }
//! assert_eq!(host.attachment_state(), SurfaceAttachmentState::Detached);
//! assert_eq!(host.event_loop_generation(), 1);
//! assert_eq!(bridge.gui_to_headless_transitions(), 1);
//! ```

mod bridge;
mod protocol;
mod stub;

#[cfg(test)]
mod tests;

pub use self::bridge::{DEFAULT_MAX_PENDING_COMMANDS, HostBridgeState};
pub use self::protocol::{
    DirtyRect, FramePayloadRef, FrameSurfaceUpdate, GraphicsStackProfile, SurfaceAttachmentState,
    TextureHandleId, UiHost, UiHostCommand, UiHostError, UiHostEvent,
};
pub use self::stub::HeadlessStubUiHost;

/// Sanitizes a display scale factor to `[1.0, 10.0]`, replacing non-finite values with `1.0`.
#[must_use]
fn sanitize_scale_factor(scale_factor: f32) -> f32 {
    if scale_factor.is_finite() {
        scale_factor.clamp(1.0, 10.0)
    } else {
        1.0
    }
}
