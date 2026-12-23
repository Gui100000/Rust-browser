//! Thread-safe [`WgpuHostProxy`] and single-use main-thread `winit 0.30` desktop event-loop
//! runner extracted from [`super`] to keep every module under 1,000 production lines.
//!
//! Preserves ADR 0004's single-`EventLoop`-per-process invariant (`event_loop_generation() == 1`)
//! while exposing [`WgpuHostProxy`] before `EventLoop::run_app` starts so live
//! [`crate::HostBridgeState`] commands (`DetachSurface`, `AttachSurface`, `UpdateViewport`,
//! `RequestRedraw`, `Shutdown`) can be delivered continuously on every frame.

#[cfg(not(any(target_os = "android", target_os = "ios")))]
mod event_loop;
mod host_events;
mod proxy;

use browser_core::ViewportSize;

use crate::host::UiHostEvent;

pub use self::host_events::{format_desktop_window_title, translate_accesskit_action_request};
pub use self::proxy::WgpuHostProxy;
pub use super::adapter_config::CpuRgbaFramePayload;
use super::chrome::ChromeRenderAction;
pub use super::rgba_recycle::RgbaBufferRecycler;
#[cfg(not(any(target_os = "android", target_os = "ios")))]
pub(crate) use super::rgba_recycle::{
    build_desktop_window_attributes, should_dispatch_frame_actions,
};

/// Lifecycle or interaction event forwarded from the main-thread desktop event loop to the
/// application coordinator.
#[derive(Debug, Clone, PartialEq)]
pub enum DesktopLoopCallbackEvent<'a> {
    /// Emitted once immediately before `winit::EventLoop::run_app` begins, exposing the
    /// thread-safe [`WgpuHostProxy`] handle for continuous [`crate::HostBridgeState`] forwarding.
    ProxyReady,
    /// Emitted once after the desktop window completes its first real GPU frame presentation.
    FirstFramePresented,
    /// Emitted after a rendered frame produced [`ChromeRenderAction`] items or queued
    /// [`crate::ShellActionCommand`] items on `shell`.
    FrameActions(&'a [ChromeRenderAction]),
    /// Emitted when the native OS window receives `winit::event::WindowEvent::Resized` with the
    /// sanitized logical [`ViewportSize`].
    ViewportResized(ViewportSize),
    /// Emitted when a background worker signals [`WgpuHostProxy::request_app_wakeup`] so the
    /// main-thread application coordinator can drain completed background work.
    BackgroundWakeup,
    /// Emitted when the host operating system reports an initial or updated light/dark
    /// appearance (`winit::event::WindowEvent::ThemeChanged`).
    ThemeChanged {
        /// `true` when the host OS prefers dark mode, `false` when it prefers light mode.
        prefers_dark: bool,
    },
    /// Emitted whenever [`super::WgpuEguiUiHost`] records a lifecycle [`UiHostEvent`] (such as
    /// [`UiHostEvent::SurfaceAttached`], [`UiHostEvent::SurfaceDetached`], or
    /// [`UiHostEvent::WindowCloseRequested`]) so the application coordinator can synchronize
    /// [`crate::HostBridgeState::apply_event`].
    HostEvent(UiHostEvent),
}
