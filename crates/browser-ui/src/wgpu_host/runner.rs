//! Thread-safe [`WgpuHostProxy`] and single-use main-thread `winit 0.30` desktop event-loop
//! runner extracted from [`super`] to keep every module under 1,000 production lines.
//!
//! Preserves ADR 0004's single-`EventLoop`-per-process invariant (`event_loop_generation() == 1`)
//! while exposing [`WgpuHostProxy`] before `EventLoop::run_app` starts so live
//! [`crate::HostBridgeState`] commands (`DetachSurface`, `AttachSurface`, `UpdateViewport`,
//! `RequestRedraw`, `Shutdown`) can be delivered continuously on every frame.

use std::fmt;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use browser_core::ViewportSize;

use crate::host::{
    FrameSurfaceUpdate, MAX_CPU_RGBA_DIMENSION, SurfaceAttachmentState, UiHost, UiHostCommand,
    UiHostError, UiHostEvent,
};
use crate::input::{AccessibilityActionKind, InputEvent, InputOutcome, ShellActionCommand};
use crate::shell::HeadlessUiShell;

pub use super::adapter_config::CpuRgbaFramePayload;
use super::chrome::{ChromeRenderAction, ChromeRenderResult};
#[cfg(not(any(target_os = "android", target_os = "ios")))]
use super::{GpuViewportFramePayload, WgpuHostError, WgpuHostEvent};
use super::{WgpuEguiUiHost, sanitize_scale_factor};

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
    /// Emitted whenever [`WgpuEguiUiHost`] records a lifecycle [`UiHostEvent`] (such as
    /// [`UiHostEvent::SurfaceAttached`], [`UiHostEvent::SurfaceDetached`], or
    /// [`UiHostEvent::WindowCloseRequested`]) so the application coordinator can synchronize
    /// [`crate::HostBridgeState::apply_event`].
    HostEvent(UiHostEvent),
}

#[derive(Clone)]
enum WgpuHostProxyInner {
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    EventLoop(winit::event_loop::EventLoopProxy<WgpuHostEvent>),
    Recording {
        commands: Arc<Mutex<Vec<UiHostCommand>>>,
        frames: Arc<Mutex<Vec<CpuRgbaFramePayload>>>,
        wakeups: Arc<AtomicUsize>,
    },
}

/// Thread-safe (`Clone + Send + Sync`) proxy for forwarding [`UiHostCommand`] values into the
/// persistent main-thread [`WgpuEguiUiHost`] event loop.
///
/// In production desktop sessions this wraps `winit::event_loop::EventLoopProxy<WgpuHostEvent>`.
/// In headless tests without a display server, [`Self::recording`] creates an in-memory sink so
/// continuous [`crate::HostBridgeState`] draining can be verified deterministically.
#[derive(Clone)]
pub struct WgpuHostProxy {
    inner: WgpuHostProxyInner,
}

impl fmt::Debug for WgpuHostProxy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.inner {
            #[cfg(not(any(target_os = "android", target_os = "ios")))]
            WgpuHostProxyInner::EventLoop(_) => f.write_str("WgpuHostProxy::EventLoop(..)"),
            WgpuHostProxyInner::Recording {
                commands,
                frames,
                wakeups,
            } => {
                let cmd_count = commands.lock().map_or(0, |guard| guard.len());
                let frame_count = frames.lock().map_or(0, |guard| guard.len());
                let wakeup_count = wakeups.load(Ordering::Acquire);
                f.debug_struct("WgpuHostProxy::Recording")
                    .field("pending_commands", &cmd_count)
                    .field("pending_frames", &frame_count)
                    .field("pending_wakeups", &wakeup_count)
                    .finish()
            }
        }
    }
}

impl WgpuHostProxy {
    /// Wraps a live `winit::event_loop::EventLoopProxy<WgpuHostEvent>` created before
    /// `EventLoop::run_app` starts.
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    #[must_use]
    pub const fn from_event_loop_proxy(
        proxy: winit::event_loop::EventLoopProxy<WgpuHostEvent>,
    ) -> Self {
        Self {
            inner: WgpuHostProxyInner::EventLoop(proxy),
        }
    }

    /// Creates an in-memory thread-safe recording [`WgpuHostProxy`] for deterministic headless
    /// testing without a display server.
    #[must_use]
    pub fn recording() -> Self {
        Self {
            inner: WgpuHostProxyInner::Recording {
                commands: Arc::new(Mutex::new(Vec::new())),
                frames: Arc::new(Mutex::new(Vec::new())),
                wakeups: Arc::new(AtomicUsize::new(0)),
            },
        }
    }

    /// Forwards a [`UiHostCommand`] into the persistent desktop event loop (or records it when
    /// constructed via [`Self::recording`]).
    ///
    /// # Errors
    /// Returns [`UiHostError::HostShutDown`] if the desktop event loop has already exited or the
    /// recording mutex is poisoned.
    pub fn send_command(&self, command: UiHostCommand) -> Result<(), UiHostError> {
        match &self.inner {
            #[cfg(not(any(target_os = "android", target_os = "ios")))]
            WgpuHostProxyInner::EventLoop(proxy) => proxy
                .send_event(WgpuHostEvent::UiCommand(command))
                .map_err(|_| UiHostError::HostShutDown),
            WgpuHostProxyInner::Recording { commands, .. } => {
                let mut guard = commands.lock().map_err(|_| UiHostError::HostShutDown)?;
                guard.push(command);
                Ok(())
            }
        }
    }

    /// Forwards an owned CPU RGBA8 viewport frame into the persistent desktop event loop for
    /// upload via [`UiHost::present_frame`] (or records it when constructed via [`Self::recording`]).
    ///
    /// # Errors
    /// Returns [`UiHostError::FrameDimensionsExceedLimit`] if `width` or `height` exceeds
    /// [`MAX_CPU_RGBA_DIMENSION`], [`UiHostError::InvalidFramePayloadLength`] if
    /// `rgba_bytes.len()` does not equal `width * height * 4`, or [`UiHostError::HostShutDown`] if
    /// the event loop has exited.
    pub fn present_cpu_rgba_frame(
        &self,
        viewport: ViewportSize,
        width: u32,
        height: u32,
        rgba_bytes: Vec<u8>,
        frame_sequence: Option<u64>,
    ) -> Result<(), UiHostError> {
        let expected = usize::try_from(width)
            .ok()
            .and_then(|w| usize::try_from(height).ok().and_then(|h| w.checked_mul(h)))
            .and_then(|px| px.checked_mul(4));
        if expected != Some(rgba_bytes.len()) {
            return Err(UiHostError::InvalidFramePayloadLength {
                expected: expected.unwrap_or(usize::MAX),
                actual: rgba_bytes.len(),
            });
        }
        if width > MAX_CPU_RGBA_DIMENSION || height > MAX_CPU_RGBA_DIMENSION {
            return Err(UiHostError::FrameDimensionsExceedLimit {
                width,
                height,
                max_dimension: MAX_CPU_RGBA_DIMENSION,
            });
        }
        let payload = CpuRgbaFramePayload {
            viewport,
            width,
            height,
            rgba_bytes,
            frame_sequence,
        };
        match &self.inner {
            #[cfg(not(any(target_os = "android", target_os = "ios")))]
            WgpuHostProxyInner::EventLoop(proxy) => proxy
                .send_event(WgpuHostEvent::PresentCpuRgbaFrame(payload))
                .map_err(|_| UiHostError::HostShutDown),
            WgpuHostProxyInner::Recording { frames, .. } => {
                let mut guard = frames.lock().map_err(|_| UiHostError::HostShutDown)?;
                guard.push(payload);
                Ok(())
            }
        }
    }

    /// Queues a deferred GPU viewport frame for offscreen `wgpu::Texture` rendering on the main
    /// thread, automatically falling back to `fallback_cpu_rgba` when no live GPU surface is
    /// attached, when GPU rendering fails, or when constructed via [`Self::recording`].
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    pub fn present_gpu_viewport_frame(
        &self,
        payload: GpuViewportFramePayload,
    ) -> Result<(), UiHostError> {
        match &self.inner {
            WgpuHostProxyInner::EventLoop(proxy) => proxy
                .send_event(WgpuHostEvent::PresentGpuViewportFrame(payload))
                .map_err(|_| UiHostError::HostShutDown),
            WgpuHostProxyInner::Recording { .. } => {
                let (width, height, rgba_bytes) = (payload.fallback_cpu_rgba)();
                self.present_cpu_rgba_frame(
                    payload.viewport,
                    width,
                    height,
                    rgba_bytes,
                    payload.frame_sequence,
                )
            }
        }
    }

    /// Drains all recorded [`UiHostCommand`] items in FIFO order when constructed via
    /// [`Self::recording`], returning an empty `Vec` for live `EventLoop` proxies.
    #[must_use]
    pub fn drain_recorded_commands(&self) -> Vec<UiHostCommand> {
        match &self.inner {
            #[cfg(not(any(target_os = "android", target_os = "ios")))]
            WgpuHostProxyInner::EventLoop(_) => Vec::new(),
            WgpuHostProxyInner::Recording { commands, .. } => commands
                .lock()
                .map_or_else(|_| Vec::new(), |mut guard| std::mem::take(&mut *guard)),
        }
    }

    /// Signals the main-thread desktop event loop to wake up and deliver
    /// [`DesktopLoopCallbackEvent::BackgroundWakeup`] so completed background work can be drained
    /// immediately (or increments the wakeup counter when constructed via [`Self::recording`]).
    ///
    /// # Errors
    /// Returns [`UiHostError::HostShutDown`] if the desktop event loop has already exited.
    pub fn request_app_wakeup(&self) -> Result<(), UiHostError> {
        match &self.inner {
            #[cfg(not(any(target_os = "android", target_os = "ios")))]
            WgpuHostProxyInner::EventLoop(proxy) => proxy
                .send_event(WgpuHostEvent::AppWakeup)
                .map_err(|_| UiHostError::HostShutDown),
            WgpuHostProxyInner::Recording { wakeups, .. } => {
                wakeups.fetch_add(1, Ordering::AcqRel);
                Ok(())
            }
        }
    }

    /// Returns and resets the number of recorded [`Self::request_app_wakeup`] calls when
    /// constructed via [`Self::recording`], returning `0` for live `EventLoop` proxies.
    #[must_use]
    pub fn take_recorded_wakeups(&self) -> usize {
        match &self.inner {
            #[cfg(not(any(target_os = "android", target_os = "ios")))]
            WgpuHostProxyInner::EventLoop(_) => 0,
            WgpuHostProxyInner::Recording { wakeups, .. } => wakeups.swap(0, Ordering::AcqRel),
        }
    }

    /// Returns the current number of recorded [`Self::request_app_wakeup`] calls without resetting
    /// the counter when constructed via [`Self::recording`], returning `0` for live `EventLoop`
    /// proxies.
    #[must_use]
    pub fn recorded_wakeup_count(&self) -> usize {
        match &self.inner {
            #[cfg(not(any(target_os = "android", target_os = "ios")))]
            WgpuHostProxyInner::EventLoop(_) => 0,
            WgpuHostProxyInner::Recording { wakeups, .. } => wakeups.load(Ordering::Acquire),
        }
    }

    /// Drains all recorded [`CpuRgbaFramePayload`] items in FIFO order when constructed via
    /// [`Self::recording`], returning an empty `Vec` for live `EventLoop` proxies.
    #[must_use]
    pub fn drain_recorded_frames(&self) -> Vec<CpuRgbaFramePayload> {
        match &self.inner {
            #[cfg(not(any(target_os = "android", target_os = "ios")))]
            WgpuHostProxyInner::EventLoop(_) => Vec::new(),
            WgpuHostProxyInner::Recording { frames, .. } => frames
                .lock()
                .map_or_else(|_| Vec::new(), |mut guard| std::mem::take(&mut *guard)),
        }
    }
}

/// Translates an incoming [`accesskit::ActionRequest`] from the OS assistive technology layer
/// into a toolkit-agnostic [`InputEvent::AccessibilityAction`].
///
/// Unsupported AccessKit actions (or `SetValue` requests without a string [`accesskit::ActionData::Value`])
/// return `None`.
#[must_use]
pub fn translate_accesskit_action_request(
    request: &accesskit::ActionRequest,
) -> Option<InputEvent> {
    let target_node_id = request.target_node.0;
    let action = match request.action {
        accesskit::Action::Focus => AccessibilityActionKind::Focus,
        accesskit::Action::Click => AccessibilityActionKind::Click,
        accesskit::Action::ScrollIntoView => AccessibilityActionKind::ScrollIntoView,
        accesskit::Action::SetValue => match request.data.as_ref() {
            Some(accesskit::ActionData::Value(val)) => AccessibilityActionKind::SetValue {
                value: val.to_string(),
            },
            _ => return None,
        },
        _ => return None,
    };
    Some(InputEvent::AccessibilityAction {
        target_node_id,
        action,
    })
}

/// Formats the native OS desktop window title from the active tab title (`<Tab Title> - Rust-browser`,
/// or `Rust-browser` when the active tab title is absent or blank).
#[must_use]
pub fn format_desktop_window_title(active_tab_title: Option<&str>) -> String {
    match active_tab_title.map(str::trim).filter(|t| !t.is_empty()) {
        Some(title) => format!("{title} - Rust-browser"),
        None => "Rust-browser".to_owned(),
    }
}

impl WgpuEguiUiHost {
    /// Returns the most recently applied native OS window title cached on this host.
    #[must_use]
    pub fn last_window_title(&self) -> &str {
        &self.last_window_title
    }

    /// Synchronizes the native OS window title with `shell`'s active tab title, caching the last
    /// applied title to avoid redundant `winit::window::Window::set_title` calls.
    ///
    /// Returns `Some(new_title)` when the title changed and was applied, or `None` when unchanged.
    pub fn sync_window_title_for_shell(&mut self, shell: &HeadlessUiShell) -> Option<String> {
        let active_title = shell
            .tab_tree()
            .nodes
            .iter()
            .find(|node| node.active)
            .map(|node| node.title.as_str());
        let next_title = format_desktop_window_title(active_title);
        if next_title == self.last_window_title {
            return None;
        }
        self.last_window_title.clone_from(&next_title);
        #[cfg(not(any(target_os = "android", target_os = "ios")))]
        if let Some(gpu) = &self.gpu_surface {
            gpu.window.set_title(&next_title);
        }
        Some(next_title)
    }

    /// Translates an incoming [`accesskit::ActionRequest`] into [`InputEvent::AccessibilityAction`],
    /// dispatches it through `shell`, queues any resulting core [`crate::UiCommand`] onto
    /// `shell`'s pending command queue, and flushes pending AccessKit tree updates.
    pub fn handle_accesskit_action_request(
        &mut self,
        shell: &mut HeadlessUiShell,
        request: &accesskit::ActionRequest,
    ) -> InputOutcome {
        let Some(event) = translate_accesskit_action_request(request) else {
            return InputOutcome::Unhandled;
        };
        let outcome = shell.handle_input_command(event);
        if let InputOutcome::Command(ref cmd) = outcome {
            shell.push_shell_command(ShellActionCommand::Core(cmd.clone()));
        }
        let _ = self.accesskit_adapter.flush_pending();
        outcome
    }

    /// Dispatches an incoming [`accesskit::ActionRequest`], invokes `on_event` with
    /// [`DesktopLoopCallbackEvent::FrameActions`] if pending shell commands were queued, and
    /// flushes any resulting AccessKit tree updates immediately.
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    pub(crate) fn dispatch_accesskit_action_event<F>(
        &mut self,
        shell: &mut HeadlessUiShell,
        request: &accesskit::ActionRequest,
        host_proxy: &WgpuHostProxy,
        mut on_event: F,
    ) -> InputOutcome
    where
        F: FnMut(&mut HeadlessUiShell, DesktopLoopCallbackEvent<'_>, &WgpuHostProxy),
    {
        let outcome = self.handle_accesskit_action_request(shell, request);
        if !shell.pending_shell_commands().is_empty() {
            on_event(
                shell,
                DesktopLoopCallbackEvent::FrameActions(&[]),
                host_proxy,
            );
            let _ = self.accesskit_adapter.flush_pending();
        }
        outcome
    }

    /// Dispatches post-frame [`DesktopLoopCallbackEvent::FrameActions`] when `frame_result`
    /// emitted chrome actions or `shell` queued pending shell commands, then immediately flushes
    /// any pending AccessKit updates produced by the callback.
    ///
    /// Returns `true` when `FrameActions` ran so the caller can request a follow-up window redraw
    /// to keep visual chrome and status text aligned with the flushed accessibility tree.
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    pub(crate) fn dispatch_post_frame_actions<F>(
        &mut self,
        shell: &mut HeadlessUiShell,
        frame_result: &ChromeRenderResult,
        host_proxy: &WgpuHostProxy,
        mut on_event: F,
    ) -> bool
    where
        F: FnMut(&mut HeadlessUiShell, DesktopLoopCallbackEvent<'_>, &WgpuHostProxy),
    {
        if !should_dispatch_frame_actions(frame_result, shell) {
            return false;
        }
        on_event(
            shell,
            DesktopLoopCallbackEvent::FrameActions(&frame_result.actions),
            host_proxy,
        );
        let _ = self.accesskit_adapter.flush_pending();
        true
    }

    /// Processes a native window resize (`WindowEvent::Resized`) by computing the sanitized
    /// logical [`ViewportSize`], updating this host's viewport state, invoking
    /// `on_viewport_resized` so the application coordinator can synchronize
    /// `PureRustWebEngine::viewport_metrics()`, and flushing any resulting AccessKit updates.
    pub fn handle_window_resized<R>(
        &mut self,
        physical_width: u32,
        physical_height: u32,
        scale_factor: f32,
        mut on_viewport_resized: R,
    ) -> ViewportSize
    where
        R: FnMut(ViewportSize),
    {
        let scale = sanitize_scale_factor(scale_factor);
        let logical_w = ((physical_width as f32) / scale).round().max(1.0) as u32;
        let logical_h = ((physical_height as f32) / scale).round().max(1.0) as u32;
        let viewport = ViewportSize::new(logical_w, logical_h, scale);
        let _ = self.apply_command(UiHostCommand::UpdateViewport { viewport });
        on_viewport_resized(viewport);
        let _ = self.accesskit_adapter.flush_pending();
        viewport
    }

    /// Computes the preserved logical [`ViewportSize`] and target physical pixel dimensions
    /// `(width, height)` for a display scale-factor transition.
    ///
    /// When a surface is attached, the current logical viewport dimensions are preserved and
    /// scaled by the sanitized `scale_factor` so dragging a window across mixed-DPI displays
    /// does not halve or double logical layout dimensions from pre-resize physical pixels.
    /// If the surface is detached, logical dimensions fall back to `fallback_physical / scale`.
    #[must_use]
    pub fn plan_scale_factor_transition(
        &self,
        fallback_physical_width: u32,
        fallback_physical_height: u32,
        scale_factor: f32,
    ) -> (ViewportSize, u32, u32) {
        let scale = sanitize_scale_factor(scale_factor);
        let (logical_w, logical_h) = match self.attachment {
            SurfaceAttachmentState::Attached { viewport, .. } => (viewport.width, viewport.height),
            SurfaceAttachmentState::Detached => (
                ((fallback_physical_width as f32) / scale).round().max(1.0) as u32,
                ((fallback_physical_height as f32) / scale).round().max(1.0) as u32,
            ),
        };
        let viewport = ViewportSize::new(logical_w, logical_h, scale);
        let target_phys_w = ((viewport.width as f32) * scale).round().max(1.0) as u32;
        let target_phys_h = ((viewport.height as f32) * scale).round().max(1.0) as u32;
        (viewport, target_phys_w, target_phys_h)
    }

    /// Processes a display DPI / scale-factor change (`WindowEvent::ScaleFactorChanged`) by
    /// preserving the current logical [`ViewportSize`] at the new `scale_factor`, reconfiguring
    /// the attached `wgpu` surface, requesting an `egui` repaint, invoking `on_viewport_resized`
    /// so the application coordinator synchronizes `HeadlessUiShell` and
    /// `PureRustWebEngine::viewport_metrics()`, and flushing pending AccessKit updates.
    pub fn handle_scale_factor_changed<R>(
        &mut self,
        physical_width: u32,
        physical_height: u32,
        scale_factor: f32,
        mut on_viewport_resized: R,
    ) -> ViewportSize
    where
        R: FnMut(ViewportSize),
    {
        let (viewport, _target_phys_w, _target_phys_h) =
            self.plan_scale_factor_transition(physical_width, physical_height, scale_factor);
        let _ = self.apply_command(UiHostCommand::UpdateViewport { viewport });
        on_viewport_resized(viewport);
        let _ = self.accesskit_adapter.flush_pending();
        self.egui_ctx.request_repaint();
        viewport
    }

    /// Processes a host operating system theme change (`WindowEvent::ThemeChanged` or initial
    /// `window.theme()`), updating `shell`'s OS dark-mode hint and invoking `on_theme_changed`
    /// so the application coordinator can synchronize `prefers-color-scheme` and refresh the
    /// active viewport frame.
    pub fn handle_theme_changed<T>(
        &mut self,
        shell: &mut HeadlessUiShell,
        prefers_dark: bool,
        mut on_theme_changed: T,
    ) where
        T: FnMut(&mut HeadlessUiShell, bool),
    {
        shell.set_system_prefers_dark(Some(prefers_dark));
        on_theme_changed(shell, prefers_dark);
        let _ = self.accesskit_adapter.flush_pending();
    }

    /// Drains all recorded [`UiHostEvent`] values from this host in FIFO order and forwards each
    /// via [`DesktopLoopCallbackEvent::HostEvent`] to `on_event`.
    pub fn drain_host_events_to_callback<F>(
        &mut self,
        shell: &mut HeadlessUiShell,
        host_proxy: &WgpuHostProxy,
        mut on_event: F,
    ) -> usize
    where
        F: FnMut(&mut HeadlessUiShell, DesktopLoopCallbackEvent<'_>, &WgpuHostProxy),
    {
        let events = self.drain_events();
        let count = events.len();
        for host_event in events {
            on_event(
                shell,
                DesktopLoopCallbackEvent::HostEvent(host_event),
                host_proxy,
            );
        }
        count
    }

    /// Runs the single-use main-thread `winit 0.30` event loop driving this [`WgpuEguiUiHost`],
    /// exposing [`WgpuHostProxy`] via [`DesktopLoopCallbackEvent::ProxyReady`] before
    /// `EventLoop::run_app` starts and forwarding frame actions and window resizes.
    ///
    /// # Errors
    /// Returns [`WgpuHostError`] if the single-use `winit::EventLoop`, native window, or `wgpu`
    /// surface cannot be initialized.
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    pub fn run_desktop_event_loop_with_handler<F>(
        &mut self,
        shell: &mut HeadlessUiShell,
        mut on_event: F,
    ) -> Result<(), WgpuHostError>
    where
        F: FnMut(&mut HeadlessUiShell, DesktopLoopCallbackEvent<'_>, &WgpuHostProxy),
    {
        let event_loop = winit::event_loop::EventLoop::<WgpuHostEvent>::with_user_event()
            .build()
            .map_err(|err| WgpuHostError::EventLoopCreation(err.to_string()))?;
        let raw_proxy = event_loop.create_proxy();
        let host_proxy = WgpuHostProxy::from_event_loop_proxy(raw_proxy.clone());

        on_event(shell, DesktopLoopCallbackEvent::ProxyReady, &host_proxy);

        let mut runner = DesktopEventLoopRunner {
            host: self,
            shell,
            raw_proxy,
            host_proxy,
            on_event: &mut on_event,
            init_error: None,
            first_frame_presented: false,
        };
        event_loop
            .run_app(&mut runner)
            .map_err(|err| WgpuHostError::EventLoopCreation(err.to_string()))?;

        if let Some(err) = runner.init_error {
            return Err(err);
        }
        Ok(())
    }

    /// Runs the single-use main-thread `winit 0.30` event loop driving this [`WgpuEguiUiHost`].
    ///
    /// Invokes `on_frame_actions` whenever interactive chrome controls emit [`ChromeRenderAction`]s.
    /// Callers that also need [`WgpuHostProxy`] and resize callbacks should use
    /// [`Self::run_desktop_event_loop_with_handler`].
    ///
    /// # Errors
    /// Returns [`WgpuHostError`] if the single-use `winit::EventLoop`, native window, or `wgpu`
    /// surface cannot be initialized.
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    pub fn run_desktop_event_loop<F>(
        &mut self,
        shell: &mut HeadlessUiShell,
        mut on_frame_actions: F,
    ) -> Result<(), WgpuHostError>
    where
        F: FnMut(&mut HeadlessUiShell, &[ChromeRenderAction]),
    {
        self.run_desktop_event_loop_with_handler(shell, |live_shell, event, _proxy| {
            if let DesktopLoopCallbackEvent::FrameActions(actions) = event {
                on_frame_actions(live_shell, actions);
            }
        })
    }
}

#[cfg(not(any(target_os = "android", target_os = "ios")))]
struct DesktopEventLoopRunner<'a, F> {
    host: &'a mut WgpuEguiUiHost,
    shell: &'a mut HeadlessUiShell,
    raw_proxy: winit::event_loop::EventLoopProxy<WgpuHostEvent>,
    host_proxy: WgpuHostProxy,
    on_event: &'a mut F,
    init_error: Option<WgpuHostError>,
    first_frame_presented: bool,
}

#[cfg(not(any(target_os = "android", target_os = "ios")))]
impl<F> DesktopEventLoopRunner<'_, F>
where
    F: FnMut(&mut HeadlessUiShell, DesktopLoopCallbackEvent<'_>, &WgpuHostProxy),
{
    fn flush_host_events(&mut self) {
        let _ = self.host.drain_host_events_to_callback(
            self.shell,
            &self.host_proxy,
            &mut *self.on_event,
        );
    }
}

#[cfg(not(any(target_os = "android", target_os = "ios")))]
impl<F> winit::application::ApplicationHandler<WgpuHostEvent> for DesktopEventLoopRunner<'_, F>
where
    F: FnMut(&mut HeadlessUiShell, DesktopLoopCallbackEvent<'_>, &WgpuHostProxy),
{
    fn resumed(&mut self, event_loop: &winit::event_loop::ActiveEventLoop) {
        if let Err(err) =
            self.host
                .initialize_desktop_surface(event_loop, self.raw_proxy.clone(), self.shell)
        {
            self.init_error = Some(err);
            self.flush_host_events();
            event_loop.exit();
        } else {
            self.flush_host_events();
            super::dispatch_surface_initialized_events(
                self.shell,
                &self.host_proxy,
                &mut *self.on_event,
                || {
                    if let Some(gpu) = &self.host.gpu_surface {
                        gpu.window.request_redraw();
                    }
                },
            );
        }
    }

    fn user_event(
        &mut self,
        event_loop: &winit::event_loop::ActiveEventLoop,
        event: WgpuHostEvent,
    ) {
        match event {
            WgpuHostEvent::UiCommand(UiHostCommand::Shutdown) => {
                self.host
                    .accesskit_adapter
                    .detach_accessibility_adapter(self.shell);
                let _ = self.host.apply_command(UiHostCommand::Shutdown);
                self.flush_host_events();
                event_loop.exit();
            }
            WgpuHostEvent::UiCommand(UiHostCommand::DetachSurface) => {
                self.host
                    .accesskit_adapter
                    .detach_accessibility_adapter(self.shell);
                let _ = self.host.detach_surface();
                self.flush_host_events();
            }
            WgpuHostEvent::UiCommand(UiHostCommand::AttachSurface { viewport, stack }) => {
                self.host.config.graphics_profile = stack;
                self.host.config.initial_viewport = viewport;
                if let Err(err) = self.host.initialize_desktop_surface(
                    event_loop,
                    self.raw_proxy.clone(),
                    self.shell,
                ) {
                    self.init_error = Some(err);
                    self.flush_host_events();
                } else {
                    self.flush_host_events();
                    super::dispatch_surface_initialized_events(
                        self.shell,
                        &self.host_proxy,
                        &mut *self.on_event,
                        || {
                            if let Some(gpu) = &self.host.gpu_surface {
                                gpu.window.request_redraw();
                            }
                        },
                    );
                }
            }
            WgpuHostEvent::UiCommand(other) => {
                let _ = self.host.apply_command(other);
                self.flush_host_events();
            }
            WgpuHostEvent::PresentCpuRgbaFrame(frame) => {
                let update = FrameSurfaceUpdate::cpu_rgba(
                    frame.viewport,
                    frame.width,
                    frame.height,
                    &frame.rgba_bytes,
                    Vec::new(),
                    frame.frame_sequence,
                );
                let _ = self.host.present_frame(&update);
                self.flush_host_events();
            }
            WgpuHostEvent::PresentGpuViewportFrame(frame) => {
                let gpu_presented = matches!(
                    self.host.render_offscreen_gpu_viewport(
                        frame.viewport,
                        frame.width,
                        frame.height,
                        frame.frame_sequence,
                        frame.render_gpu,
                    ),
                    Ok(true)
                );
                if !gpu_presented {
                    let (w, h, rgba) = (frame.fallback_cpu_rgba)();
                    let update = FrameSurfaceUpdate::cpu_rgba(
                        frame.viewport,
                        w,
                        h,
                        &rgba,
                        Vec::new(),
                        frame.frame_sequence,
                    );
                    let _ = self.host.present_frame(&update);
                }
                self.flush_host_events();
            }
            WgpuHostEvent::AccessKit(ak_event) => match ak_event.window_event {
                accesskit_winit::WindowEvent::InitialTreeRequested => {
                    let _ = self
                        .host
                        .accesskit_adapter
                        .reactivate_and_push_initial_tree(self.shell);
                }
                accesskit_winit::WindowEvent::AccessibilityDeactivated => {
                    self.host
                        .accesskit_adapter
                        .deactivate_accessibility_tree(self.shell);
                }
                accesskit_winit::WindowEvent::ActionRequested(request) => {
                    let _ = self.host.dispatch_accesskit_action_event(
                        self.shell,
                        &request,
                        &self.host_proxy,
                        &mut *self.on_event,
                    );
                    if let Some(gpu) = &self.host.gpu_surface {
                        gpu.window.request_redraw();
                    }
                }
            },
            WgpuHostEvent::AppWakeup => {
                (self.on_event)(
                    self.shell,
                    DesktopLoopCallbackEvent::BackgroundWakeup,
                    &self.host_proxy,
                );
                let _ = self.host.sync_window_title_for_shell(self.shell);
                let _ = self.host.accesskit_adapter.flush_pending();
                if let Some(gpu) = &self.host.gpu_surface {
                    gpu.window.request_redraw();
                }
            }
        }
    }

    fn window_event(
        &mut self,
        event_loop: &winit::event_loop::ActiveEventLoop,
        _window_id: winit::window::WindowId,
        event: winit::event::WindowEvent,
    ) {
        if let Some(gpu) = self.host.gpu_surface.as_ref() {
            self.host
                .accesskit_adapter
                .process_window_event(Some(&gpu.window), &event);
        }
        if let Some(gpu) = self.host.gpu_surface.as_mut() {
            let response = gpu.egui_state.on_window_event(&gpu.window, &event);
            if response.repaint {
                gpu.window.request_redraw();
            }
        }

        match event {
            winit::event::WindowEvent::CloseRequested => {
                self.host
                    .record_event(crate::host::UiHostEvent::WindowCloseRequested);
                self.host
                    .accesskit_adapter
                    .detach_accessibility_adapter(self.shell);
                let _ = self.host.detach_surface();
                self.flush_host_events();
                event_loop.exit();
            }
            winit::event::WindowEvent::Resized(new_size) => {
                if let Some(scale) = self
                    .host
                    .gpu_surface
                    .as_ref()
                    .map(|gpu| gpu.window.scale_factor() as f32)
                {
                    let shell = &mut *self.shell;
                    let host_proxy = &self.host_proxy;
                    let on_event = &mut *self.on_event;
                    let _ = self.host.handle_window_resized(
                        new_size.width,
                        new_size.height,
                        scale,
                        |viewport| {
                            on_event(
                                shell,
                                DesktopLoopCallbackEvent::ViewportResized(viewport),
                                host_proxy,
                            );
                        },
                    );
                    let _ = self.host.accesskit_adapter.flush_pending();
                    self.flush_host_events();
                }
            }
            winit::event::WindowEvent::ScaleFactorChanged {
                scale_factor,
                mut inner_size_writer,
            } => {
                if let Some(inner_size) = self
                    .host
                    .gpu_surface
                    .as_ref()
                    .map(|gpu| gpu.window.inner_size())
                {
                    let new_scale = scale_factor as f32;
                    let (_target_viewport, target_phys_w, target_phys_h) =
                        self.host.plan_scale_factor_transition(
                            inner_size.width,
                            inner_size.height,
                            new_scale,
                        );
                    let _ = inner_size_writer.request_inner_size(winit::dpi::PhysicalSize::new(
                        target_phys_w,
                        target_phys_h,
                    ));
                    let shell = &mut *self.shell;
                    let host_proxy = &self.host_proxy;
                    let on_event = &mut *self.on_event;
                    let _ = self.host.handle_scale_factor_changed(
                        inner_size.width,
                        inner_size.height,
                        new_scale,
                        |viewport| {
                            on_event(
                                shell,
                                DesktopLoopCallbackEvent::ViewportResized(viewport),
                                host_proxy,
                            );
                        },
                    );
                    self.flush_host_events();
                    if let Some(gpu) = &self.host.gpu_surface {
                        gpu.window.request_redraw();
                    }
                }
            }
            winit::event::WindowEvent::ThemeChanged(theme) => {
                let prefers_dark = matches!(theme, winit::window::Theme::Dark);
                let host_proxy = &self.host_proxy;
                let on_event = &mut *self.on_event;
                self.host
                    .handle_theme_changed(self.shell, prefers_dark, |live_shell, dark| {
                        on_event(
                            live_shell,
                            DesktopLoopCallbackEvent::ThemeChanged { prefers_dark: dark },
                            host_proxy,
                        );
                    });
                if let Some(gpu) = &self.host.gpu_surface {
                    gpu.window.request_redraw();
                }
            }
            winit::event::WindowEvent::RedrawRequested => {
                if let Ok(outcome) = self.host.render_desktop_gpu_frame(self.shell) {
                    let _ = super::dispatch_first_frame_presented_once(
                        self.shell,
                        outcome.presented,
                        &mut self.first_frame_presented,
                        &self.host_proxy,
                        &mut *self.on_event,
                    );
                    let dispatched = self.host.dispatch_post_frame_actions(
                        self.shell,
                        &outcome.render_result,
                        &self.host_proxy,
                        &mut *self.on_event,
                    );
                    let _ = self.host.sync_window_title_for_shell(self.shell);
                    if dispatched && let Some(gpu) = &self.host.gpu_surface {
                        gpu.window.request_redraw();
                    }
                }
            }
            _ => {}
        }
    }
}

/// Minimum logical window width enforced by the desktop window manager.
#[cfg(not(any(target_os = "android", target_os = "ios")))]
pub(crate) const MIN_DESKTOP_WINDOW_WIDTH: u32 = 320;
/// Minimum logical window height enforced by the desktop window manager.
#[cfg(not(any(target_os = "android", target_os = "ios")))]
pub(crate) const MIN_DESKTOP_WINDOW_HEIGHT: u32 = 240;

/// Builds the `winit 0.30` desktop [`winit::window::WindowAttributes`] for [`WgpuEguiUiHost`],
/// clamping the initial inner size and enforcing the `320x240` logical minimum window bounds so
/// OS window managers cannot crush browser chrome controls.
#[cfg(not(any(target_os = "android", target_os = "ios")))]
#[must_use]
pub(crate) fn build_desktop_window_attributes(
    title: impl Into<String>,
    initial_viewport: ViewportSize,
) -> winit::window::WindowAttributes {
    winit::window::Window::default_attributes()
        .with_title(title)
        .with_inner_size(winit::dpi::LogicalSize::new(
            f64::from(initial_viewport.width.max(MIN_DESKTOP_WINDOW_WIDTH)),
            f64::from(initial_viewport.height.max(MIN_DESKTOP_WINDOW_HEIGHT)),
        ))
        .with_min_inner_size(winit::dpi::LogicalSize::new(
            f64::from(MIN_DESKTOP_WINDOW_WIDTH),
            f64::from(MIN_DESKTOP_WINDOW_HEIGHT),
        ))
        .with_visible(false)
}

/// Returns `true` when the desktop event loop should invoke the application coordinator callback
/// for a rendered frame: either high-level [`ChromeRenderAction`] items were emitted or the live
/// [`HeadlessUiShell`] queued one or more [`crate::ShellActionCommand`] items.
#[cfg(not(any(target_os = "android", target_os = "ios")))]
#[must_use]
pub(crate) fn should_dispatch_frame_actions(
    frame_result: &ChromeRenderResult,
    shell: &HeadlessUiShell,
) -> bool {
    !frame_result.actions.is_empty() || !shell.pending_shell_commands().is_empty()
}
