//! Host-level event translation and dispatch helpers for [`WgpuEguiUiHost`], covering window
//! title synchronization, AccessKit action dispatch, post-frame chrome actions, resize/DPI
//! scale-factor transitions, OS theme changes, and host lifecycle event draining.

use browser_core::ViewportSize;

use crate::host::{SurfaceAttachmentState, UiHostCommand};
use crate::input::{AccessibilityActionKind, InputEvent, InputOutcome, ShellActionCommand};
use crate::shell::HeadlessUiShell;

#[cfg(not(any(target_os = "android", target_os = "ios")))]
use super::super::chrome::ChromeRenderResult;
use super::super::{WgpuEguiUiHost, sanitize_scale_factor};
#[cfg(not(any(target_os = "android", target_os = "ios")))]
use super::should_dispatch_frame_actions;
use super::{DesktopLoopCallbackEvent, WgpuHostProxy};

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

    /// Drains all recorded [`crate::host::UiHostEvent`] values from this host in FIFO order and
    /// forwards each via [`DesktopLoopCallbackEvent::HostEvent`] to `on_event`.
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
}
