//! Thread-safe (`Send + Sync`) state bridge between [`crate::UiShell`] and main-thread [`UiHost`](super::UiHost).

use std::collections::VecDeque;

use browser_core::{ExecutionMode, ViewportSize};
use serde::{Deserialize, Serialize};

use super::protocol::{
    GraphicsStackProfile, SurfaceAttachmentState, UiHostCommand, UiHostError, UiHostEvent,
};
use super::sanitize_scale_factor;

/// Default maximum number of queued [`UiHostCommand`] entries retained by [`HostBridgeState`].
pub const DEFAULT_MAX_PENDING_COMMANDS: usize = 64;

/// Thread-safe (`Send + Sync`) state bridge between [`crate::UiShell`] / `BrowserApp`
/// and the main-thread-only [`UiHost`](super::UiHost).
///
/// Tracks the current [`SurfaceAttachmentState`], a bounded FIFO queue of pending
/// [`UiHostCommand`]s, and counters for repeated `Headless <-> Gui` transitions.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HostBridgeState {
    attachment: SurfaceAttachmentState,
    preferred_stack: GraphicsStackProfile,
    pending_commands: VecDeque<UiHostCommand>,
    max_pending_commands: usize,
    headless_to_gui_transitions: u64,
    gui_to_headless_transitions: u64,
    redraw_requests_received: u64,
    window_close_requested: bool,
    shut_down: bool,
}

impl Default for HostBridgeState {
    fn default() -> Self {
        Self::new(GraphicsStackProfile::HeadlessCpu)
    }
}

impl HostBridgeState {
    /// Creates a new detached [`HostBridgeState`] with [`DEFAULT_MAX_PENDING_COMMANDS`] capacity.
    #[must_use]
    pub fn new(preferred_stack: GraphicsStackProfile) -> Self {
        Self::with_command_capacity(preferred_stack, DEFAULT_MAX_PENDING_COMMANDS)
    }

    /// Creates a new detached [`HostBridgeState`] with an explicit bounded command capacity
    /// (clamped to at least `1`).
    #[must_use]
    pub fn with_command_capacity(
        preferred_stack: GraphicsStackProfile,
        max_pending_commands: usize,
    ) -> Self {
        let capacity = max_pending_commands.max(1);
        Self {
            attachment: SurfaceAttachmentState::Detached,
            preferred_stack,
            pending_commands: VecDeque::with_capacity(capacity.min(DEFAULT_MAX_PENDING_COMMANDS)),
            max_pending_commands: capacity,
            headless_to_gui_transitions: 0,
            gui_to_headless_transitions: 0,
            redraw_requests_received: 0,
            window_close_requested: false,
            shut_down: false,
        }
    }

    /// Returns the current [`SurfaceAttachmentState`] synchronized from [`UiHostEvent`]s.
    #[must_use]
    pub const fn attachment_state(&self) -> SurfaceAttachmentState {
        self.attachment
    }

    /// Returns the preferred [`GraphicsStackProfile`] requested when attaching a GUI surface.
    #[must_use]
    pub const fn preferred_stack(&self) -> GraphicsStackProfile {
        self.preferred_stack
    }

    /// Returns the configured maximum number of queued [`UiHostCommand`] entries.
    #[must_use]
    pub const fn max_pending_commands(&self) -> usize {
        self.max_pending_commands
    }

    /// Returns the current number of queued [`UiHostCommand`] entries waiting for the host.
    #[must_use]
    pub fn pending_command_len(&self) -> usize {
        self.pending_commands.len()
    }

    /// Returns the number of completed `Headless -> Gui` (`Detached -> Attached`) transitions.
    #[must_use]
    pub const fn headless_to_gui_transitions(&self) -> u64 {
        self.headless_to_gui_transitions
    }

    /// Returns the number of completed `Gui -> Headless` (`Attached -> Detached`) transitions.
    #[must_use]
    pub const fn gui_to_headless_transitions(&self) -> u64 {
        self.gui_to_headless_transitions
    }

    /// Returns the total number of completed `Headless <-> Gui` transitions in either direction.
    #[must_use]
    pub const fn total_mode_transitions(&self) -> u64 {
        self.headless_to_gui_transitions
            .saturating_add(self.gui_to_headless_transitions)
    }

    /// Returns the number of [`UiHostEvent::RedrawRequested`] events observed by this bridge.
    #[must_use]
    pub const fn redraw_requests_received(&self) -> u64 {
        self.redraw_requests_received
    }

    /// Returns `true` if the host emitted [`UiHostEvent::WindowCloseRequested`] since the last
    /// surface attachment.
    #[must_use]
    pub const fn window_close_requested(&self) -> bool {
        self.window_close_requested
    }

    /// Returns `true` after a [`UiHostCommand::Shutdown`] command has been enqueued or marked.
    #[must_use]
    pub const fn is_shut_down(&self) -> bool {
        self.shut_down
    }

    /// Enqueues a [`UiHostCommand`] for the main-thread [`UiHost`](super::UiHost), failing closed
    /// with [`UiHostError::CommandQueueFull`] when the bounded queue is at capacity or
    /// [`UiHostError::HostShutDown`] after shutdown.
    pub fn enqueue_command(&mut self, command: UiHostCommand) -> Result<(), UiHostError> {
        if self.shut_down {
            return Err(UiHostError::HostShutDown);
        }
        if self.pending_commands.len() >= self.max_pending_commands {
            return Err(UiHostError::CommandQueueFull {
                capacity: self.max_pending_commands,
            });
        }
        if matches!(command, UiHostCommand::Shutdown) {
            self.shut_down = true;
        }
        self.pending_commands.push_back(command);
        Ok(())
    }

    /// Enqueues the appropriate [`UiHostCommand`] to transition to `target_mode` if the current
    /// [`SurfaceAttachmentState`] does not already match `target_mode`.
    ///
    /// Returns `Ok(true)` if a command was enqueued, or `Ok(false)` if already in `target_mode`.
    pub fn request_mode_transition(
        &mut self,
        target_mode: ExecutionMode,
        viewport: ViewportSize,
    ) -> Result<bool, UiHostError> {
        match (target_mode, self.attachment) {
            (ExecutionMode::Gui, SurfaceAttachmentState::Detached) => {
                let sanitized =
                    ViewportSize::new(viewport.width, viewport.height, viewport.scale_factor);
                self.enqueue_command(UiHostCommand::AttachSurface {
                    viewport: sanitized,
                    stack: self.preferred_stack,
                })?;
                Ok(true)
            }
            (ExecutionMode::Headless, SurfaceAttachmentState::Attached { .. }) => {
                self.enqueue_command(UiHostCommand::DetachSurface)?;
                Ok(true)
            }
            (ExecutionMode::Gui, SurfaceAttachmentState::Attached { .. })
            | (ExecutionMode::Headless, SurfaceAttachmentState::Detached) => Ok(false),
        }
    }

    /// Drains all queued [`UiHostCommand`] entries in FIFO order for main-thread execution.
    pub fn drain_commands(&mut self) -> Vec<UiHostCommand> {
        self.pending_commands.drain(..).collect()
    }

    /// Applies a [`UiHostEvent`] emitted by the main-thread [`UiHost`](super::UiHost), updating
    /// attachment state and `Headless <-> Gui` transition counters.
    pub fn apply_event(&mut self, event: UiHostEvent) {
        match event {
            UiHostEvent::SurfaceAttached {
                viewport,
                scale_factor,
                stack,
            } => {
                let sanitized_scale = sanitize_scale_factor(scale_factor);
                let sanitized_viewport =
                    ViewportSize::new(viewport.width, viewport.height, sanitized_scale);
                if self.attachment.is_detached() {
                    self.headless_to_gui_transitions =
                        self.headless_to_gui_transitions.saturating_add(1);
                }
                self.window_close_requested = false;
                self.attachment = SurfaceAttachmentState::Attached {
                    viewport: sanitized_viewport,
                    scale_factor: sanitized_scale,
                    stack,
                };
            }
            UiHostEvent::SurfaceDetached => {
                if self.attachment.is_attached() {
                    self.gui_to_headless_transitions =
                        self.gui_to_headless_transitions.saturating_add(1);
                }
                self.attachment = SurfaceAttachmentState::Detached;
            }
            UiHostEvent::RedrawRequested => {
                self.redraw_requests_received = self.redraw_requests_received.saturating_add(1);
            }
            UiHostEvent::ScaleFactorChanged { scale_factor } => {
                let sanitized_scale = sanitize_scale_factor(scale_factor);
                if let SurfaceAttachmentState::Attached {
                    viewport,
                    scale_factor: current_scale,
                    ..
                } = &mut self.attachment
                {
                    viewport.scale_factor = sanitized_scale;
                    *current_scale = sanitized_scale;
                }
            }
            UiHostEvent::WindowCloseRequested => {
                self.window_close_requested = true;
            }
        }
    }
}
