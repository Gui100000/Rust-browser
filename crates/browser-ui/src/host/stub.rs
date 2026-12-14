//! Deterministic, zero-GPU reference [`UiHost`] implementation for tests and headless verification.

use std::collections::VecDeque;
use std::marker::PhantomData;
use std::rc::Rc;

use browser_core::ViewportSize;

use super::protocol::{
    FrameSurfaceUpdate, GraphicsStackProfile, SurfaceAttachmentState, UiHost, UiHostCommand,
    UiHostError, UiHostEvent,
};
use super::sanitize_scale_factor;

/// Maximum number of recorded [`UiHostEvent`] entries retained by [`HeadlessStubUiHost`].
const MAX_STUB_RECORDED_EVENTS: usize = 256;

/// Deterministic, zero-GPU reference [`UiHost`] implementation for tests and headless verification.
///
/// `HeadlessStubUiHost` carries a zero-sized `!Send + !Sync` marker to mirror the main-thread
/// ownership contract of `winit::EventLoop` and proves that repeated `Attach -> Detach -> Attach`
/// cycles preserve a single event-loop generation (`event_loop_generation() == 1`).
#[derive(Debug)]
pub struct HeadlessStubUiHost {
    profile: GraphicsStackProfile,
    attachment: SurfaceAttachmentState,
    event_loop_generation: u64,
    attach_count: u64,
    detach_count: u64,
    presented_frames: u64,
    last_frame_sequence: Option<u64>,
    shut_down: bool,
    recorded_events: VecDeque<UiHostEvent>,
    _main_thread_marker: PhantomData<Rc<()>>,
}

impl Default for HeadlessStubUiHost {
    fn default() -> Self {
        Self::new()
    }
}

impl HeadlessStubUiHost {
    /// Creates a new [`HeadlessStubUiHost`] using [`GraphicsStackProfile::HeadlessCpu`].
    #[must_use]
    pub fn new() -> Self {
        Self::with_profile(GraphicsStackProfile::HeadlessCpu)
    }

    /// Creates a new [`HeadlessStubUiHost`] simulating the specified [`GraphicsStackProfile`].
    #[must_use]
    pub fn with_profile(profile: GraphicsStackProfile) -> Self {
        Self {
            profile,
            attachment: SurfaceAttachmentState::Detached,
            event_loop_generation: 1,
            attach_count: 0,
            detach_count: 0,
            presented_frames: 0,
            last_frame_sequence: None,
            shut_down: false,
            recorded_events: VecDeque::new(),
            _main_thread_marker: PhantomData,
        }
    }

    /// Applies a [`UiHostCommand`] to this stub host, returning any emitted [`UiHostEvent`].
    pub fn apply_command(
        &mut self,
        command: UiHostCommand,
    ) -> Result<Option<UiHostEvent>, UiHostError> {
        if self.shut_down {
            return Err(UiHostError::HostShutDown);
        }

        match command {
            UiHostCommand::AttachSurface { viewport, stack } => {
                self.profile = stack;
                self.attach_surface(viewport).map(Some)
            }
            UiHostCommand::DetachSurface => self.detach_surface().map(Some),
            UiHostCommand::RequestRedraw => {
                if self.attachment.is_detached() {
                    return Err(UiHostError::SurfaceDetached);
                }
                let event = UiHostEvent::RedrawRequested;
                self.record_event(event);
                Ok(Some(event))
            }
            UiHostCommand::UpdateViewport { viewport } => {
                let sanitized_viewport =
                    ViewportSize::new(viewport.width, viewport.height, viewport.scale_factor);
                match self.attachment {
                    SurfaceAttachmentState::Detached => Err(UiHostError::SurfaceDetached),
                    SurfaceAttachmentState::Attached {
                        scale_factor: prev_scale,
                        stack,
                        ..
                    } => {
                        let new_scale = sanitize_scale_factor(sanitized_viewport.scale_factor);
                        self.attachment = SurfaceAttachmentState::Attached {
                            viewport: sanitized_viewport,
                            scale_factor: new_scale,
                            stack,
                        };
                        if (new_scale - prev_scale).abs() > f32::EPSILON {
                            let event = UiHostEvent::ScaleFactorChanged {
                                scale_factor: new_scale,
                            };
                            self.record_event(event);
                            Ok(Some(event))
                        } else {
                            let event = UiHostEvent::RedrawRequested;
                            self.record_event(event);
                            Ok(Some(event))
                        }
                    }
                }
            }
            UiHostCommand::Shutdown => {
                let detach_event = if self.attachment.is_attached() {
                    Some(self.detach_surface()?)
                } else {
                    None
                };
                self.shut_down = true;
                Ok(detach_event)
            }
        }
    }

    /// Returns the event-loop generation counter (always `1`, proving the loop is never recreated).
    #[must_use]
    pub const fn event_loop_generation(&self) -> u64 {
        self.event_loop_generation
    }

    /// Returns the number of `Detached -> Attached` surface transitions completed by this host.
    #[must_use]
    pub const fn attach_count(&self) -> u64 {
        self.attach_count
    }

    /// Returns the number of `Attached -> Detached` surface transitions completed by this host.
    #[must_use]
    pub const fn detach_count(&self) -> u64 {
        self.detach_count
    }

    /// Returns the total number of frames successfully presented via [`UiHost::present_frame`].
    #[must_use]
    pub const fn presented_frames(&self) -> u64 {
        self.presented_frames
    }

    /// Returns the most recent `frame_sequence` presented via [`UiHost::present_frame`], if any.
    #[must_use]
    pub const fn last_frame_sequence(&self) -> Option<u64> {
        self.last_frame_sequence
    }

    /// Returns `true` after [`UiHostCommand::Shutdown`] has been processed.
    #[must_use]
    pub const fn is_shut_down(&self) -> bool {
        self.shut_down
    }

    /// Drains all recorded [`UiHostEvent`] values emitted by this stub host in FIFO order.
    pub fn drain_events(&mut self) -> Vec<UiHostEvent> {
        self.recorded_events.drain(..).collect()
    }

    fn record_event(&mut self, event: UiHostEvent) {
        if self.recorded_events.len() >= MAX_STUB_RECORDED_EVENTS {
            self.recorded_events.pop_front();
        }
        self.recorded_events.push_back(event);
    }
}

impl UiHost for HeadlessStubUiHost {
    fn attach_surface(&mut self, viewport: ViewportSize) -> Result<UiHostEvent, UiHostError> {
        if self.shut_down {
            return Err(UiHostError::HostShutDown);
        }
        let sanitized_viewport =
            ViewportSize::new(viewport.width, viewport.height, viewport.scale_factor);
        let scale_factor = sanitize_scale_factor(sanitized_viewport.scale_factor);
        if self.attachment.is_detached() {
            self.attach_count = self.attach_count.saturating_add(1);
        }
        self.attachment = SurfaceAttachmentState::Attached {
            viewport: sanitized_viewport,
            scale_factor,
            stack: self.profile,
        };
        let event = UiHostEvent::SurfaceAttached {
            viewport: sanitized_viewport,
            scale_factor,
            stack: self.profile,
        };
        self.record_event(event);
        Ok(event)
    }

    fn detach_surface(&mut self) -> Result<UiHostEvent, UiHostError> {
        if self.shut_down {
            return Err(UiHostError::HostShutDown);
        }
        if self.attachment.is_attached() {
            self.detach_count = self.detach_count.saturating_add(1);
        }
        self.attachment = SurfaceAttachmentState::Detached;
        let event = UiHostEvent::SurfaceDetached;
        self.record_event(event);
        Ok(event)
    }

    fn present_frame(&mut self, update: &FrameSurfaceUpdate<'_>) -> Result<(), UiHostError> {
        if self.shut_down {
            return Err(UiHostError::HostShutDown);
        }
        if self.attachment.is_detached() {
            return Err(UiHostError::SurfaceDetached);
        }
        if !update.payload.has_valid_byte_len() {
            return Err(UiHostError::InvalidFramePayloadLength {
                expected: update
                    .payload
                    .expected_rgba_byte_len()
                    .unwrap_or(usize::MAX),
                actual: update.payload.byte_len(),
            });
        }
        self.presented_frames = self.presented_frames.saturating_add(1);
        if let Some(seq) = update.frame_sequence {
            self.last_frame_sequence = Some(seq);
        }
        Ok(())
    }

    fn attachment_state(&self) -> SurfaceAttachmentState {
        self.attachment
    }

    fn graphics_profile(&self) -> GraphicsStackProfile {
        self.profile
    }
}
