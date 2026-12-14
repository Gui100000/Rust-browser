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

use std::collections::VecDeque;
use std::fmt;
use std::marker::PhantomData;
use std::rc::Rc;

use browser_core::{ExecutionMode, ViewportSize};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::layout::Rect;

/// Default maximum number of queued [`UiHostCommand`] entries retained by [`HostBridgeState`].
pub const DEFAULT_MAX_PENDING_COMMANDS: usize = 64;

/// Maximum number of [`DirtyRect`] entries expanded verbatim in [`FrameSurfaceUpdate`]'s
/// [`fmt::Debug`] output before truncating.
const MAX_DEBUG_DIRTY_RECTS: usize = 8;

/// Maximum number of recorded [`UiHostEvent`] entries retained by [`HeadlessStubUiHost`].
const MAX_STUB_RECORDED_EVENTS: usize = 256;

/// Sanitizes a display scale factor to `[1.0, 10.0]`, replacing non-finite values with `1.0`.
#[must_use]
fn sanitize_scale_factor(scale_factor: f32) -> f32 {
    if scale_factor.is_finite() {
        scale_factor.clamp(1.0, 10.0)
    } else {
        1.0
    }
}

/// Graphics and windowing stack profile backing a [`UiHost`] implementation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GraphicsStackProfile {
    /// Pure-Rust CPU-only rendering (`anyrender_vello_cpu` / headless tests and CLI sessions).
    #[default]
    HeadlessCpu,
    /// Unified desktop GPU stack (`wgpu 30` + `winit 0.30` + `egui 0.38` + `anyrender_vello`).
    UnifiedWgpu30Egui,
    /// Native mobile host shell (Android/iOS) embedding `browser-app` as a library.
    MobileNativeHost,
}

impl GraphicsStackProfile {
    /// Returns `true` when this profile uses a shared `wgpu` GPU device for composition.
    #[must_use]
    pub const fn uses_wgpu(&self) -> bool {
        matches!(self, Self::UnifiedWgpu30Egui)
    }

    /// Returns `true` when this profile requires a main-thread OS UI event loop
    /// (for example, `winit::EventLoop` on desktop or UIKit/Looper main thread on mobile).
    #[must_use]
    pub const fn requires_main_thread_event_loop(&self) -> bool {
        matches!(self, Self::UnifiedWgpu30Egui | Self::MobileNativeHost)
    }
}

/// Lifecycle state of a visible OS window or GPU presentation surface.
#[derive(Debug, Clone, Copy, PartialEq, Default, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum SurfaceAttachmentState {
    /// No visible window or GPU surface is attached (headless execution).
    #[default]
    Detached,
    /// A visible surface is currently attached with active viewport, scale factor, and stack.
    Attached {
        /// Active logical viewport dimensions in CSS pixels.
        viewport: ViewportSize,
        /// Sanitized display pixel density scale factor in `[1.0, 10.0]`.
        scale_factor: f32,
        /// Graphics stack profile driving this attached surface.
        stack: GraphicsStackProfile,
    },
}

impl SurfaceAttachmentState {
    /// Returns `true` when a visible surface is attached.
    #[must_use]
    pub const fn is_attached(&self) -> bool {
        matches!(self, Self::Attached { .. })
    }

    /// Returns `true` when no visible surface is attached.
    #[must_use]
    pub const fn is_detached(&self) -> bool {
        matches!(self, Self::Detached)
    }

    /// Returns the attached logical [`ViewportSize`], if any.
    #[must_use]
    pub const fn viewport(&self) -> Option<ViewportSize> {
        match *self {
            Self::Detached => None,
            Self::Attached { viewport, .. } => Some(viewport),
        }
    }

    /// Returns the active [`GraphicsStackProfile`], if a surface is attached.
    #[must_use]
    pub const fn stack(&self) -> Option<GraphicsStackProfile> {
        match *self {
            Self::Detached => None,
            Self::Attached { stack, .. } => Some(stack),
        }
    }
}

/// Axis-aligned dirty rectangle in logical CSS pixels indicating a region that requires redraw.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct DirtyRect {
    /// Horizontal origin in logical pixels from the left viewport edge.
    pub x: u32,
    /// Vertical origin in logical pixels from the top viewport edge.
    pub y: u32,
    /// Horizontal extent in logical pixels.
    pub width: u32,
    /// Vertical extent in logical pixels.
    pub height: u32,
}

impl DirtyRect {
    /// Creates a new [`DirtyRect`] from origin `(x, y)` and dimensions `(width, height)`.
    #[must_use]
    pub const fn new(x: u32, y: u32, width: u32, height: u32) -> Self {
        Self {
            x,
            y,
            width,
            height,
        }
    }

    /// Converts a layout [`Rect`] into a [`DirtyRect`].
    #[must_use]
    pub const fn from_rect(rect: Rect) -> Self {
        Self {
            x: rect.x,
            y: rect.y,
            width: rect.width,
            height: rect.height,
        }
    }

    /// Converts this [`DirtyRect`] into a layout [`Rect`].
    #[must_use]
    pub const fn to_rect(&self) -> Rect {
        Rect::new(self.x, self.y, self.width, self.height)
    }

    /// Returns `true` when either dimension is zero.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.width == 0 || self.height == 0
    }

    /// Clamps this dirty rectangle so it lies completely within `viewport`'s logical bounds.
    #[must_use]
    pub const fn clamped_to_viewport(&self, viewport: ViewportSize) -> Self {
        let clamped_x = if self.x > viewport.width {
            viewport.width
        } else {
            self.x
        };
        let clamped_y = if self.y > viewport.height {
            viewport.height
        } else {
            self.y
        };
        let max_w = viewport.width.saturating_sub(clamped_x);
        let max_h = viewport.height.saturating_sub(clamped_y);
        let clamped_w = if self.width > max_w {
            max_w
        } else {
            self.width
        };
        let clamped_h = if self.height > max_h {
            max_h
        } else {
            self.height
        };
        Self {
            x: clamped_x,
            y: clamped_y,
            width: clamped_w,
            height: clamped_h,
        }
    }
}

/// Opaque identifier referencing a zero-copy GPU texture registered on the shared `wgpu` device.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct TextureHandleId(pub u64);

impl TextureHandleId {
    /// Creates a new [`TextureHandleId`] wrapping a raw `u64` handle.
    #[must_use]
    pub const fn new(id: u64) -> Self {
        Self(id)
    }

    /// Returns the underlying raw `u64` texture identifier.
    #[must_use]
    pub const fn raw(self) -> u64 {
        self.0
    }
}

/// Borrowed frame payload reference supporting both zero-copy GPU textures and CPU RGBA buffers.
///
/// Its [`fmt::Debug`] implementation is intentionally bounded and **never** dumps raw pixel bytes.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum FramePayloadRef<'a> {
    /// Zero-copy GPU texture handle composed directly inside `egui-wgpu` on a shared `wgpu 30` device.
    GpuTexture(TextureHandleId),
    /// Tightly packed 8-bit RGBA8 CPU pixel buffer (`width * height * 4` bytes).
    CpuRgba {
        /// Frame width in physical pixels.
        width: u32,
        /// Frame height in physical pixels.
        height: u32,
        /// Borrowed RGBA8 pixel bytes.
        rgba_bytes: &'a [u8],
    },
}

impl<'a> FramePayloadRef<'a> {
    /// Returns `true` when this payload represents a zero-copy GPU texture handle.
    #[must_use]
    pub const fn is_gpu_zero_copy(&self) -> bool {
        matches!(self, Self::GpuTexture(_))
    }

    /// Returns the byte length of the borrowed CPU buffer, or `0` for GPU texture handles.
    #[must_use]
    pub const fn byte_len(&self) -> usize {
        match *self {
            Self::GpuTexture(_) => 0,
            Self::CpuRgba { rgba_bytes, .. } => rgba_bytes.len(),
        }
    }

    /// Computes the expected RGBA8 byte length (`width * height * 4`) for CPU buffers,
    /// returning `None` on arithmetic overflow or for GPU texture handles.
    #[must_use]
    pub fn expected_rgba_byte_len(&self) -> Option<usize> {
        match *self {
            Self::GpuTexture(_) => None,
            Self::CpuRgba { width, height, .. } => usize::try_from(width)
                .ok()?
                .checked_mul(usize::try_from(height).ok()?)?
                .checked_mul(4),
        }
    }

    /// Returns `true` when GPU handles are provided or when a CPU RGBA buffer's length
    /// matches `width * height * 4` without overflow.
    #[must_use]
    pub fn has_valid_byte_len(&self) -> bool {
        match *self {
            Self::GpuTexture(_) => true,
            Self::CpuRgba { rgba_bytes, .. } => self
                .expected_rgba_byte_len()
                .is_some_and(|expected| rgba_bytes.len() == expected),
        }
    }
}

impl fmt::Debug for FramePayloadRef<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::GpuTexture(handle) => f.debug_tuple("GpuTexture").field(&handle).finish(),
            Self::CpuRgba {
                width,
                height,
                rgba_bytes,
            } => f
                .debug_struct("CpuRgba")
                .field("width", &width)
                .field("height", &height)
                .field("byte_len", &rgba_bytes.len())
                .finish(),
        }
    }
}

/// Frame presentation descriptor sent to a [`UiHost`] implementation.
///
/// Carries logical viewport bounds, optional dirty rectangles (empty means full-surface redraw),
/// an optional monotonic frame sequence number, and either a zero-copy GPU texture handle or a
/// borrowed CPU RGBA8 buffer via [`FramePayloadRef`].
///
/// Its [`fmt::Debug`] implementation is bounded and never dumps raw pixel buffers.
#[derive(Clone, PartialEq)]
pub struct FrameSurfaceUpdate<'a> {
    /// Logical viewport bounds for this frame.
    pub viewport: ViewportSize,
    /// Optional dirty regions in logical pixels; empty indicates a full-surface redraw.
    pub dirty_rects: Vec<DirtyRect>,
    /// Optional monotonically increasing frame sequence number.
    pub frame_sequence: Option<u64>,
    /// Frame payload transport (zero-copy GPU texture handle or borrowed CPU RGBA buffer).
    pub payload: FramePayloadRef<'a>,
}

impl<'a> FrameSurfaceUpdate<'a> {
    /// Builds a [`FrameSurfaceUpdate`] backed by a zero-copy GPU [`TextureHandleId`].
    #[must_use]
    pub fn gpu_texture(
        viewport: ViewportSize,
        texture: TextureHandleId,
        dirty_rects: Vec<DirtyRect>,
        frame_sequence: Option<u64>,
    ) -> Self {
        Self {
            viewport,
            dirty_rects,
            frame_sequence,
            payload: FramePayloadRef::GpuTexture(texture),
        }
    }

    /// Builds a [`FrameSurfaceUpdate`] backed by a borrowed CPU RGBA8 pixel buffer.
    #[must_use]
    pub fn cpu_rgba(
        viewport: ViewportSize,
        width: u32,
        height: u32,
        rgba_bytes: &'a [u8],
        dirty_rects: Vec<DirtyRect>,
        frame_sequence: Option<u64>,
    ) -> Self {
        Self {
            viewport,
            dirty_rects,
            frame_sequence,
            payload: FramePayloadRef::CpuRgba {
                width,
                height,
                rgba_bytes,
            },
        }
    }

    /// Returns `true` when no dirty sub-rectangles were specified, indicating a full redraw.
    #[must_use]
    pub fn is_full_redraw(&self) -> bool {
        self.dirty_rects.is_empty()
    }
}

impl fmt::Debug for FrameSurfaceUpdate<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut s = f.debug_struct("FrameSurfaceUpdate");
        s.field("viewport", &self.viewport);
        if self.dirty_rects.len() <= MAX_DEBUG_DIRTY_RECTS {
            s.field("dirty_rects", &self.dirty_rects);
        } else {
            s.field("dirty_rects_count", &self.dirty_rects.len());
            s.field(
                "dirty_rects_preview",
                &&self.dirty_rects[..MAX_DEBUG_DIRTY_RECTS],
            );
        }
        s.field("frame_sequence", &self.frame_sequence)
            .field("payload", &self.payload)
            .finish()
    }
}

/// Commands queued from thread-safe application/shell state to the main-thread [`UiHost`].
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(tag = "command", rename_all = "snake_case")]
pub enum UiHostCommand {
    /// Attach a visible window/GPU surface for the requested viewport and graphics stack.
    AttachSurface {
        /// Logical viewport dimensions for the newly attached surface.
        viewport: ViewportSize,
        /// Graphics stack profile to activate on the host.
        stack: GraphicsStackProfile,
    },
    /// Detach the active visible surface and return to headless execution without exiting.
    DetachSurface,
    /// Request an explicit redraw of the currently attached surface.
    RequestRedraw,
    /// Update the logical viewport dimensions (and scale factor) of the attached surface.
    UpdateViewport {
        /// Updated logical viewport dimensions.
        viewport: ViewportSize,
    },
    /// Shut down the persistent main-thread host event loop.
    Shutdown,
}

/// Lifecycle and windowing events emitted by a main-thread [`UiHost`] back to [`HostBridgeState`].
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum UiHostEvent {
    /// A visible surface was attached or reconfigured on the host.
    SurfaceAttached {
        /// Active logical viewport dimensions.
        viewport: ViewportSize,
        /// Sanitized display pixel density scale factor in `[1.0, 10.0]`.
        scale_factor: f32,
        /// Graphics stack profile driving the attached surface.
        stack: GraphicsStackProfile,
    },
    /// The visible surface was detached, returning the session to headless execution.
    SurfaceDetached,
    /// The OS windowing system requested a redraw of the attached surface.
    RedrawRequested,
    /// The display pixel density scale factor changed (for example, moving across monitors).
    ScaleFactorChanged {
        /// Updated sanitized display scale factor in `[1.0, 10.0]`.
        scale_factor: f32,
    },
    /// The user or OS requested closing the host window.
    WindowCloseRequested,
}

/// Errors returned by [`UiHost`] and [`HostBridgeState`] operations.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum UiHostError {
    /// Attempted to present a frame while no surface is attached.
    #[error("cannot present frame while surface is detached")]
    SurfaceDetached,
    /// Attempted to present a CPU RGBA frame whose byte length does not match `width * height * 4`.
    #[error("invalid CPU RGBA frame payload length: expected {expected} bytes, got {actual}")]
    InvalidFramePayloadLength {
        /// Expected byte length (`width * height * 4`), or `usize::MAX` on dimension overflow.
        expected: usize,
        /// Actual byte length supplied by the caller.
        actual: usize,
    },
    /// Attempted an operation after the host event loop has shut down.
    #[error("UI host event loop has already shut down")]
    HostShutDown,
    /// Attempted to enqueue a [`UiHostCommand`] when [`HostBridgeState`]'s bounded queue is full.
    #[error("host command queue is full (capacity: {capacity})")]
    CommandQueueFull {
        /// Configured maximum number of pending commands.
        capacity: usize,
    },
}

/// Main-thread-only UI host boundary for OS windowing and GPU surface presentation.
///
/// # Why `UiHost` is intentionally **not** `Send + Sync`
///
/// Unlike [`crate::UiShell`] and [`HostBridgeState`], `UiHost` deliberately omits `Send + Sync`
/// bounds. In `winit` (`0.30` and `0.31-beta`), `winit::EventLoop` is `!Send + !Sync`, must be
/// created and driven on the process main thread, and can only be constructed **once** per
/// process. Keeping `UiHost` main-thread-only allows a single persistent event loop to
/// repeatedly execute `attach_surface` -> `detach_surface` -> `attach_surface` cycles for
/// `Headless <-> Gui` hot-swap without panicking or tearing down the OS loop.
pub trait UiHost {
    /// Attaches (or reconfigures) a visible presentation surface for `viewport`.
    fn attach_surface(&mut self, viewport: ViewportSize) -> Result<UiHostEvent, UiHostError>;

    /// Detaches the active visible surface while keeping the underlying host loop alive.
    fn detach_surface(&mut self) -> Result<UiHostEvent, UiHostError>;

    /// Presents a [`FrameSurfaceUpdate`] onto the currently attached surface.
    fn present_frame(&mut self, update: &FrameSurfaceUpdate<'_>) -> Result<(), UiHostError>;

    /// Returns the host's current [`SurfaceAttachmentState`].
    fn attachment_state(&self) -> SurfaceAttachmentState;

    /// Returns the [`GraphicsStackProfile`] configured for this host.
    fn graphics_profile(&self) -> GraphicsStackProfile;
}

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

/// Thread-safe (`Send + Sync`) state bridge between [`crate::UiShell`] / `BrowserApp`
/// and the main-thread-only [`UiHost`].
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

    /// Enqueues a [`UiHostCommand`] for the main-thread [`UiHost`], failing closed with
    /// [`UiHostError::CommandQueueFull`] when the bounded queue is at capacity or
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

    /// Applies a [`UiHostEvent`] emitted by the main-thread [`UiHost`], updating attachment
    /// state and `Headless <-> Gui` transition counters.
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

#[cfg(test)]
mod tests {
    use super::*;

    fn assert_send_sync<T: Send + Sync>() {}

    #[test]
    fn host_bridge_state_is_send_and_sync() {
        assert_send_sync::<HostBridgeState>();
        assert_send_sync::<GraphicsStackProfile>();
        assert_send_sync::<SurfaceAttachmentState>();
        assert_send_sync::<DirtyRect>();
        assert_send_sync::<TextureHandleId>();
        assert_send_sync::<UiHostCommand>();
        assert_send_sync::<UiHostEvent>();
        assert_send_sync::<UiHostError>();
    }

    #[test]
    fn graphics_stack_profile_metadata_matches_architecture() {
        assert!(!GraphicsStackProfile::HeadlessCpu.uses_wgpu());
        assert!(!GraphicsStackProfile::HeadlessCpu.requires_main_thread_event_loop());

        assert!(GraphicsStackProfile::UnifiedWgpu30Egui.uses_wgpu());
        assert!(GraphicsStackProfile::UnifiedWgpu30Egui.requires_main_thread_event_loop());

        assert!(!GraphicsStackProfile::MobileNativeHost.uses_wgpu());
        assert!(GraphicsStackProfile::MobileNativeHost.requires_main_thread_event_loop());
    }

    #[test]
    fn repeated_headless_gui_hot_swap_cycles_reuse_single_event_loop() {
        let mut bridge = HostBridgeState::new(GraphicsStackProfile::UnifiedWgpu30Egui);
        let mut host = HeadlessStubUiHost::with_profile(GraphicsStackProfile::UnifiedWgpu30Egui);
        let desktop = ViewportSize::new(1440, 900, 2.0);
        let compact = ViewportSize::new(390, 844, 3.0);

        for cycle in 1..=5_u64 {
            let vp = if cycle % 2 == 1 { desktop } else { compact };

            // Headless -> Gui
            assert!(
                bridge
                    .request_mode_transition(ExecutionMode::Gui, vp)
                    .unwrap()
            );
            // Redundant Gui transition request while still Detached is allowed only once attached.
            for cmd in bridge.drain_commands() {
                if let Some(event) = host.apply_command(cmd).unwrap() {
                    bridge.apply_event(event);
                }
            }
            assert!(host.attachment_state().is_attached());
            assert_eq!(host.attachment_state().viewport(), Some(vp));
            assert_eq!(
                host.attachment_state().stack(),
                Some(GraphicsStackProfile::UnifiedWgpu30Egui)
            );
            assert_eq!(bridge.headless_to_gui_transitions(), cycle);

            // Already in Gui: request_mode_transition returns Ok(false).
            assert!(
                !bridge
                    .request_mode_transition(ExecutionMode::Gui, vp)
                    .unwrap()
            );

            // Present a zero-copy GPU texture frame.
            let update = FrameSurfaceUpdate::gpu_texture(
                vp,
                TextureHandleId::new(100 + cycle),
                vec![DirtyRect::new(0, 0, vp.width, vp.height)],
                Some(cycle),
            );
            host.present_frame(&update).unwrap();
            assert_eq!(host.presented_frames(), cycle);
            assert_eq!(host.last_frame_sequence(), Some(cycle));

            // Gui -> Headless
            assert!(
                bridge
                    .request_mode_transition(ExecutionMode::Headless, vp)
                    .unwrap()
            );
            for cmd in bridge.drain_commands() {
                if let Some(event) = host.apply_command(cmd).unwrap() {
                    bridge.apply_event(event);
                }
            }
            assert!(host.attachment_state().is_detached());
            assert_eq!(bridge.gui_to_headless_transitions(), cycle);
            assert_eq!(host.event_loop_generation(), 1);
        }

        assert_eq!(host.attach_count(), 5);
        assert_eq!(host.detach_count(), 5);
        assert_eq!(bridge.total_mode_transitions(), 10);
        assert_eq!(host.event_loop_generation(), 1);
    }

    #[test]
    fn host_bridge_command_queue_is_strictly_bounded() {
        let mut bridge =
            HostBridgeState::with_command_capacity(GraphicsStackProfile::HeadlessCpu, 3);
        assert_eq!(bridge.max_pending_commands(), 3);

        bridge
            .enqueue_command(UiHostCommand::RequestRedraw)
            .unwrap();
        bridge
            .enqueue_command(UiHostCommand::RequestRedraw)
            .unwrap();
        bridge
            .enqueue_command(UiHostCommand::RequestRedraw)
            .unwrap();
        assert_eq!(bridge.pending_command_len(), 3);

        let err = bridge
            .enqueue_command(UiHostCommand::RequestRedraw)
            .unwrap_err();
        assert_eq!(err, UiHostError::CommandQueueFull { capacity: 3 });

        let drained = bridge.drain_commands();
        assert_eq!(drained.len(), 3);
        assert_eq!(bridge.pending_command_len(), 0);

        // Zero capacity is clamped to at least 1.
        let zero_cap = HostBridgeState::with_command_capacity(GraphicsStackProfile::HeadlessCpu, 0);
        assert_eq!(zero_cap.max_pending_commands(), 1);
    }

    #[test]
    fn shutdown_prevents_further_commands_and_frame_presentation() {
        let mut bridge = HostBridgeState::new(GraphicsStackProfile::HeadlessCpu);
        let mut host = HeadlessStubUiHost::new();
        let viewport = ViewportSize::new(800, 600, 1.0);

        let attach_event = host.attach_surface(viewport).unwrap();
        bridge.apply_event(attach_event);

        bridge.enqueue_command(UiHostCommand::Shutdown).unwrap();
        assert!(bridge.is_shut_down());
        assert_eq!(
            bridge.enqueue_command(UiHostCommand::RequestRedraw),
            Err(UiHostError::HostShutDown)
        );

        for cmd in bridge.drain_commands() {
            if let Some(event) = host.apply_command(cmd).unwrap() {
                bridge.apply_event(event);
            }
        }
        assert!(host.is_shut_down());
        assert!(host.attachment_state().is_detached());
        assert_eq!(bridge.gui_to_headless_transitions(), 1);

        let frame =
            FrameSurfaceUpdate::gpu_texture(viewport, TextureHandleId::new(1), vec![], None);
        assert_eq!(host.present_frame(&frame), Err(UiHostError::HostShutDown));
        assert_eq!(
            host.attach_surface(viewport),
            Err(UiHostError::HostShutDown)
        );
    }

    #[test]
    fn frame_surface_update_validates_cpu_rgba_and_bounds_debug_output() {
        let mut host = HeadlessStubUiHost::new();
        let viewport = ViewportSize::new(64, 64, 1.0);

        // Presenting while detached fails cleanly.
        let valid_pixels = vec![0xAA_u8; 64 * 64 * 4];
        let update = FrameSurfaceUpdate::cpu_rgba(
            viewport,
            64,
            64,
            &valid_pixels,
            vec![DirtyRect::new(0, 0, 32, 32)],
            Some(7),
        );
        assert_eq!(
            host.present_frame(&update),
            Err(UiHostError::SurfaceDetached)
        );

        // Attach and present valid CPU RGBA buffer.
        host.attach_surface(viewport).unwrap();
        host.present_frame(&update).unwrap();
        assert_eq!(host.presented_frames(), 1);
        assert_eq!(host.last_frame_sequence(), Some(7));

        // Bounded Debug must report byte_len without dumping raw pixel bytes (0xAA = 170).
        let debug_str = format!("{update:?}");
        assert!(debug_str.contains("byte_len: 16384"));
        assert!(!debug_str.contains("170, 170, 170"));

        // Invalid CPU RGBA buffer length is rejected.
        let short_pixels = vec![0_u8; 16];
        let invalid = FrameSurfaceUpdate::cpu_rgba(viewport, 64, 64, &short_pixels, vec![], None);
        assert_eq!(
            host.present_frame(&invalid),
            Err(UiHostError::InvalidFramePayloadLength {
                expected: 16384,
                actual: 16,
            })
        );

        // Many dirty rects are truncated in Debug output.
        let many_rects: Vec<DirtyRect> = (0..20).map(|i| DirtyRect::new(i, 0, 1, 1)).collect();
        let many_update =
            FrameSurfaceUpdate::gpu_texture(viewport, TextureHandleId::new(9), many_rects, None);
        let many_debug = format!("{many_update:?}");
        assert!(many_debug.contains("dirty_rects_count: 20"));
    }

    #[test]
    fn dirty_rect_clamps_to_viewport_and_converts_with_layout_rect() {
        let vp = ViewportSize::new(800, 600, 1.0);
        let overflow = DirtyRect::new(750, 580, 200, 100);
        assert_eq!(
            overflow.clamped_to_viewport(vp),
            DirtyRect::new(750, 580, 50, 20)
        );

        let outside = DirtyRect::new(1000, 700, 50, 50);
        let clamped_outside = outside.clamped_to_viewport(vp);
        assert!(clamped_outside.is_empty());

        let layout_rect = Rect::new(10, 20, 300, 400);
        assert_eq!(DirtyRect::from_rect(layout_rect).to_rect(), layout_rect);
    }

    #[test]
    fn scale_factor_and_window_close_events_update_bridge_state() {
        let mut bridge = HostBridgeState::new(GraphicsStackProfile::UnifiedWgpu30Egui);
        let mut host = HeadlessStubUiHost::with_profile(GraphicsStackProfile::UnifiedWgpu30Egui);
        let viewport = ViewportSize::new(1280, 720, 1.0);

        let attached = host.attach_surface(viewport).unwrap();
        bridge.apply_event(attached);

        // Viewport update with scale change emits ScaleFactorChanged.
        let event = host
            .apply_command(UiHostCommand::UpdateViewport {
                viewport: ViewportSize::new(1280, 720, 2.0),
            })
            .unwrap()
            .expect("scale factor change should emit event");
        assert_eq!(event, UiHostEvent::ScaleFactorChanged { scale_factor: 2.0 });
        bridge.apply_event(event);

        assert_eq!(
            bridge.attachment_state(),
            SurfaceAttachmentState::Attached {
                viewport: ViewportSize::new(1280, 720, 2.0),
                scale_factor: 2.0,
                stack: GraphicsStackProfile::UnifiedWgpu30Egui,
            }
        );

        bridge.apply_event(UiHostEvent::RedrawRequested);
        assert_eq!(bridge.redraw_requests_received(), 1);

        bridge.apply_event(UiHostEvent::WindowCloseRequested);
        assert!(bridge.window_close_requested());

        // Non-finite scale factor is sanitized to 1.0.
        bridge.apply_event(UiHostEvent::ScaleFactorChanged {
            scale_factor: f32::NAN,
        });
        assert_eq!(
            bridge.attachment_state().viewport().map(|v| v.scale_factor),
            Some(1.0)
        );
    }
}
