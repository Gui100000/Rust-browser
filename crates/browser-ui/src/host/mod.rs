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
mod stub;
#[cfg(test)]
mod tests;

use std::fmt;

use browser_core::ViewportSize;
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::layout::Rect;

pub use self::bridge::HostBridgeState;
pub use self::stub::HeadlessStubUiHost;

/// Default maximum number of queued [`UiHostCommand`] entries retained by [`HostBridgeState`].
pub const DEFAULT_MAX_PENDING_COMMANDS: usize = 64;

/// Maximum permitted width or height in pixels for a CPU RGBA8 viewport frame (`4096px`).
///
/// Mirrors `web_engine::MAX_RENDER_DIMENSION` so oversized untrusted CPU RGBA frames are rejected
/// before allocating texture upload buffers.
pub const MAX_CPU_RGBA_DIMENSION: u32 = 4096;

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
    /// Attempted to present a CPU RGBA frame whose width or height exceeds
    /// [`MAX_CPU_RGBA_DIMENSION`].
    #[error(
        "CPU RGBA frame dimensions {width}x{height} exceed maximum allowed dimension {max_dimension}px"
    )]
    FrameDimensionsExceedLimit {
        /// Requested frame width in pixels.
        width: u32,
        /// Requested frame height in pixels.
        height: u32,
        /// Maximum permitted single edge in pixels ([`MAX_CPU_RGBA_DIMENSION`]).
        max_dimension: u32,
    },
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
