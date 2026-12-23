//! Bounded ping-pong RGBA8 pixel-buffer recycler and desktop runner helpers extracted from
//! [`super::runner`] to keep every module strictly under 1,000 production lines.

use std::fmt;
use std::sync::{Arc, Mutex, PoisonError};

use browser_core::ViewportSize;

use crate::host::{MAX_CPU_RGBA_DIMENSION, UiHostError};
#[cfg(not(any(target_os = "android", target_os = "ios")))]
use crate::shell::HeadlessUiShell;

#[cfg(not(any(target_os = "android", target_os = "ios")))]
use super::chrome::ChromeRenderResult;

/// Maximum number of reusable RGBA8 pixel buffers retained in [`RgbaBufferRecycler`] (ping-pong).
const MAX_RECYCLED_RGBA_BUFFERS: usize = 2;

/// Thread-safe (`Clone + Send + Sync`) bounded ping-pong recycler for owned `Vec<u8>` RGBA8 frame
/// buffers shared between off-thread scroll rasterizers and the main-thread `winit` event loop.
///
/// Workers call [`Self::take`] to acquire a previously allocated buffer, rasterize into it, and
/// move ownership into [`super::CpuRgbaFramePayload`] without cloning. After
/// [`crate::host::UiHost::present_frame`] completes, the main thread calls
/// [`super::CpuRgbaFramePayload::recycle_buffer`] to return the buffer to the pool.
#[derive(Clone, Default)]
pub struct RgbaBufferRecycler {
    buffers: Arc<Mutex<Vec<Vec<u8>>>>,
}

impl fmt::Debug for RgbaBufferRecycler {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let count = self.buffers.lock().map_or(0, |guard| guard.len());
        f.debug_struct("RgbaBufferRecycler")
            .field("available_buffers", &count)
            .finish()
    }
}

impl RgbaBufferRecycler {
    /// Creates an empty [`RgbaBufferRecycler`].
    #[must_use]
    pub fn new() -> Self {
        Self {
            buffers: Arc::new(Mutex::new(Vec::with_capacity(MAX_RECYCLED_RGBA_BUFFERS))),
        }
    }

    /// Takes a previously recycled RGBA8 buffer if available, or returns an empty `Vec<u8>`.
    #[must_use]
    pub fn take(&self) -> Vec<u8> {
        let mut guard = self.buffers.lock().unwrap_or_else(PoisonError::into_inner);
        guard.pop().unwrap_or_default()
    }

    /// Returns a completed RGBA8 buffer to the ping-pong pool for reuse on a subsequent frame.
    ///
    /// Empty-capacity buffers are ignored, and at most two buffers are retained so memory usage
    /// stays strictly bounded.
    pub fn recycle(&self, mut buffer: Vec<u8>) {
        if buffer.capacity() == 0 {
            return;
        }
        buffer.clear();
        let mut guard = self.buffers.lock().unwrap_or_else(PoisonError::into_inner);
        if guard.len() < MAX_RECYCLED_RGBA_BUFFERS {
            guard.push(buffer);
        }
    }

    /// Returns the number of recycled buffers currently waiting in the pool.
    #[must_use]
    pub fn available_count(&self) -> usize {
        self.buffers
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .len()
    }
}

/// Validates physical dimensions and RGBA8 byte length for a [`super::CpuRgbaFramePayload`].
pub(super) fn validate_cpu_rgba_dimensions(
    width: u32,
    height: u32,
    byte_len: usize,
) -> Result<(), UiHostError> {
    let expected = usize::try_from(width)
        .ok()
        .and_then(|w| usize::try_from(height).ok().and_then(|h| w.checked_mul(h)))
        .and_then(|px| px.checked_mul(4));
    if expected != Some(byte_len) {
        return Err(UiHostError::InvalidFramePayloadLength {
            expected: expected.unwrap_or(usize::MAX),
            actual: byte_len,
        });
    }
    if width > MAX_CPU_RGBA_DIMENSION || height > MAX_CPU_RGBA_DIMENSION {
        return Err(UiHostError::FrameDimensionsExceedLimit {
            width,
            height,
            max_dimension: MAX_CPU_RGBA_DIMENSION,
        });
    }
    Ok(())
}

/// Minimum logical window width enforced by the desktop window manager.
#[cfg(not(any(target_os = "android", target_os = "ios")))]
pub(crate) const MIN_DESKTOP_WINDOW_WIDTH: u32 = 320;
/// Minimum logical window height enforced by the desktop window manager.
#[cfg(not(any(target_os = "android", target_os = "ios")))]
pub(crate) const MIN_DESKTOP_WINDOW_HEIGHT: u32 = 240;

/// Builds the `winit 0.30` desktop [`winit::window::WindowAttributes`] for [`super::WgpuEguiUiHost`],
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
/// for a rendered frame: either high-level [`super::ChromeRenderAction`] items were emitted or the
/// live [`HeadlessUiShell`] queued one or more [`crate::ShellActionCommand`] items.
#[cfg(not(any(target_os = "android", target_os = "ios")))]
#[must_use]
pub(crate) fn should_dispatch_frame_actions(
    frame_result: &ChromeRenderResult,
    shell: &HeadlessUiShell,
) -> bool {
    !frame_result.actions.is_empty() || !shell.pending_shell_commands().is_empty()
}
