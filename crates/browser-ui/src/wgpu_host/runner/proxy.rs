//! Thread-safe [`WgpuHostProxy`] for delivering commands, CPU RGBA / GPU viewport frames, and
//! background wakeups into the main-thread desktop event loop.

use std::fmt;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use browser_core::ViewportSize;

use crate::host::{UiHostCommand, UiHostError};

use super::super::adapter_config::CpuRgbaFramePayload;
use super::super::rgba_recycle::{RgbaBufferRecycler, validate_cpu_rgba_dimensions};
#[cfg(not(any(target_os = "android", target_os = "ios")))]
use super::super::{GpuViewportFramePayload, WgpuHostEvent};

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
/// persistent main-thread [`super::super::WgpuEguiUiHost`] event loop.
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
    /// upload via [`crate::host::UiHost::present_frame`] (or records it when constructed via
    /// [`Self::recording`]).
    ///
    /// # Errors
    /// Returns [`UiHostError::FrameDimensionsExceedLimit`] if `width` or `height` exceeds
    /// [`crate::host::MAX_CPU_RGBA_DIMENSION`], [`UiHostError::InvalidFramePayloadLength`] if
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
        self.present_cpu_rgba_frame_with_recycler(
            viewport,
            width,
            height,
            rgba_bytes,
            frame_sequence,
            None,
        )
    }

    /// Forwards an owned CPU RGBA8 viewport frame together with an optional ping-pong
    /// [`RgbaBufferRecycler`] so the main-thread desktop event loop returns `rgba_bytes` to the
    /// worker immediately after [`crate::host::UiHost::present_frame`] completes.
    ///
    /// If dimension validation or event delivery fails, `rgba_bytes` is immediately returned to
    /// `recycler` before returning the error.
    ///
    /// # Errors
    /// Returns [`UiHostError::FrameDimensionsExceedLimit`],
    /// [`UiHostError::InvalidFramePayloadLength`], or [`UiHostError::HostShutDown`].
    pub fn present_cpu_rgba_frame_with_recycler(
        &self,
        viewport: ViewportSize,
        width: u32,
        height: u32,
        rgba_bytes: Vec<u8>,
        frame_sequence: Option<u64>,
        recycler: Option<RgbaBufferRecycler>,
    ) -> Result<(), UiHostError> {
        if let Err(err) = validate_cpu_rgba_dimensions(width, height, rgba_bytes.len()) {
            if let Some(pool) = recycler {
                pool.recycle(rgba_bytes);
            }
            return Err(err);
        }
        let payload = CpuRgbaFramePayload::new(
            viewport,
            width,
            height,
            rgba_bytes,
            frame_sequence,
            recycler,
        );
        match &self.inner {
            #[cfg(not(any(target_os = "android", target_os = "ios")))]
            WgpuHostProxyInner::EventLoop(proxy) => proxy
                .send_event(WgpuHostEvent::PresentCpuRgbaFrame(payload))
                .map_err(|err| {
                    if let WgpuHostEvent::PresentCpuRgbaFrame(rejected) = err.0 {
                        rejected.recycle_buffer();
                    }
                    UiHostError::HostShutDown
                }),
            WgpuHostProxyInner::Recording { frames, .. } => {
                let Ok(mut guard) = frames.lock() else {
                    payload.recycle_buffer();
                    return Err(UiHostError::HostShutDown);
                };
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
    /// [`super::DesktopLoopCallbackEvent::BackgroundWakeup`] so completed background work can be
    /// drained immediately (or increments the wakeup counter when constructed via
    /// [`Self::recording`]).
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
