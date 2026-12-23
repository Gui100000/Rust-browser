//! GPU adapter planning, configuration, diagnostics, error, and event types for [`super::WgpuEguiUiHost`].

use std::fmt;

use browser_core::ViewportSize;
use thiserror::Error;

#[cfg(not(any(target_os = "android", target_os = "ios")))]
use crate::host::UiHostCommand;
use crate::host::{GraphicsStackProfile, UiHostError};

use super::rgba_recycle::RgbaBufferRecycler;

/// Owned CPU RGBA8 frame payload forwarded through [`super::WgpuHostProxy`] to
/// [`crate::host::UiHost::present_frame`].
///
/// Its [`fmt::Debug`] implementation is bounded and never dumps raw pixel bytes.
pub struct CpuRgbaFramePayload {
    /// Logical viewport dimensions for this frame.
    pub viewport: ViewportSize,
    /// Frame width in physical pixels.
    pub width: u32,
    /// Frame height in physical pixels.
    pub height: u32,
    /// Tightly packed RGBA8 pixel bytes (`width * height * 4`).
    pub rgba_bytes: Vec<u8>,
    /// Optional monotonically increasing frame sequence number.
    pub frame_sequence: Option<u64>,
    recycler: Option<RgbaBufferRecycler>,
}

impl CpuRgbaFramePayload {
    pub(super) const fn new(
        viewport: ViewportSize,
        width: u32,
        height: u32,
        rgba_bytes: Vec<u8>,
        frame_sequence: Option<u64>,
        recycler: Option<RgbaBufferRecycler>,
    ) -> Self {
        Self {
            viewport,
            width,
            height,
            rgba_bytes,
            frame_sequence,
            recycler,
        }
    }

    /// Returns the owned `rgba_bytes` buffer to its originating [`RgbaBufferRecycler`] (if
    /// attached) after presentation completes, enabling zero-clone ping-pong buffer reuse.
    pub fn recycle_buffer(self) {
        if let Some(recycler) = self.recycler {
            recycler.recycle(self.rgba_bytes);
        }
    }
}

impl Clone for CpuRgbaFramePayload {
    fn clone(&self) -> Self {
        Self {
            viewport: self.viewport,
            width: self.width,
            height: self.height,
            rgba_bytes: self.rgba_bytes.clone(),
            frame_sequence: self.frame_sequence,
            recycler: None,
        }
    }
}

impl PartialEq for CpuRgbaFramePayload {
    fn eq(&self, other: &Self) -> bool {
        self.viewport == other.viewport
            && self.width == other.width
            && self.height == other.height
            && self.rgba_bytes == other.rgba_bytes
            && self.frame_sequence == other.frame_sequence
    }
}

impl fmt::Debug for CpuRgbaFramePayload {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CpuRgbaFramePayload")
            .field("viewport", &self.viewport)
            .field("width", &self.width)
            .field("height", &self.height)
            .field("byte_len", &self.rgba_bytes.len())
            .field("frame_sequence", &self.frame_sequence)
            .finish()
    }
}

/// Sanitizes a display scale factor into `[1.0, 10.0]`, replacing non-finite values with `1.0`.
#[must_use]
pub(crate) fn sanitize_scale_factor(scale_factor: f32) -> f32 {
    if scale_factor.is_finite() {
        scale_factor.clamp(1.0, 10.0)
    } else {
        1.0
    }
}

/// Configuration for constructing a [`super::WgpuEguiUiHost`] desktop window and GPU surface.
#[derive(Debug, Clone, PartialEq)]
pub struct WgpuHostConfig {
    /// Native OS window title bar text.
    pub window_title: String,
    /// Initial logical viewport dimensions in CSS pixels.
    pub initial_viewport: ViewportSize,
    /// Whether vertical sync (`wgpu::PresentMode::Fifo`) is preferred over low-latency tearing.
    pub prefer_vsync: bool,
    /// Graphics stack profile advertised by [`crate::host::UiHost::graphics_profile`].
    pub graphics_profile: GraphicsStackProfile,
    /// Preferred GPU power tier tried first when `WGPU_POWER_PREF` is not set.
    pub power_preference: wgpu::PowerPreference,
    /// Whether to fall back to a software rasterizer (such as WARP or Mesa `llvmpipe`) if no
    /// compatible hardware GPU adapter is available.
    pub allow_software_fallback: bool,
}

impl Default for WgpuHostConfig {
    fn default() -> Self {
        Self {
            window_title: "Rust-browser".to_owned(),
            initial_viewport: ViewportSize::new(1280, 800, 1.0),
            prefer_vsync: true,
            graphics_profile: GraphicsStackProfile::UnifiedWgpu30Egui,
            power_preference: wgpu::PowerPreference::LowPower,
            allow_software_fallback: true,
        }
    }
}

/// Planned `wgpu` adapter request candidate evaluated in priority order during desktop startup.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AdapterCandidate {
    /// Requested GPU power preference for this tier.
    pub power_preference: wgpu::PowerPreference,
    /// Whether to request a software/fallback adapter (such as Microsoft WARP or Mesa `llvmpipe`).
    pub force_fallback_adapter: bool,
}

impl AdapterCandidate {
    /// Returns a plain-language label describing this adapter candidate tier.
    #[must_use]
    pub const fn plain_language_label(self) -> &'static str {
        if self.force_fallback_adapter {
            "software fallback rasterizer"
        } else {
            match self.power_preference {
                wgpu::PowerPreference::LowPower => "low-power hardware GPU",
                wgpu::PowerPreference::HighPerformance => "high-performance hardware GPU",
                wgpu::PowerPreference::None => "default hardware GPU",
            }
        }
    }
}

/// Builds the ordered list of `wgpu` adapter candidates for `config` given an explicit optional
/// `WGPU_POWER_PREF` override.
///
/// Order of candidates:
/// 1. `env_power_preference` if provided, otherwise `config.power_preference`, with hardware
///    rendering (`force_fallback_adapter: false`).
/// 2. Alternate hardware preference(s) so discrete-only or integrated-only hosts still initialize.
/// 3. Software fallback rasterizer (`force_fallback_adapter: true`) when
///    `config.allow_software_fallback` is enabled.
#[must_use]
pub fn plan_adapter_candidates_with_env(
    config: &WgpuHostConfig,
    env_power_preference: Option<wgpu::PowerPreference>,
) -> Vec<AdapterCandidate> {
    let mut candidates = Vec::with_capacity(4);
    let primary = env_power_preference.unwrap_or(config.power_preference);
    candidates.push(AdapterCandidate {
        power_preference: primary,
        force_fallback_adapter: false,
    });

    let secondary_order: &[wgpu::PowerPreference] = match primary {
        wgpu::PowerPreference::LowPower => &[wgpu::PowerPreference::HighPerformance],
        wgpu::PowerPreference::HighPerformance => &[wgpu::PowerPreference::LowPower],
        wgpu::PowerPreference::None => match config.power_preference {
            wgpu::PowerPreference::HighPerformance => &[
                wgpu::PowerPreference::HighPerformance,
                wgpu::PowerPreference::LowPower,
            ],
            wgpu::PowerPreference::LowPower | wgpu::PowerPreference::None => &[
                wgpu::PowerPreference::LowPower,
                wgpu::PowerPreference::HighPerformance,
            ],
        },
    };

    for &pref in secondary_order {
        if !candidates.iter().any(|candidate| {
            !candidate.force_fallback_adapter && candidate.power_preference == pref
        }) {
            candidates.push(AdapterCandidate {
                power_preference: pref,
                force_fallback_adapter: false,
            });
        }
    }

    if config.allow_software_fallback {
        candidates.push(AdapterCandidate {
            power_preference: wgpu::PowerPreference::None,
            force_fallback_adapter: true,
        });
    }

    candidates
}

/// Builds the ordered list of `wgpu` adapter candidates for `config`, checking
/// `wgpu::PowerPreference::from_env()` (`WGPU_POWER_PREF`) first.
#[must_use]
pub fn plan_adapter_candidates(config: &WgpuHostConfig) -> Vec<AdapterCandidate> {
    plan_adapter_candidates_with_env(config, wgpu::PowerPreference::from_env())
}

/// Formats a plain-language diagnostic explaining which adapter tiers were attempted, whether
/// software fallback was attempted, and actionable recovery options.
#[must_use]
pub fn format_adapter_unavailable_diagnostic(
    candidates: &[AdapterCandidate],
    allow_software_fallback: bool,
) -> String {
    let tiers = if candidates.is_empty() {
        "none".to_owned()
    } else {
        candidates
            .iter()
            .map(|candidate| candidate.plain_language_label())
            .collect::<Vec<_>>()
            .join(", ")
    };

    let software_attempted = allow_software_fallback
        || candidates
            .iter()
            .any(|candidate| candidate.force_fallback_adapter);
    let fallback_note = if software_attempted {
        "Software fallback was attempted, but no compatible rasterizer was found."
    } else {
        "Software fallback was disabled and not attempted."
    };

    format!(
        "Tried adapter tiers: {tiers}. {fallback_note} \
         Try running with --headless for Headless Grounding mode, --dry-run to validate startup, \
         or override GPU selection with WGPU_BACKEND (e.g., vulkan, gl, dx12, metal) and \
         WGPU_POWER_PREF (low, high, none)."
    )
}

/// Errors returned during native `winit` / `wgpu 30` desktop host initialization or presentation.
#[derive(Debug, Error)]
pub enum WgpuHostError {
    /// Failed to create the single-use `winit::EventLoop`.
    #[error("failed to create winit event loop: {0}")]
    EventLoopCreation(String),
    /// Failed to create the native OS window.
    #[error("failed to create native desktop window: {0}")]
    WindowCreation(String),
    /// Failed to create the `wgpu 30` presentation surface for the window.
    #[error("failed to create wgpu surface: {0}")]
    SurfaceCreation(String),
    /// No compatible `wgpu 30` GPU adapter was found on this system.
    #[error("no compatible wgpu GPU adapter available: {0}")]
    AdapterUnavailable(String),
    /// Failed to acquire a logical `wgpu::Device` and `wgpu::Queue`.
    #[error("failed to request wgpu device: {0}")]
    DeviceRequest(String),
    /// Failed to acquire the next swapchain surface texture for rendering.
    #[error("failed to acquire next wgpu surface texture: {0}")]
    SurfaceAcquire(String),
    /// Underlying [`UiHostError`] returned by host lifecycle validation.
    #[error(transparent)]
    Host(#[from] UiHostError),
}

/// Type-erased main-thread GPU viewport render callback invoked with the live `wgpu 30`
/// `(device, queue, target_view, width, height, surface_generation)`.
#[cfg(not(any(target_os = "android", target_os = "ios")))]
pub type GpuViewportRenderFn = Box<
    dyn FnOnce(&wgpu::Device, &wgpu::Queue, &wgpu::TextureView, u32, u32, u64) -> Result<(), String>
        + Send,
>;

/// Type-erased CPU RGBA8 fallback rasterizer returning `(width, height, rgba_bytes)` whenever
/// no live GPU surface is attached or GPU rendering fails.
#[cfg(not(any(target_os = "android", target_os = "ios")))]
pub type CpuRgbaFallbackFn = Box<dyn FnOnce() -> (u32, u32, Vec<u8>) + Send>;

/// Deferred GPU viewport frame payload forwarded through [`super::WgpuHostProxy`] to
/// [`super::WgpuEguiUiHost::render_offscreen_gpu_viewport`], with automatic CPU RGBA8 fallback.
#[cfg(not(any(target_os = "android", target_os = "ios")))]
pub struct GpuViewportFramePayload {
    /// Logical viewport dimensions for this frame.
    pub viewport: ViewportSize,
    /// Target offscreen texture width in physical pixels.
    pub width: u32,
    /// Target offscreen texture height in physical pixels.
    pub height: u32,
    /// Optional monotonically increasing frame sequence number.
    pub frame_sequence: Option<u64>,
    /// Main-thread GPU scene renderer invoked when a live `wgpu 30` surface is attached.
    pub render_gpu: GpuViewportRenderFn,
    /// CPU RGBA8 fallback rasterizer invoked if the GPU path is unavailable or returns an error.
    pub fallback_cpu_rgba: CpuRgbaFallbackFn,
}

#[cfg(not(any(target_os = "android", target_os = "ios")))]
impl std::fmt::Debug for GpuViewportFramePayload {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GpuViewportFramePayload")
            .field("viewport", &self.viewport)
            .field("width", &self.width)
            .field("height", &self.height)
            .field("frame_sequence", &self.frame_sequence)
            .finish_non_exhaustive()
    }
}

/// Custom user event delivered into the persistent `winit::EventLoop<WgpuHostEvent>`.
#[cfg(not(any(target_os = "android", target_os = "ios")))]
#[derive(Debug)]
pub enum WgpuHostEvent {
    /// Host lifecycle command queued from thread-safe [`crate::HostBridgeState`].
    UiCommand(UiHostCommand),
    /// Owned CPU RGBA8 viewport frame queued for upload via [`crate::host::UiHost::present_frame`].
    PresentCpuRgbaFrame(CpuRgbaFramePayload),
    /// Deferred GPU viewport frame queued for offscreen `wgpu::Texture` rendering with CPU fallback.
    PresentGpuViewportFrame(GpuViewportFramePayload),
    /// OS assistive-technology event emitted by `accesskit_winit::Adapter`.
    AccessKit(accesskit_winit::Event),
    /// Lightweight wakeup signaling that a background worker completed work for the main thread.
    AppWakeup,
}

#[cfg(not(any(target_os = "android", target_os = "ios")))]
impl From<accesskit_winit::Event> for WgpuHostEvent {
    fn from(event: accesskit_winit::Event) -> Self {
        Self::AccessKit(event)
    }
}
