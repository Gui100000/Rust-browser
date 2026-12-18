//! Main-thread `wgpu 30` + `egui 0.38` + `winit 0.30` + `AccessKit 0.25` desktop [`UiHost`].
//!
//! Implements ADR 0004's Phase 4 desktop host architecture:
//!
//! - [`WgpuEguiUiHost`] is intentionally `!Send + !Sync` so it lives exclusively on the process
//!   main thread alongside the single-use `winit::EventLoop` (`event_loop_generation() == 1`).
//! - Repeated `Headless <-> Gui` hot-swap transitions attach and detach the `wgpu` surface
//!   without ever constructing a second `winit::EventLoop`.
//! - Supports both [`FramePayloadRef::GpuTexture`] zero-copy composition via `egui-wgpu` and
//!   [`FramePayloadRef::CpuRgba`] upload fallback.
//! - Wires [`crate::AccessKitBridge`] into [`DesktopAccessKitAdapter`] (`accesskit_winit::Adapter`
//!   on desktop platforms) so live `TreeUpdate` payloads forward when attached and stop cleanly
//!   when detached.

/// AccessKit desktop adapter wiring for [`crate::AccessKitBridge`] and `accesskit_winit`.
pub mod accessibility;
/// Desktop multi-pane `egui 0.38` chrome renderer driven from [`crate::HeadlessUiShell`].
pub mod chrome;
/// Collapsible right-hand drawers (Settings, Bookmarks, History, Downloads, AI Inspector, Action Log).
pub mod drawers;
/// Desktop `egui` keyboard shortcut, Tab/Shift+Tab focus cycle, and Escape dismissal router.
pub(crate) mod keyboard;
/// Strictly loopback (`127.0.0.1`) Pure-Rust control bridge for optional detached background mode.
pub mod loopback_bridge;
/// Right-hand collapsible Post-Capture Media Editor and File Metadata Inspector drawers.
pub(crate) mod media_and_metadata;
/// Mode-aware visual differentiation for Human, AI Agent, and Headless Grounding chrome states.
pub(crate) mod mode_chrome;
/// Thread-safe [`WgpuHostProxy`] and single-use `winit 0.30` desktop event-loop runner.
pub mod runner;
/// Desktop safety prompt modal and bottom status bar rendering.
pub(crate) mod safety_prompt;
/// Settings drawer sections for pre-authorization grants, clear browsing data, and background detach.
pub(crate) mod settings_privacy;
/// Right-hand collapsible Dual/Secondary Per-Tab Context controls drawer.
pub(crate) mod tab_context;
/// Semantic light, dark, and high-contrast desktop chrome palettes with WCAG 2.2 AA contrast.
pub mod theme;
/// Zero-copy `wgpu 30` GPU texture registration and CPU RGBA8 upload fallback for the web viewport.
pub mod viewport;

#[cfg(test)]
mod tests;

use std::collections::VecDeque;
use std::fmt;
use std::marker::PhantomData;
use std::rc::Rc;

use browser_core::ViewportSize;
use thiserror::Error;

use crate::host::{
    FrameSurfaceUpdate, GraphicsStackProfile, SurfaceAttachmentState, TextureHandleId, UiHost,
    UiHostCommand, UiHostError, UiHostEvent,
};
use crate::shell::HeadlessUiShell;

pub use self::accessibility::{
    AccessKitForwardingSink, DesktopAccessKitAdapter, RecordingAccessKitSink,
};
#[cfg(not(any(target_os = "android", target_os = "ios")))]
pub use self::accessibility::{RecordedWindowEvent, WinitAccessKitSink};
pub use self::chrome::{
    ChromeRenderAction, ChromeRenderResult, apply_desktop_theme, render_desktop_chrome,
};
pub use self::drawers::ChromeDrawerInputState;
pub use self::loopback_bridge::LoopbackControlBridge;
#[cfg(all(test, not(any(target_os = "android", target_os = "ios"))))]
pub(crate) use self::runner::should_dispatch_frame_actions;
pub use self::runner::{
    CpuRgbaFramePayload, DesktopLoopCallbackEvent, WgpuHostProxy, format_desktop_window_title,
    translate_accesskit_action_request,
};
pub use self::theme::{ChromePalette, relative_luminance, wcag_contrast_ratio};
pub use self::viewport::{ViewportSurfaceBinding, ViewportTextureStore};

/// Maximum number of recorded [`UiHostEvent`] values retained in [`WgpuEguiUiHost`]'s ring buffer.
const MAX_RECORDED_EVENTS: usize = 256;

/// Sanitizes a display scale factor into `[1.0, 10.0]`, replacing non-finite values with `1.0`.
#[must_use]
pub(super) fn sanitize_scale_factor(scale_factor: f32) -> f32 {
    if scale_factor.is_finite() {
        scale_factor.clamp(1.0, 10.0)
    } else {
        1.0
    }
}

/// Configuration for constructing a [`WgpuEguiUiHost`] desktop window and GPU surface.
#[derive(Debug, Clone, PartialEq)]
pub struct WgpuHostConfig {
    /// Native OS window title bar text.
    pub window_title: String,
    /// Initial logical viewport dimensions in CSS pixels.
    pub initial_viewport: ViewportSize,
    /// Whether vertical sync (`wgpu::PresentMode::Fifo`) is preferred over low-latency tearing.
    pub prefer_vsync: bool,
    /// Graphics stack profile advertised by [`UiHost::graphics_profile`].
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

/// Custom user event delivered into the persistent `winit::EventLoop<WgpuHostEvent>`.
#[cfg(not(any(target_os = "android", target_os = "ios")))]
#[derive(Debug)]
pub enum WgpuHostEvent {
    /// Host lifecycle command queued from thread-safe [`crate::HostBridgeState`].
    UiCommand(UiHostCommand),
    /// Owned CPU RGBA8 viewport frame queued for upload via [`UiHost::present_frame`].
    PresentCpuRgbaFrame(CpuRgbaFramePayload),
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

/// Live desktop GPU surface state owned by [`WgpuEguiUiHost`] while attached to a `winit` window.
#[cfg(not(any(target_os = "android", target_os = "ios")))]
pub(super) struct DesktopGpuSurface {
    pub(super) window: std::sync::Arc<winit::window::Window>,
    surface: wgpu::Surface<'static>,
    device: wgpu::Device,
    queue: wgpu::Queue,
    surface_config: wgpu::SurfaceConfiguration,
    egui_renderer: egui_wgpu::Renderer,
    pub(super) egui_state: egui_winit::State,
}

#[cfg(not(any(target_os = "android", target_os = "ios")))]
impl fmt::Debug for DesktopGpuSurface {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DesktopGpuSurface")
            .field("width", &self.surface_config.width)
            .field("height", &self.surface_config.height)
            .field("format", &self.surface_config.format)
            .finish_non_exhaustive()
    }
}

/// Main-thread-only (`!Send + !Sync`) `wgpu 30` + `egui 0.38` + `winit 0.30` [`UiHost`].
///
/// Owns the persistent `egui::Context`, [`ViewportTextureStore`], [`DesktopAccessKitAdapter`],
/// and (when attached to a live desktop window) the `wgpu::Device`, `wgpu::Queue`,
/// `egui_wgpu::Renderer`, and `egui_winit::State`.
///
/// Because [`WgpuEguiUiHost`] carries `PhantomData<Rc<()>>`, the compiler statically guarantees
/// it cannot be moved across threads or shared via `Arc`.
pub struct WgpuEguiUiHost {
    pub(super) config: WgpuHostConfig,
    attachment: SurfaceAttachmentState,
    event_loop_generation: u64,
    attach_count: u64,
    detach_count: u64,
    presented_frames: u64,
    last_frame_sequence: Option<u64>,
    shut_down: bool,
    egui_ctx: egui::Context,
    viewport_textures: ViewportTextureStore,
    pub(super) accesskit_adapter: DesktopAccessKitAdapter,
    drawer_state: ChromeDrawerInputState,
    recorded_events: VecDeque<UiHostEvent>,
    pub(super) last_window_title: String,
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    pub(super) gpu_surface: Option<DesktopGpuSurface>,
    _main_thread_marker: PhantomData<Rc<()>>,
}

impl fmt::Debug for WgpuEguiUiHost {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WgpuEguiUiHost")
            .field("config", &self.config)
            .field("attachment", &self.attachment)
            .field("event_loop_generation", &self.event_loop_generation)
            .field("attach_count", &self.attach_count)
            .field("detach_count", &self.detach_count)
            .field("presented_frames", &self.presented_frames)
            .field("last_frame_sequence", &self.last_frame_sequence)
            .field("shut_down", &self.shut_down)
            .field("viewport_textures", &self.viewport_textures)
            .field("accesskit_adapter", &self.accesskit_adapter)
            .finish_non_exhaustive()
    }
}

impl Default for WgpuEguiUiHost {
    fn default() -> Self {
        Self::new(WgpuHostConfig::default())
    }
}

impl WgpuEguiUiHost {
    /// Creates a new detached [`WgpuEguiUiHost`] on the current main thread.
    ///
    /// Does not open an OS window or allocate a GPU adapter until [`Self::attach_surface`] or
    /// [`Self::run_desktop_event_loop`] attaches a live surface.
    #[must_use]
    pub fn new(config: WgpuHostConfig) -> Self {
        let initial_title = config.window_title.clone();
        Self {
            config,
            attachment: SurfaceAttachmentState::Detached,
            event_loop_generation: 1,
            attach_count: 0,
            detach_count: 0,
            presented_frames: 0,
            last_frame_sequence: None,
            shut_down: false,
            egui_ctx: egui::Context::default(),
            viewport_textures: ViewportTextureStore::new(),
            accesskit_adapter: DesktopAccessKitAdapter::new(),
            drawer_state: ChromeDrawerInputState::default(),
            recorded_events: VecDeque::new(),
            last_window_title: initial_title,
            #[cfg(not(any(target_os = "android", target_os = "ios")))]
            gpu_surface: None,
            _main_thread_marker: PhantomData,
        }
    }

    /// Returns the host's [`WgpuHostConfig`].
    #[must_use]
    pub const fn config(&self) -> &WgpuHostConfig {
        &self.config
    }

    /// Returns a reference to the owned [`egui::Context`].
    #[must_use]
    pub const fn egui_ctx(&self) -> &egui::Context {
        &self.egui_ctx
    }

    /// Returns a reference to the [`ViewportTextureStore`].
    #[must_use]
    pub const fn viewport_textures(&self) -> &ViewportTextureStore {
        &self.viewport_textures
    }

    /// Returns mutable access to the [`ViewportTextureStore`] (for registering zero-copy GPU
    /// textures from a shared `wgpu 30` device).
    pub fn viewport_textures_mut(&mut self) -> &mut ViewportTextureStore {
        &mut self.viewport_textures
    }

    /// Returns a reference to the [`DesktopAccessKitAdapter`].
    #[must_use]
    pub const fn accesskit_adapter(&self) -> &DesktopAccessKitAdapter {
        &self.accesskit_adapter
    }

    /// Returns mutable access to the [`DesktopAccessKitAdapter`].
    pub fn accesskit_adapter_mut(&mut self) -> &mut DesktopAccessKitAdapter {
        &mut self.accesskit_adapter
    }

    /// Returns mutable access to transient chrome drawer UI state (Settings open flag,
    /// rollback rationale draft, etc.).
    pub fn drawer_state_mut(&mut self) -> &mut ChromeDrawerInputState {
        &mut self.drawer_state
    }

    /// Registers a native `wgpu::TextureView` on the live `egui_wgpu::Renderer` under `handle_id`
    /// for zero-copy composition, returning its [`egui::TextureId`] when a GPU surface is attached.
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    pub fn register_native_gpu_texture(
        &mut self,
        handle_id: TextureHandleId,
        texture_view: &wgpu::TextureView,
        filter: wgpu::FilterMode,
    ) -> Option<egui::TextureId> {
        let gpu = self.gpu_surface.as_mut()?;
        Some(self.viewport_textures.register_wgpu_texture(
            &mut gpu.egui_renderer,
            &gpu.device,
            handle_id,
            texture_view,
            filter,
        ))
    }

    /// Returns a reference to the active `wgpu::Device` when a live GPU surface is attached.
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    #[must_use]
    pub fn wgpu_device(&self) -> Option<&wgpu::Device> {
        self.gpu_surface.as_ref().map(|gpu| &gpu.device)
    }

    /// Returns a reference to the active `wgpu::Queue` when a live GPU surface is attached.
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    #[must_use]
    pub fn wgpu_queue(&self) -> Option<&wgpu::Queue> {
        self.gpu_surface.as_ref().map(|gpu| &gpu.queue)
    }

    /// Executes one complete `egui 0.38` chrome frame headlessly using `raw_input` without
    /// requiring a physical display server or GPU adapter, and flushes any pending AccessKit
    /// tree updates.
    pub fn render_chrome_frame(
        &mut self,
        shell: &mut HeadlessUiShell,
        raw_input: egui::RawInput,
    ) -> (egui::FullOutput, ChromeRenderResult) {
        let attachment = self.attachment;
        let binding = self.viewport_textures.active_binding();
        let drawer_state = &mut self.drawer_state;
        let mut render_result = ChromeRenderResult::default();

        let full_output = self.egui_ctx.run_ui(raw_input, |ui| {
            render_result = render_desktop_chrome(ui, shell, attachment, binding, drawer_state);
        });
        let _ = self
            .accesskit_adapter
            .update_chrome_bounds_if_attached(&render_result.chrome_bounds, shell);
        let _ = self.accesskit_adapter.flush_pending();
        (full_output, render_result)
    }

    /// Applies a [`UiHostCommand`] from [`crate::HostBridgeState`], returning any emitted
    /// [`UiHostEvent`].
    pub fn apply_command(
        &mut self,
        command: UiHostCommand,
    ) -> Result<Option<UiHostEvent>, UiHostError> {
        if self.shut_down {
            return Err(UiHostError::HostShutDown);
        }

        match command {
            UiHostCommand::AttachSurface { viewport, stack } => {
                self.config.graphics_profile = stack;
                self.attach_surface(viewport).map(Some)
            }
            UiHostCommand::DetachSurface => self.detach_surface().map(Some),
            UiHostCommand::RequestRedraw => {
                if self.attachment.is_detached() {
                    return Err(UiHostError::SurfaceDetached);
                }
                #[cfg(not(any(target_os = "android", target_os = "ios")))]
                if let Some(gpu) = &self.gpu_surface {
                    gpu.window.request_redraw();
                }
                let event = UiHostEvent::RedrawRequested;
                self.record_event(event);
                Ok(Some(event))
            }
            UiHostCommand::UpdateViewport { viewport } => {
                let sanitized =
                    ViewportSize::new(viewport.width, viewport.height, viewport.scale_factor);
                match self.attachment {
                    SurfaceAttachmentState::Detached => Err(UiHostError::SurfaceDetached),
                    SurfaceAttachmentState::Attached {
                        scale_factor: prev_scale,
                        stack,
                        ..
                    } => {
                        let new_scale = sanitize_scale_factor(sanitized.scale_factor);
                        self.attachment = SurfaceAttachmentState::Attached {
                            viewport: sanitized,
                            scale_factor: new_scale,
                            stack,
                        };
                        #[cfg(not(any(target_os = "android", target_os = "ios")))]
                        self.reconfigure_gpu_surface(sanitized, new_scale);
                        let event = if (new_scale - prev_scale).abs() > f32::EPSILON {
                            UiHostEvent::ScaleFactorChanged {
                                scale_factor: new_scale,
                            }
                        } else {
                            UiHostEvent::RedrawRequested
                        };
                        self.record_event(event);
                        Ok(Some(event))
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

    /// Returns the persistent event-loop generation counter (always `1`, confirming the single-use
    /// `winit::EventLoop` is never recreated across `Headless <-> Gui` hot-swaps).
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

    /// Drains all recorded [`UiHostEvent`] values emitted by this host in FIFO order.
    pub fn drain_events(&mut self) -> Vec<UiHostEvent> {
        self.recorded_events.drain(..).collect()
    }

    pub(super) fn record_event(&mut self, event: UiHostEvent) {
        if self.recorded_events.len() >= MAX_RECORDED_EVENTS {
            self.recorded_events.pop_front();
        }
        self.recorded_events.push_back(event);
    }

    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    fn reconfigure_gpu_surface(&mut self, viewport: ViewportSize, scale_factor: f32) {
        let Some(gpu) = self.gpu_surface.as_mut() else {
            return;
        };
        let phys_w = ((viewport.width as f32) * scale_factor).round().max(1.0) as u32;
        let phys_h = ((viewport.height as f32) * scale_factor).round().max(1.0) as u32;
        gpu.surface_config.width = phys_w;
        gpu.surface_config.height = phys_h;
        gpu.surface.configure(&gpu.device, &gpu.surface_config);
    }

    /// Initializes the live `winit` window, `wgpu 30` surface/device/queue, `egui_wgpu::Renderer`,
    /// `egui_winit::State`, and `accesskit_winit::Adapter` inside an active `winit` event loop.
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    pub(super) fn initialize_desktop_surface(
        &mut self,
        event_loop: &winit::event_loop::ActiveEventLoop,
        proxy: winit::event_loop::EventLoopProxy<WgpuHostEvent>,
        shell: &mut HeadlessUiShell,
    ) -> Result<(), WgpuHostError> {
        if self.gpu_surface.is_some() {
            return Ok(());
        }

        let viewport = self.config.initial_viewport;
        let attrs = winit::window::Window::default_attributes()
            .with_title(self.config.window_title.clone())
            .with_inner_size(winit::dpi::LogicalSize::new(
                f64::from(viewport.width.max(320)),
                f64::from(viewport.height.max(240)),
            ))
            .with_visible(false);
        let window = std::sync::Arc::new(
            event_loop
                .create_window(attrs)
                .map_err(|err| WgpuHostError::WindowCreation(err.to_string()))?,
        );

        let instance =
            wgpu::Instance::new(wgpu::InstanceDescriptor::new_without_display_handle_from_env());
        let surface = instance
            .create_surface(std::sync::Arc::clone(&window))
            .map_err(|err| WgpuHostError::SurfaceCreation(err.to_string()))?;

        let candidates = plan_adapter_candidates(&self.config);
        let mut selected_adapter = None;
        for candidate in &candidates {
            if let Ok(adapter) =
                block_on_wgpu(instance.request_adapter(&wgpu::RequestAdapterOptions {
                    power_preference: candidate.power_preference,
                    compatible_surface: Some(&surface),
                    force_fallback_adapter: candidate.force_fallback_adapter,
                    ..wgpu::RequestAdapterOptions::default()
                }))
            {
                selected_adapter = Some(adapter);
                break;
            }
        }
        let adapter = selected_adapter.ok_or_else(|| {
            WgpuHostError::AdapterUnavailable(format_adapter_unavailable_diagnostic(
                &candidates,
                self.config.allow_software_fallback,
            ))
        })?;

        let (device, queue) = block_on_wgpu(adapter.request_device(&wgpu::DeviceDescriptor {
            label: Some("rust-browser-wgpu-device"),
            ..wgpu::DeviceDescriptor::default()
        }))
        .map_err(|err| WgpuHostError::DeviceRequest(err.to_string()))?;

        let caps = surface.get_capabilities(&adapter);
        let surface_format = caps
            .formats
            .iter()
            .copied()
            .find(wgpu::TextureFormat::is_srgb)
            .or_else(|| caps.formats.first().copied())
            .unwrap_or(wgpu::TextureFormat::Bgra8UnormSrgb);

        let inner_size = window.inner_size();
        let present_mode = if self.config.prefer_vsync {
            wgpu::PresentMode::Fifo
        } else {
            caps.present_modes
                .first()
                .copied()
                .unwrap_or(wgpu::PresentMode::Fifo)
        };
        let alpha_mode = caps
            .alpha_modes
            .first()
            .copied()
            .unwrap_or(wgpu::CompositeAlphaMode::Auto);

        let mut surface_config = surface
            .get_default_config(&adapter, inner_size.width.max(1), inner_size.height.max(1))
            .ok_or_else(|| {
                WgpuHostError::AdapterUnavailable(format_adapter_unavailable_diagnostic(
                    &candidates,
                    self.config.allow_software_fallback,
                ))
            })?;
        surface_config.format = surface_format;
        surface_config.present_mode = present_mode;
        surface_config.alpha_mode = alpha_mode;
        surface.configure(&device, &surface_config);

        let egui_renderer = egui_wgpu::Renderer::new(
            &device,
            surface_format,
            egui_wgpu::RendererOptions::default(),
        );
        let initial_window_theme = window.theme();
        let initial_os_prefers_dark =
            initial_window_theme.map(|theme| matches!(theme, winit::window::Theme::Dark));
        shell.set_system_prefers_dark(initial_os_prefers_dark);

        let egui_state = egui_winit::State::new(
            self.egui_ctx.clone(),
            egui::ViewportId::ROOT,
            event_loop,
            Some(window.scale_factor() as f32),
            initial_window_theme,
            Some(device.limits().max_texture_dimension_2d as usize),
        );

        let accesskit_sink = WinitAccessKitSink::with_event_loop_proxy(event_loop, &window, proxy);
        let _ = self
            .accesskit_adapter
            .attach_accessibility_adapter(shell, Box::new(accesskit_sink));
        window.set_visible(true);

        self.gpu_surface = Some(DesktopGpuSurface {
            window,
            surface,
            device,
            queue,
            surface_config,
            egui_renderer,
            egui_state,
        });
        let _ = self.sync_window_title_for_shell(shell);

        let _ = self.attach_surface(ViewportSize::new(
            viewport.width,
            viewport.height,
            sanitize_scale_factor(
                self.gpu_surface
                    .as_ref()
                    .map_or(1.0, |g| g.window.scale_factor() as f32),
            ),
        ))?;
        Ok(())
    }

    /// Renders and presents one desktop frame onto the attached `wgpu 30` surface.
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    pub(super) fn render_desktop_gpu_frame(
        &mut self,
        shell: &mut HeadlessUiShell,
    ) -> Result<ChromeRenderResult, WgpuHostError> {
        let Some(gpu) = self.gpu_surface.as_mut() else {
            return Err(WgpuHostError::Host(UiHostError::SurfaceDetached));
        };

        let raw_input = gpu.egui_state.take_egui_input(&gpu.window);
        let attachment = self.attachment;
        let binding = self.viewport_textures.active_binding();
        let drawer_state = &mut self.drawer_state;
        let mut render_result = ChromeRenderResult::default();

        let mut full_output = self.egui_ctx.run_ui(raw_input, |ui| {
            render_result = render_desktop_chrome(ui, shell, attachment, binding, drawer_state);
        });

        gpu.egui_state
            .handle_platform_output(&gpu.window, full_output.platform_output);
        let _ = self
            .accesskit_adapter
            .update_chrome_bounds_if_attached(&render_result.chrome_bounds, shell);
        let _ = self.accesskit_adapter.flush_pending();

        let clipped_primitives = self
            .egui_ctx
            .tessellate(full_output.shapes, full_output.pixels_per_point);

        for (id, image_deltas) in &full_output.textures_delta.set {
            for image_delta in image_deltas {
                gpu.egui_renderer
                    .update_texture(&gpu.device, &gpu.queue, *id, image_delta);
            }
        }
        let textures_to_free = std::mem::take(&mut full_output.textures_delta.free);
        full_output.textures_delta.clear();

        let output_frame = match gpu.surface.get_current_texture() {
            wgpu::CurrentSurfaceTexture::Success(tex)
            | wgpu::CurrentSurfaceTexture::Suboptimal(tex) => tex,
            wgpu::CurrentSurfaceTexture::Timeout | wgpu::CurrentSurfaceTexture::Occluded => {
                for id in &textures_to_free {
                    gpu.egui_renderer.free_texture(id);
                }
                return Ok(render_result);
            }
            wgpu::CurrentSurfaceTexture::Outdated | wgpu::CurrentSurfaceTexture::Lost => {
                for id in &textures_to_free {
                    gpu.egui_renderer.free_texture(id);
                }
                gpu.surface.configure(&gpu.device, &gpu.surface_config);
                return Ok(render_result);
            }
            wgpu::CurrentSurfaceTexture::Validation => {
                for id in &textures_to_free {
                    gpu.egui_renderer.free_texture(id);
                }
                return Err(WgpuHostError::SurfaceAcquire(
                    "wgpu surface validation error".to_owned(),
                ));
            }
        };
        let view = output_frame
            .texture
            .create_view(&wgpu::TextureViewDescriptor::default());

        let screen_descriptor = egui_wgpu::ScreenDescriptor {
            size_in_pixels: [gpu.surface_config.width, gpu.surface_config.height],
            pixels_per_point: full_output.pixels_per_point,
        };

        let mut encoder = gpu
            .device
            .create_command_encoder(&wgpu::CommandEncoderDescriptor {
                label: Some("rust-browser-egui-encoder"),
            });
        let user_cmd_buffers = gpu.egui_renderer.update_buffers(
            &gpu.device,
            &gpu.queue,
            &mut encoder,
            &clipped_primitives,
            &screen_descriptor,
        );

        let clear_color = ChromePalette::for_shell(shell).wgpu_clear_color();
        {
            let render_pass = encoder.begin_render_pass(&wgpu::RenderPassDescriptor {
                label: Some("rust-browser-egui-pass"),
                color_attachments: &[Some(wgpu::RenderPassColorAttachment {
                    view: &view,
                    depth_slice: None,
                    resolve_target: None,
                    ops: wgpu::Operations {
                        load: wgpu::LoadOp::Clear(clear_color),
                        store: wgpu::StoreOp::Store,
                    },
                })],
                depth_stencil_attachment: None,
                occlusion_query_set: None,
                timestamp_writes: None,
                multiview_mask: None,
            });
            let mut render_pass = render_pass.forget_lifetime();
            gpu.egui_renderer
                .render(&mut render_pass, &clipped_primitives, &screen_descriptor);
        }

        for id in &textures_to_free {
            gpu.egui_renderer.free_texture(id);
        }

        gpu.queue.submit(
            user_cmd_buffers
                .into_iter()
                .chain(std::iter::once(encoder.finish())),
        );
        gpu.queue.present(output_frame);
        Ok(render_result)
    }
}

impl UiHost for WgpuEguiUiHost {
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
        let stack = self.config.graphics_profile;
        self.attachment = SurfaceAttachmentState::Attached {
            viewport: sanitized_viewport,
            scale_factor,
            stack,
        };
        #[cfg(not(any(target_os = "android", target_os = "ios")))]
        self.reconfigure_gpu_surface(sanitized_viewport, scale_factor);

        let event = UiHostEvent::SurfaceAttached {
            viewport: sanitized_viewport,
            scale_factor,
            stack,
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
        self.viewport_textures.clear_on_detach();
        self.last_window_title.clone_from(&self.config.window_title);
        #[cfg(not(any(target_os = "android", target_os = "ios")))]
        {
            self.gpu_surface = None;
        }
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
        let _binding = self
            .viewport_textures
            .apply_frame_update(&self.egui_ctx, update)?;
        self.presented_frames = self.presented_frames.saturating_add(1);
        if let Some(seq) = update.frame_sequence {
            self.last_frame_sequence = Some(seq);
        }
        #[cfg(not(any(target_os = "android", target_os = "ios")))]
        if let Some(gpu) = &self.gpu_surface {
            gpu.window.request_redraw();
        }
        Ok(())
    }

    fn attachment_state(&self) -> SurfaceAttachmentState {
        self.attachment
    }

    fn graphics_profile(&self) -> GraphicsStackProfile {
        self.config.graphics_profile
    }
}

/// Pure-Rust, zero-`unsafe` future poller for one-shot `wgpu` initialization futures
/// (`request_adapter`, `request_device`) without pulling in an external async executor.
#[cfg(not(any(target_os = "android", target_os = "ios")))]
fn block_on_wgpu<F: std::future::Future>(future: F) -> F::Output {
    use std::sync::Arc;
    use std::task::{Context, Poll, Wake, Waker};

    struct ThreadWaker(std::thread::Thread);

    impl Wake for ThreadWaker {
        fn wake(self: Arc<Self>) {
            self.0.unpark();
        }
        fn wake_by_ref(self: &Arc<Self>) {
            self.0.unpark();
        }
    }

    let waker = Waker::from(Arc::new(ThreadWaker(std::thread::current())));
    let mut cx = Context::from_waker(&waker);
    let mut pinned = std::pin::pin!(future);
    loop {
        match pinned.as_mut().poll(&mut cx) {
            Poll::Ready(output) => return output,
            Poll::Pending => std::thread::park(),
        }
    }
}
