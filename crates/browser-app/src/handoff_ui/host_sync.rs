//! Responsive layout, host command/event bridge, compatibility notices, Headless <-> GUI
//! hot-swap, and web-engine viewport/metrics/accessibility synchronization for [`BrowserApp`].

use browser_core::{ControlMode, DeviceFormFactor, ExecutionMode, ThemePreference, ViewportSize};
use browser_ui::{
    CompatibilityNotice, HeadlessUiShell, HostBridgeState, ResponsiveLayout, SafeAreaInsets,
    SurfaceAttachmentState, UiHostCommand, UiHostEvent, UiShell,
};
use web_engine::dom::{CssSafeAreaInsets, ViewportEnvironment};
use web_engine::{
    LayoutViewport, PreferredColorScheme, PreferredContrast, PreferredReducedMotion,
    PureRustWebEngine, WebEngineBackend, WebFeatureCategory,
};

use crate::{BrowserApp, DRM_NON_CIRCUMVENTION_DISCLOSURE};

impl BrowserApp {
    /// Returns the full computed [`ResponsiveLayout`] snapshot, including deterministic
    /// chrome and content [`browser_ui::Rect`] bounds.
    #[must_use]
    pub fn layout(&self) -> ResponsiveLayout {
        self.ui.layout()
    }

    /// Returns a shared reference to the [`HeadlessUiShell`].
    #[must_use]
    pub const fn ui(&self) -> &HeadlessUiShell {
        &self.ui
    }

    /// Returns a mutable reference to the [`HeadlessUiShell`] for host shell integration
    /// (such as presenting modal [`browser_ui::SafetyPromptModel`] dialogs).
    pub fn ui_mut(&mut self) -> &mut HeadlessUiShell {
        &mut self.ui
    }

    /// Returns a shared reference to the thread-safe [`HostBridgeState`] bridging
    /// [`BrowserApp`] to the main-thread [`browser_ui::UiHost`].
    #[must_use]
    pub const fn host_bridge(&self) -> &HostBridgeState {
        &self.host_bridge
    }

    /// Drains all pending [`UiHostCommand`]s queued for the main-thread [`browser_ui::UiHost`]
    /// in FIFO order.
    pub fn drain_host_commands(&mut self) -> Vec<UiHostCommand> {
        self.host_bridge.drain_commands()
    }

    /// Applies an incoming [`UiHostEvent`] lifecycle callback emitted by the main-thread
    /// [`browser_ui::UiHost`], synchronizing [`SurfaceAttachmentState`] and transition counters.
    pub fn process_host_event(&mut self, event: UiHostEvent) {
        self.host_bridge.apply_event(event);
    }

    /// Returns the current [`SurfaceAttachmentState`] tracked by [`HostBridgeState`].
    #[must_use]
    pub const fn surface_attachment_state(&self) -> SurfaceAttachmentState {
        self.host_bridge.attachment_state()
    }

    /// Projects unsupported proprietary DRM diagnostics from the active engine into
    /// engine-agnostic [`CompatibilityNotice`] values with a non-circumvention disclosure
    /// and synchronizes them into [`HeadlessUiShell`].
    pub fn sync_compatibility_notices(&mut self) {
        let notices: Vec<CompatibilityNotice> = self
            .orchestrator
            .diagnostics()
            .into_iter()
            .filter(|diag| diag.category == WebFeatureCategory::ProprietaryDrm)
            .map(|diag| {
                CompatibilityNotice::new(
                    diag.feature,
                    diag.message,
                    DRM_NON_CIRCUMVENTION_DISCLOSURE,
                )
            })
            .collect();
        self.ui.sync_compatibility_notices(notices);
    }

    /// Hot-swaps between [`ExecutionMode::Headless`] and [`ExecutionMode::Gui`] without losing tabs
    /// or [`web_engine::SemanticGraph`] state.
    ///
    /// - Switching to [`ExecutionMode::Gui`] enqueues [`UiHostCommand::AttachSurface`] in
    ///   [`HostBridgeState`] with the current viewport geometry and DPI, attaches the OS
    ///   accessibility adapter, mounts the active viewport subtree under the shell's viewport host
    ///   node, sets predictable initial keyboard focus (`layout.focus_landmarks()[0]`), and emits a
    ///   live-region announcement for [`browser_ui::HandoffSwitchState`] (WCAG 2.2 SC 4.1.3).
    /// - Switching to [`ExecutionMode::Headless`] updates handoff state, detaches the OS
    ///   accessibility adapter, and enqueues [`UiHostCommand::DetachSurface`] in
    ///   [`HostBridgeState`] while preserving open tabs and the web engine's
    ///   [`web_engine::SemanticGraph`].
    pub fn hot_swap_mode(&mut self, next_mode: ExecutionMode) {
        self.config.execution_mode = next_mode;
        let target_control_mode = match next_mode {
            ExecutionMode::Headless => ControlMode::HeadlessGrounding,
            ExecutionMode::Gui => ControlMode::HumanGui,
        };
        self.orchestrator.switch_control_mode(target_control_mode);
        let current_viewport = self.ui.layout().viewport;
        match next_mode {
            ExecutionMode::Gui => {
                let _ = self
                    .host_bridge
                    .request_mode_transition(ExecutionMode::Gui, current_viewport);
                self.ui.attach_accessibility_adapter();
                let graph = self.orchestrator.engine().extract_semantic_graph();
                if self.ui.viewport_accessibility().is_none()
                    || (!graph.nodes.is_empty() && graph.url != "about:blank")
                {
                    self.mount_semantic_graph_accessibility(&graph);
                }
                let initial_focus = self.ui.layout().focus_landmarks()[0];
                self.ui.set_focus(initial_focus);
                self.ui.sync_handoff(self.orchestrator.handoff().state());
            }
            ExecutionMode::Headless => {
                self.ui.sync_handoff(self.orchestrator.handoff().state());
                self.ui.detach_accessibility_adapter();
                self.clear_viewport_accessibility_fingerprint();
                let _ = self
                    .host_bridge
                    .request_mode_transition(ExecutionMode::Headless, current_viewport);
            }
        }
    }

    /// Returns a shared reference to the synchronized [`PureRustWebEngine`].
    #[must_use]
    pub const fn web_engine(&self) -> &PureRustWebEngine {
        self.orchestrator.engine()
    }

    /// Returns a mutable reference to the synchronized [`PureRustWebEngine`].
    pub fn web_engine_mut(&mut self) -> &mut PureRustWebEngine {
        self.orchestrator.engine_mut()
    }

    /// Returns the active [`LayoutViewport`] metrics (logical viewport size, display DPI
    /// `scale_factor`, and accessibility `font_scale`) synchronized onto the web engine.
    #[must_use]
    pub const fn engine_viewport_metrics(&self) -> LayoutViewport {
        self.orchestrator.engine().viewport_metrics()
    }

    /// Forwards this application's current logical viewport dimensions, display `scale_factor`,
    /// accessibility `font_scale`, interaction capabilities derived from [`DeviceFormFactor`],
    /// and [`SafeAreaInsets`] to an external [`PureRustWebEngine`] via
    /// [`PureRustWebEngine::set_viewport_metrics_with_environment`].
    pub fn sync_web_engine_metrics(&self, engine: &mut PureRustWebEngine) {
        let layout = self.ui.layout();
        engine.set_viewport_metrics_with_environment(
            LayoutViewport::new(
                layout.viewport.width,
                layout.viewport.height,
                layout.scale_metrics.scale_factor,
                layout.scale_metrics.font_scale,
            ),
            viewport_environment_for_layout(&layout),
        );
    }

    pub(crate) fn sync_web_engine_viewport_metrics(&mut self) {
        let layout = self.ui.layout();
        self.orchestrator
            .engine_mut()
            .set_viewport_metrics_with_environment(
                LayoutViewport::new(
                    layout.viewport.width,
                    layout.viewport.height,
                    layout.scale_metrics.scale_factor,
                    layout.scale_metrics.font_scale,
                ),
                viewport_environment_for_layout(&layout),
            );
    }

    pub(crate) fn sync_web_engine_accessibility_media_preferences(&mut self) {
        let current_scheme = self
            .orchestrator
            .engine()
            .media_query_context()
            .prefers_color_scheme;
        let color_scheme = match self.config.accessibility.theme_preference {
            ThemePreference::Light => PreferredColorScheme::Light,
            ThemePreference::Dark => PreferredColorScheme::Dark,
            ThemePreference::System => match self.ui.system_prefers_dark() {
                Some(true) => PreferredColorScheme::Dark,
                Some(false) => PreferredColorScheme::Light,
                None => current_scheme,
            },
        };
        let contrast = if self.config.accessibility.high_contrast_mode {
            PreferredContrast::More
        } else {
            PreferredContrast::NoPreference
        };
        let reduced_motion = if self.config.accessibility.prefers_reduced_motion {
            PreferredReducedMotion::Reduce
        } else {
            PreferredReducedMotion::NoPreference
        };
        self.orchestrator.engine_mut().set_media_preferences(
            color_scheme,
            contrast,
            reduced_motion,
        );
    }

    /// Updates viewport dimensions and safe-area insets (e.g., window resize or mobile orientation
    /// change), forwarding the updated logical dimensions, `scale_factor`, and active `font_scale`
    /// to [`HeadlessUiShell`], [`agent_mcp::SharedStateOrchestrator`], [`PureRustWebEngine`], and
    /// (when in [`ExecutionMode::Gui`]) queuing [`UiHostCommand::UpdateViewport`] in
    /// [`HostBridgeState`].
    pub fn handle_viewport_resize(&mut self, viewport: ViewportSize, safe_area: SafeAreaInsets) {
        self.ui.update_viewport(viewport, safe_area);
        let updated_layout = self.ui.layout();
        self.orchestrator
            .set_device_form_factor(updated_layout.form_factor);
        self.orchestrator
            .set_sandbox_policy(self.sandbox_execution_policy());
        self.sync_web_engine_viewport_metrics();
        self.sync_viewport_accessibility_after_layout_or_media_change();
        self.notify_async_runtime_settings();
        if self.config.execution_mode == ExecutionMode::Gui {
            let _ = self
                .host_bridge
                .enqueue_command(UiHostCommand::UpdateViewport {
                    viewport: updated_layout.viewport,
                });
        }
    }

    pub(super) fn sync_viewport_accessibility_after_layout_or_media_change(&mut self) {
        let engine_url = self.orchestrator.engine().current_url();
        if let Some(mounted) = self.ui.viewport_accessibility()
            && engine_url == "about:blank"
            && mounted.url != "about:blank"
        {
            return;
        }
        self.sync_viewport_accessibility_if_needed();
    }
}

#[must_use]
fn viewport_environment_for_layout(layout: &ResponsiveLayout) -> ViewportEnvironment {
    let base = match layout.form_factor {
        DeviceFormFactor::Desktop => ViewportEnvironment::desktop(),
        DeviceFormFactor::Tablet => ViewportEnvironment::tablet(),
        DeviceFormFactor::Phone => ViewportEnvironment::phone(),
    };
    base.with_safe_area_insets(CssSafeAreaInsets::new(
        layout.safe_area.top as f32,
        layout.safe_area.right as f32,
        layout.safe_area.bottom as f32,
        layout.safe_area.left as f32,
    ))
}
