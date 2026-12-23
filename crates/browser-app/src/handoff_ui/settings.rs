//! Settings, privacy signals, config persistence, and media/accessibility preference management
//! for [`BrowserApp`].

#[cfg(doc)]
use browser_core::ThemePreference;
use browser_core::{
    AccessibilityConfig, ActorIdentity, AuditEventKind, AuditOutcome, AuditRecord, CoreError,
    DefaultTaintFirewall, TrustLevel,
};
#[cfg(doc)]
use browser_ui::HeadlessUiShell;
use browser_ui::{GranularSettingsModel, UiShell};
#[cfg(doc)]
use web_engine::PureRustWebEngine;
use web_engine::{
    MediaQueryContext, PreferredColorScheme, PreferredContrast, PreferredReducedMotion,
    WebEngineBackend,
};

use crate::BrowserApp;

impl BrowserApp {
    /// Returns the active UI [`GranularSettingsModel`].
    #[must_use]
    pub fn settings(&self) -> &GranularSettingsModel {
        self.ui.settings()
    }

    /// Returns a cloned handle to the lock-free [`web_engine::SharedPrivacySignals`] shared across
    /// the live HTTP fetcher and web engine JavaScript runtime.
    #[must_use]
    pub fn privacy_signals(&self) -> web_engine::SharedPrivacySignals {
        self.privacy_signals.clone()
    }

    /// Atomically persists the active [`browser_core::BrowserConfig`] to the configured
    /// `config.toml` path (if attached via [`Self::with_config_path`]), safely creating any
    /// missing parent directory without following symlinks.
    ///
    /// Returns `Ok(())` without touching disk when no `config.toml` path is attached.
    ///
    /// # Errors
    /// Returns [`CoreError`] if config validation, parent-directory validation/creation,
    /// TOML serialization, or atomic file write fails.
    pub fn persist_config(&self) -> Result<(), CoreError> {
        if let Some(ref path) = self.config_path {
            self.config.save_to_file(path)?;
        }
        Ok(())
    }

    /// Updates UI settings, validates fail-closed [`browser_core::BrowserConfig`] invariants
    /// before mutating state, synchronizes them back onto [`browser_core::BrowserConfig`],
    /// [`HeadlessUiShell`], and [`PureRustWebEngine`] (including live `adblock_enabled` toggling),
    /// and atomically persists `config.toml` when a config path is attached via
    /// [`Self::with_config_path`].
    ///
    /// Changing `font_scale` immediately recomputes [`Self::layout`] (`LayoutScaleMetrics`) and
    /// forwards the sanitized zoom factor to [`PureRustWebEngine::set_viewport_metrics`] without
    /// requiring a separate [`Self::handle_viewport_resize`] call. Changing `high_contrast_mode` or
    /// `prefers_reduced_motion` immediately propagates [`PreferredContrast`] and
    /// [`PreferredReducedMotion`] (preserving the current [`PreferredColorScheme`]) to
    /// [`PureRustWebEngine::set_media_preferences`] so active `@media` rules recascade.
    ///
    /// # Errors
    /// Returns [`CoreError`] if candidate [`browser_core::BrowserConfig::validate`] fails (leaving
    /// in-memory state untouched) or if persisting `config.toml` fails after applying the validated
    /// in-memory settings update.
    pub fn update_settings(&mut self, settings: GranularSettingsModel) -> Result<(), CoreError> {
        let mut candidate = self.config.clone();
        settings.apply_to_config(&mut candidate);
        candidate.validate()?;

        let prev_gpc = self.config.privacy.global_privacy_control;
        let prev_dnt = self.config.privacy.send_do_not_track;
        self.config = candidate;
        self.privacy_signals.update(
            self.config.privacy.global_privacy_control,
            self.config.privacy.send_do_not_track,
        );
        if prev_gpc != self.config.privacy.global_privacy_control
            || prev_dnt != self.config.privacy.send_do_not_track
        {
            self.orchestrator.audit_sink().record(AuditRecord::new(
                ActorIdentity::Human,
                TrustLevel::UserDirect,
                AuditEventKind::Navigation,
                AuditOutcome::Allowed,
                format!(
                    "updated privacy signals (global_privacy_control={}, send_do_not_track={})",
                    self.config.privacy.global_privacy_control,
                    self.config.privacy.send_do_not_track,
                ),
            ));
        }
        self.orchestrator
            .set_taint_firewall(DefaultTaintFirewall::new(
                self.config.privacy.strict_taint_firewall,
            ));
        self.byok_vault.set_firewall(DefaultTaintFirewall::new(
            self.config.privacy.strict_taint_firewall,
        ));
        self.orchestrator
            .engine_mut()
            .set_adblock_enabled(self.config.privacy.adblock_enabled);
        #[cfg(not(feature = "adblock"))]
        {
            self.ui.set_adblock_available(false);
            if self.config.privacy.adblock_enabled {
                self.orchestrator.audit_sink().record(AuditRecord::new(
                    ActorIdentity::Human,
                    TrustLevel::UserDirect,
                    AuditEventKind::Navigation,
                    AuditOutcome::Denied {
                        reason: "Ad & Tracker Blocker is unavailable in this build because the optional adblock engine is not included.".to_owned(),
                    },
                    "Ad & Tracker Blocker was requested in settings, but this build omits the optional adblock engine",
                ));
            }
        }
        self.ui.update_settings(settings);
        self.orchestrator
            .set_device_form_factor(self.ui.layout().form_factor);
        self.orchestrator
            .set_sandbox_policy(self.sandbox_execution_policy());
        self.sync_web_engine_viewport_metrics();
        self.sync_web_engine_accessibility_media_preferences();
        self.sync_viewport_accessibility_after_layout_or_media_change();
        self.notify_async_runtime_settings();
        self.persist_config()
    }

    /// Alias for [`Self::update_settings`] retained for callers that explicitly emphasize atomic
    /// `config.toml` persistence.
    ///
    /// # Errors
    /// Returns [`CoreError`] if config validation fails or if persisting `config.toml` fails.
    pub fn update_settings_persisted(
        &mut self,
        settings: GranularSettingsModel,
    ) -> Result<(), CoreError> {
        self.update_settings(settings)
    }

    /// Updates [`AccessibilityConfig`] directly, synchronizing [`HeadlessUiShell`], viewport font
    /// scaling, and [`PureRustWebEngine::set_media_preferences`] (`prefers-contrast` and
    /// `prefers-reduced-motion`, preserving the active [`PreferredColorScheme`]).
    pub fn set_accessibility_config(&mut self, mut accessibility: AccessibilityConfig) {
        accessibility.font_scale = accessibility.clamped_font_scale();
        self.config.accessibility = accessibility;
        let updated_settings = GranularSettingsModel::from_config(&self.config);
        self.ui.update_settings(updated_settings);
        self.sync_web_engine_viewport_metrics();
        self.sync_web_engine_accessibility_media_preferences();
        self.sync_viewport_accessibility_after_layout_or_media_change();
        self.notify_async_runtime_settings();
    }

    /// Returns the active [`MediaQueryContext`] synchronized with the live [`PureRustWebEngine`].
    #[must_use]
    pub fn media_query_context(&self) -> MediaQueryContext {
        self.orchestrator.engine().media_query_context()
    }

    /// Updates the active [`PreferredColorScheme`] (`prefers-color-scheme`) on the live
    /// [`PureRustWebEngine`] while preserving the current [`PreferredContrast`] and
    /// [`PreferredReducedMotion`] preferences, immediately recascading active `@media` rules.
    pub fn set_color_scheme(&mut self, scheme: PreferredColorScheme) {
        let current = self.orchestrator.engine().media_query_context();
        self.orchestrator.engine_mut().set_media_preferences(
            scheme,
            current.prefers_contrast,
            current.prefers_reduced_motion,
        );
        self.sync_viewport_accessibility_after_layout_or_media_change();
        self.notify_async_runtime_settings();
    }

    /// Records the host OS dark-mode preference on [`HeadlessUiShell`] and propagates the
    /// resolved [`PreferredColorScheme`] (honoring [`ThemePreference`] overrides) to the live
    /// [`PureRustWebEngine`], immediately recascading active `@media (prefers-color-scheme)` rules.
    pub fn set_system_color_scheme(&mut self, prefers_dark: bool) {
        self.ui.set_system_prefers_dark(Some(prefers_dark));
        let resolved = if self
            .config
            .accessibility
            .theme_preference
            .resolves_to_dark(Some(prefers_dark))
        {
            PreferredColorScheme::Dark
        } else {
            PreferredColorScheme::Light
        };
        self.set_color_scheme(resolved);
    }

    /// Updates all three WCAG 2.2 user media preferences (`prefers-color-scheme`,
    /// `prefers-contrast`, and `prefers-reduced-motion`) on the live [`PureRustWebEngine`] and
    /// keeps [`browser_core::BrowserConfig::accessibility`] and [`HeadlessUiShell`] synchronized
    /// for `high_contrast_mode` and `prefers_reduced_motion`.
    pub fn set_media_preferences(
        &mut self,
        color_scheme: PreferredColorScheme,
        contrast: PreferredContrast,
        reduced_motion: PreferredReducedMotion,
    ) {
        self.orchestrator.engine_mut().set_media_preferences(
            color_scheme,
            contrast,
            reduced_motion,
        );
        let high_contrast_mode = matches!(contrast, PreferredContrast::More);
        let prefers_reduced_motion = matches!(reduced_motion, PreferredReducedMotion::Reduce);
        if self.config.accessibility.high_contrast_mode != high_contrast_mode
            || self.config.accessibility.prefers_reduced_motion != prefers_reduced_motion
        {
            self.config.accessibility.high_contrast_mode = high_contrast_mode;
            self.config.accessibility.prefers_reduced_motion = prefers_reduced_motion;
            let updated_settings = GranularSettingsModel::from_config(&self.config);
            self.ui.update_settings(updated_settings);
        }
        self.sync_viewport_accessibility_after_layout_or_media_change();
        self.notify_async_runtime_settings();
    }

    pub(crate) fn runtime_settings_sync_snapshot(
        &self,
    ) -> agent_mcp::async_orchestrator::RuntimeSettingsSync {
        let layout = self.ui.layout();
        let media = self.orchestrator.engine().media_query_context();
        agent_mcp::async_orchestrator::RuntimeSettingsSync {
            strict_taint_firewall: self.config.privacy.strict_taint_firewall,
            device_form_factor: layout.form_factor,
            sandbox_policy: *self.orchestrator.sandbox_policy(),
            adblock_enabled: self.config.privacy.adblock_enabled,
            viewport_width: layout.viewport.width,
            viewport_height: layout.viewport.height,
            scale_factor: layout.scale_metrics.scale_factor,
            font_scale: layout.scale_metrics.font_scale,
            color_scheme: media.prefers_color_scheme,
            contrast: media.prefers_contrast,
            reduced_motion: media.prefers_reduced_motion,
        }
    }

    pub(crate) fn notify_async_runtime_settings(&self) {
        let snapshot = self.runtime_settings_sync_snapshot();
        self.orchestrator.notify_runtime_settings_sync(&snapshot);
    }
}
