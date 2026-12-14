//! Granular user-facing settings model bridging `browser-ui` and [`browser_core::BrowserConfig`].

pub use browser_core::AgentAutonomyLevel;
use browser_core::BrowserConfig;
use serde::{Deserialize, Serialize};

use crate::input::{ShortcutAction, ShortcutBinding, ShortcutMap};

/// Granular user-facing settings model bridging `browser-ui` and `browser-core`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GranularSettingsModel {
    /// Whether built-in ad and tracker blocking is enabled.
    pub adblock_enabled: bool,
    /// Whether the taint firewall operates in strict mode.
    pub strict_taint_firewall: bool,
    /// Whether Zero-Token Sleep suspends agent emissions during human handoff.
    pub zero_token_sleep_enabled: bool,
    /// Configured autonomous agent permission tier.
    pub autonomy_level: AgentAutonomyLevel,
    /// Whether high-contrast visual styling is enabled for accessibility.
    pub high_contrast_mode: bool,
    /// UI text scaling factor (sanitized into `[0.5, 3.0]` via [`Self::sanitized_font_scale`]).
    pub font_scale: f32,
    /// Configurable keyboard shortcut bindings (WCAG 2.2 SC 2.1.4).
    #[serde(default)]
    pub shortcuts: ShortcutMap,
}

impl Default for GranularSettingsModel {
    fn default() -> Self {
        Self::from_config(&BrowserConfig::default())
    }
}

impl GranularSettingsModel {
    /// Builds a UI settings model from a core [`BrowserConfig`].
    #[must_use]
    pub fn from_config(config: &BrowserConfig) -> Self {
        Self {
            adblock_enabled: config.privacy.adblock_enabled,
            strict_taint_firewall: config.privacy.strict_taint_firewall,
            zero_token_sleep_enabled: config.agent.zero_token_sleep_enabled,
            autonomy_level: config.agent.autonomy_level,
            high_contrast_mode: config.accessibility.high_contrast_mode,
            font_scale: config.accessibility.clamped_font_scale(),
            shortcuts: ShortcutMap::default(),
        }
    }

    /// Applies UI settings changes back onto a core [`BrowserConfig`].
    pub fn apply_to_config(&self, config: &mut BrowserConfig) {
        config.privacy.adblock_enabled = self.adblock_enabled;
        config.privacy.strict_taint_firewall = self.strict_taint_firewall;
        config.agent.zero_token_sleep_enabled = self.zero_token_sleep_enabled;
        config.agent.autonomy_level = self.autonomy_level;
        config.accessibility.high_contrast_mode = self.high_contrast_mode;
        config.accessibility.font_scale = self.sanitized_font_scale();
    }

    /// Remaps a keyboard shortcut binding (WCAG 2.2 SC 2.1.4).
    pub fn remap_shortcut(&mut self, action: ShortcutAction, binding: ShortcutBinding) {
        self.shortcuts.remap(action, binding);
    }

    /// Disables a keyboard shortcut binding so it cannot conflict with assistive tools.
    pub fn disable_shortcut(&mut self, action: ShortcutAction) {
        self.shortcuts.disable(action);
    }

    /// Returns `font_scale` clamped to `[0.5, 3.0]`, replacing non-finite values with `1.0`.
    #[must_use]
    pub fn sanitized_font_scale(&self) -> f32 {
        if self.font_scale.is_finite() {
            self.font_scale.clamp(0.5, 3.0)
        } else {
            1.0
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitized_font_scale_handles_non_finite_and_out_of_bounds_values() {
        let mut settings = GranularSettingsModel::default();

        for (raw, expected) in [
            (f32::NAN, 1.0),
            (f32::INFINITY, 1.0),
            (f32::NEG_INFINITY, 1.0),
            (0.1, 0.5),
            (0.5, 0.5),
            (1.5, 1.5),
            (3.0, 3.0),
            (99.0, 3.0),
        ] {
            settings.font_scale = raw;
            let sanitized = settings.sanitized_font_scale();
            assert!(
                sanitized.is_finite(),
                "sanitized_font_scale must be finite for input {raw}"
            );
            assert!(
                (sanitized - expected).abs() < f32::EPSILON,
                "expected {expected} for font_scale={raw}, got {sanitized}"
            );
        }
    }

    #[test]
    fn settings_round_trip_persists_accessibility_and_autonomy_through_toml() {
        for autonomy in [
            AgentAutonomyLevel::ReadOnly,
            AgentAutonomyLevel::Supervised,
            AgentAutonomyLevel::Autonomous,
        ] {
            let mut cfg = BrowserConfig::default();
            let mut ui = GranularSettingsModel::from_config(&cfg);
            ui.autonomy_level = autonomy;
            ui.high_contrast_mode = true;
            ui.font_scale = 2.0;
            ui.apply_to_config(&mut cfg);

            let toml = cfg.to_toml().expect("config should serialize to TOML");
            let cfg_roundtrip =
                BrowserConfig::from_toml(&toml).expect("config should deserialize from TOML");
            let reloaded = GranularSettingsModel::from_config(&cfg_roundtrip);

            assert_eq!(reloaded.autonomy_level, autonomy);
            assert!(reloaded.high_contrast_mode);
            assert!((reloaded.font_scale - 2.0).abs() < f32::EPSILON);
        }
    }

    #[test]
    fn from_config_and_apply_to_config_clamp_invalid_font_scales() {
        let mut cfg = BrowserConfig::default();
        cfg.accessibility.font_scale = f32::NAN;
        let ui = GranularSettingsModel::from_config(&cfg);
        assert!((ui.font_scale - 1.0).abs() < f32::EPSILON);

        let mut out_of_range = GranularSettingsModel {
            font_scale: 9.5,
            high_contrast_mode: true,
            ..GranularSettingsModel::default()
        };
        out_of_range.apply_to_config(&mut cfg);
        assert!(cfg.accessibility.high_contrast_mode);
        assert!((cfg.accessibility.font_scale - 3.0).abs() < f32::EPSILON);

        out_of_range.font_scale = 0.1;
        out_of_range.apply_to_config(&mut cfg);
        assert!((cfg.accessibility.font_scale - 0.5).abs() < f32::EPSILON);
    }
}
