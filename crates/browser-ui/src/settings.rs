//! Granular user-facing settings model bridging `browser-ui` and [`browser_core::BrowserConfig`].

pub use browser_core::{AgentAutonomyLevel, ThemePreference};
use browser_core::{BrowserConfig, ShortcutBindingConfig, default_ui_language, validate_bcp47_tag};
use serde::{Deserialize, Serialize};

use crate::input::{ShortcutAction, ShortcutBinding, ShortcutMap};

const fn default_true() -> bool {
    true
}

/// Granular user-facing settings model bridging `browser-ui` and `browser-core`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GranularSettingsModel {
    /// Whether built-in ad and tracker blocking is enabled.
    pub adblock_enabled: bool,
    /// Whether the taint firewall operates in strict mode.
    pub strict_taint_firewall: bool,
    /// Whether Global Privacy Control (`Sec-GPC: 1` / `navigator.globalPrivacyControl`) is enabled.
    #[serde(default = "default_true")]
    pub global_privacy_control: bool,
    /// Whether Do Not Track (`DNT: 1` / `navigator.doNotTrack = "1"`) is enabled.
    #[serde(default)]
    pub send_do_not_track: bool,
    /// Whether Zero-Token Sleep suspends agent emissions during human handoff.
    pub zero_token_sleep_enabled: bool,
    /// Configured autonomous agent permission tier.
    pub autonomy_level: AgentAutonomyLevel,
    /// Whether high-contrast visual styling is enabled for accessibility.
    pub high_contrast_mode: bool,
    /// UI text scaling factor (sanitized into `[0.5, 3.0]` via [`Self::sanitized_font_scale`]).
    pub font_scale: f32,
    /// Whether non-essential animations and motion should be reduced (WCAG 2.2 SC 2.3.3).
    #[serde(default)]
    pub prefers_reduced_motion: bool,
    /// Active BCP 47 UI language tag for chrome and assistive technologies (WCAG 2.2 SC 3.1.1).
    #[serde(default = "browser_core::default_ui_language")]
    pub ui_language: String,
    /// Color scheme preference (`system`, `light`, or `dark`) for browser chrome and web pages.
    #[serde(default)]
    pub theme_preference: ThemePreference,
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
    ///
    /// Starts from [`ShortcutMap::default`] and overlays any recognized entries present in
    /// `config.shortcuts` so partial `[shortcuts]` tables preserve defaults for omitted actions.
    #[must_use]
    pub fn from_config(config: &BrowserConfig) -> Self {
        let mut shortcuts = ShortcutMap::default();
        for (action_key, binding_cfg) in &config.shortcuts {
            if let Some(action) = ShortcutAction::from_config_key(action_key)
                && !binding_cfg.key.trim().is_empty()
            {
                shortcuts.remap(
                    action,
                    ShortcutBinding {
                        key: binding_cfg.key.clone(),
                        ctrl: binding_cfg.ctrl,
                        alt: binding_cfg.alt,
                        shift: binding_cfg.shift,
                        meta: binding_cfg.meta,
                        enabled: binding_cfg.enabled,
                    },
                );
            }
        }

        Self {
            adblock_enabled: config.privacy.adblock_enabled,
            strict_taint_firewall: config.privacy.strict_taint_firewall,
            global_privacy_control: config.privacy.global_privacy_control,
            send_do_not_track: config.privacy.send_do_not_track,
            zero_token_sleep_enabled: config.agent.zero_token_sleep_enabled,
            autonomy_level: config.agent.autonomy_level,
            high_contrast_mode: config.accessibility.high_contrast_mode,
            font_scale: config.accessibility.clamped_font_scale(),
            prefers_reduced_motion: config.accessibility.prefers_reduced_motion,
            ui_language: config.accessibility.ui_language.clone(),
            theme_preference: config.accessibility.theme_preference,
            shortcuts,
        }
    }

    /// Applies UI settings changes back onto a core [`BrowserConfig`].
    pub fn apply_to_config(&self, config: &mut BrowserConfig) {
        config.privacy.adblock_enabled = self.adblock_enabled;
        config.privacy.strict_taint_firewall = self.strict_taint_firewall;
        config.privacy.global_privacy_control = self.global_privacy_control;
        config.privacy.send_do_not_track = self.send_do_not_track;
        config.agent.zero_token_sleep_enabled = self.zero_token_sleep_enabled;
        config.agent.autonomy_level = self.autonomy_level;
        config.accessibility.high_contrast_mode = self.high_contrast_mode;
        config.accessibility.font_scale = self.sanitized_font_scale();
        config.accessibility.prefers_reduced_motion = self.prefers_reduced_motion;
        config
            .accessibility
            .ui_language
            .clone_from(&self.ui_language);
        config.accessibility.theme_preference = self.theme_preference;
        config.shortcuts = self
            .shortcuts
            .bindings
            .iter()
            .map(|(&action, binding)| {
                (
                    action.as_config_key().to_owned(),
                    ShortcutBindingConfig {
                        key: binding.key.clone(),
                        ctrl: binding.ctrl,
                        alt: binding.alt,
                        shift: binding.shift,
                        meta: binding.meta,
                        enabled: binding.enabled,
                    },
                )
            })
            .collect();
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

    /// Returns `ui_language` when it is a valid BCP 47 tag, falling back to `"en-US"` otherwise.
    #[must_use]
    pub fn sanitized_ui_language(&self) -> String {
        if validate_bcp47_tag(&self.ui_language) {
            self.ui_language.clone()
        } else {
            default_ui_language()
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
            ui.prefers_reduced_motion = true;
            ui.ui_language = "fr-CA".to_owned();
            ui.apply_to_config(&mut cfg);

            let toml = cfg.to_toml().expect("config should serialize to TOML");
            let cfg_roundtrip =
                BrowserConfig::from_toml(&toml).expect("config should deserialize from TOML");
            let reloaded = GranularSettingsModel::from_config(&cfg_roundtrip);

            assert_eq!(reloaded.autonomy_level, autonomy);
            assert!(reloaded.high_contrast_mode);
            assert!((reloaded.font_scale - 2.0).abs() < f32::EPSILON);
            assert!(reloaded.prefers_reduced_motion);
            assert_eq!(reloaded.ui_language, "fr-CA");
            assert_eq!(reloaded.theme_preference, ThemePreference::System);
        }
    }

    #[test]
    fn theme_preference_round_trips_through_granular_settings_and_config_toml() {
        for pref in [
            ThemePreference::System,
            ThemePreference::Light,
            ThemePreference::Dark,
        ] {
            let mut cfg = BrowserConfig::default();
            let mut ui = GranularSettingsModel::from_config(&cfg);
            ui.theme_preference = pref;
            ui.apply_to_config(&mut cfg);
            assert_eq!(cfg.accessibility.theme_preference, pref);

            let toml = cfg.to_toml().expect("config should serialize to TOML");
            let parsed =
                BrowserConfig::from_toml(&toml).expect("config should deserialize from TOML");
            let reloaded = GranularSettingsModel::from_config(&parsed);
            assert_eq!(reloaded.theme_preference, pref);
        }
    }

    #[test]
    fn sanitized_ui_language_falls_back_on_invalid_bcp47_tags() {
        let mut settings = GranularSettingsModel::default();
        assert_eq!(settings.ui_language, "en-US");
        assert!(!settings.prefers_reduced_motion);

        settings.ui_language = "es-419".to_owned();
        assert_eq!(settings.sanitized_ui_language(), "es-419");

        for invalid in ["", "en_US", "en--US", "e", "12-US"] {
            settings.ui_language = invalid.to_owned();
            assert_eq!(
                settings.sanitized_ui_language(),
                "en-US",
                "expected invalid ui_language '{invalid}' to fall back to en-US"
            );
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

    #[test]
    fn shortcuts_round_trip_through_config_toml_preserves_remaps_and_disabled_entries() {
        let mut cfg = BrowserConfig::default();
        let mut ui = GranularSettingsModel::from_config(&cfg);
        ui.remap_shortcut(
            ShortcutAction::ToggleTabSidebar,
            ShortcutBinding::new("T", false, false, false, true),
        );
        ui.disable_shortcut(ShortcutAction::EmergencyStop);
        ui.apply_to_config(&mut cfg);

        let toml = cfg
            .to_toml()
            .expect("config with shortcuts should serialize");
        let parsed_cfg =
            BrowserConfig::from_toml(&toml).expect("config with shortcuts should deserialize");
        let reloaded = GranularSettingsModel::from_config(&parsed_cfg);

        assert_eq!(reloaded.shortcuts, ui.shortcuts);
        assert_eq!(
            reloaded.shortcuts.resolve_combo("Cmd+T"),
            Some(ShortcutAction::ToggleTabSidebar)
        );
        assert_eq!(reloaded.shortcuts.resolve_combo("Ctrl+Shift+Escape"), None);
        assert_eq!(reloaded.shortcuts.resolve_combo("Cmd+Shift+Escape"), None);
        assert_eq!(
            reloaded.shortcuts.resolve_combo("Cmd+L"),
            Some(ShortcutAction::FocusUrlBar)
        );
    }

    #[test]
    fn partial_shortcuts_config_overlays_onto_defaults_without_dropping_omitted_actions() {
        let partial_toml = r#"
            execution_mode = "gui"
            default_homepage = "about:blank"

            [privacy]
            adblock_enabled = true
            strict_taint_firewall = true
            send_do_not_track = true

            [agent]
            circuit_breaker_max_repeats = 3
            zero_token_sleep_enabled = true
            incremental_semantic_diff = true

            [shortcuts.toggle_tab_sidebar]
            key = "Y"
            ctrl = true
            enabled = true
        "#;
        let cfg =
            BrowserConfig::from_toml(partial_toml).expect("partial [shortcuts] TOML should parse");
        let ui = GranularSettingsModel::from_config(&cfg);

        // Overridden action reflects the TOML value (and inherits Cmd/Meta aliasing).
        assert_eq!(
            ui.shortcuts.resolve_combo("Ctrl+Y"),
            Some(ShortcutAction::ToggleTabSidebar)
        );
        assert_eq!(
            ui.shortcuts.resolve_combo("Cmd+Y"),
            Some(ShortcutAction::ToggleTabSidebar)
        );
        assert_eq!(ui.shortcuts.resolve_combo("Ctrl+B"), None);

        // Omitted actions retain their default bindings.
        assert_eq!(
            ui.shortcuts.resolve_combo("Ctrl+L"),
            Some(ShortcutAction::FocusUrlBar)
        );
        assert_eq!(
            ui.shortcuts.resolve_combo("Cmd+Shift+Escape"),
            Some(ShortcutAction::EmergencyStop)
        );
        assert_eq!(
            ui.shortcuts.resolve_combo("Escape"),
            Some(ShortcutAction::DismissOverlay)
        );
    }

    #[test]
    fn privacy_signals_round_trip_through_granular_settings_and_config_toml() {
        let mut cfg = BrowserConfig::default();
        let mut ui = GranularSettingsModel::from_config(&cfg);
        assert!(ui.global_privacy_control);
        assert!(!ui.send_do_not_track);

        ui.global_privacy_control = false;
        ui.send_do_not_track = true;
        ui.apply_to_config(&mut cfg);
        assert!(!cfg.privacy.global_privacy_control);
        assert!(cfg.privacy.send_do_not_track);

        let toml = cfg.to_toml().expect("config should serialize to TOML");
        let parsed = BrowserConfig::from_toml(&toml).expect("config should parse from TOML");
        let reloaded = GranularSettingsModel::from_config(&parsed);
        assert!(!reloaded.global_privacy_control);
        assert!(reloaded.send_do_not_track);
    }
}
