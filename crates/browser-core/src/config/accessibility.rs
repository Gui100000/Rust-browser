use serde::{Deserialize, Serialize};

/// Default BCP 47 UI language tag used when no explicit locale is configured (WCAG 2.2 SC 3.1.1).
pub const DEFAULT_UI_LANGUAGE: &str = "en-US";

/// Returns the default BCP 47 UI language tag (`"en-US"`).
#[must_use]
pub fn default_ui_language() -> String {
    DEFAULT_UI_LANGUAGE.to_owned()
}

/// User-configured browser chrome and web content color scheme preference.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum ThemePreference {
    /// Follow the host operating system's light or dark appearance (falling back to Light).
    #[default]
    System,
    /// Always use the light theme regardless of OS appearance.
    Light,
    /// Always use the dark theme regardless of OS appearance.
    Dark,
}

impl ThemePreference {
    /// Resolves whether dark mode should be active given an optional host OS dark-mode hint.
    ///
    /// When set to [`Self::System`] and `os_prefers_dark` is `None` (for example, in headless
    /// sessions without a display server), this deterministically falls back to `false` (light).
    #[must_use]
    pub const fn resolves_to_dark(self, os_prefers_dark: Option<bool>) -> bool {
        match self {
            Self::System => matches!(os_prefers_dark, Some(true)),
            Self::Light => false,
            Self::Dark => true,
        }
    }
}

/// Accessibility preferences persisted in [`crate::config::BrowserConfig`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct AccessibilityConfig {
    /// Enables high-contrast mode (WCAG 2.2 SC 1.4.3 / Technique G174).
    pub high_contrast_mode: bool,
    /// Text scaling factor supporting at least 200% resize (WCAG 2.2 SC 1.4.4 / Technique G178).
    pub font_scale: f32,
    /// Reduces non-essential motion and animations in browser chrome (WCAG 2.2 SC 2.3.3).
    #[serde(default)]
    pub prefers_reduced_motion: bool,
    /// BCP 47 language tag for browser chrome and assistive-technology announcements (WCAG 2.2 SC 3.1.1).
    #[serde(default = "default_ui_language")]
    pub ui_language: String,
    /// Color scheme preference (`system`, `light`, or `dark`) synchronized across chrome and web content.
    #[serde(default)]
    pub theme_preference: ThemePreference,
}

impl Default for AccessibilityConfig {
    fn default() -> Self {
        Self {
            high_contrast_mode: false,
            font_scale: 1.0,
            prefers_reduced_motion: false,
            ui_language: default_ui_language(),
            theme_preference: ThemePreference::default(),
        }
    }
}

impl AccessibilityConfig {
    /// Returns `font_scale` clamped to `0.5..=3.0` (WCAG 2.2 SC 1.4.4),
    /// replacing non-finite values (`NaN`, `±inf`) with `1.0`.
    #[must_use]
    pub fn clamped_font_scale(&self) -> f32 {
        if self.font_scale.is_finite() {
            self.font_scale.clamp(0.5, 3.0)
        } else {
            1.0
        }
    }
}
