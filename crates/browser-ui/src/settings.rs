use browser_core::BrowserConfig;
use serde::{Deserialize, Serialize};

use crate::input::{ShortcutAction, ShortcutBinding, ShortcutMap};

/// Granular AI agent autonomy tier configurable in settings.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum AgentAutonomyLevel {
    /// Agent may only read and summarize pages.
    ReadOnly,
    /// Agent may navigate and click, pausing on form submissions and payments.
    #[default]
    Supervised,
    /// Full autonomous mode within taint firewall and circuit breaker limits.
    Autonomous,
}

/// Granular user-facing settings model bridging `browser-ui` and `browser-core`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GranularSettingsModel {
    pub adblock_enabled: bool,
    pub strict_taint_firewall: bool,
    pub zero_token_sleep_enabled: bool,
    pub autonomy_level: AgentAutonomyLevel,
    pub high_contrast_mode: bool,
    pub font_scale: f32,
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
            autonomy_level: AgentAutonomyLevel::Supervised,
            high_contrast_mode: false,
            font_scale: 1.0,
            shortcuts: ShortcutMap::default(),
        }
    }

    /// Applies UI settings changes back onto a core [`BrowserConfig`].
    pub fn apply_to_config(&self, config: &mut BrowserConfig) {
        config.privacy.adblock_enabled = self.adblock_enabled;
        config.privacy.strict_taint_firewall = self.strict_taint_firewall;
        config.agent.zero_token_sleep_enabled = self.zero_token_sleep_enabled;
    }

    /// Remaps a keyboard shortcut binding (WCAG 2.2 SC 2.1.4).
    pub fn remap_shortcut(&mut self, action: ShortcutAction, binding: ShortcutBinding) {
        self.shortcuts.remap(action, binding);
    }

    /// Disables a keyboard shortcut binding so it cannot conflict with assistive tools.
    pub fn disable_shortcut(&mut self, action: ShortcutAction) {
        self.shortcuts.disable(action);
    }
}
