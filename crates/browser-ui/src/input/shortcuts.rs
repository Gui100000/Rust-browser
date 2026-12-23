use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

/// Standard multiplicative step factor for keyboard viewport zoom shortcuts (`Ctrl/Cmd+=`,
/// `Ctrl/Cmd++`, `Ctrl/Cmd+-`), stepping from 100% to 125% (`1.25`) or 80% (`1.0 / 1.25`).
pub const VIEWPORT_ZOOM_STEP_FACTOR: f32 = 1.25;

/// Logical shortcut action that can be remapped or disabled (WCAG 2.2 SC 2.1.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ShortcutAction {
    /// Moves keyboard focus to the URL / address bar.
    FocusUrlBar,
    /// Triggers an immediate emergency stop of autonomous agent execution.
    EmergencyStop,
    /// Focuses or toggles the vertical tree-tab sidebar landmark.
    ToggleTabSidebar,
    /// Dismisses an active modal overlay or safety prompt.
    DismissOverlay,
    /// Navigates backward in the active tab's history.
    NavigateBack,
    /// Navigates forward in the active tab's history.
    NavigateForward,
    /// Reloads the active page.
    ReloadPage,
    /// Stops an in-progress page load.
    StopLoading,
    /// Opens a new browser tab.
    NewTab,
    /// Closes the active browser tab.
    CloseTab,
    /// Toggles the Bookmarks drawer.
    ToggleBookmarksDrawer,
    /// Toggles the History drawer.
    ToggleHistoryDrawer,
    /// Toggles the Downloads drawer.
    ToggleDownloadsDrawer,
    /// Toggles the live AI Inspector & rollback panel.
    ToggleAiInspector,
    /// Toggles the segmented Action Log viewer panel.
    ToggleActionLog,
    /// Toggles the per-tab Dual/Secondary Context control panel.
    ToggleTabContextPanel,
    /// Opens or focuses the in-page Find-in-Page search bar (`Ctrl+F` / `Cmd+F`).
    FindInPage,
    /// Increases the active web viewport zoom level (`Ctrl+=` / `Ctrl++` / `Cmd+=` / `Cmd++`).
    ZoomIn,
    /// Decreases the active web viewport zoom level (`Ctrl+-` / `Cmd+-`).
    ZoomOut,
    /// Resets the active web viewport zoom level to 100% (`Ctrl+0` / `Cmd+0`).
    ResetZoom,
}

impl ShortcutAction {
    /// Returns the canonical `snake_case` configuration key for this shortcut action.
    #[must_use]
    pub const fn as_config_key(self) -> &'static str {
        match self {
            Self::FocusUrlBar => "focus_url_bar",
            Self::EmergencyStop => "emergency_stop",
            Self::ToggleTabSidebar => "toggle_tab_sidebar",
            Self::DismissOverlay => "dismiss_overlay",
            Self::NavigateBack => "navigate_back",
            Self::NavigateForward => "navigate_forward",
            Self::ReloadPage => "reload_page",
            Self::StopLoading => "stop_loading",
            Self::NewTab => "new_tab",
            Self::CloseTab => "close_tab",
            Self::ToggleBookmarksDrawer => "toggle_bookmarks_drawer",
            Self::ToggleHistoryDrawer => "toggle_history_drawer",
            Self::ToggleDownloadsDrawer => "toggle_downloads_drawer",
            Self::ToggleAiInspector => "toggle_ai_inspector",
            Self::ToggleActionLog => "toggle_action_log",
            Self::ToggleTabContextPanel => "toggle_tab_context_panel",
            Self::FindInPage => "find_in_page",
            Self::ZoomIn => "zoom_in",
            Self::ZoomOut => "zoom_out",
            Self::ResetZoom => "reset_zoom",
        }
    }

    /// Parses a canonical `snake_case` configuration key into a [`ShortcutAction`].
    #[must_use]
    pub fn from_config_key(key: &str) -> Option<Self> {
        match key {
            "focus_url_bar" => Some(Self::FocusUrlBar),
            "emergency_stop" => Some(Self::EmergencyStop),
            "toggle_tab_sidebar" => Some(Self::ToggleTabSidebar),
            "dismiss_overlay" => Some(Self::DismissOverlay),
            "navigate_back" => Some(Self::NavigateBack),
            "navigate_forward" => Some(Self::NavigateForward),
            "reload_page" => Some(Self::ReloadPage),
            "stop_loading" => Some(Self::StopLoading),
            "new_tab" => Some(Self::NewTab),
            "close_tab" => Some(Self::CloseTab),
            "toggle_bookmarks_drawer" => Some(Self::ToggleBookmarksDrawer),
            "toggle_history_drawer" => Some(Self::ToggleHistoryDrawer),
            "toggle_downloads_drawer" => Some(Self::ToggleDownloadsDrawer),
            "toggle_ai_inspector" => Some(Self::ToggleAiInspector),
            "toggle_action_log" => Some(Self::ToggleActionLog),
            "toggle_tab_context_panel" => Some(Self::ToggleTabContextPanel),
            "find_in_page" => Some(Self::FindInPage),
            "zoom_in" => Some(Self::ZoomIn),
            "zoom_out" => Some(Self::ZoomOut),
            "reset_zoom" => Some(Self::ResetZoom),
            _ => None,
        }
    }
}

/// Modifier-aware keyboard shortcut binding supporting remapping and disabling.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShortcutBinding {
    /// Primary key name (case-insensitive, e.g., `"L"` or `"Escape"`).
    pub key: String,
    /// Whether the `Ctrl` / `Control` modifier must be held.
    pub ctrl: bool,
    /// Whether the `Alt` / `Option` modifier must be held.
    pub alt: bool,
    /// Whether the `Shift` modifier must be held.
    pub shift: bool,
    /// Whether the `Meta` / `Cmd` / `Super` modifier must be held.
    pub meta: bool,
    /// Whether this shortcut binding is currently active.
    pub enabled: bool,
}

impl ShortcutBinding {
    /// Creates an enabled shortcut binding with explicit modifiers.
    #[must_use]
    pub fn new(key: impl Into<String>, ctrl: bool, alt: bool, shift: bool, meta: bool) -> Self {
        Self {
            key: key.into(),
            ctrl,
            alt,
            shift,
            meta,
            enabled: true,
        }
    }

    /// Returns `true` if at least one non-printable modifier (`Ctrl`, `Alt`, or `Meta`/`Cmd`) is active.
    #[must_use]
    pub const fn has_non_printable_modifier(&self) -> bool {
        self.ctrl || self.alt || self.meta
    }

    /// Verifies compliance with WCAG 2.2 SC 2.1.4 (Character Key Shortcuts):
    /// a shortcut must either be disabled, use a non-printable modifier (`Ctrl`/`Alt`/`Meta`),
    /// or bind to a non-printable named key (such as `Escape`).
    #[must_use]
    pub fn is_wcag_214_compliant(&self) -> bool {
        !self.enabled || self.has_non_printable_modifier() || self.key.chars().count() > 1
    }

    /// Checks whether a serialized combo string (e.g. `"Ctrl+L"`, `"Cmd+L"`, `"Ctrl+Shift+Escape"`)
    /// matches this binding when enabled.
    #[must_use]
    pub fn matches_combo(&self, combo: &str) -> bool {
        if !self.enabled {
            return false;
        }
        let mut ctrl = false;
        let mut alt = false;
        let mut shift = false;
        let mut meta = false;
        let mut key_part: Option<&str> = None;

        let trimmed = combo.trim();
        let (modifier_segment, explicit_plus_key) = if trimmed == "+" {
            ("", true)
        } else if let Some(prefix) = trimmed.strip_suffix("++") {
            (prefix, true)
        } else {
            (trimmed, false)
        };

        for token in modifier_segment
            .split('+')
            .map(str::trim)
            .filter(|t| !t.is_empty())
        {
            match token.to_ascii_lowercase().as_str() {
                "ctrl" | "control" => ctrl = true,
                "alt" | "option" => alt = true,
                "shift" => shift = true,
                "meta" | "cmd" | "command" | "super" => meta = true,
                _ => key_part = Some(token),
            }
        }
        if explicit_plus_key {
            key_part = Some("+");
        }

        let Some(key) = key_part else {
            return false;
        };

        self.ctrl == ctrl
            && self.alt == alt
            && self.shift == shift
            && self.meta == meta
            && self.key.eq_ignore_ascii_case(key)
    }
}

/// Configurable map of browser chrome keyboard shortcuts (WCAG 2.2 SC 2.1.4).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShortcutMap {
    /// Mapping from logical [`ShortcutAction`] values to their active or disabled [`ShortcutBinding`].
    pub bindings: BTreeMap<ShortcutAction, ShortcutBinding>,
}

impl Default for ShortcutMap {
    fn default() -> Self {
        let mut bindings = BTreeMap::new();
        bindings.insert(
            ShortcutAction::FocusUrlBar,
            ShortcutBinding::new("L", true, false, false, false),
        );
        bindings.insert(
            ShortcutAction::EmergencyStop,
            ShortcutBinding::new("Escape", true, false, true, false),
        );
        bindings.insert(
            ShortcutAction::ToggleTabSidebar,
            ShortcutBinding::new("B", true, false, false, false),
        );
        bindings.insert(
            ShortcutAction::DismissOverlay,
            ShortcutBinding::new("Escape", false, false, false, false),
        );
        bindings.insert(
            ShortcutAction::NavigateBack,
            ShortcutBinding::new("Left", false, true, false, false),
        );
        bindings.insert(
            ShortcutAction::NavigateForward,
            ShortcutBinding::new("Right", false, true, false, false),
        );
        bindings.insert(
            ShortcutAction::ReloadPage,
            ShortcutBinding::new("R", true, false, false, false),
        );
        bindings.insert(
            ShortcutAction::StopLoading,
            ShortcutBinding::new("S", true, false, true, false),
        );
        bindings.insert(
            ShortcutAction::NewTab,
            ShortcutBinding::new("T", true, false, false, false),
        );
        bindings.insert(
            ShortcutAction::CloseTab,
            ShortcutBinding::new("W", true, false, false, false),
        );
        bindings.insert(
            ShortcutAction::ToggleBookmarksDrawer,
            ShortcutBinding::new("O", true, false, true, false),
        );
        bindings.insert(
            ShortcutAction::ToggleHistoryDrawer,
            ShortcutBinding::new("H", true, false, false, false),
        );
        bindings.insert(
            ShortcutAction::ToggleDownloadsDrawer,
            ShortcutBinding::new("J", true, false, false, false),
        );
        bindings.insert(
            ShortcutAction::ToggleAiInspector,
            ShortcutBinding::new("I", true, false, true, false),
        );
        bindings.insert(
            ShortcutAction::ToggleActionLog,
            ShortcutBinding::new("L", true, false, true, false),
        );
        bindings.insert(
            ShortcutAction::ToggleTabContextPanel,
            ShortcutBinding::new("C", true, false, true, false),
        );
        bindings.insert(
            ShortcutAction::FindInPage,
            ShortcutBinding::new("F", true, false, false, false),
        );
        bindings.insert(
            ShortcutAction::ZoomIn,
            ShortcutBinding::new("=", true, false, false, false),
        );
        bindings.insert(
            ShortcutAction::ZoomOut,
            ShortcutBinding::new("-", true, false, false, false),
        );
        bindings.insert(
            ShortcutAction::ResetZoom,
            ShortcutBinding::new("0", true, false, false, false),
        );
        Self { bindings }
    }
}

impl ShortcutMap {
    /// Remaps `action` to `binding`.
    pub fn remap(&mut self, action: ShortcutAction, binding: ShortcutBinding) {
        self.bindings.insert(action, binding);
    }

    /// Disables the shortcut for `action` (WCAG 2.2 SC 2.1.4 turn-off mechanism).
    pub fn disable(&mut self, action: ShortcutAction) {
        if let Some(binding) = self.bindings.get_mut(&action) {
            binding.enabled = false;
        }
    }

    /// Resolves a key combo string to a matching enabled [`ShortcutAction`].
    ///
    /// Exact bindings are checked first so explicit `Meta` / `Cmd` remappings always take
    /// precedence. If no exact binding matches, every enabled `Ctrl`-based binding with
    /// `meta == false` is also tested with `Meta` / `Cmd` substituted for `Ctrl` to support
    /// ergonomic macOS and iPadOS hardware keyboard shortcuts (e.g., `"Cmd+L"`, `"Cmd+B"`,
    /// `"Cmd+Shift+Escape"`). Finally, default history navigation bindings (`Alt+Left` and
    /// `Alt+Right`) also match their standard macOS secondary bindings (`"Cmd+["` / `"Meta+["`
    /// and `"Cmd+]"` / `"Meta+]"`). Disabled bindings, remapped navigation bindings, and
    /// non-`Ctrl` bindings (such as [`ShortcutAction::DismissOverlay`]) are never aliased.
    #[must_use]
    pub fn resolve_combo(&self, combo: &str) -> Option<ShortcutAction> {
        for (&action, binding) in &self.bindings {
            if binding.matches_combo(combo) {
                return Some(action);
            }
        }

        for (&action, binding) in &self.bindings {
            if binding.enabled && binding.ctrl && !binding.meta {
                let mut mac_alias = binding.clone();
                mac_alias.ctrl = false;
                mac_alias.meta = true;
                if mac_alias.matches_combo(combo) {
                    return Some(action);
                }
            }
        }

        for (&action, binding) in &self.bindings {
            if let Some(secondary) = Self::macos_secondary_binding(action, binding)
                && secondary.matches_combo(combo)
            {
                return Some(action);
            }
            if Self::matches_zoom_in_alias(action, binding, combo) {
                return Some(action);
            }
        }

        None
    }

    fn matches_zoom_in_alias(
        action: ShortcutAction,
        primary: &ShortcutBinding,
        combo: &str,
    ) -> bool {
        if action != ShortcutAction::ZoomIn
            || !primary.enabled
            || !primary.ctrl
            || primary.alt
            || primary.shift
            || primary.meta
            || primary.key != "="
        {
            return false;
        }
        let aliases = [
            ShortcutBinding::new("+", true, false, false, false),
            ShortcutBinding::new("+", false, false, false, true),
            ShortcutBinding::new("+", true, false, true, false),
            ShortcutBinding::new("+", false, false, true, true),
            ShortcutBinding::new("=", true, false, true, false),
            ShortcutBinding::new("=", false, false, true, true),
        ];
        aliases.iter().any(|alias| alias.matches_combo(combo))
    }

    fn macos_secondary_binding(
        action: ShortcutAction,
        primary: &ShortcutBinding,
    ) -> Option<ShortcutBinding> {
        if !primary.enabled {
            return None;
        }
        match action {
            ShortcutAction::NavigateBack
                if !primary.ctrl
                    && primary.alt
                    && !primary.shift
                    && !primary.meta
                    && primary.key.eq_ignore_ascii_case("Left") =>
            {
                Some(ShortcutBinding::new("[", false, false, false, true))
            }
            ShortcutAction::NavigateForward
                if !primary.ctrl
                    && primary.alt
                    && !primary.shift
                    && !primary.meta
                    && primary.key.eq_ignore_ascii_case("Right") =>
            {
                Some(ShortcutBinding::new("]", false, false, false, true))
            }
            _ => None,
        }
    }
}
