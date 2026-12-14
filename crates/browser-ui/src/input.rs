use std::collections::BTreeMap;

use browser_core::TabId;
use serde::{Deserialize, Serialize};

use crate::accessibility::ChromeFocusTarget;
use crate::safety_prompt::SafetyPromptActionKind;

/// Mouse or stylus button identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PointerButton {
    Primary,
    Secondary,
    Middle,
}

/// Touch swipe gesture direction for mobile/tablet navigation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SwipeDirection {
    Left,
    Right,
    Up,
    Down,
}

/// Keyboard arrow direction for tree-tab and dialog navigation (WCAG 2.2 SC 2.1.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ArrowDirection {
    Up,
    Down,
    Left,
    Right,
}

/// Unified touch, pointer, and keyboard input abstraction.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum InputEvent {
    PointerClick {
        x: f32,
        y: f32,
        button: PointerButton,
    },
    TouchTap {
        x: f32,
        y: f32,
        finger_id: u32,
    },
    TouchSwipe {
        direction: SwipeDirection,
        distance_px: f32,
    },
    KeyboardShortcut {
        combo: String,
    },
    EmergencyStopHotkey,
    /// Advances sequential keyboard focus to the next landmark or dialog control (`Tab`).
    FocusNext,
    /// Moves sequential keyboard focus to the previous landmark or dialog control (`Shift+Tab`).
    FocusPrevious,
    /// Directional arrow navigation within tree tabs or modal overlays.
    ArrowMove {
        direction: ArrowDirection,
    },
    /// Activates the currently focused control (`Enter` or `Space`).
    ActivateFocused,
    /// Dismisses an active modal overlay safely (`Escape`, WCAG 2.2 SC 2.1.2).
    DismissOverlay,
}

/// Logical shortcut action that can be remapped or disabled (WCAG 2.2 SC 2.1.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ShortcutAction {
    FocusUrlBar,
    EmergencyStop,
    ToggleTabSidebar,
    DismissOverlay,
}

/// Modifier-aware keyboard shortcut binding supporting remapping and disabling.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShortcutBinding {
    pub key: String,
    pub ctrl: bool,
    pub alt: bool,
    pub shift: bool,
    pub meta: bool,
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

        for token in combo.split('+').map(str::trim).filter(|t| !t.is_empty()) {
            match token.to_ascii_lowercase().as_str() {
                "ctrl" | "control" => ctrl = true,
                "alt" | "option" => alt = true,
                "shift" => shift = true,
                "meta" | "cmd" | "command" | "super" => meta = true,
                _ => key_part = Some(token),
            }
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
    /// Also accepts `"Cmd+L"` / `"Meta+L"` as an ergonomic macOS alias for [`ShortcutAction::FocusUrlBar`]
    /// when `FocusUrlBar` is enabled with its default `Ctrl+L` binding.
    #[must_use]
    pub fn resolve_combo(&self, combo: &str) -> Option<ShortcutAction> {
        for (&action, binding) in &self.bindings {
            if binding.matches_combo(combo) {
                return Some(action);
            }
        }

        if let Some(focus_url) = self.bindings.get(&ShortcutAction::FocusUrlBar) {
            if focus_url.enabled && focus_url.ctrl && !focus_url.meta {
                let mut mac_alias = focus_url.clone();
                mac_alias.ctrl = false;
                mac_alias.meta = true;
                if mac_alias.matches_combo(combo) {
                    return Some(ShortcutAction::FocusUrlBar);
                }
            }
        }

        None
    }
}

/// Typed high-level UI command produced by [`crate::HeadlessUiShell::handle_input_command`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "command", rename_all = "snake_case")]
pub enum UiCommand {
    EmergencyStop,
    FocusUrlBar,
    SelectTab { tab_id: TabId },
    ToggleTabExpanded { tab_id: TabId, expanded: bool },
    ResolveSafetyPrompt { action: SafetyPromptActionKind },
    DismissSafetyPrompt,
}

/// Typed result of processing an [`InputEvent`] through a UI shell.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum InputOutcome {
    Unhandled,
    FocusChanged { target: ChromeFocusTarget },
    Command(UiCommand),
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shortcut_map_resolves_defaults_remaps_and_disables() {
        let mut map = ShortcutMap::default();
        assert_eq!(map.resolve_combo("Ctrl+L"), Some(ShortcutAction::FocusUrlBar));
        assert_eq!(map.resolve_combo("Cmd+L"), Some(ShortcutAction::FocusUrlBar));
        assert_eq!(
            map.resolve_combo("Ctrl+Shift+Escape"),
            Some(ShortcutAction::EmergencyStop)
        );

        map.remap(
            ShortcutAction::EmergencyStop,
            ShortcutBinding::new("X", true, true, false, false),
        );
        assert_eq!(map.resolve_combo("Ctrl+Shift+Escape"), None);
        assert_eq!(
            map.resolve_combo("Ctrl+Alt+X"),
            Some(ShortcutAction::EmergencyStop)
        );

        map.disable(ShortcutAction::EmergencyStop);
        assert_eq!(map.resolve_combo("Ctrl+Alt+X"), None);
    }

    #[test]
    fn shortcut_binding_checks_wcag_214_compliance() {
        let single_char = ShortcutBinding::new("k", false, false, false, false);
        assert!(!single_char.is_wcag_214_compliant());

        let mut disabled_single = single_char.clone();
        disabled_single.enabled = false;
        assert!(disabled_single.is_wcag_214_compliant());

        let modified = ShortcutBinding::new("k", true, false, false, false);
        assert!(modified.is_wcag_214_compliant());

        let escape = ShortcutBinding::new("Escape", false, false, false, false);
        assert!(escape.is_wcag_214_compliant());
    }
}
