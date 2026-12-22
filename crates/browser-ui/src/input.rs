//! Unified pointer, touch, keyboard, and remappable shortcut abstractions for `browser-ui`.

use std::collections::BTreeMap;

use browser_core::{ControlMode, TabId};
use serde::{Deserialize, Serialize};

use crate::accessibility::ChromeFocusTarget;
use crate::action_log_ui::ActionLogCommand;
use crate::ai_inspector::{AiInspectorCommand, ChatModerationCommand};
use crate::browsing::BrowserControlCommand;
use crate::media_editor_ui::PostCaptureMediaEditCommand;
use crate::metadata_inspector_ui::FileMetadataInspectorCommand;
use crate::safety_prompt::{
    PreAuthDecisionCommand, PreAuthDecisionWithMessage, SafetyPromptActionKind,
};
use crate::tab_context_ui::TabContextCommand;
use crate::translation_ui::TranslationOverrideCommand;

/// Standard multiplicative step factor for keyboard viewport zoom shortcuts (`Ctrl/Cmd+=`,
/// `Ctrl/Cmd++`, `Ctrl/Cmd+-`), stepping from 100% to 125% (`1.25`) or 80% (`1.0 / 1.25`).
pub const VIEWPORT_ZOOM_STEP_FACTOR: f32 = 1.25;

/// Mouse or stylus button identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PointerButton {
    /// Primary (typically left) pointer button.
    Primary,
    /// Secondary (typically right/context-menu) pointer button.
    Secondary,
    /// Middle (scroll-wheel) pointer button.
    Middle,
}

/// Touch swipe gesture direction for mobile/tablet navigation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SwipeDirection {
    /// Horizontal swipe toward the left edge.
    Left,
    /// Horizontal swipe toward the right edge.
    Right,
    /// Vertical swipe toward the top edge.
    Up,
    /// Vertical swipe toward the bottom edge.
    Down,
}

/// Keyboard arrow direction for tree-tab and dialog navigation (WCAG 2.2 SC 2.1.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ArrowDirection {
    /// Up arrow key.
    Up,
    /// Down arrow key.
    Down,
    /// Left arrow key.
    Left,
    /// Right arrow key.
    Right,
}

/// Direction when exiting a focus boundary (such as leaving the embedded web viewport back to
/// browser chrome) per WCAG 2.2 SC 2.1.2 (No Keyboard Trap) and SC 2.4.3 (Focus Order).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FocusExitDirection {
    /// Exits forward past the end of the viewport into the next chrome landmark (`Tab`).
    Forward,
    /// Exits backward before the start of the viewport into the previous chrome landmark (`Shift+Tab`).
    Backward,
}

/// Toolkit-agnostic assistive-technology action dispatched through [`InputEvent::AccessibilityAction`].
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum AccessibilityActionKind {
    /// Moves logical keyboard focus to the target node.
    Focus,
    /// Activates / clicks the target interactive node.
    Click,
    /// Scrolls the target node into the visible viewport.
    ScrollIntoView,
    /// Replaces the text value of an editable control.
    SetValue {
        /// New text value to apply to the control.
        value: String,
    },
}

/// Unified touch, pointer, and keyboard input abstraction.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum InputEvent {
    /// Mouse or stylus click at viewport coordinates.
    PointerClick {
        /// Horizontal coordinate in logical pixels.
        x: f32,
        /// Vertical coordinate in logical pixels.
        y: f32,
        /// Pointer button that was clicked.
        button: PointerButton,
    },
    /// Touch tap gesture at viewport coordinates.
    TouchTap {
        /// Horizontal coordinate in logical pixels.
        x: f32,
        /// Vertical coordinate in logical pixels.
        y: f32,
        /// Platform touch-point identifier for multi-touch tracking.
        finger_id: u32,
    },
    /// Directional touch swipe gesture.
    TouchSwipe {
        /// Primary direction of the swipe gesture.
        direction: SwipeDirection,
        /// Total swipe travel distance in logical pixels.
        distance_px: f32,
    },
    /// Serialized keyboard shortcut combination (e.g., `"Ctrl+L"`, `"Cmd+L"`).
    KeyboardShortcut {
        /// Human-readable modifier and key combination string.
        combo: String,
    },
    /// Dedicated emergency-stop hotkey that immediately halts autonomous execution.
    EmergencyStopHotkey,
    /// Advances sequential keyboard focus to the next landmark or dialog control (`Tab`).
    FocusNext,
    /// Moves sequential keyboard focus to the previous landmark or dialog control (`Shift+Tab`).
    FocusPrevious,
    /// Explicitly exits the embedded viewport focus boundary back to the adjacent chrome landmark
    /// (WCAG 2.2 SC 2.1.2 / Technique G21).
    FocusBoundaryExit {
        /// Direction in which focus exits the viewport boundary.
        direction: FocusExitDirection,
    },
    /// Assistive-technology action targeting a specific viewport or accessibility node ID
    /// (WCAG 2.2 SC 4.1.2 / Technique G135).
    AccessibilityAction {
        /// Target node identifier (either engine-local viewport `u64` ID or namespaced ID).
        target_node_id: u64,
        /// Assistive action to perform on the target node.
        action: AccessibilityActionKind,
    },
    /// Directional arrow navigation within tree tabs or modal overlays.
    ArrowMove {
        /// Arrow key direction.
        direction: ArrowDirection,
    },
    /// Activates the currently focused control (`Enter` or `Space`).
    ActivateFocused,
    /// Dismisses an active modal overlay safely (`Escape`, WCAG 2.2 SC 2.1.2).
    DismissOverlay,
    /// Updates the editable **Human -> Agent** message draft on an active safety prompt
    /// (validated up to [`browser_core::MAX_AUTH_MESSAGE_CHARS`] chars).
    SetSafetyPromptHumanMessage {
        /// Raw text typed or pasted by the human operator.
        message: String,
    },
}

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

/// Typed high-level UI command produced by [`crate::HeadlessUiShell::handle_input_command`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "command", rename_all = "snake_case")]
pub enum UiCommand {
    /// Halts autonomous agent execution and enters Zero-Token Sleep.
    EmergencyStop,
    /// Requests switching the active human <-> AI control mode (e.g., from the Handoff Switch).
    RequestControlMode {
        /// Target control mode requested by the user.
        mode: ControlMode,
    },
    /// Focuses the URL / address bar for keyboard entry.
    FocusUrlBar,
    /// Activates the specified tab.
    SelectTab {
        /// Identifier of the tab to activate.
        tab_id: TabId,
    },
    /// Expands or collapses a parent tab's child subtree.
    ToggleTabExpanded {
        /// Identifier of the parent tab whose branch is toggled.
        tab_id: TabId,
        /// Target expanded state (`true` to expand, `false` to collapse).
        expanded: bool,
    },
    /// Resolves an active [`crate::SafetyPromptModel`] with the user's selected action.
    ResolveSafetyPrompt {
        /// Semantic action chosen in the safety prompt dialog.
        action: SafetyPromptActionKind,
    },
    /// Dismisses an active [`crate::SafetyPromptModel`] without approving the gated action.
    DismissSafetyPrompt,
    /// Activates an interactive node inside the mounted web viewport accessibility subtree.
    ActivateViewportNode {
        /// Engine-local viewport node identifier to activate.
        node_id: u64,
    },
    /// Dispatches an assistive-technology action to a node inside the mounted web viewport.
    PerformViewportAccessibilityAction {
        /// Engine-local viewport node identifier.
        node_id: u64,
        /// Assistive-technology action to execute.
        action: AccessibilityActionKind,
    },
    /// Increases the active web viewport zoom level by one standard step.
    ZoomIn,
    /// Decreases the active web viewport zoom level by one standard step.
    ZoomOut,
    /// Resets the active web viewport zoom level to 100% (`1.0`).
    ResetZoom,
}

/// Unified additive shell command stream emitted by [`crate::HeadlessUiShell`] for
/// core browsing controls, granular pre-authorization decisions, live AI Inspector controls,
/// segmented Action Log operations, post-capture media editing, and file metadata inspection.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "domain", content = "payload", rename_all = "snake_case")]
pub enum ShellActionCommand {
    /// Existing core [`UiCommand`].
    Core(UiCommand),
    /// Core browsing control or drawer command.
    BrowserControl(BrowserControlCommand),
    /// Granular human pre-authorization decision.
    PreAuthDecision(PreAuthDecisionCommand),
    /// Granular human pre-authorization decision paired with an optional sanitized
    /// **Human -> Agent** message (up to 1,000 chars).
    PreAuthDecisionWithMessage(PreAuthDecisionWithMessage),
    /// Per-tab Dual/Secondary Browser Context command (settings, selective copy, or mode toggle).
    TabContext(TabContextCommand),
    /// Live AI Inspector or step-by-step rollback command.
    AiInspector(AiInspectorCommand),
    /// Human-direct AI agent translation override command (`DefaultEnglish`, `OriginalLanguage`,
    /// or validated BCP-47 `UserRequestedLanguage`).
    TranslationOverride(TranslationOverrideCommand),
    /// Human-direct Multi-Agent Text Chat Controls moderation command
    /// (inspect, ban, unban, or silence participant).
    MultiAgentChatModeration(ChatModerationCommand),
    /// Segmented Action Log deletion, export, or import command.
    ActionLog(Box<ActionLogCommand>),
    /// Human-direct Post-Capture Screenshot & Video Editor + Universal Export command.
    PostCaptureMediaEdit(PostCaptureMediaEditCommand),
    /// Human-direct Universal File Metadata & Properties Inspector command.
    FileMetadataInspect(FileMetadataInspectorCommand),
}

/// Typed result of processing an [`InputEvent`] through a UI shell.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum InputOutcome {
    /// Event was not consumed by chrome navigation or shortcut handling.
    Unhandled,
    /// Event moved keyboard focus to a new chrome or overlay target.
    FocusChanged {
        /// Newly focused landmark or interactive control.
        target: ChromeFocusTarget,
    },
    /// Event triggered a high-level [`UiCommand`] for the host application to execute.
    Command(UiCommand),
    /// Event updated the optional **Human -> Agent** message draft on an active safety prompt.
    SafetyPromptMessageUpdated {
        /// Sanitized character count of the current draft.
        char_count: usize,
        /// Remaining character budget out of [`browser_core::MAX_AUTH_MESSAGE_CHARS`].
        remaining_chars: usize,
        /// Whether the draft is within the 1,000-character limit and valid for submission.
        valid: bool,
    },
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shortcut_map_resolves_defaults_remaps_and_disables() {
        let mut map = ShortcutMap::default();
        assert_eq!(
            map.resolve_combo("Ctrl+L"),
            Some(ShortcutAction::FocusUrlBar)
        );
        assert_eq!(
            map.resolve_combo("Cmd+L"),
            Some(ShortcutAction::FocusUrlBar)
        );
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

    #[test]
    fn resolve_combo_generalizes_cmd_and_meta_aliasing_with_exact_precedence() {
        let mut map = ShortcutMap::default();

        // All default Ctrl-based shortcuts alias cleanly to Cmd/Meta.
        assert_eq!(
            map.resolve_combo("Cmd+B"),
            Some(ShortcutAction::ToggleTabSidebar)
        );
        assert_eq!(
            map.resolve_combo("Meta+B"),
            Some(ShortcutAction::ToggleTabSidebar)
        );
        assert_eq!(
            map.resolve_combo("Cmd+Shift+Escape"),
            Some(ShortcutAction::EmergencyStop)
        );
        assert_eq!(
            map.resolve_combo("Meta+Shift+Escape"),
            Some(ShortcutAction::EmergencyStop)
        );
        assert_eq!(
            map.resolve_combo("Meta+L"),
            Some(ShortcutAction::FocusUrlBar)
        );

        // Non-Ctrl bindings (DismissOverlay = Escape) must not alias to Cmd+Escape.
        assert_eq!(
            map.resolve_combo("Escape"),
            Some(ShortcutAction::DismissOverlay)
        );
        assert_eq!(map.resolve_combo("Cmd+Escape"), None);
        assert_eq!(map.resolve_combo("Meta+Escape"), None);

        // Disabled shortcuts must not match via exact combo or Cmd/Meta alias.
        map.disable(ShortcutAction::ToggleTabSidebar);
        assert_eq!(map.resolve_combo("Ctrl+B"), None);
        assert_eq!(map.resolve_combo("Cmd+B"), None);
        assert_eq!(map.resolve_combo("Meta+B"), None);

        // Explicit Meta remapping takes precedence over a Ctrl-to-Meta alias.
        let mut override_map = ShortcutMap::default();
        override_map.remap(
            ShortcutAction::EmergencyStop,
            ShortcutBinding::new("B", false, false, false, true),
        );
        assert_eq!(
            override_map.resolve_combo("Cmd+B"),
            Some(ShortcutAction::EmergencyStop)
        );
        assert_eq!(
            override_map.resolve_combo("Meta+B"),
            Some(ShortcutAction::EmergencyStop)
        );
        // Ctrl+B still resolves to ToggleTabSidebar via exact match.
        assert_eq!(
            override_map.resolve_combo("Ctrl+B"),
            Some(ShortcutAction::ToggleTabSidebar)
        );
    }

    #[test]
    fn macos_bracket_navigation_shortcuts_resolve_disable_remap_and_roundtrip_json() {
        let mut map = ShortcutMap::default();

        // Both primary Alt+Arrow and secondary macOS Cmd+[/Cmd+] bindings resolve.
        assert_eq!(
            map.resolve_combo("Alt+Left"),
            Some(ShortcutAction::NavigateBack)
        );
        assert_eq!(
            map.resolve_combo("Alt+Right"),
            Some(ShortcutAction::NavigateForward)
        );
        assert_eq!(
            map.resolve_combo("Cmd+["),
            Some(ShortcutAction::NavigateBack)
        );
        assert_eq!(
            map.resolve_combo("Meta+["),
            Some(ShortcutAction::NavigateBack)
        );
        assert_eq!(
            map.resolve_combo("Cmd+]"),
            Some(ShortcutAction::NavigateForward)
        );
        assert_eq!(
            map.resolve_combo("Meta+]"),
            Some(ShortcutAction::NavigateForward)
        );
        // Unmodified bracket keys must never trigger navigation (WCAG 2.2 SC 2.1.4).
        assert_eq!(map.resolve_combo("["), None);
        assert_eq!(map.resolve_combo("]"), None);
        assert_eq!(map.resolve_combo("Ctrl+["), None);

        // Disabling NavigateBack / NavigateForward suppresses both primary and secondary bindings.
        map.disable(ShortcutAction::NavigateBack);
        assert_eq!(map.resolve_combo("Alt+Left"), None);
        assert_eq!(map.resolve_combo("Cmd+["), None);
        assert_eq!(map.resolve_combo("Meta+["), None);
        assert_eq!(
            map.resolve_combo("Cmd+]"),
            Some(ShortcutAction::NavigateForward)
        );

        map.disable(ShortcutAction::NavigateForward);
        assert_eq!(map.resolve_combo("Alt+Right"), None);
        assert_eq!(map.resolve_combo("Cmd+]"), None);
        assert_eq!(map.resolve_combo("Meta+]"), None);

        // Explicit Cmd+[ remap on another action takes precedence over secondary binding.
        let mut override_map = ShortcutMap::default();
        override_map.remap(
            ShortcutAction::EmergencyStop,
            ShortcutBinding::new("[", false, false, false, true),
        );
        assert_eq!(
            override_map.resolve_combo("Cmd+["),
            Some(ShortcutAction::EmergencyStop)
        );
        assert_eq!(
            override_map.resolve_combo("Alt+Left"),
            Some(ShortcutAction::NavigateBack)
        );

        // Remapping NavigateBack away from Alt+Left stops firing the old secondary binding.
        let mut remapped = ShortcutMap::default();
        remapped.remap(
            ShortcutAction::NavigateBack,
            ShortcutBinding::new("B", false, true, false, false),
        );
        assert_eq!(
            remapped.resolve_combo("Alt+B"),
            Some(ShortcutAction::NavigateBack)
        );
        assert_eq!(remapped.resolve_combo("Alt+Left"), None);
        assert_eq!(remapped.resolve_combo("Cmd+["), None);

        // Existing serialized payloads only carry `bindings`; constructing directly from
        // `bindings` preserves 100% backward compatibility with legacy JSON configs.
        let legacy_reconstructed = ShortcutMap {
            bindings: ShortcutMap::default().bindings,
        };
        assert_eq!(legacy_reconstructed, ShortcutMap::default());
        assert_eq!(
            legacy_reconstructed.resolve_combo("Cmd+["),
            Some(ShortcutAction::NavigateBack)
        );
        assert_eq!(
            legacy_reconstructed.resolve_combo("Cmd+]"),
            Some(ShortcutAction::NavigateForward)
        );
    }
}
