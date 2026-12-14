//! Toolkit-agnostic [`UiShell`] trait and state-only [`HeadlessUiShell`] implementation.

use browser_core::{BrowserConfig, HandoffState, TabSummary, ViewportSize};
use serde::{Deserialize, Serialize};

use crate::accessibility::{
    ChromeFocusTarget, FocusState, FocusVisibleMode, StatusAnnouncement, TabTreeModel, UrlBarModel,
};
use crate::handoff_ui::HandoffSwitchState;
use crate::input::{ArrowDirection, InputEvent, InputOutcome, ShortcutAction, UiCommand};
use crate::layout::{ResponsiveLayout, SafeAreaInsets};
use crate::safety_prompt::SafetyPromptModel;
use crate::settings::GranularSettingsModel;

/// Engine-agnostic, non-blocking compatibility notice surfaced in the UI shell
/// (for example, unsupported proprietary DRM/EME playback disclosures).
///
/// Unlike [`SafetyPromptModel`], compatibility notices never steal keyboard focus and
/// emit polite live-region announcements ([`crate::accessibility::LivePoliteness::Polite`]).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompatibilityNotice {
    /// Engine-agnostic identifier of the unsupported feature (e.g., `"com.widevine.alpha"`).
    pub feature: String,
    /// Human-readable explanation of the compatibility limitation.
    pub message: String,
    /// Explicit non-circumvention disclosure explaining that proprietary DRM is not bypassed.
    pub non_circumvention_disclosure: String,
    /// Polite live-region announcement emitted for assistive technologies without moving focus.
    pub announcement: StatusAnnouncement,
}

impl CompatibilityNotice {
    /// Creates a new [`CompatibilityNotice`] with a polite [`StatusAnnouncement`].
    #[must_use]
    pub fn new(
        feature: impl Into<String>,
        message: impl Into<String>,
        non_circumvention_disclosure: impl Into<String>,
    ) -> Self {
        let feature = feature.into();
        let message = message.into();
        let non_circumvention_disclosure = non_circumvention_disclosure.into();
        let announcement_text = format!(
            "Unsupported feature ({feature}): {message} {non_circumvention_disclosure}"
        );
        Self {
            feature,
            message,
            non_circumvention_disclosure,
            announcement: StatusAnnouncement::polite(announcement_text, 0),
        }
    }

    /// Returns `true` when two notices carry identical user-facing content,
    /// ignoring the live-region announcement sequence number.
    #[must_use]
    fn matches_content(&self, other: &Self) -> bool {
        self.feature == other.feature
            && self.message == other.message
            && self.non_circumvention_disclosure == other.non_circumvention_disclosure
            && self.announcement.message == other.announcement.message
    }
}

/// Toolkit-agnostic UI shell boundary (`iced`/`egui` wired in Phase 4).
pub trait UiShell: Send + Sync {
    /// Recomputes the [`ResponsiveLayout`] after a viewport resize or safe-area change.
    fn update_viewport(&mut self, viewport: ViewportSize, safe_area: SafeAreaInsets);
    /// Returns the current computed [`ResponsiveLayout`].
    fn layout(&self) -> ResponsiveLayout;
    /// Synchronizes the UI handoff switch and live-region announcement from a core [`HandoffState`].
    fn sync_handoff(&mut self, state: HandoffState);
    /// Returns the current [`HandoffSwitchState`] view model.
    fn handoff_switch(&self) -> &HandoffSwitchState;
    /// Processes an [`InputEvent`] and returns `true` if the shell consumed it.
    fn handle_input(&mut self, event: InputEvent) -> bool;
    /// Returns a shared reference to the active [`GranularSettingsModel`].
    fn settings(&self) -> &GranularSettingsModel;
    /// Replaces the shell's [`GranularSettingsModel`], sanitizing bounded fields such as `font_scale`.
    fn update_settings(&mut self, settings: GranularSettingsModel);

    /// Synchronizes open tab metadata into the shell's accessible tree-tab and URL-bar models.
    fn sync_tabs(&mut self, _tabs: &[TabSummary]) {}

    /// Synchronizes non-blocking compatibility notices into the shell without stealing focus.
    fn sync_compatibility_notices(&mut self, _notices: Vec<CompatibilityNotice>) {}

    /// Returns the active non-blocking compatibility notices for the current page.
    fn compatibility_notices(&self) -> &[CompatibilityNotice] {
        &[]
    }

    /// Processes an [`InputEvent`] and returns a typed [`InputOutcome`].
    fn handle_input_command(&mut self, event: InputEvent) -> InputOutcome {
        let _ = self.handle_input(event);
        InputOutcome::Unhandled
    }
}

/// Pure-Rust state-only UI shell suitable for Headless mode and Phase 1 testing.
///
/// # Example
///
/// ```rust
/// use browser_core::{ControlMode, HandoffState, TaintDecision, ViewportSize};
/// use browser_ui::{
///     ChromeFocusTarget, HeadlessUiShell, InputEvent, InputOutcome, SafetyPromptModel, UiCommand,
/// };
///
/// let mut shell = HeadlessUiShell::new(
///     ViewportSize::new(1280, 800, 1.0),
///     HandoffState::Active {
///         mode: ControlMode::HumanGui,
///     },
/// );
/// let decision = TaintDecision::RequireHumanApproval {
///     reason: "untrusted form submission".to_owned(),
/// };
/// let prompt = SafetyPromptModel::from_taint_decision(&decision, "dom:form#pay").unwrap();
/// shell.open_safety_prompt(prompt);
/// assert_eq!(
///     shell.focus_state().active_target,
///     ChromeFocusTarget::SafetyPromptAction(0)
/// );
/// assert_eq!(
///     shell.handle_input_command(InputEvent::DismissOverlay),
///     InputOutcome::Command(UiCommand::DismissSafetyPrompt)
/// );
/// assert_eq!(shell.focus_state().active_target, ChromeFocusTarget::UrlBar);
/// ```
#[derive(Debug, Clone)]
pub struct HeadlessUiShell {
    layout: ResponsiveLayout,
    handoff_switch: HandoffSwitchState,
    settings: GranularSettingsModel,
    emergency_stop_triggered: bool,
    announcement_sequence: u64,
    tab_tree: TabTreeModel,
    url_bar: UrlBarModel,
    focus_state: FocusState,
    active_safety_prompt: Option<SafetyPromptModel>,
    compatibility_notices: Vec<CompatibilityNotice>,
}

impl HeadlessUiShell {
    /// Creates a new [`HeadlessUiShell`] for the given viewport and initial handoff state
    /// using default [`BrowserConfig`] settings.
    #[must_use]
    pub fn new(viewport: ViewportSize, initial_handoff: HandoffState) -> Self {
        Self::from_config(viewport, initial_handoff, &BrowserConfig::default())
    }

    /// Creates a new [`HeadlessUiShell`] initialized with settings from a [`BrowserConfig`].
    #[must_use]
    pub fn from_config(
        viewport: ViewportSize,
        initial_handoff: HandoffState,
        config: &BrowserConfig,
    ) -> Self {
        let layout = ResponsiveLayout::from_viewport(viewport, SafeAreaInsets::default());
        let initial_focus = layout.focus_landmarks()[0];
        let url_bar = UrlBarModel {
            is_focused: initial_focus == ChromeFocusTarget::UrlBar,
            ..UrlBarModel::default()
        };

        Self {
            layout,
            handoff_switch: HandoffSwitchState::from_handoff_state_with_sequence(
                initial_handoff,
                1,
            ),
            settings: GranularSettingsModel::from_config(config),
            emergency_stop_triggered: false,
            announcement_sequence: 1,
            tab_tree: TabTreeModel::default(),
            url_bar,
            focus_state: FocusState::new(initial_focus),
            active_safety_prompt: None,
            compatibility_notices: Vec::new(),
        }
    }

    /// Returns whether the emergency stop hotkey has been triggered since last reset.
    #[must_use]
    pub const fn emergency_stop_triggered(&self) -> bool {
        self.emergency_stop_triggered
    }

    /// Resets the latched emergency stop indicator after human acknowledgement.
    pub fn reset_emergency_stop(&mut self) {
        self.emergency_stop_triggered = false;
    }

    /// Synchronizes the accessible [`TabTreeModel`] and [`UrlBarModel`] from core [`TabSummary`] records.
    ///
    /// Guarantees that if the currently focused tab is hidden by a collapsed ancestor or closed,
    /// keyboard focus falls back to the nearest visible ancestor or active tab.
    pub fn sync_tabs(&mut self, tabs: &[TabSummary]) {
        self.tab_tree = TabTreeModel::from_tabs(tabs);
        let active_tab = tabs.iter().find(|tab| tab.active);
        self.url_bar.sync_from_active_tab(active_tab);

        if let ChromeFocusTarget::TabItem(focused_id) = self.focus_state.active_target {
            if let Some(node) = self.tab_tree.node(focused_id) {
                if !node.visible {
                    let fallback = self
                        .tab_tree
                        .nearest_visible_ancestor(focused_id)
                        .map_or(ChromeFocusTarget::TabTree, ChromeFocusTarget::TabItem);
                    self.focus_state
                        .move_to(fallback, self.focus_state.focus_visible);
                }
            } else {
                let fallback = self
                    .tab_tree
                    .active_tab_id
                    .and_then(|id| self.tab_tree.nearest_visible_ancestor(id))
                    .or_else(|| self.tab_tree.visible_nodes().first().map(|n| n.tab_id))
                    .map_or(ChromeFocusTarget::TabTree, ChromeFocusTarget::TabItem);
                self.focus_state
                    .move_to(fallback, self.focus_state.focus_visible);
            }
        }
    }

    /// Returns the accessible tree-tab model (WCAG 2.2 SC 1.3.1 & SC 4.1.2).
    #[must_use]
    pub const fn tab_tree(&self) -> &TabTreeModel {
        &self.tab_tree
    }

    /// Returns the accessible URL / address bar model (WCAG 2.2 SC 4.1.2).
    #[must_use]
    pub const fn url_bar(&self) -> &UrlBarModel {
        &self.url_bar
    }

    /// Returns the current keyboard focus state (WCAG 2.2 SC 2.4.3 & SC 2.4.7).
    #[must_use]
    pub const fn focus_state(&self) -> &FocusState {
        &self.focus_state
    }

    /// Returns the active blocking [`SafetyPromptModel`], if one is open.
    #[must_use]
    pub const fn active_safety_prompt(&self) -> Option<&SafetyPromptModel> {
        self.active_safety_prompt.as_ref()
    }

    /// Returns the active non-blocking [`CompatibilityNotice`] entries for the current page.
    #[must_use]
    pub fn compatibility_notices(&self) -> &[CompatibilityNotice] {
        &self.compatibility_notices
    }

    /// Returns the current live-region announcement sequence counter.
    #[must_use]
    pub const fn announcement_sequence(&self) -> u64 {
        self.announcement_sequence
    }

    /// Synchronizes non-blocking [`CompatibilityNotice`] entries without stealing keyboard focus.
    ///
    /// Increments the shell's live-region `announcement_sequence` only when the notice set
    /// actually changes so assistive technologies do not repeat identical announcements.
    pub fn sync_compatibility_notices(&mut self, notices: Vec<CompatibilityNotice>) {
        let unchanged = self.compatibility_notices.len() == notices.len()
            && self
                .compatibility_notices
                .iter()
                .zip(&notices)
                .all(|(existing, incoming)| existing.matches_content(incoming));
        if unchanged {
            return;
        }

        self.announcement_sequence = self.announcement_sequence.saturating_add(1);
        let sequence = self.announcement_sequence;
        self.compatibility_notices = notices
            .into_iter()
            .map(|mut notice| {
                let message = if notice.announcement.message.is_empty() {
                    format!(
                        "Unsupported feature ({}): {} {}",
                        notice.feature, notice.message, notice.non_circumvention_disclosure
                    )
                } else {
                    notice.announcement.message
                };
                notice.announcement = StatusAnnouncement::polite(message, sequence);
                notice
            })
            .collect();
    }

    /// Opens a modal [`SafetyPromptModel`] and moves focus to its default safe action.
    pub fn open_safety_prompt(&mut self, prompt: SafetyPromptModel) {
        let initial_action = prompt.focused_action_index;
        self.active_safety_prompt = Some(prompt);
        self.url_bar.is_focused = false;
        self.focus_state
            .enter_overlay(ChromeFocusTarget::SafetyPromptAction(initial_action));
    }

    /// Dismisses the active [`SafetyPromptModel`] and restores focus to the prior landmark.
    pub fn dismiss_safety_prompt(&mut self) {
        self.active_safety_prompt = None;
        self.focus_state.dismiss_overlay();
        self.url_bar.is_focused = self.focus_state.active_target == ChromeFocusTarget::UrlBar;
    }

    /// Mutable access to [`GranularSettingsModel`] for remapping or disabling shortcuts.
    pub fn settings_mut(&mut self) -> &mut GranularSettingsModel {
        &mut self.settings
    }

    /// Processes an [`InputEvent`] and returns a typed [`InputOutcome`].
    pub fn handle_input_command(&mut self, event: InputEvent) -> InputOutcome {
        match event {
            InputEvent::EmergencyStopHotkey => {
                self.emergency_stop_triggered = true;
                InputOutcome::Command(UiCommand::EmergencyStop)
            }
            InputEvent::KeyboardShortcut { combo } => self.handle_shortcut(&combo),
            InputEvent::FocusNext => self.cycle_focus(true),
            InputEvent::FocusPrevious => self.cycle_focus(false),
            InputEvent::ArrowMove { direction } => self.handle_arrow_move(direction),
            InputEvent::ActivateFocused => self.handle_activate_focused(),
            InputEvent::DismissOverlay => self.handle_dismiss_overlay(),
            InputEvent::PointerClick { .. }
            | InputEvent::TouchTap { .. }
            | InputEvent::TouchSwipe { .. } => {
                self.focus_state.focus_visible = FocusVisibleMode::Pointer;
                InputOutcome::Unhandled
            }
        }
    }

    fn handle_shortcut(&mut self, combo: &str) -> InputOutcome {
        match self.settings.shortcuts.resolve_combo(combo) {
            Some(ShortcutAction::EmergencyStop) => {
                self.emergency_stop_triggered = true;
                InputOutcome::Command(UiCommand::EmergencyStop)
            }
            Some(ShortcutAction::FocusUrlBar) => {
                if self.active_safety_prompt.is_some() {
                    return InputOutcome::Unhandled;
                }
                self.focus_state
                    .move_to(ChromeFocusTarget::UrlBar, FocusVisibleMode::Keyboard);
                self.url_bar.is_focused = true;
                InputOutcome::Command(UiCommand::FocusUrlBar)
            }
            Some(ShortcutAction::DismissOverlay) => self.handle_dismiss_overlay(),
            Some(ShortcutAction::ToggleTabSidebar) => {
                if self.active_safety_prompt.is_some() {
                    return InputOutcome::Unhandled;
                }
                self.focus_state
                    .move_to(ChromeFocusTarget::TabTree, FocusVisibleMode::Keyboard);
                self.url_bar.is_focused = false;
                InputOutcome::FocusChanged {
                    target: ChromeFocusTarget::TabTree,
                }
            }
            None => InputOutcome::Unhandled,
        }
    }

    fn handle_dismiss_overlay(&mut self) -> InputOutcome {
        if self.active_safety_prompt.is_some() {
            self.dismiss_safety_prompt();
            return InputOutcome::Command(UiCommand::DismissSafetyPrompt);
        }
        if self.focus_state.overlay_active {
            self.focus_state.dismiss_overlay();
            self.url_bar.is_focused = self.focus_state.active_target == ChromeFocusTarget::UrlBar;
            return InputOutcome::FocusChanged {
                target: self.focus_state.active_target,
            };
        }
        InputOutcome::Unhandled
    }

    fn cycle_focus(&mut self, forward: bool) -> InputOutcome {
        if let Some(prompt) = self.active_safety_prompt.as_mut() {
            if forward {
                prompt.focus_next_action();
            } else {
                prompt.focus_previous_action();
            }
            let target = ChromeFocusTarget::SafetyPromptAction(prompt.focused_action_index);
            self.focus_state.move_to(target, FocusVisibleMode::Keyboard);
            return InputOutcome::FocusChanged { target };
        }

        let landmarks = self.layout.focus_landmarks();
        let current_landmark = match self.focus_state.active_target {
            ChromeFocusTarget::TabItem(_) => ChromeFocusTarget::TabTree,
            other => other,
        };
        let current_idx = landmarks
            .iter()
            .position(|landmark| *landmark == current_landmark)
            .unwrap_or(0);
        let next_idx = if forward {
            (current_idx + 1) % landmarks.len()
        } else if current_idx == 0 {
            landmarks.len() - 1
        } else {
            current_idx - 1
        };

        let target = landmarks[next_idx];
        self.focus_state.move_to(target, FocusVisibleMode::Keyboard);
        self.url_bar.is_focused = target == ChromeFocusTarget::UrlBar;
        InputOutcome::FocusChanged { target }
    }

    fn handle_arrow_move(&mut self, direction: ArrowDirection) -> InputOutcome {
        if let Some(prompt) = self.active_safety_prompt.as_mut() {
            match direction {
                ArrowDirection::Left | ArrowDirection::Up => prompt.focus_previous_action(),
                ArrowDirection::Right | ArrowDirection::Down => prompt.focus_next_action(),
            }
            let target = ChromeFocusTarget::SafetyPromptAction(prompt.focused_action_index);
            self.focus_state.move_to(target, FocusVisibleMode::Keyboard);
            return InputOutcome::FocusChanged { target };
        }

        match self.focus_state.active_target {
            ChromeFocusTarget::TabTree => {
                let visible = self.tab_tree.visible_nodes();
                let next_tab = match direction {
                    ArrowDirection::Down | ArrowDirection::Right => {
                        visible.first().map(|node| node.tab_id)
                    }
                    ArrowDirection::Up | ArrowDirection::Left => {
                        visible.last().map(|node| node.tab_id)
                    }
                };
                if let Some(tab_id) = next_tab {
                    let target = ChromeFocusTarget::TabItem(tab_id);
                    self.focus_state.move_to(target, FocusVisibleMode::Keyboard);
                    self.url_bar.is_focused = false;
                    return InputOutcome::FocusChanged { target };
                }
                InputOutcome::Unhandled
            }
            ChromeFocusTarget::TabItem(tab_id) => match direction {
                ArrowDirection::Down => {
                    if let Some(next_id) = self.tab_tree.next_visible_tab(tab_id) {
                        let target = ChromeFocusTarget::TabItem(next_id);
                        self.focus_state.move_to(target, FocusVisibleMode::Keyboard);
                        return InputOutcome::FocusChanged { target };
                    }
                    InputOutcome::Unhandled
                }
                ArrowDirection::Up => {
                    if let Some(prev_id) = self.tab_tree.previous_visible_tab(tab_id) {
                        let target = ChromeFocusTarget::TabItem(prev_id);
                        self.focus_state.move_to(target, FocusVisibleMode::Keyboard);
                        return InputOutcome::FocusChanged { target };
                    }
                    InputOutcome::Unhandled
                }
                ArrowDirection::Right => {
                    let Some(node) = self.tab_tree.node(tab_id) else {
                        return InputOutcome::Unhandled;
                    };
                    if node.has_children && !node.expanded {
                        return InputOutcome::Command(UiCommand::ToggleTabExpanded {
                            tab_id,
                            expanded: true,
                        });
                    }
                    if let Some(child_id) = self.tab_tree.first_visible_child(tab_id) {
                        let target = ChromeFocusTarget::TabItem(child_id);
                        self.focus_state.move_to(target, FocusVisibleMode::Keyboard);
                        return InputOutcome::FocusChanged { target };
                    }
                    InputOutcome::Unhandled
                }
                ArrowDirection::Left => {
                    let Some(node) = self.tab_tree.node(tab_id) else {
                        return InputOutcome::Unhandled;
                    };
                    if node.has_children && node.expanded {
                        return InputOutcome::Command(UiCommand::ToggleTabExpanded {
                            tab_id,
                            expanded: false,
                        });
                    }
                    if let Some(parent_id) = node.parent_id {
                        let target = ChromeFocusTarget::TabItem(parent_id);
                        self.focus_state.move_to(target, FocusVisibleMode::Keyboard);
                        return InputOutcome::FocusChanged { target };
                    }
                    InputOutcome::Unhandled
                }
            },
            _ => InputOutcome::Unhandled,
        }
    }

    fn handle_activate_focused(&mut self) -> InputOutcome {
        if let Some(action_kind) = self
            .active_safety_prompt
            .as_ref()
            .and_then(|prompt| prompt.focused_action().map(|a| a.kind))
        {
            self.dismiss_safety_prompt();
            return InputOutcome::Command(UiCommand::ResolveSafetyPrompt {
                action: action_kind,
            });
        }

        match self.focus_state.active_target {
            ChromeFocusTarget::TabItem(tab_id) => {
                InputOutcome::Command(UiCommand::SelectTab { tab_id })
            }
            ChromeFocusTarget::EmergencyStopButton => {
                self.emergency_stop_triggered = true;
                InputOutcome::Command(UiCommand::EmergencyStop)
            }
            _ => InputOutcome::Unhandled,
        }
    }
}

impl UiShell for HeadlessUiShell {
    fn update_viewport(&mut self, viewport: ViewportSize, safe_area: SafeAreaInsets) {
        self.layout = ResponsiveLayout::from_viewport(viewport, safe_area);
    }

    fn layout(&self) -> ResponsiveLayout {
        self.layout
    }

    fn sync_handoff(&mut self, state: HandoffState) {
        self.announcement_sequence = self.announcement_sequence.saturating_add(1);
        self.handoff_switch = HandoffSwitchState::from_handoff_state_with_sequence(
            state,
            self.announcement_sequence,
        );
    }

    fn handoff_switch(&self) -> &HandoffSwitchState {
        &self.handoff_switch
    }

    fn handle_input(&mut self, event: InputEvent) -> bool {
        !matches!(self.handle_input_command(event), InputOutcome::Unhandled)
    }

    fn settings(&self) -> &GranularSettingsModel {
        &self.settings
    }

    fn update_settings(&mut self, mut settings: GranularSettingsModel) {
        settings.font_scale = settings.sanitized_font_scale();
        self.settings = settings;
    }

    fn sync_tabs(&mut self, tabs: &[TabSummary]) {
        Self::sync_tabs(self, tabs);
    }

    fn sync_compatibility_notices(&mut self, notices: Vec<CompatibilityNotice>) {
        Self::sync_compatibility_notices(self, notices);
    }

    fn compatibility_notices(&self) -> &[CompatibilityNotice] {
        Self::compatibility_notices(self)
    }

    fn handle_input_command(&mut self, event: InputEvent) -> InputOutcome {
        Self::handle_input_command(self, event)
    }
}

#[cfg(test)]
mod tests {
    use browser_core::{
        ControlMode, HandoffReason, InMemoryTabManager, TabManager, TaintDecision,
    };

    use super::*;
    use crate::accessibility::{AccessibleRole, LivePoliteness};
    use crate::input::{PointerButton, ShortcutBinding};
    use crate::safety_prompt::SafetyPromptActionKind;

    fn desktop_shell() -> HeadlessUiShell {
        HeadlessUiShell::new(
            ViewportSize::new(1440, 900, 1.0),
            HandoffState::Active {
                mode: ControlMode::HumanGui,
            },
        )
    }

    #[test]
    fn syncs_tab_tree_depth_roles_names_and_url_bar() {
        let mut tabs = InMemoryTabManager::new("session-a11y");
        let root = tabs
            .create_tab("https://rust-lang.org")
            .expect("root tab created");
        let child = tabs
            .create_child_tab(root, "https://doc.rust-lang.org/std/")
            .expect("child tab created");
        let grandchild = tabs
            .create_child_tab(child, "http://example.org/insecure")
            .expect("grandchild tab created");

        let mut shell = desktop_shell();
        shell.sync_tabs(&tabs.list_tabs());

        assert_eq!(shell.tab_tree().role, AccessibleRole::Tree);
        assert!(!shell.tab_tree().accessible_name.is_empty());
        assert_eq!(shell.tab_tree().nodes.len(), 3);

        let root_node = shell.tab_tree().node(root).expect("root node");
        assert_eq!(root_node.role, AccessibleRole::TreeItem);
        assert_eq!(root_node.depth, 0);
        assert!(root_node.has_children);
        assert!(root_node.visible);
        assert!(!root_node.accessible_name.is_empty());

        let child_node = shell.tab_tree().node(child).expect("child node");
        assert_eq!(child_node.depth, 1);
        assert!(child_node.has_children);

        let grandchild_node = shell.tab_tree().node(grandchild).expect("grandchild node");
        assert_eq!(grandchild_node.depth, 2);
        assert!(!grandchild_node.has_children);
        assert!(grandchild_node.active);

        // URL bar reflects active tab with TextInput role and TLS indicator
        assert_eq!(shell.url_bar().role, AccessibleRole::TextInput);
        assert!(!shell.url_bar().accessible_name.is_empty());
        assert_eq!(shell.url_bar().active_tab_id, Some(grandchild));
        assert_eq!(shell.url_bar().value, "http://example.org/insecure");
        assert!(!shell.url_bar().is_secure);

        tabs.activate_tab(root).expect("activate root");
        shell.sync_tabs(&tabs.list_tabs());
        assert_eq!(shell.url_bar().active_tab_id, Some(root));
        assert!(shell.url_bar().is_secure);
    }

    #[test]
    fn collapsing_ancestor_moves_keyboard_focus_to_collapsed_visible_ancestor() {
        let mut tabs = InMemoryTabManager::new("session-collapse");
        let root = tabs
            .create_tab("https://root.example")
            .expect("root tab created");
        let child = tabs
            .create_child_tab(root, "https://child.example")
            .expect("child created");
        let grandchild = tabs
            .create_child_tab(child, "https://grandchild.example")
            .expect("grandchild created");

        let mut shell = desktop_shell();
        shell.sync_tabs(&tabs.list_tabs());

        // Move focus to TabTree -> Down -> Down -> Down lands on grandchild
        assert_eq!(
            shell.handle_input_command(InputEvent::FocusNext),
            InputOutcome::FocusChanged {
                target: ChromeFocusTarget::TabTree
            }
        );
        assert_eq!(
            shell.handle_input_command(InputEvent::ArrowMove {
                direction: ArrowDirection::Down
            }),
            InputOutcome::FocusChanged {
                target: ChromeFocusTarget::TabItem(root)
            }
        );
        assert_eq!(
            shell.handle_input_command(InputEvent::ArrowMove {
                direction: ArrowDirection::Down
            }),
            InputOutcome::FocusChanged {
                target: ChromeFocusTarget::TabItem(child)
            }
        );
        assert_eq!(
            shell.handle_input_command(InputEvent::ArrowMove {
                direction: ArrowDirection::Down
            }),
            InputOutcome::FocusChanged {
                target: ChromeFocusTarget::TabItem(grandchild)
            }
        );

        // Collapse root: both child and grandchild become hidden; focus must fall back to root
        tabs.set_tab_expanded(root, false).expect("collapse root");
        shell.sync_tabs(&tabs.list_tabs());
        assert!(!shell.tab_tree().node(child).expect("child").visible);
        assert!(!shell.tab_tree().node(grandchild).expect("grandchild").visible);
        assert_eq!(
            shell.focus_state().active_target,
            ChromeFocusTarget::TabItem(root)
        );
    }

    #[test]
    fn keyboard_shortcuts_tree_navigation_and_unhandled_events() {
        let mut tabs = InMemoryTabManager::new("session-keys");
        let root = tabs
            .create_tab("https://rust-lang.org")
            .expect("root tab created");
        let child = tabs
            .create_child_tab(root, "https://docs.rs")
            .expect("child created");

        let mut shell = desktop_shell();
        shell.sync_tabs(&tabs.list_tabs());

        // Unsupported pointer event returns Unhandled
        assert_eq!(
            shell.handle_input_command(InputEvent::PointerClick {
                x: 10.0,
                y: 20.0,
                button: PointerButton::Primary,
            }),
            InputOutcome::Unhandled
        );
        assert_eq!(shell.focus_state().focus_visible, FocusVisibleMode::Pointer);

        // Ctrl+L and Cmd+L focus URL bar
        assert_eq!(
            shell.handle_input_command(InputEvent::KeyboardShortcut {
                combo: "Cmd+L".to_owned()
            }),
            InputOutcome::Command(UiCommand::FocusUrlBar)
        );
        assert_eq!(shell.focus_state().active_target, ChromeFocusTarget::UrlBar);
        assert!(shell.url_bar().is_focused);
        assert_eq!(
            shell.focus_state().focus_visible,
            FocusVisibleMode::Keyboard
        );

        // FocusNext moves to TabTree; ArrowDown selects root; ArrowLeft requests collapse
        shell.handle_input_command(InputEvent::FocusNext);
        shell.handle_input_command(InputEvent::ArrowMove {
            direction: ArrowDirection::Down,
        });
        assert_eq!(
            shell.handle_input_command(InputEvent::ArrowMove {
                direction: ArrowDirection::Left,
            }),
            InputOutcome::Command(UiCommand::ToggleTabExpanded {
                tab_id: root,
                expanded: false,
            })
        );

        // ArrowRight on expanded root moves focus into visible child; ActivateFocused selects it
        assert_eq!(
            shell.handle_input_command(InputEvent::ArrowMove {
                direction: ArrowDirection::Right,
            }),
            InputOutcome::FocusChanged {
                target: ChromeFocusTarget::TabItem(child)
            }
        );
        assert_eq!(
            shell.handle_input_command(InputEvent::ActivateFocused),
            InputOutcome::Command(UiCommand::SelectTab { tab_id: child })
        );

        // Remapped emergency stop shortcut triggers EmergencyStop command
        shell.settings_mut().remap_shortcut(
            ShortcutAction::EmergencyStop,
            ShortcutBinding::new("E", true, true, false, false),
        );
        assert_eq!(
            shell.handle_input_command(InputEvent::KeyboardShortcut {
                combo: "Ctrl+Alt+E".to_owned()
            }),
            InputOutcome::Command(UiCommand::EmergencyStop)
        );
        assert!(shell.emergency_stop_triggered());
        shell.reset_emergency_stop();
        assert!(!shell.emergency_stop_triggered());
    }

    #[test]
    fn cmd_and_meta_aliases_work_across_shell_shortcuts_and_respect_overrides() {
        let mut shell = desktop_shell();

        // Cmd+B and Meta+B focus the tab sidebar (ToggleTabSidebar).
        assert_eq!(
            shell.handle_input_command(InputEvent::KeyboardShortcut {
                combo: "Cmd+B".to_owned()
            }),
            InputOutcome::FocusChanged {
                target: ChromeFocusTarget::TabTree
            }
        );
        assert_eq!(
            shell.handle_input_command(InputEvent::KeyboardShortcut {
                combo: "Meta+B".to_owned()
            }),
            InputOutcome::FocusChanged {
                target: ChromeFocusTarget::TabTree
            }
        );

        // Cmd+Shift+Escape triggers EmergencyStop.
        assert_eq!(
            shell.handle_input_command(InputEvent::KeyboardShortcut {
                combo: "Cmd+Shift+Escape".to_owned()
            }),
            InputOutcome::Command(UiCommand::EmergencyStop)
        );
        assert!(shell.emergency_stop_triggered());
        shell.reset_emergency_stop();

        // Disabling ToggleTabSidebar disables both Ctrl+B and Cmd+B / Meta+B.
        shell
            .settings_mut()
            .disable_shortcut(ShortcutAction::ToggleTabSidebar);
        assert_eq!(
            shell.handle_input_command(InputEvent::KeyboardShortcut {
                combo: "Cmd+B".to_owned()
            }),
            InputOutcome::Unhandled
        );
        assert_eq!(
            shell.handle_input_command(InputEvent::KeyboardShortcut {
                combo: "Meta+B".to_owned()
            }),
            InputOutcome::Unhandled
        );

        // Explicit Meta remap takes precedence over any Ctrl-to-Meta alias.
        let mut override_shell = desktop_shell();
        override_shell.settings_mut().remap_shortcut(
            ShortcutAction::EmergencyStop,
            ShortcutBinding::new("B", false, false, false, true),
        );
        assert_eq!(
            override_shell.handle_input_command(InputEvent::KeyboardShortcut {
                combo: "Cmd+B".to_owned()
            }),
            InputOutcome::Command(UiCommand::EmergencyStop)
        );
        assert!(override_shell.emergency_stop_triggered());
    }

    #[test]
    fn safety_prompt_supports_keyboard_activation_and_escape_without_trap() {
        let mut shell = desktop_shell();
        assert_eq!(shell.focus_state().active_target, ChromeFocusTarget::UrlBar);

        let decision = TaintDecision::RequireHumanApproval {
            reason: "untrusted web content attempted form submission".to_owned(),
        };
        let prompt = SafetyPromptModel::from_taint_decision(&decision, "dom:form#checkout")
            .expect("RequireHumanApproval should build a prompt");
        assert_eq!(prompt.role, AccessibleRole::AlertDialog);
        assert_eq!(
            prompt.default_safe_action().map(|a| a.kind),
            Some(SafetyPromptActionKind::Deny)
        );

        shell.open_safety_prompt(prompt);
        assert!(shell.active_safety_prompt().is_some());
        assert!(shell.focus_state().overlay_active);
        assert_eq!(
            shell.focus_state().active_target,
            ChromeFocusTarget::SafetyPromptAction(0)
        );

        // Tab cycles to Approve (index 1)
        assert_eq!(
            shell.handle_input_command(InputEvent::FocusNext),
            InputOutcome::FocusChanged {
                target: ChromeFocusTarget::SafetyPromptAction(1)
            }
        );

        // Escape dismisses safely and restores focus to UrlBar (WCAG 2.2 SC 2.1.2)
        assert_eq!(
            shell.handle_input_command(InputEvent::DismissOverlay),
            InputOutcome::Command(UiCommand::DismissSafetyPrompt)
        );
        assert!(shell.active_safety_prompt().is_none());
        assert!(!shell.focus_state().overlay_active);
        assert_eq!(shell.focus_state().active_target, ChromeFocusTarget::UrlBar);

        // Circuit breaker prompt activation resolves and restores focus
        let breaker_prompt =
            SafetyPromptModel::from_handoff_reason(HandoffReason::CircuitBreakerTripped);
        shell.open_safety_prompt(breaker_prompt);
        assert_eq!(
            shell.handle_input_command(InputEvent::ActivateFocused),
            InputOutcome::Command(UiCommand::ResolveSafetyPrompt {
                action: SafetyPromptActionKind::TakeManualControl
            })
        );
        assert!(shell.active_safety_prompt().is_none());
        assert_eq!(shell.focus_state().active_target, ChromeFocusTarget::UrlBar);
    }

    #[test]
    fn sync_handoff_increments_announcement_sequence_without_stealing_focus() {
        let mut shell = desktop_shell();
        let initial_focus = shell.focus_state().active_target;
        let initial_seq = shell.handoff_switch().announcement.sequence;

        shell.sync_handoff(HandoffState::Active {
            mode: ControlMode::AutonomousAgent,
        });
        assert_eq!(shell.focus_state().active_target, initial_focus);
        assert!(shell.handoff_switch().announcement.sequence > initial_seq);
        assert_eq!(
            shell.handoff_switch().announcement.politeness,
            LivePoliteness::Polite
        );

        let seq_before_stop = shell.handoff_switch().announcement.sequence;
        shell.sync_handoff(HandoffState::WaitingForHuman {
            reason: HandoffReason::ManualEmergencyStop,
            previous_mode: ControlMode::AutonomousAgent,
            token_emissions_suspended: true,
        });
        assert_eq!(shell.focus_state().active_target, initial_focus);
        assert!(shell.handoff_switch().announcement.sequence > seq_before_stop);
        assert_eq!(
            shell.handoff_switch().announcement.role,
            AccessibleRole::Alert
        );
        assert_eq!(
            shell.handoff_switch().announcement.politeness,
            LivePoliteness::Assertive
        );
    }

    #[test]
    fn phone_compact_layout_retains_tab_tree_and_url_bar_models() {
        let mut tabs = InMemoryTabManager::new("session-phone");
        tabs.create_tab("https://mobile.example")
            .expect("mobile tab created");

        let mut shell = desktop_shell();
        shell.sync_tabs(&tabs.list_tabs());
        shell.update_viewport(
            ViewportSize::new(390, 844, 3.0),
            SafeAreaInsets {
                top: 47,
                bottom: 34,
                left: 0,
                right: 0,
            },
        );

        assert!(!shell.layout().show_tab_sidebar);
        assert_eq!(shell.tab_tree().nodes.len(), 1);
        assert_eq!(shell.url_bar().value, "https://mobile.example");
    }

    #[test]
    fn sync_compatibility_notices_is_polite_non_focus_stealing_and_deduplicates_sequence() {
        let mut shell = desktop_shell();
        let initial_focus = shell.focus_state().active_target;
        let initial_seq = shell.announcement_sequence();
        assert!(shell.compatibility_notices().is_empty());

        // Syncing empty notices onto an already empty shell must not bump sequence.
        shell.sync_compatibility_notices(Vec::new());
        assert_eq!(shell.announcement_sequence(), initial_seq);
        assert_eq!(shell.focus_state().active_target, initial_focus);

        let disclosure = "This browser does not bundle proprietary DRM modules and does not circumvent DRM.";
        let widevine = CompatibilityNotice::new(
            "com.widevine.alpha",
            "Proprietary Widevine DRM key system is unsupported.",
            disclosure,
        );
        assert_eq!(widevine.announcement.role, AccessibleRole::Status);
        assert_eq!(widevine.announcement.politeness, LivePoliteness::Polite);

        // First non-empty sync increments sequence and preserves keyboard focus.
        shell.sync_compatibility_notices(vec![widevine.clone()]);
        assert_eq!(shell.focus_state().active_target, initial_focus);
        assert!(!shell.focus_state().overlay_active);
        assert!(shell.active_safety_prompt().is_none());
        let seq_after_first = shell.announcement_sequence();
        assert_eq!(seq_after_first, initial_seq + 1);
        assert_eq!(shell.compatibility_notices().len(), 1);
        assert_eq!(
            shell.compatibility_notices()[0].announcement.role,
            AccessibleRole::Status
        );
        assert_eq!(
            shell.compatibility_notices()[0].announcement.politeness,
            LivePoliteness::Polite
        );
        assert_eq!(
            shell.compatibility_notices()[0].announcement.sequence,
            seq_after_first
        );

        // Re-syncing the exact same notice set must not increment announcement_sequence.
        shell.sync_compatibility_notices(vec![widevine]);
        assert_eq!(shell.announcement_sequence(), seq_after_first);
        assert_eq!(
            shell.compatibility_notices()[0].announcement.sequence,
            seq_after_first
        );

        // Clearing stale notices on navigation to a non-DRM page updates state and increments once.
        shell.sync_compatibility_notices(Vec::new());
        assert!(shell.compatibility_notices().is_empty());
        assert_eq!(shell.announcement_sequence(), seq_after_first + 1);
        assert_eq!(shell.focus_state().active_target, initial_focus);

        // Repeated empty sync stays quiet.
        shell.sync_compatibility_notices(Vec::new());
        assert_eq!(shell.announcement_sequence(), seq_after_first + 1);
    }
}
