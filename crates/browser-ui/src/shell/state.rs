//! Core [`UiShell`] trait, [`HeadlessUiShell`] state definition, lifecycle constructors, and layout helpers.

use std::fmt;

use browser_core::{
    BrowserConfig, DeviceFormFactor, ExecutionMode, HandoffState, TabSummary, ViewportSize,
};

use super::notices::CompatibilityNotice;
use crate::accessibility::{
    AccessibilityBridge, ChromeFocusTarget, FocusState, NoopAccessibilityBridge,
    StatusAnnouncement, TabTreeModel, UrlBarModel, ViewportAccessibilitySubtree,
};
use crate::action_log_ui::ActionLogViewerModel;
use crate::ai_inspector::AiInspectorModel;
use crate::browsing::{
    BookmarksDrawerModel, BrowserDrawerKind, DownloadsDrawerModel, HistoryDrawerModel,
    TabNavigationState,
};
use crate::handoff_ui::HandoffSwitchState;
use crate::input::{InputEvent, InputOutcome, ShellActionCommand};
use crate::layout::{Rect, ResponsiveLayout, SafeAreaInsets};
use crate::safety_prompt::SafetyPromptModel;
use crate::settings::GranularSettingsModel;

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

    /// Mounts or replaces the projected web viewport accessibility subtree under the shell's
    /// viewport landmark, translating viewport-relative bounds into window coordinates.
    fn mount_viewport_accessibility(&mut self, _subtree: ViewportAccessibilitySubtree) {}

    /// Clears any mounted web viewport accessibility subtree and reconciles focus off removed
    /// viewport nodes.
    fn clear_viewport_accessibility(&mut self) {}

    /// Returns the currently mounted web viewport accessibility subtree, if any.
    fn viewport_accessibility(&self) -> Option<&ViewportAccessibilitySubtree> {
        None
    }

    /// Attaches the OS accessibility adapter (e.g., on `Headless -> Gui` hot-swap) and publishes
    /// the current unified chrome+viewport accessibility tree.
    fn attach_accessibility_adapter(&mut self) {}

    /// Detaches the OS accessibility adapter (e.g., on `Gui -> Headless` hot-swap) while
    /// preserving tab state and mounted viewport metadata.
    fn detach_accessibility_adapter(&mut self) {}

    /// Returns `true` when the OS accessibility adapter is currently attached.
    fn is_accessibility_attached(&self) -> bool {
        false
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
pub struct HeadlessUiShell {
    pub(super) viewport: ViewportSize,
    pub(super) safe_area: SafeAreaInsets,
    pub(super) layout: ResponsiveLayout,
    pub(super) form_factor_override: Option<DeviceFormFactor>,
    pub(super) tab_drawer_open: bool,
    pub(super) tab_sidebar_collapsed: bool,
    pub(super) navigation_state: TabNavigationState,
    pub(super) active_drawer: Option<BrowserDrawerKind>,
    pub(super) bookmarks: BookmarksDrawerModel,
    pub(super) history: HistoryDrawerModel,
    pub(super) downloads: DownloadsDrawerModel,
    pub(super) ai_inspector: AiInspectorModel,
    pub(super) action_log_viewer: ActionLogViewerModel,
    pub(super) pending_shell_commands: Vec<ShellActionCommand>,
    pub(super) handoff_switch: HandoffSwitchState,
    pub(super) settings: GranularSettingsModel,
    pub(super) emergency_stop_triggered: bool,
    pub(super) announcement_sequence: u64,
    pub(super) latest_announcement: StatusAnnouncement,
    pub(super) tab_tree: TabTreeModel,
    pub(super) url_bar: UrlBarModel,
    pub(super) focus_state: FocusState,
    pub(super) active_safety_prompt: Option<SafetyPromptModel>,
    pub(super) compatibility_notices: Vec<CompatibilityNotice>,
    pub(super) viewport_subtree: Option<ViewportAccessibilitySubtree>,
    pub(super) accessibility_attached: bool,
    pub(super) accessibility_bridge: Box<dyn AccessibilityBridge>,
    pub(super) bridge_publish_count: u64,
}

impl fmt::Debug for HeadlessUiShell {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HeadlessUiShell")
            .field("viewport", &self.viewport)
            .field("safe_area", &self.safe_area)
            .field("layout", &self.layout)
            .field("form_factor_override", &self.form_factor_override)
            .field("tab_drawer_open", &self.tab_drawer_open)
            .field("tab_sidebar_collapsed", &self.tab_sidebar_collapsed)
            .field("navigation_state", &self.navigation_state)
            .field("active_drawer", &self.active_drawer)
            .field("bookmarks", &self.bookmarks)
            .field("history", &self.history)
            .field("downloads", &self.downloads)
            .field("ai_inspector", &self.ai_inspector)
            .field("action_log_viewer", &self.action_log_viewer)
            .field("pending_shell_commands", &self.pending_shell_commands)
            .field("handoff_switch", &self.handoff_switch)
            .field("settings", &self.settings)
            .field("emergency_stop_triggered", &self.emergency_stop_triggered)
            .field("announcement_sequence", &self.announcement_sequence)
            .field("latest_announcement", &self.latest_announcement)
            .field("tab_tree", &self.tab_tree)
            .field("url_bar", &self.url_bar)
            .field("focus_state", &self.focus_state)
            .field("active_safety_prompt", &self.active_safety_prompt)
            .field("compatibility_notices", &self.compatibility_notices)
            .field("viewport_subtree", &self.viewport_subtree)
            .field("accessibility_attached", &self.accessibility_attached)
            .field("bridge_publish_count", &self.bridge_publish_count)
            .finish_non_exhaustive()
    }
}

impl Clone for HeadlessUiShell {
    /// Clones shell state while attaching a fresh [`NoopAccessibilityBridge`] to the clone.
    fn clone(&self) -> Self {
        Self {
            viewport: self.viewport,
            safe_area: self.safe_area,
            layout: self.layout,
            form_factor_override: self.form_factor_override,
            tab_drawer_open: self.tab_drawer_open,
            tab_sidebar_collapsed: self.tab_sidebar_collapsed,
            navigation_state: self.navigation_state,
            active_drawer: self.active_drawer,
            bookmarks: self.bookmarks.clone(),
            history: self.history.clone(),
            downloads: self.downloads.clone(),
            ai_inspector: self.ai_inspector.clone(),
            action_log_viewer: self.action_log_viewer.clone(),
            pending_shell_commands: self.pending_shell_commands.clone(),
            handoff_switch: self.handoff_switch.clone(),
            settings: self.settings.clone(),
            emergency_stop_triggered: self.emergency_stop_triggered,
            announcement_sequence: self.announcement_sequence,
            latest_announcement: self.latest_announcement.clone(),
            tab_tree: self.tab_tree.clone(),
            url_bar: self.url_bar.clone(),
            focus_state: self.focus_state.clone(),
            active_safety_prompt: self.active_safety_prompt.clone(),
            compatibility_notices: self.compatibility_notices.clone(),
            viewport_subtree: self.viewport_subtree.clone(),
            accessibility_attached: self.accessibility_attached,
            accessibility_bridge: Box::new(NoopAccessibilityBridge),
            bridge_publish_count: 0,
        }
    }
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
        let form_factor_override = config.form_factor_override;
        let mut settings = GranularSettingsModel::from_config(config);
        settings.ui_language = settings.sanitized_ui_language();
        let lang = settings.ui_language.clone();
        let safe_area = SafeAreaInsets::default();
        let layout = ResponsiveLayout::from_viewport_and_font_scale(
            viewport,
            safe_area,
            form_factor_override,
            settings.sanitized_font_scale(),
        );
        let initial_focus = layout.focus_landmarks()[0];
        let url_bar = UrlBarModel {
            is_focused: initial_focus == ChromeFocusTarget::UrlBar,
            ..UrlBarModel::default().with_lang(lang.clone())
        };
        let handoff_switch = HandoffSwitchState::from_handoff_state_with_sequence_and_lang(
            initial_handoff,
            1,
            lang.clone(),
        );
        let latest_announcement = handoff_switch.announcement.clone();

        let mut bookmarks = BookmarksDrawerModel::default();
        bookmarks.lang.clone_from(&lang);
        let mut history = HistoryDrawerModel::default();
        history.lang.clone_from(&lang);
        let mut downloads = DownloadsDrawerModel::default();
        downloads.lang.clone_from(&lang);
        let mut ai_inspector = AiInspectorModel::default();
        ai_inspector.lang.clone_from(&lang);
        let mut action_log_viewer = ActionLogViewerModel::default();
        action_log_viewer.lang.clone_from(&lang);

        Self {
            viewport,
            safe_area,
            layout,
            form_factor_override,
            tab_drawer_open: false,
            tab_sidebar_collapsed: false,
            navigation_state: TabNavigationState::default(),
            active_drawer: None,
            bookmarks,
            history,
            downloads,
            ai_inspector,
            action_log_viewer,
            pending_shell_commands: Vec::new(),
            handoff_switch,
            settings,
            emergency_stop_triggered: false,
            announcement_sequence: 1,
            latest_announcement,
            tab_tree: TabTreeModel::default().with_lang(lang),
            url_bar,
            focus_state: FocusState::new(initial_focus),
            active_safety_prompt: None,
            compatibility_notices: Vec::new(),
            viewport_subtree: None,
            accessibility_attached: config.execution_mode == ExecutionMode::Gui,
            accessibility_bridge: Box::new(NoopAccessibilityBridge),
            bridge_publish_count: 0,
        }
    }

    /// Recomputes `self.layout` from the stored viewport, safe area, form-factor override,
    /// and sanitized `font_scale`, reconciling tab drawer, viewport bounds, and focus state.
    ///
    /// Returns `true` if focus reconciliation altered [`Self::focus_state`] or if mounted
    /// viewport bounds were re-translated.
    pub(super) fn recompute_layout(&mut self) -> bool {
        self.layout = ResponsiveLayout::from_viewport_with_options(
            self.viewport,
            self.safe_area,
            self.form_factor_override,
            self.settings.sanitized_font_scale(),
            self.tab_sidebar_collapsed,
        );
        if self.layout.show_tab_sidebar {
            self.tab_drawer_open = false;
        }
        let mut viewport_updated = false;
        if let Some(subtree) = self.viewport_subtree.as_mut() {
            subtree.translate_bounds(&self.layout);
            viewport_updated = true;
        }
        let focus_changed = self.reconcile_hidden_tab_focus();
        self.sync_focus_derived_state();
        focus_changed || viewport_updated
    }

    /// Returns the explicit [`DeviceFormFactor`] override configured for this shell, if any.
    #[must_use]
    pub const fn form_factor_override(&self) -> Option<DeviceFormFactor> {
        self.form_factor_override
    }

    /// Returns whether the phone slide-over tab drawer is currently open.
    #[must_use]
    pub const fn is_tab_drawer_open(&self) -> bool {
        self.tab_drawer_open
    }

    /// Opens or closes the phone slide-over tab drawer.
    ///
    /// Ignored when the persistent tab sidebar is already shown (`layout.show_tab_sidebar == true`).
    /// Closing the drawer reconciles focus off hidden tab targets onto the first visible landmark.
    pub fn set_tab_drawer_open(&mut self, open: bool) {
        if self.layout.show_tab_sidebar {
            self.tab_drawer_open = false;
            return;
        }
        self.tab_drawer_open = open;
        if !open && self.reconcile_hidden_tab_focus() {
            self.publish_accessibility_snapshot();
        }
    }

    /// Computes the deterministic hit-test [`Rect`] for the `visible_index`-th visible tab row
    /// inside [`ResponsiveLayout::tab_sidebar_rect`].
    ///
    /// Returns `None` when the tab surface is empty, the index is out of bounds, or the row
    /// starts past the bottom of `tab_sidebar_rect`.
    #[must_use]
    pub fn tab_row_rect(&self, visible_index: usize) -> Option<Rect> {
        let sidebar = self.layout.tab_sidebar_rect;
        if sidebar.is_empty() || visible_index >= self.tab_tree.visible_nodes().len() {
            return None;
        }
        let row_h = self.layout.min_touch_target_px.max(1);
        let offset_y = u32::try_from(visible_index).ok()?.checked_mul(row_h)?;
        let y = sidebar.y.checked_add(offset_y)?;
        if y >= sidebar.bottom() {
            return None;
        }
        let height = row_h.min(sidebar.bottom().saturating_sub(y));
        Some(Rect::new(sidebar.x, y, sidebar.width, height))
    }

    /// Computes the deterministic expand/collapse chevron [`Rect`] for the `visible_index`-th
    /// visible tab row when that tab has children.
    #[must_use]
    pub fn tab_expand_toggle_rect(&self, visible_index: usize) -> Option<Rect> {
        let visible = self.tab_tree.visible_nodes();
        let node = visible.get(visible_index)?;
        if !node.has_children {
            return None;
        }
        let row = self.tab_row_rect(visible_index)?;
        let min_target = self.layout.min_touch_target_px.max(1);
        let toggle_w = min_target.min(row.width);
        let max_indent = row.width.saturating_sub(toggle_w);
        let indent = u32::try_from(node.depth)
            .unwrap_or(u32::MAX)
            .saturating_mul(16)
            .min(max_indent);
        Some(Rect::new(
            row.x.saturating_add(indent),
            row.y,
            toggle_w,
            row.height,
        ))
    }

    pub(super) fn reconcile_hidden_tab_focus(&mut self) -> bool {
        let before = self.focus_state.clone();
        if !self.layout.show_tab_sidebar && !self.tab_drawer_open {
            let fallback = self.layout.focus_landmarks()[0];
            if matches!(
                self.focus_state.active_target,
                ChromeFocusTarget::TabTree | ChromeFocusTarget::TabItem(_)
            ) {
                self.focus_state
                    .move_to(fallback, self.focus_state.focus_visible);
            }
            if matches!(
                self.focus_state.previous_target,
                Some(ChromeFocusTarget::TabTree | ChromeFocusTarget::TabItem(_))
            ) {
                self.focus_state.previous_target = Some(fallback);
            }
        }
        self.url_bar.is_focused = self.focus_state.active_target == ChromeFocusTarget::UrlBar;
        self.focus_state != before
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

    /// Mutable access to [`GranularSettingsModel`] for remapping or disabling shortcuts.
    pub fn settings_mut(&mut self) -> &mut GranularSettingsModel {
        &mut self.settings
    }
}
