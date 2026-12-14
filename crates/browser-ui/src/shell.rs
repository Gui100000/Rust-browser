//! Toolkit-agnostic [`UiShell`] trait and state-only [`HeadlessUiShell`] implementation.

use std::fmt;

use browser_core::action_log::BrowserActionLogEntry;
use browser_core::{
    BrowserConfig, DeviceFormFactor, ExecutionMode, HandoffState, TabId, TabSummary, ViewportSize,
};
use serde::{Deserialize, Serialize};

use crate::accessibility::{
    AccessibilityBridge, AccessibilitySnapshot, ChromeFocusTarget, FocusState, FocusVisibleMode,
    NoopAccessibilityBridge, StatusAnnouncement, TabTreeModel, UrlBarModel, VIEWPORT_NODE_ID_BASE,
    ViewportAccessibilitySubtree,
};
use crate::action_log_ui::{ActionLogCommand, ActionLogViewerModel};
use crate::ai_inspector::{AiInspectorCommand, AiInspectorModel};
use crate::browsing::{
    BookmarksDrawerModel, BrowserControlCommand, BrowserDrawerKind, DownloadsDrawerModel,
    HistoryDrawerModel, TabNavigationState,
};
use crate::handoff_ui::HandoffSwitchState;
use crate::input::{
    AccessibilityActionKind, ArrowDirection, FocusExitDirection, InputEvent, InputOutcome,
    PointerButton, ShellActionCommand, ShortcutAction, SwipeDirection, UiCommand,
};
use crate::layout::{Rect, ResponsiveLayout, SafeAreaInsets};
use crate::safety_prompt::{PreAuthDecisionCommand, SafetyPromptModel};
use crate::settings::GranularSettingsModel;

/// Minimum logical pixel travel distance required to recognize a directional touch swipe gesture.
const SWIPE_GESTURE_THRESHOLD_PX: f32 = 48.0;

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
        let announcement_text =
            format!("Unsupported feature ({feature}): {message} {non_circumvention_disclosure}");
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
    viewport: ViewportSize,
    safe_area: SafeAreaInsets,
    layout: ResponsiveLayout,
    form_factor_override: Option<DeviceFormFactor>,
    tab_drawer_open: bool,
    tab_sidebar_collapsed: bool,
    navigation_state: TabNavigationState,
    active_drawer: Option<BrowserDrawerKind>,
    bookmarks: BookmarksDrawerModel,
    history: HistoryDrawerModel,
    downloads: DownloadsDrawerModel,
    ai_inspector: AiInspectorModel,
    action_log_viewer: ActionLogViewerModel,
    pending_shell_commands: Vec<ShellActionCommand>,
    handoff_switch: HandoffSwitchState,
    settings: GranularSettingsModel,
    emergency_stop_triggered: bool,
    announcement_sequence: u64,
    latest_announcement: StatusAnnouncement,
    tab_tree: TabTreeModel,
    url_bar: UrlBarModel,
    focus_state: FocusState,
    active_safety_prompt: Option<SafetyPromptModel>,
    compatibility_notices: Vec<CompatibilityNotice>,
    viewport_subtree: Option<ViewportAccessibilitySubtree>,
    accessibility_attached: bool,
    accessibility_bridge: Box<dyn AccessibilityBridge>,
    bridge_publish_count: u64,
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

    /// Installs an [`AccessibilityBridge`] observer that receives an [`AccessibilitySnapshot`]
    /// on every accessibility-relevant UI transition while the accessibility adapter is attached.
    pub fn set_accessibility_bridge(&mut self, bridge: Box<dyn AccessibilityBridge>) {
        self.accessibility_bridge = bridge;
    }

    /// Attaches the OS accessibility adapter (for example, when entering [`ExecutionMode::Gui`])
    /// and immediately publishes the current unified chrome+viewport [`AccessibilitySnapshot`].
    pub fn attach_accessibility_adapter(&mut self) {
        self.accessibility_attached = true;
        self.publish_accessibility_snapshot();
    }

    /// Detaches the OS accessibility adapter (for example, when entering [`ExecutionMode::Headless`])
    /// without dropping open tabs, focus state, or mounted viewport metadata.
    pub fn detach_accessibility_adapter(&mut self) {
        self.accessibility_attached = false;
    }

    /// Returns `true` when the OS accessibility adapter is currently attached.
    #[must_use]
    pub const fn is_accessibility_attached(&self) -> bool {
        self.accessibility_attached
    }

    /// Moves keyboard focus explicitly to `target`, synchronizing URL-bar and viewport focus
    /// state and publishing an updated [`AccessibilitySnapshot`] if attached.
    pub fn set_focus(&mut self, target: ChromeFocusTarget) {
        let resolved = match target {
            ChromeFocusTarget::ViewportNode(node_id) => {
                if self
                    .viewport_subtree
                    .as_ref()
                    .is_some_and(|subtree| subtree.is_focusable(node_id))
                {
                    ChromeFocusTarget::ViewportNode(node_id)
                } else {
                    ChromeFocusTarget::WebViewport
                }
            }
            other => other,
        };
        self.focus_state
            .move_to(resolved, FocusVisibleMode::Keyboard);
        self.sync_focus_derived_state();
        self.publish_accessibility_snapshot();
    }

    /// Mounts or replaces the projected web viewport accessibility subtree under the shell's
    /// viewport landmark, translating viewport-relative bounds into window coordinates using the
    /// active [`ResponsiveLayout`] and [`SafeAreaInsets`].
    pub fn mount_viewport_accessibility(&mut self, mut subtree: ViewportAccessibilitySubtree) {
        let lang = self.settings.sanitized_ui_language();
        if subtree.lang.trim().is_empty() {
            subtree.set_lang(lang);
        }
        subtree.translate_bounds(&self.layout);
        self.viewport_subtree = Some(subtree);
        self.reconcile_viewport_focus();
        self.sync_focus_derived_state();
        self.publish_accessibility_snapshot();
    }

    /// Clears any mounted web viewport accessibility subtree and reconciles focus cleanly back to
    /// [`ChromeFocusTarget::WebViewport`] if a viewport node was focused.
    pub fn clear_viewport_accessibility(&mut self) {
        self.viewport_subtree = None;
        self.reconcile_viewport_focus();
        self.sync_focus_derived_state();
        self.publish_accessibility_snapshot();
    }

    /// Returns the currently mounted [`ViewportAccessibilitySubtree`], if any.
    #[must_use]
    pub const fn viewport_accessibility(&self) -> Option<&ViewportAccessibilitySubtree> {
        self.viewport_subtree.as_ref()
    }

    /// Captures a complete, toolkit-agnostic [`AccessibilitySnapshot`] of the current shell state.
    #[must_use]
    pub fn accessibility_snapshot(&self) -> AccessibilitySnapshot {
        AccessibilitySnapshot {
            lang: self.settings.sanitized_ui_language(),
            prefers_reduced_motion: self.settings.prefers_reduced_motion,
            focus: self.focus_state.clone(),
            tab_tree: self.tab_tree.clone(),
            url_bar: self.url_bar.clone(),
            handoff_switch: self.handoff_switch.clone(),
            safety_prompt: self.active_safety_prompt.clone(),
            latest_announcement: self.latest_announcement.clone(),
            viewport_subtree: self.viewport_subtree.clone(),
            navigation_state: self.navigation_state,
            active_drawer: self.active_drawer,
        }
    }

    fn publish_accessibility_snapshot(&mut self) {
        if !self.accessibility_attached {
            return;
        }
        let snapshot = self.accessibility_snapshot();
        self.bridge_publish_count = self.bridge_publish_count.saturating_add(1);
        self.accessibility_bridge.publish(snapshot);
    }

    fn sync_focus_derived_state(&mut self) {
        self.url_bar.is_focused = self.focus_state.active_target == ChromeFocusTarget::UrlBar;
        if let Some(subtree) = self.viewport_subtree.as_mut() {
            subtree.focused_node_id = match self.focus_state.active_target {
                ChromeFocusTarget::ViewportNode(node_id) => Some(node_id),
                _ => None,
            };
        }
    }

    fn reconcile_viewport_focus(&mut self) -> bool {
        let before = self.focus_state.clone();
        if let ChromeFocusTarget::ViewportNode(node_id) = self.focus_state.active_target {
            let still_valid = self
                .viewport_subtree
                .as_ref()
                .is_some_and(|subtree| subtree.is_focusable(node_id));
            if !still_valid {
                self.focus_state.move_to(
                    ChromeFocusTarget::WebViewport,
                    self.focus_state.focus_visible,
                );
            }
        }
        if let Some(ChromeFocusTarget::ViewportNode(node_id)) = self.focus_state.previous_target {
            let still_valid = self
                .viewport_subtree
                .as_ref()
                .is_some_and(|subtree| subtree.is_focusable(node_id));
            if !still_valid {
                self.focus_state.previous_target = Some(ChromeFocusTarget::WebViewport);
            }
        }
        self.focus_state != before
    }

    /// Recomputes `self.layout` from the stored viewport, safe area, form-factor override,
    /// and sanitized `font_scale`, reconciling tab drawer, viewport bounds, and focus state.
    ///
    /// Returns `true` if focus reconciliation altered [`Self::focus_state`] or if mounted
    /// viewport bounds were re-translated.
    fn recompute_layout(&mut self) -> bool {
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

    /// Returns whether the persistent tab sidebar (desktop/tablet) is user-collapsed.
    #[must_use]
    pub const fn is_tab_sidebar_collapsed(&self) -> bool {
        self.tab_sidebar_collapsed
    }

    /// Collapses or expands the persistent tab sidebar on desktop/tablet layouts.
    pub fn set_tab_sidebar_collapsed(&mut self, collapsed: bool) {
        self.tab_sidebar_collapsed = collapsed;
        let _ = self.recompute_layout();
        self.pending_shell_commands
            .push(ShellActionCommand::BrowserControl(
                BrowserControlCommand::ToggleTabSidebar {
                    visible: !collapsed,
                },
            ));
        self.publish_accessibility_snapshot();
    }

    /// Toggles the collapsed state of the persistent tab sidebar on desktop/tablet layouts.
    pub fn toggle_tab_sidebar_collapsed(&mut self) {
        self.set_tab_sidebar_collapsed(!self.tab_sidebar_collapsed);
    }

    /// Returns the active tab's navigation availability flags (Back/Forward/Loading).
    #[must_use]
    pub const fn navigation_state(&self) -> TabNavigationState {
        self.navigation_state
    }

    /// Updates the active tab's navigation availability flags and syncs [`UrlBarModel`].
    pub fn set_navigation_state(&mut self, state: TabNavigationState) {
        self.navigation_state = state;
        self.url_bar.sync_navigation_state(state);
        self.publish_accessibility_snapshot();
    }

    /// Updates the omnibox draft text before submission.
    pub fn set_url_bar_draft(&mut self, value: impl Into<String>) {
        let text = value.into();
        self.url_bar.is_secure = text.starts_with("https://");
        self.url_bar.value = text;
        self.publish_accessibility_snapshot();
    }

    /// Submits the current omnibox draft URL if non-empty, queuing a [`BrowserControlCommand::NavigateToUrl`].
    pub fn submit_url_bar(&mut self) -> Option<BrowserControlCommand> {
        let url = self.url_bar.value.trim().to_owned();
        if url.is_empty() {
            return None;
        }
        let cmd = BrowserControlCommand::NavigateToUrl { url };
        self.pending_shell_commands
            .push(ShellActionCommand::BrowserControl(cmd.clone()));
        Some(cmd)
    }

    /// Sets the omnibox text to `url` and queues [`BrowserControlCommand::NavigateToUrl`].
    pub fn navigate_to_url(&mut self, url: impl Into<String>) -> BrowserControlCommand {
        let url = url.into();
        self.url_bar.is_secure = url.starts_with("https://");
        self.url_bar.value.clone_from(&url);
        let cmd = BrowserControlCommand::NavigateToUrl { url };
        self.pending_shell_commands
            .push(ShellActionCommand::BrowserControl(cmd.clone()));
        self.publish_accessibility_snapshot();
        cmd
    }

    /// Queues [`BrowserControlCommand::NavigateBack`] when `navigation_state.can_go_back` is `true`.
    pub fn navigate_back(&mut self) -> Option<BrowserControlCommand> {
        if !self.navigation_state.can_go_back {
            return None;
        }
        let cmd = BrowserControlCommand::NavigateBack;
        self.pending_shell_commands
            .push(ShellActionCommand::BrowserControl(cmd.clone()));
        Some(cmd)
    }

    /// Queues [`BrowserControlCommand::NavigateForward`] when `navigation_state.can_go_forward` is `true`.
    pub fn navigate_forward(&mut self) -> Option<BrowserControlCommand> {
        if !self.navigation_state.can_go_forward {
            return None;
        }
        let cmd = BrowserControlCommand::NavigateForward;
        self.pending_shell_commands
            .push(ShellActionCommand::BrowserControl(cmd.clone()));
        Some(cmd)
    }

    /// Queues [`BrowserControlCommand::ReloadPage`].
    pub fn reload_page(&mut self) -> BrowserControlCommand {
        let cmd = BrowserControlCommand::ReloadPage;
        self.pending_shell_commands
            .push(ShellActionCommand::BrowserControl(cmd.clone()));
        cmd
    }

    /// Queues [`BrowserControlCommand::StopLoading`].
    pub fn stop_loading(&mut self) -> BrowserControlCommand {
        let cmd = BrowserControlCommand::StopLoading;
        self.pending_shell_commands
            .push(ShellActionCommand::BrowserControl(cmd.clone()));
        cmd
    }

    /// Queues [`BrowserControlCommand::StopLoading`] when loading, otherwise [`BrowserControlCommand::ReloadPage`].
    pub fn reload_or_stop(&mut self) -> BrowserControlCommand {
        if self.navigation_state.is_loading {
            self.stop_loading()
        } else {
            self.reload_page()
        }
    }

    /// Queues [`BrowserControlCommand::NewTab`].
    pub fn new_tab(&mut self) -> BrowserControlCommand {
        let cmd = BrowserControlCommand::NewTab;
        self.pending_shell_commands
            .push(ShellActionCommand::BrowserControl(cmd.clone()));
        cmd
    }

    /// Queues [`BrowserControlCommand::CloseTab`] for `tab_id`.
    pub fn close_tab(&mut self, tab_id: TabId) -> BrowserControlCommand {
        let cmd = BrowserControlCommand::CloseTab(tab_id.0);
        self.pending_shell_commands
            .push(ShellActionCommand::BrowserControl(cmd.clone()));
        cmd
    }

    /// Returns the currently open browsing drawer or inspector panel, if any.
    #[must_use]
    pub const fn active_drawer(&self) -> Option<BrowserDrawerKind> {
        self.active_drawer
    }

    /// Maps a [`BrowserDrawerKind`] to its corresponding [`ChromeFocusTarget`].
    #[must_use]
    pub const fn drawer_focus_target(drawer: BrowserDrawerKind) -> ChromeFocusTarget {
        match drawer {
            BrowserDrawerKind::Bookmarks => ChromeFocusTarget::BookmarksDrawer,
            BrowserDrawerKind::History => ChromeFocusTarget::HistoryDrawer,
            BrowserDrawerKind::Downloads => ChromeFocusTarget::DownloadsDrawer,
            BrowserDrawerKind::AiInspector => ChromeFocusTarget::AiInspectorPanel,
            BrowserDrawerKind::ActionLog => ChromeFocusTarget::ActionLogPanel,
        }
    }

    /// Opens a browsing drawer or inspector panel, moving keyboard focus to its landmark and
    /// emitting a polite live-region announcement.
    pub fn open_drawer(&mut self, drawer: BrowserDrawerKind) {
        self.active_drawer = Some(drawer);
        if !self.layout.show_tab_sidebar {
            self.tab_drawer_open = false;
        }
        let target = Self::drawer_focus_target(drawer);
        self.focus_state.enter_overlay(target);
        self.url_bar.is_focused = false;
        self.announcement_sequence = self.announcement_sequence.saturating_add(1);
        let lang = self.settings.sanitized_ui_language();
        self.latest_announcement = StatusAnnouncement::polite(
            format!("Opened {} panel", drawer.accessible_name()),
            self.announcement_sequence,
        )
        .with_lang(lang);
        self.pending_shell_commands
            .push(ShellActionCommand::BrowserControl(
                BrowserControlCommand::ToggleDrawer { drawer, open: true },
            ));
        self.publish_accessibility_snapshot();
    }

    /// Closes any open browsing drawer or inspector panel and restores keyboard focus.
    pub fn close_drawer(&mut self) {
        let Some(closed) = self.active_drawer.take() else {
            return;
        };
        if self.focus_state.overlay_active && self.active_safety_prompt.is_none() {
            self.focus_state.dismiss_overlay();
        } else if matches!(
            self.focus_state.active_target,
            ChromeFocusTarget::BookmarksDrawer
                | ChromeFocusTarget::HistoryDrawer
                | ChromeFocusTarget::DownloadsDrawer
                | ChromeFocusTarget::AiInspectorPanel
                | ChromeFocusTarget::ActionLogPanel
        ) {
            self.focus_state
                .move_to(self.layout.focus_landmarks()[0], FocusVisibleMode::Keyboard);
        }
        self.url_bar.is_focused = self.focus_state.active_target == ChromeFocusTarget::UrlBar;
        self.announcement_sequence = self.announcement_sequence.saturating_add(1);
        let lang = self.settings.sanitized_ui_language();
        self.latest_announcement = StatusAnnouncement::polite(
            format!("Closed {} panel", closed.accessible_name()),
            self.announcement_sequence,
        )
        .with_lang(lang);
        self.pending_shell_commands
            .push(ShellActionCommand::BrowserControl(
                BrowserControlCommand::ToggleDrawer {
                    drawer: closed,
                    open: false,
                },
            ));
        self.publish_accessibility_snapshot();
    }

    /// Toggles `drawer` open or closed.
    pub fn toggle_drawer(&mut self, drawer: BrowserDrawerKind) {
        if self.active_drawer == Some(drawer) {
            self.close_drawer();
        } else {
            self.open_drawer(drawer);
        }
    }

    /// Returns the ordered focus landmarks including any currently open drawer/panel landmark.
    #[must_use]
    pub fn active_focus_landmarks(&self) -> Vec<ChromeFocusTarget> {
        let mut landmarks = self.layout.focus_landmarks().to_vec();
        if let Some(drawer) = self.active_drawer {
            landmarks.push(Self::drawer_focus_target(drawer));
        }
        landmarks
    }

    /// Returns the Bookmarks drawer model.
    #[must_use]
    pub const fn bookmarks(&self) -> &BookmarksDrawerModel {
        &self.bookmarks
    }

    /// Returns mutable access to the Bookmarks drawer model.
    pub fn bookmarks_mut(&mut self) -> &mut BookmarksDrawerModel {
        &mut self.bookmarks
    }

    /// Returns the History drawer model.
    #[must_use]
    pub const fn history(&self) -> &HistoryDrawerModel {
        &self.history
    }

    /// Returns mutable access to the History drawer model.
    pub fn history_mut(&mut self) -> &mut HistoryDrawerModel {
        &mut self.history
    }

    /// Returns the Downloads drawer model.
    #[must_use]
    pub const fn downloads(&self) -> &DownloadsDrawerModel {
        &self.downloads
    }

    /// Returns mutable access to the Downloads drawer model.
    pub fn downloads_mut(&mut self) -> &mut DownloadsDrawerModel {
        &mut self.downloads
    }

    /// Returns the Live AI Inspector model.
    #[must_use]
    pub const fn ai_inspector(&self) -> &AiInspectorModel {
        &self.ai_inspector
    }

    /// Returns mutable access to the Live AI Inspector model.
    pub fn ai_inspector_mut(&mut self) -> &mut AiInspectorModel {
        &mut self.ai_inspector
    }

    /// Returns the Segmented Action Log viewer model.
    #[must_use]
    pub const fn action_log_viewer(&self) -> &ActionLogViewerModel {
        &self.action_log_viewer
    }

    /// Returns mutable access to the Segmented Action Log viewer model.
    pub fn action_log_viewer_mut(&mut self) -> &mut ActionLogViewerModel {
        &mut self.action_log_viewer
    }

    /// Synchronizes `browser-core` action-log entries into the Segmented Action Log viewer.
    pub fn sync_action_log(&mut self, entries: Vec<BrowserActionLogEntry>) {
        self.action_log_viewer.sync_entries(entries);
    }

    /// Queues an additive [`ShellActionCommand`] for consumption by the application layer.
    pub fn push_shell_command(&mut self, command: ShellActionCommand) {
        self.pending_shell_commands.push(command);
    }

    /// Queues an [`AiInspectorCommand`] onto the additive command queue.
    pub fn push_ai_inspector_command(&mut self, command: AiInspectorCommand) {
        self.pending_shell_commands
            .push(ShellActionCommand::AiInspector(command));
    }

    /// Queues an [`ActionLogCommand`] onto the additive command queue.
    pub fn push_action_log_command(&mut self, command: ActionLogCommand) {
        self.pending_shell_commands
            .push(ShellActionCommand::ActionLog(Box::new(command)));
    }

    /// Resolves an active pre-authorization safety prompt with a granular [`PreAuthDecisionCommand`],
    /// dismissing the prompt and queuing [`ShellActionCommand::PreAuthDecision`].
    pub fn resolve_pre_auth_prompt(
        &mut self,
        decision: PreAuthDecisionCommand,
    ) -> Option<PreAuthDecisionCommand> {
        self.active_safety_prompt.as_ref()?;
        self.dismiss_safety_prompt();
        self.pending_shell_commands
            .push(ShellActionCommand::PreAuthDecision(decision));
        Some(decision)
    }

    /// Returns all pending additive [`ShellActionCommand`] entries without draining them.
    #[must_use]
    pub fn pending_shell_commands(&self) -> &[ShellActionCommand] {
        &self.pending_shell_commands
    }

    /// Drains and returns all pending additive [`ShellActionCommand`] entries in FIFO order.
    pub fn drain_shell_commands(&mut self) -> Vec<ShellActionCommand> {
        std::mem::take(&mut self.pending_shell_commands)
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

    fn reconcile_hidden_tab_focus(&mut self) -> bool {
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

    /// Synchronizes the accessible [`TabTreeModel`] and [`UrlBarModel`] from core [`TabSummary`] records.
    ///
    /// Guarantees that if the currently focused tab is hidden by a collapsed ancestor or closed,
    /// keyboard focus falls back to the nearest visible ancestor or active tab.
    pub fn sync_tabs(&mut self, tabs: &[TabSummary]) {
        let lang = self.settings.sanitized_ui_language();
        self.tab_tree = TabTreeModel::from_tabs_with_lang(tabs, lang.clone());
        let active_tab = tabs.iter().find(|tab| tab.active);
        self.url_bar.lang = lang;
        self.url_bar.sync_from_active_tab(active_tab);
        self.navigation_state.is_loading = self.url_bar.is_loading;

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

        self.publish_accessibility_snapshot();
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
        let lang = self.settings.sanitized_ui_language();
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
                notice.announcement =
                    StatusAnnouncement::polite(message, sequence).with_lang(lang.clone());
                notice
            })
            .collect();
        if let Some(last) = self.compatibility_notices.last() {
            self.latest_announcement = last.announcement.clone();
        }
        self.publish_accessibility_snapshot();
    }

    /// Opens a modal [`SafetyPromptModel`] and moves focus to its default safe action.
    pub fn open_safety_prompt(&mut self, mut prompt: SafetyPromptModel) {
        let lang = self.settings.sanitized_ui_language();
        self.announcement_sequence = self.announcement_sequence.saturating_add(1);
        prompt.set_lang(lang);
        prompt.announcement.sequence = self.announcement_sequence;
        self.latest_announcement = prompt.announcement.clone();
        let initial_action = prompt.focused_action_index;
        self.active_safety_prompt = Some(prompt);
        self.url_bar.is_focused = false;
        self.focus_state
            .enter_overlay(ChromeFocusTarget::SafetyPromptAction(initial_action));
        self.publish_accessibility_snapshot();
    }

    /// Dismisses the active [`SafetyPromptModel`] and restores focus to the prior landmark.
    pub fn dismiss_safety_prompt(&mut self) {
        self.dismiss_safety_prompt_with_focus_visible(FocusVisibleMode::Keyboard);
    }

    fn dismiss_safety_prompt_with_focus_visible(&mut self, visible: FocusVisibleMode) {
        self.active_safety_prompt = None;
        self.focus_state.dismiss_overlay();
        self.focus_state.focus_visible = visible;
        self.url_bar.is_focused = self.focus_state.active_target == ChromeFocusTarget::UrlBar;
        self.publish_accessibility_snapshot();
    }

    /// Mutable access to [`GranularSettingsModel`] for remapping or disabling shortcuts.
    pub fn settings_mut(&mut self) -> &mut GranularSettingsModel {
        &mut self.settings
    }

    /// Processes an [`InputEvent`] and returns a typed [`InputOutcome`].
    pub fn handle_input_command(&mut self, event: InputEvent) -> InputOutcome {
        let before_focus = self.focus_state.clone();
        let before_publishes = self.bridge_publish_count;

        let outcome = match event {
            InputEvent::EmergencyStopHotkey => {
                self.emergency_stop_triggered = true;
                InputOutcome::Command(UiCommand::EmergencyStop)
            }
            InputEvent::KeyboardShortcut { combo } => self.handle_shortcut(&combo),
            InputEvent::FocusNext => self.cycle_focus(true),
            InputEvent::FocusPrevious => self.cycle_focus(false),
            InputEvent::FocusBoundaryExit { direction } => {
                self.handle_focus_boundary_exit(direction)
            }
            InputEvent::AccessibilityAction {
                target_node_id,
                action,
            } => self.handle_accessibility_action(target_node_id, action),
            InputEvent::ArrowMove { direction } => self.handle_arrow_move(direction),
            InputEvent::ActivateFocused => self.handle_activate_focused(),
            InputEvent::DismissOverlay => self.handle_dismiss_overlay(),
            InputEvent::PointerClick { x, y, button } => {
                self.focus_state.focus_visible = FocusVisibleMode::Pointer;
                if button == PointerButton::Primary {
                    self.handle_point_activation(x, y)
                } else {
                    InputOutcome::Unhandled
                }
            }
            InputEvent::TouchTap { x, y, .. } => {
                self.focus_state.focus_visible = FocusVisibleMode::Pointer;
                self.handle_point_activation(x, y)
            }
            InputEvent::TouchSwipe {
                direction,
                distance_px,
            } => {
                self.focus_state.focus_visible = FocusVisibleMode::Pointer;
                self.handle_touch_swipe(direction, distance_px)
            }
        };

        if self.focus_state != before_focus && self.bridge_publish_count == before_publishes {
            self.publish_accessibility_snapshot();
        }

        outcome
    }

    fn handle_point_activation(&mut self, x: f32, y: f32) -> InputOutcome {
        if !x.is_finite() || !y.is_finite() || x < 0.0 || y < 0.0 {
            return InputOutcome::Unhandled;
        }

        // Z-layer 1 (topmost): Active modal safety prompt captures all taps/clicks.
        if let Some(prompt) = self.active_safety_prompt.as_ref() {
            let geom = prompt.compute_layout(&self.layout);
            if let Some(action_idx) = geom
                .action_rects
                .iter()
                .position(|rect| rect.contains(x, y))
                && let Some(action_entry) = prompt.actions.get(action_idx)
            {
                let action = action_entry.kind;
                let pre_auth = action_entry.pre_auth_decision;
                self.dismiss_safety_prompt_with_focus_visible(FocusVisibleMode::Pointer);
                if let Some(decision) = pre_auth {
                    self.pending_shell_commands
                        .push(ShellActionCommand::PreAuthDecision(decision));
                }
                return InputOutcome::Command(UiCommand::ResolveSafetyPrompt { action });
            }
            if !geom.dialog_rect.contains(x, y) {
                self.dismiss_safety_prompt_with_focus_visible(FocusVisibleMode::Pointer);
                return InputOutcome::Command(UiCommand::DismissSafetyPrompt);
            }
            return InputOutcome::Unhandled;
        }

        // Z-layer 2: Open phone slide-over tab drawer or browsing/inspector drawer overlays web content.
        if !self.layout.show_tab_sidebar && self.active_drawer.is_some() {
            if !self.layout.drawer_panel_rect.contains(x, y)
                && !self.layout.chrome_bar_rect.contains(x, y)
            {
                self.close_drawer();
                self.focus_state.focus_visible = FocusVisibleMode::Pointer;
                return InputOutcome::FocusChanged {
                    target: self.focus_state.active_target,
                };
            }
            if self.layout.drawer_panel_rect.contains(x, y) {
                let target = self
                    .active_drawer
                    .map_or(ChromeFocusTarget::WebViewport, Self::drawer_focus_target);
                self.focus_state.move_to(target, FocusVisibleMode::Pointer);
                self.url_bar.is_focused = false;
                return InputOutcome::FocusChanged { target };
            }
        }
        if !self.layout.show_tab_sidebar && self.tab_drawer_open {
            if self.layout.tab_sidebar_rect.contains(x, y) {
                return self.handle_tab_sidebar_hit(x, y);
            }
            if !self.layout.chrome_bar_rect.contains(x, y) {
                self.set_tab_drawer_open(false);
                self.focus_state
                    .move_to(ChromeFocusTarget::WebViewport, FocusVisibleMode::Pointer);
                self.url_bar.is_focused = false;
                return InputOutcome::FocusChanged {
                    target: ChromeFocusTarget::WebViewport,
                };
            }
        }

        // Z-layer 3: Primary navigation chrome bar controls.
        if self.layout.back_button_rect.contains(x, y) {
            self.focus_state
                .move_to(ChromeFocusTarget::BackButton, FocusVisibleMode::Pointer);
            self.url_bar.is_focused = false;
            let _ = self.navigate_back();
            return InputOutcome::FocusChanged {
                target: ChromeFocusTarget::BackButton,
            };
        }
        if self.layout.forward_button_rect.contains(x, y) {
            self.focus_state
                .move_to(ChromeFocusTarget::ForwardButton, FocusVisibleMode::Pointer);
            self.url_bar.is_focused = false;
            let _ = self.navigate_forward();
            return InputOutcome::FocusChanged {
                target: ChromeFocusTarget::ForwardButton,
            };
        }
        if self.layout.reload_stop_button_rect.contains(x, y) {
            self.focus_state.move_to(
                ChromeFocusTarget::ReloadStopButton,
                FocusVisibleMode::Pointer,
            );
            self.url_bar.is_focused = false;
            let _ = self.reload_or_stop();
            return InputOutcome::FocusChanged {
                target: ChromeFocusTarget::ReloadStopButton,
            };
        }
        if self.layout.new_tab_button_rect.contains(x, y) {
            self.focus_state
                .move_to(ChromeFocusTarget::NewTabButton, FocusVisibleMode::Pointer);
            self.url_bar.is_focused = false;
            let _ = self.new_tab();
            return InputOutcome::FocusChanged {
                target: ChromeFocusTarget::NewTabButton,
            };
        }
        if self.layout.address_bar_rect.contains(x, y) {
            self.focus_state
                .move_to(ChromeFocusTarget::UrlBar, FocusVisibleMode::Pointer);
            self.url_bar.is_focused = true;
            return InputOutcome::Command(UiCommand::FocusUrlBar);
        }
        if self.layout.emergency_stop_rect.contains(x, y) {
            self.emergency_stop_triggered = true;
            self.focus_state.move_to(
                ChromeFocusTarget::EmergencyStopButton,
                FocusVisibleMode::Pointer,
            );
            self.url_bar.is_focused = false;
            return InputOutcome::Command(UiCommand::EmergencyStop);
        }
        if self.layout.handoff_switch_rect.contains(x, y) {
            self.focus_state
                .move_to(ChromeFocusTarget::HandoffSwitch, FocusVisibleMode::Pointer);
            self.url_bar.is_focused = false;
            return InputOutcome::FocusChanged {
                target: ChromeFocusTarget::HandoffSwitch,
            };
        }
        if self.layout.settings_button_rect.contains(x, y) {
            self.focus_state
                .move_to(ChromeFocusTarget::SettingsPanel, FocusVisibleMode::Pointer);
            self.url_bar.is_focused = false;
            return InputOutcome::FocusChanged {
                target: ChromeFocusTarget::SettingsPanel,
            };
        }
        if self.layout.tab_drawer_toggle_rect.contains(x, y) {
            if self.layout.show_tab_sidebar {
                self.focus_state
                    .move_to(ChromeFocusTarget::TabTree, FocusVisibleMode::Pointer);
                self.url_bar.is_focused = false;
                return InputOutcome::FocusChanged {
                    target: ChromeFocusTarget::TabTree,
                };
            }
            let next_open = !self.tab_drawer_open;
            self.set_tab_drawer_open(next_open);
            if next_open {
                self.focus_state
                    .move_to(ChromeFocusTarget::TabTree, FocusVisibleMode::Pointer);
                self.url_bar.is_focused = false;
                return InputOutcome::FocusChanged {
                    target: ChromeFocusTarget::TabTree,
                };
            }
            self.focus_state.focus_visible = FocusVisibleMode::Pointer;
            return InputOutcome::FocusChanged {
                target: self.focus_state.active_target,
            };
        }

        // Z-layer 4: Docked desktop/tablet vertical tab sidebar.
        if self.layout.show_tab_sidebar && self.layout.tab_sidebar_rect.contains(x, y) {
            return self.handle_tab_sidebar_hit(x, y);
        }

        InputOutcome::Unhandled
    }

    fn handle_tab_sidebar_hit(&mut self, x: f32, y: f32) -> InputOutcome {
        let visible_len = self.tab_tree.visible_nodes().len();
        for idx in 0..visible_len {
            let Some(row_rect) = self.tab_row_rect(idx) else {
                break;
            };
            if row_rect.contains(x, y) {
                let (tab_id, has_children, expanded) = {
                    let visible = self.tab_tree.visible_nodes();
                    let node = visible[idx];
                    (node.tab_id, node.has_children, node.expanded)
                };
                self.focus_state.move_to(
                    ChromeFocusTarget::TabItem(tab_id),
                    FocusVisibleMode::Pointer,
                );
                self.url_bar.is_focused = false;

                if has_children
                    && self
                        .tab_expand_toggle_rect(idx)
                        .is_some_and(|toggle| toggle.contains(x, y))
                {
                    return InputOutcome::Command(UiCommand::ToggleTabExpanded {
                        tab_id,
                        expanded: !expanded,
                    });
                }
                return InputOutcome::Command(UiCommand::SelectTab { tab_id });
            }
        }

        self.focus_state
            .move_to(ChromeFocusTarget::TabTree, FocusVisibleMode::Pointer);
        self.url_bar.is_focused = false;
        InputOutcome::FocusChanged {
            target: ChromeFocusTarget::TabTree,
        }
    }

    fn handle_touch_swipe(&mut self, direction: SwipeDirection, distance_px: f32) -> InputOutcome {
        if !distance_px.is_finite() || distance_px < SWIPE_GESTURE_THRESHOLD_PX {
            return InputOutcome::Unhandled;
        }

        if self.active_safety_prompt.is_some() {
            if direction == SwipeDirection::Down {
                self.dismiss_safety_prompt_with_focus_visible(FocusVisibleMode::Pointer);
                return InputOutcome::Command(UiCommand::DismissSafetyPrompt);
            }
            return InputOutcome::Unhandled;
        }

        if !self.layout.show_tab_sidebar {
            match direction {
                SwipeDirection::Right if !self.tab_drawer_open => {
                    self.set_tab_drawer_open(true);
                    self.focus_state
                        .move_to(ChromeFocusTarget::TabTree, FocusVisibleMode::Pointer);
                    self.url_bar.is_focused = false;
                    return InputOutcome::FocusChanged {
                        target: ChromeFocusTarget::TabTree,
                    };
                }
                SwipeDirection::Left if self.tab_drawer_open => {
                    self.set_tab_drawer_open(false);
                    self.focus_state.focus_visible = FocusVisibleMode::Pointer;
                    return InputOutcome::FocusChanged {
                        target: self.focus_state.active_target,
                    };
                }
                _ => {}
            }
        }

        InputOutcome::Unhandled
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
                if self.active_safety_prompt.is_some() || !self.layout.show_tab_sidebar {
                    return InputOutcome::Unhandled;
                }
                self.focus_state
                    .move_to(ChromeFocusTarget::TabTree, FocusVisibleMode::Keyboard);
                self.url_bar.is_focused = false;
                InputOutcome::FocusChanged {
                    target: ChromeFocusTarget::TabTree,
                }
            }
            Some(ShortcutAction::NavigateBack) => {
                if self.active_safety_prompt.is_some() {
                    return InputOutcome::Unhandled;
                }
                let _ = self.navigate_back();
                self.focus_state
                    .move_to(ChromeFocusTarget::BackButton, FocusVisibleMode::Keyboard);
                self.url_bar.is_focused = false;
                InputOutcome::FocusChanged {
                    target: ChromeFocusTarget::BackButton,
                }
            }
            Some(ShortcutAction::NavigateForward) => {
                if self.active_safety_prompt.is_some() {
                    return InputOutcome::Unhandled;
                }
                let _ = self.navigate_forward();
                self.focus_state
                    .move_to(ChromeFocusTarget::ForwardButton, FocusVisibleMode::Keyboard);
                self.url_bar.is_focused = false;
                InputOutcome::FocusChanged {
                    target: ChromeFocusTarget::ForwardButton,
                }
            }
            Some(ShortcutAction::ReloadPage) => {
                if self.active_safety_prompt.is_some() {
                    return InputOutcome::Unhandled;
                }
                let _ = self.reload_page();
                self.focus_state.move_to(
                    ChromeFocusTarget::ReloadStopButton,
                    FocusVisibleMode::Keyboard,
                );
                self.url_bar.is_focused = false;
                InputOutcome::FocusChanged {
                    target: ChromeFocusTarget::ReloadStopButton,
                }
            }
            Some(ShortcutAction::StopLoading) => {
                if self.active_safety_prompt.is_some() {
                    return InputOutcome::Unhandled;
                }
                let _ = self.stop_loading();
                self.focus_state.move_to(
                    ChromeFocusTarget::ReloadStopButton,
                    FocusVisibleMode::Keyboard,
                );
                self.url_bar.is_focused = false;
                InputOutcome::FocusChanged {
                    target: ChromeFocusTarget::ReloadStopButton,
                }
            }
            Some(ShortcutAction::NewTab) => {
                if self.active_safety_prompt.is_some() {
                    return InputOutcome::Unhandled;
                }
                let _ = self.new_tab();
                self.focus_state
                    .move_to(ChromeFocusTarget::NewTabButton, FocusVisibleMode::Keyboard);
                self.url_bar.is_focused = false;
                InputOutcome::FocusChanged {
                    target: ChromeFocusTarget::NewTabButton,
                }
            }
            Some(ShortcutAction::CloseTab) => {
                if self.active_safety_prompt.is_some() {
                    return InputOutcome::Unhandled;
                }
                if let Some(active_id) = self.tab_tree.active_tab_id {
                    let _ = self.close_tab(active_id);
                    InputOutcome::FocusChanged {
                        target: self.focus_state.active_target,
                    }
                } else {
                    InputOutcome::Unhandled
                }
            }
            Some(ShortcutAction::ToggleBookmarksDrawer) => {
                if self.active_safety_prompt.is_some() {
                    return InputOutcome::Unhandled;
                }
                self.toggle_drawer(BrowserDrawerKind::Bookmarks);
                InputOutcome::FocusChanged {
                    target: self.focus_state.active_target,
                }
            }
            Some(ShortcutAction::ToggleHistoryDrawer) => {
                if self.active_safety_prompt.is_some() {
                    return InputOutcome::Unhandled;
                }
                self.toggle_drawer(BrowserDrawerKind::History);
                InputOutcome::FocusChanged {
                    target: self.focus_state.active_target,
                }
            }
            Some(ShortcutAction::ToggleDownloadsDrawer) => {
                if self.active_safety_prompt.is_some() {
                    return InputOutcome::Unhandled;
                }
                self.toggle_drawer(BrowserDrawerKind::Downloads);
                InputOutcome::FocusChanged {
                    target: self.focus_state.active_target,
                }
            }
            Some(ShortcutAction::ToggleAiInspector) => {
                if self.active_safety_prompt.is_some() {
                    return InputOutcome::Unhandled;
                }
                self.toggle_drawer(BrowserDrawerKind::AiInspector);
                InputOutcome::FocusChanged {
                    target: self.focus_state.active_target,
                }
            }
            Some(ShortcutAction::ToggleActionLog) => {
                if self.active_safety_prompt.is_some() {
                    return InputOutcome::Unhandled;
                }
                self.toggle_drawer(BrowserDrawerKind::ActionLog);
                InputOutcome::FocusChanged {
                    target: self.focus_state.active_target,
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
        if self.active_drawer.is_some() {
            self.close_drawer();
            return InputOutcome::FocusChanged {
                target: self.focus_state.active_target,
            };
        }
        if self.tab_drawer_open {
            self.set_tab_drawer_open(false);
            return InputOutcome::FocusChanged {
                target: self.focus_state.active_target,
            };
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

        // Handle traversal inside a mounted viewport accessibility subtree without focus traps
        // (WCAG 2.2 SC 2.1.2 & SC 2.4.3).
        if let Some(subtree) = self.viewport_subtree.as_ref() {
            match self.focus_state.active_target {
                ChromeFocusTarget::ViewportNode(current_id) => {
                    let next_in_viewport = if forward {
                        subtree.next_focusable(current_id)
                    } else {
                        subtree.previous_focusable(current_id)
                    };
                    if let Some(next_id) = next_in_viewport {
                        let target = ChromeFocusTarget::ViewportNode(next_id);
                        self.focus_state.move_to(target, FocusVisibleMode::Keyboard);
                        self.sync_focus_derived_state();
                        return InputOutcome::FocusChanged { target };
                    }
                    // Boundary reached: exit cleanly to the adjacent chrome landmark.
                    let exit_dir = if forward {
                        FocusExitDirection::Forward
                    } else {
                        FocusExitDirection::Backward
                    };
                    return self.handle_focus_boundary_exit(exit_dir);
                }
                ChromeFocusTarget::WebViewport if forward => {
                    if let Some(first_id) = subtree.first_focusable() {
                        let target = ChromeFocusTarget::ViewportNode(first_id);
                        self.focus_state.move_to(target, FocusVisibleMode::Keyboard);
                        self.sync_focus_derived_state();
                        return InputOutcome::FocusChanged { target };
                    }
                }
                _ => {}
            }
        }

        let current_landmark = match self.focus_state.active_target {
            ChromeFocusTarget::TabItem(_) => ChromeFocusTarget::TabTree,
            ChromeFocusTarget::ViewportNode(_) => ChromeFocusTarget::WebViewport,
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

        let mut target = landmarks[next_idx];
        if target == ChromeFocusTarget::WebViewport
            && let Some(subtree) = self.viewport_subtree.as_ref()
        {
            let entry_node = if forward {
                subtree.first_focusable()
            } else {
                subtree.last_focusable()
            };
            if let Some(node_id) = entry_node {
                target = ChromeFocusTarget::ViewportNode(node_id);
            }
        }
        self.focus_state.move_to(target, FocusVisibleMode::Keyboard);
        self.sync_focus_derived_state();
        InputOutcome::FocusChanged { target }
    }

    fn handle_focus_boundary_exit(&mut self, direction: FocusExitDirection) -> InputOutcome {
        if self.active_safety_prompt.is_some() {
            return InputOutcome::Unhandled;
        }
        let landmarks = self.layout.focus_landmarks();
        let viewport_idx = landmarks
            .iter()
            .position(|landmark| *landmark == ChromeFocusTarget::WebViewport)
            .unwrap_or(0);
        let target_idx = match direction {
            FocusExitDirection::Forward => (viewport_idx + 1) % landmarks.len(),
            FocusExitDirection::Backward => {
                if viewport_idx == 0 {
                    landmarks.len() - 1
                } else {
                    viewport_idx - 1
                }
            }
        };
        let target = landmarks[target_idx];
        self.focus_state.move_to(target, FocusVisibleMode::Keyboard);
        self.sync_focus_derived_state();
        InputOutcome::FocusChanged { target }
    }

    fn handle_accessibility_action(
        &mut self,
        target_node_id: u64,
        action: AccessibilityActionKind,
    ) -> InputOutcome {
        if self.active_safety_prompt.is_some() {
            return InputOutcome::Unhandled;
        }
        let local_id = {
            let Some(subtree) = self.viewport_subtree.as_ref() else {
                return InputOutcome::Unhandled;
            };
            if subtree.nodes.contains_key(&target_node_id) {
                target_node_id
            } else if target_node_id >= VIEWPORT_NODE_ID_BASE {
                let stripped = target_node_id - VIEWPORT_NODE_ID_BASE;
                if subtree.nodes.contains_key(&stripped) {
                    stripped
                } else {
                    return InputOutcome::Unhandled;
                }
            } else {
                return InputOutcome::Unhandled;
            }
        };

        let Some(node) = self
            .viewport_subtree
            .as_ref()
            .and_then(|subtree| subtree.nodes.get(&local_id))
        else {
            return InputOutcome::Unhandled;
        };
        if node.disabled || node.hidden {
            return InputOutcome::Unhandled;
        }

        match action {
            AccessibilityActionKind::Focus => {
                if !node.can_receive_focus() {
                    return InputOutcome::Unhandled;
                }
                let target = ChromeFocusTarget::ViewportNode(local_id);
                self.focus_state.move_to(target, FocusVisibleMode::Keyboard);
                self.sync_focus_derived_state();
                InputOutcome::FocusChanged { target }
            }
            AccessibilityActionKind::Click => {
                if node.can_receive_focus() {
                    self.focus_state.move_to(
                        ChromeFocusTarget::ViewportNode(local_id),
                        FocusVisibleMode::Keyboard,
                    );
                    self.sync_focus_derived_state();
                }
                InputOutcome::Command(UiCommand::ActivateViewportNode { node_id: local_id })
            }
            AccessibilityActionKind::ScrollIntoView | AccessibilityActionKind::SetValue { .. } => {
                InputOutcome::Command(UiCommand::PerformViewportAccessibilityAction {
                    node_id: local_id,
                    action,
                })
            }
        }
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
        if let Some((action_kind, pre_auth)) =
            self.active_safety_prompt.as_ref().and_then(|prompt| {
                prompt
                    .focused_action()
                    .map(|a| (a.kind, a.pre_auth_decision))
            })
        {
            self.dismiss_safety_prompt();
            if let Some(decision) = pre_auth {
                self.pending_shell_commands
                    .push(ShellActionCommand::PreAuthDecision(decision));
            }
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
            ChromeFocusTarget::ViewportNode(node_id) => {
                InputOutcome::Command(UiCommand::ActivateViewportNode { node_id })
            }
            ChromeFocusTarget::UrlBar => {
                if self.submit_url_bar().is_some() {
                    InputOutcome::FocusChanged {
                        target: ChromeFocusTarget::UrlBar,
                    }
                } else {
                    InputOutcome::Unhandled
                }
            }
            ChromeFocusTarget::BackButton => {
                let _ = self.navigate_back();
                InputOutcome::FocusChanged {
                    target: ChromeFocusTarget::BackButton,
                }
            }
            ChromeFocusTarget::ForwardButton => {
                let _ = self.navigate_forward();
                InputOutcome::FocusChanged {
                    target: ChromeFocusTarget::ForwardButton,
                }
            }
            ChromeFocusTarget::ReloadStopButton => {
                let _ = self.reload_or_stop();
                InputOutcome::FocusChanged {
                    target: ChromeFocusTarget::ReloadStopButton,
                }
            }
            ChromeFocusTarget::NewTabButton => {
                let _ = self.new_tab();
                InputOutcome::FocusChanged {
                    target: ChromeFocusTarget::NewTabButton,
                }
            }
            _ => InputOutcome::Unhandled,
        }
    }
}

impl UiShell for HeadlessUiShell {
    fn update_viewport(&mut self, viewport: ViewportSize, safe_area: SafeAreaInsets) {
        self.viewport = viewport;
        self.safe_area = safe_area;
        if self.recompute_layout() {
            self.publish_accessibility_snapshot();
        }
    }

    fn layout(&self) -> ResponsiveLayout {
        self.layout
    }

    fn sync_handoff(&mut self, state: HandoffState) {
        let lang = self.settings.sanitized_ui_language();
        self.announcement_sequence = self.announcement_sequence.saturating_add(1);
        self.handoff_switch = HandoffSwitchState::from_handoff_state_with_sequence_and_lang(
            state,
            self.announcement_sequence,
            lang,
        );
        self.latest_announcement = self.handoff_switch.announcement.clone();
        self.publish_accessibility_snapshot();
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
        settings.ui_language = settings.sanitized_ui_language();
        let lang = settings.ui_language.clone();
        self.settings = settings;
        self.tab_tree.set_lang(&lang);
        self.url_bar.lang.clone_from(&lang);
        self.bookmarks.lang.clone_from(&lang);
        self.history.lang.clone_from(&lang);
        self.downloads.lang.clone_from(&lang);
        self.ai_inspector.lang.clone_from(&lang);
        self.action_log_viewer.lang.clone_from(&lang);
        self.handoff_switch.set_lang(&lang);
        if let Some(prompt) = self.active_safety_prompt.as_mut() {
            prompt.set_lang(&lang);
        }
        if let Some(subtree) = self.viewport_subtree.as_mut() {
            subtree.set_lang(&lang);
        }
        for notice in &mut self.compatibility_notices {
            notice.announcement.lang.clone_from(&lang);
        }
        self.latest_announcement.lang.clone_from(&lang);
        let _ = self.recompute_layout();
        self.publish_accessibility_snapshot();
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

    fn mount_viewport_accessibility(&mut self, subtree: ViewportAccessibilitySubtree) {
        Self::mount_viewport_accessibility(self, subtree);
    }

    fn clear_viewport_accessibility(&mut self) {
        Self::clear_viewport_accessibility(self);
    }

    fn viewport_accessibility(&self) -> Option<&ViewportAccessibilitySubtree> {
        Self::viewport_accessibility(self)
    }

    fn attach_accessibility_adapter(&mut self) {
        Self::attach_accessibility_adapter(self);
    }

    fn detach_accessibility_adapter(&mut self) {
        Self::detach_accessibility_adapter(self);
    }

    fn is_accessibility_attached(&self) -> bool {
        Self::is_accessibility_attached(self)
    }
}

#[cfg(test)]
mod tests {
    use browser_core::{ControlMode, HandoffReason, InMemoryTabManager, TabManager, TaintDecision};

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
        assert!(
            !shell
                .tab_tree()
                .node(grandchild)
                .expect("grandchild")
                .visible
        );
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

        // Unsupported secondary pointer click returns Unhandled while updating focus_visible
        assert_eq!(
            shell.handle_input_command(InputEvent::PointerClick {
                x: 10.0,
                y: 20.0,
                button: PointerButton::Secondary,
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

        let disclosure =
            "This browser does not bundle proprietary DRM modules and does not circumvent DRM.";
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

    #[test]
    fn form_factor_override_persists_across_viewport_resizes() {
        let cfg = BrowserConfig {
            form_factor_override: Some(DeviceFormFactor::Phone),
            ..BrowserConfig::default()
        };
        let mut shell = HeadlessUiShell::from_config(
            ViewportSize::new(1440, 900, 1.0),
            HandoffState::Active {
                mode: ControlMode::HumanGui,
            },
            &cfg,
        );
        assert_eq!(shell.form_factor_override(), Some(DeviceFormFactor::Phone));
        assert_eq!(
            shell.layout().mode,
            crate::layout::LayoutMode::PhoneCompactSinglePane
        );
        assert!(!shell.layout().show_tab_sidebar);
        assert_eq!(
            shell.focus_state().active_target,
            ChromeFocusTarget::WebViewport
        );
        assert!(!shell.url_bar().is_focused);

        shell.update_viewport(
            ViewportSize::new(1920, 1080, 1.0),
            SafeAreaInsets::default(),
        );
        assert_eq!(
            shell.layout().mode,
            crate::layout::LayoutMode::PhoneCompactSinglePane
        );
        assert!(!shell.layout().show_tab_sidebar);
    }

    #[test]
    fn update_viewport_reconciles_active_and_overlay_previous_tab_focus_when_sidebar_hides() {
        let mut tabs = InMemoryTabManager::new("session-reconcile");
        let root = tabs.create_tab("https://rust-lang.org").expect("root tab");

        let mut shell = desktop_shell();
        shell.sync_tabs(&tabs.list_tabs());

        // Focus TabItem(root) on desktop.
        shell.handle_input_command(InputEvent::FocusNext);
        shell.handle_input_command(InputEvent::ArrowMove {
            direction: ArrowDirection::Down,
        });
        assert_eq!(
            shell.focus_state().active_target,
            ChromeFocusTarget::TabItem(root)
        );

        // Resizing to phone hides sidebar and moves active focus to WebViewport.
        shell.update_viewport(
            ViewportSize::new(390, 844, 3.0),
            SafeAreaInsets {
                top: 47,
                bottom: 34,
                left: 0,
                right: 0,
            },
        );
        assert_eq!(
            shell.focus_state().active_target,
            ChromeFocusTarget::WebViewport
        );
        assert!(!shell.url_bar().is_focused);

        // ToggleTabSidebar shortcut is guarded when sidebar is hidden on phone.
        assert_eq!(
            shell.handle_input_command(InputEvent::KeyboardShortcut {
                combo: "Ctrl+B".to_owned()
            }),
            InputOutcome::Unhandled
        );

        // Now resize back to desktop, focus TabTree, open a safety prompt, then resize to phone.
        shell.update_viewport(ViewportSize::new(1440, 900, 1.0), SafeAreaInsets::default());
        assert_eq!(
            shell.handle_input_command(InputEvent::KeyboardShortcut {
                combo: "Ctrl+B".to_owned()
            }),
            InputOutcome::FocusChanged {
                target: ChromeFocusTarget::TabTree
            }
        );
        let prompt = SafetyPromptModel::from_handoff_reason(HandoffReason::UserRequested);
        shell.open_safety_prompt(prompt);
        assert_eq!(
            shell.focus_state().previous_target,
            Some(ChromeFocusTarget::TabTree)
        );

        shell.update_viewport(ViewportSize::new(390, 844, 3.0), SafeAreaInsets::default());
        assert_eq!(
            shell.focus_state().previous_target,
            Some(ChromeFocusTarget::WebViewport)
        );

        // Dismissing the prompt must restore WebViewport, never hidden TabTree.
        assert_eq!(
            shell.handle_input_command(InputEvent::DismissOverlay),
            InputOutcome::Command(UiCommand::DismissSafetyPrompt)
        );
        assert_eq!(
            shell.focus_state().active_target,
            ChromeFocusTarget::WebViewport
        );
    }

    #[test]
    fn z_ordered_touch_and_pointer_routing_handles_safety_prompt_drawer_and_chrome() {
        let mut tabs = InMemoryTabManager::new("session-touch");
        let root = tabs.create_tab("https://rust-lang.org").expect("root tab");
        let child = tabs
            .create_child_tab(root, "https://docs.rs")
            .expect("child tab");

        let mut shell = HeadlessUiShell::new(
            ViewportSize::new(390, 844, 3.0),
            HandoffState::Active {
                mode: ControlMode::HumanGui,
            },
        );
        shell.update_viewport(
            ViewportSize::new(390, 844, 3.0),
            SafeAreaInsets {
                top: 47,
                bottom: 34,
                left: 0,
                right: 0,
            },
        );
        shell.sync_tabs(&tabs.list_tabs());

        // Short swipe below 48px threshold is ignored.
        assert_eq!(
            shell.handle_input_command(InputEvent::TouchSwipe {
                direction: SwipeDirection::Right,
                distance_px: 47.5,
            }),
            InputOutcome::Unhandled
        );
        assert!(!shell.is_tab_drawer_open());

        // Swipe right >= 48px opens phone tab drawer.
        assert_eq!(
            shell.handle_input_command(InputEvent::TouchSwipe {
                direction: SwipeDirection::Right,
                distance_px: 64.0,
            }),
            InputOutcome::FocusChanged {
                target: ChromeFocusTarget::TabTree
            }
        );
        assert!(shell.is_tab_drawer_open());

        // Tapping root's expand toggle chevron emits ToggleTabExpanded.
        let toggle_rect = shell.tab_expand_toggle_rect(0).expect("root expand toggle");
        let (tx, ty) = toggle_rect.center();
        assert_eq!(
            shell.handle_input_command(InputEvent::TouchTap {
                x: tx,
                y: ty,
                finger_id: 1,
            }),
            InputOutcome::Command(UiCommand::ToggleTabExpanded {
                tab_id: root,
                expanded: false,
            })
        );
        assert_eq!(
            shell.focus_state().active_target,
            ChromeFocusTarget::TabItem(root)
        );
        assert_eq!(shell.focus_state().focus_visible, FocusVisibleMode::Pointer);

        // Tapping child's row emits SelectTab.
        let child_row = shell.tab_row_rect(1).expect("child row");
        let (cx, cy) = child_row.center();
        assert_eq!(
            shell.handle_input_command(InputEvent::TouchTap {
                x: cx,
                y: cy,
                finger_id: 1,
            }),
            InputOutcome::Command(UiCommand::SelectTab { tab_id: child })
        );

        // Swipe left >= 48px closes the phone tab drawer and restores focus to WebViewport.
        assert_eq!(
            shell.handle_input_command(InputEvent::TouchSwipe {
                direction: SwipeDirection::Left,
                distance_px: 80.0,
            }),
            InputOutcome::FocusChanged {
                target: ChromeFocusTarget::WebViewport
            }
        );
        assert!(!shell.is_tab_drawer_open());

        // Tap bottom address bar -> FocusUrlBar.
        let (ux, uy) = shell.layout().address_bar_rect.center();
        assert_eq!(
            shell.handle_input_command(InputEvent::TouchTap {
                x: ux,
                y: uy,
                finger_id: 2,
            }),
            InputOutcome::Command(UiCommand::FocusUrlBar)
        );
        assert!(shell.url_bar().is_focused);

        // Tap emergency stop button -> EmergencyStop.
        let (sx, sy) = shell.layout().emergency_stop_rect.center();
        assert_eq!(
            shell.handle_input_command(InputEvent::TouchTap {
                x: sx,
                y: sy,
                finger_id: 3,
            }),
            InputOutcome::Command(UiCommand::EmergencyStop)
        );
        assert!(shell.emergency_stop_triggered());
        shell.reset_emergency_stop();

        // Open safety prompt: active prompt captures taps before background chrome.
        let decision = TaintDecision::RequireHumanApproval {
            reason: "untrusted checkout submit".to_owned(),
        };
        let prompt =
            SafetyPromptModel::from_taint_decision(&decision, "dom:form#checkout").expect("prompt");
        let prompt_geom = prompt.compute_layout(&shell.layout());
        shell.open_safety_prompt(prompt);

        // Tapping Deny (action 0) resolves prompt and clears it.
        let (dx, dy) = prompt_geom.action_rects[0].center();
        assert_eq!(
            shell.handle_input_command(InputEvent::TouchTap {
                x: dx,
                y: dy,
                finger_id: 4,
            }),
            InputOutcome::Command(UiCommand::ResolveSafetyPrompt {
                action: SafetyPromptActionKind::Deny,
            })
        );
        assert!(shell.active_safety_prompt().is_none());

        // Re-open safety prompt and verify backdrop tap (even over bottom bar) dismisses safely.
        let prompt2 = SafetyPromptModel::from_handoff_reason(HandoffReason::PaymentConfirmation);
        shell.open_safety_prompt(prompt2);
        assert_eq!(
            shell.handle_input_command(InputEvent::TouchTap {
                x: sx,
                y: sy,
                finger_id: 5,
            }),
            InputOutcome::Command(UiCommand::DismissSafetyPrompt)
        );
        assert!(shell.active_safety_prompt().is_none());
        assert!(!shell.emergency_stop_triggered());

        // Re-open safety prompt and verify downward swipe >= 48px dismisses safely.
        let prompt3 = SafetyPromptModel::from_handoff_reason(HandoffReason::CaptchaDetected);
        shell.open_safety_prompt(prompt3);
        assert_eq!(
            shell.handle_input_command(InputEvent::TouchSwipe {
                direction: SwipeDirection::Down,
                distance_px: 52.0,
            }),
            InputOutcome::Command(UiCommand::DismissSafetyPrompt)
        );
        assert!(shell.active_safety_prompt().is_none());
    }

    #[test]
    fn from_config_and_update_settings_immediately_recompute_responsive_layout() {
        let mut cfg = BrowserConfig::default();
        cfg.accessibility.font_scale = 2.0;
        cfg.form_factor_override = Some(DeviceFormFactor::Tablet);

        let mut shell = HeadlessUiShell::from_config(
            ViewportSize::new(1440, 900, 2.0),
            HandoffState::Active {
                mode: ControlMode::HumanGui,
            },
            &cfg,
        );
        assert_eq!(shell.layout().form_factor, DeviceFormFactor::Tablet);
        assert!((shell.layout().scale_metrics.font_scale - 2.0).abs() < f32::EPSILON);
        assert_eq!(shell.layout().min_touch_target_px, 88);
        assert_eq!(
            shell.layout().scale_metrics.min_touch_target_physical_px,
            176
        );

        // Apply custom safe-area insets via update_viewport and verify font_scale is preserved.
        let safe_area = SafeAreaInsets {
            top: 24,
            bottom: 20,
            left: 8,
            right: 8,
        };
        shell.update_viewport(ViewportSize::new(1280, 800, 3.0), safe_area);
        assert_eq!(shell.layout().safe_area, safe_area);
        assert!((shell.layout().scale_metrics.font_scale - 2.0).abs() < f32::EPSILON);
        assert!((shell.layout().scale_metrics.scale_factor - 3.0).abs() < f32::EPSILON);
        assert_eq!(
            shell.layout().scale_metrics.min_touch_target_physical_px,
            264
        );

        // Changing font_scale via update_settings must immediately relayout without calling update_viewport.
        let mut updated_settings = shell.settings().clone();
        updated_settings.font_scale = 1.0;
        shell.update_settings(updated_settings);
        assert_eq!(shell.layout().viewport, ViewportSize::new(1280, 800, 3.0));
        assert_eq!(shell.layout().safe_area, safe_area);
        assert_eq!(shell.layout().form_factor, DeviceFormFactor::Tablet);
        assert!((shell.layout().scale_metrics.font_scale - 1.0).abs() < f32::EPSILON);
        assert_eq!(shell.layout().min_touch_target_px, 44);
        assert_eq!(
            shell.layout().scale_metrics.min_touch_target_physical_px,
            132
        );

        // Non-finite font_scale in update_settings is sanitized to 1.0.
        let mut invalid_settings = shell.settings().clone();
        invalid_settings.font_scale = f32::NAN;
        shell.update_settings(invalid_settings);
        assert!((shell.settings().font_scale - 1.0).abs() < f32::EPSILON);
        assert!((shell.layout().scale_metrics.font_scale - 1.0).abs() < f32::EPSILON);
    }

    #[test]
    fn accessibility_bridge_receives_snapshots_across_all_shell_transitions_and_propagates_lang() {
        use crate::accessibility::RecordingAccessibilityBridge;

        let mut cfg = BrowserConfig::default();
        cfg.accessibility.prefers_reduced_motion = true;
        cfg.accessibility.ui_language = "fr-FR".to_owned();

        let mut shell = HeadlessUiShell::from_config(
            ViewportSize::new(1440, 900, 1.0),
            HandoffState::Active {
                mode: ControlMode::HumanGui,
            },
            &cfg,
        );
        let initial_snapshot = shell.accessibility_snapshot();
        assert_eq!(initial_snapshot.lang, "fr-FR");
        assert!(initial_snapshot.prefers_reduced_motion);
        assert_eq!(initial_snapshot.tab_tree.lang, "fr-FR");
        assert_eq!(initial_snapshot.url_bar.lang, "fr-FR");
        assert_eq!(initial_snapshot.handoff_switch.lang, "fr-FR");
        assert_eq!(initial_snapshot.handoff_switch.announcement.lang, "fr-FR");
        assert_eq!(initial_snapshot.latest_announcement.lang, "fr-FR");

        let recorder = RecordingAccessibilityBridge::new();
        shell.set_accessibility_bridge(Box::new(recorder.clone()));
        assert!(recorder.is_empty());

        // 1. sync_tabs emits snapshot with lang on tab_tree, nodes, and url_bar.
        let mut tabs = InMemoryTabManager::new("a11y-bridge-session");
        let root = tabs.create_tab("https://rust-lang.org").expect("root tab");
        shell.sync_tabs(&tabs.list_tabs());
        assert_eq!(recorder.len(), 1);
        let snap_tabs = recorder.latest().expect("tabs snapshot");
        assert_eq!(snap_tabs.tab_tree.lang, "fr-FR");
        assert_eq!(
            snap_tabs.tab_tree.node(root).expect("root node").lang,
            "fr-FR"
        );
        assert_eq!(snap_tabs.url_bar.lang, "fr-FR");
        assert_eq!(snap_tabs.url_bar.value, "https://rust-lang.org");

        // 2. Focus transition emits snapshot.
        shell.handle_input_command(InputEvent::FocusNext);
        assert_eq!(recorder.len(), 2);
        let snap_focus = recorder.latest().expect("focus snapshot");
        assert_eq!(snap_focus.focus.active_target, ChromeFocusTarget::TabTree);

        // 3. sync_handoff emits snapshot with updated announcement and lang.
        shell.sync_handoff(HandoffState::WaitingForHuman {
            reason: HandoffReason::ManualEmergencyStop,
            previous_mode: ControlMode::AutonomousAgent,
            token_emissions_suspended: true,
        });
        assert_eq!(recorder.len(), 3);
        let snap_handoff = recorder.latest().expect("handoff snapshot");
        assert!(snap_handoff.handoff_switch.waiting_for_human);
        assert_eq!(snap_handoff.handoff_switch.lang, "fr-FR");
        assert_eq!(
            snap_handoff.latest_announcement.politeness,
            LivePoliteness::Assertive
        );
        assert_eq!(snap_handoff.latest_announcement.lang, "fr-FR");

        // 4. open_safety_prompt emits snapshot with prompt lang and overlay focus.
        let decision = TaintDecision::RequireHumanApproval {
            reason: "untrusted form submit".to_owned(),
        };
        let prompt =
            SafetyPromptModel::from_taint_decision(&decision, "dom:form#checkout").expect("prompt");
        shell.open_safety_prompt(prompt);
        assert_eq!(recorder.len(), 4);
        let snap_open = recorder.latest().expect("open prompt snapshot");
        let active_prompt = snap_open.safety_prompt.expect("active safety prompt");
        assert_eq!(active_prompt.lang, "fr-FR");
        assert_eq!(active_prompt.announcement.lang, "fr-FR");
        assert_eq!(
            snap_open.focus.active_target,
            ChromeFocusTarget::SafetyPromptAction(0)
        );
        assert_eq!(snap_open.latest_announcement.lang, "fr-FR");

        // 5. update_settings propagates new ui_language and prefers_reduced_motion to all models.
        let mut updated = shell.settings().clone();
        updated.ui_language = "de-DE".to_owned();
        updated.prefers_reduced_motion = false;
        shell.update_settings(updated);
        assert_eq!(recorder.len(), 5);
        let snap_settings = recorder.latest().expect("settings snapshot");
        assert_eq!(snap_settings.lang, "de-DE");
        assert!(!snap_settings.prefers_reduced_motion);
        assert_eq!(snap_settings.tab_tree.lang, "de-DE");
        assert_eq!(
            snap_settings.tab_tree.node(root).expect("root node").lang,
            "de-DE"
        );
        assert_eq!(snap_settings.url_bar.lang, "de-DE");
        assert_eq!(snap_settings.handoff_switch.lang, "de-DE");
        assert_eq!(snap_settings.handoff_switch.announcement.lang, "de-DE");
        assert_eq!(snap_settings.latest_announcement.lang, "de-DE");
        assert_eq!(
            snap_settings
                .safety_prompt
                .as_ref()
                .expect("prompt still open")
                .lang,
            "de-DE"
        );

        // 6. dismiss_safety_prompt emits snapshot with cleared prompt and restored focus.
        shell.dismiss_safety_prompt();
        assert_eq!(recorder.len(), 6);
        let snap_dismiss = recorder.latest().expect("dismiss snapshot");
        assert!(snap_dismiss.safety_prompt.is_none());
        assert_eq!(snap_dismiss.focus.active_target, ChromeFocusTarget::TabTree);
    }

    fn sample_viewport_subtree() -> ViewportAccessibilitySubtree {
        use crate::accessibility::{ViewportAccessibilityNode, ViewportBounds, ViewportNodeRole};
        use std::collections::BTreeMap;

        let mut doc = ViewportAccessibilityNode::new(1, ViewportNodeRole::Document, "Checkout");
        doc.children = vec![10, 20, 30];

        let mut input = ViewportAccessibilityNode::new(10, ViewportNodeRole::TextBox, "Email");
        input.viewport_bounds = Some(ViewportBounds::new(12.0, 20.0, 220.0, 36.0));

        let mut disabled_btn =
            ViewportAccessibilityNode::new(20, ViewportNodeRole::Button, "Disabled Coupon");
        disabled_btn.disabled = true;
        disabled_btn.viewport_bounds = Some(ViewportBounds::new(12.0, 68.0, 120.0, 36.0));

        let mut submit = ViewportAccessibilityNode::new(30, ViewportNodeRole::Button, "Pay Now");
        submit.viewport_bounds = Some(ViewportBounds::new(12.0, 116.0, 120.0, 40.0));

        let mut nodes = BTreeMap::new();
        nodes.insert(1, doc);
        nodes.insert(10, input);
        nodes.insert(20, disabled_btn);
        nodes.insert(30, submit);

        ViewportAccessibilitySubtree {
            url: "https://shop.example/checkout".to_owned(),
            title: "Checkout".to_owned(),
            root_ids: vec![1],
            nodes,
            focus_order: vec![10, 30],
            focused_node_id: None,
            viewport_rect: None,
            scale_factor: 1.0,
            lang: "en-US".to_owned(),
        }
    }

    #[test]
    fn trap_free_round_trip_focus_traversal_across_chrome_and_viewport_desktop_and_phone() {
        let mut shell = desktop_shell();
        shell.mount_viewport_accessibility(sample_viewport_subtree());

        // Forward Tab traversal from UrlBar -> TabTree -> HandoffSwitch -> EmergencyStop -> Settings -> ViewportNode(10) -> ViewportNode(30) -> UrlBar.
        let expected_forward = [
            ChromeFocusTarget::TabTree,
            ChromeFocusTarget::HandoffSwitch,
            ChromeFocusTarget::EmergencyStopButton,
            ChromeFocusTarget::SettingsPanel,
            ChromeFocusTarget::ViewportNode(10),
            ChromeFocusTarget::ViewportNode(30),
            ChromeFocusTarget::UrlBar,
        ];
        for expected in expected_forward {
            assert_eq!(
                shell.handle_input_command(InputEvent::FocusNext),
                InputOutcome::FocusChanged { target: expected }
            );
        }

        // Backward Shift+Tab traversal from UrlBar -> ViewportNode(30) -> ViewportNode(10) -> Settings -> EmergencyStop -> HandoffSwitch -> TabTree -> UrlBar.
        let expected_backward = [
            ChromeFocusTarget::ViewportNode(30),
            ChromeFocusTarget::ViewportNode(10),
            ChromeFocusTarget::SettingsPanel,
            ChromeFocusTarget::EmergencyStopButton,
            ChromeFocusTarget::HandoffSwitch,
            ChromeFocusTarget::TabTree,
            ChromeFocusTarget::UrlBar,
        ];
        for expected in expected_backward {
            assert_eq!(
                shell.handle_input_command(InputEvent::FocusPrevious),
                InputOutcome::FocusChanged { target: expected }
            );
        }

        // Phone layout starts at WebViewport; Tab enters ViewportNode(10) -> ViewportNode(30) -> UrlBar.
        let mut phone_shell = HeadlessUiShell::new(
            ViewportSize::new(390, 844, 3.0),
            HandoffState::Active {
                mode: ControlMode::HumanGui,
            },
        );
        phone_shell.mount_viewport_accessibility(sample_viewport_subtree());
        assert_eq!(
            phone_shell.focus_state().active_target,
            ChromeFocusTarget::WebViewport
        );
        assert_eq!(
            phone_shell.handle_input_command(InputEvent::FocusNext),
            InputOutcome::FocusChanged {
                target: ChromeFocusTarget::ViewportNode(10)
            }
        );
        assert_eq!(
            phone_shell.handle_input_command(InputEvent::FocusNext),
            InputOutcome::FocusChanged {
                target: ChromeFocusTarget::ViewportNode(30)
            }
        );
        assert_eq!(
            phone_shell.handle_input_command(InputEvent::FocusNext),
            InputOutcome::FocusChanged {
                target: ChromeFocusTarget::UrlBar
            }
        );
    }

    #[test]
    fn focus_boundary_exit_accessibility_actions_and_viewport_clearing_reconcile_focus() {
        let mut shell = desktop_shell();
        shell.mount_viewport_accessibility(sample_viewport_subtree());

        // AccessibilityAction::Focus accepts both engine-local IDs and VIEWPORT_NODE_ID_BASE-namespaced IDs.
        assert_eq!(
            shell.handle_input_command(InputEvent::AccessibilityAction {
                target_node_id: VIEWPORT_NODE_ID_BASE + 10,
                action: AccessibilityActionKind::Focus,
            }),
            InputOutcome::FocusChanged {
                target: ChromeFocusTarget::ViewportNode(10)
            }
        );
        assert_eq!(
            shell
                .viewport_accessibility()
                .and_then(|s| s.focused_node_id),
            Some(10)
        );

        // Disabled node rejects assistive Focus and Click actions.
        assert_eq!(
            shell.handle_input_command(InputEvent::AccessibilityAction {
                target_node_id: 20,
                action: AccessibilityActionKind::Click,
            }),
            InputOutcome::Unhandled
        );

        // ActivateFocused on ViewportNode emits ActivateViewportNode.
        assert_eq!(
            shell.handle_input_command(InputEvent::ActivateFocused),
            InputOutcome::Command(UiCommand::ActivateViewportNode { node_id: 10 })
        );

        // Explicit FocusBoundaryExit moves cleanly back to adjacent chrome landmarks.
        assert_eq!(
            shell.handle_input_command(InputEvent::FocusBoundaryExit {
                direction: FocusExitDirection::Forward,
            }),
            InputOutcome::FocusChanged {
                target: ChromeFocusTarget::UrlBar
            }
        );
        assert_eq!(
            shell.handle_input_command(InputEvent::FocusBoundaryExit {
                direction: FocusExitDirection::Backward,
            }),
            InputOutcome::FocusChanged {
                target: ChromeFocusTarget::SettingsPanel
            }
        );

        // Clearing viewport while focused on a viewport node reconciles focus cleanly to WebViewport.
        shell.set_focus(ChromeFocusTarget::ViewportNode(30));
        assert_eq!(
            shell.focus_state().active_target,
            ChromeFocusTarget::ViewportNode(30)
        );
        shell.clear_viewport_accessibility();
        assert!(shell.viewport_accessibility().is_none());
        assert_eq!(
            shell.focus_state().active_target,
            ChromeFocusTarget::WebViewport
        );
    }

    #[test]
    fn accessibility_adapter_attach_detach_and_resize_retranslates_viewport_bounds() {
        use crate::accessibility::RecordingAccessibilityBridge;

        let cfg = BrowserConfig {
            execution_mode: ExecutionMode::Headless,
            ..BrowserConfig::default()
        };
        let mut shell = HeadlessUiShell::from_config(
            ViewportSize::new(1440, 900, 1.0),
            HandoffState::Active {
                mode: ControlMode::HeadlessGrounding,
            },
            &cfg,
        );
        assert!(!shell.is_accessibility_attached());

        let recorder = RecordingAccessibilityBridge::new();
        shell.set_accessibility_bridge(Box::new(recorder.clone()));

        // While detached in Headless mode, mounting does not push OS adapter updates.
        shell.mount_viewport_accessibility(sample_viewport_subtree());
        assert!(recorder.is_empty());

        // Attaching the adapter immediately publishes the unified snapshot with translated bounds.
        shell.attach_accessibility_adapter();
        assert!(shell.is_accessibility_attached());
        assert_eq!(recorder.len(), 1);
        let desktop_bounds = shell
            .viewport_accessibility()
            .expect("mounted subtree")
            .nodes[&10]
            .window_bounds
            .expect("translated bounds");
        assert_eq!(
            desktop_bounds.x,
            shell.layout().web_viewport_rect.x as f32 + 12.0
        );
        assert_eq!(
            desktop_bounds.y,
            shell.layout().web_viewport_rect.y as f32 + 20.0
        );

        // Resizing to Phone with safe-area insets re-translates bounds and publishes a new snapshot.
        shell.update_viewport(
            ViewportSize::new(390, 844, 3.0),
            SafeAreaInsets {
                top: 47,
                bottom: 34,
                left: 0,
                right: 0,
            },
        );
        assert_eq!(recorder.len(), 2);
        let phone_bounds = shell
            .viewport_accessibility()
            .expect("mounted subtree")
            .nodes[&10]
            .window_bounds
            .expect("retranslated bounds");
        assert_eq!(phone_bounds.x, 12.0);
        assert_eq!(phone_bounds.y, 47.0 + 20.0);

        // Detaching stops further adapter publications while preserving the mounted subtree.
        shell.detach_accessibility_adapter();
        assert!(!shell.is_accessibility_attached());
        shell.handle_input_command(InputEvent::FocusNext);
        assert_eq!(recorder.len(), 2);
        assert!(shell.viewport_accessibility().is_some());
    }
}
