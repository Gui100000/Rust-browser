//! Browsing controls, drawers, AI inspector, action log viewer, and shell command queue handlers.

use browser_core::TabId;
use browser_core::action_log::BrowserActionLogEntry;

use super::state::HeadlessUiShell;
use crate::accessibility::{ChromeFocusTarget, FocusVisibleMode, StatusAnnouncement};
use crate::action_log_ui::{ActionLogCommand, ActionLogViewerModel};
use crate::ai_inspector::{AiInspectorCommand, AiInspectorModel};
use crate::browsing::{
    BookmarksDrawerModel, BrowserControlCommand, BrowserDrawerKind, DownloadsDrawerModel,
    HistoryDrawerModel, TabNavigationState,
};
use crate::input::ShellActionCommand;
use crate::safety_prompt::PreAuthDecisionCommand;

impl HeadlessUiShell {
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

    /// Updates the active tab's navigation availability flags and syncs
    /// [`UrlBarModel`](crate::accessibility::UrlBarModel).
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
}
