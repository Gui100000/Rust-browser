use browser_core::TabId;

use crate::accessibility::ChromeFocusTarget;
use crate::browsing::{BrowserControlCommand, TabNavigationState};
use crate::input::ShellActionCommand;

use super::super::HeadlessUiShell;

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

    /// Updates the active tab's navigation availability flags and syncs [`crate::accessibility::UrlBarModel`].
    pub fn set_navigation_state(&mut self, state: TabNavigationState) {
        self.navigation_state = state;
        self.url_bar.sync_navigation_state(state);
        self.publish_accessibility_snapshot();
    }

    /// Updates the omnibox draft text before submission without modifying the committed
    /// `url_bar.is_secure` indicator, marking [`crate::accessibility::UrlBarModel::has_unsaved_draft`]
    /// so same-tab background state syncs never clobber in-progress typing.
    pub fn set_url_bar_draft(&mut self, value: impl Into<String>) {
        self.url_bar.value = value.into();
        self.url_bar.has_unsaved_draft = true;
        self.publish_accessibility_snapshot();
    }

    /// Reverts any unsaved omnibox draft (for example on `Escape`), clearing
    /// [`crate::accessibility::UrlBarModel::has_unsaved_draft`], restoring `url_bar.value` to
    /// the active tab's committed URL, and moving keyboard focus off `UrlBar` to `WebViewport`
    /// if the omnibox was focused.
    ///
    /// Returns `true` if an unsaved draft was cleared or `url_bar.value` changed.
    pub fn revert_url_bar_draft(&mut self) -> bool {
        let committed_url = self
            .tab_tree
            .active_tab_id
            .and_then(|id| self.tab_tree.node(id))
            .map(|node| node.url.clone())
            .unwrap_or_default();
        let had_draft = self.url_bar.has_unsaved_draft;
        let value_changed = self.url_bar.value != committed_url;
        let was_focused = self.focus_state.active_target == ChromeFocusTarget::UrlBar;
        self.url_bar.has_unsaved_draft = false;
        self.url_bar.value = committed_url;
        self.url_bar.is_secure = self.url_bar.value.starts_with("https://");
        if was_focused {
            self.focus_state.move_to(
                ChromeFocusTarget::WebViewport,
                self.focus_state.focus_visible,
            );
            self.sync_focus_derived_state();
        }
        if had_draft || value_changed || was_focused {
            self.publish_accessibility_snapshot();
        }
        had_draft || value_changed
    }

    /// Submits the current omnibox draft URL if non-empty, clearing
    /// [`crate::accessibility::UrlBarModel::has_unsaved_draft`] and queuing a
    /// [`BrowserControlCommand::NavigateToUrl`].
    pub fn submit_url_bar(&mut self) -> Option<BrowserControlCommand> {
        let url = self.url_bar.value.trim().to_owned();
        if url.is_empty() {
            return None;
        }
        self.url_bar.has_unsaved_draft = false;
        if self.focus_state.active_target == ChromeFocusTarget::UrlBar {
            self.focus_state.move_to(
                ChromeFocusTarget::WebViewport,
                self.focus_state.focus_visible,
            );
            self.sync_focus_derived_state();
        }
        let cmd = BrowserControlCommand::NavigateToUrl { url };
        self.pending_shell_commands
            .push(ShellActionCommand::BrowserControl(cmd.clone()));
        self.publish_accessibility_snapshot();
        Some(cmd)
    }

    /// Sets the omnibox text to `url`, clears [`crate::accessibility::UrlBarModel::has_unsaved_draft`],
    /// and queues [`BrowserControlCommand::NavigateToUrl`] without prematurely flipping the
    /// committed `url_bar.is_secure` indicator.
    pub fn navigate_to_url(&mut self, url: impl Into<String>) -> BrowserControlCommand {
        let url = url.into();
        self.url_bar.value.clone_from(&url);
        self.url_bar.has_unsaved_draft = false;
        if self.focus_state.active_target == ChromeFocusTarget::UrlBar {
            self.focus_state.move_to(
                ChromeFocusTarget::WebViewport,
                self.focus_state.focus_visible,
            );
            self.sync_focus_derived_state();
        }
        let cmd = BrowserControlCommand::NavigateToUrl { url };
        self.pending_shell_commands
            .push(ShellActionCommand::BrowserControl(cmd.clone()));
        self.publish_accessibility_snapshot();
        cmd
    }

    /// Queues [`BrowserControlCommand::NavigateBack`] when `navigation_state.can_go_back` is `true`,
    /// clearing any unsaved omnibox draft so the navigated history URL can synchronize cleanly.
    pub fn navigate_back(&mut self) -> Option<BrowserControlCommand> {
        if !self.navigation_state.can_go_back {
            return None;
        }
        self.url_bar.has_unsaved_draft = false;
        if self.focus_state.active_target == ChromeFocusTarget::UrlBar {
            self.focus_state.move_to(
                ChromeFocusTarget::WebViewport,
                self.focus_state.focus_visible,
            );
            self.sync_focus_derived_state();
        }
        let cmd = BrowserControlCommand::NavigateBack;
        self.pending_shell_commands
            .push(ShellActionCommand::BrowserControl(cmd.clone()));
        self.publish_accessibility_snapshot();
        Some(cmd)
    }

    /// Queues [`BrowserControlCommand::NavigateForward`] when `navigation_state.can_go_forward` is `true`,
    /// clearing any unsaved omnibox draft so the navigated history URL can synchronize cleanly.
    pub fn navigate_forward(&mut self) -> Option<BrowserControlCommand> {
        if !self.navigation_state.can_go_forward {
            return None;
        }
        self.url_bar.has_unsaved_draft = false;
        if self.focus_state.active_target == ChromeFocusTarget::UrlBar {
            self.focus_state.move_to(
                ChromeFocusTarget::WebViewport,
                self.focus_state.focus_visible,
            );
            self.sync_focus_derived_state();
        }
        let cmd = BrowserControlCommand::NavigateForward;
        self.pending_shell_commands
            .push(ShellActionCommand::BrowserControl(cmd.clone()));
        self.publish_accessibility_snapshot();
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
}
