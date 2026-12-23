//! Browser control and shell command dispatch for [`BrowserApp`].

use browser_core::{CoreError, TabId};
use browser_ui::browsing::{BrowserControlCommand, BrowserDrawerKind};
use browser_ui::{ChromeFocusTarget, ShellActionCommand};

use crate::BrowserApp;

impl BrowserApp {
    /// Resolves a policy-validated default URL for opening a new tab (`default_homepage`,
    /// falling back to `"about:blank"` when allowed by policy).
    fn resolve_new_tab_url(&self) -> Result<String, CoreError> {
        if let Ok(validated) = self
            .config
            .navigation
            .validate_url(&self.config.default_homepage)
        {
            return Ok(validated.into_inner());
        }
        self.config
            .navigation
            .validate_url("about:blank")
            .map(browser_core::ValidatedUrl::into_inner)
    }

    /// Executes a typed [`BrowserControlCommand`] emitted by [`browser_ui::HeadlessUiShell`].
    ///
    /// # Errors
    /// Returns [`CoreError`] if URL validation, tab management, or navigation fails.
    pub fn handle_browser_control_command(
        &mut self,
        command: BrowserControlCommand,
    ) -> Result<(), CoreError> {
        match command {
            BrowserControlCommand::NavigateToUrl { url } => {
                let _ = self.submit_omnibox_url(url)?;
                Ok(())
            }
            BrowserControlCommand::FocusUrlBar => {
                self.ui.set_focus(ChromeFocusTarget::UrlBar);
                Ok(())
            }
            BrowserControlCommand::NavigateBack => {
                let _ = self.go_back()?;
                Ok(())
            }
            BrowserControlCommand::NavigateForward => {
                let _ = self.go_forward()?;
                Ok(())
            }
            BrowserControlCommand::ReloadPage => {
                let _ = self.reload_active_tab()?;
                Ok(())
            }
            BrowserControlCommand::StopLoading => {
                let _ = self.stop_loading_active_tab()?;
                Ok(())
            }
            BrowserControlCommand::NewTab => {
                let url = self.resolve_new_tab_url()?;
                let _ = self.open_tab(url)?;
                Ok(())
            }
            BrowserControlCommand::CloseTab(raw_id) => self.close_tab(TabId(raw_id)),
            BrowserControlCommand::ToggleDrawer { drawer, open } => {
                if open {
                    if self.ui.active_drawer() != Some(drawer) {
                        self.ui.open_drawer(drawer);
                        self.drop_self_queued_browser_control(|cmd| {
                            matches!(
                                cmd,
                                BrowserControlCommand::ToggleDrawer {
                                    drawer: d,
                                    open: true
                                } if *d == drawer
                            )
                        });
                    }
                    match drawer {
                        BrowserDrawerKind::Bookmarks => self.sync_bookmarks_drawer(),
                        BrowserDrawerKind::History => self.sync_history_drawer(),
                        BrowserDrawerKind::Downloads => self.sync_downloads_drawer(),
                        BrowserDrawerKind::ActionLog => self.sync_action_log_viewer(),
                        BrowserDrawerKind::AiInspector => {}
                    }
                } else if self.ui.active_drawer() == Some(drawer) {
                    self.ui.close_drawer();
                    self.drop_self_queued_browser_control(|cmd| {
                        matches!(
                            cmd,
                            BrowserControlCommand::ToggleDrawer {
                                drawer: d,
                                open: false
                            } if *d == drawer
                        )
                    });
                }
                Ok(())
            }
            BrowserControlCommand::ToggleTabSidebar { visible } => {
                if self.ui.is_tab_sidebar_collapsed() == visible {
                    self.ui.set_tab_sidebar_collapsed(!visible);
                    self.drop_self_queued_browser_control(|cmd| {
                        matches!(
                            cmd,
                            BrowserControlCommand::ToggleTabSidebar { visible: v } if *v == visible
                        )
                    });
                }
                Ok(())
            }
            BrowserControlCommand::OpenFindInPage => {
                let _ = self.open_find_in_page();
                Ok(())
            }
            BrowserControlCommand::UpdateFindQuery {
                query,
                case_sensitive,
            } => {
                let _ = self.find_in_page(&query, case_sensitive);
                Ok(())
            }
            BrowserControlCommand::FindNextMatch => {
                let _ = self.step_find_in_page(true);
                Ok(())
            }
            BrowserControlCommand::FindPreviousMatch => {
                let _ = self.step_find_in_page(false);
                Ok(())
            }
            BrowserControlCommand::CloseFindInPage => {
                let _ = self.close_find_in_page();
                Ok(())
            }
        }
    }

    /// Drains any [`ShellActionCommand::BrowserControl`] commands queued by
    /// [`browser_ui::HeadlessUiShell`] and executes them on [`BrowserApp`], preserving all
    /// non-browsing commands (`PreAuthDecision`, `AiInspector`, `ActionLog`) in FIFO order.
    pub(crate) fn drain_and_apply_browser_control_commands(&mut self) {
        let queued = self.ui.drain_shell_commands();
        for cmd in queued {
            match cmd {
                ShellActionCommand::BrowserControl(control) => {
                    let _ = self.handle_browser_control_command(control);
                }
                other => {
                    self.ui.push_shell_command(other);
                }
            }
        }
    }

    fn drop_self_queued_browser_control(
        &mut self,
        predicate: impl Fn(&BrowserControlCommand) -> bool,
    ) {
        let queued = self.ui.drain_shell_commands();
        let mut dropped = false;
        for cmd in queued {
            if !dropped
                && let ShellActionCommand::BrowserControl(ref control) = cmd
                && predicate(control)
            {
                dropped = true;
                continue;
            }
            self.ui.push_shell_command(cmd);
        }
    }
}
