use browser_core::{DeviceFormFactor, SecondaryTabContext};

use crate::accessibility::{ChromeFocusTarget, FocusVisibleMode, StatusAnnouncement};
use crate::handoff_ui::HandoffWorkspaceSummaryModel;
use crate::input::ShellActionCommand;
use crate::layout::Rect;
use crate::tab_context_ui::{TabContextCommand, TabContextPanelModel};

use super::super::HeadlessUiShell;

impl HeadlessUiShell {
    /// Returns the per-tab Dual/Secondary Context control panel model.
    #[must_use]
    pub const fn tab_context_panel(&self) -> &TabContextPanelModel {
        &self.tab_context_panel
    }

    /// Returns mutable access to the per-tab Dual/Secondary Context control panel model.
    pub fn tab_context_panel_mut(&mut self) -> &mut TabContextPanelModel {
        &mut self.tab_context_panel
    }

    /// Synchronizes a [`SecondaryTabContext`] snapshot into [`Self::tab_context_panel`] and
    /// publishes an updated accessibility snapshot.
    pub fn sync_tab_context(&mut self, context: SecondaryTabContext) {
        self.tab_context_panel.sync_context(context);
        self.publish_accessibility_snapshot();
    }

    /// Queues a [`TabContextCommand`] onto the additive shell command queue.
    pub fn push_tab_context_command(&mut self, command: TabContextCommand) {
        self.pending_shell_commands
            .push(ShellActionCommand::TabContext(command));
        self.publish_accessibility_snapshot();
    }

    /// Returns whether the Dual/Secondary Tab Context control panel is currently open.
    #[must_use]
    pub const fn is_tab_context_panel_open(&self) -> bool {
        self.tab_context_panel_open
    }

    /// Opens the Dual/Secondary Tab Context control panel, closing any conflicting utility drawer,
    /// moving focus to [`ChromeFocusTarget::TabContextPanel`], and announcing the active isolation
    /// mode and un-bypassable terminal sandbox invariant.
    pub fn open_tab_context_panel(&mut self) {
        if self.active_drawer.is_some() {
            self.active_drawer = None;
        }
        if !self.layout.show_tab_sidebar {
            self.tab_drawer_open = false;
        }
        self.tab_context_panel_open = true;
        self.focus_state
            .enter_overlay(ChromeFocusTarget::TabContextPanel);
        self.bump_focus_revision();
        self.url_bar.is_focused = false;
        self.announcement_sequence = self.announcement_sequence.saturating_add(1);
        let lang = self.settings.sanitized_ui_language();
        self.latest_announcement = StatusAnnouncement::polite(
            format!(
                "Opened Dual Tab Context Controls: {} | {}",
                self.tab_context_panel.active_mode_badge(),
                self.tab_context_panel.sandbox_invariant_badge()
            ),
            self.announcement_sequence,
        )
        .with_lang(lang);
        self.publish_accessibility_snapshot();
    }

    /// Closes the Dual/Secondary Tab Context control panel and restores keyboard focus.
    pub fn close_tab_context_panel(&mut self) {
        if !self.tab_context_panel_open {
            return;
        }
        self.tab_context_panel_open = false;
        if self.focus_state.overlay_active && self.active_safety_prompt.is_none() {
            self.focus_state.dismiss_overlay();
            self.bump_focus_revision();
        } else if self.focus_state.active_target == ChromeFocusTarget::TabContextPanel {
            self.focus_state
                .move_to(self.layout.focus_landmarks()[0], FocusVisibleMode::Keyboard);
            self.bump_focus_revision();
        }
        self.url_bar.is_focused = self.focus_state.active_target == ChromeFocusTarget::UrlBar;
        self.announcement_sequence = self.announcement_sequence.saturating_add(1);
        let lang = self.settings.sanitized_ui_language();
        self.latest_announcement = StatusAnnouncement::polite(
            "Closed Dual Tab Context Controls",
            self.announcement_sequence,
        )
        .with_lang(lang);
        self.publish_accessibility_snapshot();
    }

    /// Toggles the Dual/Secondary Tab Context control panel open or closed.
    pub fn toggle_tab_context_panel(&mut self) {
        if self.tab_context_panel_open {
            self.close_tab_context_panel();
        } else {
            self.open_tab_context_panel();
        }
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
    /// inside [`crate::layout::ResponsiveLayout::tab_sidebar_rect`].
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

    /// Returns a shared reference to the projected [`HandoffWorkspaceSummaryModel`].
    #[must_use]
    pub const fn handoff_workspace(&self) -> &HandoffWorkspaceSummaryModel {
        &self.handoff_workspace
    }

    /// Returns a mutable reference to the projected [`HandoffWorkspaceSummaryModel`].
    pub fn handoff_workspace_mut(&mut self) -> &mut HandoffWorkspaceSummaryModel {
        &mut self.handoff_workspace
    }

    pub(in crate::shell) fn reconcile_hidden_tab_focus(&mut self) -> bool {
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
}
