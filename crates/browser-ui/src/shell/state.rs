use browser_core::authorization::{AuthorizedCookieMetadata, OAuthClientSummary};
use browser_core::{
    BrowserConfig, ExecutionMode, HandoffState, TabSummary, ViewportSize, validate_bcp47_tag,
};

use crate::accessibility::{
    AccessibilityBridge, AccessibilitySnapshot, ChromeFocusTarget, FocusState, FocusVisibleMode,
    NoopAccessibilityBridge, StatusAnnouncement, TabTreeModel, UrlBarModel,
    ViewportAccessibilitySubtree,
};
use crate::action_log_ui::ActionLogViewerModel;
use crate::ai_inspector::AiInspectorModel;
use crate::browsing::{
    BookmarksDrawerModel, DownloadsDrawerModel, HistoryDrawerModel, TabNavigationState,
};
use crate::handoff_ui::{HandoffSwitchState, HandoffWorkspaceSummaryModel};
use crate::layout::{ResponsiveLayout, SafeAreaInsets};
use crate::media_editor_ui::PostCaptureMediaEditorModel;
use crate::metadata_inspector_ui::FileMetadataInspectorModel;
use crate::safety_prompt::SafetyPromptModel;
use crate::settings::GranularSettingsModel;
use crate::tab_context_ui::TabContextPanelModel;
use crate::translation_ui::TranslationOverrideModel;

use super::{CompatibilityNotice, HeadlessUiShell};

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
        let mut tab_context_panel = TabContextPanelModel::default();
        tab_context_panel.lang.clone_from(&lang);
        let mut translation_override = TranslationOverrideModel::default();
        translation_override.lang.clone_from(&lang);
        let mut media_editor = PostCaptureMediaEditorModel::default();
        media_editor.lang.clone_from(&lang);
        let mut metadata_inspector = FileMetadataInspectorModel::default();
        metadata_inspector.lang.clone_from(&lang);
        let mut handoff_workspace = HandoffWorkspaceSummaryModel::default();
        handoff_workspace.lang.clone_from(&lang);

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
            tab_context_panel,
            tab_context_panel_open: false,
            translation_override,
            media_editor,
            metadata_inspector,
            find_in_page: crate::browsing::FindInPageModel {
                lang: lang.clone(),
                ..crate::browsing::FindInPageModel::default()
            },
            migration_feedback: super::MigrationDrawerFeedback::default(),
            pending_shell_commands: Vec::new(),
            handoff_switch,
            handoff_workspace,
            settings,
            adblock_available: false,
            system_prefers_dark: None,
            emergency_stop_triggered: false,
            announcement_sequence: 1,
            latest_announcement,
            tab_tree: TabTreeModel::default().with_lang(lang),
            url_bar,
            focus_state: FocusState::new(initial_focus),
            focus_revision: 0,
            last_synced_app_focus_revision: None,
            active_safety_prompt: None,
            pre_auth_grants: Vec::new(),
            oauth_clients: Vec::new(),
            authorized_cookies: Vec::new(),
            compatibility_notices: Vec::new(),
            viewport_subtree: None,
            viewport_zoom: 1.0,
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

    /// Returns display-safe summaries of registered agent OAuth clients (never contains secrets).
    #[must_use]
    pub fn oauth_clients(&self) -> &[OAuthClientSummary] {
        &self.oauth_clients
    }

    /// Synchronizes display-safe registered OAuth client summaries for read-only display in Settings.
    pub fn sync_oauth_clients(&mut self, clients: Vec<OAuthClientSummary>) {
        self.oauth_clients = clients;
    }

    /// Returns display-safe metadata for stored grant-bound authorized cookies (never contains raw values).
    #[must_use]
    pub fn authorized_cookies(&self) -> &[AuthorizedCookieMetadata] {
        &self.authorized_cookies
    }

    /// Synchronizes display-safe authorized cookie metadata for read-only display in Settings.
    pub fn sync_authorized_cookies(&mut self, cookies: Vec<AuthorizedCookieMetadata>) {
        self.authorized_cookies = cookies;
    }

    /// Returns `true` when the OS accessibility adapter is currently attached.
    #[must_use]
    pub const fn is_accessibility_attached(&self) -> bool {
        self.accessibility_attached
    }

    /// Returns `true` when this binary was compiled with the optional `adblock` content-blocking
    /// engine available.
    #[must_use]
    pub const fn adblock_available(&self) -> bool {
        self.adblock_available
    }

    /// Sets whether the optional `adblock` content-blocking engine is compiled into the active
    /// host binary.
    pub fn set_adblock_available(&mut self, available: bool) {
        self.adblock_available = available;
    }

    /// Returns the most recent host operating system dark-mode hint (`Some(true)` for dark,
    /// `Some(false)` for light, or `None` when unknown/headless).
    #[must_use]
    pub const fn system_prefers_dark(&self) -> Option<bool> {
        self.system_prefers_dark
    }

    /// Records the host operating system dark-mode hint used when
    /// [`browser_core::ThemePreference::System`] is active.
    pub fn set_system_prefers_dark(&mut self, prefers_dark: Option<bool>) {
        self.system_prefers_dark = prefers_dark;
    }

    /// Resolves whether dark mode is currently active given [`GranularSettingsModel::theme_preference`]
    /// and [`Self::system_prefers_dark`].
    #[must_use]
    pub const fn resolved_dark_mode(&self) -> bool {
        self.settings
            .theme_preference
            .resolves_to_dark(self.system_prefers_dark)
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
        self.bump_focus_revision();
        self.sync_focus_derived_state();
        self.publish_accessibility_snapshot();
    }

    /// Mounts or replaces the projected web viewport accessibility subtree under the shell's
    /// viewport landmark, translating viewport-relative bounds into window coordinates using the
    /// active [`ResponsiveLayout`] and [`SafeAreaInsets`].
    pub fn mount_viewport_accessibility(&mut self, mut subtree: ViewportAccessibilitySubtree) {
        let fallback_lang = self.settings.sanitized_ui_language();
        let trimmed_root = subtree.lang.trim();
        let resolved_root_lang = if validate_bcp47_tag(trimmed_root) {
            trimmed_root.to_owned()
        } else {
            fallback_lang
        };
        subtree.lang.clone_from(&resolved_root_lang);
        for node in subtree.nodes.values_mut() {
            let trimmed_node = node.lang.trim();
            if validate_bcp47_tag(trimmed_node) {
                if node.lang != trimmed_node {
                    node.lang = trimmed_node.to_owned();
                }
            } else {
                node.lang.clone_from(&resolved_root_lang);
            }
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
            tab_context: Some(
                self.tab_context_panel
                    .accessibility_summary(self.tab_context_panel_open),
            ),
            translation_override: Some(self.translation_override.accessibility_summary()),
            multi_agent_chat: Some(self.ai_inspector.chat_controls_accessibility_summary()),
            media_editor: Some(self.media_editor.accessibility_summary()),
            metadata_inspector: Some(self.metadata_inspector.accessibility_summary()),
            find_in_page: self.find_in_page.is_open.then(|| self.find_in_page.clone()),
            layout: Some(self.layout),
        }
    }

    pub(super) fn publish_accessibility_snapshot(&mut self) {
        if !self.accessibility_attached {
            return;
        }
        let snapshot = self.accessibility_snapshot();
        self.bridge_publish_count = self.bridge_publish_count.saturating_add(1);
        self.accessibility_bridge.publish(snapshot);
    }

    pub(super) fn sync_focus_derived_state(&mut self) {
        self.url_bar.is_focused = self.focus_state.active_target == ChromeFocusTarget::UrlBar;
        if let Some(subtree) = self.viewport_subtree.as_mut() {
            subtree.focused_node_id = match self.focus_state.active_target {
                ChromeFocusTarget::ViewportNode(node_id) => Some(node_id),
                _ => None,
            };
        }
    }

    pub(super) fn reconcile_viewport_focus(&mut self) -> bool {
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
        if self.focus_state.active_target != before.active_target {
            self.bump_focus_revision();
        }
        self.focus_state != before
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

    /// Returns whether the emergency stop hotkey has been triggered since last reset.
    #[must_use]
    pub const fn emergency_stop_triggered(&self) -> bool {
        self.emergency_stop_triggered
    }

    /// Synchronizes the latched emergency stop indicator to `triggered`.
    pub fn set_emergency_stop_triggered(&mut self, triggered: bool) {
        self.emergency_stop_triggered = triggered;
    }

    /// Resets the latched emergency stop indicator after human acknowledgement.
    pub fn reset_emergency_stop(&mut self) {
        self.emergency_stop_triggered = false;
    }

    /// Synchronizes the accessible [`TabTreeModel`] and [`UrlBarModel`] from core [`TabSummary`] records.
    ///
    /// Guarantees that if the currently focused tab is hidden by a collapsed ancestor or closed,
    /// keyboard focus falls back to the nearest visible ancestor or active tab. During same-tab
    /// background syncs, preserves any unsaved URL bar draft (`has_unsaved_draft`); when there is
    /// no unsaved draft, committed same-tab navigations update `url_bar.value`; switching tabs
    /// clears `has_unsaved_draft` and syncs the newly active tab's URL.
    pub fn sync_tabs(&mut self, tabs: &[TabSummary]) {
        let lang = self.settings.sanitized_ui_language();
        self.tab_tree = TabTreeModel::from_tabs_with_lang(tabs, lang.clone());
        let active_tab = tabs.iter().find(|tab| tab.active);
        self.url_bar.lang = lang;
        self.url_bar.sync_from_active_tab(active_tab);
        self.navigation_state.is_loading = self.url_bar.is_loading;
        self.tab_context_panel
            .set_active_tab(active_tab.map(|tab| tab.id));

        if let ChromeFocusTarget::TabItem(focused_id) = self.focus_state.active_target {
            let previous_target = self.focus_state.active_target;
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
            if self.focus_state.active_target != previous_target {
                self.bump_focus_revision();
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

    /// Returns the monotonic revision counter incremented whenever [`Self::set_focus`],
    /// overlay entry, overlay dismissal, or focus reconciliation updates focus.
    #[must_use]
    pub const fn focus_revision(&self) -> u64 {
        self.focus_revision
    }

    /// Returns the last authoritative application [`Self::focus_revision`] applied to this
    /// live shell during desktop synchronization, if any.
    #[must_use]
    pub const fn last_synced_app_focus_revision(&self) -> Option<u64> {
        self.last_synced_app_focus_revision
    }

    /// Records the authoritative application [`Self::focus_revision`] that has been applied
    /// to this live shell.
    pub fn set_last_synced_app_focus_revision(&mut self, revision: u64) {
        self.last_synced_app_focus_revision = Some(revision);
    }

    pub(super) fn bump_focus_revision(&mut self) {
        self.focus_revision = self.focus_revision.saturating_add(1);
    }

    /// Updates the BCP 47 `lang` tag on the active [`SafetyPromptModel`] in place without
    /// resetting `human_message_draft`, `focused_action_index`, or `announcement_sequence`.
    pub fn sync_active_safety_prompt_lang(&mut self, lang: &str) {
        let Some(prompt) = self.active_safety_prompt.as_mut() else {
            return;
        };
        if prompt.lang == lang && prompt.announcement.lang == lang {
            return;
        }
        prompt.set_lang(lang);
        self.latest_announcement.lang = lang.to_owned();
        self.publish_accessibility_snapshot();
    }

    /// Returns the active blocking [`SafetyPromptModel`], if one is open.
    #[must_use]
    pub const fn active_safety_prompt(&self) -> Option<&SafetyPromptModel> {
        self.active_safety_prompt.as_ref()
    }

    /// Returns mutable access to the active blocking [`SafetyPromptModel`], if one is open.
    pub fn active_safety_prompt_mut(&mut self) -> Option<&mut SafetyPromptModel> {
        self.active_safety_prompt.as_mut()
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

    /// Returns the most recent live-region [`StatusAnnouncement`] emitted by the shell.
    #[must_use]
    pub const fn latest_announcement(&self) -> &StatusAnnouncement {
        &self.latest_announcement
    }

    /// Publishes a polite live-region status announcement on the shell without
    /// stealing keyboard focus or detaching the active [`AccessibilityBridge`].
    pub fn announce_polite_status(&mut self, message: impl Into<String>) {
        self.announcement_sequence = self.announcement_sequence.saturating_add(1);
        let lang = self.settings.sanitized_ui_language();
        self.latest_announcement =
            StatusAnnouncement::polite(message, self.announcement_sequence).with_lang(lang);
        self.publish_accessibility_snapshot();
    }

    /// Publishes an assertive live-region error alert ([`crate::accessibility::AccessibleRole::Alert`],
    /// [`crate::accessibility::LivePoliteness::Assertive`],
    /// [`crate::accessibility::AnnouncementSeverity::Error`]) without stealing keyboard
    /// focus or detaching the active [`AccessibilityBridge`].
    pub fn announce_error_status(&mut self, message: impl Into<String>) {
        self.announcement_sequence = self.announcement_sequence.saturating_add(1);
        let lang = self.settings.sanitized_ui_language();
        self.latest_announcement =
            StatusAnnouncement::error(message, self.announcement_sequence).with_lang(lang);
        self.publish_accessibility_snapshot();
    }

    /// Clears the current status announcement and restores a neutral polite state without
    /// stealing keyboard focus or detaching the active [`AccessibilityBridge`].
    pub fn dismiss_status_announcement(&mut self) {
        self.announcement_sequence = self.announcement_sequence.saturating_add(1);
        let lang = self.settings.sanitized_ui_language();
        self.latest_announcement =
            StatusAnnouncement::polite("", self.announcement_sequence).with_lang(lang);
        self.publish_accessibility_snapshot();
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
        self.bump_focus_revision();
        self.publish_accessibility_snapshot();
    }

    /// Dismisses the active [`SafetyPromptModel`] and restores focus to the prior landmark.
    pub fn dismiss_safety_prompt(&mut self) {
        self.dismiss_safety_prompt_with_focus_visible(FocusVisibleMode::Keyboard);
    }

    pub(super) fn dismiss_safety_prompt_with_focus_visible(&mut self, visible: FocusVisibleMode) {
        self.active_safety_prompt = None;
        self.focus_state.dismiss_overlay();
        self.focus_state.focus_visible = visible;
        self.bump_focus_revision();
        self.url_bar.is_focused = self.focus_state.active_target == ChromeFocusTarget::UrlBar;
        self.publish_accessibility_snapshot();
    }

    /// Mutable access to [`GranularSettingsModel`] for remapping or disabling shortcuts.
    pub fn settings_mut(&mut self) -> &mut GranularSettingsModel {
        &mut self.settings
    }
}
