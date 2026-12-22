//! Toolkit-agnostic [`UiShell`] trait and state-only [`HeadlessUiShell`] implementation.

mod accessibility_actions;
mod drawers;
mod input_routing;
mod state;
#[cfg(test)]
mod tests;

use std::fmt;

use browser_core::authorization::{AuthorizedCookieMetadata, OAuthClientSummary};
use browser_core::{DeviceFormFactor, HandoffState, TabSummary, ViewportSize};
use serde::{Deserialize, Serialize};

use crate::accessibility::{
    AccessibilityBridge, ChromeFocusTarget, FocusState, FocusVisibleMode, NoopAccessibilityBridge,
    StatusAnnouncement, TabTreeModel, UrlBarModel, ViewportAccessibilitySubtree,
};
use crate::action_log_ui::ActionLogViewerModel;
use crate::ai_inspector::AiInspectorModel;
use crate::browsing::{
    BookmarksDrawerModel, BrowserControlCommand, BrowserDrawerKind, DownloadsDrawerModel,
    HistoryDrawerModel, PreAuthGrantSummary, TabNavigationState,
};
use crate::handoff_ui::{HandoffSwitchState, HandoffWorkspaceSummaryModel};
use crate::input::{InputEvent, InputOutcome, ShellActionCommand};
use crate::layout::{ResponsiveLayout, SafeAreaInsets};
use crate::media_editor_ui::PostCaptureMediaEditorModel;
use crate::metadata_inspector_ui::FileMetadataInspectorModel;
use crate::safety_prompt::SafetyPromptModel;
use crate::settings::GranularSettingsModel;
use crate::tab_context_ui::TabContextPanelModel;
use crate::translation_ui::TranslationOverrideModel;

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

/// Bounded migration export previews and plain-language status feedback for desktop drawers.
///
/// Implements a redacted [`fmt::Debug`] representation so exported bookmarks, history, or
/// encrypted bundle payloads are never leaked into debug logs.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct MigrationDrawerFeedback {
    /// Most recent exported bookmarks payload (Netscape HTML or RFC 4180 CSV).
    pub bookmarks_export: Option<String>,
    /// Plain-language status or error message for bookmark migration actions.
    pub bookmarks_status: Option<String>,
    /// Most recent exported browsing history CSV payload.
    pub history_export: Option<String>,
    /// Plain-language status or error message for history migration actions.
    pub history_status: Option<String>,
    /// Most recent exported encrypted profile bundle JSON envelope.
    pub bundle_export: Option<String>,
    /// Plain-language status or error message for encrypted bundle export/import actions.
    pub bundle_status: Option<String>,
}

impl fmt::Debug for MigrationDrawerFeedback {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MigrationDrawerFeedback")
            .field(
                "bookmarks_export_bytes",
                &self.bookmarks_export.as_ref().map(String::len),
            )
            .field("bookmarks_status", &self.bookmarks_status)
            .field(
                "history_export_bytes",
                &self.history_export.as_ref().map(String::len),
            )
            .field("history_status", &self.history_status)
            .field(
                "bundle_export_bytes",
                &self.bundle_export.as_ref().map(String::len),
            )
            .field("bundle_status", &self.bundle_status)
            .finish()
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
    tab_context_panel: TabContextPanelModel,
    tab_context_panel_open: bool,
    translation_override: TranslationOverrideModel,
    media_editor: PostCaptureMediaEditorModel,
    metadata_inspector: FileMetadataInspectorModel,
    find_in_page: crate::browsing::FindInPageModel,
    migration_feedback: MigrationDrawerFeedback,
    pending_shell_commands: Vec<ShellActionCommand>,
    handoff_switch: HandoffSwitchState,
    handoff_workspace: HandoffWorkspaceSummaryModel,
    settings: GranularSettingsModel,
    adblock_available: bool,
    system_prefers_dark: Option<bool>,
    emergency_stop_triggered: bool,
    announcement_sequence: u64,
    latest_announcement: StatusAnnouncement,
    tab_tree: TabTreeModel,
    url_bar: UrlBarModel,
    focus_state: FocusState,
    focus_revision: u64,
    last_synced_app_focus_revision: Option<u64>,
    active_safety_prompt: Option<SafetyPromptModel>,
    pre_auth_grants: Vec<PreAuthGrantSummary>,
    oauth_clients: Vec<OAuthClientSummary>,
    authorized_cookies: Vec<AuthorizedCookieMetadata>,
    compatibility_notices: Vec<CompatibilityNotice>,
    viewport_subtree: Option<ViewportAccessibilitySubtree>,
    viewport_zoom: f32,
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
            .field("tab_context_panel", &self.tab_context_panel)
            .field("tab_context_panel_open", &self.tab_context_panel_open)
            .field("translation_override", &self.translation_override)
            .field("media_editor", &self.media_editor)
            .field("metadata_inspector", &self.metadata_inspector)
            .field("find_in_page", &self.find_in_page)
            .field("migration_feedback", &self.migration_feedback)
            .field("pending_shell_commands", &self.pending_shell_commands)
            .field("handoff_switch", &self.handoff_switch)
            .field("handoff_workspace", &self.handoff_workspace)
            .field("settings", &self.settings)
            .field("adblock_available", &self.adblock_available)
            .field("system_prefers_dark", &self.system_prefers_dark)
            .field("emergency_stop_triggered", &self.emergency_stop_triggered)
            .field("announcement_sequence", &self.announcement_sequence)
            .field("latest_announcement", &self.latest_announcement)
            .field("tab_tree", &self.tab_tree)
            .field("url_bar", &self.url_bar)
            .field("focus_state", &self.focus_state)
            .field("focus_revision", &self.focus_revision)
            .field(
                "last_synced_app_focus_revision",
                &self.last_synced_app_focus_revision,
            )
            .field("active_safety_prompt", &self.active_safety_prompt)
            .field("pre_auth_grants", &self.pre_auth_grants)
            .field("oauth_clients", &self.oauth_clients)
            .field("authorized_cookies", &self.authorized_cookies)
            .field("compatibility_notices", &self.compatibility_notices)
            .field("viewport_subtree", &self.viewport_subtree)
            .field("viewport_zoom", &self.viewport_zoom)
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
            tab_context_panel: self.tab_context_panel.clone(),
            tab_context_panel_open: self.tab_context_panel_open,
            translation_override: self.translation_override.clone(),
            media_editor: self.media_editor.clone(),
            metadata_inspector: self.metadata_inspector.clone(),
            find_in_page: self.find_in_page.clone(),
            migration_feedback: self.migration_feedback.clone(),
            pending_shell_commands: self.pending_shell_commands.clone(),
            handoff_switch: self.handoff_switch.clone(),
            handoff_workspace: self.handoff_workspace.clone(),
            settings: self.settings.clone(),
            adblock_available: self.adblock_available,
            system_prefers_dark: self.system_prefers_dark,
            emergency_stop_triggered: self.emergency_stop_triggered,
            announcement_sequence: self.announcement_sequence,
            latest_announcement: self.latest_announcement.clone(),
            tab_tree: self.tab_tree.clone(),
            url_bar: self.url_bar.clone(),
            focus_state: self.focus_state.clone(),
            focus_revision: self.focus_revision,
            last_synced_app_focus_revision: self
                .last_synced_app_focus_revision
                .or(Some(self.focus_revision)),
            active_safety_prompt: self.active_safety_prompt.clone(),
            pre_auth_grants: self.pre_auth_grants.clone(),
            oauth_clients: self.oauth_clients.clone(),
            authorized_cookies: self.authorized_cookies.clone(),
            compatibility_notices: self.compatibility_notices.clone(),
            viewport_subtree: self.viewport_subtree.clone(),
            viewport_zoom: self.viewport_zoom,
            accessibility_attached: self.accessibility_attached,
            accessibility_bridge: Box::new(NoopAccessibilityBridge),
            bridge_publish_count: 0,
        }
    }
}

impl HeadlessUiShell {
    /// Returns the bounded migration export previews and status feedback for desktop drawers.
    #[must_use]
    pub const fn migration_feedback(&self) -> &MigrationDrawerFeedback {
        &self.migration_feedback
    }

    /// Returns the active web viewport zoom factor (clamped to `[0.5, 4.0]`, default `1.0`).
    #[must_use]
    pub const fn viewport_zoom(&self) -> f32 {
        self.viewport_zoom
    }

    /// Updates the mirrored web viewport zoom factor clamped to `[0.5, 4.0]`.
    /// Non-finite or non-positive values are ignored.
    pub fn set_viewport_zoom(&mut self, zoom: f32) {
        if zoom.is_finite() && zoom > 0.0 {
            self.viewport_zoom = zoom.clamp(0.5, 4.0);
        }
    }

    /// Returns a mutable reference to the migration export previews and status feedback.
    pub fn migration_feedback_mut(&mut self) -> &mut MigrationDrawerFeedback {
        &mut self.migration_feedback
    }

    /// Returns the current Find-in-Page search bar view model.
    #[must_use]
    pub const fn find_in_page(&self) -> &crate::browsing::FindInPageModel {
        &self.find_in_page
    }

    /// Replaces the Find-in-Page view model (used by `BrowserApp` after executing engine queries)
    /// and publishes an updated accessibility snapshot when attached.
    pub fn set_find_in_page(&mut self, mut model: crate::browsing::FindInPageModel) {
        model.query = crate::browsing::FindInPageModel::sanitize_query(&model.query);
        model.lang = self.settings.sanitized_ui_language();
        let changed = self.find_in_page != model;
        self.find_in_page = model;
        if changed {
            self.publish_accessibility_snapshot();
        }
    }

    /// Opens the Find-in-Page bar, moves keyboard focus to [`ChromeFocusTarget::FindInPageInput`],
    /// and queues [`BrowserControlCommand::OpenFindInPage`] (no-op if a blocking safety prompt is open).
    pub fn open_find_in_page(&mut self) {
        if self.active_safety_prompt.is_some() {
            return;
        }
        self.find_in_page.is_open = true;
        self.find_in_page.lang = self.settings.sanitized_ui_language();
        self.focus_state.move_to(
            ChromeFocusTarget::FindInPageInput,
            FocusVisibleMode::Keyboard,
        );
        self.focus_revision = self.focus_revision.saturating_add(1);
        self.sync_focus_derived_state();
        self.pending_shell_commands
            .push(ShellActionCommand::BrowserControl(
                BrowserControlCommand::OpenFindInPage,
            ));
        self.publish_accessibility_snapshot();
    }

    /// Updates the Find-in-Page query and case-sensitivity flag on the shell model and queues
    /// [`BrowserControlCommand::UpdateFindQuery`] for engine execution.
    pub fn update_find_query(&mut self, query: impl Into<String>, case_sensitive: bool) {
        let sanitized = crate::browsing::FindInPageModel::sanitize_query(&query.into());
        self.find_in_page.is_open = true;
        self.find_in_page.query.clone_from(&sanitized);
        self.find_in_page.case_sensitive = case_sensitive;
        self.find_in_page.lang = self.settings.sanitized_ui_language();
        self.pending_shell_commands
            .push(ShellActionCommand::BrowserControl(
                BrowserControlCommand::UpdateFindQuery {
                    query: sanitized,
                    case_sensitive,
                },
            ));
        self.publish_accessibility_snapshot();
    }

    /// Requests stepping forward to the next Find-in-Page match with wrap-around.
    pub fn find_next_match(&mut self) {
        if !self.find_in_page.is_open || self.active_safety_prompt.is_some() {
            return;
        }
        self.pending_shell_commands
            .push(ShellActionCommand::BrowserControl(
                BrowserControlCommand::FindNextMatch,
            ));
    }

    /// Requests stepping backward to the previous Find-in-Page match with wrap-around.
    pub fn find_previous_match(&mut self) {
        if !self.find_in_page.is_open || self.active_safety_prompt.is_some() {
            return;
        }
        self.pending_shell_commands
            .push(ShellActionCommand::BrowserControl(
                BrowserControlCommand::FindPreviousMatch,
            ));
    }

    /// Closes the Find-in-Page bar, restores focus to [`ChromeFocusTarget::WebViewport`] if the
    /// find input was focused, and queues [`BrowserControlCommand::CloseFindInPage`].
    pub fn close_find_in_page(&mut self) {
        let was_open = self.find_in_page.is_open;
        self.find_in_page.is_open = false;
        self.find_in_page.total_matches = 0;
        self.find_in_page.active_match_index = None;
        self.find_in_page.active_match_node_id = None;
        self.find_in_page.active_match_bounds = None;
        self.find_in_page.truncated = false;
        if self.focus_state.active_target == ChromeFocusTarget::FindInPageInput {
            self.focus_state
                .move_to(ChromeFocusTarget::WebViewport, FocusVisibleMode::Keyboard);
            self.focus_revision = self.focus_revision.saturating_add(1);
            self.sync_focus_derived_state();
        }
        if was_open {
            self.pending_shell_commands
                .push(ShellActionCommand::BrowserControl(
                    BrowserControlCommand::CloseFindInPage,
                ));
            self.publish_accessibility_snapshot();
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
        self.tab_context_panel.lang.clone_from(&lang);
        self.translation_override.lang.clone_from(&lang);
        self.media_editor.lang.clone_from(&lang);
        self.metadata_inspector.lang.clone_from(&lang);
        self.handoff_workspace.lang.clone_from(&lang);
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
