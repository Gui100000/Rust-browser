//! [`UiShell`] trait implementation for [`HeadlessUiShell`].

use browser_core::{HandoffState, TabSummary, ViewportSize};

use super::notices::CompatibilityNotice;
use super::state::{HeadlessUiShell, UiShell};
use crate::accessibility::ViewportAccessibilitySubtree;
use crate::handoff_ui::HandoffSwitchState;
use crate::input::{InputEvent, InputOutcome};
use crate::layout::{ResponsiveLayout, SafeAreaInsets};
use crate::settings::GranularSettingsModel;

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
