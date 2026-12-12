use browser_core::{HandoffState, ViewportSize};

use crate::handoff_ui::HandoffSwitchState;
use crate::input::InputEvent;
use crate::layout::{ResponsiveLayout, SafeAreaInsets};
use crate::settings::GranularSettingsModel;

/// Toolkit-agnostic UI shell boundary (`iced`/`egui` wired in Phase 2+).
pub trait UiShell: Send + Sync {
    fn update_viewport(&mut self, viewport: ViewportSize, safe_area: SafeAreaInsets);
    fn layout(&self) -> ResponsiveLayout;
    fn sync_handoff(&mut self, state: HandoffState);
    fn handoff_switch(&self) -> &HandoffSwitchState;
    fn handle_input(&mut self, event: InputEvent) -> bool;
    fn settings(&self) -> &GranularSettingsModel;
}

/// Pure-Rust state-only UI shell suitable for Headless mode and Phase 1 testing.
#[derive(Debug, Clone)]
pub struct HeadlessUiShell {
    layout: ResponsiveLayout,
    handoff_switch: HandoffSwitchState,
    settings: GranularSettingsModel,
    emergency_stop_triggered: bool,
}

impl HeadlessUiShell {
    /// Creates a new [`HeadlessUiShell`] for the given viewport and initial handoff state.
    #[must_use]
    pub fn new(viewport: ViewportSize, initial_handoff: HandoffState) -> Self {
        Self {
            layout: ResponsiveLayout::from_viewport(viewport, SafeAreaInsets::default()),
            handoff_switch: HandoffSwitchState::from_handoff_state(initial_handoff),
            settings: GranularSettingsModel::default(),
            emergency_stop_triggered: false,
        }
    }

    /// Returns whether the emergency stop hotkey has been triggered since last reset.
    #[must_use]
    pub const fn emergency_stop_triggered(&self) -> bool {
        self.emergency_stop_triggered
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
        self.handoff_switch = HandoffSwitchState::from_handoff_state(state);
    }

    fn handoff_switch(&self) -> &HandoffSwitchState {
        &self.handoff_switch
    }

    fn handle_input(&mut self, event: InputEvent) -> bool {
        if matches!(event, InputEvent::EmergencyStopHotkey) {
            self.emergency_stop_triggered = true;
            return true;
        }
        true
    }

    fn settings(&self) -> &GranularSettingsModel {
        &self.settings
    }
}
