//! Responsive, touch-and-desktop-ready UI architecture boundaries for PC, Tablet, and Phone.
//!
//! `browser-ui` is intentionally decoupled from concrete GUI frameworks (`iced`/`egui`) in
//! Phase 1 so layout breakpoints, input abstractions, handoff controls, and settings models
//! remain testable and portable across desktop and mobile targets.

pub mod accessibility;
pub mod handoff_ui;
pub mod input;
pub mod layout;
pub mod safety_prompt;
pub mod settings;
pub mod shell;

pub use accessibility::{
    AccessibleRole, ChromeFocusTarget, FocusState, FocusVisibleMode, LivePoliteness,
    StatusAnnouncement, TabTreeModel, TabTreeNode, UrlBarModel,
};
pub use handoff_ui::HandoffSwitchState;
pub use input::{
    ArrowDirection, InputEvent, InputOutcome, PointerButton, ShortcutAction, ShortcutBinding,
    ShortcutMap, SwipeDirection, UiCommand,
};
pub use layout::{ChromePlacement, LayoutMode, ResponsiveLayout, SafeAreaInsets};
pub use safety_prompt::{
    SafetyPromptAction, SafetyPromptActionKind, SafetyPromptModel, SafetyPromptSource,
};
pub use settings::{AgentAutonomyLevel, GranularSettingsModel};
pub use shell::{HeadlessUiShell, UiShell};
