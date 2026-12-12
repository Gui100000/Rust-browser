//! Responsive, touch-and-desktop-ready UI architecture boundaries for PC, Tablet, and Phone.
//!
//! `browser-ui` is intentionally decoupled from concrete GUI frameworks (`iced`/`egui`) in
//! Phase 1 so layout breakpoints, input abstractions, handoff controls, and settings models
//! remain testable and portable across desktop and mobile targets.

pub mod handoff_ui;
pub mod input;
pub mod layout;
pub mod settings;
pub mod shell;

pub use handoff_ui::HandoffSwitchState;
pub use input::{InputEvent, PointerButton, SwipeDirection};
pub use layout::{ChromePlacement, LayoutMode, ResponsiveLayout, SafeAreaInsets};
pub use settings::{AgentAutonomyLevel, GranularSettingsModel};
pub use shell::{HeadlessUiShell, UiShell};
