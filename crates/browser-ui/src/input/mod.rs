//! Unified pointer, touch, keyboard, and remappable shortcut abstractions for `browser-ui`.

mod commands;
mod events;
mod shortcuts;
#[cfg(test)]
mod tests;

pub use self::commands::{InputOutcome, ShellActionCommand, UiCommand};
pub use self::events::{
    AccessibilityActionKind, ArrowDirection, FocusExitDirection, InputEvent, PointerButton,
    SwipeDirection,
};
pub use self::shortcuts::{
    ShortcutAction, ShortcutBinding, ShortcutMap, VIEWPORT_ZOOM_STEP_FACTOR,
};
