use serde::{Deserialize, Serialize};

/// Mouse or stylus button identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PointerButton {
    Primary,
    Secondary,
    Middle,
}

/// Touch swipe gesture direction for mobile/tablet navigation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SwipeDirection {
    Left,
    Right,
    Up,
    Down,
}

/// Unified touch, pointer, and keyboard input abstraction.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum InputEvent {
    PointerClick {
        x: f32,
        y: f32,
        button: PointerButton,
    },
    TouchTap {
        x: f32,
        y: f32,
        finger_id: u32,
    },
    TouchSwipe {
        direction: SwipeDirection,
        distance_px: f32,
    },
    KeyboardShortcut {
        combo: String,
    },
    EmergencyStopHotkey,
}
