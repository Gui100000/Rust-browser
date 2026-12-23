use serde::{Deserialize, Serialize};

/// Mouse or stylus button identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PointerButton {
    /// Primary (typically left) pointer button.
    Primary,
    /// Secondary (typically right/context-menu) pointer button.
    Secondary,
    /// Middle (scroll-wheel) pointer button.
    Middle,
}

/// Touch swipe gesture direction for mobile/tablet navigation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SwipeDirection {
    /// Horizontal swipe toward the left edge.
    Left,
    /// Horizontal swipe toward the right edge.
    Right,
    /// Vertical swipe toward the top edge.
    Up,
    /// Vertical swipe toward the bottom edge.
    Down,
}

/// Keyboard arrow direction for tree-tab and dialog navigation (WCAG 2.2 SC 2.1.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ArrowDirection {
    /// Up arrow key.
    Up,
    /// Down arrow key.
    Down,
    /// Left arrow key.
    Left,
    /// Right arrow key.
    Right,
}

/// Direction when exiting a focus boundary (such as leaving the embedded web viewport back to
/// browser chrome) per WCAG 2.2 SC 2.1.2 (No Keyboard Trap) and SC 2.4.3 (Focus Order).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FocusExitDirection {
    /// Exits forward past the end of the viewport into the next chrome landmark (`Tab`).
    Forward,
    /// Exits backward before the start of the viewport into the previous chrome landmark (`Shift+Tab`).
    Backward,
}

/// Toolkit-agnostic assistive-technology action dispatched through [`InputEvent::AccessibilityAction`].
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum AccessibilityActionKind {
    /// Moves logical keyboard focus to the target node.
    Focus,
    /// Activates / clicks the target interactive node.
    Click,
    /// Scrolls the target node into the visible viewport.
    ScrollIntoView,
    /// Replaces the text value of an editable control.
    SetValue {
        /// New text value to apply to the control.
        value: String,
    },
}

/// Unified touch, pointer, and keyboard input abstraction.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum InputEvent {
    /// Mouse or stylus click at viewport coordinates.
    PointerClick {
        /// Horizontal coordinate in logical pixels.
        x: f32,
        /// Vertical coordinate in logical pixels.
        y: f32,
        /// Pointer button that was clicked.
        button: PointerButton,
    },
    /// Touch tap gesture at viewport coordinates.
    TouchTap {
        /// Horizontal coordinate in logical pixels.
        x: f32,
        /// Vertical coordinate in logical pixels.
        y: f32,
        /// Platform touch-point identifier for multi-touch tracking.
        finger_id: u32,
    },
    /// Directional touch swipe gesture.
    TouchSwipe {
        /// Primary direction of the swipe gesture.
        direction: SwipeDirection,
        /// Total swipe travel distance in logical pixels.
        distance_px: f32,
    },
    /// Serialized keyboard shortcut combination (e.g., `"Ctrl+L"`, `"Cmd+L"`).
    KeyboardShortcut {
        /// Human-readable modifier and key combination string.
        combo: String,
    },
    /// Dedicated emergency-stop hotkey that immediately halts autonomous execution.
    EmergencyStopHotkey,
    /// Advances sequential keyboard focus to the next landmark or dialog control (`Tab`).
    FocusNext,
    /// Moves sequential keyboard focus to the previous landmark or dialog control (`Shift+Tab`).
    FocusPrevious,
    /// Explicitly exits the embedded viewport focus boundary back to the adjacent chrome landmark
    /// (WCAG 2.2 SC 2.1.2 / Technique G21).
    FocusBoundaryExit {
        /// Direction in which focus exits the viewport boundary.
        direction: FocusExitDirection,
    },
    /// Assistive-technology action targeting a specific viewport or accessibility node ID
    /// (WCAG 2.2 SC 4.1.2 / Technique G135).
    AccessibilityAction {
        /// Target node identifier (either engine-local viewport `u64` ID or namespaced ID).
        target_node_id: u64,
        /// Assistive action to perform on the target node.
        action: AccessibilityActionKind,
    },
    /// Directional arrow navigation within tree tabs or modal overlays.
    ArrowMove {
        /// Arrow key direction.
        direction: ArrowDirection,
    },
    /// Activates the currently focused control (`Enter` or `Space`).
    ActivateFocused,
    /// Dismisses an active modal overlay safely (`Escape`, WCAG 2.2 SC 2.1.2).
    DismissOverlay,
    /// Updates the editable **Human -> Agent** message draft on an active safety prompt
    /// (validated up to [`browser_core::MAX_AUTH_MESSAGE_CHARS`] chars).
    SetSafetyPromptHumanMessage {
        /// Raw text typed or pasted by the human operator.
        message: String,
    },
}
