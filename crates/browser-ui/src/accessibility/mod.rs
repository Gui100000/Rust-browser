//! Toolkit-agnostic WCAG 2.2 accessibility primitives for `browser-ui`.
//!
//! These data-driven models keep `browser-ui` decoupled from concrete GUI toolkits
//! (`iced`/`egui`) and OS screen-reader bindings while providing programmatically
//! determinable roles, names, states, live-region announcements, focus order,
//! tree-tab hierarchy, and URL-bar metadata suitable for Phase 4+ `AccessKit` adapters.

#[cfg(feature = "accesskit")]
mod accesskit_bounds;
#[cfg(feature = "accesskit")]
mod accesskit_bridge;
#[cfg(feature = "accesskit")]
mod accesskit_viewport;
mod bridge;
mod focus;
pub(crate) mod node_ids;
mod tab_tree;
mod viewport;

#[cfg(test)]
mod tests;

#[cfg(feature = "accesskit")]
pub use self::accesskit_bridge::AccessKitBridge;
pub use self::bridge::{
    AccessibilityBridge, AccessibilitySnapshot, NoopAccessibilityBridge,
    RecordingAccessibilityBridge,
};
pub use self::focus::{
    AccessibleRole, AnnouncementSeverity, ChromeFocusTarget, FocusState, FocusVisibleMode,
    LivePoliteness, StatusAnnouncement,
};
pub use self::tab_tree::{TabTreeModel, TabTreeNode, UrlBarModel};
pub use self::viewport::{
    ViewportAccessibilityNode, ViewportAccessibilitySubtree, ViewportBounds, ViewportNodeRole,
};

/// Base offset partitioning viewport accessibility node IDs into a namespace completely
/// disjoint from chrome landmarks (`1..999`), modal safety-prompt actions (`1_000..999_999`),
/// and tree-tab nodes (`1_000_000..u32::MAX`).
pub const VIEWPORT_NODE_ID_BASE: u64 = 1_u64 << 32;

const fn default_scale_factor() -> f32 {
    1.0
}

fn sanitize_finite(value: f32) -> f32 {
    if value.is_finite() { value } else { 0.0 }
}
