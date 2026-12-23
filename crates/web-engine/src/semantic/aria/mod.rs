mod role;
mod states;
mod volatility;

use serde::{Deserialize, Serialize};

pub use self::role::AriaRole;
pub(super) use self::states::is_hidden_from_attributes;
pub use self::states::{AriaLive, AriaStates};
pub use self::volatility::VolatilityFilter;
pub(super) use self::volatility::is_animation_class_token;

/// Stable semantic node identifier within a [`super::SemanticGraph`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct NodeId(pub u64);

/// Logical layout bounding box used for Set-of-Mark visual grounding.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct BoundingBox {
    /// Horizontal offset from the viewport origin in CSS pixels.
    pub x: f32,
    /// Vertical offset from the viewport origin in CSS pixels.
    pub y: f32,
    /// Box width in CSS pixels.
    pub width: f32,
    /// Box height in CSS pixels.
    pub height: f32,
}

/// Extracted navigation hyperlink from a [`super::SemanticGraph`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NavigationLink {
    /// Stable [`NodeId`] of the link node in the [`super::SemanticGraph`].
    pub node_id: NodeId,
    /// Target `href` attribute value.
    pub href: String,
    /// Accessible link text.
    pub text: String,
    /// Optional `rel` link relationship attribute.
    pub rel: Option<String>,
}

/// Traversal statistics emitted by [`super::SemanticGraph::diff_with_stats`] to verify O(1) subtree pruning.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct DiffStats {
    /// Number of node comparisons visited during top-down diffing.
    pub visited_nodes: usize,
    /// Number of unchanged subtrees pruned in O(1) via matching cached `subtree_hash`.
    pub pruned_subtrees: usize,
}
