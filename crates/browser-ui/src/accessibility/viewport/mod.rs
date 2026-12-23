//! Projected web viewport accessibility primitives for `browser-ui`.
//!
//! Defines engine-agnostic bounding boxes, ARIA/HTML5 semantic roles, projected viewport nodes,
//! and the mounted viewport subtree used for WCAG 2.2 AA focus traversal and `AccessKit`
//! projection.

mod bounds;
mod node;
mod role;
mod subtree;

pub use self::bounds::ViewportBounds;
pub use self::node::ViewportAccessibilityNode;
pub use self::role::ViewportNodeRole;
pub use self::subtree::ViewportAccessibilitySubtree;
