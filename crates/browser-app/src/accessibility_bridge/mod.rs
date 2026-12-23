//! SemanticGraph-to-ViewportAccessibilitySubtree projection and mounting bridge for
//! [`crate::BrowserApp`].

mod actions;
mod fingerprint;
mod projection;
#[cfg(test)]
mod tests;

#[cfg(any(
    test,
    all(
        feature = "gui-wgpu",
        not(any(target_os = "android", target_os = "ios"))
    )
))]
pub(crate) use actions::ViewportActivationOutcome;
pub(crate) use fingerprint::ViewportAccessibilityFingerprint;
pub(crate) use projection::compute_scroll_into_view_delta;
pub use projection::{
    map_aria_role_to_viewport_role, project_semantic_graph_to_viewport_subtree,
    project_semantic_graph_to_viewport_subtree_with_scroll,
};
