use serde::{Deserialize, Serialize};

use super::geometry::{SpatialRegion, VisualBounds};

/// Visual and structural description of a logical page section.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct VisualSectionDescriptor {
    /// Section heading or landmark name.
    pub heading: String,
    /// Spatial region occupied by this section.
    pub region: SpatialRegion,
    /// Visual bounding rectangle in viewport coordinates.
    pub bounds: VisualBounds,
    /// Concise summary of the section's visible content.
    pub summary: String,
    /// Description of visual presentation (colors, typography, cards, density, contrast).
    pub visual_style: String,
    /// Node IDs of interactive features belonging to this section.
    pub feature_node_ids: Vec<u64>,
}
