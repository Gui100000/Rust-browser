//! Functional and visual web page description generator.
//!
//! Produces structured, prompt-injection-sanitized descriptions of a web page
//! explaining both **how the page looks visually** (layout, sections, visual
//! hierarchy, active modal overlays) and **where interactive features live and
//! what they do** (buttons, controls, forms, navigation landmarks, coordinates,
//! and states).
//!
//! Output is tailored deterministically for three audiences:
//! - [`SiteDescriptionAudience::Human`]: clear, accessible prose with an
//!   organized location guide.
//! - [`SiteDescriptionAudience::AiAgent`]: compact, token-efficient spatial and
//!   functional inventory with `[node=N / som=M]` identifiers, coordinates, and
//!   control states.
//! - [`SiteDescriptionAudience::NonAgenticLlm`]: rich, self-contained visual
//!   and functional narrative with explicit spatial anchors so a stateless LLM
//!   can reason accurately about the page without viewing pixels.

mod describer;
mod types;

#[cfg(test)]
mod tests;

/// Default maximum UTF-8 byte budget for [`SiteDescriptionReport::rendered_text`].
pub const DEFAULT_MAX_OUTPUT_BYTES: usize = 16_384;

pub use self::describer::{
    FunctionalVisualSiteDescriber, sanitize_multiline, sanitize_single_line, truncate_utf8_bytes,
};
pub use self::types::{
    ControlKind, ControlState, DescribedFeature, InteractiveFeatureDescriptor, RegionFeatureGroup,
    SiteDescriptionAudience, SiteDescriptionInput, SiteDescriptionOptions, SiteDescriptionReport,
    SpatialRegion, ViewportDimensions, VisualBounds, VisualSectionDescriptor,
};
