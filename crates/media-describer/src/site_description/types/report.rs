use std::fmt;

use browser_core::{SkillAudienceProfile, TaintedValue, TrustLevel};
use serde::{Deserialize, Serialize};

use super::super::DEFAULT_MAX_OUTPUT_BYTES;
#[cfg(doc)]
use super::super::FunctionalVisualSiteDescriber;
use super::controls::{InteractiveFeatureDescriptor, RegionFeatureGroup};
#[cfg(doc)]
use super::geometry::SpatialRegion;
use super::geometry::ViewportDimensions;
use super::sections::VisualSectionDescriptor;

const fn default_untrusted_trust() -> TrustLevel {
    TrustLevel::UntrustedWebContent
}

/// Decoupled input snapshot describing a web page's visual layout and
/// interactive controls for [`FunctionalVisualSiteDescriber`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SiteDescriptionInput {
    /// Page URL (untrusted web metadata; sanitized before output).
    pub url: String,
    /// Page title (untrusted web metadata; sanitized before output).
    pub title: String,
    /// Current viewport dimensions in logical pixels.
    pub viewport: ViewportDimensions,
    /// High-level visual layout summary (e.g., `"Two-column dashboard with sticky top header and dark left sidebar"`).
    pub layout_summary: String,
    /// Visual sections observed on the page.
    pub sections: Vec<VisualSectionDescriptor>,
    /// Interactive controls, forms, links, and landmarks on the page.
    pub features: Vec<InteractiveFeatureDescriptor>,
    /// Optional description of an active blocking modal, dialog, or overlay.
    pub active_modal: Option<String>,
}

/// Target consumer audience for [`FunctionalVisualSiteDescriber`].
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum SiteDescriptionAudience {
    /// Human reader seeking accessible prose and an organized location guide.
    #[default]
    Human,
    /// Autonomous AI agent needing compact, deterministic IDs, regions, coordinates, and states.
    AiAgent,
    /// Non-agentic LLM needing a rich, self-contained visual + functional narrative with explicit spatial anchors.
    NonAgenticLlm,
}

impl SiteDescriptionAudience {
    /// Returns the canonical `snake_case` identifier for this audience.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Human => "human",
            Self::AiAgent => "ai_agent",
            Self::NonAgenticLlm => "non_agentic_llm",
        }
    }
}

impl fmt::Display for SiteDescriptionAudience {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl From<SkillAudienceProfile> for SiteDescriptionAudience {
    fn from(profile: SkillAudienceProfile) -> Self {
        match profile {
            SkillAudienceProfile::Human => Self::Human,
            SkillAudienceProfile::AiAgent => Self::AiAgent,
            SkillAudienceProfile::NonAgenticLlm => Self::NonAgenticLlm,
        }
    }
}

impl From<SiteDescriptionAudience> for SkillAudienceProfile {
    fn from(audience: SiteDescriptionAudience) -> Self {
        match audience {
            SiteDescriptionAudience::Human => Self::Human,
            SiteDescriptionAudience::AiAgent => Self::AiAgent,
            SiteDescriptionAudience::NonAgenticLlm => Self::NonAgenticLlm,
        }
    }
}

/// Rendering and truncation configuration for [`FunctionalVisualSiteDescriber`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SiteDescriptionOptions {
    /// Target consumer audience shaping `rendered_text`.
    pub audience: SiteDescriptionAudience,
    /// Deterministic upper bound in UTF-8 bytes for [`SiteDescriptionReport::rendered_text`].
    pub max_output_bytes: usize,
    /// Whether to include explicit pixel bounding-box coordinates `(x=...,y=...,w=...,h=...)`.
    pub include_coordinates: bool,
    /// Whether to include controls classified as [`SpatialRegion::Offscreen`].
    pub include_offscreen: bool,
}

impl SiteDescriptionOptions {
    /// Creates sensible default options for the specified `audience`.
    ///
    /// Coordinates are enabled by default for [`SiteDescriptionAudience::AiAgent`]
    /// and disabled by default for prose-oriented audiences, though callers may
    /// override any field.
    #[must_use]
    pub const fn for_audience(audience: SiteDescriptionAudience) -> Self {
        Self {
            audience,
            max_output_bytes: DEFAULT_MAX_OUTPUT_BYTES,
            include_coordinates: matches!(audience, SiteDescriptionAudience::AiAgent),
            include_offscreen: false,
        }
    }
}

impl Default for SiteDescriptionOptions {
    fn default() -> Self {
        Self::for_audience(SiteDescriptionAudience::Human)
    }
}

/// Complete functional and visual description report emitted by
/// [`FunctionalVisualSiteDescriber`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SiteDescriptionReport {
    /// Sanitized page URL.
    pub url: String,
    /// Sanitized page title.
    pub title: String,
    /// Audience profile used to render [`Self::rendered_text`].
    pub audience: SiteDescriptionAudience,
    /// Overall page layout, visual hierarchy, active modal callout, and regions present.
    pub visual_overview: String,
    /// Interactive controls grouped by spatial region in reading order.
    pub functional_map: Vec<RegionFeatureGroup>,
    /// Quick-glance summary of primary interactive controls and their locations.
    pub primary_actions: Vec<String>,
    /// Audience-tailored formatted description text (bounded by `max_output_bytes`).
    pub rendered_text: String,
    /// `true` when [`Self::rendered_text`] was truncated to fit `max_output_bytes`.
    pub truncated: bool,
    /// Mandatory taint classification (`TrustLevel::UntrustedWebContent`).
    #[serde(default = "default_untrusted_trust")]
    pub trust: TrustLevel,
    /// Sanitized source provenance (the page URL).
    #[serde(default)]
    pub provenance: String,
}

impl SiteDescriptionReport {
    /// Wraps this site description report in an immutable [`TaintedValue`]
    /// carrying its [`TrustLevel`] and `provenance`.
    #[must_use]
    pub fn into_tainted(self) -> TaintedValue<Self> {
        let trust = self.trust;
        let provenance = self.provenance.clone();
        TaintedValue::new(self, trust, provenance)
    }
}
