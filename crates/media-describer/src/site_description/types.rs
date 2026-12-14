use std::fmt;

use browser_core::{SkillAudienceProfile, TaintedValue, TrustLevel};
use serde::{Deserialize, Serialize};

#[cfg(doc)]
use super::FunctionalVisualSiteDescriber;
use super::{DEFAULT_MAX_OUTPUT_BYTES, sanitize_single_line};

/// Pixel row tolerance used when sorting controls in top-to-bottom,
/// left-to-right reading order so horizontally aligned toolbar controls remain
/// strictly ordered from left to right despite minor vertical jitter.
const READING_ORDER_ROW_BAND_PX: f32 = 8.0;

const fn default_untrusted_trust() -> TrustLevel {
    TrustLevel::UntrustedWebContent
}

/// Viewport pixel dimensions used to classify spatial regions and relative
/// positions on a web page.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ViewportDimensions {
    /// Viewport width in logical pixels.
    pub width: u32,
    /// Viewport height in logical pixels.
    pub height: u32,
}

impl ViewportDimensions {
    /// Creates a new [`ViewportDimensions`] value.
    #[must_use]
    pub const fn new(width: u32, height: u32) -> Self {
        Self { width, height }
    }

    /// Returns `true` when both `width` and `height` are strictly positive.
    #[must_use]
    pub const fn is_valid(self) -> bool {
        self.width > 0 && self.height > 0
    }
}

impl Default for ViewportDimensions {
    fn default() -> Self {
        Self {
            width: 1280,
            height: 720,
        }
    }
}

/// High-level spatial region of a visual section or interactive control on a
/// web page.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SpatialRegion {
    /// Floating modal dialog, drawer, popover, or banner rendered above page content.
    FloatingOverlay,
    /// Top header or primary navigation bar.
    TopBar,
    /// Left-hand navigation or utility sidebar.
    LeftSidebar,
    /// Central primary content area.
    MainContent,
    /// Right-hand complementary or inspector sidebar.
    RightSidebar,
    /// Bottom footer or action bar.
    BottomBar,
    /// Located outside the currently visible viewport.
    Offscreen,
}

impl SpatialRegion {
    /// Canonical region priority order, placing [`SpatialRegion::FloatingOverlay`]
    /// first because overlays visually sit above and intercept page interactions.
    pub const CANONICAL_ORDER: [Self; 7] = [
        Self::FloatingOverlay,
        Self::TopBar,
        Self::LeftSidebar,
        Self::MainContent,
        Self::RightSidebar,
        Self::BottomBar,
        Self::Offscreen,
    ];

    /// Returns the canonical `snake_case` identifier for this region.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::FloatingOverlay => "floating_overlay",
            Self::TopBar => "top_bar",
            Self::LeftSidebar => "left_sidebar",
            Self::MainContent => "main_content",
            Self::RightSidebar => "right_sidebar",
            Self::BottomBar => "bottom_bar",
            Self::Offscreen => "offscreen",
        }
    }

    /// Returns an uppercase tag suitable for compact agent inventories.
    #[must_use]
    pub const fn agent_tag(self) -> &'static str {
        match self {
            Self::FloatingOverlay => "FLOATING_OVERLAY",
            Self::TopBar => "TOP_BAR",
            Self::LeftSidebar => "LEFT_SIDEBAR",
            Self::MainContent => "MAIN_CONTENT",
            Self::RightSidebar => "RIGHT_SIDEBAR",
            Self::BottomBar => "BOTTOM_BAR",
            Self::Offscreen => "OFFSCREEN",
        }
    }

    /// Returns a human-readable heading label for this region.
    #[must_use]
    pub const fn human_label(self) -> &'static str {
        match self {
            Self::FloatingOverlay => "Floating Overlay / Active Modal",
            Self::TopBar => "Top Header & Navigation Bar",
            Self::LeftSidebar => "Left Sidebar",
            Self::MainContent => "Main Content Area",
            Self::RightSidebar => "Right Sidebar",
            Self::BottomBar => "Bottom Bar & Footer",
            Self::Offscreen => "Offscreen Controls",
        }
    }
}

impl fmt::Display for SpatialRegion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Axis-aligned bounding box in logical CSS viewport pixels.
#[derive(Debug, Clone, Copy, PartialEq, Default, Serialize, Deserialize)]
pub struct VisualBounds {
    /// Left edge X coordinate in logical pixels.
    pub x: f32,
    /// Top edge Y coordinate in logical pixels.
    pub y: f32,
    /// Box width in logical pixels.
    pub width: f32,
    /// Box height in logical pixels.
    pub height: f32,
}

impl VisualBounds {
    /// Creates a new [`VisualBounds`] rectangle.
    #[must_use]
    pub const fn new(x: f32, y: f32, width: f32, height: f32) -> Self {
        Self {
            x,
            y,
            width,
            height,
        }
    }

    /// Returns `true` if all coordinates and dimensions are finite numbers.
    #[must_use]
    pub const fn is_finite(self) -> bool {
        self.x.is_finite()
            && self.y.is_finite()
            && self.width.is_finite()
            && self.height.is_finite()
    }

    /// Returns the `(cx, cy)` center point of this bounding box.
    #[must_use]
    pub fn center(self) -> (f32, f32) {
        (self.x + self.width * 0.5, self.y + self.height * 0.5)
    }

    /// Returns `true` when this box has non-positive size, non-finite values, or
    /// does not intersect the given `viewport`.
    #[must_use]
    pub fn is_offscreen(self, viewport: ViewportDimensions) -> bool {
        if !viewport.is_valid() || !self.is_finite() || self.width <= 0.0 || self.height <= 0.0 {
            return true;
        }
        let vw = viewport.width as f32;
        let vh = viewport.height as f32;
        let right = self.x + self.width;
        let bottom = self.y + self.height;
        right <= 0.0 || bottom <= 0.0 || self.x >= vw || self.y >= vh
    }

    /// Classifies these bounds into a [`SpatialRegion`] relative to `viewport`.
    ///
    /// When `is_overlay` is `true` and the element is visible within `viewport`,
    /// [`SpatialRegion::FloatingOverlay`] is returned.
    #[must_use]
    pub fn classify_region(self, viewport: ViewportDimensions, is_overlay: bool) -> SpatialRegion {
        if self.is_offscreen(viewport) {
            return SpatialRegion::Offscreen;
        }
        if is_overlay {
            return SpatialRegion::FloatingOverlay;
        }

        let vw = viewport.width as f32;
        let vh = viewport.height as f32;
        let (cx, cy) = self.center();
        let x_ratio = (cx / vw).clamp(0.0, 1.0);
        let y_ratio = (cy / vh).clamp(0.0, 1.0);

        if y_ratio <= 0.16 {
            SpatialRegion::TopBar
        } else if y_ratio >= 0.84 {
            SpatialRegion::BottomBar
        } else if x_ratio <= 0.22 {
            SpatialRegion::LeftSidebar
        } else if x_ratio >= 0.78 {
            SpatialRegion::RightSidebar
        } else {
            SpatialRegion::MainContent
        }
    }

    /// Produces a human-readable spatial placement descriptor such as
    /// `"top-right header"`, `"center main area"`, or `"bottom-left footer"`.
    #[must_use]
    pub fn position_descriptor(
        self,
        viewport: ViewportDimensions,
        region: SpatialRegion,
    ) -> String {
        if region == SpatialRegion::Offscreen || !viewport.is_valid() || !self.is_finite() {
            if viewport.is_valid() && self.is_finite() {
                let vh = viewport.height as f32;
                let vw = viewport.width as f32;
                if self.y >= vh {
                    return "offscreen (below viewport)".to_owned();
                }
                if self.y + self.height <= 0.0 {
                    return "offscreen (above viewport)".to_owned();
                }
                if self.x >= vw {
                    return "offscreen (right of viewport)".to_owned();
                }
                if self.x + self.width <= 0.0 {
                    return "offscreen (left of viewport)".to_owned();
                }
            }
            return "offscreen".to_owned();
        }

        let vw = viewport.width as f32;
        let vh = viewport.height as f32;
        let (cx, cy) = self.center();
        let x_ratio = (cx / vw).clamp(0.0, 1.0);
        let y_ratio = (cy / vh).clamp(0.0, 1.0);

        let horiz = if x_ratio < 0.33 {
            "left"
        } else if x_ratio > 0.67 {
            "right"
        } else {
            "center"
        };

        let vert = if y_ratio < 0.33 {
            "upper"
        } else if y_ratio > 0.67 {
            "lower"
        } else {
            "middle"
        };

        match region {
            SpatialRegion::TopBar => format!("top-{horiz} header"),
            SpatialRegion::BottomBar => format!("bottom-{horiz} footer"),
            SpatialRegion::LeftSidebar => format!("left sidebar ({vert})"),
            SpatialRegion::RightSidebar => format!("right sidebar ({vert})"),
            SpatialRegion::FloatingOverlay => {
                if vert == "middle" && horiz == "center" {
                    "floating overlay (center)".to_owned()
                } else {
                    format!("floating overlay ({vert}-{horiz})")
                }
            }
            SpatialRegion::MainContent => {
                if vert == "middle" && horiz == "center" {
                    "center main area".to_owned()
                } else {
                    format!("{vert}-{horiz} main area")
                }
            }
            SpatialRegion::Offscreen => "offscreen".to_owned(),
        }
    }

    /// Formats rounded pixel coordinates as `(x=...,y=...,w=...,h=...)`.
    #[must_use]
    pub fn format_coordinates(self) -> String {
        if !self.is_finite() {
            return "(x=0,y=0,w=0,h=0)".to_owned();
        }
        format!(
            "(x={},y={},w={},h={})",
            self.x.round() as i32,
            self.y.round() as i32,
            self.width.max(0.0).round() as i32,
            self.height.max(0.0).round() as i32
        )
    }

    pub(super) fn reading_order_key(self) -> (i64, i64) {
        if !self.is_finite() {
            return (i64::MAX, i64::MAX);
        }
        let row_band = (self.y / READING_ORDER_ROW_BAND_PX).floor() as i64;
        let x_tenths = (self.x * 10.0).round() as i64;
        (row_band, x_tenths)
    }
}

/// Interactive control or landmark classification for a page feature.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ControlKind {
    /// Push button or action trigger.
    Button,
    /// Hyperlink navigating to another document or anchor.
    Link,
    /// Single- or multi-line text entry field.
    TextInput,
    /// Binary or tri-state checkbox toggle.
    Checkbox,
    /// Mutually exclusive radio button option.
    Radio,
    /// Dropdown or listbox selector.
    Select,
    /// Tab selector within a tablist.
    Tab,
    /// Menu action entry.
    MenuItem,
    /// Dedicated search input or search bar.
    SearchBox,
    /// Embedded audio or video playback control surface.
    MediaPlayer,
    /// Interactive form container.
    Form,
    /// Navigation landmark containing links or menus.
    Navigation,
    /// Modal or non-modal dialog surface.
    Dialog,
    /// Any other interactive widget.
    Other,
}

impl ControlKind {
    /// Returns the canonical `snake_case` identifier for this control kind.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Button => "button",
            Self::Link => "link",
            Self::TextInput => "text_input",
            Self::Checkbox => "checkbox",
            Self::Radio => "radio",
            Self::Select => "select",
            Self::Tab => "tab",
            Self::MenuItem => "menu_item",
            Self::SearchBox => "search_box",
            Self::MediaPlayer => "media_player",
            Self::Form => "form",
            Self::Navigation => "navigation",
            Self::Dialog => "dialog",
            Self::Other => "other",
        }
    }

    /// Returns a readable English noun phrase for this control kind.
    #[must_use]
    pub const fn human_label(self) -> &'static str {
        match self {
            Self::Button => "button",
            Self::Link => "link",
            Self::TextInput => "text input",
            Self::Checkbox => "checkbox",
            Self::Radio => "radio option",
            Self::Select => "dropdown selector",
            Self::Tab => "tab",
            Self::MenuItem => "menu item",
            Self::SearchBox => "search box",
            Self::MediaPlayer => "media player",
            Self::Form => "form",
            Self::Navigation => "navigation landmark",
            Self::Dialog => "dialog",
            Self::Other => "control",
        }
    }
}

impl fmt::Display for ControlKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Interactive state flags and optional value preview for a control.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ControlState {
    /// Whether the control can currently be activated or edited.
    pub enabled: bool,
    /// Whether the control currently holds keyboard focus.
    pub focused: bool,
    /// Checked state for toggle controls (`None` when not applicable).
    pub checked: Option<bool>,
    /// Expanded/collapsed state for disclosures, menus, or accordions (`None` when not applicable).
    pub expanded: Option<bool>,
    /// Whether the control is marked required in a form.
    pub required: bool,
    /// Short non-sensitive preview of the control's current value, if any.
    pub value_preview: Option<String>,
}

impl Default for ControlState {
    fn default() -> Self {
        Self {
            enabled: true,
            focused: false,
            checked: None,
            expanded: None,
            required: false,
            value_preview: None,
        }
    }
}

impl ControlState {
    /// Formats a compact, sanitized state summary string.
    #[must_use]
    pub fn summarize(&self) -> String {
        let mut parts: Vec<String> = Vec::new();
        parts.push(if self.enabled {
            "enabled".to_owned()
        } else {
            "disabled".to_owned()
        });
        if self.focused {
            parts.push("focused".to_owned());
        }
        if let Some(checked) = self.checked {
            parts.push(if checked { "checked" } else { "unchecked" }.to_owned());
        }
        if let Some(expanded) = self.expanded {
            parts.push(if expanded { "expanded" } else { "collapsed" }.to_owned());
        }
        if self.required {
            parts.push("required".to_owned());
        }
        if let Some(preview) = self.value_preview.as_deref() {
            let clean = sanitize_single_line(preview);
            if !clean.is_empty() {
                parts.push(format!("value=\"{clean}\""));
            }
        }
        parts.join(", ")
    }
}

/// Visual and functional description of a single interactive feature on a page.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct InteractiveFeatureDescriptor {
    /// Stable semantic DOM node identifier.
    pub node_id: u64,
    /// Optional Set-of-Mark (`SoM`) numeric tag assigned to this control.
    pub som_id: Option<u32>,
    /// Control or landmark category.
    pub kind: ControlKind,
    /// Visible or accessible label of the control.
    pub label: String,
    /// Concise functional explanation of what activating or using this control does.
    pub purpose: String,
    /// Visual bounding rectangle in viewport coordinates.
    pub bounds: VisualBounds,
    /// Classified spatial region for this control.
    pub region: SpatialRegion,
    /// Current interactive state of the control.
    pub state: ControlState,
    /// Visual styling or prominence hints (e.g., `"primary CTA"`, `"blue pill button"`, `"magnifying glass icon"`).
    pub visual_cues: Vec<String>,
    /// Optional keyboard shortcut hint (e.g., `"/"`, `"Ctrl+K"`, `"Alt+L"`).
    pub shortcut_hint: Option<String>,
}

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

/// Sanitized, spatially anchored entry for a single interactive feature in a
/// [`RegionFeatureGroup`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DescribedFeature {
    /// Stable semantic DOM node identifier.
    pub node_id: u64,
    /// Optional Set-of-Mark (`SoM`) identifier.
    pub som_id: Option<u32>,
    /// Control category.
    pub kind: ControlKind,
    /// Sanitized label of the control.
    pub label: String,
    /// Sanitized functional purpose of the control.
    pub purpose: String,
    /// Human-readable spatial anchor (e.g., `"top-right header"`).
    pub position: String,
    /// Original visual bounding box.
    pub bounds: VisualBounds,
    /// Compact sanitized state summary.
    pub state_summary: String,
    /// Sanitized visual cue descriptors.
    pub visual_cues: Vec<String>,
    /// Sanitized optional keyboard shortcut hint.
    pub shortcut_hint: Option<String>,
    /// Complete natural-language sentence describing where the control sits and what it does.
    pub explanation: String,
}

/// Interactive features grouped by [`SpatialRegion`] in top-to-bottom,
/// left-to-right reading order.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RegionFeatureGroup {
    /// Spatial region represented by this group.
    pub region: SpatialRegion,
    /// Human-readable label for the region.
    pub region_label: String,
    /// Synthesized visual description of sections belonging to this region, if any.
    pub visual_summary: Option<String>,
    /// Interactive features within this region, sorted in reading order.
    pub entries: Vec<DescribedFeature>,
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
