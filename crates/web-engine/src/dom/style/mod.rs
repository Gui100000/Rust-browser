//! CSS computed style types, property enums, visual paint snapshots, and inheritance helpers.

mod computed;
mod computed_methods;
mod enums;
mod inherited;
mod visual;

pub use self::computed::ComputedStyle;
pub use self::enums::{CssDisplay, CssGridAutoFlow, CssPosition, CssTextAlign, CssWhiteSpace};
pub(super) use self::inherited::InheritedStyle;
pub use self::visual::{DEFAULT_FONT_WEIGHT, DEFAULT_OPACITY, NodeVisualStyle};

/// Simple parsed CSS rule (`selector { prop: val; ... }`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CssRule {
    /// Raw CSS selector list preceding the declaration block.
    pub selector: String,
    /// Ordered `(property, value)` declarations parsed from the rule body.
    pub declarations: Vec<(String, String)>,
}
