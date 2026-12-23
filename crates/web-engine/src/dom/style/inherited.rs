use super::{ComputedStyle, CssDisplay, CssTextAlign, CssWhiteSpace};

/// Lightweight subset of [`ComputedStyle`] containing only the 7 inherited CSS properties
/// pushed onto the style-cascade traversal stack instead of cloning all 34 fields.
#[derive(Debug, Clone, PartialEq)]
pub(in crate::dom) struct InheritedStyle {
    pub(in crate::dom) visibility_hidden: bool,
    pub(in crate::dom) white_space: CssWhiteSpace,
    pub(in crate::dom) font_family: Option<String>,
    pub(in crate::dom) color: Option<[u8; 4]>,
    pub(in crate::dom) font_size: Option<f32>,
    pub(in crate::dom) font_weight: u16,
    pub(in crate::dom) text_align: CssTextAlign,
}

impl InheritedStyle {
    #[must_use]
    pub(in crate::dom) fn from_computed(style: &ComputedStyle) -> Self {
        Self {
            visibility_hidden: style.visibility_hidden,
            white_space: style.white_space,
            font_family: style.font_family.clone(),
            color: style.color,
            font_size: style.font_size,
            font_weight: style.font_weight,
            text_align: style.text_align,
        }
    }

    #[must_use]
    pub(in crate::dom) fn into_computed(self) -> ComputedStyle {
        ComputedStyle {
            display: CssDisplay::Block,
            visibility_hidden: self.visibility_hidden,
            white_space: self.white_space,
            font_family: self.font_family,
            color: self.color,
            font_size: self.font_size,
            font_weight: self.font_weight,
            text_align: self.text_align,
            ..ComputedStyle::default()
        }
    }
}
