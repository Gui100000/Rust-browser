//! Deterministic FIFO-bounded Parley [`Layout`] shaping cache for the Pure-Rust vector rasterizer.

use std::collections::{HashMap, VecDeque};

use parley::{
    Alignment, AlignmentOptions, FontContext, FontFamily, FontFamilyName, FontWeight,
    GenericFamily, Layout, LayoutContext, LineHeight, StyleProperty,
};

use crate::dom::CssTextAlign;

/// Fixed entry cap for the thread-local Parley [`Layout`] cache.
pub(super) const MAX_LAYOUT_CACHE_ENTRIES: usize = 512;

/// Subpixel quantization factor (`1/64` px) for Parley layout cache keys.
const QUANTIZE_SCALE: f32 = 64.0;

/// Compact `Copy` style portion of a Parley [`Layout`] cache key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct LayoutStyleKey {
    font_size_q: u32,
    font_weight: u16,
    text_align: u8,
    max_advance_q: Option<u32>,
}

impl LayoutStyleKey {
    #[inline]
    fn new(
        font_size: f32,
        font_weight: u16,
        align: CssTextAlign,
        max_advance: Option<f32>,
    ) -> Self {
        Self {
            font_size_q: quantize_px(font_size),
            font_weight: font_weight.clamp(100, 900),
            text_align: match align {
                CssTextAlign::Left => 0,
                CssTextAlign::Center => 1,
                CssTextAlign::Right => 2,
            },
            max_advance_q: max_advance.map(quantize_px),
        }
    }

    #[inline]
    fn font_size(self) -> f32 {
        self.font_size_q as f32 / QUANTIZE_SCALE
    }

    #[inline]
    fn max_advance(self) -> Option<f32> {
        self.max_advance_q.map(|q| q as f32 / QUANTIZE_SCALE)
    }
}

/// Deterministic FIFO-bounded cache of shaped Parley [`Layout`] values with zero-allocation hits.
#[derive(Default)]
pub(super) struct BoundedLayoutCache {
    entries: HashMap<LayoutStyleKey, HashMap<String, Layout<()>>>,
    order: VecDeque<(LayoutStyleKey, String)>,
    len: usize,
}

impl BoundedLayoutCache {
    #[cfg(test)]
    pub(super) fn len(&self) -> usize {
        self.len
    }

    fn evict_if_full(&mut self) {
        while self.len >= MAX_LAYOUT_CACHE_ENTRIES {
            let Some((old_style, old_text)) = self.order.pop_front() else {
                self.entries.clear();
                self.len = 0;
                break;
            };
            let mut remove_bucket = false;
            if let Some(by_text) = self.entries.get_mut(&old_style) {
                if by_text.remove(&old_text).is_some() {
                    self.len = self.len.saturating_sub(1);
                }
                remove_bucket = by_text.is_empty();
            }
            if remove_bucket {
                self.entries.remove(&old_style);
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn get_or_shape(
        &mut self,
        font_cx: &mut FontContext,
        layout_cx: &mut LayoutContext<()>,
        text: &str,
        font_size: f32,
        font_weight: u16,
        text_align: CssTextAlign,
        max_advance: Option<f32>,
    ) -> Option<&Layout<()>> {
        let style_key = LayoutStyleKey::new(font_size, font_weight, text_align, max_advance);
        let is_hit = self
            .entries
            .get(&style_key)
            .is_some_and(|by_text| by_text.contains_key(text));
        if !is_hit {
            self.evict_if_full();
            let layout = shape_text(
                font_cx,
                layout_cx,
                text,
                style_key.font_size(),
                style_key.font_weight,
                text_align,
                style_key.max_advance(),
            );
            let owned_text = text.to_owned();
            self.order.push_back((style_key, owned_text.clone()));
            self.entries
                .entry(style_key)
                .or_default()
                .insert(owned_text, layout);
            self.len += 1;
        }
        self.entries
            .get(&style_key)
            .and_then(|by_text| by_text.get(text))
    }
}

/// Quantizes a logical pixel dimension to `1/64` px for deterministic cache keys.
#[inline]
fn quantize_px(value: f32) -> u32 {
    if !value.is_finite() || value <= 0.0 {
        return 0;
    }
    (value * QUANTIZE_SCALE).round().clamp(0.0, u32::MAX as f32) as u32
}

/// Maps [`CssTextAlign`] to Parley [`Alignment`].
#[inline]
const fn map_text_align(align: CssTextAlign) -> Alignment {
    match align {
        CssTextAlign::Left => Alignment::Start,
        CssTextAlign::Center => Alignment::Center,
        CssTextAlign::Right => Alignment::End,
    }
}

/// Shapes `text` into a Parley [`Layout`] using the embedded sans-serif font, applying CSS
/// `font-size`, `font-weight`, and `text-align`.
fn shape_text(
    font_cx: &mut FontContext,
    layout_cx: &mut LayoutContext<()>,
    text: &str,
    font_size: f32,
    font_weight: u16,
    text_align: CssTextAlign,
    max_advance: Option<f32>,
) -> Layout<()> {
    let mut builder = layout_cx.ranged_builder(font_cx, text, 1.0, true);
    builder.push_default(StyleProperty::FontSize(font_size));
    builder.push_default(StyleProperty::FontWeight(FontWeight::new(f32::from(
        font_weight.clamp(100, 900),
    ))));
    builder.push_default(StyleProperty::FontFamily(FontFamily::Single(
        FontFamilyName::Generic(GenericFamily::SansSerif),
    )));
    builder.push_default(StyleProperty::LineHeight(LineHeight::FontSizeRelative(1.4)));
    let mut layout = builder.build(text);
    layout.set_alignment(map_text_align(text_align), AlignmentOptions::default());
    layout.break_all_lines(max_advance);
    layout
}
