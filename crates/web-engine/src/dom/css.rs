use std::borrow::Cow;
use std::collections::HashMap;
use std::fmt::Write as _;

use muskitty_css_parser::{
    BlockKind, ComponentValue, Declaration, Rule, Token, parse_a_blocks_contents, parse_stylesheet,
    tokenize,
};

use super::media::{
    MAX_MEDIA_CSS_BYTES, MediaQueryContext, parse_stylesheet_rules_with_media, truncate_utf8,
};
use super::values::{
    MAX_BORDER_RADIUS_PX, MAX_FONT_SIZE_PX, MIN_FONT_SIZE_PX, parse_background_shorthand_color,
    parse_border_shorthand, parse_border_width_px, parse_css_color, parse_css_length_px,
    parse_font_weight, parse_opacity, split_css_value_tokens,
};
use super::{ComputedStyle, CssDisplay, CssRule, CssTextAlign, CssWhiteSpace, ElementData};

/// Maximum nesting depth permitted when serializing nested CSS [`ComponentValue`] trees.
pub const MAX_CSS_VALUE_NESTING_DEPTH: usize = 128;

/// Maximum serialized byte length emitted for a single CSS value or prelude (64 KiB).
pub const MAX_CSS_SERIALIZED_VALUE_BYTES: usize = 64 * 1024;

/// Maximum inline `style="..."` attribute byte length processed by CSS declaration parsing
/// (512 KiB).
pub const MAX_INLINE_STYLE_BYTES: usize = 512 * 1024;

/// Maximum delimiter (`(...)`, `[...]`, `{...}`) nesting depth passed into `muskitty-css-parser`.
///
/// `muskitty-css-parser` recurses natively on nested blocks and functions up to its internal
/// limit (200 levels), which can overflow the smaller default thread stack on Windows MSVC debug
/// builds during recursive parsing or `Drop`. Clamping nesting to 64 levels before parsing keeps
/// stack usage bounded across all platforms while preserving normal CSS stylesheets.
pub(super) const MAX_CSS_PARSER_NESTING_DEPTH: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Combinator {
    Descendant,
    Child,
    AdjacentSibling,
    GeneralSibling,
}

#[derive(Debug, Clone)]
pub(super) struct ParsedCompoundSelector {
    tag: Option<String>,
    classes: Vec<String>,
    ids: Vec<String>,
    attrs: Vec<(String, Option<String>)>,
    specificity: u32,
}

impl ParsedCompoundSelector {
    fn parse(compound: &str) -> Option<Self> {
        // Strip pseudo-classes like :hover, :first-child for static matching,
        // ignoring colons inside `[...]` attribute selectors or quoted strings.
        let base = strip_pseudo_classes(compound);
        if base.is_empty() || base == "*" {
            return Some(Self {
                tag: None,
                classes: Vec::new(),
                ids: Vec::new(),
                attrs: Vec::new(),
                specificity: 0,
            });
        }

        let mut tag = None;
        let mut classes = Vec::new();
        let mut ids = Vec::new();
        let mut attrs = Vec::new();
        let mut specificity: u32 = 0;

        let bytes = base.as_bytes();
        let mut i = 0;

        // Optional leading tag name.
        if !matches!(bytes[0], b'.' | b'#' | b'[') {
            let start = i;
            while i < bytes.len() && !matches!(bytes[i], b'.' | b'#' | b'[') {
                i += 1;
            }
            let raw_tag = &base[start..i];
            if raw_tag != "*" {
                tag = Some(raw_tag.to_ascii_lowercase());
                specificity += 1;
            }
        }

        while i < bytes.len() {
            match bytes[i] {
                b'.' => {
                    i += 1;
                    let start = i;
                    while i < bytes.len() && !matches!(bytes[i], b'.' | b'#' | b'[') {
                        i += 1;
                    }
                    classes.push(base[start..i].to_owned());
                    specificity += 10;
                }
                b'#' => {
                    i += 1;
                    let start = i;
                    while i < bytes.len() && !matches!(bytes[i], b'.' | b'#' | b'[') {
                        i += 1;
                    }
                    ids.push(base[start..i].to_owned());
                    specificity += 100;
                }
                b'[' => {
                    i += 1;
                    let start = i;
                    let mut quote: Option<u8> = None;
                    let mut escaped = false;
                    while i < bytes.len() {
                        let b = bytes[i];
                        if let Some(q) = quote {
                            if escaped {
                                escaped = false;
                            } else if b == b'\\' {
                                escaped = true;
                            } else if b == q {
                                quote = None;
                            }
                        } else if b == b'"' || b == b'\'' {
                            quote = Some(b);
                        } else if b == b']' {
                            break;
                        }
                        i += 1;
                    }
                    let expr = &base[start..i];
                    if i < bytes.len() && bytes[i] == b']' {
                        i += 1;
                    }
                    if let Some((attr_name, expected)) = expr.split_once('=') {
                        let attr_name = attr_name.trim().to_ascii_lowercase();
                        let expected = unquote_attr_value(expected.trim());
                        attrs.push((attr_name, Some(expected)));
                    } else {
                        attrs.push((expr.trim().to_ascii_lowercase(), None));
                    }
                    specificity += 10;
                }
                _ => return None,
            }
        }

        Some(Self {
            tag,
            classes,
            ids,
            attrs,
            specificity,
        })
    }

    pub(super) fn matches_element(&self, el: &ElementData) -> bool {
        if let Some(tag) = &self.tag
            && !el.tag_name.eq_ignore_ascii_case(tag)
        {
            return false;
        }
        for id in &self.ids {
            if el.attr("id") != Some(id.as_str()) {
                return false;
            }
        }
        for cls in &self.classes {
            if !el.has_class(cls) {
                return false;
            }
        }
        for (attr_name, expected) in &self.attrs {
            match expected {
                Some(exp) => {
                    if el.attr(attr_name) != Some(exp.as_str()) {
                        return false;
                    }
                }
                None => {
                    if el.attr(attr_name).is_none() {
                        return false;
                    }
                }
            }
        }
        true
    }
}

#[derive(Debug, Clone)]
pub(super) struct ParsedSelector {
    pub(super) rule_idx: usize,
    pub(super) specificity: u32,
    pub(super) rightmost: ParsedCompoundSelector,
    /// Ordered left-to-right `(combinator, compound)` chain where `combinator` connects
    /// `compound` to the compound selector immediately to its right.
    pub(super) combinators: Vec<(Combinator, ParsedCompoundSelector)>,
}

#[derive(Debug, Default)]
pub(super) struct SelectorIndex {
    pub(super) by_id: HashMap<String, Vec<ParsedSelector>>,
    pub(super) by_class: HashMap<String, Vec<ParsedSelector>>,
    pub(super) by_tag: HashMap<String, Vec<ParsedSelector>>,
    pub(super) fallback: Vec<ParsedSelector>,
}

impl SelectorIndex {
    pub(super) fn build(rules: &[CssRule]) -> Self {
        let mut index = Self::default();
        for (rule_idx, rule) in rules.iter().enumerate() {
            for raw_sel in split_selector_list(&rule.selector) {
                let sel = raw_sel.trim();
                if sel.is_empty() {
                    continue;
                }
                let Some(parts) = split_combinator_parts(sel) else {
                    continue;
                };
                if parts.is_empty() {
                    continue;
                }
                let mut parsed_compounds = Vec::with_capacity(parts.len());
                let mut total_spec = 0u32;
                let mut valid = true;
                for (comb, part) in parts {
                    if let Some(parsed) = ParsedCompoundSelector::parse(part) {
                        total_spec += parsed.specificity;
                        parsed_compounds.push((comb, parsed));
                    } else {
                        valid = false;
                        break;
                    }
                }
                if !valid {
                    continue;
                }
                let Some((last_comb, rightmost)) = parsed_compounds.pop() else {
                    continue;
                };
                let mut combinators = Vec::with_capacity(parsed_compounds.len());
                let mut iter = parsed_compounds.into_iter().peekable();
                while let Some((_, compound)) = iter.next() {
                    let next_comb = match iter.peek() {
                        Some((Some(c), _)) => *c,
                        Some((None, _)) => Combinator::Descendant,
                        None => last_comb.unwrap_or(Combinator::Descendant),
                    };
                    combinators.push((next_comb, compound));
                }
                let parsed_selector = ParsedSelector {
                    rule_idx,
                    specificity: total_spec,
                    rightmost,
                    combinators,
                };
                index.insert(parsed_selector);
            }
        }
        index
    }

    fn insert(&mut self, selector: ParsedSelector) {
        if let Some(id) = selector.rightmost.ids.first() {
            self.by_id.entry(id.clone()).or_default().push(selector);
        } else if let Some(cls) = selector.rightmost.classes.first() {
            self.by_class.entry(cls.clone()).or_default().push(selector);
        } else if let Some(tag) = selector.rightmost.tag.as_ref() {
            self.by_tag.entry(tag.clone()).or_default().push(selector);
        } else {
            self.fallback.push(selector);
        }
    }
}

fn split_selector_list(selector_list: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let bytes = selector_list.as_bytes();
    let mut start = 0usize;
    let mut bracket_depth = 0usize;
    let mut quote: Option<u8> = None;
    let mut escaped = false;

    for (i, &b) in bytes.iter().enumerate() {
        if let Some(q) = quote {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == q {
                quote = None;
            }
        } else if b == b'"' || b == b'\'' {
            quote = Some(b);
        } else if b == b'[' {
            bracket_depth += 1;
        } else if b == b']' {
            bracket_depth = bracket_depth.saturating_sub(1);
        } else if b == b',' && bracket_depth == 0 {
            out.push(&selector_list[start..i]);
            start = i + 1;
        }
    }
    out.push(&selector_list[start..]);
    out
}

/// Splits a complex selector into `(leading_combinator, compound_selector)` pairs, supporting
/// descendant whitespace, child (`>`), adjacent sibling (`+`), and general sibling (`~`)
/// combinators while respecting quoted strings and `[...]` attribute brackets.
fn split_combinator_parts(selector: &str) -> Option<Vec<(Option<Combinator>, &str)>> {
    let mut out: Vec<(Option<Combinator>, &str)> = Vec::new();
    let bytes = selector.as_bytes();
    let mut start: Option<usize> = None;
    let mut pending_comb: Option<Combinator> = None;
    let mut explicit_comb = false;
    let mut bracket_depth = 0usize;
    let mut quote: Option<u8> = None;
    let mut escaped = false;

    for (i, &b) in bytes.iter().enumerate() {
        if let Some(q) = quote {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == q {
                quote = None;
            }
            if start.is_none() {
                start = Some(i);
            }
        } else if b == b'"' || b == b'\'' {
            quote = Some(b);
            if start.is_none() {
                start = Some(i);
            }
        } else if b == b'[' {
            bracket_depth += 1;
            if start.is_none() {
                start = Some(i);
            }
        } else if b == b']' {
            bracket_depth = bracket_depth.saturating_sub(1);
            if start.is_none() {
                start = Some(i);
            }
        } else if bracket_depth == 0 && matches!(b, b'>' | b'+' | b'~') {
            if let Some(s) = start.take() {
                out.push((pending_comb.take(), &selector[s..i]));
                explicit_comb = false;
            }
            if out.is_empty() || explicit_comb {
                // Leading or consecutive explicit combinators are invalid.
                return None;
            }
            pending_comb = Some(match b {
                b'>' => Combinator::Child,
                b'+' => Combinator::AdjacentSibling,
                _ => Combinator::GeneralSibling,
            });
            explicit_comb = true;
        } else if bracket_depth == 0 && b.is_ascii_whitespace() {
            if let Some(s) = start.take() {
                out.push((pending_comb.take(), &selector[s..i]));
                explicit_comb = false;
                pending_comb = Some(Combinator::Descendant);
            }
        } else if start.is_none() {
            start = Some(i);
        }
    }

    if let Some(s) = start {
        out.push((pending_comb.take(), &selector[s..]));
        explicit_comb = false;
    }

    if explicit_comb {
        // Trailing combinator with no right-hand compound selector.
        return None;
    }

    Some(out)
}

pub(super) fn apply_ua_defaults(el: &ElementData, style: &mut ComputedStyle) {
    match el.tag_name.as_str() {
        "head" | "script" | "style" | "meta" | "link" | "title" | "template" | "noscript" => {
            style.display = CssDisplay::None;
        }
        "strong" | "b" => {
            style.display = CssDisplay::Inline;
            style.font_weight = 700;
        }
        "span" | "a" | "em" | "i" | "small" | "label" | "abbr" | "sub" | "sup" => {
            style.display = CssDisplay::Inline;
        }
        "h1" | "h2" | "h3" | "h4" | "h5" | "h6" => {
            style.display = CssDisplay::Block;
            style.font_weight = 700;
            style.font_size = crate::style_rules::heading_ua_font_size(&el.tag_name);
        }
        "th" => {
            style.display = CssDisplay::Block;
            style.font_weight = 700;
        }
        "button" | "select" | "textarea" | "img" => {
            style.display = CssDisplay::InlineBlock;
        }
        "input" => {
            if el
                .attr("type")
                .is_some_and(|t| t.trim().eq_ignore_ascii_case("hidden"))
            {
                style.display = CssDisplay::None;
            } else {
                style.display = CssDisplay::InlineBlock;
            }
        }
        "dialog" => {
            if el.attr("open").is_none() {
                style.display = CssDisplay::None;
            } else {
                style.display = CssDisplay::Block;
            }
        }
        "pre" | "xmp" | "plaintext" => {
            style.display = CssDisplay::Block;
            style.white_space = CssWhiteSpace::Pre;
            if style.font_family.is_none() {
                style.font_family = Some("monospace".to_owned());
            }
        }
        "code" | "kbd" | "samp" | "tt" => {
            style.display = CssDisplay::Inline;
            if style.font_family.is_none() {
                style.font_family = Some("monospace".to_owned());
            }
        }
        _ => {
            style.display = CssDisplay::Block;
        }
    }

    if el.attr("hidden").is_some() {
        style.display = CssDisplay::None;
    }
}

/// Splits a declaration value into `(clean_value, is_important)` by stripping a trailing
/// `!important` annotation (case-insensitive, allowing whitespace between `!` and `important`)
/// without heap allocation.
pub(super) fn split_important_value(value: &str) -> (&str, bool) {
    let trimmed = value.trim();
    let bytes = trimmed.as_bytes();
    const IMPORTANT: &[u8] = b"important";
    if let Some(tail_start) = bytes.len().checked_sub(IMPORTANT.len())
        && bytes
            .get(tail_start..)
            .is_some_and(|tail| tail.eq_ignore_ascii_case(IMPORTANT))
        && let Some(prefix) = trimmed.get(..tail_start)
        && let Some(before_bang) = prefix.trim_end().strip_suffix('!')
    {
        return (before_bang.trim_end(), true);
    }
    (trimmed, false)
}

/// Applies an already-trimmed CSS declaration value (with any trailing `!important` already
/// stripped by [`split_important_value`]) onto `style`.
pub(super) fn apply_css_declaration(
    prop: &str,
    val: &str,
    style: &mut ComputedStyle,
    parent_font_size_px: f32,
    root_font_size_px: f32,
    parent_font_weight: u16,
) {
    match prop {
        "display" => {
            if let Some(d) = CssDisplay::parse(val) {
                style.display = d;
            }
        }
        "visibility" => {
            let lower = val.to_ascii_lowercase();
            if lower == "hidden" || lower == "collapse" {
                style.visibility_hidden = true;
            } else if lower == "visible" {
                style.visibility_hidden = false;
            }
        }
        "white-space" => {
            if let Some(ws) = CssWhiteSpace::parse(val) {
                style.white_space = ws;
            }
        }
        "font-family" => {
            if !val.is_empty() {
                style.font_family = Some(val.to_owned());
            }
        }
        "width" => {
            if let Some(px) = parse_css_length_px(val, parent_font_size_px, root_font_size_px) {
                style.width_px = Some(px);
            }
        }
        "height" => {
            if let Some(px) = parse_css_length_px(val, parent_font_size_px, root_font_size_px) {
                style.height_px = Some(px);
            }
        }
        "flex-direction" => {
            style.flex_direction_row = !val.to_ascii_lowercase().starts_with("column");
        }
        "position" => {
            if let Some(pos) = super::CssPosition::parse(val) {
                style.position = pos;
            }
        }
        "top" => {
            if val.eq_ignore_ascii_case("auto") {
                style.top_px = None;
            } else if let Some(px) =
                parse_css_length_px(val, parent_font_size_px, root_font_size_px)
            {
                style.top_px = Some(px);
            }
        }
        "right" => {
            if val.eq_ignore_ascii_case("auto") {
                style.right_px = None;
            } else if let Some(px) =
                parse_css_length_px(val, parent_font_size_px, root_font_size_px)
            {
                style.right_px = Some(px);
            }
        }
        "bottom" => {
            if val.eq_ignore_ascii_case("auto") {
                style.bottom_px = None;
            } else if let Some(px) =
                parse_css_length_px(val, parent_font_size_px, root_font_size_px)
            {
                style.bottom_px = Some(px);
            }
        }
        "left" => {
            if val.eq_ignore_ascii_case("auto") {
                style.left_px = None;
            } else if let Some(px) =
                parse_css_length_px(val, parent_font_size_px, root_font_size_px)
            {
                style.left_px = Some(px);
            }
        }
        "gap" => {
            let tokens = split_css_value_tokens(val);
            if let Some(first) = tokens.first()
                && let Some(row_px) =
                    parse_css_length_px(first, parent_font_size_px, root_font_size_px)
            {
                style.gap_px = row_px;
                style.row_gap_px = Some(row_px);
                if let Some(second) = tokens.get(1)
                    && let Some(col_px) =
                        parse_css_length_px(second, parent_font_size_px, root_font_size_px)
                {
                    style.column_gap_px = Some(col_px);
                } else {
                    style.column_gap_px = Some(row_px);
                }
            }
        }
        "row-gap" | "grid-row-gap" => {
            if let Some(px) = parse_css_length_px(val, parent_font_size_px, root_font_size_px) {
                style.row_gap_px = Some(px);
            }
        }
        "column-gap" | "grid-column-gap" => {
            if let Some(px) = parse_css_length_px(val, parent_font_size_px, root_font_size_px) {
                style.column_gap_px = Some(px);
            }
        }
        "grid-template-columns" => {
            if val.eq_ignore_ascii_case("none") {
                style.grid_template_columns = None;
            } else if !val.is_empty() {
                style.grid_template_columns = Some(val.to_owned());
            }
        }
        "padding" => {
            let parsed: Vec<f32> = split_css_value_tokens(val)
                .into_iter()
                .filter_map(|t| parse_css_length_px(t, parent_font_size_px, root_font_size_px))
                .collect();
            if let Some((top, right, bottom, left)) = expand_box_shorthand(&parsed) {
                style.padding_px = top;
                style.padding_top_px = Some(top);
                style.padding_right_px = Some(right);
                style.padding_bottom_px = Some(bottom);
                style.padding_left_px = Some(left);
            }
        }
        "padding-top" => {
            if let Some(px) = parse_css_length_px(val, parent_font_size_px, root_font_size_px) {
                style.padding_top_px = Some(px);
            }
        }
        "padding-right" => {
            if let Some(px) = parse_css_length_px(val, parent_font_size_px, root_font_size_px) {
                style.padding_right_px = Some(px);
            }
        }
        "padding-bottom" => {
            if let Some(px) = parse_css_length_px(val, parent_font_size_px, root_font_size_px) {
                style.padding_bottom_px = Some(px);
            }
        }
        "padding-left" => {
            if let Some(px) = parse_css_length_px(val, parent_font_size_px, root_font_size_px) {
                style.padding_left_px = Some(px);
            }
        }
        "margin" => {
            let parsed: Vec<f32> = split_css_value_tokens(val)
                .into_iter()
                .filter_map(|t| parse_css_length_px(t, parent_font_size_px, root_font_size_px))
                .collect();
            if let Some((top, right, bottom, left)) = expand_box_shorthand(&parsed) {
                style.margin_px = top;
                style.margin_top_px = Some(top);
                style.margin_right_px = Some(right);
                style.margin_bottom_px = Some(bottom);
                style.margin_left_px = Some(left);
            }
        }
        "margin-top" => {
            if let Some(px) = parse_css_length_px(val, parent_font_size_px, root_font_size_px) {
                style.margin_top_px = Some(px);
            }
        }
        "margin-right" => {
            if let Some(px) = parse_css_length_px(val, parent_font_size_px, root_font_size_px) {
                style.margin_right_px = Some(px);
            }
        }
        "margin-bottom" => {
            if let Some(px) = parse_css_length_px(val, parent_font_size_px, root_font_size_px) {
                style.margin_bottom_px = Some(px);
            }
        }
        "margin-left" => {
            if let Some(px) = parse_css_length_px(val, parent_font_size_px, root_font_size_px) {
                style.margin_left_px = Some(px);
            }
        }
        "color" => {
            if let Some(rgba) = parse_css_color(val) {
                style.color = Some(rgba);
            }
        }
        "background-color" => {
            if let Some(rgba) = parse_css_color(val) {
                style.background_color = Some(rgba);
            }
        }
        "background" => {
            if let Some(rgba) = parse_background_shorthand_color(val) {
                style.background_color = Some(rgba);
            }
        }
        "border-color" => {
            if let Some(first) = split_css_value_tokens(val).into_iter().next()
                && let Some(rgba) = parse_css_color(first)
            {
                style.border_color = Some(rgba);
            }
        }
        "border-width" => {
            if let Some(w) = parse_border_width_px(val, parent_font_size_px, root_font_size_px) {
                style.border_width = w;
            }
        }
        "border" => {
            let (width, color, saw_none) =
                parse_border_shorthand(val, parent_font_size_px, root_font_size_px);
            if saw_none {
                style.border_width = 0.0;
                style.border_color = None;
            } else {
                if let Some(w) = width {
                    style.border_width = w;
                }
                if let Some(c) = color {
                    style.border_color = Some(c);
                }
            }
        }
        "border-radius" => {
            if let Some(first) = split_css_value_tokens(val).into_iter().next()
                && let Some(px) = parse_css_length_px(first, parent_font_size_px, root_font_size_px)
            {
                style.border_radius = px.clamp(0.0, MAX_BORDER_RADIUS_PX);
            }
        }
        "font-size" => {
            if let Some(px) = parse_css_length_px(val, parent_font_size_px, root_font_size_px) {
                style.font_size = Some(px.clamp(MIN_FONT_SIZE_PX, MAX_FONT_SIZE_PX));
            }
        }
        "font-weight" => {
            if let Some(w) = parse_font_weight(val, parent_font_weight) {
                style.font_weight = w;
            }
        }
        "text-align" => {
            if let Some(align) = CssTextAlign::parse(val) {
                style.text_align = align;
            }
        }
        "opacity" => {
            if let Some(op) = parse_opacity(val) {
                style.opacity = op;
            }
        }
        _ => {}
    }
}

fn expand_box_shorthand(values: &[f32]) -> Option<(f32, f32, f32, f32)> {
    match values {
        [all] => Some((*all, *all, *all, *all)),
        [vert, horiz] => Some((*vert, *horiz, *vert, *horiz)),
        [top, horiz, bottom] => Some((*top, *horiz, *bottom, *horiz)),
        [top, right, bottom, left, ..] => Some((*top, *right, *bottom, *left)),
        [] => None,
    }
}

/// Converts parsed `muskitty-css-parser` declarations into normalized `(property, value)` pairs,
/// preserving `!important` markers for cascade precedence.
pub(super) fn declarations_to_pairs(decls: &[Declaration]) -> Vec<(String, String)> {
    let mut out = Vec::with_capacity(decls.len());
    for decl in decls {
        let prop = decl.name.trim().to_ascii_lowercase();
        if prop.is_empty() {
            continue;
        }
        let mut val = serialize_component_values(&decl.value);
        if val.is_empty() {
            continue;
        }
        if decl.important {
            val.push_str(" !important");
        }
        out.push((prop, val));
    }
    out
}

enum SerializeFrame<'a> {
    Value(&'a ComponentValue, usize),
    Close(char),
}

/// Serializes a slice of CSS [`ComponentValue`] items back into canonical CSS source text,
/// skipping comment tokens and preserving quoted strings, `data:` URLs, and escapes.
///
/// Uses an explicit heap-allocated traversal stack bounded by [`MAX_CSS_VALUE_NESTING_DEPTH`]
/// and [`MAX_CSS_SERIALIZED_VALUE_BYTES`] so deeply nested or oversized CSS values cannot
/// overflow the native thread stack or amplify memory.
pub(super) fn serialize_component_values(values: &[ComponentValue]) -> String {
    let mut out = String::new();
    let mut stack: Vec<SerializeFrame<'_>> = Vec::with_capacity(values.len());
    for cv in values.iter().rev() {
        stack.push(SerializeFrame::Value(cv, 0));
    }

    while let Some(frame) = stack.pop() {
        match frame {
            SerializeFrame::Close(close) => {
                push_bounded_char(&mut out, close);
            }
            SerializeFrame::Value(cv, depth) => {
                if out.len() >= MAX_CSS_SERIALIZED_VALUE_BYTES {
                    continue;
                }
                match cv {
                    ComponentValue::PreservedToken(token) => serialize_token(token, &mut out),
                    ComponentValue::Function(func) => {
                        push_bounded_str(&mut out, &func.name);
                        push_bounded_char(&mut out, '(');
                        stack.push(SerializeFrame::Close(')'));
                        if depth < MAX_CSS_VALUE_NESTING_DEPTH
                            && out.len() < MAX_CSS_SERIALIZED_VALUE_BYTES
                        {
                            let next_depth = depth + 1;
                            for arg in func.value.iter().rev() {
                                stack.push(SerializeFrame::Value(arg, next_depth));
                            }
                        }
                    }
                    ComponentValue::SimpleBlock(block) => {
                        let (open, close) = match block.kind {
                            BlockKind::Curly => ('{', '}'),
                            BlockKind::Square => ('[', ']'),
                            BlockKind::Paren => ('(', ')'),
                        };
                        push_bounded_char(&mut out, open);
                        stack.push(SerializeFrame::Close(close));
                        if depth < MAX_CSS_VALUE_NESTING_DEPTH
                            && out.len() < MAX_CSS_SERIALIZED_VALUE_BYTES
                        {
                            let next_depth = depth + 1;
                            for item in block.value.iter().rev() {
                                stack.push(SerializeFrame::Value(item, next_depth));
                            }
                        }
                    }
                }
            }
        }
    }

    out.trim().to_owned()
}

fn push_bounded_str(out: &mut String, text: &str) -> bool {
    let remaining = MAX_CSS_SERIALIZED_VALUE_BYTES.saturating_sub(out.len());
    if remaining == 0 {
        return text.is_empty();
    }
    if text.len() <= remaining {
        out.push_str(text);
        true
    } else {
        out.push_str(truncate_utf8(text, remaining));
        false
    }
}

fn push_bounded_char(out: &mut String, ch: char) -> bool {
    if out.len().saturating_add(ch.len_utf8()) <= MAX_CSS_SERIALIZED_VALUE_BYTES {
        out.push(ch);
        true
    } else {
        false
    }
}

fn push_bounded_fmt(out: &mut String, args: std::fmt::Arguments<'_>) {
    if out.len() >= MAX_CSS_SERIALIZED_VALUE_BYTES {
        return;
    }
    let prev_len = out.len();
    let _ = out.write_fmt(args);
    if out.len() > MAX_CSS_SERIALIZED_VALUE_BYTES {
        let mut end = MAX_CSS_SERIALIZED_VALUE_BYTES;
        while end > prev_len && !out.is_char_boundary(end) {
            end -= 1;
        }
        out.truncate(end);
    }
}

fn serialize_token(token: &Token, out: &mut String) {
    match token {
        Token::Ident(s) => {
            push_bounded_str(out, s);
        }
        Token::Function(name) => {
            if push_bounded_str(out, name) {
                push_bounded_char(out, '(');
            }
        }
        Token::AtKeyword(name) => {
            if push_bounded_char(out, '@') {
                push_bounded_str(out, name);
            }
        }
        Token::Hash(name, _) => {
            if push_bounded_char(out, '#') {
                push_bounded_str(out, name);
            }
        }
        Token::String(s) => {
            push_css_quoted_string(s, out);
        }
        Token::Url(u) => {
            if !push_bounded_str(out, "url(") {
                return;
            }
            if u.chars()
                .any(|c| c.is_whitespace() || matches!(c, '"' | '\'' | '(' | ')'))
            {
                push_css_quoted_string(u, out);
            } else {
                push_bounded_str(out, u);
            }
            push_bounded_char(out, ')');
        }
        Token::Delim(c) => {
            push_bounded_char(out, *c);
        }
        Token::Number(n) => {
            push_bounded_fmt(out, format_args!("{n}"));
        }
        Token::Percentage(n) => {
            push_bounded_fmt(out, format_args!("{n}%"));
        }
        Token::Dimension(n, unit) => {
            push_bounded_fmt(out, format_args!("{n}"));
            push_bounded_str(out, unit);
        }
        Token::UnicodeRange(start, end) => match (start, end) {
            (Some(s), Some(e)) if s != e => {
                push_bounded_fmt(out, format_args!("U+{s:X}-{e:X}"));
            }
            (Some(s), _) => {
                push_bounded_fmt(out, format_args!("U+{s:X}"));
            }
            _ => {}
        },
        Token::Whitespace => {
            if !out.ends_with(' ') {
                push_bounded_char(out, ' ');
            }
        }
        Token::Colon => {
            push_bounded_char(out, ':');
        }
        Token::Semicolon => {
            push_bounded_char(out, ';');
        }
        Token::Comma => {
            push_bounded_char(out, ',');
        }
        Token::OpenBracket => {
            push_bounded_char(out, '[');
        }
        Token::CloseBracket => {
            push_bounded_char(out, ']');
        }
        Token::OpenParen => {
            push_bounded_char(out, '(');
        }
        Token::CloseParen => {
            push_bounded_char(out, ')');
        }
        Token::OpenBrace => {
            push_bounded_char(out, '{');
        }
        Token::CloseBrace => {
            push_bounded_char(out, '}');
        }
        Token::Comment(_)
        | Token::BadString
        | Token::BadUrl
        | Token::Cdo
        | Token::Cdc
        | Token::Eof => {}
    }
}

fn push_css_quoted_string(s: &str, out: &mut String) {
    if !push_bounded_char(out, '"') {
        return;
    }
    for ch in s.chars() {
        let ok = match ch {
            '"' => push_bounded_str(out, "\\\""),
            '\\' => push_bounded_str(out, "\\\\"),
            '\n' => push_bounded_str(out, "\\a "),
            _ => push_bounded_char(out, ch),
        };
        if !ok {
            return;
        }
    }
    push_bounded_char(out, '"');
}

/// Serializes a qualified-rule prelude into a selector string, trimming any stray leading
/// `}` recovery tokens left over from malformed preceding CSS blocks.
pub(super) fn serialize_selector_prelude(prelude: &[ComponentValue]) -> String {
    let mut start = 0usize;
    while let Some(cv) = prelude.get(start) {
        if matches!(
            cv,
            ComponentValue::PreservedToken(
                Token::Whitespace | Token::Comment(_) | Token::CloseBrace
            )
        ) {
            start += 1;
        } else {
            break;
        }
    }
    serialize_component_values(&prelude[start..])
}

/// Clamps nested CSS delimiter depth (`(...)`, `[...]`, `{...}`) to
/// [`MAX_CSS_PARSER_NESTING_DEPTH`] before invoking `muskitty-css-parser`.
///
/// Returns [`Cow::Borrowed`] with zero allocations when the input never exceeds
/// [`MAX_CSS_PARSER_NESTING_DEPTH`]. When excessive nesting is encountered outside CSS strings,
/// comments, and backslash escapes, deeper opening/closing delimiters are replaced with ASCII
/// spaces so `muskitty-css-parser` cannot recurse deeply on the native stack while remaining
/// declarations and rules continue parsing cleanly.
pub(super) fn clamp_css_delimiter_nesting(css: &str) -> Cow<'_, str> {
    let bytes = css.as_bytes();
    let mut stack: Vec<u8> = Vec::new();
    let mut out: Option<String> = None;
    let mut chunk_start = 0usize;
    let mut i = 0usize;

    while i < bytes.len() {
        let b = bytes[i];
        match b {
            // CSS comment: `/* ... */`
            b'/' if i + 1 < bytes.len() && bytes[i + 1] == b'*' => {
                i += 2;
                while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                    i += 1;
                }
                i = if i + 1 < bytes.len() {
                    i + 2
                } else {
                    bytes.len()
                };
            }
            // CSS quoted string: `"..."` or `'...'`
            b'"' | b'\'' => {
                let quote = b;
                i += 1;
                while i < bytes.len() {
                    let sb = bytes[i];
                    if sb == b'\\' {
                        i += 1;
                        if i < bytes.len() {
                            if bytes[i] == b'\r' && i + 1 < bytes.len() && bytes[i + 1] == b'\n' {
                                i += 2;
                            } else if bytes[i] < 0x80 {
                                i += 1;
                            }
                        }
                    } else if sb == quote || matches!(sb, b'\n' | b'\r' | 0x0C) {
                        i += 1;
                        break;
                    } else {
                        i += 1;
                    }
                }
            }
            // CSS backslash escape outside strings/comments (e.g. `\(` or `\{`).
            b'\\' => {
                i += 1;
                if i < bytes.len() && bytes[i] < 0x80 {
                    i += 1;
                }
            }
            b'(' | b'[' | b'{' => {
                let expected_close = match b {
                    b'(' => b')',
                    b'[' => b']',
                    _ => b'}',
                };
                if stack.len() >= MAX_CSS_PARSER_NESTING_DEPTH {
                    let buf = out.get_or_insert_with(|| String::with_capacity(css.len()));
                    buf.push_str(&css[chunk_start..i]);
                    buf.push(' ');
                    chunk_start = i + 1;
                }
                stack.push(expected_close);
                i += 1;
            }
            b')' | b']' | b'}' => {
                if stack.last() == Some(&b) {
                    let was_clamped = stack.len() > MAX_CSS_PARSER_NESTING_DEPTH;
                    stack.pop();
                    if was_clamped {
                        let buf = out.get_or_insert_with(|| String::with_capacity(css.len()));
                        buf.push_str(&css[chunk_start..i]);
                        buf.push(' ');
                        chunk_start = i + 1;
                    }
                }
                i += 1;
            }
            _ => {
                i += 1;
            }
        }
    }

    match out {
        Some(mut buf) => {
            buf.push_str(&css[chunk_start..]);
            Cow::Owned(buf)
        }
        None => Cow::Borrowed(css),
    }
}

/// Parses CSS stylesheet text into [`CssRule`] entries using `muskitty-css-parser`
/// (ignoring `/* ... */` comments and `@` rules).
#[must_use]
pub fn parse_css_rules(css: &str) -> Vec<CssRule> {
    let css = clamp_css_delimiter_nesting(truncate_utf8(css, MAX_MEDIA_CSS_BYTES));
    let stylesheet = parse_stylesheet(&css);
    let mut rules = Vec::new();
    for rule in &stylesheet.rules {
        if let Rule::QualifiedRule(qr) = rule {
            let selector = serialize_selector_prelude(&qr.prelude);
            if selector.is_empty() {
                continue;
            }
            let declarations = declarations_to_pairs(&qr.declarations);
            if !declarations.is_empty() {
                rules.push(CssRule {
                    selector,
                    declarations,
                });
            }
        }
    }
    rules
}

/// Parses CSS stylesheet text into [`CssRule`] entries while evaluating `@media` blocks
/// against `media`.
///
/// Matching `@media` blocks participate in the returned rule list in exact CSS source order,
/// while non-matching `@media` blocks and unsupported `@`-rules are skipped.
#[must_use]
pub fn parse_stylesheet_for_media(css: &str, media: &MediaQueryContext) -> Vec<CssRule> {
    parse_stylesheet_rules_with_media(css, media)
}

/// Parses `prop: value; prop2: value2` declarations into lowercase property pairs using
/// `muskitty-css-parser`, preserving quoted strings, `data:` URLs, escapes, and `!important`.
#[must_use]
pub fn parse_css_declarations(decls: &str) -> Vec<(String, String)> {
    let decls = clamp_css_delimiter_nesting(truncate_utf8(decls, MAX_INLINE_STYLE_BYTES));
    let block = parse_a_blocks_contents(&decls);
    let mut out = Vec::new();
    for item in &block.rules {
        if let Rule::Declarations(list) = item {
            out.extend(declarations_to_pairs(list));
        }
    }
    out
}

fn strip_pseudo_classes(compound: &str) -> &str {
    let bytes = compound.as_bytes();
    let mut bracket_depth = 0usize;
    let mut quote: Option<u8> = None;
    let mut escaped = false;

    for (i, &b) in bytes.iter().enumerate() {
        if let Some(q) = quote {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == q {
                quote = None;
            }
        } else if b == b'"' || b == b'\'' {
            quote = Some(b);
        } else if b == b'[' {
            bracket_depth += 1;
        } else if b == b']' {
            bracket_depth = bracket_depth.saturating_sub(1);
        } else if b == b':' && bracket_depth == 0 {
            return compound[..i].trim();
        }
    }

    compound.trim()
}

fn unquote_attr_value(value: &str) -> String {
    if value.len() >= 2
        && ((value.starts_with('"') && value.ends_with('"'))
            || (value.starts_with('\'') && value.ends_with('\'')))
    {
        let inner = &value[1..value.len() - 1];
        let mut out = String::with_capacity(inner.len());
        let mut chars = inner.chars();
        while let Some(ch) = chars.next() {
            if ch == '\\' {
                if let Some(next) = chars.next() {
                    out.push(next);
                }
            } else {
                out.push(ch);
            }
        }
        out
    } else {
        value.to_owned()
    }
}

/// Strips CSS `/* ... */` comments using `muskitty-css-parser`'s CSS Syntax Level 3 tokenizer
/// so comment-like sequences inside quoted strings and `url(...)` tokens are preserved verbatim.
#[allow(dead_code)]
pub(super) fn strip_css_comments(css: &str) -> String {
    let tokens = tokenize(css);
    let mut out = String::with_capacity(css.len());
    for token in &tokens {
        if !matches!(token, Token::Comment(_)) {
            serialize_token(token, &mut out);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::split_important_value;

    #[test]
    fn split_important_value_handles_mixed_case_spaces_non_ascii_and_normal_values() {
        assert_eq!(split_important_value("red !important"), ("red", true));
        assert_eq!(split_important_value("red!important"), ("red", true));
        assert_eq!(
            split_important_value("  blue  !IMPORTANT  "),
            ("blue", true)
        );
        assert_eq!(
            split_important_value("1px solid #fff !   ImPoRtAnT"),
            ("1px solid #fff", true)
        );
        assert_eq!(
            split_important_value("\"café\" !IMPORTANT"),
            ("\"café\"", true)
        );
        assert_eq!(
            split_important_value("\"日本語 !important\" !  important "),
            ("\"日本語 !important\"", true)
        );
        assert_eq!(split_important_value("!important"), ("", true));
        assert_eq!(split_important_value("  !  IMPORTANT  "), ("", true));

        assert_eq!(split_important_value("red"), ("red", false));
        assert_eq!(split_important_value("  café  "), ("café", false));
        assert_eq!(split_important_value("important"), ("important", false));
        assert_eq!(split_important_value("unimportant"), ("unimportant", false));
        assert_eq!(
            split_important_value("red !important!"),
            ("red !important!", false)
        );
        assert_eq!(split_important_value(""), ("", false));
    }
}
