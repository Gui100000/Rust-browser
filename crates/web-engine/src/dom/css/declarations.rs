use super::super::media_interaction::CssSafeAreaInsets;
use super::super::values::{
    CssColorValue, CssLength, MAX_BORDER_RADIUS_PX, MAX_FONT_SIZE_PX, MIN_FONT_SIZE_PX,
    is_current_color, parse_background_shorthand_color, parse_border_shorthand,
    parse_border_width_px, parse_css_color, parse_css_color_or_current,
    parse_css_length_px_with_env, parse_css_length_with_env, parse_css_signed_length_with_env,
    parse_font_weight, parse_opacity, split_css_value_tokens,
};
use super::super::{
    ComputedStyle, CssDisplay, CssGridAutoFlow, CssPosition, CssTextAlign, CssWhiteSpace,
    ElementData,
};

/// Tracks whether `background-color` or `border-color` on an element resolved to `currentColor`
/// so they can be finalized against the element's final computed foreground `color`.
#[derive(Debug, Clone, Copy, Default)]
pub(in crate::dom) struct CurrentColorFlags {
    pub(in crate::dom) background: bool,
    pub(in crate::dom) border: bool,
}

impl CurrentColorFlags {
    /// Finalizes any `currentColor` paint properties against the element's computed foreground
    /// color (falling back to CSS initial black `[0, 0, 0, 255]` if unset).
    pub(in crate::dom) fn resolve(self, style: &mut ComputedStyle) {
        let effective = style.color.unwrap_or([0, 0, 0, 255]);
        if self.background {
            style.background_color = Some(effective);
        }
        if self.border {
            style.border_color = Some(effective);
        }
    }
}

pub(in crate::dom) fn apply_ua_defaults(el: &ElementData, style: &mut ComputedStyle) {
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
pub(in crate::dom) fn split_important_value(value: &str) -> (&str, bool) {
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
#[allow(clippy::too_many_arguments)]
pub(in crate::dom) fn apply_css_declaration(
    prop: &str,
    val: &str,
    style: &mut ComputedStyle,
    parent_font_size_px: f32,
    root_font_size_px: f32,
    safe_area_insets: CssSafeAreaInsets,
    parent_font_weight: u16,
    parent_color: Option<[u8; 4]>,
    current_color_flags: &mut CurrentColorFlags,
) {
    let parse_len = |raw: &str| {
        parse_css_length_px_with_env(
            raw,
            parent_font_size_px,
            root_font_size_px,
            Some(safe_area_insets),
        )
    };
    let parse_css_len = |raw: &str| {
        parse_css_length_with_env(
            raw,
            parent_font_size_px,
            root_font_size_px,
            Some(safe_area_insets),
        )
    };
    let parse_signed_css_len = |raw: &str| {
        parse_css_signed_length_with_env(
            raw,
            parent_font_size_px,
            root_font_size_px,
            Some(safe_area_insets),
        )
    };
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
            if val.eq_ignore_ascii_case("auto") {
                style.width = None;
                style.width_px = None;
            } else if let Some(len) = parse_css_len(val) {
                style.width_px = len.as_px();
                style.width = Some(len);
            }
        }
        "height" => {
            if val.eq_ignore_ascii_case("auto") {
                style.height = None;
                style.height_px = None;
            } else if let Some(len) = parse_css_len(val) {
                style.height_px = len.as_px();
                style.height = Some(len);
            }
        }
        "flex-direction" => {
            style.flex_direction_row = !val.to_ascii_lowercase().starts_with("column");
        }
        "position" => {
            if let Some(pos) = CssPosition::parse(val) {
                style.position = pos;
            }
        }
        "top" => {
            if val.eq_ignore_ascii_case("auto") {
                style.top = None;
                style.top_px = None;
            } else if let Some(len) = parse_signed_css_len(val) {
                style.top_px = len.as_px();
                style.top = Some(len);
            }
        }
        "right" => {
            if val.eq_ignore_ascii_case("auto") {
                style.right = None;
                style.right_px = None;
            } else if let Some(len) = parse_signed_css_len(val) {
                style.right_px = len.as_px();
                style.right = Some(len);
            }
        }
        "bottom" => {
            if val.eq_ignore_ascii_case("auto") {
                style.bottom = None;
                style.bottom_px = None;
            } else if let Some(len) = parse_signed_css_len(val) {
                style.bottom_px = len.as_px();
                style.bottom = Some(len);
            }
        }
        "left" => {
            if val.eq_ignore_ascii_case("auto") {
                style.left = None;
                style.left_px = None;
            } else if let Some(len) = parse_signed_css_len(val) {
                style.left_px = len.as_px();
                style.left = Some(len);
            }
        }
        "gap" => {
            let tokens = split_css_value_tokens(val);
            if let Some(first) = tokens.first()
                && let Some(row_len) = parse_css_len(first)
            {
                if let Some(px) = row_len.as_px() {
                    style.gap_px = px;
                }
                style.row_gap_px = row_len.as_px();
                style.row_gap = Some(row_len.clone());
                if let Some(second) = tokens.get(1)
                    && let Some(col_len) = parse_css_len(second)
                {
                    style.column_gap_px = col_len.as_px();
                    style.column_gap = Some(col_len);
                } else {
                    style.column_gap_px = row_len.as_px();
                    style.column_gap = Some(row_len);
                }
            }
        }
        "row-gap" | "grid-row-gap" => {
            if let Some(len) = parse_css_len(val) {
                style.row_gap_px = len.as_px();
                style.row_gap = Some(len);
            }
        }
        "column-gap" | "grid-column-gap" => {
            if let Some(len) = parse_css_len(val) {
                style.column_gap_px = len.as_px();
                style.column_gap = Some(len);
            }
        }
        "grid-template-columns" => {
            if val.eq_ignore_ascii_case("none") {
                style.grid_template_columns = None;
            } else if !val.is_empty() {
                style.grid_template_columns = Some(val.to_owned());
            }
        }
        "grid-template-rows" => {
            if val.eq_ignore_ascii_case("none") {
                style.grid_template_rows = None;
            } else if !val.is_empty() {
                style.grid_template_rows = Some(val.to_owned());
            }
        }
        "grid-column" => {
            if val.eq_ignore_ascii_case("auto") {
                style.grid_column = None;
            } else if !val.is_empty() {
                style.grid_column = Some(val.to_owned());
            }
        }
        "grid-row" => {
            if val.eq_ignore_ascii_case("auto") {
                style.grid_row = None;
            } else if !val.is_empty() {
                style.grid_row = Some(val.to_owned());
            }
        }
        "grid-area" => {
            if val.eq_ignore_ascii_case("auto") {
                style.grid_area = None;
            } else if !val.is_empty() {
                style.grid_area = Some(val.to_owned());
            }
        }
        "grid-auto-flow" => {
            if let Some(flow) = CssGridAutoFlow::parse(val) {
                style.grid_auto_flow = Some(flow);
            }
        }
        "padding" => {
            let parsed: Vec<CssLength> = split_css_value_tokens(val)
                .into_iter()
                .filter_map(&parse_css_len)
                .collect();
            if let Some((top, right, bottom, left)) = expand_box_shorthand_len(&parsed) {
                if let Some(px) = top.as_px() {
                    style.padding_px = px;
                }
                style.padding_top_px = top.as_px();
                style.padding_right_px = right.as_px();
                style.padding_bottom_px = bottom.as_px();
                style.padding_left_px = left.as_px();
                style.padding_top = Some(top);
                style.padding_right = Some(right);
                style.padding_bottom = Some(bottom);
                style.padding_left = Some(left);
            }
        }
        "padding-top" => {
            if let Some(len) = parse_css_len(val) {
                style.padding_top_px = len.as_px();
                style.padding_top = Some(len);
            }
        }
        "padding-right" => {
            if let Some(len) = parse_css_len(val) {
                style.padding_right_px = len.as_px();
                style.padding_right = Some(len);
            }
        }
        "padding-bottom" => {
            if let Some(len) = parse_css_len(val) {
                style.padding_bottom_px = len.as_px();
                style.padding_bottom = Some(len);
            }
        }
        "padding-left" => {
            if let Some(len) = parse_css_len(val) {
                style.padding_left_px = len.as_px();
                style.padding_left = Some(len);
            }
        }
        "margin" => {
            let parsed: Vec<CssLength> = split_css_value_tokens(val)
                .into_iter()
                .filter_map(&parse_signed_css_len)
                .collect();
            if let Some((top, right, bottom, left)) = expand_box_shorthand_len(&parsed) {
                if let Some(px) = top.as_px() {
                    style.margin_px = px;
                }
                style.margin_top_px = top.as_px();
                style.margin_right_px = right.as_px();
                style.margin_bottom_px = bottom.as_px();
                style.margin_left_px = left.as_px();
                style.margin_top = Some(top);
                style.margin_right = Some(right);
                style.margin_bottom = Some(bottom);
                style.margin_left = Some(left);
            }
        }
        "margin-top" => {
            if let Some(len) = parse_signed_css_len(val) {
                style.margin_top_px = len.as_px();
                style.margin_top = Some(len);
            }
        }
        "margin-right" => {
            if let Some(len) = parse_signed_css_len(val) {
                style.margin_right_px = len.as_px();
                style.margin_right = Some(len);
            }
        }
        "margin-bottom" => {
            if let Some(len) = parse_signed_css_len(val) {
                style.margin_bottom_px = len.as_px();
                style.margin_bottom = Some(len);
            }
        }
        "margin-left" => {
            if let Some(len) = parse_signed_css_len(val) {
                style.margin_left_px = len.as_px();
                style.margin_left = Some(len);
            }
        }
        "color" => {
            if is_current_color(val) {
                style.color = parent_color;
            } else if let Some(rgba) = parse_css_color(val) {
                style.color = Some(rgba);
            }
        }
        "background-color" => match parse_css_color_or_current(val) {
            Some(CssColorValue::Rgba(rgba)) => {
                style.background_color = Some(rgba);
                current_color_flags.background = false;
            }
            Some(CssColorValue::CurrentColor) => {
                current_color_flags.background = true;
            }
            None => {}
        },
        "background" => match parse_background_shorthand_color(val) {
            Some(CssColorValue::Rgba(rgba)) => {
                style.background_color = Some(rgba);
                current_color_flags.background = false;
            }
            Some(CssColorValue::CurrentColor) => {
                current_color_flags.background = true;
            }
            None => {}
        },
        "border-color" => {
            if let Some(first) = split_css_value_tokens(val).into_iter().next() {
                match parse_css_color_or_current(first) {
                    Some(CssColorValue::Rgba(rgba)) => {
                        style.border_color = Some(rgba);
                        current_color_flags.border = false;
                    }
                    Some(CssColorValue::CurrentColor) => {
                        current_color_flags.border = true;
                    }
                    None => {}
                }
            }
        }
        "border-width" => {
            if let Some(w) = parse_border_width_px(
                val,
                parent_font_size_px,
                root_font_size_px,
                safe_area_insets,
            ) {
                style.border_width = w;
            }
        }
        "border" => {
            let (width, color, saw_none) = parse_border_shorthand(
                val,
                parent_font_size_px,
                root_font_size_px,
                safe_area_insets,
            );
            if saw_none {
                style.border_width = 0.0;
                style.border_color = None;
                current_color_flags.border = false;
            } else {
                if let Some(w) = width {
                    style.border_width = w;
                }
                match color {
                    Some(CssColorValue::Rgba(c)) => {
                        style.border_color = Some(c);
                        current_color_flags.border = false;
                    }
                    Some(CssColorValue::CurrentColor) => {
                        current_color_flags.border = true;
                    }
                    None => {}
                }
            }
        }
        "border-radius" => {
            if let Some(first) = split_css_value_tokens(val).into_iter().next()
                && let Some(px) = parse_len(first)
            {
                style.border_radius = px.clamp(0.0, MAX_BORDER_RADIUS_PX);
            }
        }
        "font-size" => {
            if let Some(px) = parse_len(val) {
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

fn expand_box_shorthand_len(
    values: &[CssLength],
) -> Option<(CssLength, CssLength, CssLength, CssLength)> {
    match values {
        [all] => Some((all.clone(), all.clone(), all.clone(), all.clone())),
        [vert, horiz] => Some((vert.clone(), horiz.clone(), vert.clone(), horiz.clone())),
        [top, horiz, bottom] => Some((top.clone(), horiz.clone(), bottom.clone(), horiz.clone())),
        [top, right, bottom, left, ..] => {
            Some((top.clone(), right.clone(), bottom.clone(), left.clone()))
        }
        [] => None,
    }
}
