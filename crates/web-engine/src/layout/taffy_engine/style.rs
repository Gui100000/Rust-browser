//! CSS computed-style to `taffy::Style` mapping, length conversions, and responsive CSS Grid
//! container/item styling.

use std::collections::HashMap;

use taffy::prelude::*;
use taffy::{GridTemplateComponent, GridTemplateRepetition, RepetitionCount};

use crate::dom::{
    ComputedStyle, CssDisplay, CssLength, CssPosition, DomDocument, DomNodeData, DomNodeId,
};

use super::super::grid::{
    map_grid_auto_flow, parse_grid_area, parse_grid_placement_line, parse_grid_template_tracks,
};
use super::super::{MAX_LAYOUT_DIMENSION_PX, intrinsic_size};
use super::tree::CalcRegistry;

/// Minimum readable column width in logical CSS pixels used to responsively collapse uniform
/// multi-column CSS grids on narrow phone viewports when pages omit `auto-fit`/`auto-fill`.
const MIN_RESPONSIVE_GRID_COLUMN_PX: f32 = 180.0;

/// Narrow phone viewport threshold below which uniform flexible grids without `auto-fit` or
/// explicit child column placement collapse to prevent overlapping content.
const NARROW_PHONE_GRID_COLLAPSE_WIDTH_PX: f32 = 600.0;

/// Per-node inputs required to construct a `taffy::Style` from a DOM node's [`ComputedStyle`].
pub(super) struct NodeStyleContext<'a> {
    pub(super) doc: &'a DomDocument,
    pub(super) dom_id: DomNodeId,
    pub(super) body_id: DomNodeId,
    pub(super) computed_style: &'a ComputedStyle,
    pub(super) viewport_width: f32,
    pub(super) font_scale: f32,
    pub(super) node_avail_w: f32,
    pub(super) child_avail_w: f32,
    pub(super) top_clearance: f32,
    pub(super) item_in_grid: bool,
    pub(super) is_leaf: bool,
}

fn to_length_percentage(len: &CssLength, calc_registry: &mut CalcRegistry) -> LengthPercentage {
    match len {
        CssLength::Px(px) => LengthPercentage::length(px.clamp(0.0, MAX_LAYOUT_DIMENSION_PX)),
        CssLength::Percent(pct) => LengthPercentage::percent((pct * 0.01).max(0.0)),
        CssLength::Calc(expr) => LengthPercentage::calc(calc_registry.register(expr.clone(), true)),
    }
}

fn to_length_percentage_auto(
    len: &CssLength,
    calc_registry: &mut CalcRegistry,
    clamp_non_negative: bool,
) -> LengthPercentageAuto {
    match len {
        CssLength::Px(px) => {
            let clamped = if clamp_non_negative {
                px.clamp(0.0, MAX_LAYOUT_DIMENSION_PX)
            } else {
                px.clamp(-MAX_LAYOUT_DIMENSION_PX, MAX_LAYOUT_DIMENSION_PX)
            };
            LengthPercentageAuto::length(clamped)
        }
        CssLength::Percent(pct) => LengthPercentageAuto::percent(pct * 0.01),
        CssLength::Calc(expr) => {
            LengthPercentageAuto::calc(calc_registry.register(expr.clone(), clamp_non_negative))
        }
    }
}

fn to_dimension(len: &CssLength, calc_registry: &mut CalcRegistry) -> Dimension {
    match len {
        CssLength::Px(px) => Dimension::length(px.clamp(0.0, MAX_LAYOUT_DIMENSION_PX)),
        CssLength::Percent(pct) => Dimension::percent((pct * 0.01).max(0.0)),
        CssLength::Calc(expr) => Dimension::calc(calc_registry.register(expr.clone(), true)),
    }
}

fn has_explicit_child_column_placement(doc: &DomDocument, parent_id: DomNodeId) -> bool {
    let Some(parent) = doc.node(parent_id) else {
        return false;
    };
    parent.children.iter().any(|&cid| {
        doc.node(cid).is_some_and(|child| {
            !child.computed_style.is_hidden()
                && matches!(child.data, DomNodeData::Element(_))
                && (child.computed_style.grid_column.is_some()
                    || child.computed_style.grid_area.is_some())
        })
    })
}

fn apply_grid_container_style(
    doc: &DomDocument,
    dom_id: DomNodeId,
    cs: &ComputedStyle,
    child_avail_w: f32,
    font_scale: f32,
    calc_registry: &mut CalcRegistry,
    style: &mut Style,
) {
    let font_size = cs.font_size.unwrap_or(16.0);
    if let Some(cols_spec) = cs.grid_template_columns.as_deref() {
        let mut parsed = parse_grid_template_tracks(cols_spec, font_size, calc_registry);
        // Preserve mobile readability on narrow phone viewports when pages declare uniform
        // multi-column flexible grids without `auto-fit`/`auto-fill` or explicit column placement.
        if let Some(col_count) = parsed.uniform_flex_count
            && !parsed.has_auto_repeat
            && child_avail_w < NARROW_PHONE_GRID_COLLAPSE_WIDTH_PX
            && !has_explicit_child_column_placement(doc, dom_id)
        {
            let col_gap_px = cs
                .effective_column_gap_length()
                .resolve(child_avail_w, true);
            let min_col = (MIN_RESPONSIVE_GRID_COLUMN_PX * font_scale).max(120.0);
            let max_fitting =
                (((child_avail_w + col_gap_px) / (min_col + col_gap_px)).floor() as usize).max(1);
            if max_fitting < col_count {
                parsed.components = vec![GridTemplateComponent::Repeat(GridTemplateRepetition {
                    count: RepetitionCount::Count(max_fitting as u16),
                    tracks: vec![fr(1.0)],
                    line_names: Vec::new(),
                })];
            }
        }
        style.grid_template_columns = parsed.components;
    }
    if let Some(rows_spec) = cs.grid_template_rows.as_deref() {
        let parsed = parse_grid_template_tracks(rows_spec, font_size, calc_registry);
        style.grid_template_rows = parsed.components;
    }
    style.grid_auto_flow = map_grid_auto_flow(cs.grid_auto_flow);
}

fn apply_grid_item_placement(cs: &ComputedStyle, style: &mut Style) {
    if let Some(area_spec) = cs.grid_area.as_deref()
        && let Some((row_line, col_line)) = parse_grid_area(area_spec)
    {
        style.grid_row = row_line;
        style.grid_column = col_line;
    }
    if let Some(col_spec) = cs.grid_column.as_deref() {
        style.grid_column = parse_grid_placement_line(col_spec);
    }
    if let Some(row_spec) = cs.grid_row.as_deref() {
        style.grid_row = parse_grid_placement_line(row_spec);
    }
}

/// Builds a native `taffy::Style` for a DOM node from its computed style, layout context,
/// intrinsic size cache, and `calc()` registry.
pub(super) fn build_node_style(
    ctx: &NodeStyleContext<'_>,
    intrinsic_cache: &HashMap<(DomNodeId, u32), (f32, f32)>,
    calc_registry: &mut CalcRegistry,
) -> Style {
    let cs = ctx.computed_style;
    let (pad_t_len, pad_r_len, pad_b_len, pad_l_len) = cs.effective_padding_lengths();
    let effective_pad_t = if ctx.top_clearance > 0.0 {
        let resolved_t = pad_t_len.resolve(ctx.node_avail_w, true);
        if ctx.top_clearance > resolved_t {
            LengthPercentage::length(ctx.top_clearance)
        } else {
            to_length_percentage(&pad_t_len, calc_registry)
        }
    } else {
        to_length_percentage(&pad_t_len, calc_registry)
    };
    let (margin_t, margin_r, margin_b, margin_l) = cs.effective_margin_lengths();
    let row_gap = cs.effective_row_gap_length();
    let col_gap = cs.effective_column_gap_length();

    let flex_direction = match cs.display {
        CssDisplay::Flex if cs.flex_direction_row => FlexDirection::Row,
        CssDisplay::Inline | CssDisplay::InlineBlock => FlexDirection::Row,
        _ => FlexDirection::Column,
    };
    let flex_wrap = if flex_direction == FlexDirection::Row {
        FlexWrap::Wrap
    } else {
        FlexWrap::NoWrap
    };
    let taffy_position = match cs.position {
        CssPosition::Absolute | CssPosition::Fixed => Position::Absolute,
        CssPosition::Static | CssPosition::Relative | CssPosition::Sticky => Position::Relative,
    };
    let inset = if taffy_position == Position::Absolute {
        let (top_len, right_len, bottom_len, left_len) = cs.effective_inset_lengths();
        Rect {
            left: left_len.map_or(LengthPercentageAuto::auto(), |l| {
                to_length_percentage_auto(&l, calc_registry, false)
            }),
            right: right_len.map_or(LengthPercentageAuto::auto(), |l| {
                to_length_percentage_auto(&l, calc_registry, false)
            }),
            top: top_len.map_or(LengthPercentageAuto::auto(), |l| {
                to_length_percentage_auto(&l, calc_registry, false)
            }),
            bottom: bottom_len.map_or(LengthPercentageAuto::auto(), |l| {
                to_length_percentage_auto(&l, calc_registry, false)
            }),
        }
    } else {
        Rect::auto()
    };

    let taffy_display = match cs.display {
        CssDisplay::None => Display::None,
        CssDisplay::Grid => Display::Grid,
        _ => Display::Flex,
    };

    let mut style = Style {
        display: taffy_display,
        position: taffy_position,
        inset,
        flex_direction,
        flex_wrap,
        flex_shrink: 0.0,
        gap: Size {
            width: to_length_percentage(&col_gap, calc_registry),
            height: to_length_percentage(&row_gap, calc_registry),
        },
        padding: Rect {
            top: effective_pad_t,
            right: to_length_percentage(&pad_r_len, calc_registry),
            bottom: to_length_percentage(&pad_b_len, calc_registry),
            left: to_length_percentage(&pad_l_len, calc_registry),
        },
        margin: Rect {
            top: to_length_percentage_auto(&margin_t, calc_registry, false),
            right: to_length_percentage_auto(&margin_r, calc_registry, false),
            bottom: to_length_percentage_auto(&margin_b, calc_registry, false),
            left: to_length_percentage_auto(&margin_l, calc_registry, false),
        },
        ..Default::default()
    };

    if taffy_display == Display::Grid {
        apply_grid_container_style(
            ctx.doc,
            ctx.dom_id,
            cs,
            ctx.child_avail_w,
            ctx.font_scale,
            calc_registry,
            &mut style,
        );
    }

    if ctx.item_in_grid {
        apply_grid_item_placement(cs, &mut style);
    }

    let explicit_w = cs.effective_width();
    let explicit_h = cs.effective_height();

    if taffy_display == Display::Flex
        && flex_direction == FlexDirection::Row
        && explicit_w.is_none()
        && !ctx.item_in_grid
    {
        style.max_size.width = LengthPercentageAuto::length(ctx.node_avail_w);
    }

    if ctx.is_leaf {
        if let Some(w_len) = explicit_w {
            style.size.width = to_dimension(&w_len, calc_registry);
            if let Some(h_len) = explicit_h {
                style.size.height = to_dimension(&h_len, calc_registry);
            }
        } else if ctx.item_in_grid {
            // Leave width `auto` so Taffy stretches/places the grid item across its assigned
            // tracks, while the leaf measure callback computes wrapped height for that width.
            if let Some(h_len) = explicit_h {
                style.size.height = to_dimension(&h_len, calc_registry);
            }
        } else {
            let (w, h) = intrinsic_cache
                .get(&(ctx.dom_id, ctx.node_avail_w.to_bits()))
                .copied()
                .unwrap_or_else(|| {
                    intrinsic_size(ctx.doc, ctx.dom_id, ctx.node_avail_w, ctx.font_scale)
                });
            style.size.width = Dimension::length(w);
            style.size.height = explicit_h.as_ref().map_or(Dimension::length(h), |h_len| {
                to_dimension(h_len, calc_registry)
            });
        }
    } else {
        if let Some(w_len) = explicit_w {
            style.size.width = to_dimension(&w_len, calc_registry);
        } else if ctx.dom_id == ctx.body_id {
            style.size.width = Dimension::length(ctx.viewport_width);
        }
        if let Some(h_len) = explicit_h {
            style.size.height = to_dimension(&h_len, calc_registry);
        }
    }

    style
}
