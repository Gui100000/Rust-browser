//! Native `taffy 0.17` layout engine wiring `Display::Grid`, `Display::Flex`, and safe
//! Pure-Rust `calc()` expression resolution via `LayoutPartialTree::resolve_calc_value`.

use std::collections::HashMap;

use taffy::prelude::*;
use taffy::{
    Cache, CacheTree, CalcHandle, GridTemplateComponent, GridTemplateRepetition, Layout,
    LayoutInput, LayoutOutput, LayoutPartialTree, NodeId, RepetitionCount, RunMode,
    compute_cached_layout, compute_flexbox_layout, compute_grid_layout, compute_hidden_layout,
    compute_leaf_layout, compute_oof_layout, compute_root_layout,
};

use crate::dom::{
    ComputedStyle, CssCalcExpr, CssDisplay, CssLength, CssPosition, DomDocument, DomNodeData,
    DomNodeId, MAX_DOM_DEPTH,
};
use crate::semantic::BoundingBox;
use crate::style_rules::is_mixed_inline_text_block;

use super::grid::{
    map_grid_auto_flow, parse_grid_area, parse_grid_placement_line, parse_grid_template_tracks,
};
use super::{
    LayoutBoundsMap, LayoutViewport, MAX_LAYOUT_DIMENSION_PX, compute_available_widths,
    compute_fallback_layout, intrinsic_size, propagate_inline_descendant_bounds, snap_bounding_box,
};

/// Maximum DOM depth allowed before delegating to the 100% iterative fallback layout engine.
const MAX_TAFFY_LAYOUT_DEPTH: usize = 64;

/// Minimum readable column width in logical CSS pixels used to responsively collapse uniform
/// multi-column CSS grids on narrow phone viewports when pages omit `auto-fit`/`auto-fill`.
const MIN_RESPONSIVE_GRID_COLUMN_PX: f32 = 180.0;

/// Narrow phone viewport threshold below which uniform flexible grids without `auto-fit` or
/// explicit child column placement collapse to prevent overlapping content.
const NARROW_PHONE_GRID_COLLAPSE_WIDTH_PX: f32 = 600.0;

/// Safe, 100% `#![forbid(unsafe_code)]` registry mapping `taffy::CalcHandle` tokens to parsed
/// [`CssCalcExpr`] expressions.
///
/// Encodes each 0-based index `idx` as `((idx as u64) + 1) << 3`, which is guaranteed non-zero
/// with its low 3 tag bits zero as required by `taffy::CompactLength`.
#[derive(Debug, Default)]
pub(crate) struct CalcRegistry {
    entries: Vec<(CssCalcExpr, bool)>,
}

impl CalcRegistry {
    /// Registers a parsed [`CssCalcExpr`] and returns a safe [`CalcHandle`] for Taffy styles.
    pub(crate) fn register(&mut self, expr: CssCalcExpr, clamp_non_negative: bool) -> CalcHandle {
        let idx = self.entries.len();
        self.entries.push((expr, clamp_non_negative));
        let bits = ((idx as u64).saturating_add(1)) << 3;
        CalcHandle::from_bits(bits)
    }

    /// Evaluates a previously registered [`CalcHandle`] against `basis` (in logical CSS pixels).
    #[must_use]
    pub(crate) fn resolve(&self, handle: CalcHandle, basis: f32) -> f32 {
        let shifted = handle.to_bits() >> 3;
        let Some(idx) = shifted.checked_sub(1).and_then(|v| usize::try_from(v).ok()) else {
            return 0.0;
        };
        let Some((expr, clamp_non_negative)) = self.entries.get(idx) else {
            return 0.0;
        };
        expr.eval(basis, *clamp_non_negative)
    }
}

struct LayoutNode {
    dom_id: DomNodeId,
    style: Style,
    is_leaf: bool,
    node_avail_w: f32,
    cache: Cache,
    unrounded_layout: Layout,
    children: Vec<usize>,
    hoisted_children: Vec<NodeId>,
}

struct WebEngineLayoutTree<'a> {
    doc: &'a DomDocument,
    font_scale: f32,
    nodes: Vec<LayoutNode>,
    calc_registry: CalcRegistry,
}

impl<'a> WebEngineLayoutTree<'a> {
    fn new(doc: &'a DomDocument, font_scale: f32) -> Self {
        Self {
            doc,
            font_scale,
            nodes: Vec::new(),
            calc_registry: CalcRegistry::default(),
        }
    }

    fn add_node(&mut self, node: LayoutNode) -> usize {
        let idx = self.nodes.len();
        self.nodes.push(node);
        idx
    }

    fn node(&self, node_id: NodeId) -> Option<&LayoutNode> {
        self.nodes.get(usize::from(node_id))
    }

    fn node_mut(&mut self, node_id: NodeId) -> Option<&mut LayoutNode> {
        self.nodes.get_mut(usize::from(node_id))
    }
}

struct ChildIter<'a>(std::slice::Iter<'a, usize>);

impl Iterator for ChildIter<'_> {
    type Item = NodeId;

    fn next(&mut self) -> Option<Self::Item> {
        self.0.next().copied().map(NodeId::from)
    }
}

impl taffy::TraversePartialTree for WebEngineLayoutTree<'_> {
    type ChildIter<'a>
        = ChildIter<'a>
    where
        Self: 'a;

    fn child_ids(&self, parent_node_id: NodeId) -> Self::ChildIter<'_> {
        let slice = self
            .node(parent_node_id)
            .map_or(&[][..], |n| n.children.as_slice());
        ChildIter(slice.iter())
    }

    fn child_count(&self, parent_node_id: NodeId) -> usize {
        self.node(parent_node_id).map_or(0, |n| n.children.len())
    }

    fn get_child_id(&self, parent_node_id: NodeId, child_index: usize) -> NodeId {
        let idx = self
            .node(parent_node_id)
            .and_then(|n| n.children.get(child_index))
            .copied()
            .unwrap_or(0);
        NodeId::from(idx)
    }
}

impl taffy::TraverseTree for WebEngineLayoutTree<'_> {}

impl LayoutPartialTree for WebEngineLayoutTree<'_> {
    type CoreContainerStyle<'a>
        = &'a Style
    where
        Self: 'a;
    type CustomIdent = String;

    fn get_core_container_style(&self, node_id: NodeId) -> Self::CoreContainerStyle<'_> {
        &self.nodes[usize::from(node_id)].style
    }

    fn set_unrounded_layout(&mut self, node_id: NodeId, layout: &Layout) {
        if let Some(node) = self.node_mut(node_id) {
            node.unrounded_layout = *layout;
        }
    }

    fn resolve_calc_value(&self, val: CalcHandle, basis: f32) -> f32 {
        self.calc_registry.resolve(val, basis)
    }

    fn compute_child_layout(&mut self, node_id: NodeId, inputs: LayoutInput) -> LayoutOutput {
        compute_cached_layout(self, node_id, inputs, |tree, node_id, inputs| {
            let Some(node) = tree.node(node_id) else {
                return LayoutOutput::HIDDEN;
            };
            let display_mode = node.style.display;
            let is_leaf = node.is_leaf || node.children.is_empty();
            let dom_id = node.dom_id;
            let node_avail_w = node.node_avail_w;

            let mut output = match (display_mode, !is_leaf) {
                (Display::None, _) => compute_hidden_layout(tree, node_id),
                (Display::Grid, true) => compute_grid_layout(tree, node_id, inputs),
                (Display::Flex, true) => compute_flexbox_layout(tree, node_id, inputs),
                (_, false) => {
                    let style = &tree.nodes[usize::from(node_id)].style;
                    let doc = tree.doc;
                    let font_scale = tree.font_scale;
                    let calc_registry = &tree.calc_registry;
                    compute_leaf_layout(
                        inputs,
                        style,
                        |val, basis| calc_registry.resolve(val, basis),
                        |known_dimensions, available_space| {
                            let avail_w =
                                known_dimensions
                                    .width
                                    .unwrap_or(match available_space.width {
                                        AvailableSpace::Definite(w) => w,
                                        AvailableSpace::MinContent => 24.0,
                                        AvailableSpace::MaxContent => node_avail_w,
                                    });
                            let (iw, ih) = intrinsic_size(doc, dom_id, avail_w, font_scale);
                            Size {
                                width: known_dimensions.width.unwrap_or(iw),
                                height: known_dimensions.height.unwrap_or(ih),
                            }
                        },
                    )
                }
                _ => compute_flexbox_layout(tree, node_id, inputs),
            };

            if inputs.run_mode == RunMode::PerformLayout {
                compute_oof_layout(tree, node_id, &mut output);
            }

            output
        })
    }
}

impl taffy::LayoutContainingBlock for WebEngineLayoutTree<'_> {
    type OofItemStyle<'a>
        = &'a Style
    where
        Self: 'a;

    fn get_oof_item_style(&self, node_id: NodeId) -> Self::OofItemStyle<'_> {
        &self.nodes[usize::from(node_id)].style
    }

    fn clear_hoisted_children(&mut self, node_id: NodeId) {
        if let Some(node) = self.node_mut(node_id) {
            node.hoisted_children.clear();
        }
    }

    fn add_hoisted_children(&mut self, node_id: NodeId, hoisted: &[NodeId]) {
        if let Some(node) = self.node_mut(node_id) {
            node.hoisted_children.extend_from_slice(hoisted);
        }
    }
}

impl CacheTree for WebEngineLayoutTree<'_> {
    fn cache_get(&self, node_id: NodeId, input: &LayoutInput) -> Option<LayoutOutput> {
        self.node(node_id).and_then(|n| n.cache.get(input))
    }

    fn cache_store(&mut self, node_id: NodeId, input: &LayoutInput, layout_output: LayoutOutput) {
        if let Some(node) = self.node_mut(node_id) {
            node.cache.store(input, layout_output);
        }
    }

    fn cache_clear(&mut self, node_id: NodeId) {
        if let Some(node) = self.node_mut(node_id) {
            node.cache.clear();
        }
    }
}

impl taffy::LayoutFlexboxContainer for WebEngineLayoutTree<'_> {
    type FlexboxContainerStyle<'a>
        = &'a Style
    where
        Self: 'a;
    type FlexboxItemStyle<'a>
        = &'a Style
    where
        Self: 'a;

    fn get_flexbox_container_style(&self, node_id: NodeId) -> Self::FlexboxContainerStyle<'_> {
        &self.nodes[usize::from(node_id)].style
    }

    fn get_flexbox_child_style(&self, child_node_id: NodeId) -> Self::FlexboxItemStyle<'_> {
        &self.nodes[usize::from(child_node_id)].style
    }
}

impl taffy::LayoutGridContainer for WebEngineLayoutTree<'_> {
    type GridContainerStyle<'a>
        = &'a Style
    where
        Self: 'a;
    type GridItemStyle<'a>
        = &'a Style
    where
        Self: 'a;

    fn get_grid_container_style(&self, node_id: NodeId) -> Self::GridContainerStyle<'_> {
        &self.nodes[usize::from(node_id)].style
    }

    fn get_grid_child_style(&self, child_node_id: NodeId) -> Self::GridItemStyle<'_> {
        &self.nodes[usize::from(child_node_id)].style
    }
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

pub(super) fn compute_taffy_layout(doc: &DomDocument, viewport: LayoutViewport) -> LayoutBoundsMap {
    let viewport_width = viewport.width as f32;

    let mut tree = WebEngineLayoutTree::new(doc, viewport.font_scale);
    let mut dom_to_tree: Vec<Option<usize>> = vec![None; doc.nodes.len()];
    let mut avail_widths: Vec<f32> = vec![viewport_width; doc.nodes.len()];
    let mut child_avail_widths: Vec<f32> = vec![viewport_width; doc.nodes.len()];
    let mut is_grid_item: Vec<bool> = vec![false; doc.nodes.len()];
    let mut abs_top_clearance: Vec<f32> = vec![0.0; doc.nodes.len()];
    let mut mixed_inline_blocks: Vec<bool> = vec![false; doc.nodes.len()];
    let mut intrinsic_cache: HashMap<(DomNodeId, u32), (f32, f32)> = HashMap::new();

    let body_id = doc.body_or_root();

    // Iterative pre-order walk to collect visible nodes up to MAX_TAFFY_LAYOUT_DEPTH,
    // then build Taffy nodes bottom-up in reverse pre-order.
    let mut visit_order: Vec<(DomNodeId, usize)> = Vec::new();
    let mut stack: Vec<(DomNodeId, usize, f32)> = vec![(body_id, 0, viewport_width)];
    while let Some((dom_id, depth, parent_avail_w)) = stack.pop() {
        if depth > MAX_TAFFY_LAYOUT_DEPTH {
            return compute_fallback_layout(doc, viewport);
        }
        let Some(node) = doc.node(dom_id) else {
            continue;
        };
        if node.computed_style.is_hidden() {
            continue;
        }
        let is_element_or_doc =
            matches!(node.data, DomNodeData::Document | DomNodeData::Element(_));
        if !is_element_or_doc {
            continue;
        }

        let (node_avail_w, child_avail_w) =
            compute_available_widths(&node.computed_style, parent_avail_w);
        if let Some(slot) = avail_widths.get_mut(dom_id) {
            *slot = node_avail_w;
        }
        if let Some(slot) = child_avail_widths.get_mut(dom_id) {
            *slot = child_avail_w;
        }

        let is_grid_container = node.computed_style.display == CssDisplay::Grid;

        // Reserve top clearance when a container has both out-of-flow top-positioned badges
        // and in-flow children so badges never collide with headings.
        let (pad_t_len, _, _, _) = node.computed_style.effective_padding_lengths();
        let pad_t = pad_t_len.resolve(node_avail_w, true);
        let mut required_top_clearance = 0.0_f32;
        let mut has_in_flow_child = false;
        for &cid in &node.children {
            let Some(cnode) = doc.node(cid) else {
                continue;
            };
            if cnode.computed_style.is_hidden() || !matches!(cnode.data, DomNodeData::Element(_)) {
                continue;
            }
            if matches!(
                cnode.computed_style.position,
                CssPosition::Absolute | CssPosition::Fixed
            ) {
                let (top_len, _, _, _) = cnode.computed_style.effective_inset_lengths();
                if let Some(top_val) = top_len {
                    let top_px = top_val.resolve(child_avail_w, false);
                    let (_, badge_h) = *intrinsic_cache
                        .entry((cid, child_avail_w.to_bits()))
                        .or_insert_with(|| {
                            intrinsic_size(doc, cid, child_avail_w, viewport.font_scale)
                        });
                    let badge_bottom = top_px + badge_h + 4.0;
                    if badge_bottom > pad_t {
                        required_top_clearance = required_top_clearance.max(badge_bottom);
                    }
                }
            } else {
                has_in_flow_child = true;
                if is_grid_container && let Some(slot) = is_grid_item.get_mut(cid) {
                    *slot = true;
                }
            }
        }
        if has_in_flow_child
            && required_top_clearance > pad_t
            && let Some(slot) = abs_top_clearance.get_mut(dom_id)
        {
            *slot = required_top_clearance;
        }

        let is_mixed_block = is_mixed_inline_text_block(doc, dom_id);
        if let Some(slot) = mixed_inline_blocks.get_mut(dom_id) {
            *slot = is_mixed_block;
        }

        visit_order.push((dom_id, depth));
        if !is_mixed_block && depth < MAX_DOM_DEPTH {
            for &child_id in node.children.iter().rev() {
                stack.push((child_id, depth + 1, child_avail_w));
            }
        }
    }

    for (dom_id, depth) in visit_order.into_iter().rev() {
        let Some(node) = doc.node(dom_id) else {
            continue;
        };

        let is_mixed_block = mixed_inline_blocks.get(dom_id).copied().unwrap_or(false);
        let mut child_indices = Vec::new();
        if !is_mixed_block && depth < MAX_DOM_DEPTH {
            for &child_id in &node.children {
                if let Some(tid) = dom_to_tree.get(child_id).copied().flatten() {
                    child_indices.push(tid);
                }
            }
        }

        let cs = &node.computed_style;
        let node_avail_w = avail_widths.get(dom_id).copied().unwrap_or(viewport_width);
        let child_avail_w = child_avail_widths
            .get(dom_id)
            .copied()
            .unwrap_or(node_avail_w);
        let (pad_t_len, pad_r_len, pad_b_len, pad_l_len) = cs.effective_padding_lengths();
        let top_clearance = abs_top_clearance.get(dom_id).copied().unwrap_or(0.0);
        let effective_pad_t = if top_clearance > 0.0 {
            let resolved_t = pad_t_len.resolve(node_avail_w, true);
            if top_clearance > resolved_t {
                LengthPercentage::length(top_clearance)
            } else {
                to_length_percentage(&pad_t_len, &mut tree.calc_registry)
            }
        } else {
            to_length_percentage(&pad_t_len, &mut tree.calc_registry)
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
                    to_length_percentage_auto(&l, &mut tree.calc_registry, false)
                }),
                right: right_len.map_or(LengthPercentageAuto::auto(), |l| {
                    to_length_percentage_auto(&l, &mut tree.calc_registry, false)
                }),
                top: top_len.map_or(LengthPercentageAuto::auto(), |l| {
                    to_length_percentage_auto(&l, &mut tree.calc_registry, false)
                }),
                bottom: bottom_len.map_or(LengthPercentageAuto::auto(), |l| {
                    to_length_percentage_auto(&l, &mut tree.calc_registry, false)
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
                width: to_length_percentage(&col_gap, &mut tree.calc_registry),
                height: to_length_percentage(&row_gap, &mut tree.calc_registry),
            },
            padding: Rect {
                top: effective_pad_t,
                right: to_length_percentage(&pad_r_len, &mut tree.calc_registry),
                bottom: to_length_percentage(&pad_b_len, &mut tree.calc_registry),
                left: to_length_percentage(&pad_l_len, &mut tree.calc_registry),
            },
            margin: Rect {
                top: to_length_percentage_auto(&margin_t, &mut tree.calc_registry, false),
                right: to_length_percentage_auto(&margin_r, &mut tree.calc_registry, false),
                bottom: to_length_percentage_auto(&margin_b, &mut tree.calc_registry, false),
                left: to_length_percentage_auto(&margin_l, &mut tree.calc_registry, false),
            },
            ..Default::default()
        };

        if taffy_display == Display::Grid {
            apply_grid_container_style(
                doc,
                dom_id,
                cs,
                child_avail_w,
                viewport.font_scale,
                &mut tree.calc_registry,
                &mut style,
            );
        }

        let item_in_grid = is_grid_item.get(dom_id).copied().unwrap_or(false);
        if item_in_grid {
            apply_grid_item_placement(cs, &mut style);
        }

        let explicit_w = cs.effective_width();
        let explicit_h = cs.effective_height();

        if taffy_display == Display::Flex
            && flex_direction == FlexDirection::Row
            && explicit_w.is_none()
            && !item_in_grid
        {
            style.max_size.width = LengthPercentageAuto::length(node_avail_w);
        }

        let is_leaf = child_indices.is_empty();
        if is_leaf {
            if let Some(w_len) = explicit_w {
                style.size.width = to_dimension(&w_len, &mut tree.calc_registry);
                if let Some(h_len) = explicit_h {
                    style.size.height = to_dimension(&h_len, &mut tree.calc_registry);
                }
            } else if item_in_grid {
                // Leave width `auto` so Taffy stretches/places the grid item across its assigned
                // tracks, while the leaf measure callback computes wrapped height for that width.
                if let Some(h_len) = explicit_h {
                    style.size.height = to_dimension(&h_len, &mut tree.calc_registry);
                }
            } else {
                let (w, h) = intrinsic_cache
                    .get(&(dom_id, node_avail_w.to_bits()))
                    .copied()
                    .unwrap_or_else(|| {
                        intrinsic_size(doc, dom_id, node_avail_w, viewport.font_scale)
                    });
                style.size.width = Dimension::length(w);
                style.size.height = explicit_h.as_ref().map_or(Dimension::length(h), |h_len| {
                    to_dimension(h_len, &mut tree.calc_registry)
                });
            }
        } else {
            if let Some(w_len) = explicit_w {
                style.size.width = to_dimension(&w_len, &mut tree.calc_registry);
            } else if dom_id == body_id {
                style.size.width = Dimension::length(viewport_width);
            }
            if let Some(h_len) = explicit_h {
                style.size.height = to_dimension(&h_len, &mut tree.calc_registry);
            }
        }

        let idx = tree.add_node(LayoutNode {
            dom_id,
            style,
            is_leaf,
            node_avail_w,
            cache: Cache::new(),
            unrounded_layout: Layout::with_order(0),
            children: child_indices,
            hoisted_children: Vec::new(),
        });
        if let Some(slot) = dom_to_tree.get_mut(dom_id) {
            *slot = Some(idx);
        }
    }

    let Some(root_idx) = dom_to_tree.get(body_id).copied().flatten() else {
        return LayoutBoundsMap::new();
    };

    let available = Size {
        width: AvailableSpace::Definite(viewport_width),
        height: AvailableSpace::MaxContent,
    };
    compute_root_layout(&mut tree, NodeId::from(root_idx), available);

    let mut bounds = LayoutBoundsMap::new();
    let mut collect_stack: Vec<(usize, f32, f32, usize)> = vec![(root_idx, 0.0, 0.0, 0)];
    while let Some((idx, offset_x, offset_y, depth)) = collect_stack.pop() {
        let Some(node) = tree.nodes.get(idx) else {
            continue;
        };
        let layout = node.unrounded_layout;
        let x = offset_x + layout.location.x;
        let y = offset_y + layout.location.y;
        let dom_id = node.dom_id;
        let snapped = snap_bounding_box(
            BoundingBox {
                x,
                y,
                width: layout.size.width,
                height: layout.size.height,
            },
            viewport.scale_factor,
        );
        bounds.insert(dom_id, snapped);
        if mixed_inline_blocks.get(dom_id).copied().unwrap_or(false) {
            propagate_inline_descendant_bounds(doc, dom_id, snapped, &mut bounds);
        }
        if depth < MAX_DOM_DEPTH {
            for &child_idx in node.children.iter().rev() {
                collect_stack.push((child_idx, x, y, depth + 1));
            }
        }
    }

    bounds
}
