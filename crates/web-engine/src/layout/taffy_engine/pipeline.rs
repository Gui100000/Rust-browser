//! Iterative DOM-to-Taffy layout pipeline: pre-order traversal, bottom-up tree construction,
//! root layout computation, and snapped bounding-box collection.

use std::collections::HashMap;

use taffy::prelude::*;
use taffy::{Cache, Layout, NodeId, compute_root_layout};

use crate::dom::{CssDisplay, CssPosition, DomDocument, DomNodeData, DomNodeId, MAX_DOM_DEPTH};
use crate::semantic::BoundingBox;
use crate::style_rules::is_mixed_inline_text_block;

use super::super::{
    LayoutBoundsMap, LayoutViewport, compute_available_widths, compute_fallback_layout,
    intrinsic_size, propagate_inline_descendant_bounds, snap_bounding_box,
};
use super::style::{NodeStyleContext, build_node_style};
use super::tree::{LayoutNode, WebEngineLayoutTree};

/// Maximum DOM depth allowed before delegating to the 100% iterative fallback layout engine.
const MAX_TAFFY_LAYOUT_DEPTH: usize = 64;

pub(in crate::layout) fn compute_taffy_layout(
    doc: &DomDocument,
    viewport: LayoutViewport,
) -> LayoutBoundsMap {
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

        let node_avail_w = avail_widths.get(dom_id).copied().unwrap_or(viewport_width);
        let child_avail_w = child_avail_widths
            .get(dom_id)
            .copied()
            .unwrap_or(node_avail_w);
        let top_clearance = abs_top_clearance.get(dom_id).copied().unwrap_or(0.0);
        let item_in_grid = is_grid_item.get(dom_id).copied().unwrap_or(false);
        let is_leaf = child_indices.is_empty();

        let style = build_node_style(
            &NodeStyleContext {
                doc,
                dom_id,
                body_id,
                computed_style: &node.computed_style,
                viewport_width,
                font_scale: viewport.font_scale,
                node_avail_w,
                child_avail_w,
                top_clearance,
                item_in_grid,
                is_leaf,
            },
            &intrinsic_cache,
            &mut tree.calc_registry,
        );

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
