//! Safe `CalcRegistry` and `WebEngineLayoutTree` adapter implementing `taffy` layout traits.

use taffy::prelude::*;
use taffy::{
    Cache, CacheTree, CalcHandle, Layout, LayoutInput, LayoutOutput, LayoutPartialTree, NodeId,
    RunMode, compute_cached_layout, compute_flexbox_layout, compute_grid_layout,
    compute_hidden_layout, compute_leaf_layout, compute_oof_layout,
};

use crate::dom::{CssCalcExpr, DomDocument, DomNodeId};

use super::super::intrinsic_size;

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

pub(super) struct LayoutNode {
    pub(super) dom_id: DomNodeId,
    pub(super) style: Style,
    pub(super) is_leaf: bool,
    pub(super) node_avail_w: f32,
    pub(super) cache: Cache,
    pub(super) unrounded_layout: Layout,
    pub(super) children: Vec<usize>,
    pub(super) hoisted_children: Vec<NodeId>,
}

pub(super) struct WebEngineLayoutTree<'a> {
    doc: &'a DomDocument,
    font_scale: f32,
    pub(super) nodes: Vec<LayoutNode>,
    pub(super) calc_registry: CalcRegistry,
}

impl<'a> WebEngineLayoutTree<'a> {
    pub(super) fn new(doc: &'a DomDocument, font_scale: f32) -> Self {
        Self {
            doc,
            font_scale,
            nodes: Vec::new(),
            calc_registry: CalcRegistry::default(),
        }
    }

    pub(super) fn add_node(&mut self, node: LayoutNode) -> usize {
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

pub(super) struct ChildIter<'a>(std::slice::Iter<'a, usize>);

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
