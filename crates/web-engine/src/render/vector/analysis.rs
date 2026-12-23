//! Single-pass O(N) iterative [`SemanticGraph`] analysis and display text selection for vector
//! scene recording.

use std::collections::HashMap;

use crate::semantic::{AriaRole, NodeId, SemanticGraph, SemanticNode};

/// Reusable flat buffers for single-pass O(N) iterative [`SemanticGraph`] analysis.
#[derive(Default)]
pub(super) struct GraphAnalysisScratch {
    id_to_idx: HashMap<NodeId, usize>,
    pub(super) hidden: Vec<bool>,
    pub(super) has_text: Vec<bool>,
    visit_state: Vec<u8>,
    pub(super) has_visible_text_descendant: Vec<bool>,
    pub(super) composed_inline: Vec<bool>,
    pub(super) suppressed: Vec<bool>,
    dfs_stack: Vec<(usize, usize)>,
    worklist: Vec<usize>,
    visited_epoch: Vec<u32>,
    epoch: u32,
    fallback_stack: Vec<usize>,
    descendant_text_indices: Vec<usize>,
}

impl GraphAnalysisScratch {
    /// Runs a single cycle-safe O(N) iterative post-order pass over `graph` to precompute
    /// per-node hidden state, visible text descendant flags, composed inline block eligibility
    /// (from [`crate::dom::NodeVisualStyle::composed_inline_block`]), and suppressed inline
    /// descendants without per-node `HashSet` allocations or child clones.
    pub(super) fn analyze<'a>(
        &mut self,
        graph: &'a SemanticGraph,
        nodes: &mut Vec<&'a SemanticNode>,
    ) {
        nodes.clear();
        nodes.extend(graph.nodes.values());
        let n = nodes.len();

        self.id_to_idx.clear();
        if self.id_to_idx.capacity() < n {
            self.id_to_idx.reserve(n - self.id_to_idx.capacity());
        }
        self.hidden.clear();
        self.has_text.clear();
        self.composed_inline.clear();
        self.worklist.clear();
        for (idx, &node) in nodes.iter().enumerate() {
            self.id_to_idx.insert(node.id, idx);
            let is_hidden = node.is_hidden();
            let has_text = !node.text.trim().is_empty();
            self.hidden.push(is_hidden);
            self.has_text.push(has_text);
            let is_composed = !is_hidden
                && !node.children.is_empty()
                && has_text
                && graph
                    .visual_style(node.id)
                    .is_some_and(|v| v.composed_inline_block);
            self.composed_inline.push(is_composed);
            if is_composed {
                self.worklist.push(idx);
            }
        }

        self.visit_state.clear();
        self.visit_state.resize(n, 0);
        self.has_visible_text_descendant.clear();
        self.has_visible_text_descendant.resize(n, false);
        self.suppressed.clear();
        self.suppressed.resize(n, false);
        self.dfs_stack.clear();

        for start in 0..n {
            if self.visit_state[start] != 0 || self.hidden[start] {
                continue;
            }
            self.visit_state[start] = 1;
            self.dfs_stack.push((start, 0));

            while let Some((u, child_pos)) = self.dfs_stack.last_mut() {
                let u = *u;
                if *child_pos < nodes[u].children.len() {
                    let child_id = nodes[u].children[*child_pos];
                    *child_pos += 1;
                    let Some(&c) = self.id_to_idx.get(&child_id) else {
                        continue;
                    };
                    if !self.hidden[c] && self.visit_state[c] == 0 {
                        self.visit_state[c] = 1;
                        self.dfs_stack.push((c, 0));
                    }
                    continue;
                }

                self.dfs_stack.pop();
                self.visit_state[u] = 2;

                let mut has_text_desc = false;
                for &child_id in &nodes[u].children {
                    let Some(&c) = self.id_to_idx.get(&child_id) else {
                        continue;
                    };
                    if c == u || self.hidden[c] {
                        continue;
                    }
                    if self.has_text[c]
                        || (self.visit_state[c] == 2 && self.has_visible_text_descendant[c])
                    {
                        has_text_desc = true;
                        break;
                    }
                }
                self.has_visible_text_descendant[u] = has_text_desc;
            }
        }

        // Expand composed inline block roots to mark all descendants suppressed in O(N).
        let mut expand_idx = 0usize;
        while expand_idx < self.worklist.len() {
            let curr = self.worklist[expand_idx];
            expand_idx += 1;
            for &child_id in &nodes[curr].children {
                let Some(&c) = self.id_to_idx.get(&child_id) else {
                    continue;
                };
                if !self.composed_inline[c] && !self.suppressed[c] {
                    self.suppressed[c] = true;
                    self.worklist.push(c);
                }
            }
        }
    }

    /// Cycle-safe fallback for synthetic [`SemanticGraph`]s without `direct_texts` metadata,
    /// reusing dense epoch markers instead of per-call `HashSet` allocations.
    fn parent_text_equals_visible_descendants(
        &mut self,
        nodes: &[&SemanticNode],
        root_idx: usize,
    ) -> bool {
        if self.visited_epoch.len() < nodes.len() {
            self.visited_epoch.resize(nodes.len(), 0);
        }
        self.epoch = self.epoch.wrapping_add(1);
        if self.epoch == 0 {
            self.visited_epoch.fill(0);
            self.epoch = 1;
        }
        let mark = self.epoch;
        self.visited_epoch[root_idx] = mark;

        self.fallback_stack.clear();
        self.descendant_text_indices.clear();
        for &child_id in nodes[root_idx].children.iter().rev() {
            if let Some(&c) = self.id_to_idx.get(&child_id) {
                self.fallback_stack.push(c);
            }
        }

        while let Some(child_idx) = self.fallback_stack.pop() {
            if self.visited_epoch[child_idx] == mark {
                continue;
            }
            self.visited_epoch[child_idx] = mark;
            if self.hidden[child_idx] {
                continue;
            }
            if self.has_text[child_idx] {
                self.descendant_text_indices.push(child_idx);
            } else {
                for &grandchild_id in nodes[child_idx].children.iter().rev() {
                    if let Some(&gc) = self.id_to_idx.get(&grandchild_id) {
                        self.fallback_stack.push(gc);
                    }
                }
            }
        }

        nodes[root_idx].text.split_whitespace().eq(self
            .descendant_text_indices
            .iter()
            .flat_map(|&idx| nodes[idx].text.split_whitespace()))
    }
}

/// Selects the display text slice to paint for `nodes[idx]`, if any.
pub(super) fn select_node_display_text<'a>(
    graph: &'a SemanticGraph,
    nodes: &[&'a SemanticNode],
    idx: usize,
    analysis: &mut GraphAnalysisScratch,
) -> Option<&'a str> {
    let node = nodes[idx];
    if node.role == AriaRole::Document {
        return None;
    }
    if node.role == AriaRole::CodeBlock
        || node.children.is_empty()
        || !analysis.has_visible_text_descendant[idx]
    {
        return Some(node.text.as_str());
    }
    if let Some(direct) = graph.direct_text(node.id) {
        return (!direct.trim().is_empty()).then_some(direct);
    }
    if !analysis.has_text[idx] || analysis.parent_text_equals_visible_descendants(nodes, idx) {
        None
    } else {
        Some(node.text.as_str())
    }
}
