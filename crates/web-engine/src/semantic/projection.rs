use std::collections::{BTreeMap, BTreeSet, HashSet};

use crate::dom::MAX_DOM_DEPTH;

use super::{AriaRole, NodeId, SemanticGraph, SemanticNode};

/// Filter & token-budget policy for extracting compact LLM-ready views of a [`SemanticGraph`].
#[derive(Debug, Clone, Default)]
pub struct TokenBudgetFilter {
    /// Approximate token cap (`~4 chars/token`); `None` means unbounded.
    pub max_tokens: Option<usize>,
    /// When `true`, retain only interactive controls and their ancestor path.
    pub interactive_only: bool,
    /// Optional whitelist of ARIA roles to retain.
    pub allowed_roles: Option<Vec<AriaRole>>,
    /// When `false`, strip non-essential attributes to save tokens.
    pub include_attributes: bool,
}

impl TokenBudgetFilter {
    /// Creates a filter capped at `max_tokens` approximate tokens.
    #[must_use]
    pub fn with_max_tokens(max_tokens: usize) -> Self {
        Self {
            max_tokens: Some(max_tokens),
            interactive_only: false,
            allowed_roles: None,
            include_attributes: true,
        }
    }
}

impl SemanticGraph {
    /// Produces a filtered / token-budgeted view of this [`SemanticGraph`] for LLM consumption.
    #[must_use]
    pub fn filtered_view(&self, filter: &TokenBudgetFilter) -> Self {
        let mut view = Self::new(self.url.clone(), self.title.clone());
        let mut used_tokens = (self.url.len() + self.title.len() + 16).div_ceil(4);
        let fallback_parents = self.parent_links.is_empty().then(|| self.parent_map());
        let parent_of = |id: NodeId| {
            self.parent_of(id)
                .or_else(|| fallback_parents.as_ref().and_then(|m| m.get(&id).copied()))
        };

        let mut matched_ids = Vec::new();
        for (&id, node) in &self.nodes {
            if filter.interactive_only && !node.role.is_interactive() {
                continue;
            }
            if let Some(ref allowed) = filter.allowed_roles
                && !allowed.contains(&node.role)
            {
                continue;
            }
            matched_ids.push(id);
        }

        for matched_id in matched_ids {
            let mut chain = Vec::new();
            let mut visited = HashSet::new();
            let mut cursor = Some(matched_id);
            while let Some(curr) = cursor {
                if chain.len() > MAX_DOM_DEPTH
                    || !visited.insert(curr)
                    || !self.nodes.contains_key(&curr)
                {
                    break;
                }
                chain.push(curr);
                if self.root_id == Some(curr) {
                    break;
                }
                cursor = parent_of(curr);
            }

            let mut pending: Vec<(NodeId, SemanticNode)> = Vec::new();
            let mut chain_cost = 0usize;
            for cid in chain.into_iter().rev() {
                if view.nodes.contains_key(&cid) {
                    continue;
                }
                if let Some(node) = self.nodes.get(&cid) {
                    let mut cloned = node.clone();
                    if !filter.include_attributes {
                        cloned.attributes.clear();
                    }
                    chain_cost = chain_cost.saturating_add(cloned.estimated_tokens());
                    pending.push((cid, cloned));
                }
            }

            if let Some(budget) = filter.max_tokens
                && used_tokens.saturating_add(chain_cost) > budget
                && !view.nodes.is_empty()
            {
                continue;
            }

            used_tokens = used_tokens.saturating_add(chain_cost);
            for (cid, cloned) in pending {
                view.nodes.insert(cid, cloned);
                if let Some(&style) = self.visual_styles.get(&cid) {
                    view.visual_styles.insert(cid, style);
                }
            }
        }

        // Prune child pointers to nodes excluded by the filter/budget.
        let retained: BTreeSet<NodeId> = view.nodes.keys().copied().collect();
        for node in view.nodes.values_mut() {
            node.children.retain(|cid| retained.contains(cid));
        }
        view.root_id = self.root_id.filter(|id| retained.contains(id));
        view.focused_id = self.focused_id.filter(|id| retained.contains(id));
        view.rebuild_hash_cache();
        view
    }

    /// Projects a compact, token-budgeted [`SemanticGraph`] by omitting hidden nodes, stripping
    /// default ARIA attributes, and pruning low-priority non-interactive subtrees when over
    /// `budget_tokens`.
    ///
    /// # Examples
    ///
    /// ```rust
    /// use web_engine::{AriaRole, AriaStates, NodeId, SemanticGraph, SemanticNode};
    ///
    /// let mut graph = SemanticGraph::new("https://example.org", "Checkout");
    /// graph.upsert_node(SemanticNode::new(NodeId(1), AriaRole::Button, "Pay Now"));
    /// graph.upsert_node(
    ///     SemanticNode::new(NodeId(2), AriaRole::Generic, "Hidden helper")
    ///         .with_aria_states(&AriaStates { hidden: true, ..AriaStates::default() }),
    /// );
    ///
    /// let compact = graph.project_compact(256);
    /// assert!(compact.nodes.contains_key(&NodeId(1)));
    /// assert!(!compact.nodes.contains_key(&NodeId(2)));
    /// ```
    #[must_use]
    pub fn project_compact(&self, budget_tokens: usize) -> Self {
        let mut view = Self::new(self.url.clone(), self.title.clone());
        if budget_tokens == 0 {
            return view;
        }

        let header_tokens = (self.url.len() + self.title.len() + 16).div_ceil(4);
        let mut used_tokens = header_tokens;

        // Rank visible nodes by semantic priority so interactive controls, live regions, and
        // landmarks are retained before low-priority static/generic subtrees.
        let mut candidates: Vec<(u8, NodeId, SemanticNode)> = self
            .nodes
            .values()
            .filter(|node| !node.is_hidden())
            .map(|node| {
                let states = node.aria_states();
                let is_focused = self.focused_id == Some(node.id) || states.focused;
                let priority = if node.role == AriaRole::Document {
                    0
                } else if is_focused || node.role.is_live_region() || !states.live.is_off() {
                    1
                } else if node.role.is_interactive() {
                    2
                } else if node.role == AriaRole::Heading
                    || node.role == AriaRole::Dialog
                    || node.role.is_landmark()
                {
                    3
                } else if node.role != AriaRole::Generic {
                    4
                } else {
                    5
                };
                let mut compact_node = node.clone();
                strip_default_aria_attrs(&mut compact_node.attributes);
                (priority, node.id, compact_node)
            })
            .collect();

        candidates.sort_by_key(|(priority, id, _)| (*priority, *id));

        for (_, id, node) in candidates {
            let cost = node.estimated_tokens();
            if used_tokens.saturating_add(cost) > budget_tokens {
                continue;
            }
            used_tokens += cost;
            view.nodes.insert(id, node);
            if let Some(&style) = self.visual_styles.get(&id) {
                view.visual_styles.insert(id, style);
            }
        }

        let retained: BTreeSet<NodeId> = view.nodes.keys().copied().collect();
        for node in view.nodes.values_mut() {
            node.children.retain(|cid| retained.contains(cid));
        }
        view.root_id = self.root_id.filter(|id| retained.contains(id));
        view.focused_id = self.focused_id.filter(|id| retained.contains(id));
        view.rebuild_hash_cache();
        view
    }
}

fn strip_default_aria_attrs(attrs: &mut BTreeMap<String, String>) {
    attrs.retain(|k, v| {
        let lower = v.trim().to_ascii_lowercase();
        !matches!(
            (k.as_str(), lower.as_str()),
            ("aria-disabled", "false")
                | ("aria-focused", "false")
                | ("aria-required", "false")
                | ("aria-hidden", "false")
                | ("aria-live", "off")
        )
    });
}
