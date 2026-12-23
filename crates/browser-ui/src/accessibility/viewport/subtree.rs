use std::collections::{BTreeMap, HashSet};

use browser_core::default_ui_language;
use serde::{Deserialize, Serialize};

use crate::layout::{Rect, ResponsiveLayout};

use super::super::{default_scale_factor, sanitize_finite};
use super::ViewportAccessibilityNode;

/// Projected web viewport accessibility subtree mounted under the shell's
/// `WEB_VIEWPORT_NODE_ID` host landmark.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ViewportAccessibilitySubtree {
    /// Active page URL associated with this viewport subtree.
    pub url: String,
    /// Document title exposed as the accessible name of the viewport landmark.
    pub title: String,
    /// Top-level viewport node IDs attached directly beneath the viewport host node.
    pub root_ids: Vec<u64>,
    /// All projected viewport nodes keyed by engine-local `u64` identifier.
    pub nodes: BTreeMap<u64, ViewportAccessibilityNode>,
    /// Deterministic sequential keyboard focus order of focusable, enabled, visible viewport
    /// node IDs (WCAG 2.2 SC 2.4.3).
    pub focus_order: Vec<u64>,
    /// Currently focused viewport node ID, if focus is inside the viewport.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub focused_node_id: Option<u64>,
    /// Window-coordinate content rectangle of the web viewport (`ResponsiveLayout::web_viewport_rect`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub viewport_rect: Option<Rect>,
    /// Display scale factor active when [`ViewportAccessibilityNode::window_bounds`] were computed.
    #[serde(default = "default_scale_factor")]
    pub scale_factor: f32,
    /// Current horizontal scroll offset in logical CSS pixels.
    #[serde(default)]
    pub scroll_x: f32,
    /// Current vertical scroll offset in logical CSS pixels.
    #[serde(default)]
    pub scroll_y: f32,
    /// Maximum horizontal scroll offset in logical CSS pixels.
    #[serde(default)]
    pub max_scroll_x: f32,
    /// Maximum vertical scroll offset in logical CSS pixels.
    #[serde(default)]
    pub max_scroll_y: f32,
    /// BCP 47 language tag for the viewport subtree.
    #[serde(default = "browser_core::default_ui_language")]
    pub lang: String,
}

impl Default for ViewportAccessibilitySubtree {
    fn default() -> Self {
        Self {
            url: String::new(),
            title: String::new(),
            root_ids: Vec::new(),
            nodes: BTreeMap::new(),
            focus_order: Vec::new(),
            focused_node_id: None,
            viewport_rect: None,
            scale_factor: 1.0,
            scroll_x: 0.0,
            scroll_y: 0.0,
            max_scroll_x: 0.0,
            max_scroll_y: 0.0,
            lang: default_ui_language(),
        }
    }
}

impl ViewportAccessibilitySubtree {
    /// Returns `true` when the document overflows the viewport along either axis.
    #[must_use]
    pub fn is_scrollable(&self) -> bool {
        self.max_scroll_x > 0.0 || self.max_scroll_y > 0.0
    }

    /// Recomputes window-coordinate bounding boxes for all nodes in this subtree from their
    /// `viewport_bounds` using `layout.web_viewport_rect` and `layout.scale_metrics.scale_factor`,
    /// re-clamping stored scroll offsets when viewport dimensions change.
    pub fn translate_bounds(&mut self, layout: &ResponsiveLayout) {
        let prev_rect = self.viewport_rect;
        let prev_scroll_x = sanitize_finite(self.scroll_x).max(0.0);
        let prev_scroll_y = sanitize_finite(self.scroll_y).max(0.0);
        let mut max_scroll_x = sanitize_finite(self.max_scroll_x).max(0.0);
        let mut max_scroll_y = sanitize_finite(self.max_scroll_y).max(0.0);

        if let Some(old_rect) = prev_rect
            && (old_rect.width != layout.web_viewport_rect.width
                || old_rect.height != layout.web_viewport_rect.height)
        {
            let doc_width = old_rect.width as f32 + max_scroll_x;
            let doc_height = old_rect.height as f32 + max_scroll_y;
            max_scroll_x = (doc_width - layout.web_viewport_rect.width as f32).max(0.0);
            max_scroll_y = (doc_height - layout.web_viewport_rect.height as f32).max(0.0);
        }

        let clamped_scroll_x = prev_scroll_x.min(max_scroll_x);
        let clamped_scroll_y = prev_scroll_y.min(max_scroll_y);
        let shift_x = prev_scroll_x - clamped_scroll_x;
        let shift_y = prev_scroll_y - clamped_scroll_y;

        self.max_scroll_x = max_scroll_x;
        self.max_scroll_y = max_scroll_y;
        self.scroll_x = clamped_scroll_x;
        self.scroll_y = clamped_scroll_y;
        self.viewport_rect = Some(layout.web_viewport_rect);
        self.scale_factor = sanitize_finite(layout.scale_metrics.scale_factor).max(1.0);
        for node in self.nodes.values_mut() {
            if let Some(bounds) = node.viewport_bounds.as_mut()
                && (shift_x.abs() > f32::EPSILON || shift_y.abs() > f32::EPSILON)
            {
                bounds.x = sanitize_finite(bounds.x + shift_x);
                bounds.y = sanitize_finite(bounds.y + shift_y);
            }
            node.window_bounds = node
                .viewport_bounds
                .map(|bounds| bounds.translate_to_window(layout));
        }
    }

    /// Updates the BCP 47 `lang` tag on the subtree and all projected viewport nodes.
    pub fn set_lang(&mut self, lang: impl Into<String>) {
        let lang = lang.into();
        for node in self.nodes.values_mut() {
            node.lang.clone_from(&lang);
        }
        self.lang = lang;
    }

    /// Returns the first sequentially focusable viewport node ID in focus order, if any.
    #[must_use]
    pub fn first_focusable(&self) -> Option<u64> {
        self.focus_order
            .iter()
            .copied()
            .find(|id| self.is_sequentially_focusable(*id))
    }

    /// Returns the last sequentially focusable viewport node ID in focus order, if any.
    #[must_use]
    pub fn last_focusable(&self) -> Option<u64> {
        self.focus_order
            .iter()
            .rev()
            .copied()
            .find(|id| self.is_sequentially_focusable(*id))
    }

    /// Returns the next sequentially focusable viewport node ID after `current`, or `None` when
    /// `current` is at the end of the viewport (signaling a forward boundary exit back to chrome).
    ///
    /// When `current` is a programmatically focusable node (e.g. `tabindex="-1"`) that is present
    /// in `nodes` but excluded from `focus_order`, traversal continues to the next sequentially
    /// focusable node in document order.
    #[must_use]
    pub fn next_focusable(&self, current: u64) -> Option<u64> {
        if let Some(pos) = self.focus_order.iter().position(|&id| id == current) {
            return self.focus_order[pos + 1..]
                .iter()
                .copied()
                .find(|id| self.is_sequentially_focusable(*id));
        }
        if !self.nodes.contains_key(&current) {
            return None;
        }
        let doc_order = self.document_order_ids();
        let pos = doc_order.iter().position(|&id| id == current)?;
        doc_order[pos + 1..]
            .iter()
            .copied()
            .find(|id| self.is_sequentially_focusable(*id))
    }

    /// Returns the previous sequentially focusable viewport node ID before `current`, or `None`
    /// when `current` is at the start of the viewport (signaling a backward boundary exit back to
    /// chrome).
    ///
    /// When `current` is a programmatically focusable node (e.g. `tabindex="-1"`) that is present
    /// in `nodes` but excluded from `focus_order`, traversal continues to the previous sequentially
    /// focusable node in document order.
    #[must_use]
    pub fn previous_focusable(&self, current: u64) -> Option<u64> {
        if let Some(pos) = self.focus_order.iter().position(|&id| id == current) {
            return self.focus_order[..pos]
                .iter()
                .rev()
                .copied()
                .find(|id| self.is_sequentially_focusable(*id));
        }
        if !self.nodes.contains_key(&current) {
            return None;
        }
        let doc_order = self.document_order_ids();
        let pos = doc_order.iter().position(|&id| id == current)?;
        doc_order[..pos]
            .iter()
            .rev()
            .copied()
            .find(|id| self.is_sequentially_focusable(*id))
    }

    /// Returns `true` if `node_id` exists in this subtree and can receive keyboard or programmatic
    /// focus.
    #[must_use]
    pub fn is_focusable(&self, node_id: u64) -> bool {
        self.nodes
            .get(&node_id)
            .is_some_and(ViewportAccessibilityNode::can_receive_focus)
    }

    fn is_sequentially_focusable(&self, node_id: u64) -> bool {
        self.nodes
            .get(&node_id)
            .is_some_and(ViewportAccessibilityNode::can_receive_sequential_focus)
    }

    fn document_order_ids(&self) -> Vec<u64> {
        let mut order = Vec::with_capacity(self.nodes.len());
        let mut visited = HashSet::with_capacity(self.nodes.len());
        for &root_id in &self.root_ids {
            self.collect_document_order(root_id, &mut visited, &mut order);
        }
        if self.nodes.keys().any(|id| !visited.contains(id)) {
            let mut referenced_children = HashSet::with_capacity(self.nodes.len());
            for node in self.nodes.values() {
                referenced_children.extend(node.children.iter().copied());
            }
            for &id in self.nodes.keys() {
                if !visited.contains(&id) && !referenced_children.contains(&id) {
                    self.collect_document_order(id, &mut visited, &mut order);
                }
            }
            for &id in self.nodes.keys() {
                if !visited.contains(&id) {
                    self.collect_document_order(id, &mut visited, &mut order);
                }
            }
        }
        order
    }

    fn collect_document_order(
        &self,
        start_id: u64,
        visited: &mut HashSet<u64>,
        order: &mut Vec<u64>,
    ) {
        let mut stack = vec![(start_id, false)];
        while let Some((node_id, ancestor_hidden)) = stack.pop() {
            if !visited.insert(node_id) {
                continue;
            }
            let Some(node) = self.nodes.get(&node_id) else {
                continue;
            };
            let is_hidden = ancestor_hidden || node.hidden;
            if !is_hidden {
                order.push(node_id);
            }
            for &child_id in node.children.iter().rev() {
                if !visited.contains(&child_id) {
                    stack.push((child_id, is_hidden));
                }
            }
        }
    }
}
