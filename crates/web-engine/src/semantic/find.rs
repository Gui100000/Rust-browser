//! Deterministic, bounded Pure-Rust Find-in-Page text search over [`SemanticGraph`].

use std::collections::HashSet;

use serde::{Deserialize, Serialize};

use super::{BoundingBox, NodeId, SemanticGraph, SemanticNode};

/// Hard upper bound on Find-in-Page query length in Unicode scalar values.
pub const MAX_FIND_QUERY_CHARS: usize = 512;

/// Hard upper bound on Find-in-Page matches returned per query.
pub const MAX_FIND_MATCHES: usize = 1_000;

/// Maximum display snippet length in Unicode scalar values around a matched occurrence.
const MAX_SNIPPET_CHARS: usize = 120;

/// Options controlling deterministic [`SemanticGraph::find_in_page`] text search.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct FindInPageOptions {
    /// When `false` (default), search is Unicode case-insensitive.
    pub case_sensitive: bool,
    /// Maximum number of matches to collect (clamped to [`MAX_FIND_MATCHES`]).
    pub max_matches: usize,
}

impl Default for FindInPageOptions {
    fn default() -> Self {
        Self {
            case_sensitive: false,
            max_matches: MAX_FIND_MATCHES,
        }
    }
}

/// A single in-page text match located inside a [`SemanticNode`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FindInPageMatch {
    /// Identifier of the matched [`SemanticNode`].
    pub node_id: NodeId,
    /// Zero-based occurrence index within `node_id`'s searchable text.
    pub occurrence_index: usize,
    /// Optional logical layout [`BoundingBox`] of the matched node for scroll-to-match.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bounds: Option<BoundingBox>,
    /// Bounded, sanitized display excerpt surrounding the match.
    pub snippet: String,
}

/// Result of a bounded [`SemanticGraph::find_in_page`] text search.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
pub struct FindInPageResult {
    /// Sanitized, bounded query string that was searched.
    pub query: String,
    /// Whether case-sensitive matching was used.
    pub case_sensitive: bool,
    /// Matched occurrences in deterministic document order.
    pub matches: Vec<FindInPageMatch>,
    /// `true` when additional matches existed beyond the configured/hard cap.
    pub truncated: bool,
}

/// Sanitizes and bounds a raw Find-in-Page query string to at most [`MAX_FIND_QUERY_CHARS`]
/// Unicode scalar values, stripping ASCII control characters except spaces.
#[must_use]
pub fn sanitize_find_query(raw: &str) -> String {
    raw.chars()
        .filter(|c| !c.is_control() || *c == ' ')
        .take(MAX_FIND_QUERY_CHARS)
        .collect()
}

fn sanitize_snippet(text: &str) -> String {
    let mut out = String::new();
    let mut prev_space = false;
    for ch in text.chars() {
        let normalized = if ch.is_control() || ch.is_whitespace() {
            ' '
        } else {
            ch
        };
        if normalized == ' ' {
            if prev_space || out.is_empty() {
                continue;
            }
            prev_space = true;
        } else {
            prev_space = false;
        }
        out.push(normalized);
        if out.chars().count() >= MAX_SNIPPET_CHARS {
            break;
        }
    }
    out.trim_end().to_owned()
}

fn extract_bounded_snippet(haystack: &str, byte_start: usize, byte_len: usize) -> String {
    let total_len = haystack.len();
    let start_clamped = byte_start.min(total_len);
    let end_clamped = byte_start.saturating_add(byte_len).min(total_len);

    // Walk back/forward by ~40 chars on valid UTF-8 char boundaries.
    let mut slice_start = start_clamped;
    while slice_start > 0 && !haystack.is_char_boundary(slice_start) {
        slice_start -= 1;
    }
    let prefix_chars = haystack[..slice_start].chars().rev().take(40);
    let prefix_bytes: usize = prefix_chars.map(char::len_utf8).sum();
    slice_start = slice_start.saturating_sub(prefix_bytes);

    let mut slice_end = end_clamped;
    while slice_end < total_len && !haystack.is_char_boundary(slice_end) {
        slice_end += 1;
    }
    let suffix_chars = haystack[slice_end..].chars().take(40);
    let suffix_bytes: usize = suffix_chars.map(char::len_utf8).sum();
    slice_end = slice_end.saturating_add(suffix_bytes).min(total_len);

    sanitize_snippet(&haystack[slice_start..slice_end])
}

impl SemanticGraph {
    /// Performs a deterministic, bounded Pure-Rust in-page text search across visible
    /// [`SemanticNode`] entries in document order.
    #[must_use]
    pub fn find_in_page(&self, query: &str, options: FindInPageOptions) -> FindInPageResult {
        let sanitized_query = sanitize_find_query(query);
        let max_matches = options.max_matches.min(MAX_FIND_MATCHES);
        if sanitized_query.is_empty() || max_matches == 0 {
            return FindInPageResult {
                query: sanitized_query,
                case_sensitive: options.case_sensitive,
                matches: Vec::new(),
                truncated: false,
            };
        }

        let needle_lower = (!options.case_sensitive).then(|| sanitized_query.to_lowercase());
        let ordered_ids = self.document_order_node_ids();
        let has_direct_texts = !self.direct_texts.is_empty();

        let mut matches = Vec::new();
        let mut truncated = false;

        'nodes: for node_id in ordered_ids {
            let Some(node) = self.nodes.get(&node_id) else {
                continue;
            };
            if node.is_hidden() {
                continue;
            }
            let Some(searchable) = self.searchable_text_for_node(node, has_direct_texts) else {
                continue;
            };

            if options.case_sensitive {
                for (occ_idx, (byte_start, matched)) in
                    searchable.match_indices(&sanitized_query).enumerate()
                {
                    if matches.len() >= max_matches {
                        truncated = true;
                        break 'nodes;
                    }
                    matches.push(FindInPageMatch {
                        node_id,
                        occurrence_index: occ_idx,
                        bounds: node.bounds,
                        snippet: extract_bounded_snippet(searchable, byte_start, matched.len()),
                    });
                }
            } else if let Some(ref lower_needle) = needle_lower {
                let haystack_lower = searchable.to_lowercase();
                for (occ_idx, (byte_start, matched)) in
                    haystack_lower.match_indices(lower_needle).enumerate()
                {
                    if matches.len() >= max_matches {
                        truncated = true;
                        break 'nodes;
                    }
                    matches.push(FindInPageMatch {
                        node_id,
                        occurrence_index: occ_idx,
                        bounds: node.bounds,
                        snippet: extract_bounded_snippet(
                            &haystack_lower,
                            byte_start,
                            matched.len(),
                        ),
                    });
                }
            }
        }

        FindInPageResult {
            query: sanitized_query,
            case_sensitive: options.case_sensitive,
            matches,
            truncated,
        }
    }

    fn searchable_text_for_node<'a>(
        &'a self,
        node: &'a SemanticNode,
        has_direct_texts: bool,
    ) -> Option<&'a str> {
        if has_direct_texts {
            if let Some(direct) = self.direct_texts.get(&node.id)
                && !direct.is_empty()
            {
                return Some(direct.as_str());
            }
            if node.children.is_empty() && !node.text.is_empty() {
                return Some(node.text.as_str());
            }
            return None;
        }
        if !node.text.is_empty() {
            Some(node.text.as_str())
        } else {
            None
        }
    }

    fn document_order_node_ids(&self) -> Vec<NodeId> {
        let mut ordered = Vec::with_capacity(self.nodes.len());
        let mut visited = HashSet::with_capacity(self.nodes.len());
        let mut stack = Vec::new();

        if let Some(root_id) = self.root_id
            && self.nodes.contains_key(&root_id)
        {
            stack.push(root_id);
        }

        while let Some(current) = stack.pop() {
            if !visited.insert(current) {
                continue;
            }
            ordered.push(current);
            if let Some(node) = self.nodes.get(&current) {
                for &child_id in node.children.iter().rev() {
                    if !visited.contains(&child_id) && self.nodes.contains_key(&child_id) {
                        stack.push(child_id);
                    }
                }
            }
        }

        // Append any disconnected or rootless nodes in deterministic NodeId order.
        for &node_id in self.nodes.keys() {
            if visited.insert(node_id) {
                ordered.push(node_id);
            }
        }

        ordered
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::PureRustWebEngine;
    use crate::semantic::AriaRole;

    #[test]
    fn find_in_page_scans_document_order_with_case_modes_and_bounds() {
        let mut engine = PureRustWebEngine::new();
        engine.set_viewport(640, 400);
        engine.load_html(
            "https://example.org/article",
            r#"<html><body>
                <h1>Rust Browser Guide</h1>
                <p>Rust is fast. RUST is safe.</p>
                <div style="display:none">Hidden Rust text</div>
                <p aria-hidden="true">ARIA hidden Rust text</p>
                <p>Final rust section.</p>
            </body></html>"#,
        );

        let ci = engine.find_in_page("rust", FindInPageOptions::default());
        assert_eq!(ci.query, "rust");
        assert!(!ci.case_sensitive);
        assert!(!ci.truncated);
        // 1 in h1 + 2 in first p + 1 in final p = 4 visible matches (hidden nodes excluded).
        assert_eq!(ci.matches.len(), 4);
        assert!(ci.matches.iter().all(|m| m.bounds.is_some()));
        assert_eq!(ci.matches[1].occurrence_index, 0);
        assert_eq!(ci.matches[2].occurrence_index, 1);

        let cs = engine.find_in_page(
            "Rust",
            FindInPageOptions {
                case_sensitive: true,
                max_matches: MAX_FIND_MATCHES,
            },
        );
        assert!(cs.case_sensitive);
        assert_eq!(cs.matches.len(), 2);
    }

    #[test]
    fn find_in_page_respects_query_and_match_bounds_and_zero_matches() {
        let mut graph = SemanticGraph::new("https://example.org/many", "Many");
        let mut root = SemanticNode::new(NodeId(1), AriaRole::Document, "");
        for i in 2..=15 {
            let mut n = SemanticNode::new(NodeId(i), AriaRole::Paragraph, "alpha beta alpha")
                .with_bounds(BoundingBox {
                    x: 0.0,
                    y: (i as f32) * 30.0,
                    width: 200.0,
                    height: 24.0,
                });
            n.children.clear();
            root.children.push(NodeId(i));
            graph.upsert_node(n);
        }
        graph.root_id = Some(NodeId(1));
        graph.upsert_node(root);

        let capped = graph.find_in_page(
            "alpha",
            FindInPageOptions {
                case_sensitive: false,
                max_matches: 5,
            },
        );
        assert_eq!(capped.matches.len(), 5);
        assert!(capped.truncated);

        let empty = graph.find_in_page("nonexistent-token", FindInPageOptions::default());
        assert!(empty.matches.is_empty());
        assert!(!empty.truncated);

        let long_query = "a".repeat(MAX_FIND_QUERY_CHARS + 128);
        let sanitized = sanitize_find_query(&long_query);
        assert_eq!(sanitized.chars().count(), MAX_FIND_QUERY_CHARS);
    }
}
