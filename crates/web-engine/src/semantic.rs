use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

/// Stable semantic node identifier within a [`SemanticGraph`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct NodeId(pub u64);

/// Compact ARIA / semantic role for AI-native DOM representation.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AriaRole {
    Document,
    Heading,
    Paragraph,
    Link,
    Button,
    TextBox,
    CodeBlock,
    Image,
    Navigation,
    Region,
    Generic,
}

/// Logical layout bounding box used for Set-of-Mark visual grounding.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct BoundingBox {
    pub x: f32,
    pub y: f32,
    pub width: f32,
    pub height: f32,
}

/// Compact semantic node containing ARIA role, text, essential attributes, and children.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SemanticNode {
    pub id: NodeId,
    pub role: AriaRole,
    pub text: String,
    pub attributes: BTreeMap<String, String>,
    pub children: Vec<NodeId>,
    pub bounds: Option<BoundingBox>,
}

/// Incremental diff between two [`SemanticGraph`] snapshots.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SemanticDiff {
    pub previous_root_hash: u64,
    pub current_root_hash: u64,
    pub added: Vec<SemanticNode>,
    pub removed: Vec<NodeId>,
    pub modified: Vec<SemanticNode>,
}

impl SemanticDiff {
    /// Returns `true` when no semantic nodes changed between snapshots.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.added.is_empty() && self.removed.is_empty() && self.modified.is_empty()
    }
}

/// Semantic graph representation with deterministic pure-Rust Merkle hashing.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
pub struct SemanticGraph {
    pub url: String,
    pub title: String,
    pub nodes: BTreeMap<NodeId, SemanticNode>,
}

impl SemanticGraph {
    /// Creates an empty [`SemanticGraph`] for a page.
    #[must_use]
    pub fn new(url: impl Into<String>, title: impl Into<String>) -> Self {
        Self {
            url: url.into(),
            title: title.into(),
            nodes: BTreeMap::new(),
        }
    }

    /// Inserts or replaces a semantic node in the graph.
    pub fn upsert_node(&mut self, node: SemanticNode) {
        self.nodes.insert(node.id, node);
    }

    /// Computes a deterministic pure-Rust FNV-1a 64-bit hash for a single node.
    #[must_use]
    pub fn node_hash(node: &SemanticNode) -> u64 {
        let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
        fn mix(h: &mut u64, bytes: &[u8]) {
            for &b in bytes {
                *h ^= u64::from(b);
                *h = h.wrapping_mul(0x0100_0000_01b3);
            }
        }

        mix(&mut hash, &node.id.0.to_le_bytes());
        mix(&mut hash, format!("{:?}", node.role).as_bytes());
        mix(&mut hash, node.text.as_bytes());
        for (k, v) in &node.attributes {
            mix(&mut hash, k.as_bytes());
            mix(&mut hash, b"=");
            mix(&mut hash, v.as_bytes());
        }
        for child in &node.children {
            mix(&mut hash, &child.0.to_le_bytes());
        }
        hash
    }

    /// Computes a deterministic Merkle-style root hash over the entire semantic graph.
    #[must_use]
    pub fn merkle_root_hash(&self) -> u64 {
        let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
        for b in self.url.as_bytes().iter().chain(self.title.as_bytes()) {
            hash ^= u64::from(*b);
            hash = hash.wrapping_mul(0x0100_0000_01b3);
        }
        for node in self.nodes.values() {
            let nh = Self::node_hash(node);
            for b in nh.to_le_bytes() {
                hash ^= u64::from(b);
                hash = hash.wrapping_mul(0x0100_0000_01b3);
            }
        }
        hash
    }

    /// Computes an incremental [`SemanticDiff`] from `self` (previous) to `next` (current).
    #[must_use]
    pub fn diff(&self, next: &Self) -> SemanticDiff {
        let mut added = Vec::new();
        let mut removed = Vec::new();
        let mut modified = Vec::new();

        for (id, next_node) in &next.nodes {
            match self.nodes.get(id) {
                None => added.push(next_node.clone()),
                Some(prev_node) if Self::node_hash(prev_node) != Self::node_hash(next_node) => {
                    modified.push(next_node.clone());
                }
                Some(_) => {}
            }
        }

        for id in self.nodes.keys() {
            if !next.nodes.contains_key(id) {
                removed.push(*id);
            }
        }

        SemanticDiff {
            previous_root_hash: self.merkle_root_hash(),
            current_root_hash: next.merkle_root_hash(),
            added,
            removed,
            modified,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_node(id: u64, role: AriaRole, text: &str) -> SemanticNode {
        SemanticNode {
            id: NodeId(id),
            role,
            text: text.to_owned(),
            attributes: BTreeMap::new(),
            children: Vec::new(),
            bounds: Some(BoundingBox {
                x: 0.0,
                y: 0.0,
                width: 120.0,
                height: 32.0,
            }),
        }
    }

    #[test]
    fn merkle_diff_detects_added_modified_and_removed_nodes() {
        let mut prev = SemanticGraph::new("https://example.org", "Example");
        prev.upsert_node(sample_node(1, AriaRole::Heading, "Hello"));
        prev.upsert_node(sample_node(2, AriaRole::Button, "Submit"));

        let mut next = prev.clone();
        next.upsert_node(sample_node(2, AriaRole::Button, "Submitted"));
        next.upsert_node(sample_node(3, AriaRole::Paragraph, "Done"));
        next.nodes.remove(&NodeId(1));

        let diff = prev.diff(&next);
        assert_ne!(diff.previous_root_hash, diff.current_root_hash);
        assert_eq!(diff.removed, vec![NodeId(1)]);
        assert_eq!(diff.modified.len(), 1);
        assert_eq!(diff.modified[0].text, "Submitted");
        assert_eq!(diff.added.len(), 1);
        assert_eq!(diff.added[0].id, NodeId(3));
    }
}
