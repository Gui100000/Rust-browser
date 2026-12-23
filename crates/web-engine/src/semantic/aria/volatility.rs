use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

use crate::semantic::SemanticNode;

/// Configurable filter excluding volatile attributes and subtrees from stability hashing.
///
/// Used by [`crate::semantic::SemanticGraph::stability_root_hash`] and [`crate::semantic::SemanticGraph::stability_root_hash_with_filter`]
/// so ticking clocks, rotating CSP nonces, dynamic inline styles, and `<canvas>` elements do not
/// perturb anti-loop circuit breakers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VolatilityFilter {
    /// Lowercase attribute names excluded from stability hashing (e.g. `style`, `nonce`,
    /// `data-timestamp`, `data-request-id`).
    pub excluded_attributes: BTreeSet<String>,
    /// Lowercase ARIA `role` attribute values whose entire subtrees are excluded (e.g. `timer`).
    pub excluded_roles: BTreeSet<String>,
    /// Lowercase HTML tag names (stored via `tag`/`data-tag` attributes) whose entire subtrees are
    /// excluded (e.g. `canvas`).
    pub excluded_tags: BTreeSet<String>,
    /// When `true`, nodes with explicit `aria-live="polite"` (and their subtrees) are excluded.
    pub exclude_polite_live_regions: bool,
    /// When `true`, CSS animation/transition utility classes are stripped from `class` attributes.
    pub exclude_animation_classes: bool,
}

impl Default for VolatilityFilter {
    fn default() -> Self {
        Self {
            excluded_attributes: ["style", "nonce", "data-timestamp", "data-request-id"]
                .into_iter()
                .map(str::to_owned)
                .collect(),
            excluded_roles: ["timer"].into_iter().map(str::to_owned).collect(),
            excluded_tags: ["canvas"].into_iter().map(str::to_owned).collect(),
            exclude_polite_live_regions: true,
            exclude_animation_classes: true,
        }
    }
}

fn contains_trimmed_ascii_lowercase(set: &BTreeSet<String>, value: &str) -> bool {
    let trimmed = value.trim();
    if !trimmed.bytes().any(|b| b.is_ascii_uppercase()) {
        return set.contains(trimmed);
    }
    let bytes = trimmed.as_bytes();
    if bytes.len() <= 128 {
        let mut buf = [0u8; 128];
        buf[..bytes.len()].copy_from_slice(bytes);
        buf[..bytes.len()].make_ascii_lowercase();
        if let Ok(lower) = std::str::from_utf8(&buf[..bytes.len()]) {
            return set.contains(lower);
        }
    }
    set.iter().any(|entry| {
        entry.len() == bytes.len()
            && entry
                .bytes()
                .zip(bytes.iter().copied())
                .all(|(e, t)| e == t.to_ascii_lowercase())
    })
}

#[inline]
fn starts_with_ignore_ascii_case(s: &str, prefix: &str) -> bool {
    s.as_bytes()
        .get(..prefix.len())
        .is_some_and(|head| head.eq_ignore_ascii_case(prefix.as_bytes()))
}

#[inline]
pub(in crate::semantic) fn is_animation_class_token(tok: &str) -> bool {
    starts_with_ignore_ascii_case(tok, "animate-")
        || starts_with_ignore_ascii_case(tok, "transition-")
        || starts_with_ignore_ascii_case(tok, "fade-")
        || tok.eq_ignore_ascii_case("animate")
        || tok.eq_ignore_ascii_case("pulse")
        || tok.eq_ignore_ascii_case("spin")
        || tok.eq_ignore_ascii_case("bounce")
}

impl VolatilityFilter {
    /// Returns `true` if the given attribute name is considered volatile under this filter.
    #[must_use]
    pub fn is_volatile_attribute(&self, name: &str) -> bool {
        contains_trimmed_ascii_lowercase(&self.excluded_attributes, name)
    }

    /// Returns `true` if `node` (and its entire subtree) should be excluded from stability hashing.
    #[must_use]
    pub fn is_volatile_node(&self, node: &SemanticNode) -> bool {
        if let Some(role_attr) = node.attributes.get("role")
            && contains_trimmed_ascii_lowercase(&self.excluded_roles, role_attr)
        {
            return true;
        }
        if let Some(tag_attr) = node
            .attributes
            .get("tag")
            .or_else(|| node.attributes.get("data-tag"))
            && contains_trimmed_ascii_lowercase(&self.excluded_tags, tag_attr)
        {
            return true;
        }
        self.exclude_polite_live_regions
            && node
                .attributes
                .get("aria-live")
                .is_some_and(|v| v.trim().eq_ignore_ascii_case("polite"))
    }

    /// Strips animation/transition class tokens from a `class` attribute value when
    /// [`Self::exclude_animation_classes`] is enabled.
    #[must_use]
    pub fn filter_class_value(&self, value: &str) -> String {
        if !self.exclude_animation_classes {
            return value.to_owned();
        }
        value
            .split_whitespace()
            .filter(|tok| !is_animation_class_token(tok))
            .collect::<Vec<_>>()
            .join(" ")
    }
}
