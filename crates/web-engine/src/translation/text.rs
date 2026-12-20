use std::collections::HashSet;

use crate::semantic::{AriaRole, NodeId, SemanticGraph, SemanticNode};

use super::TranslationPolicy;

/// Sanitizes untrusted page text by stripping ASCII/Unicode control characters and bidirectional
/// override/isolate characters (Trojan Source defense).
///
/// When `preserve_newlines_and_tabs` is `true` (e.g. for code blocks), `\n` and `\t` are retained
/// so code indentation stays 100% intact.
#[must_use]
pub fn sanitize_untrusted_text(input: &str, preserve_newlines_and_tabs: bool) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        if is_bidi_or_format_char(ch) {
            continue;
        }
        if ch.is_control() {
            if preserve_newlines_and_tabs && matches!(ch, '\n' | '\t') {
                out.push(ch);
            }
            continue;
        }
        out.push(ch);
    }
    out
}

pub(super) const fn is_bidi_or_format_char(ch: char) -> bool {
    matches!(
        ch,
        '\u{061C}'
            | '\u{200E}'
            | '\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2066}'..='\u{2069}'
            | '\u{FEFF}'
    )
}

pub(super) fn is_code_like_node(node: &SemanticNode) -> bool {
    if node.role == AriaRole::CodeBlock {
        return true;
    }
    if let Some(tag) = node
        .attributes
        .get("tag")
        .or_else(|| node.attributes.get("data-tag"))
    {
        let lower = tag.trim().to_ascii_lowercase();
        if matches!(
            lower.as_str(),
            "code" | "pre" | "script" | "style" | "kbd" | "samp" | "var"
        ) {
            return true;
        }
    }
    false
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NodeTranslateDirective {
    Yes,
    No,
    Inherit,
}

fn node_translate_directive(node: &SemanticNode) -> NodeTranslateDirective {
    if node
        .attributes
        .get("translate")
        .is_some_and(|v| v.trim().eq_ignore_ascii_case("no"))
    {
        return NodeTranslateDirective::No;
    }
    if node.attributes.get("class").is_some_and(|cls| {
        cls.split_ascii_whitespace()
            .any(|tok| tok.eq_ignore_ascii_case("notranslate"))
    }) {
        return NodeTranslateDirective::No;
    }
    if node.attributes.get("translate").is_some_and(|v| {
        let trimmed = v.trim();
        trimmed.is_empty() || trimmed.eq_ignore_ascii_case("yes")
    }) {
        return NodeTranslateDirective::Yes;
    }
    NodeTranslateDirective::Inherit
}

/// Evaluates effective HTML 3.2.6.4 translation state for `node_id` by walking up
/// [`SemanticGraph::parent_of`] with cycle protection.
pub(super) fn effective_translate_allowed(graph: &SemanticGraph, node_id: NodeId) -> bool {
    let mut visited = HashSet::new();
    let mut curr = Some(node_id);
    while let Some(id) = curr {
        if !visited.insert(id) {
            break;
        }
        if let Some(node) = graph.nodes.get(&id) {
            match node_translate_directive(node) {
                NodeTranslateDirective::No => return false,
                NodeTranslateDirective::Yes => return true,
                NodeTranslateDirective::Inherit => {}
            }
        }
        curr = graph.parent_of(id);
    }
    true
}

/// Returns `true` if `node_id` or any of its ancestors via [`SemanticGraph::parent_of`] is a
/// code-like element (`<code>`, `<pre>`, `<script>`, `<style>`, `<kbd>`, `<samp>`, `<var>`, or
/// [`AriaRole::CodeBlock`]).
pub(super) fn is_code_like_with_ancestors(graph: &SemanticGraph, node_id: NodeId) -> bool {
    let mut visited = HashSet::new();
    let mut curr = Some(node_id);
    while let Some(id) = curr {
        if !visited.insert(id) {
            break;
        }
        if let Some(node) = graph.nodes.get(&id)
            && is_code_like_node(node)
        {
            return true;
        }
        curr = graph.parent_of(id);
    }
    false
}

pub(super) fn is_node_translatable_in_graph(
    graph: &SemanticGraph,
    node_id: NodeId,
    sanitized_text: &str,
    policy: &TranslationPolicy,
) -> bool {
    let trimmed = sanitized_text.trim();
    if trimmed.is_empty() {
        return false;
    }

    // Honor standard HTML `translate="no"` / `translate="yes"` and `.notranslate` markers,
    // including ancestor inheritance via `SemanticGraph::parent_of`.
    if !effective_translate_allowed(graph, node_id) {
        return false;
    }

    if policy.preserve_code_blocks && is_code_like_with_ancestors(graph, node_id) {
        return false;
    }

    if policy.preserve_urls_and_identifiers && is_url_or_identifier(trimmed) {
        return false;
    }

    true
}

fn is_url_or_identifier(trimmed: &str) -> bool {
    // Pure numeric / punctuation / symbol strings (no alphabetic characters).
    if !trimmed.chars().any(char::is_alphabetic) {
        return true;
    }

    // Only single-token strings can be pure URLs, emails, paths, or code identifiers.
    if trimmed.chars().any(char::is_whitespace) {
        return false;
    }

    let lower = trimmed.to_ascii_lowercase();

    // Pure URLs and URIs.
    if lower.starts_with("http://")
        || lower.starts_with("https://")
        || lower.starts_with("ftp://")
        || lower.starts_with("ws://")
        || lower.starts_with("wss://")
        || lower.starts_with("file://")
        || lower.starts_with("mailto:")
        || lower.starts_with("www.")
        || lower.contains("://")
    {
        return true;
    }

    // Pure email address (`local@domain.tld`).
    if let Some((local, domain)) = trimmed.split_once('@')
        && !local.is_empty()
        && domain.contains('.')
        && !domain.starts_with('.')
        && !domain.ends_with('.')
    {
        return true;
    }

    // Pure filesystem or URL paths (e.g. `/api/v1/users`, `./src/lib.rs`, `crates/web-engine/src/lib.rs`).
    if trimmed.starts_with('/')
        || trimmed.starts_with("./")
        || trimmed.starts_with("../")
        || (trimmed.contains('/') && trimmed.is_ascii())
    {
        return true;
    }

    // Pure code/form identifiers: snake_case, scoped paths (`::`), call expressions (`()`),
    // arrows (`->`, `=>`), or camelCase/PascalCase with internal uppercase after lowercase.
    if trimmed.contains('_')
        || trimmed.contains("::")
        || trimmed.contains("->")
        || trimmed.contains("=>")
        || trimmed.contains("()")
    {
        return true;
    }

    // Detect camelCase / PascalCase (an uppercase ASCII letter immediately following a lowercase ASCII letter).
    let bytes = trimmed.as_bytes();
    bytes.is_ascii()
        && bytes
            .windows(2)
            .any(|w| w[0].is_ascii_lowercase() && w[1].is_ascii_uppercase())
}
