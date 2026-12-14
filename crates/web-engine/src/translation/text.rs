use crate::semantic::{AriaRole, SemanticNode};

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

pub(super) fn is_segment_translatable(
    node: &SemanticNode,
    sanitized_text: &str,
    policy: &TranslationPolicy,
) -> bool {
    let trimmed = sanitized_text.trim();
    if trimmed.is_empty() {
        return false;
    }

    // Honor standard HTML `translate="no"` and `.notranslate` markers.
    if node
        .attributes
        .get("translate")
        .is_some_and(|v| v.trim().eq_ignore_ascii_case("no"))
    {
        return false;
    }
    if node.attributes.get("class").is_some_and(|cls| {
        cls.split_whitespace()
            .any(|tok| tok.eq_ignore_ascii_case("notranslate"))
    }) {
        return false;
    }

    if policy.preserve_code_blocks && is_code_like_node(node) {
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
