use std::collections::HashMap;

use super::super::CssRule;
use super::super::selectors::{Combinator, ComplexSelector, parse_complex_selector};

#[derive(Debug, Clone)]
pub(in crate::dom) struct ParsedSelector {
    pub(in crate::dom) rule_idx: usize,
    pub(in crate::dom) complex: ComplexSelector,
}

#[derive(Debug, Default)]
pub(in crate::dom) struct SelectorIndex {
    pub(in crate::dom) by_id: HashMap<String, Vec<ParsedSelector>>,
    pub(in crate::dom) by_class: HashMap<String, Vec<ParsedSelector>>,
    pub(in crate::dom) by_tag: HashMap<String, Vec<ParsedSelector>>,
    pub(in crate::dom) fallback: Vec<ParsedSelector>,
}

impl SelectorIndex {
    pub(in crate::dom) fn build(rules: &[CssRule]) -> Self {
        let mut index = Self::default();
        for (rule_idx, rule) in rules.iter().enumerate() {
            for raw_sel in split_selector_list(&rule.selector) {
                let sel = raw_sel.trim();
                if sel.is_empty() {
                    continue;
                }
                if let Some(complex) = parse_complex_selector(sel, 0) {
                    index.insert(ParsedSelector { rule_idx, complex });
                }
            }
        }
        index
    }

    fn insert(&mut self, selector: ParsedSelector) {
        if let Some(id) = selector.complex.rightmost.ids.first() {
            self.by_id.entry(id.clone()).or_default().push(selector);
        } else if let Some(cls) = selector.complex.rightmost.classes.first() {
            self.by_class.entry(cls.clone()).or_default().push(selector);
        } else if let Some(tag) = selector.complex.rightmost.tag.as_ref() {
            self.by_tag.entry(tag.clone()).or_default().push(selector);
        } else {
            self.fallback.push(selector);
        }
    }
}

pub(in crate::dom) fn split_selector_list(selector_list: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let bytes = selector_list.as_bytes();
    let mut start = 0usize;
    let mut bracket_depth = 0usize;
    let mut paren_depth = 0usize;
    let mut quote: Option<u8> = None;
    let mut escaped = false;

    for (i, &b) in bytes.iter().enumerate() {
        if let Some(q) = quote {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == q {
                quote = None;
            }
        } else if b == b'"' || b == b'\'' {
            quote = Some(b);
        } else if b == b'[' {
            bracket_depth += 1;
        } else if b == b']' {
            bracket_depth = bracket_depth.saturating_sub(1);
        } else if b == b'(' {
            paren_depth += 1;
        } else if b == b')' {
            paren_depth = paren_depth.saturating_sub(1);
        } else if b == b',' && bracket_depth == 0 && paren_depth == 0 {
            out.push(&selector_list[start..i]);
            start = i + 1;
        }
    }
    out.push(&selector_list[start..]);
    out
}

/// Splits a complex selector into `(leading_combinator, compound_selector)` pairs, supporting
/// descendant whitespace, child (`>`), adjacent sibling (`+`), and general sibling (`~`)
/// combinators while respecting quoted strings, `[...]` attribute brackets, and `(...)`
/// functional pseudo-class arguments.
pub(in crate::dom) fn split_combinator_parts(
    selector: &str,
) -> Option<Vec<(Option<Combinator>, &str)>> {
    let mut out: Vec<(Option<Combinator>, &str)> = Vec::new();
    let bytes = selector.as_bytes();
    let mut start: Option<usize> = None;
    let mut pending_comb: Option<Combinator> = None;
    let mut explicit_comb = false;
    let mut bracket_depth = 0usize;
    let mut paren_depth = 0usize;
    let mut quote: Option<u8> = None;
    let mut escaped = false;

    for (i, &b) in bytes.iter().enumerate() {
        if let Some(q) = quote {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == q {
                quote = None;
            }
            if start.is_none() {
                start = Some(i);
            }
        } else if b == b'"' || b == b'\'' {
            quote = Some(b);
            if start.is_none() {
                start = Some(i);
            }
        } else if b == b'[' {
            bracket_depth += 1;
            if start.is_none() {
                start = Some(i);
            }
        } else if b == b']' {
            bracket_depth = bracket_depth.saturating_sub(1);
            if start.is_none() {
                start = Some(i);
            }
        } else if b == b'(' {
            paren_depth += 1;
            if start.is_none() {
                start = Some(i);
            }
        } else if b == b')' {
            paren_depth = paren_depth.saturating_sub(1);
            if start.is_none() {
                start = Some(i);
            }
        } else if bracket_depth == 0 && paren_depth == 0 && matches!(b, b'>' | b'+' | b'~') {
            if let Some(s) = start.take() {
                out.push((pending_comb.take(), &selector[s..i]));
                explicit_comb = false;
            }
            if out.is_empty() || explicit_comb {
                return None;
            }
            pending_comb = Some(match b {
                b'>' => Combinator::Child,
                b'+' => Combinator::AdjacentSibling,
                _ => Combinator::GeneralSibling,
            });
            explicit_comb = true;
        } else if bracket_depth == 0 && paren_depth == 0 && b.is_ascii_whitespace() {
            if let Some(s) = start.take() {
                out.push((pending_comb.take(), &selector[s..i]));
                explicit_comb = false;
                pending_comb = Some(Combinator::Descendant);
            }
        } else if start.is_none() {
            start = Some(i);
        }
    }

    if let Some(s) = start {
        out.push((pending_comb.take(), &selector[s..]));
        explicit_comb = false;
    }

    if explicit_comb || quote.is_some() || bracket_depth != 0 || paren_depth != 0 {
        return None;
    }

    Some(out)
}

pub(in crate::dom) fn find_matching_bracket(bytes: &[u8], open_idx: usize) -> Option<usize> {
    let mut i = open_idx + 1;
    let mut quote: Option<u8> = None;
    let mut escaped = false;
    while i < bytes.len() {
        let b = bytes[i];
        if let Some(q) = quote {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == q {
                quote = None;
            }
        } else if b == b'"' || b == b'\'' {
            quote = Some(b);
        } else if b == b']' {
            return Some(i);
        }
        i += 1;
    }
    None
}

pub(in crate::dom) fn find_matching_paren(bytes: &[u8], open_idx: usize) -> Option<usize> {
    let mut i = open_idx + 1;
    let mut depth = 1usize;
    let mut quote: Option<u8> = None;
    let mut escaped = false;
    while i < bytes.len() {
        let b = bytes[i];
        if let Some(q) = quote {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == q {
                quote = None;
            }
        } else if b == b'"' || b == b'\'' {
            quote = Some(b);
        } else if b == b'(' {
            depth += 1;
        } else if b == b')' {
            depth -= 1;
            if depth == 0 {
                return Some(i);
            }
        }
        i += 1;
    }
    None
}

pub(in crate::dom) fn unquote_attr_value(value: &str) -> String {
    if value.len() >= 2
        && ((value.starts_with('"') && value.ends_with('"'))
            || (value.starts_with('\'') && value.ends_with('\'')))
    {
        let inner = &value[1..value.len() - 1];
        let mut out = String::with_capacity(inner.len());
        let mut chars = inner.chars();
        while let Some(ch) = chars.next() {
            if ch == '\\' {
                if let Some(next) = chars.next() {
                    out.push(next);
                }
            } else {
                out.push(ch);
            }
        }
        out
    } else {
        value.to_owned()
    }
}
