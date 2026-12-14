use std::collections::HashMap;

use super::media::{MediaQueryContext, parse_stylesheet_rules_with_media};
use super::{ComputedStyle, CssDisplay, CssRule, CssWhiteSpace, ElementData};

#[derive(Debug, Clone)]
pub(super) struct ParsedCompoundSelector {
    tag: Option<String>,
    classes: Vec<String>,
    ids: Vec<String>,
    attrs: Vec<(String, Option<String>)>,
    specificity: u32,
}

impl ParsedCompoundSelector {
    fn parse(compound: &str) -> Option<Self> {
        // Strip pseudo-classes like :hover, :first-child for static matching,
        // ignoring colons inside `[...]` attribute selectors or quoted strings.
        let base = strip_pseudo_classes(compound);
        if base.is_empty() || base == "*" {
            return Some(Self {
                tag: None,
                classes: Vec::new(),
                ids: Vec::new(),
                attrs: Vec::new(),
                specificity: 0,
            });
        }

        let mut tag = None;
        let mut classes = Vec::new();
        let mut ids = Vec::new();
        let mut attrs = Vec::new();
        let mut specificity: u32 = 0;

        let bytes = base.as_bytes();
        let mut i = 0;

        // Optional leading tag name.
        if !matches!(bytes[0], b'.' | b'#' | b'[') {
            let start = i;
            while i < bytes.len() && !matches!(bytes[i], b'.' | b'#' | b'[') {
                i += 1;
            }
            let raw_tag = &base[start..i];
            if raw_tag != "*" {
                tag = Some(raw_tag.to_ascii_lowercase());
                specificity += 1;
            }
        }

        while i < bytes.len() {
            match bytes[i] {
                b'.' => {
                    i += 1;
                    let start = i;
                    while i < bytes.len() && !matches!(bytes[i], b'.' | b'#' | b'[') {
                        i += 1;
                    }
                    classes.push(base[start..i].to_owned());
                    specificity += 10;
                }
                b'#' => {
                    i += 1;
                    let start = i;
                    while i < bytes.len() && !matches!(bytes[i], b'.' | b'#' | b'[') {
                        i += 1;
                    }
                    ids.push(base[start..i].to_owned());
                    specificity += 100;
                }
                b'[' => {
                    i += 1;
                    let start = i;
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
                            break;
                        }
                        i += 1;
                    }
                    let expr = &base[start..i];
                    if i < bytes.len() && bytes[i] == b']' {
                        i += 1;
                    }
                    if let Some((attr_name, expected)) = expr.split_once('=') {
                        let attr_name = attr_name.trim().to_ascii_lowercase();
                        let expected = unquote_attr_value(expected.trim()).to_owned();
                        attrs.push((attr_name, Some(expected)));
                    } else {
                        attrs.push((expr.trim().to_ascii_lowercase(), None));
                    }
                    specificity += 10;
                }
                _ => return None,
            }
        }

        Some(Self {
            tag,
            classes,
            ids,
            attrs,
            specificity,
        })
    }

    pub(super) fn matches_element(&self, el: &ElementData) -> bool {
        if let Some(tag) = &self.tag
            && !el.tag_name.eq_ignore_ascii_case(tag)
        {
            return false;
        }
        for id in &self.ids {
            if el.attr("id") != Some(id.as_str()) {
                return false;
            }
        }
        for cls in &self.classes {
            if !el.has_class(cls) {
                return false;
            }
        }
        for (attr_name, expected) in &self.attrs {
            match expected {
                Some(exp) => {
                    if el.attr(attr_name) != Some(exp.as_str()) {
                        return false;
                    }
                }
                None => {
                    if el.attr(attr_name).is_none() {
                        return false;
                    }
                }
            }
        }
        true
    }
}

#[derive(Debug, Clone)]
pub(super) struct ParsedSelector {
    pub(super) rule_idx: usize,
    pub(super) specificity: u32,
    pub(super) rightmost: ParsedCompoundSelector,
    pub(super) ancestors: Vec<ParsedCompoundSelector>,
}

#[derive(Debug, Default)]
pub(super) struct SelectorIndex {
    pub(super) by_id: HashMap<String, Vec<ParsedSelector>>,
    pub(super) by_class: HashMap<String, Vec<ParsedSelector>>,
    pub(super) by_tag: HashMap<String, Vec<ParsedSelector>>,
    pub(super) fallback: Vec<ParsedSelector>,
}

impl SelectorIndex {
    pub(super) fn build(rules: &[CssRule]) -> Self {
        let mut index = Self::default();
        for (rule_idx, rule) in rules.iter().enumerate() {
            for raw_sel in split_selector_list(&rule.selector) {
                let sel = raw_sel.trim();
                if sel.is_empty() {
                    continue;
                }
                let parts = split_combinator_parts(sel);
                if parts.is_empty() {
                    continue;
                }
                let mut parsed_parts = Vec::with_capacity(parts.len());
                let mut total_spec = 0u32;
                let mut valid = true;
                for part in parts {
                    if let Some(parsed) = ParsedCompoundSelector::parse(part) {
                        total_spec += parsed.specificity;
                        parsed_parts.push(parsed);
                    } else {
                        valid = false;
                        break;
                    }
                }
                if !valid {
                    continue;
                }
                let Some(rightmost) = parsed_parts.pop() else {
                    continue;
                };
                let parsed_selector = ParsedSelector {
                    rule_idx,
                    specificity: total_spec,
                    rightmost,
                    ancestors: parsed_parts,
                };
                index.insert(parsed_selector);
            }
        }
        index
    }

    fn insert(&mut self, selector: ParsedSelector) {
        if let Some(id) = selector.rightmost.ids.first() {
            self.by_id.entry(id.clone()).or_default().push(selector);
        } else if let Some(cls) = selector.rightmost.classes.first() {
            self.by_class.entry(cls.clone()).or_default().push(selector);
        } else if let Some(tag) = selector.rightmost.tag.as_ref() {
            self.by_tag.entry(tag.clone()).or_default().push(selector);
        } else {
            self.fallback.push(selector);
        }
    }
}

fn split_selector_list(selector_list: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let bytes = selector_list.as_bytes();
    let mut start = 0usize;
    let mut bracket_depth = 0usize;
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
        } else if b == b',' && bracket_depth == 0 {
            out.push(&selector_list[start..i]);
            start = i + 1;
        }
    }
    out.push(&selector_list[start..]);
    out
}

fn split_combinator_parts(selector: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let bytes = selector.as_bytes();
    let mut start: Option<usize> = None;
    let mut bracket_depth = 0usize;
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
        } else if bracket_depth == 0 && b.is_ascii_whitespace() {
            if let Some(s) = start.take() {
                let part = &selector[s..i];
                if part != ">" {
                    out.push(part);
                }
            }
        } else if start.is_none() {
            start = Some(i);
        }
    }

    if let Some(s) = start {
        let part = &selector[s..];
        if part != ">" {
            out.push(part);
        }
    }
    out
}

pub(super) fn apply_ua_defaults(el: &ElementData, style: &mut ComputedStyle) {
    match el.tag_name.as_str() {
        "head" | "script" | "style" | "meta" | "link" | "title" | "template" | "noscript" => {
            style.display = CssDisplay::None;
        }
        "span" | "a" | "strong" | "em" | "b" | "i" | "small" | "label" | "abbr" | "sub" | "sup" => {
            style.display = CssDisplay::Inline;
        }
        "button" | "input" | "select" | "textarea" | "img" => {
            style.display = CssDisplay::InlineBlock;
        }
        "pre" | "xmp" | "plaintext" => {
            style.display = CssDisplay::Block;
            style.white_space = CssWhiteSpace::Pre;
            if style.font_family.is_none() {
                style.font_family = Some("monospace".to_owned());
            }
        }
        "code" | "kbd" | "samp" | "tt" => {
            style.display = CssDisplay::Inline;
            if style.font_family.is_none() {
                style.font_family = Some("monospace".to_owned());
            }
        }
        _ => {
            style.display = CssDisplay::Block;
        }
    }

    if el.attr("hidden").is_some() {
        style.display = CssDisplay::None;
    }
}

pub(super) fn apply_css_declaration(prop: &str, value: &str, style: &mut ComputedStyle) {
    let val = value.split("!important").next().unwrap_or(value).trim();
    match prop {
        "display" => {
            if let Some(d) = CssDisplay::parse(val) {
                style.display = d;
            }
        }
        "visibility" => {
            let lower = val.to_ascii_lowercase();
            if lower == "hidden" || lower == "collapse" {
                style.visibility_hidden = true;
            } else if lower == "visible" {
                style.visibility_hidden = false;
            }
        }
        "white-space" => {
            if let Some(ws) = CssWhiteSpace::parse(val) {
                style.white_space = ws;
            }
        }
        "font-family" => {
            if !val.is_empty() {
                style.font_family = Some(val.to_owned());
            }
        }
        "width" => {
            if let Some(px) = parse_px(val) {
                style.width_px = Some(px);
            }
        }
        "height" => {
            if let Some(px) = parse_px(val) {
                style.height_px = Some(px);
            }
        }
        "flex-direction" => {
            style.flex_direction_row = !val.to_ascii_lowercase().starts_with("column");
        }
        "padding" => {
            if let Some(px) = parse_px(val.split_ascii_whitespace().next().unwrap_or(val)) {
                style.padding_px = px;
            }
        }
        "margin" => {
            if let Some(px) = parse_px(val.split_ascii_whitespace().next().unwrap_or(val)) {
                style.margin_px = px;
            }
        }
        _ => {}
    }
}

fn parse_px(value: &str) -> Option<f32> {
    let trimmed = value.trim().to_ascii_lowercase();
    if let Some(num) = trimmed.strip_suffix("px") {
        num.trim().parse::<f32>().ok().filter(|v| *v >= 0.0)
    } else if trimmed == "0" {
        Some(0.0)
    } else {
        None
    }
}

/// Parses CSS stylesheet text into [`CssRule`] entries (ignoring `/* ... */` comments and `@` rules).
#[must_use]
pub fn parse_css_rules(css: &str) -> Vec<CssRule> {
    let cleaned = strip_css_comments(css);
    let mut rules = Vec::new();
    let mut chars = cleaned.chars().peekable();
    let mut current_selector = String::new();

    while let Some(ch) = chars.next() {
        if ch == '{' {
            let selector = current_selector.trim().to_owned();
            current_selector.clear();
            let mut body = String::new();
            let mut depth = 1usize;
            for bch in chars.by_ref() {
                if bch == '{' {
                    depth += 1;
                    body.push(bch);
                } else if bch == '}' {
                    depth -= 1;
                    if depth == 0 {
                        break;
                    }
                    body.push(bch);
                } else {
                    body.push(bch);
                }
            }
            if !selector.is_empty() && !selector.starts_with('@') {
                let declarations = parse_css_declarations(&body);
                if !declarations.is_empty() {
                    rules.push(CssRule {
                        selector,
                        declarations,
                    });
                }
            }
        } else if ch == ';' && current_selector.trim_start().starts_with('@') {
            current_selector.clear();
        } else {
            current_selector.push(ch);
        }
    }

    rules
}

/// Parses CSS stylesheet text into [`CssRule`] entries while evaluating `@media` blocks
/// against `media`.
///
/// Matching `@media` blocks participate in the returned rule list in exact CSS source order,
/// while non-matching `@media` blocks and unsupported `@`-rules are skipped.
#[must_use]
pub fn parse_stylesheet_for_media(css: &str, media: &MediaQueryContext) -> Vec<CssRule> {
    parse_stylesheet_rules_with_media(css, media)
}

/// Parses `prop: value; prop2: value2` declarations into lowercase property pairs.
#[must_use]
pub fn parse_css_declarations(decls: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for item in decls.split(';') {
        if let Some((prop, val)) = item.split_once(':') {
            let p = prop.trim().to_ascii_lowercase();
            let v = val.trim().to_owned();
            if !p.is_empty() && !v.is_empty() {
                out.push((p, v));
            }
        }
    }
    out
}

fn strip_pseudo_classes(compound: &str) -> &str {
    let bytes = compound.as_bytes();
    let mut bracket_depth = 0usize;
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
        } else if b == b':' && bracket_depth == 0 {
            return compound[..i].trim();
        }
    }

    compound.trim()
}

fn unquote_attr_value(value: &str) -> &str {
    if value.len() >= 2
        && ((value.starts_with('"') && value.ends_with('"'))
            || (value.starts_with('\'') && value.ends_with('\'')))
    {
        &value[1..value.len() - 1]
    } else {
        value
    }
}

pub(super) fn strip_css_comments(css: &str) -> String {
    let mut out = String::with_capacity(css.len());
    let mut rest = css;
    while let Some(start) = rest.find("/*") {
        out.push_str(&rest[..start]);
        let after_open = &rest[start + 2..];
        if let Some(end) = after_open.find("*/") {
            rest = &after_open[end + 2..];
        } else {
            return out;
        }
    }
    out.push_str(rest);
    out
}
