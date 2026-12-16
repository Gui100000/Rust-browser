use std::collections::HashMap;
use std::fmt::Write as _;

use muskitty_css_parser::{
    BlockKind, ComponentValue, Declaration, Rule, Token, parse_a_blocks_contents, parse_stylesheet,
    tokenize,
};

use super::media::{MediaQueryContext, parse_stylesheet_rules_with_media};
use super::values::{
    MAX_BORDER_RADIUS_PX, MAX_FONT_SIZE_PX, MIN_FONT_SIZE_PX, parse_background_shorthand_color,
    parse_border_shorthand, parse_border_width_px, parse_css_color, parse_css_length_px,
    parse_font_weight, parse_opacity, split_css_value_tokens,
};
use super::{ComputedStyle, CssDisplay, CssRule, CssTextAlign, CssWhiteSpace, ElementData};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Combinator {
    Descendant,
    Child,
    AdjacentSibling,
    GeneralSibling,
}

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
                        let expected = unquote_attr_value(expected.trim());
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
    /// Ordered left-to-right `(combinator, compound)` chain where `combinator` connects
    /// `compound` to the compound selector immediately to its right.
    pub(super) combinators: Vec<(Combinator, ParsedCompoundSelector)>,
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
                let Some(parts) = split_combinator_parts(sel) else {
                    continue;
                };
                if parts.is_empty() {
                    continue;
                }
                let mut parsed_compounds = Vec::with_capacity(parts.len());
                let mut total_spec = 0u32;
                let mut valid = true;
                for (comb, part) in parts {
                    if let Some(parsed) = ParsedCompoundSelector::parse(part) {
                        total_spec += parsed.specificity;
                        parsed_compounds.push((comb, parsed));
                    } else {
                        valid = false;
                        break;
                    }
                }
                if !valid {
                    continue;
                }
                let Some((last_comb, rightmost)) = parsed_compounds.pop() else {
                    continue;
                };
                let mut combinators = Vec::with_capacity(parsed_compounds.len());
                let mut iter = parsed_compounds.into_iter().peekable();
                while let Some((_, compound)) = iter.next() {
                    let next_comb = match iter.peek() {
                        Some((Some(c), _)) => *c,
                        Some((None, _)) => Combinator::Descendant,
                        None => last_comb.unwrap_or(Combinator::Descendant),
                    };
                    combinators.push((next_comb, compound));
                }
                let parsed_selector = ParsedSelector {
                    rule_idx,
                    specificity: total_spec,
                    rightmost,
                    combinators,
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

/// Splits a complex selector into `(leading_combinator, compound_selector)` pairs, supporting
/// descendant whitespace, child (`>`), adjacent sibling (`+`), and general sibling (`~`)
/// combinators while respecting quoted strings and `[...]` attribute brackets.
fn split_combinator_parts(selector: &str) -> Option<Vec<(Option<Combinator>, &str)>> {
    let mut out: Vec<(Option<Combinator>, &str)> = Vec::new();
    let bytes = selector.as_bytes();
    let mut start: Option<usize> = None;
    let mut pending_comb: Option<Combinator> = None;
    let mut explicit_comb = false;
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
        } else if bracket_depth == 0 && matches!(b, b'>' | b'+' | b'~') {
            if let Some(s) = start.take() {
                out.push((pending_comb.take(), &selector[s..i]));
                explicit_comb = false;
            }
            if out.is_empty() || explicit_comb {
                // Leading or consecutive explicit combinators are invalid.
                return None;
            }
            pending_comb = Some(match b {
                b'>' => Combinator::Child,
                b'+' => Combinator::AdjacentSibling,
                _ => Combinator::GeneralSibling,
            });
            explicit_comb = true;
        } else if bracket_depth == 0 && b.is_ascii_whitespace() {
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

    if explicit_comb {
        // Trailing combinator with no right-hand compound selector.
        return None;
    }

    Some(out)
}

pub(super) fn apply_ua_defaults(el: &ElementData, style: &mut ComputedStyle) {
    match el.tag_name.as_str() {
        "head" | "script" | "style" | "meta" | "link" | "title" | "template" | "noscript" => {
            style.display = CssDisplay::None;
        }
        "strong" | "b" => {
            style.display = CssDisplay::Inline;
            style.font_weight = 700;
        }
        "span" | "a" | "em" | "i" | "small" | "label" | "abbr" | "sub" | "sup" => {
            style.display = CssDisplay::Inline;
        }
        "h1" => {
            style.display = CssDisplay::Block;
            style.font_weight = 700;
            style.font_size = Some(28.0);
        }
        "h2" => {
            style.display = CssDisplay::Block;
            style.font_weight = 700;
            style.font_size = Some(22.0);
        }
        "h3" => {
            style.display = CssDisplay::Block;
            style.font_weight = 700;
            style.font_size = Some(18.0);
        }
        "h4" => {
            style.display = CssDisplay::Block;
            style.font_weight = 700;
            style.font_size = Some(16.0);
        }
        "h5" => {
            style.display = CssDisplay::Block;
            style.font_weight = 700;
            style.font_size = Some(14.0);
        }
        "h6" => {
            style.display = CssDisplay::Block;
            style.font_weight = 700;
            style.font_size = Some(13.0);
        }
        "th" => {
            style.display = CssDisplay::Block;
            style.font_weight = 700;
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

/// Splits a declaration value into `(clean_value, is_important)` by stripping a trailing
/// `!important` annotation (case-insensitive, allowing whitespace between `!` and `important`).
pub(super) fn split_important_value(value: &str) -> (&str, bool) {
    let trimmed = value.trim();
    let lower = trimmed.to_ascii_lowercase();
    if let Some(prefix) = lower.strip_suffix("important") {
        let before_important = prefix.trim_end();
        if let Some(before_bang) = before_important.strip_suffix('!') {
            let cut = before_bang.len();
            return (trimmed[..cut].trim_end(), true);
        }
    }
    (trimmed, false)
}

pub(super) fn apply_css_declaration(
    prop: &str,
    value: &str,
    style: &mut ComputedStyle,
    parent_font_size_px: f32,
    root_font_size_px: f32,
    parent_font_weight: u16,
) {
    let (val, _) = split_important_value(value);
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
            if let Some(px) = parse_css_length_px(val, parent_font_size_px, root_font_size_px) {
                style.width_px = Some(px);
            }
        }
        "height" => {
            if let Some(px) = parse_css_length_px(val, parent_font_size_px, root_font_size_px) {
                style.height_px = Some(px);
            }
        }
        "flex-direction" => {
            style.flex_direction_row = !val.to_ascii_lowercase().starts_with("column");
        }
        "padding" => {
            if let Some(first) = split_css_value_tokens(val).into_iter().next()
                && let Some(px) = parse_css_length_px(first, parent_font_size_px, root_font_size_px)
            {
                style.padding_px = px;
            }
        }
        "margin" => {
            if let Some(first) = split_css_value_tokens(val).into_iter().next()
                && let Some(px) = parse_css_length_px(first, parent_font_size_px, root_font_size_px)
            {
                style.margin_px = px;
            }
        }
        "color" => {
            if let Some(rgba) = parse_css_color(val) {
                style.color = Some(rgba);
            }
        }
        "background-color" => {
            if let Some(rgba) = parse_css_color(val) {
                style.background_color = Some(rgba);
            }
        }
        "background" => {
            if let Some(rgba) = parse_background_shorthand_color(val) {
                style.background_color = Some(rgba);
            }
        }
        "border-color" => {
            if let Some(first) = split_css_value_tokens(val).into_iter().next()
                && let Some(rgba) = parse_css_color(first)
            {
                style.border_color = Some(rgba);
            }
        }
        "border-width" => {
            if let Some(w) = parse_border_width_px(val, parent_font_size_px, root_font_size_px) {
                style.border_width = w;
            }
        }
        "border" => {
            let (width, color, saw_none) =
                parse_border_shorthand(val, parent_font_size_px, root_font_size_px);
            if saw_none {
                style.border_width = 0.0;
                style.border_color = None;
            } else {
                if let Some(w) = width {
                    style.border_width = w;
                }
                if let Some(c) = color {
                    style.border_color = Some(c);
                }
            }
        }
        "border-radius" => {
            if let Some(first) = split_css_value_tokens(val).into_iter().next()
                && let Some(px) = parse_css_length_px(first, parent_font_size_px, root_font_size_px)
            {
                style.border_radius = px.clamp(0.0, MAX_BORDER_RADIUS_PX);
            }
        }
        "font-size" => {
            if let Some(px) = parse_css_length_px(val, parent_font_size_px, root_font_size_px) {
                style.font_size = Some(px.clamp(MIN_FONT_SIZE_PX, MAX_FONT_SIZE_PX));
            }
        }
        "font-weight" => {
            if let Some(w) = parse_font_weight(val, parent_font_weight) {
                style.font_weight = w;
            }
        }
        "text-align" => {
            if let Some(align) = CssTextAlign::parse(val) {
                style.text_align = align;
            }
        }
        "opacity" => {
            if let Some(op) = parse_opacity(val) {
                style.opacity = op;
            }
        }
        _ => {}
    }
}

/// Converts parsed `muskitty-css-parser` declarations into normalized `(property, value)` pairs,
/// preserving `!important` markers for cascade precedence.
pub(super) fn declarations_to_pairs(decls: &[Declaration]) -> Vec<(String, String)> {
    let mut out = Vec::with_capacity(decls.len());
    for decl in decls {
        let prop = decl.name.trim().to_ascii_lowercase();
        if prop.is_empty() {
            continue;
        }
        let mut val = serialize_component_values(&decl.value);
        if val.is_empty() {
            continue;
        }
        if decl.important {
            val.push_str(" !important");
        }
        out.push((prop, val));
    }
    out
}

/// Serializes a slice of CSS [`ComponentValue`] items back into canonical CSS source text,
/// skipping comment tokens and preserving quoted strings, `data:` URLs, and escapes.
pub(super) fn serialize_component_values(values: &[ComponentValue]) -> String {
    let mut out = String::new();
    for cv in values {
        serialize_component_value(cv, &mut out);
    }
    out.trim().to_owned()
}

fn serialize_component_value(cv: &ComponentValue, out: &mut String) {
    match cv {
        ComponentValue::PreservedToken(token) => serialize_token(token, out),
        ComponentValue::Function(func) => {
            out.push_str(&func.name);
            out.push('(');
            for arg in &func.value {
                serialize_component_value(arg, out);
            }
            out.push(')');
        }
        ComponentValue::SimpleBlock(block) => {
            let (open, close) = match block.kind {
                BlockKind::Curly => ('{', '}'),
                BlockKind::Square => ('[', ']'),
                BlockKind::Paren => ('(', ')'),
            };
            out.push(open);
            for item in &block.value {
                serialize_component_value(item, out);
            }
            out.push(close);
        }
    }
}

fn serialize_token(token: &Token, out: &mut String) {
    match token {
        Token::Ident(s) => out.push_str(s),
        Token::Function(name) => {
            out.push_str(name);
            out.push('(');
        }
        Token::AtKeyword(name) => {
            out.push('@');
            out.push_str(name);
        }
        Token::Hash(name, _) => {
            out.push('#');
            out.push_str(name);
        }
        Token::String(s) => {
            push_css_quoted_string(s, out);
        }
        Token::Url(u) => {
            out.push_str("url(");
            if u.chars()
                .any(|c| c.is_whitespace() || matches!(c, '"' | '\'' | '(' | ')'))
            {
                push_css_quoted_string(u, out);
            } else {
                out.push_str(u);
            }
            out.push(')');
        }
        Token::Delim(c) => out.push(*c),
        Token::Number(n) => {
            let _ = write!(out, "{n}");
        }
        Token::Percentage(n) => {
            let _ = write!(out, "{n}%");
        }
        Token::Dimension(n, unit) => {
            let _ = write!(out, "{n}{unit}");
        }
        Token::UnicodeRange(start, end) => match (start, end) {
            (Some(s), Some(e)) if s != e => {
                let _ = write!(out, "U+{s:X}-{e:X}");
            }
            (Some(s), _) => {
                let _ = write!(out, "U+{s:X}");
            }
            _ => {}
        },
        Token::Whitespace => {
            if !out.ends_with(' ') {
                out.push(' ');
            }
        }
        Token::Colon => out.push(':'),
        Token::Semicolon => out.push(';'),
        Token::Comma => out.push(','),
        Token::OpenBracket => out.push('['),
        Token::CloseBracket => out.push(']'),
        Token::OpenParen => out.push('('),
        Token::CloseParen => out.push(')'),
        Token::OpenBrace => out.push('{'),
        Token::CloseBrace => out.push('}'),
        Token::Comment(_)
        | Token::BadString
        | Token::BadUrl
        | Token::Cdo
        | Token::Cdc
        | Token::Eof => {}
    }
}

fn push_css_quoted_string(s: &str, out: &mut String) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\a "),
            _ => out.push(ch),
        }
    }
    out.push('"');
}

/// Serializes a qualified-rule prelude into a selector string, trimming any stray leading
/// `}` recovery tokens left over from malformed preceding CSS blocks.
pub(super) fn serialize_selector_prelude(prelude: &[ComponentValue]) -> String {
    let mut start = 0usize;
    while let Some(cv) = prelude.get(start) {
        if matches!(
            cv,
            ComponentValue::PreservedToken(
                Token::Whitespace | Token::Comment(_) | Token::CloseBrace
            )
        ) {
            start += 1;
        } else {
            break;
        }
    }
    serialize_component_values(&prelude[start..])
}

/// Parses CSS stylesheet text into [`CssRule`] entries using `muskitty-css-parser`
/// (ignoring `/* ... */` comments and `@` rules).
#[must_use]
pub fn parse_css_rules(css: &str) -> Vec<CssRule> {
    let stylesheet = parse_stylesheet(css);
    let mut rules = Vec::new();
    for rule in &stylesheet.rules {
        if let Rule::QualifiedRule(qr) = rule {
            let selector = serialize_selector_prelude(&qr.prelude);
            if selector.is_empty() {
                continue;
            }
            let declarations = declarations_to_pairs(&qr.declarations);
            if !declarations.is_empty() {
                rules.push(CssRule {
                    selector,
                    declarations,
                });
            }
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

/// Parses `prop: value; prop2: value2` declarations into lowercase property pairs using
/// `muskitty-css-parser`, preserving quoted strings, `data:` URLs, escapes, and `!important`.
#[must_use]
pub fn parse_css_declarations(decls: &str) -> Vec<(String, String)> {
    let block = parse_a_blocks_contents(decls);
    let mut out = Vec::new();
    for item in &block.rules {
        if let Rule::Declarations(list) = item {
            out.extend(declarations_to_pairs(list));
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

fn unquote_attr_value(value: &str) -> String {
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

/// Strips CSS `/* ... */` comments using `muskitty-css-parser`'s CSS Syntax Level 3 tokenizer
/// so comment-like sequences inside quoted strings and `url(...)` tokens are preserved verbatim.
#[allow(dead_code)]
pub(super) fn strip_css_comments(css: &str) -> String {
    let tokens = tokenize(css);
    let mut out = String::with_capacity(css.len());
    for token in &tokens {
        if !matches!(token, Token::Comment(_)) {
            serialize_token(token, &mut out);
        }
    }
    out
}
