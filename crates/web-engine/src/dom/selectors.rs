//! Pure-Rust bounded CSS selector parsing, 3-tuple specificity calculation, indexing, and
//! iterative matching for DOM style cascade.

use super::css::{
    find_matching_bracket, find_matching_paren, split_combinator_parts, split_selector_list,
    unquote_attr_value,
};
use super::{DomDocument, DomNode, DomNodeData, DomNodeId, ElementData, MAX_DOM_DEPTH};

/// Maximum functional pseudo-class nesting depth (`:not(...)`, `:is(...)`, `:where(...)`)
/// accepted during selector parsing and matching.
pub(super) const MAX_SELECTOR_NESTING_DEPTH: usize = 16;

/// Maximum combinator/selector evaluation steps per selector check to guard against adversarial
/// backtracking on deeply nested DOM trees.
const MAX_MATCH_STEPS: usize = MAX_DOM_DEPTH * 8;

/// CSS Selectors Level 4 3-component specificity `(id, class_attr_pseudo, type)` using
/// saturating `u16` arithmetic so ten classes never tie or beat an ID selector.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default)]
pub(super) struct Specificity(pub(super) u16, pub(super) u16, pub(super) u16);

impl Specificity {
    pub(super) const ZERO: Self = Self(0, 0, 0);
    pub(super) const ID: Self = Self(1, 0, 0);
    pub(super) const CLASS: Self = Self(0, 1, 0);
    pub(super) const TYPE: Self = Self(0, 0, 1);

    #[must_use]
    pub(super) const fn saturating_add(self, other: Self) -> Self {
        Self(
            self.0.saturating_add(other.0),
            self.1.saturating_add(other.1),
            self.2.saturating_add(other.2),
        )
    }
}

/// Precomputed sibling metadata for O(1) combinator and structural pseudo-class evaluation.
#[derive(Debug, Clone, Copy, Default)]
pub(super) struct ElementSiblingInfo {
    /// Previous element sibling (skipping text/comment nodes), if any.
    pub(super) prev_element: Option<DomNodeId>,
    /// 1-based index among element children of the parent element (`0` if parent is not an element).
    pub(super) index_in_parent: usize,
    /// Total element children of the parent element (`0` if parent is not an element).
    pub(super) total_in_parent: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Combinator {
    Descendant,
    Child,
    AdjacentSibling,
    GeneralSibling,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AttrOperator {
    Exists,
    Equals,
    Includes,
    DashMatch,
    Prefix,
    Suffix,
    Substring,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AttrCaseSensitivity {
    Sensitive,
    Insensitive,
}

#[derive(Debug, Clone)]
struct AttrSelector {
    name: String,
    operator: AttrOperator,
    expected: String,
    case_sensitivity: AttrCaseSensitivity,
}

impl AttrSelector {
    fn parse(raw: &str) -> Option<Self> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return None;
        }
        let bytes = trimmed.as_bytes();
        let mut i = 0usize;
        while i < bytes.len()
            && !bytes[i].is_ascii_whitespace()
            && !matches!(bytes[i], b'=' | b'~' | b'|' | b'^' | b'$' | b'*')
        {
            i += 1;
        }
        let name = trimmed[..i].trim().to_ascii_lowercase();
        if name.is_empty() {
            return None;
        }
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() {
            return Some(Self {
                name,
                operator: AttrOperator::Exists,
                expected: String::new(),
                case_sensitivity: AttrCaseSensitivity::Sensitive,
            });
        }

        let operator = if bytes[i] == b'=' {
            i += 1;
            AttrOperator::Equals
        } else if i + 1 < bytes.len() && bytes[i + 1] == b'=' {
            let op = match bytes[i] {
                b'~' => AttrOperator::Includes,
                b'|' => AttrOperator::DashMatch,
                b'^' => AttrOperator::Prefix,
                b'$' => AttrOperator::Suffix,
                b'*' => AttrOperator::Substring,
                _ => return None,
            };
            i += 2;
            op
        } else {
            return None;
        };

        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() {
            return None;
        }

        let expected = if bytes[i] == b'"' || bytes[i] == b'\'' {
            let quote = bytes[i];
            let start = i;
            i += 1;
            let mut escaped = false;
            let mut closed = false;
            while i < bytes.len() {
                let b = bytes[i];
                if escaped {
                    escaped = false;
                } else if b == b'\\' {
                    escaped = true;
                } else if b == quote {
                    i += 1;
                    closed = true;
                    break;
                }
                i += 1;
            }
            if !closed {
                return None;
            }
            unquote_attr_value(&trimmed[start..i])
        } else {
            let start = i;
            while i < bytes.len() && !bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            trimmed[start..i].to_owned()
        };

        let rest = trimmed[i..].trim();
        let case_sensitivity = if rest.is_empty() {
            AttrCaseSensitivity::Sensitive
        } else if rest.eq_ignore_ascii_case("i") {
            AttrCaseSensitivity::Insensitive
        } else if rest.eq_ignore_ascii_case("s") {
            AttrCaseSensitivity::Sensitive
        } else {
            return None;
        };

        Some(Self {
            name,
            operator,
            expected,
            case_sensitivity,
        })
    }

    fn matches(&self, el: &ElementData) -> bool {
        let Some(actual) = el.attr(&self.name) else {
            return false;
        };
        let ci = matches!(self.case_sensitivity, AttrCaseSensitivity::Insensitive);
        match self.operator {
            AttrOperator::Exists => true,
            AttrOperator::Equals => str_eq(actual, &self.expected, ci),
            AttrOperator::Includes => {
                if self.expected.is_empty()
                    || self.expected.bytes().any(|b| b.is_ascii_whitespace())
                {
                    return false;
                }
                actual
                    .split_ascii_whitespace()
                    .any(|token| str_eq(token, &self.expected, ci))
            }
            AttrOperator::DashMatch => {
                if str_eq(actual, &self.expected, ci) {
                    return true;
                }
                if actual.len() > self.expected.len()
                    && actual.as_bytes().get(self.expected.len()) == Some(&b'-')
                    && actual.is_char_boundary(self.expected.len())
                {
                    return str_eq(&actual[..self.expected.len()], &self.expected, ci);
                }
                false
            }
            AttrOperator::Prefix => {
                if self.expected.is_empty() {
                    return false;
                }
                str_starts_with(actual, &self.expected, ci)
            }
            AttrOperator::Suffix => {
                if self.expected.is_empty() {
                    return false;
                }
                str_ends_with(actual, &self.expected, ci)
            }
            AttrOperator::Substring => {
                if self.expected.is_empty() {
                    return false;
                }
                str_contains(actual, &self.expected, ci)
            }
        }
    }
}

#[derive(Debug, Clone)]
enum PseudoClass {
    Root,
    Empty,
    FirstChild,
    LastChild,
    OnlyChild,
    NthChild {
        step: i32,
        offset: i32,
    },
    Not(Vec<ComplexSelector>),
    Is(Vec<ComplexSelector>),
    Where(Vec<ComplexSelector>),
    /// Unsupported or unknown pseudo-class/pseudo-element; always fails closed (never matches).
    Unsupported,
}

#[derive(Debug, Clone)]
pub(super) struct ParsedCompoundSelector {
    pub(super) tag: Option<String>,
    pub(super) classes: Vec<String>,
    pub(super) ids: Vec<String>,
    attrs: Vec<AttrSelector>,
    pseudos: Vec<PseudoClass>,
    specificity: Specificity,
}

#[derive(Debug, Clone)]
pub(super) struct ComplexSelector {
    pub(super) specificity: Specificity,
    pub(super) rightmost: ParsedCompoundSelector,
    /// Ordered left-to-right `(combinator, compound)` chain where `combinator` connects
    /// `compound` to the compound selector immediately to its right.
    pub(super) combinators: Vec<(Combinator, ParsedCompoundSelector)>,
}

fn parse_selector_list(input: &str, depth: usize) -> Option<Vec<ComplexSelector>> {
    if depth >= MAX_SELECTOR_NESTING_DEPTH {
        return None;
    }
    let mut out = Vec::new();
    for raw in split_selector_list(input) {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some(sel) = parse_complex_selector(trimmed, depth) {
            out.push(sel);
        }
    }
    if out.is_empty() { None } else { Some(out) }
}

pub(super) fn parse_complex_selector(selector: &str, depth: usize) -> Option<ComplexSelector> {
    if depth >= MAX_SELECTOR_NESTING_DEPTH {
        return None;
    }
    let parts = split_combinator_parts(selector)?;
    if parts.is_empty() {
        return None;
    }
    let mut parsed_compounds = Vec::with_capacity(parts.len());
    let mut total_spec = Specificity::ZERO;
    for (comb, part) in parts {
        let parsed = ParsedCompoundSelector::parse(part, depth)?;
        total_spec = total_spec.saturating_add(parsed.specificity);
        parsed_compounds.push((comb, parsed));
    }
    let (last_comb, rightmost) = parsed_compounds.pop()?;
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
    Some(ComplexSelector {
        specificity: total_spec,
        rightmost,
        combinators,
    })
}

impl ParsedCompoundSelector {
    fn parse(compound: &str, depth: usize) -> Option<Self> {
        let trimmed = compound.trim();
        if trimmed.is_empty() {
            return None;
        }

        let mut tag = None;
        let mut classes = Vec::new();
        let mut ids = Vec::new();
        let mut attrs = Vec::new();
        let mut pseudos = Vec::new();
        let mut specificity = Specificity::ZERO;

        let bytes = trimmed.as_bytes();
        let mut i = 0usize;

        // Optional leading type or universal (`*`) selector.
        if !matches!(bytes[0], b'.' | b'#' | b'[' | b':') {
            let start = i;
            while i < bytes.len() && !matches!(bytes[i], b'.' | b'#' | b'[' | b':') {
                i += 1;
            }
            let raw_tag = &trimmed[start..i];
            if raw_tag != "*" {
                tag = Some(raw_tag.to_ascii_lowercase());
                specificity = specificity.saturating_add(Specificity::TYPE);
            }
        }

        while i < bytes.len() {
            match bytes[i] {
                b'.' => {
                    i += 1;
                    let start = i;
                    while i < bytes.len() && !matches!(bytes[i], b'.' | b'#' | b'[' | b':') {
                        i += 1;
                    }
                    if i == start {
                        return None;
                    }
                    classes.push(trimmed[start..i].to_owned());
                    specificity = specificity.saturating_add(Specificity::CLASS);
                }
                b'#' => {
                    i += 1;
                    let start = i;
                    while i < bytes.len() && !matches!(bytes[i], b'.' | b'#' | b'[' | b':') {
                        i += 1;
                    }
                    if i == start {
                        return None;
                    }
                    ids.push(trimmed[start..i].to_owned());
                    specificity = specificity.saturating_add(Specificity::ID);
                }
                b'[' => {
                    let close_idx = find_matching_bracket(bytes, i)?;
                    let expr = &trimmed[i + 1..close_idx];
                    let attr = AttrSelector::parse(expr)?;
                    attrs.push(attr);
                    specificity = specificity.saturating_add(Specificity::CLASS);
                    i = close_idx + 1;
                }
                b':' => {
                    let is_pseudo_element = i + 1 < bytes.len() && bytes[i + 1] == b':';
                    i += if is_pseudo_element { 2 } else { 1 };
                    let name_start = i;
                    while i < bytes.len() && !matches!(bytes[i], b'.' | b'#' | b'[' | b':' | b'(') {
                        i += 1;
                    }
                    let name = trimmed[name_start..i].trim().to_ascii_lowercase();
                    if name.is_empty() {
                        return None;
                    }
                    let arg = if i < bytes.len() && bytes[i] == b'(' {
                        let close_paren = find_matching_paren(bytes, i)?;
                        let inner = &trimmed[i + 1..close_paren];
                        i = close_paren + 1;
                        Some(inner)
                    } else {
                        None
                    };

                    if is_pseudo_element {
                        pseudos.push(PseudoClass::Unsupported);
                        continue;
                    }

                    let (pseudo, pseudo_spec) = parse_pseudo_class(&name, arg, depth);
                    pseudos.push(pseudo);
                    specificity = specificity.saturating_add(pseudo_spec);
                }
                _ => return None,
            }
        }

        Some(Self {
            tag,
            classes,
            ids,
            attrs,
            pseudos,
            specificity,
        })
    }
}

fn parse_pseudo_class(name: &str, arg: Option<&str>, depth: usize) -> (PseudoClass, Specificity) {
    match (name, arg) {
        ("root", None) => (PseudoClass::Root, Specificity::CLASS),
        ("empty", None) => (PseudoClass::Empty, Specificity::CLASS),
        ("first-child", None) => (PseudoClass::FirstChild, Specificity::CLASS),
        ("last-child", None) => (PseudoClass::LastChild, Specificity::CLASS),
        ("only-child", None) => (PseudoClass::OnlyChild, Specificity::CLASS),
        ("nth-child", Some(expr)) => match parse_nth_expr(expr) {
            Some((step, offset)) => (PseudoClass::NthChild { step, offset }, Specificity::CLASS),
            None => (PseudoClass::Unsupported, Specificity::ZERO),
        },
        ("not", Some(inner)) => match parse_selector_list(inner, depth + 1) {
            Some(list) => {
                let max_spec = list
                    .iter()
                    .map(|s| s.specificity)
                    .max()
                    .unwrap_or(Specificity::ZERO);
                (PseudoClass::Not(list), max_spec)
            }
            None => (PseudoClass::Unsupported, Specificity::ZERO),
        },
        ("is", Some(inner)) => match parse_selector_list(inner, depth + 1) {
            Some(list) => {
                let max_spec = list
                    .iter()
                    .map(|s| s.specificity)
                    .max()
                    .unwrap_or(Specificity::ZERO);
                (PseudoClass::Is(list), max_spec)
            }
            None => (PseudoClass::Unsupported, Specificity::ZERO),
        },
        ("where", Some(inner)) => match parse_selector_list(inner, depth + 1) {
            Some(list) => (PseudoClass::Where(list), Specificity::ZERO),
            None => (PseudoClass::Unsupported, Specificity::ZERO),
        },
        _ => (PseudoClass::Unsupported, Specificity::ZERO),
    }
}

/// Parses CSS `An+B` syntax (`odd`, `even`, `3`, `2n+1`, `-n+3`, `3n - 1`, `+n`, etc.).
fn parse_nth_expr(raw: &str) -> Option<(i32, i32)> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if trimmed.eq_ignore_ascii_case("odd") {
        return Some((2, 1));
    }
    if trimmed.eq_ignore_ascii_case("even") {
        return Some((2, 0));
    }

    // Compact whitespace only around `+` / `-` after `n`, keeping inner syntax valid.
    let lower = trimmed.to_ascii_lowercase();
    let Some(n_pos) = lower.find('n') else {
        // Pure integer `B` (must not contain internal whitespace).
        if lower.bytes().any(|b| b.is_ascii_whitespace()) {
            return None;
        }
        let b = lower.parse::<i32>().ok()?;
        return Some((0, b));
    };

    let a_part = &lower[..n_pos];
    if a_part.bytes().any(|b| b.is_ascii_whitespace()) {
        return None;
    }
    let step = match a_part {
        "" | "+" => 1,
        "-" => -1,
        num => num.parse::<i32>().ok()?,
    };

    let b_part = lower[n_pos + 1..].trim();
    if b_part.is_empty() {
        return Some((step, 0));
    }
    let (sign, rest) = if let Some(r) = b_part.strip_prefix('+') {
        (1i32, r.trim())
    } else {
        let r = b_part.strip_prefix('-')?;
        (-1i32, r.trim())
    };
    if rest.is_empty() || !rest.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let mag = rest.parse::<i32>().ok()?;
    let offset = sign.checked_mul(mag)?;
    Some((step, offset))
}

fn nth_matches(index_1based: usize, step: i32, offset: i32) -> bool {
    let Ok(idx) = i64::try_from(index_1based) else {
        return false;
    };
    let a = step as i64;
    let b = offset as i64;
    if a == 0 {
        return idx == b;
    }
    let diff = idx - b;
    diff % a == 0 && diff / a >= 0
}

pub(super) fn matches_complex_selector(
    doc: &DomDocument,
    node_id: DomNodeId,
    selector: &ComplexSelector,
    sibling_info: &[ElementSiblingInfo],
) -> bool {
    let mut steps = 0usize;
    matches_complex_inner(doc, node_id, selector, sibling_info, 0, &mut steps)
}

fn matches_complex_inner(
    doc: &DomDocument,
    node_id: DomNodeId,
    selector: &ComplexSelector,
    sibling_info: &[ElementSiblingInfo],
    nesting_depth: usize,
    steps: &mut usize,
) -> bool {
    if nesting_depth >= MAX_SELECTOR_NESTING_DEPTH {
        return false;
    }
    if !matches_compound(
        doc,
        node_id,
        &selector.rightmost,
        sibling_info,
        nesting_depth,
        steps,
    ) {
        return false;
    }
    if selector.combinators.is_empty() {
        return true;
    }
    combinators_match(
        doc,
        node_id,
        &selector.combinators,
        sibling_info,
        nesting_depth,
        steps,
    )
}

fn matches_compound(
    doc: &DomDocument,
    node_id: DomNodeId,
    compound: &ParsedCompoundSelector,
    sibling_info: &[ElementSiblingInfo],
    nesting_depth: usize,
    steps: &mut usize,
) -> bool {
    let Some(DomNode {
        data: DomNodeData::Element(el),
        parent,
        children,
        ..
    }) = doc.nodes.get(node_id)
    else {
        return false;
    };

    if let Some(tag) = &compound.tag
        && !el.tag_name.eq_ignore_ascii_case(tag)
    {
        return false;
    }
    for id in &compound.ids {
        if el.attr("id") != Some(id.as_str()) {
            return false;
        }
    }
    for cls in &compound.classes {
        if !el.has_class(cls) {
            return false;
        }
    }
    for attr in &compound.attrs {
        if !attr.matches(el) {
            return false;
        }
    }

    for pseudo in &compound.pseudos {
        *steps = steps.saturating_add(1);
        if *steps > MAX_MATCH_STEPS {
            return false;
        }
        let ok = match pseudo {
            PseudoClass::Root => parent.is_some_and(|pid| {
                matches!(
                    doc.nodes.get(pid),
                    Some(DomNode {
                        data: DomNodeData::Document,
                        ..
                    })
                )
            }),
            PseudoClass::Empty => !children.iter().any(|&cid| {
                matches!(
                    doc.nodes.get(cid).map(|n| &n.data),
                    Some(DomNodeData::Element(_))
                ) || matches!(
                    doc.nodes.get(cid).map(|n| &n.data),
                    Some(DomNodeData::Text(t)) if !t.is_empty()
                )
            }),
            PseudoClass::FirstChild => sibling_info
                .get(node_id)
                .is_some_and(|info| info.index_in_parent == 1),
            PseudoClass::LastChild => sibling_info.get(node_id).is_some_and(|info| {
                info.index_in_parent > 0 && info.index_in_parent == info.total_in_parent
            }),
            PseudoClass::OnlyChild => sibling_info
                .get(node_id)
                .is_some_and(|info| info.index_in_parent == 1 && info.total_in_parent == 1),
            PseudoClass::NthChild { step, offset } => {
                sibling_info.get(node_id).is_some_and(|info| {
                    info.index_in_parent > 0 && nth_matches(info.index_in_parent, *step, *offset)
                })
            }
            PseudoClass::Not(list) => !list.iter().any(|sub| {
                matches_complex_inner(doc, node_id, sub, sibling_info, nesting_depth + 1, steps)
            }),
            PseudoClass::Is(list) | PseudoClass::Where(list) => list.iter().any(|sub| {
                matches_complex_inner(doc, node_id, sub, sibling_info, nesting_depth + 1, steps)
            }),
            PseudoClass::Unsupported => false,
        };
        if !ok {
            return false;
        }
    }

    true
}

fn combinators_match(
    doc: &DomDocument,
    node_id: DomNodeId,
    combinators: &[(Combinator, ParsedCompoundSelector)],
    sibling_info: &[ElementSiblingInfo],
    nesting_depth: usize,
    steps: &mut usize,
) -> bool {
    // Iterative right-to-left matcher bounded by MAX_DOM_DEPTH to avoid stack overflow.
    let mut stack: Vec<(DomNodeId, usize)> = vec![(node_id, combinators.len())];

    while let Some((curr_id, remaining)) = stack.pop() {
        if remaining == 0 {
            return true;
        }
        *steps = steps.saturating_add(1);
        if *steps > MAX_MATCH_STEPS {
            return false;
        }

        let (comb, expected) = &combinators[remaining - 1];
        match comb {
            Combinator::Child => {
                if let Some(parent_id) = parent_element(doc, curr_id)
                    && matches_compound(
                        doc,
                        parent_id,
                        expected,
                        sibling_info,
                        nesting_depth,
                        steps,
                    )
                {
                    if remaining == 1 {
                        return true;
                    }
                    stack.push((parent_id, remaining - 1));
                }
            }
            Combinator::Descendant => {
                let mut anc = parent_element(doc, curr_id);
                let mut depth = 0usize;
                while let Some(anc_id) = anc {
                    if depth >= MAX_DOM_DEPTH {
                        break;
                    }
                    if matches_compound(doc, anc_id, expected, sibling_info, nesting_depth, steps) {
                        if remaining == 1 {
                            return true;
                        }
                        stack.push((anc_id, remaining - 1));
                    }
                    anc = parent_element(doc, anc_id);
                    depth += 1;
                }
            }
            Combinator::AdjacentSibling => {
                if let Some(prev_id) = sibling_info.get(curr_id).and_then(|s| s.prev_element)
                    && matches_compound(doc, prev_id, expected, sibling_info, nesting_depth, steps)
                {
                    if remaining == 1 {
                        return true;
                    }
                    stack.push((prev_id, remaining - 1));
                }
            }
            Combinator::GeneralSibling => {
                let mut prev = sibling_info.get(curr_id).and_then(|s| s.prev_element);
                let mut depth = 0usize;
                while let Some(prev_id) = prev {
                    if depth >= MAX_DOM_DEPTH {
                        break;
                    }
                    if matches_compound(doc, prev_id, expected, sibling_info, nesting_depth, steps)
                    {
                        if remaining == 1 {
                            return true;
                        }
                        stack.push((prev_id, remaining - 1));
                    }
                    prev = sibling_info.get(prev_id).and_then(|s| s.prev_element);
                    depth += 1;
                }
            }
        }
    }
    false
}

fn parent_element(doc: &DomDocument, id: DomNodeId) -> Option<DomNodeId> {
    let mut curr = doc.nodes.get(id).and_then(|n| n.parent);
    while let Some(pid) = curr {
        if matches!(
            doc.nodes.get(pid),
            Some(DomNode {
                data: DomNodeData::Element(_),
                ..
            })
        ) {
            return Some(pid);
        }
        curr = doc.nodes.get(pid).and_then(|n| n.parent);
    }
    None
}

fn str_eq(a: &str, b: &str, ci: bool) -> bool {
    if ci {
        a.eq_ignore_ascii_case(b)
    } else {
        a == b
    }
}

fn str_starts_with(haystack: &str, needle: &str, ci: bool) -> bool {
    if !ci {
        return haystack.starts_with(needle);
    }
    haystack.len() >= needle.len()
        && haystack.is_char_boundary(needle.len())
        && haystack[..needle.len()].eq_ignore_ascii_case(needle)
}

fn str_ends_with(haystack: &str, needle: &str, ci: bool) -> bool {
    if !ci {
        return haystack.ends_with(needle);
    }
    let Some(start) = haystack.len().checked_sub(needle.len()) else {
        return false;
    };
    haystack.is_char_boundary(start) && haystack[start..].eq_ignore_ascii_case(needle)
}

fn str_contains(haystack: &str, needle: &str, ci: bool) -> bool {
    if !ci {
        return haystack.contains(needle);
    }
    haystack
        .to_ascii_lowercase()
        .contains(&needle.to_ascii_lowercase())
}
