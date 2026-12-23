use super::super::css::{
    find_matching_bracket, find_matching_paren, split_combinator_parts, split_selector_list,
};
use super::attr::AttrSelector;
use super::{
    Combinator, ComplexSelector, MAX_SELECTOR_NESTING_DEPTH, ParsedCompoundSelector, PseudoClass,
    Specificity,
};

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

pub(in crate::dom) fn parse_complex_selector(
    selector: &str,
    depth: usize,
) -> Option<ComplexSelector> {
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
