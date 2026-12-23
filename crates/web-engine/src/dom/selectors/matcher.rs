use super::super::{DomDocument, DomNode, DomNodeData, DomNodeId, MAX_DOM_DEPTH};
use super::{
    Combinator, ComplexSelector, ElementSiblingInfo, MAX_SELECTOR_NESTING_DEPTH,
    ParsedCompoundSelector, PseudoClass,
};

/// Maximum combinator/selector evaluation steps per selector check to guard against adversarial
/// backtracking on deeply nested DOM trees.
const MAX_MATCH_STEPS: usize = MAX_DOM_DEPTH * 8;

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

pub(in crate::dom) fn matches_complex_selector(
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
