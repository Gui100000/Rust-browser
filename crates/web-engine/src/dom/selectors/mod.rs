//! Pure-Rust bounded CSS selector parsing, 3-tuple specificity calculation, indexing, and
//! iterative matching for DOM style cascade.

mod attr;
mod matcher;
mod parser;

use self::attr::AttrSelector;
pub(super) use self::matcher::matches_complex_selector;
pub(super) use self::parser::parse_complex_selector;
use super::DomNodeId;

/// Maximum functional pseudo-class nesting depth (`:not(...)`, `:is(...)`, `:where(...)`)
/// accepted during selector parsing and matching.
pub(super) const MAX_SELECTOR_NESTING_DEPTH: usize = 16;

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
