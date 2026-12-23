//! Zero-allocation lookup signature keys used by [`super::NodeIdRegistry`] indices.

use std::borrow::Borrow;
use std::hash::{Hash, Hasher};

use super::super::NodeId;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct ExactSignature {
    pub(super) parent: Option<NodeId>,
    pub(super) role: &'static str,
    pub(super) text: String,
    pub(super) sibling_index: usize,
}

pub(super) trait ExactSignatureKey {
    fn key(&self) -> (Option<NodeId>, &'static str, &str, usize);
}

impl ExactSignatureKey for ExactSignature {
    #[inline]
    fn key(&self) -> (Option<NodeId>, &'static str, &str, usize) {
        (
            self.parent,
            self.role,
            self.text.as_str(),
            self.sibling_index,
        )
    }
}

impl ExactSignatureKey for (Option<NodeId>, &'static str, &str, usize) {
    #[inline]
    fn key(&self) -> (Option<NodeId>, &'static str, &str, usize) {
        *self
    }
}

impl<'a> Borrow<dyn ExactSignatureKey + 'a> for ExactSignature {
    #[inline]
    fn borrow(&self) -> &(dyn ExactSignatureKey + 'a) {
        self
    }
}

impl Hash for ExactSignature {
    #[inline]
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.key().hash(state);
    }
}

impl PartialEq for dyn ExactSignatureKey + '_ {
    #[inline]
    fn eq(&self, other: &Self) -> bool {
        self.key() == other.key()
    }
}

impl Eq for dyn ExactSignatureKey + '_ {}

impl Hash for dyn ExactSignatureKey + '_ {
    #[inline]
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.key().hash(state);
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct NamedSignature {
    pub(super) parent: Option<NodeId>,
    pub(super) role: &'static str,
    pub(super) text: String,
}

pub(super) trait NamedSignatureKey {
    fn key(&self) -> (Option<NodeId>, &'static str, &str);
}

impl NamedSignatureKey for NamedSignature {
    #[inline]
    fn key(&self) -> (Option<NodeId>, &'static str, &str) {
        (self.parent, self.role, self.text.as_str())
    }
}

impl NamedSignatureKey for (Option<NodeId>, &'static str, &str) {
    #[inline]
    fn key(&self) -> (Option<NodeId>, &'static str, &str) {
        *self
    }
}

impl<'a> Borrow<dyn NamedSignatureKey + 'a> for NamedSignature {
    #[inline]
    fn borrow(&self) -> &(dyn NamedSignatureKey + 'a) {
        self
    }
}

impl Hash for NamedSignature {
    #[inline]
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.key().hash(state);
    }
}

impl PartialEq for dyn NamedSignatureKey + '_ {
    #[inline]
    fn eq(&self, other: &Self) -> bool {
        self.key() == other.key()
    }
}

impl Eq for dyn NamedSignatureKey + '_ {}

impl Hash for dyn NamedSignatureKey + '_ {
    #[inline]
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.key().hash(state);
    }
}
