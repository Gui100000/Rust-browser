#![forbid(unsafe_code)]
//! 100% Pure-Rust Web Page Translation Engine for headless AI agents and human users.
//!
//! This module implements a deterministic, zero-new-dependency translation pipeline over
//! [`SemanticGraph`] snapshots:
//!
//! - **Headless AI Agents** ([`TranslationAudience::AiAgent`], and
//!   [`TranslationAudience::NonAgenticLlm`] when [`TranslationPolicy::force_english_for_ai`] is
//!   enabled) always receive an exact **English (`en`)** translation while preserving code blocks,
//!   URLs, form field names, ARIA roles, attributes, layout bounds, and [`NodeId`] / Set-of-Mark
//!   anchors untouched.
//! - **Human Users** ([`TranslationAudience::Human`]) receive translations in any validated
//!   BCP-47 target language ([`TranslationTargetLanguage`]) together with a reversible
//!   original-to-translated segment map ([`TranslatedSegment`]) so they can inspect or toggle back
//!   to the source language at any time.
//! - **Bounded Caching**: [`WebPageTranslationEngine`] maintains a bounded LRU/BTree cache keyed
//!   by `(merkle_root_hash, target_language)` so unchanged pages incur zero redundant translation
//!   work while any DOM/semantic mutation invalidates the entry automatically.

mod engine;
mod policy;
mod translator;

#[cfg(test)]
mod tests;

#[cfg(doc)]
use crate::semantic::{NodeId, SemanticGraph};

pub use self::engine::{TranslatedPageResult, WebPageTranslationEngine, sanitize_untrusted_text};
pub use self::policy::{
    DEFAULT_MAX_TRANSLATION_BYTES, DEFAULT_MAX_TRANSLATION_SEGMENTS,
    DEFAULT_TRANSLATION_CACHE_CAPACITY, TranslatedSegment, TranslationAudience, TranslationPolicy,
    TranslationSegment, TranslationTargetLanguage,
};
pub use self::translator::{DictionaryPageTranslator, PageTranslator, PassthroughPageTranslator};
