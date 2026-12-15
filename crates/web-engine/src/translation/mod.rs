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

mod cache;
mod engine;
mod json_codec;
mod language;
mod providers;
mod text;
mod translator;

#[cfg(test)]
mod providers_tests;
#[cfg(test)]
mod tests;

use serde::{Deserialize, Serialize};

use crate::semantic::{NodeId, SemanticGraph};

pub use self::engine::WebPageTranslationEngine;
pub use self::language::{
    AgentTranslationOverride, AuthorizedAgentTranslationOverride, ResolvedTranslationTarget,
    TranslationOverrideProvenance, TranslationTargetLanguage,
};
pub use self::providers::{
    ByokLlmPageTranslator, ByokLlmTranslatorConfig, CallbackCredentialProvider,
    DEFAULT_LLM_MAX_TOKENS, DEFAULT_PROVIDER_BATCH_SIZE, FallbackPageTranslator,
    HttpTranslationApiConfig, HttpTranslationApiProvider, LlmApiProtocol, TranslationApiFormat,
    TranslationCredentialProvider, ZeroizingHeaderCredential, ZeroizingSecret,
};
pub use self::text::sanitize_untrusted_text;
pub use self::translator::{DictionaryPageTranslator, PageTranslator, PassthroughPageTranslator};

/// Default maximum number of semantic segments translated in a single page pass.
pub const DEFAULT_MAX_TRANSLATION_SEGMENTS: usize = 2_048;

/// Default maximum total UTF-8 byte budget across all segments in a single page pass (512 KiB).
pub const DEFAULT_MAX_TRANSLATION_BYTES: usize = 512 * 1024;

/// Default bounded cache capacity (number of `(merkle_root_hash, target_language)` entries).
pub const DEFAULT_TRANSLATION_CACHE_CAPACITY: usize = 64;

/// Audience requesting a web page translation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TranslationAudience {
    /// Human user who may choose any valid BCP-47 target language and toggle back to original text.
    #[default]
    Human,
    /// Headless AI agent that always receives exact English (`en`) to maximize LLM reasoning.
    AiAgent,
    /// Non-agentic LLM pipeline (resolved to English when [`TranslationPolicy::force_english_for_ai`] is `true`).
    NonAgenticLlm,
}

/// Policy governing target language resolution, verbatim preservation, and resource budgets.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TranslationPolicy {
    /// When `true` (default), [`TranslationAudience::NonAgenticLlm`] is forced to exact English
    /// (`"en"`). Note that [`TranslationAudience::AiAgent`] is **always** forced to exact English
    /// regardless of this flag.
    pub force_english_for_ai: bool,
    /// When `true` (default), `<code>`, `<pre>`, `<script>`, `<style>`, and [`crate::semantic::AriaRole::CodeBlock`]
    /// segments are preserved verbatim.
    pub preserve_code_blocks: bool,
    /// When `true` (default), pure URLs, email addresses, filesystem/URL paths, and code/form
    /// identifiers are preserved verbatim.
    pub preserve_urls_and_identifiers: bool,
    /// Hard maximum number of segments allowed per page translation.
    pub max_segments: usize,
    /// Hard maximum total UTF-8 input bytes across all segments per page translation.
    pub max_total_bytes: usize,
}

impl Default for TranslationPolicy {
    fn default() -> Self {
        Self {
            force_english_for_ai: true,
            preserve_code_blocks: true,
            preserve_urls_and_identifiers: true,
            max_segments: DEFAULT_MAX_TRANSLATION_SEGMENTS,
            max_total_bytes: DEFAULT_MAX_TRANSLATION_BYTES,
        }
    }
}

impl TranslationPolicy {
    /// Resolves the effective [`TranslationTargetLanguage`] for `audience` and `requested`.
    ///
    /// - [`TranslationAudience::AiAgent`] **always** resolves to exact English (`"en"`).
    /// - [`TranslationAudience::NonAgenticLlm`] resolves to exact English (`"en"`) when
    ///   [`Self::force_english_for_ai`] is `true`, otherwise honors `requested`.
    /// - [`TranslationAudience::Human`] always honors any validated `requested` BCP-47 language.
    #[must_use]
    pub fn resolve_target_language(
        &self,
        audience: TranslationAudience,
        requested: &TranslationTargetLanguage,
    ) -> TranslationTargetLanguage {
        match audience {
            TranslationAudience::AiAgent => TranslationTargetLanguage::english(),
            TranslationAudience::NonAgenticLlm if self.force_english_for_ai => {
                TranslationTargetLanguage::english()
            }
            TranslationAudience::Human | TranslationAudience::NonAgenticLlm => requested.clone(),
        }
    }

    /// Resolves the effective [`ResolvedTranslationTarget`] for `audience`, `requested`,
    /// `agent_override`, and `provenance`.
    ///
    /// - [`TranslationAudience::Human`] always honors `requested`.
    /// - [`TranslationAudience::AiAgent`] defaults fail-closed to exact English (`"en"`).
    ///   Only when `provenance == TranslationOverrideProvenance::ExplicitUserRequest` does it
    ///   honor [`AgentTranslationOverride::OriginalLanguage`] or
    ///   [`AgentTranslationOverride::UserRequestedLanguage`].
    /// - [`TranslationAudience::NonAgenticLlm`] honors an explicit user-authorized override when
    ///   `provenance == TranslationOverrideProvenance::ExplicitUserRequest`, and otherwise falls
    ///   back to [`Self::resolve_target_language`].
    #[must_use]
    pub fn resolve_target_with_override(
        &self,
        audience: TranslationAudience,
        requested: &TranslationTargetLanguage,
        agent_override: &AgentTranslationOverride,
        provenance: TranslationOverrideProvenance,
    ) -> ResolvedTranslationTarget {
        match audience {
            TranslationAudience::Human => {
                ResolvedTranslationTarget::TargetLanguage(requested.clone())
            }
            TranslationAudience::AiAgent => {
                if provenance == TranslationOverrideProvenance::ExplicitUserRequest {
                    match agent_override {
                        AgentTranslationOverride::DefaultEnglish => {
                            ResolvedTranslationTarget::TargetLanguage(
                                TranslationTargetLanguage::english(),
                            )
                        }
                        AgentTranslationOverride::OriginalLanguage => {
                            ResolvedTranslationTarget::OriginalLanguage
                        }
                        AgentTranslationOverride::UserRequestedLanguage(lang) => {
                            ResolvedTranslationTarget::TargetLanguage(lang.clone())
                        }
                    }
                } else {
                    ResolvedTranslationTarget::TargetLanguage(TranslationTargetLanguage::english())
                }
            }
            TranslationAudience::NonAgenticLlm => {
                if provenance == TranslationOverrideProvenance::ExplicitUserRequest
                    && agent_override.is_custom_override()
                {
                    match agent_override {
                        AgentTranslationOverride::DefaultEnglish => {
                            ResolvedTranslationTarget::TargetLanguage(
                                TranslationTargetLanguage::english(),
                            )
                        }
                        AgentTranslationOverride::OriginalLanguage => {
                            ResolvedTranslationTarget::OriginalLanguage
                        }
                        AgentTranslationOverride::UserRequestedLanguage(lang) => {
                            ResolvedTranslationTarget::TargetLanguage(lang.clone())
                        }
                    }
                } else {
                    ResolvedTranslationTarget::TargetLanguage(
                        self.resolve_target_language(audience, requested),
                    )
                }
            }
        }
    }
}

/// Extracted segment from a [`crate::semantic::SemanticNode`] submitted to a [`PageTranslator`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TranslationSegment {
    /// Stable numeric node identifier (`NodeId.0`) preserving 1-to-1 Set-of-Mark anchoring.
    pub node_id: u64,
    /// Sanitized original text extracted from the semantic node.
    pub original_text: String,
    /// Canonical ARIA role name of the node (e.g. `"Heading"`, `"Button"`, `"CodeBlock"`).
    pub role: String,
    /// `false` for `<code>`, `<pre>`, script/style, pure URLs/identifiers, or empty text.
    pub translatable: bool,
}

/// Output segment produced by a [`PageTranslator`] with reversible original-text mapping.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TranslatedSegment {
    /// Stable numeric node identifier (`NodeId.0`) matching the source [`crate::semantic::SemanticNode`].
    pub node_id: u64,
    /// Detected or hinted source language tag (e.g. `"it"`, `"fr"`, `"en"`, `"und"`).
    pub source_language: String,
    /// Effective BCP-47 target language tag (e.g. `"en"`, `"it"`, `"pt-BR"`).
    pub target_language: String,
    /// Sanitized original text before translation, enabling instant toggle back to source language.
    pub original_text: String,
    /// Translated text (or verbatim original text when `preserved_verbatim == true`).
    pub translated_text: String,
    /// `true` when the segment was intentionally preserved verbatim.
    pub preserved_verbatim: bool,
}

/// Output of translating a [`SemanticGraph`] via [`WebPageTranslationEngine`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TranslatedPageResult {
    /// Detected or hinted source language tag for the page.
    pub source_language: String,
    /// Effective BCP-47 target language tag applied after [`TranslationPolicy`] resolution.
    pub target_language: String,
    /// Audience policy under which this translation was executed.
    pub audience: TranslationAudience,
    /// Cloned [`SemanticGraph`] with translated text and 1-to-1 preserved `node_id`, ARIA roles,
    /// attributes, child topology, and layout bounds (the input graph is never mutated).
    pub translated_graph: SemanticGraph,
    /// Reversible per-node original-to-translated mapping allowing humans to inspect or toggle
    /// back to the source language at any time.
    pub segments: Vec<TranslatedSegment>,
    /// Number of segments actively translated (`preserved_verbatim == false`).
    pub translated_count: usize,
    /// Number of segments preserved verbatim (`preserved_verbatim == true`).
    pub preserved_verbatim_count: usize,
    /// `true` when this result was served from the bounded `(merkle_root_hash, target_language)` cache.
    pub cache_hit: bool,
}

impl TranslatedPageResult {
    /// Looks up the sanitized original text for `node_id`, if present.
    #[must_use]
    pub fn original_text_for_node(&self, node_id: u64) -> Option<&str> {
        self.segments
            .iter()
            .find(|seg| seg.node_id == node_id)
            .map(|seg| seg.original_text.as_str())
    }

    /// Looks up the translated text for `node_id`, if present.
    #[must_use]
    pub fn translated_text_for_node(&self, node_id: u64) -> Option<&str> {
        self.segments
            .iter()
            .find(|seg| seg.node_id == node_id)
            .map(|seg| seg.translated_text.as_str())
    }

    /// Reconstructs a [`SemanticGraph`] with original (pre-translation) text restored on every
    /// node, enabling instant human toggle back to the source language.
    #[must_use]
    pub fn restore_original_graph(&self) -> SemanticGraph {
        let mut restored = self.translated_graph.clone();
        for seg in &self.segments {
            if let Some(node) = restored.nodes.get_mut(&NodeId(seg.node_id)) {
                node.text = seg.original_text.clone();
            }
        }
        restored.rebuild_hash_cache();
        restored
    }
}
