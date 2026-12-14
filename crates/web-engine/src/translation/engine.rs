use std::sync::Mutex;

use crate::backend::{EngineError, WebEngineError};
use crate::semantic::{NodeId, SemanticGraph};

use super::cache::{CachedTranslation, TranslationCache};
use super::text::{is_code_like_node, is_segment_translatable, sanitize_untrusted_text};
use super::{
    DEFAULT_TRANSLATION_CACHE_CAPACITY, DictionaryPageTranslator, PageTranslator,
    TranslatedPageResult, TranslatedSegment, TranslationAudience, TranslationPolicy,
    TranslationSegment, TranslationTargetLanguage,
};

/// Pure-Rust SemanticGraph translation pipeline with audience-aware language enforcement,
/// untrusted-text sanitization, verbatim code/URL/identifier preservation, and bounded
/// Merkle-hash caching.
pub struct WebPageTranslationEngine {
    translator: Box<dyn PageTranslator>,
    policy: TranslationPolicy,
    cache: Mutex<TranslationCache>,
}

impl Default for WebPageTranslationEngine {
    fn default() -> Self {
        Self::with_default_dictionary()
    }
}

impl WebPageTranslationEngine {
    /// Creates a [`WebPageTranslationEngine`] backed by `translator` with default
    /// [`TranslationPolicy`] and bounded cache capacity ([`DEFAULT_TRANSLATION_CACHE_CAPACITY`]).
    #[must_use]
    pub fn new(translator: Box<dyn PageTranslator>) -> Self {
        Self {
            translator,
            policy: TranslationPolicy::default(),
            cache: Mutex::new(TranslationCache::new(DEFAULT_TRANSLATION_CACHE_CAPACITY)),
        }
    }

    /// Creates a [`WebPageTranslationEngine`] backed by [`DictionaryPageTranslator::with_builtin_glossary`].
    #[must_use]
    pub fn with_default_dictionary() -> Self {
        Self::new(Box::new(DictionaryPageTranslator::with_builtin_glossary()))
    }

    /// Configures a custom [`TranslationPolicy`].
    #[must_use]
    pub fn with_policy(mut self, policy: TranslationPolicy) -> Self {
        self.policy = policy;
        self
    }

    /// Configures the maximum number of cached `(merkle_root_hash, target_language)` entries.
    /// Setting `capacity` to `0` disables caching.
    #[must_use]
    pub fn with_cache_capacity(self, capacity: usize) -> Self {
        if let Ok(mut cache) = self.cache.lock() {
            cache.capacity = capacity;
            cache.clear();
        }
        self
    }

    /// Returns a reference to the active [`TranslationPolicy`].
    #[must_use]
    pub const fn policy(&self) -> &TranslationPolicy {
        &self.policy
    }

    /// Returns the number of entries currently stored in the bounded translation cache.
    #[must_use]
    pub fn cache_len(&self) -> usize {
        self.cache.lock().map(|c| c.len()).unwrap_or(0)
    }

    /// Clears all entries from the bounded translation cache.
    pub fn clear_cache(&self) {
        if let Ok(mut cache) = self.cache.lock() {
            cache.clear();
        }
    }

    /// Translates `graph` for `audience` into the policy-resolved target language, returning a
    /// [`TranslatedPageResult`] without mutating `graph`.
    ///
    /// - Headless AI agents ([`TranslationAudience::AiAgent`]) are always resolved to exact
    ///   English (`"en"`).
    /// - Human users ([`TranslationAudience::Human`]) receive any validated BCP-47 language in
    ///   `requested_target_language`.
    /// - Unchanged graphs with identical `(merkle_root_hash, target_language)` are served from the
    ///   bounded LRU cache with `cache_hit = true` and zero translator invocations.
    pub fn translate_graph(
        &self,
        graph: &SemanticGraph,
        audience: TranslationAudience,
        requested_target_language: &TranslationTargetLanguage,
        source_lang_hint: Option<&str>,
    ) -> Result<TranslatedPageResult, WebEngineError> {
        let resolved_target = self
            .policy
            .resolve_target_language(audience, requested_target_language);
        let root_hash = graph.merkle_root_hash();
        let cache_key = (root_hash, resolved_target.as_str().to_owned());

        if let Some(cached) = self.cache.lock().ok().and_then(|mut c| c.get(&cache_key)) {
            return Ok(TranslatedPageResult {
                source_language: cached.source_language,
                target_language: cached.target_language,
                audience,
                translated_graph: cached.translated_graph,
                segments: cached.segments,
                translated_count: cached.translated_count,
                preserved_verbatim_count: cached.preserved_verbatim_count,
                cache_hit: true,
            });
        }

        // Validate segment count and total byte budgets fail-closed.
        if graph.nodes.len() > self.policy.max_segments {
            return Err(EngineError::TranslationError(format!(
                "segment count {} exceeds policy limit of {}",
                graph.nodes.len(),
                self.policy.max_segments
            )));
        }

        let mut segments = Vec::with_capacity(graph.nodes.len());
        let mut total_bytes = 0usize;

        for (&node_id, node) in &graph.nodes {
            let preserve_whitespace = is_code_like_node(node);
            let sanitized = sanitize_untrusted_text(&node.text, preserve_whitespace);
            total_bytes = total_bytes.saturating_add(sanitized.len());
            if total_bytes > self.policy.max_total_bytes {
                return Err(EngineError::TranslationError(format!(
                    "total segment bytes {total_bytes} exceeds policy limit of {}",
                    self.policy.max_total_bytes
                )));
            }

            let translatable = is_segment_translatable(node, &sanitized, &self.policy);
            segments.push(TranslationSegment {
                node_id: node_id.0,
                original_text: sanitized,
                role: node.role.as_str().to_owned(),
                translatable,
            });
        }

        let sanitized_hint = source_lang_hint
            .map(str::trim)
            .filter(|h| !h.is_empty() && TranslationTargetLanguage::parse(h).is_ok());

        let raw_translated =
            self.translator
                .translate_batch(&segments, sanitized_hint, &resolved_target)?;

        if raw_translated.len() != segments.len() {
            return Err(EngineError::TranslationError(format!(
                "translator returned {} segments, expected {}",
                raw_translated.len(),
                segments.len()
            )));
        }

        let mut translated_graph = graph.clone();
        let mut final_segments = Vec::with_capacity(segments.len());
        let mut translated_count = 0usize;
        let mut preserved_verbatim_count = 0usize;

        let detected_source = raw_translated
            .first()
            .map(|s| s.source_language.clone())
            .unwrap_or_else(|| {
                sanitized_hint
                    .map(str::to_owned)
                    .unwrap_or_else(|| "und".to_owned())
            });

        for (input, output) in segments.into_iter().zip(raw_translated) {
            if output.node_id != input.node_id {
                return Err(EngineError::TranslationError(format!(
                    "translator returned mismatched node_id {} (expected {})",
                    output.node_id, input.node_id
                )));
            }

            let preserve_ws = translated_graph
                .nodes
                .get(&NodeId(input.node_id))
                .is_some_and(is_code_like_node);

            // Enforce verbatim preservation even if a custom translator modified a non-translatable segment.
            let (final_text, preserved_verbatim) = if !input.translatable
                || output.preserved_verbatim
            {
                (input.original_text.clone(), true)
            } else {
                let sanitized_out = sanitize_untrusted_text(&output.translated_text, preserve_ws);
                (sanitized_out, false)
            };

            if preserved_verbatim {
                preserved_verbatim_count += 1;
            } else {
                translated_count += 1;
            }

            if let Some(node) = translated_graph.nodes.get_mut(&NodeId(input.node_id)) {
                node.text = final_text.clone();
            }

            final_segments.push(TranslatedSegment {
                node_id: input.node_id,
                source_language: output.source_language,
                target_language: resolved_target.as_str().to_owned(),
                original_text: input.original_text,
                translated_text: final_text,
                preserved_verbatim,
            });
        }

        translated_graph.rebuild_hash_cache();

        let cached_payload = CachedTranslation {
            source_language: detected_source.clone(),
            target_language: resolved_target.as_str().to_owned(),
            translated_graph: translated_graph.clone(),
            segments: final_segments.clone(),
            translated_count,
            preserved_verbatim_count,
            last_used_tick: 0,
        };
        if let Ok(mut cache) = self.cache.lock() {
            cache.insert(cache_key, cached_payload);
        }

        Ok(TranslatedPageResult {
            source_language: detected_source,
            target_language: resolved_target.as_str().to_owned(),
            audience,
            translated_graph,
            segments: final_segments,
            translated_count,
            preserved_verbatim_count,
            cache_hit: false,
        })
    }
}
