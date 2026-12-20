use std::sync::Mutex;

use crate::backend::{EngineError, WebEngineError};
use crate::semantic::{NodeId, SemanticGraph};

use super::cache::{CachedTranslation, TranslationCache};
use super::language::resolve_source_language;
use super::text::{
    is_code_like_with_ancestors, is_node_translatable_in_graph, sanitize_untrusted_text,
};
use super::{
    AgentTranslationOverride, AuthorizedAgentTranslationOverride,
    DEFAULT_TRANSLATION_CACHE_CAPACITY, DictionaryPageTranslator, PageTranslator,
    ResolvedTranslationTarget, TranslatedPageResult, TranslatedSegment, TranslationAudience,
    TranslationOverrideProvenance, TranslationPolicy, TranslationSegment,
    TranslationTargetLanguage,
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
        self.translate_graph_with_override(
            graph,
            audience,
            requested_target_language,
            &AgentTranslationOverride::DefaultEnglish,
            TranslationOverrideProvenance::PolicyDefault,
            source_lang_hint,
        )
    }

    /// Translates `graph` for [`TranslationAudience::AiAgent`] using a provenance-verified
    /// [`AuthorizedAgentTranslationOverride`].
    ///
    /// - [`AuthorizedAgentTranslationOverride::default_english`] translates to exact English (`"en"`).
    /// - [`AuthorizedAgentTranslationOverride::user_requested_original_language`] keeps the site's
    ///   original language (passthrough with untrusted text sanitization and budget enforcement).
    /// - [`AuthorizedAgentTranslationOverride::user_requested_language`] translates into the
    ///   validated RFC 5646 BCP-47 language requested by the user.
    pub fn translate_graph_for_agent(
        &self,
        graph: &SemanticGraph,
        authorized_override: &AuthorizedAgentTranslationOverride,
        source_lang_hint: Option<&str>,
    ) -> Result<TranslatedPageResult, WebEngineError> {
        let english = TranslationTargetLanguage::english();
        self.translate_graph_with_override(
            graph,
            TranslationAudience::AiAgent,
            &english,
            authorized_override.override_mode(),
            authorized_override.provenance(),
            source_lang_hint,
        )
    }

    /// Translates `graph` for `audience` with an explicit [`AgentTranslationOverride`] and
    /// [`TranslationOverrideProvenance`], returning a [`TranslatedPageResult`] without mutating
    /// `graph`.
    ///
    /// # Fail-Closed Security Guarantees
    /// - If `audience` is [`TranslationAudience::AiAgent`] or [`TranslationAudience::NonAgenticLlm`]
    ///   and a non-default `agent_override` is passed with
    ///   [`TranslationOverrideProvenance::UntrustedWebContent`], this method fails closed with
    ///   [`EngineError::TranslationError`] so untrusted web content can never self-override the
    ///   agent's translation target.
    /// - Without [`TranslationOverrideProvenance::ExplicitUserRequest`], AI agents always default
    ///   to exact English (`"en"`).
    /// - Cache keys are isolated per `(merkle_root_hash, resolved_target_cache_key)` so
    ///   `OriginalLanguage` passthrough entries never collide with `"en"` or other BCP-47 targets.
    pub fn translate_graph_with_override(
        &self,
        graph: &SemanticGraph,
        audience: TranslationAudience,
        requested_target_language: &TranslationTargetLanguage,
        agent_override: &AgentTranslationOverride,
        provenance: TranslationOverrideProvenance,
        source_lang_hint: Option<&str>,
    ) -> Result<TranslatedPageResult, WebEngineError> {
        if matches!(
            audience,
            TranslationAudience::AiAgent | TranslationAudience::NonAgenticLlm
        ) && agent_override.is_custom_override()
            && provenance == TranslationOverrideProvenance::UntrustedWebContent
        {
            return Err(EngineError::TranslationError(
                "untrusted web content cannot override AI agent translation target".to_owned(),
            ));
        }

        let resolved_target = self.policy.resolve_target_with_override(
            audience,
            requested_target_language,
            agent_override,
            provenance,
        );

        let canonical_hint = source_lang_hint
            .map(str::trim)
            .filter(|h| !h.is_empty())
            .and_then(|h| TranslationTargetLanguage::parse(h).ok());
        let sanitized_hint = canonical_hint
            .as_ref()
            .map(TranslationTargetLanguage::as_str);

        let root_hash = graph.merkle_root_hash();
        let cache_key = (root_hash, resolved_target.cache_key_tag(sanitized_hint));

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
            let preserve_whitespace = is_code_like_with_ancestors(graph, node_id);
            let sanitized = sanitize_untrusted_text(&node.text, preserve_whitespace);
            total_bytes = total_bytes.saturating_add(sanitized.len());
            if total_bytes > self.policy.max_total_bytes {
                return Err(EngineError::TranslationError(format!(
                    "total segment bytes {total_bytes} exceeds policy limit of {}",
                    self.policy.max_total_bytes
                )));
            }

            let translatable =
                is_node_translatable_in_graph(graph, node_id, &sanitized, &self.policy);
            segments.push(TranslationSegment {
                node_id: node_id.0,
                original_text: sanitized,
                role: node.role.as_str().to_owned(),
                translatable,
            });
        }

        let mut translated_graph = graph.clone();
        let mut final_segments = Vec::with_capacity(segments.len());
        let mut translated_count = 0usize;
        let mut preserved_verbatim_count = 0usize;

        let (detected_source, effective_target_lang) = match &resolved_target {
            ResolvedTranslationTarget::OriginalLanguage => {
                let detected = resolve_source_language(&segments, sanitized_hint, |sample| {
                    self.translator.detect_language(sample)
                });
                for input in segments {
                    if let Some(node) = translated_graph.nodes.get_mut(&NodeId(input.node_id)) {
                        node.text = input.original_text.clone();
                    }
                    preserved_verbatim_count += 1;
                    final_segments.push(TranslatedSegment {
                        node_id: input.node_id,
                        source_language: detected.clone(),
                        target_language: detected.clone(),
                        original_text: input.original_text.clone(),
                        translated_text: input.original_text,
                        preserved_verbatim: true,
                    });
                }
                (detected.clone(), detected)
            }
            ResolvedTranslationTarget::TargetLanguage(target_lang) => {
                let raw_translated =
                    self.translator
                        .translate_batch(&segments, sanitized_hint, target_lang)?;

                if raw_translated.len() != segments.len() {
                    return Err(EngineError::TranslationError(format!(
                        "translator returned {} segments, expected {}",
                        raw_translated.len(),
                        segments.len()
                    )));
                }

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

                    let preserve_ws =
                        is_code_like_with_ancestors(&translated_graph, NodeId(input.node_id));

                    // Enforce verbatim preservation even if a custom translator modified a non-translatable segment.
                    let (final_text, preserved_verbatim) =
                        if !input.translatable || output.preserved_verbatim {
                            (input.original_text.clone(), true)
                        } else {
                            let sanitized_out =
                                sanitize_untrusted_text(&output.translated_text, preserve_ws);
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
                        target_language: target_lang.as_str().to_owned(),
                        original_text: input.original_text,
                        translated_text: final_text,
                        preserved_verbatim,
                    });
                }

                (detected_source, target_lang.as_str().to_owned())
            }
        };

        translated_graph.rebuild_hash_cache();

        let cached_payload = CachedTranslation {
            source_language: detected_source.clone(),
            target_language: effective_target_lang.clone(),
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
            target_language: effective_target_lang,
            audience,
            translated_graph,
            segments: final_segments,
            translated_count,
            preserved_verbatim_count,
            cache_hit: false,
        })
    }
}
