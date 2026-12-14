use std::collections::BTreeMap;
use std::sync::Mutex;

use serde::{Deserialize, Serialize};

use crate::backend::{EngineError, WebEngineError};
use crate::semantic::{AriaRole, NodeId, SemanticGraph, SemanticNode};

use super::policy::{
    DEFAULT_TRANSLATION_CACHE_CAPACITY, TranslatedSegment, TranslationAudience, TranslationPolicy,
    TranslationSegment, TranslationTargetLanguage,
};
use super::translator::{DictionaryPageTranslator, PageTranslator};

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

#[derive(Debug, Clone)]
struct CachedTranslation {
    source_language: String,
    target_language: String,
    translated_graph: SemanticGraph,
    segments: Vec<TranslatedSegment>,
    translated_count: usize,
    preserved_verbatim_count: usize,
    last_used_tick: u64,
}

#[derive(Debug, Default)]
struct TranslationCache {
    capacity: usize,
    tick: u64,
    entries: BTreeMap<(u64, String), CachedTranslation>,
}

impl TranslationCache {
    fn new(capacity: usize) -> Self {
        Self {
            capacity,
            tick: 0,
            entries: BTreeMap::new(),
        }
    }

    fn get(&mut self, key: &(u64, String)) -> Option<CachedTranslation> {
        if self.capacity == 0 {
            return None;
        }
        self.tick = self.tick.saturating_add(1);
        let tick = self.tick;
        let entry = self.entries.get_mut(key)?;
        entry.last_used_tick = tick;
        Some(entry.clone())
    }

    fn insert(&mut self, key: (u64, String), mut value: CachedTranslation) {
        if self.capacity == 0 {
            return;
        }
        self.tick = self.tick.saturating_add(1);
        value.last_used_tick = self.tick;

        if !self.entries.contains_key(&key) && self.entries.len() >= self.capacity {
            // Evict the least-recently-used entry.
            if let Some(lru_key) = self
                .entries
                .iter()
                .min_by_key(|(_, v)| v.last_used_tick)
                .map(|(k, _)| k.clone())
            {
                self.entries.remove(&lru_key);
            }
        }
        self.entries.insert(key, value);
    }

    fn len(&self) -> usize {
        self.entries.len()
    }

    fn clear(&mut self) {
        self.entries.clear();
    }
}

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

/// Sanitizes untrusted page text by stripping ASCII/Unicode control characters and bidirectional
/// override/isolate characters (Trojan Source defense).
///
/// When `preserve_newlines_and_tabs` is `true` (e.g. for code blocks), `\n` and `\t` are retained
/// so code indentation stays 100% intact.
#[must_use]
pub fn sanitize_untrusted_text(input: &str, preserve_newlines_and_tabs: bool) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        if is_bidi_or_format_char(ch) {
            continue;
        }
        if ch.is_control() {
            if preserve_newlines_and_tabs && matches!(ch, '\n' | '\t') {
                out.push(ch);
            }
            continue;
        }
        out.push(ch);
    }
    out
}

pub(super) const fn is_bidi_or_format_char(ch: char) -> bool {
    matches!(
        ch,
        '\u{061C}'
            | '\u{200E}'
            | '\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2066}'..='\u{2069}'
            | '\u{FEFF}'
    )
}

fn is_code_like_node(node: &SemanticNode) -> bool {
    if node.role == AriaRole::CodeBlock {
        return true;
    }
    if let Some(tag) = node
        .attributes
        .get("tag")
        .or_else(|| node.attributes.get("data-tag"))
    {
        let lower = tag.trim().to_ascii_lowercase();
        if matches!(
            lower.as_str(),
            "code" | "pre" | "script" | "style" | "kbd" | "samp" | "var"
        ) {
            return true;
        }
    }
    false
}

fn is_segment_translatable(
    node: &SemanticNode,
    sanitized_text: &str,
    policy: &TranslationPolicy,
) -> bool {
    let trimmed = sanitized_text.trim();
    if trimmed.is_empty() {
        return false;
    }

    // Honor standard HTML `translate="no"` and `.notranslate` markers.
    if node
        .attributes
        .get("translate")
        .is_some_and(|v| v.trim().eq_ignore_ascii_case("no"))
    {
        return false;
    }
    if node.attributes.get("class").is_some_and(|cls| {
        cls.split_whitespace()
            .any(|tok| tok.eq_ignore_ascii_case("notranslate"))
    }) {
        return false;
    }

    if policy.preserve_code_blocks && is_code_like_node(node) {
        return false;
    }

    if policy.preserve_urls_and_identifiers && is_url_or_identifier(trimmed) {
        return false;
    }

    true
}

fn is_url_or_identifier(trimmed: &str) -> bool {
    // Pure numeric / punctuation / symbol strings (no alphabetic characters).
    if !trimmed.chars().any(char::is_alphabetic) {
        return true;
    }

    // Only single-token strings can be pure URLs, emails, paths, or code identifiers.
    if trimmed.chars().any(char::is_whitespace) {
        return false;
    }

    let lower = trimmed.to_ascii_lowercase();

    // Pure URLs and URIs.
    if lower.starts_with("http://")
        || lower.starts_with("https://")
        || lower.starts_with("ftp://")
        || lower.starts_with("ws://")
        || lower.starts_with("wss://")
        || lower.starts_with("file://")
        || lower.starts_with("mailto:")
        || lower.starts_with("www.")
        || lower.contains("://")
    {
        return true;
    }

    // Pure email address (`local@domain.tld`).
    if let Some((local, domain)) = trimmed.split_once('@')
        && !local.is_empty()
        && domain.contains('.')
        && !domain.starts_with('.')
        && !domain.ends_with('.')
    {
        return true;
    }

    // Pure filesystem or URL paths (e.g. `/api/v1/users`, `./src/lib.rs`, `crates/web-engine/src/lib.rs`).
    if trimmed.starts_with('/')
        || trimmed.starts_with("./")
        || trimmed.starts_with("../")
        || (trimmed.contains('/') && trimmed.is_ascii())
    {
        return true;
    }

    // Pure code/form identifiers: snake_case, scoped paths (`::`), call expressions (`()`),
    // arrows (`->`, `=>`), or camelCase/PascalCase with internal uppercase after lowercase.
    if trimmed.contains('_')
        || trimmed.contains("::")
        || trimmed.contains("->")
        || trimmed.contains("=>")
        || trimmed.contains("()")
    {
        return true;
    }

    // Detect camelCase / PascalCase (an uppercase ASCII letter immediately following a lowercase ASCII letter).
    let bytes = trimmed.as_bytes();
    bytes.is_ascii()
        && bytes
            .windows(2)
            .any(|w| w[0].is_ascii_lowercase() && w[1].is_ascii_uppercase())
}

pub(super) fn resolve_source_language(
    segments: &[TranslationSegment],
    source_lang_hint: Option<&str>,
    detect_fn: impl FnOnce(&str) -> String,
) -> String {
    if let Some(hint) = source_lang_hint
        && let Ok(valid) = TranslationTargetLanguage::parse(hint)
    {
        return valid.as_str().to_owned();
    }

    let mut sample = String::new();
    for seg in segments {
        if !seg.translatable || seg.original_text.trim().is_empty() {
            continue;
        }
        if !sample.is_empty() {
            sample.push(' ');
        }
        sample.push_str(seg.original_text.trim());
        if sample.len() >= 512 {
            break;
        }
    }

    if sample.is_empty() {
        "und".to_owned()
    } else {
        detect_fn(&sample)
    }
}

/// Deterministic zero-dependency heuristic language detector for BCP-47 primary subtags.
pub(super) fn detect_language_heuristic(sample: &str) -> String {
    let trimmed = sample.trim();
    if trimmed.is_empty() {
        return "und".to_owned();
    }

    // Script-based detection first (high precision).
    let mut has_kana = false;
    let mut has_hangul = false;
    let mut has_cjk = false;
    let mut has_cyrillic = false;
    let mut has_arabic = false;
    let mut has_greek = false;

    for ch in trimmed.chars() {
        match ch as u32 {
            0x3040..=0x30FF => has_kana = true,
            0xAC00..=0xD7AF => has_hangul = true,
            0x4E00..=0x9FFF => has_cjk = true,
            0x0400..=0x04FF => has_cyrillic = true,
            0x0600..=0x06FF => has_arabic = true,
            0x0370..=0x03FF => has_greek = true,
            _ => {}
        }
    }

    if has_kana {
        return "ja".to_owned();
    }
    if has_hangul {
        return "ko".to_owned();
    }
    if has_cjk {
        return "zh".to_owned();
    }
    if has_cyrillic {
        return "ru".to_owned();
    }
    if has_arabic {
        return "ar".to_owned();
    }
    if has_greek {
        return "el".to_owned();
    }

    let lower = trimmed.to_lowercase();
    let words: Vec<&str> = lower
        .split(|c: char| !c.is_alphabetic() && c != '-')
        .filter(|w| !w.is_empty())
        .collect();

    let score =
        |markers: &[&str]| -> usize { words.iter().filter(|w| markers.contains(w)).count() };

    let candidates = [
        (
            "it",
            score(&[
                "benvenuto",
                "accedi",
                "invia",
                "continua",
                "cerca",
                "salva",
                "impostazioni",
                "della",
                "nel",
                "con",
                "pagina",
            ]),
        ),
        (
            "fr",
            score(&[
                "bonjour",
                "bienvenue",
                "connexion",
                "envoyer",
                "continuer",
                "rechercher",
                "enregistrer",
                "avec",
                "pour",
                "dans",
            ]),
        ),
        (
            "es",
            score(&[
                "hola",
                "bienvenido",
                "enviar",
                "buscar",
                "guardar",
                "iniciar",
                "sesión",
                "para",
                "página",
            ]),
        ),
        (
            "de",
            score(&[
                "willkommen",
                "anmelden",
                "absenden",
                "suchen",
                "speichern",
                "und",
                "der",
                "die",
                "das",
            ]),
        ),
        (
            "pt",
            score(&[
                "bem-vindo",
                "entrar",
                "pesquisar",
                "salvar",
                "página",
                "você",
                "não",
            ]),
        ),
        (
            "en",
            score(&[
                "welcome", "hello", "sign", "submit", "continue", "search", "save", "settings",
                "the", "and", "for",
            ]),
        ),
    ];

    candidates
        .into_iter()
        .max_by_key(|&(_, s)| s)
        .filter(|&(_, s)| s > 0)
        .map_or_else(|| "und".to_owned(), |(lang, _)| lang.to_owned())
}
