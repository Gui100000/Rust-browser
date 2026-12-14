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

use std::collections::BTreeMap;
use std::fmt;
use std::sync::Mutex;

use serde::{Deserialize, Serialize};

use crate::backend::{EngineError, WebEngineError};
use crate::semantic::{AriaRole, NodeId, SemanticGraph, SemanticNode};

/// Default maximum number of semantic segments translated in a single page pass.
pub const DEFAULT_MAX_TRANSLATION_SEGMENTS: usize = 2_048;

/// Default maximum total UTF-8 byte budget across all segments in a single page pass (512 KiB).
pub const DEFAULT_MAX_TRANSLATION_BYTES: usize = 512 * 1024;

/// Default bounded cache capacity (number of `(merkle_root_hash, target_language)` entries).
pub const DEFAULT_TRANSLATION_CACHE_CAPACITY: usize = 64;

/// Maximum permitted byte length of a BCP-47 language tag.
const MAX_BCP47_TAG_LEN: usize = 64;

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

/// Validated, canonically cased BCP-47 language tag (e.g. `"en"`, `"it"`, `"pt-BR"`, `"zh-Hans"`).
///
/// Rejects empty tags, whitespace, ASCII/Unicode control or bidirectional override characters,
/// non-ASCII characters, malformed subtags, and dangling extension singletons.
///
/// # Examples
///
/// ```rust
/// use web_engine::TranslationTargetLanguage;
///
/// let en = TranslationTargetLanguage::english();
/// assert_eq!(en.as_str(), "en");
///
/// let pt_br = TranslationTargetLanguage::parse("pt-br").expect("valid BCP-47 tag");
/// assert_eq!(pt_br.as_str(), "pt-BR");
///
/// let zh_hans = TranslationTargetLanguage::parse("zh-hans").expect("valid BCP-47 tag");
/// assert_eq!(zh_hans.as_str(), "zh-Hans");
///
/// assert!(TranslationTargetLanguage::parse("").is_err());
/// assert!(TranslationTargetLanguage::parse("en us").is_err());
/// ```
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct TranslationTargetLanguage(String);

impl TranslationTargetLanguage {
    /// Returns the canonical exact English (`"en"`) target language tag.
    #[must_use]
    pub fn english() -> Self {
        Self("en".to_owned())
    }

    /// Parses and validates a BCP-47 language tag, normalizing subtag casing per RFC 5646 §2.1.1.
    ///
    /// Returns [`EngineError::TranslationError`] if `raw` is empty, contains whitespace or control
    /// characters, exceeds length bounds, or violates BCP-47 subtag syntax.
    pub fn parse(raw: &str) -> Result<Self, WebEngineError> {
        if raw.is_empty() {
            return Err(EngineError::TranslationError(
                "BCP-47 language tag cannot be empty".to_owned(),
            ));
        }
        if raw.len() > MAX_BCP47_TAG_LEN {
            return Err(EngineError::TranslationError(format!(
                "BCP-47 language tag exceeds maximum length of {MAX_BCP47_TAG_LEN} bytes"
            )));
        }
        if raw
            .chars()
            .any(|c| c.is_control() || c.is_whitespace() || is_bidi_or_format_char(c))
        {
            return Err(EngineError::TranslationError(
                "BCP-47 language tag must not contain whitespace, control, or bidi characters"
                    .to_owned(),
            ));
        }
        if !raw.is_ascii() {
            return Err(EngineError::TranslationError(
                "BCP-47 language tag must contain only ASCII characters".to_owned(),
            ));
        }
        if raw.starts_with('-') || raw.ends_with('-') {
            return Err(EngineError::TranslationError(
                "BCP-47 language tag must not start or end with '-'".to_owned(),
            ));
        }

        let subtags: Vec<&str> = raw.split('-').collect();
        if subtags.iter().any(|s| s.is_empty()) {
            return Err(EngineError::TranslationError(
                "BCP-47 language tag contains an empty subtag".to_owned(),
            ));
        }

        // Validate primary language subtag: 2..=3 ASCII alphabetic characters (ISO 639).
        let primary = subtags[0];
        if !(2..=3).contains(&primary.len()) || !primary.bytes().all(|b| b.is_ascii_alphabetic()) {
            return Err(EngineError::TranslationError(format!(
                "invalid BCP-47 primary language subtag '{primary}'"
            )));
        }

        let mut canonical = Vec::with_capacity(subtags.len());
        canonical.push(primary.to_ascii_lowercase());

        let mut in_extension_or_private = false;
        let mut expecting_ext_value = false;
        let mut seen_script = false;
        let mut seen_region = false;

        for &subtag in &subtags[1..] {
            if !(1..=8).contains(&subtag.len())
                || !subtag.bytes().all(|b| b.is_ascii_alphanumeric())
            {
                return Err(EngineError::TranslationError(format!(
                    "invalid BCP-47 subtag '{subtag}'"
                )));
            }

            if expecting_ext_value {
                if subtag.len() < 2 {
                    return Err(EngineError::TranslationError(format!(
                        "BCP-47 extension singleton must be followed by a 2..=8 char subtag, got '{subtag}'"
                    )));
                }
                canonical.push(subtag.to_ascii_lowercase());
                expecting_ext_value = false;
                continue;
            }

            if subtag.len() == 1 {
                // Extension or private-use singleton (e.g. `x` or `u` or `t`).
                in_extension_or_private = true;
                expecting_ext_value = true;
                canonical.push(subtag.to_ascii_lowercase());
                continue;
            }

            if in_extension_or_private {
                canonical.push(subtag.to_ascii_lowercase());
                continue;
            }

            // Script subtag: 4 ALPHA (Title Case, e.g. `Hans`, `Latn`).
            if !seen_script
                && !seen_region
                && subtag.len() == 4
                && subtag.bytes().all(|b| b.is_ascii_alphabetic())
            {
                seen_script = true;
                let mut chars = subtag.chars();
                let mut formatted = String::with_capacity(4);
                if let Some(first) = chars.next() {
                    formatted.push(first.to_ascii_uppercase());
                }
                for ch in chars {
                    formatted.push(ch.to_ascii_lowercase());
                }
                canonical.push(formatted);
                continue;
            }

            // Region subtag: 2 ALPHA (UPPERCASE, e.g. `BR`, `US`) or 3 DIGIT (e.g. `419`).
            if !seen_region
                && ((subtag.len() == 2 && subtag.bytes().all(|b| b.is_ascii_alphabetic()))
                    || (subtag.len() == 3 && subtag.bytes().all(|b| b.is_ascii_digit())))
            {
                seen_region = true;
                canonical.push(subtag.to_ascii_uppercase());
                continue;
            }

            // Variant subtag: 5..=8 ALPHANUM or DIGIT + 3 ALPHANUM.
            let is_variant = (5..=8).contains(&subtag.len())
                || (subtag.len() == 4 && subtag.as_bytes()[0].is_ascii_digit());
            if is_variant {
                canonical.push(subtag.to_ascii_lowercase());
                continue;
            }

            return Err(EngineError::TranslationError(format!(
                "invalid or misplaced BCP-47 subtag '{subtag}'"
            )));
        }

        if expecting_ext_value {
            return Err(EngineError::TranslationError(
                "BCP-47 language tag ends with a dangling extension singleton".to_owned(),
            ));
        }

        Ok(Self(canonical.join("-")))
    }

    /// Returns the validated BCP-47 tag as a string slice.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Returns the primary ISO 639 language subtag (e.g. `"pt"` for `"pt-BR"`, `"zh"` for `"zh-Hans"`).
    #[must_use]
    pub fn primary_subtag(&self) -> &str {
        self.0.split('-').next().unwrap_or(&self.0)
    }

    /// Returns `true` when this target language is exact English (`"en"`).
    #[must_use]
    pub fn is_english(&self) -> bool {
        self.0.eq_ignore_ascii_case("en")
    }
}

impl fmt::Display for TranslationTargetLanguage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl AsRef<str> for TranslationTargetLanguage {
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

/// Policy governing target language resolution, verbatim preservation, and resource budgets.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TranslationPolicy {
    /// When `true` (default), [`TranslationAudience::NonAgenticLlm`] is forced to exact English
    /// (`"en"`). Note that [`TranslationAudience::AiAgent`] is **always** forced to exact English
    /// regardless of this flag.
    pub force_english_for_ai: bool,
    /// When `true` (default), `<code>`, `<pre>`, `<script>`, `<style>`, and [`AriaRole::CodeBlock`]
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
}

/// Extracted segment from a [`SemanticNode`] submitted to a [`PageTranslator`].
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
    /// Stable numeric node identifier (`NodeId.0`) matching the source [`SemanticNode`].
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

/// Pluggable 100% Pure-Rust page translator backend (`Send + Sync`).
pub trait PageTranslator: Send + Sync {
    /// Translates a batch of extracted [`TranslationSegment`]s into `target_lang`.
    fn translate_batch(
        &self,
        segments: &[TranslationSegment],
        source_lang_hint: Option<&str>,
        target_lang: &TranslationTargetLanguage,
    ) -> Result<Vec<TranslatedSegment>, WebEngineError>;

    /// Detects the probable BCP-47 source language tag from a text sample (or `"und"` if unknown).
    fn detect_language(&self, sample: &str) -> String;
}

/// Verbatim passthrough [`PageTranslator`] that preserves all text unchanged while tagging
/// detected/hinted source and target language metadata.
#[derive(Debug, Clone, Copy, Default)]
pub struct PassthroughPageTranslator;

impl PassthroughPageTranslator {
    /// Creates a new [`PassthroughPageTranslator`].
    #[must_use]
    pub const fn new() -> Self {
        Self
    }
}

impl PageTranslator for PassthroughPageTranslator {
    fn translate_batch(
        &self,
        segments: &[TranslationSegment],
        source_lang_hint: Option<&str>,
        target_lang: &TranslationTargetLanguage,
    ) -> Result<Vec<TranslatedSegment>, WebEngineError> {
        let detected =
            resolve_source_language(segments, source_lang_hint, |s| self.detect_language(s));
        let target = target_lang.as_str().to_owned();

        Ok(segments
            .iter()
            .map(|seg| TranslatedSegment {
                node_id: seg.node_id,
                source_language: detected.clone(),
                target_language: target.clone(),
                original_text: seg.original_text.clone(),
                translated_text: seg.original_text.clone(),
                preserved_verbatim: true,
            })
            .collect())
    }

    fn detect_language(&self, sample: &str) -> String {
        detect_language_heuristic(sample)
    }
}

/// Zero-dependency deterministic Pure-Rust phrase/glossary [`PageTranslator`].
///
/// Suitable for offline tests, air-gapped environments, and deterministic local UI glossaries.
/// Supports exact phrase lookups (case-insensitive) and token-level glossary substitution with
/// punctuation preservation, falling back cleanly to verbatim text when no glossary entry matches.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DictionaryPageTranslator {
    /// Map of `(target_lang_lowercase, source_phrase_lowercase) -> translated_text`.
    entries: BTreeMap<(String, String), String>,
}

impl Default for DictionaryPageTranslator {
    fn default() -> Self {
        Self::with_builtin_glossary()
    }
}

impl DictionaryPageTranslator {
    /// Creates an empty [`DictionaryPageTranslator`] with no glossary entries.
    #[must_use]
    pub fn new() -> Self {
        Self {
            entries: BTreeMap::new(),
        }
    }

    /// Creates a [`DictionaryPageTranslator`] preloaded with a deterministic multilingual web UI
    /// glossary covering `en`, `it`, `fr`, `es`, `de`, `pt-BR`, `ja`, and `zh-Hans`.
    #[must_use]
    pub fn with_builtin_glossary() -> Self {
        let mut translator = Self::new();
        let builtin: &[(&str, &str, &str)] = &[
            // -> English (en) for AI agents & English readers
            ("en", "benvenuto", "Welcome"),
            ("en", "benvenuto nel browser", "Welcome to the browser"),
            ("en", "accedi", "Sign in"),
            ("en", "invia", "Submit"),
            ("en", "continua", "Continue"),
            ("en", "cerca", "Search"),
            ("en", "salva", "Save"),
            ("en", "annulla", "Cancel"),
            ("en", "impostazioni", "Settings"),
            ("en", "documentazione", "Documentation"),
            ("en", "bonjour", "Hello"),
            ("en", "bienvenue", "Welcome"),
            ("en", "connexion", "Sign in"),
            ("en", "envoyer", "Submit"),
            ("en", "continuer", "Continue"),
            ("en", "rechercher", "Search"),
            ("en", "enregistrer", "Save"),
            ("en", "hola", "Hello"),
            ("en", "bienvenido", "Welcome"),
            ("en", "iniciar sesión", "Sign in"),
            ("en", "enviar", "Submit"),
            ("en", "buscar", "Search"),
            ("en", "guardar", "Save"),
            ("en", "willkommen", "Welcome"),
            ("en", "anmelden", "Sign in"),
            ("en", "absenden", "Submit"),
            ("en", "suchen", "Search"),
            ("en", "speichern", "Save"),
            ("en", "bem-vindo", "Welcome"),
            ("en", "entrar", "Sign in"),
            ("en", "ようこそ", "Welcome"),
            ("en", "ログイン", "Sign in"),
            ("en", "送信", "Submit"),
            ("en", "検索", "Search"),
            ("en", "欢迎", "Welcome"),
            ("en", "登录", "Sign in"),
            ("en", "提交", "Submit"),
            ("en", "搜索", "Search"),
            // -> Italian (it)
            ("it", "welcome", "Benvenuto"),
            ("it", "sign in", "Accedi"),
            ("it", "submit", "Invia"),
            ("it", "continue", "Continua"),
            ("it", "search", "Cerca"),
            ("it", "save", "Salva"),
            ("it", "cancel", "Annulla"),
            ("it", "settings", "Impostazioni"),
            // -> French (fr)
            ("fr", "welcome", "Bienvenue"),
            ("fr", "hello", "Bonjour"),
            ("fr", "sign in", "Connexion"),
            ("fr", "submit", "Envoyer"),
            ("fr", "continue", "Continuer"),
            ("fr", "search", "Rechercher"),
            ("fr", "save", "Enregistrer"),
            // -> Spanish (es)
            ("es", "welcome", "Bienvenido"),
            ("es", "hello", "Hola"),
            ("es", "sign in", "Iniciar sesión"),
            ("es", "submit", "Enviar"),
            ("es", "continue", "Continuar"),
            ("es", "search", "Buscar"),
            ("es", "save", "Guardar"),
            // -> German (de)
            ("de", "welcome", "Willkommen"),
            ("de", "sign in", "Anmelden"),
            ("de", "submit", "Absenden"),
            ("de", "search", "Suchen"),
            ("de", "save", "Speichern"),
            // -> Portuguese Brazil (pt-BR)
            ("pt-br", "welcome", "Bem-vindo"),
            ("pt-br", "sign in", "Entrar"),
            ("pt-br", "submit", "Enviar"),
            ("pt-br", "search", "Pesquisar"),
            ("pt-br", "save", "Salvar"),
            // -> Japanese (ja)
            ("ja", "welcome", "ようこそ"),
            ("ja", "sign in", "ログイン"),
            ("ja", "submit", "送信"),
            ("ja", "search", "検索"),
            // -> Simplified Chinese (zh-Hans)
            ("zh-hans", "welcome", "欢迎"),
            ("zh-hans", "sign in", "登录"),
            ("zh-hans", "submit", "提交"),
            ("zh-hans", "search", "搜索"),
        ];
        for &(target, source, translated) in builtin {
            translator.insert_entry(target, source, translated);
        }
        translator
    }

    /// Inserts a glossary mapping for `target_lang` (normalized lowercase) from `source_phrase`
    /// (normalized lowercase & trimmed) to `translated_phrase`.
    pub fn insert_entry(
        &mut self,
        target_lang: &str,
        source_phrase: &str,
        translated_phrase: impl Into<String>,
    ) {
        let lang_key = target_lang.trim().to_ascii_lowercase();
        let phrase_key = source_phrase.trim().to_lowercase();
        if !lang_key.is_empty() && !phrase_key.is_empty() {
            self.entries
                .insert((lang_key, phrase_key), translated_phrase.into());
        }
    }

    /// Builder-style helper inserting a glossary mapping and returning `self`.
    #[must_use]
    pub fn with_entry(
        mut self,
        target_lang: &str,
        source_phrase: &str,
        translated_phrase: impl Into<String>,
    ) -> Self {
        self.insert_entry(target_lang, source_phrase, translated_phrase);
        self
    }

    fn lookup(&self, target_lang: &TranslationTargetLanguage, key: &str) -> Option<&str> {
        let exact_lang = target_lang.as_str().to_ascii_lowercase();
        if let Some(val) = self.entries.get(&(exact_lang.clone(), key.to_owned())) {
            return Some(val.as_str());
        }
        let primary = target_lang.primary_subtag().to_ascii_lowercase();
        if primary != exact_lang
            && let Some(val) = self.entries.get(&(primary, key.to_owned()))
        {
            return Some(val.as_str());
        }
        None
    }

    fn translate_text(
        &self,
        text: &str,
        target_lang: &TranslationTargetLanguage,
    ) -> (String, bool) {
        let trimmed = text.trim();
        if trimmed.is_empty() {
            return (text.to_owned(), true);
        }

        // 1. Exact phrase match (case-insensitive).
        let lowered = trimmed.to_lowercase();
        if let Some(found) = self.lookup(target_lang, &lowered) {
            return (found.to_owned(), false);
        }

        // 2. Word-by-word glossary substitution preserving surrounding punctuation.
        let mut any_replaced = false;
        let mut out_tokens = Vec::new();
        for token in trimmed.split_whitespace() {
            let (prefix, core, suffix) = split_token_punctuation(token);
            if !core.is_empty()
                && let Some(found) = self.lookup(target_lang, &core.to_lowercase())
            {
                any_replaced = true;
                out_tokens.push(format!("{prefix}{found}{suffix}"));
            } else {
                out_tokens.push(token.to_owned());
            }
        }

        if any_replaced {
            (out_tokens.join(" "), false)
        } else {
            (text.to_owned(), true)
        }
    }
}

impl PageTranslator for DictionaryPageTranslator {
    fn translate_batch(
        &self,
        segments: &[TranslationSegment],
        source_lang_hint: Option<&str>,
        target_lang: &TranslationTargetLanguage,
    ) -> Result<Vec<TranslatedSegment>, WebEngineError> {
        let source_lang =
            resolve_source_language(segments, source_lang_hint, |s| self.detect_language(s));
        let target_str = target_lang.as_str().to_owned();
        let same_language = source_lang.eq_ignore_ascii_case(&target_str);

        let mut results = Vec::with_capacity(segments.len());
        for seg in segments {
            if !seg.translatable || same_language {
                results.push(TranslatedSegment {
                    node_id: seg.node_id,
                    source_language: source_lang.clone(),
                    target_language: target_str.clone(),
                    original_text: seg.original_text.clone(),
                    translated_text: seg.original_text.clone(),
                    preserved_verbatim: true,
                });
            } else {
                let (translated_text, preserved_verbatim) =
                    self.translate_text(&seg.original_text, target_lang);
                results.push(TranslatedSegment {
                    node_id: seg.node_id,
                    source_language: source_lang.clone(),
                    target_language: target_str.clone(),
                    original_text: seg.original_text.clone(),
                    translated_text,
                    preserved_verbatim,
                });
            }
        }

        Ok(results)
    }

    fn detect_language(&self, sample: &str) -> String {
        detect_language_heuristic(sample)
    }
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

const fn is_bidi_or_format_char(ch: char) -> bool {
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

fn split_token_punctuation(token: &str) -> (&str, &str, &str) {
    let start = token
        .find(|c: char| c.is_alphanumeric())
        .unwrap_or(token.len());
    let end = token
        .rfind(|c: char| c.is_alphanumeric())
        .map_or(start, |idx| {
            idx + token[idx..].chars().next().map_or(0, char::len_utf8)
        });
    (&token[..start], &token[start..end], &token[end..])
}

fn resolve_source_language(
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
fn detect_language_heuristic(sample: &str) -> String {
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

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;
    use crate::backend::{PureRustWebEngine, WebEngineBackend};
    use crate::semantic::{AriaStates, BoundingBox};

    struct ArcCountingTranslator {
        inner: DictionaryPageTranslator,
        calls: Arc<AtomicUsize>,
    }

    impl PageTranslator for ArcCountingTranslator {
        fn translate_batch(
            &self,
            segments: &[TranslationSegment],
            source_lang_hint: Option<&str>,
            target_lang: &TranslationTargetLanguage,
        ) -> Result<Vec<TranslatedSegment>, WebEngineError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            self.inner
                .translate_batch(segments, source_lang_hint, target_lang)
        }

        fn detect_language(&self, sample: &str) -> String {
            self.inner.detect_language(sample)
        }
    }

    fn sample_italian_graph() -> SemanticGraph {
        let mut graph = SemanticGraph::new("https://example.it/docs", "Guida");

        let mut heading = SemanticNode::new(NodeId(1), AriaRole::Heading, "Benvenuto");
        heading
            .attributes
            .insert("aria-level".to_owned(), "1".to_owned());
        heading.bounds = Some(BoundingBox {
            x: 16.0,
            y: 16.0,
            width: 300.0,
            height: 40.0,
        });

        let mut button = SemanticNode::new(NodeId(2), AriaRole::Button, "Accedi").with_aria_states(
            &AriaStates {
                required: true,
                ..AriaStates::default()
            },
        );
        button
            .attributes
            .insert("name".to_owned(), "auth_submit_btn".to_owned());
        button.bounds = Some(BoundingBox {
            x: 16.0,
            y: 72.0,
            width: 120.0,
            height: 36.0,
        });

        let code = SemanticNode::new(
            NodeId(3),
            AriaRole::CodeBlock,
            "fn main() {\n    println!(\"Benvenuto\");\n}",
        );

        let mut link = SemanticNode::new(NodeId(4), AriaRole::Link, "https://example.it/api/v1");
        link.attributes
            .insert("href".to_owned(), "https://example.it/api/v1".to_owned());

        let identifier = SemanticNode::new(NodeId(5), AriaRole::TextBox, "user_email_address");

        let mut root = SemanticNode::new(NodeId(100), AriaRole::Document, "");
        root.children = vec![NodeId(1), NodeId(2), NodeId(3), NodeId(4), NodeId(5)];

        graph.upsert_node(root);
        graph.upsert_node(heading);
        graph.upsert_node(button);
        graph.upsert_node(code);
        graph.upsert_node(link);
        graph.upsert_node(identifier);
        graph.root_id = Some(NodeId(100));
        graph.rebuild_hash_cache();
        graph
    }

    #[test]
    fn ai_agent_always_receives_exact_english_while_human_receives_any_bcp47() {
        let engine = WebPageTranslationEngine::with_default_dictionary();
        let italian_graph = sample_italian_graph();

        // Even if an AI agent requests Japanese, policy forces exact English (`en`).
        let ja = TranslationTargetLanguage::parse("ja").expect("valid ja");
        let ai_result = engine
            .translate_graph(
                &italian_graph,
                TranslationAudience::AiAgent,
                &ja,
                Some("it"),
            )
            .expect("AI agent translation should succeed");

        assert_eq!(ai_result.target_language, "en");
        assert_eq!(ai_result.audience, TranslationAudience::AiAgent);
        assert_eq!(ai_result.translated_graph.nodes[&NodeId(1)].text, "Welcome");
        assert_eq!(ai_result.translated_graph.nodes[&NodeId(2)].text, "Sign in");

        // NonAgenticLlm defaults to exact English when `force_english_for_ai = true`.
        let llm_result = engine
            .translate_graph(
                &italian_graph,
                TranslationAudience::NonAgenticLlm,
                &ja,
                Some("it"),
            )
            .expect("NonAgenticLlm translation should succeed");
        assert_eq!(llm_result.target_language, "en");

        // When `force_english_for_ai = false`, NonAgenticLlm honors requested target language,
        // while AiAgent STILL enforces exact English.
        let relaxed_engine =
            WebPageTranslationEngine::with_default_dictionary().with_policy(TranslationPolicy {
                force_english_for_ai: false,
                ..TranslationPolicy::default()
            });
        let english_graph = {
            let mut g = SemanticGraph::new("https://example.org", "Home");
            g.upsert_node(SemanticNode::new(NodeId(1), AriaRole::Heading, "Welcome"));
            g.upsert_node(SemanticNode::new(NodeId(2), AriaRole::Button, "Submit"));
            g.rebuild_hash_cache();
            g
        };

        let llm_ja = relaxed_engine
            .translate_graph(
                &english_graph,
                TranslationAudience::NonAgenticLlm,
                &ja,
                Some("en"),
            )
            .expect("relaxed NonAgenticLlm should translate to ja");
        assert_eq!(llm_ja.target_language, "ja");
        assert_eq!(llm_ja.translated_graph.nodes[&NodeId(1)].text, "ようこそ");

        let ai_still_en = relaxed_engine
            .translate_graph(
                &english_graph,
                TranslationAudience::AiAgent,
                &ja,
                Some("en"),
            )
            .expect("AiAgent must still force English");
        assert_eq!(ai_still_en.target_language, "en");

        // Human user can select any valid BCP-47 language (`it`, `fr`, `es`, `de`, `pt-BR`, `zh-Hans`, `ja`).
        for (tag, expected_welcome) in [
            ("it", "Benvenuto"),
            ("fr", "Bienvenue"),
            ("es", "Bienvenido"),
            ("de", "Willkommen"),
            ("pt-BR", "Bem-vindo"),
            ("zh-Hans", "欢迎"),
            ("ja", "ようこそ"),
        ] {
            let target = TranslationTargetLanguage::parse(tag).expect("valid BCP-47 tag");
            let human_res = engine
                .translate_graph(
                    &english_graph,
                    TranslationAudience::Human,
                    &target,
                    Some("en"),
                )
                .expect("human translation should succeed");
            assert_eq!(human_res.target_language, tag);
            assert_eq!(human_res.audience, TranslationAudience::Human);
            assert_eq!(
                human_res.translated_graph.nodes[&NodeId(1)].text,
                expected_welcome
            );
        }
    }

    #[test]
    fn code_blocks_urls_and_identifiers_are_preserved_verbatim() {
        let engine = WebPageTranslationEngine::with_default_dictionary();
        let graph = sample_italian_graph();
        let en = TranslationTargetLanguage::english();

        let result = engine
            .translate_graph(&graph, TranslationAudience::AiAgent, &en, Some("it"))
            .expect("translation should succeed");

        // Code block retains exact indentation and content.
        assert_eq!(
            result.translated_graph.nodes[&NodeId(3)].text,
            "fn main() {\n    println!(\"Benvenuto\");\n}"
        );
        // Pure URL is preserved verbatim.
        assert_eq!(
            result.translated_graph.nodes[&NodeId(4)].text,
            "https://example.it/api/v1"
        );
        // Code/form identifier is preserved verbatim.
        assert_eq!(
            result.translated_graph.nodes[&NodeId(5)].text,
            "user_email_address"
        );

        let code_seg = result
            .segments
            .iter()
            .find(|s| s.node_id == 3)
            .expect("code segment");
        assert!(code_seg.preserved_verbatim);

        let url_seg = result
            .segments
            .iter()
            .find(|s| s.node_id == 4)
            .expect("url segment");
        assert!(url_seg.preserved_verbatim);

        let id_seg = result
            .segments
            .iter()
            .find(|s| s.node_id == 5)
            .expect("identifier segment");
        assert!(id_seg.preserved_verbatim);

        // 2 translated (Heading + Button), 4 preserved verbatim (CodeBlock + Link URL + Identifier + empty Document).
        assert_eq!(result.translated_count, 2);
        assert_eq!(result.preserved_verbatim_count, 4);
    }

    #[test]
    fn reversible_segment_mapping_and_structure_preservation() {
        let engine = WebPageTranslationEngine::with_default_dictionary();
        let original = sample_italian_graph();
        let en = TranslationTargetLanguage::english();

        let result = engine
            .translate_graph(&original, TranslationAudience::Human, &en, Some("it"))
            .expect("translation should succeed");

        // Original graph is completely untouched.
        assert_eq!(original.nodes[&NodeId(1)].text, "Benvenuto");
        assert_eq!(original.nodes[&NodeId(2)].text, "Accedi");

        // Translated graph preserves node_ids, ARIA roles, attributes, children, and bounds 1-to-1.
        assert_eq!(result.translated_graph.nodes.len(), original.nodes.len());
        assert_eq!(result.translated_graph.root_id, original.root_id);
        for (&id, orig_node) in &original.nodes {
            let trans_node = &result.translated_graph.nodes[&id];
            assert_eq!(trans_node.id, orig_node.id);
            assert_eq!(trans_node.role, orig_node.role);
            assert_eq!(trans_node.attributes, orig_node.attributes);
            assert_eq!(trans_node.children, orig_node.children);
            assert_eq!(trans_node.bounds, orig_node.bounds);
        }

        // Reversible lookup helpers work for human toggle back to original language.
        assert_eq!(result.original_text_for_node(1), Some("Benvenuto"));
        assert_eq!(result.translated_text_for_node(1), Some("Welcome"));

        let restored = result.restore_original_graph();
        assert_eq!(restored, original);
        assert_eq!(restored.merkle_root_hash(), original.merkle_root_hash());
    }

    #[test]
    fn cache_hits_on_identical_merkle_root_and_invalidates_on_dom_change() {
        let calls_ref = Arc::new(AtomicUsize::new(0));
        let engine = WebPageTranslationEngine::new(Box::new(ArcCountingTranslator {
            inner: DictionaryPageTranslator::with_builtin_glossary(),
            calls: Arc::clone(&calls_ref),
        }))
        .with_cache_capacity(2);

        let mut graph = sample_italian_graph();
        let en = TranslationTargetLanguage::english();

        // First translation -> cache miss.
        let first = engine
            .translate_graph(&graph, TranslationAudience::AiAgent, &en, Some("it"))
            .expect("first translation");
        assert!(!first.cache_hit);
        assert_eq!(calls_ref.load(Ordering::SeqCst), 1);

        // Second translation of identical graph -> cache hit (0 extra translator calls).
        let second = engine
            .translate_graph(&graph, TranslationAudience::Human, &en, Some("it"))
            .expect("second translation");
        assert!(second.cache_hit);
        assert_eq!(second.audience, TranslationAudience::Human);
        assert_eq!(calls_ref.load(Ordering::SeqCst), 1);

        // Mutating DOM changes Merkle root hash -> cache miss.
        graph.upsert_node(SemanticNode::new(NodeId(2), AriaRole::Button, "Invia"));
        let third = engine
            .translate_graph(&graph, TranslationAudience::AiAgent, &en, Some("it"))
            .expect("third translation after DOM change");
        assert!(!third.cache_hit);
        assert_eq!(third.translated_graph.nodes[&NodeId(2)].text, "Submit");
        assert_eq!(calls_ref.load(Ordering::SeqCst), 2);
        assert_eq!(engine.cache_len(), 2);

        // Third distinct entry evicts LRU entry so cache remains bounded at capacity 2.
        let fr = TranslationTargetLanguage::parse("fr").expect("valid fr");
        let _ = engine
            .translate_graph(&graph, TranslationAudience::Human, &fr, Some("it"))
            .expect("fr translation");
        assert_eq!(engine.cache_len(), 2);
    }

    #[test]
    fn invalid_bcp47_tags_rejected_and_control_bidi_sanitized() {
        for invalid in [
            "",
            "   ",
            "en us",
            "en\n",
            "en\x00",
            "en\u{202E}",
            "-en",
            "en-",
            "en--US",
            "123",
            "e",
            "english",
            "en_US",
            "en-x",
            "en-123456789",
            "en-us-extra-subtag-making-this-way-too-long-exceeding-sixty-four-bytes-total",
        ] {
            assert!(
                TranslationTargetLanguage::parse(invalid).is_err(),
                "expected invalid BCP-47 tag {invalid:?} to be rejected"
            );
        }

        for (raw, canonical) in [
            ("EN", "en"),
            ("it", "it"),
            ("pt-br", "pt-BR"),
            ("zh-hans", "zh-Hans"),
            ("zh-hant-tw", "zh-Hant-TW"),
            ("es-419", "es-419"),
            ("en-US-x-custom", "en-US-x-custom"),
        ] {
            let parsed = TranslationTargetLanguage::parse(raw).expect("valid BCP-47 tag");
            assert_eq!(parsed.as_str(), canonical);
        }

        // Control and bidi override characters (Trojan Source) are stripped before translation.
        let mut graph = SemanticGraph::new("https://example.it", "Test");
        graph.upsert_node(SemanticNode::new(
            NodeId(1),
            AriaRole::Paragraph,
            "\u{202E}Benvenuto\x00\u{2066}",
        ));
        graph.rebuild_hash_cache();

        let engine = WebPageTranslationEngine::with_default_dictionary();
        let en = TranslationTargetLanguage::english();
        let result = engine
            .translate_graph(&graph, TranslationAudience::AiAgent, &en, Some("it"))
            .expect("sanitized translation should succeed");

        assert_eq!(result.translated_graph.nodes[&NodeId(1)].text, "Welcome");
        assert_eq!(result.segments[0].original_text, "Benvenuto");
        assert!(!result.segments[0].original_text.contains('\u{202E}'));
        assert!(!result.segments[0].original_text.contains('\x00'));
    }

    #[test]
    fn passthrough_translator_and_policy_limits_work() {
        let mut graph = SemanticGraph::new("https://example.org", "Demo");
        graph.upsert_node(SemanticNode::new(NodeId(1), AriaRole::Heading, "Hello"));
        graph.upsert_node(SemanticNode::new(NodeId(2), AriaRole::Paragraph, "World"));
        graph.rebuild_hash_cache();

        let passthrough = WebPageTranslationEngine::new(Box::new(PassthroughPageTranslator::new()));
        let it = TranslationTargetLanguage::parse("it").expect("valid it");
        let res = passthrough
            .translate_graph(&graph, TranslationAudience::Human, &it, None)
            .expect("passthrough translation");
        assert_eq!(res.target_language, "it");
        assert_eq!(res.source_language, "en");
        assert_eq!(res.translated_count, 0);
        assert_eq!(res.preserved_verbatim_count, 2);

        // Enforce `max_segments`.
        let tight_segments =
            WebPageTranslationEngine::with_default_dictionary().with_policy(TranslationPolicy {
                max_segments: 1,
                ..TranslationPolicy::default()
            });
        assert!(matches!(
            tight_segments.translate_graph(&graph, TranslationAudience::AiAgent, &it, None),
            Err(EngineError::TranslationError(_))
        ));

        // Enforce `max_total_bytes`.
        let tight_bytes =
            WebPageTranslationEngine::with_default_dictionary().with_policy(TranslationPolicy {
                max_total_bytes: 4,
                ..TranslationPolicy::default()
            });
        assert!(matches!(
            tight_bytes.translate_graph(&graph, TranslationAudience::AiAgent, &it, None),
            Err(EngineError::TranslationError(_))
        ));
    }

    #[test]
    fn pure_rust_web_engine_helper_translates_loaded_page() {
        let mut web_engine = PureRustWebEngine::new();
        web_engine.load_html(
            "https://example.it/login",
            r#"<html><head><title>Accesso</title></head><body>
                <h1>Benvenuto</h1>
                <button name="login_btn">Accedi</button>
                <pre><code>let x = 42;</code></pre>
            </body></html>"#,
        );

        let translator = WebPageTranslationEngine::with_default_dictionary();
        let fr = TranslationTargetLanguage::parse("fr").expect("valid fr");

        // AI Agent helper call forces English.
        let ai_res = web_engine
            .translate_semantic_graph(&translator, TranslationAudience::AiAgent, &fr, Some("it"))
            .expect("engine helper translation should succeed");
        assert_eq!(ai_res.target_language, "en");
        assert!(
            ai_res
                .translated_graph
                .nodes
                .values()
                .any(|n| n.role == AriaRole::Heading && n.text == "Welcome")
        );
        assert!(
            ai_res
                .translated_graph
                .nodes
                .values()
                .any(|n| n.role == AriaRole::Button && n.text == "Sign in")
        );
        assert!(
            ai_res
                .translated_graph
                .nodes
                .values()
                .any(|n| n.role == AriaRole::CodeBlock && n.text.contains("let x = 42;"))
        );

        // Original engine graph remains untouched in Italian.
        let orig = web_engine.extract_semantic_graph();
        assert!(
            orig.nodes
                .values()
                .any(|n| n.role == AriaRole::Heading && n.text == "Benvenuto")
        );

        // Verify `BTreeMap` attribute preservation on button.
        let orig_btn = orig
            .nodes
            .values()
            .find(|n| n.role == AriaRole::Button)
            .expect("button node");
        let trans_btn = &ai_res.translated_graph.nodes[&orig_btn.id];
        assert_eq!(trans_btn.attributes, orig_btn.attributes);
        assert_eq!(
            trans_btn.attributes.get("name").map(String::as_str),
            Some("login_btn")
        );
    }

    #[test]
    fn custom_translator_cannot_overwrite_non_translatable_segments() {
        struct OverwritingTranslator;
        impl PageTranslator for OverwritingTranslator {
            fn translate_batch(
                &self,
                segments: &[TranslationSegment],
                _source_lang_hint: Option<&str>,
                target_lang: &TranslationTargetLanguage,
            ) -> Result<Vec<TranslatedSegment>, WebEngineError> {
                Ok(segments
                    .iter()
                    .map(|s| TranslatedSegment {
                        node_id: s.node_id,
                        source_language: "it".to_owned(),
                        target_language: target_lang.as_str().to_owned(),
                        original_text: s.original_text.clone(),
                        translated_text: "OVERWRITTEN".to_owned(),
                        preserved_verbatim: false,
                    })
                    .collect())
            }

            fn detect_language(&self, _sample: &str) -> String {
                "it".to_owned()
            }
        }

        let engine = WebPageTranslationEngine::new(Box::new(OverwritingTranslator));
        let graph = sample_italian_graph();
        let en = TranslationTargetLanguage::english();

        let res = engine
            .translate_graph(&graph, TranslationAudience::AiAgent, &en, Some("it"))
            .expect("translation should enforce verbatim guard");

        // Translatable nodes were translated.
        assert_eq!(res.translated_graph.nodes[&NodeId(1)].text, "OVERWRITTEN");
        // Non-translatable code, URL, and identifier nodes remained strictly verbatim.
        assert_eq!(
            res.translated_graph.nodes[&NodeId(3)].text,
            "fn main() {\n    println!(\"Benvenuto\");\n}"
        );
        assert_eq!(
            res.translated_graph.nodes[&NodeId(4)].text,
            "https://example.it/api/v1"
        );
        assert_eq!(
            res.translated_graph.nodes[&NodeId(5)].text,
            "user_email_address"
        );
    }
}
