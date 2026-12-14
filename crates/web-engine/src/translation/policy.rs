use std::fmt;

use serde::{Deserialize, Serialize};

use crate::backend::{EngineError, WebEngineError};
#[cfg(doc)]
use crate::semantic::{AriaRole, SemanticGraph, SemanticNode};

use super::engine::is_bidi_or_format_char;
#[cfg(doc)]
use super::translator::PageTranslator;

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
