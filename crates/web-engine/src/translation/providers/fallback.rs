//! Resilient fallback [`PageTranslator`] chaining a live primary provider with a local glossary.

use std::fmt;

use crate::backend::WebEngineError;

use super::super::{
    DictionaryPageTranslator, PageTranslator, TranslatedSegment, TranslationSegment,
    TranslationTargetLanguage,
};

/// Resilient [`PageTranslator`] chaining a primary live provider with a local
/// [`DictionaryPageTranslator`] when fallback is explicitly enabled, and failing closed when
/// disabled.
pub struct FallbackPageTranslator {
    primary: Box<dyn PageTranslator>,
    fallback: DictionaryPageTranslator,
    fallback_enabled: bool,
}

impl fmt::Debug for FallbackPageTranslator {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FallbackPageTranslator")
            .field("fallback_enabled", &self.fallback_enabled)
            .finish()
    }
}

impl FallbackPageTranslator {
    /// Creates a [`FallbackPageTranslator`] using `primary` and the built-in
    /// [`DictionaryPageTranslator::with_builtin_glossary`] fallback.
    ///
    /// When `fallback_enabled` is `false`, any error from `primary` is propagated fail-closed.
    #[must_use]
    pub fn new(primary: Box<dyn PageTranslator>, fallback_enabled: bool) -> Self {
        Self {
            primary,
            fallback: DictionaryPageTranslator::with_builtin_glossary(),
            fallback_enabled,
        }
    }

    /// Creates a [`FallbackPageTranslator`] with a custom [`DictionaryPageTranslator`].
    #[must_use]
    pub fn with_dictionary(
        primary: Box<dyn PageTranslator>,
        fallback: DictionaryPageTranslator,
        fallback_enabled: bool,
    ) -> Self {
        Self {
            primary,
            fallback,
            fallback_enabled,
        }
    }

    /// Returns `true` when fallback to [`DictionaryPageTranslator`] is enabled.
    #[must_use]
    pub const fn is_fallback_enabled(&self) -> bool {
        self.fallback_enabled
    }
}

impl PageTranslator for FallbackPageTranslator {
    fn translate_batch(
        &self,
        segments: &[TranslationSegment],
        source_lang_hint: Option<&str>,
        target_lang: &TranslationTargetLanguage,
    ) -> Result<Vec<TranslatedSegment>, WebEngineError> {
        match self
            .primary
            .translate_batch(segments, source_lang_hint, target_lang)
        {
            Ok(result) => Ok(result),
            Err(_) if self.fallback_enabled => {
                self.fallback
                    .translate_batch(segments, source_lang_hint, target_lang)
            }
            Err(err) => Err(err),
        }
    }

    fn detect_language(&self, sample: &str) -> String {
        self.primary.detect_language(sample)
    }
}
