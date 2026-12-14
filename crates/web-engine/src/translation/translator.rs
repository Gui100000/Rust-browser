use std::collections::BTreeMap;

use crate::backend::WebEngineError;

use super::engine::{detect_language_heuristic, resolve_source_language};
use super::policy::{TranslatedSegment, TranslationSegment, TranslationTargetLanguage};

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
