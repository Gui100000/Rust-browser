use std::fmt;

use serde::{Deserialize, Serialize};

use crate::backend::{EngineError, WebEngineError};

use super::TranslationSegment;
use super::text::is_bidi_or_format_char;

/// Maximum permitted byte length of a BCP-47 language tag.
const MAX_BCP47_TAG_LEN: usize = 64;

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
