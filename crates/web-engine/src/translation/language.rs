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

/// Provenance indicating who requested an [`AgentTranslationOverride`].
///
/// Only [`Self::ExplicitUserRequest`] may relax the default English (`"en"`) policy for
/// [`super::TranslationAudience::AiAgent`]. Untrusted web content ([`Self::UntrustedWebContent`])
/// is strictly forbidden from self-overriding the agent's translation target.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TranslationOverrideProvenance {
    /// Default fail-closed policy (no user override requested).
    #[default]
    PolicyDefault,
    /// Explicitly requested and authorized by the human user.
    ExplicitUserRequest,
    /// Originated from untrusted web content (page DOM, script, meta tags, etc.).
    /// Always rejected fail-closed when attempting a non-default override.
    UntrustedWebContent,
}

/// Explicit user-requested override controlling how [`super::TranslationAudience::AiAgent`]
/// receives web page text.
///
/// By default ([`Self::DefaultEnglish`]), AI agents always receive exact English (`"en"`).
/// Only when paired with [`TranslationOverrideProvenance::ExplicitUserRequest`] may an AI agent
/// view a page in its original source language ([`Self::OriginalLanguage`]) or translate into
/// another validated RFC 5646 BCP-47 language ([`Self::UserRequestedLanguage`]).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(tag = "mode", content = "language", rename_all = "snake_case")]
pub enum AgentTranslationOverride {
    /// Default fail-closed policy: AI agents receive exact English (`"en"`).
    #[default]
    DefaultEnglish,
    /// Explicitly requested by the user: allow the AI agent to view the site's original language
    /// without translating (passthrough with untrusted text sanitization still enforced).
    OriginalLanguage,
    /// Explicitly requested by the user: translate the page for the AI agent into a validated
    /// RFC 5646 BCP-47 target language (e.g. `"fr"`, `"ja"`, `"pt-BR"`).
    UserRequestedLanguage(TranslationTargetLanguage),
}

impl AgentTranslationOverride {
    /// Returns the default fail-closed English (`"en"`) override.
    #[must_use]
    pub const fn default_english() -> Self {
        Self::DefaultEnglish
    }

    /// Returns an override requesting the site's original language (passthrough).
    #[must_use]
    pub const fn original_language() -> Self {
        Self::OriginalLanguage
    }

    /// Parses and validates an RFC 5646 BCP-47 language tag into
    /// [`Self::UserRequestedLanguage`].
    ///
    /// # Errors
    /// Returns [`EngineError::TranslationError`] if `raw_bcp47` is not a valid BCP-47 tag.
    pub fn user_requested_language(raw_bcp47: &str) -> Result<Self, WebEngineError> {
        let parsed = TranslationTargetLanguage::parse(raw_bcp47)?;
        Ok(Self::UserRequestedLanguage(parsed))
    }

    /// Wraps an already-validated [`TranslationTargetLanguage`] as a user-requested override.
    #[must_use]
    pub const fn from_target_language(language: TranslationTargetLanguage) -> Self {
        Self::UserRequestedLanguage(language)
    }

    /// Returns `true` when this override departs from the default English (`"en"`) target.
    #[must_use]
    pub const fn is_custom_override(&self) -> bool {
        !matches!(self, Self::DefaultEnglish)
    }

    /// Validates `provenance` and produces an immutable [`AuthorizedAgentTranslationOverride`].
    ///
    /// - [`Self::DefaultEnglish`] is always allowed regardless of provenance.
    /// - [`Self::OriginalLanguage`] and [`Self::UserRequestedLanguage`] require
    ///   [`TranslationOverrideProvenance::ExplicitUserRequest`]; any other provenance
    ///   (including [`TranslationOverrideProvenance::UntrustedWebContent`]) is rejected
    ///   fail-closed with [`EngineError::TranslationError`].
    ///
    /// # Errors
    /// Returns [`EngineError::TranslationError`] if a non-default override is attempted without
    /// [`TranslationOverrideProvenance::ExplicitUserRequest`].
    pub fn authorize(
        self,
        provenance: TranslationOverrideProvenance,
    ) -> Result<AuthorizedAgentTranslationOverride, WebEngineError> {
        if self.is_custom_override()
            && provenance != TranslationOverrideProvenance::ExplicitUserRequest
        {
            return Err(EngineError::TranslationError(
                "agent translation override requires explicit user request provenance; untrusted or default provenance cannot override AI agent English default"
                    .to_owned(),
            ));
        }
        Ok(AuthorizedAgentTranslationOverride {
            override_mode: self,
            provenance,
        })
    }
}

/// Immutable, provenance-verified [`AgentTranslationOverride`] wrapper.
///
/// Fields are private so callers cannot forge an explicit user override after construction.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct AuthorizedAgentTranslationOverride {
    override_mode: AgentTranslationOverride,
    provenance: TranslationOverrideProvenance,
}

impl Default for AuthorizedAgentTranslationOverride {
    fn default() -> Self {
        Self::default_english()
    }
}

impl AuthorizedAgentTranslationOverride {
    /// Constructs the default fail-closed English (`"en"`) agent translation policy.
    #[must_use]
    pub const fn default_english() -> Self {
        Self {
            override_mode: AgentTranslationOverride::DefaultEnglish,
            provenance: TranslationOverrideProvenance::PolicyDefault,
        }
    }

    /// Constructs a user-authorized override allowing the AI agent to view the site's original
    /// language (passthrough).
    #[must_use]
    pub const fn user_requested_original_language() -> Self {
        Self {
            override_mode: AgentTranslationOverride::OriginalLanguage,
            provenance: TranslationOverrideProvenance::ExplicitUserRequest,
        }
    }

    /// Constructs a user-authorized override translating the page for the AI agent into a
    /// validated RFC 5646 BCP-47 language.
    ///
    /// # Errors
    /// Returns [`EngineError::TranslationError`] if `raw_bcp47` is not a valid BCP-47 tag.
    pub fn user_requested_language(raw_bcp47: &str) -> Result<Self, WebEngineError> {
        let override_mode = AgentTranslationOverride::user_requested_language(raw_bcp47)?;
        Ok(Self {
            override_mode,
            provenance: TranslationOverrideProvenance::ExplicitUserRequest,
        })
    }

    /// Returns the verified [`AgentTranslationOverride`].
    #[must_use]
    pub const fn override_mode(&self) -> &AgentTranslationOverride {
        &self.override_mode
    }

    /// Returns the verified [`TranslationOverrideProvenance`].
    #[must_use]
    pub const fn provenance(&self) -> TranslationOverrideProvenance {
        self.provenance
    }
}

/// Effective target resolution after applying [`super::TranslationPolicy`], audience rules,
/// and any user-authorized [`AgentTranslationOverride`].
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", content = "language", rename_all = "snake_case")]
pub enum ResolvedTranslationTarget {
    /// Translate page segments into this validated RFC 5646 BCP-47 target language.
    TargetLanguage(TranslationTargetLanguage),
    /// Keep the page in its original source language (passthrough; no translation).
    OriginalLanguage,
}

impl ResolvedTranslationTarget {
    /// Returns an isolated, collision-free cache-key discriminator for this resolved target and
    /// optional source language hint.
    ///
    /// Uses `"<target>:<hint>"` for [`Self::TargetLanguage`] and `"__original__:<hint>"` (not a
    /// valid BCP-47 tag, since `_` and `:` are rejected by [`TranslationTargetLanguage::parse`])
    /// for [`Self::OriginalLanguage`], defaulting absent or empty hints to `"auto"`, so target
    /// entries with different source hints and original-language passthrough entries can never
    /// collide.
    #[must_use]
    pub fn cache_key_tag(&self, sanitized_source_hint: Option<&str>) -> String {
        let hint = sanitized_source_hint
            .map(str::trim)
            .filter(|h| !h.is_empty())
            .unwrap_or("auto");
        match self {
            Self::TargetLanguage(lang) => format!("{}:{hint}", lang.as_str()),
            Self::OriginalLanguage => format!("__original__:{hint}"),
        }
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

/// Minimum alphabetic character count required before accepting a non-`is_reliable()`
/// statistical guess from `whatlang` on multi-language scripts (e.g. Latin, Cyrillic, Arabic).
const MIN_STATISTICAL_ALPHA_CHARS: usize = 16;

/// Minimum `whatlang` confidence accepted for inputs meeting [`MIN_STATISTICAL_ALPHA_CHARS`].
const MIN_STATISTICAL_CONFIDENCE: f64 = 0.25;

/// Pure-Rust language detector backed by `whatlang`, returning canonical BCP-47 primary subtags.
///
/// Maps ISO 639-3 codes from [`whatlang::Lang`] to canonical BCP-47 primary subtags
/// (e.g. Ukrainian `"uk"` vs. Russian `"ru"`, Persian `"fa"` vs. Arabic `"ar"`), and falls
/// back cleanly to `"und"` on empty or low-confidence short inputs without a strong script signal.
pub(super) fn detect_language_heuristic(sample: &str) -> String {
    let trimmed = sample.trim();
    if trimmed.is_empty() {
        return "und".to_owned();
    }

    if let Some(info) = whatlang::detect(trimmed) {
        if info.is_reliable() {
            return whatlang_lang_to_bcp47(info.lang()).to_owned();
        }
        if let Some(script_lang) = strong_script_fallback(trimmed, info.script()) {
            return script_lang.to_owned();
        }
        let alpha_count = trimmed.chars().filter(|c| c.is_alphabetic()).count();
        if alpha_count >= MIN_STATISTICAL_ALPHA_CHARS
            && info.confidence() >= MIN_STATISTICAL_CONFIDENCE
        {
            return whatlang_lang_to_bcp47(info.lang()).to_owned();
        }
        if info.script() == whatlang::Script::Latin
            && let Some(ui_lang) = short_latin_ui_fallback(trimmed)
        {
            return ui_lang.to_owned();
        }
    }

    "und".to_owned()
}

/// Compact high-precision tie-breaker for very short Latin UI labels (e.g. `"Hello World"`,
/// `"Benvenuto"`, `"Bonjour"`) where n-gram statistics alone are unreliable.
fn short_latin_ui_fallback(sample: &str) -> Option<&'static str> {
    let lower = sample.to_lowercase();
    let words: Vec<&str> = lower
        .split(|c: char| !c.is_alphabetic() && c != '-')
        .filter(|w| !w.is_empty())
        .collect();
    if words.is_empty() {
        return None;
    }

    let score =
        |markers: &[&str]| -> usize { words.iter().filter(|w| markers.contains(w)).count() };
    let candidates = [
        (
            "en",
            score(&[
                "hello", "welcome", "world", "submit", "settings", "continue", "search",
            ]),
        ),
        (
            "it",
            score(&[
                "benvenuto",
                "accedi",
                "invia",
                "continua",
                "impostazioni",
                "cerca",
            ]),
        ),
        (
            "fr",
            score(&["bonjour", "bienvenue", "connexion", "envoyer", "rechercher"]),
        ),
        (
            "es",
            score(&["hola", "bienvenido", "enviar", "buscar", "guardar"]),
        ),
        (
            "de",
            score(&["willkommen", "anmelden", "absenden", "suchen", "speichern"]),
        ),
        ("pt", score(&["bem-vindo", "entrar", "pesquisar", "salvar"])),
    ];

    candidates
        .into_iter()
        .max_by_key(|&(_, s)| s)
        .filter(|&(_, s)| s > 0)
        .map(|(lang, _)| lang)
}

/// Maps a [`whatlang::Lang`] (ISO 639-3) to its canonical BCP-47 primary language subtag.
const fn whatlang_lang_to_bcp47(lang: whatlang::Lang) -> &'static str {
    use whatlang::Lang;
    match lang {
        Lang::Epo => "eo",
        Lang::Eng => "en",
        Lang::Rus => "ru",
        Lang::Cmn => "zh",
        Lang::Spa => "es",
        Lang::Por => "pt",
        Lang::Ita => "it",
        Lang::Ben => "bn",
        Lang::Fra => "fr",
        Lang::Deu => "de",
        Lang::Ukr => "uk",
        Lang::Kat => "ka",
        Lang::Ara => "ar",
        Lang::Hin => "hi",
        Lang::Jpn => "ja",
        Lang::Heb => "he",
        Lang::Yid => "yi",
        Lang::Pol => "pl",
        Lang::Amh => "am",
        Lang::Jav => "jv",
        Lang::Kor => "ko",
        Lang::Nob => "nb",
        Lang::Dan => "da",
        Lang::Swe => "sv",
        Lang::Fin => "fi",
        Lang::Tur => "tr",
        Lang::Nld => "nl",
        Lang::Hun => "hu",
        Lang::Ces => "cs",
        Lang::Ell => "el",
        Lang::Bul => "bg",
        Lang::Bel => "be",
        Lang::Mar => "mr",
        Lang::Kan => "kn",
        Lang::Ron => "ro",
        Lang::Slv => "sl",
        Lang::Hrv => "hr",
        Lang::Srp => "sr",
        Lang::Mkd => "mk",
        Lang::Lit => "lt",
        Lang::Lav => "lv",
        Lang::Est => "et",
        Lang::Tam => "ta",
        Lang::Vie => "vi",
        Lang::Urd => "ur",
        Lang::Tha => "th",
        Lang::Guj => "gu",
        Lang::Uzb => "uz",
        Lang::Pan => "pa",
        Lang::Aze => "az",
        Lang::Ind => "id",
        Lang::Tel => "te",
        Lang::Pes => "fa",
        Lang::Mal => "ml",
        Lang::Ori => "or",
        Lang::Mya => "my",
        Lang::Nep => "ne",
        Lang::Sin => "si",
        Lang::Khm => "km",
        Lang::Tuk => "tk",
        Lang::Aka => "ak",
        Lang::Zul => "zu",
        Lang::Sna => "sn",
        Lang::Afr => "af",
        Lang::Lat => "la",
        Lang::Slk => "sk",
        Lang::Cat => "ca",
        Lang::Tgl => "tl",
        Lang::Hye => "hy",
        Lang::Cym => "cy",
    }
}

/// Returns a canonical BCP-47 primary subtag for short inputs whose Unicode script uniquely
/// identifies a language (e.g. Kana -> `"ja"`, Hangul -> `"ko"`, Greek -> `"el"`).
fn strong_script_fallback(sample: &str, script: whatlang::Script) -> Option<&'static str> {
    use whatlang::Script;
    // Check for Kana first so short mixed Kanji+Kana Japanese labels resolve to `"ja"`.
    if sample.chars().any(|c| matches!(c as u32, 0x3040..=0x30FF)) {
        return Some("ja");
    }
    match script {
        Script::Hiragana | Script::Katakana => Some("ja"),
        Script::Hangul => Some("ko"),
        Script::Mandarin => Some("zh"),
        Script::Greek => Some("el"),
        Script::Georgian => Some("ka"),
        Script::Armenian => Some("hy"),
        Script::Thai => Some("th"),
        Script::Khmer => Some("km"),
        Script::Myanmar => Some("my"),
        Script::Sinhala => Some("si"),
        Script::Ethiopic => Some("am"),
        Script::Tamil => Some("ta"),
        Script::Telugu => Some("te"),
        Script::Kannada => Some("kn"),
        Script::Malayalam => Some("ml"),
        Script::Oriya => Some("or"),
        Script::Gujarati => Some("gu"),
        Script::Gurmukhi => Some("pa"),
        Script::Bengali => Some("bn"),
        // Multi-language scripts (Latin, Cyrillic, Arabic, Devanagari, Hebrew) require
        // reliable statistical classification to avoid misclassifying e.g. Ukrainian as Russian
        // or Persian as Arabic.
        Script::Latin | Script::Cyrillic | Script::Arabic | Script::Devanagari | Script::Hebrew => {
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_ukrainian_distinct_from_russian_and_persian_distinct_from_arabic() {
        let ukrainian = "Ласкаво просимо до нашого браузера! Це швидкий та безпечний веб-переглядач українською мовою.";
        let russian = "Добро пожаловать в наш браузер! Это быстрый и безопасный веб-браузер на русском языке.";
        let persian =
            "به مرورگر ما خوش آمدید! این یک مرورگر وب سریع و امن برای خواندن صفحات فارسی است.";
        let arabic = "مرحبا بكم في متصفحنا! هذا متصفح ويب سريع وآمن لقراءة الصفحات باللغة العربية.";

        assert_eq!(detect_language_heuristic(ukrainian), "uk");
        assert_eq!(detect_language_heuristic(russian), "ru");
        assert_eq!(detect_language_heuristic(persian), "fa");
        assert_eq!(detect_language_heuristic(arabic), "ar");
    }

    #[test]
    fn detects_cjk_european_and_handles_empty_or_low_confidence_short_inputs() {
        assert_eq!(detect_language_heuristic(""), "und");
        assert_eq!(detect_language_heuristic("   \t\n  "), "und");
        assert_eq!(detect_language_heuristic("12345"), "und");
        assert_eq!(detect_language_heuristic("ok"), "und");

        assert_eq!(detect_language_heuristic("ようこそ"), "ja");
        assert_eq!(detect_language_heuristic("안녕하세요"), "ko");
        assert_eq!(detect_language_heuristic("欢迎来到浏览器"), "zh");
        assert_eq!(
            detect_language_heuristic(
                "Welcome to our browser! Please sign in to continue reading the settings page."
            ),
            "en"
        );
        assert_eq!(
            detect_language_heuristic(
                "Benvenuto nel nostro browser! Accedi per continuare a leggere la pagina delle impostazioni."
            ),
            "it"
        );
        assert_eq!(
            detect_language_heuristic(
                "Bienvenue dans notre navigateur! Veuillez vous connecter pour continuer sur cette page."
            ),
            "fr"
        );
    }
}
