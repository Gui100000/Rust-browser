//! Toolkit-agnostic UI state, commands, accessibility summaries, and responsive layout
//! geometry for **Agent Translation Override** controls.
//!
//! Mirrors the `web-engine` / `browser-app` translation override semantics without adding any
//! dependency on `web-engine`, keeping `browser-ui` strictly decoupled and portable:
//! - [`AgentTranslationOverrideMode::DefaultEnglish`] is the fail-closed default (`"en"`).
//! - [`AgentTranslationOverrideMode::OriginalLanguage`] requests passthrough of the page's
//!   original language.
//! - [`AgentTranslationOverrideMode::UserRequestedLanguage`] requests translation into a
//!   validated, canonically cased RFC 5646 BCP-47 language tag (e.g. `"fr"`, `"pt-BR"`,
//!   `"zh-Hans"`).
//!
//! Every command emitted by [`TranslationOverrideModel`] carries
//! [`browser_core::TrustLevel::UserDirect`] so downstream application layers can enforce
//! explicit human provenance.

use browser_core::{CoreError, DeviceFormFactor, TrustLevel, default_ui_language};
use serde::{Deserialize, Serialize};

use crate::layout::{Rect, ResponsiveLayout};

/// Maximum permitted byte length of a BCP-47 language tag (matches `web-engine`).
pub const MAX_BCP47_TAG_LEN: usize = 64;

/// Human-readable badge label for [`AgentTranslationOverrideMode::DefaultEnglish`].
pub const DEFAULT_ENGLISH_BADGE_LABEL: &str = "Default English (en)";

/// Human-readable badge label for [`AgentTranslationOverrideMode::OriginalLanguage`].
pub const ORIGINAL_LANGUAGE_BADGE_LABEL: &str = "Original Language (Passthrough)";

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

/// Validates and canonically cases an RFC 5646 BCP-47 language tag for AI agent translation.
///
/// Leading and trailing ASCII spaces are trimmed for human text-input ergonomics, while
/// internal whitespace, control characters, Unicode bidirectional/format characters,
/// non-ASCII characters, malformed subtags, and dangling extension singletons are rejected
/// fail-closed.
///
/// # Errors
/// Returns [`CoreError::ConfigError`] if `raw` is empty, exceeds [`MAX_BCP47_TAG_LEN`] bytes,
/// contains forbidden characters, or violates BCP-47 subtag syntax.
///
/// # Examples
///
/// ```rust
/// use browser_ui::validate_and_canonicalize_bcp47_tag;
///
/// assert_eq!(validate_and_canonicalize_bcp47_tag("pt-br").unwrap(), "pt-BR");
/// assert_eq!(validate_and_canonicalize_bcp47_tag("zh-hans").unwrap(), "zh-Hans");
/// assert_eq!(validate_and_canonicalize_bcp47_tag(" EN ").unwrap(), "en");
/// assert!(validate_and_canonicalize_bcp47_tag("").is_err());
/// assert!(validate_and_canonicalize_bcp47_tag("en us").is_err());
/// ```
pub fn validate_and_canonicalize_bcp47_tag(raw: &str) -> Result<String, CoreError> {
    if raw
        .chars()
        .any(|c| c.is_control() || is_bidi_or_format_char(c))
    {
        return Err(CoreError::ConfigError(
            "BCP-47 language tag must not contain control or bidi characters".to_owned(),
        ));
    }

    let trimmed = raw.trim_matches(' ');
    if trimmed.is_empty() {
        return Err(CoreError::ConfigError(
            "BCP-47 language tag cannot be empty".to_owned(),
        ));
    }
    if trimmed.len() > MAX_BCP47_TAG_LEN {
        return Err(CoreError::ConfigError(format!(
            "BCP-47 language tag exceeds maximum length of {MAX_BCP47_TAG_LEN} bytes"
        )));
    }
    if trimmed.chars().any(char::is_whitespace) {
        return Err(CoreError::ConfigError(
            "BCP-47 language tag must not contain whitespace".to_owned(),
        ));
    }
    if !trimmed.is_ascii() {
        return Err(CoreError::ConfigError(
            "BCP-47 language tag must contain only ASCII characters".to_owned(),
        ));
    }
    if trimmed.starts_with('-') || trimmed.ends_with('-') {
        return Err(CoreError::ConfigError(
            "BCP-47 language tag must not start or end with '-'".to_owned(),
        ));
    }

    let subtags: Vec<&str> = trimmed.split('-').collect();
    if subtags.iter().any(|s| s.is_empty()) {
        return Err(CoreError::ConfigError(
            "BCP-47 language tag contains an empty subtag".to_owned(),
        ));
    }

    // Validate primary language subtag: 2..=3 ASCII alphabetic characters (ISO 639).
    let primary = subtags[0];
    if !(2..=3).contains(&primary.len()) || !primary.bytes().all(|b| b.is_ascii_alphabetic()) {
        return Err(CoreError::ConfigError(format!(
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
        if !(1..=8).contains(&subtag.len()) || !subtag.bytes().all(|b| b.is_ascii_alphanumeric()) {
            return Err(CoreError::ConfigError(format!(
                "invalid BCP-47 subtag '{subtag}'"
            )));
        }

        if expecting_ext_value {
            if subtag.len() < 2 {
                return Err(CoreError::ConfigError(format!(
                    "BCP-47 extension singleton must be followed by a 2..=8 char subtag, got '{subtag}'"
                )));
            }
            canonical.push(subtag.to_ascii_lowercase());
            expecting_ext_value = false;
            continue;
        }

        if subtag.len() == 1 {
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

        return Err(CoreError::ConfigError(format!(
            "invalid or misplaced BCP-47 subtag '{subtag}'"
        )));
    }

    if expecting_ext_value {
        return Err(CoreError::ConfigError(
            "BCP-47 language tag ends with a dangling extension singleton".to_owned(),
        ));
    }

    Ok(canonical.join("-"))
}

/// Human-selected AI agent translation override mode.
///
/// Uses the same `serde` representation (`mode` / `language` in `snake_case`) as
/// `web-engine`'s `AgentTranslationOverride` while remaining 100% decoupled from `web-engine`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(tag = "mode", content = "language", rename_all = "snake_case")]
pub enum AgentTranslationOverrideMode {
    /// Default fail-closed policy: AI agents receive exact English (`"en"`).
    #[default]
    DefaultEnglish,
    /// Explicitly requested by the human operator: allow the AI agent to view the site's
    /// original language without translating.
    OriginalLanguage,
    /// Explicitly requested by the human operator: translate page content for the AI agent
    /// into a validated, canonically cased RFC 5646 BCP-47 target language (e.g. `"pt-BR"`).
    UserRequestedLanguage(String),
}

impl AgentTranslationOverrideMode {
    /// Returns the default fail-closed English (`"en"`) mode.
    #[must_use]
    pub const fn default_english() -> Self {
        Self::DefaultEnglish
    }

    /// Returns the original-language passthrough mode.
    #[must_use]
    pub const fn original_language() -> Self {
        Self::OriginalLanguage
    }

    /// Validates and canonicalizes `raw_bcp47` into [`Self::UserRequestedLanguage`].
    ///
    /// # Errors
    /// Returns [`CoreError::ConfigError`] if `raw_bcp47` is not a valid BCP-47 tag.
    pub fn user_requested_language(raw_bcp47: &str) -> Result<Self, CoreError> {
        let canonical = validate_and_canonicalize_bcp47_tag(raw_bcp47)?;
        Ok(Self::UserRequestedLanguage(canonical))
    }

    /// Returns `true` when this mode departs from [`Self::DefaultEnglish`].
    #[must_use]
    pub const fn is_custom_override(&self) -> bool {
        !matches!(self, Self::DefaultEnglish)
    }

    /// Returns the validated BCP-47 tag when [`Self::UserRequestedLanguage`] is active, or
    /// `"en"` for [`Self::DefaultEnglish`], or `None` for [`Self::OriginalLanguage`].
    #[must_use]
    pub fn target_language_tag(&self) -> Option<&str> {
        match self {
            Self::DefaultEnglish => Some("en"),
            Self::OriginalLanguage => None,
            Self::UserRequestedLanguage(tag) => Some(tag.as_str()),
        }
    }

    /// Returns a concise, screen-reader-friendly status badge label for this mode.
    #[must_use]
    pub fn badge_label(&self) -> String {
        match self {
            Self::DefaultEnglish => DEFAULT_ENGLISH_BADGE_LABEL.to_owned(),
            Self::OriginalLanguage => ORIGINAL_LANGUAGE_BADGE_LABEL.to_owned(),
            Self::UserRequestedLanguage(tag) => format!("Custom Language ({tag})"),
        }
    }
}

/// Typed `UserDirect`-intended UI command emitted when the human operator updates the AI agent
/// translation override mode.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "command", rename_all = "snake_case")]
pub enum TranslationOverrideCommand {
    /// Applies an [`AgentTranslationOverrideMode`] with explicit human provenance.
    SetAgentTranslationOverride {
        /// Selected translation override mode.
        override_mode: AgentTranslationOverrideMode,
        /// Provenance trust level intended by the human UI (`TrustLevel::UserDirect`).
        intended_trust: TrustLevel,
    },
    /// Restores the fail-closed [`AgentTranslationOverrideMode::DefaultEnglish`] policy.
    ResetToDefaultEnglish,
}

/// Accessible summary of the Agent Translation Override control state included in
/// [`crate::AccessibilitySnapshot`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TranslationOverrideAccessibilitySummary {
    /// Currently active [`AgentTranslationOverrideMode`].
    pub active_mode: AgentTranslationOverrideMode,
    /// Screen-reader-friendly badge describing the active translation override mode.
    pub mode_badge: String,
    /// Whether a non-default override (`OriginalLanguage` or `UserRequestedLanguage`) is active.
    pub is_custom_override: bool,
    /// Current draft text in the custom BCP-47 language input box.
    #[serde(default)]
    pub custom_language_draft: String,
    /// Most recent BCP-47 validation error message, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub validation_error: Option<String>,
}

/// Deterministic screen-space bounds for the Agent Translation Override controls across
/// Desktop, Tablet, and Phone (Portrait & Landscape, 100%/200% zoom).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct TranslationOverrideLayout {
    /// Outer container rectangle clamped within `safe_area_rect`.
    pub panel_rect: Rect,
    /// `Default English (en)` selection button rectangle (`>= 24px`).
    pub default_english_rect: Rect,
    /// `Original Language` selection button rectangle (`>= 24px`).
    pub original_language_rect: Rect,
    /// Custom BCP-47 language tag text input rectangle (`>= 24px`).
    pub custom_language_input_rect: Rect,
    /// `Apply Language` submit button rectangle (`>= 24px`).
    pub apply_custom_language_rect: Rect,
}

/// Toolkit-agnostic view model for selecting and validating the AI agent translation override.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TranslationOverrideModel {
    /// Active AI agent translation override mode (defaults to `DefaultEnglish`).
    #[serde(default)]
    pub active_mode: AgentTranslationOverrideMode,
    /// Editable BCP-47 tag draft for [`AgentTranslationOverrideMode::UserRequestedLanguage`].
    #[serde(default)]
    pub custom_language_draft: String,
    /// Most recent BCP-47 validation error surfaced inline to the user.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
    /// BCP 47 language tag for assistive technologies (WCAG 2.2 SC 3.1.1).
    #[serde(default = "browser_core::default_ui_language")]
    pub lang: String,
}

impl Default for TranslationOverrideModel {
    fn default() -> Self {
        Self {
            active_mode: AgentTranslationOverrideMode::DefaultEnglish,
            custom_language_draft: String::new(),
            last_error: None,
            lang: default_ui_language(),
        }
    }
}

impl TranslationOverrideModel {
    /// Returns the human-readable badge label for the active translation override mode.
    #[must_use]
    pub fn active_mode_badge(&self) -> String {
        self.active_mode.badge_label()
    }

    /// Synchronizes backend-authoritative [`AgentTranslationOverrideMode`] state into the UI model.
    pub fn sync_active_mode(&mut self, mode: AgentTranslationOverrideMode) {
        if let AgentTranslationOverrideMode::UserRequestedLanguage(ref tag) = mode {
            self.custom_language_draft.clone_from(tag);
        }
        self.active_mode = mode;
        self.last_error = None;
    }

    /// Updates the editable BCP-47 language tag draft without applying it yet.
    pub fn set_custom_language_draft(&mut self, draft: impl Into<String>) {
        self.custom_language_draft = draft.into();
    }

    /// Selects [`AgentTranslationOverrideMode::DefaultEnglish`] and emits a `UserDirect` command.
    pub fn select_default_english(&mut self) -> TranslationOverrideCommand {
        self.active_mode = AgentTranslationOverrideMode::DefaultEnglish;
        self.last_error = None;
        TranslationOverrideCommand::SetAgentTranslationOverride {
            override_mode: AgentTranslationOverrideMode::DefaultEnglish,
            intended_trust: TrustLevel::UserDirect,
        }
    }

    /// Selects [`AgentTranslationOverrideMode::OriginalLanguage`] and emits a `UserDirect` command.
    pub fn select_original_language(&mut self) -> TranslationOverrideCommand {
        self.active_mode = AgentTranslationOverrideMode::OriginalLanguage;
        self.last_error = None;
        TranslationOverrideCommand::SetAgentTranslationOverride {
            override_mode: AgentTranslationOverrideMode::OriginalLanguage,
            intended_trust: TrustLevel::UserDirect,
        }
    }

    /// Validates `raw_bcp47`, activates [`AgentTranslationOverrideMode::UserRequestedLanguage`],
    /// and emits a `UserDirect` [`TranslationOverrideCommand`].
    ///
    /// On invalid input, records [`Self::last_error`] without mutating [`Self::active_mode`].
    ///
    /// # Errors
    /// Returns [`CoreError::ConfigError`] if `raw_bcp47` fails RFC 5646 BCP-47 validation.
    pub fn apply_user_requested_language(
        &mut self,
        raw_bcp47: &str,
    ) -> Result<TranslationOverrideCommand, CoreError> {
        match AgentTranslationOverrideMode::user_requested_language(raw_bcp47) {
            Ok(mode) => {
                if let AgentTranslationOverrideMode::UserRequestedLanguage(ref canonical) = mode {
                    self.custom_language_draft.clone_from(canonical);
                }
                self.active_mode = mode.clone();
                self.last_error = None;
                Ok(TranslationOverrideCommand::SetAgentTranslationOverride {
                    override_mode: mode,
                    intended_trust: TrustLevel::UserDirect,
                })
            }
            Err(err) => {
                self.last_error = Some(err.to_string());
                Err(err)
            }
        }
    }

    /// Validates and applies the current [`Self::custom_language_draft`].
    ///
    /// # Errors
    /// Returns [`CoreError::ConfigError`] if [`Self::custom_language_draft`] is not a valid BCP-47 tag.
    pub fn submit_custom_language_draft(
        &mut self,
    ) -> Result<TranslationOverrideCommand, CoreError> {
        let draft = self.custom_language_draft.clone();
        self.apply_user_requested_language(&draft)
    }

    /// Builds an [`TranslationOverrideAccessibilitySummary`] for [`crate::AccessibilitySnapshot`].
    #[must_use]
    pub fn accessibility_summary(&self) -> TranslationOverrideAccessibilitySummary {
        TranslationOverrideAccessibilitySummary {
            active_mode: self.active_mode.clone(),
            mode_badge: self.active_mode.badge_label(),
            is_custom_override: self.active_mode.is_custom_override(),
            custom_language_draft: self.custom_language_draft.clone(),
            validation_error: self.last_error.clone(),
        }
    }

    /// Computes responsive [`TranslationOverrideLayout`] bounds across Desktop, Tablet, and Phone
    /// (Portrait & Landscape, 100%/200% zoom), guaranteeing `>= 24px` WCAG 2.2 SC 2.5.8 touch
    /// targets for every interactive control.
    #[must_use]
    pub fn compute_layout(&self, layout: &ResponsiveLayout) -> TranslationOverrideLayout {
        let safe = layout.safe_area_rect;
        if safe.is_empty() {
            return TranslationOverrideLayout::default();
        }

        let min_target = layout.min_touch_target_px.max(24);
        let panel_rect = match layout.form_factor {
            DeviceFormFactor::Phone => {
                let host = if !layout.web_viewport_rect.is_empty()
                    && layout.web_viewport_rect.height >= min_target.saturating_mul(2)
                {
                    layout.web_viewport_rect
                } else {
                    safe
                };
                let preferred_h = (host.height * 3) / 4;
                let panel_h = preferred_h
                    .max(min_target.saturating_mul(4))
                    .min(host.height);
                let panel_y = host.bottom().saturating_sub(panel_h);
                Rect::new(host.x, panel_y, host.width, panel_h)
            }
            DeviceFormFactor::Tablet | DeviceFormFactor::Desktop => {
                let preferred_w = match layout.form_factor {
                    DeviceFormFactor::Desktop => 360_u32,
                    DeviceFormFactor::Tablet | DeviceFormFactor::Phone => 320_u32,
                };
                let panel_w = preferred_w.min(safe.width);
                let panel_x = safe.right().saturating_sub(panel_w);
                Rect::new(panel_x, safe.y, panel_w, safe.height)
            }
        };

        let pad = 12_u32.min(panel_rect.width / 8).min(panel_rect.height / 8);
        let gap = 8_u32.min(panel_rect.height / 16);
        let inner_x = panel_rect.x.saturating_add(pad);
        let inner_w = panel_rect
            .width
            .saturating_sub(pad.saturating_mul(2))
            .max(min_target.min(panel_rect.width));
        let inner_h = panel_rect.height.saturating_sub(pad.saturating_mul(2));

        // Use a single-column 4-row stack when height allows; fall back to a 2x2 grid on
        // very short landscape viewports so every target stays >= 24px without overlap.
        let four_row_needed = min_target
            .saturating_mul(4)
            .saturating_add(gap.saturating_mul(3));
        if inner_h >= four_row_needed {
            let slot_h = min_target;
            let mut y = panel_rect.y.saturating_add(pad);
            let default_english_rect = Rect::new(inner_x, y, inner_w, slot_h);
            y = y.saturating_add(slot_h).saturating_add(gap);
            let original_language_rect = Rect::new(inner_x, y, inner_w, slot_h);
            y = y.saturating_add(slot_h).saturating_add(gap);
            let custom_language_input_rect = Rect::new(inner_x, y, inner_w, slot_h);
            y = y.saturating_add(slot_h).saturating_add(gap);
            let apply_custom_language_rect = Rect::new(inner_x, y, inner_w, slot_h);

            TranslationOverrideLayout {
                panel_rect,
                default_english_rect,
                original_language_rect,
                custom_language_input_rect,
                apply_custom_language_rect,
            }
        } else {
            let row_h = min_target
                .min(inner_h.saturating_sub(gap) / 2)
                .max(24_u32.min(inner_h / 2).max(1));
            let col_w = inner_w.saturating_sub(gap) / 2;
            let right_x = inner_x.saturating_add(col_w).saturating_add(gap);
            let row0_y = panel_rect.y.saturating_add(pad);
            let row1_y = row0_y.saturating_add(row_h).saturating_add(gap);

            TranslationOverrideLayout {
                panel_rect,
                default_english_rect: Rect::new(inner_x, row0_y, col_w, row_h),
                original_language_rect: Rect::new(right_x, row0_y, col_w, row_h),
                custom_language_input_rect: Rect::new(inner_x, row1_y, col_w, row_h),
                apply_custom_language_rect: Rect::new(right_x, row1_y, col_w, row_h),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use browser_core::ViewportSize;

    use crate::layout::SafeAreaInsets;

    use super::*;

    #[test]
    fn bcp47_validation_canonicalizes_valid_tags_and_rejects_malformed_or_bidi_input() {
        assert_eq!(validate_and_canonicalize_bcp47_tag("EN").expect("en"), "en");
        assert_eq!(
            validate_and_canonicalize_bcp47_tag(" pt-br ").expect("pt-BR"),
            "pt-BR"
        );
        assert_eq!(
            validate_and_canonicalize_bcp47_tag("zh-hans-cn").expect("zh-Hans-CN"),
            "zh-Hans-CN"
        );
        assert_eq!(
            validate_and_canonicalize_bcp47_tag("es-419").expect("es-419"),
            "es-419"
        );

        for invalid in [
            "",
            "   ",
            "en us",
            "-en",
            "en-",
            "en--US",
            "e",
            "engl",
            "en-x",
            "\u{202E}en",
            "en\n",
            "français",
        ] {
            assert!(
                validate_and_canonicalize_bcp47_tag(invalid).is_err(),
                "expected invalid BCP-47 tag to fail: {invalid:?}"
            );
        }
    }

    #[test]
    fn model_defaults_to_english_and_emits_user_direct_commands() {
        let mut model = TranslationOverrideModel::default();
        assert_eq!(
            model.active_mode,
            AgentTranslationOverrideMode::DefaultEnglish
        );
        assert!(!model.active_mode.is_custom_override());
        assert_eq!(model.active_mode_badge(), DEFAULT_ENGLISH_BADGE_LABEL);

        let orig_cmd = model.select_original_language();
        assert_eq!(
            orig_cmd,
            TranslationOverrideCommand::SetAgentTranslationOverride {
                override_mode: AgentTranslationOverrideMode::OriginalLanguage,
                intended_trust: TrustLevel::UserDirect,
            }
        );
        assert!(model.active_mode.is_custom_override());

        model.set_custom_language_draft("pt-br");
        let custom_cmd = model
            .submit_custom_language_draft()
            .expect("valid custom language");
        assert_eq!(
            custom_cmd,
            TranslationOverrideCommand::SetAgentTranslationOverride {
                override_mode: AgentTranslationOverrideMode::UserRequestedLanguage(
                    "pt-BR".to_owned()
                ),
                intended_trust: TrustLevel::UserDirect,
            }
        );
        assert_eq!(model.custom_language_draft, "pt-BR");
        assert!(model.last_error.is_none());

        // Invalid input fails closed without mutating active_mode.
        assert!(model.apply_user_requested_language("bad tag!").is_err());
        assert_eq!(
            model.active_mode,
            AgentTranslationOverrideMode::UserRequestedLanguage("pt-BR".to_owned())
        );
        assert!(model.last_error.is_some());

        let reset_cmd = model.select_default_english();
        assert_eq!(
            reset_cmd,
            TranslationOverrideCommand::SetAgentTranslationOverride {
                override_mode: AgentTranslationOverrideMode::DefaultEnglish,
                intended_trust: TrustLevel::UserDirect,
            }
        );
        assert!(model.last_error.is_none());
    }

    #[test]
    fn responsive_layout_enforces_24px_wcag_targets_across_devices_orientations_and_zoom() {
        let model = TranslationOverrideModel::default();
        let matrix = [
            // Desktop 100% & 200%
            (ViewportSize::new(1440, 900, 1.0), 1.0_f32),
            (ViewportSize::new(1440, 900, 1.0), 2.0_f32),
            // Tablet Landscape & Portrait at 100% & 200%
            (ViewportSize::new(1024, 768, 2.0), 1.0_f32),
            (ViewportSize::new(1024, 768, 2.0), 2.0_f32),
            (ViewportSize::new(768, 1024, 2.0), 1.0_f32),
            (ViewportSize::new(768, 1024, 2.0), 2.0_f32),
            // Phone Portrait & Landscape at 100% & 200%
            (ViewportSize::new(390, 844, 3.0), 1.0_f32),
            (ViewportSize::new(390, 844, 3.0), 2.0_f32),
            (ViewportSize::new(844, 390, 3.0), 1.0_f32),
            (ViewportSize::new(844, 390, 3.0), 2.0_f32),
        ];

        for (viewport, font_scale) in matrix {
            let responsive = ResponsiveLayout::from_viewport_and_font_scale(
                viewport,
                SafeAreaInsets::default(),
                None,
                font_scale,
            );
            let tl = model.compute_layout(&responsive);
            for rect in [
                tl.default_english_rect,
                tl.original_language_rect,
                tl.custom_language_input_rect,
                tl.apply_custom_language_rect,
            ] {
                assert!(
                    rect.width >= 24 && rect.height >= 24,
                    "WCAG 2.2 SC 2.5.8 target < 24px for {viewport:?} @ {font_scale}x: {rect:?}"
                );
                assert!(
                    rect.right() <= tl.panel_rect.right()
                        && rect.bottom() <= tl.panel_rect.bottom(),
                    "control overflows panel_rect for {viewport:?} @ {font_scale}x: {rect:?} vs {:?}",
                    tl.panel_rect
                );
            }
        }
    }
}
