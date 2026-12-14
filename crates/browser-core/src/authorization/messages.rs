//! Bidirectional 1,000-character authorization messages between Agent and Human.
//!
//! Provides:
//! - [`MAX_AUTH_MESSAGE_CHARS`] (`1_000` Unicode scalar values) and [`sanitize_auth_message`] /
//!   [`sanitize_optional_auth_message`] helpers that strip Unicode bidirectional control
//!   characters, invisible zero-width format characters, and control characters before validating
//!   length.
//! - [`AuthorizationRequest`] carrying an optional `agent_message: Option<String>` (Agent ->
//!   Human) so the agent can explain context or propose alternatives if denied.
//! - [`HumanAuthorizationDecision`] and [`HumanAuthorizationResponse`] carrying an optional
//!   `human_message: Option<String>` (Human -> Agent) alongside every decision variant
//!   (`AllowOnce`, `AllowTimes`, `AllowForSession`, `AllowPermanently`, and `Deny`).

use serde::{Deserialize, Serialize};

use super::store::GrantDuration;
use crate::error::CoreError;
use crate::taint::{ActionSensitivity, TrustLevel};

/// Maximum permitted length of a bidirectional authorization message in Unicode scalar values
/// (`char`s).
pub const MAX_AUTH_MESSAGE_CHARS: usize = 1_000;

/// Returns `true` if `ch` is a Unicode bidirectional control character (Trojan Source / RLO
/// spoofing) or an invisible zero-width format character that must be stripped from authorization
/// and safety-prompt display text.
#[must_use]
pub const fn is_bidi_or_zero_width(ch: char) -> bool {
    matches!(
        ch,
        // Unicode bidirectional control characters
        '\u{061C}' // ARABIC LETTER MARK
            | '\u{200E}' // LEFT-TO-RIGHT MARK
            | '\u{200F}' // RIGHT-TO-LEFT MARK
            | '\u{202A}'..='\u{202E}' // LRE, RLE, PDF, LRO, RLO
            | '\u{2066}'..='\u{2069}' // LRI, RLI, FSI, PDI
            // Zero-width and invisible format characters
            | '\u{00AD}' // SOFT HYPHEN
            | '\u{200B}'..='\u{200D}' // ZWSP, ZWNJ, ZWJ
            | '\u{2060}' // WORD JOINER
            | '\u{FEFF}' // ZERO WIDTH NO-BREAK SPACE / BOM
    )
}

/// Sanitizes untrusted text for safe display and scoring.
///
/// Strips Unicode control characters (`char::is_control`) and bidirectional or zero-width format
/// characters ([`is_bidi_or_zero_width`]), trims leading and trailing whitespace, and truncates
/// cleanly to at most `max_chars` Unicode scalar values (`char`s).
///
/// This helper is infallible and never panics regardless of input length or UTF-8 byte widths.
#[must_use]
pub fn sanitize_display_text(raw: &str, max_chars: usize) -> String {
    let filtered: String = raw
        .chars()
        .filter(|&ch| !ch.is_control() && !is_bidi_or_zero_width(ch))
        .collect();
    filtered.trim().chars().take(max_chars).collect()
}

/// Sanitizes and validates a bidirectional authorization message.
///
/// Strips Unicode bidirectional control characters, zero-width format characters, and control
/// characters (`char::is_control`), then enforces that the resulting string contains at most
/// [`MAX_AUTH_MESSAGE_CHARS`] (`1_000`) Unicode scalar values.
///
/// Empty (`0`-character) messages are permitted and return `Ok(String::new())`.
pub fn sanitize_auth_message(raw: &str) -> Result<String, CoreError> {
    let sanitized: String = raw
        .chars()
        .filter(|&ch| !ch.is_control() && !is_bidi_or_zero_width(ch))
        .collect();

    let char_count = sanitized.chars().count();
    if char_count > MAX_AUTH_MESSAGE_CHARS {
        return Err(CoreError::ConfigError(format!(
            "authorization message exceeds maximum length of {MAX_AUTH_MESSAGE_CHARS} characters (got {char_count})"
        )));
    }

    Ok(sanitized)
}

/// Sanitizes and validates an optional bidirectional authorization message.
pub fn sanitize_optional_auth_message(raw: Option<&str>) -> Result<Option<String>, CoreError> {
    match raw {
        Some(text) => sanitize_auth_message(text).map(Some),
        None => Ok(None),
    }
}

/// Authorization request initiated by an agent or browser subsystem, with an optional
/// `agent_message` (up to [`MAX_AUTH_MESSAGE_CHARS`]) explaining context or alternatives if
/// denied.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthorizationRequest {
    /// Target origin or domain associated with the requested action.
    pub origin: String,
    /// Canonical action kind requested (e.g., `"form.submit"`).
    pub action_kind: String,
    /// Sensitivity classification of the requested action.
    pub sensitivity: ActionSensitivity,
    /// Provenance [`TrustLevel`] of the trigger initiating the action.
    pub source_trust: TrustLevel,
    /// Optional actor identifier (e.g., `"planner-agent-1"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub actor: Option<String>,
    /// Optional active session identifier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
    /// Optional sanitized message from the agent to the human operator (up to 1,000 chars)
    /// explaining context or fallback alternatives if denied.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_message: Option<String>,
}

impl AuthorizationRequest {
    /// Constructs a new [`AuthorizationRequest`] with no optional actor, session, or
    /// `agent_message`.
    #[must_use]
    pub fn new(
        origin: impl Into<String>,
        action_kind: impl Into<String>,
        sensitivity: ActionSensitivity,
        source_trust: TrustLevel,
    ) -> Self {
        Self {
            origin: origin.into(),
            action_kind: action_kind.into(),
            sensitivity,
            source_trust,
            actor: None,
            session_id: None,
            agent_message: None,
        }
    }

    /// Attaches an optional actor identifier to this request.
    #[must_use]
    pub fn with_actor(mut self, actor: impl Into<String>) -> Self {
        self.actor = Some(actor.into());
        self
    }

    /// Attaches an optional active session identifier to this request.
    #[must_use]
    pub fn with_session_id(mut self, session_id: impl Into<String>) -> Self {
        self.session_id = Some(session_id.into());
        self
    }

    /// Sanitizes and attaches an `agent_message` (Agent -> Human, up to
    /// [`MAX_AUTH_MESSAGE_CHARS`] chars).
    pub fn with_agent_message(mut self, message: impl AsRef<str>) -> Result<Self, CoreError> {
        self.agent_message = Some(sanitize_auth_message(message.as_ref())?);
        Ok(self)
    }

    /// Returns the attached `agent_message`, if any.
    #[must_use]
    pub fn agent_message(&self) -> Option<&str> {
        self.agent_message.as_deref()
    }
}

/// All five human authorization decision variants that can be paired with an optional
/// `human_message` in [`HumanAuthorizationResponse`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum HumanAuthorizationDecision {
    /// Permit exactly one matching action.
    AllowOnce,
    /// Permit up to `remaining` matching actions (must be `>= 1`).
    AllowTimes {
        /// Number of permitted uses remaining.
        remaining: u32,
    },
    /// Permit matching actions for the specified active `session_id`.
    AllowForSession {
        /// Session identifier this grant is scoped to.
        session_id: String,
    },
    /// Permit matching actions permanently (whole-browser until explicitly revoked).
    AllowPermanently,
    /// Deny the requested action.
    Deny,
}

impl HumanAuthorizationDecision {
    /// Validates that the decision parameters are well-formed.
    pub fn validate(&self) -> Result<(), CoreError> {
        match self.to_grant_duration() {
            Some(duration) => duration.validate(),
            None => Ok(()),
        }
    }

    /// Converts an approval decision into its corresponding [`GrantDuration`], returning `None`
    /// for [`Self::Deny`].
    #[must_use]
    pub fn to_grant_duration(&self) -> Option<GrantDuration> {
        match self {
            Self::AllowOnce => Some(GrantDuration::AllowOnce),
            Self::AllowTimes { remaining } => Some(GrantDuration::AllowTimes {
                remaining: *remaining,
            }),
            Self::AllowForSession { session_id } => Some(GrantDuration::AllowForSession {
                session_id: session_id.clone(),
            }),
            Self::AllowPermanently => Some(GrantDuration::AllowPermanently),
            Self::Deny => None,
        }
    }
}

/// Human authorization response (Human -> Agent) pairing any of the five
/// [`HumanAuthorizationDecision`] variants with an optional validated `human_message` (up to
/// [`MAX_AUTH_MESSAGE_CHARS`] chars).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HumanAuthorizationResponse {
    /// The human's authorization decision (`AllowOnce`, `AllowTimes`, `AllowForSession`,
    /// `AllowPermanently`, or `Deny`).
    pub decision: HumanAuthorizationDecision,
    /// Optional sanitized message from the human operator back to the agent (up to 1,000 chars).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub human_message: Option<String>,
}

impl HumanAuthorizationResponse {
    /// Constructs a validated [`HumanAuthorizationResponse`] without a message.
    pub fn new(decision: HumanAuthorizationDecision) -> Result<Self, CoreError> {
        decision.validate()?;
        Ok(Self {
            decision,
            human_message: None,
        })
    }

    /// Constructs a validated [`HumanAuthorizationResponse`] with a sanitized `human_message`.
    pub fn with_message(
        decision: HumanAuthorizationDecision,
        human_message: impl AsRef<str>,
    ) -> Result<Self, CoreError> {
        decision.validate()?;
        let sanitized = sanitize_auth_message(human_message.as_ref())?;
        Ok(Self {
            decision,
            human_message: Some(sanitized),
        })
    }

    /// Constructs a validated [`HumanAuthorizationResponse`] with an optional `human_message`.
    pub fn with_optional_message(
        decision: HumanAuthorizationDecision,
        human_message: Option<&str>,
    ) -> Result<Self, CoreError> {
        decision.validate()?;
        let sanitized = sanitize_optional_auth_message(human_message)?;
        Ok(Self {
            decision,
            human_message: sanitized,
        })
    }

    /// Convenience constructor for [`HumanAuthorizationDecision::AllowOnce`].
    pub fn allow_once(human_message: Option<&str>) -> Result<Self, CoreError> {
        Self::with_optional_message(HumanAuthorizationDecision::AllowOnce, human_message)
    }

    /// Convenience constructor for [`HumanAuthorizationDecision::AllowTimes`].
    pub fn allow_times(remaining: u32, human_message: Option<&str>) -> Result<Self, CoreError> {
        Self::with_optional_message(
            HumanAuthorizationDecision::AllowTimes { remaining },
            human_message,
        )
    }

    /// Convenience constructor for [`HumanAuthorizationDecision::AllowForSession`].
    pub fn allow_for_session(
        session_id: impl Into<String>,
        human_message: Option<&str>,
    ) -> Result<Self, CoreError> {
        Self::with_optional_message(
            HumanAuthorizationDecision::AllowForSession {
                session_id: session_id.into(),
            },
            human_message,
        )
    }

    /// Convenience constructor for [`HumanAuthorizationDecision::AllowPermanently`]
    /// (whole-browser).
    pub fn allow_permanently(human_message: Option<&str>) -> Result<Self, CoreError> {
        Self::with_optional_message(HumanAuthorizationDecision::AllowPermanently, human_message)
    }

    /// Convenience constructor for [`HumanAuthorizationDecision::Deny`].
    pub fn deny(human_message: Option<&str>) -> Result<Self, CoreError> {
        Self::with_optional_message(HumanAuthorizationDecision::Deny, human_message)
    }

    /// Returns the attached `human_message`, if any.
    #[must_use]
    pub fn human_message(&self) -> Option<&str> {
        self.human_message.as_deref()
    }

    /// Converts this response's decision into a [`GrantDuration`], returning `None` for
    /// [`HumanAuthorizationDecision::Deny`].
    #[must_use]
    pub fn to_grant_duration(&self) -> Option<GrantDuration> {
        self.decision.to_grant_duration()
    }
}
