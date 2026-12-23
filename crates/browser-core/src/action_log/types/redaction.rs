use std::borrow::Cow;

use crate::audit::redact_sensitive_text_cow;

/// Redacts sensitive credentials, API keys, OAuth secrets, cookies, bearer tokens, JWTs,
/// URL userinfo, and auth query parameters from action log strings without allocating when
/// the input contains no secrets.
///
/// Returns [`Cow::Borrowed`] when `input` requires no redaction, and [`Cow::Owned`] when
/// one or more sensitive values were scrubbed.
///
/// # Examples
///
/// ```
/// use std::borrow::Cow;
/// use browser_core::action_log::redact_action_log_text_cow;
///
/// assert!(matches!(
///     redact_action_log_text_cow("https://example.com/docs?page=2"),
///     Cow::Borrowed("https://example.com/docs?page=2")
/// ));
/// let safe = redact_action_log_text_cow("api key sk-secret99999999");
/// assert!(matches!(safe, Cow::Owned(_)));
/// assert!(!safe.contains("sk-secret99999999"));
/// assert!(safe.contains("[REDACTED]"));
/// ```
#[must_use]
pub fn redact_action_log_text_cow(input: &str) -> Cow<'_, str> {
    redact_sensitive_text_cow(input)
}

/// Redacts sensitive credentials, API keys, OAuth secrets, cookies, bearer tokens, JWTs,
/// URL userinfo, and auth query parameters from action log strings.
///
/// Shares the unified [`crate::audit::redact_sensitive_text`] implementation covering
/// OAuth/API-key assignments, cookies, bearer tokens, URL userinfo, well-known secret
/// token prefixes (`sk-`, `ghp_`, `xoxb-`, `AIza`), and 3-part `eyJ...` JWTs.
///
/// # Examples
///
/// ```
/// use browser_core::redact_action_log_text;
///
/// let safe = redact_action_log_text(
///     "https://user:pass@example.com/cb?oauth_token=ot_123&x-api-key=sk-secret99999999&tab=home",
/// );
/// assert!(!safe.contains("pass"));
/// assert!(!safe.contains("ot_123"));
/// assert!(!safe.contains("sk-secret99999999"));
/// assert!(safe.contains("[REDACTED]"));
/// assert!(safe.contains("tab=home"));
/// ```
#[must_use]
pub fn redact_action_log_text(input: &str) -> String {
    redact_action_log_text_cow(input).into_owned()
}
