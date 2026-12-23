//! Vault namespace isolation, reserved-handle validation, and trust-to-actor policy helpers.

use browser_core::{ActorIdentity, TrustLevel};

/// Suffix appended to the user-facing BYOK OS keyring service name to form the
/// isolated internal keyring namespace for the profile AEAD master key.
pub(crate) const PROFILE_MASTER_KEYRING_SUFFIX: &str = ".profile-master";

/// Reserved internal vault handle prefixes blocked across all user-facing BYOK APIs.
const RESERVED_INTERNAL_VAULT_PREFIXES: &[&str] =
    &["profile/", "profile:", "internal/", "internal:"];

/// Plain-language error returned when a caller attempts to access a reserved internal vault handle
/// through a user-facing BYOK or translator credential API.
pub(super) const RESERVED_HANDLE_ERROR_MESSAGE: &str = "That vault key handle uses a reserved internal namespace (profile/ or internal/) and cannot be accessed through user BYOK APIs. Choose a user handle such as byok:<provider>:<slot>.";

/// Derives the isolated internal OS keyring service name used exclusively for the profile AEAD
/// master key from the user-facing BYOK keyring `byok_service_name`.
#[must_use]
pub(crate) fn profile_master_keyring_service_name(byok_service_name: &str) -> String {
    format!("{byok_service_name}{PROFILE_MASTER_KEYRING_SUFFIX}")
}

/// Returns `true` if `raw_handle` targets a reserved internal vault namespace (such as `profile/`
/// or `internal/`, including whitespace-padded, case-varied, or leading-slash variants).
#[must_use]
pub(crate) fn is_reserved_internal_vault_handle(raw_handle: &str) -> bool {
    let normalized = raw_handle
        .trim()
        .trim_start_matches('/')
        .to_ascii_lowercase();
    normalized == "profile"
        || normalized == "internal"
        || RESERVED_INTERNAL_VAULT_PREFIXES
            .iter()
            .any(|prefix| normalized.starts_with(prefix))
}

pub(super) fn actor_for_trust(trust: TrustLevel) -> ActorIdentity {
    match trust {
        TrustLevel::UserDirect | TrustLevel::TrustedSystem => ActorIdentity::Human,
        TrustLevel::ExternalToolOutput => ActorIdentity::AutonomousAgent {
            agent_id: "external-tool".to_owned(),
        },
        TrustLevel::UntrustedWebContent => ActorIdentity::AnonymousUntrusted,
    }
}
