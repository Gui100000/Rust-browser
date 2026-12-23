mod guard;
mod models;
mod secrets;
mod validation;
mod vault;

pub(super) use self::secrets::zeroize_slice;

pub use self::guard::TaintGuardedOAuthAccess;
pub use self::models::{
    AuthorizedCookieMetadata, CookieSameSite, OAuthClientRegistration, OAuthClientSummary,
};
pub use self::secrets::{SecretCookieValue, SecretOAuthClientSecret};
pub use self::validation::{
    MAX_COOKIE_IDENTIFIER_LEN, MAX_OAUTH_CLIENT_ID_LEN, MAX_OAUTH_PROVIDER_ID_LEN,
    validate_oauth_redirect_uri,
};
pub use self::vault::{AgentOAuthCookieVault, ZeroizingOAuthCookieVault};
