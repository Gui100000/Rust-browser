//! Optional host-callback WebAuthn / Passkeys JavaScript bridge for `web-engine`.
//!
//! Exposes `navigator.credentials` (`create` and `get`) and `PublicKeyCredential`
//! (`isUserVerifyingPlatformAuthenticatorAvailable`) in `boa_engine` without adding a
//! dependency on `browser-core`.
//!
//! Host layers (such as `browser-app`) implement [`JsWebAuthnHost`] and attach it to
//! `BoaJsRuntime::with_webauthn_host` so every ceremony is gated by the host's
//! taint firewall and passkey provider.

#[cfg(feature = "js")]
mod bindings;
#[cfg(feature = "js")]
mod parsing;
#[cfg(feature = "js")]
mod state;
mod types;

pub use types::{
    DisabledJsWebAuthnHost, JsWebAuthnAssertionRequest, JsWebAuthnAssertionResponse,
    JsWebAuthnCreationRequest, JsWebAuthnCreationResponse, JsWebAuthnError, JsWebAuthnErrorKind,
    JsWebAuthnHost,
};

#[cfg(feature = "js")]
pub(super) use bindings::{build_navigator_credentials, register_public_key_credential_global};
#[cfg(feature = "js")]
pub(super) use state::{set_active_webauthn_host, set_active_webauthn_origin};
