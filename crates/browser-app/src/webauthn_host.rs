//! Application-layer WebAuthn host adapter bridging `web-engine`'s [`JsWebAuthnHost`] callback
//! trait to `browser-core`'s taint-gated [`WebAuthnProvider`].
//!
//! Dispatches validated `navigator.credentials` requests to
//! `browser_core::authorization::PasskeyWebAuthnProvider` when the opt-in `webauthn` feature is
//! enabled, or to [`DisabledWebAuthnProvider`] when disabled.

use std::fmt;
#[cfg(feature = "webauthn")]
use std::path::Path;
use std::sync::Arc;

#[cfg(feature = "webauthn")]
use browser_core::authorization::PasskeyWebAuthnProvider;
use browser_core::{
    DisabledWebAuthnProvider, TrustLevel, WebAuthnAssertionRequest, WebAuthnCreationRequest,
    WebAuthnError, WebAuthnProvider, WebAuthnUserVerification,
};
use web_engine::js::{
    JsWebAuthnAssertionRequest, JsWebAuthnAssertionResponse, JsWebAuthnCreationRequest,
    JsWebAuthnCreationResponse, JsWebAuthnError, JsWebAuthnErrorKind, JsWebAuthnHost,
};

/// Returns the default [`WebAuthnProvider`] for this build.
///
/// When compiled with the opt-in `webauthn` feature, returns a live ephemeral
/// `PasskeyWebAuthnProvider` (falling back to [`DisabledWebAuthnProvider`] only if OS
/// randomness initialization fails). When `webauthn` is disabled, returns
/// [`DisabledWebAuthnProvider`].
#[must_use]
pub fn default_webauthn_provider() -> Arc<dyn WebAuthnProvider> {
    #[cfg(feature = "webauthn")]
    {
        if let Ok(provider) = PasskeyWebAuthnProvider::new_ephemeral() {
            return Arc::new(provider);
        }
    }
    Arc::new(DisabledWebAuthnProvider::new())
}

/// Opens a persistent encrypted `redb`-backed [`PasskeyWebAuthnProvider`] at `path`, wrapping
/// its storage encryption key via the desktop OS keyring when available or falling back to an
/// ephemeral zeroizing key.
///
/// # Errors
/// Returns [`WebAuthnError::ProviderFailure`] if the database cannot be opened or initialized.
#[cfg(feature = "webauthn")]
pub fn open_persistent_webauthn_provider(
    path: impl AsRef<Path>,
) -> Result<Arc<dyn WebAuthnProvider>, WebAuthnError> {
    let provider = PasskeyWebAuthnProvider::open_redb_or_ephemeral(path)?;
    Ok(Arc::new(provider))
}

/// Application host adapter implementing [`JsWebAuthnHost`] on top of [`WebAuthnProvider`].
///
/// Always validates inputs via `browser-core` DTO constructors and delegates trust enforcement
/// to the underlying [`WebAuthnProvider`] (which invokes `enforce_webauthn_taint_policy` first).
pub struct BrowserWebAuthnHost {
    provider: Arc<dyn WebAuthnProvider>,
    trust_level: TrustLevel,
}

impl fmt::Debug for BrowserWebAuthnHost {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BrowserWebAuthnHost")
            .field("available", &self.provider.is_available())
            .field("trust_level", &self.trust_level)
            .finish()
    }
}

impl Default for BrowserWebAuthnHost {
    fn default() -> Self {
        Self::new(default_webauthn_provider(), TrustLevel::UntrustedWebContent)
    }
}

impl BrowserWebAuthnHost {
    /// Creates a new [`BrowserWebAuthnHost`] backed by `provider` and operating at `trust_level`.
    #[must_use]
    pub fn new(provider: Arc<dyn WebAuthnProvider>, trust_level: TrustLevel) -> Self {
        Self {
            provider,
            trust_level,
        }
    }

    /// Creates a [`BrowserWebAuthnHost`] using [`default_webauthn_provider`] at `trust_level`.
    #[must_use]
    pub fn default_with_trust(trust_level: TrustLevel) -> Self {
        Self::new(default_webauthn_provider(), trust_level)
    }

    /// Returns the configured [`TrustLevel`] for ceremonies dispatched through this host.
    #[must_use]
    pub const fn trust_level(&self) -> TrustLevel {
        self.trust_level
    }
}

fn parse_user_verification(raw: &str) -> WebAuthnUserVerification {
    match raw.trim().to_ascii_lowercase().as_str() {
        "required" => WebAuthnUserVerification::Required,
        "discouraged" => WebAuthnUserVerification::Discouraged,
        _ => WebAuthnUserVerification::Preferred,
    }
}

fn map_webauthn_error(err: WebAuthnError) -> JsWebAuthnError {
    match err {
        WebAuthnError::TaintDenied { reason } => JsWebAuthnError::not_allowed(reason),
        WebAuthnError::HumanApprovalRequired { reason } => {
            JsWebAuthnError::human_approval_required(reason)
        }
        WebAuthnError::Unsupported { reason } => JsWebAuthnError::not_supported(reason),
        WebAuthnError::InvalidRequest { reason } => {
            let kind = if reason.contains("origin") || reason.contains("Relying Party") {
                JsWebAuthnErrorKind::Security
            } else {
                JsWebAuthnErrorKind::InvalidState
            };
            JsWebAuthnError::new(kind, reason)
        }
        WebAuthnError::ProviderFailure { reason } => {
            JsWebAuthnError::new(JsWebAuthnErrorKind::Unknown, reason)
        }
    }
}

impl JsWebAuthnHost for BrowserWebAuthnHost {
    fn is_available(&self) -> bool {
        self.provider.is_available()
    }

    fn create_credential(
        &self,
        request: &JsWebAuthnCreationRequest,
    ) -> Result<JsWebAuthnCreationResponse, JsWebAuthnError> {
        let validated = WebAuthnCreationRequest::new(
            &request.rp_id,
            &request.origin,
            request.challenge.clone(),
            request.user_handle.clone(),
            &request.user_name,
            &request.user_display_name,
            parse_user_verification(&request.user_verification),
        )
        .map_err(map_webauthn_error)?;

        let response = self
            .provider
            .create_credential(self.trust_level, &validated)
            .map_err(map_webauthn_error)?;

        Ok(JsWebAuthnCreationResponse {
            credential_id: response.credential_id().to_vec(),
            client_data_json: response.client_data_json().to_vec(),
            attestation_object: response.attestation_object().to_vec(),
        })
    }

    fn get_assertion(
        &self,
        request: &JsWebAuthnAssertionRequest,
    ) -> Result<JsWebAuthnAssertionResponse, JsWebAuthnError> {
        let validated = WebAuthnAssertionRequest::new(
            &request.rp_id,
            &request.origin,
            request.challenge.clone(),
            request.allow_credential_ids.clone(),
            parse_user_verification(&request.user_verification),
        )
        .map_err(map_webauthn_error)?;

        let response = self
            .provider
            .get_assertion(self.trust_level, &validated)
            .map_err(map_webauthn_error)?;

        Ok(JsWebAuthnAssertionResponse {
            credential_id: response.credential_id().to_vec(),
            client_data_json: response.client_data_json().to_vec(),
            authenticator_data: response.authenticator_data().to_vec(),
            signature: response.signature().to_vec(),
            user_handle: response.user_handle().map(<[u8]>::to_vec),
        })
    }
}
