//! Optional host-callback WebAuthn / Passkeys JavaScript bridge for `web-engine`.
//!
//! Exposes `navigator.credentials` (`create` and `get`) and `PublicKeyCredential`
//! (`isUserVerifyingPlatformAuthenticatorAvailable`) in `boa_engine` without adding a
//! dependency on `browser-core`.
//!
//! Host layers (such as `browser-app`) implement [`JsWebAuthnHost`] and attach it to
//! [`super::BoaJsRuntime::with_webauthn_host`] so every ceremony is gated by the host's
//! taint firewall and passkey provider.

use std::fmt;

#[cfg(feature = "js")]
use std::cell::RefCell;
#[cfg(feature = "js")]
use std::sync::Arc;

#[cfg(feature = "js")]
use base64::Engine as _;
#[cfg(feature = "js")]
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
#[cfg(feature = "js")]
use boa_engine::object::ObjectInitializer;
#[cfg(feature = "js")]
use boa_engine::object::builtins::{
    JsArray, JsArrayBuffer, JsDataView, JsPromise, JsTypedArray, JsUint8Array,
};
#[cfg(feature = "js")]
use boa_engine::property::{Attribute, PropertyDescriptor};
#[cfg(feature = "js")]
use boa_engine::{
    Context, JsArgs, JsError, JsNativeError, JsObject, JsResult, JsString, JsValue, NativeFunction,
    js_string,
};
#[cfg(feature = "js")]
use url::Url;

#[cfg(feature = "js")]
use crate::backend::EngineError;

#[cfg(feature = "js")]
const MAX_JS_WEBAUTHN_BUFFER_BYTES: usize = 1024;
#[cfg(feature = "js")]
const MAX_JS_WEBAUTHN_ALLOW_CREDENTIALS: usize = 64;
#[cfg(feature = "js")]
const MAX_JS_WEBAUTHN_TEXT_LEN: usize = 256;

fn wipe_bytes(buf: &mut Vec<u8>) {
    for byte in buf.iter_mut() {
        *byte = 0;
    }
    std::hint::black_box(buf.as_slice());
    buf.clear();
}

/// Structured error category returned by [`JsWebAuthnHost`] and projected to JavaScript `Error`
/// rejections on `navigator.credentials.create` / `navigator.credentials.get`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JsWebAuthnErrorKind {
    /// Denied by the host taint firewall or security policy (`NotAllowedError`).
    NotAllowed,
    /// Requires explicit human approval / handoff before proceeding (`NotAllowedError` with
    /// `code = "human_approval_required"`).
    HumanApprovalRequired,
    /// WebAuthn / Passkeys are disabled or unsupported (`NotSupportedError`).
    NotSupported,
    /// Invalid WebAuthn request parameters (`InvalidStateError`).
    InvalidState,
    /// Origin or RP ID security check failed (`SecurityError`).
    Security,
    /// Underlying authenticator or storage failure (`UnknownError`).
    Unknown,
}

impl JsWebAuthnErrorKind {
    /// Returns the W3C DOMException-style error name for JavaScript rejections.
    #[must_use]
    pub const fn js_error_name(self) -> &'static str {
        match self {
            Self::NotAllowed | Self::HumanApprovalRequired => "NotAllowedError",
            Self::NotSupported => "NotSupportedError",
            Self::InvalidState => "InvalidStateError",
            Self::Security => "SecurityError",
            Self::Unknown => "UnknownError",
        }
    }

    /// Returns the structured machine-readable error code exposed on the rejected JS error.
    #[must_use]
    pub const fn js_error_code(self) -> &'static str {
        match self {
            Self::NotAllowed => "taint_denied",
            Self::HumanApprovalRequired => "human_approval_required",
            Self::NotSupported => "unsupported",
            Self::InvalidState => "invalid_request",
            Self::Security => "security_error",
            Self::Unknown => "provider_failure",
        }
    }
}

/// Structured error returned by [`JsWebAuthnHost`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JsWebAuthnError {
    /// Error category used to populate the JS rejection `name` and `code`.
    pub kind: JsWebAuthnErrorKind,
    /// Plain-language error message (never echoes secret credential bytes).
    pub message: String,
}

impl JsWebAuthnError {
    /// Creates a new [`JsWebAuthnError`].
    #[must_use]
    pub fn new(kind: JsWebAuthnErrorKind, message: impl Into<String>) -> Self {
        Self {
            kind,
            message: message.into(),
        }
    }

    /// Convenience constructor for [`JsWebAuthnErrorKind::NotSupported`].
    #[must_use]
    pub fn not_supported(message: impl Into<String>) -> Self {
        Self::new(JsWebAuthnErrorKind::NotSupported, message)
    }

    /// Convenience constructor for [`JsWebAuthnErrorKind::NotAllowed`].
    #[must_use]
    pub fn not_allowed(message: impl Into<String>) -> Self {
        Self::new(JsWebAuthnErrorKind::NotAllowed, message)
    }

    /// Convenience constructor for [`JsWebAuthnErrorKind::HumanApprovalRequired`].
    #[must_use]
    pub fn human_approval_required(message: impl Into<String>) -> Self {
        Self::new(JsWebAuthnErrorKind::HumanApprovalRequired, message)
    }
}

impl fmt::Display for JsWebAuthnError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for JsWebAuthnError {}

/// WebAuthn credential creation request extracted from `navigator.credentials.create(options)`.
///
/// Redacts sensitive buffers in [`fmt::Debug`] and zeroes `challenge` and `user_handle` on drop.
pub struct JsWebAuthnCreationRequest {
    /// Relying Party identifier (`options.publicKey.rp.id` or active page host).
    pub rp_id: String,
    /// Active document origin (`https://...`).
    pub origin: String,
    /// Cryptographic challenge bytes.
    pub challenge: Vec<u8>,
    /// Opaque user handle bytes (`options.publicKey.user.id`).
    pub user_handle: Vec<u8>,
    /// User account name (`options.publicKey.user.name`).
    pub user_name: String,
    /// User display name (`options.publicKey.user.displayName`).
    pub user_display_name: String,
    /// Requested user verification preference (`"required"`, `"preferred"`, or `"discouraged"`).
    pub user_verification: String,
}

impl fmt::Debug for JsWebAuthnCreationRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("JsWebAuthnCreationRequest")
            .field("rp_id", &self.rp_id)
            .field("origin", &self.origin)
            .field("challenge", &"[REDACTED]")
            .field("user_handle", &"[REDACTED]")
            .field("user_name", &"[REDACTED]")
            .field("user_display_name", &"[REDACTED]")
            .field("user_verification", &self.user_verification)
            .finish()
    }
}

impl Drop for JsWebAuthnCreationRequest {
    fn drop(&mut self) {
        wipe_bytes(&mut self.challenge);
        wipe_bytes(&mut self.user_handle);
    }
}

/// WebAuthn credential creation response returned to `navigator.credentials.create(options)`.
///
/// Redacts all credential and attestation buffers in [`fmt::Debug`] and zeroes them on drop.
pub struct JsWebAuthnCreationResponse {
    /// Created credential identifier bytes (`rawId`).
    pub credential_id: Vec<u8>,
    /// UTF-8 JSON `clientDataJSON` bytes.
    pub client_data_json: Vec<u8>,
    /// CBOR-encoded `attestationObject` bytes.
    pub attestation_object: Vec<u8>,
}

impl fmt::Debug for JsWebAuthnCreationResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("JsWebAuthnCreationResponse")
            .field("credential_id", &"[REDACTED]")
            .field("client_data_json", &"[REDACTED]")
            .field("attestation_object", &"[REDACTED]")
            .finish()
    }
}

impl Drop for JsWebAuthnCreationResponse {
    fn drop(&mut self) {
        wipe_bytes(&mut self.credential_id);
        wipe_bytes(&mut self.client_data_json);
        wipe_bytes(&mut self.attestation_object);
    }
}

/// WebAuthn authentication request extracted from `navigator.credentials.get(options)`.
///
/// Redacts sensitive buffers in [`fmt::Debug`] and zeroes them on drop.
pub struct JsWebAuthnAssertionRequest {
    /// Relying Party identifier (`options.publicKey.rpId` or active page host).
    pub rp_id: String,
    /// Active document origin (`https://...`).
    pub origin: String,
    /// Cryptographic challenge bytes.
    pub challenge: Vec<u8>,
    /// Optional list of allowed credential identifiers (empty means discoverable credential).
    pub allow_credential_ids: Vec<Vec<u8>>,
    /// Requested user verification preference (`"required"`, `"preferred"`, or `"discouraged"`).
    pub user_verification: String,
}

impl fmt::Debug for JsWebAuthnAssertionRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("JsWebAuthnAssertionRequest")
            .field("rp_id", &self.rp_id)
            .field("origin", &self.origin)
            .field("challenge", &"[REDACTED]")
            .field("allow_credential_count", &self.allow_credential_ids.len())
            .field("allow_credential_ids", &"[REDACTED]")
            .field("user_verification", &self.user_verification)
            .finish()
    }
}

impl Drop for JsWebAuthnAssertionRequest {
    fn drop(&mut self) {
        wipe_bytes(&mut self.challenge);
        for cred_id in &mut self.allow_credential_ids {
            wipe_bytes(cred_id);
        }
        self.allow_credential_ids.clear();
    }
}

/// WebAuthn authentication response returned to `navigator.credentials.get(options)`.
///
/// Redacts all credential, authenticator, signature, and user handle buffers in [`fmt::Debug`]
/// and zeroes them on drop.
pub struct JsWebAuthnAssertionResponse {
    /// Asserted credential identifier bytes (`rawId`).
    pub credential_id: Vec<u8>,
    /// UTF-8 JSON `clientDataJSON` bytes.
    pub client_data_json: Vec<u8>,
    /// Raw `authenticatorData` bytes.
    pub authenticator_data: Vec<u8>,
    /// Cryptographic assertion `signature` bytes.
    pub signature: Vec<u8>,
    /// Optional opaque `userHandle` bytes.
    pub user_handle: Option<Vec<u8>>,
}

impl fmt::Debug for JsWebAuthnAssertionResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("JsWebAuthnAssertionResponse")
            .field("credential_id", &"[REDACTED]")
            .field("client_data_json", &"[REDACTED]")
            .field("authenticator_data", &"[REDACTED]")
            .field("signature", &"[REDACTED]")
            .field(
                "user_handle",
                &self.user_handle.as_ref().map(|_| "[REDACTED]"),
            )
            .finish()
    }
}

impl Drop for JsWebAuthnAssertionResponse {
    fn drop(&mut self) {
        wipe_bytes(&mut self.credential_id);
        wipe_bytes(&mut self.client_data_json);
        wipe_bytes(&mut self.authenticator_data);
        wipe_bytes(&mut self.signature);
        if let Some(ref mut handle) = self.user_handle {
            wipe_bytes(handle);
        }
    }
}

/// Optional host callback trait injected into the JavaScript runtime to handle WebAuthn ceremonies.
///
/// Keeping this trait in `web-engine` allows `browser-app` to bridge JavaScript
/// `navigator.credentials` calls to `browser-core`'s taint-gated `WebAuthnProvider` without
/// introducing a `web-engine -> browser-core` crate dependency.
pub trait JsWebAuthnHost: Send + Sync {
    /// Returns `true` when a live platform passkey authenticator is available.
    fn is_available(&self) -> bool;

    /// Handles `navigator.credentials.create({ publicKey })`.
    fn create_credential(
        &self,
        request: &JsWebAuthnCreationRequest,
    ) -> Result<JsWebAuthnCreationResponse, JsWebAuthnError>;

    /// Handles `navigator.credentials.get({ publicKey })`.
    fn get_assertion(
        &self,
        request: &JsWebAuthnAssertionRequest,
    ) -> Result<JsWebAuthnAssertionResponse, JsWebAuthnError>;
}

/// Fail-closed default [`JsWebAuthnHost`] used when no host callback is attached.
#[derive(Debug, Default, Clone, Copy)]
pub struct DisabledJsWebAuthnHost;

impl JsWebAuthnHost for DisabledJsWebAuthnHost {
    fn is_available(&self) -> bool {
        false
    }

    fn create_credential(
        &self,
        _request: &JsWebAuthnCreationRequest,
    ) -> Result<JsWebAuthnCreationResponse, JsWebAuthnError> {
        Err(JsWebAuthnError::not_supported(
            "Passkeys and WebAuthn registration are not enabled in this browser. Use an alternative sign-in method or hand off registration to a human.",
        ))
    }

    fn get_assertion(
        &self,
        _request: &JsWebAuthnAssertionRequest,
    ) -> Result<JsWebAuthnAssertionResponse, JsWebAuthnError> {
        Err(JsWebAuthnError::not_supported(
            "Passkeys and WebAuthn sign-in are not enabled in this browser. Use an alternative sign-in method or hand off sign-in to a human.",
        ))
    }
}

#[cfg(feature = "js")]
#[derive(Default)]
struct ActiveWebAuthnState {
    host: Option<Arc<dyn JsWebAuthnHost>>,
    origin: String,
    default_rp_id: String,
}

#[cfg(feature = "js")]
thread_local! {
    static ACTIVE_WEBAUTHN: RefCell<ActiveWebAuthnState> = RefCell::new(ActiveWebAuthnState::default());
}

#[cfg(feature = "js")]
pub(super) fn set_active_webauthn_host(host: Option<Arc<dyn JsWebAuthnHost>>) {
    ACTIVE_WEBAUTHN.with(|state| {
        state.borrow_mut().host = host;
    });
}

#[cfg(feature = "js")]
pub(super) fn set_active_webauthn_origin(page_url: &str) {
    let (origin, default_rp_id) = match Url::parse(page_url) {
        Ok(parsed) => {
            let host = parsed.host_str().unwrap_or_default().to_ascii_lowercase();
            let origin = match parsed.port() {
                Some(port) => format!("{}://{host}:{port}", parsed.scheme()),
                None if !host.is_empty() => format!("{}://{host}", parsed.scheme()),
                None => page_url.to_owned(),
            };
            (origin, host)
        }
        Err(_) => (page_url.to_owned(), String::new()),
    };
    ACTIVE_WEBAUTHN.with(|state| {
        let mut guard = state.borrow_mut();
        guard.origin = origin;
        guard.default_rp_id = default_rp_id;
    });
}

#[cfg(feature = "js")]
fn current_host() -> Option<Arc<dyn JsWebAuthnHost>> {
    ACTIVE_WEBAUTHN.with(|state| state.borrow().host.clone())
}

#[cfg(feature = "js")]
fn current_origin_and_rp() -> (String, String) {
    ACTIVE_WEBAUTHN.with(|state| {
        let guard = state.borrow();
        (guard.origin.clone(), guard.default_rp_id.clone())
    })
}

#[cfg(feature = "js")]
fn rejected_webauthn_promise(err: &JsWebAuthnError, ctx: &mut Context) -> JsResult<JsValue> {
    let js_err = JsNativeError::error()
        .with_message(err.message.clone())
        .into_opaque(ctx);
    let _ = js_err.set(
        js_string!("name"),
        JsValue::from(JsString::from(err.kind.js_error_name())),
        false,
        ctx,
    );
    let _ = js_err.set(
        js_string!("code"),
        JsValue::from(JsString::from(err.kind.js_error_code())),
        false,
        ctx,
    );
    let promise = JsPromise::reject(JsError::from_opaque(js_err.into()), ctx)?;
    Ok(promise.into())
}

#[cfg(feature = "js")]
fn extract_bounded_buffer(
    val: &JsValue,
    field: &str,
    ctx: &mut Context,
) -> Result<Vec<u8>, JsWebAuthnError> {
    let Some(obj) = val.as_object() else {
        return Err(JsWebAuthnError::new(
            JsWebAuthnErrorKind::InvalidState,
            format!("WebAuthn '{field}' must be an ArrayBuffer or TypedArray."),
        ));
    };

    if let Ok(typed) = JsTypedArray::from_object(obj.clone()) {
        let off = typed.byte_offset(ctx).map_err(|_| {
            JsWebAuthnError::new(
                JsWebAuthnErrorKind::InvalidState,
                format!("WebAuthn '{field}' has an invalid TypedArray offset."),
            )
        })?;
        let len = typed.byte_length(ctx).map_err(|_| {
            JsWebAuthnError::new(
                JsWebAuthnErrorKind::InvalidState,
                format!("WebAuthn '{field}' has an invalid TypedArray length."),
            )
        })?;
        if len > MAX_JS_WEBAUTHN_BUFFER_BYTES {
            return Err(JsWebAuthnError::new(
                JsWebAuthnErrorKind::InvalidState,
                format!(
                    "WebAuthn '{field}' exceeds the {MAX_JS_WEBAUTHN_BUFFER_BYTES}-byte limit."
                ),
            ));
        }
        let buf_val = typed.buffer(ctx).map_err(|_| {
            JsWebAuthnError::new(
                JsWebAuthnErrorKind::InvalidState,
                format!("WebAuthn '{field}' buffer is unavailable."),
            )
        })?;
        return copy_buffer_slice(&buf_val, off, len, field);
    }

    if let Ok(buf) = JsArrayBuffer::from_object(obj.clone()) {
        let Some(data) = buf.data() else {
            return Err(JsWebAuthnError::new(
                JsWebAuthnErrorKind::InvalidState,
                format!("WebAuthn '{field}' ArrayBuffer is detached."),
            ));
        };
        if data.len() > MAX_JS_WEBAUTHN_BUFFER_BYTES {
            return Err(JsWebAuthnError::new(
                JsWebAuthnErrorKind::InvalidState,
                format!(
                    "WebAuthn '{field}' exceeds the {MAX_JS_WEBAUTHN_BUFFER_BYTES}-byte limit."
                ),
            ));
        }
        return Ok(data.to_vec());
    }

    if let Ok(view) = JsDataView::from_object(obj) {
        let off = view.byte_offset(ctx).map_err(|_| {
            JsWebAuthnError::new(
                JsWebAuthnErrorKind::InvalidState,
                format!("WebAuthn '{field}' has an invalid DataView offset."),
            )
        })? as usize;
        let len = view.byte_length(ctx).map_err(|_| {
            JsWebAuthnError::new(
                JsWebAuthnErrorKind::InvalidState,
                format!("WebAuthn '{field}' has an invalid DataView length."),
            )
        })? as usize;
        if len > MAX_JS_WEBAUTHN_BUFFER_BYTES {
            return Err(JsWebAuthnError::new(
                JsWebAuthnErrorKind::InvalidState,
                format!(
                    "WebAuthn '{field}' exceeds the {MAX_JS_WEBAUTHN_BUFFER_BYTES}-byte limit."
                ),
            ));
        }
        let buf_val = view.buffer(ctx).map_err(|_| {
            JsWebAuthnError::new(
                JsWebAuthnErrorKind::InvalidState,
                format!("WebAuthn '{field}' DataView buffer is unavailable."),
            )
        })?;
        return copy_buffer_slice(&buf_val, off, len, field);
    }

    Err(JsWebAuthnError::new(
        JsWebAuthnErrorKind::InvalidState,
        format!("WebAuthn '{field}' must be an ArrayBuffer or ArrayBufferView."),
    ))
}

#[cfg(feature = "js")]
fn copy_buffer_slice(
    buf_val: &JsValue,
    offset: usize,
    len: usize,
    field: &str,
) -> Result<Vec<u8>, JsWebAuthnError> {
    let Some(obj) = buf_val.as_object() else {
        return Err(JsWebAuthnError::new(
            JsWebAuthnErrorKind::InvalidState,
            format!("WebAuthn '{field}' backing buffer is invalid."),
        ));
    };
    let buf = JsArrayBuffer::from_object(obj).map_err(|_| {
        JsWebAuthnError::new(
            JsWebAuthnErrorKind::InvalidState,
            format!("WebAuthn '{field}' backing buffer is not an ArrayBuffer."),
        )
    })?;
    let Some(data) = buf.data() else {
        return Err(JsWebAuthnError::new(
            JsWebAuthnErrorKind::InvalidState,
            format!("WebAuthn '{field}' ArrayBuffer is detached."),
        ));
    };
    let Some(end) = offset.checked_add(len) else {
        return Err(JsWebAuthnError::new(
            JsWebAuthnErrorKind::InvalidState,
            format!("WebAuthn '{field}' buffer slice bounds overflow."),
        ));
    };
    data.get(offset..end).map(<[u8]>::to_vec).ok_or_else(|| {
        JsWebAuthnError::new(
            JsWebAuthnErrorKind::InvalidState,
            format!("WebAuthn '{field}' buffer slice is out of bounds."),
        )
    })
}

#[cfg(feature = "js")]
fn read_optional_string(
    obj: &JsObject,
    key: &str,
    ctx: &mut Context,
) -> Result<Option<String>, JsWebAuthnError> {
    let val = obj.get(JsString::from(key), ctx).map_err(|_| {
        JsWebAuthnError::new(
            JsWebAuthnErrorKind::InvalidState,
            format!("Failed to read WebAuthn property '{key}'."),
        )
    })?;
    if val.is_null_or_undefined() {
        return Ok(None);
    }
    let s = val
        .to_string(ctx)
        .map_err(|_| {
            JsWebAuthnError::new(
                JsWebAuthnErrorKind::InvalidState,
                format!("WebAuthn property '{key}' could not be converted to a string."),
            )
        })?
        .to_std_string_escaped();
    if s.len() > MAX_JS_WEBAUTHN_TEXT_LEN {
        return Err(JsWebAuthnError::new(
            JsWebAuthnErrorKind::InvalidState,
            format!("WebAuthn property '{key}' exceeds maximum allowed length."),
        ));
    }
    Ok(Some(s))
}

#[cfg(feature = "js")]
fn parse_creation_request(
    args: &[JsValue],
    ctx: &mut Context,
) -> Result<JsWebAuthnCreationRequest, JsWebAuthnError> {
    let options = args.get_or_undefined(0).as_object().ok_or_else(|| {
        JsWebAuthnError::new(
            JsWebAuthnErrorKind::InvalidState,
            "navigator.credentials.create() requires an options object with publicKey.",
        )
    })?;
    let public_key = options
        .get(js_string!("publicKey"), ctx)
        .ok()
        .and_then(|v| v.as_object())
        .ok_or_else(|| {
            JsWebAuthnError::new(
                JsWebAuthnErrorKind::NotSupported,
                "Only publicKey (WebAuthn) credential creation is supported.",
            )
        })?;

    let (origin, default_rp_id) = current_origin_and_rp();

    let rp_id = public_key
        .get(js_string!("rp"), ctx)
        .ok()
        .and_then(|v| v.as_object())
        .and_then(|rp| read_optional_string(&rp, "id", ctx).ok().flatten())
        .unwrap_or(default_rp_id);

    let challenge_val = public_key.get(js_string!("challenge"), ctx).map_err(|_| {
        JsWebAuthnError::new(
            JsWebAuthnErrorKind::InvalidState,
            "WebAuthn creation options require a 'challenge' buffer.",
        )
    })?;
    let challenge = extract_bounded_buffer(&challenge_val, "challenge", ctx)?;

    let user = public_key
        .get(js_string!("user"), ctx)
        .ok()
        .and_then(|v| v.as_object())
        .ok_or_else(|| {
            JsWebAuthnError::new(
                JsWebAuthnErrorKind::InvalidState,
                "WebAuthn creation options require a 'user' object.",
            )
        })?;
    let user_id_val = user.get(js_string!("id"), ctx).map_err(|_| {
        JsWebAuthnError::new(
            JsWebAuthnErrorKind::InvalidState,
            "WebAuthn 'user.id' is required.",
        )
    })?;
    let user_handle = extract_bounded_buffer(&user_id_val, "user.id", ctx)?;
    let user_name = read_optional_string(&user, "name", ctx)?.unwrap_or_default();
    let user_display_name =
        read_optional_string(&user, "displayName", ctx)?.unwrap_or_else(|| user_name.clone());

    let user_verification = public_key
        .get(js_string!("authenticatorSelection"), ctx)
        .ok()
        .and_then(|v| v.as_object())
        .and_then(|sel| {
            read_optional_string(&sel, "userVerification", ctx)
                .ok()
                .flatten()
        })
        .unwrap_or_else(|| "preferred".to_owned());

    Ok(JsWebAuthnCreationRequest {
        rp_id,
        origin,
        challenge,
        user_handle,
        user_name,
        user_display_name,
        user_verification,
    })
}

#[cfg(feature = "js")]
fn parse_assertion_request(
    args: &[JsValue],
    ctx: &mut Context,
) -> Result<JsWebAuthnAssertionRequest, JsWebAuthnError> {
    let options = args.get_or_undefined(0).as_object().ok_or_else(|| {
        JsWebAuthnError::new(
            JsWebAuthnErrorKind::InvalidState,
            "navigator.credentials.get() requires an options object with publicKey.",
        )
    })?;
    let public_key = options
        .get(js_string!("publicKey"), ctx)
        .ok()
        .and_then(|v| v.as_object())
        .ok_or_else(|| {
            JsWebAuthnError::new(
                JsWebAuthnErrorKind::NotSupported,
                "Only publicKey (WebAuthn) credential assertions are supported.",
            )
        })?;

    let (origin, default_rp_id) = current_origin_and_rp();
    let rp_id = read_optional_string(&public_key, "rpId", ctx)?.unwrap_or(default_rp_id);

    let challenge_val = public_key.get(js_string!("challenge"), ctx).map_err(|_| {
        JsWebAuthnError::new(
            JsWebAuthnErrorKind::InvalidState,
            "WebAuthn assertion options require a 'challenge' buffer.",
        )
    })?;
    let challenge = extract_bounded_buffer(&challenge_val, "challenge", ctx)?;

    let mut allow_credential_ids = Vec::new();
    if let Ok(allow_val) = public_key.get(js_string!("allowCredentials"), ctx)
        && !allow_val.is_null_or_undefined()
    {
        let allow_obj = allow_val.as_object().ok_or_else(|| {
            JsWebAuthnError::new(
                JsWebAuthnErrorKind::InvalidState,
                "WebAuthn 'allowCredentials' must be an array.",
            )
        })?;
        let arr = JsArray::from_object(allow_obj).map_err(|_| {
            JsWebAuthnError::new(
                JsWebAuthnErrorKind::InvalidState,
                "WebAuthn 'allowCredentials' must be an array.",
            )
        })?;
        let len = arr.length(ctx).map_err(|_| {
            JsWebAuthnError::new(
                JsWebAuthnErrorKind::InvalidState,
                "Failed to read 'allowCredentials' length.",
            )
        })? as usize;
        if len > MAX_JS_WEBAUTHN_ALLOW_CREDENTIALS {
            return Err(JsWebAuthnError::new(
                JsWebAuthnErrorKind::InvalidState,
                format!(
                    "WebAuthn 'allowCredentials' exceeds the maximum of {MAX_JS_WEBAUTHN_ALLOW_CREDENTIALS} entries."
                ),
            ));
        }
        for idx in 0..len {
            let entry = arr
                .get(idx, ctx)
                .ok()
                .and_then(|v| v.as_object())
                .ok_or_else(|| {
                    JsWebAuthnError::new(
                        JsWebAuthnErrorKind::InvalidState,
                        "Each entry in 'allowCredentials' must be a descriptor object.",
                    )
                })?;
            let id_val = entry.get(js_string!("id"), ctx).map_err(|_| {
                JsWebAuthnError::new(
                    JsWebAuthnErrorKind::InvalidState,
                    "Each entry in 'allowCredentials' requires an 'id' buffer.",
                )
            })?;
            allow_credential_ids.push(extract_bounded_buffer(&id_val, "allowCredentials.id", ctx)?);
        }
    }

    let user_verification = read_optional_string(&public_key, "userVerification", ctx)?
        .unwrap_or_else(|| "preferred".to_owned());

    Ok(JsWebAuthnAssertionRequest {
        rp_id,
        origin,
        challenge,
        allow_credential_ids,
        user_verification,
    })
}

#[cfg(feature = "js")]
fn host_credentials_create(
    _this: &JsValue,
    args: &[JsValue],
    ctx: &mut Context,
) -> JsResult<JsValue> {
    let request = match parse_creation_request(args, ctx) {
        Ok(req) => req,
        Err(err) => return rejected_webauthn_promise(&err, ctx),
    };

    let response = match current_host() {
        Some(host) => host.create_credential(&request),
        None => DisabledJsWebAuthnHost.create_credential(&request),
    };

    match response {
        Ok(created) => {
            let id_b64 = URL_SAFE_NO_PAD.encode(&created.credential_id);
            let raw_id = JsUint8Array::from_iter(created.credential_id.iter().copied(), ctx)?;
            let client_data_json =
                JsUint8Array::from_iter(created.client_data_json.iter().copied(), ctx)?;
            let attestation_object =
                JsUint8Array::from_iter(created.attestation_object.iter().copied(), ctx)?;

            let readonly = Attribute::READONLY | Attribute::ENUMERABLE;
            let resp_obj = ObjectInitializer::new(ctx)
                .property(
                    js_string!("clientDataJSON"),
                    JsValue::from(client_data_json),
                    readonly,
                )
                .property(
                    js_string!("attestationObject"),
                    JsValue::from(attestation_object),
                    readonly,
                )
                .build();
            let cred_obj = ObjectInitializer::new(ctx)
                .property(
                    js_string!("type"),
                    JsValue::from(js_string!("public-key")),
                    readonly,
                )
                .property(
                    js_string!("id"),
                    JsValue::from(JsString::from(id_b64)),
                    readonly,
                )
                .property(js_string!("rawId"), JsValue::from(raw_id), readonly)
                .property(js_string!("response"), JsValue::from(resp_obj), readonly)
                .build();
            Ok(JsPromise::resolve(JsValue::from(cred_obj), ctx)?.into())
        }
        Err(err) => rejected_webauthn_promise(&err, ctx),
    }
}

#[cfg(feature = "js")]
fn host_credentials_get(_this: &JsValue, args: &[JsValue], ctx: &mut Context) -> JsResult<JsValue> {
    let request = match parse_assertion_request(args, ctx) {
        Ok(req) => req,
        Err(err) => return rejected_webauthn_promise(&err, ctx),
    };

    let response = match current_host() {
        Some(host) => host.get_assertion(&request),
        None => DisabledJsWebAuthnHost.get_assertion(&request),
    };

    match response {
        Ok(asserted) => {
            let id_b64 = URL_SAFE_NO_PAD.encode(&asserted.credential_id);
            let raw_id = JsUint8Array::from_iter(asserted.credential_id.iter().copied(), ctx)?;
            let client_data_json =
                JsUint8Array::from_iter(asserted.client_data_json.iter().copied(), ctx)?;
            let authenticator_data =
                JsUint8Array::from_iter(asserted.authenticator_data.iter().copied(), ctx)?;
            let signature = JsUint8Array::from_iter(asserted.signature.iter().copied(), ctx)?;
            let user_handle = match &asserted.user_handle {
                Some(handle) => {
                    JsValue::from(JsUint8Array::from_iter(handle.iter().copied(), ctx)?)
                }
                None => JsValue::null(),
            };

            let readonly = Attribute::READONLY | Attribute::ENUMERABLE;
            let resp_obj = ObjectInitializer::new(ctx)
                .property(
                    js_string!("clientDataJSON"),
                    JsValue::from(client_data_json),
                    readonly,
                )
                .property(
                    js_string!("authenticatorData"),
                    JsValue::from(authenticator_data),
                    readonly,
                )
                .property(js_string!("signature"), JsValue::from(signature), readonly)
                .property(js_string!("userHandle"), user_handle, readonly)
                .build();
            let cred_obj = ObjectInitializer::new(ctx)
                .property(
                    js_string!("type"),
                    JsValue::from(js_string!("public-key")),
                    readonly,
                )
                .property(
                    js_string!("id"),
                    JsValue::from(JsString::from(id_b64)),
                    readonly,
                )
                .property(js_string!("rawId"), JsValue::from(raw_id), readonly)
                .property(js_string!("response"), JsValue::from(resp_obj), readonly)
                .build();
            Ok(JsPromise::resolve(JsValue::from(cred_obj), ctx)?.into())
        }
        Err(err) => rejected_webauthn_promise(&err, ctx),
    }
}

#[cfg(feature = "js")]
fn host_is_uvpaa(_this: &JsValue, _args: &[JsValue], ctx: &mut Context) -> JsResult<JsValue> {
    let available = current_host().is_some_and(|host| host.is_available());
    Ok(JsPromise::resolve(JsValue::from(available), ctx)?.into())
}

/// Builds the `navigator.credentials` object exposing `create()` and `get()`.
#[cfg(feature = "js")]
pub(super) fn build_navigator_credentials(context: &mut Context) -> JsObject {
    ObjectInitializer::new(context)
        .function(
            NativeFunction::from_fn_ptr(host_credentials_create),
            js_string!("create"),
            1,
        )
        .function(
            NativeFunction::from_fn_ptr(host_credentials_get),
            js_string!("get"),
            1,
        )
        .build()
}

/// Registers the global `PublicKeyCredential` object exposing
/// `PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable()`.
#[cfg(feature = "js")]
pub(super) fn register_public_key_credential_global(
    context: &mut Context,
) -> Result<(), EngineError> {
    let pkc = ObjectInitializer::new(context)
        .function(
            NativeFunction::from_fn_ptr(host_is_uvpaa),
            js_string!("isUserVerifyingPlatformAuthenticatorAvailable"),
            0,
        )
        .build();
    let desc = PropertyDescriptor::builder()
        .value(pkc)
        .writable(true)
        .enumerable(false)
        .configurable(true)
        .build();
    context
        .global_object()
        .define_property_or_throw(js_string!("PublicKeyCredential"), desc, context)
        .map_err(|e| EngineError::ScriptError(format!("WebAuthn bootstrap failed: {e}")))?;
    Ok(())
}
