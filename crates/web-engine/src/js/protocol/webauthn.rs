//! Serializable WebAuthn IPC mirror types with redacted `Debug` and zeroizing `Drop`.

use std::fmt;

use serde::{Deserialize, Serialize};

use super::framing::wipe_bytes;
use crate::js::webauthn_bridge::{JsWebAuthnError, JsWebAuthnErrorKind};

/// Serializable mirror of [`JsWebAuthnErrorKind`] for subprocess IPC frames.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub(in crate::js) enum IpcWebAuthnErrorKind {
    NotAllowed,
    HumanApprovalRequired,
    NotSupported,
    InvalidState,
    Security,
    Unknown,
}

impl From<JsWebAuthnErrorKind> for IpcWebAuthnErrorKind {
    fn from(kind: JsWebAuthnErrorKind) -> Self {
        match kind {
            JsWebAuthnErrorKind::NotAllowed => Self::NotAllowed,
            JsWebAuthnErrorKind::HumanApprovalRequired => Self::HumanApprovalRequired,
            JsWebAuthnErrorKind::NotSupported => Self::NotSupported,
            JsWebAuthnErrorKind::InvalidState => Self::InvalidState,
            JsWebAuthnErrorKind::Security => Self::Security,
            JsWebAuthnErrorKind::Unknown => Self::Unknown,
        }
    }
}

impl From<IpcWebAuthnErrorKind> for JsWebAuthnErrorKind {
    fn from(kind: IpcWebAuthnErrorKind) -> Self {
        match kind {
            IpcWebAuthnErrorKind::NotAllowed => Self::NotAllowed,
            IpcWebAuthnErrorKind::HumanApprovalRequired => Self::HumanApprovalRequired,
            IpcWebAuthnErrorKind::NotSupported => Self::NotSupported,
            IpcWebAuthnErrorKind::InvalidState => Self::InvalidState,
            IpcWebAuthnErrorKind::Security => Self::Security,
            IpcWebAuthnErrorKind::Unknown => Self::Unknown,
        }
    }
}

/// Serializable WebAuthn error returned over subprocess IPC.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(in crate::js) struct IpcWebAuthnError {
    pub(in crate::js) kind: IpcWebAuthnErrorKind,
    pub(in crate::js) message: String,
}

impl From<JsWebAuthnError> for IpcWebAuthnError {
    fn from(err: JsWebAuthnError) -> Self {
        Self {
            kind: err.kind.into(),
            message: err.message,
        }
    }
}

impl From<IpcWebAuthnError> for JsWebAuthnError {
    fn from(err: IpcWebAuthnError) -> Self {
        Self::new(err.kind.into(), err.message)
    }
}

/// WebAuthn host callback request sent from the isolated JS worker to the parent process.
///
/// Redacts sensitive buffers in [`fmt::Debug`] and zeroes them on drop.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(in crate::js) enum IpcWebAuthnRequest {
    IsAvailable,
    CreateCredential {
        rp_id: String,
        origin: String,
        challenge: Vec<u8>,
        user_handle: Vec<u8>,
        user_name: String,
        user_display_name: String,
        user_verification: String,
    },
    GetAssertion {
        rp_id: String,
        origin: String,
        challenge: Vec<u8>,
        allow_credential_ids: Vec<Vec<u8>>,
        user_verification: String,
    },
}

impl fmt::Debug for IpcWebAuthnRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::IsAvailable => f.write_str("IpcWebAuthnRequest::IsAvailable"),
            Self::CreateCredential {
                rp_id,
                origin,
                user_verification,
                ..
            } => f
                .debug_struct("IpcWebAuthnRequest::CreateCredential")
                .field("rp_id", rp_id)
                .field("origin", origin)
                .field("challenge", &"[REDACTED]")
                .field("user_handle", &"[REDACTED]")
                .field("user_name", &"[REDACTED]")
                .field("user_display_name", &"[REDACTED]")
                .field("user_verification", user_verification)
                .finish(),
            Self::GetAssertion {
                rp_id,
                origin,
                allow_credential_ids,
                user_verification,
                ..
            } => f
                .debug_struct("IpcWebAuthnRequest::GetAssertion")
                .field("rp_id", rp_id)
                .field("origin", origin)
                .field("challenge", &"[REDACTED]")
                .field("allow_credential_count", &allow_credential_ids.len())
                .field("user_verification", user_verification)
                .finish(),
        }
    }
}

impl Drop for IpcWebAuthnRequest {
    fn drop(&mut self) {
        match self {
            Self::IsAvailable => {}
            Self::CreateCredential {
                challenge,
                user_handle,
                ..
            } => {
                wipe_bytes(challenge);
                wipe_bytes(user_handle);
            }
            Self::GetAssertion {
                challenge,
                allow_credential_ids,
                ..
            } => {
                wipe_bytes(challenge);
                for cred_id in allow_credential_ids.iter_mut() {
                    wipe_bytes(cred_id);
                }
                allow_credential_ids.clear();
            }
        }
    }
}

/// WebAuthn host callback reply sent from the parent process back to the isolated JS worker.
///
/// Redacts credential and signature payloads in [`fmt::Debug`] and zeroes them on drop.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(in crate::js) enum IpcWebAuthnReply {
    Availability {
        available: bool,
    },
    Created {
        credential_id: Vec<u8>,
        client_data_json: Vec<u8>,
        attestation_object: Vec<u8>,
    },
    Assertion {
        credential_id: Vec<u8>,
        client_data_json: Vec<u8>,
        authenticator_data: Vec<u8>,
        signature: Vec<u8>,
        user_handle: Option<Vec<u8>>,
    },
    Error(IpcWebAuthnError),
}

impl fmt::Debug for IpcWebAuthnReply {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Availability { available } => f
                .debug_struct("IpcWebAuthnReply::Availability")
                .field("available", available)
                .finish(),
            Self::Created { .. } => f
                .debug_struct("IpcWebAuthnReply::Created")
                .field("credential_id", &"[REDACTED]")
                .field("client_data_json", &"[REDACTED]")
                .field("attestation_object", &"[REDACTED]")
                .finish(),
            Self::Assertion { user_handle, .. } => f
                .debug_struct("IpcWebAuthnReply::Assertion")
                .field("credential_id", &"[REDACTED]")
                .field("client_data_json", &"[REDACTED]")
                .field("authenticator_data", &"[REDACTED]")
                .field("signature", &"[REDACTED]")
                .field("user_handle", &user_handle.as_ref().map(|_| "[REDACTED]"))
                .finish(),
            Self::Error(err) => f.debug_tuple("IpcWebAuthnReply::Error").field(err).finish(),
        }
    }
}

impl Drop for IpcWebAuthnReply {
    fn drop(&mut self) {
        match self {
            Self::Availability { .. } | Self::Error(_) => {}
            Self::Created {
                credential_id,
                client_data_json,
                attestation_object,
            } => {
                wipe_bytes(credential_id);
                wipe_bytes(client_data_json);
                wipe_bytes(attestation_object);
            }
            Self::Assertion {
                credential_id,
                client_data_json,
                authenticator_data,
                signature,
                user_handle,
            } => {
                wipe_bytes(credential_id);
                wipe_bytes(client_data_json);
                wipe_bytes(authenticator_data);
                wipe_bytes(signature);
                if let Some(handle) = user_handle.as_mut() {
                    wipe_bytes(handle);
                }
            }
        }
    }
}
