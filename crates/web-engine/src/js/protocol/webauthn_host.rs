//! WebAuthn IPC request dispatch and worker-side channel proxy.

use std::sync::Mutex;
use std::sync::mpsc::{Receiver, SyncSender};

use super::messages::WorkerResponse;
use super::webauthn::{IpcWebAuthnReply, IpcWebAuthnRequest};
use crate::js::webauthn_bridge::{
    DisabledJsWebAuthnHost, JsWebAuthnAssertionRequest, JsWebAuthnAssertionResponse,
    JsWebAuthnCreationRequest, JsWebAuthnCreationResponse, JsWebAuthnError, JsWebAuthnErrorKind,
    JsWebAuthnHost,
};

/// Dispatches a worker-originated [`IpcWebAuthnRequest`] to the parent process's [`JsWebAuthnHost`]
/// (or fail-closed [`DisabledJsWebAuthnHost`] when unset).
pub(in crate::js) fn dispatch_ipc_webauthn_request(
    host: Option<&dyn JsWebAuthnHost>,
    request: &IpcWebAuthnRequest,
) -> IpcWebAuthnReply {
    let disabled = DisabledJsWebAuthnHost;
    let target: &dyn JsWebAuthnHost = host.unwrap_or(&disabled);
    match request {
        IpcWebAuthnRequest::IsAvailable => IpcWebAuthnReply::Availability {
            available: target.is_available(),
        },
        IpcWebAuthnRequest::CreateCredential {
            rp_id,
            origin,
            challenge,
            user_handle,
            user_name,
            user_display_name,
            user_verification,
        } => {
            let req = JsWebAuthnCreationRequest {
                rp_id: rp_id.clone(),
                origin: origin.clone(),
                challenge: challenge.clone(),
                user_handle: user_handle.clone(),
                user_name: user_name.clone(),
                user_display_name: user_display_name.clone(),
                user_verification: user_verification.clone(),
            };
            match target.create_credential(&req) {
                Ok(resp) => IpcWebAuthnReply::Created {
                    credential_id: resp.credential_id.clone(),
                    client_data_json: resp.client_data_json.clone(),
                    attestation_object: resp.attestation_object.clone(),
                },
                Err(err) => IpcWebAuthnReply::Error(err.into()),
            }
        }
        IpcWebAuthnRequest::GetAssertion {
            rp_id,
            origin,
            challenge,
            allow_credential_ids,
            user_verification,
        } => {
            let req = JsWebAuthnAssertionRequest {
                rp_id: rp_id.clone(),
                origin: origin.clone(),
                challenge: challenge.clone(),
                allow_credential_ids: allow_credential_ids.clone(),
                user_verification: user_verification.clone(),
            };
            match target.get_assertion(&req) {
                Ok(resp) => IpcWebAuthnReply::Assertion {
                    credential_id: resp.credential_id.clone(),
                    client_data_json: resp.client_data_json.clone(),
                    authenticator_data: resp.authenticator_data.clone(),
                    signature: resp.signature.clone(),
                    user_handle: resp.user_handle.clone(),
                },
                Err(err) => IpcWebAuthnReply::Error(err.into()),
            }
        }
    }
}

/// Worker-side [`JsWebAuthnHost`] proxy forwarding calls over paired channels to the IPC I/O loop.
pub(in crate::js) struct ChannelWebAuthnHost {
    io: Mutex<(SyncSender<WorkerResponse>, Receiver<IpcWebAuthnReply>)>,
}

impl ChannelWebAuthnHost {
    pub(in crate::js) fn new(
        out_tx: SyncSender<WorkerResponse>,
        reply_rx: Receiver<IpcWebAuthnReply>,
    ) -> Self {
        Self {
            io: Mutex::new((out_tx, reply_rx)),
        }
    }

    fn round_trip(&self, request: IpcWebAuthnRequest) -> Result<IpcWebAuthnReply, JsWebAuthnError> {
        let guard = self.io.lock().map_err(|_| {
            JsWebAuthnError::new(
                JsWebAuthnErrorKind::Unknown,
                "WebAuthn IPC channel unavailable.",
            )
        })?;
        guard
            .0
            .send(WorkerResponse::WebAuthnRequest { request })
            .map_err(|_| {
                JsWebAuthnError::new(
                    JsWebAuthnErrorKind::Unknown,
                    "WebAuthn IPC host channel closed.",
                )
            })?;
        guard.1.recv().map_err(|_| {
            JsWebAuthnError::new(
                JsWebAuthnErrorKind::Unknown,
                "WebAuthn IPC host did not reply.",
            )
        })
    }
}

impl JsWebAuthnHost for ChannelWebAuthnHost {
    fn is_available(&self) -> bool {
        matches!(
            self.round_trip(IpcWebAuthnRequest::IsAvailable),
            Ok(IpcWebAuthnReply::Availability { available: true })
        )
    }

    fn create_credential(
        &self,
        request: &JsWebAuthnCreationRequest,
    ) -> Result<JsWebAuthnCreationResponse, JsWebAuthnError> {
        let reply = self.round_trip(IpcWebAuthnRequest::CreateCredential {
            rp_id: request.rp_id.clone(),
            origin: request.origin.clone(),
            challenge: request.challenge.clone(),
            user_handle: request.user_handle.clone(),
            user_name: request.user_name.clone(),
            user_display_name: request.user_display_name.clone(),
            user_verification: request.user_verification.clone(),
        })?;
        match reply {
            IpcWebAuthnReply::Created {
                ref credential_id,
                ref client_data_json,
                ref attestation_object,
            } => Ok(JsWebAuthnCreationResponse {
                credential_id: credential_id.clone(),
                client_data_json: client_data_json.clone(),
                attestation_object: attestation_object.clone(),
            }),
            IpcWebAuthnReply::Error(ref err) => Err(err.clone().into()),
            _ => Err(JsWebAuthnError::new(
                JsWebAuthnErrorKind::Unknown,
                "Unexpected WebAuthn IPC reply for credential creation.",
            )),
        }
    }

    fn get_assertion(
        &self,
        request: &JsWebAuthnAssertionRequest,
    ) -> Result<JsWebAuthnAssertionResponse, JsWebAuthnError> {
        let reply = self.round_trip(IpcWebAuthnRequest::GetAssertion {
            rp_id: request.rp_id.clone(),
            origin: request.origin.clone(),
            challenge: request.challenge.clone(),
            allow_credential_ids: request.allow_credential_ids.clone(),
            user_verification: request.user_verification.clone(),
        })?;
        match reply {
            IpcWebAuthnReply::Assertion {
                ref credential_id,
                ref client_data_json,
                ref authenticator_data,
                ref signature,
                ref user_handle,
            } => Ok(JsWebAuthnAssertionResponse {
                credential_id: credential_id.clone(),
                client_data_json: client_data_json.clone(),
                authenticator_data: authenticator_data.clone(),
                signature: signature.clone(),
                user_handle: user_handle.clone(),
            }),
            IpcWebAuthnReply::Error(ref err) => Err(err.clone().into()),
            _ => Err(JsWebAuthnError::new(
                JsWebAuthnErrorKind::Unknown,
                "Unexpected WebAuthn IPC reply for credential assertion.",
            )),
        }
    }
}
