//! Length-prefixed `serde_json` IPC protocol for isolated JS worker subprocesses.

use std::fmt;
use std::io::{self, Read, Write};
use std::sync::mpsc::{Receiver, SyncSender};
use std::sync::{Arc, Mutex};

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

use super::boa_worker::BoaContextEngine;
use super::webauthn_bridge::{
    DisabledJsWebAuthnHost, JsWebAuthnAssertionRequest, JsWebAuthnAssertionResponse,
    JsWebAuthnCreationRequest, JsWebAuthnCreationResponse, JsWebAuthnError, JsWebAuthnErrorKind,
    JsWebAuthnHost,
};
use super::{JsExecutionLimits, JsPageContext};
use crate::backend::DomMutation;

/// Hard ceiling on a single IPC frame payload in bytes (`16 MiB`).
pub(super) const MAX_IPC_FRAME_BYTES: usize = 16 * 1024 * 1024;

fn wipe_bytes(buf: &mut Vec<u8>) {
    for byte in buf.iter_mut() {
        *byte = 0;
    }
    std::hint::black_box(buf.as_slice());
    buf.clear();
}

/// Serializable mirror of [`JsWebAuthnErrorKind`] for subprocess IPC frames.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub(super) enum IpcWebAuthnErrorKind {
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
pub(super) struct IpcWebAuthnError {
    pub(super) kind: IpcWebAuthnErrorKind,
    pub(super) message: String,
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
pub(super) enum IpcWebAuthnRequest {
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
pub(super) enum IpcWebAuthnReply {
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

/// Dispatches a worker-originated [`IpcWebAuthnRequest`] to the parent process's [`JsWebAuthnHost`]
/// (or fail-closed [`DisabledJsWebAuthnHost`] when unset).
pub(super) fn dispatch_ipc_webauthn_request(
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
pub(super) struct ChannelWebAuthnHost {
    io: Mutex<(SyncSender<WorkerResponse>, Receiver<IpcWebAuthnReply>)>,
}

impl ChannelWebAuthnHost {
    pub(super) fn new(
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

/// Request message sent from host [`super::SubprocessJsRuntime`] to the JS worker process.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub(super) enum WorkerRequest {
    /// Configures deterministic execution limits on the worker's `boa_engine` realm.
    Init { limits: JsExecutionLimits },
    /// Evaluates a script and returns its stringified output.
    Eval { script: String, page: JsPageContext },
    /// Evaluates a script and returns both its stringified output and recorded DOM mutations.
    EvalWithJournal { script: String, page: JsPageContext },
    /// Evaluates multiple scripts in document order inside one IPC round-trip and returns
    /// per-script outcomes together with recorded DOM mutations.
    EvalBatchWithJournal {
        scripts: Vec<String>,
        page: JsPageContext,
    },
    /// Host reply to a worker-initiated [`WorkerResponse::WebAuthnRequest`] callback.
    WebAuthnReply { reply: IpcWebAuthnReply },
    /// Resets the worker's JavaScript realm to a clean state.
    Reset,
    /// Requests a graceful worker shutdown.
    Shutdown,
}

/// Per-script outcome returned inside [`WorkerResponse::EvalBatchWithJournalResult`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(super) enum BatchScriptOutcome {
    /// Script completed successfully with stringified `output`.
    Ok { output: String },
    /// Script failed with a non-fatal error `message`.
    Err { message: String },
}

/// Response message sent from the JS worker process back to the host.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub(super) enum WorkerResponse {
    /// Acknowledges `Init`, `Reset`, or `Shutdown`.
    Ack,
    /// Successful result of [`WorkerRequest::Eval`].
    EvalResult { output: String },
    /// Successful result of [`WorkerRequest::EvalWithJournal`].
    EvalWithJournalResult {
        output: String,
        mutations: Vec<DomMutation>,
    },
    /// Result of [`WorkerRequest::EvalBatchWithJournal`].
    EvalBatchWithJournalResult {
        results: Vec<BatchScriptOutcome>,
        mutations: Vec<DomMutation>,
    },
    /// Synchronous WebAuthn host callback initiated by JS inside the isolated worker.
    WebAuthnRequest { request: IpcWebAuthnRequest },
    /// Script or runtime error message.
    Error { message: String },
}

/// Serializes `msg` as a 4-byte big-endian length-prefixed JSON frame and flushes `writer`.
pub(super) fn write_frame<W: Write, T: Serialize>(
    writer: &mut W,
    msg: &T,
    max_bytes: usize,
) -> io::Result<()> {
    let mut payload = serde_json::to_vec(msg).map_err(|err| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("failed to serialize IPC frame: {err}"),
        )
    })?;
    if payload.is_empty() || payload.len() > max_bytes {
        let len = payload.len();
        wipe_bytes(&mut payload);
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("IPC frame size {len} bytes is outside allowed range 1..={max_bytes}"),
        ));
    }
    let len_u32 = match u32::try_from(payload.len()) {
        Ok(val) => val,
        Err(_) => {
            wipe_bytes(&mut payload);
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "IPC frame length exceeds u32::MAX",
            ));
        }
    };
    let write_res = writer
        .write_all(&len_u32.to_be_bytes())
        .and_then(|()| writer.write_all(&payload))
        .and_then(|()| writer.flush());
    wipe_bytes(&mut payload);
    write_res
}

/// Reads a 4-byte big-endian length-prefixed JSON frame from `reader`.
///
/// Returns `Ok(None)` on clean EOF at a frame boundary.
pub(super) fn read_frame<R: Read, T: DeserializeOwned>(
    reader: &mut R,
    max_bytes: usize,
) -> io::Result<Option<T>> {
    let mut header = [0u8; 4];
    let mut read_so_far = 0usize;
    while read_so_far < 4 {
        match reader.read(&mut header[read_so_far..]) {
            Ok(0) => {
                if read_so_far == 0 {
                    return Ok(None);
                }
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "truncated IPC frame length header",
                ));
            }
            Ok(n) => read_so_far += n,
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(err),
        }
    }

    let len = u32::from_be_bytes(header) as usize;
    if len == 0 || len > max_bytes {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("IPC frame length {len} bytes is outside allowed range 1..={max_bytes}"),
        ));
    }

    let mut payload = vec![0u8; len];
    if let Err(err) = reader.read_exact(&mut payload) {
        wipe_bytes(&mut payload);
        return Err(err);
    }

    let decoded = serde_json::from_slice::<T>(&payload).map_err(|err| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("failed to deserialize IPC frame: {err}"),
        )
    });
    wipe_bytes(&mut payload);
    decoded.map(Some)
}

pub(super) fn mutation_payload_bytes(mutation: &DomMutation) -> usize {
    match mutation {
        DomMutation::InsertNode { node, .. } => {
            let mut total = node.text.len();
            for (k, v) in &node.attributes {
                total = total.saturating_add(k.len()).saturating_add(v.len());
            }
            total
        }
        DomMutation::SetAttribute { name, value, .. } => name
            .len()
            .saturating_add(value.as_ref().map_or(0, String::len)),
        DomMutation::SetText { text, .. } => text.len(),
        DomMutation::RemoveNode { .. } | DomMutation::MoveNode { .. } => 0,
    }
}

pub(super) fn run_boa_worker_thread(
    req_rx: Receiver<WorkerRequest>,
    out_tx: SyncSender<WorkerResponse>,
    ipc_host: Arc<dyn JsWebAuthnHost>,
) {
    let mut engine: Option<BoaContextEngine> = None;

    while let Ok(request) = req_rx.recv() {
        let response = match request {
            WorkerRequest::Init { limits } => {
                match BoaContextEngine::with_webauthn_host(limits, Some(Arc::clone(&ipc_host))) {
                    Ok(fresh) => {
                        engine = Some(fresh);
                        WorkerResponse::Ack
                    }
                    Err(err) => WorkerResponse::Error {
                        message: err.to_string(),
                    },
                }
            }
            WorkerRequest::Eval { script, page } => {
                let eng = match engine.as_mut() {
                    Some(existing) => existing,
                    None => match BoaContextEngine::with_webauthn_host(
                        JsExecutionLimits::default(),
                        Some(Arc::clone(&ipc_host)),
                    ) {
                        Ok(fresh) => engine.insert(fresh),
                        Err(err) => {
                            if out_tx
                                .send(WorkerResponse::Error {
                                    message: err.to_string(),
                                })
                                .is_err()
                            {
                                break;
                            }
                            continue;
                        }
                    },
                };
                match eng.eval(&script, &page) {
                    Ok(output) => WorkerResponse::EvalResult { output },
                    Err(err) => WorkerResponse::Error {
                        message: err.to_string(),
                    },
                }
            }
            WorkerRequest::EvalWithJournal { script, page } => {
                let eng = match engine.as_mut() {
                    Some(existing) => existing,
                    None => match BoaContextEngine::with_webauthn_host(
                        JsExecutionLimits::default(),
                        Some(Arc::clone(&ipc_host)),
                    ) {
                        Ok(fresh) => engine.insert(fresh),
                        Err(err) => {
                            if out_tx
                                .send(WorkerResponse::Error {
                                    message: err.to_string(),
                                })
                                .is_err()
                            {
                                break;
                            }
                            continue;
                        }
                    },
                };
                match eng.eval_with_mutations(&script, &page) {
                    Ok((output, mutations)) => {
                        WorkerResponse::EvalWithJournalResult { output, mutations }
                    }
                    Err(err) => WorkerResponse::Error {
                        message: err.to_string(),
                    },
                }
            }
            WorkerRequest::EvalBatchWithJournal { scripts, page } => {
                let eng = match engine.as_mut() {
                    Some(existing) => existing,
                    None => match BoaContextEngine::with_webauthn_host(
                        JsExecutionLimits::default(),
                        Some(Arc::clone(&ipc_host)),
                    ) {
                        Ok(fresh) => engine.insert(fresh),
                        Err(err) => {
                            if out_tx
                                .send(WorkerResponse::Error {
                                    message: err.to_string(),
                                })
                                .is_err()
                            {
                                break;
                            }
                            continue;
                        }
                    },
                };
                let limits = eng.limits();
                let mut results = Vec::with_capacity(scripts.len());
                let mut all_mutations: Vec<DomMutation> = Vec::new();
                let mut total_mutation_bytes = 0usize;

                for script in &scripts {
                    match eng.eval_with_mutations(script, &page) {
                        Ok((output, script_mutations)) => {
                            let script_bytes = script_mutations.iter().fold(0usize, |acc, m| {
                                acc.saturating_add(mutation_payload_bytes(m))
                            });
                            let next_count =
                                all_mutations.len().saturating_add(script_mutations.len());
                            let next_bytes = total_mutation_bytes.saturating_add(script_bytes);
                            if next_count > limits.max_pending_mutations {
                                results.push(BatchScriptOutcome::Err {
                                    message: format!(
                                        "pending DOM mutation count exceeds limit of {}",
                                        limits.max_pending_mutations
                                    ),
                                });
                            } else if next_bytes > limits.max_pending_mutation_bytes {
                                results.push(BatchScriptOutcome::Err {
                                    message: format!(
                                        "pending DOM mutation byte budget exceeds limit of {} bytes",
                                        limits.max_pending_mutation_bytes
                                    ),
                                });
                            } else {
                                total_mutation_bytes = next_bytes;
                                all_mutations.extend(script_mutations);
                                results.push(BatchScriptOutcome::Ok { output });
                            }
                        }
                        Err(err) => {
                            results.push(BatchScriptOutcome::Err {
                                message: err.to_string(),
                            });
                        }
                    }
                }

                WorkerResponse::EvalBatchWithJournalResult {
                    results,
                    mutations: all_mutations,
                }
            }
            WorkerRequest::Reset => match engine.as_mut() {
                Some(existing) => match existing.reset() {
                    Ok(()) => WorkerResponse::Ack,
                    Err(err) => WorkerResponse::Error {
                        message: err.to_string(),
                    },
                },
                None => WorkerResponse::Ack,
            },
            WorkerRequest::WebAuthnReply { .. } => WorkerResponse::Error {
                message: "unexpected unsolicited WebAuthnReply frame".to_owned(),
            },
            WorkerRequest::Shutdown => {
                let _ = out_tx.send(WorkerResponse::Ack);
                break;
            }
        };

        if out_tx.send(response).is_err() {
            break;
        }
    }
}
