//! Length-prefixed `serde_json` IPC protocol for isolated JS worker subprocesses.

mod framing;
mod messages;
mod webauthn;
mod webauthn_host;
mod worker;

pub(super) use framing::{MAX_IPC_FRAME_BYTES, read_frame, write_frame};
pub(super) use messages::{BatchScriptOutcome, WorkerRequest, WorkerResponse};
pub(super) use webauthn::{IpcWebAuthnError, IpcWebAuthnErrorKind, IpcWebAuthnReply};
pub(super) use webauthn_host::{ChannelWebAuthnHost, dispatch_ipc_webauthn_request};
pub(super) use worker::{mutation_payload_bytes, run_boa_worker_thread};
