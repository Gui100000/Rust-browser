//! IPC request and response message types exchanged with isolated JS workers.

use serde::{Deserialize, Serialize};

use super::webauthn::{IpcWebAuthnReply, IpcWebAuthnRequest};
use crate::backend::DomMutation;
use crate::js::{JsExecutionLimits, JsPageContext};

/// Request message sent from host [`crate::js::SubprocessJsRuntime`] to the JS worker process.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub(in crate::js) enum WorkerRequest {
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
pub(in crate::js) enum BatchScriptOutcome {
    /// Script completed successfully with stringified `output`.
    Ok { output: String },
    /// Script failed with a non-fatal error `message`.
    Err { message: String },
}

/// Response message sent from the JS worker process back to the host.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub(in crate::js) enum WorkerResponse {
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
