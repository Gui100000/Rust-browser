//! Length-prefixed `serde_json` IPC protocol for isolated JS worker subprocesses.

use std::io::{self, Read, Write};

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

use super::{JsExecutionLimits, JsPageContext};
use crate::backend::DomMutation;

/// Hard ceiling on a single IPC frame payload in bytes (`16 MiB`).
pub(super) const MAX_IPC_FRAME_BYTES: usize = 16 * 1024 * 1024;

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
    /// Script or runtime error message.
    Error { message: String },
}

/// Serializes `msg` as a 4-byte big-endian length-prefixed JSON frame and flushes `writer`.
pub(super) fn write_frame<W: Write, T: Serialize>(
    writer: &mut W,
    msg: &T,
    max_bytes: usize,
) -> io::Result<()> {
    let payload = serde_json::to_vec(msg).map_err(|err| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("failed to serialize IPC frame: {err}"),
        )
    })?;
    if payload.is_empty() || payload.len() > max_bytes {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "IPC frame size {} bytes is outside allowed range 1..={max_bytes}",
                payload.len()
            ),
        ));
    }
    let len_u32 = u32::try_from(payload.len()).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "IPC frame length exceeds u32::MAX",
        )
    })?;
    writer.write_all(&len_u32.to_be_bytes())?;
    writer.write_all(&payload)?;
    writer.flush()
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
    reader.read_exact(&mut payload)?;

    let decoded = serde_json::from_slice::<T>(&payload).map_err(|err| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("failed to deserialize IPC frame: {err}"),
        )
    })?;
    Ok(Some(decoded))
}
