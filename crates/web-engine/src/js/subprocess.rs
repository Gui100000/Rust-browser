//! Process-isolated Pure-Rust JavaScript runtime (`SubprocessJsRuntime`) and worker stdio loop.

use std::fmt;
use std::io::{self, BufReader, BufWriter, Read, Write};
use std::path::PathBuf;
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::Mutex;
use std::sync::mpsc::{self, Receiver, RecvTimeoutError};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use super::boa_worker::{BoaContextEngine, BoaJsRuntime};
use super::protocol::{
    BatchScriptOutcome, MAX_IPC_FRAME_BYTES, WorkerRequest, WorkerResponse, read_frame, write_frame,
};
use super::{JsExecutionLimits, JsPageContext, JsRuntime, validate_script};
use crate::backend::{DomMutation, EngineError, MutationJournal};

const WATCHDOG_POLL_INTERVAL: Duration = Duration::from_millis(15);
const WORKER_STARTUP_TIMEOUT_FLOOR_MS: u64 = 10_000;

pub(super) const fn worker_startup_timeout_ms(execution_timeout_ms: u64) -> u64 {
    if execution_timeout_ms > WORKER_STARTUP_TIMEOUT_FLOOR_MS {
        execution_timeout_ms
    } else {
        WORKER_STARTUP_TIMEOUT_FLOOR_MS
    }
}

/// Configuration for launching a process-isolated [`SubprocessJsRuntime`] worker.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SubprocessJsWorkerConfig {
    /// Path to the worker executable (for example `browser-app`).
    pub worker_executable: PathBuf,
    /// Arguments passed to the worker executable (defaults to `["--js-worker"]`).
    pub worker_args: Vec<String>,
    /// Deterministic execution limits enforced by both host watchdog and worker VM.
    pub limits: JsExecutionLimits,
}

impl SubprocessJsWorkerConfig {
    /// Creates a new [`SubprocessJsWorkerConfig`] targeting `worker_executable` with `--js-worker`.
    #[must_use]
    pub fn new(worker_executable: PathBuf, limits: JsExecutionLimits) -> Self {
        Self {
            worker_executable,
            worker_args: vec!["--js-worker".to_owned()],
            limits: limits.clamped(),
        }
    }
}

/// Runs the Pure-Rust `boa_engine` worker loop over arbitrary `reader` and `writer` streams.
///
/// Exchanges length-prefixed `serde_json` `WorkerRequest` and `WorkerResponse` frames until
/// `WorkerRequest::Shutdown` or clean `EOF` is received.
pub fn run_js_worker_loop<R: Read, W: Write>(reader: R, writer: W) -> io::Result<()> {
    let mut reader = BufReader::new(reader);
    let mut writer = BufWriter::new(writer);
    let mut engine: Option<BoaContextEngine> = None;

    while let Some(request) = read_frame::<_, WorkerRequest>(&mut reader, MAX_IPC_FRAME_BYTES)? {
        match request {
            WorkerRequest::Init { limits } => match BoaContextEngine::new(limits) {
                Ok(fresh) => {
                    engine = Some(fresh);
                    write_frame(&mut writer, &WorkerResponse::Ack, MAX_IPC_FRAME_BYTES)?;
                }
                Err(err) => {
                    write_frame(
                        &mut writer,
                        &WorkerResponse::Error {
                            message: err.to_string(),
                        },
                        MAX_IPC_FRAME_BYTES,
                    )?;
                }
            },
            WorkerRequest::Eval { script, page } => {
                let eng = match engine.as_mut() {
                    Some(existing) => existing,
                    None => match BoaContextEngine::new(JsExecutionLimits::default()) {
                        Ok(fresh) => engine.insert(fresh),
                        Err(err) => {
                            write_frame(
                                &mut writer,
                                &WorkerResponse::Error {
                                    message: err.to_string(),
                                },
                                MAX_IPC_FRAME_BYTES,
                            )?;
                            continue;
                        }
                    },
                };
                let response = match eng.eval(&script, &page) {
                    Ok(output) => WorkerResponse::EvalResult { output },
                    Err(err) => WorkerResponse::Error {
                        message: err.to_string(),
                    },
                };
                write_frame(&mut writer, &response, MAX_IPC_FRAME_BYTES)?;
            }
            WorkerRequest::EvalWithJournal { script, page } => {
                let eng = match engine.as_mut() {
                    Some(existing) => existing,
                    None => match BoaContextEngine::new(JsExecutionLimits::default()) {
                        Ok(fresh) => engine.insert(fresh),
                        Err(err) => {
                            write_frame(
                                &mut writer,
                                &WorkerResponse::Error {
                                    message: err.to_string(),
                                },
                                MAX_IPC_FRAME_BYTES,
                            )?;
                            continue;
                        }
                    },
                };
                let response = match eng.eval_with_mutations(&script, &page) {
                    Ok((output, mutations)) => {
                        WorkerResponse::EvalWithJournalResult { output, mutations }
                    }
                    Err(err) => WorkerResponse::Error {
                        message: err.to_string(),
                    },
                };
                write_frame(&mut writer, &response, MAX_IPC_FRAME_BYTES)?;
            }
            WorkerRequest::EvalBatchWithJournal { scripts, page } => {
                let eng = match engine.as_mut() {
                    Some(existing) => existing,
                    None => match BoaContextEngine::new(JsExecutionLimits::default()) {
                        Ok(fresh) => engine.insert(fresh),
                        Err(err) => {
                            write_frame(
                                &mut writer,
                                &WorkerResponse::Error {
                                    message: err.to_string(),
                                },
                                MAX_IPC_FRAME_BYTES,
                            )?;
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

                let response = WorkerResponse::EvalBatchWithJournalResult {
                    results,
                    mutations: all_mutations,
                };
                write_frame(&mut writer, &response, MAX_IPC_FRAME_BYTES)?;
            }
            WorkerRequest::Reset => {
                let response = match engine.as_mut() {
                    Some(existing) => match existing.reset() {
                        Ok(()) => WorkerResponse::Ack,
                        Err(err) => WorkerResponse::Error {
                            message: err.to_string(),
                        },
                    },
                    None => WorkerResponse::Ack,
                };
                write_frame(&mut writer, &response, MAX_IPC_FRAME_BYTES)?;
            }
            WorkerRequest::Shutdown => {
                let _ = write_frame(&mut writer, &WorkerResponse::Ack, MAX_IPC_FRAME_BYTES);
                break;
            }
        }
    }

    Ok(())
}

/// Runs the Pure-Rust `boa_engine` worker loop over process `stdin` and `stdout`.
pub fn run_js_worker_stdio() -> io::Result<()> {
    let stdin = io::stdin();
    let stdout = io::stdout();
    run_js_worker_loop(stdin.lock(), stdout.lock())
}

enum ActiveWorker {
    Process(ProcessWorker),
    #[cfg(test)]
    Mock(MockWorker),
}

struct ProcessWorker {
    child: Child,
    stdin: BufWriter<ChildStdin>,
    response_rx: Receiver<io::Result<Option<WorkerResponse>>>,
    reader_thread: Option<JoinHandle<()>>,
}

#[cfg(test)]
struct MockWorker {
    pid: u32,
    terminated: std::sync::Arc<std::sync::atomic::AtomicBool>,
    responses: std::collections::VecDeque<WorkerResponse>,
}

impl ActiveWorker {
    fn pid(&self) -> u32 {
        match self {
            Self::Process(proc_worker) => proc_worker.child.id(),
            #[cfg(test)]
            Self::Mock(mock) => mock.pid,
        }
    }

    fn terminate(self) {
        match self {
            Self::Process(ProcessWorker {
                mut child,
                stdin,
                response_rx,
                reader_thread,
            }) => {
                // Drop stdin and response_rx before killing/joining so the reader thread cannot
                // block on a full sync_channel(1) while waiting to deliver EOF or an error frame.
                drop(stdin);
                drop(response_rx);
                let _ = child.kill();
                let _ = child.wait();
                if let Some(handle) = reader_thread {
                    let _ = handle.join();
                }
            }
            #[cfg(test)]
            Self::Mock(mock) => {
                mock.terminated
                    .store(true, std::sync::atomic::Ordering::SeqCst);
            }
        }
    }
}

fn mutation_payload_bytes(mutation: &DomMutation) -> usize {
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

fn validate_eval_output(output: &str, limits: JsExecutionLimits) -> Result<(), EngineError> {
    if output.len() > limits.max_output_bytes {
        return Err(EngineError::ScriptError(format!(
            "JavaScript worker output exceeds maximum allowed size of {} bytes (got {} bytes)",
            limits.max_output_bytes,
            output.len()
        )));
    }
    Ok(())
}

fn validate_eval_mutations(
    mutations: &[DomMutation],
    limits: JsExecutionLimits,
) -> Result<(), EngineError> {
    if mutations.len() > limits.max_pending_mutations {
        return Err(EngineError::ScriptError(format!(
            "JavaScript worker mutation count exceeds maximum allowed limit of {} (got {})",
            limits.max_pending_mutations,
            mutations.len()
        )));
    }
    let mut total_bytes = 0usize;
    for mutation in mutations {
        total_bytes = total_bytes.saturating_add(mutation_payload_bytes(mutation));
        if total_bytes > limits.max_pending_mutation_bytes {
            return Err(EngineError::ScriptError(format!(
                "JavaScript worker mutation payload exceeds maximum allowed size of {} bytes",
                limits.max_pending_mutation_bytes
            )));
        }
    }
    Ok(())
}

/// Process-isolated Pure-Rust JavaScript runtime executing `boa_engine` in a child worker process.
///
/// Communicates over length-prefixed `serde_json` frames on `stdin`/`stdout`, enforces wall-clock
/// timeouts and Linux `/proc/<pid>/status` resident memory limits from the host watchdog, strips
/// host environment variables via `Command::env_clear()`, and lazily respawns a clean worker after
/// any crash, OOM kill, timeout, or IPC framing error.
pub struct SubprocessJsRuntime {
    config: SubprocessJsWorkerConfig,
    worker: Mutex<Option<ActiveWorker>>,
}

impl fmt::Debug for SubprocessJsRuntime {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let active = self
            .worker
            .lock()
            .map(|guard| guard.is_some())
            .unwrap_or(false);
        f.debug_struct("SubprocessJsRuntime")
            .field("config", &self.config)
            .field("worker_active", &active)
            .finish()
    }
}

impl SubprocessJsRuntime {
    /// Creates a new [`SubprocessJsRuntime`] with the given [`SubprocessJsWorkerConfig`].
    ///
    /// The child worker process is spawned lazily on the first evaluation call.
    #[must_use]
    pub fn new(mut config: SubprocessJsWorkerConfig) -> Self {
        config.limits = config.limits.clamped();
        Self {
            config,
            worker: Mutex::new(None),
        }
    }

    /// Creates a [`SubprocessJsRuntime`] for an explicit worker executable, arguments, and limits.
    #[must_use]
    pub fn with_worker_command<I, S>(
        worker_executable: PathBuf,
        worker_args: I,
        limits: JsExecutionLimits,
    ) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        Self::new(SubprocessJsWorkerConfig {
            worker_executable,
            worker_args: worker_args.into_iter().map(Into::into).collect(),
            limits: limits.clamped(),
        })
    }

    /// Creates a [`SubprocessJsRuntime`] when running on desktop with a valid worker executable,
    /// or automatically falls back to the hardened in-process [`BoaJsRuntime`] on mobile targets
    /// (`Android`/`iOS`) or environments without an available worker binary.
    #[must_use]
    pub fn new_or_fallback(
        worker_executable: Option<PathBuf>,
        limits: JsExecutionLimits,
    ) -> Box<dyn JsRuntime> {
        let clamped = limits.clamped();
        #[cfg(any(target_os = "android", target_os = "ios"))]
        {
            let _ = worker_executable;
            Box::new(BoaJsRuntime::with_limits(clamped))
        }
        #[cfg(not(any(target_os = "android", target_os = "ios")))]
        {
            if let Some(exe) = worker_executable.filter(|p| p.is_file()) {
                Box::new(Self::new(SubprocessJsWorkerConfig::new(exe, clamped)))
            } else {
                Box::new(BoaJsRuntime::with_limits(clamped))
            }
        }
    }

    /// Returns the active [`JsExecutionLimits`] enforced by this runtime.
    #[must_use]
    pub const fn limits(&self) -> JsExecutionLimits {
        self.config.limits
    }

    /// Returns the PID of the currently active child worker process, if one is running.
    #[must_use]
    pub fn active_worker_pid(&self) -> Option<u32> {
        self.worker
            .lock()
            .ok()
            .and_then(|guard| guard.as_ref().map(ActiveWorker::pid))
    }

    #[cfg(test)]
    pub(super) fn with_mock_worker_for_test(
        limits: JsExecutionLimits,
        pid: u32,
        responses: Vec<WorkerResponse>,
    ) -> (Self, std::sync::Arc<std::sync::atomic::AtomicBool>) {
        let terminated = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let runtime = Self {
            config: SubprocessJsWorkerConfig::new(PathBuf::from("mock-js-worker"), limits),
            worker: Mutex::new(Some(ActiveWorker::Mock(MockWorker {
                pid,
                terminated: std::sync::Arc::clone(&terminated),
                responses: responses.into(),
            }))),
        };
        (runtime, terminated)
    }

    fn terminate_active_worker(&self) {
        if let Ok(mut guard) = self.worker.lock()
            && let Some(dead) = guard.take()
        {
            dead.terminate();
        }
    }

    fn spawn_child(&self) -> Result<ActiveWorker, EngineError> {
        let mut cmd = Command::new(&self.config.worker_executable);
        cmd.args(&self.config.worker_args)
            .env_clear()
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());

        #[cfg(windows)]
        {
            for key in ["SYSTEMROOT", "WINDIR"] {
                if let Some(val) = std::env::var_os(key) {
                    cmd.env(key, val);
                }
            }
        }

        let mut child = cmd.spawn().map_err(|err| {
            EngineError::ScriptError(format!(
                "failed to spawn JS worker '{}': {err}",
                self.config.worker_executable.display()
            ))
        })?;

        let Some(stdin) = child.stdin.take() else {
            let _ = child.kill();
            let _ = child.wait();
            return Err(EngineError::ScriptError(
                "JS worker stdin pipe unavailable".to_owned(),
            ));
        };
        let Some(stdout) = child.stdout.take() else {
            let _ = child.kill();
            let _ = child.wait();
            return Err(EngineError::ScriptError(
                "JS worker stdout pipe unavailable".to_owned(),
            ));
        };

        let (response_tx, response_rx) =
            mpsc::sync_channel::<io::Result<Option<WorkerResponse>>>(1);
        let reader_thread = thread::Builder::new()
            .name("js-worker-ipc-reader".to_owned())
            .spawn(move || {
                let mut reader = BufReader::new(stdout);
                loop {
                    let frame = read_frame::<_, WorkerResponse>(&mut reader, MAX_IPC_FRAME_BYTES);
                    let should_stop = match &frame {
                        Ok(Some(_)) => false,
                        Ok(None) | Err(_) => true,
                    };
                    if response_tx.send(frame).is_err() || should_stop {
                        break;
                    }
                }
            })
            .map_err(|err| {
                let _ = child.kill();
                let _ = child.wait();
                EngineError::ScriptError(format!("failed to spawn JS worker reader thread: {err}"))
            })?;

        let mut active = ActiveWorker::Process(ProcessWorker {
            child,
            stdin: BufWriter::new(stdin),
            response_rx,
            reader_thread: Some(reader_thread),
        });

        let init_req = WorkerRequest::Init {
            limits: self.config.limits,
        };
        let init_timeout_ms = worker_startup_timeout_ms(self.config.limits.execution_timeout_ms);
        match self.exchange_on_worker(&mut active, &init_req, init_timeout_ms) {
            Ok(WorkerResponse::Ack) => Ok(active),
            Ok(WorkerResponse::Error { message }) => {
                active.terminate();
                Err(EngineError::ScriptError(format!(
                    "JS worker initialization failed: {message}"
                )))
            }
            Ok(_) => {
                active.terminate();
                Err(EngineError::ScriptError(
                    "JS worker returned unexpected initialization response".to_owned(),
                ))
            }
            Err(err) => {
                active.terminate();
                Err(err)
            }
        }
    }

    fn exchange_on_worker(
        &self,
        worker: &mut ActiveWorker,
        request: &WorkerRequest,
        timeout_ms: u64,
    ) -> Result<WorkerResponse, EngineError> {
        #[allow(clippy::infallible_destructuring_match)]
        let worker = match worker {
            ActiveWorker::Process(proc_worker) => proc_worker,
            #[cfg(test)]
            ActiveWorker::Mock(mock) => {
                return mock.responses.pop_front().ok_or_else(|| {
                    EngineError::ScriptError(
                        "JavaScript worker process exited unexpectedly".to_owned(),
                    )
                });
            }
        };

        if let Err(err) = write_frame(&mut worker.stdin, request, MAX_IPC_FRAME_BYTES) {
            return Err(EngineError::ScriptError(format!(
                "JS worker IPC write failed: {err}"
            )));
        }

        let deadline = Instant::now() + Duration::from_millis(timeout_ms);
        let pid = worker.child.id();

        loop {
            let now = Instant::now();
            if now >= deadline {
                return Err(EngineError::ScriptError(format!(
                    "JavaScript worker timed out after {timeout_ms} ms"
                )));
            }
            let remaining = deadline.saturating_duration_since(now);
            let wait_slice = remaining.min(WATCHDOG_POLL_INTERVAL);

            match worker.response_rx.recv_timeout(wait_slice) {
                Ok(Ok(Some(response))) => return Ok(response),
                Ok(Ok(None)) => {
                    return Err(EngineError::ScriptError(
                        "JavaScript worker process exited unexpectedly".to_owned(),
                    ));
                }
                Ok(Err(err)) => {
                    return Err(EngineError::ScriptError(format!(
                        "JavaScript worker IPC framing error: {err}"
                    )));
                }
                Err(RecvTimeoutError::Disconnected) => {
                    return Err(EngineError::ScriptError(
                        "JavaScript worker process disconnected".to_owned(),
                    ));
                }
                Err(RecvTimeoutError::Timeout) => {
                    if let Some(rss_bytes) = read_process_rss_bytes(pid)
                        && rss_bytes > self.config.limits.max_heap_bytes
                    {
                        return Err(EngineError::ScriptError(format!(
                            "JavaScript worker exceeded memory limit ({rss_bytes} bytes > {} bytes)",
                            self.config.limits.max_heap_bytes
                        )));
                    }
                }
            }
        }
    }

    fn send_request(&self, request: &WorkerRequest) -> Result<WorkerResponse, EngineError> {
        self.send_request_with_timeout(request, self.config.limits.execution_timeout_ms)
    }

    fn send_request_with_timeout(
        &self,
        request: &WorkerRequest,
        timeout_ms: u64,
    ) -> Result<WorkerResponse, EngineError> {
        let mut guard = self.worker.lock().map_err(|_| {
            EngineError::ScriptError("JavaScript subprocess worker mutex poisoned".to_owned())
        })?;

        if guard.is_none() {
            *guard = Some(self.spawn_child()?);
        }

        let Some(active) = guard.as_mut() else {
            return Err(EngineError::ScriptError(
                "JavaScript worker process unavailable".to_owned(),
            ));
        };

        let result = self.exchange_on_worker(active, request, timeout_ms);
        if result.is_err()
            && let Some(dead) = guard.take()
        {
            dead.terminate();
        }
        result
    }
}

impl Drop for SubprocessJsRuntime {
    fn drop(&mut self) {
        let mut guard = self
            .worker
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(active) = guard.take() {
            active.terminate();
        }
    }
}

impl JsRuntime for SubprocessJsRuntime {
    fn eval(&mut self, script: &str, page: &JsPageContext) -> Result<String, EngineError> {
        validate_script(script, self.config.limits)?;

        let response = self.send_request(&WorkerRequest::Eval {
            script: script.to_owned(),
            page: page.clone(),
        })?;

        match response {
            WorkerResponse::EvalResult { output } => {
                if let Err(err) = validate_eval_output(&output, self.config.limits) {
                    self.terminate_active_worker();
                    return Err(err);
                }
                Ok(output)
            }
            WorkerResponse::Error { message } => Err(EngineError::ScriptError(message)),
            _ => {
                self.terminate_active_worker();
                Err(EngineError::ScriptError(
                    "JavaScript worker returned unexpected response for Eval".to_owned(),
                ))
            }
        }
    }

    fn eval_with_journal(
        &mut self,
        script: &str,
        page: &JsPageContext,
        journal: &mut dyn MutationJournal,
    ) -> Result<String, EngineError> {
        validate_script(script, self.config.limits)?;

        let response = self.send_request(&WorkerRequest::EvalWithJournal {
            script: script.to_owned(),
            page: page.clone(),
        })?;

        match response {
            WorkerResponse::EvalWithJournalResult { output, mutations } => {
                if let Err(err) = validate_eval_output(&output, self.config.limits)
                    .and_then(|()| validate_eval_mutations(&mutations, self.config.limits))
                {
                    self.terminate_active_worker();
                    return Err(err);
                }
                for mutation in mutations {
                    journal.record(mutation);
                }
                Ok(output)
            }
            WorkerResponse::Error { message } => Err(EngineError::ScriptError(message)),
            _ => {
                self.terminate_active_worker();
                Err(EngineError::ScriptError(
                    "JavaScript worker returned unexpected response for EvalWithJournal".to_owned(),
                ))
            }
        }
    }

    fn eval_batch_with_journal(
        &mut self,
        scripts: &[&str],
        page: &JsPageContext,
        journal: &mut dyn MutationJournal,
    ) -> Vec<Result<String, EngineError>> {
        if scripts.is_empty() {
            return Vec::new();
        }

        let mut outcomes: Vec<Option<Result<String, EngineError>>> = vec![None; scripts.len()];
        let mut valid_indices = Vec::with_capacity(scripts.len());
        let mut valid_scripts = Vec::with_capacity(scripts.len());

        for (idx, &script) in scripts.iter().enumerate() {
            match validate_script(script, self.config.limits) {
                Ok(()) => {
                    valid_indices.push(idx);
                    valid_scripts.push(script.to_owned());
                }
                Err(err) => {
                    outcomes[idx] = Some(Err(err));
                }
            }
        }

        if !valid_scripts.is_empty() {
            let batch_timeout_ms = self
                .config
                .limits
                .execution_timeout_ms
                .saturating_mul(valid_scripts.len() as u64)
                .min(JsExecutionLimits::MAX_EXECUTION_TIMEOUT_MS);

            let response = self.send_request_with_timeout(
                &WorkerRequest::EvalBatchWithJournal {
                    scripts: valid_scripts,
                    page: page.clone(),
                },
                batch_timeout_ms,
            );

            match response {
                Ok(WorkerResponse::EvalBatchWithJournalResult { results, mutations }) => {
                    if results.len() != valid_indices.len() {
                        self.terminate_active_worker();
                        let err = EngineError::ScriptError(format!(
                            "JavaScript worker returned {} batch results for {} scripts",
                            results.len(),
                            valid_indices.len()
                        ));
                        for idx in valid_indices {
                            outcomes[idx] = Some(Err(err.clone()));
                        }
                    } else if let Err(err) = validate_eval_mutations(&mutations, self.config.limits)
                        .and_then(|()| {
                            for outcome in &results {
                                if let BatchScriptOutcome::Ok { output } = outcome {
                                    validate_eval_output(output, self.config.limits)?;
                                }
                            }
                            Ok(())
                        })
                    {
                        self.terminate_active_worker();
                        for idx in valid_indices {
                            outcomes[idx] = Some(Err(err.clone()));
                        }
                    } else {
                        for mutation in mutations {
                            journal.record(mutation);
                        }
                        for (idx, outcome) in valid_indices.into_iter().zip(results) {
                            outcomes[idx] = Some(match outcome {
                                BatchScriptOutcome::Ok { output } => Ok(output),
                                BatchScriptOutcome::Err { message } => {
                                    Err(EngineError::ScriptError(message))
                                }
                            });
                        }
                    }
                }
                Ok(WorkerResponse::Error { message }) => {
                    let err = EngineError::ScriptError(message);
                    for idx in valid_indices {
                        outcomes[idx] = Some(Err(err.clone()));
                    }
                }
                Ok(_) => {
                    self.terminate_active_worker();
                    let err = EngineError::ScriptError(
                        "JavaScript worker returned unexpected response for EvalBatchWithJournal"
                            .to_owned(),
                    );
                    for idx in valid_indices {
                        outcomes[idx] = Some(Err(err.clone()));
                    }
                }
                Err(err) => {
                    for idx in valid_indices {
                        outcomes[idx] = Some(Err(err.clone()));
                    }
                }
            }
        }

        outcomes
            .into_iter()
            .map(|entry| {
                entry.unwrap_or_else(|| {
                    Err(EngineError::ScriptError(
                        "missing JavaScript batch evaluation outcome".to_owned(),
                    ))
                })
            })
            .collect()
    }

    fn reset(&mut self) {
        let Ok(mut guard) = self.worker.lock() else {
            return;
        };
        let Some(active) = guard.as_mut() else {
            return;
        };
        let result = self.exchange_on_worker(
            active,
            &WorkerRequest::Reset,
            self.config.limits.execution_timeout_ms,
        );
        if !matches!(result, Ok(WorkerResponse::Ack))
            && let Some(dead) = guard.take()
        {
            dead.terminate();
        }
    }
}

/// Parses `VmRSS:` in bytes from Linux `/proc/<pid>/status` content.
#[cfg(any(target_os = "linux", test))]
pub(super) fn parse_proc_status_vm_rss_bytes(status: &str) -> Option<usize> {
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("VmRSS:") {
            let kb_str = rest.split_whitespace().next()?;
            let kb = kb_str.parse::<usize>().ok()?;
            return kb.checked_mul(1024);
        }
    }
    None
}

#[cfg(target_os = "linux")]
fn read_process_rss_bytes(pid: u32) -> Option<usize> {
    let status = std::fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
    parse_proc_status_vm_rss_bytes(&status)
}

#[cfg(not(target_os = "linux"))]
fn read_process_rss_bytes(_pid: u32) -> Option<usize> {
    None
}
